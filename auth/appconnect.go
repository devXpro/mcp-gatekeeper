package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
)

// App connect (docs/NATIVE.md, "App connect"), OAuth for native apps (RFC 8252) with PKCE (RFC 7636): a native app
// opens the site's own web page in a system browser sheet with a challenge, base64url(SHA-256(verifier)). The person,
// signed in there with their passkey, approves (POST /api/me/app-connect) and the page hands the one-time code to the
// app through the sheet's callback. The app exchanges the code with its verifier (POST /api/auth/app-connect/token)
// for a device link, which it redeems like any other. A code is worthless without the verifier, which never left the
// app; it goes back only to the app that opened the sheet, on the person's own phone, so a link to approve someone
// else's request (device-code phishing) gets the attacker nothing.

const (
	// AppConnectTTL is the life of an app connect grant, the one-time code the page hands to the app. The app is
	// waiting on the callback and exchanges the code within seconds; a longer life would only help someone who has to
	// relay a code or wait for a victim.
	AppConnectTTL = 2 * time.Minute
	// AppConnectLinkTTL is the life of the device link an exchange makes; the app redeems it at once.
	AppConnectLinkTTL = 10 * time.Minute
	// maxAppGrants is how many live grants one person may have.
	maxAppGrants = 5
)

var (
	errTooManyAppGrants = &apiError{status: http.StatusConflict, code: httpsec.CodeConflict,
		message: "finish or wait out the other connection: at most 5 may wait", cause: core.ErrConflict}
	// errAppGrant is every refusal of an exchange, whatever failed: the code, the verifier or the person.
	errAppGrant = &apiError{status: http.StatusNotFound, code: httpsec.CodeNotFound,
		message: "the code is not valid: it is unknown, used or expired, or the verifier does not match it",
		cause:   core.ErrNotFound}
	// errAppLinkTransport refuses a cookie redemption of the device link an exchange made: it is for the native app.
	errAppLinkTransport = &apiError{status: http.StatusBadRequest, code: httpsec.CodeInvalid,
		message: `this device link is for the native app: redeem it with session_transport "header"`}
	errAppConnectNative = &apiError{status: http.StatusBadRequest, code: httpsec.CodeInvalid,
		message: "a native app is connected from the web page in a browser, not by a native client"}
)

// browserOnly is middleware after RequireViewer: 400 invalid for a native client's session (the header transport).
// The approval of app connect happens on the web page, in the browser sheet the app opened.
func (a *Auth) browserOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if kindOf(viewerOf(r).Session) != core.SessionBrowser {
			a.fail(w, r, errAppConnectNative)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type appCodeJSON struct {
	Code      string `json:"code"`
	ExpiresAt string `json:"expires_at"`
}

// approveAppConnect is POST /api/me/app-connect {"challenge": "<43 base64url>"} (a browser's session, step-up): the
// signed-in person lets the app that holds the challenge's verifier connect to them. It stores a grant (an invite of
// kind core.InviteAppConnect: the code's hash, the challenge, the person and account, and the client address) that
// lives 2 minutes and is used once, at most 5 live per person. The transaction checks the session again
// (StillSignedIn) and locks the person before it counts, as device links do. 201 with the code, which is answered once and never stored, logged or
// audited; 409 conflict with 5 grants live already.
func (a *Auth) approveAppConnect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Challenge string `json:"challenge"`
	}
	if err := decode(w, r, &body); err != nil {
		a.fail(w, r, err)
		return
	}
	if !wellFormedToken(body.Challenge) {
		a.fail(w, r, invalid("challenge must be 43 base64url characters: base64url(SHA-256(verifier)) without padding"))
		return
	}
	v := viewerOf(r)
	now := a.now()
	code := newToken()
	grant := core.Invite{ID: core.NewID(core.PrefixInvite), TokenHash: hashToken(code), Kind: core.InviteAppConnect,
		AccountID: v.Account.ID, Name: v.Person.Name, CreatedBy: v.Person.ID, PersonID: v.Person.ID, CreatedAt: now,
		ExpiresAt: now.Add(AppConnectTTL), Challenge: body.Challenge, ApprovedFrom: a.clientIP(r)}
	err := a.st.Tx(r.Context(), func(ctx context.Context) error {
		if err := a.StillSignedIn(ctx, v); err != nil {
			return err
		}
		if err := a.st.People().Lock(ctx, v.Person.ID); err != nil {
			return fmt.Errorf("auth: lock the person: %w", err)
		}
		list, err := a.st.Invites().ListByAccount(ctx, v.Account.ID)
		if err != nil {
			return fmt.Errorf("auth: list the links: %w", err)
		}
		live := 0
		for _, inv := range list {
			if inv.Kind == core.InviteAppConnect && inv.PersonID == v.Person.ID && inv.ExpiresAt.After(now) {
				live++
			}
		}
		if live >= maxAppGrants {
			return errTooManyAppGrants
		}
		if err := a.st.Invites().Create(ctx, grant); err != nil {
			return fmt.Errorf("auth: store an app connect grant: %w", err)
		}
		return nil
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r.Context(), core.AuditEntry{At: now, AccountID: v.Account.ID, Actor: v.Person.ID,
		Action: "auth.app-connect.approve", Target: string(v.Person.ID), Detail: map[string]string{"grant": grant.ID},
		IP: a.clientIP(r)})
	writeJSON(w, http.StatusCreated, appCodeJSON{Code: code, ExpiresAt: rfc3339(grant.ExpiresAt)})
}

type appLinkJSON struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

// exchangeAppConnect is POST /api/auth/app-connect/token {"code": "<43>", "verifier": "<43>"}, for a native client
// only (a request with a browser's headers is 400 invalid, as for session_transport "header"), without a session.
// The code must be a live grant's, base64url(SHA-256(verifier)) must equal its challenge (compared in constant time),
// and its person must exist, be active and be in its account. Then, in one transaction, the grant is used (of two
// exchanges one wins) and a device link of the person is made: 10 minutes, not counted among the person's pending
// device links, marked with the grant (core.Invite.AppGrant). 200 with the link's token, which the app redeems with
// register/begin and register/finish with session_transport "header" only. Every refusal is the same 404 not_found,
// and a wrong verifier does not use the grant up. The audit entry carries the address the grant was approved from
// (approved_from) beside its own, and whether they differ (address_changed): a code relayed to another party shows as
// a change, though a phone's private relay can make one too, so it is a sign for a person to read, never a refusal.
// With Options.AppAttest the body also carries "key_id" and "attestation", checked first (appattest.go): any failure
// is 400 attestation_invalid with one message, the grant untouched; the audit entry then names the attested app
// (attested_app). With Options.AndroidAttest a body with "attestation_format": "android-key" carries
// "certificate_chain" instead (androidattest.go), refused and audited alike; the audit entry also says
// "attestation_format": "android-key".
func (a *Auth) exchangeAppConnect(w http.ResponseWriter, r *http.Request) {
	for _, h := range browserHeaders {
		if len(r.Header.Values(h)) > 0 {
			a.fail(w, r, invalid("the app connect exchange is for native clients; a browser's request (it sent %s) is "+
				"refused", h))
			return
		}
	}
	var body exchangeBody
	if err := decode(w, r, &body); err != nil {
		a.fail(w, r, err)
		return
	}
	now := a.now()
	attestedApp, attestedFormat := "", ""
	if a.attest != nil || a.android != nil {
		// Before any code check, outside the transaction: a refusal here neither reads nor uses the grant.
		var ok bool
		if attestedApp, attestedFormat, ok = a.attestation(r, &body, now); !ok {
			a.fail(w, r, errAttestation)
			return
		}
	}
	var (
		reason string // the check that failed, for the log: never the code or the verifier
		grant  core.Invite
		person core.Person
		link   IssuedInvite
		token  = newToken()
	)
	err := a.st.Tx(r.Context(), func(ctx context.Context) error {
		reason = ""
		if !wellFormedToken(body.Code) || !wellFormedToken(body.Verifier) {
			reason = "malformed"
			return errAppGrant
		}
		codeHash := hashToken(body.Code)
		g, err := a.st.Invites().Peek(ctx, codeHash, now)
		if errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrUsed) || errors.Is(err, core.ErrExpired) ||
			err == nil && g.Kind != core.InviteAppConnect {
			reason = "code"
			return errAppGrant
		}
		if err != nil {
			return fmt.Errorf("auth: peek an app connect grant: %w", err)
		}
		sum := sha256.Sum256([]byte(body.Verifier))
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.Challenge)) != 1 {
			reason = "verifier"
			return errAppGrant
		}
		p, err := a.st.People().Get(ctx, g.PersonID)
		if errors.Is(err, core.ErrNotFound) || err == nil && (!p.Active(now) || p.AccountID != g.AccountID) {
			reason = "person"
			return errAppGrant
		}
		if err != nil {
			return fmt.Errorf("auth: load the person: %w", err)
		}
		_, err = a.st.Invites().Consume(ctx, codeHash, now)
		if errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrUsed) || errors.Is(err, core.ErrExpired) {
			reason = "code"
			return errAppGrant
		}
		if err != nil {
			return fmt.Errorf("auth: use an app connect grant: %w", err)
		}
		if link, err = a.storeDeviceLink(ctx, p, token, now, AppConnectLinkTTL, g.ID); err != nil {
			return err
		}
		grant, person = g, p
		return nil
	})
	if err != nil {
		if reason != "" {
			a.log.Info("auth: an app connect exchange was refused", slog.String("reason", reason),
				slog.String("client", a.clientIP(r)))
		}
		a.fail(w, r, err)
		return
	}
	ip := a.clientIP(r)
	detail := map[string]string{"grant": grant.ID, "invite": link.ID, "approved_from": grant.ApprovedFrom,
		"address_changed": strconv.FormatBool(grant.ApprovedFrom != ip)}
	if attestedApp != "" {
		detail["attested_app"] = attestedApp
	}
	if attestedFormat == formatAndroidKey {
		detail["attestation_format"] = attestedFormat
	}
	a.audit(r.Context(), core.AuditEntry{At: now, AccountID: person.AccountID, Actor: person.ID,
		Action: "auth.app-connect.exchange", Target: string(person.ID), Detail: detail, IP: ip})
	writeJSON(w, http.StatusOK, appLinkJSON{Token: token, ExpiresAt: rfc3339(link.ExpiresAt)})
}

// exchangeBody is the body of POST /api/auth/app-connect/token.
type exchangeBody struct {
	Code        string `json:"code"`
	Verifier    string `json:"verifier"`
	KeyID       string `json:"key_id"`
	Attestation string `json:"attestation"`
	// The Android fields are read only with Options.AndroidAttest, and kept raw until then, so that without it the
	// exchange answers what it answered before them, to a malformed value too.
	AttestationFormat json.RawMessage `json:"attestation_format"`
	CertificateChain  json.RawMessage `json:"certificate_chain"`
}

// attestation checks the exchange's attestation: App Attest (appattest.go) or, with "attestation_format":
// "android-key", Android Key Attestation (androidattest.go). It answers the attested app and the format, or false
// after logging the check that failed; nothing secret is logged.
func (a *Auth) attestation(r *http.Request, body *exchangeBody, now time.Time) (app, format string, ok bool) {
	refused := func(check string, attrs ...any) (string, string, bool) {
		attrs = append([]any{slog.String("check", check)}, attrs...)
		a.log.Info("auth: an app connect attestation was refused", append(attrs, slog.String("client", a.clientIP(r)))...)
		return "", "", false
	}
	format = formatAppleAppAttest
	if a.android != nil {
		f, known := attestationFormat(body.AttestationFormat)
		switch {
		case !known || (f == formatAppleAppAttest && a.attest == nil):
			return refused(checkFormat)
		case f == formatAndroidKey:
			format = formatAndroidKey
		}
	}
	clientDataHash := appConnectClientDataHash(a.site.PublicURL, body.Code, body.Verifier)

	if format == formatAndroidKey {
		withFormat := slog.String("format", formatAndroidKey)
		var chain []string
		// One attestation per body: an Android one carries no App Attest field.
		if body.KeyID != "" || body.Attestation != "" || json.Unmarshal(body.CertificateChain, &chain) != nil {
			return refused(checkBody, withFormat)
		}
		got, failed := a.android.verify(chain, clientDataHash, now)
		if failed != "" {
			return refused(failed, withFormat)
		}
		a.log.Info("auth: an app connect attestation was accepted", withFormat,
			slog.String("security_level", securityLevelName(got.securityLevel)),
			slog.Int64("attestation_version", got.version), slog.Bool("revocation_checked", a.android.revoked != nil))
		return got.pkg, format, true
	}

	got, failed := a.attest.verify(body.KeyID, body.Attestation, clientDataHash, now)
	if failed != "" {
		return refused(failed)
	}
	// What the first real exchanges confirm (the category mapping, the extensions an iOS release adds): nothing
	// secret, no key ID, code or verifier.
	attrs := []any{slog.Bool("category_present", got.hasCategory), slog.Bool("bundle_version_present", got.hasVersion),
		slog.String("environment", environmentName(got.development))}
	if got.hasCategory {
		attrs = append(attrs, slog.Uint64("category", uint64(got.category)))
	}
	a.log.Info("auth: an app connect attestation was accepted", attrs...)
	return got.appID, format, true
}

// attestationFormat reads "attestation_format": absent or null is App Attest, the format of the apps that predate the
// field; otherwise "apple-appattest" or "android-key". known is false for anything else.
func attestationFormat(raw json.RawMessage) (format string, known bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return formatAppleAppAttest, true
	}
	var f string
	if json.Unmarshal(raw, &f) != nil || (f != formatAppleAppAttest && f != formatAndroidKey) {
		return "", false
	}
	return f, true
}
