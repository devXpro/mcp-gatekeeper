package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// App connect (docs/NATIVE.md, "App connect"): the approval on the web page, the PKCE exchange, the device link it
// makes, and what withdraws a grant.

// pkce is a verifier and its challenge, made as the app makes them.
func (e *env) pkce() (verifier, challenge string) {
	verifier = newToken()
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	e.secret(verifier)
	return verifier, challenge
}

type appCodeBody struct {
	Code      string `json:"code"`
	ExpiresAt string `json:"expires_at"`
}

type appLinkBody struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

func (b *browser) approveApp(challenge string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.do(http.MethodPost, "/api/me/app-connect", map[string]string{"challenge": challenge})
}

// approved approves the challenge and returns the code.
func (b *browser) approved(challenge string) appCodeBody {
	b.e.t.Helper()
	rec := b.approveApp(challenge)
	wantStatus(b.e.t, rec, http.StatusCreated)
	out := decodeAs[appCodeBody](b.e.t, rec)
	require.True(b.e.t, wellFormedToken(out.Code), "%s", rec.Body)
	b.e.secret(out.Code)
	return out
}

func (b *browser) exchangeApp(code, verifier string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code, "verifier": verifier})
}

// exchanged exchanges the code and returns the device link's token.
func (b *browser) exchanged(code, verifier string) appLinkBody {
	b.e.t.Helper()
	rec := b.exchangeApp(code, verifier)
	wantStatus(b.e.t, rec, http.StatusOK)
	out := decodeAs[appLinkBody](b.e.t, rec)
	require.True(b.e.t, wellFormedToken(out.Token), "%s", rec.Body)
	b.e.secret(out.Token)
	return out
}

// grantOf is the stored grant of a code.
func (e *env) grantOf(code string) core.Invite {
	e.t.Helper()
	inv, ok := e.st.Invites().(fakeInvites).get(hashToken(code))
	require.True(e.t, ok)
	return inv
}

// The whole flow with the app's own authenticator: the person approves in the browser, the app exchanges the code
// with its verifier, redeems the device link with the vector's registration into a header session, and signs in with
// the vector's assertion.
func TestAppConnectEndToEnd(t *testing.T) {
	v := buildVector(t)
	e := newEnv(t, native, func(o *Options) {
		o.Site = core.Site{PublicURL: vecOrigin, ClientIP: core.ClientIPCloudflare}
		o.Apps = []App{{Name: appName, AAGUID: vecAAGUID, Product: "ExampleApp"}}
	})
	ctx := context.Background()
	now := e.clock.Now()
	require.NoError(t, e.st.Accounts().Create(ctx, core.Account{ID: "acc_family2222222222",
		Name: "The Example Family", CreatedAt: now}))
	require.NoError(t, e.st.People().Create(ctx, core.Person{ID: vecUserHandle, AccountID: "acc_family2222222222",
		Name: "Alice", Role: core.RoleOwner, Superadmin: true, CreatedAt: now}))
	out, err := e.command("setup-link")
	require.NoError(t, err)
	laptop := newDevice()
	laptop.rp = virtualwebauthn.RelyingParty{ID: vecRPID, Name: product, Origin: vecOrigin}
	web := e.browser()
	web.origin = vecOrigin
	wantStatus(t, web.register(laptop, tokenOf(t, out, vecOrigin+"/setup#t="), "", ""), http.StatusOK)

	// The page approves, with the sign-in as its step-up.
	verifier, challenge := e.pkce()
	e.clock.Add(time.Minute)
	rec := web.approveApp(challenge)
	wantStatus(t, rec, http.StatusCreated)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	code := decodeAs[appCodeBody](t, rec)
	e.secret(code.Code)
	assert.Equal(t, rfc3339(e.clock.Now().Add(2*time.Minute)), code.ExpiresAt)
	grant := e.grantOf(code.Code)
	assert.Equal(t, web.ip, grant.ApprovedFrom)
	assert.Equal(t, core.InviteAppConnect, grant.Kind)
	assert.Equal(t, challenge, grant.Challenge)
	assert.Equal(t, core.PersonID(vecUserHandle), grant.PersonID)
	assert.Equal(t, core.PersonID(vecUserHandle), grant.CreatedBy)
	assert.Equal(t, core.AccountID("acc_family2222222222"), grant.AccountID)
	entry := e.lastAudit()
	assert.Equal(t, "auth.app-connect.approve", entry.Action)
	assert.Equal(t, core.PersonID(vecUserHandle), entry.Actor)
	assert.Equal(t, vecUserHandle, entry.Target)
	assert.Equal(t, core.AccountID("acc_family2222222222"), entry.AccountID)
	assert.Equal(t, map[string]string{"grant": grant.ID}, entry.Detail)

	// The app exchanges the code with its verifier.
	app := e.app()
	e.clock.Add(time.Minute)
	assert.Equal(t, web.ip, app.ip, "the same phone, the same address")
	rec = app.exchangeApp(code.Code, verifier)
	wantStatus(t, rec, http.StatusOK)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	link := decodeAs[appLinkBody](t, rec)
	e.secret(link.Token)
	assert.Equal(t, rfc3339(e.clock.Now().Add(10*time.Minute)), link.ExpiresAt)
	stored, ok := e.st.Invites().(fakeInvites).get(hashToken(link.Token))
	require.True(t, ok)
	assert.Equal(t, core.InviteDevice, stored.Kind)
	assert.Equal(t, core.PersonID(vecUserHandle), stored.PersonID)
	assert.Equal(t, core.PersonID(vecUserHandle), stored.CreatedBy)
	assert.Equal(t, grant.ID, stored.AppGrant)
	assert.Equal(t, e.clock.Now().Add(AppConnectLinkTTL), stored.ExpiresAt)
	entry = e.lastAudit()
	assert.Equal(t, "auth.app-connect.exchange", entry.Action)
	assert.Equal(t, core.PersonID(vecUserHandle), entry.Actor)
	assert.Equal(t, vecUserHandle, entry.Target)
	assert.Equal(t, map[string]string{"grant": grant.ID, "invite": stored.ID, "approved_from": web.ip,
		"address_changed": "false"}, entry.Detail)
	assert.Equal(t, app.ip, entry.IP)
	wantError(t, app.exchangeApp(code.Code, verifier), http.StatusNotFound, "not_found")

	// Not one of the person's pending device links.
	assert.Equal(t, "[]", web.do(http.MethodGet, "/api/me/device-links", nil).Body.String())

	// The app redeems the link like any device link, with its own authenticator, into a header session.
	rec = app.do(http.MethodPost, "/api/auth/token", map[string]string{"token": link.Token})
	wantStatus(t, rec, http.StatusOK)
	assert.JSONEq(t, `{"kind":"device","name":"Alice","account_name":"The Example Family"}`, rec.Body.String())
	opts := app.begin("/api/auth/register/begin", map[string]string{"token": link.Token})
	var o struct {
		Challenge string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(opts, &o))
	e.fixChallenge(o.Challenge, v.Registration.Challenge)
	// The link is for the native app: a cookie redemption is refused before the ceremony is taken, which stays.
	for _, transport := range []string{"", "cookie"} {
		body := map[string]any{"credential": v.Registration.Credential}
		if transport != "" {
			body["session_transport"] = transport
		}
		refused := wantError(t, app.do(http.MethodPost, "/api/auth/register/finish", body), http.StatusBadRequest,
			"invalid")
		assert.Contains(t, refused.Message, `session_transport "header"`)
	}
	rec = app.do(http.MethodPost, "/api/auth/register/finish", map[string]any{"credential": v.Registration.Credential,
		"session_transport": "header"})
	wantStatus(t, rec, http.StatusOK)
	reg := decodeAs[tokenBody](t, rec)
	require.NotNil(t, reg.Session)
	assert.Equal(t, "app", reg.Session.Kind)
	assert.Equal(t, vecUserHandle, reg.Person.ID)
	app.useToken(reg.Session.Token)
	wantStatus(t, app.do(http.MethodGet, "/api/me", nil), http.StatusOK)
	entry = e.lastAudit()
	assert.Equal(t, "auth.device", entry.Action)
	assert.Equal(t, stored.ID, entry.Detail["invite"])
	pk, err := e.st.Passkeys().GetByCredentialID(ctx, vecCredentialID(t))
	require.NoError(t, err)
	assert.Equal(t, core.PersonID(vecUserHandle), pk.PersonID)
	assert.Equal(t, appName, pk.Name, "named after the app by its AAGUID")

	// Later the app signs in with its key, as with any device link.
	other := e.app()
	opts = other.begin("/api/auth/login/begin", map[string]any{})
	require.NoError(t, json.Unmarshal(opts, &o))
	e.fixChallenge(o.Challenge, v.Assertion.Challenge)
	rec = other.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": v.Assertion.Credential,
		"session_transport": "header"})
	wantStatus(t, rec, http.StatusOK)
	require.NotNil(t, decodeAs[tokenBody](t, rec).Session)

	// No code, verifier or link token reached a log line or an audit entry.
	assertNoSecrets(t, e)
}

// assertNoSecrets checks that no secret the run saw, raw or as the hex of its sha256, is in a log line or an audit
// entry.
func assertNoSecrets(t *testing.T, e *env) {
	t.Helper()
	e.secretsMu.Lock()
	secrets := append([]string(nil), e.secrets...)
	e.secretsMu.Unlock()
	var lines []string
	for _, rec := range e.logs.Records() {
		lines = append(lines, fmt.Sprintf("%s %s %v", rec.Level, rec.Message, rec.Attrs))
	}
	audit := e.st.Audit().(fakeAudit).entries()
	for _, s := range secrets {
		hashed := hex.EncodeToString(hashToken(s))
		for _, line := range lines {
			require.NotContains(t, line, s)
			require.NotContains(t, line, hashed)
		}
		for _, a := range audit {
			require.NotContains(t, fmt.Sprintf("%+v", a), s)
		}
	}
}

func TestAppConnectApprove(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	_, challenge := e.pkce()

	// Signed out, or without the CSRF header or from another origin, nothing happens.
	wantError(t, e.browser().approveApp(challenge), http.StatusUnauthorized, "no_session")
	web.csrf = false
	wantError(t, web.approveApp(challenge), http.StatusForbidden, "forbidden")
	web.csrf, web.origin = true, "https://evil.example.com"
	wantError(t, web.approveApp(challenge), http.StatusForbidden, "forbidden")
	web.origin = testOrigin

	// A fresh registration counts as the step-up; five minutes later the passkey is asked again.
	web.approved(challenge)
	e.clock.Add(StepUpWindow)
	wantError(t, web.approveApp(challenge), http.StatusForbidden, "step_up_required")
	wantStatus(t, web.stepUp(phone), http.StatusOK)
	web.approved(challenge)

	// A malformed challenge is refused.
	for _, bad := range []string{"", "short", challenge + "A", challenge[:42] + "=", challenge[:42] + "+",
		strings.Repeat("A", 42) + "/"} {
		wantError(t, web.approveApp(bad), http.StatusBadRequest, "invalid")
	}
	wantError(t, web.do(http.MethodPost, "/api/me/app-connect", nil), http.StatusBadRequest, "invalid")

	// A native client's session is refused, step-up or not: the approval happens on the web page.
	app := e.app()
	app.loginApp(phone)
	wantError(t, app.approveApp(challenge), http.StatusBadRequest, "invalid")

	// At most 5 live grants per person (the first one above has expired with the step-up); an expired one makes
	// room. Another person has their own five.
	for range maxAppGrants - 1 {
		web.approved(challenge)
	}
	body := wantError(t, web.approveApp(challenge), http.StatusConflict, "conflict")
	assert.Contains(t, body.Message, "other connection")
	bella := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Bella",
		core.PersonID(admin.Person.ID))
	bella.approved(challenge)
	e.clock.Add(AppConnectTTL)
	wantStatus(t, web.stepUp(phone), http.StatusOK)
	web.approved(challenge)

	// The code is no link: neither /api/auth/token nor a registration takes it.
	code := web.approved(challenge).Code
	wantError(t, e.app().do(http.MethodPost, "/api/auth/token", map[string]string{"token": code}),
		http.StatusNotFound, "not_found")
	wantError(t, e.app().do(http.MethodPost, "/api/auth/register/begin", map[string]string{"token": code}),
		http.StatusNotFound, "not_found")
	assertNoSecrets(t, e)
}

func TestAppConnectExchange(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	alice := core.PersonID(admin.Person.ID)
	app := e.app()
	app.ip = "203.0.113.7"

	// A wrong verifier is refused and does not use the grant up.
	verifier, challenge := e.pkce()
	code := web.approved(challenge).Code
	other, _ := e.pkce()
	refused := wantError(t, app.exchangeApp(code, other), http.StatusNotFound, "not_found")
	notFound := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		wantStatus(t, rec, http.StatusNotFound)
		assert.Equal(t, refused, decodeAs[errBody](t, rec), "every refusal is the same answer: %s", what)
	}
	notFound(app.exchangeApp(code, challenge), "the challenge as the verifier")
	notFound(app.exchangeApp(code, ""), "no verifier")
	notFound(app.exchangeApp(code, verifier+"A"), "a malformed verifier")
	notFound(app.exchangeApp("", verifier), "no code")
	notFound(app.exchangeApp(newToken(), verifier), "an unknown code")
	assert.Nil(t, e.grantOf(code).UsedAt)
	assert.True(t, e.logged("auth: an app connect exchange was refused", "reason", "verifier"))
	link := app.exchanged(code, verifier)
	assert.NotNil(t, e.grantOf(code).UsedAt)
	// Approved from one address and exchanged from another: the audit entry shows both and says so.
	entry := e.lastAudit()
	assert.Equal(t, "auth.app-connect.exchange", entry.Action)
	assert.Equal(t, app.ip, entry.IP)
	assert.Equal(t, web.ip, entry.Detail["approved_from"])
	assert.Equal(t, "true", entry.Detail["address_changed"])

	// Used: refused the same way.
	notFound(app.exchangeApp(code, verifier), "a used code")

	// Expired.
	verifier, challenge = e.pkce()
	code = web.approved(challenge).Code
	e.clock.Add(AppConnectTTL)
	notFound(app.exchangeApp(code, verifier), "an expired code")

	// A device link is no code either.
	notFound(app.exchangeApp(link.Token, verifier), "a link token")

	// The person disabled, past their term, or removed.
	bella := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Bella", alice)
	bellaID := core.PersonID(decodeAs[meBody](t, bella.do(http.MethodGet, "/api/me", nil)).Person.ID)
	verifier, challenge = e.pkce()
	code = bella.approved(challenge).Code
	require.NoError(t, e.st.People().Disable(context.Background(), bellaID, e.clock.Now()))
	notFound(app.exchangeApp(code, verifier), "a disabled person")
	dana := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Dana", alice)
	danaID := core.PersonID(decodeAs[meBody](t, dana.do(http.MethodGet, "/api/me", nil)).Person.ID)
	verifier, challenge = e.pkce()
	code = dana.approved(challenge).Code
	end := e.clock.Now().Add(time.Minute)
	require.NoError(t, e.st.People().SetAccess(context.Background(), danaID, &end, nil))
	e.clock.Add(time.Minute)
	notFound(app.exchangeApp(code, verifier), "a term that ended")
	frank := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Frank", alice)
	frankID := core.PersonID(decodeAs[meBody](t, frank.do(http.MethodGet, "/api/me", nil)).Person.ID)
	verifier, challenge = e.pkce()
	code = frank.approved(challenge).Code
	require.NoError(t, e.st.People().Delete(context.Background(), frankID))
	notFound(app.exchangeApp(code, verifier), "a removed person")

	// Only a native client exchanges: a browser's headers are refused, and the CSRF header is needed.
	wantStatus(t, web.stepUp(phone), http.StatusOK)
	verifier, challenge = e.pkce()
	code = web.approved(challenge).Code
	for _, h := range [][2]string{{"Origin", testOrigin}, {"Sec-Fetch-Site", "same-origin"}, {"Sec-Fetch-Mode", "cors"}} {
		b := e.app()
		b.ip = app.ip
		b.header.Set(h[0], h[1])
		wantError(t, b.exchangeApp(code, verifier), http.StatusBadRequest, "invalid")
	}
	wantError(t, web.exchangeApp(code, verifier), http.StatusBadRequest, "invalid")
	b := e.app()
	b.ip, b.csrf = app.ip, false
	wantError(t, b.exchangeApp(code, verifier), http.StatusForbidden, "forbidden")
	assert.Nil(t, e.grantOf(code).UsedAt)

	// Links from exchanges do not count against the five pending device links, and those do not stop an exchange.
	for range maxDeviceLinks {
		rec := web.do(http.MethodPost, "/api/me/device-links", nil)
		wantStatus(t, rec, http.StatusCreated)
		e.secret(tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t="))
	}
	app.exchanged(code, verifier)
	assert.Len(t, decodeAs[[]linkBody](t, web.do(http.MethodGet, "/api/me/device-links", nil)), maxDeviceLinks)
	wantError(t, web.do(http.MethodPost, "/api/me/device-links", nil), http.StatusConflict, "conflict")

	// 20 exchanges a minute per client address.
	flood := e.app()
	flood.ip = "198.51.100.99"
	for range tokenPerAddress {
		notFound(flood.exchangeApp(newToken(), verifier), "flood")
	}
	wantError(t, flood.exchangeApp(newToken(), verifier), http.StatusTooManyRequests, "rate_limited")
	assertNoSecrets(t, e)
}

// Two exchanges of one code at once: one gets the link, the other the refusal; one device link is made.
func TestAppConnectExchangeOnce(t *testing.T) {
	e := newEnv(t, native)
	web, admin := e.superadmin(newDevice())
	verifier, challenge := e.pkce()
	code := web.approved(challenge).Code
	const n = 4
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		b := e.app()
		b.ip = fmt.Sprintf("203.0.113.%d", i+1)
		wg.Go(func() { codes[i] = b.exchangeApp(code, verifier).Code })
	}
	wg.Wait()
	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusNotFound, http.StatusNotFound, http.StatusNotFound}, codes)
	list, err := e.st.Invites().ListByAccount(context.Background(), core.AccountID(admin.Account.ID))
	require.NoError(t, err)
	links := 0
	for _, inv := range list {
		if inv.Kind == core.InviteDevice {
			links++
		}
	}
	assert.Equal(t, 1, links)
}

// A grant, and the link of an exchange, are withdrawn with the person's device links: "sign out on other devices",
// deleting a passkey, a recovery and reset-access.
func TestAppConnectWithdrawal(t *testing.T) {
	f := newRecoveryFamily(t)
	e := f.e
	app := e.app()
	type pending struct{ code, verifier string }
	approve := func(b *browser) pending {
		t.Helper()
		verifier, challenge := e.pkce()
		return pending{b.approved(challenge).Code, verifier}
	}
	dead := func(p pending, what string) {
		t.Helper()
		wantError(t, app.exchangeApp(p.code, p.verifier), http.StatusNotFound, "not_found")
		assert.NotNil(t, e.grantOf(p.code).RevokedAt, what)
	}
	linkDead := func(token, what string) {
		t.Helper()
		wantError(t, app.do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}),
			http.StatusNotFound, "not_found")
		stored, ok := e.st.Invites().(fakeInvites).get(hashToken(token))
		require.True(t, ok)
		assert.NotNil(t, stored.RevokedAt, what)
	}

	// Sign out on other devices: the grant and an exchanged link not yet redeemed.
	p := approve(f.dana)
	q := approve(f.dana)
	link := app.exchanged(q.code, q.verifier)
	wantStatus(t, f.dana.do(http.MethodPost, "/api/me/sessions/revoke", nil), http.StatusNoContent)
	dead(p, "sign out on other devices")
	linkDead(link.Token, "sign out on other devices")

	// Deleting a passkey.
	wantStatus(t, f.bella.addPasskey(newDevice(), "iPad"), http.StatusCreated)
	p = approve(f.bella)
	pks, err := e.st.Passkeys().ListByPerson(context.Background(), f.bellaID)
	require.NoError(t, err)
	require.Len(t, pks, 2)
	wantStatus(t, f.bella.do(http.MethodDelete, "/api/me/passkeys/"+pks[1].ID, nil), http.StatusNoContent)
	dead(p, "deleting a passkey")

	// A recovery of the person.
	p = approve(f.frank)
	token := f.recover(t, f.frankID, f.carlosID)
	wantStatus(t, e.browser().register(newDevice(), token, "", ""), http.StatusOK)
	dead(p, "a recovery")

	// reset-access, for the superadmin.
	p = approve(f.alice)
	_, err = e.command("reset-access")
	require.NoError(t, err)
	dead(p, "reset-access")

	// Another person's grant stays.
	p = approve(f.carlos)
	app.exchanged(p.code, p.verifier)
}

// Off, the routes do not exist and discovery does not mention it; on, it needs native sessions and device links.
func TestAppConnectOption(t *testing.T) {
	e := newEnv(t, native, func(o *Options) { o.AppConnect = false })
	web, _ := e.superadmin(newDevice())
	verifier, challenge := e.pkce()
	assert.Equal(t, http.StatusNotFound, web.approveApp(challenge).Code)
	assert.Equal(t, http.StatusNotFound, e.app().exchangeApp(newToken(), verifier).Code)
	assert.False(t, e.a.Discovery().AppConnect)
	raw, err := json.Marshal(e.a.Discovery())
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "app_connect")

	for _, change := range []func(*Options){
		func(o *Options) { o.AppConnect = true },
		func(o *Options) { o.AppConnect, o.NativeSessions = true, true },
		func(o *Options) { o.AppConnect, o.DeviceLinks = true, true },
	} {
		o := Options{Site: testSite, Brand: testBrand, Store: newFakeStore()}
		change(&o)
		_, err := New(o)
		require.ErrorContains(t, err, "AppConnect")
	}
	o := Options{Site: testSite, Brand: testBrand, Store: newFakeStore(), AppConnect: true, NativeSessions: true,
		DeviceLinks: true}
	a, err := New(o)
	require.NoError(t, err)
	assert.True(t, a.Discovery().AppConnect)
}
