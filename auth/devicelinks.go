package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/devXpro/mcp-gatekeeper/adminsock"
	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
)

// maxDeviceLinks is how many device links one person may have pending.
const maxDeviceLinks = 5

var (
	errTooManyDeviceLinks = &apiError{status: http.StatusConflict, code: httpsec.CodeConflict,
		message: "withdraw a pending device link first: at most 5 may wait", cause: core.ErrConflict}
	errDeviceLinkNotFound = &apiError{status: http.StatusNotFound, code: httpsec.CodeNotFound,
		message: "no such device link", cause: core.ErrNotFound}
)

// pendingDeviceLinks are the live device links person p made in account acc (ctx may carry a transaction): what the
// person lists, withdraws and is limited to five of. The links of app connect exchanges are not among them: they live
// 10 minutes, and the app that holds one redeems it at once.
func (a *Auth) pendingDeviceLinks(ctx context.Context, acc core.AccountID, p core.PersonID,
	now time.Time) ([]core.Invite, error) {
	list, err := a.st.Invites().ListByAccount(ctx, acc)
	if err != nil {
		return nil, fmt.Errorf("auth: list the links: %w", err)
	}
	return slices.DeleteFunc(list, func(inv core.Invite) bool {
		return inv.Kind != core.InviteDevice || inv.PersonID != p || inv.CreatedBy != p || inv.AppGrant != "" ||
			!inv.ExpiresAt.After(now)
	}), nil
}

// withdrawDeviceLinks withdraws every live device link of person p in account acc, the operator's and app connect's
// included, and every live app connect grant of p, inside the caller's transaction (ctx): the remedies of a stolen
// session or device (rotateIn) end them with the sessions.
func (a *Auth) withdrawDeviceLinks(ctx context.Context, acc core.AccountID, p core.PersonID, now time.Time) error {
	list, err := a.st.Invites().ListByAccount(ctx, acc)
	if err != nil {
		return fmt.Errorf("auth: list the links: %w", err)
	}
	for _, inv := range list {
		if (inv.Kind == core.InviteDevice || inv.Kind == core.InviteAppConnect) && inv.PersonID == p &&
			inv.ExpiresAt.After(now) {
			if err := a.st.Invites().Revoke(ctx, inv.ID, now); err != nil {
				return fmt.Errorf("auth: withdraw a device link: %w", err)
			}
		}
	}
	return nil
}

// storeDeviceLink stores a device link of person p with token that lives ttl, inside the caller's transaction (ctx).
// grant is the id of the app connect grant whose exchange makes it, "" otherwise.
func (a *Auth) storeDeviceLink(ctx context.Context, p core.Person, token string, now time.Time, ttl time.Duration,
	grant string) (IssuedInvite, error) {
	inv := core.Invite{ID: core.NewID(core.PrefixInvite), TokenHash: hashToken(token), Kind: core.InviteDevice,
		AccountID: p.AccountID, Name: p.Name, CreatedBy: p.ID, PersonID: p.ID, CreatedAt: now,
		ExpiresAt: now.Add(ttl), AppGrant: grant}
	if err := a.st.Invites().Create(ctx, inv); err != nil {
		return IssuedInvite{}, fmt.Errorf("auth: store a device link: %w", err)
	}
	return IssuedInvite{ID: inv.ID, URL: a.site.PublicURL + "/join#t=" + token, ExpiresAt: inv.ExpiresAt}, nil
}

type createdLinkJSON struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
}

// createDeviceLink is POST /api/me/device-links (step-up): a one-time link that adds a passkey of another device to
// the signed-in person, 24 hours, at most 5 pending. 201 with the URL, which is answered once and never stored,
// logged or audited. The transaction checks the session again (StillSignedIn: a recovery that committed meanwhile
// wins) and locks the person before it counts, so two requests at once cannot both take the fifth place.
func (a *Auth) createDeviceLink(w http.ResponseWriter, r *http.Request) {
	if err := decode(w, r, &struct{}{}); err != nil {
		a.fail(w, r, err)
		return
	}
	v := viewerOf(r)
	now := a.now()
	var link IssuedInvite
	err := a.st.Tx(r.Context(), func(ctx context.Context) error {
		if err := a.StillSignedIn(ctx, v); err != nil {
			return err
		}
		if err := a.st.People().Lock(ctx, v.Person.ID); err != nil {
			return fmt.Errorf("auth: lock the person: %w", err)
		}
		pending, err := a.pendingDeviceLinks(ctx, v.Account.ID, v.Person.ID, now)
		if err != nil {
			return err
		}
		if len(pending) >= maxDeviceLinks {
			return errTooManyDeviceLinks
		}
		link, err = a.storeDeviceLink(ctx, v.Person, newToken(), now, InviteTTL, "")
		return err
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r.Context(), core.AuditEntry{At: now, AccountID: v.Account.ID, Actor: v.Person.ID,
		Action: "auth.device-link.create", Target: link.ID, IP: a.clientIP(r)})
	writeJSON(w, http.StatusCreated, createdLinkJSON{ID: link.ID, URL: link.URL, ExpiresAt: rfc3339(link.ExpiresAt)})
}

type deviceLinkJSON struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

// listDeviceLinks is GET /api/me/device-links: the signed-in person's pending device links, oldest first.
func (a *Auth) listDeviceLinks(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r)
	pending, err := a.pendingDeviceLinks(r.Context(), v.Account.ID, v.Person.ID, a.now())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := make([]deviceLinkJSON, 0, len(pending))
	for _, inv := range pending {
		out = append(out, deviceLinkJSON{ID: inv.ID, CreatedAt: rfc3339(inv.CreatedAt), ExpiresAt: rfc3339(inv.ExpiresAt)})
	}
	writeJSON(w, http.StatusOK, out)
}

// revokeDeviceLink is DELETE /api/me/device-links/{id}: withdraws one of the person's pending device links; an unknown,
// used, expired or someone else's link is 404.
func (a *Auth) revokeDeviceLink(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r)
	now := a.now()
	id := r.PathValue("id")
	err := a.st.Tx(r.Context(), func(ctx context.Context) error {
		pending, err := a.pendingDeviceLinks(ctx, v.Account.ID, v.Person.ID, now)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(pending, func(inv core.Invite) bool { return inv.ID == id }) {
			return errDeviceLinkNotFound
		}
		return a.st.Invites().Revoke(ctx, id, now)
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r.Context(), core.AuditEntry{At: now, AccountID: v.Account.ID, Actor: v.Person.ID,
		Action: "auth.device-link.revoke", Target: id, IP: a.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// cmdIssueLink is the admin command "issue-link device <person-id>" (Options.OperatorLinks): a device link for that
// person (active, a superadmin included) with the token on standard input, one line of 43 base64url characters, or
// a random one when the input is empty. It is stored like a device link the person made, so redemption, the list,
// withdrawal and reset-access treat it the same way; a token already stored is a conflict. The URL and the end time
// go to the operator only; the audit entry admin.issue-link never holds the token.
func (a *Auth) cmdIssueLink(ctx context.Context, inv adminsock.Invocation) error {
	if len(inv.Args) != 2 || inv.Args[0] != string(core.InviteDevice) || inv.Args[1] == "" {
		return fmt.Errorf("%w: issue-link device <person-id>", adminsock.ErrUsage)
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(inv.Stdin), "\n"), "\r")
	switch {
	case token == "":
		token = newToken()
	case !wellFormedToken(token):
		return fmt.Errorf("%w: the token on standard input must be one line of 43 base64url characters (32 bytes)",
			adminsock.ErrUsage)
	}
	id := core.PersonID(inv.Args[1])
	now := a.now()
	var link IssuedInvite
	err := a.st.Tx(ctx, func(ctx context.Context) error {
		p, err := a.st.People().Get(ctx, id)
		if errors.Is(err, core.ErrNotFound) || err == nil && !p.Active(now) {
			return fmt.Errorf("auth: no active person %s: %w", id, core.ErrNotFound)
		}
		if err != nil {
			return err
		}
		// The token hash is unique in the store: a token issued before is a conflict.
		link, err = a.storeDeviceLink(ctx, p, token, now, InviteTTL, "")
		return err
	})
	if err != nil {
		return err
	}
	detail, attrs := peerDetail(inv.Peer)
	detail["kind"], detail["person"], detail["expires_at"] = string(core.InviteDevice), string(id), rfc3339(link.ExpiresAt)
	a.audit(ctx, core.AuditEntry{At: now, Action: "admin.issue-link", Target: link.ID, Detail: detail})
	a.log.Info("auth: a device link was issued on the admin socket",
		append([]any{slog.String("person", string(id)), slog.Time("expires", link.ExpiresAt)}, attrs...)...)
	_, err = fmt.Fprintf(inv.Out, "The device link works once, until %s (%s):\n\n  %s\n\n"+
		"Whoever opens it first adds a passkey to this person.\n", rfc3339(link.ExpiresAt), InviteTTL, link.URL)
	return err
}
