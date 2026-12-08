package people_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/people"
	"github.com/devXpro/mcp-gatekeeper/store"
)

// fakeRecovery is package auth's IssueRecovery as far as people needs it: the chain checked again with what the
// transaction reads, the older live link withdrawn, a new one stored.
type fakeRecovery struct{ st store.Store }

func (f fakeRecovery) IssueRecovery(ctx context.Context, target, by core.PersonID) (people.IssuedInvite, error) {
	var out people.IssuedInvite
	err := f.st.Tx(ctx, func(ctx context.Context) error {
		now := time.Now().UTC()
		t, err := f.st.People().Get(ctx, target)
		if err != nil {
			return err
		}
		issuer, err := f.st.People().Get(ctx, by)
		if err != nil {
			return err
		}
		if !core.MayRecover(issuer, t, now) {
			return fmt.Errorf("auth: the recovery chain does not allow this: %w", core.ErrForbidden)
		}
		live, err := f.st.Invites().ListByAccount(ctx, t.AccountID)
		if err != nil {
			return err
		}
		for _, l := range live {
			if l.Kind == core.InviteRecovery && l.PersonID == t.ID {
				if err := f.st.Invites().Revoke(ctx, l.ID, now); err != nil {
					return err
				}
			}
		}
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		token := base64.RawURLEncoding.EncodeToString(b)
		inv := core.Invite{ID: core.NewID(core.PrefixInvite), TokenHash: hashToken(token), Kind: core.InviteRecovery,
			AccountID: t.AccountID, Name: t.Name, CreatedBy: issuer.ID, PersonID: t.ID, CreatedAt: now,
			ExpiresAt: now.Add(inviteTTL)}
		if err := f.st.Invites().Create(ctx, inv); err != nil {
			return err
		}
		out = people.IssuedInvite{ID: inv.ID, URL: publicURL + "/join#t=" + token, ExpiresAt: inv.ExpiresAt}
		return nil
	})
	return out, err
}

// family is Alice (superadmin owner), Dana (co-owner), Bella (member) of one account, Carlos (owner) and Frank
// (member) of another.
type family struct {
	e                              *env
	acc, other                     core.Account
	alice, dana, bella, carl, fred core.Person
}

func newFamily(t *testing.T, edit ...func(*people.Options)) *family {
	f := &family{}
	f.e = newEnv(t, append([]func(*people.Options){func(o *people.Options) { o.Recovery = fakeRecovery{st: o.Store} }},
		edit...)...)
	f.acc, f.alice = f.e.account("The Example Family", "Alice", true)
	f.dana = f.e.person(f.acc, "Dana", core.RoleOwner, false)
	f.bella = f.e.person(f.acc, "Bella", core.RoleMember, false)
	f.other, f.carl = f.e.account("The Carlos Family", "Carlos", false)
	f.fred = f.e.person(f.other, "Frank", core.RoleMember, false)
	return f
}

type issuedBody struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
	Person    struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"person"`
}

func TestRecoveryRoutes(t *testing.T) {
	f := newFamily(t)
	e := f.e
	dana := e.session(f.dana, true)

	// An owner restores a member: 201 with the link, audited in the account without the URL.
	w := e.do(http.MethodPost, "/api/account/members/"+string(f.bella.ID)+"/recovery", nil, dana)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	got := decodeJSON[issuedBody](t, w)
	assert.Contains(t, got.URL, publicURL+"/join#t=")
	assert.Equal(t, string(f.bella.ID), got.Person.ID)
	assert.Equal(t, "Bella", got.Person.Name)
	entries := e.st.AuditEntries()
	last := entries[len(entries)-1]
	assert.Equal(t, people.ActionRecoveryCreate, last.Action)
	assert.Equal(t, f.acc.ID, last.AccountID)
	assert.Equal(t, f.dana.ID, last.Actor)
	assert.Equal(t, string(f.bella.ID), last.Target)
	assert.Equal(t, got.ID, last.Detail["invite"])
	assert.NotContains(t, fmt.Sprint(last), got.URL[len(publicURL+"/join#t="):])

	// It needs a step-up, the owner's role, and a person of the account.
	assert.Equal(t, "step_up_required", errCode(t, e.do(http.MethodPost,
		"/api/account/members/"+string(f.bella.ID)+"/recovery", nil, e.session(f.dana, false))))
	assert.Equal(t, "forbidden", errCode(t, e.do(http.MethodPost,
		"/api/account/members/"+string(f.dana.ID)+"/recovery", nil, e.session(f.bella, true))))
	w = e.do(http.MethodPost, "/api/account/members/"+string(f.fred.ID)+"/recovery", nil, dana)
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, "not_found", errCode(t, w))

	// The chain refuses yourself and the superadmin with its own code.
	for _, target := range []core.Person{f.dana, f.alice} {
		w := e.do(http.MethodPost, "/api/account/members/"+string(target.ID)+"/recovery", nil, dana)
		assert.Equal(t, http.StatusForbidden, w.Code, target.Name)
		assert.Equal(t, people.CodeRecoveryRefused, errCode(t, w), target.Name)
	}
	require.NoError(t, e.st.People().Disable(t.Context(), f.bella.ID, time.Now()))
	w = e.do(http.MethodPost, "/api/account/members/"+string(f.bella.ID)+"/recovery", nil, dana)
	assert.Equal(t, people.CodeRecoveryRefused, errCode(t, w), "an inactive person")

	// The superadmin restores an owner of another account on the admin route; anyone else there is not found.
	alice := e.session(f.alice, true)
	w = e.do(http.MethodPost, "/api/admin/owners/"+string(f.carl.ID)+"/recovery", map[string]any{}, alice)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	entries = e.st.AuditEntries()
	assert.Equal(t, f.other.ID, entries[len(entries)-1].AccountID, "audited in the person's account")
	assert.Equal(t, "not_found", errCode(t, e.do(http.MethodPost, "/api/admin/owners/"+string(f.fred.ID)+"/recovery", nil,
		alice)))
	assert.Equal(t, "not_found", errCode(t, e.do(http.MethodPost, "/api/admin/owners/per_nobody/recovery", nil, alice)))
	assert.Equal(t, people.CodeRecoveryRefused, errCode(t, e.do(http.MethodPost,
		"/api/admin/owners/"+string(f.alice.ID)+"/recovery", nil, alice)))
	assert.Equal(t, "forbidden", errCode(t, e.do(http.MethodPost, "/api/admin/owners/"+string(f.carl.ID)+"/recovery", nil,
		dana)), "the superadmin's route")

	// Withdrawing: whoever may recover the person, or made the link; 404 without a live link.
	w = e.do(http.MethodDelete, "/api/admin/owners/"+string(f.carl.ID)+"/recovery", nil, e.session(f.alice, false))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	assert.Equal(t, people.ActionRecoveryRevoke, e.st.AuditEntries()[len(e.st.AuditEntries())-1].Action)
	assert.Equal(t, "not_found", errCode(t, e.do(http.MethodDelete, "/api/admin/owners/"+string(f.carl.ID)+"/recovery",
		nil, alice)))
	w = e.do(http.MethodPost, "/api/account/members/"+string(f.dana.ID)+"/recovery", nil, alice)
	require.Equal(t, http.StatusCreated, w.Code)
	// Dana cannot withdraw her own recovery link: she did not make it and may not recover herself.
	assert.Equal(t, people.CodeRecoveryRefused, errCode(t, e.do(http.MethodDelete,
		"/api/account/members/"+string(f.dana.ID)+"/recovery", nil, dana)))
	assert.Equal(t, http.StatusNoContent, e.do(http.MethodDelete,
		"/api/account/members/"+string(f.dana.ID)+"/recovery", nil, alice).Code)

	// The account's invite route does not reach recovery links.
	w = e.do(http.MethodPost, "/api/account/members/"+string(f.dana.ID)+"/recovery", nil, alice)
	require.Equal(t, http.StatusCreated, w.Code)
	id := decodeJSON[issuedBody](t, w).ID
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodDelete, "/api/account/invites/"+id, nil, alice).Code)
}

func TestRecoveryRowsShowWhatTheViewerMayRecover(t *testing.T) {
	f := newFamily(t)
	e := f.e
	alice, dana := e.session(f.alice, true), e.session(f.dana, true)
	require.Equal(t, http.StatusCreated, e.do(http.MethodPost, "/api/account/members/"+string(f.bella.ID)+"/recovery",
		nil, dana).Code)

	rows := func(token string) map[string]map[string]any {
		acc := decodeJSON[struct {
			Members []map[string]any `json:"members"`
		}](t, e.do(http.MethodGet, "/api/account", nil, token))
		out := map[string]map[string]any{}
		for _, m := range acc.Members {
			out[m["id"].(string)] = m
		}
		return out
	}

	// Dana sees the key on the rows she may recover (Bella, with the link), not on herself or the superadmin.
	byDana := rows(dana)
	require.Contains(t, byDana[string(f.bella.ID)], "recovery")
	link := byDana[string(f.bella.ID)]["recovery"].(map[string]any)
	assert.Equal(t, map[string]any{"id": string(f.dana.ID), "name": "Dana"}, link["created_by"])
	assert.NotEmpty(t, link["id"])
	assert.NotEmpty(t, link["expires_at"])
	assert.NotContains(t, byDana[string(f.dana.ID)], "recovery", "not yourself")
	assert.NotContains(t, byDana[string(f.alice.ID)], "recovery", "not the superadmin")

	// Alice may recover Dana (no link: null) and Bella (Dana's link).
	byAlice := rows(alice)
	assert.Contains(t, byAlice[string(f.dana.ID)], "recovery")
	assert.Nil(t, byAlice[string(f.dana.ID)]["recovery"])
	assert.NotNil(t, byAlice[string(f.bella.ID)]["recovery"])
	assert.NotContains(t, byAlice[string(f.alice.ID)], "recovery")

	// A member sees no key at all.
	for _, r := range rows(e.session(f.bella, false)) {
		assert.NotContains(t, r, "recovery")
	}

	// A link whose issuer may no longer recover the person is not listed.
	require.NoError(t, e.st.People().Disable(t.Context(), f.dana.ID, time.Now()))
	assert.Nil(t, rows(alice)[string(f.bella.ID)]["recovery"])

	// The superadmin's accounts: every account's owners who are not superadmins, with the key when Alice may recover
	// them.
	w := e.do(http.MethodPost, "/api/admin/owners/"+string(f.carl.ID)+"/recovery", nil, alice)
	require.Equal(t, http.StatusCreated, w.Code)
	accounts := decodeJSON[[]map[string]any](t, e.do(http.MethodGet, "/api/admin/accounts", nil, alice))
	require.Len(t, accounts, 2)
	owners0 := accounts[0]["owners"].([]any)
	require.Len(t, owners0, 1, "the superadmin is not listed")
	assert.Equal(t, "Dana", owners0[0].(map[string]any)["name"])
	assert.NotContains(t, owners0[0], "recovery", "Dana is disabled now: Alice may not recover her")
	owners1 := accounts[1]["owners"].([]any)
	require.Len(t, owners1, 1)
	carl := owners1[0].(map[string]any)
	assert.Equal(t, string(f.carl.ID), carl["id"])
	require.Contains(t, carl, "recovery")
	assert.Equal(t, string(f.alice.ID), carl["recovery"].(map[string]any)["created_by"].(map[string]any)["id"])
	assert.EqualValues(t, 2, accounts[1]["members"])
	assert.EqualValues(t, 0, accounts[1]["modules"], "the application's fields stay")
}

func TestNoRecoveryWithoutTheOption(t *testing.T) {
	e := newEnv(t)
	acc, alice := e.account("The Example Family", "Alice", true)
	bella := e.person(acc, "Bella", core.RoleMember, false)
	token := e.session(alice, true)
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodPost, "/api/account/members/"+string(bella.ID)+"/recovery", nil,
		token).Code)
	assert.NotContains(t, e.do(http.MethodGet, "/api/account", nil, token).Body.String(), "recovery")
	assert.NotContains(t, e.do(http.MethodGet, "/api/admin/accounts", nil, token).Body.String(), "owners")
}

// With recovery on, "owners" is one of this package's keys: an application's SummaryFields may not use it.
func TestOwnersIsReserved(t *testing.T) {
	f := newFamily(t, func(o *people.Options) { o.Summaries = ownersSummary{} })
	w := f.e.do(http.MethodGet, "/api/admin/accounts", nil, f.e.session(f.alice, false))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

type ownersSummary struct{}

func (ownersSummary) SummaryFields(context.Context, core.AccountID) (map[string]any, error) {
	return map[string]any{"owners": 1}, nil
}
