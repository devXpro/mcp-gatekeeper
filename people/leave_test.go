package people_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/people"
	"github.com/devXpro/mcp-gatekeeper/people/actorname"
	"github.com/devXpro/mcp-gatekeeper/people/internal/memstore"
	"github.com/devXpro/mcp-gatekeeper/store"
)

func withSelfDelete(o *people.Options) { o.SelfDelete = true }

// selfDelete is GET /api/account's "self_delete" for token, "" when absent.
func selfDelete(t *testing.T, e *env, token string) string {
	t.Helper()
	w := e.do(http.MethodGet, "/api/account", nil, token)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	raw, ok := body["self_delete"]
	if !ok {
		return ""
	}
	var v string
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func confirm(name string) map[string]string { return map[string]string{"confirm": name} }

func TestDeleteMeMember(t *testing.T) {
	f := newFamily(t, withSelfDelete)
	e := f.e
	ctx := t.Context()
	e.grant(f.bella, core.AssistantClaude)
	tok := e.session(f.bella, true)
	other := e.session(f.bella, false) // another device of hers
	now := time.Now().UTC()
	for _, inv := range []core.Invite{
		{ID: "inv_device", Kind: core.InviteDevice, CreatedBy: f.bella.ID, PersonID: f.bella.ID},
		{ID: "inv_recovery", Kind: core.InviteRecovery, CreatedBy: f.alice.ID, PersonID: f.bella.ID},
		{ID: "inv_member", Kind: core.InviteMember, CreatedBy: f.alice.ID},
	} {
		inv.TokenHash, inv.AccountID, inv.Name, inv.CreatedAt, inv.ExpiresAt = hashToken(inv.ID), f.acc.ID, "Bella", now,
			now.Add(time.Hour)
		require.NoError(t, e.st.Invites().Create(ctx, inv))
	}
	assert.Equal(t, people.SelfDeleteAllowed, selfDelete(t, e, tok))

	w := e.do(http.MethodDelete, "/api/me", confirm("Bella"), tok)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	assert.Empty(t, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	cookie := w.Header().Get("Set-Cookie")
	assert.True(t, strings.HasPrefix(cookie, cookieName+"=;"), cookie)
	for _, attr := range []string{"Path=/", "Max-Age=0", "HttpOnly", "Secure", "SameSite=Strict"} {
		assert.Contains(t, cookie, attr)
	}

	_, err := e.st.People().Get(ctx, f.bella.ID)
	require.ErrorIs(t, err, core.ErrNotFound)
	sessions, err := e.st.Sessions().ListByPerson(ctx, f.bella.ID)
	require.NoError(t, err)
	assert.Empty(t, sessions, "every session of hers ended, this one too")
	assert.Equal(t, http.StatusUnauthorized, e.do(http.MethodGet, "/api/account", nil, tok).Code)
	assert.Equal(t, http.StatusUnauthorized, e.do(http.MethodGet, "/api/account", nil, other).Code)
	grants, err := e.st.OAuth().ListGrantsByAccount(ctx, f.acc.ID)
	require.NoError(t, err)
	assert.Empty(t, grants, "her connections went with her")
	invites, err := e.st.Invites().ListByAccount(ctx, f.acc.ID)
	require.NoError(t, err)
	require.Len(t, invites, 1, "her device link and the recovery link for her went with her")
	assert.Equal(t, "inv_member", invites[0].ID)

	// The account and everyone else stay.
	_, err = e.st.Accounts().Get(ctx, f.acc.ID)
	require.NoError(t, err)
	for _, p := range []core.Person{f.alice, f.dana, f.carl, f.fred} {
		_, err := e.st.People().Get(ctx, p.ID)
		require.NoError(t, err, p.Name)
	}
	assert.Empty(t, e.app.erasures(), "the account is not erased")

	// One audit entry in the account: she is the actor and the target, with her name and role.
	var leaves []core.AuditEntry
	for _, en := range e.st.AuditEntries() {
		if en.Action == people.ActionMemberLeave {
			leaves = append(leaves, en)
		}
	}
	require.Len(t, leaves, 1)
	en := leaves[0]
	assert.Equal(t, f.acc.ID, en.AccountID)
	assert.Equal(t, f.bella.ID, en.Actor)
	assert.Equal(t, string(f.bella.ID), en.Target)
	assert.Equal(t, "198.51.100.7", en.IP)
	assert.Equal(t, map[string]string{"role": "member", actorname.Key: "Bella"}, en.Detail)

	// The owner's log names her although she is gone.
	w = e.do(http.MethodGet, "/api/account/audit", nil, e.session(f.alice, false))
	require.Equal(t, http.StatusOK, w.Code)
	var log []struct {
		Action    string            `json:"action"`
		ActorName string            `json:"actor_name"`
		Detail    map[string]string `json:"detail"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &log))
	require.NotEmpty(t, log)
	assert.Equal(t, people.ActionMemberLeave, log[0].Action)
	assert.Equal(t, "Bella", log[0].ActorName)
	assert.Equal(t, map[string]string{"role": "member"}, log[0].Detail)
}

// A co-owner may leave while another owner remains; then the one left is the last owner.
func TestDeleteMeCoOwner(t *testing.T) {
	e := newEnv(t, withSelfDelete, withCoOwners)
	acc, alice := e.account("The Example Family", "Alice", false)
	dana := e.person(acc, "Dana", core.RoleOwner, false)
	aliceTok, danaTok := e.session(alice, true), e.session(dana, true)
	assert.Equal(t, people.SelfDeleteAllowed, selfDelete(t, e, aliceTok))
	assert.Equal(t, people.SelfDeleteAllowed, selfDelete(t, e, danaTok))

	w := e.do(http.MethodDelete, "/api/me", confirm("Dana"), danaTok)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	_, err := e.st.People().Get(t.Context(), dana.ID)
	require.ErrorIs(t, err, core.ErrNotFound)
	for _, en := range e.st.AuditEntries() {
		if en.Action == people.ActionMemberLeave {
			assert.Equal(t, "owner", en.Detail["role"])
		}
	}

	assert.Equal(t, people.SelfDeleteLastOwner, selfDelete(t, e, aliceTok))
	w = e.do(http.MethodDelete, "/api/me", confirm("Alice"), aliceTok)
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Equal(t, "last_owner", errCode(t, w))
}

// The last owner and the superadmin are refused with their codes, before step-up (a passkey would not help), and
// nothing changes. An owner whose only other owner is inactive is the last owner too.
func TestDeleteMeRefusals(t *testing.T) {
	e := newEnv(t, withSelfDelete)
	acc, alice := e.account("The Example Family", "Alice", false)
	_, root := e.account("Hub", "Root", true)
	other, carl := e.account("The Other Family", "Carl", false)
	ended := time.Now().Add(-time.Hour)
	gone := core.Person{ID: core.PersonID(core.NewID(core.PrefixPerson)), AccountID: other.ID, Name: "Gina",
		Role: core.RoleOwner, CreatedAt: e.at()}
	require.NoError(t, e.st.People().Create(t.Context(), gone))
	require.NoError(t, e.st.People().Disable(t.Context(), gone.ID, ended))

	cases := []struct {
		name string
		p    core.Person
		code string
	}{
		{"the last owner", alice, "last_owner"},
		{"the superadmin", root, "superadmin"},
		{"an owner whose other owner is disabled", carl, "last_owner"},
	}
	for _, tc := range cases {
		for _, stepUp := range []bool{false, true} {
			tok := e.session(tc.p, stepUp)
			assert.Equal(t, tc.code, selfDelete(t, e, tok), tc.name)
			w := e.do(http.MethodDelete, "/api/me", confirm(tc.p.Name), tok)
			assert.Equal(t, http.StatusConflict, w.Code, tc.name)
			assert.Equal(t, tc.code, errCode(t, w), tc.name)
			assert.Empty(t, w.Header().Get("Set-Cookie"))
			_, err := e.st.People().Get(t.Context(), tc.p.ID)
			require.NoError(t, err, tc.name)
		}
	}
	w := e.do(http.MethodDelete, "/api/me", confirm("Alice"), e.session(alice, true))
	assert.JSONEq(t, `{"error":"last_owner","message":"you are the last owner of the account: delete the account `+
		`instead"}`, w.Body.String())
	w = e.do(http.MethodDelete, "/api/me", confirm("Root"), e.session(root, true))
	assert.JSONEq(t, `{"error":"superadmin","message":"the superadmin cannot delete their own account here: the `+
		`operator manages it on the server"}`, w.Body.String())
	assert.NotContains(t, e.auditActions(acc.ID), people.ActionMemberLeave)

	// Service.Leave keeps the same rules for a caller without the route.
	require.ErrorIs(t, e.svc.Leave(t.Context(), acc.ID, alice.ID, "ip"), people.ErrLastOwner)
	require.ErrorIs(t, e.svc.Leave(t.Context(), root.AccountID, root.ID, "ip"), people.ErrSuperadminLeave)
	require.ErrorIs(t, e.svc.Leave(t.Context(), acc.ID, carl.ID, "ip"), core.ErrNotFound,
		"a person of another account")
}

// The guards: a session, the CSRF checks, a fresh step-up, and the person's own name, exactly.
func TestDeleteMeGuards(t *testing.T) {
	f := newFamily(t, withSelfDelete)
	e := f.e
	still := func() {
		t.Helper()
		_, err := e.st.People().Get(t.Context(), f.bella.ID)
		require.NoError(t, err)
	}

	w := e.do(http.MethodDelete, "/api/me", confirm("Bella"), "")
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, "no_session", errCode(t, w))

	w = e.do(http.MethodDelete, "/api/me", confirm("Bella"), e.session(f.bella, true), noCSRF)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "forbidden", errCode(t, w))

	w = e.do(http.MethodDelete, "/api/me", confirm("Bella"), e.session(f.bella, false))
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "step_up_required", errCode(t, w))
	still()

	tok := e.session(f.bella, true)
	for _, body := range []any{nil, map[string]string{}, confirm("bella"), confirm(" Bella"), confirm("Alice"),
		map[string]any{"confirm": 1}} {
		w = e.do(http.MethodDelete, "/api/me", body, tok)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%v", body)
		assert.Equal(t, "invalid", errCode(t, w), "%v", body)
		assert.Empty(t, w.Header().Get("Set-Cookie"))
	}
	still()
	assert.NotContains(t, e.auditActions(f.acc.ID), people.ActionMemberLeave)

	// The route takes no id: whatever the body names, only the viewer goes.
	w = e.do(http.MethodDelete, "/api/me", map[string]string{"confirm": "Bella", "id": string(f.fred.ID)}, tok)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	_, err := e.st.People().Get(t.Context(), f.fred.ID)
	require.NoError(t, err)
}

// A native client's session (Authorization: Session, core.SessionApp) gets no cookie header back.
func TestDeleteMeNativeSession(t *testing.T) {
	f := newFamily(t, withSelfDelete)
	e := f.e
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().UTC()
	require.NoError(t, e.st.Sessions().Create(t.Context(), core.Session{IDHash: hashToken(tok), PersonID: f.bella.ID,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(time.Minute),
		Kind: core.SessionApp}))

	w := e.do(http.MethodDelete, "/api/me", confirm("Bella"), tok)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	assert.Empty(t, w.Header().Get("Set-Cookie"))
	_, err := e.st.People().Get(t.Context(), f.bella.ID)
	require.ErrorIs(t, err, core.ErrNotFound)
}

// A session that ends while the request runs (a recovery, "sign out on other devices") deletes nothing: 401.
func TestDeleteMeEndedSession(t *testing.T) {
	f := newFamily(t, withSelfDelete, func(o *people.Options) { o.Sessions = endingSessions{fakeSessions{st: o.Store}} })
	e := f.e
	w := e.do(http.MethodDelete, "/api/me", confirm("Bella"), e.session(f.bella, true))
	assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	assert.Equal(t, "no_session", errCode(t, w))
	_, err := e.st.People().Get(t.Context(), f.bella.ID)
	require.NoError(t, err)
}

// Off (the zero Options): no route, and GET /api/account is byte for byte what it was; an application field named
// "self_delete" passes as before. On, the field follows the members and the application may not take its name.
func TestSelfDeleteOff(t *testing.T) {
	f := newFamily(t)
	e := f.e
	tok := e.session(f.bella, true)
	w := e.do(http.MethodDelete, "/api/me", confirm("Bella"), tok)
	assert.Equal(t, http.StatusNotFound, w.Code)
	_, err := e.st.People().Get(t.Context(), f.bella.ID)
	require.NoError(t, err)
	assert.Empty(t, selfDelete(t, e, tok))

	// The same store and session through a service with the option on: the same bytes plus the one field.
	off := e.do(http.MethodGet, "/api/account", nil, tok).Body.String()
	on := newEnvOn(t, e, withSelfDelete)
	withField := on.do(http.MethodGet, "/api/account", nil, tok).Body.String()
	assert.Equal(t, off, strings.Replace(withField, `,"self_delete":"allowed"`, "", 1))
	assert.Contains(t, withField, `"invites":[],"self_delete":"allowed","modules":`)

	e.app.fields = map[string]any{"self_delete": "the application's"}
	w = e.do(http.MethodGet, "/api/account", nil, tok)
	require.Equal(t, http.StatusOK, w.Code, "off, the name is free as in v0.9.0")
	assert.Equal(t, "the application's", selfDelete(t, e, tok))
	w = on.do(http.MethodGet, "/api/account", nil, tok)
	assert.Equal(t, http.StatusInternalServerError, w.Code, "on, it is this package's")
}

// newEnvOn is a second service over e's store, sessions and application, with edit applied.
func newEnvOn(t *testing.T, e *env, edit ...func(*people.Options)) *env {
	t.Helper()
	o := people.Options{Site: coreSite(), Brand: brand, Sessions: fakeSessions{st: e.st}, Store: e.st,
		Inviter: fakeInviter{st: e.st}, Revoker: e.rev, NormalizeName: normalizeName, Eraser: e.app, Fields: e.app,
		Summaries: e.app, Connections: e.app, Recovery: fakeRecovery{st: e.st}}
	for _, f := range edit {
		f(&o)
	}
	svc, err := people.New(o)
	require.NoError(t, err)
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return &env{t: t, st: e.st, app: e.app, rev: e.rev, svc: svc, mux: mux, logs: e.logs}
}

// deleteRecorder is the person store of an application that learns of every person deleted in the delete's own
// transaction (a multi-module hub queues the person's erase there).
type deleteRecorder struct {
	store.PersonStore
	st      store.Store
	mu      *sync.Mutex
	deleted *[]core.PersonID
}

func (d deleteRecorder) Delete(ctx context.Context, id core.PersonID) error {
	return d.st.Tx(ctx, func(ctx context.Context) error {
		if err := d.PersonStore.Delete(ctx, id); err != nil {
			return err
		}
		d.mu.Lock()
		*d.deleted = append(*d.deleted, id)
		d.mu.Unlock()
		return nil
	})
}

type recordingStore struct {
	*memstore.Store
	mu      *sync.Mutex
	deleted *[]core.PersonID
}

func (r recordingStore) People() store.PersonStore {
	return deleteRecorder{PersonStore: r.Store.People(), st: r.Store, mu: r.mu, deleted: r.deleted}
}

// The application's person store hears of a self-deletion exactly as of an owner's removal: through
// PersonStore.Delete of the store it gave the service. A failing delete rolls everything back, the audit entry too.
func TestDeleteMeGoesThroughTheApplicationsStore(t *testing.T) {
	var deleted []core.PersonID
	var mem *memstore.Store
	f := newFamily(t, withSelfDelete, func(o *people.Options) {
		mem = o.Store.(*memstore.Store)
		o.Store = recordingStore{Store: mem, mu: &sync.Mutex{}, deleted: &deleted}
	})
	e := f.e

	mem.Fail("People.Delete", errors.New("disk on fire"))
	w := e.do(http.MethodDelete, "/api/me", confirm("Bella"), e.session(f.bella, true))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, "internal", errCode(t, w))
	assert.NotContains(t, w.Body.String(), "fire")
	assert.NotContains(t, e.auditActions(f.acc.ID), people.ActionMemberLeave)
	_, err := e.st.People().Get(t.Context(), f.bella.ID)
	require.NoError(t, err)

	mem.Fail("People.Delete", nil)
	w = e.do(http.MethodDelete, "/api/me", confirm("Bella"), e.session(f.bella, true))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	require.NoError(t, e.svc.RemoveMember(t.Context(), f.acc.ID, f.dana.ID, f.alice.ID, "ip"))
	assert.Equal(t, []core.PersonID{f.bella.ID, f.dana.ID}, deleted, "the same path as a removal")
}

// Two owners leaving at once: exactly one goes, the other is the last owner (Leave locks the other owners).
func TestDeleteMeTwoOwnersAtOnce(t *testing.T) {
	for range 20 {
		e := newEnv(t, withSelfDelete, withCoOwners)
		acc, alice := e.account("The Example Family", "Alice", false)
		dana := e.person(acc, "Dana", core.RoleOwner, false)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, p := range []core.Person{alice, dana} {
			wg.Go(func() { errs[i] = e.svc.Leave(t.Context(), acc.ID, p.ID, "ip") })
		}
		wg.Wait()
		left := 0
		for _, err := range errs {
			if err == nil {
				left++
				continue
			}
			require.ErrorIs(t, err, people.ErrLastOwner)
		}
		assert.Equal(t, 1, left)
		members, err := e.st.People().ListByAccount(t.Context(), acc.ID)
		require.NoError(t, err)
		require.Len(t, members, 1)
		assert.Equal(t, core.RoleOwner, members[0].Role)
	}
}
