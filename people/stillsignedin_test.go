package people_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/people"
)

// TestEndedSessionMakesNoLinks: a request whose session ends after the middleware let it in (a recovery of the
// viewer, "sign out on other devices") makes no invite, account or recovery link: the transaction checks the session
// again (core.SessionChecker) and answers 401 no_session.
func TestEndedSessionMakesNoLinks(t *testing.T) {
	f := newFamily(t, func(o *people.Options) { o.Sessions = endingSessions{fakeSessions{st: o.Store}} })
	e := f.e
	ctx := t.Context()

	w := e.do(http.MethodPost, "/api/account/invites", map[string]string{"name": "Erin"}, e.session(f.alice, true))
	assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	assert.Equal(t, "no_session", errCode(t, w))
	w = e.do(http.MethodPost, "/api/account/members/"+string(f.bella.ID)+"/recovery", nil, e.session(f.dana, true))
	assert.Equal(t, "no_session", errCode(t, w))
	w = e.do(http.MethodPost, "/api/admin/accounts", map[string]string{"name": "New", "owner_name": "Gina"},
		e.session(f.alice, true))
	assert.Equal(t, "no_session", errCode(t, w))

	for _, acc := range []core.AccountID{f.acc.ID, f.other.ID} {
		list, err := e.st.Invites().ListByAccount(ctx, acc)
		require.NoError(t, err)
		assert.Empty(t, list, "no link of any kind")
	}
	accounts, err := e.st.Accounts().List(ctx)
	require.NoError(t, err)
	assert.Len(t, accounts, 2, "no account made")
	for _, entry := range e.st.AuditEntries() {
		assert.NotContains(t, []string{people.ActionInviteCreate, people.ActionRecoveryCreate, people.ActionCreate},
			entry.Action)
	}
}

// TestRevokeRecoveryWithdrawsEveryLiveLink: two live recovery links for one person (left by a race on another store,
// or an older release) are both withdrawn by one DELETE, each audited.
func TestRevokeRecoveryWithdrawsEveryLiveLink(t *testing.T) {
	f := newFamily(t)
	e := f.e
	ctx := t.Context()
	now := time.Now().UTC()
	for i, by := range []core.Person{f.alice, f.dana} {
		id := core.NewID(core.PrefixInvite)
		require.NoError(t, e.st.Invites().Create(ctx, core.Invite{ID: id, TokenHash: hashToken(id),
			Kind: core.InviteRecovery, AccountID: f.acc.ID, Name: "Bella", CreatedBy: by.ID, PersonID: f.bella.ID,
			CreatedAt: now.Add(time.Duration(i) * time.Second), ExpiresAt: now.Add(inviteTTL)}))
	}

	w := e.do(http.MethodDelete, "/api/account/members/"+string(f.bella.ID)+"/recovery", nil, e.session(f.alice, false))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	list, err := e.st.Invites().ListByAccount(ctx, f.acc.ID)
	require.NoError(t, err)
	assert.Empty(t, list, "both links withdrawn")
	revoked := 0
	for _, entry := range e.st.AuditEntries() {
		if entry.Action == people.ActionRecoveryRevoke {
			revoked++
		}
	}
	assert.Equal(t, 2, revoked)
	w = e.do(http.MethodDelete, "/api/account/members/"+string(f.bella.ID)+"/recovery", nil, e.session(f.alice, false))
	assert.Equal(t, http.StatusNotFound, w.Code)
}
