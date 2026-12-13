package people_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/auth"
	"github.com/devXpro/mcp-gatekeeper/people"
)

// The names an application wires in are auth.NormalizeName: a name with nothing visible in it is refused on every
// path of this package that takes one, with the usual 400 invalid.
func TestInvisibleNamesAreRefused(t *testing.T) {
	e := newEnv(t, func(o *people.Options) { o.NormalizeName = auth.NormalizeName })
	acc, owner := e.account("Alpha", "Owner", false)
	_, root := e.account("Admins", "Root", true)
	ownerTok, rootTok := e.session(owner, true), e.session(root, true)
	ctx := t.Context()

	invisible := []string{"\u200b", "\u2060\u200f", "\u3164", "\ufe0f", "\U000e0041", "\u00a0\u2003", "\u0301"}
	for _, name := range invisible {
		// Package API.
		_, err := e.svc.CreateInvite(ctx, acc.ID, name, owner.ID, "ip")
		require.ErrorIs(t, err, people.ErrInvalidName, "%+q", name)
		_, _, err = e.svc.CreateAccount(ctx, name, "Dana", root.ID, "ip")
		require.ErrorIs(t, err, people.ErrInvalidName, "the account name %+q", name)
		_, _, err = e.svc.CreateAccount(ctx, "Beta", name, root.ID, "ip")
		require.ErrorIs(t, err, people.ErrInvalidName, "the owner name %+q", name)

		// HTTP: the invite of an owner, the account and the owner of a new account.
		w := e.do(http.MethodPost, "/api/account/invites", map[string]string{"name": name}, ownerTok)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%+q", name)
		assert.Equal(t, "invalid", errCode(t, w))
		w = e.do(http.MethodPost, "/api/admin/accounts", map[string]string{"name": name, "owner_name": "Dana"}, rootTok)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%+q", name)
		assert.Equal(t, "invalid", errCode(t, w))
		w = e.do(http.MethodPost, "/api/admin/accounts", map[string]string{"name": "Beta", "owner_name": name}, rootTok)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%+q", name)
		assert.Equal(t, "invalid", errCode(t, w))
	}

	w := e.do(http.MethodPost, "/api/account/invites", map[string]string{"name": "\u200b"}, ownerTok)
	assert.Contains(t, w.Body.String(), "it must contain at least one visible character")

	// Nothing was made by the refusals, and a visible name goes through (an emoji is one).
	invs, err := e.svc.Invites(ctx, acc.ID)
	require.NoError(t, err)
	assert.Empty(t, invs)
	_, err = e.svc.CreateInvite(ctx, acc.ID, "\U0001F3E0", owner.ID, "ip")
	require.NoError(t, err)
}
