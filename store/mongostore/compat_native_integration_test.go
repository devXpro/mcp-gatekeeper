//go:build integration

package mongostore_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// The documents of v0.5.0's new kinds, as this adapter writes them: an app's session (kind "app") and a device link
// and a recovery link (person_id). testdata/compat/native.*.json pin them, so a later release reads what v0.5.0
// wrote and keeps writing the same bytes; a browser's session and the older invites keep v0.4.3's documents
// (TestCompatWrite).

func nativeFixtures() ([]core.Session, []core.Invite) {
	return []core.Session{
			{IDHash: []byte("sess-app"), PersonID: "per_owner", CreatedAt: t0, LastSeenAt: t0.Add(time.Minute),
				ExpiresAt: t0.Add(7 * 24 * time.Hour), StepUpUntil: t0.Add(5 * time.Minute),
				UserAgent: "ExampleApp/1.0.0 (iPhone; iOS 26.1)", Kind: core.SessionApp},
		}, []core.Invite{
			{ID: "inv_device", TokenHash: []byte("tok-device"), Kind: core.InviteDevice, AccountID: "acc_fixture1",
				Name: "Alice", CreatedBy: "per_owner", PersonID: "per_owner", CreatedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)},
			{ID: "inv_recovery", TokenHash: []byte("tok-recovery"), Kind: core.InviteRecovery, AccountID: "acc_fixture1",
				Name: "Bella", CreatedBy: "per_owner", PersonID: "per_member", CreatedAt: t0,
				ExpiresAt: t0.Add(24 * time.Hour), UsedAt: after(time.Hour)},
		}
}

// TestCompatNative writes the new kinds through the adapter and compares the documents with the fixtures, field for
// field and in order; then reads the fixtures' documents back to the same values.
func TestCompatNative(t *testing.T) {
	ctx := t.Context()
	sessions, invites := nativeFixtures()

	s, dbName := newStoreDB(t)
	db := rawDB(t, dbName)
	for _, v := range sessions {
		require.NoError(t, s.Sessions().Create(ctx, v))
	}
	for _, v := range invites {
		require.NoError(t, s.Invites().Create(ctx, v))
	}
	assert.Equal(t, loadDocs(t, "native.sessions.json"), dumpDocs(t, db, "sessions"))
	assert.Equal(t, loadDocs(t, "native.invites.json"), dumpDocs(t, db, "invites"))

	r, dbName := newStoreDB(t)
	db = rawDB(t, dbName)
	for _, name := range []string{"sessions", "invites"} {
		_, err := db.Collection(name).InsertMany(ctx, loadDocs(t, "native."+name+".json"))
		require.NoError(t, err)
	}
	got, err := r.Sessions().Get(ctx, sessions[0].IDHash)
	require.NoError(t, err)
	assert.Equal(t, sessions[0], got)
	list, err := r.Sessions().ListByPerson(ctx, "per_owner")
	require.NoError(t, err)
	assert.Equal(t, sessions, list)
	device, err := r.Invites().Peek(ctx, []byte("tok-device"), t0)
	require.NoError(t, err)
	assert.Equal(t, invites[0], device)
	_, err = r.Invites().Peek(ctx, []byte("tok-recovery"), t0)
	require.ErrorIs(t, err, core.ErrUsed)
	live, err := r.Invites().ListByAccount(ctx, "acc_fixture1")
	require.NoError(t, err)
	assert.Equal(t, []core.Invite{invites[0]}, live)
}

// TestCompatAppConnect pins the documents of v0.6.0's app connect (testdata/compat/appconnect.invites.json): a grant
// with its challenge and approving address, and the device link of an exchange with its grant. Every other invite
// keeps its document without these fields (TestCompatWrite, TestCompatNative).
func TestCompatAppConnect(t *testing.T) {
	ctx := t.Context()
	invites := []core.Invite{
		{ID: "inv_appgrant", TokenHash: []byte("tok-grant"), Kind: core.InviteAppConnect, AccountID: "acc_fixture1",
			Name: "Alice", CreatedBy: "per_owner", PersonID: "per_owner", CreatedAt: t0, ExpiresAt: t0.Add(2 * time.Minute),
			Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", ApprovedFrom: "198.51.100.10"},
		{ID: "inv_applink", TokenHash: []byte("tok-applink"), Kind: core.InviteDevice, AccountID: "acc_fixture1",
			Name: "Alice", CreatedBy: "per_owner", PersonID: "per_owner", CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute),
			AppGrant: "inv_appgrant"},
	}
	s, dbName := newStoreDB(t)
	db := rawDB(t, dbName)
	for _, v := range invites {
		require.NoError(t, s.Invites().Create(ctx, v))
	}
	assert.Equal(t, loadDocs(t, "appconnect.invites.json"), dumpDocs(t, db, "invites"))

	r, dbName := newStoreDB(t)
	_, err := rawDB(t, dbName).Collection("invites").InsertMany(ctx, loadDocs(t, "appconnect.invites.json"))
	require.NoError(t, err)
	live, err := r.Invites().ListByAccount(ctx, "acc_fixture1")
	require.NoError(t, err)
	assert.Equal(t, invites, live)
}
