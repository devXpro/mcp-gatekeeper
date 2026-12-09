package sqlitestore_test

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/auth"
	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/internal/testlog"
	"github.com/devXpro/mcp-gatekeeper/store/sqlitestore"
)

// A database of v0.4.3 (migrations 1 and 2) is upgraded by migration 3 in place: its session stays a browser's
// session and keeps signing its browser in, its invite and person read without the new data, and the new columns
// work. Nobody is signed out.
func TestMigrationToTheNativeColumns(t *testing.T) {
	ctx := t.Context()
	path := dbPath(t)
	s := open(t, sqlitestore.Options{Path: path})
	// Put the file back to what v0.4.3 left: no native columns, version 3 not recorded.
	for _, stmt := range []string{
		`ALTER TABLE gk_sessions DROP COLUMN kind`,
		`ALTER TABLE gk_invites DROP COLUMN person_id`,
		`ALTER TABLE gk_people DROP COLUMN recovered_at`,
		`ALTER TABLE gk_people DROP COLUMN recovered_by`,
		`ALTER TABLE gk_people DROP COLUMN recovered_by_name`,
		`DELETE FROM gk_schema_migrations WHERE component = 'gatekeeper' AND version = 3`,
	} {
		_, err := s.Conn(ctx).ExecContext(ctx, stmt)
		require.NoError(t, err, stmt)
	}
	// The rows v0.4.3 wrote: an account, its owner, a session of a browser and a member invite.
	now := time.Now().UTC().Truncate(time.Millisecond)
	const token = "Cr4JbUhS5Y6M0PqXnU1fO6r1aY7mX2kQvF3Zt0dL8eA" //nolint:gosec // G101: a made-up session token
	sum := sha256.Sum256([]byte(token))
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO gk_accounts (id, name, created_at) VALUES ('acc_1', 'Home', ?)`, []any{now.UnixMilli()}},
		{`INSERT INTO gk_people (id, account_id, name, role, superadmin, created_at) VALUES ('per_1', 'acc_1', 'Alice', 'owner', 1, ?)`,
			[]any{now.UnixMilli()}},
		{`INSERT INTO gk_sessions (id_hash, person_id, created_at, last_seen_at, expires_at, step_up_until, user_agent)
			VALUES (?, 'per_1', ?, ?, ?, NULL, 'Mozilla/5.0')`,
			[]any{sum[:], now.UnixMilli(), now.UnixMilli(), now.Add(7 * 24 * time.Hour).UnixMilli()}},
		{`INSERT INTO gk_invites (id, token_hash, kind, account_id, name, created_by, created_at, expires_at)
			VALUES ('inv_1', ?, 'member', 'acc_1', 'Bella', 'per_1', ?, ?)`,
			[]any{[]byte("tok"), now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
	} {
		_, err := s.Conn(ctx).ExecContext(ctx, stmt.sql, stmt.args...)
		require.NoError(t, err, stmt.sql)
	}
	require.NoError(t, s.Close())

	log, rec := testlog.New()
	up, err := sqlitestore.Open(ctx, sqlitestore.Options{Path: path, Logger: log})
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	require.Len(t, rec.Records(), 1, "only the third step runs")
	assert.Equal(t, "3", rec.Records()[0].Attrs["version"])

	sess, err := up.Sessions().Get(ctx, sum[:])
	require.NoError(t, err)
	assert.Equal(t, core.SessionBrowser, sess.Kind, "an existing session is a browser's")
	inv, err := up.Invites().Peek(ctx, []byte("tok"), now)
	require.NoError(t, err)
	assert.Empty(t, inv.PersonID)
	p, err := up.People().Get(ctx, "per_1")
	require.NoError(t, err)
	assert.Nil(t, p.RecoveryNotice)

	// The browser is still signed in, with the cookie it had, whether native sessions are on or not.
	for _, native := range []bool{false, true} {
		a, err := auth.New(auth.Options{
			Site:  core.Site{PublicURL: "https://hub.example.org", ClientIP: core.ClientIPRemote},
			Brand: core.Brand{Product: "Example Hub", SessionCookie: "__Host-ex_session", CSRFHeader: "X-Example-Hub"},
			Store: up, Clock: func() time.Time { return now.Add(time.Minute) }, NativeSessions: native,
		})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "https://hub.example.org/api/me", nil)
		req.Header.Set("Cookie", "__Host-ex_session="+token)
		v, err := a.Viewer(req)
		require.NoError(t, err, "native sessions %v", native)
		assert.Equal(t, core.PersonID("per_1"), v.Person.ID)
	}

	// The new columns work.
	require.NoError(t, up.People().SetRecoveryNotice(ctx, "per_1", &core.RecoveryNotice{At: now, By: "per_2", ByName: "Dana"}))
	p, err = up.People().Get(ctx, "per_1")
	require.NoError(t, err)
	require.NotNil(t, p.RecoveryNotice)
	assert.Equal(t, "Dana", p.RecoveryNotice.ByName)
}

// A database of v0.5.0 (migrations 1 to 3) is upgraded by migration 4 in place: its device link reads without the app
// connect data, and the new columns work.
func TestMigrationToTheAppConnectColumns(t *testing.T) {
	ctx := t.Context()
	path := dbPath(t)
	s := open(t, sqlitestore.Options{Path: path})
	for _, stmt := range []string{
		`ALTER TABLE gk_invites DROP COLUMN challenge`,
		`ALTER TABLE gk_invites DROP COLUMN app_grant`,
		`DELETE FROM gk_schema_migrations WHERE component = 'gatekeeper' AND version = 4`,
	} {
		_, err := s.Conn(ctx).ExecContext(ctx, stmt)
		require.NoError(t, err, stmt)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := s.Conn(ctx).ExecContext(ctx, `INSERT INTO gk_invites (id, token_hash, kind, account_id, name, created_by,
		created_at, expires_at, person_id) VALUES ('inv_1', ?, 'device', 'acc_1', 'Alice', 'per_1', ?, ?, 'per_1')`,
		[]byte("tok"), now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	require.NoError(t, err)
	require.NoError(t, s.Close())

	log, rec := testlog.New()
	up, err := sqlitestore.Open(ctx, sqlitestore.Options{Path: path, Logger: log})
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	require.Len(t, rec.Records(), 1, "only the fourth step runs")
	assert.Equal(t, "4", rec.Records()[0].Attrs["version"])

	inv, err := up.Invites().Peek(ctx, []byte("tok"), now)
	require.NoError(t, err)
	assert.Equal(t, core.InviteDevice, inv.Kind)
	assert.Equal(t, core.PersonID("per_1"), inv.PersonID)
	assert.Empty(t, inv.Challenge)
	assert.Empty(t, inv.AppGrant)

	grant := core.Invite{ID: "inv_2", TokenHash: []byte("code"), Kind: core.InviteAppConnect, AccountID: "acc_1",
		Name: "Alice", CreatedBy: "per_1", PersonID: "per_1", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
		Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}
	require.NoError(t, up.Invites().Create(ctx, grant))
	got, err := up.Invites().Peek(ctx, grant.TokenHash, now)
	require.NoError(t, err)
	assert.Equal(t, grant, got)
}

// A database of v0.6.0-rc.2 (migrations 1 to 4) is upgraded by migration 5 in place: its grant reads without the
// approving address, and the new column works.
func TestMigrationToTheApprovingAddress(t *testing.T) {
	ctx := t.Context()
	path := dbPath(t)
	s := open(t, sqlitestore.Options{Path: path})
	for _, stmt := range []string{
		`ALTER TABLE gk_invites DROP COLUMN approved_from`,
		`DELETE FROM gk_schema_migrations WHERE component = 'gatekeeper' AND version = 5`,
	} {
		_, err := s.Conn(ctx).ExecContext(ctx, stmt)
		require.NoError(t, err, stmt)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := s.Conn(ctx).ExecContext(ctx, `INSERT INTO gk_invites (id, token_hash, kind, account_id, name, created_by,
		created_at, expires_at, person_id, challenge) VALUES ('inv_1', ?, 'app-connect', 'acc_1', 'Alice', 'per_1', ?, ?,
		'per_1', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')`,
		[]byte("code-1"), now.UnixMilli(), now.Add(2*time.Minute).UnixMilli())
	require.NoError(t, err)
	require.NoError(t, s.Close())

	log, rec := testlog.New()
	up, err := sqlitestore.Open(ctx, sqlitestore.Options{Path: path, Logger: log})
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	require.Len(t, rec.Records(), 1, "only the fifth step runs")
	assert.Equal(t, "5", rec.Records()[0].Attrs["version"])

	old, err := up.Invites().Peek(ctx, []byte("code-1"), now)
	require.NoError(t, err)
	assert.Equal(t, core.InviteAppConnect, old.Kind)
	assert.Empty(t, old.ApprovedFrom)

	grant := core.Invite{ID: "inv_2", TokenHash: []byte("code-2"), Kind: core.InviteAppConnect, AccountID: "acc_1",
		Name: "Alice", CreatedBy: "per_1", PersonID: "per_1", CreatedAt: now, ExpiresAt: now.Add(2 * time.Minute),
		Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", ApprovedFrom: "198.51.100.10"}
	require.NoError(t, up.Invites().Create(ctx, grant))
	got, err := up.Invites().Peek(ctx, grant.TokenHash, now)
	require.NoError(t, err)
	assert.Equal(t, grant, got)
}

// A database of v0.6.0 (migrations 1 to 5) is upgraded by migration 6 in place: its session reads without a
// credential id, and the new column works.
func TestMigrationToTheSessionCredential(t *testing.T) {
	ctx := t.Context()
	path := dbPath(t)
	s := open(t, sqlitestore.Options{Path: path})
	for _, stmt := range []string{
		`ALTER TABLE gk_sessions DROP COLUMN credential_id`,
		`DELETE FROM gk_schema_migrations WHERE component = 'gatekeeper' AND version = 6`,
	} {
		_, err := s.Conn(ctx).ExecContext(ctx, stmt)
		require.NoError(t, err, stmt)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := s.Conn(ctx).ExecContext(ctx, `INSERT INTO gk_sessions (id_hash, person_id, created_at, last_seen_at, expires_at,
		user_agent, kind) VALUES (?, 'per_1', ?, ?, ?, 'ua', 'app')`,
		[]byte("old"), now.UnixMilli(), now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	require.NoError(t, err)
	require.NoError(t, s.Close())

	log, rec := testlog.New()
	up, err := sqlitestore.Open(ctx, sqlitestore.Options{Path: path, Logger: log})
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })
	require.Len(t, rec.Records(), 1, "only the sixth step runs")
	assert.Equal(t, "6", rec.Records()[0].Attrs["version"])

	old, err := up.Sessions().Get(ctx, []byte("old"))
	require.NoError(t, err)
	assert.Equal(t, core.SessionApp, old.Kind)
	assert.Empty(t, old.CredentialID)

	fresh := core.Session{IDHash: []byte("new"), PersonID: "per_1", CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), Kind: core.SessionApp, CredentialID: []byte("credential-1")}
	require.NoError(t, up.Sessions().Create(ctx, fresh))
	got, err := up.Sessions().Get(ctx, fresh.IDHash)
	require.NoError(t, err)
	assert.Equal(t, fresh, got)
}
