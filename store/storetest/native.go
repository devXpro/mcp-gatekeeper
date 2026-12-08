package storetest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// The data of native clients, device links and recovery links (docs/NATIVE.md, "Stored data and migrations").

func testSessionKinds(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	now := ms()
	app := core.Session{IDHash: hash("app"), PersonID: "per_a", CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), UserAgent: "FamilyHub/1.0.0 (iPhone; iOS 26.1)", Kind: core.SessionApp}
	require.NoError(t, s.Sessions().Create(ctx, app))
	got, err := s.Sessions().Get(ctx, app.IDHash)
	require.NoError(t, err)
	assert.Equal(t, app, got)

	browser := core.Session{IDHash: hash("browser"), PersonID: "per_a", CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), Kind: core.SessionBrowser}
	require.NoError(t, s.Sessions().Create(ctx, browser))
	got, err = s.Sessions().Get(ctx, browser.IDHash)
	require.NoError(t, err)
	assert.Equal(t, browser, got)

	// A session written without a kind (by a release before native clients) is a browser's.
	old := core.Session{IDHash: hash("old"), PersonID: "per_a", CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	require.NoError(t, s.Sessions().Create(ctx, old))
	got, err = s.Sessions().Get(ctx, old.IDHash)
	require.NoError(t, err)
	assert.Equal(t, core.SessionBrowser, got.Kind)

	// Touching and stepping up keep the kind.
	require.NoError(t, s.Sessions().Touch(ctx, app.IDHash, now.Add(time.Minute)))
	require.NoError(t, s.Sessions().SetStepUp(ctx, app.IDHash, now.Add(5*time.Minute)))
	got, err = s.Sessions().Get(ctx, app.IDHash)
	require.NoError(t, err)
	assert.Equal(t, core.SessionApp, got.Kind)
}

func testSessionsByPerson(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	now := ms()
	mk := func(id string, p core.PersonID, kind core.SessionKind, expires time.Time) core.Session {
		return core.Session{IDHash: hash(id), PersonID: p, CreatedAt: now, LastSeenAt: now, ExpiresAt: expires,
			UserAgent: "ua " + id, Kind: kind}
	}
	mine := []core.Session{
		mk("laptop", "per_a", core.SessionBrowser, now.Add(time.Hour)),
		mk("phone", "per_a", core.SessionApp, now.Add(2*time.Hour)),
		mk("ended", "per_a", core.SessionBrowser, now.Add(-time.Hour)),
	}
	for _, x := range mine {
		require.NoError(t, s.Sessions().Create(ctx, x))
	}
	require.NoError(t, s.Sessions().Create(ctx, mk("other", "per_b", core.SessionBrowser, now.Add(time.Hour))))

	byHash := func(a, b core.Session) int { return bytes.Compare(a.IDHash, b.IDHash) }
	got, err := s.Sessions().ListByPerson(ctx, "per_a")
	require.NoError(t, err)
	slices.SortFunc(got, byHash)
	want := slices.Clone(mine)
	slices.SortFunc(want, byHash)
	assert.Equal(t, want, got, "every session of the person, expired ones included")

	none, err := s.Sessions().ListByPerson(ctx, "per_nobody")
	require.NoError(t, err)
	assert.Empty(t, none)

	// It joins the transaction of its context.
	errRollBack := errors.New("roll back")
	err = s.Tx(ctx, func(ctx context.Context) error {
		if err := s.Sessions().Create(ctx, mk("in-tx", "per_a", core.SessionApp, now.Add(time.Hour))); err != nil {
			return err
		}
		list, err := s.Sessions().ListByPerson(ctx, "per_a")
		if err != nil {
			return err
		}
		assert.Len(t, list, 4, "the transaction sees its own write")
		return errRollBack
	})
	require.ErrorIs(t, err, errRollBack)
	got, err = s.Sessions().ListByPerson(ctx, "per_a")
	require.NoError(t, err)
	assert.Len(t, got, 3)

	require.NoError(t, s.Sessions().DeleteByPerson(ctx, "per_a"))
	got, err = s.Sessions().ListByPerson(ctx, "per_a")
	require.NoError(t, err)
	assert.Empty(t, got)
}

func testInvitePerson(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	now := ms()
	a := seedAccount(t, s, "Family")
	device := core.Invite{ID: "inv_device", TokenHash: hash("device"), Kind: core.InviteDevice, AccountID: a.ID,
		Name: "Alice", CreatedBy: "per_alice", PersonID: "per_alice", CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
	recovery := core.Invite{ID: "inv_recovery", TokenHash: hash("recovery"), Kind: core.InviteRecovery, AccountID: a.ID,
		Name: "Bella", CreatedBy: "per_alice", PersonID: "per_bella", CreatedAt: now.Add(time.Second),
		ExpiresAt: now.Add(24 * time.Hour)}
	member := core.Invite{ID: "inv_member", TokenHash: hash("member"), Kind: core.InviteMember, AccountID: a.ID,
		Name: "Carlos", CreatedBy: "per_alice", CreatedAt: now.Add(2 * time.Second), ExpiresAt: now.Add(24 * time.Hour)}
	for _, inv := range []core.Invite{device, recovery, member} {
		require.NoError(t, s.Invites().Create(ctx, inv))
	}

	got, err := s.Invites().Peek(ctx, device.TokenHash, now)
	require.NoError(t, err)
	assert.Equal(t, device, got)
	got, err = s.Invites().Peek(ctx, member.TokenHash, now)
	require.NoError(t, err)
	assert.Empty(t, got.PersonID, "the other kinds have none")

	list, err := s.Invites().ListByAccount(ctx, a.ID)
	require.NoError(t, err)
	assert.Equal(t, []core.Invite{device, recovery, member}, list)

	used, err := s.Invites().Consume(ctx, recovery.TokenHash, now)
	require.NoError(t, err)
	assert.Equal(t, core.PersonID("per_bella"), used.PersonID)
	assert.Equal(t, core.InviteRecovery, used.Kind)
	_, err = s.Invites().Consume(ctx, recovery.TokenHash, now)
	assert.ErrorIs(t, err, core.ErrUsed)
}

func testRecoveryNotice(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	a := seedAccount(t, s, "Family")
	now := ms()
	bella := core.Person{ID: "per_bella", AccountID: a.ID, Name: "Bella", Role: core.RoleMember, CreatedAt: now}
	require.NoError(t, s.People().Create(ctx, bella))
	got, err := s.People().Get(ctx, bella.ID)
	require.NoError(t, err)
	assert.Nil(t, got.RecoveryNotice)

	at := now.Add(time.Minute).In(time.FixedZone("X", 3*3600))
	n := &core.RecoveryNotice{At: at, By: "per_alice", ByName: "Alice"}
	require.NoError(t, s.People().SetRecoveryNotice(ctx, bella.ID, n))
	got, err = s.People().Get(ctx, bella.ID)
	require.NoError(t, err)
	require.NotNil(t, got.RecoveryNotice)
	assert.True(t, at.Equal(got.RecoveryNotice.At))
	assert.Equal(t, time.UTC, got.RecoveryNotice.At.Location())
	assert.Equal(t, core.PersonID("per_alice"), got.RecoveryNotice.By)
	assert.Equal(t, "Alice", got.RecoveryNotice.ByName)
	list, err := s.People().ListByAccount(ctx, a.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, got, list[0], "the list carries the notice")
	assert.Equal(t, "Bella", got.Name, "nothing else changes")

	// Clearing it leaves the person as if they never had one; clearing twice is fine.
	require.NoError(t, s.People().SetRecoveryNotice(ctx, bella.ID, nil))
	got, err = s.People().Get(ctx, bella.ID)
	require.NoError(t, err)
	assert.Equal(t, bella, got)
	require.NoError(t, s.People().SetRecoveryNotice(ctx, bella.ID, nil))
	assert.ErrorIs(t, s.People().SetRecoveryNotice(ctx, "per_missing", n), core.ErrNotFound)
	assert.ErrorIs(t, s.People().SetRecoveryNotice(ctx, "per_missing", nil), core.ErrNotFound)

	// A person created with a notice keeps it.
	dana := core.Person{ID: "per_dana", AccountID: a.ID, Name: "Dana", Role: core.RoleOwner, CreatedAt: now,
		RecoveryNotice: &core.RecoveryNotice{At: now, By: "per_alice", ByName: "Alice"}}
	require.NoError(t, s.People().Create(ctx, dana))
	got, err = s.People().Get(ctx, dana.ID)
	require.NoError(t, err)
	assert.Equal(t, dana, got)

	// It joins the transaction of its context: a rollback undoes it.
	errRollBack := errors.New("roll back")
	err = s.Tx(ctx, func(ctx context.Context) error {
		if err := s.People().SetRecoveryNotice(ctx, bella.ID, n); err != nil {
			return err
		}
		return errRollBack
	})
	require.ErrorIs(t, err, errRollBack)
	got, err = s.People().Get(ctx, bella.ID)
	require.NoError(t, err)
	assert.Nil(t, got.RecoveryNotice)
}
