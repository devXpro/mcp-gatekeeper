package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

	// The passkey a session was opened with round-trips; none reads empty; touching and stepping up keep it.
	withKey := core.Session{IDHash: hash("keyed"), PersonID: "per_a", CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), Kind: core.SessionApp, CredentialID: []byte("credential-1")}
	require.NoError(t, s.Sessions().Create(ctx, withKey))
	got, err = s.Sessions().Get(ctx, withKey.IDHash)
	require.NoError(t, err)
	assert.Equal(t, withKey, got)
	got, err = s.Sessions().Get(ctx, old.IDHash)
	require.NoError(t, err)
	assert.Empty(t, got.CredentialID, "a session written without a passkey reads empty")
	require.NoError(t, s.Sessions().Touch(ctx, withKey.IDHash, now.Add(time.Minute)))
	require.NoError(t, s.Sessions().SetStepUp(ctx, withKey.IDHash, now.Add(5*time.Minute)))
	got, err = s.Sessions().Get(ctx, withKey.IDHash)
	require.NoError(t, err)
	assert.Equal(t, []byte("credential-1"), got.CredentialID)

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

	// The person's other writes leave a notice alone.
	require.NoError(t, s.People().SetRecoveryNotice(ctx, bella.ID, n))
	until := now.Add(48 * time.Hour)
	require.NoError(t, s.People().Rename(ctx, bella.ID, "Bella B."))
	require.NoError(t, s.People().SetAccess(ctx, bella.ID, &until, []string{"notes"}))
	require.NoError(t, s.People().SetAccess(ctx, bella.ID, nil, nil))
	require.NoError(t, s.People().Disable(ctx, bella.ID, now.Add(time.Hour)))
	require.NoError(t, s.People().Lock(ctx, bella.ID))
	got, err = s.People().Get(ctx, bella.ID)
	require.NoError(t, err)
	require.NotNil(t, got.RecoveryNotice, "Rename, SetAccess, Disable and Lock keep the notice")
	assert.True(t, at.Equal(got.RecoveryNotice.At))
	assert.Equal(t, core.PersonID("per_alice"), got.RecoveryNotice.By)
	assert.Equal(t, "Alice", got.RecoveryNotice.ByName)
	assert.Equal(t, "Bella B.", got.Name)
	require.NotNil(t, got.DisabledAt)
	require.NoError(t, s.People().SetRecoveryNotice(ctx, bella.ID, nil))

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

// testLock checks that locking a person or a session changes nothing a read returns, works inside and outside a
// transaction, and refuses an unknown record.
func testLock(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	a := seedAccount(t, s, "Family")
	now := ms()
	bella := core.Person{ID: "per_bella", AccountID: a.ID, Name: "Bella", Role: core.RoleMember, CreatedAt: now,
		RecoveryNotice: &core.RecoveryNotice{At: now, By: "per_alice", ByName: "Alice"}}
	require.NoError(t, s.People().Create(ctx, bella))
	sess := core.Session{IDHash: hash("phone"), PersonID: bella.ID, CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), StepUpUntil: now.Add(5 * time.Minute), UserAgent: "ua", Kind: core.SessionApp}
	require.NoError(t, s.Sessions().Create(ctx, sess))

	require.NoError(t, s.People().Lock(ctx, bella.ID))
	require.NoError(t, s.Sessions().Lock(ctx, sess.IDHash))
	require.NoError(t, s.Tx(ctx, func(ctx context.Context) error {
		if err := s.People().Lock(ctx, bella.ID); err != nil {
			return err
		}
		if err := s.People().Lock(ctx, bella.ID); err != nil { // twice in one transaction
			return err
		}
		return s.Sessions().Lock(ctx, sess.IDHash)
	}))
	gotPerson, err := s.People().Get(ctx, bella.ID)
	require.NoError(t, err)
	assert.Equal(t, bella, gotPerson)
	list, err := s.People().ListByAccount(ctx, a.ID)
	require.NoError(t, err)
	assert.Equal(t, []core.Person{bella}, list)
	gotSession, err := s.Sessions().Get(ctx, sess.IDHash)
	require.NoError(t, err)
	assert.Equal(t, sess, gotSession)

	require.ErrorIs(t, s.People().Lock(ctx, "per_missing"), core.ErrNotFound)
	require.ErrorIs(t, s.Sessions().Lock(ctx, hash("missing")), core.ErrNotFound)
	require.NoError(t, s.Sessions().Delete(ctx, sess.IDHash))
	err = s.Tx(ctx, func(ctx context.Context) error { return s.Sessions().Lock(ctx, sess.IDHash) })
	require.ErrorIs(t, err, core.ErrNotFound, "a session that ended cannot be locked")
}

// testLockConflicts runs the shape of a per-person rule many times at once: lock, count the live links, add one only
// when there is none. Whatever the isolation of the adapter's transactions, exactly one link may come out, for a
// person's lock and for a session's.
func testLockConflicts(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	a := seedAccount(t, s, "Family")
	now := ms()
	p := seedPerson(t, s, a.ID, "Alice")
	sess := core.Session{IDHash: hash("laptop"), PersonID: p.ID, CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour)}
	require.NoError(t, s.Sessions().Create(ctx, sess))

	for _, tc := range []struct {
		kind core.InviteKind
		lock func(ctx context.Context) error
	}{
		{core.InviteRecovery, func(ctx context.Context) error { return s.People().Lock(ctx, p.ID) }},
		{core.InviteDevice, func(ctx context.Context) error { return s.Sessions().Lock(ctx, sess.IDHash) }},
	} {
		const n = 8
		errs := race(n, func(i int) error {
			return s.Tx(ctx, func(ctx context.Context) error {
				if err := tc.lock(ctx); err != nil {
					return err
				}
				list, err := s.Invites().ListByAccount(ctx, a.ID)
				if err != nil {
					return err
				}
				if slices.ContainsFunc(list, func(inv core.Invite) bool { return inv.Kind == tc.kind }) {
					return nil
				}
				id := fmt.Sprintf("inv_%s_%d", tc.kind, i)
				return s.Invites().Create(ctx, core.Invite{ID: id, TokenHash: hash(id), Kind: tc.kind, AccountID: a.ID,
					Name: "Alice", CreatedBy: p.ID, PersonID: p.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
			})
		})
		for _, err := range errs {
			require.NoError(t, err)
		}
		list, err := s.Invites().ListByAccount(ctx, a.ID)
		require.NoError(t, err)
		made := slices.DeleteFunc(list, func(inv core.Invite) bool { return inv.Kind != tc.kind })
		assert.Len(t, made, 1, "%s: one link, whatever ran at the same time", tc.kind)
	}
}

// testLockLastOwner runs the shape of "leave while another owner remains" (people.Service.Leave) many times at once:
// each owner, in a transaction, finds the other owners, locks them, and deletes itself only when there is one. Whatever
// the isolation of the adapter's transactions, exactly one owner may stay: without the locks, transactions that each
// delete only their own record would all commit on MongoDB and leave none.
func testLockLastOwner(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	a := seedAccount(t, s, "Family")
	const n = 8
	owners := make([]core.Person, n)
	for i := range n {
		owners[i] = seedPerson(t, s, a.ID, fmt.Sprintf("Owner %d", i))
	}
	errLast := errors.New("the last owner")
	errs := race(n, func(i int) error {
		return s.Tx(ctx, func(ctx context.Context) error {
			list, err := s.People().ListByAccount(ctx, a.ID)
			if err != nil {
				return err
			}
			others := slices.DeleteFunc(list, func(p core.Person) bool {
				return p.ID == owners[i].ID || p.Role != core.RoleOwner
			})
			if len(others) == 0 {
				return errLast
			}
			for _, p := range others {
				if err := s.People().Lock(ctx, p.ID); err != nil {
					return err
				}
			}
			return s.People().Delete(ctx, owners[i].ID)
		})
	})
	last := 0
	for _, err := range errs {
		if errors.Is(err, errLast) {
			last++
			continue
		}
		require.NoError(t, err)
	}
	assert.Equal(t, 1, last, "one owner found itself the last")
	list, err := s.People().ListByAccount(ctx, a.ID)
	require.NoError(t, err)
	assert.Len(t, list, 1, "exactly one owner stays")
}

// testDeletePersonInvites: deleting a person deletes, in the same delete, the one-time links bound to them (their device
// links, app connect grants and the device links those made, the recovery links made for them) and the recovery
// links they made for someone else, which can no longer be redeemed. The member and owner invites they made name no
// person and stay; so does everything of the other people and accounts.
func testDeletePersonInvites(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	a, other := seedAccount(t, s, "Family"), seedAccount(t, s, "Other")
	alice, dana := seedPerson(t, s, a.ID, "Alice"), seedPerson(t, s, a.ID, "Dana")
	bella := core.Person{ID: core.PersonID(core.NewID(core.PrefixPerson)), AccountID: a.ID, Name: "Bella",
		Role: core.RoleMember, CreatedAt: ms()}
	require.NoError(t, s.People().Create(ctx, bella))
	frank := seedPerson(t, s, other.ID, "Frank")
	now := ms()
	n := 0
	link := func(id string, kind core.InviteKind, acc core.AccountID, name string, by, person core.PersonID) {
		n++
		inv := core.Invite{ID: id, TokenHash: hash(id), Kind: kind, AccountID: acc, Name: name, CreatedBy: by,
			PersonID: person, CreatedAt: now.Add(time.Duration(n) * time.Millisecond), ExpiresAt: now.Add(time.Hour)}
		if kind == core.InviteAppConnect {
			inv.Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
		}
		require.NoError(t, s.Invites().Create(ctx, inv))
	}
	link("inv_bella_device", core.InviteDevice, a.ID, "Bella", bella.ID, bella.ID)
	link("inv_bella_grant", core.InviteAppConnect, a.ID, "Bella", bella.ID, bella.ID)
	require.NoError(t, s.Invites().Create(ctx, core.Invite{ID: "inv_bella_app_link", TokenHash: hash("inv_bella_app_link"),
		Kind: core.InviteDevice, AccountID: a.ID, Name: "Bella", CreatedBy: bella.ID, PersonID: bella.ID,
		CreatedAt: now.Add(50 * time.Millisecond), ExpiresAt: now.Add(10 * time.Minute), AppGrant: "inv_bella_grant"}))
	link("inv_bella_recovery", core.InviteRecovery, a.ID, "Bella", alice.ID, bella.ID)
	link("inv_alice_device", core.InviteDevice, a.ID, "Alice", alice.ID, alice.ID)
	link("inv_alice_member", core.InviteMember, a.ID, "Erin", alice.ID, "")
	link("inv_dana_recovers_alice", core.InviteRecovery, a.ID, "Alice", dana.ID, alice.ID)
	link("inv_dana_member", core.InviteMember, a.ID, "Gina", dana.ID, "")
	link("inv_dana_owner", core.InviteOwner, a.ID, "Hana", dana.ID, "")
	link("inv_frank_device", core.InviteDevice, other.ID, "Frank", frank.ID, frank.ID)

	ids := func(acc core.AccountID) []string {
		t.Helper()
		list, err := s.Invites().ListByAccount(ctx, acc)
		require.NoError(t, err)
		var out []string
		for _, inv := range list {
			out = append(out, inv.ID)
		}
		slices.Sort(out)
		return out
	}

	require.NoError(t, s.People().Delete(ctx, bella.ID))
	assert.Equal(t, []string{"inv_alice_device", "inv_alice_member", "inv_dana_member", "inv_dana_owner",
		"inv_dana_recovers_alice"}, ids(a.ID), "Bella's links and the one made for her are gone")
	for _, id := range []string{"inv_bella_device", "inv_bella_grant", "inv_bella_app_link", "inv_bella_recovery"} {
		_, err := s.Invites().Peek(ctx, hash(id), now)
		require.ErrorIs(t, err, core.ErrNotFound, id)
	}

	require.NoError(t, s.People().Delete(ctx, dana.ID))
	assert.Equal(t, []string{"inv_alice_device", "inv_alice_member", "inv_dana_member", "inv_dana_owner"}, ids(a.ID),
		"the recovery link Dana made goes; the family invites Dana made stay")
	got, err := s.Invites().Peek(ctx, hash("inv_dana_member"), now)
	require.NoError(t, err)
	assert.Equal(t, dana.ID, got.CreatedBy, "a family invite keeps working after its maker left")
	assert.Equal(t, []string{"inv_frank_device"}, ids(other.ID))
}

// testInviteAppConnect: an app connect grant keeps its challenge and the address it was approved from, and the device
// link its exchange made names the grant (docs/NATIVE.md, "App connect"); every other invite has neither.
func testInviteAppConnect(t *testing.T, open Open) {
	ctx := t.Context()
	s := open(t)
	now := ms()
	a := seedAccount(t, s, "Family")
	grant := core.Invite{ID: "inv_grant", TokenHash: hash("code"), Kind: core.InviteAppConnect, AccountID: a.ID,
		Name: "Alice", CreatedBy: "per_alice", PersonID: "per_alice", CreatedAt: now, ExpiresAt: now.Add(2 * time.Minute),
		Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", ApprovedFrom: "2001:db8::7"}
	link := core.Invite{ID: "inv_link", TokenHash: hash("link"), Kind: core.InviteDevice, AccountID: a.ID,
		Name: "Alice", CreatedBy: "per_alice", PersonID: "per_alice", CreatedAt: now.Add(time.Second),
		ExpiresAt: now.Add(10 * time.Minute), AppGrant: "inv_grant"}
	member := core.Invite{ID: "inv_member", TokenHash: hash("member"), Kind: core.InviteMember, AccountID: a.ID,
		Name: "Bella", CreatedBy: "per_alice", CreatedAt: now.Add(2 * time.Second), ExpiresAt: now.Add(24 * time.Hour)}
	for _, inv := range []core.Invite{grant, link, member} {
		require.NoError(t, s.Invites().Create(ctx, inv))
	}

	got, err := s.Invites().Peek(ctx, grant.TokenHash, now)
	require.NoError(t, err)
	assert.Equal(t, grant, got)
	got, err = s.Invites().Peek(ctx, link.TokenHash, now)
	require.NoError(t, err)
	assert.Equal(t, link, got)
	got, err = s.Invites().Peek(ctx, member.TokenHash, now)
	require.NoError(t, err)
	assert.Empty(t, got.Challenge, "the other kinds have none")
	assert.Empty(t, got.AppGrant)
	assert.Empty(t, got.ApprovedFrom)

	list, err := s.Invites().ListByAccount(ctx, a.ID)
	require.NoError(t, err)
	assert.Equal(t, []core.Invite{grant, link, member}, list)

	used, err := s.Invites().Consume(ctx, grant.TokenHash, now)
	require.NoError(t, err)
	require.NotNil(t, used.UsedAt)
	used.UsedAt = nil
	assert.Equal(t, grant, used, "Consume returns the grant with its challenge")
	_, err = s.Invites().Consume(ctx, grant.TokenHash, now)
	assert.ErrorIs(t, err, core.ErrUsed)
}
