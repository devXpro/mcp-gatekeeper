package core_test

import (
	"crypto/sha256"
	"encoding/base32"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/devXpro/mcp-gatekeeper/core"
)

func TestSessionID(t *testing.T) {
	hash := sha256.Sum256([]byte("a session token"))
	id := core.SessionID(hash[:])
	assert.Regexp(t, regexp.MustCompile(`^ses_[a-z2-7]{16}$`), id)
	assert.Equal(t, id, core.SessionID(hash[:]), "the same hash, the same id")
	other := sha256.Sum256([]byte("another token"))
	assert.NotEqual(t, id, core.SessionID(other[:]))

	// The derivation of docs/NATIVE.md: base32 of sha256("mcp-gatekeeper session id v1" || 0x00 || IDHash)[0:10].
	sum := sha256.Sum256(append(append([]byte("mcp-gatekeeper session id v1"), 0), hash[:]...))
	enc := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	assert.Equal(t, "ses_"+enc.EncodeToString(sum[:10]), id)
}

func TestMayRecover(t *testing.T) {
	now := time.Date(2026, 12, 8, 16, 40, 0, 0, time.UTC)
	ended, later := now.Add(-time.Hour), now.Add(time.Hour)
	alice := core.Person{ID: "per_alice", AccountID: "acc_family", Role: core.RoleOwner, Superadmin: true}
	dana := core.Person{ID: "per_dana", AccountID: "acc_family", Role: core.RoleOwner}
	bella := core.Person{ID: "per_bella", AccountID: "acc_family", Role: core.RoleMember}
	erin := core.Person{ID: "per_erin", AccountID: "acc_family", Role: core.RoleMember}
	carlos := core.Person{ID: "per_carlos", AccountID: "acc_carlos", Role: core.RoleOwner}
	frank := core.Person{ID: "per_frank", AccountID: "acc_carlos", Role: core.RoleMember}
	disabled := func(p core.Person) core.Person { p.DisabledAt = &ended; return p }
	termEnded := func(p core.Person) core.Person { p.AccessUntil = &ended; return p }
	inTerm := func(p core.Person) core.Person { p.AccessUntil = &later; return p }

	for _, tc := range []struct {
		name           string
		issuer, target core.Person
		want           bool
	}{
		{"an owner recovers a member", dana, bella, true},
		{"an owner recovers a co-owner", dana, coOwnerOf(dana), true},
		{"co-owners recover each other", coOwnerOf(dana), dana, true},
		{"the superadmin recovers a member of their own account", alice, bella, true},
		{"the superadmin recovers a co-owner of their own account", alice, dana, true},
		{"the superadmin recovers an owner of another account", alice, carlos, true},
		{"a member in their term may be recovered", dana, inTerm(bella), true},
		{"not yourself", dana, dana, false},
		{"not the superadmin by an owner", dana, alice, false},
		{"not the superadmin by themselves", alice, alice, false},
		{"not a superadmin by another superadmin", alice, func() core.Person { p := carlos; p.Superadmin = true; return p }(), false},
		{"the superadmin never recovers a member of another account", alice, frank, false},
		{"an owner never recovers another account's member", dana, frank, false},
		{"an owner never recovers another account's owner", dana, carlos, false},
		{"a member recovers nobody", bella, erin, false},
		{"a member does not recover an owner", bella, dana, false},
		{"not a disabled person", dana, disabled(bella), false},
		{"not by a disabled issuer", disabled(dana), bella, false},
		{"not a person whose term ended", dana, termEnded(bella), false},
		{"not by an issuer whose term ended", termEnded(dana), bella, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, core.MayRecover(tc.issuer, tc.target, now))
		})
	}
}

// coOwnerOf is another owner of p's account.
func coOwnerOf(p core.Person) core.Person {
	return core.Person{ID: "per_gina", AccountID: p.AccountID, Role: core.RoleOwner}
}
