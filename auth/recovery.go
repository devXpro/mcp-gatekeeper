package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// Device links and recovery links are one-time links bound to a person (core.Invite.PersonID). Their rules are
// checked when a link is read (POST /api/auth/token), when a registration begins and again inside the transaction
// that uses it (docs/NATIVE.md, "Device links" and "Recovery links").

// ErrRecoveryRefused is wrapped by IssueRecovery's refusal of a pair the recovery chain does not allow
// (core.MayRecover). It wraps core.ErrForbidden.
var ErrRecoveryRefused = fmt.Errorf("auth: the recovery chain does not allow this: %w", core.ErrForbidden)

// linkParties finds the people of a device or recovery link while its rules hold at now, or errToken: its option is
// on (Options.DeviceLinks, Options.Recovery); for a device link, the person who made it for themselves, active and
// still in the link's account; for a recovery link, the person it restores (still in the link's account) and its
// issuer, whom core.MayRecover must allow with their roles now. acc is the person's account. ctx may carry a
// transaction.
func (a *Auth) linkParties(ctx context.Context, inv core.Invite, now time.Time) (person, issuer core.Person,
	acc core.Account, err error) {
	get := func(id core.PersonID) (core.Person, error) {
		p, err := a.st.People().Get(ctx, id)
		if errors.Is(err, core.ErrNotFound) {
			return core.Person{}, errToken
		}
		return p, err
	}
	if inv.PersonID == "" || inv.CreatedBy == "" || inv.Kind == core.InviteDevice && !a.deviceLinks ||
		inv.Kind == core.InviteRecovery && !a.recovery {
		return core.Person{}, core.Person{}, core.Account{}, errToken
	}
	if person, err = get(inv.PersonID); err != nil {
		return core.Person{}, core.Person{}, core.Account{}, err
	}
	if person.AccountID != inv.AccountID {
		return core.Person{}, core.Person{}, core.Account{}, errToken
	}
	switch inv.Kind {
	case core.InviteDevice:
		if inv.CreatedBy != inv.PersonID || !person.Active(now) {
			return core.Person{}, core.Person{}, core.Account{}, errToken
		}
		issuer = person
	case core.InviteRecovery:
		if issuer, err = get(inv.CreatedBy); err != nil {
			return core.Person{}, core.Person{}, core.Account{}, err
		}
		if !core.MayRecover(issuer, person, now) {
			return core.Person{}, core.Person{}, core.Account{}, errToken
		}
	default:
		return core.Person{}, core.Person{}, core.Account{}, errToken
	}
	acc, err = a.st.Accounts().Get(ctx, person.AccountID)
	if errors.Is(err, core.ErrNotFound) {
		err = errToken
	}
	if err != nil {
		return core.Person{}, core.Person{}, core.Account{}, err
	}
	return person, issuer, acc, nil
}

// recovered is what the redemption of a recovery link did.
type recovered struct {
	issuer  core.Person
	removed int // passkeys
}

// wipeForRecovery is the part of a recovery link's redemption before the new passkey is stored, inside its
// transaction (ctx carries it): every passkey and session of target goes, every live link for target and every live
// link target made in their account is withdrawn (an attacker who held the old passkey may have made them), and the
// recovery notice is set. It returns how many passkeys it removed.
func (a *Auth) wipeForRecovery(ctx context.Context, inv core.Invite, target, issuer core.Person,
	now time.Time) (int, error) {
	st := a.st
	pks, err := st.Passkeys().ListByPerson(ctx, target.ID)
	if err != nil {
		return 0, err
	}
	if err := st.Passkeys().DeleteByPerson(ctx, target.ID); err != nil {
		return 0, err
	}
	if err := st.Sessions().DeleteByPerson(ctx, target.ID); err != nil {
		return 0, err
	}
	links, err := st.Invites().ListByAccount(ctx, target.AccountID)
	if err != nil {
		return 0, err
	}
	for _, l := range links {
		if l.ID == inv.ID || !l.ExpiresAt.After(now) || (l.PersonID != target.ID && l.CreatedBy != target.ID) {
			continue
		}
		if err := st.Invites().Revoke(ctx, l.ID, now); err != nil {
			return 0, err
		}
	}
	err = st.People().SetRecoveryNotice(ctx, target.ID, &core.RecoveryNotice{At: now, By: issuer.ID, ByName: issuer.Name})
	if err != nil {
		return 0, err
	}
	return len(pks), nil
}

// errRecoveryOff refuses IssueRecovery while Options.Recovery is off.
var errRecoveryOff = errors.New("auth: recovery links are off (auth.Options.Recovery)")

// IssueRecovery makes a recovery link for person target, made by person by: whoever redeems it becomes target, whose
// passkeys and sessions are replaced; the account, role, term, permissions and AI connections stay. It needs
// Options.Recovery. It checks core.MayRecover with both people as they are now (a refusal wraps ErrRecoveryRefused;
// an unknown person core.ErrNotFound) and withdraws target's older live recovery links, so at most one is live: it
// locks target first (store.PersonStore.Lock), so two issues at once cannot both see none. It lives 24 hours and is
// used once. Called with a context inside store.Store.Tx, it joins that transaction. Who may ask through which route
// is package people's (people.Options.Recovery). The URL carries the token in its fragment: show it once to whoever
// asked, never log or store it.
func (a *Auth) IssueRecovery(ctx context.Context, target, by core.PersonID) (IssuedInvite, error) {
	if !a.recovery {
		return IssuedInvite{}, errRecoveryOff
	}
	var out IssuedInvite
	err := a.st.Tx(ctx, func(ctx context.Context) error {
		now := a.now()
		if err := a.st.People().Lock(ctx, target); err != nil {
			return fmt.Errorf("auth: the person to recover: %w", err)
		}
		t, err := a.st.People().Get(ctx, target)
		if err != nil {
			return fmt.Errorf("auth: the person to recover: %w", err)
		}
		issuer, err := a.st.People().Get(ctx, by)
		if err != nil {
			return fmt.Errorf("auth: the person who asks: %w", err)
		}
		if !core.MayRecover(issuer, t, now) {
			return ErrRecoveryRefused
		}
		live, err := a.st.Invites().ListByAccount(ctx, t.AccountID)
		if err != nil {
			return fmt.Errorf("auth: list the links: %w", err)
		}
		for _, l := range live {
			if l.Kind == core.InviteRecovery && l.PersonID == t.ID && l.ExpiresAt.After(now) {
				if err := a.st.Invites().Revoke(ctx, l.ID, now); err != nil {
					return fmt.Errorf("auth: withdraw the older recovery link: %w", err)
				}
			}
		}
		token := newToken()
		inv := core.Invite{ID: core.NewID(core.PrefixInvite), TokenHash: hashToken(token), Kind: core.InviteRecovery,
			AccountID: t.AccountID, Name: t.Name, CreatedBy: issuer.ID, PersonID: t.ID, CreatedAt: now,
			ExpiresAt: now.Add(InviteTTL)}
		if err := a.st.Invites().Create(ctx, inv); err != nil {
			return fmt.Errorf("auth: store a recovery link: %w", err)
		}
		out = IssuedInvite{ID: inv.ID, URL: a.site.PublicURL + "/join#t=" + token, ExpiresAt: inv.ExpiresAt}
		return nil
	})
	if err != nil {
		return IssuedInvite{}, err
	}
	return out, nil
}
