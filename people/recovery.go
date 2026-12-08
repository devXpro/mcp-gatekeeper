package people

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
	"github.com/devXpro/mcp-gatekeeper/people/actorname"
)

// Recovery links (docs/NATIVE.md, "Recovery links"): with Options.Recovery, an owner restores the access of a member
// or a co-owner of their account, and the superadmin that of an owner of any account (core.MayRecover). Whoever
// redeems the link becomes the person; package auth carries that out.

// Audit actions of recovery links, written in the account of the person the link restores.
const (
	ActionRecoveryCreate = "account.recovery.create"
	ActionRecoveryRevoke = "account.recovery.revoke"
)

// CodeRecoveryRefused is the error code of a recovery link the chain does not allow (core.MayRecover): yourself, a
// superadmin, an inactive person, a role it does not allow. Answered 403; its own code, not forbidden, which a CSRF
// refusal answers too.
const CodeRecoveryRefused = "recovery_refused"

// ErrRecoveryRefused is 403 recovery_refused.
var ErrRecoveryRefused = NewError(http.StatusForbidden, CodeRecoveryRefused,
	"you may not restore this person's access: the recovery chain does not allow it")

var (
	errNoRecovery = NewError(http.StatusNotFound, httpsec.CodeNotFound, "no live recovery link")
	errNoOwner    = NewError(http.StatusNotFound, httpsec.CodeNotFound, "no such owner")
)

// RecoveryIssuer makes recovery links; *auth.Auth implements it through the application's small adapter (its
// auth.IssuedInvite converts to IssuedInvite), like the Inviter.
type RecoveryIssuer interface {
	// IssueRecovery makes a recovery link for target, made by by; it checks core.MayRecover (a refusal wraps
	// core.ErrForbidden) and withdraws an older live link for target. Called with a context inside store.Store.Tx, it
	// joins that transaction.
	IssueRecovery(ctx context.Context, target, by core.PersonID) (IssuedInvite, error)
}

type recoveryRowJSON struct {
	ID        string        `json:"id"`
	CreatedAt string        `json:"created_at"`
	ExpiresAt string        `json:"expires_at"`
	CreatedBy personRefJSON `json:"created_by"`
}

// recoveries finds the live recovery links of account a whose rules hold at now, by the person they restore: unused,
// not withdrawn, unexpired, and the issuer may still recover the person (core.MayRecover with today's roles).
type recoveries struct {
	s      *Service
	now    time.Time
	links  map[core.PersonID]core.Invite
	people map[core.PersonID]*core.Person // issuers looked up, nil: gone
}

func (s *Service) recoveriesOf(ctx context.Context, a core.AccountID) (*recoveries, error) {
	list, err := s.st.Invites().ListByAccount(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("people: list the links: %w", err)
	}
	r := &recoveries{s: s, now: s.now(), links: map[core.PersonID]core.Invite{}, people: map[core.PersonID]*core.Person{}}
	for _, inv := range list {
		if inv.Kind == core.InviteRecovery && inv.PersonID != "" && r.now.Before(inv.ExpiresAt) {
			r.links[inv.PersonID] = inv // at most one is live; the newest wins otherwise
		}
	}
	return r, nil
}

// row is target's live recovery link as the lists show it, or nil.
func (r *recoveries) row(ctx context.Context, target core.Person) (*recoveryRowJSON, error) {
	inv, ok := r.links[target.ID]
	if !ok {
		return nil, nil //nolint:nilnil // no link is a JSON null
	}
	issuer, seen := r.people[inv.CreatedBy]
	if !seen {
		p, err := r.s.st.People().Get(ctx, inv.CreatedBy)
		switch {
		case err == nil:
			issuer = &p
		case !errors.Is(err, core.ErrNotFound):
			return nil, fmt.Errorf("people: the issuer of a recovery link: %w", err)
		}
		r.people[inv.CreatedBy] = issuer
	}
	if issuer == nil || !core.MayRecover(*issuer, target, r.now) {
		return nil, nil //nolint:nilnil // a link that cannot be redeemed is not listed
	}
	return &recoveryRowJSON{ID: inv.ID, CreatedAt: rfc3339(inv.CreatedAt), ExpiresAt: rfc3339(inv.ExpiresAt),
		CreatedBy: personRefJSON{ID: issuer.ID, Name: issuer.Name}}, nil
}

type issuedRecoveryJSON struct {
	ID        string        `json:"id"`
	URL       string        `json:"url"`
	ExpiresAt string        `json:"expires_at"`
	Person    personRefJSON `json:"person"`
}

// memberTarget is the person of the path in the viewer's account (404 otherwise).
func (s *Service) memberTarget(r *http.Request) (core.Person, error) {
	return s.member(r.Context(), viewer(r).Account.ID, core.PersonID(r.PathValue("id")))
}

// ownerTarget is the owner of the path, of any account; anyone else is 404, so the superadmin never learns another
// account's members.
func (s *Service) ownerTarget(r *http.Request) (core.Person, error) {
	p, err := s.st.People().Get(r.Context(), core.PersonID(r.PathValue("id")))
	if errors.Is(err, core.ErrNotFound) || err == nil && p.Role != core.RoleOwner {
		return core.Person{}, errNoOwner
	}
	return p, err
}

// issueRecovery is POST /api/account/members/{id}/recovery (owner, step-up) and POST /api/admin/owners/{id}/recovery
// (superadmin, step-up): a recovery link for the person, 201 with its URL, which is answered once and never stored,
// logged or audited. An older live link for the person is withdrawn. The transaction checks the viewer's session
// again first (stillSignedIn), so a session that a recovery of the viewer ended meanwhile makes no link.
func (s *Service) issueRecovery(target func(*http.Request) (core.Person, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := decode(w, r, &struct{}{}); err != nil {
			s.fail(w, r, err)
			return
		}
		p, err := target(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		v := viewer(r)
		now := s.now()
		if !core.MayRecover(v.Person, p, now) {
			s.fail(w, r, ErrRecoveryRefused)
			return
		}
		var inv IssuedInvite
		err = s.st.Tx(r.Context(), func(ctx context.Context) error {
			if err := s.stillSignedIn(ctx, v); err != nil {
				return err
			}
			var err error
			if inv, err = s.o.Recovery.IssueRecovery(ctx, p.ID, v.Person.ID); err != nil {
				return err
			}
			return s.st.Audit().Append(ctx, actorname.Stamp(ctx, s.st.People(), core.AuditEntry{At: now,
				AccountID: p.AccountID, Actor: v.Person.ID, Action: ActionRecoveryCreate, Target: string(p.ID),
				Detail: map[string]string{"invite": inv.ID}, IP: s.ip(r)}))
		})
		if errors.Is(err, core.ErrForbidden) {
			err = ErrRecoveryRefused // the issuer re-checked the chain with what the transaction read
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.writeJSONStatus(w, r, http.StatusCreated, issuedRecoveryJSON{ID: inv.ID, URL: inv.URL,
			ExpiresAt: rfc3339(inv.ExpiresAt), Person: personRefJSON{ID: p.ID, Name: p.Name}})
	}
}

// revokeRecovery is DELETE /api/account/members/{id}/recovery (owner) and DELETE /api/admin/owners/{id}/recovery
// (superadmin): withdraws every live recovery link of the person (one, unless an older release or another store
// left two), for whoever made one of them and for anyone who may recover the person now. 404 without a live link. It
// locks the person first, like IssueRecovery, so a link issued at the same time is either withdrawn or listed.
func (s *Service) revokeRecovery(target func(*http.Request) (core.Person, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := target(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		v := viewer(r)
		now := s.now()
		err = s.st.Tx(r.Context(), func(ctx context.Context) error {
			if err := s.st.People().Lock(ctx, p.ID); err != nil {
				return fmt.Errorf("people: lock the person: %w", err)
			}
			list, err := s.st.Invites().ListByAccount(ctx, p.AccountID)
			if err != nil {
				return fmt.Errorf("people: list the links: %w", err)
			}
			live := slices.DeleteFunc(list, func(inv core.Invite) bool {
				return inv.Kind != core.InviteRecovery || inv.PersonID != p.ID || !now.Before(inv.ExpiresAt)
			})
			if len(live) == 0 {
				return errNoRecovery
			}
			made := slices.ContainsFunc(live, func(inv core.Invite) bool { return inv.CreatedBy == v.Person.ID })
			if !made && !core.MayRecover(v.Person, p, now) {
				return ErrRecoveryRefused
			}
			for _, inv := range live {
				if err := s.st.Invites().Revoke(ctx, inv.ID, now); err != nil {
					return fmt.Errorf("people: withdraw a recovery link: %w", err)
				}
				err := s.st.Audit().Append(ctx, actorname.Stamp(ctx, s.st.People(), core.AuditEntry{At: now,
					AccountID: p.AccountID, Actor: v.Person.ID, Action: ActionRecoveryRevoke, Target: string(p.ID),
					Detail: map[string]string{"invite": inv.ID}, IP: s.ip(r)}))
				if err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		noContent(w)
	}
}
