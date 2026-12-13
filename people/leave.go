package people

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/people/actorname"
)

// Deleting your own account (docs/NATIVE.md, "Deleting your own account"): with Options.SelfDelete, a signed-in person
// deletes themselves with DELETE /api/me. A member always may, an owner while another active owner of the account
// remains; the last owner deletes the account instead, and the superadmin's access is the operator's, on the server.
// The effect is the owner's removal of a member (RemoveMember): the person and their passkeys, sessions, grants and
// tokens go, with the application's Cascades, in one transaction. The account and its data stay.

// ActionMemberLeave is the audit action of a person who deleted their own account, written in the account; the actor
// and the target are the person, and "role" is the role they had.
const ActionMemberLeave = "account.member.leave"

// Error codes of DELETE /api/me, answered 409 with the JSON error form.
const (
	// CodeLastOwner refuses the account's last active owner: deleting the account (DELETE /api/account) is how they
	// leave.
	CodeLastOwner = "last_owner"
	// CodeSuperadmin refuses the superadmin: the operator manages their access on the server.
	CodeSuperadmin = "superadmin"
)

// Values of "self_delete" in GET /api/account (with Options.SelfDelete): whether the viewer may delete their own
// account now, or the code DELETE /api/me would refuse it with.
const (
	SelfDeleteAllowed    = "allowed"
	SelfDeleteLastOwner  = CodeLastOwner
	SelfDeleteSuperadmin = CodeSuperadmin
)

var (
	// ErrLastOwner is 409 last_owner.
	ErrLastOwner = NewError(http.StatusConflict, CodeLastOwner,
		"you are the last owner of the account: delete the account instead")
	// ErrSuperadminLeave is 409 superadmin.
	ErrSuperadminLeave = NewError(http.StatusConflict, CodeSuperadmin,
		"the superadmin cannot delete their own account here: the operator manages it on the server")
)

// leaveRefusal is why p may not delete their own account, given the people of their account at now, or nil: the
// superadmin never may, an owner only while another active owner of the account remains.
func leaveRefusal(p core.Person, members []core.Person, now time.Time) *APIError {
	switch {
	case p.Superadmin:
		return ErrSuperadminLeave
	case p.Role != core.RoleOwner:
		return nil
	}
	for _, o := range members {
		if o.ID != p.ID && o.AccountID == p.AccountID && o.Role == core.RoleOwner && o.Active(now) {
			return nil
		}
	}
	return ErrLastOwner
}

// selfDeleteState is the "self_delete" value of GET /api/account for p among members.
func selfDeleteState(p core.Person, members []core.Person, now time.Time) string {
	if ae := leaveRefusal(p, members, now); ae != nil {
		return ae.Code
	}
	return SelfDeleteAllowed
}

// Leave deletes person id of account a at their own request, from ip: their passkeys, sessions, grants and tokens go
// with them (store.PersonStore.Delete, with the application's Cascades), and the account and its data stay. The
// superadmin is ErrSuperadminLeave, the account's last active owner ErrLastOwner, a person of another account
// core.ErrNotFound. It does not look at Options.SelfDelete: the option only adds the route.
//
// One transaction: the rule is checked again inside it, and the other owners are locked, so two owners leaving at
// once conflict and the second finds itself the last. The audit entry (ActionMemberLeave) carries the person's name,
// read before the delete.
func (s *Service) Leave(ctx context.Context, a core.AccountID, id core.PersonID, ip string) error {
	now := s.now()
	return s.st.Tx(ctx, func(ctx context.Context) error {
		p, err := s.member(ctx, a, id)
		if err != nil {
			return err
		}
		members, err := s.Members(ctx, a)
		if err != nil {
			return err
		}
		if ae := leaveRefusal(p, members, now); ae != nil {
			return ae
		}
		for _, o := range members {
			if o.ID != id && o.Role == core.RoleOwner {
				if err := s.st.People().Lock(ctx, o.ID); err != nil {
					return fmt.Errorf("people: lock an owner: %w", err)
				}
			}
		}
		entry := actorname.Stamp(ctx, s.st.People(), core.AuditEntry{At: now, AccountID: a, Actor: id,
			Action: ActionMemberLeave, Target: string(id), Detail: map[string]string{"role": string(p.Role)}, IP: ip})
		if err := s.st.People().Delete(ctx, id); err != nil {
			return fmt.Errorf("people: delete yourself: %w", err)
		}
		return s.st.Audit().Append(ctx, entry)
	})
}

// mayLeave answers the refusals of DELETE /api/me (409) before step-up, as the role checks of the other routes do, so
// the last owner and the superadmin are told why rather than asked for a passkey. Leave checks again in its
// transaction.
func (s *Service) mayLeave(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := viewer(r)
		members, err := s.Members(r.Context(), v.Account.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if ae := leaveRefusal(v.Person, members, s.now()); ae != nil {
			writeError(w, ae)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// deleteMe is DELETE /api/me (Options.SelfDelete; session, step-up): the viewer deletes their own account, once
// confirm equals their display name. 204, and the session cookie is cleared (not for a native client's session,
// which has none); every session of the person ended with them.
func (s *Service) deleteMe(w http.ResponseWriter, r *http.Request) {
	v := viewer(r)
	var body confirmBody
	if err := decode(w, r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	if body.Confirm != v.Person.Name {
		s.fail(w, r, invalid("confirm must equal your name"))
		return
	}
	err := s.st.Tx(r.Context(), func(ctx context.Context) error {
		if err := s.stillSignedIn(ctx, v); err != nil {
			return err
		}
		return s.Leave(ctx, v.Account.ID, v.Person.ID, s.ip(r))
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if v.Session.Kind != core.SessionApp {
		http.SetCookie(w, &http.Cookie{Name: s.o.Brand.SessionCookie, Value: "", Path: "/", MaxAge: -1, Secure: true,
			HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	noContent(w)
}
