package people

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
)

type adminAccountJSON struct {
	ID        core.AccountID `json:"id"`
	Name      string         `json:"name"`
	Members   int            `json:"members"`
	CreatedAt string         `json:"created_at"`
	Owners    *[]ownerJSON   `json:"owners,omitempty"` // only with Options.Recovery
}

// ownerJSON is an owner of an account who is not a superadmin. recovery, their live recovery link or null, is there
// only when the viewer may recover them now (core.MayRecover).
type ownerJSON struct {
	ID   core.PersonID `json:"id"`
	Name string        `json:"name"`
	*memberRecoveryJSON
}

// ownersOf lists the owners of account a who are not superadmins, oldest first, with their recovery links as v may
// see them.
func (s *Service) ownersOf(ctx context.Context, v core.Viewer, a core.AccountID) (*[]ownerJSON, error) {
	people, err := s.Members(ctx, a)
	if err != nil {
		return nil, err
	}
	recs, err := s.recoveriesOf(ctx, a)
	if err != nil {
		return nil, err
	}
	out := []ownerJSON{}
	for _, p := range people {
		if p.Role != core.RoleOwner || p.Superadmin {
			continue
		}
		row := ownerJSON{ID: p.ID, Name: p.Name}
		if core.MayRecover(v.Person, p, recs.now) {
			rec, err := recs.row(ctx, p)
			if err != nil {
				return nil, err
			}
			row.memberRecoveryJSON = &memberRecoveryJSON{Recovery: rec}
		}
		out = append(out, row)
	}
	return &out, nil
}

// listAccounts is GET /api/admin/accounts: every account with counts, never its members or data. With
// Options.SingleAccount, the superadmin's own account only. With Options.Recovery, each row also lists the account's
// owners who are not superadmins (owners), whom the superadmin may recover.
func (s *Service) listAccounts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := s.Summaries(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.o.SingleAccount {
		mine := viewer(r).Account.ID
		list = slices.DeleteFunc(list, func(sum Summary) bool { return sum.Account.ID != mine })
	}
	reserved := []string{"id", "name", "members", "created_at"}
	if s.o.Recovery != nil {
		reserved = append(reserved, "owners")
	}
	rows := make([]json.RawMessage, 0, len(list))
	for _, sum := range list {
		out := adminAccountJSON{ID: sum.Account.ID, Name: sum.Account.Name, Members: sum.Members,
			CreatedAt: rfc3339(sum.Account.CreatedAt)}
		var err error
		if s.o.Recovery != nil {
			out.Owners, err = s.ownersOf(ctx, viewer(r), sum.Account.ID)
		}
		var row []byte
		if err == nil {
			row, err = json.Marshal(out)
		}
		if err == nil && s.o.Summaries != nil {
			var extra map[string]any
			if extra, err = s.o.Summaries.SummaryFields(ctx, sum.Account.ID); err == nil {
				row, err = withFields(row, extra, reserved...)
			}
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		rows = append(rows, row)
	}
	s.writeJSON(w, r, rows)
}

type createAccountBody struct {
	Name      string `json:"name"`
	OwnerName string `json:"owner_name"`
}

type accountRefJSON struct {
	ID   core.AccountID `json:"id"`
	Name string         `json:"name"`
}

type ownerInviteJSON struct {
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
}

type createdAccountJSON struct {
	Account accountRefJSON  `json:"account"`
	Invite  ownerInviteJSON `json:"invite"`
}

// createAccount is POST /api/admin/accounts (step-up): a new account and its owner's invite. The superadmin does
// not join it: only the invitee becomes its owner. The transaction checks the session again first (stillSignedIn).
func (s *Service) createAccount(w http.ResponseWriter, r *http.Request) {
	var body createAccountBody
	if err := decode(w, r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	v := viewer(r)
	var (
		acc core.Account
		inv IssuedInvite
	)
	err := s.st.Tx(r.Context(), func(ctx context.Context) error {
		if err := s.stillSignedIn(ctx, v); err != nil {
			return err
		}
		var err error
		acc, inv, err = s.CreateAccount(ctx, body.Name, body.OwnerName, v.Person.ID, s.ip(r))
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeJSON(w, r, createdAccountJSON{Account: accountRefJSON{ID: acc.ID, Name: acc.Name},
		Invite: ownerInviteJSON{URL: inv.URL, ExpiresAt: rfc3339(inv.ExpiresAt)}})
}

// adminDeleteAccount is DELETE /api/admin/accounts/{id} (step-up; not your own, which goes through DELETE
// /api/account): delete everything of another account, once confirm equals its name.
func (s *Service) adminDeleteAccount(w http.ResponseWriter, r *http.Request) {
	v := viewer(r)
	id := core.AccountID(r.PathValue("id"))
	if id == v.Account.ID {
		s.fail(w, r, NewError(http.StatusConflict, httpsec.CodeConflict, "delete your own account from the account page"))
		return
	}
	var body confirmBody
	if err := decode(w, r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	ctx := r.Context()
	acc, err := s.st.Accounts().Get(ctx, id)
	if errors.Is(err, core.ErrNotFound) {
		s.fail(w, r, NewError(http.StatusNotFound, httpsec.CodeNotFound, "no such account"))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if body.Confirm != acc.Name {
		s.fail(w, r, invalid("confirm must equal the account name"))
		return
	}
	if err := s.DeleteAccount(ctx, id, v.Person.ID, s.ip(r), "superadmin"); err != nil {
		s.fail(w, r, err)
		return
	}
	noContent(w)
}

// actionLoginFail is package auth's audit action for a failed sign-in: a system entry, as nobody is known yet.
const actionLoginFail = "auth.login.fail"

// systemAudit is GET /api/admin/audit?before=&limit=: system entries only, never an account's. A failed sign-in
// shows without its address: it may be anybody's, of any account.
func (s *Service) systemAudit(w http.ResponseWriter, r *http.Request) {
	before, limit, err := page(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := s.st.Audit().ListSystem(r.Context(), before, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i := range list {
		if list[i].Action == actionLoginFail {
			list[i].IP = ""
		}
	}
	s.writeAudit(w, r, list)
}
