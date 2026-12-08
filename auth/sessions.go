package auth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
)

// "Where you are signed in" (docs/NATIVE.md, "Sessions"): a person lists their own live sessions, of a browser or an
// app, and ends any of them. A session's public id is core.SessionID of its hash; neither the token nor the hash ever
// leaves the server.

var errSessionNotFound = &apiError{status: http.StatusNotFound, code: httpsec.CodeNotFound, message: "no such session",
	cause: core.ErrNotFound}

// nativeUA is the start of a native client's User-Agent: "<Product>/<version> (<model>; <system> <version>)". The
// model and the system are 1 to 40 of letters, digits, space, '.', ',', '_' and '-', starting with a letter or digit:
// the model is shown as the session's platform, so nothing that could pass for another text (bidirectional controls,
// look-alike letters, line breaks) gets through. A User-Agent that does not match is labelled from the platform table.
var nativeUA = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,39})/([0-9A-Za-z.+-]{1,20}) ` +
	`\(([A-Za-z0-9][A-Za-z0-9 .,_-]{0,39}); ([A-Za-z0-9][A-Za-z0-9 .,_-]{0,39})\)`)

// browsers name a browser by its User-Agent, first match wins: the markers of the browsers built on another's engine
// come before that engine's.
var browsers = []struct {
	markers []string
	name    string
}{
	{[]string{"EdgiOS/", "EdgA/", "Edg/"}, "Edge"},
	{[]string{"OPR/", "OPiOS/"}, "Opera"},
	{[]string{"SamsungBrowser/"}, "Samsung Internet"},
	{[]string{"YaBrowser/"}, "Yandex Browser"},
	{[]string{"FxiOS/", "Firefox/"}, "Firefox"},
	{[]string{"CriOS/", "Chrome/"}, "Chrome"},
	{[]string{"Safari/"}, "Safari"},
}

// platformOf is the platform in a User-Agent (the table passkey names use), or "".
func platformOf(userAgent string) string {
	for _, p := range platforms {
		if strings.Contains(userAgent, p.marker) {
			return p.name
		}
	}
	return ""
}

func browserOf(userAgent string) string {
	for _, b := range browsers {
		for _, m := range b.markers {
			if strings.Contains(userAgent, m) {
				return b.name
			}
		}
	}
	return ""
}

// sessionLabel names a session for people: the client (the app, by Options.Apps or its product, or the browser) and
// the platform, both "" when unknown, and an English label made of them.
func (a *Auth) sessionLabel(kind core.SessionKind, userAgent string) (client, platform, label string) {
	what := "Browser"
	if kind == core.SessionApp {
		what = "App"
		if m := nativeUA.FindStringSubmatch(userAgent); m != nil {
			client, platform = cmp.Or(a.appByProduct(m[1]), m[1]), m[3]
		} else {
			platform = platformOf(userAgent)
		}
	} else {
		client, platform = browserOf(userAgent), platformOf(userAgent)
	}
	switch {
	case client != "" && platform != "":
		label = client + " on " + platform
	case client != "":
		label = client
	case platform != "":
		label = what + " on " + platform
	default:
		label = what
	}
	return client, platform, label
}

type sessionJSON struct {
	ID         string           `json:"id"`
	Kind       core.SessionKind `json:"kind"`
	Label      string           `json:"label"`
	Client     *string          `json:"client"`
	Platform   *string          `json:"platform"`
	CreatedAt  string           `json:"created_at"`
	LastSeenAt string           `json:"last_seen_at"`
	ExpiresAt  string           `json:"expires_at"`
	Current    bool             `json:"current"`
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// liveSessions are the sessions of person p that are neither past their absolute end nor idle for too long.
func (a *Auth) liveSessions(ctx context.Context, p core.PersonID, now time.Time) ([]core.Session, error) {
	list, err := a.st.Sessions().ListByPerson(ctx, p)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(s core.Session) bool {
		return !now.Before(s.ExpiresAt) || !now.Before(s.LastSeenAt.Add(IdleTimeout))
	}), nil
}

// listSessions is GET /api/me/sessions: the signed-in person's live sessions, the current one first, then by the
// time they were last seen, newest first.
func (a *Auth) listSessions(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r)
	list, err := a.liveSessions(r.Context(), v.Person.ID, a.now())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	current := func(s core.Session) bool { return string(s.IDHash) == string(v.Session.IDHash) }
	if !slices.ContainsFunc(list, current) {
		list = append(list, v.Session) // the request's own session, even when the store's list missed it
	}
	slices.SortFunc(list, func(x, y core.Session) int {
		if cx, cy := current(x), current(y); cx != cy {
			if cx {
				return -1
			}
			return 1
		}
		return cmp.Or(y.LastSeenAt.Compare(x.LastSeenAt), strings.Compare(core.SessionID(x.IDHash), core.SessionID(y.IDHash)))
	})
	out := make([]sessionJSON, 0, len(list))
	for _, s := range list {
		kind := kindOf(s)
		client, platform, label := a.sessionLabel(kind, s.UserAgent)
		out = append(out, sessionJSON{ID: core.SessionID(s.IDHash), Kind: kind, Label: label, Client: optString(client),
			Platform: optString(platform), CreatedAt: rfc3339(s.CreatedAt), LastSeenAt: rfc3339(s.LastSeenAt),
			ExpiresAt: rfc3339(s.ExpiresAt), Current: current(s)})
	}
	writeJSON(w, http.StatusOK, out)
}

// deleteSession is DELETE /api/me/sessions/{id}: ends one of the person's own sessions. The current one ends like a
// logout (a browser's cookie is cleared); another one needs a step-up, so a stolen session without the passkey cannot
// sign the real person out. An unknown, expired or someone else's session is 404.
func (a *Auth) deleteSession(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r)
	now := a.now()
	id := r.PathValue("id")
	var target core.Session
	if id == core.SessionID(v.Session.IDHash) {
		target = v.Session
	} else {
		list, err := a.liveSessions(r.Context(), v.Person.ID, now)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		i := slices.IndexFunc(list, func(s core.Session) bool { return core.SessionID(s.IDHash) == id })
		if i < 0 {
			a.fail(w, r, errSessionNotFound)
			return
		}
		if !now.Before(v.Session.StepUpUntil) {
			a.fail(w, r, errStepUp)
			return
		}
		target = list[i]
	}
	if err := a.st.Sessions().Delete(context.WithoutCancel(r.Context()), target.IDHash); err != nil &&
		!errors.Is(err, core.ErrNotFound) {
		a.fail(w, r, err)
		return
	}
	entry := core.AuditEntry{At: now, AccountID: v.Account.ID, Actor: v.Person.ID, Target: string(v.Person.ID),
		IP: a.clientIP(r)}
	if string(target.IDHash) == string(v.Session.IDHash) {
		entry.Action = "auth.logout"
		a.audit(r.Context(), entry)
		if kindOf(v.Session) == core.SessionBrowser {
			a.ClearSessionCookie(w)
		}
	} else {
		entry.Action, entry.Detail = "auth.session.revoke", map[string]string{"session": id}
		a.audit(r.Context(), entry)
	}
	w.WriteHeader(http.StatusNoContent)
}
