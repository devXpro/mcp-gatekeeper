package auth

import (
	"net/http"
	"strings"
	"time"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// A session travels by one of two transports (docs/NATIVE.md, "Native session transport"): the cookie of a browser,
// or a native client's "Authorization: Session <token>" with Options.NativeSessions. A session works only with the
// transport that created it (core.Session.Kind).

// credential is how r presents its session. header is true for a request whose Authorization header has the Session
// scheme (with NativeSessions): the cookie is then not read at all. ok is false when there is no usable token: no
// cookie, or a Session header that is malformed or not alone.
func (a *Auth) credential(r *http.Request) (token string, kind core.SessionKind, header, ok bool) {
	if a.native {
		values := r.Header.Values("Authorization")
		for _, v := range values {
			if scheme, _, _ := strings.Cut(v, " "); strings.EqualFold(scheme, SessionScheme) {
				header = true
			}
		}
		if header {
			if len(values) != 1 {
				return "", core.SessionApp, true, false
			}
			_, tok, _ := strings.Cut(values[0], " ")
			return tok, core.SessionApp, true, wellFormedToken(tok)
		}
	}
	ck, err := r.Cookie(a.brand.SessionCookie)
	if err != nil || !wellFormedToken(ck.Value) {
		return "", core.SessionBrowser, false, false
	}
	return ck.Value, core.SessionBrowser, false, true
}

// kindOf is a session's kind; a session stored without one is a browser's.
func kindOf(s core.Session) core.SessionKind {
	if s.Kind == "" {
		return core.SessionBrowser
	}
	return s.Kind
}

// transport is the session kind a finish asks for with session_transport: "cookie" (or nothing) for a browser,
// "header" for a native client while NativeSessions is on; anything else is 400 invalid.
func (a *Auth) transport(v string) (core.SessionKind, error) {
	switch v {
	case "", "cookie":
		return core.SessionBrowser, nil
	case "header":
		if a.native {
			return core.SessionApp, nil
		}
		return "", invalid(`session_transport "header" is not enabled on this %s`, a.brand.AppWord())
	}
	return "", invalid(`session_transport must be "cookie" or "header"`)
}

// sessionTokenJSON hands a native client its session: the token, once, in the answer that opened or rotated it.
type sessionTokenJSON struct {
	ID                 string           `json:"id"`
	Token              string           `json:"token"`
	Kind               core.SessionKind `json:"kind"`
	ExpiresAt          string           `json:"expires_at"`
	IdleTimeoutSeconds int              `json:"idle_timeout_seconds"`
}

func sessionTokenOf(token string, s core.Session) *sessionTokenJSON {
	return &sessionTokenJSON{ID: core.SessionID(s.IDHash), Token: token, Kind: kindOf(s), ExpiresAt: rfc3339(s.ExpiresAt),
		IdleTimeoutSeconds: int(IdleTimeout / time.Second)}
}

// signedIn answers a sign-in or a registration: a browser's session in its cookie, a native client's in the body.
func (a *Auth) signedIn(w http.ResponseWriter, token string, s core.Session, p core.Person, acc core.Account) {
	out := signedInJSON{Person: personOf(p), Account: accountOf(acc)}
	if kindOf(s) == core.SessionApp {
		out.Session = sessionTokenOf(token, s)
	} else {
		a.setSessionCookie(w, token)
	}
	writeJSON(w, http.StatusOK, out)
}

// rotated answers a request that rotated its session (rotateIn): a browser gets 204 and the new cookie until the
// session's absolute end, a native client 200 and the new token.
func (a *Auth) rotated(w http.ResponseWriter, token string, s core.Session, now time.Time) {
	if kindOf(s) == core.SessionApp {
		writeJSON(w, http.StatusOK, struct {
			Session *sessionTokenJSON `json:"session"`
		}{sessionTokenOf(token, s)})
		return
	}
	a.setSessionCookieFor(w, token, s.ExpiresAt.Sub(now))
	w.WriteHeader(http.StatusNoContent)
}
