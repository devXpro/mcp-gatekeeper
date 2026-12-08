package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// browserTranscript runs a browser through every answer that sets, rotates or clears the session cookie (and the
// sign-in answers), and returns what it saw with the random ids and tokens replaced by placeholders: status, every
// header, body.
func browserTranscript(t *testing.T, e *env) string {
	t.Helper()
	var out strings.Builder
	ids := map[string]string{}
	idRe := regexp.MustCompile(`\b(per|acc|pk|inv)_[a-z2-7]{16}\b`)
	tokRe := regexp.MustCompile(`[A-Za-z0-9_-]{43}`)
	norm := func(s string) string {
		s = idRe.ReplaceAllStringFunc(s, func(id string) string {
			if _, ok := ids[id]; !ok {
				prefix, _, _ := strings.Cut(id, "_")
				ids[id] = fmt.Sprintf("<%s%d>", prefix, len(ids)+1)
			}
			return ids[id]
		})
		return tokRe.ReplaceAllString(s, "<token>")
	}
	record := func(step string, rec *httptest.ResponseRecorder) {
		fmt.Fprintf(&out, "== %s\n%d\n", step, rec.Code)
		keys := make([]string, 0, len(rec.Header()))
		for k := range rec.Header() {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, v := range rec.Header()[k] {
				fmt.Fprintf(&out, "%s: %s\n", k, norm(v))
			}
		}
		fmt.Fprintf(&out, "%s\n", norm(rec.Body.String()))
	}
	phone, mac := newDevice(), newDevice()
	b := e.browser()
	record("register/finish (setup)", b.register(phone, e.setupLink(), "Alice", "The Example Family"))
	record("GET /api/me", b.do(http.MethodGet, "/api/me", nil))
	other := e.browser()
	record("login/finish", other.login(phone))
	record("me/passkeys/finish", other.addPasskey(mac, ""))
	me := decodeAs[struct {
		Person struct {
			ID string `json:"id"`
		} `json:"person"`
		Account struct {
			ID string `json:"id"`
		} `json:"account"`
	}](t, other.do(http.MethodGet, "/api/me", nil))
	pks, err := e.st.Passkeys().ListByPerson(context.Background(), core.PersonID(me.Person.ID))
	require.NoError(t, err)
	require.Len(t, pks, 2)
	record("DELETE /api/me/passkeys/{id}", other.do(http.MethodDelete, "/api/me/passkeys/"+pks[1].ID, nil))
	record("POST /api/me/sessions/revoke", other.do(http.MethodPost, "/api/me/sessions/revoke", map[string]any{}))
	record("POST /api/auth/logout", other.do(http.MethodPost, "/api/auth/logout", nil))
	record("POST /api/auth/logout (signed out)", other.do(http.MethodPost, "/api/auth/logout", nil))
	inv, err := e.a.IssueInvite(context.Background(), core.InviteMember, core.AccountID(me.Account.ID), "Bella",
		core.PersonID(me.Person.ID))
	require.NoError(t, err)
	token := tokenOf(t, inv.URL, testOrigin+"/join#t=")
	guest := e.browser()
	record("POST /api/auth/token", guest.do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}))
	record("register/finish (member)", guest.register(newDevice(), token, "", ""))
	record("GET /api/me (member)", guest.do(http.MethodGet, "/api/me", nil))
	return out.String()
}

// v043Transcript is what browserTranscript saw on v0.4.3 (captured from that release's code).
const v043Transcript = `== register/finish (setup)
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff
{"person":{"id":"<per1>","name":"Alice","role":"owner","superadmin":true},"account":{"id":"<acc2>","name":"The Example Family"}}
== GET /api/me
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"person":{"id":"<per1>","name":"Alice","role":"owner","superadmin":true},"account":{"id":"<acc2>","name":"The Example Family"},"step_up_until":"2026-11-20T12:05:00.000Z"}
== login/finish
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff
{"person":{"id":"<per1>","name":"Alice","role":"owner","superadmin":true},"account":{"id":"<acc2>","name":"The Example Family"}}
== me/passkeys/finish
201
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"id":"<pk3>","name":"Mac","created_at":"2026-11-20T12:00:00.000Z","last_used_at":null}
== DELETE /api/me/passkeys/{id}
204
Cache-Control: no-store
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff

== POST /api/me/sessions/revoke
204
Cache-Control: no-store
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff

== POST /api/auth/logout
204
Cache-Control: no-store
Set-Cookie: __Host-fh_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff

== POST /api/auth/logout (signed out)
204
Cache-Control: no-store
Set-Cookie: __Host-fh_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff

== POST /api/auth/token
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"kind":"member","name":"Bella","account_name":"The Example Family"}
== register/finish (member)
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff
{"person":{"id":"<per4>","name":"Bella","role":"member","superadmin":false},"account":{"id":"<acc2>","name":"The Example Family"}}
== GET /api/me (member)
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"person":{"id":"<per4>","name":"Bella","role":"member","superadmin":false},"account":{"id":"<acc2>","name":"The Example Family"},"step_up_until":"2026-11-20T12:05:00.000Z"}
`

// The answers of a browser are v0.4.3's, byte for byte (bodies and headers), with every option of native clients off
// and with them on (docs/NATIVE.md: "With every option off, every existing answer is v0.4.3's").
func TestBrowserAnswersAreThoseOfV043(t *testing.T) {
	require.Equal(t, v043Transcript, browserTranscript(t, newEnv(t)), "every option off")
	on := newEnv(t, func(o *Options) {
		o.NativeSessions, o.DeviceLinks, o.OperatorLinks = true, true, true
		o.ExtraOrigins = []string{"https://app." + testHost}
	})
	require.Equal(t, v043Transcript, browserTranscript(t, on), "the native options on, for a browser")
}
