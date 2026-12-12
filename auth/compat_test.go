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
	tr := newTranscript()
	record := tr.record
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
	return tr.String()
}

// transcript writes answers down with the random ids and tokens replaced by placeholders: status, every header, body.
type transcript struct {
	out strings.Builder
	ids map[string]string
}

func newTranscript() *transcript { return &transcript{ids: map[string]string{}} }

var (
	transcriptIDs    = regexp.MustCompile(`\b(per|acc|pk|inv|ses)_[a-z2-7]{16}\b`)
	transcriptTokens = regexp.MustCompile(`[A-Za-z0-9_-]{43}`)
)

func (tr *transcript) norm(s string) string {
	s = transcriptIDs.ReplaceAllStringFunc(s, func(id string) string {
		if _, ok := tr.ids[id]; !ok {
			prefix, _, _ := strings.Cut(id, "_")
			tr.ids[id] = fmt.Sprintf("<%s%d>", prefix, len(tr.ids)+1)
		}
		return tr.ids[id]
	})
	return transcriptTokens.ReplaceAllString(s, "<token>")
}

func (tr *transcript) record(step string, rec *httptest.ResponseRecorder) {
	fmt.Fprintf(&tr.out, "== %s\n%d\n", step, rec.Code)
	keys := make([]string, 0, len(rec.Header()))
	for k := range rec.Header() {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range rec.Header()[k] {
			fmt.Fprintf(&tr.out, "%s: %s\n", k, tr.norm(v))
		}
	}
	fmt.Fprintf(&tr.out, "%s\n", tr.norm(rec.Body.String()))
}

func (tr *transcript) String() string { return tr.out.String() }

// v050BrowserTranscript runs a browser through the answers v0.5.0 added (device links, sessions, the passkey rows
// with Options.Apps), with the native options on, and returns what it saw as browserTranscript does.
func v050BrowserTranscript(t *testing.T, e *env) string {
	t.Helper()
	tr := newTranscript()
	phone, laptop := newDevice(), newDevice()
	b := e.browser()
	tr.record("register/finish (setup)", b.register(phone, e.setupLink(), "Alice", "The Example Family"))
	rec := b.do(http.MethodPost, "/api/me/device-links", nil)
	tr.record("POST /api/me/device-links", rec)
	token := tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t=")
	tr.record("GET /api/me/device-links", b.do(http.MethodGet, "/api/me/device-links", nil))
	other := e.browser()
	other.ua = chromeMac
	tr.record("POST /api/auth/token (device)", other.do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}))
	tr.record("register/finish (device)", other.register(laptop, token, "", ""))
	tr.record("GET /api/me/passkeys", other.do(http.MethodGet, "/api/me/passkeys", nil))
	rec = other.do(http.MethodGet, "/api/me/sessions", nil)
	tr.record("GET /api/me/sessions", rec)
	sessions := decodeAs[[]sessionRow](t, rec)
	require.Len(t, sessions, 2)
	rec = b.do(http.MethodPost, "/api/me/device-links", nil)
	link := decodeAs[linkBody](t, rec)
	tr.record("DELETE /api/me/device-links/{id}", b.do(http.MethodDelete, "/api/me/device-links/"+link.ID, nil))
	tr.record("DELETE /api/me/sessions/{id} (another)", other.do(http.MethodDelete, "/api/me/sessions/"+sessions[1].ID, nil))
	tr.record("GET /api/me", other.do(http.MethodGet, "/api/me", nil))
	tr.record("POST /api/me/sessions/revoke", other.do(http.MethodPost, "/api/me/sessions/revoke", nil))
	tr.record("DELETE /api/me/sessions/{id} (current)", other.do(http.MethodDelete, "/api/me/sessions/"+sessions[0].ID, nil))
	return tr.String()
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
	on = newEnv(t, func(o *Options) { o.NativeSessions, o.DeviceLinks, o.Recovery, o.AppConnect = true, true, true, true })
	require.Equal(t, v043Transcript, browserTranscript(t, on), "app connect on too, for a browser")
}

// The answers v0.5.0 added are v0.5.0's for a browser, byte for byte, with app connect off and on.
func TestBrowserAnswersAreThoseOfV050(t *testing.T) {
	off := newEnv(t, native, func(o *Options) { o.AppConnect = false })
	require.Equal(t, v050Transcript, v050BrowserTranscript(t, off), "app connect off")
	require.Equal(t, v050Transcript, v050BrowserTranscript(t, newEnv(t, native)), "app connect on")
	attested := newEnv(t, native, func(o *Options) { o.AppAttest = &AppAttest{AppIDs: []string{testAppID}} })
	require.Equal(t, v050Transcript, v050BrowserTranscript(t, attested), "app connect with App Attest")
	android := newEnv(t, native, func(o *Options) {
		o.AppAttest = &AppAttest{AppIDs: []string{testAppID}}
		o.AndroidAttest = &AndroidAttest{Apps: testAndroidOptions().Apps}
	})
	require.Equal(t, v050Transcript, v050BrowserTranscript(t, android), "app connect with Android Key Attestation")
}

// v050Transcript is what v050BrowserTranscript saw on v0.5.0 (captured from that release's code).
const v050Transcript = `== register/finish (setup)
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff
{"person":{"id":"<per1>","name":"Alice","role":"owner","superadmin":true},"account":{"id":"<acc2>","name":"The Example Family"}}
== POST /api/me/device-links
201
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"id":"<inv3>","url":"https://hub.example.com/join#t=<token>","expires_at":"2026-11-21T12:00:00.000Z"}
== GET /api/me/device-links
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
[{"id":"<inv3>","created_at":"2026-11-20T12:00:00.000Z","expires_at":"2026-11-21T12:00:00.000Z"}]
== POST /api/auth/token (device)
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"kind":"device","name":"Alice","account_name":"The Example Family"}
== register/finish (device)
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff
{"person":{"id":"<per1>","name":"Alice","role":"owner","superadmin":true},"account":{"id":"<acc2>","name":"The Example Family"}}
== GET /api/me/passkeys
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
[{"id":"<pk4>","name":"Mac","created_at":"2026-11-20T12:00:00.000Z","last_used_at":"2026-11-20T12:00:00.000Z","app":null},{"id":"<pk5>","name":"Mac","created_at":"2026-11-20T12:00:00.000Z","last_used_at":"2026-11-20T12:00:00.000Z","app":null}]
== GET /api/me/sessions
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
[{"id":"<ses6>","kind":"browser","label":"Chrome on Mac","client":"Chrome","platform":"Mac","created_at":"2026-11-20T12:00:00.000Z","last_seen_at":"2026-11-20T12:00:00.000Z","expires_at":"2026-11-27T12:00:00.000Z","current":true},{"id":"<ses7>","kind":"browser","label":"Safari on Mac","client":"Safari","platform":"Mac","created_at":"2026-11-20T12:00:00.000Z","last_seen_at":"2026-11-20T12:00:00.000Z","expires_at":"2026-11-27T12:00:00.000Z","current":false}]
== DELETE /api/me/device-links/{id}
204
Cache-Control: no-store
X-Content-Type-Options: nosniff

== DELETE /api/me/sessions/{id} (another)
204
Cache-Control: no-store
X-Content-Type-Options: nosniff

== GET /api/me
200
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"person":{"id":"<per1>","name":"Alice","role":"owner","superadmin":true},"account":{"id":"<acc2>","name":"The Example Family"},"step_up_until":"2026-11-20T12:05:00.000Z"}
== POST /api/me/sessions/revoke
204
Cache-Control: no-store
Set-Cookie: __Host-fh_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict
X-Content-Type-Options: nosniff

== DELETE /api/me/sessions/{id} (current)
404
Cache-Control: no-store
Content-Type: application/json; charset=utf-8
X-Content-Type-Options: nosniff
{"error":"not_found","message":"no such session"}
`
