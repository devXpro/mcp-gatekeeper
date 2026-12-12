package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/adminsock"
	"github.com/devXpro/mcp-gatekeeper/core"
)

// The native clients of docs/NATIVE.md: the Authorization: Session transport, the sessions list, device links,
// recovery links, app names, extra origins, operator links and discovery.

const (
	appUA     = "ExampleApp/1.0.0 (iPhone; iOS 26.1)"
	appName   = "Example App"
	appAAGUID = "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f"
	chromeMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)

// native turns on everything of native clients.
func native(o *Options) {
	o.NativeSessions, o.DeviceLinks, o.OperatorLinks, o.Recovery, o.AppConnect = true, true, true, true, true
	o.Apps = []App{{Name: appName, AAGUID: appAAGUID, Product: "ExampleApp"}}
}

// app is a native client: no Origin, no cookies, its own User-Agent; it sends its token in the Authorization header
// once it has one (useToken).
func (e *env) app() *browser {
	b := e.browser()
	b.origin, b.ua = "", appUA
	return b
}

func (b *browser) useToken(token string) {
	b.e.secret(token)
	b.header.Set("Authorization", "Session "+token)
}

// appDevice is a device whose authenticator reports the app's AAGUID, without backup flags, as the app's own
// authenticator does.
func appDevice() *device {
	d := newDevice()
	d.auth.Options.BackupEligible, d.auth.Options.BackupState = false, false
	raw, err := hex.DecodeString(strings.ReplaceAll(appAAGUID, "-", ""))
	if err != nil {
		panic(err)
	}
	copy(d.auth.Aaguid[:], raw)
	return d
}

type tokenBody struct {
	Session *struct {
		ID                 string `json:"id"`
		Token              string `json:"token"`
		Kind               string `json:"kind"`
		ExpiresAt          string `json:"expires_at"`
		IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
	} `json:"session"`
	Person personBody `json:"person"`
}

// loginApp signs the app in with the device over the header transport and makes it use the token.
func (b *browser) loginApp(d *device) tokenBody {
	b.e.t.Helper()
	opts := b.begin("/api/auth/login/begin", map[string]any{})
	rec := b.do(http.MethodPost, "/api/auth/login/finish",
		map[string]any{"credential": d.get(b.e.t, opts), "session_transport": "header"})
	wantStatus(b.e.t, rec, http.StatusOK)
	require.Empty(b.e.t, rec.Header().Values("Set-Cookie"), "the header transport sends no cookie")
	out := decodeAs[tokenBody](b.e.t, rec)
	require.NotNil(b.e.t, out.Session, "%s", rec.Body)
	b.useToken(out.Session.Token)
	return out
}

// registerApp redeems a link with the device over the header transport and makes the app use the token.
func (b *browser) registerApp(d *device, token string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	opts := b.begin("/api/auth/register/begin", map[string]string{"token": token})
	rec := b.do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": d.create(b.e.t, opts), "session_transport": "header"})
	if rec.Code == http.StatusOK {
		out := decodeAs[tokenBody](b.e.t, rec)
		require.NotNil(b.e.t, out.Session)
		b.useToken(out.Session.Token)
	}
	return rec
}

func TestHeaderTransportSignsIn(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)

	app := e.app()
	got := app.loginApp(phone)
	s := got.Session
	assert.Equal(t, admin.Person.ID, got.Person.ID)
	assert.Regexp(t, `^ses_[a-z2-7]{16}$`, s.ID)
	assert.True(t, wellFormedToken(s.Token))
	assert.Equal(t, "app", s.Kind)
	assert.Equal(t, rfc3339(e.clock.Now().Add(AbsoluteTimeout)), s.ExpiresAt)
	assert.Equal(t, 43200, s.IdleTimeoutSeconds)
	assert.Equal(t, core.SessionID(sessionHash(core.SessionApp, s.Token)), s.ID)
	stored, err := e.st.Sessions().Get(context.Background(), sessionHash(core.SessionApp, s.Token))
	require.NoError(t, err)
	assert.Equal(t, core.SessionApp, stored.Kind)
	assert.Equal(t, appUA, stored.UserAgent)

	rec := app.do(http.MethodGet, "/api/me", nil)
	wantStatus(t, rec, http.StatusOK)
	assert.Equal(t, admin.Person.ID, decodeAs[meBody](t, rec).Person.ID)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	wantStatus(t, app.do(http.MethodPost, "/test/write", nil), http.StatusNoContent)
	wantStatus(t, web.do(http.MethodGet, "/api/me", nil), http.StatusOK)

	// The CSRF header is required of a native client too; it sends no Origin and passes.
	app.csrf = false
	wantError(t, app.do(http.MethodPost, "/test/write", nil), http.StatusForbidden, "forbidden")
	app.csrf = true

	// A finish's other values: "cookie" is the browser's answer, anything else is refused before the ceremony is
	// taken, so the same finish goes through once corrected.
	opts := app.begin("/api/auth/login/begin", map[string]any{})
	cred := phone.get(t, opts)
	wantError(t, app.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": cred,
		"session_transport": "pigeon"}), http.StatusBadRequest, "invalid")
	wantError(t, app.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": cred,
		"session_transport": 1}), http.StatusBadRequest, "invalid")
	b := e.browser()
	rec = b.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": cred, "session_transport": "cookie"})
	wantStatus(t, rec, http.StatusOK)
	assert.NotEmpty(t, b.cookie)
	assert.NotContains(t, rec.Body.String(), `"session"`)
}

func TestHeaderTransportIsOffByDefault(t *testing.T) {
	e := newEnv(t)
	phone := newDevice()
	web, _ := e.superadmin(phone)

	b := e.app()
	opts := b.begin("/api/auth/login/begin", map[string]any{})
	cred := phone.get(t, opts)
	wantError(t, b.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": cred,
		"session_transport": "header"}), http.StatusBadRequest, "invalid")
	rec := b.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": cred})
	wantStatus(t, rec, http.StatusOK)
	assert.NotEmpty(t, b.cookie, "the ceremony was not taken: the corrected finish signs in")

	// The Authorization header is never read: a cookie's value there is nobody, and next to the cookie it changes
	// nothing.
	h := e.browser()
	h.header.Set("Authorization", "Session "+web.cookie)
	wantError(t, h.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	web.header.Set("Authorization", "Session "+newToken())
	wantStatus(t, web.do(http.MethodGet, "/api/me", nil), http.StatusOK)

	// An app's session (made while the option was on) never works as a cookie.
	now := e.clock.Now()
	token := newToken()
	e.secret(token)
	require.NoError(t, e.st.Sessions().Create(context.Background(), core.Session{IDHash: hashToken(token),
		PersonID: e.st.firstPerson(t), CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), Kind: core.SessionApp}))
	c := e.browser()
	c.cookie = token
	wantError(t, c.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")

	// Without the option there is no discovery of it, and no routes of device links.
	d := e.a.Discovery()
	assert.False(t, d.NativeSessions)
	assert.False(t, d.DeviceLinks)
	assert.Equal(t, http.StatusNotFound, web.do(http.MethodGet, "/api/me/device-links", nil).Code)
}

// firstPerson is the id of some person in the store, for a test that needs one.
func (s *fakeStore) firstPerson(t *testing.T) core.PersonID {
	t.Helper()
	defer s.lock(context.Background())()
	for id := range s.d.people {
		return id
	}
	t.Fatal("no person")
	return ""
}

// Which credential counts (docs/NATIVE.md): a Session header decides alone; another scheme is ignored; the cookie
// otherwise; a session works only with the transport that made it.
func TestCredentialSelection(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, _ := e.superadmin(phone)
	app := e.app()
	token := app.loginApp(phone).Session.Token

	req := func(auth []string, cookie string) int {
		r := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/test/viewer", nil)
		r.RemoteAddr = "172.18.0.5:41234"
		for _, v := range auth {
			r.Header.Add("Authorization", v)
		}
		if cookie != "" {
			r.Header.Set("Cookie", cookieName+"="+cookie)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		return rec.Code
	}
	for _, tc := range []struct {
		name   string
		auth   []string
		cookie string
		want   int
	}{
		{"the app's token", []string{"Session " + token}, "", http.StatusOK},
		{"the scheme in any case", []string{"session " + token}, "", http.StatusOK},
		{"the scheme in capitals", []string{"SESSION " + token}, "", http.StatusOK},
		{"the cookie", nil, web.cookie, http.StatusOK},
		{"the header decides, the cookie is not read", []string{"Session " + newToken()}, web.cookie, http.StatusUnauthorized},
		{"a malformed header is nobody, even with a cookie", []string{"Session"}, web.cookie, http.StatusUnauthorized},
		{"two spaces", []string{"Session  " + token}, "", http.StatusUnauthorized},
		{"something after the token", []string{"Session " + token + " x"}, "", http.StatusUnauthorized},
		{"a short token", []string{"Session " + token[:42]}, "", http.StatusUnauthorized},
		{"two Authorization headers, one of them Session", []string{"Session " + token, "Basic dTpw"}, web.cookie,
			http.StatusUnauthorized},
		{"two Session headers", []string{"Session " + token, "Session " + token}, "", http.StatusUnauthorized},
		{"Bearer is ignored: the cookie decides", []string{"Bearer " + newToken()}, web.cookie, http.StatusOK},
		{"Basic from a proxy is ignored", []string{"Basic dTpw"}, web.cookie, http.StatusOK},
		{"Bearer alone is nobody", []string{"Bearer " + token}, "", http.StatusUnauthorized},
		{"two other schemes: the cookie decides", []string{"Bearer x", "Basic dTpw"}, web.cookie, http.StatusOK},
		{"an app token is no cookie", nil, token, http.StatusUnauthorized},
		{"a cookie value is no header token", []string{"Session " + web.cookie}, "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, req(tc.auth, tc.cookie))
		})
	}
	// Refusing a token sent the other way deletes nothing: both sessions still work.
	assert.Equal(t, http.StatusOK, req([]string{"Session " + token}, ""))
	assert.Equal(t, http.StatusOK, req(nil, web.cookie))
}

// The account API refuses an OAuth access token whatever the scheme (docs/NATIVE.md, the MCP door rows 3 and 4): an
// access token is not among the sessions.
func TestAccessTokensAreNoSessions(t *testing.T) {
	e := newEnv(t, native)
	web, _ := e.superadmin(newDevice())
	access := newToken() // an access token has the session token's shape and lives in another store
	b := e.app()
	b.header.Set("Authorization", "Bearer "+access)
	wantError(t, b.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	b.header.Set("Authorization", "Session "+access)
	wantError(t, b.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	web.header.Set("Authorization", "Bearer "+access)
	wantStatus(t, web.do(http.MethodGet, "/api/me", nil), http.StatusOK)
}

func TestHeaderRotationsAnswerTheNewToken(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	app := e.app()
	first := app.loginApp(phone).Session
	signedInAt := e.clock.Now()
	e.clock.Add(time.Minute)

	// Sign out on other devices: 200 with the app's new token, no cookie; every other session ends.
	rec := app.do(http.MethodPost, "/api/me/sessions/revoke", nil)
	wantStatus(t, rec, http.StatusOK)
	require.Empty(t, rec.Header().Values("Set-Cookie"))
	var rot tokenBody
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rot))
	require.NotNil(t, rot.Session)
	assert.Equal(t, `{"session":`, rec.Body.String()[:11], "only the session")
	assert.Equal(t, "app", rot.Session.Kind)
	assert.NotEqual(t, first.ID, rot.Session.ID, "a rotation gives a new id")
	assert.Equal(t, first.ExpiresAt, rot.Session.ExpiresAt, "the absolute end stays")
	wantError(t, app.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	wantError(t, web.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	app.useToken(rot.Session.Token)
	wantStatus(t, app.do(http.MethodGet, "/api/me", nil), http.StatusOK)
	s, err := e.st.Sessions().Get(context.Background(), sessionHash(core.SessionApp, rot.Session.Token))
	require.NoError(t, err)
	assert.Equal(t, core.SessionApp, s.Kind)
	assert.True(t, signedInAt.Equal(s.CreatedAt), "the sign-in time stays")
	assert.True(t, signedInAt.Add(StepUpWindow).Equal(s.StepUpUntil), "the step-up stays")
	assert.Equal(t, appUA, s.UserAgent)

	// Deleting a passkey from the app: the same.
	wantStatus(t, app.addPasskey(newDevice(), "Key"), http.StatusCreated)
	pks, err := e.st.Passkeys().ListByPerson(context.Background(), core.PersonID(admin.Person.ID))
	require.NoError(t, err)
	require.Len(t, pks, 2)
	rec = app.do(http.MethodDelete, "/api/me/passkeys/"+pks[1].ID, nil)
	wantStatus(t, rec, http.StatusOK)
	require.Empty(t, rec.Header().Values("Set-Cookie"))
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rot))
	wantError(t, app.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	app.useToken(rot.Session.Token)
	wantStatus(t, app.do(http.MethodGet, "/api/me", nil), http.StatusOK)

	// Logout ends the app's session without any cookie, also when the token is unknown by then.
	rec = app.do(http.MethodPost, "/api/auth/logout", nil)
	wantStatus(t, rec, http.StatusNoContent)
	require.Empty(t, rec.Header().Values("Set-Cookie"))
	wantError(t, app.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	rec = app.do(http.MethodPost, "/api/auth/logout", nil)
	wantStatus(t, rec, http.StatusNoContent)
	require.Empty(t, rec.Header().Values("Set-Cookie"))
	app.csrf = false
	wantError(t, app.do(http.MethodPost, "/api/auth/logout", nil), http.StatusForbidden, "forbidden")
}

// A step-up from the app keys its limits on the app's session, and works.
func TestHeaderStepUp(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	e.superadmin(phone)
	app := e.app()
	app.loginApp(phone)
	e.clock.Add(StepUpWindow + time.Second)
	wantError(t, app.do(http.MethodPost, "/test/danger", nil), http.StatusForbidden, "step_up_required")
	wantStatus(t, app.stepUp(phone), http.StatusOK)
	wantStatus(t, app.do(http.MethodPost, "/test/danger", nil), http.StatusNoContent)
	_, _, _, ok := e.a.credential(func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", app.header.Get("Authorization"))
		return r
	}())
	assert.True(t, ok)
	assert.NotEqual(t, "s:none", e.a.rateKey(func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", app.header.Get("Authorization"))
		return r
	}(), rateStepUpBegin))
}

type sessionRow struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"`
	Label      string  `json:"label"`
	Client     *string `json:"client"`
	Platform   *string `json:"platform"`
	CreatedAt  string  `json:"created_at"`
	LastSeenAt string  `json:"last_seen_at"`
	ExpiresAt  string  `json:"expires_at"`
	Current    bool    `json:"current"`
}

func TestSessionsList(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	e.clock.Add(time.Minute)
	laptop := e.browser()
	laptop.ua = chromeMac
	wantStatus(t, laptop.login(phone), http.StatusOK)
	e.clock.Add(time.Minute)
	app := e.app()
	app.loginApp(phone)
	// A session idle too long and one past its end are left out.
	now := e.clock.Now()
	for i, s := range []core.Session{
		{IDHash: hashToken(newToken()), CreatedAt: now.Add(-13 * time.Hour), LastSeenAt: now.Add(-IdleTimeout),
			ExpiresAt: now.Add(time.Hour)},
		{IDHash: hashToken(newToken()), CreatedAt: now.Add(-8 * 24 * time.Hour), LastSeenAt: now,
			ExpiresAt: now},
	} {
		s.PersonID = core.PersonID(admin.Person.ID)
		require.NoError(t, e.st.Sessions().Create(context.Background(), s), i)
	}
	e.clock.Add(time.Minute)
	wantStatus(t, web.do(http.MethodGet, "/api/me", nil), http.StatusOK) // web is seen last of the others

	rec := app.do(http.MethodGet, "/api/me/sessions", nil)
	wantStatus(t, rec, http.StatusOK)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	rows := decodeAs[[]sessionRow](t, rec)
	require.Len(t, rows, 3)
	str := func(p *string) string {
		if p == nil {
			return "<null>"
		}
		return *p
	}
	assert.True(t, rows[0].Current, "the current session first")
	assert.Equal(t, "app", rows[0].Kind)
	assert.Equal(t, appName+" on iPhone", rows[0].Label)
	assert.Equal(t, appName, str(rows[0].Client))
	assert.Equal(t, "iPhone", str(rows[0].Platform))
	assert.Equal(t, core.SessionID(sessionHash(core.SessionApp, strings.TrimPrefix(app.header.Get("Authorization"), "Session "))),
		rows[0].ID)
	assert.Equal(t, "Safari on Mac", rows[1].Label, "then by the time last seen, newest first")
	assert.False(t, rows[1].Current)
	assert.Equal(t, "browser", rows[1].Kind)
	assert.Equal(t, rfc3339(e.clock.Now()), rows[1].LastSeenAt)
	assert.Equal(t, "Chrome on Mac", rows[2].Label)
	assert.Equal(t, "Chrome", str(rows[2].Client))
	for _, r := range rows {
		assert.Regexp(t, `^ses_[a-z2-7]{16}$`, r.ID)
		assert.NotContains(t, rec.Body.String(), strings.TrimPrefix(app.header.Get("Authorization"), "Session "))
	}

	// Ending another session takes a step-up; the current one does not.
	e.clock.Add(StepUpWindow)
	wantError(t, app.do(http.MethodDelete, "/api/me/sessions/"+rows[2].ID, nil), http.StatusForbidden, "step_up_required")
	wantStatus(t, laptop.do(http.MethodGet, "/api/me", nil), http.StatusOK)
	wantStatus(t, app.stepUp(phone), http.StatusOK)
	rec = app.do(http.MethodDelete, "/api/me/sessions/"+rows[2].ID, nil)
	wantStatus(t, rec, http.StatusNoContent)
	assert.Empty(t, rec.Header().Values("Set-Cookie"))
	wantError(t, laptop.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	last := e.lastAudit()
	assert.Equal(t, "auth.session.revoke", last.Action)
	assert.Equal(t, map[string]string{"session": rows[2].ID}, last.Detail)
	wantError(t, app.do(http.MethodDelete, "/api/me/sessions/"+rows[2].ID, nil), http.StatusNotFound, "not_found")
	wantError(t, app.do(http.MethodDelete, "/api/me/sessions/ses_aaaaaaaaaaaaaaaa", nil), http.StatusNotFound, "not_found")

	// Someone else's session is not found, step-up or not.
	other := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Bella", core.PersonID(admin.Person.ID))
	theirs := decodeAs[[]sessionRow](t, other.do(http.MethodGet, "/api/me/sessions", nil))
	require.Len(t, theirs, 1)
	wantError(t, app.do(http.MethodDelete, "/api/me/sessions/"+theirs[0].ID, nil), http.StatusNotFound, "not_found")

	// The browser ends its own session: like a logout, the cookie is cleared.
	rec = web.do(http.MethodDelete, "/api/me/sessions/"+rows[1].ID, nil)
	wantStatus(t, rec, http.StatusNoContent)
	assert.Contains(t, rec.Header().Get("Set-Cookie"), "Max-Age=0")
	assert.Equal(t, "auth.logout", e.lastAudit().Action)
	wantError(t, web.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	// And the app its own, without a cookie.
	rec = app.do(http.MethodDelete, "/api/me/sessions/"+rows[0].ID, nil)
	wantStatus(t, rec, http.StatusNoContent)
	assert.Empty(t, rec.Header().Values("Set-Cookie"))
	wantError(t, app.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
}

func TestSessionLabels(t *testing.T) {
	a, err := New(Options{Site: testSite, Brand: testBrand, Store: newFakeStore(),
		Apps: []App{{Name: appName, Product: "ExampleApp"}}})
	require.NoError(t, err)
	for _, tc := range []struct {
		kind                    core.SessionKind
		ua                      string
		client, platform, label string
	}{
		{core.SessionApp, appUA, appName, "iPhone", appName + " on iPhone"},
		{core.SessionApp, "ExampleApp/1.2 (iPad; iPadOS 26.1) CFNetwork/1 Darwin/25", appName, "iPad", appName + " on iPad"},
		{core.SessionApp, "OtherApp/2.0.1+b7 (Pixel 9; Android 16)", "OtherApp", "Pixel 9", "OtherApp on Pixel 9"},
		{core.SessionApp, "OtherApp/2.0 CFNetwork/1 Darwin/25", "", "", "App"},
		{core.SessionApp, "CFNetwork (iPhone; iOS 26)", "", "iPhone", "App on iPhone"},
		{core.SessionApp, "", "", "", "App"},
		// The model and the system are letters, digits, space and .,_- only; anything else is labelled from the table.
		{core.SessionApp, "ExampleApp/1.0 (iPhone17,1; iOS 26.1)", appName, "iPhone17,1", appName + " on iPhone17,1"},
		{core.SessionApp, "ExampleApp/1.0 (iPhone\u202e; iOS 26.1)", "", "iPhone", "App on iPhone"},
		{core.SessionApp, "ExampleApp/1.0 (Ph\u043ene; iOS 26.1)", "", "", "App"}, // a Cyrillic o
		{core.SessionApp, "ExampleApp/1.0 ( iPhone; iOS 26.1)", "", "iPhone", "App on iPhone"},
		{core.SessionApp, "ExampleApp/1.0 (iPhone; iOS 26.1\u200f)", "", "iPhone", "App on iPhone"},
		{core.SessionBrowser, chromeMac, "Chrome", "Mac", "Chrome on Mac"},
		{core.SessionBrowser, safariIOS, "Safari", "iPhone", "Safari on iPhone"},
		{core.SessionBrowser, safariMac, "Safari", "Mac", "Safari on Mac"},
		{core.SessionBrowser, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Edge", "Windows", "Edge on Windows"},
		{core.SessionBrowser, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1", "Chrome", "iPhone", "Chrome on iPhone"},
		{core.SessionBrowser, "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox", "Linux", "Firefox on Linux"},
		{core.SessionBrowser, "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0 Mobile Safari/537.36", "Samsung Internet", "Android", "Samsung Internet on Android"},
		{core.SessionBrowser, "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 YaBrowser/25.0 Safari/537.36", "Yandex Browser", "Windows", "Yandex Browser on Windows"},
		{core.SessionBrowser, "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 OPR/120.0", "Opera", "ChromeOS", "Opera on ChromeOS"},
		{core.SessionBrowser, "curl/8.7.1", "", "", "Browser"},
		{core.SessionBrowser, "Something (Windows)", "", "Windows", "Browser on Windows"},
		{core.SessionBrowser, "Safari/605", "Safari", "", "Safari"},
	} {
		client, platform, label := a.sessionLabel(tc.kind, tc.ua)
		assert.Equal(t, []string{tc.client, tc.platform, tc.label}, []string{client, platform, label}, "%s %q", tc.kind, tc.ua)
	}
}

type linkBody struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

func TestDeviceLinks(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	alice := core.PersonID(admin.Person.ID)

	// Making one takes a step-up.
	e.clock.Add(StepUpWindow)
	wantError(t, web.do(http.MethodPost, "/api/me/device-links", nil), http.StatusForbidden, "step_up_required")
	wantStatus(t, web.stepUp(phone), http.StatusOK)
	rec := web.do(http.MethodPost, "/api/me/device-links", map[string]any{})
	wantStatus(t, rec, http.StatusCreated)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	link := decodeAs[linkBody](t, rec)
	token := tokenOf(t, link.URL, testOrigin+"/join#t=")
	e.secret(token)
	assert.Equal(t, rfc3339(e.clock.Now().Add(24*time.Hour)), link.ExpiresAt)
	assert.Equal(t, "auth.device-link.create", e.lastAudit().Action)
	assert.Equal(t, link.ID, e.lastAudit().Target)
	stored, ok := e.st.Invites().(fakeInvites).get(hashToken(token))
	require.True(t, ok)
	assert.Equal(t, core.InviteDevice, stored.Kind)
	assert.Equal(t, alice, stored.PersonID)
	assert.Equal(t, alice, stored.CreatedBy)
	assert.Equal(t, "Алиса", stored.Name)

	list := decodeAs[[]linkBody](t, web.do(http.MethodGet, "/api/me/device-links", nil))
	require.Len(t, list, 1)
	assert.Equal(t, link.ID, list[0].ID)
	assert.Empty(t, list[0].URL, "the URL is answered once")

	// What the link is: the person it adds a passkey to.
	b := e.app()
	rec = b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": token})
	wantStatus(t, rec, http.StatusOK)
	assert.JSONEq(t, `{"kind":"device","name":"Алиса","account_name":"Семья"}`, rec.Body.String())

	// The registration is the person's: their id as the user handle, their passkeys excluded; name and account_name
	// are ignored.
	opts := b.begin("/api/auth/register/begin", map[string]string{"token": token, "name": "Mallory", "account_name": "X"})
	var o struct {
		User struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"user"`
		Exclude []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	}
	require.NoError(t, json.Unmarshal(opts, &o))
	assert.Equal(t, base64.RawURLEncoding.EncodeToString([]byte(alice)), o.User.ID)
	assert.Equal(t, "Алиса", o.User.Name)
	require.Len(t, o.Exclude, 1)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(phone.cred.ID), o.Exclude[0].ID)

	// Redeeming it in the app adds the app's passkey, named after the app, and signs the app in.
	ipad := appDevice()
	rec = b.do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": ipad.create(t, opts), "session_transport": "header"})
	wantStatus(t, rec, http.StatusOK)
	got := decodeAs[tokenBody](t, rec)
	require.NotNil(t, got.Session)
	assert.Equal(t, string(alice), got.Person.ID)
	b.useToken(got.Session.Token)
	entry := e.lastAudit()
	assert.Equal(t, "auth.device", entry.Action)
	assert.Equal(t, alice, entry.Actor)
	assert.Equal(t, string(alice), entry.Target)
	pks := decodeAs[[]struct {
		ID   string  `json:"id"`
		Name string  `json:"name"`
		App  *string `json:"app"`
	}](t, b.do(http.MethodGet, "/api/me/passkeys", nil))
	require.Len(t, pks, 2)
	assert.Nil(t, pks[0].App)
	require.NotNil(t, pks[1].App)
	assert.Equal(t, appName, *pks[1].App)
	assert.Equal(t, appName, pks[1].Name)
	assert.Equal(t, map[string]string{"invite": link.ID, "passkey": pks[1].ID}, entry.Detail)
	wantStatus(t, web.do(http.MethodGet, "/api/me", nil), http.StatusOK)

	// Used: gone everywhere.
	wantError(t, b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}), http.StatusNotFound, "not_found")
	assert.Empty(t, decodeAs[[]linkBody](t, web.do(http.MethodGet, "/api/me/device-links", nil)))

	// At most 5 pending; withdrawing one makes room. Someone else's, or an unknown one, is not found.
	var ids []string
	for range maxDeviceLinks {
		rec := web.do(http.MethodPost, "/api/me/device-links", nil)
		wantStatus(t, rec, http.StatusCreated)
		l := decodeAs[linkBody](t, rec)
		e.secret(tokenOf(t, l.URL, testOrigin+"/join#t="))
		ids = append(ids, l.ID)
	}
	wantError(t, web.do(http.MethodPost, "/api/me/device-links", nil), http.StatusConflict, "conflict")
	bella := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Bella", alice)
	wantError(t, bella.do(http.MethodDelete, "/api/me/device-links/"+ids[0], nil), http.StatusNotFound, "not_found")
	assert.Empty(t, decodeAs[[]linkBody](t, bella.do(http.MethodGet, "/api/me/device-links", nil)))
	wantStatus(t, web.do(http.MethodDelete, "/api/me/device-links/"+ids[0], nil), http.StatusNoContent)
	assert.Equal(t, "auth.device-link.revoke", e.lastAudit().Action)
	wantError(t, web.do(http.MethodDelete, "/api/me/device-links/"+ids[0], nil), http.StatusNotFound, "not_found")
	wantError(t, web.do(http.MethodDelete, "/api/me/device-links/inv_unknown", nil), http.StatusNotFound, "not_found")
	assert.Len(t, decodeAs[[]linkBody](t, web.do(http.MethodGet, "/api/me/device-links", nil)), 4)
	wantStatus(t, web.do(http.MethodPost, "/api/me/device-links", nil), http.StatusCreated)

	// Device and recovery links are not account invites: their route does not withdraw them.
	inv, ok := e.st.Invites().(fakeInvites).byID(ids[1])
	require.True(t, ok)
	assert.Equal(t, core.InviteDevice, inv.Kind)
}

// byID finds an invite by its id.
func (r fakeInvites) byID(id string) (core.Invite, bool) {
	defer r.s.lock(context.Background())()
	inv, ok := r.s.d.invites[id]
	return inv, ok
}

// A device link of a person who is gone, disabled or past their term is dead; a link redeemed twice at once is used
// once.
func TestDeviceLinkRules(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	bella := e.invited(newDevice(), core.InviteMember, core.AccountID(admin.Account.ID), "Bella", core.PersonID(admin.Person.ID))
	makeLink := func(b *browser) string {
		rec := b.do(http.MethodPost, "/api/me/device-links", nil)
		wantStatus(t, rec, http.StatusCreated)
		token := tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t=")
		e.secret(token)
		return token
	}
	token := makeLink(bella)
	me := decodeAs[meBody](t, bella.do(http.MethodGet, "/api/me", nil))
	require.NoError(t, e.st.People().Disable(context.Background(), core.PersonID(me.Person.ID), e.clock.Now()))
	wantError(t, e.app().do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}), http.StatusNotFound,
		"not_found")
	wantError(t, e.app().do(http.MethodPost, "/api/auth/register/begin", map[string]string{"token": token}),
		http.StatusNotFound, "not_found")

	// Two redemptions at once: one wins, the other is not found.
	token = makeLink(web)
	const n = 2
	devices := []*device{newDevice(), newDevice()}
	apps := []*browser{e.app(), e.app()}
	bodies := make([]map[string]any, n)
	for i := range n {
		opts := apps[i].begin("/api/auth/register/begin", map[string]string{"token": token})
		bodies[i] = map[string]any{"credential": devices[i].create(t, opts), "session_transport": "header"}
	}
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { codes[i] = apps[i].do(http.MethodPost, "/api/auth/register/finish", bodies[i]).Code })
	}
	wg.Wait()
	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusNotFound}, codes)
	pks, err := e.st.Passkeys().ListByPerson(context.Background(), core.PersonID(admin.Person.ID))
	require.NoError(t, err)
	assert.Len(t, pks, 2, "one passkey added")
}

// recoveryFamily is Alice (superadmin, owner), Dana (co-owner) and Bella (member) of one account, and Carlos (owner)
// and Frank (member) of another, each signed in on a browser of their own.
type recoveryFamily struct {
	e                                  *env
	alice, dana, bella, carlos, frank  *browser
	aliceID, danaID, bellaID, carlosID core.PersonID
	frankID                            core.PersonID
	devices                            map[core.PersonID]*device
	family, other                      core.AccountID
}

func newRecoveryFamily(t *testing.T) *recoveryFamily {
	e := newEnv(t, native)
	f := &recoveryFamily{e: e, devices: map[core.PersonID]*device{}}
	phone := newDevice()
	var admin signedIn
	f.alice, admin = e.superadmin(phone)
	f.aliceID, f.family = core.PersonID(admin.Person.ID), core.AccountID(admin.Account.ID)
	f.devices[f.aliceID] = phone
	join := func(kind core.InviteKind, acc core.AccountID, name string, by core.PersonID) (*browser, core.PersonID) {
		d := newDevice()
		b := e.invited(d, kind, acc, name, by)
		id := core.PersonID(decodeAs[meBody](t, b.do(http.MethodGet, "/api/me", nil)).Person.ID)
		f.devices[id] = d
		return b, id
	}
	f.dana, f.danaID = join(core.InviteOwner, f.family, "Dana", f.aliceID)
	f.bella, f.bellaID = join(core.InviteMember, f.family, "Bella", f.aliceID)
	f.other = "acc_other22222222222"
	require.NoError(t, e.st.Accounts().Create(context.Background(), core.Account{ID: f.other, Name: "The Carlos Family",
		CreatedAt: e.clock.Now()}))
	f.carlos, f.carlosID = join(core.InviteOwner, f.other, "Carlos", f.aliceID)
	f.frank, f.frankID = join(core.InviteMember, f.other, "Frank", f.carlosID)
	return f
}

// recover issues a recovery link and returns its token.
func (f *recoveryFamily) recover(t *testing.T, target, by core.PersonID) string {
	t.Helper()
	inv, err := f.e.a.IssueRecovery(context.Background(), target, by)
	require.NoError(t, err)
	token := tokenOf(t, inv.URL, testOrigin+"/join#t=")
	f.e.secret(token)
	return token
}

func (f *recoveryFamily) setRole(id core.PersonID, role core.Role) {
	s := f.e.st
	defer s.lock(context.Background())()
	p := s.d.people[id]
	p.Role = role
	s.d.people[id] = p
}

func TestIssueRecoveryFollowsTheChain(t *testing.T) {
	f := newRecoveryFamily(t)
	ctx := context.Background()
	for _, pair := range [][2]core.PersonID{
		{f.aliceID, f.aliceID}, {f.danaID, f.aliceID}, {f.bellaID, f.danaID}, {f.bellaID, f.bellaID},
		{f.aliceID, f.frankID}, {f.danaID, f.carlosID}, {f.carlosID, f.bellaID},
	} {
		_, err := f.e.a.IssueRecovery(ctx, pair[1], pair[0])
		require.ErrorIs(t, err, ErrRecoveryRefused, "%s recovers %s", pair[0], pair[1])
		require.ErrorIs(t, err, core.ErrForbidden)
	}
	_, err := f.e.a.IssueRecovery(ctx, "per_nobody", f.aliceID)
	require.ErrorIs(t, err, core.ErrNotFound)

	first := f.recover(t, f.bellaID, f.danaID)
	stored, ok := f.e.st.Invites().(fakeInvites).get(hashToken(first))
	require.True(t, ok)
	assert.Equal(t, core.InviteRecovery, stored.Kind)
	assert.Equal(t, f.bellaID, stored.PersonID)
	assert.Equal(t, f.danaID, stored.CreatedBy)
	assert.Equal(t, f.family, stored.AccountID)
	assert.Equal(t, "Bella", stored.Name)
	assert.Equal(t, f.e.clock.Now().Add(24*time.Hour), stored.ExpiresAt)

	b := f.e.app()
	rec := b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": first})
	wantStatus(t, rec, http.StatusOK)
	assert.JSONEq(t, `{"kind":"recovery","name":"Bella","account_name":"Семья","issued_by":"Dana"}`, rec.Body.String())

	// A new link withdraws the older one.
	second := f.recover(t, f.bellaID, f.aliceID)
	wantError(t, b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": first}), http.StatusNotFound, "not_found")
	wantStatus(t, b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": second}), http.StatusOK)

	// The superadmin recovers an owner of another account; the co-owners recover each other.
	f.recover(t, f.carlosID, f.aliceID)
	f.recover(t, f.danaID, f.aliceID)
	f.recover(t, f.bellaID, f.aliceID)
}

func TestRecoveryRedemption(t *testing.T) {
	f := newRecoveryFamily(t)
	e := f.e
	ctx := context.Background()
	// What Bella had: a passkey, a browser session and a pending device link (which whoever held her passkey may have
	// made). What Dana made: a member invite, which stays.
	rec := f.bella.do(http.MethodPost, "/api/me/device-links", nil)
	wantStatus(t, rec, http.StatusCreated)
	deviceToken := tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t=")
	e.secret(deviceToken)
	danaInvite, err := e.a.IssueInvite(ctx, core.InviteMember, f.family, "Erin", f.danaID)
	require.NoError(t, err)
	e.secret(tokenOf(t, danaInvite.URL, testOrigin+"/join#t="))

	token := f.recover(t, f.bellaID, f.danaID)
	b := e.app()
	opts := b.begin("/api/auth/register/begin", map[string]string{"token": token, "name": "Mallory"})
	var o struct {
		User struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"user"`
		Exclude []json.RawMessage `json:"excludeCredentials"`
	}
	require.NoError(t, json.Unmarshal(opts, &o))
	assert.Equal(t, base64.RawURLEncoding.EncodeToString([]byte(f.bellaID)), o.User.ID)
	assert.Equal(t, "Bella", o.User.Name)
	assert.Empty(t, o.Exclude, "the old passkeys are about to go")

	e.clock.Add(time.Minute)
	newPhone := appDevice()
	rec = b.do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": newPhone.create(t, opts), "session_transport": "header"})
	wantStatus(t, rec, http.StatusOK)
	got := decodeAs[tokenBody](t, rec)
	require.NotNil(t, got.Session)
	assert.Equal(t, string(f.bellaID), got.Person.ID)
	assert.Equal(t, "member", got.Person.Role)
	b.useToken(got.Session.Token)

	// Her old passkey and session are gone, her pending device link withdrawn; Dana's invite stays.
	wantError(t, f.bella.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	pks, err := e.st.Passkeys().ListByPerson(ctx, f.bellaID)
	require.NoError(t, err)
	require.Len(t, pks, 1)
	assert.Equal(t, appName, pks[0].Name, "named as a device link's passkey")
	wantError(t, b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": deviceToken}), http.StatusNotFound,
		"not_found")
	_, err = e.st.Invites().Peek(ctx, hashToken(tokenOf(t, danaInvite.URL, testOrigin+"/join#t=")), e.clock.Now())
	require.NoError(t, err, "the issuer's links stay")
	entry := e.lastAudit()
	assert.Equal(t, "auth.recover", entry.Action)
	assert.Equal(t, f.bellaID, entry.Actor)
	assert.Equal(t, string(f.bellaID), entry.Target)
	assert.Equal(t, f.family, entry.AccountID)
	stored, _ := e.st.Invites().(fakeInvites).get(hashToken(token))
	assert.Equal(t, map[string]string{"invite": stored.ID, "by": string(f.danaID), "passkeys": "1"}, entry.Detail)
	wantError(t, e.browser().login(f.devices[f.bellaID]), http.StatusBadRequest, "invalid")

	// The notice, on every session of hers until she acknowledges it.
	at := rfc3339(e.clock.Now())
	rec = b.do(http.MethodGet, "/api/me", nil)
	wantStatus(t, rec, http.StatusOK)
	var me struct {
		Notice *struct {
			At string `json:"at"`
			By struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"by"`
		} `json:"recovery_notice"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &me))
	require.NotNil(t, me.Notice, "%s", rec.Body)
	assert.Equal(t, at, me.Notice.At)
	assert.Equal(t, string(f.danaID), me.Notice.By.ID)
	assert.Equal(t, "Dana", me.Notice.By.Name)
	web := e.browser()
	wantStatus(t, web.login(newPhone), http.StatusOK)
	assert.Contains(t, web.do(http.MethodGet, "/api/me", nil).Body.String(), `"recovery_notice"`)
	wantStatus(t, b.do(http.MethodDelete, "/api/me/recovery-notice", nil), http.StatusNoContent)
	assert.NotContains(t, web.do(http.MethodGet, "/api/me", nil).Body.String(), "recovery_notice")
	wantStatus(t, b.do(http.MethodDelete, "/api/me/recovery-notice", nil), http.StatusNoContent)
	wantStatus(t, f.alice.do(http.MethodDelete, "/api/me/recovery-notice", nil), http.StatusNoContent)

	// The link is used.
	wantError(t, b.do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}), http.StatusNotFound, "not_found")
}

func TestRecoveryLinkDiesWithItsRules(t *testing.T) {
	ctx := context.Background()
	redeem := func(f *recoveryFamily, token string) *httptest.ResponseRecorder {
		b := f.e.app()
		opts := b.begin("/api/auth/register/begin", map[string]string{"token": token})
		return b.do(http.MethodPost, "/api/auth/register/finish", map[string]any{"credential": newDevice().create(t, opts)})
	}
	tokenInfo := func(f *recoveryFamily, token string) int {
		return f.e.app().do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}).Code
	}

	t.Run("the issuer lost the role that allowed it, between begin and finish", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.bellaID, f.danaID)
		b := f.e.app()
		opts := b.begin("/api/auth/register/begin", map[string]string{"token": token})
		f.setRole(f.danaID, core.RoleMember)
		wantError(t, b.do(http.MethodPost, "/api/auth/register/finish", map[string]any{"credential": newDevice().create(t, opts)}),
			http.StatusNotFound, "not_found")
		f.setRole(f.danaID, core.RoleOwner)
		assert.Equal(t, http.StatusNotFound, tokenInfo(f, token), "the link stays used")
		wantStatus(t, f.bella.do(http.MethodGet, "/api/me", nil), http.StatusOK)
		pks, err := f.e.st.Passkeys().ListByPerson(ctx, f.bellaID)
		require.NoError(t, err)
		assert.Len(t, pks, 1, "nothing else changed")
	})
	t.Run("the person became a superadmin", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.carlosID, f.aliceID)
		s := f.e.st
		func() {
			defer s.lock(ctx)()
			p := s.d.people[f.carlosID]
			p.Superadmin = true
			s.d.people[f.carlosID] = p
		}()
		assert.Equal(t, http.StatusNotFound, tokenInfo(f, token))
	})
	t.Run("the person was removed", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.bellaID, f.danaID)
		b := f.e.app()
		opts := b.begin("/api/auth/register/begin", map[string]string{"token": token})
		require.NoError(t, f.e.st.People().Delete(ctx, f.bellaID))
		wantError(t, b.do(http.MethodPost, "/api/auth/register/finish", map[string]any{"credential": newDevice().create(t, opts)}),
			http.StatusNotFound, "not_found")
		assert.Equal(t, http.StatusNotFound, tokenInfo(f, token))
	})
	t.Run("the issuer was removed", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.bellaID, f.danaID)
		require.NoError(t, f.e.st.People().Delete(ctx, f.danaID))
		assert.Equal(t, http.StatusNotFound, tokenInfo(f, token))
		wantError(t, f.e.app().do(http.MethodPost, "/api/auth/register/begin", map[string]string{"token": token}),
			http.StatusNotFound, "not_found")
	})
	t.Run("the person was disabled", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.bellaID, f.danaID)
		require.NoError(t, f.e.st.People().Disable(ctx, f.bellaID, f.e.clock.Now()))
		assert.Equal(t, http.StatusNotFound, tokenInfo(f, token))
	})
	t.Run("a role change that still allows it", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.bellaID, f.danaID)
		f.setRole(f.bellaID, core.RoleOwner) // an owner recovers a co-owner too
		wantStatus(t, redeem(f, token), http.StatusOK)
	})
	t.Run("the superadmin recovers an owner of another account", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.carlosID, f.aliceID)
		rec := redeem(f, token)
		wantStatus(t, rec, http.StatusOK)
		assert.Equal(t, string(f.carlosID), decodeAs[signedIn](t, rec).Person.ID)
		assert.Equal(t, string(f.other), decodeAs[signedIn](t, rec).Account.ID)
		assert.Equal(t, f.other, f.e.lastAudit().AccountID, "audited in the person's account")
	})
	t.Run("a credential of someone else is a conflict and leaves the link", func(t *testing.T) {
		f := newRecoveryFamily(t)
		token := f.recover(t, f.bellaID, f.danaID)
		b := f.e.app()
		opts := b.begin("/api/auth/register/begin", map[string]string{"token": token})
		wantError(t, b.do(http.MethodPost, "/api/auth/register/finish",
			map[string]any{"credential": f.devices[f.danaID].create(t, opts)}), http.StatusConflict, "conflict")
		assert.Equal(t, http.StatusOK, tokenInfo(f, token))
	})
}

func TestAppsAndOriginsOptions(t *testing.T) {
	try := func(change func(*Options)) error {
		o := Options{Site: testSite, Brand: testBrand, Store: newFakeStore()}
		change(&o)
		_, err := New(o)
		return err
	}
	for _, apps := range [][]App{
		{{Name: appName}},
		{{Name: "", AAGUID: appAAGUID}},
		{{Name: "Bad\nName", AAGUID: appAAGUID}},
		{{Name: appName, AAGUID: strings.ToUpper(appAAGUID)}},
		{{Name: appName, AAGUID: "00000000-0000-0000-0000-000000000000"}},
		{{Name: appName, AAGUID: "ea9ba5e2db214c93aa9f5bff64a5b17f"}},
		{{Name: appName, Product: "Example App"}},
		{{Name: appName, Product: "-Example"}},
		{{Name: appName, Product: strings.Repeat("a", 41)}},
		{{Name: "One", AAGUID: appAAGUID}, {Name: "Two", AAGUID: appAAGUID}},
		{{Name: "One", Product: "ExampleApp"}, {Name: "Two", Product: "ExampleApp"}},
	} {
		assert.Error(t, try(func(o *Options) { o.Apps = apps }), "%+v", apps)
	}
	require.NoError(t, try(func(o *Options) {
		o.Apps = []App{{Name: " " + appName + " ", AAGUID: appAAGUID, Product: "ExampleApp"},
			{Name: "Password Manager", AAGUID: "fbfc3007-154e-4ecc-8c0b-6e020557d7bd"}}
	}))

	for _, origin := range []string{
		"http://app." + testHost, "https://APP." + testHost, "https://app." + testHost + "/", "https://app." + testHost + "/x",
		"https://app." + testHost + "?q", "https://app." + testHost + "#f", "https://user@app." + testHost,
		"https://example.org", "https://evil" + testHost, testOrigin, "https://app." + testHost + ":",
		"app." + testHost, "",
	} {
		assert.Error(t, try(func(o *Options) { o.ExtraOrigins = []string{origin} }), origin)
	}
	assert.Error(t, try(func(o *Options) {
		o.ExtraOrigins = []string{"https://app." + testHost, "https://app." + testHost}
	}), "repeated")
	require.NoError(t, try(func(o *Options) {
		o.ExtraOrigins = []string{"https://app." + testHost, "https://" + testHost + ":8443"}
	}))
}

// An extra origin is accepted for a passkey ceremony; an origin that is not listed is not.
func TestExtraOrigins(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.ExtraOrigins = []string{"https://app." + testHost} })
	token := e.setupLink()
	d := newDevice()
	d.rp.Origin = "https://other." + testHost
	wantError(t, e.browser().register(d, token, "Alice", "Family"), http.StatusBadRequest, "invalid")
	d.rp.Origin = "https://app." + testHost
	b := e.browser()
	b.origin = "" // the CSRF checks still want the public URL as Origin, so a native client sends none
	wantStatus(t, b.register(d, token, "Alice", "Family"), http.StatusOK)
	wantStatus(t, e.browser().login(d), http.StatusOK)
}

func TestDiscovery(t *testing.T) {
	e := newEnv(t, native)
	d := e.a.Discovery()
	assert.Equal(t, Discovery{NativeLevel: 1, PublicURL: testOrigin, RPID: testHost, CSRFHeader: csrfHeader,
		SessionScheme: "Session", NativeSessions: true, DeviceLinks: true, Recovery: true, AppConnect: true}, d)
	raw, err := json.Marshal(d)
	require.NoError(t, err)
	assert.JSONEq(t, `{"native_level":1,"public_url":"https://hub.example.com","rp_id":"hub.example.com",
		"csrf_header":"X-Acme-Hub","session_scheme":"Session","native_sessions":true,"device_links":true,
		"recovery":true,"app_connect":true}`, string(raw))
	assert.False(t, newEnv(t).a.Discovery().Recovery, "recovery is reported as auth.Options.Recovery says")

	// Android Key Attestation is reported only while set, after app_attest.
	raw, err = json.Marshal(newEnv(t, native, func(o *Options) {
		o.AndroidAttest = &AndroidAttest{Apps: testAndroidOptions().Apps}
	}).a.Discovery())
	require.NoError(t, err)
	assert.Equal(t, `{"native_level":1,"public_url":"https://hub.example.com","rp_id":"hub.example.com",`+
		`"csrf_header":"X-Acme-Hub","session_scheme":"Session","native_sessions":true,"device_links":true,`+
		`"recovery":true,"app_connect":true,"android_key_attestation":true}`, string(raw))
}

// issueLink runs the admin command issue-link with standard input, as the socket does.
func (e *env) issueLink(stdin string, args ...string) (string, error) {
	const name = "issue-link"
	e.t.Helper()
	for _, c := range e.a.AdminCommands() {
		if c.Name == name {
			require.True(e.t, c.Stdin, "%s reads standard input", name)
			var out bytes.Buffer
			err := c.Run(context.Background(), adminsock.Invocation{Args: append([]string{}, args...),
				Stdin: []byte(stdin), Out: &out, Peer: adminsock.Peer{PID: 4242, Exe: "/usr/local/bin/hub"}})
			if i := strings.Index(out.String(), "#t="); i >= 0 {
				e.secret(strings.Fields(out.String()[i+3:])[0])
			}
			return out.String(), err
		}
	}
	e.t.Fatalf("no command %q", name)
	return "", nil
}

func TestOperatorLinks(t *testing.T) {
	off := newEnv(t)
	for _, c := range off.a.AdminCommands() {
		assert.NotEqual(t, "issue-link", c.Name, "only with OperatorLinks")
	}

	e := newEnv(t, native)
	phone := newDevice()
	web, admin := e.superadmin(phone)
	alice := admin.Person.ID
	fixed := newToken()
	e.secret(fixed)

	out, err := e.issueLink(fixed+"\n", "device", alice)
	require.NoError(t, err)
	assert.Contains(t, out, testOrigin+"/join#t="+fixed)
	assert.Contains(t, out, rfc3339(e.clock.Now().Add(24*time.Hour)))
	entry := e.lastAudit()
	assert.Equal(t, "admin.issue-link", entry.Action)
	assert.Empty(t, entry.AccountID, "a system entry")
	assert.Equal(t, "device", entry.Detail["kind"])
	assert.Equal(t, alice, entry.Detail["person"])
	assert.Equal(t, rfc3339(e.clock.Now().Add(24*time.Hour)), entry.Detail["expires_at"])
	assert.Equal(t, "4242", entry.Detail["peer_pid"])
	assert.NotContains(t, entry.Target+strings.Join(mapValues(entry.Detail), " "), fixed)

	// It is a device link of the person: listed, redeemable once, withdrawable.
	assert.Len(t, decodeAs[[]linkBody](t, web.do(http.MethodGet, "/api/me/device-links", nil)), 1)
	b := e.app()
	wantStatus(t, b.registerApp(appDevice(), fixed), http.StatusOK)
	assert.Equal(t, "auth.device", e.lastAudit().Action)

	// The same token again is a conflict, used or not.
	_, err = e.issueLink(fixed, "device", alice)
	require.ErrorIs(t, err, core.ErrConflict)
	// Empty input makes a random token.
	out, err = e.issueLink("", "device", alice)
	require.NoError(t, err)
	random := tokenOf(t, out, testOrigin+"/join#t=")
	assert.NotEqual(t, fixed, random)

	for _, tc := range []struct {
		stdin string
		args  []string
		want  error
	}{
		{"", []string{"device"}, adminsock.ErrUsage},
		{"", []string{"member", alice}, adminsock.ErrUsage},
		{"", []string{"device", alice, "x"}, adminsock.ErrUsage},
		{"short\n", []string{"device", alice}, adminsock.ErrUsage},
		{newToken() + "\n\n", []string{"device", alice}, adminsock.ErrUsage},
		{newToken() + "=", []string{"device", alice}, adminsock.ErrUsage},
		{"", []string{"device", "per_nobody"}, core.ErrNotFound},
	} {
		_, err := e.issueLink(tc.stdin, tc.args...)
		assert.ErrorIs(t, err, tc.want, "%q %v", tc.stdin, tc.args)
	}
	require.NoError(t, e.st.People().Disable(context.Background(), core.PersonID(alice), e.clock.Now()))
	_, err = e.issueLink("", "device", alice)
	assert.ErrorIs(t, err, core.ErrNotFound, "an inactive person")
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// A session remembers the credential id of the passkey that opened it: a sign-in's assertion, a registration's new
// passkey, over both transports. Rotations keep it, and no answer shows it.
func TestSessionRemembersItsPasskey(t *testing.T) {
	e := newEnv(t, native)
	ctx := context.Background()
	phone := newDevice()
	web, admin := e.superadmin(phone)
	person := core.PersonID(admin.Person.ID)
	credentialOf := func(token string, kind core.SessionKind) []byte {
		t.Helper()
		s, err := e.st.Sessions().Get(ctx, sessionHash(kind, token))
		require.NoError(t, err)
		return s.CredentialID
	}

	// The registration that opened the browser session.
	list, err := e.st.Sessions().ListByPerson(ctx, person)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, phone.cred.ID, list[0].CredentialID, "register: the new passkey")

	// A sign-in over the header: the asserted passkey, and not the first one when another asserts.
	laptop := newDevice()
	wantStatus(t, web.addPasskey(laptop, "Laptop"), http.StatusCreated)
	first := e.app()
	token := first.loginApp(phone).Session.Token
	assert.Equal(t, phone.cred.ID, credentialOf(token, core.SessionApp))
	second := e.app()
	token2 := second.loginApp(laptop).Session.Token
	assert.Equal(t, laptop.cred.ID, credentialOf(token2, core.SessionApp), "login: the asserted passkey")

	// A sign-in over the cookie.
	cookie := e.browser()
	rec := cookie.do(http.MethodPost, "/api/auth/login/finish",
		map[string]any{"credential": laptop.get(t, cookie.begin("/api/auth/login/begin", map[string]any{}))})
	wantStatus(t, rec, http.StatusOK)

	// A registration over the header: a member's first passkey.
	inv, err := e.a.IssueInvite(ctx, core.InviteMember, core.AccountID(admin.Account.ID), "Bella", person)
	require.NoError(t, err)
	joined := e.app()
	bella := appDevice()
	wantStatus(t, joined.registerApp(bella, tokenOf(t, inv.URL, testOrigin+"/join#t=")), http.StatusOK)
	bellaToken := strings.TrimPrefix(joined.header.Get("Authorization"), "Session ")
	assert.Equal(t, bella.cred.ID, credentialOf(bellaToken, core.SessionApp), "register over the header: the new passkey")

	// Rotations keep it: sign out on other devices, and deleting a passkey.
	e.clock.Add(time.Minute)
	rec = second.do(http.MethodPost, "/api/me/sessions/revoke", nil)
	wantStatus(t, rec, http.StatusOK)
	var rot tokenBody
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rot))
	assert.Equal(t, laptop.cred.ID, credentialOf(rot.Session.Token, core.SessionApp), "sign out on other devices")
	second.useToken(rot.Session.Token)
	pks, err := e.st.Passkeys().ListByPerson(ctx, person)
	require.NoError(t, err)
	require.Len(t, pks, 2)
	for _, pk := range pks {
		if bytes.Equal(pk.CredentialID, phone.cred.ID) {
			rec = second.do(http.MethodDelete, "/api/me/passkeys/"+pk.ID, nil)
			wantStatus(t, rec, http.StatusOK)
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rot))
		}
	}
	assert.Equal(t, laptop.cred.ID, credentialOf(rot.Session.Token, core.SessionApp), "passkey delete")

	// No answer shows it.
	body := second.do(http.MethodGet, "/api/me", nil).Body.String() + second.do(http.MethodGet, "/api/me/sessions", nil).Body.String()
	assert.NotContains(t, strings.ToLower(body), "credential")
	assert.NotContains(t, body, base64.RawURLEncoding.EncodeToString(laptop.cred.ID))
}
