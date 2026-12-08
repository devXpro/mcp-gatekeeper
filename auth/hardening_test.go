package auth

import (
	"context"
	"crypto/sha256"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// The native clients' rules that guard against a stolen session or key: the session checked again where access is
// handed out, the remedies ending pending device links, the pending recovery shown to its person, the header
// transport kept from browsers, app tokens hashed apart from cookies, and the options' links dying with them.

func TestStillSignedIn(t *testing.T) {
	e := newEnv(t, native)
	web, _ := e.superadmin(newDevice())
	v, err := e.a.Viewer(httptestRequest(web))
	require.NoError(t, err)
	require.NoError(t, e.st.Tx(t.Context(), func(ctx context.Context) error { return e.a.StillSignedIn(ctx, v) }))

	var checker core.SessionChecker = e.a
	require.NoError(t, e.st.Sessions().Delete(t.Context(), v.Session.IDHash))
	err = e.st.Tx(t.Context(), func(ctx context.Context) error { return checker.StillSignedIn(ctx, v) })
	require.ErrorIs(t, err, core.ErrNoSession)
}

// httptestRequest is a GET of the browser b, to resolve its viewer directly.
func httptestRequest(b *browser) *http.Request {
	r, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, testOrigin+"/api/me", nil)
	r.Header.Set("Cookie", cookieName+"="+b.cookie)
	return r
}

// TestRemediesWithdrawDeviceLinks: "sign out on other devices" and deleting a passkey end the person's pending device
// links with their sessions, the operator's included: whoever held the session, or the device, may have made them.
func TestRemediesWithdrawDeviceLinks(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	thief, admin := e.superadmin(phone) // a session fresh enough to count as a step-up
	link := func(b *browser) string {
		rec := b.do(http.MethodPost, "/api/me/device-links", nil)
		wantStatus(t, rec, http.StatusCreated)
		token := tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t=")
		e.secret(token)
		return token
	}
	live := func(token string) int {
		return e.app().do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}).Code
	}

	stolen := link(thief)
	out, err := e.issueLink("", "device", admin.Person.ID)
	require.NoError(t, err)
	operator := tokenOf(t, out, testOrigin+"/join#t=")

	// The person, on another browser, signs out every other device.
	owner := e.browser()
	wantStatus(t, owner.login(phone), http.StatusOK)
	wantStatus(t, owner.do(http.MethodPost, "/api/me/sessions/revoke", nil), http.StatusNoContent)
	assert.Equal(t, http.StatusNotFound, live(stolen))
	assert.Equal(t, http.StatusNotFound, live(operator))
	assert.Empty(t, decodeAs[[]linkBody](t, owner.do(http.MethodGet, "/api/me/device-links", nil)))

	// A link made afterwards dies with the deletion of a passkey.
	wantStatus(t, owner.addPasskey(newDevice(), "Lost phone"), http.StatusCreated)
	later := link(owner)
	pks := decodeAs[[]passkeyBody](t, owner.do(http.MethodGet, "/api/me/passkeys", nil))
	require.Len(t, pks, 2)
	wantStatus(t, owner.do(http.MethodDelete, "/api/me/passkeys/"+pks[1].ID, nil), http.StatusNoContent)
	assert.Equal(t, http.StatusNotFound, live(later))
}

type meRecovery struct {
	PendingRecovery *struct {
		CreatedBy personRefJSON `json:"created_by"`
		ExpiresAt string        `json:"expires_at"`
	} `json:"pending_recovery"`
}

// TestPendingRecovery: GET /api/me tells a person, while they can still sign in, that a recovery link for them is
// live, and by whom; the person cannot withdraw it.
func TestPendingRecovery(t *testing.T) {
	f := newRecoveryFamily(t)
	e := f.e
	me := func(b *browser) meRecovery {
		rec := b.do(http.MethodGet, "/api/me", nil)
		wantStatus(t, rec, http.StatusOK)
		assert.NotContains(t, rec.Body.String(), "#t=", "never the link")
		return decodeAs[meRecovery](t, rec)
	}
	assert.Nil(t, me(f.bella).PendingRecovery)
	assert.NotContains(t, f.bella.do(http.MethodGet, "/api/me", nil).Body.String(), "pending_recovery",
		"absent without a link")

	f.recover(t, f.bellaID, f.danaID)
	got := me(f.bella).PendingRecovery
	require.NotNil(t, got)
	assert.Equal(t, personRefJSON{ID: f.danaID, Name: "Dana"}, got.CreatedBy)
	assert.Equal(t, rfc3339(e.clock.Now().Add(InviteTTL)), got.ExpiresAt)
	assert.Nil(t, me(f.dana).PendingRecovery, "only the person it restores sees it")
	assert.Nil(t, me(f.alice).PendingRecovery)

	// A link whose rules no longer hold is not shown: Dana is no longer an owner.
	f.setRole(f.danaID, core.RoleMember)
	assert.Nil(t, me(f.bella).PendingRecovery)
	f.setRole(f.danaID, core.RoleOwner)
	require.NotNil(t, me(f.bella).PendingRecovery)

	// Expired, it is gone.
	e.clock.Add(InviteTTL)
	bella := e.browser()
	wantStatus(t, bella.login(f.devices[f.bellaID]), http.StatusOK)
	assert.Nil(t, me(bella).PendingRecovery)

	// Without Options.Recovery the field never appears.
	off := newEnv(t, native, func(o *Options) { o.Recovery = false })
	web, _ := off.superadmin(newDevice())
	assert.NotContains(t, web.do(http.MethodGet, "/api/me", nil).Body.String(), "pending_recovery")
}

// TestHeaderTransportRefusesBrowsers: a request with a browser's headers never gets a session token, at sign-in or at
// registration, and the refusal comes before the ceremony is taken, so the same finish works as a cookie sign-in.
func TestHeaderTransportRefusesBrowsers(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	_, _ = e.superadmin(phone)
	for _, h := range []struct{ name, value string }{
		{"Origin", testOrigin},
		{"Sec-Fetch-Site", "same-origin"},
		{"Sec-Fetch-Mode", "cors"},
	} {
		t.Run(h.name, func(t *testing.T) {
			b := e.app()
			b.header.Set(h.name, h.value)
			opts := b.begin("/api/auth/login/begin", map[string]any{})
			cred := phone.get(t, opts)
			body := wantError(t, b.do(http.MethodPost, "/api/auth/login/finish",
				map[string]any{"credential": cred, "session_transport": "header"}), http.StatusBadRequest, "invalid")
			assert.Contains(t, body.Message, h.name)
			rec := b.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": cred})
			wantStatus(t, rec, http.StatusOK)
			assert.NotContains(t, rec.Body.String(), `"token"`)
			assert.NotEmpty(t, b.cookie, "a browser's sign-in is a cookie")
		})
	}

	// register/finish too: a device link opened in a browser that asks for the header.
	web := e.browser()
	wantStatus(t, web.login(phone), http.StatusOK)
	rec := web.do(http.MethodPost, "/api/me/device-links", nil)
	wantStatus(t, rec, http.StatusCreated)
	token := tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t=")
	e.secret(token)
	laptop := e.browser()
	laptop.ua = appUA // it claims to be the app
	opts := laptop.begin("/api/auth/register/begin", map[string]string{"token": token})
	cred := appDevice().create(t, opts)
	wantError(t, laptop.do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": cred, "session_transport": "header"}), http.StatusBadRequest, "invalid")
	app := e.app()
	wantStatus(t, app.do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": cred, "session_transport": "header"}), http.StatusOK)
}

// TestAppSessionHash: an app session is stored as sha256("app" || 0x00 || token), never as sha256(token), so the
// token presented as a cookie finds no session, here or in a release that ignores the kind; the public id derives
// from the stored hash as before.
func TestAppSessionHash(t *testing.T) {
	e := newEnv(t, native)
	phone := newDevice()
	_, _ = e.superadmin(phone)
	app := e.app()
	s := app.loginApp(phone).Session

	want := sha256.Sum256(append([]byte("app\x00"), s.Token...))
	stored, err := e.st.Sessions().Get(t.Context(), want[:])
	require.NoError(t, err)
	assert.Equal(t, core.SessionApp, stored.Kind)
	assert.Equal(t, core.SessionID(want[:]), s.ID)
	_, err = e.st.Sessions().Get(t.Context(), hashToken(s.Token))
	require.ErrorIs(t, err, core.ErrNotFound, "a v0.4.x lookup of the token as a cookie finds nothing")

	c := e.browser()
	c.cookie = s.Token
	wantError(t, c.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")

	// A browser's session keeps v0.4's form.
	web := e.browser()
	wantStatus(t, web.login(phone), http.StatusOK)
	_, err = e.st.Sessions().Get(t.Context(), hashToken(web.cookie))
	require.NoError(t, err)
}

// TestOptionsOffRefuseLinks: a device link or recovery link made while its option was on is refused once the
// operator turns the option off, at every step; IssueRecovery refuses too, and OperatorLinks needs DeviceLinks.
func TestOptionsOffRefuseLinks(t *testing.T) {
	f := newRecoveryFamily(t)
	e := f.e
	rec := f.bella.do(http.MethodPost, "/api/me/device-links", nil)
	wantStatus(t, rec, http.StatusCreated)
	device := tokenOf(t, decodeAs[linkBody](t, rec).URL, testOrigin+"/join#t=")
	e.secret(device)
	recovery := f.recover(t, f.carlosID, f.aliceID)
	beganDevice := e.app().begin("/api/auth/register/begin", map[string]string{"token": device})
	beganRecovery := e.app().begin("/api/auth/register/begin", map[string]string{"token": recovery})

	// The same store, restarted with both options off.
	o := Options{Site: core.Site{PublicURL: testOrigin, RPID: testHost, ClientIP: core.ClientIPCloudflare},
		Brand: testBrand, Store: e.st, Clock: e.clock.Now, NativeSessions: true}
	a, err := New(o)
	require.NoError(t, err)
	mux := http.NewServeMux()
	a.RegisterRoutes(mux)
	off := &env{t: t, st: e.st, clock: e.clock, logs: e.logs, a: a, h: mux}
	for _, token := range []string{device, recovery} {
		wantError(t, off.app().do(http.MethodPost, "/api/auth/token", map[string]string{"token": token}),
			http.StatusNotFound, "not_found")
		wantError(t, off.app().do(http.MethodPost, "/api/auth/register/begin", map[string]string{"token": token}),
			http.StatusNotFound, "not_found")
	}
	// A ceremony begun while the option was on is refused at finish (the ceremonies live in memory, so the test
	// finishes on the first Auth over the same store, then turns the option off there).
	e.a.deviceLinks, e.a.recovery = false, false
	wantError(t, e.app().do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": appDevice().create(t, beganDevice), "session_transport": "header"}),
		http.StatusNotFound, "not_found")
	wantError(t, e.app().do(http.MethodPost, "/api/auth/register/finish",
		map[string]any{"credential": appDevice().create(t, beganRecovery), "session_transport": "header"}),
		http.StatusNotFound, "not_found")
	pks, err := e.st.Passkeys().ListByPerson(t.Context(), f.carlosID)
	require.NoError(t, err)
	assert.Len(t, pks, 1, "Carlos keeps his passkey")
	stored, ok := e.st.Invites().(fakeInvites).get(hashToken(recovery))
	require.True(t, ok)
	assert.NotNil(t, stored.UsedAt, "the recovery link is used up")

	_, err = e.a.IssueRecovery(t.Context(), f.bellaID, f.aliceID)
	require.Error(t, err)
	assert.NotErrorIs(t, err, core.ErrForbidden, "not a refusal of the chain: the option is off")

	o.OperatorLinks = true
	_, err = New(o)
	require.ErrorContains(t, err, "needs DeviceLinks")
}
