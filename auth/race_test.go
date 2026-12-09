package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/internal/testlog"
	"github.com/devXpro/mcp-gatekeeper/store"
	"github.com/devXpro/mcp-gatekeeper/store/sqlitestore"
)

// The rules that depend on how a store isolates transactions, run against the real adapters: SQLite here, MongoDB
// in race_integration_test.go (the build tag integration). The fake store serializes everything, so it cannot show
// a race.

func openSQLite(t *testing.T) store.Store {
	t.Helper()
	log, _ := testlog.New()
	st, err := sqlitestore.Open(t.Context(), sqlitestore.Options{Path: filepath.Join(t.TempDir(), "db", "gk.db"), Logger: log})
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestRacesSQLite(t *testing.T) {
	runRaces(t, openSQLite, pauseBeforeTx)
}

// runRaces runs every race test on stores that open makes. pause says where a request of the old session waits
// while a recovery commits.
func runRaces(t *testing.T, open func(*testing.T) store.Store, pause pauseMode) {
	t.Run("RecoveryEvictsRequestsInFlight", func(t *testing.T) { testRecoveryEvictsRequestsInFlight(t, open, pause) })
	t.Run("DeviceLinkLimit", func(t *testing.T) { testDeviceLinkLimitRace(t, open) })
	t.Run("OneLiveRecoveryLink", func(t *testing.T) { testOneLiveRecoveryLink(t, open) })
	t.Run("AppGrantLimit", func(t *testing.T) { testAppGrantLimitRace(t, open) })
	t.Run("AppConnectExchangeOnce", func(t *testing.T) { testAppConnectExchangeOnce(t, open) })
}

// pauseMode is where pausingStore holds a request of the old session.
type pauseMode int

const (
	// pauseBeforeTx holds it after the middleware let it in, before its transaction starts: on SQLite it waits for
	// the one write slot behind the recovery.
	pauseBeforeTx pauseMode = iota
	// pauseInTx holds it inside its transaction, after a read: on MongoDB the transaction's snapshot predates the
	// recovery's commit, so only a write conflict can stop it.
	pauseInTx
)

// pausingStore holds the first armed transactions of a request (Tx, or Sessions().Lock inside one) until released.
type pausingStore struct {
	store.Store
	mode    pauseMode
	armed   atomic.Int32  // how many more calls pause
	paused  chan struct{} // one value per paused call
	release chan struct{} // closed to let them go
}

func newPausingStore(st store.Store, mode pauseMode) *pausingStore {
	return &pausingStore{Store: st, mode: mode, paused: make(chan struct{}, 8), release: make(chan struct{})}
}

func (p *pausingStore) hold() {
	if p.armed.Add(-1) >= 0 {
		p.paused <- struct{}{}
		<-p.release
	}
}

func (p *pausingStore) Tx(ctx context.Context, fn func(ctx context.Context) error) error {
	if p.mode == pauseBeforeTx {
		p.hold()
	}
	return p.Store.Tx(ctx, fn)
}

func (p *pausingStore) Sessions() store.SessionStore { return pausingSessions{p.Store.Sessions(), p} }

type pausingSessions struct {
	store.SessionStore
	p *pausingStore
}

func (s pausingSessions) Lock(ctx context.Context, idHash []byte) error {
	if s.p.mode == pauseInTx {
		_, _ = s.Get(ctx, idHash) // a read: the transaction's snapshot starts here
		s.p.hold()
	}
	return s.SessionStore.Lock(ctx, idHash)
}

// raceSite is one site over a real store: Auth with native sessions, device links, recovery and app connect, Alice (owner and
// superadmin), Bella (member) and Dana (co-owner).
type raceSite struct {
	*env
	st                 store.Store
	acc                core.Account
	alice, bella, dana core.Person
}

func newRaceSite(t *testing.T, st store.Store) *raceSite {
	t.Helper()
	ctx := t.Context()
	log, logs := testlog.New()
	clk := &clock{t: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	a, err := New(Options{
		Site:  core.Site{PublicURL: testOrigin, RPID: testHost, ClientIP: core.ClientIPCloudflare},
		Brand: testBrand, Store: st, Logger: log, Clock: clk.Now, NativeSessions: true, DeviceLinks: true,
		Recovery: true, AppConnect: true,
	})
	require.NoError(t, err)
	mux := http.NewServeMux()
	a.RegisterRoutes(mux)
	s := &raceSite{env: &env{t: t, clock: clk, logs: logs, a: a, h: mux}, st: st}
	now := clk.Now()
	s.acc = core.Account{ID: core.AccountID(core.NewID(core.PrefixAccount)), Name: "Family", CreatedAt: now}
	person := func(name string, role core.Role, superadmin bool) core.Person {
		p := core.Person{ID: core.PersonID(core.NewID(core.PrefixPerson)), AccountID: s.acc.ID, Name: name, Role: role,
			Superadmin: superadmin, CreatedAt: now}
		require.NoError(t, st.People().Create(ctx, p))
		return p
	}
	require.NoError(t, st.Accounts().Create(ctx, s.acc))
	s.alice = person("Alice", core.RoleOwner, true)
	s.bella = person("Bella", core.RoleMember, false)
	s.dana = person("Dana", core.RoleOwner, false)
	return s
}

// signedIn stores a browser session of p with a fresh step-up, as right after a sign-in, and returns a browser that
// uses it.
func (s *raceSite) signedIn(p core.Person) *browser {
	s.t.Helper()
	token, sess := s.a.newSession(p.ID, safariMac, s.clock.Now(), core.SessionBrowser, nil)
	require.NoError(s.t, s.st.Sessions().Create(s.t.Context(), sess))
	b := s.browser()
	b.cookie = token
	s.secret(token)
	return b
}

// liveLinks are the live links of kind for person p.
func (s *raceSite) liveLinks(kind core.InviteKind, p core.PersonID) []core.Invite {
	s.t.Helper()
	list, err := s.st.Invites().ListByAccount(s.t.Context(), s.acc.ID)
	require.NoError(s.t, err)
	var out []core.Invite
	for _, inv := range list {
		if inv.Kind == kind && inv.PersonID == p && inv.ExpiresAt.After(s.clock.Now()) {
			out = append(out, inv)
		}
	}
	return out
}

// testRecoveryEvictsRequestsInFlight: requests of the old session that passed the middleware before a recovery
// committed, and write after it, make nothing. Without the session check inside their transactions, the device link
// and the passkey would outlive the wipe.
func testRecoveryEvictsRequestsInFlight(t *testing.T, open func(*testing.T) store.Store, mode pauseMode) {
	ctx := t.Context()
	ps := newPausingStore(open(t), mode)
	s := newRaceSite(t, ps)

	// The attacker holds Bella's old session, freshly stepped up (they hold her old passkey), and prepares a passkey
	// registration of their own on her.
	attacker := s.signedIn(s.bella)
	addOpts := attacker.begin("/api/me/passkeys/begin", map[string]any{})
	addBody := map[string]any{"credential": newDevice().create(t, addOpts)}

	// Alice makes a recovery link for Bella; the real Bella opens it on a new phone.
	inv, err := s.a.IssueRecovery(ctx, s.bella.ID, s.alice.ID)
	require.NoError(t, err)
	recToken := tokenOf(t, inv.URL, testOrigin+"/join#t=")
	s.secret(recToken)
	realBella := s.app()
	recOpts := realBella.begin("/api/auth/register/begin", map[string]string{"token": recToken})
	recBody := map[string]any{"credential": appDevice().create(t, recOpts), "session_transport": "header"}

	// Two requests of the attacker pass the middleware and wait; the recovery commits; then they go on.
	ps.armed.Store(2)
	var wg sync.WaitGroup
	var linked, added *httptest.ResponseRecorder
	wg.Go(func() { linked = attacker.do(http.MethodPost, "/api/me/device-links", map[string]any{}) })
	wg.Go(func() { added = attacker.do(http.MethodPost, "/api/me/passkeys/finish", addBody) })
	<-ps.paused
	<-ps.paused
	rec := realBella.do(http.MethodPost, "/api/auth/register/finish", recBody)
	wantStatus(t, rec, http.StatusOK)
	realBella.useToken(decodeAs[tokenBody](t, rec).Session.Token)
	close(ps.release)
	wg.Wait()

	wantError(t, linked, http.StatusUnauthorized, "no_session")
	wantError(t, added, http.StatusUnauthorized, "no_session")
	wantError(t, attacker.do(http.MethodGet, "/api/me", nil), http.StatusUnauthorized, "no_session")
	assert.Empty(t, s.liveLinks(core.InviteDevice, s.bella.ID), "no device link outlives the recovery")
	pks, err := s.st.Passkeys().ListByPerson(ctx, s.bella.ID)
	require.NoError(t, err)
	assert.Len(t, pks, 1, "only the new phone's passkey")
	wantStatus(t, realBella.do(http.MethodGet, "/api/me", nil), http.StatusOK)
}

// testDeviceLinkLimitRace: requests from several sessions of one person at once never get past five pending links.
func testDeviceLinkLimitRace(t *testing.T, open func(*testing.T) store.Store) {
	s := newRaceSite(t, open(t))
	tabs := make([]*browser, 3)
	for i := range tabs {
		tabs[i] = s.signedIn(s.bella)
	}
	for range maxDeviceLinks - 1 {
		wantStatus(t, tabs[0].do(http.MethodPost, "/api/me/device-links", nil), http.StatusCreated)
	}
	const n = 6
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { codes[i] = tabs[i%len(tabs)].do(http.MethodPost, "/api/me/device-links", nil).Code })
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		if c == http.StatusCreated {
			created++
		} else {
			assert.Equal(t, http.StatusConflict, c)
		}
	}
	assert.Equal(t, 1, created, "one request takes the fifth place: %v", codes)
	assert.Len(t, s.liveLinks(core.InviteDevice, s.bella.ID), maxDeviceLinks)
}

// testOneLiveRecoveryLink: recovery links issued for one person at once, by one issuer or two, leave one live link,
// the one GET /api/me shows the person.
func testOneLiveRecoveryLink(t *testing.T, open func(*testing.T) store.Store) {
	ctx := t.Context()
	s := newRaceSite(t, open(t))
	const n = 6
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		by := s.alice.ID
		if i%2 == 1 {
			by = s.dana.ID
		}
		wg.Go(func() {
			_, errs[i] = s.a.IssueRecovery(ctx, s.bella.ID, by)
		})
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err, fmt.Sprint("issue ", i))
	}
	live := s.liveLinks(core.InviteRecovery, s.bella.ID)
	require.Len(t, live, 1, "every issue withdrew the links before it")

	me := decodeAs[struct {
		PendingRecovery *struct {
			CreatedBy personRefJSON `json:"created_by"`
			ExpiresAt string        `json:"expires_at"`
		} `json:"pending_recovery"`
	}](t, s.signedIn(s.bella).do(http.MethodGet, "/api/me", nil))
	require.NotNil(t, me.PendingRecovery)
	assert.Equal(t, live[0].CreatedBy, me.PendingRecovery.CreatedBy.ID)
	assert.Equal(t, rfc3339(live[0].ExpiresAt), me.PendingRecovery.ExpiresAt)
}

// testAppGrantLimitRace: approvals from several sessions of one person at once never get past five live app connect
// grants.
func testAppGrantLimitRace(t *testing.T, open func(*testing.T) store.Store) {
	s := newRaceSite(t, open(t))
	tabs := make([]*browser, 3)
	for i := range tabs {
		tabs[i] = s.signedIn(s.bella)
	}
	_, challenge := s.pkce()
	for range maxAppGrants - 1 {
		tabs[0].approved(challenge)
	}
	const n = 6
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { codes[i] = tabs[i%len(tabs)].approveApp(challenge).Code })
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		if c == http.StatusCreated {
			created++
		} else {
			assert.Equal(t, http.StatusConflict, c)
		}
	}
	assert.Equal(t, 1, created, "one request takes the fifth place: %v", codes)
	assert.Len(t, s.liveLinks(core.InviteAppConnect, s.bella.ID), maxAppGrants)
}

// testAppConnectExchangeOnce: exchanges of one code at once make one device link; the others are refused.
func testAppConnectExchangeOnce(t *testing.T, open func(*testing.T) store.Store) {
	s := newRaceSite(t, open(t))
	verifier, challenge := s.pkce()
	code := s.signedIn(s.dana).approved(challenge).Code
	const n = 4
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		b := s.app()
		b.ip = fmt.Sprintf("203.0.113.%d", i+1)
		wg.Go(func() { codes[i] = b.exchangeApp(code, verifier).Code })
	}
	wg.Wait()
	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusNotFound, http.StatusNotFound, http.StatusNotFound}, codes)
	links := s.liveLinks(core.InviteDevice, s.dana.ID)
	require.Len(t, links, 1)
	assert.NotEmpty(t, links[0].AppGrant)
	assert.Empty(t, s.liveLinks(core.InviteAppConnect, s.dana.ID), "the grant is used")
}
