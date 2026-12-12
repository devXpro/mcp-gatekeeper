package oauth

// A catalog that keeps resources from some people (core.PersonalCatalog): the consent API answers a kept person as
// for a resource that is off for their account, and the token endpoint refuses their code and refresh token with
// invalid_grant, spending, revoking and auditing nothing. A catalog without the interface is never asked.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// personalCatalog is fakeCatalog as a core.PersonalCatalog: a multi-module hub whose owner keeps some resources from
// some people. It records every AllowedFor call, with whether it ran inside a transaction of the fake store.
type personalCatalog struct {
	*fakeCatalog
	store *fakeStore

	mu    sync.Mutex
	kept  map[core.PersonID][]core.ResourceID
	err   error
	asked []allowedCall
}

type allowedCall struct {
	person   core.Person
	resource core.ResourceID
	inTx     bool
}

var _ core.PersonalCatalog = (*personalCatalog)(nil)

func (c *personalCatalog) AllowedFor(ctx context.Context, p core.Person, id core.ResourceID) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, allowedCall{person: p, resource: id, inTx: c.store.inTx(ctx)})
	if c.err != nil {
		return false, c.err
	}
	return !slices.Contains(c.kept[p.ID], id), nil
}

// keep keeps ids from person; none lets them use every resource again.
func (c *personalCatalog) keep(person core.PersonID, ids ...core.ResourceID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kept[person] = ids
}

func (c *personalCatalog) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

func (c *personalCatalog) calls() []allowedCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.asked)
}

// onlyCatalog hides every method but core.ResourceCatalog's: an application whose catalog does not implement
// core.PersonalCatalog.
type onlyCatalog struct{ core.ResourceCatalog }

// switchOff turns resource id off for account a.
func (f *fakeCatalog) switchOff(a core.AccountID, id core.ResourceID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled[a] = slices.DeleteFunc(slices.Clone(f.enabled[a]), func(x core.ResourceID) bool { return x == id })
}

// newPersonalHarness is newHarness with the catalog a personalCatalog over the same resources; plain hands the server
// only its core.ResourceCatalog.
func newPersonalHarness(t *testing.T, plain bool) (*harness, *personalCatalog) {
	t.Helper()
	var c *personalCatalog
	h := newHarnessWith(t, func(o *Options) {
		f, ok := o.Catalog.(*fakeCatalog)
		require.True(t, ok)
		c = &personalCatalog{fakeCatalog: f, kept: map[core.PersonID][]core.ResourceID{}}
		if plain {
			o.Catalog = onlyCatalog{c}
		} else {
			o.Catalog = c
		}
	})
	c.store = h.store
	return h, c
}

const invalidGrant = `{"error":"invalid_grant"}`

// TestConsentRefusesAPersonKeptFromTheResource: the notes are on for the Millers, but the catalog keeps them from
// Bob. The consent view and Allow answer him the 403 of a resource that is off for his account, byte for byte, and
// store nothing; Deny stays open to him. Alice passes the same transaction's view. The catalog is asked about the
// viewer only after the account's switch. Let in again, Bob approves the same transaction.
func TestConsentRefusesAPersonKeptFromTheResource(t *testing.T) {
	h, c := newPersonalHarness(t, false)
	tc := h.registerDCR(claudeCallback, authNone)
	txnID, _ := h.startTxn(tc, "notes")
	secret, _ := h.startTxn(tc, "secret")
	off := h.get("/api/oauth/txn/"+secret, "bob")
	require.Equal(t, http.StatusForbidden, off.Code)
	assert.Empty(t, c.calls(), "a resource off for the account is refused before the person is asked about")

	c.keep(bob.Person.ID, "notes")
	for _, w := range []*httptest.ResponseRecorder{
		h.get("/api/oauth/txn/"+txnID, "bob"),
		h.consentPost("/api/oauth/txn/"+txnID+"/approve", "bob"),
	} {
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Equal(t, `{"error":"forbidden","message":"the module is not on for your account"}`, w.Body.String())
		assert.Equal(t, off.Body.String(), w.Body.String(), "he learns nothing more than from a switch that is off")
	}
	assert.Empty(t, h.store.grantList())
	assert.Zero(t, h.store.codeCount())
	assert.Zero(t, h.store.auditActions()["oauth.grant.create"])
	calls := c.calls()
	require.Len(t, calls, 2)
	for _, call := range calls {
		assert.Equal(t, bob.Person, call.person, "the viewer as the session has them")
		assert.Equal(t, core.ResourceID("notes"), call.resource)
	}

	assert.Equal(t, http.StatusOK, h.get("/api/oauth/txn/"+txnID, "alice").Code, "the check is the person's")

	c.keep(bob.Person.ID)
	assert.Equal(t, "st-notes", h.approveTxn(txnID, "bob").Query().Get("state"))
	require.Len(t, h.store.grantList(), 1)

	other, _ := h.startTxn(tc, "photos")
	c.keep(bob.Person.ID, "photos")
	w := h.consentPost("/api/oauth/txn/"+other+"/deny", "bob")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "access_denied", redirectOf(t, w).Query().Get("error"))
}

// TestConsentPersonalCatalogFailure: a failure of AllowedFor is the 500 of a failed Available, logged, and consumes
// nothing: the same transaction is approved once the catalog answers.
func TestConsentPersonalCatalogFailure(t *testing.T) {
	h, c := newPersonalHarness(t, false)
	tc := h.registerDCR(claudeCallback, authNone)
	txnID, _ := h.startTxn(tc, "notes")
	c.fail(errors.New("registry down"))
	for _, w := range []*httptest.ResponseRecorder{
		h.get("/api/oauth/txn/"+txnID, "bob"),
		h.consentPost("/api/oauth/txn/"+txnID+"/approve", "bob"),
	} {
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Equal(t, `{"error":"internal","message":"the module registry failed"}`, w.Body.String())
	}
	assert.Len(t, h.logged("oauth: reading whether a person may use a resource failed"), 2)
	assert.Empty(t, h.store.grantList())
	assert.Zero(t, h.store.codeCount())

	c.fail(nil)
	h.approveTxn(txnID, "bob")
	require.Len(t, h.store.grantList(), 1)
}

// TestTokenRefusesAPersonKeptFromTheResource: once the catalog keeps the notes and photos from Bob, neither his
// refresh token nor a code he got before can be used: invalid_grant, with the bytes of any dead grant. The catalog is
// asked inside the store transaction, about the grant's person as the store has them. Nothing is spent, revoked or
// audited, and no token is issued, so once he is let in again the same refresh token and code work. Alice connects
// meanwhile as before.
func TestTokenRefusesAPersonKeptFromTheResource(t *testing.T) {
	h, c := newPersonalHarness(t, false)
	tc := h.registerDCR(chatgptCallback, authNone)
	tk := h.connect(tc, "bob", "notes")
	code, verifier := h.codeFor(tc, "bob", "photos")
	audited, issued, asked := h.store.auditActions(), h.store.tokenCount(), len(c.calls())

	c.keep(bob.Person.ID, "notes", "photos")
	w := h.refresh(tc, tk.RefreshToken)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, invalidGrant, w.Body.String())
	w = h.clientPost("/oauth/token", tc, exchangeForm(tc, code, verifier))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, invalidGrant, w.Body.String())

	spent, _ := h.store.token(tk.RefreshToken)
	assert.Nil(t, spent.UsedAt, "the refresh token is left")
	_, ok := h.store.code(code)
	assert.True(t, ok, "the code is left")
	for _, g := range h.store.grantList() {
		assert.Nil(t, g.RevokedAt)
	}
	assert.Equal(t, audited, h.store.auditActions())
	assert.Equal(t, issued, h.store.tokenCount(), "no token was issued")
	stored, ok := h.store.person(bob.Person.ID)
	require.True(t, ok)
	calls := c.calls()[asked:]
	assert.Equal(t, []allowedCall{
		{person: stored, resource: "notes", inTx: true},
		{person: stored, resource: "photos", inTx: true},
	}, calls)
	assert.True(t, h.valid(tk.AccessToken, "notes"),
		"the token check reads no person: the MCP access check refuses the person (package mcpguard)")

	alices := h.connect(tc, "alice", "notes")
	assert.True(t, h.valid(alices.AccessToken, "notes"))

	c.keep(bob.Person.ID)
	assert.Equal(t, http.StatusOK, h.refresh(tc, tk.RefreshToken).Code)
	photos := h.exchange(tc, code, verifier)
	assert.True(t, h.valid(photos.AccessToken, "photos"))
}

// TestTokenRefreshReplayOfAPersonKeptFromTheResource: the person check comes before the refresh grace, so a refresh
// token replaced moments ago that comes back while its person is kept from the resource is invalid_grant too. It is
// neither reuse nor spent: the tokens it was replaced by stay live, and once the person is let in again the grace
// answers the same tokens. After the grace a spent token is still reuse while the person is kept: the family is
// revoked and audited.
func TestTokenRefreshReplayOfAPersonKeptFromTheResource(t *testing.T) {
	h, c := newPersonalHarness(t, false)
	tc := h.registerDCR(chatgptCallback, authNone)
	first := h.connect(tc, "bob", "notes")
	w := h.refresh(tc, first.RefreshToken)
	require.Equal(t, http.StatusOK, w.Code)
	var next tokens
	decode(t, w, &next)

	c.keep(bob.Person.ID, "notes")
	w = h.refresh(tc, first.RefreshToken)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, invalidGrant, w.Body.String())
	assert.Zero(t, h.store.auditActions()["oauth.refresh.reuse"])
	assert.True(t, h.valid(next.AccessToken, "notes"), "the family is not revoked")
	replacement, _ := h.store.token(next.RefreshToken)
	assert.Nil(t, replacement.UsedAt)

	c.keep(bob.Person.ID)
	w = h.refresh(tc, first.RefreshToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var again tokens
	decode(t, w, &again)
	assert.Equal(t, next, again, "the grace answers the same tokens")

	c.keep(bob.Person.ID, "notes")
	h.clock.advance(refreshGrace + time.Second)
	assert.Equal(t, http.StatusBadRequest, h.refresh(tc, first.RefreshToken).Code)
	assert.Equal(t, 1, h.store.auditActions()["oauth.refresh.reuse"])
	assert.False(t, h.valid(next.AccessToken, "notes"), "reuse still revokes the family")
}

// TestTokenPersonalCatalogFailure: a failure of AllowedFor is server_error, and the code or refresh token stays for
// the retry.
func TestTokenPersonalCatalogFailure(t *testing.T) {
	h, c := newPersonalHarness(t, false)
	tc := h.registerDCR(claudeCallback, authNone)
	code, verifier := h.codeFor(tc, "bob", "notes")
	c.fail(errors.New("registry down"))
	w := h.clientPost("/oauth/token", tc, exchangeForm(tc, code, verifier))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, `{"error":"server_error"}`, w.Body.String())
	assert.Len(t, h.logged("oauth: code exchange failed"), 1)
	c.fail(nil)
	tk := h.exchange(tc, code, verifier)

	c.fail(errors.New("registry down"))
	w = h.refresh(tc, tk.RefreshToken)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, `{"error":"server_error"}`, w.Body.String())
	c.fail(nil)
	assert.Equal(t, http.StatusOK, h.refresh(tc, tk.RefreshToken).Code, "a retry after a failure is no reuse")
	assert.Zero(t, h.store.auditActions()["oauth.refresh.reuse"])
}

// TestTokenAsksOnlyThePerson: the token endpoint does not ask Available. A resource switched off for the whole
// account keeps its connections (its calls are refused by the MCP access check): the code exchange and the refresh
// still work.
func TestTokenAsksOnlyThePerson(t *testing.T) {
	h, c := newPersonalHarness(t, false)
	tc := h.registerDCR(chatgptCallback, authNone)
	tk := h.connect(tc, "bob", "notes")
	code, verifier := h.codeFor(tc, "bob", "photos")
	h.catalog.switchOff(millers.ID, "notes")
	h.catalog.switchOff(millers.ID, "photos")
	asked := len(c.calls())

	assert.Equal(t, http.StatusOK, h.refresh(tc, tk.RefreshToken).Code)
	h.exchange(tc, code, verifier)
	assert.Len(t, c.calls(), asked+2, "the person is asked about")
}

// TestTokenAndConsentWithACatalogWithoutThePersonalInterface: an application whose catalog is only a
// core.ResourceCatalog (a home hub) gets today's consent and token endpoint: nobody is asked about, and a person its
// catalog would keep connects, exchanges and refreshes.
func TestTokenAndConsentWithACatalogWithoutThePersonalInterface(t *testing.T) {
	h, c := newPersonalHarness(t, true)
	c.keep(bob.Person.ID, "notes")
	c.fail(errors.New("never asked"))
	tc := h.registerDCR(chatgptCallback, authNone)
	txnID, _ := h.startTxn(tc, "notes")
	assert.Equal(t, http.StatusOK, h.get("/api/oauth/txn/"+txnID, "bob").Code)
	tk := h.connect(tc, "bob", "notes")
	assert.Equal(t, http.StatusOK, h.refresh(tc, tk.RefreshToken).Code)
	assert.Empty(t, c.calls())
}
