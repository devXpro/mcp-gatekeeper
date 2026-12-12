package mcpguard

// A catalog that keeps resources from some people (core.PersonalCatalog): every call the guard lets through asks it
// about the token's person, after the account's switch, through Middleware and MiddlewareFor alike. A catalog without
// the interface is never asked.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
)

// personalResources is fakeResources as a core.PersonalCatalog: a multi-module hub whose owner keeps some resources
// from some people. It records the person of every AllowedFor call.
type personalResources struct {
	*fakeResources

	mu    sync.Mutex
	kept  map[core.PersonID][]core.ResourceID
	err   error
	asked []core.Person
}

var _ core.PersonalCatalog = (*personalResources)(nil)

func (p *personalResources) AllowedFor(_ context.Context, person core.Person, id core.ResourceID) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, person)
	if p.err != nil {
		return false, p.err
	}
	return !slices.Contains(p.kept[person.ID], id), nil
}

// keep keeps ids from person; none lets them use every resource again.
func (p *personalResources) keep(person core.PersonID, ids ...core.ResourceID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.kept[person] = ids
}

func (p *personalResources) fail(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
}

func (p *personalResources) askedAbout() []core.PersonID {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []core.PersonID
	for _, person := range p.asked {
		ids = append(ids, person.ID)
	}
	return ids
}

// onlyResources hides every method but core.ResourceCatalog's: an application whose catalog does not implement
// core.PersonalCatalog.
type onlyResources struct{ core.ResourceCatalog }

// newPersonalHarness is a harness whose Resources is a personalResources over its switches; plain hands the guard
// only its core.ResourceCatalog.
func newPersonalHarness(t *testing.T, plain bool) (*harness, *personalResources) {
	t.Helper()
	var p *personalResources
	h := newHarness(t, harnessOptions{catalog: func(f *fakeResources) core.ResourceCatalog {
		p = &personalResources{fakeResources: f, kept: map[core.PersonID][]core.ResourceID{}}
		if plain {
			return onlyResources{p}
		}
		return p
	}})
	return h, p
}

// doors are the guard's two middlewares in front of the harness's proxy: Middleware on the harness's own server, and
// MiddlewareFor("hello") served in process. Each sends a POST to /mcp/hello with auth.
func doors(t *testing.T, h *harness) map[string]func(auth string) (int, string) {
	t.Helper()
	forHello := h.guard.MiddlewareFor("hello")(http.HandlerFunc(h.proxy))
	return map[string]func(string) (int, string){
		"Middleware": func(auth string) (int, string) {
			a := h.do(t, h.request(t, http.MethodPost, "/mcp/hello", auth, strings.NewReader(`{}`)))
			return a.status, string(a.body)
		},
		"MiddlewareFor": func(auth string) (int, string) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp/hello", strings.NewReader(`{}`))
			req.Header.Set("Authorization", auth)
			rec := httptest.NewRecorder()
			forHello.ServeHTTP(rec, req)
			return rec.Code, rec.Body.String()
		},
	}
}

const offForTheAccount = `{"error":"forbidden","message":"the module is not on for this account"}`

// TestGuardRefusesAPersonKeptFromTheResource: Bella's account has hello on, but the catalog keeps it from her. Both
// middlewares answer her the 403 of a resource that is off for the account, byte for byte, without a challenge, a
// log record or the next handler; Alice of the same account passes. The catalog is asked about the person as the
// people store has them, and only once the token, the person and the account's switch passed. Let in again, Bella's
// same token works.
func TestGuardRefusesAPersonKeptFromTheResource(t *testing.T) {
	for _, door := range []string{"Middleware", "MiddlewareFor"} {
		t.Run(door, func(t *testing.T) {
			h, p := newPersonalHarness(t, false)
			send := doors(t, h)[door]
			p.keep("per_bella", "hello")

			status, body := send("Bearer tok-bob") // hello is off for Bob's account
			require.Equal(t, http.StatusForbidden, status)
			require.Equal(t, offForTheAccount, body)
			for _, tok := range []string{"tok-off", "tok-nope"} {
				status, _ = send("Bearer " + tok)
				require.Equal(t, http.StatusUnauthorized, status, tok)
			}
			assert.Empty(t, p.askedAbout(), "asked only after the token, the person and the account's switch")

			status, body = send("Bearer tok-bella")
			assert.Equal(t, http.StatusForbidden, status)
			assert.Equal(t, offForTheAccount, body, "she learns nothing more than from a switch that is off")
			assert.Empty(t, h.passed(), "nothing reaches the application's handler")
			assert.Empty(t, h.upstream.requests())
			assert.Empty(t, h.logs.Records(), "a refusal is no failure of the application")
			p.mu.Lock()
			asked := slices.Clone(p.asked)
			p.mu.Unlock()
			require.Len(t, asked, 1)
			assert.Equal(t, core.Person{ID: "per_bella", AccountID: "acc_a", Name: "Bella", Role: core.RoleMember},
				asked[0], "the person as the people store has them")

			status, body = send("Bearer tok-alice")
			require.Equal(t, http.StatusOK, status, body)
			p.keep("per_carol", "other") // kept from another resource only
			status, body = send("Bearer tok-carol")
			require.Equal(t, http.StatusOK, status, body)
			p.keep("per_bella")
			status, body = send("Bearer tok-bella")
			require.Equal(t, http.StatusOK, status, body)
			got := h.passed()
			require.Len(t, got, 3)
			assert.Equal(t, core.PersonID("per_bella"), got[2].person.ID)
			assert.Equal(t, []core.PersonID{"per_bella", "per_alice", "per_carol", "per_bella"}, p.askedAbout())
		})
	}
}

// TestGuardKeptPersonHeaders: the 403 of a kept person carries the guard's secure headers and no
// WWW-Authenticate, as the 403 of a switch that is off.
func TestGuardKeptPersonHeaders(t *testing.T) {
	h, p := newPersonalHarness(t, false)
	p.keep("per_bella", "hello")
	kept := h.do(t, h.request(t, http.MethodPost, "/mcp/hello", "Bearer tok-bella", strings.NewReader(`{}`)))
	off := h.do(t, h.request(t, http.MethodPost, "/mcp/hello", "Bearer tok-bob", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusForbidden, kept.status)
	assert.Equal(t, off.body, kept.body)
	for _, name := range []string{"WWW-Authenticate", "Content-Type", "Content-Security-Policy", "Cache-Control",
		"X-Content-Type-Options"} {
		assert.Equal(t, off.header.Values(name), kept.header.Values(name), name)
	}
	assert.Equal(t, headerNames(off.header), headerNames(kept.header))
}

// TestGuardPersonalCatalogFailure: a failure of AllowedFor is the guard's internal answer, logged once with the
// resource, through both middlewares; the next handler never runs.
func TestGuardPersonalCatalogFailure(t *testing.T) {
	for _, door := range []string{"Middleware", "MiddlewareFor"} {
		t.Run(door, func(t *testing.T) {
			h, p := newPersonalHarness(t, false)
			send := doors(t, h)[door]
			p.fail(errors.New("mongo is down"))
			status, body := send("Bearer tok-alice")
			require.Equal(t, http.StatusInternalServerError, status)
			assert.Equal(t, `{"error":"`+httpsec.CodeInternal+`","message":"internal error"}`, body)
			assert.Empty(t, h.passed())
			recs := h.logs.Records()
			require.Len(t, recs, 1)
			assert.Equal(t, "mcpguard: check whether the person may use the resource", recs[0].Message)
			assert.Equal(t, "hello", recs[0].Attrs["resource"])
			assert.Contains(t, recs[0].Attrs["err"], "mongo is down")
			h.requireNoSecrets(t, "tok-alice")

			p.fail(nil)
			status, body = send("Bearer tok-alice")
			require.Equal(t, http.StatusOK, status, body)
		})
	}
}

// TestGuardWithACatalogWithoutThePersonalInterface: an application whose catalog is only a core.ResourceCatalog (a
// home hub) gets today's guard: nobody is asked about, and a person its catalog would keep passes.
func TestGuardWithACatalogWithoutThePersonalInterface(t *testing.T) {
	for _, door := range []string{"Middleware", "MiddlewareFor"} {
		t.Run(door, func(t *testing.T) {
			h, p := newPersonalHarness(t, true)
			send := doors(t, h)[door]
			p.keep("per_bella", "hello")
			p.fail(errors.New("never asked"))
			status, body := send("Bearer tok-bella")
			require.Equal(t, http.StatusOK, status, body)
			status, body = send("Bearer tok-bob")
			require.Equal(t, http.StatusForbidden, status)
			assert.Equal(t, offForTheAccount, body)
			assert.Empty(t, p.askedAbout())
			assert.Empty(t, h.logs.Records())
		})
	}
}
