package oauth

// A catalog that describes a resource per person (core.PersonalResources): the consent screen shows what ResourceFor
// returns for the viewer, tools grouped by core.ToolInfo.Group, while whether the resource can be connected is still
// the catalog's Resource, Available and AllowedFor. A catalog without the interface is never asked.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// bundleCatalog is personalCatalog that also describes resource "all" for each person: the tools of the services the
// person put in it, grouped by service.
type bundleCatalog struct {
	*personalCatalog

	mu    sync.Mutex
	per   map[core.PersonID][]core.ToolInfo
	err   error
	asked []core.PersonID
}

var _ core.PersonalResources = (*bundleCatalog)(nil)

func (c *bundleCatalog) ResourceFor(_ context.Context, p core.Person, id core.ResourceID) (core.ResourceInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, p.ID)
	if c.err != nil {
		return core.ResourceInfo{}, c.err
	}
	info, err := c.Resource(context.Background(), id)
	if err != nil {
		return core.ResourceInfo{}, err
	}
	if id == "all" {
		info.Tools = slices.Clone(c.per[p.ID])
	}
	return info, nil
}

func (c *bundleCatalog) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

func (c *bundleCatalog) calls() []core.PersonID {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.asked)
}

// newBundleHarness is newHarness with a bundleCatalog over the same resources plus "all" («Family Hub», on for the
// Millers): Alice's bundle holds a tool of Notes and one of Photos, Bob's is empty. plain hands the server only the
// catalog's core.PersonalCatalog.
func newBundleHarness(t *testing.T, plain bool) (*harness, *bundleCatalog) {
	t.Helper()
	var c *bundleCatalog
	h := newHarnessWith(t, func(o *Options) {
		f, ok := o.Catalog.(*fakeCatalog)
		require.True(t, ok)
		f.add(core.ResourceInfo{ID: "all", Name: "Family Hub", Description: "Every service in one connector"}, true,
			millers.ID)
		c = &bundleCatalog{
			personalCatalog: &personalCatalog{fakeCatalog: f, kept: map[core.PersonID][]core.ResourceID{}},
			per: map[core.PersonID][]core.ToolInfo{alice.Person.ID: {
				{Name: "messages_list", Title: "Сообщения", Access: "read", Group: "Notes"},
				{Name: "photos_news", Title: "Новости", Access: "read", Group: "Детский сад"},
			}},
		}
		if plain {
			o.Catalog = struct{ core.PersonalCatalog }{c}
		} else {
			o.Catalog = c
		}
	})
	c.store = h.store
	return h, c
}

func TestTxnInfoShowsTheResourceForTheViewer(t *testing.T) {
	h, c := newBundleHarness(t, false)
	tc := h.registerDCR(claudeCallback, authNone)
	txnID, _ := h.startTxn(tc, "all")

	w := h.get("/api/oauth/txn/"+txnID, "alice")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{
		"assistant": "claude",
		"client_name": "Test",
		"client_kind": "dcr",
		"redirect_host": "claude.ai",
		"started_from": "unknown",
		"resource": {
			"id": "all",
			"name": "Family Hub",
			"description": "Every service in one connector",
			"tools": [
				{"name": "messages_list", "title": "Сообщения", "access": "read", "group": "Notes"},
				{"name": "photos_news", "title": "Новости", "access": "read", "group": "Детский сад"}
			]
		},
		"account": {"id": "acc_millers", "name": "Millers"},
		"already_granted": false
	}`, w.Body.String())

	w = h.get("/api/oauth/txn/"+txnID, "bob")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"resource":{"id":"all","name":"Family Hub",`+
		`"description":"Every service in one connector","tools":[]}`, "Bob's bundle is his own, empty")
	assert.Equal(t, []core.PersonID{alice.Person.ID, bob.Person.ID}, c.calls())

	notes, _ := h.startTxn(tc, "notes")
	w = h.get("/api/oauth/txn/"+notes, "alice")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), `"group"`, "a tool without a group has no group member")
}

// TestResourceForIsAskedOnlyAfterTheChecks: a resource that is off for the account or kept from the person is refused
// as before, without asking ResourceFor; approving never asks it.
func TestResourceForIsAskedOnlyAfterTheChecks(t *testing.T) {
	h, c := newBundleHarness(t, false)
	tc := h.registerDCR(claudeCallback, authNone)
	txnID, _ := h.startTxn(tc, "all")
	c.keep(bob.Person.ID, "all")
	assert.Equal(t, http.StatusForbidden, h.get("/api/oauth/txn/"+txnID, "bob").Code)
	h.catalog.switchOff(millers.ID, "all")
	assert.Equal(t, http.StatusForbidden, h.get("/api/oauth/txn/"+txnID, "alice").Code)
	assert.Empty(t, c.calls())

	c.keep(bob.Person.ID)
	h.catalog.add(core.ResourceInfo{ID: "all", Name: "Family Hub"}, true, millers.ID)
	h.approveTxn(txnID, "alice")
	assert.Empty(t, c.calls(), "approving reads no description")
}

func TestResourceForFailures(t *testing.T) {
	h, c := newBundleHarness(t, false)
	tc := h.registerDCR(claudeCallback, authNone)
	txnID, _ := h.startTxn(tc, "all")

	c.fail(fakeNotFound("bundle"))
	w := h.get("/api/oauth/txn/"+txnID, "alice")
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, `{"error":"not_found","message":"the module is not available"}`, w.Body.String())

	c.fail(errors.New("registry down"))
	w = h.get("/api/oauth/txn/"+txnID, "alice")
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, `{"error":"internal","message":"the module registry failed"}`, w.Body.String())
	require.Len(t, h.logged("oauth: reading a resource for a person failed"), 1)

	c.fail(nil)
	assert.Equal(t, http.StatusOK, h.get("/api/oauth/txn/"+txnID, "alice").Code, "the transaction is still there")
}

// TestACatalogWithoutPersonalResourcesShowsTheResource: the same catalog behind only core.PersonalCatalog is never
// asked ResourceFor, and the consent screen shows the catalog's Resource as it always did.
func TestACatalogWithoutPersonalResourcesShowsTheResource(t *testing.T) {
	h, c := newBundleHarness(t, true)
	tc := h.registerDCR(claudeCallback, authNone)
	txnID, _ := h.startTxn(tc, "all")
	w := h.get("/api/oauth/txn/"+txnID, "alice")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"resource":{"id":"all","name":"Family Hub",`+
		`"description":"Every service in one connector","tools":[]}`)
	assert.Empty(t, c.calls())
}
