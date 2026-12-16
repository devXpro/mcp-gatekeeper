package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testZone   = "0123456789abcdef0123456789abcdef"
	testRecord = "fedcba9876543210fedcba9876543210"
	testToken  = "test-token-not-a-secret"
)

// testCertPEM is a cert.pem as cloudflared saves it: one ARGO TUNNEL TOKEN block with the zone, the account and the
// token.
func testCertPEM(t *testing.T, zone string) []byte {
	t.Helper()
	b, err := json.Marshal(originCert{ZoneID: zone, AccountID: "acc", APIToken: testToken}) //nolint:gosec // G117: a fixture token
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: certTokenBlock, Bytes: b})
}

// fakeAPI plays Cloudflare's API for one zone: the DNS records of hub.example.com, and the zone's name.
type fakeAPI struct {
	mu       sync.Mutex
	records  []dnsRecord
	zone     string // the zone's name; "" is example.com
	noZone   bool   // the zone's own request: 403 with an authentication error
	refuse   bool   // every request: 403 with an authentication error
	requests []string
	auth     []string
}

func (a *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, r.Method+" "+r.URL.RequestURI())
	a.auth = append(a.auth, r.Header.Get("Authorization"))
	w.Header().Set("Content-Type", "application/json")
	answer := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
	}
	if a.refuse || (a.noZone && r.URL.Path == "/zones/"+testZone) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}`))
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones/"+testZone+"/dns_records":
		var out []dnsRecord
		for _, rec := range a.records {
			if rec.Name == r.URL.Query().Get("name") {
				out = append(out, rec)
			}
		}
		answer(out)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/"+testZone+"/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/zones/"+testZone+"/dns_records/")
		for i, rec := range a.records {
			if rec.ID == id {
				a.records = append(a.records[:i], a.records[i+1:]...)
				answer(map[string]string{"id": id})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":81044,"message":"Record does not exist."}]}`))
	case r.Method == http.MethodGet && r.URL.Path == "/zones/"+testZone:
		name := a.zone
		if name == "" {
			name = "example.com"
		}
		answer(map[string]string{"id": testZone, "name": name})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":7003,"message":"No route for that URI"}]}`))
	}
}

func (a *fakeAPI) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.requests...)
}

func (a *fakeAPI) recs() []dnsRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]dnsRecord(nil), a.records...)
}

func (a *fakeAPI) tokens() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.auth...)
}

// connected is a connector whose directory holds the tunnel of hub.example.com, as Connect leaves it, with the API
// at api.
func connected(t *testing.T, f *fakeCloudflared, api *fakeAPI) *Connector {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	c, err := New(Options{Runner: f, Dir: filepath.Join(t.TempDir(), "tunnel"), Service: "http://fh-hub:8080",
		TempDir: t.TempDir(), NamePrefix: "acme-", StopHint: "docker compose stop cloudflared", APIBase: srv.URL,
		HTTPClient: srv.Client()})
	require.NoError(t, err)
	_, err = c.Connect(t.Context(), ConnectOptions{Hostname: "hub.example.com"}, &bytes.Buffer{})
	require.NoError(t, err)
	f.calls, f.certSeen = nil, nil
	return c
}

// hubRecord is tunnel.json as connected leaves it.
var hubRecord = Record{Name: "acme-hub-example-com", ID: tunnelID, Hostname: "hub.example.com"}

func assertKept(t *testing.T, c *Connector) {
	t.Helper()
	for _, name := range []string{ConfigFile, CredentialsFile, RecordFile} {
		assert.FileExists(t, filepath.Join(c.dir, name), "kept, so the command can run again")
	}
}

func tunnelRecord() dnsRecord {
	return dnsRecord{ID: testRecord, Type: "CNAME", Name: "hub.example.com", Content: tunnelID + ".cfargotunnel.com"}
}

func assertGone(t *testing.T, c *Connector) {
	t.Helper()
	for _, name := range []string{ConfigFile, CredentialsFile, RecordFile} {
		assert.NoFileExists(t, filepath.Join(c.dir, name))
	}
	rec, err := ReadRecord(c.dir)
	require.NoError(t, err)
	assert.Equal(t, Record{}, rec, "the directory names no tunnel")
}

func TestDisconnect(t *testing.T) {
	f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
	api := &fakeAPI{records: []dnsRecord{
		tunnelRecord(),
		{ID: "11111111111111111111111111111111", Type: "A", Name: "www.example.com", Content: "203.0.113.7"},
	}}
	c := connected(t, f, api)

	var out bytes.Buffer
	d, err := c.Disconnect(t.Context(), &out)
	require.NoError(t, err, out.String())
	assert.Equal(t, Disconnected{Record: hubRecord, DNSRecordDeleted: true, TunnelDeleted: true, FilesDeleted: true}, d)
	assert.Equal(t, []string{"tunnel login", "tunnel delete -f " + tunnelID}, f.commands())
	assert.Equal(t, []string{
		"GET /zones/" + testZone,
		"GET /zones/" + testZone + "/dns_records?name=hub.example.com",
		"DELETE /zones/" + testZone + "/dns_records/" + testRecord,
	}, api.seen())
	for _, a := range api.tokens() {
		assert.Equal(t, "Bearer "+testToken, a, "the certificate's own token")
	}
	assert.Len(t, api.recs(), 1, "only the tunnel's record went")
	assertGone(t, c)
	noLeftoverHome(t, c)
	for _, cert := range f.certSeen {
		assert.NoFileExists(t, cert)
	}

	s := out.String()
	assert.Equal(t, 1, strings.Count(s, "https://dash.cloudflare.com/argotunnel"), "the link is shown once")
	for _, want := range []string{
		"Step 1/3: authorize Cloudflare. Open the link below, sign in and pick the zone of hub.example.com.",
		waitLine,
		"Step 2/3: delete the DNS record of hub.example.com.",
		"Deleted the CNAME hub.example.com → " + tunnelID + ".cfargotunnel.com.",
		"Step 3/3: delete tunnel acme-hub-example-com (" + tunnelID + ").",
		"Deleted the Cloudflare account certificate.",
	} {
		assert.Contains(t, s, want)
	}
	assert.True(t, strings.HasSuffix(s, "Stop the tunnel's connector: docker compose stop cloudflared\n"), s)
	assert.NotContains(t, s, testToken)

	// Nothing is left to disconnect.
	_, err = c.Disconnect(t.Context(), &out)
	require.ErrorIs(t, err, ErrNotConnected)
}

// A record of the host that is not the tunnel's CNAME (the host moved elsewhere already) is left alone; the tunnel
// still goes.
func TestDisconnectLeavesOtherRecords(t *testing.T) {
	f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
	api := &fakeAPI{records: []dnsRecord{
		{ID: testRecord, Type: "A", Name: "hub.example.com", Content: "203.0.113.7"},
		{ID: "22222222222222222222222222222222", Type: "CNAME", Name: "hub.example.com",
			Content: "6ff42ae2-0000-4adf-8112-31c55c1551ef.cfargotunnel.com"},
	}}
	c := connected(t, f, api)
	var out bytes.Buffer
	d, err := c.Disconnect(t.Context(), &out)
	require.NoError(t, err, out.String())
	assert.Equal(t, Disconnected{Record: hubRecord, TunnelDeleted: true, FilesDeleted: true}, d)
	assert.Len(t, api.recs(), 2)
	assert.Contains(t, out.String(), "hub.example.com points elsewhere (A 203.0.113.7, CNAME "+
		"6ff42ae2-0000-4adf-8112-31c55c1551ef.cfargotunnel.com), not at this tunnel: left alone.")
	assertGone(t, c)

	// A zone without the record says which zone it read.
	f = &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
	c = connected(t, f, &fakeAPI{})
	out.Reset()
	_, err = c.Disconnect(t.Context(), &out)
	require.NoError(t, err)
	assert.Contains(t, out.String(), "hub.example.com has no DNS record in the zone you authorized (example.com): nothing to delete there")
	assertGone(t, c)
}

// Cloudflare refusing the DNS record does not keep the tunnel: it goes, and the error says what to delete by hand.
func TestDisconnectDNSRefused(t *testing.T) {
	f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
	api := &fakeAPI{records: []dnsRecord{tunnelRecord()}, refuse: true}
	c := connected(t, f, api)
	var out bytes.Buffer
	d, err := c.Disconnect(t.Context(), &out)
	require.ErrorIs(t, err, ErrDNSRecordKept)
	assert.Equal(t, Disconnected{Record: hubRecord, TunnelDeleted: true, FilesDeleted: true}, d)
	assert.Equal(t, "the tunnel is deleted, but the DNS record of hub.example.com is not (cannot list the records of "+
		"hub.example.com: the API answered 10000 Authentication error): delete its CNAME in the Cloudflare dashboard "+
		"(the zone, DNS, Records)", err.Error())
	assert.Equal(t, []string{"tunnel login", "tunnel delete -f " + tunnelID}, f.commands())
	assertGone(t, c)
	assert.NotContains(t, out.String()+err.Error(), testToken)

	// A certificate without a token: the same.
	f = &fakeCloudflared{}
	c = connected(t, f, &fakeAPI{records: []dnsRecord{tunnelRecord()}})
	_, err = c.Disconnect(t.Context(), &out)
	require.ErrorIs(t, err, ErrDNSRecordKept)
	assert.Contains(t, err.Error(), "the account certificate holds no token")
	assertGone(t, c)
}

// A zone that does not hold the hostname stops the disconnect before anything is deleted: the real CNAME would
// dangle behind a deleted tunnel.
func TestDisconnectWrongZone(t *testing.T) {
	for _, zone := range []string{"example.org", "other.example.com", "hub.example.com.example.net"} {
		t.Run(zone, func(t *testing.T) {
			f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
			api := &fakeAPI{zone: zone, records: []dnsRecord{tunnelRecord()}}
			c := connected(t, f, api)
			d, err := c.Disconnect(t.Context(), &bytes.Buffer{})
			require.ErrorIs(t, err, ErrWrongZone)
			assert.NotErrorIs(t, err, ErrDNSRecordKept)
			assert.EqualError(t, err, "you authorized the zone "+zone+", which does not hold hub.example.com: nothing "+
				"was deleted; run the command again and pick the zone of hub.example.com")
			assert.Equal(t, Disconnected{Record: hubRecord}, d)
			assert.Equal(t, []string{"GET /zones/" + testZone}, api.seen(), "no DNS record is asked for or deleted")
			assert.Equal(t, []string{"tunnel login"}, f.commands(), "no tunnel delete")
			assert.Len(t, api.recs(), 1)
			assertKept(t, c)
			noLeftoverHome(t, c)
		})
	}
}

// A zone Cloudflare does not name is not checked: the disconnect goes on as before and deletes what it can.
func TestDisconnectZoneUnknown(t *testing.T) {
	f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
	api := &fakeAPI{noZone: true, records: []dnsRecord{tunnelRecord()}}
	c := connected(t, f, api)
	var out bytes.Buffer
	d, err := c.Disconnect(t.Context(), &out)
	require.NoError(t, err, out.String())
	assert.Equal(t, Disconnected{Record: hubRecord, DNSRecordDeleted: true, TunnelDeleted: true, FilesDeleted: true}, d)
	assert.Equal(t, []string{
		"GET /zones/" + testZone,
		"GET /zones/" + testZone + "/dns_records?name=hub.example.com",
		"DELETE /zones/" + testZone + "/dns_records/" + testRecord,
	}, api.seen())
	assert.Equal(t, []string{"tunnel login", "tunnel delete -f " + tunnelID}, f.commands())
	assertGone(t, c)

	// Without a record there, the sentence names no zone, and the zone is not asked for twice.
	f = &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
	api = &fakeAPI{noZone: true}
	c = connected(t, f, api)
	out.Reset()
	d, err = c.Disconnect(t.Context(), &out)
	require.NoError(t, err)
	assert.Equal(t, Disconnected{Record: hubRecord, TunnelDeleted: true, FilesDeleted: true}, d)
	assert.Contains(t, out.String(), "hub.example.com has no DNS record in the zone you authorized: nothing to delete there")
	assert.Equal(t, []string{"GET /zones/" + testZone, "GET /zones/" + testZone + "/dns_records?name=hub.example.com"},
		api.seen())
	assertGone(t, c)
}

func TestInZone(t *testing.T) {
	for _, tt := range []struct {
		host, zone string
		want       bool
	}{
		{"hub.example.com", "example.com", true},
		{"example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"HUB.Example.com", "example.COM.", true},
		{"hub.notexample.com", "example.com", false},
		{"hub.example.com", "b.example.com", false},
		{"example.com", "hub.example.com", false},
		{"hub.example.com", "example.org", false},
	} {
		assert.Equal(t, tt.want, inZone(tt.host, tt.zone), tt.host+" in "+tt.zone)
	}
}

func TestDisconnectFailures(t *testing.T) {
	t.Run("not authorized", func(t *testing.T) {
		f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
		api := &fakeAPI{records: []dnsRecord{tunnelRecord()}}
		c := connected(t, f, api)
		f.loginFail = true
		d, err := c.Disconnect(t.Context(), &bytes.Buffer{})
		require.ErrorIs(t, err, ErrNotAuthorized)
		assert.Equal(t, Disconnected{Record: hubRecord}, d)
		assert.Equal(t, []string{"tunnel login"}, f.commands())
		assert.Empty(t, api.seen(), "nothing is deleted")
		assertKept(t, c)
		noLeftoverHome(t, c)
	})
	t.Run("stopped at the login", func(t *testing.T) {
		f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
		api := &fakeAPI{records: []dnsRecord{tunnelRecord()}}
		c := connected(t, f, api)
		f.waiting = make(chan struct{})
		type result struct {
			d   Disconnected
			err error
		}
		done := make(chan result, 1)
		go func() {
			d, err := c.Disconnect(t.Context(), &bytes.Buffer{})
			done <- result{d, err}
		}()
		<-f.waiting
		assert.True(t, c.StopLogin())
		res := <-done
		require.ErrorIs(t, res.err, context.Canceled)
		assert.NotErrorIs(t, res.err, ErrNotAuthorized)
		assert.Equal(t, Disconnected{Record: hubRecord}, res.d)
		assert.Equal(t, []string{"tunnel login"}, f.commands())
		assert.Empty(t, api.seen(), "nothing is deleted")
		assertKept(t, c)
		noLeftoverHome(t, c)
	})
	t.Run("the tunnel stays", func(t *testing.T) {
		f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
		api := &fakeAPI{records: []dnsRecord{tunnelRecord()}}
		c := connected(t, f, api)
		f.deleteOut = "Can't get tunnel information. Please check tunnel id: " + tunnelID + ": not found\n"
		d, err := c.Disconnect(t.Context(), &bytes.Buffer{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not delete the tunnel: Can't get tunnel information")
		assert.Contains(t, err.Error(), "pick the zone of hub.example.com")
		assert.Equal(t, Disconnected{Record: hubRecord, DNSRecordDeleted: true}, d, "the CNAME went, the rest did not")
		assert.Empty(t, api.recs())
		assertKept(t, c)
		noLeftoverHome(t, c)
	})
	t.Run("deleted in the dashboard", func(t *testing.T) {
		f := &fakeCloudflared{certPEM: testCertPEM(t, testZone)}
		c := connected(t, f, &fakeAPI{})
		f.deleteOut = "Tunnel " + tunnelID + " has already been deleted\n"
		var out bytes.Buffer
		_, err := c.Disconnect(t.Context(), &out)
		require.NoError(t, err)
		assert.Contains(t, out.String(), "Cloudflare had deleted the tunnel already.")
		assertGone(t, c)
	})
	t.Run("no tunnel", func(t *testing.T) {
		f := &fakeCloudflared{}
		c := newConnector(t, f)
		_, err := c.Disconnect(t.Context(), &bytes.Buffer{})
		require.ErrorIs(t, err, ErrNotConnected)
		assert.Empty(t, f.commands(), "cloudflared never ran")
	})
	t.Run("a broken record", func(t *testing.T) {
		f := &fakeCloudflared{}
		c := newConnector(t, f)
		require.NoError(t, os.MkdirAll(c.dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(c.dir, RecordFile), []byte(`{"id":"../x"}`), 0o600))
		_, err := c.Disconnect(t.Context(), &bytes.Buffer{})
		require.ErrorContains(t, err, "not a tunnel id")
		assert.Empty(t, f.commands())
	})
	t.Run("serialized", func(t *testing.T) {
		c := newConnector(t, &fakeCloudflared{})
		c.mu.Lock()
		_, err := c.Disconnect(t.Context(), &bytes.Buffer{})
		c.mu.Unlock()
		require.ErrorContains(t, err, "another")
	})
}

// A tunnel that never got its hostname (a connect that stopped at the DNS step) is deleted without asking for DNS.
func TestDisconnectWithoutHostname(t *testing.T) {
	f := &fakeCloudflared{certPEM: testCertPEM(t, testZone), dnsOut: "zone not found\n"}
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	c, err := New(Options{Runner: f, Dir: filepath.Join(t.TempDir(), "tunnel"), Service: "http://fh-hub:8080",
		TempDir: t.TempDir(), APIBase: srv.URL, HTTPClient: srv.Client()})
	require.NoError(t, err)
	_, err = c.Connect(t.Context(), ConnectOptions{Hostname: "hub.example.com"}, &bytes.Buffer{})
	require.Error(t, err)
	rec, err := ReadRecord(c.dir)
	require.NoError(t, err)
	require.Equal(t, tunnelID, rec.ID)
	require.Empty(t, rec.Hostname)

	var out bytes.Buffer
	_, err = c.Disconnect(t.Context(), &out)
	require.NoError(t, err)
	assert.Contains(t, out.String(), "pick the zone of the tunnel's hostname")
	assert.Contains(t, out.String(), "no hostname was pointed at this tunnel")
	assert.Empty(t, api.seen())
	assertGone(t, c)
	assert.NotContains(t, out.String(), "Stop the tunnel's connector", "no hint without StopHint")
}

func TestReadOriginCert(t *testing.T) {
	dir := t.TempDir()
	write := func(b []byte) string {
		p := filepath.Join(dir, "cert.pem")
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	// An older certificate holds a key and a certificate before the token.
	old := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("c")})...)
	oc, err := readOriginCert(write(append(old, testCertPEM(t, testZone)...)))
	require.NoError(t, err)
	assert.Equal(t, originCert{ZoneID: testZone, AccountID: "acc", APIToken: testToken}, oc)

	for name, b := range map[string][]byte{
		"no token block": old,
		"not json":       pem.EncodeToMemory(&pem.Block{Type: certTokenBlock, Bytes: []byte("{")}),
		"a bad zone":     testCertPEM(t, "../../accounts"),
		"no token": pem.EncodeToMemory(&pem.Block{Type: certTokenBlock,
			Bytes: []byte(`{"zoneID":"` + testZone + `","apiToken":""}`)}),
	} {
		_, err := readOriginCert(write(b))
		require.Error(t, err, name)
	}
	_, err = readOriginCert(filepath.Join(dir, "missing.pem"))
	require.True(t, errors.Is(err, os.ErrNotExist))
}
