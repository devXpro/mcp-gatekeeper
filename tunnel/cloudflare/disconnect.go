package cloudflare

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Cloudflare's API, which Disconnect asks with the token of the account certificate.
const (
	apiTimeout     = 30 * time.Second
	defaultAPIBase = "https://api.cloudflare.com/client/v4"
	fedAPIBase     = "https://api.fed.cloudflare.com/client/v4"
	fedEndpoint    = "fed" // cert.pem's endpoint for a FedRAMP account
	// certTokenBlock is the PEM block of cert.pem that holds the account's ids and token (cloudflared's
	// credentials.OriginCert).
	certTokenBlock = "ARGO TUNNEL TOKEN" //nolint:gosec // G101: the name of a PEM block, no credential
	// tunnelTarget ends the content of the CNAME `tunnel route dns` makes: <tunnel id>.cfargotunnel.com.
	tunnelTarget = ".cfargotunnel.com"
	maxAPIAnswer = 1 << 20
)

var (
	// cfIDRe is a zone id or a DNS record id of Cloudflare's: they go into the API's paths.
	cfIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// goneRe is cloudflared's answer to deleting a tunnel Cloudflare has deleted already (in the dashboard, or by an
	// earlier run that stopped before it removed the files). A tunnel the account does not have at all is another
	// answer: the operator may have picked a zone of another account.
	goneRe = regexp.MustCompile(`(?i)has already been deleted`)
)

// ErrNotConnected marks a disconnect of a tunnel directory that holds no tunnel. Test it with errors.Is.
var ErrNotConnected = errors.New("no Cloudflare Tunnel is set up here")

// ErrDNSRecordKept marks a disconnect that deleted the tunnel but not the hostname's DNS record, because Cloudflare
// refused or could not be asked. The message says what to delete in the dashboard. Test it with errors.Is.
var ErrDNSRecordKept = errors.New("the DNS record was not deleted")

// dnsKeptError is the error of a disconnect that left the DNS record: the operator's message, and ErrDNSRecordKept
// for errors.Is.
type dnsKeptError struct{ host, why string }

func (e dnsKeptError) Error() string {
	return "the tunnel is deleted, but the DNS record of " + e.host + " is not (" + e.why + "): delete its CNAME in " +
		"the Cloudflare dashboard (the zone, DNS, Records)"
}

func (dnsKeptError) Unwrap() error { return ErrDNSRecordKept }

// Disconnect removes the tunnel the directory holds (tunnel.json), after a fresh authorization:
//
//  1. `cloudflared tunnel login` prints a link, as at Connect; the operator picks the zone of the hostname.
//  2. The hostname's CNAME to the tunnel (<tunnel id>.cfargotunnel.com) is deleted through Cloudflare's API, with the
//     token of the account certificate the login gave: cloudflared has no command for it. A record of the hostname
//     that points elsewhere is left alone.
//  3. `cloudflared tunnel delete -f` deletes the tunnel, also while a cloudflared still runs it. One Cloudflare has
//     deleted already counts as deleted.
//  4. config.yml, credentials.json and tunnel.json leave the directory, and the account certificate is deleted.
//
// A DNS record Cloudflare would not delete does not stop the rest: the tunnel and the files still go, and the error
// wraps ErrDNSRecordKept. A directory without a tunnel is ErrNotConnected and runs nothing; an authorization that does
// not complete is ErrNotAuthorized and deletes nothing; a tunnel cloudflared cannot delete keeps the files, so the
// command can run again. The tunnel's record is returned whenever the directory names a tunnel.
func (c *Connector) Disconnect(ctx context.Context, out io.Writer) (Record, error) {
	if !c.mu.TryLock() {
		return Record{}, errors.New("another `cloudflare connect` or `cloudflare disconnect` is running")
	}
	defer c.mu.Unlock()
	rec, err := ReadRecord(c.dir)
	if err != nil {
		return Record{}, err
	}
	if rec.ID == "" {
		return Record{}, fmt.Errorf("%w: %s names no tunnel", ErrNotConnected, filepath.Join(c.dir, RecordFile))
	}
	if !tunnelIDRe.MatchString(rec.ID) {
		return Record{}, fmt.Errorf("%s is broken: %q is not a tunnel id", RecordFile, rec.ID)
	}

	// The account certificate lives only in this temporary HOME, removed on every way out.
	home, err := os.MkdirTemp(c.tempDir, "cloudflared-")
	if err != nil {
		return rec, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	cert := filepath.Join(home, ".cloudflared", "cert.pem")
	env := cloudflaredEnv(home, cert)

	zoneOf := "the tunnel's hostname"
	if rec.Hostname != "" {
		zoneOf = rec.Hostname
	}
	intro := fmt.Sprintf("Step 1/3: authorize Cloudflare. Open the link below, sign in and pick the zone of %s.", zoneOf)
	if err := c.login(ctx, env, cert, intro, out, &reporter{}); err != nil {
		return rec, err
	}

	var kept error
	if rec.Hostname == "" {
		_, _ = fmt.Fprintln(out, "Step 2/3: no hostname was pointed at this tunnel, so there is no DNS record to delete.")
	} else {
		_, _ = fmt.Fprintf(out, "Step 2/3: delete the DNS record of %s.\n", rec.Hostname)
		said, err := c.deleteDNS(ctx, cert, rec)
		if err != nil {
			kept = dnsKeptError{host: rec.Hostname, why: err.Error()}
			_, _ = fmt.Fprintf(out, "Could not delete it: %v.\n", err)
		} else {
			_, _ = fmt.Fprintln(out, said)
		}
	}

	_, _ = fmt.Fprintf(out, "Step 3/3: delete tunnel %s (%s).\n", rec.Name, rec.ID)
	if dout, err := c.run(ctx, env, "tunnel", "delete", "-f", rec.ID); err != nil {
		if !goneRe.MatchString(dout) {
			return rec, fmt.Errorf("could not delete the tunnel: %s (if you picked a zone of another Cloudflare "+
				"account, run this again and pick the zone of %s); its files stay in %s", lastLine(dout, err), zoneOf,
				c.dir)
		}
		_, _ = fmt.Fprintln(out, "Cloudflare had deleted the tunnel already.")
	}
	for _, name := range []string{ConfigFile, CredentialsFile, RecordFile} {
		if err := os.Remove(filepath.Join(c.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return rec, fmt.Errorf("the tunnel is deleted, but its %s is not: %w", name, err)
		}
	}
	_, _ = fmt.Fprintf(out, "Deleted the tunnel, and its %s, %s and %s in %s.\n", ConfigFile, CredentialsFile,
		RecordFile, c.dir)
	if err := os.Remove(cert); err != nil {
		return rec, fmt.Errorf("could not delete the account certificate: %w", err)
	}
	_, _ = fmt.Fprintln(out, "Deleted the Cloudflare account certificate.")
	if c.stopHint != "" {
		_, _ = fmt.Fprintf(out, "Stop the tunnel's connector: %s\n", c.stopHint)
	}
	return rec, kept
}

// originCert is the token block of cert.pem (cloudflared's credentials.OriginCert).
type originCert struct {
	ZoneID    string `json:"zoneID"`
	AccountID string `json:"accountID"`
	APIToken  string `json:"apiToken"`
	Endpoint  string `json:"endpoint,omitempty"`
}

// readOriginCert reads the zone and the token the login gave from cert.pem.
func readOriginCert(path string) (originCert, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the certificate the login wrote into the temporary HOME
	if err != nil {
		return originCert{}, err
	}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return originCert{}, errors.New("the account certificate holds no token")
		}
		if block.Type != certTokenBlock {
			continue
		}
		var oc originCert
		if err := json.Unmarshal(block.Bytes, &oc); err != nil {
			return originCert{}, errors.New("the account certificate's token cannot be read")
		}
		if !cfIDRe.MatchString(oc.ZoneID) || oc.APIToken == "" || strings.ContainsAny(oc.APIToken, "\r\n") {
			return originCert{}, errors.New("the account certificate's token is incomplete")
		}
		return oc, nil
	}
}

// dnsRecord is one record of Cloudflare's DNS records API.
type dnsRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

// deleteDNS deletes the hostname's CNAME to the tunnel in the zone the operator authorized, and says what it did. A
// zone without such a record is no error: the sentence says so, and names the zone when Cloudflare tells it.
func (c *Connector) deleteDNS(ctx context.Context, cert string, rec Record) (string, error) {
	oc, err := readOriginCert(cert)
	if err != nil {
		return "", err
	}
	q := url.Values{"name": {rec.Hostname}}
	var records []dnsRecord
	if err := c.api(ctx, oc, http.MethodGet, "/zones/"+oc.ZoneID+"/dns_records", q, &records); err != nil {
		return "", fmt.Errorf("cannot list the records of %s: %w", rec.Hostname, err)
	}
	target := strings.ToLower(rec.ID + tunnelTarget)
	var others []string
	for _, r := range records {
		if !strings.EqualFold(r.Name, rec.Hostname) {
			continue
		}
		if !strings.EqualFold(r.Type, "CNAME") || strings.ToLower(strings.TrimSuffix(r.Content, ".")) != target {
			others = append(others, r.Type+" "+r.Content)
			continue
		}
		if !cfIDRe.MatchString(r.ID) {
			return "", fmt.Errorf("the API named the record %q, which is not a record id", r.ID)
		}
		if err := c.api(ctx, oc, http.MethodDelete, "/zones/"+oc.ZoneID+"/dns_records/"+r.ID, nil, nil); err != nil {
			return "", fmt.Errorf("cannot delete the CNAME of %s: %w", rec.Hostname, err)
		}
		return fmt.Sprintf("Deleted the CNAME %s → %s.", rec.Hostname, target), nil
	}
	if len(others) > 0 {
		return fmt.Sprintf("%s points elsewhere (%s), not at this tunnel: left alone.", rec.Hostname,
			strings.Join(others, ", ")), nil
	}
	zone := "the zone you authorized"
	var z struct {
		Name string `json:"name"`
	}
	if c.api(ctx, oc, http.MethodGet, "/zones/"+oc.ZoneID, nil, &z) == nil && z.Name != "" {
		zone = "the zone you authorized, " + z.Name + ","
	}
	return fmt.Sprintf("%s has no DNS record in %s: nothing to delete there (if it has one in another zone, delete "+
		"it in the dashboard).", rec.Hostname, zone), nil
}

// apiAnswer is the envelope of every answer of Cloudflare's API.
type apiAnswer struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// api makes one request to Cloudflare's API with the certificate's token and decodes the result into result (when
// not nil). Its errors quote the API's own codes and messages, never the token.
func (c *Connector) api(ctx context.Context, oc originCert, method, path string, q url.Values, result any) error {
	base := c.apiBase
	if base == "" {
		base = defaultAPIBase
		if oc.Endpoint == fedEndpoint {
			base = fedAPIBase
		}
	}
	u := base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+oc.APIToken)
	req.Header.Set("Accept", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("the API cannot be reached: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	var a apiAnswer
	derr := json.NewDecoder(io.LimitReader(res.Body, maxAPIAnswer)).Decode(&a)
	if derr != nil || !a.Success || res.StatusCode/100 != 2 {
		var why []string
		for _, e := range a.Errors {
			why = append(why, fmt.Sprintf("%d %s", e.Code, e.Message))
		}
		if len(why) == 0 {
			why = append(why, res.Status)
		}
		return fmt.Errorf("the API answered %s", strings.Join(why, "; "))
	}
	if result != nil && json.Unmarshal(a.Result, result) != nil {
		return errors.New("the API's answer cannot be read")
	}
	return nil
}
