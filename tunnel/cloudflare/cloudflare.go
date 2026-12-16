// Package cloudflare creates an application's Cloudflare Tunnel with the cloudflared CLI, with no Cloudflare API
// token of the operator's. An application's admin command (e.g. `hub admin cloudflare connect`) is a thin command
// over Connector.Connect:
//
//  1. `cloudflared tunnel login` prints an authorization link; the operator opens it and picks the zone. cloudflared
//     then saves the account certificate (cert.pem) in a temporary HOME. It waits for the authorization only for
//     several minutes; a link not used by then is ErrNotAuthorized, and a new connect prints a fresh link.
//     Connector.StopLogin stops a call that waits here, so a newer one can take over.
//  2. `cloudflared tunnel create` makes the tunnel and writes its credentials into the tunnel directory, unless the
//     directory already holds a tunnel of an earlier run, which is reused.
//  3. `cloudflared tunnel route dns` points the hostname at the tunnel (a CNAME), replacing a record only with
//     ConnectOptions.OverwriteDNS (--overwrite-dns).
//  4. config.yml and tunnel.json are written into the tunnel directory (0600).
//  5. The account certificate is deleted, whatever happened: only the tunnel's own credentials stay.
//
// Connector.Disconnect undoes it after a fresh authorization: the hostname's CNAME to the tunnel, the tunnel and the
// directory's files go (disconnect.go). If the operator picks a zone that does not hold the hostname, nothing goes.
//
// The cloudflared service of the application's stack runs the tunnel from that directory, mounted at the same path.
// The cloudflared binary is reached through Runner, so tests (and applications that run it elsewhere) inject their
// own.
//
// Connector.Start runs the same flow in the background for a web page, reporting Steps (the authorization link as soon
// as cloudflared prints it). A desktop application that has no cloudflared service of its own runs the child with a
// Supervisor, either on the tunnel directory (Named) or as a quick tunnel (Quick: no account, a random hostname).
package cloudflare

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Files inside the tunnel directory.
const (
	ConfigFile      = "config.yml"
	CredentialsFile = "credentials.json"
	RecordFile      = "tunnel.json"
)

// Timeouts of the cloudflared steps.
const (
	// LoginTimeout is a hard cap. cloudflared stops waiting for the operator by itself before it: it asks Cloudflare
	// for the certificate ten times, and Cloudflare holds each request open for up to a minute, so about ten minutes
	// (cloudflared 2026.11; nine were measured). The texts the operator reads name no number, so they stay true when
	// cloudflared changes that.
	LoginTimeout   = 15 * time.Minute
	CommandTimeout = 2 * time.Minute
)

// waitLine is printed under the authorization link.
const waitLine = "Waiting for the authorization. cloudflared waits for it for several minutes, then gives up; if " +
	"the link has expired by then, run this command again for a fresh one."

var (
	hostnameRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	namePrefixRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	tunnelIDRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	loginURLRe   = regexp.MustCompile(`https://dash\.cloudflare\.com/\S+`)
	existsRe     = regexp.MustCompile(`(?i)already exists|already configured`)
)

// ErrHostname marks a hostname the command refuses.
var ErrHostname = errors.New("bad hostname")

// ErrNotAuthorized marks a connect or disconnect that stopped because the operator did not authorize Cloudflare
// while cloudflared waited: the link was shown, then expired or was not used. Running it again prints a fresh link.
// A login that fails before it shows the link, or is stopped, is another error. Test it with errors.Is; the message
// is for people.
var ErrNotAuthorized = errors.New("the Cloudflare authorization did not complete")

// notAuthorized is the error of a login that ended without the account certificate: the operator's message, and
// ErrNotAuthorized for errors.Is.
type notAuthorized struct{ detail string }

func (e notAuthorized) Error() string {
	return "the Cloudflare authorization did not complete (" + e.detail + "): the link works only while cloudflared " +
		"waits for it, several minutes; run the command again for a fresh one"
}

func (notAuthorized) Unwrap() error { return ErrNotAuthorized }

// errLoginStopped is the cause StopLogin cancels a login with.
var errLoginStopped = errors.New("login stopped")

// loginStopped is the error of a login stopped while it waited, by the caller's context or StopLogin: a plain
// message, and the context's error (context.Canceled) for errors.Is.
type loginStopped struct{ cause error }

func (loginStopped) Error() string { return "stopped while waiting for the Cloudflare authorization" }

func (e loginStopped) Unwrap() error { return e.cause }

// ErrDNSRecordExists marks a connect that stopped because the hostname already has a DNS record that cloudflared will
// replace only with ConnectOptions.OverwriteDNS. Test it with errors.Is; the message is for people.
var ErrDNSRecordExists = errors.New("the DNS record already exists")

// dnsExistsError is the error of a connect refused by an existing DNS record: the operator's message, and
// ErrDNSRecordExists for errors.Is.
type dnsExistsError struct{ host string }

func (e dnsExistsError) Error() string {
	return e.host + " already has a DNS record; run again with --overwrite-dns to point it at this tunnel"
}

func (dnsExistsError) Unwrap() error { return ErrDNSRecordExists }

// Runner runs the cloudflared CLI.
type Runner interface {
	// Run runs cloudflared with args in exactly the environment env, calls line (when not nil) with every line of its
	// output as it comes, and returns the whole output. A non-zero exit is an error.
	Run(ctx context.Context, env, args []string, line func(string)) (string, error)
}

// ExecRunner runs the cloudflared binary at Binary (a name looked up in PATH, or a path).
type ExecRunner struct {
	Binary string
}

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, env, args []string, line func(string)) (string, error) {
	bin, err := exec.LookPath(r.Binary)
	if err != nil {
		return "", fmt.Errorf("cloudflared is not installed here: %w", err)
	}
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: fixed binary, arguments checked by the caller
	cmd.Env = env
	cmd.WaitDelay = 5 * time.Second
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var out strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			out.WriteString(sc.Text() + "\n")
			if line != nil {
				line(sc.Text())
			}
		}
		_, _ = io.Copy(io.Discard, pr) // a line too long for the scanner must not block cloudflared
	}()
	err = cmd.Wait()
	_ = pw.Close()
	<-done
	return out.String(), err
}

// Record is tunnel.json: which tunnel the directory holds and where it points.
type Record struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	Hostname string `json:"hostname,omitempty"`
}

// ReadRecord reads tunnel.json of dir; a missing file is the zero Record and no error.
func ReadRecord(dir string) (Record, error) {
	b, err := os.ReadFile(filepath.Join(dir, RecordFile)) //nolint:gosec // G304: the operator's own directory
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, nil
	}
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, fmt.Errorf("%s is broken: %w", RecordFile, err)
	}
	return r, nil
}

// DefaultNamePrefix starts the name of a tunnel the connector creates, when Options.NamePrefix is empty.
const DefaultNamePrefix = "mcp-gatekeeper-"

// Options configure a Connector.
type Options struct {
	// Runner runs cloudflared; nil is ExecRunner{Binary: "cloudflared"}.
	Runner Runner
	// Dir is the tunnel directory, the same path in the application and in cloudflared. Required.
	Dir string
	// Service is where the tunnel sends the traffic, e.g. http://fh-hub:8080. Required.
	Service string
	// TempDir is where the temporary HOME is made; "" is os.TempDir.
	TempDir string
	// NamePrefix starts the tunnel's name (the prefix and the host with dashes, e.g. "acme-hub-example-com");
	// "" is DefaultNamePrefix. An application keeps its value: it is the name of tunnels already created.
	NamePrefix string
	// StartHint is printed last, how to start the tunnel (e.g. "docker compose restart cloudflared"); "" prints
	// nothing.
	StartHint string
	// StopHint is printed last by Disconnect, how to stop the tunnel's connector (e.g. "docker compose stop
	// cloudflared"); "" prints nothing.
	StopHint string
	// APIBase is Cloudflare's API, which Disconnect asks for the hostname's DNS record; "" is
	// https://api.cloudflare.com/client/v4 (https://api.fed.cloudflare.com/client/v4 for a FedRAMP account). Tests point
	// it elsewhere.
	APIBase string
	// HTTPClient makes those requests; nil is a client with a 30-second timeout.
	HTTPClient *http.Client
}

// Connector runs the connect flow.
type Connector struct {
	runner     Runner
	dir        string
	service    string
	tempDir    string
	namePrefix string
	startHint  string
	stopHint   string
	apiBase    string
	hc         *http.Client

	mu sync.Mutex

	// loginMu guards stopLogin, which stops the login that waits for its authorization now; nil when none does.
	loginMu   sync.Mutex
	stopLogin func() bool
}

// New validates o and returns a Connector.
func New(o Options) (*Connector, error) {
	if o.Dir == "" {
		return nil, errors.New("cloudflare: Dir is empty")
	}
	if strings.TrimSpace(o.Service) == "" || strings.ContainsAny(o.Service, "\r\n") {
		return nil, errors.New("cloudflare: Service must be one line, e.g. http://app:8080")
	}
	if o.Runner == nil {
		o.Runner = ExecRunner{Binary: "cloudflared"}
	}
	if o.NamePrefix == "" {
		o.NamePrefix = DefaultNamePrefix
	}
	if !namePrefixRe.MatchString(o.NamePrefix) {
		return nil, fmt.Errorf("cloudflare: NamePrefix %q must be lower-case letters, digits and dashes", o.NamePrefix)
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: apiTimeout}
	}
	return &Connector{
		runner: o.Runner, dir: o.Dir, service: o.Service, tempDir: o.TempDir, namePrefix: o.NamePrefix,
		startHint: o.StartHint, stopHint: o.StopHint, apiBase: strings.TrimSuffix(o.APIBase, "/"), hc: o.HTTPClient,
	}, nil
}

// ConnectOptions are the choices of one connect.
type ConnectOptions struct {
	Hostname     string
	OverwriteDNS bool
}

// Dir is the tunnel directory.
func (c *Connector) Dir() string { return c.dir }

// Connect runs the whole flow, printing progress and the authorization link to out.
func (c *Connector) Connect(ctx context.Context, o ConnectOptions, out io.Writer) (Record, error) {
	if !c.mu.TryLock() {
		return Record{}, errors.New("another `cloudflare connect` is running")
	}
	defer c.mu.Unlock()
	return c.connect(ctx, o, out, nil)
}

// StopLogin stops the Connect, Start or Disconnect that runs, if it waits for its authorization (step 1) now: that
// call ends with an error that wraps context.Canceled (not ErrNotAuthorized), having created or deleted nothing. It
// reports whether it stopped one; a call past its login is left alone, and so is nothing when none runs. A consumer
// uses it to let a newer connect or disconnect take over from one whose operator has gone (e.g. a Ctrl-C under
// `docker compose exec` leaves the command running), without cutting one that is past its authorization.
func (c *Connector) StopLogin() bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	return c.stopLogin != nil && c.stopLogin()
}

// normalizeHost checks a hostname the operator typed and returns it in lower case.
func normalizeHost(s string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(s))
	if len(host) > 253 || !hostnameRe.MatchString(host) {
		return "", fmt.Errorf("%w: %q is not a full host name, e.g. hub.example.com", ErrHostname, s)
	}
	return host, nil
}

// connect is the flow of Connect and Start; the caller holds c.mu. It reports every step to progress (when not nil).
func (c *Connector) connect(ctx context.Context, o ConnectOptions, out io.Writer, progress func(Step)) (rec Record, err error) {
	r := &reporter{fn: progress}
	defer func() {
		if err != nil {
			r.fail(err)
		}
	}()
	host, err := normalizeHost(o.Hostname)
	if err != nil {
		return Record{}, err
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return Record{}, err
	}

	// The account certificate lives only in this temporary HOME, removed on every way out.
	home, err := os.MkdirTemp(c.tempDir, "cloudflared-")
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	cert := filepath.Join(home, ".cloudflared", "cert.pem")
	env := cloudflaredEnv(home, cert)

	// 1. Login.
	r.begin(StepLogin)
	intro := fmt.Sprintf("Step 1/4: authorize Cloudflare. Open the link below, sign in and pick the zone of %s.", host)
	if err := c.login(ctx, env, cert, intro, out, r); err != nil {
		return Record{}, err
	}
	r.done()

	// 2. The tunnel.
	r.begin(StepTunnel)
	rec, err = c.tunnel(ctx, env, host, out)
	if err != nil {
		return Record{}, err
	}
	r.done()

	// 3. DNS.
	r.begin(StepDNS)
	_, _ = fmt.Fprintf(out, "Step 3/4: point %s at the tunnel.\n", host)
	args := []string{"tunnel", "route", "dns"}
	if o.OverwriteDNS {
		args = append(args, "--overwrite-dns")
	}
	if dout, err := c.run(ctx, env, append(args, rec.ID, host)...); err != nil {
		if existsRe.MatchString(dout) {
			return Record{}, dnsExistsError{host: host}
		}
		return Record{}, fmt.Errorf("could not add the DNS record: %s", lastLine(dout, err))
	}
	r.done()

	// 4. Config.
	r.begin(StepConfig)
	rec.Hostname = host
	if err := c.writeRecord(rec); err != nil {
		return Record{}, err
	}
	if err := writeFile(filepath.Join(c.dir, ConfigFile), []byte(c.config(rec))); err != nil {
		return Record{}, err
	}
	_, _ = fmt.Fprintf(out, "Step 4/4: wrote %s.\n", filepath.Join(c.dir, ConfigFile))

	if err := os.Remove(cert); err != nil {
		return Record{}, fmt.Errorf("could not delete the account certificate: %w", err)
	}
	_, _ = fmt.Fprintln(out, "Deleted the Cloudflare account certificate; only the tunnel's own credentials stay.")
	_, _ = fmt.Fprintf(out, "Done: tunnel %s (%s) serves https://%s.\n", rec.Name, rec.ID, host)
	if c.startHint != "" {
		_, _ = fmt.Fprintf(out, "Start it: %s\n", c.startHint)
	}
	r.done()
	return rec, nil
}

// cloudflaredEnv is the whole environment of every cloudflared step: a private HOME holding the account certificate,
// and no PATH to open a browser with.
func cloudflaredEnv(home, cert string) []string {
	return []string{"HOME=" + home, "TUNNEL_ORIGIN_CERT=" + cert, "PATH=" + home}
}

// login runs `cloudflared tunnel login` and returns once the account certificate is at cert. It prints intro, then
// the link once as cloudflared prints it (reported to r too). While it waits, StopLogin can stop it.
//
// A login stopped by ctx or StopLogin is a loginStopped error (context.Canceled). One that showed the link and then
// ended without the certificate (cloudflared gave up, or LoginTimeout) is a notAuthorized error (ErrNotAuthorized).
// One that failed before it showed the link returns the runner's error or cloudflared's last line.
func (c *Connector) login(ctx context.Context, env []string, cert, intro string, out io.Writer, r *reporter) error {
	_, _ = fmt.Fprintln(out, intro)
	tctx, cancel := context.WithTimeout(ctx, LoginTimeout)
	defer cancel()
	lctx, stop := context.WithCancelCause(tctx)
	defer stop(nil)
	c.loginMu.Lock()
	c.stopLogin = func() bool {
		stop(errLoginStopped)
		return errors.Is(context.Cause(lctx), errLoginStopped) // false if the login had ended already
	}
	c.loginMu.Unlock()
	shown := false
	lout, err := c.runner.Run(lctx, env, []string{"tunnel", "login"}, func(l string) {
		if m := loginURLRe.FindString(l); m != "" && !shown {
			shown = true
			r.loginURL(m)
			_, _ = fmt.Fprintf(out, "\n  %s\n\n%s\n", m, waitLine)
		}
	})
	// From here on StopLogin no longer reaches this login, so the checks below see every stop it made.
	c.loginMu.Lock()
	c.stopLogin = nil
	c.loginMu.Unlock()
	if errors.Is(context.Cause(lctx), errLoginStopped) {
		return loginStopped{cause: context.Canceled}
	}
	if ctx.Err() != nil {
		return loginStopped{cause: ctx.Err()}
	}
	if err != nil || !exists(cert) {
		switch {
		case shown:
			return notAuthorized{detail: lastLine(lout, err)}
		case err != nil && strings.TrimSpace(lout) == "":
			return fmt.Errorf("cloudflared tunnel login failed before it printed the link: %w", err)
		default:
			return fmt.Errorf("cloudflared tunnel login failed before it printed the link: %s", lastLine(lout, err))
		}
	}
	_, _ = fmt.Fprintln(out, "Authorized.")
	return nil
}

// tunnel reuses the tunnel the directory holds, or creates one.
func (c *Connector) tunnel(ctx context.Context, env []string, host string, out io.Writer) (Record, error) {
	rec, err := ReadRecord(c.dir)
	if err != nil {
		return Record{}, err
	}
	creds := filepath.Join(c.dir, CredentialsFile)
	if rec.ID != "" && exists(creds) {
		_, _ = fmt.Fprintf(out, "Step 2/4: reusing tunnel %s (%s).\n", rec.Name, rec.ID)
		return rec, nil
	}
	name := c.namePrefix + strings.ReplaceAll(host, ".", "-")
	_, _ = fmt.Fprintf(out, "Step 2/4: create tunnel %s.\n", name)
	if cout, err := c.run(ctx, env, "tunnel", "create", "--credentials-file", creds, name); err != nil {
		if existsRe.MatchString(cout) {
			return Record{}, fmt.Errorf("the Cloudflare account already has a tunnel named %s, but its credentials are "+
				"not in %s: restore %s there, or delete that tunnel in the Cloudflare dashboard "+
				"(Zero Trust → Networks → Tunnels) and run this again", name, c.dir, CredentialsFile)
		}
		return Record{}, fmt.Errorf("could not create the tunnel: %s", lastLine(cout, err))
	}
	if err := os.Chmod(creds, 0o600); err != nil {
		return Record{}, fmt.Errorf("the tunnel was created but its credentials are missing: %w", err)
	}
	var cj struct {
		TunnelID string `json:"TunnelID"`
	}
	b, err := os.ReadFile(creds) //nolint:gosec // G304: the path is built here
	if err == nil {
		err = json.Unmarshal(b, &cj)
	}
	if err != nil || !tunnelIDRe.MatchString(cj.TunnelID) {
		return Record{}, fmt.Errorf("cannot read the tunnel id from %s", creds)
	}
	rec = Record{Name: name, ID: cj.TunnelID}
	return rec, c.writeRecord(rec)
}

func (c *Connector) run(ctx context.Context, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	return c.runner.Run(ctx, env, args, nil)
}

func (c *Connector) writeRecord(r Record) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(c.dir, RecordFile), append(b, '\n'))
}

// config is cloudflared's config.yml. Every value is checked (host, tunnel id) or the operator's own (service); the
// credentials path is quoted, since a directory name may hold ": " or " #" (review R-14).
func (c *Connector) config(r Record) string {
	return strings.Join([]string{
		"tunnel: " + r.ID,
		"credentials-file: " + yamlQuote(filepath.Join(c.dir, CredentialsFile)),
		"no-autoupdate: true",
		"ingress:",
		"  - hostname: " + r.Hostname,
		"    service: " + c.service,
		"  - service: http_status:404",
		"",
	}, "\n")
}

// yamlQuote is s as a YAML single-quoted scalar: nothing inside is special but the quote, which is doubled.
func yamlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// writeFile replaces path atomically with mode 0600.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// lastLine is the last non-empty line of cloudflared's output, for an error message.
func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	if err != nil {
		return err.Error()
	}
	return "unknown error"
}
