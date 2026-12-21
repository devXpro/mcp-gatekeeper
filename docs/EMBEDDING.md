# Embedding MCP Gatekeeper

This guide wires every package into a Go HTTP server, step by step, and ends with a complete program. Read
[ARCHITECTURE.md](ARCHITECTURE.md) first if you want the big picture.

Every identifier here is from v0.4.0. The complete program and the snippets were compiled against it with
`go build` and `go vet`. The program was also run: metadata, DCR, the 401 challenge, authorize and the admin CLI
answered as described.

- [What you provide](#what-you-provide)
- [Install](#install)
- [Step 1: Site and Brand](#step-1-site-and-brand)
- [Step 2: Storage](#step-2-storage)
- [Step 3: Sign-in (`auth`)](#step-3-sign-in-auth)
- [Step 4: The authorization server (`oauth`)](#step-4-the-authorization-server-oauth)
- [Step 5: People and accounts](#step-5-people-and-accounts)
- [Step 6: Protect the MCP endpoint (`mcpguard`)](#step-6-protect-the-mcp-endpoint-mcpguard)
- [Step 7: The SPA (`webui` and the UI package)](#step-7-the-spa-webui-and-the-ui-package)
- [Step 8: The HTTP front and the server (`httpsec`)](#step-8-the-http-front-and-the-server-httpsec)
- [Step 9: The admin socket (`adminsock`)](#step-9-the-admin-socket-adminsock)
- [Step 10: Start and stop](#step-10-start-and-stop)
- [Optional: access terms, permissions, co-owners](#optional-access-terms-permissions-co-owners)
- [Optional: native apps](#optional-native-apps)
- [Optional: deleting your own account](#optional-deleting-your-own-account)
- [Optional: Cloudflare Tunnel](#optional-cloudflare-tunnel)
- [Optional: application hooks](#optional-application-hooks)
- [Configuration reference](#configuration-reference)
- [Complete minimal program](#complete-minimal-program)
- [First run](#first-run)

## What you provide

The gatekeeper needs four things from your application:

| You provide | Interface or value | Why |
|---|---|---|
| Where you are served | `core.Site` | Issuer, WebAuthn origin and RP ID, where the client address comes from. |
| Your names on the wire | `core.Brand` | Cookie names, CSRF header, product name in passkey prompts and pages. |
| Which MCP resources exist | `core.ResourceCatalog` | The consent screen, the metadata, and the per-account switch checked on every call. A `core.PersonalCatalog` (optional) also says which people of an account may use each resource. |
| Where each resource lives | `core.ResourcePaths` | `core.SingleResource` (one endpoint) or `core.PerResource` (one endpoint per resource). |
| The MCP server itself | any `http.Handler` | The gatekeeper does not speak MCP. It checks the caller and passes the request on. |

Two layouts are common:

| Layout | Paths | Example |
|---|---|---|
| A home hub: one MCP endpoint for the whole household | `core.SingleResource{At: "/mcp", ID: "home"}` | `https://home.example.com/mcp` |
| A multi-module hub: one MCP endpoint per module | `core.PerResource{Prefix: "/mcp/"}` | `https://hub.example.com/mcp/notes`, `/mcp/photos` |

A resource id must match `^[a-z][a-z0-9-]{1,30}$`.

## Install

```sh
go get github.com/devXpro/mcp-gatekeeper@v0.4.0
```

Go 1.26 or newer (`go.mod` says `go 1.26.0`). Import only the store adapter you use; the other driver does not end
up in your binary.

## Step 1: Site and Brand

```go
site := core.Site{
	PublicURL: "https://notes.example.com", // scheme://host[:port], nothing more; also the OAuth issuer
	RPID:      "notes.example.com",         // WebAuthn RP ID: the host or a parent domain of it
	ClientIP:  core.ClientIPCloudflare,     // or core.ClientIPForwarded, core.ClientIPRemote
}
brand := core.Brand{
	Product:       "Notes",                // passkey prompts, page titles
	SessionCookie: "__Host-notes_session", // must start with __Host-
	TxnCookie:     "__Host-notes_txn",     // the consent binding cookie; must start with __Host-
	CSRFHeader:    "X-Notes",              // every mutating /api call sends it with value "1"
	ResourceNoun:  "notebook",             // optional; default "module"
	AppNoun:       "app",                  // optional; default "hub"
}
```

`Site.Validate()` runs in `auth.New`, `oauth.New`, `mcpguard.New` and `people.New`. It refuses:

- a public URL with a path, a trailing slash, a query or a fragment;
- plain `http` on anything but `localhost` or a loopback IP;
- an RP ID that is neither the host nor a parent domain;
- an empty or unknown `ClientIP` mode.

Pick the client address mode for your deployment:

| Mode | Use when | Also do |
|---|---|---|
| `core.ClientIPRemote` | Clients connect straight to your listener. | Nothing. |
| `core.ClientIPForwarded` | Exactly one reverse proxy in front. The last `X-Forwarded-For` hop is the client. | Set `httpsec.Options.Trusted` to the proxy's network only. |
| `core.ClientIPCloudflare` | Behind `cloudflared`. `CF-Connecting-IP` is the client. | Trust only the connector's address. With a local `cloudflared`: `httpsec.LoopbackPeers()` and listen on loopback. |

Keep `Brand` and `RPID` stable. Changing a cookie name signs everybody out. Changing the CSRF header breaks open
browser tabs. Changing the RP ID makes every existing passkey useless. A parent domain as RP ID lets every origin
under it ask for the passkeys, so choose it before the first passkey is registered.

`ResourceNoun` and `AppNoun` appear in OAuth `error_description` texts. Use printable ASCII without `"` or `\`.

## Step 2: Storage

Pick one adapter.

### SQLite (one file, one process)

```go
st, err := sqlitestore.Open(ctx, sqlitestore.Options{
	Path:   filepath.Join(dataDir, "notes.db"), // its own directory: Open makes it 0700, the file 0600
	Logger: log,
})
```

Your own tables can live in the same file. Give them your own migrations and run your SQL through `st.Conn(ctx)` so
it joins the gatekeeper's transactions:

```go
cascade := &notesCascade{}
st, err := sqlitestore.Open(ctx, sqlitestore.Options{
	Path:     filepath.Join(dataDir, "notes.db"),
	Cascades: []store.Cascade{cascade}, // your rows go when an account or person is deleted
	Migrations: []sqlitestore.Migration{
		{Version: 1, Name: "notes table", SQL: `CREATE TABLE notes (
			id TEXT PRIMARY KEY, account_id TEXT NOT NULL, person_id TEXT NOT NULL, body TEXT NOT NULL)`},
	},
	Logger: log,
})
cascade.st = st

// One transaction over the gatekeeper's tables and yours:
err = st.Tx(ctx, func(ctx context.Context) error {
	if err := st.People().Create(ctx, p); err != nil {
		return err
	}
	_, err := st.Conn(ctx).ExecContext(ctx,
		`INSERT INTO notes (id, account_id, person_id, body) VALUES (?, ?, ?, ?)`,
		"n1", string(p.AccountID), string(p.ID), "welcome")
	return err
})
```

```go
type notesCascade struct{ st *sqlitestore.Store }

func (c *notesCascade) DeleteAccount(ctx context.Context, a core.AccountID) error {
	_, err := c.st.Conn(ctx).ExecContext(ctx, `DELETE FROM notes WHERE account_id = ?`, string(a))
	return err
}

func (c *notesCascade) DeletePerson(ctx context.Context, p core.PersonID) error {
	_, err := c.st.Conn(ctx).ExecContext(ctx, `DELETE FROM notes WHERE person_id = ?`, string(p))
	return err
}
```

Rules:

- Inside `Tx`, always pass the context the function received. Waiting on another `Tx` with an unrelated context
  deadlocks, because SQLite has one writer and the store serializes write transactions.
- Write through `Tx`. A write through `Conn` without a transaction skips the in-process lock.
- Application migrations are tracked apart from the gatekeeper's. Never edit a released step; add a new one.
- `Open` refuses a database whose schema is newer than the build.

### MongoDB (replica set)

```go
st, err := mongostore.Open(ctx, mongostore.Options{
	URI:      os.Getenv("MONGO_URI"), // never logged
	Database: "notes",
	Logger:   log,
})
// Your collections: same database, created before a transaction writes to them.
err = mongostore.EnsureCollection(ctx, st.Database(), "notes")
```

- A replica set is required: `Tx` and the delete cascades use real transactions.
- To share a client you already have, pass `Options.DB` instead of `URI` and `Database`. `Close` then leaves the
  client connected.
- Any collection call with a context from `st.Tx` joins the transaction. The driver may retry a transaction after a
  transient error, so keep side effects inside it (this applies to your `Cascade`s too).
- Times come back truncated to the millisecond, in UTC.

## Step 3: Sign-in (`auth`)

```go
reg := adminsock.NewRegistry()
a, err := auth.New(auth.Options{
	Site:     site,
	Brand:    brand,
	Store:    st,
	Logger:   log,
	Admin:    reg,           // adds the setup-link and reset-access commands
	AdminCLI: "notes admin", // how the operator runs them, used in messages
})
```

`*auth.Auth` implements `core.Sessions` and `core.RouteRegistrar`. Use its middleware on your own API routes:

```go
mux.Handle("POST /api/notes", a.RequireViewer(a.RequireStepUp(http.HandlerFunc(createNote))))
// inside: v, _ := core.ViewerFrom(r.Context())
```

| Middleware | Answers |
|---|---|
| `a.RequireViewer` | CSRF checks for writes (403 `forbidden`), then 401 `no_session` without a session. Stores the `core.Viewer` in the context. |
| `a.RequireStepUp` | After `RequireViewer`: 403 `step_up_required` unless a passkey assertion is less than 5 minutes old. |
| `a.SameOrigin` | Only the CSRF checks, for a write without a session. |
| `people.RequireOwner`, `people.RequireSuperadmin` | After `RequireViewer`: 403 `forbidden` for the wrong role. |

Other methods you may call: `IssueSetupLink`, `IssueSetupLinkTTL` (a first-run page inside the process),
`SuperadminCanSignIn`, `IssueInvite`, `IssueInviteWithAccess`, `ClearSessionCookie`. Call `a.Start(ctx)` to run the
hourly session sweep (and `store.Purger` when the store has one) and `a.Stop(ctx)` on shutdown.

`auth.Options.ResetSteps` lets `reset-access` also end what the superadmin's identity left in your data (for example
API keys you issued). Each step runs inside the reset's transaction:

```go
auth.ResetStep{
	Key: "api_keys", Phrase: "API keys",
	Run: func(ctx context.Context, p core.Person, now time.Time) (int, error) {
		return 0, nil // revoke what the superadmin's identity left in the application's own data
	},
}
```

`auth.Options.OnAccessReset` is called after every successful `reset-access`, so you can alert the owner.

## Step 4: The authorization server (`oauth`)

Implement the catalog:

```go
type catalog struct{}

func (catalog) Resource(_ context.Context, id core.ResourceID) (core.ResourceInfo, error) {
	if id != "notes" {
		return core.ResourceInfo{}, core.ErrNotFound
	}
	return core.ResourceInfo{
		ID: "notes", Name: "Notes", Description: "Your notebook",
		Tools: []core.ToolInfo{
			{Name: "notes_list", Title: "List notes", Access: "read"},
			{Name: "note_add", Title: "Add a note", Access: "write"},
		},
	}, nil
}

func (catalog) Available(_ context.Context, _ core.AccountID, id core.ResourceID) (bool, error) {
	return id == "notes", nil
}
```

- `Resource` returns a resource that can be connected right now, or `core.ErrNotFound`. Its tools are what the consent
  screen lists.
- `Available` says whether an account may use it now. It is checked at consent and on every MCP call (403 when false).

### Keeping a resource from some people (`core.PersonalCatalog`, v0.9.0)

When an account can keep a resource from some of its people (a multi-module hub whose owner picks who in the family
uses a module), make the catalog a `core.PersonalCatalog` too:

```go
// AllowedFor reports whether person p may use resource id, apart from whether it is on for p's account.
func (c catalog) AllowedFor(ctx context.Context, p core.Person, id core.ResourceID) (bool, error) {
	if p.Role == core.RoleOwner {
		return true, nil
	}
	return c.access.Allows(ctx, p.AccountID, id, p.ID) // your own rule and data
}
```

The gatekeeper finds the interface on the `Catalog` (`oauth.Options`) and the `Resources` (`mcpguard.Options`) it is
given, and asks `AllowedFor` with the full person (role and account included):

| Where | Asked after | When it says no |
|---|---|---|
| The consent view and its answer | `Available` | 403 `forbidden`, the bytes of a resource that is off for the account |
| The code exchange and every refresh | the person check, inside the store transaction | `invalid_grant`; nothing spent, revoked or audited |
| Every call through `Middleware` or `MiddlewareFor` | `Available` | 403 `forbidden`, the bytes of a resource that is off for the account |

- An error is the door's internal answer (500 `internal` or `server_error`), never a pass.
- The token endpoint calls it inside its store transaction: it must only read, and quickly.
- The token endpoint does not ask `Available`: a resource switched off for an account keeps its connections. Keeping
  it from a person does not end their connections either: they stop working and come back when the person is let in.
  To end them for good, revoke the person's grants of the resource yourself (`store.OAuthStore.ListGrantsByAccount`
  and `(*oauth.Server).RevokeGrant`).
- A catalog without the interface is never asked: every person of an account may use what the account may.

### Describing a resource per person (`core.PersonalResources`, v0.11.0)

When what one resource holds depends on who connects it (a multi-module hub's bundle, one connector for the modules
each person picked), make the catalog a `core.PersonalResources` too:

```go
// ResourceFor returns resource id as person p sees it on the consent screen.
func (c catalog) ResourceFor(ctx context.Context, p core.Person, id core.ResourceID) (core.ResourceInfo, error) {
	info, err := c.Resource(ctx, id)
	if err != nil || id != "all" {
		return info, err
	}
	info.Tools, err = c.bundleTools(ctx, p) // your own rule and data; ToolInfo.Group names each tool's section
	return info, err
}
```

- The consent view (`GET /api/oauth/txn/{txn}`) shows `ResourceFor` in place of `Resource`, for every resource of the
  catalog. It is asked after every check of the table above has passed; `core.ErrNotFound` is the 404 of a resource
  that cannot be connected, any other error the 500 `internal`.
- Nothing else reads it: whether a resource can be connected is still `Resource`, and who may use it `Available` and
  `AllowedFor`. Approving reads no description.
- `core.ToolInfo.Group` (any catalog may set it) is the section the consent screen lists the tool under, e.g. the
  service a tool of a bundle belongs to; the view carries it as each tool's `group`. Empty means no sections, and the
  view has no `group` member, as before.
- The gatekeeper finds the interface by a type assertion on the very `Catalog` value: pass it itself, never a
  wrapper. A catalog without it shows `Resource`, as before.

```go
paths := core.SingleResource{At: "/mcp", ID: "notes"}
as, err := oauth.New(oauth.Options{
	Site: site, Brand: brand, Store: st,
	Sessions: a,
	Catalog:  catalog{},
	Paths:    paths,
	Logger:   log,
})
```

| Option | Default | Effect |
|---|---|---|
| `ConsentStepUpOff` | `false` | `true`: approving a new grant is one click. By default it needs a fresh step-up (a sign-in counts for 5 minutes). Reconnecting an existing grant is always one click. |
| `TxnBindingOff` | `false` | `true`: the consent is not bound to the browser that started it. Only for an assistant window that loses cookies. |
| `RefuseConnectorCallback` | `false` | `true`: refuse ChatGPT's per-connector callback `/connector/oauth/<id>`. |
| `NativeApps` | none | Your own apps; see [native apps](#optional-native-apps). |

Useful helpers: `oauth.ResourceURL(publicURL, paths, id)` is the MCP URL to show people.
`oauth.ResourceMetadataURL(...)` is its PRM URL. `as.RevokeGrant(ctx, id, actor, ip)` revokes a connection.

## Step 5: People and accounts

`people.Options.Inviter` wants `people.IssuedInvite`, while `auth` returns `auth.IssuedInvite`. The two structs have
the same fields, so a three-line adapter converts:

```go
type inviter struct{ a *auth.Auth }

func (i inviter) IssueInvite(ctx context.Context, kind core.InviteKind, acc core.AccountID, name string,
	by core.PersonID) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInvite(ctx, kind, acc, name, by)
	return people.IssuedInvite(inv), err
}

func (i inviter) IssueInviteIn(ctx context.Context, st store.Store, kind core.InviteKind, acc core.AccountID,
	name string, by core.PersonID) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInviteIn(ctx, st, kind, acc, name, by)
	return people.IssuedInvite(inv), err
}
```

```go
ppl, err := people.New(people.Options{
	Site: site, Brand: brand, Sessions: a, Store: st,
	Inviter:       inviter{a},
	Revoker:       as, // *oauth.Server, from step 4
	NormalizeName: auth.NormalizeName,
	SingleAccount: true, // one household: no account creation or deletion
	Log:           log,
})
```

`Site`, `Brand.SessionCookie`, `Sessions`, `Store`, `Inviter`, `Revoker` and `NormalizeName` are required.
`Revoker` is the `*oauth.Server` of step 4, so build `oauth` first.

#### Names

`auth.NormalizeName` is the one rule for every display name: it trims the name and refuses one that is not 1 to 40
characters, holds a control character, a line or paragraph separator, a bidirectional control, a double quote, a
backslash or a backtick, or has **no visible character**. Not visible: Unicode categories Cc, Cf, Cs, Co, Zs, Zl and
Zp (zero-width spaces and joiners, word joiner, bidirectional marks, other format characters, every kind of space),
the default-ignorable code points (Hangul fillers, variation selectors, tag characters, ...) and combining marks with
no base character. Letters of any script and emoji are visible, so a name made of one emoji is a name.

A refusal is `400 invalid` with the problem in `message` (`name must contain at least one visible character`;
`invalid name: it must contain at least one visible character` from the Go API, wrapping `auth.ErrInvalidName` or
`people.ErrInvalidName`). The rule applies to:

- registering with a setup link (`name`, `account_name`) and with an owner or member invite (`name`);
- the name an invite carries (`POST /api/account/invites`, `people.Service.Invite`, `auth.IssueInvite`);
- creating a family (`POST /api/admin/accounts`: `name`, `owner_name`; `people.Service.CreateAccount`);
- passkey names (`POST /api/me/passkeys/begin`, `PATCH /api/me/passkeys/{id}`) and `auth.App` names.

An invite made before the rule, with a name that fails it, is not offered to the person on the join page
(`POST /api/auth/token` answers `"name": ""`) and not used: they type a name of their own. Stored names are never
migrated; the UI package draws a stored name without a visible character as "Unnamed" (`name.unnamed`).

Roles in short:

| Who | Can |
|---|---|
| Superadmin (made by the setup link; an owner of the first account) | Everything an owner can, plus create and delete accounts (unless `SingleAccount`), read the system audit, invite and manage co-owners (with `CoOwners`). Never sees another account's members, connections or audit. |
| Owner | Invite and remove members, change members' access (with `Permissions`), revoke any member's connection, delete the account. With `CoOwners`, everything that targets another owner or the superadmin is the superadmin's alone. |
| Member | See the account, revoke their own connections, read their own audit entries. |

With `SelfDelete`, anyone may also delete their own account (`DELETE /api/me`): a member always, an owner while another
active owner of the account remains, the superadmin never ([below](#optional-deleting-your-own-account)).

The account always comes from the session. No account route takes an account id from the client.

## Step 6: Protect the MCP endpoint (`mcpguard`)

```go
guard, err := mcpguard.New(mcpguard.Options{
	Site:      site,
	Paths:     paths,
	Tokens:    as,          // *oauth.Server
	People:    st.People(), // store.PersonStore
	Resources: catalog{},
	Brand:     brand,
	Log:       log,
})
```

Mount your MCP handler behind `MiddlewareFor`. `httpsec.New` takes `core.RouteRegistrar`s, so wrap the mount in one:

```go
type mcpRoutes struct {
	guard *mcpguard.Guard
	next  http.Handler
}

func (m mcpRoutes) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("/mcp", m.guard.MiddlewareFor("notes")(m.next))
}
```

For a multi-module hub, mount each resource:

```go
for id, h := range modules { // map[core.ResourceID]http.Handler
	mux.Handle("/mcp/"+string(id), guard.MiddlewareFor(id)(h))
}
```

`MiddlewareFor(id)` checks that the token is for `id`, whatever the path says, and answers 404 for a path that
`Paths` maps elsewhere. Plain `guard.Middleware` derives the resource from `r.URL.Path` and is safe only if your
router routes on the same uncleaned path. Use `MiddlewareFor` when in doubt. It panics at wiring time when `Paths`
cannot serve `id`.

Inside your handler:

```go
info, _ := mcpguard.AccessFrom(r.Context())   // core.AccessInfo: grant, person, account, resource, client, assistant
person, _ := mcpguard.PersonFrom(r.Context()) // core.Person as the store had it
release, ok := guard.AdmitAccess(w, info)     // in-flight limit; 429 written when !ok
if !ok {
	return
}
defer release()
body, ok := mcpguard.ReadBody(w, r) // 1 MiB cap, 30 s to arrive; 413/408/400 written when !ok
```

What the guard does on every request, in order:

1. Sets `nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; sandbox` and
   `Cache-Control: no-store` on the answer.
2. 404 for a path outside `Paths`.
3. 401 `unauthorized` without a bearer token, with
   `WWW-Authenticate: Bearer resource_metadata="<PRM URL>", scope="mcp"`.
4. 401 `invalid_token` (with `error="invalid_token"` in the header) for an unknown, dead or other-resource token, or
   when the person is gone, disabled, past their term or in another account. 429 when one address sent too many bad
   tokens.
5. 403 when `Catalog.Available` says no, or when the catalog is a `core.PersonalCatalog` and its `AllowedFor` says
   no for the token's person (the same bytes).
6. 500 when a service behind it fails (logged, never a sign-in loop).

If your handler proxies to an MCP server elsewhere, use the helpers:

| Helper | Does |
|---|---|
| `mcpguard.RequestHeaders(dst, src)` | Copies only the MCP request headers a server may see. |
| `mcpguard.ResponseHeaders(dst, src)` | Copies back only `Content-Type` and `Mcp-Session-Id`. |
| `guard.Relay(ctx, w, status, body)` | Sends the answer, flushing SSE chunk by chunk and writing `: ping` after `PingInterval` of silence (default 25 s). |
| `guard.Admit(w, account, id)` | In-flight place for a door that is not behind the middleware. |
| `guard.TryAdmit(info, id)` | In-flight place in resource `id` for the holder of `info`, writing nothing when none is free: for a door whose call goes on to another resource (a bundle's tool call to one module), so that it shares that resource's places with the resource's own door. |
| `guard.Refuse(w, r, refusal)` | Counts a refused credential of another door of yours against the same per-address limit. |
| `mcpguard.SecureHeaders(h)` | The guard's answer headers, for answers you write in front of it. |

`Mcp-Session-Id` passes both ways unchanged. If one MCP server serves several people, bind session ids to the grant
yourself.

Options:

| Option | Default | Meaning |
|---|---|---|
| `InFlightPerResource` | 16 | Calls inside one resource at once per holder, open event streams included. |
| `InFlightKey` | `mcpguard.PerAccount` | Who holds the places. `mcpguard.PerPerson` gives each person their own; then admit every door with `AdmitAccess`. |
| `FailuresPerAddress` | 30 | Bad credentials per client address per minute before 429. Valid tokens are never limited. |
| `PingInterval` | 25 s | SSE keep-alive. |

## Step 7: The SPA (`webui` and the UI package)

The OAuth flow sends the browser to `/consent?txn=…`, and setup and invite links point at `/setup#t=…` and
`/join#t=…`. So you need a frontend that serves these pages. The UI package provides them. See [UI.md](UI.md) for the
frontend side.

Embed the Vite build and serve it:

```go
//go:embed all:web/dist
var dist embed.FS

build, err := fs.Sub(dist, "web/dist")
spa, err := webui.New(webui.Options{
	FS: build,
	Routes: []string{ // client routes that answer index.html
		"/", "/login", "/setup", "/join", "/consent", "/connect", "/account", "/account/{rest...}",
	},
	NoOpener: []string{"/consent"}, // no COOP: the consent page lives in the assistant's window
	CSP:      httpsec.DefaultCSP,
	Logger:   log,
})
```

- List every client route the UI package owns (above) plus your own (for example `"/admin", "/admin/{rest...}"`).
- `/consent` must be in `NoOpener`, or the connector window loses its tie to the assistant.
- `httpsec.DefaultCSP` allows no inline script or style. A pre-paint theme script must be a file (for example
  `theme.js` in the build's top level).
- A build without `index.html` answers 503 on the pages, so the binary still runs before the frontend is built.
  `go:embed` needs at least one file in the directory, so keep a `.gitkeep` there (`all:` embeds dot files, and
  `webui` never serves them).

The UI's connect page lists the resources from `GET /api/account`. Add them with `people.Options.Fields`:

```go
type accountFields struct{}

func (accountFields) AccountFields(_ context.Context, _ core.Viewer) (map[string]any, error) {
	return map[string]any{"resources": []map[string]any{{
		"id": "notes", "name": "Notes", "description": "Your notebook",
		"mcp_url": oauth.ResourceURL(site.PublicURL, paths, "notes"), "enabled": true,
	}}}, nil
}
```

and, in the frontend, `<GatekeeperApp resources={(account) => account.resources ?? []} … />`. The keys `id`,
`name`, `members` and `invites` belong to `people` and are refused (500).

## Step 8: The HTTP front and the server (`httpsec`)

```go
h, err := httpsec.New(httpsec.Options{
	Site:   site,
	Routes: []core.RouteRegistrar{a, as, ppl, spa, mcpRoutes{guard: guard, next: mcpHandler(guard)}},
	Logger: log,
	// Trusted: httpsec.LoopbackPeers(), // with core.ClientIPCloudflare and a local cloudflared
})
srv, err := httpsec.NewServer(httpsec.ServerOptions{Listen: "127.0.0.1:8080", Handler: h, Logger: log})
```

`httpsec.New` builds one `http.ServeMux` with `GET /healthz`, every registrar's routes, and a JSON 404 for anything
else, behind `RequestLog` → `Recover` → `PeerGuard` → `BodyLimit` (2 MiB by default, `Options.MaxBody`). Two
registrars that claim the same pattern panic at start.

`httpsec.NewServer` sets `ReadHeaderTimeout` (10 s), `IdleTimeout` (2 min) and `MaxHeaderBytes` (64 KiB), and no read
or write timeout, so long SSE answers are not cut. `Stop` waits up to 10 s for requests in flight.

If you mount the gatekeeper's mux under another router route by route, wrap it in `httpsec.MountClean` so unclean
paths get a 404 instead of the mux's redirect.

## Step 9: The admin socket (`adminsock`)

```go
sock, err := adminsock.New(adminsock.Options{
	Path:     filepath.Join(dataDir, "admin.sock"), // at most 103 bytes
	Registry: reg,
	Logger:   log,
})
```

Add your own commands to the same registry:

```go
err = reg.Add(adminsock.Command{
	Name:    "status",
	Summary: "print the server status",
	Run: func(ctx context.Context, inv adminsock.Invocation) error {
		_, err := fmt.Fprintln(inv.Out, "ok")
		return err
	},
})
```

And give your binary a client subcommand:

```go
if len(os.Args) > 1 && os.Args[1] == "admin" {
	cli := adminsock.CLI{Socket: filepath.Join(dataDir, "admin.sock"), Prog: "notes admin", App: "notes"}
	os.Exit(cli.Run(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
}
```

Errors wrapping `adminsock.ErrUsage`, `core.ErrConflict` or `core.ErrNotFound` map to the codes `invalid`,
`conflict` and `not_found`. Output goes to the operator's terminal only and is never logged.

## Step 10: Start and stop

```go
stopCtx := context.WithoutCancel(ctx)
if err := a.Start(ctx); err != nil { // session sweep, failed-sign-in flush, store.Purger
	return err
}
defer func() { _ = a.Stop(stopCtx) }()
if err := sock.Start(ctx); err != nil {
	return err
}
defer func() { _ = sock.Stop(stopCtx) }()
if err := srv.Start(ctx); err != nil { // listens first, so a busy port fails here
	return err
}
<-ctx.Done()
return srv.Stop(stopCtx)
```

Then `st.Close()`.

## Optional: access terms, permissions, co-owners

For an application that gives some people limited or temporary access (guests):

```go
// A core.PermissionCatalog of your own.
type permissions struct{}

func (permissions) Permissions(context.Context, core.AccountID) ([]core.PermissionInfo, error) {
	return []core.PermissionInfo{
		{ID: "notes:read", Title: "Read notes", Group: "Notes"},
		{ID: "notes:write", Title: "Write notes", Group: "Notes"},
	}, nil
}

// people.AccessInviter: the inviter above plus IssueInviteWithAccess.
type accessInviter struct{ inviter }

func (i accessInviter) IssueInviteWithAccess(ctx context.Context, kind core.InviteKind, acc core.AccountID,
	name string, by core.PersonID, until *time.Time, perms []string) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInviteWithAccess(ctx, kind, acc, name, by, until, perms)
	return people.IssuedInvite(inv), err
}

ppl, err := people.New(people.Options{
	Site: site, Brand: brand, Sessions: a, Store: st,
	Inviter: accessInviter{inviter{a}}, Revoker: as, NormalizeName: auth.NormalizeName,
	Permissions:   permissions{}, // terms and permissions on invites and members
	CoOwners:      true,          // the superadmin may invite more owners
	SingleAccount: true,
})
```

- `people.New` refuses `Permissions` with an inviter that is not an `AccessInviter`.
- Without `Permissions`, `access_until` and `permissions` in requests are refused (400), never ignored.
- A term (`Person.AccessUntil`) is enforced everywhere: session, sign-in (403 `access_ended`), consent, code
  exchange, refresh, and every MCP call. Access tokens never outlive it. A term never revokes a grant, so extending it
  resumes the connections.
- Permissions are opaque ids. The gatekeeper validates them against your catalog and stores them.
  `core.PermissionAll` (`"all"`) means everything, now and later. Owners count as having every permission. **Your
  MCP handler enforces them:**

```go
p, _ := mcpguard.PersonFrom(r.Context())
allowed := p.Role == core.RoleOwner || // an owner has every permission; their list may be empty
	slices.Contains(p.Permissions, core.PermissionAll) ||
	slices.Contains(p.Permissions, "notes:write")
if !allowed {
	httpsec.WriteError(w, http.StatusForbidden, httpsec.CodeForbidden, "you may not write notes")
	return
}
```

An empty `Permissions` list means "the application's default"; decide what that is for your members.

New routes with `Permissions`: `PATCH /api/account/members/{id}` (owner; step-up when the change widens access) and
`GET /api/account/permissions`. In the UI, pass `usePermissions` to `GatekeeperApp` and `coOwners: true` to
`configure`.

## Optional: native apps

Your own desktop or phone app can connect like an assistant (RFC 8252):

```go
as, err := oauth.New(oauth.Options{
	Site: site, Brand: brand, Store: st, Sessions: a, Catalog: catalog{}, Paths: paths,
	NativeApps: []oauth.NativeApp{
		{ID: "desk", Name: "Notes Desk", Ports: []int{8742}},                       // loopback redirect
		{ID: "phone", Name: "Notes Phone", Schemes: []string{"com.example.notes"}}, // private-use URI scheme
	},
})
```

| Field | Rule |
|---|---|
| `ID` | `^[a-z][a-z0-9-]{1,30}$`, unique. The app registers with it as `software_id`. |
| `Name` | 1 to 64 visible characters. The consent screen says "<Name> on your computer" (loopback) or "<Name> on your device" (scheme). |
| `Ports` | Optional. The only loopback ports the redirect may use (1 to 65535, no repeats). Without it, any port. Pin it when your app listens on a fixed port. |
| `Schemes` | Optional. Lowercase reverse-DNS names with at least one dot, at most 128 characters, unique across apps. |

The client's `core.Assistant` is `app:<ID>`. Read it back with `oauth.NativeAppID(info.Assistant)`. Without
`NativeApps`, nothing changes. The app-side protocol is in [OAUTH.md](OAUTH.md#native-apps).

This gives an app an access token for an MCP endpoint. An app that signs people in to the account API itself (the
admin UI's screens, natively) uses sessions instead: see the next section.

## Optional: native clients of the account API

Since v0.5.0 a native app can sign people in to the account API, the one the admin UI uses, with a session of its
own. The contract (endpoints, JSON, the app authenticator's bytes, discovery, links) is [NATIVE.md](NATIVE.md); this is
the wiring.

```go
a, err := auth.New(auth.Options{ /* ... */
	NativeSessions: true, // session_transport "header" and Authorization: Session <token>
	DeviceLinks:    true, // /api/me/device-links: "Connect a device"
	Apps: []auth.App{
		{Name: "Notes App", AAGUID: "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f", Product: "NotesApp"},
	},
	ExtraOrigins:  nil,   // only if a native platform API reports another WebAuthn origin
	OperatorLinks: false, // the issue-link admin command, for a demo server (needs DeviceLinks)
	Recovery:      true,  // recovery links can be made and redeemed; set it with people.Options.Recovery
})

svc, err := people.New(people.Options{ /* ... */
	Recovery: recoveryIssuer{a}, // recovery links: an owner restores a member or co-owner, the superadmin an owner
})

// recoveryIssuer adapts *auth.Auth to people.RecoveryIssuer, as the Inviter adapter does.
type recoveryIssuer struct{ a *auth.Auth }

func (r recoveryIssuer) IssueRecovery(ctx context.Context, target, by core.PersonID) (people.IssuedInvite, error) {
	inv, err := r.a.IssueRecovery(ctx, target, by)
	return people.IssuedInvite(inv), err
}
```

| Option | Effect |
|---|---|
| `auth.Options.NativeSessions` | `login/finish` and `register/finish` take `"session_transport": "header"` and answer the token in JSON; `Authorization: Session <token>` authenticates every route behind `Viewer`, `RequireViewer`, `RequireStepUp` (yours included). A session works only with the transport that made it. |
| `auth.Options.DeviceLinks` | `POST`, `GET /api/me/device-links`, `DELETE /api/me/device-links/{id}` |
| `auth.Options.Apps` | A passkey whose AAGUID is listed is named after the app, and passkey rows carry `"app"`; a native session whose User-Agent product is listed is labelled after the app. Each entry needs `AAGUID` or `Product`. |
| `auth.Options.ExtraOrigins` | WebAuthn origins besides the public URL: `https://host[:port]`, lowercase, of the RP ID or a subdomain |
| `auth.Options.OperatorLinks` | The admin command `issue-link device <person-id>` ([OPERATIONS.md](OPERATIONS.md#device-links-and-operator-links)); needs `DeviceLinks` |
| `auth.Options.Recovery` | `IssueRecovery` makes links and they can be redeemed; `pending_recovery` on `GET /api/me`; `Discovery().Recovery`. Off, pending recovery links are refused. |
| `people.Options.Recovery` | `POST`/`DELETE /api/account/members/{id}/recovery` and `/api/admin/owners/{id}/recovery`, `recovery` on member rows, `owners` on the superadmin's account rows. Turn `auth.Options.Recovery` on with it. |

Always there, with or without the options: `GET /api/me/sessions` ("where you are signed in"), `DELETE
/api/me/sessions/{id}`, `DELETE /api/me/recovery-notice`, and `recovery_notice` on `GET /api/me` after a recovery.

**Discovery.** Serve a small public document under a name of your own, so the app can check a server before signing
in. `a.Discovery()` is the gatekeeper's part (its `Recovery` is `auth.Options.Recovery`):

```go
mux.HandleFunc("GET /.well-known/notes-app", func(w http.ResponseWriter, _ *http.Request) {
	d := a.Discovery()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"name": "Notes", "version": version, "api_level": 1, "gatekeeper": d})
})
```

**Route tables.** An application that registers the packages on an `http.ServeMux` gets the new routes by itself. One
that mounts them from its own list adds the ones it wants:

- always: `GET /api/me/sessions`, `DELETE /api/me/sessions/{id}`, `DELETE /api/me/recovery-notice`;
- with `DeviceLinks`: `POST /api/me/device-links`, `GET /api/me/device-links`, `DELETE /api/me/device-links/{id}`;
- with `Recovery`: `POST` and `DELETE` of `/api/account/members/{id}/recovery` and of `/api/admin/owners/{id}/recovery`.

**Your own routes** need nothing: the middleware reads the header. An application that reads the session cookie
itself must switch to `a.Viewer(r)`. Keep `SameOrigin` before `Viewer` on writes: native clients send the CSRF header
too.

**Your own writes that hand out access** (a key, a link, a token of your own) check the session again inside their
transaction, first: `RequireViewer` checked it before the handler ran, and a recovery or "sign out on other devices"
may commit in between. `(*auth.Auth).StillSignedIn` (also `core.SessionChecker`, which `people` and `oauth` use when
their `Sessions` has it) locks the session, so the two transactions conflict on MongoDB too:

```go
err := st.Tx(r.Context(), func(ctx context.Context) error {
	if err := a.StillSignedIn(ctx, v); err != nil {
		return err // wraps core.ErrNoSession: answer 401 no_session
	}
	// ... create the key in the same transaction (ctx) ...
	return nil
})
```

**Your own store adapter or fakes** implement `SessionStore.Lock` and `PersonStore.Lock` (a write that changes nothing
a read returns) and pass `store/storetest`.

**Proving the app is genuine at app connect.** With `AppConnect` on, the exchange that hands the app its device link
can require an attestation: Apple's App Attest for an iPhone app (`AppAttest`), Android Key Attestation for an Android
app (`AndroidAttest`, unreleased), or both. Each is verified offline against roots built into the gatekeeper
([NATIVE.md](NATIVE.md#app-attest), [NATIVE.md](NATIVE.md#android-key-attestation)). Revocation of Android
attestation keys is yours to supply; the gatekeeper never fetches the list:

```go
var statusList atomic.Pointer[auth.AndroidStatusList] // refreshed by your own job, as the answer's Cache-Control says

a, err := auth.New(auth.Options{ /* ... */
	AppConnect: true,
	AppAttest:  &auth.AppAttest{AppIDs: []string{"ABCDE12345.org.example.notes"}},
	AndroidAttest: &auth.AndroidAttest{
		Apps: []auth.AndroidApp{{Package: "org.example.notes", CertDigests: []string{appSigningCertSHA256}}},
		Revoked: func(serial string) bool { return statusList.Load().Revoked(serial) }, // nil list: none revoked
	},
})

// The job: fetch https://android.googleapis.com/attestation/status (or read a file the operator keeps), then
list, err := auth.ParseAndroidStatusList(body)
if err == nil {
	statusList.Store(list)
}
```

| Option | Effect |
|---|---|
| `auth.Options.AppAttest` | the exchange requires App Attest by one of `AppIDs`; `app_attest` in discovery |
| `auth.Options.AndroidAttest` | the exchange requires an attestation and accepts an Android Key Attestation chain (`"attestation_format": "android-key"`) by one of `Apps`, on a locked phone with a verified system, checked against `Revoked` when set; `android_key_attestation` in discovery. Without it the Android fields are never read. |

**For Family Hub:** `auth.Options{NativeSessions: true, DeviceLinks: true, Recovery: true, Apps: …}` together with
`people.Options.Recovery` (the adapter above). Without `auth.Options.Recovery` the hub's "Restore access" fails
(`IssueRecovery` refuses) and every pending recovery link is refused; the discovery document reports it as
`gatekeeper.recovery`.

## Optional: deleting your own account

App stores require that a person who can make an account in an app can also delete it there. With `SelfDelete`, a
signed-in person deletes their own account, from the web UI or a native app ([NATIVE.md](NATIVE.md#deleting-your-own-account)
has the exact contract):

```go
ppl, err := people.New(people.Options{ /* ... */
	SelfDelete: true, // DELETE /api/me and "self_delete" on GET /api/account
})
```

- **Who:** a member always; an owner while another active owner of the account remains (with `CoOwners`); the last
  owner gets `409 last_owner` (they delete the account instead), the superadmin `409 superadmin`.
- **The request:** `DELETE /api/me` with a session, step-up and `{"confirm": "<their own name>"}`; `204`. The cookie
  is cleared for a browser session.
- **The effect** is a removal's: `PersonStore.Delete` (passkeys, sessions, grants, tokens, the person-bound one-time
  links, and your registered `store.Cascade`s) in one transaction, audited as `account.member.leave` in the account.
  An application that learns of removed people through its store (a `Cascade`, or its own `PersonStore.Delete`
  wrapper) learns of this one the same way; your `Eraser` is not called (the account stays).
- **Discovery:** `GET /api/account` carries `"self_delete": "allowed" | "last_owner" | "superadmin"` while the option
  is on. The UI package shows "Delete my account" on `/account` from it; there is no `configure()` option to set.
- **Go:** `(*people.Service).Leave(ctx, account, person, ip)` is the same rule and effect without the HTTP checks.
- **Route tables:** package `people` registers `DELETE /api/me`. If you mount routes from your own list, add it to the
  people list.

Off (the default), the route is absent and every answer is as before.

## Optional: Cloudflare Tunnel

To get a public https URL for a machine at home:

```go
// A one-time connect command: login link, tunnel, DNS, config. No API token of yours.
conn, err := cloudflare.New(cloudflare.Options{
	Dir:        filepath.Join(dataDir, "tunnel"),
	Service:    "http://notes:8080", // where cloudflared sends the traffic
	NamePrefix: "notes-",
	StartHint:  "docker compose restart cloudflared",
	StopHint:   "docker compose stop cloudflared", // printed by Disconnect
})
err = reg.Add(adminsock.Command{
	Name: "cloudflare connect", Usage: "<hostname>", Summary: "create the Cloudflare Tunnel for this server",
	Run: func(ctx context.Context, inv adminsock.Invocation) error {
		if len(inv.Args) != 1 {
			return fmt.Errorf("give one hostname: %w", adminsock.ErrUsage)
		}
		_, err := conn.Connect(ctx, cloudflare.ConnectOptions{Hostname: inv.Args[0]}, inv.Out)
		return err
	},
}, adminsock.Command{
	Name: "cloudflare disconnect", Summary: "delete the Cloudflare Tunnel and its DNS record",
	Run: func(ctx context.Context, inv adminsock.Invocation) error {
		_, err := conn.Disconnect(ctx, inv.Out) // a fresh login link, then the CNAME, the tunnel and its files
		return err
	},
})
```

The operator has only as long as `cloudflared` waits to open the link (several minutes). A connect or disconnect that
showed the link and ended without the authorization is `cloudflare.ErrNotAuthorized`: run it again for a fresh link,
as an installer may do in a loop. A login that fails before it shows the link returns the real error (e.g.
`cloudflared` is not installed), and one stopped by its context or by `conn.StopLogin()` wraps `context.Canceled`.
`StopLogin` stops only a call that waits for its authorization (it reports whether it did): a newer command uses it
to take over from one whose operator has gone, without cutting one that is already creating or deleting.

`Disconnect` deletes the hostname's CNAME with the token of the account certificate the login gives (`cloudflared`
has no command for it). If the operator authorized a zone that does not hold the hostname, it deletes nothing and
fails with `cloudflare.ErrWrongZone`, which names that zone. When Cloudflare refuses the DNS record, the tunnel still
goes and the error wraps `cloudflare.ErrDNSRecordKept`, which says what to delete in the dashboard. A directory
without a tunnel is `cloudflare.ErrNotConnected`. Its `cloudflare.Disconnected` result says what went
(`DNSRecordDeleted`, `TunnelDeleted`, `FilesDeleted`), also when it fails half-way.

Run the tunnel either with a `cloudflared` service of your stack on the same directory, or inside the process with a
`Supervisor`:

```go
sup, err := cloudflare.NewSupervisor(cloudflare.SupervisorOptions{
	Mode:    cloudflare.Quick, // or cloudflare.Named, on the connector's directory
	Dir:     filepath.Join(dataDir, "tunnel"),
	Service: "http://127.0.0.1:8080", // Quick only
	OnURL:   func(url string) { log.Info("public URL", slog.String("url", url)) },
	Logger:  log,
})
err = sup.Start(ctx) // sup.Status() for the state; sup.Stop() on shutdown
```

The packages take `core.Site` when they are constructed. A quick tunnel's host changes on every start, so the
application has to build its gatekeeper wiring again with the new URL (and people need new passkeys, since the RP ID
changes). The library has no helper for that. Quick tunnels also carry no SSE; use them for trying only.

With a local `cloudflared`, use `core.ClientIPCloudflare`, `httpsec.Options.Trusted: httpsec.LoopbackPeers()`, and a
loopback listener.

## Optional: application hooks

| Hook | Option | Use it to |
|---|---|---|
| `people.AccountFields` | `people.Options.Fields` | Add your fields to `GET /api/account` (for example the resources the UI lists). |
| `people.SummaryFields` | `people.Options.Summaries` | Add counts to each row of the superadmin's account list. Counts only. |
| `people.Eraser` | `people.Options.Eraser` | Erase your data of an account before its rows go ("delete everything"). An error stops the deletion; deleting again retries. |
| `people.ConnectionSource` | `people.Options.Connections` | List and revoke connections you keep besides OAuth grants (for example API keys). |
| `store.Cascade` | `Cascades` of either adapter | Delete your rows in the same transaction as an account or person. |
| `auth.ResetStep` | `auth.Options.ResetSteps` | End your own credentials of the superadmin during `reset-access`. |
| `auth.Options.OnAccessReset` | | Alert the owner after `reset-access`. |
| `actorname.Stamp` | wrap `Audit().Append` | Keep the actor's name in audit entries after the person is gone. |

## Configuration reference

The gatekeeper reads no environment variables and no files on its own. Everything is an `Options` field.

### `core.Site`, `core.Brand`

| Field | Required | Notes |
|---|---|---|
| `Site.PublicURL` | yes | `https://host[:port]`; `http` only for `localhost`/loopback. Also the OAuth issuer. |
| `Site.RPID` | no | Empty means the host of `PublicURL`. Must be that host or a parent domain. |
| `Site.ClientIP` | yes | `ClientIPRemote`, `ClientIPForwarded`, `ClientIPCloudflare`. |
| `Brand.Product` | yes | Non-empty. |
| `Brand.SessionCookie` | yes | `__Host-…`. |
| `Brand.TxnCookie` | yes, unless `oauth.Options.TxnBindingOff` | `__Host-…`. |
| `Brand.CSRFHeader` | yes | A header name; the UI must use the same value. |
| `Brand.ResourceNoun`, `Brand.AppNoun` | no | Defaults `"module"`, `"hub"`. |

### Constructors

| Constructor | Required options | Optional options |
|---|---|---|
| `auth.New(auth.Options)` | `Site`, `Brand`, `Store` | `Logger`, `Clock`, `Admin`, `AdminCLI`, `ResetSteps`, `OnAccessReset`, `NativeSessions`, `DeviceLinks`, `Recovery`, `Apps`, `ExtraOrigins`, `OperatorLinks`, `AppConnect`, `AppAttest`, `AndroidAttest` |
| `oauth.New(oauth.Options)` | `Site`, `Brand`, `Store`, `Sessions`, `Catalog`, `Paths` | `Logger`, `Clock`, `ConsentStepUpOff`, `TxnBindingOff`, `RefuseConnectorCallback`, `NativeApps` |
| `people.New(people.Options)` | `Site`, `Brand`, `Sessions`, `Store`, `Inviter`, `Revoker`, `NormalizeName` | `Eraser`, `Fields`, `Summaries`, `Connections`, `Permissions`, `CoOwners`, `SingleAccount`, `Recovery`, `SelfDelete`, `Log`, `Clock` |
| `mcpguard.New(mcpguard.Options)` | `Site`, `Paths`, `Tokens`, `People`, `Resources` | `Brand`, `PingInterval`, `InFlightPerResource`, `InFlightKey`, `FailuresPerAddress`, `Log`, `Clock` |
| `httpsec.New(httpsec.Options)` | `Site` | `Routes`, `Trusted`, `Refused`, `RefusedMessage`, `MaxBody`, `Logger` |
| `httpsec.NewServer(httpsec.ServerOptions)` | `Listen`, `Handler` | `Logger` |
| `webui.New(webui.Options)` | `FS`, `Routes` | `NoOpener`, `CSP`, `NotBuiltHint`, `Logger` |
| `adminsock.New(adminsock.Options)` | `Path` | `Registry`, `Logger` |
| `sqlitestore.Open(ctx, sqlitestore.Options)` | `Path` | `Cascades`, `Migrations`, `Clock`, `Logger`, `BusyTimeout` (10 s), `MaxConns` (8) |
| `mongostore.Open(ctx, mongostore.Options)` | `URI` + `Database`, or `DB` | `AppName`, `ConnectTimeout` (10 s), `OpTimeout` (30 s), `Cascades`, `Logger` |
| `cloudflare.New(cloudflare.Options)` | `Dir`, `Service` | `Runner`, `TempDir`, `NamePrefix`, `StartHint` |
| `cloudflare.NewSupervisor(cloudflare.SupervisorOptions)` | `Mode`, `Dir` (`Service` for Quick) | `Binary`, `MetricsAddr`, `Probe`, `OnURL`, `Log`, `Logger`, `Clock` |

A nil logger discards. A nil clock is the system clock. Every constructor validates its options and returns an error
instead of failing later.

### Fixed lifetimes and limits

These are constants, not options.

| What | Value |
|---|---|
| Session idle / absolute | 12 h / 7 days |
| Step-up freshness | 5 min |
| Passkey ceremony | 5 min |
| Setup link / invite, device link, recovery link | 15 min / 24 h |
| Pending device links per person | 5 |
| Authorize transaction | 10 min |
| Authorization code | 5 min |
| Access token | 1 h (never past the person's term) |
| Refresh token | 30 days, rotated on every use; 60 s grace for a lost answer |
| Grant | 180 days from consent; refreshing does not extend it |
| Idle DCR client (no grant) | deleted after 1 h |
| MCP request body | 1 MiB, 30 s to arrive |
| Default request body (`httpsec`) | 2 MiB |

## Complete minimal program

A single-resource app on SQLite with the admin socket and the SPA. It serves `http://localhost:8080` for local
development. For production, set `site` to your https URL, pick the right `ClientIP` mode and listen where your
edge reaches you.

Layout:

```
notes/
  go.mod          module example.com/notes; require github.com/devXpro/mcp-gatekeeper v0.4.0
  main.go         below
  web/dist/       the Vite build of your frontend; before the first build put a .gitkeep there
                  (go:embed refuses an empty directory; without index.html the pages answer 503)
```

```go
// Command notes is a minimal application that puts MCP Gatekeeper in front of one MCP endpoint.
//
//	notes serve            run the server
//	notes admin setup-link print the one-time link that registers the first passkey
package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/devXpro/mcp-gatekeeper/adminsock"
	"github.com/devXpro/mcp-gatekeeper/auth"
	"github.com/devXpro/mcp-gatekeeper/core"
	"github.com/devXpro/mcp-gatekeeper/httpsec"
	"github.com/devXpro/mcp-gatekeeper/mcpguard"
	"github.com/devXpro/mcp-gatekeeper/oauth"
	"github.com/devXpro/mcp-gatekeeper/people"
	"github.com/devXpro/mcp-gatekeeper/store"
	"github.com/devXpro/mcp-gatekeeper/store/sqlitestore"
	"github.com/devXpro/mcp-gatekeeper/webui"
)

// The built SPA (Vite output with the UI package); an empty directory serves 503 "not built".
//
//go:embed all:web/dist
var dist embed.FS

const resourceID core.ResourceID = "notes"

var (
	dataDir = "data"
	site    = core.Site{PublicURL: "http://localhost:8080", RPID: "localhost", ClientIP: core.ClientIPRemote}
	brand   = core.Brand{
		Product:       "Notes",
		SessionCookie: "__Host-notes_session",
		TxnCookie:     "__Host-notes_txn",
		CSRFHeader:    "X-Notes",
		ResourceNoun:  "notebook",
		AppNoun:       "app",
	}
	paths = core.SingleResource{At: "/mcp", ID: resourceID}
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		cli := adminsock.CLI{Socket: filepath.Join(dataDir, "admin.sock"), Prog: "notes admin", App: "notes"}
		os.Exit(cli.Run(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := serve(log); err != nil {
		log.Error("notes stopped", slog.Any("error", err))
		os.Exit(1)
	}
}

func serve(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Storage.
	st, err := sqlitestore.Open(ctx, sqlitestore.Options{Path: filepath.Join(dataDir, "notes.db"), Logger: log})
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	// 2. Passkeys, sessions, invites; its admin commands go on the registry.
	reg := adminsock.NewRegistry()
	a, err := auth.New(auth.Options{
		Site: site, Brand: brand, Store: st, Logger: log, Admin: reg, AdminCLI: "notes admin",
	})
	if err != nil {
		return err
	}

	// 3. The OAuth authorization server.
	as, err := oauth.New(oauth.Options{
		Site: site, Brand: brand, Store: st, Sessions: a, Catalog: catalog{}, Paths: paths, Logger: log,
	})
	if err != nil {
		return err
	}

	// 4. Accounts, members, invites, connections, audit.
	ppl, err := people.New(people.Options{
		Site: site, Brand: brand, Sessions: a, Store: st,
		Inviter: inviter{a}, Revoker: as, NormalizeName: auth.NormalizeName,
		SingleAccount: true, Log: log,
	})
	if err != nil {
		return err
	}

	// 5. The access check in front of the MCP endpoint.
	guard, err := mcpguard.New(mcpguard.Options{
		Site: site, Paths: paths, Tokens: as, People: st.People(), Resources: catalog{}, Brand: brand, Log: log,
	})
	if err != nil {
		return err
	}

	// 6. The SPA.
	build, err := fs.Sub(dist, "web/dist")
	if err != nil {
		return err
	}
	spa, err := webui.New(webui.Options{
		FS: build,
		Routes: []string{
			"/", "/login", "/setup", "/join", "/consent", "/connect", "/account", "/account/{rest...}",
		},
		NoOpener: []string{"/consent"},
		CSP:      httpsec.DefaultCSP,
		Logger:   log,
	})
	if err != nil {
		return err
	}

	// 7. One HTTP front with every package's routes.
	h, err := httpsec.New(httpsec.Options{
		Site:   site,
		Routes: []core.RouteRegistrar{a, as, ppl, spa, mcpRoutes{guard: guard, next: mcpHandler(guard)}},
		Logger: log,
	})
	if err != nil {
		return err
	}
	srv, err := httpsec.NewServer(httpsec.ServerOptions{Listen: "127.0.0.1:8080", Handler: h, Logger: log})
	if err != nil {
		return err
	}
	sock, err := adminsock.New(adminsock.Options{Path: filepath.Join(dataDir, "admin.sock"), Registry: reg, Logger: log})
	if err != nil {
		return err
	}

	// 8. Start; stop in reverse order, also when a later start fails.
	stopCtx := context.WithoutCancel(ctx)
	if err := a.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = a.Stop(stopCtx) }()
	if err := sock.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = sock.Stop(stopCtx) }()
	if err := srv.Start(ctx); err != nil {
		return err
	}
	log.Info("notes is up", slog.String("url", site.PublicURL))
	<-ctx.Done()
	return srv.Stop(stopCtx)
}

// catalog is the application's core.ResourceCatalog: one resource, available to every account.
type catalog struct{}

func (catalog) Resource(_ context.Context, id core.ResourceID) (core.ResourceInfo, error) {
	if id != resourceID {
		return core.ResourceInfo{}, core.ErrNotFound
	}
	return core.ResourceInfo{
		ID: resourceID, Name: "Notes", Description: "Your notebook",
		Tools: []core.ToolInfo{
			{Name: "notes_list", Title: "List notes", Access: "read"},
			{Name: "note_add", Title: "Add a note", Access: "write"},
		},
	}, nil
}

func (catalog) Available(_ context.Context, _ core.AccountID, id core.ResourceID) (bool, error) {
	return id == resourceID, nil
}

// inviter adapts *auth.Auth to people.Inviter: the two IssuedInvite types have the same fields.
type inviter struct{ a *auth.Auth }

func (i inviter) IssueInvite(ctx context.Context, kind core.InviteKind, acc core.AccountID, name string,
	by core.PersonID) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInvite(ctx, kind, acc, name, by)
	return people.IssuedInvite(inv), err
}

func (i inviter) IssueInviteIn(ctx context.Context, st store.Store, kind core.InviteKind, acc core.AccountID,
	name string, by core.PersonID) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInviteIn(ctx, st, kind, acc, name, by)
	return people.IssuedInvite(inv), err
}

// mcpRoutes mounts the MCP endpoint behind the guard.
type mcpRoutes struct {
	guard *mcpguard.Guard
	next  http.Handler
}

func (m mcpRoutes) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("/mcp", m.guard.MiddlewareFor(resourceID)(m.next))
}

// mcpHandler stands in for a real MCP server (any http.Handler that speaks Streamable HTTP).
func mcpHandler(guard *mcpguard.Guard) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, _ := mcpguard.AccessFrom(r.Context())
		person, _ := mcpguard.PersonFrom(r.Context())
		release, ok := guard.AdmitAccess(w, info)
		if !ok {
			return // 429 written
		}
		defer release()
		body, ok := mcpguard.ReadBody(w, r)
		if !ok {
			return // 4xx written
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"person": person.Name, "account": info.AccountID, "assistant": info.Assistant,
			"bytes": len(body), "note": fmt.Sprintf("replace me with an MCP server for %s", info.ResourceID),
		})
	})
}
```

Replace `mcpHandler` with a real MCP server, for example the Streamable HTTP handler of a Go MCP SDK. If the SDK
reads the request body itself, drop `ReadBody` (the `httpsec` body limit still applies) and keep `AdmitAccess` around
the call.

## First run

```sh
go run . serve &
curl -s http://localhost:8080/.well-known/oauth-authorization-server   # the AS metadata
curl -s http://localhost:8080/.well-known/oauth-protected-resource/mcp # the PRM of the resource
curl -si -X POST http://localhost:8080/mcp                             # 401 with WWW-Authenticate
go run . admin setup-link                                              # the one-time setup link
```

1. Open the setup link on the device that should hold the superadmin's passkey. It works once, for 15 minutes. It
   creates the first account and its owner, the superadmin.
2. Add the MCP URL (`https://<your host>/mcp`) as a connector in ChatGPT or Claude. The assistant discovers the
   server, registers, and opens the consent page.
3. Approve. The assistant receives tokens and calls the MCP endpoint.

ChatGPT and Claude call your server from their own infrastructure, so it needs a public https URL. For local work,
use a tunnel (see above) and set
`Site.PublicURL` to the tunnel's URL. If the superadmin loses every passkey, run `admin reset-access` (see
[OPERATIONS.md](OPERATIONS.md#lost-access)).
