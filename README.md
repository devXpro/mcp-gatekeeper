# MCP Gatekeeper

The front door for self-hosted MCP servers: people sign in with passkeys, connect ChatGPT and Claude as MCP
connectors through a built-in OAuth 2.1 authorization server, and the owner revokes access per person or per
connection.

You write the MCP server. The gatekeeper decides who may call it. It is a Go library (plain `net/http` and
`log/slog`) that you embed in your own process, plus a React package with the admin screens. It runs in production
in two applications: a multi-module hub (one MCP endpoint per module, MongoDB) and a home hub (one endpoint for a
household, SQLite).

Current version: **v0.10.0** ([changelog](CHANGELOG.md)). MIT licensed.

## Why

Exposing an MCP server to ChatGPT or Claude means running an OAuth authorization server that their connectors
accept: metadata documents, dynamic client registration or client ID metadata documents, PKCE, consent, refresh
rotation, revocation. It also means accounts for the people behind those connectors, and a check on every MCP call.
That part is the same for every self-hosted server, and easy to get subtly wrong. MCP Gatekeeper is that part,
extracted from a live deployment and reviewed.

## Features

- **Passkeys only.** WebAuthn sign-in with user verification, no passwords. Sessions in `__Host-` cookies (12 h idle,
  7 days max), step-up for dangerous actions, one-time setup links and invites.
- **OAuth 2.1 for MCP connectors.** Authorization-server and protected-resource metadata, DCR and client ID metadata
  documents, PKCE S256, RFC 8707 resources, consent bound to the browser, opaque tokens stored as sha256, refresh
  rotation with reuse detection and a 60 s grace, revocation. Only ChatGPT's and Claude's callbacks are accepted.
- **Native apps** (RFC 8252). Your own desktop or phone app connects like an assistant, with a loopback redirect
  (optionally pinned ports) or a private-use URI scheme.
- **Native clients of the account API** (opt-in). An app signs people in with `Authorization: Session`, lists and
  ends sessions, connects more devices with one-time device links, and owners restore a person's access with recovery
  links ([docs/NATIVE.md](docs/NATIVE.md)).
- **The MCP check.** `mcpguard` validates the bearer token for exactly one resource, the person and the account,
  answers 401 the way MCP clients expect, limits in-flight calls and bad credentials, filters headers, and relays SSE
  with keep-alive pings.
- **People and roles.** Accounts, owners, members, co-owners, a superadmin who never sees another account's data.
  Optional access terms (guests) and application-defined permissions. Connections listed and revocable per person.
  An application can keep a resource from some people of an account (`core.PersonalCatalog`): the consent, the token
  endpoint and the MCP check then ask about the person too ([docs/EMBEDDING.md](docs/EMBEDDING.md)).
- **Deleting your own account** (opt-in, `people.Options.SelfDelete`), as app stores require: a person deletes
  themselves with `DELETE /api/me` (step-up, their name as confirmation), from the web or a native app. A member
  always may, an owner while another owner remains; the last owner deletes the account instead, and the superadmin's
  access stays the operator's ([docs/NATIVE.md](docs/NATIVE.md#deleting-your-own-account)).
- **Audit.** Every sign-in, consent, revocation and membership change, with no secret in any entry or log line.
- **Storage.** MongoDB or SQLite behind one interface and one conformance suite. Your own tables join the
  gatekeeper's transactions and deletes.
- **Operations.** An admin unix socket (`setup-link`, `reset-access`, your own commands), HTTP security plumbing,
  and optional Cloudflare Tunnel setup and supervision without an API token.
- **Admin UI.** Sign-in, setup, join, consent, connect, account and people, passkeys, audit, in 14 languages
  (Russian and English by default, the rest opt-in; Arabic right to left), as TSX sources you compile with your own
  Vite.

## Architecture

```mermaid
flowchart LR
  A[ChatGPT / Claude] -->|OAuth + MCP| F
  N[Your native app] -->|OAuth + MCP| F
  B[Browser: admin UI] -->|passkeys, consent, people| F
  subgraph Your process
    F[httpsec front] --> AU[auth]
    F --> OA[oauth]
    F --> PE[people]
    F --> W[webui]
    F --> G[mcpguard] --> M[your MCP server]
    S[adminsock] --> AU
  end
  AU & OA & PE & G --> DB[(MongoDB or SQLite)]
  O[Operator CLI] -->|unix socket| S
```

| Package | Role |
|---|---|
| `core` | Shared types and the interfaces between packages (`Site`, `Brand`, `ResourceCatalog`, `ResourcePaths`, …) |
| `auth` | Passkeys, sessions, step-up, setup links, invites |
| `oauth` | The authorization server and the consent API |
| `mcpguard` | The access check in front of an MCP endpoint |
| `people` | Accounts, members, invites, connections, audit API |
| `httpsec` | The HTTP front, server, trusted peers, security headers, JSON errors |
| `adminsock` | Operator commands over a unix socket |
| `webui` | Serves your built SPA |
| `store`, `store/mongostore`, `store/sqlitestore`, `store/storetest` | Persistence, two adapters, one conformance suite |
| `tunnel/cloudflare` | Cloudflare Tunnel setup and a `cloudflared` supervisor |
| `ui/` | `@devxpro/mcp-gatekeeper-ui`, the admin UI package |

The request flow, trust boundaries and storage model are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Embed in 5 minutes

```sh
go get github.com/devXpro/mcp-gatekeeper@v0.4.0
```

One MCP endpoint at `https://notes.example.com/mcp`, SQLite, the admin socket and the UI. This file compiles as is
against v0.4.0 (put a `.gitkeep` in `web/dist` before your first frontend build).

```go
package main

import (
	"context"
	"embed"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"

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

//go:embed all:web/dist
var dist embed.FS // the Vite build of your frontend with the UI package

var (
	site  = core.Site{PublicURL: "https://notes.example.com", RPID: "notes.example.com", ClientIP: core.ClientIPRemote}
	brand = core.Brand{Product: "Notes", SessionCookie: "__Host-notes_session", TxnCookie: "__Host-notes_txn", CSRFHeader: "X-Notes"}
	paths = core.SingleResource{At: "/mcp", ID: "notes"}
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" { // notes admin setup-link
		os.Exit(adminsock.CLI{Socket: "data/admin.sock", Prog: "notes admin"}.Run(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	log := slog.Default()

	st, err := sqlitestore.Open(ctx, sqlitestore.Options{Path: "data/notes.db"})
	if err != nil {
		return err
	}
	defer st.Close()

	reg := adminsock.NewRegistry()
	a, err := auth.New(auth.Options{Site: site, Brand: brand, Store: st, Admin: reg, Logger: log})
	if err != nil {
		return err
	}
	as, err := oauth.New(oauth.Options{Site: site, Brand: brand, Store: st, Sessions: a, Catalog: catalog{}, Paths: paths, Logger: log})
	if err != nil {
		return err
	}
	ppl, err := people.New(people.Options{Site: site, Brand: brand, Sessions: a, Store: st,
		Inviter: inviter{a}, Revoker: as, NormalizeName: auth.NormalizeName, SingleAccount: true})
	if err != nil {
		return err
	}
	guard, err := mcpguard.New(mcpguard.Options{Site: site, Paths: paths, Tokens: as, People: st.People(), Resources: catalog{}, Log: log})
	if err != nil {
		return err
	}
	build, _ := fs.Sub(dist, "web/dist")
	spa, err := webui.New(webui.Options{FS: build, NoOpener: []string{"/consent"}, CSP: httpsec.DefaultCSP,
		Routes: []string{"/", "/login", "/setup", "/join", "/consent", "/connect", "/account", "/account/{rest...}"}})
	if err != nil {
		return err
	}
	mcp := routes(func(mux *http.ServeMux) { mux.Handle("/mcp", guard.MiddlewareFor("notes")(yourMCPServer)) })

	h, err := httpsec.New(httpsec.Options{Site: site, Routes: []core.RouteRegistrar{a, as, ppl, spa, mcp}, Logger: log})
	if err != nil {
		return err
	}
	srv, err := httpsec.NewServer(httpsec.ServerOptions{Listen: ":8080", Handler: h, Logger: log})
	if err != nil {
		return err
	}
	sock, err := adminsock.New(adminsock.Options{Path: "data/admin.sock", Registry: reg, Logger: log})
	if err != nil {
		return err
	}
	_ = a.Start(ctx)
	defer a.Stop(context.Background())
	if err := sock.Start(ctx); err != nil {
		return err
	}
	defer sock.Stop(context.Background())
	if err := srv.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	return srv.Stop(context.Background())
}

// yourMCPServer is any http.Handler that speaks MCP (Streamable HTTP). The caller is in the context.
var yourMCPServer = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	info, _ := mcpguard.AccessFrom(r.Context())   // grant, person, account, resource, assistant
	person, _ := mcpguard.PersonFrom(r.Context()) // name, role, permissions
	_, _ = info, person
})

// catalog says which MCP resources exist and who may use them.
type catalog struct{}

func (catalog) Resource(_ context.Context, id core.ResourceID) (core.ResourceInfo, error) {
	if id != "notes" {
		return core.ResourceInfo{}, core.ErrNotFound
	}
	return core.ResourceInfo{ID: "notes", Name: "Notes", Tools: []core.ToolInfo{{Name: "notes_list", Title: "List notes", Access: "read"}}}, nil
}

func (catalog) Available(context.Context, core.AccountID, core.ResourceID) (bool, error) {
	return true, nil
}

// inviter adapts *auth.Auth to people.Inviter (the two IssuedInvite structs have the same fields).
type inviter struct{ a *auth.Auth }

func (i inviter) IssueInvite(ctx context.Context, k core.InviteKind, acc core.AccountID, name string, by core.PersonID) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInvite(ctx, k, acc, name, by)
	return people.IssuedInvite(inv), err
}

func (i inviter) IssueInviteIn(ctx context.Context, st store.Store, k core.InviteKind, acc core.AccountID, name string, by core.PersonID) (people.IssuedInvite, error) {
	inv, err := i.a.IssueInviteIn(ctx, st, k, acc, name, by)
	return people.IssuedInvite(inv), err
}

// routes turns a function into a core.RouteRegistrar.
type routes func(*http.ServeMux)

func (f routes) RegisterRoutes(mux *http.ServeMux) { f(mux) }
```

Then:

```sh
go run . &
go run . admin setup-link   # a one-time link: open it to register the superadmin's passkey
```

Add `https://notes.example.com/mcp` as a connector in ChatGPT or Claude. The assistant discovers the server,
registers, sends you to the consent screen, and calls your handler with the caller in the context.

Read [docs/EMBEDDING.md](docs/EMBEDDING.md) next: it explains every option, a multi-resource layout, MongoDB, access
terms and permissions, native apps, the tunnel, and has a complete, runnable program.

## Native apps in one line

```go
oauth.New(oauth.Options{ /* ... */ NativeApps: []oauth.NativeApp{
	{ID: "desk", Name: "Desk", Ports: []int{8742}},                   // http://127.0.0.1:8742/oauth/callback
	{ID: "phone", Name: "Phone", Schemes: []string{"com.example.app"}}, // com.example.app:/oauth/callback
}})
```

The app registers by DCR with `software_id` set to its `ID` and `token_endpoint_auth_method` `none`, then uses PKCE
like everyone. Its client's assistant is `app:<ID>` (`oauth.NativeAppID`). The consent screen names the app and says
where the answer returns. Without declared apps, nothing changes. Details: [docs/OAUTH.md](docs/OAUTH.md#native-apps).

## Documentation

| Document | What it covers |
|---|---|
| [docs/README.md](docs/README.md) | Index of all docs |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, packages, the connector flow, trust boundaries, storage model, sessions, admin socket, tunnel |
| [docs/EMBEDDING.md](docs/EMBEDDING.md) | Step-by-step integration, configuration reference, a complete program |
| [docs/OAUTH.md](docs/OAUTH.md) | Endpoints, clients, authorize, consent, tokens, revocation, native apps, rate limits |
| [docs/NATIVE.md](docs/NATIVE.md) | Native clients of the account API: session transport, sessions, device and recovery links, app connect, deleting your own account, the app authenticator, discovery |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, secrets and what is stored hashed, your responsibilities |
| [docs/UI.md](docs/UI.md) | The admin UI package: setup, serving it from Go, theming, strings |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Migrations, retention, first run, lost access, upgrading between versions |
| [ui/README.md](ui/README.md) | The UI package's full reference (props, slots, access pickers) |
| [CHANGELOG.md](CHANGELOG.md) | What each version added and changed |

## Development

```sh
make lint test          # Go lint and unit tests (race detector on)
make integration        # tests that need Docker (MongoDB)
make ui                 # the UI package: typecheck, lint, unit tests
make vuln               # govulncheck
```

Go 1.26 (toolchain go1.26.11), golangci-lint v2.12.2, Node 22.22 or newer for the UI package.

## License

[MIT](LICENSE)
