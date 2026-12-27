# Architecture

MCP Gatekeeper is a Go library plus a React UI package. An application embeds it in its own process and its own HTTP
server. The gatekeeper owns everything about *who* may call an MCP endpoint. The application owns *what* the endpoint
does.

- [Components](#components)
- [Packages](#packages)
- [How a connector connects](#how-a-connector-connects)
- [Trust boundaries](#trust-boundaries)
- [Storage model](#storage-model)
- [Browser sessions](#browser-sessions)
- [Admin socket](#admin-socket)
- [Tunnel](#tunnel)
- [In-memory state](#in-memory-state)

## Components

```mermaid
flowchart LR
  subgraph Clients
    A[ChatGPT / Claude<br/>MCP connector]
    N[Your native app<br/>loopback or custom scheme]
    B[Browser<br/>admin SPA]
    O[Operator CLI]
  end

  subgraph Process[Your application process]
    H[httpsec front<br/>RequestLog, Recover, PeerGuard, BodyLimit]
    AU[auth<br/>passkeys, sessions, invites]
    OA[oauth<br/>authorization server, consent API]
    PE[people<br/>accounts, members, connections, audit]
    W[webui<br/>SPA files]
    G[mcpguard<br/>bearer check, limits, relay]
    M[Your MCP server<br/>any http.Handler]
    S[adminsock<br/>unix socket]
    T[tunnel/cloudflare<br/>optional]
  end

  DB[(store<br/>MongoDB or SQLite)]

  A -- HTTPS --> H
  N -- HTTPS --> H
  B -- HTTPS --> H
  H --> AU & OA & PE & W
  H --> G --> M
  O -- unix socket --> S
  AU & OA & PE & G --> DB
  S --> AU
  T -. runs cloudflared .-> H
```

Every HTTP package implements `core.RouteRegistrar` (`RegisterRoutes(*http.ServeMux)`) on Go 1.22 mux patterns.
`httpsec.New` puts all registrars on one `http.ServeMux` behind the shared middleware chain. The MCP endpoint is
the application's handler wrapped by `mcpguard`.

## Packages

| Package | Role | Main types |
|---|---|---|
| `core` | Shared types, IDs, errors and the interfaces between packages. No logic beyond small helpers. | `Site`, `Brand`, `Person`, `Account`, `Viewer`, `AccessInfo`, `ResourceCatalog`, `PersonalCatalog`, `PersonalResources`, `ResourcePaths` (`SingleResource`, `PerResource`), `PermissionCatalog`, `Sessions`, `TokenValidator`, `RouteRegistrar` |
| `store` | Persistence interfaces. Transactions travel in the `context.Context`. | `Store`, `Cascade`, `Purger` |
| `store/mongostore` | `store.Store` on MongoDB (replica set required for transactions). TTL indexes expire rows. | `Open`, `Options`, `EnsureCollection` |
| `store/sqlitestore` | `store.Store` on SQLite (`modernc.org/sqlite`, no cgo). One file, WAL. Tables are `gk_*`. | `Open`, `Options`, `Migration`, `Conn`, `Purge` |
| `store/storetest` | One conformance suite that both adapters pass. Use it for your own adapter. | `Run` |
| `auth` | Passkey (WebAuthn) sign-in, sessions, step-up, setup links, invites, the `setup-link` and `reset-access` admin commands. Implements `core.Sessions`. | `New`, `Options`, `Auth`, `ResetStep` |
| `oauth` | OAuth 2.1 authorization server: metadata, DCR, client ID metadata documents (CIMD), authorize, consent API, token, revoke. Implements `core.TokenValidator`. | `New`, `Options`, `Server`, `NativeApp` |
| `mcpguard` | The check in front of an MCP endpoint: bearer token, person, resource availability, 401 with `WWW-Authenticate`, limits, header policy, SSE relay. | `New`, `Options`, `Guard`, `AccessFrom`, `PersonFrom` |
| `people` | Account and member JSON API: invites, members, access terms, co-owners, connections, audit, delete-everything. | `New`, `Options`, `Service` |
| `people/actorname` | Keeps the actor's name in an audit entry. | `Stamp`, `Split` |
| `httpsec` | HTTP plumbing: the front handler, server with SSE-safe timeouts, trusted peers, security headers, JSON errors, body limits, request log. | `New`, `NewServer`, `PeerGuard`, `WriteError` |
| `adminsock` | Operator commands over a unix socket, with a client CLI. | `NewRegistry`, `New`, `CLI`, `Command` |
| `webui` | Serves the application's built SPA from an `fs.FS`. | `New`, `Options` |
| `tunnel/cloudflare` | Creates (and removes) a Cloudflare Tunnel with the `cloudflared` CLI (no API token of the operator's) and supervises a `cloudflared` child (named or quick tunnel). | `New`, `Connector`, `NewSupervisor`, `Supervisor` |
| `ui/` (npm) | `@devxpro/mcp-gatekeeper-ui`: TSX sources of the admin UI (sign-in, setup, join, consent, connect, account, people, passkeys, audit, shell). | `configure`, `GatekeeperApp` |

Dependency direction: `core` ← `store` ← adapters; `core`, `store`, `httpsec` ← `auth`, `oauth`, `people`,
`mcpguard`. The packages do not import each other's concrete types. They meet through `core` interfaces that the
application wires:

| Interface | Implemented by | Consumed by |
|---|---|---|
| `core.Sessions` | `*auth.Auth` | `oauth.Options.Sessions`, `people.Options.Sessions` |
| `core.TokenValidator` | `*oauth.Server` | `mcpguard.Options.Tokens` |
| `people.GrantRevoker` | `*oauth.Server` | `people.Options.Revoker` |
| `people.Inviter` / `people.AccessInviter` | `*auth.Auth`, through a small adapter (see [EMBEDDING.md](EMBEDDING.md#step-5-people-and-accounts)) | `people.Options.Inviter` |
| `mcpguard.People` | `store.PersonStore` (`st.People()`) | `mcpguard.Options.People` |
| `core.ResourceCatalog` | **your application** | `oauth.Options.Catalog`, `mcpguard.Options.Resources` |
| `core.PersonalCatalog` | **your application** (optional; the same value as the `core.ResourceCatalog`) | found on `oauth.Options.Catalog` and `mcpguard.Options.Resources` |
| `core.PersonalResources` | **your application** (optional; the same value as the `core.ResourceCatalog`) | found on `oauth.Options.Catalog`; the consent view's resource |
| `core.ResourcePaths` | `core.SingleResource` or `core.PerResource` | `oauth.Options.Paths`, `mcpguard.Options.Paths` |
| `core.PermissionCatalog` | **your application** (optional) | `people.Options.Permissions` |

## How a connector connects

The path of a new ChatGPT or Claude connector, from the first request to the first tool call. The example resource is
served at `https://notes.example.com/mcp` (`core.SingleResource{At: "/mcp", ID: "notes"}`).

```mermaid
sequenceDiagram
  autonumber
  participant C as Assistant (MCP client)
  participant G as mcpguard
  participant O as oauth
  participant B as Browser + SPA
  participant A as auth
  participant M as Your MCP server

  C->>G: POST /mcp (no token)
  G-->>C: 401 WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp", scope="mcp"
  C->>O: GET /.well-known/oauth-protected-resource/mcp
  O-->>C: {resource, authorization_servers: [issuer]}
  C->>O: GET /.well-known/oauth-authorization-server
  O-->>C: endpoints, S256, CIMD supported
  C->>O: POST /oauth/register (DCR), or use a CIMD URL as client_id
  O-->>C: client_id
  C->>B: open GET /oauth/authorize?...&code_challenge&resource
  B->>O: GET /oauth/authorize
  O-->>B: 302 /consent?txn=txn_... + binding cookie
  B->>A: passkey sign-in (if no session)
  B->>O: GET /api/oauth/txn/{txn}
  O-->>B: assistant, client, resource, tools, account
  B->>O: POST /api/oauth/txn/{txn}/approve
  O-->>B: {redirect_url: callback?code&state&iss}
  B->>C: navigate to the assistant's callback
  C->>O: POST /oauth/token (code + code_verifier)
  O-->>C: access_token (1 h), refresh_token (30 d)
  C->>G: POST /mcp, Authorization: Bearer ...
  G->>O: ValidateAccess(token, "notes")
  G->>M: request with AccessInfo and Person in the context
  M-->>C: MCP answer (JSON or SSE, relayed)
```

Step by step:

1. **Challenge.** `mcpguard` answers a request without a token with 401 and a `WWW-Authenticate` header that names
   the protected-resource metadata of that resource (RFC 9728) and `scope="mcp"`.
2. **Protected-resource metadata (PRM).** `oauth` serves it at `/.well-known/oauth-protected-resource` followed by the
   resource's MCP path. It names the issuer, which is `Site.PublicURL`.
3. **Authorization-server metadata.** Served at `/.well-known/oauth-authorization-server` and
   `/.well-known/openid-configuration` (the same document).
4. **Client registration.** Either dynamic client registration (`POST /oauth/register`, RFC 7591), or a client ID
   metadata document: the `client_id` is an https URL on `chatgpt.com`, `claude.ai` or `claude.com` that the server
   fetches. Only ChatGPT's and Claude's callback URLs are accepted, plus the loopback and private-use scheme callbacks
   of native apps the application declared.
5. **Authorize.** `GET /oauth/authorize` with PKCE S256 and the RFC 8707 `resource` (or the scope `mcp:<id>`). The
   server keeps an in-memory transaction for 10 minutes, binds it to the browser with `Brand.TxnCookie`, and redirects
   to the SPA at `/consent?txn=…`.
6. **Sign-in.** The consent page needs a session. Without one, the person signs in with a passkey (`auth`).
7. **Consent.** The SPA reads `GET /api/oauth/txn/{txn}` and the person approves or denies. Approving a new grant
   needs a fresh step-up (a sign-in counts for 5 minutes). Approve stores a grant of (person, client, resource) and a
   one-time code, and returns the redirect URL to the assistant's callback.
8. **Token.** The assistant exchanges the code with the PKCE verifier at `POST /oauth/token` and gets an opaque access
   token (1 hour) and a refresh token (30 days, rotated on every use).
9. **MCP call.** `mcpguard` validates the token for that one resource, loads the person (must be active and still in
   the token's account), asks the catalog whether the account (and, with a `core.PersonalCatalog`, the person) may
   use the resource now, and passes the request on.
   Your handler reads `mcpguard.AccessFrom(ctx)` and `mcpguard.PersonFrom(ctx)`.

[OAUTH.md](OAUTH.md) has every endpoint and rule.

## Trust boundaries

| Boundary | What crosses it | What protects it |
|---|---|---|
| Internet → edge → listener | All HTTP | TLS at the edge (Cloudflare or a reverse proxy). `httpsec.PeerGuard` drops `CF-Connecting-IP` and `X-Forwarded-For` from peers outside `Trusted`, so a client cannot choose its own address for rate limits and the audit. |
| Browser → JSON API | Session cookie, CSRF header | `__Host-` cookie, `Secure; HttpOnly; SameSite=Strict`. Every mutating call needs `Brand.CSRFHeader: 1`, a same-origin `Origin` and `Sec-Fetch-Site` when sent. Dangerous actions need a step-up (a passkey assertion less than 5 minutes old). |
| Assistant → MCP endpoint | Bearer access token | `mcpguard`: token bound to one resource, live grant, active person, resource available to the account. Per-address failure limit, per-account (or per-person) in-flight limit, 1 MiB body cap. |
| `mcpguard` → your MCP server | The request, filtered | `RequestHeaders` passes only `Content-Type`, `Accept`, `Mcp-Session-Id`, `Mcp-Protocol-Version`, `Last-Event-ID`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`. `ResponseHeaders` passes back only `Content-Type` and `Mcp-Session-Id`. The caller's identity comes from the context, never from a header. |
| Operator → admin socket | Admin commands | Unix socket `0600`, peer uid checked (own user or root). No passkey needed: the uid boundary is the protection. |
| Process → store | Records | Secrets, tokens, codes, session ids and invite tokens arrive and stay as sha256. |
| Process → `cloudflared` child | Tunnel credentials | Private empty `HOME`, minimal environment, no secret in arguments. |

[SECURITY.md](SECURITY.md) has the threat model.

## Storage model

All gatekeeper data goes through `store.Store`. Every sub-store is reached from it: `Accounts()`, `People()`,
`Passkeys()`, `Sessions()`, `Invites()`, `OAuth()`, `Audit()`.

| Entity (`core`) | What it is | Kept as | MongoDB collection | SQLite table |
|---|---|---|---|---|
| `Account` | One family or household. Application data is per account. | plain | `accounts` | `gk_accounts` |
| `Person` | Someone who signs in. Exactly one account. Role `owner` or `member`, maybe `Superadmin`, optional `AccessUntil` and `Permissions`. | plain | `people` | `gk_people` |
| `Passkey` | A WebAuthn credential (public key data). | plain | `passkeys` | `gk_passkeys` |
| `Session` | A browser session. | sha256 of the cookie value | `sessions` | `gk_sessions` |
| `Invite` | A one-time setup, owner or member link. | sha256 of the token | `invites` | `gk_invites` |
| `OAuthClient` | A registered assistant or native-app client. | secret as sha256 (none for public clients) | `oauth_clients` | `gk_oauth_clients` |
| `AuthCode` | A one-time authorization code (5 min). | sha256 | `oauth_codes` | `gk_oauth_codes` |
| `Grant` | A consent: one person let one client use one resource (180 days). | plain | `oauth_grants` | `gk_oauth_grants` |
| `Token` | An opaque access or refresh token, with its rotation family. | sha256 | `oauth_tokens` | `gk_oauth_tokens` |
| `AuditEntry` | One line of the audit log. Never holds secrets. | plain | `audit` | `gk_audit` |

Migrations are tracked in `schema_migrations` (MongoDB) and `gk_schema_migrations` (SQLite).

Rules every adapter follows (pinned by `store/storetest`):

- **Transactions in the context.** `Store.Tx(ctx, fn)` binds one transaction to the context passed to `fn`. Every
  store call with that context joins it. A `Tx` inside a `Tx` joins the outer one. Your own collections or tables
  join too: with `mongostore` the context carries the Mongo session, with `sqlitestore` use `st.Conn(ctx)`.
- **Cascades.** `AccountStore.Delete` removes the account with its people, passkeys, sessions, invites, grants, codes
  and tokens. `PersonStore.Delete` removes a person with their passkeys, sessions, grants and tokens, and the one-time
  links bound to them (device links, app connect grants, recovery links for or by them). Registered `store.Cascade`s
  run inside the same transaction, so the application deletes its own rows atomically. Audit entries stay.
- **Errors.** `core.ErrNotFound`, `ErrConflict`, `ErrExpired`, `ErrUsed`, wrapped with `%w`.
- **One-time use is atomic.** Consuming an invite or a code and rotating a refresh token: of two concurrent calls,
  one wins.
- **Retention.** MongoDB uses TTL indexes. SQLite has none, so `sqlitestore` implements `store.Purger`, and the hourly
  sweep of `auth` calls it. See [OPERATIONS.md](OPERATIONS.md#retention-and-cleanup).

## Browser sessions

- Sign-in or registration creates a `core.Session` and sets `Brand.SessionCookie` to 32 random bytes. Only the sha256
  is stored.
- A session ends 12 hours after its last request (`auth.IdleTimeout`) or 7 days after sign-in
  (`auth.AbsoluteTimeout`). `LastSeenAt` is written at most once a minute.
- Signing in counts as a step-up. A step-up is fresh for 5 minutes (`auth.StepUpWindow`). `RequireStepUp` answers
  403 `step_up_required` otherwise. The UI package then asks for the passkey and retries.
- `auth.Viewer` deletes a session whose person is gone, disabled or past `AccessUntil`, or whose account is gone.
- Deleting a passkey or "sign out on other devices" ends every other session of the person in one transaction.
- Passkey ceremonies (begin/finish) live in memory for 5 minutes and finish once.
- Middleware order on an API route: `RequireViewer` (CSRF checks for writes, then the session) → role check
  (`people.RequireOwner`, `people.RequireSuperadmin`) → `RequireStepUp` where needed.

### People and roles

- The first person is created by a **setup link**: the superadmin, owner of the first account.
- An **owner** invites **members** into their account. With `people.Options.CoOwners`, the superadmin can also invite
  **co-owners** into their own account.
- The **superadmin** manages accounts (counts only, never another account's data) and reads the system audit. With
  `people.Options.SingleAccount`, account creation and deletion are off.
- With `people.Options.Permissions`, a member can have an end date (`AccessUntil`) and application-defined permission
  ids. The gatekeeper stores and validates them; the application enforces them.
- With `people.Options.SelfDelete`, a person deletes their own account (`DELETE /api/me`): a member always, an owner
  while another owner remains, never the superadmin.

## Admin socket

`adminsock` gives the operator commands that run inside the application process:

- One `adminsock.Registry` holds commands by name. `auth` adds `setup-link` and `reset-access` when
  `auth.Options.Admin` is set. The application adds its own.
- `adminsock.New(...).Start` listens on a unix socket file (mode `0600`, directory `0700` when created). The server
  checks the peer's uid with `SO_PEERCRED` (Linux) or `LOCAL_PEERCRED` (macOS). Other platforms refuse every peer.
- `adminsock.CLI{...}.Run(...)` is the client side for the application's own command line (for example
  `notes admin setup-link`).
- The wire is HTTP/1.1 over the socket: `GET /v1/commands` and `POST /v1/run`, with streamed NDJSON output.
- Command arguments, input and output are never logged. `setup-link` and `reset-access` record the peer's pid,
  executable and up to three parent processes in the audit.

## Tunnel

`tunnel/cloudflare` is optional. It gives a home machine a public https URL without opening ports:

- `Connector.Connect` (or `Start`, in the background) runs `cloudflared tunnel login`, `tunnel create` and
  `tunnel route dns`, writes `config.yml` and `tunnel.json` (mode `0600`), and deletes the account certificate. No
  Cloudflare API token of the operator's is used.
- `Connector.Disconnect` runs `cloudflared tunnel login` again, deletes the hostname's CNAME to the tunnel through
  Cloudflare's API with the token inside that fresh account certificate (`cloudflared` cannot delete a DNS record),
  then `tunnel delete -f`, and removes the directory's files and the certificate. It first checks that the authorized
  zone holds the hostname, and deletes nothing when it does not (`ErrWrongZone`).
- `Supervisor` runs one `cloudflared` child and restarts it with a 1 s to 60 s backoff. **Named** mode runs the
  tunnel the connector made. **Quick** mode runs a `*.trycloudflare.com` quick tunnel: no account, but the hostname
  changes on every start, and SSE is not carried. Since every new hostname is a new WebAuthn RP ID, every quick
  tunnel host needs new passkeys.
- Behind a local `cloudflared`, use `core.ClientIPCloudflare` with `httpsec.LoopbackPeers()` as the trusted peers and
  listen on loopback only.

## In-memory state

These live only in process memory. A restart drops them.

| State | Effect of a restart |
|---|---|
| Authorize transactions (10 min) | Pending consents are lost; the person connects again. |
| Spent-code memo | A code replayed after a restart is refused but no longer revokes its tokens. |
| Passkey ceremonies (5 min) | A sign-in in progress must start again. |
| Rate-limit buckets | Reset. |
| CIMD fetch-failure memo, registration throttle | Reset. |

Nothing here is shared between processes. If you run several instances on one store, a consent can reach an
instance that does not hold its transaction (404), and each instance has its own rate limits. The library has no
support for sharing this state; both real deployments run one instance.
