# OAuth: flows, endpoints, tokens

Package `oauth` is an OAuth 2.1 authorization server built for MCP connectors. One issuer, `Site.PublicURL`, serves
every resource of the application, and every token is bound to one resource.

- [Endpoints](#endpoints)
- [Resources and scopes](#resources-and-scopes)
- [Clients](#clients)
- [Authorize](#authorize)
- [Consent](#consent)
- [Tokens](#tokens)
- [Revocation](#revocation)
- [Native apps](#native-apps)
- [Validating tokens on the resource](#validating-tokens-on-the-resource)
- [Rate limits](#rate-limits)
- [Audit](#audit)
- [Known limits](#known-limits)

Specs it follows: OAuth 2.1 drafts with PKCE (RFC 7636), authorization-server metadata (RFC 8414), protected-resource
metadata (RFC 9728), resource indicators (RFC 8707), dynamic client registration (RFC 7591), client ID metadata
documents, the `iss` authorization response parameter (RFC 9207), revocation (RFC 7009), and native apps (RFC 8252).

## Endpoints

| Method and path | Who calls it | What it does |
|---|---|---|
| `GET /.well-known/oauth-authorization-server` | MCP client | Authorization-server metadata. |
| `GET /.well-known/openid-configuration` | MCP client | The same document. |
| `GET /.well-known/oauth-protected-resource<MCP path>` | MCP client | Protected-resource metadata of one resource, e.g. `/.well-known/oauth-protected-resource/mcp`. Any other path under it is 404. |
| `POST /oauth/register` | MCP client | Dynamic client registration. |
| `GET /oauth/authorize` | Browser | Starts a transaction and redirects to the SPA's `/consent?txn=…`. |
| `POST /oauth/token` | MCP client | Code exchange and refresh. |
| `POST /oauth/revoke` | MCP client | Token revocation. |
| `GET /api/oauth/txn/{txn}` | SPA (session) | What the consent screen shows. |
| `POST /api/oauth/txn/{txn}/approve` | SPA (session) | Approve; answers `{"redirect_url": …}`. |
| `POST /api/oauth/txn/{txn}/deny` | SPA (session) | Deny; answers `{"redirect_url": …}` with `error=access_denied`. |

The authorization-server metadata, for issuer `https://notes.example.com`:

```json
{
  "issuer": "https://notes.example.com",
  "authorization_endpoint": "https://notes.example.com/oauth/authorize",
  "token_endpoint": "https://notes.example.com/oauth/token",
  "registration_endpoint": "https://notes.example.com/oauth/register",
  "revocation_endpoint": "https://notes.example.com/oauth/revoke",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
  "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
  "scopes_supported": ["mcp", "offline_access"],
  "client_id_metadata_document_supported": true,
  "authorization_response_iss_parameter_supported": true
}
```

The protected-resource metadata of a resource at `/mcp`:

```json
{
  "resource": "https://notes.example.com/mcp",
  "authorization_servers": ["https://notes.example.com"],
  "scopes_supported": ["mcp", "offline_access"],
  "bearer_methods_supported": ["header"]
}
```

It is served only while `Catalog.Resource` returns the resource.

## Resources and scopes

- A resource's RFC 8707 identifier is exactly `Site.PublicURL + Paths.Path(id)`: no trailing slash, nothing below
  it, no query. `oauth.ResourceURL` computes it.
- The authorize request names it with `resource`. Without `resource`, a single scope `mcp:<id>` may name it, and
  `<id>` must survive a round-trip through `Paths` (with `core.SingleResource`, only its own id passes).
- One resource per request. A `resource` that does not match is `invalid_target`; a scope naming another resource is
  refused.
- Unknown scopes are ignored. A grant's scope is `mcp`, plus `offline_access` when asked. Refresh tokens are issued
  either way.
- A resource id in a URL or scope must match `^[a-z][a-z0-9-]{1,30}$` before the catalog is asked.

## Clients

Only ChatGPT's and Claude's callbacks are accepted, plus the callbacks of native apps the application declared. The
callback host tells which assistant a client is.

| Assistant | Hosts | Callback paths |
|---|---|---|
| ChatGPT (`core.AssistantChatGPT`) | `chatgpt.com`, `chat.openai.com` | `/connector_platform_oauth_redirect`, `/connector/oauth/<id>` |
| Claude (`core.AssistantClaude`) | `claude.ai`, `claude.com` | `/api/mcp/auth_callback` |

Callbacks must be https, in canonical form, without port, user, query or fragment. A client has 1 to 10 callbacks,
all of one assistant. `Options.RefuseConnectorCallback` refuses `/connector/oauth/<id>` everywhere.

### Dynamic client registration

`POST /oauth/register` (JSON) is open, as the assistants need it. Fields read: `redirect_uris`,
`token_endpoint_auth_method` (`none`, `client_secret_post` or `client_secret_basic`), `client_name`, and
`software_id` (native apps only).

```json
{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none","client_name":"Claude"}
```

Answer (201):

```json
{"client_id":"cli_3yhiwcert33c5sle","client_id_issued_at":1795950442,"client_name":"Claude",
 "redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none",
 "grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"mcp offline_access"}
```

- A `client_secret` is issued only for the two secret methods, shown once, and stored as sha256.
- `client_name` loses control, format and separator characters and is cut to 64 characters.
- A DCR client that has no grant is deleted after an hour.
- A refused callback set is `invalid_redirect_uri`.

### Client ID metadata documents (CIMD)

A `client_id` may be an https URL on `chatgpt.com`, `claude.ai` or `claude.com`. Authorize fetches it with one GET:
5 s timeout, at most 64 KiB, no redirects, only a 200. The document's `client_id` must equal the URL, its callbacks
must pass the rules above, it must carry no `client_secret`, and its auth method must be `none` (or list `none` among
supported methods). Such a client is always public. Documents are cached for 24 hours; a failed fetch is not
retried for 5 minutes. The fixed host list keeps the fetch from reaching anything else.

## Authorize

`GET /oauth/authorize` with:

| Parameter | Rule |
|---|---|
| `response_type` | `code` |
| `client_id` | a DCR id or a CIMD URL |
| `redirect_uri` | exactly one of the client's (native apps: see below) |
| `code_challenge`, `code_challenge_method` | PKCE S256 only, 43-character challenge; no `plain`, no default |
| `state` | optional, at most 1024 bytes |
| `resource` | the resource URL (or a scope `mcp:<id>`) |
| `scope` | optional, at most 1024 bytes |

No parameter may repeat. Errors before the redirect URI is known to be good are an HTML page, never a redirect.
After that, errors go to the redirect URI with `error`, `error_description`, `state` and `iss`.

On success, the server:

1. keeps a transaction in memory for 10 minutes (at most 1000 in all, 20 per client address group, 100 per DCR
   client; the oldest is pushed out);
2. sets `Brand.TxnCookie` (`Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax`) and stores its sha256 in the
   transaction, unless `Options.TxnBindingOff`. Lax is deliberate: the navigation from the assistant is cross-site;
3. records `started_from` for the consent screen: `assistant` (the `Referer` is the client's assistant), `elsewhere`,
   `unknown`, or `app` (a native app's system browser);
4. answers `302 /consent?txn=txn_…`.

The authorize request carries no session (the session cookie is `SameSite=Strict`), so the person is checked at
consent.

## Consent

The SPA calls the consent API with the session cookie and the CSRF header. The UI package's `/consent` page does
this; a custom frontend has to do the same.

`GET /api/oauth/txn/{txn}` answers:

```json
{
  "assistant": "claude",
  "client_name": "Claude",
  "client_kind": "dcr",
  "redirect_host": "claude.ai",
  "started_from": "assistant",
  "resource": {"id": "notes", "name": "Notes", "description": "Your notebook",
               "tools": [{"name": "notes_list", "title": "List notes", "access": "read"}]},
  "account": {"id": "acc_…", "name": "…"},
  "already_granted": false
}
```

A native app's transaction also has `"app": {"id", "name"}` and, for a scheme callback, `"scheme"`.

A tool whose `core.ToolInfo.Group` is set has `"group"`: the section the screen lists it under (a bundle's service).
When the catalog is a `core.PersonalResources`, `resource` is its `ResourceFor` the viewer, asked after the checks
below; an error there is 404 (`core.ErrNotFound`) or 500.

Checks, in order (a refusal consumes nothing):

| Check | Refusal |
|---|---|
| CSRF (writes), session | 403 `forbidden`, 401 `no_session` |
| The person is active (not disabled, not past `AccessUntil`) | 401 `no_session` |
| The transaction exists | 404 `not_found` |
| The binding cookie matches | 403 `other_browser` (logged as a warning: phishing looks like this) |
| The resource can be connected | 404 |
| The account may use it (`Catalog.Available`) | 403 `forbidden` |
| The person may use it (`AllowedFor`, only when `Catalog` is a `core.PersonalCatalog`) | 403 `forbidden`, the same bytes as the row above |
| A new grant has a fresh step-up (unless `ConsentStepUpOff`) | 403 `step_up_required`; the transaction stays for the retry |

**Approve** reuses the person's active grant of (client, resource) while it is younger than 180 days, or creates one,
and stores a one-time code (5 minutes), in one store transaction. It answers
`{"redirect_url": "<callback>?code=…&state=…&iss=…"}`. **Deny** answers a redirect with `error=access_denied`. Of
two calls for one transaction, one wins.

## Tokens

`POST /oauth/token`, form-encoded, at most 16 KiB. Parameters in the URL query are ignored, and none may repeat.

Client authentication: HTTP Basic, or `client_id` and `client_secret` in the form, or `client_id` alone for a public
client. One method per request. A failure is 401 `invalid_client`.

### Code exchange

```
grant_type=authorization_code&code=…&redirect_uri=…&code_verifier=…&client_id=…[&resource=…]
```

In one store transaction: consume the code, check it is the client's, the same `redirect_uri`, the PKCE verifier
(43 to 128 unreserved characters), the `resource` when sent, a live grant younger than 180 days, an active person
in the grant's account, and, with a `core.PersonalCatalog`, that its `AllowedFor` lets the person use the grant's
resource. A failed check rolls back, so a wrong try does not burn the code. A code that comes back after a successful
exchange revokes the tokens of that exchange.

```json
{"access_token":"…","token_type":"Bearer","expires_in":3600,"refresh_token":"…","scope":"mcp offline_access"}
```

### Refresh

```
grant_type=refresh_token&refresh_token=…&client_id=…
```

- Rotation: a new access and refresh token in the same family. The old access token lives out its hour.
- **Reuse detection:** a spent refresh token that comes back revokes its whole family and is audited as
  `oauth.refresh.reuse`.
- **Refresh grace (since v0.3, every client):** the same spent token from the same client within 60 seconds of its
  rotation, while the tokens it was rotated into are untouched, gets those same tokens again. A lost answer or a
  double refresh no longer kills the connection. The tokens a refresh issues are HMAC-SHA256 of the spent refresh
  token, so they can be re-derived without being stored in plain form.
- After 180 days, the first refresh revokes the grant (`reason: expired`). Refreshing never extends a grant.
- The person is read again on every refresh. A disabled person or one past their term gets `invalid_grant` and
  nothing is revoked, so extending the term restores the connection.
- **The person check (v0.9.0):** with a `core.PersonalCatalog`, every code exchange and refresh asks its
  `AllowedFor(person, resource)` right after the person check, inside the store transaction. No is `invalid_grant`,
  as for a person who is not active: nothing is spent, revoked or audited, so the connection works again once the
  person is let in. On a refresh it comes after reuse detection (a stolen token is still caught) and before the
  refresh grace (a replay of a person kept out is refused too). A failure of `AllowedFor` is `server_error`, and the
  code or refresh token stays for the retry. The token endpoint asks only `AllowedFor`, not `Available`: a resource
  switched off for a whole account keeps its connections, and `mcpguard` refuses its calls meanwhile.

### Lifetimes

| Token | Life | Stored as |
|---|---|---|
| Authorization code | 5 min, once | sha256 |
| Access token | 1 h, or until the person's `AccessUntil` if earlier (`expires_in` says so) | sha256 |
| Refresh token | 30 days, once (60 s grace) | sha256 |
| Grant | 180 days from consent | plain record |

Tokens, codes and secrets are 32 random bytes in base64url (43 characters), opaque. There are no JWTs. The token and
revoke endpoints bound their store work to 7 s and their follow-up writes to 2 s more.

## Revocation

| Way | Effect |
|---|---|
| `POST /oauth/revoke` (RFC 7009) | An access token alone, or a refresh token with its family. Unknown and other clients' tokens get the same empty 200. |
| `DELETE /api/account/connections/{grant_id}` (package `people`) | Revokes the grant and every token of it. A member revokes their own; an owner any member's. |
| `(*oauth.Server).RevokeGrant(ctx, id, actor, ip)` | The same from Go; audited as `oauth.grant.revoke`. |
| Removing a member (`people`) | Deletes the person with their passkeys, sessions and grants. |
| `reset-access` (admin socket) | Revokes the superadmin's grants among everything else. |
| `store.OAuthStore.RevokeGrantsByResource` | Every grant of a resource, for a resource you removed. |
| An access term ending | Does not revoke: tokens stop working and come back when the term is extended. |

## Native apps

Since v0.3 (loopback) and v0.4 (private-use schemes), an application can let its own programs connect the way the
assistants do. Declare them in `oauth.Options.NativeApps` (see [EMBEDDING.md](EMBEDDING.md#optional-native-apps)).
Without a declared app, nothing changes.

### Registration

The app registers by DCR, never CIMD, as a public client:

```json
{
  "redirect_uris": ["http://127.0.0.1/oauth/callback"],
  "software_id": "desk",
  "token_endpoint_auth_method": "none",
  "client_name": "Laptop"
}
```

- `redirect_uris`: 1 to 10 of exactly `http://127.0.0.1/oauth/callback` and `http://[::1]/oauth/callback` (no port,
  no other path, never `localhost`, never https), and, with `NativeApp.Schemes`, `<scheme>:/oauth/callback` for the
  app's own schemes (one slash, no authority, no query or fragment, lowercase). Never next to an assistant's
  callback.
- `software_id`: the declared `NativeApp.ID` (`invalid_client_metadata` otherwise).
- `token_endpoint_auth_method`: `none` or absent.
- `client_name`: shown in the consent's App row, for example the computer's name. Empty means the app's `Name`.

The answer carries `software_id`. The client's assistant is `app:<ID>` (`oauth.AppAssistantPrefix` + ID).

### Authorize and token

- Loopback: `redirect_uri` is `http://127.0.0.1:<port>/oauth/callback` (or `[::1]`). Any port, or one of
  `NativeApp.Ports` when declared. Host, scheme and path must match exactly.
- Scheme: `redirect_uri` is `<scheme>:/oauth/callback`, matched exactly, only while the scheme is still declared.
- PKCE S256 as for everyone. The code exchange uses the same `redirect_uri`. Tokens and refresh are as above.
- Removing an app from `NativeApps` stops new authorizations of its clients. Existing grants stay until revoked.

### Consent

- The screen names the app: "<Name> on your computer" (loopback) or "<Name> on your device" (scheme), with the
  client's own name in the App row and where the answer goes next to Allow ("Returns to 127.0.0.1:8742 on this
  computer", or "Returns to the <Name> app on this device").
- `started_from` is `app` (no warning) only when the authorize request has `Sec-Fetch-Site: none` and no `Referer`,
  which is what a system browser opened by the app sends. A link from a web page or a redirect shows the red
  warning.

### Why this is safe enough, and what it is not

`software_id` is a claim, not proof: any program can register as a declared app. What keeps it safe is where the
code goes (a loopback address of the person's own machine, or an app installed on their device), PKCE, and the
consent screen. Residual risks:

- A link opened from a messenger also arrives with `Sec-Fetch-Site: none` and reads as `app`. Without `Ports`, a
  program on the computer listening on the port the link names gets the code if the person approves. Declare
  `Ports` for an app with a fixed port.
- A private-use scheme is not owned: another installed app may claim it (RFC 8252 §8.6). PKCE protects a request the
  real app started. For a phished link, the code goes to whatever app handles the scheme on the victim's device.

## Validating tokens on the resource

`(*oauth.Server).ValidateAccess(ctx, token, resourceID)` implements `core.TokenValidator`. `mcpguard` calls it on
every MCP request. It accepts only a live access token of a live grant for that exact resource, records the grant's
last use at most once a minute, and returns `core.AccessInfo`. A known token that has ended is both
`core.ErrInvalidToken` and `core.ErrExpired`, so the guard does not count it against the client's address. A store
failure is returned as itself, and the guard answers 500 instead of sending the assistant to sign in again.

`ValidateAccess` does not read the person. `mcpguard` does, on every call.

## Rate limits

In-memory token buckets per client address group (an IPv4 address or an IPv6 /64), with the address from
`core.ClientIP` under `Site.ClientIP`:

| Endpoint | Per address group | All addresses |
|---|---|---|
| `POST /oauth/register` | 20 / min | 60 / min |
| `POST /oauth/token` | 20 / min | none |
| `POST /oauth/revoke` | 20 / min | none |
| `GET /oauth/authorize` | 20 / min | none |
| CIMD fetches | 5 / min | none |

A refusal is 429 with `Retry-After`. The token endpoint has no global bucket on purpose: a few addresses must not be
able to stop every connection's refreshes.

## Audit

| Action | Target | Detail |
|---|---|---|
| `oauth.client.register` | client id or CIMD URL | `kind`, `assistant`, `auth_method` |
| `oauth.grant.create` | grant | `module` (the resource id), `assistant`, `client` |
| `oauth.grant.revoke` | grant | `module`, `reason` (`expired` when it outlived 180 days) |
| `oauth.refresh.reuse` | grant | `module`, `assistant` |

The resource's detail key is `module` for compatibility. No audit entry or log line holds a secret, code, token,
verifier, binding value or state.

## Known limits

- Transactions, the spent-code memo, the fetch-failure memo and the registration throttle are in memory. A restart
  drops pending consents and forgets spent codes.
- Consent phishing with an authorize link (the victim's own browser starts it) is met by the `started_from` warning
  and the step-up for a new grant. A victim who is not signed in signs in with a passkey, which counts as the
  step-up, so the warning is the defence there.
- `started_from` is a signal, not a check. An assistant's own app that opens the system browser can read as
  `elsewhere`.
- The refresh grace trades reuse detection for 60 s after each rotation. Watch `oauth.refresh.reuse` and the grace's
  info log line.
- A transient failure of an assistant's CIMD document blocks that client for 5 minutes.
- A large botnet (about a thousand address groups) can push a real pending transaction out within seconds. Stopping
  that is the edge's job.
- CIMD document paths are not pinned per host, only the hosts.
