# Security

What MCP Gatekeeper defends against, what it keeps secret and how, and what the embedding application must do
itself. OAuth details are in [OAUTH.md](OAUTH.md).

- [Threat model](#threat-model)
- [Secrets and what is stored hashed](#secrets-and-what-is-stored-hashed)
- [Browser security](#browser-security)
- [The MCP door](#the-mcp-door)
- [Client addresses and rate limits](#client-addresses-and-rate-limits)
- [The admin socket](#the-admin-socket)
- [Logs and audit](#logs-and-audit)
- [Files and processes](#files-and-processes)
- [Your responsibilities](#your-responsibilities)

## Threat model

Assets: the people's passkeys and sessions, the assistants' tokens, and the application data behind each MCP
endpoint, which belongs to one account (a family or a household).

| Attacker | Can | Is stopped by |
|---|---|---|
| Anyone on the internet | Call every public endpoint, register DCR clients, send junk tokens. | Callbacks limited to ChatGPT, Claude and declared native apps, so a code only goes there. PKCE S256 everywhere. Rate limits per address group. Idle DCR clients deleted after an hour. 256-bit opaque tokens. |
| A phisher with an authorize link | Make a victim open the consent screen for the phisher's client. | The consent binding cookie (the transaction answers only in the browser that started it). The `started_from` warning. A fresh step-up for a new grant. The code still only goes to an assistant's callback. |
| A cross-site page in the victim's browser | Send requests with the victim's cookies. | `SameSite=Strict` session cookie. The CSRF header on every write. `Origin` and `Sec-Fetch-Site` checks. |
| Someone who steals an access token | Call one resource. | The token works for one resource and at most one hour, and dies with the grant, the person's removal, disabling or term. |
| Someone who steals a refresh token | Rotate it. | Reuse detection revokes the whole family when the real client refreshes too (after the 60 s grace). |
| Someone who reads the database | Read every row. | Session ids (cookie values and native clients' session tokens), invite tokens (device and recovery links too), codes, tokens and client secrets are stored as sha256 only. Passkeys are public keys. |
| A member of an account | Use the API with their own session. | The account always comes from the session. Owner-only and superadmin-only routes. Step-up for dangerous actions. |
| A member the account keeps a resource from (v0.9.0) | Connect it, exchange an old code, refresh an old token, call it with a live access token. | A `core.PersonalCatalog`'s `AllowedFor`, asked at the consent, the token endpoint and every MCP call; the answers are those of a resource that is off for the account. |
| The superadmin | Manage accounts. | Counts only: the superadmin never sees another account's members, connections or audit. With recovery links on (opt-in, v0.5.0) two things change: the superadmin sees the names of the other accounts' owners, and can become an owner of another account through a recovery link, and through it reach its members (each hop a step-up, audited in that account). |
| A client that lies about its address | Spoof `CF-Connecting-IP` or `X-Forwarded-For`. | `httpsec.PeerGuard` deletes those headers from any peer outside `Trusted`. |
| An MCP server behind the guard | Send headers back to the assistant. | Only `Content-Type` and `Mcp-Session-Id` pass back. Every answer gets `nosniff`, a sandbox CSP and `no-store`. |
| Another local user on the host | Reach the admin socket. | Socket mode `0600` and a peer uid check. |
| A program running as the same user (desktop) | Reach the admin socket, listen on loopback ports. | Not prevented: same uid is the operator. The audit names the peer process. `NativeApp.Ports` narrows loopback interception. |

The native clients of v0.5.0 (all opt-in; the full rows are in [NATIVE.md](NATIVE.md#threats)):

| Attacker | Can | Is stopped by |
|---|---|---|
| Malware or a leaked backup with an app's session token | Act as the person for at most 12 h idle, 7 days in all. | No new step-up without the passkey, so no new passkey, device link, recovery or removal once the sign-in is 5 minutes old (a fresh sign-in counts as a step-up for 5 minutes). "Where you are signed in", "sign out on other devices" and deleting the app's passkey end it, and the latter two withdraw the person's pending device links. A request in flight when it ends writes nothing. The token is stored hashed apart from cookie values, so it never works as a cookie. |
| A script on the server's own origin (XSS) | Ask for the native header transport to carry a session token away. | Refused on any request with a browser's headers (`Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`): a browser's session is always the `HttpOnly` cookie. |
| A client that claims to be the app | Have its passkey named and marked as the app's (any authenticator can report the app's AAGUID under "none" attestation) and its session labelled after the app (any client can send the app's User-Agent). | The AAGUID and the User-Agent are hints, not proof; the User-Agent's model and system are restricted to letters, digits, space and `.,_-`. The person judges the passkey and session rows by their dates. |
| Someone holding a session token at the MCP door, or an access token at the account API | Use it on the other side. | Two schemes (`Bearer`, `Session`), two stores; each side reads only its own scheme. |
| Another app that registers the same custom URL scheme | Receive the app's links. | A custom-scheme link never carries a token: only the server's address and a kind hint. |
| A hostile app on the person's phone (app connect) | Open the hub's page itself, get the person's approval and exchange the code for a device link. | With `auth.Options.AppAttest` (iPhone) or `auth.Options.AndroidAttest` (Android, since v0.11.0) the exchange needs an attestation, over the hub, the code and the verifier, by a genuine copy of an allowed app: Apple's App Attest, or an Android Key Attestation chain from the phone's TEE or StrongBox naming an allowed package and signing certificate, on a locked phone with a verified system. Both are verified offline against roots built into the code. Not stopped: a compromised phone, and on Android a leaked attestation key unless the application supplies Google's revocation list ([NATIVE.md](NATIVE.md#residual-risk-an-installed-app-any-scheme-no-link-needed)). |
| Whoever sees a device link or a QR code | Redeem it first and add their passkey to the person. | Single use, 24 h, withdrawable, at most 5 pending (also under concurrency); making one takes a step-up; audited. |
| Whoever gets a recovery link | Become the person (their family, connections and services), and connect assistants of their own as the person. | Only along the chain (an owner: members and co-owners of their account; the superadmin: owners), opt-in, step-up, single use, 24 h, one live link per person, re-checked with today's roles at redemption; while it is pending, the person sees it on their own `GET /api/me`; audited in the account. A later recovery ends the impostor's keys and sessions but **not** the AI connections they made, since a recovery keeps connections: the notice after a recovery lists the person's connections with their dates, so the person ends the ones they do not know. The superadmin is never recovered by a link. |
| The holder of an old passkey or session, during a recovery | Keep a device link, passkey, recovery link or invite written right after the wipe. | Every write that hands out access checks the session again inside its transaction, with a write that conflicts on MongoDB too. |
| An owner, or the superadmin, who recovers someone to act as them | Read that person's personal services. | Accepted by design when recovery is turned on; the person is signed out everywhere at once and, while the link is pending, sees it on their own `GET /api/me`; the "access restored" notice goes to whoever redeems the link, so in this case the person learns of it from their keys that stopped working and from the account's audit, which names the issuer. |
| A session thief ending the real person's sessions | Sign them out. | Ending another session takes a step-up. |
| A session thief deleting the real person's account (with `SelfDelete`) | Remove them from the account, with their passkeys and connections. | A step-up and the person's own name; the last owner and the superadmin cannot; audited in the account (`account.member.leave`). The account's owner can invite them back; their data in the application stays with the account. |
| Whoever reads a demo's review notes | Join the demo as its seeded person (operator links), with that person's full role in the application (for a superadmin: everything the application lets its superadmin do on that host). | Opt-in, socket only; the tokens never reach a log or the audit. The demo server must hold nothing else: its own host or container runtime and user, nothing deployable beyond the example, no credentials beyond its own, tokens rotated after each review ([NATIVE.md](NATIVE.md#operator-links-a-demo-server)). |

Out of scope: a compromised host or application binary, TLS (terminate it at the edge), denial of service at network
scale (the edge's job), and enforcing application permissions (the application's job).

## Secrets and what is stored hashed

| Secret | Created by | Lives where | Stored as | Unlocks |
|---|---|---|---|---|
| Session cookie value | `auth` sign-in | Browser, `__Host-` cookie | sha256 | The person's session (12 h idle, 7 days max) |
| Native session token (v0.5.0) | `auth` sign-in with `session_transport: "header"` | The app's Keychain | sha256 of `"app"`, a zero byte and the token | The person's session, only in the `Authorization: Session` header |
| Setup link token | `setup-link`, `IssueSetupLink` | URL fragment `#t=…` | sha256 | Registering the superadmin's passkey, once, 15 min |
| Invite token | owner or superadmin | URL fragment `#t=…` | sha256 | Joining an account, once, 24 h |
| Client secret (DCR, secret methods only) | `oauth` | The assistant | sha256 | The token and revoke endpoints as that client |
| Authorization code | approve | Redirect to the callback | sha256 | One exchange, 5 min, with the PKCE verifier |
| Access token | token endpoint | The assistant | sha256 | One resource, 1 h |
| Refresh token | token endpoint | The assistant | sha256 | One rotation, 30 days |
| Consent binding cookie | authorize | Browser, `__Host-` cookie, `HttpOnly` | sha256, in memory | Nothing alone; compared at consent |
| Transaction id `txn_…` | authorize | `/consent?txn=…` URL, memory | memory only | Showing and answering one consent, 10 min |
| MongoDB URI | application | application config | not stored | The database. Never logged; stripped from driver errors. |
| Cloudflare tunnel credentials | `tunnel/cloudflare` | `credentials.json` in the tunnel directory, `0600` | file | Running that tunnel |

- Random values are 32 bytes in base64url. IDs (`acc_…`, `per_…`, `grt_…`, `cli_…`, `txn_…`) carry 80 random bits.
- Secrets, the binding value and the PKCE challenge are compared in constant time.
- Setup and invite links carry the token in the fragment, so neither proxy logs nor `Referer` headers hold it. They
  are printed to the operator or returned to the asker once, never logged.
- Passkeys: WebAuthn discoverable credentials with user verification required and no attestation. One origin (the
  public URL) and the RP ID from `core.Site`. A signature counter that goes backwards is refused.

## Browser security

- **Cookies:** `__Host-` prefix, `Secure`, `HttpOnly`, `Path=/`. The session cookie is `SameSite=Strict`. The consent
  binding cookie is `SameSite=Lax` (it must survive the cross-site navigation from the assistant) and authenticates
  nothing on its own.
- **CSRF:** every mutating `/api` call needs `Brand.CSRFHeader: 1`, plus `Origin` equal to the public URL and
  `Sec-Fetch-Site: same-origin` when the browser sends them. `RequireViewer` applies this to every session-protected
  write.
- **Step-up:** dangerous actions need a passkey assertion less than 5 minutes old: adding or deleting a passkey,
  signing out other devices, creating an invite, removing a member, deleting an account, deleting your own account
  (with `people.Options.SelfDelete`, which also takes the person's name as confirmation), widening a member's access,
  approving a new OAuth grant (unless `ConsentStepUpOff`).
- **Pages:** `webui` sends the application's CSP on every SPA answer (`httpsec.DefaultCSP` allows no inline script or
  style), HSTS for a year (without `includeSubDomains`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `nosniff`, and `Cross-Origin-Opener-Policy: same-origin` except on the `NoOpener` routes (`/consent`). The OAuth
  error pages send `default-src 'none'` with their one style allowed by hash, `frame-ancestors 'none'`, and the same
  other headers. They echo nothing from the request.
- **Names:** `auth.NormalizeName` limits names to 1 to 40 characters without control characters, separators,
  bidirectional controls, quotes, backslashes or backticks. Names reach assistants' answers, where a line break could
  pass for an instruction. A name also needs at least one visible character: a name of zero-width spaces, joiners,
  word joiners, bidirectional marks, other format characters, spaces, Hangul fillers, variation selectors, tag
  characters or bare combining marks would be drawn as an empty string, by the modules and the apps. The one rule
  covers every name a person or an application can set (see [EMBEDDING.md](EMBEDDING.md#names)).

## The MCP door

For each request `mcpguard` checks, in order: the path maps to a resource, a bearer token is present, the token is a
live access token for exactly that resource, the person exists, is active and is still in the token's account, the
account may use the resource now, and, when the catalog is a `core.PersonalCatalog`, the person may use it too.

- **The person check (v0.9.0).** An application whose account can keep a resource from some of its people (a
  multi-module hub whose owner picks who uses a module) implements `core.PersonalCatalog`. The gatekeeper asks its
  `AllowedFor(person, resource)` at three doors: the consent view and its answer (403 `forbidden`), the code exchange
  and every refresh (`invalid_grant`, inside the store transaction and before the refresh grace, so a replay is
  refused too), and every call through `mcpguard` (403 `forbidden`). A person kept out gets the same answer, byte for
  byte, as for a resource that is off for the whole account: nothing tells them it is on for the others. Nothing is
  spent, revoked or audited at the token endpoint, so letting the person in again restores a connection; revoking it
  for good is the application's (`RevokeGrant`). A failure of `AllowedFor` is the door's internal error, never a pass.
  A catalog without the interface is never asked, and every person of an account may use what the account may.

- Use `MiddlewareFor(id)` so the token is checked against the resource your router actually serves. Plain
  `Middleware` derives it from the raw `r.URL.Path`; a router that cleans `/mcp/a/../b` into `/mcp/b` would forward a
  token for `a` to `b`.
- Request headers to your server are allowlisted (`Content-Type`, `Accept`, `Mcp-Session-Id`, `Mcp-Protocol-Version`,
  `Last-Event-ID`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`). `Authorization`, cookies, `Forwarded`, `X-Forwarded-*`,
  `CF-Connecting-IP`, `Origin` and `User-Agent` stay behind when you use `RequestHeaders`.
- Body: at most 1 MiB, and it must arrive within 30 s (a slow body would hold an in-flight place).
- In-flight: 16 calls per account (or per person) per resource by default, open event streams included.
- `Mcp-Session-Id` is passed through unchanged. If one MCP server serves several people, bind session ids to the
  grant yourself, or one person could replay another's session id.

## Client addresses and rate limits

All per-address limits key on `core.ClientIP` under `Site.ClientIP`, grouped as an IPv4 address or an IPv6 /64.

- Header modes (`ClientIPCloudflare`, `ClientIPForwarded`) are only safe with `PeerGuard` trusting just the connector
  or proxy. Without it, any client names its own address.
- A request in a header mode that arrives without the header falls back to the TCP peer. Behind a local connector
  that peer is the connector itself, so every such client shares one bucket. Listen on loopback only.
- Valid tokens are never rate-limited at the MCP door: the assistants call from shared egress addresses.
- Limits: sign-in 30 begins and 10 failed finishes per address a minute; registration and invite lookups 20 per
  address a minute; OAuth endpoints as in [OAUTH.md](OAUTH.md#rate-limits); bad MCP credentials 30 per address a
  minute.

## The admin socket

Whoever reaches the socket is the server operator: commands need no passkey, session or step-up.

- The socket file is `0600`, and the server checks the peer's uid (own user or root). On platforms other than Linux
  and macOS it refuses everyone.
- In a container or under a dedicated service user, the uid boundary is the server alone.
- On a desktop where the application runs as the logged-in user, every program of that user gets in. Such a program
  could also replace the binary or read the data directory, so no socket check would close that. The server leaves a
  trace instead: the log line of every command, and for `setup-link` and `reset-access` the audit entry, name the
  peer's pid, executable and up to three parent processes. `auth.Options.OnAccessReset` lets the application alert
  the owner.
- `setup-link` works only while no enabled superadmin has a usable passkey. A new setup link revokes older ones.
- `reset-access` wipes the superadmin's passkeys and sessions, revokes their OAuth grants and open invites, runs the
  application's `ResetSteps`, and prints a new setup link. Use it after a lost or compromised device.

## Logs and audit

- The request log has method, route pattern, status, size, duration and client address. Never the raw path, the
  query string, a header (no `Authorization`, no cookies) or a body.
- No token, cookie, link, challenge, credential, code, verifier, binding value or state reaches a log line or an
  audit entry. The packages' tests check whole flows for this.
- A failed passkey ceremony logs only the name of the check that failed. Failed sign-ins are coalesced into one system
  audit entry per address group a minute.
- Admin command arguments, input and output are never logged.
- Audit entries record actor, account, action, target, ids and the client address. Never secrets or application
  data. They outlive deleted accounts and people (400 days).

## Files and processes

- `sqlitestore`: the database file and its `-wal` and `-shm` are `0600`, the directory `0700`. `Open` tightens looser
  modes only in a directory that is the database's own, and otherwise refuses.
- `adminsock`: the socket directory is made `0700` when missing. A live socket is never replaced; a path that is not
  a socket is never removed.
- `tunnel/cloudflare`: `cloudflared` runs with an exact, minimal environment and a private empty `HOME`, never with a
  secret in its arguments. The account certificate lives only in a temporary `HOME` and is deleted when the connect
  or disconnect ends. A disconnect reads the token inside it once, sends it only to Cloudflare's API in an
  `Authorization` header (to delete the hostname's CNAME), and never writes it to the output, an error or a log.
  `config.yml`, `tunnel.json` and the credentials are written `0600`. A quick tunnel's host is read only from the
  child's own output, so another local process on the metrics port cannot redirect it.

## Your responsibilities

The gatekeeper cannot do these for you:

1. **Terminate TLS** at the edge and serve the public URL over https.
2. **Pick the client address mode** that matches your deployment, and set `httpsec.Options.Trusted` to only the
   connector's or proxy's network. Bind to loopback behind a local connector.
3. **Choose a stable RP ID** before the first passkey. A parent domain lets every origin under it ask for the
   passkeys.
4. **Mount MCP handlers with `MiddlewareFor`**, or route on the exact uncleaned path.
5. **Enforce permissions** in your MCP handler (`mcpguard.PersonFrom(ctx).Permissions`). The gatekeeper only stores
   and validates them.
6. **Take identity from the context** (`AccessFrom`, `PersonFrom`), never from a header the client sent.
7. **Bind `Mcp-Session-Id` to the grant** if one MCP server serves several people.
8. **Admit every door** into a resource through `Admit` or `AdmitAccess`, and send refusals of other credential doors
   through `Refuse`, so limits are shared.
9. **Keep application data per account**, and delete it with a `store.Cascade` and a `people.Eraser`.
10. **Protect the data directory and the admin socket** with the right user. On a desktop, alert the owner from
    `OnAccessReset`.
11. **Keep `Brand` constants** printable ASCII, without `"` or `\` in `ResourceNoun` and `AppNoun` (they go into OAuth
    error descriptions unvalidated).
12. **Keep `Authorization` out of your proxy's logs** once native sessions are on: it carries a session token. The
    gatekeeper's request log has no headers or bodies.
13. **Hand recovery links over in person** or over a channel you trust, and turn recovery on
    (`auth.Options.Recovery` with `people.Options.Recovery`) only if you accept that the superadmin then sees the
    names of every account's owners and can become an owner of another account, and through it reach any of its
    members.
14. **Call `(*auth.Auth).StillSignedIn`** first inside the transaction of any write of your own that hands out access
    (a key, a link, a token), so a session that a recovery ended while the request ran writes nothing.
15. **Keep a demo server bare** if you issue operator links for it: whoever holds a token gets the person's full role.
16. **Supply Google's attestation status list** if you turn on Android Key Attestation (`auth.Options.AndroidAttest`):
    the gatekeeper fetches nothing, and without `Revoked` a chain signed with a leaked, revoked attestation key passes.
    Fetch `https://android.googleapis.com/attestation/status` (or have the operator provide the file), parse it with
    `auth.ParseAndroidStatusList` and refresh it as its `Cache-Control` says
    ([NATIVE.md](NATIVE.md#android-key-attestation)). And list the **app signing key's** certificate digest (Play App
    Signing), not only the upload key's.
