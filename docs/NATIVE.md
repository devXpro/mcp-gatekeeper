# Native clients, device links, recovery links and sessions

**Status: the design of v0.5.0.** Until v0.5.0 is released, nothing in this document exists in the code. It is the
contract that the backend, the UI package, an embedding application and a native app are built against, so every
endpoint here is given with its method, path, JSON, status and error codes.

The example application is a multi-module hub ("Family Hub") with an iPhone app ("AI Family Hub"), served at
`https://hub.example.org`. Its brand is `Product: "Family Hub"`, `SessionCookie: "__Host-fh_session"`,
`CSRFHeader: "X-Family-Hub"`. People: Alice (owner, superadmin), Bella (member), Carlos (owner of another account),
Dana (co-owner). Nothing in the gatekeeper's code names the application, the app or a platform: every name below
comes from the embedding application's options.

- [What is new](#what-is-new)
- [Conventions](#conventions)
- [Native session transport](#native-session-transport)
- [Sessions: where you are signed in](#sessions-where-you-are-signed-in)
- [One-time links](#one-time-links)
- [Device links](#device-links)
- [Recovery links](#recovery-links)
- [The app authenticator](#the-app-authenticator)
- [Discovery](#discovery)
- [Links, QR codes and app links](#links-qr-codes-and-app-links)
- [Operator links (a demo server)](#operator-links-a-demo-server)
- [Stored data and migrations](#stored-data-and-migrations)
- [Errors](#errors)
- [Threats](#threats)
- [Versioning and upgrade notes](#versioning-and-upgrade-notes)
- [Decisions on the open points](#decisions-on-the-open-points)

## What is new

| Feature | What it does | Switched on by | Default |
|---|---|---|---|
| Native session transport | A native client gets the session token in JSON and sends it as `Authorization: Session <token>`, without cookies | `auth.Options.NativeSessions` | off |
| Sessions list | A person lists their own sessions (browser or app) and ends any of them | always (additive routes) | on |
| Device links | A signed-in person makes a one-time link that adds a passkey to themselves on another device | `auth.Options.DeviceLinks` | off |
| Recovery links | An owner or the superadmin makes a one-time link that replaces another person's passkeys | `people.Options.Recovery` | off |
| Recovery notice | The recovered person is told once who restored their access and when | always (shown only after a recovery) | on |
| App names | A passkey with a known AAGUID, and a session with a known native User-Agent, are named after the app | `auth.Options.Apps` | none |
| Extra WebAuthn origins | Origins accepted besides the public URL (a contingency for native platform APIs) | `auth.Options.ExtraOrigins` | none |
| Operator links | The admin socket issues a device link with a token the operator supplies (a demo server for app review) | `auth.Options.OperatorLinks` | off |
| Discovery fields | The gatekeeper's part of an application's discovery document | `(*auth.Auth).Discovery()` | a helper, serves nothing |

With every option off, every existing answer is v0.4.3's, byte for byte, and the browser's cookie path never changes.

What a native app does **not** use: the OAuth native-app redirects of [OAUTH.md](OAUTH.md#native-apps). Those give an
app an access token for one MCP endpoint, like an assistant. This document is about the account API, the one the admin
UI uses, which is session-based.

**Changes to what other work assumed:**

- A custom-scheme app link never carries a token: only the server's address and a hint of the link's kind
  ([why](#custom-scheme-hijacking)). An app's link parser reads no `t` from it.
- Invites, device links and recovery links all use the same web path, `/join#t=<token>`. The page and the app learn the
  kind from `POST /api/auth/token`, as they do for invites today. The AASA `applinks` component is `/join` only.

## Conventions

- JSON both ways, UTF-8, `Content-Type: application/json`. Requests with a body send `application/json`; an empty
  body is the same as `{}`. Unknown request fields are ignored.
- Times are RFC 3339 in UTC with milliseconds: `"2026-12-08T16:40:00.000Z"`. A missing time is `null`.
- Ids: `per_` people, `acc_` accounts, `pk_` passkeys, `inv_` one-time links, `ses_` sessions, each followed by 16
  characters of `[a-z2-7]`.
- Tokens (session tokens and link tokens) are 32 random bytes in base64url without padding: 43 characters of
  `[A-Za-z0-9_-]`. Only their sha256 is stored.
- Errors are the JSON error form `{"error":"<code>","message":"<English text>"}` with `Cache-Control: no-store`
  ([Errors](#errors)). Every answer of `auth` also has `Cache-Control: no-store`.
- "Session" means a session of either kind. "Step-up" means a passkey assertion less than 5 minutes old in that
  session (`auth.StepUpWindow`).
- Every mutating request sends the CSRF header `<Brand.CSRFHeader>: 1`, from a browser or from a native app
  ([CSRF rules](#csrf-and-same-origin-rules)).

## Native session transport

### The scheme

A native client authenticates with

```http
Authorization: Session <token>
```

- The scheme name is `Session`, compared case-insensitively. One space, then exactly the 43-character token. Nothing
  else on the line.
- The token comes from `login/finish` or `register/finish` with `"session_transport": "header"`, and is replaced by
  the answers that rotate a session ([below](#rotations-answer-the-new-token)).
- The token is a session's secret like a cookie value: the store keeps its sha256 (`core.Session.IDHash`).

### Getting a token

`POST /api/auth/login/finish` and `POST /api/auth/register/finish` take one more request field:

| Field | Type | Values |
|---|---|---|
| `session_transport` | string, optional | `"cookie"` (the default, also when absent): today's answer, with `Set-Cookie`. `"header"`: no cookie; the token is in the answer. |

`"header"` while `auth.Options.NativeSessions` is off, or any other value, is `400 invalid`, checked before the
ceremony is taken, so the client can retry the same finish with a corrected body.

```http
POST /api/auth/login/finish
Content-Type: application/json
X-Family-Hub: 1
User-Agent: FamilyHub/1.0.0 (iPhone; iOS 26.1)

{"credential": { ... the assertion ... }, "session_transport": "header"}
```

```json
{
  "person": {"id": "per_alice22222222222", "name": "Alice", "role": "owner", "superadmin": true},
  "account": {"id": "acc_family2222222222", "name": "The Example Family"},
  "session": {
    "id": "ses_phone22222222222",
    "token": "<43 characters>",
    "kind": "app",
    "expires_at": "2026-12-15T16:40:00.000Z",
    "idle_timeout_seconds": 43200
  }
}
```

- `200`, no `Set-Cookie`. The `session` object (`SessionToken`) appears only with `"header"`.
- With `"cookie"` the answer is exactly today's: `{"person":…,"account":…}` and the session cookie. This MUST be
  byte-identical to v0.4.3 (a test compares the body and the headers).
- `expires_at` is the absolute end (7 days after sign-in). `idle_timeout_seconds` is `auth.IdleTimeout` in seconds:
  the session also ends after that long without a request.
- `register/finish` answers the same way for every kind of link (owner, member, device, recovery).
- `stepup/finish` hands over nothing: the session and its token stay; the answer is today's
  `{"step_up_until": "…"}`.

### Using the token: which credential counts

`auth.(*Auth).Viewer(r)` (and with it `RequireViewer`, `RequireStepUp`, every route of `people`, `oauth`'s consent API
and the application's own routes) decides like this:

1. **`NativeSessions` off:** the `Authorization` header is never read. The cookie decides, as today.
2. **An `Authorization` header whose scheme is `Session`:** the request is *header-authenticated*. The session cookie
   is not read at all, valid or not. The token must be well formed, its session must exist, be unexpired and idle for
   less than 12 hours, and be of kind `app`; otherwise `401 no_session`. A request with more than one `Authorization`
   header, any of them `Session`, is `401 no_session`.
3. **An `Authorization` header of any other scheme** (`Basic` from a proxy that asks for a password, `Bearer`): it is
   ignored, and the cookie decides.
4. **No `Authorization` header:** the cookie decides. A cookie whose session is of kind `app` is `401 no_session`.

So a session is bound to the transport that created it: an app token never works as a cookie, a cookie value never
works in the header. Both MUST be tested.

The person, account, expiry, `LastSeenAt` and deletion rules are the same for both kinds (`auth.Viewer` today). The
per-session rate limits (step-up, adding a passkey) key on the session of the request, header or cookie.

### Rotations answer the new token

Two routes end every session of the person and open a new one for the caller (`rotateIn`): `POST
/api/me/sessions/revoke` ("sign out on other devices") and `DELETE /api/me/passkeys/{id}`. For a cookie request they
are unchanged: `204` with the new cookie. For a header-authenticated request:

```json
{"session": {"id": "ses_phone33333333333", "token": "<43 characters>", "kind": "app",
  "expires_at": "2026-12-15T16:40:00.000Z", "idle_timeout_seconds": 43200}}
```

`200`, no `Set-Cookie`. The new session keeps the old one's sign-in time, absolute end, step-up, User-Agent and kind.
The old token stops working at once. A client that loses this answer is signed out and signs in again.

### Logout

`POST /api/auth/logout` with the header ends that session: `204`, without `Set-Cookie`. As for cookies, it is `204`
also when the token is unknown. The header path never sends or clears a cookie. The CSRF header is required, as today
(`SameOrigin`).

### CSRF and same-origin rules

The checks do not change. They apply to every mutating request (`POST`, `PUT`, `PATCH`, `DELETE`), whatever the
credential:

| Check | Cookie request | Header-authenticated request | No credential (`/api/auth/*` begin and finish) |
|---|---|---|---|
| `<CSRFHeader>: 1` | required | required | required |
| `Origin`, when present, equals the public URL | yes | yes | yes |
| `Sec-Fetch-Site`, when present, is `same-origin` | yes | yes | yes |

- A native HTTP client sends the CSRF header and no `Origin` or `Sec-Fetch-Site`, and passes. It learns the header's
  name from [discovery](#discovery).
- The checks protect cookies; a header-authenticated request needs none, since no browser attaches the header on its
  own. They stay on for it so that one code path guards every write, and the application's own middleware (which calls
  `SameOrigin` and then `Viewer`) works unchanged.
- No route answers CORS headers. A cross-site page cannot send `Authorization` without a preflight, which fails.
- When a request carries both a `Session` header and the session cookie, the header decides and the cookie is
  ignored ([above](#using-the-token-which-credential-counts)). A native client keeps no cookies
  (`httpShouldSetCookies = false`, no cookie storage), so this happens only by mistake.

### The MCP door refuses sessions, and the other way round

The OAuth access tokens of `mcpguard` and the session tokens have the same shape (43 base64url characters) but never
work for each other:

| Sent | To | Result |
|---|---|---|
| `Authorization: Session <session token>` | an MCP endpoint | `mcpguard` reads only `Bearer`: `401 unauthorized` with `WWW-Authenticate: Bearer resource_metadata=…`, as without a token |
| `Authorization: Bearer <session token>` | an MCP endpoint | the token is looked up among OAuth tokens and is not there: `401 invalid_token`, counted against the address's bad-credential limit |
| `Authorization: Bearer <access token>` | an account route | not the `Session` scheme: ignored; without a cookie `401 no_session` |
| `Authorization: Session <access token>` | an account route | looked up among sessions and not there: `401 no_session` |

Two separate stores, two schemes, and each side reads only its own scheme. A test sends each row (MUST).

### Lifetimes and rate limits

- Unchanged for both kinds: 12 hours idle, 7 days absolute, step-up fresh for 5 minutes. An app signs in again with
  the system Face ID prompt when it gets `401 no_session`. App-specific lifetimes: none
  ([decision](#decisions-on-the-open-points)).
- Rate limits are unchanged: sign-in per client address, step-up and passkey ceremonies per session.

### The application's own routes

An application route behind `RequireViewer`, `RequireStepUp`, `SameOrigin` or `Viewer` accepts the header with no
change on its side: the middleware is the same object. Family Hub's account and admin routes (modules, setup, status,
icons, jobs, secrets, alerts) and its per-person write limit (which calls `SameOrigin`, then `Viewer`) work as they
are. An application that reads the session cookie itself must switch to `Viewer`.

## Sessions: where you are signed in

### The public session id

The store's only key of a session is `IDHash = sha256(token)`, which must never leave the server. The public id is
derived from it:

```text
id = "ses_" + base32( sha256( "mcp-gatekeeper session id v1" || 0x00 || IDHash )[0:10] )
```

- `base32` is the alphabet of `core.NewID` (`abcdefghijklmnopqrstuvwxyz234567`, no padding): 16 characters.
- It is `core.SessionID(idHash []byte) string`. Knowing an id gives nothing: the token cannot be computed from it, and
  not even the hash.
- It is not stored. Every existing session has an id the moment v0.5.0 starts, so **no migration of session rows is
  needed and nobody is signed out** by the upgrade.
- A rotation gives the new session a new id.

### Kind and label

`core.Session.Kind` is `browser` (cookie) or `app` (header). Rows written before v0.5.0 read as `browser`. The kind
comes from the transport, never from the User-Agent.

The label comes from the User-Agent kept with the session (its first 256 bytes, as today).

**A native app's User-Agent** (a native client SHOULD send it on every request):

```text
<Product>/<version> (<model>; <system> <system version>)
FamilyHub/1.0.0 (iPhone; iOS 26.1)
```

- `<Product>`: 1 to 40 of `[A-Za-z0-9._-]`, starting with a letter or digit. `<version>`: 1 to 20 of `[0-9A-Za-z.+-]`.
  `<model>`, `<system>` and `<system version>`: 1 to 40 characters without `;`, `(`, `)`.
- The server matches `^([A-Za-z0-9][A-Za-z0-9._-]{0,39})/([0-9A-Za-z.+-]{1,20}) \(([^;()]{1,40}); ([^;()]{1,40})\)`
  at the start of the User-Agent; anything after the closing parenthesis is ignored.

**How the label is made:**

| Kind | `client` | `platform` |
|---|---|---|
| `app`, User-Agent matches | the `Name` of the `auth.Options.Apps` entry whose `Product` equals `<Product>`; else `<Product>` | `<model>` |
| `app`, no match | `null` | from the platform table below |
| `browser` | from the browser table below | from the platform table below |

Browser table, first match wins: `EdgiOS/`, `EdgA/` or `Edg/` → `Edge`; `OPR/` or `OPiOS/` → `Opera`;
`SamsungBrowser/` → `Samsung Internet`; `YaBrowser/` → `Yandex Browser`; `FxiOS/` or `Firefox/` → `Firefox`;
`CriOS/` or `Chrome/` → `Chrome`; `Safari/` → `Safari`; otherwise `null`.

Platform table (the one passkey names use today, first match wins): `iPhone`, `iPad`, `Android`, `CrOS` → `ChromeOS`,
`Macintosh` or `Mac OS X` → `Mac`, `Windows`, `Linux`; otherwise `null`.

`label` is English, for logs and clients that do not localize: `"<client> on <platform>"`, `"<client>"`,
`"Browser on <platform>"` / `"App on <platform>"`, or `"Browser"` / `"App"`. A UI that localizes builds its own text
from `client`, `platform` and `kind`. (An iPad's Safari that asks for desktop sites says `Macintosh`; it shows as Mac.)

### `GET /api/me/sessions`

Session required. The signed-in person's live sessions: current first, then by `last_seen_at`, newest first.

```json
[
  {"id": "ses_phone22222222222", "kind": "app", "label": "AI Family Hub on iPhone", "client": "AI Family Hub",
    "platform": "iPhone", "created_at": "2026-12-08T16:40:00.000Z", "last_seen_at": "2026-12-08T17:02:00.000Z",
    "expires_at": "2026-12-15T16:40:00.000Z", "current": true},
  {"id": "ses_laptop2222222222", "kind": "browser", "label": "Chrome on Mac", "client": "Chrome", "platform": "Mac",
    "created_at": "2026-12-07T08:10:00.000Z", "last_seen_at": "2026-12-08T09:30:00.000Z",
    "expires_at": "2026-12-14T08:10:00.000Z", "current": false}
]
```

- `last_seen_at` moves at most once a minute. Sessions past their absolute end or idle for 12 hours are left out (the
  hourly sweep deletes them).
- The list always holds the caller's own session.

### `DELETE /api/me/sessions/{id}`

Session required. Ends one of the person's own sessions.

| Case | Answer |
|---|---|
| `{id}` is the current session | `204`. For a cookie request the cookie is cleared, as by logout. Audited as `auth.logout`. |
| another session of the person | needs a step-up (`403 step_up_required` otherwise), then `204`. Audited as `auth.session.revoke`, detail `{"session": "<id>"}`. |
| unknown, expired, or another person's | `404 not_found` |

The step-up rule is the one of "sign out on other devices": a stolen session without the passkey cannot end the real
person's sessions. The `404` is checked first: an id that is not one of the person's live sessions is `404` with or without a step-up.

### Relation to "sign out on other devices" and to deleting a passkey

`POST /api/me/sessions/revoke` and `DELETE /api/me/passkeys/{id}` keep their meaning: every session of the person
ends, app sessions included, and the caller continues in a new one ([rotations](#rotations-answer-the-new-token)).
Deleting the app's passkey from the web therefore also signs the app out everywhere. The new `DELETE` ends one session
and leaves the rest.

## One-time links

### Kinds

| Kind (`core.InviteKind`) | Made by | Redeeming it | TTL | Web path |
|---|---|---|---|---|
| `setup` | the admin socket or the application's first-run page | creates the first account and its superadmin, or adds a passkey to the superadmin after `reset-access` | 15 min | `/setup#t=` |
| `owner` | the superadmin | creates an owner (a new account's, or a co-owner) | 24 h | `/join#t=` |
| `member` | an owner | creates a member | 24 h | `/join#t=` |
| `device` (new) | a signed-in person, for themselves | adds a passkey to that person | 24 h | `/join#t=` |
| `recovery` (new) | an owner, a co-owner or the superadmin, per [the chain](#who-may-recover-whom) | replaces the target's passkeys and sessions with the new passkey | 24 h | `/join#t=` |

Every link is single use: of two redemptions, one wins (the store's atomic `Consume`); the other, and every later one,
is `404 not_found`. A link can be withdrawn while unused.

### `POST /api/auth/token` for the new kinds

Unchanged request `{"token": "<token>"}`, rate limit 20 per client address a minute. New answers:

```json
{"kind": "device", "name": "Alice", "account_name": "The Example Family"}
```

```json
{"kind": "recovery", "name": "Bella", "account_name": "The Example Family", "issued_by": "Alice"}
```

- `name` is the person the link belongs to (their current name); `issued_by` is the current name of who made the
  recovery link.
- `404 not_found` (`errToken`) when the link is unknown, used, withdrawn or expired, **or when its rules no longer
  hold**: for `device`, the person must still exist, be active and be in the link's account; for `recovery`, the
  [redemption checks](#redeeming).

### Registration for the new kinds

`POST /api/auth/register/begin` with `{"token": "<token>"}`. `name` and `account_name` are ignored for `device` and
`recovery`: nothing is renamed. The answer is today's `{"options": PublicKeyCredentialCreationOptionsJSON}` with:

- `user.id` = base64url of the person id's bytes, `user.name` and `user.displayName` = the person's name;
- `excludeCredentials` = the person's usable passkeys for `device` (an authenticator that holds one says so at once);
  empty for `recovery` (the old passkeys are about to go);
- the rest as today: `rp.id` = the RP ID, `authenticatorSelection` with resident key and user verification required,
  `attestation: "none"`, `pubKeyCredParams` with ES256 (`-7`) first, `timeout: 300000`.

`POST /api/auth/register/finish` with `{"credential": …, "session_transport": "cookie" | "header"}`. In one
transaction it consumes the link, re-checks its rules, stores the passkey and opens a session; `device` and `recovery`
do more, below. Answers: `200` signed in ([transport](#getting-a-token)); `404 not_found` (the link or its rules);
`409 conflict` (this credential is already registered; for a recovery link, to someone other than the person it
restores; the link stays unused); `400 invalid` (the ceremony expired or did not verify).

## Device links

"Connect a device": a signed-in person makes a link (and its QR code) that adds a passkey of a new device, a browser
or an app, to themselves. Routes exist only with `auth.Options.DeviceLinks`.

| Method and path | Needs | Answer |
|---|---|---|
| `POST /api/me/device-links` | session, step-up | `201` `{"id","url","expires_at"}` |
| `GET /api/me/device-links` | session | `200` the person's live device links |
| `DELETE /api/me/device-links/{id}` | session | `204`; `404 not_found` for an unknown, used, expired or someone else's link |

```json
{"id": "inv_device2222222222", "url": "https://hub.example.org/join#t=<token>", "expires_at": "2026-12-09T16:40:00.000Z"}
```

```json
[{"id": "inv_device2222222222", "created_at": "2026-12-08T16:40:00.000Z", "expires_at": "2026-12-09T16:40:00.000Z"}]
```

- The URL is answered once and never stored, logged or audited.
- At most 5 live device links per person: a sixth is `409 conflict` ("withdraw a pending device link first"). Links
  the operator issues (`issue-link`) do not count against it when they are made.
- Stored as an invite: `Kind: device`, `AccountID` and `PersonID` and `CreatedBy` = the person, `Name` = their name,
  24 hours.
- Audit: `auth.device-link.create` (target: the link id), `auth.device-link.revoke`.

**Redeeming** (`register/finish`): the person must exist, be active and still be in the link's account
(`CreatedBy == PersonID`). The passkey is added to them; no other session or link changes. Its name is the `Name` of
the `auth.Options.Apps` entry whose `AAGUID` matches the credential's, otherwise the platform of the User-Agent, as
for any new passkey. Audit: `auth.device` (actor and target: the person; detail `{"invite": "<id>", "passkey":
"<pk id>"}`).

A device link redeemed in a browser on a new laptop works the same way: it is not only for the app.

## Recovery links

"Restore access": someone allowed by the chain makes a link for a person who lost every passkey. Whoever redeems it
becomes that person: their old passkeys and sessions are wiped; the account, role, term, permissions and AI
connections stay. Routes exist only with `people.Options.Recovery` set.

### Who may recover whom

`core.MayRecover(issuer, target core.Person, now time.Time) bool`, used at issue, at `POST /api/auth/token`, at
`register/begin`, at `register/finish` and to list:

1. `issuer.ID != target.ID`, `target` is not a superadmin, and both are active (`Person.Active(now)`).
2. Then it is true when one of these holds:
   - **an owner recovers a member:** `issuer.Role == owner`, `target.Role == member`, same account;
   - **an owner recovers another owner (co-owners):** `issuer.Role == owner`, `target.Role == owner`, same account;
   - **the superadmin recovers owners:** `issuer.Superadmin`, `target.Role == owner`, any account.
3. Otherwise false. The superadmin is recovered only by the admin command `reset-access`.

So the superadmin, as the owner of their own account, also recovers its members. A superadmin never recovers a member
of another account.

### Issuing, listing, withdrawing

| Method and path | Needs | Target | Answer |
|---|---|---|---|
| `POST /api/account/members/{id}/recovery` | session, owner, step-up | a person of the viewer's account | `201` |
| `DELETE /api/account/members/{id}/recovery` | session, owner | as above | `204`; `404 not_found` without a live link |
| `POST /api/admin/owners/{id}/recovery` | session, superadmin, step-up | an owner of any account | `201` |
| `DELETE /api/admin/owners/{id}/recovery` | session, superadmin | as above | `204`; `404 not_found` without a live link |

Request body: none or `{}`. Answer of a `POST`:

```json
{"id": "inv_recover222222222", "url": "https://hub.example.org/join#t=<token>",
  "expires_at": "2026-12-09T16:40:00.000Z", "person": {"id": "per_bella33333333333", "name": "Bella"}}
```

- `404 not_found` for a person of another account on the account route, and for anyone who is not an owner on the
  admin route (the superadmin never learns another account's members).
- `403 recovery_refused` when `MayRecover` is false (yourself, a superadmin, an inactive person, a role the chain does
  not allow).
- At most one live recovery link per person: a new one withdraws the older in the same transaction.
- A `DELETE` is allowed to whoever made the link and to anyone who may recover the person now.
- The URL is answered once and never stored, logged or audited.
- Stored as an invite: `Kind: recovery`, `AccountID` = the target's account, `PersonID` = the target, `Name` = the
  target's name, `CreatedBy` = the issuer, 24 hours.
- Audit, in the target's account: `account.recovery.create` and `account.recovery.revoke`, actor the issuer, target
  the person, detail `{"invite": "<id>"}`.

**Where a live link shows**, only with `Recovery` set:

- `GET /api/account`, to an owner, on each member row **the viewer may recover now** (`MayRecover(viewer, row,
  now)`): `"recovery": {"id", "created_at", "expires_at", "created_by": {"id", "name"}}`, or `null` when there is no
  live link. Every other row (the viewer, the superadmin, an inactive person, a role the chain does not allow) has no
  `recovery` key at all, and neither has any row for a member. The key's presence is what offers "Restore access".
- `GET /api/admin/accounts`, each row: `"owners": [{"id", "name", "recovery": … or null}]`, the account's owners who
  are not superadmins, oldest first; `recovery` by the same rule (present only on an owner the viewer may recover
  now). Without `Recovery` the row is v0.4.3's. With it, `owners` joins the keys an application's `SummaryFields` may
  not use.
- A link whose rules no longer hold (the issuer or the person changed) is not listed: it cannot be redeemed.
- A `DELETE` by someone who neither made the live link nor may recover the person now is `403 recovery_refused`.

```json
{"id": "acc_carlos2222222222", "name": "The Carlos Family", "members": 3, "created_at": "2026-11-02T10:00:00.000Z",
  "owners": [{"id": "per_carlos2222222222", "name": "Carlos", "recovery": null}]}
```

`DELETE /api/account/invites/{id}` answers `404 not_found` for a device or recovery link: they have their own routes.

### Redeeming

`register/finish` with a recovery link, in one transaction:

1. Consume the link. Load the target and the issuer. Both must exist, the target must still be in the link's account,
   and `MayRecover(issuer, target, now)` must hold with their roles **now**. Otherwise `404 not_found`, and the link
   stays used.
2. Delete every passkey of the target.
3. Delete every session of the target (app sessions included).
4. Withdraw every live link with `PersonID` = the target (device links, other recovery links) and every live link the
   target made in their account (member invites, recovery links for others).
5. Store the new passkey (named as for a [device link](#device-links)).
6. Set the target's recovery notice: `{at: now, by: issuer id, by_name: issuer's name}`.
7. Open the new session (cookie or header).

Kept: the person, their account, role, name, term, permissions, OAuth grants (AI connections) and the application's
data. Audit after the commit: `auth.recover`, actor and target the person, detail `{"invite": "<id>", "by": "<issuer
id>", "passkeys": "<n removed>"}`.

Rules this answers:

- **A role change after issue** (say a member made an owner): checked again at redemption with today's roles. If the
  issuer may no longer recover the person, the link is dead (`404`).
- **The person's other pending links** are withdrawn (step 4). An attacker who held the old passkey may have made them.
- **A person removed** before redemption: the link is dead (`404`).

### The notice

`GET /api/me` gains `recovery_notice` while the person has one; without one the answer is v0.4.3's.

```json
{
  "person": {"id": "per_bella33333333333", "name": "Bella", "role": "member", "superadmin": false},
  "account": {"id": "acc_family2222222222", "name": "The Example Family"},
  "step_up_until": "2026-12-08T16:45:00.000Z",
  "recovery_notice": {"at": "2026-12-08T16:40:00.000Z", "by": {"id": "per_alice22222222222", "name": "Alice"}}
}
```

`DELETE /api/me/recovery-notice` (session, no step-up) acknowledges it: `204`, also when there is none. Until then
every session of the person sees it, so it is shown once per person, on whichever device comes first.

## The app authenticator

On a server whose domain is not built into the app, the app is itself the WebAuthn authenticator and client. This is
what it produces, byte for byte. A shared test vector ([below](#the-test-vector)) pins it on both sides.

### Keys and credential ids

- One P-256 key per (RP ID, user handle). The app keeps it with the credential id, the RP ID, the origin and the user
  handle.
- The private key is a CryptoKit `P256.Signing.PrivateKey`, kept in the iCloud Keychain (synchronizable). Before every
  signature the app asks for device-owner authentication (Face ID, or the passcode). Only then does it set UV.
- **Credential id** = `SHA-256(0x04 || X || Y)`: 32 bytes, from the uncompressed public key. Unique per key, and
  derivable again from the key.
- The app signs only for the origin and RP ID it stored for that key, and refuses any other.

### Registration (`navigator.credentials.create` equivalent)

Input: the `options` of `register/begin` or `me/passkeys/begin`.

The app refuses when `rp.id` is not the stored RP ID of the server, when `pubKeyCredParams` has no `-7`, or when
`excludeCredentials` lists a credential id it holds for this RP ID (the "already connected" case). When it already
holds a key for this RP ID and `user.id` that is not excluded (a recovery wipes the old passkeys, so it lists none), it
makes a new key and deletes the old one only after the finish succeeded.

**`clientDataJSON`**, UTF-8, exactly these members in this order, no whitespace, no other member:

```json
{"type":"webauthn.create","challenge":"<options.challenge, verbatim>","origin":"https://hub.example.org","crossOrigin":false}
```

`origin` is the server's public URL from discovery, verbatim (`gatekeeper.public_url`): scheme and host lowercase, no
default port, no trailing slash. `challenge` is the options' base64url string as received. Neither needs JSON escaping.

**`authenticatorData`**, 164 bytes:

| Bytes | Value |
|---|---|
| 0..31 | `SHA-256(rp id)` |
| 32 | flags `0x45`: UP (`0x01`), UV (`0x04`), AT (`0x40`). BE (`0x08`), BS (`0x10`) and ED (`0x80`) are 0 |
| 33..36 | sign count `00 00 00 00` |
| 37..52 | AAGUID `ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f` (the example app's), 16 bytes |
| 53..54 | credential id length `00 20` |
| 55..86 | credential id (32 bytes) |
| 87..163 | COSE_Key, 77 bytes |

**COSE_Key** (EC2, P-256, ES256) in CTAP2 canonical order:

```text
A5                 map(5)
   01 02           1 (kty): 2 (EC2)
   03 26           3 (alg): -7 (ES256)
   20 01           -1 (crv): 1 (P-256)
   21 58 20 <X>    -2 (x): 32 bytes, big-endian, left-padded with zeros
   22 58 20 <Y>    -3 (y): 32 bytes
```

**`attestationObject`**, 194 bytes, CBOR, keys in CTAP2 canonical order (`fmt`, `attStmt`, `authData`):

```text
A3                                   map(3)
   63 66 6D 74  64 6E 6F 6E 65       "fmt": "none"
   67 61 74 74 53 74 6D 74  A0       "attStmt": {}
   68 61 75 74 68 44 61 74 61        "authData":
   58 A4 <authenticatorData>             bytes(164)
```

**The credential** sent as `credential` to the finish:

```json
{
  "id": "<base64url credential id>",
  "rawId": "<base64url credential id>",
  "type": "public-key",
  "authenticatorAttachment": "platform",
  "clientExtensionResults": {},
  "response": {
    "clientDataJSON": "<base64url>",
    "attestationObject": "<base64url>",
    "transports": ["internal"]
  }
}
```

base64url everywhere is without padding. The order of the JSON members here does not matter; the bytes inside do.
`publicKey`, `publicKeyAlgorithm` and `authenticatorData` of the response are left out.

### Assertion (`navigator.credentials.get` equivalent)

Input: the `options` of `login/begin` (no `allowCredentials`: discoverable) or `stepup/begin` (`allowCredentials` =
the person's usable passkeys).

- The RP ID is `options.rpId` (or the stored one when absent); the app refuses another.
- Discoverable: the app uses its key for this RP ID; with keys of several user handles it asks which person.
- With `allowCredentials`: the app uses its key only if its credential id is listed; otherwise it reports "no key of
  this server" without signing.

**`clientDataJSON`:**

```json
{"type":"webauthn.get","challenge":"<options.challenge, verbatim>","origin":"https://hub.example.org","crossOrigin":false}
```

**`authenticatorData`**, 37 bytes: `SHA-256(rp id)` (32) || flags `0x05` (UP, UV; BE = BS = 0) || sign count
`00 00 00 00`.

**`signature`**: ECDSA P-256 with SHA-256 over `authenticatorData || SHA-256(clientDataJSON)`, DER-encoded
(`P256.Signing.PrivateKey.signature(for:)` over that concatenation, which hashes it once; `.derRepresentation`). The
DER must be canonical (minimal integers): go-webauthn re-encodes and compares.

**The credential:**

```json
{
  "id": "<base64url credential id>",
  "rawId": "<base64url credential id>",
  "type": "public-key",
  "authenticatorAttachment": "platform",
  "clientExtensionResults": {},
  "response": {
    "clientDataJSON": "<base64url>",
    "authenticatorData": "<base64url>",
    "signature": "<base64url>",
    "userHandle": "<base64url of the person id's bytes>"
  }
}
```

`userHandle` is the `user.id` the registration options carried, returned as received.

### What the server checks, and what go-webauthn v0.18.2 does

The gatekeeper's relying party (`auth/passkey.go`): `attestation: "none"` preferred, resident key and user
verification required, one origin (the public URL, plus `ExtraOrigins`), the RP ID, no extensions read. In
go-webauthn v0.18.2:

- **`fmt: "none"`:** `VerifyAttestation` returns early: `attStmt` must be an empty map (else "Attestation format none
  with attestation present"), the type becomes `none`, and nothing else is checked. The AAGUID is never compared with
  anything (no metadata service is configured).
- **AAGUID:** `AuthenticatorData.Unmarshal` takes bytes 37..52 as-is. `NewCredential` copies them into
  `Credential.Authenticator.AAGUID`, so the stored credential keeps the app's AAGUID; the gatekeeper reads it from
  there to name the passkey. An all-zero AAGUID is accepted too.
- **Flags:** registration needs UP and UV (`AuthenticatorData.Verify`) and AT; BS without BE is refused. At every
  assertion BE must equal the value stored at registration ("Backup Eligible flag inconsistency"), so an app MUST
  keep BE constant for the life of a key. BE = BS = 0 is what the app sends.
- **Origin:** `clientData.origin` must match one configured origin (scheme, host and port compared after parsing);
  `crossOrigin: true` is refused; `topOrigin` is allowed only with `crossOrigin`. `type` and `challenge` are compared
  exactly.
- **Credential id:** at most 1023 bytes; `rawId` must equal `id` and the attested credential id.
- **Public key:** `alg` must be one of the options' `pubKeyCredParams`; x and y must be 32 bytes and on the curve.
- **CBOR:** duplicate map keys, indefinite lengths and tags are refused; trailing bytes are refused. Key order is not
  enforced; the vector pins it anyway.
- **Sign count:** 0 at registration and 0 on every assertion never raises the clone warning (`UpdateCounter` flags
  only when the new count is not greater and either count is non-zero). A key that once sent a non-zero count and
  then 0 would be refused, so the app always sends 0.
- **User handle:** on a discoverable login it names the person; on a step-up it must equal the person.

### The AAGUID and `auth.Options.Apps`

The example app's AAGUID is **`ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f`**: a random version-4 UUID, fixed for the life of
the app, compiled into it. The gatekeeper does not know it; the application passes it:

```go
auth.Options{ /* ... */
	Apps: []auth.App{
		{Name: "AI Family Hub", AAGUID: "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f", Product: "FamilyHub"},
	},
}
```

| Field | Rule | Effect |
|---|---|---|
| `Name` | required; the name rule (`auth.NormalizeName`) | shown for what matches |
| `AAGUID` | optional; a lowercase canonical UUID, not all zeros; unique | a new passkey with it is named `Name`; `GET /api/me/passkeys` rows with it get `"app": "<Name>"` |
| `Product` | optional; a `<Product>` of the [native User-Agent](#kind-and-label); unique | an app session with it is labelled `"<Name> on <model>"` |

`New` refuses an entry with neither `AAGUID` nor `Product`. With `Apps` set, every row of `GET /api/me/passkeys` has
`"app"`: the matching `Name` or `null` (so does the passkey object that `POST /api/me/passkeys/finish` and `PATCH
/api/me/passkeys/{id}` answer). Without `Apps`, the rows are v0.4.3's. An application may add other
authenticators' AAGUIDs the same way (a password manager's), with `Name` only and `AAGUID`.

### Domains built into the app

On a server whose RP ID is in the app's Associated Domains (`webcredentials:`), the app uses the platform passkey API
(`ASAuthorizationPlatformPublicKeyCredentialProvider`), whose passkeys live in the system's password manager. It sends
the same credential JSON, built from the platform's `rawClientDataJSON`, `rawAttestationObject` or
`rawAuthenticatorData`, `signature`, `userID` and `credentialID`, to the same endpoints, with
`session_transport: "header"`.

Such an assertion is expected to carry the origin `https://<rp id>`, which the gatekeeper accepts when the public URL
is `https://<rp id>` (the usual setup). If a platform sends another origin, `auth.Options.ExtraOrigins` accepts it
without code changes:

| Rule for each `ExtraOrigins` entry | |
|---|---|
| form | `https://host[:port]`, lowercase, nothing after the authority |
| host | the RP ID or a subdomain of it |
| default | none: only the public URL |
| repeats | an entry repeated, or equal to the public URL, is refused by `New` |

### The test vector

`auth/testdata/app-authenticator.json` holds one registration and one assertion built exactly as above, from fixed
inputs (a test-only private key). Both sides build the same structures from the inputs and compare.

```json
{
  "version": 1,
  "rp_id": "hub.example.org",
  "origin": "https://hub.example.org",
  "aaguid": "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f",
  "user_handle": "per_alice22222222222",
  "private_key": "<32-byte P-256 scalar, hex>",
  "public_key": {"x": "<hex, 32 bytes>", "y": "<hex, 32 bytes>"},
  "credential_id": "<base64url>",
  "registration": {
    "challenge": "<base64url, 32 bytes>",
    "client_data_json": "<base64url>",
    "authenticator_data": "<base64url>",
    "attestation_object": "<base64url>",
    "credential": {"id": "…", "rawId": "…", "type": "public-key", "...": "as above"}
  },
  "assertion": {
    "challenge": "<base64url, 32 bytes>",
    "client_data_json": "<base64url>",
    "authenticator_data": "<base64url>",
    "signature": "<base64url, one valid DER signature>",
    "credential": {"id": "…", "rawId": "…", "type": "public-key", "...": "as above"}
  }
}
```

- Every field except `signature` MUST be byte-identical when built by either side from the inputs.
- ECDSA signatures are randomized, so `signature` is not compared: each side verifies the other's.
- The Go test runs the file's registration and assertion through the real `register/finish` and `login/finish`
  (with the ceremony's challenge fixed in the test), so the vector is accepted by the server, not only well formed.
- `user_handle` holds the person id as plain text (`per_alice22222222222`); the credential's `response.userHandle` is
  base64url of its bytes. Hex fields are lowercase.
- `GK_APP_AUTH_VECTOR=<path> go test ./auth -run TestAppAuthenticatorVector` checks another file of this shape (an
  app's own output, with its own signature) the same way: every deterministic field against the inputs, the signature
  against the public key, and both ceremonies through the server.

## Discovery

An application serves a small public document so that its app can check a server before signing in. The gatekeeper
provides its part; the application names the path and adds its own fields. Family Hub serves
`GET /.well-known/family-hub`; another application uses its own name.

```json
{
  "name": "Family Hub",
  "version": "1.5.0",
  "api_level": 1,
  "gatekeeper": {
    "native_level": 1,
    "public_url": "https://hub.example.org",
    "rp_id": "hub.example.org",
    "csrf_header": "X-Family-Hub",
    "session_scheme": "Session",
    "native_sessions": true,
    "device_links": true,
    "recovery": true
  },
  "app": {"scheme": "familyhub", "app_store_url": "https://apps.apple.com/app/id0000000000"}
}
```

**The gatekeeper's part** is `auth.Discovery`, from `(*auth.Auth).Discovery()`:

| Field | Type | Meaning |
|---|---|---|
| `native_level` | int | The level of this document's native contract: `1` for v0.5.0. It grows only when a change would break an existing native client. |
| `public_url` | string | `Site.PublicURL`: the origin the app authenticator writes into `clientDataJSON`. |
| `rp_id` | string | The WebAuthn RP ID. |
| `csrf_header` | string | `Brand.CSRFHeader`: send it with `1` on every write. |
| `session_scheme` | string | `"Session"`. |
| `native_sessions` | bool | `NativeSessions` is on. |
| `device_links` | bool | `DeviceLinks` is on. |
| `recovery` | bool | `false` from `auth`; the application sets it to `true` when it gave `people.Options.Recovery`. |

**The application's part** (Family Hub; the hub implements it):

| Field | Type | Meaning |
|---|---|---|
| `name` | string | `Brand.Product`. |
| `version` | string | The server's release. Shown, never compared. |
| `api_level` | int | The level of the application's own API for apps: `1` at the first release with an app. It grows only on a change that breaks an existing app. |
| `gatekeeper` | object | as above |
| `app` | object or `null` | The app-link settings: `scheme` (the custom scheme, without `://`) and `app_store_url`; `null` when the operator set none. |

- `200`, `application/json`, `Cache-Control: no-store`, no session, `GET` only. It holds nothing secret.
- **"This server is too old":** the document answers `404`, or `api_level` is below the app's minimum, or
  `gatekeeper.native_level` is below the app's minimum. **"The app is not allowed here":** `native_sessions` is
  `false`.
- **Which sign-in the app uses** is the app's decision, not the document's: the platform passkey API when `rp_id` is
  one of its built-in domains, its own authenticator otherwise.
- The app checks that the link it came from has the same origin as `gatekeeper.public_url`; it refuses a mismatch.

## Links, QR codes and app links

### Web links

| Link | Form |
|---|---|
| invite (owner, member), device link, recovery link | `<public URL>/join#t=<token>` |
| setup link | `<public URL>/setup#t=<token>` (web only; never handled by an app) |

The token is in the fragment, so no proxy log or `Referer` holds it. The `/join` page reads `t`, removes the fragment
from the address bar, and learns the kind from `POST /api/auth/token`. Nothing new needs a client route.

### QR codes

A QR code holds the web link, exactly: `https://hub.example.org/join#t=<token>`, byte mode. An app's own scanner reads
it directly; the system camera opens it as a link (a universal link on a built-in domain, the web page elsewhere).

### App links (custom scheme)

```text
<scheme>://open?hub=<percent-encoded public URL>[&kind=invite|device|recovery]
familyhub://open?hub=https%3A%2F%2Fhub.example.org&kind=device
```

- The scheme is an application setting (Family Hub's `FH_APP_SCHEME`, the UI package's `appLinks.scheme`); the
  gatekeeper's Go code has no scheme.
- **It never carries a token** ([why](#custom-scheme-hijacking)). `kind` only chooses the app's words ("paste the
  device link you copied"). Without `kind`, the link just opens that server in the app.
- `hub` must parse as an origin: `https`, a host, an optional port, nothing after it.

### "Open in the app" on a web page

With `appLinks` set, the UI package's `/join` page and the device-link page offer "Open in the app" and "Get the app"
(`appLinks.appStoreUrl`). "Open in the app", on a tap:

1. copies the full web link (`<public URL>/join#t=<token>`) to the clipboard;
2. navigates to `<scheme>://open?hub=<public URL>&kind=<kind>`.

The app opens on the server and offers to paste the link (a paste control, no programmatic read). On a domain built
into the app, a universal link opens the app directly and nothing needs pasting.

### Universal links (built-in domains only)

The server's `/.well-known/apple-app-site-association` (served by the application, from its configuration; Family
Hub's `FH_APPLE_APP_IDS`):

```json
{
  "applinks": {"details": [{"appIDs": ["ABCDE12345.com.example.familyhub"],
    "components": [{"/": "/join", "comment": "invites, device links and recovery links"}]}]},
  "webcredentials": {"apps": ["ABCDE12345.com.example.familyhub"]}
}
```

`application/json`, no redirect, `404` when no app is configured. The component matches the path `/join` exactly and
any fragment; the app receives the whole URL, fragment included.

### One parser in the app

| Input | Accepted when | Gives |
|---|---|---|
| `https://<host>[:port]/join#…` | `https`, no userinfo, path exactly `/join`; the fragment's `&`-separated pairs hold `t` with 43 base64url characters | server origin, token |
| `<scheme>://open?hub=…[&kind=…]` | the scheme is the app's; `hub` is an `https` origin; `kind` absent or one of the three | server origin, kind hint, **never a token** (a `t` parameter is ignored) |
| a QR payload | one of the two above | the same |

Anything else is refused. A server the app does not know yet is shown with its address and needs the person's
confirmation before it is saved.

## Operator links (a demo server)

A demo server that is reset every night, for app review, needs links that stay the same for days and work for several
reviewers. With `auth.Options.OperatorLinks`, the admin socket has one more command:

```sh
printf '%s\n' "$TOKEN" | <app> admin issue-link device <person-id>
```

- Makes a device link for that person (who must exist and be active, superadmin included) with the token read from
  standard input: one line, exactly 43 base64url characters (32 bytes). Empty input makes a random token.
- It is stored like a device link the person made (`CreatedBy` = `PersonID` = the person), so redemption, listing,
  withdrawal and `reset-access` treat it the same way.
- The link is like any device link: 24 hours, single use, withdrawable. A token whose hash is already stored is
  refused (`conflict`).
- It prints the URL and the end time to the operator only. Audited as the system entry `admin.issue-link` with
  `kind`, `person`, `expires_at` and the socket peer; never the token.

**The decision for a nightly-reset demo**, against an invite-TTL option:

| | Re-issue the same links nightly (chosen) | A longer TTL for operator invites |
|---|---|---|
| Survives the nightly reset | yes: the reset script issues them again from stored tokens | no: a reset wipes them, or the reset must spare them |
| Several reviewers | several links; a reviewer who finds one used takes the next | the same, but a used link stays used for weeks |
| Defaults | unchanged: 24 h, single use | a TTL above 24 h exists in the code |
| Cost | one opt-in admin command | an opt-in TTL plus a partial reset |

The demo restores a database snapshot with a seeded family and its superadmin (whose passkey nobody keeps), then
issues N device links for that superadmin from N stored tokens. A reviewer's link adds the reviewer's passkey to the
superadmin, so every admin screen can be reviewed. The tokens live only on the demo server and in the review notes.

## Stored data and migrations

### `core`

```go
const PrefixSession = "ses"

// SessionKind says how a session's token travels.
type SessionKind string

const (
	SessionBrowser SessionKind = "browser" // the session cookie; "" reads as browser
	SessionApp     SessionKind = "app"     // Authorization: Session
)

type Session struct {
	// ... as before ...
	Kind SessionKind
}

// SessionID is the public id of the session with this IDHash (see "The public session id").
func SessionID(idHash []byte) string

const (
	InviteDevice   InviteKind = "device"   // adds a passkey to PersonID, made by that person
	InviteRecovery InviteKind = "recovery" // replaces PersonID's passkeys, made by CreatedBy
)

type Invite struct {
	// ... as before ...
	PersonID PersonID // device: the person; recovery: the target; empty for the other kinds
}

// RecoveryNotice is shown to a person once after a recovery link of theirs was redeemed.
type RecoveryNotice struct {
	At     time.Time
	By     PersonID
	ByName string // the issuer's name at redemption, so it outlives a rename or removal
}

type Person struct {
	// ... as before ...
	RecoveryNotice *RecoveryNotice // nil: none
}

// MayRecover reports whether issuer may make a recovery link for target at now.
func MayRecover(issuer, target Person, now time.Time) bool
```

### `store`

```go
type SessionStore interface {
	// ... as before; Create and Get carry Kind ...
	// ListByPerson returns every session of p, in any order (the caller filters and sorts).
	ListByPerson(ctx context.Context, p core.PersonID) ([]core.Session, error)
}

type PersonStore interface {
	// ... as before; Get and ListByAccount carry RecoveryNotice ...
	// SetRecoveryNotice sets (n != nil) or clears (nil) the person's notice; an unknown person is ErrNotFound.
	SetRecoveryNotice(ctx context.Context, id core.PersonID, n *core.RecoveryNotice) error
}
```

`InviteStore` keeps its methods; `Create`, `Peek`, `Consume` and `ListByAccount` carry `PersonID`. The conformance
suite (`store/storetest`) gains cases for `Kind`, `PersonID`, `ListByPerson` and `SetRecoveryNotice`. Every adapter
passes it: `sqlitestore`, `mongostore`, the in-memory store of the tests (`people/internal/memstore`) and the auth
tests' fake.

### SQLite: migration 3, "native clients and one-time links"

```sql
ALTER TABLE gk_sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'browser';
ALTER TABLE gk_invites ADD COLUMN person_id TEXT NOT NULL DEFAULT '';
ALTER TABLE gk_people ADD COLUMN recovered_at INTEGER;
ALTER TABLE gk_people ADD COLUMN recovered_by TEXT;
ALTER TABLE gk_people ADD COLUMN recovered_by_name TEXT;
```

Existing sessions become `browser` and stay valid. The notice is the three columns, all `NULL` when there is none.

### MongoDB: no migration

New optional fields, written only when they have a value, so existing documents keep their bytes:

| Collection | Field | Written when | Missing means |
|---|---|---|---|
| `sessions` | `kind` | `"app"` only | `browser` |
| `invites` | `person_id` | device and recovery links | none |
| `people` | `recovery_notice` `{at, by, by_name}` | a recovery was redeemed; removed with `$unset` on acknowledgement | none |

No new index: a person's sessions use the existing `person_id` index; links are listed per account (`account_id`) and
filtered in the process.

## Errors

One new code. Everything else uses the existing codes of `httpsec` and `auth`.

| Code | Status | Where | Meaning |
|---|---|---|---|
| `recovery_refused` (new, `people.CodeRecoveryRefused`) | 403 | `POST …/recovery` | The chain does not allow this issuer to recover this person: yourself, a superadmin, an inactive person, a role it does not allow. Its own code, not `forbidden`, which a CSRF refusal answers too. |
| `invalid` | 400 | `login/finish`, `register/finish` | `session_transport` is unknown, or `"header"` while native sessions are off |
| `conflict` | 409 | `POST /api/me/device-links` | five device links are pending already |
| `not_found` | 404 | link routes | an unknown, used, withdrawn or expired link, or one whose rules no longer hold; an unknown session id; a person outside the route's reach |

**What a native client must handle:**

| Code | Status | The client does |
|---|---|---|
| `no_session` | 401 | sign in again (one system prompt), then repeat the request once |
| `step_up_required` | 403 | step up (`stepup/begin`, the prompt, `stepup/finish`), then repeat the request once |
| `forbidden` | 403 | stop: the role does not allow it, or the CSRF header is missing (a client bug) |
| `access_ended` | 403 | at sign-in: the person's term has ended; ask the owner |
| `recovery_refused` | 403 | explain; do not retry |
| `not_found` | 404 | for a link: "this link is not valid any more"; otherwise refresh the screen |
| `conflict` | 409 | the message says what (a passkey already registered, the last passkey, too many pending links) |
| `invalid` | 400 | for a ceremony: start it again; otherwise the message names the field |
| `rate_limited` | 429 | wait `Retry-After` seconds |
| `upstream` | 502 | the application's own: a module failed (the body may carry `module`, `reason`) |
| `internal` | 500 | "something went wrong" |
| not JSON, or no answer | any | the server is unreachable (a proxy's error page counts) |

## Threats

Assets: a person's passkeys and sessions, the family's data behind them, and the AI connections. The rows add to the
threat model of [SECURITY.md](SECURITY.md).

### Custom-scheme hijacking

Any app can declare the same custom scheme, and the system picks one handler. A token sent through it could reach
another app, which would redeem it first: a device link adds the attacker's passkey to the person, a recovery link
takes the account over, an invite joins the family.

| Option | For | Against |
|---|---|---|
| A. The token in the link, plus a confirmation on the issuing page (the new device shows a code, the person confirms it) | one tap | a pending state, polling, two more endpoints; no one confirms an invite or a recovery link, whose issuer is elsewhere; a hostile app on the same phone shows a matching code anyway |
| B. A PKCE-like binding (the app sends a challenge first; the token is redeemable only with the verifier) | an intercepted token is useless | the app must reach the server through the browser first; a hostile handler runs the same flow itself; links made before the app exists (invites, recovery) cannot be bound |
| C. **No token in a custom-scheme link, ever** (chosen) | nothing secret crosses the scheme, for every kind of link; no server state; one simple parser rule | on a server not built into the app, linking on the same phone takes a copy and a paste |
| D. The platform's app attestation at redemption | strong | platform-specific code in a generic library; out of scope |

With C, a hijacking app learns a server's public address. The token travels only in an `https` link: the app's own QR
scanner, a universal link (bound to the app by the server's AASA), or the clipboard after a tap. Since a collision is
harmless, the scheme need not be unique, though a reverse-DNS scheme is still the better choice for a new app.

### Each link channel

| Channel | Attacker and access | Could | Mitigation |
|---|---|---|---|
| QR code on a screen | someone who sees or photographs it | redeem the link first | single use; 24 hours; the issuer withdraws it; the real redemption then fails as "used", and the person checks their passkeys; for recovery, hand it over in person |
| Universal link | none beyond the link's holder | | the system opens only the app the server's AASA names |
| Custom scheme | another app with the same scheme | learn the server's address | no token in it (C above) |
| Copy and paste, sharing in a messenger | whoever reads the chat, its cloud backup or the clipboard | redeem the link first | single use, 24 hours, withdraw; "Open in the app" copies only on a tap; the app clears the clipboard item it used |
| A link to another server | a phisher | make the person join a look-alike server and type secrets into its setup screens | the app shows the address and asks before saving a new server; keys are per RP ID, so the real server's passkeys are never used there |

### The new endpoints and objects

| Threat | Attacker and access | Could | Mitigation |
|---|---|---|---|
| A stolen app session token | malware on the phone or a leaked backup | act as the person for at most 12 hours idle, 7 days in all | kept in the Keychain, this device only, never synced or logged; no step-up without the passkey, so no new passkey, device link, recovery or removal; "Where you are signed in" ends it, as do "sign out on other devices" and deleting the app's passkey |
| The app's synced key on every device of the account | anyone who unlocks another device signed in to the same account, or who takes over that account and a device passcode | sign in as the person | device-owner authentication before every signature; deleting the passkey on the web removes it for every device (BE = 0 means the server cannot tell it syncs, which changes nothing it checks); a recovery wipes it |
| A device link used twice | whoever saw it after use | nothing | `Consume` is atomic; a used link is `404` everywhere, `POST /api/auth/token` included |
| `POST /api/me/device-links` with a stolen session | a session thief | add a device | needs a step-up, so the passkey; at most 5 pending; audited |
| A recovery link sent to the wrong person | whoever redeems it | become the person: their family, connections and personal services | the join page names who is restored and by whom; 24 hours; one live link per person; withdraw; the real person's keys stop working, they ask, and a new recovery wipes the impostor's key; every step audited in the account |
| An owner recovers a member to act as them | an owner | read the member's personal services as that member | accepted in a family by design (an owner can already remove and re-invite); opt-in per application; the member is signed out everywhere at once, and the audit names the owner |
| An owner recovers a co-owner | an owner of the same account | take over the other owner | allowed: the chain says a co-owner recovers an owner, and the data has no "first owner", so it is symmetric ([decision](#decisions-on-the-open-points)); never the superadmin |
| The superadmin recovers an owner of another account | the superadmin | enter that family's data, which the superadmin otherwise never sees | the decided chain; opt-in; the account's audit names the superadmin; the owner is signed out everywhere; documented as the cost of turning recovery on |
| A recovery made before a role change | a former owner | restore someone they may no longer recover | the chain is checked again with today's roles at redemption |
| Recovery of the superadmin | anyone | | refused by the chain; only `reset-access` on the admin socket |
| Sessions list | the person | learn their own devices | own sessions only; ids derived from the hash, which no answer contains |
| `DELETE /api/me/sessions/{id}` with a stolen session | a session thief | sign the real person out | another session needs a step-up |
| The session token in an answer | a cache or a log | reuse it | `Cache-Control: no-store`; the request log has no headers or bodies; operators must not log `Authorization` at their proxy |
| A session token at the MCP door, or an access token at the account API | anyone holding one | use it on the other side | different schemes and different stores ([table](#the-mcp-door-refuses-sessions-and-the-other-way-round)) |
| Operator links | whoever reads the demo's review notes | join the demo as its superadmin | opt-in, socket only; for a demo with made-up data; the tokens never reach a log or the audit |

## Versioning and upgrade notes

### v0.5.0

- **Added:** the native session transport; sessions list and per-session sign-out; device links; recovery links and
  the notice; `auth.Options.Apps`, `ExtraOrigins`, `OperatorLinks`; `auth.Discovery`; `core.MayRecover`,
  `core.SessionID`; the store fields and methods above; SQLite migration 3; the test vector.
- **UI package:** "Connect a device" (step-up, QR, link, time left), the sessions list with "Sign out", "Restore
  access" in the member sheet and the superadmin's accounts page, the `/join` texts for `device` and `recovery`, the
  recovery notice, and the optional `appLinks` prop. New strings in English and Russian.

| Option | Type | Default | Effect when set |
|---|---|---|---|
| `auth.Options.NativeSessions` | bool | `false` | `session_transport: "header"` and `Authorization: Session` |
| `auth.Options.DeviceLinks` | bool | `false` | the `/api/me/device-links` routes |
| `auth.Options.Apps` | `[]auth.App` | none | names for AAGUIDs and native products; the `app` field of passkey rows |
| `auth.Options.ExtraOrigins` | `[]string` | none | more accepted WebAuthn origins |
| `auth.Options.OperatorLinks` | bool | `false` | the `issue-link` admin command |
| `people.Options.Recovery` | `people.RecoveryIssuer` | `nil` | the recovery routes, `recovery` on member rows, `owners` on account rows |

`people.RecoveryIssuer` is implemented by `*auth.Auth` through the application's small adapter, like the `Inviter`:

```go
type RecoveryIssuer interface {
	// IssueRecovery makes a recovery link for target, made by by; it checks core.MayRecover and withdraws an older
	// live link for target. Called with a context inside store.Store.Tx, it joins that transaction.
	IssueRecovery(ctx context.Context, target, by core.PersonID) (IssuedInvite, error)
}
```

Always on, without an option, because they change no existing answer: `GET /api/me/sessions`,
`DELETE /api/me/sessions/{id}`, `DELETE /api/me/recovery-notice`, the `recovery_notice` field of `GET /api/me` (only
present after a recovery), and the session kind.

### From v0.4.x

- **SQLite:** migration 3 runs at the first start. No session, passkey or invite is lost; everyone stays signed in.
- **MongoDB:** nothing to do.
- **Your own store adapter:** implement `SessionStore.ListByPerson` and `PersonStore.SetRecoveryNotice`, keep
  `Session.Kind`, `Invite.PersonID` and `Person.RecoveryNotice`, and run `store/storetest`.
- **Route tables:** an application that mounts the gatekeeper's routes from its own list (Family Hub's
  `internal/gatekeeper/routes.go`) adds the new ones it wants: `GET /api/me/sessions`, `DELETE /api/me/sessions/{id}`,
  `DELETE /api/me/recovery-notice`; with `DeviceLinks`, `GET` and `POST /api/me/device-links` and `DELETE
  /api/me/device-links/{id}`; with `Recovery`, `POST` and `DELETE` of `/api/account/members/{id}/recovery` and
  `/api/admin/owners/{id}/recovery`. One that registers the packages on a `http.ServeMux` gets them by itself.
- **Behaviour without the options:** none changes. The cookie answers of `login/finish`, `register/finish`, logout,
  sign out on other devices and passkey deletion are byte-identical.
- **UI package:** the same tag as the Go module. Pass `appLinks` only if your application has an app.

### For Family Hub (the example application)

- `auth.Options`: `NativeSessions: true`, `DeviceLinks: true`,
  `Apps: [{Name: "AI Family Hub", AAGUID: "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f", Product: "FamilyHub"}]`.
- `people.Options.Recovery`: the adapter over `*auth.Auth`.
- `GET /.well-known/family-hub` from `a.Discovery()` with `recovery: true`, its own `name`, `version`, `api_level: 1`
  and `app`.
- `/.well-known/apple-app-site-association` from its app ids, with `/join` as the only `applinks` component.
- The new routes in its route table, and its per-person write limit over them (the `DELETE`s are remedies).
- `appLinks` for the UI package from its scheme and App Store settings.

## Decisions on the open points

Settled before the backend and the app were built:

1. **Device link lifetime:** 24 hours, as decided. Single use, withdrawable, at most 5 pending.
2. **App session lifetimes:** the same as the web's (12 h idle, 7 days). The app signs in again with one system prompt.
   No app-specific timeouts in v0.5.0.
3. **Owner recovers owner:** symmetric between the non-superadmin owners of one account, as specified.
4. **The superadmin and other families:** intended. Recovery is opt-in, and turning it on accepts that the superadmin
   can become an owner of another account; the audit and the notice make it visible.
5. **Connections kept:** a recovery keeps the person's AI connections.
6. **BE = BS = 0** for the app authenticator's keys, constant for the life of a key.
7. **Operator links:** the `issue-link` admin command, opt-in, as specified.
8. **The native origin** of the platform passkey API is checked on the first test build; `ExtraOrigins` covers a
   surprise.
