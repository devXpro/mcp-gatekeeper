# Native clients, device links, recovery links and sessions

**Status: implemented in v0.5.0; [app connect](#app-connect) in v0.6.0; [Android Key
Attestation](#android-key-attestation) since v0.11.0.** This is the contract that the backend, the UI package, an embedding application
and a native app are built against, so every endpoint here is given with its method, path, JSON, status and error
codes.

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
- [App connect](#app-connect)
- [Deleting your own account](#deleting-your-own-account)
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
| Recovery links | An owner or the superadmin makes a one-time link that replaces another person's passkeys | `auth.Options.Recovery` and `people.Options.Recovery` | off |
| Recovery notice | The recovered person is told once who restored their access and when | always (shown only after a recovery) | on |
| App names | A passkey with a known AAGUID, and a session with a known native User-Agent, are named after the app | `auth.Options.Apps` | none |
| Extra WebAuthn origins | Origins accepted besides the public URL (a contingency for native platform APIs) | `auth.Options.ExtraOrigins` | none |
| Operator links | The admin socket issues a device link with a token the operator supplies (a demo server for app review) | `auth.Options.OperatorLinks` | off |
| Discovery fields | The gatekeeper's part of an application's discovery document | `(*auth.Auth).Discovery()` | a helper, serves nothing |
| App connect (v0.6.0) | A native app connects through the site's web page in a system browser sheet: the person approves with their passkey, the app exchanges a one-time code with its PKCE verifier for a device link | `auth.Options.AppConnect` | off |
| App Attest (v0.6.0) | The app connect exchange takes a code only from a genuine copy of an allowed iOS app, proven by Apple's App Attest and verified offline | `auth.Options.AppAttest` (needs `AppConnect`) | unset |
| Android Key Attestation (v0.11.0) | The app connect exchange also takes a code from a genuine copy of an allowed Android app, proven by the phone's secure hardware and verified offline | `auth.Options.AndroidAttest` (needs `AppConnect`) | unset |
| Deleting your own account (v0.10.0) | A signed-in person deletes their own account with `DELETE /api/me`; `self_delete` on `GET /api/account` says whether they may | `people.Options.SelfDelete` | off |

With every option off, every existing answer is v0.4.3's, byte for byte, and the browser's cookie path never changes.
With `AppConnect` off or on, every answer of v0.5.0 to a browser stays v0.5.0's, byte for byte.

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
- The token is a session's secret like a cookie value: the store keeps only a hash of it (`core.Session.IDHash`),
  `sha256("app" || 0x00 || token)`. A cookie value is kept as `sha256(value)`, as before. The two forms never meet: an
  app token sent as a cookie finds no session, in this release and in one that ignores the session kind (v0.4.x after
  a downgrade).

### Getting a token

`POST /api/auth/login/finish` and `POST /api/auth/register/finish` take one more request field:

| Field | Type | Values |
|---|---|---|
| `session_transport` | string, optional | `"cookie"` (the default, also when absent): today's answer, with `Set-Cookie`. `"header"`: no cookie; the token is in the answer. |

`"header"` while `auth.Options.NativeSessions` is off, or any other value, is `400 invalid`, checked before the
ceremony is taken, so the client can retry the same finish with a corrected body. So is `"header"` on a request that
carries a browser's headers, `Origin`, `Sec-Fetch-Site` or `Sec-Fetch-Mode`: a native HTTP client sends none of them,
and a page's script, an injected one included, must never get a token it could carry away. In a browser the session
stays an `HttpOnly` cookie.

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

The store's only key of a session is `IDHash`, `sha256(token)` for a cookie and `sha256("app" || 0x00 || token)` for
an app's token ([the scheme](#the-scheme)), which must never leave the server. The public id is derived from it:

```text
id = "ses_" + base32( sha256( "mcp-gatekeeper session id v1" || 0x00 || IDHash )[0:10] )
```

- `base32` is the alphabet of `core.NewID` (`abcdefghijklmnopqrstuvwxyz234567`, no padding): 16 characters.
- It is `core.SessionID(idHash []byte) string`. Knowing an id gives nothing: the token cannot be computed from it, and
  not even the hash.
- It is not stored. Every existing session has an id the moment v0.5.0 starts, so **no migration of session rows is
  needed and nobody is signed out** by the upgrade.
- A rotation gives the new session a new id.

### The passkey a session was opened with

`core.Session.CredentialID` is the credential id of the passkey that opened the session, so an application can bind
something to that passkey (the Family Hub binds an app's push device to the passkey of the session that registered
it).

- `login/finish`: the credential the assertion verified. `register/finish`, for any kind of link (setup, invite,
  device, recovery, an app connect exchange's device link): the passkey the registration created.
- A rotation (`POST /api/me/sessions/revoke`, `DELETE /api/me/passkeys/{id}`) keeps it, as it keeps the sign-in time
  and the kind. Deleting the passkey a session was opened with does not end that session: the id stays, and names a
  passkey that is gone.
- A session opened before v0.7.0, or by a path with no passkey, reads it empty (`len == 0`).
- It is read from `core.Viewer.Session` in the application's handlers. No route of the gatekeeper shows it: every
  answer is byte for byte what it was, and it is never in the sessions list or in an audit entry.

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
  `<model>` and `<system> <system version>`: each 1 to 40 of letters, digits, space, `.`, `,`, `_` and `-`
  (`[A-Za-z0-9 .,_-]`), starting with a letter or digit. The model is shown as the session's platform, so nothing
  that could pass for another text (bidirectional controls, look-alike letters, line breaks) gets in.
- The server matches
  `^([A-Za-z0-9][A-Za-z0-9._-]{0,39})/([0-9A-Za-z.+-]{1,20}) \(([A-Za-z0-9][A-Za-z0-9 .,_-]{0,39}); ([A-Za-z0-9][A-Za-z0-9 .,_-]{0,39})\)`
  at the start of the User-Agent; anything after the closing parenthesis is ignored. A User-Agent that does not match
  is labelled from the platform table.
- The User-Agent is whatever the client sends: the label is a hint, not proof that the session is the app's. Only
  `kind` is the server's own (the transport).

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
ends, app sessions included, and the caller continues in a new one ([rotations](#rotations-answer-the-new-token)). In
the same transaction every live [device link](#device-links) of the person is withdrawn, the operator's included:
whoever held a session, or the device, may have made one, and a session less than 5 minutes past its sign-in counts
as stepped up.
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
`recovery`: nothing is renamed. For the other kinds the names go through the name rule (`auth.NormalizeName`): a name
with no visible character, such as one of zero-width spaces, is `400 invalid` (`name must contain at least one visible
character`). The answer is today's `{"options": PublicKeyCredentialCreationOptionsJSON}` with:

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
  the operator issues (`issue-link`) do not count against it when they are made. The rule holds under concurrency on
  every store: the transaction locks the person (`store.PersonStore.Lock`) before it counts.
- The transaction checks the caller's session again first ([in-flight requests](#requests-in-flight)): a link is
  never made by a session that a recovery or "sign out on other devices" ended meanwhile.
- Withdrawn with the person's sessions by "sign out on other devices" and by deleting a passkey
  ([above](#relation-to-sign-out-on-other-devices-and-to-deleting-a-passkey)), by a recovery of the person, and by
  `reset-access`.
- While `DeviceLinks` is off, a device link made while it was on is refused at `POST /api/auth/token`,
  `register/begin` and `register/finish` (`404 not_found`); it stays unused and works again if the option comes back
  on before it expires.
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
connections stay. Routes exist only with `people.Options.Recovery` set; `auth.Options.Recovery` must be on with it:
it lets `IssueRecovery` make links and lets them be redeemed. While `auth.Options.Recovery` is off, `IssueRecovery`
refuses, and a link made while it was on is refused at `POST /api/auth/token`, `register/begin` and `register/finish`
(`404 not_found`; `register/finish` uses it up), so turning recovery off ends every pending recovery link at once.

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
of another account directly, but only per hop: the superadmin may recover an owner of another account, and then, as
that owner, its members. Turning recovery on accepts that the superadmin can become an owner of any account, and
through it any of its members (each step needs a step-up and is audited in that account).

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
- At most one live recovery link per person: a new one withdraws the older in the same transaction, which locks the
  person first (`store.PersonStore.Lock`), so two issues at once leave one live link on every store.
- A `DELETE` withdraws every live recovery link of the person (one, unless a store or an older release left two). It
  is allowed to whoever made one of them and to anyone who may recover the person now.
- The transaction checks the issuer's session again first ([in-flight requests](#requests-in-flight)).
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

### Requests in flight

A request of the old session may have passed `RequireViewer` and `RequireStepUp` before the recovery committed and
write after it. Every write that hands out access therefore checks the caller's session again inside its own
transaction, with a write to the session (`(*auth.Auth).StillSignedIn`, `core.SessionChecker`,
`store.SessionStore.Lock`): making a device link, adding a passkey, making a recovery link, an owner or member invite
or an account, and approving an OAuth connection. On SQLite the transactions run one after another; on MongoDB the
two write the same session document, so one of them aborts and runs again. Either way a session that ended meanwhile
writes nothing and gets `401 no_session`. The same holds against "sign out on other devices" and a deleted passkey.

### The pending recovery

While a live recovery link for a person exists (and `auth.Options.Recovery` is on), `GET /api/me` carries
`pending_recovery`, so a person who can still sign in sees that someone may be about to replace their passkeys:

```json
"pending_recovery": {"created_by": {"id": "per_alice22222222222", "name": "Alice"}, "expires_at": "2026-12-09T16:40:00.000Z"}
```

- Only on the person's own `GET /api/me`, never with the link or its id. A link whose rules no longer hold is not
  shown. Without a live link the field is absent.
- It is read only: the person cannot withdraw it (`403 recovery_refused` on the routes above). The holder of a
  stolen key of theirs could otherwise cancel the recovery meant to evict them. The person asks the issuer, who
  withdraws it, or lets it be redeemed.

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

Right after a redemption the only session of the person is the redeemer's. When the redeemer is the person, that is
the point. When it is not (an impostor with a misdirected link, an issuer acting as the person), the redeemer sees the
notice and the real person, signed out, does not. What the real person has: their keys stop working at once; while a
link was pending, `pending_recovery` on their own `GET /api/me`; afterwards, the account's audit (`auth.recover`, read
by the owners). The notice lists the person's AI connections with their dates (the UI reads the existing connections
API), because a recovery keeps them: a connection someone else made while holding the person's identity survives the
recovery, and the person ends it there.

## App connect

**v0.6.0, `auth.Options.AppConnect`** (it needs `NativeSessions` and `DeviceLinks`; `auth.New` refuses it without
them). Every hub connects the app the same way: through the hub's own web page in a system browser sheet, with the
person's own passkey. The shape is OAuth for native apps (RFC 8252) with PKCE (RFC 7636): a one-time code comes back
through the sheet's callback and is worthless without the verifier, which never leaves the app. No domain needs to be
built into the app, and nothing is copied and pasted.

### The flow

1. The app makes a `verifier` (32 random bytes, base64url without padding: 43 characters), its `challenge`
   (`base64url(SHA-256(ASCII of the verifier))`, 43 characters) and a `state` (16 random bytes, base64url: 22
   characters).
2. It opens `ASWebAuthenticationSession(url:, callbackURLScheme: <scheme>)` with
   `prefersEphemeralWebBrowserSession = false` at
   - `<public URL>/connect-app#c=<challenge>&s=<state>` for a person who already has an account, or
   - `<public URL>/join#t=<token>&c=<challenge>&s=<state>` for a one-time link (invite, device or recovery) the app
     scanned or pasted.

   The values travel in the fragment, so no proxy log or `Referer` holds them.
3. The page signs the person in with their passkey when needed (Safari's sign-in is reused by the non-ephemeral
   sheet), shows the consent and, on «Connect», calls `POST /api/me/app-connect` with the challenge, stepping up once
   on `403 step_up_required`.
4. With the code (`201`) the page navigates to `<scheme>://connect?code=<code>&state=<state>&iss=<origin>`; on
   «Cancel» to `<scheme>://connect?error=cancelled&state=<state>&iss=<origin>`. `iss` is the page's own origin
   (`window.location.origin`, percent-encoded), the issuer of RFC 9207. If the page signed the person in itself (a
   sign-in on `/connect-app`, or the registration of `/join`), it signs that session out first
   ([the page](#the-page-and-the-app)). The sheet hands the URL to the app that opened it.
5. The app checks `state`, and **MUST** check that `iss` equals the origin it opened the sheet on (the `public_url`
   of the hub it ran discovery on) and drop the callback otherwise, before any exchange
   ([mix-up](#app-connect-mix-up-and-the-issuer)). Then it exchanges the code and its verifier with
   `POST /api/auth/app-connect/token` for a device link token.
6. The app redeems it like any device link: `register/begin`, then `register/finish` with
   `"session_transport": "header"` (the only transport this link takes), its own authenticator signing
   ([below](#the-apps-key-without-a-second-prompt)). It is signed in.

```http
POST /api/me/app-connect
Content-Type: application/json
Cookie: __Host-fh_session=…
Origin: https://hub.example.org
X-Family-Hub: 1

{"challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}
```

```json
{"code": "<43 characters>", "expires_at": "2026-12-08T16:42:00.000Z"}
```

```http
POST /api/auth/app-connect/token
Content-Type: application/json
X-Family-Hub: 1
User-Agent: FamilyHub/1.0.0 (iPhone; iOS 26.1)

{"code": "<43 characters>", "verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}
```

```json
{"token": "<43 characters>", "expires_at": "2026-12-08T16:50:05.000Z"}
```

### `POST /api/me/app-connect`: the person approves

| Needs | |
|---|---|
| session | a browser's (the cookie). A native client's session is `400 invalid`: the approval happens on the web page, in the sheet. |
| step-up | fresh (`RequireStepUp`, 5 minutes); a sign-in or a registration counts as one |
| CSRF | the rules of every `/api/me` write ([CSRF and same-origin rules](#csrf-and-same-origin-rules)) |
| rate limit | 30 a minute per session |

- Request: `{"challenge": "<43 base64url characters>"}`; anything else (missing, padded, another length or alphabet)
  is `400 invalid`.
- It stores a **grant**: the code's sha256, the challenge, the person, the account, the time and the client address
  (`core.Invite.ApprovedFrom`, for the exchange's audit entry). It lives 2 minutes (`auth.AppConnectTTL`) and is used
  once: the app waits on the callback and exchanges the code within seconds, so a longer life would only help someone
  who relays a code or waits for a victim.
- At most 5 live grants per person: a sixth is `409 conflict` ("finish or wait out the other connection"). The
  transaction checks the caller's session again ([requests in flight](#requests-in-flight)) and locks the person
  before it counts, as for device links, so the rule holds under concurrency on every store.
- Answer: `201 {"code", "expires_at"}`. The code is 32 random bytes in base64url (43 characters), answered once and
  never stored, logged or audited.
- Audit: `auth.app-connect.approve`, actor and target the person, detail `{"grant": "<id>"}`.
- The checks in order: CSRF (`403 forbidden`), rate limit (`429`), session (`401 no_session`), a native session (`400
  invalid`), step-up (`403 step_up_required`), the body (`400 invalid`), the limit (`409 conflict`).

### `POST /api/auth/app-connect/token`: the app exchanges the code

| Needs | |
|---|---|
| session | none; a cookie or a `Session` header is not read |
| client | a native one: a request with `Origin`, `Sec-Fetch-Site` or `Sec-Fetch-Mode` is `400 invalid`, as for `"session_transport": "header"` |
| CSRF | `<CSRFHeader>: 1`, as on every write |
| rate limit | 20 a minute per client address |

- Request: `{"code": "<43>", "verifier": "<43>"}`.
- Checks: the code is a live grant's (unknown, used, withdrawn and expired alike are refused);
  `base64url(SHA-256(verifier))` equals the grant's challenge, compared in constant time; the person exists, is
  active and is still in the grant's account.
- **Every refusal is the same `404 not_found`**, with the same message, whatever failed (a malformed code or verifier
  included). **A wrong verifier does not use the grant up.**
- Then, in one transaction, the grant is used (of two exchanges at once one wins; the other is refused) and a device
  link of the person is made.
- Answer: `200 {"token", "expires_at"}`: the device link's token, answered once and never stored, logged or audited.
- Audit: `auth.app-connect.exchange`, actor and target the person, the exchange's address as the entry's address,
  detail `{"grant": "<id>", "invite": "<device link id>", "approved_from": "<the approval's address>",
  "address_changed": "true" | "false"}`. A code approved on the person's phone and exchanged elsewhere shows as a
  change, which is what a relayed code ([mix-up](#app-connect-mix-up-and-the-issuer)) looks like. It is a sign for a
  person or an owner to read, never a refusal: a private relay (iCloud Private Relay covers Safari, not the app's own
  requests) changes the address of a genuine connection too. A refusal logs `auth: an app connect exchange was
  refused` with the name of the failed check (`malformed`, `code`, `verifier` or `person`) and the client address,
  never a value.

**The device link** is a device link in every respect but four: it lives 10 minutes (`auth.AppConnectLinkTTL`), it
names its grant (`core.Invite.AppGrant`), it is not one of the person's pending device links (`GET
/api/me/device-links` does not list it, `DELETE /api/me/device-links/{id}` does not find it, and it does not count
against the 5), and it is redeemed only with `"session_transport": "header"`: it is for the native app that holds the
verifier, so `register/finish` with the cookie transport (or none) is `400 invalid`, checked before the ceremony is
taken, which stays for the app. `PersonID` and `CreatedBy` are the person and `Name` is their name, so `POST
/api/auth/token` answers `{"kind": "device", …}`, and `register/begin` and `register/finish` redeem it as described
under [device links](#device-links), auditing `auth.device`.

### Withdrawal and the option

- A live grant, and a device link an exchange made, are withdrawn wherever the person's device links are: "sign out
  on other devices" and deleting a passkey
  ([above](#relation-to-sign-out-on-other-devices-and-to-deleting-a-passkey)), a recovery of the person (step 4 of
  [redeeming](#redeeming)), and `reset-access` (which counts grants among the "open invites" it withdrew).
- A person disabled, removed or past their term is refused at the exchange, and their device link at redemption.
- A code is no link: `POST /api/auth/token`, `register/begin` and `register/finish` refuse it (`404 not_found`), and
  the exchange refuses a link's token.
- While `AppConnect` is off, both routes are absent (`404`) and discovery does not mention it. A grant made while it
  was on cannot be exchanged then, and expires. A device link already made is a device link: refused while
  `DeviceLinks` is off.

### The app's key without a second prompt

The server's WebAuthn checks do not change: `register/finish` still requires UV (and UP). In this flow only, the app
authenticator sets UV on the registration without its own Face ID prompt: the grant exists only because the person
used a passkey on the page within the step-up window before the approval, on the same phone, and the device link
reaches only the app that holds the verifier. Every later use of the key (sign-in, step-up) asks for Face ID before
the app signs ([keys](#keys-and-credential-ids)). An app must not skip the prompt for any other registration.

How long after the last passkey use that registration can come, at most, is the sum of three windows:

| Window | Length |
|---|---|
| the step-up before the approval (a sign-in, a registration or a step-up counts; the sign-in may have been made in Safari for something else) | 5 minutes (`auth.StepUpWindow`) |
| the grant, from the approval to the exchange | 2 minutes (`auth.AppConnectTTL`) |
| the device link, from the exchange to `register/finish` | 10 minutes (`auth.AppConnectLinkTTL`) |

So at most 17 minutes (it was 20 while the grant lived 5 minutes). In practice the app exchanges and registers within
seconds of the approval, while the person watches the sheet close.

### The page and the app

For the record, what the UI package and the app build against this:

- The page `/connect-app#c=…&s=…` (UI package): `c` exactly 43 base64url characters and `s` 16 to 64, otherwise "This
  link is broken. Start again in the app"; without `appLinks.scheme`, "This hub has no app set up". It removes the
  fragment from the address bar and keeps `c` and `s` in this tab only. The consent: "Connect {appName} to your
  account?", the person's and the family's names, what it means (the app gets the same access as the website, on this
  iPhone, and the person removes it under Passkeys or Sessions), «Connect» and «Cancel». `409 conflict` reads "Finish
  or wait out the other connection".
- The consent names the hub it is on: "on hub.example.org", the page's own host (`window.location.host`), under the
  title. A person who was connecting another hub sees that this is not it.
- The consent warns concretely: continue only if, a moment ago, you tapped sign-in in {appName} or scanned a link with
  it; if a message, a website or another app brought you here, tap «Cancel». It cannot tell the genuine app from a
  look-alike ([residual risk](#residual-risk-an-installed-app-any-scheme-no-link-needed)), but it names the one way a
  genuine connection starts.
- Both callbacks carry `iss`, the page's own origin, percent-encoded. A page cannot be made to say another origin.
- **A session the page made itself ends with the answer.** After a sign-in on `/connect-app`, or the registration of
  `/join`, the page calls `POST /api/auth/logout` once the code is in hand (or on «Cancel») and before it navigates to
  the callback; a failed sign-out does not stop the hand-over. A session that existed before the page loaded (Safari's
  own sign-in, which the non-ephemeral sheet reuses) stays. Otherwise a connection would leave behind, in the
  browser, a full session of 12 hours idle with a fresh step-up that the person never asked for, and that any other
  sheet on the hub would ride.
- `/join#t=…&c=…&s=…`: after a successful redemption (invite, device or recovery link), the same consent for the person
  now signed in, instead of the done screen. The registration has just used a passkey, so no step-up is needed.
- Web pages offer the app only as `<scheme>://open?hub=<public URL>&kind=connect`: the `/join` done screen and the
  Passkeys page on iPhone and iPad, and a QR code of it on the Passkeys page on a desktop. It carries no token; the
  app shows the hub's address, the person confirms, and the sheet opens at `/connect-app`. The `/join` first screen,
  the device-link page and recovery have no app buttons any more: an invite without the app's sheet is joined on the
  web.
- An Android phone gets the same two offers only when the application says its app runs there (the UI package's
  `appLinks.android`). The App Store link stays on iPhone and iPad. With it, the desktop QR code's text says "phone"
  instead of "iPhone". Without it, Android sees no app buttons, as before.
- The app uses the sheet for a hub whose discovery says `app_connect: true`, for every entry: a scheme link, a scanned
  or pasted one-time link (opened at `/join#t=…&c=…&s=…` instead of the app's own invite screens), and "sign in
  through the hub's website" on a phone without the hub's key. A hub without it keeps the paths above.
- The app's callback parser requires `iss` exactly once, an origin as it reads hub addresses, and compares it with
  the origin it opened the sheet on before anything else is done with the code.

### App Attest

**v0.6.0, `auth.Options.AppAttest`** (it needs `AppConnect`; `auth.New` refuses it without). With it, the exchange
hands a device link only to a genuine copy of an allowed iOS app: the app proves itself with Apple's
[App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server), and
the server verifies the proof offline against Apple's App Attestation Root CA, which is built into the code. It closes
the [installed-app risk](#residual-risk-an-installed-app-any-scheme-no-link-needed): a hostile app on the same phone
can still open the sheet and receive a code for its own challenge, but it cannot get an attestation for another
team's app ID, so its exchange is refused. Nothing is needed outside Apple's developer programme; no call goes to
Apple.

```go
auth.Options{
	// …
	AppConnect: true,
	AppAttest: &auth.AppAttest{
		AppIDs:           []string{"ABCDE12345.org.example.familyapp"}, // <Team ID>.<bundle ID>, at least one
		AllowDevelopment: false,                                      // development environment, development-signed and ad hoc builds too
	},
}
```

- **Set:** the exchange requires a valid attestation, and discovery says `"app_attest": true`.
- **Unset (nil):** the exchange is as above, the two body fields are ignored, and discovery has no `app_attest` key:
  the document and every answer are byte for byte those without the option.
- An app ID is the Team ID (10 upper-case letters or digits), a dot and the bundle ID; `auth.New` refuses anything
  else, and a duplicate. Several apps may be listed (a hub that also accepts a self-built copy).

**The binding.** The app attests a key over a hash bound to this hub, the code and the verifier:

```text
clientData     = UTF-8 of "mcp-gatekeeper-app-connect-v1\n" + <public_url> + "\n" + <code> + "\n" + <verifier>
clientDataHash = SHA-256(clientData)
```

`<public_url>` is discovery's `gatekeeper.public_url`, the same string byte for byte (`Site.PublicURL` as
`Discovery()` prints it, which the server hashes too; `TestAppConnectAttested` pins it). `<code>` and `<verifier>` are
the exchange's own values. The code is single-use and the hash names one hub, so an attestation replayed, or
presented at another hub, fails; the server keeps no key.

**The app**, for each connection to a hub whose discovery says `app_attest: true`: `DCAppAttestService.shared`
must be supported (otherwise it stops: "This iPhone can't prove the app is genuine"); `generateKey()` gives a key ID,
`attestKey(keyId, clientDataHash:)` the attestation object. Its entitlement
`com.apple.developer.devicecheck.appattest-environment` is `production` in every build, and its App ID has the App
Attest capability.

```http
POST /api/auth/app-connect/token
Content-Type: application/json
X-Family-Hub: 1
User-Agent: FamilyHub/1.0.0 (iPhone; iOS 26.1)

{"code": "<43 characters>", "verifier": "<43 characters>",
 "key_id": "<base64url of the key ID's 32 bytes: 43 characters>",
 "attestation": "<base64url of the CBOR attestation object>"}
```

base64url without padding, as everywhere here; Apple hands the key ID in standard base64, which the app re-encodes.

**The checks**, in this order, before any check of the code ([appattest.go](../auth/appattest.go)). Steps 1 to 9 are
Apple's steps 1 to 9; 10 and 11 are Apple's own last two, which Apple added to its guide:

| # | Check (the name logged) | Refused when |
|---|---|---|
| 1 | `body` | `key_id` is not 43 base64url characters of 32 bytes, or `attestation` is missing, not base64url, or longer than 32 KiB of text |
| 2 | `object` | not CBOR (duplicate keys and indefinite lengths are refused too), `fmt` is not `"apple-appattest"`, `attStmt.x5c` does not hold the credential certificate and 1 to 3 CA certificates, a certificate does not parse, or `authData` is not RP ID hash, flags, counter, aaguid, credential ID, one COSE key and at most one extensions map, nothing after |
| 3 | `chain` | the credential certificate does not chain through the intermediate to Apple's App Attestation Root CA, valid at the request's time |
| 4 | `nonce` | `SHA-256(authData ‖ clientDataHash)` is not the octet string in the credential certificate's extension `1.2.840.113635.100.8.2` (a DER sequence holding `[1] EXPLICIT OCTET STRING`, parsed strictly) |
| 5 | `key` | the credential certificate's key is not P-256, or `SHA-256` of its uncompressed point (`04 ‖ X ‖ Y`) is not the key ID |
| 6 | `app` | `authData`'s RP ID hash is not `SHA-256` of one of `AppIDs` |
| 7 | `counter` | the sign count is not 0 |
| 8 | `environment` | the aaguid is not `"appattest"` followed by seven `0x00` bytes (production), or `"appattestdevelop"` with `AllowDevelopment` |
| 9 | `credential` | the credential ID is not the key ID |
| 10 | `category` | `authData`'s extensions carry `apple_validation_category_01` (a UInt32, 4 bytes little-endian) that is not 2 (TestFlight) or 4 (App Store); with `AllowDevelopment` also 3 (development signing) and 5 (ad hoc or enterprise). 0, 1 (the system), 6 (Developer ID), 7 to 9 and 10 are always refused |
| 11 | `version` | the extensions carry `apple_bundle_version_01` that is not a non-empty text |

- **Why 3 and 5 need `AllowDevelopment`.** Only the holder of the team's signing material can build an app whose RP ID
  hash is the team's app ID, so accepting categories 3 and 5 lets in no one outside the team. But a leaked development
  certificate and profile (a developer's Mac, a CI secret) could build a modified app that attests any
  `clientDataHash` and run it on a registered device, and that build can carry the production App Attest environment
  itself. The published app ships only through TestFlight and the App Store, and an Xcode-run build attests in the
  development environment anyway (refused at step 8), so production loses nothing.
- Steps 10 and 11 apply when the extensions are there; an older system attests without them. They cannot be
  stripped: the nonce covers the whole `authData`. No minimum version is enforced.
- **Any failure answers `400 attestation_invalid`, with the same body every time:**
  `{"error": "attestation_invalid", "message": "the app could not prove it is a genuine copy of an app this server
  accepts"}`. The log line `auth: an app connect attestation was refused` names only the check and the client
  address. Then, after a valid attestation, the code checks run as before, with their single `404 not_found`.
- **An accepted attestation is logged** at info level, `auth: an app connect attestation was accepted`, with the
  `category` (the number, absent when the extension was), `category_present`, `bundle_version_present` and the
  `environment` (`production` or `development`): nothing secret, no key ID, code, verifier or attestation. The first
  real TestFlight exchange confirms from it that the category mapping holds (TestFlight is expected to log
  `category=2`); a wrong mapping fails closed, refusing genuine users, never admitting strangers.
- **A failure never uses the grant up**: the attestation is checked before the transaction, which it never enters.
- The audit entry `auth.app-connect.exchange` gains `"attested_app": "<the matching app ID>"`.
- The rate limit is unchanged: 20 exchanges a minute per address, refused attestations included.
- **The root:** Apple's App Attestation Root CA, from
  `https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem` (P-384, valid 2020-03-18 to
  2045-03-15), SHA-256 fingerprint
  `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`, embedded as PEM
  (`TestAppAttestRoot` checks the fingerprint).

**Not done**, on purpose:

- *Assertions.* The attestation is the one proof, at the one step that hands over access; later requests ride the
  session the device link opens, as for any app.
- *The receipt and Apple's fraud metric.* They need a server-to-server call to Apple and a stored key per device.
  The receipt is read past, not verified or kept.
- *The key is not stored* ("a public key not already associated with another user" in Apple's guide): an attestation
  is useful once, bound to a single-use code.
- *macOS.* Apple's guide adds a check of the key's access-control blob (`1.2.840.113635.100.8.6`) for keys attested
  on macOS, where the RP ID is the signing identifier. The allowed apps are iPhone apps, and this check is not made:
  an operator whose app is also offered on Apple silicon Macs ("iPhone and iPad apps on Mac") should turn that
  availability off, or accept that an attestation from a Mac with System Integrity Protection off passes.

**Tests:** attestations built under a test root, intermediate and leaf, one refusal per check
(`TestAppAttestChecks`), the categories with and without `AllowDevelopment` (`TestAppAttestCategories`), production
and development (`TestAppAttestEnvironment`), the options (`TestAppAttestOptions`), the exchange end to end with the
test root injected (`TestAppConnectAttested`, `TestAppConnectAttestedLog`, `TestAppConnectNotAttested`), and the
browser's answers unchanged with the option set (`TestBrowserAnswersAreThoseOfV050`). The embedded root is pinned by
its fingerprint (`TestAppAttestRoot`). The repository carries no third-party attestation sample (Apple's has no
licence to redistribute); the production chain, Apple's real intermediate and the extension encoding, is proven on a
real device, with the first TestFlight exchange. One oddity of Apple's published guide, for anyone comparing: its
"expected public key SHA256 hash" is not the key ID, although step 5 says it must be; the key ID equals `SHA-256` of
the uncompressed point, and that is what this code checks.

### Android Key Attestation

**Since v0.11.0, `auth.Options.AndroidAttest`** (it needs `AppConnect`; `auth.New` refuses it without). The same
protection as [App Attest](#app-attest), for an Android app: the exchange hands a device link only to a genuine copy
of an allowed Android app, on a phone whose secure hardware vouches for it. The app proves itself with
[Android Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation): it generates
a key in the Android Keystore with the exchange's client data hash as the key's attestation challenge, and sends the
key's certificate chain. The phone's TEE or StrongBox signs, in that chain, the challenge, the package and signing
certificates of the app that asked for the key, and the state the phone booted in. The server verifies the chain
offline against Google's hardware attestation roots, which are built into the code. No call goes to Google; Play
Integrity is not used (its verdicts are decrypted by Google's servers, one call per exchange).

```go
auth.Options{
	// …
	AppConnect: true,
	AppAttest:  &auth.AppAttest{AppIDs: []string{"ABCDE12345.org.example.familyapp"}}, // the iOS app; optional
	AndroidAttest: &auth.AndroidAttest{
		Apps: []auth.AndroidApp{{
			Package:     "org.example.familyapp",
			CertDigests: []string{"9F:86:D0:81:88:4C:7D:65:9A:2F:EA:A0:C5:5A:D0:15:A3:BF:4F:1B:2B:0B:82:2C:D1:5D:6C:15:B0:F0:0A:08"},
		}},
		Revoked: nil, // or the Revoked method of Google's status list, which the application keeps fresh (below)
	},
}
```

- **Apple only, Android only, or both.** The two options are independent. With both set the exchange takes either
  attestation, told apart by `attestation_format`; with one set, the other kind is refused like a missing one.
- **Set:** discovery says `"android_key_attestation": true`, and the exchange requires an attestation, App Attest or
  this one.
- **Unset (nil):** the exchange never reads `attestation_format` or `certificate_chain`, even malformed ones, and
  discovery has no `android_key_attestation` key: the document and every answer are byte for byte those of a hub
  without the option, and the iPhone app that people already have works unchanged
  (`TestAppConnectAppleUnchangedWithoutAndroid`).
- `Package` is the application ID. `CertDigests` are the SHA-256 digests of the certificates the app is signed with:
  64 hexadecimal digits, optionally in pairs separated by colons, either case (as `apksigner verify --print-certs` and
  the Play Console print them). An app distributed through Google Play with Play App Signing is signed with the **app
  signing key** (Play Console, "App integrity"), not the upload key: list that one, and the upload key's too if the
  same package is also installed from a build of your own. `auth.New` refuses a malformed package or digest and a
  duplicate. Several apps may be listed (a hub that also accepts a self-built copy).

**The binding** is App Attest's, byte for byte: the app passes the 32 bytes of

```text
clientDataHash = SHA-256("mcp-gatekeeper-app-connect-v1\n" + <public_url> + "\n" + <code> + "\n" + <verifier>)
```

to `setAttestationChallenge`, with `<public_url>` as discovery prints it. The code is single-use and the hash names
one hub, so a chain replayed, or presented at another hub, fails; the server keeps no key.

**The app**, for each exchange with a hub whose discovery says `android_key_attestation: true` (after the callback,
with the code and the verifier):

```kotlin
val alias = "app-connect"
val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
    .setDigests(KeyProperties.DIGEST_SHA256)
    .setAttestationChallenge(clientDataHash) // the 32 bytes above
    .build()
KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }
    .generateKeyPair()
val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
val chain = keyStore.getCertificateChain(alias).map { base64url(it.encoded) } // the key's certificate first
keyStore.deleteEntry(alias)
```

StrongBox is optional: `setIsStrongBoxBacked(true)`, falling back to the TEE on `StrongBoxUnavailableException`;
both pass. The key is used for nothing else and is deleted after the exchange. A phone without hardware attestation,
or one the server refuses (below), cannot connect this way: the app says the phone cannot prove the app is genuine,
and offers the other ways in (a device link from the web or another phone, an invite, a recovery link).

```http
POST /api/auth/app-connect/token
Content-Type: application/json
X-Family-Hub: 1
User-Agent: FamilyHub/1.0.0 (Pixel 9; Android 16)

{"code": "<43 characters>", "verifier": "<43 characters>",
 "attestation_format": "android-key",
 "certificate_chain": ["<base64url DER of the key's certificate>", "<the attestation key's>", "…", "<the root>"]}
```

- `attestation_format` says which proof the body carries. `"android-key"` is this one. Absent, `null` or
  `"apple-appattest"` is App Attest, which is what the iPhone app sends today (no field). Any other value is
  refused. The two names are the WebAuthn attestation statement format identifiers of the two mechanisms. An
  `android-key` body carries no `key_id` or `attestation`; an App Attest body's `certificate_chain` is not read.
- `certificate_chain` is the chain as `KeyStore.getCertificateChain` answers it, the key's certificate first and the
  device's copy of the root last (sending it without the root works too): 2 to 6 entries, each the DER of one
  certificate of at most 8 KiB, in base64url without padding, within the 64 KiB a request body may have (a real
  chain is 5 to 8 KB).

**The checks**, in this order, before any check of the code ([androidattest.go](../auth/androidattest.go)). They
follow Google's guide and its verification library ([android/keyattestation](https://github.com/android/keyattestation)):

| # | Check (the name logged) | Refused when |
|---|---|---|
| 0 | `format` | `attestation_format` is not one of the two names (or not a string), or it is App Attest's while `AppAttest` is unset |
| 1 | `body` | the body also carries `key_id` or `attestation`; `certificate_chain` is not an array of strings, has fewer than 2 or more than 6 entries, or an entry is empty, holds a character outside the base64url alphabet (a line break included), does not decode, or is longer than 8 KiB |
| 2 | `object` | an entry is not one X.509 certificate in DER |
| 3 | `chain` | once the last certificate is set aside when it is self-issued (the device's copy of a root, never trusted), a certificate is not issued, by name and signature, by the next one, or the last is not issued by one of the built-in roots; a signature uses SHA-1 or MD5; a certificate other than the key's own is outside its validity at the request's time; a certificate above the attestation key's is not marked a CA (basic constraints); fewer than 2 or more than 4 certificates remain (a remotely provisioned chain has 4 below the root, a factory one 3) |
| 4 | `revoked` | `Revoked` is set and answers true for the serial number of a certificate of the chain (the key's own included, the root not) |
| 5 | `extension` | the key attestation extension (`1.3.6.1.4.1.11129.2.1.17`) is missing from the key's certificate or present in another certificate; it is not DER, with nothing after it; an authorization list is not a sequence of at most 64 `[tag] EXPLICIT` values without a repeated tag; the root of trust is not a sequence of 3 or 4 elements as the schema says, or the attestation application ID not as the schema says; the application ID differs between the two lists; it lists more than 32 packages or 10 digests |
| 6 | `challenge` | `attestationChallenge` is not the client data hash |
| 7 | `security_level` | `attestationSecurityLevel` or `keyMintSecurityLevel` is not `TrustedEnvironment` (1) or `StrongBox` (2): a software key is refused |
| 8 | `boot` | the hardware-enforced list has no `rootOfTrust`, or `deviceLocked` is false, or `verifiedBootState` is not `Verified` (0) |
| 9 | `app` | the attestation application ID (in the software-enforced list, where the platform puts it, or the hardware-enforced one) is missing or does not list exactly one package; the package is not one of `Apps`; it has no signing certificate digest, or one that is not among that app's `CertDigests` |

- **Only the key's certificate may carry the extension.** Google's guide warns that only the extension nearest the
  root was made by the secure hardware: one further down was made by whoever holds an attested key, extending the
  chain to forge a description. A chain extended that way is refused at `extension`.
- **The attestation key's certificate need not be a CA.** Factory-provisioned ones of retail phones are marked
  `CA:FALSE` (the Xperia 10 III chain below), and Google's verifier checks no basic constraints; the CAs above it
  must be marked as CAs. A certificate signed by an attested key is stopped by the extension rule above.
- **The key's own certificate is not checked for time.** The device writes its validity by its own clock (Google's
  verifier skips it too); every other certificate is checked at the request's time, which includes the short-lived
  certificates of remotely provisioned keys, as Google requires.
- **Any failure answers `400 attestation_invalid`, with App Attest's body, byte for byte.** The log line `auth: an
  app connect attestation was refused` names the check, `format=android-key` (except for `format` itself) and the
  client address. **A failure never uses the grant up**, and the rate limit is the exchange's (20 a minute per
  address).
- **An accepted chain is logged** at info level, `auth: an app connect attestation was accepted`, with
  `format=android-key`, `security_level` (`tee` or `strongbox`, the lower of the two levels), `attestation_version`
  and `revocation_checked`; never a certificate, code or verifier. `revocation_checked` says only that `Revoked` is
  set: a hook whose list never loaded checks nothing, so log the list's age and size where you refresh it.
- **The two security levels may differ** (a StrongBox attestation of a key KeyMint keeps in the TEE): both are
  accepted when each is TEE or StrongBox, and the lower one is logged. Google's verifier, by default, wants them
  equal; nothing here depends on which secure element holds the key, which is used for nothing else.
- The audit entry `auth.app-connect.exchange` gains `"attested_app": "<the package>"` and `"attestation_format":
  "android-key"` (an App Attest exchange's entry is unchanged).
- **The roots**, both of the ones Google lists as current under "Root certificates" (and serves at
  `https://android.googleapis.com/attestation/root`), embedded as PEM; `TestAndroidAttestRoots` checks the
  fingerprints:
  - `SERIALNUMBER=f92009e853b6b045`, RSA 4096, valid 2022-03-20 to 2042-03-15, SHA-256
    `CE:DB:1C:B6:DC:89:6A:E5:EC:79:73:48:BC:E9:28:67:53:C2:B3:8E:E7:1C:E0:FB:E3:4A:9A:12:48:80:0D:FC`. The roots
    Google lists as previously issued carry the same name and key, so a chain a phone received under one of them (the
    2016 copy, expired in May 2026, included) verifies under this one.
  - `CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US`, P-384, valid 2025-07-17 to 2035-07-15, SHA-256
    `6D:9D:B4:CE:6C:5C:0B:29:31:66:D0:89:86:E0:57:74:A8:77:6C:EB:52:5D:9E:43:29:52:0D:E1:2B:A4:BC:C0`. It signs
    attestation chains from 2026-02-01.

**The policies**, chosen to fail closed:

- **A locked bootloader and a verified system, nothing else.** The package and the signing certificates come from the
  Android system, not from the secure hardware: Google's schema says they can be trusted only while the bootloader is
  locked and the boot state is `Verified`. On an unlocked phone, or under a system the user signed with their own key
  (`SelfSigned`: GrapheneOS and other systems that relock with a user key), whoever controls the system can make it
  name the allowed app, and a hostile app's maker could run such a phone of their own to attest the code and verifier
  it got from the victim's phone. Such phones are refused at `boot` and connect with a device link instead.
- **Revocation is the application's to supply.** Nothing is fetched. Google revokes attestation keys that leaked
  (factory-provisioned keys extracted from phones and traded as "keyboxes", which forge any description, a locked and
  verified boot included) by listing their serial numbers in its status list. Without `Revoked`, a chain signed with a
  leaked key passes. `auth.ParseAndroidStatusList` reads the list Google serves at
  `https://android.googleapis.com/attestation/status`; the application fetches it (its `Cache-Control` says how
  often), or has the operator drop it into a file, and passes the parsed list's `Revoked`, swapping it on refresh
  behind an `atomic.Pointer` of its own. `REVOKED` and `SUSPENDED` both refuse. A list that fails to refresh keeps the
  last one.
- **Expired factory chains are refused.** Google advises to keep trusting factory-provisioned chains whose
  certificates expired (phones launched before 2021). This check does not: leaks affect only factory-provisioned keys,
  an expired one can no longer be replaced, and a phone that old connects with a device link. Remotely provisioned
  keys (the only kind on phones that launch with Android 16, and used by many earlier ones) are renewed every few
  weeks and pass.
- **One package.** An application ID lists several packages only for apps that share a Linux user ID, which requires
  the same signing certificate; the allowed apps do not share one.

**Not done**, on purpose:

- *Play Integrity.* A call to Google for every exchange; the gatekeeper makes no outgoing call for this check.
- *The provisioning information extension* (`1.3.6.1.4.1.11129.2.1.30`: a device reported lost, the certificates
  issued to it). Not read.
- *A minimum patch level or OS version.* The extension carries them; no minimum is enforced, as for App Attest's
  bundle version.
- *The key is not stored*, as for App Attest: a chain is useful once, bound to a single-use code. For the same reason
  its `origin` (generated or imported) and purposes are not checked: the key signs nothing; only its attestation
  counts.
- *Chains made with an attestation key of the app's own* (`ATTEST_KEY`): refused at `extension`, as Google's verifier
  refuses them.
- *Signature algorithms Go's `crypto/x509` does not verify* (a chain signed with ML-DSA, should one appear): refused at
  `chain`. Chains are signed with ECDSA or RSA today, an ML-DSA key's included.

**Tests:** chains built under a test root, intermediate and attestation key, one refusal per check
(`TestAndroidAttestChecks`), the accepted variants (`TestAndroidAttestValid`), the options
(`TestAndroidAttestOptions`), the status list (`TestAndroidStatusList`), the exchange end to end with Apple and Android
mixed up (`TestAppConnectAndroidAttested`), Apple only, Android only and both (`TestAppConnectAttestationOptions`), the
hub without the option (`TestAppConnectAppleUnchangedWithoutAndroid`), and the browser's answers unchanged
(`TestBrowserAnswersAreThoseOfV050`). Chains of real phones from Google's verification library (Apache 2.0, source and
licence in [auth/testdata/android-key-attestation](../auth/testdata/android-key-attestation/README.md)) pass or fail as
they should (`TestAndroidAttestRealChains`): Pixel 9 Pro TEE and StrongBox under the RSA root, a Pixel 9a under the
2026 EC root, a Pixel 3 factory chain under the 2016 copy of the root (refused at `boot`: its bootloader is unlocked), an Xperia
10 III factory chain whose attestation key certificate is `CA:FALSE` (accepted while valid, refused at `chain` once
expired),
an Android software attestation (refused at `chain`), a malformed root of trust (refused at `extension`), and the
same chains when expired, revoked, for another challenge, package or certificate. `FuzzAndroidKeyDescription` and
`FuzzAndroidChain` feed the parser and the verification arbitrary bytes. A chain from the Android app itself, on a
real phone and through Google Play's signing, is still to be checked with the first build.
## Deleting your own account

**Status: unreleased (after v0.9.0).** A signed-in person deletes their own account, from the web or from a native
app: an app store asks this of every app where people create accounts, and here people create theirs by joining with
an invite. The route exists only with `people.Options.SelfDelete` on (default off; with it off every answer is
v0.9.0's, byte for byte).

### Who may

- **A member:** always.
- **An owner:** while another **active** owner of the same account remains (co-owners, `people.Options.CoOwners`; the
  superadmin, as the owner of their own account, counts). The account's last active owner is refused with `409
  last_owner`: deleting the account (`DELETE /api/account`, "Delete everything") is how they leave.
- **The superadmin:** never, `409 superadmin`. The operator manages that access on the server (`reset-access`, a new
  setup link).
- Only the viewer: the route takes no id, and no field of the body names a person.

### How a client finds it

`GET /api/account` carries one more top-level key, only while the option is on:

```json
{"id": "acc_family2222222222", "name": "The Example Family", "members": [ … ], "invites": [],
  "self_delete": "allowed"}
```

| `self_delete` | Meaning | The client shows |
|---|---|---|
| absent | the option is off: the route answers `404` | nothing |
| `"allowed"` | the viewer may delete their account now | "Delete my account" with the confirmation |
| `"last_owner"` | the viewer is the account's last active owner | why not, and the way to delete the account instead |
| `"superadmin"` | the viewer is the superadmin | why not |

The value is computed for the viewer at the time of the request; `DELETE /api/me` checks again (another owner may have
left meanwhile). `self_delete` joins the keys an application's `AccountFields` may not use (only while the option is
on). Discovery does not mention the feature: the account answer is where a client learns it, as it learns about
"Restore access" from `recovery` on the member rows.

### `DELETE /api/me`

Session (a cookie, or `Authorization: Session <token>`), the CSRF header, and a step-up.

```http
DELETE /api/me HTTP/1.1
Host: hub.example.org
Authorization: Session <token>
X-Family-Hub: 1
Content-Type: application/json

{"confirm": "Bella"}
```

`confirm` must equal the person's own display name (`GET /api/me` → `person.name`) exactly, as `DELETE /api/account`
takes the account's name. The client trims what the person typed; the server compares as is.

| Case | Answer |
|---|---|
| deleted | `204`, no body. A cookie session gets `Set-Cookie: <SessionCookie>=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`; a native session gets no cookie header. |
| no session | `401 no_session` |
| no CSRF header, or a cross-site request | `403 forbidden` |
| the last active owner | `409 last_owner`, `{"error":"last_owner","message":"you are the last owner of the account: delete the account instead"}` |
| the superadmin | `409 superadmin`, `{"error":"superadmin","message":"the superadmin cannot delete their own account here: the operator manages it on the server"}` |
| no fresh step-up | `403 step_up_required` |
| `confirm` missing, wrong, or not a string; no body | `400 invalid` |
| the session ended while the request ran | `401 no_session`, nothing deleted ([requests in flight](#requests-in-flight)) |
| the option is off | `404` (the route is absent; the application's not-found answer) |

The order of the checks: session and CSRF, then the refusals (`409`, before step-up, so a passkey prompt never comes
before a "no"), then step-up, then the body. A client that read `self_delete` first never meets the `409`s except in a
race.

**What goes**, in one transaction, exactly as when an owner removes a member (`DELETE /api/account/members/{id}`):
the person, their passkeys, every session of theirs (this one and the other devices', browser and app), their OAuth
grants and tokens, and whatever the application deletes with a person (`store.Cascade.DeletePerson`, and an
application's own `PersonStore.Delete` wrapper), and the one-time links bound to them: their device links and app
connect grants, the recovery links made for them, and the recovery links they made for someone else (dead without
their issuer). The account, its other people and its data stay; member and owner invites the person made stay and
keep working (redeeming them never looks at their maker), as after a removal. The application's `Eraser` is not
called: that is for a whole account.

**Audit**, in the account: `account.member.leave`, actor and target the person, detail `{"role": "member"}` or
`{"role": "owner"}`, the client's address, and the person's name as it was (`actor_name` in the audit API, after they
are gone).

**Two owners at once:** the transaction locks the account's other owners (`store.PersonStore.Lock`) before it deletes
the person, so two co-owners leaving at the same moment cannot both go: one succeeds, the other gets `409 last_owner`,
on SQLite and on MongoDB (`storetest` `LockLastOwner`).

**After it** the token is dead: the next request with it is `401 no_session`. A native app forgets the hub's session
and the person's local data of it, and goes back to its start screen. The web UI goes to `/account/deleted?me=1`, the
farewell page.

The Go side for an application's own use: `(*people.Service).Leave(ctx, account, person, ip)` applies the same rules
and effect without the HTTP checks (no confirmation, no step-up); `people.ErrLastOwner` and
`people.ErrSuperadminLeave` are its refusals.

## The app authenticator

On a server whose domain is not built into the app, the app is itself the WebAuthn authenticator and client. This is
what it produces, byte for byte. A shared test vector ([below](#the-test-vector)) pins it on both sides.

### Keys and credential ids

- One P-256 key per (RP ID, user handle). The app keeps it with the credential id, the RP ID, the origin and the user
  handle.
- The private key is a CryptoKit `P256.Signing.PrivateKey`, kept in the iCloud Keychain (synchronizable). Before every
  signature the app asks for device-owner authentication (Face ID, or the passcode). Only then does it set UV, with one
  exception: the registration that redeems the device link of an app connect exchange
  ([why](#the-apps-key-without-a-second-prompt)).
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

The AAGUID, like the User-Agent of a session, is a hint a client can claim: with `attestation: "none"` it is whatever
the authenticator writes, so a software authenticator on a laptop can report the app's. A passkey named and marked
as the app's, or a session labelled after it, is not proof that the app made it. The server stores no proof either;
the person judges the rows by their dates and by what they remember adding.

### Domains built into the app

On a server whose RP ID is in the app's Associated Domains (`webcredentials:`), the app uses the platform passkey API
(`ASAuthorizationPlatformPublicKeyCredentialProvider`), whose passkeys live in the system's password manager. It sends
the same credential JSON, built from the platform's `rawClientDataJSON`, `rawAttestationObject` or
`rawAuthenticatorData`, `signature`, `userID` and `credentialID`, to the same endpoints, with
`session_transport: "header"`.

The app uses the platform API **only** when the hub's origin is exactly `https://<built-in domain>` (the default port)
and the discovery document's `rp_id` equals that host. In every other case it uses its own authenticator, and it
builds the platform request only from that verified pair, never from an `rp_id` a server names
([why](#a-server-that-claims-a-built-in-domain)).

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
    "recovery": true,
    "app_connect": true,
    "app_attest": true,
    "android_key_attestation": true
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
| `recovery` | bool | `auth.Options.Recovery` is on (turn it on together with `people.Options.Recovery`). |
| `app_connect` | bool, only when `true` | `auth.Options.AppConnect` is on: the app connects through the sheet ([app connect](#app-connect)). Absent, not `false`, while it is off, so the document is v0.5.0's. `native_level` stays `1`: the change is additive. |
| `app_attest` | bool, only when `true` | `auth.Options.AppAttest` is set: the app connect exchange needs an App Attest attestation over `public_url`, the code and the verifier ([App Attest](#app-attest)). Absent while unset. |
| `android_key_attestation` | bool, only when `true` | `auth.Options.AndroidAttest` is set: the app connect exchange needs an attestation and accepts an Android Key Attestation chain over the same hash ([Android Key Attestation](#android-key-attestation)). Absent while unset. An Android app on a hub with `app_attest` but without this key cannot use app connect. |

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
- **Which sign-in the app uses** is the app's decision, not the document's: the platform passkey API only when the
  hub's origin is exactly `https://<built-in domain>` (the default port) and `rp_id` equals that host; its own
  authenticator in every other case ([domains built into the app](#domains-built-into-the-app)).
- The app checks that the link it came from has the same origin as `gatekeeper.public_url`; it refuses a mismatch.
- The app refuses a document whose `rp_id` is neither the host of `public_url` nor a parent domain of it at a label
  boundary: `rp_id` `example.org` for the host `hub.example.org` is fine; `evil.net` or `ample.org` is not.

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
<scheme>://open?hub=<percent-encoded public URL>[&kind=invite|device|recovery|connect]
familyhub://open?hub=https%3A%2F%2Fhub.example.org&kind=device
```

`kind=connect` (v0.6.0) asks the app to start [app connect](#app-connect) with that hub. The callback of an app connect
sheet is the one custom-scheme URL that carries a value of the server's, a code that is worthless without the app's
verifier ([why](#app-connect-device-code-phishing-and-the-callback)):

```text
<scheme>://connect?code=<code>&state=<state>&iss=<percent-encoded origin of the page>
<scheme>://connect?error=cancelled&state=<state>&iss=<percent-encoded origin of the page>
familyhub://connect?code=…&state=…&iss=https%3A%2F%2Fhub.example.org
```

- The scheme is an application setting (Family Hub's `FH_APP_SCHEME`, the UI package's `appLinks.scheme`); the
  gatekeeper's Go code has no scheme.
- **It never carries a token** ([why](#custom-scheme-hijacking)). `kind` only chooses the app's words ("paste the
  device link you copied"). Without `kind`, the link just opens that server in the app.
- `hub` must parse as an origin: `https`, a host, an optional port, nothing after it.

### "Open in the app" on a web page

**Superseded in v0.6.0** by [app connect](#app-connect): the UI package's pages offer only
`<scheme>://open?hub=<public URL>&kind=connect` (the `/join` done screen and the Passkeys page), and no copy control
or paste path ([the page and the app](#the-page-and-the-app)). On iPhone and iPad; on an Android phone too when the
application sets `appLinks.android`, without the App Store link. What follows is v0.5.0's.

With `appLinks` set, the UI package's `/join` page (invites and device links) and the device-link page offer "Open in
the app" and "Get the app" (`appLinks.appStoreUrl`). "Open in the app" only navigates to
`<scheme>://open?hub=<public URL>&kind=<kind>`: it copies nothing. Whichever app owns the scheme opens, and the scheme
URL carries no token.

- The link is copied only with the page's own copy control, an explicit tap, whose words name the one app to paste it
  into.
- **Recovery links get no "Open in the app"**: they are the most valuable token. Scanning the QR code from another
  screen works, and so do universal links on the built-in domains.
- The app offers to paste the link through a system paste control only (`UIPasteControl`, no programmatic read), and
  accepts the pasted link only when its origin equals the `hub` the scheme link named.

On a domain built into the app, a universal link opens the app directly and nothing needs pasting.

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
| `<scheme>://open?hub=…[&kind=…]` | the scheme is the app's; `hub` is an `https` origin; `kind` absent or one of the four | server origin, kind hint, **never a token** (a `t` parameter is ignored) |
| a QR payload | one of the two above | the same |
| a pasted web link, after a scheme link | the first row's form, taken from a system paste control, and its origin equals the `hub` the scheme link named | server origin, token |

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

**Whoever holds a review token gets the person's full role, not only "made-up data":** for a demo seeded this way,
the superadmin's, which in the embedding application may mean deploying and stopping its components, setting their
secrets, and reading its logs and alerts. So a demo server must hold nothing else:

1. limit what the application may deploy there (for a multi-module hub, the example module only);
2. run it on a host, or at least a container runtime and a user, of its own;
3. give it no credentials beyond its own (its tunnel);
4. rotate the review tokens after each review.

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
	// CredentialID is the passkey that opened the session (v0.7.0); empty when unknown.
	CredentialID []byte
}

// SessionID is the public id of the session with this IDHash (see "The public session id").
func SessionID(idHash []byte) string

const (
	InviteDevice     InviteKind = "device"      // adds a passkey to PersonID, made by that person
	InviteRecovery   InviteKind = "recovery"    // replaces PersonID's passkeys, made by CreatedBy
	InviteAppConnect InviteKind = "app-connect" // v0.6.0: an app connect grant of PersonID; never a link
)

type Invite struct {
	// ... as before ...
	PersonID  PersonID // device: the person; recovery: the target; app-connect: who approved; empty for the others
	Challenge string   // v0.6.0, app-connect: base64url(SHA-256(verifier)); empty for the other kinds
	AppGrant  string   // v0.6.0, a device link made by an app connect exchange: the grant's id; empty otherwise
	// v0.6.0, app-connect: the client address of the approval, for the exchange's audit entry; empty otherwise
	ApprovedFrom string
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

Both also gain `Lock`, a write that changes nothing a read returns (`ErrNotFound` for an unknown record). MongoDB
transactions conflict only when they write the same document, so the rules that read some records and then add one
(at most five pending device links, one live recovery link) lock the person first, and the writes that must not
outlive their session lock the session ([requests in flight](#requests-in-flight)):

```go
type SessionStore interface {
	// ...
	Lock(ctx context.Context, idHash []byte) error
}

type PersonStore interface {
	// ...
	Lock(ctx context.Context, id core.PersonID) error
}
```

`InviteStore` keeps its methods; `Create`, `Peek`, `Consume` and `ListByAccount` carry `PersonID`. The conformance
suite (`store/storetest`) gains cases for `Kind`, `PersonID`, `ListByPerson`, `SetRecoveryNotice` (kept by `Rename`,
`SetAccess` and `Disable`) and `Lock` (concurrent lock-read-insert transactions leave one record). Every adapter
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

### SQLite: migration 4, "app connect" (v0.6.0)

```sql
ALTER TABLE gk_invites ADD COLUMN challenge TEXT NOT NULL DEFAULT '';
ALTER TABLE gk_invites ADD COLUMN app_grant TEXT NOT NULL DEFAULT '';
```

An app connect grant is a row of `gk_invites` (kind `app-connect`, `token_hash` the code's sha256, `person_id` and
`created_by` the person) with its challenge; the device link of an exchange names the grant in `app_grant`. Every
existing invite reads with both empty. Expired grants are purged with the other invites.

### SQLite: migration 5, "app connect: the approving address" (v0.6.0)

```sql
ALTER TABLE gk_invites ADD COLUMN approved_from TEXT NOT NULL DEFAULT '';
```

A grant keeps the client address it was approved from; every other invite, and a grant made by v0.6.0-rc.2, reads
with it empty (the exchange then audits `"approved_from": ""` and `"address_changed": "true"`).

### SQLite: migration 6, "session: the passkey that opened it" (v0.7.0)

```sql
ALTER TABLE gk_sessions ADD COLUMN credential_id BLOB;
```

Nullable and additive: a session of v0.6.0 reads it empty, and nobody is signed out.

### MongoDB: no migration

New optional fields, written only when they have a value, so existing documents keep their bytes:

| Collection | Field | Written when | Missing means |
|---|---|---|---|
| `sessions` | `kind` | `"app"` only | `browser` |
| `sessions` | `credential_id` (v0.7.0, binary) | the session's passkey is known | none |
| `invites` | `person_id` | device and recovery links, app connect grants | none |
| `invites` | `challenge` (v0.6.0) | app connect grants | none |
| `invites` | `app_grant` (v0.6.0) | device links made by an app connect exchange | none |
| `invites` | `approved_from` (v0.6.0) | app connect grants | none |
| `people` | `recovery_notice` `{at, by, by_name}` | a recovery was redeemed; removed with `$unset` on acknowledgement | none |
| `people`, `sessions` | `locks` (a number) | `Lock` increments it; nothing reads it | none |

An app session's `_id` is `sha256("app" || 0x00 || token)`; a browser's stays `sha256(token)`.

No new index: a person's sessions use the existing `person_id` index; links are listed per account (`account_id`) and
filtered in the process.

## Errors

New codes: `recovery_refused`, (v0.6.0) `attestation_invalid`, and (v0.10.0) `last_owner` and `superadmin`.
Everything else uses the existing codes of `httpsec` and `auth`.

| Code | Status | Where | Meaning |
|---|---|---|---|
| `recovery_refused` (new, `people.CodeRecoveryRefused`) | 403 | `POST …/recovery` | The chain does not allow this issuer to recover this person: yourself, a superadmin, an inactive person, a role it does not allow. Its own code, not `forbidden`, which a CSRF refusal answers too. |
| `invalid` | 400 | `login/finish`, `register/finish` | `session_transport` is unknown, or `"header"` while native sessions are off or from a request with a browser's headers (`Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`) |
| `no_session` | 401 | every write that hands out access | the session ended while the request ran ([requests in flight](#requests-in-flight)) |
| `conflict` | 409 | `POST /api/me/device-links` | five device links are pending already |
| `not_found` | 404 | link routes | an unknown, used, withdrawn or expired link, or one whose rules no longer hold; an unknown session id; a person outside the route's reach |
| `invalid` | 400 | `POST /api/me/app-connect` (v0.6.0) | a native client's session, or a challenge that is not 43 base64url characters |
| `conflict` | 409 | `POST /api/me/app-connect` (v0.6.0) | five grants of the person are live already |
| `invalid` | 400 | `POST /api/auth/app-connect/token` (v0.6.0) | a request with a browser's headers (`Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`) |
| `not_found` | 404 | `POST /api/auth/app-connect/token` (v0.6.0) | every refusal of the code, the verifier or the person, with one message |
| `attestation_invalid` (`auth.CodeAttestationInvalid`) | 400 | `POST /api/auth/app-connect/token` with `auth.Options.AppAttest` (v0.6.0) | the App Attest attestation is missing or did not verify, with one message whatever check failed; checked before the code, which stays live ([App Attest](#app-attest)) |
| `last_owner` (`people.CodeLastOwner`) | 409 | `DELETE /api/me` (v0.10.0) | the viewer is the account's last active owner; they delete the account instead ([deleting your own account](#deleting-your-own-account)) |
| `superadmin` (`people.CodeSuperadmin`) | 409 | `DELETE /api/me` (v0.10.0) | the viewer is the superadmin, whose access the operator manages on the server |

**What a native client must handle:**

| Code | Status | The client does |
|---|---|---|
| `no_session` | 401 | sign in again (one system prompt), then repeat the request once |
| `step_up_required` | 403 | step up (`stepup/begin`, the prompt, `stepup/finish`), then repeat the request once |
| `forbidden` | 403 | stop: the role does not allow it, or the CSRF header is missing (a client bug) |
| `access_ended` | 403 | at sign-in: the person's term has ended; ask the owner |
| `recovery_refused` | 403 | explain; do not retry |
| `last_owner`, `superadmin` | 409 | at `DELETE /api/me`: explain why not (the last owner: point to deleting the account); do not retry |
| `not_found` | 404 | for a link: "this link is not valid any more"; otherwise refresh the screen |
| `conflict` | 409 | the message says what (a passkey already registered, the last passkey, too many pending links) |
| `invalid` | 400 | for a ceremony: start it again; otherwise the message names the field |
| `attestation_invalid` | 400 | at the app connect exchange: this copy of the app, or this phone, could not prove itself (App Attest or Android Key Attestation); say so in the app's own words, do not retry the same attestation |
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
scanner, a universal link (bound to the app by the server's AASA), or the clipboard after the person's explicit copy.
"Open in the app" copies nothing ([why](#open-in-the-app-on-a-web-page)): copying the token and then handing control
to whichever app owns the scheme, with a message to paste it there, would give a hostile owner of the scheme the token
one "Allow Paste" later. Since a collision is
harmless, the scheme need not be unique, though a reverse-DNS scheme is still the better choice for a new app.

### Each link channel

| Channel | Attacker and access | Could | Mitigation |
|---|---|---|---|
| QR code on a screen | someone who sees or photographs it | redeem the link first | single use; 24 hours; the issuer withdraws it; the real redemption then fails as "used", and the person checks their passkeys; for recovery, hand it over in person |
| Universal link | none beyond the link's holder | | the system opens only the app the server's AASA names |
| Custom scheme | another app with the same scheme | learn the server's address | no token in it (C above); "Open in the app" copies nothing, and recovery links do not offer it |
| Copy and paste, sharing in a messenger | whoever reads the chat, its cloud backup or the clipboard | redeem the link first | single use, 24 hours, withdraw; the link is copied only by the explicit copy control, whose words name the one app to paste it into; the app takes it only from a system paste control and only when its origin is the server the scheme link named; the app clears the clipboard item it used. Residual: a hostile app that owns the scheme and that the person, told to paste, pastes into anyway; recovery links, the most valuable, never take this path |
| A link to another server | a phisher | make the person join a look-alike server and type secrets into its setup screens | the app shows the address and asks before saving a new server; keys are per RP ID, so the real server's passkeys are never used there |

### A server that claims a built-in domain

The app uses the platform passkey API only for a hub whose origin is exactly `https://<built-in domain>` and whose
`rp_id` is that host, and refuses an `rp_id` that is not the host of `public_url` or a parent domain of it
([discovery](#discovery)): otherwise any server could claim a built-in domain as its `rp_id` in discovery, have the
system sheet offer the person's real passkey of that domain, and relay the assertion to the real hub.

### The new endpoints and objects

| Threat | Attacker and access | Could | Mitigation |
|---|---|---|---|
| A stolen app session token | malware on the phone or a leaked backup | act as the person for at most 12 hours idle, 7 days in all | kept in the Keychain, this device only, never synced or logged; no new step-up without the passkey, so no new passkey, device link, recovery or removal once the sign-in is 5 minutes old (a fresh sign-in counts as a step-up for 5 minutes); "Where you are signed in" ends it, as do "sign out on other devices" and deleting the app's passkey, which also withdraw the person's pending device links; a request of the token that is in flight when it ends writes nothing ([requests in flight](#requests-in-flight)); stored hashed apart from cookies, so it is never a cookie |
| A browser script asking for the header transport | an injected script on the server's own origin | carry a session token away | `session_transport: "header"` is refused on a request with a browser's headers (`Origin`, `Sec-Fetch-*`); in a browser the session stays an `HttpOnly` cookie |
| A client that claims to be the app | anyone redeeming a link or signing in from a laptop | have their passkey named and marked as the app's, and their session labelled after it | the AAGUID and the User-Agent are hints, shown as such; the model and system of a User-Agent are restricted to letters, digits, space and `.,_-`; the person judges the rows by their dates |
| The app's synced key on every device of the account | anyone who unlocks another device signed in to the same account, or who takes over that account and a device passcode | sign in as the person | device-owner authentication before every signature; deleting the passkey on the web removes it for every device (BE = 0 means the server cannot tell it syncs, which changes nothing it checks); a recovery wipes it |
| A device link used twice | whoever saw it after use | nothing | `Consume` is atomic; a used link is `404` everywhere, `POST /api/auth/token` included |
| `POST /api/me/device-links` with a stolen session | a session thief | add a device | needs a step-up, so the passkey, or a sign-in less than 5 minutes old; at most 5 pending, also under concurrency; audited; "sign out on other devices" and deleting a passkey withdraw every pending device link of the person |
| A recovery link sent to the wrong person | whoever redeems it | become the person: their family, connections and personal services, and connect assistants of their own as the person | the join page names who is restored and by whom; 24 hours; one live link per person; withdraw; while it is pending, the person sees it on their own `GET /api/me` (`pending_recovery`); the real person's keys stop working, they ask, and a new recovery ends the impostor's keys and sessions, **not** the AI connections the impostor made: a recovery keeps connections, so the notice after it lists the person's connections with their dates and the person ends the ones they do not know; every step audited in the account |
| An owner recovers a member to act as them | an owner | read the member's personal services as that member | accepted in a family by design (an owner can already remove and re-invite); opt-in per application; the member is signed out everywhere at once and, while the link is pending, sees it on their own `GET /api/me`; the notice goes to whoever redeems, so the member learns of it from their dead keys and the audit, which names the owner |
| An owner recovers a co-owner | an owner of the same account | take over the other owner | allowed: the chain says a co-owner recovers an owner, and the data has no "first owner", so it is symmetric ([decision](#decisions-on-the-open-points)); never the superadmin |
| The superadmin recovers an owner of another account | the superadmin | enter that family's data, which the superadmin otherwise never sees, and, as that owner, recover its members too | the decided chain; opt-in; with recovery on the superadmin also sees the names of other accounts' owners; every hop needs a step-up and is audited in that account; the owner is signed out everywhere; documented as the cost of turning recovery on |
| Requests in flight during a recovery | the holder of the old passkey or session | keep a device link, a passkey, a recovery link or an invite made right after the wipe | every such write checks the session again inside its transaction, with a write that conflicts on MongoDB ([requests in flight](#requests-in-flight)) |
| A recovery made before a role change | a former owner | restore someone they may no longer recover | the chain is checked again with today's roles at redemption |
| Recovery of the superadmin | anyone | | refused by the chain; only `reset-access` on the admin socket |
| Sessions list | the person | learn their own devices | own sessions only; ids derived from the hash, which no answer contains |
| `DELETE /api/me/sessions/{id}` with a stolen session | a session thief | sign the real person out | another session needs a step-up |
| The session token in an answer | a cache or a log | reuse it | `Cache-Control: no-store`; the request log has no headers or bodies; operators must not log `Authorization` at their proxy |
| A session token at the MCP door, or an access token at the account API | anyone holding one | use it on the other side | different schemes and different stores ([table](#the-mcp-door-refuses-sessions-and-the-other-way-round)) |
| Operator links | whoever reads the demo's review notes | join the demo as its superadmin, with that role's full powers in the embedding application | opt-in, socket only; the tokens never reach a log or the audit; a demo server holds nothing else and rotates the tokens ([conditions](#operator-links-a-demo-server)) |
| `POST /api/me/app-connect` with a stolen session | a session thief | approve an app of their own | needs a browser's session (a native token is refused) and a step-up, so the passkey or a sign-in less than 5 minutes old; at most 5 live; audited; withdrawn by "sign out on other devices" and deleting a passkey |
| An app connect code | whoever reads the callback URL (another app, a screen recording, a log on the phone) | exchange it | worthless without the verifier (PKCE); 2 minutes; single use; withdrawn with the device links ([below](#app-connect-device-code-phishing-and-the-callback)) |
| A hostile hub that bounces the sheet to the real hub (mix-up) | anyone who runs a server that passes the app's discovery and gets the person to open it in the app (a link, a QR code, "the hub moved") | have the real hub's code, and the app's verifier, sent to itself, exchange them at the real hub and add its own passkey to the person | the callback carries `iss`, the page's own origin, and the app drops a callback whose `iss` is not the hub it opened, before any exchange ([mix-up](#app-connect-mix-up-and-the-issuer)); the consent names the hub; the exchange's audit shows `address_changed` |
| An installed app, any scheme, no link needed | the maker of an app the person installed (a look-alike "Family Hub", or any app) | open its own sheet on the person's real hub with its own challenge, ride Safari's sign-in (one tap while it is less than 5 minutes old, else the person's passkey once, on the genuine site), get the code and exchange it: the full power of the device link below | **with App Attest (`auth.Options.AppAttest`) the exchange is refused**: it needs an attestation, over the hub, the code and the verifier, by a genuine copy of an allowed app, which the hostile app cannot get for another team's app ID ([App Attest](#app-attest)); **on Android, with Android Key Attestation (`auth.Options.AndroidAttest`), likewise**: the phone's secure hardware names the hostile app's own package and signing certificate ([Android Key Attestation](#android-key-attestation)). Besides, and alone on a hub without it: the system alert names the calling app; the consent names the app the hub expects, the hub and the person, and warns to continue only right after a sign-in or a scan in the app; a session the page made itself is signed out at once; 2 minutes, at most 5 live; audited; App Store review. Without App Attest not closed; what remains with it: see the [residual risk](#residual-risk-an-installed-app-any-scheme-no-link-needed) |
| The exchange from a page's script | an injected script on the site's origin | carry a device link away | refused with a browser's headers (`Origin`, `Sec-Fetch-*`), as the header transport; it would still need the code and the verifier |
| Guessing a code or a verifier | anyone | get a device link | 256-bit values; 20 exchanges a minute per address; one answer for every refusal; a wrong verifier does not burn the grant, which only spares the real app a race, not an attacker a guess |
| The device link of an exchange | whoever gets the token from the app, or exchanges a code with its verifier (the mix-up and installed-app rows above) | become the person: redeeming it opens a full session with a fresh step-up, so for 5 minutes the holder can also make more device links and grants, delete the person's other passkeys (locking them out) and, as an owner, issue recovery links | handed only to the holder of the verifier; 10 minutes; single use; redeemed only into a native (header) session, never a browser cookie; withdrawn like any device link; audited (`auth.app-connect.exchange`, `auth.device`); the new passkey and session show under Passkeys and "Where you are signed in" |

### App connect: device-code phishing and the callback

**Why a callback, not polling.** The other shape for "sign in on the web, use it in the app" is the device-code flow
(RFC 8628): the app opens or shows a page with a request id and polls the server until the person approves. Anyone
can make such a request and send its link to a victim; the victim, signed in, approves the attacker's request, and the
attacker's polling client gets the account (device-code phishing). With the callback, the code goes back through the
browser to the app that opened the sheet, on the victim's own phone, never to whoever made the request.

**PKCE.** The code alone is worthless: the exchange needs the verifier, which never leaves the app that made the
challenge. A code read from the callback URL, a log on the phone or a screen recording gets nothing. The verifier is
compared in constant time.

**Callback interception.** The callback uses the app's custom scheme, which any app can claim
([custom-scheme hijacking](#custom-scheme-hijacking)). `ASWebAuthenticationSession` hands a navigation to
`callbackURLScheme` to the session that started it, without the system's URL routing, so another app with the same
scheme does not get it from the sheet; and if it did, it would lack the verifier. Decision C ("no token in a
custom-scheme link") stands: the code is not a token, only half of one.

### Residual risk: an installed app, any scheme, no link needed

Any app installed on the person's phone can run the whole flow by itself. It needs neither the app's scheme (a sheet
hands the callback to the session that started it, whatever scheme it names) nor a phishing link (it opens the page
itself):

1. It makes its own verifier and challenge and opens `ASWebAuthenticationSession` at the person's real hub,
   `/connect-app#c=<its challenge>&s=…`, non-ephemeral.
2. The system asks "“<its display name>” wants to use hub.example.org to sign in". A look-alike can be called
   "Family Hub".
3. The page shows the real hub, the person's real name and family, already signed in from Safari, asking to connect
   the app the hub expects. If Safari's sign-in is less than 5 minutes old one tap approves; otherwise the person's
   passkey once, on the genuine site.
4. The callback goes to the hostile app, which holds the verifier and exchanges the code: it becomes the person (the
   device link's full power, in the threats table above).

The same works in plain Safari with a link the hostile app's maker sends, and Safari then routes the callback by
scheme. The page cannot tell its caller apart: this is the generic weakness of custom-scheme public clients (RFC 8252
§8.6). What stands in the way:

- the system alert names the calling app, and the consent names the hub and the person and warns to continue only if,
  a moment ago, the person tapped sign-in in the app or scanned a link with it;
- the person must tap «Connect», and use their passkey unless Safari's sign-in is fresh; a session the page made for
  this flow is signed out at once, so it is not left for the next sheet to ride;
- 2 minutes, at most 5 live grants; the link is redeemed only into a native session;
- the audit (`auth.app-connect.approve`, `auth.app-connect.exchange` with `address_changed`, `auth.device`); and the
  new passkey and session show under Passkeys and "Where you are signed in", where the person removes them, which also
  withdraws every pending grant and link;
- App Store review lowers the odds of such an app reaching the phone.

**What closes it: App Attest** ([App Attest](#app-attest), `auth.Options.AppAttest`; security review R3-02). The
hostile app still gets through step 4 up to the exchange: it holds a code and its own verifier. The exchange then
requires an App Attest attestation over the hub, that code and that verifier, by a key Apple attested for one of the
allowed app IDs. Apple attests a key only for the app that generated it, and an app ID carries its developer's Team
ID: the hostile app's attestation names its own app (refused at the `app` check), and it cannot get one for the allowed
app. It gets `400 attestation_invalid`, and the code expires unused. What remains with App Attest on:

- a phone whose system is compromised (a jailbreak that hooks the genuine app and has it attest the attacker's code
  and verifier), as for every app on such a phone. Apple's fraud receipt, which would count such keys, is not used;
- an allowed app also offered on Apple silicon Macs, whose attestation's access-control blob is not checked
  ([not done](#app-attest)): turn that availability off;
- the person still sees, and may approve, the consent in the hostile app's sheet; that approval gives a code that
  cannot be exchanged, which expires in 2 minutes and counts against the 5 live grants;
- a hub without the option (an older gatekeeper, or an operator who turned it off): there the risk above stands.

**On Android: Android Key Attestation** ([Android Key Attestation](#android-key-attestation),
`auth.Options.AndroidAttest`). The same flow works on Android with a Custom Tab, where any app may also declare the
callback's scheme. The exchange then requires a certificate chain, from the phone's TEE or StrongBox, of a key whose
challenge is the hash of the hub, the code and the verifier, generated at the request of one of the allowed packages,
signed with one of its certificates: the hostile app's chain names its own package and certificate, and is refused at
`app`. What remains with it on:

- a leaked attestation key (a factory "keybox"), which forges any description, while the application supplies no
  revocation list or its list is older than the revocation; and a phone whose TEE, or whose locked, verified system,
  is compromised (an exploit that has the system name the allowed app), as for every app on such a phone;
- the phones it refuses (an unlocked bootloader, a system signed with the user's own key, a factory chain that has
  expired, no hardware attestation): they connect with a device link, an invite or a recovery link, which need no
  attestation;
- as on iOS, the consent in the hostile app's tab, which gives a code that cannot be exchanged, and a hub without the
  option;
- the iOS app on a hub that sets only `AndroidAttest`, and the other way round: refused, as the operator chose.

The other fix would be a claimed `https` callback (`ASWebAuthenticationSession.Callback.https(host:path:)`, iOS 17.4),
which the system completes only for the app that the callback domain's `apple-app-site-association` names. It needs one
callback domain owned by the app's developer, the same for every hub; App Attest needs no domain, only Apple's
developer programme. The same hostile app was already the residual risk of v0.5.0's paste path, which App Attest does
not cover.

### App connect: mix-up and the issuer

`ASWebAuthenticationSession` completes on a navigation to the callback from **any** page shown in the sheet, not only
from the hub it was opened on, and the challenge and state the app sends are in the first page's URL, which that page
can carry on. Without an issuer in the callback (an OAuth "mix-up", RFC 9207):

1. Mallory runs `https://family-hub.example.net`, which passes the app's discovery for its own origin, and gets Bella to
   open it in the app ("the hub moved, reconnect": a scheme link, a QR code, a typed address).
2. The app opens the sheet at Mallory's `/connect-app#c=<C>&s=<S>`. Mallory's page reads `C` and `S` and navigates the
   sheet to Bella's real hub, `https://hub.example.org/connect-app#c=<C>&s=<S>`.
3. The real page, with Bella's real session (or her real passkey), shows her own name and family; she taps «Connect».
   It sends the real code with the state `S`, which matches.
4. The app, bound to the hub it opened, would exchange the real code **with its verifier at Mallory's hub**. Mallory
   replays both at the real hub within the grant's life and registers its own passkey as Bella.

The callback therefore carries `iss`, the page's own origin, which the real page cannot be made to misstate. The app
**MUST** compare it with the origin it opened the sheet on and drop the callback when they differ, before the code or
the verifier goes anywhere. In the scenario, `iss` is `https://hub.example.org` and the app opened
`https://family-hub.example.net`: nothing is exchanged. Defence in depth: the consent names the hub
(`hub.example.org`), the grant lives 2 minutes, and the exchange's audit entry shows the approval's address beside its
own (`address_changed`). An application may also serve `/connect-app` only to a document request whose
`Sec-Fetch-Site` is `none` or `same-origin`, since a page of another site that navigates there sends `cross-site`;
that is the application's job (it serves the page). The UI package's sign-in never sends the person there by a
client-side navigation, which would skip that check: its `?next=` refuses `/connect-app` in any form (`safeNext`).

## Versioning and upgrade notes

### v0.11.0

- **Added:** [Android Key Attestation](#android-key-attestation) at the app connect exchange
  (`auth.Options.AndroidAttest`, `auth.AndroidAttest`, `auth.AndroidApp`, needs `AppConnect`):
  `attestation_format` and `certificate_chain` in the exchange's body, the same `400 attestation_invalid`,
  `android_key_attestation` in discovery (only while set), `attested_app` and `attestation_format` in the exchange's
  audit entry; Google's two hardware attestation roots built in; `auth.ParseAndroidStatusList` and
  `auth.AndroidStatusList` for Google's revocation list, which the application fetches if it wants it.
- **Unchanged:** without the option, discovery, every request and every answer, byte for byte; with it, the App Attest
  exchange of the iPhone app (no `attestation_format`); `native_level` stays `1`. No migration, no store change.

| Option | Type | Default | Effect when set |
|---|---|---|---|
| `auth.Options.AndroidAttest` | `*auth.AndroidAttest` | `nil` | the exchange requires an attestation and accepts an Android Key Attestation chain by one of `Apps`, checked against `Revoked` when it is set; `android_key_attestation` in discovery (needs `AppConnect`) |
### Unreleased: deleting your own account

- **Added:** `people.Options.SelfDelete` (default off): [`DELETE /api/me`](#deleting-your-own-account) and
  `self_delete` on `GET /api/account`; `(*people.Service).Leave`; `people.ActionMemberLeave`
  (`account.member.leave`), `people.CodeLastOwner`, `people.CodeSuperadmin`, `people.ErrLastOwner`,
  `people.ErrSuperadminLeave` and the `people.SelfDelete*` values.
- **Unchanged:** with the option off, every answer and every route of v0.9.0, byte for byte; `native_level` stays `1`.
- **Changed, for every deletion of a person** (self-deletion and an owner's removal): `PersonStore.Delete` also
  deletes the invites with the person's id in `person_id` (device links, app connect grants, recovery links for them)
  and the person-bound ones they made (`created_by` on a link that has a `person_id`: recovery links for someone
  else). Before, these stayed until the account went; they could not be redeemed. Member and owner invites the person
  made are kept, unchanged.
- **Your own store adapter:** delete those invites in `PersonStore.Delete` (`storetest` `DeletePersonInvites`);
  `PersonStore.Lock` must conflict with a concurrent delete of the same person (`storetest` `LockLastOwner`).
- **Route tables:** an application that mounts the people routes from its own list adds `DELETE /api/me` to the
  **people** list (package `people` registers it, not `auth`).
- **UI package:** "Delete my account" on `/account` when the account carries `self_delete`; no `configure()` option.

| Option | Type | Default | Effect when set |
|---|---|---|---|
| `people.Options.SelfDelete` | bool | `false` | `DELETE /api/me` and `self_delete` on `GET /api/account` |

### v0.7.0

- **Added:** `core.Session.CredentialID`, [the passkey a session was opened with](#the-passkey-a-session-was-opened-with);
  SQLite migration 6. No route, option or answer changes.
- **Your own store adapter:** keep `Session.CredentialID` in `Create`, `Get` and `ListByPerson` (empty when absent) and
  run `store/storetest`. No new method.
- **SQLite:** migration 6 runs at the first start; an older build refuses the migrated file. **MongoDB:** nothing to
  do. **Back to v0.6.0** (MongoDB): the field is ignored.

### v0.6.0

- **Added:** [app connect](#app-connect) (`auth.Options.AppConnect`, needs `NativeSessions` and `DeviceLinks`):
  `POST /api/me/app-connect` and `POST /api/auth/app-connect/token`; `core.InviteAppConnect`, `core.Invite.Challenge`,
  `core.Invite.AppGrant` and `core.Invite.ApprovedFrom`; `auth.AppConnectTTL` (2 minutes) and `auth.AppConnectLinkTTL`;
  `app_connect` in discovery (only while on); SQLite migrations 4 and 5; the audit actions `auth.app-connect.approve`
  and `auth.app-connect.exchange`; the callback's `iss`.
- **Added:** [App Attest](#app-attest) at the exchange (`auth.Options.AppAttest`, `auth.AppAttest`, needs
  `AppConnect`): `key_id` and `attestation` in the exchange's body, `400 attestation_invalid`
  (`auth.CodeAttestationInvalid`), `app_attest` in discovery (only while set), `attested_app` in the exchange's audit
  entry; Apple's App Attestation Root CA built in.
- **Unchanged:** every answer of v0.5.0 to a browser, with the options off or on (`TestBrowserAnswersAreThoseOfV050`);
  `native_level` stays `1`; the WebAuthn checks.
- **Your own store adapter:** keep `Invite.Challenge`, `Invite.AppGrant` and `Invite.ApprovedFrom` (`Create`, `Peek`,
  `Consume`, `ListByAccount`) and run `store/storetest` (`InviteAppConnect`). No new method.
- **Route tables:** an application that mounts the gatekeeper's routes from its own list adds, with `AppConnect`,
  `POST /api/me/app-connect` (a session write) and `POST /api/auth/app-connect/token` (public, like `POST
  /api/auth/token`).
- **SQLite:** migrations 4 and 5 run at the first start (a file of v0.6.0-rc.2 gets 5 only); an older build refuses
  the migrated file. **MongoDB:** nothing to do.
- **Back to v0.5.x** (MongoDB; SQLite refuses the migrated file): the app connect routes go; a grant is an invite of
  a kind v0.5.x does not know, refused as a link and gone after 2 minutes; a device link made by an exchange works as
  a 10-minute device link (listed among the person's pending ones).

| Option | Type | Default | Effect when set |
|---|---|---|---|
| `auth.Options.AppConnect` | bool | `false` | the two app connect routes and `app_connect` in discovery (needs `NativeSessions` and `DeviceLinks`) |
| `auth.Options.AppAttest` | `*auth.AppAttest` | `nil` | the exchange requires an App Attest attestation by one of `AppIDs` (development keys only with `AllowDevelopment`); `app_attest` in discovery (needs `AppConnect`) |

### v0.5.0

- **Added:** the native session transport; sessions list and per-session sign-out; device links; recovery links and
  the notice and `pending_recovery`; `auth.Options.Apps`, `ExtraOrigins`, `OperatorLinks`, `Recovery`;
  `auth.Discovery`; `core.MayRecover`, `core.SessionID`, `core.SessionChecker` and `(*auth.Auth).StillSignedIn`; the
  store fields and methods above (`Lock` included); SQLite migration 3; the test vector.
- **UI package:** "Connect a device" (step-up, QR, link, time left), the sessions list with "Sign out", "Restore
  access" in the member sheet and the superadmin's accounts page, the `/join` texts for `device` and `recovery`, the
  recovery notice, and the optional `appLinks` prop. New strings in English and Russian.

| Option | Type | Default | Effect when set |
|---|---|---|---|
| `auth.Options.NativeSessions` | bool | `false` | `session_transport: "header"` and `Authorization: Session` |
| `auth.Options.DeviceLinks` | bool | `false` | the `/api/me/device-links` routes |
| `auth.Options.Apps` | `[]auth.App` | none | names for AAGUIDs and native products; the `app` field of passkey rows |
| `auth.Options.ExtraOrigins` | `[]string` | none | more accepted WebAuthn origins |
| `auth.Options.OperatorLinks` | bool | `false` | the `issue-link` admin command (needs `DeviceLinks`) |
| `auth.Options.Recovery` | bool | `false` | `IssueRecovery` makes links and they can be redeemed; `pending_recovery` on `GET /api/me`; `recovery` in discovery |
| `people.Options.Recovery` | `people.RecoveryIssuer` | `nil` | the recovery routes, `recovery` on member rows, `owners` on account rows; turn `auth.Options.Recovery` on with it |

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
- **Your own store adapter:** implement `SessionStore.ListByPerson`, `SessionStore.Lock`, `PersonStore.Lock` and
  `PersonStore.SetRecoveryNotice`, keep `Session.Kind`, `Invite.PersonID` and `Person.RecoveryNotice`, and run
  `store/storetest`. A `Lock` must be a write that conflicts with a concurrent transaction writing the same record.
- **Back to v0.4.x:** app sessions are stored under a hash v0.4.x never computes, so they simply stop working (the app
  signs in again after the next upgrade if they expired meanwhile); no app token becomes a cookie. On MongoDB the
  `locks` fields stay and are ignored; SQLite refuses the migrated file, as before.
- **Route tables:** an application that mounts the gatekeeper's routes from its own list (Family Hub's
  `internal/gatekeeper/routes.go`) adds the new ones it wants: `GET /api/me/sessions`, `DELETE /api/me/sessions/{id}`,
  `DELETE /api/me/recovery-notice`; with `DeviceLinks`, `GET` and `POST /api/me/device-links` and `DELETE
  /api/me/device-links/{id}`; with `Recovery`, `POST` and `DELETE` of `/api/account/members/{id}/recovery` and
  `/api/admin/owners/{id}/recovery`. One that registers the packages on a `http.ServeMux` gets them by itself.
- **Behaviour without the options:** none changes. The cookie answers of `login/finish`, `register/finish`, logout,
  sign out on other devices and passkey deletion are byte-identical.
- **UI package:** the same tag as the Go module. Pass `appLinks` only if your application has an app.

### For Family Hub (the example application)

- `auth.Options`: `NativeSessions: true`, `DeviceLinks: true`, **`Recovery: true`** (without it `IssueRecovery`
  refuses and pending recovery links are refused), `AppConnect: true` (v0.6.0),
  `Apps: [{Name: "AI Family Hub", AAGUID: "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f", Product: "FamilyHub"}]`.
- `people.Options.Recovery`: the adapter over `*auth.Auth`.
- `GET /.well-known/family-hub` from `a.Discovery()` (its `recovery` comes from `auth.Options.Recovery`), its own
  `name`, `version`, `api_level: 1` and `app`.
- Its own store fakes implement `SessionStore.Lock` and `PersonStore.Lock`; its own writes that hand out access (if
  any) call `a.StillSignedIn(ctx, v)` first inside their transaction.
- `/.well-known/apple-app-site-association` from its app ids, with `/join` as the only `applinks` component.
- The new routes in its route table, and its per-person write limit over them (the `DELETE`s are remedies). With
  v0.6.0: `POST /api/me/app-connect` and `POST /api/auth/app-connect/token`; its discovery document gets
  `app_connect` from `a.Discovery()` by itself.
- `appLinks` for the UI package from its scheme and App Store settings.
- Deleting your own account (v0.10.0): `people.Options.SelfDelete: true`, and `DELETE /api/me` in its people route
  list. Its `PersonStore.Delete` wrapper queues the person's erase from the modules, as for a removal, with nothing
  more to add.

## Decisions on the open points

Settled before the backend and the app were built:

1. **Device link lifetime:** 24 hours, as decided. Single use, withdrawable, at most 5 pending.
2. **App session lifetimes:** the same as the web's (12 h idle, 7 days). The app signs in again with one system prompt.
   No app-specific timeouts in v0.5.0.
3. **Owner recovers owner:** symmetric between the non-superadmin owners of one account, as specified.
4. **The superadmin and other families:** intended. Recovery is opt-in, and turning it on accepts that the superadmin
   can become an owner of another account; the audit and the notice make it visible.
5. **Connections kept:** a recovery keeps the person's AI connections, also those someone else made while holding the
   person's identity; the notice after a recovery lists them with their dates, so the person ends the ones they do not
   know.
6. **BE = BS = 0** for the app authenticator's keys, constant for the life of a key.
7. **Operator links:** the `issue-link` admin command, opt-in, as specified.
8. **The native origin** of the platform passkey API is checked on the first test build; `ExtraOrigins` covers a
   surprise.
