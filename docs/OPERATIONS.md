# Operations

Running an application that embeds MCP Gatekeeper: storage and migrations, retention, the first run and lost
access, restarts, logs, and upgrading between versions.

- [Storage and migrations](#storage-and-migrations)
- [Retention and cleanup](#retention-and-cleanup)
- [First run](#first-run)
- [Lost access](#lost-access)
- [Restarts and shutdown](#restarts-and-shutdown)
- [Health, logs, audit](#health-logs-audit)
- [Settings you must keep stable](#settings-you-must-keep-stable)
- [Cloudflare Tunnel](#cloudflare-tunnel)
- [Upgrading](#upgrading)
- [Development and CI](#development-and-ci)

## Storage and migrations

Migrations run by themselves when the store opens. There is no separate migration command.

### SQLite (`store/sqlitestore`)

| Version | Name | What it does |
|---|---|---|
| 1 | initial schema | Every `gk_*` table and index. |
| 2 | access term and permissions | `access_until` and `permissions` on people and invites, and an audit index. Added in v0.2.0. |
| 3 | native clients and one-time links | A session's kind, an invite's person and the recovery notice. Added in v0.5.0. |
| 4 | app connect | `challenge` and `app_grant` on invites. Added in v0.6.0. |
| 5 | app connect: the approving address | `approved_from` on invites. Added in v0.6.0. |

- `sqlitestore.Open` applies the gatekeeper's steps first, then the application's own (`Options.Migrations`). Both
  are recorded in `gk_schema_migrations`, by component, so they never collide.
- Each step runs in its own transaction and never runs twice. Never edit a released step; add a new one.
- `Open` refuses a database whose schema is newer than the build ("upgrade the program"). Downgrading the binary
  after a migration therefore needs the older database file.
- The database runs in WAL mode with `synchronous=FULL`, foreign keys on, and a 10 s busy timeout. The file, `-wal`
  and `-shm` are `0600`; the directory is `0700`. Give the database a directory of its own: `Open` refuses to
  tighten a shared directory.
- **Backups:** the package has no backup helper. A copy of the database file alone, taken while the process runs, can
  miss what is still in `-wal`. Stop the process and copy the file with `-wal` and `-shm`, or use SQLite's own
  online backup (`sqlite3 notes.db ".backup copy.db"`).

### MongoDB (`store/mongostore`)

| Version | Name | What it does |
|---|---|---|
| 1 | collections and indexes | Creates every collection and its indexes, TTLs included. |
| 2 | audit retention | A TTL index that removes audit entries 400 days after `at`. |

- `mongostore.Open` (or `New` + `Init`) applies missing migrations and records them in `schema_migrations`. That
  collection belongs to the gatekeeper; record your own migrations elsewhere.
- v0.2 added two `omitempty` fields (`access_until`, `permissions`) to people and invites. No migration and no index
  change were needed. Neither did v0.6's `challenge` and `app_grant` on invites.
- A replica set is required. A single-node replica set is enough for transactions.
- Create your own collections with `mongostore.EnsureCollection` at start. It is idempotent; an index with the same
  name but other options is an error.

## Retention and cleanup

| What | MongoDB | SQLite |
|---|---|---|
| Expired sessions | TTL at `expires_at` | `auth`'s hourly sweep (`SessionStore.DeleteExpired`) |
| Idle sessions (12 h) | `auth`'s hourly sweep | `auth`'s hourly sweep |
| Expired codes and tokens | TTL at `expires_at` | `Purge` |
| Invites | TTL 7 days after `expires_at` | `Purge`, 7 days after expiry |
| Audit entries | TTL 400 days after `at` | `Purge`, older than 400 days |
| DCR clients without a grant, older than 1 h | deleted on the next registration | the same, and `Purge` |
| Revoked grants | kept | kept |

`auth.Start` runs the sweep at start and then every hour. When the store implements `store.Purger`
(`sqlitestore` does), the sweep calls `Purge` too. You can also call `st.Purge(ctx, time.Now())` yourself; it
returns `store.PurgeStats`.

## First run

1. Start the server.
2. Run your admin CLI: `<app> admin setup-link`. It prints a link valid for 15 minutes, once.
3. Open it on the device that should hold the superadmin's passkey. Whoever opens it first becomes the superadmin,
   so do not share it.
4. The superadmin is the owner of the first account. They invite members (24-hour links) from `/account`.

`setup-link` is refused while an enabled superadmin has a usable passkey. A first-run page inside the application can
use `auth.SuperadminCanSignIn` and `auth.IssueSetupLinkTTL` instead of the CLI.

## Lost access

When the superadmin lost every passkey, or a device holding one was compromised:

```sh
<app> admin reset-access
```

It wipes every passkey and session of the superadmin, revokes their OAuth grants (their assistants must connect
again), runs the application's `ResetSteps`, revokes the open invites they made and older setup links, and prints a
new setup link. The audit entry names the process that asked. `auth.Options.OnAccessReset` lets the application
raise an alert.

Everyone else, when the application turned recovery links on (`auth.Options.Recovery` and `people.Options.Recovery`,
v0.5.0): an owner makes a
recovery link for a member or a co-owner of their account (the member sheet's "Restore access"), and the superadmin
for an owner of any account (the accounts page). The link works once, for 24 hours. Whoever redeems it becomes the
person: their old passkeys and sessions are wiped, and their other pending links withdrawn; the account, role, term,
permissions and AI connections stay. The person sees who restored their access and when, and the account's audit has
`account.recovery.create` and `auth.recover`. Hand the link over in person or over a channel you trust: it is as good
as the person's passkey. The superadmin is never recovered this way, only by `reset-access`.

A recovery keeps the person's AI connections, also any that someone else made while holding the person's identity:
after a recovery the person checks the connections the notice lists and ends the ones they do not know.

**Turning recovery off** (`auth.Options.Recovery: false`) ends every pending recovery link at once: they are refused
when opened, and used up at the attempt. The recovery routes go with `people.Options.Recovery`. Turning
`auth.Options.DeviceLinks` off likewise refuses pending device links (they stay unused and work again if the option
comes back on within their 24 hours; `reset-access` withdraws the superadmin's for good).

Without recovery links, an owner removes the person and invites them again (their connections go with the removal).

## Device links and operator links

With `auth.Options.DeviceLinks` a signed-in person makes a one-time link ("Connect a device") that adds a passkey of
another device, a browser or the application's app, to themselves: 24 hours, single use, at most 5 pending, each
withdrawable, audited as `auth.device-link.create` and `auth.device`.

A demo server that is reset every night (an app store's review) needs links that survive the reset. With
`auth.Options.OperatorLinks` the admin socket has one more command:

```sh
printf '%s\n' "$TOKEN" | <app> admin issue-link device <person-id>
```

- It makes a device link for that person (active; the superadmin too) with the token on standard input: one line of
  exactly 43 base64url characters (32 random bytes, e.g. `openssl rand 32 | basenc --base64url | tr -d =`). Empty
  input makes a random token.
- The link is like any device link: 24 hours, single use, listed and withdrawable by the person, revoked by
  `reset-access`. A token already stored (used or not) is refused as `conflict`.
- The URL and the end time are printed to you only; the system audit entry `admin.issue-link` names the kind, the
  person, the end time and the socket peer, never the token.
- The nightly reset restores a snapshot and runs the command again for each stored token. Keep the tokens with the
  review notes and nowhere else: whoever holds one joins the demo as that person.
- It needs `auth.Options.DeviceLinks` too (`auth.New` refuses `OperatorLinks` without it).

**A token holder gets the person's full role**, not only the demo's made-up data: for the seeded superadmin, whatever
the application lets its superadmin do on that host (for a multi-module hub: deploy and stop modules, set their
secrets, read the log and the alerts). So the demo server holds nothing else:

1. what the application may deploy there is limited to the example (a multi-module hub: its deployer's allowlist);
2. it runs on a host, or at least a container runtime and a user, of its own;
3. it has no credentials beyond its own (its tunnel);
4. the review tokens are rotated after each review.

## App connect

With `auth.Options.AppConnect` (it needs `NativeSessions` and `DeviceLinks`; `auth.New` refuses it otherwise) the
application's app connects through the site's own web page in a system browser sheet ([NATIVE.md](NATIVE.md#app-connect)):

- The person approves on the page with their passkey (`POST /api/me/app-connect`, a browser session with a fresh
  step-up). That stores a grant: a one-time code bound to the app's PKCE challenge, 2 minutes, at most 5 live per
  person, audited as `auth.app-connect.approve`. If the page signed the person in for this, it signs them out again
  right after the answer.
- The app exchanges the code with its verifier (`POST /api/auth/app-connect/token`, native clients only, 20 a minute
  per address) for a device link of 10 minutes that it redeems at once, only into a native session
  (`auth.app-connect.exchange`, then `auth.device`). These links are not listed among the person's pending device
  links and do not count against the 5.
- The exchange's audit detail has `approved_from` (the approval's address; the entry's own address is the
  exchange's) and `address_changed`. A connection approved on a phone and exchanged from somewhere else is what a
  relayed code looks like; a private relay can cause it too, so read it, alongside the person, rather than act on it
  alone.
- Grants and their links are withdrawn with the person's device links: "sign out on other devices", deleting a
  passkey, a recovery, and `reset-access` (whose count of "open invites" includes them).
- Mount both routes if your application keeps its own route list; the exchange is public, like `POST /api/auth/token`.
  Discovery reports `app_connect` by itself.
- A refused exchange logs `auth: an app connect exchange was refused` with the failed check (`malformed`, `code`,
  `verifier`, `person`) and the client address. Many `verifier` refusals from one address mean someone holds codes
  without the app's verifier.

### App Attest

With `auth.Options.AppAttest` (it needs `AppConnect`) the exchange takes a code only from a genuine copy of an allowed
iOS app, proven by Apple's App Attest ([NATIVE.md](NATIVE.md#app-attest)):

- `AppIDs` lists the allowed apps as `<Team ID>.<bundle ID>`, at least one. An application that ships an official app
  sets that app's ID by default and lets the operator replace the list (people who build their own copy of the app,
  under their own team, add or substitute theirs) or switch the option off.
- `AllowDevelopment` also accepts keys of Apple's development environment (an app built with the App Attest
  environment entitlement set to `development`) and builds signed for development or ad hoc and enterprise
  distribution (launch validation categories 3 and 5). Off, only TestFlight and App Store builds (2 and 4) pass.
  Leave it off unless you are testing such a build.
- The check is offline: Apple's App Attestation Root CA is built in (its fingerprint is in NATIVE.md); the server needs
  no access to Apple and stores nothing new.
- Discovery reports `app_attest: true`; an app that sees it sends `key_id` and `attestation` with the exchange.
- A refusal is `400 attestation_invalid` and logs `auth: an app connect attestation was refused` with the failed
  check (`body`, `object`, `chain`, `nonce`, `key`, `app`, `counter`, `environment`, `credential`, `category`,
  `version`) and the client address. It does not use the code up. `app` refusals are another app (or a copy built under
  another team) trying to connect; `environment` a development build while `AllowDevelopment` is off; `body` an
  app too old to send an attestation, or any other client.
- An accepted attestation logs `auth: an app connect attestation was accepted` at info level with `category`,
  `category_present`, `bundle_version_present` and `environment`; nothing secret.
- A successful exchange's audit detail adds `attested_app`, the app ID that matched.
- Switching the option off returns the exchange to plain app connect at once; nothing is stored either way.

### Android Key Attestation

With `auth.Options.AndroidAttest` (it needs `AppConnect`; since v0.11.0) the exchange also takes a code from a genuine
copy of an allowed Android app, proven by the phone's secure hardware ([NATIVE.md](NATIVE.md#android-key-attestation)):

- `Apps` lists the allowed apps by package and the SHA-256 of their signing certificates. With Play App Signing, take
  the **app signing key's** certificate from the Play Console ("App integrity"); a build you sign yourself has your own
  key's (`apksigner verify --print-certs`).
- It is independent of `AppAttest`: set one, the other or both. With both, the iPhone app is unchanged and the Android
  app says `"attestation_format": "android-key"`.
- The check is offline: Google's two hardware attestation roots are built in (fingerprints in NATIVE.md). It refuses
  software keys, an unlocked bootloader, a system signed with the user's own key, and factory chains whose
  certificates have expired; such phones use a device link.
- **Revocation** needs your action: set `Revoked` to the `Revoked` method of a list read with
  `auth.ParseAndroidStatusList` from `https://android.googleapis.com/attestation/status`, refreshed as its
  `Cache-Control` says. Without it a chain signed with a leaked attestation key passes. `revocation_checked=false` in
  the "accepted" log line says it is off; `true` says only that the hook is set, so log the list's age and size in the
  job that refreshes it.
- Discovery reports `android_key_attestation: true`.
- A refusal is the same `400 attestation_invalid` and logs `auth: an app connect attestation was refused` with
  `format=android-key`, the failed check (`format`, `body`, `object`, `chain`, `revoked`, `extension`, `challenge`,
  `security_level`, `boot`, `app`) and the client address. `app` is another app trying to connect (or your own build
  signed with a key you did not list); `boot` a phone with an unlocked bootloader or a custom system; `chain` a phone
  without hardware attestation, an expired factory chain or a clock far off; `format` an app that sent the other
  platform's attestation, or App Attest while only Android is set.
- An accepted chain logs `auth: an app connect attestation was accepted` with `format`, `security_level`,
  `attestation_version` and `revocation_checked`; the audit detail adds `attested_app` (the package) and
  `attestation_format`.

## Restarts and shutdown

- `httpsec.Server.Stop` lets requests in flight finish for up to 10 s, then closes the rest (long event streams).
- `auth.Stop` ends the sweeps and writes the failed sign-ins still counted.
- `adminsock.Server.Stop` cancels running commands and removes the socket file. A stale socket file from a crashed
  process is replaced at the next start. A socket that still answers, or a path that is not a socket, is refused.
- A restart loses in-memory state: pending consents (people connect again), passkey ceremonies in progress, rate-limit
  buckets, and the spent-code memo. Sessions, grants and tokens are in the store and survive.

## Health, logs, audit

- `GET /healthz` answers `{"status":"ok"}`. Its request lines are logged at debug level.
- All packages log through the `*slog.Logger` you pass (nil discards). The request log has one line per request:
  method, route pattern, status, size, duration, client address. Server errors are warnings, health checks debug,
  the rest info.
- Lines worth watching:
  - `oauth.refresh.reuse` in the audit: a spent refresh token came back after the grace window. Either a client bug
    or a stolen token; the family was revoked.
  - warnings about `other_browser` at consent: someone answered a consent from another browser (looks like phishing).
  - `mcpguard`'s one-time warning that a header address mode saw a refused request without the address header: the
    listener is probably reachable without going through the connector.
- The audit API: `GET /api/account/audit` (an account's entries; a member sees their own) and `GET /api/admin/audit`
  (system entries, superadmin). Both page newest first.

## Settings you must keep stable

| Setting | If you change it |
|---|---|
| `Brand.SessionCookie` | Everybody is signed out. |
| `Brand.TxnCookie` | Consents in progress fail. |
| `Brand.CSRFHeader` (and the UI's `csrfHeader`) | Open browser tabs fail their writes until reloaded. Change both sides together. |
| `Site.RPID` | Every passkey stops working. People need setup or invite links again. |
| `Site.PublicURL` | It is the OAuth issuer and the resource URLs. Every connector must be added again. |
| Resource ids, `Paths` | Grants are per resource id. Existing connections point at the old URL. |
| `cloudflare.Options.NamePrefix` | It names tunnels already created; keep it. |

## Cloudflare Tunnel

- **Named tunnel:** run the connect flow once (an admin command over `Connector.Connect`). It needs the operator to
  open a Cloudflare login link and pick the zone. The tunnel directory then holds `config.yml`, `credentials.json` and
  `tunnel.json` (all `0600`). Run it with a `cloudflared` service on the same directory, or with
  `cloudflare.Supervisor` in `Named` mode.
- A hostname that already has a DNS record fails with `cloudflare.ErrDNSRecordExists` unless
  `ConnectOptions.OverwriteDNS`.
- The authorization link works only while `cloudflared tunnel login` waits for it: several minutes (about ten with
  cloudflared 2026.11). A connect that showed the link and ended without the authorization is
  `cloudflare.ErrNotAuthorized`; run it again for a fresh link. `Connector.StopLogin` stops one that still waits for
  it, so a newer command can take over.
- **Removing it:** `Connector.Disconnect` (an admin command over it) asks for a fresh authorization, deletes the
  hostname's CNAME to the tunnel, the tunnel (`cloudflared tunnel delete -f`, also while a connector still runs it)
  and the directory's three files. If the operator picks a zone that does not hold the hostname, it deletes nothing
  and fails with `cloudflare.ErrWrongZone`; run it again and pick the hostname's zone. If Cloudflare refuses the DNS
  record, the rest still goes and the error (`cloudflare.ErrDNSRecordKept`) says to delete the CNAME in the dashboard.
  Stop the `cloudflared` service afterwards.
- **Quick tunnel** (`Supervisor` in `Quick` mode): no account, but the hostname changes at every start, there is no
  uptime promise, no SSE, and every new hostname needs new passkeys. For trying only.
- `Supervisor.Status()` reports `starting`, `probing`, `connected`, `failing` or `stopped`, with the URL and the last
  error. `cloudflared` output goes to `SupervisorOptions.Log`.

## Upgrading

Use the same tag for the Go module and the UI package (`github:devXpro/mcp-gatekeeper#vX.Y.Z`), and rebuild the
frontend with the binary. While the version is below 1.0, a minor version may change an API.

### v0.1.0 to v0.2.0

- **Breaking:** `auth.New`, `oauth.New`, `mcpguard.New` and `people.New` now call `core.Site.Validate()`. Check your
  `Site` before upgrading: a known `ClientIP` mode (an empty one is refused), a public URL without path or trailing
  slash, https except on loopback, and an RP ID that is the host or a parent domain.
- **SQLite:** migration v2 runs at the first start. `Open` now enforces file modes (`0600`) and a database directory
  of its own (`0700`); it refuses a shared directory that is not `0700`. Move the database into its own directory
  first if needed.
- **MongoDB:** nothing to do.
- **Behaviour:** a disabled person is now refused at consent, code exchange and refresh, not only at the MCP call. A
  request body must arrive within 30 s.
- New and optional: access terms and permissions, co-owners, single-account mode, `MiddlewareFor`, `PerPerson`
  in-flight limits, the Cloudflare `Supervisor`, `store.Purger`, the UI's access screens. Without them nothing
  changes.
- Recommended: switch MCP mounts from `guard.Middleware` to `guard.MiddlewareFor(id)`.

### v0.2.0 to v0.3.0

- **Behaviour, every client:** the 60-second refresh grace. A spent refresh token presented again by its own client
  within 60 s gets the same new tokens instead of revoking the connection. Tokens issued by a refresh are now derived
  with HMAC-SHA256 from the spent refresh token; stored data keeps its form and nothing needs migrating.
- New and optional: `oauth.Options.NativeApps` with loopback redirects (`NativeApp{ID, Name, Ports}`),
  `oauth.NativeAppID`, `oauth.AppAssistantPrefix`. If you declare apps, map the assistant `app:<ID>` to your own
  label wherever you show `AccessInfo.Assistant`.
- Update the UI package with it: the consent screen learned the native-app wording.

### v0.3.0 to v0.4.0

- New and optional: `NativeApp.Schemes` for private-use URI scheme redirects. Without a declared scheme, nothing
  changes.
- Update the UI package with it: the consent screen shows the scheme case ("<Name> on your device") and may navigate
  only to that scheme's callback.

### v0.4.x to v0.5.0

- **SQLite:** migration 3 ("native clients and one-time links") runs at the first start: a session kind (existing
  sessions become `browser`), an invite's person and the recovery notice. Nobody is signed out, no passkey or invite
  is lost. An older build refuses the migrated file afterwards.
- **MongoDB:** nothing to do. The new fields (`sessions.kind`, `invites.person_id`, `people.recovery_notice`) are
  written only when they have a value.
- **Your own store adapter:** implement `SessionStore.ListByPerson`, `SessionStore.Lock`, `PersonStore.Lock` and
  `PersonStore.SetRecoveryNotice`, keep `Session.Kind`, `Invite.PersonID` and `Person.RecoveryNotice`, and run
  `store/storetest`. `Lock` must be a write that makes a concurrent transaction on the same record conflict (MongoDB
  adds a `locks` counter to `people` and `sessions` documents).
- **Downgrading back to v0.4.x:** app sessions are stored as `sha256("app" || 0x00 || token)`, which v0.4.x never
  computes, so no app token becomes a cookie; the app sessions just stop working (native clients sign in again
  later). Optionally clean them up with `db.sessions.deleteMany({kind: "app"})`. SQLite refuses the migrated file,
  as before.
- **Behaviour:** none changes without the new options. Always on, because they change no existing answer:
  `GET /api/me/sessions`, `DELETE /api/me/sessions/{id}`, `DELETE /api/me/recovery-notice`. If your proxy logs
  request headers, keep `Authorization` out of its logs once native sessions are on.
- New and optional: `auth.Options.NativeSessions`, `DeviceLinks`, `Apps`, `ExtraOrigins`, `OperatorLinks` (needs
  `DeviceLinks`), `Recovery` (with `people.Options.Recovery`). See [NATIVE.md](NATIVE.md).

### v0.5.x to v0.6.0

- **SQLite:** migrations 4 ("app connect") and 5 ("app connect: the approving address") run at the first start: three
  columns on invites. Nothing is lost and nobody is signed out. An older build refuses the migrated file afterwards.
- **MongoDB:** nothing to do. `invites.challenge`, `invites.app_grant` and `invites.approved_from` are written only
  when they have a value.
- **Your own store adapter:** keep `Invite.Challenge`, `Invite.AppGrant` and `Invite.ApprovedFrom` and run
  `store/storetest`. No new method.
- **Behaviour:** none changes without `auth.Options.AppConnect`; with it, every answer of v0.5.0 to a browser stays
  the same. New audit actions to label in your own UI, if any: `auth.app-connect.approve`, `auth.app-connect.exchange`.

Each release's full list is in [CHANGELOG.md](../CHANGELOG.md).

## Development and CI

```sh
make lint             # golangci-lint (v2.12.2 in CI)
make test             # go test -race ./...
make integration      # tests tagged integration: MongoDB in a throwaway Docker container (mongo:8.0)
make ui               # the UI package: npm ci, typecheck, lint, vitest
make vuln             # govulncheck
make lint PKGS=./auth/...   # narrow to some packages
```

CI (`.github/workflows/ci.yml`) runs the Go job (lint and race tests), the integration job, `govulncheck` and the UI
job on every push to `main` and on pull requests.

To write a store adapter of your own, run the conformance suite from its tests:

```go
func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T, cascades ...store.Cascade) store.Store { /* open a fresh store */ })
}
```
