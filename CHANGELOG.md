# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/) (while it is below 1.0, a minor version may change an
API).

## [Unreleased]

## [0.15.0] - 2027-01-01

Every page comes whole, and is refreshed whole: one mechanism that every route goes through (ui/README.md, "Screens").

### Added

- **UI, `PageHandle.reads` and `PageHandle.Skeleton`**: a route names everything its page draws from. One gate mounts the page
  once all of it is known, shows its placeholder meanwhile, and reads it again in one change. With it `optional`,
  `extra`, `needed`, `nothing`, `later`, `settle`, `refresh`, `useRefresh`, `useOpening`, `PageBars`, `BarSections`, `barsOf`, `WarmLink`, and the
  queries as options (`passkeysQuery`, `sessionsQuery`, `deviceLinksQuery`, `adminAccountsQuery`, `auditQuery`, `txnQuery`).
- **UI, `reads`** (RouteOptions): what the application's slots on the frame, the connect, account and consent pages draw from.
- **UI, `onUnnamedRead`** (AppOptions): tells a test build of a query that a page starts without having named it.
- **UI, `Page inlineTitle`**: a page whose title stands in the nav bar from its first frame.

### Changed

- **UI, newer data fades in as one picture** (a view transition), and only when something changed. What the person does
  changes the page once, with the server's answer. Mounted queries no longer read again on their own on focus, mount or
  reconnect (`makeQueryClient`): the gate does.
- **UI, no entrances:** the sign-in, setup, join, consent, app-connect and farewell pages are there as a whole; `Halo` is
  a still glow. The steps of setup and join slide without an empty moment in between.
- **UI, «Connect a device»** asks for the passkey first and opens its sheet with the link; QR codes come with their links.
- **UI, the sign-in page and the last step of setup and join** wait for everything the next page draws from.
- `useSessions` and `useDeviceLinks` give `null` where the server has no such list (they gave a 404 error); `useAudit`
  gives `{ entries, more }` with `older()`.
- **UI, no answer holds the app back:** its start is blank for a second at most, then the frame's bars and the page's
  placeholder show; what only explains or decorates is waited for 2.5 s and fades in later; one answer that hangs stops
  no refresh. A read without an answer for 30 s fails (`timeout`).
- **UI, a sign-out the server did not make** is told, and the person stays signed in; the page said "signed out" before.
- **UI, a one-time link that was made** is shown at once, also when the list or the code of the QR picture cannot be read.
- **UI, «too many tries»** on a page is over by itself after the server's `Retry-After`.
- `ErrorState`'s button waits while what it reads again is on its way.

### Removed

- **Breaking, UI:** `loaders`, `prefetch`, `prepare`, `connect.placeholderDelay` and `'pending'` of `connect.useExtra` (all of it
  follows from `reads`), `useDelayed`, `absent`, `Rise`, `DeviceLinkSheet` (now `DeviceLinkButton`). `PageHandle.reads` is required.

### Fixed

- The title of a page without a large title was missing from the nav bar for one frame.
- A second one-time link opened in the same tab (setup, join, `/connect-app`) was ignored, and «Retry» after a lost network
  forgot the link.
- Connections that could not be read were shown as "not connected to any assistant".
- **A tap after an update of the server** on a page the app had not loaded yet ended on the router's bare error page. The
  address is loaded from the server now; anything else that is thrown shows a page with words and «Reload», in the frame.
- After a start without a network the app comes back whole, by itself or with «Retry».
- **After a sign-in nothing of the person before is left:** every answer read before it is forgotten.
- A page that left for the sign-in when its session ended came back from there at once, again and again.
- «More» in the tab bar was open again after the way back from a tab chosen in it.

## [0.14.3] - 2027-01-01

### Fixed

- **UI, `/connect#<id>` is at its card from the first frame, always.** 0.14.2 still lost to the router on a slow phone: the
  position the page was left at in an earlier visit came back after the card was scrolled to. A link to a place on a page
  never gets an earlier position back now.

## [0.14.2] - 2027-01-01

### Fixed

- **UI, `/connect#<id>` scrolls to its card again** (the way back from a connect flow): since 0.14.1 the page comes whole,
  together with the router's scroll restoration, which put it back to the top after the card was scrolled to.

## [0.14.1] - 2027-01-01

What a stand with a real hub still showed in parts after 0.14.0: the sign-in, "/", the services page and the tab bar.

### Added

- **UI, `prepare(to)`** (AppOptions): called after a sign-in with the path the person goes to, while the sign-in page is
  still there and its button waits (4 s at most): the application reads what that page draws, so it opens whole.
- **UI, `home(account, me)`** (AppOptions): where "/" leads, from the account. The route's loader asks it, so "/" is never
  drawn on the way to the first tab.
- **UI, `loaders`** (RouteOptions): an application's loaders for the connect and account pages, `connect.placeholderDelay`
  and `connect.placeholderIntroKey` for the connect page's placeholder, `SkeletonText` (the room of a text as still
  bars, one per line) and the query options `meQuery`, `accountQuery` and `connectionsQuery`.

### Changed

- **UI, the sign-in page stays until the next page is there.** It used to leave as soon as the session was open, and the
  canvas stayed empty while the account and the first page were read. The frame's own route has a loader now: who signed
  in, and the account (at most 300 ms for an application without `useTabs`).
- **UI, the connect page waits up to 300 ms for the connections**, and its placeholder is its own cards, each in its
  place and size, instead of three rows.
- **UI, the tab bar stays in its place while a page slides in.** A phone's browser grew its viewport with the page that
  starts 24 px to the side, and the bar left the screen until the slide ended; the frame clips it now.

## [0.14.0] - 2027-01-01

«Screen = one frame»: the person sees the old page or the new one, whole, never a state in between. No API changes for
an application that sets none of the new options; its pages change in one frame and its placeholders are still bars.

### Added

- **UI, revisions** (`api.getRevised(path, rev, opts)`, `revOf`): a GET that names the rev of the copy the caller holds
  (`If-None-Match`) and answers `{ same: true, rev }` on 304, or `{ same: false, data, rev }`. A weak ETag (`W/"…"`, a
  compressing proxy's) gives the same rev. The answers stay `no-store`; the caller keeps the rev in memory.
- **UI, `useSkeleton(pending, delay = 150, min = 300)`**: the one placeholder policy: nothing for an answer within
  150 ms, and a placeholder once shown stays at least 300 ms. Every shared screen with a skeleton uses it (Services,
  Family, passkeys, sessions, the audit log, the families list).
- **UI, `prefetch` and `queryClient` options**: the tab bar and the sidebar call `prefetch(path)` on intent (pointer
  over, press start, focus); `queryClient` lets the application's route loaders read through the app's own client.
- **UI, `connect.useExtra` may return `'pending'`**: the services page keeps its placeholder until the extra card's
  data is there, so the sub-text and the card do not arrive after the list.

### Changed

- **UI, page changes in one frame**: the old page leaves in the commit the new one arrives in (no cross-fade through the
  canvas, no two pages at once). Push and pop slide the new page's content 24 px at full opacity; a tab switch is
  instant.
- **UI, the shell waits for the account** when the application's tabs come from it (`useTabs`): the Splash until the
  account answers, so the tab bar is drawn once in its final order. `/` shows the Splash, never an empty frame, until it
  lands on the first tab.
- **UI, Services without the entry cascade**: the cards are drawn at once.
- **UI, skeletons are still bars** (the owner's pick): `.fh-skeleton` has no shimmer and one colour on every surface
  (`--skeleton`), and `Skeleton` is a pill unless the caller gives the shape. `.fh-skeleton-shimmer` keeps the sweep for
  a screen that wants it.

## [0.13.0] - 2026-12-27

Additive for the API: an application that does not set `appLinks.android` sees no change but the passkeys texts in five
languages.

### Added

- **UI, the app on Android phones** (`appLinks.android`): an application whose app also runs on Android sets
  `android: true` next to `scheme`. An Android phone then gets the same app link as an iPhone: «Открыть в приложении»
  on the `/join` done screen (without «Скачать в App Store», which stays iPhone and iPad only) and «Подключить
  приложение» on the passkeys page. The desktop QR code's text says "phone" instead of "iPhone". The flag is dropped
  without a usable `scheme`. Without it nothing changes: Android sees no app buttons, and the QR text names the iPhone.
- New string `connectapp.qr.text.phone` in all 14 languages.

### Changed

- **UI package:** where Apple and Google name a passkey differently (Ukrainian, Dutch, Polish, Brazilian Portuguese,
  Traditional Chinese), the texts use Google's word, the step-up sheet's `stepup.text` included, and in Ukrainian,
  Dutch and Traditional Chinese the sign-in hint and the page's explanation give Apple's word in brackets. The
  passkeys page's title, and every text that names the page (`onboarding.invalid.device`, `sessions.revoke.footer`,
  `appconnect.text`), keep its current name, because the iPhone app points people to the page by that name; the other
  texts use Google's word. Texts only: no key changes. An application that overrides `passkeys.*` or points people to
  the page by name should check its own texts.

## [0.12.1] - 2026-12-26

Additive for the API: an application whose resources carry no `title` sees no change.

### Changed

- **UI, a resource's `title`** now names it wherever a page shows the resource to a person, not only on its card: the
  connect page's order, the revoke confirmation, the connection rows of a member's sheet and of the recovery notice,
  and the delete page. `name` stays what Claude's add dialog and the ChatGPT sheet carry. Keep it ASCII: Claude warns
  on each tool approval of a connector whose name is not. An application can now title a resource in the person's
  language and keep an ASCII name for the connector.

## [0.12.0] - 2026-12-24

Additive for the API: an application that passes no new option sees no change but the step-up sheet's words and glyph,
the look fixes under Changed and Fixed, and the 499 of a request its client cancelled.

### Added

- **UI, a person's own colour** (`usePersonColor`): a hook called by every `Avatar` that returns a function from a
  person's id to `{ light, dark }` (any CSS colour), so the application draws a person in one colour on every screen and
  in its own apps (a multi-module hub: its people palette). `undefined` for an id, and the default without the option,
  keep the tile colour picked from the id. `PersonColor` is in the TypeScript types.
- **UI, `--tab-bar-clear`**: the shell sets the height the tab bar takes at the bottom, the safe area included, below
  `lg` (`0px` from `lg`), for any layer of the application that has to sit above it.
- New string `stepup.text.faceid` in all 14 languages.

### Changed

- **UI, a phone's toast sits under the navigation row** (52 px under the safe area) instead of 12 px from the top,
  where it covered the page's back link.
- **UI, the step-up sheet says what the device has.** On an iPhone or iPad «Чтобы {{action}}, нужен Face ID.» with
  the Face ID glyph; everywhere else (a computer, an Android phone) the neutral `stepup.text` «Чтобы {{action}}, нужен
  ключ входа.» with the key glyph, in all 14 languages. Before, every device was told «Face ID или Touch ID», and a Mac
  got a fingerprint, though its passkey may be on a phone or a security key. «Face ID», and in Russian the words after
  the comma, never break (no-break spaces).
- **UI, the phone's action sheet sits above the tab bar** (`--tab-bar-clear`) instead of over its labels, and goes to
  the bottom of the screen when it opens over another sheet.
- **UI, Russian relative times without dots**: «5 мин назад», «через 2 ч», and days in full words with their plural
  forms («2 дня назад», «5 дней назад», «через 2 дня»; «вчера» and «завтра» stay, «позавчера» goes), as the hub's own
  screens write them. Two dates more than 24 hours apart on one 25-hour day (the autumn clock change) read «сегодня». Under a
  minute and beyond a week, and every other language, as before.
- **UI, no hyphenation in sheets and confirmations**: `p.prose-ru` hyphenates only outside a `<dialog>`, and the leave
  sheet's and the delete page's paragraphs no longer carry it.

### Fixed

- **A request its client cancelled is no server error.** When the client goes away (a closed tab, an aborted fetch, an
  assistant that cancels a call) and the store or another service fails with the cancelled context, the people and
  account API (`people`), the auth API (`auth`), the MCP door (`mcpguard`) and the OAuth token and revoke endpoints
  (`oauth`) log it at debug and answer `499` with no body (`httpsec.StatusClientClosed`), instead of an error log line
  and a `500 internal`. Only the cancellation itself does: a deadline that passed, or another failure after the client left,
  still answers 500 with the error logged. `httpsec.ClientGone(ctx, err)` tells them apart for an application's own handlers; the request log counts 499 as an ordinary answer.
- **UI, the text field's focus ring.** Tailwind 4's `outline-none` also sets the outline style to none, so
  `focus-visible:outline-2` drew nothing: `TextField` showed no focus ring at all, and no red ring when invalid. Both
  set the style now (`outline-solid`).

## [0.11.0] - 2026-12-22

For applications whose one resource is made of several services (a multi-module hub's «one connector» for the services
each person ticked), and for applications with an Android app next to the iPhone one (app connect can now prove the
Android app genuine, as App Attest does for iOS). Additive: an application that uses none of the new options, and a
catalog or a tool without the new fields, sees no change in the server's answers, byte for byte; the three look
changes of the UI package are under Changed.

### Added

- **`core.ToolInfo.Group`**: the section the consent screen lists a tool under, e.g. the service a tool of a resource
  that holds several services belongs to. The consent view carries it as each tool's `group`; empty means no sections,
  and the view has no `group` member, as before.
- **`core.PersonalResources`**, an optional interface of the `core.ResourceCatalog`: `ResourceFor(ctx, person, id)`
  describes a resource as one person sees it, for a resource whose content depends on who connects it. The consent view
  (`GET /api/oauth/txn/{txn}`) shows it in place of `Resource`, for every resource of the catalog, after every other
  check has passed (`core.ErrNotFound` is the 404 of a resource that cannot be connected). Nothing else reads it. The
  gatekeeper finds the interface by a type assertion on the very `Catalog` value: pass it itself, never a wrapper.
- **`mcpguard.Guard.TryAdmit(info, id)`**: an in-flight place in resource `id` for the holder of `info`, writing no
  `429`; `ok` is false when none is free and the caller answers in its own way. For a door whose one call goes on to
  another resource (a bundle's tool call to one module), so that the call holds a place there as a call of that
  resource's own door would and the two doors share its places. `release` can be called twice.
- **UI, consent by service.** Tools that carry a `group` are listed one collapsible row per group, closed to start
  with: its name, a count line («3 tools · 1 changes things», or «... · read only», with the plural forms of every
  language) and the tools, reads before writes. A callout names the groups that can change things. A resource without
  groups looks as before. A resource with no tools shows «Nothing is ticked yet»: no Allow, a link to
  `consent.emptyTo` (default `/connect`) and a Cancel that answers deny. `consent.GroupTile` draws a group's icon;
  `consent.Description({ resource })` replaces the line under the title with the application's own (e.g. localised)
  text. `ConsentTool.group` is in the TypeScript types.
- **UI, the connect page's extra card.** `connect.extra(account)` draws one more card after the list, under its own
  heading and with its own page sub-text (`introKey`), for a connector of the application's own that is made of the
  others; `connect.useExtra(account)` does the same from a hook that can read the application's data and re-renders
  with it; `connect.BodyStart` draws inside an opened card before the connect block; `connect.resourceName(id)` names a
  connection's resource that the account does not list (the member sheet, the revoke confirmation, the recovery
  notice). New optional `Resource` fields: `title` (the card's heading, when it differs from the connector's `name`),
  `connectNote` (a line above the address) and `connectOff` (the assistant buttons are off, the reason stands in place
  of the hint under them; the address stays copyable).
- **UI, the ChatGPT sheet names the connector.** For a card with a `title` the sheet's second step also asks for the
  name, in a copy field of its own above the address's. Without a title: as before.
- New strings in all 14 languages (`connect.name`, `connect.chatgpt.sheet.step2.named`, `connect.chatgpt.sheet.url`,
  `consent.empty.*`, `consent.group.*`).
- **Android Key Attestation at the app connect exchange** (`auth.Options.AndroidAttest`, `auth.AndroidAttest`,
  `auth.AndroidApp`; needs `AppConnect`): a body with `"attestation_format": "android-key"` carries the
  `certificate_chain` of a Keystore key whose attestation challenge is the same client data hash as App Attest's. The
  chain is verified offline against Google's two hardware attestation roots, built in: the key's certificate alone
  carries the extension, the challenge matches, the key and the attestation live in the TEE or StrongBox, the
  bootloader is locked and the system verified, and the package and every signing certificate digest are allowed.
  Every refusal is the same `400 attestation_invalid` and leaves the code live. Apple only, Android only or both can
  be set; discovery reports `android_key_attestation` while set; the exchange's audit entry adds `attested_app` (the
  package) and `attestation_format`. `auth.ParseAndroidStatusList` reads Google's revocation list for
  `AndroidAttest.Revoked`; the gatekeeper fetches nothing. Docs: NATIVE.md, SECURITY.md, EMBEDDING.md, OPERATIONS.md.

### Changed

- **UI, the address stacks by its own width.** The copy field (in every connect card and in the ChatGPT sheet) puts the
  address and its button on one line from 640 px of the box's own width (a container query); narrower, the address
  (13 px, broken only after a slash) has a line of its own and the button spans the box below it, so a long address is
  never cut or pushed out of a phone.
- **UI, connection rows wrap.** A connection's subtitle («last used 12 min ago») is no longer clamped to one line, so
  it wraps on a phone instead of being cut.
- **UI, a resource with no tools** shows the «Nothing is ticked yet» screen on the consent page, without Allow. Before,
  it showed Allow over an empty list. The server gives no other signal, so this holds for any resource whose tool list
  is empty or null.

## [0.10.1] - 2026-12-16

For Family Hub's one-command installer: a tunnel can be removed, and an expired authorization is told apart from
other failures.

### Added

- **`tunnel/cloudflare`: `Connector.Disconnect`** removes the tunnel a directory holds, after a fresh authorization
  link: it deletes the hostname's CNAME to the tunnel through Cloudflare's API with the token of the new account
  certificate (`cloudflared` has no command for it; a record that points elsewhere is left alone), then the tunnel
  (`cloudflared tunnel delete -f`; one deleted in the dashboard counts as deleted), then `config.yml`,
  `credentials.json` and `tunnel.json`, and the certificate. A DNS record Cloudflare refuses to delete does not stop
  the rest: the error wraps `ErrDNSRecordKept` and says what to delete in the dashboard. A directory without a tunnel
  is `ErrNotConnected`. New `Options.StopHint` (printed last), `Options.APIBase` and `Options.HTTPClient` (tests).
  - Before it deletes anything it asks Cloudflare for the name of the zone the operator authorized: a zone that does
    not hold the hostname stops it with `ErrWrongZone` (the message names that zone; nothing is deleted), so the real
    CNAME is not left behind a deleted tunnel. A zone Cloudflare does not name is not checked.
  - It returns a `Disconnected`: the directory's `Record`, and `DNSRecordDeleted`, `TunnelDeleted` and
    `FilesDeleted`, filled in on every way out, so a caller can audit a partial outcome.
- **`ErrNotAuthorized`**: a connect (or disconnect) whose authorization link was shown and then expired or was not
  used while `cloudflared` waited. Run it again for a fresh link: an installer can offer a new one in a loop. A login
  that fails before it shows the link returns the real error (e.g. `cloudflared is not installed here`), and a stopped
  one wraps `context.Canceled`; neither is `ErrNotAuthorized`.
- **`Connector.StopLogin`** stops the `Connect`, `Start` or `Disconnect` that waits for its authorization, which then
  ends with an error that wraps `context.Canceled`, having created or deleted nothing; it reports whether it stopped
  one. A call past its authorization is left alone. A newer connect or disconnect uses it to take over from one whose
  operator has gone.

### Fixed

- The text under the authorization link said that `cloudflared` gives up "after a few minutes (about four)"; it waits
  about ten (nine were measured with cloudflared 2026.11: ten requests to Cloudflare, each held open for up to a
  minute). It now says "several minutes", which stays true when `cloudflared` changes, and the error of an expired
  link says to run the command again for a fresh one.

## [0.10.0] - 2026-12-13

For applications where people make their own accounts and an app store requires them to delete them in the app.
Opt-in: with the option off, every route and answer is v0.9.0's, byte for byte.

### Added

- **`people.Options.SelfDelete`**: a signed-in person deletes their own account with `DELETE /api/me` (session, CSRF
  header, step-up, and `{"confirm": "<their own display name>"}`), from a browser or a native app's
  `Authorization: Session`. `204`; a browser session's cookie is cleared.
  - A member always may. An owner may while another active owner of the account remains; the last owner gets
    `409 last_owner` (`people.CodeLastOwner`: delete the account instead), the superadmin `409 superadmin`
    (`people.CodeSuperadmin`). The refusals come before step-up. A wrong or missing `confirm` is `400 invalid`.
  - The effect is a removal's: `PersonStore.Delete` (passkeys, sessions, grants, tokens and the application's
    `Cascade`s) in one transaction that locks the account's other owners, so two owners leaving at once cannot both
    go. Audited in the account as `account.member.leave` (`people.ActionMemberLeave`), actor and target the person,
    detail `role`. The application's `Eraser` is not called.
  - `GET /api/account` carries `"self_delete": "allowed" | "last_owner" | "superadmin"` while the option is on: how
    the UI and a native app find the feature and what to show.
  - `(*people.Service).Leave` for an application's own use; `people.ErrLastOwner`, `people.ErrSuperadminLeave`.
  - Docs: NATIVE.md ("Deleting your own account": the exact request, answers and errors), EMBEDDING.md, SECURITY.md,
    ARCHITECTURE.md, UI.md.
- **UI package:** "Delete my account" on `/account` when the account carries `self_delete`: a sheet with what goes and
  what stays, the person's name as confirmation and a step-up, then the farewell page (`/account/deleted?me=1`). The
  last owner is pointed to "Delete everything", the superadmin is told why not. New strings in all 14 languages.
- **storetest:** `LockLastOwner`, transactions that lock the others' records and delete their own leave exactly one;
  `DeletePersonInvites`.

### Changed

- **`PersonStore.Delete`** (both adapters; a self-deletion and an owner's removal alike) also deletes the one-time
  links bound to the person, in the same transaction: invites whose `PersonID` is the person (device links, app
  connect grants and the device links they made, recovery links for them) and the person-bound links they made
  (recovery links for someone else). They could not be redeemed any more but kept the person's id and name until the
  account went. Member and owner invites the person made stay and keep working, as before. An own store adapter does
  the same (`storetest` `DeletePersonInvites`).
- **UI: "Connect in ChatGPT" on phones and tablets** (iOS, iPadOS, Android) opens a sheet instead of a link to
  chatgpt.com. The ChatGPT app takes that link and cannot add connectors (they are added on ChatGPT's website only), so
  the sheet says so and lists three steps: open chatgpt.com in a browser on a computer, add a custom MCP server and paste
  the service's address (shown with a Copy button), sign in with your passkey and approve. It is a dialog with a title,
  Escape, a close button and Done; "chatgpt.com" is plain text, never a link. Computers and Claude are unchanged. New
  `isPhoneOrTablet()` (`ui/src/lib/device.ts`). Six new keys in all 14 languages (`connect.chatgpt.sheet.*`, and
  `connect.hint.phone`, the footnote on phones unless an application's `hintKey` names one).
- **Names need a visible character** (not opt-in: the one exception to the line above). `auth.NormalizeName` refuses a
  name that has nothing a reader can see: only zero-width spaces and joiners, word joiners, bidirectional marks and other
  format characters (Unicode Cc, Cf, Cs, Co), spaces and separators (Zs, Zl, Zp), default-ignorable code points (Hangul
  fillers, variation selectors, tag characters, ...) or combining marks with no base. Letters of every script and emoji
  are fine. Modules and apps drew such a name as an empty string. It is one function (`hasVisible`) inside the one name
  rule, so it covers every path that sets a name: the first superadmin's setup (`name`, `account_name`), joining by an
  owner or member invite, the name an invite carries (`POST /api/account/invites`, `IssueInvite`), creating a family
  (`POST /api/admin/accounts`), passkey names and `auth.App` names. The error is the usual `400 invalid`
  (`name must contain at least one visible character`; `ErrInvalidName` from the Go API). No data is migrated: an invite
  made earlier with such a name is not offered on the join page (`POST /api/auth/token` answers `"name": ""`) and not
  used, the person types their own.
- **UI: invisible names.** The join, invite and new-family forms say why before sending (`form.visible`, new `nameError`
  and `nameProblem` in `ui/src/lib/names.ts`; the length is counted in characters, not UTF-16 units). Where the screens
  draw a stored name with nothing visible (rows, titles, sidebar, consent, audit, recovery), they show "Unnamed"
  (`name.unnamed`) and the `Avatar` a `?`. Two new keys in all 14 languages. `shownName`, `hasVisibleCharacter`,
  `nameError` and `nameProblem` are exported for an application's own pages.

## [0.9.0] - 2026-12-12

For applications whose accounts keep a resource from some of their people (a multi-module hub: the owner picks who in
the family uses a module). Additive: an application whose catalog does not implement the new interface sees no change.

### Added

- **`core.PersonalCatalog`**: a `ResourceCatalog` with `AllowedFor(ctx, person, resource)`, whether a person may use a
  resource apart from whether it is on for their account (`Available`). When the catalog an application passes in
  implements it, the gatekeeper asks it wherever a person uses a resource:
  - the consent view and its answer (`oauth`): a person kept out gets the same 403 `forbidden`, with the same message,
    as for a resource that is off for the account, and nothing is stored;
  - the token endpoint, code exchange and refresh (`oauth`, inside the store transaction, so the catalog must only
    read): `invalid_grant`, with nothing spent, revoked or audited, so the same code or refresh token works again once
    the person is let back in; a refresh replayed within the grace window is refused too; only `AllowedFor` is asked
    there, so a resource switched off for a whole account keeps its connections as before;
  - every call `mcpguard` lets through (`Middleware` and `MiddlewareFor`): 403 `forbidden`, the same bytes as a
    resource that is off for the account, not counted as a failed credential.
  An error of `AllowedFor` is the same internal answer as a failed `Available`. Docs: EMBEDDING.md, OAUTH.md,
  SECURITY.md, ARCHITECTURE.md.

### Security

- Go toolchain 1.26.12: `net/http` fixes for GO-2026-7052, GO-2026-7051, GO-2026-7049 and GO-2026-7037, which
  govulncheck reported against 1.26.11.

## [0.8.0] - 2026-12-12

### Added

- **UI package:** `ConnectSlots.collapsibleConnect`, opt-in (default off, the connect page is unchanged without it): in an
  opened service card the connect block (the address, the «Connect in ChatGPT / Claude» buttons, the person's
  connections) is one collapsible section, closed by default. Its header is a button (`aria-expanded`, `aria-controls`)
  and always shows a summary: «Connected: Claude», «Connected: ChatGPT, Claude» or «Not connected». It opens by itself
  (and opens the card too) when the person comes back to the page after pressing an assistant button, or when a new
  connection of that card appears, and a `/connect?connected#<resource id>` deep link opens the card and its block.
  Independent of `collapsible`; `BodyEnd` stays outside the section. New strings `connect.block`,
  `connect.summary.none`, `connect.summary.some` in all 14 languages.

### Fixed

- **UI package:** the field `Badge` (e.g. «optional») gets its own text token `--badge-text`, reaching WCAG AA 4.5:1 in
  both themes on every surface it sits on (it measured 4.48 on a light sheet and 4.40 on a dark card in a sheet).

## [0.7.0] - 2026-12-09

For apps that push to their people and give their modules tabs: a session remembers its passkey, and the UI package
takes dynamic tabs and an account-page section of the application's own. Additive: an application that uses none of it
sees no change.

### Added

- UI: `AppOptions.AccountSection`, the application's own section of the account page, after «Вход» (a hub draws
  «Уведомления и звонки» there).

- **A session remembers the passkey it was opened with:** `core.Session.CredentialID`, the credential id of the passkey
  a sign-in asserted or a registration created (any kind of link, either transport). Rotations (sign out on other
  devices, passkey delete) keep it; a session opened before this release, or by a path with no passkey, reads it empty.
  Read it from `core.Viewer.Session`; no route shows it, so every answer stays byte for byte the same
  ([docs/NATIVE.md](docs/NATIVE.md#the-passkey-a-session-was-opened-with)). SQLite migration 6 (a nullable `BLOB`
  column); MongoDB gets an additive `credential_id` field. A store adapter of your own keeps the field and runs
  `store/storetest`.
- **UI: dynamic tabs.** `AppOptions.useTabs?: (me) => TabDef[]`, a hook called inside the signed-in shell like
  `useBadges`, returning extra tabs drawn before the static `tabs` (a hub returns one per module that has a tab, and `[]`
  while its account loads). Their routes are the application's own; a page under a dynamic tab's `root` lights it, and
  badges work by `id`. The tab bar (under 1024 px) shows at most 5 items: with more, the first 4 and «Ещё» (`tab.more`,
  in all 14 languages) with a sheet of the rest, where the selected tab keeps its highlight through «Ещё»; the sidebar
  lists all. With `useTabs`, `/` waits for the account and lands on the first visible tab; without tabs, or without the
  option, it is `/connect` as before ([ui/README.md](ui/README.md), [docs/UI.md](docs/UI.md#your-own-pages)).

## [0.6.0] - 2026-12-09

App connect, the way every hub connects a native app through its own web page
([docs/NATIVE.md](docs/NATIVE.md#app-connect)). Opt-in: with `auth.Options.AppConnect` off nothing changes, and with it
on every answer of v0.5.0 to a browser stays the same, byte for byte (`TestBrowserAnswersAreThoseOfV050`).

### Added

- **App connect** (`auth.Options.AppConnect`, needs `NativeSessions` and `DeviceLinks`; `auth.New` refuses it
  otherwise), OAuth for native apps with PKCE:
  - `POST /api/me/app-connect` `{"challenge"}`: a browser's session with a fresh step-up (a native session is
    `400 invalid`) approves the app; `201 {"code", "expires_at"}`. The grant lives 2 minutes, is used once, and at
    most 5 are live per person (`409 conflict`; the person is locked, as for device links). Audit:
    `auth.app-connect.approve`.
  - `POST /api/auth/app-connect/token` `{"code", "verifier"}`: native clients only (a browser's headers are
    `400 invalid`), 20 a minute per address. The code must be live and `base64url(SHA-256(verifier))` its challenge
    (constant time); the person active and in the account. Every refusal is the same `404 not_found`, and a wrong
    verifier does not use the grant up. In one transaction the grant is used and a device link is made: 10 minutes,
    not among the person's pending device links, and redeemed only with `"session_transport": "header"` (a cookie
    redemption is `400 invalid` before the ceremony is taken). `200 {"token", "expires_at"}`. Audit:
    `auth.app-connect.exchange`, with the approval's address (`approved_from`) and whether it differs from the
    exchange's (`address_changed`).
  - Grants and their links are withdrawn with the person's device links ("sign out on other devices", deleting a
    passkey, a recovery, `reset-access`).
  - `app_connect: true` in `auth.Discovery` while the option is on (absent otherwise; `native_level` stays 1).
- `core.InviteAppConnect`, `core.Invite.Challenge`, `core.Invite.AppGrant`, `core.Invite.ApprovedFrom`,
  `auth.AppConnectTTL`, `auth.AppConnectLinkTTL`; the conformance case `InviteAppConnect`; MongoDB fixtures of a grant
  and its link.
- **SQLite migration 4** ("app connect"): `challenge` and `app_grant` on `gk_invites`; **migration 5** ("app connect:
  the approving address"): `approved_from`. MongoDB: three optional fields, no migration.
- **The UI package's app connect page** (`/connect-app`, and the `/join` continuation):
  - both callbacks carry `iss`, the page's own origin (RFC 9207):
    `<scheme>://connect?code=<code>&state=<state>&iss=<origin>` and
    `<scheme>://connect?error=cancelled&state=<state>&iss=<origin>`. The app must drop a callback whose `iss` is not
    the hub it opened (the mix-up in NATIVE.md);
  - a session the page made itself (a sign-in on `/connect-app`, the registration of `/join`) is signed out after
    the answer, before the hand-over; a session that was there before stays;
  - the consent names the hub's address, and its warning says when to go on: only right after tapping sign-in in the
    app or scanning a link with it, in all 14 languages;
  - the sign-in's `?next=` never leads to `/connect-app`, in any form (case, trailing slash, query, fragment, dot
    segments, percent escapes): the person lands on the default page instead (review R3-09). A client-side
    navigation to the page would skip the server's `Sec-Fetch-Site` check; it is entered only by a real navigation.
- Race tests of the grant limit and of concurrent exchanges against `sqlitestore` and `mongostore`; an end-to-end test
  of the flow with the app authenticator's test vector.
- `docs/NATIVE.md`: "App connect", the app authenticator's registration without a second prompt in this flow (and
  its real time bound: the step-up window, the grant and the device link, at most 17 minutes), and the threats
  (device-code phishing and why a callback with PKCE, callback interception, the mix-up and the issuer, an installed
  app that runs the flow itself, the full power of the exchange's device link).
- **App Attest at the app connect exchange** (`auth.Options.AppAttest` = `&auth.AppAttest{AppIDs, AllowDevelopment}`,
  needs `AppConnect`; security review R3-02): the exchange takes a code only from a genuine copy of an allowed iOS app.
  - The body gains `key_id` (base64url of the 32-byte key ID) and `attestation` (base64url of Apple's CBOR
    attestation object), made over `SHA-256("mcp-gatekeeper-app-connect-v1\n" + public_url + "\n" + code + "\n" +
    verifier)`, `public_url` exactly as discovery prints it.
  - Verified offline before any code check, in Apple's order: the object, the chain to Apple's App Attestation Root CA
    (built in, SHA-256 `1C:B9:82:3B:…:62:42:C9:32`) at the request's time, the nonce extension, the key ID, the app
    ID, the counter, the production environment (development only with `AllowDevelopment`), the credential ID, and,
    when present, Apple's launch validation category (an iOS app's build only) and bundle version.
  - Any failure is `400 attestation_invalid` (`auth.CodeAttestationInvalid`) with one message; the log names the
    check; the grant is not used up. The audit entry `auth.app-connect.exchange` gains `attested_app`.
  - `app_attest: true` in `auth.Discovery` while set (absent otherwise). Unset, nothing changes.
  - The accepted launch validation categories are TestFlight (2) and App Store (4); development signing (3) and ad hoc
    or enterprise (5) only with `AllowDevelopment` (review R3-15).
  - An accepted attestation is logged at info level with the category, whether the bundle version was present and the
    environment, nothing secret (review R3-11: the first real TestFlight exchange confirms the category mapping).
  - Tests against attestations built under a test root (one refusal per check); the embedded root is pinned by its
    fingerprint, and no third-party sample is kept in the repository (review R3-16). CBOR through `fxamacker/cbor`
    and DER through `x/crypto/cryptobyte`, both already in the module graph (now direct requirements).
- `docs/NATIVE.md`: "App Attest"; the installed-app threat and its residual risk now say what App Attest closes and
  what remains.

## [0.5.0] - 2026-12-08

Native clients of the account API, device links, recovery links and the sessions list (v0.5.0, the design in
[docs/NATIVE.md](docs/NATIVE.md)). Everything that changes an answer is opt-in: with every new option off, every
existing answer is v0.4.3's, byte for byte (`TestBrowserAnswersAreThoseOfV043` compares the bodies and headers of the
cookie answers with the release's own, with the options off and on). Everything new in the UI package is opt-in too:
an application that does not pass `languages` to `configure()` keeps Russian and English, the same detection rule, the
same strings and the same screens.

### Added

- **Native session transport** (`auth.Options.NativeSessions`): `login/finish` and `register/finish` take
  `"session_transport": "header"` and answer `{"session": {"id", "token", "kind", "expires_at",
  "idle_timeout_seconds"}}` without a cookie; `Authorization: Session <token>` then authenticates every route behind
  `Viewer`, `RequireViewer` and `RequireStepUp`. A Session header decides alone (the cookie is not read), another
  scheme is ignored, and a session works only with the transport that made it (`core.Session.Kind`). "Sign out on
  other devices" and deleting a passkey answer a native client `200` with its new token; logout never sends it a
  cookie. `"header"` while the option is off, or an unknown value, is `400 invalid` before the ceremony is taken.
- **Sessions list:** `GET /api/me/sessions` (kind, label, client, platform, times, current) and
  `DELETE /api/me/sessions/{id}` (another session than the current one needs a step-up; audited as
  `auth.session.revoke`). Public ids are `core.SessionID` of the stored hash. Always on.
- **Device links** (`auth.Options.DeviceLinks`): `POST /api/me/device-links` (step-up, at most 5 pending, 24 h),
  `GET`, `DELETE /api/me/device-links/{id}`; redeemed through `register/begin` and `register/finish`, which add a
  passkey to the person (`auth.device-link.create`, `auth.device-link.revoke`, `auth.device`).
- **Recovery links** (`auth.Options.Recovery` with `people.Options.Recovery`, a `people.RecoveryIssuer` over
  `(*auth.Auth).IssueRecovery`):
  `POST`/`DELETE /api/account/members/{id}/recovery` and `/api/admin/owners/{id}/recovery`, along the chain of
  `core.MayRecover` (403 `recovery_refused`, `people.CodeRecoveryRefused`, otherwise). Redemption wipes the person's
  passkeys, sessions and pending links in one transaction and keeps their account, role, term, permissions and AI
  connections; the chain is checked again with today's roles. `recovery` on the member rows of `GET /api/account` and
  `owners` on the rows of `GET /api/admin/accounts`, only where the viewer may recover. Audit:
  `account.recovery.create`, `account.recovery.revoke`, `auth.recover`.
- **Recovery notice:** `recovery_notice` on `GET /api/me` after a recovery, and `DELETE /api/me/recovery-notice`.
- **Pending recovery:** `pending_recovery` (`{"created_by": {"id", "name"}, "expires_at"}`) on the person's own
  `GET /api/me` while a live recovery link for them exists (with `auth.Options.Recovery`; read only).
- **Sessions checked again where access is handed out:** `core.SessionChecker` and `(*auth.Auth).StillSignedIn`. Making
  a device link, adding a passkey, making a recovery link, an invite or an account, and approving an OAuth connection
  check the caller's session again inside their transaction, with a write that conflicts on MongoDB too, so a request
  of a session that a recovery or "sign out on other devices" ended while it ran writes nothing (`401 no_session`).
- **Stores:** `SessionStore.Lock` and `PersonStore.Lock`, a write that makes concurrent transactions on the same
  record conflict (MongoDB: a `locks` counter; SQLite: transactions are serialized anyway), with conformance cases.
  The per-person rules (5 pending device links, one live recovery link) lock the person first, so they hold under
  concurrency on MongoDB as on SQLite.
- `internal/mongotest`, the integration tests' throwaway replica set; race tests of the rules above against
  `sqlitestore` and `mongostore`; MongoDB fixtures of an app session and a device and a recovery link.
- **App names** (`auth.Options.Apps`, `auth.App`): passkeys named after the app by AAGUID, `"app"` on passkey rows,
  sessions labelled after the app by the product of a native User-Agent.
- **Extra WebAuthn origins** (`auth.Options.ExtraOrigins`).
- **Operator links** (`auth.Options.OperatorLinks`): the admin command `issue-link device <person-id>`, with the
  token on standard input (`admin.issue-link`).
- **Discovery:** `auth.Discovery` and `(*auth.Auth).Discovery()`, the gatekeeper's part of an application's discovery
  document; `auth.NativeLevel`, `auth.SessionScheme`.
- `/api/auth/token` answers the new kinds (`device`, `recovery` with `issued_by`).
- **Stores:** `core.Session.Kind`, `core.Invite.PersonID`, `core.Person.RecoveryNotice`, `core.InviteDevice`,
  `core.InviteRecovery`, `core.PrefixSession`; `SessionStore.ListByPerson`, `PersonStore.SetRecoveryNotice` in every
  adapter, with `store/storetest` cases. SQLite migration 3; MongoDB fields written only when set.
- **The app authenticator's test vector** `auth/testdata/app-authenticator.json`, checked byte for byte and run
  through `register/finish` and `login/finish`; `GK_APP_AUTH_VECTOR=<file>` checks an app's own output the same way.

- **UI package: 14 languages, opt-in per application.** `configure({ languages })` names the languages the
  application offers, in the language page's order: en, ru, uk, de, pl, es, fr, it, pt-BR, nl, tr, ar, zh-Hans,
  zh-Hant (`LANGUAGES`, each with its own name, Intl locale, direction, quotation marks and plural forms). The default
  is `DEFAULT_LANGUAGES` = `['ru', 'en']` with the old rule.
  - With its own list, the starting language is the saved choice when offered, else the first of
    `navigator.languages` that matches (`matchLang`: zh-CN/SG → zh-Hans, zh-TW/HK/MO → zh-Hant, any pt → pt-BR, uk → ru
    only when uk is not offered, be → ru), else English.
  - The language page lists only the offered languages, by their own names (`LanguageName`), the current one ticked.
  - English and Russian stay bundled; every other language is a lazily imported JSON chunk. i18next switches only
    once the chunk is loaded (for `setLanguage` and for the application's own `i18n.changeLanguage`), and the
    application's strings for that language go on top. `configure()` resolves when the starting language is loaded,
    and react-i18next suspends until then, so there is no first paint in the wrong language.
  - A missing or empty string falls back to English, then Russian (`returnEmptyString: false`); Russian stands on its
    own and English still falls back to Russian.
  - The 12 new locale files (`ui/src/i18n/<code>.json`, exported as `./i18n/<code>.json`) hold every key of
    `en.json` with empty values: the texts come in a later release. `npm run i18n:sync` keeps them in line with
    `en.json`; `ui/src/i18n/locales.test.ts` checks keys, placeholders and plural forms of every locale.
- **UI package: right to left.** Arabic sets `<html dir="rtl">` together with `<html lang>` (and `ltr` again for the
  others). The package's classes and CSS are logical (`ms-`/`me-`/`ps-`/`pe-`/`start-`/`end-`/`text-start`,
  `inset-inline`), so layouts mirror; chevrons, the back arrow and the sign-out arrow flip; page slides, the switch
  and a segmented control's arrow keys follow the reading direction; URLs, codes, the MCP address, IPs and audit
  actions stay left to right (`dir="ltr"`, Unicode isolates via `ltr()` and `quote()`). New: `useDir()`,
  `inlineSign()`, the `hairline-e` utility. An application's pre-paint script must set `dir` too (`ui/README.md`).
- **UI package: formatting per language.** Dates, times and relative times use each language's BCP 47 locale (24 h
  everywhere); Arabic uses Latin digits (`ar-u-nu-latn`, the Gregorian calendar), matching the digits i18next puts
  into strings. `quote()` uses each language's quotation marks. Counts use i18next plural keys with each language's
  forms (`ui/README.md`, Counts).

- **UI package: the screens of docs/NATIVE.md** (device links, sessions, recovery), each shown only when the server
  has the feature, so an application without the Go options sees today's screens (`ui/README.md`, Device links,
  sessions and recovery):
  - «Подключить устройство» on the passkeys page (step-up, QR, link, share, time left, «Создать новую» once expired),
    the pending device links with «Отозвать», the five-link limit explained; passkey rows name the app (`app`).
  - «Где выполнен вход» (`/account/sessions`, `SessionsPage`): the person's sessions in the UI's own words, this
    device marked, «Выйти» per session (another one after a step-up). «Выйти на других устройствах» moved here
    (`SignOutOthers`); it stays on the passkeys page only when the server has no sessions list.
  - «Восстановить доступ» (`RecoverySheet`): from the person's sheet, which now exists without a permission catalog
    when member rows carry `recovery`, and from the superadmin's family sheet for its `owners`; the consequences first,
    then step-up and the link with «Отозвать»; a live link on the row with «Отозвать»; `error.recovery_refused`.
  - `/join` words device and recovery links; the shell shows the recovery notice once, with the person's AI
    connections and «Отключить все», and acknowledges it; a read-only banner on the account and passkeys pages while
    a recovery link for the signed-in person is pending (`pending_recovery`).
  - `appLinks` (`{ scheme?, appStoreUrl?, name? }`, each optional): «Открыть в приложении» only opens
    `<scheme>://open?hub=…&kind=…` (never a token, never touching the clipboard; never offered for a recovery link),
    «Копировать ссылку» copies it explicitly with a hint naming the one app to paste it into (`name`), and «Скачать в
    App Store» on `/join` and in the device-link sheet.
  - Passkey rows that only claim the application (a known AAGUID) show its name with the generic key icon: an AAGUID
    is a hint, not proof.
  - Words for the new audit actions; every string in all 14 languages.
  - New exports: `SessionsPage`, `SignOutOthers`, `DeviceLinkSheet`, `PendingDeviceLinks`, `RecoverySheet`,
    `AppLinkButtons`, `TimedLink`, `useSessions`, `useDeviceLinks`, `absent`, `mayRecover`, `fmtDuration`,
    `appLinkUrl`, `validAppLinks`, `openAppLink`, and the wire types `Session`, `DeviceLink`, `CreatedDeviceLink`,
    `RecoveryLink`, `CreatedRecovery`, `AdminOwner`, `RecoveryNotice`.

### Changed

- `DELETE /api/account/invites/{id}` answers `404` for a device or recovery link (they have their own routes).
- **Since v0.5.0-rc.1:**
  - `session_transport: "header"` is `400 invalid` on a request with `Origin`, `Sec-Fetch-Site` or `Sec-Fetch-Mode`:
    a browser never gets an app token.
  - An app session's token is stored as `sha256("app" || 0x00 || token)` (a browser's stays `sha256(token)`), so an
    app token never works as a cookie, also after a downgrade to v0.4.x. App sessions made by rc.1 end; the app signs
    in again.
  - "Sign out on other devices" and deleting a passkey also withdraw the person's live device links, the operator's
    included.
  - Withdrawing a recovery link withdraws every live one of the person.
  - `auth.Options.Recovery` is required for recovery links: `IssueRecovery` refuses without it, and `Discovery()`
    reports it (applications no longer set `Recovery` themselves). With `Recovery` or `DeviceLinks` off, pending links
    of that kind are refused at `/api/auth/token`, `register/begin` and `register/finish`. `OperatorLinks` needs
    `DeviceLinks`.
  - The `<model>` and `<system>` of a native User-Agent are letters, digits, space and `.,_-` only; anything else is
    labelled from the platform table.
- **Upgrade notes:** SQLite runs migration 3 at the first start, and nobody is signed out; MongoDB needs nothing. An
  own store adapter implements `SessionStore.ListByPerson`, `SessionStore.Lock`, `PersonStore.Lock` and
  `PersonStore.SetRecoveryNotice` and keeps the new fields. An application that mounts routes from its own list adds the new ones it wants
  ([docs/EMBEDDING.md](docs/EMBEDDING.md#optional-native-clients-of-the-account-api)).
- **UI package API** (compile-time only for an application on the default languages):
  - `Lang` has the 14 codes. A `Record<Lang, …>` of the application's needs every code: make it `Partial<…>` with a
    fallback, or use `languageInfo(lang).locale`.
  - `packageStrings` is typed `Record<'ru' | 'en', …>`; `loadPackageStrings(lang)` returns any language's map.
  - `detectLang(saved, languages, enabled?)` takes the offered languages (default: the configured ones).
  - `configure()` and `setLanguage()` return promises (resolved at once for English and Russian).
  - `configure()` now also sets `<html lang>` and `<html dir="ltr">` for the starting language, the values a
    pre-paint script following the old rule has set already.
  - `InviteKind` has `device` and `recovery`; `TokenInfo.issued_by`, `Me.recovery_notice`, `Passkey.app`,
    `Member.recovery` and `AdminAccount.owners` are new optional fields.
  - New exports: `LANGUAGES`, `DEFAULT_LANGUAGES`, `LanguageInfo`, `PluralForm`, `isLang`, `langDir`, `languageInfo`,
    `matchLang`, `enabledLanguages`, `loadPackageStrings`, `useDir`, `LanguageName`, `ltr`, `inlineSign`.

### Fixed

- **Admin socket:** a command's log line is written before its result reaches the client, so the line is always there
  once the client has its answer (a test read the log too early on Linux).

## [0.4.3] - 2026-12-08

### Changed

- **UI package:** the connect page's Claude button is Anthropic's custom-connector install link
  (`claude.ai/customize/connectors?modal=add-custom-connector&connectorName=…&connectorUrl=…`).
  - Claude's "Add custom connector" dialog opens with the resource's name and MCP address filled in, and the person
    confirms there.
  - The address is still copied, silently, as a fallback.
- ChatGPT has no such link yet, so its button still copies the address (with the toast) and opens the Plugins page.
- The footnote under the buttons (`connect.hint`, EN and RU) says what each assistant does.

## [0.4.2] - 2026-12-08

### Added

- **UI package:** `ConnectSlots.collapsible`: connect cards start collapsed to their header (tile, name, `Badge`,
  description, `Note`, a chevron). The header is a button (`aria-expanded`, `aria-controls`, a focus ring, the label
  `connect.toggle` in EN and RU) that opens the rest with the body's animation, `End` included; several cards may be
  open, nothing is remembered across page loads, and `/connect#<resource id>` opens that card and scrolls to it.
  Without the option the connect page is unchanged.

## [0.4.1] - 2026-12-07

### Added

- **UI package:** `Resource.listed`: a member sees an off resource too when the application lists it, e.g. to leave
  something on its card (`End`). Its card stays without the body, as for every off resource. Without the flag the
  connect page is unchanged.
- **Docs:** a full README and a docs set: architecture, embedding guide, OAuth, security, UI, operations.

## [0.4.0] - 2026-11-28

Everything new is optional: without a declared scheme, every answer is v0.3.0's, byte for byte, and toward
assistants also with one (`TestAssistantsUnchangedByNativeApps` runs with a scheme declared too).

### Added

- **Private-use URI scheme redirects for native apps (RFC 8252 §7.1).** `oauth.NativeApp.Schemes`: lowercase
  reverse-DNS schemes with at least one dot, e.g. `com.example.desk` (`New` refuses others and a scheme declared
  twice, in one app or across apps). A client of the app may register `<scheme>:/oauth/callback` (exact: no
  authority, no other path, no query or fragment) for its own schemes, next to its loopback callbacks; the same
  `software_id`, `none` and PKCE S256 rules; authorize matches it exactly and only while the scheme is still declared;
  `started_from` is unchanged. A registration refused with a scheme declared names the scheme callback in its
  `error_description`.
- The consent view's `app.scheme` when the redirect is a scheme callback (`redirect_host` is empty then).
- **UI package:** for a scheme redirect the consent screen calls the client "<Name> on your device", says "Returns to
  the <Name> app on this device" next to Allow (`consent.native.device`, `consent.native.scheme`, EN and RU), shows
  `<scheme>:` in the Returns to row, and approve may navigate to that scheme's callback only, for a native app only
  (`returnable`, now in `lib/consent.ts`).

## [0.3.0] - 2026-11-28

Everything new is optional: without declared native apps, every answer toward assistants and the SPA is v0.2.0's,
byte for byte (`TestAssistantsUnchangedByNativeApps`, and the existing byte tests unchanged). The one exception is
the refresh grace below, which applies to every client.

### Added

- **Native apps with a loopback redirect (RFC 8252).** `oauth.Options.NativeApps` with `oauth.NativeApp{ID, Name}`,
  `oauth.AppAssistantPrefix` and `oauth.NativeAppID`. A declared app registers by DCR with
  `http://127.0.0.1/oauth/callback` or `http://[::1]/oauth/callback` (no port, never `localhost`), its `ID` as
  `software_id` and `token_endpoint_auth_method` `none`; the answer carries `software_id`. Its client's assistant is
  `app:<ID>`. Authorize matches its loopback callback with any port, scheme, host and path exact; PKCE S256 is
  required as for everyone, and a client of an app no longer declared is refused there. Tokens and refresh are
  unchanged.
- The consent view's `app: {id, name}` and `started_from: "app"` for a native app's transaction.
- **UI package:** the consent screen names a native app ("<Name> on your computer"), keeps the client's own name in
  the App row, asks in its footnote whether the person started connecting the app, and lets approve return to the
  app's loopback callback (http on `127.0.0.1` or `[::1]`, for a native app only).
- `oauth.NativeApp.Ports`: when set, the only loopback ports the app's redirect may use (1 to 65535, no repeats;
  `New` refuses others). Without it, any port, as before.
- **UI package:** a native app's consent screen says the loopback address the answer goes to next to Allow
  (`consent.native.return`, "Returns to 127.0.0.1:<port> on this computer", EN and RU).
- Conformance suite: the group `RefreshGrace` (a rotated token keeps its first rotation time; of concurrent refresh
  transactions on one token, a loser already sees the winner's new token), for every store.

### Changed

- **Refresh grace, for every client** (review SR L5). A refresh token spent at most 60 seconds ago that comes back
  from its own client, while the tokens it was rotated into are untouched (the new refresh token neither used nor
  revoked, the new access token live), is answered again with those same tokens (`expires_in` is what is left)
  instead of revoking the family. So a client whose answer was lost, or that refreshed twice at once, keeps its
  connection. After 60 seconds, once the new refresh token was used or revoked, or from another client, it is
  reuse or `invalid_grant` exactly as before. To answer again without keeping tokens, the tokens a refresh issues are
  now HMAC-SHA256 of the spent refresh token (they look like any random token; the code exchange's stay random). A
  replay is logged at info, not audited. Answers are byte-identical to v0.2.0 except in that window, where v0.2.0
  answered `invalid_grant` and revoked.
- A native app's `started_from` is `app` (no warning on the consent screen) only when the authorize request has
  `Sec-Fetch-Site: none` and no `Referer`, as a system browser the app opened sends it; a link on a page, a redirect
  from another site or the server's own pages, or a request without the header, is `elsewhere` and the red warning
  shows (review SR M1). Assistants are unchanged.

## [0.2.0] - 2026-11-25

Everything new is optional: with the default options, the answers toward assistants, the cookies, the routes, the
audit names, the Mongo collections and the MCP 401/403 bytes are those of v0.1.0.

### Added

- **Access terms and application permissions.** `core.Person.AccessUntil` and `Person.Permissions`, the same on
  `core.Invite` (copied to the person when the invite is redeemed, in one transaction), `Person.Active(now)`,
  `core.PermissionAll`, `core.PermissionCatalog` and `core.PermissionInfo`, and `store.PersonStore.SetAccess`. A term is
  enforced by the session, the sign-in, the OAuth consent, the code exchange, the refresh and every MCP call. Access
  tokens end no later than the term. A term never revokes a grant, so extending it resumes the connection.
- **`people`:** the `access_until` and `permissions` fields on invites; `PATCH /api/account/members/{id}` (owner only,
  step-up when the change widens access, audited as `account.member.update`); `GET /api/account/permissions`;
  `access_until`, `permissions` and `active` in member listings; `people.AccessInviter`; `Options.Permissions`.
- **Co-owners.** `people.Options.CoOwners`: the superadmin invites another owner into an existing account, and redeeming
  the invite creates a second `RoleOwner` person there (`POST /api/auth/token` answers `co_owner: true`). Only the
  superadmin changes or removes an owner.
- **Single-account applications.** `people.Options.SingleAccount` (account creation and deletion answer 404).
- **`mcpguard`:** `Guard.MiddlewareFor(id)` (GK-1); `Guard.AdmitAccess` and the options `InFlightPerResource`,
  `InFlightKey` (`PerAccount` or `PerPerson`) and `FailuresPerAddress` (GK-4); a one-time warning when a header mode
  sees a refused request without the client address header.
- **`httpsec`:** `LoopbackPeers()` (GK-2), `BodyDeadline` and `BodyReadTimeout` (GK-17), `MountClean` (GK-19).
- **`core`:** `Site.Validate()` (GK-2), and the optional `Brand.ResourceNoun` and `Brand.AppNoun` with
  `ResourceWord()` and `AppWord()` (GK-18).
- **`tunnel/cloudflare`:** `Connector.Start` (the connect flow in the background, reporting `Step`s and surfacing the
  login link), `Supervisor` (one cloudflared child, named or quick tunnel, private `HOME`, minimal environment, no
  secret in arguments, restart backoff, `Status`, `Probe`, `OnURL`), and `ErrDNSRecordExists`.
- **`auth`:** `IssueSetupLink`, `IssueSetupLinkTTL`, `IssueInviteWithAccess`, `SuperadminCanSignIn`, the
  `access_ended` sign-in code (403), `Options.OnAccessReset` and the peer's pid, executable path and ancestry
  (`peer_chain`: up to three parent processes, so a CLI run shows who started it) in the audit details of
  `admin.setup-link` and `admin.reset-access` (GK-5). `adminsock.Invocation.Peer` carries the peer, `Peer.Chain` its
  ancestry.
- **Stores:** migration v2 of `sqlitestore` (the two new columns and an audit index), `store.Purger` and
  `sqlitestore.Purge` (GK-3); `mongostore` gets `omitempty` fields. The conformance suite covers terms, permissions and
  retention.
- **UI package:** the invite pickers (what a person may use, term presets), the member detail (revoke a connection, end
  access now, change, remove), expired people greyed with «Продлить», the co-owner invite and join, a clear message for
  an ended term, `configure({ singleAccount, coOwners, accountDelete })`, and the `usePermissions`, `live`,
  `indexRoute`, `Overlay` and `useInvitesDisabled` props; tabs for owners only (`TabDef.owner`, `TabDef.visible`);
  `ApiError.details` keeps an error body's extra keys; the `/api/me` error screen shows the error's words; sign-in
  without a usable `next` lands on `/`, where the shell's index route decides.
- Documentation: security and testing notes for the v0.2 changes.

### Changed

- `auth.New`, `oauth.New`, `mcpguard.New` and `people.New` fail on a `core.Site` that does not pass `Site.Validate()`
  (GK-2). An empty or unknown client-address mode, a public URL with a path, a trailing slash, an empty query or
  fragment, or a port without a host, plain http on a public host, and an RP ID that is not the host or a parent domain
  of it are refused.
- A person past their term or disabled is refused at consent, code exchange and refresh with `invalid_grant` or 401
  `no_session`; before, only the MCP call refused them (GK-13).
- `oauth`: a scope-only authorize round-trips through `Paths` (with `core.SingleResource`, `mcp:<other>` is
  `invalid_scope`) (GK-7); `ValidateAccess` returns an error that is both `core.ErrInvalidToken` and `core.ErrExpired`
  for a known ended token, so the guard does not charge it to the address (GK-12). The 401 bytes are unchanged.
- `mcpguard` and `httpsec`: a request body must arrive within 30 seconds (GK-17).
- `sqlitestore`: the file, `-wal` and `-shm` are `0600` (GK-8). The directory must be the database's own: `Open`
  tightens it to `0700` when it created it, or when it belongs to the process and holds only the database's files, and
  otherwise refuses with an error that says so (a shared directory is never chmodded). The audit counter is seeded from
  `MAX(id)` (GK-9); `synchronous=FULL` (GK-11).
- `tunnel/cloudflare`: a quick tunnel's host is read only from the child's own output; the metrics port only confirms
  it, so another process on that port cannot redirect the application. The generated `config.yml` quotes the
  credentials path, so a data dir with `: ` or ` #` in its path works.
- The hourly sweep of `auth` calls `store.Purger` when the store has it.

### Security

Review items closed in this version: GK-1, GK-2, GK-3, GK-4, GK-5 (documented boundary, audit of the peer and an alert
hook), GK-7, GK-8, GK-9, GK-11, GK-12, GK-13, GK-17, GK-18, GK-19. GK-14 (choose a stable RP ID before the first
passkey) and GK-16 are documentation. See [docs/security/v0.2.md](docs/security/v0.2.md).

## [0.1.0] - 2026-11-24

The extraction: the front door of an existing multi-module deployment, made into a library that other applications can
use.

### Added

- `auth`: passkey sign-in, sessions and step-up, setup links and invites, the admin socket commands `setup-link` and
  `reset-access`.
- `oauth`: an OAuth 2.1 authorization server for ChatGPT and Claude connectors (client ID metadata documents and
  dynamic client registration, consent, grants, refresh rotation with reuse detection, revocation).
- `mcpguard`: the access check in front of MCP endpoints, with limits and event-stream relaying.
- `people`: accounts, members, invites, connections and the audit.
- `httpsec`: the request chain, trusted peers, security headers, body limits.
- `adminsock`: the admin unix socket with a command registry.
- `webui`: the SPA handler.
- `tunnel/cloudflare`: Cloudflare Tunnel setup with the cloudflared CLI.
- `store` with MongoDB (`mongostore`) and SQLite (`sqlitestore`) adapters and one conformance suite (`storetest`).
- `ui/`: the admin UI package.
- Single-resource and per-resource MCP layouts (`core.SingleResource`, `core.PerResource`).

[Unreleased]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.14.3...v0.15.0
[0.14.3]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.14.2...v0.14.3
[0.14.2]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.9.0...v0.10.0
[0.8.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/devXpro/mcp-gatekeeper/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/devXpro/mcp-gatekeeper/releases/tag/v0.1.0
