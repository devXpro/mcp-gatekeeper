# @devxpro/mcp-gatekeeper-ui

The admin web UI of MCP Gatekeeper as **TypeScript/TSX sources**: the design system (tokens, typography,
`components/ui`), the shared components and the shared screens — sign-in, first-run setup and invites (`/setup`,
`/join`), consent, connect, account and people, passkeys, language and appearance, delete everything, the audit log,
the superadmin's families section, and the signed-in shell (tab bar on phones, sidebar on desktop) with slots for an
application's own tabs and routes. There is no build step and no npm registry: an application compiles the sources
with its own Vite.

## 1. Add the dependency

```jsonc
// package.json of the application
"dependencies": {
  "@devxpro/mcp-gatekeeper-ui": "github:devXpro/mcp-gatekeeper#v0.4.0", // a tag or a commit
  // the peers, at these versions or newer within the major:
  "@simplewebauthn/browser": "14.0.0",
  "@tanstack/react-query": "5.107.1",
  "class-variance-authority": "0.7.1",
  "clsx": "2.1.1",
  "i18next": "27.1.2",
  "lucide-react": "1.73.0",
  "motion": "14.14.0",
  "qrcode": "1.5.4",
  "react": "19.3.1",
  "react-dom": "19.3.1",
  "react-i18next": "18.0.1",
  "react-router": "8.5.1",
  "tailwind-merge": "3.7.0"
},
"devDependencies": { "tailwindcss": "4.3.5", "@tailwindcss/vite": "4.3.5", "@types/qrcode": "1.5.6" }
```

The libraries are peers so the application and the package share one React, one router, one i18next instance and
one TanStack Query client. npm installs only `ui/src` (no tests, no Go code).

## 2. TypeScript and Vite

The sources import each other with relative paths, so the application's own `@/` alias is untouched. The
application's `tsconfig` type-checks them like its own code and needs `"jsx": "react-jsx"`, `"moduleResolution":
"bundler"`, `"resolveJsonModule": true` and `"types": ["vite/client"]` (a default Vite React `tsconfig.app.json` has all of
them). Vite needs nothing special: `@vitejs/plugin-react` and `@tailwindcss/vite` as usual.

## 3. Tailwind

Import Tailwind first, then the package's stylesheet, and point Tailwind at the package's sources:

```css
/* src/styles/index.css of the application */
@import 'tailwindcss';
@import '@devxpro/mcp-gatekeeper-ui/styles.css';
@source '../../node_modules/@devxpro/mcp-gatekeeper-ui/ui/src';

/* the application's own styles follow */
```

The `@source` path is relative to the application's CSS file. (The package's stylesheet has its own `@source` too,
which current Tailwind honours; the application's line keeps it explicit.) The stylesheet defines the tokens
(`--bg`, `--label`, `--accent`, …, dark and light), the Tailwind theme built on them (the default palette is removed),
the `type-*`, `hairline-*`, `gutter-x` and `material` utilities, and the `fh-row`, `fh-skeleton`, `fh-spinner`,
`fh-halo-*` and `fh-status-*` classes. `./tokens.css` is exported on its own as well.

## 4. Configure, then render

```tsx
// src/main.tsx
import { configure, DEFAULT_TABS, GatekeeperApp } from '@devxpro/mcp-gatekeeper-ui'
import { HouseHeart, ShieldHalf } from 'lucide-react'
import { createRoot } from 'react-dom/client'
import './styles/index.css'
import en from './i18n/en.json'
import ru from './i18n/ru.json'

configure({
  // core.Brand.CSRFHeader of the Go side; the localStorage prefix ("fh.theme", "fh.lang"); the app icon's glyph
  brand: { csrfHeader: 'X-Acme-Hub', storagePrefix: 'acme', icon: HouseHeart },
  // the application's strings: new keys and overrides of the package's (app.name, onboarding copy, …)
  strings: { ru, en },
})

createRoot(document.getElementById('root')!).render(
  <GatekeeperApp
    tabs={[...DEFAULT_TABS, { id: 'admin', root: '/admin', icon: ShieldHalf, label: 'tab.admin', superadmin: true }]}
    routes={[{ path: 'admin', lazy: async () => ({ Component: (await import('./admin')).AdminHome }), handle: { page: 'admin', tab: 'admin', depth: 0 } }]}
    resources={(account) => (account as MyAccount).modules ?? []}
    ResourceTile={ModuleTile}
    useBadges={useMyBadges}
    connect={{ Badge: StatusBadge, Note: StatusNote, BodyEnd: OwnerSetup, End: OwnerSwitch, hintKey, empty }}
    setupDoneTo="/admin"
  />,
)
```

`configure()` runs once before the first render: it sets the brand and the people options, starts i18next with the
package's strings plus the application's, and applies the saved appearance. The options below default to Family
Hub's behaviour; the first two mirror `people.Options` of the Go side:

| Option | What it does | Default |
|---|---|---|
| `singleAccount: true` | `people.Options.SingleAccount`: `FamiliesSection` renders nothing and fetches nothing. | `false` |
| `coOwners: true` | `people.Options.CoOwners`: the superadmin's invite sheet offers a role, «Участник» or «Совладелец»; a co-owner's invite (`role: "owner"`) has no access pickers. | `false` |
| `accountDelete: false` | Hides the owner's «Удалить всё»: its section on `/account` goes, and `/account/delete` is the not-found page. | `true` |
| `languages` | The UI languages the application offers, in the language page's order (codes of `LANGUAGES`, see [Strings and languages](#strings-and-languages)). Offer a language only when the application's own strings exist in it or may fall back to English there. | `['ru', 'en']` |

A pre-paint script of the application (e.g. `public/theme.js`) should apply the same theme and language rule
before the bundle loads; it reads `<prefix>.theme` and `<prefix>.lang` and sets `data-theme`, `lang` and `dir` on
`<html>` (see [Strings and languages](#strings-and-languages)).

`configure()` returns a promise that resolves once the starting language is loaded: at once for English and Russian.
An application that offers other languages renders after it (`await configure({...})` in the entry module), so the
first paint is already in the person's language. The package's screens wait as well (react-i18next suspends until
the language is there), so without the `await` the page stays blank for that moment instead of flashing English.

### `GatekeeperApp` props

| Prop | What it is | Default |
|---|---|---|
| `tabs` | The shell's tabs (`TabDef`: `id`, `root`, `icon`, `label` i18n key; who sees it: `superadmin`, `owner` (owners only), `visible(me)` (the application's rule), checked in that order by `tabVisible`). | `DEFAULT_TABS` (connect, account) |
| `useTabs` | A hook `(me) => TabDef[]`, called inside the signed-in shell like `useBadges`: extra tabs drawn **before** `tabs` (a multi-module hub: one per module that has a tab, from its account data; return `[]` while that loads). Each goes through `tabVisible` like a static one. Their routes are yours: add them to `routes` (e.g. `tab/:id`) and set the tab's `root` to that route (`/tab/notes`). A page lights the dynamic tab whose `root` holds its path (the longest root wins) unless its `PageHandle` names a `tab`. Badges from `useBadges` work by `id`. **Tab bar** (under 1024 px): at most 5 items; with more, the first 4 and «Ещё» (`tab.more`), a sheet listing the rest, where the selected tab keeps its highlight through «Ещё» and a badge on a hidden tab dots «Ещё». The sidebar (1024 px and up) lists all. **Index:** with `useTabs`, `/` waits for `GET /api/account`, then goes to the first visible tab (dynamic first) when the hook gave any, else to `/connect`; your own `indexRoute` still wins. | none |
| `routes` | The application's routes inside the signed-in shell. Give each a `handle: PageHandle`: `page`, `tab` and `depth` for the tab highlight and the push/pop animation, `reads` and `Skeleton` for how the page comes ([Screens](#screens-one-frame)). | none |
| `publicRoutes` | The application's routes outside the shell (no session). | none |
| `indexRoute` | The application's page at `/` inside the shell (a react-router index route without `index`: `{ element \| Component \| lazy, handle }`). It is the shell's index route, so the order of `routes` and `publicRoutes` does not matter. | a redirect to `/connect` |
| `resources` | The resources (MCP endpoints) of the account, from `GET /api/account`: `{id, name, description?, mcp_url, enabled, listed?}`. A member sees the enabled ones, and an off one with `listed: true` (its card without the body, like every off resource). Used by connect and delete. | none |
| `ResourceTile` | A resource's icon (`{id, size: 'sm' \| 'md' \| 'lg', className}`); build it on `ResourceTile` with your own `icon` and `color`. | `ResourceTile` |
| `useBadges` | A hook `(me) => ({ [tabId]: true })`: red dots on tabs. | no dots |
| `connect` | Slots of each connect card, see below. | none |
| `consent` | `{ GroupTile?, emptyTo?, Description? }`: the consent screen's slots, see [The consent screen](#the-consent-screen). | none |
| `setupDoneTo` | Where the first-run setup link lands. | `/connect` |
| `usePermissions` | The application's permission catalog (`people.Options.Permissions`), see below. | none: no access pickers |
| `useInvitesDisabled` | A hook called on the people list. A returned text turns invites off and stands in place of the invite button, greyed (a home hub: invites are off in quick mode). | invites on |
| `Overlay` | A layer of the application over every signed-in page (`{ me }`): the shell mounts it once, after the tab bar and outside the page transitions, so it survives navigation and can use `useStepUp`. It positions itself: `position: fixed` with `z-index` above 30 (the tab bar's and the sidebar's), and on phones `bottom: calc(var(--tab-h) + env(safe-area-inset-bottom))` to sit above the tab bar (`lg:` the sidebar is on the left, so `bottom: 0`). The shell sets that height as `--tab-bar-clear` (`0px` from `lg`), which the phone's action sheet sits on too: `bottom: var(--tab-bar-clear, 0px)`. | none |
| `live` | `'sse'` or `'poll'`: how the application's own data hooks follow changes, read with `useLiveMode()`. The only prop that may change after the first render (e.g. `'poll'` behind a Cloudflare quick tunnel, which carries no SSE). The package's own screens do not use it. | `'sse'` |
| `usePersonColor` | A hook called by every `Avatar` (the sidebar, the account page's people, a member's sheet, the families list): `() => (id) => ({ light, dark }) \| undefined`, any CSS colour for light and for dark mode, so a person has the application's one colour on every screen (a multi-module hub: its people palette). `undefined` for an id keeps its tile colour. | the tile colour picked from the id |
| `queryClient` | The app's `QueryClient` (from `makeQueryClient()`), for an application whose own route loaders look into it. | the app makes its own |
| `home` | `(account, me) => path`, where "/" leads (with `useTabs`: the first visible tab). The route's loader asks it once the account is there, so "/" is never drawn on the way. | the shell finds the first tab itself, once it is on screen; `/connect` without `useTabs` |
| `reads` | `{ frame?, connect?, account?, consent? }`: what your slots on the gatekeeper's own screens draw from ([Screens](#screens-one-frame)). `frame` is for the badges, the overlay and what every page needs (the icons of the resources). | none |
| `onUnnamedRead` | `(page, queryKey) => void`, called when a page that is drawn starts a query it has not named: a part of it would come in on its own. For a development or test build. | none |
| `appLinks` | The application's native app, `{ scheme?, appStoreUrl?, name?, android? }`, each part optional ([below](#device-links-sessions-and-recovery)). `scheme` turns on `/connect-app` and the app link buttons. `android: true` (with `scheme`): the app also runs on Android phones, which get the same app link buttons, without the App Store link. | none: nothing about an app shows |

### Screens: one frame

A person sees the old screen or the new one, whole; nothing of a page comes in on its own. A page does not see to it by
itself: its route names what it draws from, and one gate (`features/shell/Screen.tsx`) does the rest.

```tsx
{
  path: 'admin/modules/:id',
  handle: {
    page: 'admin/module', tab: 'admin', depth: 1,
    // Everything the page draws and everything that decides whether something of it is drawn.
    reads: ({ params, get }) => [modulesQuery, optional(usageQuery(params.id)), ...(get(modulesQuery)?.some(isBroken) ? [reasonQuery(params.id)] : [])],
    Skeleton: barsOf('module.title', { to: '/admin', label: 'tab.admin' }, [{ rows: 3, header: true }]),
  },
  lazy: async () => ({ Component: (await import('./ModulePage')).ModulePage }), // or { Component, Skeleton }
}
```

- **`reads`** is required (`nothing`: the page needs no answer, or only the frame's: who signed in and the account). A `Read`
  is a query's options (`queryKey`, `queryFn`, `staleTime`) with two words of its own: `every(data)`, how often it is
  asked again while the page is on screen, and `live`, numbers whose hook reads them again in place. The list is asked
  again with each answer (`get`), so a read may depend on another one.
- **"There is none of it" is an answer,** and only the server gives it: `optional(read)` is `null` for a 404. Any other failure
  is the page's to say.
- **What only explains or decorates** (an icon, a dot, why a service is down) is waited for a short time: 2.5 s for
  `optional(read)` and `extra(read)`, `ms` for `extra(read, ms)` (0: asked for, not waited for). Then the page is drawn without it
  (`undefined`), and it is written in when it comes, as one change. On the page that is about it, `needed(read)` has no such
  limit. Everything else a page is made of has none either; a read without an answer for 30 s has failed (`timeout`).
- **The start of the app is blank for a second at most.** The application's `reads.frame` only decorates the frame (a dot on a
  tab, an icon): past that second the app comes without it. Without who signed in, or the account, there is no frame to draw:
  after the second its bars stand there, empty, around the page's placeholder.
- **The page is mounted when all of it is known.** After a tap the old page stays for 300 ms at most, the pressed link lit;
  then the placeholder shows, for 300 ms at least. So a page has no pending branches; where its main read failed it draws
  `<ErrorState onRetry={() => refresh(key)} />`, which stays, its button waiting, until there is an answer.
- **A refresh changes the page once.** Mounted queries do not read again by themselves (`makeQueryClient`): the gate does, when
  the page opens with old answers, when the window is in front again, when the server is back, on a read's beat, and
  after the `Retry-After` of a 429. It waits for all the answers, 10 s for each at most, and writes them together; the old picture fades into the new one (a view transition; a plain
  change with reduced motion, while the person types or scrolls, over an open sheet, and in browsers without them).
- **After a write:** `const refresh = useRefresh()`, then `await refresh(key, [[read, answer]])`: what is under the key is read
  again and changes at once together with the answer the write brought back, and it is drawn when the promise ends. Close
  a sheet or a page before the thing it shows is gone.
- **A query a page does not wait for** keeps the place of its answer from the first frame and says so: `{ ...query, ...later }`.
- **A sheet** opens once its data is there: `useOpening()`, with `settle(queryClient, () => [read])`.
- **A page whose code is gone** (the app stayed open over an update of the server) loads its address from the server, once a
  minute at most; a read ahead that fails on a missing file says nothing. What a page throws shows the package's own page with
  «Reload», inside the frame; `errorElement` on a route replaces it.
- **`byHash`** in the handle: another fragment is another screen (a second one-time link opened in the same tab).
- The tabs of the bar are read ahead once the first page has settled, and any page on a press (`WarmLink`, `Row to`).

Connect card slots (`CardSlotProps` = `{ resource, owner }`; `resource` is the object `resources` returned):
`Badge` (right of the title), `Note` (under the description), `BodyEnd` (inside the card body after the
connections, shown only while the resource is enabled — start it with `<CardDivider />`), `End` (the card's end,
shown always), `hintKey(resource, owner)` (another i18n key for the footnote under the assistant buttons),
`empty(me)` (`{ textKey?, action? }` for the empty page) and `collapsible` (cards start collapsed to the header:
tile, name, `Badge`, description, `Note` and a chevron; the header is a button that opens the rest, `End` included,
several may be open, nothing is remembered across page loads, and `/connect#<resource id>` opens that card and
scrolls to it; default `false`: every card open, as before).

`collapsibleConnect` (default `false`, independent of `collapsible`) folds the connect block of an opened card (the
address, the "Connect in ChatGPT / Claude" buttons and the connections) into one section that starts closed. Its header
button (`aria-expanded`) always shows "Connected: Claude", "Connected: ChatGPT, Claude" or "Not connected". The block
opens by itself, with its card, when the person returns to the page after pressing an assistant button or a new
connection of that card appears (kept in memory only), and `/connect?connected#<resource id>` opens that card and its
block. `BodyEnd` stays outside the section.

Beyond the slots above, a card can be drawn differently through its `Resource` (`resources` or `extra`):
- `title`: the card's heading, when it differs from `name`. `name` stays what Claude's add dialog (the link's
  `connectorName`) and the ChatGPT sheet carry; with a `title` the ChatGPT sheet's step 2 also asks to enter that name, in a
  copy field of its own above the address's (`connect.chatgpt.sheet.step2.named`, `connect.name`, `connect.chatgpt.sheet.url`).
- `connectNote`: an i18n key (`{{name}}` is `name`) for a line above the address, e.g. what the assistants call the connector.
- `connectOff`: an i18n key; set, both assistant buttons are off (no link, no click, no copy, no connect flow; on a phone
  the ChatGPT button is `disabled`) and the text stands in place of the footnote under them, saying why. The address
  stays visible and copyable.

`BodyStart` is drawn inside an opened card before the connect block, after a hairline; end it with `<CardDivider />`.
`extra(account)` returns `{ resource, heading?, introKey? }` (or nothing): one more card after the list, with the header,
slots, connect block and connections (those of `resource.id`) of every other card, shown to everyone who sees the page
(it is not filtered like `resources`; its body, like any card's, only while `resource.enabled`). `heading` (already translated) stands above it, a hairline when absent; `introKey` is
the i18n key of the page's sub-text while it shows, in place of `connect.intro`. `/connect#<resource.id>` opens it like any
card. Without `extra` the page is as before.

Two options go with `extra` for a card whose resource the account does not list:
- `useExtra(account)`: `extra` as a hook, for a card that needs the application's own data (react-query, a store) and
  must re-render when it changes. It is called on every render of the connect page, with the account, and returns the same
  `{ resource, heading?, introKey? }` or `undefined`. Name its data in `reads.connect`, and the card comes together with
  the list. It takes the place of `extra` when both are given; give the option for the life of the
  application (a hook is called unconditionally).
- `resourceName(id)`: the name of a resource that is not in `resources`, for the places that name a connection's resource:
  the connections in a member's sheet and its revoke confirmation, and in the recovery notice. Asked after `resources` and
  before the name the API sent with the connection; `undefined` leaves it unnamed. Without it nothing changes.

The copy field (`CopyField`, in every card and in the ChatGPT sheet) stacks by its own width: from 640 px of box the value
and the button share a line, narrower the value (13 px, never split at a slash) has its own line and the button spans the
box below it.

**ChatGPT on phones and tablets.** The ChatGPT app takes every link to chatgpt.com, and it cannot add connectors (those
are added on ChatGPT's website only). So on a phone or tablet (iOS, iPadOS, Android; `isPhoneOrTablet()` in
`ui/src/lib/device.ts`: the user agent, with touch points for an iPad that sends a Mac user agent) the "Connect in
ChatGPT" button is a real button, not a link: it opens a sheet with three steps (open chatgpt.com on a computer, add a
custom MCP server there and paste the service's address, which sits in the sheet with a Copy button, then approve the
sign-in) and does not navigate. The footnote under the buttons becomes `connect.hint.phone` (unless your `hintKey` names
one). "chatgpt.com" is plain text on purpose. On a computer nothing changes: the link, the copied address and the toast.
Claude is the same everywhere. The wording, ChatGPT's menu names included, is in the `connect.chatgpt.sheet.*` strings, so
you can follow ChatGPT's changes by overriding them in `strings`.

### The consent screen

`GET /api/oauth/txn/{txn}` lists the resource's tools; a tool may carry `group` (`core.ToolInfo.Group`: the service a tool
of a resource that holds several services belongs to). Then the screen groups by it:
- the callout «assistant will be able to act for you» names the groups that have a write tool (`consent.group.acts.text`);
- one collapsible row per group, closed to start with, in the order the server sent them: its name, a count line
  («3 tools · 1 changes things», or «… · read only») with the plural forms of every language
  (`consent.group.tools|writes|readonly`), and a chevron; opened, the group lists its tools like the plain screen, reads
  first, then writes. The group's name is the label as sent; a tool without a group is listed under the resource's name.
- `consent: { GroupTile?, emptyTo?, Description? }` on `GatekeeperApp`/`AppProvider`: `GroupTile` (`({ group }) => node`) is the icon on
  each group's header (none without it); `emptyTo` is where an empty resource sends the person (default `/connect`).
- `Description({ resource })` is the line under the consent title: the application's own (e.g. localised) text for a
  resource of its own. `resource` is the server's `{ id, name, description, tools }`. It is called as a plain function on
  every render (so it may use hooks, and must always be there or never); a node replaces the server's `resource.description`,
  also when the server sent none, and `undefined` (or `null`) keeps the server's. Without it nothing changes.

A resource whose tools carry no `group` is the plain screen (reads, then writes), exactly as before. A resource with no tools at all (a
connector that holds what the person ticked, with nothing ticked) shows «Nothing is ticked yet»: no Allow, a link to `emptyTo`
(`consent.disabled.open`) and a Cancel that sends `POST …/deny` and follows its redirect, as Deny does.

The routes the package owns: `/login`, `/setup`, `/join`, `/consent`, `/connect-app`, `/account/deleted` (and `?me=1` after
"delete my account") outside the shell;
`/connect`, `/account`, `/account/passkeys`, `/account/sessions`, `/account/language`, `/account/appearance`, `/account/audit`,
`/account/delete` and a not-found page inside it. `gatekeeperRoutes({ routes, publicRoutes, indexRoute })` returns the route
table for an application that builds its own router; `AppProvider` gives the screens their slots without one.

### People's access: the permission catalog and terms

`usePermissions` is a hook the screens call wherever they need the catalog. It returns `PermissionInfo[]`
(`{id, title, group?}`, the JSON of `core.PermissionInfo`; `title` and `group` may also be label maps
`{"ru": …, "en": …}`), or `undefined` while it loads. The package does not fetch it itself, so the application picks
the source. Two ways work:

```tsx
// from GET /api/account, where the application adds it with people.AccountFields (one request, refreshed with the account)
const useCatalog = () => useAccount<MyAccount>().data?.permission_catalog
// or from an endpoint of the application
const useCatalog = () => useQuery({ queryKey: ['permissions'], queryFn: () => api.get<PermissionInfo[]>('/home/permissions') }).data

<GatekeeperApp usePermissions={useCatalog} … />
```

With the prop set:
- **The invite sheet** asks what the person may use (`access.what`: «Всё», which sends `["all"]` and covers what is
  added later, or ticks from the catalog, grouped) and for how long (`access.term`: «Навсегда», «1 день», «3 дня»,
  «Неделя», «Месяц», «До даты…»). A term ends at 23:59:59 of its last day in the browser's time zone. "1 day" ends
  tomorrow, "a month" ends on the same day next month, and the last day can be at most 364 days ahead, so the end
  stays within the server's one-year limit. The sheet sends `POST /api/account/invites {name, permissions,
  access_until?}`; «Навсегда» leaves `access_until` out.
- **The people list** shows a term («до 3 декабря»). A person whose term is over (`active: false`, or
  `access_until` in the past) is greyed, with a «Продлить» button.
- **A tap on a person** opens the member detail (`MemberSheet`): what they may use, the term, their assistant
  connections (each one can be cut), «Изменить доступ», «Закрыть доступ сейчас» and «Удалить».
  - Changes go out as `PATCH /api/account/members/{id}` and carry only the fields that were touched.
  - The server asks for step-up when a change widens access. The call runs through `useStepUp`, so the passkey sheet
    appears and the same `PATCH` is retried once.
  - «Закрыть доступ сейчас» sends `access_until` set to the current time.
  - «Продлить» opens the editor with «Неделя» picked.
  - With `coOwners`, another owner is changed or removed only by the superadmin.

Without the prop, none of this appears and every screen sends what it did before.

The wording is generic. An application names its own things by overriding the `access.*` keys, e.g.
`"access.what": "Устройства"`, `"access.all": "Все устройства"`. `PermissionPicker` and `TermPicker` are exported
for the application's own screens, along with the helpers in `lib/access` (`termEnd`, `PERMISSION_ALL`, …).

### Device links, sessions and recovery

The screens of [docs/NATIVE.md](../docs/NATIVE.md) (v0.5.0). Each shows only when the server has it, so an application
without the Go options sees the screens it saw before.

- **«Подключить устройство»** (passkeys page): shown when `GET /api/me/device-links` answers (it is `404` while
  `auth.Options.DeviceLinks` is off; no UI option to set). The sheet asks for a step-up, makes the link
  (`POST /api/me/device-links`) and shows the QR code, the link with copy and share, and the time left; an expired
  link dims and offers «Создать новую». The pending links are listed under the button, each with «Отозвать»
  (`DELETE /api/me/device-links/{id}`); the sixth pending link (`409 conflict`) is explained. Passkey rows with
  `"app"` (`auth.Options.Apps`) show the app's name, with the generic key glyph: a claimed app id is a hint, not proof,
  so such a row never gets the application's own icon.
- **«Где выполнен вход»** (`/account/sessions`, a row on `/account` with the count): `GET /api/me/sessions`, each row
  worded from `client`, `platform` and `kind` (`sessions.label`, `sessions.kind.*`; the server's English `label` is
  never shown), this device marked. «Выйти» on this device signs out; on another one it asks for a step-up, then
  `DELETE /api/me/sessions/{id}`. «Выйти на других устройствах» moved here from the passkeys page; the rotation it
  causes is handled by reading the list again (a web page never keeps a session token from an answer). If the
  server has no sessions list (`404`, an older route table), the row is hidden and the passkeys page keeps
  «Выйти на других устройствах» as before.
- **«Восстановить доступ»**: offered when the owner's member rows of `GET /api/account` carry `recovery`
  (`people.Options.Recovery`). Then a tap on a person opens their sheet (`MemberSheet`) also without a permission
  catalog: «Восстановить доступ», the live link with «Отозвать», and «Удалить из семьи» where the viewer may remove.
  Never offered on your own row or for a person whose access is closed. The sheet (`RecoverySheet`) spells out the
  consequences first, then asks for a step-up and shows the link once (QR, copy, share, time left, «Отозвать»). A
  live link shows on the member row with «Отозвать». `403 recovery_refused` is worded by `error.recovery_refused`.
  The superadmin restores an owner of any family from `FamiliesSection`: when the rows of `GET /api/admin/accounts`
  carry `owners`, a family's sheet lists them, each with «Восстановить доступ» and «Отозвать».
- **`/join`** words a `device` link («Подключить это устройство», whose it is) and a `recovery` link (whose, who made
  it, the consequences) before the passkey step; neither asks for a name, and `register/begin` gets the token alone.
- **The recovery notice:** when `GET /api/me` has `recovery_notice`, the shell shows «Доступ восстановлен» with who and
  when, once, and acknowledges it with `DELETE /api/me/recovery-notice`. A recovery keeps the person's AI connections,
  including any made by whoever held the access before, so under who and when the notice lists the person's own
  connections (from `GET /api/account/connections`: assistant, resource, connected date), says they stay until ended,
  and offers «Отключить все» (after a question, each one through `DELETE /api/account/connections/{id}`, with a
  step-up if the hub asks for one). Without connections nothing is added.
- **A pending recovery link for the signed-in person:** while `GET /api/me` carries `pending_recovery`
  (`{ created_by: { id, name }, expires_at }`, absent otherwise), the account and passkeys pages show a read-only
  banner: who made the link, until when, and to tell them if the person did not ask for it. There is no button: the
  person cannot withdraw it.
- **The app: «Подключить приложение»** (the hub's own page in the native app's system sheet). The app opens
  `/connect-app#c=<challenge>&s=<state>`, or `/join#t=<token>&c=<challenge>&s=<state>` for a one-time link; the values
  travel in the URL fragment, and the page reads them and removes them from the address bar. It needs `appLinks.scheme`
  and the server's `auth.Options.AppConnect` ([docs/NATIVE.md](../docs/NATIVE.md)).
  - **`/connect-app`:** `c` must be 43 and `s` 16 to 64 base64url characters, else «Эта ссылка повреждена»; without
    `appLinks.scheme` «На этом хабе не настроено приложение». Signed out, the page signs in with the passkey first.
    The consent names the app (`appLinks.name`, neutral words without it), the person and the family, says the app
    gets the same access as the website on this device and can be removed under «Ключи входа» or «Где выполнен вход»,
    names the hub it is on («на hub.example.org», the page's own host), has a warning line to continue only if, a
    moment ago, the person tapped sign-in in the app or scanned a link with it, and to tap «Отмена» if a message, a
    website or another app brought them here (the `/join` continuation shows the same), and has «Подключить» and
    «Отмена».
  - **«Подключить»** calls `POST /api/me/app-connect {challenge}`. On `403 step_up_required` the passkey sheet opens and
    the call is retried once (a sign-in or a registration just now counts as a step-up). On `201 {code}` the page goes
    to `<scheme>://connect?code=<code>&state=<state>&iss=<origin>` and says «Готово. Вернитесь в приложение».
    `409 conflict` (too many pending connections) is worded as «Завершите другое подключение или подождите».
    **«Отмена»** goes to `<scheme>://connect?error=cancelled&state=<state>&iss=<origin>`. `iss` is the page's own
    origin (`window.location.origin`), percent-encoded; the app takes the answer only when it is the hub it opened.
  - **A session the page made itself ends with the answer:** after a sign-in on `/connect-app`, or the registration of
    `/join`, the page calls `POST /api/auth/logout` before it hands the answer to the app (approved or cancelled). A
    session that was there before the page loaded stays.
  - **`/join` with `c` and `s`:** after the passkey of an invite, owner, device or recovery link, the page shows the
    same consent for the person now signed in, in place of its done screen, with no second step-up. A broken `c` or
    `s`, or a hub without `appLinks.scheme`, is said before the one-time link is used.
- **App buttons on the ordinary pages**, only with `appLinks`, on an iPhone or iPad (`lib/platform.ts`;
  desktop browsers see none, except the QR code below; Android only with `appLinks.android`, below):
  - the `/join` done screen of an invite, an owner's, a co-owner's or a device link: «Открыть в приложении» (with
    `appLinks.scheme`) and «Скачать в App Store» (with `appLinks.appStoreUrl`). The first screen of `/join`, a recovery
    link, a first-run setup link, the device-link sheet and the recovery sheet have no app buttons;
  - the passkeys page: «Подключить приложение», the same app link on an iPhone or iPad, and on a desktop a sheet with a
    QR code of it, which the iPhone camera opens in the app (needs `appLinks.scheme`).
  - **Android**, only with `appLinks.android` (the app also runs on Android phones; it needs `appLinks.scheme`): an
    Android phone gets «Открыть в приложении» on the `/join` done screen (no «Скачать в App Store») and «Подключить
    приложение» on the passkeys page, both the same app link as on an iPhone. The desktop QR code's text then says
    "phone" instead of "iPhone" (`connectapp.qr.text.phone`). Without it, Android sees no app buttons.
  - The app link is `<scheme>://open?hub=<origin>&kind=connect`. It carries the hub's address and nothing else, never a
    token (any app may claim a scheme) and never touches the clipboard. A scheme that is not a custom one (`http`,
    `https`, `javascript`, …) is ignored.

### Delete my account

Shown when `GET /api/account` carries `self_delete` (`people.Options.SelfDelete`; [docs/NATIVE.md](../docs/NATIVE.md#deleting-your-own-account)).
There is no `configure()` option: without the field nothing shows and nothing is sent.

- **The row** "Delete my account" (`leave.row`) sits on `/account` after "Sign out" and before the owner's
  "Delete everything"; with `"allowed"` its footer says the family and its data stay. A tap opens `LeaveSheet`.
- **`"allowed"`:** the sheet says what goes (the person's passkeys, sign-ins on every device, ChatGPT and Claude
  connections) and what stays (the family and its data), asks for the person's own name (`leave.type`; the button
  stays off until it matches, trimmed), then a step-up, then `DELETE /api/me {"confirm": "<name>"}`. On `204` it goes
  to `/account/deleted?me=1`: the farewell page with `leave.done.*`.
- **`"last_owner"`:** why the last owner cannot leave (`leave.last_owner`), and "Delete everything" linking to
  `/account/delete` for an owner when the application has it (`accountDelete`).
- **`"superadmin"`:** why not (`leave.superadmin`); no action.
- **A `409 last_owner` or `superadmin` in the answer** (another owner left meanwhile) switches the sheet to that
  state and reads the account again. Other errors show under the field, worded by `errorText`.

### Sign-in and join with these options

- **A co-owner's invite.** `POST /api/auth/token` answers `co_owner: true` for it. The join page then says «Вас
  зовут в «…» совладельцем», skips the account-name step and sends no `account_name`. The first owner's invite
  (`kind: "owner"` without `co_owner`) looks as before.
- **An ended term.** Sign-in answers 403 `access_ended`. The panel shows `login.ended` («Ваш доступ закончился.
  Попросите владельца продлить его.»). Every other refusal keeps `login.failed`, a plain 403 `forbidden` included.
  Anywhere else, `errorText` words the code as `error.access_ended`.

### Errors

- **`ApiError`** carries `status`, `code` (the body's `error`) and `message`. `details` holds every other key of
  the error body (`fields`, `callId`, `jobId`, …): an empty object when there are none.
- **`errorText(err, t)`** words an error by its code (`error.<code>`), or with the generic text when there is no such
  key. An application adds words for its own codes in its strings (e.g. `"error.misdirected"`).
- **The shell's error screen.** When `GET /api/me` fails with anything but `no_session` or "offline", the shell's
  screen shows these words under «Не получилось», with «Повторить».

### Building the application's own pages

Everything is exported from the package root: the design system (`Page`, `Section`, `Row`, `Button`, `Sheet`,
`ActionSheet`, `TextField`, `StatusPill`, `IconTile`, …), `useStepUp` (step-up around a dangerous call), `AdminOnly`,
`AuditPage` (`scope="admin"` for the superadmin's log), `FamiliesSection` (the superadmin's families), the API client
(`api`, `seg`, `ApiError`, `isApiError`), the queries (`qk`, `useMe`, `useAccount<T>()`, …), `errorText`, the
formatters, `toast`, `useLang`/`label`, and the wire types.

## Strings and languages

### The languages

| Code | Name | Code | Name |
|---|---|---|---|
| `en` | English | `es` | Español |
| `ru` | Русский | `fr` | Français |
| `uk` | Українська | `it` | Italiano |
| `de` | Deutsch | `pt-BR` | Português (Brasil) |
| `pl` | Polski | `nl` | Nederlands |
| `tr` | Türkçe | `ar` | العربية (right to left) |
| `zh-Hans` | 简体中文 | `zh-Hant` | 繁體中文 |

`LANGUAGES` lists them with each one's own name, Intl locale, direction, quotation marks and plural forms.

- **Opt-in.** `configure({ languages })` names the application's languages, in the language page's order. Without it
  the application offers `DEFAULT_LANGUAGES` (`['ru', 'en']`), and everything works as before this option existed.
- **The starting language.** The saved choice (`<prefix>.lang`) when the application offers it. Otherwise:
  - with the default two: Russian for a browser that lists `ru`, `uk` or `be` anywhere in `navigator.languages`,
    English otherwise (the old rule);
  - with the application's own list: the first entry of `navigator.languages` that matches an offered language
    (`matchLang`: zh-Hans, zh-CN, zh-SG and bare zh → `zh-Hans`; zh-Hant, zh-TW, zh-HK, zh-MO → `zh-Hant`; every
    pt → `pt-BR`; uk → `uk`, or `ru` when uk is not offered; be → `ru`; otherwise the primary subtag), else
    English (else the application's first language when it offers no English).

  `detectLang(saved, navigator.languages, languages?)` is that rule, for the application's own start code and tests.
- **The language page** (`/account/language`, `LanguagePage`) lists the offered languages by their own names
  (`LanguageName`, marked with `lang` and `dir`), the current one ticked. `setLanguage(lang)` saves the choice and
  switches; its promise resolves once the language is loaded and shown.
- **Loading.** English and Russian are bundled. Every other language is a dynamic import of its own JSON, so the
  application's Vite makes it a separate chunk: a Russian browser never downloads Arabic. i18next switches only when
  the chunk is there, whether `setLanguage` or the application's own `i18n.changeLanguage` asked for it. The
  application's strings for that language go on top when it loads. `loadPackageStrings(lang)` returns the package's
  map of any language (`packageStrings` holds the two bundled ones).
- **Fallback.** A missing or empty string (`""` = not translated yet) shows in English, then Russian. Russian stands on
  its own; English falls back to Russian, as before.

### The files and the keys

`ui/src/i18n/<code>.json` are flat key maps (no key separator), one per language, each also exported as
`@devxpro/mcp-gatekeeper-ui/i18n/<code>.json`. The application's strings (`configure({ strings: { en, ru, de, … } })`)
override the package's key by key, so an application can rename anything (`app.name`, the family wording, …).

Adding a key:

1. Add it to `en.json` and `ru.json` (both always complete).
2. Run `npm run i18n:sync`: every other locale file gets the key, empty, with its own plural forms.
3. `npm test` (`ui/src/i18n/locales.test.ts`) checks every locale: exactly the keys of `en.json`, the same
   `{{placeholders}}`, the right plural forms, no straight double quotes. While `ALLOW_EMPTY_TRANSLATIONS` is on, the
   12 other languages may hold `""`; English and Russian never.

### Counts (plurals)

A counted string is one key per plural form, `<key>_<form>`, and is called with `count`:
`t('admin.family.people', { count })`. i18next picks the form with `Intl.PluralRules` of the UI language. Each file
carries its own language's forms (`LANGUAGES[].plurals`):

| Languages | Forms |
|---|---|
| ru, uk, pl | `_one`, `_few`, `_many`, `_other` |
| ar | `_zero`, `_one`, `_two`, `_few`, `_many`, `_other` |
| zh-Hans, zh-Hant | `_other` |
| en, de, es, fr, it, pt-BR, nl, tr | `_one`, `_other` |

- `_other` is always there: it is i18next's fallback (fractions in ru, uk and pl; millions, the `many` of es, fr, it
  and pt).
- `_zero` may be added in any language as a special text for 0 ("no services"); when `en.json` has one, every file
  has one.
- A form may leave `{{count}}` out (Arabic says "one day" and "two days" without the digit); every other placeholder
  of the English text stays.
- Never glue a number to a word in code, and never put a number in a key (`access.term.3days` is a fixed label, not a
  count).

### Formatting

`fmtDate`, `fmtTime`, `fmtDateTime` and `fmtRelative` use `Intl` with the language's locale (`en-GB`, `ru-RU`,
`de-DE`, …, `zh-Hans-CN`, `zh-Hant-TW`), 24-hour times everywhere. `quote(name, lang)` uses the language's quotation
marks («», “”, „“, 「」…).

Arabic uses **Latin digits** (`ar-u-nu-latn`). The numbers i18next puts into strings (`{{count}}`, «Step 2 of 4») are
Latin, and so are the codes, ports, IP addresses and MCP addresses on the screens; Arabic-Indic digits in dates would
mix two digit systems on one screen. Latin digits are the everyday ones in the Maghreb and widely read across the
Arab world. The plain `ar` locale (not `ar-SA`) keeps the Gregorian calendar.

### Right to left

For Arabic, `<html dir="rtl">` is set together with `<html lang="ar">` whenever the language changes (and `ltr`
again for the others); `useDir()` returns the direction. The package's layouts use logical classes (`ms-`, `me-`,
`ps-`, `pe-`, `start-`, `end-`, `text-start`, `border-inline-end`), so they mirror. Chevrons and the back arrow flip
(`rtl:-scale-x-100`); page slides, the switch and the arrow keys of a segmented control follow the reading
direction. URLs, codes, the MCP address, IPs and audit actions are isolated left to right (`dir="ltr"`;
`ltr(text, lang)` and `quote()` wrap a value inside a sentence in Unicode isolates).

What an application does for its own pages:

- **The pre-paint script** sets `dir` with `lang`, by the same rule as the package, or the first paint of an Arabic
  page is left to right:
  ```js
  root.setAttribute('lang', lang)
  root.setAttribute('dir', lang === 'ar' ? 'rtl' : 'ltr')
  ```
- **Logical classes** in its own components: `ms-4` not `ml-4`, `pe-2` not `pr-2`, `start-0` not `left-0`,
  `text-start` not `text-left`, `rounded-s-*`, `border-s`; `rtl:-scale-x-100` on a chevron or arrow; `dir="ltr"`
  on an address, code or number that must not mirror; and `useDir()` or `inlineSign()` (from `lib/motion`) for a
  horizontal motion offset.

### Migrating from ru/en only

`Lang` now has the 14 codes. An application that keeps the default languages needs no change at run time; at compile
time:

- a `Record<Lang, …>` of its own needs every code: make it `Partial<Record<Lang, …>>` with a fallback, or read
  `languageInfo(lang).locale` instead of a locale table;
- `packageStrings` is typed `Record<'ru' | 'en', …>`; other languages come from `loadPackageStrings(lang)`;
- `setLanguage` and `configure` return promises (ignoring them is fine with ru and en).

## Developing the package

```sh
npm ci
npm run typecheck   # tsc -b
npm run lint        # eslint, 0 warnings
npm test            # vitest (jsdom)
```
