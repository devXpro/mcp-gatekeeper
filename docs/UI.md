# The admin UI

The gatekeeper's web screens ship as `@devxpro/mcp-gatekeeper-ui`: TypeScript/TSX **sources** in `ui/src`, with no
build step and no npm registry. Your application installs the package from a git tag, compiles it with its own Vite,
and serves the build with the Go package `webui`.

This page is the overview and the wiring. [ui/README.md](../ui/README.md) is the full reference: every prop, every
slot, the access pickers, error handling and strings.

- [What the package gives you](#what-the-package-gives-you)
- [Frontend setup](#frontend-setup)
- [Serving the build from Go](#serving-the-build-from-go)
- [Matching the Go options](#matching-the-go-options)
- [Theming](#theming)
- [Strings and languages](#strings-and-languages)
- [Your own pages](#your-own-pages)
- [Without the UI package](#without-the-ui-package)

## What the package gives you

| Route | Screen | Session |
|---|---|---|
| `/login` | Passkey sign-in | no |
| `/setup` | First run: the superadmin's passkey and account name (from a setup link) | no |
| `/join` | Joining by invite, device link or recovery link | no |
| `/consent` | The OAuth consent screen, native apps included | no (signs in when needed) |
| `/account/deleted` | Farewell after "delete everything", and (`?me=1`) after "delete my account" | no |
| `/connect` | How to connect each resource to ChatGPT and Claude, the person's connections | yes |
| `/account` | Account, people, invites, member detail, "delete my account" (with `people.Options.SelfDelete`) | yes |
| `/account/passkeys` | The person's passkeys, «Подключить устройство» (device links) | yes |
| `/account/sessions` | Where the person is signed in, «Выйти» per session | yes |
| `/account/language`, `/account/appearance` | Language and theme | yes |
| `/account/audit` | The account's audit log | yes |
| `/account/delete` | Delete everything (owner) | yes |

On `/connect`, "Connect in ChatGPT" behaves differently on phones and tablets: the ChatGPT app takes links to chatgpt.com
and cannot add connectors, so the button opens a sheet (steps, the address with Copy) instead of a link. Computers and
Claude are unchanged. Details and strings: `ui/README.md`.

Plus a signed-in shell (tab bar on phones, sidebar on desktop) with slots for your own tabs and routes, the design
system (`Page`, `Section`, `Row`, `Button`, `Sheet`, `TextField`, …), step-up handling (`useStepUp`), an API client
that sends the CSRF header, and RU/EN strings.

## Frontend setup

Requirements: Node 22.22 or newer, React 19, Tailwind 4, Vite.

1. **Dependency** (use the same tag as your Go module):

   ```jsonc
   "dependencies": {
     "@devxpro/mcp-gatekeeper-ui": "github:devXpro/mcp-gatekeeper#v0.4.0",
     // and the peer dependencies listed in ui/README.md: react, react-dom, react-router, @tanstack/react-query,
     // i18next, react-i18next, @simplewebauthn/browser, lucide-react, motion, qrcode, clsx, tailwind-merge,
     // class-variance-authority
   },
   "devDependencies": { "tailwindcss": "4.3.5", "@tailwindcss/vite": "4.3.5" }
   ```

   The libraries are peers, so your app and the package share one React, router, i18next and query client.

2. **TypeScript:** `"jsx": "react-jsx"`, `"moduleResolution": "bundler"`, `"resolveJsonModule": true`,
   `"types": ["vite/client"]`. Vite needs `@vitejs/plugin-react` and `@tailwindcss/vite`.

3. **CSS entry:**

   ```css
   @import 'tailwindcss';
   @import '@devxpro/mcp-gatekeeper-ui/styles.css';
   @source '../../node_modules/@devxpro/mcp-gatekeeper-ui/ui/src'; /* relative to this CSS file */
   ```

4. **Entry module:**

   ```tsx
   import { configure, DEFAULT_TABS, GatekeeperApp, type Resource } from '@devxpro/mcp-gatekeeper-ui'
   import { NotebookPen } from 'lucide-react'
   import { createRoot } from 'react-dom/client'
   import './styles/index.css'
   import en from './i18n/en.json'
   import ru from './i18n/ru.json'

   configure({
     brand: { csrfHeader: 'X-Notes', storagePrefix: 'notes', icon: NotebookPen },
     strings: { en, ru },
     singleAccount: true,
   })

   createRoot(document.getElementById('root')!).render(
     <GatekeeperApp
       tabs={DEFAULT_TABS}
       resources={(account) => (account as { resources?: Resource[] }).resources ?? []}
     />,
   )
   ```

   `configure()` must run once before the first render. `brand.csrfHeader` must equal `core.Brand.CSRFHeader` on the
   Go side, or every write is refused with 403.

5. **Build** with `vite build` into the directory your Go binary embeds (for example `web/dist`).

## Serving the build from Go

```go
//go:embed all:web/dist
var dist embed.FS

build, _ := fs.Sub(dist, "web/dist")
spa, err := webui.New(webui.Options{
	FS:       build,
	Routes:   []string{"/", "/login", "/setup", "/join", "/consent", "/connect", "/account", "/account/{rest...}"},
	NoOpener: []string{"/consent"},
	CSP:      httpsec.DefaultCSP,
})
// add spa to httpsec.Options.Routes
```

- `Routes` are the client routes that answer `index.html`. Add your own (`"/admin", "/admin/{rest...}"`).
- Hashed files under `/assets/` are cached for a year. Top-level files (`theme.js`, icons, the manifest) revalidate
  by ETag. Dot files are never served.
- `webui` owns only these paths. `/api`, `/oauth`, `/mcp`, `/.well-known` and `/healthz` stay with their packages;
  a conflict panics at start.
- `/consent` must be in `NoOpener`: the page runs in the assistant's connector window, and
  `Cross-Origin-Opener-Policy` would cut its tie to the assistant.
- With `httpsec.DefaultCSP` there is no inline script or style. A pre-paint theme script must be a file.
- Without a build (`index.html` missing), pages answer 503 with `Options.NotBuiltHint`.

## Matching the Go options

Some Go options change what the screens may do. Keep both sides in step:

| Go side | UI side |
|---|---|
| `core.Brand.CSRFHeader` | `configure({ brand: { csrfHeader } })` |
| `people.Options.SingleAccount` | `configure({ singleAccount: true })`: hides the superadmin's accounts section |
| `people.Options.CoOwners` | `configure({ coOwners: true })`: the invite sheet offers a co-owner role |
| `people.Options.Permissions` | `<GatekeeperApp usePermissions={…} />`: access pickers and member detail |
| no account deletion wanted | `configure({ accountDelete: false })` hides "delete everything" (the Go route still exists) |
| `people.Options.Fields` adds `resources` | `<GatekeeperApp resources={(a) => a.resources ?? []} />` feeds the connect page |
| `oauth.Options.NativeApps` | nothing: the consent screen handles native apps by itself |
| `auth.Options.DeviceLinks` | nothing: «Подключить устройство» shows when `GET /api/me/device-links` answers |
| `auth.Options.Apps` | nothing: passkey rows with `app` show the app's name (and the generic key glyph, never the application's icon) |
| `people.Options.Recovery` | nothing: «Восстановить доступ» shows when member rows carry `recovery` and admin rows `owners` |
| `people.Options.SelfDelete` | nothing: "Delete my account" shows on `/account` when `GET /api/account` carries `self_delete` |
| the sessions routes (always on in v0.5.0) | nothing: «Где выполнен вход» hides itself on a `404` |
| an application with a native app | `<GatekeeperApp appLinks={{ scheme, appStoreUrl, name, android }} />`, every part optional; «Открыть в приложении» never copies and is never offered for a recovery link; `android: true` offers it on Android phones too |

A resource for the connect page is `{id, name, description?, mcp_url, enabled, listed?}` (and, for a card drawn differently,
`title?`, `connectOff?`, `connectNote?`: see `ui/README.md`). Use
`oauth.ResourceURL(site.PublicURL, paths, id)` for `mcp_url`. A member sees only the enabled resources, and an off
one with `listed: true`; an off resource always shows its card without the body (no address, assistant buttons or
connections), so only `Badge`, `Note` and `End` fill it.

A resource the account does not list (a connector of the application's own, drawn as the connect page's `extra` card)
needs no workaround: `connect.useExtra(account)` draws the card from a hook, `connect.resourceName(id)` names it wherever a
connection's resource is named, and `consent.Description({ resource })` words its line on the consent screen. All three
are optional and change nothing when absent (`ui/README.md`).

## Theming

- **Tokens.** `styles.css` (and `tokens.css` on its own) defines CSS variables for dark and light: `--bg`,
  `--surface-1..3`, `--label`, `--label-2`, `--label-3`, `--separator`, `--accent`, `--accent-fill`, `--accent-text`,
  `--success`, `--warning`, `--danger`, `--sheet`, and more. Dark is the default.
- **Tailwind theme.** Tailwind's default palette is removed. Only the token colours exist, as utilities like
  `bg-canvas`, `bg-surface-1`, `text-label`, `text-label-2`, `bg-accent`, `text-danger`.
- **Changing colours.** Redefine the variables after the package's stylesheet, with the same selectors
  (`:root, [data-theme='dark']` and `[data-theme='light']`). This is plain CSS cascade; the package has no theming
  API beyond the variables.
- **Dark or light.** The theme is the `data-theme` attribute on `<html>`, set from `localStorage` key
  `<storagePrefix>.theme` (`dark`, `light` or `system`). The person picks it at `/account/appearance`. To avoid a
  flash, ship a small pre-paint script (an external file under the CSP) that applies the same rule before the bundle
  loads.
- **Icon.** `configure({ brand: { icon } })` takes any `lucide-react` icon for sign-in, setup and the sidebar.
- **Resource tiles.** Pass `ResourceTile` to `GatekeeperApp` to draw your own icon and colour per resource.

## Strings and languages

- **Languages.** The package knows 14: en, ru, uk, de, pl, es, fr, it, pt-BR, nl, tr, ar (right to left),
  zh-Hans, zh-Hant (`LANGUAGES`, each with its own name). Your app offers a subset with
  `configure({ languages: [...] })`, in the picker's order. Without the option it offers Russian and English, as
  before, so an app whose own strings exist only in those two sees no change.
- **The starting language.** The saved choice (`<storagePrefix>.lang`) when your app offers it. Otherwise, with the
  default two, Russian for browsers that list `ru`, `uk` or `be` anywhere, English otherwise. With your own list,
  the first entry of `navigator.languages` that matches one of your languages (zh-CN/SG → zh-Hans, zh-TW/HK/MO →
  zh-Hant, any pt → pt-BR, uk → ru when you offer no uk, be → ru), else English.
- **Loading.** English and Russian are bundled; every other language is a chunk of its own, loaded when it is chosen.
  If you offer more languages, render after `await configure(...)` so the first paint is already in the person's
  language. (The screens also wait: react-i18next suspends until the language is loaded.)
- **Fallback.** An empty or missing string falls back to English, then Russian. Russian stands on its own.
- **Your strings.** `ui/src/i18n/<code>.json` are flat key maps. Your `strings` (per language code) override the
  package's key by key, so you can rename anything (`app.name`, the account wording, the `access.*` keys).
- **Right to left.** For Arabic the package sets `<html dir="rtl">` with `<html lang>` and its layouts mirror. Your
  pre-paint script must set `dir` too, and your own pages should use logical classes (`ms-`, `pe-`, `start-`,
  `text-start`). See `ui/README.md`, Strings and languages.
- `errorText(err, t)` words an `ApiError` by its code (`error.<code>`). Add keys for your own error codes.

## Names

- A form that takes a person's or a family's name (join, invite, new family) checks it before sending, with the server's
  rule as far as a form can say it: 1 to 40 characters, one of them visible (`nameError(value, t)`; the texts are
  `form.required`, `form.maxLength` and `form.visible`). The server stays the authority and answers `400 invalid`.
- Where the screens draw a person's or a family's name (rows, titles, the sidebar, consent, the audit log), a stored
  name with nothing visible in it (made before the server refused such names) is drawn as "Unnamed" (`name.unnamed`),
  and its `Avatar` shows `?`. Use `shownName(name, t)` for your own pages, and `hasVisibleCharacter(name)` to test a
  name. Confirmation fields (deleting an account, leaving) still compare the stored name.

## Your own pages

- Add signed-in pages with `routes` (give each a `handle: { page, tab, depth }`), public pages with `publicRoutes`,
  a home page with `indexRoute`, and tabs with `tabs` (`TabDef`: `superadmin`, `owner` or `visible(me)` decide who sees
  it).
- Tabs that depend on data (a hub's one tab per module) come from `useTabs: (me) => TabDef[]`, a hook called in the
  signed-in shell like `useBadges`. They are drawn before `tabs`; their routes are yours (a `tab/:id` route in `routes`,
  the tab's `root` pointing at it) and a page under a dynamic tab's `root` lights that tab. The tab bar on phones shows
  at most 5 items: with more, the first 4 and «Ещё» (`tab.more`) opening a sheet with the rest, where the selected tab
  stays highlighted through «Ещё»; the sidebar from 1024 px lists all of them. With `useTabs`, `/` waits for the
  account and then lands on the first visible tab; without tabs it is `/connect`, as before. Badges work by tab `id`
  for dynamic tabs too.
- `Overlay` mounts one layer above every signed-in page.
- `AccountSection: ({ me }) => …` is the application's own section of the account page («Семья»), drawn after the
  security section («Вход») and before «Язык и оформление» (a hub: «Уведомления и звонки»). It draws its own `Section`
  and rows and links to its own routes.
- Call your API with `api.get/post/patch/put/del` (paths are under `/api`; writes send the CSRF header). Wrap a call
  that needs step-up in `useStepUp`, so a 403 `step_up_required` shows the passkey sheet and retries once.
- `gatekeeperRoutes({ routes, publicRoutes, indexRoute })` returns the route table if you build your own router;
  `AppProvider` gives the screens their slots without one.

## Without the UI package

You can write your own frontend. It has to:

- serve `/consent?txn=…` and implement the consent API (`GET /api/oauth/txn/{txn}`, `POST …/approve`, `POST …/deny`,
  then navigate to `redirect_url`), including the step-up retry and the native-app wording;
- serve `/setup#t=…` and `/join#t=…` and drive `POST /api/auth/token` and the `register/begin` and `register/finish`
  ceremonies with WebAuthn;
- sign in with `login/begin` and `login/finish`, and step up with `stepup/begin` and `stepup/finish`;
- send `Brand.CSRFHeader: 1` on every write.

The request and answer bodies of these routes are not documented outside the code. Read `auth` (the package comment
lists the routes) and `oauth/consent.go`, or the UI package's `ui/src/lib` and `ui/src/features`, before you start.
