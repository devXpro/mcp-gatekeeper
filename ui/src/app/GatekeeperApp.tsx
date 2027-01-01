import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import { MotionConfig } from 'motion/react'
import { useMemo, useState, type ComponentType, type ReactNode } from 'react'
import { createBrowserRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { ResourceTile } from '../components/ui/tile'
import { Toaster } from '../components/ui/toaster'
import { DEFAULT_TABS } from '../features/shell/tabdefs'
import { UnnamedReads, type UnnamedRead } from '../features/shell/Screen'
import { makeQueryClient } from '../lib/queries'
import { screensOf, started } from '../lib/screen'
import { gatekeeperRoutes, homeOf, type RouteOptions } from './routes'
import { AppContext, type AppSlots, type ConnectSlots, type ConsentSlots, type LiveMode, type PersonColor, type Resource, type ResourceTileProps, type TabDef } from './context'
import { validAppLinks, type AppLinks } from '../lib/applinks'
import type { Account, Me, PermissionInfo } from '../lib/types'

const noResources = (): Resource[] => []
const noTabs = (): TabDef[] => []
const noBadges = (): Partial<Record<string, boolean>> => ({})
const noPermissions = (): PermissionInfo[] | undefined => undefined
const invitesOn = (): string | null | undefined => undefined
const noPersonColor = (): undefined => undefined
const tileColors = () => noPersonColor

export interface AppOptions {
  /** the shell's tabs; default the gatekeeper's two (DEFAULT_TABS); a multi-module hub adds Admin */
  tabs?: TabDef[]
  /** the resources of the account (a multi-module hub: `(a) => a.modules ?? []`); default none */
  resources?: (account: Account) => Resource[]
  /** a resource's tile; default ResourceTile (a block on a colour picked from the id) */
  ResourceTile?: ComponentType<ResourceTileProps>
  /**
   * Extra tabs drawn BEFORE `tabs`, called as a hook inside the signed-in shell like `useBadges` (a multi-module hub: one
   * tab per module that has one, from its account data; `[]` while that loads). Their routes are the application's own
   * (give them to `routes`; a dynamic tab's `root` is that route, and a page under it lights the tab). The tab bar shows
   * at most 5 items: with more, the first 4 and «Ещё» with a sheet of the rest; the sidebar lists all. With tabs, "/"
   * lands on the first visible one once the account has loaded. Default none.
   */
  useTabs?: (me: Me) => TabDef[]
  /** red dots on tabs, called as a hook inside the signed-in shell */
  useBadges?: (me: Me) => Partial<Record<string, boolean>>
  connect?: ConnectSlots
  /** the consent screen's slots: the icon of a group of tools, where an empty resource sends the person */
  consent?: ConsentSlots
  /** where the first-run setup lands; default "/connect" (a multi-module hub: "/admin") */
  setupDoneTo?: string
  /**
   * The application's permission catalog (people.Options.Permissions), called as a hook wherever the screens need
   * it; return undefined while it loads. With it, invites and the member detail offer "what they may use" and a
   * term. Without it (the default) neither appears, and the server refuses both.
   */
  usePermissions?: () => PermissionInfo[] | undefined
  /** how the application's own data hooks follow changes (useLiveMode); default 'sse'. It may change at runtime. */
  live?: LiveMode
  /**
   * A layer of the application over every signed-in page (a home hub: the running-call strip, the job drawer). The shell
   * mounts it once, after the tab bar, so it survives page changes; it positions itself (see ui/README.md).
   */
  Overlay?: ComponentType<{ me: Me }>
  /**
   * The application's own section of the account page (Семья), drawn after the security section («Вход») and before
   * «Язык и оформление» (a multi-module hub: «Уведомления и звонки»). It renders its own Section(s) and rows, and links
   * to its own routes. Without it (the default) the page is as before.
   */
  AccountSection?: ComponentType<{ me: Me }>
  /**
   * Called as a hook on the people list. Return a text to turn invites off: it stands in place of the invite button
   * (a home hub: "invites are off in quick mode"). Return undefined (the default) to keep them on.
   */
  useInvitesDisabled?: () => string | null | undefined
  /**
   * The application's native app (docs/NATIVE.md, app links), each part optional. With `scheme` (without "://") the
   * app can connect through `/connect-app` and `/join`, and an iPhone or iPad is offered «Открыть в приложении»
   * (`<scheme>://open?hub=…&kind=connect`, never a token) on the join page's done screen and «Подключить приложение» on
   * the passkeys page (a QR code of the link on a desktop); with `appStoreUrl`, «Скачать в App Store». `name` is how the
   * consent page calls the app. `android: true` (with `scheme`) says the app also runs on Android phones: they get the
   * same two scheme offers as an iPhone, the store link stays iPhone and iPad only, and the desktop QR code's text says
   * "phone" instead of "iPhone". Without either part (the default) nothing about an app shows.
   */
  appLinks?: AppLinks
  /**
   * Called as a hook by every Avatar (the sidebar, the account page's people, a member's sheet, the families list):
   * return a function from a person's id to their colour, so a person has the application's one colour on every screen
   * (a multi-module hub: its people palette, from `people_colors`). The function's undefined, and the default without
   * the option, keep the tile colour picked from the id.
   */
  usePersonColor?: () => (id: string) => PersonColor | undefined
  /**
   * Where "/" leads, from the account (a multi-module hub: the first visible tab). The route's loader asks it, so "/"
   * is never drawn on the way; with `useTabs` it must name the tab the shell would (the first visible one). Default: the
   * shell finds it once the account is on screen, or /connect without `useTabs`.
   */
  home?: (account: Account, me: Me) => string
  /**
   * Called when a page that is drawn starts a query it has not named (PageHandle.reads): a part of it would come in on
   * its own. For a development or test build; a query that keeps its place while it waits says so with `later`.
   */
  onUnnamedRead?: UnnamedRead
  /**
   * The query client of the app (made with makeQueryClient), for an application whose own route loaders look into it.
   * Default: the app makes its own.
   */
  queryClient?: QueryClient
}

type StaticSlots = Omit<AppSlots, 'live'>

function slotsOf(o: AppOptions): StaticSlots {
  return {
    tabs: o.tabs ?? DEFAULT_TABS,
    resources: o.resources ?? noResources,
    ResourceTile: o.ResourceTile ?? ResourceTile,
    useTabs: o.useTabs ?? noTabs,
    dynamicTabs: !!o.useTabs,
    useBadges: o.useBadges ?? noBadges,
    connect: o.connect ?? {},
    consent: o.consent ?? {},
    setupDoneTo: o.setupDoneTo ?? '/connect',
    access: !!o.usePermissions,
    usePermissions: o.usePermissions ?? noPermissions,
    Overlay: o.Overlay ?? null,
    AccountSection: o.AccountSection ?? null,
    useInvitesDisabled: o.useInvitesDisabled ?? invitesOn,
    appLinks: validAppLinks(o.appLinks),
    usePersonColor: o.usePersonColor ?? tileColors,
    warm: () => undefined,
    ready: () => Promise.resolve(),
  }
}

/** useSlots reads the static wiring once, like the routes; only `live` follows the prop. */
function useSlots({ live = 'sse', ...options }: AppOptions): AppSlots {
  const [slots] = useState(() => slotsOf(options))
  return useMemo(() => ({ ...slots, live }), [slots, live])
}

/** AppProvider gives the shared screens the application's slots without the router (tests, custom setups). */
export function AppProvider({ children, ...options }: AppOptions & { children: ReactNode }) {
  const slots = useSlots(options)
  return <AppContext.Provider value={slots}>{children}</AppContext.Provider>
}

export type GatekeeperAppProps = AppOptions & RouteOptions

/**
 * GatekeeperApp is the whole admin SPA: TanStack Query, reduced motion as the system says, the router with the
 * gatekeeper's pages and the application's, and the toasts. Call configure() before rendering it.
 */
export function GatekeeperApp({ routes, publicRoutes, indexRoute, reads, ...options }: GatekeeperAppProps) {
  const [qc] = useState(() => options.queryClient ?? makeQueryClient())
  const [shell] = useState(() => ({ queryClient: qc, tabsFromAccount: !!options.useTabs, home: options.home }))
  const [table] = useState(() => {
    started()
    return gatekeeperRoutes({ routes, publicRoutes, indexRoute, reads }, shell)
  })
  const [router] = useState(() => createBrowserRouter(table))
  const given = useSlots(options)
  const [screens] = useState(() => {
    const at = screensOf(table, qc)
    // "/" itself draws nothing: the page it leads to is the one to wait for.
    return { ...at, ready: async (to: string) => at.ready(to === '/' ? ((await homeOf(shell)) ?? to) : to) }
  })
  const slots = useMemo(() => ({ ...given, ...screens }), [given, screens])
  return (
    <AppContext.Provider value={slots}>
      <UnnamedReads.Provider value={options.onUnnamedRead}>
        <QueryClientProvider client={qc}>
          <MotionConfig reducedMotion="user">
            <RouterProvider router={router} />
            <Toaster />
          </MotionConfig>
        </QueryClientProvider>
      </UnnamedReads.Provider>
    </AppContext.Provider>
  )
}
