// What an application plugs into the shared screens: its tabs, its resources (a multi-module hub: modules) with their tile,
// and the slots of the connect page and the shell. GatekeeperApp provides it; screens read it with useApp().

import type { LucideIcon } from 'lucide-react'
import { createContext, useContext, type ComponentType, type ReactNode } from 'react'
import type { AppLinks } from '../lib/applinks'
import type { Account, Me, PermissionInfo } from '../lib/types'

/** A tab of the shell: the tab bar on phones, the sidebar on desktop. */
export interface TabDef {
  id: string
  root: string
  icon: LucideIcon
  /** an i18n key */
  label: string
  /** shown to the superadmin only */
  superadmin?: boolean
  /** shown to owners only (the superadmin is an owner too) */
  owner?: boolean
  /** decided from the viewer, after superadmin and owner: false hides the tab */
  visible?: (me: Me) => boolean
}

/** tabVisible: whether the viewer sees tab t (superadmin, owner, then the application's own rule). */
export function tabVisible(t: TabDef, me: Me): boolean {
  if (t.superadmin && !me.person.superadmin) return false
  if (t.owner && me.person.role !== 'owner') return false
  return t.visible ? t.visible(me) : true
}

/** A resource behind an MCP endpoint, as the connect page shows it (a multi-module hub: an AccountModule). */
export interface Resource {
  id: string
  name: string
  description?: string
  mcp_url: string
  /** on for the account: a member sees only these; the card's body shows only for these */
  enabled: boolean
  /**
   * shown to a member too while off, still without the body: the application has something left for them on the card
   * (a multi-module hub: signing out of a personal service switched off while they were signed in)
   */
  listed?: boolean
}

export interface ResourceTileProps {
  id: string
  size?: 'sm' | 'md' | 'lg'
  className?: string
}

/** The props of every connect-card slot. `resource` is the object `resources` returned (cast it to the app's type). */
export interface CardSlotProps {
  resource: Resource
  owner: boolean
}

export interface ConnectSlots {
  /** the right of a card's title row (a multi-module hub: the status pill) */
  Badge?: ComponentType<CardSlotProps>
  /** under the description (a multi-module hub: why a service is unwell) */
  Note?: ComponentType<CardSlotProps>
  /** the i18n key of the footnote under the assistant buttons; undefined keeps "connect.hint" */
  hintKey?: (resource: Resource, owner: boolean) => string | undefined
  /** inside the card's body, after the connections (a multi-module hub: the owner's Setup row and its sheet) */
  BodyEnd?: ComponentType<CardSlotProps>
  /** at the card's end, shown also when the resource is off (a multi-module hub: the owner's on/off switch) */
  End?: ComponentType<CardSlotProps>
  /**
   * cards start collapsed to their header (tile, name, Badge, description, Note); the header opens and closes the rest,
   * End included, and `/connect#<resource id>` opens that card and scrolls to it. Default false: every card open.
   */
  collapsible?: boolean
  /**
   * inside an opened card the connect block (the address, the "Connect in ChatGPT / Claude" buttons and the person's
   * connections) is one collapsible section, closed by default; its header always shows a summary ("Connected: Claude",
   * "Not connected"). It opens by itself when the person comes back from a connect flow they started on this page
   * (the window regains focus after an assistant button), when a new connection of the card appears, and on a
   * `/connect?connected#<resource id>` deep link. BodyEnd stays outside the section. Default false: the block is
   * always shown, as before. Independent of `collapsible`.
   */
  collapsibleConnect?: boolean
  /** the empty page: another text key and an action (a multi-module hub: the superadmin's "Install a module") */
  empty?: (me: Me | undefined) => { textKey?: string; action?: ReactNode } | undefined
}

export interface AppSlots {
  tabs: TabDef[]
  /** the resources of the account, from GET /api/account (a multi-module hub: `account.modules`) */
  resources: (account: Account) => Resource[]
  /** a resource's icon tile: 30 px in rows, 44 px in lists, 64 px in headers */
  ResourceTile: ComponentType<ResourceTileProps>
  /** red dots on tabs, by tab id (the dynamic tabs' too); called as a hook inside the signed-in shell */
  useBadges: (me: Me) => Partial<Record<string, boolean>>
  /** extra tabs drawn before `tabs`, called as a hook inside the signed-in shell (a no-op without the option) */
  useTabs: (me: Me) => TabDef[]
  /** the application gave `useTabs`: "/" waits for the account, then lands on the first visible tab */
  dynamicTabs: boolean
  connect: ConnectSlots
  /** where "Get started" leads after the first-run setup link (a multi-module hub: "/admin") */
  setupDoneTo: string
  /** the application gave a permission catalog: invites and the member detail offer access and a term */
  access: boolean
  /** the catalog, called as a hook; undefined while it loads (a no-op without a catalog) */
  usePermissions: () => PermissionInfo[] | undefined
  /** how the application's own data hooks stay live: server-sent events, or polling where SSE cannot pass */
  live: LiveMode
  /** the application's layer over every signed-in page, mounted once by the shell (null without one) */
  Overlay: ComponentType<{ me: Me }> | null
  /** the application's own section on the account page, after «Вход» (see AppOptions.AccountSection) */
  AccountSection: ComponentType<{ me: Me }> | null
  /** called as a hook on the people list: a text means invites are off, and it stands in place of the invite button */
  useInvitesDisabled: () => string | null | undefined
  /** the application's native app: /connect-app, and «Открыть в приложении» and «Скачать в App Store» on an iPhone or iPad */
  appLinks: AppLinks | null
}

/** LiveMode: 'sse' (EventSource) or 'poll' (long-polling, e.g. behind a Cloudflare quick tunnel). */
export type LiveMode = 'sse' | 'poll'

export const AppContext = createContext<AppSlots | null>(null)

export function useApp(): AppSlots {
  const ctx = useContext(AppContext)
  if (!ctx) throw new Error('@devxpro/mcp-gatekeeper-ui: render the screens inside <GatekeeperApp> or <AppProvider>')
  return ctx
}

/** useLiveMode is the `live` option of GatekeeperApp: how the application's own data hooks follow changes. */
export function useLiveMode(): LiveMode {
  return useApp().live
}
