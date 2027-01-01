// What an application plugs into the shared screens: its tabs, its resources (a multi-module hub: modules) with their tile,
// and the slots of the connect page and the shell. GatekeeperApp provides it; screens read it with useApp().

import type { LucideIcon } from 'lucide-react'
import { createContext, useContext, type ComponentType, type ReactNode } from 'react'
import type { AppLinks } from '../lib/applinks'
import type { Account, ConsentResource, Me, PermissionInfo } from '../lib/types'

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
   * the resource's name as the pages show it (the card's heading, the connection rows, the confirmations, the delete
   * page) when it differs from the connector's name (`name`): the name is what the assistant's add dialog and the
   * ChatGPT sheet carry. Keep the name ASCII: Claude warns on each tool approval of a connector whose name is not.
   * Set, the ChatGPT sheet also asks for the name.
   */
  title?: string
  /**
   * an i18n key: the assistant buttons are off (not links, not clickable) and this text stands in place of the hint under
   * them, saying why (the connector would hold nothing). The address stays copyable.
   */
  connectOff?: string
  /** an i18n key (`{{name}}` is the connector's name): a line above the address, e.g. what the assistants call it */
  connectNote?: string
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

/** The card `ConnectSlots.extra` returns. */
export interface ExtraCard {
  resource: Resource
  /** the heading above the card (already translated); none: a hairline stands in its place */
  heading?: string
  /** an i18n key for the page's sub-text while this card is shown, in place of `connect.intro` */
  introKey?: string
}

export interface ConnectSlots {
  /** the right of a card's title row (a multi-module hub: the status pill) */
  Badge?: ComponentType<CardSlotProps>
  /** under the description (a multi-module hub: why a service is unwell) */
  Note?: ComponentType<CardSlotProps>
  /** the i18n key of the footnote under the assistant buttons; undefined keeps "connect.hint" */
  hintKey?: (resource: Resource, owner: boolean) => string | undefined
  /** inside the card's body, before the connect block (the address, the assistant buttons), after a hairline; end it with `<CardDivider />` */
  BodyStart?: ComponentType<CardSlotProps>
  /**
   * one more card after the list, under its own heading, for a resource the account does not list (a connector of its
   * own, made of the others). Called with the account on every render; undefined shows nothing. The card has the
   * header, slots and connect block of every other card, and its connections are those of `resource.id`. It is shown
   * to everyone who sees the page (not filtered like `resources`); its body, as any card's, only while it is `enabled`.
   */
  extra?: (account: Account) => ExtraCard | undefined
  /**
   * `extra` as a hook, for a card that needs data of the application's own (react-query, a store): it is called on every
   * render of the connect page, always (the option never changes), with the account once it has loaded and `undefined`
   * before; return undefined for no card. It takes the place of `extra`: with both, this one is used. The page
   * re-renders whenever the hook does. Return `'pending'` while the card's own data is still on its way: the page then
   * keeps its placeholder, so the list, its sub-text and the card arrive together (cap that wait in the hook).
   */
  useExtra?: (account: Account | undefined) => ExtraCard | 'pending' | undefined
  /**
   * the name of a resource the account does not list (the `extra` card's, say), for the places that name a connection's
   * resource: the connections of the recovery notice and of a member's sheet, and the revoke confirmation. Asked after
   * `resources`, before the name the API sent with the connection; undefined: no name here.
   */
  resourceName?: (id: string) => string | undefined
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
  /**
   * how long the page waits before it shows its placeholder, in ms, asked once when the page opens: 0 for an application
   * whose loader (RouteOptions.loaders) has already held the old page; default SKELETON_DELAY_MS
   */
  placeholderDelay?: () => number
  /** the i18n key of the line under the title whose room the placeholder takes (the one the page most likely gets) */
  placeholderIntroKey?: string
  /** the empty page: another text key and an action (a multi-module hub: the superadmin's "Install a module") */
  empty?: (me: Me | undefined) => { textKey?: string; action?: ReactNode } | undefined
}

/** The consent screen's slots. */
export interface ConsentSlots {
  /**
   * the icon of a section of tools (`ConsentTool.group`, the label as the server sent it) on the collapsible section
   * header; without it the header has no icon
   */
  GroupTile?: ComponentType<{ group: string }>
  /**
   * the line under the consent title (the server's `resource.description` by default), for an application that has its
   * own text, e.g. localised, for its own resources. Called as a plain function on every render of the screen, so it
   * may use hooks (the option never changes); a result (any node but undefined or null) replaces the server's
   * description, also when the server sent none; undefined keeps the server's.
   */
  Description?: (props: { resource: ConsentResource }) => ReactNode | undefined
  /** where an empty resource sends the person: the application's services page; default `/connect` */
  emptyTo?: string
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
  consent: ConsentSlots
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
  /** called as a hook by every Avatar: a person's own colour, or undefined for the tile colour picked from the id */
  usePersonColor: () => (id: string) => PersonColor | undefined
  /** warms the page at a path on intent (a tab hovered, pressed or focused); null without the option */
  prefetch: ((to: string) => void) | null
  /** called after a sign-in with the path the person goes to, before the sign-in page leaves (AppOptions.prepare) */
  prepare: ((to: string) => Promise<unknown>) | null
}

/** PersonColor is a person's avatar fill: any CSS colour, one for light and one for dark mode. */
export interface PersonColor {
  light: string
  dark: string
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
