import type { QueryClient } from '@tanstack/react-query'
import type { ComponentType } from 'react'
import { redirect, type IndexRouteObject, type RouteObject } from 'react-router'
import { features } from '../config'
import { AccountPage, AccountBars } from '../features/account/AccountPage'
import { AppearancePage, LanguagePage } from '../features/account/ChoicePages'
import { DeletePage } from '../features/account/DeletePage'
import { Farewell } from '../features/account/Farewell'
import { PasskeysPage } from '../features/account/PasskeysPage'
import { SessionsPage } from '../features/account/SessionsPage'
import { AccountAuditPage } from '../features/audit/AuditPage'
import { LoginPage } from '../features/auth/LoginPage'
import { ConnectAppPage } from '../features/connect/AppConnect'
import { ConnectBars, ConnectPage } from '../features/connect/ConnectPage'
import { ConsentBars, ConsentPage } from '../features/consent/ConsentPage'
import { NotFoundPage } from '../features/misc/NotFound'
import { Onboarding, OnboardingBars, tokenReads } from '../features/onboarding/Onboarding'
import { AppShell, Splash, type PageHandle } from '../features/shell/AppShell'
import { barsOf } from '../features/shell/bars'
import { IndexRedirect } from '../features/shell/IndexRedirect'
import { RouteError } from '../features/shell/RouteError'
import { screenRoute, type ScreenRoute } from '../features/shell/Screen'
import { HeroBars } from '../features/auth/SignIn'
import { accountQuery, auditQuery, connectionsQuery, deviceLinksQuery, meQuery, passkeysQuery, sessionsQuery, txnQuery } from '../lib/queries'
import { BLANK_MS, extra, namedBy, needed, nothing, settle, within, type Reads } from '../lib/screen'
import { currentLang } from '../i18n'
import type { Account, Me } from '../lib/types'

/** ExtraReads is what the application's slots on the gatekeeper's own screens draw from, and decide by. */
export interface ExtraReads {
  /**
   * what only decorates the frame (the tabs' badges, the overlay) and every page (the icons of the resources): every one
   * of them is an extra(), and the start of the app waits for it BLANK_MS at most
   */
  frame?: Reads
  /** the connect page: the slots of its cards, `connect.useExtra` */
  connect?: Reads
  /** the account page: AccountSection */
  account?: Reads
  /** the consent page: GroupTile, the resource's tile */
  consent?: Reads
}

export interface RouteOptions {
  /** the application's pages inside the signed-in shell (a multi-module hub: /admin/*): their handle names what each draws from */
  routes?: ScreenRoute[]
  /** the application's pages outside the shell, without a session */
  publicRoutes?: ScreenRoute[]
  /**
   * the page at "/" inside the shell (signed in), in place of the redirect to /connect; give it a PageHandle. It is
   * the shell's index route, so it does not depend on the order of the other routes.
   */
  indexRoute?: Omit<IndexRouteObject, 'index'> & { handle: PageHandle }
  reads?: ExtraReads
}

/** What the routes' loaders need (GatekeeperApp gives it): they read ahead of what is drawn. */
export interface ShellLoading {
  queryClient: QueryClient
  /** the application's tabs come from the account (useTabs): only it knows where "/" leads (home) */
  tabsFromAccount: boolean
  /** where "/" leads, as AppOptions.home */
  home?: (account: Account, me: Me) => string
}

const both =
  (own: Reads, app: Reads = nothing): Reads =>
  (c) => [...own(c), ...app(c)]

/** frameReads is what the signed-in frame draws from: who signed in, their account, and the notice's list of connections. */
const frameReads: Reads = ({ get }) => [meQuery, accountQuery, ...(get(meQuery)?.recovery_notice ? [extra(connectionsQuery)] : [])]

/** homeOf is where "/" leads; undefined: without an answer, or when only the page's own redirect knows. */
export async function homeOf({ queryClient: qc, tabsFromAccount, home }: ShellLoading): Promise<string | undefined> {
  await settle(qc, () => (home ? [meQuery, accountQuery] : [meQuery]))
  const me = qc.getQueryData<Me>(meQuery.queryKey)
  const account = qc.getQueryData<Account>(accountQuery.queryKey)
  if (home) return me && account && home(account, me)
  // Without tabs of the application's "/" is /connect, for everyone who is signed in.
  return me && !tabsFromAccount ? '/connect' : undefined
}

/** homeLoader sends "/" on before anything of it is drawn. */
const homeLoader = (shell: ShellLoading) => async () => {
  const to = await within(BLANK_MS, homeOf(shell))
  return to ? redirect(to) : null
}

const toAccount = { to: '/account', label: 'tab.account' }

/**
 * The gatekeeper's routes: the pages outside the shell work without a session; the application's routes join them.
 * Every page is behind the gate (features/shell/Screen.tsx). With `shell` the routes have loaders, which keep the old
 * screen until the new one is whole; without it the gate shows its placeholder meanwhile.
 */
export function gatekeeperRoutes({ routes = [], publicRoutes = [], indexRoute, reads = {} }: RouteOptions = {}, shell?: ShellLoading): RouteObject[] {
  const qc = shell?.queryClient
  const page = (path: string, Component: ComponentType, handle: PageHandle) => screenRoute({ path, Component, handle }, qc, Splash)
  const outside = (path: string, Component: ComponentType, reads: Reads, Skeleton?: ComponentType) => page(path, Component, { page: path, depth: 0, reads, Skeleton, byHash: true })
  const frame = both(frameReads, (c) => (reads.frame?.(c) ?? []).map((r) => extra(r, r.wait)))
  // Once the frame is there, no page waits for what decorates it.
  const drawn: Reads = (c) => frame(c).map((r) => (r.wait === undefined ? r : extra(r, 0)))
  const index: RouteObject = indexRoute
    ? ({ ...screenRoute(indexRoute as ScreenRoute, qc, Splash), index: true } as IndexRouteObject)
    : { index: true, element: <IndexRedirect />, ...(shell && { loader: homeLoader(shell), HydrateFallback: Splash }) }
  return [
    outside('/login', LoginPage, () => [meQuery], HeroBars),
    outside('/setup', () => <Onboarding key="setup" route="setup" />, tokenReads, OnboardingBars),
    outside('/join', () => <Onboarding key="join" route="join" />, tokenReads, OnboardingBars),
    outside('/consent', ConsentPage, both(({ search }) => [...(search.get('txn') ? [txnQuery(search.get('txn') ?? '')] : []), meQuery], reads.consent), ConsentBars),
    outside('/connect-app', ConnectAppPage, () => [meQuery], HeroBars),
    outside('/account/deleted', Farewell, nothing),
    ...publicRoutes.map((r) => screenRoute(r, qc, Splash)),
    {
      path: '/',
      element: <AppShell reads={drawn} />,
      handle: { reads: frame },
      errorElement: <RouteError />,
      ...(qc && {
        // The frame comes with all of it, or after BLANK_MS with its placeholder; a refusal (no session, offline) is the
        // shell's to tell.
        loader: async ({ params }) => {
          await within(BLANK_MS, settle(qc, namedBy(frame, { params, search: new URLSearchParams(), lang: currentLang() })))
          return null
        },
        HydrateFallback: Splash,
        // The frame is read once; inside it only the pages change.
        shouldRevalidate: () => false,
      }),
      children: [
        index,
        page('connect', ConnectPage, { page: 'connect', tab: 'connect', depth: 0, reads: both(() => [connectionsQuery], reads.connect), Skeleton: ConnectBars }),
        page('account', AccountPage, { page: 'account', tab: 'account', depth: 0, reads: both(() => [passkeysQuery, sessionsQuery], reads.account), Skeleton: AccountBars }),
        page('account/passkeys', PasskeysPage, {
          page: 'account/passkeys',
          tab: 'account',
          depth: 1,
          reads: () => [passkeysQuery, deviceLinksQuery, sessionsQuery],
          Skeleton: barsOf('passkeys.title', toAccount, [{ rows: 2, footer: 2 }]),
        }),
        page('account/sessions', SessionsPage, {
          page: 'account/sessions',
          tab: 'account',
          depth: 1,
          reads: () => [needed(sessionsQuery)],
          Skeleton: barsOf('sessions.list.title', toAccount, [{ rows: 3, footer: 2, value: true }]),
        }),
        page('account/language', LanguagePage, { page: 'account/language', tab: 'account', depth: 1, reads: nothing }),
        page('account/appearance', AppearancePage, { page: 'account/appearance', tab: 'account', depth: 1, reads: nothing }),
        page('account/audit', AccountAuditPage, {
          page: 'account/audit',
          tab: 'account',
          depth: 1,
          reads: () => [auditQuery('account')],
          Skeleton: barsOf('audit.account.title', toAccount, [{ header: true, rows: 6 }]),
        }),
        // configure({ accountDelete: false }) takes «Удалить всё» away: the page is not there.
        page('account/delete', features().accountDelete ? DeletePage : NotFoundPage, { page: 'account/delete', tab: 'account', depth: 1, reads: nothing }),
        ...routes.map((r) => screenRoute(r, qc, Splash)),
        page('*', NotFoundPage, { page: 'notfound', depth: 0, reads: nothing }),
      ],
    },
  ]
}
