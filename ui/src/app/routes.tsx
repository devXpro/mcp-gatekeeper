import type { QueryClient } from '@tanstack/react-query'
import type { ComponentType } from 'react'
import { redirect, type IndexRouteObject, type LoaderFunction, type RouteObject } from 'react-router'
import { features } from '../config'
import { AccountPage } from '../features/account/AccountPage'
import { AppearancePage, LanguagePage } from '../features/account/ChoicePages'
import { DeletePage } from '../features/account/DeletePage'
import { Farewell } from '../features/account/Farewell'
import { PasskeysPage } from '../features/account/PasskeysPage'
import { SessionsPage } from '../features/account/SessionsPage'
import { AccountAuditPage } from '../features/audit/AuditPage'
import { LoginPage } from '../features/auth/LoginPage'
import { ConnectAppPage } from '../features/connect/AppConnect'
import { ConnectPage } from '../features/connect/ConnectPage'
import { ConsentPage } from '../features/consent/ConsentPage'
import { NotFoundPage } from '../features/misc/NotFound'
import { Onboarding } from '../features/onboarding/Onboarding'
import { AppShell, Splash, type PageHandle } from '../features/shell/AppShell'
import { IndexRedirect } from '../features/shell/IndexRedirect'
import { accountQuery, connectionsQuery, meQuery } from '../lib/queries'
import type { Account, Me } from '../lib/types'

const page = (path: string, Component: ComponentType, handle: PageHandle, loader?: LoaderFunction): RouteObject => ({
  path,
  Component,
  handle,
  ...(loader && { loader, HydrateFallback: Splash }),
})

export interface RouteOptions {
  /** the application's pages inside the signed-in shell (a multi-module hub: /admin/*); give them a PageHandle */
  routes?: RouteObject[]
  /** the application's pages outside the shell, without a session */
  publicRoutes?: RouteObject[]
  /**
   * the page at "/" inside the shell (signed in), in place of the redirect to /connect; give it a PageHandle. It is
   * the shell's index route, so it does not depend on the order of the other routes.
   */
  indexRoute?: Omit<IndexRouteObject, 'index'>
  /**
   * loaders of the gatekeeper's own pages inside the shell, in place of its own (the connect page waits HOLD_MS for the
   * connections): the router keeps the old page until the loader is done, so an application holds a page until what it
   * draws is in the cache (bound the wait: a page opens without it as well)
   */
  loaders?: { connect?: LoaderFunction; account?: LoaderFunction }
}

/** What the signed-in frame waits for (GatekeeperApp gives it): the routes' loaders read it before the frame is drawn. */
export interface ShellLoading {
  queryClient: QueryClient
  /** the application's tabs come from the account (useTabs): only it knows where "/" leads (home) */
  tabsFromAccount: boolean
  /** where "/" leads, as AppOptions.home */
  home?: (account: Account, me: Me) => string
}

/** HOLD_MS: the longest the page on screen waits for what the next one can also be drawn without. */
const HOLD_MS = 300

/** within is `p`'s value, or undefined when it fails or takes longer than HOLD_MS. */
const within = <T,>(p: Promise<T>) => Promise.race([p.catch(() => undefined), new Promise<undefined>((r) => setTimeout(() => r(undefined), HOLD_MS))])

/**
 * readShell reads what the frame is drawn from: who signed in, and their account (without limit when the tabs come from
 * it, since there is no frame before). The router keeps the old page meanwhile (the sign-in page, its button still
 * waiting), so the frame comes whole. A read that fails is the shell's to tell (the sign-in page, offline).
 */
async function readShell({ queryClient: qc, tabsFromAccount }: ShellLoading) {
  const account = qc.ensureQueryData(accountQuery).catch(() => undefined)
  const me = await qc.ensureQueryData(meQuery).catch(() => undefined)
  return { me, account: await (tabsFromAccount ? account : within(account)) }
}

/** homeLoader sends "/" on before anything of it is drawn; without an answer the page's own redirect decides. */
const homeLoader = (shell: ShellLoading) => async () => {
  if (!shell.home) {
    // Without tabs of the application's "/" is /connect, for everyone who is signed in.
    return !shell.tabsFromAccount && (await shell.queryClient.ensureQueryData(meQuery).catch(() => undefined)) ? redirect('/connect') : null
  }
  const { me, account } = await readShell(shell)
  return me && account ? redirect(shell.home(account, me)) : null
}

/** connectLoader waits a moment for the connections, which the cards summarise. */
const connectLoader = ({ queryClient: qc }: ShellLoading) => async () => {
  await within(qc.ensureQueryData(connectionsQuery))
  return null
}

/**
 * The gatekeeper's routes: the pages outside the shell work without a session;
 * the application's routes join them. With `shell` the frame and "/" have loaders (ShellLoading); without it they ask
 * once they are on screen, behind the Splash.
 */
export function gatekeeperRoutes({ routes = [], publicRoutes = [], indexRoute, loaders = {} }: RouteOptions = {}, shell?: ShellLoading): RouteObject[] {
  const index: IndexRouteObject = indexRoute
    ? { ...indexRoute, index: true }
    : { index: true, element: <IndexRedirect />, ...(shell && { loader: homeLoader(shell), HydrateFallback: Splash }) }
  return [
    { path: '/login', Component: LoginPage },
    { path: '/setup', element: <Onboarding key="setup" route="setup" /> },
    { path: '/join', element: <Onboarding key="join" route="join" /> },
    { path: '/consent', Component: ConsentPage },
    { path: '/connect-app', Component: ConnectAppPage },
    { path: '/account/deleted', Component: Farewell },
    ...publicRoutes,
    {
      path: '/',
      Component: AppShell,
      ...(shell && {
        loader: async () => {
          await readShell(shell)
          return null
        },
        HydrateFallback: Splash,
        // The frame is read once; inside it only the pages change.
        shouldRevalidate: () => false,
      }),
      children: [
        index,
        page('connect', ConnectPage, { page: 'connect', tab: 'connect', depth: 0 }, loaders.connect ?? (shell && connectLoader(shell))),
        page('account', AccountPage, { page: 'account', tab: 'account', depth: 0 }, loaders.account),
        page('account/passkeys', PasskeysPage, { page: 'account/passkeys', tab: 'account', depth: 1 }),
        page('account/sessions', SessionsPage, { page: 'account/sessions', tab: 'account', depth: 1 }),
        page('account/language', LanguagePage, { page: 'account/language', tab: 'account', depth: 1 }),
        page('account/appearance', AppearancePage, { page: 'account/appearance', tab: 'account', depth: 1 }),
        page('account/audit', AccountAuditPage, { page: 'account/audit', tab: 'account', depth: 1 }),
        // configure({ accountDelete: false }) takes «Удалить всё» away: the page is not there.
        page('account/delete', features().accountDelete ? DeletePage : NotFoundPage, { page: 'account/delete', tab: 'account', depth: 1 }),
        ...routes,
        page('*', NotFoundPage, { page: 'notfound', depth: 0 }),
      ],
    },
  ]
}

