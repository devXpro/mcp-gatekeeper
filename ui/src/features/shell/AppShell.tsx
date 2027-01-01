import { useQueryClient } from '@tanstack/react-query'
import { CloudOff } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type ComponentType, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Navigate, ScrollRestoration, useLocation, useMatches, useNavigate, useNavigationType, useOutlet, useParams } from 'react-router'
import { useApp } from '../../app/context'
import { Page } from '../../components/page'
import { Button, ButtonLink } from '../../components/ui/button'
import { EmptyState, ErrorState } from '../../components/ui/feedback'
import { StepUpProvider } from '../auth/stepup'
import { api, connectivity, isApiError, isOffline, onNoSession } from '../../lib/api'
import { errorText } from '../../lib/errors'
import { useSkeleton } from '../../lib/hooks'
import { fade, type Direction } from '../../lib/motion'
import { readAgain, signedOut, useAccount, useMe } from '../../lib/queries'
import { namedBy, nothing, type Reads } from '../../lib/screen'
import { toast } from '../../lib/toast'
import { currentLang } from '../../i18n'
import type { Me } from '../../lib/types'
import { PageBars } from './bars'
import { DirectionContext } from './direction'
import { RecoveryNotice } from './RecoveryNotice'
import { recordNavigation, rememberTabPath, type TabId } from './navstack'
import { FrameReads } from './Screen'
import { scrollKey } from './scrollkey'
import { EmptySidebar, Sidebar, TabBar } from './tabs'
import { currentTab, useShellTabs } from './usetabs'

/** PageHandle is the `handle` of every signed-in route: which page it shows, in which tab, how deep. */
export interface PageHandle {
  page: string
  tab?: TabId
  depth: number
  /**
   * everything the page draws and everything that decides whether something of it is drawn (`nothing`: it needs no
   * answer, or only the frame's: who signed in and the account). The page is mounted once all of it is known.
   */
  reads: Reads
  /** the page's placeholder, in its own shape; default PageBars */
  Skeleton?: ComponentType
  /** the address goes on in its fragment (a one-time link): another fragment is another screen */
  byHash?: boolean
}

function usePageInfo() {
  const matches = useMatches()
  const leaf = matches[matches.length - 1]
  const handle = leaf?.handle as PageHandle | undefined
  const key = `${handle?.page ?? leaf?.pathname ?? ''}:${leaf?.params.id ?? ''}`
  return { key, handle }
}

/**
 * useLogout signs out, forgets every cached answer and goes to the sign-in page. A sign-out the server did not make is
 * told, and the person stays: the session is still there.
 */
export function useLogout() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const navigate = useNavigate()
  return async () => {
    try {
      await api.post('/auth/logout', {})
    } catch (err) {
      // No session: that is what was asked for.
      if (!isApiError(err, 'no_session')) {
        toast(errorText(err, t), 'warning')
        return
      }
    }
    signedOut(qc)
    await navigate('/login', { replace: true })
  }
}

/** AppShell is the signed-in frame: tab bar or sidebar, the offline banner and the page transitions; `reads` is what it draws from. */
export function AppShell({ reads = nothing }: { reads?: Reads }) {
  const { t } = useTranslation()
  const me = useMe()
  const location = useLocation()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const hadSession = useRef(false)
  useEffect(() => {
    if (me.data) hadSession.current = true
  }, [me.data])

  // 401 anywhere: back to sign-in, with a toast when a session was there before.
  useEffect(
    () =>
      onNoSession(() => {
        const next = window.location.pathname + window.location.search
        if (hadSession.current) toast(t('session.expired'), 'info')
        hadSession.current = false
        signedOut(qc)
        void navigate(`/login?next=${encodeURIComponent(next)}`, { replace: true })
      }),
    [navigate, qc, t],
  )

  // Nothing of the frame can be drawn without an answer: all that failed is asked again, not only who signed in.
  const params = useParams()
  const retry = useCallback(() => readAgain(qc, namedBy(reads, { params, search: new URLSearchParams(), lang: currentLang() })), [qc, reads, params])
  useOnBack(!me.data && isOffline(me.error), retry)
  const bars = useSkeleton(me.isPending, 0)

  if (me.error) {
    if (isApiError(me.error, 'no_session')) {
      const next = location.pathname + location.search
      return <Navigate to={next === '/' ? '/login' : `/login?next=${encodeURIComponent(next)}`} replace />
    }
    if (isOffline(me.error)) return <OfflineScreen onRetry={retry} />
    return (
      <main className="flex min-h-dvh items-center justify-center">
        {/* Words for the code (error.<code>, e.g. an application's error.misdirected), the generic text otherwise. */}
        <ErrorState text={errorText(me.error, t)} onRetry={retry} />
      </main>
    )
  }
  if (bars || !me.data) return <FrameBars />
  return (
    <StepUpProvider>
      <FrameReads.Provider value={reads}>
        <FrameWhenTabs me={me.data} onRetry={retry} />
      </FrameReads.Provider>
    </StepUpProvider>
  )
}

/**
 * FrameWhenTabs draws the frame once its tabs are final: an application whose tabs come from the account (`useTabs`)
 * keeps the placeholder until the account has answered (or failed), so the tab bar is drawn once, in its final order.
 */
function FrameWhenTabs({ me, onRetry }: { me: Me; onRetry: () => unknown }) {
  const app = useApp()
  const account = useAccount()
  const missing = app.dynamicTabs && account.isPending
  const bars = useSkeleton(missing, 0)
  const unreachable = !account.data && isOffline(account.error)
  useOnBack(unreachable, onRetry)
  if (unreachable) return <OfflineScreen onRetry={onRetry} />
  return missing || bars ? <FrameBars /> : <Frame me={me} />
}

/** useOnBack reads again by itself what the lost network took, once the server answers (or when it does already). */
function useOnBack(lost: boolean, retry: () => unknown) {
  useEffect(() => {
    if (!lost) return
    let running = false
    const back = async () => {
      if (running) return
      running = true
      await retry()
      running = false
    }
    if (!connectivity.getSnapshot()) void back()
    return connectivity.onBack(() => void back())
  }, [lost, retry])
}

const FRAME = 'min-h-dvh overflow-x-clip [--tab-bar-clear:calc(var(--tab-h)+env(safe-area-inset-bottom))] lg:ps-[var(--sidebar-w)] lg:[--tab-bar-clear:0px]'

/** FrameBars is the frame on its way: its bars without the tabs, which only the answer knows, and the page's placeholder. */
function FrameBars() {
  const { handle } = usePageInfo()
  const Bars = handle?.Skeleton ?? PageBars
  return (
    <div aria-busy="true" className={FRAME}>
      <EmptySidebar />
      <Bars />
      <TabBar tabs={[]} badges={{}} />
    </div>
  )
}

/** AHEAD_MS: how long after the frame is up the other tabs are read ahead. */
const AHEAD_MS = 400

export function Splash() {
  return <div aria-busy="true" className="min-h-dvh bg-canvas" />
}

export function OfflineScreen({ onRetry }: { onRetry: () => unknown }) {
  const { t } = useTranslation()
  return (
    <main className="flex min-h-dvh items-center justify-center px-6">
      <EmptyState
        icon={CloudOff}
        iconClassName="text-warning"
        title={t('offline.title')}
        text={t('offline.text')}
        action={
          <Button variant="tinted" size="lg" onClick={() => void onRetry()}>
            {t('offline.retry')}
          </Button>
        }
      />
    </main>
  )
}

function Frame({ me }: { me: Me }) {
  const { t } = useTranslation()
  const location = useLocation()
  const navType = useNavigationType()
  const { handle } = usePageInfo()
  const offline = useSyncExternalStore(connectivity.subscribe, connectivity.getSnapshot, () => false)
  const logout = useLogout()
  const account = useAccount()
  const app = useApp()
  // The application's badges (a multi-module hub: a service that needs the owner, a module that failed).
  const badges = app.useBadges(me)
  const { tabs, dynamic } = useShellTabs(me)
  const tab = currentTab(handle?.tab, dynamic, location.pathname)
  const Overlay = app.Overlay

  // Once the first screen has settled, the pages behind the other tabs are read ahead, so a tap opens them whole.
  const roots = tabs.map((x) => x.root).join(' ')
  useEffect(() => {
    const id = setTimeout(() => {
      for (const to of roots.split(' ')) app.warm(to)
    }, AHEAD_MS)
    return () => clearTimeout(id)
  }, [app, roots])

  useEffect(() => {
    recordNavigation(navType, location.key, location.pathname)
    if (tab) rememberTabPath(tab, location.pathname)
  }, [navType, location.key, location.pathname, tab])

  return (
    // --tab-bar-clear: the height the tab bar takes at the bottom (with the safe area) wherever it shows, so a phone's
    // action sheet sits above it instead of over its labels.
    // overflow-x-clip: a page slides in from 24 px at the side. Were the document that much wider meanwhile, a phone's
    // browser would grow its viewport and the tab bar would leave the screen until the slide ends.
    <div className={FRAME}>
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:start-2 focus:z-50 focus:rounded-md focus:bg-dialog focus:px-3 focus:py-2"
      >
        {t('nav.skip')}
      </a>
      <Sidebar
        tabs={tabs}
        current={tab}
        badges={badges}
        familyName={account.data?.name ?? me.account.name}
        person={me.person}
        onLogout={() => void logout()}
      />
      <OfflineBanner offline={offline} />
      <div inert={offline} className={offline ? 'opacity-60 transition-opacity duration-150' : 'transition-opacity duration-150'}>
        <AnimatedOutlet />
      </div>
      <TabBar tabs={tabs} current={tab} badges={badges} />
      {Overlay && <Overlay me={me} />}
      <RecoveryNotice me={me} />
      <ScrollRestoration
        getKey={(loc, matches) => {
          const leaf = matches[matches.length - 1]
          return scrollKey(loc, leaf?.handle as PageHandle | undefined, leaf?.params.id)
        }}
      />
    </div>
  )
}

/**
 * AnimatedOutlet swaps pages in one frame: the old page leaves in the commit the new one arrives in, so the person sees
 * one whole page or the other, never both or neither (no cross-fade, no fade through the canvas). On push and pop the
 * new page's <main> slides 24 px from the reading direction's end at full opacity (pageVariants); a tab switch is
 * instant, as on iOS. The routes hold the old page until the new one has its data, and the gate draws none before that,
 * so the page that arrives is whole.
 */
function AnimatedOutlet() {
  const outlet = useOutlet()
  const { key, handle } = usePageInfo()
  const [prev, setPrev] = useState({ key, tab: handle?.tab, depth: handle?.depth ?? 0, dir: 'tab' as Direction })
  let dir = prev.dir
  if (prev.key !== key) {
    const depth = handle?.depth ?? 0
    dir = handle?.tab && handle.tab === prev.tab ? (depth > prev.depth ? 'push' : depth < prev.depth ? 'pop' : 'tab') : 'tab'
    setPrev({ key, tab: handle?.tab, depth, dir })
  }
  return (
    <DirectionContext.Provider value={dir}>
      {/* The wrapper only starts the page's variants (its <main> slides); it animates nothing itself, so a page's fixed nav bar keeps the viewport as its containing block. */}
      <motion.div key={key} custom={dir} className="min-w-0" initial="enter" animate="center">
        {outlet}
      </motion.div>
    </DirectionContext.Provider>
  )
}

function OfflineBanner({ offline }: { offline: boolean }) {
  const { t } = useTranslation()
  return (
    <AnimatePresence>
      {offline && (
        <motion.div
          role="status"
          initial={{ y: -16, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          exit={{ y: -16, opacity: 0 }}
          transition={fade.fast}
          className="fixed inset-x-0 top-[calc(44px+env(safe-area-inset-top))] z-20 gutter-x pt-2 lg:start-[var(--sidebar-w)]"
        >
          <div className="mx-auto flex max-w-[720px] items-start gap-3 rounded-lg bg-surface-2 p-3.5 shadow-[var(--shadow-toast)] ring-[0.5px] ring-separator">
            <CloudOff aria-hidden className="mt-0.5 size-5 shrink-0 text-warning" />
            <div className="min-w-0 flex-1">
              <p className="type-headline">{t('offline.title')}</p>
              <p className="type-subheadline text-label-2">{t('offline.text')}</p>
            </div>
            <Button variant="plain" size="sm" onClick={connectivity.retryNow}>
              {t('offline.retry')}
            </Button>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}

/** AdminOnly keeps the superadmin's pages from everyone else (the API refuses them too). */
export function AdminOnly({ children }: { children: ReactNode }) {
  const { t } = useTranslation()
  const me = useMe().data
  if (me && !me.person.superadmin) {
    return (
      <Page title={t('noaccess.title')} largeTitle={false}>
        <ErrorState
          title={t('noaccess.title')}
          text={t('noaccess.text')}
          action={
            <ButtonLink to="/connect" variant="tinted" size="lg">
              {t('common.home')}
            </ButtonLink>
          }
        />
      </Page>
    )
  }
  return children
}
