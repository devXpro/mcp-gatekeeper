import { focusManager, hashKey, useQueryClient, type Query, type QueryClient, type QueryKey } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, useReducer, useState, useSyncExternalStore, type ComponentType, type ReactNode } from 'react'
import { useLocation, useParams, type LoaderFunctionArgs, type RouteObject } from 'react-router'
import { currentLang, useLang } from '../../i18n'
import { connectivity } from '../../lib/api'
import { useSkeleton } from '../../lib/hooks'
import { MissingCode } from '../../lib/reload'
import { meQuery } from '../../lib/queries'
import { cached, hold, isWhole, limited, matching, namedBy, nothing, opened, refresh, settle, stale, type Given, type Named, type Read, type Reads } from '../../lib/screen'
import type { PageHandle } from './AppShell'
import { PageBars } from './bars'
import { DirectionContext } from './direction'
import { RouteError } from './RouteError'

// The gate: every page is mounted by it, and only once everything the page names (PageHandle.reads) is known, so a page
// cannot be drawn in parts: until then its placeholder stands in its place. A page that is drawn stays. The gate also
// reads it again (when it opens with old answers, when the window is back in front or the server answers again, on a
// read's own beat), and every such refresh is one change (lib/screen.ts).

/** LazyPage is what a route's `lazy` brings: the page, and its placeholder when that comes with the page's code. */
export interface LazyPage {
  Component: ComponentType
  Skeleton?: ComponentType
}

/** ScreenRoute is a route with a page: its handle says what the page draws from. Its `lazy` may be a LazyPage's. */
export type ScreenRoute = RouteObject & { handle: PageHandle }

/** FrameReads is what the frame around a page draws from: a page inside it is refreshed together with it. */
export const FrameReads = createContext<Reads>(nothing)

/** UnnamedRead is told of a query that a drawn page starts without having named it: a part that would come in on its own. */
export type UnnamedRead = (page: string, key: QueryKey) => void
export const UnnamedReads = createContext<UnnamedRead | undefined>(undefined)

type RefreshFn = (key?: QueryKey, given?: readonly Given[]) => Promise<void>
const RefreshContext = createContext<RefreshFn | null>(null)

/**
 * useRefresh reads the screen again after something the person did: what is under `key` (default: all of it), in one
 * change, which is drawn when the promise ends. `given` is what the write itself brought back: a part of that change, and
 * not asked for. What other screens hold under the key is read again when they open.
 */
export function useRefresh(): RefreshFn {
  const qc = useQueryClient()
  const gate = useContext(RefreshContext)
  // A screen used on its own, without a gate, asks the query client.
  return useMemo(() => {
    if (gate) return gate
    return (queryKey, given = []) => {
      for (const [read, data] of given) qc.setQueryData(read.queryKey, data)
      return qc.invalidateQueries({ queryKey, predicate: (q) => !given.some(([read]) => hashKey(read.queryKey) === q.queryHash) })
    }
  }, [gate, qc])
}

/** How often the gate looks for reads with a beat of their own (Read.every). */
const TICK_MS = 1_000

/** Screen is the gate around one page. */
export function Screen({ handle, children }: { handle: PageHandle; children: ReactNode }) {
  const qc = useQueryClient()
  const lang = useLang()
  const params = useParams()
  const { search } = useLocation()
  const frame = useContext(FrameReads)
  const onUnnamed = useContext(UnnamedReads)
  const reads = useCallback<Named>(
    (get) => {
      const at = { params, search: new URLSearchParams(search), lang }
      return [...namedBy(frame, at)(get), ...namedBy(handle.reads, at)(get)]
    },
    [params, search, lang, frame, handle],
  )
  const [drawn, setDrawn] = useState(false)
  const whole = useSyncExternalStore(
    useCallback((changed) => qc.getQueryCache().subscribe(changed), [qc]),
    () => isWhole(qc, reads),
  )
  const missing = !whole && !drawn
  // The route's loader has held the old screen already, so the placeholder shows at once.
  const bars = useSkeleton(missing, 0)
  const show = drawn || (!missing && !bars)
  if (show && !drawn) setDrawn(true)

  // What was waited for long enough is no news to the cache: the screen looks again itself.
  const [, look] = useReducer((n: number) => n + 1, 0)
  useEffect(() => {
    if (missing) void settle(qc, reads).then(look)
  }, [missing, qc, reads])

  useEffect(() => {
    if (!show) return
    opened(qc, reads)
    // One refresh at a time; what asks for another one meanwhile gets it after that.
    let left = false
    let turn = Promise.resolve()
    const again = (pick?: (r: Read) => boolean) => {
      turn = turn.then(() => (left ? undefined : refresh(qc, reads, { pick })))
      return turn
    }
    // The server is back: all of it, once. One address that fails while the others answer looks like an outage each time.
    let all = false
    const back = async () => {
      if (all) return
      all = true
      await again(() => true)
      all = false
    }
    // When a read was last asked on its beat: one that failed waits for the next one.
    const asked = new Map<string, number>()
    const due = (r: Read) => {
      const s = qc.getQueryState(r.queryKey)
      // «Too many tries» is over after the time the server named.
      const pause = limited(s?.error)
      const ms = pause ?? r.every?.(s?.data)
      const since = (pause ? s?.errorUpdatedAt : s?.dataUpdatedAt) ?? 0
      return !!ms && Date.now() - Math.max(since, asked.get(hashKey(r.queryKey)) ?? 0) >= ms
    }
    const beat = () => {
      if (document.visibilityState !== 'visible' || !reads(cached(qc)).some(due)) return
      void again((r) => due(r) && !!asked.set(hashKey(r.queryKey), Date.now()))
    }
    void again()
    const tick = setInterval(beat, TICK_MS)
    // Who is signed in may have changed in another tab.
    const offFocus = focusManager.subscribe((focused) => void (focused && again((r) => r.queryKey[0] === meQuery.queryKey[0] || stale(qc, r))))
    const offBack = connectivity.onBack(() => void back())
    return () => {
      left = true
      clearInterval(tick)
      offFocus()
      offBack()
    }
  }, [show, qc, reads])

  useEffect(() => {
    if (!show || !onUnnamed) return
    const look = (q: Query) => {
      // A decoration that is late is named all the same.
      if (reads(cached(qc)).some((r) => hashKey(r.queryKey) === q.queryHash)) return
      if (q.state.data === undefined && q.state.status === 'pending' && q.isActive() && !q.meta?.later) onUnnamed(handle.page, q.queryKey)
    }
    const cache = qc.getQueryCache()
    // The page is mounted before this runs: what it started already, and what it starts from now on.
    cache.getAll().forEach(look)
    return cache.subscribe(({ type, query }) => {
      if (type === 'observerAdded') look(query)
    })
  }, [show, onUnnamed, qc, handle, reads])

  const own = useCallback<RefreshFn>(
    async (key = [], given = []) => {
      const named = new Set([...reads(cached(qc)).filter((r) => !r.live), ...given.map(([r]) => r)].map((r) => hashKey(r.queryKey)))
      // What is not the screen's own list (live numbers, a query that keeps its place) is read again in place.
      const rest = qc.invalidateQueries({ queryKey: key, predicate: (q) => !named.has(q.queryHash) })
      await refresh(qc, reads, { pick: matching(key), own: true, given })
      await rest
    },
    [qc, reads],
  )
  // A page that takes the place of its placeholder is there at once: the placeholder has slid in already.
  const [barred, setBarred] = useState(bars)
  if (bars && !barred) setBarred(true)
  const dir = useContext(DirectionContext)
  const Bars = handle.Skeleton ?? PageBars
  return (
    <RefreshContext.Provider value={own}>
      {show ? <DirectionContext.Provider value={barred ? 'tab' : dir}>{children}</DirectionContext.Provider> : bars ? <Bars /> : null}
    </RefreshContext.Provider>
  )
}

/** gate puts a page behind the gate; another address is another screen. */
function gate(Page: ComponentType, handle: PageHandle): ComponentType {
  return function Gated() {
    const { pathname, hash } = useLocation()
    return (
      <Screen key={handle.byHash ? pathname + hash : pathname} handle={handle}>
        <Page />
      </Screen>
    )
  }
}

/**
 * screenRoute makes a page's route: the page behind the gate, and with a query client a loader that keeps the old screen
 * until the new one can be drawn (at most HOLD_MS). The route's own loader runs after that, with the answers in the cache.
 */
export function screenRoute({ Component, element, lazy, loader, ...route }: ScreenRoute, qc?: QueryClient, fallback?: ComponentType): RouteObject {
  const { handle } = route
  const Page = Component ?? (() => element)
  return {
    errorElement: <RouteError />,
    ...route,
    ...(typeof lazy === 'function'
      ? {
          lazy: async () => {
            const { Component, Skeleton } = (await lazy().catch((cause: unknown) => {
              throw new MissingCode('the code of a page is missing', { cause })
            })) as LazyPage
            // The frame's placeholder looks for it in the route's handle too.
            handle.Skeleton ??= Skeleton
            return { Component: gate(Component, handle) }
          },
        }
      : { Component: gate(Page, handle) }),
    ...(qc && {
      HydrateFallback: fallback,
      loader: async (args: LoaderFunctionArgs) => {
        await hold(qc, namedBy(handle.reads, { params: args.params, search: new URL(args.request.url).searchParams, lang: currentLang() }))
        return typeof loader === 'function' ? ((await loader(args)) as unknown) : null
      },
    }),
  } as RouteObject
}
