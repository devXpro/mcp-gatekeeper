// Screen = one frame: a person sees the old screen or the new one, whole. A route names what its screen draws from
// (PageHandle.reads), and everything else follows from that one list:
// - hold(): the route's loader keeps the old screen until all of it is known, at most HOLD_MS;
// - the gate (features/shell/Screen.tsx) then draws the screen, or its placeholder while something is missing;
// - refresh() reads it again and changes the screen once, with all the answers together;
// - screensOf() reads a screen ahead by its address (a press, a tab of the bar, the page after a sign-in).
// "There is none of it" (a 404, a feature that is off) is an answer like any other: optional(). What only explains or
// decorates is waited for a short time (extra()); it is written in when it comes, as one change.

import { hashKey, notifyManager, partialMatchKey, replaceEqualDeep, type Query, type QueryClient, type QueryKey } from '@tanstack/react-query'
import { MotionGlobalConfig } from 'motion/react'
import { matchRoutes, type Params, type RouteObject } from 'react-router'
import { currentLang } from '../i18n'
import { ApiError, isApiError } from './api'

/** Read is one answer of the server, named once: a query's options, and how a screen treats it. */
export interface Read<T = unknown> {
  queryKey: QueryKey
  queryFn(c: { client: QueryClient }): Promise<T>
  /** how long the answer is taken as it is; default FRESH_MS */
  staleTime?: number
  /** read again this often (ms) while the screen shows it; false: not now */
  every?(data: T | undefined): number | false
  /** live numbers: their own hook reads them again in place, a refresh of the screen leaves them alone */
  live?: boolean
  /** how long (ms) a screen waits for it before it is drawn without it: see extra() */
  wait?: number
}

/** ReadContext is what a screen's list may depend on. */
export interface ReadContext {
  params: Params
  search: URLSearchParams
  lang: string
  /** the answer of another read; undefined while it is on its way, or refused */
  get<T>(read: Read<T>): T | undefined
}

/** Reads names everything a screen draws and everything that decides whether something of it is drawn. */
export type Reads = (c: ReadContext) => Read[]

export const nothing: Reads = () => []

/** FRESH_MS: how long an answer is taken as it is, when its read does not say. */
export const FRESH_MS = 10_000
/** HOLD_MS: the longest the old screen stays after a tap; then the new one opens with its placeholder. */
export const HOLD_MS = 300
/** EXTRA_MS: the longest a screen waits for an answer that only explains or decorates. */
export const EXTRA_MS = 2_500
/** ROUND_MS: an answer that takes longer has failed for this refresh, so it does not hold up the others. */
export const ROUND_MS = 10_000
/** READY_MS: the longest the sign-in page waits for the page behind it; then that one opens with its placeholder. */
export const READY_MS = 4_000
/** BLANK_MS: the longest the app's start is blank. */
export const BLANK_MS = 1_000
/** A read that failed this recently is not repeated behind the person's back: the screen shows the error and its Retry. */
const RECENT_MS = 5_000

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

/** later marks a query a screen does not wait for (it keeps the place of its answer): the gate's guard lets it be. */
export const later = { meta: { later: true } } as const

/**
 * extra marks a read that only explains or decorates (an icon, a dot, why a service is down): a screen waits for it
 * `wait` ms at most (0: not at all) and is drawn without it then. It is written in when it comes, as one change.
 */
export const extra = <T>(read: Read<T>, wait = EXTRA_MS): Read<T> => ({ ...read, wait })

/** needed is a read that is extra elsewhere, on the page that is about it: nothing is drawn without it. */
export const needed = <T>(read: Read<T>): Read<T> => ({ ...read, wait: undefined })

/**
 * optional is an extra the server may not have: null is "there is none", which only a 404 says (the server has no such
 * route). An answer that is late is undefined.
 */
export function optional<T>(read: Read<T>): Read<T | null> {
  const { every, ...rest } = read
  return extra<T | null>({
    ...rest,
    ...(every && { every: (data: T | null | undefined) => every(data ?? undefined) }),
    queryFn: (c) =>
      read.queryFn(c).catch((err: unknown) => {
        if (isApiError(err) && err.status === 404) return null
        throw err
      }),
  })
}

type Get = ReadContext['get']
/** Named is a screen's list at its place: what it names, given the answers so far. */
export type Named = (get: Get) => Read[]

const known = (qc: QueryClient, r: Read) => {
  const s = qc.getQueryState(r.queryKey)
  return !!s && (s.data !== undefined || s.status === 'error')
}
/** cached is ReadContext.get over what the screens show. */
export const cached =
  (qc: QueryClient): Get =>
  (r) =>
    qc.getQueryData(r.queryKey)

/** When an answer that is on its way was asked for. */
const askedAt = new WeakMap<Query, number>()
/** What a screen was drawn without: it fades in. */
const drawnWithout = new WeakSet<Query>()
/** left is how long (ms) a screen still waits for an answer. */
function left(qc: QueryClient, r: Read) {
  if (r.wait === undefined) return Infinity
  const query = qc.getQueryCache().get(hashKey(r.queryKey)) as Query | undefined
  return Math.max(0, ((query && askedAt.get(query)) ?? Date.now()) + r.wait - Date.now())
}

/** isWhole: everything a screen names is known, or was waited for long enough, so it can be drawn. */
export const isWhole = (qc: QueryClient, reads: Named) => reads(cached(qc)).every((r) => known(qc, r) || left(qc, r) === 0)

/** each asks for the reads that `pick` takes, and for those that an answer names; every one once. */
async function each(reads: () => Read[], pick: (r: Read) => boolean, ask: (r: Read) => Promise<unknown>) {
  const asked = new Set<string>()
  const visit = async (): Promise<void> => {
    const next: Read[] = []
    // What only decorates the frame may be what the page is about: then it is waited for as the page says.
    for (const r of reads().sort((a, b) => (b.wait ?? Infinity) - (a.wait ?? Infinity) || 0)) {
      const key = hashKey(r.queryKey)
      if (asked.has(key) || !pick(r)) continue
      asked.add(key)
      next.push(r)
    }
    await Promise.all(next.map((r) => ask(r).then(visit)))
  }
  await visit()
}

/** ask brings an answer that is missing, and ends when it is here or was waited for long enough. */
function ask(qc: QueryClient, r: Read): Promise<unknown> {
  const query = qc.getQueryCache().build(qc, qc.defaultQueryOptions(r)) as Query
  if (query.state.fetchStatus !== 'fetching' || !askedAt.has(query)) askedAt.set(query, Date.now())
  if (r.wait === undefined) return qc.fetchQuery(r).catch(() => undefined)
  const queryFn: Read['queryFn'] = async (c) => {
    const answer = await r.queryFn(c)
    if (drawnWithout.delete(query)) await new Promise<void>((go) => dissolve(go))
    return answer
  }
  return Promise.race([qc.fetchQuery({ ...r, queryFn }).catch(() => undefined), sleep(left(qc, r))])
}

/** limited is how long (ms) a read that was refused with «too many tries» is left alone: as long as the server said. */
export const limited = (error: unknown) => (isApiError(error, 'rate_limited') ? (error.retryAfter ?? 60) * 1000 : undefined)

/** settle ends when everything named is known or was waited for long enough; what is missing is asked for, all at once. It never throws. */
export function settle(qc: QueryClient, reads: Named) {
  const missing = (r: Read) => {
    const s = qc.getQueryState(r.queryKey)
    return s?.data === undefined && !(s?.status === 'error' && Date.now() - s.errorUpdatedAt < (limited(s.error) ?? RECENT_MS))
  }
  return each(() => reads(cached(qc)), missing, (r) => ask(qc, r))
}

let blankUntil = Infinity
/** started: the app's code is here and nothing is drawn yet; BLANK_MS from now something is. */
export const started = () => {
  openedAt = -Infinity
  blankUntil = Date.now() + BLANK_MS
}
/** patience is how long a loader may keep what is on screen: `ms`, or at the start what is left of BLANK_MS. */
const patience = (ms: number) => (openedAt > -Infinity ? ms : Math.min(ms, Math.max(0, blankUntil - Date.now())))

/** within waits for `work`, for `ms` at most (at the start: no longer than the app may be blank). */
export const within = <T>(ms: number, work: Promise<T>): Promise<T | undefined> => Promise.race([work, sleep(patience(ms)).then(() => undefined)])

/** hold is settle for at most HOLD_MS: what a tap waits for. */
export const hold = (qc: QueryClient, reads: Named) => within(HOLD_MS, settle(qc, reads))

export interface Refresh {
  /** which reads are asked again; default: those that are no longer fresh */
  pick?: (r: Read) => boolean
  /** the person did it here: the change is made at once, without the fade */
  own?: boolean
  /** answers that are here already (what a write brought back): they are part of the change, and not asked for */
  given?: readonly Given[]
}

export type Given = readonly [read: Read, data: unknown]

/** stale: an answer is no longer taken as it is. A refusal ages like an answer: what just failed is not asked again behind the error that says so. */
export function stale(qc: QueryClient, r: Read) {
  const s = qc.getQueryState(r.queryKey)
  const pause = limited(s?.error)
  if (s && pause) return Date.now() - s.errorUpdatedAt >= pause
  const since = s?.data === undefined ? s?.errorUpdatedAt : s.isInvalidated ? 0 : s.dataUpdatedAt
  return Date.now() - (since ?? 0) >= (r.staleTime ?? FRESH_MS)
}

/** Answer is what the server said to one read of a refresh. */
interface Answer {
  query: Query
  asked: number
  data?: unknown
  error?: Error
}

/**
 * write puts answers on the screen in one change. An answer asked for before the person changed the same thing here is
 * dropped, and so is one of a person who signed out meanwhile (signing out clears the cache: the query it was for is gone).
 */
function write(qc: QueryClient, answers: Answer[], own?: boolean) {
  const news = answers.filter(({ query, asked }) => qc.getQueryCache().get(query.queryHash) === query && query.state.dataUpdatedAt <= asked)
  const put = () =>
    notifyManager.batch(() => {
      for (const { query, data, error } of news) {
        if (error) query.setState({ status: 'error', error, errorUpdatedAt: Date.now() })
        else qc.setQueryData(query.queryKey, data)
      }
    })
  const changes = news.some(({ query: { state: s }, data, error }) => (error ? s.status !== 'error' : s.status === 'error' || replaceEqualDeep(s.data, data) !== s.data))
  if (own || !changes) put()
  else dissolve(put)
}

/**
 * refresh reads a screen again and changes it once: the answers wait for each other and are written together. A failure of
 * the network, or an answer that takes longer than ROUND_MS, changes nothing of what is shown; where there was no answer
 * before, the screen says so. What only explains or decorates is waited for EXTRA_MS, and is a change of its own after that.
 */
export async function refresh(qc: QueryClient, reads: Named, { pick = (r) => stale(qc, r), own, given = [] }: Refresh = {}) {
  const cache = qc.getQueryCache()
  const draft = new Map<string, Answer>()
  for (const [read, data] of given) draft.set(hashKey(read.queryKey), { query: cache.build(qc, qc.defaultQueryOptions(read)) as Query, asked: Infinity, data })
  const get = (<T,>(r: Read<T>) => {
    const d = draft.get(hashKey(r.queryKey))
    return d && !d.error ? d.data : qc.getQueryData(r.queryKey)
  }) as Get
  await each(
    () => reads(get),
    (r) => !draft.has(hashKey(r.queryKey)) && (!known(qc, r) || (!r.live && pick(r))),
    async (r) => {
      // Nothing of it is drawn yet: its answer may be known at once.
      const query = cache.get(hashKey(r.queryKey)) as Query | undefined
      if (!query || !known(qc, r)) return Promise.race([ask(qc, r), sleep(ROUND_MS)])
      const asked = Date.now()
      const answer = r.queryFn({ client: qc }).then(
        (data): Answer => ({ query, asked, data }),
        (error: Error): Answer | undefined => (isApiError(error) || query.state.data === undefined ? { query, asked, error } : undefined),
      )
      const isLate = Symbol()
      // Where only a refusal stands, it is waited for as if it was asked for the first time.
      const limit = r.wait === undefined ? ROUND_MS : query.state.data === undefined ? r.wait : EXTRA_MS
      const got = await Promise.race([answer, sleep(limit).then(() => isLate)])
      if (got === isLate) {
        // The old refusal is no answer to this question.
        if (r.wait === undefined && query.state.data === undefined) draft.set(query.queryHash, { query, asked, error: new ApiError(408, 'timeout', '') })
        else if (r.wait !== undefined) void answer.then((a) => a && write(qc, [a]))
      } else if (got) draft.set(query.queryHash, got as Answer)
    },
  )
  write(qc, [...draft.values()], own)
  // The screens are told in the next turn (notifyManager): whoever waits for this goes on with the new screen drawn.
  await sleep(0)
}

// ---------------------------------------------------------------- how newer data looks

let scrolledAt = -Infinity
let openedAt = -Infinity
if (typeof window !== 'undefined') window.addEventListener('scroll', () => (scrolledAt = performance.now()), { passive: true, capture: true })

/** opened: a screen was just drawn (it may still slide in), without what it did not wait for. */
export const opened = (qc: QueryClient, reads: Named) => {
  openedAt = performance.now()
  for (const r of reads(cached(qc))) if (!known(qc, r)) drawnWithout.add(qc.getQueryCache().build(qc, qc.defaultQueryOptions(r)) as Query)
}

/** Nothing is drawn yet; typing, scrolling, a sheet over the page, a page that still slides in: the change is then made plainly. */
function busy() {
  const now = performance.now()
  const el = document.activeElement
  const typing = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || (el instanceof HTMLElement && el.isContentEditable)
  return openedAt === -Infinity || typing || now - scrolledAt < 300 || now - openedAt < 450 || !!document.querySelector('dialog[open]')
}

/**
 * dissolve makes a change that came by itself as one picture: the old one fades into the new one (styles/index.css), and
 * nothing of the page moves on its own way there. Without view transitions, or with reduced motion, it is a plain change.
 */
export function dissolve(write: () => void) {
  const plain = typeof document.startViewTransition !== 'function' || document.visibilityState !== 'visible' || window.matchMedia('(prefers-reduced-motion: reduce)').matches || busy()
  MotionGlobalConfig.skipAnimations = true
  const end = () => setTimeout(() => (MotionGlobalConfig.skipAnimations = false), 50)
  if (plain) {
    write()
    end()
    return
  }
  const t = document.startViewTransition(async () => {
    write()
    // An answer of a query is told in the next turn, and drawn in the one after it.
    await sleep(0)
    await sleep(0)
  })
  // A transition the browser skips (another one began, the tab went away) is no failure: the change was made.
  t.ready.catch(() => undefined)
  t.finished.catch(() => undefined).finally(end)
}

// ---------------------------------------------------------------- by address

/** The `handle` of a route, as far as this file knows it. */
interface Screened {
  reads?: Reads
}

export interface Screens {
  /** reads the screen at a path ahead, its code and its data; with `code` only the code */
  warm: (to: string, code?: boolean) => void
  /** ends when the screen at a path can be drawn whole, or what is missing cannot be had */
  ready: (to: string) => Promise<void>
}

/** namedBy is the list of a screen for a place: what `reads` names there. */
export const namedBy =
  (reads: Reads | undefined, at: Omit<ReadContext, 'get'>): Named =>
  (get) =>
    reads?.({ ...at, get }) ?? []

/** screensOf finds a screen by its address in the routes: what it names, and its code. */
export function screensOf(routes: RouteObject[], qc: QueryClient): Screens {
  const at = (to: string) => {
    const url = new URL(to, 'http://x')
    return (matchRoutes(routes, url.pathname) ?? []).map(({ route, params }) => ({
      code: typeof route.lazy === 'function' ? route.lazy : undefined,
      reads: namedBy((route.handle as Screened | undefined)?.reads, { params, search: url.searchParams, lang: currentLang() }),
    }))
  }
  const ready = async (to: string) => {
    await Promise.allSettled(at(to).flatMap((s) => [s.code?.(), settle(qc, s.reads)]))
  }
  return {
    ready,
    warm: (to, code) => {
      if (code) for (const s of at(to)) void s.code?.().catch(() => undefined)
      else void ready(to)
    },
  }
}

/** matching picks the reads under a key, as a query filter does. */
export const matching = (key: QueryKey) => (r: Read) => partialMatchKey(r.queryKey, key)
