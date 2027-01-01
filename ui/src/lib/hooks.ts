import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { connectivity } from './api'

/** useMediaQuery follows a CSS media query. */
export function useMediaQuery(query: string) {
  return useSyncExternalStore(
    (onChange) => {
      const m = window.matchMedia(query)
      m.addEventListener('change', onChange)
      return () => m.removeEventListener('change', onChange)
    },
    () => window.matchMedia(query).matches,
    () => false,
  )
}

/** useIsPhone is true below 768 px: bottom drawers instead of dialogs. */
export function useIsPhone() {
  return !useMediaQuery('(min-width: 768px)')
}

/** useIsDesktop is true from 1024 px: the sidebar shell. */
export function useIsDesktop() {
  return useMediaQuery('(min-width: 1024px)')
}

/** useNow re-renders every interval and returns the current time, for relative times and timers. */
export function useNow(intervalMs = 30_000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])
  return now
}

/** useOnBack reads again by itself what the lost network took, once the server answers (or when it does already). */
export function useOnBack(lost: boolean, retry: () => unknown) {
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

/** SKELETON_DELAY_MS: no placeholder for an answer faster than this. SKELETON_MIN_MS: once shown, a placeholder stays this long. */
export const SKELETON_DELAY_MS = 150
export const SKELETON_MIN_MS = 300

/**
 * useSkeleton is the one placeholder policy of every screen: true once `pending` has lasted `delay` ms (at once with
 * `delay` 0, when the old screen was held already), and then true for at least `min` ms, also when the
 * answer comes sooner, so a placeholder never flashes. While it is true the screen draws its skeleton, not its content:
 * `showSkeleton ? <Skeleton /> : data ? <Content /> : null`.
 */
export function useSkeleton(pending: boolean, delay = SKELETON_DELAY_MS, min = SKELETON_MIN_MS) {
  // With no delay the first frame already has the skeleton.
  const [shown, setShown] = useState(() => pending && delay <= 0)
  const since = useRef(0)
  useEffect(() => {
    // A skeleton shown from the first frame counts from its first commit.
    if (shown && since.current === 0) since.current = performance.now()
    if (pending && !shown) {
      const id = setTimeout(() => {
        since.current = performance.now()
        setShown(true)
      }, delay)
      return () => clearTimeout(id)
    }
    if (pending || !shown) return
    const id = setTimeout(() => setShown(false), Math.max(0, min - (performance.now() - since.current)))
    return () => clearTimeout(id)
  }, [pending, shown, delay, min])
  return shown
}

/** useSticky keeps the last defined value, so a closing sheet still shows its content while it animates out. */
export function useSticky<T>(value: T | undefined | null): T | undefined {
  const [last, setLast] = useState<T | undefined>(value ?? undefined)
  if (value !== undefined && value !== null && value !== last) setLast(value)
  return value ?? last
}

/**
 * useOpening opens a sheet once what it draws is there: until then the screen stays as it is, and after
 * SKELETON_DELAY_MS the pressed control may spin (`waiting`: what was given for it). Another press takes over, and a
 * screen that is left opens nothing later.
 */
export function useOpening<K>() {
  const [waiting, setWaiting] = useState<K>()
  const turn = useRef(0)
  useEffect(
    () => () => {
      turn.current++
    },
    [],
  )
  const open = useCallback(async <T>(control: K, ready: Promise<T>, then: (answer: T) => void) => {
    const mine = ++turn.current
    setWaiting(undefined)
    const spin = setTimeout(() => {
      if (turn.current === mine) setWaiting(() => control)
    }, SKELETON_DELAY_MS)
    try {
      const answer = await ready
      if (turn.current === mine) then(answer)
    } finally {
      clearTimeout(spin)
      if (turn.current === mine) setWaiting(undefined)
    }
  }, [])
  return { waiting, open }
}
