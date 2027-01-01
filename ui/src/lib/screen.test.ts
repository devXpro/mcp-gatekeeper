import { QueryObserver } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from './api'
import { makeQueryClient } from './queries'
import { extra, EXTRA_MS, hold, isWhole, needed, optional, refresh, ROUND_MS, screensOf, settle, type Named, type Read } from './screen'

/** answer is a read whose answers the test gives, one call after the other. */
function answer<T>(key: string, over: Partial<Read<T>> = {}) {
  const calls: { ok: (v: T) => void; fail: (e: unknown) => void }[] = []
  const read: Read<T> = { queryKey: [key], queryFn: () => new Promise<T>((ok, fail) => calls.push({ ok, fail })), ...over }
  return { read, calls }
}
const turn = () => new Promise((r) => setTimeout(r, 0))
const missing = () => new ApiError(404, 'not_found', '')

describe('settle', () => {
  it('asks for everything at once, and then for what an answer names', async () => {
    const qc = makeQueryClient()
    const a = answer<string[]>('a')
    const b = answer<number>('b')
    const c = answer<number>('c')
    const reads: Named = (get) => [a.read, b.read, ...(get(a.read)?.includes('c') ? [c.read] : [])]
    const done = vi.fn()
    void settle(qc, reads).then(done)
    await turn()
    expect([a.calls.length, b.calls.length, c.calls.length]).toEqual([1, 1, 0])
    a.calls[0].ok(['c'])
    await turn()
    // What `a` named does not wait for `b`.
    expect(c.calls).toHaveLength(1)
    c.calls[0].ok(1)
    await turn()
    expect(isWhole(qc, reads)).toBe(false)
    b.calls[0].fail(new ApiError(500, 'internal', ''))
    await turn()
    expect(done).toHaveBeenCalled()
    // A refusal is known as well: the page says so.
    expect(isWhole(qc, reads)).toBe(true)
  })

  it('is over at once for what is known, and does not repeat what just failed', async () => {
    const qc = makeQueryClient()
    const a = answer('a')
    const b = answer('b')
    qc.setQueryData(['a'], 1)
    void settle(qc, () => [b.read])
    await turn()
    b.calls[0].fail(new ApiError(500, 'internal', ''))
    await turn()
    await settle(qc, () => [a.read, b.read])
    expect([a.calls.length, b.calls.length]).toEqual([0, 1])
  })

  it('a tap waits for 300 ms at most', async () => {
    vi.useFakeTimers()
    try {
      const done = vi.fn()
      void hold(makeQueryClient(), () => [answer('a').read]).then(done)
      await vi.advanceTimersByTimeAsync(299)
      expect(done).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(1)
      expect(done).toHaveBeenCalled()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('optional', () => {
  it('"there is none" is an answer, a failure is not', async () => {
    const qc = makeQueryClient()
    const a = answer('a')
    const b = answer('b')
    void settle(qc, () => [optional(a.read), optional(b.read)])
    await turn()
    a.calls[0].fail(missing())
    b.calls[0].fail(new ApiError(500, 'internal', ''))
    await turn()
    expect(qc.getQueryData(['a'])).toBeNull()
    expect(qc.getQueryState(['b'])?.status).toBe('error')
  })

  it('a late answer is not "there is none": it is not known, and is written in when it comes', async () => {
    vi.useFakeTimers()
    try {
      const qc = makeQueryClient()
      const a = answer<string>('a')
      const done = vi.fn()
      void settle(qc, () => [optional(a.read)]).then(done)
      await vi.advanceTimersByTimeAsync(EXTRA_MS)
      expect(done).toHaveBeenCalled()
      expect(qc.getQueryData(['a'])).toBeUndefined()
      await vi.advanceTimersByTimeAsync(EXTRA_MS * 2)
      a.calls[0].ok('late')
      await vi.advanceTimersByTimeAsync(1)
      expect(qc.getQueryData(['a'])).toBe('late')
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('extra', () => {
  const clock = async (check: () => Promise<void>) => {
    vi.useFakeTimers()
    try {
      await check()
    } finally {
      vi.useRealTimers()
    }
  }

  it('a screen waits for it for a short time, and is whole without it then; what comes later is written in', () =>
    clock(async () => {
      const qc = makeQueryClient()
      const a = answer<string>('a')
      const dot = answer<string>('dot')
      const reads: Named = () => [extra(dot.read), a.read]
      const done = vi.fn()
      void settle(qc, reads).then(done)
      await vi.advanceTimersByTimeAsync(1)
      a.calls[0].ok('a')
      await vi.advanceTimersByTimeAsync(EXTRA_MS - 10)
      expect(isWhole(qc, reads)).toBe(false)
      expect(done).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(10)
      expect(isWhole(qc, reads)).toBe(true)
      expect(done).toHaveBeenCalled()
      // Another screen does not wait for the same answer once more.
      const second = vi.fn()
      void settle(qc, reads).then(second)
      await vi.advanceTimersByTimeAsync(1)
      expect(second).toHaveBeenCalled()
      expect(qc.getQueryData(['dot'])).toBeUndefined()
      dot.calls[0].ok('red')
      await vi.advanceTimersByTimeAsync(1)
      expect(qc.getQueryData(['dot'])).toBe('red')
      expect(dot.calls).toHaveLength(1)
    }))

  it('with no wait it is asked for together with the rest, and nothing waits', async () => {
    const qc = makeQueryClient()
    const dot = answer<string>('dot')
    await settle(qc, () => [extra(dot.read, 0)])
    expect(dot.calls).toHaveLength(1)
    expect(isWhole(qc, () => [extra(dot.read, 0)])).toBe(true)
    // The page that is about it waits.
    expect(isWhole(qc, () => [extra(dot.read, 0), needed(extra(dot.read))])).toBe(false)
  })

  it('a refresh goes on without one that hangs, and writes it in later', () =>
    clock(async () => {
      const qc = makeQueryClient()
      const a = answer<string>('a')
      const dot = answer<string>('dot')
      for (const k of ['a', 'dot']) qc.setQueryData([k], 'old')
      void refresh(qc, () => [extra(dot.read), a.read], { pick: () => true })
      a.calls[0].ok('new')
      await vi.advanceTimersByTimeAsync(EXTRA_MS + 1)
      expect([qc.getQueryData(['a']), qc.getQueryData(['dot'])]).toEqual(['new', 'old'])
      dot.calls[0].ok('new')
      await vi.advanceTimersByTimeAsync(1)
      expect(qc.getQueryData(['dot'])).toBe('new')
    }))
})

describe('refresh', () => {
  const qc = makeQueryClient()
  const a = answer<unknown>('a')
  const b = answer<unknown>('b')
  const all = { pick: () => true }
  let seen: string[] = []
  let stop: (() => void)[] = []
  beforeEach(() => {
    qc.clear()
    a.calls.length = b.calls.length = 0
    qc.setQueryData(['a'], { n: 1 })
    qc.setQueryData(['b'], { n: 1 })
    seen = []
    stop = ['a', 'b'].map((k) => new QueryObserver(qc, { queryKey: [k], enabled: false }).subscribe((r) => seen.push(`${k}${JSON.stringify(r.data)}`)))
  })
  afterEach(() => stop.forEach((f) => f()))

  it('changes nothing until every answer is here, and then everything together', async () => {
    void refresh(qc, () => [a.read, b.read], all)
    await turn()
    a.calls[0].ok({ n: 2 })
    await turn()
    expect(qc.getQueryData(['a'])).toEqual({ n: 1 })
    b.calls[0].ok({ n: 2 })
    await turn()
    expect([qc.getQueryData(['a']), qc.getQueryData(['b'])]).toEqual([{ n: 2 }, { n: 2 }])
  })

  it('keeps the objects of answers that say the same, so nothing is drawn again', async () => {
    const held = qc.getQueryData(['a'])
    const done = refresh(qc, () => [a.read], all)
    await turn()
    a.calls[0].ok({ n: 1 })
    await done
    expect(qc.getQueryData(['a'])).toBe(held)
  })

  it('an answer asked for before the person changed the same thing is dropped', async () => {
    const done = refresh(qc, () => [a.read], all)
    await turn()
    await new Promise((r) => setTimeout(r, 2))
    qc.setQueryData(['a'], { n: 'mine' })
    a.calls[0].ok({ n: 'older' })
    await done
    expect(qc.getQueryData(['a'])).toEqual({ n: 'mine' })
  })

  it('an answer for a person who signed out meanwhile never reaches the next one', async () => {
    const done = refresh(qc, () => [a.read], { ...all, given: [[b.read, { n: 'hers' }]] })
    await turn()
    qc.clear()
    a.calls[0].ok({ n: 'hers' })
    await done
    expect(qc.getQueryData(['a'])).toBeUndefined()
    expect(qc.getQueryData(['b'])).toBeUndefined()
  })

  it('a refusal is told and keeps what is shown; a lost network changes nothing', async () => {
    const done = refresh(qc, () => [a.read, b.read], all)
    await turn()
    a.calls[0].fail(missing())
    b.calls[0].fail(new TypeError('network'))
    await done
    expect(qc.getQueryState(['a'])).toMatchObject({ status: 'error', data: { n: 1 } })
    expect(qc.getQueryState(['b'])).toMatchObject({ status: 'success', data: { n: 1 } })
  })

  it('an answer that hangs does not hold up the others for longer than a round, and what it says later is not taken', async () => {
    vi.useFakeTimers()
    try {
      const done = vi.fn()
      void refresh(qc, () => [a.read, b.read], all).then(done)
      a.calls[0].ok({ n: 2 })
      await vi.advanceTimersByTimeAsync(ROUND_MS - 1)
      expect(done).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(2)
      expect(done).toHaveBeenCalled()
      b.calls[0].ok({ n: 2 })
      await vi.advanceTimersByTimeAsync(1)
      expect([qc.getQueryData(['a']), qc.getQueryData(['b'])]).toEqual([{ n: 2 }, { n: 1 }])
    } finally {
      vi.useRealTimers()
    }
  })

  it('where there was only a refusal, an answer that hangs is told as such: the old refusal does not stand for it', async () => {
    vi.useFakeTimers()
    try {
      qc.removeQueries({ queryKey: ['a'] })
      void qc.fetchQuery(a.read).catch(() => undefined)
      a.calls[0].fail(new ApiError(401, 'no_session', ''))
      await vi.advanceTimersByTimeAsync(1)
      void refresh(qc, () => [a.read], all)
      await vi.advanceTimersByTimeAsync(ROUND_MS + 1)
      expect(qc.getQueryState(['a'])?.error).toMatchObject({ code: 'timeout' })
    } finally {
      vi.useRealTimers()
    }
  })

  it('where there was only a refusal, a lost network is told', async () => {
    qc.removeQueries({ queryKey: ['a'] })
    void qc.fetchQuery(a.read).catch(() => undefined)
    a.calls[0].fail(new ApiError(401, 'no_session', ''))
    await turn()
    const done = refresh(qc, () => [a.read], all)
    await turn()
    a.calls[1].fail(new TypeError('network'))
    await done
    expect(qc.getQueryState(['a'])?.error).toBeInstanceOf(TypeError)
  })

  it('takes what a write brought back as it is, and asks for what the new answers name before they show', async () => {
    const c = answer<number>('c')
    const reads: Named = (get) => [a.read, ...((get(a.read) as { n: number }).n === 2 ? [c.read] : [])]
    const done = refresh(qc, reads, { ...all, given: [[a.read, { n: 2 }]] })
    await turn()
    expect(a.calls).toHaveLength(0)
    expect(qc.getQueryData(['a'])).toEqual({ n: 1 })
    c.calls[0].ok(7)
    await done
    expect(isWhole(qc, reads)).toBe(true)
  })

  it('by itself asks only for what is no longer fresh, and never for live numbers', async () => {
    await refresh(qc, () => [a.read, { ...b.read, live: true }])
    expect(a.calls.length + b.calls.length).toBe(0)
    qc.setQueryData(['a'], { n: 1 }, { updatedAt: Date.now() - 60_000 })
    qc.setQueryData(['b'], { n: 1 }, { updatedAt: Date.now() - 60_000 })
    void refresh(qc, () => [a.read, { ...b.read, live: true }])
    await turn()
    expect([a.calls.length, b.calls.length]).toEqual([1, 0])
  })
})

describe('a screen by its address', () => {
  it('reads what the frame and the page name there, and brings its code', async () => {
    const qc = makeQueryClient()
    const code = vi.fn(async () => ({}))
    const asked: string[] = []
    const read = (key: string): Read => ({ queryKey: [key], queryFn: async () => asked.push(key) })
    const screens = screensOf([{ path: '/', handle: { reads: () => [read('frame')] }, children: [{ path: 'm/:id', lazy: code, handle: { reads: ({ params, search }: { params: { id?: string }; search: URLSearchParams }) => [read(`${params.id}/${search.get('tab')}`)] } }] }], qc)
    screens.warm('/m/notes?tab=disk', true)
    expect(code).toHaveBeenCalledTimes(1)
    expect(asked).toEqual([])
    await screens.ready('/m/notes?tab=disk')
    expect(asked.sort()).toEqual(['frame', 'notes/disk'])
  })
})
