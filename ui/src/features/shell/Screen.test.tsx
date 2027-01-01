import { focusManager, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { act, render, screen } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import { makeQueryClient } from '../../lib/queries'
import { ApiError } from '../../lib/api'
import { later, type Read } from '../../lib/screen'
import { screenRoute, UnnamedReads, useRefresh } from './Screen'

// The gate around a page: nothing of it before all it names is known, one change per refresh, and a word about a query
// the page did not name.

function answer(key: string) {
  let n = 0
  const given: ((v: string) => void)[] = []
  const read: Read<string> = { queryKey: [key], queryFn: () => new Promise((ok) => given.push((v) => ok(`${v}${n++}`))) }
  return { read, given }
}

function open(Page: () => React.ReactNode, reads: Read[], onUnnamed?: (page: string, key: readonly unknown[]) => void) {
  const qc = makeQueryClient()
  const router = createMemoryRouter([screenRoute({ path: '/', Component: Page, handle: { page: 'home', depth: 0, reads: () => reads, Skeleton: () => <p>bars</p> } })])
  render(
    <UnnamedReads.Provider value={onUnnamed}>
      <QueryClientProvider client={qc}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </UnnamedReads.Provider>,
  )
}

describe('the gate', () => {
  it('draws the placeholder, then the page whole; a refresh after a write is one change', async () => {
    const a = answer('a')
    const b = answer('b')
    const drawn: string[] = []
    let refresh!: ReturnType<typeof useRefresh>
    open(() => {
      refresh = useRefresh()
      const words = `${useQuery(a.read).data} ${useQuery(b.read).data}`
      if (drawn.at(-1) !== words) drawn.push(words)
      return <p>{words}</p>
    }, [a.read, b.read])
    expect(screen.getByText('bars')).toBeInTheDocument()
    await act(async () => a.given[0]('a'))
    expect(screen.getByText('bars')).toBeInTheDocument()
    await act(async () => b.given[0]('b'))
    expect(await screen.findByText('a0 b0')).toBeInTheDocument()
    const done = refresh()
    await act(async () => a.given[1]('a'))
    await act(async () => b.given[1]('b'))
    await act(() => done)
    expect(drawn).toEqual(['a0 b0', 'a1 b1'])
  })

  it('tells of a query the page starts without having named it, unless the query says it keeps its place', async () => {
    const unnamed = vi.fn()
    open(
      () => {
        useQuery({ queryKey: ['part'], queryFn: () => new Promise(() => undefined) })
        useQuery({ queryKey: ['row'], queryFn: () => new Promise(() => undefined), ...later })
        return <p>page</p>
      },
      [],
      unnamed,
    )
    expect(await screen.findByText('page')).toBeInTheDocument()
    expect(unnamed.mock.calls).toEqual([['home', ['part']]])
  })

  const inTime = async (check: () => Promise<void>) => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      await check()
    } finally {
      vi.useRealTimers()
    }
  }
  const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms))
  const front = () =>
    act(async () => {
      focusManager.setFocused(false)
      focusManager.setFocused(true)
    })

  it('a refresh asked for while another one is running comes after it', () =>
    inTime(async () => {
      const a = answer('a')
      const beat = answer('beat')
      open(() => <p>{`${useQuery(a.read).data} ${useQuery(beat.read).data}`}</p>, [a.read, { ...beat.read, every: () => 15_000 }])
      await act(async () => {
        a.given[0]('a')
        beat.given[0]('b')
      })
      await pass(400)
      expect(screen.getByText('a0 b0')).toBeInTheDocument()
      // The beat's read is on its way when the window comes to the front.
      await pass(16_000)
      expect([a.given.length, beat.given.length]).toEqual([1, 2])
      await front()
      await act(async () => beat.given[1]('b'))
      await pass(10)
      expect(a.given).toHaveLength(2)
      await act(async () => a.given[1]('a'))
      await pass(10)
      expect(screen.getByText('a1 b1')).toBeInTheDocument()
    }))

  it('«too many tries» is over by itself after the time the server named, and not before', () =>
    inTime(async () => {
      let n = 0
      const read: Read<string> = {
        queryKey: ['tab'],
        queryFn: async () => {
          if (++n === 1) throw new ApiError(429, 'rate_limited', '', { retryAfter: 20 })
          return 'the list'
        },
      }
      open(() => {
        const q = useQuery(read)
        return <p>{q.data ?? q.error?.name}</p>
      }, [read])
      await pass(18_000)
      expect(n).toBe(1)
      await pass(4_000)
      expect(n).toBe(2)
      expect(screen.getByText('the list')).toBeInTheDocument()
    }))

  it('the window in front asks who is signed in, however fresh the answer is', async () => {
    const me = answer('me')
    open(() => <p>{useQuery(me.read).data}</p>, [{ ...me.read, staleTime: 60_000 }])
    await act(async () => me.given[0]('Alice'))
    expect(await screen.findByText('Alice0')).toBeInTheDocument()
    await front()
    await act(() => new Promise((r) => setTimeout(r, 20)))
    expect(me.given).toHaveLength(2)
  })
})
