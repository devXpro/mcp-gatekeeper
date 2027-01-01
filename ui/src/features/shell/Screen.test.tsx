import { QueryClientProvider, useQuery } from '@tanstack/react-query'
import { act, render, screen } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import { makeQueryClient } from '../../lib/queries'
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
})
