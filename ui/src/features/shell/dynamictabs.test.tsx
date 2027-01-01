import { act, render, screen, waitFor, within } from '@testing-library/react'
import { nothing } from '../../lib/screen'
import { useSyncExternalStore } from 'react'
import userEvent from '@testing-library/user-event'
import { NotebookPen } from 'lucide-react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { TabDef } from '../../app/context'
import { GatekeeperApp, type GatekeeperAppProps } from '../../app/GatekeeperApp'
import type { Account, Me } from '../../lib/types'
import { configure } from '../../setup'
import { TEST_BRAND } from '../../test/brand'

// The dynamic tabs of AppOptions.useTabs: drawn before the static ones, at most 5 in the tab bar (the first 4 and
// «Ещё» with a sheet of the rest), all in the sidebar, badges by id, and "/" landing on the first visible tab.

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const owner: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
const account: Account = {
  id: 'a_1',
  name: 'Home',
  members: [{ id: 'p_1', name: 'Alice', role: 'owner', joined_at: '2026-11-01T10:00:00Z', you: true }],
  invites: null,
}

const fetchMock = vi.fn<typeof fetch>()

/** serve answers the account API; `gate` holds /api/account until it is called. */
function serve(gate?: { release: () => void }) {
  let held: Promise<void> | undefined
  if (gate) held = new Promise<void>((resolve) => (gate.release = resolve))
  fetchMock.mockImplementation(async (input) => {
    const u = String(input)
    if (u === '/api/me') return json(200, owner)
    if (u === '/api/account') {
      await held
      return json(200, account)
    }
    if (u === '/api/account/connections' || u === '/api/me/passkeys') return json(200, [])
    return json(404, { error: 'not_found' })
  })
}

const dyn = (id: string, extra: Partial<TabDef> = {}): TabDef => ({ id, root: `/tab/${id}`, icon: NotebookPen, label: id, ...extra })
const tabPage = { path: 'tab/:id', element: <p>a module tab</p>, handle: { page: 'tab', depth: 0, reads: nothing } }

function renderAt(path: string, props: GatekeeperAppProps) {
  window.history.replaceState(null, '', path)
  return render(<GatekeeperApp routes={[tabPage]} {...props} />)
}

const sidebar = () => screen.getAllByRole('navigation', { name: 'Разделы' })[0]
const bar = () => screen.getAllByRole('navigation', { name: 'Разделы' })[1]
const linkNames = (nav: HTMLElement) => within(nav).getAllByRole('link').map((a) => a.textContent)

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.unstubAllGlobals()
  configure({ brand: TEST_BRAND })
  window.history.replaceState(null, '', '/')
})

describe('useTabs', () => {
  it('draws the dynamic tabs before the static ones, and hands the hook the viewer', async () => {
    serve()
    const seen: string[] = []
    renderAt('/connect', {
      useTabs: (me) => {
        seen.push(me.person.name)
        return [dyn('notes'), dyn('tasks', { owner: true }), dyn('secret', { superadmin: true })]
      },
    })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    expect(linkNames(sidebar())).toEqual(['notes', 'tasks', 'Сервисы', 'Семья'])
    expect(linkNames(bar())).toEqual(['notes', 'tasks', 'Сервисы', 'Семья'])
    expect(new Set(seen)).toEqual(new Set(['Alice']))
  })

  it('shows the dynamic tabs when they appear after a load, and none while it gives []', async () => {
    serve()
    // The application's own store, as a hook reads it: a change re-renders the shell.
    let tabs: TabDef[] = []
    const listeners = new Set<() => void>()
    const store = { subscribe: (l: () => void) => (listeners.add(l), () => void listeners.delete(l)), get: () => tabs }
    renderAt('/connect', { useTabs: () => useSyncExternalStore(store.subscribe, store.get) })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    expect(linkNames(bar())).toEqual(['Сервисы', 'Семья'])
    act(() => {
      tabs = [dyn('notes')]
      for (const l of listeners) l()
    })
    await waitFor(() => expect(linkNames(bar())).toEqual(['notes', 'Сервисы', 'Семья']))
  })

  it('lights the dynamic tab whose root holds the path, and tells the current one by aria-current', async () => {
    serve()
    renderAt('/tab/tasks', { useTabs: () => [dyn('notes'), dyn('tasks')] })
    await screen.findByText('a module tab')
    for (const nav of [sidebar(), bar()]) {
      expect(within(nav).getByRole('link', { name: 'tasks' })).toHaveAttribute('aria-current', 'page')
      expect(within(nav).getByRole('link', { name: 'notes' })).not.toHaveAttribute('aria-current')
    }
  })

  it('keeps the longest root when two dynamic tabs nest', async () => {
    serve()
    renderAt('/tab/a/b/page', {
      useTabs: () => [dyn('outer', { root: '/tab/a' }), dyn('inner', { root: '/tab/a/b' })],
      routes: [{ path: 'tab/*', element: <p>a module tab</p>, handle: { page: 'tab', depth: 0, reads: nothing } }],
    })
    await screen.findByText('a module tab')
    expect(within(bar()).getByRole('link', { name: 'inner' })).toHaveAttribute('aria-current', 'page')
    expect(within(bar()).getByRole('link', { name: 'outer' })).not.toHaveAttribute('aria-current')
  })

  it('puts a red dot on a dynamic tab by its id, in the bar and in the sidebar', async () => {
    serve()
    renderAt('/connect', { useTabs: () => [dyn('notes'), dyn('tasks')], useBadges: () => ({ tasks: true }) })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    for (const nav of [sidebar(), bar()]) {
      expect(within(nav).getByRole('link', { name: 'tasks' }).querySelector('.bg-danger')).not.toBeNull()
      expect(within(nav).getByRole('link', { name: 'notes' }).querySelector('.bg-danger')).toBeNull()
    }
  })
})

describe('the tab bar overflow', () => {
  const six = () => [dyn('t1'), dyn('t2'), dyn('t3'), dyn('t4')]

  it('shows five items as they are, with no «Ещё»', async () => {
    serve()
    renderAt('/connect', { useTabs: () => [dyn('t1'), dyn('t2'), dyn('t3')] })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    expect(linkNames(bar())).toEqual(['t1', 't2', 't3', 'Сервисы', 'Семья'])
    expect(within(bar()).queryByRole('button', { name: 'Ещё' })).toBeNull()
  })

  it('shows the first four and «Ещё» with six, a sheet lists the rest, and the sidebar lists all', async () => {
    serve()
    const user = userEvent.setup()
    renderAt('/tab/t1', { useTabs: six })
    await screen.findByText('a module tab')
    expect(linkNames(sidebar())).toEqual(['t1', 't2', 't3', 't4', 'Сервисы', 'Семья'])
    expect(linkNames(bar())).toEqual(['t1', 't2', 't3', 't4'])
    const more = within(bar()).getByRole('button', { name: 'Ещё' })
    expect(more).not.toHaveAttribute('aria-current')

    await user.click(more)
    const sheet = await screen.findByRole('dialog', { name: 'Ещё' })
    expect(within(sheet).getAllByRole('link').map((a) => a.textContent)).toEqual(['Сервисы', 'Семья'])

    // Choosing one goes there and closes the sheet.
    await user.click(within(sheet).getByRole('link', { name: 'Семья' }))
    await waitFor(() => expect(window.location.pathname).toBe('/account'))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Ещё' })).toBeNull())

    // And the way back does not open it again.
    window.history.back()
    await screen.findByText('a module tab')
    expect(window.location.pathname).toBe('/tab/t1')
    expect(screen.queryByRole('dialog', { name: 'Ещё' })).toBeNull()
  })

  it('keeps the selected tab lit through «Ещё» when it is in the sheet', async () => {
    serve()
    const user = userEvent.setup()
    renderAt('/account', { useTabs: six })
    await screen.findByRole('button', { name: 'Ещё' })
    expect(within(bar()).getByRole('button', { name: 'Ещё' })).toHaveAttribute('aria-current', 'page')
    expect(within(sidebar()).getByRole('link', { name: 'Семья' })).toHaveAttribute('aria-current', 'page')
    await user.click(within(bar()).getByRole('button', { name: 'Ещё' }))
    const sheet = await screen.findByRole('dialog', { name: 'Ещё' })
    expect(within(sheet).getByRole('link', { name: 'Семья' })).toHaveAttribute('aria-current', 'page')
    expect(within(sheet).getByRole('link', { name: 'Сервисы' })).not.toHaveAttribute('aria-current')
  })

  it('does not light «Ещё» while the selected tab is in the bar', async () => {
    serve()
    renderAt('/tab/t2', { useTabs: six })
    await screen.findByText('a module tab')
    expect(within(bar()).getByRole('button', { name: 'Ещё' })).not.toHaveAttribute('aria-current')
    expect(within(bar()).getByRole('link', { name: 't2' })).toHaveAttribute('aria-current', 'page')
  })

  it('puts the dot of a tab in the sheet on «Ещё» and on its row', async () => {
    serve()
    const user = userEvent.setup()
    renderAt('/connect', { useTabs: six, useBadges: () => ({ account: true }) })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    const more = within(bar()).getByRole('button', { name: 'Ещё' })
    expect(more.querySelector('.bg-danger')).not.toBeNull()
    await user.click(more)
    const sheet = await screen.findByRole('dialog', { name: 'Ещё' })
    expect(within(sheet).getByRole('link', { name: 'Семья' }).querySelector('.bg-danger')).not.toBeNull()
    expect(within(sheet).getByRole('link', { name: 'Сервисы' }).querySelector('.bg-danger')).toBeNull()
  })

  it('does not dot «Ещё» when only the bar’s tabs have dots', async () => {
    serve()
    renderAt('/connect', { useTabs: six, useBadges: () => ({ t1: true }) })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    expect(within(bar()).getByRole('button', { name: 'Ещё' }).querySelector('.bg-danger')).toBeNull()
    expect(within(bar()).getByRole('link', { name: 't1' }).querySelector('.bg-danger')).not.toBeNull()
  })

  it('counts only the tabs the viewer sees', async () => {
    serve()
    renderAt('/connect', {
      useTabs: () => [dyn('t1'), dyn('t2'), dyn('t3'), dyn('hidden', { superadmin: true })],
    })
    await screen.findByRole('heading', { level: 1, name: 'Сервисы' })
    expect(within(bar()).queryByRole('button', { name: 'Ещё' })).toBeNull()
  })
})

describe('the index', () => {
  it('lands on the first dynamic tab once the account has loaded', async () => {
    const gate = { release: () => undefined }
    serve(gate)
    // The tabs come from the account, as a hub's do: none until it is there.
    const { useAccount } = await import('../../lib/queries')
    renderAt('/', {
      useTabs: () => {
        const a = useAccount()
        return a.data ? [dyn('notes'), dyn('tasks')] : []
      },
    })
    // The account is held: the shell keeps its Splash (no tab bar drawn yet in a wrong order) and no redirect happens,
    // in particular not to /connect.
    await new Promise((r) => setTimeout(r, 60))
    expect(screen.queryAllByRole('navigation', { name: 'Разделы' })).toHaveLength(0)
    expect(window.location.pathname).toBe('/')
    gate.release()
    await screen.findByText('a module tab')
    expect(window.location.pathname).toBe('/tab/notes')
    expect(linkNames(bar())).toEqual(['notes', 'tasks', 'Сервисы', 'Семья'])
  })

  it('`home` names where "/" leads, so the shell never draws "/" on the way', async () => {
    const gate = { release: () => undefined }
    serve(gate)
    const home = vi.fn(() => '/tab/tasks')
    const at: string[] = []
    renderAt('/', {
      home,
      useTabs: () => {
        at.push(window.location.pathname)
        return [dyn('notes'), dyn('tasks')]
      },
    })
    await new Promise((r) => setTimeout(r, 60))
    expect(screen.queryAllByRole('navigation', { name: 'Разделы' })).toHaveLength(0)
    gate.release()
    await screen.findByText('a module tab')
    expect(window.location.pathname).toBe('/tab/tasks')
    expect(home).toHaveBeenCalledWith(account, owner)
    expect(new Set(at)).toEqual(new Set(['/tab/tasks']))
  })

  it('lands on /connect when the application gives no tab', async () => {
    serve()
    renderAt('/', { useTabs: () => [] })
    expect(await screen.findByRole('heading', { level: 1, name: 'Сервисы' })).toBeInTheDocument()
    expect(window.location.pathname).toBe('/connect')
  })

  it('skips a dynamic tab the viewer does not see', async () => {
    serve()
    renderAt('/', { useTabs: () => [dyn('secret', { superadmin: true }), dyn('tasks')] })
    await screen.findByText('a module tab')
    expect(window.location.pathname).toBe('/tab/tasks')
  })

  it('without useTabs it is the redirect to /connect', async () => {
    serve()
    renderAt('/', {})
    expect(await screen.findByRole('heading', { level: 1, name: 'Сервисы' })).toBeInTheDocument()
    expect(window.location.pathname).toBe('/connect')
  })

  it('the application’s own indexRoute still wins', async () => {
    serve()
    renderAt('/', {
      useTabs: () => [dyn('notes')],
      indexRoute: { element: <p>app home</p>, handle: { page: 'home', depth: 0, reads: nothing } },
    })
    expect(await screen.findByText('app home')).toBeInTheDocument()
    expect(window.location.pathname).toBe('/')
  })
})

