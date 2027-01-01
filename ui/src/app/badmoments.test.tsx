import { focusManager } from '@tanstack/react-query'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { StickyNote } from 'lucide-react'
import { useEffect } from 'react'
import { Navigate } from 'react-router'
import type * as Passkeys from '../lib/passkeys'
import { accountQuery, makeQueryClient, meQuery, useAccount, useMe } from '../lib/queries'
import { reload } from '../lib/reload'
import type * as Reload from '../lib/reload'
import { extra, nothing, ROUND_MS } from '../lib/screen'
import type { LazyPage } from '../features/shell/Screen'
import { ApiError } from '../lib/api'
import { defaultState, json, mockHub, token } from '../test/hub'
import type { Resource } from './context'
import { GatekeeperApp } from './GatekeeperApp'
import { DEFAULT_TABS, type TabDef } from '../features/shell/tabdefs'

// A hub that hangs, refuses or goes away at the wrong moment: nothing is blank for longer than a second, nothing waits
// for ever, and what failed is said.

let hub: ReturnType<typeof mockHub>

vi.mock('../lib/reload', async (importOriginal) => ({ ...(await importOriginal<typeof Reload>()), reload: vi.fn() }))
vi.mock('../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  webauthnSupported: () => true,
  signIn: async () => {
    hub.state.signedOut = false
  },
}))

type Answer = () => Promise<Response>
const never: Answer = () => new Promise(() => undefined)
const noNetwork: Answer = () => Promise.reject(new TypeError('Failed to fetch'))

/** What the hub answers in place of its own answer, by path. */
let bad: Record<string, Answer | undefined> = {}

function serve(patch: Parameters<typeof mockHub>[0] = {}) {
  hub = mockHub(patch)
  const good = fetch
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => (bad['*'] ?? bad[String(input)])?.() ?? good(input, init))
}

const at = (path: string) => window.history.replaceState(null, '', path)
const services = () => screen.findByRole('heading', { level: 1, name: 'Сервисы' }, { timeout: 1500 })

beforeEach(() => {
  bad = {}
})
afterEach(() => {
  vi.unstubAllGlobals()
  at('/')
})

describe('the start of the app', () => {
  const dots = { queryKey: ['dots'], queryFn: async () => (await fetch('/api/dots')).json() as Promise<unknown> }

  it.each(['/connect', '/'])('comes without what only decorates the frame when that hangs (%s)', async (path) => {
    serve()
    bad = { '/api/dots': never }
    at(path)
    render(<GatekeeperApp reads={{ frame: () => [dots] }} />)
    expect(await services()).toBeInTheDocument()
    expect(screen.getAllByRole('link', { name: 'Семья' })).not.toHaveLength(0)
  })

  it.each(['/api/me', '/api/account'])('shows the page’s placeholder in the frame after a second without %s', async (path) => {
    serve()
    bad = { [path]: never }
    at('/connect')
    render(<GatekeeperApp useTabs={() => []} tabs={DEFAULT_TABS} />)
    await waitFor(() => expect(document.querySelector('main[aria-busy=true]')).not.toBeNull(), { timeout: 1500 })
    expect(screen.getByRole('navigation', { name: 'Разделы' })).toBeInTheDocument()
  })

  it.each(['«Retry»', 'the network that is back'])('without a network: %s reads all that failed again, the account too', async (how) => {
    serve()
    bad = { '*': noNetwork }
    at('/connect')
    // The tabs come from the account, as a hub's do.
    const notes: TabDef = { id: 'notes', root: '/tab/notes', icon: StickyNote, label: 'Notes' }
    render(<GatekeeperApp useTabs={() => (useAccount().data ? [notes] : [])} />)
    const retry = await screen.findByRole('button', { name: 'Повторить' })
    bad = {}
    if (how === '«Retry»') await userEvent.click(retry)
    else act(() => void window.dispatchEvent(new Event('online')))
    expect(await services()).toBeInTheDocument()
    expect(screen.getAllByRole('link', { name: 'Notes' })).not.toHaveLength(0)
  })
})

describe('a session that ended', () => {
  it('leads to the sign-in page, also from a page that keeps its person, and the next person sees nothing of the one before', async () => {
    serve()
    at('/viewer')
    const Viewer = () => {
      const me = useMe()
      useEffect(() => void setTimeout(() => void me.refetch(), 50), []) // eslint-disable-line react-hooks/exhaustive-deps
      return me.error ? <Navigate to="/login?next=%2Faccount" replace /> : <p>{me.data?.person.name}</p>
    }
    const viewer = { path: '/viewer', Component: Viewer, handle: { page: 'viewer', depth: 0, reads: () => [meQuery, accountQuery] } }
    render(<GatekeeperApp publicRoutes={[viewer]} />)
    await screen.findByText('Alice')
    hub.state.signedOut = true
    const button = await screen.findByRole('button', { name: 'Войти' })
    await new Promise((r) => setTimeout(r, 300))
    expect(hub.calls.filter((c) => c.url === '/api/me').length).toBeLessThan(6)
    hub.state.account = { ...hub.state.account, name: 'The Other Family' }
    bad = { '/api/account': never }
    await userEvent.click(button)
    await new Promise((r) => setTimeout(r, 300))
    expect(screen.queryByText('The Example Family')).toBeNull()
    expect(hub.calls.length).toBeGreaterThan(0)
  })
})

it('the account that one lost connection took comes back by itself', async () => {
  serve()
  let n = 0
  const hubs = fetch
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => (String(input) === '/api/account' && n++ === 0 ? noNetwork() : hubs(input, init)))
  at('/connect')
  render(<GatekeeperApp useTabs={() => []} />)
  expect(await screen.findByRole('heading', { level: 1, name: 'Сервисы' }, { timeout: 3500 })).toBeInTheDocument()
  expect(screen.getByText('The Example Family')).toBeInTheDocument()
})

it('a sign-out the server refused is told, and the person stays signed in', async () => {
  serve()
  bad = { '/api/auth/logout': async () => json(500, { error: 'internal' }) }
  at('/connect')
  render(<GatekeeperApp />)
  await services()
  await userEvent.click(screen.getByRole('button', { name: 'Выйти' }))
  expect(await screen.findAllByText('Ошибка на сервере хаба. Попробуйте позже.')).not.toHaveLength(0)
  expect(window.location.pathname).toBe('/connect')
  bad = {}
  await userEvent.click(screen.getByRole('button', { name: 'Выйти' }))
  await waitFor(() => expect(window.location.pathname).toBe('/login'))
  expect(hub.state.signedOut).toBe(true)
})

describe('the consent page after the passkey', () => {
  const path = '/api/oauth/txn/txn_1'
  const refused: Answer = async () => json(401, { error: 'no_session' })
  const signIn = async () => {
    serve({ signedOut: true })
    bad = { [path]: refused }
    at('/consent?txn=txn_1')
    render(<GatekeeperApp />)
    return screen.findByRole('button', { name: 'Войти' })
  }

  it('says that the hub is away when its request cannot be read, and reads it with «Retry»', async () => {
    const button = await signIn()
    bad = { [path]: noNetwork }
    await userEvent.click(button)
    const retry = await screen.findByRole('button', { name: 'Повторить' })
    // The others answer meanwhile: that is no reason to ask again and again.
    const asked = hub.calls.length
    await new Promise((r) => setTimeout(r, 500))
    expect(hub.calls.length - asked).toBeLessThan(4)
    bad = {}
    await userEvent.click(retry)
    expect(await screen.findByRole('heading', { name: 'Запрос устарел' })).toBeInTheDocument()
  })

  it.each([
    ['/consent?txn=txn_1', { [path]: refused }],
    [`/connect-app#c=${'c'.repeat(43)}&s=${'s'.repeat(22)}`, {}],
  ])('nothing of the person before is left when the new one cannot be read (%s)', async (address, before) => {
    serve()
    bad = before
    const qc = makeQueryClient()
    qc.setQueryData(meQuery.queryKey, hub.state.me)
    qc.getQueryCache().find({ queryKey: meQuery.queryKey })?.setState({ status: 'error', error: new ApiError(401, 'no_session', '') })
    bad['/api/me'] = refused
    at(address)
    render(<GatekeeperApp queryClient={qc} appLinks={{ scheme: 'familyhub' }} />)
    const button = await screen.findByRole('button', { name: 'Войти' })
    bad = { '/api/me': async () => json(500, { error: 'internal' }) }
    await userEvent.click(button)
    await waitFor(() => expect(screen.queryByRole('button', { name: /Войти|Ждём/ })).toBeNull())
    expect(qc.getQueryData(meQuery.queryKey)).toBeUndefined()
    expect(screen.queryByText(/Alice|The Example Family/)).toBeNull()
  })

  it('does not wait for an answer the question can do without', async () => {
    serve({ signedOut: true })
    let account: Answer = refused
    bad = { [path]: refused, '/api/account': () => account() }
    at('/consent?txn=txn_1')
    render(<GatekeeperApp reads={{ consent: () => [extra(accountQuery, 0)] }} />)
    const button = await screen.findByRole('button', { name: 'Войти' })
    account = never
    bad[path] = undefined
    await userEvent.click(button)
    expect(await screen.findByRole('heading', { name: 'Запрос устарел' })).toBeInTheDocument()
  })

  it('does not blame the passkey when the request takes too long to read', async () => {
    const button = await signIn()
    bad = { [path]: never }
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      fireEvent.click(button)
      await act(() => vi.advanceTimersByTimeAsync(ROUND_MS + 1_000))
    } finally {
      vi.useRealTimers()
    }
    expect(screen.queryByText(/Этот ключ/)).toBeNull()
    expect(screen.getByText('Что-то пошло не так. Попробуйте ещё раз.')).toBeInTheDocument()
    bad = {}
    await userEvent.click(screen.getByRole('button', { name: 'Повторить' }))
    expect(await screen.findByRole('heading', { name: 'Запрос устарел' })).toBeInTheDocument()
  })

  it('gives the button back when the request is refused again', async () => {
    await userEvent.click(await signIn())
    await waitFor(() => expect(screen.getByRole('button', { name: 'Войти' })).toBeEnabled())
    expect(screen.queryByRole('button', { name: 'Ждём подтверждения…' })).toBeNull()
  })
})

it('a one-time link opened without a network comes with «Retry»', async () => {
  serve({ signedOut: true, tokens: { [token(1)]: { kind: 'owner', name: 'Alice', account_name: 'The First Family' } } })
  bad = { '/api/auth/token': noNetwork }
  at(`/join#t=${token(1)}`)
  render(<GatekeeperApp />)
  const retry = await screen.findByRole('button', { name: 'Повторить' })
  bad = {}
  await userEvent.click(retry)
  expect(await screen.findByRole('button', { name: 'Начать' })).toBeInTheDocument()
})

it('a link that was made is shown, also when the list cannot be read again', async () => {
  serve({ stepUp: true })
  at('/account/passkeys')
  render(<GatekeeperApp />)
  const make = await screen.findByRole('button', { name: 'Подключить устройство' })
  // The write answers, every read of the list after it hangs.
  let n = 0
  bad = { '/api/me/device-links': () => (n++ === 0 ? Promise.resolve(json(201, { id: 'inv_1', url: 'https://hub.example.org/join#t=made', expires_at: '2099-01-01T00:00:00.000Z' })) : never()) }
  await userEvent.click(make)
  expect(await screen.findByRole('dialog', { name: 'Подключить устройство' })).toHaveTextContent('hub.example.org/join')
})

it.each(['/join', '/setup'])('a second one-time link opened in the same tab is the one that counts (%s)', async (path) => {
  const info = (family: string) => ({ kind: 'owner' as const, name: 'Alice', account_name: family })
  serve({ signedOut: true, tokens: { [token(1)]: info('The First Family'), [token(2)]: info('The Second Family') } })
  at(`${path}#t=${token(1)}`)
  render(<GatekeeperApp />)
  // The routers of the tests before this one hear the address change too: each link counts once.
  const asked = () => [...new Set(hub.calls.filter((c) => c.url === '/api/auth/token').map((c) => (c.body as { token: string }).token))]
  await waitFor(() => expect(asked()).toEqual([token(1)]))
  const begin = await screen.findByRole('button', { name: 'Начать' })
  await userEvent.click(begin)
  expect(screen.queryByRole('button', { name: 'Начать' })).toBeNull()
  act(() => {
    window.history.pushState(null, '', `${path}#t=${token(2)}`)
    window.dispatchEvent(new PopStateEvent('popstate'))
  })
  await screen.findByRole('button', { name: 'Начать' })
  expect(asked()).toEqual([token(1), token(2)])
  expect(window.location.hash).toBe('')
})

describe('a page whose code is gone (the app stayed open over an update)', () => {
  const gone = () => Promise.reject(new TypeError('Failed to fetch dynamically imported module'))
  const page = (lazy: () => Promise<LazyPage>) => ({ path: 'admin', lazy, handle: { page: 'admin', depth: 0, reads: nothing } })
  const open = async (lazy: () => Promise<LazyPage>) => {
    serve()
    at('/connect')
    render(<GatekeeperApp tabs={[...DEFAULT_TABS, { id: 'admin', root: '/admin', icon: StickyNote, label: 'Admin' }]} routes={[page(lazy)]} />)
    await services()
    return () => userEvent.click(screen.getAllByRole('link', { name: 'Admin' })[0])
  }
  beforeEach(() => {
    sessionStorage.clear()
    vi.mocked(reload).mockClear()
  })

  it('a tap loads its address from the server, once; the second time our page says so, in the frame', async () => {
    const tap = await open(gone)
    // The bar's pages are read ahead: that fails without a word.
    await new Promise((r) => setTimeout(r, 600))
    expect(reload).not.toHaveBeenCalled()
    await tap()
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1))
    expect(window.location.pathname).toBe('/admin')
    await userEvent.click(screen.getAllByRole('link', { name: 'Сервисы' })[0])
    await services()
    await tap()
    await userEvent.click(await screen.findByRole('button', { name: 'Обновить' }))
    expect(reload).toHaveBeenCalledTimes(2)
    expect(screen.getAllByRole('link', { name: 'Сервисы' })).not.toHaveLength(0)
  })

  it('without a network nothing is loaded until the server answers', async () => {
    const tap = await open(gone)
    bad = { '*': noNetwork }
    await tap()
    expect(await screen.findByText('Хаб сейчас недоступен. Проверьте интернет.')).toBeInTheDocument()
    expect(reload).not.toHaveBeenCalled()
    bad = {}
    act(() => void window.dispatchEvent(new Event('online')))
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1))
  })

  it('a page that throws is our page too, and nothing is loaded again by itself', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const tap = await open(async () => ({
      Component: () => {
        throw new Error('a bug')
      },
    }))
    await tap()
    expect(await screen.findByRole('button', { name: 'Обновить' })).toBeInTheDocument()
    expect(screen.getAllByRole('link', { name: 'Сервисы' })).not.toHaveLength(0)
    expect(reload).not.toHaveBeenCalled()
  })
})

it('a list of connections that could not be read is not «none»', async () => {
  serve({ account: { ...defaultState().account, resources: [{ id: 'notes', name: 'Notes', description: '', enabled: true, mcp_url: 'https://hub.example.org/mcp/notes' }] } as never })
  bad = { '/api/account/connections': async () => json(500, { error: 'internal' }) }
  at('/connect')
  render(<GatekeeperApp resources={(a) => (a as unknown as { resources: Resource[] }).resources} />)
  expect(await screen.findByText('Не удалось прочитать подключения.')).toBeInTheDocument()
  expect(screen.queryByText('Пока не подключён ни к одному ассистенту.')).toBeNull()
})

it('one failed read of who is signed in takes nothing away', async () => {
  serve()
  at('/account')
  render(<GatekeeperApp />)
  const heading = await screen.findByRole('heading', { level: 1 })
  const broken = vi.fn(async () => json(500, { error: 'internal' }))
  bad = { '/api/me': broken }
  act(() => {
    focusManager.setFocused(false)
    focusManager.setFocused(true)
  })
  await new Promise((r) => setTimeout(r, 200))
  expect(broken).toHaveBeenCalled()
  expect(heading).toBeInTheDocument()
})
