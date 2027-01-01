import { render, screen, waitFor, within } from '@testing-library/react'
import { nothing } from '../lib/screen'
import userEvent from '@testing-library/user-event'
import { ShieldHalf } from 'lucide-react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Account, ConsentTxn, Me } from '../lib/types'
import type { CardSlotProps, ConnectSlots, Resource } from './context'
import { GatekeeperApp } from './GatekeeperApp'

// The application's wiring end to end: the router, the shell with an extra tab, and the connect page filled from the
// application's resources and slots; the consent page reads `resource`.

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const me: Me = { person: { id: 'p_1', name: 'Алиса', role: 'owner', superadmin: true }, account: { id: 'a_1', name: 'Наша семья' } }

interface AppModule extends Resource {
  configured: boolean
}

const account: Account & { modules: AppModule[] } = {
  id: 'a_1',
  name: 'Наша семья',
  members: [{ id: 'p_1', name: 'Алиса', role: 'owner', joined_at: '2026-11-01T10:00:00Z', you: true }],
  invites: null,
  modules: [
    { id: 'notes', name: 'Дневник', description: 'Школа', mcp_url: 'https://hub.example/mcp/notes', enabled: true, configured: false },
    { id: 'off', name: 'Выключен', mcp_url: 'https://hub.example/mcp/off', enabled: false, configured: true },
  ],
}

function Badge({ resource }: CardSlotProps) {
  return <span>badge:{resource.id}</span>
}

function BodyEnd({ resource, owner }: CardSlotProps) {
  return <span>{`body-end:${resource.id}:${owner}`}</span>
}

function End({ resource }: CardSlotProps) {
  return <span>end:{resource.id}</span>
}

function renderApp(connect: Partial<ConnectSlots> = {}) {
  return render(
    <GatekeeperApp
      tabs={[
        { id: 'connect', root: '/connect', icon: ShieldHalf, label: 'tab.connect' },
        { id: 'account', root: '/account', icon: ShieldHalf, label: 'tab.account' },
        { id: 'admin', root: '/admin', icon: ShieldHalf, label: 'tab.admin', superadmin: true },
      ]}
      resources={(a) => (a as typeof account).modules}
      useBadges={() => ({ admin: true })}
      connect={{
        Badge,
        BodyEnd,
        End,
        hintKey: (r) => ((r as AppModule).configured ? undefined : 'connect.title'),
        ...connect,
      }}
      routes={[{ path: 'admin', element: <p>admin page</p>, handle: { page: 'admin', tab: 'admin', depth: 0, reads: nothing } }]}
    />,
  )
}

describe('GatekeeperApp', () => {
  const fetchMock = vi.fn<typeof fetch>()
  beforeEach(() => {
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('shows the connect page from the application’s resources and slots, with its tabs', async () => {
    fetchMock.mockImplementation(async (url) => {
      const u = String(url)
      if (u === '/api/me') return json(200, me)
      if (u === '/api/account') return json(200, account)
      if (u === '/api/account/connections') {
        // G7's rows name the resource in `resource`.
        return json(200, [
          { grant_id: 'g_1', resource: 'notes', assistant: 'chatgpt', client_name: 'ChatGPT', person: { id: 'p_1', name: 'Алиса' }, created_at: '2026-11-20T10:00:00Z', last_used_at: null },
        ])
      }
      if (u === '/api/me/passkeys') return json(200, [])
      return json(404, { error: 'not_found' })
    })
    renderApp()

    expect(await screen.findByRole('heading', { level: 1, name: 'Сервисы' })).toBeInTheDocument()
    const card = screen.getByRole('region', { name: 'Дневник' })
    expect(within(card).getByText('badge:notes')).toBeInTheDocument()
    expect(within(card).getByText('body-end:notes:true')).toBeInTheDocument()
    expect(within(card).getByText('end:notes')).toBeInTheDocument()
    expect(within(card).getByLabelText('Адрес для подключения')).toHaveTextContent('https://hub.example/mcp/notes')
    expect(await within(card).findByRole('button', { name: 'Отключить ChatGPT (Алиса)' })).toBeInTheDocument()
    // hintKey replaced the footnote of the unconfigured resource.
    expect(within(card).queryByText(/Claude откроет окно добавления/)).toBeNull()
    // Claude's button is its install link, the name and the address filled in; ChatGPT's opens the Plugins page.
    expect(within(card).getByRole('link', { name: /Подключить в Claude/ })).toHaveAttribute(
      'href',
      'https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=%D0%94%D0%BD%D0%B5%D0%B2%D0%BD%D0%B8%D0%BA&connectorUrl=https%3A%2F%2Fhub.example%2Fmcp%2Fnotes',
    )
    expect(within(card).getByRole('link', { name: /Подключить в ChatGPT/ })).toHaveAttribute('href', 'https://chatgpt.com/plugins')

    // The owner sees a resource that is off: its card, without the body, with the end slot.
    const off = screen.getByRole('region', { name: 'Выключен' })
    expect(within(off).queryByText(/body-end/)).toBeNull()
    expect(within(off).getByText('end:off')).toBeInTheDocument()

    // The superadmin's extra tab joins the gatekeeper's, with the application's badge.
    const nav = screen.getAllByRole('navigation', { name: 'Разделы' })[0]
    expect(within(nav).getByRole('link', { name: 'Управление' })).toHaveAttribute('href', '/admin')
  })

  it('shows a member the resources that are on, and one that is off only when the application lists it', async () => {
    const member: Me = { ...me, person: { ...me.person, id: 'p_2', name: 'Боб', role: 'member', superadmin: false } }
    const listed = { id: 'left', name: 'Остался', mcp_url: 'https://hub.example/mcp/left', enabled: false, listed: true, configured: true }
    fetchMock.mockImplementation(async (url) => {
      const u = String(url)
      if (u === '/api/me') return json(200, member)
      if (u === '/api/account') return json(200, { ...account, modules: [...account.modules, listed] })
      if (u === '/api/account/connections') return json(200, [])
      return json(404, { error: 'not_found' })
    })
    renderApp()

    expect(await screen.findByRole('region', { name: 'Дневник' })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Выключен' })).toBeNull()
    // The listed one: its card without the body, with the badge and the end slot.
    const left = screen.getByRole('region', { name: 'Остался' })
    expect(within(left).getByText('badge:left')).toBeInTheDocument()
    expect(within(left).getByText('end:left')).toBeInTheDocument()
    expect(within(left).queryByText(/body-end/)).toBeNull()
    expect(within(left).queryByLabelText('Адрес для подключения')).toBeNull()
  })

  describe('collapsible connect cards', () => {
    const owners = () =>
      fetchMock.mockImplementation(async (url) => {
        const u = String(url)
        if (u === '/api/me') return json(200, me)
        if (u === '/api/account') return json(200, account)
        if (u === '/api/account/connections') return json(200, [])
        return json(404, { error: 'not_found' })
      })
    /** body reports what of a card shows below its header. */
    const body = (card: HTMLElement) => ({
      address: within(card).queryByLabelText('Адрес для подключения') !== null,
      bodyEnd: within(card).queryByText(/^body-end:/) !== null,
      end: within(card).queryByText(/^end:/) !== null,
    })
    const closed = { address: false, bodyEnd: false, end: false }
    let scrolled: HTMLElement[]
    beforeEach(() => {
      scrolled = []
      // jsdom has no scrollIntoView; record what the page scrolls to.
      Element.prototype.scrollIntoView = function (this: HTMLElement) {
        scrolled.push(this)
      }
    })
    afterEach(() => {
      delete (Element.prototype as Partial<Element>).scrollIntoView
    })

    it('start closed to the header with its slots; a click opens one, another closes it, and several stay open', async () => {
      owners()
      renderApp({ collapsible: true })

      const notes = await screen.findByRole('region', { name: 'Дневник' })
      const off = screen.getByRole('region', { name: 'Выключен' })
      // The header shows as on a page that does not collapse: the name, the badge and the description.
      expect(within(notes).getByRole('heading', { level: 2 })).toHaveTextContent('Дневник')
      expect(within(notes).getByText('badge:notes')).toBeInTheDocument()
      expect(within(notes).getByText('Школа')).toBeInTheDocument()
      expect(body(notes)).toEqual(closed)
      // An off card hides its end slot (the owner's switch) too.
      expect(body(off)).toEqual(closed)

      const toggle = within(notes).getByRole('button', { name: 'Дневник: подробнее' })
      expect(toggle).toHaveAttribute('aria-expanded', 'false')
      await userEvent.click(toggle)
      expect(toggle).toHaveAttribute('aria-expanded', 'true')
      const panel = document.getElementById(toggle.getAttribute('aria-controls') ?? '')
      expect(panel).not.toBeNull()
      expect(within(panel as HTMLElement).getByLabelText('Адрес для подключения')).toHaveTextContent('https://hub.example/mcp/notes')
      expect(body(notes)).toEqual({ address: true, bodyEnd: true, end: true })

      // Anywhere on the header opens too; the off card shows only its end slot.
      const offToggle = within(off).getByRole('button', { name: 'Выключен: подробнее' })
      await userEvent.click(offToggle.closest('h2')?.parentElement as HTMLElement)
      expect(offToggle).toHaveAttribute('aria-expanded', 'true')
      expect(body(off)).toEqual({ address: false, bodyEnd: false, end: true })
      expect(body(notes)).toEqual({ address: true, bodyEnd: true, end: true })

      // A click on the description closes it again.
      await userEvent.click(within(notes).getByText('Школа'))
      expect(toggle).toHaveAttribute('aria-expanded', 'false')
      await waitFor(() => expect(body(notes)).toEqual(closed))
      expect(scrolled).toEqual([])
    })

    it('open and close from the keyboard: Enter and Space on the focused header button', async () => {
      owners()
      renderApp({ collapsible: true })

      const notes = await screen.findByRole('region', { name: 'Дневник' })
      const toggle = within(notes).getByRole('button', { name: 'Дневник: подробнее' })
      toggle.focus()
      await userEvent.keyboard('{Enter}')
      expect(toggle).toHaveAttribute('aria-expanded', 'true')
      expect(body(notes).address).toBe(true)
      await userEvent.keyboard(' ')
      expect(toggle).toHaveAttribute('aria-expanded', 'false')
      await waitFor(() => expect(body(notes)).toEqual(closed))
    })

    it('leave a click on a control a slot put in the header to that control', async () => {
      owners()
      const pressed = vi.fn()
      renderApp({
        collapsible: true,
        Note: ({ resource }: CardSlotProps) => (
          <button type="button" onClick={pressed}>
            note:{resource.id}
          </button>
        ),
      })

      const notes = await screen.findByRole('region', { name: 'Дневник' })
      await userEvent.click(within(notes).getByRole('button', { name: 'note:notes' }))
      expect(pressed).toHaveBeenCalledOnce()
      expect(within(notes).getByRole('button', { name: 'Дневник: подробнее' })).toHaveAttribute('aria-expanded', 'false')
      expect(body(notes)).toEqual(closed)
    })

    it('open the card a #<resource id> deep link names and scroll to it', async () => {
      owners()
      window.history.replaceState(null, '', '/connect#off')
      renderApp({ collapsible: true })

      const off = await screen.findByRole('region', { name: 'Выключен' })
      expect(within(off).getByRole('button', { name: 'Выключен: подробнее' })).toHaveAttribute('aria-expanded', 'true')
      expect(body(off)).toEqual({ address: false, bodyEnd: false, end: true })
      expect(body(screen.getByRole('region', { name: 'Дневник' }))).toEqual(closed)
      // Once as it is drawn, and maybe once more right before it is painted.
      await waitFor(() => expect(scrolled.length).toBeGreaterThan(0))
      for (const el of scrolled) expect(el).toContainElement(off)
    })

    it('open a card when the hash changes on the page, and scroll to it again once it has opened', async () => {
      owners()
      renderApp({ collapsible: true })

      const notes = await screen.findByRole('region', { name: 'Дневник' })
      expect(body(notes)).toEqual(closed)
      window.history.pushState(null, '', '/connect#notes')
      window.dispatchEvent(new PopStateEvent('popstate'))
      await waitFor(() => expect(within(notes).getByRole('button', { name: 'Дневник: подробнее' })).toHaveAttribute('aria-expanded', 'true'))
      expect(body(notes).address).toBe(true)
      // Once as it starts to open, once more when the page has grown.
      await waitFor(() => expect(scrolled).toHaveLength(2))
      expect(scrolled[1]).toContainElement(notes)
    })

    it('change nothing without the option: every card open, no toggle, and the hash scrolls nowhere', async () => {
      owners()
      window.history.replaceState(null, '', '/connect#off')
      renderApp()

      const notes = await screen.findByRole('region', { name: 'Дневник' })
      expect(body(notes)).toEqual({ address: true, bodyEnd: true, end: true })
      expect(body(screen.getByRole('region', { name: 'Выключен' }))).toEqual({ address: false, bodyEnd: false, end: true })
      expect(screen.queryAllByRole('button', { expanded: false })).toEqual([])
      expect(screen.queryAllByRole('button', { expanded: true })).toEqual([])
      expect(within(notes).getByRole('heading', { level: 2, name: 'Дневник' })).toBeInTheDocument()
      expect(scrolled).toEqual([])
    })
  })

  it('reads the consent transaction’s resource', async () => {
    const txn: ConsentTxn = {
      assistant: 'chatgpt',
      client_name: 'ChatGPT',
      redirect_host: 'chatgpt.com',
      resource: { id: 'notes', name: 'Дневник', description: 'Оценки и расписание', tools: [{ name: 'grades', title: 'Оценки', access: 'read' }] },
      account: { id: 'a_1', name: 'Наша семья' },
      already_granted: false,
      started_from: 'assistant',
      client_kind: 'cimd',
    }
    fetchMock.mockImplementation(async (url) => {
      const u = String(url)
      if (u === '/api/me') return json(200, me)
      if (u === '/api/oauth/txn/txn_1') return json(200, txn)
      return json(404, { error: 'not_found' })
    })
    window.history.replaceState(null, '', '/consent?txn=txn_1')
    renderApp()

    expect(await screen.findByRole('heading', { level: 1, name: 'ChatGPT просит доступ к «Дневник»' })).toBeInTheDocument()
    expect(screen.getByText('Оценки и расписание')).toBeInTheDocument()
    expect(screen.getByText('Оценки')).toBeInTheDocument()
  })
})
