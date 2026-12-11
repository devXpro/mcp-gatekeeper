import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Account, Connection, Me } from '../../lib/types'
import type { ConnectSlots, Resource } from '../../app/context'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { setLanguage } from '../../i18n'

// The connect block inside a service card (ConnectSlots.collapsibleConnect): closed by default with a summary line,
// open again when a connect flow started on the page returns, and on a `?connected` deep link. Run in English.

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const me: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
const resources: Resource[] = [
  { id: 'notes', name: 'Notes', mcp_url: 'https://hub.example.com/mcp/notes', enabled: true },
  { id: 'diary', name: 'Diary', mcp_url: 'https://hub.example.com/mcp/diary', enabled: true },
]
const account: Account = { id: 'a_1', name: 'Home', members: [], invites: null }

const conn = (id: string, assistant: string, resource = 'notes', client_name = ''): Connection => ({
  grant_id: id,
  resource,
  assistant,
  client_name,
  person: { id: 'p_1', name: 'Alice' },
  created_at: '2026-11-01T10:00:00Z',
})

const ADDRESS = 'Connection address'
const BLOCK = 'Assistants'

describe('collapsible connect block', () => {
  let connections: Connection[]
  beforeEach(async () => {
    await setLanguage('en')
    connections = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: RequestInfo | URL) => {
        const u = String(url)
        if (u === '/api/me') return json(200, me)
        if (u === '/api/account') return json(200, account)
        if (u === '/api/account/connections') return json(200, connections)
        return json(404, { error: 'not_found' })
      }),
    )
    Element.prototype.scrollIntoView = () => undefined
  })
  afterEach(async () => {
    await setLanguage('ru')
    vi.unstubAllGlobals()
    delete (Element.prototype as Partial<Element>).scrollIntoView
    window.history.replaceState(null, '', '/')
  })

  function renderApp(connect: Partial<ConnectSlots>, at = '/connect') {
    window.history.replaceState(null, '', at)
    return render(<GatekeeperApp resources={() => resources} connect={connect} />)
  }
  const card = (name: string) => screen.findByRole('region', { name })
  const header = (c: HTMLElement) => within(c).getByRole('button', { name: new RegExp(BLOCK) })
  const addressShown = (c: HTMLElement) => within(c).queryByLabelText(ADDRESS) !== null
  const returnToPage = () => window.dispatchEvent(new Event('focus'))

  it('starts closed in an opened card, with the summary, and a click opens and closes it', async () => {
    renderApp({ collapsibleConnect: true })

    const notes = await card('Notes')
    const toggle = header(notes)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(toggle).toHaveTextContent('Not connected')
    expect(addressShown(notes)).toBe(false)
    expect(within(notes).queryByText('Connections')).toBeNull()

    await userEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    const panel = document.getElementById(toggle.getAttribute('aria-controls') ?? '')
    expect(panel).not.toBeNull()
    expect(within(panel as HTMLElement).getByLabelText(ADDRESS)).toHaveTextContent('https://hub.example.com/mcp/notes')
    expect(within(panel as HTMLElement).getByText('Connections')).toBeInTheDocument()
    // The summary stays in the header while it is open.
    expect(toggle).toHaveTextContent('Not connected')

    await userEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    await waitFor(() => expect(addressShown(notes)).toBe(false))
  })

  it('toggles from the keyboard', async () => {
    renderApp({ collapsibleConnect: true })

    const notes = await card('Notes')
    const toggle = header(notes)
    toggle.focus()
    await userEvent.keyboard('{Enter}')
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    await userEvent.keyboard(' ')
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
  })

  it('changes nothing without the option: the block is always shown, with no toggle', async () => {
    renderApp({})

    const notes = await card('Notes')
    expect(addressShown(notes)).toBe(true)
    expect(within(notes).getByText('Connections')).toBeInTheDocument()
    expect(within(notes).queryByRole('button', { name: new RegExp(BLOCK) })).toBeNull()
    expect(within(notes).queryByText('Not connected')).toBeNull()
  })

  it('keeps cards collapsible on their own: the block sits inside an opened card', async () => {
    renderApp({ collapsible: true, collapsibleConnect: true })

    const notes = await card('Notes')
    expect(within(notes).queryByRole('button', { name: new RegExp(BLOCK) })).toBeNull()
    await userEvent.click(within(notes).getByRole('button', { name: 'Notes: details' }))
    expect(header(notes)).toHaveAttribute('aria-expanded', 'false')
    expect(addressShown(notes)).toBe(false)
  })

  it.each([
    ['one assistant', [conn('g1', 'claude')], 'Connected: Claude'],
    ['two assistants, sorted, one name each', [conn('g1', 'claude'), conn('g2', 'chatgpt'), conn('g3', 'claude')], 'Connected: ChatGPT, Claude'],
    ['another client by its own name', [conn('g1', 'other', 'notes', 'Desk')], 'Connected: Desk'],
    ['connections of another card do not count', [conn('g1', 'claude', 'diary')], 'Not connected'],
  ])('summarises %s', async (_name, list, text) => {
    connections = list
    renderApp({ collapsibleConnect: true })

    const notes = await card('Notes')
    await waitFor(() => expect(header(notes)).toHaveTextContent(text))
  })

  it('summarises a legacy Site key under one name', async () => {
    connections = [{ ...conn('lk_1', 'site'), label: 'My site' }]
    renderApp({ collapsibleConnect: true })

    const notes = await card('Notes')
    await waitFor(() => expect(header(notes)).toHaveTextContent('Connected: ChatGPT Site'))
  })

  it('opens again when the person returns from a connect flow started on the page', async () => {
    renderApp({ collapsibleConnect: true })

    const notes = await card('Notes')
    const toggle = header(notes)
    // Nothing pending: coming back to the window changes nothing.
    returnToPage()
    expect(toggle).toHaveAttribute('aria-expanded', 'false')

    await userEvent.click(toggle)
    await userEvent.click(within(notes).getByRole('link', { name: 'Connect in Claude' }))
    // The person closes the block while the assistant's tab is open, then comes back and a connection is there.
    await userEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    connections = [conn('g1', 'claude')]
    returnToPage()

    await waitFor(() => expect(toggle).toHaveAttribute('aria-expanded', 'true'))
    expect(addressShown(notes)).toBe(true)
    await waitFor(() => expect(toggle).toHaveTextContent('Connected: Claude'))
    expect(within(notes).getByText('Claude')).toBeInTheDocument()

    // Once only: the person closes it again and the next return leaves it closed.
    await userEvent.click(toggle)
    returnToPage()
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
  })

  it('opens the card of a pending flow too, and only that one', async () => {
    renderApp({ collapsible: true, collapsibleConnect: true })

    const notes = await card('Notes')
    const diary = await card('Diary')
    const cardToggle = within(notes).getByRole('button', { name: 'Notes: details' })
    await userEvent.click(cardToggle)
    await userEvent.click(header(notes))
    await userEvent.click(within(notes).getByRole('link', { name: 'Connect in ChatGPT' }))
    await userEvent.click(header(notes))
    await userEvent.click(cardToggle)
    await waitFor(() => expect(within(notes).queryByRole('button', { name: new RegExp(BLOCK) })).toBeNull())

    returnToPage()
    await waitFor(() => expect(cardToggle).toHaveAttribute('aria-expanded', 'true'))
    expect(header(notes)).toHaveAttribute('aria-expanded', 'true')
    expect(within(diary).getByRole('button', { name: 'Diary: details' })).toHaveAttribute('aria-expanded', 'false')
  })

  describe('deep links', () => {
    it('open the card of #<id> with its block closed', async () => {
      renderApp({ collapsible: true, collapsibleConnect: true }, '/connect#notes')

      const notes = await card('Notes')
      expect(header(notes)).toHaveAttribute('aria-expanded', 'false')
      expect(addressShown(notes)).toBe(false)
      expect(within(await card('Diary')).queryByRole('button', { name: new RegExp(BLOCK) })).toBeNull()
    })

    it('open the block too when the link says the person came from a connect flow', async () => {
      renderApp({ collapsible: true, collapsibleConnect: true }, '/connect?connected#notes')

      const notes = await card('Notes')
      expect(header(notes)).toHaveAttribute('aria-expanded', 'true')
      expect(addressShown(notes)).toBe(true)
    })

    it('open the block of a card that is not collapsible', async () => {
      renderApp({ collapsibleConnect: true }, '/connect?connected#diary')

      expect(header(await card('Diary'))).toHaveAttribute('aria-expanded', 'true')
      expect(header(await card('Notes'))).toHaveAttribute('aria-expanded', 'false')
    })

    it('leave everything alone without the option', async () => {
      renderApp({ collapsible: true }, '/connect?connected#notes')

      const notes = await card('Notes')
      expect(addressShown(notes)).toBe(true)
      expect(within(notes).queryByRole('button', { name: new RegExp(BLOCK) })).toBeNull()
    })
  })
})
