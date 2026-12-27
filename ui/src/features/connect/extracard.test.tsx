import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ConnectSlots, ExtraCard, Resource } from '../../app/context'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { setLanguage } from '../../i18n'
import { configure } from '../../setup'
import { TEST_BRAND } from '../../test/brand'
import en from '../../i18n/en.json'
import type * as Clipboard from '../../lib/clipboard'
import { copyText } from '../../lib/clipboard'
import type { Account, Connection, Me } from '../../lib/types'

// The extra card of the connect page (ConnectSlots.extra): one more card after the list, under its own heading, with a
// title apart from the connector's name, a slot before the connect block, buttons that can be switched off with a
// reason, and a ChatGPT sheet that also asks for the name. Run in English.

vi.mock('../../lib/clipboard', async (importOriginal) => ({ ...(await importOriginal<typeof Clipboard>()), copyText: vi.fn(async () => true) }))

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const me: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
const account: Account = { id: 'a_1', name: 'Home', members: [], invites: null }
const resources: Resource[] = [{ id: 'notes', name: 'Notes', mcp_url: 'https://hub.example.com/mcp/notes', enabled: true }]
const EXTRA_URL = 'https://hub.example.com/mcp/everything'
const extraResource: Resource = {
  id: 'everything',
  name: 'Workspace',
  title: 'Everything in one',
  description: 'One connector instead of many',
  mcp_url: EXTRA_URL,
  enabled: true,
  connectNote: 'extra.note',
}

const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15'

const strings = {
  en: {
    'extra.intro': 'Connect them — and “Everything in one” covers all.',
    'extra.note': 'In Claude and ChatGPT it is called “{{name}}”.',
    'extra.off': 'Tick at least one service to connect.',
  },
}

describe('the extra card of the connect page', () => {
  let connections: Connection[]
  beforeEach(async () => {
    await setLanguage('en')
    vi.mocked(copyText).mockClear()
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
    vi.spyOn(window.navigator, 'userAgent', 'get').mockReturnValue(MAC)
  })
  afterEach(async () => {
    await setLanguage('ru')
    await configure({ brand: TEST_BRAND })
    vi.restoreAllMocks()
    Reflect.deleteProperty(window.navigator, 'maxTouchPoints')
    vi.unstubAllGlobals()
    delete (Element.prototype as Partial<Element>).scrollIntoView
    window.history.replaceState(null, '', '/')
  })

  async function renderApp(extra: ExtraCard | undefined, slots: Partial<ConnectSlots> = {}, at = '/connect') {
    await configure({ brand: TEST_BRAND, strings })
    window.history.replaceState(null, '', at)
    return render(<GatekeeperApp resources={() => resources} connect={{ extra: () => extra, ...slots }} />)
  }

  it('shows the card after the list under its heading, titled apart from the connector name', async () => {
    await renderApp({ resource: extraResource, heading: 'If your assistant takes one connector', introKey: 'extra.intro' })

    const card = await screen.findByRole('region', { name: 'Everything in one' })
    expect(within(card).getByRole('heading', { level: 2, name: 'Everything in one' })).toBeInTheDocument()
    expect(within(card).getByText('One connector instead of many')).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 2, name: 'If your assistant takes one connector' })).toBeInTheDocument()
    // After the module cards, in page order.
    const regions = screen.getAllByRole('region').map((r) => r.getAttribute('aria-label'))
    expect(regions).toEqual(['Notes', 'Everything in one'])
    // The page's sub-text is the extra card's own while it shows.
    expect(screen.getByText('Connect them — and “Everything in one” covers all.')).toBeInTheDocument()
    expect(screen.queryByText(en['connect.intro'])).toBeNull()
  })

  it('shows nothing extra without a card: the page is as before', async () => {
    await renderApp(undefined)
    await screen.findByRole('region', { name: 'Notes' })
    expect(screen.getAllByRole('region')).toHaveLength(1)
    expect(screen.getByText(en['connect.intro'])).toBeInTheDocument()
  })

  it('has a hairline instead of a heading when none is given', async () => {
    await renderApp({ resource: extraResource })
    await screen.findByRole('region', { name: 'Everything in one' })
    expect(screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual(['Notes', 'Everything in one'])
  })

  it('names the connector in the Claude link and the note, not the card title', async () => {
    await renderApp({ resource: extraResource })
    const card = await screen.findByRole('region', { name: 'Everything in one' })

    expect(within(card).getByText('In Claude and ChatGPT it is called “Workspace”.')).toBeInTheDocument()
    const claude = within(card).getByRole('link', { name: 'Connect in Claude' })
    const url = new URL(claude.getAttribute('href') ?? '')
    expect(url.searchParams.get('connectorName')).toBe('Workspace')
    expect(url.searchParams.get('connectorUrl')).toBe(EXTRA_URL)
  })

  it('draws the BodyStart slot inside the opened card, before the address', async () => {
    await renderApp({ resource: extraResource }, { BodyStart: ({ resource }) => <p>Ticks of {resource.id}</p> })
    const card = await screen.findByRole('region', { name: 'Everything in one' })
    const ticks = within(card).getByText('Ticks of everything')
    const address = within(card).getByLabelText('Connection address')
    expect(ticks.compareDocumentPosition(address) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    // Another card has no BodyStart of its own here: the slot gets every card, it is the application that decides.
    expect(within(await screen.findByRole('region', { name: 'Notes' })).getByText('Ticks of notes')).toBeInTheDocument()
  })

  it('shows its connections, those of its own resource only', async () => {
    connections = [
      { grant_id: 'g1', resource: 'everything', assistant: 'claude', client_name: '', person: { id: 'p_1', name: 'Alice' }, created_at: '2026-11-01T10:00:00Z' },
      { grant_id: 'g2', resource: 'notes', assistant: 'chatgpt', client_name: '', person: { id: 'p_1', name: 'Alice' }, created_at: '2026-11-01T10:00:00Z' },
    ]
    await renderApp({ resource: extraResource })
    const card = await screen.findByRole('region', { name: 'Everything in one' })
    expect(await within(card).findByRole('button', { name: /Disconnect/ })).toBeInTheDocument()
    expect(within(card).getAllByRole('button', { name: /Disconnect/ })).toHaveLength(1)
  })

  it('opens from its deep link when cards are collapsible', async () => {
    await renderApp({ resource: extraResource }, { collapsible: true }, '/connect#everything')
    const card = await screen.findByRole('region', { name: 'Everything in one' })
    expect(within(card).getByRole('button', { expanded: true })).toBeInTheDocument()
    expect(await within(card).findByLabelText('Connection address')).toHaveTextContent(EXTRA_URL)
    // The module card stays closed.
    expect(within(screen.getByRole('region', { name: 'Notes' })).queryByLabelText('Connection address')).toBeNull()
  })

  describe('with the assistant buttons switched off', () => {
    const off = { ...extraResource, connectOff: 'extra.off' }

    it('shows the reason in place of the hint, and no link leads anywhere', async () => {
      await renderApp({ resource: off })
      const card = await screen.findByRole('region', { name: 'Everything in one' })

      expect(within(card).getByText('Tick at least one service to connect.')).toBeInTheDocument()
      expect(within(card).queryByText(en['connect.hint'])).toBeNull()
      for (const name of ['Connect in ChatGPT', 'Connect in Claude']) {
        const link = within(card).getByRole('link', { name })
        expect(link).not.toHaveAttribute('href')
        expect(link).toHaveAttribute('aria-disabled', 'true')
        await userEvent.click(link)
      }
      // A switched-off button copies nothing and starts no connect flow.
      expect(copyText).not.toHaveBeenCalled()
      // The address stays visible and copyable.
      await userEvent.click(within(card).getByRole('button', { name: 'Copy' }))
      expect(copyText).toHaveBeenCalledWith(EXTRA_URL)
    })

    it('disables the ChatGPT button on a phone, so the sheet cannot open', async () => {
      vi.spyOn(window.navigator, 'userAgent', 'get').mockReturnValue(IPHONE)
      Object.defineProperty(window.navigator, 'maxTouchPoints', { value: 5, configurable: true })
      await renderApp({ resource: off })
      const card = await screen.findByRole('region', { name: 'Everything in one' })
      expect(within(card).getByRole('button', { name: 'Connect in ChatGPT' })).toBeDisabled()
    })
  })

  describe('the ChatGPT sheet', () => {
    beforeEach(() => {
      vi.spyOn(window.navigator, 'userAgent', 'get').mockReturnValue(IPHONE)
      Object.defineProperty(window.navigator, 'maxTouchPoints', { value: 5, configurable: true })
    })

    it('asks for the name too, each with its own copy button', async () => {
      await renderApp({ resource: extraResource })
      const card = await screen.findByRole('region', { name: 'Everything in one' })
      await userEvent.click(within(card).getByRole('button', { name: 'Connect in ChatGPT' }))
      const sheet = await screen.findByRole('dialog', { name: 'Connect in ChatGPT' })

      const step2 = within(sheet).getAllByRole('listitem')[1]
      expect(step2).toHaveTextContent('Enter the name “Workspace” and paste the address as the server URL')
      expect(within(step2).getByText('Name')).toBeInTheDocument()
      expect(within(step2).getByText('Server URL')).toBeInTheDocument()
      expect(within(step2).getByLabelText('Name')).toHaveTextContent('Workspace')
      expect(within(step2).getByLabelText('Connection address')).toHaveTextContent(EXTRA_URL)

      const [copyName, copyUrl] = within(step2).getAllByRole('button', { name: 'Copy' })
      await userEvent.click(copyName)
      expect(copyText).toHaveBeenLastCalledWith('Workspace')
      await userEvent.click(copyUrl)
      expect(copyText).toHaveBeenLastCalledWith(EXTRA_URL)
    })

    it('stays as today for a card without a title: the address only', async () => {
      await renderApp({ resource: { ...extraResource, title: undefined } })
      const card = await screen.findByRole('region', { name: 'Workspace' })
      await userEvent.click(within(card).getByRole('button', { name: 'Connect in ChatGPT' }))
      const sheet = await screen.findByRole('dialog', { name: 'Connect in ChatGPT' })
      const step2 = within(sheet).getAllByRole('listitem')[1]
      expect(step2).toHaveTextContent(en['connect.chatgpt.sheet.step2'])
      expect(within(step2).queryByText('Server URL')).toBeNull()
      expect(within(step2).getAllByRole('button', { name: 'Copy' })).toHaveLength(1)
    })
  })

  it('confirms a copy as the module cards do: the button says Copied and a toast follows', async () => {
    await renderApp({ resource: extraResource })
    const card = await screen.findByRole('region', { name: 'Everything in one' })
    await userEvent.click(within(card).getByRole('button', { name: 'Copy' }))
    expect(await within(card).findByRole('button', { name: 'Copied' })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Copied'))
  })
})
