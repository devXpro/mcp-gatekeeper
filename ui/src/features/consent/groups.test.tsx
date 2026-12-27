import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type { ConsentSlots } from '../../app/context'
import { setLanguage } from '../../i18n'
import type { ConsentTool, ConsentTxn, Me } from '../../lib/types'

// The consent screen of a resource that holds several services (every tool has a `group`): one collapsible row per
// service, collapsed to start with, a count line with the right plural, reads before writes, and a callout that names
// the services that act. A resource without groups is the plain screen of today; one with no tools at all is the
// "nothing ticked" screen, which has no Allow and whose Cancel denies.

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const me: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }

const tool = (name: string, access: 'read' | 'write', group?: string): ConsentTool => ({ name, title: `Title of ${name}`, access, ...(group ? { group } : {}) })

const txnOf = (tools: ConsentTool[]): ConsentTxn => ({
  assistant: 'claude',
  client_name: 'Claude',
  client_kind: 'cimd',
  redirect_host: 'claude.ai',
  started_from: 'assistant',
  resource: { id: 'everything', name: 'Workspace', description: 'The services you ticked', tools },
  account: { id: 'a_1', name: 'Home' },
  already_granted: false,
})

const grouped = [
  tool('notes_list', 'read', 'Notes'),
  tool('notes_add', 'write', 'Notes'),
  tool('notes_search', 'read', 'Notes'),
  tool('photos_list', 'read', 'Photos'),
  tool('calendar_list', 'read', 'Calendar'),
  tool('calendar_add', 'write', 'Calendar'),
  tool('calendar_move', 'write', 'Calendar'),
]

describe('the consent screen of a resource with groups', () => {
  const fetchMock = vi.fn<typeof fetch>()
  beforeEach(async () => {
    await setLanguage('en')
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
    window.history.replaceState(null, '', '/consent?txn=txn_1')
  })
  afterEach(async () => {
    await setLanguage('ru')
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  function serve(txn: ConsentTxn, consent?: ConsentSlots) {
    fetchMock.mockImplementation(async (url, init) => {
      const u = String(url)
      if (u === '/api/me') return json(200, me)
      if (u === '/api/oauth/txn/txn_1') return json(200, txn)
      if (u === '/api/oauth/txn/txn_1/deny' && init?.method === 'POST') return json(200, { redirect_url: 'https://claude.ai/callback?error=access_denied' })
      return json(404, { error: 'not_found' })
    })
    return render(<GatekeeperApp consent={consent} />)
  }
  const row = (name: RegExp) => screen.findByRole('button', { name })

  it('lists the services collapsed, with a count line each, in the order the server sent them', async () => {
    serve(txnOf(grouped))
    const rows = [await row(/^Notes/), await row(/^Photos/), await row(/^Calendar/)]
    expect(rows.map((r) => r.textContent)).toEqual(['Notes3 tools · 1 changes things', 'Photos1 tool · read only', 'Calendar3 tools · 2 change things'])
    for (const r of rows) expect(r).toHaveAttribute('aria-expanded', 'false')
    // Nothing of a tool shows until its service is opened; the plain screen's sections are not there.
    expect(screen.queryByText('Title of notes_list')).toBeNull()
    expect(screen.queryByText('Allowed to see')).toBeNull()
  })

  it('opens a service with a click: reads first, then writes, and closes it again', async () => {
    serve(txnOf(grouped))
    const calendar = await row(/^Calendar/)
    await userEvent.click(calendar)
    expect(calendar).toHaveAttribute('aria-expanded', 'true')
    const panel = document.getElementById(calendar.getAttribute('aria-controls') ?? '') as HTMLElement
    const titles = within(panel).getAllByText(/^Title of/).map((x) => x.textContent)
    expect(titles).toEqual(['Title of calendar_list', 'Title of calendar_add', 'Title of calendar_move'])
    expect(within(panel).getAllByText('Changes')).toHaveLength(2)
    expect(within(panel).getAllByText('Reads')).toHaveLength(1)
    // The other services stay closed.
    expect(screen.queryByText('Title of notes_list')).toBeNull()

    await userEvent.click(calendar)
    await waitFor(() => expect(screen.queryByText('Title of calendar_list')).toBeNull())
  })

  it('puts a service’s reads before its writes whatever the order sent', async () => {
    serve(txnOf([tool('a_write', 'write', 'Notes'), tool('a_read', 'read', 'Notes')]))
    await userEvent.click(await row(/^Notes/))
    expect((await screen.findAllByText(/^Title of/)).map((x) => x.textContent)).toEqual(['Title of a_read', 'Title of a_write'])
  })

  it('names the services that act in a callout, and not the read-only ones', async () => {
    serve(txnOf(grouped))
    const note = await screen.findByRole('note')
    expect(note).toHaveTextContent('Claude will be able to act for you')
    expect(note).toHaveTextContent('In: Notes and Calendar.')
    expect(note).not.toHaveTextContent('Photos')
    expect(note).toHaveTextContent(/change or send something on your behalf/)
  })

  it('has no callout when nothing writes', async () => {
    serve(txnOf([tool('a', 'read', 'Notes'), tool('b', 'read', 'Photos')]))
    await row(/^Notes/)
    expect(screen.queryByRole('note')).toBeNull()
  })

  it('takes the plural forms of the language: Russian counts and verbs', async () => {
    await setLanguage('ru')
    serve(txnOf([...grouped, tool('c', 'write', 'Calendar'), tool('d', 'write', 'Calendar'), tool('e', 'write', 'Calendar')]))
    const rows = [await row(/^Notes/), await row(/^Photos/), await row(/^Calendar/)]
    expect(rows.map((r) => r.textContent)).toEqual(['Notes3 инструмента · 1 меняет', 'Photos1 инструмент · только смотрит', 'Calendar6 инструментов · 5 меняют'])
    expect(screen.getByRole('note')).toHaveTextContent('сможет действовать за вас')
    expect(screen.getByRole('note')).toHaveTextContent('В сервисах: Notes и Calendar.')
  })

  it('says “only read” in the plural form too: Russian “1 инструмент · только смотрит”, “2 инструмента · только смотрят”', async () => {
    await setLanguage('ru')
    serve(txnOf([tool('a', 'read', 'One'), tool('b', 'read', 'Two'), tool('c', 'read', 'Two')]))
    expect((await row(/^One/)).textContent).toBe('One1 инструмент · только смотрит')
    expect((await row(/^Two/)).textContent).toBe('Two2 инструмента · только смотрят')
  })

  it('draws the application’s icon for a service when it gives one', async () => {
    const GroupTile = ({ group }: { group: string }): ReactNode => <span data-testid="tile">{group[0]}</span>
    serve(txnOf(grouped), { GroupTile })
    await row(/Notes/)
    expect(screen.getAllByTestId('tile').map((t) => t.textContent)).toEqual(['N', 'P', 'C'])
  })

  it('still allows and denies as before', async () => {
    serve(txnOf(grouped))
    expect(await screen.findByRole('button', { name: 'Allow' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Deny' })).toBeEnabled()
  })

  it('looks as today without groups: reads and writes in two sections, no service rows', async () => {
    serve(txnOf([tool('list', 'read'), tool('add', 'write')]))
    expect(await screen.findByText('Title of list')).toBeInTheDocument()
    expect(screen.getByText('Title of add')).toBeInTheDocument()
    expect(screen.getByText('Claude will be able to see')).toBeInTheDocument()
    expect(screen.getByText('Claude will be able to act for you')).toBeInTheDocument()
    expect(screen.queryByRole('note')).toBeNull()
    expect(screen.queryByRole('button', { name: /tools/ })).toBeNull()
  })

  describe('with no tools at all', () => {
    it('says nothing is ticked, with no Allow and a link to the services page', async () => {
      serve(txnOf([]))
      expect(await screen.findByText('Nothing is ticked yet')).toBeInTheDocument()
      expect(screen.getByText(/There is nothing to show Claude here yet/)).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Allow' })).toBeNull()
      expect(screen.getByRole('link', { name: 'Open services' })).toHaveAttribute('href', '/connect')
    })

    it('links to the page the application names', async () => {
      serve(txnOf([]), { emptyTo: '/connect#everything' })
      expect(await screen.findByRole('link', { name: 'Open services' })).toHaveAttribute('href', '/connect#everything')
    })

    it('treats a missing tool list the same', async () => {
      const txn = txnOf([])
      txn.resource.tools = null
      serve(txn)
      expect(await screen.findByText('Nothing is ticked yet')).toBeInTheDocument()
    })

    it('Cancel answers deny, as the normal Deny does', async () => {
      serve(txnOf([]))
      const assign = vi.fn()
      vi.spyOn(window, 'location', 'get').mockReturnValue({ ...window.location, assign } as unknown as Location)
      await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
      await waitFor(() => expect(assign).toHaveBeenCalledWith('https://claude.ai/callback?error=access_denied'))
      expect(fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/deny'))).toHaveLength(1)
      expect(fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/approve'))).toHaveLength(0)
      vi.restoreAllMocks()
    })
  })
})
