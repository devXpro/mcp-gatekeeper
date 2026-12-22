import { useQuery } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ConnectSlots, ConsentSlots, ExtraCard, Resource } from '../../app/context'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { setLanguage } from '../../i18n'
import type { Account, Connection, ConsentTxn, Me, PermissionInfo } from '../../lib/types'
import { ALICE, mockHub } from '../../test/hub'

// Three small options for an application that adds a resource of its own to the pages: `connect.resourceName` (the
// name of a resource that is not in `resources`, wherever a connection's resource is named), `connect.useExtra` (the
// extra card from a hook, so it can read the application's own data) and `consent.Description` (the line under the
// consent title). Run in English.

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const resources: Resource[] = [{ id: 'notes', name: 'Notes', mcp_url: 'https://hub.example.com/mcp/notes', enabled: true }]
const catalog: PermissionInfo[] = [{ id: 'notes', title: 'Notes' }]
const everything: Resource = { id: 'everything', name: 'Workspace', title: 'Everything in one', mcp_url: 'https://hub.example.com/mcp/everything', enabled: true }

beforeEach(async () => {
  await setLanguage('en')
})
afterEach(async () => {
  await setLanguage('ru')
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

describe('connect.resourceName', () => {
  const bob = { id: 'per_bob3333333333333', name: 'Bob', role: 'member' as const, joined_at: '2026-11-02T10:00:00.000Z', you: false, access_until: null, permissions: ['notes'], active: true, recovery: null }
  const connection = (resource: Connection['resource'], grant_id: string, person = { id: bob.id, name: 'Bob' }): Connection => ({
    grant_id,
    resource,
    assistant: 'claude',
    client_name: 'Claude',
    person,
    created_at: '2026-12-05T10:00:00.000Z',
  })
  const slots = (names: Record<string, string> = { everything: 'Workspace' }): ConnectSlots => ({ resourceName: (id) => names[id] })

  it('names the connection of an unlisted resource in a member\'s sheet and its revoke confirmation', async () => {
    const state = mockHub({ connections: [connection('everything', 'g_1'), connection('notes', 'g_2'), connection('gone', 'g_3')] }).state
    ;(state.account.members ?? []).push(bob)
    window.history.replaceState(null, '', '/account')
    render(<GatekeeperApp resources={() => resources} connect={slots()} usePermissions={() => catalog} />)

    await userEvent.click(await screen.findByRole('button', { name: /^Bob/ }))
    const sheet = await screen.findByRole('dialog', { name: 'Bob' })
    await within(sheet).findAllByRole('button', { name: /^Disconnect Claude/ })
    // The listed resource keeps its name from `resources`, the unlisted one gets the application's, one nobody knows has none.
    const text = sheet.textContent ?? ''
    expect(text.match(/ClaudeWorkspace/g)).toHaveLength(1)
    expect(text.match(/ClaudeNotes/g)).toHaveLength(1)

    const buttons = within(sheet).getAllByRole('button', { name: /^Disconnect Claude/ })
    expect(buttons).toHaveLength(3)
    await userEvent.click(buttons[0])
    expect(await screen.findByRole('alertdialog')).toHaveTextContent('Disconnect Claude from “Workspace”?')
  })

  it('names them in the recovery notice too', async () => {
    const bobMe: Me = { person: { id: bob.id, name: 'Bob', role: 'member', superadmin: false }, account: ALICE.account }
    mockHub({
      me: { ...bobMe, recovery_notice: { at: '2026-12-08T16:40:00.000Z', by: { id: ALICE.person.id, name: 'Alice' } } },
      connections: [connection('everything', 'g_1')],
    })
    window.history.replaceState(null, '', '/account')
    render(<GatekeeperApp resources={() => resources} connect={slots()} />)

    const dialog = await screen.findByRole('dialog', { name: 'Access restored' })
    const list = await within(dialog).findByRole('region', { name: 'Your assistant connections' })
    expect(within(list).getByRole('listitem')).toHaveTextContent('ClaudeWorkspace · since')
  })

  it('without the option an unlisted resource is named by the API only, as before', async () => {
    mockHub({ connections: [connection({ id: 'everything', name: 'From the API' }, 'g_1'), connection('everything', 'g_2')] }).state.account.members?.push(bob)
    window.history.replaceState(null, '', '/account')
    render(<GatekeeperApp resources={() => resources} usePermissions={() => catalog} />)

    await userEvent.click(await screen.findByRole('button', { name: /^Bob/ }))
    const sheet = await screen.findByRole('dialog', { name: 'Bob' })
    await within(sheet).findAllByRole('button', { name: /^Disconnect Claude/ })
    const text = sheet.textContent ?? ''
    expect(text.match(/From the API/g)).toHaveLength(1)
    expect(text).not.toContain('Workspace')
  })

  it('the resources list wins over the option', async () => {
    mockHub({ connections: [connection('notes', 'g_1')] }).state.account.members?.push(bob)
    window.history.replaceState(null, '', '/account')
    render(<GatekeeperApp resources={() => resources} connect={slots({ notes: 'Not this' })} usePermissions={() => catalog} />)

    await userEvent.click(await screen.findByRole('button', { name: /^Bob/ }))
    const sheet = await screen.findByRole('dialog', { name: 'Bob' })
    await within(sheet).findAllByRole('button', { name: /^Disconnect Claude/ })
    expect(sheet).toHaveTextContent('Notes')
    expect(sheet).not.toHaveTextContent('Not this')
  })
})

describe('connect.useExtra', () => {
  const me: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
  const account: Account = { id: 'a_1', name: 'Home', members: [], invites: null }

  function serve() {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: RequestInfo | URL) => {
        const u = String(url)
        if (u === '/api/me') return json(200, me)
        if (u === '/api/account') return json(200, account)
        if (u === '/api/account/connections') return json(200, [])
        return json(404, { error: 'not_found' })
      }),
    )
  }
  beforeEach(() => {
    serve()
    Element.prototype.scrollIntoView = () => undefined
  })
  afterEach(() => {
    delete (Element.prototype as Partial<Element>).scrollIntoView
  })

  it('draws the card from a hook that reads the application\'s own data and re-renders when it arrives', async () => {
    const seen: (string | undefined)[] = []
    const useExtra = (a: Account | undefined): ExtraCard | undefined => {
      seen.push(a?.id)
      const data = useQuery({ queryKey: ['app-own'], queryFn: async () => ({ title: 'Everything from a query' }), enabled: !!a })
      return data.data ? { resource: { ...everything, title: data.data.title }, heading: 'One connector' } : undefined
    }
    render(<GatekeeperApp resources={() => resources} connect={{ useExtra }} />)
    window.history.replaceState(null, '', '/connect')

    expect(await screen.findByRole('region', { name: 'Everything from a query' })).toBeInTheDocument()
    expect(screen.getAllByRole('region').map((r) => r.getAttribute('aria-label'))).toEqual(['Notes', 'Everything from a query'])
    expect(screen.getByRole('heading', { level: 2, name: 'One connector' })).toBeInTheDocument()
    // It got the loaded account.
    expect(seen).toContain('a_1')
  })

  it('shows no card while the hook gives none', async () => {
    window.history.replaceState(null, '', '/connect')
    render(<GatekeeperApp resources={() => resources} connect={{ useExtra: () => undefined }} />)
    await screen.findByRole('region', { name: 'Notes' })
    expect(screen.getAllByRole('region')).toHaveLength(1)
  })

  it('takes the place of the extra function when both are given', async () => {
    window.history.replaceState(null, '', '/connect')
    const extra = vi.fn((): ExtraCard => ({ resource: { ...everything, title: 'From the function' } }))
    render(<GatekeeperApp resources={() => resources} connect={{ extra, useExtra: () => ({ resource: { ...everything, title: 'From the hook' } }) }} />)
    expect(await screen.findByRole('region', { name: 'From the hook' })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'From the function' })).toBeNull()
    expect(extra).not.toHaveBeenCalled()
  })

  it('the extra function still works on its own', async () => {
    window.history.replaceState(null, '', '/connect')
    render(<GatekeeperApp resources={() => resources} connect={{ extra: () => ({ resource: { ...everything, title: 'From the function' } }) }} />)
    expect(await screen.findByRole('region', { name: 'From the function' })).toBeInTheDocument()
  })
})

describe('consent.Description', () => {
  const me: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
  const txnOf = (resource: { id: string; description: string }): ConsentTxn => ({
    assistant: 'claude',
    client_name: 'Claude',
    client_kind: 'cimd',
    redirect_host: 'claude.ai',
    started_from: 'assistant',
    resource: { id: resource.id, name: 'Workspace', description: resource.description, tools: [{ name: 'notes_list', title: 'List notes', access: 'read' }] },
    account: { id: 'a_1', name: 'Home' },
    already_granted: false,
  })

  function serve(txn: ConsentTxn, consent: ConsentSlots) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: RequestInfo | URL) => {
        const u = String(url)
        if (u === '/api/me') return json(200, me)
        if (u === '/api/oauth/txn/txn_1') return json(200, txn)
        return json(404, { error: 'not_found' })
      }),
    )
    window.history.replaceState(null, '', '/consent?txn=txn_1')
    return render(<GatekeeperApp consent={consent} />)
  }

  it('replaces the server\'s description with the application\'s text and passes the resource', async () => {
    const Description = vi.fn(({ resource }: { resource: { id: string } }): ReactNode => (resource.id === 'everything' ? 'Our own words' : undefined))
    serve(txnOf({ id: 'everything', description: 'The server says this' }), { Description })
    expect(await screen.findByText('Our own words')).toBeInTheDocument()
    expect(screen.queryByText('The server says this')).toBeNull()
    expect(Description).toHaveBeenCalledWith({ resource: expect.objectContaining({ id: 'everything', name: 'Workspace', description: 'The server says this' }) })
  })

  it('keeps the server\'s description when it returns undefined', async () => {
    serve(txnOf({ id: 'notes', description: 'The server says this' }), { Description: ({ resource }) => (resource.id === 'everything' ? 'Our own words' : undefined) })
    expect(await screen.findByText('The server says this')).toBeInTheDocument()
    expect(screen.queryByText('Our own words')).toBeNull()
  })

  it('shows the text also when the server sent none, and may use hooks', async () => {
    const Own = ({ resource }: { resource: { id: string } }) => {
      const { t } = useTranslation()
      return resource.id === 'everything' ? t('consent.reads', { assistant: 'X' }) : undefined
    }
    serve(txnOf({ id: 'everything', description: '' }), { Description: Own })
    // The same i18n as the app: a key it knows, here the plain reads title.
    await waitFor(() => expect(screen.getByRole('main')).toHaveTextContent(/X/))
  })

  it('without the option the screen is as before', async () => {
    serve(txnOf({ id: 'notes', description: 'The server says this' }), {})
    expect(await screen.findByText('The server says this')).toBeInTheDocument()
  })
})
