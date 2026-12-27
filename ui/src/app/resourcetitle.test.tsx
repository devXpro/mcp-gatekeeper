import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Account, Me } from '../lib/types'
import type { Resource } from './context'
import { GatekeeperApp } from './GatekeeperApp'

// Resources whose titles differ from their names (a hub that titles a module by its tab in the viewer's language): the
// pages show and sort by the title, and Claude's add dialog gets the name, which stays ASCII (Claude warns on each tool
// approval of a connector whose name is not). The names sort the other way round from the titles on purpose.

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const me: Me = { person: { id: 'p_1', name: 'Алиса', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Дом' } }

const account: Account & { modules: Resource[] } = {
  id: 'a_1',
  name: 'Дом',
  members: [{ id: 'p_1', name: 'Алиса', role: 'owner', joined_at: '2026-11-01T10:00:00Z', you: true }],
  invites: null,
  modules: [
    { id: 'diary', name: 'Agenda', title: 'Дневник', mcp_url: 'https://hub.example/mcp/diary', enabled: true },
    { id: 'browser', name: 'Browser', title: 'Браузер', mcp_url: 'https://hub.example/mcp/browser', enabled: true },
  ],
}

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockImplementation(async (input) => {
    const u = String(input)
    if (u === '/api/me') return json(200, me)
    if (u === '/api/account') return json(200, account)
    if (u === '/api/account/connections') {
      return json(200, [
        { grant_id: 'g_1', resource: 'diary', assistant: 'chatgpt', client_name: 'ChatGPT', person: { id: 'p_1', name: 'Алиса' }, created_at: '2026-11-20T10:00:00Z', last_used_at: null },
      ])
    }
    if (u === '/api/me/passkeys') return json(200, [])
    return json(404, { error: 'not_found' })
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

function renderAt(path: string) {
  window.history.replaceState(null, '', path)
  return render(<GatekeeperApp resources={(a) => (a as typeof account).modules} />)
}

describe('a resource with a title', () => {
  it('is titled and sorted by the title on the connect page, and Claude’s link carries its name', async () => {
    renderAt('/connect')
    const diary = await screen.findByRole('region', { name: 'Дневник' })
    const browser = screen.getByRole('region', { name: 'Браузер' })
    expect(browser.compareDocumentPosition(diary) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(diary).getByRole('link', { name: /Подключить в Claude/ })).toHaveAttribute(
      'href',
      'https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=Agenda&connectorUrl=https%3A%2F%2Fhub.example%2Fmcp%2Fdiary',
    )

    await userEvent.click(await within(diary).findByRole('button', { name: 'Отключить ChatGPT (Алиса)' }))
    expect(await screen.findByText('Отключить ChatGPT от «Дневник»?')).toBeInTheDocument()
  })

  it('is listed by the title on the delete page', async () => {
    renderAt('/account/delete')
    expect(await screen.findByText('Дневник')).toBeInTheDocument()
    expect(screen.getByText('Браузер')).toBeInTheDocument()
    expect(screen.queryByText('Agenda')).toBeNull()
  })
})
