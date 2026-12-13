import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import ru from '../../i18n/ru.json'
import type { Account, Me } from '../../lib/types'
import { configure } from '../../setup'
import { TEST_BRAND } from '../../test/brand'
import { FamiliesSection } from '../admin/Families'
import { StepUpProvider } from '../auth/stepup'

// A name made only of invisible characters is refused by the form before anything is sent, with the reason, and a
// name that is stored that way is drawn as "Unnamed" (here in the test language, Russian). Characters are escapes, so
// this file carries no invisible character itself.

const ZERO_WIDTH = '\u{200b}\u{2060}'
const HANGUL_FILLER = '\u{3164}'

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

interface Call {
  method: string
  url: string
  body: unknown
}

const writes = (calls: Call[]) => calls.filter((c) => c.method !== 'GET')

describe('visible names', () => {
  const fetchMock = vi.fn<typeof fetch>()
  let calls: Call[]
  beforeEach(() => {
    calls = []
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    configure({ brand: TEST_BRAND })
    window.history.replaceState(null, '', '/')
  })

  function serve(me: Me, account: Account) {
    fetchMock.mockImplementation(async (input, init) => {
      const c: Call = { method: init?.method ?? 'GET', url: String(input), body: init?.body ? JSON.parse(String(init.body)) : undefined }
      calls.push(c)
      if (c.method === 'GET') {
        if (c.url === '/api/me') return json(200, me)
        if (c.url === '/api/account') return json(200, account)
        if (c.url === '/api/admin/accounts') return json(200, [])
        if (c.url === '/api/account/connections' || c.url === '/api/me/passkeys') return json(200, [])
        return json(404, { error: 'not_found' })
      }
      if (c.url === '/api/auth/stepup/begin' || c.url === '/api/auth/stepup/finish') return json(200, {})
      return json(200, { id: 'i_1', url: 'https://hub.example.com/join#t=x', expires_at: '2026-11-26T10:30:00Z' })
    })
  }

  const owner: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
  const member = { id: 'p_2', name: 'Bella', role: 'member' as const, joined_at: '2026-11-02T10:00:00Z', you: false }
  const account = (members: NonNullable<Account['members']>, invites: Account['invites'] = null): Account => ({
    id: 'a_1',
    name: 'Home',
    members: [{ id: 'p_1', name: 'Alice', role: 'owner', joined_at: '2026-11-01T10:00:00Z', you: true }, ...members],
    invites,
  })

  function renderAccount() {
    window.history.replaceState(null, '', '/account')
    return render(<GatekeeperApp resources={() => []} />)
  }

  it('the invite sheet says why a name with nothing visible is refused and sends nothing', async () => {
    serve(owner, account([]))
    renderAccount()
    await userEvent.click(await screen.findByRole('button', { name: ru['account.invite'] }))
    const sheet = await screen.findByRole('dialog')
    const field = within(sheet).getByLabelText(ru['invite.name'])
    await userEvent.type(field, ZERO_WIDTH)
    await userEvent.click(within(sheet).getByRole('button', { name: ru['invite.create'] }))
    expect(await within(sheet).findByText(ru['form.visible'])).toBeInTheDocument()
    expect(writes(calls)).toEqual([])

    // A name made of an emoji is a name.
    await userEvent.clear(field)
    await userEvent.type(field, '\u{1F3E0}')
    await userEvent.click(within(sheet).getByRole('button', { name: ru['invite.create'] }))
    await within(sheet).findByText(/hub\.example\.com/)
    expect(writes(calls)).toEqual([{ method: 'POST', url: '/api/account/invites', body: { name: '\u{1F3E0}' } }])
  })

  it('a stored name with nothing visible is drawn as "Unnamed"', async () => {
    serve(owner, account([{ ...member, name: ZERO_WIDTH }], [{ id: 'i_1', name: HANGUL_FILLER, role: 'member', expires_at: '2099-01-01T00:00:00Z' }]))
    renderAccount()
    const unnamed = ru['name.unnamed']
    // The member row and the invite row.
    expect(await screen.findAllByText(unnamed)).toHaveLength(2)
    expect(screen.queryByText('Bella')).toBeNull()
  })

  it('the new family form refuses a name or an owner with nothing visible', async () => {
    serve({ ...owner, person: { ...owner.person, superadmin: true } }, account([]))
    render(
      <QueryClientProvider client={new QueryClient()}>
        <StepUpProvider>
          <FamiliesSection />
        </StepUpProvider>
      </QueryClientProvider>,
    )
    await userEvent.click(await screen.findByRole('button', { name: ru['admin.family.create'] }))
    const sheet = await screen.findByRole('dialog')
    await userEvent.type(within(sheet).getByLabelText(ru['admin.family.name']), ZERO_WIDTH)
    await userEvent.type(within(sheet).getByLabelText(ru['admin.family.owner']), HANGUL_FILLER)
    await userEvent.click(within(sheet).getByRole('button', { name: ru['admin.family.create.button'] }))
    expect(await within(sheet).findAllByText(ru['form.visible'])).toHaveLength(2)
    expect(writes(calls)).toEqual([])
  })
})
