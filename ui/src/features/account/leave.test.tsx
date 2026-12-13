import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import i18n from '../../i18n'
import type * as Passkeys from '../../lib/passkeys'
import type { Account, Me, Member, SelfDelete } from '../../lib/types'
import { configure } from '../../setup'
import { TEST_BRAND } from '../../test/brand'
import { ALICE, mockHub } from '../../test/hub'

// "Delete my account" (people.Options.SelfDelete), in English: the row shows only when GET /api/account carries
// `self_delete`. Allowed: a sheet says what goes and what stays, the person types their own name, confirms with a
// passkey, and lands on the farewell page. The last owner is pointed to "Delete everything", the hub's administrator is
// told why not, and a refusal that arrives with the answer (another owner left meanwhile) switches the sheet to it.

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  getAssertion: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))

const BELLA: Me = { person: { id: 'per_bella33333333333', name: 'Bella', role: 'member', superadmin: false }, account: ALICE.account }
const DANA: Me = { person: { id: 'per_dana333333333333', name: 'Dana', role: 'owner', superadmin: false }, account: ALICE.account }

const row = (me: Me): Member => ({ id: me.person.id, name: me.person.name, role: me.person.role, joined_at: '2026-11-02T10:00:00.000Z', you: true })

function account(me: Me, selfDelete?: SelfDelete): Account {
  return { id: ALICE.account.id, name: ALICE.account.name, members: [row(me)], invites: null, ...(selfDelete ? { self_delete: selfDelete } : {}) }
}

function renderAccount() {
  window.history.replaceState(null, '', '/account')
  return render(<GatekeeperApp />)
}

async function openSheet() {
  await userEvent.click(await screen.findByRole('button', { name: 'Delete my account' }))
  return screen.findByRole('dialog', { name: 'Delete my account' })
}

const LAST_OWNER =
  'You\'re the last owner of the “The Example Family” family, and a family can\'t stay without an owner. To leave, delete the whole family with “Delete everything”.'

describe('delete my account', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en')
  })
  afterEach(async () => {
    vi.unstubAllGlobals()
    configure({ brand: TEST_BRAND })
    await i18n.changeLanguage('ru')
    window.history.replaceState(null, '', '/')
  })

  it('without self_delete nothing shows', async () => {
    const hub = mockHub({ me: BELLA, account: account(BELLA) })
    renderAccount()
    // The people come from GET /api/account, which would carry self_delete.
    expect(await screen.findByText('Bella (you)')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete my account' })).toBeNull()
    expect(hub.writes()).toEqual([])
  })

  it('a member types their name, confirms with a passkey and sees the farewell', async () => {
    const hub = mockHub({ me: BELLA, account: account(BELLA, 'allowed') })
    renderAccount()
    expect(await screen.findByText('Removes you from the “The Example Family” family. The family and its data stay.')).toBeInTheDocument()

    const sheet = await openSheet()
    expect(within(sheet).getByText('You\'ll leave the “The Example Family” family')).toBeInTheDocument()
    expect(within(sheet).getByText(/^Your passkeys, your sign-ins on every device and your ChatGPT and Claude connections are deleted\. The family and its data stay\./)).toBeInTheDocument()
    const button = within(sheet).getByRole('button', { name: 'Delete my account' })
    expect(button).toBeDisabled()
    const field = within(sheet).getByLabelText('Type your name: Bella')
    await userEvent.type(field, 'bella')
    expect(button).toBeDisabled()
    await userEvent.clear(field)
    await userEvent.type(field, ' Bella ')
    expect(button).toBeEnabled()
    expect(hub.writes()).toEqual([])

    await userEvent.click(button)
    const stepUp = await screen.findByRole('dialog', { name: 'Confirm it\'s you' })
    expect(stepUp).toHaveTextContent('To delete your account, confirm with Face ID or Touch ID.')
    await userEvent.click(within(stepUp).getByRole('button', { name: /Confirm/ }))

    expect(await screen.findByText('Your account is deleted')).toBeInTheDocument()
    expect(screen.getByText('You\'re signed out, and the family carries on without you. Thank you for being with us.')).toBeInTheDocument()
    expect(window.location.pathname + window.location.search).toBe('/account/deleted?me=1')
    expect(hub.writes()).toEqual(['DELETE /api/me', 'DELETE /api/me'])
    const deletes = hub.calls.filter((c) => c.method === 'DELETE')
    expect(deletes.map((c) => c.body)).toEqual([{ confirm: 'Bella' }, { confirm: 'Bella' }])
  })

  it('the last owner is pointed to "Delete everything", without a call', async () => {
    const hub = mockHub({ me: DANA, account: account(DANA, 'last_owner') })
    renderAccount()
    const sheet = await openSheet()
    expect(sheet).toHaveTextContent(LAST_OWNER)
    expect(within(sheet).queryByRole('textbox')).toBeNull()
    await userEvent.click(within(sheet).getByRole('link', { name: 'Delete everything' }))
    await waitFor(() => expect(window.location.pathname).toBe('/account/delete'))
    expect(hub.writes()).toEqual([])
  })

  it('the last owner of an application without "Delete everything" gets the explanation alone', async () => {
    configure({ brand: TEST_BRAND, accountDelete: false })
    mockHub({ me: DANA, account: account(DANA, 'last_owner') })
    renderAccount()
    const sheet = await openSheet()
    expect(sheet).toHaveTextContent(LAST_OWNER)
    expect(within(sheet).queryByRole('link', { name: 'Delete everything' })).toBeNull()
    await userEvent.click(within(sheet).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete my account' })).toBeNull())
  })

  it('the hub administrator is told why not', async () => {
    const hub = mockHub({ account: account(ALICE, 'superadmin') })
    renderAccount()
    const sheet = await openSheet()
    expect(sheet).toHaveTextContent('You run this hub. Your access is managed on the server, so your account can\'t be deleted here.')
    expect(within(sheet).queryByRole('textbox')).toBeNull()
    expect(within(sheet).queryByRole('link', { name: 'Delete everything' })).toBeNull()
    expect(hub.writes()).toEqual([])
  })

  it('a refusal in the answer switches the sheet to it', async () => {
    const hub = mockHub({ me: DANA, account: account(DANA, 'allowed') })
    renderAccount()
    const sheet = await openSheet()
    await userEvent.type(within(sheet).getByLabelText('Type your name: Dana'), 'Dana')
    // The other owner left meanwhile.
    hub.state.account = account(DANA, 'last_owner')
    await userEvent.click(within(sheet).getByRole('button', { name: 'Delete my account' }))
    expect(await within(sheet).findByText(/^You're the last owner of the/)).toBeInTheDocument()
    expect(within(sheet).getByRole('link', { name: 'Delete everything' })).toBeInTheDocument()
    expect(hub.writes()).toEqual(['DELETE /api/me'])
    expect(window.location.pathname).toBe('/account')
  })
})
