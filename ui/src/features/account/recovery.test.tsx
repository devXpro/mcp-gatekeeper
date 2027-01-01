import { render, screen, waitFor, within } from '@testing-library/react'
import { nothing } from '../../lib/screen'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { FamiliesSection } from '../admin/Families'
import type * as Passkeys from '../../lib/passkeys'
import type { Member, PermissionInfo } from '../../lib/types'
import { ALICE, mockHub } from '../../test/hub'

// «Восстановить доступ» (docs/NATIVE.md, Recovery links): the person sheet exists without a permission catalog when the
// member rows carry `recovery`; the consequences come before the link; step-up, then the link with «Отозвать»; a live
// link on the row with «Отозвать»; 403 recovery_refused explained; the superadmin restores an owner from the families
// section. Without the `recovery` field the people list is exactly as before.

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  getAssertion: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))

const alice: Member = { id: ALICE.person.id, name: 'Alice', role: 'owner', joined_at: '2026-11-01T10:00:00.000Z', you: true, recovery: null }
const bella: Member = { id: 'per_bella33333333333', name: 'Bella', role: 'member', joined_at: '2026-11-02T10:00:00.000Z', you: false, recovery: null }
const dana: Member = { id: 'per_dana333333333333', name: 'Dana', role: 'owner', joined_at: '2026-11-03T10:00:00.000Z', you: false, recovery: null }

function account(members: Member[]) {
  return { id: ALICE.account.id, name: ALICE.account.name, members, invites: null }
}

function renderAccount(props: Parameters<typeof GatekeeperApp>[0] = {}) {
  window.history.replaceState(null, '', '/account')
  return render(<GatekeeperApp {...props} />)
}

async function confirmStepUp(action: string) {
  const stepUp = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
  expect(stepUp).toHaveTextContent(`Чтобы ${action}, нужен ключ входа.`)
  await userEvent.click(within(stepUp).getByRole('button', { name: /Подтвердить/ }))
}

describe('recovery links', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('without a catalog: a tap opens the person, the consequences come first, then step-up and the link', async () => {
    const hub = mockHub({ account: account([alice, bella]) })
    renderAccount()

    expect(await screen.findByText('Нажмите на человека, чтобы восстановить ему доступ или удалить его, на приглашение — чтобы отозвать.')).toBeInTheDocument()
    await userEvent.click(await screen.findByRole('button', { name: /^Bella/ }))
    const person = await screen.findByRole('dialog', { name: 'Bella' })
    // Without a catalog: no access sections, but the person's sheet with recovery and removal.
    expect(within(person).queryByRole('region', { name: 'Что доступно' })).toBeNull()
    expect(within(person).getByRole('button', { name: 'Удалить из семьи' })).toBeInTheDocument()
    await userEvent.click(within(person).getByRole('button', { name: 'Восстановить доступ' }))

    const sheet = await screen.findByRole('dialog', { name: 'Восстановить доступ' })
    const consequences = within(sheet).getByRole('list', { name: 'Что произойдёт' })
    expect(within(consequences).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'Bella: все старые ключи входа и сеансы удалятся на всех устройствах.',
      'Аккаунт, роль, срок доступа, разрешения и подключения ChatGPT и Claude останутся.',
      'Ссылка сработает один раз и действует 24 часа. Новая ссылка заменяет прежнюю.',
      'Это попадёт в журнал семьи, а Bella увидит, кто и когда восстановил доступ.',
      'Передайте её лично: кто её откроет, тот войдёт как Bella.',
    ])
    expect(hub.writes()).toEqual([])

    await userEvent.click(within(sheet).getByRole('button', { name: 'Создать ссылку восстановления' }))
    await confirmStepUp('восстановить доступ (Bella)')
    expect(await within(sheet).findByRole('img', { name: 'QR-код ссылки восстановления' })).toBeInTheDocument()
    expect(within(sheet).getByLabelText('Ссылка восстановления')).toHaveTextContent(/^https:\/\/hub\.example\.org\/join#t=tok0001x+$/)
    expect(within(sheet).getByText(/^Действует ещё 24\sч$/)).toBeInTheDocument()
    expect(within(sheet).getByText('Ссылка одноразовая. Передайте её лично: кто её откроет, тот войдёт как Bella.')).toBeInTheDocument()
    expect(hub.writes()).toEqual(['POST /api/account/members/per_bella33333333333/recovery', 'POST /api/account/members/per_bella33333333333/recovery'])

    // «Отозвать» in the sheet withdraws it.
    await userEvent.click(within(sheet).getByRole('button', { name: 'Отозвать ссылку' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Восстановить доступ' })).toBeNull())
    expect(hub.writes().at(-1)).toBe('DELETE /api/account/members/per_bella33333333333/recovery')
    expect(hub.state.account.members?.find((m) => m.id === bella.id)?.recovery).toBeNull()
  })

  it('the recovery link of the issuer\'s sheet is never offered to «Открыть в приложении», even with an app', async () => {
    mockHub({ account: account([alice, bella]), stepUp: true })
    renderAccount({ appLinks: { scheme: 'familyhub' } })
    await userEvent.click(await screen.findByRole('button', { name: /^Bella/ }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Bella' })).getByRole('button', { name: 'Восстановить доступ' }))
    const sheet = await screen.findByRole('dialog', { name: 'Восстановить доступ' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Создать ссылку восстановления' }))
    expect(await within(sheet).findByLabelText('Ссылка восстановления')).toBeInTheDocument()
    expect(within(sheet).queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(within(sheet).queryByText(/Откроет приложение/)).toBeNull()
  })

  it('a live link shows on the row, with «Отозвать»', async () => {
    const live = { id: 'inv_recover222222222', created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 5 * 3_600_000).toISOString(), created_by: { id: ALICE.person.id, name: 'Alice' } }
    const hub = mockHub({ account: account([alice, { ...bella, recovery: live }]) })
    renderAccount()
    const row = await screen.findByRole('button', { name: /^Bella/ })
    expect(row).toHaveTextContent(/Член семьи · Ссылка восстановления · истекает через 5\sч/)
    await userEvent.click(screen.getByRole('button', { name: 'Отозвать ссылку восстановления: Bella' }))
    await waitFor(() => expect(screen.getByRole('button', { name: /^Bella/ })).toHaveTextContent('Член семьи · с 2 ноября'))
    expect(screen.queryByRole('button', { name: 'Отозвать ссылку восстановления: Bella' })).toBeNull()
    expect(hub.writes()).toEqual(['DELETE /api/account/members/per_bella33333333333/recovery'])
  })

  it('a co-owner is restored too; a refusal (403 recovery_refused) is explained and not retried', async () => {
    const hub = mockHub({ account: account([alice, dana]), stepUp: true, unrecoverable: [dana.id] })
    renderAccount()
    await userEvent.click(await screen.findByRole('button', { name: /^Dana/ }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Dana' })).getByRole('button', { name: 'Восстановить доступ' }))
    const sheet = await screen.findByRole('dialog', { name: 'Восстановить доступ' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Создать ссылку восстановления' }))
    expect(await within(sheet).findByRole('alert')).toHaveTextContent(
      'Этому человеку нельзя восстановить доступ отсюда. Себе и администратору хаба доступ так не восстановить, а закрытый доступ сначала нужно продлить.',
    )
    expect(hub.writes()).toEqual(['POST /api/account/members/per_dana333333333333/recovery'])
  })

  it('never for yourself, and nothing without the recovery field: a tap offers the removal as before', async () => {
    const { recovery: _a, ...plainAlice } = alice
    const { recovery: _b, ...plainBella } = bella
    mockHub({ account: account([plainAlice, plainBella]) })
    renderAccount()
    expect(await screen.findByText('Нажмите на человека или приглашение, чтобы удалить его.')).toBeInTheDocument()
    await userEvent.click(await screen.findByRole('button', { name: /^Bella/ }))
    expect(await screen.findByRole('alertdialog', { name: 'Удалить Bella из семьи?' })).toBeInTheDocument()
    expect(screen.queryByRole('dialog', { name: 'Bella' })).toBeNull()
    // Your own row opens nothing.
    expect(screen.getByText('Alice (вы)').closest('button')).toBeNull()
  })

  it('with a catalog: the member sheet has «Восстановить доступ» next to the access sections', async () => {
    const catalog: PermissionInfo[] = [{ id: 'res-a', title: 'Lamp' }]
    const withAccess = { ...bella, access_until: null, permissions: ['all'], active: true }
    mockHub({ account: account([{ ...alice, access_until: null, permissions: ['all'], active: true }, withAccess]) })
    renderAccount({ usePermissions: () => catalog })
    await userEvent.click(await screen.findByRole('button', { name: /^Bella/ }))
    const person = await screen.findByRole('dialog', { name: 'Bella' })
    expect(within(person).getByRole('region', { name: 'Что доступно' })).toBeInTheDocument()
    expect(within(person).getByRole('button', { name: 'Восстановить доступ' })).toBeInTheDocument()
  })

  it('the superadmin restores an owner of another family from the families section', async () => {
    const hub = mockHub({
      stepUp: true,
      adminAccounts: [
        { id: 'acc_carlos2222222222', name: 'The Carlos Family', members: 3, created_at: '2026-11-02T10:00:00.000Z', owners: [{ id: 'per_carlos2222222222', name: 'Carlos', recovery: null }] },
        { id: 'acc_old22222222222222', name: 'Old Family', members: 1, created_at: '2026-11-02T10:00:00.000Z' },
      ],
    })
    window.history.replaceState(null, '', '/admin')
    render(<GatekeeperApp routes={[{ path: 'admin', element: <FamiliesSection />, handle: { page: 'admin', depth: 0, reads: nothing } }]} />)

    await userEvent.click(await screen.findByRole('button', { name: /^The Carlos Family/ }))
    const family = await screen.findByRole('dialog', { name: 'The Carlos Family' })
    const owners = within(family).getByRole('region', { name: 'Владельцы' })
    await userEvent.click(within(owners).getByRole('button', { name: 'Восстановить доступ: Carlos' }))
    const sheet = await screen.findByRole('dialog', { name: 'Восстановить доступ' })
    expect(within(sheet).getByText('Carlos получит новую ссылку для входа. Когда её откроют:')).toBeInTheDocument()
    await userEvent.click(within(sheet).getByRole('button', { name: 'Создать ссылку восстановления' }))
    expect(await within(sheet).findByLabelText('Ссылка восстановления')).toHaveTextContent(/join#t=tok0001x+$/)
    await userEvent.click(within(sheet).getByRole('button', { name: 'Готово' }))
    expect(hub.writes()).toEqual(['POST /api/admin/owners/per_carlos2222222222/recovery'])

    // The live link shows on the owner's row, with «Отозвать».
    await userEvent.click(await screen.findByRole('button', { name: /^The Carlos Family/ }))
    const again = await screen.findByRole('dialog', { name: 'The Carlos Family' })
    await waitFor(() => expect(within(again).getByRole('button', { name: 'Восстановить доступ: Carlos' })).toHaveTextContent(/Ссылка восстановления · истекает/))
    await userEvent.click(within(again).getByRole('button', { name: 'Отозвать ссылку восстановления: Carlos' }))
    await waitFor(() => expect(hub.state.adminAccounts[0].owners?.[0].recovery).toBeNull())
    expect(hub.writes().at(-1)).toBe('DELETE /api/admin/owners/per_carlos2222222222/recovery')

    // A family without `owners` (no recovery on the server) shows no owners section.
    await userEvent.keyboard('{Escape}')
    await userEvent.click(await screen.findByRole('button', { name: /^Old Family/ }))
    const old = await screen.findByRole('dialog', { name: 'Old Family' })
    expect(within(old).queryByRole('region', { name: 'Владельцы' })).toBeNull()
  })
})
