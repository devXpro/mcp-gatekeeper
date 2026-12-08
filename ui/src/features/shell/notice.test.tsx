import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { ALICE, mockHub } from '../../test/hub'

// «Доступ восстановлен» (docs/NATIVE.md, The notice): GET /api/me carries `recovery_notice` after a recovery; the shell
// shows who and when once, over the page, and acknowledges it with DELETE /api/me/recovery-notice.

const bella = { ...ALICE, person: { id: 'per_bella33333333333', name: 'Bella', role: 'member' as const, superadmin: false } }

describe('recovery notice', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('is shown once, then acknowledged', async () => {
    const hub = mockHub({ me: { ...bella, recovery_notice: { at: '2026-12-08T16:40:00.000Z', by: { id: ALICE.person.id, name: 'Alice' } } } })
    window.history.replaceState(null, '', '/account')
    render(<GatekeeperApp />)

    const notice = await screen.findByRole('dialog', { name: 'Доступ восстановлен' })
    const when = new Intl.DateTimeFormat('ru-RU', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(
      new Date('2026-12-08T16:40:00.000Z'),
    )
    expect(notice).toHaveTextContent(`Alice восстановил(а) ваш доступ ${when}. Старые ключи входа и сеансы удалены.`)
    await userEvent.click(within(notice).getByRole('button', { name: 'Понятно' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Доступ восстановлен' })).toBeNull())
    expect(hub.writes()).toEqual(['DELETE /api/me/recovery-notice'])
    expect(hub.state.me.recovery_notice).toBeUndefined()

    // Moving on (and reading /api/me again) shows it no more.
    await userEvent.click(await screen.findByRole('link', { name: /^Ключи входа/ }))
    expect(await screen.findByRole('button', { name: 'Добавить ключ входа' })).toBeInTheDocument()
    expect(screen.queryByRole('dialog', { name: 'Доступ восстановлен' })).toBeNull()
    expect(hub.writes()).toEqual(['DELETE /api/me/recovery-notice'])
  })

  it('is not there without a notice', async () => {
    const hub = mockHub({ me: bella })
    window.history.replaceState(null, '', '/account')
    render(<GatekeeperApp />)
    expect(await screen.findByRole('link', { name: /^Ключи входа/ })).toBeInTheDocument()
    expect(screen.queryByRole('dialog', { name: 'Доступ восстановлен' })).toBeNull()
    expect(hub.writes()).toEqual([])
  })
})
