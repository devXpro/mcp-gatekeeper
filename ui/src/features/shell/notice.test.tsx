import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as Passkeys from '../../lib/passkeys'
import type { Connection } from '../../lib/types'
import { ALICE, mockHub } from '../../test/hub'

// «Доступ восстановлен» (docs/NATIVE.md, The notice): GET /api/me carries `recovery_notice` after a recovery; the shell
// shows who and when once, over the page, and acknowledges it with DELETE /api/me/recovery-notice. It lists the
// person's own AI connections (a recovery keeps them) with «Отключить все».

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  getAssertion: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))

const bella = { ...ALICE, person: { id: 'per_bella33333333333', name: 'Bella', role: 'member' as const, superadmin: false } }

describe('recovery notice', () => {
  afterEach(() => {
    vi.useRealTimers()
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

  describe('the person\'s AI connections', () => {
    const notice = { at: '2026-12-08T16:40:00.000Z', by: { id: ALICE.person.id, name: 'Alice' } }
    const bellaRef = { id: bella.person.id, name: 'Bella' }
    const connections: Connection[] = [
      { grant_id: 'g_chatgpt', resource: { id: 'mail', name: 'Mail' }, assistant: 'chatgpt', client_name: 'ChatGPT', person: bellaRef, created_at: '2026-12-01T10:00:00.000Z' },
      { grant_id: 'g_claude', resource: { id: 'mail', name: 'Mail' }, assistant: 'claude', client_name: 'Claude', person: bellaRef, created_at: '2026-12-05T10:00:00.000Z' },
      { grant_id: 'g_other', resource: { id: 'mail', name: 'Mail' }, assistant: 'claude', client_name: 'Claude', person: { id: 'per_dana333333333333', name: 'Dana' }, created_at: '2026-12-02T10:00:00.000Z' },
    ]

    async function openNotice(patch: Parameters<typeof mockHub>[0] = {}) {
      const hub = mockHub({ me: { ...bella, recovery_notice: notice }, connections, ...patch })
      window.history.replaceState(null, '', '/account')
      render(<GatekeeperApp />)
      return { hub, dialog: await screen.findByRole('dialog', { name: 'Доступ восстановлен' }) }
    }

    it('lists only the person\'s own connections, with what and since when, and says they stay', async () => {
      // A day in the year of the dates below: one of another year is drawn with its year.
      vi.setSystemTime(new Date('2026-12-08T17:00:00.000Z'))
      const { dialog } = await openNotice()
      const list = await within(dialog).findByRole('region', { name: 'Ваши подключения ассистентов' })
      const items = within(list).getAllByRole('listitem')
      expect(items.map((li) => li.textContent)).toEqual(['ChatGPTMail · с 1 декабря', 'ClaudeMail · с 5 декабря'])
      expect(list).toHaveTextContent(
        'Подключения остаются и после восстановления доступа, в том числе сделанные кем-то другим, пока у него был доступ. Они остаются, пока их не отключат.',
      )
      expect(within(dialog).queryByText(/Dana/)).toBeNull()
    })

    it('«Отключить все» asks, then ends every one of them through the connections route', async () => {
      const { hub, dialog } = await openNotice()
      await userEvent.click(await within(dialog).findByRole('button', { name: 'Отключить все' }))
      const confirm = await screen.findByRole('alertdialog')
      expect(confirm).toHaveTextContent('Отключить всех ваших ассистентов?')
      // Nothing is revoked before the answer.
      expect(hub.writes()).toEqual([])
      await userEvent.click(within(confirm).getByRole('button', { name: 'Отключить все' }))

      await waitFor(() => expect(within(dialog).queryByRole('region', { name: 'Ваши подключения ассистентов' })).toBeNull())
      expect(hub.writes()).toEqual(['DELETE /api/account/connections/g_chatgpt', 'DELETE /api/account/connections/g_claude'])
      // Someone else's connection is left alone.
      expect(hub.state.connections.map((c) => c.grant_id)).toEqual(['g_other'])
      expect((await screen.findAllByText('Все подключения отключены'))[0]).toBeInTheDocument()
    })

    it('cancelling the question revokes nothing', async () => {
      const { hub, dialog } = await openNotice()
      await userEvent.click(await within(dialog).findByRole('button', { name: 'Отключить все' }))
      await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Отмена' }))
      expect(hub.writes()).toEqual([])
      expect(hub.state.connections).toHaveLength(3)
    })

    it('asks for the step-up when the route does, and carries on after it', async () => {
      const { hub, dialog } = await openNotice({ connectionsStepUp: true })
      await userEvent.click(await within(dialog).findByRole('button', { name: 'Отключить все' }))
      await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Отключить все' }))
      const stepUp = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
      expect(stepUp).toHaveTextContent('Чтобы отключить всех ваших ассистентов, нужен ключ входа.')
      await userEvent.click(within(stepUp).getByRole('button', { name: /Подтвердить/ }))
      await waitFor(() => expect(hub.state.connections.map((c) => c.grant_id)).toEqual(['g_other']))
    })

    it('shows nothing about connections when the person has none', async () => {
      const { dialog } = await openNotice({ connections: [connections[2]] })
      await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Понятно' })).toBeInTheDocument())
      expect(within(dialog).queryByRole('region', { name: 'Ваши подключения ассистентов' })).toBeNull()
      expect(within(dialog).queryByRole('button', { name: 'Отключить все' })).toBeNull()
    })
  })
})
