import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as Passkeys from '../../lib/passkeys'
import type { Session } from '../../lib/types'
import { mockHub, token } from '../../test/hub'

// «Где выполнен вход» (/account/sessions, docs/NATIVE.md, Sessions): the rows in the UI's words (never the server's
// English label), this device marked, «Выйти» per row (this one signs out; another one asks for a step-up, then
// DELETE), «Выйти на других устройствах» moved here with the rotation handled, and the fallbacks of a server without
// the sessions list.

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  getAssertion: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))

const ago = (ms: number) => new Date(Date.now() - ms).toISOString()

function sessions(): Session[] {
  return [
    {
      id: 'ses_laptop2222222222',
      kind: 'browser',
      label: 'Chrome on Mac',
      client: 'Chrome',
      platform: 'Mac',
      created_at: '2026-12-07T08:10:00.000Z',
      last_seen_at: ago(0),
      expires_at: ago(-86_400_000),
      current: true,
    },
    {
      id: 'ses_phone22222222222',
      kind: 'app',
      label: 'AI Family Hub on iPhone',
      client: 'AI Family Hub',
      platform: 'iPhone',
      created_at: '2026-12-05T16:40:00.000Z',
      last_seen_at: ago(5 * 60_000),
      expires_at: ago(-86_400_000),
      current: false,
    },
    {
      id: 'ses_unknown222222222',
      kind: 'app',
      label: 'App',
      client: null,
      platform: null,
      created_at: '2026-12-04T16:40:00.000Z',
      last_seen_at: ago(3 * 3_600_000),
      expires_at: ago(-86_400_000),
      current: false,
    },
    {
      id: 'ses_tablet222222222',
      kind: 'browser',
      label: 'Browser on iPad',
      client: null,
      platform: 'iPad',
      created_at: '2026-12-03T16:40:00.000Z',
      last_seen_at: ago(3 * 3_600_000),
      expires_at: ago(-86_400_000),
      current: false,
    },
  ]
}

function renderAt(path: string) {
  window.history.replaceState(null, '', path)
  return render(<GatekeeperApp />)
}

const list = () => screen.findByRole('heading', { level: 1, name: 'Где выполнен вход' })

describe('sessions', () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('lists the sessions in its own words, this device first and marked', async () => {
    // A day in the year of the dates below: one of another year is drawn with its year.
    vi.setSystemTime(new Date('2026-12-08T17:00:00.000Z'))
    mockHub({ sessions: sessions() })
    renderAt('/account/sessions')
    await list()
    const rows = await screen.findAllByRole('button', { name: /^Выйти: / })
    expect(rows.map((b) => b.getAttribute('aria-label'))).toEqual([
      'Выйти: Chrome на Mac',
      'Выйти: AI Family Hub на iPhone',
      'Выйти: Приложение',
      'Выйти: Браузер на iPad',
    ])
    expect(screen.getByText('Это устройство')).toBeInTheDocument()
    expect(screen.getByText(/^активность 5\sмин назад · с 5 декабря$/)).toBeInTheDocument()
    // The server's English label is never shown.
    expect(screen.queryByText('AI Family Hub on iPhone')).toBeNull()
    expect(screen.queryByText(/Chrome on Mac/)).toBeNull()
  })

  it('ends another session after a step-up', async () => {
    const hub = mockHub({ sessions: sessions() })
    renderAt('/account/sessions')
    await userEvent.click(await screen.findByRole('button', { name: 'Выйти: AI Family Hub на iPhone' }))
    const confirm = await screen.findByRole('alertdialog', { name: 'Выйти на «AI Family Hub на iPhone»?' })
    await userEvent.click(within(confirm).getByRole('button', { name: 'Выйти' }))
    const stepUp = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
    expect(stepUp).toHaveTextContent('Чтобы завершить вход на другом устройстве, нужен ключ входа.')
    await userEvent.click(within(stepUp).getByRole('button', { name: /Подтвердить/ }))

    await waitFor(() => expect(screen.queryByRole('button', { name: 'Выйти: AI Family Hub на iPhone' })).toBeNull())
    expect(hub.writes()).toEqual(['DELETE /api/me/sessions/ses_phone22222222222', 'DELETE /api/me/sessions/ses_phone22222222222'])
    expect((await screen.findAllByText('Вход на «AI Family Hub на iPhone» завершён'))[0]).toBeInTheDocument()
  })

  it('a session that ended meanwhile (404) is said so and the list is read again', async () => {
    const hub = mockHub({ sessions: sessions(), stepUp: true })
    renderAt('/account/sessions')
    await userEvent.click(await screen.findByRole('button', { name: 'Выйти: Браузер на iPad' }))
    hub.state.sessions = (hub.state.sessions ?? []).filter((s) => s.id !== 'ses_tablet222222222')
    await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Выйти' }))
    expect((await screen.findAllByText('Этого уже нет.'))[0]).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Выйти: Браузер на iPad' })).toBeNull())
  })

  it('«Выйти» on this device signs out', async () => {
    const hub = mockHub({ sessions: sessions() })
    renderAt('/account/sessions')
    await userEvent.click(await screen.findByRole('button', { name: 'Выйти: Chrome на Mac' }))
    await waitFor(() => expect(window.location.pathname).toBe('/login'))
    expect(hub.writes()).toEqual(['POST /api/auth/logout'])
  })

  it('«Выйти на других устройствах» lives here: step-up, then only this device stays, under its new id', async () => {
    const hub = mockHub({ sessions: sessions() })
    renderAt('/account/sessions')
    await userEvent.click(await screen.findByRole('button', { name: 'Выйти на других устройствах' }))
    await userEvent.click(within(await screen.findByRole('alertdialog', { name: 'Выйти на всех других устройствах?' })).getByRole('button', { name: 'Выйти' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })).getByRole('button', { name: /Подтвердить/ }))

    await waitFor(() => expect(screen.getAllByRole('button', { name: /^Выйти: / })).toHaveLength(1))
    expect(hub.state.sessions?.map((s) => s.id)).toEqual(['ses_rotated222222222'])
    expect(screen.queryByRole('button', { name: 'Выйти на других устройствах' })).toBeNull()
    expect(hub.writes()).toEqual(['POST /api/me/sessions/revoke', 'POST /api/me/sessions/revoke'])
  })

  it('a rotation answer with a session token (a native client’s) changes nothing and the token is never kept', async () => {
    const hub = mockHub({ sessions: sessions(), stepUp: true, rotationBody: true })
    renderAt('/account/sessions')
    await userEvent.click(await screen.findByRole('button', { name: 'Выйти на других устройствах' }))
    await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Выйти' }))
    expect((await screen.findAllByText('Другие устройства вышли из хаба'))[0]).toBeInTheDocument()
    await waitFor(() => expect(screen.getAllByRole('button', { name: /^Выйти: / })).toHaveLength(1))
    expect(document.body.innerHTML).not.toContain(token(999))
    expect(JSON.stringify(window.localStorage)).not.toContain(token(999))
    expect(hub.state.sessions).toHaveLength(1)
  })

  it('the account page links here with the count; the passkeys page no longer signs out other devices', async () => {
    mockHub({ sessions: sessions() })
    renderAt('/account')
    const row = await screen.findByRole('link', { name: /^Где выполнен вход/ })
    expect(row).toHaveAttribute('href', '/account/sessions')
    await waitFor(() => expect(row).toHaveTextContent('Где выполнен вход4'))

    await userEvent.click(screen.getByRole('link', { name: /^Ключи входа/ }))
    expect(await screen.findByRole('button', { name: 'Добавить ключ входа' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Выйти на других устройствах' })).toBeNull()
  })

  it('without the sessions list (404) the account page has no row and the passkeys page keeps «Выйти на других устройствах»', async () => {
    mockHub({ sessions: null })
    renderAt('/account')
    expect(await screen.findByRole('link', { name: /^Ключи входа/ })).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('link', { name: /^Где выполнен вход/ })).toBeNull())

    await userEvent.click(screen.getByRole('link', { name: /^Ключи входа/ }))
    expect(await screen.findByRole('button', { name: 'Выйти на других устройствах' })).toBeInTheDocument()
  })
})
