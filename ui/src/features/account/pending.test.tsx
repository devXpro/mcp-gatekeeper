import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { ALICE, mockHub } from '../../test/hub'

// A recovery link made for the signed-in person that still waits (docs/NATIVE.md, The notice): GET /api/me carries
// `pending_recovery`; the account and passkeys pages show a read-only banner with whom to ask, and no way to withdraw.

const bella = { ...ALICE, person: { id: 'per_bella33333333333', name: 'Bella', role: 'member' as const, superadmin: false } }
const pending = { created_by: { id: ALICE.person.id, name: 'Alice' }, expires_at: new Date(Date.now() + 5 * 3_600_000).toISOString() }

function open(path: string) {
  window.history.replaceState(null, '', path)
  return render(<GatekeeperApp />)
}

describe('a pending recovery link for the signed-in person', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it.each(['/account', '/account/passkeys'])('%s shows a read-only banner naming whom to ask', async (path) => {
    const hub = mockHub({ me: { ...bella, pending_recovery: pending } })
    open(path)
    const banner = await screen.findByRole('note')
    const until = new Intl.DateTimeFormat('ru-RU', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(
      new Date(pending.expires_at),
    )
    expect(banner).toHaveTextContent(`Alice создал(а) ссылку для восстановления вашего доступа (до ${until}). Если вы не просили, скажите Alice.`)
    // Read only: nothing in it to press.
    expect(banner.querySelector('button, a')).toBeNull()
    expect(hub.writes()).toEqual([])
  })

  it.each(['/account', '/account/passkeys'])('%s has no banner without the field', async (path) => {
    mockHub({ me: bella })
    open(path)
    expect(await screen.findByRole('link', { name: /^Ключи входа/ }).catch(() => screen.findByRole('button', { name: 'Добавить ключ входа' }))).toBeInTheDocument()
    expect(screen.queryByRole('note')).toBeNull()
  })

  it('has no banner for a link that expired meanwhile', async () => {
    mockHub({ me: { ...bella, pending_recovery: { ...pending, expires_at: new Date(Date.now() - 1000).toISOString() } } })
    open('/account')
    expect(await screen.findByRole('link', { name: /^Ключи входа/ })).toBeInTheDocument()
    expect(screen.queryByRole('note')).toBeNull()
  })
})
