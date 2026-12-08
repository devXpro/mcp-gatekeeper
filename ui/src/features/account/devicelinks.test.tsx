import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as AppLinks from '../../lib/applinks'
import type * as Clipboard from '../../lib/clipboard'
import { openAppLink } from '../../lib/applinks'
import { copyText } from '../../lib/clipboard'
import type * as Passkeys from '../../lib/passkeys'
import { mockHub } from '../../test/hub'

// «Подключить устройство» on the passkeys page (docs/NATIVE.md, Device links): shown only when the server has device
// links, step-up before the link is made, the QR code, the link and the time left, the pending links with «Отозвать»,
// the five-link limit, an expired link made again, the app's name on its passkeys, and the optional app links.

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  getAssertion: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))
vi.mock('../../lib/applinks', async (importOriginal) => ({ ...(await importOriginal<typeof AppLinks>()), openAppLink: vi.fn() }))
vi.mock('../../lib/clipboard', async (importOriginal) => ({ ...(await importOriginal<typeof Clipboard>()), copyText: vi.fn(async () => true) }))

function renderPasskeys(props: Parameters<typeof GatekeeperApp>[0] = {}) {
  window.history.replaceState(null, '', '/account/passkeys')
  return render(<GatekeeperApp {...props} />)
}

async function openSheet() {
  await userEvent.click(await screen.findByRole('button', { name: 'Подключить устройство' }))
  return screen.findByRole('dialog', { name: 'Подключить устройство' })
}

async function confirmStepUp() {
  const stepUp = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
  expect(stepUp).toHaveTextContent('Чтобы подключить устройство, нужен Face ID или Touch ID.')
  await userEvent.click(within(stepUp).getByRole('button', { name: /Подтвердить/ }))
}

describe('device links', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.mocked(openAppLink).mockClear()
    vi.mocked(copyText).mockClear()
    window.history.replaceState(null, '', '/')
  })

  it('is hidden when the server has no device links (404), and the page is as before', async () => {
    mockHub({ deviceLinks: null })
    renderPasskeys()
    expect(await screen.findByRole('button', { name: /^Mac/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Добавить ключ входа' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить устройство' })).toBeNull()
  })

  it('asks for a step-up, then shows the QR code, the link and the time left; the link waits in the list', async () => {
    const hub = mockHub()
    renderPasskeys()
    const sheet = await openSheet()
    await confirmStepUp()

    expect(await within(sheet).findByRole('img', { name: 'QR-код для устройства' })).toBeInTheDocument()
    expect(within(sheet).getByLabelText('Ссылка для устройства')).toHaveTextContent(/^https:\/\/hub\.example\.org\/join#t=tok0001x+$/)
    expect(within(sheet).getByText(/^Действует ещё 24\sч$/)).toBeInTheDocument()
    expect(within(sheet).getByText('Ссылка одноразовая: кто её откроет, тот войдёт как Alice. Не пересылайте её другим.')).toBeInTheDocument()
    // Without appLinks nothing about an app shows.
    expect(within(sheet).queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(within(sheet).queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
    // The POST was refused once (step-up), then made.
    expect(hub.calls.filter((c) => c.url === '/api/me/device-links' && c.method === 'POST')).toHaveLength(2)

    await userEvent.click(within(sheet).getByRole('button', { name: 'Готово' }))
    const pending = await screen.findByRole('region', { name: 'Ждут подключения' })
    expect(within(pending).getByText('Ссылка для устройства')).toBeInTheDocument()
    // fmtRelative: 24 hours from a clock read a moment before the link was made reads as tomorrow.
    expect(within(pending).getByText(/^Истекает (через 24\sч|завтра)$/)).toBeInTheDocument()
  })

  it('withdraws a pending link with «Отозвать»', async () => {
    const hub = mockHub({ deviceLinks: [{ id: 'inv_device2222222222', created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3_600_000).toISOString() }] })
    renderPasskeys()
    const pending = await screen.findByRole('region', { name: 'Ждут подключения' })
    await userEvent.click(within(pending).getByRole('button', { name: /^Отозвать ссылку для устройства/ }))
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Ждут подключения' })).toBeNull())
    expect(hub.writes()).toEqual(['DELETE /api/me/device-links/inv_device2222222222'])
    expect((await screen.findAllByText('Ссылка для устройства отозвана'))[0]).toBeInTheDocument()
  })

  it('says so when five links wait already (409 conflict)', async () => {
    const soon = new Date(Date.now() + 3_600_000).toISOString()
    const five = [1, 2, 3, 4, 5].map((n) => ({ id: `inv_device${n}222222222`, created_at: new Date().toISOString(), expires_at: soon }))
    mockHub({ deviceLinks: five, stepUp: true })
    renderPasskeys()
    const sheet = await openSheet()
    expect(await within(sheet).findByText('Уже ждут пять ссылок для устройств. Сначала отзовите одну из них.')).toBeInTheDocument()
    expect(within(sheet).queryByRole('img', { name: 'QR-код для устройства' })).toBeNull()
    expect(within(sheet).queryByRole('button', { name: 'Повторить' })).toBeNull()
  })

  it('cancelling the step-up closes the sheet without a link', async () => {
    const hub = mockHub()
    renderPasskeys()
    await openSheet()
    const stepUp = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
    await userEvent.click(within(stepUp).getByRole('button', { name: 'Отмена' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Подключить устройство' })).toBeNull())
    expect(hub.state.deviceLinks).toEqual([])
  })

  it('an expired link dims, says so and makes a new one', async () => {
    const hub = mockHub({ stepUp: true, linkTtlMs: -1000 })
    renderPasskeys()
    const sheet = await openSheet()
    expect(await within(sheet).findByText('Ссылка истекла')).toBeInTheDocument()
    expect(within(sheet).queryByLabelText('Ссылка для устройства')).toBeNull()
    hub.state.linkTtlMs = 24 * 3_600_000
    await userEvent.click(within(sheet).getByRole('button', { name: 'Создать новую' }))
    expect(await within(sheet).findByText(/^Действует ещё 24\sч$/)).toBeInTheDocument()
    expect(within(sheet).getByLabelText('Ссылка для устройства')).toHaveTextContent(/tok0002x+$/)
  })

  it('names the app on its passkeys, but a claimed app name never earns the application\'s own icon', async () => {
    mockHub({
      passkeys: [
        { id: 'pk_phone2222222222', name: 'AI Family Hub', created_at: '2026-12-01T10:00:00.000Z', last_used_at: null, app: 'AI Family Hub' },
        { id: 'pk_renamed22222222', name: 'Bella’s phone', created_at: '2026-12-01T10:00:00.000Z', last_used_at: null, app: 'AI Family Hub' },
        { id: 'pk_mac22222222222', name: 'Mac', created_at: '2026-12-01T10:00:00.000Z', last_used_at: null, app: null },
      ],
    })
    renderPasskeys()
    const claimed = await screen.findByRole('button', { name: /^AI Family Hub/ })
    expect(claimed).toHaveTextContent(/^AI Family HubСоздан 1 декабря$/)
    const renamed = screen.getByRole('button', { name: /^Bella’s phone/ })
    expect(renamed).toHaveTextContent('AI Family Hub · Создан 1 декабря')
    expect(screen.getByRole('button', { name: /^Mac/ })).toHaveTextContent(/^MacСоздан 1 декабря$/)
    // The generic key glyph for both rows that claim the app; the application's icon (a different glyph) nowhere.
    for (const row of [claimed, renamed]) {
      expect(row.querySelector('svg.lucide-key-round')).not.toBeNull()
      expect(row.querySelectorAll('svg')).toHaveLength(2) // the glyph and the chevron
    }
    expect(screen.getByRole('button', { name: /^Mac/ }).querySelector('svg.lucide-fingerprint')).not.toBeNull()
  })

  describe('«Открыть в приложении»', () => {
    const appLinks = { scheme: 'familyhub', appStoreUrl: 'https://apps.apple.com/app/id0000000000' }

    it('only opens the app: nothing is copied, the app link carries no token; «Скачать в App Store»', async () => {
      mockHub({ stepUp: true })
      renderPasskeys({ appLinks })
      const sheet = await openSheet()
      await userEvent.click(await within(sheet).findByRole('button', { name: 'Открыть в приложении' }))

      expect(copyText).not.toHaveBeenCalled()
      expect(openAppLink).toHaveBeenCalledWith('familyhub://open?hub=https%3A%2F%2Fhub.example.org&kind=device')
      expect(String(vi.mocked(openAppLink).mock.calls[0][0])).not.toContain('tok0001')
      expect(within(sheet).getByRole('link', { name: 'Скачать в App Store' })).toHaveAttribute('href', 'https://apps.apple.com/app/id0000000000')
    })

    it('copying is the explicit «Скопировать» of the link field; the hint says to paste it only into the app', async () => {
      mockHub({ stepUp: true })
      renderPasskeys({ appLinks })
      const sheet = await openSheet()
      expect(await within(sheet).findByText('Откроет приложение на этом хабе. Чтобы продолжить в нём, скопируйте ссылку и вставьте её только в приложение.')).toBeInTheDocument()
      // The sheet has the link field's own button, and no second copy button.
      expect(within(sheet).queryByRole('button', { name: 'Копировать ссылку' })).toBeNull()
      await userEvent.click(within(sheet).getByRole('button', { name: 'Скопировать' }))
      expect(copyText).toHaveBeenCalledWith(`https://hub.example.org/join#t=${'tok0001'.padEnd(43, 'x')}`)
      expect(openAppLink).not.toHaveBeenCalled()
    })

    it('names the application\'s app in the hint when the package knows it', async () => {
      mockHub({ stepUp: true })
      renderPasskeys({ appLinks: { ...appLinks, name: 'AI Family Hub' } })
      const sheet = await openSheet()
      expect(await within(sheet).findByText('Откроет приложение на этом хабе. Чтобы продолжить в нём, скопируйте ссылку и вставьте её только в приложение AI Family Hub.')).toBeInTheDocument()
    })
  })
})
