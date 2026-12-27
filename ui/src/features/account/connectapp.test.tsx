import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as AppLinks from '../../lib/applinks'
import { openAppLink } from '../../lib/applinks'
import { mockHub } from '../../test/hub'
import { ANDROID, IPAD, IPHONE, resetAgent, useAgent, WINDOWS } from '../../test/platform'

// «Подключить приложение» on the passkeys page, only with `appLinks.scheme`: on an iPhone or iPad the app link itself, on
// a desktop a QR code of that link, on Android nothing, unless `appLinks.android` says the app runs there: then the app
// link like an iPhone, and the QR code's text says "phone". The link is `<scheme>://open?hub=<origin>&kind=connect`.

vi.mock('../../lib/applinks', async (importOriginal) => ({ ...(await importOriginal<typeof AppLinks>()), openAppLink: vi.fn() }))
// The QR code is drawn from `value`; the stand-in shows the value so a test can read what the code holds.
vi.mock('../../components/qrcode', () => ({
  QRCodeView: ({ value, label }: { value: string; label: string }) => <div role="img" aria-label={label} data-value={value} />,
}))

const LINK = () => `familyhub://open?hub=${encodeURIComponent(window.location.origin)}&kind=connect`
const appLinks = { scheme: 'familyhub', appStoreUrl: 'https://apps.apple.com/app/id0000000000' }

function renderPasskeys(props: Parameters<typeof GatekeeperApp>[0] = { appLinks }) {
  window.history.replaceState(null, '', '/account/passkeys')
  return render(<GatekeeperApp {...props} />)
}

describe('«Подключить приложение» on the passkeys page', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.mocked(openAppLink).mockClear()
    resetAgent()
    window.history.replaceState(null, '', '/')
  })

  it.each([
    ['an iPhone', IPHONE, 0],
    ['an iPad', IPAD, 5],
  ] as const)('on %s it is the app link, with no token and no QR code', async (_, ua, touch) => {
    useAgent(ua, touch)
    mockHub()
    renderPasskeys()
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить приложение' }))
    expect(openAppLink).toHaveBeenCalledExactlyOnceWith(LINK())
    expect(screen.queryByRole('img', { name: 'QR-код, который открывает приложение' })).toBeNull()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it.each([
    ['jsdom\'s own browser', undefined],
    ['Windows', WINDOWS],
  ] as const)('on a desktop (%s) it opens a QR code that holds the app link', async (_, ua) => {
    if (ua) useAgent(ua)
    mockHub()
    renderPasskeys()
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить приложение' }))
    const sheet = await screen.findByRole('dialog', { name: 'Подключить приложение' })
    expect(within(sheet).getByText(/Наведите камеру iPhone на код/)).toBeInTheDocument()
    const qr = await within(sheet).findByRole('img', { name: 'QR-код, который открывает приложение' })
    expect(qr).toHaveAttribute('data-value', LINK())
    expect(qr.getAttribute('data-value')).not.toMatch(/tok|[?&]t=|#/)
    expect(openAppLink).not.toHaveBeenCalled()
  })

  it('on Android nothing shows', async () => {
    useAgent(ANDROID)
    mockHub()
    renderPasskeys()
    expect(await screen.findByRole('button', { name: 'Добавить ключ входа' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить приложение' })).toBeNull()
  })

  describe('with `appLinks.android`: the app runs on Android phones too', () => {
    const android = { appLinks: { ...appLinks, android: true } }

    it.each([
      ['an Android phone', ANDROID, 0],
      ['an iPhone', IPHONE, 0],
      ['an iPad', IPAD, 5],
    ] as const)('on %s it is the app link, with no token and no QR code', async (_, ua, touch) => {
      useAgent(ua, touch)
      mockHub()
      renderPasskeys(android)
      await userEvent.click(await screen.findByRole('button', { name: 'Подключить приложение' }))
      expect(openAppLink).toHaveBeenCalledExactlyOnceWith(LINK())
      expect(screen.queryByRole('img', { name: 'QR-код, который открывает приложение' })).toBeNull()
      expect(screen.queryByRole('dialog')).toBeNull()
    })

    it('on a desktop the QR code says "phone", not "iPhone", and holds the same link', async () => {
      useAgent(WINDOWS)
      mockHub()
      renderPasskeys(android)
      await userEvent.click(await screen.findByRole('button', { name: 'Подключить приложение' }))
      const sheet = await screen.findByRole('dialog', { name: 'Подключить приложение' })
      expect(within(sheet).getByText('Наведите камеру телефона на код. Он откроет приложение, и оно войдёт через этот сайт.')).toBeInTheDocument()
      expect(within(sheet).queryByText(/iPhone/)).toBeNull()
      expect(await within(sheet).findByRole('img', { name: 'QR-код, который открывает приложение' })).toHaveAttribute('data-value', LINK())
      expect(openAppLink).not.toHaveBeenCalled()
    })

    it('without a usable scheme the flag is dropped: nothing on Android', async () => {
      useAgent(ANDROID)
      mockHub()
      renderPasskeys({ appLinks: { scheme: 'javascript', appStoreUrl: appLinks.appStoreUrl, android: true } })
      expect(await screen.findByRole('button', { name: 'Добавить ключ входа' })).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Подключить приложение' })).toBeNull()
    })
  })

  it.each([
    ['without appLinks', {}],
    ['with only an App Store page', { appLinks: { appStoreUrl: 'https://apps.apple.com/app/id0000000000' } }],
  ] as const)('%s nothing shows, on an iPhone', async (_, props) => {
    useAgent(IPHONE)
    mockHub()
    renderPasskeys(props)
    expect(await screen.findByRole('button', { name: 'Добавить ключ входа' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить приложение' })).toBeNull()
  })

  it('also shows where the server has no device links', async () => {
    useAgent(IPHONE)
    mockHub({ deviceLinks: null })
    renderPasskeys()
    expect(await screen.findByRole('button', { name: 'Подключить приложение' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить устройство' })).toBeNull()
  })
})
