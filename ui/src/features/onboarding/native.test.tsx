import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as AppLinks from '../../lib/applinks'
import { openAppLink } from '../../lib/applinks'
import type * as Passkeys from '../../lib/passkeys'
import { mockHub, token } from '../../test/hub'
import { ANDROID, IPAD, IPHONE, resetAgent, useAgent, WINDOWS } from '../../test/platform'

// /join for the links of docs/NATIVE.md: a device link («Подключить это устройство») and a recovery link (whose, who
// made it, and the consequences before the passkey prompt). Neither asks for a name or sends one. With `appLinks`,
// the first screen offers no app at all; the done screen of an invite, an owner's or a device link offers
// «Открыть в приложении» (`<scheme>://open?hub=…&kind=connect`, no token) and the App Store page, on an iPhone or iPad
// only; with `appLinks.android`, an Android phone gets «Открыть в приложении» alone. A recovery link and a first-run
// setup link never do.

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  createCredential: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))
vi.mock('../../lib/applinks', async (importOriginal) => ({ ...(await importOriginal<typeof AppLinks>()), openAppLink: vi.fn() }))

const T = token(42)

function openJoin(props: Parameters<typeof GatekeeperApp>[0] = {}) {
  window.history.replaceState(null, '', `/join#t=${T}`)
  return render(<GatekeeperApp {...props} />)
}

describe('join: device and recovery links', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.mocked(openAppLink).mockClear()
    resetAgent()
    window.history.replaceState(null, '', '/')
  })

  it('a device link connects this device to the person: no name step, the token alone', async () => {
    const hub = mockHub({ tokens: { [T]: { kind: 'device', name: 'Alice', account_name: 'Home' } } })
    openJoin()
    expect(await screen.findByRole('heading', { name: 'Подключить это устройство' })).toBeInTheDocument()
    expect(screen.getByText('Вы войдёте как Alice в семью «Home».')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'Шаг 1 из 2' })).toBeInTheDocument()
    // The address bar lost the token.
    expect(window.location.hash).toBe('')

    await userEvent.click(screen.getByRole('button', { name: 'Начать' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Создать ключ' }))
    expect(await screen.findByText('Это устройство подключено к «Home».')).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(hub.calls.find((c) => c.url === '/api/auth/register/begin')?.body).toEqual({ token: T })
  })

  it('a recovery link says whose it is, who made it and what happens, before the passkey prompt', async () => {
    const hub = mockHub({ tokens: { [T]: { kind: 'recovery', name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
    openJoin()
    expect(await screen.findByRole('heading', { name: 'Восстановление доступа' })).toBeInTheDocument()
    expect(screen.getByText('Вы войдёте как Bella в семью «Home».')).toBeInTheDocument()
    expect(screen.getByText('Ссылку выдал(а) Alice')).toBeInTheDocument()
    const list = screen.getByRole('list', { name: 'Что произойдёт' })
    expect(within(list).getByText('Bella: все старые ключи входа и сеансы удалятся на всех устройствах.')).toBeInTheDocument()
    expect(within(list).getByText('Аккаунт, роль, срок доступа, разрешения и подключения ChatGPT и Claude останутся.')).toBeInTheDocument()
    expect(within(list).getByText('Если вы не Bella, закройте страницу: ссылка не для вас.')).toBeInTheDocument()
    expect(hub.calls.some((c) => c.url.startsWith('/api/auth/register'))).toBe(false)

    await userEvent.click(screen.getByRole('button', { name: 'Дальше' }))
    expect(await screen.findByText('Пароля не будет. Новый ключ заменит все старые.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Создать ключ' }))
    expect(await screen.findByText('Доступ к «Home» восстановлен. Старые ключи входа больше не работают.')).toBeInTheDocument()
    expect(hub.calls.find((c) => c.url === '/api/auth/register/begin')?.body).toEqual({ token: T })
  })

  it('a dead recovery link says what to do', async () => {
    const hub = mockHub({ tokens: { [T]: { kind: 'recovery', name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
    openJoin()
    await userEvent.click(await screen.findByRole('button', { name: 'Дальше' }))
    hub.state.tokens = {}
    await userEvent.click(await screen.findByRole('button', { name: 'Создать ключ' }))
    expect(await screen.findByText('Ссылка не работает')).toBeInTheDocument()
    expect(screen.getByText('Она устарела, ей уже воспользовались или её заменили новой. Попросите того, кто восстанавливает вам доступ, прислать новую.')).toBeInTheDocument()
  })

  it('without appLinks the join page offers no app', async () => {
    useAgent(IPHONE)
    mockHub({ tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    openJoin()
    expect(await screen.findByRole('heading', { name: 'Вас зовут в семью «Home»' })).toBeInTheDocument()
    await finishJoin()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
  })

  const appLinks = { scheme: 'familyhub', appStoreUrl: 'https://apps.apple.com/app/id0000000000', name: 'AI Family Hub' }
  const STEPS: Record<string, string[]> = {
    member: ['Начать', 'Дальше', 'Создать ключ'],
    owner: ['Начать', 'Дальше', 'Дальше', 'Создать ключ'],
    device: ['Начать', 'Создать ключ'],
    recovery: ['Дальше', 'Создать ключ'],
  }

  /** Walks the welcome, name, family and passkey steps of whatever link was opened. */
  async function finishJoin(kind = 'member') {
    for (const name of STEPS[kind]) await userEvent.click(await screen.findByRole('button', { name }))
  }

  it.each(['member', 'owner', 'device', 'recovery'] as const)(
    'the first screen of a %s link has no app buttons, no copy button and no hint, even on an iPhone',
    async (kind) => {
      useAgent(IPHONE)
      mockHub({ tokens: { [T]: { kind, name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
      openJoin({ appLinks })
      await screen.findByRole('button', { name: kind === 'recovery' ? 'Дальше' : 'Начать' })
      expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
      expect(screen.queryByRole('button', { name: 'Копировать ссылку' })).toBeNull()
      expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
      expect(screen.queryByText(/Откроет приложение|только в приложение/)).toBeNull()
      expect(openAppLink).not.toHaveBeenCalled()
    },
  )

  it.each(['member', 'owner', 'device'] as const)('the done screen of a %s link on an iPhone opens the app with kind=connect: no token', async (kind) => {
    useAgent(IPHONE)
    mockHub({ tokens: { [T]: { kind, name: 'Bella', account_name: 'Home' } } })
    openJoin({ appLinks })
    await finishJoin(kind)
    await userEvent.click(await screen.findByRole('button', { name: 'Открыть в приложении' }))

    const url = String(vi.mocked(openAppLink).mock.calls[0][0])
    expect(url).toBe(`familyhub://open?hub=${encodeURIComponent(window.location.origin)}&kind=connect`)
    expect(url).not.toContain(T)
    expect(screen.getByRole('link', { name: 'Скачать в App Store' })).toHaveAttribute('href', 'https://apps.apple.com/app/id0000000000')
    expect(screen.queryByRole('button', { name: 'Копировать ссылку' })).toBeNull()
  })

  it('an iPad, which calls itself a Mac and has a touch screen, gets the buttons too', async () => {
    useAgent(IPAD, 5)
    mockHub({ tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    openJoin({ appLinks })
    await finishJoin()
    expect(await screen.findByRole('button', { name: 'Открыть в приложении' })).toBeInTheDocument()
  })

  it.each([
    ['Android', ANDROID, 0],
    ['Windows', WINDOWS, 0],
    ['a Mac without a touch screen', IPAD, 0],
  ] as const)('%s sees no app button on the done screen', async (_, ua, touch) => {
    useAgent(ua, touch)
    mockHub({ tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    openJoin({ appLinks })
    await finishJoin()
    expect(await screen.findByText('Вы в семье «Home». Осталось подключить сервисы к ChatGPT или Claude.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
  })

  describe('with `appLinks.android`: the app runs on Android phones too', () => {
    const android = { ...appLinks, android: true }

    it.each(['member', 'owner', 'device'] as const)(
      'the done screen of a %s link on Android opens the app with kind=connect, and has no App Store link',
      async (kind) => {
        useAgent(ANDROID)
        mockHub({ tokens: { [T]: { kind, name: 'Bella', account_name: 'Home' } } })
        openJoin({ appLinks: android })
        await finishJoin(kind)
        await userEvent.click(await screen.findByRole('button', { name: 'Открыть в приложении' }))
        const url = String(vi.mocked(openAppLink).mock.calls[0][0])
        expect(url).toBe(`familyhub://open?hub=${encodeURIComponent(window.location.origin)}&kind=connect`)
        expect(url).not.toContain(T)
        expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
        expect(screen.queryByRole('button', { name: 'Копировать ссылку' })).toBeNull()
      },
    )

    it('an iPhone keeps both buttons', async () => {
      useAgent(IPHONE)
      mockHub({ tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
      openJoin({ appLinks: android })
      await finishJoin()
      expect(await screen.findByRole('button', { name: 'Открыть в приложении' })).toBeInTheDocument()
      expect(screen.getByRole('link', { name: 'Скачать в App Store' })).toHaveAttribute('href', 'https://apps.apple.com/app/id0000000000')
    })

    it.each([
      ['Windows', WINDOWS, 0],
      ['a Mac without a touch screen', IPAD, 0],
    ] as const)('%s still sees no app button on the done screen', async (_, ua, touch) => {
      useAgent(ua, touch)
      mockHub({ tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
      openJoin({ appLinks: android })
      await finishJoin()
      expect(await screen.findByText('Вы в семье «Home». Осталось подключить сервисы к ChatGPT или Claude.')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
      expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
    })

    it('a recovery link on Android never offers the app', async () => {
      useAgent(ANDROID)
      mockHub({ tokens: { [T]: { kind: 'recovery', name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
      openJoin({ appLinks: android })
      await finishJoin('recovery')
      expect(await screen.findByText('Доступ к «Home» восстановлен. Старые ключи входа больше не работают.')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    })

    it('with only an App Store page the flag is dropped: Android sees nothing', async () => {
      useAgent(ANDROID)
      mockHub({ tokens: { [T]: { kind: 'device', name: 'Alice', account_name: 'Home' } } })
      openJoin({ appLinks: { appStoreUrl: 'https://apps.apple.com/app/id0000000000', android: true } })
      await finishJoin('device')
      expect(await screen.findByText('Это устройство подключено к «Home».')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
      expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
    })
  })

  it('a recovery link never offers the app, not even on its done screen on an iPhone', async () => {
    useAgent(IPHONE)
    mockHub({ tokens: { [T]: { kind: 'recovery', name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
    openJoin({ appLinks })
    await finishJoin('recovery')
    expect(await screen.findByText('Доступ к «Home» восстановлен. Старые ключи входа больше не работают.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
  })

  it.each([
    ['only a scheme', { scheme: 'familyhub' }, true, false],
    ['only an App Store page', { appStoreUrl: 'https://apps.apple.com/app/id0000000000' }, false, true],
    ['neither', {}, false, false],
  ] as const)('with %s, only that button shows', async (_, links, open, store) => {
    useAgent(IPHONE)
    mockHub({ tokens: { [T]: { kind: 'device', name: 'Alice', account_name: 'Home' } } })
    openJoin({ appLinks: links })
    await finishJoin('device')
    expect(await screen.findByText('Это устройство подключено к «Home».')).toBeInTheDocument()
    expect(!!screen.queryByRole('button', { name: 'Открыть в приложении' })).toBe(open)
    expect(!!screen.queryByRole('link', { name: 'Скачать в App Store' })).toBe(store)
  })

  it('an unusable scheme shows nothing', async () => {
    useAgent(IPHONE)
    mockHub({ tokens: { [T]: { kind: 'device', name: 'Alice', account_name: 'Home' } } })
    openJoin({ appLinks: { scheme: 'javascript', appStoreUrl: 'https://apps.apple.com/app/id0000000000' } })
    await finishJoin('device')
    expect(await screen.findByText('Это устройство подключено к «Home».')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    // The store page alone still shows: a usable part stays usable.
    expect(screen.getByRole('link', { name: 'Скачать в App Store' })).toBeInTheDocument()
  })
})
