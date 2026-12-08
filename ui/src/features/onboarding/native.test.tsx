import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as AppLinks from '../../lib/applinks'
import type * as Clipboard from '../../lib/clipboard'
import { openAppLink } from '../../lib/applinks'
import { copyText } from '../../lib/clipboard'
import type * as Passkeys from '../../lib/passkeys'
import { mockHub, token } from '../../test/hub'

// /join for the links of docs/NATIVE.md: a device link («Подключить это устройство») and a recovery link (whose, who
// made it, and the consequences before the passkey prompt). Neither asks for a name or sends one. With `appLinks`,
// «Открыть в приложении» only opens `<scheme>://open?hub=…&kind=…` (no token, nothing copied; a recovery link gets none),
// and the page's link is copied by its own explicit button.

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  createCredential: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))
vi.mock('../../lib/applinks', async (importOriginal) => ({ ...(await importOriginal<typeof AppLinks>()), openAppLink: vi.fn() }))
vi.mock('../../lib/clipboard', async (importOriginal) => ({ ...(await importOriginal<typeof Clipboard>()), copyText: vi.fn(async () => true) }))

const T = token(42)

function openJoin(props: Parameters<typeof GatekeeperApp>[0] = {}) {
  window.history.replaceState(null, '', `/join#t=${T}`)
  return render(<GatekeeperApp {...props} />)
}

describe('join: device and recovery links', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.mocked(openAppLink).mockClear()
    vi.mocked(copyText).mockClear()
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
    mockHub({ tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    openJoin()
    expect(await screen.findByRole('heading', { name: 'Вас зовут в семью «Home»' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
  })

  const appLinks = { scheme: 'familyhub', appStoreUrl: 'https://apps.apple.com/app/id0000000000' }

  it.each([
    ['member', 'invite'],
    ['device', 'device'],
  ] as const)('with appLinks, a %s link opens the app with kind=%s: never the token, never the clipboard', async (kind, hint) => {
    mockHub({ tokens: { [T]: { kind, name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
    openJoin({ appLinks })
    await userEvent.click(await screen.findByRole('button', { name: 'Открыть в приложении' }))

    expect(copyText).not.toHaveBeenCalled()
    const url = String(vi.mocked(openAppLink).mock.calls[0][0])
    expect(url).toBe(`familyhub://open?hub=${encodeURIComponent(window.location.origin)}&kind=${hint}`)
    expect(url).not.toContain(T)
    expect(url).not.toMatch(/[?&]t=/)
    expect(screen.getByRole('link', { name: 'Скачать в App Store' })).toHaveAttribute('href', 'https://apps.apple.com/app/id0000000000')
  })

  it.each(['member', 'device'] as const)('a %s link is copied only with its own explicit button, and the hint names the app', async (kind) => {
    mockHub({ tokens: { [T]: { kind, name: 'Bella', account_name: 'Home' } } })
    openJoin({ appLinks: { ...appLinks, name: 'AI Family Hub' } })
    await userEvent.click(await screen.findByRole('button', { name: 'Копировать ссылку' }))
    expect(copyText).toHaveBeenCalledWith(`${window.location.origin}/join#t=${T}`)
    expect(openAppLink).not.toHaveBeenCalled()
    expect(screen.getByText('Откроет приложение на этом хабе. Чтобы продолжить в нём, скопируйте ссылку и вставьте её только в приложение AI Family Hub.')).toBeInTheDocument()
    expect((await screen.findAllByText('Ссылка скопирована: вставляйте её только в приложение'))[0]).toBeInTheDocument()
  })

  it('a recovery link has no «Открыть в приложении», no copy button and no hint; the App Store page stays', async () => {
    mockHub({ tokens: { [T]: { kind: 'recovery', name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
    openJoin({ appLinks })
    expect(await screen.findByRole('heading', { name: 'Восстановление доступа' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Скачать в App Store' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Копировать ссылку' })).toBeNull()
    expect(screen.queryByText(/Откроет приложение/)).toBeNull()
    expect(openAppLink).not.toHaveBeenCalled()
    expect(copyText).not.toHaveBeenCalled()
  })

  it('a recovery link with only a scheme shows nothing about an app', async () => {
    mockHub({ tokens: { [T]: { kind: 'recovery', name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
    openJoin({ appLinks: { scheme: 'familyhub' } })
    expect(await screen.findByRole('heading', { name: 'Восстановление доступа' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Скачать в App Store' })).toBeNull()
  })

  it.each([
    ['only a scheme', { scheme: 'familyhub' }, true, false],
    ['only an App Store page', { appStoreUrl: 'https://apps.apple.com/app/id0000000000' }, false, true],
    ['neither', {}, false, false],
  ] as const)('with %s, only that button shows', async (_, appLinks, open, store) => {
    mockHub({ tokens: { [T]: { kind: 'device', name: 'Alice', account_name: 'Home' } } })
    openJoin({ appLinks })
    expect(await screen.findByRole('heading', { name: 'Подключить это устройство' })).toBeInTheDocument()
    expect(!!screen.queryByRole('button', { name: 'Открыть в приложении' })).toBe(open)
    expect(!!screen.queryByRole('link', { name: 'Скачать в App Store' })).toBe(store)
  })

  it('an unusable scheme shows nothing', async () => {
    mockHub({ tokens: { [T]: { kind: 'device', name: 'Alice', account_name: 'Home' } } })
    openJoin({ appLinks: { scheme: 'javascript', appStoreUrl: 'https://apps.apple.com/app/id0000000000' } })
    expect(await screen.findByRole('heading', { name: 'Подключить это устройство' })).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Открыть в приложении' })).toBeNull())
  })
})
