import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type * as AppConnect from '../../lib/appconnect'
import { goToApp } from '../../lib/appconnect'
import type * as Passkeys from '../../lib/passkeys'
import { mockHub, token } from '../../test/hub'

// «Подключить приложение»: the hub's page that the native app opens in a system sheet, /connect-app#c=…&s=…, and the
// same step at the end of /join#t=…&c=…&s=…. The server's two endpoints are the mock hub's (test/hub.ts).

vi.mock('../../lib/passkeys', async (importOriginal) => ({
  ...(await importOriginal<typeof Passkeys>()),
  webauthnSupported: () => true,
  // The browser's passkey prompt is out of reach in jsdom: the ceremonies go out with a fixed credential.
  signIn: async () => {
    const { api } = await import('../../lib/api')
    await api.post('/auth/login/begin', {})
    await api.post('/auth/login/finish', { credential: { id: 'cred' } })
  },
  getAssertion: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
  createCredential: vi.fn(async () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} })),
}))
vi.mock('../../lib/appconnect', async (importOriginal) => ({ ...(await importOriginal<typeof AppConnect>()), goToApp: vi.fn() }))

const C = 'c'.repeat(43)
const S = 's'.repeat(22)
const CODE = token(77)
const appLinks = { scheme: 'familyhub', name: 'AI Family Hub' }
const T = token(42)

function open(hash: string, props: Parameters<typeof GatekeeperApp>[0] = { appLinks }, path = '/connect-app') {
  window.history.replaceState(null, '', `${path}${hash}`)
  return render(<GatekeeperApp {...props} />)
}

const TITLE = 'Подключить AI Family Hub к вашему аккаунту?'

describe('/connect-app', () => {
  beforeEach(() => vi.mocked(goToApp).mockClear())
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it.each([
    ['no fragment', ''],
    ['only the challenge', `#c=${C}`],
    ['only the state', `#s=${S}`],
    ['a challenge that is too short', `#c=${'c'.repeat(42)}&s=${S}`],
    ['a challenge that is too long', `#c=${'c'.repeat(44)}&s=${S}`],
    ['a challenge with a character outside base64url', `#c=${'c'.repeat(42)}%2B&s=${S}`],
    ['a state that is too short', `#c=${C}&s=${'s'.repeat(15)}`],
    ['a state that is too long', `#c=${C}&s=${'s'.repeat(65)}`],
    ['a state with a space', `#c=${C}&s=${'s'.repeat(15)}%20`],
  ])('%s: "This link is broken", and the hub is not asked for anything', async (_, hash) => {
    const hub = mockHub()
    open(hash)
    expect(await screen.findByText('Эта ссылка повреждена')).toBeInTheDocument()
    expect(screen.getByText('Начните заново в приложении.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить' })).toBeNull()
    expect(hub.calls).toEqual([])
    expect(goToApp).not.toHaveBeenCalled()
  })

  it('without appLinks.scheme: "This hub has no app set up"', async () => {
    const hub = mockHub()
    open(`#c=${C}&s=${S}`, { appLinks: { appStoreUrl: 'https://apps.apple.com/app/id0000000000' } })
    expect(await screen.findByText('На этом хабе не настроено приложение')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить' })).toBeNull()
    expect(hub.calls).toEqual([])
  })

  it('takes the challenge and the state out of the address bar, and keeps them for the call', async () => {
    const hub = mockHub({ stepUp: true })
    open(`#c=${C}&s=${S}`)
    expect(await screen.findByRole('heading', { level: 1, name: TITLE })).toBeInTheDocument()
    expect(window.location.hash).toBe('')
    expect(window.location.pathname).toBe('/connect-app')
    await userEvent.click(screen.getByRole('button', { name: 'Подключить' }))
    await waitFor(() => expect(goToApp).toHaveBeenCalled())
    expect(hub.state.appConnect.challenges).toEqual([C])
  })

  it('the consent says who, which family and what it means; the title is neutral without a name', async () => {
    mockHub()
    open(`#c=${C}&s=${S}`, { appLinks: { scheme: 'familyhub' } })
    expect(await screen.findByRole('heading', { level: 1, name: 'Подключить приложение к вашему аккаунту?' })).toBeInTheDocument()
    expect(screen.getByText('Семья «The Example Family» · Alice')).toBeInTheDocument()
    expect(
      screen.getByText(
        'Приложение получит на этом устройстве тот же доступ, что и этот сайт. Позже вы сможете убрать его в разделах «Ключи входа» или «Где выполнен вход».',
      ),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Подключить' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Отмена' })).toBeInTheDocument()
  })

  it('the consent warns, under the explanation, to continue only if the person started it in the app on this device', async () => {
    mockHub()
    open(`#c=${C}&s=${S}`)
    const explanation = await screen.findByText(/Приложение получит на этом устройстве тот же доступ/)
    const warning = screen.getByText('Продолжайте, только если вы сами начали это в приложении на этом устройстве.')
    expect(explanation.compareDocumentPosition(warning) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    // It is above the buttons, so it is read before «Подключить».
    expect(warning.compareDocumentPosition(screen.getByRole('button', { name: 'Подключить' })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('signed out: the passkey sign-in on this page, then the consent', async () => {
    const hub = mockHub({ signedOut: true })
    open(`#c=${C}&s=${S}`)
    expect(await screen.findByRole('heading', { level: 1, name: 'Войдите, чтобы подключить приложение' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить' })).toBeNull()
    expect(hub.state.appConnect.challenges).toEqual([])

    await userEvent.click(screen.getByRole('button', { name: 'Войти' }))
    expect(await screen.findByRole('heading', { level: 1, name: TITLE })).toBeInTheDocument()
    // The challenge survived the sign-in, and the sign-in counts as the step-up: no second passkey sheet.
    await userEvent.click(screen.getByRole('button', { name: 'Подключить' }))
    await waitFor(() => expect(goToApp).toHaveBeenCalled())
    expect(hub.state.appConnect.challenges).toEqual([C])
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(hub.calls.filter((c) => c.url === '/api/auth/stepup/begin')).toHaveLength(0)
  })

  it('approving: the call carries the challenge, and the app gets exactly <scheme>://connect?code=…&state=…', async () => {
    const hub = mockHub({ stepUp: true })
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    await waitFor(() => expect(goToApp).toHaveBeenCalledTimes(1))
    expect(goToApp).toHaveBeenCalledWith(`familyhub://connect?code=${CODE}&state=${S}`)
    expect(hub.calls.find((c) => c.url === '/api/me/app-connect')).toMatchObject({ method: 'POST', body: { challenge: C } })
    // In case the sheet stays open.
    expect(await screen.findByText('Готово')).toBeInTheDocument()
    expect(screen.getByText('Вернитесь в приложение.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить' })).toBeNull()
  })

  it('a stale step-up: 403 step_up_required, the passkey sheet, then the call once more', async () => {
    const hub = mockHub()
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    const sheet = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
    expect(sheet).toHaveTextContent('Чтобы подключить приложение, нужен Face ID или Touch ID.')
    await userEvent.click(within(sheet).getByRole('button', { name: /Подтвердить/ }))

    await waitFor(() => expect(goToApp).toHaveBeenCalledWith(`familyhub://connect?code=${CODE}&state=${S}`))
    const posts = hub.calls.filter((c) => c.url === '/api/me/app-connect')
    expect(posts).toHaveLength(2)
    expect(posts.map((c) => c.body)).toEqual([{ challenge: C }, { challenge: C }])
    expect(hub.state.appConnect.challenges).toEqual([C])
  })

  it('cancelling the step-up sheet leaves the question as it was, and the app hears nothing', async () => {
    mockHub()
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    const sheet = await screen.findByRole('dialog', { name: 'Подтвердите, что это вы' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Отмена' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.getByRole('button', { name: 'Подключить' })).toBeEnabled()
    expect(goToApp).not.toHaveBeenCalled()
  })

  it('«Отмена» sends error=cancelled with the state, and calls nothing', async () => {
    const hub = mockHub({ stepUp: true })
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Отмена' }))
    expect(goToApp).toHaveBeenCalledExactlyOnceWith(`familyhub://connect?error=cancelled&state=${S}`)
    expect(hub.calls.some((c) => c.url === '/api/me/app-connect')).toBe(false)
    expect(await screen.findByText('Отменено')).toBeInTheDocument()
  })

  it('409: "Finish or wait out the other connection", and the person may try again', async () => {
    const hub = mockHub({ stepUp: true })
    hub.state.appConnect.refuse = { status: 409, code: 'conflict' }
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Завершите другое подключение или подождите, пока оно истечёт.')
    expect(goToApp).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Подключить' })).toBeEnabled()

    hub.state.appConnect.refuse = undefined
    await userEvent.click(screen.getByRole('button', { name: 'Подключить' }))
    await waitFor(() => expect(goToApp).toHaveBeenCalledTimes(1))
  })

  it('another refusal uses the usual words', async () => {
    const hub = mockHub({ stepUp: true })
    hub.state.appConnect.refuse = { status: 400, code: 'invalid' }
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Проверьте введённые данные.')
    expect(goToApp).not.toHaveBeenCalled()
  })

  it('a code of the wrong shape is never handed to the app', async () => {
    const hub = mockHub({ stepUp: true })
    hub.state.appConnect.code = 'short'
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Что-то пошло не так. Попробуйте ещё раз.')
    expect(goToApp).not.toHaveBeenCalled()
  })
})

describe('/join with c and s', () => {
  beforeEach(() => vi.mocked(goToApp).mockClear())
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  const fragment = `#t=${T}&c=${C}&s=${S}`
  const STEPS: Record<string, string[]> = {
    member: ['Начать', 'Дальше', 'Создать ключ'],
    owner: ['Начать', 'Дальше', 'Дальше', 'Создать ключ'],
    device: ['Начать', 'Создать ключ'],
    recovery: ['Дальше', 'Создать ключ'],
  }

  it.each(['member', 'owner', 'device', 'recovery'] as const)(
    'a %s link goes on to the consent after the passkey, in place of the done screen; no second step-up',
    async (kind) => {
      const hub = mockHub({ signedOut: true, tokens: { [T]: { kind, name: 'Bella', account_name: 'Home', issued_by: 'Alice' } } })
      open(fragment, { appLinks }, '/join')
      for (const name of STEPS[kind]) await userEvent.click(await screen.findByRole('button', { name }))

      expect(await screen.findByRole('heading', { level: 1, name: TITLE })).toBeInTheDocument()
      expect(screen.queryByText(/Готово,/)).toBeNull()
      expect(window.location.hash).toBe('')

      await userEvent.click(screen.getByRole('button', { name: 'Подключить' }))
      await waitFor(() => expect(goToApp).toHaveBeenCalledWith(`familyhub://connect?code=${CODE}&state=${S}`))
      expect(hub.state.appConnect.challenges).toEqual([C])
      expect(hub.calls.some((c) => c.url === '/api/auth/stepup/begin')).toBe(false)
    },
  )

  it('the consent after the join carries the same warning', async () => {
    mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(fragment, { appLinks }, '/join')
    for (const name of STEPS.member) await userEvent.click(await screen.findByRole('button', { name }))
    expect(await screen.findByText('Продолжайте, только если вы сами начали это в приложении на этом устройстве.')).toBeInTheDocument()
  })

  it('«Отмена» after the join sends error=cancelled', async () => {
    mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(fragment, { appLinks }, '/join')
    for (const name of STEPS.member) await userEvent.click(await screen.findByRole('button', { name }))
    await userEvent.click(await screen.findByRole('button', { name: 'Отмена' }))
    expect(goToApp).toHaveBeenCalledExactlyOnceWith(`familyhub://connect?error=cancelled&state=${S}`)
  })

  it('a broken c or s says so before the one-time link is used', async () => {
    const hub = mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(`#t=${T}&c=short&s=${S}`, { appLinks }, '/join')
    expect(await screen.findByText('Эта ссылка повреждена')).toBeInTheDocument()
    expect(hub.calls).toEqual([])
  })

  it('a hub without the app scheme says so before the one-time link is used', async () => {
    const hub = mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(fragment, {}, '/join')
    expect(await screen.findByText('На этом хабе не настроено приложение')).toBeInTheDocument()
    expect(hub.calls).toEqual([])
  })

  it('without c and s, /join ends on its done screen as before', async () => {
    mockHub({ signedOut: true, tokens: { [T]: { kind: 'device', name: 'Bella', account_name: 'Home' } } })
    open(`#t=${T}`, { appLinks }, '/join')
    for (const name of STEPS.device) await userEvent.click(await screen.findByRole('button', { name }))
    expect(await screen.findByText('Это устройство подключено к «Home».')).toBeInTheDocument()
    expect(goToApp).not.toHaveBeenCalled()
  })
})
