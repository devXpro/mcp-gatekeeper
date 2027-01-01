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
const WARNING =
  'Продолжайте, только если минуту назад сами нажали вход в приложении AI Family Hub или отсканировали в нём ссылку. Если вас сюда привело сообщение, сайт или другое приложение, нажмите «Отмена».'
// The page's own origin, percent-encoded: the issuer (RFC 9207) the app checks against the hub it opened.
const ISS = encodeURIComponent(window.location.origin)

/** handOvers records, for each hand-over to the app, the URL and the hub calls made before it. */
function recordHandOvers(hub: { calls: { url: string }[] }) {
  const seen: { url: string; before: string[] }[] = []
  vi.mocked(goToApp).mockImplementation((url: string) => {
    seen.push({ url, before: hub.calls.map((c) => c.url) })
  })
  return seen
}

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
    expect(hub.writes()).toEqual([])
    expect(goToApp).not.toHaveBeenCalled()
  })

  it('without appLinks.scheme: "This hub has no app set up"', async () => {
    const hub = mockHub()
    open(`#c=${C}&s=${S}`, { appLinks: { appStoreUrl: 'https://apps.apple.com/app/id0000000000' } })
    expect(await screen.findByText('На этом хабе не настроено приложение')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Подключить' })).toBeNull()
    expect(hub.writes()).toEqual([])
  })

  it('the sign-in stays, its button waiting, until the page can say who signed in', async () => {
    mockHub({ signedOut: true })
    let release!: () => void
    const held = new Promise<void>((r) => (release = r))
    const hub = fetch
    open(`#c=${C}&s=${S}`)
    const button = await screen.findByRole('button', { name: 'Войти' })
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === '/api/me') await held
      return hub(input, init)
    })
    await userEvent.click(button)
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.getByRole('button', { name: 'Ждём подтверждения…' })).toBeInTheDocument()
    release()
    expect(await screen.findByRole('heading', { level: 1, name: TITLE })).toBeInTheDocument()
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

  it('the consent says on which hub, who, which family and what it means; the title is neutral without a name', async () => {
    mockHub()
    open(`#c=${C}&s=${S}`, { appLinks: { scheme: 'familyhub' } })
    expect(await screen.findByRole('heading', { level: 1, name: 'Подключить приложение к вашему аккаунту?' })).toBeInTheDocument()
    expect(screen.getByText(`на ${window.location.host}`)).toBeInTheDocument()
    expect(
      screen.getByText(
        'Продолжайте, только если минуту назад сами нажали вход в приложении или отсканировали в нём ссылку. Если вас сюда привело сообщение, сайт или другое приложение, нажмите «Отмена».',
      ),
    ).toBeInTheDocument()
    expect(screen.getByText('Семья «The Example Family» · Alice')).toBeInTheDocument()
    expect(
      screen.getByText(
        'Приложение получит на этом устройстве тот же доступ, что и этот сайт. Позже вы сможете убрать его в разделах «Ключи входа» или «Где выполнен вход».',
      ),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Подключить' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Отмена' })).toBeInTheDocument()
  })

  it('the consent warns, under the explanation, to continue only after a sign-in or a scan in the app a moment ago', async () => {
    mockHub()
    open(`#c=${C}&s=${S}`)
    const explanation = await screen.findByText(/Приложение получит на этом устройстве тот же доступ/)
    const warning = screen.getByText(WARNING)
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

  it('approving: the call carries the challenge, and the app gets exactly <scheme>://connect?code=…&state=…&iss=<origin>', async () => {
    const hub = mockHub({ stepUp: true })
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    await waitFor(() => expect(goToApp).toHaveBeenCalledTimes(1))
    expect(goToApp).toHaveBeenCalledWith(`familyhub://connect?code=${CODE}&state=${S}&iss=${ISS}`)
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
    expect(sheet).toHaveTextContent('Чтобы подключить приложение, нужен ключ входа.')
    await userEvent.click(within(sheet).getByRole('button', { name: /Подтвердить/ }))

    await waitFor(() => expect(goToApp).toHaveBeenCalledWith(`familyhub://connect?code=${CODE}&state=${S}&iss=${ISS}`))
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

  it('«Отмена» sends error=cancelled with the state and the issuer, and calls nothing', async () => {
    const hub = mockHub({ stepUp: true })
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Отмена' }))
    expect(goToApp).toHaveBeenCalledExactlyOnceWith(`familyhub://connect?error=cancelled&state=${S}&iss=${ISS}`)
    expect(hub.calls.some((c) => c.url === '/api/me/app-connect')).toBe(false)
    expect(await screen.findByText('Отменено')).toBeInTheDocument()
  })

  it('signed in on this page: that session is signed out after «Подключить», before the hand-over', async () => {
    const hub = mockHub({ signedOut: true })
    const seen = recordHandOvers(hub)
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Войти' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Подключить' }))
    await waitFor(() => expect(seen).toHaveLength(1))
    expect(seen[0].url).toBe(`familyhub://connect?code=${CODE}&state=${S}&iss=${ISS}`)
    const before = seen[0].before
    expect(before.indexOf('/api/me/app-connect')).toBeLessThan(before.indexOf('/api/auth/logout'))
    expect(before.at(-1)).toBe('/api/auth/logout')
    expect(hub.state.signedOut).toBe(true)
    // The page stays on its answer: no sign-in panel comes back, whatever /api/me says now.
    expect(await screen.findByText('Готово')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Войти' })).toBeNull()
  })

  it('signed in on this page: that session is signed out after «Отмена» too', async () => {
    const hub = mockHub({ signedOut: true })
    const seen = recordHandOvers(hub)
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: 'Войти' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Отмена' }))
    await waitFor(() => expect(seen).toHaveLength(1))
    expect(seen[0].url).toBe(`familyhub://connect?error=cancelled&state=${S}&iss=${ISS}`)
    expect(seen[0].before.at(-1)).toBe('/api/auth/logout')
    expect(await screen.findByText('Отменено')).toBeInTheDocument()
  })

  it.each([
    ['«Подключить»', 'Подключить'],
    ['«Отмена»', 'Отмена'],
  ])('a session that was there before the page stays after %s', async (_, button) => {
    const hub = mockHub({ stepUp: true })
    open(`#c=${C}&s=${S}`)
    await userEvent.click(await screen.findByRole('button', { name: button }))
    await waitFor(() => expect(goToApp).toHaveBeenCalledTimes(1))
    expect(hub.calls.some((c) => c.url === '/api/auth/logout')).toBe(false)
    expect(hub.state.signedOut).toBe(false)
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

  // R3-09: the hub's Sec-Fetch-Site gate sees only a real navigation to /connect-app. A sign-in's ?next= is a
  // client-side one, so it must never lead there: the person lands on the default page, never on the consent.
  it.each([
    ['signed in', false],
    ['signed out, after the sign-in', true],
  ])('/login?next=/connect-app#…, %s: the default page, never the consent', async (_, signedOut) => {
    const hub = mockHub({ signedOut })
    const next = encodeURIComponent(`/connect-app#c=${C}&s=${S}`)
    open('', { appLinks }, `/login?next=${next}`)
    if (signedOut) await userEvent.click(await screen.findByRole('button', { name: 'Войти' }))
    await waitFor(() => expect(window.location.pathname).not.toBe('/login'))
    expect(window.location.pathname).not.toBe('/connect-app')
    expect(screen.queryByRole('heading', { level: 1, name: TITLE })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Подключить' })).toBeNull()
    expect(hub.state.appConnect.challenges).toEqual([])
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
      await waitFor(() => expect(goToApp).toHaveBeenCalledWith(`familyhub://connect?code=${CODE}&state=${S}&iss=${ISS}`))
      expect(hub.state.appConnect.challenges).toEqual([C])
      expect(hub.calls.some((c) => c.url === '/api/auth/stepup/begin')).toBe(false)
    },
  )

  it('the consent after the join carries the same warning', async () => {
    mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(fragment, { appLinks }, '/join')
    for (const name of STEPS.member) await userEvent.click(await screen.findByRole('button', { name }))
    expect(await screen.findByText(WARNING)).toBeInTheDocument()
  })

  it('«Отмена» after the join sends error=cancelled', async () => {
    mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(fragment, { appLinks }, '/join')
    for (const name of STEPS.member) await userEvent.click(await screen.findByRole('button', { name }))
    await userEvent.click(await screen.findByRole('button', { name: 'Отмена' }))
    await waitFor(() => expect(goToApp).toHaveBeenCalledExactlyOnceWith(`familyhub://connect?error=cancelled&state=${S}&iss=${ISS}`))
  })

  it.each([
    ['«Подключить»', 'Подключить', `familyhub://connect?code=${CODE}&state=${S}&iss=${ISS}`],
    ['«Отмена»', 'Отмена', `familyhub://connect?error=cancelled&state=${S}&iss=${ISS}`],
  ])('after %s, the session the registration made is signed out before the hand-over', async (_, button, url) => {
    const hub = mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    const seen = recordHandOvers(hub)
    open(fragment, { appLinks }, '/join')
    for (const name of STEPS.member) await userEvent.click(await screen.findByRole('button', { name }))
    await userEvent.click(await screen.findByRole('button', { name: button }))
    await waitFor(() => expect(seen).toHaveLength(1))
    expect(seen[0].url).toBe(url)
    expect(seen[0].before.at(-1)).toBe('/api/auth/logout')
    expect(hub.state.signedOut).toBe(true)
  })

  it('a broken c or s says so before the one-time link is used', async () => {
    const hub = mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(`#t=${T}&c=short&s=${S}`, { appLinks }, '/join')
    expect(await screen.findByText('Эта ссылка повреждена')).toBeInTheDocument()
    expect(hub.writes()).toEqual([])
  })

  it('a hub without the app scheme says so before the one-time link is used', async () => {
    const hub = mockHub({ signedOut: true, tokens: { [T]: { kind: 'member', name: 'Bella', account_name: 'Home' } } })
    open(fragment, {}, '/join')
    expect(await screen.findByText('На этом хабе не настроено приложение')).toBeInTheDocument()
    // The link was looked at, and not used.
    expect(hub.writes()).toEqual(['POST /api/auth/token'])
  })

  it('without c and s, /join ends on its done screen as before', async () => {
    mockHub({ signedOut: true, tokens: { [T]: { kind: 'device', name: 'Bella', account_name: 'Home' } } })
    open(`#t=${T}`, { appLinks }, '/join')
    for (const name of STEPS.device) await userEvent.click(await screen.findByRole('button', { name }))
    expect(await screen.findByText('Это устройство подключено к «Home».')).toBeInTheDocument()
    expect(goToApp).not.toHaveBeenCalled()
  })
})
