import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { setLanguage } from '../../i18n'
import type * as Clipboard from '../../lib/clipboard'
import { copyText } from '../../lib/clipboard'
import type { Account, Me } from '../../lib/types'
import en from '../../i18n/en.json'

// "Connect in ChatGPT" on phones and tablets: a sheet with the steps and the address instead of a link to chatgpt.com
// (the ChatGPT app would take that link and cannot add connectors). On a computer the link and the toast stay.

vi.mock('../../lib/clipboard', async (importOriginal) => ({ ...(await importOriginal<typeof Clipboard>()), copyText: vi.fn(async () => true) }))

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const me: Me = { person: { id: 'p_1', name: 'Alice', role: 'owner', superadmin: false }, account: { id: 'a_1', name: 'Home' } }
const account: Account = { id: 'a_1', name: 'Home', members: [], invites: null }
const ADDRESS = 'https://hub.example.com/mcp/notes'
const resources = [{ id: 'notes', name: 'Notes', mcp_url: ADDRESS, enabled: true }]

const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15'
const ANDROID_TABLET = 'Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

function device(userAgent: string, maxTouchPoints = 0) {
  vi.spyOn(window.navigator, 'userAgent', 'get').mockReturnValue(userAgent)
  // jsdom has no maxTouchPoints; afterEach removes it again.
  Object.defineProperty(window.navigator, 'maxTouchPoints', { value: maxTouchPoints, configurable: true })
}

describe('the ChatGPT sheet', () => {
  beforeEach(async () => {
    await setLanguage('en')
    vi.mocked(copyText).mockClear()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: RequestInfo | URL) => {
        const u = String(url)
        if (u === '/api/me') return json(200, me)
        if (u === '/api/account') return json(200, account)
        if (u === '/api/account/connections') return json(200, [])
        return json(404, { error: 'not_found' })
      }),
    )
  })
  afterEach(async () => {
    await setLanguage('ru')
    vi.restoreAllMocks()
    Reflect.deleteProperty(window.navigator, 'maxTouchPoints')
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  async function renderConnect() {
    window.history.replaceState(null, '', '/connect')
    render(<GatekeeperApp resources={() => resources} />)
    return screen.findByRole('region', { name: 'Notes' })
  }

  it.each([
    ['an iPhone', IPHONE, 5],
    ['an iPad that sends a Mac user agent', MAC, 5],
    ['an Android tablet', ANDROID_TABLET, 10],
  ])('on %s the button opens the sheet and nothing navigates', async (_name, ua, touch) => {
    device(ua, touch)
    const open = vi.spyOn(window, 'open').mockReturnValue(null)
    const notes = await renderConnect()

    // A button, not a link: a long press or a middle click cannot lead to chatgpt.com either.
    expect(within(notes).queryByRole('link', { name: 'Connect in ChatGPT' })).toBeNull()
    expect(within(notes).getByText(en['connect.hint.phone'])).toBeInTheDocument()
    await userEvent.click(within(notes).getByRole('button', { name: 'Connect in ChatGPT' }))

    const sheet = await screen.findByRole('dialog', { name: 'Connect in ChatGPT' })
    expect(within(sheet).getByText(en['connect.chatgpt.sheet.lead'])).toBeInTheDocument()
    const steps = within(sheet).getAllByRole('listitem')
    expect(steps).toHaveLength(3)
    expect(steps[0]).toHaveTextContent(en['connect.chatgpt.sheet.step1'])
    expect(steps[1]).toHaveTextContent(en['connect.chatgpt.sheet.step2'])
    expect(steps[2]).toHaveTextContent(en['connect.chatgpt.sheet.step3'])
    // The address sits in step 2, in its monospace box; chatgpt.com is text, never a link.
    expect(within(steps[1]).getByLabelText('Connection address')).toHaveTextContent(ADDRESS)
    expect(within(sheet).queryByRole('link')).toBeNull()
    expect(open).not.toHaveBeenCalled()
    expect(window.location.pathname).toBe('/connect')
    // Opening the sheet copies nothing by itself.
    expect(copyText).not.toHaveBeenCalled()
  })

  it('copies the address with the sheet’s Copy button and confirms with "Copied"', async () => {
    device(IPHONE, 5)
    const notes = await renderConnect()
    await userEvent.click(within(notes).getByRole('button', { name: 'Connect in ChatGPT' }))
    const sheet = await screen.findByRole('dialog', { name: 'Connect in ChatGPT' })

    await userEvent.click(within(sheet).getByRole('button', { name: 'Copy' }))
    expect(copyText).toHaveBeenCalledWith(ADDRESS)
    expect(await within(sheet).findByText('Copied')).toBeInTheDocument()
  })

  it('is a labelled dialog that closes with Escape, the close button and Done', async () => {
    device(IPHONE, 5)
    const notes = await renderConnect()
    const button = within(notes).getByRole('button', { name: 'Connect in ChatGPT' })

    await userEvent.click(button)
    const sheet = await screen.findByRole('dialog', { name: 'Connect in ChatGPT' })
    expect(within(sheet).getByRole('heading', { name: 'Connect in ChatGPT' })).toBeInTheDocument()

    // The browser turns Escape into the dialog's "cancel" event.
    fireEvent(sheet, new Event('cancel', { cancelable: true }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    await userEvent.click(button)
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    await userEvent.click(button)
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('keeps the old behaviour on a computer: a link to ChatGPT, the address copied, the toast, no sheet', async () => {
    device(MAC, 0)
    const notes = await renderConnect()

    const link = within(notes).getByRole('link', { name: 'Connect in ChatGPT' })
    expect(link).toHaveAttribute('href', 'https://chatgpt.com/plugins')
    expect(link).toHaveAttribute('target', '_blank')
    expect(within(notes).getByText(en['connect.hint'])).toBeInTheDocument()

    // A click on the link would navigate in a browser; jsdom has no navigation, so only the handler runs.
    await userEvent.click(link)
    expect(copyText).toHaveBeenCalledWith(ADDRESS)
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Address copied — paste it into ChatGPT'))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('leaves Claude alone on a phone: still a link with the address filled in', async () => {
    device(IPHONE, 5)
    const notes = await renderConnect()
    const link = within(notes).getByRole('link', { name: 'Connect in Claude' })
    expect(link.getAttribute('href')).toContain('connectorUrl=' + encodeURIComponent(ADDRESS))
  })
})
