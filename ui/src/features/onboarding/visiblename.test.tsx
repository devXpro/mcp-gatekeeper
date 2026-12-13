import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import ru from '../../i18n/ru.json'

// The join page's name step refuses a name with nothing visible, with the reason, before it goes on. The characters
// are escapes, so this file carries no invisible character itself.

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('join with an invisible name', () => {
  const fetchMock = vi.fn<typeof fetch>()
  beforeEach(() => {
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('stays on the name step and says why', async () => {
    fetchMock.mockImplementation(async (input) => {
      if (String(input) === '/api/auth/token') return json(200, { kind: 'member', name: '', account_name: 'Home' })
      return json(401, { error: 'no_session' })
    })
    window.history.replaceState(null, '', '/join#t=tok-1')
    render(<GatekeeperApp />)

    await userEvent.click(await screen.findByRole('button', { name: ru['onboarding.start'] }))
    const field = await screen.findByRole('textbox', { name: ru['onboarding.name.label'] })
    await userEvent.type(field, '\u{200b}\u{3164}')
    await userEvent.click(screen.getByRole('button', { name: ru['common.next'] }))
    expect(await screen.findByText(ru['form.visible'])).toBeInTheDocument()
    expect(screen.getByRole('textbox', { name: ru['onboarding.name.label'] })).toBeInTheDocument()
    expect(fetchMock).not.toHaveBeenCalledWith('/api/auth/register/begin', expect.anything())
  })
})
