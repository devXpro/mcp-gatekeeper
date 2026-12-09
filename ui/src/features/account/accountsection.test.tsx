import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Row, Section } from '../../components/ui/list'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import type { Me } from '../../lib/types'
import { ALICE, mockHub } from '../../test/hub'

// AppOptions.AccountSection: the application's own section of the account page, after «Вход», before «Язык и
// оформление»; without it the page is as before.

function Notifications({ me }: { me: Me }) {
  return (
    <Section header="Notifications" id="app-section">
      <Row to="/account/notifications" title={`Notifications of ${me.person.name}`} chevron />
    </Section>
  )
}

function open(withSection: boolean) {
  window.history.replaceState(null, '', '/account')
  return render(withSection ? <GatekeeperApp AccountSection={Notifications} /> : <GatekeeperApp />)
}

describe('the account page section of the application', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('is drawn after the security section and before appearance, with the viewer', async () => {
    mockHub({ me: ALICE })
    open(true)
    const row = await screen.findByRole('link', { name: /^Notifications of Alice/ })
    expect(row).toHaveAttribute('href', '/account/notifications')
    // A Section names its header `<id>-h`: the headers' order is the sections' order.
    const ids = [...document.querySelectorAll('[id$="-h"]')].map((el) => el.id)
    const at = (id: string) => ids.indexOf(`${id}-h`)
    expect(at('account-security')).toBeGreaterThan(-1)
    expect(at('app-section')).toBeGreaterThan(at('account-security'))
    expect(at('app-section')).toBeLessThan(at('account-appearance'))
  })

  it('is absent when the application gives none', async () => {
    mockHub({ me: ALICE })
    open(false)
    expect(await screen.findByRole('link', { name: /^Ключи входа/ })).toBeInTheDocument()
    expect(screen.queryByText(/Notifications of/)).toBeNull()
  })
})
