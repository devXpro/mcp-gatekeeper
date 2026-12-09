import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { GatekeeperApp } from '../../app/GatekeeperApp'
import { LANGUAGES } from '../../i18n/languages'
import type { AuditEntry } from '../../lib/types'
import { json, mockHub } from '../../test/hub'

// The two audit actions of app connect (docs/NATIVE.md, App connect) are worded, not shown as raw action names.

const at = new Date().toISOString()
const entries: AuditEntry[] = [
  { id: 'aud_1', at, action: 'auth.app-connect.exchange', actor: { id: 'per_alice22222222222', name: 'Alice' }, detail: { grant: 'g1', invite: 'i1' } },
  { id: 'aud_2', at, action: 'auth.app-connect.approve', actor: { id: 'per_alice22222222222', name: 'Alice' }, detail: { grant: 'g1' } },
]

describe('audit log words for app connect', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('the page shows both actions in words', async () => {
    mockHub()
    const hubFetch = globalThis.fetch
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).startsWith('/api/account/audit') ? json(200, entries) : hubFetch(input, init),
    )
    window.history.replaceState(null, '', '/account/audit')
    render(<GatekeeperApp />)
    expect(await screen.findByText('Приложение подключено')).toBeInTheDocument()
    expect(screen.getByText('Подключение приложения подтверждено')).toBeInTheDocument()
    expect(screen.queryByText('auth.app-connect.exchange')).toBeNull()
    expect(screen.queryByText('auth.app-connect.approve')).toBeNull()
  })

  it.each(LANGUAGES.map((l) => l.code))('%s has words for both actions, the consent warning and the hub line', async (code) => {
    const strings = (await import(`../../i18n/${code}.json`)).default as Record<string, string>
    const en = (await import('../../i18n/en.json')).default as Record<string, string>
    for (const key of ['audit.action.auth.app-connect.approve', 'audit.action.auth.app-connect.exchange', 'appconnect.warning', 'appconnect.warning.neutral', 'appconnect.hub']) {
      expect(strings[key], `${code} ${key}`).toBeTruthy()
      expect(strings[key]).not.toBe(key)
      if (code !== 'en') expect(strings[key], `${code} ${key} is not the English text`).not.toBe(en[key])
    }
    expect(strings['audit.action.auth.app-connect.approve']).not.toBe(strings['audit.action.auth.app-connect.exchange'])
  })
})
