import { describe, expect, it } from 'vitest'
import { safeNext } from './links'

describe('safeNext', () => {
  it('keeps paths inside the SPA', () => {
    expect(safeNext('/consent?txn=txn_1')).toBe('/consent?txn=txn_1')
    expect(safeNext('/admin/modules/notes')).toBe('/admin/modules/notes')
    expect(safeNext('/connect')).toBe('/connect')
    expect(safeNext('/connect-apps')).toBe('/connect-apps')
    expect(safeNext('/admin/connect-app')).toBe('/admin/connect-app')
  })

  it('refuses anything that could leave the hub, and the login page itself', () => {
    for (const v of [null, '', 'https://evil.example', '//evil.example', '/\\evil.example', 'javascript:alert(1)', '/login', '/login?next=/x']) {
      expect(safeNext(v)).toBe('/')
    }
  })

  it('never leads to /connect-app, in any form (R3-09)', () => {
    for (const v of [
      '/connect-app',
      '/connect-app/',
      '/connect-app//',
      '/CONNECT-APP',
      '/Connect-App/',
      '/connect-app?x=1',
      '/connect-app#c=abc&s=def',
      '/connect-app/#c=abc&s=def',
      '/connect-app/extra',
      '/./connect-app',
      '/x/../connect-app',
      '/x/%2e%2e/connect-app',
      '/connect%2Dapp',
      '/%63onnect-app#c=abc',
      '/\tconnect-app',
    ]) {
      expect(safeNext(v), v).toBe('/')
    }
  })
})
