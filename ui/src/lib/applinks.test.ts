import { describe, expect, it } from 'vitest'
import { appLinkUrl, validAppLinks } from './applinks'

// App links never carry a token (docs/NATIVE.md, Custom-scheme hijacking): only the server's origin and a kind hint.

describe('app links', () => {
  it('carry the origin and kind=connect, never a path, a fragment or a token', () => {
    expect(appLinkUrl('familyhub', 'https://hub.example.org/join#t=secret-token')).toBe('familyhub://open?hub=https%3A%2F%2Fhub.example.org&kind=connect')
    expect(appLinkUrl('familyhub', 'https://hub.example.org:8443/join?t=x#t=y')).toBe('familyhub://open?hub=https%3A%2F%2Fhub.example.org%3A8443&kind=connect')
    expect(appLinkUrl('familyhub', 'https://hub.example.org/join#t=secret-token')).not.toContain('secret')
  })

  it('accept only a usable custom scheme and an https store page', () => {
    expect(validAppLinks(undefined)).toBeNull()
    expect(validAppLinks({ scheme: 'javascript' })).toBeNull()
    expect(validAppLinks({ scheme: 'https' })).toBeNull()
    expect(validAppLinks({ scheme: 'family hub' })).toBeNull()
    expect(validAppLinks({ scheme: 'com.example.familyhub', appStoreUrl: 'https://apps.apple.com/app/id0000000000' })).toEqual({
      scheme: 'com.example.familyhub',
      appStoreUrl: 'https://apps.apple.com/app/id0000000000',
    })
    expect(validAppLinks({ scheme: 'familyhub', appStoreUrl: 'http://example.com' })).toEqual({ scheme: 'familyhub', appStoreUrl: undefined })
    // Each part on its own: a TestFlight-only app has a scheme and no store page.
    expect(validAppLinks({ appStoreUrl: 'https://apps.apple.com/app/id0000000000' })).toEqual({ scheme: undefined, appStoreUrl: 'https://apps.apple.com/app/id0000000000' })
    expect(validAppLinks({})).toBeNull()
    expect(validAppLinks({ scheme: 'javascript', appStoreUrl: 'http://example.com' })).toBeNull()
  })

  it('keeps a short plain app name, and drops one that could pass for a link', () => {
    expect(validAppLinks({ scheme: 'familyhub', name: ' AI Family Hub ' })).toEqual({ scheme: 'familyhub', appStoreUrl: undefined, name: 'AI Family Hub' })
    expect(validAppLinks({ scheme: 'familyhub', name: 'evil.example/app' })).toEqual({ scheme: 'familyhub', appStoreUrl: undefined })
    expect(validAppLinks({ scheme: 'familyhub', name: 'x'.repeat(41) })).toEqual({ scheme: 'familyhub', appStoreUrl: undefined })
    // A name alone is not an app.
    expect(validAppLinks({ name: 'AI Family Hub' })).toBeNull()
  })

  it('keep `android` only with a usable scheme, and add nothing without it', () => {
    expect(validAppLinks({ scheme: 'familyhub', android: true })).toStrictEqual({ scheme: 'familyhub', appStoreUrl: undefined, android: true })
    expect(validAppLinks({ scheme: 'familyhub', appStoreUrl: 'https://apps.apple.com/app/id0000000000', name: 'AI Family Hub', android: true })).toStrictEqual({
      scheme: 'familyhub',
      appStoreUrl: 'https://apps.apple.com/app/id0000000000',
      name: 'AI Family Hub',
      android: true,
    })
    // Android phones get only the scheme link: a store page alone, or an unusable scheme, drops the flag.
    expect(validAppLinks({ appStoreUrl: 'https://apps.apple.com/app/id0000000000', android: true })).toStrictEqual({
      scheme: undefined,
      appStoreUrl: 'https://apps.apple.com/app/id0000000000',
    })
    expect(validAppLinks({ scheme: 'javascript', appStoreUrl: 'https://apps.apple.com/app/id0000000000', android: true })).toStrictEqual({
      scheme: undefined,
      appStoreUrl: 'https://apps.apple.com/app/id0000000000',
    })
    expect(validAppLinks({ scheme: 'javascript', android: true })).toBeNull()
    expect(validAppLinks({ android: true })).toBeNull()
    // false, or no field at all, is today's shape: no `android` key.
    expect(validAppLinks({ scheme: 'familyhub', android: false })).toStrictEqual({ scheme: 'familyhub', appStoreUrl: undefined })
    expect(validAppLinks({ scheme: 'familyhub' })).toStrictEqual({ scheme: 'familyhub', appStoreUrl: undefined })
  })
})
