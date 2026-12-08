import { describe, expect, it } from 'vitest'
import { appLinkUrl, validAppLinks } from './applinks'

// App links never carry a token (docs/NATIVE.md, Custom-scheme hijacking): only the server's origin and a kind hint.

describe('app links', () => {
  it('carry the origin and the kind, never a path, a fragment or a token', () => {
    expect(appLinkUrl('familyhub', 'https://hub.example.org/join#t=secret-token', 'device')).toBe('familyhub://open?hub=https%3A%2F%2Fhub.example.org&kind=device')
    expect(appLinkUrl('familyhub', 'https://hub.example.org:8443/join?t=x#t=y')).toBe('familyhub://open?hub=https%3A%2F%2Fhub.example.org%3A8443')
    expect(appLinkUrl('familyhub', 'https://hub.example.org/join#t=secret-token', 'recovery')).not.toContain('secret')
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
})
