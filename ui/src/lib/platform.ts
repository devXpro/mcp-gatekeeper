// The platform's passkey words and glyph: Face ID on iPhone and iPad, Touch ID on a Mac, a
// generic "passkey" elsewhere.

export type PasskeyKind = 'faceid' | 'touchid' | 'passkey'

interface UAData {
  platform?: string
  mobile?: boolean
}

function platformInfo() {
  const nav = typeof navigator === 'undefined' ? undefined : navigator
  const ua = nav?.userAgent ?? ''
  const uaData = (nav as (Navigator & { userAgentData?: UAData }) | undefined)?.userAgentData
  const platform = uaData?.platform ?? ''
  const touch = (nav?.maxTouchPoints ?? 0) > 1
  const iphone = /iPhone|iPod/.test(ua)
  // iPadOS reports itself as a Mac; the touch points give it away.
  const ipad = /iPad/.test(ua) || (/Macintosh/.test(ua) && touch)
  const mac = !ipad && (/Macintosh|Mac OS X/.test(ua) || platform === 'macOS')
  const android = /Android/.test(ua) || platform === 'Android'
  return { iphone, ipad, mac, android }
}

/**
 * The device class the app buttons care about: an iPhone or iPad has the app, an Android phone only when the
 * application says so (`appLinks.android`); a desktop can show a QR code of it.
 */
export type DeviceClass = 'ios' | 'android' | 'desktop'

export function deviceClass(): DeviceClass {
  const p = platformInfo()
  if (p.iphone || p.ipad) return 'ios'
  return p.android ? 'android' : 'desktop'
}

export function passkeyKind(): PasskeyKind {
  const p = platformInfo()
  if (p.iphone || p.ipad) return 'faceid'
  if (p.mac) return 'touchid'
  return 'passkey'
}
