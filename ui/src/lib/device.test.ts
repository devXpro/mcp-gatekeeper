import { describe, expect, it } from 'vitest'
import { isPhoneOrTablet, type DeviceInfo } from './device'

const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'
const IPAD_AS_MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15'
const IPAD_OLD = 'Mozilla/5.0 (iPad; CPU OS 12_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.2 Mobile/15E148 Safari/604.1'
const ANDROID_PHONE = 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'
const ANDROID_TABLET = 'Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
const MAC = IPAD_AS_MAC
const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
const LINUX = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'
const CHROMEOS = 'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

const cases: [string, DeviceInfo, boolean][] = [
  ['iPhone', { userAgent: IPHONE, platform: 'iPhone', maxTouchPoints: 5 }, true],
  ['iPad with an iPad user agent', { userAgent: IPAD_OLD, platform: 'iPad', maxTouchPoints: 5 }, true],
  ['iPad with a desktop (Macintosh) user agent and touch', { userAgent: IPAD_AS_MAC, platform: 'MacIntel', maxTouchPoints: 5 }, true],
  ['Android phone', { userAgent: ANDROID_PHONE, platform: 'Linux armv81', maxTouchPoints: 5 }, true],
  ['Android tablet (no "Mobile" in the user agent)', { userAgent: ANDROID_TABLET, platform: 'Linux armv81', maxTouchPoints: 10 }, true],
  ['Chromium that reports mobile through client hints', { userAgent: WINDOWS, userAgentData: { mobile: true } }, true],
  ['macOS desktop', { userAgent: MAC, platform: 'MacIntel', maxTouchPoints: 0 }, false],
  ['macOS desktop with no touch points reported', { userAgent: MAC, platform: 'MacIntel' }, false],
  ['Windows', { userAgent: WINDOWS, platform: 'Win32', maxTouchPoints: 0 }, false],
  ['Windows touch laptop', { userAgent: WINDOWS, platform: 'Win32', maxTouchPoints: 10, userAgentData: { mobile: false } }, false],
  ['Linux', { userAgent: LINUX, platform: 'Linux x86_64', maxTouchPoints: 0 }, false],
  ['ChromeOS', { userAgent: CHROMEOS, platform: 'Linux x86_64', maxTouchPoints: 10 }, false],
]

describe('isPhoneOrTablet', () => {
  it.each(cases)('%s', (_name, nav, want) => {
    expect(isPhoneOrTablet(nav)).toBe(want)
  })

  it('reads the real navigator by default', () => {
    expect(typeof isPhoneOrTablet()).toBe('boolean')
  })
})
