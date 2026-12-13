/** The parts of `navigator` the device check reads (also what the tests pass in). */
export interface DeviceInfo {
  userAgent: string
  platform?: string
  maxTouchPoints?: number
  /** Chromium's User-Agent Client Hints: `mobile` is true on phones */
  userAgentData?: { mobile?: boolean }
}

/**
 * isPhoneOrTablet tells a phone or a tablet (iOS, iPadOS, Android) from a computer. There the ChatGPT app owns the
 * links to chatgpt.com, and the app cannot add connectors, so a link to the website would lead nowhere.
 *
 * iPadOS 13+ sends a Macintosh user agent, so a "Mac" with a touch screen is an iPad (no Mac has one). Android
 * tablets send "Android" without "Mobile", so every Android counts. Windows and Linux touch laptops stay computers:
 * they have no ChatGPT app that takes the link.
 */
export function isPhoneOrTablet(nav: DeviceInfo = navigator): boolean {
  if (nav.userAgentData?.mobile === true) return true
  const ua = nav.userAgent
  if (/iPhone|iPad|iPod|Android/i.test(ua)) return true
  const mac = /Macintosh|MacIntel/.test(ua) || nav.platform === 'MacIntel'
  return mac && (nav.maxTouchPoints ?? 0) > 1
}
