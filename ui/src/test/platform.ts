// User agents for the tests of the app buttons: an iPhone or iPad shows them, an Android phone only with
// `appLinks.android`; jsdom's own agent counts as a desktop.

export const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'
export const IPAD = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'
export const MAC = IPAD
export const ANDROID = 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36'
export const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36'

const original = { ua: navigator.userAgent, touch: navigator.maxTouchPoints }

/** useAgent pretends to be a browser (an iPad says "Macintosh" and gives itself away by its touch points). */
export function useAgent(ua: string, touchPoints = 0) {
  Object.defineProperty(navigator, 'userAgent', { value: ua, configurable: true })
  Object.defineProperty(navigator, 'maxTouchPoints', { value: touchPoints, configurable: true })
}

/** resetAgent puts jsdom's own agent back. */
export function resetAgent() {
  Object.defineProperty(navigator, 'userAgent', { value: original.ua, configurable: true })
  Object.defineProperty(navigator, 'maxTouchPoints', { value: original.touch, configurable: true })
}
