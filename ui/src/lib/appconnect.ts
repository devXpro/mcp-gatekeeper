// App connect (the hub's page, opened by the native app in a system sheet): the app starts with a PKCE challenge `c`
// and a `state` `s` in the URL fragment of /connect-app (or /join). The page reads them, removes them from the address
// bar and, once the person agrees, hands a one-time code back through `<scheme>://connect?...`. Both answers carry
// `iss`, the page's own origin (RFC 9207): the app takes the code only when it equals the hub it opened the sheet on, so
// a hostile hub that bounces the sheet to the person's real hub cannot have the real code sent back to itself.

/** The PKCE challenge: base64url of a SHA-256, 43 characters without padding. */
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/
/** The app's state: 16 random bytes are 22 characters; anything from 16 to 64 is accepted. */
const STATE = /^[A-Za-z0-9_-]{16,64}$/
/** The one-time code answered by POST /api/me/app-connect. */
const CODE = /^[A-Za-z0-9_-]{43}$/

export interface ConnectParams {
  challenge: string
  state: string
}

/**
 * readConnectParams reads `c` and `s` from a URL fragment: `none` when neither is there, `bad` when one is missing or
 * not of the right shape, else the values.
 */
export function readConnectParams(hash: string): 'none' | 'bad' | ConnectParams {
  const q = new URLSearchParams(hash.replace(/^#/, ''))
  const c = q.get('c')
  const s = q.get('s')
  if (c === null && s === null) return 'none'
  if (c === null || s === null || !CHALLENGE.test(c) || !STATE.test(s)) return 'bad'
  return { challenge: c, state: s }
}

/** isCode: the shape of a code the server answers (43 base64url characters). */
export const isCode = (v: unknown): v is string => typeof v === 'string' && CODE.test(v)

/** connectApproved is `<scheme>://connect?code=<code>&state=<state>&iss=<origin>`. */
export function connectApproved(scheme: string, code: string, state: string, origin: string): string {
  return `${scheme}://connect?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(origin)}`
}

/** connectCancelled is `<scheme>://connect?error=cancelled&state=<state>&iss=<origin>`. */
export function connectCancelled(scheme: string, state: string, origin: string): string {
  return `${scheme}://connect?error=cancelled&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(origin)}`
}

/** goToApp navigates to a custom-scheme URL: the sheet hands the answer to the app that opened it. */
export function goToApp(url: string) {
  window.location.assign(url)
}
