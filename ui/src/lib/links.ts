/**
 * safeNext keeps a return path inside the SPA, so ?next= cannot send the person elsewhere. Without a usable one it is
 * "/": the shell's index route decides where a signed-in person starts (an application's indexRoute, else /connect).
 *
 * It never leads to /connect-app either, in any form (case, trailing slash, query, fragment, dot segments, percent
 * escapes): that page may be entered only by a real navigation, which the hub's server answers after its Sec-Fetch-Site
 * check. A client-side navigation to it would skip that check.
 */
export function safeNext(v: string | null) {
  if (!v || !v.startsWith('/') || v.startsWith('//') || v.includes('\\') || v.startsWith('/login') || leadsToConnectApp(v)) return '/'
  return v
}

/** leadsToConnectApp resolves the path as the router would see it: dot segments, one round of percent decoding. */
function leadsToConnectApp(v: string) {
  let path: string
  try {
    path = decodeURIComponent(new URL(v, 'https://hub.invalid').pathname)
  } catch {
    return true // a path that cannot be read is not worth following
  }
  return path.toLowerCase().split('/').find((s) => s !== '') === 'connect-app'
}
