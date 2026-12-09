// App links: an application with a native app passes `appLinks` to GatekeeperApp. On an iPhone or iPad the join page's
// done screen and the passkeys page offer "Open in the app" and "Get the app"; on a desktop the passkeys page shows a
// QR code of the same link. A custom-scheme link never carries a secret: any app may claim the scheme, so it holds only
// the hub's address and a hint. The app then connects through the hub's own page (/connect-app), see lib/appconnect.ts.

/**
 * The application's native app, each part optional: its custom URL scheme (without "://") for «Открыть в приложении»
 * and its App Store page for «Скачать в App Store» (a TestFlight-only app has a scheme and no store page). `name` is
 * the app's name as the person sees it under its icon; the consent page names it ("Connect … to your account?"), or
 * says "the app" without it.
 */
export interface AppLinks {
  scheme?: string
  appStoreUrl?: string
  name?: string
}

const SCHEME = /^[a-z][a-z0-9+.-]*$/i

/**
 * validAppLinks keeps the usable parts of the option: a custom scheme (not http, https, javascript, data or file) and
 * an https store page. Neither usable: null, and nothing about an app shows.
 */
export function validAppLinks(v: AppLinks | undefined): AppLinks | null {
  const scheme = v?.scheme && SCHEME.test(v.scheme) && !/^(https?|javascript|data|file)$/i.test(v.scheme) ? v.scheme : undefined
  const appStoreUrl = v?.appStoreUrl && /^https:\/\//.test(v.appStoreUrl) ? v.appStoreUrl : undefined
  // The name is shown in a sentence: a short plain label, nothing that could pass for a link.
  const name = v?.name && v.name.trim().length <= 40 && !/[/:@<>]/.test(v.name) ? v.name.trim() : undefined
  if (!scheme && !appStoreUrl) return null
  return name ? { scheme, appStoreUrl, name } : { scheme, appStoreUrl }
}

/** appLinkUrl is `<scheme>://open?hub=<origin>&kind=connect`: the server's address and a hint, never a secret. */
export function appLinkUrl(scheme: string, hub: string): string {
  const q = new URLSearchParams({ hub: new URL(hub).origin, kind: 'connect' })
  return `${scheme}://open?${q.toString()}`
}

/** openAppLink hands the custom-scheme link to the system, which opens the app (or nothing, without it). */
export function openAppLink(url: string) {
  window.location.href = url
}
