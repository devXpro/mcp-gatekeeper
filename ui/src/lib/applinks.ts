// App links (docs/NATIVE.md, Links, QR codes and app links): an application with a native app passes
// `appLinks` to GatekeeperApp, and the join page and the device-link sheet offer "Open in the app" and "Get the app".
// A custom-scheme link never carries a token: any app may claim the scheme, so the token travels only in the https
// link, which the person copies with an explicit tap and pastes only into the application's own app. "Open in the app"
// never copies, and a recovery link is never offered to it.

/**
 * The application's native app, each part optional: its custom URL scheme (without "://") for «Открыть в приложении»
 * and its App Store page for «Скачать в App Store» (a TestFlight-only app has a scheme and no store page). `name` is
 * the app's name as the person sees it under its icon; the hint beside «Открыть в приложении» names it ("paste the
 * link only into the … app"), or says "the app" without it.
 */
export interface AppLinks {
  scheme?: string
  appStoreUrl?: string
  name?: string
}

/** The kind hint of an app link: what the app says while it waits for the pasted link. */
export type AppLinkKind = 'invite' | 'device' | 'recovery'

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

/** appLinkUrl is `<scheme>://open?hub=<origin>&kind=<kind>`: the server's address and a hint, never a token. */
export function appLinkUrl(scheme: string, hub: string, kind?: AppLinkKind): string {
  const q = new URLSearchParams({ hub: new URL(hub).origin })
  if (kind) q.set('kind', kind)
  return `${scheme}://open?${q.toString()}`
}

/** openAppLink hands the custom-scheme link to the system, which opens the app (or nothing, without it). */
export function openAppLink(url: string) {
  window.location.href = url
}
