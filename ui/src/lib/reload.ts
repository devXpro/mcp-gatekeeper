import { storageKey } from '../config'

// A page that stays open over an update of the server has lost the files of its own build: what it had not loaded yet is
// gone. The same address, loaded from the server, brings the new build.

/** MissingCode: a page was opened and its code could not be loaded. */
export class MissingCode extends Error {}

/** AGAIN_MS: an address that fails again this soon is not loaded by itself once more. */
const AGAIN_MS = 60_000

/** reload loads the address of the page from the server. */
export const reload = () => window.location.reload()

/** mayReload says whether the address may be loaded again by itself, and remembers that it was. */
export function mayReload(address: string, now = Date.now()) {
  try {
    const key = storageKey('reloaded')
    const last = JSON.parse(sessionStorage.getItem(key) ?? 'null') as { address: string; at: number } | null
    if (last?.address === address && now - last.at < AGAIN_MS) return false
    sessionStorage.setItem(key, JSON.stringify({ address, at: now }))
    return true
  } catch {
    // Without the memory of it there is no guard against a loop.
    return false
  }
}
