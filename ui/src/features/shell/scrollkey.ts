import type { PageHandle } from './AppShell'

/**
 * scrollKey names the scroll position a page is opened at again: one per page, so going back to a list is where it was
 * left. A link to a place on the page (`#<id>`) is opened at that place, never where the page was left in an earlier
 * visit: its key is of this page load alone. (The router puts a position back whenever it gets to it, which for a page
 * that is drawn whole at once may be after the page went to its place.)
 */
export function scrollKey(loc: { pathname: string; hash: string }, handle: PageHandle | undefined, id: string | undefined) {
  const key = handle ? `${handle.page}:${id ?? ''}` : loc.pathname
  return loc.hash ? `${key}${loc.hash}@${performance.timeOrigin}` : key
}
