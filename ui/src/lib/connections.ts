import type { ConnectSlots, Resource } from '../app/context'
import type { Connection } from './types'

/**
 * connectionResourceName is the name of the resource a connection belongs to: the one `resources` lists (its title, as
 * its card says, else its name), else what the application's `resourceName` says for a resource the account does not
 * list, else the name the API sent with the connection ("" when it has none).
 */
export function connectionResourceName(c: Connection, resources: Resource[], slots: Pick<ConnectSlots, 'resourceName'>): string {
  const id = typeof c.resource === 'string' ? c.resource : c.resource.id
  const r = resources.find((x) => x.id === id)
  return r?.title ?? r?.name ?? slots.resourceName?.(id) ?? (typeof c.resource === 'string' ? '' : (c.resource.name ?? ''))
}
