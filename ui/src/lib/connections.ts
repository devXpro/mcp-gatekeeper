import type { ConnectSlots, Resource } from '../app/context'
import type { Connection } from './types'

/**
 * connectionResourceName is the name of the resource a connection belongs to: the one `resources` lists, else what the
 * application's `resourceName` says for a resource the account does not list, else the name the API sent with the
 * connection ("" when it has none).
 */
export function connectionResourceName(c: Connection, resources: Resource[], slots: Pick<ConnectSlots, 'resourceName'>): string {
  const id = typeof c.resource === 'string' ? c.resource : c.resource.id
  return (
    resources.find((r) => r.id === id)?.name ?? slots.resourceName?.(id) ?? (typeof c.resource === 'string' ? '' : (c.resource.name ?? ''))
  )
}
