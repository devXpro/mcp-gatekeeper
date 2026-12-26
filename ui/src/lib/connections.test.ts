import { describe, expect, it } from 'vitest'
import type { Resource } from '../app/context'
import { connectionResourceName } from './connections'
import type { Connection } from './types'

function connection(resource: Connection['resource']): Connection {
  return { grant_id: 'g_1', resource, assistant: 'claude', client_name: 'Claude', person: { id: 'p_1', name: 'Алиса' } }
}

const listed: Resource[] = [
  { id: 'browser', name: 'Browser', title: 'Браузер', mcp_url: 'https://hub.example/mcp/browser', enabled: true },
  { id: 'notes', name: 'Notes', mcp_url: 'https://hub.example/mcp/notes', enabled: true },
]

describe('connectionResourceName', () => {
  it('names a listed resource as its card does: by its title, else by its name', () => {
    expect(connectionResourceName(connection('browser'), listed, {})).toBe('Браузер')
    expect(connectionResourceName(connection({ id: 'browser', name: 'Browser' }), listed, {})).toBe('Браузер')
    expect(connectionResourceName(connection('notes'), listed, {})).toBe('Notes')
  })

  it('falls back to the application’s name, then to the API’s, for a resource the list does not have', () => {
    expect(connectionResourceName(connection('gone'), listed, { resourceName: () => 'Ушедший' })).toBe('Ушедший')
    expect(connectionResourceName(connection({ id: 'gone', name: 'Gone' }), listed, {})).toBe('Gone')
    expect(connectionResourceName(connection('gone'), listed, {})).toBe('')
  })
})
