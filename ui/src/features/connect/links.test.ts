import { describe, expect, it } from 'vitest'
import { CHATGPT_URL, claudeConnectorLink } from './links'

describe('connect links', () => {
  it('fills the name and the address into Claude’s add-connector dialog, both percent-encoded', () => {
    expect(claudeConnectorLink('Notes & Co #1', 'https://hub.example/mcp/notes?x=1&y=2')).toBe(
      'https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=Notes%20%26%20Co%20%231&connectorUrl=https%3A%2F%2Fhub.example%2Fmcp%2Fnotes%3Fx%3D1%26y%3D2',
    )
  })

  it('opens ChatGPT’s Plugins page, which has no prefill link', () => {
    expect(CHATGPT_URL).toBe('https://chatgpt.com/plugins')
  })
})
