// Where the connect page's assistant buttons go.

/** CHATGPT_URL is ChatGPT's Plugins page, where "+ → Add custom MCP server" takes the copied address. */
export const CHATGPT_URL = 'https://chatgpt.com/plugins'

const CLAUDE_URL = 'https://claude.ai/customize/connectors'

/**
 * claudeConnectorLink is claude.ai's install link for a custom connector. It opens the "Add custom connector" dialog
 * with this name and MCP address filled in, and the person still reviews and confirms there
 * (https://claude.com/docs/connectors/building/directory-vs-custom). ChatGPT has no such link yet
 * (openai/openai-apps-sdk-examples#223), so its button copies the address and opens CHATGPT_URL.
 */
export function claudeConnectorLink(name: string, mcpURL: string): string {
  return `${CLAUDE_URL}?modal=add-custom-connector&connectorName=${encodeURIComponent(name)}&connectorUrl=${encodeURIComponent(mcpURL)}`
}
