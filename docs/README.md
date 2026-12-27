# Documentation

Start with the [main README](../README.md) for what MCP Gatekeeper is and a short example. Then:

| If you want to | Read |
|---|---|
| Understand the parts and how a connector connects | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Put the gatekeeper into your Go server | [EMBEDDING.md](EMBEDDING.md) |
| Know every OAuth endpoint, rule and lifetime | [OAUTH.md](OAUTH.md) |
| Review the threat model and your own duties | [SECURITY.md](SECURITY.md) |
| Build the frontend with the admin UI package | [UI.md](UI.md), then [ui/README.md](../ui/README.md) |
| Run it, recover access, upgrade between versions | [OPERATIONS.md](OPERATIONS.md) |
| Build a native app on the account API | [NATIVE.md](NATIVE.md) |
| See what changed in each release | [CHANGELOG.md](../CHANGELOG.md) |

## The documents

- **[ARCHITECTURE.md](ARCHITECTURE.md):** components and packages, the interfaces between them, the request flow from
  MCP discovery to the first tool call, trust boundaries, the storage model, browser sessions and roles, the admin
  socket, the tunnel, and what lives only in memory.
- **[EMBEDDING.md](EMBEDDING.md):** the integration guide. Site and Brand, storage choice, each package's wiring,
  protecting MCP handlers, people and roles, access terms and permissions, native apps, Cloudflare Tunnel,
  application hooks, the configuration reference, and a complete program that compiles against the current
  version.
- **[OAUTH.md](OAUTH.md):** endpoints and metadata, resources and scopes, accepted clients (DCR, CIMD), authorize,
  the consent API, the code exchange and refresh, lifetimes, revocation, native apps, token validation, rate limits,
  audit and known limits.
- **[SECURITY.md](SECURITY.md):** the threat model, every secret and how it is stored, browser protections, the MCP
  door, client addresses, the admin socket, logs and audit, file modes, and a checklist of what the embedding
  application must do.
- **[UI.md](UI.md):** the `@devxpro/mcp-gatekeeper-ui` package: its screens, frontend setup, serving the build with
  `webui`, keeping it in step with the Go options, theming, strings, your own pages, and what a custom frontend
  would need.
- **[OPERATIONS.md](OPERATIONS.md):** migrations of both stores, retention and cleanup, the first run, lost access,
  restarts, logs and audit, settings that must stay stable, the tunnel, upgrade notes per version, development and
  CI.
- **[NATIVE.md](NATIVE.md):** native clients (v0.5.0, app connect and App Attest since v0.6.0, Android Key
  Attestation since v0.11.0): the session
  transport for native apps, the sessions list, device links, recovery links, app connect, the app authenticator's
  exact bytes, discovery, link formats, and their threats.

The Go package comments (`go doc github.com/devXpro/mcp-gatekeeper/<package>`) are the reference for every exported
identifier.
