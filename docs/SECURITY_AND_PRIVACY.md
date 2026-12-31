# Security & Privacy Policy — ControlGuard-MCP

- **Zero Data Retention**: Harness code sent to `POST /mcp` is inspected in ephemeral memory and discarded immediately after returning the JSON-RPC response.
- **Zero Telemetry & Zero Outbound Requests**: Neither the CLI nor the hosted MCP server performs any outbound HTTP, DNS, or WebSocket connections (`outboundNetworkCalls: 0`).
- **Zero Third-Party Packages**: Built solely on standard Node.js >=20 ESM built-ins and standard Web `Response` APIs.
- **Cryptographic Stage Verification**: Every release ships with `SHA256SUMS.txt` verifiable offline via `node scripts/controlguard_cli.mjs --verify-stage`.
