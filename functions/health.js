// SPDX-License-Identifier: MIT
import {
  ANALYZER_VERSION,
  ECOSYSTEM_ID,
  CONTROL_RULES,
  MAX_SOURCE_BYTES
} from "../lib/controlguard_static_analyzer.mjs";

export function onRequestGet() {
  return new Response(
    JSON.stringify(
      {
        ok: true,
        service: "ControlGuard-MCP",
        version: ANALYZER_VERSION,
        ecosystem: ECOSYSTEM_ID,
        rulesCount: CONTROL_RULES.length,
        outboundNetworkCalls: 0,
        stateless: true,
        strictCsp: true,
        maxPayloadBytes: MAX_SOURCE_BYTES,
        endpoints: {
          mcp: "/mcp",
          health: "/health",
          serverCard: "/.well-known/mcp/server-card.json"
        }
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
      }
    }
  );
}
