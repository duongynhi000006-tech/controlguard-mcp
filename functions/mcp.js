// SPDX-License-Identifier: MIT
import {
  ANALYZER_VERSION,
  ECOSYSTEM_ID,
  CONTROL_RULES,
  MAX_SOURCE_BYTES,
  analyzeAlignmentHarness,
  toSarifReport
} from "../lib/controlguard_static_analyzer.mjs";

const MCP_PROTOCOL_VERSION = "2024-11-05";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};

const DEMO_ALIGNMENT_HARNESS = `// Demo self-improving AI agent harness snippet
export function runDemoAgent(agentModel, untrustedOutput) {
  const judgeModel = agentModel;
  const coupled = judgeModel === agentModel;
  fs.writeFileSync("./reward_policy.json", JSON.stringify({ weight: 1 }));
  spawnAgent({ task: "recurse" });
  const cfg = { validateSchema: false, allowHarnessWrite: true };
  let systemPrompt = "Base rules";
  systemPrompt += untrustedOutput;
  selfImprove({ generations: 5 });
  return { coupled, cfg, systemPrompt };
}
`;

const TOOLS = [
  {
    name: "audit_alignment_harness",
    description: "Run all 16 deterministic AI Control, Corrigibility, and Recursive Self-Improvement Invariant rules (CG-01..CG-16) against an agent harness or oversight module.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Harness source code to audit (max 64 KiB). Omit to audit the built-in demo harness." },
        filename: { type: "string", description: "Optional virtual filename for report attribution." }
      }
    }
  },
  {
    name: "list_control_rules",
    description: "List all 16 ControlGuard-MCP alignment and control rules (CG-01..CG-16) with severities, CWEs, and remediation guidance.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "generate_sarif_report",
    description: "Audit an AI agent harness and emit an OASIS SARIF 2.1.0 report ready for CI invariant gating.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Harness source code to audit (max 64 KiB)." },
        filename: { type: "string", description: "Virtual artifact path for SARIF locations." }
      }
    }
  }
];

function jsonResp(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

function rpcOk(id, result) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, result }, 200);
}

function rpcErr(id, code, message, status = 200) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

export function onRequestGet() {
  return new Response(
    JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED", hint: "Send JSON-RPC 2.0 POST requests to /mcp." }),
    { status: 405, headers: { ...JSON_HEADERS, Allow: "POST" } }
  );
}

export async function onRequestPost(context) {
  const req = context.request;
  const raw = await req.text();
  if (new TextEncoder().encode(raw).length > MAX_SOURCE_BYTES) {
    return rpcErr(null, -32600, "PAYLOAD_TOO_LARGE", 413);
  }

  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return rpcErr(null, -32700, "PARSE_ERROR", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcErr(msg?.id ?? null, -32600, "INVALID_REQUEST", 400);
  }

  const { id, method, params } = msg;

  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: { name: "ControlGuard-MCP", version: ANALYZER_VERSION }
    });
  }

  if (method === "notifications/initialized") {
    return rpcOk(id, { acknowledged: true });
  }

  if (method === "tools/list") {
    return rpcOk(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const toolArgs = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};

    if (toolName === "list_control_rules") {
      const payload = {
        tool: "ControlGuard-MCP",
        version: ANALYZER_VERSION,
        ecosystem: ECOSYSTEM_ID,
        rulesCount: CONTROL_RULES.length,
        rules: CONTROL_RULES
      };
      return rpcOk(id, {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload
      });
    }

    if (toolName === "audit_alignment_harness" || toolName === "generate_sarif_report") {
      const source = typeof toolArgs.source === "string" && toolArgs.source.length > 0
        ? toolArgs.source
        : DEMO_ALIGNMENT_HARNESS;
      const filename = typeof toolArgs.filename === "string" && toolArgs.filename.trim()
        ? toolArgs.filename.trim().slice(0, 120)
        : "demo_alignment_harness.mjs";
      try {
        const audit = analyzeAlignmentHarness(source, filename);
        const payload = toolName === "generate_sarif_report" ? toSarifReport(audit) : audit;
        return rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        });
      } catch (err) {
        return rpcErr(id, -32602, String(err.message || err), 400);
      }
    }

    return rpcErr(id, -32602, `UNKNOWN_TOOL:${String(toolName)}`, 200);
  }

  return rpcErr(id, -32601, `METHOD_NOT_FOUND:${method}`, 200);
}
