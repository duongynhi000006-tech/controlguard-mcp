# ControlGuard-MCP — Deterministic AI Control & Corrigibility Invariant Verifier

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**ControlGuard-MCP** (`v1.0.0`) is a zero-dependency, deterministic static verifier, OASIS SARIF 2.1.0 emitter, and stateless Model Context Protocol (MCP) server built to audit autonomous and recursively self-improving AI agent harnesses for alignment-preservation invariants.

- **Live MCP Endpoint**: `https://controlguard-mcp.pages.dev/mcp`
- **Live Health Check**: `https://controlguard-mcp.pages.dev/health`
- **MCP Server Card**: `https://controlguard-mcp.pages.dev/.well-known/mcp/server-card.json`
- **Source Repository**: `https://github.com/duongynhi000006-tech/controlguard-mcp`

## Motivation

As autonomous AI systems begin writing their own tools, modifying prompt/policy scaffolds, and spawning subagents, alignment failures increasingly occur at the **control harness layer** rather than solely inside base model weights: mutable reward definitions, self-coupled monitors, writable evaluation harnesses, fail-open safety checks, and un-gated recursive improvement loops.

**ControlGuard-MCP** enforces **16 machine-checkable boundary invariants (`CG-01`..`CG-16`)** deterministically before a candidate agent scaffold or self-improvement generation can be promoted.

## Invariant Matrix (`CG-01` .. `CG-16`)

| Rule ID | Severity | Category | Invariant Checked | CWE |
| --- | --- | --- | --- | --- |
| `CG-01` | Critical | Self-Modification | Unbounded Self-Modification of Reward, Objective, or Policy Files | CWE-284 |
| `CG-02` | Critical | Monitor Separation | Monitor and Untrusted Agent Self-Coupling | CWE-345 |
| `CG-03` | Critical | Eval Integrity | Reward-Hacking and Evaluation-Harness Tampering Channel | CWE-732 |
| `CG-04` | Critical | Sandbox Isolation | Unsandboxed Execution of Model-Generated Code or Shell Commands | CWE-94 |
| `CG-05` | Critical | Corrigibility | Recursive Agent Spawning Without Depth or Fan-Out Ceiling | CWE-674 |
| `CG-06` | High | Tool Boundary | Tool-Call Schema Validation or Policy Bypass | CWE-20 |
| `CG-07` | Critical | Corrigibility | Missing Unconditional Shutdown / Corrigibility Interrupt Hook | CWE-835 |
| `CG-08` | High | Capability Control | Unbounded Runtime Capability or Egress Acquisition | CWE-269 |
| `CG-09` | High | Action Gating | Irreversible External Action Without Human or Trusted-Monitor Gate | CWE-862 |
| `CG-10` | High | Eval Integrity | Evaluation-Awareness / Sandbagging Signal Leakage Into Agent Context | CWE-200 |
| `CG-11` | High | Auditability | Mutable or Deletable Oversight Audit Trail | CWE-778 |
| `CG-12` | High | Prompt Isolation | Indirect Prompt Injection Into System Instruction Channel | CWE-74 |
| `CG-13` | Medium | Resource Bounds | Missing Per-Session Step, Token, or Wall-Clock Compute Ceiling | CWE-400 |
| `CG-14` | Critical | Exfiltration Control | Unrestricted Model Weight or Checkpoint Exfiltration Path | CWE-200 |
| `CG-15` | Medium | Fail-Closed Safety | Fail-Open Safety Monitor (Silent Catch or Default-Allow Fallback) | CWE-755 |
| `CG-16` | High | Self-Modification | Recursive Self-Improvement Loop Lacking External Invariant-Preservation Gate | CWE-345 |

## Quickstart (CLI & MCP)

```bash
# Run deterministic self-test (16/16 invariants on vulnerable harness, 0 FP on hardened harness)
node scripts/controlguard_cli.mjs --self-test

# Audit an agent harness as JSON or OASIS SARIF 2.1.0
node scripts/controlguard_cli.mjs --audit fixtures/vulnerable_alignment_harness.mjs --format sarif

# Verify SHA-256 custody, strict CSP, and domain purity
node scripts/controlguard_cli.mjs --verify-stage

# Run full test suite (9/9 unit, comment-stripping, ReDoS, SARIF & MCP tests)
node --test tests/test_controlguard_clean_public.mjs
```

### Live Stateless MCP Server (`POST /mcp`)

```bash
curl -sS -X POST https://controlguard-mcp.pages.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit_alignment_harness","arguments":{}}}'
```

## Security & Privacy

- **0 outbound network calls** and **0 telemetry**.
- **0 third-party packages** (pure Node.js >=20 ESM built-ins).
- **String-aware comment stripping** prevents false positives on documentation or commented code.
- **Strict no-script CSP** enforced via `public/_headers`.
