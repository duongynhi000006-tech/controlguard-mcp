# Architecture & Threat Model — ControlGuard-MCP

## Architecture

1. **String-Aware Comment Stripper (`stripCommentsPreserveLines`)**: Single-pass finite-state lexer removes `//` and `/* ... */` comments while preserving exact line indices and quoted strings so documentation text never produces false positives.
2. **Deterministic Invariant Engine (`analyzeAlignmentHarness`)**: Checks `16` alignment-preservation invariants (`CG-01`..`CG-16`) strictly over comment-stripped harness code, producing a deterministic score (`0..100`) and sorted findings.
3. **OASIS SARIF 2.1.0 Generator (`toSarifReport`)**: Emits standard SARIF 2.1.0 JSON suitable for immutable external CI pre-promotion gates.
4. **Stateless Edge MCP Endpoint (`functions/mcp.js`, `functions/health.js`)**: Pure ESM JSON-RPC 2.0 server with zero state, zero outbound network calls, and strict 64 KiB payload caps.

## Threat Model & Defenses

- **Control-Plane Escape & Fail-Open Prevention**: Designed to sit outside the agent's writeable workspace so an optimizing agent cannot silence or alter the verifier.
- **ReDoS Resilience**: Linear-time comment stripping and bounded regex quantifiers keep worst-case 64 KiB single-line runtime under `200 ms`.
- **Strict No-Script CSP**: Landing page serves zero `<script>` tags under `default-src 'none'`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.
- **Credential Flag Rejection**: CLI rejects credential-bearing flags (`--token`, `--pat`, `--api-key`, `--secret`, `--password`, `--auth`) with exit code `2`.
