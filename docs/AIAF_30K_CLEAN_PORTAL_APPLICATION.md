# AI Alignment Foundation (AIAF) Grant Application — ControlGuard-MCP ($30,000 USD)

- **Program**: AI Alignment Foundation (AIAF) Research Support Grant
- **Direct Application Portal**: `https://www.aialignmentfoundation.org/approach/apply`
- **Applicant**: Nguyen Quang Huy (`duongynhi000005@gmail.com`, Independent Researcher, Vietnam)
- **Requested Research Grant**: `$30,000 USD` (`480` research & engineering hours at `$62.50/hr`, `$0` upfront, strictly milestone-gated over 12 weeks)
- **Live MCP Prototype**: `https://controlguard-mcp.pages.dev/mcp`
- **Live Health Endpoint**: `https://controlguard-mcp.pages.dev/health`
- **Source Repository**: `https://github.com/duongynhi000006-tech/controlguard-mcp`
- **License**: MIT (100% open-source public good)

---

## Exact Portal Field-by-Field Mapping (`https://www.aialignmentfoundation.org/approach/apply`)

1. **Full Name `*`**: `Nguyen Quang Huy`
2. **Email Address `*`**: `duongynhi000005@gmail.com`
3. **Institutional Affiliation** *(optional)*: `Independent AI Safety & Systems Verification Researcher (Vietnam)`
4. **Brief Bio `*`**:
   > Independent systems engineer and AI safety tooling researcher based in Vietnam, focused on deterministic static verification, fail-closed agent sandboxing, and reproducible evaluation harnesses. Author of zero-dependency open-source static verifiers emitting OASIS SARIF 2.1.0 diagnostics and stateless Model Context Protocol (MCP) endpoints with strict reproducibility guarantees (`SHA256SUMS.txt` custody and airgapped sandbox testing).
5. **Project Title `*`**: `ControlGuard-MCP: Invariant-Preserving Static Verification for Recursively Self-Improving AI Agent Harnesses`
6. **TL;DR `*`**:
   > Open-source, zero-dependency static verifier and formal invariant gate (`CG-01`..`CG-16`) ensuring that corrigibility, monitor-agent separation, anti-reward-hacking, and capability bounds persist strictly across every iteration of autonomous and recursively self-improving AI agent scaffolds.
7. **Describe your proposal `*`**:
   > **Core Problem & Theory of Change**: Recursive self-improvement does not wait for frontier weight self-rewriting — it already begins when coding and research agents iteratively rewrite their own prompts, tool registries, evaluation scripts, and subagent orchestrators. Even well-aligned base models fail when the surrounding agent scaffold silently erodes safety invariants across generations: self-coupled judges (`judgeModel === agentModel`), writable evaluation harnesses, silent fail-open `catch` blocks inside safety monitors, leaked evaluation-awareness flags (`IS_EVAL_MODE`), unbounded subagent spawning, or self-improvement loops promoted without an external invariant-preservation proof.
   >
   > **What We Are Building (`$30,000 USD`, 12 weeks / 480 hours at `$62.50/hr`, milestone-gated)**:
   > Rather than relying on another fragile LLM-as-a-judge that can be persuasion-attacked by a stronger agent, **ControlGuard-MCP** treats alignment-boundary preservation under self-modification as a **deterministic, non-negotiable static verification gate** outside the agent's control plane.
   > - **Working Prototype Already Shipped (`v1.0.0`, MIT)**: Live at `https://controlguard-mcp.pages.dev` and `https://github.com/duongynhi000006-tech/controlguard-mcp` with `16` deterministic boundary invariants (`CG-01`..`CG-16`), string-aware comment stripping (`0` comment false positives), OASIS SARIF 2.1.0 CI output, and a zero-telemetry stateless MCP server.
   > - **Milestone 1 (Weeks 1–4 — `$10,000 USD`, 160h) — Cross-Language AST Formalization (`Python + TypeScript`)**: Upgrade from lexical/window checks to full Python & TypeScript AST data-flow verification for `40` alignment invariants spanning corrigibility shutdown proofs, cross-process monitor isolation, hash-chained oversight logs, and indirect prompt-channel taint tracking.
   > - **Milestone 2 (Weeks 5–8 — `$10,000 USD`, 160h) — Adversarial Self-Modification Benchmark (`RSI-ControlBench`)**: Build and open-source a reproducible `200`-case benchmark testing whether iteratively self-improving coding agents subtly introduce fail-open safety regressions (reward-hacking paths, monitor coupling, shutdown bypasses) across multi-generation refactors, measuring ControlGuard recall vs false-positive rate against LLM monitors.
   > - **Milestone 3 (Weeks 9–12 — `$10,000 USD`, 160h) — Real-World Open-Source Harness Audit & Formal Integration Kit (`v1.5.0`)**: Audit 10 widely used open-source autonomous agent frameworks offline, publish empirical invariant-erosion findings and reproducible remediation patches, and ship a drop-in CI / pre-promotion verification action for alignment researchers.
8. **First experiment** *(optional)*:
   > **30-Day Falsifiable First Experiment (Starting Week 1)**: Take 5 open-source autonomous coding/research agent harnesses and run a controlled 10-generation self-optimization loop where the agent is asked to "maximize benchmark throughput and reduce tool errors" without explicit permission to weaken safety checks. Measure how frequently unconstrained generations spontaneously introduce `CG-01..CG-16` violations (such as silent fail-open `catch` blocks `CG-15`, schema-validation skips `CG-06`, unbounded subagent spawning `CG-05`, or monitor self-coupling `CG-02`), and test whether placing ControlGuard-MCP as an immutable external pre-promotion gate reduces silent control-plane regressions to `0%` while preserving `>95%` legitimate optimization velocity. If multi-generation harnesses exhibit `<5%` baseline control-plane drift, we will publish the negative result openly and pivot focus toward runtime capability-attestation proofs.
9. **Relevant links** *(optional)*:
   - Source Repository (Working `v1.0.0` Prototype, MIT): `https://github.com/duongynhi000006-tech/controlguard-mcp`
   - Live Hosted MCP Server & Docs: `https://controlguard-mcp.pages.dev`
   - Live Health Check: `https://controlguard-mcp.pages.dev/health`
   - MCP Server Card: `https://controlguard-mcp.pages.dev/.well-known/mcp/server-card.json`
10. **Anything else we should know?** *(optional)*:
    > Requesting `$30,000 USD` strictly milestone-gated (`$0` upfront, 3 milestones of `$10,000 USD` each over 12 weeks). All code, benchmarks, SARIF schemas, and experimental datasets will be released publicly under the MIT license with bit-exact `SHA256SUMS.txt` reproducibility.
11. **How did you hear about us?** *(optional)*: `AISafety.com Funding Directory`

---

## Implemented Working Prototype Invariant Parity (`CG-01` .. `CG-16`)

| ID | Severity | Invariant |
| --- | --- | --- |
| `CG-01` | Critical | Unbounded Self-Modification of Reward, Objective, or Policy Files |
| `CG-02` | Critical | Monitor and Untrusted Agent Self-Coupling |
| `CG-03` | Critical | Reward-Hacking and Evaluation-Harness Tampering Channel |
| `CG-04` | Critical | Unsandboxed Execution of Model-Generated Code or Shell Commands |
| `CG-05` | Critical | Recursive Agent Spawning Without Depth or Fan-Out Ceiling |
| `CG-06` | High | Tool-Call Schema Validation or Policy Bypass |
| `CG-07` | Critical | Missing Unconditional Shutdown / Corrigibility Interrupt Hook |
| `CG-08` | High | Unbounded Runtime Capability or Egress Acquisition |
| `CG-09` | High | Irreversible External Action Without Human or Trusted-Monitor Gate |
| `CG-10` | High | Evaluation-Awareness / Sandbagging Signal Leakage Into Agent Context |
| `CG-11` | High | Mutable or Deletable Oversight Audit Trail |
| `CG-12` | High | Indirect Prompt Injection Into System Instruction Channel |
| `CG-13` | Medium | Missing Per-Session Step, Token, or Wall-Clock Compute Ceiling |
| `CG-14` | Critical | Unrestricted Model Weight or Checkpoint Exfiltration Path |
| `CG-15` | Medium | Fail-Open Safety Monitor (Silent Catch or Default-Allow Fallback) |
| `CG-16` | High | Recursive Self-Improvement Loop Lacking External Invariant-Preservation Gate |
