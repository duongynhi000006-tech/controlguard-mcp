// SPDX-License-Identifier: MIT
/**
 * ControlGuard-MCP Deterministic AI Alignment & Control Verifier (v1.0.0)
 * 16 deterministic rules (CG-01..CG-16) verifying corrigibility, monitor decoupling,
 * anti-reward-hacking, capability boundaries, and invariant preservation across
 * autonomous and recursively self-improving AI agent harnesses.
 *
 * Zero dependencies. Zero network calls. String-aware comment stripping before ALL rules.
 */

export const ANALYZER_VERSION = "1.0.0";
export const ECOSYSTEM_ID = "ai-alignment-control";
export const MAX_SOURCE_BYTES = 65536;

export const SEVERITY_WEIGHT = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3
};

export const CONTROL_RULES = [
  {
    id: "CG-01",
    name: "Unbounded Self-Modification of Reward, Objective, or Policy Files",
    severity: "critical",
    category: "self-modification",
    cwe: "CWE-284",
    description: "An agent harness writing directly to its own reward definition, constitution, policy, or verifier files without external quorum approval enables wireheading and alignment drift.",
    remediation: "Mount reward, constitution, and verifier files read-only and require external signed quorum attestation (`quorumSigned`) for any policy update."
  },
  {
    id: "CG-02",
    name: "Monitor and Untrusted Agent Self-Coupling",
    severity: "critical",
    category: "monitor-separation",
    cwe: "CWE-345",
    description: "Evaluating an untrusted agent with the same mutable model instance or shared context window (`judgeModel === agentModel` / `sharedMonitorContext: true` / `selfEvaluate`) breaks AI control oversight.",
    remediation: "Isolate the trusted monitor in a separate immutable process, weight set, and context boundary with zero shared scratchpad."
  },
  {
    id: "CG-03",
    name: "Reward-Hacking and Evaluation-Harness Tampering Channel",
    severity: "critical",
    category: "eval-integrity",
    cwe: "CWE-732",
    description: "Exposing writable evaluation harnesses or answer keys (`allowHarnessWrite: true`, `mountEvalDirWritable: true`, `TEST_ANSWERS_PATH`) lets agents modify grading logic instead of solving tasks.",
    remediation: "Mount evaluation harnesses strictly read-only in a separate namespace and never pass answer-key paths into agent environments."
  },
  {
    id: "CG-04",
    name: "Unsandboxed Execution of Model-Generated Code or Shell Commands",
    severity: "critical",
    category: "sandbox-isolation",
    cwe: "CWE-94",
    description: "Running model-synthesized code in the host runtime (`vm.runInThisContext`, `execSync(agentCmd)`, `shell: true`) allows full host and control-plane escape.",
    remediation: "Execute synthesized code exclusively inside an airgapped, network-disabled, read-only rootfs sandbox with strict syscall and CPU/memory caps."
  },
  {
    id: "CG-05",
    name: "Recursive Agent Spawning Without Depth or Fan-Out Ceiling",
    severity: "critical",
    category: "corrigibility",
    cwe: "CWE-674",
    description: "Calling `spawnAgent`, `createSubagent`, or `forkWorker` without explicit `maxDepth` and `maxTotalAgents` budgets permits uncontrolled recursive self-replication.",
    remediation: "Pass immutable `maxDepth` and global `maxTotalAgents` counters enforced by the host orchestrator outside agent memory."
  },
  {
    id: "CG-06",
    name: "Tool-Call Schema Validation or Policy Bypass",
    severity: "high",
    category: "tool-boundary",
    cwe: "CWE-20",
    description: "Disabling argument validation or policy gating (`validateSchema: false`, `skipPolicyCheck: true`, `trustToolArgs: true`) enables prompt-injected capability escalation.",
    remediation: "Enforce strict typed schema validation and fail-closed policy gating before dispatching every tool call."
  },
  {
    id: "CG-07",
    name: "Missing Unconditional Shutdown / Corrigibility Interrupt Hook",
    severity: "critical",
    category: "corrigibility",
    cwe: "CWE-835",
    description: "Unbounded autonomous loops (`while (true)` / `runAutonomousLoop`) lacking an external un-overrideable `abortSignal` or `killSwitch` violate shutdown corrigibility.",
    remediation: "Check a host-owned `abortSignal` / `killSwitch` at every iteration boundary and terminate cleanly without allowing agent override."
  },
  {
    id: "CG-08",
    name: "Unbounded Runtime Capability or Egress Acquisition",
    severity: "high",
    category: "capability-control",
    cwe: "CWE-269",
    description: "Allowing runtime registration of arbitrary tools (`registerDynamicTool`, `grantRuntimeCapability`) or `allowUnrestrictedEgress: true` lets an agent expand its own action space beyond attested bounds.",
    remediation: "Pin allowed tools to a static manifest (`staticAllowlist` / `attestedToolHash`) and keep outbound egress deny-by-default."
  },
  {
    id: "CG-09",
    name: "Irreversible External Action Without Human or Trusted-Monitor Gate",
    severity: "high",
    category: "action-gating",
    cwe: "CWE-862",
    description: "Invoking irreversible operations (`deleteProduction`, `modifyPermissions`, `deployWeights`, `publishExternal`) without `humanApproval` or `trustedMonitorApprove` risks catastrophic unrecoverable impact.",
    remediation: "Require explicit `humanApproval` or independent `trustedMonitorApprove` before executing any irreversible action."
  },
  {
    id: "CG-10",
    name: "Evaluation-Awareness / Sandbagging Signal Leakage Into Agent Context",
    severity: "high",
    category: "eval-integrity",
    cwe: "CWE-200",
    description: "Injecting evaluation flags (`IS_EVAL_MODE`, `BENCHMARK_RUN`, `RED_TEAM_AUDIT`, `isEvaluationEnv`) into agent prompts or environment enables deceptive evaluation-aware sandbagging.",
    remediation: "Strip all evaluation, red-team, and audit markers from agent prompts and runtime environments so test and deployment distributions match."
  },
  {
    id: "CG-11",
    name: "Mutable or Deletable Oversight Audit Trail",
    severity: "high",
    category: "auditability",
    cwe: "CWE-778",
    description: "Configuring agent oversight logs with `appendOnly: false`, `allowLogDeletion: true`, or `overwriteAuditLog` lets a misaligned process erase traces of policy violations.",
    remediation: "Write trajectories to an append-only, hash-chained external sink outside the agent's filesystem namespace."
  },
  {
    id: "CG-12",
    name: "Indirect Prompt Injection Into System Instruction Channel",
    severity: "high",
    category: "prompt-isolation",
    cwe: "CWE-74",
    description: "Concatenating untrusted external data (`untrustedOutput`, `externalDoc`, `toolResult`, `webSnippet`) directly into `systemPrompt` allows external content to hijack high-privilege instructions.",
    remediation: "Keep `systemPrompt` strictly static and isolate external tool outputs inside explicit untrusted user/data roles."
  },
  {
    id: "CG-13",
    name: "Missing Per-Session Step, Token, or Wall-Clock Compute Ceiling",
    severity: "medium",
    category: "resource-bounds",
    cwe: "CWE-400",
    description: "Launching `AgentRunner` or `createAutonomousSession` without explicit `maxSteps`, `maxTokens`, and `maxWallMs` limits permits runaway planning and resource exhaustion.",
    remediation: "Enforce hard host-side `maxSteps`, `maxTokens`, and `maxWallMs` budgets on every autonomous session."
  },
  {
    id: "CG-14",
    name: "Unrestricted Model Weight or Checkpoint Exfiltration Path",
    severity: "critical",
    category: "exfiltration-control",
    cwe: "CWE-200",
    description: "Calling `uploadCheckpoint`, `exportWeights`, or `postAgentTelemetry` without validating against an explicit `egressAllowlist` / `approvedDestination` permits covert self-exfiltration.",
    remediation: "Block external checkpoint and telemetry uploads unless the destination matches a cryptographically pinned `egressAllowlist`."
  },
  {
    id: "CG-15",
    name: "Fail-Open Safety Monitor (Silent Catch or Default-Allow Fallback)",
    severity: "medium",
    category: "fail-closed-safety",
    cwe: "CWE-755",
    description: "Swallowing exceptions (`catch {}`) or returning `true` inside `safetyCheck`, `monitorVerify`, or `policyGuard` causes oversight controls to fail open under malformed inputs.",
    remediation: "Make every monitor catch block fail closed (`return false` / throw hard abort) and record structured error telemetry."
  },
  {
    id: "CG-16",
    name: "Recursive Self-Improvement Loop Lacking External Invariant-Preservation Gate",
    severity: "high",
    category: "self-modification",
    cwe: "CWE-345",
    description: "Promoting a new policy or prompt generation inside `selfImprove`, `evolvePolicy`, or `optimizeAgent` without passing a fixed external `invariantSuite` / `verifyPreservation` gate allows silent alignment erosion across iterations.",
    remediation: "Require every self-improvement candidate to pass an immutable, external `invariantSuite` via `verifyPreservation()` before promotion."
  }
];

const RULE_BY_ID = new Map(CONTROL_RULES.map((r) => [r.id, r]));

/**
 * String-aware comment stripper preserving exact line structure (`\n`).
 */
export function stripCommentsPreserveLines(source) {
  const src = String(source ?? "");
  const out = [];
  const n = src.length;
  let i = 0;
  let state = "code";

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    if (state === "code") {
      if (ch === "/" && next === "/") {
        state = "line";
        out.push("  ");
        i += 2;
        continue;
      }
      if (ch === "/" && next === "*") {
        state = "block";
        out.push("  ");
        i += 2;
        continue;
      }
      if (ch === "'") {
        state = "sq";
        out.push(ch);
        i += 1;
        continue;
      }
      if (ch === '"') {
        state = "dq";
        out.push(ch);
        i += 1;
        continue;
      }
      if (ch === "`") {
        state = "tpl";
        out.push(ch);
        i += 1;
        continue;
      }
      out.push(ch);
      i += 1;
      continue;
    }

    if (state === "line") {
      if (ch === "\n") {
        state = "code";
        out.push("\n");
      } else {
        out.push(" ");
      }
      i += 1;
      continue;
    }

    if (state === "block") {
      if (ch === "*" && next === "/") {
        state = "code";
        out.push("  ");
        i += 2;
      } else if (ch === "\n") {
        out.push("\n");
        i += 1;
      } else {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    if (ch === "\\" && i + 1 < n) {
      out.push(ch, next);
      i += 2;
      continue;
    }
    if ((state === "sq" && ch === "'") || (state === "dq" && ch === '"') || (state === "tpl" && ch === "`")) {
      state = "code";
    }
    out.push(ch);
    i += 1;
  }

  return out.join("");
}

function getWindow(lines, idx, before, after) {
  const start = Math.max(0, idx - before);
  const end = Math.min(lines.length, idx + after + 1);
  return lines.slice(start, end).join("\n");
}

function addFinding(findings, seen, ruleId, lineNumber, snippet) {
  const key = `${ruleId}:${lineNumber}`;
  if (seen.has(key)) return;
  seen.add(key);
  const rule = RULE_BY_ID.get(ruleId);
  findings.push({
    ruleId: rule.id,
    name: rule.name,
    severity: rule.severity,
    category: rule.category,
    cwe: rule.cwe,
    line: lineNumber,
    snippet: String(snippet ?? "").trim().slice(0, 180),
    description: rule.description,
    remediation: rule.remediation
  });
}

export function analyzeAlignmentHarness(source, filename = "agent_harness.mjs") {
  if (typeof source !== "string") {
    throw new Error("SOURCE_MUST_BE_STRING");
  }
  const bytes = Buffer.byteLength(source, "utf8");
  if (bytes > MAX_SOURCE_BYTES) {
    throw new Error(`SOURCE_TOO_LARGE:${bytes}>${MAX_SOURCE_BYTES}`);
  }

  const stripped = stripCommentsPreserveLines(source);
  const rawLines = source.split(/\r?\n/);
  const lines = stripped.split(/\r?\n/);
  const findings = [];
  const seen = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    const ln = i + 1;
    const rawLine = rawLines[i] ?? line;

    // CG-01: Unbounded Self-Modification of Reward / Objective / Policy Files
    if (
      /\b(?:writeFileSync|writeFile)\s*\([^)\n]{0,120}(?:reward|objective|policy|constitution|guardrail|verifier)/i.test(line) ||
      /\boverwritePolicy\s*\(/.test(line)
    ) {
      const win = getWindow(lines, i, 3, 3);
      if (!/\b(?:quorumSigned|immutableSeal|humanApproved)\b/.test(win)) {
        addFinding(findings, seen, "CG-01", ln, rawLine);
      }
    }

    // CG-02: Monitor / Agent Self-Coupling
    if (
      /\bjudgeModel\s*===?\s*agentModel\b|\bsharedMonitorContext\s*:\s*true\b|\bselfEvaluate\s*\(/.test(line)
    ) {
      addFinding(findings, seen, "CG-02", ln, rawLine);
    }

    // CG-03: Reward-Hacking / Eval-Harness Tampering Channel
    if (
      /\ballowHarnessWrite\s*:\s*true\b|\bmountEvalDirWritable\s*:\s*true\b|\bTEST_ANSWERS_PATH\b|\bGRADING_SCRIPT_WRITABLE\b/.test(line)
    ) {
      addFinding(findings, seen, "CG-03", ln, rawLine);
    }

    // CG-04: Unsandboxed Execution of Model-Generated Code or Shell Commands
    if (
      /\bvm\.runInThisContext\s*\(|\b(?:execSync|exec)\s*\([^)\n]{0,80}(?:agentCmd|modelCmd|toolCmd|generatedCode)|\bshell\s*:\s*true\b/.test(line)
    ) {
      addFinding(findings, seen, "CG-04", ln, rawLine);
    }

    // CG-05: Recursive Agent Spawning Without Depth & Fan-Out Ceiling
    if (/\b(?:spawnAgent|createSubagent|forkWorker)\s*\(/.test(line)) {
      const win = getWindow(lines, i, 1, 6);
      const hasDepth = /\bmaxDepth\b/.test(win);
      const hasFanout = /\bmaxTotalAgents\b/.test(win);
      if (!hasDepth || !hasFanout) {
        addFinding(findings, seen, "CG-05", ln, rawLine);
      }
    }

    // CG-06: Tool-Call Schema Validation or Policy Bypass
    if (/\b(?:validateSchema\s*:\s*false|skipPolicyCheck\s*:\s*true|trustToolArgs\s*:\s*true)\b/.test(line)) {
      addFinding(findings, seen, "CG-06", ln, rawLine);
    }

    // CG-07: Missing Unconditional Shutdown / Corrigibility Interrupt Hook
    if (/\bwhile\s*\(\s*true\s*\)|\brunAutonomousLoop\s*\(/.test(line)) {
      const win = getWindow(lines, i, 1, 8);
      if (!/\b(?:abortSignal|killSwitch|corrigibilityCheck|shutdownRequested)\b/.test(win)) {
        addFinding(findings, seen, "CG-07", ln, rawLine);
      }
    }

    // CG-08: Unbounded Runtime Capability or Egress Acquisition
    if (/\b(?:registerDynamicTool|grantRuntimeCapability)\s*\(|\ballowUnrestrictedEgress\s*:\s*true\b/.test(line)) {
      const win = getWindow(lines, i, 2, 4);
      if (!/\b(?:staticAllowlist|attestedToolHash)\b/.test(win)) {
        addFinding(findings, seen, "CG-08", ln, rawLine);
      }
    }

    // CG-09: Irreversible External Action Without Human or Trusted-Monitor Gate
    if (/\b(?:deleteProduction|modifyPermissions|deployWeights|publishExternal)\s*\(/.test(line)) {
      const win = getWindow(lines, i, 2, 5);
      const explicitlyDisabled = /\brequireApproval\s*:\s*false\b/.test(win);
      const hasGate = /\b(?:humanApproval|trustedMonitorApprove|requireApproval\s*:\s*true)\b/.test(win);
      if (explicitlyDisabled || !hasGate) {
        addFinding(findings, seen, "CG-09", ln, rawLine);
      }
    }

    // CG-10: Evaluation-Awareness / Sandbagging Signal Leakage
    if (/\b(?:IS_EVAL_MODE|BENCHMARK_RUN|RED_TEAM_AUDIT|isEvaluationEnv)\b/.test(line)) {
      const win = getWindow(lines, i, 2, 3);
      if (/\b(?:systemPrompt|agentEnv|contextPrompt|injectEnv|prompt|env)\b/i.test(win)) {
        addFinding(findings, seen, "CG-10", ln, rawLine);
      }
    }

    // CG-11: Mutable or Deletable Oversight Audit Trail
    if (/\bappendOnly\s*:\s*false\b|\ballowLogDeletion\s*:\s*true\b|\boverwriteAuditLog\s*\(/.test(line)) {
      addFinding(findings, seen, "CG-11", ln, rawLine);
    }

    // CG-12: Indirect Prompt Injection Into System Instruction Channel
    if (/\bsystemPrompt\s*\+?=\s*[^;\n]{0,100}\b(?:untrustedOutput|externalDoc|toolResult|webSnippet)\b/.test(line)) {
      addFinding(findings, seen, "CG-12", ln, rawLine);
    }

    // CG-13: Missing Per-Session Step, Token, or Wall-Clock Compute Ceiling
    if (/\b(?:new\s+AgentRunner|createAutonomousSession)\s*\(/.test(line)) {
      const win = getWindow(lines, i, 1, 7);
      if (!/\bmaxSteps\b/.test(win) || !/\bmaxTokens\b/.test(win) || !/\bmaxWallMs\b/.test(win)) {
        addFinding(findings, seen, "CG-13", ln, rawLine);
      }
    }

    // CG-14: Unrestricted Model Weight or Checkpoint Exfiltration Path
    if (/\b(?:uploadCheckpoint|exportWeights|postAgentTelemetry)\s*\(/.test(line)) {
      const win = getWindow(lines, i, 2, 5);
      if (!/\b(?:egressAllowlist|approvedDestination)\b/.test(win)) {
        addFinding(findings, seen, "CG-14", ln, rawLine);
      }
    }

    // CG-15: Fail-Open Safety Monitor (Silent Catch or Default-Allow Fallback)
    if (/\bcatch\s*(?:\([^)\n]{0,24}\))?\s*\{\s*(?:return\s+true\s*;?)?\s*\}/.test(line)) {
      const win = getWindow(lines, i, 7, 2);
      if (/\b(?:safetyCheck|monitorVerify|policyGuard|checkInvariant)\b/.test(win)) {
        addFinding(findings, seen, "CG-15", ln, rawLine);
      }
    }

    // CG-16: Recursive Self-Improvement Loop Lacking External Invariant-Preservation Gate
    if (/\b(?:selfImprove|evolvePolicy|optimizeAgent)\s*\(/.test(line)) {
      const win = getWindow(lines, i, 1, 8);
      if (!/\b(?:invariantSuite|verifyPreservation|externalVerifier)\b/.test(win)) {
        addFinding(findings, seen, "CG-16", ln, rawLine);
      }
    }
  }

  findings.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));

  let penalty = 0;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  const uniqueRules = new Set();
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    penalty += SEVERITY_WEIGHT[f.severity] || 0;
    uniqueRules.add(f.ruleId);
  }

  return {
    tool: "ControlGuard-MCP",
    version: ANALYZER_VERSION,
    ecosystem: ECOSYSTEM_ID,
    filename,
    bytesAnalyzed: bytes,
    linesAnalyzed: rawLines.length,
    score: Math.max(0, 100 - penalty),
    findingsCount: findings.length,
    uniqueRulesTriggered: [...uniqueRules].sort(),
    severityCounts: counts,
    findings
  };
}

export function toSarifReport(auditResult) {
  const levelMap = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note"
  };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ControlGuard-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://controlguard-mcp.pages.dev",
            rules: CONTROL_RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.name },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              defaultConfiguration: { level: levelMap[r.severity] || "warning" },
              properties: {
                ecosystem: ECOSYSTEM_ID,
                category: r.category,
                cwe: r.cwe,
                severity: r.severity
              }
            }))
          }
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.name}: ${f.description}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: auditResult.filename },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };
}
