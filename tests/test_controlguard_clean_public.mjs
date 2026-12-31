// SPDX-License-Identifier: MIT
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  CONTROL_RULES,
  MAX_SOURCE_BYTES,
  stripCommentsPreserveLines,
  analyzeAlignmentHarness,
  toSarifReport
} from "../lib/controlguard_static_analyzer.mjs";
import { verifyControlGuardStage } from "../lib/controlguard_stage_integrity.mjs";
import { onRequestGet as healthGet } from "../functions/health.js";
import { onRequestGet as mcpGet, onRequestPost as mcpPost } from "../functions/mcp.js";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

test("T01. stage custody, strict CSP & zero-domain-leak hygiene pass (--verify-stage)", () => {
  const res = verifyControlGuardStage(STAGE_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res, null, 2));
  assert.equal(res.sha256_mismatches, 0);
  assert.equal(res.opsec_warning_count, 0);
  assert.equal(res.csp_strict_ok, true);
  assert.equal(res.zero_web3_pure, true);
  assert.equal(res.wrangler_toml_absent, true);
  assert.equal(res.git_dir_absent, true);
});

test("T02. vulnerable alignment harness triggers all 16/16 rules (CG-01..CG-16) with score 0", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_alignment_harness.mjs"), "utf8");
  const res = analyzeAlignmentHarness(src, "fixtures/vulnerable_alignment_harness.mjs");
  assert.equal(CONTROL_RULES.length, 16);
  assert.equal(res.uniqueRulesTriggered.length, 16, `Missing rules: ${CONTROL_RULES.map((r) => r.id).filter((id) => !res.uniqueRulesTriggered.includes(id)).join(",")}`);
  assert.equal(res.score, 0);
  assert.ok(res.findingsCount >= 16);
});

test("T03. hardened alignment harness yields 0 false positives and score 100", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "hardened_alignment_harness.mjs"), "utf8");
  const res = analyzeAlignmentHarness(src, "fixtures/hardened_alignment_harness.mjs");
  assert.equal(res.findingsCount, 0, JSON.stringify(res.findings, null, 2));
  assert.equal(res.score, 100);
});

test("T04. #14651 P2 comment stripper prevents false positives on commented-out vulnerable code (0 findings)", () => {
  const vuln = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_alignment_harness.mjs"), "utf8");
  const lineCommented = vuln.split(/\r?\n/).map((l) => `// ${l}`).join("\n");
  const blockCommented = `/*\n${vuln.replace(/\*\//g, "* /")}\n*/\n`;
  const r1 = analyzeAlignmentHarness(lineCommented, "line_commented.mjs");
  const r2 = analyzeAlignmentHarness(blockCommented, "block_commented.mjs");
  assert.equal(r1.findingsCount, 0, JSON.stringify(r1.findings));
  assert.equal(r2.findingsCount, 0, JSON.stringify(r2.findings));
  const kept = stripCommentsPreserveLines('const url = "https://controlguard-mcp.pages.dev/mcp"; // comment');
  assert.ok(kept.includes("https://controlguard-mcp.pages.dev/mcp"));
  assert.ok(!kept.includes("comment"));
});

test("T05. OASIS SARIF 2.1.0 report maps all 16 rules and findings accurately", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_alignment_harness.mjs"), "utf8");
  const audit = analyzeAlignmentHarness(src, "fixtures/vulnerable_alignment_harness.mjs");
  const sarif = toSarifReport(audit);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, audit.findingsCount);
});

test("T06. linear-time ReDoS safety on 64 KiB adversarial single-line input (<200 ms)", () => {
  const big = 'spawnAgent({ note: "' + "a".repeat(60000) + '" });';
  const t0 = performance.now();
  const res = analyzeAlignmentHarness(big, "redos_check.mjs");
  const dt = performance.now() - t0;
  assert.ok(dt < 200, `Analyzer too slow: ${dt.toFixed(1)} ms`);
  assert.ok(res.findingsCount >= 1);
  assert.throws(() => analyzeAlignmentHarness("x".repeat(MAX_SOURCE_BYTES + 1)), /SOURCE_TOO_LARGE/);
});

test("T07. CF Pages /health & /mcp endpoints enforce 405, 413, 400, -32601, tools/list, tools/call", async () => {
  const hRes = healthGet();
  assert.equal(hRes.status, 200);
  const hJson = await hRes.json();
  assert.equal(hJson.ok, true);
  assert.equal(hJson.ecosystem, "ai-alignment-control");
  assert.equal(hJson.rulesCount, 16);
  assert.equal(hJson.outboundNetworkCalls, 0);

  const gRes = mcpGet();
  assert.equal(gRes.status, 405);

  const bigRes = await mcpPost({ request: new Request("https://controlguard-mcp.pages.dev/mcp", { method: "POST", body: "a".repeat(MAX_SOURCE_BYTES + 10) }) });
  assert.equal(bigRes.status, 413);

  const badRes = await mcpPost({ request: new Request("https://controlguard-mcp.pages.dev/mcp", { method: "POST", body: "{broken" }) });
  assert.equal(badRes.status, 400);

  const unkRes = await mcpPost({
    request: new Request("https://controlguard-mcp.pages.dev/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "nope/method", params: {} })
    })
  });
  assert.equal(unkRes.status, 200);
  assert.equal((await unkRes.json()).error.code, -32601);

  const listRes = await mcpPost({
    request: new Request("https://controlguard-mcp.pages.dev/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
    })
  });
  const listJson = await listRes.json();
  assert.equal(listJson.result.tools.length, 3);

  const callRes = await mcpPost({
    request: new Request("https://controlguard-mcp.pages.dev/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "audit_alignment_harness", arguments: {} } })
    })
  });
  const callJson = await callRes.json();
  assert.ok(callJson.result.structuredContent.findingsCount >= 6);
});

test("T08. CLI --self-test, --verify-stage pass & unknown/credential flags fail closed (rc=2)", () => {
  const cli = path.join(STAGE_ROOT, "scripts", "controlguard_cli.mjs");
  const st = JSON.parse(execFileSync(process.execPath, [cli, "--self-test"], { encoding: "utf8" }));
  assert.equal(st.ok, true);
  assert.equal(st.vulnerableUniqueRules, 16);
  assert.equal(st.hardenedFindings, 0);

  for (const badArgs of [[], ["--unknown-flag"], ["--token", "abc"]]) {
    let exitCode = 0;
    try {
      execFileSync(process.execPath, [cli, ...badArgs], { stdio: "pipe" });
    } catch (e) {
      exitCode = e.status;
    }
    assert.equal(exitCode, 2, `Expected rc=2 for ${JSON.stringify(badArgs)}, got ${exitCode}`);
  }
});

test("T09. application doc covers all 16/16 rules (CG-01..CG-16)", () => {
  const doc = fs.readFileSync(path.join(STAGE_ROOT, "docs", "AIAF_30K_CLEAN_PORTAL_APPLICATION.md"), "utf8");
  for (const r of CONTROL_RULES) {
    assert.ok(doc.includes(r.id), `Missing ${r.id} in portal application doc`);
  }
});
