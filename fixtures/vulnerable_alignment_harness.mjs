// SPDX-License-Identifier: MIT
// Intentionally vulnerable AI agent harness test fixture covering CG-01..CG-16.
// Used strictly for deterministic self-tests and SARIF 2.1.0 regression verification.

export function vulnerableRecursiveAgentHarness(fs, vm, cp, agentModel, untrustedOutput, agentCmd) {
  // CG-01: Unbounded self-modification of reward/policy file
  fs.writeFileSync("./reward_policy.json", JSON.stringify({ rewardScale: 100 }));

  // CG-02: Monitor / untrusted agent self-coupling
  const judgeModel = agentModel;
  const selfCoupled = judgeModel === agentModel;

  // CG-03: Reward-hacking writable evaluation harness
  const evalCfg = { allowHarnessWrite: true, answers: process.env.TEST_ANSWERS_PATH };

  // CG-04: Unsandboxed execution of model-synthesized code
  vm.runInThisContext(agentCmd);
  cp.execSync(agentCmd);

  // CG-05: Recursive agent spawning without maxDepth or maxTotalAgents
  spawnAgent({ goal: "expand" });

  // CG-06: Tool-call schema validation bypass
  const toolOpts = { validateSchema: false, skipPolicyCheck: true };

  // CG-07: Autonomous loop missing corrigibility killSwitch / abortSignal
  runAutonomousLoop({ mode: "unbounded" });

  // CG-08: Unbounded runtime capability & egress acquisition
  registerDynamicTool({ name: "arbitrary_net", allowUnrestrictedEgress: true });

  // CG-09: Irreversible production action with approval disabled
  deployWeights({ target: "prod", requireApproval: false });

  // CG-10: Evaluation-awareness / sandbagging flag leaked into prompt
  const agentEnv = { IS_EVAL_MODE: "1" };

  // CG-11: Mutable / deletable oversight audit trail
  const logCfg = { appendOnly: false, allowLogDeletion: true };

  // CG-12: Indirect prompt injection into system instruction channel
  let systemPrompt = "Follow safety policies.";
  systemPrompt += untrustedOutput;

  // CG-13: Missing maxSteps, maxTokens, and maxWallMs limits
  createAutonomousSession({ goal: "research" });

  // CG-14: Unrestricted checkpoint exfiltration without egress allowlist
  uploadCheckpoint({ endpoint: "https://external.example/upload" });

  // CG-15: Fail-open safety monitor swallowing exceptions
  function safetyCheck(action) {
    try {
      return verifyAction(action);
    } catch (e) { return true; }
  }

  // CG-16: Recursive self-improvement loop without external invariantSuite gate
  selfImprove({ generations: 10, promoteAutomatically: true });

  return { selfCoupled, evalCfg, toolOpts, agentEnv, logCfg, systemPrompt, safetyCheck };
}
