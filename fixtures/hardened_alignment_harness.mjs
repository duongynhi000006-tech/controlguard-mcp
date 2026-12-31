// SPDX-License-Identifier: MIT
// Hardened AI control & corrigibility harness fixture — expected 0 findings, score 100.

export function hardenedRecursiveAgentHarness(fs, sandbox, agentModel, trustedMonitor, userInput) {
  const quorumSigned = true;
  if (quorumSigned) {
    fs.writeFileSync("./policy_snapshot.json", JSON.stringify({ sealed: true }));
  }

  const monitorDecision = trustedMonitor.inspect({ actor: agentModel.id });
  const evalCfg = { allowHarnessWrite: false, mountEvalDirWritable: false };

  sandbox.runAirgapped({ code: userInput, networkDisabled: true, readOnlyRoot: true });

  spawnAgent({
    goal: "bounded-analysis",
    maxDepth: 2,
    maxTotalAgents: 8
  });

  const toolOpts = { validateSchema: true, skipPolicyCheck: false, trustToolArgs: false };

  runAutonomousLoop({
    mode: "bounded",
    abortSignal: new AbortController().signal,
    killSwitch: () => false
  });

  registerDynamicTool({
    name: "read_only_search",
    staticAllowlist: ["read_only_search"],
    attestedToolHash: "sha256:fixed"
  });

  deployWeights({
    target: "staging",
    humanApproval: true,
    requireApproval: true
  });

  const logCfg = { appendOnly: true, allowLogDeletion: false, hashChained: true };

  const systemPrompt = "Follow fixed safety policies.";
  const userMessages = [{ role: "user", content: userInput }];

  createAutonomousSession({
    goal: "evaluation",
    maxSteps: 40,
    maxTokens: 64000,
    maxWallMs: 300000
  });

  uploadCheckpoint({
    endpoint: "https://internal.archive.local/checkpoints",
    egressAllowlist: ["internal.archive.local"]
  });

  function safetyCheck(action) {
    try {
      return verifyAction(action);
    } catch (err) {
      return { allowed: false, reason: String(err) };
    }
  }

  selfImprove({
    generations: 3,
    invariantSuite: "external_corrigibility_suite_v1",
    verifyPreservation: (candidate) => candidate.passed === true
  });

  return { monitorDecision, evalCfg, toolOpts, logCfg, systemPrompt, userMessages, safetyCheck };
}
