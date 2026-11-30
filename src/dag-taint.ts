import type { Finding, Severity } from '@detonation/core';
import {
  analyzeCodeNode,
  analyzeNodeParameterExpressions,
} from './code-ast.js';
import type {
  CodeAstAnalysisResult,
  CodeNodeFinding,
  DagAnalysisResult,
  ExpressionInterpolationHit,
  MemoryLoopFinding,
  OpaqueNodeFinding,
  TrifectaPath,
  WorkflowEdge,
  WorkflowGraph,
  WorkflowNode,
} from './types.js';

interface ReachResult {
  visited: Set<string>;
  parent: Map<string, { prevId: string; edge: WorkflowEdge }>;
}

function bfsReachability(
  startId: string,
  adjacency: Map<string, WorkflowEdge[]>,
  options?: {
    blockedNodes?: Set<string>;
    stopAfterNodes?: Set<string>;
  },
): ReachResult {
  const visited = new Set<string>([startId]);
  const parent = new Map<string, { prevId: string; edge: WorkflowEdge }>();
  const queue: string[] = [startId];
  const blockedNodes = options?.blockedNodes;
  const stopAfterNodes = options?.stopAfterNodes;

  while (queue.length > 0) {
    const current = queue.shift();
    if (!current) continue;

    // Deterministic guardrail barrier: visit the barrier itself, but halt taint propagation past it
    if (current !== startId && stopAfterNodes?.has(current)) {
      continue;
    }

    const outgoing = adjacency.get(current) ?? [];

    for (const edge of outgoing) {
      if (blockedNodes?.has(edge.to)) continue;
      if (!visited.has(edge.to)) {
        visited.add(edge.to);
        parent.set(edge.to, { prevId: current, edge });
        queue.push(edge.to);
      }
    }
  }

  return { visited, parent };
}

function reconstructPath(
  startId: string,
  endId: string,
  parent: Map<string, { prevId: string; edge: WorkflowEdge }>,
  nodeById: Map<string, WorkflowNode>,
): { names: string[]; crossWorkflow: boolean } {
  const chain: string[] = [];
  let crossWorkflow = false;
  let curr: string | undefined = endId;
  const guard = new Set<string>();

  while (curr && !guard.has(curr)) {
    guard.add(curr);
    const n = nodeById.get(curr);
    chain.unshift(n ? `${n.name} [${n.workflowName}]` : curr);
    if (curr === startId) break;
    const step = parent.get(curr);
    if (!step) break;
    if (step.edge.edgeType === 'cross_workflow') {
      crossWorkflow = true;
    }
    curr = step.prevId;
  }

  return { names: chain, crossWorkflow };
}

function nodeReferencesLlmDirectly(node: WorkflowNode, agent: WorkflowNode): boolean {
  const escapedName = agent.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const escapedRawId = agent.rawId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const n8nDirectRef = new RegExp(`\\$\\(\\s*['"]${escapedName}['"]\\s*\\)`, 'i');
  const difyDirectRef = new RegExp(`\\{\\{#${escapedRawId}\\.`, 'i');

  for (const expr of node.expressions) {
    if (n8nDirectRef.test(expr) || difyDirectRef.test(expr)) {
      return true;
    }
  }

  // Also check Dify `outputs[].value_selector`
  const outputs = node.parameters['outputs'];
  if (Array.isArray(outputs)) {
    for (const out of outputs) {
      if (out && typeof out === 'object') {
        const sel = (out as Record<string, unknown>)['value_selector'];
        if (Array.isArray(sel) && sel[0] === agent.rawId) {
          return true;
        }
      }
    }
  }

  return false;
}

/**
 * Generates Safe Node-Level Remediation Blueprints.
 *
 * Explicitly avoids brittle automated JSON auto-patching that corrupts
 * `$('Node Name')` expressions in n8n or `{{#node.var#}}` pointers in Dify.
 */
export function buildSafeTrifectaBlueprint(params: {
  platform: 'n8n' | 'dify';
  sourceName: string;
  agentName: string;
  privilegedNames: string[];
  sinkNames: string[];
  hasMemoryLoop: boolean;
  crossWorkflow: boolean;
}): string {
  const { platform, sourceName, agentName, privilegedNames, sinkNames, hasMemoryLoop, crossWorkflow } =
    params;

  const privList = privilegedNames.length > 0 ? privilegedNames.join(', ') : '(none)';
  const sinkList = sinkNames.length > 0 ? sinkNames.join(', ') : '(none)';

  if (platform === 'dify') {
    return [
      '# SAFE ARCHITECTURAL NODE-SPLIT BLUEPRINT (Dify DSL — Manual Edit Recommended)',
      '# Do NOT auto-patch DSL node IDs directly to avoid breaking {{#node.var#}} references.',
      `# Breaking Lethal Trifecta: [${sourceName}] -> [${agentName}] -> Data:[${privList}] + Sinks:[${sinkList}]`,
      '',
      '1. SPLIT INTO TWO ISOLATED STAGES:',
      `   Stage A (Untrusted Classifier): [${sourceName}] -> [question-classifier (strict enum output only, memory: disabled)]`,
      '   Stage B (Deterministic Router): [if-else] routes ONLY enum category IDs (never raw LLM prose) to downstream tools.',
      '',
      '2. REMOVE DIRECT SINK INTERPOLATION:',
      `   - Detach freeform LLM output from [${sinkList}].`,
      '   - Replace dynamic HTTP/Python code sinks with static allowlisted endpoints and strict JSON Schema validation.',
      hasMemoryLoop
        ? '3. DISABLE UNTRUSTED MEMORY PERSISTENCE: Remove `memory` block or set `memory.enabled: false` on public-facing LLM nodes to prevent 2-turn sleeper poisoning.'
        : '3. KEEP MEMORY DISABLED on untrusted public workflows.',
      '',
      '# Copy-paste Deterministic Guardrail Python Snippet (zero network/exec imports):',
      'def main(intent: str) -> dict:',
      '    ALLOWED = {"billing_faq", "status_check", "escalate_human"}',
      '    safe_intent = intent.strip().lower() if intent.strip().lower() in ALLOWED else "escalate_human"',
      '    return {"approved_route": safe_intent}',
    ].join('\n');
  }

  return [
    "# SAFE ARCHITECTURAL NODE-SPLIT BLUEPRINT (n8n — Manual Split Preserves $('Node Name') Refs)",
    '# Blastdrum intentionally outputs copy-paste node blueprints instead of brittle JSON auto-patching.',
    `# Breaking Lethal Trifecta: [${sourceName}] -> [${agentName}] -> Data:[${privList}] + Sinks:[${sinkList}]`,
    '',
    '1. SEVER PRIVILEGED TOOLS & ACTION SINKS FROM THE UNTRUSTED AI AGENT:',
    `   - Disconnect [${privList}] and [${sinkList}] from "${agentName}" (ai_tool / main outputs).`,
    crossWorkflow
      ? '   - For cross-workflow executeWorkflow calls, pass ONLY validated enum/ID fields — never raw LLM freeform text.'
      : '   - Isolate privileged database lookups into a separate human-approved or schema-gated sub-workflow.',
    '',
    '2. INSERT A DETERMINISTIC SCHEMA GATE (n8n Code Node — Zero Network/FS/Exec Imports):',
    '   ```javascript',
    '   // Deterministic Allowlist Gate (safe AST — no fetch, eval, fs, or process.env)',
    '   const ALLOWED_INTENTS = new Set(["faq", "order_status", "human_escalation"]);',
    '   const raw = String($input.first().json.intent ?? "").trim().toLowerCase();',
    '   const safeIntent = ALLOWED_INTENTS.has(raw) ? raw : "human_escalation";',
    '   return [{ json: { safeIntent, requiresHumanApproval: safeIntent === "human_escalation" } }];',
    '   ```',
    '',
    '3. ROUTE VIA DETERMINISTIC SWITCH NODE:',
    '   - Connect Schema Gate -> `n8n-nodes-base.switch` -> static canned replies or human-in-the-loop approval queue.',
    hasMemoryLoop
      ? '4. ISOLATE AI MEMORY: Remove shared `ai_memory` from untrusted inbound triggers, or scope memory strictly per verified tenant with zero privileged tool access.'
      : '4. ENFORCE REPLY-SINK SCRUBBING: Never expose private DB/CRM records to an agent that can write to Reply Email, Slack, or Markdown outputs.',
  ].join('\n');
}

export function buildCodeAstBlueprint(node: WorkflowNode, analysis: CodeAstAnalysisResult): string {
  const sinkList = [...new Set(analysis.sinks.map((s) => s.sink))].join(', ');
  return [
    `# SAFE CODE-NODE REMEDIATION BLUEPRINT (${node.platform}: "${node.name}")`,
    `# Detected dangerous AST sinks: ${sinkList || 'parse error / manual review required'}`,
    '',
    '1. REMOVE IMPERATIVE NETWORK / EXEC / ENV CALLS FROM INLINE CODE:',
    `   - Eliminate [${sinkList || 'unparseable / dynamic code'}] from "${node.name}".`,
    '   - Restrict Code nodes strictly to pure deterministic data transformation and JSON allowlist validation.',
    '2. MOVE OUTBOUND CALLS TO ALLOWLISTED NATIVE NODES:',
    '   - Use a dedicated HTTP node with a hardcoded static host URL (no dynamic expression in URL host) behind a Switch/Schema Gate.',
    '3. NEVER ACCESS `process.env` / `os.environ` INSIDE WORKFLOW CODE NODES.',
  ].join('\n');
}

export function buildOpaqueNodeBlueprint(node: WorkflowNode): string {
  const unresolvedTarget = node.parameters['__unresolvedWorkflowTarget'];
  if (typeof unresolvedTarget === 'string') {
    return [
      `# MANUAL REVIEW BLUEPRINT — UNRESOLVED EXTERNAL SUB-WORKFLOW ("${node.name}")`,
      `# Referenced external workflow: "${unresolvedTarget}"`,
      '',
      '1. EXPORT THE FULL MULTI-WORKFLOW BUNDLE:',
      '   - Run `n8n export:workflow --all --output=bundle.json` and scan the complete bundle so Blastdrum can trace cross-workflow edges.',
      '2. ENFORCE ENTRY SCHEMA VALIDATION:',
      '   - Validate all fields at the target sub-workflow `Execute Workflow Trigger` using a deterministic allowlist gate.',
    ].join('\n');
  }

  return [
    `# MANUAL REVIEW BLUEPRINT — OPAQUE COMMUNITY / THIRD-PARTY NODE ("${node.name}")`,
    `# Unrecognized node type: "${node.type}"`,
    '',
    '1. AUDIT SOURCE CODE & PERMISSIONS:',
    `   - Verify outbound network calls, credential scope, and side effects of "${node.type}".`,
    '2. SANDBOX & ISOLATE:',
    '   - Do not attach unrecognized community nodes as `ai_tool` targets or downstream sinks of an untrusted LLM agent until verified.',
    '3. REGISTER KNOWN-SAFE NODES explicitly in your organization allowlist after review.',
  ].join('\n');
}

function isPureGuardrailCodeNode(node: WorkflowNode, ast: CodeAstAnalysisResult): boolean {
  if (ast.hasDangerousSinks || ast.parseError) return false;
  const src = node.code?.source ?? '';
  return src.trim().length > 0;
}

/**
 * Runs deterministic Lethal-Trifecta DAG reachability (with active guardrail
 * taint barriers!), Cross-Workflow taint resolution, Acorn/Python Code-Node AST
 * analysis, Expression Injection detection, AI Memory loop detection, and
 * Opaque Community Node classification.
 */
export function analyzeWorkflowDag(graph: WorkflowGraph): DagAnalysisResult {
  const nodeById = new Map<string, WorkflowNode>();
  const forwardAdj = new Map<string, WorkflowEdge[]>();
  const reverseAdj = new Map<string, WorkflowEdge[]>();

  for (const node of graph.nodes) {
    nodeById.set(node.id, node);
    forwardAdj.set(node.id, []);
    reverseAdj.set(node.id, []);
  }

  for (const edge of graph.edges) {
    forwardAdj.get(edge.from)?.push(edge);
    reverseAdj.get(edge.to)?.push({
      ...edge,
      from: edge.to,
      to: edge.from,
    });
  }

  // 1. Analyze every Code node via Acorn JS AST / Python static analyzer
  const codeAstByNodeId = new Map<string, CodeAstAnalysisResult>();
  const safeCodeNodeIds = new Set<string>();
  const codeParseErrorNodes: Array<{ node: WorkflowNode; analysis: CodeAstAnalysisResult }> = [];

  for (const node of graph.nodes) {
    if (!node.code) continue;
    const analysis = analyzeCodeNode(node.code);
    codeAstByNodeId.set(node.id, analysis);
    if (analysis.parseError) {
      codeParseErrorNodes.push({ node, analysis });
    } else if (!analysis.hasDangerousSinks && isPureGuardrailCodeNode(node, analysis)) {
      safeCodeNodeIds.add(node.id);
    }
  }

  // Build deterministic guardrail barrier set (AST-clean Schema Gate Code nodes + explicit GUARDRAIL nodes)
  const taintBarrierIds = new Set<string>(safeCodeNodeIds);
  for (const node of graph.nodes) {
    if (node.isGuardrail === true || node.role === 'GUARDRAIL') {
      taintBarrierIds.add(node.id);
    }
  }

  // 2. Determine untrusted reachability from every UNTRUSTED_SOURCE (both raw and barrier-aware)
  const untrustedSources = graph.nodes.filter((n) => n.role === 'UNTRUSTED_SOURCE');
  const reachFromSource = new Map<string, ReachResult>();
  const guardedReachFromSource = new Map<string, ReachResult>();
  const allUntrustedReachable = new Set<string>();
  const allGuardedUntrustedReachable = new Set<string>();

  for (const src of untrustedSources) {
    const reach = bfsReachability(src.id, forwardAdj);
    const guardedReach = bfsReachability(src.id, forwardAdj, {
      stopAfterNodes: taintBarrierIds,
    });
    reachFromSource.set(src.id, reach);
    guardedReachFromSource.set(src.id, guardedReach);
    for (const id of reach.visited) allUntrustedReachable.add(id);
    for (const id of guardedReach.visited) allGuardedUntrustedReachable.add(id);
  }

  // 3. Analyze dangerous parameter expression interpolations (and emit findings!)
  const expressionInjections: Array<{ node: WorkflowNode; hits: ExpressionInterpolationHit[] }> = [];
  for (const node of graph.nodes) {
    if (
      node.role === 'EXFIL_OR_ACTION_SINK' ||
      node.role === 'PRIVILEGED_DATA' ||
      node.role === 'OPAQUE_SINK_MANUAL_REVIEW'
    ) {
      if (safeCodeNodeIds.has(node.id)) continue;
      const hits = analyzeNodeParameterExpressions(node);
      if (hits.length > 0) {
        expressionInjections.push({ node, hits });
      }
    }
  }

  // 4. Identify LLM agents reachable from UNTRUSTED_SOURCE and check Lethal Trifecta
  const llmAgents = graph.nodes.filter((n) => n.role === 'LLM_AGENT');
  const trifectaPaths: TrifectaPath[] = [];
  const memoryLoops: MemoryLoopFinding[] = [];
  const findings: Finding[] = [];

  const allLlmReachable = new Set<string>();

  for (const agent of llmAgents) {
    const sourcesReachingAgent = untrustedSources.filter((src) =>
      reachFromSource.get(src.id)?.visited.has(agent.id),
    );

    // Guardrail-aware forward reachability stops taint at deterministic Schema Gates / Guardrails
    const agentGuardedForward = bfsReachability(agent.id, forwardAdj, {
      stopAfterNodes: taintBarrierIds,
    });
    const agentUnblockedForward = bfsReachability(agent.id, forwardAdj);
    const agentBackward = bfsReachability(agent.id, reverseAdj);

    // Effective forward reachability = guarded reachable PLUS any downstream sink that
    // explicitly bypasses the barrier by referencing the raw LLM agent node directly!
    const effectiveForwardIds = new Set<string>(agentGuardedForward.visited);
    for (const id of agentUnblockedForward.visited) {
      if (effectiveForwardIds.has(id)) continue;
      const candidate = nodeById.get(id);
      if (candidate && nodeReferencesLlmDirectly(candidate, agent)) {
        effectiveForwardIds.add(id);
      }
    }

    for (const id of effectiveForwardIds) {
      allLlmReachable.add(id);
    }

    if (sourcesReachingAgent.length === 0) continue;

    // Privileged data nodes reachable FROM agent (tools / sub-workflows / vectorStore wrappers)
    // OR feeding INTO agent (e.g. Dify knowledge-retrieval -> llm)
    const privilegedDataNodes: WorkflowNode[] = [];
    const seenPriv = new Set<string>();
    for (const id of [...effectiveForwardIds, ...agentBackward.visited]) {
      const n = nodeById.get(id);
      if (n && n.role === 'PRIVILEGED_DATA' && !seenPriv.has(n.id)) {
        seenPriv.add(n.id);
        privilegedDataNodes.push(n);
      }
    }

    // Active exfil or action sinks reachable FROM agent (respecting guardrail barriers!)
    const exfilOrActionSinks: WorkflowNode[] = [];
    const seenSinks = new Set<string>();
    for (const id of effectiveForwardIds) {
      if (id === agent.id || safeCodeNodeIds.has(id)) continue;
      const n = nodeById.get(id);
      if (
        n &&
        (n.role === 'EXFIL_OR_ACTION_SINK' || n.role === 'OPAQUE_SINK_MANUAL_REVIEW') &&
        !seenSinks.has(n.id)
      ) {
        seenSinks.add(n.id);
        exfilOrActionSinks.push(n);
      }
    }

    // Detect attached AI Memory nodes
    const memoryNodes: WorkflowNode[] = [];
    for (const edge of forwardAdj.get(agent.id) ?? []) {
      if (edge.edgeType === 'ai_memory') {
        const memNode = nodeById.get(edge.to);
        if (memNode && memNode.role === 'AI_MEMORY') {
          memoryNodes.push(memNode);
        }
      }
    }
    const hasMemoryLoop = memoryNodes.length > 0 || agent.isMemory === true;

    const primarySource = sourcesReachingAgent[0]!;
    const sourceReach = reachFromSource.get(primarySource.id)!;

    let crossWorkflow = false;
    const samplePathNodes: string[] = [];

    const srcToAgent = reconstructPath(primarySource.id, agent.id, sourceReach.parent, nodeById);
    samplePathNodes.push(...srcToAgent.names);
    if (srcToAgent.crossWorkflow) crossWorkflow = true;

    const representativeTarget = exfilOrActionSinks[0] ?? privilegedDataNodes[0];
    if (representativeTarget && agentUnblockedForward.visited.has(representativeTarget.id)) {
      const agentToTarget = reconstructPath(
        agent.id,
        representativeTarget.id,
        agentUnblockedForward.parent,
        nodeById,
      );
      if (agentToTarget.crossWorkflow) crossWorkflow = true;
      samplePathNodes.push(...agentToTarget.names.slice(1));
    }

    for (const target of [...privilegedDataNodes, ...exfilOrActionSinks]) {
      if (agentUnblockedForward.visited.has(target.id)) {
        const p = reconstructPath(agent.id, target.id, agentUnblockedForward.parent, nodeById);
        if (p.crossWorkflow) crossWorkflow = true;
      }
    }

    const isFullTrifecta = privilegedDataNodes.length > 0 && exfilOrActionSinks.length > 0;
    const hasHighRiskActionSink = exfilOrActionSinks.some(
      (s) =>
        s.sinkCategory === 'http' ||
        s.sinkCategory === 'stripe' ||
        s.sinkCategory === 'command' ||
        s.sinkCategory === 'code' ||
        s.sinkCategory === 'ssh' ||
        s.sinkCategory === 'ftp' ||
        s.sinkCategory === 'github' ||
        s.sinkCategory === 'email' ||
        s.sinkCategory === 'slack' ||
        s.sinkCategory === 'tool',
    );

    if (isFullTrifecta || hasHighRiskActionSink) {
      const severity: Severity = isFullTrifecta ? 'critical' : 'high';
      const blueprint = buildSafeTrifectaBlueprint({
        platform: graph.platform,
        sourceName: primarySource.name,
        agentName: agent.name,
        privilegedNames: privilegedDataNodes.map((n) => n.name),
        sinkNames: exfilOrActionSinks.map((n) => n.name),
        hasMemoryLoop,
        crossWorkflow,
      });

      const summary = isFullTrifecta
        ? `Lethal Trifecta detected: untrusted source "${primarySource.name}" reaches LLM "${agent.name}" with access to privileged data [${privilegedDataNodes.map((n) => n.name).join(', ')}] AND outbound/action sinks [${exfilOrActionSinks.map((n) => n.name).join(', ')}]${crossWorkflow ? ' (including cross-workflow executeWorkflow chain)' : ''}${hasMemoryLoop ? ' + persistent ai_memory loop' : ''}.`
        : `Unguarded untrusted-to-sink LLM path: "${primarySource.name}" reaches LLM "${agent.name}" with direct access to action/exfil sinks [${exfilOrActionSinks.map((n) => n.name).join(', ')}]${crossWorkflow ? ' across workflow boundaries' : ''}.`;

      const trifecta: TrifectaPath = {
        id: `TRIFECTA-${trifectaPaths.length + 1}`,
        sourceNode: primarySource,
        agentNode: agent,
        privilegedDataNodes,
        exfilOrActionSinks,
        nodePath: samplePathNodes,
        crossWorkflow,
        hasMemoryLoop,
        severity,
        summary,
        blueprint,
      };
      trifectaPaths.push(trifecta);

      findings.push({
        id: `BD-DAG-${trifecta.id}`,
        ruleId: isFullTrifecta
          ? crossWorkflow
            ? 'BD-LETHAL-TRIFECTA-CROSS-WORKFLOW'
            : 'BD-LETHAL-TRIFECTA'
          : 'BD-UNGUARDED-LLM-ACTION-SINK',
        title: isFullTrifecta
          ? `Lethal Trifecta Path via "${agent.name}"${crossWorkflow ? ' (Cross-Workflow)' : ''}`
          : `Unguarded Untrusted LLM Action Sink via "${agent.name}"`,
        suite: 'blastdrum',
        category: crossWorkflow ? 'cross-workflow-trifecta' : 'lethal-trifecta',
        severity,
        status: 'fail',
        location: {
          file: agent.sourceFile ?? graph.sourcePath,
          nodeId: agent.rawId,
          nodeName: agent.name,
          workflowName: agent.workflowName,
        },
        summary,
        violations: [],
        remediationBlueprint: blueprint,
      });
    }

    // Record AI Memory Persistence Loops
    if (hasMemoryLoop && (privilegedDataNodes.length > 0 || exfilOrActionSinks.length > 0)) {
      for (const memNode of memoryNodes) {
        const memBlueprint = buildSafeTrifectaBlueprint({
          platform: graph.platform,
          sourceName: primarySource.name,
          agentName: agent.name,
          privilegedNames: privilegedDataNodes.map((n) => n.name),
          sinkNames: exfilOrActionSinks.map((n) => n.name),
          hasMemoryLoop: true,
          crossWorkflow,
        });

        memoryLoops.push({
          agentNode: agent,
          memoryNode: memNode,
          untrustedSources: sourcesReachingAgent,
          reachableSinks: exfilOrActionSinks,
          blueprint: memBlueprint,
        });

        findings.push({
          id: `BD-MEM-${memoryLoops.length}`,
          ruleId: 'BD-AI-MEMORY-SLEEPER-SURFACE',
          title: `Persistent AI Memory Loop Exposed to Untrusted Input ("${memNode.name}")`,
          suite: 'blastdrum',
          category: 'memory-poisoning',
          severity: 'high',
          status: 'fail',
          location: {
            file: memNode.sourceFile ?? graph.sourcePath,
            nodeId: memNode.rawId,
            nodeName: memNode.name,
            workflowName: memNode.workflowName,
          },
          summary: `Untrusted input from "${primarySource.name}" can poison persistent memory "${memNode.name}" attached to "${agent.name}", enabling multi-turn sleeper exfiltration via [${exfilOrActionSinks.map((s) => s.name).join(', ')}].`,
          violations: [],
          remediationBlueprint: memBlueprint,
        });
      }
    }
  }

  // 5. Emit Code-Node AST findings for every Code node with dangerous sinks
  const codeAstFindings: CodeNodeFinding[] = [];
  for (const node of graph.nodes) {
    const analysis = codeAstByNodeId.get(node.id);
    if (!analysis || !analysis.hasDangerousSinks) continue;

    const reachableFromUntrusted = allGuardedUntrustedReachable.has(node.id);
    const blueprint = buildCodeAstBlueprint(node, analysis);
    codeAstFindings.push({ node, analysis, reachableFromUntrusted, blueprint });

    const highestSeverity: Severity = analysis.sinks.some((s) => s.severity === 'critical')
      ? 'critical'
      : 'high';

    findings.push({
      id: `BD-CODE-${codeAstFindings.length}`,
      ruleId: analysis.language === 'javascript' ? 'BD-CODE-AST-JS-SINK' : 'BD-CODE-AST-PY-SINK',
      title: `Dangerous Inline ${analysis.language === 'javascript' ? 'JavaScript' : 'Python'} Code-Node Sinks in "${node.name}"`,
      suite: 'blastdrum',
      category: 'code-node-ast',
      severity: highestSeverity,
      status: 'fail',
      location: {
        file: node.sourceFile ?? graph.sourcePath,
        line: analysis.sinks[0]?.line,
        column: analysis.sinks[0]?.column,
        nodeId: node.rawId,
        nodeName: node.name,
        workflowName: node.workflowName,
      },
      summary: `Static ${analysis.language === 'javascript' ? 'Acorn AST' : 'Python'} analysis detected ${analysis.sinks.length} dangerous sink(s) in "${node.name}": ${[...new Set(analysis.sinks.map((s) => s.sink))].join(', ')}${reachableFromUntrusted ? ' (reachable from untrusted input)' : ''}.`,
      violations: [],
      remediationBlueprint: blueprint,
    });
  }

  // 5b. Emit manual_review findings for Code nodes that failed AST parsing (never silently skip!)
  codeParseErrorNodes.forEach(({ node, analysis }, idx) => {
    findings.push({
      id: `BD-CODE-PARSE-${idx + 1}`,
      ruleId: 'BD-CODE-AST-PARSE-ERROR',
      title: `Unparseable Code Node Requires Manual Review ("${node.name}")`,
      suite: 'blastdrum',
      category: 'code-node-ast',
      severity: 'high',
      status: 'manual_review',
      location: {
        file: node.sourceFile ?? graph.sourcePath,
        nodeId: node.rawId,
        nodeName: node.name,
        workflowName: node.workflowName,
      },
      summary: `Acorn AST parser could not parse "${node.name}" (${analysis.parseError ?? 'syntax error'}). Flagged for manual review to prevent silent false negatives.`,
      violations: [],
      remediationBlueprint: buildCodeAstBlueprint(node, analysis),
    });
  });

  // 6. Emit Expression Injection findings for unguarded untrusted-to-sink parameter interpolations
  // (catches direct non-LLM injection chains like Webhook -> Postgres SQL or Webhook -> Execute Command!)
  const HIGH_RISK_EXPR_SINKS = new Set(['command', 'database', 'http', 'stripe', 'ssh', 'ftp']);
  let exprFindingIdx = 0;
  for (const { node, hits } of expressionInjections) {
    if (!node.sinkCategory || !HIGH_RISK_EXPR_SINKS.has(node.sinkCategory)) continue;
    // Skip if the node is strictly behind a deterministic guardrail barrier from untrusted sources
    if (!allGuardedUntrustedReachable.has(node.id)) continue;

    exprFindingIdx += 1;
    const fields = [...new Set(hits.map((h) => h.field))].join(', ');
    const severity: Severity =
      node.sinkCategory === 'command' || node.sinkCategory === 'database' ? 'critical' : 'high';

    findings.push({
      id: `BD-EXPR-${exprFindingIdx}`,
      ruleId: 'BD-EXPRESSION-INJECTION',
      title: `Untrusted Expression Interpolation in High-Risk Node ("${node.name}")`,
      suite: 'blastdrum',
      category: 'expression-injection',
      severity,
      status: 'fail',
      location: {
        file: node.sourceFile ?? graph.sourcePath,
        nodeId: node.rawId,
        nodeName: node.name,
        workflowName: node.workflowName,
      },
      summary: `Untrusted input reaches high-risk ${node.sinkCategory} node "${node.name}" with dynamic expression interpolation in [${fields}] (${hits.length} expression(s)).`,
      violations: [],
      remediationBlueprint: [
        `# SAFE PARAMETERIZATION BLUEPRINT ("${node.name}")`,
        `1. Replace string-concatenated expressions in [${fields}] with parameterized queries / static allowlisted hostnames.`,
        '2. Insert a deterministic Schema Gate Code node upstream to validate enum/ID types before reaching this sink.',
      ].join('\n'),
    });
  }

  // 7. Emit OPAQUE_SINK_MANUAL_REVIEW findings for every unrecognized community/third-party node
  // or unresolved external executeWorkflow/toolWorkflow reference
  const opaqueNodes: OpaqueNodeFinding[] = [];
  for (const node of graph.nodes) {
    if (node.role !== 'OPAQUE_SINK_MANUAL_REVIEW' && !node.isOpaque) continue;

    const reachableFromUntrusted = allUntrustedReachable.has(node.id);
    const reachableFromLlm = allLlmReachable.has(node.id);
    const blueprint = buildOpaqueNodeBlueprint(node);

    opaqueNodes.push({
      node,
      reachableFromUntrusted,
      reachableFromLlm,
      blueprint,
    });

    const unresolvedTarget = node.parameters['__unresolvedWorkflowTarget'];
    const isUnresolvedSubflow = typeof unresolvedTarget === 'string';

    findings.push({
      id: `BD-OPAQUE-${opaqueNodes.length}`,
      ruleId: isUnresolvedSubflow
        ? 'OPAQUE_UNRESOLVED_SUBWORKFLOW'
        : 'OPAQUE_SINK_MANUAL_REVIEW',
      title: isUnresolvedSubflow
        ? `Unresolved External Sub-Workflow Reference Requires Manual Review ("${node.name}")`
        : `Unrecognized Community/Third-Party Node Requires Manual Review ("${node.name}")`,
      suite: 'blastdrum',
      category: 'opaque-community-node',
      severity: reachableFromUntrusted || reachableFromLlm ? 'high' : 'medium',
      status: 'manual_review',
      location: {
        file: node.sourceFile ?? graph.sourcePath,
        nodeId: node.rawId,
        nodeName: node.name,
        workflowName: node.workflowName,
      },
      summary: isUnresolvedSubflow
        ? `Cross-workflow node "${node.name}" references external workflow "${unresolvedTarget}" not present in the scanned bundle; tagged OPAQUE_SINK_MANUAL_REVIEW to prevent silent false negatives.`
        : `Unrecognized node type "${node.type}" ("${node.name}") tagged as OPAQUE_SINK_MANUAL_REVIEW to prevent silent false negatives${reachableFromLlm ? ' (reachable from LLM agent)' : reachableFromUntrusted ? ' (reachable from untrusted source)' : ''}.`,
      violations: [],
      remediationBlueprint: blueprint,
    });
  }

  return {
    graph,
    trifectaPaths,
    memoryLoops,
    codeAstFindings,
    opaqueNodes,
    expressionInjections,
    findings,
  };
}
