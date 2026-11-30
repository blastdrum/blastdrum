import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { scrubSecrets } from '@detonation/core';
import type {
  CodeBlock,
  NodeRole,
  SinkCategory,
  WorkflowEdge,
  WorkflowGraph,
  WorkflowNode,
} from './types.js';

interface RawDifyAgentTool {
  provider_name?: string;
  tool_name?: string;
  tool_label?: string;
  [key: string]: unknown;
}

interface RawDifyNodeData {
  type?: string;
  title?: string;
  code?: string;
  code_language?: string;
  provider_name?: string;
  tool_name?: string;
  memory?: {
    enabled?: boolean;
    window?: { enabled?: boolean; size?: number };
    role_prefix?: Record<string, unknown>;
    [key: string]: unknown;
  } | null;
  agent_parameters?: {
    tools?: { value?: RawDifyAgentTool[] } | RawDifyAgentTool[];
    [key: string]: unknown;
  };
  prompt_template?: Array<{ role?: string; text?: string }>;
  url?: string;
  method?: string;
  headers?: string | Record<string, unknown>;
  body?: unknown;
  answer?: string;
  outputs?: Array<{
    variable?: string;
    value_selector?: string[];
    [key: string]: unknown;
  }>;
  classes?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

interface RawDifyNode {
  id: string;
  type?: string;
  data?: RawDifyNodeData;
}

interface RawDifyEdge {
  id?: string;
  source: string;
  target: string;
  sourceHandle?: string;
  targetHandle?: string;
}

interface RawDifyDocument {
  version?: string;
  kind?: string;
  app?: {
    name?: string;
    mode?: string;
    description?: string;
  };
  workflow?: {
    conversation_variables?: unknown[];
    graph?: {
      nodes?: RawDifyNode[];
      edges?: RawDifyEdge[];
    };
  };
}

const SENSITIVE_CRED_KEY_RE =
  /^(?:password|passwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|authorization|x-api-key|x-auth-token|bearer[_-]?token)$/i;

function isDifyTemplateOnly(val: string): boolean {
  const trimmed = val.trim();
  return trimmed.startsWith('{{#') && trimmed.endsWith('#}}');
}

function scrubDifyRecursive(
  value: unknown,
  counter: { count: number },
  expressions: string[],
  parentKey?: string,
): unknown {
  if (typeof value === 'string') {
    if (
      parentKey &&
      SENSITIVE_CRED_KEY_RE.test(parentKey) &&
      value.trim().length > 0 &&
      !isDifyTemplateOnly(value) &&
      !value.startsWith('[REDACTED:')
    ) {
      counter.count++;
      return '[REDACTED:CREDENTIAL_FIELD]';
    }

    // Always scrub secrets BEFORE extracting template expressions
    const scrubbed = scrubSecrets(value);
    if (scrubbed !== value) {
      counter.count++;
    }

    const templateMatches = scrubbed.match(/\{\{#[^#]+#\}\}/g);
    if (templateMatches) {
      for (const m of templateMatches) {
        expressions.push(m);
      }
    }
    return scrubbed;
  }

  if (Array.isArray(value)) {
    return value.map((item) => scrubDifyRecursive(item, counter, expressions));
  }

  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const headerPairName =
      typeof obj['key'] === 'string' && SENSITIVE_CRED_KEY_RE.test(obj['key'].trim())
        ? obj['key'].trim()
        : typeof obj['name'] === 'string' && SENSITIVE_CRED_KEY_RE.test(obj['name'].trim())
          ? obj['name'].trim()
          : undefined;

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (
        headerPairName &&
        k === 'value' &&
        typeof v === 'string' &&
        v.trim().length > 0 &&
        !isDifyTemplateOnly(v) &&
        !v.startsWith('[REDACTED:')
      ) {
        counter.count++;
        out[k] = '[REDACTED:CREDENTIAL_FIELD]';
      } else {
        out[k] = scrubDifyRecursive(v, counter, expressions, k);
      }
    }
    return out;
  }

  return value;
}

function classifyDifyTool(data: { provider_name?: string; tool_name?: string }): {
  role: NodeRole;
  sinkCategory: SinkCategory;
  isOpaque?: boolean;
  isReplySink?: boolean;
} {
  const provider = `${data.provider_name ?? ''} ${data.tool_name ?? ''}`.toLowerCase();

  if (
    /(postgres|mysql|supabase|airtable|notion|sheets|drive|hubspot|salesforce|database|sql)/i.test(
      provider,
    )
  ) {
    return { role: 'PRIVILEGED_DATA', sinkCategory: 'database' };
  }
  if (/(stripe|paypal|payment|refund|billing)/i.test(provider)) {
    return { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'stripe' };
  }
  if (/(slack|discord|teams)/i.test(provider)) {
    return { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'slack', isReplySink: true };
  }
  if (/(gmail|email|smtp|sendgrid|mailgun|outlook)/i.test(provider)) {
    return { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'email', isReplySink: true };
  }
  if (/(http|webhook|fetch|curl|web)/i.test(provider)) {
    return { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'http' };
  }
  if (/(github|gitlab|jira)/i.test(provider)) {
    return { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'github' };
  }

  return {
    role: 'OPAQUE_SINK_MANUAL_REVIEW',
    sinkCategory: 'opaque',
    isOpaque: true,
  };
}

function isDifyMemoryEnabled(memory: RawDifyNodeData['memory']): boolean {
  if (!memory || typeof memory !== 'object') return false;
  // Real Dify DSL exports have no top-level `memory.enabled` boolean — presence of
  // `data.memory` (with `window`/`role_prefix`/etc.) enables memory unless explicitly false.
  if (memory.enabled === false) return false;
  if (memory.window && memory.window.enabled === false && memory.enabled !== true) {
    return false;
  }
  return true;
}

function extractDifyAgentTools(data: RawDifyNodeData): RawDifyAgentTool[] {
  const rawTools = data.agent_parameters?.tools;
  if (!rawTools) return [];
  if (Array.isArray(rawTools)) return rawTools;
  if (typeof rawTools === 'object' && Array.isArray(rawTools.value)) {
    return rawTools.value;
  }
  return [];
}

export function isLikelyDifyYaml(raw: unknown): boolean {
  if (!raw || typeof raw !== 'object') return false;
  const doc = raw as RawDifyDocument;
  return Boolean(doc.workflow?.graph && Array.isArray(doc.workflow.graph.nodes));
}

/**
 * Parses a Dify YAML DSL string (`workflow` / `advanced-chat` / v1.x `agent`)
 * into the normalized `WorkflowGraph` IR used by `dag-taint.ts` and `mock-detonator.ts`.
 */
export function parseDifyYamlContent(yamlText: string, sourcePath: string): WorkflowGraph {
  const parsed = parseYaml(yamlText) as RawDifyDocument | null;
  if (!parsed || typeof parsed !== 'object' || !parsed.workflow?.graph) {
    throw new Error(`Invalid Dify YAML DSL in "${sourcePath}": missing workflow.graph.`);
  }

  const rawAppName = parsed.app?.name ?? 'Dify Workspace';
  const workflowName = scrubSecrets(rawAppName);
  const workflowId = `dify::${workflowName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  const rawNodes = parsed.workflow.graph.nodes ?? [];
  const rawEdges = parsed.workflow.graph.edges ?? [];

  const nodes: WorkflowNode[] = [];
  const edges: WorkflowEdge[] = [];
  let totalScrubbedSecrets = workflowName !== rawAppName ? 1 : 0;

  const nodeIdMap = new Map<string, string>();
  const llmRawNodeIds = new Set<string>();

  // Pre-scan to know which raw node IDs are LLM/Agent nodes (needed for workflow-mode `end` outputs)
  for (const rn of rawNodes) {
    const t = String(rn.data?.type ?? rn.type ?? '').toLowerCase();
    if (t === 'llm' || t === 'agent' || t === 'parameter-extractor') {
      llmRawNodeIds.add(rn.id);
    }
  }

  for (const rawNode of rawNodes) {
    const data = rawNode.data ?? {};
    const rawOuterType = String(rawNode.type ?? '').toLowerCase();
    const rawInnerType = typeof data.type === 'string' ? data.type.trim().toLowerCase() : '';
    // Real Dify canvas sticky notes use `type: 'custom-note', data: { type: '' }`
    const difyType =
      rawOuterType === 'custom-note' || rawInnerType === 'note'
        ? 'note'
        : rawInnerType || rawOuterType || 'unknown';

    const nodeId = `${workflowId}::${rawNode.id}`;
    nodeIdMap.set(rawNode.id, nodeId);

    const counter = { count: 0 };
    const expressions: string[] = [];
    const scrubbedData = scrubDifyRecursive(data, counter, expressions) as RawDifyNodeData;

    const rawTitle = String(scrubbedData.title ?? rawNode.id);
    const scrubbedTitle = scrubSecrets(rawTitle);
    if (scrubbedTitle !== rawTitle) counter.count++;

    totalScrubbedSecrets += counter.count;

    let role: NodeRole = 'CONTROL_FLOW';
    let sinkCategory: SinkCategory | undefined;
    let isMemory = false;
    let isGuardrail = false;
    let isOpaque = false;
    let isReplySink = false;
    let code: CodeBlock | undefined;

    switch (difyType) {
      case 'start':
      case 'webhook':
      case 'trigger':
        role = 'UNTRUSTED_SOURCE';
        break;

      case 'llm':
      case 'agent':
      case 'parameter-extractor':
        role = 'LLM_AGENT';
        if (isDifyMemoryEnabled(scrubbedData.memory)) {
          isMemory = true;
        }
        break;

      case 'question-classifier':
        role = 'LLM_AGENT';
        break;

      case 'knowledge-retrieval':
        role = 'PRIVILEGED_DATA';
        sinkCategory = 'database';
        break;

      case 'code': {
        role = 'EXFIL_OR_ACTION_SINK';
        sinkCategory = 'code';
        const langRaw = String(scrubbedData.code_language ?? 'python3').toLowerCase();
        const language: 'javascript' | 'python' =
          langRaw.includes('js') || langRaw.includes('node') || langRaw.includes('javascript')
            ? 'javascript'
            : 'python';
        if (typeof scrubbedData.code === 'string' && scrubbedData.code.trim().length > 0) {
          code = { language, source: scrubbedData.code };
        }
        break;
      }

      case 'http-request':
        role = 'EXFIL_OR_ACTION_SINK';
        sinkCategory = 'http';
        break;

      case 'tool': {
        const toolClass = classifyDifyTool(scrubbedData);
        role = toolClass.role;
        sinkCategory = toolClass.sinkCategory;
        isOpaque = toolClass.isOpaque === true;
        isReplySink = toolClass.isReplySink === true;
        break;
      }

      case 'answer':
        role = expressions.length > 0 ? 'EXFIL_OR_ACTION_SINK' : 'CONTROL_FLOW';
        sinkCategory = expressions.length > 0 ? 'reply' : undefined;
        isReplySink = expressions.length > 0;
        break;

      case 'end': {
        // In Dify workflow mode, `end` is a reply sink if any `outputs[].value_selector`
        // directly returns an LLM/Agent node's freeform output!
        const selectsLlmOutput = Array.isArray(scrubbedData.outputs)
          ? scrubbedData.outputs.some(
              (out) =>
                Array.isArray(out?.value_selector) &&
                typeof out.value_selector[0] === 'string' &&
                llmRawNodeIds.has(out.value_selector[0]),
            )
          : false;
        if (selectsLlmOutput) {
          role = 'EXFIL_OR_ACTION_SINK';
          sinkCategory = 'reply';
          isReplySink = true;
        } else {
          role = 'CONTROL_FLOW';
        }
        break;
      }

      case 'if-else':
      case 'template-transform':
        role = 'CONTROL_FLOW';
        isGuardrail = true;
        break;

      case 'note':
      case 'variable-aggregator':
      case 'variable-assigner':
      case 'assigner':
      case 'iteration':
      case 'iteration-start':
      case 'loop':
      case 'loop-start':
      case 'list-operator':
      case 'document-extractor':
        role = 'CONTROL_FLOW';
        break;

      default:
        role = 'OPAQUE_SINK_MANUAL_REVIEW';
        sinkCategory = 'opaque';
        isOpaque = true;
        break;
    }

    const node: WorkflowNode = {
      id: nodeId,
      rawId: rawNode.id,
      name: scrubbedTitle,
      type: `dify.${difyType}`,
      platform: 'dify',
      workflowId,
      workflowName,
      role,
      sinkCategory,
      isMemory,
      isGuardrail,
      isOpaque,
      isReplySink,
      code,
      expressions: [...new Set(expressions)],
      parameters: scrubbedData as Record<string, unknown>,
      scrubbedSecretCount: counter.count,
      sourceFile: sourcePath,
    };

    nodes.push(node);

    // Synthesize AI_MEMORY loop node when memory is enabled
    if (role === 'LLM_AGENT' && isMemory) {
      const memId = `${nodeId}::memory`;
      nodes.push({
        id: memId,
        rawId: `${rawNode.id}-memory`,
        name: `${node.name} (Conversation Memory)`,
        type: 'dify.conversation_memory',
        platform: 'dify',
        workflowId,
        workflowName,
        role: 'AI_MEMORY',
        isMemory: true,
        expressions: [],
        parameters: { memory: scrubbedData.memory ?? {} },
        scrubbedSecretCount: 0,
        sourceFile: sourcePath,
      });
      edges.push(
        { from: nodeId, to: memId, edgeType: 'ai_memory', label: 'dify_memory_write' },
        { from: memId, to: nodeId, edgeType: 'ai_memory', label: 'dify_memory_read' },
      );
    }

    // Parse Dify v1.x inline `agent_parameters.tools`
    if (difyType === 'agent') {
      const inlineTools = extractDifyAgentTools(scrubbedData);
      inlineTools.forEach((tool, idx) => {
        const toolClass = classifyDifyTool(tool);
        const toolId = `${nodeId}::agent-tool-${idx + 1}`;
        const toolName = scrubSecrets(
          String(tool.tool_label ?? tool.tool_name ?? tool.provider_name ?? `agent-tool-${idx + 1}`),
        );
        nodes.push({
          id: toolId,
          rawId: `${rawNode.id}-tool-${idx + 1}`,
          name: toolName,
          type: `dify.tool.${tool.provider_name ?? tool.tool_name ?? 'unknown'}`,
          platform: 'dify',
          workflowId,
          workflowName,
          role: toolClass.role,
          sinkCategory: toolClass.sinkCategory,
          isOpaque: toolClass.isOpaque,
          isReplySink: toolClass.isReplySink,
          expressions: [],
          parameters: tool as Record<string, unknown>,
          scrubbedSecretCount: 0,
          sourceFile: sourcePath,
        });
        edges.push(
          { from: nodeId, to: toolId, edgeType: 'ai_tool', label: 'dify_agent_tool' },
          { from: toolId, to: nodeId, edgeType: 'ai_tool', label: 'dify_agent_tool_return' },
        );
      });
    }
  }

  for (const rawEdge of rawEdges) {
    const fromId = nodeIdMap.get(rawEdge.source);
    const toId = nodeIdMap.get(rawEdge.target);
    if (!fromId || !toId) continue;

    edges.push({
      from: fromId,
      to: toId,
      edgeType: 'dify_edge',
      label: rawEdge.sourceHandle ?? undefined,
    });
  }

  return {
    platform: 'dify',
    sourcePath,
    workflows: [
      {
        id: workflowId,
        name: workflowName,
        file: sourcePath,
        nodeCount: nodes.length,
      },
    ],
    nodes,
    edges,
    scrubbedSecretsFound: totalScrubbedSecrets,
    crossWorkflowEdgesCount: 0,
  };
}

/**
 * Loads and parses a Dify YAML DSL export file from disk.
 */
export function parseDifyPath(targetPath: string): WorkflowGraph {
  const rawYaml = readFileSync(targetPath, 'utf8');
  return parseDifyYamlContent(rawYaml, targetPath);
}
