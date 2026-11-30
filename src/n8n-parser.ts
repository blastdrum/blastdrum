import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join } from 'node:path';
import { scrubSecrets } from '@detonation/core';
import type {
  CodeBlock,
  NodeRole,
  SinkCategory,
  WorkflowEdge,
  WorkflowGraph,
  WorkflowMetadata,
  WorkflowNode,
} from './types.js';

interface RawN8nNode {
  id?: string;
  name: string;
  type: string;
  typeVersion?: number;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
  disabled?: boolean;
}

interface RawN8nConnectionTarget {
  node: string;
  type?: string;
  index?: number;
}

type RawN8nConnections = Record<
  string,
  Record<string, Array<Array<RawN8nConnectionTarget>>>
>;

export interface RawN8nWorkflow {
  id?: string;
  name?: string;
  nodes?: RawN8nNode[];
  connections?: RawN8nConnections;
}

interface NodeClassification {
  role: NodeRole;
  sinkCategory?: SinkCategory;
  isMemory?: boolean;
  isGuardrail?: boolean;
  isOpaque?: boolean;
  isReplySink?: boolean;
}

/**
 * Expanded High-Risk & Real-World n8n Node Classification Catalog.
 * Any unrecognized third-party/community node type is deterministically
 * classified as `OPAQUE_SINK_MANUAL_REVIEW` (zero silent false negatives).
 */
const N8N_NODE_CATALOG: Readonly<Record<string, NodeClassification>> = {
  // --- UNTRUSTED_SOURCE (External / User-Controlled Triggers) ---
  'n8n-nodes-base.webhook': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.formtrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.gmailtrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.emailreadimap': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.microsoftoutlooktrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.slacktrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.telegramtrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.whatsapptrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.zendesktrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.jiratrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.hubspottrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.rssfeedreadtrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.rssfeedread': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.typeformtrigger': { role: 'UNTRUSTED_SOURCE' },
  'n8n-nodes-base.githubtrigger': { role: 'UNTRUSTED_SOURCE' },
  '@n8n/n8n-nodes-langchain.chattrigger': { role: 'UNTRUSTED_SOURCE' },

  // --- LLM_AGENT (AI Agents, Chains & Language Models) ---
  '@n8n/n8n-nodes-langchain.agent': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.agenttool': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.chainllm': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.chainretrievalqa': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.chainsummarization': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.openai': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatopenai': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatazureopenai': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatanthropic': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatgooglegemini': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatawsbedrock': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatgroq': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatmistralcloud': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatdeepseek': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatcohere': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.lmchatollama': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.informationextractor': { role: 'LLM_AGENT' },
  '@n8n/n8n-nodes-langchain.textclassifier': { role: 'LLM_AGENT' },
  'n8n-nodes-base.openai': { role: 'LLM_AGENT' },

  // --- AI_MEMORY & Vector Stores (Persistence / RAG Surface) ---
  '@n8n/n8n-nodes-langchain.memorybufferwindow': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memorypostgreschat': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memoryredischat': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memorymongodbchat': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memorymanager': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memorymotorhead': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memoryxata': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.memoryzep': { role: 'AI_MEMORY', isMemory: true },
  '@n8n/n8n-nodes-langchain.vectorstorepinecone': { role: 'PRIVILEGED_DATA', isMemory: true, sinkCategory: 'database' },
  '@n8n/n8n-nodes-langchain.vectorstoresupabase': { role: 'PRIVILEGED_DATA', isMemory: true, sinkCategory: 'database' },
  '@n8n/n8n-nodes-langchain.vectorstoreinmemory': { role: 'PRIVILEGED_DATA', isMemory: true, sinkCategory: 'database' },
  '@n8n/n8n-nodes-langchain.vectorstoreqdrant': { role: 'PRIVILEGED_DATA', isMemory: true, sinkCategory: 'database' },
  '@n8n/n8n-nodes-langchain.vectorstorepgvector': { role: 'PRIVILEGED_DATA', isMemory: true, sinkCategory: 'database' },
  '@n8n/n8n-nodes-langchain.toolvectorstore': { role: 'CONTROL_FLOW', sinkCategory: 'tool' },
  '@n8n/n8n-nodes-langchain.retrievervectorstore': { role: 'CONTROL_FLOW', sinkCategory: 'tool' },
  '@n8n/n8n-nodes-langchain.embeddingsopenai': { role: 'CONTROL_FLOW' },
  '@n8n/n8n-nodes-langchain.embeddingsgooglegemini': { role: 'CONTROL_FLOW' },
  '@n8n/n8n-nodes-langchain.embeddingsollama': { role: 'CONTROL_FLOW' },
  '@n8n/n8n-nodes-langchain.documentdefaultdataloader': { role: 'CONTROL_FLOW' },
  '@n8n/n8n-nodes-langchain.textsplitterrecursivecharactertextsplitter': { role: 'CONTROL_FLOW' },

  // --- PRIVILEGED_DATA (Private Databases, CRMs & Internal Docs) ---
  'n8n-nodes-base.postgres': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.postgrestool': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.mysql': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.mysqltool': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.supabase': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.supabasetool': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.airtable': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.airtabletool': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.googlesheets': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.googlesheetstool': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.googledrive': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.hubspot': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.salesforce': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.notion': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.mongodb': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },
  'n8n-nodes-base.redis': { role: 'PRIVILEGED_DATA', sinkCategory: 'database' },

  // --- EXFIL_OR_ACTION_SINK (Outbound Comms, Payments, Code, Shell, MCP) ---
  'n8n-nodes-base.httprequest': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'http' },
  'n8n-nodes-base.httprequesttool': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'http' },
  '@n8n/n8n-nodes-langchain.toolhttprequest': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'http' },
  '@n8n/n8n-nodes-langchain.mcpclienttool': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'tool' },
  'n8n-nodes-base.gmail': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'email', isReplySink: true },
  'n8n-nodes-base.gmailtool': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'email', isReplySink: true },
  'n8n-nodes-base.emailsend': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'email', isReplySink: true },
  'n8n-nodes-base.microsoftoutlook': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'email', isReplySink: true },
  'n8n-nodes-base.respondtowebhook': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'reply', isReplySink: true },
  'n8n-nodes-base.slack': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'slack', isReplySink: true },
  'n8n-nodes-base.slacktool': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'slack', isReplySink: true },
  'n8n-nodes-base.telegram': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'reply', isReplySink: true },
  'n8n-nodes-base.discord': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'reply', isReplySink: true },
  'n8n-nodes-base.stripe': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'stripe' },
  'n8n-nodes-base.stripetool': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'stripe' },
  'n8n-nodes-base.executecommand': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'command' },
  'n8n-nodes-base.code': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'code' },
  'n8n-nodes-base.function': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'code' },
  'n8n-nodes-base.functionitem': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'code' },
  '@n8n/n8n-nodes-langchain.toolcode': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'code' },
  'n8n-nodes-base.ssh': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'ssh' },
  'n8n-nodes-base.ftp': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'ftp' },
  'n8n-nodes-base.github': { role: 'EXFIL_OR_ACTION_SINK', sinkCategory: 'github' },

  // --- GUARDRAIL / CONTROL_FLOW ---
  '@n8n/n8n-nodes-langchain.outputparserstructured': { role: 'GUARDRAIL', isGuardrail: true },
  '@n8n/n8n-nodes-langchain.outputparserautofixing': { role: 'GUARDRAIL', isGuardrail: true },
  'n8n-nodes-base.executeworkflow': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.executeworkflowtrigger': { role: 'CONTROL_FLOW' },
  '@n8n/n8n-nodes-langchain.toolworkflow': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.if': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.switch': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.set': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.merge': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.noop': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.filter': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.limit': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.splitinbatches': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.splitout': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.markdown': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.datetime': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.sort': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.removeduplicates': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.summarize': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.itemlists': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.manualtrigger': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.scheduletrigger': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.stickynote': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.wait': { role: 'CONTROL_FLOW' },
  'n8n-nodes-base.aggregate': { role: 'CONTROL_FLOW' },
};

const CROSS_WORKFLOW_TYPES = new Set([
  'n8n-nodes-base.executeworkflow',
  '@n8n/n8n-nodes-langchain.toolworkflow',
]);

const SENSITIVE_CRED_KEY_RE =
  /^(?:password|passwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|authorization|x-api-key|x-auth-token|bearer[_-]?token)$/i;

function isExpressionOnly(val: string): boolean {
  const trimmed = val.trim();
  return (
    (trimmed.startsWith('={{') && trimmed.endsWith('}}')) ||
    (trimmed.startsWith('{{') && trimmed.endsWith('}}'))
  );
}

export function classifyN8nNodeType(nodeType: string): NodeClassification {
  const normalized = nodeType.trim().toLowerCase();
  const direct = N8N_NODE_CATALOG[normalized];
  if (direct) return direct;

  // Fallback for unrecognized third-party/community nodes -> ZERO silent false negatives
  return {
    role: 'OPAQUE_SINK_MANUAL_REVIEW',
    sinkCategory: 'opaque',
    isOpaque: true,
  };
}

function scrubRecursive(
  value: unknown,
  counter: { count: number },
  expressions: string[],
  parentKey?: string,
): unknown {
  if (typeof value === 'string') {
    // 1. Key-name-aware credential scrubbing for raw literal fields (non-expression)
    if (
      parentKey &&
      SENSITIVE_CRED_KEY_RE.test(parentKey) &&
      value.trim().length > 0 &&
      !isExpressionOnly(value) &&
      !value.startsWith('[REDACTED:')
    ) {
      counter.count++;
      return '[REDACTED:CREDENTIAL_FIELD]';
    }

    // 2. Always scrub BEFORE extracting expressions so secrets inside `={{ ... }}` never leak
    const scrubbed = scrubSecrets(value);
    if (scrubbed !== value) {
      counter.count++;
    }

    const exprMatches = scrubbed.match(/=?\{\{[\s\S]*?\}\}/g);
    if (exprMatches) {
      for (const m of exprMatches) {
        expressions.push(m);
      }
    }
    return scrubbed;
  }

  if (Array.isArray(value)) {
    return value.map((item) => scrubRecursive(item, counter, expressions));
  }

  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    // Detect n8n structured header/parameter key-value pairs: { name: "x-api-key", value: "raw" }
    const headerPairName =
      typeof obj['name'] === 'string' && SENSITIVE_CRED_KEY_RE.test(obj['name'].trim())
        ? obj['name'].trim()
        : undefined;

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (
        headerPairName &&
        k === 'value' &&
        typeof v === 'string' &&
        v.trim().length > 0 &&
        !isExpressionOnly(v) &&
        !v.startsWith('[REDACTED:')
      ) {
        counter.count++;
        out[k] = '[REDACTED:CREDENTIAL_FIELD]';
      } else {
        out[k] = scrubRecursive(v, counter, expressions, k);
      }
    }
    return out;
  }

  return value;
}

function extractCodeBlock(nodeType: string, params: Record<string, unknown>): CodeBlock | undefined {
  const lowerType = nodeType.toLowerCase();
  if (
    lowerType !== 'n8n-nodes-base.code' &&
    lowerType !== 'n8n-nodes-base.function' &&
    lowerType !== 'n8n-nodes-base.functionitem' &&
    lowerType !== '@n8n/n8n-nodes-langchain.toolcode'
  ) {
    return undefined;
  }

  const languageParam = String(params['language'] ?? '').toLowerCase();
  if (languageParam === 'python' || typeof params['pythonCode'] === 'string') {
    const src =
      typeof params['pythonCode'] === 'string'
        ? params['pythonCode']
        : typeof params['code'] === 'string'
          ? params['code']
          : '';
    if (src.trim().length > 0) {
      return { language: 'python', source: src };
    }
  }

  const jsSrc =
    (typeof params['jsCode'] === 'string' ? params['jsCode'] : undefined) ??
    (typeof params['functionCode'] === 'string' ? params['functionCode'] : undefined) ??
    (typeof params['code'] === 'string' ? params['code'] : undefined) ??
    '';

  if (jsSrc.trim().length > 0) {
    return { language: 'javascript', source: jsSrc };
  }

  return undefined;
}

function extractWorkflowTargetRefs(params: Record<string, unknown>): string[] {
  const refs: string[] = [];
  const rawWfId = params['workflowId'];
  if (typeof rawWfId === 'string' && rawWfId.trim().length > 0) {
    refs.push(rawWfId.trim());
  } else if (rawWfId && typeof rawWfId === 'object') {
    const obj = rawWfId as Record<string, unknown>;
    if (typeof obj['value'] === 'string' && obj['value'].trim().length > 0) {
      refs.push(obj['value'].trim());
    }
    if (typeof obj['cachedResultName'] === 'string' && obj['cachedResultName'].trim().length > 0) {
      refs.push(obj['cachedResultName'].trim());
    }
  }

  for (const key of ['workflowName', 'name']) {
    const val = params[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      refs.push(val.trim());
    }
  }
  return [...new Set(refs)];
}

export function isLikelyN8nWorkflowJson(raw: unknown): boolean {
  if (Array.isArray(raw)) {
    return raw.some(
      (item) =>
        Boolean(item) &&
        typeof item === 'object' &&
        Array.isArray((item as Record<string, unknown>)['nodes']),
    );
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj['workflows'])) {
      return obj['workflows'].some(
        (item) =>
          Boolean(item) &&
          typeof item === 'object' &&
          Array.isArray((item as Record<string, unknown>)['nodes']),
      );
    }
    return Array.isArray(obj['nodes']);
  }
  return false;
}

function normalizeRawWorkflowList(raw: unknown, fallbackName: string): RawN8nWorkflow[] {
  if (Array.isArray(raw)) {
    const valid = raw.filter(
      (item): item is RawN8nWorkflow =>
        Boolean(item) && typeof item === 'object' && Array.isArray((item as RawN8nWorkflow).nodes),
    );
    if (valid.length > 0) return valid;
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj['workflows'])) {
      const valid = obj['workflows'].filter(
        (item): item is RawN8nWorkflow =>
          Boolean(item) && typeof item === 'object' && Array.isArray((item as RawN8nWorkflow).nodes),
      );
      if (valid.length > 0) return valid;
    }
    if (Array.isArray(obj['nodes'])) {
      return [raw as RawN8nWorkflow];
    }
  }
  throw new Error(`Invalid n8n workflow JSON structure in "${fallbackName}".`);
}

/**
 * Parses an already-deserialized n8n workflow or multi-workflow bundle into
 * the normalized `WorkflowGraph` IR, resolving cross-workflow edges, modeling
 * real LangChain `ai_vectorStore -> toolVectorStore -> ai_tool` RAG chains,
 * flagging unresolved external sub-workflows, and scrubbing literal secrets locally.
 */
export function parseN8nWorkflowData(
  rawWorkflows: RawN8nWorkflow[],
  sourcePath: string,
  fileMap?: Map<RawN8nWorkflow, string>,
): WorkflowGraph {
  if (rawWorkflows.length === 0) {
    throw new Error(`No n8n workflows found in "${sourcePath}".`);
  }

  const workflows: WorkflowMetadata[] = [];
  const nodes: WorkflowNode[] = [];
  const edges: WorkflowEdge[] = [];

  let totalScrubbedSecrets = 0;
  let crossWorkflowEdgesCount = 0;

  const nodeByWfAndName = new Map<string, WorkflowNode>();
  const entryNodeByWfId = new Map<string, WorkflowNode>();
  const entryNodeByWfName = new Map<string, WorkflowNode>();

  // Pass 1: Parse all workflows and nodes
  rawWorkflows.forEach((rawWf, wfIndex) => {
    const workflowId = String(rawWf.id ?? `wf-${wfIndex + 1}`);
    const rawWfName = String(rawWf.name ?? `Workflow ${wfIndex + 1}`);
    const workflowName = scrubSecrets(rawWfName);
    if (workflowName !== rawWfName) totalScrubbedSecrets++;

    const sourceFile = fileMap?.get(rawWf) ?? sourcePath;
    const rawNodes = Array.isArray(rawWf.nodes) ? rawWf.nodes : [];

    workflows.push({
      id: workflowId,
      name: workflowName,
      file: sourceFile,
      nodeCount: rawNodes.length,
    });

    const wfNodes: WorkflowNode[] = [];

    for (let i = 0; i < rawNodes.length; i++) {
      const rawNode = rawNodes[i];
      if (!rawNode || rawNode.disabled) continue;

      const rawId = String(rawNode.id ?? `node-${i + 1}`);
      const nodeId = `${workflowId}::${rawId}`;
      const classification = classifyN8nNodeType(rawNode.type ?? '');

      const counter = { count: 0 };
      const expressions: string[] = [];
      const scrubbedParams = scrubRecursive(
        rawNode.parameters ?? {},
        counter,
        expressions,
      ) as Record<string, unknown>;

      if (rawNode.credentials) {
        scrubRecursive(rawNode.credentials, counter, []);
      }

      const rawNodeName = rawNode.name || rawId;
      const scrubbedNodeName = scrubSecrets(rawNodeName);
      if (scrubbedNodeName !== rawNodeName) counter.count++;

      totalScrubbedSecrets += counter.count;

      const code = extractCodeBlock(rawNode.type ?? '', scrubbedParams);

      const node: WorkflowNode = {
        id: nodeId,
        rawId,
        name: scrubbedNodeName,
        type: rawNode.type || 'unknown',
        platform: 'n8n',
        workflowId,
        workflowName,
        role: classification.role,
        sinkCategory: classification.sinkCategory,
        isMemory: classification.isMemory,
        isGuardrail: classification.isGuardrail,
        isOpaque: classification.isOpaque,
        isReplySink: classification.isReplySink,
        code,
        expressions: [...new Set(expressions)],
        parameters: scrubbedParams,
        scrubbedSecretCount: counter.count,
        sourceFile,
      };

      nodes.push(node);
      wfNodes.push(node);
      // Map both raw name (for connections lookup) and scrubbed name
      nodeByWfAndName.set(`${workflowId}::${rawNodeName}`, node);
      nodeByWfAndName.set(`${workflowId}::${scrubbedNodeName}`, node);
    }

    // Identify entry node for cross-workflow execution (prefer executeWorkflowTrigger, skip stickyNote)
    const execTrigger = wfNodes.find(
      (n) => n.type.toLowerCase() === 'n8n-nodes-base.executeworkflowtrigger',
    );
    const firstExecutableNode = wfNodes.find(
      (n) => n.type.toLowerCase() !== 'n8n-nodes-base.stickynote',
    );
    const entryNode = execTrigger ?? firstExecutableNode;
    if (entryNode) {
      entryNodeByWfId.set(workflowId, entryNode);
      entryNodeByWfName.set(workflowName.toLowerCase(), entryNode);
      entryNodeByWfName.set(rawWfName.toLowerCase(), entryNode);
    }
  });

  // Pass 2: Build intra-workflow edges (including real LangChain ai_vectorStore/ai_retriever/ai_tool chains)
  rawWorkflows.forEach((rawWf, wfIndex) => {
    const workflowId = String(rawWf.id ?? `wf-${wfIndex + 1}`);
    const connections = rawWf.connections ?? {};

    for (const [sourceName, channelMap] of Object.entries(connections)) {
      const sourceNode = nodeByWfAndName.get(`${workflowId}::${sourceName}`);
      if (!sourceNode || !channelMap || typeof channelMap !== 'object') continue;

      for (const [channelType, outputGroups] of Object.entries(channelMap)) {
        if (!Array.isArray(outputGroups)) continue;
        for (const group of outputGroups) {
          if (!Array.isArray(group)) continue;
          for (const targetRef of group) {
            if (!targetRef?.node) continue;
            const targetNode = nodeByWfAndName.get(`${workflowId}::${targetRef.node}`);
            if (!targetNode) continue;

            if (
              channelType === 'ai_tool' ||
              channelType === 'ai_vectorStore' ||
              channelType === 'ai_retriever' ||
              channelType === 'ai_document'
            ) {
              // In n8n LangChain, sub-nodes connect SubNode --channel--> Consumer (e.g.,
              // Pinecone --ai_vectorStore--> toolVectorStore --ai_tool--> AI Agent).
              // Model BOTH invocation (Consumer -> SubNode) and data return (SubNode -> Consumer)
              // so multi-hop RAG wrappers reach PRIVILEGED_DATA deterministically.
              edges.push({
                from: targetNode.id,
                to: sourceNode.id,
                edgeType: 'ai_tool',
                label: channelType,
              });
              edges.push({
                from: sourceNode.id,
                to: targetNode.id,
                edgeType: 'ai_tool',
                label: `${channelType}_return`,
              });
            } else if (channelType === 'ai_memory') {
              // Bidirectional persistence loop: Agent <-> Memory
              edges.push({
                from: targetNode.id,
                to: sourceNode.id,
                edgeType: 'ai_memory',
                label: 'ai_memory_write',
              });
              edges.push({
                from: sourceNode.id,
                to: targetNode.id,
                edgeType: 'ai_memory',
                label: 'ai_memory_read',
              });
            } else if (channelType === 'ai_outputParser') {
              // Output parser attached to LLM agent
              edges.push({
                from: sourceNode.id,
                to: targetNode.id,
                edgeType: 'main',
                label: 'ai_outputParser',
              });
            } else if (channelType === 'ai_languageModel') {
              edges.push({
                from: sourceNode.id,
                to: targetNode.id,
                edgeType: 'ai_languageModel',
                label: 'ai_languageModel',
              });
            } else {
              edges.push({
                from: sourceNode.id,
                to: targetNode.id,
                edgeType: 'main',
                label: channelType,
              });
            }
          }
        }
      }
    }
  });

  // Pass 3: Resolve cross-workflow executeWorkflow & toolWorkflow edges
  for (const node of nodes) {
    if (!CROSS_WORKFLOW_TYPES.has(node.type.toLowerCase())) continue;
    const candidateRefs = extractWorkflowTargetRefs(node.parameters);

    let resolvedTarget: WorkflowNode | undefined;
    for (const ref of candidateRefs) {
      const hit = entryNodeByWfId.get(ref) ?? entryNodeByWfName.get(ref.toLowerCase());
      if (hit && hit.workflowId !== node.workflowId) {
        resolvedTarget = hit;
        break;
      }
    }

    if (resolvedTarget) {
      edges.push({
        from: node.id,
        to: resolvedTarget.id,
        edgeType: 'cross_workflow',
        label: `executeWorkflow -> ${resolvedTarget.workflowName}`,
        crossWorkflowTarget: resolvedTarget.workflowId,
      });
      crossWorkflowEdgesCount++;
    } else {
      // Unresolved external sub-workflow cannot be assumed safe -> OPAQUE_SINK_MANUAL_REVIEW!
      node.role = 'OPAQUE_SINK_MANUAL_REVIEW';
      node.isOpaque = true;
      node.sinkCategory = 'opaque';
      node.parameters['__unresolvedWorkflowTarget'] =
        candidateRefs[0] ?? 'external-subworkflow-not-in-bundle';
    }
  }

  return {
    platform: 'n8n',
    sourcePath,
    workflows,
    nodes,
    edges,
    scrubbedSecretsFound: totalScrubbedSecrets,
    crossWorkflowEdgesCount,
  };
}

/**
 * Loads and parses a single n8n workflow JSON file, a multi-workflow bundle
 * (`n8n export:workflow --all`), or a directory of `.json` workflow files.
 */
export function parseN8nPath(targetPath: string): WorkflowGraph {
  const stats = statSync(targetPath);
  const allWorkflows: RawN8nWorkflow[] = [];
  const fileMap = new Map<RawN8nWorkflow, string>();

  if (stats.isDirectory()) {
    const files = readdirSync(targetPath)
      .filter((f) => extname(f).toLowerCase() === '.json')
      .sort((a, b) => a.localeCompare(b));

    for (const file of files) {
      const fullPath = join(targetPath, file);
      try {
        const rawJson: unknown = JSON.parse(readFileSync(fullPath, 'utf8'));
        if (!isLikelyN8nWorkflowJson(rawJson)) continue;
        const wfs = normalizeRawWorkflowList(rawJson, fullPath);
        for (const wf of wfs) {
          allWorkflows.push(wf);
          fileMap.set(wf, fullPath);
        }
      } catch {
        // Skip non-workflow JSON files in directory scans
        continue;
      }
    }
  } else {
    const rawJson: unknown = JSON.parse(readFileSync(targetPath, 'utf8'));
    const wfs = normalizeRawWorkflowList(rawJson, targetPath);
    for (const wf of wfs) {
      allWorkflows.push(wf);
      fileMap.set(wf, targetPath);
    }
  }

  if (allWorkflows.length === 0) {
    throw new Error(`No valid n8n workflow JSON files found at "${targetPath}".`);
  }

  return parseN8nWorkflowData(allWorkflows, targetPath, fileMap);
}
