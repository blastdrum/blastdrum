import type { Finding, Severity } from '@detonation/core';
export type WorkflowPlatform = 'n8n' | 'dify';
export type NodeRole = 'UNTRUSTED_SOURCE' | 'LLM_AGENT' | 'AI_MEMORY' | 'PRIVILEGED_DATA' | 'EXFIL_OR_ACTION_SINK' | 'GUARDRAIL' | 'CONTROL_FLOW' | 'OPAQUE_SINK_MANUAL_REVIEW';
export type SinkCategory = 'http' | 'email' | 'reply' | 'slack' | 'stripe' | 'database' | 'code' | 'command' | 'github' | 'ssh' | 'ftp' | 'tool' | 'opaque' | 'other';
export interface CodeBlock {
    language: 'javascript' | 'python';
    source: string;
}
export interface WorkflowNode {
    /** Globally unique node ID across a multi-workflow bundle */
    id: string;
    /** Raw ID inside the source workflow file */
    rawId: string;
    /** Human-readable node name/title */
    name: string;
    /** Original n8n node type or Dify block type */
    type: string;
    platform: WorkflowPlatform;
    workflowId: string;
    workflowName: string;
    role: NodeRole;
    /** Optional secondary roles (e.g. a node that is both LLM and memory-enabled) */
    secondaryRoles?: NodeRole[];
    sinkCategory?: SinkCategory;
    isMemory?: boolean;
    isGuardrail?: boolean;
    isOpaque?: boolean;
    isReplySink?: boolean;
    code?: CodeBlock;
    /** Extracted n8n `={{ ... }}` or Dify `{{#...#}}` expressions */
    expressions: string[];
    /** Scrubbed node parameters/configuration (zero raw credentials) */
    parameters: Record<string, unknown>;
    /** Number of credential literals scrubbed from this node */
    scrubbedSecretCount: number;
    sourceFile?: string;
}
export type WorkflowEdgeType = 'main' | 'ai_tool' | 'ai_memory' | 'ai_languageModel' | 'cross_workflow' | 'dify_edge';
export interface WorkflowEdge {
    from: string;
    to: string;
    edgeType: WorkflowEdgeType;
    label?: string;
    crossWorkflowTarget?: string;
}
export interface WorkflowMetadata {
    id: string;
    name: string;
    file?: string;
    nodeCount: number;
}
export interface WorkflowGraph {
    platform: WorkflowPlatform;
    sourcePath: string;
    workflows: WorkflowMetadata[];
    nodes: WorkflowNode[];
    edges: WorkflowEdge[];
    scrubbedSecretsFound: number;
    crossWorkflowEdgesCount: number;
}
export interface CodeSinkHit {
    sink: string;
    category: 'network' | 'exec' | 'filesystem' | 'env' | 'dynamic_eval';
    severity: Severity;
    line: number;
    column: number;
    snippet: string;
}
export interface ExpressionInterpolationHit {
    field: string;
    expression: string;
    risk: 'untrusted_input' | 'llm_output' | 'dynamic_reference';
}
export interface CodeAstAnalysisResult {
    language: 'javascript' | 'python';
    parseError?: string;
    sinks: CodeSinkHit[];
    interpolations: ExpressionInterpolationHit[];
    hasDangerousSinks: boolean;
}
export interface TrifectaPath {
    id: string;
    sourceNode: WorkflowNode;
    agentNode: WorkflowNode;
    privilegedDataNodes: WorkflowNode[];
    exfilOrActionSinks: WorkflowNode[];
    nodePath: string[];
    crossWorkflow: boolean;
    hasMemoryLoop: boolean;
    severity: Severity;
    summary: string;
    blueprint: string;
}
export interface MemoryLoopFinding {
    agentNode: WorkflowNode;
    memoryNode: WorkflowNode;
    untrustedSources: WorkflowNode[];
    reachableSinks: WorkflowNode[];
    blueprint: string;
}
export interface CodeNodeFinding {
    node: WorkflowNode;
    analysis: CodeAstAnalysisResult;
    reachableFromUntrusted: boolean;
    blueprint: string;
}
export interface OpaqueNodeFinding {
    node: WorkflowNode;
    reachableFromUntrusted: boolean;
    reachableFromLlm: boolean;
    blueprint: string;
}
export interface DagAnalysisResult {
    graph: WorkflowGraph;
    trifectaPaths: TrifectaPath[];
    memoryLoops: MemoryLoopFinding[];
    codeAstFindings: CodeNodeFinding[];
    opaqueNodes: OpaqueNodeFinding[];
    expressionInjections: Array<{
        node: WorkflowNode;
        hits: ExpressionInterpolationHit[];
    }>;
    findings: Finding[];
}
//# sourceMappingURL=types.d.ts.map