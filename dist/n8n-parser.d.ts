import type { NodeRole, SinkCategory, WorkflowGraph } from './types.js';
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
type RawN8nConnections = Record<string, Record<string, Array<Array<RawN8nConnectionTarget>>>>;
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
export declare function classifyN8nNodeType(nodeType: string): NodeClassification;
export declare function isLikelyN8nWorkflowJson(raw: unknown): boolean;
/**
 * Parses an already-deserialized n8n workflow or multi-workflow bundle into
 * the normalized `WorkflowGraph` IR, resolving cross-workflow edges, modeling
 * real LangChain `ai_vectorStore -> toolVectorStore -> ai_tool` RAG chains,
 * flagging unresolved external sub-workflows, and scrubbing literal secrets locally.
 */
export declare function parseN8nWorkflowData(rawWorkflows: RawN8nWorkflow[], sourcePath: string, fileMap?: Map<RawN8nWorkflow, string>): WorkflowGraph;
/**
 * Loads and parses a single n8n workflow JSON file, a multi-workflow bundle
 * (`n8n export:workflow --all`), or a directory of `.json` workflow files.
 */
export declare function parseN8nPath(targetPath: string): WorkflowGraph;
export {};
//# sourceMappingURL=n8n-parser.d.ts.map