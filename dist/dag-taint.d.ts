import type { CodeAstAnalysisResult, DagAnalysisResult, WorkflowGraph, WorkflowNode } from './types.js';
/**
 * Generates Safe Node-Level Remediation Blueprints.
 *
 * Explicitly avoids brittle automated JSON auto-patching that corrupts
 * `$('Node Name')` expressions in n8n or `{{#node.var#}}` pointers in Dify.
 */
export declare function buildSafeTrifectaBlueprint(params: {
    platform: 'n8n' | 'dify';
    sourceName: string;
    agentName: string;
    privilegedNames: string[];
    sinkNames: string[];
    hasMemoryLoop: boolean;
    crossWorkflow: boolean;
}): string;
export declare function buildCodeAstBlueprint(node: WorkflowNode, analysis: CodeAstAnalysisResult): string;
export declare function buildOpaqueNodeBlueprint(node: WorkflowNode): string;
/**
 * Runs deterministic Lethal-Trifecta DAG reachability (with active guardrail
 * taint barriers!), Cross-Workflow taint resolution, Acorn/Python Code-Node AST
 * analysis, Expression Injection detection, AI Memory loop detection, and
 * Opaque Community Node classification.
 */
export declare function analyzeWorkflowDag(graph: WorkflowGraph): DagAnalysisResult;
//# sourceMappingURL=dag-taint.d.ts.map