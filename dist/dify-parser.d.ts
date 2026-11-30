import type { WorkflowGraph } from './types.js';
export declare function isLikelyDifyYaml(raw: unknown): boolean;
/**
 * Parses a Dify YAML DSL string (`workflow` / `advanced-chat` / v1.x `agent`)
 * into the normalized `WorkflowGraph` IR used by `dag-taint.ts` and `mock-detonator.ts`.
 */
export declare function parseDifyYamlContent(yamlText: string, sourcePath: string): WorkflowGraph;
/**
 * Loads and parses a Dify YAML DSL export file from disk.
 */
export declare function parseDifyPath(targetPath: string): WorkflowGraph;
//# sourceMappingURL=dify-parser.d.ts.map