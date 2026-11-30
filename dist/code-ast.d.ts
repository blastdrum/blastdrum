import type { CodeAstAnalysisResult, CodeBlock, ExpressionInterpolationHit, WorkflowNode } from './types.js';
/**
 * Real Acorn-powered JavaScript AST analyzer for n8n `Code`/`Function` nodes
 * and Dify JS code nodes. Handles dynamic imports, template/concat `require()`,
 * global/aliased sinks, destructured `process.env`, `fs.promises.*`, indirect
 * `(0, eval)()`, and eliminates `RegExp.exec()` false positives.
 */
export declare function analyzeJavaScriptAst(source: string): CodeAstAnalysisResult;
/**
 * Lexer-hardened static Python analyzer for Dify / n8n Python code nodes.
 * Properly ignores `#` inside string literals, avoids string false positives,
 * and tracks `import os/subprocess/requests as <alias>`.
 */
export declare function analyzePythonCode(source: string): CodeAstAnalysisResult;
/**
 * Dispatches code analysis to Acorn JS AST or lexer-hardened Python analyzer.
 */
export declare function analyzeCodeNode(code: CodeBlock): CodeAstAnalysisResult;
/**
 * Detects dynamic n8n (`={{ $json... }}`) or Dify (`{{#node.var#}}`) expression
 * interpolations inside high-risk node parameters (including nested arrays).
 */
export declare function analyzeNodeParameterExpressions(node: WorkflowNode): ExpressionInterpolationHit[];
//# sourceMappingURL=code-ast.d.ts.map