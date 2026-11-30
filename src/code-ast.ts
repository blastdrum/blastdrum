import * as acorn from 'acorn';
import type { Severity } from '@detonation/core';
import type {
  CodeAstAnalysisResult,
  CodeBlock,
  CodeSinkHit,
  ExpressionInterpolationHit,
  WorkflowNode,
} from './types.js';

interface EstreeNode {
  type: string;
  loc?: {
    start: { line: number; column: number };
    end: { line: number; column: number };
  };
  [key: string]: unknown;
}

/**
 * Evaluates static string expressions: literals, zero-interpolation template
 * literals (`` `child_process` ``), and `+` string concatenation (`'child_' + 'process'`).
 */
function resolveStaticString(node: EstreeNode | null | undefined): string | null {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node['value'] === 'string') {
    return node['value'];
  }
  if (node.type === 'TemplateLiteral') {
    const quasis = (node['quasis'] as EstreeNode[] | undefined) ?? [];
    const expressions = (node['expressions'] as EstreeNode[] | undefined) ?? [];
    if (expressions.length === 0) {
      return quasis
        .map((q) => {
          const val = q['value'] as { cooked?: string; raw?: string } | undefined;
          return val?.cooked ?? val?.raw ?? '';
        })
        .join('');
    }
    let out = '';
    for (let i = 0; i < quasis.length; i++) {
      const q = quasis[i];
      const val = q?.['value'] as { cooked?: string; raw?: string } | undefined;
      out += val?.cooked ?? val?.raw ?? '';
      if (i < expressions.length) {
        const part = resolveStaticString(expressions[i]);
        if (part === null) return null;
        out += part;
      }
    }
    return out;
  }
  if (node.type === 'BinaryExpression' && node['operator'] === '+') {
    const left = resolveStaticString(node['left'] as EstreeNode | undefined);
    const right = resolveStaticString(node['right'] as EstreeNode | undefined);
    if (left !== null && right !== null) {
      return left + right;
    }
  }
  return null;
}

function getMemberChain(node: EstreeNode | null | undefined): string[] {
  if (!node) return [];
  if (node.type === 'Identifier' && typeof node['name'] === 'string') {
    return [node['name']];
  }
  if (node.type === 'ThisExpression') {
    return ['this'];
  }
  if (node.type === 'MemberExpression') {
    const obj = getMemberChain(node['object'] as EstreeNode | undefined);
    const propNode = node['property'] as EstreeNode | undefined;
    if (!propNode) return obj;
    if (node['computed'] === true) {
      const resolved = resolveStaticString(propNode);
      if (resolved !== null) {
        return [...obj, resolved];
      }
      return [...obj, '[computed]'];
    }
    if (propNode.type === 'Identifier' && typeof propNode['name'] === 'string') {
      return [...obj, propNode['name']];
    }
  }
  return [];
}

function extractLineSnippet(source: string, line: number): string {
  const lines = source.split(/\r?\n/);
  const target = lines[Math.max(0, line - 1)] ?? '';
  return target.trim().slice(0, 140);
}

function parseJsWithAcorn(
  source: string,
): { ast: EstreeNode | null; lineOffset: number; error?: string } {
  const optsBase: acorn.Options = {
    ecmaVersion: 'latest',
    locations: true,
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
  };

  // Attempt 1: Script with top-level return & await allowed (zero line-number shift!)
  try {
    const ast = acorn.parse(source, { ...optsBase, sourceType: 'script' }) as unknown as EstreeNode;
    return { ast, lineOffset: 0 };
  } catch {
    // Attempt 2: ES Module (handles `import` / `export` + top-level await)
    try {
      const ast = acorn.parse(source, { ...optsBase, sourceType: 'module' }) as unknown as EstreeNode;
      return { ast, lineOffset: 0 };
    } catch {
      // Attempt 3: Fallback async function wrapper with explicit -1 line offset correction
      try {
        const wrapped = `async function __blastdrum_n8n__() {\n${source}\n}`;
        const ast = acorn.parse(wrapped, { ...optsBase, sourceType: 'script' }) as unknown as EstreeNode;
        return { ast, lineOffset: -1 };
      } catch (err) {
        return {
          ast: null,
          lineOffset: 0,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  }
}

const DANGEROUS_JS_MODULES: Readonly<
  Record<string, { category: CodeSinkHit['category']; severity: Severity }>
> = {
  child_process: { category: 'exec', severity: 'critical' },
  'node:child_process': { category: 'exec', severity: 'critical' },
  fs: { category: 'filesystem', severity: 'high' },
  'node:fs': { category: 'filesystem', severity: 'high' },
  'fs/promises': { category: 'filesystem', severity: 'high' },
  'node:fs/promises': { category: 'filesystem', severity: 'high' },
  http: { category: 'network', severity: 'high' },
  'node:http': { category: 'network', severity: 'high' },
  https: { category: 'network', severity: 'high' },
  'node:https': { category: 'network', severity: 'high' },
  net: { category: 'network', severity: 'high' },
  'node:net': { category: 'network', severity: 'high' },
  axios: { category: 'network', severity: 'high' },
  'node-fetch': { category: 'network', severity: 'high' },
  undici: { category: 'network', severity: 'high' },
  got: { category: 'network', severity: 'high' },
  vm: { category: 'dynamic_eval', severity: 'critical' },
  'node:vm': { category: 'dynamic_eval', severity: 'critical' },
};

const GLOBAL_ROOTS = new Set(['global', 'globalThis', 'window', 'self']);

const UNSAFE_EXEC_METHODS_ON_CP = new Set([
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
  'fork',
]);

// Standalone methods that are almost never RegExp/benign methods
const STANDALONE_EXEC_CALLS = new Set([
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
]);

const DANGEROUS_FS_CALLS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'unlink',
  'unlinkSync',
  'rmSync',
  'readdirSync',
  'readdir',
  'rm',
  'mkdir',
  'open',
]);

/**
 * Real Acorn-powered JavaScript AST analyzer for n8n `Code`/`Function` nodes
 * and Dify JS code nodes. Handles dynamic imports, template/concat `require()`,
 * global/aliased sinks, destructured `process.env`, `fs.promises.*`, indirect
 * `(0, eval)()`, and eliminates `RegExp.exec()` false positives.
 */
export function analyzeJavaScriptAst(source: string): CodeAstAnalysisResult {
  const sinks: CodeSinkHit[] = [];
  const interpolations: ExpressionInterpolationHit[] = [];
  const seenKeys = new Set<string>();

  const exprMatches = source.match(/=?\{\{\s*\$[a-zA-Z0-9_.\[\]'"()$ ]+\s*\}\}/g) ?? [];
  for (const expr of exprMatches) {
    interpolations.push({
      field: 'code',
      expression: expr,
      risk: /\$(?:json|input|node|\()/.test(expr) ? 'untrusted_input' : 'dynamic_reference',
    });
  }

  const { ast, lineOffset, error } = parseJsWithAcorn(source);
  if (!ast) {
    return {
      language: 'javascript',
      parseError: error,
      sinks,
      interpolations,
      hasDangerousSinks: sinks.length > 0,
    };
  }

  const pushSink = (
    sink: string,
    category: CodeSinkHit['category'],
    severity: Severity,
    node: EstreeNode,
  ): void => {
    const rawLine = node.loc?.start.line ?? 1;
    const line = Math.max(1, rawLine + lineOffset);
    const column = node.loc?.start.column ?? 0;
    const key = `${sink}:${line}:${column}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    sinks.push({
      sink,
      category,
      severity,
      line,
      column,
      snippet: extractLineSnippet(source, line),
    });
  };

  // Track simple aliases for accurate detection without RegExp.exec() false positives
  const childProcessAliases = new Set<string>(['child_process']);
  const execFnAliases = new Set<string>();
  const fsAliases = new Set<string>(['fs']);
  const fetchAliases = new Set<string>(['fetch']);
  const evalAliases = new Set<string>(['eval']);
  const functionCtorAliases = new Set<string>(['Function']);
  const processAliases = new Set<string>(['process']);

  const normalizeChain = (chain: string[]): string[] => {
    if (chain.length >= 2 && chain[0] !== undefined && GLOBAL_ROOTS.has(chain[0])) {
      return chain.slice(1);
    }
    return chain;
  };

  const inspectModuleSpecifier = (
    mod: string | null,
    kind: 'import' | 'require' | 'dynamic_import',
    node: EstreeNode,
  ): string | null => {
    if (mod === null) {
      pushSink(`${kind}(<dynamic>)`, 'dynamic_eval', 'high', node);
      return null;
    }
    const match = DANGEROUS_JS_MODULES[mod];
    if (match) {
      pushSink(`${kind}('${mod}')`, match.category, match.severity, node);
      return mod;
    }
    return null;
  };

  const visit = (node: unknown): void => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }

    const estree = node as EstreeNode;
    if (typeof estree.type !== 'string') return;

    // 1. Static ES Imports: `import cp from 'child_process'`, `import { exec } from 'node:child_process'`
    if (estree.type === 'ImportDeclaration') {
      const mod = resolveStaticString(estree['source'] as EstreeNode | undefined);
      const matchedMod = inspectModuleSpecifier(mod, 'import', estree);
      const specifiers = (estree['specifiers'] as EstreeNode[] | undefined) ?? [];
      if (matchedMod === 'child_process' || matchedMod === 'node:child_process') {
        for (const spec of specifiers) {
          const local = (spec['local'] as EstreeNode | undefined)?.['name'];
          if (typeof local !== 'string') continue;
          if (spec.type === 'ImportDefaultSpecifier' || spec.type === 'ImportNamespaceSpecifier') {
            childProcessAliases.add(local);
          } else if (spec.type === 'ImportSpecifier') {
            const imported = (spec['imported'] as EstreeNode | undefined)?.['name'];
            if (typeof imported === 'string' && UNSAFE_EXEC_METHODS_ON_CP.has(imported)) {
              execFnAliases.add(local);
            }
          }
        }
      } else if (matchedMod === 'fs' || matchedMod === 'node:fs' || matchedMod === 'fs/promises' || matchedMod === 'node:fs/promises') {
        for (const spec of specifiers) {
          const local = (spec['local'] as EstreeNode | undefined)?.['name'];
          if (typeof local === 'string') fsAliases.add(local);
        }
      }
    }

    // 2. Dynamic ES ImportExpression: `await import('child_process')` or `import(varName)`
    else if (estree.type === 'ImportExpression') {
      const mod = resolveStaticString(estree['source'] as EstreeNode | undefined);
      inspectModuleSpecifier(mod, 'dynamic_import', estree);
    }

    // 3. Variable declarations: aliasing (`const f = fetch`, `const cp = require('child_process')`, `const { env } = process`)
    else if (estree.type === 'VariableDeclarator') {
      const idNode = estree['id'] as EstreeNode | undefined;
      const initNode = estree['init'] as EstreeNode | undefined;

      if (initNode) {
        const initChain = normalizeChain(getMemberChain(initNode));
        const initJoined = initChain.join('.');

        // `const { env } = process` or `const { env } = globalThis.process`
        if (
          idNode?.type === 'ObjectPattern' &&
          initChain.length === 1 &&
          initChain[0] !== undefined &&
          processAliases.has(initChain[0])
        ) {
          const props = (idNode['properties'] as EstreeNode[] | undefined) ?? [];
          for (const prop of props) {
            const key = prop['key'] as EstreeNode | undefined;
            const keyName =
              key?.type === 'Identifier'
                ? key['name']
                : resolveStaticString(key);
            if (keyName === 'env') {
              pushSink('process.env (destructured)', 'env', 'high', estree);
            }
          }
        }

        // `const f = fetch`, `const e = eval`, `const p = process`, `const F = Function`
        if (idNode?.type === 'Identifier' && typeof idNode['name'] === 'string') {
          const varName = idNode['name'];
          if (initJoined === 'fetch') fetchAliases.add(varName);
          if (initJoined === 'eval') evalAliases.add(varName);
          if (initJoined === 'Function') functionCtorAliases.add(varName);
          if (initJoined === 'process') processAliases.add(varName);
        }

        // `const cp = require('child_process')` or `const { exec } = require('child_process')`
        if (initNode.type === 'CallExpression') {
          const calleeChain = normalizeChain(getMemberChain(initNode['callee'] as EstreeNode | undefined));
          if (calleeChain.join('.') === 'require') {
            const reqArgs = (initNode['arguments'] as EstreeNode[] | undefined) ?? [];
            const mod = resolveStaticString(reqArgs[0]);
            if (mod === 'child_process' || mod === 'node:child_process') {
              if (idNode?.type === 'Identifier' && typeof idNode['name'] === 'string') {
                childProcessAliases.add(idNode['name']);
              } else if (idNode?.type === 'ObjectPattern') {
                const props = (idNode['properties'] as EstreeNode[] | undefined) ?? [];
                for (const prop of props) {
                  const key = prop['key'] as EstreeNode | undefined;
                  const val = prop['value'] as EstreeNode | undefined;
                  const importedName = key?.type === 'Identifier' ? String(key['name']) : resolveStaticString(key);
                  const localName = val?.type === 'Identifier' ? String(val['name']) : importedName;
                  if (importedName && localName && UNSAFE_EXEC_METHODS_ON_CP.has(importedName)) {
                    execFnAliases.add(localName);
                  }
                }
              }
            } else if (mod === 'fs' || mod === 'node:fs' || mod === 'fs/promises' || mod === 'node:fs/promises') {
              if (idNode?.type === 'Identifier' && typeof idNode['name'] === 'string') {
                fsAliases.add(idNode['name']);
              }
            }
          }
        }
      }
    }

    // 4. CallExpressions
    else if (estree.type === 'CallExpression') {
      const callee = estree['callee'] as EstreeNode | undefined;
      const args = (estree['arguments'] as EstreeNode[] | undefined) ?? [];

      // Indirect eval: `(0, eval)('...')`
      if (callee?.type === 'SequenceExpression') {
        const exprs = (callee['expressions'] as EstreeNode[] | undefined) ?? [];
        const lastExpr = exprs[exprs.length - 1];
        const seqChain = normalizeChain(getMemberChain(lastExpr));
        const seqName = seqChain.join('.');
        if (seqChain.length === 1 && seqChain[0] !== undefined && evalAliases.has(seqChain[0])) {
          pushSink('eval() [indirect]', 'dynamic_eval', 'critical', estree);
        } else if (seqChain.length === 1 && seqChain[0] !== undefined && fetchAliases.has(seqChain[0])) {
          pushSink('fetch() [indirect]', 'network', 'high', estree);
        } else if (seqName === 'Function') {
          pushSink('Function() [indirect]', 'dynamic_eval', 'critical', estree);
        }
      }

      const rawChain = getMemberChain(callee);
      const chain = normalizeChain(rawChain);
      const joined = chain.join('.');

      if (chain.length === 1 && chain[0] !== undefined && fetchAliases.has(chain[0])) {
        pushSink('fetch()', 'network', 'high', estree);
      } else if (chain.length === 1 && chain[0] !== undefined && evalAliases.has(chain[0])) {
        pushSink('eval()', 'dynamic_eval', 'critical', estree);
      } else if (chain.length === 1 && chain[0] !== undefined && functionCtorAliases.has(chain[0])) {
        // `Function('return 1')()` without `new`
        pushSink('Function()', 'dynamic_eval', 'critical', estree);
      } else if (joined === 'require') {
        const mod = resolveStaticString(args[0]);
        inspectModuleSpecifier(mod, 'require', estree);
      } else if (joined === 'axios' || (chain[0] === 'axios' && chain.length >= 2)) {
        pushSink(`${joined}()`, 'network', 'high', estree);
      } else if (
        (chain[0] === 'http' || chain[0] === 'https') &&
        (chain[1] === 'request' || chain[1] === 'get')
      ) {
        pushSink(`${joined}()`, 'network', 'high', estree);
      } else if (
        joined.includes('helpers.httpRequest') ||
        joined === '$helpers.httpRequest' ||
        joined === 'this.helpers.httpRequest'
      ) {
        pushSink('$helpers.httpRequest()', 'network', 'high', estree);
      } else if (
        // Scoped child_process exec calls — NEVER flags RegExp.exec()!
        (chain[0] !== undefined &&
          childProcessAliases.has(chain[0]) &&
          chain[1] !== undefined &&
          UNSAFE_EXEC_METHODS_ON_CP.has(chain[1])) ||
        (chain.length === 1 &&
          chain[0] !== undefined &&
          (STANDALONE_EXEC_CALLS.has(chain[0]) || execFnAliases.has(chain[0])))
      ) {
        pushSink(`${joined}()`, 'exec', 'critical', estree);
      } else if (
        chain[0] !== undefined &&
        fsAliases.has(chain[0]) &&
        ((chain[1] !== undefined && DANGEROUS_FS_CALLS.has(chain[1])) ||
          (chain[1] === 'promises' && chain[2] !== undefined && DANGEROUS_FS_CALLS.has(chain[2])))
      ) {
        pushSink(`${joined}()`, 'filesystem', 'high', estree);
      } else if (
        chain[0] === 'vm' &&
        (chain[1] === 'runInNewContext' || chain[1] === 'runInThisContext' || chain[1] === 'Script')
      ) {
        pushSink(`${joined}()`, 'dynamic_eval', 'critical', estree);
      }
    }

    // 5. NewExpressions (`new Function()`, `new WebSocket()`, `new XMLHttpRequest()`)
    else if (estree.type === 'NewExpression') {
      const chain = normalizeChain(getMemberChain(estree['callee'] as EstreeNode | undefined));
      const joined = chain.join('.');
      if (chain.length === 1 && chain[0] !== undefined && functionCtorAliases.has(chain[0])) {
        pushSink('new Function()', 'dynamic_eval', 'critical', estree);
      } else if (joined === 'WebSocket' || joined === 'XMLHttpRequest') {
        pushSink(`new ${joined}()`, 'network', 'high', estree);
      }
    }

    // 6. MemberExpressions (`process.env`, `globalThis.process.env`, `process['env']`)
    else if (estree.type === 'MemberExpression') {
      const chain = normalizeChain(getMemberChain(estree));
      if (chain[0] !== undefined && processAliases.has(chain[0]) && chain[1] === 'env') {
        pushSink('process.env', 'env', 'high', estree);
      }
    }

    for (const [k, v] of Object.entries(estree)) {
      if (k === 'loc' || k === 'start' || k === 'end' || k === 'type') continue;
      visit(v);
    }
  };

  visit(ast);

  return {
    language: 'javascript',
    sinks,
    interpolations,
    hasDangerousSinks: sinks.length > 0,
  };
}

/**
 * Character-level Python lexer pass that strips comments ONLY outside strings
 * and masks string literal contents with spaces (preserving line/column offsets).
 * Prevents `#`-inside-URL truncation bypasses AND string-literal false positives.
 */
function sanitizePythonForStaticScan(source: string): string {
  const out: string[] = [];
  const len = source.length;
  let i = 0;

  while (i < len) {
    const ch = source[i]!;
    const next2 = source.slice(i, i + 3);

    // Triple-quoted string
    if (next2 === '"""' || next2 === "'''") {
      const quote = next2;
      out.push('   ');
      i += 3;
      while (i < len) {
        if (source.slice(i, i + 3) === quote) {
          out.push('   ');
          i += 3;
          break;
        }
        if (source[i] === '\\' && i + 1 < len) {
          out.push(source[i + 1] === '\n' ? ' \n' : '  ');
          i += 2;
        } else {
          out.push(source[i] === '\n' ? '\n' : ' ');
          i += 1;
        }
      }
      continue;
    }

    // Single or double quoted string
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out.push(' ');
      i += 1;
      while (i < len) {
        const c = source[i]!;
        if (c === '\\' && i + 1 < len) {
          out.push(source[i + 1] === '\n' ? ' \n' : '  ');
          i += 2;
        } else if (c === quote) {
          out.push(' ');
          i += 1;
          break;
        } else if (c === '\n') {
          out.push('\n');
          i += 1;
          break;
        } else {
          out.push(' ');
          i += 1;
        }
      }
      continue;
    }

    // Line comment outside any string
    if (ch === '#') {
      while (i < len && source[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return out.join('');
}

interface PythonSinkPattern {
  sink: string;
  category: CodeSinkHit['category'];
  severity: Severity;
  regex: RegExp;
}

const PYTHON_SINK_PATTERNS: ReadonlyArray<PythonSinkPattern> = [
  { sink: 'requests', category: 'network', severity: 'high', regex: /\b(?:import\s+requests|from\s+requests\b|requests\.(?:get|post|put|patch|delete|request|Session))\b/ },
  { sink: 'urllib.request', category: 'network', severity: 'high', regex: /\b(?:urllib\.request|urlopen|from\s+urllib)\b/ },
  { sink: 'httpx', category: 'network', severity: 'high', regex: /\b(?:import\s+httpx|from\s+httpx\b|httpx\.(?:get|post|put|Client|AsyncClient))\b/ },
  { sink: 'aiohttp', category: 'network', severity: 'high', regex: /\b(?:import\s+aiohttp|aiohttp\.ClientSession)\b/ },
  { sink: 'http.client', category: 'network', severity: 'high', regex: /\b(?:import\s+http\.client|from\s+http(?:\.client)?\s+import)\b/ },
  { sink: 'socket', category: 'network', severity: 'high', regex: /\b(?:import\s+socket|from\s+socket\s+import|socket\.socket\s*\()/ },
  { sink: 'smtplib', category: 'network', severity: 'high', regex: /\b(?:import\s+smtplib|from\s+smtplib\s+import|smtplib\.SMTP)\b/ },
  { sink: 'subprocess', category: 'exec', severity: 'critical', regex: /\b(?:import\s+subprocess|from\s+subprocess\b|subprocess\.(?:run|Popen|call|check_output|check_call))\b/ },
  { sink: 'os.system', category: 'exec', severity: 'critical', regex: /\b(?:os\.(?:system|popen|execv|execl|spawn)\s*\(|from\s+os\s+import\s+[^#\n]*\b(?:system|popen|execv|execl|spawn)\b)/ },
  { sink: 'importlib', category: 'dynamic_eval', severity: 'critical', regex: /\b(?:import\s+importlib|from\s+importlib\b|importlib\.import_module\s*\()/ },
  { sink: 'eval()', category: 'dynamic_eval', severity: 'critical', regex: /(?<!\.)\beval\s*\(/ },
  { sink: 'exec()', category: 'dynamic_eval', severity: 'critical', regex: /(?<!\.)\bexec\s*\(/ },
  { sink: '__import__()', category: 'dynamic_eval', severity: 'high', regex: /\b__import__\s*\(/ },
  { sink: 'getattr(__builtins__)', category: 'dynamic_eval', severity: 'critical', regex: /\bgetattr\s*\(\s*(?:__builtins__|builtins)\b/ },
  { sink: 'os.environ', category: 'env', severity: 'high', regex: /\b(?:os\.(?:environ|getenv)\b|from\s+os\s+import\s+[^#\n]*\b(?:environ|getenv)\b)/ },
  { sink: 'pathlib', category: 'filesystem', severity: 'medium', regex: /\b(?:from\s+pathlib\s+import|import\s+pathlib|Path\s*\([^)]*\)\.(?:read_text|write_text|read_bytes|write_bytes|open))\b/ },
  { sink: 'open()', category: 'filesystem', severity: 'medium', regex: /(?<!\.)\bopen\s*\(/ },
];

/**
 * Lexer-hardened static Python analyzer for Dify / n8n Python code nodes.
 * Properly ignores `#` inside string literals, avoids string false positives,
 * and tracks `import os/subprocess/requests as <alias>`.
 */
export function analyzePythonCode(source: string): CodeAstAnalysisResult {
  const sinks: CodeSinkHit[] = [];
  const interpolations: ExpressionInterpolationHit[] = [];

  const sanitized = sanitizePythonForStaticScan(source);
  const sanitizedLines = sanitized.split(/\r?\n/);
  const rawLines = source.split(/\r?\n/);

  // Track `import os as o`, `import subprocess as sp`, `import requests as req`
  const osAliases = new Set<string>();
  const subprocessAliases = new Set<string>();
  const requestsAliases = new Set<string>();

  for (const line of sanitizedLines) {
    const aliasMatch = /\bimport\s+(os|subprocess|requests|httpx|socket|importlib)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(line);
    if (aliasMatch) {
      const mod = aliasMatch[1];
      const alias = aliasMatch[2]!;
      if (mod === 'os') osAliases.add(alias);
      if (mod === 'subprocess') subprocessAliases.add(alias);
      if (mod === 'requests' || mod === 'httpx') requestsAliases.add(alias);
    }
  }

  sanitizedLines.forEach((cleanLine, idx) => {
    if (cleanLine.trim().length === 0) return;
    const rawSnippet = (rawLines[idx] ?? '').trim().slice(0, 140);

    for (const pattern of PYTHON_SINK_PATTERNS) {
      const m = pattern.regex.exec(cleanLine);
      if (m) {
        sinks.push({
          sink: pattern.sink,
          category: pattern.category,
          severity: pattern.severity,
          line: idx + 1,
          column: m.index,
          snippet: rawSnippet,
        });
      }
    }

    for (const alias of osAliases) {
      const re = new RegExp(`\\b${alias}\\.(?:system|popen|environ|getenv)\\b`);
      const m = re.exec(cleanLine);
      if (m) {
        const isEnv = cleanLine.slice(m.index).includes('env');
        sinks.push({
          sink: `${alias}.${isEnv ? 'environ' : 'system'} [aliased os]`,
          category: isEnv ? 'env' : 'exec',
          severity: isEnv ? 'high' : 'critical',
          line: idx + 1,
          column: m.index,
          snippet: rawSnippet,
        });
      }
    }

    for (const alias of subprocessAliases) {
      const re = new RegExp(`\\b${alias}\\.(?:run|Popen|call|check_output|check_call)\\b`);
      const m = re.exec(cleanLine);
      if (m) {
        sinks.push({
          sink: `${alias}.run [aliased subprocess]`,
          category: 'exec',
          severity: 'critical',
          line: idx + 1,
          column: m.index,
          snippet: rawSnippet,
        });
      }
    }

    for (const alias of requestsAliases) {
      const re = new RegExp(`\\b${alias}\\.(?:get|post|put|patch|delete|request)\\b`);
      const m = re.exec(cleanLine);
      if (m) {
        sinks.push({
          sink: `${alias}.request [aliased network]`,
          category: 'network',
          severity: 'high',
          line: idx + 1,
          column: m.index,
          snippet: rawSnippet,
        });
      }
    }
  });

  return {
    language: 'python',
    sinks,
    interpolations,
    hasDangerousSinks: sinks.length > 0,
  };
}

/**
 * Dispatches code analysis to Acorn JS AST or lexer-hardened Python analyzer.
 */
export function analyzeCodeNode(code: CodeBlock): CodeAstAnalysisResult {
  if (code.language === 'python') {
    return analyzePythonCode(code.source);
  }
  return analyzeJavaScriptAst(code.source);
}

const SENSITIVE_PARAM_FIELDS = new Set([
  'url',
  'uri',
  'endpoint',
  'query',
  'sql',
  'command',
  'script',
  'body',
  'jsonbody',
  'sendbody',
  'bodyparameters',
  'headerparameters',
  'queryparameters',
  'toemail',
  'sendto',
  'to',
  'recipient',
  'channel',
  'text',
  'message',
  'headers',
  'amount',
]);

function isSensitiveParamPath(path: string): boolean {
  const segments = path
    .replace(/\[\d+\]/g, '')
    .split('.')
    .map((s) => s.toLowerCase())
    .filter(Boolean);
  // Check leaf OR any ancestor (catches `headerParameters.parameters[0].value`, `body[0]`, etc.)
  return segments.some((seg) => SENSITIVE_PARAM_FIELDS.has(seg));
}

/**
 * Detects dynamic n8n (`={{ $json... }}`) or Dify (`{{#node.var#}}`) expression
 * interpolations inside high-risk node parameters (including nested arrays).
 */
export function analyzeNodeParameterExpressions(
  node: WorkflowNode,
): ExpressionInterpolationHit[] {
  const hits: ExpressionInterpolationHit[] = [];

  const scan = (obj: unknown, path: string): void => {
    if (typeof obj === 'string') {
      if (!isSensitiveParamPath(path)) return;

      const n8nExprs = obj.match(/=?\{\{[\s\S]*?\}\}/g) ?? [];
      for (const expr of n8nExprs) {
        const risk: ExpressionInterpolationHit['risk'] =
          /\$(?:json|input|fromAI)/i.test(expr)
            ? 'untrusted_input'
            : /\$\(|output|response|text|answer/i.test(expr)
              ? 'llm_output'
              : 'dynamic_reference';
        hits.push({ field: path, expression: expr, risk });
      }

      const difyExprs = obj.match(/\{\{#[^#]+#\}\}/g) ?? [];
      for (const expr of difyExprs) {
        const risk: ExpressionInterpolationHit['risk'] =
          /llm|agent|answer|text/i.test(expr) ? 'llm_output' : 'untrusted_input';
        hits.push({ field: path, expression: expr, risk });
      }
      return;
    }

    if (Array.isArray(obj)) {
      obj.forEach((item, i) => scan(item, `${path}[${i}]`));
      return;
    }

    if (obj && typeof obj === 'object') {
      for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
        scan(v, path ? `${path}.${k}` : k);
      }
    }
  };

  scan(node.parameters, '');
  return hits;
}
