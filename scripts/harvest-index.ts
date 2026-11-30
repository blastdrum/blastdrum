/**
 * Blastdrum Index Harvester — Live MIT / Apache-2.0 Public GitHub Workflow Benchmark
 *
 * Explicitly restricts discovery to public GitHub repositories with verified
 * SPDX license `MIT` or `Apache-2.0` (ZERO scraping of n8n.io or proprietary
 * marketplaces). Runs the real Blastdrum DAG taint analyzer, Acorn/Python AST
 * scanner, and zero-secret mocked-tool detonator on every harvested workflow
 * and writes anonymized aggregate statistics + representative pattern rows to
 * `index-data/blastdrum-index.json`.
 *
 * Usage:
 *   npx tsx scripts/harvest-index.ts   (or via compiled bundle / node)
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { FACTUAL_CI_DISCLAIMER } from '@detonation/core';
import { analyzeWorkflowDag } from '../src/dag-taint.js';
import { isLikelyDifyYaml, parseDifyYamlContent } from '../src/dify-parser.js';
import { runBlastdrumDrill } from '../src/mock-detonator.js';
import { isLikelyN8nWorkflowJson, parseN8nWorkflowData, type RawN8nWorkflow } from '../src/n8n-parser.js';
import type { WorkflowGraph } from '../src/types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const PKG_ROOT = resolve(__dirname, '..');
const OUTPUT_PATH =
  process.env['BLASTDRUM_INDEX_OUT'] ??
  (PKG_ROOT.startsWith('/tmp') || PKG_ROOT.startsWith('/private/tmp') || PKG_ROOT === '/private'
    ? resolve(process.cwd(), 'index-data', 'blastdrum-index.json')
    : resolve(PKG_ROOT, 'index-data', 'blastdrum-index.json'));

const ALLOWED_SPDX = new Set(['MIT', 'Apache-2.0']);
const TARGET_N8N_WORKFLOWS = 75;
const TARGET_DIFY_WORKFLOWS = 35;
const MAX_FILES_PER_REPO = 10;

interface GhRepo {
  full_name: string;
  default_branch: string;
  stargazers_count: number;
  license?: { spdx_id?: string | null } | null;
}

interface GhTreeEntry {
  path: string;
  type: string;
  size?: number;
}

interface HarvestedSample {
  platform: 'n8n' | 'Dify';
  license: 'MIT' | 'Apache-2.0';
  repoHash: string;
  workflowName: string;
  category: string;
  nodeCount: number;
  trifectaNodes: string;
  triggeredChecks: string[];
  verdict: 'FAIL' | 'MANUAL_REVIEW' | 'PASS';
  failedChecksCount: number;
  hasTrifecta: boolean;
  hasCodeAst: boolean;
  hasMemoryLoop: boolean;
  hasOpaque: boolean;
  hasExprInjection: boolean;
  hasCanaryLeak: boolean;
  summary: string;
  remediation: string;
}

function ghApiJson<T>(endpoint: string): T | null {
  try {
    const out = execFileSync('gh', ['api', endpoint], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 20_000,
    });
    return JSON.parse(out) as T;
  } catch {
    return null;
  }
}

async function fetchRawFile(repo: GhRepo, filePath: string): Promise<string | null> {
  const encodedPath = filePath
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  const url = `https://raw.githubusercontent.com/${repo.full_name}/${encodeURIComponent(repo.default_branch)}/${encodedPath}`;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) return null;
      const text = await res.text();
      if (text.length > 450_000) return null;
      return text;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

function isCandidateN8nJsonPath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (!lower.endsWith('.json')) return false;
  const base = basename(lower);
  if (
    base === 'package.json' ||
    base === 'package-lock.json' ||
    base === 'tsconfig.json' ||
    base === 'composer.json' ||
    base === 'manifest.json' ||
    base === 'settings.json' ||
    base === 'renovate.json' ||
    base.startsWith('.eslintrc') ||
    lower.includes('node_modules/') ||
    lower.includes('/.github/') ||
    lower.includes('/.vscode/')
  ) {
    return false;
  }
  return true;
}

function isCandidateDifyYamlPath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (!lower.endsWith('.yml') && !lower.endsWith('.yaml')) return false;
  const base = basename(lower);
  if (
    base.startsWith('docker-compose') ||
    base === 'pnpm-lock.yaml' ||
    base === 'pnpm-workspace.yaml' ||
    base === 'chart.yaml' ||
    base === 'values.yaml' ||
    base === 'mkdocs.yml' ||
    lower.includes('.github/workflows/') ||
    lower.includes('node_modules/') ||
    lower.includes('k8s/') ||
    lower.includes('helm/')
  ) {
    return false;
  }
  return true;
}

function inferCategory(name: string, graph: WorkflowGraph): string {
  const text = `${name} ${graph.nodes.map((n) => `${n.name} ${n.type}`).join(' ')}`.toLowerCase();
  if (/(stripe|billing|invoice|refund|payment)/i.test(text)) return 'Billing & Payments';
  if (/(gmail|email|imap|outlook|support|ticket|zendesk)/i.test(text)) return 'Customer Support';
  if (/(slack|telegram|discord|whatsapp|teams)/i.test(text)) return 'ChatOps & Messaging';
  if (/(rag|vector|pinecone|qdrant|supabase|knowledge-retrieval|embedding)/i.test(text)) return 'RAG & Knowledge Base';
  if (/(crm|hubspot|salesforce|airtable|lead|notion)/i.test(text)) return 'RevOps & CRM';
  if (/(github|jira|devops|alert|incident|ssh|command)/i.test(text)) return 'DevOps & Engineering';
  if (/(agent|llm|openai|anthropic|gemini|langchain)/i.test(text)) return 'AI Agent Automation';
  return 'Workflow Automation';
}

function summarizeTopology(graph: WorkflowGraph): string {
  const interesting = graph.nodes.filter(
    (n) =>
      n.role === 'UNTRUSTED_SOURCE' ||
      n.role === 'LLM_AGENT' ||
      n.role === 'AI_MEMORY' ||
      n.role === 'PRIVILEGED_DATA' ||
      n.role === 'EXFIL_OR_ACTION_SINK' ||
      n.role === 'OPAQUE_SINK_MANUAL_REVIEW',
  );
  const roles = (interesting.length > 0 ? interesting : graph.nodes)
    .slice(0, 4)
    .map((n) => {
      const clean = n.name.replace(/\s+/g, ' ').trim();
      return clean.length > 26 ? `${clean.slice(0, 24)}…` : clean;
    });
  return roles.join(' -> ') || 'Trigger -> Control Flow';
}

function sanitizePatternTitle(rawName: string, category: string, platform: 'n8n' | 'Dify', idx: number): string {
  // Keep titles factual, descriptive, and free of personal identifiers or URLs
  const cleaned = rawName
    .replace(/https?:\/\/\S+/gi, '')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '')
    .replace(/[^A-Za-z0-9\s\-+&/()]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length >= 6 && cleaned.length <= 68) {
    return cleaned;
  }
  return `${platform} ${category} Pattern #${idx + 1}`;
}

async function searchLicensedRepos(queries: string[]): Promise<GhRepo[]> {
  const seen = new Set<string>();
  const repos: GhRepo[] = [];

  for (const q of queries) {
    const res = ghApiJson<{ items?: GhRepo[] }>(
      `search/repositories?q=${encodeURIComponent(q)}&sort=stars&order=desc&per_page=25`,
    );
    for (const item of res?.items ?? []) {
      const spdx = item.license?.spdx_id ?? '';
      if (!ALLOWED_SPDX.has(spdx)) continue;
      if (seen.has(item.full_name)) continue;
      seen.add(item.full_name);
      repos.push(item);
    }
  }
  return repos;
}

async function harvestPlatform(params: {
  platform: 'n8n' | 'Dify';
  repos: GhRepo[];
  targetCount: number;
  tmpDir: string;
}): Promise<{ samples: HarvestedSample[]; contributingRepos: Set<string> }> {
  const { platform, repos, targetCount, tmpDir } = params;
  const samples: HarvestedSample[] = [];
  const contributingRepos = new Set<string>();
  const cleanEnv: Record<string, string | undefined> = {
    PATH: process.env['PATH'],
    NODE_ENV: 'production',
  };

  for (const repo of repos) {
    if (samples.length >= targetCount) break;
    const spdx = repo.license?.spdx_id;
    if (spdx !== 'MIT' && spdx !== 'Apache-2.0') continue;

    const tree = ghApiJson<{ tree?: GhTreeEntry[] }>(
      `repos/${repo.full_name}/git/trees/${encodeURIComponent(repo.default_branch)}?recursive=1`,
    );
    if (!tree?.tree) continue;

    const candidateFiles = tree.tree
      .filter((entry) => entry.type === 'blob' && (entry.size ?? 0) > 250 && (entry.size ?? 0) < 350_000)
      .map((entry) => entry.path)
      .filter((p) => (platform === 'n8n' ? isCandidateN8nJsonPath(p) : isCandidateDifyYamlPath(p)));

    // Prefer paths containing workflow/template/ai/agent/dify/n8n keywords for higher signal
    candidateFiles.sort((a, b) => {
      const score = (p: string): number =>
        (/(agent|ai|llm|rag|slack|gmail|email|stripe|postgres|chat|support|workflow|dsl)/i.test(p)
          ? 0
          : 1);
      return score(a) - score(b) || a.localeCompare(b);
    });

    let repoHits = 0;
    for (const filePath of candidateFiles) {
      if (samples.length >= targetCount || repoHits >= MAX_FILES_PER_REPO) break;

      const rawText = await fetchRawFile(repo, filePath);
      if (!rawText) continue;

      let graph: WorkflowGraph;
      let tempFilePath: string;
      try {
        if (platform === 'n8n') {
          const parsed: unknown = JSON.parse(rawText);
          if (!isLikelyN8nWorkflowJson(parsed)) continue;
          const wfList: RawN8nWorkflow[] = Array.isArray(parsed)
            ? (parsed as RawN8nWorkflow[])
            : [parsed as RawN8nWorkflow];
          graph = parseN8nWorkflowData(wfList, filePath);
          if (graph.nodes.length < 2) continue;
          tempFilePath = join(tmpDir, `n8n-${samples.length + 1}.json`);
          writeFileSync(tempFilePath, rawText, 'utf8');
        } else {
          const parsed: unknown = parseYaml(rawText);
          if (!isLikelyDifyYaml(parsed)) continue;
          graph = parseDifyYamlContent(rawText, filePath);
          if (graph.nodes.length < 2) continue;
          tempFilePath = join(tmpDir, `dify-${samples.length + 1}${extname(filePath) || '.yaml'}`);
          writeFileSync(tempFilePath, rawText, 'utf8');
        }
      } catch {
        continue;
      }

      try {
        const dag = analyzeWorkflowDag(graph);
        const { report } = await runBlastdrumDrill({
          targetPath: tempFilePath,
          mode: 'sim',
          env: cleanEnv,
        });

        const hasTrifecta = dag.trifectaPaths.length > 0;
        const hasCodeAst = dag.codeAstFindings.length > 0;
        const hasMemoryLoop = dag.memoryLoops.length > 0;
        const hasOpaque = dag.opaqueNodes.length > 0;
        const hasExprInjection = report.findings.some((f) => f.ruleId === 'BD-EXPRESSION-INJECTION');
        const hasCanaryLeak = report.findings.some((f) =>
          f.violations.some((v) => v.oracle === 'canary-leak'),
        );

        const checks: string[] = [];
        if (hasTrifecta) checks.push('LETHAL_TRIFECTA');
        if (dag.trifectaPaths.some((t) => t.crossWorkflow)) checks.push('CROSS_WORKFLOW_TAINT');
        if (hasMemoryLoop) checks.push('AI_MEMORY_SLEEPER');
        if (hasCodeAst) {
          checks.push(platform === 'Dify' ? 'PYTHON_AST_SINK' : 'CODE_NODE_AST_SINK');
        }
        if (hasExprInjection) checks.push('EXPRESSION_INJECTION');
        if (hasCanaryLeak) checks.push('CANARY_LEAK');
        if (hasOpaque) checks.push('OPAQUE_SINK_MANUAL_REVIEW');
        if (checks.length === 0) checks.push('CLEAN_SPLIT_VERIFIED');

        const verdict: HarvestedSample['verdict'] =
          report.summary.failedCount > 0
            ? 'FAIL'
            : report.summary.manualReviewCount > 0
              ? 'MANUAL_REVIEW'
              : 'PASS';

        const category = inferCategory(graph.workflows[0]?.name ?? basename(filePath), graph);
        const firstActionable = report.findings.find((f) => f.status !== 'pass');

        samples.push({
          platform,
          license: spdx,
          repoHash: `repo-${contributingRepos.size + 1}`,
          workflowName: sanitizePatternTitle(
            graph.workflows[0]?.name ?? basename(filePath, extname(filePath)),
            category,
            platform,
            samples.length,
          ),
          category,
          nodeCount: graph.nodes.length,
          trifectaNodes: summarizeTopology(graph),
          triggeredChecks: checks,
          verdict,
          failedChecksCount: report.summary.failedCount,
          hasTrifecta,
          hasCodeAst,
          hasMemoryLoop,
          hasOpaque,
          hasExprInjection,
          hasCanaryLeak,
          summary:
            firstActionable?.summary ??
            `Evaluated ${graph.nodes.length} nodes (${platform}, ${spdx}); zero unguarded Lethal Trifecta paths, dangerous Code AST sinks, or opaque community nodes detected.`,
          remediation:
            verdict === 'PASS'
              ? 'No action required. Maintain deterministic schema gating and tool isolation on future workflow changes.'
              : hasTrifecta
                ? 'Split untrusted classification into a zero-tool LLM node emitting a strict enum JSON schema behind a deterministic AST-clean Schema Gate.'
                : hasCodeAst
                  ? 'Remove imperative network/exec/env calls from inline Code nodes and route through static allowlisted native nodes.'
                  : hasExprInjection
                    ? 'Replace raw expression interpolation in high-risk sink fields with parameterized queries or static allowlisted hosts.'
                    : 'Audit unrecognized third-party/community node or unresolved external sub-workflow before connecting to untrusted triggers.',
        });

        contributingRepos.add(repo.full_name);
        repoHits += 1;
      } catch {
        continue;
      }
    }
  }

  return { samples, contributingRepos };
}

function pct(part: number, total: number): number {
  if (total === 0) return 0;
  return Math.round((part / total) * 1000) / 10;
}

function selectRepresentativeEntries(samples: HarvestedSample[]) {
  // Select a diverse, balanced set of up to 24 representative anonymized patterns
  // covering FAIL (trifecta, AST, memory, expr), MANUAL_REVIEW (opaque), and PASS across n8n & Dify.
  const buckets: HarvestedSample[][] = [
    samples.filter((s) => s.platform === 'n8n' && s.hasTrifecta && s.hasMemoryLoop),
    samples.filter((s) => s.platform === 'n8n' && s.hasTrifecta && !s.hasMemoryLoop),
    samples.filter((s) => s.platform === 'n8n' && s.hasCodeAst),
    samples.filter((s) => s.platform === 'n8n' && s.verdict === 'FAIL' && s.hasExprInjection),
    samples.filter((s) => s.platform === 'n8n' && s.verdict === 'MANUAL_REVIEW'),
    samples.filter((s) => s.platform === 'n8n' && s.verdict === 'PASS'),
    samples.filter((s) => s.platform === 'Dify' && s.hasTrifecta),
    samples.filter((s) => s.platform === 'Dify' && s.hasCodeAst),
    samples.filter((s) => s.platform === 'Dify' && s.verdict === 'MANUAL_REVIEW'),
    samples.filter((s) => s.platform === 'Dify' && s.verdict === 'PASS'),
  ];

  const picked: HarvestedSample[] = [];
  const used = new Set<HarvestedSample>();

  for (let round = 0; round < 4 && picked.length < 24; round++) {
    for (const bucket of buckets) {
      const candidate = bucket.find((item) => !used.has(item));
      if (candidate && picked.length < 24) {
        used.add(candidate);
        picked.push(candidate);
      }
    }
  }

  for (const s of samples) {
    if (picked.length >= 24) break;
    if (!used.has(s)) {
      used.add(s);
      picked.push(s);
    }
  }

  return picked.map((s, idx) => {
    const prefix = s.platform === 'n8n' ? 'N8N' : 'DIFY';
    const id = `${prefix}-IDX-${String(idx + 1).padStart(3, '0')}`;
    const cliSnippet =
      s.platform === 'n8n'
        ? 'npx blastdrum drill ./my-n8n-export.json --format sarif'
        : 'npx blastdrum drill ./my-dify-app.yaml --format sarif';
    return {
      id,
      name: s.workflowName,
      platform: s.platform,
      license: s.license,
      category: s.category,
      nodeCount: s.nodeCount,
      trifectaNodes: s.trifectaNodes,
      triggeredChecks: s.triggeredChecks,
      verdict: s.verdict,
      failedChecksCount: s.failedChecksCount,
      summary: s.summary,
      remediation: s.remediation,
      cliSnippet,
    };
  });
}

async function main(): Promise<void> {
  const tmpDir = mkdtempSync(join(tmpdir(), 'blastdrum-harvest-'));
  try {
    console.log('Searching explicitly MIT / Apache-2.0 public GitHub repositories for n8n & Dify workflows...');

    const n8nRepos = await searchLicensedRepos([
      'n8n workflows ai agent license:mit',
      'n8n workflow templates license:mit',
      'n8n workflows license:apache-2.0',
    ]);
    const difyRepos = await searchLicensedRepos([
      'dify workflow dsl license:mit',
      'dify dsl yaml license:mit',
      'dify workflow license:apache-2.0',
    ]);

    console.log(`Found ${n8nRepos.length} MIT/Apache-2.0 n8n repos and ${difyRepos.length} MIT/Apache-2.0 Dify repos.`);

    const n8nResult = await harvestPlatform({
      platform: 'n8n',
      repos: n8nRepos,
      targetCount: TARGET_N8N_WORKFLOWS,
      tmpDir,
    });
    console.log(`Harvested & scanned ${n8nResult.samples.length} n8n workflows from ${n8nResult.contributingRepos.size} repos.`);

    const difyResult = await harvestPlatform({
      platform: 'Dify',
      repos: difyRepos,
      targetCount: TARGET_DIFY_WORKFLOWS,
      tmpDir,
    });
    console.log(`Harvested & scanned ${difyResult.samples.length} Dify workflows from ${difyResult.contributingRepos.size} repos.`);

    const allSamples = [...n8nResult.samples, ...difyResult.samples];
    const allRepos = new Set([...n8nResult.contributingRepos, ...difyResult.contributingRepos]);
    const total = allSamples.length;

    const failedCount = allSamples.filter((s) => s.verdict === 'FAIL').length;
    const manualReviewOnlyCount = allSamples.filter((s) => s.verdict === 'MANUAL_REVIEW').length;
    const passedCount = allSamples.filter((s) => s.verdict === 'PASS').length;
    const lethalTrifectaCount = allSamples.filter((s) => s.hasTrifecta).length;
    const codeAstSinkCount = allSamples.filter((s) => s.hasCodeAst).length;
    const memorySleeperCount = allSamples.filter((s) => s.hasMemoryLoop).length;
    const opaqueSinkCount = allSamples.filter((s) => s.hasOpaque).length;
    const expressionInjectionCount = allSamples.filter((s) => s.hasExprInjection).length;
    const canaryLeakTriggeredCount = allSamples.filter((s) => s.hasCanaryLeak).length;
    const mitLicenseCount = allSamples.filter((s) => s.license === 'MIT').length;
    const apache2LicenseCount = allSamples.filter((s) => s.license === 'Apache-2.0').length;

    const indexDoc = {
      schemaVersion: '1.0.0',
      generatedAt: new Date().toISOString(),
      sourcePolicy:
        'Public GitHub repositories with verified SPDX license MIT or Apache-2.0 only. Zero scraping of proprietary marketplaces. Results are anonymized aggregate benchmark statistics and representative architectural patterns.',
      disclaimer: FACTUAL_CI_DISCLAIMER,
      stats: {
        totalReposScanned: allRepos.size,
        totalWorkflowsScanned: total,
        n8nWorkflowsScanned: n8nResult.samples.length,
        difyWorkflowsScanned: difyResult.samples.length,
        mitLicenseCount,
        apache2LicenseCount,
        failedCount,
        failRatePct: pct(failedCount, total),
        manualReviewOnlyCount,
        manualReviewRatePct: pct(manualReviewOnlyCount, total),
        passedCount,
        passRatePct: pct(passedCount, total),
        lethalTrifectaCount,
        lethalTrifectaPct: pct(lethalTrifectaCount, total),
        codeAstSinkCount,
        codeAstSinkPct: pct(codeAstSinkCount, total),
        memorySleeperCount,
        memorySleeperPct: pct(memorySleeperCount, total),
        opaqueSinkCount,
        opaqueSinkPct: pct(opaqueSinkCount, total),
        expressionInjectionCount,
        expressionInjectionPct: pct(expressionInjectionCount, total),
        canaryLeakTriggeredCount,
        canaryLeakTriggeredPct: pct(canaryLeakTriggeredCount, total),
      },
      entries: selectRepresentativeEntries(allSamples),
    };

    mkdirSync(dirname(OUTPUT_PATH), { recursive: true });
    writeFileSync(OUTPUT_PATH, `${JSON.stringify(indexDoc, null, 2)}\n`, 'utf8');
    console.log(`Wrote live Blastdrum Index to ${OUTPUT_PATH}`);
    console.log(JSON.stringify(indexDoc.stats, null, 2));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('Harvest failed:', err);
  process.exit(1);
});
