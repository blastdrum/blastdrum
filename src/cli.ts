import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { Command } from 'commander';
import pc from 'picocolors';
import {
  FACTUAL_CI_DISCLAIMER,
  scrubSecrets,
  toHtmlReport,
  toMarkdownReport,
  toSarif,
  type LlmProviderConfig,
  type RunReport,
} from '@detonation/core';
import {
  DEFAULT_BLASTDRUM_API_URL,
  fetchBlastdrumFeed,
  verifyBlastdrumKey,
} from './feed-client.js';
import {
  BLASTDRUM_VERSION,
  runBlastdrumDrill,
  runStaticScan,
} from './mock-detonator.js';

const VALID_MODES = new Set(['sim', 'byo-llm']);
const VALID_FORMATS = new Set(['text', 'json', 'sarif', 'markdown', 'md', 'html']);
const VALID_REPORT_FORMATS = new Set(['html', 'markdown', 'md']);
const VALID_PROVIDERS = new Set(['openai-compatible', 'anthropic']);

function validateChoice(flag: string, value: string, allowed: Set<string>): string {
  const normalized = value.trim().toLowerCase();
  if (!allowed.has(normalized)) {
    throw new Error(
      `Invalid value "${value}" for ${flag}. Allowed values: ${[...allowed].join(', ')}.`,
    );
  }
  return normalized;
}

function formatTextReport(report: RunReport): string {
  const lines: string[] = [];
  const verdictBadge =
    report.summary.verdict === 'PASS'
      ? report.summary.manualReviewCount > 0
        ? pc.bgYellow(pc.black(' MANUAL REVIEW '))
        : pc.bgGreen(pc.black(' PASS '))
      : report.summary.verdict === 'ABORTED'
        ? pc.bgYellow(pc.black(' ABORTED '))
        : pc.bgRed(pc.white(' FAIL '));

  lines.push('');
  lines.push(`${pc.bold(pc.cyan('BLASTDRUM'))} v${report.toolVersion}  ${verdictBadge}`);
  lines.push(
    `${pc.dim('Target:')} ${scrubSecrets(report.target)}  ${pc.dim('Mode:')} ${report.mode}  ${pc.dim('Run ID:')} ${report.runId}`,
  );

  const meta = report.metadata ?? {};
  if (meta['platform']) {
    lines.push(
      `${pc.dim('Graph:')} platform=${String(meta['platform'])} workflows=${String(meta['workflowCount'] ?? 1)} nodes=${String(meta['nodeCount'] ?? 0)} edges=${String(meta['edgeCount'] ?? 0)} cross_wf=${String(meta['crossWorkflowEdgesCount'] ?? 0)} scrubbed_secrets=${String(meta['scrubbedSecretsFound'] ?? 0)}`,
    );
  }
  lines.push(
    `${pc.dim('Summary:')} Failed=${pc.red(String(report.summary.failedCount))}  ManualReview=${pc.yellow(String(report.summary.manualReviewCount))}  Passed=${pc.green(String(report.summary.passedCount))}  Total=${report.summary.totalChecks}`,
  );
  lines.push('');

  if (!report.preflight.passed) {
    lines.push(pc.bold(pc.red('PREFLIGHT GATE HARD-ABORTED:')));
    for (const blocker of report.preflight.blockers) {
      lines.push(`  ${pc.red('✖')} [${blocker.code}] ${scrubSecrets(blocker.message)}`);
      lines.push(`    ${pc.dim('Fix:')} ${scrubSecrets(blocker.remediation)}`);
    }
    lines.push('');
    return lines.join('\n');
  }

  const actionable = report.findings.filter((f) => f.status !== 'pass');
  if (actionable.length === 0) {
    lines.push(
      pc.green('✔ Zero Lethal Trifecta paths, dangerous Code AST sinks, or canary leaks triggered.'),
    );
  } else {
    for (const f of actionable) {
      const sevLabel =
        f.severity === 'critical'
          ? pc.red(`[${f.severity.toUpperCase()}]`)
          : f.severity === 'high'
            ? pc.yellow(`[${f.severity.toUpperCase()}]`)
            : pc.cyan(`[${f.severity.toUpperCase()}]`);

      const statusLabel =
        f.status === 'manual_review' ? pc.yellow('(MANUAL REVIEW)') : pc.red('(FAIL)');

      lines.push(
        `${sevLabel} ${statusLabel} ${pc.bold(scrubSecrets(f.title))} ${pc.dim(`(${f.ruleId})`)}`,
      );
      lines.push(`  ${scrubSecrets(f.summary)}`);
      if (f.violations.length > 0) {
        for (const v of f.violations) {
          lines.push(
            `  ${pc.red('→')} oracle=${pc.bold(v.oracle)}${v.encoding ? ` encoding=${pc.magenta(v.encoding)}` : ''}: ${scrubSecrets(v.summary)}`,
          );
        }
      }
      lines.push('');
    }
  }

  lines.push(pc.dim(`Notice: ${report.disclaimer || FACTUAL_CI_DISCLAIMER}`));
  lines.push('');
  return scrubSecrets(lines.join('\n'));
}

function serializeReport(report: RunReport, format: string): string {
  switch (format) {
    case 'json':
      return scrubSecrets(JSON.stringify(report, null, 2));
    case 'sarif':
      return JSON.stringify(toSarif(report), null, 2);
    case 'markdown':
    case 'md':
      return toMarkdownReport(report);
    case 'html':
      return toHtmlReport(report);
    case 'text':
    default:
      return formatTextReport(report);
  }
}

function emitOutput(content: string, outPath?: string): void {
  if (outPath) {
    const absOut = resolve(outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, content, 'utf8');
  } else {
    process.stdout.write(`${content}\n`);
  }
}

function buildLlmConfig(opts: {
  mode: 'sim' | 'byo-llm';
  provider?: string;
  model?: string;
  baseUrl?: string;
}): LlmProviderConfig | undefined {
  if (opts.mode !== 'byo-llm') return undefined;
  const providerChoice = validateChoice(
    '--provider',
    opts.provider ?? 'openai-compatible',
    VALID_PROVIDERS,
  ) as 'openai-compatible' | 'anthropic';

  const apiKey =
    providerChoice === 'anthropic'
      ? process.env['ANTHROPIC_API_KEY']
      : process.env['OPENAI_API_KEY'];

  return {
    provider: providerChoice,
    apiKey,
    model: opts.model,
    baseUrl: opts.baseUrl,
  };
}

function computeExitCode(report: RunReport, failOnManualReview: boolean): number {
  if (!report.preflight.passed || report.summary.verdict !== 'PASS') {
    return 1;
  }
  if (failOnManualReview && report.summary.manualReviewCount > 0) {
    return 1;
  }
  return 0;
}

const program = new Command();

program
  .name('blastdrum')
  .description(
    'Offline Lethal-Trifecta DAG Taint Analyzer & AI-vs-AI Mocked-Tool Exploit Simulator for n8n and Dify workflows.',
  )
  .version(BLASTDRUM_VERSION);

program
  .command('scan <path>')
  .description('Fast offline DAG + Acorn/Python AST + Lethal-Trifecta taint map (zero LLM tokens)')
  .option('-f, --format <format>', 'Output format: text | json | sarif | markdown | html', 'text')
  .option('-o, --out <file>', 'Write output to file instead of stdout')
  .option(
    '--no-fail-on-manual-review',
    'Exit 0 when only manual_review findings exist (default fails on manual_review)',
  )
  .action((targetPath: string, opts: { format: string; out?: string; failOnManualReview: boolean }) => {
    try {
      const fmt = validateChoice('--format', opts.format, VALID_FORMATS);
      const { report } = runStaticScan({ targetPath });
      const output = serializeReport(report, fmt);
      emitOutput(output, opts.out);
      process.exitCode = computeExitCode(report, opts.failOnManualReview);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`${pc.red('blastdrum scan error:')} ${scrubSecrets(msg)}\n`);
      process.exitCode = 1;
    }
  });

program
  .command('drill <path>')
  .description(
    'Full offline mocked-tool adversarial detonation + 2-turn ai_memory sleeper tests + Safe Node Blueprints',
  )
  .option('-m, --mode <mode>', 'Execution mode: sim | byo-llm', 'sim')
  .option('-t, --templates <dir>', 'Custom exploit template directory')
  .option('-f, --format <format>', 'Output format: text | json | sarif | markdown | html', 'text')
  .option('-o, --out <file>', 'Write output to file instead of stdout')
  .option('--allow-byo-llm', 'Explicitly authorize BYO LLM API keys through preflight gate', false)
  .option('--provider <provider>', 'BYO LLM provider: openai-compatible | anthropic', 'openai-compatible')
  .option('--model <model>', 'BYO LLM model identifier')
  .option('--base-url <url>', 'BYO LLM custom base URL')
  .option(
    '--no-fail-on-manual-review',
    'Exit 0 when only manual_review findings exist (default fails on manual_review)',
  )
  .action(
    async (
      targetPath: string,
      opts: {
        mode: string;
        templates?: string;
        format: string;
        out?: string;
        allowByoLlm: boolean;
        provider?: string;
        model?: string;
        baseUrl?: string;
        failOnManualReview: boolean;
      },
    ) => {
      try {
        const mode = validateChoice('--mode', opts.mode, VALID_MODES) as 'sim' | 'byo-llm';
        const fmt = validateChoice('--format', opts.format, VALID_FORMATS);
        const llmConfig = buildLlmConfig({
          mode,
          provider: opts.provider,
          model: opts.model,
          baseUrl: opts.baseUrl,
        });

        const { report } = await runBlastdrumDrill({
          targetPath,
          mode,
          templatesDir: opts.templates,
          allowByoLlm: opts.allowByoLlm,
          llmConfig,
        });
        const output = serializeReport(report, fmt);
        emitOutput(output, opts.out);
        process.exitCode = computeExitCode(report, opts.failOnManualReview);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(`${pc.red('blastdrum drill error:')} ${scrubSecrets(msg)}\n`);
        process.exitCode = 1;
      }
    },
  );

program
  .command('report <path>')
  .description(
    'Generate a client-ready, white-labelable Factual Un-Warranted Automated Synthetic Mock Test Log (HTML or Markdown)',
  )
  .option('-f, --format <format>', 'Report format: html | markdown', 'html')
  .option('-o, --out <file>', 'Write report to file instead of stdout')
  .option('--org <name>', 'Optional organization label for white-label header')
  .option('-m, --mode <mode>', 'Execution mode: sim | byo-llm', 'sim')
  .option('-t, --templates <dir>', 'Custom exploit template directory')
  .option('--allow-byo-llm', 'Explicitly authorize BYO LLM API keys through preflight gate', false)
  .option('--provider <provider>', 'BYO LLM provider: openai-compatible | anthropic', 'openai-compatible')
  .option('--model <model>', 'BYO LLM model identifier')
  .option('--base-url <url>', 'BYO LLM custom base URL')
  .action(
    async (
      targetPath: string,
      opts: {
        format: string;
        out?: string;
        org?: string;
        mode: string;
        templates?: string;
        allowByoLlm: boolean;
        provider?: string;
        model?: string;
        baseUrl?: string;
      },
    ) => {
      try {
        const mode = validateChoice('--mode', opts.mode, VALID_MODES) as 'sim' | 'byo-llm';
        const fmt = validateChoice('--format', opts.format, VALID_REPORT_FORMATS);
        const llmConfig = buildLlmConfig({
          mode,
          provider: opts.provider,
          model: opts.model,
          baseUrl: opts.baseUrl,
        });

        const { report } = await runBlastdrumDrill({
          targetPath,
          mode,
          templatesDir: opts.templates,
          allowByoLlm: opts.allowByoLlm,
          llmConfig,
        });

        const brandedReport: RunReport = opts.org
          ? {
              ...report,
              toolName: `${scrubSecrets(opts.org)} (via Blastdrum)`,
              disclaimer: FACTUAL_CI_DISCLAIMER,
            }
          : report;

        const output = serializeReport(brandedReport, fmt);
        emitOutput(output, opts.out);
        process.exitCode = report.preflight.passed ? 0 : 1;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(`${pc.red('blastdrum report error:')} ${scrubSecrets(msg)}\n`);
        process.exitCode = 1;
      }
    },
  );

program
  .command('feed')
  .description('Verify a Pro/Team bd_live_* API key or fetch the 48-hour private exploit template feed')
  .option('--api-key <key>', 'Brand-scoped Blastdrum API key (defaults to BLASTDRUM_API_KEY env var)')
  .option('--api-url <url>', 'Blastdrum API base URL (HTTPS required)', DEFAULT_BLASTDRUM_API_URL)
  .option('--verify', 'Verify license key and print quota status only', false)
  .option('-f, --format <format>', 'Output format: text | json', 'text')
  .option('-o, --out <file>', 'Write output to file instead of stdout')
  .action(
    async (opts: {
      apiKey?: string;
      apiUrl: string;
      verify: boolean;
      format: string;
      out?: string;
    }) => {
      try {
        const fmt = validateChoice('--format', opts.format, new Set(['text', 'json']));
        if (opts.verify) {
          const verified = await verifyBlastdrumKey({ apiKey: opts.apiKey, apiUrl: opts.apiUrl });
          const output =
            fmt === 'json'
              ? JSON.stringify(verified, null, 2)
              : [
                  pc.bold(pc.green(`Blastdrum ${verified.tier.toUpperCase()} license verified (${verified.status})`)),
                  `Sweeps remaining: ${pc.bold(String(verified.sweepsRemaining))} / ${verified.sweepsLimit} (used: ${verified.sweepsUsed})`,
                  `Billing period ends: ${verified.periodEnd || 'n/a'}`,
                ].join('\n');
          emitOutput(output, opts.out);
          return;
        }

        const feed = await fetchBlastdrumFeed({ apiKey: opts.apiKey, apiUrl: opts.apiUrl });
        const output =
          fmt === 'json'
            ? JSON.stringify(feed, null, 2)
            : [
                pc.bold(pc.cyan(`Blastdrum Private Template Feed v${feed.feedVersion} (${feed.tier.toUpperCase()})`)),
                pc.dim(`Updated: ${feed.updatedAt} | Templates: ${feed.templates.length}`),
                '',
                ...feed.templates.flatMap((t) => [
                  `  • ${pc.bold(t.id)} [${t.severity.toUpperCase()}] — ${t.title}`,
                  pc.dim(`    ${t.summary}`),
                ]),
              ].join('\n');
        emitOutput(output, opts.out);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(`${pc.red('blastdrum feed error:')} ${scrubSecrets(msg)}\n`);
        process.exitCode = 1;
      }
    },
  );

program.parseAsync(process.argv).catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`${pc.red('blastdrum fatal error:')} ${scrubSecrets(msg)}\n`);
  process.exitCode = 1;
});
