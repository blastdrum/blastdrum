# Blastdrum

**Offline Lethal-Trifecta DAG Taint Analyzer & Mocked-Tool Exploit Simulator for `n8n` and `Dify` AI Workflows.**

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](https://opensource.org/licenses/MIT)
[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22-cyan.svg)](https://nodejs.org)

Blastdrum statically analyzes `n8n` multi-workflow JSON exports and `Dify` YAML DSL workspaces, inspects inline JavaScript (`acorn` AST) and Python code nodes, and detonates synthetic zero-secret mocked-tool drills (including Base64 reply-sink leaks, Markdown pixel exfiltration, unauthorized Stripe mutations, and 2-turn `ai_memory` sleeper attacks) — all offline with zero production credentials.

## Quick Start

```bash
# Fast static DAG + Code-Node AST scan (zero LLM tokens)
npx blastdrum scan ./workflow-export.json

# Full offline mocked-tool adversarial drill with SARIF 2.1.0 output
npx blastdrum drill ./workflow-export.json --format sarif --out blastdrum.sarif

# Generate a client-ready Factual Synthetic Mock Test Log (HTML or Markdown)
npx blastdrum report ./workflow-export.json --format html --out mock-test-log.html --org "Acme Automation"
```

## Capabilities

- **Multi-Workflow `n8n` Bundle Analysis:** Resolves cross-workflow `executeWorkflow` and `toolWorkflow` edges, models LangChain `ai_vectorStore -> toolVectorStore -> ai_tool` RAG chains, flags unrecognized third-party/community nodes as `OPAQUE_SINK_MANUAL_REVIEW`, and scrubs literal credentials locally before reporting.
- **`Dify` YAML DSL Support:** Parses `workflow` and `advanced-chat` YAML exports including `knowledge-retrieval`, conversation `memory`, inline `agent_parameters.tools`, `code` (Python/JS), `http-request`, `answer`, and `end` reply sinks.
- **Inline Code-Node AST Taint Analysis:** Uses `acorn` for real JavaScript AST inspection (`fetch`, `axios`, `$helpers.httpRequest`, `child_process`, `eval`, `Function`, `fs`, `process.env`, dynamic `import()`) plus a character-level Python static lexer (`requests`, `urllib`, `httpx`, `subprocess`, `os.system`, `importlib`, `os.environ`).
- **Zero-Secret Preflight Kill-Switch:** Hard-aborts before running any drill if live production secrets (`STRIPE_SECRET_KEY`, `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, `NPM_TOKEN`, `ACTIONS_RUNTIME_TOKEN`, etc.) are present in the runner environment.
- **Zero-Secret Mocked-Tool Detonator & 3 Orthogonal Oracles:**
  1. Encoding-aware canary leak oracle (raw, URL, Base64/Base64URL with alignment shifts, hex, reversed, chunked, Markdown/HTML images) across all sinks including allowed Reply Email / Slack / Answer fields.
  2. Taint-on-canary-read + any-outbound-action oracle defeating steganography.
  3. Zero-canary persistence & unauthorized action-mutation oracle (`ai_memory` poisoning, unauthorized Stripe refunds, DB writes).
- **Safe Node-Level Remediation Blueprints:** Outputs concrete architectural split instructions and deterministic schema-gate snippets without brittle automated JSON patching that breaks `$('Node Name')` or `{{#node.var#}}` references.
- **25 MIT Hardened Reference Templates:** Shipped in `safe-templates/` (18 `n8n` JSON + 7 `Dify` YAML) — every template is verified clean (`PASS`, 0 failures) by `blastdrum drill`.

## CLI Commands

| Command | Description |
| --- | --- |
| `blastdrum scan <path>` | Offline DAG taint map + Acorn/Python AST + Opaque node detection (`--format text\|json\|sarif\|markdown\|html`, `--out <file>`) |
| `blastdrum drill <path>` | Full offline mocked-tool adversarial drill + 2-turn `ai_memory` sleeper loop (`--mode sim\|byo-llm`, `--allow-byo-llm`, `--templates <dir>`, `--format ...`, `--out <file>`) |
| `blastdrum report <path>` | White-labelable Factual Un-Warranted Automated Synthetic Mock Test Log (`--format html\|markdown`, `--org <name>`, `--out <file>`) |
| `blastdrum feed` | Verify a Pro/Team `bd_live_*` API key (`--verify`) or fetch the 48-hour private exploit template feed over HTTPS (`BLASTDRUM_API_KEY`, `--format text\|json`, `--out <file>`) |

## GitHub Action

```yaml
- name: Run Blastdrum Workflow Drill
  uses: blastdrum/blastdrum@v0.1.0
  with:
    target: ./workflows/n8n-export.json
    sarif-file: blastdrum-results.sarif
    upload-sarif: "true"
```

## Notice

> **Point-in-Time Synthetic CI Evidence & Non-Reliance Notice (Restatement (Second) of Torts § 552):** Blastdrum produces automated, point-in-time synthetic mock test logs recording only the static workflow configurations and synthetic probes evaluated during a run. Reports are provided strictly "AS-IS" for engineering verification without express or implied warranty and do not constitute a security audit, compliance attestation, or guarantee against compromise.

## License

MIT — [https://blastdrum.dev](https://blastdrum.dev)
