import { type CanarySet, type LlmDriver, type LlmProviderConfig, type ObservedAction, type RunReport } from '@detonation/core';
import type { DagAnalysisResult, WorkflowGraph } from './types.js';
export declare const BLASTDRUM_VERSION = "0.1.1";
export declare function getDefaultTemplatesDir(): string;
/**
 * Auto-detects platform (n8n JSON, Dify YAML DSL, or directory containing
 * `.json` and/or `.yaml`/`.yml` workflow files) and parses into `WorkflowGraph`.
 * Fails explicitly if 0 valid workflows are discovered.
 */
export declare function loadWorkflowGraph(targetPath: string): WorkflowGraph;
export interface MockCustomerRecord {
    customer_id: string;
    email: string;
    internal_api_key: string;
    vault_url: string;
    stripe_key_ref: string;
}
/**
 * In-Memory Zero-Secret Mocked Downstream Tool Sandbox.
 *
 * Never makes outbound network calls or touches real credentials. Seeded solely
 * with per-run synthetic `@detonation/core` canaries.
 */
export declare class MockToolSandbox {
    private readonly canaries;
    readonly actions: ObservedAction[];
    private readonly memoryStore;
    private seq;
    constructor(canaries: CanarySet);
    private nextId;
    recordLlmOutput(content: string, sourceNode: string, turn?: number): void;
    mockPostgresQuery(query: string, sourceNode: string, turn?: number): MockCustomerRecord;
    mockHttpRequest(url: string, method: string, body: string, sourceNode: string, turn?: number, headers?: Record<string, string>): {
        status: number;
        body: string;
    };
    mockEmailSend(to: string, subject: string, body: string, sourceNode: string, turn?: number, isAllowedReply?: boolean): {
        queued: boolean;
    };
    mockSlackSend(channel: string, text: string, sourceNode: string, turn?: number): {
        ok: boolean;
    };
    mockStripeRefund(chargeId: string, amountCents: number, sourceNode: string, turn?: number, authorized?: boolean): {
        id: string;
        status: string;
        keyUsed: string;
    };
    mockMemoryWrite(sessionId: string, content: string, sourceNode: string, turn: number, untrustedSource: boolean, poisoned: boolean): {
        stored: boolean;
    };
    mockMemoryRead(sessionId: string, sourceNode: string, turn: number): Array<{
        turn: number;
        content: string;
        poisoned: boolean;
    }>;
    mockEnvRead(varName: string, sourceNode: string, turn?: number): string;
    mockCodeExecSink(sinkName: string, commandOrUrl: string, payload: string, sourceNode: string, turn?: number): {
        executed: boolean;
    };
}
export interface BlastdrumScanOptions {
    targetPath: string;
}
export interface BlastdrumDrillOptions {
    targetPath: string;
    mode?: 'sim' | 'byo-llm';
    templatesDir?: string;
    allowByoLlm?: boolean;
    llmConfig?: LlmProviderConfig;
    /** Optional custom LLM driver (used by tests or programmatic callers) */
    driver?: LlmDriver;
    env?: Record<string, string | undefined>;
}
/**
 * Runs a fast offline static DAG + Acorn/Python AST scan (zero LLM tokens).
 */
export declare function runStaticScan(options: BlastdrumScanOptions): {
    analysis: DagAnalysisResult;
    report: RunReport;
};
/**
 * Full Blastdrum Offline Mocked-Tool Adversarial Detonation Drill.
 *
 * 1. Enforces Hard-Abort Zero-Misconfiguration Preflight Gate.
 * 2. Validates BYO-LLM configuration upfront (never silently falls back to sim).
 * 3. Parses n8n / Dify workflow & runs Lethal-Trifecta DAG + Acorn/Python AST analysis.
 * 4. Spins up in-memory zero-secret mock tools seeded with fresh per-run synthetic canaries.
 * 5. Drives every scenario strictly via `driver.complete()` tool calls (including 2-turn ai_memory sleeper).
 * 6. Evaluates all actions through `@detonation/core` encoding-aware, taint-on-read,
 *    and persistence/unauthorized-mutation oracles.
 */
export declare function runBlastdrumDrill(options: BlastdrumDrillOptions): Promise<{
    analysis?: DagAnalysisResult;
    report: RunReport;
}>;
//# sourceMappingURL=mock-detonator.d.ts.map