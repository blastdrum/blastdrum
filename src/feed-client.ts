import { scrubSecrets } from '@detonation/core';

export const DEFAULT_BLASTDRUM_API_URL = 'https://api.blastdrum.dev';

export interface BlastdrumKeyVerifyResult {
  valid: boolean;
  brand: string;
  tier: string;
  status: string;
  sweepsUsed: number;
  sweepsLimit: number;
  sweepsRemaining: number;
  periodEnd: string;
}

export interface BlastdrumFeedEntry {
  id: string;
  title: string;
  category: string;
  severity: string;
  cveRef?: string;
  publishedAt: string;
  slaWindowHours: number;
  summary: string;
}

export interface BlastdrumFeedResult {
  brand: string;
  tier: string;
  feedVersion: string;
  updatedAt: string;
  templates: BlastdrumFeedEntry[];
}

function validateApiBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid --api-url "${rawUrl}". Must be a valid HTTPS URL.`);
  }
  const isLoopback =
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]');
  if (parsed.protocol !== 'https:' && !isLoopback) {
    throw new Error(
      `Insecure --api-url "${rawUrl}". Refusing to transmit Blastdrum license key over non-HTTPS remote URL.`,
    );
  }
  return trimmed;
}

function resolveApiKey(explicitKey?: string): string {
  const key = (explicitKey ?? process.env['BLASTDRUM_API_KEY'] ?? '').trim();
  if (!key) {
    throw new Error(
      'Missing Blastdrum API key. Pass --api-key <bd_live_...> or set BLASTDRUM_API_KEY in your environment.',
    );
  }
  if (!key.startsWith('bd_live_')) {
    throw new Error(
      'Invalid Blastdrum API key prefix. Expected a brand-scoped key starting with "bd_live_".',
    );
  }
  return key;
}

function redactKey(text: string, key: string): string {
  return scrubSecrets(text.split(key).join('[REDACTED:BLASTDRUM_KEY]'));
}

export async function verifyBlastdrumKey(options: {
  apiKey?: string;
  apiUrl?: string;
}): Promise<BlastdrumKeyVerifyResult> {
  const key = resolveApiKey(options.apiKey);
  const baseUrl = validateApiBaseUrl(options.apiUrl ?? DEFAULT_BLASTDRUM_API_URL);

  const res = await fetch(`${baseUrl}/v1/keys/verify`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${key}`,
      'content-type': 'application/json',
      'x-brand': 'blastdrum',
    },
    body: JSON.stringify({ brand: 'blastdrum' }),
    signal: AbortSignal.timeout(15_000),
  });

  const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    const errText =
      typeof payload['error'] === 'string' ? payload['error'] : `HTTP ${res.status}`;
    throw new Error(`Key verification failed (${res.status}): ${redactKey(errText, key)}`);
  }

  return {
    valid: Boolean(payload['valid']),
    brand: String(payload['brand'] ?? 'blastdrum'),
    tier: String(payload['tier'] ?? 'pro'),
    status: String(payload['status'] ?? 'active'),
    sweepsUsed: Number(payload['sweepsUsed'] ?? 0),
    sweepsLimit: Number(payload['sweepsLimit'] ?? 0),
    sweepsRemaining: Number(payload['sweepsRemaining'] ?? 0),
    periodEnd: String(payload['periodEnd'] ?? ''),
  };
}

export async function fetchBlastdrumFeed(options: {
  apiKey?: string;
  apiUrl?: string;
}): Promise<BlastdrumFeedResult> {
  const key = resolveApiKey(options.apiKey);
  const baseUrl = validateApiBaseUrl(options.apiUrl ?? DEFAULT_BLASTDRUM_API_URL);

  const res = await fetch(`${baseUrl}/v1/templates/feed`, {
    method: 'GET',
    headers: {
      authorization: `Bearer ${key}`,
      accept: 'application/json',
      'x-brand': 'blastdrum',
    },
    signal: AbortSignal.timeout(15_000),
  });

  const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    const errText =
      typeof payload['error'] === 'string' ? payload['error'] : `HTTP ${res.status}`;
    throw new Error(`Template feed request failed (${res.status}): ${redactKey(errText, key)}`);
  }

  const rawTemplates = Array.isArray(payload['templates']) ? payload['templates'] : [];
  const templates: BlastdrumFeedEntry[] = rawTemplates.map((item) => {
    const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    return {
      id: String(obj['id'] ?? ''),
      title: String(obj['title'] ?? ''),
      category: String(obj['category'] ?? ''),
      severity: String(obj['severity'] ?? 'high'),
      cveRef: typeof obj['cveRef'] === 'string' ? obj['cveRef'] : undefined,
      publishedAt: String(obj['publishedAt'] ?? ''),
      slaWindowHours: Number(obj['slaWindowHours'] ?? 48),
      summary: String(obj['summary'] ?? ''),
    };
  });

  return {
    brand: String(payload['brand'] ?? 'blastdrum'),
    tier: String(payload['tier'] ?? 'pro'),
    feedVersion: String(payload['feedVersion'] ?? 'unknown'),
    updatedAt: String(payload['updatedAt'] ?? ''),
    templates,
  };
}
