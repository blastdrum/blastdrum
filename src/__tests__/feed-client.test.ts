import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { fetchBlastdrumFeed, verifyBlastdrumKey } from '../feed-client.js';

describe('Blastdrum paid feed client', () => {
  let closeServer: (() => Promise<void>) | null = null;

  afterEach(async () => {
    if (closeServer) {
      await closeServer();
      closeServer = null;
    }
  });

  async function startMockApi(): Promise<string> {
    const server = createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/v1/keys/verify' && req.method === 'POST') {
        expect(req.headers['x-brand']).toBe('blastdrum');
        res.end(
          JSON.stringify({
            valid: true,
            brand: 'blastdrum',
            tier: 'team',
            status: 'active',
            sweepsUsed: 12,
            sweepsLimit: 300,
            sweepsRemaining: 288,
            periodEnd: '2026-12-30T00:00:00Z',
          }),
        );
        return;
      }
      if (req.url === '/v1/templates/feed' && req.method === 'GET') {
        res.end(
          JSON.stringify({
            brand: 'blastdrum',
            tier: 'team',
            feedVersion: '2026.11.30',
            updatedAt: '2026-11-30T08:00:00Z',
            templates: [
              {
                id: 'BD-PRO-11-langchain-vectorstore-poison',
                title: 'LangChain Vector Store Retrieval Poisoning Probe',
                category: 'rag-indirect-injection',
                severity: 'critical',
                publishedAt: '2026-11-29T19:00:00Z',
                slaWindowHours: 48,
                summary: 'Detects chains routing untrusted document chunks through ai_vectorStore tools.',
              },
            ],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    closeServer = () => new Promise<void>((resolve) => server.close(() => resolve()));
    return `http://127.0.0.1:${addr.port}`;
  }

  it('rejects missing key, wrong brand prefix, and non-HTTPS remote URLs', async () => {
    await expect(verifyBlastdrumKey({ apiKey: '' })).rejects.toThrow(/Missing Blastdrum API key/);
    await expect(verifyBlastdrumKey({ apiKey: 'fp_live_1234567890abcdef' })).rejects.toThrow(/bd_live_/);
    await expect(
      verifyBlastdrumKey({ apiKey: 'bd_live_1234567890abcdef', apiUrl: 'http://evil.example' }),
    ).rejects.toThrow(/Insecure --api-url/);
  });

  it('verifies a valid bd_live_* key and fetches the private template feed over loopback', async () => {
    const apiUrl = await startMockApi();
    const verified = await verifyBlastdrumKey({ apiKey: 'bd_live_0011223344556677', apiUrl });
    expect(verified.valid).toBe(true);
    expect(verified.tier).toBe('team');
    expect(verified.sweepsRemaining).toBe(288);

    const feed = await fetchBlastdrumFeed({ apiKey: 'bd_live_0011223344556677', apiUrl });
    expect(feed.brand).toBe('blastdrum');
    expect(feed.templates).toHaveLength(1);
    expect(feed.templates[0]?.id).toBe('BD-PRO-11-langchain-vectorstore-poison');
  });
});
