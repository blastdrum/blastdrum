export declare const DEFAULT_BLASTDRUM_API_URL = "https://api.blastdrum.dev";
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
export declare function verifyBlastdrumKey(options: {
    apiKey?: string;
    apiUrl?: string;
}): Promise<BlastdrumKeyVerifyResult>;
export declare function fetchBlastdrumFeed(options: {
    apiKey?: string;
    apiUrl?: string;
}): Promise<BlastdrumFeedResult>;
//# sourceMappingURL=feed-client.d.ts.map