/* Live upstream telemetry aggregation for AgentShield.
   All upstreams are fetched in parallel with hard 5s timeouts; every source
   degrades to a structured `live:false` fallback so the deck always renders. */

export const UPSTREAMS = {
  concordiumStatus: "https://hackathon.creativegrace.tech/api/concordium/status",
  concordiumAudit: "https://hackathon.creativegrace.tech/api/concordium/audit",
  aevumStatus: "https://hackathon.creativegrace.tech/api/aevum/status",
  aevumAttackLab: "https://hackathon.creativegrace.tech/api/aevum/attack-lab",
  aevumCheckCreator: "https://hackathon.creativegrace.tech/api/aevum/check-creator",
  aevumAttackRun: "https://hackathon.creativegrace.tech/api/aevum/attack-lab/run",
  juryHealth: "https://jury.creativegrace.tech/health",
} as const;

const TTL_MS = 15_000;
const TIMEOUT_MS = 5_000;

export interface AuditEntry {
  id: number;
  createdAt: string;
  eventType: string;
  summary: string;
  prevHash: string;
  entryHash: string;
}

export interface AttackScenario {
  id: string;
  title: string;
  attackVector: string;
  expectedDefense: string;
  tx?: string;
}

export interface Telemetry {
  fetchedAt: string;
  live: { concordium: boolean; qday: boolean; jury: boolean };
  concordium: {
    live: boolean;
    network?: string;
    tokenId?: string;
    badge?: string;
    agentUri?: string;
    ownerAccount?: string;
    cardSha256?: string;
    explorerUrl?: string;
    verifyUrl?: string;
    checksPassed?: number;
    checksTotal?: number;
    badgeValid?: boolean;
    decision?: "ALLOW" | "REVIEW" | "BLOCK";
    reasons?: string[];
    x402PriceMicroCcd?: string;
    registerTxHash?: string;
    setAgentUriTxHash?: string;
    receipts?: number;
    error?: string;
  };
  qday: {
    live: boolean;
    chainId?: number;
    blockNumber?: string;
    gasPrice?: string;
    explorer?: string;
    contracts?: Record<string, string>;
    releasesCount?: number;
    error?: string;
  };
  attackLab: { live: boolean; scenarios: AttackScenario[]; error?: string };
  audit: {
    live: boolean;
    chainValid?: boolean;
    totalEntries?: number;
    latestHash?: string;
    entries: AuditEntry[];
    error?: string;
  };
  jury: { live: boolean; status?: string; accepting?: boolean; error?: string };
}

type FetchJson = (url: string, timeoutMs: number) => Promise<unknown>;

const defaultFetchJson: FetchJson = async (url, timeoutMs) => {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`http ${res.status}`);
  return res.json();
};

async function safe<T>(fn: () => Promise<T>, fallback: (err: string) => T): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    return fallback(e instanceof Error ? e.message : String(e));
  }
}

export async function aggregateTelemetry(fetchJson: FetchJson = defaultFetchJson): Promise<Telemetry> {
  const [concordium, qday, attackLab, audit, jury] = await Promise.all([
    safe<Telemetry["concordium"]>(
      async () => {
        const j = (await fetchJson(UPSTREAMS.concordiumStatus, TIMEOUT_MS)) as Record<string, any>;
        const checks = j?.badgeCheck?.checks ?? {};
        const total = Object.keys(checks).length;
        const passed = Object.values(checks).filter(Boolean).length;
        return {
          live: true as const,
          network: j.network,
          tokenId: j.tokenId,
          badge: j.badge,
          agentUri: j.agentUri,
          ownerAccount: j.ownerAccount,
          cardSha256: j.cardSha256,
          explorerUrl: j.explorerUrl,
          verifyUrl: j.verifyUrl,
          checksPassed: passed,
          checksTotal: total,
          badgeValid: Boolean(j.badgeCheck?.badge_valid),
          decision: j?.policy?.decision,
          reasons: j?.policy?.reasons,
          x402PriceMicroCcd: j.x402PriceMicroCcd,
          registerTxHash: j?.onChainProofs?.registerTxHash,
          setAgentUriTxHash: j?.onChainProofs?.setAgentUriTxHash,
          receipts: Array.isArray(j?.onChainReceipts) ? j.onChainReceipts.length : 0,
        };
      },
      (error) => ({ live: false as const, error }),
    ),
    safe<Telemetry["qday"]>(
      async () => {
        const j = (await fetchJson(UPSTREAMS.aevumStatus, TIMEOUT_MS)) as Record<string, any>;
        return {
          live: true as const,
          chainId: j.chainId,
          blockNumber: j.blockNumber,
          gasPrice: j.gasPrice,
          explorer: j.explorer,
          contracts: j.contracts,
          releasesCount: Array.isArray(j.releases) ? j.releases.length : 0,
        };
      },
      (error) => ({ live: false as const, error }),
    ),
    safe<Telemetry["attackLab"]>(
      async () => {
        const j = (await fetchJson(UPSTREAMS.aevumAttackLab, TIMEOUT_MS)) as { scenarios?: AttackScenario[] };
        return { live: true as const, scenarios: Array.isArray(j.scenarios) ? j.scenarios : [] };
      },
      (error) => ({ live: false as const, scenarios: [] as AttackScenario[], error }),
    ),
    safe<Telemetry["audit"]>(
      async () => {
        const j = (await fetchJson(UPSTREAMS.concordiumAudit, TIMEOUT_MS)) as Record<string, any>;
        const entries = Array.isArray(j.entries)
          ? j.entries.slice(0, 14).map((e: Record<string, any>) => ({
              id: e.id,
              createdAt: e.createdAt,
              eventType: e.eventType,
              summary: e.summary,
              prevHash: e.prevHash,
              entryHash: e.entryHash,
            }))
          : [];
        return {
          live: true as const,
          chainValid: Boolean(j.chainValid),
          totalEntries: j.totalEntries,
          latestHash: j.latestHash,
          entries,
        };
      },
      (error) => ({ live: false as const, entries: [] as AuditEntry[], error }),
    ),
    safe<Telemetry["jury"]>(
      async () => {
        const j = (await fetchJson(UPSTREAMS.juryHealth, TIMEOUT_MS)) as Record<string, any>;
        return { live: true as const, status: j.status, accepting: Boolean(j.accepting_reviews) };
      },
      (error) => ({ live: false as const, error }),
    ),
  ]);

  return {
    fetchedAt: new Date().toISOString(),
    live: {
      concordium: concordium.live,
      qday: qday.live,
      jury: jury.live,
    },
    concordium,
    qday,
    attackLab,
    audit,
    jury,
  };
}

let cache: { at: number; data: Telemetry } | null = null;

export async function getTelemetry(force = false): Promise<Telemetry> {
  if (!force && cache && Date.now() - cache.at < TTL_MS) return cache.data;
  const data = await aggregateTelemetry();
  cache = { at: Date.now(), data };
  return data;
}

export function _resetTelemetryCache() {
  cache = null;
}
