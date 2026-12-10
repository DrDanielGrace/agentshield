import { describe, expect, it } from "vitest";
import { aggregateTelemetry } from "../server/telemetry.js";

const concordiumStatus = {
  ok: true,
  network: "testnet",
  tokenId: "1851",
  badge: "JyP9V11Lg7nmAr7pd1FjR",
  agentUri: "https://x/agent.json",
  ownerAccount: "3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy",
  cardSha256: "38d5e6d8ae3c6a47b89bb8a2dcba3a97d38ae3ade9cfe462b0aee262a526a8fc",
  explorerUrl: "https://ccdexplorer.io/testnet/account/x",
  verifyUrl: "https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9V11Lg7nmAr7pd1FjR",
  badgeCheck: { badge_valid: true, checks: { a: true, b: true, c: false } },
  policy: { decision: "ALLOW", reasons: ["ok"] },
  onChainProofs: { registerTxHash: "abc", setAgentUriTxHash: "def" },
  onChainReceipts: [{ id: 57 }, { id: 56 }],
  x402PriceMicroCcd: "100000",
};

const aevumStatus = {
  chainId: 44005,
  blockNumber: "5364265",
  gasPrice: "1000000000",
  explorer: "https://explorer-test.qday.info",
  contracts: { tUSD8: "0x1" },
  releases: [{ id: "1" }, { id: "2" }],
};

const attackLab = {
  scenarios: [
    { id: "s1", title: "t", attackVector: "v", expectedDefense: "d" },
    { id: "s2", title: "t2", attackVector: "v2", expectedDefense: "d2", tx: "0xabc" },
  ],
};

const audit = {
  chainValid: true,
  totalEntries: 76,
  latestHash: "abc123",
  entries: Array.from({ length: 20 }, (_, i) => ({
    id: 76 - i,
    createdAt: "2026-12-10T15:51:24.756Z",
    eventType: "evidence_verdict",
    summary: `entry ${i}`,
    prevHash: "p" + i,
    entryHash: "e" + i,
  })),
};

const jury = { status: "ok", accepting_reviews: true };

function fakeFetch(map: Record<string, unknown>) {
  return async (url: string) => {
    for (const [key, val] of Object.entries(map)) {
      if (url.includes(key)) return val;
    }
    throw new Error(`unexpected url ${url}`);
  };
}

describe("aggregateTelemetry", () => {
  it("aggregates all live upstreams into the deck shape", async () => {
    const tel = await aggregateTelemetry(
      fakeFetch({
        "concordium/status": concordiumStatus,
        "concordium/audit": audit,
        "aevum/status": aevumStatus,
        "attack-lab": attackLab,
        "jury": jury,
      }),
    );
    expect(tel.live).toEqual({ concordium: true, qday: true, jury: true });
    expect(tel.concordium.tokenId).toBe("1851");
    expect(tel.concordium.checksPassed).toBe(2);
    expect(tel.concordium.checksTotal).toBe(3);
    expect(tel.concordium.decision).toBe("ALLOW");
    expect(tel.qday.chainId).toBe(44005);
    expect(tel.qday.blockNumber).toBe("5364265");
    expect(tel.attackLab.scenarios).toHaveLength(2);
    expect(tel.audit.totalEntries).toBe(76);
    expect(tel.audit.entries).toHaveLength(14); // capped for the deck
    expect(tel.jury.status).toBe("ok");
  });

  it("degrades gracefully per-source when upstreams fail", async () => {
    const tel = await aggregateTelemetry(async (url) => {
      if (url.includes("jury")) return jury;
      throw new Error("timeout");
    });
    expect(tel.live.concordium).toBe(false);
    expect(tel.live.qday).toBe(false);
    expect(tel.live.jury).toBe(true);
    expect(tel.concordium.error).toBeTruthy();
    expect(tel.attackLab.scenarios).toEqual([]);
    expect(tel.audit.entries).toEqual([]);
    expect(tel.jury.status).toBe("ok");
  });
});
