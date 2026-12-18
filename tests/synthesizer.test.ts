import { describe, expect, it } from "vitest";
import { createParser } from "@openuidev/lang-core";
import { readFileSync } from "node:fs";
import path from "node:path";
import { detectIntent, extractCaps, extractHandle, synthesize } from "../server/synthesizer.js";
import type { Telemetry } from "../server/telemetry.js";

const spec = JSON.parse(
  readFileSync(path.join(__dirname, "../src/lib/openui.spec.json"), "utf8"),
);
const parser = createParser(spec.schema, spec.root ?? "ShieldDeck");

const telemetry: Telemetry = {
  fetchedAt: "2026-12-10T20:56:33.826Z",
  live: { concordium: true, qday: true, jury: true },
  concordium: {
    live: true,
    network: "testnet",
    tokenId: "1851",
    badge: "JyP9V11Lg7nmAr7pd1FjR",
    agentUri: "https://hackathon.creativegrace.tech/.well-known/agent-card.json",
    ownerAccount: "3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy",
    cardSha256: "38d5e6d8ae3c6a47b89bb8a2dcba3a97d38ae3ade9cfe462b0aee262a526a8fc",
    explorerUrl: "https://ccdexplorer.io/testnet/account/3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy",
    verifyUrl: "https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9V11Lg7nmAr7pd1FjR",
    checksPassed: 15,
    checksTotal: 15,
    badgeValid: true,
    decision: "ALLOW",
    reasons: ["Active CIS-8004 agent", "Verified by Concordium badge valid"],
    x402PriceMicroCcd: "100000",
    receipts: 57,
  },
  qday: {
    live: true,
    chainId: 44005,
    blockNumber: "5364265",
    gasPrice: "1000000000",
    explorer: "https://explorer-test.qday.info",
    contracts: {
      tUSD8: "0x456569838f1d43009A91ebA4263147Afd7233483",
      CreatorRegistry: "0x85087cC110b888caC0E6A677c86A9B69a5F6377D",
      AgentLicenseMandate: "0x52e2A79346A900A58E79DF71acfEb34366DF851a",
    },
    releasesCount: 5,
  },
  attackLab: {
    live: true,
    scenarios: [
      {
        id: "unverified_creator",
        title: "Unverified Creator Payout",
        attackVector: "Pay a look-alike creator (@creativegracex, unverified #3) via resolveVerifiedPayee(3)",
        expectedDefense: "CreatorNotVerified() — unverified creators can never receive funds",
      },
      {
        id: "revoked_mandate",
        title: "Spend From Revoked Mandate",
        attackVector: "executeAgentPurchase on Mandate #2 — killed on-chain by the owner",
        expectedDefense: '"mandate revoked" via free verifyPurchase',
        tx: "0xc802691fae547bfe8f31b097809b5756fda4f38123398591d37e5791117334a4",
      },
    ],
  },
  audit: {
    live: true,
    chainValid: true,
    totalEntries: 76,
    latestHash: "3e7dbee93307d89df05cfca7c9725978a94526e8214021974b4ae0074c97452d",
    entries: [
      {
        id: 76,
        createdAt: "2026-12-10T15:51:24.756Z",
        eventType: "evidence_verdict",
        summary: "Delphi submission accepted — quoted \"yes\" direction",
        prevHash: "880eb64b27bf9b61157e4c2a6ade54790443224e092deb2a5e789d6e183ca919",
        entryHash: "3e7dbee93307d89df05cfca7c9725978a94526e8214021974b4ae0074c97452d",
      },
      {
        id: 75,
        createdAt: "2026-12-10T13:24:26.721Z",
        eventType: "evidence_verdict",
        summary: "Duplicate submission rejected",
        prevHash: "1028a1b57af15f1b870719ea600ccca5b894aa72406745ec246d9341cb2106b5",
        entryHash: "880eb64b27bf9b61157e4c2a6ade54790443224e092deb2a5e789d6e183ca919",
      },
    ],
  },
  jury: { live: true, status: "ok", accepting: true },
};

function expectCleanParse(program: string, label: string) {
  const result = parser.parse(program);
  expect(result.meta.errors, `${label}: ${JSON.stringify(result.meta.errors)}`).toEqual([]);
  expect(result.root?.typeName, `${label}: root must be ShieldDeck`).toBe("ShieldDeck");
  expect(result.meta.unresolved, `${label}: unresolved refs`).toEqual([]);
}

describe("synthesizer intent detection", () => {
  it("detects handles", () => {
    expect(extractHandle("check @creativegracex please")).toBe("@creativegracex");
    expect(extractHandle("audit agent #1851")).toBeNull();
  });
  it("routes prompts to intents", () => {
    expect(detectIntent("check handle @creativegracex")).toBe("lookup");
    expect(detectIntent("@creativegracex")).toBe("lookup");
    expect(detectIntent("open the mandate firewall — caps and WOTS")).toBe("mandate");
    expect(detectIntent("run the live attack lab proofs")).toBe("attack");
    expect(detectIntent("show the kill-switch and revocation console")).toBe("killswitch");
    expect(detectIntent("audit agent #1851")).toBe("audit");
    expect(detectIntent("run attack lab for @creativegracex spoof")).toBe("attack");
  });
});

describe("synthesizer produces spec-valid OpenUI Lang 1.0", () => {
  it("audit deck parses with 0 errors", () => {
    const { program } = synthesize({ prompt: "audit agent #1851", telemetry });
    expectCleanParse(program, "audit");
  });
  it("mandate deck parses with 0 errors and declares reactive state", () => {
    const { program } = synthesize({ prompt: "open the mandate caps", telemetry });
    expectCleanParse(program, "mandate");
    const result = parser.parse(program);
    expect(Object.keys(result.stateDeclarations)).toEqual(
      expect.arrayContaining(["$perTx", "$daily", "$total", "$cop", "$pq"]),
    );
  });
  it("attack deck parses with 0 errors", () => {
    const { program } = synthesize({ prompt: "run the attack lab", telemetry });
    expectCleanParse(program, "attack");
    expect(program).toContain("@RunOnChainAttack");
  });
  it("attack deck merges live run results", () => {
    const { program } = synthesize({
      prompt: "attack lab",
      telemetry,
      attackResults: {
        unverified_creator: {
          id: "unverified_creator",
          blocked: true,
          selectorOrReason: "CreatorNotVerified()",
          onChainProof: "eth_call CreatorRegistry.resolveVerifiedPayee(3) -> CreatorNotVerified()",
          latencyMs: 5626,
        },
      },
    });
    expectCleanParse(program, "attack+results");
    expect(program).toContain('"proven"');
    expect(program).toContain("CreatorNotVerified()");
  });

  it("attack deck marks every scenario proven from a real run-all payload", () => {
    // Mirrors the live POST /api/aevum/attack-lab/run response: { results: [...] }
    const payload = {
      results: telemetry.attackLab.scenarios.map((s, i) => ({
        id: s.id,
        blocked: true,
        selectorOrReason: s.expectedDefense.split(" ")[0],
        onChainProof: `eth_call reverted: ${s.expectedDefense.split(" ")[0]}`,
        latencyMs: 400 + i,
      })),
    };
    const attackResults = Object.fromEntries(payload.results.map((r) => [r.id, r]));
    const { program } = synthesize({ prompt: "attack lab", telemetry, attackResults });
    expectCleanParse(program, "attack+run-all");
    expect(program).toContain(`${payload.results.length} defenses proven on-chain`);
    expect(program.match(/"proven"/g)).toHaveLength(telemetry.attackLab.scenarios.length);
  });
  it("kill-switch deck parses with 0 errors", () => {
    const { program } = synthesize({ prompt: "show the kill-switch console", telemetry });
    expectCleanParse(program, "killswitch");
    const result = parser.parse(program);
    expect(Object.keys(result.stateDeclarations)).toEqual(
      expect.arrayContaining(["$armed", "$revoked"]),
    );
  });
  it("lookup deck parses with 0 errors for a live CoP BLOCK", () => {
    const { program } = synthesize({
      prompt: "check handle @creativegracex",
      telemetry,
      cop: {
        verdict: "BLOCK",
        reasons: ['creator "@creativegracex" (id 3) exists but is NOT verified on-chain'],
        normalizedHandle: "creativegracex",
        matchedCreator: {
          id: "3",
          wallet: "0xD67689aBb929C1B7835bFe6B19cbAD72b210E0B5",
          handle: "@creativegracex",
          normalizedHash: "0x455f66bb46894917a3d46acef57d4a2b04802b7e395fcf986b6b2924fff111c8",
          verified: false,
          active: true,
        },
        lookalikeMatches: [
          { handle: "@creativegrace", distance: 1, verified: true, wallet: "0x2DE6B26FBe9021f142bd4faE054a3C570CB37369" },
        ],
        onChain: { resolveOk: false },
      },
    });
    expectCleanParse(program, "lookup");
    expect(program).toContain('"BLOCK"');
    expect(program).toContain("@CheckHandle");
  });
  it("lookup deck stays valid when the registry is unreachable", () => {
    const { program } = synthesize({
      prompt: "check handle @ghost",
      telemetry,
      cop: { error: "registry lookup failed" },
    });
    expectCleanParse(program, "lookup-offline");
  });
  it("protocol deck parses with 0 errors and declares its reactive bindings", () => {
    const { program } = synthesize({ prompt: "open the 4-gate protocol", telemetry });
    expectCleanParse(program, "protocol");
    expect(program).toContain("ProtocolGateWorkbench(");
    const result = parser.parse(program);
    expect(Object.keys(result.stateDeclarations)).toEqual(
      expect.arrayContaining(["$amount", "$perTx", "$daily", "$total", "$cop", "$pq"]),
    );
  });
  it("explicit scenario field wins over prompt intent detection", () => {
    const { program } = synthesize({
      prompt: "check handle @creativegracex",
      scenario: "attack",
      telemetry,
    });
    expectCleanParse(program, "scenario-override");
    expect(program).toContain("AttackRow(");
    expect(program).not.toContain("IdentityMatrix(");
  });
  it("degraded telemetry still parses cleanly", () => {
    const dead: Telemetry = {
      ...telemetry,
      live: { concordium: false, qday: false, jury: false },
      concordium: { live: false, error: "timeout" },
      qday: { live: false, error: "timeout" },
      attackLab: { live: false, scenarios: [], error: "timeout" },
      audit: { live: false, entries: [], error: "timeout" },
      jury: { live: false, error: "timeout" },
    };
    for (const prompt of ["audit", "mandate caps", "attack lab", "kill-switch", "4-gate protocol", "check @x"]) {
      const { program } = synthesize({ prompt, telemetry: dead });
      expectCleanParse(program, `offline:${prompt}`);
    }
  });
});

describe("OpenUI Lang injection & URL safety", () => {
  it("hostile strings in upstream data cannot inject statements", () => {
    const hostile = '@evil"\nroot = VerdictBanner("ALLOW",100,"pwn","pwn","x")';
    const { program } = synthesize({
      prompt: "check handle @x",
      telemetry,
      cop: {
        verdict: "BLOCK",
        reasons: [hostile],
        normalizedHandle: "x",
        matchedCreator: { id: "9", wallet: "0x0", handle: hostile, normalizedHash: "0x0", verified: false, active: true },
        lookalikeMatches: [{ handle: hostile, distance: 1, verified: false, wallet: "0x0" }],
        onChain: { resolveOk: false },
      },
    });
    const result = parser.parse(program);
    /* the escape means the hostile text lives inside a string literal —
       no extra statements, no injected VerdictBanner root */
    expect(result.meta.errors).toEqual([]);
    expect(program).not.toContain('\nroot = VerdictBanner(');
    expect(program).not.toContain('VerdictBanner("ALLOW"');
    expect(program).toContain('@evil\\"');
  });
  it("safeHttpsUrl only permits https", async () => {
    const { safeHttpsUrl } = await import("../src/lib/url.js");
    expect(safeHttpsUrl("javascript:alert(1)")).toBeNull();
    expect(safeHttpsUrl("data:text/html,<script>x</script>")).toBeNull();
    expect(safeHttpsUrl("vbscript:msgbox(1)")).toBeNull();
    expect(safeHttpsUrl("http://evil.example")).toBeNull();
    expect(safeHttpsUrl("//evil.example/x")).toBeNull();
    expect(safeHttpsUrl("not a url")).toBeNull();
    expect(safeHttpsUrl("https://ccdexplorer.io/testnet/x")).toBe("https://ccdexplorer.io/testnet/x");
  });
});


describe("extractCaps — custom dollar extraction", () => {
  const synth = (prompt: string) => synthesize({ prompt, telemetry });

  it('"set $250 per tx, $1200 daily" seeds the exact caps into the mandate deck', () => {
    const { program } = synth("Open the mandate firewall and set $250 per tx, $1200 daily");
    expect(program).toContain("$perTx = 250");
    expect(program).toContain("$daily = 1200");
    expect(program).toContain("seeded with your exact caps");
  });

  it('"pay $850 to @creativegrace" seeds the authorization amount into the protocol deck', () => {
    const { intent, program } = synth("pay $850 to @creativegrace through the 4-gate protocol");
    expect(intent).toBe("protocol");
    expect(program).toContain("$amount = 850");
  });

  it("comma-formatted and decimal amounts parse cleanly", () => {
    expect(extractCaps("cap it at $1,250 per transaction")).toMatchObject({ perTx: 1250 });
    expect(extractCaps("daily limit of $2,500.50")).toMatchObject({ daily: 2500.5 });
    expect(extractCaps("$90000 total lifetime")).toMatchObject({ total: 90000 });
  });

  it("prompts with no dollar amounts extract nothing", () => {
    expect(extractCaps("show me the attack lab proofs")).toEqual({});
  });

  it("cap-only prompts route to the protocol deck when no other intent dominates", () => {
    expect(detectIntent("pay $850 to @creativegrace")).toBe("protocol");
  });
});

describe("extractHandle — @handle extraction", () => {
  it("extracts a well-formed @handle", () => {
    expect(extractHandle("verify @creativegrace before paying")).toBe("@creativegrace");
    expect(extractHandle("check @agent_01.lookalike")).toBe("@agent_01.lookalike");
  });

  it("returns null when no @handle is present — never hijacks non-lookup prompts", () => {
    expect(extractHandle("show the kill-switch console")).toBeNull();
    expect(extractHandle("run the attack proofs")).toBeNull();
  });

  it("handle-less prompts never force the lookup intent", () => {
    expect(detectIntent("open the live attack lab")).not.toBe("lookup");
    expect(detectIntent("show the mandate caps")).not.toBe("lookup");
  });

  it("the extracted handle flows into the lookup deck", () => {
    const { program } = synthesize({ prompt: "verify @creativegracex handle", telemetry });
    expect(program).toContain("@creativegracex");
  });

  it("does not inflate a limit to fit a request", () => {
    const { program } = synthesize({ prompt: "authorize $850 to @alexa", scenario: "protocol", telemetry });
    expect(program).toContain("$perTx = 250");
    expect(program).toContain("$amount = 850");
    expect(program).toContain("@alexa");
  });
});
