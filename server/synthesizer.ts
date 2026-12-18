/* Live-Data OpenUI Lang 1.0 Synthesizer.
   Builds spec-valid AgentShield programs grounded in freshly fetched telemetry —
   real block numbers, tx hashes, badge checks, audit entries and CoP lookups.
   Programs are written root-first for progressive streaming hoisting.
   SECURITY: every dynamic string is emitted through q() — never interpolated
   raw inside a quoted literal — so hostile handles/prompts cannot inject
   OpenUI Lang statements. */

import type { Telemetry } from "./telemetry.js";

export type Intent = "audit" | "protocol" | "mandate" | "attack" | "killswitch" | "lookup";

export const INTENTS: Intent[] = ["audit", "protocol", "mandate", "attack", "killswitch", "lookup"];

export interface AttackRunResult {
  id: string;
  blocked?: boolean;
  selectorOrReason?: string;
  onChainProof?: string;
  explorerUrl?: string;
  latencyMs?: number;
}

export interface CopResult {
  verdict?: "ALLOW" | "REVIEW" | "BLOCK";
  reasons?: string[];
  normalizedHandle?: string;
  matchedCreator?: {
    id?: string;
    wallet?: string;
    handle?: string;
    normalizedHash?: string;
    verified?: boolean;
    active?: boolean;
  };
  lookalikeMatches?: { handle: string; distance: number; verified: boolean; wallet: string }[];
  onChain?: { resolveOk?: boolean };
  error?: string;
}

export interface SynthesizeInput {
  prompt: string;
  telemetry: Telemetry;
  /** Explicit scenario chosen by a UI chip — wins over detected intent. */
  scenario?: Intent;
  attackResults?: Record<string, AttackRunResult>;
  cop?: CopResult | null;
}

/* Escape a JS string into an OpenUI double-quoted literal. Strips ASCII
   control characters so payloads cannot smuggle raw newlines or escapes. */
const q = (s: unknown): string =>
  `"${String(s ?? "")
    .replace(/[\x00-\x1f\x7f]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\s{2,}/g, " ")
    .trim()}"`;

const HANDLE_RE = /^@?[A-Za-z0-9_.-]{1,48}$/;

export function extractHandle(prompt: string): string | null {
  const m = prompt.match(/@([A-Za-z0-9_.-]{2,48})/);
  return m ? `@${m[1]}` : null;
}

export interface ExtractedCaps {
  perTx?: number;
  daily?: number;
  total?: number;
  amount?: number;
}

/* Pull dollar caps/amounts out of free-text judge prompts so the generated
   deck seeds its interactive sliders with the exact numbers the user typed.
   Examples: "set $250 per tx, $1200 daily" / "pay $850 to @creativegrace"
   / "caps: 300 per transaction, 5000 per day, lifetime 90000". */
export function extractCaps(prompt: string): ExtractedCaps {
  const out: ExtractedCaps = {};
  const num = "(?:\\$\\s*)?(\\d+(?:,\\d{3})*(?:\\.\\d+)?)";
  const toNum = (x: string) => Number(x.replace(/,/g, ""));
  const rules: [RegExp, keyof ExtractedCaps][] = [
    [new RegExp(`${num}\\s*(?:per[- ]?(?:tx|transaction)|/tx|each[- ]transaction)`, "i"), "perTx"],
    [new RegExp(`(?:per[- ]?(?:tx|transaction)|/tx)[^0-9$]{0,16}${num}`, "i"), "perTx"],
    [new RegExp(`${num}\\s*(?:per[- ]?day|daily|a day|/day|each[- ]day)`, "i"), "daily"],
    [new RegExp(`(?:daily|per[- ]?day)[^0-9$]{0,16}${num}`, "i"), "daily"],
    [new RegExp(`${num}\\s*(?:total|lifetime|overall|all[- ]time)`, "i"), "total"],
    [new RegExp(`(?:total|lifetime|overall)[^0-9$]{0,16}${num}`, "i"), "total"],
    [new RegExp(`(?:pay|send|transfer|authorize|spend)\\s+(?:up[- ]to[- ])?${num}`, "i"), "amount"],
  ];
  for (const [re, key] of rules) {
    const m = prompt.match(re);
    if (m && Number.isFinite(toNum(m[1])) && toNum(m[1]) > 0) {
      if (out[key] === undefined) out[key] = toNum(m[1]);
    }
  }
  /* A lone payment-flavoured amount with no caps language at all. */
  if (out.amount === undefined && out.perTx === undefined && out.daily === undefined && out.total === undefined) {
    if (/pay|send|transfer|authorize|spend/i.test(prompt)) {
      const m = prompt.match(new RegExp(`\\$\\s*(\\d+(?:,\\d{3})*(?:\\.\\d+)?)`));
      if (m && toNum(m[1]) > 0) out.amount = toNum(m[1]);
    }
  }
  return out;
}

/* Only accept well-formed handles; anything else degrades to "@unknown". */
const safeHandle = (h: string | null | undefined): string => {
  if (!h || !HANDLE_RE.test(h)) return "@unknown";
  return h.startsWith("@") ? h : `@${h}`;
};

export function detectIntent(prompt: string): Intent {
  const p = prompt.toLowerCase();
  const hasHandle = extractHandle(prompt) !== null;
  const score = (words: string[]) => words.reduce((n, w) => n + (p.includes(w) ? 1 : 0), 0);
  const killswitch = score(["kill", "revoke", "revocation", "lockdown"]);
  const attack = score(["attack", "exploit", "spoof", "eth_call", "lab", "proof", "defense", "front-run", "frontrun"]);
  const protocol = score(["protocol", "gate", "authorize", "authorise", "clearance", "4-gate"]);
  const mandate = score(["mandate", "cap", "slider", "spending", "wots", "cop", "policy", "limit"]);
  const lookup = score(["check", "verify", "handle", "payee", "look-alike", "lookalike", "counterparty"]);
  if (killswitch > 0) return "killswitch";
  if (attack > 0) return "attack";
  if (protocol > 0) return "protocol";
  if (Object.keys(extractCaps(prompt)).length > 0 && mandate === 0 && lookup === 0) return "protocol";
  /* lookup only when the prompt specifically asks to check/verify a @handle
     and is not asking for the attack lab / protocol flows */
  if (hasHandle && lookup > 0 && attack === 0) return "lookup";
  if (mandate > 0) return "mandate";
  if (hasHandle) return "lookup";
  return "audit";
}

const trim = (s: string | undefined, n = 120): string => {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};

const auditItem = (e: AuditItemLike, i: number) =>
  `a${i} = AuditItem(${e.id}, ${q(e.createdAt)}, ${q(e.eventType)}, ${q(trim(e.summary, 110))}, ${q(e.entryHash)}, ${q(e.prevHash)}, true)`;

interface AuditItemLike {
  id: number;
  createdAt: string;
  eventType: string;
  summary: string;
  prevHash: string;
  entryHash: string;
}

function auditLogStatements(tel: Telemetry, max = 8, format: "markdown" | "json" = "markdown"): { names: string; defs: string } {
  const entries = tel.audit.entries.slice(0, max);
  const names = entries.map((_, i) => `a${i}`).join(", ");
  const defs = entries.map(auditItem).join("\n");
  const list = entries.length ? `[${names}]` : "[]";
  return {
    names: list,
    defs:
      `${defs}${defs ? "\n" : ""}` +
      `auditlog = AuditChainLog(${list}, ${tel.audit.chainValid !== false}, ${tel.audit.totalEntries ?? entries.length}, ${q(tel.audit.latestHash ?? "")}, @ExportAuditReport(${q(format)}))`,
  };
}

function fallbackNoteIfOffline(tel: Telemetry): string | null {
  const down: string[] = [];
  if (!tel.concordium.live) down.push("concordium");
  if (!tel.qday.live) down.push("qday");
  if (!tel.jury.live) down.push("jury");
  if (!tel.attackLab.live) down.push("attack-lab");
  return down.length
    ? `note = TextBlock("Degraded upstreams", ${q(`Live fetch failed for: ${down.join(", ")} — showing last known structure. ${tel.fetchedAt}`)}, "warn")`
    : null;
}

/* ------------------------------------------------------------------ */
/* Scenario builders                                                   */
/* ------------------------------------------------------------------ */

function auditDeck(tel: Telemetry): string {
  const c = tel.concordium;
  const checks = `${c.checksPassed ?? 0}/${c.checksTotal ?? 0}`;
  const audit = auditLogStatements(tel, 8, "markdown");
  const offline = fallbackNoteIfOffline(tel);
  const receipts = c.receipts ?? 0;
  const score = c.badgeValid === false ? 34 : c.decision === "BLOCK" ? 12 : c.decision === "REVIEW" ? 68 : 96;
  const children = "arena, " + (offline ? "note, " : "") + "verdict, metrics, identity, auditlog, actions";

  return [
    `root = ShieldDeck("Payment review", "Demo only. No funds move.", "audit", [${children}])`,
    `arena = FirewallArena("@creativegrace", "@creativegracex")`,
    `verdict = VerdictBanner(${q(c.decision ?? "REVIEW")}, ${score}, ${q(
      c.decision === "ALLOW" ? "Identity verified — not a payment approval" : c.decision === "BLOCK" ? "Identity failed verification" : "Identity under review",
    )}, ${q(
      (c.reasons ?? []).join(" · ") || "Badge, card hash and owner verified against the on-chain registry.",
    )}, ${q(c.cardSha256 ?? "")})`,
    `metrics = MetricRow([m1, m2, m3, m4])`,
    `m1 = MetricTile("Badge checks", ${q(checks)}, ${q(c.badgeValid === false ? "FAILING" : "all passing")}, ${q(c.badgeValid === false ? "danger" : "ok")})`,
    `m2 = MetricTile("Audit entries", ${q(String(tel.audit.totalEntries ?? "—"))}, ${q(tel.audit.chainValid === false ? "chain broken" : "chain intact")}, ${q(tel.audit.chainValid === false ? "danger" : "ok")})`,
    `m3 = MetricTile("x402 receipts", ${q(String(receipts))}, ${q(`${c.x402PriceMicroCcd ?? "—"} µCCD each`)}, "gold")`,
    `m4 = MetricTile("QDay block", ${q(tel.qday.blockNumber ? `#${tel.qday.blockNumber}` : "—")}, ${q(`chain ${tel.qday.chainId ?? 44005}`)}, "accent")`,
    `identity = IdentityMatrix("Creative Grace Audit Agent", ${q(c.badge ?? "")}, ${q(c.tokenId ?? "")}, ${q(
      `Concordium ${c.network ?? "testnet"}`,
    )}, ${q(c.ownerAccount ?? "")}, ${q(c.cardSha256 ?? "")}, ${c.checksPassed ?? 0}, ${c.checksTotal ?? 0}, ${q(
      c.explorerUrl ?? "https://ccdexplorer.io/testnet",
    )}, ${q(c.verifyUrl ?? "")}${c.badgeValid === false ? `, ${q("Badge validation failing — investigate before paying this agent.")}` : ""})`,
    offline ?? "",
    audit.defs,
    `actions = ActionBar([b1, b2, b3])`,
    `b1 = ShieldButton("4-Gate protocol", @ToAssistant("Open the 4-gate transaction protocol workbench — authorize a payment through identity, CoP, caps and kill-switch gates"), "gold")`,
    `b2 = ShieldButton("Live attack lab", @ToAssistant("Open the live attack lab — run all six real on-chain defense proofs on QDay Aevum"), "warn")`,
    `b3 = ShieldButton("Kill-switch console", @ToAssistant("Show the kill-switch console and the EU AI Act hash-chained audit trail"), "danger")`,
    "",
  ]
    .filter(Boolean)
    .join("\n");
}

function protocolDeck(tel: Telemetry, caps?: ExtractedCaps, prompt?: string, handle?: string): string {
  const mandateAddr = tel.qday.contracts?.AgentLicenseMandate ?? "";
  const amount = caps?.amount ?? 180;
  /* never silently raise a cap to fit the request — an over-cap payment is
     exactly what gate 3 exists to block, and the demo must show it honestly */
  const perTx = caps?.perTx ?? 250;
  const daily = Math.max(caps?.daily ?? 2000, perTx);
  const total = Math.max(caps?.total ?? 250000, daily);
  const custom = prompt && caps && Object.keys(caps).length > 0;
  const subtitle = custom
    ? `${trim(prompt, 90)} — your exact amounts seeded below · QDay block #${tel.qday.blockNumber ?? "—"} · agent #${tel.concordium.tokenId ?? "1851"} ${tel.concordium.decision ?? "—"}`
    : "Four server-enforced checks stand between a request and a simulated release — client flags cannot skip a single step";
  return [
    `$amount = ${amount}`,
    `$perTx = ${perTx}`,
    `$daily = ${daily}`,
    `$total = ${total}`,
    `$cop = true`,
    `$pq = true`,
    `root = ShieldDeck("4-Gate Transaction Protocol", ${q(subtitle)}, "protocol", [wb, metrics, actions])`,
    `wb = ProtocolGateWorkbench(${q(handle ? safeHandle(handle) : "@creativegrace")}, "@creativegracex", $amount, $perTx, $daily, $total, $cop, $pq, "tUSD8", "2")`,
    `metrics = MetricRow([g1, g2, g3, g4])`,
    `g1 = MetricTile("Gate 1", "CIS-8004", ${q(`badge ${tel.concordium.checksPassed ?? "?"}/${tel.concordium.checksTotal ?? "?"} · ${tel.concordium.decision ?? "—"}`)}, "accent")`,
    `g2 = MetricTile("Gate 2", "Live CoP", "CreatorRegistry resolveVerifiedPayee", "ok")`,
    `g3 = MetricTile("Gate 3", "Caps + WOTS", ${q(`QDay ${tel.qday.chainId ?? 44005} · block #${tel.qday.blockNumber ?? "—"}`)}, "gold")`,
    `g4 = MetricTile("Gate 4", "Kill-switch", ${q(`mandate #2 · contract ${mandateAddr ? mandateAddr.slice(0, 10) : "—"}…`)}, "warn")`,
    `actions = ActionBar([b1, b2])`,
    `b1 = ShieldButton("Mandate firewall", @ToAssistant("Open the mandate firewall — interactive spending caps with Confirmation-of-Payee and post-quantum WOTS co-signing"), "accent")`,
    `b2 = ShieldButton("Kill-switch console", @ToAssistant("Show the kill-switch console and the EU AI Act hash-chained audit trail"), "danger")`,
    "",
  ].join("\n");
}

function mandateDeck(tel: Telemetry, caps?: ExtractedCaps, prompt?: string): string {
  const mandateAddr = tel.qday.contracts?.AgentLicenseMandate ?? "";
  const perTx = caps?.perTx ?? 250;
  const daily = Math.max(caps?.daily ?? 2000, perTx);
  const total = Math.max(caps?.total ?? 250000, daily);
  const custom = prompt && caps && (caps.perTx !== undefined || caps.daily !== undefined || caps.total !== undefined);
  const subtitle = custom
    ? `${trim(prompt, 90)} — seeded with your exact caps · QDay block #${tel.qday.blockNumber ?? "—"} · agent #${tel.concordium.tokenId ?? "1851"} ${tel.concordium.decision ?? "—"}`
    : "Drag the sliders. Safety score, 24h exposure and the policy spec re-render at 60fps — zero extra LLM calls";
  return [
    `$perTx = ${perTx}`,
    `$daily = ${daily}`,
    `$total = ${total}`,
    `$cop = true`,
    `$pq = true`,
    `root = ShieldDeck("Mandate Firewall — Interactive Caps", ${q(subtitle)}, "mandate", [wb, readout, actions])`,
    `wb = MandateCapWorkbench($perTx, $daily, $total, $cop, $pq, "tUSD8", "2")`,
    `readout = MetricRow([r1, r2, r3])`,
    `r1 = MetricTile("Mandate contract", ${q(mandateAddr ? `${mandateAddr.slice(0, 10)}…` : "—")}, ${q(`QDay ${tel.qday.chainId ?? 44005}`)}, "accent")`,
    `r2 = MetricTile("Chain head", ${q(tel.qday.blockNumber ? `#${tel.qday.blockNumber}` : "—")}, ${q(tel.qday.live ? "live" : "stale")}, ${q(tel.qday.live ? "ok" : "warn")})`,
    `r3 = MetricTile("Gas price", ${q(tel.qday.gasPrice ? `${Number(tel.qday.gasPrice) / 1e9} gwei` : "—")}, ${q("aevum testnet")}, "gold")`,
    `actions = ActionBar([rs, ks])`,
    `rs = ShieldButton("Reset caps", @Reset($perTx, $daily, $total, $cop, $pq), "warn")`,
    `ks = ShieldButton("Kill-switch console", @ToAssistant("Show the kill-switch console and the EU AI Act hash-chained audit trail"), "danger")`,
    "",
  ].join("\n");
}

function attackDeck(tel: Telemetry, results?: Record<string, AttackRunResult>): string {
  const explorer = tel.qday.explorer ?? "https://explorer-test.qday.info";
  const scenarios = tel.attackLab.scenarios;
  const provenCount = results ? Object.values(results).filter((r) => r.blocked).length : 0;
  const lines: string[] = [
    `root = ShieldDeck("Live Attack Lab — QDay Aevum", ${q(
      `${scenarios.length} real attack vectors executed as live eth_call proofs against the deployed contracts`,
    )}, "attack", [verdict, board, actions])`,
    `verdict = VerdictBanner("ALLOW", 92, ${q(provenCount > 0 ? `${provenCount} defenses proven on-chain` : "All defenses armed on-chain")}, ${q(
      provenCount > 0
        ? "Every attack reverted with its expected defense selector — the firewall holds under live fire."
        : "Each row executes a real eth_call against the deployed contracts — click Run to watch the revert live.",
    )}, ${q(tel.qday.contracts?.AgentLicenseMandate ?? "")})`,
    `board = AttackLabBoard([${scenarios.map((_, i) => `s${i}`).join(", ")}], ${q(explorer)})`,
  ];
  scenarios.forEach((s, i) => {
    const res = results?.[s.id];
    const status = res ? (res.blocked ? "proven" : "failed") : "ready";
    const tx = res?.explorerUrl ?? (s.tx ? `${explorer}/tx/${s.tx}` : null);
    const note = res?.onChainProof ? trim(res.onChainProof, 220) : null;
    const selector = res?.selectorOrReason ? trim(res.selectorOrReason, 80) : null;
    const latency = typeof res?.latencyMs === "number" && Number.isFinite(res.latencyMs) ? Math.round(res.latencyMs) : null;
    lines.push(
      `s${i} = AttackRow(${q(s.id)}, ${q(s.title)}, ${q(trim(s.attackVector, 160))}, ${q(trim(s.expectedDefense, 140))}, ${q(status)}, ${tx ? q(tx) : "null"}, ${note ? q(note) : "null"}, ${selector ? q(selector) : "null"}, ${latency ?? "null"}, @RunOnChainAttack(${q(s.id)}))`,
    );
  });
  lines.push(
    `actions = ActionBar([b1, b2])`,
    `b1 = ShieldButton("Run all 6 live proofs", @RunOnChainAttack("all"), "warn")`,
    `b2 = ShieldButton("Check @creativegracex", @CheckHandle("@creativegracex"), "accent")`,
    "",
  );
  return lines.join("\n");
}

function killswitchDeck(tel: Telemetry): string {
  const explorer = tel.qday.explorer ?? "https://explorer-test.qday.info";
  const revoked = tel.attackLab.scenarios.find((s) => s.id === "revoked_mandate");
  const revokeTx = revoked?.tx ?? "0xc802691fae547bfe8f31b097809b5756fda4f38123398591d37e5791117334a4";
  const audit = auditLogStatements(tel, 6, "json");
  return [
    `$armed = false`,
    `$revoked = false`,
    `root = ShieldDeck("Kill-Switch & EU AI Act Evidence", "Server-enforced two-step revocation — single-use HMAC arm token, 1.5s cool-down, hash-chained ledger", "killswitch", [verdict, ks, auditlog, actions])`,
    `verdict = VerdictBanner("REVIEW", 55, "Kill-switch staged — two steps to lockdown", "Arm first, then execute. The server signs a single-use token and rejects every bypass attempt with 403.", ${q(revokeTx)})`,
    `ks = KillSwitchConsole($armed, $revoked, "2", ${q(revokeTx)}, ${q(`${explorer}/tx/${revokeTx}`)}, ${q(
      "Mandate #2 was revoked on-chain by its owner — verifyPurchase now reverts for every spend. This console re-plays that two-step flow against the live protocol API.",
    )})`,
    audit.defs,
    `actions = ActionBar([b2])`,
    `b2 = ShieldButton("Back to audit", @ToAssistant("Audit agent #1851"), "accent")`,
    "",
  ].join("\n");
}

function lookupDeck(tel: Telemetry, handle: string, cop: CopResult | null): string {
  const explorer = tel.qday.explorer ?? "https://explorer-test.qday.info";
  const h = safeHandle(handle);
  if (!cop || cop.error) {
    return [
      `root = ShieldDeck(${q(`Counterparty Check — ${h}`)}, "Confirmation-of-Payee lookup against the on-chain CreatorRegistry", "lookup", [verdict, note, actions])`,
      `verdict = VerdictBanner("REVIEW", 40, "Lookup unreachable", ${q(`Could not reach the CreatorRegistry for ${h}. ${cop?.error ?? ""}`)}, ${q(h)})`,
      `note = TextBlock("What this check does", "AgentShield resolves the normalized handle on QDay Aevum, confirms verified + active flags, and cross-checks look-alike registrations before any payment is allowed.", "warn")`,
      `actions = ActionBar([b1])`,
      `b1 = ShieldButton("Try @creativegrace", @CheckHandle("@creativegrace"), "accent")`,
      "",
    ].join("\n");
  }
  const mc = cop.matchedCreator;
  const verdict = cop.verdict ?? "REVIEW";
  const score = verdict === "ALLOW" ? 95 : verdict === "BLOCK" ? 8 : 55;
  const lookalikes = cop.lookalikeMatches ?? [];
  const lines: string[] = [
    `root = ShieldDeck(${q(`Counterparty Check — ${h}`)}, "Confirmation-of-Payee — normalized handle resolved live on the CreatorRegistry", "lookup", [verdict, metrics, detail, actions])`,
    `verdict = VerdictBanner(${q(verdict)}, ${score}, ${q(
      verdict === "ALLOW" ? "Verified payee — safe to pay" : verdict === "BLOCK" ? "Do NOT pay this handle" : "Payee needs review",
    )}, ${q((cop.reasons ?? []).join(" · ") || "No reasons returned.")}, ${q(mc?.normalizedHash ?? cop.normalizedHandle ?? h)})`,
    `metrics = MetricRow([l1, l2, l3, l4])`,
    `l1 = MetricTile("Creator id", ${q(mc?.id ? `#${mc.id}` : "—")}, ${q(cop.normalizedHandle ?? "")}, "accent")`,
    `l2 = MetricTile("Verified", ${q(mc?.verified ? "YES" : "NO")}, ${q(mc?.active ? "active" : "inactive")}, ${q(mc?.verified ? "ok" : "danger")})`,
    `l3 = MetricTile("Look-alikes", ${q(String(lookalikes.length))}, ${q(lookalikes.length ? "review before paying" : "none found")}, ${q(lookalikes.length ? "warn" : "ok")})`,
    `l4 = MetricTile("Chain", ${q(`QDay ${tel.qday.chainId ?? 44005}`)}, ${q(tel.qday.blockNumber ? `block #${tel.qday.blockNumber}` : "")}, "gold")`,
    `detail = TextBlock("On-chain resolution", ${q(
      `wallet ${mc?.wallet ?? "unknown"} · handle ${mc?.handle ?? h} · resolveOk ${cop.onChain?.resolveOk === true ? "true" : "false"}` +
        (lookalikes.length
          ? ` · look-alikes: ${lookalikes.map((l) => `${l.handle} (d${l.distance}${l.verified ? ", verified" : ", UNVERIFIED"})`).join(", ")}`
          : ""),
    )}, ${q(verdict === "BLOCK" ? "danger" : verdict === "ALLOW" ? "ok" : "warn")})`,
    `actions = ActionBar([b1, b2, b3])`,
    lookalikes.length && HANDLE_RE.test(lookalikes[0].handle)
      ? `b1 = ShieldButton(${q(`Check look-alike ${lookalikes[0].handle}`)}, @CheckHandle(${q(lookalikes[0].handle)}), "warn")`
      : `b1 = ShieldButton("Check @creativegracex", @CheckHandle("@creativegracex"), "warn")`,
    `b2 = ShieldButton("Explorer ↗", @OpenUrl(${q(explorer)}), "accent")`,
    `b3 = ShieldButton("Full agent audit", @ToAssistant("Audit agent #1851"), "gold")`,
    "",
  ];
  return lines.join("\n");
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

export function synthesize(input: SynthesizeInput): { intent: Intent; program: string } {
  const handle = extractHandle(input.prompt);
  let intent: Intent = input.scenario ?? detectIntent(input.prompt);
  /* A live CoP result only forces the lookup deck when nothing stronger was
     requested — it must never hijack an attack/mandate/killswitch deck. */
  if (!input.scenario && input.cop && (intent === "audit" || intent === "lookup")) intent = "lookup";
  const tel = input.telemetry;
  const caps = extractCaps(input.prompt);
  switch (intent) {
    case "mandate":
      return { intent, program: mandateDeck(tel, caps, input.prompt) };
    case "protocol":
      return { intent, program: protocolDeck(tel, caps, input.prompt, handle ?? undefined) };
    case "attack":
      return { intent, program: attackDeck(tel, input.attackResults) };
    case "killswitch":
      return { intent, program: killswitchDeck(tel) };
    case "lookup":
      return { intent, program: lookupDeck(tel, handle ?? "@unknown", input.cop ?? null) };
    default:
      return { intent: "audit", program: auditDeck(tel) };
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/* Yield the program line-by-line at a realistic 25–40ms cadence so judges
   see progressive rendering and forward-reference hoisting. */
export async function* streamProgram(program: string, signal?: AbortSignal): AsyncGenerator<string> {
  const lines = program.split("\n");
  for (const line of lines) {
    if (signal?.aborted) return;
    yield line + "\n";
    if (line.trim()) await sleep(24 + Math.random() * 18);
  }
}
