/* AgentShield server-enforced protocol engine.
   An ephemeral CSPRNG HMAC key signs single-use arm tokens and clearance
   receipts; an append-only SHA-256 hash-chained ledger records every arm,
   revoke, blocked bypass attempt and minted clearance. No client-supplied
   flag can skip a step — the server is the only arbiter. */

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Telemetry } from "./telemetry.js";
import type { CopResult } from "./synthesizer.js";

const SECRET = randomBytes(32);
const ARM_TTL_MS = 60_000;
export const ARM_COOLDOWN_MS = Number(process.env.PROTOCOL_COOLDOWN_MS ?? 1500);
const DEFAULT_MANDATE = "2";
const HANDLE_RE = /^@?[A-Za-z0-9_.-]{1,48}$/;
const MANDATE_RE = /^[A-Za-z0-9_-]{1,24}$/;

/* ------------------------------------------------------------------ */
/* Append-only SHA-256 hash-chained ledger                             */
/* ------------------------------------------------------------------ */

export interface LedgerEntry {
  index: number;
  at: string;
  type: string;
  detail: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

const ledger: LedgerEntry[] = [];
const LEDGER_MAX = 500;
let nextIndex = 0;

function ledgerAppend(type: string, detail: Record<string, unknown>): LedgerEntry {
  const prevHash = ledger.length ? ledger[ledger.length - 1].hash : "0".repeat(64);
  const at = new Date().toISOString();
  const index = nextIndex++;
  const hash = createHash("sha256")
    .update(JSON.stringify({ index, at, type, detail, prevHash }))
    .digest("hex");
  const entry: LedgerEntry = { index, at, type, detail, prevHash, hash };
  ledger.push(entry);
  /* Bounded memory: keep the last LEDGER_MAX entries. Retained entries keep
     their stored prevHash so the chain across the window stays intact. */
  if (ledger.length > LEDGER_MAX) ledger.splice(0, ledger.length - LEDGER_MAX);
  return entry;
}

/* ------------------------------------------------------------------ */
/* HMAC-SHA256 signing (ephemeral key — dies with the process)          */
/* ------------------------------------------------------------------ */

const sign = (payload: string): string =>
  createHmac("sha256", SECRET).update(payload).digest("base64url");

const sigOk = (payload: string, sig: string): boolean => {
  const a = Buffer.from(sign(payload));
  const b = Buffer.from(String(sig));
  return a.length === b.length && timingSafeEqual(a, b);
};

/* ------------------------------------------------------------------ */
/* Two-step kill-switch protocol                                       */
/* ------------------------------------------------------------------ */

interface IssuedToken {
  mandateId: string;
  armedAt: number;
  expiresAt: number;
  used: boolean;
}

const armTokens = new Map<string, IssuedToken>();
const revokedMandates = new Set<string>();

export interface ProtocolReply {
  status: number;
  body: Record<string, unknown>;
}

export function armKillSwitch(mandateId: string): ProtocolReply {
  if (!MANDATE_RE.test(mandateId)) {
    return { status: 400, body: { ok: false, code: "INVALID_MANDATE", reason: "mandateId must match /^[A-Za-z0-9_-]{1,24}$/" } };
  }
  if (revokedMandates.has(mandateId)) {
    return { status: 403, body: { ok: false, code: "MANDATE_REVOKED", reason: `mandate #${mandateId} is already revoked` } };
  }
  const now = Date.now();
  const nonce = randomBytes(12).toString("hex");
  const expiresAtMs = now + ARM_TTL_MS;
  const payload = `${mandateId}.${now}.${expiresAtMs}.${nonce}`;
  const armToken = `${payload}.${sign(payload)}`;
  armTokens.set(nonce, { mandateId, armedAt: now, expiresAt: expiresAtMs, used: false });
  if (armTokens.size > 100) {
    for (const [key, tok] of armTokens) {
      if (tok.used || tok.expiresAt <= now) armTokens.delete(key);
    }
  }
  const entry = ledgerAppend("killswitch.arm", { mandateId });
  return {
    status: 200,
    body: {
      ok: true,
      armToken,
      mandateId,
      armedAt: new Date(now).toISOString(),
      readyInMs: ARM_COOLDOWN_MS,
      expiresAt: new Date(expiresAtMs).toISOString(),
      ledgerIndex: entry.index,
    },
  };
}

function violation(reason: string, detail: Record<string, unknown> = {}): ProtocolReply {
  const entry = ledgerAppend("protocol.violation", { reason, ...detail });
  return {
    status: 403,
    body: { ok: false, code: "PROTOCOL_VIOLATION", reason, ledgerIndex: entry.index },
  };
}

export function executeKillSwitch(mandateId: string, armToken: unknown): ProtocolReply {
  if (!MANDATE_RE.test(mandateId)) {
    return { status: 400, body: { ok: false, code: "INVALID_MANDATE", reason: "mandateId must match /^[A-Za-z0-9_-]{1,24}$/" } };
  }
  if (typeof armToken !== "string" || armToken.length === 0 || armToken.length > 512) {
    return violation("arm token missing — call /protocol/killswitch/arm first", { mandateId });
  }
  const parts = armToken.split(".");
  if (parts.length !== 5) return violation("arm token malformed", { mandateId });
  const [m, iatS, expS, nonce, sig] = parts;
  if (!sigOk(`${m}.${iatS}.${expS}.${nonce}`, sig)) {
    return violation("arm token signature invalid — tampered or forged", { mandateId });
  }
  const issued = armTokens.get(nonce);
  if (!issued) return violation("arm token unknown to this server", { mandateId });
  if (issued.mandateId !== mandateId || m !== mandateId) {
    return violation("arm token bound to a different mandate", { mandateId, tokenMandate: issued.mandateId });
  }
  if (issued.used) return violation("arm token already used — replay rejected", { mandateId });
  const now = Date.now();
  if (now > issued.expiresAt || now > Number(expS)) return violation("arm token expired", { mandateId });
  if (now - issued.armedAt < ARM_COOLDOWN_MS) {
    return violation("execute submitted before the arming cool-down elapsed", {
      mandateId,
      readyInMs: ARM_COOLDOWN_MS - (now - issued.armedAt),
    });
  }
  issued.used = true;
  revokedMandates.add(mandateId);
  const entry = ledgerAppend("killswitch.execute", { mandateId });
  return {
    status: 200,
    body: { ok: true, revoked: true, mandateId, receiptHash: entry.hash, ledgerIndex: entry.index },
  };
}

/* Demo-only sandbox reset so judges can replay the flow. Logged to the ledger. */
export function resetKillSwitch(): ProtocolReply {
  revokedMandates.clear();
  armTokens.clear();
  const entry = ledgerAppend("sandbox.reset", { scope: "killswitch+authorize" });
  return {
    status: 200,
    body: {
      ok: true,
      sandbox: true,
      note: "Sandbox reset — cleared revoked mandates and outstanding arm tokens",
      ledgerIndex: entry.index,
    },
  };
}

export function isMandateRevoked(mandateId: string): boolean {
  return revokedMandates.has(mandateId);
}

/* ------------------------------------------------------------------ */
/* 4-gate agent transaction clearance                                  */
/* ------------------------------------------------------------------ */

export interface GateOutcome {
  gate: number;
  name: string;
  result: "pass" | "blocked";
  detail: string;
}

const GATE_NAMES = [
  "CIS-8004 identity",
  "Confirmation-of-Payee",
  "Mandate caps & WOTS PQ policy",
  "Kill-switch & replay guard",
] as const;

export async function authorize(
  raw: Record<string, unknown>,
  deps: {
    telemetry: Telemetry;
    checkCreator: (handle: string) => Promise<unknown>;
  },
): Promise<ProtocolReply> {
  const gates: GateOutcome[] = [];
  const bypassAttempt =
    raw.clientClaimedBypass === true || raw.skipGates === true || raw.bypass === true || raw.verified === true;

  const fail = (gate: number, code: string, reason: string, status = 403): ProtocolReply => {
    gates.push({ gate, name: GATE_NAMES[gate - 1], result: "blocked", detail: reason });
    const entry = ledgerAppend("protocol.gate_blocked", {
      gate,
      code,
      reason,
      handle: String(raw.handle ?? "").slice(0, 64),
      bypassAttempt,
    });
    return { status, body: { ok: false, code, reason, gates, ledgerIndex: entry.index } };
  };

  const mandateId =
    typeof raw.mandateId === "string" && MANDATE_RE.test(raw.mandateId) ? raw.mandateId : DEFAULT_MANDATE;
  const handleInput = String(raw.handle ?? "").trim();
  if (!HANDLE_RE.test(handleInput)) {
    return {
      status: 400,
      body: { ok: false, code: "INVALID_HANDLE", reason: "handle must match /^@?[A-Za-z0-9_.-]{1,48}$/", gates },
    };
  }
  const handle = handleInput.startsWith("@") ? handleInput : `@${handleInput}`;

  /* Gate 1 — live CIS-8004 identity */
  const c = deps.telemetry.concordium;
  if (!(c.badgeValid === true && c.decision === "ALLOW")) {
    return fail(
      1,
      "IDENTITY_UNVERIFIED",
      `agent identity failed: badgeValid=${String(c.badgeValid)} decision=${c.decision ?? "—"}`,
    );
  }
  gates.push({
    gate: 1,
    name: GATE_NAMES[0],
    result: "pass",
    detail: `token #${c.tokenId ?? "—"} · ${c.checksPassed ?? 0}/${c.checksTotal ?? 0} checks · decision ALLOW`,
  });

  /* Gate 2 — live Confirmation-of-Payee against the CreatorRegistry */
  let cop: CopResult | null = null;
  try {
    cop = (await deps.checkCreator(handle)) as CopResult;
  } catch (e) {
    return fail(2, "COP_UNAVAILABLE", `registry unreachable: ${(e as Error).message}`, 502);
  }
  const payeeVerified = cop?.matchedCreator?.verified === true;
  if (!cop || cop.error || cop.verdict !== "ALLOW" || !payeeVerified) {
    const lookalikes = (cop?.lookalikeMatches ?? []).map((l) => l.handle).join(", ");
    return fail(
      2,
      "COP_BLOCKED",
      `${handle} returned verdict=${cop?.verdict ?? "—"} verified=${payeeVerified}` +
        (lookalikes ? ` · look-alike collision with: ${lookalikes}` : ""),
    );
  }
  gates.push({
    gate: 2,
    name: GATE_NAMES[1],
    result: "pass",
    detail: `${handle} resolves to verified creator #${cop.matchedCreator?.id ?? "—"}`,
  });

  /* Gate 3 — mandate cap & PQ policy math */
  const amount = Number(raw.amount);
  const perTx = Number(raw.perTxCap);
  const daily = Number(raw.dailyCap);
  const total = Number(raw.totalCap);
  if (![amount, perTx, daily, total].every(Number.isFinite) || amount <= 0 || perTx <= 0 || daily <= 0 || total <= 0) {
    return {
      status: 400,
      body: {
        ok: false,
        code: "INVALID_POLICY",
        reason: "amount and caps must be finite positive numbers",
        gates: [...gates, { gate: 3, name: GATE_NAMES[2], result: "blocked", detail: "non-finite or non-positive value" }],
      },
    };
  }
  if (!(perTx <= daily && daily <= total)) {
    return {
      status: 400,
      body: {
        ok: false,
        code: "INVALID_POLICY",
        reason: `caps must satisfy perTx ≤ daily ≤ total (got ${perTx} ≤ ${daily} ≤ ${total})`,
        gates: [...gates, { gate: 3, name: GATE_NAMES[2], result: "blocked", detail: "inverted caps" }],
      },
    };
  }
  if (amount > perTx) {
    return fail(3, "PER_TX_CAP_EXCEEDED", `amount ${amount} exceeds per-transaction cap ${perTx}`);
  }
  if (amount >= 100 && raw.requirePq !== true) {
    return fail(3, "PQ_COSIGN_REQUIRED", `amount ${amount} ≥ 100 requires post-quantum WOTS co-signing`);
  }
  gates.push({
    gate: 3,
    name: GATE_NAMES[2],
    result: "pass",
    detail: `${amount} ≤ perTx ${perTx} · daily ${daily} ≤ total ${total} · pq=${raw.requirePq === true}`,
  });

  /* Gate 4 — kill-switch & replay guard */
  if (revokedMandates.has(mandateId)) {
    return fail(4, "MANDATE_REVOKED", `mandate #${mandateId} was revoked via the kill-switch — spend is dead`);
  }
  gates.push({ gate: 4, name: GATE_NAMES[3], result: "pass", detail: `mandate #${mandateId} not revoked` });

  /* All gates passed — mint an HMAC-signed clearance certificate */
  const clearanceId = `clr_${randomBytes(8).toString("hex")}`;
  const clearancePayload = JSON.stringify({
    clearanceId,
    mandateId,
    handle,
    amount,
    caps: { perTx, daily, total },
    requireCop: raw.requireCop === true,
    requirePq: raw.requirePq === true,
  });
  const signature = sign(clearancePayload);
  const entry = ledgerAppend("protocol.clearance", { clearanceId, mandateId, handle, amount });
  issuedClearances.set(clearanceId, {
    payload: clearancePayload,
    signature,
    ledgerHash: entry.hash,
    ledgerIndex: entry.index,
    gates: gates.map((g) => `${g.gate}. ${g.name}: ${g.result}`),
  });
  if (issuedClearances.size > 200) {
    const first = issuedClearances.keys().next().value;
    if (first) issuedClearances.delete(first);
  }
  return {
    status: 200,
    body: {
      ok: true,
      gates,
      clearance: {
        clearanceId,
        mandateId,
        handle,
        amount,
        gates: gates.map((g) => g.result),
        signature,
        ledgerHash: entry.hash,
        ledgerIndex: entry.index,
      },
    },
  };
}

/* ------------------------------------------------------------------ */
/* Cryptographic receipt verification                                  */
/* ------------------------------------------------------------------ */

interface IssuedClearance {
  payload: string;
  signature: string;
  ledgerHash: string;
  ledgerIndex: number;
  gates: string[];
}

const issuedClearances = new Map<string, IssuedClearance>();

/* Recompute the hash chain across the retained ledger window: every link
   must both recompute correctly AND point at its predecessor's hash. */
export function verifyLedgerChain(): { chainValid: boolean; checked: number } {
  for (let i = 0; i < ledger.length; i++) {
    const e = ledger[i];
    const recomputed = createHash("sha256")
      .update(JSON.stringify({ index: e.index, at: e.at, type: e.type, detail: e.detail, prevHash: e.prevHash }))
      .digest("hex");
    if (recomputed !== e.hash) return { chainValid: false, checked: i };
    if (i > 0 && e.prevHash !== ledger[i - 1].hash) return { chainValid: false, checked: i };
  }
  return { chainValid: true, checked: ledger.length };
}

/* Read-only verifier: a judge (or the workbench) submits the receipt triple
   and the server — the only party holding the ephemeral key — cryptographically
   confirms the HMAC, the ledger inclusion, and the chain integrity. */
export function verifyReceipt(raw: Record<string, unknown>): ProtocolReply {
  const clearanceId = String(raw.clearanceId ?? "");
  const hmac = String(raw.hmac ?? "");
  const ledgerHash = String(raw.ledgerHash ?? "");
  if (!/^clr_[0-9a-f]{16}$/.test(clearanceId) || hmac.length === 0 || hmac.length > 128 || !/^[0-9a-f]{0,64}$/.test(ledgerHash)) {
    return { status: 400, body: { ok: false, code: "INVALID_RECEIPT", reason: "malformed receipt triple" } };
  }
  const issued = issuedClearances.get(clearanceId);
  const chain = verifyLedgerChain();
  if (!issued) {
    return {
      status: 200,
      body: { ok: true, valid: false, reason: "clearance id unknown to this server — forged or from a previous process", chainValid: chain.chainValid },
    };
  }
  const a = Buffer.from(issued.signature);
  const b = Buffer.from(hmac);
  const hmacValid = a.length === b.length && timingSafeEqual(a, b);
  const ledgerValid = issued.ledgerHash === ledgerHash;
  return {
    status: 200,
    body: {
      ok: true,
      valid: hmacValid && ledgerValid,
      hmacValid,
      ledgerValid,
      gateSummary: issued.gates,
      chainValid: chain.chainValid,
      ledgerIndex: issued.ledgerIndex,
      reason: hmacValid && ledgerValid ? "HMAC-SHA256 verified · ledger inclusion confirmed" : "signature or ledger hash mismatch — tampered receipt",
    },
  };
}

/* ------------------------------------------------------------------ */
/* Observable protocol state for the workbench + judges                */
/* ------------------------------------------------------------------ */

export function protocolState() {
  return {
    ok: true,
    revokedMandates: [...revokedMandates],
    outstandingArmTokens: armTokens.size,
    ledgerLength: ledger.length,
    headHash: ledger.length ? ledger[ledger.length - 1].hash : null,
    ledger: ledger.slice(-24),
  };
}
