import {
  ACTION_STEPS,
  action,
  createLibrary,
  defineAction,
  defineComponent,
  reactive,
  useIsStreaming,
  useStateField,
  useTriggerAction,
  type ActionPlan,
} from "@openuidev/react-lang";
import { ArrowRight, UserRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { z } from "zod/v4";
import { safeHttpsUrl } from "./url";
import { playClearedChime, playClick, playGateTick, playArmAlert, playPadThump, playShieldDeflect } from "./audio";

const API = "/api/openui/agentshield";

const toneEnum = z.enum(["ok", "warn", "danger", "gold", "accent"]);
const shortHash = (h: string | undefined, head = 10, tail = 8) =>
  h && h.length > head + tail + 3 ? `${h.slice(0, head)}…${h.slice(-tail)}` : (h ?? "—");

const toneClass = (t?: string) => `tone-${t ?? "accent"}`;

function copyText(text: string) {
  try {
    void navigator.clipboard?.writeText(text);
  } catch {
    /* clipboard unavailable */
  }
}

/* ------------------------------------------------------------------ */
/* Custom actions — written as @Name(...) steps inside programs        */
/* ------------------------------------------------------------------ */

const RunOnChainAttack = defineAction({
  name: "RunOnChainAttack",
  description:
    "Execute one live attack-lab scenario on QDay Aevum and stream the real eth_call defense proof back into the deck.",
  params: z.object({
    scenarioId: z.string().describe("Attack scenario id, e.g. handle_spoof"),
  }),
});

const CheckHandle = defineAction({
  name: "CheckHandle",
  description:
    "Run a live Confirmation-of-Payee lookup for a creator handle like @creativegracex against the on-chain CreatorRegistry.",
  params: z.object({
    handle: z.string().describe("Creator handle to verify, with or without @"),
  }),
});

const CopyMandateSpec = defineAction({
  name: "CopyMandateSpec",
  description: "Copy the rendered mandate policy spec JSON to the clipboard.",
  params: z.object({
    specJson: z.string().describe("Serialized mandate spec JSON"),
  }),
});

const ExportAuditReport = defineAction({
  name: "ExportAuditReport",
  description: "Download the EU AI Act hash-chained audit trail as a markdown or json report.",
  params: z.object({
    format: z.enum(["markdown", "json"]).describe("Report format"),
  }),
});

/* ------------------------------------------------------------------ */
/* Components                                                          */
/* ------------------------------------------------------------------ */

const MetricTile = defineComponent({
  name: "MetricTile",
  description: "One compact telemetry tile with a tabular-numeral value and optional delta.",
  props: z.object({
    label: z.string().describe("Short uppercase-ish label"),
    value: z.string().describe("Primary value, mono tabular"),
    delta: z.string().optional().describe("Optional delta or sub-note"),
    tone: toneEnum.optional().describe("Accent tone for the value"),
  }),
  component: ({ props, bindSource }) => (
    <div className="as-metric" {...bindSource?.()}>
      <div className="as-metric-label" {...bindSource?.("label")}>{props.label}</div>
      <div className={`as-metric-value ${toneClass(props.tone)}`} {...bindSource?.("value")}>
        {props.value}
      </div>
      {props.delta ? <div className="as-metric-delta">{props.delta}</div> : null}
    </div>
  ),
});

const MetricRow = defineComponent({
  name: "MetricRow",
  description: "Horizontal strip of MetricTile children — the telemetry band of the deck.",
  props: z.object({
    children: z.array(MetricTile.ref).describe("MetricTile entries"),
  }),
  component: ({ props, renderNode, bindSource }) => (
    <div className="as-metric-row" {...bindSource?.()}>
      {props.children.map((c, i) => (
        <span key={i} className="as-metric-cell">{renderNode(c)}</span>
      ))}
    </div>
  ),
});

const VerdictBanner = defineComponent({
  name: "VerdictBanner",
  description:
    "High-contrast verdict bar with an animated safety-score gauge. Use once near the top of a deck.",
  props: z.object({
    decision: z.enum(["ALLOW", "REVIEW", "BLOCK"]).describe("Firewall decision"),
    score: z.number().min(0).max(100).describe("Safety score 0-100"),
    headline: z.string().describe("One-line verdict headline"),
    summary: z.string().describe("Short supporting summary"),
    proofTag: z.string().describe("Mono proof tag, e.g. tx hash or badge id"),
  }),
  component: ({ props, bindSource }) => {
    const score = Math.max(0, Math.min(100, props.score));
    const tone = props.decision === "ALLOW" ? "ok" : props.decision === "REVIEW" ? "warn" : "danger";
    const r = 26;
    const c = 2 * Math.PI * r;
    return (
      <section className={`as-verdict tone-${tone}`} {...bindSource?.()}>
        <div className="as-verdict-gauge" role="img" aria-label={`Safety score ${score} of 100`}>
          <svg viewBox="0 0 64 64">
            <circle className="as-gauge-track" cx="32" cy="32" r={r} />
            <circle
              className="as-gauge-fill"
              cx="32"
              cy="32"
              r={r}
              strokeDasharray={c}
              strokeDashoffset={c * (1 - score / 100)}
            />
          </svg>
          <span className="as-gauge-num">{score}</span>
        </div>
        <div className="as-verdict-body">
          <div className="as-verdict-top">
            <span className={`as-decision as-decision-${tone}`}>{props.decision}</span>
            <span className="as-verdict-headline">{props.headline}</span>
          </div>
          <p className="as-verdict-summary">{props.summary}</p>
        </div>
        <div className="as-verdict-proof mono" title={props.proofTag}>
          {shortHash(props.proofTag, 14, 10)}
        </div>
      </section>
    );
  },
});

const IdentityMatrix = defineComponent({
  name: "IdentityMatrix",
  description:
    "Cryptographic agent-identity verification card: CIS-8004 badge, owner account, card SHA-256 and check tally with explorer + verify links.",
  props: z.object({
    agentName: z.string().describe("Display name of the agent"),
    badgeId: z.string().describe("On-chain badge / token address"),
    tokenId: z.string().describe("Registry token id"),
    chainLabel: z.string().describe("Human chain label, e.g. Concordium testnet"),
    ownerAccount: z.string().describe("Owner account address"),
    cardSha256: z.string().describe("SHA-256 of the anchored agent card"),
    checksPassed: z.number().int().describe("Verification checks passed"),
    checksTotal: z.number().int().describe("Total verification checks"),
    explorerUrl: z.string().describe("Block explorer URL for the owner/agent"),
    verifyUrl: z.string().describe("Registry badge verification URL"),
    warningNote: z.string().optional().describe("Optional warning shown under the checks"),
  }),
  component: ({ props, bindSource }) => {
    const pct = props.checksTotal > 0 ? (props.checksPassed / props.checksTotal) * 100 : 0;
    const allPass = props.checksPassed >= props.checksTotal && props.checksTotal > 0;
    const [copied, setCopied] = useState<string | null>(null);
    const copyWithFeedback = (key: string, text: string) => {
      copyText(text);
      setCopied(key);
      window.setTimeout(() => setCopied((c) => (c === key ? null : c)), 1600);
    };
    const explorerUrl = safeHttpsUrl(props.explorerUrl);
    const verifyUrl = safeHttpsUrl(props.verifyUrl);
    const pills = [
      { label: `CIS-8004 ${allPass ? "active" : "review"}`, ok: allPass },
      { label: "Card SHA-256 anchored", ok: Boolean(props.cardSha256) },
      { label: `Checks ${props.checksPassed}/${props.checksTotal}`, ok: allPass },
      { label: "Owner match", ok: Boolean(props.ownerAccount) },
    ];
    return (
      <section className="as-card as-identity" {...bindSource?.()}>
        <header className="as-card-head">
          <div>
            <div className="as-card-eyebrow">Identity · CIS-8004</div>
            <h3 className="as-card-title">{props.agentName}</h3>
          </div>
          <span className={`as-badge ${allPass ? "as-badge-ok" : "as-badge-warn"}`}>
            {props.checksPassed}/{props.checksTotal} checks
          </span>
        </header>
        <div className="as-check-bar" aria-hidden="true">
          <div className={`as-check-fill ${allPass ? "ok" : "warn"}`} style={{ width: `${pct}%` }} />
        </div>
        <div className="as-check-pills">
          {pills.map((p) => (
            <span key={p.label} className={`as-check-pill ${p.ok ? "ok" : "warn"}`}>
              {p.ok ? "✓" : "!"} {p.label}
            </span>
          ))}
        </div>
        <dl className="as-kv">
          <div className="as-kv-row">
            <dt>Token</dt>
            <dd className="mono">#{props.tokenId}</dd>
          </div>
          <div className="as-kv-row">
            <dt>Badge</dt>
            <dd className="mono" title={props.badgeId}>{shortHash(props.badgeId, 12, 8)}</dd>
          </div>
          <div className="as-kv-row">
            <dt>Chain</dt>
            <dd>{props.chainLabel}</dd>
          </div>
          <div className="as-kv-row">
            <dt>Owner</dt>
            <dd
              className="mono as-copy"
              title={`${props.ownerAccount} — click to copy`}
              onClick={() => copyWithFeedback("owner", props.ownerAccount)}
            >
              {copied === "owner" ? "Copied!" : shortHash(props.ownerAccount, 12, 8)}
            </dd>
          </div>
          <div className="as-kv-row">
            <dt>Card SHA-256</dt>
            <dd
              className="mono as-copy"
              title={`${props.cardSha256} — click to copy`}
              onClick={() => copyWithFeedback("card", props.cardSha256)}
            >
              {copied === "card" ? "Copied!" : shortHash(props.cardSha256, 12, 10)}
            </dd>
          </div>
        </dl>
        {props.warningNote ? <p className="as-note warn">{props.warningNote}</p> : null}
        <div className="as-card-actions">
          {explorerUrl ? (
            <a className="as-link-btn" href={explorerUrl} target="_blank" rel="noopener noreferrer">
              Explorer ↗
            </a>
          ) : null}
          {verifyUrl ? (
            <a className="as-link-btn" href={verifyUrl} target="_blank" rel="noopener noreferrer">
              Verify badge ↗
            </a>
          ) : null}
        </div>
      </section>
    );
  },
});

const MandateCapWorkbench = defineComponent({
  name: "MandateCapWorkbench",
  description:
    "Interactive mandate firewall: reactive $-bound spending caps and CoP/PQ toggles. The model binds $perTx, $daily, $total, $cop, $pq and declares them first.",
  props: z.object({
    perTxCap: reactive(z.number().describe("Bind $perTx — per-transaction cap in currency units")),
    dailyCap: reactive(z.number().describe("Bind $daily — rolling 24h cap")),
    totalCap: reactive(z.number().describe("Bind $total — lifetime mandate cap")),
    requireCop: reactive(z.boolean().describe("Bind $cop — Confirmation-of-Payee required")),
    requirePq: reactive(z.boolean().describe("Bind $pq — post-quantum WOTS co-sign required")),
    currency: z.string().describe("Currency symbol, e.g. tUSD8 or CCD"),
    mandateId: z.string().describe("On-chain mandate id"),
  }),
  component: ({ props, bindSource }) => {
    const streaming = useIsStreaming();
    const triggerAction = useTriggerAction();
    const perTx = useStateField("perTxCap", props.perTxCap);
    const daily = useStateField("dailyCap", props.dailyCap);
    const total = useStateField("totalCap", props.totalCap);
    const cop = useStateField("requireCop", props.requireCop);
    const pq = useStateField("requirePq", props.requirePq);

    const perTxV = Number(perTx.value ?? 0);
    const dailyV = Number(daily.value ?? 0);
    const totalV = Number(total.value ?? 0);
    const copV = Boolean(cop.value);
    const pqV = Boolean(pq.value);

    const capRatio = totalV > 0 ? Math.min(1, dailyV / totalV) : 0;
    const txRatio = dailyV > 0 ? Math.min(1, perTxV / dailyV) : 0;
    const score = Math.round(
      Math.max(0, Math.min(100, 34 + (copV ? 22 : 0) + (pqV ? 24 : 0) + (1 - capRatio) * 12 + (1 - txRatio) * 8)),
    );
    const exposure = Math.min(dailyV, totalV);
    const grade = score >= 85 ? "A+" : score >= 70 ? "A" : score >= 55 ? "B" : score >= 40 ? "C" : "D";
    const scoreTone = score >= 70 ? "ok" : score >= 45 ? "warn" : "danger";

    const spec = {
      mandateId: props.mandateId,
      currency: props.currency,
      caps: { perTx: perTxV, daily: dailyV, total: totalV },
      requireConfirmationOfPayee: copV,
      requireWotsPqCoSign: pqV,
      safetyScore: score,
      policyGrade: grade,
      max24hExposure: exposure,
    };
    const specJson = JSON.stringify(spec, null, 2);
    const solidity = `mandateCaps[${props.mandateId}] = Caps({\n  perTx: ${perTxV},\n  daily: ${dailyV},\n  total: ${totalV},\n  coPayee: ${copV},\n  wotsPq: ${pqV}\n});`;

    const [tab, setTab] = useState<"json" | "solidity">("json");
    const decision = score >= 75 ? "ALLOW" : score >= 45 ? "REVIEW" : "BLOCK";
    const r = 30;
    const circ = 2 * Math.PI * r;

    return (
      <section className="as-card as-mandate" {...bindSource?.()}>
        <header className="as-card-head">
          <div>
            <div className="as-card-eyebrow">Mandate Firewall · live policy</div>
            <h3 className="as-card-title">Cap Workbench — Mandate #{props.mandateId}</h3>
          </div>
          <span className={`as-decision as-decision-${scoreTone === "ok" ? "ok" : scoreTone === "warn" ? "warn" : "danger"}`}>
            {decision}
          </span>
        </header>

        <div className="as-mandate-cols">
          <div className="as-mandate-left">
            <div className="as-sliders">
              <label className="as-slider">
                <span className="as-slider-head">
                  <span>Per-transaction cap</span>
                  <b className="mono">{perTxV.toLocaleString()} {props.currency}</b>
                </span>
                <input type="range" min={0} max={Math.max(dailyV, 1)} step={1} value={perTxV}
                  disabled={streaming}
                  onChange={(e) => perTx.setValue(Number(e.target.value))} />
              </label>
              <label className="as-slider">
                <span className="as-slider-head">
                  <span>Daily cap (24h)</span>
                  <b className="mono">{dailyV.toLocaleString()} {props.currency}</b>
                </span>
                <input type="range" min={0} max={Math.max(totalV, 1)} step={5} value={dailyV}
                  disabled={streaming}
                  onChange={(e) => {
                    const next = Number(e.target.value);
                    daily.setValue(next);
                    if (perTxV > next) perTx.setValue(next);
                  }} />
              </label>
              <label className="as-slider">
                <span className="as-slider-head">
                  <span>Lifetime cap</span>
                  <b className="mono">{totalV.toLocaleString()} {props.currency}</b>
                </span>
                <input type="range" min={0} max={2000000} step={1000} value={totalV}
                  disabled={streaming}
                  onChange={(e) => {
                    const next = Number(e.target.value);
                    total.setValue(next);
                    if (dailyV > next) daily.setValue(next);
                    if (perTxV > next) perTx.setValue(next);
                  }} />
              </label>
            </div>

            <div className="as-toggles">
              <button
                className={`as-toggle ${copV ? "on" : ""}`}
                disabled={streaming}
                onClick={() => cop.setValue(!copV)}
              >
                <span className="as-toggle-dot" />
                Confirmation-of-Payee
              </button>
              <button
                className={`as-toggle ${pqV ? "on" : ""}`}
                disabled={streaming}
                onClick={() => pq.setValue(!pqV)}
              >
                <span className="as-toggle-dot" />
                PQ WOTS co-sign
              </button>
            </div>

            <div className="as-exposure">
              <div className="as-exposure-head">
                <span>Max 24h exposure</span>
                <b className="mono">{exposure.toLocaleString()} {props.currency}</b>
              </div>
              <div className="as-exposure-bar" aria-hidden="true">
                <div className="as-exposure-fill" style={{ width: `${Math.min(100, (dailyV / Math.max(totalV, 1)) * 100)}%` }} />
              </div>
            </div>
          </div>

          <div className="as-mandate-right">
            <div className={`as-ring tone-${scoreTone}`}>
              <svg viewBox="0 0 80 80">
                <circle className="as-gauge-track" cx="40" cy="40" r={r} />
                <circle
                  className="as-gauge-fill"
                  cx="40"
                  cy="40"
                  r={r}
                  strokeDasharray={circ}
                  strokeDashoffset={circ * (1 - score / 100)}
                />
              </svg>
              <div className="as-ring-num">
                <span className="as-ring-score">{score}</span>
                <span className="as-ring-grade">grade {grade}</span>
              </div>
            </div>
            <div className="as-mandate-tabs">
              <button className={`as-tab ${tab === "json" ? "on" : ""}`} onClick={() => setTab("json")}>Policy JSON</button>
              <button className={`as-tab ${tab === "solidity" ? "on" : ""}`} onClick={() => setTab("solidity")}>Solidity</button>
            </div>
            <pre className="as-code as-mandate-code"><code>{tab === "json" ? specJson : solidity}</code></pre>
            <button
              className="as-btn as-btn-accent"
              disabled={streaming}
              onClick={() =>
                void triggerAction("Copy mandate spec", undefined, {
                  steps: [{ type: "custom_action", name: "CopyMandateSpec", params: { specJson } }],
                } as ActionPlan)
              }
            >
              Copy mandate spec
            </button>
          </div>
        </div>
      </section>
    );
  },
});

const AttackRow = defineComponent({
  name: "AttackRow",
  description:
    "One live on-chain attack scenario. onRun is the @RunOnChainAttack step for this scenario id.",
  props: z.object({
    id: z.string().describe("Scenario id"),
    title: z.string().describe("Short scenario title"),
    vector: z.string().describe("Attack vector description"),
    expectedDefense: z.string().describe("Expected revert / defense"),
    status: z.enum(["ready", "running", "proven", "failed"]).describe("Live status"),
    txHash: z.string().optional().describe("Reference tx hash, if any"),
    resultNote: z.string().optional().describe("Live eth_call result once run"),
    selector: z.string().optional().describe("Live revert selector returned by eth_call"),
    latencyMs: z.number().optional().describe("RPC latency of the live eth_call in ms"),
    onRun: action().optional().describe("@RunOnChainAttack(id) step"),
  }),
  component: ({ props, bindSource }) => {
    const streaming = useIsStreaming();
    const triggerAction = useTriggerAction();
    const run = () =>
      void triggerAction(
        `Run ${props.title}`,
        undefined,
        (props.onRun as ActionPlan | undefined) ?? ({
          steps: [{ type: "custom_action", name: "RunOnChainAttack", params: { scenarioId: props.id } }],
        } as ActionPlan),
      );
    return (
      <div className={`as-attack status-${props.status}`} {...bindSource?.()}>
        <div className="as-attack-main">
          <div className="as-attack-head">
            <span className={`as-status-dot st-${props.status}`} />
            <span className="as-attack-title">{props.title}</span>
            <span className="as-attack-id mono">{props.id}</span>
          </div>
          <div className="as-attack-vector mono">{props.vector}</div>
          <div className="as-attack-defense">
            <span className="as-defense-label">expected</span> {props.expectedDefense}
          </div>
          <div className="as-attack-chips">
            {props.selector ? (
              <span className="as-selector-chip mono" title={`live revert selector: ${props.selector}`}>
                ⛔ {props.selector}
              </span>
            ) : null}
            {typeof props.latencyMs === "number" ? (
              <span className="as-latency-chip mono">{props.latencyMs} ms</span>
            ) : null}
          </div>
          {props.resultNote ? <div className="as-attack-result mono">{props.resultNote}</div> : null}
          {props.txHash ? (
            <div className="as-attack-tx mono" title={props.txHash}>tx {shortHash(props.txHash, 12, 8)}</div>
          ) : null}
        </div>
        <button className="as-btn as-btn-ghost" disabled={streaming || props.status === "running"} onClick={run}>
          {props.status === "running" ? "Running…" : "Run live eth_call"}
        </button>
      </div>
    );
  },
});

const AttackLabBoard = defineComponent({
  name: "AttackLabBoard",
  description: "Board of AttackRow scenarios executed live against QDay Aevum contracts.",
  props: z.object({
    children: z.array(AttackRow.ref).describe("AttackRow scenarios"),
    explorerBase: z.string().optional().describe("Block explorer base URL"),
  }),
  component: ({ props, renderNode, bindSource }) => {
    const rows = props.children;
    const proven = rows.filter((r) => r.props?.status === "proven").length;
    return (
      <section className="as-card as-attacklab" {...bindSource?.()}>
        <header className="as-card-head">
          <div>
            <div className="as-card-eyebrow">Live Attack Lab · QDay Aevum</div>
            <h3 className="as-card-title">On-chain defense proofs</h3>
          </div>
          <span className="as-badge as-badge-accent">{proven}/{rows.length} proven</span>
        </header>
        <div className="as-attack-list">
          {rows.map((r, i) => (
            <span key={i} className="as-attack-cell">{renderNode(r)}</span>
          ))}
        </div>
      </section>
    );
  },
});

const KillSwitchConsole = defineComponent({
  name: "KillSwitchConsole",
  description:
    "Two-step emergency mandate revocation console. Bind $armed and $revoked; arming then executing flips the deck into lockdown with the real on-chain proof.",
  props: z.object({
    armed: reactive(z.boolean().describe("Bind $armed — step one of the kill-switch")),
    revoked: reactive(z.boolean().describe("Bind $revoked — step two, terminal state")),
    mandateId: z.string().describe("Mandate id to revoke"),
    revokeTxHash: z.string().optional().describe("Real on-chain revocation tx hash"),
    explorerUrl: z.string().optional().describe("Explorer link for the revocation tx"),
    statusNote: z.string().optional().describe("Extra status line"),
  }),
  component: ({ props, bindSource }) => {
    const streaming = useIsStreaming();
    const armed = useStateField("armed", props.armed);
    const revoked = useStateField("revoked", props.revoked);
    const armedV = Boolean(armed.value);
    const revokedV = Boolean(revoked.value);

    const [armToken, setArmToken] = useState<string | null>(null);
    const [readyAt, setReadyAt] = useState(0);
    const [now, setNow] = useState(() => Date.now());
    const [busy, setBusy] = useState<null | "arm" | "execute" | "bypass" | "reset">(null);
    const [serverMsg, setServerMsg] = useState<{ tone: "ok" | "danger" | "warn"; text: string } | null>(null);
    const [receipt, setReceipt] = useState<string | null>(null);

    useEffect(() => {
      if (!armedV || revokedV || now >= readyAt) return;
      const t = window.setInterval(() => setNow(Date.now()), 100);
      return () => window.clearInterval(t);
    }, [armedV, revokedV, now, readyAt]);

    const post = async (path: string, body: Record<string, unknown>) => {
      const r = await fetch(`${API}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      return { status: r.status, body: (await r.json()) as Record<string, unknown> };
    };

    const arm = async () => {
      setBusy("arm");
      setServerMsg(null);
      try {
        const { status, body } = await post("/protocol/killswitch/arm", { mandateId: props.mandateId });
        if (status === 200 && typeof body.armToken === "string") {
          setArmToken(body.armToken);
          const ms = Number(body.readyInMs ?? 1500);
          setReadyAt(Date.now() + ms);
          setNow(Date.now());
          armed.setValue(true);
          setServerMsg({ tone: "warn", text: `Server signed single-use arm token · ready in ${(ms / 1000).toFixed(1)}s · expires ${String(body.expiresAt ?? "").slice(11, 19)}Z` });
        } else {
          setServerMsg({ tone: "danger", text: `${status} ${String(body.code ?? "")} — ${String(body.reason ?? "arm failed")}` });
        }
      } catch (e) {
        setServerMsg({ tone: "danger", text: (e as Error).message });
      }
      setBusy(null);
    };

    const execute = async () => {
      setBusy("execute");
      setServerMsg(null);
      try {
        const { status, body } = await post("/protocol/killswitch/execute", { mandateId: props.mandateId, armToken });
        if (status === 200 && body.revoked === true) {
          revoked.setValue(true);
          setReceipt(String(body.receiptHash ?? ""));
          setServerMsg({ tone: "ok", text: `Server burned the single-use token · ledger #${String(body.ledgerIndex ?? "?")}` });
        } else {
          setServerMsg({ tone: "danger", text: `${status} ${String(body.code ?? "")} — ${String(body.reason ?? "rejected")}` });
        }
      } catch (e) {
        setServerMsg({ tone: "danger", text: (e as Error).message });
      }
      setBusy(null);
    };

    const bypass = async () => {
      setBusy("bypass");
      setServerMsg(null);
      try {
        const { status, body } = await post("/protocol/killswitch/execute", {
          mandateId: props.mandateId,
          armToken: "forged.no-arm.0.bypass",
          skipGates: true,
        });
        setServerMsg({ tone: status === 403 ? "warn" : "danger", text: `${status} ${String(body.code ?? "")} — ${String(body.reason ?? "")}` });
      } catch (e) {
        setServerMsg({ tone: "danger", text: (e as Error).message });
      }
      setBusy(null);
    };

    const reset = async () => {
      setBusy("reset");
      try {
        await post("/protocol/killswitch/reset", {});
      } catch {
        /* sandbox reset is best-effort */
      }
      setArmToken(null);
      setReceipt(null);
      setServerMsg({ tone: "ok", text: "Sandbox reset — revoked state and arm tokens cleared on the server" });
      armed.setValue(false);
      revoked.setValue(false);
      setBusy(null);
    };

    const msLeft = Math.max(0, readyAt - now);
    const ready = armedV && armToken !== null && msLeft === 0;
    const explorerUrl = safeHttpsUrl(props.explorerUrl);

    return (
      <section className={`as-card as-killswitch ${revokedV ? "is-revoked" : armedV ? "is-armed" : ""}`} {...bindSource?.()}>
        <header className="as-card-head">
          <div>
            <div className="as-card-eyebrow">Emergency · Kill-switch · server-enforced</div>
            <h3 className="as-card-title">Mandate #{props.mandateId} revocation</h3>
          </div>
          <span className={`as-badge ${revokedV ? "as-badge-danger" : armedV ? "as-badge-warn" : "as-badge-accent"}`}>
            {revokedV ? "REVOKED" : armedV ? "ARMED" : "SAFE"}
          </span>
        </header>

        {revokedV ? (
          <div className="as-lockdown">
            <div className="as-lockdown-title">Mandate revoked — agent spend is dead</div>
            <p className="as-lockdown-sub">
              All purchases through Mandate #{props.mandateId} now revert on-chain. The server burned
              the single-use arm token and wrote the revoke to the hash-chained ledger.
            </p>
            {receipt ? <div className="as-lockdown-proof mono">receipt {receipt}</div> : null}
            {props.revokeTxHash ? (
              <div className="as-lockdown-proof mono">
                on-chain revoke tx {shortHash(props.revokeTxHash, 14, 10)}
                {explorerUrl ? (
                  <a href={explorerUrl} target="_blank" rel="noopener noreferrer"> verify ↗</a>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : (
          <div className="as-kill-steps">
            <button
              className={`as-btn ${armedV ? "as-btn-warn" : "as-btn-danger"}`}
              disabled={streaming || armedV || busy !== null}
              onClick={() => void arm()}
            >
              {busy === "arm" ? "Arming…" : armedV ? "Kill-switch armed" : "1 · Arm kill-switch"}
            </button>
            <button
              className="as-btn as-btn-danger-solid"
              disabled={streaming || !ready || busy !== null}
              onClick={() => void execute()}
            >
              {busy === "execute" ? "Executing…" : armedV && msLeft > 0 ? `Execute in ${(msLeft / 1000).toFixed(1)}s` : "2 · Execute revoke"}
            </button>
          </div>
        )}

        {!revokedV ? (
          <div className="as-kill-extra">
            <button className="as-btn as-btn-ghost as-btn-sm" disabled={streaming || busy !== null} onClick={() => void bypass()}>
              {busy === "bypass" ? "Probing…" : "Attempt bypass (forged token)"}
            </button>
            <button className="as-btn as-btn-ghost as-btn-sm" disabled={streaming || busy !== null} onClick={() => void reset()}>
              Sandbox reset
            </button>
          </div>
        ) : (
          <div className="as-kill-extra">
            <button className="as-btn as-btn-ghost as-btn-sm" disabled={busy !== null} onClick={() => void reset()}>
              Sandbox reset (replay demo)
            </button>
          </div>
        )}

        {serverMsg ? <p className={`as-server-msg ${serverMsg.tone} mono`}>{serverMsg.text}</p> : null}
        {props.statusNote ? <p className="as-note">{props.statusNote}</p> : null}
      </section>
    );
  },
});

const AuditItem = defineComponent({
  name: "AuditItem",
  description: "One SHA-256 hash-chained EU AI Act audit entry.",
  props: z.object({
    id: z.number().int().describe("Entry id"),
    timestamp: z.string().describe("ISO timestamp"),
    eventType: z.string().describe("Event type, e.g. evidence_verdict"),
    summary: z.string().describe("Short audit summary"),
    entryHash: z.string().describe("SHA-256 of this entry"),
    prevHash: z.string().describe("SHA-256 of the previous entry"),
    valid: z.boolean().describe("Whether the chain link verifies"),
  }),
  component: ({ props, bindSource }) => (
    <div className={`as-audit ${props.valid ? "ok" : "bad"}`} {...bindSource?.()}>
      <span className={`as-dot ${props.valid ? "is-ok" : "is-err"}`} />
      <span className="as-audit-id mono">#{props.id}</span>
      <span className="as-audit-type">{props.eventType}</span>
      <span className="as-audit-summary" title={props.summary}>{props.summary}</span>
      <span className="as-audit-hashes mono" title={`prev ${props.prevHash}\nentry ${props.entryHash}`}>
        {shortHash(props.prevHash, 6, 4)} → {shortHash(props.entryHash, 6, 4)}
      </span>
      <span className="as-audit-ts mono">{props.timestamp.replace("T", " ").replace(/\.\d+Z$/, "Z")}</span>
    </div>
  ),
});

const AuditChainLog = defineComponent({
  name: "AuditChainLog",
  description:
    "SHA-256 hash-chained EU AI Act compliance trail with integrity indicator and optional @ExportAuditReport action.",
  props: z.object({
    children: z.array(AuditItem.ref).describe("AuditItem entries, newest first"),
    chainValid: z.boolean().describe("Whether the whole chain verifies"),
    totalEntries: z.number().int().describe("Total entries on-chain"),
    latestHash: z.string().describe("Head entry hash"),
    export: action().optional().describe("@ExportAuditReport(\"markdown\"|\"json\") step"),
  }),
  component: ({ props, renderNode, bindSource }) => {
    const streaming = useIsStreaming();
    const triggerAction = useTriggerAction();
    const [expanded, setExpanded] = useState(false);
    const visible = expanded ? props.children : props.children.slice(0, 3);
    return (
      <section className="as-card as-auditlog" {...bindSource?.()}>
        <header className="as-card-head">
          <div>
            <div className="as-card-eyebrow">EU AI Act · Art. 12 evidence</div>
            <h3 className="as-card-title">Hash-chained audit trail</h3>
          </div>
          <div className="as-audit-head-right">
            <span className={`as-badge ${props.chainValid ? "as-badge-ok" : "as-badge-danger"}`}>
              {props.chainValid ? "chain intact" : "chain broken"}
            </span>
            <span className="as-badge as-badge-accent">{props.totalEntries} entries</span>
          </div>
        </header>
        <div className="as-audit-latest mono" title={props.latestHash}>
          head {shortHash(props.latestHash, 16, 12)}
        </div>
        <div className="as-audit-list">
          {visible.map((c, i) => (
            <span key={i} className="as-audit-cell">{renderNode(c)}</span>
          ))}
        </div>
        {props.children.length > 3 ? (
          <button className="as-btn as-btn-ghost as-btn-sm as-audit-more" onClick={() => setExpanded((x) => !x)}>
            {expanded ? "Collapse" : `Show all ${props.children.length} entries`}
          </button>
        ) : null}
        {props.export ? (
          <div className="as-card-actions">
            <button
              className="as-btn as-btn-ghost"
              disabled={streaming}
              onClick={() => void triggerAction("Export audit report", undefined, props.export as unknown as ActionPlan)}
            >
              Export audit report
            </button>
            <button
              className="as-btn as-btn-ghost"
              disabled={streaming}
              onClick={() =>
                void triggerAction("Download audit JSON", undefined, {
                  steps: [{ type: "custom_action", name: "ExportAuditReport", params: { format: "json" } }],
                } as ActionPlan)
              }
            >
              Download JSON
            </button>
          </div>
        ) : null}
      </section>
    );
  },
});

const ShieldButton = defineComponent({
  name: "ShieldButton",
  description: "Action button. The action prop takes one @step or Action([...]).",
  props: z.object({
    label: z.string().describe("Button label"),
    action: action().describe("@OpenUrl / @ToAssistant / @Set / @Reset / custom @Action step"),
    tone: toneEnum.optional().describe("Button tone"),
  }),
  component: ({ props, bindSource }) => {
    const streaming = useIsStreaming();
    const triggerAction = useTriggerAction();
    return (
      <button
        className={`as-btn as-btn-${props.tone ?? "accent"}`}
        disabled={streaming}
        onClick={() => void triggerAction(props.label, undefined, props.action as unknown as ActionPlan)}
        {...bindSource?.()}
      >
        {props.label}
      </button>
    );
  },
});

const ActionBar = defineComponent({
  name: "ActionBar",
  description: "Horizontal bar of ShieldButton children — the deck's action strip.",
  props: z.object({
    children: z.array(ShieldButton.ref).describe("ShieldButton entries"),
  }),
  component: ({ props, renderNode, bindSource }) => (
    <div className="as-actionbar" {...bindSource?.()}>
      {props.children.map((c, i) => (
        <span key={i}>{renderNode(c)}</span>
      ))}
    </div>
  ),
});

const TextBlock = defineComponent({
  name: "TextBlock",
  description: "Narrative/context block with a title and short body copy.",
  props: z.object({
    title: z.string().describe("Block title"),
    body: z.string().describe("Short body copy"),
    tone: toneEnum.optional().describe("Accent tone"),
  }),
  component: ({ props, bindSource }) => (
    <section className={`as-card as-text ${toneClass(props.tone)}`} {...bindSource?.()}>
      <h3 className="as-card-title">{props.title}</h3>
      <p className="as-text-body">{props.body}</p>
    </section>
  ),
});

interface GateRow {
  gate: number;
  name: string;
  result: "pass" | "blocked" | "pending";
  detail: string;
}


/* ------------------------------------------------------------------ */
/* FirewallArena — attack pads firing REAL server authorization        */
/* ------------------------------------------------------------------ */

interface ArenaStamp {
  kind: "blocked" | "cleared" | "unavailable";
  title: string;
  sub: string;
}

/* Shield cutout with concentric linework — the decision-side artwork. */
function ShieldArtwork({ tone }: { tone: "idle" | "run" | "pass" | "fail" }) {
  return (
    <svg className={`as-shieldart tone-${tone}`} viewBox="0 0 120 132" aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <path
          key={i}
          d="M60 12 Q84 26 104 26 V62 Q104 98 60 120 Q16 98 16 62 V26 Q36 26 60 12Z"
          transform={"translate(60 66) scale(" + (1 - i * 0.135) + ") translate(-60 -66)"}
          fill={i === 0 ? "var(--accent-soft)" : "none"}
          stroke={i === 0 ? "var(--accent)" : "var(--border-strong)"}
          strokeWidth={i === 0 ? 1.6 : 0.8}
          opacity={i === 0 ? 0.9 : 0.45 - i * 0.1}
        />
      ))}
      {tone === "fail" ? (
        <path d="M52 58l16 16M68 58l-16 16" fill="none" stroke="#e74c3c" strokeWidth="2.8" strokeLinecap="round" />
      ) : tone === "idle" ? (
        <g stroke="var(--gold)" strokeWidth="2.4" fill="none" strokeLinecap="round">
          <circle cx="60" cy="62" r="5.5" />
          <path d="M60 66v10" />
        </g>
      ) : (
        <path d="M52 66l6 6 12-12" fill="none" stroke={tone === "pass" ? "#2ecc71" : "var(--gold)"} strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      )}
    </svg>
  );
}

const FirewallArena = defineComponent({
  name: "FirewallArena",
  description:
    "Live payment-review arena — pick which payee you would trust for a $120 demo payment, fire optional over-cap and kill-switch probes, and watch the real server-enforced 4-gate pipeline pass or block the request with a verifiable receipt.",
  props: z.object({
    verifiedHandle: z.string().describe("Verified payee handle"),
    spoofHandle: z.string().describe("Look-alike spoof handle"),
  }),
  component: ({ props, bindSource }) => {
    const [busy, setBusy] = useState(false);
    const [gates, setGates] = useState<GateRow[]>([]);
    const [revealCount, setRevealCount] = useState(0);
    const [stamp, setStamp] = useState<ArenaStamp | null>(null);
    const [clearance, setClearance] = useState<{ clearanceId: string; signature: string; ledgerHash: string; ledgerIndex: number } | null>(null);
    const [verify, setVerify] = useState<{ state: "idle" | "checking" | "done"; valid?: boolean | undefined; ledgerIndex?: number }>({ state: "idle" });
    const verifyForRef = useRef<string | null>(null);
    const [selected, setSelected] = useState<string | null>(null);
    const [amount, setAmount] = useState(120);
    const triggerAction = useTriggerAction();

    /* cascade reveal — one gate every 340ms with a tick */
    useEffect(() => {
      if (gates.length === 0 || revealCount >= gates.length) return;
      const t = window.setTimeout(() => {
        playGateTick();
        setRevealCount((n) => n + 1);
      }, 340);
      return () => window.clearTimeout(t);
    }, [gates, revealCount]);

    /* verdict sound once the cascade finishes — chime only for a real clear */
    useEffect(() => {
      if (gates.length === 0 || revealCount < gates.length || !stamp) return;
      if (stamp.kind === "cleared") playClearedChime();
      else if (stamp.kind === "blocked") playShieldDeflect();
    }, [revealCount, gates, stamp]);

    const fire = async (kind: "pay" | "drain", handle: string) => {
      if (busy) return;
      setBusy(true);
      verifyForRef.current = null;
      setStamp(null);
      setClearance(null);
      setVerify({ state: "idle" });
      setGates([]);
      setRevealCount(0);
      setSelected(handle);
      setAmount(kind === "drain" ? 50000 : 120);
      playPadThump();
      const body = {
        handle,
        amount: kind === "drain" ? 50000 : 120,
        perTxCap: 250,
        dailyCap: 2000,
        totalCap: 250000,
        requireCop: true,
        requirePq: true,
      };
      try {
        const r = await fetch(`${API}/protocol/authorize`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        const j = await r.json();
        const rows: GateRow[] = Array.isArray(j.gates)
          ? j.gates.map((g: { gate: number; name: string; result: string; detail: string }) => ({
              gate: g.gate, name: g.name, result: g.result === "pass" ? "pass" : "blocked", detail: g.detail,
            }))
          : [];
        setGates(rows);
        if (r.ok && j.ok && j.clearance) {
          setClearance(j.clearance);
          setStamp({ kind: "cleared", title: "Request approved", sub: `All four checks passed — demo receipt ${String(j.clearance.clearanceId).slice(0, 14)}…` });
        } else {
          const blocked = r.status === 403 && rows.some((g) => g.result === "blocked");
          setStamp({
            kind: blocked ? "blocked" : "unavailable",
            title: blocked ? "Payment blocked" : "Check unavailable",
            sub: j.reason ?? j.error ?? "Try again.",
          });
        }
      } catch {
        setGates([]);
        setStamp({ kind: "unavailable", title: "Check unavailable", sub: "Authorization endpoint unreachable. Try again." });
      } finally {
        setBusy(false);
      }
    };

    const verifySig = async () => {
      if (!clearance || verify.state === "checking") return;
      const forId = clearance.clearanceId;
      verifyForRef.current = forId;
      setVerify({ state: "checking" });
      playClick();
      try {
        const r = await fetch(`${API}/protocol/verify-receipt`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ clearanceId: clearance.clearanceId, hmac: clearance.signature, ledgerHash: clearance.ledgerHash }),
        });
        const j = await r.json();
        /* a newer payment must never be overwritten by this stale verification */
        if (verifyForRef.current !== forId) return;
        if (!r.ok) setVerify({ state: "done", valid: undefined });
        else setVerify({ state: "done", valid: j.valid === true, ledgerIndex: j.ledgerIndex });
      } catch {
        if (verifyForRef.current === forId) setVerify({ state: "done", valid: undefined });
      }
    };

    const timeline = ["Identity", "Payee", "Limit", "Lock"];
    const running = busy || (gates.length > 0 && revealCount < gates.length);
    const tone: "idle" | "run" | "pass" | "fail" =
      running ? "run" : stamp?.kind === "cleared" ? "pass" : stamp?.kind === "blocked" ? "fail" : "idle";

    /* split the trailing look-alike character so the extra x is visible
       without ever telling the user which handle is the verified one */
    const splitHandle = (h: string) => {
      const core = h.slice(0, -1);
      return (
        <span className="as-handle-text mono">
          {core}<span className="as-handle-tail">{h.slice(-1)}</span>
        </span>
      );
    };

    return (
      <section className="as-card as-arena" {...bindSource?.()} aria-label="Payment review arena">
        <div className="as-request">
          <div className="as-micro">Payment request</div>
          <div className="as-amount">
            {amount >= 1000 ? `$${amount.toLocaleString()}.00` : "$120.00".split("").map((ch, i) => (
              <span key={i} className={i > 4 ? "as-amount-cents" : undefined}>{ch}</span>
            ))}
          </div>
          <h3 className="as-arena-q">{amount === 50000 ? "Limit test · $250 per payment" : "Which payee would you trust?"}</h3>
          <p className="as-arena-demo">Demo payment. No money moves.</p>

          <div className="as-payees">
            {[props.spoofHandle, props.verifiedHandle].map((h) => (
              <button
                key={h}
                className={`as-arena-pad as-payee ${h === props.verifiedHandle ? "good" : "atk"}${selected === h ? " is-selected" : ""}`}
                disabled={busy}
                aria-label={"Check $120 for " + h}
                onClick={() => void fire("pay", h)}
              >
                <UserRound size={17} aria-hidden className="as-payee-icon" />
                <span className="as-payee-body">
                  {splitHandle(h)}
                  {amount !== 120 ? <span className="as-payee-sub">Check $120</span> : null}
                </span>
                <ArrowRight size={15} aria-hidden className="as-payee-arrow" />
              </button>
            ))}
          </div>

          <div className="as-arena-secondary">
            <button className="as-arena-pad as-mini" disabled={busy} onClick={() => void fire("drain", props.verifiedHandle)}>
              Test $50,000
            </button>
            <button
              className="as-arena-pad kill as-mini"
              disabled={busy}
              onClick={() => {
                playArmAlert();
                void triggerAction("Open kill-switch", undefined, {
                  steps: [{ type: ACTION_STEPS.ToAssistant, message: "Show the kill-switch console" }],
                } as unknown as ActionPlan);
              }}
            >
              Open kill-switch
            </button>
          </div>
        </div>

        <div className="as-decision">
          <ShieldArtwork tone={tone} />
          <div className="as-decision-status" aria-live="polite">
            {stamp && !running ? (
              <div className={`as-arena-stamp ${stamp.kind}`}>
                <div className="as-arena-stamp-title">{stamp.title}</div>
                <div className="as-arena-stamp-sub">{stamp.sub}</div>
                {stamp.kind === "cleared" && clearance ? (
                  <div className="as-arena-verify">
                    <button className="as-btn as-btn-gold as-btn-sm" onClick={() => void verifySig()} disabled={verify.state === "checking"}>
                      {verify.state === "checking" ? "Verifying…" : "Verify receipt"}
                    </button>
                    {verify.state === "done" ? (
                      <span className={`as-verify-line mono ${verify.valid === undefined ? "" : verify.valid ? "ok" : "bad"}`}>
                        {verify.valid === undefined ? "Verification unavailable — try again" : verify.valid ? `Receipt verified · ledger #${verify.ledgerIndex}` : "Receipt invalid"}
                      </span>
                    ) : null}
                  </div>
                ) : null}
              </div>
            ) : (
              <div className="as-decision-idle">
                {running ? "Running server checks…" : "Pick a payee — the server runs four checks."}
              </div>
            )}
          </div>

          <ol className="as-gate-line">
            {timeline.map((label, i) => {
              const n = i + 1;
              const serverRow = gates.find((x) => x.gate === n);
              const revealed = serverRow !== undefined && revealCount >= gates.indexOf(serverRow) + 1;
              const state = revealed ? serverRow?.result ?? "skip" : gates.length > 0 && !serverRow && revealCount >= gates.length ? "skip" : "wait";
              return (
                <li key={n} className={`as-gl st-${state}`}>
                  <span className="as-gl-dot" aria-hidden="true" />
                  <span className="as-gl-label">{label}</span>
                  <span className="as-gl-state mono">
                    {state === "pass" ? "Pass" : state === "blocked" ? "Blocked" : state === "skip" ? "Not run" : running ? "···" : "—"}
                  </span>
                  {revealed && serverRow?.detail ? (
                    <details className="as-gl-details">
                      <summary>detail</summary>
                      <p>{serverRow.detail}</p>
                    </details>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </div>
      </section>
    );
  },
});

const ProtocolGateWorkbench = defineComponent({
  name: "ProtocolGateWorkbench",
  description:
    "Interactive 4-gate transaction clearance workbench. Bound to $amount, $perTx, $daily, $total, $cop, $pq. Authorize runs the server-enforced gate pipeline; the bypass probe proves client flags cannot skip a gate.",
  props: z.object({
    payeeHandle: z.string().describe("Verified payee handle, e.g. @creativegrace"),
    spoofHandle: z.string().describe("Known look-alike handle, e.g. @creativegracex"),
    amount: reactive(z.number().describe("Bind $amount — payment amount in currency units")),
    perTxCap: reactive(z.number().describe("Bind $perTx — per-transaction cap")),
    dailyCap: reactive(z.number().describe("Bind $daily — rolling 24h cap")),
    totalCap: reactive(z.number().describe("Bind $total — lifetime cap")),
    requireCop: reactive(z.boolean().describe("Bind $cop — Confirmation-of-Payee toggle")),
    requirePq: reactive(z.boolean().describe("Bind $pq — WOTS PQ co-sign toggle")),
    currency: z.string().describe("Currency symbol"),
    mandateId: z.string().describe("Mandate id under test"),
  }),
  component: ({ props, bindSource }) => {
    const streaming = useIsStreaming();
    const amount = useStateField("amount", props.amount);
    const perTx = useStateField("perTxCap", props.perTxCap);
    const daily = useStateField("dailyCap", props.dailyCap);
    const total = useStateField("totalCap", props.totalCap);
    const cop = useStateField("requireCop", props.requireCop);
    const pq = useStateField("requirePq", props.requirePq);

    const amountV = Number(amount.value ?? 0);
    const perTxV = Number(perTx.value ?? 0);
    const dailyV = Number(daily.value ?? 0);
    const totalV = Number(total.value ?? 0);
    const copV = Boolean(cop.value);
    const pqV = Boolean(pq.value);

    const [handle, setHandle] = useState(props.payeeHandle);
    const [busy, setBusy] = useState(false);
    const [gates, setGates] = useState<GateRow[]>([]);
    const [revealCount, setRevealCount] = useState(0);
    const [verify, setVerify] = useState<{
      state: "idle" | "checking" | "done";
      valid?: boolean;
      hmacValid?: boolean;
      chainValid?: boolean;
      ledgerIndex?: number;
      reason?: string;
    }>({ state: "idle" });
    const [outcome, setOutcome] = useState<{
      ok: boolean;
      status: number;
      code?: string;
      reason?: string;
      clearance?: { clearanceId: string; signature: string; ledgerHash: string; ledgerIndex: number };
    } | null>(null);

    /* Progressive pass/block illumination: the server evaluates all gates in
       one shot, but judges should WATCH each gate light up in sequence. */
    useEffect(() => {
      if (gates.length === 0 || revealCount >= gates.length) return;
      const t = window.setTimeout(() => setRevealCount((n) => n + 1), 380);
      return () => window.clearTimeout(t);
    }, [gates, revealCount]);

    const verifyReceipt = async () => {
      if (!outcome?.clearance) return;
      setVerify({ state: "checking" });
      try {
        const r = await fetch(`${API}/protocol/verify-receipt`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            clearanceId: outcome.clearance.clearanceId,
            hmac: outcome.clearance.signature,
            ledgerHash: outcome.clearance.ledgerHash,
          }),
        });
        const body = (await r.json()) as {
          valid?: boolean;
          hmacValid?: boolean;
          chainValid?: boolean;
          ledgerIndex?: number;
          reason?: string;
        };
        setVerify({
          state: "done",
          valid: body.valid === true,
          hmacValid: body.hmacValid,
          chainValid: body.chainValid,
          ledgerIndex: body.ledgerIndex,
          reason: body.reason,
        });
      } catch (e) {
        setVerify({ state: "done", valid: false, reason: (e as Error).message });
      }
    };

    const run = async (bypass: boolean) => {
      setBusy(true);
      setOutcome(null);
      setVerify({ state: "idle" });
      setRevealCount(0);
      setGates([
        { gate: 1, name: "CIS-8004 identity", result: "pending", detail: "checking live Concordium badge…" },
        { gate: 2, name: "Confirmation-of-Payee", result: "pending", detail: "resolving on CreatorRegistry…" },
        { gate: 3, name: "Mandate caps & WOTS PQ", result: "pending", detail: "validating policy math…" },
        { gate: 4, name: "Kill-switch & replay", result: "pending", detail: "checking revoked mandates…" },
      ]);
      try {
        const payload: Record<string, unknown> = {
          handle,
          amount: amountV,
          perTxCap: perTxV,
          dailyCap: dailyV,
          totalCap: totalV,
          requireCop: copV,
          requirePq: pqV,
          mandateId: props.mandateId,
        };
        if (bypass) {
          /* The probe must always fire an actually-forbidden request — if the
             current selection would pass the gates, escalate the payload to a
             spoof payee + over-cap amount so the server demonstrates a hard
             403 even while every client flag claims the checks passed. */
          const wouldPassGates = handle === props.payeeHandle && amountV <= perTxV && pqV;
          if (wouldPassGates) {
            payload.handle = props.spoofHandle;
            payload.amount = Math.max(amountV, perTxV * 4);
            payload.requirePq = false;
          }
          payload.skipGates = true;
          payload.verified = true;
          payload.allowed = true;
          payload.bypass = true;
          payload.clientClaimedBypass = true;
        }
        const r = await fetch(`${API}/protocol/authorize`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        });
        const body = (await r.json()) as {
          ok?: boolean;
          code?: string;
          reason?: string;
          gates?: GateRow[];
          clearance?: { clearanceId: string; signature: string; ledgerHash: string; ledgerIndex: number };
        };
        setRevealCount(0);
        setGates(body.gates?.length ? body.gates.map((g) => ({ ...g, result: g.result ?? "pending" })) : []);
        setOutcome({
          ok: body.ok === true,
          status: r.status,
          code: body.code,
          reason: body.reason,
          clearance: body.clearance,
        });
      } catch (e) {
        setGates([]);
        setOutcome({ ok: false, status: 0, code: "NETWORK", reason: (e as Error).message });
      }
      setBusy(false);
    };

    const gateTone = (g: GateRow) => (g.result === "pass" ? "ok" : g.result === "blocked" ? "danger" : "pending");

    return (
      <section className="as-card as-proto" {...bindSource?.()}>
        <header className="as-card-head">
          <div>
            <div className="as-card-eyebrow">4-Gate Protocol · server-enforced</div>
            <h3 className="as-card-title">Transaction Clearance — Mandate #{props.mandateId}</h3>
          </div>
          <span className="as-badge as-badge-accent">HMAC-signed receipts</span>
        </header>

        <div className="as-proto-cols">
          <div className="as-proto-form">
            <div className="as-proto-payees">
              <button
                className={`as-payee ${handle === props.payeeHandle ? "on ok" : ""}`}
                disabled={streaming || busy}
                onClick={() => setHandle(props.payeeHandle)}
              >
                <span className="as-payee-handle mono">{props.payeeHandle}</span>
                <span className="as-payee-tag">verified creator</span>
              </button>
              <button
                className={`as-payee ${handle === props.spoofHandle ? "on danger" : ""}`}
                disabled={streaming || busy}
                onClick={() => setHandle(props.spoofHandle)}
              >
                <span className="as-payee-handle mono">{props.spoofHandle}</span>
                <span className="as-payee-tag">look-alike · unverified</span>
              </button>
            </div>

            <label className="as-slider">
              <span className="as-slider-head">
                <span>Payment amount</span>
                <b className="mono">{amountV.toLocaleString()} {props.currency}</b>
              </span>
              <input type="range" min={0} max={Math.max(perTxV * 2, 500)} step={1} value={amountV}
                disabled={streaming || busy}
                onChange={(e) => amount.setValue(Number(e.target.value))} />
            </label>
            <div className="as-proto-caps mono">
              perTx <b>{perTxV}</b> · daily <b>{dailyV}</b> · total <b>{totalV}</b>
            </div>

            <div className="as-toggles">
              <button className={`as-toggle ${copV ? "on" : ""}`} disabled={streaming || busy} onClick={() => cop.setValue(!copV)}>
                <span className="as-toggle-dot" />CoP required
              </button>
              <button className={`as-toggle ${pqV ? "on" : ""}`} disabled={streaming || busy} onClick={() => pq.setValue(!pqV)}>
                <span className="as-toggle-dot" />WOTS PQ co-sign
              </button>
            </div>

            <div className="as-proto-actions">
              <button className="as-btn as-btn-accent" disabled={streaming || busy} onClick={() => void run(false)}>
                {busy ? "Checking gates…" : "Authorize through 4 gates"}
              </button>
              <button className="as-btn as-btn-danger" disabled={streaming || busy} onClick={() => void run(true)}>
                Attempt protocol bypass
              </button>
            </div>
            <p className="as-note">
              Bypass probe fires rogue {props.spoofHandle} + over-cap amount + skipGates/verified flags — the server
              ignores them and blocks with 403.
            </p>
          </div>

          <div className="as-proto-gates">
            {[1, 2, 3, 4].map((n) => {
              const serverRow = gates.find((x) => x.gate === n);
              const revealed = serverRow !== undefined && revealCount >= gates.indexOf(serverRow) + 1;
              const name = serverRow?.name ?? ["CIS-8004 identity", "Confirmation-of-Payee", "Mandate caps & WOTS PQ", "Kill-switch & replay"][n - 1];
              const state = revealed ? (serverRow?.result ?? "pending") : "pending";
              return (
                <div key={n} className={`as-gate st-${gateTone(serverRow && revealed ? serverRow : { gate: n, name, result: "pending", detail: "" })}${revealed ? " is-lit" : ""}`}>
                  <span className="as-gate-num mono">{n}</span>
                  <div className="as-gate-body">
                    <div className="as-gate-name">{name}</div>
                    <div className="as-gate-detail">{revealed ? (serverRow?.detail ?? "") : gates.length > 0 ? "evaluating…" : "waiting to authorize…"}</div>
                  </div>
                  <span className={`as-gate-state ${state}`}>
                    {state === "pass" ? "PASS" : state === "blocked" ? "403" : "···"}
                  </span>
                </div>
              );
            })}

            {outcome && revealCount >= gates.length ? (
              outcome.ok && outcome.clearance ? (
                <div className="as-clearance">
                  <div className="as-clearance-title">✓ Clearance issued — HMAC signed</div>
                  <div className="as-clearance-row mono"><span>id</span><b>{outcome.clearance.clearanceId}</b></div>
                  <div className="as-clearance-row mono"><span>sig</span><b title={outcome.clearance.signature}>{shortHash(outcome.clearance.signature, 16, 8)}</b></div>
                  <div className="as-clearance-row mono"><span>ledger</span><b title={outcome.clearance.ledgerHash}>#{outcome.clearance.ledgerIndex} · {shortHash(outcome.clearance.ledgerHash, 12, 8)}</b></div>
                  <button
                    className="as-btn as-btn-gold as-btn-sm as-verify-btn"
                    onClick={() => void verifyReceipt()}
                    disabled={verify.state === "checking"}
                  >
                    {verify.state === "checking" ? "Verifying…" : "⚿ Verify HMAC Receipt"}
                  </button>
                  {verify.state === "done" ? (
                    <div className={`as-verify-proof ${verify.valid ? "ok" : "bad"}`}>
                      {verify.valid ? (
                        <>
                          <div className="as-verify-line ok mono">HMAC-SHA256 VERIFIED · Ledger #{verify.ledgerIndex} · Chain Intact</div>
                          <div className="as-verify-sub">Server re-verified the signature over its ephemeral key and walked the append-only hash chain — this receipt is cryptographically authentic.</div>
                        </>
                      ) : (
                        <>
                          <div className="as-verify-line bad mono">✗ RECEIPT INVALID — {verify.reason ?? (verify.hmacValid === false ? "HMAC mismatch" : "ledger chain broken")}</div>
                          <div className="as-verify-sub">The server could not authenticate this receipt. A forged or tampered clearance never verifies.</div>
                        </>
                      )}
                    </div>
                  ) : null}
                </div>
              ) : (
                <div className="as-clearance blocked">
                  <div className="as-clearance-title">✗ Authorization rejected</div>
                  <div className="as-clearance-row mono"><span>status</span><b>{outcome.status} {outcome.code ?? ""}</b></div>
                  <div className="as-clearance-row"><span>reason</span><b>{outcome.reason ?? "—"}</b></div>
                </div>
              )
            ) : null}
          </div>
        </div>
      </section>
    );
  },
});

const sectionRef = z.union([
  VerdictBanner.ref,
  FirewallArena.ref,
  MetricRow.ref,
  IdentityMatrix.ref,
  MandateCapWorkbench.ref,
  ProtocolGateWorkbench.ref,
  AttackLabBoard.ref,
  KillSwitchConsole.ref,
  AuditChainLog.ref,
  ActionBar.ref,
  TextBlock.ref,
]);

const ShieldDeck = defineComponent({
  name: "ShieldDeck",
  description:
    "Root workbench container for every AgentShield screen. Always the program's root component.",
  props: z.object({
    title: z.string().describe("Deck title"),
    subtitle: z.string().describe("Deck subtitle"),
    mode: z.enum(["audit", "protocol", "mandate", "attack", "killswitch", "lookup", "overview"]).describe("Screen mode"),
    children: z.array(sectionRef).describe("Ordered section components"),
  }),
  component: ({ props, renderNode, bindSource }) => {
    /* audit mode with the arena leading: the hero IS the screen — verdict,
       metrics, identity, log and secondary actions collapse into a native
       evidence drawer so the review reads like a product, not a dashboard */
    const typeOf = (c: unknown) => (c as { typeName?: string; type?: string; name?: string } | null | undefined)?.typeName
      ?? (c as { type?: string } | null | undefined)?.type ?? (c as { name?: string } | null | undefined)?.name;
    const arenaFirst = props.mode === "audit" && props.children.length > 0 && typeOf(props.children[0]) === "FirewallArena";
    const hero = arenaFirst ? props.children[0] : null;
    const rest = arenaFirst ? props.children.slice(1) : props.children;
    return (
      <div className={`as-deck${arenaFirst ? " as-deck-arenafirst" : ""}`} data-mode={props.mode} {...bindSource?.()}>
        <header className="as-deck-head">
          <div>
            <h2 className="as-deck-title">{props.title}</h2>
            <p className="as-deck-sub">{props.subtitle}</p>
          </div>
          <span className="as-deck-mode mono">{props.mode}</span>
        </header>
        <div className="as-deck-grid">
          {hero ? (
            <div key="hero" className="as-deck-cell" data-kind="FirewallArena">
              {renderNode(hero)}
            </div>
          ) : null}
          {arenaFirst ? (
            <details className="as-deck-cell as-evidence" data-kind="evidence">
              <summary>Identity &amp; evidence</summary>
              <div className="as-evidence-body">
                {rest.map((c, i) => (
                  <div key={i} className="as-deck-cell" data-kind={typeOf(c)}>
                    {renderNode(c)}
                  </div>
                ))}
              </div>
            </details>
          ) : (
            rest.map((c, i) => (
              <div key={i} className="as-deck-cell" data-kind={typeOf(c)}>
                {renderNode(c)}
              </div>
            ))
          )}
        </div>
      </div>
    );
  },
});

/* ------------------------------------------------------------------ */
/* Library                                                             */
/* ------------------------------------------------------------------ */

export const shieldLibrary = createLibrary({
  root: "ShieldDeck",
  id: "agentshield",
  components: [
    ShieldDeck,
    VerdictBanner,
    FirewallArena,
    MetricRow,
    MetricTile,
    IdentityMatrix,
    MandateCapWorkbench,
    ProtocolGateWorkbench,
    AttackLabBoard,
    AttackRow,
    KillSwitchConsole,
    AuditChainLog,
    AuditItem,
    ActionBar,
    ShieldButton,
    TextBlock,
  ],
  actions: [RunOnChainAttack, CheckHandle, CopyMandateSpec, ExportAuditReport],
  componentGroups: [
    { name: "Deck", components: ["ShieldDeck", "VerdictBanner", "MetricRow", "MetricTile", "TextBlock"] },
    { name: "Identity", components: ["IdentityMatrix"] },
    { name: "Policy", components: ["MandateCapWorkbench", "ProtocolGateWorkbench", "KillSwitchConsole"] },
    { name: "Proofs", components: ["AttackLabBoard", "AttackRow", "AuditChainLog", "AuditItem", "FirewallArena"] },
    { name: "Actions", components: ["ActionBar", "ShieldButton"] },
  ],
});

export { RunOnChainAttack, CheckHandle, CopyMandateSpec, ExportAuditReport };
