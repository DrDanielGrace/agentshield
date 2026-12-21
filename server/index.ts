/* AgentShield server — zero-framework node:http, <80MB RSS.
   Serves the /openui showcase hub, the built Vite SPA, live telemetry APIs,
   and the SSE OpenUI Lang 1.0 stream (LLM gateway → live-data synthesizer). */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateSystemPrompt } from "@openuidev/lang-core";
import { getTelemetry, UPSTREAMS, type Telemetry } from "./telemetry.js";
import {
  detectIntent,
  extractHandle,
  streamProgram,
  synthesize,
  INTENTS,
  type AttackRunResult,
  type CopResult,
  type Intent,
} from "./synthesizer.js";
import { armKillSwitch, authorize, executeKillSwitch, protocolState, resetKillSwitch, verifyReceipt } from "./protocol.js";

const here = path.dirname(fileURLToPath(import.meta.url));

/* Lightweight .env autoloader: parses KEY=VALUE lines without
   overwriting vars already set in the environment. */
(function loadDotEnv() {
  for (const dir of [process.cwd(), path.join(here, ".."), path.join(here, "..", "..")]) {
    const file = path.join(dir, ".env");
    if (!existsSync(file)) continue;
    for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const eq = t.indexOf("=");
      if (eq <= 0) continue;
      const key = t.slice(0, eq).trim();
      let val = t.slice(eq + 1).trim();
      if (
        val.length > 1 &&
        ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))
      ) {
        val = val.slice(1, -1);
      }
      if (key && !(key in process.env)) process.env[key] = val;
    }
    break;
  }
})();

const PORT = Number(process.env.PORT ?? 3849);
const HOST = process.env.HOST ?? "127.0.0.1";
const STARTED = Date.now();

const VIEWS_DIR = [path.join(here, "views"), path.join(here, "../../server/views")].find((d) =>
  existsSync(path.join(d, "openui-hub.html")),
)!;
const CLIENT_DIR = [path.join(here, "../client"), path.join(here, "../../dist/client")].find((d) =>
  existsSync(path.join(d, "index.html")),
);
const SPEC_PATH = [
  path.join(here, "../src/lib/openui.spec.json"),
  path.join(here, "../../src/lib/openui.spec.json"),
].find((p) => existsSync(p));

/* ------------------------------------------------------------------ */
/* Server-verified attack results — ONLY /run-attack may write these.  */
/* /stream reads this map and ignores any client-supplied results.     */
/* ------------------------------------------------------------------ */

type VerifiedAttack = AttackRunResult & { verifiedAt: string };
const verifiedAttackResults = new Map<string, VerifiedAttack>();
const SCENARIO_ID_RE = /^[a-z0-9_]{2,40}$/;

function recordAttackResults(payload: unknown) {
  const items = Array.isArray((payload as { results?: unknown[] })?.results)
    ? ((payload as { results: unknown[] }).results as AttackRunResult[])
    : Array.isArray(payload)
      ? (payload as AttackRunResult[])
      : [];
  const verifiedAt = new Date().toISOString();
  for (const item of items) {
    if (item && typeof item.id === "string" && SCENARIO_ID_RE.test(item.id)) {
      verifiedAttackResults.set(item.id, { ...item, verifiedAt });
    }
  }
}

/* ------------------------------------------------------------------ */
/* Rate limiting (in-memory sliding window) + SSE concurrency cap       */
/* ------------------------------------------------------------------ */

const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 40;
const SSE_MAX_PER_IP = 4;
const rateBuckets = new Map<string, number[]>();
const sseActive = new Map<string, number>();

function clientIp(req: IncomingMessage): string {
  const fwd = req.headers["x-forwarded-for"];
  const first = Array.isArray(fwd) ? fwd[0] : fwd;
  return (first?.split(",")[0].trim() || req.socket.remoteAddress || "unknown").toString();
}

function rateLimited(ip: string): boolean {
  const now = Date.now();
  const hits = (rateBuckets.get(ip) ?? []).filter((t) => now - t < RATE_WINDOW_MS);
  if (hits.length >= RATE_MAX) {
    rateBuckets.set(ip, hits);
    return true;
  }
  hits.push(now);
  rateBuckets.set(ip, hits);
  return false;
}

/* ------------------------------------------------------------------ */
/* Library spec + system prompt                                        */
/* ------------------------------------------------------------------ */

let _spec: any | null = null;
function librarySpec() {
  if (!_spec) {
    if (!SPEC_PATH) throw new Error("src/lib/openui.spec.json missing — run npm run gen:spec");
    _spec = JSON.parse(readFileSync(SPEC_PATH, "utf8"));
  }
  return _spec;
}

let _systemPrompt: string | null = null;
function systemPrompt(): string {
  if (!_systemPrompt) {
    _systemPrompt =
      generateSystemPrompt({
        library: librarySpec(),
        promptOptions: {
          bindings: true,
          toolCalls: false,
          builtinFunctions: false,
          preamble:
            "You are AgentShield, a zero-chat AI agent firewall workbench. You respond ONLY with openui-lang programs using the ShieldDeck component library — never markdown, never prose, never chat. Ground every value in the live telemetry context provided in the user message: real block numbers, tx hashes, badge checks, audit entries, attack scenarios and CoP verdicts. Always write root = ShieldDeck(...) first.",
          additionalRules: [
            "Use VerdictBanner once per deck, near the top, with an honest score.",
            "For mandate decks declare $perTx, $daily, $total, $cop, $pq and bind them to MandateCapWorkbench.",
            "For kill-switch decks declare $armed and $revoked bound to KillSwitchConsole.",
            "AttackRow onRun must be @RunOnChainAttack with the row's scenario id.",
            "Never invent hashes, tx ids or verdicts — only use values present in the telemetry context.",
          ],
        },
      });
  }
  return _systemPrompt;
}

/* ------------------------------------------------------------------ */
/* LLM gateway (OpenAI-compatible: Thesys / Nebius / OpenAI)           */
/* ------------------------------------------------------------------ */

interface LlmConfig {
  baseURL: string;
  apiKey: string;
  model: string;
  provider: string;
}

function llmConfig(): LlmConfig | null {
  if (process.env.THESYS_API_KEY) {
    return {
      baseURL: "https://api.thesys.dev/v1",
      apiKey: process.env.THESYS_API_KEY,
      model: process.env.OPENUI_MODEL ?? "openai/gpt-4o-mini",
      provider: "thesys",
    };
  }
  if (process.env.NEBIUS_API_KEY) {
    return {
      baseURL: "https://api.tokenfactory.nebius.com/v1/",
      apiKey: process.env.NEBIUS_API_KEY,
      model: process.env.OPENUI_MODEL ?? "openai/gpt-oss-120b",
      provider: "nebius",
    };
  }
  if (process.env.OPENAI_API_KEY) {
    return {
      baseURL: "https://api.openai.com/v1",
      apiKey: process.env.OPENAI_API_KEY,
      model: process.env.OPENUI_MODEL ?? "gpt-4o-mini",
      provider: "openai",
    };
  }
  return null;
}

async function streamFromLlm(
  cfg: LlmConfig,
  userMessage: string,
  emit: (event: string, data: unknown) => void,
  signal: AbortSignal,
): Promise<boolean> {
  try {
    const { default: OpenAI } = await import("openai");
    const client = new OpenAI({ apiKey: cfg.apiKey, baseURL: cfg.baseURL, timeout: 25_000 });
    const stream = await client.chat.completions.create(
      {
        model: cfg.model,
        stream: true,
        temperature: 0.2,
        messages: [
          { role: "system", content: systemPrompt() },
          { role: "user", content: userMessage },
        ],
      },
      { signal },
    );
    for await (const part of stream) {
      if (signal.aborted) return false;
      const delta = part.choices?.[0]?.delta?.content;
      if (delta) emit("chunk", { text: delta });
    }
    return true;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* HTTP helpers                                                        */
/* ------------------------------------------------------------------ */

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".map": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
};

const CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";

const SEC_HEADERS: Record<string, string> = {
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "content-security-policy": CSP,
};

function send(res: ServerResponse, status: number, body: string, contentType = "text/plain; charset=utf-8") {
  res.writeHead(status, {
    "content-type": contentType,
    "cache-control": "no-store",
    ...SEC_HEADERS,
  });
  res.end(body);
}

function sendJson(res: ServerResponse, status: number, data: unknown) {
  send(res, status, JSON.stringify(data), "application/json; charset=utf-8");
}

function sendFile(res: ServerResponse, filePath: string, immutable = false, headOnly = false) {
  const ext = path.extname(filePath).toLowerCase();
  const isMedia = ext === ".png" || ext === ".svg" || ext === ".ico" || ext === ".woff2";
  const cacheControl = immutable
    ? "public, max-age=31536000, immutable"
    : isMedia
      ? "public, max-age=3600"
      : "no-store";
  res.writeHead(200, {
    "content-type": MIME[ext] ?? "application/octet-stream",
    "content-length": String(statSync(filePath).size),
    "cache-control": cacheControl,
    ...SEC_HEADERS,
  });
  if (headOnly) {
    res.end();
    return;
  }
  createReadStream(filePath).pipe(res);
}

function safeJoin(base: string, rel: string): string | null {
  const resolvedBase = path.resolve(base);
  const p = path.resolve(resolvedBase, rel);
  return p === resolvedBase || p.startsWith(resolvedBase + path.sep) ? p : null;
}

async function readBody(req: IncomingMessage, limit = 64_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = "";
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      data += c;
    });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

async function fetchJsonUpstream(url: string, init?: RequestInit): Promise<unknown> {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(20_000) });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { error: `upstream http ${res.status}`, body: text.slice(0, 400) };
  }
}

/* ------------------------------------------------------------------ */
/* SSE                                                                 */
/* ------------------------------------------------------------------ */

function sseWrite(res: ServerResponse, event: string, data: unknown) {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

/* ------------------------------------------------------------------ */
/* Route handlers                                                      */
/* ------------------------------------------------------------------ */

function healthPayload(tel: Telemetry) {
  return {
    ok: true,
    service: "agentshield",
    uptimeSec: Math.round((Date.now() - STARTED) / 1000),
    rssMB: Math.round(process.memoryUsage().rss / 1024 / 1024),
    mode: llmConfig() ? "gateway" : "live-synthesizer",
    upstream: {
      concordiumLive: tel.live.concordium,
      qdayLive: tel.live.qday,
      juryLive: tel.live.jury,
      attackLabLive: tel.attackLab.live,
      auditLive: tel.audit.live,
      qdayBlock: tel.qday.blockNumber,
      qdayChainId: tel.qday.chainId,
      concordiumToken: tel.concordium.tokenId,
      auditEntries: tel.audit.totalEntries,
    },
  };
}

async function handleStream(req: IncomingMessage, res: ServerResponse) {
  const raw = await readBody(req);
  let body: Record<string, unknown> = {};
  try {
    body = raw ? JSON.parse(raw) : {};
  } catch {
    sendJson(res, 400, { error: "invalid json body" });
    return;
  }
  const prompt = typeof body.prompt === "string" && body.prompt.trim() ? body.prompt.trim() : "audit agent #1851";
  const preferLlm = body.preferLlm !== false;
  const scenario =
    typeof body.scenario === "string" && (INTENTS as string[]).includes(body.scenario)
      ? (body.scenario as Intent)
      : undefined;
  /* SECURITY: client-supplied attackResults are ignored — only the
     server-verified map written by /run-attack feeds the deck. */
  const attackResults = Object.fromEntries(verifiedAttackResults);

  const ip = clientIp(req);
  const active = sseActive.get(ip) ?? 0;
  if (active >= SSE_MAX_PER_IP) {
    sendJson(res, 429, { error: "too many concurrent streams", retryAfterSec: 10 });
    return;
  }
  sseActive.set(ip, active + 1);
  const release = () => sseActive.set(ip, Math.max(0, (sseActive.get(ip) ?? 1) - 1));

  res.writeHead(200, {
    "content-type": "text/event-stream; charset=utf-8",
    "cache-control": "no-cache, no-transform",
    connection: "keep-alive",
    "x-accel-buffering": "no",
    ...SEC_HEADERS,
  });

  const ac = new AbortController();
  req.on("close", () => {
    ac.abort();
    release();
  });
  const emit = (event: string, data: unknown) => {
    if (!ac.signal.aborted) sseWrite(res, event, data);
  };

  const telemetry = await getTelemetry();

  /* Only run a live CoP lookup when the request is actually about a handle —
     an attack/mandate prompt mentioning a handle must not be hijacked. */
  let cop: CopResult | null = null;
  const handle = extractHandle(prompt);
  const wantsCop =
    handle && (scenario === "lookup" || (!scenario && detectIntent(prompt) === "lookup"));
  if (wantsCop && handle) {
    const j = (await fetchJsonUpstream(
      `${UPSTREAMS.aevumCheckCreator}?handle=${encodeURIComponent(handle)}`,
    )) as CopResult;
    cop = j?.verdict ? j : ({ error: "registry lookup failed" } as CopResult);
  }

  const userContext = JSON.stringify({
    telemetry,
    attackResults: Object.keys(attackResults).length ? attackResults : null,
    copResult: cop,
    scenario: scenario ?? null,
  });

  const cfg = preferLlm ? llmConfig() : null;
  emit("meta", {
    mode: cfg ? `gateway:${cfg.provider}` : "live-synthesizer",
    intent: scenario ?? (cop ? "lookup" : detectIntent(prompt)),
    telemetry,
  });

  if (cfg) {
    const ok = await streamFromLlm(
      cfg,
      `User request: ${prompt}\n\nLive telemetry context (ground truth — use these exact values):\n${userContext}`,
      emit,
      ac.signal,
    );
    if (ok && !ac.signal.aborted) {
      emit("done", { ok: true, mode: `gateway:${cfg.provider}` });
      res.end();
      release();
      return;
    }
    /* fall through to the synthesizer */
    emit("replace", { text: "" });
    emit("meta", { mode: "live-synthesizer", note: `llm ${cfg.provider} unavailable — synthesized from live data` });
  }

  const { program } = synthesize({ prompt, telemetry, scenario, attackResults, cop });
  for await (const chunk of streamProgram(program, ac.signal)) {
    emit("chunk", { text: chunk });
  }
  emit("done", { ok: true, mode: "live-synthesizer" });
  res.end();
  release();
}

async function handleAuditReport(res: ServerResponse, format: string) {
  const tel = await getTelemetry();
  if (format === "json") {
    sendJson(res, 200, {
      generatedAt: new Date().toISOString(),
      service: "agentshield",
      chainValid: tel.audit.chainValid ?? null,
      totalEntries: tel.audit.totalEntries ?? 0,
      latestHash: tel.audit.latestHash ?? null,
      entries: tel.audit.entries,
    });
    return;
  }
  const lines = [
    `# AgentShield — EU AI Act Audit Report`,
    ``,
    `Generated: ${new Date().toISOString()} · Source: Concordium audit chain`,
    `Chain valid: ${tel.audit.chainValid === false ? "NO" : "YES"} · Total entries: ${tel.audit.totalEntries ?? 0}`,
    `Head hash: \`${tel.audit.latestHash ?? "—"}\``,
    ``,
    `| # | Time (UTC) | Event | Summary | Entry hash |`,
    `|---|-----------|-------|---------|-----------|`,
    ...tel.audit.entries.map(
      (e) => `| ${e.id} | ${e.createdAt} | ${e.eventType} | ${String(e.summary).replace(/\|/g, "\\|")} | \`${e.entryHash.slice(0, 16)}…\` |`,
    ),
    ``,
  ].join("\n");
  send(res, 200, lines, "text/markdown; charset=utf-8");
}

/* ------------------------------------------------------------------ */
/* Router                                                              */
/* ------------------------------------------------------------------ */

function staticFrom(dir: string, rel: string, res: ServerResponse, spaFallback = false, headOnly = false): boolean {
  if (!dir) return false;
  const p = safeJoin(dir, rel);
  if (p && existsSync(p) && statSync(p).isFile()) {
    sendFile(res, p, /\.[0-9a-z]{8}\./i.test(path.basename(p)), headOnly);
    return true;
  }
  if (spaFallback) {
    const index = path.join(dir, "index.html");
    if (existsSync(index)) {
      sendFile(res, index, false, headOnly);
      return true;
    }
  }
  return false;
}

async function route(req: IncomingMessage, res: ServerResponse) {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
  const pathname = url.pathname;
  const method = req.method ?? "GET";
  const isRead = method === "GET" || method === "HEAD";
  const headOnly = method === "HEAD";

  if (isRead && pathname === "/") {
    res.writeHead(302, { location: "/openui" });
    res.end();
    return;
  }

  if (isRead && (pathname === "/openui" || pathname === "/openui/")) {
    sendFile(res, path.join(VIEWS_DIR, "openui-hub.html"), false, headOnly);
    return;
  }

  if (isRead && (pathname === "/openui/godot" || pathname === "/openui/godot/")) {
    sendFile(res, path.join(VIEWS_DIR, "openui-godot.html"), false, headOnly);
    return;
  }

  if (isRead && pathname.startsWith("/openui/assets/")) {
    const rel = pathname.slice("/openui/assets/".length);
    const candidates = [
      safeJoin(VIEWS_DIR, rel),
      safeJoin(path.join(VIEWS_DIR, "assets"), rel),
    ].filter(Boolean) as string[];
    const hit = candidates.find((p) => existsSync(p) && statSync(p).isFile());
    if (hit) {
      sendFile(res, hit, false, headOnly);
      return;
    }
    send(res, 404, "not found");
    return;
  }

  /* root-level /assets (wordmark mask + favicon referenced by cg-shell.css) */
  if (isRead && pathname.startsWith("/assets/")) {
    const rel = pathname.slice("/assets/".length);
    const p = safeJoin(path.join(VIEWS_DIR, "assets"), rel);
    if (p && existsSync(p) && statSync(p).isFile()) {
      sendFile(res, p, false, headOnly);
      return;
    }
    send(res, 404, "not found");
    return;
  }

  /* ---------- API ---------- */
  if (pathname === "/api/openui/agentshield/health" && method === "GET") {
    sendJson(res, 200, healthPayload(await getTelemetry()));
    return;
  }

  if (pathname === "/api/openui/agentshield/telemetry" && method === "GET") {
    sendJson(res, 200, await getTelemetry(url.searchParams.get("fresh") === "1"));
    return;
  }

  if (pathname === "/api/openui/agentshield/audit-report" && method === "GET") {
    await handleAuditReport(res, url.searchParams.get("format") === "json" ? "json" : "markdown");
    return;
  }

  /* ---------- rate limit mutating / upstream routes ---------- */
  const RATE_LIMITED_PATHS = [
    "/api/openui/agentshield/stream",
    "/api/openui/agentshield/run-attack",
    "/api/openui/agentshield/check-creator",
  ];
  const isProtocolRoute = pathname.startsWith("/api/openui/agentshield/protocol/");
  if (method === "POST" && (RATE_LIMITED_PATHS.includes(pathname) || isProtocolRoute)) {
    if (rateLimited(clientIp(req))) {
      res.writeHead(429, { "retry-after": "60", "content-type": "application/json; charset=utf-8", ...SEC_HEADERS });
      res.end(JSON.stringify({ error: "too many requests", retryAfterSec: 60 }));
      return;
    }
  }

  if (pathname === "/api/openui/agentshield/check-creator" && method === "POST") {
    const raw = await readBody(req);
    let handle = "";
    try {
      handle = String(JSON.parse(raw || "{}").handle ?? "");
    } catch {
      /* handled below */
    }
    if (!/^@?[A-Za-z0-9_.-]{1,48}$/.test(handle)) {
      sendJson(res, 400, { error: "handle must match /^@?[A-Za-z0-9_.-]{1,48}$/" });
      return;
    }
    sendJson(
      res,
      200,
      await fetchJsonUpstream(`${UPSTREAMS.aevumCheckCreator}?handle=${encodeURIComponent(handle)}`),
    );
    return;
  }

  if (pathname === "/api/openui/agentshield/run-attack" && method === "POST") {
    const raw = await readBody(req);
    let scenarioId: string | undefined;
    try {
      const v = JSON.parse(raw || "{}").scenarioId;
      if (typeof v === "string") scenarioId = v;
    } catch {
      /* run all */
    }
    if (scenarioId !== undefined && scenarioId !== "all" && !SCENARIO_ID_RE.test(scenarioId)) {
      sendJson(res, 400, { error: "invalid scenarioId", allowed: "all or /^[a-z0-9_]{2,40}$/" });
      return;
    }
    const payload = await fetchJsonUpstream(UPSTREAMS.aevumAttackRun, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(scenarioId && scenarioId !== "all" ? { scenarioId } : {}),
    });
    /* The ONLY path that writes the server-verified attack results map. */
    recordAttackResults(payload);
    sendJson(res, 200, payload);
    return;
  }

  if (pathname === "/api/openui/agentshield/stream" && method === "POST") {
    await handleStream(req, res);
    return;
  }

  /* ---------- server-enforced protocol routes ---------- */
  if (pathname === "/api/openui/agentshield/protocol/state" && method === "GET") {
    sendJson(res, 200, protocolState());
    return;
  }

  if (pathname === "/api/openui/agentshield/protocol/killswitch/arm" && method === "POST") {
    let mandateId = "2";
    try {
      const v = JSON.parse((await readBody(req)) || "{}").mandateId;
      if (typeof v === "string" && v) mandateId = v;
    } catch {
      /* default mandate */
    }
    const r = armKillSwitch(mandateId);
    sendJson(res, r.status, r.body);
    return;
  }

  if (pathname === "/api/openui/agentshield/protocol/killswitch/execute" && method === "POST") {
    let mandateId = "";
    let armToken: unknown;
    try {
      const j = JSON.parse((await readBody(req)) || "{}");
      mandateId = String(j.mandateId ?? "");
      armToken = j.armToken;
    } catch {
      /* invalid json → malformed → violation below */
    }
    const r = executeKillSwitch(mandateId, armToken);
    sendJson(res, r.status, r.body);
    return;
  }

  if (pathname === "/api/openui/agentshield/protocol/killswitch/reset" && method === "POST") {
    const r = resetKillSwitch();
    sendJson(res, r.status, r.body);
    return;
  }

  if (pathname === "/api/openui/agentshield/protocol/authorize" && method === "POST") {
    let body: Record<string, unknown> = {};
    try {
      body = JSON.parse((await readBody(req)) || "{}");
    } catch {
      sendJson(res, 400, { ok: false, code: "INVALID_JSON", reason: "invalid json body" });
      return;
    }
    const telemetry = await getTelemetry();
    const r = await authorize(body, {
      telemetry,
      checkCreator: (handle) =>
        fetchJsonUpstream(`${UPSTREAMS.aevumCheckCreator}?handle=${encodeURIComponent(handle)}`),
    });
    sendJson(res, r.status, r.body);
    return;
  }

  if (pathname === "/api/openui/agentshield/protocol/verify-receipt" && method === "POST") {
    let body: Record<string, unknown> = {};
    try {
      body = JSON.parse((await readBody(req)) || "{}");
    } catch {
      sendJson(res, 400, { ok: false, code: "INVALID_JSON", reason: "invalid json body" });
      return;
    }
    const r = verifyReceipt(body);
    sendJson(res, r.status, r.body);
    return;
  }

  /* ---------- SPA ---------- */
  if (isRead && (pathname === "/openui/agentshield" || pathname.startsWith("/openui/agentshield/"))) {
    const rel = pathname === "/openui/agentshield" ? "index.html" : pathname.slice("/openui/agentshield/".length);
    if (CLIENT_DIR && staticFrom(CLIENT_DIR, rel === "index.html" ? "index.html" : rel, res, true, headOnly)) return;
    send(res, 503, "SPA not built — run npm run build");
    return;
  }

  sendJson(res, 404, { error: "not found", path: pathname });
}

export function createAppServer(): Server {
  return createServer((req, res) => {
    route(req, res).catch((e) => {
      try {
        if (!res.headersSent) sendJson(res, 500, { error: "internal", message: (e as Error).message });
        else res.end();
      } catch {
        /* socket already gone */
      }
    });
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const server = createAppServer();
  server.listen(PORT, HOST, () => {
    console.log(`[agentshield] http://${HOST}:${PORT} · hub /openui · app /openui/agentshield · mode ${llmConfig() ? "gateway" : "live-synthesizer"}`);
  });
}
