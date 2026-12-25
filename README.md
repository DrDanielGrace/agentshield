# AgentShield — AI Agent Firewall & Live Commerce Workbench

![OSS Club · Winter ’27](./oss-club-light.svg)

**OpenUI "Burn The Chat" Buildathon · Application Track** — plus the Creative Grace `/openui` zero-chat showcase hub.

AgentShield streams real [OpenUI Lang 1.0](https://openui.com/docs/openui-lang) programs — never chat bubbles — to render a live security cockpit grounded in real on-chain telemetry:

- **Concordium testnet** — CIS-8004 agent identity (token `#1851`), badge verification, Agent Card SHA-256 anchor, live x402 payment receipts, SHA-256 hash-chained EU AI Act audit trail.
- **QDay Aevum (chain 44005)** — mandate spending caps, Confirmation-of-Payee handle resolution (`@creativegracex` spoof detection), post-quantum WOTS leaf co-signing, and six real `eth_call` attack-lab defense proofs.
- **Jury health** — upstream service liveness.

## Layout

```
server/
  index.ts        # node:http server — hub, SPA, APIs, SSE stream (zero framework)
  telemetry.ts    # 15s-cached aggregation of 5 live upstreams, per-source fallback
  synthesizer.ts  # Live-Data OpenUI Lang 1.0 synthesizer (prompt-aware programs)
  views/          # openui-hub.html + self-contained cg-shell.css/js + brand assets
src/
  lib/openui.tsx       # real OpenUI Lang component library (14 components, 4 actions)
  lib/openui.spec.json # generated spec (schema + prompt spec) — npm run gen:spec
  App.tsx / main.tsx   # zero-chat shell: rail, command strip, SSE client, inspector
  cg-shell.css         # Creative Grace Unified Design System v1.0 (Midnight Flight Deck)
tests/                 # vitest — parser validity, telemetry degradation, HTTP routes
scripts/gen-spec.ts    # regenerates the spec JSON from the library
```

## Commands

```bash
npm install
npm run dev:server   # backend on :3849 (tsx watch)
npm run dev          # vite dev server (proxies /api + /openui)
npm run gen:spec     # regenerate src/lib/openui.spec.json
npm run typecheck
npm test
npm run build        # gen-spec + vite build + tsc server build
npm start            # node dist/server/index.js
```

## Routes

| Route | What |
| --- | --- |
| `GET /openui` | Burn The Chat showcase hub (all CG entries, live-probed) |
| `GET /openui/agentshield` | AgentShield SPA |
| `GET /api/openui/agentshield/health` | service health + upstream liveness |
| `GET /api/openui/agentshield/telemetry` | 15s-cached live aggregation |
| `POST /api/openui/agentshield/stream` | SSE OpenUI Lang stream |
| `POST /api/openui/agentshield/check-creator` | live CoP proxy (QDay CreatorRegistry) |
| `POST /api/openui/agentshield/run-attack` | live `eth_call` attack proofs |
| `GET /api/openui/agentshield/audit-report` | markdown/json EU AI Act export |

## Streaming modes

`POST /stream` picks `THESYS_API_KEY` → `NEBIUS_API_KEY` → `OPENAI_API_KEY` (OpenAI-compatible, model via `OPENUI_MODEL`) and streams the model's OpenUI Lang directly, grounded in live telemetry. On any upstream error/timeout it falls back cleanly to the **Live-Data Synthesizer** (`mode: "live-synthesizer"`), which composes spec-valid programs from the same telemetry at a ~25–40ms line cadence so progressive rendering + forward-reference hoisting are visible to judges. No API key needed — the synthesizer is the fully working default.
