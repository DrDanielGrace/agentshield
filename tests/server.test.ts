import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAppServer } from "../server/index.js";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

let server: Server;
let base = "";

beforeAll(async () => {
  server = createAppServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
});

describe("http server", () => {
  it("GET / redirects to /openui", async () => {
    const res = await fetch(`${base}/`, { redirect: "manual" });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/openui");
  });

  it("GET /openui serves the showcase hub", async () => {
    const res = await fetch(`${base}/openui`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("cg-app");
    expect(html).toContain("Burn The Chat");
    expect(html).toContain("/openui/agentshield");
    expect(res.headers.get("content-type")).toContain("text/html");
  });

  it("GET /openui/assets/cg-shell.css serves the design system", async () => {
    const res = await fetch(`${base}/openui/assets/cg-shell.css`);
    expect(res.status).toBe(200);
    const css = await res.text();
    expect(css).toContain("--bg: #11151D");
    expect(css).toContain("Midnight Flight Deck");
  });

  it("GET /api/openui/agentshield/health returns service health", async () => {
    const res = await fetch(`${base}/api/openui/agentshield/health`);
    expect(res.status).toBe(200);
    const j = await res.json();
    expect(j.ok).toBe(true);
    expect(j.service).toBe("agentshield");
    expect(typeof j.uptimeSec).toBe("number");
    expect(typeof j.rssMB).toBe("number");
    expect(["gateway", "live-synthesizer"]).toContain(j.mode);
    expect(j.upstream).toBeTruthy();
  });

  it("GET /api/openui/agentshield/telemetry returns the aggregated shape", async () => {
    const res = await fetch(`${base}/api/openui/agentshield/telemetry`);
    expect(res.status).toBe(200);
    const j = await res.json();
    expect(j).toHaveProperty("live.concordium");
    expect(j).toHaveProperty("concordium");
    expect(j).toHaveProperty("qday");
    expect(j).toHaveProperty("attackLab.scenarios");
    expect(j).toHaveProperty("audit.entries");
    expect(j).toHaveProperty("jury");
  });

  it("GET /openui/agentshield serves the SPA or a build hint", async () => {
    const res = await fetch(`${base}/openui/agentshield`);
    expect([200, 503]).toContain(res.status);
    if (res.status === 200) {
      expect(await res.text()).toContain("AgentShield");
    }
  });

  it("POST /api/openui/agentshield/stream emits SSE openui-lang", async () => {
    const res = await fetch(`${base}/api/openui/agentshield/stream`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ prompt: "audit agent #1851", preferLlm: false }),
      signal: AbortSignal.timeout(25_000),
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    const text = await res.text();
    expect(text).toContain("event: meta");
    expect(text).toContain("event: chunk");
    expect(text).toContain("event: done");
    expect(text).toContain("ShieldDeck(");
  }, 30_000);

  it("POST /api/openui/agentshield/stream rejects invalid json", async () => {
    const res = await fetch(`${base}/api/openui/agentshield/stream`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{nope",
    });
    expect(res.status).toBe(400);
  });
});
