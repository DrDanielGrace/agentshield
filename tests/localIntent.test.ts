import { afterEach, describe, expect, it, vi } from "vitest";
import { canRouteLocally, routeLocally } from "../src/lib/localIntent.js";

describe("localIntent on-device routing", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("available model selects protocol and destroys the session", async () => {
    const destroy = vi.fn();
    const prompt = vi.fn().mockResolvedValue(JSON.stringify({ screen: "protocol" }));
    const create = vi.fn().mockResolvedValue({ prompt, destroy });
    vi.stubGlobal("LanguageModel", { availability: async () => "available", create });
    const out = await routeLocally("authorize $850 to @alexa", new AbortController().signal);
    expect(out).toBe("protocol");
    expect(create).toHaveBeenCalledOnce();
    expect(destroy).toHaveBeenCalledOnce();
  });

  it("unavailable model never creates a session", async () => {
    const create = vi.fn();
    vi.stubGlobal("LanguageModel", { availability: async () => "unavailable", create });
    expect(await canRouteLocally()).toBe(false);
    const out = await routeLocally("anything", new AbortController().signal);
    expect(out).toBeNull();
    expect(create).not.toHaveBeenCalled();
  });

  it("unknown screen answer returns null", async () => {
    const destroy = vi.fn();
    const prompt = vi.fn().mockResolvedValue(JSON.stringify({ screen: "settings" }));
    vi.stubGlobal("LanguageModel", {
      availability: async () => "available",
      create: async () => ({ prompt, destroy }),
    });
    const out = await routeLocally("hello", new AbortController().signal);
    expect(out).toBeNull();
    expect(destroy).toHaveBeenCalledOnce();
  });

  it("missing LanguageModel global returns null", async () => {
    vi.stubGlobal("LanguageModel", undefined);
    expect(await canRouteLocally()).toBe(false);
    expect(await routeLocally("hello", new AbortController().signal)).toBeNull();
  });
});
