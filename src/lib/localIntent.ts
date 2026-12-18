const screens = ["audit", "protocol", "mandate", "lookup", "killswitch"] as const;
type Screen = typeof screens[number];
type LocalModel = {
  availability(): Promise<string>;
  create(opts: { signal: AbortSignal }): Promise<{
    prompt(text: string, opts: { signal: AbortSignal; responseConstraint: object }): Promise<string>;
    destroy(): void;
  }>;
};
const model = () => (globalThis as typeof globalThis & { LanguageModel?: LocalModel }).LanguageModel;
export async function canRouteLocally() {
  try {
    return await model()?.availability() === "available";
  } catch {
    return false;
  }
}
export async function routeLocally(text: string, signal: AbortSignal): Promise<Screen | null> {
  const api = model();
  if (!api || signal.aborted || !(await canRouteLocally())) return null;
  const session = await api.create({ signal });
  try {
    const raw = await session.prompt(
      `Choose a screen only. audit: identity or history; protocol: proposed payment; mandate: spending limits; lookup: verify a named payee; killswitch: view the stop controls. Request: ${JSON.stringify(text.slice(0, 600))}`,
      {
        signal,
        responseConstraint: {
          type: "object",
          properties: { screen: { type: "string", enum: [...screens] } },
          required: ["screen"],
          additionalProperties: false,
        },
      },
    );
    const { screen } = JSON.parse(raw);
    return screens.includes(screen) ? screen : null;
  } finally {
    session.destroy();
  }
}
