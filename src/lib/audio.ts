/* AgentShield tactile SFX — 100% Web Audio API, zero external assets.
   Muted until the user opts in (autoplay-policy safe). */

let ctx: AudioContext | null = null;
let enabled = false;

function ac(): AudioContext | null {
  if (!enabled || typeof window === "undefined") return null;
  try {
    const AC =
      window.AudioContext ??
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AC) return null;
    ctx ??= new AC();
    if (ctx.state === "suspended") void ctx.resume();
    return ctx;
  } catch {
    return null;
  }
}

export function setSfxEnabled(on: boolean): void {
  enabled = on;
  if (on) ac();
}
export const isSfxEnabled = (): boolean => enabled;

function note(
  freq: number,
  at: number,
  dur: number,
  peak: number,
  type: OscillatorType = "sine",
  glideTo?: number,
): void {
  const c = ac();
  if (!c) return;
  const t0 = c.currentTime + at;
  const osc = c.createOscillator();
  const g = c.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(freq, t0);
  if (glideTo) osc.frequency.exponentialRampToValueAtTime(glideTo, t0 + dur);
  g.gain.setValueAtTime(0, t0);
  g.gain.linearRampToValueAtTime(peak, t0 + 0.006);
  g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
  osc.connect(g).connect(c.destination);
  osc.start(t0);
  osc.stop(t0 + dur + 0.02);
}

/** 16ms hardware switch click — pads, toggles, chips. */
export function playClick(): void {
  note(2300, 0, 0.016, 0.07, "square");
}

/** Heavier tactile pad thump — attack triggers. */
export function playPadThump(): void {
  note(180, 0, 0.07, 0.1, "triangle", 120);
  note(1900, 0, 0.02, 0.05, "square");
}

/** Low shield-deflection buzz + descending tone on 403 BLOCKED. */
export function playShieldDeflect(): void {
  note(140, 0, 0.22, 0.11, "sawtooth", 90);
  note(196, 0.05, 0.16, 0.06, "sawtooth", 130);
  note(520, 0.22, 0.1, 0.05, "square", 320);
}

/** Crisp ascending harmonic chime on 200 CLEARED. */
export function playClearedChime(): void {
  note(523.25, 0, 0.12, 0.09, "triangle");
  note(659.25, 0.1, 0.12, 0.09, "triangle");
  note(1046.5, 0.2, 0.24, 0.1, "triangle");
}

/** Single gate-pass tick — the cascade lighting up. */
export function playGateTick(): void {
  note(1320, 0, 0.03, 0.05, "square");
}

/** Kill-switch arm warning — dual alert blip. */
export function playArmAlert(): void {
  note(760, 0, 0.09, 0.08, "square");
  note(760, 0.14, 0.09, 0.08, "square");
}
