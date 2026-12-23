// Where the cards of the "대시보드" sit, and which are shown. A card is a box on a 12-column grid (x, y, width, height in
// grid cells). Cards never overlap: after every change the others make room and everything floats up to close gaps
// (`settle`). The choice is kept on this PC only. Pure functions apart from the saved choice; no DOM.

export interface Box { x: number; y: number; w: number; h: number }
export interface Spec { id: string; min: { w: number; h: number }; def: Box }
/** `sized`: cards whose height the person set (the others that follow their content keep doing so). */
export interface Saved { boxes: Record<string, Box>; shown: string[]; sized: string[] }

export const COLS = 12;
const KEY = "ess.dashLayout"; // the dashboard's; other boards pass their own

const clamp = (n: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, n));
const isBox = (b: unknown): b is Box => !!b && typeof b === "object" && ["x", "y", "w", "h"].every((k) => Number.isFinite((b as Record<string, unknown>)[k]));

/** A box brought inside the grid and above its minimum size. */
export function fit(spec: Spec, b: Box): Box {
  const w = clamp(Math.round(b.w), spec.min.w, COLS);
  const h = Math.max(spec.min.h, Math.round(b.h));
  return { x: clamp(Math.round(b.x), 0, COLS - w), y: Math.max(0, Math.round(b.y)), w, h };
}

const hit = (a: Box, b: Box) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/**
 * No overlaps, no gaps above a card. `anchor` (the card being dragged) keeps exactly the place it was given and the
 * others flow around it; without it the cards are taken top to bottom, left to right. Only `ids` are placed.
 */
export function settle(specs: Map<string, Spec>, boxes: Record<string, Box>, ids: readonly string[], anchor?: string): Record<string, Box> {
  const out: Record<string, Box> = { ...boxes };
  const placed: Box[] = [];
  const order = [...ids].sort((a, b) => (a === anchor ? -1 : b === anchor ? 1 : 0) || boxes[a].y - boxes[b].y || boxes[a].x - boxes[b].x);
  for (const id of order) {
    const b = fit(specs.get(id)!, boxes[id]);
    if (id !== anchor) {
      b.y = 0;
      while (placed.some((p) => hit(p, b))) b.y++;
    }
    placed.push(b);
    out[id] = b;
  }
  return out;
}

/** Height in cells of the shown cards. */
export const rows = (boxes: Record<string, Box>, ids: readonly string[]) => Math.max(0, ...ids.map((id) => boxes[id].y + boxes[id].h));

export function defaults(specs: readonly Spec[], shown: readonly string[]): Saved {
  return { boxes: Object.fromEntries(specs.map((s) => [s.id, { ...s.def }])), shown: [...shown], sized: [] };
}

/** What was saved, brought in line with today's cards (new cards get their default place, vanished ones are dropped). */
export function load(specs: readonly Spec[], shownByDefault: readonly string[], key = KEY): Saved {
  const base = defaults(specs, shownByDefault);
  try {
    const raw = JSON.parse(localStorage.getItem(key) ?? "null") as { boxes?: Record<string, unknown>; shown?: unknown; sized?: unknown } | null;
    if (raw && typeof raw === "object") {
      for (const s of specs) if (raw.boxes && isBox(raw.boxes[s.id])) base.boxes[s.id] = fit(s, raw.boxes[s.id] as Box);
      if (Array.isArray(raw.shown)) base.shown = specs.map((s) => s.id).filter((id) => (raw.shown as unknown[]).includes(id));
      if (Array.isArray(raw.sized)) base.sized = specs.map((s) => s.id).filter((id) => (raw.sized as unknown[]).includes(id));
    }
  } catch { /* ignore */ }
  return base;
}
export function save(s: Saved, key = KEY) {
  try { localStorage.setItem(key, JSON.stringify(s)); } catch { /* ignore */ }
}
export function reset(key = KEY) {
  try { localStorage.removeItem(key); } catch { /* ignore */ }
}
