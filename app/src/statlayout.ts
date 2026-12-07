// Where the cards of the "서버 상태" page sit. A card is a box on a 12-column grid (x, y, width,
// height in grid cells); the layout is edited by dragging and resizing, and kept on this PC only.
// Cards never overlap: after every change the others are moved out of the way and everything floats
// up to close gaps (`settle`). Pure functions, no DOM.

export const CARD_IDS = ["cpu", "mem", "temp", "disk", "net", "procs"] as const;
export type CardId = (typeof CARD_IDS)[number];
export interface Box { x: number; y: number; w: number; h: number }
export type Layout = Record<CardId, Box>;

export const COLS = 12;
/** Smallest a card may be made (cells). */
export const MIN: Record<CardId, { w: number; h: number }> = {
  cpu: { w: 3, h: 5 }, mem: { w: 3, h: 5 }, temp: { w: 3, h: 4 }, disk: { w: 3, h: 3 }, net: { w: 3, h: 5 }, procs: { w: 4, h: 6 },
};
export const DEFAULT_LAYOUT: Layout = {
  cpu: { x: 0, y: 0, w: 4, h: 10 },
  mem: { x: 4, y: 0, w: 4, h: 8 },
  temp: { x: 8, y: 0, w: 4, h: 10 },
  disk: { x: 4, y: 8, w: 4, h: 5 },
  net: { x: 0, y: 10, w: 4, h: 8 },
  procs: { x: 0, y: 18, w: 12, h: 12 },
};

const KEY = "ess.statusLayout";
const clamp = (n: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, n));
const isBox = (b: unknown): b is Box => !!b && typeof b === "object" && ["x", "y", "w", "h"].every((k) => Number.isFinite((b as Record<string, unknown>)[k]));

/** A box brought inside the grid and above its minimum size. */
export function fit(id: CardId, b: Box): Box {
  const w = clamp(Math.round(b.w), MIN[id].w, COLS);
  const h = Math.max(MIN[id].h, Math.round(b.h));
  return { x: clamp(Math.round(b.x), 0, COLS - w), y: Math.max(0, Math.round(b.y)), w, h };
}

const hit = (a: Box, b: Box) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/**
 * No overlaps, no gaps above a card. `anchor` (the card being dragged) keeps exactly the place it
 * was given and the others flow around it; without it the cards are taken top to bottom, left to right.
 */
export function settle(layout: Layout, ids: readonly CardId[], anchor?: CardId): Layout {
  const out: Layout = { ...layout };
  const placed: Box[] = [];
  const order = [...ids].sort((a, b) => (a === anchor ? -1 : b === anchor ? 1 : 0) || layout[a].y - layout[b].y || layout[a].x - layout[b].x);
  for (const id of order) {
    const b = fit(id, layout[id]);
    if (id !== anchor) {
      b.y = 0;
      while (placed.some((p) => hit(p, b))) b.y++;
    }
    placed.push(b);
    out[id] = b;
  }
  return out;
}

export function loadLayout(): Layout {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? "null") as Record<string, unknown> | null;
    if (raw && typeof raw === "object") {
      const l = { ...DEFAULT_LAYOUT };
      for (const id of CARD_IDS) if (isBox(raw[id])) l[id] = fit(id, raw[id] as Box);
      return l;
    }
  } catch { /* ignore */ }
  return { ...DEFAULT_LAYOUT };
}
export function saveLayout(l: Layout) {
  try { localStorage.setItem(KEY, JSON.stringify(l)); } catch { /* ignore */ }
}
export function resetLayout() {
  try { localStorage.removeItem(KEY); } catch { /* ignore */ }
}

/** Total height in cells of the visible cards. */
export const rows = (layout: Layout, ids: readonly CardId[]) => Math.max(0, ...ids.map((id) => layout[id].y + layout[id].h));
