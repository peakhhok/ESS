// Terminal split screen: the whole layout lives in this one small model (no DOM, no sessions).
//
// Two panes at most. `first` is the left / upper pane, `second` the right / lower one, `ratio` is the share
// of the room the first pane gets. workspace.ts draws it and asks for changes through `splitSession()`;
// a later drag-to-snap gesture only has to call that same function.

export type SplitDir = "right" | "down";

export interface SplitState {
  dir: SplitDir;
  first: string;
  second: string;
  /** Share of the first pane, 0..1 (the user's wish; the drawn value is clamped to the minimum pane size). */
  ratio: number;
}

/** Smallest a pane may get, in pixels (about 25 columns / 5 rows of the terminal font). */
export const MIN_PANE_PX: Record<SplitDir, number> = { right: 220, down: 110 };

/** Keep both panes at least `minPx` big. When there is not even room for two, split evenly. */
export function clampRatio(ratio: number, totalPx: number, minPx: number): number {
  if (!Number.isFinite(ratio)) return 0.5;
  if (totalPx <= 0) return Math.min(0.95, Math.max(0.05, ratio));
  if (totalPx < minPx * 2) return 0.5;
  const lo = minPx / totalPx;
  return Math.min(1 - lo, Math.max(lo, ratio));
}

export class SplitLayout {
  private cur: SplitState | null = null;

  get state(): SplitState | null { return this.cur; }

  /** Start (or replace) the split. Returns false for a nonsense request (the same session twice). */
  set(dir: SplitDir, first: string, second: string, ratio = 0.5): boolean {
    if (first === second) return false;
    this.cur = { dir, first, second, ratio };
    return true;
  }

  clear() { this.cur = null; }

  has(id: string): boolean { return this.cur !== null && (this.cur.first === id || this.cur.second === id); }

  /** The session sharing the screen with `id`, if there is one. */
  partnerOf(id: string): string | null {
    const s = this.cur;
    if (!s) return null;
    return s.first === id ? s.second : s.second === id ? s.first : null;
  }

  /** A session is gone: the split ends. Returns true if it was part of the split. */
  drop(id: string): boolean {
    if (!this.has(id)) return false;
    this.cur = null;
    return true;
  }

  setRatio(ratio: number) {
    if (this.cur && Number.isFinite(ratio)) this.cur.ratio = Math.min(0.95, Math.max(0.05, ratio));
  }

  /** The sessions that are on screen when `activeId` is in front: both panes if it belongs to the split, else just it. */
  visible(activeId: string | null): string[] {
    if (activeId === null) return [];
    const s = this.cur;
    return s && this.has(activeId) ? [s.first, s.second] : [activeId];
  }
}
