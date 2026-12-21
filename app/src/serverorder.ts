// The order of the servers in the lists: by name until the person moves one (press and hold it, then drag).
// Kept on this PC like the order of the menu; a server nobody has moved stays after the moved ones, by name.
import type { Server } from "./api";

const KEY = "ess.serverOrder";
let cache: Map<string, number> | null = null;

function read(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "[]") as unknown;
    if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string");
  } catch { /* nothing saved */ }
  return [];
}

function index(): Map<string, number> {
  if (!cache) cache = new Map(read().map((id, i) => [id, i]));
  return cache;
}

/** Sort comparator: the moved servers in the order they were put, then the rest by name. */
export function byManual(a: Server, b: Server): number {
  const o = index();
  const ia = o.get(a.id), ib = o.get(b.id);
  if (ia !== undefined && ib !== undefined) return ia - ib;
  if (ia !== undefined) return -1;
  if (ib !== undefined) return 1;
  return a.name.localeCompare(b.name);
}

/** Put `id` before `beforeId` (null = after the last of `siblings`) among `all`, and remember the whole order. */
export function moveServer(all: Server[], siblings: string[], id: string, beforeId: string | null) {
  const ids = [...all].sort(byManual).map((s) => s.id).filter((x) => x !== id);
  let at: number;
  if (beforeId) at = ids.indexOf(beforeId);
  else {
    const last = siblings.filter((x) => x !== id).map((x) => ids.indexOf(x)).reduce((m, i) => Math.max(m, i), -1);
    at = last + 1;
  }
  ids.splice(at < 0 ? ids.length : at, 0, id);
  try { localStorage.setItem(KEY, JSON.stringify(ids)); } catch { /* the order just is not kept */ }
  cache = null;
}

/** The server a row (or the box of a 경유 서버 with its servers inside) stands for. */
const entryId = (el: HTMLElement): string | undefined => (el.matches(".server") ? el.dataset.id : el.querySelector<HTMLElement>(":scope > .server")?.dataset.id);

let justDragged = false;

/**
 * Press and hold a row (about 0.4 s) and drag it up or down among the rows next to it. `parent` holds the rows;
 * `onDrop` gets the server that was moved and the one it now stands before (null = last).
 */
export function attachServerDrag(row: HTMLElement, id: string, parent: () => HTMLElement, onDrop: (id: string, beforeId: string | null, siblings: string[]) => void) {
  row.addEventListener("click", (e) => { if (justDragged) { e.stopPropagation(); e.preventDefault(); } }, true);
  row.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0 || (ev.target as HTMLElement).closest("button, input, select, textarea")) return;
    const startX = ev.clientX, startY = ev.clientY;
    let dragging = false, moved = false;
    const entries = () => [...parent().children].filter((x): x is HTMLElement => x instanceof HTMLElement && (x.matches(".server") || x.matches(".bgroup")) && !!entryId(x));
    const rowOf = (x: HTMLElement) => (x.matches(".server") ? x : x.querySelector<HTMLElement>(":scope > .server")!);
    const slotAt = (y: number): HTMLElement | null => {
      for (const x of entries()) {
        if (entryId(x) === id) continue;
        const r = rowOf(x).getBoundingClientRect();
        if (y < r.top + r.height / 2) return x;
      }
      return null;
    };
    const mark = (before: HTMLElement | null) => {
      for (const x of entries()) rowOf(x).classList.remove("srv-drop-before", "srv-drop-after");
      const list = entries().filter((x) => entryId(x) !== id);
      if (before) rowOf(before).classList.add("srv-drop-before"); else if (list.length) rowOf(list[list.length - 1]).classList.add("srv-drop-after");
    };
    let timer: number | undefined = window.setTimeout(() => {
      dragging = true;
      justDragged = true;
      row.classList.add("srv-lift");
      document.body.classList.add("srv-sorting");
      try { row.setPointerCapture(ev.pointerId); } catch { /* ignore */ }
    }, 380);
    const move = (e: PointerEvent) => {
      const far = Math.hypot(e.clientX - startX, e.clientY - startY) > 6;
      if (!dragging) { if (far) done(false); return; } // an ordinary click, drag of text or scroll
      if (far) moved = true;
      row.style.transform = `translateY(${e.clientY - startY}px)`;
      mark(slotAt(e.clientY));
    };
    const done = (drop: boolean, e?: PointerEvent) => {
      window.clearTimeout(timer); timer = undefined;
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); window.removeEventListener("pointercancel", cancel);
      if (!dragging) return;
      const list = entries();
      const before = drop && e && moved ? slotAt(e.clientY) : undefined;
      row.classList.remove("srv-lift"); row.style.transform = "";
      document.body.classList.remove("srv-sorting");
      for (const x of list) rowOf(x).classList.remove("srv-drop-before", "srv-drop-after");
      if (before !== undefined) onDrop(id, before ? entryId(before)! : null, list.map((x) => entryId(x)!));
      // the click that follows a real move must not connect or select; a held press that did not move is a plain click
      if (moved) window.setTimeout(() => { justDragged = false; }, 0); else justDragged = false;
    };
    const up = (e: PointerEvent) => done(true, e);
    const cancel = () => done(false);
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up); window.addEventListener("pointercancel", cancel);
  });
}
