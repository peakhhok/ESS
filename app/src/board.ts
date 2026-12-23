// Cards that are arranged by hand, shared by "대시보드", "일괄 점검" and (the gesture only) "서버 상태": press and hold
// a card to move it, drag its bottom-right corner (or the right / bottom edge) to resize it. "카드 편집" is only for
// taking cards off and bringing them back. The arrangement is kept on this PC (see dashlayout.ts).

import * as lay from "./dashlayout";
import { t } from "./i18n";
import { clear, h } from "./util";

/** How long a press must be held before the card comes loose. */
export const HOLD_MS = 350;

/**
 * One press on a card. With `hold` 0 the drag starts at once (resize handles, edit mode). Otherwise the card comes
 * loose only if the press is held still that long: a click, a scroll or a text selection made straight away stays
 * what it was. `end(moved)` is called only when the card had come loose.
 */
export function holdDrag(el: HTMLElement, ev: PointerEvent, o: { hold: number; lift: () => void; move: (dx: number, dy: number) => void; end: (moved: boolean) => void }) {
  const sx = ev.clientX, sy = ev.clientY;
  let lifted = false, moved = false, done = false;
  const lift = () => { lifted = true; window.getSelection()?.removeAllRanges(); document.body.classList.add("card-dragging"); o.lift(); };
  const noSelect = (e: Event) => { if (lifted) e.preventDefault(); };
  const move = (e: PointerEvent) => {
    const dx = e.clientX - sx, dy = e.clientY - sy;
    if (!lifted) { if (Math.hypot(dx, dy) > 6) finish(); return; }
    if (!moved) {
      if (Math.hypot(dx, dy) < 3) return; // a held press that does not move is still a click
      moved = true;
      try { el.setPointerCapture(ev.pointerId); } catch { /* the window listeners are enough */ }
    }
    o.move(dx, dy);
  };
  const finish = () => {
    if (done) return;
    done = true;
    window.clearTimeout(timer);
    window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", finish); window.removeEventListener("pointercancel", finish);
    window.removeEventListener("selectstart", noSelect); window.removeEventListener("dragstart", noSelect);
    document.body.classList.remove("card-dragging");
    if (lifted) o.end(moved);
  };
  window.addEventListener("pointermove", move); window.addEventListener("pointerup", finish); window.addEventListener("pointercancel", finish);
  window.addEventListener("selectstart", noSelect); window.addEventListener("dragstart", noSelect);
  const timer = o.hold ? window.setTimeout(lift, o.hold) : undefined;
  if (!o.hold) lift();
}

/** A press on a scroll bar scrolls: it never moves the card. */
export function onScrollbar(ev: PointerEvent): boolean {
  const el = ev.target as HTMLElement;
  const r = el.getBoundingClientRect();
  return (el.scrollHeight > el.clientHeight && ev.clientX - r.left > el.clientLeft + el.clientWidth)
    || (el.scrollWidth > el.clientWidth && ev.clientY - r.top > el.clientTop + el.clientHeight);
}

export interface Card {
  id: string;
  title: string;
  el: HTMLElement;
  min: [number, number];
  /** x, y, width, height in grid cells */
  def: [number, number, number, number];
  /** the height follows what is in the card until the person sets one */
  fit?: boolean;
}

const CELL_H = 24, GAP = 12, STACK_BELOW = 860;

/** `stackBelow`: below this width the cards are a plain column (a board inside a narrower pane passes less). */
export function createBoard(o: { key: string; cards: Card[]; shown: readonly string[]; available?: (id: string) => boolean; stackBelow?: number }) {
  const specs: lay.Spec[] = o.cards.map((c) => ({ id: c.id, min: { w: c.min[0], h: c.min[1] }, def: { x: c.def[0], y: c.def[1], w: c.def[2], h: c.def[3] } }));
  const specOf = new Map(specs.map((s) => [s.id, s]));
  let saved = lay.load(specs, o.shown, o.key);
  let editing = false, dragging = false, justDragged = false;
  const avail = o.available ?? (() => true);
  const visible = () => saved.shown.filter(avail);

  const board = h("div", { class: "dbboard" });
  const ghost = h("div", { class: "dbw-ghost", hidden: true });
  const slots = new Map<string, HTMLElement>();
  for (const c of o.cards) {
    slots.set(c.id, h("div", { class: `dbw${c.fit ? " fit" : ""}`, "data-w": c.id },
      h("div", { class: "dbw-body" }, c.el),
      h("div", { class: "dbw-edit" }, h("span", { class: "dbw-name" }, c.title), h("button", { class: "dbw-x", type: "button", title: t("이 카드 숨기기"), onclick: (e: Event) => { e.stopPropagation(); hide(c.id); } }, "✕")),
      h("div", { class: "dbw-rz r", title: t("끌어서 크기 조절") }), h("div", { class: "dbw-rz b", title: t("끌어서 크기 조절") }), h("div", { class: "dbw-rz c", title: t("끌어서 크기 조절") })));
  }
  board.append(...o.cards.map((c) => slots.get(c.id)!), ghost);

  const stacked = () => board.clientWidth < (o.stackBelow ?? STACK_BELOW);
  const pitch = () => { const col = (board.clientWidth - GAP * (lay.COLS - 1)) / lay.COLS; return { col, px: col + GAP, py: CELL_H + GAP }; };
  const place = (el: HTMLElement, b: lay.Box) => {
    const m = pitch();
    el.style.left = `${b.x * m.px}px`; el.style.top = `${b.y * m.py}px`;
    el.style.width = `${b.w * m.col + (b.w - 1) * GAP}px`; el.style.height = `${b.h * CELL_H + (b.h - 1) * GAP}px`;
  };
  function applyLayout(boxes: Record<string, lay.Box>, skip?: string) {
    const ids = visible();
    for (const c of o.cards) slots.get(c.id)!.hidden = !ids.includes(c.id);
    board.classList.toggle("stack", stacked());
    if (stacked()) {
      for (const sl of slots.values()) { const st = sl.style; st.left = st.top = st.width = st.height = ""; }
      board.style.height = "";
      // the cards in reading order; moved only when the order is wrong, so a field being typed in keeps the cursor
      const want = [...ids].sort((a, b) => boxes[a].y - boxes[b].y || boxes[a].x - boxes[b].x);
      const now = [...board.children].map((e) => (e as HTMLElement).dataset.w).filter((id): id is string => !!id && ids.includes(id));
      if (want.join() !== now.join()) { want.forEach((id) => board.append(slots.get(id)!)); board.append(ghost); }
      return;
    }
    for (const id of ids) if (id !== skip) place(slots.get(id)!, boxes[id]);
    board.style.height = `${Math.max(1, lay.rows(boxes, ids)) * (CELL_H + GAP) - GAP}px`;
  }
  const relayout = () => { saved.boxes = lay.settle(specOf, saved.boxes, visible()); applyLayout(saved.boxes); };

  /** Cards that follow their content: give each the height its content needs at the width it has now. */
  function refit() {
    if (!board.isConnected || dragging || stacked()) return;
    let changed = false;
    for (const c of o.cards) {
      if (!c.fit || saved.sized.includes(c.id) || !visible().includes(c.id)) continue;
      const sl = slots.get(c.id)!;
      sl.classList.add("measuring");
      const px = (sl.firstElementChild as HTMLElement).offsetHeight;
      sl.classList.remove("measuring");
      const rows = Math.max(c.min[1], Math.ceil((px + GAP) / (CELL_H + GAP)));
      if (px && saved.boxes[c.id].h !== rows) { saved.boxes[c.id] = { ...saved.boxes[c.id], h: rows }; changed = true; }
    }
    if (changed) relayout();
  }
  let queued = false;
  const refitSoon = () => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; refit(); }); };
  if (o.cards.some((c) => c.fit)) {
    const watch = new MutationObserver(refitSoon);
    for (const c of o.cards) if (c.fit) watch.observe(c.el, { childList: true, subtree: true, characterData: true });
  }
  // only a change of width moves cards about: the board's own height changes while one is being dragged
  let width = -1;
  new ResizeObserver(() => {
    if (!board.isConnected || board.clientWidth === width) return;
    width = board.clientWidth;
    applyLayout(saved.boxes);
    refitSoon();
  }).observe(board);

  const hide = (id: string) => { saved.shown = saved.shown.filter((x) => x !== id); lay.save(saved, o.key); relayout(); paintTools(); };
  const show = (id: string) => {
    if (!saved.shown.includes(id)) saved.shown.push(id);
    // a card that comes back goes to the bottom, where it does not push the others about
    saved.boxes[id] = { ...saved.boxes[id], y: lay.rows(saved.boxes, visible().filter((x) => x !== id)), x: 0 };
    lay.save(saved, o.key); relayout(); paintTools(); refit();
    slots.get(id)?.scrollIntoView({ block: "nearest" });
  };

  function startDrag(id: string, mode: "move" | "resize", ev: PointerEvent, axis: "xy" | "x" | "y" = "xy") {
    if (stacked() || ev.button !== 0) return;
    // while arranging, a press moves the card at once; otherwise it has to be held, and fields and buttons stay theirs
    const hold = mode === "move" && !editing ? HOLD_MS : 0;
    if (hold && ((ev.target as HTMLElement).closest("input, textarea, select, a, .btn, .link") || onScrollbar(ev))) return;
    if (!hold) ev.preventDefault();
    const el = slots.get(id)!, spec = specOf.get(id)!, m = pitch(), from = { ...saved.boxes[id] };
    let trial = saved.boxes;
    holdDrag(el, ev, {
      hold,
      lift: () => { dragging = true; el.classList.add("dragging"); board.classList.add("busy"); },
      move: (dx, dy) => {
        let want: lay.Box;
        if (mode === "move") {
          el.style.left = `${from.x * m.px + dx}px`; el.style.top = `${Math.max(0, from.y * m.py + dy)}px`;
          want = { ...from, x: from.x + dx / m.px, y: from.y + dy / m.py };
        } else {
          const rx = axis === "y" ? 0 : dx, ry = axis === "x" ? 0 : dy;
          el.style.width = `${Math.max(spec.min.w * m.col, from.w * m.col + (from.w - 1) * GAP + rx)}px`;
          el.style.height = `${Math.max(spec.min.h * CELL_H, from.h * CELL_H + (from.h - 1) * GAP + ry)}px`;
          want = { ...from, w: from.w + rx / m.px, h: from.h + ry / m.py };
        }
        trial = lay.settle(specOf, { ...saved.boxes, [id]: lay.fit(spec, want) }, visible(), id);
        applyLayout(trial, id);
        place(ghost, trial[id]); ghost.hidden = false;
      },
      end: (moved) => {
        dragging = false;
        el.classList.remove("dragging"); board.classList.remove("busy"); ghost.hidden = true;
        if (!moved) return;
        justDragged = true; window.setTimeout(() => { justDragged = false; }, 60);
        saved.boxes = lay.settle(specOf, trial, visible());
        // a height set by hand stays; changing only the width leaves the height to the content
        if (mode === "resize" && axis !== "x" && !saved.sized.includes(id)) saved.sized.push(id);
        lay.save(saved, o.key); applyLayout(saved.boxes); refit();
      },
    });
  }
  for (const c of o.cards) {
    const sl = slots.get(c.id)!;
    sl.addEventListener("pointerdown", (e) => { if (!(e.target as HTMLElement).closest(".dbw-rz, .dbw-x")) startDrag(c.id, "move", e); });
    sl.querySelector(".dbw-rz.r")!.addEventListener("pointerdown", (e) => startDrag(c.id, "resize", e as PointerEvent, "x"));
    sl.querySelector(".dbw-rz.b")!.addEventListener("pointerdown", (e) => startDrag(c.id, "resize", e as PointerEvent, "y"));
    sl.querySelector(".dbw-rz.c")!.addEventListener("pointerdown", (e) => startDrag(c.id, "resize", e as PointerEvent, "xy"));
    // the click that ends a drag must not open anything
    sl.addEventListener("click", (e) => { if (justDragged) { e.stopPropagation(); e.preventDefault(); } }, true);
  }

  // the tool strip next to the title: take cards off / put them back / the standard arrangement
  const tools = h("span", { class: "db-tools" });
  function paintTools() {
    clear(tools);
    board.classList.toggle("editing", editing);
    if (!editing) {
      tools.append(h("button", { class: "btn small", type: "button", "data-act": "edit", title: t("카드를 숨기거나 더 꺼냅니다. 옮기기는 카드를 꾹 눌러 끌고, 크기는 오른쪽 아래 모서리를 끌면 됩니다(편집을 켜지 않아도 됩니다)."), onclick: () => { editing = true; paintTools(); } }, t("✎ 카드 편집")));
      return;
    }
    const hidden = o.cards.filter((c) => avail(c.id) && !saved.shown.includes(c.id));
    const add = h("select", { class: "db-add", "aria-label": t("카드 추가"), disabled: !hidden.length, onchange: () => { if (add.value) show(add.value); } },
      h("option", { value: "" }, hidden.length ? t("＋ 카드 추가…") : t("숨긴 카드 없음")), ...hidden.map((c) => h("option", { value: c.id }, c.title))) as HTMLSelectElement;
    tools.append(add,
      h("button", { class: "btn small ghost", type: "button", "data-act": "reset", onclick: () => { lay.reset(o.key); saved = lay.load(specs, o.shown, o.key); relayout(); paintTools(); refit(); } }, t("기본 배치로")),
      h("button", { class: "btn small primary", type: "button", "data-act": "done", onclick: () => { editing = false; paintTools(); } }, t("완료")));
  }
  paintTools();

  return { el: board, tools, relayout };
}
