// 🗺 구성도: the user's own picture of the network. Blocks (switch, router, firewall, server…) are dragged onto a free
// canvas, joined by cables, and each one carries notes (IP, model, place, memo) and, for a switch, the COM settings
// its "연결" button opens in the 스위치 page. It is only a drawing: nothing here talks to a device.
import { api, type DiagKind, type DiagLink, type DiagNode, type Overview } from "./api";
import { t } from "./i18n";
import { changed as saveSoon, diagram, flushDiagram, loadDiagram, newId } from "./netdiagram";
import { clear, h } from "./util";

const GRID = 10;
/** The drawing has no fixed size: it always reaches this far past the right-most / lowest block, and at least fills the window. */
const MARGIN = 600;
const NODE_W = 120, NODE_H = 64;

const KINDS: { kind: DiagKind; icon: string; label: string }[] = [
  { kind: "switch", icon: "🔀", label: "스위치" },
  { kind: "router", icon: "📡", label: "라우터" },
  { kind: "firewall", icon: "🧱", label: "방화벽" },
  { kind: "server", icon: "🖥", label: "서버" },
  { kind: "pc", icon: "💻", label: "PC" },
  { kind: "ap", icon: "📶", label: "무선 AP" },
  { kind: "other", icon: "📦", label: "기타" },
  { kind: "label", icon: "🏷", label: "글상자" },
  { kind: "zone", icon: "⬚", label: "구역" },
];
const info = (k: DiagKind) => KINDS.find((x) => x.kind === k) ?? KINDS[6];

type Sel = { type: "node"; id: string } | { type: "link"; id: string } | null;
let sel: Sel = null;
/** several blocks picked together by dragging a box over empty space (more than one, else it is `sel`). */
let multi: string[] = [];
let linkMode = false;
let linkFrom: string | null = null;
/** what Ctrl+C / Ctrl+X took (kept while the page is repainted or reopened). */
let clip: { nodes: DiagNode[]; links: DiagLink[] } | null = null;
let pasteN = 0;
/** Ctrl + mouse wheel zoom of the drawing (1 = 100%); kept while the page is repainted. */
let zoom = 1;
const ZOOM_MIN = 0.4, ZOOM_MAX = 2;

export interface NetmapNav { connect: (node: DiagNode) => void }

const snap = (v: number) => Math.round(v / GRID) * GRID;

export function renderNetmap(container: HTMLElement, ov: Overview, nav: NetmapNav) {
  clear(container);
  const page = h("div", { class: "page nm" });
  container.append(page);
  page.append(h("div", { class: "muted" }, t("로딩 중…")));
  void loadDiagram(ov).then(() => build(page, nav)).catch((e) => { clear(page); page.append(h("div", { class: "callout bad" }, String(e))); });
}

function build(page: HTMLElement, nav: NetmapNav) {
  clear(page);
  const d = diagram();
  const world = h("div", { class: "nm-world" });
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "nm-links");
  const sizer = h("div", { class: "nm-sizer" }, world);
  const canvas = h("div", { class: "nm-canvas" }, sizer);
  // the drawing grows with the blocks (no scroll bars; right-drag and the wheel move the picture)
  const fit = () => {
    let r = 0, b = 0;
    for (const n of d.nodes) { const sz = size(n); r = Math.max(r, n.x + sz.w); b = Math.max(b, n.y + sz.h); }
    const mw = Math.max(MARGIN, canvas.clientWidth / zoom), mh = Math.max(MARGIN, canvas.clientHeight / zoom); // room enough to put any block in the middle of the window
    const w = Math.max(Math.ceil(canvas.clientWidth / zoom), Math.ceil(r + mw)), hh = Math.max(Math.ceil(canvas.clientHeight / zoom), Math.ceil(b + mh));
    world.style.width = `${w}px`; world.style.height = `${hh}px`;
    svg.setAttribute("width", String(w)); svg.setAttribute("height", String(hh));
    sizer.style.width = `${w * zoom}px`; sizer.style.height = `${hh * zoom}px`;
  };
  const applyZoom = () => {
    world.style.transform = `scale(${zoom})`;
    fit();
    const z = bar.querySelector('[data-act="zoom"]'); if (z) z.textContent = `🔍 ${Math.round(zoom * 100)}%`;
  };
  const panel = h("div", { class: "nm-panel" });
  const bar = h("div", { class: "nm-bar" });
  page.append(h("div", { class: "nm-head" }, h("h2", {}, t("🗺 구성도")), h("div", { class: "muted" }, t("우리 기관의 네트워크 장비를 미리 그려 두는 화면입니다. 블록을 끌어다 놓고, 누르면 IP·메모를 적을 수 있습니다. 빈 곳을 끌면 여러 블록을 한꺼번에 고르고, 빈 곳을 우클릭한 채 끌면 화면이 움직이며, 블록을 우클릭한 채 다른 블록으로 끌면(또는 두 블록을 차례로 우클릭하면) 선이 이어집니다. 그림일 뿐 장비에는 아무것도 보내지 않습니다."))), bar, h("div", { class: "nm-main" }, canvas, panel));

  // undo / redo: every change takes a snapshot of the drawing; quick successive changes (typing, nudging) share one step
  const snapState = () => JSON.stringify({ nodes: d.nodes, links: d.links });
  let hist: string[] = [snapState()], hi = 0, lastPush = 0;
  const changed = () => {
    const s = snapState();
    if (s !== hist[hi]) {
      const now = Date.now();
      if (now - lastPush < 350 && hi > 0) hist[hi] = s;
      else { hist.length = hi + 1; hist.push(s); hi++; if (hist.length > 100) { hist.shift(); hi--; } }
      lastPush = now;
    }
    saveSoon();
  };
  const goHist = (i: number) => {
    if (i < 0 || i >= hist.length) return;
    const o = JSON.parse(hist[i]) as { nodes: DiagNode[]; links: DiagLink[] };
    hi = i; lastPush = 0;
    d.nodes = o.nodes; d.links = o.links;
    if (sel && !(sel.type === "node" ? o.nodes.some((n) => n.id === sel!.id) : o.links.some((l) => l.id === sel!.id))) sel = null;
    multi = multi.filter((id) => o.nodes.some((n) => n.id === id));
    saveSoon(); paint();
  };

  const nodeById = (id: string) => d.nodes.find((n) => n.id === id);
  const size = (n: DiagNode) => (n.kind === "zone" ? { w: n.w || 300, h: n.h || 180 } : n.kind === "label" ? { w: Math.max(60, (n.name.length || 3) * 14 + 16), h: 30 } : { w: NODE_W, h: NODE_H });
  const centre = (n: DiagNode) => { const s = size(n); return { x: n.x + s.w / 2, y: n.y + s.h / 2 }; };

  const isDevice = (n: DiagNode | undefined) => !!n && n.kind !== "label" && n.kind !== "zone";
  const connectNodes = (a: string, b: string) => {
    if (a === b || !isDevice(nodeById(a)) || !isDevice(nodeById(b))) return;
    const l: DiagLink = { id: newId(), a, b, a_port: "", b_port: "", note: "" };
    d.links.push(l); sel = { type: "link", id: l.id }; multi = []; changed();
  };
  const picked = (id: string) => (sel?.type === "node" && sel.id === id) || multi.includes(id);

  // ---------------------------------------------------------------- toolbar
  const addNode = (kind: DiagKind, x: number, y: number, zw = 300, zh = 180) => {
    const n: DiagNode = { id: newId(), kind, x: snap(Math.max(0, x)), y: snap(Math.max(0, y)), w: kind === "zone" ? zw : 0, h: kind === "zone" ? zh : 0, name: kind === "label" ? t("글상자") : kind === "zone" ? t("구역") : "", ip: "", model: "", location: "", note: "", port: "", baud: 0, sync_location: false };
    d.nodes.push(n);
    sel = { type: "node", id: n.id };
    changed(); paint();
    return n;
  };
  // A block added with a click goes to an empty spot, never on top of what is already drawn (a new zone laid over existing
  // blocks would swallow them: they would move with it and take its name). With a zone picked, it goes INSIDE that zone
  // (a zone added then is a zone within the zone); otherwise into the free part of the visible area, outside every zone.
  const freeSpot = (kind: DiagKind) => {
    const picked = sel?.type === "node" ? nodeById(sel.id) : undefined;
    const inside = picked && picked.kind === "zone" ? picked : undefined;
    let bw = kind === "zone" ? 300 : kind === "label" ? 80 : NODE_W, bh = kind === "zone" ? 180 : kind === "label" ? 30 : NODE_H;
    const rects = d.nodes.map((n) => ({ n, s: size(n) }));
    const clear = (x: number, y: number, inZone: boolean) => rects.every(({ n, s: sz }) =>
      x + bw + 10 <= n.x || n.x + sz.w + 10 <= x || y + bh + 10 <= n.y || n.y + sz.h + 10 <= y
      || (inZone && n.kind === "zone" && n.x <= x && n.y <= y && n.x + sz.w >= x + bw && n.y + sz.h >= y + bh));
    if (inside) {
      const zs = size(inside);
      if (kind === "zone") { bw = Math.max(120, Math.min(bw, zs.w - 30)); bh = Math.max(80, Math.min(bh, zs.h - 50)); }
      for (let y = inside.y + 30; y + bh <= inside.y + zs.h - 10; y += 10) for (let x = inside.x + 10; x + bw <= inside.x + zs.w - 10; x += 10) if (clear(x, y, true)) return { x, y, w: bw, h: bh };
    }
    const x0 = Math.max(0, Math.floor(canvas.scrollLeft / zoom)), y0 = Math.max(0, Math.floor(canvas.scrollTop / zoom));
    const vw = Math.max(bw + 40, Math.floor(canvas.clientWidth / zoom)), vh = Math.max(bh + 40, Math.floor(canvas.clientHeight / zoom));
    for (const inZone of [false, true]) {
      for (let y = y0 + 40; y + bh <= y0 + vh; y += 20) for (let x = x0 + 40; x + bw <= x0 + vw; x += 20) if (clear(x, y, inZone)) return { x, y, w: bw, h: bh };
    }
    // the visible area is full: put it to the right of everything drawn
    const right = rects.reduce((m, { n, s: sz }) => Math.max(m, n.x + sz.w), 0);
    return { x: right + 40, y: y0 + 40, w: bw, h: bh };
  };
  const toolbar = () => {
    clear(bar);
    for (const k of KINDS) {
      const b = h("button", { class: "btn small nm-pal", type: "button", "data-kind": k.kind, title: t("끌어다 놓거나 눌러서 추가합니다. 구역을 고른 채 누르면 그 구역 안에 들어갑니다") }, `${k.icon} ${t(k.label)}`);
      b.addEventListener("pointerdown", (ev) => paletteDrag(ev as PointerEvent, k.kind));
      bar.append(b);
    }
    bar.append(
      h("span", { class: "nm-sep" }),
      h("button", { class: `btn small${linkMode ? " primary" : ""}`, type: "button", "data-act": "link", title: t("장비 두 개를 차례로 누르면 선으로 잇습니다"), onclick: () => { linkMode = !linkMode; linkFrom = null; paint(); } }, linkMode ? t("🔗 선 잇기 (켜짐)") : t("🔗 선 잇기")),
      h("button", { class: "btn small ghost", type: "button", "data-act": "zoom", title: t("Ctrl + 마우스 휠로 확대·축소합니다. 누르면 100% 로 돌아갑니다"), onclick: () => zoomTo(1) }, `🔍 ${Math.round(zoom * 100)}%`));
  };

  function paletteDrag(ev: PointerEvent, kind: DiagKind) {
    if (ev.button !== 0) return;
    const sx = ev.clientX, sy = ev.clientY;
    let ghost: HTMLElement | null = null;
    const move = (e: PointerEvent) => {
      if (!ghost && Math.hypot(e.clientX - sx, e.clientY - sy) > 6) { ghost = h("div", { class: "nm-ghost" }, `${info(kind).icon} ${t(info(kind).label)}`); document.body.append(ghost); }
      if (ghost) { ghost.style.left = `${e.clientX + 8}px`; ghost.style.top = `${e.clientY + 8}px`; }
    };
    const up = (e: PointerEvent) => {
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      const r = canvas.getBoundingClientRect();
      const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
      if (ghost) { ghost.remove(); if (inside) addNode(kind, (e.clientX - r.left + canvas.scrollLeft) / zoom - NODE_W / 2, (e.clientY - r.top + canvas.scrollTop) / zoom - NODE_H / 2); }
      else { const fs = freeSpot(kind); addNode(kind, fs.x, fs.y, fs.w, fs.h); }; // a plain click
    };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  }

  // ---------------------------------------------------------------- canvas
  const drawLinks = () => {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    for (const l of d.links) {
      const a = nodeById(l.a), b = nodeById(l.b);
      if (!a || !b) continue;
      const pa = centre(a), pb = centre(b);
      const on = sel?.type === "link" && sel.id === l.id;
      for (const wide of [true, false]) {
        const line = document.createElementNS(svgNS, "line");
        line.setAttribute("x1", String(pa.x)); line.setAttribute("y1", String(pa.y)); line.setAttribute("x2", String(pb.x)); line.setAttribute("y2", String(pb.y));
        if (wide) { line.setAttribute("class", "nm-hit"); line.setAttribute("data-link", l.id); line.addEventListener("click", () => { sel = { type: "link", id: l.id }; paint(); }); }
        else line.setAttribute("class", `nm-line${on ? " on" : ""}`);
        svg.append(line);
      }
      for (const [text, p, q] of [[l.a_port, pa, pb], [l.b_port, pb, pa]] as [string, { x: number; y: number }, { x: number; y: number }][]) {
        if (!text) continue;
        const len = Math.hypot(q.x - p.x, q.y - p.y) || 1, k = Math.min(56, len / 3) / len;
        const tx = document.createElementNS(svgNS, "text");
        tx.setAttribute("x", String(p.x + (q.x - p.x) * k)); tx.setAttribute("y", String(p.y + (q.y - p.y) * k - 4)); tx.setAttribute("class", "nm-port"); tx.setAttribute("text-anchor", "middle");
        tx.textContent = text;
        svg.append(tx);
      }
    }
  };

  const nodeEl = (n: DiagNode) => {
    const s = size(n);
    const body = n.kind === "label" ? h("div", { class: "nm-label-t" }, n.name)
      : n.kind === "zone" ? h("div", { class: "nm-zone-t" }, n.name)
      : h("div", { class: "nm-n-in" }, h("div", { class: "nm-n-ic" }, info(n.kind).icon), h("div", { class: "nm-n-name" }, n.name || t(info(n.kind).label)), n.ip ? h("div", { class: "nm-n-ip mono" }, n.ip) : null);
    const el = h("div", { class: `nm-node k-${n.kind}${picked(n.id) ? " sel" : ""}${linkFrom === n.id ? " from" : ""}`, "data-id": n.id, "data-name": n.name, style: `left:${n.x}px;top:${n.y}px;width:${s.w}px;${n.kind === "label" ? "" : `height:${s.h}px`}` }, body);
    if (n.kind === "zone") el.append(h("div", { class: "nm-resize nm-resize-r" }), h("div", { class: "nm-resize nm-resize-b" }), h("div", { class: "nm-resize", title: t("끌어서 크기 조절") }));
    el.addEventListener("pointerdown", (ev) => nodePointer(ev as PointerEvent, n, el));
    el.addEventListener("contextmenu", (ev) => rightClick(ev, n));
    return el;
  };

  // right button: drag from one block to another (a cable), or right-click two blocks one after the other
  let rightDragged = false;
  function rightClick(ev: MouseEvent, n: DiagNode) {
    ev.preventDefault(); ev.stopPropagation();
    if (rightDragged) { rightDragged = false; return; }
    if (!isDevice(n)) return;
    if (!linkFrom) linkFrom = n.id;
    else if (linkFrom !== n.id) { connectNodes(linkFrom, n.id); linkFrom = null; }
    else linkFrom = null;
    paint();
  }
  function rightPointer(ev: PointerEvent, n: DiagNode) {
    rightDragged = false;
    if (!isDevice(n)) return;
    ev.stopPropagation();
    const sx = ev.clientX, sy = ev.clientY, from = centre(n), wr = world.getBoundingClientRect();
    let tmp: SVGLineElement | null = null;
    const move = (e: PointerEvent) => {
      if (!rightDragged && Math.hypot(e.clientX - sx, e.clientY - sy) < 6) return;
      rightDragged = true;
      if (!tmp) { tmp = document.createElementNS(svgNS, "line"); tmp.setAttribute("class", "nm-line tmp"); tmp.setAttribute("x1", String(from.x)); tmp.setAttribute("y1", String(from.y)); svg.append(tmp); }
      tmp.setAttribute("x2", String((e.clientX - wr.left) / zoom)); tmp.setAttribute("y2", String((e.clientY - wr.top) / zoom));
    };
    const up = (e: PointerEvent) => {
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      tmp?.remove();
      if (!rightDragged) return;
      const id = (document.elementFromPoint(e.clientX, e.clientY)?.closest(".nm-node") as HTMLElement | null)?.dataset.id;
      linkFrom = null;
      if (id && id !== n.id) connectNodes(n.id, id);
      paint();
    };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  }

  function nodePointer(ev: PointerEvent, n: DiagNode, el: HTMLElement) {
    if (ev.button === 2) return rightPointer(ev, n);
    if (ev.button !== 0) return;
    ev.stopPropagation();
    const grip = (ev.target as HTMLElement).closest(".nm-resize");
    const resizing = !!grip;
    const rzW = !grip || !grip.classList.contains("nm-resize-b"), rzH = !grip || !grip.classList.contains("nm-resize-r"); // right edge: width only, bottom edge: height only
    // a block that is part of the picked group drags the whole group
    const group = !resizing && multi.length > 1 && multi.includes(n.id) ? multi.map((id) => nodeById(id)).filter((x): x is DiagNode => !!x) : [n];
    // a zone carries what lies wholly inside it (devices, text boxes, smaller zones) when it is moved
    const carried: DiagNode[] = [];
    if (!resizing) {
      for (const z of group.filter((x) => x.kind === "zone")) {
        const zs = size(z);
        for (const o of d.nodes) {
          if (o === z || group.includes(o) || carried.includes(o)) continue;
          const os = size(o);
          if (o.x >= z.x && o.y >= z.y && o.x + os.w <= z.x + zs.w && o.y + os.h <= z.y + zs.h) carried.push(o);
        }
      }
    }
    const start = [...group, ...carried].map((g) => ({ g, x: g.x, y: g.y }));
    const sx = ev.clientX, sy = ev.clientY, ow = size(n).w, oh = size(n).h;
    let moved = false;
    const move = (e: PointerEvent) => {
      const dx = (e.clientX - sx) / zoom, dy = (e.clientY - sy) / zoom;
      if (!moved && Math.hypot(dx * zoom, dy * zoom) < 4) return;
      moved = true;
      if (linkMode) return;
      if (resizing) { n.w = rzW ? Math.max(80, snap(ow + dx)) : ow; n.h = rzH ? Math.max(60, snap(oh + dy)) : oh; el.style.width = `${n.w}px`; el.style.height = `${n.h}px`; }
      else {
        // one common step for everything that moves, kept inside the drawing area, so the blocks keep their places toward each other
        const cx = Math.max(...start.map((s) => -s.x), snap(dx));
        const cy = Math.max(...start.map((s) => -s.y), snap(dy));
        for (const s of start) {
          s.g.x = s.x + cx; s.g.y = s.y + cy;
          const e = s.g === n ? el : (world.querySelector(`.nm-node[data-id="${s.g.id}"]`) as HTMLElement | null);
          if (e) { e.style.left = `${s.g.x}px`; e.style.top = `${s.g.y}px`; }
        }
      }
      fit(); drawLinks();
    };
    const up = () => {
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      if (moved && !linkMode) { changed(); if (group.length === 1 && multi.length && !multi.includes(n.id)) { multi = []; paint(); } else if (sel && sel.type === "node") paintPanel(); return; }
      // a click
      if (linkMode && n.kind !== "label" && n.kind !== "zone") {
        if (!linkFrom) linkFrom = n.id;
        else if (linkFrom !== n.id) {
          const l: DiagLink = { id: newId(), a: linkFrom, b: n.id, a_port: "", b_port: "", note: "" };
          d.links.push(l); linkFrom = null; sel = { type: "link", id: l.id }; changed();
        } else linkFrom = null;
        paint(); return;
      }
      sel = { type: "node", id: n.id }; multi = []; paint();
    };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  }

  // drag a box over empty space to pick every block it touches
  canvas.addEventListener("contextmenu", (ev) => { ev.preventDefault(); if (linkFrom) { linkFrom = null; paint(); } });
  // hold the right button on empty space and drag: the picture moves (the canvas scrolls)
  canvas.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 2) return;
    const tg = ev.target as HTMLElement;
    if (tg.closest(".nm-node") || tg.closest("line")) return;
    const sx = ev.clientX, sy = ev.clientY, l0 = canvas.scrollLeft, t0 = canvas.scrollTop;
    let moved = false;
    const move = (e: PointerEvent) => {
      if (!moved && Math.hypot(e.clientX - sx, e.clientY - sy) < 4) return;
      moved = true;
      canvas.classList.add("panning");
      canvas.scrollLeft = l0 - (e.clientX - sx);
      canvas.scrollTop = t0 - (e.clientY - sy);
    };
    const up = () => {
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      canvas.classList.remove("panning");
    };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  });
  canvas.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    if ((ev.target as HTMLElement).closest(".nm-node")) return;
    if ((ev.target as HTMLElement).closest("line")) return;
    const r = canvas.getBoundingClientRect();
    const wx = (e: PointerEvent) => (e.clientX - r.left + canvas.scrollLeft) / zoom, wy = (e: PointerEvent) => (e.clientY - r.top + canvas.scrollTop) / zoom;
    const x0 = wx(ev), y0 = wy(ev), sx = ev.clientX, sy = ev.clientY;
    let box: HTMLElement | null = null;
    const rect = (e: PointerEvent) => ({ l: Math.min(x0, wx(e)), t: Math.min(y0, wy(e)), r: Math.max(x0, wx(e)), b: Math.max(y0, wy(e)) });
    const move = (e: PointerEvent) => {
      if (!box && Math.hypot(e.clientX - sx, e.clientY - sy) < 4) return;
      if (!box) { box = h("div", { class: "nm-marquee" }); world.append(box); }
      const q = rect(e);
      box.style.left = `${q.l}px`; box.style.top = `${q.t}px`; box.style.width = `${q.r - q.l}px`; box.style.height = `${q.b - q.t}px`;
    };
    const up = (e: PointerEvent) => {
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      if (!box) { if (sel || linkFrom || multi.length) { sel = null; multi = []; linkFrom = null; paint(); } return; }
      box.remove();
      const q = rect(e);
      const ids = d.nodes.filter((n) => {
        const s = size(n);
        // a big zone is picked only when the box swallows it whole, so a box dragged inside a zone still picks its devices
        if (n.kind === "zone") return n.x >= q.l && n.y >= q.t && n.x + s.w <= q.r && n.y + s.h <= q.b;
        return n.x < q.r && n.x + s.w > q.l && n.y < q.b && n.y + s.h > q.t;
      }).map((n) => n.id);
      linkFrom = null;
      if (ids.length === 1) { sel = { type: "node", id: ids[0] }; multi = []; }
      else { sel = null; multi = ids; }
      paint();
    };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  });

  // Ctrl + wheel: zoom around the pointer so the spot under it stays put
  function zoomTo(next: number, cx?: number, cy?: number) {
    const z = Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Math.round(next * 100) / 100));
    if (z === zoom) return;
    const r = canvas.getBoundingClientRect();
    const px = cx ?? r.width / 2, py = cy ?? r.height / 2;
    const wxp = (canvas.scrollLeft + px) / zoom, wyp = (canvas.scrollTop + py) / zoom;
    zoom = z; applyZoom();
    canvas.scrollLeft = wxp * zoom - px; canvas.scrollTop = wyp * zoom - py;
  }
  canvas.addEventListener("wheel", (ev) => {
    if (!ev.ctrlKey) return;
    ev.preventDefault();
    const r = canvas.getBoundingClientRect();
    zoomTo(zoom * (ev.deltaY < 0 ? 1.1 : 1 / 1.1), ev.clientX - r.left, ev.clientY - r.top);
  }, { passive: false });

  const paintWorld = () => {
    clear(world);
    world.append(svg);
    // zones first so devices sit on top of them
    // (a zone inside a bigger zone must sit above it, or the bigger one would take the clicks: bigger zones are laid first)
    const area = (n: DiagNode) => { const z = size(n); return z.w * z.h; };
    for (const n of [...d.nodes].sort((a, b) => ((a.kind === "zone" ? 0 : 1) - (b.kind === "zone" ? 0 : 1)) || (a.kind === "zone" && b.kind === "zone" ? area(b) - area(a) : 0))) world.append(nodeEl(n));
    fit(); drawLinks();
    if (!d.nodes.length) world.append(h("div", { class: "nm-empty" }, h("b", {}, t("아직 그려 둔 장비가 없습니다")), h("div", {}, t("위의 스위치·방화벽 같은 버튼을 끌어다 이곳에 놓으세요. 누르기만 해도 추가됩니다."))));
  };

  // ---------------------------------------------------------------- detail panel
  const text = (label: string, value: string, set: (v: string) => void, opts: { area?: boolean; mono?: boolean; ph?: string; max?: number } = {}) => {
    const input = (opts.area ? h("textarea", { rows: "4", maxlength: String(opts.max ?? 2000) }) : h("input", { type: "text", maxlength: String(opts.max ?? 120), spellcheck: "false" })) as HTMLInputElement | HTMLTextAreaElement;
    input.value = value;
    if (opts.ph) input.placeholder = opts.ph;
    if (opts.mono) input.classList.add("mono");
    input.addEventListener("input", () => { set(input.value); changed(); paintWorld(); });
    return h("label", { class: "nm-f" }, h("span", { class: "muted small" }, label), input);
  };

  // zones that have "구역 동기화" on and hold a block, outermost first ("본관 › 3층"): their names are shown as part of its 위치
  const zonePath = (n: DiagNode) => {
    const ns = size(n);
    return d.nodes
      .filter((z) => z.kind === "zone" && z.sync_location && z !== n && n.x >= z.x && n.y >= z.y && n.x + ns.w <= z.x + size(z).w && n.y + ns.h <= z.y + size(z).h)
      .sort((a, b) => size(b).w * size(b).h - size(a).w * size(a).h)
      .map((z) => z.name.trim())
      .filter(Boolean)
      .join(" › ");
  };
  const locationField = (n: DiagNode) => {
    const f = text(t("위치"), n.location, (v) => { n.location = v; }, { ph: t("예) 본관 3층 통신실") });
    const zp = zonePath(n);
    if (zp) f.append(h("div", { class: "muted small nm-auto", "data-auto-loc": "" }, t("📍 구역에서 자동: {0}", zp)));
    return f;
  };
  // a zone's title sits in the panel head with an edit button (it is typed in place); below it, what lies inside the zone
  const zoneHead = (z: DiagNode) => {
    const row = h("div", { class: "nm-p-h nm-zh" });
    const show = () => {
      clear(row);
      row.append(h("b", { class: "nm-zh-n" }, `${info("zone").icon} ${z.name || t("구역")}`),
        h("button", { class: "btn small ghost", type: "button", "data-act": "rename", title: t("구역 이름을 바꿉니다"), onclick: edit }, t("✎ 수정")));
    };
    const edit = () => {
      clear(row);
      const inp = h("input", { type: "text", maxlength: "120", spellcheck: "false", class: "nm-zh-in", value: z.name }) as HTMLInputElement;
      let done = false;
      const finish = (save: boolean) => {
        if (done) return; done = true;
        if (save && inp.value !== z.name) { z.name = inp.value; changed(); paint(); } else show();
      };
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter") finish(true); else if (e.key === "Escape") finish(false); });
      inp.addEventListener("blur", () => finish(true));
      row.append(inp);
      inp.focus(); inp.select();
    };
    show();
    return row;
  };
  const zoneMembers = (z: DiagNode) => {
    const zs = size(z);
    const inside = d.nodes.filter((o) => {
      if (o === z) return false;
      const os = size(o);
      return o.x >= z.x && o.y >= z.y && o.x + os.w <= z.x + zs.w && o.y + os.h <= z.y + zs.h;
    }).sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    const box = h("div", { class: "nm-list" }, h("div", { class: "nm-p-sub muted small" }, t("이 구역 안의 장비 ({0})", inside.length)));
    if (!inside.length) box.append(h("div", { class: "muted small nm-li" }, t("아직 없습니다. 장비를 구역 안으로 끌어다 놓으세요.")));
    for (const n of inside) {
      box.append(h("button", { class: "nm-li", type: "button", "data-id": n.id, title: t("누르면 그 위치로 이동합니다"), onclick: () => { sel = { type: "node", id: n.id }; multi = []; linkFrom = null; paint(); focusNode(n); } },
        h("span", { class: "nm-li-ic" }, info(n.kind).icon), h("span", { class: "nm-li-n" }, n.name || t(info(n.kind).label)), n.ip ? h("span", { class: "muted small mono nm-li-ip" }, n.ip) : null));
    }
    return box;
  };

  // the list of everything drawn: click one and the picture moves to it
  let listFilter = "";
  const focusNode = (n: DiagNode) => {
    const sz = size(n);
    canvas.scrollTo({ left: Math.max(0, (n.x + sz.w / 2) * zoom - canvas.clientWidth / 2), top: Math.max(0, (n.y + sz.h / 2) * zoom - canvas.clientHeight / 2), behavior: "smooth" });
    const el = world.querySelector(`.nm-node[data-id="${n.id}"]`);
    if (el) { el.classList.remove("flash"); void (el as HTMLElement).offsetWidth; el.classList.add("flash"); setTimeout(() => el.classList.remove("flash"), 1800); }
  };
  const deviceList = () => {
    const all = d.nodes.filter((n) => n.kind !== "label").sort((a, b) => (a.name || t(info(a.kind).label)).localeCompare(b.name || t(info(b.kind).label)));
    const box = h("div", { class: "nm-list" });
    const paintRows = () => {
      for (const r of [...box.querySelectorAll(".nm-li")]) r.remove();
      const q = listFilter.trim().toLowerCase();
      const rows = all.filter((n) => !q || `${n.name} ${n.ip} ${t(info(n.kind).label)}`.toLowerCase().includes(q));
      if (!rows.length) box.append(h("div", { class: "muted small nm-li" }, t("맞는 장비가 없습니다")));
      for (const n of rows) {
        box.append(h("button", { class: "nm-li", type: "button", "data-id": n.id, title: t("누르면 그 위치로 이동합니다"), onclick: () => { sel = { type: "node", id: n.id }; multi = []; linkFrom = null; paint(); focusNode(n); } },
          h("span", { class: "nm-li-ic" }, info(n.kind).icon), h("span", { class: "nm-li-n" }, n.name || t(info(n.kind).label)), n.ip ? h("span", { class: "muted small mono nm-li-ip" }, n.ip) : null));
      }
    };
    box.append(h("div", { class: "nm-p-sub muted small" }, t("장비 목록 ({0})", all.length)));
    if (all.length > 6) {
      const f = h("input", { type: "search", class: "nm-li-q", placeholder: t("이름·IP 찾기"), value: listFilter }) as HTMLInputElement;
      f.addEventListener("input", () => { listFilter = f.value; paintRows(); });
      box.append(f);
    }
    paintRows();
    return box;
  };
  const paintPanel = () => {
    clear(panel);
    if (multi.length > 1) {
      const picked = multi.map((id) => nodeById(id)).filter((x): x is DiagNode => !!x);
      const devs = picked.filter((n) => isDevice(n));
      panel.append(h("div", { class: "nm-p-h" }, h("b", {}, t("{0}개 선택됨", picked.length))),
        h("div", { class: "muted small" }, t("선택한 블록 중 하나를 끌면 함께 움직입니다.")),
        h("div", { class: "nm-p-names small" }, picked.map((n) => n.name || t(info(n.kind).label)).join(" · ")));
      if (devs.length === 2) panel.append(h("button", { class: "btn small", type: "button", "data-act": "link-two", onclick: () => { connectNodes(devs[0].id, devs[1].id); paint(); } }, t("🔗 두 장비 선으로 잇기")));
      panel.append(h("div", { class: "nm-p-act" },
        h("button", { class: "btn small ghost", type: "button", onclick: () => { multi = []; paint(); } }, t("선택 해제")),
        h("button", { class: "btn small danger", type: "button", "data-act": "delete", onclick: () => { const gone = new Set(multi); d.nodes = d.nodes.filter((x) => !gone.has(x.id)); d.links = d.links.filter((l) => !gone.has(l.a) && !gone.has(l.b)); multi = []; changed(); paint(); } }, t("🗑 {0}개 삭제", picked.length))));
    } else if (sel?.type === "node") {
      const n = nodeById(sel.id);
      if (!n) { sel = null; return paintPanel(); }
      const k = info(n.kind);
      panel.append(h("button", { class: "btn small ghost nm-back", type: "button", onclick: () => { sel = null; multi = []; paint(); } }, t("← 장비 목록")), n.kind === "zone" ? zoneHead(n) : h("div", { class: "nm-p-h" }, h("b", {}, `${k.icon} ${t(k.label)}`)));
      if (n.kind === "label" || n.kind === "zone") {
        if (n.kind === "label") panel.append(text(t("글"), n.name, (v) => { n.name = v; }));
        if (n.kind === "zone") panel.append(h("div", { class: "muted small" }, t("구역은 오른쪽 아래 모서리를 끌어서 크기를 바꿉니다. 층·전산실 같은 묶음을 표시할 때 씁니다.")),
          zoneMembers(n),
          h("label", { class: "nm-sync", title: t("켜면 이 구역 안의 장비 위치에 구역 이름이 자동으로 들어갑니다. 장비를 밖으로 옮기면 빠집니다.") },
            h("input", { type: "checkbox", "data-act": "sync", checked: n.sync_location, onchange: (e: Event) => { n.sync_location = (e.target as HTMLInputElement).checked; changed(); paint(); } }),
            h("span", {}, t("구역 동기화 — 안의 장비 위치에 이 구역 이름 넣기"))));
      } else {
        panel.append(
          text(t("이름"), n.name, (v) => { n.name = v; }, { ph: t("예) 3층 IDF 스위치") }),
          text(t("IP 주소"), n.ip, (v) => { n.ip = v; }, { mono: true, ph: "10.0.0.2" }),
          text(t("모델"), n.model, (v) => { n.model = v; }, { ph: "Catalyst 2960" }),
          locationField(n),
          text(t("메모"), n.note, (v) => { n.note = v; }, { area: true }));
        if (n.kind === "switch" || n.kind === "router" || n.kind === "firewall" || n.kind === "other") panel.append(consoleFields(n));
        const mine = d.links.filter((l) => l.a === n.id || l.b === n.id);
        if (mine.length) {
          panel.append(h("div", { class: "nm-p-sub muted small" }, t("연결된 선")), ...mine.map((l) => {
            const other = nodeById(l.a === n.id ? l.b : l.a);
            return h("button", { class: "btn small ghost nm-l-row", type: "button", onclick: () => { sel = { type: "link", id: l.id }; paint(); } }, `↔ ${other?.name || t(info(other?.kind ?? "other").label)}${(l.a === n.id ? l.a_port : l.b_port) ? ` · ${l.a === n.id ? l.a_port : l.b_port}` : ""}`);
          }));
        }
      }
      panel.append(h("div", { class: "nm-p-act" }, h("button", { class: "btn small danger", type: "button", "data-act": "delete", onclick: () => { d.nodes = d.nodes.filter((x) => x !== n); d.links = d.links.filter((l) => l.a !== n.id && l.b !== n.id); sel = null; changed(); paint(); } }, t("🗑 삭제"))));
    } else if (sel?.type === "link") {
      const l = d.links.find((x) => x.id === sel!.id);
      const a = l && nodeById(l.a), b = l && nodeById(l.b);
      if (!l || !a || !b) { sel = null; return paintPanel(); }
      panel.append(h("div", { class: "nm-p-h" }, h("b", {}, t("🔗 선"))), h("div", { class: "muted small" }, `${a.name || t(info(a.kind).label)} ↔ ${b.name || t(info(b.kind).label)}`),
        text(t("{0} 쪽 포트", a.name || t(info(a.kind).label)), l.a_port, (v) => { l.a_port = v; }, { mono: true, ph: "Gi0/24", max: 40 }),
        text(t("{0} 쪽 포트", b.name || t(info(b.kind).label)), l.b_port, (v) => { l.b_port = v; }, { mono: true, ph: "Gi0/1", max: 40 }),
        text(t("메모"), l.note, (v) => { l.note = v; }, { ph: t("예) 광 10G, 이중화 1번") }),
        h("div", { class: "nm-p-act" }, h("button", { class: "btn small danger", type: "button", "data-act": "delete", onclick: () => { d.links = d.links.filter((x) => x !== l); sel = null; changed(); paint(); } }, t("🗑 선 삭제"))));
      // the labels beside the line follow what is typed
      for (const inp of panel.querySelectorAll("input")) inp.addEventListener("input", drawLinks);
    } else {
      panel.append(h("div", { class: "muted" }, t("장비를 누르면 여기에 상세(IP·모델·위치·메모)가 나옵니다.")), h("div", { class: "muted small", style: "margin-top:8px" }, t("{0}개 장비 · {1}개 선", d.nodes.filter((n) => n.kind !== "label" && n.kind !== "zone").length, d.links.length)), deviceList());
    }
  };

  /** COM settings of a block: "연결" opens that port in the 스위치 page. */
  function consoleFields(n: DiagNode) {
    const wrap = h("div", { class: "nm-console" }, h("div", { class: "nm-p-sub muted small" }, t("콘솔(시리얼) 연결 — 선택")));
    const port = h("input", { type: "text", class: "mono", maxlength: "64", placeholder: "COM3", value: n.port, spellcheck: "false", list: "nm-ports" }) as HTMLInputElement;
    const list = h("datalist", { id: "nm-ports" });
    void api.serialPorts().then((ps) => { for (const p of ps) list.append(h("option", { value: p.name }, p.description)); }).catch(() => {});
    const baud = h("select", {}, ...[1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200].map((b) => h("option", { value: String(b) }, String(b)))) as HTMLSelectElement;
    baud.value = String(n.baud || 9600);
    const go = h("button", { class: "btn small primary", type: "button", "data-act": "connect", disabled: !n.port, onclick: () => { void flushDiagram().then(() => nav.connect(n)); } }, t("연결"));
    port.addEventListener("input", () => { n.port = port.value.trim(); if (n.port && !n.baud) n.baud = 9600; go.disabled = !n.port; changed(); });
    baud.addEventListener("change", () => { n.baud = Number(baud.value); changed(); });
    wrap.append(h("div", { class: "nm-c-row" }, port, baud, go), list);
    return wrap;
  }

  function paint() { toolbar(); paintWorld(); paintPanel(); }

  // copy / cut / paste of the picked blocks (a zone takes what lies wholly inside it; cables between taken blocks come along)
  const pickedNodes = (): DiagNode[] => multi.length > 1 ? multi.map((id) => nodeById(id)).filter((x): x is DiagNode => !!x) : sel?.type === "node" ? [nodeById(sel.id)].filter((x): x is DiagNode => !!x) : [];
  const copyPicked = () => {
    const base = pickedNodes();
    if (!base.length) return false;
    const set = new Set<DiagNode>(base);
    for (const z of base.filter((x) => x.kind === "zone")) {
      const zs = size(z);
      for (const o of d.nodes) { const os = size(o); if (!set.has(o) && o.x >= z.x && o.y >= z.y && o.x + os.w <= z.x + zs.w && o.y + os.h <= z.y + zs.h) set.add(o); }
    }
    const ids = new Set([...set].map((x) => x.id));
    clip = { nodes: JSON.parse(JSON.stringify([...set])), links: JSON.parse(JSON.stringify(d.links.filter((l) => ids.has(l.a) && ids.has(l.b)))) };
    pasteN = 0;
    return true;
  };
  const pasteClip = () => {
    if (!clip) return;
    pasteN++;
    const off = GRID * 4 * pasteN, map = new Map<string, string>();
    const made = clip.nodes.map((n) => { const c: DiagNode = { ...n, id: newId(), x: n.x + off, y: n.y + off }; map.set(n.id, c.id); return c; });
    const links = clip.links.map((l) => ({ ...l, id: newId(), a: map.get(l.a) as string, b: map.get(l.b) as string }));
    d.nodes.push(...made); d.links.push(...links);
    if (made.length === 1) { sel = { type: "node", id: made[0].id }; multi = []; } else { sel = null; multi = made.map((n) => n.id); }
    changed(); paint();
  };
  document.addEventListener("keydown", onKey);
  function onKey(e: KeyboardEvent) {
    if (!page.isConnected) { document.removeEventListener("keydown", onKey); void flushDiagram(); return; }
    const tag = (e.target as HTMLElement).tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if ((e.ctrlKey || e.metaKey) && !e.altKey) {
      const k = e.code.startsWith("Key") ? e.code.slice(3).toLowerCase() : e.key.toLowerCase(); // by key position, so it also works with the Korean layout
      if (k === "z") { e.preventDefault(); goHist(e.shiftKey ? hi + 1 : hi - 1); }
      else if (k === "y") { e.preventDefault(); goHist(hi + 1); }
      else if (k === "c") { if (copyPicked()) e.preventDefault(); }
      else if (k === "x") { if (copyPicked()) { e.preventDefault(); (panel.querySelector("[data-act=delete]") as HTMLElement | null)?.click(); } }
      else if (k === "v") { if (clip) { e.preventDefault(); pasteClip(); } }
      else if (k === "a") { e.preventDefault(); sel = null; multi = d.nodes.map((n) => n.id); paint(); }
      return;
    }
    if (e.key === "Escape") { linkMode = false; linkFrom = null; sel = null; multi = []; paint(); }
    else if ((e.key === "Delete" || e.key === "Backspace") && (sel || multi.length > 1)) { (panel.querySelector("[data-act=delete]") as HTMLElement | null)?.click(); }
  }
  applyZoom();
  // On opening, the drawing sits in the middle of the window: blocks too near the top-left corner to be centred are
  // moved together (same step for all, so their places toward each other stay) and the view is scrolled to their middle.
  const centreOnOpen = () => {
    const cw = canvas.clientWidth, ch = canvas.clientHeight;
    if (!d.nodes.length || cw < 50 || ch < 50) return;
    let l = Infinity, tp = Infinity, r = 0, b = 0;
    for (const n of d.nodes) { const sz = size(n); l = Math.min(l, n.x); tp = Math.min(tp, n.y); r = Math.max(r, n.x + sz.w); b = Math.max(b, n.y + sz.h); }
    let cx = (l + r) / 2, cy = (tp + b) / 2;
    const dx = Math.max(0, snap(cw / 2 / zoom - cx)), dy = Math.max(0, snap(ch / 2 / zoom - cy));
    if (dx || dy) { for (const n of d.nodes) { n.x += dx; n.y += dy; } cx += dx; cy += dy; changed(); }
    paint();
    canvas.scrollLeft = Math.max(0, cx * zoom - cw / 2); canvas.scrollTop = Math.max(0, cy * zoom - ch / 2);
  };
  paint();
  centreOnOpen();
  hist = [snapState()]; hi = 0; lastPush = 0; // moving the drawing to the middle on opening is not a step to undo
  new ResizeObserver(() => { if (page.isConnected) fit(); }).observe(canvas);
}
