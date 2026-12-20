// 리눅스 랩의 구성도: 연습의 노드·네트워크를 판 위에 그려 "지금 어떻게 이어져 있는지"를 한눈에 보여 주고,
// 보낸 패킷(ping)이 가는 길을 움직여 보여 준다. 그림은 연습 카탈로그(템플릿)에서 자동으로 배치한다.
import type { LabNodeState, LabTemplate } from "./api";
import { t } from "./i18n";

const NS = "http://www.w3.org/2000/svg";
function s(tag: string, attrs: Record<string, string | number> = {}, ...kids: (Node | string)[]) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  for (const k of kids) e.append(k);
  return e;
}

export interface Packet { from: string; to: string; /** null = 가는 중 */ ok: boolean | null }
export interface MapOpts { active: string; packet: Packet | null; onPick: (node: string) => void }

interface Pos { x: number; y: number }
const COL = 320, ROW = 120, PAD_X = 80, PAD_Y = 50;

/** Where every node (container) and network goes: columns by distance from the first node, nets between. */
export function layout(tpl: LabTemplate): { nodes: Map<string, Pos>; nets: Map<string, Pos>; width: number; height: number } {
  // bipartite graph: node — net
  const dist = new Map<string, number>();
  const key = (kind: "n" | "w", name: string) => `${kind}:${name}`;
  const adj = new Map<string, string[]>();
  const link = (a: string, b: string) => { (adj.get(a) ?? adj.set(a, []).get(a)!).push(b); (adj.get(b) ?? adj.set(b, []).get(b)!).push(a); };
  for (const n of tpl.nodes) for (const a of n.nets) link(key("n", n.name), key("w", a.net));
  const queue: string[] = [];
  for (const n of tpl.nodes) {
    const k = key("n", n.name);
    if (dist.has(k)) continue;
    // each separate piece starts to the right of the previous one
    const base = dist.size ? Math.max(...dist.values()) + 2 : 0;
    dist.set(k, base - (base % 2));
    queue.push(k);
    while (queue.length) {
      const c = queue.shift()!;
      for (const nb of adj.get(c) ?? []) if (!dist.has(nb)) { dist.set(nb, dist.get(c)! + 1); queue.push(nb); }
    }
  }
  const colOf = new Map<string, number>(); // node → column
  const rows = new Map<number, number>(); // column → how many placed
  const nodes = new Map<string, Pos>();
  for (const n of tpl.nodes) {
    const col = (dist.get(key("n", n.name)) ?? 0) / 2;
    const r = rows.get(col) ?? 0;
    rows.set(col, r + 1);
    colOf.set(n.name, col);
    nodes.set(n.name, { x: PAD_X + col * COL, y: PAD_Y + r * ROW });
  }
  const nets = new Map<string, Pos>();
  for (const w of tpl.nets) {
    const members = tpl.nodes.filter((n) => n.nets.some((a) => a.net === w.name)).map((n) => nodes.get(n.name)!);
    if (!members.length) continue;
    // a network with a single member hangs to the right of it, so it does not sit on top of the box
    const lone = members.length === 1 ? COL / 2 : 0;
    nets.set(w.name, { x: members.reduce((a, p) => a + p.x, 0) / members.length + lone, y: members.reduce((a, p) => a + p.y, 0) / members.length });
  }
  const maxX = Math.max(...[...nodes.values(), ...nets.values()].map((p) => p.x), PAD_X);
  const maxY = Math.max(...[...nodes.values(), ...nets.values()].map((p) => p.y), PAD_Y);
  return { nodes, nets, width: maxX + PAD_X, height: maxY + PAD_Y + 30 };
}

/** The way a packet takes from one node to another (node → net → node → …), as points; empty when not connected. */
export function route(tpl: LabTemplate, from: string, to: string): string[] {
  const prev = new Map<string, string>();
  const start = `n:${from}`;
  const seen = new Set([start]);
  const queue = [start];
  const adj = (k: string): string[] => {
    const [kind, name] = [k[0], k.slice(2)];
    if (kind === "n") return (tpl.nodes.find((n) => n.name === name)?.nets ?? []).map((a) => `w:${a.net}`);
    return tpl.nodes.filter((n) => n.nets.some((a) => a.net === name)).map((n) => `n:${n.name}`);
  };
  while (queue.length) {
    const c = queue.shift()!;
    if (c === `n:${to}`) break;
    for (const nb of adj(c)) if (!seen.has(nb)) { seen.add(nb); prev.set(nb, c); queue.push(nb); }
  }
  if (!seen.has(`n:${to}`)) return [];
  const path: string[] = [];
  for (let c: string | undefined = `n:${to}`; c; c = prev.get(c)) path.unshift(c);
  return path;
}

export function labMap(tpl: LabTemplate, states: Map<string, LabNodeState>, o: MapOpts): SVGElement {
  const lay = layout(tpl);
  const svg = s("svg", { class: "lab-map", viewBox: `0 0 ${lay.width} ${lay.height}`, role: "img", "aria-label": t("연습 구성도"), style: `width:${lay.width}px;max-width:100%;height:auto;margin:0 auto` });
  const at = (k: string): Pos | undefined => (k[0] === "n" ? lay.nodes.get(k.slice(2)) : lay.nets.get(k.slice(2)));

  // 선 + 각 컨테이너의 주소 (지금 컨테이너가 실제로 가진 주소가 있으면 그것을 쓴다)
  for (const n of tpl.nodes) {
    const p = lay.nodes.get(n.name)!;
    const real = states.get(n.name)?.nets ?? [];
    n.nets.forEach((a) => {
      const q = lay.nets.get(a.net);
      if (!q) return;
      svg.append(s("line", { x1: p.x, y1: p.y, x2: q.x, y2: q.y, class: "lab-link" }));
      const ip = real.find(([net]) => net === a.net)?.[1] ?? a.ip;
      // 선 위, 컨테이너에서 약 62px 떨어진 곳에 글자
      const dx = q.x - p.x, dy = q.y - p.y, len = Math.hypot(dx, dy) || 1;
      const tx = p.x + (dx / len) * 96, ty = p.y + (dy / len) * 96 - 7;
      svg.append(s("text", { x: tx, y: ty, class: "lab-ip", "text-anchor": "middle" }, ip));
    });
  }
  // 네트워크(스위치 모양)
  for (const w of tpl.nets) {
    const p = lay.nets.get(w.name);
    if (!p) continue;
    svg.append(s("g", { class: "lab-net" },
      s("rect", { x: p.x - 26, y: p.y - 12, width: 52, height: 24, rx: 6 }),
      s("text", { x: p.x, y: p.y + 4, "text-anchor": "middle" }, "⇄"),
      s("text", { x: p.x, y: p.y + 30, "text-anchor": "middle", class: "lab-sub" }, w.subnet)));
  }
  // 컨테이너
  for (const n of tpl.nodes) {
    const p = lay.nodes.get(n.name)!;
    const st = states.get(n.name);
    const up = st?.state === "running";
    const g = s("g", { class: `lab-node ${n.kind}${up ? " up" : " down"}${o.active === n.name ? " on" : ""}`, "data-map-node": n.name, tabindex: 0, role: "button", "aria-label": n.name });
    g.append(
      s("rect", { x: p.x - 50, y: p.y - 24, width: 100, height: 48, rx: 10 }),
      s("text", { x: p.x, y: p.y - 3, "text-anchor": "middle", class: "lab-node-name" }, `${n.kind === "router" ? "📡" : "🖥"} ${n.name}`),
      s("text", { x: p.x, y: p.y + 14, "text-anchor": "middle", class: "lab-sub" }, up ? t("켜짐") : (st?.state ?? t("없음"))));
    g.append(s("title", {}, n.note));
    g.addEventListener("click", () => o.onPick(n.name));
    g.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter" || (e as KeyboardEvent).key === " ") { e.preventDefault(); o.onPick(n.name); } });
    svg.append(g);
  }
  // 패킷
  if (o.packet) {
    const pts = route(tpl, o.packet.from, o.packet.to).map(at).filter((x): x is Pos => !!x);
    if (pts.length > 1) {
      const end = pts[pts.length - 1];
      if (o.packet.ok === null) {
        const dot = s("circle", { r: 7, class: "lab-packet", "data-packet": "sending" });
        svg.append(dot);
        animate(dot, pts);
      } else {
        svg.append(s("polyline", { points: pts.map((q) => `${q.x},${q.y}`).join(" "), class: `lab-path ${o.packet.ok ? "ok" : "bad"}` }));
        svg.append(s("text", { x: end.x + 58, y: end.y - 22, class: `lab-result ${o.packet.ok ? "ok" : "bad"}`, "data-packet": o.packet.ok ? "ok" : "fail" }, o.packet.ok ? "✔" : "✖"));
      }
    }
  }
  return svg;
}

/** The dot walks the route again and again until the picture is redrawn (the answer arrived). */
function animate(dot: SVGElement, pts: Pos[]) {
  const seg: number[] = [];
  let total = 0;
  for (let i = 1; i < pts.length; i++) { const l = Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y); seg.push(l); total += l; }
  const dur = Math.max(900, Math.min(2200, total * 4));
  const t0 = performance.now();
  const step = (now: number) => {
    if (!dot.isConnected) return;
    let d = (((now - t0) % dur) / dur) * total;
    let i = 0;
    while (i < seg.length - 1 && d > seg[i]) { d -= seg[i]; i++; }
    const a = pts[i], b = pts[i + 1], f = seg[i] ? d / seg[i] : 0;
    dot.setAttribute("cx", String(a.x + (b.x - a.x) * f));
    dot.setAttribute("cy", String(a.y + (b.y - a.y) * f));
    requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
