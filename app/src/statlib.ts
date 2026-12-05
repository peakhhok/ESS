// Small helpers shared by the "서버 상태" page and its detail views: the history graphs, bars, cards and
// number formats.

import { h } from "./util";
import { fmtBytes } from "./transfers";
import { t } from "./i18n";

export const HISTORY = 60;
export interface Hist { cpu: number[]; mem: number[]; rx: number[]; tx: number[]; temp: number[] }
const hist = new Map<string, Hist>();
export const histOf = (id: string): Hist => {
  let x = hist.get(id);
  if (!x) hist.set(id, (x = { cpu: [], mem: [], rx: [], tx: [], temp: [] }));
  return x;
};

export const push = (a: number[], v: number) => { a.push(v); while (a.length > HISTORY) a.shift(); };

export const grade = (pct: number) => (pct >= 85 ? "bad" : pct >= 60 ? "warn" : "good");
export const tempGrade = (c: number) => (c >= 85 ? "bad" : c >= 70 ? "warn" : "good");
export const fmtPct = (n: number) => `${n >= 100 ? n.toFixed(0) : n.toFixed(1)}%`;
export const fmtRate = (n: number) => `${fmtBytes(Math.round(n))}/s`;

export function fmtUptime(s: number): string {
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? t("{0}일 {1}시간", d, hh) : hh ? t("{0}시간 {1}분", hh, m) : t("{0}분", m);
}

const SVG = "http://www.w3.org/2000/svg";
/** A small filled line graph of `values` (0..max). */
export function spark(values: number[], max: number, cls: string, height = 46): SVGElement {
  const w = 240;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${height}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", `st-spark ${cls}`);
  const top = Math.max(max, 1e-9);
  const pts = values.map((v, i) => {
    const x = values.length <= 1 ? w : (i / (HISTORY - 1)) * w + (w - ((values.length - 1) / (HISTORY - 1)) * w);
    return `${x.toFixed(1)},${(height - 2 - (Math.min(v, top) / top) * (height - 4)).toFixed(1)}`;
  });
  if (pts.length >= 2) {
    const area = document.createElementNS(SVG, "polygon");
    area.setAttribute("points", `${pts[0].split(",")[0]},${height} ${pts.join(" ")} ${w},${height}`);
    area.setAttribute("class", "fill");
    const line = document.createElementNS(SVG, "polyline");
    line.setAttribute("points", pts.join(" "));
    line.setAttribute("class", "line");
    svg.append(area, line);
  }
  return svg;
}

export function bar(pct: number, cls = grade(pct), label?: string): HTMLElement {
  return h("div", { class: `st-bar ${cls}`, title: label ?? fmtPct(pct) }, h("div", { class: "fill", style: `width:${Math.max(0, Math.min(100, pct)).toFixed(1)}%` }));
}

export function card(title: string, ...kids: (Node | null)[]): HTMLElement {
  return h("div", { class: "st-card" }, h("div", { class: "st-ct" }, title), ...kids);
}

