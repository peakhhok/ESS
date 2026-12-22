// The small charts of the dashboard. Drawn by hand as SVG (no library, nothing loaded from outside, so it works offline).
// Every text that comes from the user's data goes through `esc`.
import { t } from "./i18n";
import type { SavedReportInfo } from "./api";

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
export const SERIES = ["#34d399", "#60a5fa", "#fbbf24", "#f472b6", "#a78bfa", "#fb923c", "#22d3ee", "#a3e635"];
export const band = (n: number): "good" | "info" | "warn" | "bad" => (n >= 90 ? "good" : n >= 70 ? "info" : n >= 40 ? "warn" : "bad");
const COLOR = { good: "#34d399", info: "#60a5fa", warn: "#fbbf24", bad: "#f87171" } as const;
const svg = (w: number, h: number, body: string) => `<svg class="dbc" viewBox="0 0 ${w} ${h}" preserveAspectRatio="xMidYMid meet" role="img">${body}</svg>`;

/** Score over time: one line per server (the ones with the lowest score first, at most 8). */
export function trendChart(all: SavedReportInfo[], names: Map<string, string>): { html: string; legend: { name: string; color: string; last: number }[] } | null {
  const by = new Map<string, SavedReportInfo[]>();
  for (const r of all) { if (!names.has(r.server_id)) continue; (by.get(r.server_id) ?? by.set(r.server_id, []).get(r.server_id)!).push(r); }
  const lines = [...by.entries()].map(([id, l]) => ({ id, l: l.sort((a, b) => a.at - b.at) })).filter((x) => x.l.length > 0)
    .sort((a, b) => a.l[a.l.length - 1].score - b.l[b.l.length - 1].score).slice(0, 8);
  const pts = lines.flatMap((x) => x.l);
  if (pts.length < 2 || !lines.some((x) => x.l.length >= 2)) return null;
  const W = 640, H = 240, L = 34, R = 12, T = 10, B = 24;
  const t0 = Math.min(...pts.map((p) => p.at)), t1 = Math.max(...pts.map((p) => p.at));
  const X = (at: number) => L + ((at - t0) / Math.max(1, t1 - t0)) * (W - L - R);
  const Y = (s: number) => T + (1 - s / 100) * (H - T - B);
  let g = "";
  for (const v of [0, 25, 50, 75, 100]) g += `<line x1="${L}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}" class="dbc-grid"/><text x="${L - 6}" y="${Y(v) + 4}" class="dbc-ax" text-anchor="end">${v}</text>`;
  const d = (at: number) => { const x = new Date(at * 1000); return `${x.getMonth() + 1}/${x.getDate()}`; };
  g += `<text x="${L}" y="${H - 6}" class="dbc-ax">${d(t0)}</text><text x="${W - R}" y="${H - 6}" class="dbc-ax" text-anchor="end">${d(t1)}</text>`;
  const legend: { name: string; color: string; last: number }[] = [];
  lines.forEach((x, i) => {
    const color = SERIES[i % SERIES.length];
    const name = names.get(x.id) ?? "";
    legend.push({ name, color, last: x.l[x.l.length - 1].score });
    g += `<polyline fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" points="${x.l.map((p) => `${X(p.at).toFixed(1)},${Y(p.score).toFixed(1)}`).join(" ")}"/>`;
    for (const p of x.l) g += `<circle cx="${X(p.at).toFixed(1)}" cy="${Y(p.score).toFixed(1)}" r="3" fill="${color}"><title>${esc(name)} — ${p.score} (${new Date(p.at * 1000).toLocaleDateString()})</title></circle>`;
  });
  return { html: svg(W, H, g), legend };
}

/** How many servers fall in each score band (the latest check of each). */
export function distChart(latest: SavedReportInfo[], unchecked: number): { html: string; parts: { key: string; label: string; n: number; color: string }[] } {
  const n = { good: 0, info: 0, warn: 0, bad: 0 };
  for (const r of latest) n[band(r.score)]++;
  const parts = [
    { key: "good", label: t("양호 (90~)"), n: n.good, color: COLOR.good }, { key: "info", label: t("보통 (70~)"), n: n.info, color: COLOR.info },
    { key: "warn", label: t("주의 (40~)"), n: n.warn, color: COLOR.warn }, { key: "bad", label: t("위험 (~39)"), n: n.bad, color: COLOR.bad },
    { key: "none", label: t("점검 안 함"), n: unchecked, color: "#4b5563" },
  ];
  const total = parts.reduce((a, p) => a + p.n, 0);
  const R = 52, C = 2 * Math.PI * R;
  let body = `<circle cx="70" cy="70" r="${R}" fill="none" style="stroke:var(--line)" stroke-width="22"/>`;
  let off = 0;
  if (total > 0) for (const p of parts) {
    if (!p.n) continue;
    const len = (p.n / total) * C;
    body += `<circle cx="70" cy="70" r="${R}" fill="none" stroke="${p.color}" stroke-width="22" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 70 70)"><title>${esc(p.label)}: ${p.n}</title></circle>`;
    off += len;
  }
  body += `<text x="70" y="76" text-anchor="middle" class="dbc-big">${total}</text>`;
  return { html: svg(140, 140, body), parts };
}
