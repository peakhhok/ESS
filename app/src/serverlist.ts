// The server picker of the pages that work on one server at a time (로그, 서버 상태, 보안 리포트, 방화벽):
// the same shape as the 서버 screen. A 경유 서버 (bastion) is a group with the servers that go through
// it nested below; the other servers stand alone.

import { adminWhy, lacksAdmin, probeAdmin } from "./admin";
import { byManual } from "./serverorder";
import type { Server } from "./api";
import { h } from "./util";
import { t } from "./i18n";

/** Folded groups (by server id), kept on this PC and shared with the 서버 screen. */
export const folded = new Set<string>((() => {
  try { const v = JSON.parse(localStorage.getItem("ess.collapsedBastions") ?? "[]") as unknown; return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []; } catch { return []; }
})());
export function saveFolded() { try { localStorage.setItem("ess.collapsedBastions", JSON.stringify([...folded])); } catch { /* ignore */ } }

/** The 경유 서버 `s` goes through, if that one is a group. */
export function groupOf(s: Server, all: Server[]): Server | null {
  const p = s.via ? all.find((x) => x.id === s.via) : undefined;
  return p && p.jump_only && p.id !== s.id ? p : null;
}

/**
 * Fills `into` with the picker. `pick` is called with the chosen server; `extra` adds something to the
 * name line of a button (the security report's score).
 */
export function paintServerList(into: HTMLElement, all: Server[], chosen: string | null, pick: (s: Server) => void, repaint: () => void, extra?: (s: Server) => Node | null, warn?: (s: Server) => string | null): void {
  const byName = byManual;
  const kids = (g: Server) => all.filter((x) => x.id !== g.id && groupOf(x, all)?.id === g.id).sort(byName);
  /** True when the picked server sits anywhere below the group `g` (a group inside a group counts). */
  const holds = (g: Server, visited: Set<string>): boolean => {
    if (visited.has(g.id)) return false;
    visited.add(g.id);
    return kids(g).some((c) => c.id === chosen || (c.jump_only && holds(c, visited)));
  };
  // `warn` gives the reason a server needs attention: its name turns orange with a "!" and the reason shows on hover.
  // Unless a page says otherwise it is the lack of administrator rights, asked for the picked server.
  const reason = warn ?? adminWhy;
  const picked = warn ? null : all.find((s) => s.id === chosen);
  if (picked) void probeAdmin(picked).then(() => { if (lacksAdmin(picked) && into.isConnected && !into.querySelector(".lg-server.on.warn")) repaint(); });
  const button = (s: Server) => {
    const why = reason(s);
    return h("button", { class: `lg-server ${chosen === s.id ? "on" : ""} ${why ? "warn" : ""}`, type: "button", title: why ?? `${s.name}\n${s.user}@${s.host}`, onclick: () => pick(s) },
      h("div", { class: "name" }, `${s.jump_only ? "🚪 " : ""}${s.name}`, why ? h("span", { class: "lg-warn-mark" }, " !") : null, extra ? extra(s) : null),
      h("div", { class: "addr mono muted" }, `${s.user}@${s.host}`));
  };
  const seen = new Set<string>();
  const add = (parent: HTMLElement, s: Server, depth: number) => {
    if (!s.jump_only || depth > 8 || seen.has(s.id)) { parent.append(button(s)); return; }
    seen.add(s.id);
    const open = !folded.has(s.id) || holds(s, new Set());
    const box = h("div", { class: `bgroup ${depth ? "nested" : ""}` },
      h("div", { class: "lg-ghead" },
        h("button", { class: "btn small ghost fold", type: "button", title: open ? t("접기") : t("펼치기"), onclick: () => { if (folded.has(s.id)) folded.delete(s.id); else folded.add(s.id); saveFolded(); repaint(); } }, open ? "▾" : "▸"),
        button(s)));
    if (open) {
      const inner = h("div", { class: "bkids" });
      for (const c of kids(s)) add(inner, c, depth + 1);
      if (!inner.firstChild) inner.append(h("div", { class: "bempty muted" }, t("아직 이 안에 서버가 없습니다")));
      box.append(inner);
    }
    parent.append(box);
  };
  const roots = all.filter((s) => !groupOf(s, all)).sort((a, b) => Number(b.jump_only) - Number(a.jump_only) || byName(a, b));
  for (const s of roots) add(into, s, 0);
}

/** The same grouping for a drop-down: one `<optgroup>` per 경유 서버 (it and the servers behind it), then the standalone servers. */
export function serverOptions(all: Server[], chosen: string | null): HTMLElement[] {
  const opt = (s: Server) => h("option", { value: s.id, selected: s.id === chosen }, `${s.jump_only ? "🚪 " : ""}${s.name}  (${s.user}@${s.host})`);
  const byName = byManual;
  const out: HTMLElement[] = [];
  const placed = new Set<string>();
  for (const g of all.filter((s) => s.jump_only && !groupOf(s, all)).sort(byName)) {
    const members = [g, ...all.filter((x) => x.id !== g.id && groupOf(x, all)?.id === g.id).sort(byName)];
    members.forEach((m) => placed.add(m.id));
    out.push(h("optgroup", { label: `🚪 ${g.name}` }, ...members.map(opt)));
  }
  const rest = all.filter((s) => !placed.has(s.id)).sort(byName);
  if (out.length && rest.length) out.push(h("optgroup", { label: t("단독 서버") }, ...rest.map(opt)));
  else out.push(...rest.map(opt));
  return out;
}
