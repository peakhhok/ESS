// "일괄 점검": check several servers one after another and see them all on one screen — a score per server, a
// section-by-section heat map, and the problems that several servers share. It only reads (the same read-only check
// as the security report, one server at a time); fixing is still done in a server's own report.

import { createBoard, type Card } from "./board";
import { api, errText, type Grade, type Overview, type ReportNote, type SecurityReport, type Server } from "./api";
import { adjusted, nkey, primeSecurityReport, problem, waives, type NoteMap } from "./securitypage";
import { clear, fmtDateTime, h } from "./util";
import { t, tr } from "./i18n";

/** How many servers are read at the same time. */
const PARALLEL = 3;

interface Result { at: number; report: SecurityReport; notes: NoteMap; fresh: boolean }
const results = new Map<string, Result>();
const failed = new Map<string, string>();
const running = new Set<string>();
let picked: Set<string> | null = null;
let stopRequested = false;
let batch: { done: number; total: number } | null = null;
let repaintNow: (() => void) | null = null;

const scoreClass = (n: number) => (n >= 90 ? "good" : n >= 70 ? "info" : n >= 40 ? "warn" : "bad");
const scoreLabel = (n: number) => (n >= 90 ? t("양호") : n >= 70 ? t("보통") : n >= 40 ? t("주의") : t("위험"));
const GRADE_ICON: Record<Grade, string> = { bad: "✕", warn: "⚠", unknown: "?", info: "ℹ", good: "✓" };
const GRADE_RANK: Record<Grade, number> = { bad: 0, warn: 1, unknown: 2, info: 3, good: 4 };
const DAY = 86400;

/** A grade counted in the picture: findings the user marked as false alarms or accepted risks are left out. */
const counts = (r: Result, sectionId: string, title: string, grade: Grade) => !(problem(grade) && waives(r.notes.get(nkey(sectionId, title))));

function ago(unix: number): string {
  const s = Math.max(0, Math.floor(Date.now() / 1000) - unix);
  if (s < 60) return t("방금");
  if (s < 3600) return t("{0}분 전", Math.floor(s / 60));
  if (s < DAY) return t("{0}시간 전", Math.floor(s / 3600));
  return t("{0}일 전", Math.floor(s / DAY));
}

const notesOf = async (id: string): Promise<NoteMap> => {
  try {
    return new Map((await api.reportNotes(id)).map((n: ReportNote) => [nkey(n.section, n.title), n]));
  } catch {
    return new Map();
  }
};

/** What each server's newest saved report said, read once when the page opens (nothing is checked yet). */
async function loadSaved(servers: Server[]) {
  let latest;
  try {
    latest = await api.reportSavedLatest();
  } catch {
    return;
  }
  await Promise.all(servers.map(async (s) => {
    if (results.has(s.id)) return;
    const info = latest.find((x) => x.server_id === s.id);
    if (!info) return;
    try {
      const saved = await api.reportSavedRead(info.id);
      if (!results.has(s.id)) results.set(s.id, { at: info.at, report: saved.report, notes: await notesOf(s.id), fresh: false });
    } catch {
      /* an unreadable saved report just counts as "not checked" */
    }
  }));
}

/** Check one server and keep the result (the backend also saves it under 저장된 리포트). */
async function checkOne(id: string) {
  running.add(id);
  failed.delete(id);
  repaintNow?.();
  try {
    const report = await api.securityReport(id, null);
    const notes = await notesOf(id);
    results.set(id, { at: Math.floor(Date.now() / 1000), report, notes, fresh: true });
    primeSecurityReport(id, report, notes);
  } catch (e) {
    failed.set(id, errText(e));
  } finally {
    running.delete(id);
    if (batch) batch.done++;
    repaintNow?.();
  }
}

async function runBatch(ids: string[]) {
  if (batch || !ids.length) return;
  stopRequested = false;
  batch = { done: 0, total: ids.length };
  const queue = [...ids];
  const worker = async () => {
    for (;;) {
      const id = stopRequested ? undefined : queue.shift();
      if (!id) return;
      await checkOne(id);
    }
  };
  repaintNow?.();
  await Promise.all(Array.from({ length: Math.min(PARALLEL, ids.length) }, worker));
  batch = null;
  repaintNow?.();
}

/** The section columns of the heat map: the sections of every report, in the order they first appear. */
function columns(rs: Result[]): { id: string; title: string }[] {
  const seen = new Map<string, string>();
  for (const r of rs) for (const s of r.report.sections) if (!seen.has(s.id)) seen.set(s.id, s.title);
  return [...seen].map(([id, title]) => ({ id, title }));
}

export function renderFleet(container: HTMLElement, ov: Overview, go: (serverId: string, focus?: { section: string; title?: string }) => void) {
  clear(container);
  const servers = ov.servers.filter((s) => !s.jump_only).sort((a, b) => a.name.localeCompare(b.name));
  const title = h("div", { class: "db-titlebar" }, h("h1", {}, t("🧭 일괄 점검")), h("span", { class: "spacer" }));
  const page = h("div", { class: "page fl-page" }, title,
    h("div", { class: "sub" }, t("서버 여러 대를 차례로 점검해서 한 화면에 모아 봅니다. 읽기만 하며 서버를 바꾸지 않습니다. 고치는 것은 서버를 눌러 그 서버의 리포트에서 합니다.")));
  container.append(page);
  if (!servers.length) {
    page.append(h("div", { class: "muted" }, t("서버를 먼저 추가하세요.")));
    return;
  }
  if (!picked) picked = new Set(servers.map((s) => s.id));
  for (const id of [...picked]) if (!servers.some((s) => s.id === id)) picked.delete(id);

  const controls = h("div", { class: "db-card fl-controls" });
  const tileEls = [0, 1, 2, 3].map(() => h("div", { class: "db-tiles" })); // one number per card
  const matrix = h("div", { class: "db-card fl-matrix" });
  const common = h("div", { class: "db-card fl-common" });
  // the picker stays put; the numbers, the table and the shared problems are cards to arrange (board.ts)
  const C = (id: string, cardTitle: string, el: HTMLElement, min: [number, number], def: [number, number, number, number], fit = false): Card => ({ id, title: cardTitle, el, min, def, fit });
  const cards: Card[] = [
    C("t-avg", t("평균 점수"), tileEls[0], [2, 3], [0, 0, 3, 4]),
    C("t-low", t("가장 낮은 서버"), tileEls[1], [2, 3], [3, 0, 3, 4]),
    C("t-bad", t("문제 항목"), tileEls[2], [2, 3], [6, 0, 3, 4]),
    C("t-unchecked", t("점검 안 함 · 오래됨"), tileEls[3], [2, 3], [9, 0, 3, 4]),
    C("matrix", t("서버 × 점검 영역"), matrix, [5, 4], [0, 4, 12, 6], true),
    C("common", t("서버마다 나온 문제"), common, [4, 4], [0, 10, 12, 6], true),
  ];
  const board = createBoard({ key: "ess.fleetLayout", cards, shown: cards.map((c) => c.id) });
  title.append(board.tools);
  page.append(controls, board.el);

  const paintControls = () => {
    clear(controls);
    const addr = (s: Server) => (s.port && s.port !== 22 ? `${s.host}:${s.port}` : s.host);
    const row = (s: Server, nested: boolean) => {
      const cb = h("input", { type: "checkbox" }) as HTMLInputElement;
      cb.checked = picked!.has(s.id);
      cb.disabled = !!batch;
      cb.addEventListener("change", () => { if (cb.checked) picked!.add(s.id); else picked!.delete(s.id); paintControls(); });
      return h("label", { class: `fl-pick${nested ? " nested" : ""}`, "data-server": s.name }, cb, h("span", {}, s.name), h("span", { class: "fl-addr muted" }, addr(s)));
    };
    // servers reached through a jump host (bastion) are listed under it; ticking the bastion ticks them all
    const byVia = new Map<string, Server[]>();
    for (const s of servers) if (s.via && ov.servers.some((x) => x.id === s.via)) byVia.set(s.via, [...(byVia.get(s.via) ?? []), s]);
    const groups: HTMLElement[] = [];
    const bastions = ov.servers.filter((b) => byVia.has(b.id)).sort((a, b) => a.name.localeCompare(b.name));
    for (const b of bastions) {
      const kids = byVia.get(b.id)!;
      const cb = h("input", { type: "checkbox" }) as HTMLInputElement;
      const own = !b.jump_only; // a bastion that is also a normal server counts itself too
      const members = own ? [b, ...kids] : kids;
      const n = members.filter((m) => picked!.has(m.id)).length;
      cb.checked = n === members.length;
      cb.indeterminate = n > 0 && n < members.length;
      cb.disabled = !!batch;
      cb.addEventListener("change", () => { for (const m of members) { if (cb.checked) picked!.add(m.id); else picked!.delete(m.id); } paintControls(); });
      groups.push(h("div", { class: "fl-group", "data-bastion": b.name },
        h("label", { class: "fl-pick fl-bastion" }, cb, h("span", {}, `🛡 ${b.name}`), h("span", { class: "fl-addr muted" }, addr(b)), h("span", { class: "muted small" }, t("경유 서버 {0}대", kids.length))),
        ...kids.map((k) => row(k, true))));
    }
    const grouped = new Set([...byVia.values()].flat().map((s) => s.id));
    const bastionOwn = new Set(bastions.filter((b) => !b.jump_only).map((b) => b.id));
    const direct = servers.filter((s) => !grouped.has(s.id) && !bastionOwn.has(s.id));
    const boxes = [...direct.map((s) => row(s, false)), ...groups];
    const all = h("button", { class: "btn small ghost", type: "button", disabled: !!batch, onclick: () => { picked = picked!.size === servers.length ? new Set() : new Set(servers.map((s) => s.id)); paintControls(); } }, picked!.size === servers.length ? t("모두 해제") : t("모두 선택"));
    const start = h("button", { class: "btn primary", type: "button", disabled: !!batch || !picked!.size, onclick: () => void runBatch(servers.filter((s) => picked!.has(s.id)).map((s) => s.id)) },
      batch ? t("점검 중… {0}/{1}", batch.done, batch.total) : t("선택한 {0}대 점검 시작", picked!.size));
    const stop = batch ? h("button", { class: "btn ghost", type: "button", disabled: stopRequested, onclick: () => { stopRequested = true; paintControls(); } }, stopRequested ? t("멈추는 중…") : t("중지")) : null;
    const bar = batch ? h("div", { class: "fl-bar", title: `${batch.done}/${batch.total}` }, h("div", { class: "fl-bar-in", style: `width:${Math.round((batch.done / batch.total) * 100)}%` })) : null;
    controls.append(h("div", { class: "fl-picks" }, ...boxes), h("div", { class: "fl-actions" }, ...[all, start, stop].filter((x): x is HTMLButtonElement => !!x)), ...(bar ? [bar] : []),
      h("div", { class: "muted fl-note" }, t("서버마다 접속 한 번으로 읽고 {0}대씩 동시에 점검합니다. sudo 권한이 없는 서버는 관리자 권한이 필요한 항목이 '확인 못 함'으로 나옵니다. 결과는 '저장된 리포트'에도 남습니다.", PARALLEL)));
  };

  const paintTiles = () => {
    const rows = servers.map((s) => ({ s, r: results.get(s.id) })).filter((x): x is { s: Server; r: Result } => !!x.r);
    const scored = rows.map((x) => ({ ...x, score: adjusted(x.r.report, x.r.notes).score }));
    const unchecked = servers.length - rows.length;
    const old = rows.filter((x) => x.r.at < Date.now() / 1000 - 30 * DAY).length;
    let bad = 0, warn = 0, unknown = 0;
    for (const { r } of rows) for (const sec of r.report.sections) for (const c of sec.checks) {
      if (!counts(r, sec.id, c.title, c.grade)) continue;
      if (c.grade === "bad") bad++; else if (c.grade === "warn") warn++; else if (c.grade === "unknown") unknown++;
    }
    const avg = scored.length ? Math.round(scored.reduce((a, x) => a + x.score, 0) / scored.length) : null;
    const low = scored.length ? scored.reduce((a, x) => (x.score < a.score ? x : a)) : null;
    const tile = (label: string, value: string, note: string, cls = "") => h("div", { class: `db-tile ${cls}` }, h("div", { class: "db-t-l muted" }, label), h("div", { class: "db-t-v" }, value), h("div", { class: "db-t-n muted" }, note));
    [
      tile(t("평균 점수"), avg === null ? "—" : t("{0}점", avg), avg === null ? t("아직 점검한 서버가 없습니다") : `${scoreLabel(avg)} · ${t("{0}대 기준", scored.length)}`, avg === null ? "" : scoreClass(avg)),
      tile(t("가장 낮은 서버"), low ? low.s.name : "—", low ? t("{0}점", low.score) : "", low ? scoreClass(low.score) : ""),
      tile(t("문제 항목"), t("✕ {0} · ⚠ {1}", bad, warn), unknown ? t("확인 못 한 항목 {0}개", unknown) : t("모든 항목을 읽었습니다"), bad ? "bad" : warn ? "warn" : rows.length ? "good" : ""),
      tile(t("점검 안 함 · 오래됨"), t("{0}대 · {1}대", unchecked, old), t("오래됨 = 30일 넘게 점검하지 않음"), unchecked || old ? "warn" : rows.length ? "good" : ""),
    ].forEach((el, i) => tileEls[i].replaceChildren(el));
  };

  const paintMatrix = () => {
    clear(matrix);
    const rs = [...results.values()];
    const cols = columns(rs);
    matrix.append(h("div", { class: "db-card-h" }, t("서버 × 점검 영역")), h("div", { class: "muted fl-note" }, t("칸의 숫자는 문제·주의·확인 못 한 항목 수입니다. 칸을 누르면 그 서버의 리포트가 열립니다. 오탐·위험 감수로 표시한 항목은 뺍니다.")));
    const head = h("tr", {}, h("th", {}, t("서버")), h("th", {}, t("점수")), ...cols.map((c) => h("th", {}, tr(c.title))), h("th", {}, t("점검")));
    const body = servers.map((s) => {
      const r = results.get(s.id);
      const busy = running.has(s.id);
      const err = failed.get(s.id);
      const name = h("td", { class: "fl-name" }, h("button", { class: "link fl-open", type: "button", onclick: () => go(s.id) }, s.name));
      if (!r) {
        const note = busy ? t("점검 중…") : err ? t("점검하지 못했습니다") : t("점검 안 함");
        return h("tr", { class: `fl-row ${err ? "err" : ""}` }, name, h("td", { colspan: String(cols.length + 2), class: err ? "fl-err" : "muted", title: err ?? "" }, busy ? h("span", { class: "fl-spin" }, "⏳ ", note) : err ? `⚠ ${note} — ${err}` : note), h("td", {}, ""));
      }
      const sc = adjusted(r.report, r.notes).score;
      const cells = cols.map((c) => {
        const sec = r.report.sections.find((x) => x.id === c.id);
        if (!sec) return h("td", { class: "fl-c na", title: t("이 서버에는 없는 영역입니다") }, "–");
        const live = sec.checks.filter((x) => counts(r, sec.id, x.title, x.grade));
        const bad = live.filter((x) => x.grade === "bad").length, warn = live.filter((x) => x.grade === "warn").length, unk = live.filter((x) => x.grade === "unknown").length;
        const worst = live.length ? live.map((x) => x.grade).sort((a, b) => GRADE_RANK[a] - GRADE_RANK[b])[0] : "good";
        const n = bad + warn + unk;
        const cls = bad ? "bad" : warn ? "warn" : unk ? "unknown" : worst === "info" ? "info" : "good";
        const tip = live.filter((x) => problem(x.grade)).map((x) => `${GRADE_ICON[x.grade]} ${tr(x.title)}`).join("\n");
        return h("td", { class: `fl-c ${cls}`, title: tip || t("문제 없음"), onclick: () => go(s.id, { section: sec.id }) }, n ? String(n) : "✓");
      });
      const limited = !r.report.privileged;
      return h("tr", { class: `fl-row${busy ? " busy" : ""}` }, name,
        h("td", {}, h("span", { class: `pill sr-mini ${scoreClass(sc)}`, style: "margin:0" }, String(sc))), ...cells,
        h("td", { class: "muted fl-when", title: fmtDateTime(r.at) }, busy ? "⏳" : ago(r.at), limited ? h("span", { class: "pill warn", style: "margin-left:6px", title: t("관리자 권한으로 읽지 못해 일부 항목이 '확인 못 함'입니다") }, t("권한 제한")) : null, err ? h("span", { class: "pill bad", style: "margin-left:6px", title: err }, t("실패")) : null));
    });
    matrix.append(h("div", { class: "fl-scroll" }, h("table", { class: "fl-table" }, h("thead", {}, head), h("tbody", {}, ...body))));
  };

  const paintCommon = () => {
    clear(common);
    interface Group { title: string; grade: Grade; section: string; sectionId: string; servers: { s: Server; detail: string; title: string }[] }
    const groups = new Map<string, Group>();
    for (const s of servers) {
      const r = results.get(s.id);
      if (!r) continue;
      for (const sec of r.report.sections) for (const c of sec.checks) {
        if (!problem(c.grade) || !counts(r, sec.id, c.title, c.grade)) continue;
        // numbers in a title ("12번 있었습니다") differ per server: group by the sentence without them
        const key = `${sec.id}\u0000${c.title.replace(/\d+/g, "#")}`;
        const g = groups.get(key) ?? { title: c.title, grade: c.grade, section: sec.title, sectionId: sec.id, servers: [] };
        if (GRADE_RANK[c.grade] < GRADE_RANK[g.grade]) g.grade = c.grade;
        g.servers.push({ s, detail: c.detail, title: c.title });
        groups.set(key, g);
      }
    }
    const list = [...groups.values()].sort((a, b) => GRADE_RANK[a.grade] - GRADE_RANK[b.grade] || b.servers.length - a.servers.length || a.title.localeCompare(b.title));
    common.append(h("div", { class: "db-card-h" }, t("서버마다 나온 문제")), h("div", { class: "muted fl-note" }, t("같은 문제가 몇 대에서 나왔는지 모았습니다. 많은 서버에 공통인 것부터 보면 한 번에 줄일 수 있습니다.")));
    if (!results.size) {
      common.append(h("div", { class: "muted fl-pad" }, t("점검한 서버가 없습니다. 위에서 서버를 고르고 점검을 시작하세요.")));
      return;
    }
    if (!list.length) {
      common.append(h("div", { class: "callout ok" }, t("문제나 주의 항목이 없습니다.")));
      return;
    }
    let showAll = false;
    const body = h("div", {});
    const paintList = () => {
      clear(body);
      for (const g of (showAll ? list : list.slice(0, 15))) {
        body.append(h("div", { class: `fl-issue ${g.grade}` },
          h("div", { class: "fl-i-h" }, h("span", { class: `fl-i-ic ${g.grade}` }, GRADE_ICON[g.grade]), h("span", { class: "fl-i-t" }, tr(g.title)), h("span", { class: "pill", title: g.section }, tr(g.section)),
            h("span", { class: `pill ${g.grade === "bad" ? "bad" : g.grade === "warn" ? "warn" : ""}` }, t("{0}대", g.servers.length))),
          h("div", { class: "fl-i-s" }, ...g.servers.map((x) => h("button", { class: "btn small ghost fl-chip", type: "button", title: tr(x.detail), onclick: () => go(x.s.id, { section: g.sectionId, title: x.title }) }, x.s.name)))));
      }
      if (list.length > 15 && !showAll) body.append(h("button", { class: "btn small ghost", type: "button", onclick: () => { showAll = true; paintList(); } }, t("나머지 {0}개 더 보기", list.length - 15)));
    };
    paintList();
    common.append(body);
  };

  const paintAll = () => { paintControls(); paintTiles(); paintMatrix(); paintCommon(); };
  repaintNow = () => { if (container.contains(page)) paintAll(); else repaintNow = null; };
  paintAll();
  board.relayout();
  void loadSaved(servers).then(() => { if (container.contains(page)) paintAll(); });
}
