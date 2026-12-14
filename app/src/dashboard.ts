// "대시보드": the first screen. One look at every server — when it was last checked and how it scored,
// whether it answers (checked only when asked: one read-only SSH connection per server), keys that are
// due for rotation, how old the last backup is and what was done in ESS lately. Nothing here changes a server.

import { api, errText, type ActivityEntry, type Overview, type OrgView, type SavedReportInfo, type Server, type VaultInfo } from "./api";
import { edition } from "./edition";
import { loadOrgForDashboard, orgDoorCard, orgGoTab, orgIsHost, orgIssuedCard, orgTodoItems } from "./orgpage";
import { clear, fmtDate, h } from "./util";
import { fmtUptime } from "./statlib";
import { t, tr } from "./i18n";

export type DashGo = (page: "security" | "saved" | "keys" | "esslog" | "settings" | "status" | "servers", serverId?: string) => void;

/** What the last connection check of a server found (kept while the app runs). */
interface Conn { at: number; ok: boolean; text: string }
const conn = new Map<string, Conn>();
let checking = false;

const DAY = 86400;
const STALE_CHECK_DAYS = 30;
const OLD_BACKUP_DAYS = 30;

const scoreClass = (n: number) => (n >= 90 ? "good" : n >= 70 ? "info" : n >= 40 ? "warn" : "bad");
const scoreLabel = (n: number) => (n >= 90 ? t("양호") : n >= 70 ? t("보통") : n >= 40 ? t("주의") : t("위험"));

/** "3일 전" style age of a unix time. */
function ago(unix: number): string {
  const s = Math.max(0, Math.floor(Date.now() / 1000) - unix);
  if (s < 60) return t("방금");
  if (s < 3600) return t("{0}분 전", Math.floor(s / 60));
  if (s < DAY) return t("{0}시간 전", Math.floor(s / 3600));
  return t("{0}일 전", Math.floor(s / DAY));
}

function hhmm(unix: number): string {
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** The one refresh timer of the dashboard: a new visit replaces it (the page container itself is never detached). */
let dashTimer: number | undefined;

export function renderDashboard(container: HTMLElement, ov: Overview, go: DashGo) {
  window.clearInterval(dashTimer);
  clear(container);
  const servers = ov.servers.filter((s) => !s.jump_only).sort((a, b) => a.name.localeCompare(b.name));
  const jumps = ov.servers.filter((s) => s.jump_only).length;
  const due = ov.keys.filter((k) => k.kind === "key" && k.due_for_rotation && !k.retired_at);
  let latest = new Map<string, SavedReportInfo>();
  let vault: VaultInfo | null = null;
  let recent: ActivityEntry[] = [];
  // the administrator's product with an organization: its numbers, to-dos and the members' door share this screen
  let org: OrgView | null = null;
  let doorCard: HTMLElement | null = null;

  const orgTiles = h("div", { class: "db-tiles" });
  const todoBox = h("div", { class: "db-card db-todo-card" });
  const tiles = h("div", { class: "db-tiles" });
  const table = h("div", { class: "db-card" });
  const side = h("div", { class: "db-side" });

  const tile = (label: string, value: string, note: string, cls = "", onclick?: () => void) =>
    h(onclick ? "button" : "div", { class: `db-tile ${cls}${onclick ? " go" : ""}`, type: onclick ? "button" : undefined, onclick }, h("div", { class: "db-t-l muted" }, label), h("div", { class: "db-t-v" }, value), h("div", { class: "db-t-n muted" }, note));

  const paintTiles = () => {
    clear(tiles);
    const scored = servers.map((s) => latest.get(s.id)).filter((x): x is SavedReportInfo => !!x);
    const unchecked = servers.length - scored.length;
    const staleLimit = Date.now() / 1000 - STALE_CHECK_DAYS * DAY;
    const stale = scored.filter((r) => r.at < staleLimit).length;
    const lowest = scored.length ? Math.min(...scored.map((r) => r.score)) : null;
    const avg = scored.length ? Math.round(scored.reduce((a, r) => a + r.score, 0) / scored.length) : null;
    tiles.append(
      tile(t("서버"), t("{0}대", servers.length), jumps ? t("경유 서버 {0}대 별도", jumps) : t("접속해서 쓰는 서버"), "", () => go("servers")),
      tile(t("보안 점검"), avg === null ? "—" : t("평균 {0}점", avg),
        avg === null ? t("아직 점검한 서버가 없습니다") : [t("가장 낮은 서버 {0}점", lowest ?? 0), unchecked ? t("{0}대 점검 안 함", unchecked) : "", stale ? t("{0}대 오래됨", stale) : ""].filter(Boolean).join(" · "),
        avg === null ? "" : scoreClass(Math.min(avg, lowest ?? avg)), () => go("security")),
      tile(t("교체 권장 키"), due.length ? t("{0}개", due.length) : t("없음"), due.length ? due.slice(0, 2).map((k) => k.label).join(", ") + (due.length > 2 ? " …" : "") : t("모든 키가 교체 주기 안에 있습니다"), due.length ? "warn" : "good", () => go("keys")),
      (() => {
        const at = vault?.last_backup_at ?? 0;
        const old = at === 0 || Date.now() / 1000 - at > OLD_BACKUP_DAYS * DAY;
        return tile(t("마지막 백업"), at ? ago(at) : t("백업 없음"), at ? fmtDate(at) : t("설정 › 백업에서 백업 파일을 만들어 두세요"), old ? "warn" : "good", () => go("settings"));
      })());
  };

  const paintOrgTiles = () => {
    clear(orgTiles);
    if (!org) return;
    const off = org.members.filter((m) => m.disabled).length;
    const noIp = org.members.filter((m) => m.role !== "root" && !m.allowed_ip).length;
    const grants = org.grants.filter((g) => g.active);
    const setUp = org.servers.filter((x) => x.enrolled_at !== null).length;
    const sudo = grants.filter((g) => g.sudo).length;
    orgTiles.append(
      tile(t("🏢 구성원"), t("{0}명", org.members.length), [off ? t("비활성 {0}", off) : "", noIp ? t("허용 IP 없음 {0}", noIp) : ""].filter(Boolean).join(" · ") || org.name, noIp ? "warn" : "", () => orgGoTab("members")),
      tile(t("조직 서버"), t("{0}대", org.servers.length), org.servers.length ? t("조직에 설정됨 {0}대", setUp) : t("아직 없음"), org.servers.length && setUp < org.servers.length ? "warn" : "", () => orgGoTab("servers")),
      tile(t("접속 권한"), t("{0}개", grants.length), sudo ? t("sudo {0}", sudo) : t("지금 유효한 권한"), "", () => orgGoTab("grants")),
      tile(t("최근 발급"), t("{0}건", org.issued.length), org.issued[0] ? ago(org.issued[0].issued_at) : t("아직 없음"), "", () => orgGoTab("audit")));
  };

  /** One list of everything that needs a look: the organization's items and the vault's (backup, keys due). */
  const paintTodo = () => {
    clear(todoBox);
    todoBox.style.display = org ? "" : "none";
    if (!org) return;
    const items: Node[] = [...orgTodoItems(org, loadOrg)];
    const at = vault?.last_backup_at ?? 0;
    if (at === 0 || Date.now() / 1000 - at > OLD_BACKUP_DAYS * DAY) {
      items.push(h("div", { class: "org-todo" }, h("span", {}, at ? t("마지막 백업이 {0}입니다", ago(at)) : t("백업 파일이 아직 없습니다 (조직도 함께 백업하세요)")), h("button", { class: "btn small", type: "button", onclick: () => go("settings") }, t("백업 만들기"))));
    }
    if (due.length) items.push(h("div", { class: "org-todo" }, h("span", {}, t("교체할 때가 된 키가 {0}개 있습니다", due.length)), h("button", { class: "btn small", type: "button", onclick: () => go("keys") }, t("키 열기"))));
    const noIp = org.members.filter((m) => m.role !== "root" && !m.allowed_ip);
    if (noIp.length) items.push(h("div", { class: "org-todo" }, h("span", {}, t("허용 IP 가 없어 로그인할 수 없는 구성원 {0}명: {1}", noIp.length, noIp.slice(0, 3).map((m) => m.username).join(", ") + (noIp.length > 3 ? " …" : ""))), h("button", { class: "btn small primary", type: "button", onclick: () => orgGoTab("members") }, t("구성원"))));
    todoBox.append(h("div", { class: "db-card-h" }, h("b", {}, t("확인할 일")), h("span", { class: "muted" }, items.length ? ` ${items.length}` : "")),
      h("div", { class: "db-pad db-todo" }, ...(items.length ? items : [h("span", { class: "muted" }, t("지금 처리할 일이 없습니다."))])));
  };

  /** The organization changed (a server was brought in line): read it again and redraw what depends on it. */
  async function loadOrg() {
    org = edition === "host" && orgIsHost ? await loadOrgForDashboard() : null;
    if (!tiles.isConnected) return;
    paintOrgTiles(); paintTodo(); paintTable(); paintSide();
  }

  const connCell = (s: Server) => {
    const c = conn.get(s.id);
    if (!c) return h("span", { class: "muted" }, "—");
    return h("span", { class: `db-conn ${c.ok ? "ok" : "bad"}`, title: `${hhmm(c.at / 1000)} ${t("확인")}` }, c.ok ? "● " : "✕ ", c.text);
  };

  const paintTable = () => {
    clear(table);
    const orgSet = new Set((org?.servers ?? []).filter((x) => x.enrolled_at !== null).map((x) => x.vault_server_id));
    const all = h("button", { class: "btn small", type: "button", disabled: checking || !servers.length, onclick: () => void checkAll() }, checking ? t("확인 중…") : t("전체 연결 확인"));
    table.append(h("div", { class: "db-card-h" }, h("b", {}, t("서버")), h("span", { class: "muted" }, t(" 마지막 점검과 연결 상태")), h("span", { class: "spacer" }), all));
    if (!servers.length) {
      table.append(h("div", { class: "muted db-pad" }, t("아직 서버가 없습니다. 서버를 추가하면 여기에서 한눈에 볼 수 있습니다."), h("div", { style: "margin-top:10px" }, h("button", { class: "btn primary", type: "button", onclick: () => go("servers") }, t("서버 추가하러 가기")))));
      return;
    }
    const head = h("div", { class: "db-row db-head muted" }, h("span", {}, t("서버")), h("span", {}, t("마지막 점검")), h("span", {}, t("연결")), h("span", {}));
    table.append(head);
    for (const s of servers) {
      const r = latest.get(s.id);
      const old = r && Date.now() / 1000 - r.at > STALE_CHECK_DAYS * DAY;
      table.append(h("div", { class: "db-row" },
        h("span", { class: "db-name" }, h("b", {}, s.name), h("span", { class: "muted mono" }, `${s.user}@${s.host}`), orgSet.has(s.id) ? h("span", { class: "db-tags" }, h("span", { class: "pill ok", title: t("조직에 설정된 서버입니다") }, t("조직"))) : null, s.tags.length ? h("span", { class: "db-tags" }, ...s.tags.slice(0, 3).map((x) => h("span", { class: "pill" }, x))) : null),
        r ? h("span", { class: "db-check" },
          h("span", { class: `pill sr-mini ${scoreClass(r.score)}`, title: scoreLabel(r.score) }, String(r.score)),
          h("span", { class: old ? "warn-t" : "muted", title: new Date(r.at * 1000).toLocaleString() }, `${ago(r.at)}${old ? t(" · 오래됨") : ""}`),
          r.bad + r.warn ? h("span", { class: "muted" }, `${[r.bad ? t("문제 {0}", r.bad) : "", r.warn ? t("주의 {0}", r.warn) : ""].filter(Boolean).join(" ")}`) : null)
          : h("span", { class: "muted" }, t("점검한 적 없음")),
        connCell(s),
        h("span", { class: "db-act" },
          h("button", { class: "btn small", type: "button", onclick: () => go("security", s.id) }, r ? t("다시 점검") : t("점검")),
          h("button", { class: "btn small ghost", type: "button", title: t("CPU·메모리·디스크 상태 보기"), onclick: () => go("status", s.id) }, t("상태")))));
    }
  };

  const paintSide = () => {
    clear(side);
    const keyCard = h("div", { class: "db-card" }, h("div", { class: "db-card-h" }, h("b", {}, t("🔑 교체 권장 키")), h("span", { class: "spacer" }),
      h("button", { class: "btn small ghost", type: "button", onclick: () => go("keys") }, t("키 열기"))));
    if (!due.length) keyCard.append(h("div", { class: "muted db-pad" }, t("교체할 때가 된 키가 없습니다.")));
    for (const k of due) {
      keyCard.append(h("div", { class: "db-li" }, h("b", {}, k.label), h("span", { class: "muted" }, ` ${t("{0}일 전 생성", Math.floor((Date.now() / 1000 - k.created_at) / DAY))} · ${t("서버 {0}대", k.servers_using)}`)));
    }
    const logCard = h("div", { class: "db-card" }, h("div", { class: "db-card-h" }, h("b", {}, t("📋 최근 ESS 로그")), h("span", { class: "spacer" }),
      h("button", { class: "btn small ghost", type: "button", onclick: () => go("esslog") }, t("전체 보기"))));
    if (!recent.length) logCard.append(h("div", { class: "muted db-pad" }, t("아직 기록이 없습니다")));
    for (const e of recent) {
      logCard.append(h("div", { class: "db-li db-log" }, h("span", { class: "muted mono" }, `${fmtDate(e.at)} ${hhmm(e.at)}`), h("span", { class: "db-log-t" }, tr(e.text)), e.server ? h("span", { class: "muted" }, e.server) : null));
    }
    if (org) {
      doorCard ??= orgDoorCard("db-card db-inner");
      side.append(doorCard);
      const iss = orgIssuedCard(org, "db-card db-inner");
      if (iss) side.append(iss);
    }
    side.append(keyCard, logCard);
  };

  /** One read-only SSH connection per server (three at a time): does it answer, and how long has it been up. */
  async function checkAll() {
    if (checking) return;
    checking = true;
    paintTable();
    const queue = [...servers];
    const worker = async () => {
      for (let s = queue.shift(); s; s = queue.shift()) {
        const t0 = Date.now();
        try {
          const st = await api.serverStats(s.id);
          conn.set(s.id, { at: Date.now(), ok: true, text: `${t("연결됨")} · ${t("가동 {0}", fmtUptime(st.uptime_secs))} · ${Date.now() - t0}ms` });
        } catch (e) {
          conn.set(s.id, { at: Date.now(), ok: false, text: errText(e).split("\n")[0].slice(0, 90) });
        }
        if (tiles.isConnected) paintTable();
      }
    };
    await Promise.all([worker(), worker(), worker()]);
    checking = false;
    if (tiles.isConnected) paintTable();
  }

  // The dashboard refreshes itself every 10 minutes (data and connection checks); the count-down shows when, and the
  // button does it right now.
  const EVERY = 10 * 60;
  let left = EVERY, busy = false;
  const clock = h("span", { class: "muted db-clock" });
  const mmss = (n: number) => `${String(Math.floor(n / 60)).padStart(2, "0")}:${String(n % 60).padStart(2, "0")}`;
  const paintClock = () => { clock.textContent = busy ? t("갱신 중…") : t("{0} 후 대시보드가 갱신됩니다.", mmss(left)); };
  const reload = async () => {
    const [l, v, a] = await Promise.allSettled([api.reportSavedLatest(), api.vaultInfo(), api.activityList(8)]);
    if (!tiles.isConnected) return;
    if (l.status === "fulfilled") latest = new Map(l.value.map((x) => [x.server_id, x]));
    if (v.status === "fulfilled") vault = v.value;
    if (a.status === "fulfilled") recent = a.value;
    if (edition === "host" && orgIsHost) { const o = await loadOrgForDashboard(); if (tiles.isConnected) org = o; } else org = null;
    paintOrgTiles(); paintTodo(); paintTiles(); paintTable(); paintSide();
  };
  const refreshBtn = h("button", { class: "btn small", type: "button", title: t("지금 바로 새로고침"), onclick: () => void refresh() }, t("↻ 새로고침"));
  async function refresh() {
    if (busy) return;
    busy = true; left = EVERY; refreshBtn.disabled = true; paintClock();
    try { await reload(); await checkAll(); } finally { busy = false; refreshBtn.disabled = false; left = EVERY; paintClock(); }
  }
  dashTimer = window.setInterval(() => {
    if (!tiles.isConnected) { window.clearInterval(dashTimer); return; }
    if (busy) return;
    left -= 1;
    if (left <= 0) void refresh(); else paintClock();
  }, 1000);
  paintClock();

  container.append(h("div", { class: "page db" },
    h("div", { class: "db-titlebar" }, h("h1", {}, t("🏠 대시보드")), clock, refreshBtn),
    orgTiles, tiles, todoBox, h("div", { class: "db-grid" }, table, side)));
  paintOrgTiles(); paintTodo(); paintTiles(); paintTable(); paintSide();
  void reload();
}
