// "대시보드": the first screen. One look at every server — when it was last checked and how it scored,
// whether it answers (checked only when asked: one read-only SSH connection per server), keys that are
// due for rotation, how old the last backup is and what was done in ESS lately. Nothing here changes a server.

import { api, errText, type ActivityEntry, type Overview, type OrgView, type SavedReportInfo, type Server, type VaultInfo, type VulnView } from "./api";
import * as lay from "./dashlayout";
import { band, distChart, trendChart } from "./dashcharts";
import { edition } from "./edition";
import { loadOrgForDashboard, orgDoorCard, orgGoTab, orgIsHost, orgIssuedCard, orgTodoItems } from "./orgpage";
import { clear, fmtDate, h } from "./util";
import { fmtUptime } from "./statlib";
import { t, tr } from "./i18n";

export type DashGo = (page: "security" | "saved" | "keys" | "esslog" | "settings" | "status" | "servers" | "vulns", serverId?: string) => void;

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
  const tiles = h("div", { class: "db-tiles" }); // the four tiles are painted here and then handed to their own cards
  const table = h("div", { class: "db-card" });
  const side = h("div", { class: "db-side" });

  const tile = (label: string, value: string, note: string, cls = "", onclick?: () => void) =>
    h(onclick ? "button" : "div", { class: `db-tile ${cls}${onclick ? " go" : ""}`, type: onclick ? "button" : undefined, onclick }, h("div", { class: "db-t-l muted" }, label), h("div", { class: "db-t-v" }, value), h("div", { class: "db-t-n muted" }, note));

  const paintTilesRaw = () => {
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

  const paintTiles = () => {
    paintTilesRaw();
    const k = [...tiles.children];
    tileEls.forEach((el, i) => el.replaceChildren(...(k[i] ? [k[i]] : [])));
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
    if (!board.isConnected) return;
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
    // one grid for the whole list: the titles and every row share the same columns, whatever their buttons say
    const list = h("div", { class: "db-srvlist" }, head);
    table.append(list);
    for (const s of servers) {
      const r = latest.get(s.id);
      const old = r && Date.now() / 1000 - r.at > STALE_CHECK_DAYS * DAY;
      list.append(h("div", { class: "db-row" },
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
    // "이름 - 주소" so two servers with the same name stay apart.
    const who = (name: string) => { const host = ov.servers.find((x) => x.name === name)?.host; return host ? `${name} - ${host}` : name; };
    for (const e of recent) {
      logCard.append(h("div", { class: "db-li db-log" },
        h("div", { class: "db-log-h" }, e.server ? h("span", { class: "db-log-s", title: who(e.server) }, who(e.server)) : null, h("span", { class: "muted mono db-log-d" }, `${fmtDate(e.at)} ${hhmm(e.at)}`)),
        h("span", { class: "db-log-t" }, tr(e.text))));
    }
    if (org) {
      doorCard ??= orgDoorCard("db-card db-inner");
      doorEl.replaceChildren(doorCard);
      const iss = orgIssuedCard(org, "db-card db-inner");
      issuedEl.replaceChildren(...(iss ? [iss] : []));
    }
    if (!org) { doorEl.replaceChildren(); issuedEl.replaceChildren(); }
    keysEl.replaceChildren(keyCard);
    logEl.replaceChildren(logCard);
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
        if (board.isConnected) paintTable();
      }
    };
    await Promise.all([worker(), worker(), worker()]);
    checking = false;
    if (board.isConnected) paintTable();
  }

  // The dashboard refreshes itself every 10 minutes (data and connection checks); the count-down shows when, and the
  // button does it right now.
  const EVERY = 10 * 60;
  let left = EVERY, busy = false;
  const clock = h("span", { class: "muted db-clock" });
  const mmss = (n: number) => `${String(Math.floor(n / 60)).padStart(2, "0")}:${String(n % 60).padStart(2, "0")}`;
  const paintClock = () => { clock.textContent = busy ? t("갱신 중…") : t("{0} 후 대시보드가 갱신됩니다.", mmss(left)); };
  const reload = async () => {
    const [l, v, a, hs] = await Promise.allSettled([api.reportSavedLatest(), api.vaultInfo(), api.activityList(8), api.reportSavedList(null)]);
    const vv = await Promise.allSettled(servers.map((x) => api.vulnLatest(x.id)));
    if (!board.isConnected) return;
    if (l.status === "fulfilled") latest = new Map(l.value.map((x) => [x.server_id, x]));
    if (v.status === "fulfilled") vault = v.value;
    if (a.status === "fulfilled") recent = a.value;
    if (hs.status === "fulfilled") history = hs.value;
    vulnViews = new Map();
    vv.forEach((r, i) => { if (r.status === "fulfilled" && r.value.report) vulnViews.set(servers[i].id, r.value); });
    if (edition === "host" && orgIsHost) { const o = await loadOrgForDashboard(); if (board.isConnected) org = o; } else org = null;
    paintOrgTiles(); paintTodo(); paintTiles(); paintTable(); paintSide(); paintExtra();
  };
  const refreshBtn = h("button", { class: "btn small", type: "button", title: t("지금 바로 새로고침"), onclick: () => void refresh() }, t("↻ 새로고침"));
  async function refresh() {
    if (busy) return;
    busy = true; left = EVERY; refreshBtn.disabled = true; paintClock();
    try { await reload(); await checkAll(); } finally { busy = false; refreshBtn.disabled = false; left = EVERY; paintClock(); }
  }
  dashTimer = window.setInterval(() => {
    if (!board.isConnected) { window.clearInterval(dashTimer); return; }
    if (busy) return;
    left -= 1;
    if (left <= 0) void refresh(); else paintClock();
  }, 1000);
  paintClock();

  // ---- the extra cards: charts and lists made from the saved checks (nothing here connects to a server)
  let history: SavedReportInfo[] = [];
  let vulnViews = new Map<string, VulnView>();
  const filler = () => h("div", { class: "dbw-fill" });
  const tileEls = [filler(), filler(), filler(), filler()];
  const doorEl = filler(), issuedEl = filler(), keysEl = filler(), logEl = filler();
  const trendEl = filler(), distEl = filler(), barsEl = filler(), staleEl = filler(), vulnEl = filler(), memoEl = filler();
  const card = (title: string, body: Node[], open?: () => void) =>
    h("div", { class: "db-card" }, h("div", { class: "db-card-h" }, h("b", {}, title), h("span", { class: "spacer" }),
      open ? h("button", { class: "btn small ghost", type: "button", onclick: open }, t("열기")) : null), ...body);
  const empty = (text: string) => h("div", { class: "muted db-pad" }, text);

  const paintExtra = () => {
    const names = new Map(servers.map((x) => [x.id, x.name]));
    const lat = servers.map((x) => latest.get(x.id)).filter((x): x is SavedReportInfo => !!x);
    // 보안 점수 추이
    const tc = trendChart(history, names);
    trendEl.replaceChildren(card(t("보안 점수 추이"), tc
      ? [h("div", { class: "dbc-wrap", innerHTML: tc.html }), h("div", { class: "dbc-legend" }, ...tc.legend.map((l) => h("span", {}, h("i", { style: `background:${l.color}` }), `${l.name} ${l.last}`)))]
      : [empty(t("같은 서버를 두 번 이상 점검하면 점수가 어떻게 변했는지 선 그래프로 보입니다."))], () => go("saved")));
    // 점수 분포
    const dc = distChart(lat, servers.length - lat.length);
    distEl.replaceChildren(card(t("점수 분포"), servers.length
      ? [h("div", { class: "dbc-dist" }, h("div", { class: "dbc-wrap dbc-donut", innerHTML: dc.html }),
        h("div", { class: "dbc-parts" }, ...dc.parts.map((x) => h("div", {}, h("i", { style: `background:${x.color}` }), `${x.label} `, h("b", {}, String(x.n))))))]
      : [empty(t("아직 서버가 없습니다."))], () => go("security")));
    // 서버별 점수
    const scored = [...lat].sort((x, y) => x.score - y.score);
    barsEl.replaceChildren(card(t("서버별 점수"), scored.length
      ? scored.map((r) => h("button", { class: "dbc-bar", type: "button", title: t("누르면 이 서버의 보안 리포트로 갑니다"), onclick: () => go("security", r.server_id) },
        h("span", { class: "dbc-bn" }, names.get(r.server_id) ?? r.server_name),
        h("span", { class: "dbc-track" }, h("span", { class: `dbc-fill ${band(r.score)}`, style: `width:${Math.max(2, r.score)}%` })),
        h("b", {}, String(r.score))))
      : [empty(t("아직 점검한 서버가 없습니다."))], () => go("security")));
    // 오래된 점검
    const limit = Date.now() / 1000 - STALE_CHECK_DAYS * DAY;
    const stale = servers.map((x) => ({ x, r: latest.get(x.id) })).filter((e) => !e.r || e.r.at < limit).sort((p, q) => (p.r?.at ?? 0) - (q.r?.at ?? 0));
    staleEl.replaceChildren(card(t("점검이 필요한 서버"), stale.length
      ? stale.map(({ x, r }) => h("div", { class: "db-li dbc-li" }, h("b", {}, x.name), h("span", { class: "muted" }, r ? t("{0} 점검", ago(r.at)) : t("점검한 적 없음")),
        h("span", { class: "spacer" }), h("button", { class: "btn small", type: "button", onclick: () => go("security", x.id) }, t("점검"))))
      : [empty(servers.length ? t("모든 서버를 {0}일 안에 점검했습니다.", STALE_CHECK_DAYS) : t("아직 서버가 없습니다."))]));
    // 취약점 요약 (the saved results of 🛡 취약점; read from this PC)
    const rows = servers.map((x) => ({ x, v: vulnViews.get(x.id) }));
    vulnEl.replaceChildren(card(t("취약점 요약"), servers.length
      ? rows.map(({ x, v }) => {
        const p = v && v.history.length ? v.history[v.history.length - 1] : null;
        return h("button", { class: "db-li dbc-li dbc-vul", type: "button", onclick: () => go("vulns", x.id) }, h("b", {}, x.name),
          v?.report ? h("span", { class: "dbc-chips" },
            h("span", { class: `pill ${p && p.critical ? "bad" : "good"}` }, t("위험 {0}", p?.critical ?? 0)), h("span", { class: `pill ${p && p.high ? "warn" : "good"}` }, t("높음 {0}", p?.high ?? 0)),
            h("span", { class: "muted" }, t("전체 {0}건 · {1}", v.total, ago(v.report.at))))
            : h("span", { class: "muted" }, t("조회한 적 없음")));
      })
      : [empty(t("아직 서버가 없습니다."))], () => go("vulns")));
  };
  // 메모: kept on this PC
  const MEMO = "ess.dashMemo";
  const memo = h("textarea", { class: "dbw-memo", spellcheck: false, placeholder: t("할 일이나 기억해 둘 것을 적어 두세요. 이 PC에만 저장됩니다.") }) as HTMLTextAreaElement;
  try { memo.value = localStorage.getItem(MEMO) ?? ""; } catch { /* no saved memo */ }
  memo.addEventListener("input", () => { try { localStorage.setItem(MEMO, memo.value); } catch { /* ignore */ } });
  memoEl.append(h("div", { class: "db-card dbw-memo-card" }, h("div", { class: "db-card-h" }, h("b", {}, t("메모"))), memo));

  // ---- the board: every block is a card that can be moved, resized, hidden and brought back
  interface W { spec: lay.Spec; title: string; el: HTMLElement; org: boolean }
  const W = (id: string, title: string, el: HTMLElement, min: [number, number], def: [number, number, number, number], org = false): W =>
    ({ spec: { id, min: { w: min[0], h: min[1] }, def: { x: def[0], y: def[1], w: def[2], h: def[3] } }, title, el, org });
  const widgets: W[] = [
    W("o-tiles", t("조직 현황"), orgTiles, [4, 3], [0, 0, 12, 4], true),
    W("todo", t("확인할 일"), todoBox, [4, 3], [0, 4, 12, 5], true),
    W("t-servers", t("서버 수"), tileEls[0], [2, 3], [0, 9, 3, 4]),
    W("t-score", t("보안 점검 평균"), tileEls[1], [2, 3], [3, 9, 3, 4]),
    W("t-keys", t("교체 권장 키 (개수)"), tileEls[2], [2, 3], [6, 9, 3, 4]),
    W("t-backup", t("마지막 백업"), tileEls[3], [2, 3], [9, 9, 3, 4]),
    W("servers", t("서버 목록"), table, [5, 5], [0, 13, 8, 14]),
    W("keys", t("교체 권장 키"), keysEl, [3, 4], [8, 13, 4, 6]),
    W("log", t("최근 ESS 로그"), logEl, [3, 4], [8, 19, 4, 8]),
    W("door", t("구성원 접속 창"), doorEl, [3, 4], [8, 27, 4, 8], true),
    W("issued", t("최근 발급"), issuedEl, [3, 4], [8, 37, 4, 8], true),
    W("trend", t("보안 점수 추이"), trendEl, [4, 6], [0, 27, 8, 10]),
    W("dist", t("점수 분포"), distEl, [3, 6], [8, 45, 4, 10]),
    W("bars", t("서버별 점수"), barsEl, [3, 4], [0, 55, 6, 9]),
    W("stale", t("점검이 필요한 서버"), staleEl, [3, 4], [6, 55, 6, 9]),
    W("vulns", t("취약점 요약"), vulnEl, [4, 4], [0, 64, 8, 9]),
    W("memo", t("메모"), memoEl, [3, 4], [8, 64, 4, 9]),
  ];
  const specs = new Map(widgets.map((w) => [w.spec.id, w.spec]));
  const SHOWN = ["o-tiles", "todo", "t-servers", "t-score", "t-keys", "t-backup", "servers", "keys", "log", "door", "issued", "trend", "dist"];
  let saved = lay.load(widgets.map((w) => w.spec), SHOWN);
  let editing = false;
  const avail = (id: string) => { const w = widgets.find((x) => x.spec.id === id)!; return !w.org || (edition === "host" && orgIsHost); };
  const visible = () => saved.shown.filter(avail);
  const CELL_H = 24, GAP = 12, STACK_BELOW = 860;

  const board = h("div", { class: "dbboard" });
  const ghost = h("div", { class: "dbw-ghost", hidden: true });
  const slots = new Map<string, HTMLElement>();
  for (const w of widgets) {
    const id = w.spec.id;
    slots.set(id, h("div", { class: "dbw", "data-w": id },
      h("div", { class: "dbw-body" }, w.el),
      h("div", { class: "dbw-edit" }, h("span", { class: "dbw-name" }, w.title), h("button", { class: "dbw-x", type: "button", title: t("이 카드 숨기기"), onclick: (e: Event) => { e.stopPropagation(); hide(id); } }, "✕")),
      h("div", { class: "dbw-rz r", title: t("끌어서 크기 조절") }), h("div", { class: "dbw-rz b", title: t("끌어서 크기 조절") }), h("div", { class: "dbw-rz c", title: t("끌어서 크기 조절") })));
  }
  board.append(...widgets.map((w) => slots.get(w.spec.id)!), ghost);
  const stacked = () => board.clientWidth < STACK_BELOW;
  const pitch = () => { const col = (board.clientWidth - GAP * (lay.COLS - 1)) / lay.COLS; return { col, px: col + GAP, py: CELL_H + GAP }; };
  const place = (el: HTMLElement, b: lay.Box) => {
    const m = pitch();
    el.style.left = `${b.x * m.px}px`; el.style.top = `${b.y * m.py}px`;
    el.style.width = `${b.w * m.col + (b.w - 1) * GAP}px`; el.style.height = `${b.h * CELL_H + (b.h - 1) * GAP}px`;
  };
  function applyLayout(boxes: Record<string, lay.Box>, skip?: string) {
    const ids = visible();
    for (const w of widgets) slots.get(w.spec.id)!.hidden = !ids.includes(w.spec.id);
    board.classList.toggle("stack", stacked());
    if (stacked()) {
      for (const sl of slots.values()) { const st = sl.style; st.left = st.top = st.width = st.height = ""; }
      board.style.height = "";
      [...ids].sort((a, b) => boxes[a].y - boxes[b].y || boxes[a].x - boxes[b].x).forEach((id) => board.append(slots.get(id)!));
      board.append(ghost);
      return;
    }
    for (const id of ids) if (id !== skip) place(slots.get(id)!, boxes[id]);
    board.style.height = `${Math.max(1, lay.rows(boxes, ids)) * (CELL_H + GAP) - GAP}px`;
  }
  const relayout = () => { saved.boxes = lay.settle(specs, saved.boxes, visible()); applyLayout(saved.boxes); };
  const hide = (id: string) => { saved.shown = saved.shown.filter((x) => x !== id); lay.save(saved); relayout(); paintTools(); };
  const show = (id: string) => {
    if (!saved.shown.includes(id)) saved.shown.push(id);
    // a card that comes back goes to the bottom, where it does not push the others about
    saved.boxes[id] = { ...saved.boxes[id], y: lay.rows(saved.boxes, visible().filter((x) => x !== id)), x: 0 };
    lay.save(saved); relayout(); paintTools();
    slots.get(id)?.scrollIntoView({ block: "nearest" });
  };

  function startDrag(id: string, mode: "move" | "resize", ev: PointerEvent, axis: "xy" | "x" | "y" = "xy") {
    if (!editing || stacked() || ev.button !== 0) return;
    ev.preventDefault();
    const el = slots.get(id)!, spec = specs.get(id)!, m = pitch(), from = { ...saved.boxes[id] };
    const sx = ev.clientX, sy = ev.clientY;
    let trial = saved.boxes;
    el.setPointerCapture(ev.pointerId); el.classList.add("dragging"); board.classList.add("busy");
    const move = (e: PointerEvent) => {
      const dx = e.clientX - sx, dy = e.clientY - sy;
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
      trial = lay.settle(specs, { ...saved.boxes, [id]: lay.fit(spec, want) }, visible(), id);
      applyLayout(trial, id);
      place(ghost, trial[id]); ghost.hidden = false;
    };
    const end = () => {
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", end); window.removeEventListener("pointercancel", end);
      el.classList.remove("dragging"); board.classList.remove("busy"); ghost.hidden = true;
      saved.boxes = lay.settle(specs, trial, visible());
      lay.save(saved); applyLayout(saved.boxes);
    };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", end); window.addEventListener("pointercancel", end);
  }
  for (const w of widgets) {
    const id = w.spec.id, sl = slots.get(id)!;
    sl.addEventListener("pointerdown", (e) => { if (!(e.target as HTMLElement).closest(".dbw-rz, .dbw-x")) startDrag(id, "move", e); });
    sl.querySelector(".dbw-rz.r")!.addEventListener("pointerdown", (e) => startDrag(id, "resize", e as PointerEvent, "x"));
    sl.querySelector(".dbw-rz.b")!.addEventListener("pointerdown", (e) => startDrag(id, "resize", e as PointerEvent, "y"));
    sl.querySelector(".dbw-rz.c")!.addEventListener("pointerdown", (e) => startDrag(id, "resize", e as PointerEvent, "xy"));
  }
  new ResizeObserver(() => { if (board.isConnected) applyLayout(saved.boxes); }).observe(board);

  // the tool strip next to the title: edit / add a card / back to the standard arrangement
  const tools = h("span", { class: "db-tools" });
  const paintTools = () => {
    clear(tools);
    board.classList.toggle("editing", editing);
    if (!editing) { tools.append(h("button", { class: "btn small", type: "button", "data-act": "edit", title: t("카드를 옮기고, 크기를 바꾸고, 숨기거나 더 꺼낼 수 있습니다"), onclick: () => { editing = true; paintTools(); } }, t("✎ 카드 편집"))); return; }
    const hidden = widgets.filter((w) => avail(w.spec.id) && !saved.shown.includes(w.spec.id));
    const add = h("select", { class: "db-add", "aria-label": t("카드 추가"), disabled: !hidden.length, onchange: () => { if (add.value) show(add.value); } },
      h("option", { value: "" }, hidden.length ? t("＋ 카드 추가…") : t("숨긴 카드 없음")), ...hidden.map((w) => h("option", { value: w.spec.id }, w.title))) as HTMLSelectElement;
    tools.append(add,
      h("button", { class: "btn small ghost", type: "button", "data-act": "reset", onclick: () => { lay.reset(); saved = lay.load(widgets.map((w) => w.spec), SHOWN); relayout(); paintTools(); } }, t("기본 배치로")),
      h("button", { class: "btn small primary", type: "button", "data-act": "done", onclick: () => { editing = false; paintTools(); } }, t("완료")));
  };

  container.append(h("div", { class: "page db" },
    h("div", { class: "db-titlebar" }, h("h1", {}, t("🏠 대시보드")), clock, refreshBtn, h("span", { class: "spacer" }), tools),
    board));
  paintTools();
  relayout();
  paintOrgTiles(); paintTodo(); paintTiles(); paintTable(); paintSide(); paintExtra();
  void reload();
}
