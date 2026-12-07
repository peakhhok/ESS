// "로그" page: pick a server, read its logs (systemd journal or files under /var/log). Read-only.
// Searching and colouring happen here on the fetched lines; nothing typed in the search box is ever
// sent to the server.

import { api, errText, type LogQuery, type LogReport, type LogSource, type LogSources, type Overview } from "./api";
import { attachToAi } from "./aichat";
import { clear, copyText, h } from "./util";
import { paintServerList } from "./serverlist";
import { logTab, logTabs, renderSessionLogs } from "./sessionlogs";

import { t } from "./i18n";
type SourceKind = "system" | "ssh" | "kernel" | "unit" | "file";

interface View {
  kind: SourceKind;
  unit: string;
  file: string;
  since: LogQuery["since"];
  priority: number | null;
  lines: number;
  search: string;
  auto: boolean;
}

let chosen: string | null = null;
const sourcesCache = new Map<string, LogSources>();
const views = new Map<string, View>();
let timer: number | null = null;

const KIND_LABEL: Record<SourceKind, string> = {
  system: t("시스템 전체"), ssh: t("SSH 접속·로그인"), kernel: t("커널 메시지"), unit: t("서비스별…"), file: t("로그 파일…"),
};

function sourceOf(v: View): LogSource {
  if (v.kind === "unit") return { kind: "unit", value: v.unit };
  if (v.kind === "file") return { kind: "file", value: v.file };
  return { kind: v.kind };
}

const levelOf = (l: string): "err" | "warn" | "" =>
  /\b(error|err|fail(ed|ure)?|fatal|panic|crit(ical)?|denied|refused|invalid|segfault|oom|killed)\b/i.test(l) ? "err" : /\b(warn(ing)?|timeout|retry|deprecated)\b/i.test(l) ? "warn" : "";

export function renderLogs(container: HTMLElement, ov: Overview) {
  clear(container);
  if (timer !== null) { window.clearInterval(timer); timer = null; }
  const tabs = logTabs(() => renderLogs(container, ov));
  if (logTab === "sessions") return renderSessionLogs(container, ov, tabs);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("📜 서버 로그")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요. 서버를 고르면 그 서버의 로그를 바로 볼 수 있습니다."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("📜 서버 로그")), tabs, listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    paintServerList(listEl, servers, chosen, (s) => { chosen = s.id; paintList(); void openServer(s.id); }, paintList);
  };

  async function openServer(id: string) {
    if (timer !== null) { window.clearInterval(timer); timer = null; }
    clear(mainEl);
    mainEl.append(h("div", { class: "muted lg-pad" }, t("서버에 연결해 로그 목록을 확인하는 중…")));
    let src = sourcesCache.get(id);
    try {
      if (!src) { src = await api.logSources(id); sourcesCache.set(id, src); }
    } catch (e) {
      if (chosen !== id) return;
      mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))));
      return;
    }
    if (chosen !== id) return;
    paintViewer(id, src);
  }

  function paintViewer(id: string, src: LogSources) {
    const server = servers.find((s) => s.id === id)!;
    const stored = ov.sudo_servers.includes(id);
    let view = views.get(id);
    if (!view) {
      const auth = src.files.find((f) => /\/(auth|secure)\.log$/.test(f)) ?? src.files.find((f) => /\/syslog$|\/messages$/.test(f)) ?? src.files[0] ?? "";
      view = { kind: src.journal ? "system" : "file", unit: src.units[0] ?? "", file: auth, since: "day", priority: null, lines: 500, search: "", auto: false };
      views.set(id, view);
    }
    const v = view;
    let typedSudo = "";
    let token = 0;
    let last: LogReport | null = null;
    let shownLines: { n: number; l: string }[] = [];

    const kinds: SourceKind[] = src.journal ? ["system", "ssh", "kernel", ...(src.units.length ? ["unit" as const] : []), ...(src.files.length ? ["file" as const] : [])] : ["file"];
    const kindSel = h("select", { onchange: () => { v.kind = kindSel.value as SourceKind; sync(); void load(true); } },
      ...kinds.map((k) => h("option", { value: k, selected: k === v.kind }, KIND_LABEL[k])));
    const unitSel = h("select", { onchange: () => { v.unit = unitSel.value; void load(true); } }, ...src.units.map((u) => h("option", { value: u, selected: u === v.unit }, u)));
    const fileSel = h("select", { onchange: () => { v.file = fileSel.value; void load(true); } }, ...src.files.map((f) => h("option", { value: f, selected: f === v.file }, f.replace("/var/log/", ""))));
    const sinceSel = h("select", { onchange: () => { v.since = sinceSel.value as View["since"]; void load(true); } },
      ...([["all", t("전체 기간")], ["hour", t("최근 1시간")], ["day", t("최근 24시간")], ["week", t("최근 7일")], ["boot", t("부팅 이후")]] as const).map(([k, l]) => h("option", { value: k, selected: k === v.since }, l)));
    const prioSel = h("select", { onchange: () => { v.priority = prioSel.value === "" ? null : Number(prioSel.value); void load(true); } },
      ...([["", t("모든 수준")], ["4", t("경고 이상")], ["3", t("오류 이상")]] as const).map(([k, l]) => h("option", { value: k, selected: k === (v.priority === null ? "" : String(v.priority)) }, l)));
    const linesSel = h("select", { onchange: () => { v.lines = Number(linesSel.value); void load(true); } },
      ...[200, 500, 1000, 2000].map((n) => h("option", { value: String(n), selected: n === v.lines }, t("{0}줄", n))));
    const search = h("input", { type: "text", placeholder: t("이 안에서 검색 (조회한 줄 안에서만)"), value: v.search, oninput: () => { v.search = search.value; paintLines(false); } });
    const auto = h("input", { type: "checkbox", checked: v.auto, onchange: () => { v.auto = auto.checked; setTimer(); } });
    const info = h("div", { class: "muted lg-info" });
    const noteEl = h("div", {});
    const sudoBox = h("div", {});
    const view$ = h("div", { class: "lg-view mono" });

    const sync = () => {
      unitSel.classList.toggle("hidden", v.kind !== "unit");
      fileSel.classList.toggle("hidden", v.kind !== "file");
      const j = v.kind !== "file";
      sinceSel.classList.toggle("hidden", !j);
      prioSel.classList.toggle("hidden", !j);
    };
    sync();

    const paintSudo = () => {
      sudoBox.replaceChildren();
      if (src.root || stored || typedSudo) return;
      const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이번 조회에만 사용)"), onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") { typedSudo = pw.value; paintSudo(); void load(true); } } });
      sudoBox.append(h("div", { class: "callout lg-sudo" },
        h("span", {}, t("관리자 권한이 없으면 일부 로그(다른 사용자·시스템 로그)가 보이지 않습니다. ")),
        pw, h("button", { class: "btn small", type: "button", onclick: () => { typedSudo = pw.value; if (typedSudo) { paintSudo(); void load(true); } } }, t("적용")),
        h("span", { class: "muted" }, t(" 서버 편집에서 sudo 비밀번호를 저장하면 다음부터 묻지 않습니다."))));
    };

    const paintLines = (scroll: boolean) => {
      const q = v.search.trim().toLowerCase();
      const all = last?.lines ?? [];
      // the number is the line's place in the loaded log, so it stays the same while searching
      const shown = all.map((l, i) => ({ n: i + 1, l })).filter((e) => !q || e.l.toLowerCase().includes(q));
      shownLines = shown;
      const atBottom = view$.scrollHeight - view$.scrollTop - view$.clientHeight < 40;
      const frag = document.createDocumentFragment();
      for (const { n, l } of shown) {
        const lv = levelOf(l);
        const text = h("span", { class: "lg-t" });
        if (q) {
          const i = l.toLowerCase().indexOf(q);
          text.append(l.slice(0, i), h("mark", {}, l.slice(i, i + q.length)), l.slice(i + q.length));
        } else text.textContent = l;
        frag.append(h("div", { class: `lg-line ${lv}`, "data-n": String(n) }, text));
      }
      view$.replaceChildren(frag);
      if (!shown.length) view$.append(h("div", { class: "muted lg-pad" }, last ? (q ? t("검색어가 들어간 줄이 없습니다.") : t("표시할 로그가 없습니다.")) : ""));
      if (scroll || atBottom) view$.scrollTop = view$.scrollHeight;
      if (last) info.textContent = t("{0}{1}줄 · {2}", q ? `${shown.length} / ` : "", all.length, last.privileged ? t("관리자 권한으로 조회") : t("일반 권한으로 조회"));
    };

    async function load(scroll: boolean) {
      const my = ++token;
      if (scroll) info.textContent = t("불러오는 중…");
      const query: LogQuery = { source: sourceOf(v), lines: v.lines, priority: v.kind === "file" ? null : v.priority, since: v.kind === "file" ? "all" : v.since };
      try {
        const r = await api.fetchLogs(id, query, typedSudo || null);
        if (my !== token || chosen !== id) return;
        last = r;
        const bad = r.admin === "wrong_password" || r.admin === "need_password" || r.admin === "no_sudo" || typeof r.admin === "object";
        if (bad && r.admin === "wrong_password") typedSudo = "";
        noteEl.replaceChildren(...(r.note ? [h("div", { class: `callout ${bad ? "bad" : "warn"} lg-note` }, r.note)] : []));
        paintSudo();
        paintLines(scroll);
      } catch (e) {
        if (my !== token || chosen !== id) return;
        last = null;
        noteEl.replaceChildren(h("div", { class: "callout bad lg-note" }, errText(e)));
        view$.replaceChildren();
        info.textContent = "";
      }
    }

    const setTimer = () => {
      if (timer !== null) { window.clearInterval(timer); timer = null; }
      if (!v.auto) return;
      timer = window.setInterval(() => {
        if (!view$.isConnected || chosen !== id) { if (timer !== null) { window.clearInterval(timer); timer = null; } return; }
        void load(false);
      }, 5000);
    };

    const chip = (label: string, title: string, apply: () => void) => h("button", { class: "tag lg-chip", type: "button", title, onclick: () => { apply(); kindSel.value = v.kind; sync(); search.value = v.search; void load(true); } }, label);
    const chips = h("div", { class: "lg-chips" },
      h("span", { class: "muted" }, t("빠른 보기")),
      src.journal ? chip(t("로그인 실패"), t("SSH 로그 중 'Failed' 가 들어간 줄"), () => { v.kind = "ssh"; v.search = "Failed"; v.since = "week"; }) : null,
      src.journal ? chip(t("오류만"), t("오류 이상 수준, 최근 24시간"), () => { v.kind = "system"; v.priority = 3; v.since = "day"; v.search = ""; prioSel.value = "3"; sinceSel.value = "day"; }) : null,
      src.journal ? chip(t("이번 부팅"), t("마지막 부팅 이후의 전체 로그"), () => { v.kind = "system"; v.since = "boot"; v.priority = null; v.search = ""; prioSel.value = ""; sinceSel.value = "boot"; }) : null);

    mainEl.replaceChildren(
      h("div", { class: "lg-head" },
        h("div", { class: "lg-name" }, h("b", {}, server.name), h("span", { class: "muted" }, `  ${server.user}@${server.host}`)),
        h("div", { class: "lg-bar" }, kindSel, unitSel, fileSel, sinceSel, prioSel, linesSel,
          h("button", { class: "btn small", type: "button", onclick: () => void load(true) }, t("↻ 새로고침")),
          h("label", { class: "ssh-check" }, auto, h("span", {}, t("5초마다 자동 갱신"))),
          h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText((last?.lines ?? []).join("\n"), t("로그를 복사했습니다")) }, t("복사")),
          h("button", { class: "btn small ghost", type: "button", title: t("보이는 로그를 Claude Code 창에 붙입니다"), onclick: () => {
            const rows = shownLines.slice(-600);
            if (!rows.length) return;
            const w = String(rows[rows.length - 1].n).length;
            attachToAi(t("화면: 로그 ({0}) {1}~{2}번째 줄", server.name, rows[0].n, rows[rows.length - 1].n), rows.map((e) => `${String(e.n).padStart(w)}: ${e.l}`).join("\n"));
          } }, t("Claude Code 에게 묻기"))),
        h("div", { class: "lg-bar" }, search, chips)),
      sudoBox, noteEl, info, view$);
    paintSudo();
    setTimer();
    void load(true);
  }

  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void openServer(chosen);
  else mainEl.append(h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르면 그 서버의 로그가 나옵니다. 조회만 하며 서버의 어떤 것도 바꾸지 않습니다.")));
}
