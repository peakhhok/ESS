// "로그" page: pick a server, read its logs (systemd journal or files under /var/log). Read-only.
// Searching and colouring happen here on the fetched lines; nothing typed in the search box is ever
// sent to the server.

import { api, errText, type CustomLog, type CustomLogFile, type LogQuery, type LogReport, type LogSource, type LogSources, type Overview } from "./api";
import { attachToAi } from "./aichat";
import { clear, copyText, fmtDateTime, h, modal, toast } from "./util";
import { pickServerPath } from "./dirpicker";
import { paintServerList } from "./serverlist";
import { logTab, logTabs, renderSessionLogs } from "./sessionlogs";

import { t } from "./i18n";
import { fetchTools } from "./workspace";
import { packageFor } from "./install-help";
import { needsInternet } from "./airgap";
type SourceKind = "system" | "ssh" | "kernel" | "unit" | "file" | "audit" | "custom";

interface View {
  kind: SourceKind;
  unit: string;
  file: string;
  /** Id of the chosen custom log, and (when it is a folder) the file inside it. */
  custom: string;
  customFile: string;
  since: LogQuery["since"];
  priority: number | null;
  lines: number;
  search: string;
  auto: boolean;
}

let chosen: string | null = null;
const sourcesCache = new Map<string, LogSources>();
const customCache = new Map<string, CustomLog[]>();
const views = new Map<string, View>();
/** The two pages keep their own view of each server. */
let vkey = (id: string) => id;
let timer: number | null = null;

const KIND_LABEL: Record<SourceKind, string> = {
  system: t("시스템 전체"), ssh: t("SSH 접속·로그인"), kernel: t("커널 메시지"), unit: t("서비스별…"), file: t("로그 파일…"), audit: t("감사 로그 (누가 무엇을 실행했는지)"), custom: t("커스텀 로그 (직접 고른 파일·폴더)"),
};

function sourceOf(v: View): LogSource {
  if (v.kind === "unit") return { kind: "unit", value: v.unit };
  if (v.kind === "file") return { kind: "file", value: v.file };
  if (v.kind === "custom") return { kind: "path", value: v.customFile };
  return { kind: v.kind };
}

const levelOf = (l: string): "err" | "warn" | "" =>
  /\b(error|err|fail(ed|ure)?|fatal|panic|crit(ical)?|denied|refused|invalid|segfault|oom|killed)\b/i.test(l) ? "err" : /\b(warn(ing)?|timeout|retry|deprecated)\b/i.test(l) ? "warn" : "";

/** `mode` "server": the system's own logs (journal, files under /var/log) and the session recordings; "custom": only the
 *  files and folders the user picked on the server, a page of its own so an important log is one click away. */
export function renderLogs(container: HTMLElement, ov: Overview, mode: "server" | "custom" = "server") {
  clear(container);
  if (timer !== null) { window.clearInterval(timer); timer = null; }
  const custom = mode === "custom";
  vkey = (id) => `${mode}:${id}`;
  const title = custom ? t("🗂 커스텀 로그") : t("📜 서버 로그");
  const tabs = custom ? null : logTabs(() => renderLogs(container, ov, mode));
  if (tabs && logTab === "sessions") return renderSessionLogs(container, ov, tabs);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, title), h("div", { class: "sub" }, t("서버를 먼저 추가하세요. 서버를 고르면 그 서버의 로그를 바로 볼 수 있습니다."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, title), ...(tabs ? [tabs] : []), listEl), mainEl));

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
      if (!customCache.has(id)) customCache.set(id, await api.customLogList(id).catch(() => []));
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
    let view = views.get(vkey(id));
    if (!view) {
      const auth = src.files.find((f) => /\/(auth|secure)\.log$/.test(f)) ?? src.files.find((f) => /\/syslog$|\/messages$/.test(f)) ?? src.files[0] ?? "";
      view = { kind: custom ? "custom" : src.journal ? "system" : src.files.length ? "file" : "custom", unit: src.units[0] ?? "", file: auth, custom: "", customFile: "", since: "day", priority: null, lines: 500, search: "", auto: false };
      views.set(vkey(id), view);
    }
    const v = view;
    let typedSudo = "";
    let token = 0;
    let last: LogReport | null = null;
    let shownLines: { n: number; l: string }[] = [];

    const kinds: SourceKind[] = custom ? ["custom"] : [...(src.journal ? ["system" as const, "ssh" as const, "kernel" as const, ...(src.units.length ? ["unit" as const] : []), ...(src.files.length ? ["file" as const] : []), "audit" as const] : [...(src.files.length ? ["file" as const] : []), "audit" as const])];
    if (!kinds.length) {
      mainEl.replaceChildren(h("div", { class: "callout warn lg-pad" }, t("이 서버에서 읽을 수 있는 기본 로그가 없습니다. 서버에만 있는 프로그램의 로그는 '커스텀 로그' 메뉴에서 직접 골라 보세요.")));
      return;
    }
    let customs = customCache.get(id) ?? [];
    let cFiles: CustomLogFile[] = [];
    let cNote: string | null = null;
    let chips: HTMLElement | undefined;
    const curCustom = () => customs.find((c) => c.id === v.custom) ?? null;
    const kindSel = h("select", { onchange: () => { v.kind = kindSel.value as SourceKind; sync(); if (v.kind === "custom") void prepareCustom().then(() => load(true)); else void load(true); } },
      ...kinds.map((k) => h("option", { value: k, selected: k === v.kind }, KIND_LABEL[k])));
    const unitSel = h("select", { onchange: () => { v.unit = unitSel.value; void load(true); } }, ...src.units.map((u) => h("option", { value: u, selected: u === v.unit }, u)));
    const fileSel = h("select", { onchange: () => { v.file = fileSel.value; void load(true); } }, ...src.files.map((f) => h("option", { value: f, selected: f === v.file }, f.replace("/var/log/", ""))));
    const customSel = h("select", { onchange: () => { v.custom = customSel.value; v.customFile = ""; void prepareCustom().then(() => load(true)); } });
    const cFileSel = h("select", { class: "lg-cfile", onchange: () => { v.customFile = cFileSel.value; void load(true); } });
    const cAdd = h("button", { class: "btn small", type: "button", title: t("서버의 폴더를 보면서 파일이나 폴더를 고릅니다"), onclick: () => void addCustom() }, t("＋ 서버에서 고르기…"));
    const cEdit = h("button", { class: "btn small ghost", type: "button", onclick: () => void renameCustom() }, t("이름 바꾸기"));
    const cDel = h("button", { class: "btn small ghost", type: "button", onclick: () => void removeCustom() }, t("목록에서 빼기"));
    const cRow = h("div", { class: "lg-bar" }, cAdd, cEdit, cDel);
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
      const c = v.kind === "custom";
      const has = customs.length > 0;
      customSel.classList.toggle("hidden", !c || !has);
      cFileSel.classList.toggle("hidden", !c || !curCustom()?.dir);
      cRow.classList.toggle("hidden", !c);
      chips?.classList.toggle("hidden", c);
      cEdit.classList.toggle("hidden", !has);
      cDel.classList.toggle("hidden", !has);
      const j = v.kind !== "file" && v.kind !== "audit" && !c;
      sinceSel.classList.toggle("hidden", !j);
      prioSel.classList.toggle("hidden", !j);
    };
    sync();

    const paintCustomSel = () => {
      customSel.replaceChildren(...customs.map((c) => h("option", { value: c.id, selected: c.id === v.custom }, `${c.dir ? "📁" : "📄"} ${c.label}`)));
      cFileSel.replaceChildren(...cFiles.map((f) => h("option", { value: f.path, selected: f.path === v.customFile }, `${f.path.slice((curCustom()?.path.length ?? 0) + 1)} · ${fmtDateTime(f.modified).slice(5, 16)}`)));
      sync();
    };

    /** Make `v.custom` / `v.customFile` point at something that exists; for a folder, list its files (newest first). */
    async function prepareCustom() {
      cNote = null;
      if (!customs.some((c) => c.id === v.custom)) { v.custom = customs[0]?.id ?? ""; v.customFile = ""; }
      const c = curCustom();
      cFiles = [];
      if (c?.dir) {
        const my = ++token;
        try {
          const r = await api.customLogFiles(id, c.path, typedSudo || null);
          if (my !== token) return;
          cFiles = r.files;
          cNote = r.note;
          if (r.admin === "wrong_password") typedSudo = "";
        } catch (e) { cNote = errText(e); }
        if (!cFiles.some((f) => f.path === v.customFile)) v.customFile = cFiles[0]?.path ?? "";
      } else v.customFile = c?.path ?? "";
      paintCustomSel();
    }

    async function addCustom() {
      const picked = await pickServerPath(id, server.name, { title: t("커스텀 로그 고르기"), okLabel: t("이 파일·폴더를 등록") });
      if (!picked) return;
      try {
        const newId = await api.customLogAdd(id, picked.label, picked.path, picked.dir);
        customs = await api.customLogList(id);
        customCache.set(id, customs);
        v.custom = newId; v.customFile = "";
        toast(t("커스텀 로그로 등록했습니다"));
        await prepareCustom();
        void load(true);
      } catch (e) { toast(errText(e)); }
    }

    async function renameCustom() {
      const c = curCustom();
      if (!c) return;
      const box = h("input", { type: "text", maxlength: "40", value: c.label }) as HTMLInputElement;
      const i = await modal(t("이름 바꾸기"), h("div", {}, h("div", { class: "muted" }, c.path), box), [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
        try { await api.customLogRename(id, c.id, box.value); } catch (e) { toast(errText(e)); return false; }
      } }]);
      if (i !== 1) return;
      customs = await api.customLogList(id);
      customCache.set(id, customs);
      paintCustomSel();
    }

    async function removeCustom() {
      const c = curCustom();
      if (!c) return;
      const i = await modal(t("목록에서 빼기"), h("div", {}, t("'{0}' 을(를) 커스텀 로그 목록에서 뺍니다. 서버의 파일은 그대로 둡니다.", c.label)), [{ label: t("취소"), kind: "ghost" }, { label: t("빼기"), kind: "danger" }]);
      if (i !== 1) return;
      try {
        await api.customLogDelete(id, c.id);
        customs = await api.customLogList(id);
        customCache.set(id, customs);
        v.custom = ""; v.customFile = "";
        await prepareCustom();
        void load(true);
      } catch (e) { toast(errText(e)); }
    }

    /** "auditd is not installed": a button next to the notice that installs it with the server's package manager. */
    const installAudit = (sid: string): HTMLElement => needsInternet(h("button", { class: "btn small primary lg-inst", type: "button", onclick: async (ev: Event) => {
      const btn = ev.currentTarget as HTMLButtonElement;
      btn.disabled = true;
      try {
        const info = await fetchTools(sid);
        if (!info.pm) { toast(t("이 서버의 패키지 관리자를 알 수 없어 여기서 설치할 수 없습니다. 직접 설치하세요."), "err"); return; }
        const pkg = packageFor("auditctl", info.pm).name;
        if (!confirm(t("'{0}' 으로 {1} 를 설치합니다. (관리자 권한 필요)\n\n계속할까요?", info.pm, pkg))) return;
        btn.textContent = t("설치하는 중… (최대 몇 분)");
        const r = await api.installTools(sid, info.pm, [pkg], ["auditctl"], typedSudo || null, false);
        if (r.ok) { toast(t("✓ {0} 를 설치했습니다.", pkg)); void load(true); return; }
        toast(t("설치하지 못했습니다: {0}", r.detail), "err");
      } catch (e) { toast(errText(e), "err"); } finally { btn.disabled = false; btn.textContent = t("auditd 설치"); }
    } }, t("auditd 설치")));

    const paintSudo = () => {
      sudoBox.replaceChildren();
      if (src.root || stored || typedSudo || last?.privileged) return; // (a server whose sudo needs no password was already read as administrator)
      const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이번 조회에만 사용)"), onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") { typedSudo = pw.value; paintSudo(); void load(true); } } });
      sudoBox.append(h("div", { class: "callout lg-sudo" },
        h("span", {}, t("관리자 권한이 없으면 일부 로그(다른 사용자·시스템 로그)가 보이지 않습니다. ")),
        pw, h("button", { class: "btn small", type: "button", onclick: () => { typedSudo = pw.value; if (typedSudo) { paintSudo(); void load(true); } } }, t("적용")),
        h("span", { class: "muted" }, t(" 계정 관리에서 접속 계정의 비밀번호를 등록하면 다음부터 묻지 않습니다."))));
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
      if (v.kind === "custom") {
        if (!curCustom() || !cFiles.length && curCustom()?.dir && !v.customFile) {
          last = null;
          const hasAny = customs.length > 0;
          noteEl.replaceChildren(...(cNote ? [h("div", { class: "callout warn lg-note" }, cNote)] : []));
          view$.replaceChildren(hasAny ? h("div", { class: "muted lg-pad" }, t("이 폴더에서 읽을 수 있는 파일이 없습니다."))
            : h("div", { class: "lg-pad lg-empty" },
              h("div", {}, t("이 서버에만 있는 프로그램의 로그를 미리 골라 두면 여기서 바로 열 수 있습니다.")),
              h("div", { class: "muted" }, t("서버의 폴더를 보면서 로그 파일이나 로그가 쌓이는 폴더를 고르세요. 폴더를 고르면 그 안의 최신 파일부터 보여 줍니다.")),
              h("button", { class: "btn primary", type: "button", onclick: () => void addCustom() }, t("서버의 폴더에서 고르기…"))));
          info.textContent = "";
          return;
        }
        if (!v.customFile) await prepareCustom();
      }
      const my = ++token;
      if (scroll) info.textContent = t("불러오는 중…");
      const query: LogQuery = { source: sourceOf(v), lines: v.lines, priority: v.kind === "file" || v.kind === "audit" || v.kind === "custom" ? null : v.priority, since: v.kind === "file" || v.kind === "audit" || v.kind === "custom" ? "all" : v.since };
      try {
        const r = await api.fetchLogs(id, query, typedSudo || null);
        if (my !== token || chosen !== id) return;
        last = r;
        const bad = r.admin === "wrong_password" || r.admin === "need_password" || r.admin === "no_sudo" || typeof r.admin === "object";
        if (bad && r.admin === "wrong_password") typedSudo = "";
        const noAudit = !!r.note && r.note.startsWith("이 서버에는 감사(auditd)가 설치되어 있지 않습니다");
        noteEl.replaceChildren(...(r.note ? [h("div", { class: `callout ${bad ? "bad" : "warn"} lg-note` }, r.note, noAudit ? installAudit(id) : null)] : []));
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
    chips = h("div", { class: "lg-chips" },
      h("span", { class: "muted" }, t("빠른 보기")),
      src.journal ? chip(t("로그인 실패"), t("SSH 로그 중 'Failed' 가 들어간 줄"), () => { v.kind = "ssh"; v.search = "Failed"; v.since = "week"; }) : null,
      src.journal ? chip(t("오류만"), t("오류 이상 수준, 최근 24시간"), () => { v.kind = "system"; v.priority = 3; v.since = "day"; v.search = ""; prioSel.value = "3"; sinceSel.value = "day"; }) : null,
      src.journal ? chip(t("이번 부팅"), t("마지막 부팅 이후의 전체 로그"), () => { v.kind = "system"; v.since = "boot"; v.priority = null; v.search = ""; prioSel.value = ""; sinceSel.value = "boot"; }) : null);

    sync();
    mainEl.replaceChildren(
      h("div", { class: "lg-head" },
        h("div", { class: "lg-name" }, h("b", {}, server.name), h("span", { class: "muted" }, `  ${server.user}@${server.host}`)),
        h("div", { class: "lg-bar" }, ...(custom ? [] : [kindSel]), unitSel, fileSel, customSel, cFileSel, sinceSel, prioSel, linesSel,
          h("button", { class: "btn small", type: "button", onclick: () => void (v.kind === "custom" ? prepareCustom().then(() => load(true)) : load(true)) }, t("↻ 새로고침")),
          h("label", { class: "ssh-check" }, auto, h("span", {}, t("5초마다 자동 갱신"))),
          h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText((last?.lines ?? []).join("\n"), t("로그를 복사했습니다")) }, t("복사")),
          h("button", { class: "btn small ghost", type: "button", title: t("보이는 로그를 Claude Code 창에 붙입니다"), onclick: () => {
            const rows = shownLines.slice(-600);
            if (!rows.length) return;
            const w = String(rows[rows.length - 1].n).length;
            attachToAi(t("화면: 로그 ({0}) {1}~{2}번째 줄", server.name, rows[0].n, rows[rows.length - 1].n), rows.map((e) => `${String(e.n).padStart(w)}: ${e.l}`).join("\n"));
          } }, t("Claude Code 에게 묻기"))),
        h("div", { class: "lg-bar" }, search, chips),
        cRow),
      sudoBox, noteEl, info, view$);
    paintSudo();
    setTimer();
    if (v.kind === "custom") void prepareCustom().then(() => load(true));
    else void load(true);
  }

  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void openServer(chosen);
  else mainEl.append(h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르면 그 서버의 로그가 나옵니다. 조회만 하며 서버의 어떤 것도 바꾸지 않습니다.")));
}
