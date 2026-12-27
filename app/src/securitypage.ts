// "보안 리포트" page: pick a server and get the basics of its security in one place — SSH settings,
// firewall, accounts and permissions, login protection (faillock, fail2ban, failed logins), updates,
// open ports and a few system settings — as plain-language checks with a rough score.
// Checking is strictly read-only. A finding that has a fix the app knows (SSH settings, loose file
// permissions, idle timeout …) gets a button: it shows exactly what would change, and only after the
// user agrees changes it — remembering the old state, logging in again to prove access still works,
// undoing everything when it does not — and then checks the server again to see the finding is gone.

import { probeAdmin } from "./admin";
import { bgRun } from "./bgtasks";
import { isAirgap } from "./airgap";
import { api, errText, type AccountKey, type SecurityRemedy, type SecurityRemedyParam, type ChangeReport, type Grade, type KeyInfo, type Overview, type ReportNote, type SecurityBaseline, type SavedReportInfo, type SecurityCheck, type SecurityEvidence, type SecurityReport, type ServerAccount } from "./api";
import { adminProblem } from "./sshd";
import { attachToAi } from "./aichat";
import { clear, contextMenu, copyText, foldedPre, h, modal, toast, type ModalAction } from "./util";
import { exportReport } from "./reportexport";
import { compareReports, comparisonView } from "./reportcompare";
import { roleTags } from "./roles";
import { paintServerList } from "./serverlist";
import { accountPanel, accountNotes, accountMark } from "./accountpanel";

import { t, tr } from "./i18n";
import { osKind, osTabs, useOsHooks, winEdit, type OsHooks } from "./winpage";
import { winFailure } from "./winmanage";
import { waiting } from "./waiting";
import { isOrgServer, serverDialog } from "./workspace";
type Target = "firewall" | "tools" | "updates";

const GRADE: Record<Grade, { icon: string; label: string }> = {
  bad: { icon: "✕", label: t("문제") },
  warn: { icon: "⚠", label: t("주의") },
  unknown: { icon: "?", label: t("확인 못 함") },
  info: { icon: "ℹ", label: t("참고") },
  good: { icon: "✓", label: t("양호") },
};
const ORDER: Grade[] = ["bad", "warn", "unknown", "info", "good"];

// ---- the user's verdicts on findings (조치 완료 · 오탐 · 위험 감수), kept in the vault ----

export type NoteMap = Map<string, ReportNote>;
export const nkey = (section: string, title: string) => `${section}\u0000${title}`;
const NOTE: Record<string, { label: string; icon: string; cls: string }> = {
  fixed: { label: t("조치 완료"), icon: "✔", cls: "fixed" },
  false_positive: { label: t("오탐"), icon: "✓", cls: "fp" },
  accepted: { label: t("위험 감수"), icon: "!", cls: "acc" },
};
/** A note that takes the finding out of the count (a false alarm, or a risk the user accepts). */
export const waives = (n: ReportNote | undefined): n is ReportNote => !!n && (n.status === "false_positive" || n.status === "accepted");
export const problem = (g: Grade) => g === "bad" || g === "warn" || g === "unknown";
const noteCache = new Map<string, NoteMap>();
/** The fix that was just applied: the next report shows how it went and whether the finding is really gone. */
let lastFix: { id: string; title: string; label: string; detail: string } | null = null;

/** The score with waived findings taken out. */
export function adjusted(r: SecurityReport, notes: NoteMap): { score: number; waived: number } {
  let score = r.score;
  let waived = 0;
  let judged = 0; // waived items that were counted as not passing
  for (const s of r.sections) for (const c of s.checks) {
    if (problem(c.grade) && waives(notes.get(nkey(s.id, c.title)))) {
      waived++;
      if (c.grade !== "unknown") judged++;
      score += c.grade === "bad" ? 12 : c.grade === "warn" ? 4 : 0;
    }
  }
  // a report scored by the share of the judged items that pass: the waived ones are left out
  if (r.ratio) {
    const all = r.good + r.warn + r.bad - judged;
    return { score: all > 0 ? Math.floor((r.good * 100) / all) : judged ? 100 : r.score, waived };
  }
  return { score: Math.min(100, score), waived };
}

/** The check behind a checklist item (the same one a click jumps to). */
function checkFor(b: SecurityBaseline, r: SecurityReport): { section: string; check: SecurityCheck } | null {
  const section = b.section === "accounts-table" ? "accounts" : b.section;
  const sec = r.sections.find((s) => s.id === section);
  if (!sec) return null;
  const needles = b.find.split("|").filter(Boolean);
  for (const pick of [(c: SecurityCheck) => c.grade !== "good", () => true]) {
    for (const n of needles) {
      const c = sec.checks.find((x) => pick(x) && x.title.includes(n));
      if (c) return { section, check: c };
    }
  }
  return null;
}

const noteText = (n: ReportNote) => t("[{0}로 표시{1}]", NOTE[n.status]?.label ?? n.status, n.reason ? `: ${n.reason}` : "");

let chosen: string | null = null;
/** Open the security pages with this server already picked (from the dashboard and the overview check). */
export function chooseSecurityServer(id: string, focus?: { section: string; title?: string }) { chosen = id; pendingFocus = focus ? { id, ...focus } : null; }
/** Where the report should scroll to once it is painted (set by the overview check: a problem was clicked there). Used once. */
let pendingFocus: { id: string; section: string; title?: string } | null = null;
/** A report just read by the overview check: opening that server's report page shows it at once instead of checking again. */
export function primeSecurityReport(id: string, report: SecurityReport, notes: NoteMap) {
  cache.set(id, { at: Date.now(), report });
  noteCache.set(id, notes);
}
let onlyProblems = false;
const cache = new Map<string, { at: number; report: SecurityReport }>();

const ago = (at: number) => {
  const s = Math.max(0, Math.round((Date.now() - at) / 1000));
  return s < 60 ? t("방금") : s < 3600 ? t("{0}분 전", Math.floor(s / 60)) : t("{0}시간 전", Math.floor(s / 3600));
};

const scoreLabel = (n: number) => (n >= 90 ? t("양호") : n >= 70 ? t("보통") : n >= 40 ? t("주의") : t("위험"));
const scoreClass = (n: number) => (n >= 90 ? "good" : n >= 70 ? "info" : n >= 40 ? "warn" : "bad");

const BL: Record<string, { icon: string; cls: string }> = { ok: { icon: "✓", cls: "good" }, bad: { icon: "✕", cls: "bad" }, unknown: { icon: "?", cls: "unknown" }, na: { icon: "–", cls: "info" } };

/** A long detail (e.g. 95 sudo lines) shows the first few lines; the rest opens on request. */
const FOLD_AT = 5;
function foldedDetail(text: string): HTMLElement {
  const lines = text.split("\n");
  const box = h("div", { class: "sr-d muted" });
  if (lines.length <= FOLD_AT + 1) { box.textContent = text; return box; }
  const head = h("div", {}, lines.slice(0, FOLD_AT).join("\n"));
  const rest = h("div", {}, lines.slice(FOLD_AT).join("\n"));
  rest.hidden = true;
  const btn = h("button", { class: "btn small ghost sr-more", type: "button" }, t("나머지 {0}줄 보기", lines.length - FOLD_AT));
  btn.addEventListener("click", () => {
    const on = rest.hidden;
    rest.hidden = !on;
    btn.textContent = on ? t("접기") : t("나머지 {0}줄 보기", lines.length - FOLD_AT);
  });
  box.append(head, rest, btn);
  return box;
}

const day = (secs: number) => new Date(secs * 1000).toLocaleDateString();

const PW: Record<ServerAccount["password"], string> = { set: t("있음"), locked: t("잠김 (비밀번호로는 로그인 불가)"), empty: t("비어 있음!"), none: t("없음"), unknown: t("확인 못 함 (관리자 권한 필요)") };

/** Which ESS key (if any) a key found on the server is. */
function essKey(k: AccountKey, keys: KeyInfo[]): { text: string; cls: string; tip: string } {
  const mine = keys.find((x) => x.kind === "key" && x.fingerprint === k.fingerprint);
  if (!mine) return { text: t("ESS에 없는 키"), cls: "warn", tip: t("ESS 볼트에 없는 키입니다. 다른 PC 에서 쓰는 키일 수 있지만, 모르는 키라면 누군가 심어 둔 것일 수 있으니 꼭 확인하세요.") };
  if (mine.retired_at) return { text: t("ESS 퇴역 키 '{0}'", mine.label), cls: "warn", tip: t("이미 교체(퇴역)한 키인데 아직 서버에 남아 있습니다. 서버 편집에서 키를 다시 배포하면 정리됩니다.") };
  return { text: t("ESS 키 '{0}'", mine.label), cls: "good", tip: t("ESS 볼트에 있는 키입니다.") };
}

const keyLine = (k: AccountKey) => `${k.kind}${k.bits ? " " + k.bits : ""} ${k.comment || t("(설명 없음)")}`;

const lastText = (a: ServerAccount) => a.last_login ?? (a.last_checked ? t("기록 없음") : t("확인 못 함"));

/** The report as plain text (to paste into a note or a chat). */
export function reportText(name: string, r: SecurityReport, at: number, keys: KeyInfo[] = [], notes: NoteMap = new Map()): string {
  const lines = [t("보안 리포트 — {0}{1}", name, r.os ? ` (${r.os})` : ""), t("점검 시각: {0}", new Date(at).toLocaleString()), ...(r.eol ? [t("⚠ 지원 종료(EOS) 운영체제 — {0}", tr(r.eol))] : []), t("점수 {0}/100 ({1}) — 문제 {2} · 주의 {3} · 확인 못 함 {4} · 참고 {5} · 양호 {6}", r.score, scoreLabel(r.score), r.bad, r.warn, r.unknown, r.info, r.good), ""];
  const bl = r.baseline ?? [];
  if (bl.length) {
    const counted = bl.filter((b) => b.state !== "na");
    lines.push(t("[기본 점검 {0}/{1}]", counted.filter((b) => b.state === "ok").length, counted.length));
    for (const b of bl) {
      const hit = b.state === "bad" || b.state === "unknown" ? checkFor(b, r) : null;
      const n = hit ? notes.get(nkey(hit.section, hit.check.title)) : undefined;
      lines.push(`  ${BL[b.state].icon} ${tr(b.label)}${b.note ? ` — ${tr(b.note)}` : ""}${waives(n) ? ` ${noteText(n)}` : ""}`);
    }
    lines.push("");
  }
  const accts = r.accounts ?? [];
  if (accts.length) {
    lines.push(t("[계정 현황 {0}개]", accts.length));
    for (const a of accts) {
      lines.push(`  ${a.name} (UID ${a.uid}, ${a.can_login ? a.shell : t("로그인 셸 없음")})${a.logged_in ? t(" · 지금 접속 중") : ""}`);
      lines.push(t("      권한: {0} · 비밀번호: {1}{2}", a.roles.length ? a.roles.join(", ") : t("일반"), PW[a.password], a.pw_changed ? t(" (변경 {0})", day(a.pw_changed)) : ""));
      lines.push(t("      SSH 키: {0}", a.keys === null ? t("확인 못 함 (읽기 권한 없음)") : a.keys.length ? a.keys.map((k) => `${keyLine(k)} [${essKey(k, keys).text}]`).join(" / ") : t("없음")));
      lines.push(t("      마지막 로그인: {0}", lastText(a)));
      for (const f of a.flags) lines.push(`      ⚠ ${tr(f)}`);
      for (const n of a.notes) lines.push(`      · ${tr(n)}`);
    }
    lines.push("");
  }
  for (const s of r.sections) {
    lines.push(`[${tr(s.title)}]`);
    for (const c of [...s.checks].sort((a, b) => ORDER.indexOf(a.grade) - ORDER.indexOf(b.grade))) {
      const n = notes.get(nkey(s.id, c.title));
      lines.push(`  ${GRADE[c.grade].icon} ${tr(c.title)}${n ? `  ${noteText(n)}` : ""}`);
      if (c.detail) lines.push(...tr(c.detail).split("\n").map((l) => `      ${l}`));
      if (c.fix) lines.push(`      → ${tr(c.fix)}`);
    }
    lines.push("");
  }
  return lines.join("\n").trimEnd();
}

/** `check`: run a check and show it. `saved`: the list of reports kept from earlier checks (opened read-only). */
/** What was picked last on each side of the Linux | Windows switch. */
const lastPick: Record<string, string | null> = { linux: null, windows: null };

/** Leaving a security page forgets the picked server: coming back, nothing is checked until one is clicked. */
export function forgetSecurityPick() { chosen = null; lastPick.linux = lastPick.windows = null; }

export function renderSecurity(container: HTMLElement, ov: Overview, go: (page: Target, serverId: string, tool?: string) => void, mode: "check" | "saved", hooks: OsHooks) {
  clear(container);
  const savedMode = mode === "saved";
  const title = savedMode ? t("🗂 저장된 리포트") : t("🔍 보안 리포트");
  // the member-only workspace has no saved Windows entries
  const win = !ov.workspace && osKind() === "windows";
  useOsHooks(hooks);
  const linux = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  const windows = [...(ov.rdp ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const servers: { id: string; name: string; host: string }[] = win ? windows : linux;
  if (!servers.some((s) => s.id === chosen)) chosen = lastPick[win ? "windows" : "linux"];
  if (!servers.length) {
    const page = h("div", { class: "page" }, ov.workspace ? null : osTabs(ov, hooks.repaint), h("h1", {}, title),
      h("div", { class: "sub" }, win ? t("저장된 Windows 서버가 없습니다. 주소와 관리자 계정을 넣으면 설치 없이 점검합니다.") : t("서버를 먼저 추가하세요. 서버를 고르면 방화벽·SSH·계정·로그인 보호·업데이트·열린 포트를 한 번에 점검합니다.")),
      win ? h("button", { class: "btn small primary", type: "button", onclick: () => winEdit(undefined) }, t("Windows 서버 추가")) : null);
    container.append(page);
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main sr-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, title), ov.workspace ? null : osTabs(ov, hooks.repaint), listEl), mainEl));

  const pick = (id: string) => { chosen = id; lastPick[win ? "windows" : "linux"] = id; openAcct = null; paintList(); void (savedMode ? openSaved(id) : open(id)); };
  const mini = (id: string) => {
    const c = savedMode ? undefined : cache.get(id);
    if (!c) return null;
    const sc = adjusted(c.report, noteCache.get(id) ?? new Map()).score;
    return h("span", { class: `pill sr-mini ${scoreClass(sc)}`, title: t("{0} 점검", ago(c.at)) }, String(sc));
  };
  const paintList = () => {
    clear(listEl);
    if (!win) { paintServerList(listEl, linux, chosen, (s) => pick(s.id), paintList, (s) => mini(s.id)); return; }
    for (const x of windows) {
      listEl.append(h("button", { class: `lg-server ${chosen === x.id ? "on" : ""}`, type: "button", "data-id": x.id, title: `${x.name}\n${x.user ? `${x.user}@` : ""}${x.host}`, onclick: () => pick(x.id) },
        h("div", { class: "name" }, `🪟 ${x.name}`, mini(x.id)),
        h("div", { class: "addr mono muted" }, x.user ? `${x.user}@${x.host}` : x.host)));
    }
  };
  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void (savedMode ? openSaved(chosen) : open(chosen));
  else mainEl.append(h("div", { class: "muted lg-pad" }, savedMode ? t("왼쪽에서 서버를 고르면 그 서버의 저장된 리포트 목록이 나옵니다. 점검할 때마다 자동으로 저장됩니다.") : win ? t("왼쪽에서 서버를 고르면 바로 점검합니다. KISA 2026 상세가이드의 Windows 서버 64개 항목을 읽기만 합니다.") : t("왼쪽에서 서버를 고르면 바로 점검합니다. (읽기만 하며 서버를 바꾸지 않습니다. KISA 항목을 확인하느라 디스크를 훑어보므로 몇 분 걸릴 수 있습니다)")));

  /** Show the cached report if there is one, else run the check. */
  /** The account whose panel is open (kept open when the report is checked again after a change). */
  let openAcct: string | null = null;

  async function loadNotes(id: string) {
    try {
      noteCache.set(id, new Map((await api.reportNotes(id)).map((n) => [nkey(n.section, n.title), n])));
    } catch {
      noteCache.set(id, noteCache.get(id) ?? new Map());
    }
  }

  /** The reports kept for one server, newest first; one can be opened (read-only) or removed. */
  async function openSaved(id: string) {
    clear(mainEl);
    mainEl.append(h("div", { class: "muted lg-pad" }, t("불러오는 중…")));
    let list: SavedReportInfo[];
    try {
      list = await api.reportSavedList(id);
    } catch (e) {
      if (chosen === id) mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, errText(e)));
      return;
    }
    if (chosen !== id) return;
    const server = servers.find((s) => s.id === id)!;
    clear(mainEl);
    const wipe = async () => {
      const i = await modal(t("저장된 리포트 모두 지우기"), h("div", {}, t("{0} 의 저장된 리포트 {1}개를 모두 지웁니다. 되돌릴 수 없습니다.", server.name, list.length)), [{ label: t("취소"), kind: "ghost" }, { label: t("모두 지우기"), kind: "danger" }]);
      if (i !== 1) return;
      try { await api.reportSavedDeleteServer(id); toast(t("지웠습니다")); void openSaved(id); } catch (e) { toast(errText(e), "err"); }
    };
    mainEl.append(h("div", { class: "fw-head" },
      h("div", { class: "fw-title" }, t("{0} 의 저장된 리포트", server.name), h("span", { class: "muted" }, ` · ${t("{0}건", list.length)}`)),
      h("span", { class: "spacer" }), list.length ? h("button", { class: "btn small danger", type: "button", onclick: () => void wipe() }, t("모두 지우기")) : null),
      h("div", { class: "muted sr-saved-sub" }, t("서버를 점검할 때마다 그때의 점검표가 암호화되어 이 PC 에 저장됩니다(서버당 최대 300건, 넘으면 오래된 것부터 지움). 눌러서 그때의 점검표를 그대로 다시 봅니다.")));
    if (!list.length) {
      mainEl.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, t("아직 저장된 리포트가 없습니다"))), h("p", {}, t("'보안 리포트 > 점검' 에서 이 서버를 점검하면 여기에 쌓입니다.")))));
      return;
    }
    const rows = h("div", { class: "sr-saved" });
    list.forEach((it, i) => {
      const older = list.slice(i + 1).find((x) => x.standard === it.standard);
      const diff = older ? it.score - older.score : 0;
      const when = new Date(it.at * 1000);
      rows.append(h("div", { class: "sr-saved-row", tabindex: "0", role: "button", title: t("눌러서 이 점검표 열기"), onclick: (ev: Event) => { if (!(ev.target as HTMLElement).closest("button")) void viewSaved(id, it, () => void openSaved(id)); },
        onkeydown: (ev: KeyboardEvent) => { if (ev.key === "Enter" && ev.target === ev.currentTarget) void viewSaved(id, it, () => void openSaved(id)); } },
        h("div", { class: "sr-saved-when" }, h("b", {}, when.toLocaleDateString()), h("span", { class: "muted mono" }, when.toLocaleTimeString())),
        h("span", { class: `pill sr-mini ${scoreClass(it.score)}`, title: scoreLabel(it.score) }, String(it.score)),
        h("span", { class: "sr-saved-diff muted", title: older ? t("이전 점검과의 점수 차이") : "" }, older ? (diff > 0 ? `▲${diff}` : diff < 0 ? `▼${-diff}` : "＝") : t("첫 점검")),
        h("span", { class: "sr-saved-counts" }, ...(["bad", "warn", "unknown"] as Grade[]).filter((g) => it[g]).map((g) => h("span", { class: `pill ${g === "bad" ? "bad" : g === "warn" ? "warn" : ""}` }, `${GRADE[g].label} ${it[g]}`)),
          it.bad + it.warn + it.unknown === 0 ? h("span", { class: "pill ok" }, t("문제 없음")) : null),
        h("span", { class: "spacer" }),
        h("button", { class: "btn small ghost", type: "button", title: t("이 기록 지우기"), onclick: async () => {
          const k = await modal(t("저장된 리포트 지우기"), h("div", {}, t("{0} 에 저장된 이 리포트를 지웁니다.", `${when.toLocaleString()}`)), [{ label: t("취소"), kind: "ghost" }, { label: t("지우기"), kind: "danger" }]);
          if (k !== 1) return;
          try { await api.reportSavedDelete(it.id); void openSaved(id); } catch (e) { toast(errText(e), "err"); }
        } }, t("삭제"))));
    });
    mainEl.append(rows);
  }

  /** Open one saved report, exactly as it was when it was made (read-only: nothing can be marked or run from it). */
  async function viewSaved(id: string, it: SavedReportInfo, back: () => void) {
    let got: { report: SecurityReport };
    try {
      got = await api.reportSavedRead(it.id);
    } catch (e) {
      toast(errText(e), "err");
      return;
    }
    if (chosen !== id) return;
    paintReport(id, got.report, it.at * 1000, { info: it, back });
  }

  async function open(id: string) {
    await loadNotes(id);
    if (chosen !== id) return; // another server was picked meanwhile
    const c = cache.get(id);
    if (c) paintReport(id, c.report, c.at);
    else {
      const picked = win ? undefined : linux.find((x) => x.id === id);
      if (picked) await probeAdmin(picked);
      await run(id);
    }
  }

  async function run(id: string) {
    if (chosen !== id) return;
    clear(mainEl);
    mainEl.append(waiting(win ? t("서버에 연결해 점검하는 중… (10~30초 걸릴 수 있습니다)") : t("서버에 연결해 점검하는 중… (디스크를 훑어보므로 몇 분 걸릴 수 있습니다)")));
    let report: SecurityReport;
    const name = servers.find((x) => x.id === id)?.name ?? "";
    const label = t("보안 점검 — {0}", name);
    try {
      if (win) {
        const answer = await bgRun(`sec:${id}`, "security", label, api.winSecurityReport(id));
        if (chosen !== id) return;
        if (!answer.data) {
          const x = windows.find((s) => s.id === id)!;
          mainEl.replaceChildren(h("div", { class: "lg-pad" }, winFailure(x, answer.error ?? { kind: "other", message: "" }, { edit: winEdit, retry: () => run(id) }),
            h("button", { class: "btn small", type: "button", onclick: () => void run(id) }, t("다시 시도"))));
          return;
        }
        report = answer.data;
      } else {
        report = await bgRun(`sec:${id}`, "security", label, api.securityReport(id, null));
      }
    } catch (e) {
      if (chosen !== id) return;
      mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))),
        h("button", { class: "btn small", type: "button", onclick: () => void run(id) }, t("다시 시도")));
      return;
    }
    const at = Date.now();
    cache.set(id, { at, report });
    await loadNotes(id);
    if (chosen !== id) return;
    paintList();
    paintReport(id, report, at);
  }

  /** The form of one fix: what changes (with the editable lines for adjustable values), the sudo password, and a `submit` that applies it with the safe procedure. */
  function fixForm(id: string, c: SecurityCheck, rm: SecurityRemedy, inline = false): { el: HTMLElement; submit: () => Promise<ChangeReport | null>; actions: HTMLElement; setEditing: (on: boolean) => void } {
    const err = h("div", {});
    const params = rm.params ?? [];
    // the values as chosen now (the recommended ones to begin with)
    const values = new Map<string, string>(params.map((p) => [p.name, p.recommended]));
    const previewEl = h("ul", { style: "margin:0 0 8px 18px;padding:0" });
    const paintPreview = () => {
      clear(previewEl);
      const fill = (line: string) => tr(line).replace(/\{(\w+)\}/g, (m, k: string) => (values.has(k) ? values.get(k)! : m));
      let ex: string[] = [];
      const flush = () => { if (ex.length) { previewEl.append(h("li", { style: "list-style:none;margin-left:-18px" }, h("pre", { class: "mono", style: "margin:2px 0 6px;padding:8px;border:1px solid var(--border,#333);border-radius:6px;white-space:pre-wrap;font-size:12px" }, ex.join("\n")))); ex = []; } };
      for (const line of rm.preview) {
        if (line.startsWith("> ")) { ex.push(line.slice(2)); continue; }
        flush();
        previewEl.append(h("li", {}, fill(line)));
      }
      flush();
    };
    /** Why a value is not acceptable (empty = fine), and whether it is weaker than the recommendation. */
    const judge = (p: SecurityRemedyParam, v: string): { bad: string; weak: boolean } => {
      if (p.kind === "choice") {
        const i = p.options.findIndex((o) => o.toLowerCase() === v.toLowerCase()), r = p.options.indexOf(p.recommended);
        return { bad: i < 0 ? t("{0} 중 하나만 쓸 수 있습니다", p.options.join(" / ")) : "", weak: i >= 0 && i < r };
      }
      if (p.kind === "list") return { bad: /^[A-Za-z0-9@.+_-]+(,[A-Za-z0-9@.+_-]+)*$/.test(v) ? "" : t("쉼표(,)로 구분한 이름만 쓸 수 있습니다 (공백 없이)"), weak: false };
      const n = Number(v);
      if (v.trim() === "" || !/^\d+$/.test(v.trim()) || n < p.min || n > p.max) return { bad: t("{0} ~ {1}{2} 사이의 정수만 쓸 수 있습니다", p.min, p.max, p.unit), weak: false };
      const r = Number(p.recommended);
      return { bad: "", weak: p.lower_is_stricter ? n > r : n < r };
    };
    const lineOf = (p: SecurityRemedyParam, v: string) => `${p.name}${p.sep}${v}`;
    /** Two panes like a diff: what the server has now (the parts that go, in red) and what it will have (the changed parts in green).
     *  Looking is the default; the right side turns into a text box only when the person asks to edit. */
    let editor: HTMLElement | null = null;
    let apply: () => string = () => ""; // "" = fine, else the reason the text cannot be applied
    let setEditing: (on: boolean) => void = () => {};
    const actionsEl = h("div", { style: "display:flex;justify-content:flex-end;align-items:center;gap:8px;margin-top:8px" });
    if (params.length) {
      const area = h("textarea", { class: "mono", rows: String(params.length + 1), spellcheck: false, style: "width:100%;box-sizing:border-box;resize:vertical" }) as HTMLTextAreaElement;
      const recommended = () => params.map((p) => lineOf(p, p.recommended)).join("\n");
      area.value = recommended();
      const report = h("div", { style: "font-size:12px;margin-top:6px" });
      const nowBox = h("div", { class: "mono sr-diff" });
      const nextBox = h("div", { class: "mono sr-diff" });
      /** One side of the comparison. A list is shown one name to a line so that the ones that go can be seen at a glance. */
      const paintSide = (box: HTMLElement, side: "now" | "next") => {
        clear(box);
        for (const p of params) {
          const next = values.get(p.name) ?? p.recommended;
          const mine = side === "now" ? p.current : next, other = side === "now" ? next : p.current;
          if (mine === null) { box.append(h("div", { class: "muted" }, `# ${p.name} ${t("(설정 없음)")}`)); continue; }
          const cls = side === "now" ? "sr-del" : "sr-add";
          if (p.kind === "list") {
            const o = new Set(other === null ? [] : other.split(","));
            box.append(h("div", { class: "sr-dname" }, p.name));
            for (const it of mine.split(",")) { const differs = !o.has(it); box.append(h("div", { class: "sr-ditem" + (differs ? " " + cls : "") }, h("span", { class: "sr-dmark" }, differs ? (side === "now" ? "−" : "+") : ""), it)); }
          } else {
            const differs = other === null || mine !== other;
            box.append(h("div", {}, `${p.name}${p.sep}`, h("span", { class: differs ? cls : "" }, mine)));
          }
        }
      };
      const paintDiff = () => { paintSide(nowBox, "now"); paintSide(nextBox, "next"); };
      const check = (): string => {
        clear(report);
        const seen = new Map<string, string>();
        let first = "";
        const fail = (msg: string) => { report.append(h("div", { class: "callout bad", style: "padding:4px 8px;margin-top:4px" }, msg)); first ||= msg; };
        for (const raw of area.value.split("\n")) {
          const ln = raw.trim();
          if (!ln || ln.startsWith("#")) continue;
          const m = /^([A-Za-z]+)\s*[=\s]\s*(\S+)$/.exec(ln);
          const p = m ? params.find((x) => x.name.toLowerCase() === m[1].toLowerCase()) : undefined;
          if (!m || !p) { fail(t("알 수 없는 줄입니다: {0} (이 창에서는 {1} 만 고칠 수 있습니다)", ln, params.map((x) => x.name).join(", "))); continue; }
          if (seen.has(p.name)) { fail(t("{0} 줄이 두 번 있습니다", p.name)); continue; }
          seen.set(p.name, m[2]);
        }
        for (const p of params) {
          const v = seen.get(p.name);
          if (v === undefined) { if (!first.includes(p.name)) fail(t("{0} 줄이 없습니다", p.name)); continue; }
          const j = judge(p, v);
          if (j.bad) fail(`${p.name}: ${j.bad}`);
          else {
            values.set(p.name, p.kind === "choice" ? p.options.find((o) => o.toLowerCase() === v.toLowerCase())! : p.kind === "list" ? v : String(Number(v)));
            if (j.weak) report.append(h("div", { class: "callout warn", style: "padding:4px 8px;margin-top:4px" }, t("{0}: 추천값({1})보다 약한 설정입니다. 알고 쓰는 경우가 아니면 추천값을 권합니다.", p.name, p.recommended + (p.unit ?? ""))));
          }
        }
        paintDiff();
        paintPreview();
        return first;
      };
      area.addEventListener("input", () => { clear(err); check(); });
      apply = check;
      const pane = (title: HTMLElement | string, body: HTMLElement) => h("div", { style: "flex:1;min-width:0" }, h("div", { class: "muted", style: "font-size:12px;margin-bottom:4px" }, title), body);
      const nextTitle = h("span", {}, t("바뀐 뒤"));
      const editBox = h("div", { style: "display:none" }, area,
        h("div", { style: "margin-top:4px" }, h("button", { class: "btn small ghost", type: "button", onclick: () => { area.value = recommended(); clear(err); check(); } }, t("추천값으로 되돌리기")), h("span", { class: "muted", style: "font-size:12px;margin-left:8px" }, t("# 로 시작하는 줄과 빈 줄은 무시합니다."))),
        report);
      setEditing = (on: boolean) => {
        nextBox.style.display = on ? "none" : "";
        editBox.style.display = on ? "" : "none";
        nextTitle.textContent = on ? t("적용할 내용 (직접 고칠 수 있습니다)") : t("바뀐 뒤");
        if (on) area.focus(); else { area.value = recommended(); clear(err); check(); }
      };
      paintDiff();
      editor = h("div", { class: "sr-params", style: "margin:6px 0 10px" },
        h("div", { style: "display:flex;gap:12px;align-items:stretch" },
          pane(rm.file ? t("지금 · {0}", rm.file) : t("지금"), nowBox),
          h("div", { style: "align-self:center;opacity:.6" }, "→"),
          pane(nextTitle, h("div", {}, nextBox, editBox))));
    }
    const content = h("div", { class: "sr-fixdlg" },
      ...(inline ? [] : [h("p", { style: "margin:0 0 6px" }, h("b", {}, tr(c.title)))]),
      editor,
      ...(editor ? [actionsEl] : []),
      h("div", { class: "muted", style: "margin-bottom:4px" }, t("이렇게 바뀝니다")),
      previewEl,
      h("div", { class: "muted", style: "font-size:12px" }, rm.kind === "win" ? t("순서: 지금 값을 기억 → 변경 → 값이 바뀌었는지 확인, 중간에 실패하면 원래 값으로 → 새로 접속해 다시 점검합니다. 이전 값은 리포트 아래 '바꾼 기록'에 남습니다.") : t("순서: 지금 상태를 기억 → 변경 → 새로 접속해서 로그인 확인 → 안 되면 원래대로 되돌림 → 끝나면 다시 점검해 정말 해결됐는지 확인합니다. 변경 내용은 서버의 '변경 기록'에 남습니다.")),
      h("div", { class: "callout", style: "font-size:12px;margin-top:8px" },
        h("div", {}, h("b", {}, t("확인하는 것: ")), rm.kind === "win" ? t("값이 실제로 바뀌었는지, 적용 뒤 새로 접속했을 때 이 항목이 사라졌는지.") : t("설정 문법, 새로 접속했을 때의 로그인, 적용 뒤 이 항목이 정말 사라졌는지.")),
        h("div", {}, h("b", {}, t("확인하지 못하는 것: ")), t("이 서버의 다른 서비스·자동화 스크립트·다른 사용자에게 미치는 영향. 서버의 용도를 아는 사람이 값을 정해 주세요."))),
      err,
      ...(editor ? [] : [actionsEl]));
    paintPreview();
    // the arguments with the chosen values put back (`NAME=value` entries)
    const chosenArgs = () => rm.args.map((a) => { const k = a.split("=")[0]; return values.has(k) && a.includes("=") ? `${k}=${values.get(k)}` : a; });
    const submit = async (): Promise<ChangeReport | null> => {
      clear(err);
      const why = apply();
      if (why) {
        err.append(h("div", { class: "callout bad" }, why));
        return null;
      }
      try {
        return rm.kind === "win" ? await api.winFix(id, chosenArgs(), rm.label) : await api.reportFix(id, { ...rm, args: chosenArgs() }, null, false);
      } catch (e) {
        err.append(h("div", { class: "callout bad" }, errText(e)));
        return null;
      }
    };
    return { el: content, submit, actions: actionsEl, setEditing: (on) => setEditing(on) };
  }

  /** What happens after a fix ran: re-check when it worked, say so when it did not. */
  async function afterFix(id: string, c: SecurityCheck, rm: SecurityRemedy, r: ChangeReport) {
    if (chosen !== id) return;
    if (r.outcome === "applied") {
      lastFix = { id, title: c.title, label: rm.label, detail: r.detail };
      cache.delete(id);
      await run(id);
      return;
    }
    const text = r.outcome === "rolled_back" ? t("바꿨다가 되돌렸습니다") : r.outcome === "auto_restore_pending" ? t("확정하지 못했습니다") : t("바꾸지 않았습니다");
    await modal(text, h("div", { class: "callout warn", style: "white-space:pre-wrap" }, tr(r.detail)), [{ label: t("닫기"), kind: "primary" }]);
  }

  const noRights = (id: string) => (windows.some((x) => x.id === id) ? t("관리자 권한으로 점검한 서버에서만 고칠 수 있습니다") : t("접속 계정에 쓸 수 있는 sudo 권한이 없습니다"));

  /** A fix needs administrator rights: root login, sudo without a password, or the password kept for the account. */
  function fixAllowed(id: string): boolean {
    if (windows.some((x) => x.id === id)) return !!cache.get(id)?.report.privileged;
    const admin = cache.get(id)?.report.admin;
    return ov.sudo_servers.includes(id) || admin === "root" || admin === "sudo";
  }

  /** The same form inside the finding itself (for fixes with values to adjust): two panes, then an apply button. */
  function inlineFix(id: string, c: SecurityCheck, rm: SecurityRemedy): HTMLElement {
    const form = fixForm(id, c, rm, true);
    const allowed = fixAllowed(id);
    const note = h("span", { class: "muted", style: "font-size:12px" }, "");
    const start = h("button", { class: "btn small primary", type: "button", title: !allowed ? noRights(id) : "" }, t("수정하기")) as HTMLButtonElement;
    const go = h("button", { class: "btn small primary", type: "button", title: rm.label ? tr(rm.label) : "" }, t("수정")) as HTMLButtonElement;
    const cancel = h("button", { class: "btn small ghost", type: "button" }, t("취소")) as HTMLButtonElement;
    if (!allowed) { start.disabled = true; go.disabled = true; go.title = noRights(id); }
    // looking first; "수정하기" opens the editing view, where "수정" really applies it (after the checks) and "취소" leaves everything as it was
    const show = (editing: boolean) => {
      form.setEditing(editing);
      note.textContent = "";
      form.actions.replaceChildren(...(editing ? [note, cancel, go] : [start]));
    };
    start.addEventListener("click", () => show(true));
    cancel.addEventListener("click", () => show(false));
    go.addEventListener("click", async () => {
      go.disabled = true; cancel.disabled = true;
      note.textContent = rm.kind === "win" ? t("서버에 적용하는 중입니다…") : t("적용하고 새 로그인으로 확인하는 중입니다…");
      const r = await form.submit();
      note.textContent = "";
      go.disabled = !allowed; cancel.disabled = false;
      if (r) await afterFix(id, c, rm, r);
    });
    show(false);
    return h("div", { class: "sr-inline", style: "margin-top:8px;padding:10px;border:1px solid var(--border,#333);border-radius:8px" }, form.el);
  }

  /** The fix buttons of a finding. A fix opens right inside the finding (no dialog): what changes, then one apply button. */
  function remediesBlock(id: string, c: SecurityCheck): HTMLElement {
    const panels = h("div", {});
    const allowed = fixAllowed(id);
    const open = new Map<SecurityRemedy, HTMLElement>();
    const buttons = (c.remedies ?? []).map((rm) => h("button", {
      class: "btn small primary", type: "button", disabled: !allowed, "aria-pressed": "false", "data-rm": String(rm.label),
      title: !allowed ? noRights(id) : rm.params?.length ? t("지금 값과 적용할 값을 나란히 보고, 값을 고쳐서 적용합니다") : t("무엇이 바뀌는지 여기서 보여 주고, 버튼 한 번으로 적용합니다"),
      onclick: () => {
        const cur = open.get(rm);
        const mark = (on: boolean) => { for (const b of buttons) { const mine = b.dataset.rm === String(rm.label) && on; b.classList.toggle("pressed", mine); b.setAttribute("aria-pressed", String(mine)); } };
        if (cur) { cur.remove(); open.delete(rm); mark(false); return; }
        for (const [, el] of open) el.remove();
        open.clear();
        for (const b of buttons) { b.classList.remove("pressed"); b.setAttribute("aria-pressed", "false"); }
        const el = inlineFix(id, c, rm);
        open.set(rm, el);
        panels.append(el);
        mark(true);
      },
    }, `🩹 ${tr(rm.label)}`) as HTMLButtonElement);
    return h("div", {}, h("div", { class: "sr-remedies" }, ...buttons, allowed ? null : h("span", { class: "muted", style: "font-size:12px;margin-left:8px" }, noRights(id))), panels);
  }

  /** 지난 결과와 비교: an earlier saved report of this server on the left, the one on screen on the right. */
  async function compare(id: string, r: SecurityReport, at: number, ro?: { info: SavedReportInfo; back: () => void }) {
    let earlier: SavedReportInfo[];
    try {
      const all = await api.reportSavedList(id);
      // the report on screen is in that list too (it was saved as it was made): only what came before it counts
      const own = ro ? all.findIndex((x) => x.id === ro.info.id) : -1;
      earlier = ro ? (own < 0 ? [] : all.slice(own + 1)) : all.filter((x) => x.at < Math.floor(at / 1000) - 5);
    } catch (e) {
      toast(errText(e), "err");
      return;
    }
    if (chosen !== id) return;
    if (!earlier.length) {
      toast(t("비교할 지난 결과가 없습니다. 이 서버를 한 번 더 점검하면 비교할 수 있습니다."));
      return;
    }
    const server = servers.find((s) => s.id === id)!;
    const pick = h("select", { class: "rc-pick" }, ...earlier.map((x) => h("option", { value: x.id }, `${new Date(x.at * 1000).toLocaleString()} · ${t("{0}점", x.score)}`))) as HTMLSelectElement;
    // by default the newest one that was counted the same way
    pick.value = (earlier.find((x) => (x.standard ?? "") === (r.standard ?? "")) ?? earlier[0]).id;
    const body = h("div", {});
    let asked = 0;
    const show = async () => {
      const mine = ++asked;
      const info = earlier.find((x) => x.id === pick.value)!;
      body.replaceChildren(h("div", { class: "muted lg-pad" }, t("불러오는 중…")));
      try {
        const got = await api.reportSavedRead(info.id);
        if (mine !== asked || chosen !== id) return;
        const diff = r.score - got.report.score;
        body.replaceChildren(
          h("div", { class: "rc-score" }, t("점수 {0} → {1}", got.report.score, r.score), h("b", { class: diff > 0 ? "rc-up" : diff < 0 ? "rc-down" : "muted" }, diff > 0 ? ` ▲${diff}` : diff < 0 ? ` ▼${-diff}` : " ＝")),
          comparisonView(compareReports(got.report, r), info.at * 1000, at));
      } catch (e) {
        if (mine === asked) body.replaceChildren(h("div", { class: "callout bad" }, errText(e)));
      }
    };
    pick.addEventListener("change", () => void show());
    mainEl.replaceChildren(
      h("div", { class: "fw-head" },
        h("div", { class: "fw-title" }, t("{0} 지난 결과와 비교", server.name)),
        h("span", { class: "spacer" }), h("button", { class: "btn small", type: "button", onclick: () => paintReport(id, r, at, ro) }, t("← 리포트"))),
      h("div", { class: "rc-bar" }, h("label", {}, t("비교할 지난 점검"), pick)),
      body);
    mainEl.scrollTop = 0;
    void show();
  }

  function paintReport(id: string, r: SecurityReport, at: number, ro?: { info: SavedReportInfo; back: () => void }) {
    const server = servers.find((s) => s.id === id)!;
    // `ratio` without a standard: a Windows report; `standard`: a Linux report that holds the KISA items too
    const isWin = !!r.ratio && !r.standard;
    // a saved report is shown as it was: today's marks do not belong to it
    const notes: NoteMap = ro ? new Map() : noteCache.get(id) ?? new Map();
    // marks are stored in whole seconds: only a mark at least a second older than the check counts as made before it
    const before = (n: ReportNote) => n.at * 1000 + 1000 <= at;
    // (in a Windows report an item keeps its title whatever the outcome, so it is gone once it passes)
    const present = (n: ReportNote) => r.sections.some((s) => s.id === n.section && s.checks.some((c) => (c.title === n.title || !!c.merged?.includes(n.title)) && (!r.ratio || problem(c.grade))));
    // A full check taken after a finding was marked tells whether it is really gone; marks on
    // findings that no longer appear are dropped. (Only a full check: without administrator
    // rights many findings are simply not read.)
    // (nor is a KISA item gone when this run could not read the KISA items at all)
    const noKisa = !!r.standard && !r.sections.some((s) => s.checks.some((c) => c.title.startsWith("U-")));
    const gone = r.privileged && !ro ? [...notes.values()].filter((n) => before(n) && !present(n) && !(noKisa && n.title.startsWith("U-"))) : [];
    const confirmed = gone.filter((n) => n.status === "fixed");
    for (const n of gone) {
      notes.delete(nkey(n.section, n.title));
      void api.setReportNote(id, n.section, n.title, "", "").catch(() => undefined);
    }
    clear(mainEl);
    const body = h("div", { class: "sr-body" });
    const rerun = ro
      ? h("button", { class: "btn small", type: "button", onclick: () => ro.back() }, t("← 목록"))
      : h("button", { class: "btn small primary", type: "button", onclick: () => void run(id) }, t("다시 점검"));
    const copy = h("button", { class: "btn small", type: "button", onclick: () => void copyText(reportText(server.name, r, at, ov.keys, notes), t("리포트를 복사했습니다")) }, t("리포트 복사"));
    const exportBtn = h("button", {
      class: "btn small", type: "button", "data-act": "export", title: t("점검 결과를 파일로 저장합니다 (제출·보관용)"),
      onclick: () => {
        const r0 = exportBtn.getBoundingClientRect();
        const input = () => ({ serverId: id, name: server.name, host: server.host, report: r, at, waived: adjusted(r, notes).waived, score: adjusted(r, notes).score, noteOf: (sec: string, title: string) => notes.get(nkey(sec, title)) });
        contextMenu(r0.left, r0.bottom + 4, [
          { label: t("HTML 문서 (인쇄·PDF 저장용)"), onClick: () => void exportReport(input(), "html") },
          { label: t("CSV (엑셀용)"), onClick: () => void exportReport(input(), "csv") },
        ]);
      },
    }, t("내보내기"));
    const ask = h("button", { class: "btn small", type: "button", title: t("이 리포트를 Claude Code 창에 붙입니다"), onclick: () => attachToAi(t("보안 리포트 ({0})", server.name), reportText(server.name, r, at, ov.keys, notes)) }, t("Claude Code 에게 묻기"));
    const only = h("input", { type: "checkbox", checked: onlyProblems, onchange: () => { onlyProblems = only.checked; paintBody(); } }) as HTMLInputElement;
    const adj = adjusted(r, notes);
    const noteOf = (sec: string, c: SecurityCheck) => notes.get(nkey(sec, c.title));
    const rank = (sec: string, c: SecurityCheck) => (waives(noteOf(sec, c)) ? ORDER.indexOf("info") : ORDER.indexOf(c.grade));

    mainEl.append(
      h("div", { class: "fw-head" },
        h("div", { class: "fw-title" }, t("{0} 의 보안 리포트", server.name), r.os ? h("span", { class: "muted" }, ` · ${r.os}`) : null),
        h("span", { class: "spacer" }), h("span", { class: "muted", style: "font-size:12px" }, ro ? t("{0} 에 점검", new Date(at).toLocaleString()) : t("{0} 점검", ago(at))), ask, copy, exportBtn,
        h("button", { class: "btn small", type: "button", "data-act": "compare", title: t("지난번에 점검한 결과와 나란히 놓고 달라진 것만 봅니다"), onclick: () => void compare(id, r, at, ro) }, t("지난 결과와 비교")), rerun),
      ...(r.eol ? [h("div", { class: "callout warn sr-eol" }, h("b", {}, t("⚠ 지원 종료(EOS) 운영체제입니다.")), " ", tr(r.eol), " ", t("점검은 그대로 했지만, 새로 발견되는 취약점은 고쳐지지 않습니다."))] : []),
      h("div", { class: "sr-score" },
        h("div", { class: `sr-num ${scoreClass(adj.score)}` }, h("b", {}, String(adj.score)), h("span", {}, `/100 ${scoreLabel(adj.score)}`)),
        h("div", { class: "sr-counts" },
          ...(["bad", "warn", "unknown", "info", "good"] as Grade[]).map((g) => h("span", { class: `pill ${g === "bad" ? "bad" : g === "warn" ? "warn" : g === "good" ? "ok" : ""}` }, `${GRADE[g].label} ${r[g]}`)),
          adj.waived ? h("span", { class: "pill sr-waived-pill" }, t("오탐·감수 {0}", adj.waived)) : null,
          h("label", { class: "sr-only muted" }, only, t(" 문제·주의·확인 못 한 것만 보기"))),
        h("div", { class: "muted", style: "font-size:12px" }, r.standard ? t("점수는 판정한 항목 중 양호한 비율입니다. '직접 확인'(ℹ)과 확인 못 한 것은 넣지 않습니다. U- 번호가 붙은 항목은 KISA 2026 상세가이드의 Unix 서버 기준이며, 스스로 점검하는 용도이고 공식 평가 결과를 대신하지 않습니다.") + (ro ? "" : ` ${t("주의·문제 항목의 표시(⚠ ✕ ?)를 누르면 조치 완료·오탐·위험 감수로 표시하고 사유를 남길 수 있습니다.")}`) : r.ratio ? t("점수는 판정한 항목 중 양호한 비율입니다. '직접 확인'(ℹ)과 확인 못 한 것은 넣지 않습니다. KISA 2026 상세가이드의 W-01~W-64 기준이며 읽기만 합니다(Windows 가 보안 정책을 파일로만 내보내므로 서버의 임시 폴더에 잠깐 만들고 바로 지웁니다).") : ro ? t("점수는 문제 −12, 주의 −4 로 계산한 참고용 값입니다. 서버의 용도에 따라 '주의'가 괜찮은 경우도 있으니 항목별 설명을 읽어 보세요.") : t("점수는 문제 −12, 주의 −4 로 계산한 참고용 값입니다. 서버의 용도에 따라 '주의'가 괜찮은 경우도 있으니 항목별 설명을 읽어 보세요. 주의·문제 항목의 표시(⚠ ✕ ?)를 누르면 조치 완료·오탐·위험 감수로 표시하고 사유를 남길 수 있습니다."),
          adj.waived ? h("span", { class: "sr-waived-note" }, t(" 오탐·위험 감수로 표시한 {0}개는 점수에서 뺐습니다 (원래 {1}점).", adj.waived, r.score)) : null)));
    if (ro) mainEl.append(h("div", { class: "callout sr-saved-banner" }, t("🗂 저장된 리포트입니다 — {0} 에 점검한 그때의 모습이며, 지금 서버 상태와 다를 수 있습니다. 표시(조치 완료·오탐)나 계정 작업은 새로 점검한 화면에서 하세요.", new Date(at).toLocaleString())));
    if (confirmed.length) mainEl.append(h("div", { class: "callout ok sr-confirmed" }, t("✔ 조치 완료로 표시했던 {0}개가 이번 점검에서 더 이상 나오지 않습니다: {1}", confirmed.length, confirmed.map((n) => tr(n.title)).join(" · "))));

    if (lastFix && lastFix.id === id && !ro) {
      const f = lastFix;
      lastFix = null;
      const still = r.sections.some((s) => s.checks.some((c) => c.title === f.title && problem(c.grade)));
      const box = h("div", { class: `callout ${still ? "warn" : "ok"} sr-fixed` },
        h("b", {}, still ? t("고쳤지만 이 항목이 아직 남아 있습니다: {0}", tr(f.label)) : t("✔ 고쳤고, 다시 점검해 보니 해결되었습니다: {0}", tr(f.label))),
        h("div", { class: "sr-fixed-d" }, f.detail),
        still ? h("div", { class: "muted" }, isWin ? t("서버를 다시 시작해야 반영되거나, 그룹 정책이 값을 덮어쓰고 있을 수 있습니다.") : t("다른 설정 파일에도 같은 값이 남아 있을 수 있습니다. 항목을 눌러 '설정 파일 위치'를 확인하세요.")) : null,
        h("button", { class: "btn small", type: "button", onclick: () => box.remove() }, t("닫기")));
      mainEl.append(box);
    }

    // Without administrator rights half of the facts are hidden: say so.
    if (!r.privileged && !ro) {
      const problem = adminProblem(r.admin);
      // no password, or one the server turned down: the server dialog is where it is put
      const server = isWin ? undefined : ov.servers.find((x) => x.id === id);
      const editable = server && !server.ask_login && !isOrgServer(server) && (r.admin === "need_password" || r.admin === "wrong_password") ? server : undefined;
      const how = !editable ? null : r.asks_root ? t(" 이 서버의 sudo 는 root 비밀번호를 요구합니다. 서버 편집에 root 비밀번호를 저장하고 다시 점검하세요.") : t(" 서버 편집에 사용자 비밀번호를 저장하고 다시 점검하세요.");
      mainEl.append(h("div", { class: "callout warn sr-noadmin" }, isWin ? t("접속 계정이 관리자 권한을 받지 못해, 읽을 수 있는 것만 점검했습니다. 서버의 Administrator 계정을 저장해 주세요.") : t("관리자 권한 없이 읽을 수 있는 것만 점검했습니다.{0}", problem && r.admin !== "need_password" ? " " + problem : ""), how,
        editable ? h("div", {}, h("button", { class: "btn small", type: "button", onclick: () => void serverDialog(editable) }, t("✎ 서버 편집"))) : null));
    }
    for (const n of r.notes) if (ro || r.privileged || !n.includes("관리자 권한")) mainEl.append(h("div", { class: "callout warn" }, tr(n)));
    mainEl.append(body);

    function paintBody() {
      clear(body);
      const bl = r.baseline ?? [];
      if (bl.length) body.append(baselineCard(bl, r, notes));
      for (const s of r.sections) {
        let checks = [...s.checks].sort((a, b) => rank(s.id, a) - rank(s.id, b));
        if (onlyProblems) checks = checks.filter((c) => problem(c.grade) && !waives(noteOf(s.id, c)));
        const worst = s.checks.filter((c) => !waives(noteOf(s.id, c))).reduce<Grade>((w, c) => (ORDER.indexOf(c.grade) < ORDER.indexOf(w) ? c.grade : w), "good");
        const card = h("div", { class: "sr-card", "data-sec": s.id },
          h("div", { class: "sr-card-h" }, h("span", { class: `sr-dot ${worst}` }, GRADE[worst].icon), h("b", {}, tr(s.title)), h("span", { class: "muted" }, t(" {0}개 항목", s.checks.length))));
        if (!checks.length) card.append(h("div", { class: "muted sr-none" }, t("표시할 문제가 없습니다.")));
        for (const c of checks) card.append(row(c, s.id));
        if (s.id === "updates" && !ro && !isAirgap()) card.append(h("div", { class: "muted sr-none" }, t("🛡 알려진 취약점(CVE)은 보안 리포트 → 🛡 취약점 메뉴에서 따로 조회합니다. 이 리포트는 인터넷에 접속하지 않습니다.")));
        body.append(card);
        if (s.id === "accounts" && (r.accounts ?? []).length) body.append(accountsCard(r.accounts, r, id, !!ro));
      }
      if (!isWin) body.append(glossary()); // the glossary is of Linux words
      else if (!ro) body.append(changedCard(id));
    }
    /** The changes ESS made on this server, newest first, with the values that were there before. */
    function changedCard(server: string): HTMLElement {
      const box = h("div", { class: "sr-card hidden", "data-sec": "changes" });
      void api.changeHistory(server).then((list) => {
        const fixes = list.filter((x) => x.kind === "fix").slice(0, 20);
        if (!fixes.length) return;
        box.classList.remove("hidden");
        box.append(h("div", { class: "sr-card-h" }, h("b", {}, t("바꾼 기록"))), ...fixes.map((x) => h("details", { class: "sr-changed" },
          h("summary", {}, `${new Date(x.at * 1000).toLocaleString()} · ${tr(x.summary)}${x.outcome === "applied" ? "" : ` · ${x.outcome === "rolled_back" ? t("바꿨다가 되돌렸습니다") : x.outcome === "not_applied" ? t("바꾸지 않았습니다") : t("확정하지 못했습니다")}`}`),
          h("pre", { class: "mono" }, x.detail))));
      }).catch(() => undefined);
      return box;
    }
    const row = (c: SecurityCheck, sec: string) => {
      const n = noteOf(sec, c);
      const st = n ? NOTE[n.status] : undefined;
      const markable = !ro && (problem(c.grade) || !!n);
      const icon = markable
        ? h("button", { class: `sr-ic ${c.grade} mark${st ? ` noted ${st.cls}` : ""}`, type: "button", title: st ? t("{0}로 표시함 — 눌러서 바꾸거나 지우기", st.label) : t("{0} — 눌러서 조치 완료·오탐·위험 감수로 표시", GRADE[c.grade].label), onclick: () => void mark(c, sec) }, st ? st.icon : GRADE[c.grade].icon)
        : h("span", { class: `sr-ic ${c.grade}`, title: GRADE[c.grade].label }, GRADE[c.grade].icon);
      const stale = n?.status === "fixed" && before(n);
      const noteEl = n && st ? h("div", { class: `sr-note ${st.cls}${stale ? " stale" : ""}` },
        h("b", {}, st.label), n.status === "fixed" ? (stale ? t(" — 그런데 이번 점검에서도 그대로 나옵니다") : t(" — 다시 점검하면 정말 고쳐졌는지 확인합니다")) : "",
        h("span", { class: "muted" }, ` · ${new Date(n.at * 1000).toLocaleDateString()}`), n.reason ? h("div", {}, t("사유: {0}", n.reason)) : null) : null;
      const el = h("div", { class: `sr-row ${c.grade}${waives(n) ? " waived" : ""}${c.evidence ? " has-ev" : ""}`, "data-title": c.title }, icon,
      h("div", { class: "sr-txt" },
        h("div", { class: "sr-t" }, tr(c.title)),
        noteEl,
        c.detail ? foldedDetail(tr(c.detail)) : null,
        c.fix ? h("div", { class: "sr-fix" }, h("span", {}, `→ ${tr(c.fix)} `), c.page && !ro ? h("button", { class: "btn small", type: "button", onclick: () => go(c.page!, id, c.tool ?? undefined) }, c.page === "firewall" ? t("방화벽 열기") : c.page === "updates" ? t("업데이트 열기") : t("도구 열기")) : null) : null,
        c.remedies?.length && !ro ? remediesBlock(id, c) : null,
        c.evidence ? evidenceBox(c.evidence) : null),
      c.evidence ? h("span", { class: "sr-chev", "aria-hidden": "true" }, "▾") : null);
      if (c.evidence) {
        // the whole block opens and closes (clicks on buttons, links and the opened text itself are left alone)
        el.setAttribute("tabindex", "0");
        el.setAttribute("aria-expanded", "false");
        const toggle = () => { const on = el.classList.toggle("open"); el.setAttribute("aria-expanded", String(on)); };
        el.addEventListener("click", (ev) => {
          if ((ev.target as HTMLElement).closest("button, a, input, textarea, select, label, .sr-ev, .sr-inline") || window.getSelection()?.toString()) return;
          toggle();
        });
        el.addEventListener("keydown", (ev) => {
          if (ev.target === el && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); toggle(); }
        });
      }
      return el;
    };

    /** The opened part of a report item: the command that shows the same thing, what the server printed, and where the setting lives. */
    function evidenceBox(e: SecurityEvidence): HTMLElement {
      const copy = h("button", { class: "btn small ghost", type: "button", title: t("명령 복사") }, t("복사"));
      copy.addEventListener("click", () => { void copyText(e.command); toast(t("명령을 복사했습니다")); });
      return h("div", { class: "sr-ev" }, h("div", { class: "sr-ev-in" }, h("div", { class: "sr-ev-box" },
        h("div", { class: "muted sr-ev-h" }, t("이 명령으로 같은 내용을 볼 수 있습니다")),
        h("div", { class: "sr-ev-cmd" }, h("code", { class: "mono" }, e.command), copy),
        h("div", { class: "muted sr-ev-h" }, t("서버가 돌려준 내용")),
        e.lines.length ? foldedPre(e.lines.join("\n"), "mono sr-ev-out") : h("div", { class: "muted sr-ev-none" }, t("(출력 없음)")),
        e.note ? h("div", { class: "muted sr-ev-note" }, tr(e.note)) : null,
        r.ratio ? null : h("div", { class: "muted sr-ev-h" }, t("설정 파일 위치")),
        r.ratio ? null : e.files.length ? foldedPre(e.files.map((f) => tr(f)).join("\n"), "mono sr-ev-out") : h("div", { class: "muted sr-ev-none" }, t("한 파일에 적혀 있지 않습니다. 서버에서 실행 중인 프로그램이 정합니다.")))));
    }

    /** Mark a finding as fixed / false alarm / accepted risk, with a reason. */
    async function mark(c: SecurityCheck, sec: string) {
      const cur = noteOf(sec, c);
      let status: string = cur?.status ?? "fixed";
      const opts: [string, string, string][] = [
        ["fixed", t("조치 완료"), t("고쳤습니다. 다음 전체 점검에서 정말 사라졌는지 확인해 알려 드립니다. (점수는 다시 점검해야 바뀝니다)")],
        ["false_positive", t("오탐"), t("실제로는 문제가 아닙니다. 점수에서 빼고 흐리게 표시합니다.")],
        ["accepted", t("위험 감수"), t("알고 있지만 이유가 있어 그대로 둡니다. 점수에서 빼고 흐리게 표시합니다.")],
      ];
      const radios = opts.map(([v, l, d]) => {
        const i = h("input", { type: "radio", name: "sr-st", value: v, checked: v === status }) as HTMLInputElement;
        i.addEventListener("change", () => { status = v; });
        return h("label", { class: `sr-opt ${NOTE[v].cls}` }, i, h("span", {}, h("b", {}, `${NOTE[v].icon} ${l}`), h("div", { class: "muted" }, d)));
      });
      const reason = h("textarea", { class: "sr-reason", rows: 3, maxLength: 500, placeholder: t("사유 (예: 경유 서버라서 포트 전달이 필요함 · PostgreSQL 패키지 계정)") }) as HTMLTextAreaElement;
      reason.value = cur?.reason ?? "";
      const content = h("div", { class: "sr-markbox" },
        h("div", { class: `sr-mark-t ${c.grade}` }, `${GRADE[c.grade].icon} ${tr(c.title)}`), ...radios, reason,
        h("div", { class: "muted", style: "font-size:12px" }, t("이 표시는 이 PC 의 볼트에만 저장되며 서버는 바꾸지 않습니다. 항목 제목이 바뀌면(예: 새 계정이 생김) 새 항목으로 다시 나타납니다.")));
      const actions: ModalAction[] = [{ label: t("저장"), kind: "primary", run: async () => { await api.setReportNote(id, sec, c.title, status, reason.value); } }];
      if (cur) actions.push({ label: t("표시 지우기"), kind: "danger", run: async () => { await api.setReportNote(id, sec, c.title, "", ""); } });
      actions.push({ label: t("취소"), kind: "ghost" });
      const i = await modal(t("항목 표시"), content, actions);
      if (i < 0 || i === actions.length - 1) return;
      await loadNotes(id);
      const y = mainEl.scrollTop;
      paintList();
      paintReport(id, r, at);
      mainEl.scrollTop = y;
    }
    paintBody();
    const want = pendingFocus;
    if (want && want.id === id) {
      pendingFocus = null;
      requestAnimationFrame(() => {
        const card = mainEl.querySelector<HTMLElement>(`.sr-card[data-sec="${want.section}"]`);
        const rows = card ? [...card.querySelectorAll<HTMLElement>(".sr-row")] : [];
        const target = (want.title ? rows.find((x) => x.dataset.title === want.title) : rows.find((x) => !x.classList.contains("good") && !x.classList.contains("info"))) ?? card;
        if (!target) return;
        target.scrollIntoView({ behavior: "smooth", block: "center" });
        target.classList.remove("sr-flash");
        void target.offsetWidth;
        target.classList.add("sr-flash");
        setTimeout(() => target.classList.remove("sr-flash"), 1800);
      });
    }
  }

  function baselineCard(bl: SecurityReport["baseline"], r: SecurityReport, notes: NoteMap) {
    // an item whose check the user marked as a false alarm or an accepted risk is shown as such
    const noteFor = (b: SecurityBaseline) => {
      if (b.state !== "bad" && b.state !== "unknown") return undefined;
      const hit = checkFor(b, r);
      const n = hit ? notes.get(nkey(hit.section, hit.check.title)) : undefined;
      return waives(n) ? n : undefined;
    };
    const counted = bl.filter((b) => b.state !== "na");
    const ok = counted.filter((b) => b.state === "ok").length;
    const waived = counted.filter((b) => noteFor(b)).length;
    const bad = counted.filter((b) => b.state === "bad" && !noteFor(b)).length;
    const unk = counted.filter((b) => b.state === "unknown" && !noteFor(b)).length;
    const wtxt = waived ? t(" · {0}개는 오탐·위험 감수로 표시", waived) : "";
    const verdict = (bad === 0 && unk === 0 ? t("기본은 갖췄습니다.") : bad === 0 ? t("빠진 것은 없지만 {0}개는 확인하지 못했습니다.", unk) : t("기본 중 {0}개가 빠져 있습니다{1}.", bad, unk ? t(" (확인 못 함 {0}개)", unk) : "")) + wtxt;
    return h("div", { class: `sr-card sr-base ${bad ? "bad" : unk ? "unknown" : "good"}` },
      h("div", { class: "sr-card-h" }, h("b", {}, t("✅ 기본 점검 {0}/{1}", ok, counted.length)), h("span", { class: "muted" }, ` ${verdict}`)),
      h("div", { class: "sr-base-list" }, ...bl.map((b) => {
        const go = (b.state === "bad" || b.state === "unknown") && !!b.section;
        const n = noteFor(b);
        const st = n ? NOTE[n.status] : undefined;
        return h(go ? "button" : "div", { class: `sr-base-i ${BL[b.state].cls}${go ? " go" : ""}${st ? " waived" : ""}`, type: go ? "button" : undefined, title: go ? t("눌러서 자세한 내용으로 이동{0}", n?.reason ? t("\n사유: {0}", n.reason) : "") : undefined, onclick: go ? () => jumpTo(b) : undefined },
          h("span", { class: `sr-ic ${BL[b.state].cls}${st ? ` noted ${st.cls}` : ""}` }, st ? st.icon : BL[b.state].icon),
          h("span", {}, tr(b.label), b.note ? h("span", { class: "muted" }, ` — ${tr(b.note)}`) : null, st ? h("span", { class: `sr-tag ${st.cls}` }, st.label) : null),
          go ? h("span", { class: "sr-go" }, "›") : null);
      })),
      h("div", { class: "muted sr-base-foot" }, t("이것만으로 완벽해지지는 않지만, 모두 ✓ 이면 흔한 공격 대부분은 막을 수 있는 기본 상태입니다. ? 는 문제가 없다는 뜻이 아니라 읽지 못했다는 뜻입니다.")));
  }

  /** Scroll to the check (or account row) behind a checklist item and make it blink once. */
  function jumpTo(b: SecurityBaseline) {
    const needles = b.find.split("|").filter(Boolean);
    let target: HTMLElement | null = null;
    if (b.section === "accounts-table") {
      target = mainEl.querySelector<HTMLElement>(".sr-acct tr.flag") ?? mainEl.querySelector<HTMLElement>(".sr-accts");
    } else {
      const card = mainEl.querySelector<HTMLElement>(`.sr-card[data-sec="${b.section}"]`);
      const rows = card ? [...card.querySelectorAll<HTMLElement>(".sr-row")] : [];
      const hit = (pick: (r: HTMLElement) => boolean) => { for (const n of needles) { const r = rows.find((x) => pick(x) && (x.dataset.title ?? "").includes(n)); if (r) return r; } return null; };
      target = hit((r) => !r.classList.contains("good")) ?? hit(() => true) ?? card;
    }
    if (!target) return;
    target.scrollIntoView({ behavior: "smooth", block: "center" });
    target.classList.remove("sr-flash");
    void target.offsetWidth;
    target.classList.add("sr-flash");
    setTimeout(() => target!.classList.remove("sr-flash"), 1800);
  }

  function accountsCard(accts: ServerAccount[], r: SecurityReport, id: string, ro: boolean) {
    const head = h("tr", {}, ...[t("계정"), t("권한"), t("비밀번호"), t("SSH 키"), t("마지막 로그인")].map((c) => h("th", {}, c)));
    const colspan = head.children.length;
    const rows = accts.flatMap((a) => {
      const tr0 = acctRow(a);
      const more = h("tr", { class: "acp-row" }, h("td", { colspan: String(colspan) }));
      const toggle = () => {
        const open = !more.isConnected;
        if (open) {
          tr0.after(more);
          const box = more.firstElementChild!;
          box.replaceChildren(...[accountNotes(a), r.privileged && !ro ? accountPanel(id, a.name, () => { openAcct = a.name; void run(id); }) : null].filter((x): x is HTMLElement => !!x));
          openAcct = a.name;
        } else { more.remove(); openAcct = null; }
        tr0.classList.toggle("open", open);
      };
      tr0.classList.add("clickable");
      tr0.title = r.privileged && !ro ? t("눌러서 비고와 이 계정의 기록을 보고, 잠그거나 삭제합니다") : t("눌러서 비고 보기");
      tr0.addEventListener("click", (ev) => { if (!(ev.target as HTMLElement).closest("button,a,input")) toggle(); });
      if (openAcct === a.name) queueMicrotask(toggle);
      return [tr0];
    });
    function acctRow(a: ServerAccount) { return h("tr", { class: a.flags.length ? "flag" : "" },
      h("td", {}, h("b", {}, a.name), a.logged_in ? h("span", { class: "pill ok sr-on" }, t("접속 중")) : null,
        h("div", { class: "muted" }, `UID ${a.uid} · ${a.can_login ? a.shell.split("/").pop() : t("로그인 셸 없음")}`), accountMark(a)),
      h("td", {}, roleTags(a.roles) ?? h("span", { class: "muted" }, t("일반"))),
      h("td", { class: a.password === "empty" ? "bad" : a.password === "unknown" ? "muted" : "" }, PW[a.password], a.pw_changed ? h("div", { class: "muted" }, t("변경 {0}", day(a.pw_changed))) : null),
      h("td", {}, a.keys === null ? h("span", { class: "muted" }, t("확인 못 함 (읽기 권한 없음)")) : a.keys.length === 0 ? h("span", { class: "muted" }, t("없음")) :
        h("div", { class: "sr-keys" }, ...a.keys.map((k) => { const m = essKey(k, ov.keys); return h("div", { title: `${k.fingerprint}\n${m.tip}` }, h("span", { class: "mono" }, keyLine(k)), " ", h("span", { class: `sr-tag ${m.cls}` }, m.text)); }))),
      h("td", { class: a.last_login || a.last_checked ? "" : "muted" }, lastText(a))); }
    const flagged = accts.filter((a) => a.flags.length).length;
    return h("div", { class: "sr-card sr-accts" },
      h("div", { class: "sr-card-h" }, h("span", { class: `sr-dot ${flagged ? "warn" : "good"}` }, flagged ? "⚠" : "✓"), h("b", {}, t("👤 계정 현황")), h("span", { class: "muted" }, t(" {0}개 · root, 일반 계정, 로그인 셸이 있는 계정", accts.length))),
      h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct" }, h("thead", {}, head), h("tbody", {}, ...rows))),
      h("div", { class: "muted sr-base-foot" }, r.privileged && !ro ? t("계정을 누르면 비고와 기록(로그인·프로세스·예약 작업·sudo·파일 등)이 펼쳐지고, 직접 판단해 잠그거나 삭제할 수 있습니다. ") : t("계정을 누르면 비고가 펼쳐집니다. "), t("모르는 계정이 있다면 직접 만든 것인지 꼭 확인하세요. 마지막 로그인은 터미널 접속만 기록됩니다(ESS 의 점검·파일 작업은 남지 않음). 키에 마우스를 올리면 지문(SHA256)이 보입니다.")));
  }
}

const TERMS: [string, string][] = [
  ["sudo / NOPASSWD", t("sudo 는 일반 계정이 관리자(root) 권한으로 명령을 실행하는 방법입니다. NOPASSWD 가 붙으면 비밀번호를 묻지 않아서, 그 계정이 털리면 곧바로 root 까지 넘어갑니다.")],
  [t("셸 탈출"), t("vi·less·mc·find 처럼 안에서 다른 명령을 실행할 수 있는 프로그램을 sudo 로 허용하면, 그 안에서 root 셸을 열 수 있어 사실상 모든 명령을 허용한 것과 같습니다.")],
  ["UID 0", t("리눅스는 이름이 아니라 번호(UID)로 사람을 구분합니다. UID 0 은 root 이고, 이름이 달라도 UID 가 0 이면 root 와 똑같은 권한입니다.")],
  ["authorized_keys", t("계정 홈의 ~/.ssh/authorized_keys 에 적힌 공개키를 가진 사람은 그 계정으로 들어올 수 있습니다. 모르는 키가 있으면 뒷문일 수 있습니다.")],
  [t("바인드 주소"), t("프로그램이 연결을 받는 주소입니다. 0.0.0.0·[::]·* 는 모든 네트워크에서, 127.0.0.1·[::1] 은 이 서버 안에서만 받습니다.")],
  [t("방화벽 기본 차단"), t("규칙에 없는 연결은 모두 막는 설정입니다. 필요한 포트만 허용 규칙으로 엽니다.")],
  ["IPv6", t("새 인터넷 주소 방식입니다. ufw 의 IPV6=no 면 IPv6 로 오는 연결은 방화벽 규칙을 거치지 않습니다.")],
  ["fail2ban / faillock", t("fail2ban 은 로그인 실패가 반복되는 IP 를 방화벽으로 막고, faillock 은 실패가 반복된 계정을 잠급니다. 키로만 로그인하면 둘 다 덜 중요합니다.")],
  ["PAM", t("리눅스의 로그인 인증 모듈입니다. 비밀번호 규칙(pwquality)·계정 잠금(faillock)이 여기서 동작합니다.")],
  ["unattended-upgrades", t("보안 업데이트를 매일 자동으로 설치하는 데비안·우분투의 기본 도구입니다.")],
];

function glossary() {
  return h("details", { class: "sr-card sr-terms" }, h("summary", { class: "sr-card-h" }, h("b", {}, t("📖 용어 풀이")), h("span", { class: "muted" }, t(" 리포트에 나오는 말을 쉽게 설명합니다"))),
    h("dl", {}, ...TERMS.flatMap(([t, d]) => [h("dt", {}, t), h("dd", { class: "muted" }, d)])));
}
