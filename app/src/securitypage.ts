// "보안 리포트" page: pick a server and get the basics of its security in one place — SSH settings,
// firewall, accounts and permissions, login protection (faillock, fail2ban, failed logins), updates,
// open ports and a few system settings — as plain-language checks with a rough score.
// Checking is strictly read-only. A fix is only suggested (with a shortcut to the page that can do it);
// for SSH settings the page also shows what would change (before → after) and applies it with the same
// safe procedure as the SSH settings dialog — only after the user agrees — and then checks again.

import { api, errText, type AccountKey, type Grade, type KeyInfo, type Overview, type ReportNote, type SecurityBaseline, type SecurityChange, type SecurityCheck, type SecurityEvidence, type SecurityReport, type ServerAccount } from "./api";
import { adminProblem } from "./sshd";
import { EDIT, ROWS, SAFE, SAYS } from "./sshvalues";
import { attachToAi } from "./aichat";
import { clear, copyText, h, modal, toast, type ModalAction } from "./util";
import { paintServerList } from "./serverlist";
import { accountPanel } from "./accountpanel";

import { t, tr } from "./i18n";
type Target = "firewall" | "tools";

const GRADE: Record<Grade, { icon: string; label: string }> = {
  bad: { icon: "✕", label: t("문제") },
  warn: { icon: "⚠", label: t("주의") },
  unknown: { icon: "?", label: t("확인 못 함") },
  info: { icon: "ℹ", label: t("참고") },
  good: { icon: "✓", label: t("양호") },
};
const ORDER: Grade[] = ["bad", "warn", "unknown", "info", "good"];

// ---- the user's verdicts on findings (조치 완료 · 오탐 · 위험 감수), kept in the vault ----

type NoteMap = Map<string, ReportNote>;
const nkey = (section: string, title: string) => `${section}\u0000${title}`;
const NOTE: Record<string, { label: string; icon: string; cls: string }> = {
  fixed: { label: t("조치 완료"), icon: "✔", cls: "fixed" },
  false_positive: { label: t("오탐"), icon: "✓", cls: "fp" },
  accepted: { label: t("위험 감수"), icon: "!", cls: "acc" },
};
/** A note that takes the finding out of the count (a false alarm, or a risk the user accepts). */
const waives = (n: ReportNote | undefined): n is ReportNote => !!n && (n.status === "false_positive" || n.status === "accepted");
const problem = (g: Grade) => g === "bad" || g === "warn" || g === "unknown";
const noteCache = new Map<string, NoteMap>();

/** The score with waived findings taken out. */
function adjusted(r: SecurityReport, notes: NoteMap): { score: number; waived: number } {
  let score = r.score;
  let waived = 0;
  for (const s of r.sections) for (const c of s.checks) {
    if (problem(c.grade) && waives(notes.get(nkey(s.id, c.title)))) {
      waived++;
      score += c.grade === "bad" ? 12 : c.grade === "warn" ? 4 : 0;
    }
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
let onlyProblems = false;
const cache = new Map<string, { at: number; report: SecurityReport }>();

const ago = (at: number) => {
  const s = Math.max(0, Math.round((Date.now() - at) / 1000));
  return s < 60 ? t("방금") : s < 3600 ? t("{0}분 전", Math.floor(s / 60)) : t("{0}시간 전", Math.floor(s / 3600));
};

const scoreLabel = (n: number) => (n >= 90 ? t("양호") : n >= 70 ? t("보통") : n >= 40 ? t("주의") : t("위험"));
const scoreClass = (n: number) => (n >= 90 ? "good" : n >= 70 ? "info" : n >= 40 ? "warn" : "bad");

const BL: Record<string, { icon: string; cls: string }> = { ok: { icon: "✓", cls: "good" }, bad: { icon: "✕", cls: "bad" }, unknown: { icon: "?", cls: "unknown" }, na: { icon: "–", cls: "info" } };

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
  const lines = [t("보안 리포트 — {0}{1}", name, r.os ? ` (${r.os})` : ""), t("점검 시각: {0}", new Date(at).toLocaleString()), t("점수 {0}/100 ({1}) — 문제 {2} · 주의 {3} · 확인 못 함 {4} · 참고 {5} · 양호 {6}", r.score, scoreLabel(r.score), r.bad, r.warn, r.unknown, r.info, r.good), ""];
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

export function renderSecurity(container: HTMLElement, ov: Overview, go: (page: Target, serverId: string) => void) {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("🔍 보안 리포트")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요. 서버를 고르면 방화벽·SSH·계정·로그인 보호·업데이트·열린 포트를 한 번에 점검합니다."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main sr-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("🔍 보안 리포트")), listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    paintServerList(listEl, servers, chosen, (s) => { chosen = s.id; openAcct = null; paintList(); void open(s.id); }, paintList, (s) => {
      const c = cache.get(s.id);
      if (!c) return null;
      const sc = adjusted(c.report, noteCache.get(s.id) ?? new Map()).score;
      return h("span", { class: `pill sr-mini ${scoreClass(sc)}`, title: t("{0} 점검", ago(c.at)) }, String(sc));
    });
  };
  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void open(chosen);
  else mainEl.append(h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르면 바로 점검합니다. (읽기만 하며 서버를 바꾸지 않습니다)")));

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

  async function open(id: string) {
    await loadNotes(id);
    const c = cache.get(id);
    if (c) paintReport(id, c.report, c.at);
    else await run(id, "");
  }

  async function run(id: string, typedSudo: string) {
    clear(mainEl);
    mainEl.append(h("div", { class: "muted lg-pad" }, t("서버에 연결해 점검하는 중… (10~30초 걸릴 수 있습니다)")));
    let report: SecurityReport;
    try {
      report = await api.securityReport(id, typedSudo || null);
    } catch (e) {
      if (chosen !== id) return;
      mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))),
        h("button", { class: "btn small", type: "button", onclick: () => void run(id, typedSudo) }, t("다시 시도")));
      return;
    }
    const at = Date.now();
    cache.set(id, { at, report });
    await loadNotes(id);
    if (chosen !== id) return;
    paintList();
    paintReport(id, report, at);
  }

  function paintReport(id: string, r: SecurityReport, at: number) {
    const server = servers.find((s) => s.id === id)!;
    const notes: NoteMap = noteCache.get(id) ?? new Map();
    // marks are stored in whole seconds: only a mark at least a second older than the check counts as made before it
    const before = (n: ReportNote) => n.at * 1000 + 1000 <= at;
    const present = (n: ReportNote) => r.sections.some((s) => s.id === n.section && s.checks.some((c) => c.title === n.title));
    // A full check taken after a finding was marked tells whether it is really gone; marks on
    // findings that no longer appear are dropped. (Only a full check: without administrator
    // rights many findings are simply not read.)
    const gone = r.privileged ? [...notes.values()].filter((n) => before(n) && !present(n)) : [];
    const confirmed = gone.filter((n) => n.status === "fixed");
    for (const n of gone) {
      notes.delete(nkey(n.section, n.title));
      void api.setReportNote(id, n.section, n.title, "", "").catch(() => undefined);
    }
    clear(mainEl);
    const body = h("div", { class: "sr-body" });
    const rerun = h("button", { class: "btn small primary", type: "button", onclick: () => void run(id, "") }, t("다시 점검"));
    const copy = h("button", { class: "btn small", type: "button", onclick: () => void copyText(reportText(server.name, r, at, ov.keys, notes), t("리포트를 복사했습니다")) }, t("리포트 복사"));
    const ask = h("button", { class: "btn small", type: "button", title: t("이 리포트를 Claude Code 창에 붙입니다"), onclick: () => attachToAi(t("보안 리포트 ({0})", server.name), reportText(server.name, r, at, ov.keys, notes)) }, t("Claude Code 에게 묻기"));
    const only = h("input", { type: "checkbox", checked: onlyProblems, onchange: () => { onlyProblems = only.checked; paintBody(); } }) as HTMLInputElement;
    const adj = adjusted(r, notes);
    const noteOf = (sec: string, c: SecurityCheck) => notes.get(nkey(sec, c.title));
    const rank = (sec: string, c: SecurityCheck) => (waives(noteOf(sec, c)) ? ORDER.indexOf("info") : ORDER.indexOf(c.grade));

    mainEl.append(
      h("div", { class: "fw-head" },
        h("div", { class: "fw-title" }, t("{0} 의 보안 리포트", server.name), r.os ? h("span", { class: "muted" }, ` · ${r.os}`) : null),
        h("span", { class: "spacer" }), h("span", { class: "muted", style: "font-size:12px" }, t("{0} 점검", ago(at))), ask, copy, rerun),
      h("div", { class: "sr-score" },
        h("div", { class: `sr-num ${scoreClass(adj.score)}` }, h("b", {}, String(adj.score)), h("span", {}, `/100 ${scoreLabel(adj.score)}`)),
        h("div", { class: "sr-counts" },
          ...(["bad", "warn", "unknown", "info", "good"] as Grade[]).map((g) => h("span", { class: `pill ${g === "bad" ? "bad" : g === "warn" ? "warn" : g === "good" ? "ok" : ""}` }, `${GRADE[g].label} ${r[g]}`)),
          adj.waived ? h("span", { class: "pill sr-waived-pill" }, t("오탐·감수 {0}", adj.waived)) : null,
          h("label", { class: "sr-only muted" }, only, t(" 문제·주의·확인 못 한 것만 보기"))),
        h("div", { class: "muted", style: "font-size:12px" }, t("점수는 문제 −12, 주의 −4 로 계산한 참고용 값입니다. 서버의 용도에 따라 '주의'가 괜찮은 경우도 있으니 항목별 설명을 읽어 보세요. 주의·문제 항목의 표시(⚠ ✕ ?)를 누르면 조치 완료·오탐·위험 감수로 표시하고 사유를 남길 수 있습니다."),
          adj.waived ? h("span", { class: "sr-waived-note" }, t(" 오탐·위험 감수로 표시한 {0}개는 점수에서 뺐습니다 (원래 {1}점).", adj.waived, r.score)) : null)));
    if (confirmed.length) mainEl.append(h("div", { class: "callout ok sr-confirmed" }, t("✔ 조치 완료로 표시했던 {0}개가 이번 점검에서 더 이상 나오지 않습니다: {1}", confirmed.length, confirmed.map((n) => tr(n.title)).join(" · "))));

    // Without administrator rights half of the facts are hidden: offer the password right here.
    if (!r.privileged) {
      const problem = adminProblem(r.admin);
      const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이번 점검에만 사용)") }) as HTMLInputElement;
      const go2 = () => { if (pw.value) void run(id, pw.value); };
      pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go2(); });
      mainEl.append(h("div", { class: "callout warn" }, t("관리자 권한 없이 읽을 수 있는 것만 점검했습니다.{0}", problem && r.admin !== "need_password" ? " " + problem : "")),
        h("div", { class: "callout lg-sudo" }, pw, h("button", { class: "btn small primary", type: "button", onclick: go2 }, t("전체 점검")),
          h("span", { class: "muted" }, t(" 서버 편집에서 sudo 비밀번호를 저장해 두면 다음부터 자동으로 전체 점검합니다."))));
    }
    for (const n of r.notes) if (r.privileged || !n.includes("관리자 권한")) mainEl.append(h("div", { class: "callout warn" }, tr(n)));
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
        body.append(card);
        if (s.id === "accounts" && (r.accounts ?? []).length) body.append(accountsCard(r.accounts, r, id));
      }
      body.append(glossary());
    }
    const row = (c: SecurityCheck, sec: string) => {
      const n = noteOf(sec, c);
      const st = n ? NOTE[n.status] : undefined;
      const markable = problem(c.grade) || !!n;
      const icon = markable
        ? h("button", { class: `sr-ic ${c.grade} mark${st ? ` noted ${st.cls}` : ""}`, type: "button", title: st ? t("{0}로 표시함 — 눌러서 바꾸거나 지우기", st.label) : t("{0} — 눌러서 조치 완료·오탐·위험 감수로 표시", GRADE[c.grade].label), onclick: () => void mark(c, sec) }, st ? st.icon : GRADE[c.grade].icon)
        : h("span", { class: `sr-ic ${c.grade}`, title: GRADE[c.grade].label }, GRADE[c.grade].icon);
      const stale = n?.status === "fixed" && before(n);
      const noteEl = n && st ? h("div", { class: `sr-note ${st.cls}${stale ? " stale" : ""}` },
        h("b", {}, st.label), n.status === "fixed" ? (stale ? t(" — 그런데 이번 점검에서도 그대로 나옵니다") : t(" — 다시 점검하면 정말 고쳐졌는지 확인합니다")) : "",
        h("span", { class: "muted" }, ` · ${new Date(n.at * 1000).toLocaleDateString()}`), n.reason ? h("div", {}, t("사유: {0}", n.reason)) : null) : null;
      return h("div", { class: `sr-row ${c.grade}${waives(n) ? " waived" : ""}`, "data-title": c.title }, icon,
      h("div", { class: "sr-txt" },
        h("div", { class: "sr-t" }, tr(c.title)),
        noteEl,
        c.detail ? h("div", { class: "sr-d muted" }, tr(c.detail)) : null,
        c.fix ? h("div", { class: "sr-fix" }, h("span", {}, `→ ${tr(c.fix)} `), c.page ? h("button", { class: "btn small", type: "button", onclick: () => go(c.page!, id) }, c.page === "firewall" ? t("방화벽 열기") : t("도구 열기")) : null) : null,
        c.change?.length && r.privileged ? changeBox(c.change, id) : null,
        c.evidence ? evidenceBox(c.evidence) : null));
    };

    /** "근거": the command that shows the same thing and what the server printed (copyable). */
    function evidenceBox(e: SecurityEvidence): HTMLElement {
      const box = h("div", { class: "sr-ev" });
      const btn = h("button", { class: "btn small ghost sr-ev-btn", type: "button", "aria-expanded": "false" }, t("근거 보기"));
      let panel: HTMLElement | null = null;
      btn.addEventListener("click", () => {
        if (panel) { panel.remove(); panel = null; btn.textContent = t("근거 보기"); btn.setAttribute("aria-expanded", "false"); return; }
        const copy = h("button", { class: "btn small ghost", type: "button", title: t("명령 복사") }, t("복사"));
        copy.addEventListener("click", () => { void copyText(e.command); toast(t("명령을 복사했습니다")); });
        panel = h("div", { class: "sr-ev-box" },
          h("div", { class: "muted sr-ev-h" }, t("이 명령으로 같은 내용을 볼 수 있습니다")),
          h("div", { class: "sr-ev-cmd" }, h("code", { class: "mono" }, e.command), copy),
          h("div", { class: "muted sr-ev-h" }, t("서버가 돌려준 내용")),
          e.lines.length ? h("pre", { class: "mono sr-ev-out" }, e.lines.join("\n")) : h("div", { class: "muted sr-ev-none" }, t("(출력 없음)")),
          e.note ? h("div", { class: "muted sr-ev-note" }, tr(e.note)) : null);
        box.append(panel);
        btn.textContent = t("근거 접기");
        btn.setAttribute("aria-expanded", "true");
      });
      box.prepend(btn);
      return box;
    }

    /** "설정 바꾸기…": shows each setting before → after; nothing is touched until the user agrees. */
    function changeBox(change: SecurityChange[], id: string): HTMLElement {
      const box = h("div", { class: "sr-change" });
      const label = (name: string) => { const k = Object.keys(EDIT).find((x) => EDIT[x].name === name); return ROWS.find(([x]) => x === k)?.[1] ?? name; };
      const say = (name: string, v: string | null) => { const k = Object.keys(EDIT).find((x) => EDIT[x].name === name); return v === null ? t("(알 수 없음)") : k ? SAYS(EDIT[k], v) : v; };
      const open = h("button", { class: "btn small", type: "button" }, t("설정 바꾸기…"));
      const settings = change.map((c) => [c.name, c.to] as [string, string]);
      const previous = change.flatMap((c) => (c.from === null ? [] : [[c.name, c.from] as [string, string]]));
      open.addEventListener("click", () => {
        const ok = h("button", { class: "btn small primary", type: "button" }, t("이대로 바꾸기"));
        const no = h("button", { class: "btn small ghost", type: "button" }, t("취소"));
        no.addEventListener("click", () => box.replaceChildren(open));
        ok.addEventListener("click", async () => {
          box.replaceChildren(h("div", { class: "muted" }, t("적용하고 새로 접속해 확인하는 중… (최대 1~2분)")));
          try {
            const res = await api.sshdSet(id, settings, previous.length === settings.length ? previous : null, null, false);
            if (res.outcome === "applied") { toast(t("바꿨습니다. 다시 점검합니다")); await run(id, ""); return; }
            box.replaceChildren(h("div", { class: `callout ${res.outcome === "not_applied" ? "warn" : "bad"}` }, h("b", {}, res.outcome === "not_applied" ? t("바꾸지 않았습니다") : res.outcome === "rolled_back" ? t("원래대로 되돌렸습니다") : t("확정하지 못했습니다")), h("div", {}, res.detail)), open);
          } catch (e) {
            // tried with the sudo password kept for this server; say why it did not work
            const msg = errText(e);
            const noPassword = /sudo/.test(msg) && /비밀번호가 필요|needs a password|password for sudo/.test(msg);
            box.replaceChildren(h("div", { class: "callout bad" }, noPassword ? t("바꾸지 못했습니다. 사유: sudo 권한이 없습니다 (sudo 에 비밀번호가 필요한데 저장된 것이 없습니다. 서버 편집에서 sudo 비밀번호를 저장해 두세요)") : t("바꾸지 못했습니다. 사유: {0}", msg)), open);
          }
        });
        box.replaceChildren(h("div", { class: "sr-change-box" },
          h("div", {}, h("b", {}, t("바꿀 내용"))),
          ...change.map((c) => h("div", {}, `· ${label(c.name)}: ${say(c.name, c.from)} → ${say(c.name, c.to)}`, h("span", { class: "muted mono", style: "margin-left:6px" }, `${c.name} ${c.to}`))),
          h("div", { class: "muted", style: "font-size:11px;margin:4px 0" }, SAFE),
          h("div", { class: "ssh-confirm-btns" }, ok, no)));
      });
      box.append(open);
      return box;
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

  function accountsCard(accts: ServerAccount[], r: SecurityReport, id: string) {
    const head = h("tr", {}, ...[t("계정"), t("권한"), t("비밀번호"), t("SSH 키"), t("마지막 로그인"), t("비고")].map((c) => h("th", {}, c)));
    const colspan = head.children.length;
    const rows = accts.flatMap((a) => {
      const tr0 = acctRow(a);
      const more = h("tr", { class: "acp-row" }, h("td", { colspan: String(colspan) }));
      const toggle = () => {
        const open = !more.isConnected;
        if (open) {
          tr0.after(more);
          more.firstElementChild!.replaceChildren(accountPanel(id, a.name, () => { openAcct = a.name; void run(id, ""); }));
          openAcct = a.name;
        } else { more.remove(); openAcct = null; }
        tr0.classList.toggle("open", open);
      };
      if (r.privileged) {
        tr0.classList.add("clickable");
        tr0.title = t("눌러서 이 계정의 흔적을 보고, 잠그거나 삭제합니다");
        tr0.addEventListener("click", (ev) => { if (!(ev.target as HTMLElement).closest("button,a,input")) toggle(); });
        if (openAcct === a.name) queueMicrotask(toggle);
      }
      return [tr0];
    });
    function acctRow(a: ServerAccount) { return h("tr", { class: a.flags.length ? "flag" : "" },
      h("td", {}, h("b", {}, a.name), a.logged_in ? h("span", { class: "pill ok sr-on" }, t("접속 중")) : null,
        h("div", { class: "muted" }, `UID ${a.uid} · ${a.can_login ? a.shell.split("/").pop() : t("로그인 셸 없음")}`)),
      h("td", {}, a.roles.length ? h("div", { class: "sr-roles" }, ...a.roles.map((x) => h("div", { class: /비밀번호 없이 모든|UID 0|root 와 거의/.test(x) ? "warn" : "" }, tr(x)))) : h("span", { class: "muted" }, t("일반"))),
      h("td", { class: a.password === "empty" ? "bad" : a.password === "unknown" ? "muted" : "" }, PW[a.password], a.pw_changed ? h("div", { class: "muted" }, t("변경 {0}", day(a.pw_changed))) : null),
      h("td", {}, a.keys === null ? h("span", { class: "muted" }, t("확인 못 함 (읽기 권한 없음)")) : a.keys.length === 0 ? h("span", { class: "muted" }, t("없음")) :
        h("div", { class: "sr-keys" }, ...a.keys.map((k) => { const m = essKey(k, ov.keys); return h("div", { title: `${k.fingerprint}\n${m.tip}` }, h("span", { class: "mono" }, keyLine(k)), " ", h("span", { class: `sr-tag ${m.cls}` }, m.text)); }))),
      h("td", { class: a.last_login || a.last_checked ? "" : "muted" }, lastText(a)),
      h("td", {}, ...a.flags.map((x) => h("div", { class: "bad" }, `⚠ ${tr(x)}`)), ...a.notes.map((x) => h("div", { class: "muted" }, tr(x))),
        a.home_created ? h("div", { class: "muted" }, t("홈 폴더 생성 {0}", day(a.home_created))) : null,
        a.expires ? h("div", { class: "muted" }, t("계정 종료일 {0}", day(a.expires))) : null)); }
    const flagged = accts.filter((a) => a.flags.length).length;
    return h("div", { class: "sr-card sr-accts" },
      h("div", { class: "sr-card-h" }, h("span", { class: `sr-dot ${flagged ? "warn" : "good"}` }, flagged ? "⚠" : "✓"), h("b", {}, t("👤 계정 현황")), h("span", { class: "muted" }, t(" {0}개 · root, 일반 계정, 로그인 셸이 있는 계정", accts.length))),
      h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct" }, h("thead", {}, head), h("tbody", {}, ...rows))),
      h("div", { class: "muted sr-base-foot" }, r.privileged ? t("계정을 누르면 흔적(로그인·프로세스·예약 작업·sudo·파일 등)이 펼쳐지고, 직접 판단해 잠그거나 삭제할 수 있습니다. ") : "", t("모르는 계정이 있다면 직접 만든 것인지 꼭 확인하세요. 마지막 로그인은 터미널 접속만 기록됩니다(ESS 의 점검·파일 작업은 남지 않음). 키에 마우스를 올리면 지문(SHA256)이 보입니다.")));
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
