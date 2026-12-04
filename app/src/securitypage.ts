// "보안 리포트" page: pick a server and get the basics of its security in one place — SSH settings,
// firewall, accounts and permissions, login protection (faillock, fail2ban, failed logins), updates,
// open ports and a few system settings — as plain-language checks with a rough score.
// Strictly read-only; the fixes are only suggested (with a shortcut to the page that can do them).

import { api, errText, type Grade, type Overview, type SecurityCheck, type SecurityReport } from "./api";
import { adminProblem } from "./sshd";
import { attachToAi } from "./aichat";
import { clear, copyText, h } from "./util";

type Target = "firewall" | "tools";

const GRADE: Record<Grade, { icon: string; label: string }> = {
  bad: { icon: "✕", label: "문제" },
  warn: { icon: "⚠", label: "주의" },
  unknown: { icon: "?", label: "확인 못 함" },
  info: { icon: "ℹ", label: "참고" },
  good: { icon: "✓", label: "양호" },
};
const ORDER: Grade[] = ["bad", "warn", "unknown", "info", "good"];

let chosen: string | null = null;
let onlyProblems = false;
const cache = new Map<string, { at: number; report: SecurityReport }>();

const ago = (at: number) => {
  const s = Math.max(0, Math.round((Date.now() - at) / 1000));
  return s < 60 ? "방금" : s < 3600 ? `${Math.floor(s / 60)}분 전` : `${Math.floor(s / 3600)}시간 전`;
};

const scoreLabel = (n: number) => (n >= 90 ? "양호" : n >= 70 ? "보통" : n >= 40 ? "주의" : "위험");
const scoreClass = (n: number) => (n >= 90 ? "good" : n >= 70 ? "info" : n >= 40 ? "warn" : "bad");

/** The report as plain text (to paste into a note or a chat). */
export function reportText(name: string, r: SecurityReport, at: number): string {
  const lines = [`보안 리포트 — ${name}${r.os ? ` (${r.os})` : ""}`, `점검 시각: ${new Date(at).toLocaleString()}`, `점수 ${r.score}/100 (${scoreLabel(r.score)}) — 문제 ${r.bad} · 주의 ${r.warn} · 확인 못 함 ${r.unknown} · 참고 ${r.info} · 양호 ${r.good}`, ""];
  for (const s of r.sections) {
    lines.push(`[${s.title}]`);
    for (const c of [...s.checks].sort((a, b) => ORDER.indexOf(a.grade) - ORDER.indexOf(b.grade))) {
      lines.push(`  ${GRADE[c.grade].icon} ${c.title}`);
      if (c.detail) lines.push(...c.detail.split("\n").map((l) => `      ${l}`));
      if (c.fix) lines.push(`      → ${c.fix}`);
    }
    lines.push("");
  }
  return lines.join("\n").trimEnd();
}

export function renderSecurity(container: HTMLElement, ov: Overview, go: (page: Target, serverId: string) => void) {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, "🔍 보안 리포트"), h("div", { class: "sub" }, "서버를 먼저 추가하세요. 서버를 고르면 방화벽·SSH·계정·로그인 보호·업데이트·열린 포트를 한 번에 점검합니다.")));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main sr-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, "🔍 보안 리포트"), listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    for (const s of servers) {
      const c = cache.get(s.id);
      listEl.append(h("button", { class: `lg-server ${chosen === s.id ? "on" : ""}`, type: "button", onclick: () => { chosen = s.id; paintList(); void open(s.id); } },
        h("div", { class: "name" }, `${s.jump_only ? "🚪 " : ""}${s.name}`, c ? h("span", { class: `pill sr-mini ${scoreClass(c.report.score)}`, title: `${ago(c.at)} 점검` }, String(c.report.score)) : null),
        h("div", { class: "addr mono muted" }, `${s.user}@${s.host}`)));
    }
  };
  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void open(chosen);
  else mainEl.append(h("div", { class: "muted lg-pad" }, "왼쪽에서 서버를 고르면 바로 점검합니다. (읽기만 하며 서버를 바꾸지 않습니다)"));

  /** Show the cached report if there is one, else run the check. */
  async function open(id: string) {
    const c = cache.get(id);
    if (c) paintReport(id, c.report, c.at);
    else await run(id, "");
  }

  async function run(id: string, typedSudo: string) {
    clear(mainEl);
    mainEl.append(h("div", { class: "muted lg-pad" }, "서버에 연결해 점검하는 중… (10~30초 걸릴 수 있습니다)"));
    let report: SecurityReport;
    try {
      report = await api.securityReport(id, typedSudo || null);
    } catch (e) {
      if (chosen !== id) return;
      mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, `서버에 연결하지 못했습니다: ${errText(e)}`),
        h("button", { class: "btn small", type: "button", onclick: () => void run(id, typedSudo) }, "다시 시도"));
      return;
    }
    const at = Date.now();
    cache.set(id, { at, report });
    if (chosen !== id) return;
    paintList();
    paintReport(id, report, at);
  }

  function paintReport(id: string, r: SecurityReport, at: number) {
    const server = servers.find((s) => s.id === id)!;
    clear(mainEl);
    const body = h("div", { class: "sr-body" });
    const rerun = h("button", { class: "btn small primary", type: "button", onclick: () => void run(id, "") }, "다시 점검");
    const copy = h("button", { class: "btn small", type: "button", onclick: () => void copyText(reportText(server.name, r, at), "리포트를 복사했습니다") }, "리포트 복사");
    const ask = h("button", { class: "btn small", type: "button", title: "이 리포트를 AI 질문에 붙입니다", onclick: () => attachToAi(`보안 리포트 (${server.name})`, reportText(server.name, r, at)) }, "🤖 AI에게 물어보기");
    const only = h("input", { type: "checkbox", checked: onlyProblems, onchange: () => { onlyProblems = only.checked; paintBody(); } }) as HTMLInputElement;

    mainEl.append(
      h("div", { class: "fw-head" },
        h("div", { class: "fw-title" }, `${server.name} 의 보안 리포트`, r.os ? h("span", { class: "muted" }, ` · ${r.os}`) : null),
        h("span", { class: "spacer" }), h("span", { class: "muted", style: "font-size:12px" }, `${ago(at)} 점검`), ask, copy, rerun),
      h("div", { class: "sr-score" },
        h("div", { class: `sr-num ${scoreClass(r.score)}` }, h("b", {}, String(r.score)), h("span", {}, `/100 ${scoreLabel(r.score)}`)),
        h("div", { class: "sr-counts" },
          ...(["bad", "warn", "unknown", "info", "good"] as Grade[]).map((g) => h("span", { class: `pill ${g === "bad" ? "bad" : g === "warn" ? "warn" : g === "good" ? "ok" : ""}` }, `${GRADE[g].label} ${r[g]}`)),
          h("label", { class: "sr-only muted" }, only, " 문제·주의·확인 못 한 것만 보기")),
        h("div", { class: "muted", style: "font-size:12px" }, "점수는 문제 −12, 주의 −4 로 계산한 참고용 값입니다. 서버의 용도에 따라 '주의'가 괜찮은 경우도 있으니 항목별 설명을 읽어 보세요.")));

    // Without administrator rights half of the facts are hidden: offer the password right here.
    if (!r.privileged) {
      const problem = adminProblem(r.admin);
      const pw = h("input", { type: "password", autocomplete: "off", placeholder: "sudo 비밀번호 (이번 점검에만 사용)" }) as HTMLInputElement;
      const go2 = () => { if (pw.value) void run(id, pw.value); };
      pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go2(); });
      mainEl.append(h("div", { class: "callout warn" }, `관리자 권한 없이 읽을 수 있는 것만 점검했습니다.${problem && r.admin !== "need_password" ? " " + problem : ""}`),
        h("div", { class: "callout lg-sudo" }, pw, h("button", { class: "btn small primary", type: "button", onclick: go2 }, "전체 점검"),
          h("span", { class: "muted" }, " 서버 편집에서 sudo 비밀번호를 저장해 두면 다음부터 자동으로 전체 점검합니다.")));
    }
    for (const n of r.notes) if (r.privileged || !n.includes("관리자 권한")) mainEl.append(h("div", { class: "callout warn" }, n));
    mainEl.append(body);

    function paintBody() {
      clear(body);
      for (const s of r.sections) {
        let checks = [...s.checks].sort((a, b) => ORDER.indexOf(a.grade) - ORDER.indexOf(b.grade));
        if (onlyProblems) checks = checks.filter((c) => c.grade === "bad" || c.grade === "warn" || c.grade === "unknown");
        const worst = s.checks.reduce<Grade>((w, c) => (ORDER.indexOf(c.grade) < ORDER.indexOf(w) ? c.grade : w), "good");
        const card = h("div", { class: "sr-card" },
          h("div", { class: "sr-card-h" }, h("span", { class: `sr-dot ${worst}` }, GRADE[worst].icon), h("b", {}, s.title), h("span", { class: "muted" }, ` ${s.checks.length}개 항목`)));
        if (!checks.length) card.append(h("div", { class: "muted sr-none" }, "표시할 문제가 없습니다."));
        for (const c of checks) card.append(row(c));
        body.append(card);
      }
    }
    const row = (c: SecurityCheck) => h("div", { class: `sr-row ${c.grade}` },
      h("span", { class: `sr-ic ${c.grade}`, title: GRADE[c.grade].label }, GRADE[c.grade].icon),
      h("div", { class: "sr-txt" },
        h("div", { class: "sr-t" }, c.title),
        c.detail ? h("div", { class: "sr-d muted" }, c.detail) : null,
        c.fix ? h("div", { class: "sr-fix" }, h("span", {}, `→ ${c.fix} `), c.page ? h("button", { class: "btn small", type: "button", onclick: () => go(c.page!, id) }, c.page === "firewall" ? "방화벽 열기" : "도구 열기") : null) : null));
    paintBody();
  }
}
