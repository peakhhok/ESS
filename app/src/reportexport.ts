// 증빙 내보내기: a security report as a file to hand over (HTML that prints well, or CSV for a spreadsheet).
//
// Built from the report the page already shows, in the page: nothing is sent anywhere, and the file is written where the user
// picks in a native dialog. The server's own words (details, evidence lines) are always escaped.
import { api, errText, type Grade, type ReportNote, type SecurityCheck, type SecurityReport } from "./api";
import { t, tr } from "./i18n";
import { toast } from "./util";

export interface ExportInput {
  serverId: string;
  name: string;
  host: string;
  report: SecurityReport;
  /** Unix milliseconds of the check. */
  at: number;
  version: string;
  /** How many findings the user waived (오탐 · 위험 감수). */
  waived: number;
  /** The user's verdict on a finding (조치 완료 · 오탐 · 위험 감수), if any. */
  noteOf: (section: string, title: string) => ReportNote | undefined;
  /** The score with the waived findings taken out. */
  score: number;
}

const GRADE_LABEL = (): Record<Grade, string> => ({ bad: t("문제"), warn: t("주의"), unknown: t("확인 못 함"), info: t("참고"), good: t("양호") });
const ORDER: Grade[] = ["bad", "warn", "unknown", "info", "good"];
const NOTE_LABEL = (): Record<ReportNote["status"], string> => ({ fixed: t("조치 완료"), false_positive: t("오탐"), accepted: t("위험 감수") });
const PW = (): Record<string, string> => ({ set: t("있음"), locked: t("잠김"), empty: t("비어 있음"), none: t("없음"), unknown: t("확인 못 함") });

export const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const stamp = (at: number) => {
  const d = new Date(at);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
};
const safeName = (s: string) => s.replace(/[^\p{L}\p{N}_-]+/gu, "_").slice(0, 40) || "server";
const when = (at: number) => new Date(at).toLocaleString();

/** CSV field: quoted, quotes doubled; a leading = + - @ is neutralised so a spreadsheet never runs it as a formula. */
export function csvField(v: string): string {
  let s = v.replace(/\r?\n/g, " / ");
  if (/^[=+\-@\t]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

function rows(i: ExportInput): { section: string; c: SecurityCheck; note?: ReportNote }[] {
  const out: { section: string; c: SecurityCheck; note?: ReportNote }[] = [];
  for (const s of i.report.sections) {
    const sorted = [...s.checks].sort((a, b) => ORDER.indexOf(a.grade) - ORDER.indexOf(b.grade));
    for (const c of sorted) out.push({ section: tr(s.title), c, note: i.noteOf(s.id, c.title) });
  }
  return out;
}

export function reportCsv(i: ExportInput): string {
  const G = GRADE_LABEL(), N = NOTE_LABEL();
  const head = [t("서버"), t("주소"), t("점검 시각"), t("구역"), t("등급"), t("항목"), t("상세"), t("조치 안내"), t("확인 명령"), t("담당자 판단"), t("판단 사유")];
  const lines = [head.map(csvField).join(",")];
  for (const { section, c, note } of rows(i)) {
    lines.push([i.name, i.host, when(i.at), section, G[c.grade], tr(c.title), tr(c.detail || ""), tr(c.fix || ""), c.evidence?.command ?? "", note ? N[note.status] : "", note?.reason ?? ""].map(csvField).join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

const CSS = `
:root{color-scheme:light}
*{box-sizing:border-box}
body{font:14px/1.55 "Malgun Gothic","Apple SD Gothic Neo",system-ui,sans-serif;color:#1b2430;margin:0;background:#f4f6f9}
.page{max-width:1040px;margin:0 auto;padding:28px 32px;background:#fff}
h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:26px 0 8px;border-bottom:2px solid #1b2430;padding-bottom:4px}
.meta{display:grid;grid-template-columns:120px 1fr;gap:2px 12px;margin:12px 0;font-size:13px} .meta dt{color:#5b6677} .meta dd{margin:0}
.eol{border:1px solid #c98a00;background:#fff6e0;border-radius:6px;padding:8px 12px}
.score{display:flex;gap:16px;align-items:center;margin:10px 0} .score b{font-size:34px}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid}
.g-bad{color:#b42318;border-color:#b42318;background:#fef3f2}.g-warn{color:#b54708;border-color:#b54708;background:#fffaeb}
.g-unknown{color:#5b6677;border-color:#98a2b3;background:#f2f4f7}.g-info{color:#175cd3;border-color:#175cd3;background:#eff8ff}.g-good{color:#067647;border-color:#067647;background:#ecfdf3}
table{border-collapse:collapse;width:100%;table-layout:fixed;font-size:13px} th,td{border:1px solid #d0d5dd;padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere} th{background:#f2f4f7}
.nw{white-space:nowrap;overflow-wrap:normal}
td.cmd{word-break:break-all}
.tw{overflow-x:auto}
.item{border:1px solid #d0d5dd;border-radius:6px;margin:8px 0;padding:8px 12px;break-inside:avoid}
.item h3{font-size:14px;margin:0 0 4px;display:flex;gap:8px;align-items:center}
.det{white-space:pre-wrap;margin:4px 0} .fix{color:#175cd3;margin:4px 0} .judg{background:#fffaeb;border-left:3px solid #b54708;padding:4px 8px;margin:6px 0}
pre{background:#f2f4f7;border:1px solid #e4e7ec;border-radius:4px;padding:6px 8px;font:12px/1.45 Consolas,monospace;white-space:pre-wrap;word-break:break-all;margin:4px 0}
.cmd{font:12px Consolas,monospace;color:#344054}
footer{margin-top:28px;border-top:1px solid #d0d5dd;padding-top:8px;font-size:12px;color:#5b6677}
@media print{body{background:#fff}.page{max-width:none;padding:0}h2{break-after:avoid}}
`;

export function reportHtml(i: ExportInput): string {
  const r = i.report, G = GRADE_LABEL(), N = NOTE_LABEL(), P = PW();
  const all = rows(i);
  const o: string[] = [];
  const heading = t("보안 점검 결과 — {0}", i.name);
  o.push(`<h1>${esc(heading)}</h1>`);
  o.push(`<dl class="meta"><dt>${esc(t("서버"))}</dt><dd>${esc(i.name)}${i.host ? ` (${esc(i.host)})` : ""}</dd>`
    + `<dt>${esc(t("점검 시각"))}</dt><dd>${esc(when(i.at))}</dd>`
    + (r.os ? `<dt>${esc(t("운영체제"))}</dt><dd>${esc(r.os)}${r.kernel ? ` · ${esc(r.kernel)}` : ""}</dd>` : "")
    + `<dt>${esc(t("점검 방식"))}</dt><dd>${esc(r.privileged ? t("관리자 권한으로 읽기만 함 (서버를 바꾸지 않음)") : t("관리자 권한 없이 읽기만 함 — 일부 항목은 확인하지 못했습니다"))}</dd>`
    + `<dt>${esc(t("점검 도구"))}</dt><dd>EasySecureSSH ${esc(i.version)}</dd></dl>`);
  if (r.eol) o.push(`<p class="eol"><b>${esc(t("⚠ 지원 종료(EOS) 운영체제입니다."))}</b> ${esc(tr(r.eol))} ${esc(t("점검은 그대로 했지만, 새로 발견되는 취약점은 고쳐지지 않습니다."))}</p>`);
  o.push(`<div class="score"><b>${i.score}</b><span>/100</span><span>${[...ORDER].map((g) => `<span class="pill g-${g}">${esc(G[g])} ${g === "bad" ? r.bad : g === "warn" ? r.warn : g === "unknown" ? r.unknown : g === "info" ? r.info : r.good}</span>`).join(" ")}</span></div>`);
  if (r.standard) o.push(`<p class="cmd">${esc(t("점수는 판정한 항목 중 양호한 비율입니다. '직접 확인' 항목과 확인하지 못한 항목은 넣지 않았습니다. U- 번호가 붙은 항목은 KISA 2026 상세가이드의 Unix 서버 기준입니다. 스스로 점검한 결과이며 공식 평가 결과가 아닙니다."))}</p>`);
  else if (r.ratio) o.push(`<p class="cmd">${esc(t("점수는 판정한 항목 중 양호한 비율입니다. '직접 확인' 항목과 확인하지 못한 항목은 넣지 않았습니다. 기준: KISA 2026 상세가이드 W-01~W-64."))}</p>`);
  if (i.waived) o.push(`<p class="cmd">${esc(t("점수는 담당자가 '오탐' 또는 '위험 감수' 로 판단한 {0}건을 뺀 값입니다 (원래 점수 {1}).", i.waived, r.score))}</p>`);

  const bl = r.baseline ?? [];
  if (bl.length) {
    o.push(`<h2>${esc(t("기본 점검"))}</h2><table><colgroup><col style="width:92px"><col style="width:42%"><col></colgroup><tr><th>${esc(t("결과"))}</th><th>${esc(t("항목"))}</th><th>${esc(t("비고"))}</th></tr>`);
    const S: Record<string, string> = { ok: t("양호"), bad: t("문제"), unknown: t("확인 못 함"), na: t("해당 없음") };
    for (const b of bl) o.push(`<tr><td class="nw">${esc(S[b.state] ?? b.state)}</td><td>${esc(tr(b.label))}</td><td>${esc(tr(b.note || ""))}</td></tr>`);
    o.push("</table>");
  }

  const bad = all.filter((x) => x.c.grade === "bad" || x.c.grade === "warn" || x.c.grade === "unknown");
  o.push(`<h2>${esc(t("조치가 필요하거나 확인하지 못한 항목 ({0})", bad.length))}</h2>`);
  if (!bad.length) o.push(`<p>${esc(t("없음"))}</p>`);
  const item = (x: (typeof all)[number], withEvidence: boolean) => {
    const c = x.c;
    let h = `<div class="item"><h3><span class="pill g-${c.grade}">${esc(G[c.grade])}</span>${esc(tr(c.title))}<span class="cmd" style="margin-left:auto">${esc(x.section)}</span></h3>`;
    if (c.detail) h += `<div class="det">${esc(tr(c.detail))}</div>`;
    if (c.fix) h += `<div class="fix">→ ${esc(tr(c.fix))}</div>`;
    if (x.note) h += `<div class="judg"><b>${esc(N[x.note.status])}</b> · ${esc(new Date(x.note.at * 1000).toLocaleDateString())}${x.note.reason ? ` — ${esc(x.note.reason)}` : ""}</div>`;
    if (withEvidence && c.evidence) {
      h += `<div class="cmd">${esc(t("확인 명령"))}: <code>${esc(c.evidence.command)}</code></div>`;
      if (c.evidence.lines.length) h += `<pre>${esc(c.evidence.lines.slice(0, 40).join("\n"))}${c.evidence.lines.length > 40 ? `\n… ${esc(t("{0}줄 더 있음", c.evidence.lines.length - 40))}` : ""}</pre>`;
    }
    return h + "</div>";
  };
  for (const x of bad) o.push(item(x, true));

  // a Windows or KISA report: what only a person can decide is listed with what was found
  const manual = r.ratio ? all.filter((x) => x.c.grade === "info" && x.c.detail.startsWith("직접 확인")) : [];
  if (manual.length) {
    o.push(`<h2>${esc(t("직접 확인할 항목 ({0})", manual.length))}</h2>`);
    for (const x of manual) o.push(item(x, true));
  }

  const good = all.filter((x) => (x.c.grade === "good" || x.c.grade === "info") && !manual.includes(x));
  o.push(`<h2>${esc(t("양호·참고 항목 ({0})", good.length))}</h2><table><colgroup><col style="width:70px"><col style="width:112px"><col style="width:34%"><col></colgroup><tr><th>${esc(t("등급"))}</th><th>${esc(t("구역"))}</th><th>${esc(t("항목"))}</th><th>${esc(t("확인 명령"))}</th></tr>`);
  for (const x of good) o.push(`<tr><td class="nw"><span class="pill g-${x.c.grade}">${esc(G[x.c.grade])}</span></td><td class="nw">${esc(x.section)}</td><td>${esc(tr(x.c.title))}</td><td class="cmd">${esc(x.c.evidence?.command ?? "")}</td></tr>`);
  o.push("</table>");

  const accts = r.accounts ?? [];
  if (accts.length) {
    o.push(`<h2>${esc(t("계정 현황 ({0})", accts.length))}</h2><table><colgroup><col style="width:16%"><col style="width:60px"><col style="width:20%"><col><col style="width:92px"><col style="width:84px"><col style="width:150px"></colgroup><tr><th>${esc(t("계정"))}</th><th>UID</th><th>${esc(t("로그인"))}</th><th>${esc(t("권한"))}</th><th>${esc(t("비밀번호"))}</th><th>${esc(t("SSH 키"))}</th><th>${esc(t("마지막 로그인"))}</th></tr>`);
    for (const a of accts) o.push(`<tr><td>${esc(a.name)}</td><td>${a.uid}</td><td>${esc(a.can_login ? a.shell : t("셸 없음"))}</td><td>${esc(a.roles.length ? a.roles.join(", ") : t("일반"))}</td><td>${esc(P[a.password] ?? a.password)}</td><td>${a.keys === null ? esc(t("확인 못 함")) : a.keys.length}</td><td>${esc(a.last_login ?? "")}</td></tr>`);
    o.push("</table>");
  }
  if (r.notes?.length) o.push(`<h2>${esc(t("참고"))}</h2><ul>${r.notes.map((n) => `<li>${esc(tr(n))}</li>`).join("")}</ul>`);
  o.push(`<footer>${esc(t("이 문서는 EasySecureSSH {0} 이(가) {1} 에 서버에서 읽은 값으로 만들었습니다. 서버의 설정은 바꾸지 않았습니다. 인쇄하거나 PDF 로 저장해 제출할 수 있습니다.", i.version, when(i.at)))}</footer>`);
  return `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(heading)}</title><style>${CSS}</style></head><body><div class="page">${o.join("\n")}</div></body></html>`;
}

/** Ask where to save, then write it. */
export async function exportReport(i: Omit<ExportInput, "version">, kind: "html" | "csv"): Promise<void> {
  const version = await api.appVersion().catch(() => "");
  return exportWith({ ...i, version }, kind);
}

async function exportWith(i: ExportInput, kind: "html" | "csv"): Promise<void> {
  const base = t("보안점검-{0}-{1}", safeName(i.name), stamp(i.at));
  try {
    const name = kind === "html"
      ? await api.saveExport(t("보안 점검 결과 저장"), `${base}.html`, "HTML", "html", reportHtml(i), false, t("보안 리포트를 HTML 파일로 내보냈습니다 ({0})", i.name), i.serverId)
      : await api.saveExport(t("보안 점검 결과 저장"), `${base}.csv`, "CSV", "csv", reportCsv(i), true, t("보안 리포트를 CSV 파일로 내보냈습니다 ({0})", i.name), i.serverId);
    if (name) toast(t("저장했습니다: {0}", name));
  } catch (e) { toast(errText(e), "err"); }
}
