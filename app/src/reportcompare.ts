// "지난 결과와 비교": two saved security reports of one server side by side - the earlier one on the left, the
// current one on the right - showing only what is different. What one of the two could not read is said to be
// unknown, never "changed for the better" or "for the worse".

import type { Grade, SecurityCheck, SecurityReport, ServerAccount } from "./api";
import { sudoModeOfRoles } from "./roles";
import { h } from "./util";
import { t, tr } from "./i18n";

export type ChangeKind = "worse" | "better" | "changed" | "unknown";

export interface Side {
  grade: Grade | null;
  text: string;
  /** Lines only this side has. */
  lines: string[];
}

export interface Change {
  kind: ChangeKind;
  /** The section, or "계정". */
  area: string;
  item: string;
  before: Side;
  after: Side;
}

export interface Comparison {
  changes: Change[];
  /** Checks that are the same in both. */
  same: number;
  /** Why parts may not be comparable. */
  warnings: string[];
}

const RANK: Record<Grade, number> = { bad: 2, warn: 1, info: 0, good: 0, unknown: 0 };
const isProblem = (g: Grade) => g === "bad" || g === "warn";

const code = (title: string) => title.match(/^([UW]-\d{2})/)?.[1] ?? null;
const command = (c: SecurityCheck) => c.evidence?.command.replace(/^sudo /, "") ?? null;
/** The report's searches over the disks ran out of time (U-15 is where it says so), so "no such file" is not known. */
const searchCut = (r: SecurityReport) => r.sections.some((s) => s.checks.some((c) => c.grade === "unknown" && code(c.title) === "U-15"));

const lines = (text: string) => text.split("\n").map((x) => x.trim()).filter(Boolean);
const onlyIn = (a: string[], b: string[]) => { const other = new Set(b); return a.filter((x) => !other.has(x)); };

/** Which checks of the two reports are about the same thing: the KISA number, the title, then the command behind it. */
function pairs(before: SecurityCheck[], after: SecurityCheck[]): [SecurityCheck | null, SecurityCheck | null][] {
  const out: [SecurityCheck | null, SecurityCheck | null][] = [];
  const left = new Set(before);
  const right = new Set(after);
  const take = (key: (c: SecurityCheck) => string | null) => {
    const group = (set: Set<SecurityCheck>) => {
      const m = new Map<string, SecurityCheck[]>();
      for (const c of set) { const k = key(c); if (k) m.set(k, [...(m.get(k) ?? []), c]); }
      return m;
    };
    const b = group(left);
    for (const [k, mine] of group(right)) {
      const theirs = b.get(k);
      // only when it is clear which goes with which
      if (theirs?.length !== 1 || mine.length !== 1) continue;
      out.push([theirs[0], mine[0]]);
      left.delete(theirs[0]);
      right.delete(mine[0]);
    }
  };
  take((c) => code(c.title));
  take((c) => c.title);
  take(command);
  // a finding that is now written as part of another item (or the other way round) is not gone
  const folded = new Set([...before, ...after].flatMap((c) => c.merged ?? []));
  for (const c of left) if (!folded.has(c.title)) out.push([c, null]);
  for (const c of right) if (!folded.has(c.title)) out.push([null, c]);
  return out;
}

function compareChecks(prev: SecurityReport, cur: SecurityReport, out: Change[]): number {
  let same = 0;
  const otherKind = (prev.standard ?? "") !== (cur.standard ?? "");
  const ids = [...new Set([...cur.sections.map((s) => s.id), ...prev.sections.map((s) => s.id)])];
  for (const id of ids) {
    const a = prev.sections.find((s) => s.id === id);
    const b = cur.sections.find((s) => s.id === id);
    const area = tr((b ?? a)!.title);
    for (const [x, y] of pairs(a?.checks ?? [], b?.checks ?? [])) {
      const side = (c: SecurityCheck | null, extra: string[]): Side => (c ? { grade: c.grade, text: tr(c.title), lines: extra } : { grade: null, text: t("항목 없음"), lines: [] });
      const push = (kind: ChangeKind) => {
        const dx = lines(x?.detail ?? "");
        const dy = lines(y?.detail ?? "");
        out.push({ kind, area, item: tr((y ?? x)!.title), before: side(x, onlyIn(dx, dy)), after: side(y, onlyIn(dy, dx)) });
      };
      if (x && y) {
        if (x.grade === "unknown" && y.grade === "unknown") same++;
        else if (x.grade === "unknown" || y.grade === "unknown") push("unknown");
        else if (RANK[y.grade] > RANK[x.grade]) push("worse");
        else if (RANK[y.grade] < RANK[x.grade]) push("better");
        else if (x.title !== y.title || x.detail !== y.detail) push("changed");
        else same++;
        continue;
      }
      // only one report has it
      const c = (x ?? y)!;
      // was the other report able to see this at all?
      // (reports from before this version do not say so for the setuid search itself)
      const blind = otherKind || !a || !b || (x ? !cur.privileged && prev.privileged : !prev.privileged && cur.privileged) || (/setuid/i.test(c.title) && searchCut(x ? cur : prev));
      if (c.grade === "unknown" || (blind && isProblem(c.grade))) push("unknown");
      else if (isProblem(c.grade)) push(y ? "worse" : "better");
      else push("changed");
    }
  }
  return same;
}

const PW: Record<ServerAccount["password"], string> = { set: t("있음"), locked: t("잠김"), empty: t("비어 있음!"), none: t("없음"), unknown: t("확인 못 함") };

const sudoText = (a: ServerAccount) => ({ none: t("sudo 없음"), ask: t("sudo (비밀번호 필요)"), nopasswd: t("sudo (비밀번호 없이)") })[sudoModeOfRoles(a.roles)];
const keyLine = (k: { kind: string; fingerprint: string; comment: string }) => `${k.kind} ${k.fingerprint} ${k.comment}`.trim();

function compareAccounts(prev: SecurityReport, cur: SecurityReport, out: Change[], warnings: string[]) {
  const a = prev.accounts ?? [];
  const b = cur.accounts ?? [];
  if (!a.length && !b.length) return;
  if (!a.length || !b.length) {
    warnings.push(t("계정 목록은 한쪽에서 읽지 못해 비교하지 않았습니다."));
    return;
  }
  const full = prev.privileged && cur.privileged;
  const area = t("계정");
  const add = (kind: ChangeKind, item: string, before: string, after: string, gone: string[] = [], came: string[] = []) =>
    out.push({ kind, area, item, before: { grade: null, text: before, lines: gone }, after: { grade: null, text: after, lines: came } });
  const about = (x: ServerAccount) => [`UID ${x.uid}`, x.can_login ? t("로그인 가능") : t("로그인 셸 없음"), ...(sudoModeOfRoles(x.roles) !== "none" ? [sudoText(x)] : []), ...(x.keys?.length ? [t("SSH 키 {0}개", x.keys.length)] : [])].join(" · ");
  for (const y of b) {
    const x = a.find((v) => v.name === y.name);
    if (!x) {
      add("worse", y.name, t("없음"), t("새로 생김 ({0})", about(y)), [], (y.keys ?? []).map(keyLine));
      continue;
    }
    if (x.uid !== y.uid) add("worse", t("{0} 의 UID", y.name), String(x.uid), String(y.uid));
    if (x.can_login !== y.can_login) add(y.can_login ? "worse" : "better", t("{0} 의 로그인", y.name), x.can_login ? t("가능") : t("로그인 셸 없음"), y.can_login ? t("가능") : t("로그인 셸 없음"));
    if (!full) continue;
    const gained = onlyIn(y.roles, x.roles);
    const lost = onlyIn(x.roles, y.roles);
    if (gained.length || lost.length) add(gained.length ? "worse" : "better", t("{0} 의 권한", y.name), x.roles.length ? sudoText(x) : t("일반"), y.roles.length ? sudoText(y) : t("일반"), lost.map((r) => tr(r)), gained.map((r) => tr(r)));
    if (x.password !== y.password && x.password !== "unknown" && y.password !== "unknown") {
      const kind: ChangeKind = y.password === "empty" || (x.password === "locked" && y.password === "set") ? "worse" : y.password === "locked" || x.password === "empty" ? "better" : "changed";
      add(kind, t("{0} 의 비밀번호", y.name), PW[x.password], PW[y.password]);
    }
    if (x.keys === null || y.keys === null) {
      if (x.keys !== y.keys) add("unknown", t("{0} 의 SSH 키", y.name), x.keys === null ? t("확인 못 함") : t("{0}개", x.keys.length), y.keys === null ? t("확인 못 함") : t("{0}개", y.keys.length));
      continue;
    }
    const had = x.keys.map((k) => k.fingerprint);
    const has = y.keys.map((k) => k.fingerprint);
    const came = y.keys.filter((k) => !had.includes(k.fingerprint));
    const gone = x.keys.filter((k) => !has.includes(k.fingerprint));
    if (came.length || gone.length) add(came.length ? "worse" : "better", t("{0} 의 SSH 키", y.name), t("{0}개", x.keys.length), t("{0}개", y.keys.length), gone.map(keyLine), came.map(keyLine));
  }
  for (const x of a) if (!b.some((v) => v.name === x.name)) add("better", x.name, t("있음 ({0})", about(x)), t("없어짐"));
  if (!full) warnings.push(t("계정의 sudo 권한·비밀번호·SSH 키는 두 번 모두 관리자 권한으로 읽었을 때만 비교합니다."));
}

export function compareReports(prev: SecurityReport, cur: SecurityReport): Comparison {
  const changes: Change[] = [];
  const warnings: string[] = [];
  if (prev.privileged !== cur.privileged) warnings.push(t("한쪽만 관리자 권한으로 점검했습니다. 권한이 없던 쪽에서 읽지 못한 것은 '확인 못 함'으로 나눠 보여 줍니다."));
  if ((prev.standard ?? "") !== (cur.standard ?? "")) warnings.push(t("두 점검의 방식이 다릅니다(ESS 버전 차이). 한쪽에만 있는 항목이 많을 수 있습니다."));
  compareAccounts(prev, cur, changes, warnings);
  const same = compareChecks(prev, cur, changes);
  return { changes, same, warnings };
}

const GRADE_LABEL: Record<Grade, string> = { bad: t("문제"), warn: t("주의"), unknown: t("확인 못 함"), info: t("참고"), good: t("양호") };
const PILL: Record<Grade, string> = { bad: "bad", warn: "warn", unknown: "", info: "", good: "ok" };

const cell = (s: Side, mark: string) => h("td", {},
  h("div", { class: "rc-what" }, s.grade ? h("span", { class: `pill ${PILL[s.grade]}` }, GRADE_LABEL[s.grade]) : null, h("span", { class: s.grade === null && s.text === t("항목 없음") ? "muted" : "" }, s.text)),
  s.lines.length ? h("ul", { class: "rc-lines" }, ...s.lines.slice(0, 12).map((x) => h("li", {}, h("span", { class: "rc-mark" }, mark), tr(x))), s.lines.length > 12 ? h("li", { class: "muted" }, t("…외 {0}줄", s.lines.length - 12)) : null) : null);

const GROUPS: { kind: ChangeKind; title: string; open: boolean }[] = [
  { kind: "worse", title: t("🔴 나빠졌거나 새로 생긴 것"), open: true },
  { kind: "better", title: t("🟢 좋아졌거나 없어진 것"), open: true },
  { kind: "unknown", title: t("❔ 한쪽에서 확인하지 못한 것"), open: false },
  { kind: "changed", title: t("내용만 바뀐 것"), open: false },
];

/** The two columns: what was (left) and what is (right), grouped by which way it went. */
export function comparisonView(c: Comparison, beforeAt: number, afterAt: number): HTMLElement {
  const when = (at: number) => new Date(at).toLocaleString();
  const box = h("div", { class: "rc" });
  for (const w of c.warnings) box.append(h("div", { class: "callout warn" }, w));
  if (!c.changes.length) box.append(h("div", { class: "callout ok" }, t("✔ 바뀐 것이 없습니다.")));
  for (const g of GROUPS) {
    const mine = c.changes.filter((x) => x.kind === g.kind);
    if (!mine.length) continue;
    const table = h("table", { class: "sr-acct rc-table" },
      h("thead", {}, h("tr", {}, h("th", {}, t("항목")), h("th", {}, t("지난번 ({0})", when(beforeAt))), h("th", {}, t("이번 ({0})", when(afterAt))))),
      h("tbody", {}, ...mine.map((x) => h("tr", { "data-item": x.item },
        h("td", {}, h("div", { class: "muted small" }, x.area), h("b", {}, x.item)),
        cell(x.before, "− "), cell(x.after, "+ ")))));
    const sec = h("details", { class: `sr-card rc-group ${g.kind}`, "data-kind": g.kind },
      h("summary", {}, `${g.title} `, h("span", { class: "pill" }, String(mine.length))),
      h("div", { class: "sr-acct-wrap" }, table)) as HTMLDetailsElement;
    sec.open = g.open;
    box.append(sec);
  }
  box.append(h("div", { class: "muted small" }, t("그대로인 점검 항목 {0}개는 보여 주지 않습니다.", c.same)));
  return box;
}
