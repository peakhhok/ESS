// Crontab schedule -> a short, plain phrase ("매일 6시 25분"). Only the schedule part is read: a macro
// (@daily ...) or the five fields `min hour dom mon dow`. `cronHuman` returns null for anything it cannot
// understand (it never throws), so the caller can simply show the raw expression in that case.

import { t } from "./i18n";

/** One piece of a field after parsing: a value / range (a..b) or a stepped range (a..b every `step`). */
interface Item { a: number; b: number; step: number; star: boolean }

// A parsed field: "any" (a plain star), a single stepped item (star-slash-5, 5-55/10), or a set of values / ranges.
type Field =
  | { k: "any" }
  | { k: "step"; a: number; b: number; step: number; star: boolean }
  | { k: "set"; items: { a: number; b: number }[]; star: boolean };

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

function parseValue(s: string, min: number, max: number, names?: string[], nameBase = 0): number | null {
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return n >= min && n <= max ? n : null;
  }
  if (names) {
    const i = names.indexOf(s);
    if (i >= 0) return i + nameBase;
  }
  return null;
}

function parseField(tok: string, min: number, max: number, names?: string[], nameBase = 0): Field | null {
  const parts = tok.toLowerCase().split(",");
  const items: Item[] = [];
  let star = false;
  for (const part of parts) {
    if (part === "") return null;
    const [base, stepTxt, extra] = part.split("/");
    if (extra !== undefined) return null;
    let step = 1;
    if (stepTxt !== undefined) {
      if (!/^\d+$/.test(stepTxt)) return null;
      step = Number(stepTxt);
      if (step < 1 || step > max) return null;
    }
    let a: number, b: number, isStar = false;
    if (base === "*") { a = min; b = max; isStar = true; star = true; }
    else if (base.includes("-")) {
      const [x, y, z] = base.split("-");
      if (z !== undefined) return null;
      const va = parseValue(x, min, max, names, nameBase), vb = parseValue(y, min, max, names, nameBase);
      if (va === null || vb === null || va > vb) return null;
      a = va; b = vb;
    } else {
      const v = parseValue(base, min, max, names, nameBase);
      if (v === null) return null;
      a = v; b = stepTxt !== undefined ? max : v;
    }
    items.push({ a, b, step, star: isStar });
  }
  if (items.length === 0) return null;
  // `*` or `*/1`: every value. (A spelled-out `1-31` is NOT the same to cron: only a leading star makes day-of-month
  // and weekday both have to match, so it stays a range.)
  if (items.some((i) => i.step === 1 && i.star)) return { k: "any" };
  if (items.length === 1 && items[0].step > 1) {
    const i = items[0];
    // "every N" is only true when N divides the span (every 45 minutes is :00 and :45, then :00 again); else list the values
    const even = (i.b - i.a + 1) % i.step === 0 || !i.star;
    if (even) return { k: "step", a: i.a, b: i.b, step: i.step, star: i.star };
  }
  // in a list a stepped item is spelled out; plain values and ranges are kept as they are
  const out: { a: number; b: number }[] = [];
  for (const i of items) {
    if (i.step > 1) for (let v = i.a; v <= i.b; v += i.step) out.push({ a: v, b: v });
    else out.push({ a: i.a, b: i.b });
  }
  out.sort((x, y) => x.a - y.a || x.b - y.b);
  return { k: "set", items: out, star };
}

/** Every value a field stands for (stepped items spelled out). */
function values(f: Field, min: number, max: number): number[] {
  if (f.k === "any") return range(min, max, 1);
  if (f.k === "step") return range(f.a, f.b, f.step);
  const out: number[] = [];
  for (const i of f.items) for (let v = i.a; v <= i.b; v++) out.push(v);
  return out;
}
function range(a: number, b: number, step: number): number[] {
  const out: number[] = [];
  for (let v = a; v <= b; v += step) out.push(v);
  return out;
}

const list = (items: { a: number; b: number }[], one: (n: number) => string, rng: (a: number, b: number) => string) =>
  items.map((i) => (i.a === i.b ? one(i.a) : rng(i.a, i.b))).join(", ");

const hourItems = (items: { a: number; b: number }[]) => list(items, (n) => t("{0}시", n), (a, b) => t("{0}~{1}시", a, b));
const minItems = (items: { a: number; b: number }[]) => list(items, (n) => t("{0}분", n), (a, b) => t("{0}~{1}분", a, b));
const domItems = (items: { a: number; b: number }[]) => list(items, (n) => t("{0}일", n), (a, b) => t("{0}~{1}일", a, b));
const monItems = (items: { a: number; b: number }[]) => list(items, (n) => t("{0}월", n), (a, b) => t("{0}~{1}월", a, b));
const asItems = (vs: number[]) => vs.map((v) => ({ a: v, b: v }));

/** The minute part. `every`: put "매시" in front of plain minutes ("매시 30분"); `hourAny`: the hour is `*`. */
function minPhrase(m: Field, every: boolean, hourAny: boolean): string {
  if (m.k === "any") return t("매분");
  if (m.k === "set") {
    const s = minItems(m.items);
    return every ? t("매시 {0}", s) : s;
  }
  if (m.star) return t("{0}분마다", m.step);
  const s = t("{0}~{1}분 사이 {2}분마다", m.a, m.b, m.step);
  return hourAny ? t("매시 {0}", s) : s;
}

function timePhrase(h: Field, m: Field): string {
  if (h.k === "any") return minPhrase(m, true, true);
  if (h.k === "step") {
    const inner = minPhrase(m, false, false);
    return h.star ? t("{0}시간마다 ({1})", h.step, inner) : t("{0}~{1}시 사이 {2}시간마다 ({3})", h.a, h.b, h.step, inner);
  }
  const one = h.items.length === 1 && h.items[0].a !== h.items[0].b;
  if (one) return t("{0} 사이 {1}", hourItems(h.items), minPhrase(m, true, false));
  // "9시 5분마다" would read as one time at 9; say it runs through that hour
  if (m.k === "step" || m.k === "any") return t("{0} 동안 {1}", hourItems(h.items), minPhrase(m, false, false));
  return t("{0} {1}", hourItems(h.items), minPhrase(m, false, false));
}

/** The weekday part ("매주 월·수·금요일", "평일(월~금)", "주말(토·일)"). */
function dowPhrase(vs: number[]): string {
  const set = new Set(vs.map((v) => v % 7));
  const order = [1, 2, 3, 4, 5, 6, 0]; // Monday first
  const name = (d: number) => [t("일"), t("월"), t("화"), t("수"), t("목"), t("금"), t("토")][d];
  const has = order.filter((d) => set.has(d));
  if (has.length === 5 && !set.has(6) && !set.has(0)) return t("평일(월~금)");
  if (has.length === 2 && set.has(6) && set.has(0)) return t("주말(토·일)");
  const pos = has.map((d) => order.indexOf(d));
  const contiguous = has.length >= 3 && pos[pos.length - 1] - pos[0] === has.length - 1;
  if (contiguous) return t("매주 {0}~{1}요일", name(has[0]), name(has[has.length - 1]));
  return t("매주 {0}요일", has.map(name).join("·"));
}

function domPhrase(d: Field): string {
  if (d.k === "set") return domItems(d.items);
  if (d.k === "step") return d.star ? t("1일부터 {0}일 간격", d.step) : t("{0}~{1}일 사이 {2}일 간격", d.a, d.b, d.step);
  return "";
}

const MACROS: Record<string, () => string> = {
  "@reboot": () => t("서버가 켜질 때마다"),
  "@hourly": () => t("매시 정각"),
  "@daily": () => t("매일 0시 0분"),
  "@midnight": () => t("매일 0시 0분"),
  "@weekly": () => t("매주 일요일 0시 0분"),
  "@monthly": () => t("매월 1일 0시 0분"),
  "@yearly": () => t("매년 1월 1일 0시 0분"),
  "@annually": () => t("매년 1월 1일 0시 0분"),
};

/** A short Korean phrase for a crontab schedule, or null when the expression is not understood. */
export function cronHuman(expr: string): string | null {
  try {
    const s = String(expr ?? "").trim();
    if (!s) return null;
    if (s.startsWith("@")) {
      const f = MACROS[s.toLowerCase()];
      return f ? f() : null;
    }
    const tok = s.split(/\s+/);
    if (tok.length !== 5) return null;
    const m = parseField(tok[0], 0, 59);
    const h = parseField(tok[1], 0, 23);
    const d = parseField(tok[2], 1, 31);
    const mo = parseField(tok[3], 1, 12, MONTHS, 1);
    const w = parseField(tok[4], 0, 7, DAYS, 0);
    if (!m || !h || !d || !mo || !w) return null;

    const time = timePhrase(h, m);

    const monthText = mo.k === "any" ? "" : monItems(mo.k === "set" ? mo.items : asItems(values(mo, 1, 12)));
    const dowVals = values(w, 0, 7).map((v) => v % 7);
    const dowAny = w.k === "any" || new Set(dowVals).size === 7;
    const domAny = d.k === "any";

    let day: string;
    if (domAny && dowAny) {
      if (monthText) day = t("{0} 매일", monthText);
      else day = h.k === "any" || (h.k === "step" && h.star) ? "" : t("매일");
    } else if (dowAny) {
      day = monthText ? t("매년 {0} {1}", monthText, domPhrase(d)) : t("매월 {0}", domPhrase(d));
    } else if (domAny) {
      day = monthText ? t("{0} {1}", monthText, dowPhrase(dowVals)) : dowPhrase(dowVals);
    } else {
      const dom = monthText ? t("{0} 중 {1}", monthText, domPhrase(d)) : t("매월 {0}", domPhrase(d));
      const dow = dowPhrase(dowVals);
      // cron: when either field starts with `*` (e.g. `*/2`) both must match, otherwise either one does
      const and = d.star || w.star;
      day = and ? t("{0} 중 {1}", dom, dow) : t("{0} 또는 {1}", dom, dow);
    }
    return day ? t("{0} {1}", day, time) : time;
  } catch {
    return null;
  }
}
