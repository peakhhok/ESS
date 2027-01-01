// UI language. The source text of the app is Korean; `t("한국어 문장")` returns the English text from
// `i18n-en.ts` when English is the language in use, and the Korean sentence itself otherwise (so a
// sentence that has no translation yet simply stays Korean). Placeholders are `{0}`, `{1}` …:
//   t("서버 {0}대", n)
//
// Which language is used: the person's choice in Settings ("auto" = follow the language of the
// system / WebView: Korean when it is Korean, English otherwise). The choice is kept in
// localStorage (not in the vault) so the lock screen, which appears before the vault is open, is
// already in the right language. Changing it reloads the window: every screen is built from `t()`
// once, so a reload is the one way to switch all of it at the same time.

import { EN } from "./i18n-en";

export type Lang = "ko" | "en";
export type LangPref = "auto" | Lang;

const KEY = "ess.lang";

function readPref(): LangPref {
  try {
    const v = localStorage.getItem(KEY);
    if (v === "ko" || v === "en" || v === "auto") return v;
  } catch { /* storage can be unavailable: follow the system */ }
  return "auto";
}

/** The language of the system (the WebView's UI language): Korean or, for everything else, English. */
export function systemLang(): Lang {
  const l = (navigator.languages?.[0] ?? navigator.language ?? "").toLowerCase();
  return l.startsWith("ko") ? "ko" : "en";
}

let pref: LangPref = readPref();
export const langPref = (): LangPref => pref;
export const lang = (): Lang => (pref === "auto" ? systemLang() : pref);
const isEn = lang() === "en";
document.documentElement.lang = lang();

/** Remember the choice. The caller reloads the window afterwards (see the note at the top). */
export function setLangPref(p: LangPref) {
  pref = p;
  try { localStorage.setItem(KEY, p); } catch { /* the choice then lasts until the window closes */ }
}

/** The text for the language in use. `ko` is the Korean source sentence; `args` fill `{0}`, `{1}` … */
export function t(ko: string, ...args: (string | number)[]): string {
  const s = isEn ? EN[ko] ?? ko : ko;
  return args.length === 0 ? s : s.replace(/\{(\d+)\}/g, (m, i) => (args[Number(i)] !== undefined ? String(args[Number(i)]) : m));
}

// ---- text made by the backend ----------------------------------------------------------------------
// The Rust side builds sentences such as `format!("{} 외 {}개", …)` and sends them to the screen. Their
// Korean templates are in `i18n-en.ts` too (generated from app/i18n/en/rust.json), with `{0}`, `{1}` …
// for the holes. `tr()` turns a finished sentence back into its template: it tries the sentence as it
// is, then line by line, then sentence by sentence, then as a template (the holes are translated again,
// since they can be Korean words themselves). A text without a match is returned unchanged.

const HANGUL = /[가-힣]/;
const escRe = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
let templates: [RegExp, string, number][] | null = null;
const memo = new Map<string, string>();

function buildTemplates(): [RegExp, string, number][] {
  const out: [RegExp, string, number][] = [];
  for (const [ko, en] of Object.entries(EN)) {
    if (!/\{\d+\}/.test(ko)) continue;
    const lit = ko.replace(/\{\d+\}/g, "");
    // a unit such as "{0}줄" is only taken for a number (else any word ending in 줄 would match)
    const hole = lit.length < 2 ? "(\\d[\\d,.]*)" : "([\\s\\S]*?)";
    // `{0}` holes → lazy groups, in the order of the holes in the Korean sentence
    const order: number[] = [];
    const src = ko.split(/(\{\d+\})/).map((part) => {
      const m = /^\{(\d+)\}$/.exec(part);
      if (m) { order.push(Number(m[1])); return hole; }
      return escRe(part);
    }).join("");
    out.push([new RegExp("^" + src + "$"), en, lit.length]);
    void order;
  }
  return out.sort((a, b) => b[2] - a[2]);
}

function trOne(text: string): string | null {
  const exact = EN[text];
  if (exact !== undefined) return exact;
  templates ??= buildTemplates();
  for (const [re, en] of templates) {
    const m = re.exec(text);
    if (m) return en.replace(/\{(\d+)\}/g, (_, i) => tr(m[Number(i) + 1] ?? ""));
  }
  return null;
}

export function tr(text: string): string {
  if (!isEn || !text || !HANGUL.test(text)) return text;
  const hit = memo.get(text);
  if (hit !== undefined) return hit;
  let out = trOne(text);
  if (out === null && text.includes("\n")) out = text.split("\n").map(tr).join("\n");
  if (out === null) {
    const parts = text.split(/(?<=[.!?。])\s+/);
    if (parts.length > 1) out = parts.map(tr).join(" ");
  }
  if (out === null && text.includes(" · ")) {
    // "파일 3개 보내기 · 명령 실행": parts the backend strung together
    out = text.split(" · ").map(tr).join(" · ");
  }
  if (out === null) {
    // "[ufw] 방화벽 켜기": a tag in front of a sentence
    const m = /^(\[[^\]]{1,40}\]\s*)([\s\S]+)$/.exec(text);
    if (m) out = m[1] + tr(m[2]);
  }
  if (out === null) {
    // a trailing/leading space or bracket the template does not have
    const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(text)!;
    if (m[1] || m[3]) out = m[1] + tr(m[2]) + m[3];
  }
  out ??= text;
  if (memo.size > 5000) memo.clear();
  memo.set(text, out);
  return out;
}

/** `tr()` for the named fields only: for an answer that also holds text from a server or the person. */
export function trFields<T>(v: T, fields: readonly string[]): T {
  if (!isEn) return v;
  if (Array.isArray(v)) return v.map((x) => trFields(x, fields)) as unknown as T;
  if (v && typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const named = fields.includes(k);
      o[k] = named && typeof x === "string" ? tr(x) : named && Array.isArray(x) && x.every((y) => typeof y === "string") ? x.map((y) => tr(y as string)) : trFields(x, fields);
    }
    return o as T;
  }
  return v;
}

/** `tr()` for every string inside a value received from the backend (objects and lists are walked). */
export function trDeep<T>(v: T): T {
  if (!isEn) return v;
  if (typeof v === "string") return tr(v) as unknown as T;
  if (Array.isArray(v)) return v.map(trDeep) as unknown as T;
  if (v && typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) o[k] = trDeep(x);
    return o as T;
  }
  return v;
}
