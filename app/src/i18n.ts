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

/** Korean sentences used with `t()` that are not translated yet (for the check script and the console). */
export const untranslated = (ko: string): boolean => !(ko in EN);
