// "Linux helper": a strip under the terminal that explains the command (and its options) being typed.
//
// It never tracks keystrokes. It reads what is on the terminal screen: the line the cursor is on, cut at
// the cursor, minus the prompt (text up to the first "$ ", "# ", "% " …). That way history, Tab completion
// and editing all just work, and a password prompt (which echoes nothing) shows nothing.
import { addHelperGrip } from "./helpersize";
import { insteadOf, installCommand, notFoundCommand, suWord, unavailable, type ToolsInfo } from "./install-help";
import { commandWord, detectProgram, programFor, type Program, type ProgramId } from "./screen-help";
import { completion, matchEntries, pathWord, type Lookup, type PathItem } from "./pathhint";
import { matchNames, nameWord, type NameKind, type NamesLookup } from "./names";
import { askedCommand, type HelpLookup } from "./helptext";
import { COMMANDS, COMMAND_MAP, SEC_PATHS, SEC_TAG, TAGS, commandsWithTag, tagsOf, type Cmd, type Opt, type Sub } from "./cmd-help";
import { analyzeSql, SQL_NAME, sqlStarters, sqlTags, sqlWithTag, type Ctx, type SqlCtx, type SqlRow } from "./sql-help";
import { h } from "./util";

import { t } from "./i18n";
// ---------------------------------------------------------------- on/off

const KEY = "ess.helper";
const listeners = new Set<() => void>();

export function helperEnabled(): boolean {
  try { return localStorage.getItem(KEY) !== "0"; } catch { return true; }
}
export function setHelperEnabled(on: boolean) {
  try { localStorage.setItem(KEY, on ? "1" : "0"); } catch { /* private mode: stays for this run only */ }
  for (const f of listeners) f();
}
export function onHelperEnabled(f: () => void) { listeners.add(f); }

// ---------------------------------------------------------------- reading the line

/** Minimal view of an xterm `Terminal` (keeps this file testable). */
interface TermLike {
  buffer: { active: {
    type: string; baseY: number; cursorY: number; cursorX: number; length: number;
    getLine(y: number): { isWrapped: boolean; translateToString(trimRight?: boolean, start?: number, end?: number): string } | undefined;
  } };
}

const PROMPT = /[$#%❯➜»] /;

/** Database client prompts (they begin the line): mysql / MariaDB, psql, sqlite3; `true` = a continuation line. */
const DB_PROMPTS: [SqlCtx, RegExp, boolean][] = [
  ["mysql", /^(?:mysql|MariaDB \[[^\]]*\])> /, false],
  ["mysql", /^\s+(?:->|'>|">|`>|\/\*>) /, true],
  ["psql", /^[\w.-]*=[#>] /, false],
  ["psql", /^[\w.-]*[-(][#>] /, true],
  ["sqlite", /^sqlite> /, false],
  ["sqlite", /^\s*\.\.\.> /, true],
];

/** The visible lines of the full-screen (alternate) buffer; null on the normal screen. */
export function readScreen(term: TermLike): string[] | null {
  const buf = term.buffer.active;
  if (buf.type === "normal") return null;
  const rows: string[] = [];
  for (let y = 0; y < buf.length; y++) rows.push(buf.getLine(y)?.translateToString(true) ?? "");
  return rows;
}

/** The command the shell just said it could not find, when the prompt is empty right below that message. */
export function notFoundAbove(term: TermLike): string | null {
  const buf = term.buffer.active;
  if (buf.type !== "normal") return null;
  let y = buf.baseY + buf.cursorY - 1;
  for (let n = 0; n < 6 && y >= 0; n++, y--) {
    const text = buf.getLine(y)?.translateToString(true) ?? "";
    if (text.trim() === "") continue;
    const c = notFoundCommand(text);
    if (c) return c;
    if (PROMPT.test(text)) break; // an earlier prompt line: the message (if any) is not about the last command
  }
  return null;
}

/** What is being typed and where: the text after the prompt on the cursor's line; null when no prompt is in sight. */
export interface Input { ctx: Ctx; text: string; cont: boolean }

export function readInput(term: TermLike): Input | null {
  const buf = term.buffer.active;
  if (buf.type !== "normal") return null;
  let y = buf.baseY + buf.cursorY;
  const first = buf.getLine(y);
  if (!first) return null;
  let text = first.translateToString(false, 0, buf.cursorX);
  let line = first;
  while (line.isWrapped && y > 0 && text.length < 2000) {
    y--;
    const prev = buf.getLine(y);
    if (!prev) break;
    text = prev.translateToString(false) + text;
    line = prev;
  }
  for (const [ctx, re, cont] of DB_PROMPTS) {
    const m = re.exec(text);
    if (m) return { ctx, text: text.slice(m[0].length), cont };
  }
  const m = PROMPT.exec(text);
  return m ? { ctx: "shell", text: text.slice(m.index + 2), cont: false } : null;
}

// ---------------------------------------------------------------- understanding it

/** The words of the command being typed (after the last | ; && …). The last word is the one under the cursor. */
export function wordsOf(line: string): string[] | null {
  let words: string[] = [];
  let cur = "";
  let inWord = false;
  let quote: string | null = null;
  let esc = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (esc) { cur += c; esc = false; inWord = true; continue; }
    if (quote) { if (c === quote) quote = null; else cur += c; continue; }
    if (c === "\\") { esc = true; inWord = true; continue; }
    if (c === '"' || c === "'") { quote = c; inWord = true; continue; }
    if (c === "&" && (line[i - 1] === ">" || line[i - 1] === "<" || line[i + 1] === ">")) { cur += c; inWord = true; continue; }
    if (c === "|" || c === ";" || c === "&") { words = []; cur = ""; inWord = false; continue; }
    if (c === " " || c === "\t") { if (inWord) { words.push(cur); cur = ""; inWord = false; } continue; }
    cur += c;
    inWord = true;
  }
  if (quote) return null; // inside a quoted string: no help
  words.push(cur);
  return words;
}

/** Commands that just run the next command. */
const WRAPPERS = new Set(["sudo", "time", "nohup", "nice", "command", "exec"]);
/** sudo options that take a value. */
const SUDO_VALUE = new Set(["-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t"]);

export type Help =
  | { kind: "idle" }
  | { kind: "program"; id: ProgramId; prog: Program }
  | { kind: "notfound"; cmd: string }
  | { kind: "ask"; name: string; known: boolean; res: HelpLookup | null }
  | { kind: "names"; what: NameKind; cmd: string; prefix: string; lead: string; res: NamesLookup; rows: { name: string; desc: string }[]; more: number }
  | { kind: "path"; abs: string | null; prefix: string; state: "loading" | "error" | "ready"; items: PathItem[]; more: number }
  | { kind: "start"; ctx: Ctx }
  | { kind: "sql"; ctx: SqlCtx; title: string; desc: string; note: string; rows: SqlRow[] }
  | { kind: "cmds"; typed: string; items: { name: string; d: string }[]; total: number; exact: Cmd | null;
    /** `prefix`: names that start with it; `contains`: only names that contain it ("hup" → nohup); `similar`: close spellings ("sysctl" → systemctl). */
    mode: "prefix" | "contains" | "similar" }
  | { kind: "unknown"; name: string }
  | { kind: "args"; name: string; sub: Sub | null; cmd: Cmd; word: string; subs: Sub[] | null; opts: Opt[]; used: Set<string>; hint: string | null;
    /** The command name is complete but no space has been typed yet: options show right away, and a click must add the space. */
    lead: boolean;
    /** Other commands that start with what is typed (only when `lead`). */
    others: string[];
  };

/** The spellings of an option label: "-a, --all" -> ["-a", "--all"]. */
export function spellings(label: string): string[] {
  return label.split(/,\s*/).map((a) => a.split(/[ =[]/)[0]);
}

/** An option label with its placeholders ("-aG GROUP": GROUP) in another colour, so they do not read as text to type. */
export function labelEl(label: string): HTMLElement {
  const out: (Node | string)[] = [];
  let last = 0;
  const re = /([ =])([A-Z][A-Z0-9_]*|\[[^\]]+\])(?![a-z])/g;
  for (let m = re.exec(label); m; m = re.exec(label)) {
    out.push(label.slice(last, m.index) + m[1], h("span", { class: "hp-ph", title: t("실제 값으로 바꿔 입력하는 자리입니다") }, m[2]));
    last = m.index + m[0].length;
  }
  out.push(label.slice(last));
  return h("span", {}, ...out);
}

/** What to type after `cur` to take this option: "-n NUM" -> "-n ", "--color=auto" -> "--color=auto ". */
export function optionText(label: string, cur: string): string {
  const parts = label.split(/,\s*/);
  const pick = parts.find((p) => p.split(/[ =[]/)[0].startsWith(cur)) ?? parts[0];
  const token = pick.split(/[ ]/)[0]; // keep "=value" glued
  const eq = token.indexOf("=");
  // "=N" / "=FILE" are placeholders; "=auto" is a real value
  const typed = eq >= 0 && /^[A-Z[{]/.test(token.slice(eq + 1)) ? token.slice(0, eq + 1) : token;
  const rest = typed.startsWith(cur) ? typed.slice(cur.length) : typed;
  return rest + (typed.endsWith("=") ? "" : " ");
}

function usedFlags(args: string[]): Set<string> {
  return new Set(args.filter((a) => a.startsWith("-") || /^[a-z]+$/.test(a)));
}

export function isUsed(label: string, used: Set<string>): boolean {
  return spellings(label).some((s) => used.has(s) || (/^-[A-Za-z]$/.test(s) && [...used].some((u) => /^-[A-Za-z]+$/.test(u) && u.includes(s[1]))));
}

export function analyze(input: Input | null): Help {
  if (input === null) return { kind: "idle" };
  if (input.ctx === "shell") return analyzeShell(input.text);
  const r = analyzeSql(input.ctx, input.text, input.cont);
  if (r.kind === "idle") return r;
  if (r.kind === "start") return { kind: "start", ctx: input.ctx };
  return { ...r, ctx: input.ctx };
}

/** Edit distance, stopping early once it is certain to exceed `max`. */
function editDistance(a: string, b: string, max: number): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let best = i;
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (cur[j] < best) best = cur[j];
    }
    if (best > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

/** Command names that look like what was typed (a typo or an abbreviation): "ngix" → nginx, "sysctl" → systemctl. */
export function similarNames(typed: string): string[] {
  if (typed.length < 3) return [];
  const max = typed.length <= 4 ? 1 : 2;
  const isSubsequence = (n: string) => { let i = 0; for (const c of n) if (c === typed[i]) i++; return i === typed.length; };
  const scored: [number, number, string][] = [];
  COMMANDS.forEach(([n], idx) => {
    const d = editDistance(typed, n, max);
    if (d <= max) scored.push([d, idx, n]);
    else if (typed.length >= 4 && n[0] === typed[0] && isSubsequence(n)) scored.push([max + 1, idx, n]);
  });
  return scored.sort((a, b) => a[0] - b[0] || a[1] - b[1]).slice(0, 12).map((x) => x[2]);
}

function analyzeShell(line: string | null): Help {
  if (line === null) return { kind: "idle" };
  const words = wordsOf(line);
  if (words === null) return { kind: "idle" };
  const last = words.length - 1;
  const cur = words[last];
  if (last > 0 && /^\d*[<>]+$/.test(words[last - 1])) return { kind: "idle" }; // a file name after > or <

  // skip "sudo", "sudo -u x", "time" … to find the real command
  let start = 0;
  while (start < last && WRAPPERS.has(words[start])) {
    let i = start + 1;
    if (words[start] === "sudo") while (i < last && words[i].startsWith("-")) i += SUDO_VALUE.has(words[i]) ? 2 : 1;
    if (i > last) break;
    if (i === last && cur.startsWith("-")) break; // typing an option of sudo / time itself
    start = i;
  }

  if (start === last) {
    // typing the command name itself
    if (cur === "") return { kind: "start", ctx: "shell" }; // an empty command line: suggest where to begin
    if (/[/~$.]/.test(cur[0])) return { kind: "idle" };
    const exact = COMMAND_MAP.get(cur) ?? null;
    if (exact && ((exact.o?.length ?? 0) > 0 || (exact.s?.length ?? 0) > 0)) {
      // "df" is already a whole command: show its options now instead of "df" again
      const others = COMMANDS.filter(([n]) => n !== cur && n.startsWith(cur)).map(([n]) => n);
      return { kind: "args", name: cur, sub: null, cmd: exact, word: "", subs: exact.s ? exact.s : null, opts: exact.o ?? [], used: new Set(), hint: null, lead: true, others };
    }
    const matches = COMMANDS.filter(([n]) => n.startsWith(cur)).map(([name, c]) => ({ name, d: c.d }));
    if (exact) matches.sort((a, b) => (a.name === cur ? -1 : b.name === cur ? 1 : 0));
    if (matches.length > 0) return { kind: "cmds", typed: cur, items: matches, total: matches.length, exact, mode: "prefix" };
    // nothing starts with it: names that contain it, then close spellings
    const inside = COMMANDS.filter(([n]) => n.includes(cur)).map(([name, c]) => ({ name, d: c.d }));
    if (inside.length > 0) return { kind: "cmds", typed: cur, items: inside.slice(0, 24), total: inside.length, exact: null, mode: "contains" };
    const near = similarNames(cur).map((name) => ({ name, d: COMMAND_MAP.get(name)?.d ?? "" }));
    if (near.length > 0) return { kind: "cmds", typed: cur, items: near, total: near.length, exact: null, mode: "similar" };
    return { kind: "unknown", name: cur };
  }

  const name = words[start];
  const cmd = COMMAND_MAP.get(name);
  if (!cmd) return { kind: "unknown", name };
  const args = words.slice(start + 1, last);
  const plain = args.filter((a) => !a.startsWith("-"));
  const used = usedFlags(args);

  // a subcommand (git commit, systemctl restart …)
  let sub: Sub | null = null;
  if (cmd.s && plain.length > 0) {
    sub = cmd.s.find((s) => s.n === plain[0]) ?? null;
    if (!sub) {
      const pre = cmd.s.filter((s) => s.n.startsWith(plain[0]));
      if (pre.length === 1) sub = pre[0]; // "ip a" = "ip addr"
    }
  }
  if (cmd.s && plain.length === 0 && !cur.startsWith("-")) {
    const subs = cmd.s.filter((s) => s.n.startsWith(cur));
    return { kind: "args", name, sub: null, cmd, word: cur, subs, opts: [], used, hint: subs.length === 0 ? t("목록에 없는 하위 명령") : null, lead: false, others: [] };
  }

  const pool: Opt[] = [...(sub?.o ?? []), ...(cmd.o ?? [])];
  let opts: Opt[];
  let hint: string | null = null;
  if (cur.startsWith("-") || cur.startsWith("+")) opts = pool.filter(([l]) => spellings(l).some((s) => s.startsWith(cur)));
  else if (cur === "") opts = pool;
  else {
    opts = pool.filter(([l]) => spellings(l).some((s) => !s.startsWith("-") && s.startsWith(cur)));
    if (opts.length === 0 && pool.length > 0) hint = t("-를 입력하면 옵션이 나와요");
  }
  if (pool.length === 0) hint = t("옵션: {0} ? 를 입력하면 이 서버의 도움말을 읽어 옵니다", name);
  return { kind: "args", name, sub, cmd, word: cur, subs: null, opts, used, hint, lead: false, others: [] };
}

// ---------------------------------------------------------------- the strip

/** The 운영 (everyday server work) view of an empty prompt: what to try first, in this order. Editors (nano, vi) live under their own tag. */
const STARTERS = ["ls", "cd", "pwd", "cat", "tail", "grep", "find", "mkdir", "cp", "mv", "rm", "df", "du", "free", "top", "ps", "ss", "systemctl", "journalctl", "sudo"];

export interface HelperUi {
  el: HTMLElement;
  /** Re-read the terminal (null = no terminal) and redraw soon. */
  schedule(term: TermLike | null): void;
  /** What the active server has installed (null = unknown): marks missing commands and offers install commands. */
  setTools(tools: ToolsInfo | null): void;
  refresh(): void;
}

/** The command a line really runs (after sudo & co.), and whether the last word is one of its arguments. */
function realCommand(words: string[]): { cmd: string | null; isArg: boolean; at: number } {
  const last = words.length - 1;
  let i = 0;
  while (i < last && WRAPPERS.has(words[i])) {
    i++;
    if (words[i - 1] === "sudo") while (i < last && words[i].startsWith("-")) i += SUDO_VALUE.has(words[i]) ? 2 : 1;
  }
  return { cmd: words[i] ?? null, isArg: i < last, at: i };
}

/** Looks a folder up on the connected server (null = cannot tell, e.g. a relative path without a known current folder). */
export type PathLookup = (dirPart: string) => Lookup | null;

/** Reads a command's own help on the connected server (null = no server to ask). */
export type HelpAsk = (name: string) => HelpLookup | null;

/** Group / account names of the connected server (null = no server to ask). */
export type NamesAsk = (kind: NameKind) => NamesLookup | null;

export function createHelper(insert: (text: string) => void, lookupPath: PathLookup | null = null, askHelp: HelpAsk | null = null, askNames: NamesAsk | null = null): HelperUi {
  const head = h("div", { class: "hp-head" });
  const note = h("div", { class: "hp-note muted" });
  const tagsEl = h("div", { class: "hp-tags" });
  const list = h("div", { class: "hp-list" });
  const close = h("button", { class: "hp-x", title: t("도우미 끄기 (설정에서 다시 켤 수 있어요)"), onclick: () => setHelperEnabled(false) }, "✕");
  const moreEl = h("span", { class: "hp-more muted" });
  const el = h("div", { class: "helper" }, h("div", { class: "hp-top" }, head, moreEl, close), note, tagsEl, list);
  addHelperGrip(el);
  // a mouse wheel over the (single line of) tags scrolls them sideways
  tagsEl.addEventListener("wheel", (e) => { tagsEl.scrollLeft += e.deltaY; e.preventDefault(); }, { passive: false });
  // … and dragging with the mouse slides them (a click that did not move still picks the tag)
  {
    let startX = 0, startLeft = 0, down = false, moved = false;
    tagsEl.addEventListener("pointerdown", (e) => { if (e.button !== 0) return; down = true; moved = false; startX = e.clientX; startLeft = tagsEl.scrollLeft; });
    window.addEventListener("pointermove", (e) => {
      if (!down) return;
      const dx = e.clientX - startX;
      if (!moved && Math.abs(dx) > 4) { moved = true; tagsEl.classList.add("dragging"); }
      if (moved) tagsEl.scrollLeft = startLeft - dx;
    });
    const end = () => { down = false; if (moved) setTimeout(() => { moved = false; tagsEl.classList.remove("dragging"); }, 0); };
    window.addEventListener("pointerup", end);
    window.addEventListener("pointercancel", end);
    // the click that ends a drag must not pick the tag under the pointer
    tagsEl.addEventListener("click", (e) => { if (moved) { e.stopPropagation(); e.preventDefault(); } }, true);
  }

  let term: TermLike | null = null;
  /** What the active server has installed (null = not known). */
  let tools: ToolsInfo | null = null;
  /** The last command seen at a prompt: tells vi from less when the screen alone does not. */
  let lastCommand: string | null = null;
  let raf = 0;
  let sig = "";
  /** The tag picked on the empty-prompt view (per client); null = the recommended list. */
  const picked: Record<string, string | null> = {};

  /** What to say about a command this server lacks: what it uses instead, else how to install it (null when it is there, or we do not know). */
  function lacking(name: string): { text: string | null; guess: boolean; instead: string | null; repo: string | null } | null {
    if (!tools || !tools.missing.has(name)) return null;
    const other = insteadOf(name, tools);
    if (other) return { text: null, guess: false, instead: other.text.trim(), repo: null };
    const i = installCommand(name, tools.pm, tools.root, suWord(tools), tools.os);
    return { text: i ? i.text : null, guess: i ? i.guess : false, instead: null, repo: i ? i.repo : null };
  }
  const lackTip = (name: string): string => {
    const l = lacking(name);
    if (!l) return "";
    if (l.instead) return t("\n⚠ 이 서버에는 없는 명령입니다. 대신: {0}", l.instead);
    const epel = l.repo ? t("\nEPEL 저장소가 필요합니다. 꺼져 있으면 먼저: {0}", l.repo) : "";
    return t("\n⚠ 이 서버에는 설치되어 있지 않습니다{0}", l.text ? t("\n설치: {0}{1}", l.text, l.guess ? t(" (패키지 이름은 다를 수 있어요)") : "") : "") + epel;
  };

  const lackNote = (name: string): string | null => {
    const l = lacking(name);
    if (!l) return null;
    if (l.instead) return t("⚠ 이 서버에는 없는 명령입니다 — 대신: {0}", l.instead);
    return t("⚠ 이 서버에는 설치되어 있지 않습니다{0}", l.text ? t(" — 설치: {0}", l.text) : "") + (l.repo ? t(" (EPEL 저장소 필요)") : "") + (unavailable(name, tools?.pm ?? null, tools?.os ?? null) ? t(" — 이 배포판 저장소에는 없습니다") : "");
  };

  function item(key: HTMLElement | string, desc: string, text: string, opts: { used?: boolean; title?: string; missing?: boolean } = {}): HTMLElement {
    return h("button", {
      class: `hp-item${opts.used ? " used" : ""}${opts.missing ? " missing" : ""}`,
      title: opts.title ?? desc,
      // keep the terminal focused: a click here must not steal the keyboard
      onmousedown: (e: Event) => e.preventDefault(),
      onclick: () => insert(text),
    }, h("code", { class: "hp-k" }, key), h("span", { class: "hp-d" }, desc));
  }

  function chip(ctx: Ctx, label: string, value: string | null): HTMLElement {
    return h("button", {
      class: `hp-chip${(picked[ctx] ?? null) === value ? " on" : ""}`,
      onmousedown: (e: Event) => e.preventDefault(),
      onclick: () => { picked[ctx] = value; sig = ""; render(); },
    }, label);
  }

  function render() {
    raf = 0;
    const screen = term ? readScreen(term) : null;
    const input = term && !screen ? readInput(term) : null;
    if (input && input.ctx === "shell") lastCommand = commandWord(input.text) ?? lastCommand;
    const program = screen ? detectProgram(screen, lastCommand) : null;
    let help: Help = program ? { kind: "program", id: program, prog: programFor(program, lastCommand) } : analyze(input);
    if (!program && input && input.ctx === "shell" && input.text.trim() === "" && term) {
      const nf = notFoundAbove(term);
      if (nf) help = { kind: "notfound", cmd: nf };
    }
    if (!program && input && input.ctx === "shell" && askHelp) {
      const words = wordsOf(input.text);
      const rc = words ? realCommand(words) : null;
      const name = words && rc ? askedCommand(words, rc.cmd, rc.isArg) : null;
      if (name) {
        const known = COMMAND_MAP.has(name);
        help = { kind: "ask", name, known, res: known ? askHelp(name) : null };
      }
    }
    if (!program && help.kind !== "ask" && input && input.ctx === "shell" && askNames && (help.kind === "args" || help.kind === "unknown" || help.kind === "idle" || help.kind === "cmds")) {
      const words = wordsOf(input.text);
      const rc = words ? realCommand(words) : null;
      if (words && rc && rc.cmd && rc.isArg) {
        const nw = nameWord(rc.cmd, words.slice(rc.at + 1, -1), words[words.length - 1]);
        const res = nw ? askNames(nw.kind) : null;
        if (nw && res) {
          const m = res.state === "ready" ? matchNames(nw.kind, res.entries, nw.prefix) : { rows: [], more: 0 };
          help = { kind: "names", what: nw.kind, cmd: rc.cmd, prefix: nw.prefix, lead: nw.lead, res, rows: m.rows, more: m.more };
        }
      }
    }
    if (!program && help.kind !== "ask" && help.kind !== "names" && input && input.ctx === "shell" && lookupPath && (help.kind === "args" || help.kind === "unknown" || help.kind === "idle" || help.kind === "cmds")) {
      const words = wordsOf(input.text);
      if (words) {
        const rc = realCommand(words);
        const pw = pathWord(input.text, words, rc.cmd, rc.isArg);
        const r = pw ? lookupPath(pw.dirPart) : null;
        if (pw && r) {
          const m = r.state === "ready" ? matchEntries(r.entries, pw.prefix, pw.dirsOnly) : { items: [], more: 0 };
          help = { kind: "path", abs: r.abs, prefix: pw.prefix, state: r.state, items: m.items, more: m.more };
        }
      }
    }
    const s = JSON.stringify([help.kind, help.kind === "ask" ? [help.name, help.known, help.res?.state, help.res?.state === "ready" ? help.res.text.length : help.res?.state === "error" ? help.res.message : ""] : "", help.kind === "names" ? [help.what, help.cmd, help.prefix, help.res.state, help.more, help.rows.map((r) => r.name + r.desc).join("\u0001")] : "", help.kind === "path" ? [help.abs, help.prefix, help.state, help.more, help.items.map((i) => i.name + (i.isDir ? "/" : "")).join("\u0001")] : "", help.kind === "program" ? help.id : "", help.kind === "notfound" ? help.cmd : "", tools ? [tools.pm, tools.root, [...tools.missing].join(","), tools.sbin.size] : "", "ctx" in help ? help.ctx : "", help.kind === "start" ? picked[help.ctx] ?? null : "", help.kind === "sql" ? [help.title, help.desc, help.rows.map((r) => r.k + (r.used ? "*" : "") + r.ins).join("|")] : "", "typed" in help ? help.typed : "", "word" in help ? help.word : "", "name" in help ? help.name : "", "sub" in help ? help.sub?.n : "", "lead" in help ? help.lead : "", "used" in help ? [...help.used] : ""]);
    if (s === sig) return;
    sig = s;
    list.replaceChildren();
    list.scrollTop = 0;
    note.textContent = "";
    note.classList.remove("lack");
    moreEl.textContent = "";
    head.replaceChildren();
    tagsEl.replaceChildren();
    el.classList.toggle("with-tags", help.kind === "start");
    el.classList.toggle("program", help.kind === "program");
    el.classList.toggle("help-text", help.kind === "ask" && help.res?.state === "ready" && help.res.found);

    switch (help.kind) {
      case "program":
        head.append(h("b", {}, help.prog.title), h("span", { class: "muted" }, ` — ${help.prog.desc}`));
        note.textContent = help.prog.note;
        for (const [k, d] of help.prog.rows) {
          list.append(h("div", { class: "hp-item static", title: d }, h("code", { class: "hp-k" }, k), h("span", { class: "hp-d" }, d)));
        }
        break;
      case "notfound": {
        if (tools?.sbin.has(help.cmd) && !tools.root) {
          // Installed, just in an administrator folder that an ordinary user's PATH does not include.
          head.append(h("b", {}, help.cmd), h("span", { class: "muted" }, t(" — 설치되어 있습니다. 관리자용 폴더(/usr/sbin)에 있어서 sudo 로 실행해야 합니다")));
          note.textContent = t("일반 계정의 PATH 에 /usr/sbin 이 없어서 이름만으로는 찾지 못합니다");
          const su = suWord(tools);
          list.append(item(su, `${su} ${help.cmd}`, `${su} ${help.cmd} `, { title: t("{0}\n클릭하면 입력됩니다", `${su} ${help.cmd}`) }));
          break;
        }
        const other = insteadOf(help.cmd, tools);
        if (other) {
          head.append(h("b", {}, help.cmd), h("span", { class: "muted" }, t(" — 이 서버에는 없는 명령입니다")));
          note.textContent = tools?.os ?? "";
          list.append(item(t("대신"), other.text.trim(), other.text, { title: t("{0}\n클릭하면 입력됩니다", other.text.trim()) }));
          break;
        }
        const i = installCommand(help.cmd, tools?.pm ?? null, tools?.root ?? false, suWord(tools), tools?.os ?? null);
        head.append(h("b", {}, help.cmd), h("span", { class: "muted" }, t(" — 이 서버에 설치되어 있지 않은 명령입니다")));
        if (unavailable(help.cmd, tools?.pm ?? null, tools?.os ?? null)) {
          note.textContent = [tools?.os, t("이 배포판 저장소에는 없습니다")].filter(Boolean).join(" · ");
          break;
        }
        note.textContent = [tools?.os, i?.guess ? t("패키지 이름은 다를 수 있어요") : "", i?.repo ? t("EPEL 저장소가 꺼져 있으면 ① 먼저") : ""].filter(Boolean).join(" · ");
        if (i?.repo) list.append(item(t("① 저장소"), i.repo, i.repo, { title: t("{0}\n클릭하면 입력됩니다 (Enter로 실행)", i.repo) }));
        if (i) {
          list.append(item(i.repo ? t("② 설치") : t("설치"), i.text, i.text, { title: t("{0}\n클릭하면 입력됩니다 (Enter로 실행)", i.text) }));
        } else {
          for (const [pm, text] of [["apt", "Debian·Ubuntu"], ["dnf", "Fedora·RHEL"], ["pacman", "Arch"], ["apk", "Alpine"]] as const) {
            const c = installCommand(help.cmd, pm, false)!;
            list.append(item(pm, `${c.text}  (${text})`, c.text, { title: c.text }));
          }
        }
        break;
      }
      case "idle":
        head.append(h("b", {}, t("리눅스 도우미")));
        note.textContent = t("프롬프트에서 명령어를 입력하면 설명이 나옵니다");
        break;
      case "start": {
        const tag = picked[help.ctx] ?? null;
        if (help.ctx === "shell") {
          tagsEl.append(chip("shell", t("운영"), null), ...TAGS.map((t) => chip("shell", t, t)), chip("shell", SEC_TAG, SEC_TAG));
          if (tag === SEC_TAG) {
            head.append(h("b", {}, `#${SEC_TAG}`), h("span", { class: "muted" }, t(" 보안 설정이 들어 있는 파일·폴더 {0}곳 — 누르면 내용을 보는 명령이 입력됩니다", SEC_PATHS.length)));
            for (const sp of SEC_PATHS) list.append(item(sp.p, sp.d, sp.v + " ", { title: t("{0}\n{1}\n\n{2}\n\n입력되는 명령: {3}", sp.p, sp.d, sp.t, sp.v) }));
            break;
          }
          head.append(h("b", {}, tag === null ? t("운영에 자주 쓰는 명령어") : `#${tag}`), h("span", { class: "muted" }, tag === null ? "" : t(" {0}개", commandsWithTag(tag).length)));
          // the first view names what this server uses (rc-service on Alpine, not systemctl)
          const names = tag === null ? [...new Set(STARTERS.map((n) => insteadOf(n, tools)?.cmd ?? n))] : commandsWithTag(tag);
          for (const n of names) {
            const c = COMMAND_MAP.get(n);
            if (!c) continue;
            const tags = tagsOf(n).map((t) => `#${t}`).join(" ");
            list.append(item(n, c.d, n + " ", { title: `${c.d}${c.ex ? t("\n예) {0}", c.ex) : ""}\n${tags}${lackTip(n)}`, missing: lacking(n) !== null }));
          }
        } else {
          const ctx: SqlCtx = help.ctx;
          const items = tag === null ? sqlStarters(ctx) : sqlWithTag(ctx, tag);
          head.append(h("b", {}, tag === null ? t("{0} 자주 쓰는 명령", SQL_NAME[ctx]) : `${SQL_NAME[ctx]} #${tag}`), h("span", { class: "muted" }, tag === null ? "" : t(" {0}개", items.length)));
          tagsEl.append(chip(ctx, t("운영"), null), ...sqlTags(ctx).map((t) => chip(ctx, t, t)));
          for (const it of items) list.append(item(it.k, it.d, it.ins, { title: `${it.d}${it.ex ? t("\n예) {0}", it.ex) : ""}` }));
        }
        break;
      }
      case "sql": {
        head.append(h("b", {}, help.title), h("span", { class: "muted" }, help.desc === "" ? "" : help.title.startsWith("“") ? ` ${help.desc}` : ` — ${help.desc}`));
        note.textContent = help.note;
        for (const r of help.rows) {
          const key = h("span", {}, h("b", {}, r.k.slice(0, r.hl)), r.k.slice(r.hl));
          list.append(item(key, r.used ? t("{0}  (이미 입력함)", r.d) : r.d, r.ins, { used: r.used, title: r.d }));
        }
        break;
      }
      case "ask": {
        head.append(h("b", {}, help.name), h("span", { class: "muted" }, t(" — 이 서버에서 읽은 도움말")));
        const r = help.res;
        if (!help.known) note.textContent = t("도우미 목록에 있는 명령만 읽어 옵니다. 직접: ") + help.name + " --help";
        else if (!r || r.state === "loading") note.textContent = t("서버에서 읽는 중…");
        else if (r.state === "error") note.textContent = t("읽지 못했습니다: ") + r.message;
        else if (!r.found) note.textContent = t("이 서버에는 {0} 이(가) 없거나 도움말을 내지 않습니다", help.name);
        else {
          const how = r.kind === "builtin" ? t("셸 내장 명령의 help") : r.kind === "man" ? t("매뉴얼(man)") : `${help.name} ${r.kind === "h" ? "-h" : "--help"}`;
          note.textContent = t("{0} 의 출력입니다 — ? 를 지우면 원래대로", how);
          list.append(h("pre", { class: "hp-pre" }, r.text));
        }
        break;
      }
      case "names": {
        const grp = help.what === "group";
        head.append(h("b", {}, grp ? t("이 서버의 그룹") : t("이 서버의 계정")), h("span", { class: "muted" }, ` — ${help.cmd}`));
        const r = help.res;
        if (r.state === "loading") note.textContent = t("서버에서 읽는 중…");
        else if (r.state === "error") note.textContent = t("읽지 못했습니다: ") + r.message;
        else if (help.rows.length === 0) note.textContent = help.prefix ? t("“{0}” 로 시작하는 이름이 없습니다", help.prefix) : t("목록이 비어 있습니다");
        else note.textContent = grp ? t("눌러서 이어 쓰기 — 자리표시자(GROUP)는 실제 그룹 이름으로 바꿔 입력하는 것입니다") : t("눌러서 이어 쓰기");
        for (const row of help.rows) {
          const key = h("span", {}, h("b", {}, row.name.slice(0, help.prefix.length)), row.name.slice(help.prefix.length));
          list.append(item(key, row.desc, row.name.slice(help.prefix.length) + " ", { title: `${row.name}\n${row.desc}` }));
        }
        if (help.more > 0) moreEl.textContent = t("…외 {0}개 (더 입력하면 줄어듭니다)", help.more);
        break;
      }
      case "path": {
        head.append(h("b", {}, help.abs ?? "~"), h("span", { class: "muted" }, t(" — 이 서버의 폴더")));
        if (help.state === "loading") note.textContent = t("불러오는 중…");
        else if (help.state === "error") note.textContent = t("없는 폴더이거나 읽을 수 없습니다");
        else if (help.items.length === 0) note.textContent = help.prefix ? t("“{0}” 로 시작하는 것이 없습니다", help.prefix) : t("비어 있습니다");
        else note.textContent = t("눌러서 이어 쓰기 — 폴더는 / 까지 입력됩니다");
        for (const it of help.items) {
          const key = h("span", {}, h("b", {}, it.name.slice(0, help.prefix.length)), it.name.slice(help.prefix.length) + (it.isDir ? "/" : ""));
          list.append(item(key, it.isDir ? t("폴더") : it.isLink ? t("링크") : t("파일"), completion(it.name, help.prefix, it.isDir), { title: `${help.abs === "/" ? "" : help.abs}/${it.name}` }));
        }
        if (help.more > 0) moreEl.textContent = t("…외 {0}개 (더 입력하면 줄어듭니다)", help.more);
        break;
      }
      case "unknown":
        head.append(h("b", {}, help.name), h("span", { class: "muted" }, t(" — 도우미 목록에 없는 명령")));
        note.textContent = `man ${help.name} · ${help.name} --help`;
        break;
      case "cmds": {
        if (help.exact) {
          head.append(h("b", {}, help.typed), h("span", { class: "muted" }, ` — ${help.exact.d}`));
          note.textContent = lackNote(help.typed) ?? (help.exact.ex ? t("예) {0}", help.exact.ex) : "");
          if (lacking(help.typed)) note.classList.add("lack");
        } else {
          const what = help.mode === "prefix" ? t(" 로 시작하는 명령어 {0}개", help.total) : help.mode === "contains" ? t(" 이(가) 들어간 명령어 {0}개", help.total) : t(" 와 비슷한 명령어 {0}개", help.total);
          head.append(h("b", {}, `“${help.typed}”`), h("span", { class: "muted" }, what));
          if (help.mode !== "prefix") note.textContent = t("눌러서 고르면 입력한 글자를 지우고 그 명령으로 바꿉니다");
        }
        for (const it of help.items) {
          const at = help.mode === "contains" ? it.name.indexOf(help.typed) : 0;
          const key = help.mode === "similar"
            ? h("span", {}, it.name)
            : h("span", {}, it.name.slice(0, at), h("b", {}, it.name.slice(at, at + help.typed.length)), it.name.slice(at + help.typed.length));
          // not a prefix: the typed letters are erased first (backspaces), then the whole name is typed
          const text = help.mode === "prefix" ? it.name.slice(help.typed.length) + " " : "\x7f".repeat(help.typed.length) + it.name + " ";
          list.append(item(key, it.d, text, { title: `${it.d}\n${tagsOf(it.name).map((t) => `#${t}`).join(" ")}${lackTip(it.name)}`, missing: lacking(it.name) !== null }));
        }
        break;
      }
      case "args": {
        const title = help.sub ? `${help.name} ${help.sub.n}` : help.name;
        head.append(h("b", {}, title), h("span", { class: "muted" }, ` — ${help.sub ? help.sub.d : help.cmd.d}`));
        note.textContent = lackNote(help.name) ?? help.hint ?? (help.cmd.ex && !help.sub ? t("예) {0}", help.cmd.ex) : "");
        if (lacking(help.name)) note.classList.add("lack");
        const lead = help.lead ? " " : ""; // the space the user has not typed yet
        for (const sb of help.subs ?? []) {
          list.append(item(h("span", {}, h("b", {}, sb.n.slice(0, help.word.length)), sb.n.slice(help.word.length)), sb.d, lead + sb.n.slice(help.word.length) + " "));
        }
        for (const [label, desc] of help.opts) {
          const used = isUsed(label, help.used);
          list.append(item(labelEl(label), used ? t("{0}  (이미 입력함)", desc) : desc, lead + optionText(label, help.word), { used, title: desc }));
        }
        if (help.others.length > 0) moreEl.textContent = t("다른 후보: {0}{1}", help.others.slice(0, 5).join(", "), help.others.length > 5 ? " …" : "");
        break;
      }
    }
  }

  function setTools(t: ToolsInfo | null) {
    tools = t;
    sig = "";
    schedule(term);
  }

  function schedule(t: TermLike | null) {
    term = t;
    if (!helperEnabled()) return;
    if (raf === 0) raf = requestAnimationFrame(render);
  }

  return { el, schedule, setTools, refresh: () => { sig = ""; schedule(term); } };
}
