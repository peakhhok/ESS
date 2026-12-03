// "Linux helper": a strip under the terminal that explains the command (and its options) being typed.
//
// It never tracks keystrokes. It reads what is on the terminal screen: the line the cursor is on, cut at
// the cursor, minus the prompt (text up to the first "$ ", "# ", "% " …). That way history, Tab completion
// and editing all just work, and a password prompt (which echoes nothing) shows nothing.
import { COMMANDS, COMMAND_MAP, type Cmd, type Opt, type Sub } from "./cmd-help";
import { h } from "./util";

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
    type: string; baseY: number; cursorY: number; cursorX: number;
    getLine(y: number): { isWrapped: boolean; translateToString(trimRight?: boolean, start?: number, end?: number): string } | undefined;
  } };
}

const PROMPT = /[$#%❯➜»] /;

/** What has been typed after the prompt on the cursor's line; null when no prompt is in sight. */
export function typedText(term: TermLike): string | null {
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
  const m = PROMPT.exec(text);
  return m ? text.slice(m.index + 2) : null;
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
  | { kind: "start" }
  | { kind: "cmds"; typed: string; items: { name: string; d: string }[]; total: number; exact: Cmd | null }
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

export function analyze(line: string | null): Help {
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
    if (cur === "") return { kind: "start" }; // an empty command line: suggest where to begin
    if (/[/~$.]/.test(cur[0])) return { kind: "idle" };
    const exact = COMMAND_MAP.get(cur) ?? null;
    if (exact && ((exact.o?.length ?? 0) > 0 || (exact.s?.length ?? 0) > 0)) {
      // "df" is already a whole command: show its options now instead of "df" again
      const others = COMMANDS.filter(([n]) => n !== cur && n.startsWith(cur)).map(([n]) => n);
      return { kind: "args", name: cur, sub: null, cmd: exact, word: "", subs: exact.s ? exact.s : null, opts: exact.o ?? [], used: new Set(), hint: null, lead: true, others };
    }
    const matches = COMMANDS.filter(([n]) => n.startsWith(cur)).map(([name, c]) => ({ name, d: c.d }));
    if (exact) matches.sort((a, b) => (a.name === cur ? -1 : b.name === cur ? 1 : 0));
    if (matches.length === 0) return { kind: "unknown", name: cur };
    return { kind: "cmds", typed: cur, items: matches, total: matches.length, exact };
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
    return { kind: "args", name, sub: null, cmd, word: cur, subs, opts: [], used, hint: subs.length === 0 ? "목록에 없는 하위 명령이에요" : null, lead: false, others: [] };
  }

  const pool: Opt[] = [...(sub?.o ?? []), ...(cmd.o ?? [])];
  let opts: Opt[];
  let hint: string | null = null;
  if (cur.startsWith("-") || cur.startsWith("+")) opts = pool.filter(([l]) => spellings(l).some((s) => s.startsWith(cur)));
  else if (cur === "") opts = pool;
  else {
    opts = pool.filter(([l]) => spellings(l).some((s) => !s.startsWith("-") && s.startsWith(cur)));
    if (opts.length === 0 && pool.length > 0) hint = "파일·값을 입력하는 중이에요. -를 입력하면 옵션이 나와요";
  }
  if (pool.length === 0) hint = `이 명령의 옵션은 ${name} --help 또는 man ${name} 으로 볼 수 있어요`;
  return { kind: "args", name, sub, cmd, word: cur, subs: null, opts, used, hint, lead: false, others: [] };
}

// ---------------------------------------------------------------- the strip

/** What a beginner may want to try first, in this order (the strip shows as many as fit). */
const STARTERS = ["ls", "cd", "pwd", "cat", "nano", "mkdir", "cp", "mv", "rm", "grep", "find", "df", "free", "top", "ps", "sudo", "systemctl", "tail", "git", "ssh"];

const START_TEXT = "명령어를 클릭하면 입력돼요(Enter로 실행). 앞글자를 입력하면 후보가 좁혀지고, 이름을 다 입력하면 옵션 설명이 나와요.";
const IDLE_TEXT = "명령어의 앞글자를 입력해 보세요 (예: c → cd, cp, cat …). 명령어 뒤에 공백을 입력하면 옵션 설명이 나와요. 항목을 클릭하면 입력됩니다.";

export interface HelperUi {
  el: HTMLElement;
  /** Re-read the terminal (null = no terminal) and redraw soon. */
  schedule(term: TermLike | null): void;
  refresh(): void;
}

export function createHelper(insert: (text: string) => void): HelperUi {
  const head = h("div", { class: "hp-head" });
  const note = h("div", { class: "hp-note muted" });
  const list = h("div", { class: "hp-list" });
  const close = h("button", { class: "hp-x", title: "도우미 끄기 (설정에서 다시 켤 수 있어요)", onclick: () => setHelperEnabled(false) }, "✕");
  const moreEl = h("span", { class: "hp-more muted" });
  const el = h("div", { class: "helper" }, h("div", { class: "hp-top" }, head, moreEl, close), note, list);

  let term: TermLike | null = null;
  let raf = 0;
  let sig = "";

  function item(key: HTMLElement | string, desc: string, text: string, opts: { used?: boolean; title?: string } = {}): HTMLElement {
    return h("button", {
      class: `hp-item${opts.used ? " used" : ""}`,
      title: opts.title ?? desc,
      // keep the terminal focused: a click here must not steal the keyboard
      onmousedown: (e: Event) => e.preventDefault(),
      onclick: () => insert(text),
    }, h("code", { class: "hp-k" }, key), h("span", { class: "hp-d" }, desc));
  }

  function capacity(): number {
    const w = el.clientWidth;
    const cols = w > 0 ? Math.min(3, Math.max(1, Math.floor(w / 300))) : 2;
    return cols * 4;
  }

  function more(shown: number, total: number) {
    moreEl.textContent = total > shown ? `… 외 ${total - shown}개 (더 입력하면 좁혀져요)` : "";
  }

  function render() {
    raf = 0;
    const help = analyze(term ? typedText(term) : null);
    const cap = capacity();
    const s = JSON.stringify([help.kind, "typed" in help ? help.typed : "", "word" in help ? help.word : "", "name" in help ? help.name : "", "sub" in help ? help.sub?.n : "", "lead" in help ? help.lead : "", "used" in help ? [...help.used] : "", cap]);
    if (s === sig) return;
    sig = s;
    list.replaceChildren();
    note.textContent = "";
    moreEl.textContent = "";
    head.replaceChildren();

    switch (help.kind) {
      case "idle":
        head.append(h("b", {}, "💡 리눅스 도우미"));
        note.textContent = IDLE_TEXT;
        break;
      case "start": {
        head.append(h("b", {}, "💡 처음이라면 이 명령부터 해 보세요"));
        note.textContent = START_TEXT;
        const shown = STARTERS.slice(0, cap);
        for (const n of shown) {
          const c = COMMAND_MAP.get(n);
          if (c) list.append(item(n, c.d, n + " ", { title: c.ex ? `${c.d}\n예) ${c.ex}` : c.d }));
        }
        more(shown.length, STARTERS.length);
        break;
      }
      case "unknown":
        head.append(h("b", {}, help.name), h("span", { class: "muted" }, " — 도우미 목록에 없는 명령이에요"));
        note.textContent = `설명서: man ${help.name} · 간단 도움말: ${help.name} --help (직접 만든 스크립트나 새 프로그램일 수 있어요)`;
        break;
      case "cmds": {
        const shown = help.items.slice(0, cap);
        if (help.exact) {
          head.append(h("b", {}, help.typed), h("span", { class: "muted" }, ` — ${help.exact.d}`));
          note.textContent = help.exact.ex ? `예) ${help.exact.ex}` : "공백을 입력하면 옵션 설명이 나와요";
        } else {
          head.append(h("b", {}, `“${help.typed}”`), h("span", { class: "muted" }, ` 로 시작하는 명령어 ${help.total}개`));
          note.textContent = "클릭하면 나머지 글자가 입력돼요";
        }
        for (const it of shown) {
          const key = h("span", {}, h("b", {}, it.name.slice(0, help.typed.length)), it.name.slice(help.typed.length));
          list.append(item(key, it.d, it.name.slice(help.typed.length) + " "));
        }
        more(shown.length, help.total);
        break;
      }
      case "args": {
        const title = help.sub ? `${help.name} ${help.sub.n}` : help.name;
        head.append(h("b", {}, title), h("span", { class: "muted" }, ` — ${help.sub ? help.sub.d : help.cmd.d}`));
        note.textContent = help.hint ?? (help.cmd.ex && !help.sub ? `예) ${help.cmd.ex}` : help.subs ? "하위 명령을 골라 보세요" : "");
        let n = 0;
        const total = (help.subs?.length ?? 0) + help.opts.length;
        const lead = help.lead ? " " : ""; // the space the user has not typed yet
        for (const sb of help.subs ?? []) {
          if (n >= cap) break;
          list.append(item(h("span", {}, h("b", {}, sb.n.slice(0, help.word.length)), sb.n.slice(help.word.length)), sb.d, lead + sb.n.slice(help.word.length) + " "));
          n++;
        }
        for (const [label, desc] of help.opts) {
          if (n >= cap) break;
          const used = isUsed(label, help.used);
          list.append(item(label, used ? `${desc}  (이미 입력함)` : desc, lead + optionText(label, help.word), { used, title: desc }));
          n++;
        }
        more(n, total);
        if (help.others.length > 0) {
          const o = `다른 후보: ${help.others.slice(0, 5).join(", ")}${help.others.length > 5 ? " …" : ""}`;
          moreEl.textContent = moreEl.textContent ? `${o} · ${moreEl.textContent.replace(/^… /, "")}` : o;
        }
        break;
      }
    }
  }

  function schedule(t: TermLike | null) {
    term = t;
    if (!helperEnabled()) return;
    if (raf === 0) raf = requestAnimationFrame(render);
  }

  // a resize changes how many rows fit
  new ResizeObserver(() => { sig = ""; if (helperEnabled() && raf === 0) raf = requestAnimationFrame(render); }).observe(el);

  return { el, schedule, refresh: () => { sig = ""; schedule(term); } };
}
