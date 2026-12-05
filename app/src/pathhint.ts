// Path suggestions for the Linux helper: while a path is being typed (/e → /etc, /etc/ → what is in
// it), the helper lists what is really on the connected server. Names only, read through the same
// SFTP channel the directory panel uses; nothing is sent to the terminal until a row is clicked.

import { api, type FileEntry } from "./api";

export interface PathWord {
  /** What was typed up to and including the last "/" ("/etc/", "~/", "./a/", "" for a bare word). */
  dirPart: string;
  /** The part being typed after it. */
  prefix: string;
  /** Only folders make sense here (cd). */
  dirsOnly: boolean;
}

/** Commands whose plain words are folders. */
const DIR_CMDS = new Set(["cd", "pushd", "rmdir"]);
/** Commands whose plain words are usually files or folders in the current folder. */
const FILE_CMDS = new Set(["ls", "ll", "cat", "less", "more", "nano", "vi", "vim", "tail", "head", "cp", "mv", "rm", "mkdir", "chmod", "chown", "tar", "unzip", "stat", "file", "du", "wc", "touch", "source", "diff", "ln", "scp", "rsync"]);

/**
 * The path under the cursor, if the last word is one. `cmd` is the real command (after sudo & co.);
 * `isArg` says the word is one of its arguments (not the command name itself).
 */
export function pathWord(text: string, words: string[], cmd: string | null, isArg: boolean): PathWord | null {
  const last = words[words.length - 1] ?? "";
  // quotes, variables and globs are not completed
  const raw = text.slice(text.search(/\S*$/));
  if (/['"$*?`]/.test(raw) || last.startsWith("-")) return null;
  const dirsOnly = cmd !== null && DIR_CMDS.has(cmd);
  const slash = last.lastIndexOf("/");
  if (slash >= 0) return { dirPart: last.slice(0, slash + 1), prefix: last.slice(slash + 1), dirsOnly };
  if (isArg && last !== "" && cmd !== null && (DIR_CMDS.has(cmd) || FILE_CMDS.has(cmd))) return { dirPart: "", prefix: last, dirsOnly };
  return null;
}

/** `a/b/../c` → `a/c`; always absolute (the input is). */
function normalize(p: string): string {
  const out: string[] = [];
  for (const seg of p.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return "/" + out.join("/");
}

/** The absolute folder `dirPart` means; null when it cannot be known yet (no home / no current folder). */
export function resolveDir(dirPart: string, cwd: string | null, home: string | null): string | null {
  if (dirPart === "") return cwd ? normalize(cwd) : null;
  if (dirPart.startsWith("/")) return normalize(dirPart);
  if (dirPart.startsWith("~/")) return home ? normalize(home + "/" + dirPart.slice(2)) : null;
  if (dirPart.startsWith("~")) return null; // ~user/
  return cwd ? normalize(cwd + "/" + dirPart) : null;
}

export interface PathItem { name: string; isDir: boolean; isLink: boolean }

/** What matches the typed prefix: folders first, then files, each in name order. Dot-files only when asked for. */
export function matchEntries(entries: FileEntry[], prefix: string, dirsOnly: boolean, limit = 80): { items: PathItem[]; more: number } {
  const wantHidden = prefix.startsWith(".");
  const all = entries
    .filter((e) => e.name.startsWith(prefix) && (wantHidden || !e.name.startsWith(".")))
    .filter((e) => !dirsOnly || e.is_dir)
    .map((e) => ({ name: e.name, isDir: e.is_dir, isLink: e.is_symlink }))
    .sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : a.isDir ? -1 : 1));
  return { items: all.slice(0, limit), more: Math.max(0, all.length - limit) };
}

/** What is typed for a click: the rest of the name, shell-escaped, then "/" for a folder or a space. */
export function completion(name: string, prefix: string, isDir: boolean): string {
  const rest = name.slice(prefix.length).replace(/[^A-Za-z0-9_./+@%:,=~-]/g, (c) => "\\" + c);
  return rest + (isDir ? "/" : " ");
}

export type Lookup =
  | { state: "loading"; abs: string | null }
  | { state: "error"; abs: string }
  | { state: "ready"; abs: string; entries: FileEntry[] };

interface Cached { at: number; entries?: FileEntry[]; error?: boolean; loading: boolean }
interface PerServer { browser: Promise<{ id: string; home: string }> | null; home: string | null; dirs: Map<string, Cached> }

const FRESH_MS = 8000;
const MAX_DIRS = 200;

/** One lazily opened read-only channel per server, and a short-lived cache of folder listings. */
export class DirLister {
  private servers = new Map<string, PerServer>();
  constructor(private onChange: () => void) {}

  private of(serverId: string): PerServer {
    let s = this.servers.get(serverId);
    if (!s) { s = { browser: null, home: null, dirs: new Map() }; this.servers.set(serverId, s); }
    return s;
  }

  private open(serverId: string, s: PerServer): Promise<{ id: string; home: string }> {
    if (!s.browser) {
      s.browser = api.browserOpen(serverId).then((b) => { s.home = b.home; return b; });
      s.browser.catch(() => { s.browser = null; });
    }
    return s.browser;
  }

  /** Forget a server (its terminal is gone): closes the channel. */
  forget(serverId: string) {
    const s = this.servers.get(serverId);
    this.servers.delete(serverId);
    void s?.browser?.then((b) => api.browserClose(b.id)).catch(() => {});
  }

  lookup(serverId: string, dirPart: string, cwd: string | null): Lookup | null {
    const s = this.of(serverId);
    const abs = resolveDir(dirPart, cwd, s.home);
    if (abs === null) {
      if (dirPart.startsWith("~") && s.home === null) { void this.open(serverId, s).then(() => this.onChange()).catch(() => {}); return { state: "loading", abs: null }; }
      return null;
    }
    const c = s.dirs.get(abs);
    const now = Date.now();
    if (c && !c.loading && now - c.at >= FRESH_MS) c.loading = true, void this.fetch(serverId, s, abs, c);
    if (c) return c.entries ? { state: "ready", abs, entries: c.entries } : c.error ? { state: "error", abs } : { state: "loading", abs };
    if (s.dirs.size >= MAX_DIRS) s.dirs.delete(s.dirs.keys().next().value as string);
    const fresh: Cached = { at: now, loading: true };
    s.dirs.set(abs, fresh);
    void this.fetch(serverId, s, abs, fresh);
    return { state: "loading", abs };
  }

  private async fetch(serverId: string, s: PerServer, abs: string, c: Cached) {
    try {
      const b = await this.open(serverId, s);
      const l = await api.browserList(b.id, abs);
      c.entries = l.entries;
      c.error = false;
    } catch {
      // a dead channel is reopened next time; a missing / unreadable folder just shows as such
      s.browser = null;
      if (!c.entries) c.error = true;
    } finally {
      c.loading = false;
      c.at = Date.now();
      this.onChange();
    }
  }
}
