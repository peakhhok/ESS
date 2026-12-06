// Folder compare (read-only): which names are only on one side, which differ and which are the same.
// Pure functions; files.ts paints the result. Nothing here touches a file.

/** What the compare needs to know about one entry (server and PC entries both fit). */
export interface CmpEntry {
  name: string;
  is_dir: boolean;
  is_symlink: boolean;
  size: number;
  /** Unix seconds. */
  modified: number | null;
}

/** Modified times closer than this (seconds) count as equal (SFTP and Windows round differently). */
export const MTIME_TOLERANCE = 2;

export type Side = "server" | "local";

export interface Verdict {
  kind: "only" | "diff" | "same";
  /** `only`: the side that has it. */
  only?: Side;
  /** `diff`: the side with the later modified time (null = unknown or about equal). */
  newer?: Side | null;
  /** `diff`: what differs. */
  why?: "size" | "time" | "kind" | "content";
  /** The content was compared by SHA-256 (the verdict is about the content). */
  hashed?: boolean;
}

/** Folders first, then by name (case-insensitive) - the order both panels list in. */
export function byName(a: { name: string; is_dir: boolean }, b: { name: string; is_dir: boolean }): number {
  if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
  const la = a.name.toLowerCase();
  const lb = b.name.toLowerCase();
  return la < lb ? -1 : la > lb ? 1 : a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

/** Which side is newer, going by the modified times (null when unknown or within the tolerance). */
export function newerSide(server: CmpEntry, local: CmpEntry): Side | null {
  if (server.modified === null || local.modified === null) return null;
  const d = server.modified - local.modified;
  if (Math.abs(d) <= MTIME_TOLERANCE) return null;
  return d > 0 ? "server" : "local";
}

/** The verdict for a name that both sides have, from size and modified time alone. */
export function compareEntry(server: CmpEntry, local: CmpEntry): Verdict {
  if (server.is_dir !== local.is_dir) return { kind: "diff", newer: null, why: "kind" };
  if (server.is_dir) return { kind: "same" }; // folders match by name only
  const newer = newerSide(server, local);
  if (server.size !== local.size) return { kind: "diff", newer, why: "size" };
  if (newer) return { kind: "diff", newer, why: "time" };
  return { kind: "same" };
}

/** Compare two listings by name (not recursive). */
export function compareLists(server: CmpEntry[], local: CmpEntry[]): Map<string, Verdict> {
  const out = new Map<string, Verdict>();
  const l = new Map(local.map((e) => [e.name, e]));
  for (const s of server) {
    const o = l.get(s.name);
    out.set(s.name, o ? compareEntry(s, o) : { kind: "only", only: "server" });
  }
  const sNames = new Set(server.map((e) => e.name));
  for (const o of local) if (!sNames.has(o.name)) out.set(o.name, { kind: "only", only: "local" });
  return out;
}

/** Names whose content can be compared by hash: plain files on both sides with the same size. Those that
 *  already differ come first, so the limit on the number of files costs the least. */
export function hashCandidates(server: CmpEntry[], local: CmpEntry[], verdicts: Map<string, Verdict>): string[] {
  const l = new Map(local.map((e) => [e.name, e]));
  const names = server
    .filter((s) => {
      const o = l.get(s.name);
      return !!o && !s.is_dir && !o.is_dir && !s.is_symlink && !o.is_symlink && s.size === o.size;
    })
    .map((s) => s.name);
  const rank = (n: string) => (verdicts.get(n)?.kind === "diff" ? 0 : 1);
  return names.sort((a, b) => rank(a) - rank(b));
}

export interface HashPair {
  name: string;
  verdict: "same" | "different" | "unknown";
  /** Why a file was not hashed (a code from the backend). */
  note: string | null;
}

/** Fold the hash verdicts into the metadata verdicts. Returns how many files could not be hashed, by reason. */
export function applyHashes(verdicts: Map<string, Verdict>, server: CmpEntry[], local: CmpEntry[], pairs: HashPair[]): Map<string, number> {
  const s = new Map(server.map((e) => [e.name, e]));
  const l = new Map(local.map((e) => [e.name, e]));
  const notDone = new Map<string, number>();
  for (const p of pairs) {
    const a = s.get(p.name);
    const b = l.get(p.name);
    if (!a || !b) continue;
    if (p.verdict === "same") verdicts.set(p.name, { kind: "same", hashed: true });
    else if (p.verdict === "different") verdicts.set(p.name, { kind: "diff", newer: newerSide(a, b), why: "content", hashed: true });
    else notDone.set(p.note ?? "unreadable", (notDone.get(p.note ?? "unreadable") ?? 0) + 1);
  }
  return notDone;
}

export interface Counts {
  diff: number;
  only: number;
  same: number;
}
export function countVerdicts(verdicts: Map<string, Verdict>): Counts {
  const c: Counts = { diff: 0, only: 0, same: 0 };
  for (const v of verdicts.values()) c[v.kind]++;
  return c;
}

/** A value that changes whenever a listing's names, kinds, sizes or times do. */
export function listSig(entries: CmpEntry[]): string {
  return entries.map((e) => `${e.name}\u0000${e.is_dir ? 1 : 0}\u0000${e.size}\u0000${e.modified ?? ""}`).join("\n");
}
