// "basename ?" in the helper: read the command's own help (`--help`, the manual page …) from the
// connected server and show it. Only commands the helper knows are asked for, one short read-only
// command each; results are kept for the session.

import { api } from "./api";

import { t } from "./i18n";
export type HelpLookup =
  | { state: "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; found: boolean; kind: string; text: string };

/** The command a typed line asks about: `basename ?` or `basename?`. null when it asks nothing. */
export function askedCommand(words: string[], cmd: string | null, isArg: boolean): string | null {
  const last = words[words.length - 1] ?? "";
  if (isArg && last === "?" && cmd) return cmd;
  if (!isArg && last.length > 1 && last.endsWith("?")) {
    const n = last.slice(0, -1);
    if (/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(n)) return n;
  }
  return null;
}

export class HelpReader {
  private cache = new Map<string, HelpLookup>();
  constructor(private onChange: () => void) {}

  lookup(serverId: string, name: string): HelpLookup {
    const key = `${serverId}\u0001${name}`;
    const hit = this.cache.get(key);
    if (hit && hit.state !== "error") return hit;
    if (hit?.state === "error") return hit; // retried only when the question is asked again after a change of word
    this.cache.set(key, { state: "loading" });
    void api.commandHelp(serverId, name).then(
      (r) => { this.cache.set(key, { state: "ready", found: r.found, kind: r.kind, text: r.text }); this.onChange(); },
      (e) => { this.cache.set(key, { state: "error", message: typeof e === "string" ? e : (e?.message ?? t("읽지 못했습니다")) }); this.onChange(); },
    );
    return { state: "loading" };
  }

  /** Forget the failures (a reconnect may fix them). */
  retry() {
    for (const [k, v] of this.cache) if (v.state === "error") this.cache.delete(k);
  }
}
