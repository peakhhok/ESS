// Group and account names for the Linux helper: after `usermod -aG` it lists the groups that really
// exist on the connected server (read-only, `getent group`), and `su` / `passwd` / `userdel` … list the
// accounts. Only names are shown; nothing is typed until a row is clicked.

import { api } from "./api";
import { t } from "./i18n";

export type NameKind = "group" | "user";
export interface NameEntry { name: string; id: number; detail: string }
export type NamesLookup =
  | { state: "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; entries: NameEntry[] };

export interface NameWord {
  kind: NameKind;
  /** What is typed of the name (after a comma in a `-G a,b` list). */
  prefix: string;
  /** What stands before it in the same word ("a," in `-G a,b`), kept as it is. */
  lead: string;
}

/** Commands whose first plain word is an account / a group. */
const USER_FIRST = new Set(["su", "passwd", "userdel", "deluser", "chage", "id", "groups", "finger", "chsh", "loginctl-user"]);
const GROUP_FIRST = new Set(["groupdel", "groupmod", "delgroup", "newgrp", "chgrp", "getent-group"]);
/** Of those, the ones that list the names right at the empty word; the others show their options first and list names once a letter is typed. */
const NAMES_AT_ONCE = new Set(["su", "passwd", "userdel", "deluser", "groupdel", "groupmod", "delgroup", "newgrp", "chgrp"]);
/** usermod options that take a value that is not a name. */
const OTHER_VALUE = new Set(["-s", "-d", "-l", "-c", "-e", "-f", "-p", "-u", "-k", "-R", "-P", "-b", "-m", "--shell", "--home", "--login", "--comment", "--expiredate", "--inactive", "--password", "--uid", "--gid"]);

/**
 * The name under the cursor, if the last word is one. `args` are the finished words after the command,
 * `cur` the word being typed.
 */
export function nameWord(cmd: string, args: string[], cur: string): NameWord | null {
  if (cur.startsWith("-") || /[/$'"`*?~]/.test(cur)) return null;
  const prev = args[args.length - 1] ?? "";
  const plain = args.filter((a) => !a.startsWith("-"));
  const list = (kind: NameKind): NameWord => {
    const comma = kind === "group" ? cur.lastIndexOf(",") : -1;
    return { kind, prefix: cur.slice(comma + 1), lead: cur.slice(0, comma + 1) };
  };
  const groupFlag = (a: string) => /^-[A-Za-z]*[gG]$/.test(a) || a === "--groups" || a === "--gid";
  if (cmd === "usermod") {
    if (groupFlag(prev)) return list("group");
    if (OTHER_VALUE.has(prev)) return null;
    // right after "usermod " the options are what is wanted; once something is typed, the account follows
    return args.length > 0 || cur !== "" ? list("user") : null;
  }
  if (cmd === "useradd" || cmd === "adduser") return groupFlag(prev) ? list("group") : null;
  if (cmd === "gpasswd") return prev === "-a" || prev === "-d" || prev === "-M" ? list("user") : null;
  if (plain.length === 0 && (cur !== "" || NAMES_AT_ONCE.has(cmd))) {
    if (USER_FIRST.has(cmd)) return list("user");
    if (GROUP_FIRST.has(cmd)) return list("group");
  }
  return null;
}

/** What the well-known groups are for. */
const GROUP_NOTE: Record<string, () => string> = {
  sudo: () => t("관리자 권한 (sudo)"), wheel: () => t("관리자 권한 (sudo)"), admin: () => t("관리자 권한 (sudo)"),
  docker: () => t("docker 사용 (사실상 root 권한)"), adm: () => t("로그 읽기"), "systemd-journal": () => t("저널 로그 읽기"),
  "www-data": () => t("웹 서버 파일"), users: () => t("일반 사용자 모임"), ssh: () => t("ssh 접속"), sshusers: () => t("ssh 접속"),
  video: () => t("화면·카메라"), audio: () => t("소리"), plugdev: () => t("이동식 장치"), netdev: () => t("네트워크 장치"),
  dialout: () => t("시리얼 포트"), lxd: () => t("lxd 컨테이너"), libvirt: () => t("가상 머신"), kvm: () => t("가상 머신"),
};
/** Shown first, in this order. */
const GROUP_FIRST_ORDER = ["sudo", "wheel", "admin", "docker", "adm", "systemd-journal", "www-data", "ssh", "sshusers", "users", "libvirt", "kvm", "lxd", "dialout", "video", "audio", "plugdev", "netdev"];

/** The entries that start with `prefix`, the useful ones first; a row of text for each. */
export function matchNames(kind: NameKind, entries: NameEntry[], prefix: string, limit = 60): { rows: { name: string; desc: string }[]; more: number } {
  const hit = entries.filter((e) => e.name.startsWith(prefix));
  const rank = (e: NameEntry): number => {
    if (kind === "group") {
      const i = GROUP_FIRST_ORDER.indexOf(e.name);
      return i >= 0 ? i : e.id >= 1000 && e.id < 65534 ? 100 : 200;
    }
    return e.id === 0 ? 0 : e.id >= 1000 && e.id < 65534 ? 1 : 2;
  };
  hit.sort((a, b) => rank(a) - rank(b) || a.id - b.id || a.name.localeCompare(b.name));
  const rows = hit.slice(0, limit).map((e) => {
    const parts: string[] = [];
    if (kind === "group") {
      const n = GROUP_NOTE[e.name];
      if (n) parts.push(n());
      parts.push(`GID ${e.id}`);
      if (e.detail) parts.push(t("구성원 {0}", e.detail.split(",").slice(0, 4).join(", ")));
    } else {
      parts.push(`UID ${e.id}`);
      if (e.id === 0) parts.push(t("관리자 계정"));
      else if (/(nologin|false)$/.test(e.detail)) parts.push(t("로그인 불가 (시스템 계정)"));
    }
    return { name: e.name, desc: parts.join(" · ") };
  });
  return { rows, more: Math.max(0, hit.length - limit) };
}

export class NameReader {
  private cache = new Map<string, { at: number; res: NamesLookup }>();
  constructor(private onChange: () => void) {}

  lookup(serverId: string, kind: NameKind): NamesLookup {
    const key = `${serverId}\u0001${kind}`;
    const hit = this.cache.get(key);
    // groups change rarely: kept for a minute, then read again in the background
    if (hit && (hit.res.state === "loading" || Date.now() - hit.at < 60000)) return hit.res;
    if (hit?.res.state === "error") return hit.res;
    const old = hit?.res;
    this.cache.set(key, { at: Date.now(), res: old ?? { state: "loading" } });
    void api.accountNames(serverId, kind).then(
      (entries) => { this.cache.set(key, { at: Date.now(), res: { state: "ready", entries } }); this.onChange(); },
      (e) => { this.cache.set(key, { at: Date.now(), res: { state: "error", message: typeof e === "string" ? e : (e?.message ?? t("읽지 못했습니다")) } }); this.onChange(); },
    );
    return old ?? { state: "loading" };
  }

  retry() {
    for (const [k, v] of this.cache) if (v.res.state === "error") this.cache.delete(k);
  }
}
