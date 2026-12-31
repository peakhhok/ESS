// "계정·권한 > 통합": the accounts and permissions of several servers on one screen — the Linux servers or the
// Windows servers, picked with the switch over the server list on the left. Nothing connects until the person
// presses 갱신; what the scan read is kept (encrypted) and shown again the next time. Read-only — changing an
// account is done on that server's own 계정 page, which a row opens.

import { loginBlocks, passwdLine } from "./acctcells";
import { probeAdmin } from "./admin";
import {
  api, errText, type AccountKey, type AccountOverview, type AccountOverviewServer, type AccountOverviewWin, type KeyInfo, type Overview, type RdpHost,
  type Server, type ServerAccount, type ServiceAccount, type WinAccount, type WinAccounts, type WinError,
} from "./api";
import { bgEnd, bgSet, bgStart } from "./bgtasks";
import { loginMethodsOf, slimRules, type LoginMethods } from "./loginmethods";
import { openAccountOn } from "./opspages";
import { chooseWinServer, osKind, osTabs, useOsHooks, winEdit, type OsHooks, type OsKind } from "./winpage";
import { roleTags, sudoModeOfRoles } from "./roles";
import { clear, fmtDateTime, h, toast, drawInParts } from "./util";
import { t, tr } from "./i18n";

/** How many servers are read at the same time. */
const PARALLEL = 3;

let snap: AccountOverview | null = null;
/** Servers unticked in the list on the left; every other one is read and shown. */
const skipped = new Set<string>();
let running: { os: OsKind; done: number; total: number } | null = null;
let stopRequested = false;
/** The servers being read at this moment. */
const reading = new Set<string>();
/** Bumped when the vault locks: a scan that is still under way then drops what it has. */
let generation = 0;
let repaint: (() => void) | null = null;

let query = "";
/** The fingerprint of a public key pasted into the search box. */
let queryFingerprint: string | null = null;
const only = { sudo: false, login: false, key: false, flag: false };
let hideSystem = true;
const winOnly = { admin: false, active: false, flag: false };
let hideDisabled = true;
/** Which side was drawn last: the search text belongs to one side. */
let shownOs: OsKind | null = null;

/** The vault was locked: what was read about the accounts leaves memory. */
export function forgetAcctAll() {
  generation++;
  snap = null;
  running = null;
  query = "";
  queryFingerprint = null;
  reading.clear();
  bgEnd("acctall");
}

/** One account on one server, as the table shows it. */
interface Row {
  server: Server;
  entry: AccountOverviewServer;
  name: string;
  uid: number;
  comment: string;
  /** The account's own line; null for a program account (the list carries less about those). */
  account: ServerAccount | null;
  home: string;
  shell: string;
  /** How it can log in by the server's own rules; null: not known. */
  lm: LoginMethods | null;
  /** A program account (no login shell), listed apart on the server's own page. */
  system: boolean;
  canLogin: boolean;
  password: string;
  expired: boolean;
  roles: string[];
  /** null: could not be read. */
  keys: number | null;
  keyList: AccountKey[];
  lastLogin: string | null;
  lastChecked: boolean;
  flags: string[];
}

function rowsOf(server: Server, entry: AccountOverviewServer): Row[] {
  const now = Date.now() / 1000;
  // Without administrator rights another account's home is often closed: "no key found" then says nothing.
  const count = (name: string, n: number | null) => (n === null || (n === 0 && !entry.privileged && name !== server.user) ? null : n);
  const rules = new Map((entry.rules ?? []).map((x) => [x.user, x]));
  const people = entry.accounts.map((a: ServerAccount): Row => ({
    server, entry, name: a.name, uid: a.uid, comment: a.comment ?? "", system: false,
    account: a, home: a.home, shell: a.shell, lm: loginMethodsOf(a, rules.get(a.name)),
    canLogin: a.can_login, password: a.password, expired: a.expires !== null && a.expires <= now, roles: a.roles,
    keys: count(a.name, a.keys === null ? null : a.keys.length), keyList: a.keys ?? [],
    lastLogin: a.last_login, lastChecked: a.last_checked, flags: a.flags,
  }));
  const system = entry.services.map((a: ServiceAccount): Row => ({
    server, entry, name: a.name, uid: a.uid, comment: "", system: true,
    account: null, home: a.home, shell: a.shell, lm: loginMethodsOf({ name: a.name, can_login: false } as ServerAccount, undefined),
    canLogin: false, password: a.password, expired: false, roles: [],
    keys: count(a.name, a.keys), keyList: [],
    lastLogin: null, lastChecked: false, flags: a.flags,
  }));
  return [...people, ...system];
}

const isRoot = (r: Row) => r.uid === 0;
const hasSudo = (r: Row) => isRoot(r) || sudoModeOfRoles(r.roles) !== "none";
/** Some way in is open, or may be (not known is not "no"). */
const canSignIn = (r: Row) => !r.expired && (r.lm ? r.lm.key !== "no" || r.lm.password !== "no" : r.canLogin);

function matches(r: Row): boolean {
  if (hideSystem && r.system && !r.flags.length) return false;
  if (only.sudo && !hasSudo(r)) return false;
  if (only.login && !canSignIn(r)) return false;
  if (only.key && !r.keys) return false;
  if (only.flag && !r.flags.length) return false;
  if (queryFingerprint) return r.keyList.some((k) => k.fingerprint === queryFingerprint);
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [r.name, r.comment, r.server.name, r.server.host, ...r.roles, ...r.roles.map((x) => tr(x)), ...r.keyList.flatMap((k) => [k.fingerprint, k.comment])]
    .some((x) => x.toLowerCase().includes(q));
}

/** The SHA256 fingerprint of a public key line (`ssh-ed25519 AAAA… comment`, also with options before it). */
async function fingerprintOf(text: string): Promise<string | null> {
  const m = text.match(/(?:ssh-[a-z0-9-]+|ecdsa-[a-z0-9-]+|sk-[a-z0-9@.-]+)\s+(AAAA[A-Za-z0-9+/]+=*)/);
  if (!m) return null;
  try {
    const raw = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0));
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
    return `SHA256:${btoa(String.fromCharCode(...hash)).replace(/=+$/, "")}`;
  } catch {
    return null;
  }
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** When a line of `last` was (it carries no year: the latest such day that is not in the future). */
function loginTime(line: string | null): number | null {
  const m = line?.match(/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{1,2}):(\d{2})/);
  if (!m) return null;
  const now = new Date();
  const at = new Date(now.getFullYear(), MONTHS.indexOf(m[1]), Number(m[2]), Number(m[3]), Number(m[4]));
  if (at.getTime() > now.getTime() + 86_400_000) at.setFullYear(at.getFullYear() - 1);
  return at.getTime();
}
const shortDay = (at: number) => { const d = new Date(at); return `${d.getMonth() + 1}/${d.getDate()}`; };

function infoCell(r: Row): HTMLElement {
  return r.account ? passwdLine(r.account) : h("span", { class: "muted small" }, `${r.home} · ${r.shell}`);
}

function loginCell(r: Row, keys: KeyInfo[]): HTMLElement {
  const tip = r.keyList.map((k) => {
    const mine = keys.find((x) => x.kind === "key" && x.fingerprint === k.fingerprint);
    return `${k.kind} ${k.fingerprint} ${k.comment}${mine ? ` — ${t("ESS 키 '{0}'", mine.label)}` : ""}`;
  }).join("\n");
  return loginBlocks(r.lm, {
    keys: r.keys,
    keyTip: r.keys ? tip || t("서버의 authorized_keys: {0}개", r.keys) : r.keys === null ? t("키 목록을 읽지 못했습니다.") : "",
    empty: r.password === "empty",
    expired: r.expired,
    unknownWhy: !r.entry.privileged ? "" : r.entry.rules === undefined ? t("다시 갱신하면 표시됩니다") : t("서버의 sshd 설정을 읽지 못했습니다 (sshd 를 찾지 못했거나 읽을 권한이 없습니다)"),
  });
}

function roleCell(r: Row): HTMLElement {
  const tags = roleTags(r.roles);
  if (isRoot(r)) return tags ?? h("span", { class: "sr-role" }, "root");
  if (tags) return tags;
  if (r.system) return h("span", { class: "muted" }, "—");
  // sudo rules are in root-only files: without them "none" is not known
  return h("span", { class: "muted" }, r.entry.privileged ? t("일반") : t("확인 못 함"));
}

function lastCell(r: Row): HTMLElement {
  if (r.system) return h("span", { class: "muted" }, "—");
  const at = loginTime(r.lastLogin);
  if (r.lastLogin) return h("span", { title: r.lastLogin }, at === null ? r.lastLogin : shortDay(at));
  return h("span", { class: "muted" }, r.lastChecked ? t("기록 없음") : t("확인 못 함"));
}

const flagMark = (flags: string[]) => (flags.length ? h("span", { class: "va-flag bad", title: flags.map((x) => tr(x)).join("\n") }, " ⚠") : null);

/** One account on one Windows server, as the table shows it. */
interface WinRow { server: RdpHost; a: WinAccount; adminGroup: string; flags: string[] }

function winRowsOf(server: RdpHost, e: AccountOverviewWin): WinRow[] {
  return e.accounts.map((a) => ({
    server, a, adminGroup: e.admin_group,
    flags: [!a.disabled && a.no_password_needed ? t("빈 암호 허용") : "", a.locked ? t("잠김") : ""].filter(Boolean),
  })).sort((x, y) => Number(x.a.disabled) - Number(y.a.disabled) || Number(y.a.admin) - Number(x.a.admin) || x.a.name.localeCompare(y.a.name));
}

function winMatches(r: WinRow): boolean {
  if (hideDisabled && r.a.disabled && !r.flags.length) return false;
  if (winOnly.admin && !r.a.admin) return false;
  if (winOnly.active && (r.a.disabled || r.a.locked)) return false;
  if (winOnly.flag && !r.flags.length) return false;
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [r.a.name, r.a.description, r.server.name, r.server.host, ...r.a.groups, r.a.admin ? t("관리자") : ""].some((x) => x.toLowerCase().includes(q));
}

function winCells(r: WinRow): HTMLElement[] {
  const a = r.a;
  const pill = (text: string, kind = "") => h("span", { class: `pill ${kind}` }, text);
  const none = () => h("span", { class: "muted" }, "—");
  const groups = [
    ...(a.admin ? [pill(t("관리자"), "warn")] : []),
    ...(a.builtin_admin ? [pill(t("기본 Administrator"))] : []),
    ...a.groups.filter((g) => g !== r.adminGroup).map((g) => pill(g)),
  ];
  const password = [
    ...(a.no_password_needed && !a.disabled ? [pill(t("빈 암호 허용"), "warn")] : []),
    ...(a.no_expire && !a.disabled ? [pill(t("만료 없음"))] : []),
  ];
  return [
    h("span", {}, h("b", {}, a.name), flagMark(r.flags)),
    a.description ? h("span", { class: "muted small" }, a.description) : none(),
    groups.length ? h("span", { class: "wm-tags" }, ...groups) : none(),
    a.locked ? pill(t("잠김"), "bad") : a.disabled ? pill(t("사용 안 함")) : pill(t("사용 중"), "ok"),
    h("div", {}, h("div", {}, a.password_days == null ? "—" : t("{0}일 전 변경", a.password_days)), password.length ? h("span", { class: "wm-tags" }, ...password) : null),
    a.last_login ? h("span", {}, a.last_login) : h("span", { class: "muted" }, t("기록 없음")),
  ];
}

function winErrorText(kind: WinError["kind"] | null, message: string): string {
  switch (kind) {
    case "no_account": return t("계정과 비밀번호가 저장되어 있지 않습니다");
    case "untrusted": return t("이 PC 에서 한 번 등록해야 하는 서버입니다");
    case "unreachable": return [t("서버에 연결하지 못했습니다"), message === kind ? "" : tr(message)].filter(Boolean).join(": ");
    case "timeout": return t("시간 안에 답이 오지 않았습니다");
    case "denied": return t("서버가 접속을 거절했습니다");
    default: return message ? tr(message) : t("읽지 못했습니다");
  }
}

export function renderAcctAll(container: HTMLElement, ov: Overview, hooks: OsHooks) {
  clear(container);
  useOsHooks(hooks);
  // the member-only workspace has no saved Windows servers
  const os: OsKind = ov.workspace ? "linux" : osKind();
  const windows = os === "windows";
  if (shownOs !== os) { query = ""; queryFingerprint = null; shownOs = os; }
  const byName = <T extends { name: string }>(list: T[]) => [...list].sort((a, b) => a.name.localeCompare(b.name));
  const linuxServers = byName(ov.servers);
  const winServers = byName(ov.rdp ?? []);
  const servers: { id: string; name: string; host: string; user: string }[] = windows ? winServers : linuxServers;
  const chosen = () => servers.filter((s) => !skipped.has(s.id));
  const entryOf = (id: string): AccountOverviewServer | AccountOverviewWin | undefined => (windows ? snap?.windows?.[id] : snap?.servers[id]);
  const stateOf = (id: string) => {
    const e = entryOf(id);
    return reading.has(id) ? "reading" : e?.error ? "bad" : e && e.at > 0 ? "ok" : "none";
  };

  const sideList = h("div", { class: "lg-servers" });
  const sum = h("div", { class: "aa-sum muted" });
  const tools = h("div", { class: "aa-side-tools" });
  const side = h("div", { class: "lg-side aa-side" }, h("div", { class: "lg-title" }, t("📋 계정 통합")),
    ov.workspace ? null : osTabs(ov, hooks.repaint), sum, tools, sideList);
  const controls = h("div", { class: "db-card aa-controls" });
  const missing = h("div", { class: "muted aa-missing" });
  const search = h("input", {
    type: "search", class: "aa-search", value: query, spellcheck: false, autocomplete: "off",
    placeholder: windows ? t("계정 이름, 그룹(Administrators·Remote Desktop Users), 설명, 서버 이름으로 검색") : t("계정 이름, 권한(sudo·docker), 키 지문, 공개키, 서버 이름으로 검색"),
  }) as HTMLInputElement;
  const filters = h("div", { class: "aa-filters" });
  const table = h("div", { class: "aa-result" });
  const main = h("div", { class: "lg-main aa-page aa-main" });
  container.append(h("div", { class: "lg" }, side, main));
  main.append(h("div", { class: "fw-title" }, windows ? t("📋 계정 통합 — Windows") : t("📋 계정 통합 — Linux")));
  if (!servers.length) {
    if (windows) {
      main.append(h("p", { class: "muted" }, t("저장된 Windows 서버가 없습니다. 주소와 관리자 계정을 넣으면 설치 없이 읽어 옵니다.")),
        h("div", {}, h("button", { class: "btn small primary", type: "button", onclick: () => winEdit(undefined) }, t("Windows 서버 추가"))));
    } else main.append(h("p", { class: "muted" }, t("서버를 먼저 추가하세요.")));
    return;
  }
  main.append(controls, missing, search, filters, table);

  const paintControls = () => {
    clear(controls);
    const times = chosen().map((s) => entryOf(s.id)?.at ?? 0).filter((x) => x > 0);
    const when = times.length ? fmtDateTime(Math.floor(Math.max(...times) / 1000)) : null;
    const here = running?.os === os ? running : null;
    controls.append(
      h("button", { class: "btn primary", type: "button", "data-act": "scan", disabled: !!running || !chosen().length, onclick: () => void scan() }, here ? t("읽는 중… {0}/{1}", here.done, here.total) : t("🔄 갱신")),
      ...(here ? [h("button", { class: "btn ghost small", type: "button", disabled: stopRequested, onclick: () => { stopRequested = true; paintControls(); } }, stopRequested ? t("멈추는 중…") : t("중지"))] : []),
      h("span", { class: "muted aa-when" }, running && !here ? t("{0} 서버를 읽는 중입니다. 끝나면 갱신할 수 있습니다.", running.os === "windows" ? "Windows" : "Linux")
        : when ? t("마지막 갱신: {0}", when) : t("아직 읽은 적이 없습니다")));
    if (here) controls.append(h("div", { class: "fl-bar" }, h("div", { class: "fl-bar-in", style: `width:${Math.round((here.done / here.total) * 100)}%` })));
  };

  /** What a server's row tells on hover (or keyboard focus). */
  const tipOf = (id: string, name: string, address: string, state: string): { tip: HTMLElement; partial: boolean } => {
    const e = entryOf(id);
    const read = !!e && e.at > 0;
    const LABEL: Record<string, string> = { ok: t("갱신됨"), bad: t("갱신 실패"), none: t("아직 읽지 않음"), reading: t("읽는 중…") };
    const line = (label: string, value: string) => h("div", { class: "aa-tip-line" }, h("span", { class: "muted" }, label), h("span", {}, value));
    const more: (HTMLElement | null)[] = [];
    let partial = false;
    let error = "";
    if (windows) {
      const w = e as AccountOverviewWin | undefined;
      partial = read && w!.partial.length > 0;
      error = w?.error ? winErrorText(w.kind, w.error) : "";
      if (read) {
        more.push(line(t("계정"), t("{0}개", w!.accounts.length)), line(t("관리자"), t("{0}개 계정", w!.accounts.filter((a) => a.admin && !a.disabled).length)));
        more.push(...w!.partial.map((x) => h("div", { class: "muted small" }, x)));
      }
      if (w?.error) more.push(h("div", { class: "muted small" }, t("해결 방법은 '계정' 탭에서 이 서버를 열면 나옵니다.")));
    } else {
      const l = e as AccountOverviewServer | undefined;
      const s = linuxServers.find((x) => x.id === id)!;
      const limited = read && !l!.privileged;
      partial = limited;
      error = l?.error ? tr(l.error) : "";
      if (read) {
        const people = rowsOf(s, l!).filter((r) => !r.system);
        more.push(line(t("계정"), t("{0}개 (서비스 계정 {1}개 별도)", people.length, l!.services.length)),
          line("sudo", t("{0}개 계정", people.filter(hasSudo).length)),
          line(t("권한"), limited ? t("관리자 권한 없이 읽음") : t("관리자 권한으로 읽음")),
          l!.os ? line("OS", l!.os) : null,
          limited ? h("div", { class: "muted small" }, t("sudo 규칙과 다른 계정의 키는 '확인 못 함'일 수 있습니다.")) : null);
      }
    }
    const tip = h("div", { class: "aa-tip", role: "tooltip" },
      h("div", { class: "aa-tip-head" }, h("b", {}, name), h("span", { class: "muted" }, ` ${address}`)),
      h("div", { class: `aa-tip-state ${state}` }, LABEL[state]!),
      error && state !== "reading" ? h("div", { class: "aa-tip-error" }, error) : null,
      read ? line(t("읽은 시각"), fmtDateTime(Math.floor(e!.at / 1000))) : null,
      ...more,
      error && read ? h("div", { class: "muted small" }, t("목록에는 위 시각에 읽은 것을 보여 줍니다.")) : null,
      !read ? h("div", { class: "muted small" }, t("이 서버의 계정은 아래 목록에 없습니다. 계정이 없다는 뜻이 아닙니다.")) : null);
    return { tip, partial };
  };

  /** The list on the left: one row per server, lit by how its last read went; ticked ones are read and shown. */
  const paintSide = () => {
    const scroll = side.scrollTop;
    const list = chosen();
    clear(sum);
    clear(tools);
    clear(sideList);
    const count = (state: string) => list.filter((s) => stateOf(s.id) === state).length;
    sum.append(
      h("span", { class: "aa-n ok" }, t("갱신됨 {0}", count("ok"))), " · ",
      h("span", { class: "aa-n bad" }, t("실패 {0}", count("bad"))), " · ",
      h("span", { class: "aa-n none" }, t("안 읽음 {0}", count("none"))));
    const all = list.length === servers.length;
    tools.append(h("span", { class: "muted small" }, t("{0}/{1}대 선택", list.length, servers.length)),
      h("button", { class: "btn small ghost", type: "button", "data-act": "pick-all", disabled: !!running, onclick: () => { for (const s of servers) if (all) skipped.add(s.id); else skipped.delete(s.id); paint(); } }, all ? t("모두 해제") : t("모두 선택")));
    for (const s of servers) {
      const on = !skipped.has(s.id);
      const state = stateOf(s.id);
      const address = s.user ? `${s.user}@${s.host}` : s.host;
      const { tip, partial } = tipOf(s.id, s.name, address, state);
      const cb = h("input", { type: "checkbox" }) as HTMLInputElement;
      cb.checked = on;
      cb.disabled = !!running;
      cb.addEventListener("change", () => { if (cb.checked) skipped.delete(s.id); else skipped.add(s.id); paint(); });
      const row = h("label", { class: `lg-server aa-srv ${state}${on ? "" : " off"}`, "data-server": s.name, "data-state": state }, cb,
        h("span", { class: "aa-dot", "aria-hidden": "true" }),
        h("div", { class: "aa-srv-text" }, h("div", { class: "name" }, s.name), h("div", { class: "addr mono muted" }, address)),
        partial ? h("span", { class: "aa-chip-part" }, t("일부")) : null, tip);
      // beside the row and inside the window: the list scrolls, so the story cannot hang inside it
      const place = () => {
        const r = row.getBoundingClientRect();
        tip.style.left = `${r.right + 8}px`;
        tip.style.top = `${Math.max(8, Math.min(r.top, window.innerHeight - tip.offsetHeight - 8))}px`;
      };
      row.addEventListener("mouseenter", place);
      row.addEventListener("focusin", place);
      sideList.append(row);
    }
    side.scrollTop = scroll;
    const unread = list.filter((s) => !entryOf(s.id)?.at).length;
    missing.textContent = unread && unread < list.length ? t("{0}대의 계정은 아래 목록에 없습니다", unread) : "";
    missing.classList.toggle("hidden", !missing.textContent);
  };

  const paintFilters = () => {
    clear(filters);
    const box = (label: string, on: boolean, set: (v: boolean) => void) => {
      const cb = h("input", { type: "checkbox" }) as HTMLInputElement;
      cb.checked = on;
      cb.addEventListener("change", () => { set(cb.checked); paintTable(); });
      return h("label", { class: "aa-filter" }, cb, h("span", {}, label));
    };
    if (windows) {
      filters.append(
        box(t("관리자만"), winOnly.admin, (v) => { winOnly.admin = v; }),
        box(t("사용 중만"), winOnly.active, (v) => { winOnly.active = v; }),
        box(t("⚠ 주의만"), winOnly.flag, (v) => { winOnly.flag = v; }),
        box(t("사용 안 함 계정 숨김"), hideDisabled, (v) => { hideDisabled = v; }));
      return;
    }
    filters.append(
      box(t("sudo 있음"), only.sudo, (v) => { only.sudo = v; }),
      box(t("로그인 가능"), only.login, (v) => { only.login = v; }),
      box(t("키 있음"), only.key, (v) => { only.key = v; }),
      box(t("⚠ 주의만"), only.flag, (v) => { only.flag = v; }),
      box(t("시스템 계정 숨김"), hideSystem, (v) => { hideSystem = v; }));
  };

  /** Open this server's own 계정 page. */
  const gotoAccounts = () => window.dispatchEvent(new CustomEvent("ess-goto-perm", { detail: "accounts" }));
  const clickRow = (server: string, account: string, flagged: boolean, go: () => void, cells: HTMLElement[]) => h("tr", {
    class: `clickable${flagged ? " flag" : ""}`, tabindex: "0", "data-server": server, "data-account": account,
    title: t("눌러서 {0} 서버의 계정 화면 열기", server),
    onclick: go, onkeydown: (ev: KeyboardEvent) => { if (ev.key === "Enter") go(); },
  }, ...cells.map((c) => h("td", {}, c)));

  const card = (name: string, detail: string, kind: string, headings: string[], rows: HTMLElement[]) => h("div", { class: "sr-card sr-accts", "data-server": name },
    h("div", { class: "sr-card-h" }, h("b", {}, name), h("span", { class: "muted" }, ` · ${detail}`)),
    h("div", { class: "sr-acct-wrap" }, h("table", { class: `sr-acct aa-table${kind}` },
      h("thead", {}, h("tr", {}, ...headings.map((x) => h("th", {}, x)))),
      h("tbody", {}, ...rows))));
  const detailOf = (first: string, n: number, at: number) => `${first} · ${t("{0}개 계정", n)} · ${fmtDateTime(Math.floor(at / 1000))}`;

  const linuxCards = () => {
    const all = chosen().flatMap((c) => {
      const s = linuxServers.find((x) => x.id === c.id)!;
      const e = snap?.servers[s.id];
      return e && e.at > 0 ? [{ s, e, rows: rowsOf(s, e) }] : [];
    });
    return {
      any: all.some((x) => x.rows.length),
      cards: all.flatMap(({ s, e, rows }) => {
        const mine = rows.filter(matches);
        if (!mine.length) return [];
        return [() => card(s.name, detailOf(e.os ?? s.host, mine.length, e.at), "",
          [t("계정"), t("계정정보"), t("sudo · 권한"), t("로그인 방식"), t("마지막 로그인")],
          mine.map((r) => clickRow(s.name, r.name, !!r.flags.length, () => { openAccountOn(s.id, r.system ? null : r.name); gotoAccounts(); },
            [h("span", {}, h("b", {}, r.name), flagMark(r.flags)), infoCell(r), roleCell(r), loginCell(r, ov.keys), lastCell(r)])))];
      }),
    };
  };

  const windowsCards = () => {
    const all = chosen().flatMap((c) => {
      const s = winServers.find((x) => x.id === c.id)!;
      const e = snap?.windows?.[s.id];
      return e && e.at > 0 ? [{ s, e, rows: winRowsOf(s, e) }] : [];
    });
    return {
      any: all.some((x) => x.rows.length),
      cards: all.flatMap(({ s, e, rows }) => {
        const mine = rows.filter(winMatches);
        if (!mine.length) return [];
        return [() => card(s.name, detailOf(s.host, mine.length, e.at), " aa-win",
          [t("계정"), t("설명"), t("그룹·권한"), t("상태"), t("암호"), t("마지막 로그인")],
          mine.map((r) => clickRow(s.name, r.a.name, !!r.flags.length, () => { chooseWinServer(s.id); gotoAccounts(); }, winCells(r))))];
      }),
    };
  };

  // one card per server, drawn as the list is scrolled (hundreds of servers at once held the window for a second)
  const CARDS = 20;
  let drawn = () => 0;
  const paintTable = () => {
    const before = drawn();
    drawn = () => 0;
    clear(table);
    const { any, cards } = windows ? windowsCards() : linuxCards();
    if (!any) {
      table.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, running?.os === os ? t("서버에서 읽는 중입니다…") : t("보여 줄 계정이 없습니다"))), running ? null : h("p", {}, t("위의 '🔄 갱신'을 누르면 고른 서버의 계정을 읽어 옵니다.")))));
      return;
    }
    if (!cards.length) {
      table.append(h("div", { class: "muted lg-pad" }, queryFingerprint ? t("이 공개키가 등록된 계정을 읽은 범위에서는 찾지 못했습니다. (지문 {0})", queryFingerprint) : t("조건에 맞는 계정이 없습니다.")));
      return;
    }
    // drawn again (a scan under way, a filter): as many as before, so the list stays where it was scrolled to
    drawn = drawInParts(table, cards, (card) => card(), CARDS, Math.max(CARDS, before));
  };

  const paint = () => { paintControls(); paintSide(); paintFilters(); paintTable(); };

  search.addEventListener("input", () => {
    query = search.value;
    const typed = query;
    queryFingerprint = null;
    paintTable();
    if (windows) return;
    void fingerprintOf(typed).then((fp) => { if (fp && query === typed) { queryFingerprint = fp; paintTable(); } });
  });

  async function readLinux(s: Server, before: AccountOverviewServer | undefined): Promise<AccountOverviewServer> {
    try {
      await probeAdmin(s);
      const r = await api.accountList(s.id, null);
      // how each account may log in is sshd's to say (needs the same rights as the list itself)
      const users = r.privileged ? r.accounts.filter((a) => a.can_login).map((a) => a.name) : [];
      const rules = users.length ? await api.accountLoginRules(s.id, users).then((x) => x?.map(slimRules) ?? null).catch(() => null) : null;
      return { at: Date.now(), accounts: r.accounts, services: r.services ?? [], privileged: r.privileged, os: r.os, error: null, rules };
    } catch (e) {
      return { ...(before ?? { at: 0, accounts: [], services: [], privileged: false, os: null }), error: errText(e) };
    }
  }

  async function readWindows(x: RdpHost, before: AccountOverviewWin | undefined): Promise<AccountOverviewWin> {
    let kind: WinError["kind"] = "other";
    let message = "";
    try {
      const answer = await api.winQuery<WinAccounts>(x.id, "accounts");
      if (answer.data) {
        const partial = (answer.data.errors ?? []).map((m) => `${m.section}: ${m.message}`);
        const accounts = answer.data.accounts ?? [];
        // nothing read and something refused is a failure, not a server with no accounts
        if (accounts.length || !partial.length) return { at: Date.now(), accounts, admin_group: answer.data.admin_group, partial, error: null, kind: null };
        message = partial.join(" / ");
      } else if (answer.error) { kind = answer.error.kind; message = answer.error.message; }
    } catch (e) { message = errText(e); }
    return { ...(before ?? { at: 0, accounts: [], admin_group: "", partial: [] }), error: message || kind, kind };
  }

  async function scan() {
    if (running) return;
    const list = chosen();
    if (!list.length) return;
    const gen = generation;
    const mine = { os, done: 0, total: list.length };
    running = mine;
    stopRequested = false;
    bgStart("acctall", "accounts", t("계정 통합 — {0}대 읽는 중", list.length), 0);
    repaint?.();
    // what was kept comes first: saving afterwards must not lose the other side or the unticked servers
    if (!snap) snap = await api.acctOverviewGet().catch(() => null);
    const queue = [...list];
    const worker = async () => {
      for (;;) {
        const s = stopRequested || gen !== generation ? undefined : queue.shift();
        if (!s) return;
        reading.add(s.id);
        repaint?.();
        const base = (): AccountOverview => snap ?? { version: 1, servers: {} };
        if (windows) {
          const entry = await readWindows(winServers.find((x) => x.id === s.id)!, base().windows?.[s.id]);
          if (gen !== generation) return;
          snap = { ...base(), windows: { ...base().windows, [s.id]: entry } };
        } else {
          const entry = await readLinux(linuxServers.find((x) => x.id === s.id)!, base().servers[s.id]);
          if (gen !== generation) return;
          snap = { ...base(), servers: { ...base().servers, [s.id]: entry } };
        }
        reading.delete(s.id);
        mine.done++;
        bgSet("acctall", Math.round((mine.done / mine.total) * 100));
        repaint?.();
      }
    };
    await Promise.all(Array.from({ length: Math.min(PARALLEL, list.length) }, worker));
    if (gen !== generation) return;
    running = null;
    bgEnd("acctall");
    if (mine.done) {
      try { await api.acctOverviewSave(snap!, mine.done); } catch (e) { toast(t("읽은 결과를 저장하지 못했습니다: {0}", errText(e)), "err"); }
    }
    repaint?.();
  }

  repaint = () => { if (main.isConnected) paint(); };
  paint();
  // what is kept from the last scan (a scan that is running has newer things in memory already)
  if (!running) {
    const gen = generation;
    void api.acctOverviewGet().then((kept) => {
      if (gen !== generation || running) return;
      snap = kept;
      repaint?.();
    }).catch((e) => toast(errText(e), "err"));
  }
}
