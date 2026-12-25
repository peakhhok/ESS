// "계정·권한 > 통합": the accounts and permissions of several servers on one screen. Nothing connects until the
// person presses 갱신; what the scan read is kept (encrypted) and shown again the next time. Read-only — changing
// an account is done on that server's own 계정 page, which a row opens.

import { probeAdmin } from "./admin";
import { api, errText, type AccountKey, type AccountOverview, type AccountOverviewServer, type KeyInfo, type Overview, type Server, type ServerAccount, type ServiceAccount } from "./api";
import { bgEnd, bgSet, bgStart } from "./bgtasks";
import { openAccountOn } from "./opspages";
import { roleTags, sudoModeOfRoles } from "./roles";
import { clear, fmtDateTime, h, toast } from "./util";
import { t, tr } from "./i18n";

/** How many servers are read at the same time. */
const PARALLEL = 3;

let snap: AccountOverview | null = null;
let picked: Set<string> | null = null;
let running: { done: number; total: number } | null = null;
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
let mode: "account" | "server" = "account";
const opened = new Set<string>();

/** The vault was locked: what was read about the accounts leaves memory. */
export function forgetAcctAll() {
  generation++;
  snap = null;
  running = null;
  query = "";
  queryFingerprint = null;
  opened.clear();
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
  const people = entry.accounts.map((a: ServerAccount): Row => ({
    server, entry, name: a.name, uid: a.uid, comment: a.comment ?? "", system: false,
    canLogin: a.can_login, password: a.password, expired: a.expires !== null && a.expires <= now, roles: a.roles,
    keys: count(a.name, a.keys === null ? null : a.keys.length), keyList: a.keys ?? [],
    lastLogin: a.last_login, lastChecked: a.last_checked, flags: a.flags,
  }));
  const system = entry.services.map((a: ServiceAccount): Row => ({
    server, entry, name: a.name, uid: a.uid, comment: "", system: true,
    canLogin: false, password: a.password, expired: false, roles: [],
    keys: count(a.name, a.keys), keyList: [],
    lastLogin: null, lastChecked: false, flags: a.flags,
  }));
  return [...people, ...system];
}

const isRoot = (r: Row) => r.uid === 0;
const hasSudo = (r: Row) => isRoot(r) || sudoModeOfRoles(r.roles) !== "none";

function matches(r: Row): boolean {
  if (hideSystem && r.system && !r.flags.length) return false;
  if (only.sudo && !hasSudo(r)) return false;
  if (only.login && !r.canLogin) return false;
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

function loginCell(r: Row): HTMLElement {
  if (r.password === "empty") return h("span", { class: "bad" }, t("비밀번호 없음!"));
  if (r.expired) return h("span", { class: "muted" }, t("만료됨"));
  if (!r.canLogin) return h("span", { class: "muted" }, t("로그인 셸 없음"));
  if (r.password === "locked") return h("span", { title: t("비밀번호로는 못 들어옵니다. SSH 키가 있으면 키로는 들어올 수 있습니다.") }, t("비밀번호 잠김"));
  return h("span", {}, t("가능"));
}

function roleCell(r: Row): HTMLElement {
  const tags = roleTags(r.roles);
  if (isRoot(r)) return tags ?? h("span", { class: "sr-role" }, "root");
  if (tags) return tags;
  if (r.system) return h("span", { class: "muted" }, "—");
  // sudo rules are in root-only files: without them "none" is not known
  return h("span", { class: "muted" }, r.entry.privileged ? t("일반") : t("확인 못 함"));
}

function keyCell(r: Row, keys: KeyInfo[]): HTMLElement {
  if (r.keys === null) return h("span", { class: "muted" }, t("확인 못 함"));
  if (!r.keys) return h("span", { class: "muted" }, t("없음"));
  const tip = r.keyList.map((k) => {
    const mine = keys.find((x) => x.kind === "key" && x.fingerprint === k.fingerprint);
    return `${k.kind} ${k.fingerprint} ${k.comment}${mine ? ` — ${t("ESS 키 '{0}'", mine.label)}` : ""}`;
  }).join("\n");
  return h("span", { title: tip || undefined, class: r.system ? "bad" : "" }, t("{0}개", r.keys));
}

function lastCell(r: Row): HTMLElement {
  if (r.system) return h("span", { class: "muted" }, "—");
  const at = loginTime(r.lastLogin);
  if (r.lastLogin) return h("span", { title: r.lastLogin }, at === null ? r.lastLogin : shortDay(at));
  return h("span", { class: "muted" }, r.lastChecked ? t("기록 없음") : t("확인 못 함"));
}

const flagMark = (flags: string[]) => (flags.length ? h("span", { class: "va-flag bad", title: flags.map((x) => tr(x)).join("\n") }, " ⚠") : null);

export function renderAcctAll(container: HTMLElement, ov: Overview) {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => a.name.localeCompare(b.name));
  const page = h("div", { class: "page aa-page" });
  container.append(page);
  page.append(h("h1", {}, t("📋 계정 통합")), h("div", { class: "sub" }, t("서버 여러 대의 계정과 권한을 모아 봅니다. '갱신'을 눌렀을 때만 서버에 접속하며 읽기만 합니다. 읽은 결과는 암호화해 저장해 두고 다시 보여 줍니다.")));
  if (!servers.length) {
    page.append(h("div", { class: "muted" }, t("서버를 먼저 추가하세요.")));
    return;
  }
  const controls = h("div", { class: "db-card aa-controls" });
  const status = h("div", { class: "aa-status" });
  const search = h("input", {
    type: "search", class: "aa-search", value: query, spellcheck: false, autocomplete: "off",
    placeholder: t("계정 이름, 권한(sudo·docker), 키 지문, 공개키, 서버 이름으로 검색"),
  }) as HTMLInputElement;
  const filters = h("div", { class: "aa-filters" });
  const table = h("div", { class: "aa-result" });
  page.append(controls, status, search, filters, table);

  const chosen = () => servers.filter((s) => picked!.has(s.id));
  const fix = () => {
    if (!picked) picked = new Set(servers.map((s) => s.id));
    for (const id of [...picked]) if (!servers.some((s) => s.id === id)) picked.delete(id);
  };
  fix();
  let pickOpen = false;

  const paintControls = () => {
    clear(controls);
    const list = h("div", { class: "aa-picks" }, ...servers.map((s) => {
      const cb = h("input", { type: "checkbox" }) as HTMLInputElement;
      cb.checked = picked!.has(s.id);
      cb.disabled = !!running;
      cb.addEventListener("change", () => { if (cb.checked) picked!.add(s.id); else picked!.delete(s.id); paint(); });
      return h("label", { class: "fl-pick", "data-server": s.name }, cb, h("span", {}, s.name), h("span", { class: "fl-addr muted" }, s.host));
    }));
    const all = h("button", { class: "btn small ghost", type: "button", disabled: !!running, onclick: () => { picked = picked!.size === servers.length ? new Set() : new Set(servers.map((s) => s.id)); paint(); } }, picked!.size === servers.length ? t("모두 해제") : t("모두 선택"));
    const pick = h("details", { class: "aa-pick" },
      h("summary", { class: "btn small" }, picked!.size === servers.length ? t("서버: 전체 {0}대", servers.length) : t("서버: {0}/{1}대", picked!.size, servers.length)),
      h("div", { class: "aa-pickbox" }, all, list)) as HTMLDetailsElement;
    pick.open = pickOpen;
    pick.addEventListener("toggle", () => { pickOpen = pick.open; });
    const times = chosen().map((s) => snap?.servers[s.id]?.at ?? 0).filter((x) => x > 0);
    const when = times.length ? fmtDateTime(Math.floor(Math.max(...times) / 1000)) : null;
    controls.append(pick,
      h("button", { class: "btn primary", type: "button", "data-act": "scan", disabled: !!running || !picked!.size, onclick: () => void scan() }, running ? t("읽는 중… {0}/{1}", running.done, running.total) : t("🔄 갱신")),
      ...(running ? [h("button", { class: "btn ghost small", type: "button", disabled: stopRequested, onclick: () => { stopRequested = true; paintControls(); } }, stopRequested ? t("멈추는 중…") : t("중지"))] : []),
      h("span", { class: "muted aa-when" }, when ? t("마지막 갱신: {0}", when) : t("아직 읽은 적이 없습니다")));
    if (running) controls.append(h("div", { class: "fl-bar" }, h("div", { class: "fl-bar-in", style: `width:${Math.round((running.done / running.total) * 100)}%` })));
  };

  /** The board: one light per chosen server, its story on hover (or keyboard focus). */
  const paintStatus = () => {
    clear(status);
    const list = chosen().map((s) => ({ s, e: snap?.servers[s.id] }));
    if (!list.length) return;
    const stateOf = (s: Server, e: AccountOverviewServer | undefined) => (reading.has(s.id) ? "reading" : e?.error ? "bad" : e && e.at > 0 ? "ok" : "none");
    const LABEL = { ok: t("갱신됨"), bad: t("갱신 실패"), none: t("아직 읽지 않음"), reading: t("읽는 중…") };
    const chips = list.map(({ s, e }) => {
      const state = stateOf(s, e);
      const read = !!e && e.at > 0;
      const limited = read && !e!.privileged;
      const line = (label: string, value: string) => h("div", { class: "aa-tip-line" }, h("span", { class: "muted" }, label), h("span", {}, value));
      const people = read ? rowsOf(s, e!).filter((r) => !r.system) : [];
      const tip = h("div", { class: "aa-tip", role: "tooltip" },
        h("div", { class: "aa-tip-head" }, h("b", {}, s.name), h("span", { class: "muted" }, ` ${s.user}@${s.host}`)),
        h("div", { class: `aa-tip-state ${state}` }, LABEL[state]),
        e?.error && state !== "reading" ? h("div", { class: "aa-tip-error" }, tr(e.error)) : null,
        read ? line(t("읽은 시각"), fmtDateTime(Math.floor(e!.at / 1000))) : null,
        read ? line(t("계정"), t("{0}개 (서비스 계정 {1}개 별도)", people.length, e!.services.length)) : null,
        read ? line("sudo", t("{0}개 계정", people.filter(hasSudo).length)) : null,
        read ? line(t("권한"), limited ? t("관리자 권한 없이 읽음") : t("관리자 권한으로 읽음")) : null,
        read && e!.os ? line("OS", e!.os) : null,
        limited ? h("div", { class: "muted small" }, t("sudo 규칙과 다른 계정의 키는 '확인 못 함'일 수 있습니다.")) : null,
        e?.error && read ? h("div", { class: "muted small" }, t("목록에는 위 시각에 읽은 것을 보여 줍니다.")) : null,
        !read ? h("div", { class: "muted small" }, t("이 서버의 계정은 아래 목록에 없습니다. 계정이 없다는 뜻이 아닙니다.")) : null);
      return h("div", { class: `aa-chip ${state}`, tabindex: "0", "data-server": s.name, "data-state": state, "aria-label": `${s.name}: ${LABEL[state]}` },
        h("span", { class: "aa-dot", "aria-hidden": "true" }), h("span", { class: "aa-chip-name" }, s.name),
        limited ? h("span", { class: "aa-chip-part" }, t("일부")) : null, tip);
    });
    const count = (state: string) => list.filter(({ s, e }) => stateOf(s, e) === state).length;
    const missing = list.filter(({ e }) => !e || e.at === 0).length;
    status.append(
      h("div", { class: "aa-sum muted" },
        t("서버 {0}대", list.length), " · ",
        h("span", { class: "aa-n ok" }, t("갱신됨 {0}", count("ok"))), " · ",
        h("span", { class: "aa-n bad" }, t("실패 {0}", count("bad"))), " · ",
        h("span", { class: "aa-n none" }, t("안 읽음 {0}", count("none"))),
        missing && missing < list.length ? h("span", {}, ` — ${t("{0}대의 계정은 아래 목록에 없습니다", missing)}`) : null),
      h("div", { class: "aa-board" }, ...chips));
    // a story that would run off the right edge opens toward the left
    for (const chip of chips) {
      const flip = () => chip.classList.toggle("left", chip.getBoundingClientRect().left + 300 > window.innerWidth);
      chip.addEventListener("mouseenter", flip);
      chip.addEventListener("focus", flip);
    }
  };

  const paintFilters = () => {
    clear(filters);
    const box = (label: string, on: boolean, set: (v: boolean) => void) => {
      const cb = h("input", { type: "checkbox" }) as HTMLInputElement;
      cb.checked = on;
      cb.addEventListener("change", () => { set(cb.checked); paintTable(); });
      return h("label", { class: "aa-filter" }, cb, h("span", {}, label));
    };
    const tab = (v: "account" | "server", label: string) => h("button", { class: `btn small ${mode === v ? "primary" : "ghost"}`, type: "button", "data-mode": v, onclick: () => { mode = v; paintFilters(); paintTable(); } }, label);
    filters.append(
      box(t("sudo 있음"), only.sudo, (v) => { only.sudo = v; }),
      box(t("로그인 가능"), only.login, (v) => { only.login = v; }),
      box(t("키 있음"), only.key, (v) => { only.key = v; }),
      box(t("⚠ 주의만"), only.flag, (v) => { only.flag = v; }),
      box(t("시스템 계정 숨김"), hideSystem, (v) => { hideSystem = v; }),
      h("span", { class: "spacer" }), tab("account", t("계정별")), tab("server", t("서버별")));
  };

  const go = (r: Row) => {
    openAccountOn(r.server.id, r.system ? null : r.name);
    window.dispatchEvent(new CustomEvent("ess-goto-perm", { detail: "accounts" }));
  };
  const clickRow = (r: Row, cls: string, ...cells: HTMLElement[]) => h("tr", {
    class: `clickable ${cls}${r.flags.length ? " flag" : ""}`, tabindex: "0", "data-server": r.server.name, "data-account": r.name,
    title: t("눌러서 {0} 서버의 계정 화면 열기", r.server.name),
    onclick: () => go(r), onkeydown: (ev: KeyboardEvent) => { if (ev.key === "Enter") go(r); },
  }, ...cells.map((c) => h("td", {}, c)));

  const headRow = (...labels: string[]) => h("thead", {}, h("tr", {}, ...labels.map((x) => h("th", {}, x))));

  const byAccount = (rows: Row[]) => {
    const groups = new Map<string, Row[]>();
    for (const r of rows) groups.set(r.name, [...(groups.get(r.name) ?? []), r]);
    const names = [...groups.keys()].sort((a, b) => Number(groups.get(a)!.every((r) => r.system)) - Number(groups.get(b)!.every((r) => r.system)) || a.localeCompare(b));
    // a search that leaves only a few names opens them by itself
    const auto = (!!query.trim() && names.length <= 5);
    const body: HTMLElement[] = [];
    for (const name of names) {
      const list = groups.get(name)!;
      const open = opened.has(name) !== auto;
      const sudo = list.filter(hasSudo).length;
      const nopass = list.filter((r) => sudoModeOfRoles(r.roles) === "nopasswd").length;
      const sudoUnknown = list.filter((r) => !hasSudo(r) && !r.system && !r.entry.privileged).length;
      const keys = list.reduce((a, r) => a + (r.keys ?? 0), 0);
      const keyUnknown = list.filter((r) => r.keys === null).length;
      const last = Math.max(0, ...list.map((r) => loginTime(r.lastLogin) ?? 0));
      const flags = list.flatMap((r) => r.flags.map((f) => `${r.server.name}: ${tr(f)}`));
      const toggle = () => { if (opened.has(name)) opened.delete(name); else opened.add(name); paintTable(); };
      body.push(h("tr", {
        class: `clickable aa-group${open ? " open" : ""}${flags.length ? " flag" : ""}`, tabindex: "0", "data-account": name, "aria-expanded": String(open),
        onclick: toggle, onkeydown: (ev: KeyboardEvent) => { if (ev.key === "Enter") toggle(); },
      },
      h("td", {}, h("span", { class: "aa-caret" }, open ? "▾" : "▸"), h("b", {}, name), flags.length ? h("span", { class: "va-flag bad", title: flags.join("\n") }, " ⚠") : null),
      h("td", { title: list.map((r) => r.server.name).join("\n") }, t("{0}대", list.length)),
      h("td", {}, sudo ? h("span", {}, t("{0}대", sudo), nopass ? h("span", { class: "aa-nopw" }, t(" (비밀번호 없이 {0})", nopass)) : null) : h("span", { class: "muted" }, sudoUnknown ? t("확인 못 함") : t("없음")), sudo && sudoUnknown ? h("span", { class: "muted small" }, t(" · 확인 못 함 {0}", sudoUnknown)) : null),
      h("td", {}, keys ? h("span", {}, t("{0}개", keys)) : h("span", { class: "muted" }, keyUnknown ? t("확인 못 함") : t("없음")), keys && keyUnknown ? h("span", { class: "muted small" }, t(" · 확인 못 함 {0}", keyUnknown)) : null),
      h("td", { class: last ? "" : "muted" }, last ? shortDay(last) : "—")));
      if (!open) continue;
      for (const r of list) body.push(clickRow(r, "aa-sub", h("span", { class: "aa-server" }, r.server.name), loginCell(r), roleCell(r), keyCell(r, ov.keys), lastCell(r)));
    }
    return h("div", { class: "sr-card sr-accts" }, h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct aa-table" },
      headRow(t("계정 (펼치면 서버별)"), t("있는 서버 · 로그인"), t("sudo · 권한"), t("SSH 키"), t("마지막 로그인")),
      h("tbody", {}, ...body))));
  };

  const byServer = (rows: Row[]) => chosen().flatMap((s) => {
    const mine = rows.filter((r) => r.server.id === s.id);
    const e = snap!.servers[s.id];
    if (!mine.length || !e) return [];
    return [h("div", { class: "sr-card sr-accts", "data-server": s.name },
      h("div", { class: "sr-card-h" }, h("b", {}, s.name), h("span", { class: "muted" }, ` · ${e.os ?? s.host} · ${t("{0}개 계정", mine.length)} · ${fmtDateTime(Math.floor(e.at / 1000))}`)),
      h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct aa-table" },
        headRow(t("계정"), t("로그인"), t("sudo · 권한"), t("SSH 키"), t("마지막 로그인")),
        h("tbody", {}, ...mine.map((r) => clickRow(r, "", h("span", {}, h("b", {}, r.name), flagMark(r.flags), h("span", { class: "muted small" }, ` UID ${r.uid}`)), loginCell(r), roleCell(r), keyCell(r, ov.keys), lastCell(r)))))))];
  });

  const paintTable = () => {
    clear(table);
    const all = snap ? chosen().flatMap((s) => { const e = snap!.servers[s.id]; return e && e.at > 0 ? rowsOf(s, e) : []; }) : [];
    if (!all.length) {
      table.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, running ? t("서버에서 읽는 중입니다…") : t("보여 줄 계정이 없습니다"))), running ? null : h("p", {}, t("위의 '🔄 갱신'을 누르면 고른 서버의 계정을 읽어 옵니다.")))));
      return;
    }
    const rows = all.filter(matches);
    if (!rows.length) {
      table.append(h("div", { class: "muted lg-pad" }, queryFingerprint ? t("이 공개키가 등록된 계정을 읽은 범위에서는 찾지 못했습니다. (지문 {0})", queryFingerprint) : t("조건에 맞는 계정이 없습니다.")));
      return;
    }
    table.append(...(mode === "account" ? [byAccount(rows)] : byServer(rows)));
  };

  const paint = () => { paintControls(); paintStatus(); paintFilters(); paintTable(); };

  search.addEventListener("input", () => {
    query = search.value;
    const typed = query;
    queryFingerprint = null;
    opened.clear();
    paintTable();
    void fingerprintOf(typed).then((fp) => { if (fp && query === typed) { queryFingerprint = fp; paintTable(); } });
  });

  async function scan() {
    if (running) return;
    const list = chosen();
    if (!list.length) return;
    const gen = generation;
    const mine = { done: 0, total: list.length };
    running = mine;
    stopRequested = false;
    const next: AccountOverview = { version: 1, servers: { ...(snap?.servers ?? {}) } };
    bgStart("acctall", "accounts", t("계정 통합 — {0}대 읽는 중", list.length), 0);
    repaint?.();
    const queue = [...list];
    const worker = async () => {
      for (;;) {
        const s = stopRequested || gen !== generation ? undefined : queue.shift();
        if (!s) return;
        reading.add(s.id);
        repaint?.();
        try {
          await probeAdmin(s);
          const r = await api.accountList(s.id, null);
          next.servers[s.id] = { at: Date.now(), accounts: r.accounts, services: r.services ?? [], privileged: r.privileged, os: r.os, error: null };
        } catch (e) {
          const before = next.servers[s.id] ?? { at: 0, accounts: [], services: [], privileged: false, os: null, error: null };
          next.servers[s.id] = { ...before, error: errText(e) };
        }
        if (gen !== generation) return;
        reading.delete(s.id);
        mine.done++;
        snap = { version: 1, servers: { ...next.servers } };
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

  repaint = () => { if (page.isConnected) paint(); };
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
