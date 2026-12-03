import { api, errText, type FileEntry, type Listing } from "./api";
import { clear, contextMenu, field, h, modal, toast, type MenuEntry } from "./util";
import { fmtBytes, startDownload } from "./transfers";

/** The terminal the panel follows (the one in front). */
export interface PanelSession {
  id: string;
  serverId: string;
  serverName: string;
  /** Directory reported by the shell (OSC 7), if the server has folder tracking. */
  cwd: string | null;
  /** Types `cd` into this terminal. Returns false when that is not safe (editor open, session closed). */
  cd: (path: string) => boolean;
}

/** What the panel keeps per server (its SFTP connection and where it is looking). */
interface State {
  browserId: string | null;
  path: string;
  listing: Listing | null;
  selected: Set<string>;
  anchor: string | null;
  /** Follow the terminal's folder (until the user navigates by hand). */
  follow: boolean;
  error: string | null;
  loading: boolean;
  /** Bumped by every request so a slow answer cannot overwrite a newer one. */
  gen: number;
}

const states = new Map<string, State>();
/** Open unless the user closed it last time. */
let isOpenFlag = (() => { try { return localStorage.getItem("ess.files.open") !== "0"; } catch { return true; } })();
function rememberOpen() { try { localStorage.setItem("ess.files.open", isOpenFlag ? "1" : "0"); } catch { /* not saved */ } }
let current: PanelSession | null = null;
let dropHint: string | null = null;
/** Moving in the panel also moves the terminal (remembered between runs). */
let syncTerm = (() => { try { return localStorage.getItem("ess.files.syncTerm") !== "0"; } catch { return true; } })();
function setSync(on: boolean) {
  syncTerm = on;
  try { localStorage.setItem("ess.files.syncTerm", on ? "1" : "0"); } catch { /* not saved */ }
  render();
}
/** A path is only typed into a shell when it cannot smuggle in a second command. */
const typeable = (p: string) => p.startsWith("/") && !/[\u0000-\u001f\u007f]/.test(p);
 // name of the folder row being hovered by a drag, or "" for the panel

/** Mounted next to the terminals. */
export const panel = h("div", { class: `files-panel ${isOpenFlag ? "" : "hidden"}`, "aria-label": "디렉토리" });
const onToggle: Array<(open: boolean) => void> = [];

export function onPanelToggle(f: (open: boolean) => void) {
  onToggle.push(f);
}
export const isOpen = () => isOpenFlag;

const join = (dir: string, name: string) => (dir === "/" ? `/${name}` : `${dir.replace(/\/+$/, "")}/${name}`);
const parentOf = (p: string) => {
  const t = p.replace(/\/+$/, "");
  const i = t.lastIndexOf("/");
  return i <= 0 ? "/" : t.slice(0, i);
};

function fmtTime(unix: number | null): string {
  if (unix === null) return "";
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function stateOf(serverId: string): State {
  let s = states.get(serverId);
  if (!s) {
    s = { browserId: null, path: "", listing: null, selected: new Set(), anchor: null, follow: true, error: null, loading: false, gen: 0 };
    states.set(serverId, s);
  }
  return s;
}

const cur = () => (current ? stateOf(current.serverId) : null);

// ---- opening / closing --------------------------------------------------------------------

export function toggle() {
  isOpenFlag = !isOpenFlag;
  rememberOpen();
  panel.classList.toggle("hidden", !isOpenFlag);
  for (const f of onToggle) f(isOpenFlag);
  if (isOpenFlag) void show();
  else void closeAll();
}

async function closeAll() {
  const ids = [...states.values()].map((s) => s.browserId).filter((x): x is string => !!x);
  states.clear();
  clear(panel);
  await Promise.all(ids.map((id) => api.browserClose(id).catch(() => {})));
}

/** The terminal in front changed (or there is none). */
export function setSession(s: PanelSession | null) {
  current = s;
  if (isOpenFlag) void show();
}

/** The shell reported a new directory (OSC 7). */
export function onCwd(sessionId: string, cwd: string) {
  if (!isOpenFlag || !current || current.id !== sessionId) return;
  current.cwd = cwd;
  const st = cur();
  if (st && st.follow && st.browserId && st.path !== cwd) void go(cwd, { manual: false });
}

/** Every session of this server is gone: drop its panel connection. */
export function serverGone(serverId: string) {
  const st = states.get(serverId);
  states.delete(serverId);
  if (st?.browserId) void api.browserClose(st.browserId).catch(() => {});
  if (isOpenFlag) render();
}

/** The vault locked: the backend already closed every connection. */
export function reset() {
  states.clear();
  current = null;
  clear(panel);
  if (isOpenFlag) render();
}

async function show() {
  render();
  const st = cur();
  if (!current || !st) return;
  if (!st.browserId) {
    await connectBrowser();
  } else if (st.follow && current.cwd && st.path !== current.cwd) {
    await go(current.cwd, { manual: false });
  } else if (!st.listing) {
    await go(st.path || current.cwd || "~", { manual: false });
  }
}

async function connectBrowser() {
  const sess = current;
  if (!sess) return;
  const st = stateOf(sess.serverId);
  const gen = ++st.gen;
  st.loading = true;
  st.error = null;
  render();
  try {
    const info = await api.browserOpen(sess.serverId);
    if (!states.has(sess.serverId) || st.gen !== gen) {
      void api.browserClose(info.id).catch(() => {});
      return;
    }
    st.browserId = info.id;
    await go(st.follow && sess.cwd ? sess.cwd : st.path || sess.cwd || info.home, { manual: false });
  } catch (e) {
    if (st.gen === gen) {
      st.loading = false;
      st.error = errText(e);
      render();
    }
  }
}

async function reconnect() {
  const st = cur();
  if (!st) return;
  const old = st.browserId;
  st.browserId = null;
  if (old) void api.browserClose(old).catch(() => {});
  await connectBrowser();
}

// ---- navigation ---------------------------------------------------------------------------

async function go(path: string, opts: { manual: boolean }) {
  const sess = current;
  const st = cur();
  if (!sess || !st || !st.browserId) return;
  if (opts.manual) st.follow = false;
  const gen = ++st.gen;
  st.loading = true;
  render();
  try {
    const l = await api.browserList(st.browserId, path);
    if (st.gen !== gen) return;
    st.listing = l;
    st.path = l.path;
    st.selected.clear();
    st.anchor = null;
    st.error = null;
    // Keep following when the terminal went along: its next prompt reports the same folder
    // (and pulls the panel back if the `cd` failed).
    if (opts.manual && syncTerm && typeable(l.path) && sess.cd(l.path)) st.follow = true;
  } catch (e) {
    if (st.gen !== gen) return;
    st.error = errText(e);
  }
  st.loading = false;
  render();
}

export function refresh() {
  const st = cur();
  if (st?.browserId && st.path) void go(st.path, { manual: false });
}

// ---- actions ------------------------------------------------------------------------------

function selectedEntries(st: State): FileEntry[] {
  return (st.listing?.entries ?? []).filter((e) => st.selected.has(e.name));
}

function download(names: string[]) {
  const st = cur();
  if (!current || !st || !st.listing || names.length === 0) return;
  void startDownload({ serverId: current.serverId, dir: st.listing.path, names });
}

async function newFolder() {
  const st = cur();
  if (!st?.browserId || !st.listing) return;
  const input = h("input", { type: "text", placeholder: "새 폴더", spellcheck: false });
  const dir = st.listing.path;
  await modal("새 폴더", field("이름", input, dir), [
    { label: "취소", kind: "ghost" },
    { label: "만들기", kind: "primary", run: async () => {
      const name = input.value.trim();
      if (!name) return false;
      try { await api.browserMkdir(st.browserId!, dir, name); } catch (e) { toast(errText(e), "err"); return false; }
      refresh();
    } },
  ]);
}

async function rename(entry: FileEntry) {
  const st = cur();
  if (!st?.browserId || !st.listing) return;
  const input = h("input", { type: "text", value: entry.name, spellcheck: false });
  const dir = st.listing.path;
  await modal("이름 바꾸기", field("새 이름", input, "같은 이름이 이미 있으면 바꾸지 않습니다"), [
    { label: "취소", kind: "ghost" },
    { label: "바꾸기", kind: "primary", run: async () => {
      const name = input.value.trim();
      if (!name || name === entry.name) return;
      try { await api.browserRename(st.browserId!, dir, entry.name, name); } catch (e) { toast(errText(e), "err"); return false; }
      refresh();
    } },
  ]);
  // Select the text before the extension, like a file manager (best effort).
  void input;
}

async function remove(entries: FileEntry[]) {
  const st = cur();
  if (!st?.browserId || !st.listing || entries.length === 0) return;
  const dir = st.listing.path;
  const folders = entries.filter((e) => e.is_dir && !e.is_symlink).length;
  const shown = entries.slice(0, 8).map((e) => `${e.is_dir ? "📁" : "📄"} ${e.name}`);
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, `${entries.length}개 항목을 서버에서 삭제합니다.`),
    h("pre", { class: "snippet" }, shown.join("\n") + (entries.length > shown.length ? `\n… 외 ${entries.length - shown.length}개` : "")),
    h("div", { class: "callout warn" }, folders > 0
      ? "폴더는 안에 든 파일까지 모두 삭제됩니다. 휴지통이 없어서 되돌릴 수 없습니다."
      : "휴지통이 없어서 되돌릴 수 없습니다."));
  await modal("삭제", body, [
    { label: "취소", kind: "ghost" },
    { label: "삭제", kind: "danger", run: async () => {
      let failed = 0;
      let firstError = "";
      for (const e of entries) {
        try { await api.browserRemove(st.browserId!, dir, e.name); } catch (err) { failed++; firstError ||= `${e.name}: ${errText(err)}`; }
      }
      if (failed) toast(`${failed}개를 삭제하지 못했습니다 — ${firstError}`, "err");
      refresh();
    } },
  ]);
}

// ---- selection ----------------------------------------------------------------------------

function select(st: State, name: string, ev: { ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }) {
  const names = (st.listing?.entries ?? []).map((e) => e.name);
  if (ev.shiftKey && st.anchor && names.includes(st.anchor)) {
    const [a, b] = [names.indexOf(st.anchor), names.indexOf(name)].sort((x, y) => x - y);
    st.selected = new Set(names.slice(a, b + 1));
  } else if (ev.ctrlKey || ev.metaKey) {
    if (st.selected.has(name)) st.selected.delete(name);
    else st.selected.add(name);
    st.anchor = name;
  } else {
    st.selected = new Set([name]);
    st.anchor = name;
  }
}

function openEntry(st: State, e: FileEntry) {
  if (!st.listing) return;
  if (e.is_dir) void go(join(st.listing.path, e.name), { manual: true });
  else download([e.name]);
}

function rowMenu(x: number, y: number, st: State, e: FileEntry | null) {
  const sel = selectedEntries(st);
  const many = sel.length > 1;
  const entries: MenuEntry[] = [];
  if (e) {
    entries.push(
      e.is_dir && !many
        ? { label: "열기", onClick: () => openEntry(st, e) }
        : { label: many ? `⬇ ${sel.length}개 받기` : "⬇ 받기", onClick: () => download(sel.map((s) => s.name)) },
    );
    if (e.is_dir && !many) entries.push({ label: "⬇ 폴더 받기", onClick: () => download([e.name]) });
    if (!many) entries.push({ label: "✎ 이름 바꾸기", onClick: () => void rename(e) });
    entries.push({ label: many ? `🗑 ${sel.length}개 삭제…` : "🗑 삭제…", danger: true, onClick: () => void remove(sel) }, "sep");
  }
  entries.push({ label: "＋ 새 폴더…", onClick: () => void newFolder() }, { label: "↻ 새로고침", onClick: () => refresh() });
  contextMenu(x, y, entries);
}

// ---- drag & drop from the OS --------------------------------------------------------------

/** Where files dropped at this point of the window would go, or null when it is not on the panel. */
export function dropTarget(clientX: number, clientY: number): { serverId: string; dir: string } | null {
  if (!isOpenFlag || !current) return null;
  const st = cur();
  if (!st?.listing) return null;
  const el = document.elementFromPoint(clientX, clientY);
  if (!el || !panel.contains(el)) return null;
  const row = el.closest<HTMLElement>(".frow[data-dir]");
  const name = row?.dataset.name;
  return { serverId: current.serverId, dir: name ? join(st.listing.path, name) : st.listing.path };
}

/** Highlight where a drag would land (call with null to clear). */
export function dragOver(clientX: number | null, clientY: number | null) {
  let next: string | null = null;
  if (clientX !== null && clientY !== null && isOpenFlag) {
    const t = dropTarget(clientX, clientY);
    if (t) {
      const st = cur();
      next = st?.listing && t.dir !== st.listing.path ? t.dir.slice(st.listing.path.length).replace(/^\/+/, "") : "";
    }
  }
  if (next === dropHint) return;
  dropHint = next;
  panel.classList.toggle("dropping", dropHint !== null);
  for (const r of panel.querySelectorAll<HTMLElement>(".frow")) r.classList.toggle("drop", dropHint !== null && dropHint !== "" && r.dataset.name === dropHint);
}

// ---- rendering ----------------------------------------------------------------------------

function render() {
  clear(panel);
  if (!isOpenFlag) return;
  if (!current) {
    panel.append(header("디렉토리"), h("div", { class: "fmsg muted" }, "연결된 서버가 없습니다. 서버에 연결하면 그 서버의 폴더를 여기서 볼 수 있어요."));
    return;
  }
  const st = stateOf(current.serverId);
  panel.append(header(current.serverName));

  if (!st.browserId) {
    panel.append(st.error
      ? errorBox(st.error)
      : h("div", { class: "fmsg muted" }, st.loading ? "서버에 연결하는 중…" : "연결 준비 중…"));
    return;
  }

  // path bar
  const path = h("input", { class: "mono fpath", type: "text", value: st.path, spellcheck: false, title: "경로를 입력하고 Enter",
    onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") void go((e.target as HTMLInputElement).value, { manual: true }); } });
  const up = h("button", { class: "btn small ghost", title: "위 폴더", disabled: st.path === "/" || st.path === "", onclick: () => void go(parentOf(st.path), { manual: true }) }, "⬆");
  const follow = h("button", {
    class: `btn small ${st.follow ? "primary" : "ghost"}`,
    title: current.cwd ? (st.follow ? "터미널의 폴더를 따라가는 중 (직접 이동하면 멈춥니다)" : "터미널의 현재 폴더로 이동하고 다시 따라갑니다") : "이 서버는 터미널 폴더를 알 수 없습니다 (폴더 추적 미설치)",
    disabled: !current.cwd,
    onclick: () => { st.follow = true; if (current?.cwd) void go(current.cwd, { manual: false }); },
  }, "⌖");
  const reload = h("button", { class: "btn small ghost", title: "새로고침", onclick: () => refresh() }, "↻");
  panel.append(h("div", { class: "fbar" }, up, path, follow, reload));

  // toolbar
  const sel = selectedEntries(st);
  panel.append(h("div", { class: "ftools" },

    h("button", { class: "btn small", disabled: sel.length === 0, title: "선택한 항목을 이 PC로 받기", onclick: () => download(sel.map((e) => e.name)) }, "⬇ 받기"),
    h("button", { class: "btn small", title: "새 폴더", onclick: () => void newFolder() }, "＋ 폴더"),
    h("button", { class: "btn small", disabled: sel.length !== 1, onclick: () => sel[0] && void rename(sel[0]) }, "✎ 이름"),
    h("button", { class: "btn small danger", disabled: sel.length === 0, onclick: () => void remove(sel) }, "🗑 삭제")));

  if (st.error) panel.append(errorBox(st.error));

  const list = h("div", { class: "flist", tabindex: "0",
    oncontextmenu: (e: MouseEvent) => { e.preventDefault(); rowMenu(e.clientX, e.clientY, st, null); },
    onkeydown: (e: KeyboardEvent) => {
      const s = selectedEntries(st);
      if (e.key === "Delete" && s.length) { e.preventDefault(); void remove(s); }
      else if (e.key === "F2" && s.length === 1) { e.preventDefault(); void rename(s[0]); }
      else if (e.key === "Enter" && s.length === 1) { e.preventDefault(); openEntry(st, s[0]); }
      else if (e.key === "Backspace") { e.preventDefault(); void go(parentOf(st.path), { manual: true }); }
      else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") { e.preventDefault(); st.selected = new Set((st.listing?.entries ?? []).map((x) => x.name)); render(); }
    } });
  const entries = st.listing?.entries ?? [];
  for (const e of entries) {
    const row = h("div", {
      class: `frow ${st.selected.has(e.name) ? "sel" : ""}`,
      "data-name": e.name,
      "data-dir": e.is_dir ? "1" : null,
      title: (e.is_symlink ? `${e.name} (바로가기 — 받기에서는 제외됩니다)` : e.name) + (e.modified !== null ? `\n수정: ${fmtTime(e.modified)}` : ""),
      onclick: (ev: MouseEvent) => { select(st, e.name, ev); render(); (panel.querySelector(".flist") as HTMLElement | null)?.focus(); },
      ondblclick: () => openEntry(st, e),
      oncontextmenu: (ev: MouseEvent) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!st.selected.has(e.name)) { st.selected = new Set([e.name]); st.anchor = e.name; render(); }
        rowMenu(ev.clientX, ev.clientY, st, e);
      },
    },
      h("span", { class: "ficon" }, e.is_dir ? "📁" : e.is_symlink ? "🔗" : "📄"),
      h("span", { class: "fname" }, e.name),
      h("span", { class: "fsize muted" }, e.is_dir ? "" : fmtBytes(e.size)),
      h("span", { class: "ftime muted" }, fmtTime(e.modified)));
    list.append(row);
  }
  if (!st.loading && entries.length === 0 && !st.error) list.append(h("div", { class: "fmsg muted" }, "비어 있는 폴더입니다. 파일을 끌어다 놓으면 올라갑니다."));
  panel.append(list);
  panel.append(h("div", { class: "ffoot muted" },
    st.loading ? "불러오는 중…" : `${entries.length}개 항목${st.listing?.hidden ? ` (+${st.listing.hidden}개 생략)` : ""}${sel.length ? ` · ${sel.length}개 선택` : ""} · 파일을 끌어다 놓으면 이 폴더로 올라갑니다`));
  if (dropHint !== null) panel.classList.add("dropping");
}

function header(title: string): HTMLElement {
  return h("div", { class: "fhead" },
    h("span", { class: "ftitle" }, `📁 ${title}`),
    current ? h("button", { class: `btn small fsync ${syncTerm ? "primary" : "ghost"}`, title: syncTerm
      ? "켜짐: 여기서 디렉토리를 옮기면 터미널에도 cd를 입력합니다 (vi 등 전체 화면 프로그램 중에는 입력하지 않음). 누르면 끕니다."
      : "꺼짐: 켜면 여기서 옮길 때 터미널에도 cd를 입력합니다", onclick: () => setSync(!syncTerm) }, "⇄ 터미널 동기화") : null,
    h("button", { class: "btn small ghost", title: "디렉토리 패널 닫기", onclick: () => toggle() }, "✕"));
}

function errorBox(msg: string): HTMLElement {
  return h("div", { class: "callout bad ferror" },
    h("div", {}, msg),
    h("button", { class: "btn small", onclick: () => void reconnect() }, "다시 연결"));
}

if (isOpenFlag) render(); // open by default: show the hint before any server is connected
