import { api, errText, type FileEntry, type Listing, type SearchResult } from "./api";
import { clear, contextMenu, field, h, modal, toast, type MenuEntry } from "./util";
import { fmtBytes, startDownload } from "./transfers";

import { t } from "./i18n";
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
  /** Text and kind in the search box (kept while the panel redraws). */
  searchText: string;
  searchKind: "name" | "content";
  /** The search being shown instead of the folder list, if any. */
  search: { query: string; kind: "name" | "content"; dir: string; result: SearchResult | null; error: string | null; gen: number } | null;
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
/** Show permissions, owner and date under each name (remembered). */
let showPerms = (() => { try { return localStorage.getItem("ess.files.perms") === "1"; } catch { return false; } })();
function setPerms(on: boolean) {
  showPerms = on;
  try { localStorage.setItem("ess.files.perms", on ? "1" : "0"); } catch { /* not saved */ }
  render();
}

const DEFAULT_WIDTH = 340;
const MIN_WIDTH = 260;
const savedWidth = (() => { try { return Number(localStorage.getItem("ess.files.width")) || DEFAULT_WIDTH; } catch { return DEFAULT_WIDTH; } })();

/** Mounted next to the terminals. */
export const panel = h("div", { class: `files-panel ${isOpenFlag ? "" : "hidden"}`, "aria-label": t("디렉토리"), style: `width:${Math.max(MIN_WIDTH, savedWidth)}px` });

/** Drag handle on the panel's left edge (it sits beside the panel, so a redraw of the panel keeps it). */
export const handle = h("div", { class: `files-resize ${isOpenFlag ? "" : "hidden"}`, title: t("끌어서 너비 조절 · 더블클릭: 기본 너비"), role: "separator", "aria-orientation": "vertical" });
{
  const setWidth = (w: number, save: boolean) => {
    const room = (panel.parentElement?.clientWidth ?? 1200) - 300; // keep some room for the terminal
    const width = Math.round(Math.min(Math.max(w, MIN_WIDTH), Math.max(MIN_WIDTH, room)));
    panel.style.width = `${width}px`;
    if (save) { try { localStorage.setItem("ess.files.width", String(width)); } catch { /* not saved */ } }
  };
  handle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    handle.classList.add("dragging");
    document.body.classList.add("resizing");
  });
  handle.addEventListener("pointermove", (e) => {
    if (!handle.hasPointerCapture(e.pointerId)) return;
    const right = panel.parentElement?.getBoundingClientRect().right ?? window.innerWidth;
    setWidth(right - e.clientX, false);
  });
  const end = (e: PointerEvent) => {
    if (!handle.hasPointerCapture(e.pointerId)) return;
    handle.releasePointerCapture(e.pointerId);
    handle.classList.remove("dragging");
    document.body.classList.remove("resizing");
    setWidth(panel.getBoundingClientRect().width, true);
  };
  handle.addEventListener("pointerup", end);
  handle.addEventListener("pointercancel", end);
  handle.addEventListener("dblclick", () => setWidth(DEFAULT_WIDTH, true));
}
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
    s = { browserId: null, path: "", listing: null, selected: new Set(), anchor: null, follow: true, error: null, loading: false, gen: 0, searchText: "", searchKind: "name", search: null };
    states.set(serverId, s);
  }
  return s;
}

const cur = () => (current ? stateOf(current.serverId) : null);

// ---- the editor (loaded the first time it is needed) -------------------------------------------

let editorMod: typeof import("./editor") | null = null;
/** The panel connection an open editor is saving through: it must outlive the panel until the editor closes. */
let editing: { browserId: string; orphan: boolean } | null = null;
const MAX_EDIT = 2 * 1024 * 1024;

function closeBrowser(id: string | null | undefined) {
  if (!id) return;
  if (editing && editing.browserId === id) editing.orphan = true; // closed when the editor is
  else void api.browserClose(id).catch(() => {});
}

async function edit(dir: string, name: string, line?: number) {
  const st = cur();
  if (!current || !st?.browserId) return;
  const browserId = st.browserId;
  try {
    editorMod ??= await import("./editor");
  } catch (e) {
    return void toast(t("편집기를 불러오지 못했습니다: {0}", errText(e)), "err");
  }
  editing = { browserId, orphan: false };
  const serverName = current.serverName;
  try {
    await editorMod.openEditor({ browserId, serverName, dir, name, line, onSaved: () => refresh() });
  } finally {
    const e = editing;
    editing = null;
    if (e?.orphan) void api.browserClose(e.browserId).catch(() => {});
  }
}

function editEntry(st: State, e: FileEntry) {
  if (!st.listing || e.is_dir) return;
  if (e.size > MAX_EDIT) return void toast(t("{0} 파일은 편집기로 열 수 없습니다 (최대 2 MB). 우클릭 → 받기로 가져오세요", fmtBytes(e.size)), "err");
  void edit(st.listing.path, e.name);
}

// ---- opening / closing --------------------------------------------------------------------

export function toggle() {
  isOpenFlag = !isOpenFlag;
  rememberOpen();
  panel.classList.toggle("hidden", !isOpenFlag);
  handle.classList.toggle("hidden", !isOpenFlag);
  for (const f of onToggle) f(isOpenFlag);
  if (isOpenFlag) void show();
  else void closeAll();
}

async function closeAll() {
  const ids = [...states.values()].map((s) => s.browserId).filter((x): x is string => !!x);
  states.clear();
  clear(panel);
  ids.forEach(closeBrowser);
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
  closeBrowser(st?.browserId);
  if (isOpenFlag) render();
}

/** The vault locked: the backend already closed every connection. */
export function reset() {
  editorMod?.discardEditor(); // unsaved text must not stay on screen behind the lock screen
  editing = null;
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
  closeBrowser(old);
  await connectBrowser();
}

// ---- navigation ---------------------------------------------------------------------------

async function go(path: string, opts: { manual: boolean; select?: string }) {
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
    if (st.path !== l.path) st.search = null; // looking somewhere else: the results no longer apply
    st.listing = l;
    st.path = l.path;
    st.selected.clear();
    st.anchor = null;
    if (opts.select) {
      st.selected.add(opts.select);
      st.anchor = opts.select;
    }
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

// ---- search ---------------------------------------------------------------------------------

async function runSearch() {
  const st = cur();
  if (!st?.browserId || !st.listing) return;
  const query = st.searchText.trim();
  if (!query) {
    st.search = null;
    return render();
  }
  const s = { query, kind: st.searchKind, dir: st.listing.path, result: null as SearchResult | null, error: null as string | null, gen: (st.search?.gen ?? 0) + 1 };
  st.search = s;
  render();
  try {
    const r = await api.browserSearch(st.browserId, s.dir, query, s.kind);
    if (st.search?.gen !== s.gen) return; // a newer search (or closing it) replaced this one
    s.result = r;
  } catch (e) {
    if (st.search?.gen !== s.gen) return;
    s.error = errText(e);
  }
  render();
}

function closeSearch() {
  const st = cur();
  if (!st) return;
  st.search = null;
  render();
}

/** `/a/b/c.txt` shown relative to the folder that was searched. */
const relTo = (dir: string, path: string) => (path.startsWith(dir === "/" ? "/" : dir + "/") ? path.slice(dir === "/" ? 1 : dir.length + 1) : path);

function hitMenu(x: number, y: number, h0: { path: string; is_dir: boolean; line: number | null }) {
  const dir = parentOf(h0.path);
  const name = h0.path.slice(h0.path.lastIndexOf("/") + 1);
  const entries: MenuEntry[] = [];
  if (h0.is_dir) entries.push({ label: t("열기"), onClick: () => void go(h0.path, { manual: true }) });
  else {
    entries.push({ label: t("📝 편집"), onClick: () => void edit(dir, name, h0.line ?? undefined) });
    entries.push({ label: t("⬇ 받기"), onClick: () => { if (current) void startDownload({ serverId: current.serverId, dir, names: [name] }); } });
    entries.push({ label: t("📂 이 파일이 있는 폴더 열기"), onClick: () => void go(dir, { manual: true, select: name }) });
  }
  contextMenu(x, y, entries);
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
  const input = h("input", { type: "text", placeholder: t("새 폴더"), spellcheck: false });
  const dir = st.listing.path;
  await modal(t("새 폴더"), field(t("이름"), input, dir), [
    { label: t("취소"), kind: "ghost" },
    { label: t("만들기"), kind: "primary", run: async () => {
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
  await modal(t("이름 바꾸기"), field(t("새 이름"), input, t("같은 이름이 이미 있으면 바꾸지 않습니다")), [
    { label: t("취소"), kind: "ghost" },
    { label: t("바꾸기"), kind: "primary", run: async () => {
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
    h("p", { style: "margin-top:0" }, t("{0}개 항목을 서버에서 삭제합니다.", entries.length)),
    h("pre", { class: "snippet" }, shown.join("\n") + (entries.length > shown.length ? t("\n… 외 {0}개", entries.length - shown.length) : "")),
    h("div", { class: "callout warn" }, folders > 0
      ? t("폴더는 안에 든 파일까지 모두 삭제됩니다. 휴지통이 없어서 되돌릴 수 없습니다.")
      : t("휴지통이 없어서 되돌릴 수 없습니다.")));
  await modal(t("삭제"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("삭제"), kind: "danger", run: async () => {
      let failed = 0;
      let firstError = "";
      for (const e of entries) {
        try { await api.browserRemove(st.browserId!, dir, e.name); } catch (err) { failed++; firstError ||= `${e.name}: ${errText(err)}`; }
      }
      if (failed) toast(t("{0}개를 삭제하지 못했습니다 — {1}", failed, firstError), "err");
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
  else editEntry(st, e);
}

function rowMenu(x: number, y: number, st: State, e: FileEntry | null) {
  const sel = selectedEntries(st);
  const many = sel.length > 1;
  const entries: MenuEntry[] = [];
  if (e) {
    if (!many && !e.is_dir) entries.push({ label: t("📝 편집"), hint: "Enter", onClick: () => editEntry(st, e) });
    entries.push(
      e.is_dir && !many
        ? { label: t("열기"), onClick: () => openEntry(st, e) }
        : { label: many ? t("⬇ {0}개 받기", sel.length) : t("⬇ 받기"), onClick: () => download(sel.map((s) => s.name)) },
    );
    if (e.is_dir && !many) entries.push({ label: t("⬇ 폴더 받기"), onClick: () => download([e.name]) });
    if (!many) entries.push({ label: t("✎ 이름 바꾸기"), onClick: () => void rename(e) });
    entries.push({ label: many ? t("🗑 {0}개 삭제…", sel.length) : t("🗑 삭제…"), danger: true, onClick: () => void remove(sel) }, "sep");
  }
  entries.push({ label: t("＋ 새 폴더…"), onClick: () => void newFolder() }, { label: t("↻ 새로고침"), onClick: () => refresh() });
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

/** `drwxr-xr-x`-style text (with setuid/setgid/sticky shown as `s`/`t`). */
function modeText(e: FileEntry): string {
  if (e.mode === null) return "";
  const m = e.mode;
  const bit = (b: number, ch: string) => (m & b ? ch : "-");
  const x = (xb: number, sb: number, low: string, up: string) => (m & sb ? (m & xb ? low : up) : m & xb ? "x" : "-");
  return (e.is_symlink ? "l" : e.is_dir ? "d" : "-") +
    bit(0o400, "r") + bit(0o200, "w") + x(0o100, 0o4000, "s", "S") +
    bit(0o040, "r") + bit(0o020, "w") + x(0o010, 0o2000, "s", "S") +
    bit(0o004, "r") + bit(0o002, "w") + x(0o001, 0o1000, "t", "T");
}

function accessNote(e: FileEntry): string {
  switch (e.access) {
    case "none": return e.is_dir ? t("\n🚫 권한이 없어 들어갈 수 없습니다") : t("\n🚫 권한이 없어 읽을 수 없습니다");
    case "read": return e.is_dir ? t("\n🔒 볼 수만 있고 바꿀 수는 없습니다") : t("\n🔒 읽기만 가능합니다(저장할 수 없음)");
    default: return "";
  }
}

function ownerText(e: FileEntry): string {
  const o = e.owner ?? (e.uid !== null ? String(e.uid) : "");
  const g = e.group ?? (e.gid !== null ? String(e.gid) : "");
  return o || g ? `${o}:${g}` : "";
}

function hitRow(dir: string, hit: { path: string; is_dir: boolean; line: number | null; snippet: string | null }): HTMLElement {
  const name = hit.path.slice(hit.path.lastIndexOf("/") + 1);
  const where = relTo(dir, parentOf(hit.path));
  return h("div", {
    class: "frow hit",
    title: hit.path,
    ondblclick: () => (hit.is_dir ? void go(hit.path, { manual: true }) : void edit(parentOf(hit.path), name, hit.line ?? undefined)),
    onclick: () => { for (const r of panel.querySelectorAll(".frow.hit.sel")) r.classList.remove("sel"); },
    oncontextmenu: (ev: MouseEvent) => { ev.preventDefault(); ev.stopPropagation(); hitMenu(ev.clientX, ev.clientY, hit); },
  },
    h("span", { class: "ficon" }, hit.is_dir ? "📁" : "📄"),
    h("span", { class: "fname" }, name),
    h("span", { class: "fsize muted" }, hit.line !== null ? t("줄 {0}", hit.line) : ""),
    h("span", { class: "fsub muted mono" }, where === "" ? t("(이 폴더)") : where),
    hit.snippet ? h("span", { class: "fsnip mono" }, hit.snippet) : null);
}

/** Where the list was scrolled to, so a redraw (a click, a refresh) does not throw the user back to the top. */
let listScroll: { key: string; top: number } = { key: "", top: 0 };
const scrollKey = (st: State) => `${current?.serverId}|${st.path}|${st.search?.gen ?? 0}`;

function render() {
  const oldList = panel.querySelector<HTMLElement>(".flist");
  if (oldList) listScroll.top = oldList.scrollTop;
  searchHadFocus = document.activeElement instanceof HTMLElement && document.activeElement.classList.contains("fsearch-in");
  clear(panel);
  panel.classList.toggle("idle", !current);
  handle.classList.toggle("idle", !current);
  if (!isOpenFlag) return;
  if (!current) {
    panel.append(header(t("디렉토리")), h("div", { class: "fmsg muted" }, t("연결된 서버가 없습니다. 서버에 연결하면 그 서버의 폴더를 여기서 볼 수 있어요.")));
    return;
  }
  const st = stateOf(current.serverId);
  panel.append(header(current.serverName));

  if (!st.browserId) {
    panel.append(st.error
      ? errorBox(st.error)
      : h("div", { class: "fmsg muted" }, st.loading ? t("서버에 연결하는 중…") : t("연결 준비 중…")));
    return;
  }

  // path bar
  const path = h("input", { class: "mono fpath", type: "text", value: st.path, spellcheck: false, title: t("경로를 입력하고 Enter"),
    onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") void go((e.target as HTMLInputElement).value, { manual: true }); } });
  const up = h("button", { class: "btn small ghost", title: t("위 폴더"), disabled: st.path === "/" || st.path === "", onclick: () => void go(parentOf(st.path), { manual: true }) }, "⬆");
  const follow = h("button", {
    class: `btn small ${st.follow ? "primary" : "ghost"}`,
    title: current.cwd ? (st.follow ? t("터미널의 폴더를 따라가는 중 (직접 이동하면 멈춥니다)") : t("터미널의 현재 폴더로 이동하고 다시 따라갑니다")) : t("이 서버는 터미널 폴더를 알 수 없습니다 (폴더 추적 미설치)"),
    disabled: !current.cwd,
    onclick: () => { st.follow = true; if (current?.cwd) void go(current.cwd, { manual: false }); },
  }, "⌖");
  const reload = h("button", { class: "btn small ghost", title: t("새로고침"), onclick: () => refresh() }, "↻");
  panel.append(h("div", { class: "fbar" }, up, path, follow, reload));

  // search box: Enter looks below this folder; "이름" matches file/folder names, "내용" looks inside text files
  const searchIn = h("input", { class: "fsearch-in", type: "text", placeholder: t("이 폴더 아래에서 검색 (Enter)"), value: st.searchText, spellcheck: false,
    oninput: (e: Event) => { st.searchText = (e.target as HTMLInputElement).value; },
    onkeydown: (e: KeyboardEvent) => {
      if (e.key === "Enter") { e.preventDefault(); void runSearch(); }
      else if (e.key === "Escape") { e.preventDefault(); st.searchText = ""; if (st.search) closeSearch(); else render(); }
    } });
  const kind = h("select", { class: "fsearch-kind", title: t("이름: 파일·폴더 이름에 들어 있는 글자\n내용: 텍스트 파일 안에 들어 있는 글자 (바이너리·3MB 초과 파일, 다른 디스크는 제외)"),
    onchange: (e: Event) => { st.searchKind = (e.target as HTMLSelectElement).value as "name" | "content"; if (st.searchText.trim()) void runSearch(); } },
    h("option", { value: "name", selected: st.searchKind === "name" }, t("이름")),
    h("option", { value: "content", selected: st.searchKind === "content" }, t("내용")));
  panel.append(h("div", { class: "fsearch" }, searchIn, kind,
    h("button", { class: "btn small", title: t("검색"), onclick: () => void runSearch() }, "🔍")));

  // toolbar
  const sel = selectedEntries(st);
  panel.append(h("div", { class: "ftools" },

    h("button", { class: "btn small", disabled: sel.length === 0, title: t("선택한 항목을 이 PC로 받기"), onclick: () => download(sel.map((e) => e.name)) }, t("⬇ 받기")),
    h("button", { class: "btn small", disabled: sel.length !== 1 || sel[0].is_dir, title: t("서버의 파일을 바로 편집 (Enter)"), onclick: () => sel[0] && editEntry(st, sel[0]) }, t("📝 편집")),
    h("button", { class: "btn small", title: t("새 폴더"), onclick: () => void newFolder() }, t("＋ 폴더")),
    h("button", { class: "btn small", disabled: sel.length !== 1, onclick: () => sel[0] && void rename(sel[0]) }, t("✎ 이름")),
    h("button", { class: "btn small danger", disabled: sel.length === 0, onclick: () => void remove(sel) }, t("🗑 삭제"))));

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
  const sr = st.search;
  if (sr) {
    const r = sr.result;
    const head = sr.error
      ? h("div", { class: "callout bad fsr" }, h("span", {}, sr.error), h("button", { class: "btn small ghost", onclick: () => closeSearch() }, "✕"))
      : h("div", { class: "fsr" },
          h("span", {}, r === null ? t("‘{0}’ {1} 검색 중…", sr.query, sr.kind === "name" ? t("이름") : t("내용")) : t("‘{0}’ {1} 검색 결과 {2}개{3}", sr.query, sr.kind === "name" ? t("이름") : t("내용"), r.hits.length, r.truncated ? t(" 이상") : "")),
          h("button", { class: "btn small ghost", title: t("검색 닫기 (Esc)"), onclick: () => closeSearch() }, t("✕ 닫기")));
    list.append(head);
    if (r) {
      if (r.truncated) list.append(h("div", { class: "callout warn fsr" }, t("결과가 많아 {0}개만 보여 줍니다. 검색어를 더 구체적으로 입력하거나 더 안쪽 폴더에서 검색해 보세요.", r.hits.length)));
      if (r.timed_out) list.append(h("div", { class: "callout warn fsr" }, t("시간 제한(20초)에 걸려 일부만 검색했을 수 있습니다. 더 안쪽 폴더에서 검색해 보세요.")));
      for (const hit of r.hits) list.append(hitRow(sr.dir, hit));
      if (r.hits.length === 0) list.append(h("div", { class: "fmsg muted" }, t("찾은 항목이 없습니다.")));
    }
    panel.append(list);
    restoreScroll(st, list);
    panel.append(h("div", { class: "ffoot muted" }, t("더블클릭: 열기/편집 · 우클릭: 받기, 폴더 열기")));
    refocusSearch(searchIn);
    return;
  }
  for (const e of entries) {
    const row = h("div", {
      class: `frow ${st.selected.has(e.name) ? "sel" : ""}${e.access === "none" ? " noacc" : ""}`,
      "data-name": e.name,
      "data-dir": e.is_dir ? "1" : null,
      title: (e.is_symlink ? t("{0} (바로가기 — 받기에서는 제외됩니다)", e.name) : e.name) + (e.is_dir ? "" : t("\n크기: {0}", fmtBytes(e.size))) + (e.modified !== null ? t("\n수정: {0}", fmtTime(e.modified)) : "") + accessNote(e),
      onclick: (ev: MouseEvent) => { select(st, e.name, ev); render(); (panel.querySelector(".flist") as HTMLElement | null)?.focus({ preventScroll: true }); },
      ondblclick: () => openEntry(st, e),
      oncontextmenu: (ev: MouseEvent) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!st.selected.has(e.name)) { st.selected = new Set([e.name]); st.anchor = e.name; render(); }
        rowMenu(ev.clientX, ev.clientY, st, e);
      },
    },
      h("span", { class: "ficon" }, e.is_dir ? "📁" : e.is_symlink ? "🔗" : "📄"),
      h("span", { class: `fname${e.access === "none" ? " acc-none" : ""}` }, e.name),
      h("span", { class: "fsize muted" }, e.is_dir ? "" : fmtBytes(e.size)),
      showPerms ? h("span", { class: "fsub muted mono", title: e.mode !== null ? t("권한 {0}", e.mode.toString(8).padStart(3, "0")) : "" },
        h("span", { class: "fmode" }, modeText(e)), " ", h("span", { class: "fowner" }, ownerText(e)), " ", h("span", { class: "ftime" }, fmtTime(e.modified))) : null);
    list.append(row);
  }
  if (!st.loading && entries.length === 0 && !st.error) list.append(h("div", { class: "fmsg muted" }, t("비어 있는 폴더입니다. 파일을 끌어다 놓으면 올라갑니다.")));
  panel.append(list);
  restoreScroll(st, list);
  panel.append(h("div", { class: "ffoot muted" },
    h("label", { class: "fperm", title: t("각 항목 아래에 권한(rwx), 소유자:그룹, 수정 시각을 보여 줍니다") },
      h("input", { type: "checkbox", checked: showPerms, onchange: (e: Event) => setPerms((e.target as HTMLInputElement).checked) }), t("권한·소유자")),
    h("span", {}, st.loading ? t("불러오는 중…") : t("{0}개 항목{1}{2} · 끌어다 놓으면 업로드", entries.length, st.listing?.hidden ? t(" (+{0}개 생략)", st.listing.hidden) : "", sel.length ? t(" · {0}개 선택", sel.length) : ""))));
  if (dropHint !== null) panel.classList.add("dropping");
  refocusSearch(searchIn);
}

/** Same folder (or same search) as the last drawing: keep the scroll position; somewhere else: start at the top. */
function restoreScroll(st: State, list: HTMLElement) {
  const key = scrollKey(st);
  if (listScroll.key !== key) listScroll = { key, top: 0 };
  list.scrollTop = listScroll.top;
}

/** A redraw must not take the cursor out of the search box while the user is typing. */
let searchHadFocus = false;
function refocusSearch(input: HTMLInputElement) {
  if (!searchHadFocus) return;
  searchHadFocus = false;
  input.focus();
  const n = input.value.length;
  input.setSelectionRange(n, n);
}

function header(title: string): HTMLElement {
  return h("div", { class: "fhead" },
    h("span", { class: "ftitle" }, `📁 ${title}`),
    current ? h("button", { class: `btn small fsync ${syncTerm ? "primary" : "ghost"}`, title: syncTerm
      ? t("켜짐: 여기서 디렉토리를 옮기면 터미널에도 cd를 입력합니다 (vi 등 전체 화면 프로그램 중에는 입력하지 않음). 누르면 끕니다.")
      : t("꺼짐: 켜면 여기서 옮길 때 터미널에도 cd를 입력합니다"), onclick: () => setSync(!syncTerm) }, t("⇄ 터미널 동기화")) : null,
    h("button", { class: "btn small ghost", title: t("디렉토리 패널 닫기"), onclick: () => toggle() }, "✕"));
}

function errorBox(msg: string): HTMLElement {
  return h("div", { class: "callout bad ferror" },
    h("div", {}, msg),
    h("button", { class: "btn small", onclick: () => void reconnect() }, t("다시 연결")));
}

if (isOpenFlag) render(); // open by default: show the hint before any server is connected
