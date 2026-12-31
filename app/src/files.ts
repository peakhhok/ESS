import { api, errText, type FileEntry, type Listing, type LocalListing, type LocalRoots, type SearchResult } from "./api";
import { clear, drawInParts, contextMenu, field, h, modal, toast, type MenuEntry } from "./util";
import { fmtBytes, startDownload, startPanelUpload } from "./transfers";
import { applyHashes, byName, compareLists, countVerdicts, hashCandidates, listSig, type CmpEntry, type Counts, type Verdict } from "./foldercmp";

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
/** The server panel is open unless the user closed it last time. */
let isOpenFlag = (() => { try { return localStorage.getItem("ess.files.open") !== "0"; } catch { return true; } })();
function rememberOpen() { try { localStorage.setItem("ess.files.open", isOpenFlag ? "1" : "0"); } catch { /* not saved */ } }
/** The "내 PC" panel is closed unless the user opened it last time. */
let localOpenFlag = (() => { try { return localStorage.getItem("ess.files.localOpen") === "1"; } catch { return false; } })();
function rememberLocalOpen() { try { localStorage.setItem("ess.files.localOpen", localOpenFlag ? "1" : "0"); } catch { /* not saved */ } }

/** The terminal in front. The ONLY place that holds it: everything else asks `activeSession()`, so that
 *  following another terminal (split panes: the focused pane) is a change in this one function. */
let current: PanelSession | null = null;
function activeSession(): PanelSession | null {
  return current;
}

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
const DEFAULT_WIDTH_BOTH = 700;
const MIN_WIDTH = 260;
const savedWidth = (key: string, fallback: number) => { try { return Number(localStorage.getItem(key)) || fallback; } catch { return fallback; } };

/** Mounted next to the terminals: holds the server panel and the "내 PC" panel side by side (or one above the other
 *  when it is narrow). Both panels are always inside; each one is shown or hidden on its own. */
export const panel = h("div", { class: "files-dock hidden", style: `width:${Math.max(MIN_WIDTH, savedWidth("ess.files.width", DEFAULT_WIDTH))}px` });
/** The server's directories (what the single "디렉토리" panel always was). */
const serverPane = h("div", { class: `files-panel ${isOpenFlag ? "" : "hidden"}`, "aria-label": t("디렉토리") });
/** This PC's folders. */
const localPane = h("div", { class: `local-panel ${localOpenFlag ? "" : "hidden"}`, "aria-label": t("로컬 디렉토리") });
/** Top of the dock: the compare button, and the summary while a compare is shown. */
const cmpBar = h("div", { class: "cmp-bar" });
/** The two panels (side by side or stacked); the compare bar sits above them. */
const panes = h("div", { class: "files-panes" }, serverPane, localPane);
panel.append(cmpBar, panes);

/** Drag handle on the dock's left edge (it sits beside the dock, so a redraw of a panel keeps it). */
export const handle = h("div", { class: "files-resize hidden", title: t("끌어서 너비 조절 · 더블클릭: 기본 너비"), role: "separator", "aria-orientation": "vertical" });

/** Both panels are showing (the server one needs a terminal in front to have anything to show). */
const bothShown = () => isOpenFlag && localOpenFlag && !!activeSession();
const widthKey = () => (bothShown() ? "ess.files.width2" : "ess.files.width");
const minWidth = () => (bothShown() ? MIN_WIDTH * 2 : MIN_WIDTH);
const defaultWidth = () => (bothShown() ? DEFAULT_WIDTH_BOTH : DEFAULT_WIDTH);

function setWidth(w: number, save: boolean) {
  const room = (panel.parentElement?.clientWidth ?? 1200) - 300; // keep some room for the terminal
  const width = Math.round(Math.min(Math.max(w, minWidth()), Math.max(MIN_WIDTH, room)));
  panel.style.width = `${width}px`;
  if (save) { try { localStorage.setItem(widthKey(), String(width)); } catch { /* not saved */ } }
  updateStack();
}

/** Side by side while there is room for two panels, otherwise one above the other. */
function updateStack() {
  panel.classList.toggle("stack", bothShown() && panel.clientWidth > 0 && panel.clientWidth < MIN_WIDTH * 2 + 40);
}
if (typeof ResizeObserver !== "undefined") new ResizeObserver(() => updateStack()).observe(panel);
/** A smaller window shrinks two panels to the room there is (one panel keeps its width, as it always did). */
window.addEventListener("resize", () => { if (bothShown()) setWidth(savedWidth(widthKey(), defaultWidth()), false); });

/** Show or hide the dock and its two panels to match the two switches (and whether a terminal is in front). */
function syncDock(resize = true) {
  const any = isOpenFlag || localOpenFlag;
  const idle = !activeSession() && !localOpenFlag; // nothing to show: give the room back to the terminal
  panel.classList.toggle("hidden", !any);
  handle.classList.toggle("hidden", !any);
  panel.classList.toggle("idle", idle);
  handle.classList.toggle("idle", idle);
  serverPane.classList.toggle("hidden", !isOpenFlag);
  serverPane.classList.toggle("idle", !activeSession());
  localPane.classList.toggle("hidden", !localOpenFlag);
  panel.classList.toggle("both", bothShown());
  if (resize) setWidth(savedWidth(widthKey(), defaultWidth()), false);
  else updateStack();
}

{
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
  handle.addEventListener("dblclick", () => setWidth(defaultWidth(), true));
}
const onToggle: Array<(open: boolean) => void> = [];
const onLocalToggle: Array<(open: boolean) => void> = [];

/** Called when the server panel is switched on or off. */
export function onPanelToggle(f: (open: boolean) => void) {
  onToggle.push(f);
}
/** Called when the "내 PC" panel is switched on or off. */
export function onLocalPanelToggle(f: (open: boolean) => void) {
  onLocalToggle.push(f);
}
export const isOpen = () => isOpenFlag;
export const isLocalOpen = () => localOpenFlag;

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

const cur = () => { const sess = activeSession(); return sess ? stateOf(sess.serverId) : null; };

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
  const sess = activeSession();
  if (!sess || !st?.browserId) return;
  const browserId = st.browserId;
  try {
    editorMod ??= await import("./editor");
  } catch (e) {
    return void toast(t("편집기를 불러오지 못했습니다: {0}", errText(e)), "err");
  }
  editing = { browserId, orphan: false };
  const serverName = sess.serverName;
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
  syncDock();
  for (const f of onToggle) f(isOpenFlag);
  if (isOpenFlag) void show();
  else {
    void closeAll();
    renderLocal(); // (its upload button needs the server panel)
  }
}

/** Switch the "내 PC" panel on or off (independent of the server panel). */
export function toggleLocal() {
  localOpenFlag = !localOpenFlag;
  rememberLocalOpen();
  syncDock();
  for (const f of onLocalToggle) f(localOpenFlag);
  if (localOpenFlag) void showLocal();
  if (isOpenFlag) render(); // (its "받기" goes to this panel now)
}

async function closeAll() {
  const ids = [...states.values()].map((s) => s.browserId).filter((x): x is string => !!x);
  states.clear();
  clear(serverPane);
  ids.forEach(closeBrowser);
}

/** The terminal in front changed (or there is none). */
export function setSession(s: PanelSession | null) {
  current = s;
  syncDock();
  if (isOpenFlag) void show();
  else renderLocal();
}

/** The shell reported a new directory (OSC 7). */
export function onCwd(sessionId: string, cwd: string) {
  const sess = activeSession();
  if (!isOpenFlag || !sess || sess.id !== sessionId) return;
  sess.cwd = cwd;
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
  clear(serverPane);
  localReset();
  syncDock();
  if (isOpenFlag) render();
}

async function show() {
  render();
  const st = cur();
  const sess = activeSession();
  if (!sess || !st) return;
  if (!st.browserId) {
    await connectBrowser();
  } else if (st.follow && sess.cwd && st.path !== sess.cwd) {
    await go(sess.cwd, { manual: false });
  } else if (!st.listing) {
    await go(st.path || sess.cwd || "~", { manual: false });
  }
}

async function connectBrowser() {
  const sess = activeSession();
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
  const sess = activeSession();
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
    entries.push({ label: t("⬇ 받기"), onClick: () => downloadFrom(dir, [name]) });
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
  if (!st || !st.listing) return;
  downloadFrom(st.listing.path, names);
}

/** Download `names` of the server folder `dir`: into the folder the "내 PC" panel shows (`localDir`, or the panel's
 *  current folder while it is open), else the user picks the folder in a dialog (the way it always was). */
function downloadFrom(dir: string, names: string[], localDir?: string) {
  const sess = activeSession();
  if (!sess || names.length === 0) return;
  const into = localDir ?? (localOpenFlag ? local.listing?.path : undefined);
  void startDownload({ serverId: sess.serverId, dir, names, localDir: into, onDone: into ? () => refreshLocal() : undefined });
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

function select(st: { listing: { entries: { name: string }[] } | null; selected: Set<string>; anchor: string | null }, name: string, ev: { ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }) {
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
  const sess = activeSession();
  if (!isOpenFlag || !sess) return null;
  const st = cur();
  if (!st?.listing) return null;
  const el = document.elementFromPoint(clientX, clientY);
  if (!el || !serverPane.contains(el)) return null;
  const row = el.closest<HTMLElement>(".frow[data-dir]");
  const name = row?.dataset.name;
  return { serverId: sess.serverId, dir: name ? join(st.listing.path, name) : st.listing.path };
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
  serverPane.classList.toggle("dropping", dropHint !== null);
  for (const r of serverPane.querySelectorAll<HTMLElement>(".frow")) r.classList.toggle("drop", dropHint !== null && dropHint !== "" && r.dataset.name === dropHint);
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
    onclick: () => { for (const r of serverPane.querySelectorAll(".frow.hit.sel")) r.classList.remove("sel"); },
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
const scrollKey = (st: State) => `${activeSession()?.serverId}|${st.path}|${st.search?.gen ?? 0}`;

function render() {
  cmpCheck(renderLocal);
  renderCmpBar();
  const oldList = serverPane.querySelector<HTMLElement>(".flist");
  if (oldList) listScroll.top = oldList.scrollTop;
  searchHadFocus = document.activeElement instanceof HTMLElement && document.activeElement.classList.contains("fsearch-in");
  clear(serverPane);
  syncDock(false);
  if (!isOpenFlag) return;
  const sess = activeSession();
  if (!sess) {
    serverPane.append(header(t("디렉토리")), h("div", { class: "fmsg muted" }, t("연결된 서버가 없습니다. 서버에 연결하면 그 서버의 폴더를 여기서 볼 수 있어요.")));
    return;
  }
  const st = stateOf(sess.serverId);
  serverPane.append(header(sess.serverName));

  if (!st.browserId) {
    serverPane.append(st.error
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
    title: sess.cwd ? (st.follow ? t("터미널의 폴더를 따라가는 중 (직접 이동하면 멈춥니다)") : t("터미널의 현재 폴더로 이동하고 다시 따라갑니다")) : t("이 서버는 터미널 폴더를 알 수 없습니다 (폴더 추적 미설치)"),
    disabled: !sess.cwd,
    onclick: () => { st.follow = true; const c = activeSession()?.cwd; if (c) void go(c, { manual: false }); },
  }, "⌖");
  const reload = h("button", { class: "btn small ghost", title: t("새로고침"), onclick: () => refresh() }, "↻");
  serverPane.append(h("div", { class: "fbar" }, up, path, follow, reload));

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
  serverPane.append(h("div", { class: "fsearch" }, searchIn, kind,
    h("button", { class: "btn small", title: t("검색"), onclick: () => void runSearch() }, "🔍")));

  // toolbar
  const sel = selectedEntries(st);
  serverPane.append(h("div", { class: "ftools" },

    h("button", { class: "btn small", disabled: sel.length === 0, title: t("선택한 항목을 이 PC로 받기"), onclick: () => download(sel.map((e) => e.name)) }, t("⬇ 받기")),
    h("button", { class: "btn small", disabled: sel.length !== 1 || sel[0].is_dir, title: t("서버의 파일을 바로 편집 (Enter)"), onclick: () => sel[0] && editEntry(st, sel[0]) }, t("📝 편집")),
    h("button", { class: "btn small", title: t("새 폴더"), onclick: () => void newFolder() }, t("＋ 폴더")),
    h("button", { class: "btn small", disabled: sel.length !== 1, onclick: () => sel[0] && void rename(sel[0]) }, t("✎ 이름")),
    h("button", { class: "btn small danger", disabled: sel.length === 0, onclick: () => void remove(sel) }, t("🗑 삭제"))));

  if (st.error) serverPane.append(errorBox(st.error));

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
    serverPane.append(list);
    restoreScroll(st, list);
    refocusSearch(searchIn);
    return;
  }
  const rowOf = (item: Row<FileEntry>): HTMLElement => {
    if ("ghost" in item) return ghostRow(item.ghost);
    const e = item.e;
    const cv = cmp?.verdicts.get(e.name);
    const row = h("div", {
      class: `frow ${st.selected.has(e.name) ? "sel" : ""}${e.access === "none" ? " noacc" : ""}${cmpClass(cv)}`,
      "data-name": e.name,
      "data-dir": e.is_dir ? "1" : null,
      title: (e.is_symlink ? t("{0} (바로가기 — 받기에서는 제외됩니다)", e.name) : e.name) + (e.is_dir ? "" : t("\n크기: {0}", fmtBytes(e.size))) + (e.modified !== null ? t("\n수정: {0}", fmtTime(e.modified)) : "") + accessNote(e) + cmpTitle(cv, "server"),
      onclick: (ev: MouseEvent) => { select(st, e.name, ev); render(); (serverPane.querySelector(".flist") as HTMLElement | null)?.focus({ preventScroll: true }); },
      ondblclick: () => openEntry(st, e),
      onpointerdown: (ev: PointerEvent) => rowDown(ev, "server", e.name),
      oncontextmenu: (ev: MouseEvent) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!st.selected.has(e.name)) { st.selected = new Set([e.name]); st.anchor = e.name; render(); }
        rowMenu(ev.clientX, ev.clientY, st, e);
      },
    },
      h("span", { class: "ficon" }, e.is_dir ? "📁" : e.is_symlink ? "🔗" : "📄"),
      h("span", { class: `fname${e.access === "none" ? " acc-none" : e.access === "read" ? " acc-read" : ""}` }, e.name),
      h("span", { class: "fsize muted" }, cmpMark(cv, "server"), e.is_dir ? "" : fmtBytes(e.size)),
      showPerms ? h("span", { class: "fsub muted mono", title: e.mode !== null ? t("권한 {0}", e.mode.toString(8).padStart(3, "0")) : "" },
        h("span", { class: "fmode" }, modeText(e)), " ", h("span", { class: "fowner" }, ownerText(e)), " ", h("span", { class: "ftime" }, fmtTime(e.modified))) : null);
    return row;
  };
  serverDrawn = drawRows(list, mergeRows(entries, cmp?.ghostsServer), rowOf, serverDrawn, scrollKey(st));
  if (!st.loading && entries.length === 0 && !st.error) list.append(h("div", { class: "fmsg muted" }, t("비어 있는 폴더입니다. 파일을 끌어다 놓으면 올라갑니다.")));
  serverPane.append(list);
  restoreScroll(st, list);
  serverPane.append(h("div", { class: "ffoot muted" },
    h("label", { class: "fperm", title: t("각 항목 아래에 권한(rwx), 소유자:그룹, 수정 시각을 보여 줍니다") },
      h("input", { type: "checkbox", checked: showPerms, onchange: (e: Event) => setPerms((e.target as HTMLInputElement).checked) }), t("권한·소유자")),
    h("span", {}, st.loading ? t("불러오는 중…") : t("{0}개 항목{1}{2} · 끌어다 놓으면 업로드", entries.length, st.listing?.hidden ? t(" (+{0}개 생략)", st.listing.hidden) : "", sel.length ? t(" · {0}개 선택", sel.length) : ""))));
  if (dropHint !== null) serverPane.classList.add("dropping");
  refocusSearch(searchIn);
}

/** Rows of a folder, in parts. The same folder drawn again keeps as many rows as before (and so the scroll position). */
const ROWS = 500;
type Drawn = { key: string; count: () => number };
let serverDrawn: Drawn = { key: "", count: () => 0 };
let localDrawn: Drawn = { key: "", count: () => 0 };
function drawRows<T>(list: HTMLElement, rows: T[], make: (row: T) => Node, last: Drawn, key: string): Drawn {
  return { key, count: drawInParts(list, rows, make, ROWS, key === last.key ? Math.max(ROWS, last.count()) : ROWS) };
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
    activeSession() ? h("button", { class: `btn small fsync ${syncTerm ? "primary" : "ghost"}`, title: syncTerm
      ? t("켜짐: 여기서 디렉토리를 옮기면 터미널에도 cd를 입력합니다 (vi 등 전체 화면 프로그램 중에는 입력하지 않음). 누르면 끕니다.")
      : t("꺼짐: 켜면 여기서 옮길 때 터미널에도 cd를 입력합니다"), onclick: () => setSync(!syncTerm) }, t("⇄ 터미널 동기화")) : null,
    h("button", { class: "btn small ghost", title: t("디렉토리 패널 닫기"), onclick: () => toggle() }, "✕"));
}

function errorBox(msg: string): HTMLElement {
  return h("div", { class: "callout bad ferror" },
    h("div", {}, msg),
    h("button", { class: "btn small", onclick: () => void reconnect() }, t("다시 연결")));
}

// ---- the "내 PC" panel: this PC's folders (looking and moving only; nothing here changes a file) ----------

interface LocalState {
  /** The folder shown (the full path the backend reported). */
  path: string;
  listing: LocalListing | null;
  roots: LocalRoots | null;
  selected: Set<string>;
  anchor: string | null;
  error: string | null;
  loading: boolean;
  /** Bumped by every request so a slow answer cannot overwrite a newer one. */
  gen: number;
  /** Names from Z to A (folders stay first). */
  desc: boolean;
}

const local: LocalState = { path: "", listing: null, roots: null, selected: new Set(), anchor: null, error: null, loading: false, gen: 0, desc: false };
let localScroll: { key: string; top: number } = { key: "", top: 0 };

/** Forget what the panel showed (the vault locked: a folder listing must not stay on screen behind the lock). */
function localReset() {
  local.gen++;
  local.path = "";
  local.listing = null;
  local.roots = null;
  local.selected.clear();
  local.anchor = null;
  local.error = null;
  local.loading = false;
  clear(localPane);
}

/** Join with the separator the path already uses (`C:\Users` + `me`, `/home` + `me`). */
function joinLocal(dir: string, name: string): string {
  const sep = dir.includes("\\") && !dir.startsWith("/") ? "\\" : "/";
  return dir.endsWith(sep) ? dir + name : dir + sep + name;
}

/** Load the panel the first time it is shown. */
async function showLocal() {
  renderLocal();
  if (local.listing || local.loading) return;
  local.loading = true;
  try { local.roots ??= await api.localRoots(); } catch { /* the path bar still works */ }
  local.loading = false;
  await localGo(local.path || "");
}

async function localGo(path: string) {
  const gen = ++local.gen;
  local.loading = true;
  renderLocal();
  try {
    const l = await api.localList(path);
    if (local.gen !== gen) return;
    local.listing = l;
    local.path = l.path;
    local.selected.clear();
    local.anchor = null;
    local.error = null;
  } catch (e) {
    if (local.gen !== gen) return;
    local.error = errText(e);
  }
  local.loading = false;
  renderLocal();
}

/** Look at the folder again (after a transfer, or the refresh button). */
export function refreshLocal() {
  if (localOpenFlag && local.listing) void localGo(local.listing.path);
}

function localSorted(): LocalListing["entries"] {
  const l = local.listing?.entries ?? [];
  if (!local.desc) return l;
  const dirs = l.filter((e) => e.is_dir).reverse();
  const files = l.filter((e) => !e.is_dir).reverse();
  return [...dirs, ...files];
}

/** Where the server panel is looking, if it can receive files right now. */
function serverDest(): string | null {
  const st = cur();
  return isOpenFlag && activeSession() && st?.listing ? st.listing.path : null;
}

function localSelectedNames(): string[] {
  return localSorted().filter((e) => local.selected.has(e.name)).map((e) => e.name);
}

/** Upload `names` of the folder the "내 PC" panel shows into the server folder `dest`. */
function uploadToServer(names: string[], dest: string) {
  const sess = activeSession();
  const dir = local.listing?.path;
  if (!sess || !dir || names.length === 0) return;
  startPanelUpload({ serverId: sess.serverId, serverName: sess.serverName, localDir: dir, names, dest, onDone: () => refresh() });
}

function localOpenEntry(name: string, isDir: boolean) {
  if (!local.listing || !isDir) return;
  void localGo(joinLocal(local.listing.path, name));
}

function localMenu(x: number, y: number, name: string | null) {
  const names = localSelectedNames();
  const dest = serverDest();
  const entries: MenuEntry[] = [];
  const e = name ? local.listing?.entries.find((x) => x.name === name) : undefined;
  if (e) {
    if (e.is_dir && names.length <= 1) entries.push({ label: t("열기"), onClick: () => localOpenEntry(e.name, true) });
    entries.push({
      label: names.length > 1 ? t("⬆ {0}개 서버로 올리기", names.length) : t("⬆ 서버로 올리기"),
      disabled: dest === null,
      onClick: () => { if (dest) uploadToServer(names, dest); },
    }, "sep");
  }
  entries.push({ label: t("↻ 새로고침"), onClick: () => refreshLocal() });
  contextMenu(x, y, entries);
}

function localHeader(): HTMLElement {
  return h("div", { class: "fhead" },
    h("span", { class: "ftitle" }, t("💻 로컬 디렉토리")),
    h("button", { class: "btn small ghost", title: t("로컬 디렉토리 패널 닫기"), onclick: () => toggleLocal() }, "✕"));
}

function renderLocal() {
  cmpCheck(() => { if (isOpenFlag) render(); });
  renderCmpBar();
  const oldList = localPane.querySelector<HTMLElement>(".flist");
  if (oldList) localScroll.top = oldList.scrollTop;
  clear(localPane);
  if (!localOpenFlag) return;
  localPane.append(localHeader());
  const l = local.listing;

  // path bar
  const path = h("input", { class: "mono fpath", type: "text", value: l?.path ?? local.path, spellcheck: false, title: t("경로를 입력하고 Enter"),
    onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") void localGo((e.target as HTMLInputElement).value); } });
  const up = h("button", { class: "btn small ghost", title: t("위 폴더"), disabled: !l?.parent, onclick: () => { if (l?.parent) void localGo(l.parent); } }, "⬆");
  const reload = h("button", { class: "btn small ghost", title: t("새로고침"), onclick: () => refreshLocal() }, "↻");
  localPane.append(h("div", { class: "fbar" }, up, path, reload));

  // quick moves: home, downloads and (Windows) the drives
  const roots = local.roots;
  const quick = h("div", { class: "lquick" });
  if (roots?.home) quick.append(h("button", { class: "btn small ghost", title: roots.home, onclick: () => void localGo(roots.home!) }, t("🏠 홈")));
  if (roots?.downloads) quick.append(h("button", { class: "btn small ghost", title: roots.downloads, onclick: () => void localGo(roots.downloads!) }, t("⬇ 다운로드")));
  if (roots && roots.drives.length > 0) {
    const here = roots.drives.find((d) => (l?.path ?? "").toLowerCase().startsWith(d.path.toLowerCase().slice(0, 2)));
    quick.append(h("select", { class: "ldrive", title: t("드라이브 선택"), onchange: (e: Event) => void localGo((e.target as HTMLSelectElement).value) },
      ...roots.drives.map((d) => h("option", { value: d.path, selected: d === here }, `💽 ${d.label}`))));
  }
  if (quick.childNodes.length > 0) localPane.append(quick);

  // toolbar
  const names = localSelectedNames();
  const dest = serverDest();
  localPane.append(h("div", { class: "ftools" },
    h("button", { class: "btn small", disabled: names.length === 0 || dest === null,
      title: dest === null ? t("서버 디렉토리 패널을 켜고 서버에 연결하면 올릴 수 있습니다") : t("선택한 항목을 서버의 {0} 로 올리기", dest),
      onclick: () => { if (dest) uploadToServer(names, dest); } }, t("⬆ 서버로 올리기")),
    h("button", { class: "btn small ghost", title: t("이름 순서 바꾸기"), onclick: () => { local.desc = !local.desc; renderLocal(); } }, local.desc ? t("이름 ▼") : t("이름 ▲"))));

  if (local.error) {
    localPane.append(h("div", { class: "callout bad ferror" },
      h("div", {}, local.error),
      h("button", { class: "btn small", onclick: () => void localGo(l?.path ?? "") }, l ? t("다시 시도") : t("홈으로"))));
  }

  const list = h("div", { class: "flist", tabindex: "0",
    oncontextmenu: (e: MouseEvent) => { e.preventDefault(); localMenu(e.clientX, e.clientY, null); },
    onkeydown: (e: KeyboardEvent) => {
      const sel = localSelectedNames();
      if (e.key === "Enter" && sel.length === 1) { e.preventDefault(); localOpenEntry(sel[0], !!l?.entries.find((x) => x.name === sel[0])?.is_dir); }
      else if (e.key === "Backspace" && l?.parent) { e.preventDefault(); void localGo(l.parent); }
      else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") { e.preventDefault(); local.selected = new Set((l?.entries ?? []).map((x) => x.name)); renderLocal(); }
    } });
  const rows = mergeRows(localSorted(), cmp?.ghostsLocal, local.desc);
  const rowOf = (item: (typeof rows)[number]): HTMLElement => {
    if ("ghost" in item) return ghostRow(item.ghost);
    const e = item.e;
    const cv = cmp?.verdicts.get(e.name);
    const row = h("div", {
      class: `frow ${local.selected.has(e.name) ? "sel" : ""}${cmpClass(cv)}`,
      "data-name": e.name,
      "data-dir": e.is_dir ? "1" : null,
      title: (e.is_symlink ? t("{0} (바로가기)", e.name) : e.name) + (e.is_dir ? "" : t("\n크기: {0}", fmtBytes(e.size))) + (e.modified !== null ? t("\n수정: {0}", fmtTime(e.modified)) : "") + (e.name.endsWith(".ess-part") ? t("\n이어받기용 임시 파일입니다") : "") + cmpTitle(cv, "local"),
      onclick: (ev: MouseEvent) => { select(local, e.name, ev); renderLocal(); (localPane.querySelector(".flist") as HTMLElement | null)?.focus({ preventScroll: true }); },
      ondblclick: () => localOpenEntry(e.name, e.is_dir),
      onpointerdown: (ev: PointerEvent) => rowDown(ev, "local", e.name),
      oncontextmenu: (ev: MouseEvent) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!local.selected.has(e.name)) { local.selected = new Set([e.name]); local.anchor = e.name; renderLocal(); }
        localMenu(ev.clientX, ev.clientY, e.name);
      },
    },
      h("span", { class: "ficon" }, e.is_dir ? "📁" : e.is_symlink ? "🔗" : "📄"),
      h("span", { class: "fname" }, e.name),
      h("span", { class: "fsize muted" }, cmpMark(cv, "local"), e.is_dir ? "" : fmtBytes(e.size)));
    return row;
  };
  localDrawn = drawRows(list, rows, rowOf, localDrawn, l?.path ?? "");
  if (!local.loading && l && l.entries.length === 0 && !local.error) list.append(h("div", { class: "fmsg muted" }, t("비어 있는 폴더입니다.")));
  if (!l && !local.loading && !local.error) {
    list.append(h("div", { class: "fmsg muted" }, h("button", { class: "btn small", onclick: () => void showLocal() }, t("로컬 폴더 불러오기"))));
  }
  localPane.append(list);
  const key = `${l?.path ?? ""}`;
  if (localScroll.key !== key) localScroll = { key, top: 0 };
  list.scrollTop = localScroll.top;

  const extra = [
    l && l.hidden ? t(" (+{0}개 생략)", l.hidden) : "",
    l && l.skipped ? t(" ({0}개는 읽을 수 없어 건너뜀)", l.skipped) : "",
    names.length ? t(" · {0}개 선택", names.length) : "",
  ].join("");
  localPane.append(h("div", { class: "ffoot muted" },
    h("span", {}, local.loading ? t("불러오는 중…") : t("{0}개 항목{1} · 보기·이동만 합니다 (지우거나 바꾸지 않아요)", l?.entries.length ?? 0, extra))));
}

// ---- folder compare: the two panels' current folders, by name (read-only: nothing is written or moved) ----

interface Compare {
  serverId: string;
  serverDir: string;
  localDir: string;
  /** What the listings looked like when compared: any other listing (another folder, changed content) ends the compare. */
  serverSig: string;
  localSig: string;
  verdicts: Map<string, Verdict>;
  counts: Counts;
  /** Names only the PC has, shown as placeholder rows in the server panel (and the other way round). */
  ghostsServer: CmpEntry[];
  ghostsLocal: CmpEntry[];
  /** Why some files could not be compared by content (backend reason code -> count). */
  notDone: Map<string, number>;
  exact: boolean;
  /** A listing was cut short, so the result is not complete. */
  partial: boolean;
}

let cmp: Compare | null = null;
let cmpBusy = false;
let cmpExact = (() => { try { return localStorage.getItem("ess.files.cmpExact") === "1"; } catch { return false; } })();
const clockNoteSeen = () => { try { return localStorage.getItem("ess.files.cmpClockNote") === "1"; } catch { return true; } };
function markClockNoteSeen() { try { localStorage.setItem("ess.files.cmpClockNote", "1"); } catch { /* not saved */ } }

/** Both panels are open on a folder and a server is connected: a compare can start. */
function cmpReady(): boolean {
  const st = cur();
  return isOpenFlag && localOpenFlag && !!activeSession() && !!st?.browserId && !!st.listing && !st.loading && !!local.listing && !local.loading;
}

/** The compare ends when either panel shows something else than when it was made (another folder, changed
 *  content, another server, a panel closed). The same content again (a refresh) keeps it. */
function cmpCheck(redrawOther: () => void) {
  if (!cmp) return;
  const st = states.get(cmp.serverId);
  const ok = isOpenFlag && localOpenFlag && activeSession()?.serverId === cmp.serverId
    && !!st?.listing && st.listing.path === cmp.serverDir && listSig(st.listing.entries) === cmp.serverSig
    && !!local.listing && local.listing.path === cmp.localDir && listSig(local.listing.entries) === cmp.localSig;
  if (ok) return;
  cmp = null;
  redrawOther(); // the other panel still shows the colors and placeholder rows
}

function clearCompare() {
  cmp = null;
  markClockNoteSeen();
  if (isOpenFlag) render(); else renderCmpBar();
  renderLocal();
}

async function runCompare() {
  const sess = activeSession();
  const st = cur();
  if (cmpBusy || !cmpReady() || !sess || !st?.listing || !st.browserId || !local.listing) return;
  const sl = st.listing;
  const ll = local.listing;
  const verdicts = compareLists(sl.entries, ll.entries);
  let notDone = new Map<string, number>();
  cmp = null;
  cmpBusy = true;
  renderCmpBar();
  try {
    const names = cmpExact ? hashCandidates(sl.entries, ll.entries, verdicts) : [];
    if (names.length > 0) {
      const pairs = await api.compareHashes(st.browserId, sl.path, ll.path, names);
      notDone = applyHashes(verdicts, sl.entries, ll.entries, pairs);
    }
  } catch (e) {
    cmpBusy = false;
    renderCmpBar();
    return void toast(errText(e), "err");
  }
  cmpBusy = false;
  const stillHere = activeSession()?.serverId === sess.serverId && cmpReady() && cur()?.listing === sl && local.listing === ll;
  if (!stillHere) {
    renderCmpBar();
    return void toast(t("비교하는 사이 폴더가 바뀌어 결과를 버렸습니다. 다시 눌러 주세요"), "err");
  }
  cmp = {
    serverId: sess.serverId, serverDir: sl.path, localDir: ll.path,
    serverSig: listSig(sl.entries), localSig: listSig(ll.entries),
    verdicts, counts: countVerdicts(verdicts),
    ghostsServer: ll.entries.filter((e) => verdicts.get(e.name)?.only === "local"),
    ghostsLocal: sl.entries.filter((e) => verdicts.get(e.name)?.only === "server"),
    notDone, exact: cmpExact, partial: sl.hidden > 0 || ll.hidden > 0 || ll.skipped > 0,
  };
  render();
  renderLocal();
}

function setCmpExact(on: boolean) {
  cmpExact = on;
  try { localStorage.setItem("ess.files.cmpExact", on ? "1" : "0"); } catch { /* not saved */ }
}

const NOT_DONE_TEXT: Record<string, (n: number) => string> = {
  big: (n) => t("256 MiB 초과 {0}개", n),
  count: (n) => t("200개 초과 {0}개", n),
  total: (n) => t("합계 2 GiB 초과 {0}개", n),
  link: (n) => t("바로가기 {0}개", n),
  unreadable: (n) => t("읽을 수 없음 {0}개", n),
  name: (n) => t("이름 문제 {0}개", n),
};

function renderCmpBar() {
  clear(cmpBar);
  const ready = cmpReady();
  cmpBar.append(
    h("button", { class: "btn small cmp-run", disabled: !ready || cmpBusy,
      title: ready ? t("두 패널의 현재 폴더를 이름으로 맞춰 봅니다. 읽기만 하며 어느 쪽도 바꾸지 않아요 (하위 폴더는 보지 않음)")
        : t("서버 디렉토리와 로컬 디렉토리를 둘 다 열고 서버에 연결하면 비교할 수 있습니다"),
      onclick: () => void runCompare() }, cmpBusy ? t("비교 중…") : t("⇆ 비교")),
    h("label", { class: "cmp-exact", title: t("이름과 크기가 같은 파일은 SHA-256 으로 내용까지 비교합니다 (한 번에 200개, 파일당 256 MiB 까지)") },
      h("input", { type: "checkbox", class: "cmp-exact-in", checked: cmpExact, onchange: (e: Event) => setCmpExact((e.target as HTMLInputElement).checked) }),
      t("정확히 비교(SHA-256)")));
  if (!cmp) return;
  const c = cmp.counts;
  cmpBar.append(
    h("span", { class: "cmp-sum" }, t("다름 {0} · 한쪽에만 {1} · 같음 {2}", c.diff, c.only, c.same)),
    h("button", { class: "btn small ghost cmp-off", title: t("색 표시와 빈 자리 줄을 없앱니다"), onclick: () => clearCompare() }, t("비교 끄기")));
  const notes = h("div", { class: "cmp-notes" });
  if (!clockNoteSeen()) {
    notes.append(h("div", { class: "cmp-note cmp-clock" },
      h("button", { class: "btn small ghost", title: t("다시 보지 않기"), onclick: () => { markClockNoteSeen(); renderCmpBar(); } }, "✕")));
  }
  if (cmp.notDone.size > 0) {
    const parts = [...cmp.notDone].map(([k, n]) => (NOT_DONE_TEXT[k] ?? NOT_DONE_TEXT.unreadable)(n));
    notes.append(h("div", { class: "cmp-note warn cmp-skip" }, t("SHA-256 으로 확인하지 못한 파일(크기·시각으로만 비교): {0}", parts.join(", "))));
  }
  if (cmp.partial) notes.append(h("div", { class: "cmp-note warn" }, t("폴더 안 항목이 너무 많거나 읽을 수 없어 일부는 목록에 없습니다. 비교도 그 부분은 빠져 있습니다.")));
  if (notes.childNodes.length > 0) cmpBar.append(notes);
}

type Row<E> = { e: E } | { ghost: CmpEntry };
/** The panel's own rows plus the placeholder rows for what only the other side has, in the usual order
 *  (folders first, then by name), so both panels line up. Without placeholders: the rows as they are. */
function mergeRows<E extends { name: string; is_dir: boolean }>(own: E[], ghosts: CmpEntry[] | undefined, desc = false): Row<E>[] {
  const rows: Row<E>[] = own.map((e) => ({ e }));
  if (!ghosts || ghosts.length === 0) return rows;
  for (const g of ghosts) rows.push({ ghost: g });
  const of = (r: Row<E>) => ("e" in r ? r.e : r.ghost);
  rows.sort((a, b) => byName(of(a), of(b)));
  if (!desc) return rows;
  return [...rows.filter((r) => of(r).is_dir).reverse(), ...rows.filter((r) => !of(r).is_dir).reverse()];
}

function ghostRow(g: CmpEntry): HTMLElement {
  return h("div", { class: "frow cmp-ghost", "data-ghost": g.name, title: t("{0}\n이쪽에는 없습니다", g.name) },
    h("span", { class: "ficon" }, g.is_dir ? "📁" : "📄"),
    h("span", { class: "fname" }, g.name),
    h("span", { class: "fsize muted" }, t("없음")));
}

const cmpClass = (v: Verdict | undefined) => (v ? ` cmp-${v.kind}` : "");

/** ▲ on the side whose file is newer, ≠ when the content differs, ✓ when the content was checked and is the same. */
function cmpMark(v: Verdict | undefined, side: Side): HTMLElement | null {
  if (!v) return null;
  const marks: HTMLElement[] = [];
  if (v.kind === "diff" && v.newer === side) marks.push(h("span", { class: "cmpmark newer", title: t("이쪽이 더 최근에 바뀌었습니다") }, "▲"));
  if (v.kind === "diff" && v.why === "content") marks.push(h("span", { class: "cmpmark content", title: t("내용이 다릅니다 (SHA-256)") }, "≠"));
  if (v.kind === "same" && v.hashed) marks.push(h("span", { class: "cmpmark ok", title: t("내용이 같습니다 (SHA-256)") }, "✓"));
  return marks.length ? h("span", {}, ...marks) : null;
}

function cmpTitle(v: Verdict | undefined, side: Side): string {
  if (!v) return "";
  if (v.kind === "only") return "\n" + t("비교: 이쪽에만 있음");
  if (v.kind === "same") return "\n" + (v.hashed ? t("비교: 같음 (SHA-256 일치)") : t("비교: 같음"));
  const why = v.why === "size" ? t("크기가 다름") : v.why === "time" ? t("수정 시각이 다름") : v.why === "kind" ? t("한쪽은 폴더, 한쪽은 파일") : t("내용이 다름 (SHA-256)");
  return "\n" + t("비교: 다름 — {0}", why) + (v.newer === side ? " · " + t("이쪽이 더 최근") : "");
}

// ---- dragging between the two panels: local -> server uploads, server -> local downloads -----------------
// (Plain pointer events: with the window's file-drop handling on, the browser's own drag and drop does
// not work inside the page.)

type Side = "server" | "local";
interface Drag {
  side: Side;
  name: string;
  x0: number;
  y0: number;
  started: boolean;
  names: string[];
  ghost: HTMLElement | null;
  marks: HTMLElement[];
}
let drag: Drag | null = null;

function rowDown(ev: PointerEvent, side: Side, name: string) {
  if (ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey) return; // those are selection clicks
  endDrag();
  drag = { side, name, x0: ev.clientX, y0: ev.clientY, started: false, names: [], ghost: null, marks: [] };
  window.addEventListener("pointermove", dragMove);
  window.addEventListener("pointerup", dragUp);
  window.addEventListener("pointercancel", endDrag);
  window.addEventListener("keydown", dragKey, true);
}

function endDrag() {
  const d = drag;
  drag = null;
  window.removeEventListener("pointermove", dragMove);
  window.removeEventListener("pointerup", dragUp);
  window.removeEventListener("pointercancel", endDrag);
  window.removeEventListener("keydown", dragKey, true);
  if (!d) return;
  d.ghost?.remove();
  for (const m of d.marks) m.classList.remove("pdrop");
  document.body.classList.remove("dragging-files");
}

function dragKey(ev: KeyboardEvent) {
  if (ev.key === "Escape") { ev.stopPropagation(); endDrag(); }
}

/** The names a drag from this row carries: the whole selection when the row is part of it, else just the row. */
function dragNames(side: Side, name: string): string[] {
  if (side === "server") {
    const st = cur();
    if (!st?.listing) return [];
    if (!st.selected.has(name)) { st.selected = new Set([name]); st.anchor = name; render(); }
    return st.listing.entries.filter((e) => st.selected.has(e.name)).map((e) => e.name);
  }
  if (!local.selected.has(name)) { local.selected = new Set([name]); local.anchor = name; renderLocal(); }
  return localSelectedNames();
}

/** What a drag from `side` would hit at this point: a folder row (that folder) or the panel (its current folder). */
function dropSpot(side: Side, x: number, y: number): { dir: string; row: HTMLElement | null; pane: HTMLElement } | null {
  const el = document.elementFromPoint(x, y);
  if (!el) return null;
  const pane = side === "local" ? serverPane : localPane;
  if (!pane.contains(el)) return null;
  let base: string;
  if (side === "local") {
    const dest = serverDest();
    if (dest === null) return null;
    base = dest;
  } else {
    if (!local.listing) return null;
    base = local.listing.path;
  }
  const row = el.closest<HTMLElement>(".frow[data-dir]");
  const name = row?.dataset.name;
  if (!row || !name) return { dir: base, row: null, pane };
  return { dir: side === "local" ? join(base, name) : joinLocal(base, name), row, pane };
}

function dragMove(ev: PointerEvent) {
  const d = drag;
  if (!d) return;
  if (!d.started) {
    if (Math.hypot(ev.clientX - d.x0, ev.clientY - d.y0) < 6) return;
    d.names = dragNames(d.side, d.name);
    if (d.names.length === 0) return endDrag();
    d.started = true;
    const label = d.names.length === 1 ? d.names[0] : t("{0}개 항목", d.names.length);
    d.ghost = h("div", { class: "drag-ghost" }, `${d.side === "local" ? "⬆" : "⬇"} ${label}`);
    document.body.append(d.ghost);
    document.body.classList.add("dragging-files");
  }
  if (d.ghost) { d.ghost.style.left = `${ev.clientX + 14}px`; d.ghost.style.top = `${ev.clientY + 10}px`; }
  for (const m of d.marks) m.classList.remove("pdrop");
  d.marks = [];
  const spot = dropSpot(d.side, ev.clientX, ev.clientY);
  if (spot) {
    d.marks = [spot.row ?? spot.pane];
    d.marks[0].classList.add("pdrop");
  }
}

function dragUp(ev: PointerEvent) {
  const d = drag;
  if (!d) return;
  const spot = d.started ? dropSpot(d.side, ev.clientX, ev.clientY) : null;
  const { side, names, started } = d;
  endDrag();
  if (!started) return;
  if (!spot) return; // let go somewhere else: nothing happens
  if (side === "local") {
    uploadToServer(names, spot.dir);
  } else {
    const st = cur();
    if (st?.listing) downloadFrom(st.listing.path, names, spot.dir);
  }
}

syncDock();
if (isOpenFlag) render(); // open by default: show the hint before any server is connected

