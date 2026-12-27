import { sshdDialog } from "./sshd";
import { PROBE_NAMES, type ToolsInfo } from "./install-help";
import { sshSettingsEntry } from "./sshmenu";
import { forwardsEntry } from "./forwards";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { WebglAddon } from "@xterm/addon-webgl";
import "@xterm/xterm/css/xterm.css";
import type { UnlistenFn } from "@tauri-apps/api/event";
import { api, errText, events, winEvents, winLabel, type Overview, type RdpHost, type Server, type ServerInput } from "./api";
import { handleDrop, initTransfers, resetTransfers, shQuote, showCwd, showTip, statusBar, type UploadTarget } from "./transfers";
import * as files from "./files";
import { createHelper, helperEnabled, onHelperEnabled } from "./helper";
import { DirLister } from "./pathhint";
import { HelpReader } from "./helptext";
import { folded, saveFolded } from "./serverlist";
import { NameReader } from "./names";
import { clampRatio, MIN_PANE_PX, SNAP_EDGE, snapPlan, snapZoneAt, SplitLayout, type SnapZone, type SplitDir } from "./split";
import { commandDrawer } from "./commands";
import { APP_THEME_EVENT } from "./theme";
import { colorLabel, lookOf, serverColor, SERVER_COLORS } from "./termlook";
import { serverWizard } from "./wizard";
import { rdpConnect, rdpEdit, rdpRemove } from "./rdp";
import { createRdpView } from "./rdpview";
import { winClear, winForget } from "./winpage";
import { deleteImported, importServersCsv, retryImport } from "./csvimport";
import { edition } from "./edition";
import { hasProd, pickTargets, type BcastTarget } from "./broadcast";
import { b64decode, b64encode, clear, contextMenu, copyText, field, h, modal, toast, type MenuEntry } from "./util";

import { t } from "./i18n";
import { attachServerDrag, byManual, moveServer } from "./serverorder";
interface Session {
  id: string;
  server: Server;
  term: Terminal;
  fit: FitAddon;
  pane: HTMLElement;
  tab: HTMLElement;
  unlisten: UnlistenFn | null;
  ro: ResizeObserver;
  closed: boolean;
  /** Directory reported by the remote shell (OSC 7). Null when the server has no folder tracking. */
  cwd: string | null;
  /** Why automatic folder tracking could not be installed on this server (shown in the status line). */
  trackingError?: string;
  /** The server's vi runs in Vi-compatible mode (Insert/arrow keys misbehave while typing). */
  viCompat?: boolean;
  /** While set (and not past), terminal output is held back so the `cd` the panel typed is not shown. */
  quiet?: { held: Uint8Array[]; timer: number };
  /** "세션 N": the smallest number not used by another session of the same server. */
  num: number;
  /** Name the user gave this session (null = "세션 N"). */
  title: string | null;
  /** Text of the tab title (kept up to date so sibling sessions of one server get "#2", "#3"...). */
  label: HTMLElement;
  /** Size last sent to the server's pty (so it is only told when the terminal really changed size). */
  sent: { cols: number; rows: number };
  /** The server side exists (before that, size changes are not sent: the open call carries the size). */
  ready: boolean;
}

/** Servers whose vi hint was closed during this run (the permanent choice is saved in the vault). */
const viHintClosed = new Set<string>();

const sessions = new Map<string, Session>();
/** The session that has the keyboard focus (with a split screen: the focused pane). Everything that
 *  follows "the current terminal" - helper, folder panel, upload target, AI screen - reads this. */
let activeId: string | null = null;
/** Split screen: which two sessions share the terminal area, how, and in what proportion. */
const layout = new SplitLayout();
/** Servers a connection attempt is currently running for. */
const connecting = new Set<string>();

// ---- 동시 입력 (shared typing) --------------------------------------------------------------------
// What is typed in one of the chosen sessions is typed into the others as well. Only sessions that are
// connected can take part; a session that closes drops out, and the mode ends when fewer than two remain.

/** Sessions that share input (empty = the mode is off). With 멀티 (several windows) it also holds the sessions of
 *  the other windows: every window keeps the same set, and typing is passed on to the other windows as a message. */
const bcast = new Set<string>();
/** Which window each session of the set that is not in this window belongs to. */
const bcastOwner = new Map<string, string>();
const ME = winLabel();
const winNo = (label: string) => (label === "main" ? 1 : Number(label.split("-")[1]) || 0);
const isRemote = (id: string) => !sessions.has(id);
const bcastBanner = h("div", { class: "bcast-banner hidden" });
const bcastBtn = h("button", { class: "btn small bcast-toggle", title: t("연결된 여러 세션에 같은 입력을 동시에 보냅니다"), onclick: () => void openBcastPicker() }, t("⌨ 동시 입력"));

function paintBcast() {
  for (const s of sessions.values()) {
    const on = bcast.has(s.id);
    s.pane.classList.toggle("bcast", on);
    s.tab.classList.toggle("bcast", on);
  }
  bcastBtn.classList.toggle("on", bcast.size > 0);
  bcastBanner.classList.toggle("hidden", bcast.size === 0);
  bcastBanner.replaceChildren(
    h("span", { class: "bcast-text" }, t("{0}개 세션에 동시 입력 중", bcast.size), h("span", { class: "muted" }, [...bcast].some(isRemote) ? t(" — 다른 창의 세션 {0}개 포함 (이 창에서는 주황색 테두리의 터미널에 입력이 갑니다)", [...bcast].filter(isRemote).length) : t(" — 주황색 테두리의 터미널에 같은 입력이 갑니다")) ),
    h("span", { style: "flex:1" }),
    h("button", { class: "btn small", type: "button", onclick: () => void openBcastPicker() }, t("설정")),
    h("button", { class: "btn small danger", type: "button", onclick: () => bcastOff() }, t("끄기")));
  requestAnimationFrame(refitShown);
}

/** Tell the other windows what the set is now. */
function bcastShare() {
  void winEvents.emit("bcast-state", { from: ME, items: [...bcast].map((id) => ({ id, win: sessions.has(id) ? ME : bcastOwner.get(id) ?? "" })) });
}

function bcastOff(note?: string) {
  const was = bcast.size > 0;
  bcast.clear(); bcastOwner.clear();
  paintBcast();
  if (was) { toast(note ?? t("동시 입력을 껐습니다")); bcastShare(); }
}

/** A session ended (or was closed): it no longer takes part. */
function bcastDrop(id: string) {
  if (!bcast.delete(id)) return;
  bcastOwner.delete(id);
  if (bcast.size < 2) bcastOff(t("동시 입력을 껐습니다 (함께 입력할 세션이 2개 미만이 되었습니다)"));
  else { paintBcast(); bcastShare(); }
}

// Messages from the other windows (a message from this very window is ignored).
void winEvents.on<{ from: string; items: { id: string; win: string }[] }>("bcast-state", (m) => {
  if (m.from === ME) return;
  bcast.clear(); bcastOwner.clear();
  for (const i of m.items) { bcast.add(i.id); if (!sessions.has(i.id)) bcastOwner.set(i.id, i.win); }
  paintBcast();
});
void winEvents.on<{ from: string; src: string; data: string }>("bcast-input", (m) => {
  if (m.from === ME || !bcast.has(m.src)) return;
  for (const id of bcast) {
    const o = sessions.get(id);
    if (id === m.src || !o || o.closed || o.term.buffer.active.type !== "normal") continue;
    void api.terminalWrite(o.id, b64encode(m.data)).catch(() => {});
  }
});
void winEvents.on<{ from: string; req: string }>("bcast-list-req", (m) => {
  if (m.from === ME) return;
  const items: BcastTarget[] = [...sessions.values()].filter((x) => !x.closed).map((x) => ({ id: x.id, name: x.server.name, address: `${x.server.user}@${x.server.host}:${x.server.port}`, tags: x.server.tags, session: `${sessionName(x)} · ${t("창 {0}", winNo(ME))}`, win: ME }));
  void winEvents.emit("bcast-list-res", { to: m.from, req: m.req, items });
});
void winEvents.on<{ win: string }>("bcast-gone", (m) => {
  let any = false;
  for (const [id, w] of [...bcastOwner]) if (w === m.win) { bcast.delete(id); bcastOwner.delete(id); any = true; }
  if (!any) return;
  if (bcast.size < 2) { bcast.clear(); bcastOwner.clear(); }
  paintBcast();
});
window.addEventListener("pagehide", () => { if (bcast.size) void winEvents.emit("bcast-gone", { win: ME }); });

/** The sessions of the other windows that could take part (empty when this is the only window). */
async function remoteTargets(): Promise<BcastTarget[]> {
  if ((await api.windowCount().catch(() => 1)) < 2) return [];
  const req = Math.random().toString(36).slice(2);
  const got: BcastTarget[] = [];
  const un = await winEvents.on<{ to: string; req: string; items: BcastTarget[] }>("bcast-list-res", (m) => { if (m.to === ME && m.req === req) got.push(...m.items); });
  await winEvents.emit("bcast-list-req", { from: ME, req });
  await new Promise((r) => setTimeout(r, 400));
  un();
  return got;
}

/** Type into a session, and into the other chosen sessions when this one is one of them. A full-screen
 *  program (vim, top…) on either side is left out: its keys mean something else than shell input. */
function sendInput(s: Session, d: string) {
  if (s.closed) return;
  void api.terminalWrite(s.id, b64encode(d)).catch(() => {});
  if (!bcast.has(s.id) || s.term.buffer.active.type !== "normal") return;
  for (const id of bcast) {
    const o = sessions.get(id);
    if (id === s.id || !o || o.closed || o.term.buffer.active.type !== "normal") continue;
    void api.terminalWrite(o.id, b64encode(d)).catch(() => {});
  }
  // the sessions of the other windows get it as a message (each window checks its own full-screen programs)
  if ([...bcast].some(isRemote)) void winEvents.emit("bcast-input", { from: ME, src: s.id, data: d });
}

/** Paste text; with shared input on and a line break in it, every chosen server would run the lines, so ask first. */
async function pasteInto(s: Session, text: string) {
  if (bcast.has(s.id) && bcast.size > 1 && /[\r\n]/.test(text)) {
    const lines = text.split(/\r\n|\r|\n/);
    const preview = lines.slice(0, 6).join("\n") + (lines.length > 6 ? "\n…" : "");
    const i = await modal(t("여러 세션에 붙여넣기"), h("div", {},
      h("p", {}, t("{0}개 세션에 같은 내용이 동시에 붙여 넣어지며, 줄바꿈이 있어 각 서버에서 명령이 바로 실행될 수 있습니다.", bcast.size)),
      h("pre", { class: "mono snippet" }, preview)), [
      { label: t("취소"), kind: "ghost" }, { label: t("붙여넣기"), kind: "danger" },
    ]);
    if (i !== 1) return;
  }
  if (!s.closed) s.term.paste(text);
}

async function openBcastPicker() {
  const live = [...sessions.values()].filter((x) => !x.closed);
  const here: BcastTarget[] = live.map((x) => ({ id: x.id, name: x.server.name, address: `${x.server.user}@${x.server.host}:${x.server.port}`, tags: x.server.tags, session: sessionName(x) }));
  const there = await remoteTargets();
  const all = [...here, ...there];
  if (all.length < 2) return void toast(t("동시 입력은 연결된 세션이 2개 이상일 때 쓸 수 있습니다"));
  const r = await pickTargets(all, bcast, bcast.size > 0);
  if (!r) return;
  if (r.kind === "off") return bcastOff();
  const chosen = all.filter((x) => r.ids.includes(x.id));
  const prod = chosen.filter((x) => hasProd(x.tags) && !bcast.has(x.id));
  if (prod.length) {
    const i = await modal(t("운영 서버가 포함되어 있습니다"), h("div", {},
      h("p", {}, t("다음 운영(prod) 서버에도 입력이 동시에 전달됩니다. 잘못 친 명령은 모든 서버에서 한꺼번에 실행됩니다."), " "),
      h("ul", {}, ...prod.map((x) => h("li", {}, `${x.name} (${x.address})`)))), [
      { label: t("취소"), kind: "ghost" }, { label: t("알고 시작"), kind: "danger" },
    ]);
    if (i !== 1) return;
  }
  bcast.clear(); bcastOwner.clear();
  for (const x of chosen) { bcast.add(x.id); if (x.win && x.win !== ME) bcastOwner.set(x.id, x.win); }
  if (bcast.size < 2) return bcastOff();
  paintBcast();
  bcastShare();
  toast(t("{0}개 세션에 동시 입력을 시작했습니다", bcast.size));
  (activeId ? sessions.get(activeId) : undefined)?.term.focus();
}

// The terminal area outlives view switches so running sessions are not torn down.
const tabs = h("div", { class: "tabs" });
const dropzone = h("div", { class: "dropzone" }, h("div", {}, t("⬆ 여기에 놓으면 이 서버로 업로드합니다")));
const panes = h("div", { class: "panes" }, dropzone);
/** The draggable border between two panes (only shown while a split is on screen). */
const splitHandle = h("div", { class: "split-handle hidden", role: "separator", title: t("끌어서 크기 조절 · 더블클릭: 반반") });
panes.append(splitHandle);
/** Drag a tab onto the terminal: faint edge bands, a green preview of the new pane, and a hint. Only shown during the drag. */
const SNAP_ZONES: SnapZone[] = ["left", "right", "up", "down"];
const snapBands = new Map<SnapZone, HTMLElement>(SNAP_ZONES.map((z) => [z, h("div", { class: `snap-band ${z}` })]));
const snapPreview = h("div", { class: "snap-preview hidden" });
/** The vertical line that shows where a dragged tab will land in the tab strip. */
const tabMarker = h("div", { class: "tab-insert hidden" });
document.body.append(tabMarker);
const snapLayer = h("div", { class: "snap-layer hidden" }, ...snapBands.values(), snapPreview);
panes.append(snapLayer);
const filesBtn = h("button", { class: "btn small files-toggle", title: t("연결된 서버의 디렉토리를 탐색기처럼 보기"), onclick: () => { if (liveServerIds().size === 0) return void toast(t("서버에 연결하면 그 서버의 디렉토리를 볼 수 있습니다")); files.toggle(); } }, t("📁 서버 디렉토리"));
filesBtn.classList.toggle("on", files.isOpen());
const localBtn = h("button", { class: "btn small local-toggle", title: t("내 컴퓨터의 폴더 보기 (서버 디렉토리와 같이 켜면 파일을 끌어다 놓아 주고받을 수 있습니다)"), onclick: () => files.toggleLocal() }, t("💻 로컬 디렉토리"));
localBtn.classList.toggle("on", files.isLocalOpen());
const tabbar = h("div", { class: "tabbar" }, tabs, bcastBtn, filesBtn, localBtn);
// The Linux helper strip sits under the terminal (not under the directory panel).
const dirLister = new DirLister(() => helper.refresh());
const helpReader = new HelpReader(() => helper.refresh());
const nameReader = new NameReader(() => helper.refresh());
const helper = createHelper((text) => {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return;
  sendInput(s, text);
  s.term.focus();
}, (dirPart) => {
  const s = activeId ? sessions.get(activeId) : undefined;
  return s && !s.closed ? dirLister.lookup(s.server.id, dirPart, s.cwd) : null;
}, (name) => {
  const s = activeId ? sessions.get(activeId) : undefined;
  return s && !s.closed ? helpReader.lookup(s.server.id, name) : null;
}, (kind) => {
  const s = activeId ? sessions.get(activeId) : undefined;
  return s && !s.closed ? nameReader.lookup(s.server.id, kind) : null;
});
const commands = commandDrawer(() => ov?.commands ?? [], {
  hasTerminal: () => activeServerId() !== null,
  insert: pasteToActiveTerminal,
  changed: (list) => { ov.commands = list; },
  resized: () => requestAnimationFrame(refitShown),
});
const termMain = h("div", { class: "term-main" }, panes, helper.el, commands.el);
const termBody = h("div", { class: "term-body" }, termMain, files.handle, files.panel);
const applyHelper = () => {
  helper.el.classList.toggle("hidden", !helperEnabled());
  helper.refresh();
  // the terminal got taller or shorter: refit it (the ResizeObserver on the pane sends the new size)
  requestAnimationFrame(refitShown);
};
onHelperEnabled(applyHelper);
applyHelper();
const termArea = h("div", { class: "term-area" }, tabbar, bcastBanner, termBody, statusBar);
files.onPanelToggle((open) => {
  filesBtn.classList.toggle("on", open);
  requestAnimationFrame(refitShown);
});
files.onLocalPanelToggle((open) => {
  localBtn.classList.toggle("on", open);
  for (const s of sessions.values()) if (s.id === activeId) requestAnimationFrame(() => s.fit.fit());
});

let ov: Overview;
/** Host edition: vault server id -> the organization account a terminal on it is entered with (shown in the list). */
let orgLogins: Record<string, string> = {};
async function loadOrgLogins(): Promise<boolean> {
  if (edition !== "host") return false;
  try {
    const next = await api.org<Record<string, string>>("admin_logins", {});
    const changed = JSON.stringify(next) !== JSON.stringify(orgLogins);
    orgLogins = next;
    return changed;
  } catch { return false; }
}
let reload: () => Promise<void> = async () => {};
let query = "";
/** Which list the left side shows: the SSH servers, or the Windows PCs opened with mstsc (RDP). Remembered on this PC. */
let listKind: "ssh" | "rdp" = (() => { try { return localStorage.getItem("ess.listKind") === "rdp" ? "rdp" : "ssh"; } catch { return "ssh"; } })();
let rdpSel: string | null = null;
let tagFilter: string | null = null;
let selectedId: string | null = null;

/** How many connections are open (for the "quit" confirmation). */
export function openSessionCount(): number {
  return [...sessions.values()].filter((s) => !s.closed).length;
}

/** Close every session and wipe terminal contents (used when the vault locks). */
export function disposeAllSessions() {
  rdpView.closeAll();
  winClear();
  for (const s of [...sessions.values()]) destroy(s);
  bcast.clear();
  paintBcast();
  activeId = null;
  layout.clear();
  applyLayout();
  clear(tabs);
  for (const p of [...panes.querySelectorAll(".pane, .empty")]) p.remove();
  resetTransfers();
  files.reset();
  commands.reset();
}

const OSC7 = [0x1b, 0x5d, 0x37, 0x3b]; // ESC ] 7 ;
function indexOfOsc7(b: Uint8Array): number {
  for (let i = 0; i + 3 < b.length; i++) if (OSC7.every((c, k) => b[i + k] === c)) return i;
  return -1;
}

/** Output from the shell. Right after the panel typed a `cd`, the echo of that command is dropped (the
 *  prompt line is redrawn in place) — unless the shell complained, so a failed `cd` stays visible. */
function writeData(s: Session, bytes: Uint8Array) {
  const q = s.quiet;
  if (!q) return void s.term.write(bytes);
  const at = indexOfOsc7(bytes);
  if (at < 0) {
    q.held.push(bytes);
    return;
  }
  // The shell reports its folder just before it prints the new prompt: the echo is everything before.
  window.clearTimeout(q.timer);
  s.quiet = undefined;
  const before = [...q.held, bytes.subarray(0, at)];
  const text = new TextDecoder().decode(new Uint8Array(before.flatMap((b) => [...b])));
  // eslint-disable-next-line no-control-regex
  const plain = text.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/g, "");
  if (/cd:|denied|No such|Not a directory/i.test(plain)) for (const b of before) s.term.write(b);
  else s.term.write("\x1b[2K\r");
  s.term.write(bytes.subarray(at));
}

/** Give up hiding after a moment (the shell did not report a folder), showing what was held. */
function endQuiet(s: Session) {
  const q = s.quiet;
  if (!q) return;
  window.clearTimeout(q.timer);
  s.quiet = undefined;
  for (const b of q.held) s.term.write(b);
}

function destroy(s: Session) {
  if (s.quiet) window.clearTimeout(s.quiet.timer);
  s.unlisten?.();
  s.ro.disconnect();
  void api.terminalClose(s.id).catch(() => {});
  s.term.dispose();
  s.pane.remove();
  s.tab.remove();
  sessions.delete(s.id);
  layout.drop(s.id); // a split cannot outlive one of its two sessions
  bcastDrop(s.id);
  refreshTabs();
  if (sessionsOf(s.server.id).length === 0) files.serverGone(s.server.id);
}

/** All sessions of one server, in the order they were opened. */
function sessionsOf(serverId: string): Session[] {
  return [...sessions.values()].filter((s) => s.server.id === serverId);
}

function freeNumber(serverId: string): number {
  const used = new Set(sessionsOf(serverId).map((x) => x.num));
  let n = 1;
  while (used.has(n)) n++;
  return n;
}

const sessionName = (s: Session) => s.title ?? t("세션 {0}", s.num);

/** Tab titles: `user@server` for a lone session, `서버 - 세션 N` (or the name the user gave) otherwise. */
function refreshTabs() {
  for (const s of sessions.values()) {
    const lone = sessionsOf(s.server.id).length === 1 && s.title === null;
    s.label.textContent = lone ? `${s.server.user}@${s.server.name}` : `${s.server.name} - ${sessionName(s)}`;
  }
}

/** Session being renamed in the server list (its row shows a text box). */
let renamingId: string | null = null;
function renameSession(s: Session, name: string | null) {
  const nm = name?.trim() ?? "";
  // "Session N" in either language counts as "no custom name"
  if (name !== null) s.title = nm === "" || nm === t("세션 {0}", s.num) || nm === `세션 ${s.num}` ? null : nm.slice(0, 40);
  renamingId = null;
  refreshTabs();
  renderList();
}

/** `/very/long/path/to/dir` -> `…/to/dir` for menu hints. */
function shortPath(p: string): string {
  const parts = p.split("/").filter(Boolean);
  return parts.length > 2 ? `…/${parts.slice(-2).join("/")}` : p;
}

// What each server has installed (for the helper): asked once per server and refreshed now and then.
const toolsCache = new Map<string, { at: number; info: ToolsInfo | null; loading: boolean }>();
function loadTools(serverId: string) {
  if (!helperEnabled() || ov?.servers.find((x) => x.id === serverId)?.ask_login) return;
  const c = toolsCache.get(serverId);
  if (c && (c.loading || Date.now() - c.at < 10 * 60_000)) return;
  void fetchTools(serverId).catch(() => {});
}

/** Ask the server what it has (the 도구 page asks again after an install); the helper follows if it is that server's session. */
export async function fetchTools(serverId: string): Promise<ToolsInfo> {
  const c = toolsCache.get(serverId);
  toolsCache.set(serverId, { at: Date.now(), info: c?.info ?? null, loading: true });
  try {
    const r = await api.serverTools(serverId, PROBE_NAMES);
    const info: ToolsInfo = { pm: r.package_manager, root: r.root, os: r.os, missing: new Set(r.missing), sbin: new Set(r.sbin ?? []) };
    toolsCache.set(serverId, { at: Date.now(), info, loading: false });
    const cur = activeId ? sessions.get(activeId) : undefined;
    if (cur && cur.server.id === serverId) helper.setTools(info);
    return info;
  } catch (e) {
    toolsCache.set(serverId, { at: Date.now(), info: c?.info ?? null, loading: false });
    throw e;
  }
}

/** The server of the session that is in front, if any (the 도구 page starts there). */
export function activeServerId(): string | null {
  const cur = activeId ? sessions.get(activeId) : undefined;
  return cur && !cur.closed ? cur.server.id : null;
}

/** Text typed into the terminal in front, as if pasted (never sends Enter by itself). */
export function pasteToActiveTerminal(text: string): boolean {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return false;
  s.term.paste(text);
  s.term.focus();
  return true;
}

/** What the terminal in front shows: the selected text, else the last lines of the screen. */
export function terminalText(): { title: string; text: string } | null {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return null;
  const sel = s.term.getSelection();
  // With several sessions of one server (or a split screen) say which one: "서버 - 세션 2".
  const who = sessionsOf(s.server.id).length > 1 ? `${s.server.name} - ${sessionName(s)}` : s.server.name;
  if (sel.trim()) return { title: t("터미널 선택 ({0})", who), text: sel };
  const buf = s.term.buffer.active;
  const from = Math.max(0, buf.length - 150);
  const lines: string[] = [];
  for (let i = from; i < buf.length; i++) lines.push(buf.getLine(i)?.translateToString(true) ?? "");
  while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  if (!lines.length) return null;
  return { title: t("터미널 화면 ({0})", who), text: lines.join("\n") };
}

// ---- split screen --------------------------------------------------------------------------

const isShown = (s: Session) => !s.pane.classList.contains("hidden");

/** Fit a terminal to its pane and tell the server's pty when (and only when) its size really changed. */
function refit(s: Session) {
  if (!isShown(s)) return;
  s.fit.fit();
  if (s.closed || !s.ready) return;
  const { cols, rows } = s.term;
  if (cols === s.sent.cols && rows === s.sent.rows) return;
  s.sent = { cols, rows };
  void api.terminalResize(s.id, cols, rows).catch(() => {});
}

/** Refit everything that is on screen (the room changed: split, panel, helper strip...). */
function refitShown() {
  for (const s of sessions.values()) refit(s);
}

/** CSS `inset` of a pane (or the border) inside the terminal area: `p` is the first pane's share in percent. */
function slotInset(dir: SplitDir, second: boolean, p: number): string {
  const gap = 3; // half of the border's width
  if (dir === "right") return second ? `0 0 0 calc(${p}% + ${gap}px)` : `0 calc(${100 - p}% + ${gap}px) 0 0`;
  return second ? `calc(${p}% + ${gap}px) 0 0 0` : `0 0 calc(${100 - p}% + ${gap}px) 0`;
}

/** Draw the layout: which panes show, where, which one is focused, which tabs belong together. */
function applyLayout() {
  const shown = layout.visible(activeId).filter((id) => sessions.has(id));
  const st = layout.state && shown.length === 2 ? layout.state : null;
  let pct = 50;
  if (st) {
    const r = panes.getBoundingClientRect();
    pct = clampRatio(st.ratio, st.dir === "right" ? r.width : r.height, MIN_PANE_PX[st.dir]) * 100;
  }
  panes.classList.toggle("split", st !== null);
  for (const s of sessions.values()) {
    const on = shown.includes(s.id);
    s.pane.classList.toggle("hidden", !on);
    s.pane.classList.toggle("focused", st !== null && s.id === activeId);
    s.pane.style.inset = st && on ? slotInset(st.dir, s.id === st.second, pct) : "";
    s.tab.classList.toggle("active", s.id === activeId);
    s.tab.classList.toggle("paired", layout.has(s.id));
  }
  splitHandle.classList.toggle("hidden", st === null);
  splitHandle.classList.toggle("down", st?.dir === "down");
  if (st) {
    splitHandle.style.inset = st.dir === "right" ? `0 calc(${100 - pct}% - 3px) 0 calc(${pct}% - 3px)` : `calc(${pct}% - 3px) 0 calc(${100 - pct}% - 3px) 0`;
  }
  // The upload hint covers only the pane that would receive the files.
  const act = activeId ? sessions.get(activeId) : undefined;
  dropzone.style.inset = st && act ? act.pane.style.inset : "";
}

// The terminal area changed size (window, files panel, AI drawer): keep the minimum pane size.
new ResizeObserver(() => { if (layout.state) applyLayout(); }).observe(panes);

// Drag the border: the ratio follows the pointer, within the minimum pane size.
splitHandle.addEventListener("pointerdown", (e) => {
  const st = layout.state;
  if (!st || e.button !== 0) return;
  e.preventDefault();
  splitHandle.setPointerCapture(e.pointerId);
  splitHandle.classList.add("drag");
  const move = (ev: PointerEvent) => {
    const cur = layout.state;
    if (!cur) return;
    const r = panes.getBoundingClientRect();
    const total = cur.dir === "right" ? r.width : r.height;
    if (total <= 0) return;
    const pos = cur.dir === "right" ? ev.clientX - r.left : ev.clientY - r.top;
    layout.setRatio(clampRatio(pos / total, total, MIN_PANE_PX[cur.dir]));
    applyLayout();
  };
  const end = () => {
    splitHandle.classList.remove("drag");
    splitHandle.removeEventListener("pointermove", move);
    splitHandle.removeEventListener("pointerup", end);
    splitHandle.removeEventListener("pointercancel", end);
    refitShown();
    const cur = activeId ? sessions.get(activeId) : undefined;
    if (cur && renamingId === null) cur.term.focus();
  };
  splitHandle.addEventListener("pointermove", move);
  splitHandle.addEventListener("pointerup", end);
  splitHandle.addEventListener("pointercancel", end);
});
splitHandle.addEventListener("dblclick", () => { layout.setRatio(0.5); applyLayout(); });

/**
 * Show two sessions side by side (`dir` "right") or one above the other ("down"). `sessionId` gets the keyboard
 * focus; `otherId` is the other pane. `side` says where `sessionId` goes: "first" = left / top (the default: it
 * stays where it is and `otherId` goes right / below), "second" = right / below `otherId`. Without `otherId` a new
 * session of the same server is opened for the other pane (right / below `sessionId`, or left / above it with
 * `side` "second"). Returns false when it could not
 * be done. The tab menu and the drag-a-tab-onto-the-terminal gesture both use this.
 */
export async function splitSession(sessionId: string, dir: SplitDir, otherId?: string, side: "first" | "second" = "first"): Promise<boolean> {
  const s = sessions.get(sessionId);
  if (!s || s.closed) return false;
  if (otherId) {
    const o = sessions.get(otherId);
    if (!o || o.closed) return false;
    const [first, second] = side === "first" ? [s.id, o.id] : [o.id, s.id];
    const cur = layout.state;
    // the very same split again (a tab dropped on the side it is already on): keep the user's border position
    if (!(cur && cur.dir === dir && cur.first === first && cur.second === second) && !layout.set(dir, first, second)) return false;
    activate(s.id);
    return true;
  }
  return (await connect(s.server, { split: { anchor: s.id, dir, newFirst: side === "second" } })) !== null;
}

// ---- drag a tab onto the terminal --------------------------------------------------------------
// Press a tab and move the pointer a few pixels: it lifts at once (a name chip follows the pointer). Over the terminal area the four edges become
// snap zones; dropping there splits the screen with the dragged session on that side. Pointer events, not HTML5
// drag and drop (Tauri takes over file drops in the window, so `dragstart` does not work there).

/** How far the pointer must move (pressed on a tab) before the tab lifts; a plain click stays under it. */
const TAB_LIFT_PX = 6;
/** The release that ends a drag is followed by a `click` on the tab: it must not activate the tab. */
let tabDragged = false;

/** The session the dragged one would share the screen with: its partner; else the other session in front
 *  (the dragged one is not the focused one); else the nearest other live tab. "new" = it is the only session
 *  there is, so a new session of the same server is opened beside it. Null = nothing to split with. */
function snapPartner(dragId: string): string | "new" | null {
  const live = (x: string | null | undefined): x is string => !!x && x !== dragId && !!sessions.get(x) && !sessions.get(x)!.closed;
  const partner = layout.partnerOf(dragId);
  if (live(partner)) return partner;
  if (live(activeId)) return activeId;
  const order = [...tabs.children].filter((c) => c.classList.contains("tab"));
  const at = order.findIndex((c) => c === sessions.get(dragId)?.tab);
  const near = [...order.slice(0, Math.max(at, 0)).reverse(), ...order.slice(at + 1)];
  for (const el of near) {
    const o = [...sessions.values()].find((x) => x.tab === el);
    if (o && live(o.id)) return o.id;
  }
  return sessions.size === 1 ? "new" : null;
}

/** Where the new pane would appear for each zone (the preview rectangle), inside the terminal area. */
const SNAP_PREVIEW_INSET: Record<SnapZone, string> = { left: "0 50% 0 0", right: "0 0 0 50%", up: "0 0 50% 0", down: "50% 0 0 0" };

function attachTabDrag(tab: HTMLElement, id: string) {
  tab.addEventListener("pointerdown", (ev) => {
    tabDragged = false;
    if (ev.button !== 0 || (ev.target as HTMLElement).closest(".x")) return;
    const startX = ev.clientX, startY = ev.clientY;
    let lastX = startX, lastY = startY;
    let lifted = false;
    let other: string | null = null; // a session id, or "new"
    let zone: SnapZone | null = null;
    let ghost: HTMLElement | null = null;
    // over the tab strip the drag reorders the tabs: the tab goes before `before` (null = to the end), undefined = not over the strip
    let before: HTMLElement | null | undefined;

    const paint = (x: number, y: number) => {
      if (ghost) { ghost.style.left = `${x + 14}px`; ghost.style.top = `${y + 10}px`; }
      const tr = tabs.getBoundingClientRect();
      const onStrip = x >= tr.left && x <= tr.right && y >= tr.top - 6 && y <= tr.bottom + 6;
      before = undefined;
      if (onStrip) {
        const others = [...tabs.children].filter((c): c is HTMLElement => c !== tab && c.classList.contains("tab"));
        before = others.find((c) => { const b = c.getBoundingClientRect(); return x < b.left + b.width / 2; }) ?? null;
        const edge = before ? before.getBoundingClientRect().left : (others.length ? others[others.length - 1].getBoundingClientRect().right : tr.left);
        tabMarker.style.left = `${edge - 1}px`; tabMarker.style.top = `${tr.top}px`; tabMarker.style.height = `${tr.height}px`;
      }
      tabMarker.classList.toggle("hidden", before === undefined);
      const r = panes.getBoundingClientRect();
      const inside = x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
      zone = other && inside && !onStrip ? snapZoneAt(x - r.left, y - r.top, r.width, r.height, SNAP_EDGE) : null;
      for (const [z, el] of snapBands) { el.classList.toggle("hidden", other === null || onStrip); el.classList.toggle("on", z === zone); }
      snapPreview.classList.toggle("hidden", zone === null);
      if (zone) snapPreview.style.inset = SNAP_PREVIEW_INSET[zone];
    };
    const end = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", end);
      window.removeEventListener("blur", end);
      window.removeEventListener("keydown", key, true);
      if (lifted) {
        lifted = false;
        ghost?.remove(); ghost = null;
        tab.classList.remove("lifting");
        document.body.classList.remove("tab-dragging");
        snapLayer.classList.add("hidden");
        tabMarker.classList.add("hidden");
        try { tab.releasePointerCapture(ev.pointerId); } catch { /* ignore */ }
      }
    };
    const lift = () => {
      const s = sessions.get(id);
      if (!s) return end();
      lifted = true;
      tabDragged = true;
      other = s.closed ? null : snapPartner(id); // a disconnected session can be reordered but not split

      ghost = h("div", { class: "tab-ghost" }, s.label.textContent ?? "");
      document.body.append(ghost);
      tab.classList.add("lifting");
      document.body.classList.add("tab-dragging");
      snapLayer.classList.remove("hidden");
      try { tab.setPointerCapture(ev.pointerId); } catch { /* ignore */ }
      paint(lastX, lastY);
    };
    const move = (e: PointerEvent) => {
      lastX = e.clientX; lastY = e.clientY;
      if (!lifted) {
        // a plain click stays put; moving past a few pixels is a drag
        if (Math.hypot(lastX - startX, lastY - startY) > TAB_LIFT_PX) lift();
        return;
      }
      // the pointer left the window: cancel
      if (lastX < 0 || lastY < 0 || lastX > window.innerWidth || lastY > window.innerHeight) return end();
      paint(lastX, lastY);
    };
    const up = () => {
      const wasLifted = lifted;
      const reorder = lifted && before !== undefined;
      const dest = before;
      const drop = lifted && zone && other ? { zone: zone as SnapZone, other: other === "new" ? undefined : other } : null;
      end();
      if (wasLifted) window.setTimeout(() => { tabDragged = false; }, 0);
      if (reorder) { if (dest !== tab) tabs.insertBefore(tab, dest ?? null); return; }
      if (!drop) return;
      const plan = snapPlan(drop.zone);
      if (!drop.other && connecting.has(sessions.get(id)?.server.id ?? "")) return void toast(t("연결 중입니다. 잠시 후 다시 해 보세요"));
      void splitSession(id, plan.dir, drop.other, plan.draggedFirst ? "first" : "second");
    };
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || !lifted) return;
      e.preventDefault(); e.stopPropagation();
      end();
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", end);
    window.addEventListener("blur", end);
    window.addEventListener("keydown", key, true);
  });
}

/** Back to one full-size terminal (the other session stays open as a tab). */
export function unsplit() {
  layout.clear();
  activate(activeId);
}

function activate(id: string | null) {
  const changed = activeId !== id;
  activeId = id;
  applyLayout();
  requestAnimationFrame(() => {
    refitShown();
    const front = id ? sessions.get(id) : undefined;
    if (front && renamingId === null) front.term.focus();
  });
  const cur = id ? sessions.get(id) : undefined;
  helper.schedule(cur && !cur.closed ? cur.term : null);
  if (cur && !cur.closed) { loadTools(cur.server.id); helper.setTools(toolsCache.get(cur.server.id)?.info ?? null); } else helper.setTools(null);
  showCwd(cur ? { cwd: cur.cwd, trackingError: cur.trackingError } : null);
  showTip(cur ? viTip(cur) : null);
  if (ov && changed) renderList();
  files.setSession(cur && !cur.closed ? {
    id: cur.id, serverId: cur.server.id, serverName: cur.server.name, cwd: cur.cwd,
    cd: (path) => {
      // Never type into an editor / pager / top (alternate screen) or a dead session.
      if (cur.closed || cur.term.buffer.active.type !== "normal") return false;
      // ^U clears a half-typed command first; the folder is quoted so no name can add a command.
      // With folder tracking the shell reports the new folder, which is what ends the hiding.
      if (cur.cwd !== null && !cur.quiet) cur.quiet = { held: [], timer: window.setTimeout(() => endQuiet(cur), 1500) };
      void api.terminalWrite(cur.id, b64encode(`\x15cd -- ${shQuote(path)}\r`)).catch(() => {});
      return true;
    },
  } : null);
  renderEmptyHint();
}

/** The hint about Vi-compatible mode for this terminal, or null when there is nothing to say. */
function viTip(s: Session): HTMLElement | null {
  if (!s.viCompat || s.closed || viHintClosed.has(s.server.id)) return null;
  const hide = () => { viHintClosed.add(s.server.id); if (activeId === s.id) showTip(null); };
  return h("div", { class: "tip" },
    h("span", {}, t("💡 이 서버의 "), h("b", {}, "vi"), t("는 Vi 호환 모드입니다. 글자를 입력하는 중에 Insert·방향키·Home/End가 늦게 반응하거나 엉뚱하게 동작할 수 있어요.")),
    h("span", { class: "tip-buttons" },
      h("button", { class: "btn small primary", onclick: () => void fixVi(s) }, t("고치기")),
      h("button", { class: "btn small ghost", title: t("이 서버에서는 이 안내를 다시 보지 않습니다"), onclick: () => { void api.viHintOff(s.server.id, true).catch(() => {}); hide(); } }, t("다시 보지 않기")),
      h("button", { class: "btn small ghost", onclick: hide }, t("닫기"))));
}

/** Ask first (showing the exact text), then create ~/.vimrc if the server has no vim config. */
async function fixVi(s: Session) {
  const text = await api.viVimrcText().catch(() => "");
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, t("'{0}' 서버의 vi는 설정 파일이 없어서 옛 Vi 방식(호환 모드)으로 동작합니다. 아래 내용의 ", s.server.name), h("span", { class: "mono" }, "~/.vimrc"), t(" 를 만들어 이 문제를 없앱니다.")),
    h("pre", { class: "mono snippet" }, text),
    h("div", { class: "callout" }, t("이미 ~/.vimrc 나 ~/.vim/vimrc 가 있으면 아무것도 바꾸지 않습니다. 만든 파일은 서버 편집 → 자동 설정 관리에서 언제든 되돌릴 수 있어요.")));
  const choice = await modal(t("vi 입력 문제 고치기"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("~/.vimrc 만들기"), kind: "primary" }]);
  if (choice !== 1) return;
  try {
    const r = await api.viFix(s.server.id);
    if (r === "created") {
      toast(t("~/.vimrc 를 만들었습니다. 지금부터 여는 vi에 적용됩니다 (이미 열려 있는 vi는 :q 후 다시 여세요)"));
    } else {
      toast(t("이미 vim 설정 파일이 있어 아무것도 바꾸지 않았습니다"));
    }
    s.viCompat = false;
    if (activeId === s.id) showTip(null);
  } catch (e) {
    toast(errText(e), "err");
  }
}

function renderEmptyHint() {
  panes.querySelector(".empty")?.remove();
  if (sessions.size === 0) {
    panes.append(h("div", { class: "empty" }, h("div", {},
      h("p", {}, h("b", {}, t("서버의 '연결' 버튼")), t("을 누르거나 더블클릭하면 접속합니다.")),
      h("p", { class: "muted" }, t("서버를 우클릭하면 세션을 더 열거나 복제하고, 하나씩 종료할 수 있습니다.")),
      h("p", {}, t("접속한 터미널에 파일이나 폴더를 끌어다 놓으면 SFTP로 업로드합니다.")),
      h("p", { class: "muted" }, t("접속은 이 앱 안에서 이뤄지며, 개인키는 앱 밖으로 나가지 않습니다.")))));
  }
}

/** Servers with at least one open (not dropped) connection. */
function liveServerIds(): Set<string> {
  return new Set([...sessions.values()].filter((s) => !s.closed).map((s) => s.server.id));
}

// ---- connecting -----------------------------------------------------------------------

/** The jump hosts in front of `s`, first one to connect to first (like the backend's route). */
function routeOf(s: Server): Server[] {
  const out: Server[] = [];
  const seen = new Set([s.id]);
  let cur = s;
  while (cur.via) {
    const next = ov.servers.find((x) => x.id === cur.via);
    if (!next || seen.has(next.id)) break;
    out.unshift(next);
    seen.add(next.id);
    cur = next;
  }
  return out;
}

/** Turn a server into a 경유 서버 (a group that other servers sit in) or back into a plain server; everything else about it stays. */
export async function setJumpOnly(s: Server, on: boolean) {
  try {
    await api.updateServer(s.id, {
      name: s.name, host: s.host, port: s.port, user: s.user, key_id: s.key_id, tags: s.tags,
      authorized_options: s.authorized_options, note: s.note, via: s.via, jump_only: on,
      session_log: s.session_log && !on, color: s.color,
    });
    await reload();
    toast(on ? t("'{0}'을(를) 경유 서버로 바꿨습니다", s.name) : t("'{0}'을(를) 일반 서버로 되돌렸습니다", s.name));
  } catch (e) { toast(errText(e), "err"); }
}

/** Other pages open the server dialog, which needs the current overview and the reload hook. */
export function bindWorkspace(overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  applyLook();
  for (const s of sessions.values()) {
    // a server edited meanwhile: its colour and tags follow (the connection itself is unchanged)
    const fresh = overview.servers.find((x) => x.id === s.server.id);
    if (fresh) s.server = { ...s.server, color: fresh.color, tags: fresh.tags };
    paintColor(s);
  }
}

// ---- terminal look (theme, font, cursor) and the colour that marks a server --------------------------

let lookKey = "";
window.addEventListener(APP_THEME_EVENT, () => applyLook()); // the default terminal colours follow the screen
/** Apply the vault's look settings to every open terminal (a no-op when nothing changed). */
function applyLook() {
  if (!ov) return;
  const look = lookOf(ov.settings);
  const key = JSON.stringify(look);
  if (key === lookKey) return;
  lookKey = key;
  for (const s of sessions.values()) {
    s.term.options.fontFamily = look.fontFamily;
    s.term.options.fontSize = look.fontSize;
    s.term.options.cursorStyle = look.cursorStyle;
    s.term.options.scrollback = look.scrollback;
    s.term.options.theme = look.theme;
    s.pane.style.background = look.theme.background ?? "";
  }
  requestAnimationFrame(refitShown);
}

/** Mark the tab and the terminal of a server that has a colour (prod = red unless chosen otherwise). */
function paintColor(s: Session) {
  const c = serverColor(s.server);
  for (const el of [s.tab, s.pane]) {
    el.classList.toggle("colored", !!c);
    if (c) el.style.setProperty("--srv", c); else el.style.removeProperty("--srv");
  }
}

/** Ctrl + mouse wheel changes the font size; the new size is kept in the vault's settings. */
let zoomTimer: number | undefined;
function zoomFont(delta: number) {
  if (!ov) return;
  const next = Math.max(8, Math.min(32, (ov.settings.term_font_size ?? 14) + delta));
  if (next === ov.settings.term_font_size) return;
  ov.settings = { ...ov.settings, term_font_size: next };
  applyLook();
  window.clearTimeout(zoomTimer);
  zoomTimer = window.setTimeout(() => { void api.updateSettings(ov.settings).catch(() => {}); }, 700);
}

/** Open a terminal on a server by id (used after an organization login made the server available). */
export function openServerNow(id: string) {
  const s = ov?.servers.find((x) => x.id === id);
  if (s) void connect(s);
}

/** `split`: put the new session next to an open one (see splitSession). Returns the new session's id, or null if none was opened. */
async function connect(server: Server, opts: OpenOptions = {}): Promise<string | null> {
  if (connecting.has(server.id)) return null;
  if (listKind === "rdp") listKind = "ssh"; // the new terminal must not open behind the remote screen
  connecting.add(server.id);
  renderList();
  try {
    // An organization server has no certificate until now: ask the host for a fresh one for every connection.
    if (isOrgServer(server)) await api.org("m_connect_server", { server_id: server.id.slice("org:".length) });
    // Jump hosts first, outermost first: each leg's host key is confirmed on its own.
    const route = routeOf(server);
    for (const hop of route) {
      if (!hop.host_key_fingerprint && !(await confirmHostKey(hop))) return null;
    }
    if (!server.host_key_fingerprint) {
      if (!(await confirmHostKey(server))) return null;
    }
    try {
      return await openSession(server, opts);
    } catch (e) {
      const msg = typeof e === "string" ? e : errText(e); // the backend's own (Korean) text: it is matched below
      if (msg.includes("CHANGED")) {
        // The error names the leg whose key changed: a jump host, or the server itself.
        const culprit = route.find((hop) => msg.includes(`경유 서버 '${hop.name}'`)) ?? server;
        if (await confirmHostKey(culprit)) return await openSession(server, opts);
        return null;
      } else {
        throw e;
      }
    }
  } catch (e) {
    const msg = errText(e).replace(/^invalid input: /, "");
    if (isOrgServer(server) && msg.includes("로그인이 끝났습니다")) {
      window.dispatchEvent(new Event("ess-org-listed")); // the organization login ended: its servers leave the list
      toast(t("조직 로그인이 끝났습니다. 구성원에서 제외되었거나 접속이 끊겼을 수 있습니다. 조직 화면에서 다시 로그인하세요."), "err");
      return null;
    }
    toast(`${server.name}: ${msg}`, "err");
    return null;
  } finally {
    connecting.delete(server.id);
    renderList();
  }
}

/** Close every connection to one server (other servers stay connected). */
function disconnect(server: Server) {
  const mine = [...sessions.values()].filter((s) => s.server.id === server.id);
  for (const s of mine) closeSession(s.id);
  if (mine.length) toast(t("{0} 연결을 끊었습니다", server.name));
}

/** Show the server's current host key and let the user pin it. Returns true if trusted. */
async function confirmHostKey(server: Server): Promise<boolean> {
  const scan = await api.scanHostKey(server.id);
  const changed = scan.pinned !== null && scan.pinned !== scan.fingerprint;
  if (scan.pinned !== null && !changed) return true;

  const body = h("div", {},
    changed
      ? h("div", { class: "callout bad" }, h("b", {}, t("⚠ 호스트 키가 바뀌었습니다. ")), t("서버를 재설치한 게 아니라면 중간자 공격일 수 있습니다. 확실하지 않으면 접속하지 마세요."))
      : h("p", {}, t("이 서버에 처음 접속합니다. 아래 지문이 맞는지 서버 관리자(또는 서버 콘솔의 "), h("span", { class: "mono" }, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"), t(")와 비교하세요.")),
    field(t("서버"), h("div", { class: "mono" }, `${server.host}:${server.port}`)),
    server.via ? field(t("경유"), h("div", {}, [...routeOf(server).map((x) => x.name), server.name].join(" → "))) : null,
    changed ? field(t("기존에 신뢰한 지문"), h("div", { class: "mono", style: "word-break:break-all" }, scan.pinned ?? "")) : null,
    field(`${changed ? t("지금 서버가 제시한 지문") : t("서버 지문")} (${scan.algorithm})`, h("div", { class: "mono", style: "word-break:break-all" }, scan.fingerprint)),
  );
  const choice = await modal(changed ? t("호스트 키 변경 경고") : t("호스트 키 확인"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: changed ? t("위험을 알고 새 키를 신뢰") : t("지문을 확인했으며 신뢰"), kind: changed ? "danger" : "primary" },
  ]);
  if (choice !== 1) return false;
  await api.trustHostKey(server.id, scan.fingerprint);
  await reload();
  return true;
}

/** `file://host/some%20dir` (OSC 7) -> `/some dir`. Null if it is not a usable absolute path. */
export function parseOsc7(data: string): string | null {
  const m = /^file:\/\/[^/]*(\/.*)$/.exec(data);
  if (!m) return null;
  let path = m[1];
  try {
    path = decodeURIComponent(path);
  } catch {
    /* keep the raw text */
  }
  // Never trust the remote side with control characters in something we display or reuse.
  return /[\u0000-\u001f\u007f]/.test(path) ? null : path;
}

/**
 * The small search box at the top right of a terminal (Ctrl+F): finds text in everything the terminal still
 * remembers, Enter / Shift+Enter go to the next / previous match, Esc closes it.
 */
let linkHintShown = false;

/** A link in the terminal was clicked. Plain clicks only select text, so they do nothing (one hint per run);
 *  Ctrl/⌘+click shows the address and opens it in the browser if the user agrees. */
async function openTerminalLink(ev: MouseEvent, uri: string): Promise<void> {
  if (!(ev.ctrlKey || ev.metaKey)) {
    if (!linkHintShown) { linkHintShown = true; toast(t("링크는 Ctrl 키를 누른 채 클릭하면 엽니다")); }
    return;
  }
  // an address with letters that merely look like Latin ones can lead somewhere else than it seems
  // (and `https://trusted.com@evil.example/` shows a trusted-looking name before the real host)
  const odd = /[^\x21-\x7e]/.test(uri) || /\/\/[^/?#]*xn--/i.test(uri) || /\/\/[^/?#]*@/.test(uri);
  const i = await modal(t("이 주소를 브라우저로 열까요?"), h("div", {},
    h("code", { style: "display:block;word-break:break-all;user-select:text" }, uri),
    h("p", { class: "hint" }, t("터미널에 나온 글자일 뿐, ESS 가 확인한 주소가 아닙니다. 모르는 주소는 열지 마세요.")),
    ...(odd ? [h("p", { class: "err" }, t("이 주소에는 영문·숫자·기호가 아닌 글자나 '@' 가 있어, 보이는 것과 다른 곳으로 갈 수 있습니다."))] : [])),
    [{ label: t("취소"), kind: "ghost" }, { label: t("열기"), kind: "primary" }]);
  if (i !== 1) return;
  try { await api.openLink(uri); } catch (e) { toast(errText(e), "err"); }
}

function searchBar(term: Terminal, search: SearchAddon, pane: HTMLElement): { open: () => void } {
  let caseOn = false;
  let regexOn = false;
  const input = h("input", { type: "text", class: "ts-input", placeholder: t("검색"), spellcheck: false }) as HTMLInputElement;
  const count = h("span", { class: "ts-count muted" }, "");
  const caseBtn = h("button", { class: "ts-btn", type: "button", title: t("대소문자 구분") }, "Aa");
  const regexBtn = h("button", { class: "ts-btn", type: "button", title: t("정규식") }, ".*");
  const prev = h("button", { class: "ts-btn", type: "button", title: t("이전 (Shift+Enter)") }, "↑");
  const next = h("button", { class: "ts-btn", type: "button", title: t("다음 (Enter)") }, "↓");
  const closeBtn = h("button", { class: "ts-btn", type: "button", title: t("닫기 (Esc)") }, "✕");
  const bar = h("div", { class: "term-search hidden" }, input, count, caseBtn, regexBtn, prev, next, closeBtn);
  pane.append(bar);
  const decorations = { matchBackground: "#5b4b00", matchBorder: "#a68a00", matchOverviewRuler: "#a68a00", activeMatchBackground: "#b58900", activeMatchBorder: "#ffd33d", activeMatchColorOverviewRuler: "#ffd33d" };
  const opts = (incremental: boolean) => ({ caseSensitive: caseOn, regex: regexOn, incremental, decorations });
  const go = (dir: 1 | -1, incremental = false) => {
    if (!input.value) { search.clearDecorations(); count.textContent = ""; return; }
    // An invalid regular expression must not reach the addon (it would log errors on every key).
    if (regexOn) { try { new RegExp(input.value); } catch { search.clearDecorations(); count.textContent = t("정규식 오류"); return; } }
    dir === 1 ? search.findNext(input.value, opts(incremental)) : search.findPrevious(input.value, opts(false));
  };
  search.onDidChangeResults(({ resultIndex, resultCount }) => {
    count.textContent = !input.value ? "" : resultCount === 0 ? t("없음") : resultIndex < 0 ? `${resultCount}+` : `${resultIndex + 1}/${resultCount}`;
  });
  const toggle = (btn: HTMLElement, on: boolean) => btn.classList.toggle("on", on);
  caseBtn.addEventListener("click", () => { caseOn = !caseOn; toggle(caseBtn, caseOn); go(1, true); input.focus(); });
  regexBtn.addEventListener("click", () => { regexOn = !regexOn; toggle(regexBtn, regexOn); go(1, true); input.focus(); });
  prev.addEventListener("click", () => { go(-1); input.focus(); });
  next.addEventListener("click", () => { go(1); input.focus(); });
  const close = () => { bar.classList.add("hidden"); search.clearDecorations(); count.textContent = ""; term.focus(); };
  closeBtn.addEventListener("click", close);
  input.addEventListener("input", () => go(1, true));
  input.addEventListener("keydown", (e) => {
    e.stopPropagation();
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "f") { e.preventDefault(); input.select(); } // not the webview's find bar
    else if (e.key === "Enter") { e.preventDefault(); go(e.shiftKey ? -1 : 1); }
    else if (e.key === "Escape") { e.preventDefault(); close(); }
  });
  return { open: () => { bar.classList.remove("hidden"); input.focus(); input.select(); if (input.value) go(1, true); } };
}

// The webview's own find-in-page bar (Ctrl+F) is of no use in an app and showed up on top of the terminal search.
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "f") e.preventDefault();
}, true);

interface OpenOptions {
  /** Show the new session next to this open one (left / top) instead of in a tab of its own. */
  split?: { anchor: string; dir: SplitDir; newFirst?: boolean };
}

/** Ask for the account and password of a server that was added without an account. Nothing is saved. */
async function askTypedLogin(server: Server): Promise<{ user: string; password: string } | null> {
  const user = h("input", { type: "text", autocomplete: "off", spellcheck: "false" }) as HTMLInputElement;
  const pw = h("input", { type: "password", autocomplete: "off" }) as HTMLInputElement;
  let out: { user: string; password: string } | null = null;
  await modal(t("{0} 접속", server.name), h("div", {}, field(t("계정"), user), field(t("비밀번호"), pw)),
    [{ label: t("취소"), kind: "ghost" }, { label: t("접속"), kind: "primary", run: async () => {
      if (!user.value.trim() || !pw.value) { toast(t("계정과 비밀번호를 입력하세요"), "err"); return false; }
      out = { user: user.value.trim(), password: pw.value };
      pw.value = "";
    } }]);
  return out;
}

async function openSession(server: Server, opts: OpenOptions = {}): Promise<string> {
  // Always use the freshest copy (host key may have just been pinned).
  const fresh = ov.servers.find((s) => s.id === server.id) ?? server;
  // "계정 없이 연결": the account and password are typed now, used for this connection and not kept
  const typed = fresh.ask_login ? await askTypedLogin(fresh) : null;
  if (fresh.ask_login && !typed) throw new Error(t("접속을 취소했습니다"));
  const id = crypto.randomUUID();

  const pane = h("div", { class: "pane" });
  panes.querySelector(".empty")?.remove();
  panes.append(pane);
  const look = lookOf(ov?.settings);
  const term = new Terminal({
    cursorBlink: true,
    fontFamily: look.fontFamily,
    fontSize: look.fontSize,
    cursorStyle: look.cursorStyle,
    scrollback: look.scrollback,
    allowProposedApi: true, // the search addon colours matches with decorations
    // OSC 8 hyperlinks (a program can show one text and link another) go through the same Ctrl+click + confirmation
    linkHandler: { activate: (ev, uri) => void openTerminalLink(ev, uri), allowNonHttpProtocols: false },
    theme: look.theme,
  });
  pane.style.background = look.theme.background ?? "";
  const fit = new FitAddon();
  term.loadAddon(fit);
  const search = new SearchAddon();
  term.loadAddon(search);
  term.open(pane);
  // Links that a program printed (http/https): Ctrl+click asks first, then opens in the browser.
  term.loadAddon(new WebLinksAddon((ev, uri) => void openTerminalLink(ev, uri)));
  // The graphics card draws the text (much faster with a lot of output). Where WebGL is not available, or the
  // browser takes the context away (it allows only a handful at once), the plain renderer carries on.
  try {
    const gl = new WebglAddon();
    gl.onContextLoss(() => gl.dispose());
    term.loadAddon(gl);
  } catch { /* the DOM renderer stays */ }
  const finder = searchBar(term, search, pane);
  // Make the new pane visible before measuring.
  for (const s of sessions.values()) { s.pane.classList.add("hidden"); s.tab.classList.remove("active"); }
  fit.fit();

  const label = h("span", { class: "tab-label" }, `${fresh.user}@${fresh.name}`);
  const tab = h("div", { class: "tab", onclick: () => { if (!tabDragged) activate(id); } },
    label,
    h("button", { class: "x", title: t("닫기"), onclick: (e: Event) => { e.stopPropagation(); closeSession(id); } }, "✕"));
  tabs.append(tab);
  attachTabDrag(tab, id);

  // Every pane on screen (not just the one in front) follows its size: fit the terminal, tell the pty.
  const s: Session = { id, server: fresh, num: freeNumber(fresh.id), title: null, term, fit, pane, tab, label, unlisten: null, cwd: null, ro: new ResizeObserver(() => refit(s)),
    closed: false, sent: { cols: term.cols, rows: term.rows }, ready: false };
  sessions.set(id, s);
  s.ro.observe(pane);
  paintColor(s);
  refreshTabs();
  tab.addEventListener("contextmenu", (e) => { e.preventDefault(); tabMenu(e.clientX, e.clientY, s); });
  // The pane the user clicks into (or types in) is the one the helper, folder panel, uploads and AI follow.
  const focusHere = () => { if (activeId !== id && sessions.has(id)) activate(id); };
  pane.addEventListener("wheel", (e) => { if (e.ctrlKey) { e.preventDefault(); zoomFont(e.deltaY < 0 ? 1 : -1); } }, { passive: false });
  pane.addEventListener("pointerdown", focusHere, true);
  pane.addEventListener("focusin", focusHere);
  // Opened from a split request: the new session takes the other half of the anchor's pane.
  if (opts.split && sessions.has(opts.split.anchor)) (opts.split.newFirst ? layout.set(opts.split.dir, id, opts.split.anchor) : layout.set(opts.split.dir, opts.split.anchor, id));

  // The shell tells us its directory with OSC 7 once folder tracking is installed on the server.
  term.parser.registerOscHandler(7, (data) => {
    const p = parseOsc7(data);
    if (p !== null) {
      s.cwd = p;
      tab.title = p;
      if (activeId === id) showCwd({ cwd: p, trackingError: s.trackingError });
      files.onCwd(id, p);
    }
    return true;
  });

  // Subscribe BEFORE connecting so the first bytes cannot be lost.
  s.unlisten = await events.onTerminal(id, (m) => {
    if (m.kind === "data") writeData(s, b64decode(m.data));
    else if (m.kind === "exit") term.write(t("\r\n\x1b[90m[프로세스 종료: {0}]\x1b[0m", m.code ?? "?"));
    else { s.closed = true; term.write(t("\r\n\x1b[90m[연결이 종료되었습니다. ✕ 로 탭을 닫으세요]\x1b[0m")); tab.style.opacity = "0.6"; bcastDrop(id); renderList(); }
  });
  term.onWriteParsed(() => { if (activeId === id) helper.schedule(term); });
  term.onData((d) => sendInput(s, d));
  // A paste with line breaks while input is shared must be confirmed first (capture phase: before xterm sees it).
  pane.addEventListener("paste", (e) => {
    const text = (e as ClipboardEvent).clipboardData?.getData("text") ?? "";
    if (!bcast.has(id) || bcast.size < 2 || !/[\r\n]/.test(text)) return;
    e.preventDefault(); e.stopPropagation();
    void pasteInto(s, text);
  }, true);
  // Clipboard, Windows-Terminal style:
  //  - Ctrl+C copies when text is selected (otherwise it stays the usual interrupt); Ctrl+Shift+C always copies
  //  - Ctrl+V / Ctrl+Shift+V / Shift+Insert paste. We return false WITHOUT preventDefault so the browser
  //    fires a native `paste` event that xterm handles (bracketed paste, no clipboard permission prompt)
  //  - right-click (or Shift+right-click): copy the selection if there is one, otherwise paste
  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown") return true;
    const key = e.key.toLowerCase();
    if (e.ctrlKey && key === "c" && (term.hasSelection() || e.shiftKey)) {
      if (term.hasSelection()) void copyText(term.getSelection(), t("복사했습니다"));
      return false;
    }
    if ((e.ctrlKey && key === "v") || (e.shiftKey && e.key === "Insert")) return false;
    // Ctrl+F searches what is already on the screen, but never steals it from a full-screen program (vim, less, top…:
    // there Ctrl+F is "page down"). Ctrl+Shift+F opens the search box anywhere; on a full-screen program it
    // searches what is on the screen (such a program has no scrollback).
    if (e.ctrlKey && !e.altKey && key === "f" && (e.shiftKey || term.buffer.active.type === "normal")) {
      // preventDefault: otherwise the webview's own find bar (top right) opens on top of ours
      e.preventDefault(); finder.open(); return false;
    }
    return true;
  });
  pane.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    if (term.hasSelection()) {
      void copyText(term.getSelection(), t("복사했습니다"));
      term.clearSelection();
    } else if (!s.closed) {
      navigator.clipboard.readText().then(
        (txt) => { if (txt) void pasteInto(s, txt); },
        () => toast(t("클립보드를 읽을 수 없습니다. Ctrl+V 를 사용해 보세요"), "err"),
      );
    }
    term.focus();
  });

  activate(id);
  try {
    s.sent = { cols: term.cols, rows: term.rows };
    const info = await api.openTerminal(id, fresh.id, s.sent.cols, s.sent.rows, typed?.user ?? null, typed?.password ?? null);
    s.ready = true;
    if (info.fell_back) toast(t("{0}: 조직 관리 계정으로 접속하지 못해 원래 계정 {1} 으로 접속했습니다", fresh.name, info.login_user), "err");
    refit(s); // the layout may have changed while connecting
    const tr = info.tracking;
    // (installed quietly: it is part of how the terminal works, and "자동 설정 관리" shows it)
    if (tr.state === "failed") {
      s.trackingError = tr.detail.split("\n")[0].slice(0, 80) || t("알 수 없는 오류");
      if (activeId === id) showCwd({ cwd: s.cwd, trackingError: s.trackingError });
    }
    if (info.vi === "compat") {
      // Could not be repaired automatically (switched off, or the server refused): explain instead.
      s.viCompat = true;
      if (activeId === id) showTip(viTip(s));
    }
  } catch (e) {
    destroy(s);
    activate(sessions.size ? [...sessions.keys()].pop()! : null);
    throw e;
  }
  renderList();
  return id;
}

function closeSession(id: string) {
  const s = sessions.get(id);
  if (!s) return;
  const order = [...sessions.keys()];
  const wasActive = activeId === id;
  const at = order.indexOf(id);
  const partner = layout.partnerOf(id);
  destroy(s);
  if (![...sessions.values()].some((o) => o.server.id === s.server.id)) dirLister.forget(s.server.id);
  const rest = [...sessions.keys()];
  if (wasActive) {
    // The other half of a split takes the whole screen; otherwise, like a browser: the neighbour on the right, else on the left.
    activate(partner && sessions.has(partner) ? partner : rest.length ? rest[Math.min(at, rest.length - 1)] : null);
  } else {
    activate(activeId); // closing a background tab must not change what the user is looking at
  }
  renderList();
}

// ---- context menus (multi-session) -------------------------------------------------------

/** A server that came from an organization login (memory only, never in the vault). */
export const isOrgServer = (s: Server) => s.id.startsWith("org:");

/** The collapsed "SSH 설정" entry shared by the server and tab menus. */
function sshEntry(server: Server, back: () => void, startOpen = false) {
  const isPw = ov.keys.find((k) => k.id === server.key_id)?.kind === "password";
  // The menu may just have kept a sudo password in the vault: read the overview again so the dialog knows.
  return sshSettingsEntry(server, isPw, () => void reload().then(() => sshdDialog(server, isPw, () => reload(), back)), startOpen);
}

/** Delete a server from the list (from its right-click menu). Open sessions of it are closed first. */
async function deleteServer(server: Server) {
  const open = sessionsOf(server.id).length;
  const note = open > 0 ? t("\n열려 있는 세션 {0}개도 닫힙니다.", open) : "";
  if (!confirm(t("'{0}' 서버를 목록에서 삭제할까요?\n(서버의 authorized_keys 는 변경되지 않습니다)", server.name) + note)) return;
  try {
    if (open > 0) disconnect(server);
    await api.removeServer(server.id);
    await reload();
    toast(t("'{0}' 서버를 삭제했습니다", server.name));
  } catch (e) { toast(errText(e), "err"); }
}

/** Right-click on a server: open another session, or close sessions of that server. */
function serverMenu(x: number, y: number, server: Server, sshOpen = false) {
  const org = isOrgServer(server);
  const mine = sessionsOf(server.id);
  const busy = connecting.has(server.id);
  const entries: MenuEntry[] = [
    { label: t("＋ 새 세션"), hint: busy ? t("연결 중…") : t("새 탭에서 로그인"), disabled: busy, onClick: () => void connect(server) },
  ];
  if (mine.length > 0) {
    entries.push("sep", { heading: t("열린 세션 {0}개", mine.length) });
    mine.forEach((m) => entries.push({
      label: `${sessionName(m)}${m.closed ? t(" (끊김)") : ""}`,
      hint: m.cwd ? shortPath(m.cwd) : "",
      onClick: () => activate(m.id),
      secondary: { label: "✕", title: t("이 세션 종료"), onClick: () => closeSession(m.id) },
    }));
    if (mine.length > 1) entries.push({ label: t("✕ 모든 세션 종료"), danger: true, onClick: () => disconnect(server) });
  }
  // A server reached through an organization login is the organization's: nothing about it is edited, deleted or
  // reconfigured from here (it is not even in the vault).
  if (org) return contextMenu(x, y, entries);
  // No stored account: nothing that logs in by itself (SSH settings, port forwards) is offered
  if (!server.ask_login) entries.push("sep", sshEntry(server, () => serverMenu(x, y, server, true), sshOpen), forwardsEntry(server));
  entries.push("sep");
  if (server.jump_only) entries.push({ label: t("＋ 이 경유 서버 안에 서버 추가…"), onClick: () => void addServerWizard({ via: server.id }) });
  entries.push({ label: t("✎ 서버 편집…"), onClick: () => void serverDialog(server) },
    ...(server.jump_only ? [{ label: t("🖥 일반 서버로 되돌리기"), onClick: () => void setJumpOnly(server, false) }] : []));
  entries.push("sep", { label: t("🗑 서버 삭제…"), danger: true, onClick: () => void deleteServer(server) });
  contextMenu(x, y, entries);
}

/** Right-click on a tab: open another session of that server, close it, or close its siblings. */
function tabMenu(x: number, y: number, s: Session, sshOpen = false) {
  const others = sessionsOf(s.server.id).filter((o) => o.id !== s.id);
  const entries: MenuEntry[] = [
    {
      label: s.closed ? t("↻ 다시 연결") : t("＋ 이 서버에 새 세션"),
      disabled: connecting.has(s.server.id),
      onClick: () => void connect(s.server),
    },
    { label: t("✎ 세션 이름 바꾸기"), onClick: () => { renamingId = s.id; renderList(); } },
    { label: t("✕ 이 세션 닫기"), onClick: () => closeSession(s.id) },
  ];
  if (others.length > 0) {
    entries.push("sep", { label: t("✕ 같은 서버의 다른 세션 {0}개 닫기", others.length), danger: true, onClick: () => others.forEach((o) => closeSession(o.id)) });
  }
  // Split screen: a new session of this server next to this one, or one that is already open.
  const pickable = [...sessions.values()].filter((o) => o.id !== s.id && !o.closed);
  entries.push("sep",
    { label: t("▥ 오른쪽으로 분할"), hint: t("새 세션"), disabled: s.closed || connecting.has(s.server.id), onClick: () => void splitSession(s.id, "right") },
    { label: t("▤ 아래로 분할"), hint: t("새 세션"), disabled: s.closed || connecting.has(s.server.id), onClick: () => void splitSession(s.id, "down") });
  if (!s.closed && pickable.length > 0) {
    entries.push({ heading: t("열려 있는 세션과 분할 (↓: 아래로)") });
    for (const o of pickable.slice(0, 8)) {
      entries.push({
        label: `${o.server.name} - ${sessionName(o)}`,
        hint: t("오른쪽으로"),
        onClick: () => void splitSession(s.id, "right", o.id),
        secondary: { label: "↓", title: t("아래로 분할"), onClick: () => void splitSession(s.id, "down", o.id) },
      });
    }
  }
  if (layout.state) entries.push({ label: t("▢ 분할 해제"), onClick: unsplit });
  if (!isOrgServer(s.server) && !s.server.ask_login) entries.push("sep", sshEntry(s.server, () => tabMenu(x, y, s, true), sshOpen), forwardsEntry(s.server));
  contextMenu(x, y, entries);
}

// ---- drag & drop upload -----------------------------------------------------------------------

/** The terminal files would be uploaded to right now, or null if none is in front. */
function currentTarget(): UploadTarget | null {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return null;
  return {
    serverId: s.server.id,
    serverName: s.server.name,
    cwd: s.cwd,
    type: (text) => { void api.terminalWrite(s.id, b64encode(text)).catch(() => {}); },
    isOpen: () => sessions.has(s.id) && !s.closed,
  };
}

const workspaceVisible = () => termArea.isConnected && termArea.getClientRects().length > 0;
const dialogOpen = () => document.querySelector(".overlay") !== null;

let dragReady = false;
async function initDragDrop() {
  if (dragReady) return;
  dragReady = true;
  await initTransfers();
  // Tauri reports the pointer in physical pixels.
  const at = (p: { position?: { x: number; y: number } }) =>
    p.position ? { x: p.position.x / window.devicePixelRatio, y: p.position.y / window.devicePixelRatio } : null;
  const hover = (p: { position?: { x: number; y: number } }) => {
    const pt = at(p);
    const onPanel = !!pt && files.dropTarget(pt.x, pt.y) !== null;
    // The whole-terminal hint gives way to the panel's own highlight.
    dropzone.classList.toggle("show", workspaceVisible() && !!currentTarget() && !dialogOpen() && !onPanel);
    files.dragOver(pt && onPanel ? pt.x : null, pt && onPanel ? pt.y : null);
  };
  await events.onDrag("enter", (p) => {
    if (workspaceVisible() && !dialogOpen()) hover(p);
  });
  await events.onDrag("over", (p) => {
    if (workspaceVisible() && !dialogOpen()) hover(p);
  });
  await events.onDrag("leave", () => {
    dropzone.classList.remove("show");
    files.dragOver(null, null);
  });
  await events.onDrag("drop", (p) => {
    dropzone.classList.remove("show");
    files.dragOver(null, null);
    const paths = p.paths ?? [];
    if (paths.length === 0 || dialogOpen()) return;
    if (!workspaceVisible()) return void toast(t("'서버' 화면에서 연결된 터미널에 놓아 주세요"), "err");
    const target = currentTarget();
    if (!target) return void toast(t("먼저 업로드할 서버에 연결하세요 (서버의 '연결' 버튼)"), "err");
    // Dropped on the file panel: upload into the folder shown there (or the folder row under the pointer).
    const pt = at(p);
    const spot = pt ? files.dropTarget(pt.x, pt.y) : null;
    if (spot && spot.serverId === target.serverId) {
      void handleDrop(paths, { ...target, dest: spot.dir, onDone: () => files.refresh() });
    } else {
      void handleDrop(paths, { ...target, onDone: () => files.refresh() });
    }
  });
}

// ---- server list ----------------------------------------------------------------------

const listEl = h("div", { class: "items" });
const tagEl = h("div", { class: "tag-filter" });
const kindEl = h("div", { class: "kind-tabs" });

const rdpDone = (list: RdpHost[], edited?: string) => { ov.rdp = list; if (edited) winForget(edited); rdpView.prune(list.map((x) => x.id)); renderList(); };

// (테스트) the remote screen lies over the terminal area while the RDP list is shown
const rdpView = createRdpView({
  external: (x) => void rdpConnect(x),
  edit: (x) => void rdpEdit(x, rdpDone),
  changed: () => { if (listKind === "rdp") renderList(); },
});
termArea.append(rdpView.el);

function rdpOpenHere(x: RdpHost) {
  rdpSel = x.id;
  renderList();
  void rdpView.connect(x);
}

/** The SSH | RDP switch under the search box (not shown for the member-only workspace, which has no personal servers). */
function paintKinds() {
  clear(kindEl);
  kindEl.classList.toggle("hidden", !!ov.workspace);
  if (ov.workspace) return;
  const tab = (kind: "ssh" | "rdp", label: string, n: number) => h("button", {
    class: `kind-tab ${listKind === kind ? "on" : ""}`, type: "button", "data-kind": kind,
    title: kind === "ssh" ? t("SSH 로 접속하는 서버") : t("원격 데스크톱으로 접속하는 Windows 서버·PC"),
    onclick: () => { listKind = kind; try { localStorage.setItem("ess.listKind", kind); } catch { /* ignore */ } renderList(); },
  }, label, h("span", { class: "kind-n" }, String(n)));
  kindEl.append(tab("ssh", "SSH", ov.servers.length), tab("rdp", "Windows", (ov.rdp ?? []).length));
}

/** The Windows PCs: double-click (or 연결) hands the saved address and account to mstsc. */
function renderRdpList() {
  const q = query.trim().toLowerCase();
  const all = ov.rdp ?? [];
  const list = all.filter((x) => !q || `${x.name} ${x.host} ${x.user} ${x.domain} ${x.note}`.toLowerCase().includes(q)).sort((a, b) => a.name.localeCompare(b.name));
  if (!all.length) {
    listEl.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, t("저장된 Windows 서버·PC 가 없습니다"))), h("p", {}, t("＋ 로 주소와 계정을 넣어 두면 버튼 한 번으로 접속합니다. 상태와 계정은 ‘서버 상태’·‘계정·권한’ 메뉴의 Windows 탭에서 봅니다.")))));
    return;
  }
  if (!list.length) { listEl.append(h("div", { class: "empty" }, h("div", {}, t("검색 결과가 없습니다")))); return; }
  for (const x of list) {
    const who = x.user ? (x.domain ? `${x.domain}\\${x.user}` : x.user) : t("계정 없음");
    listEl.append(h("div", { class: `server rdp ${rdpSel === x.id ? "sel" : ""}`, "data-id": x.id, title: t("더블클릭: 연결"),
      // drawn again only when the choice changes, so that the second click of a double click lands on the same row
      onclick: () => { if (rdpSel !== x.id) { rdpSel = x.id; renderList(); } },
      ondblclick: () => rdpOpenHere(x),
      oncontextmenu: (e: MouseEvent) => {
        e.preventDefault(); rdpSel = x.id; renderList();
        contextMenu(e.clientX, e.clientY, [
          rdpView.isLive(x.id) ? { label: t("연결 해제"), onClick: () => void rdpView.close(x.id) } : { label: t("연결"), onClick: () => rdpOpenHere(x) },
          { label: t("새 창으로 연결 (mstsc)"), onClick: () => void rdpConnect(x) },
          { label: t("편집…"), onClick: () => void rdpEdit(x, rdpDone) },
          "sep",
          { label: t("삭제…"), danger: true, onClick: () => void rdpRemove(x, rdpDone) },
        ]);
      } },
      h("span", { class: `dot ${rdpView.isLive(x.id) ? "live" : ""}` }),
      h("div", { class: "meta" },
        h("div", { class: "name" }, `🪟 ${x.name}`, x.has_password ? h("span", { class: "rdp-lock", title: t("비밀번호가 금고에 저장되어 있어 연결할 때 자동으로 넘깁니다") }, " 🔒") : null),
        h("div", { class: "addr mono" }, `${x.host}${x.port === 3389 ? "" : `:${x.port}`} · ${who}`),
        x.note ? h("div", { class: "muted small" }, x.note) : null),
      h("div", { class: "actions" },
        h("button", { class: "btn small ghost edit", title: t("편집"), onclick: (e: Event) => { e.stopPropagation(); void rdpEdit(x, rdpDone); } }, "✎"),
        rdpView.isLive(x.id)
          ? h("button", { class: "btn small conn", title: t("이 PC 와의 연결을 끊습니다"), onclick: (e: Event) => { e.stopPropagation(); void rdpView.close(x.id); } }, t("연결 해제"))
          : h("button", { class: "btn small conn primary", title: t("이 PC 에 연결합니다"), onclick: (e: Event) => { e.stopPropagation(); rdpOpenHere(x); } }, t("연결")))));
  }
}

function renderList() {
  clear(listEl);
  clear(tagEl);
  paintKinds();
  if (listKind === "rdp" && !ov.workspace) {
    tagEl.classList.add("hidden");
    const all = ov.rdp ?? [];
    if (!all.some((x) => x.id === rdpSel)) rdpSel = all[0]?.id ?? null;
    renderRdpList();
    rdpView.show(all.find((x) => x.id === rdpSel) ?? null, true);
    return;
  }
  rdpView.show(null, false);
  const tags = [...new Set(ov.servers.flatMap((s) => s.tags))].sort();
  tagEl.classList.toggle("hidden", tags.length === 0);
  for (const t of tags) {
    tagEl.append(h("span", { class: `tag ${tagFilter === t ? "on" : ""}`, onclick: () => { tagFilter = tagFilter === t ? null : t; renderList(); } }, t));
  }
  const q = query.trim().toLowerCase();
  const live = liveServerIds();
  const matches = (s: Server) => (!tagFilter || s.tags.includes(tagFilter))
    && (!q || [s.name, s.host, s.user, ...s.tags].some((x) => x.toLowerCase().includes(q)));
  const isGroup = (s: Server) => s.jump_only;
  // A server sits inside the 경유 서버 (bastion) it goes through; the rest stand alone.
  const parentOf = (s: Server) => { const p = s.via ? ov.servers.find((x) => x.id === s.via) : undefined; return p && p.jump_only && p.id !== s.id ? p : null; };
  const byName = byManual; // by name until the person has moved servers (press and hold, then drag)
  const childrenOf = (g: Server) => ov.servers.filter((x) => x.id !== g.id && parentOf(x)?.id === g.id).sort(byName);
  // Groups are shown when they or something inside matches; a matching group shows everything inside it.
  const seen = new Set<string>();
  const visible = (s: Server, depth = 0): boolean => {
    if (matches(s)) return true;
    if (!isGroup(s) || depth > 8) return false;
    return childrenOf(s).some((c) => visible(c, depth + 1));
  };
  const roots = ov.servers.filter((s) => !parentOf(s)).filter((s) => visible(s)).sort((a, b) => Number(isGroup(b)) - Number(isGroup(a)) || byName(a, b));
  if (roots.length === 0) {
    listEl.append(h("div", { class: "empty" }, ov.servers.length === 0
      ? (ov.workspace
        ? h("div", {}, h("p", {}, h("b", {}, t("열 수 있는 서버가 없습니다"))), h("p", {}, t("조직의 관리자가 이 계정에 접속을 허락한 서버가 여기에 나타납니다.")))
        : h("div", {}, h("p", {}, h("b", {}, t("아직 서버가 없습니다"))), h("p", {}, t("＋ 버튼으로 서버를 추가하세요. 비밀번호만 있으면 서버 전용 키는 ESS 가 만들어 등록합니다."))))
      : h("div", {}, t("검색 결과가 없습니다"))));
    return;
  }
  const rowOf = (s: Server, nested: boolean): HTMLElement => {
    const rowEl = rowOfInner(s, nested);
    attachServerDrag(rowEl, s.id, () => rowEl.closest(".bkids") ?? listEl, (id, before, sib) => { moveServer(ov.servers, sib, id, before); renderList(); });
    return rowEl;
  };
  const rowOfInner = (s: Server, nested: boolean): HTMLElement => {
    const group = isGroup(s);
    const isLive = live.has(s.id);
    const isBusy = connecting.has(s.id);
    const dotClass = isLive ? "live" : s.host_key_fingerprint ? "" : "untrusted";
    const importBad = !!s.import_error;
    // A server the CSV import could not switch to a key: a red ! instead of the connect button (retry / delete).
    const bang = h("button", {
      class: "btn small danger bang", title: t("가져오기를 끝내지 못했습니다: {0}", s.import_error),
      onclick: (e: MouseEvent) => {
        e.stopPropagation();
        const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
        contextMenu(r.left, r.bottom + 4, [
          { label: t("↻ 다시 시도"), onClick: () => void retryImport(s, importDeps()) },
          { label: t("🗑 삭제"), danger: true, onClick: () => void deleteImported(s, importDeps()) },
        ]);
      },
    }, "!");
    const toggle = h("button", {
      class: `btn small conn ${isLive ? "danger" : "primary"}`,
      disabled: isBusy,
      title: isLive ? t("이 서버와의 연결을 모두 끊습니다") : t("이 서버에 연결합니다"),
      onclick: (e: Event) => { e.stopPropagation(); if (isLive) disconnect(s); else void connect(s); },
    }, isBusy ? t("연결 중…") : isLive ? t("연결 끊기") : t("연결"));
    const open = !folded.has(s.id) || !!q || !!tagFilter;
    const mark = group ? null : serverColor(s);
    return h("div", { class: `server ${group ? "bastion" : ""} ${selectedId === s.id ? "sel" : ""} ${mark ? "colored" : ""} ${importBad ? "import-bad" : ""}`, style: mark ? `--srv:${mark}` : "", "data-id": s.id, title: s.host_key_fingerprint ? t("더블클릭: 새 세션 · 우클릭: 세션 메뉴(복제·종료)") : t("처음 접속 시 호스트 키를 확인합니다"),
      onclick: () => { selectedId = s.id; renderList(); },
      oncontextmenu: (e: MouseEvent) => {
        e.preventDefault();
        selectedId = s.id;
        renderList();
        serverMenu(e.clientX, e.clientY, s);
      },
      ondblclick: () => { void connect(s); } },
      group ? h("button", { class: "btn small ghost fold", title: open ? t("접기") : t("펼치기"), onclick: (e: Event) => {
        e.stopPropagation();
        if (folded.has(s.id)) folded.delete(s.id); else folded.add(s.id);
        saveFolded();
        renderList();
      } }, open ? "▾" : "▸") : null,
      h("span", { class: `dot ${dotClass}` }),
      h("div", { class: "meta" },
        h("div", { class: "name" }, group ? `🚪 ${s.name}` : s.name),
        h("div", { class: "addr mono", title: orgLogins[s.id] ? t("조직 서버: 터미널은 조직 관리 계정으로 접속합니다 (원래 계정 {0} 은 그대로 보관)", s.user) : "" },
          orgLogins[s.id] ? `${orgLogins[s.id]} ${t("(조직)")}` : `${s.user}@${s.host}${s.port === 22 ? "" : ":" + s.port}`),
        !nested && s.via ? h("div", { class: "via", title: t("이 서버는 경유 서버를 거쳐 접속합니다") }, t("↳ {0} 경유", ov.servers.find((x) => x.id === s.via)?.name ?? t("(없는 서버)"))) : null,
        importBad ? h("div", { class: "import-err", title: s.import_error }, t("⚠ 키 전환 실패: {0}", s.import_error)) : null,
        s.tags.length ? h("div", {}, ...s.tags.map((t) => h("span", { class: "tag" }, t))) : null),
      h("div", { class: "actions" },
        group ? h("button", { class: "btn small ghost add-in", title: t("이 경유 서버 안에 서버 추가"), onclick: (e: Event) => { e.stopPropagation(); void addServerWizard({ via: s.id }); } }, "＋") : null,
        isOrgServer(s) ? null : h("button", { class: "btn small ghost edit", title: t("편집"), onclick: (e: Event) => { e.stopPropagation(); void serverDialog(s); } }, "✎"),
        // Nobody logs into a bastion much: its button only shows while it is connected (double-click or the menu opens a session).
        importBad && !isLive ? bang : group && !isLive && !isBusy ? null : toggle));
  };
  const addRows = (into: HTMLElement | null, s: Server, nested: boolean, depth: number) => {
    const out = (el: HTMLElement) => (into ?? listEl).append(el);
    if (!isGroup(s) || depth > 8 || seen.has(s.id)) {
      out(rowOf(s, nested));
      // Several sessions (or a named one): one numbered row each, under the server.
      const mine = sessionsOf(s.id);
      if (mine.length > 1 || mine.some((x) => x.title !== null || x.id === renamingId)) for (const m of mine) out(sessionRow(m));
      return;
    }
    seen.add(s.id);
    const box = h("div", { class: `bgroup ${nested ? "nested" : ""}` });
    box.append(rowOf(s, nested));
    const mine = sessionsOf(s.id);
    if (mine.length > 1 || mine.some((x) => x.title !== null || x.id === renamingId)) for (const m of mine) box.append(sessionRow(m));
    if (!folded.has(s.id) || q || tagFilter) {
      const kids = childrenOf(s).filter((c) => matches(s) || visible(c));
      const inner = h("div", { class: "bkids" });
      if (kids.length === 0 && !q && !tagFilter) inner.append(h("div", { class: "bempty muted" }, t("아직 이 안에 서버가 없습니다 — ＋ 로 추가하세요")));
      for (const c of kids) addRows(inner, c, true, depth + 1);
      box.append(inner);
    }
    out(box);
  };
  for (const s of roots) addRows(null, s, false, 0);
}

function sessionRow(m: Session): HTMLElement {
  let name: HTMLElement;
  if (renamingId === m.id) {
    const input = h("input", { class: "sess-edit", type: "text", value: sessionName(m), maxlength: "40", spellcheck: false });
    let done = false;
    const finish = (save: boolean) => { if (done || !input.isConnected) return; done = true; renameSession(m, save ? input.value : null); };
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") finish(true);
      else if (e.key === "Escape") finish(false);
      e.stopPropagation();
    });
    input.addEventListener("blur", () => finish(true));
    input.addEventListener("click", (e) => e.stopPropagation());
    name = input;
    queueMicrotask(() => { input.focus(); input.select(); });
  } else {
    name = h("span", { class: "sname" }, `${m.server.name} - ${sessionName(m)}`);
  }
  return h("div", {
    class: `sess ${activeId === m.id ? "active" : ""} ${m.closed ? "dead" : ""}`,
    title: t("클릭: 이 세션으로 이동 · 더블클릭: 이름 바꾸기"),
    onclick: () => activate(m.id),
    ondblclick: (e: Event) => { e.stopPropagation(); renamingId = m.id; renderList(); },
    oncontextmenu: (e: MouseEvent) => { e.preventDefault(); e.stopPropagation(); tabMenu(e.clientX, e.clientY, m); },
  },
    h("span", { class: `dot ${m.closed ? "" : "live"}` }),
    name,
    h("span", { class: "scwd muted mono" }, m.closed ? t("끊김") : m.cwd ? shortPath(m.cwd) : ""),
    h("button", { class: "btn small ghost edit", title: t("세션 이름 바꾸기"), onclick: (e: Event) => { e.stopPropagation(); renamingId = m.id; renderList(); } }, "✎"),
    h("button", { class: "btn small ghost", title: t("이 세션 종료"), onclick: (e: Event) => { e.stopPropagation(); closeSession(m.id); } }, "✕"));
}

// ---- add / edit dialog ----------------------------------------------------------------

/** Optional server setup so the terminal knows the shell's current directory. */
function trackingSection(server: Server): HTMLElement {
  const status = h("span", { class: "muted" }, t("아직 확인하지 않았습니다"));
  const setStatus = (t: string, kind: "muted" | "ok" | "bad" = "muted") => { status.className = kind === "muted" ? "muted" : `pill ${kind}`; status.textContent = t; };
  const snippetBox = h("pre", { class: "mono snippet" }, t("불러오는 중…"));
  void api.cwdSnippet().then((t) => { snippetBox.textContent = t; });

  const busy = async (label: string, work: () => Promise<void>) => {
    setStatus(label);
    try { await work(); } catch (e) { setStatus(errText(e), "bad"); }
  };
  const check = () => busy(t("확인 중…"), async () => {
    const on = await api.cwdStatus(server.id);
    setStatus(on ? t("✓ 설치되어 있음") : t("설치되어 있지 않음"), on ? "ok" : "muted");
  });
  const install = () => {
    if (!confirm(t("'{0}' 서버의 ~/.bashrc 끝에 '폴더 추적' 블록을 추가합니다.\n(백업이 .bashrc.ess-backup 으로 남고, 언제든 '제거'할 수 있습니다)\n\n계속할까요?", server.name))) return;
    void busy(t("설치 중…"), async () => { await api.cwdInstall(server.id); setStatus(t("✓ 설치했습니다. 이미 열린 터미널은 새로 연결해야 적용됩니다"), "ok"); });
  };
  const remove = () => {
    if (!confirm(t("'{0}' 서버에서 '폴더 추적' 블록을 제거할까요?", server.name))) return;
    void busy(t("제거 중…"), async () => { await api.cwdRemove(server.id); setStatus(t("제거했습니다"), "muted"); });
  };

  return h("div", { class: "callout", style: "margin-top:14px" },
    h("div", { style: "font-weight:600;margin-bottom:4px" }, t("📁 폴더 추적 (업로드 위치 자동 인식)")),
    h("details", { style: "margin-bottom:8px" }, h("summary", { class: "muted", style: "cursor:pointer" }, t("설명 보기")), h("div", { class: "muted", style: "font-size:12px;margin-top:4px" },
      t("서버 셸이 '지금 어느 폴더에 있는지'를 터미널에 알려 주도록 ~/.bashrc 에 표시된 블록을 추가합니다. 평소에는 이 서버에 접속할 때 자동으로 설치되고, 이미 있으면 건드리지 않습니다. 여기서 '제거'하면 이 서버에는 다시 자동 설치하지 않으며, '서버에 설치'를 누르면 자동 설치가 다시 켜집니다."))),
    h("details", { style: "margin-bottom:8px" }, h("summary", { class: "muted", style: "cursor:pointer" }, t("추가될 내용 보기")), snippetBox),
    h("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" },
      h("button", { class: "btn small", type: "button", onclick: () => void check() }, t("상태 확인")),
      h("button", { class: "btn small primary", type: "button", onclick: install }, t("서버에 설치")),
      h("button", { class: "btn small", type: "button", onclick: remove }, t("제거")),
      status));
}

/** Optional server setup for vi's Vi-compatible mode (Debian's default `vi` starts in it). */
function viSection(server: Server): HTMLElement {
  const status = h("span", { class: "muted" }, t("아직 확인하지 않았습니다"));
  const setStatus = (t: string, kind: "muted" | "ok" | "bad" = "muted") => { status.className = kind === "muted" ? "muted" : `pill ${kind}`; status.textContent = t; };
  const text = h("pre", { class: "mono snippet" }, t("불러오는 중…"));
  void api.viVimrcText().then((t) => { text.textContent = t; });
  const busy = async (label: string, work: () => Promise<void>) => { setStatus(label); try { await work(); } catch (e) { setStatus(errText(e), "bad"); } };

  const check = () => busy(t("확인 중…"), async () => {
    const v = await api.viStatus(server.id);
    if (v === "compat") setStatus(t("⚠ Vi 호환 모드입니다 (입력 중 Insert·방향키가 이상할 수 있음)"), "bad");
    else if (v === "ok") setStatus(t("✓ 문제 없음"), "ok");
    else if (v === "missing") setStatus(t("이 서버에는 vi 가 없습니다"));
    else setStatus(t("알 수 없는 vi 입니다 (건드리지 않습니다)"));
  });
  const fix = () => {
    if (!confirm(t("'{0}' 서버에 ~/.vimrc 를 만듭니다. (이미 vim 설정이 있으면 아무것도 바꾸지 않습니다)\n\n계속할까요?", server.name))) return;
    void busy(t("만드는 중…"), async () => {
      const r = await api.viFix(server.id);
      setStatus(r === "created" ? t("✓ ~/.vimrc 를 만들었습니다") : t("이미 vim 설정 파일이 있어 바꾸지 않았습니다"), r === "created" ? "ok" : "muted");
    });
  };
  const undo = () => {
    if (!confirm(t("앱이 만든 ~/.vimrc 를 삭제할까요? (직접 고친 파일은 삭제하지 않습니다)"))) return;
    void busy(t("되돌리는 중…"), async () => {
      const r = await api.viUndo(server.id);
      setStatus(r === "removed" ? t("되돌렸습니다") : r === "absent" ? t("되돌릴 파일이 없습니다") : t("직접 수정한 파일이라 그대로 두었습니다"));
    });
  };
  const again = () => busy(t("저장 중…"), async () => { viHintClosed.delete(server.id); await api.viHintOff(server.id, false); setStatus(t("다음 접속부터 다시 자동으로 고치고 안내합니다")); });

  return h("div", { class: "callout", style: "margin-top:14px" },
    h("div", { style: "font-weight:600;margin-bottom:4px" }, t("⌨ vi 입력 문제 (Debian 기본 vi)")),
    h("details", { style: "margin-bottom:8px" }, h("summary", { class: "muted", style: "cursor:pointer" }, t("설명 보기")), h("div", { class: "muted", style: "font-size:12px;margin-top:4px" },
      t("설정 파일(~/.vimrc)이 없는 서버의 vi는 옛 Vi 호환 모드로 동작해서, 입력 중에 Insert·방향키가 늦게 반응하거나 A/B/C/D 같은 글자가 찍힐 수 있습니다. 접속할 때 이 상태를 감지하면 셸이 시작되기 전에 ~/.vimrc 를 자동으로 만들어 고칩니다(설정 파일이 이미 있으면 건드리지 않음). 여기서 '되돌리기'를 하면 이 서버는 다시 자동으로 고치지 않습니다."))),
    h("details", { style: "margin-bottom:8px" }, h("summary", { class: "muted", style: "cursor:pointer" }, t("만들어질 ~/.vimrc 내용 보기")), text),
    h("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" },
      h("button", { class: "btn small", type: "button", onclick: () => void check() }, t("상태 확인")),
      h("button", { class: "btn small primary", type: "button", onclick: fix }, t("~/.vimrc 만들기")),
      h("button", { class: "btn small", type: "button", onclick: undo }, t("되돌리기")),
      h("button", { class: "btn small ghost", type: "button", onclick: () => void again() }, t("자동 수정·안내 다시 켜기")),
      status));
}

/** Check or undo the two automatic server setups (they are installed on their own when connecting). */
async function autoSetupDialog(server: Server) {
  await modal(t("자동 설정 관리 · {0}", server.name), h("div", {},
    h("div", { class: "muted", style: "font-size:12px" }, t("아래 두 가지는 접속할 때 알아서 설치·수정됩니다. 이 서버는 건드리지 않게 하고 싶을 때 '제거'·'되돌리기'를 누르면 다시 자동으로 하지 않습니다.")),
    trackingSection(server), viSection(server)), [{ label: t("닫기"), kind: "primary" }]);
}

export async function serverDialog(existing?: Server, preset: { jumpOnly?: boolean; via?: string; name?: string; host?: string; port?: number; user?: string } = {}) {
  if (existing && isOrgServer(existing)) { toast(t("조직 서버는 여기서 바꿀 수 없습니다. 조직 관리자가 관리합니다."), "err"); return; }
  const activeKeys = ov.keys.filter((k) => k.retired_at === null);
  if (activeKeys.length === 0) { toast(t("먼저 '키' 탭에서 SSH 키를 만들거나 비밀번호를 등록하세요"), "err"); return; }
  const name = h("input", { type: "text", value: existing?.name ?? preset.name ?? "", placeholder: t("예: web-01") });
  const host = h("input", { type: "text", value: existing?.host ?? preset.host ?? "", placeholder: t("IP 또는 호스트명"), spellcheck: false });
  const port = h("input", { type: "number", value: String(existing?.port ?? preset.port ?? 22), min: "1", max: "65535" });
  const user = h("input", { type: "text", value: existing?.user ?? preset.user ?? "root", spellcheck: false });
  const key = h("select", {}, ...activeKeys.map((k) => h("option", { value: k.id, selected: existing ? k.id === existing.key_id : false }, k.kind === "password" ? t("{0} (비밀번호)", k.label) : k.label)));
  const tags = h("input", { type: "text", value: existing?.tags.join(", ") ?? "", placeholder: t("쉼표로 구분: prod, web") });
  const opts = h("input", { type: "text", value: existing?.authorized_options ?? "", placeholder: 'from="10.0.0.0/16"', spellcheck: false });
  const note = h("input", { type: "text", value: existing?.note ?? "" });
  const sessLog = h("input", { type: "checkbox", checked: existing?.session_log ?? false });
  const color = h("select", {},
    h("option", { value: "", selected: !existing?.color }, t("자동")),
    h("option", { value: "none", selected: existing?.color === "none" }, t("표시 안 함")),
    ...Object.keys(SERVER_COLORS).map((c) => h("option", { value: c, selected: existing?.color === c }, colorLabel(c)))) as HTMLSelectElement;
  // Only 경유 서버 (groups) can be gone through (an existing link to another server stays selectable, so editing never silently drops it).
  const via = h("select", {},
    h("option", { value: "" }, t("없음 (직접 연결)")),
    ...[...ov.servers].filter((x) => x.id !== existing?.id && (x.jump_only || x.id === existing?.via)).sort((a, b) => a.name.localeCompare(b.name))
      .map((x) => h("option", { value: x.id, selected: x.id === existing?.via }, `${x.jump_only ? "🚪 " : ""}${x.name} (${x.host})`)));
  // A 경유 서버 is a group itself, so it needs neither the "go through another one" choice nor a flag.
  const isJump = existing ? existing.jump_only : !!preset.jumpOnly;
  // Only editing offers the choice (to move a server to another group); a new server is put in the
  // group it is added in, or stands alone.
  const fixedVia = !existing && !isJump ? preset.via ?? null : null;
  const viaName = fixedVia ? ov.servers.find((x) => x.id === fixedVia)?.name ?? "" : "";

  // Passwords ESS keeps for administrator work. The stored values never come back to the screen.
  const keptSudo = !!existing && ov.sudo_servers.includes(existing.id);
  const keptRoot = !!existing && !!ov.root_servers?.includes(existing.id);
  // A saved one shows as dots: untouched it stays, erased it is forgotten, typed over it is replaced. The first change of
  // any kind empties the box, so that dots never end up as part of a password.
  const secretBox = (id: string, kept: boolean) => {
    const input = h("input", { type: "password", autocomplete: "off", id, value: kept ? "••••••••" : "" }) as HTMLInputElement;
    let changed = false;
    input.addEventListener("focus", () => { if (!changed) input.select(); });
    input.addEventListener("beforeinput", () => { if (!changed) input.value = ""; changed = true; });
    /** `undefined`: nothing to do; `null`: forget the saved one. */
    return { input, value: (): string | null | undefined => (!changed ? undefined : input.value || (kept ? null : undefined)) };
  };
  const sudoPw = secretBox("srv-sudo-pw", keptSudo);
  const rootPw = secretBox("srv-root-pw", keptRoot);
  const passwords = existing?.ask_login ? null : h("div", {},
    field(t("사용자 비밀번호"), sudoPw.input),
    field(t("root 비밀번호"), rootPw.input));
  // A password that a rotation made exists nowhere else: ask before a saved one of that kind is erased.
  const mayLosePasswords = async () => {
    const erased = [keptSudo && sudoPw.value() === null ? existing!.user : null, keptRoot && rootPw.value() === null ? "root" : null].filter(Boolean);
    if (!erased.length) return true;
    const list = await api.vaultAcctList(existing!.id);
    return !list.some((a) => erased.includes(a.user) && a.changed_at) || confirm(t("계정 관리에서 회전으로 만든 비밀번호입니다. 지우면 ESS 에서 다시 볼 수 없습니다. 계속할까요?"));
  };
  // A new password is kept only when the server is shown to have it; otherwise the saved one stays as it was.
  const keepPasswords = async (id: string) => {
    const sudo = sudoPw.value(), root = rootPw.value();
    try {
      if (sudo === null) await api.setSudo(id, null);
      if (root === null) await api.setRoot(id, null);
      if (!sudo && !root) return true;
      // testing needs a connection: a server never connected to gets its fingerprint confirmed first
      await reload();
      const server = ov.servers.find((x) => x.id === id);
      for (const s of server ? [...routeOf(server), server] : []) {
        if (!s.host_key_fingerprint && !(await confirmHostKey(s))) {
          toast(t("비밀번호를 바꾸지 않았습니다 — {0}", t("서버 지문을 확인하지 않았습니다")), "err");
          return false;
        }
      }
      toast(t("서버에서 비밀번호를 확인하는 중…"));
      const r = await api.savePasswords(id, sudo || null, root || null);
      const why = [r.user ? t("사용자 비밀번호: {0}", r.user) : "", r.root ? t("root 비밀번호: {0}", r.root) : ""].filter(Boolean);
      if (!why.length) return true;
      toast(t("비밀번호를 바꾸지 않았습니다 — {0}", why.join(" / ")), "err");
    } catch (e) { toast(t("비밀번호를 바꾸지 않았습니다 — {0}", errText(e)), "err"); }
    return false;
  };

  // The key belongs to the account, so an existing server only shows its public key: it is replaced in 계정 관리 → 키 관리,
  // which puts the new one on the server first. A key is chosen here only when the server has none that still works.
  const keyField = field(t("접속에 쓸 키 / 비밀번호"), key);
  const current = existing ? activeKeys.find((k) => k.id === existing.key_id) : undefined;
  // one unbroken line: type and key, without the trailing comment
  const fixedKey = !current ? null : current.kind === "password" ? field(t("접속 방식"), h("div", {}, t("비밀번호 로그인")))
    : field(t("공개키"), h("div", { class: "srv-pubkey mono" }, current.public_openssh.trim().split(/\s+/).slice(0, 2).join(" ")));
  if (fixedKey) keyField.style.display = "none";

  const body = h("div", {},
    h("div", { class: "row" }, field(t("이름"), name), field(t("태그"), tags)),
    h("div", { class: "row" }, field(t("호스트"), host), h("div", { class: "narrow" }, field(t("포트"), port))),
    existing?.ask_login ? null : field(t("사용자"), user),
    passwords,
    fixedVia ? h("div", { class: "callout", style: "margin-bottom:10px" }, t("🚪 {0} 안에 추가합니다.", viaName)) : null,
    existing && !isJump ? field(t("경유 서버"), via) : null,
    existing?.ask_login ? null : fixedKey,
    existing?.ask_login ? null : keyField,
    existing?.ask_login ? null : field(t("서버 측 제한 (authorized_keys 옵션)"), opts),
    field(t("메모"), note),
    isJump ? null : field(t("색 표시"), color),
    isJump || existing?.ask_login ? null : h("label", { class: "check", style: "display:flex;gap:8px;align-items:flex-start;margin:8px 0" }, sessLog,
      h("b", { title: t("이 서버에 접속한 터미널의 화면 내용을 암호화해 이 PC 에 남깁니다(로그 메뉴 → 세션 기록에서 봄). 서버가 화면에 보여 준 것은 비밀 값도 그대로 기록됩니다. 입력해도 화면에 안 나오는 비밀번호는 기록되지 않고, vim 같은 전체 화면 프로그램 동안은 기록하지 않습니다.") }, t("세션 기록 저장"))),
    // Folder tracking and the vi fix are automatic (on by default, see 설정), so only a button for
    // checking or undoing them on this one server is shown (not in the right-click menu: rarely needed).
    existing && !existing.ask_login ? h("div", { style: "margin-top:10px" }, h("button", { class: "btn small ghost", type: "button", onclick: () => void autoSetupDialog(existing) }, t("⚙ 자동 설정 관리…"))) : null,
  );
  const collect = (): ServerInput => ({
    name: name.value, host: host.value, port: Number(port.value), user: user.value, key_id: key.value, ask_login: existing?.ask_login ?? false,
    tags: tags.value.split(",").map((t) => t.trim()).filter(Boolean),
    authorized_options: opts.value.trim() || null, note: note.value,
    via: isJump ? (existing?.via ?? null) : existing ? (via.value || null) : fixedVia, jump_only: isJump,
    session_log: !isJump && sessLog.checked,
    color: isJump ? "" : color.value,
  });
  const actions = [
    { label: t("취소"), kind: "ghost" as const },
    { label: existing ? t("저장") : t("추가"), kind: "primary" as const, run: async () => {
      try {
        if (!(await mayLosePasswords())) return false;
        const id = existing ? existing.id : await api.addServer(collect());
        if (existing) await api.updateServer(id, collect());
        const kept = await keepPasswords(id);
        await reload();
        // stay open for another try (a server just added is closed: saving again would add it twice)
        if (!kept && existing) return false;
      } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ];
  if (existing) {
    actions.unshift({ label: t("삭제"), kind: "danger" as never, run: async () => {
      if (!confirm(t("'{0}' 서버를 목록에서 삭제할까요?\n(서버의 authorized_keys 는 변경되지 않습니다)", existing.name) + (existing.session_log ? t("\n이 서버의 세션 기록도 함께 삭제됩니다.") : ""))) return false;
      try { await api.removeServer(existing.id); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
    } });
  }
  await modal(isJump ? (existing ? t("경유 서버 편집") : t("Bastion 서버 추가")) : existing ? t("서버 편집") : t("서버 추가"), body, actions);
}

/** 서버 추가: the wizard, which also makes the server's key. */
export function addServerWizard(preset: { via?: string } = {}) {
  return serverWizard({
    reload: () => reload(),
    confirmHostKey,
    connect: (s) => connect(s),
  }, preset);
}

const importDeps = () => ({ reload: () => reload(), confirmHostKey });

// ---- view -----------------------------------------------------------------------------

export function renderWorkspace(container: HTMLElement, overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  clear(container);
  const search = h("input", { type: "text", placeholder: t("검색 (이름, 주소, 태그)"), value: query, oninput: (e: Event) => { query = (e.target as HTMLInputElement).value; renderList(); } });
  // the member-only workspace has no personal servers: what the organization allows is listed, nothing is added by hand
  const head = h("div", { class: "head" }, search, overview.workspace ? null : h("button", { class: "btn primary add-menu", title: t("서버 추가"), onclick: (e: MouseEvent) => {
    if (listKind === "rdp") { void rdpEdit(undefined, rdpDone); return; }
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    contextMenu(r.left, r.bottom + 4, [
      { label: t("🚪 Bastion 서버 추가"), onClick: () => void serverDialog(undefined, { jumpOnly: true }) },
      { label: t("🖥 서버 추가"), onClick: () => void addServerWizard() },
      { label: t("📥 CSV 로 서버 한꺼번에 추가"), onClick: () => void importServersCsv(importDeps()) },
    ]);
  } }, "＋"));
  container.append(h("div", { class: "work" }, h("div", { class: "slist" }, head, kindEl, tagEl, listEl), termArea));
  // the member-only workspace has no commands of its own
  commands.el.classList.toggle("hidden", !!overview.workspace);
  commands.refresh();
  renderList();
  void loadOrgLogins().then((changed) => { if (changed && container.isConnected) renderList(); });
  void initDragDrop();
  if (!panes.querySelector(".pane")) renderEmptyHint();
  if (activeId) activate(activeId);
}
