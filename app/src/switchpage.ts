// The 스위치 (switch) menu: network equipment reached through a serial (COM) port, like PuTTY's "Serial" mode.
//
// The left list holds the devices (name, COM port, speed); a click on "연결" opens the port in a terminal tab.
// For a Cisco device a strip under the terminal explains the command being typed (ciscohelper.ts). The backend
// side is the same terminal stream as an SSH terminal (`terminal-<id>` events, terminal_write/close), so the
// frame below is a smaller copy of the SSH workspace's terminal. Nothing is recorded or installed on the device.
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { WebglAddon } from "@xterm/addon-webgl";
import "@xterm/xterm/css/xterm.css";
import type { UnlistenFn } from "@tauri-apps/api/event";
import { openTerminalLink } from "./workspace";
import { api, errText, events, type Console, type DiagNode, type Overview, type SerialPortEntry } from "./api";
import { createCiscoHelper } from "./ciscohelper";
import { diagram, forgetDiagram, loadDiagram } from "./netdiagram";
import { helperEnabled, onHelperEnabled } from "./helper";
import { lookOf } from "./termlook";
import { APP_THEME_EVENT } from "./theme";
import { b64decode, b64encode, clear, copyText, h, toast } from "./util";
import { t } from "./i18n";

interface Sess {
  id: string;
  device: Console;
  term: Terminal;
  fit: FitAddon;
  pane: HTMLElement;
  tab: HTMLElement;
  unlisten: UnlistenFn | null;
  ro: ResizeObserver;
  closed: boolean;
}

/** Id prefix of a console that was connected from the quick-connect box (not saved). */
const ADHOC = "adhoc:";
const BAUDS = [1200, 2400, 4800, 9600, 14400, 19200, 38400, 57600, 115200, 230400, 460800, 921600];

// The terminal area outlives view switches, so a console stays open while another menu is on screen.
const sessions = new Map<string, Sess>();
let activeId: string | null = null;
let ov: Overview;
let selectedId: string | null = null;
let reload: () => Promise<void> = async () => {};
let renderList: () => void = () => {};

const tabs = h("div", { class: "tabs" });
const panes = h("div", { class: "panes" });
const breakBtn = h("button", { class: "btn small", title: t("Break 신호를 보냅니다. 부팅 직전에 보내면 ROMMON 으로 들어가고(비밀번호 복구), 실행 중에는 보통 아무 일도 없습니다"), onclick: () => void sendBreak() }, t("⏸ Break 보내기"));
const tabbar = h("div", { class: "tabbar" }, tabs, breakBtn);

const typeInto = (text: string) => {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return;
  void api.terminalWrite(s.id, b64encode(text)).catch(() => {});
  s.term.focus();
};
const helper = createCiscoHelper(typeInto);
const termMain = h("div", { class: "term-main" }, panes, helper.el);
const termBody = h("div", { class: "term-body" }, termMain);
const termArea = h("div", { class: "term-area switch-area" }, tabbar, termBody);

const shown = (s: Sess) => s.id === activeId && s.pane.isConnected && s.pane.getClientRects().length > 0;
const refit = (s: Sess) => { if (shown(s)) try { s.fit.fit(); } catch { /* not laid out yet */ } };
const refitAll = () => { for (const s of sessions.values()) refit(s); };
// the default terminal colours follow the screen
window.addEventListener(APP_THEME_EVENT, () => {
  const theme = lookOf(ov?.settings).theme;
  for (const s of sessions.values()) { s.term.options.theme = theme; s.pane.style.background = theme.background ?? ""; }
});

/** The strip is for Cisco devices that are in front. */
const helperWanted = () => { const s = activeId ? sessions.get(activeId) : undefined; return helperEnabled() && !!s && s.device.vendor === "cisco"; };
const applyHelper = () => {
  helper.el.classList.toggle("hidden", !helperWanted());
  helper.refresh();
  requestAnimationFrame(refitAll);
};
onHelperEnabled(applyHelper);
applyHelper();

function hint() {
  panes.querySelector(".empty")?.remove();
  if (sessions.size > 0) return;
  panes.append(h("div", { class: "empty" }, h("div", {},
    h("p", {}, h("b", {}, t("왼쪽에서 포트를 고르고 '연결'")), t("을 누르면 바로 접속합니다. 장비를 미리 등록할 필요는 없습니다.")))));
}

function activate(id: string) {
  activeId = id;
  for (const s of sessions.values()) {
    const on = s.id === id;
    s.pane.classList.toggle("hidden", !on);
    s.tab.classList.toggle("active", on);
  }
  const s = sessions.get(id);
  applyHelper();
  if (s) requestAnimationFrame(() => { refit(s); s.term.focus(); helper.schedule(s.term); });
  breakBtn.toggleAttribute("disabled", !s || s.closed);
  renderList();
}

function destroy(s: Sess) {
  s.closed = true;
  s.ro.disconnect();
  s.unlisten?.();
  s.unlisten = null;
  // xterm still has a redraw queued for the next frame; disposing after it avoids a stray "dimensions" error
  const term = s.term;
  requestAnimationFrame(() => requestAnimationFrame(() => window.setTimeout(() => { try { term.dispose(); } catch { /* already gone */ } }, 250)));
  s.pane.remove();
  s.tab.remove();
  sessions.delete(s.id);
}

async function closeSession(id: string) {
  const s = sessions.get(id);
  if (!s) return;
  await api.terminalClose(id).catch(() => {});
  destroy(s);
  if (activeId === id) {
    activeId = null;
    const next = [...sessions.keys()].pop();
    if (next) activate(next);
    else { helper.schedule(null); breakBtn.setAttribute("disabled", ""); applyHelper(); }
  }
  hint();
  renderList();
}

/** Close every console and wipe the screens (the vault is locking). */
export function disposeSwitchSessions() {
  forgetDiagram();
  for (const s of [...sessions.values()]) destroy(s);
  activeId = null;
  clear(tabs);
  helper.schedule(null);
}

/** Type text into the console in front (no Enter). False when there is none. */
export function pasteToSwitchTerminal(text: string): boolean {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return false;
  s.term.paste(text);
  s.term.focus();
  return true;
}

/** What the console in front shows (the selection, else the last lines), for the Claude Code panel. */
export function switchTerminalText(): { title: string; text: string } | null {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return null;
  const sel = s.term.getSelection();
  if (sel.trim()) return { title: t("콘솔 선택 ({0})", s.device.name), text: sel };
  const buf = s.term.buffer.active;
  const lines: string[] = [];
  for (let i = Math.max(0, buf.length - 150); i < buf.length; i++) lines.push(buf.getLine(i)?.translateToString(true) ?? "");
  while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  return lines.length ? { title: t("콘솔 화면 ({0})", s.device.name), text: lines.join("\n") } : null;
}

export function openSwitchCount(): number {
  return [...sessions.values()].filter((s) => !s.closed).length;
}

async function sendBreak() {
  const s = activeId ? sessions.get(activeId) : undefined;
  if (!s || s.closed) return;
  try { await api.terminalBreak(s.id); toast(t("Break 신호를 보냈습니다")); } catch (e) { toast(errText(e), "err"); }
  s.term.focus();
}

const liveFor = (deviceId: string) => [...sessions.values()].find((s) => s.device.id === deviceId && !s.closed);

async function connect(device: Console) {
  const existing = liveFor(device.id);
  if (existing) return activate(existing.id); // a COM port can be opened only once
  const id = crypto.randomUUID();
  const look = lookOf(ov?.settings);
  const pane = h("div", { class: "pane" });
  panes.querySelector(".empty")?.remove();
  for (const o of sessions.values()) { o.pane.classList.add("hidden"); o.tab.classList.remove("active"); }
  panes.append(pane);
  const term = new Terminal({ cursorBlink: true, fontFamily: look.fontFamily, fontSize: look.fontSize, cursorStyle: look.cursorStyle, scrollback: look.scrollback, theme: look.theme, allowProposedApi: true, convertEol: false, linkHandler: { activate: (ev, uri) => void openTerminalLink(ev, uri), allowNonHttpProtocols: false } });
  pane.style.background = look.theme.background ?? "";
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(pane);
  // the same Ctrl+click and confirmation as a server's terminal: the web view itself cannot open a page
  term.loadAddon(new WebLinksAddon((ev, uri) => void openTerminalLink(ev, uri)));
  try {
    const gl = new WebglAddon();
    gl.onContextLoss(() => gl.dispose());
    term.loadAddon(gl);
  } catch { /* the plain renderer carries on */ }
  fit.fit();

  const tab = h("div", { class: "tab", onclick: () => activate(id) },
    h("span", { class: "tab-label" }, device.name),
    h("button", { class: "x", title: t("닫기"), onclick: (e: Event) => { e.stopPropagation(); void closeSession(id); } }, "✕"));
  tabs.append(tab);
  const s: Sess = { id, device, term, fit, pane, tab, unlisten: null, ro: new ResizeObserver(() => refit(s)), closed: false };
  sessions.set(id, s);
  s.ro.observe(pane);
  pane.addEventListener("pointerdown", () => { if (activeId !== id && sessions.has(id)) activate(id); }, true);

  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown") return true;
    const key = e.key.toLowerCase();
    // Ctrl+C copies only when text is selected (otherwise it is the usual interrupt)
    if (e.ctrlKey && key === "c" && (term.hasSelection() || e.shiftKey)) {
      if (term.hasSelection()) void copyText(term.getSelection(), t("복사했습니다"));
      return false;
    }
    if ((e.ctrlKey && key === "v") || (e.shiftKey && e.key === "Insert")) return false; // the browser's paste event reaches xterm
    return true;
  });
  pane.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    if (term.hasSelection()) { void copyText(term.getSelection(), t("복사했습니다")); term.clearSelection(); }
    else if (!s.closed) {
      navigator.clipboard.readText().then(
        (txt) => { if (txt) term.paste(txt); },
        () => toast(t("클립보드를 읽을 수 없습니다. Ctrl+V 를 사용해 보세요"), "err"));
    }
    term.focus();
  });
  term.onData((d) => { if (!s.closed) void api.terminalWrite(id, b64encode(d)).catch(() => {}); });
  term.onWriteParsed(() => { if (activeId === id && device.vendor === "cisco") helper.schedule(term); });

  // Subscribe BEFORE opening so the first bytes cannot be lost.
  s.unlisten = await events.onTerminal(id, (m) => {
    if (m.kind === "data") term.write(b64decode(m.data));
    else if (m.kind === "exit") term.write(t("\r\n\x1b[90m[프로세스 종료: {0}]\x1b[0m", m.code ?? "?"));
    else {
      s.closed = true;
      term.write(t("\r\n\x1b[90m[연결이 끊어졌습니다 (케이블이 빠졌거나 장치가 꺼졌을 수 있습니다). ✕ 로 탭을 닫으세요]\x1b[0m"));
      tab.style.opacity = "0.6";
      if (activeId === id) breakBtn.setAttribute("disabled", "");
      renderList();
    }
  });
  activate(id);
  try {
    await api.consoleOpenNow(id, { ...device, id: "" });
    // Many consoles say nothing until a key is pressed: an Enter brings the prompt up (and the helper with it).
    toast(t("{0}: 연결했습니다. 아무것도 안 보이면 Enter 를 눌러 보세요", device.name));
  } catch (e) {
    toast(errText(e), "err");
    destroy(s);
    if (activeId === id) { activeId = null; const next = [...sessions.keys()].pop(); if (next) activate(next); }
    hint();
    renderList();
  }
}

// ---------------------------------------------------------------- quick connect

/** A block of the 구성도 as a console to open (its id is the port, so a port is never opened twice). */
const deviceOf = (n: DiagNode): Console => ({ id: ADHOC + n.port, name: n.name || n.port.replace(/^\\\\\.\\/, ""), port: n.port, baud: n.baud || 9600, data_bits: 8, parity: "none", stop_bits: 1, flow: "none", vendor: "cisco", note: n.note });

/** Open a block of the 구성도 (its "연결" button): the 스위치 page must be showing. */
export function connectNode(n: DiagNode) { void connect(deviceOf(n)); }

const LAST = "ess.switch.last";
const lastUsed = (): { port?: string; baud?: number } => { try { return JSON.parse(localStorage.getItem(LAST) ?? "{}"); } catch { return {}; } };

/** Pick a COM port and connect: nothing has to be registered first. */
function quickConnectBox(): HTMLElement {
  const last = lastUsed();
  const port = h("select", { class: "qc-port", "aria-label": t("시리얼 포트 (COM)") }) as HTMLSelectElement;
  const baud = h("select", { class: "qc-baud", "aria-label": t("속도 (baud)") }, ...BAUDS.map((b) => h("option", { value: String(b) }, String(b)))) as HTMLSelectElement;
  baud.value = String(last.baud ?? 9600);
  const info = h("div", { class: "muted small" });
  const scan = async () => {
    const keep = port.value || last.port || "";
    clear(port);
    let list: SerialPortEntry[] = [];
    try { list = await api.serialPorts(); } catch (e) { info.textContent = errText(e); return; }
    for (const p of list) port.append(h("option", { value: p.name }, p.description ? `${p.name} · ${p.description}` : p.name));
    if (keep && list.some((p) => p.name === keep)) port.value = keep;
    info.textContent = list.length ? "" : t("연결된 시리얼 포트가 없습니다. USB-시리얼 케이블을 꽂았는지 확인하세요.");
  };
  void scan();
  const go = h("button", { class: "btn primary qc-go", type: "button", onclick: () => {
    const p = port.value;
    if (!p) { toast(t("포트(COM)를 고르세요"), "err"); return; }
    const b = Number(baud.value);
    try { localStorage.setItem(LAST, JSON.stringify({ port: p, baud: b })); } catch { /* not remembered */ }
    void connect({ id: ADHOC + p, name: p.replace(/^\\\\\.\\/, ""), port: p, baud: b, data_bits: 8, parity: "none", stop_bits: 1, flow: "none", vendor: "cisco", note: "" });
  } }, t("연결"));
  return h("div", { class: "qc" },
    h("div", { class: "qc-row" }, port, h("button", { class: "btn small ghost", type: "button", title: t("포트 목록을 다시 찾습니다"), onclick: () => void scan() }, "↻")),
    h("div", { class: "qc-row" }, baud, go), info);
}

// ---------------------------------------------------------------- view

export function renderSwitch(container: HTMLElement, overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  void reload; // kept for symmetry with the other pages: the list lives in the overview that this page updates itself
  clear(container);
  const listEl = h("div", { class: "list" });
  const head = h("div", { class: "head" }, h("b", { class: "slist-title" }, t("🔀 스위치 연결")));
  const quick = quickConnectBox();
  renderList = () => {
    if (!listEl.isConnected) return;
    clear(listEl);
    // blocks of the 구성도 that have a COM port: one click connects
    const devices = diagram().nodes.filter((n) => n.port).sort((a, b) => (a.name || a.port).localeCompare(b.name || b.port));
    if (devices.length === 0) return;
    listEl.append(h("div", { class: "muted small", style: "padding:6px 4px 2px" }, t("구성도의 장비")));
    for (const n of devices) {
      const dev = deviceOf(n);
      const live = liveFor(dev.id);
      listEl.append(h("div", { class: `server ${selectedId === dev.id ? "sel" : ""}`, title: n.note || t("더블클릭: 연결"),
        onclick: () => { selectedId = dev.id; renderList(); },
        ondblclick: () => void connect(dev) },
        h("span", { class: `dot ${live ? "live" : ""}` }),
        h("div", { class: "meta" },
          h("div", { class: "name" }, dev.name),
          h("div", { class: "addr mono" }, `${n.port} · ${n.baud || 9600}`),
          n.ip ? h("div", { class: "muted small mono" }, n.ip) : null),
        h("div", { class: "actions" },
          h("button", { class: `btn small conn ${live ? "danger" : "primary"}`, title: live ? t("이 연결을 끊습니다") : t("콘솔 포트로 연결합니다"),
            onclick: (e: Event) => { e.stopPropagation(); if (live) void closeSession(live.id); else void connect(dev); } }, live ? t("연결 끊기") : t("연결")))));
    }
  };
  container.append(h("div", { class: "work" }, h("div", { class: "slist" }, head, quick, listEl), termArea));
  renderList();
  void loadDiagram(ov).then(() => renderList()).catch(() => {});
  hint();
  if (activeId) activate(activeId);
  requestAnimationFrame(refitAll);
}
