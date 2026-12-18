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
import { api, errText, events, type Console, type Overview, type SerialPortEntry } from "./api";
import { createCiscoHelper } from "./ciscohelper";
import { helperEnabled, onHelperEnabled } from "./helper";
import { lookOf } from "./termlook";
import { b64decode, b64encode, clear, contextMenu, copyText, field, h, modal, toast } from "./util";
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
    h("p", {}, h("b", {}, t("왼쪽에서 포트를 고르고 '연결'")), t("을 누르면 바로 접속합니다. 장비를 미리 등록할 필요는 없습니다.")),
    h("p", { class: "muted" }, t("PuTTY 의 Serial 접속과 같은 방식입니다 (보통 9600 bps). 자주 쓰는 설정만 ＋ 로 저장해 두면 됩니다.")),
    h("p", { class: "muted" }, t("시스코 장비를 고르면 입력 중인 명령어를 설명해 주는 도우미가 아래에 나타납니다.")))));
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
  requestAnimationFrame(() => requestAnimationFrame(() => { try { term.dispose(); } catch { /* already gone */ } }));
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
  const term = new Terminal({ cursorBlink: true, fontFamily: look.fontFamily, fontSize: look.fontSize, cursorStyle: look.cursorStyle, scrollback: look.scrollback, theme: look.theme, allowProposedApi: true, convertEol: false });
  pane.style.background = look.theme.background ?? "";
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(pane);
  term.loadAddon(new WebLinksAddon());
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
    if (device.id.startsWith(ADHOC)) await api.consoleOpenNow(id, { ...device, id: "" });
    else await api.consoleOpen(id, device.id);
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

// ---------------------------------------------------------------- the device dialog

function parityLabel(p: string) { return p === "odd" ? t("홀수") : p === "even" ? t("짝수") : t("없음"); }

/** Add (`existing` undefined) or change a device. */
async function deviceDialog(existing?: Console) {
  const name = h("input", { type: "text", maxlength: "80", value: existing?.name ?? "", placeholder: t("비워 두면 포트 이름(예: COM3)으로 표시됩니다"), spellcheck: false }) as HTMLInputElement;
  const port = h("input", { type: "text", class: "mono", maxlength: "64", value: existing?.port ?? "", placeholder: "COM3", spellcheck: false, autocomplete: "off", list: "ess-serial-ports" }) as HTMLInputElement;
  const portList = h("datalist", { id: "ess-serial-ports" });
  const found = h("div", { class: "hint" }, t("컴퓨터의 시리얼 포트를 찾는 중…"));
  const pickRow = h("div", { class: "serial-ports" });
  const scan = async () => {
    found.textContent = t("컴퓨터의 시리얼 포트를 찾는 중…");
    clear(pickRow); clear(portList);
    let list: SerialPortEntry[] = [];
    try { list = await api.serialPorts(); } catch (e) { found.textContent = errText(e); return; }
    if (list.length === 0) { found.textContent = t("연결된 시리얼 포트가 없습니다. USB-시리얼 케이블을 꽂았는지, 장치관리자의 '포트(COM & LPT)'에 보이는지 확인하세요. 직접 입력해도 됩니다."); return; }
    found.textContent = t("누르면 입력됩니다 (장치관리자의 '포트(COM & LPT)' 와 같은 목록)");
    for (const p of list) {
      portList.append(h("option", { value: p.name }, p.description));
      pickRow.append(h("button", { class: `btn small${port.value.trim().toUpperCase() === p.name.toUpperCase() ? " primary" : ""}`, type: "button", title: p.description, onclick: () => { port.value = p.name; if (!name.value.trim()) name.value = p.description || p.name; void scan(); } },
        p.description ? `${p.name} · ${p.description}` : p.name));
    }
  };
  void scan();
  const rescan = h("button", { class: "btn small ghost", type: "button", onclick: () => void scan() }, t("↻ 다시 찾기"));
  const baud = h("select", {}, ...BAUDS.map((b) => h("option", { value: String(b) }, String(b)))) as HTMLSelectElement;
  baud.value = String(existing?.baud ?? 9600);
  const bits = h("select", {}, ...[8, 7, 6, 5].map((b) => h("option", { value: String(b) }, String(b)))) as HTMLSelectElement;
  bits.value = String(existing?.data_bits ?? 8);
  const parity = h("select", {}, ...(["none", "odd", "even"] as const).map((p) => h("option", { value: p }, parityLabel(p)))) as HTMLSelectElement;
  parity.value = existing?.parity ?? "none";
  const stop = h("select", {}, h("option", { value: "1" }, "1"), h("option", { value: "2" }, "2")) as HTMLSelectElement;
  stop.value = String(existing?.stop_bits ?? 1);
  const flow = h("select", {}, h("option", { value: "none" }, t("없음")), h("option", { value: "hardware" }, t("하드웨어 (RTS/CTS)")), h("option", { value: "software" }, t("소프트웨어 (XON/XOFF)"))) as HTMLSelectElement;
  flow.value = existing?.flow ?? "none";
  const vendor = h("select", {}, h("option", { value: "cisco" }, t("Cisco IOS (스위치·라우터) — 명령어 도우미")), h("option", { value: "" }, t("그 외 (도우미 없음)"))) as HTMLSelectElement;
  vendor.value = existing?.vendor ?? "cisco";
  const note = h("input", { type: "text", maxlength: "500", value: existing?.note ?? "", placeholder: t("예) 콘솔 케이블은 파란색, 3층 IDF"), spellcheck: false }) as HTMLInputElement;
  const row = (...els: HTMLElement[]) => h("div", { class: "field-row" }, ...els);
  const body = h("div", {},
    field(t("이름 (선택)"), name),
    field(t("시리얼 포트 (COM)"), port, undefined), portList,
    h("div", { class: "serial-pick" }, pickRow, found, rescan),
    row(field(t("속도 (baud)"), baud, t("Cisco 콘솔의 기본값은 9600 입니다")), field(t("장비 종류"), vendor)),
    h("details", { class: "serial-adv" }, h("summary", {}, t("고급: 데이터 비트·패리티·정지 비트·흐름 제어 (보통 그대로 둡니다. 기본값 8-N-1)")),
      row(field(t("데이터 비트"), bits), field(t("패리티"), parity)),
      row(field(t("정지 비트"), stop), field(t("흐름 제어"), flow))),
    field(t("메모"), note));
  await modal(existing ? t("스위치 편집") : t("스위치 추가"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("저장"), kind: "primary", run: async () => {
      const n = name.value.trim(), p = port.value.trim();
      if (!p) { toast(t("포트(COM)를 입력하세요"), "err"); return false; }
      const dev: Console = {
        id: existing?.id ?? "", name: n || p.replace(/^\\\\\.\\/, ""), port: p, baud: Number(baud.value), data_bits: Number(bits.value),
        parity: parity.value as Console["parity"], stop_bits: Number(stop.value), flow: flow.value as Console["flow"],
        vendor: vendor.value as Console["vendor"], note: note.value.trim(),
      };
      try { ov.consoles = await api.consoleSave(dev); } catch (e) { toast(errText(e), "err"); return false; }
      renderList();
    } },
  ], { wide: true });
}

async function removeDevice(d: Console) {
  const live = liveFor(d.id);
  const i = await modal(t("스위치 삭제"), h("p", {}, t("“{0}” 을(를) 목록에서 지웁니다.", d.name), live ? t(" 열려 있는 연결도 닫힙니다.") : ""),
    [{ label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" }]);
  if (i !== 1) return;
  if (live) await closeSession(live.id);
  try { ov.consoles = await api.consoleDelete(d.id); } catch (e) { toast(errText(e), "err"); }
  if (selectedId === d.id) selectedId = null;
  renderList();
}

// ---------------------------------------------------------------- quick connect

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
  const head = h("div", { class: "head" },
    h("b", { class: "slist-title" }, t("🔀 스위치")),
    h("button", { class: "btn add-menu", title: t("자주 쓰는 연결 설정을 저장해 둡니다"), onclick: () => void deviceDialog() }, "＋"));
  const quick = quickConnectBox();
  renderList = () => {
    if (!listEl.isConnected) return;
    clear(listEl);
    const devices = [...(ov.consoles ?? [])].sort((a, b) => a.name.localeCompare(b.name));
    if (devices.length === 0) return;
    listEl.append(h("div", { class: "muted small", style: "padding:6px 4px 2px" }, t("저장해 둔 연결")));
    for (const d of devices) {
      const live = liveFor(d.id);
      const menu = (x: number, y: number) => contextMenu(x, y, [
        { label: live ? t("연결 탭으로 가기") : t("연결"), onClick: () => void connect(d) },
        ...(live ? [{ label: t("연결 끊기"), onClick: () => void closeSession(live.id) }] : []),
        { label: t("편집"), onClick: () => void deviceDialog(d) },
        { label: t("🗑 삭제"), danger: true, onClick: () => void removeDevice(d) },
      ]);
      listEl.append(h("div", { class: `server ${selectedId === d.id ? "sel" : ""}`, title: d.note || t("더블클릭: 연결 · 우클릭: 메뉴"),
        onclick: () => { selectedId = d.id; renderList(); },
        ondblclick: () => void connect(d),
        oncontextmenu: (e: MouseEvent) => { e.preventDefault(); selectedId = d.id; renderList(); menu(e.clientX, e.clientY); } },
        h("span", { class: `dot ${live ? "live" : ""}` }),
        h("div", { class: "meta" },
          h("div", { class: "name" }, d.name),
          h("div", { class: "addr mono" }, `${d.port} · ${d.baud}`),
          d.note ? h("div", { class: "muted small" }, d.note) : null),
        h("div", { class: "actions" },
          h("button", { class: "btn small ghost edit", title: t("편집"), onclick: (e: Event) => { e.stopPropagation(); void deviceDialog(d); } }, "✎"),
          h("button", { class: `btn small conn ${live ? "danger" : "primary"}`, title: live ? t("이 연결을 끊습니다") : t("콘솔 포트로 연결합니다"),
            onclick: (e: Event) => { e.stopPropagation(); if (live) void closeSession(live.id); else void connect(d); } }, live ? t("연결 끊기") : t("연결")))));
    }
  };
  container.append(h("div", { class: "work" }, h("div", { class: "slist" }, head, quick, listEl), termArea));
  renderList();
  hint();
  if (activeId) activate(activeId);
  requestAnimationFrame(refitAll);
}
