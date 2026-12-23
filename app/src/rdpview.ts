// The Remote Desktop screen inside the ESS window. The picture itself is a native Windows control the backend lays
// over `.rv-screen`; this file keeps it in place, hides it while a menu or dialog is on top (a native window always covers
// the page), and follows whether it is connected. A session stays connected while another one is shown.
import { api, errText, type RdpArea, type RdpHost } from "./api";
import { clear, contextMenu, h, toast } from "./util";
import { t } from "./i18n";
import { rdpCertOk } from "./rdp";
import { createWinManage, type WinWhat } from "./winmanage";

export interface RdpViewHooks {
  external: (x: RdpHost) => void;
  edit: (x: RdpHost) => void;
  /** A session opened or closed: the list marks the connected ones. */
  changed: () => void;
}

interface Live { connected: boolean; sent: string }

/** Resolutions that can be chosen instead of following the window (the window itself then grows or shrinks to show them
 *  1:1); remembered per PC on this computer. */
const SIZES = ["3840x2160", "2560x1440", "1920x1080", "1680x1050", "1600x900", "1440x900", "1366x768", "1280x1024", "1280x720"];
const SIZE_KEY = "ess.rdpSize";

function chosenSizes(): Record<string, string> {
  try { return JSON.parse(localStorage.getItem(SIZE_KEY) ?? "{}") || {}; } catch { return {}; }
}
const chosenSize = (id: string): string | null => { const v = chosenSizes()[id]; return SIZES.includes(v) ? v : null; };
function chooseSize(id: string, size: string | null) {
  const all = chosenSizes();
  if (size) all[id] = size; else delete all[id];
  try { localStorage.setItem(SIZE_KEY, JSON.stringify(all)); } catch { /* kept for this run only */ }
}
const sizeText = (size: string | null) => (size ? size.replace("x", " × ") : t("창에 맞춤"));

export function createRdpView(hooks: RdpViewHooks) {
  const title = h("div", { class: "rv-title" });
  const status = h("span", { class: "rv-status muted" });
  const buttons = h("div", { class: "rv-buttons" });
  const screen = h("div", { class: "rv-screen" });
  const pages = h("div", { class: "rv-pages" });
  const manage = createWinManage({ edit: (x) => hooks.edit(x) });
  const el = h("div", { class: "rdp-view hidden" }, h("div", { class: "rv-head" }, title, pages, status, buttons), screen, manage.el);
  /** 원격 화면, or one of the pages read over WinRM. A connected screen stays connected behind the other pages. */
  let page: "screen" | WinWhat = "screen";

  const live = new Map<string, Live>();
  const notes = new Map<string, string>();
  const opening = new Set<string>();
  let current: RdpHost | null = null;
  let timer: number | undefined;
  let ticks = 0;
  let asking = false;
  let generation = 0;
  /** PCs whose chosen resolution does not fit this monitor: they follow the window here. */
  const tooBig = new Set<string>();
  const sizeOf = (id: string): string | null => (tooBig.has(id) ? null : chosenSize(id));

  /** How many screen pixels the screen area is short of a resolution (negative: it has more than enough). */
  function short(size: string): [number, number] {
    const [w, ht] = size.split("x").map(Number);
    const r = screen.getBoundingClientRect();
    const ratio = window.devicePixelRatio || 1;
    return [Math.ceil(w - r.width * ratio), Math.ceil(ht - r.height * ratio)];
  }
  /** Can the window be made big enough for it on this monitor? */
  const fits = (size: string, room: [number, number]) => { const [dw, dh] = short(size); return dw <= room[0] + 1 && dh <= room[1] + 1; };

  /** Grow or shrink the window until the screen area is the PC's chosen resolution. */
  async function fitWindow(id: string) {
    const size = chosenSize(id);
    tooBig.delete(id);
    if (!size) return;
    try {
      if (!fits(size, await api.rdpWindowRoom())) { tooBig.add(id); return; }
      // a second pass: the page may lay itself out differently at the new width
      for (let pass = 0; pass < 2; pass++) {
        const [dw, dh] = short(size);
        if (Math.abs(dw) <= 1 && Math.abs(dh) <= 1) return;
        await api.rdpWindowGrow(dw, dh);
        await new Promise((done) => window.setTimeout(done, 150));
      }
    } catch (e) {
      toast(errText(e), "err");
    }
  }

  /** The whole area, or for a chosen resolution the middle of it: its own size, shrunk (same shape) if it does not fit. */
  function area(id: string): RdpArea {
    const r = screen.getBoundingClientRect();
    const ratio = window.devicePixelRatio || 1;
    const size = sizeOf(id);
    if (!size) return { x: r.left, y: r.top, width: r.width, height: r.height, ratio };
    const [w, ht] = size.split("x").map(Number);
    let k = Math.min(1, (r.width * ratio) / w, (r.height * ratio) / ht);
    if (k > 0.998) k = 1; // a pixel short of it: shown 1:1 rather than blurred by shrinking
    const width = (w * k) / ratio, height = (ht * k) / ratio;
    return { x: r.left + (r.width - width) / 2, y: r.top + (r.height - height) / 2, width, height, ratio, fixedWidth: w, fixedHeight: ht };
  }

  /** Is anything of the page drawn where the remote screen goes? */
  function covered(r: DOMRect): boolean {
    for (const e of document.querySelectorAll(".overlay, .ctxmenu, .toast, .rh-tip")) {
      const b = e.getBoundingClientRect();
      if (b.width > 0 && b.left < r.right && b.right > r.left && b.top < r.bottom && b.bottom > r.top) return true;
    }
    const points = [[r.left + r.width / 2, r.top + r.height / 2], [r.left + 4, r.top + 4], [r.right - 4, r.top + 4], [r.left + 4, r.bottom - 4], [r.right - 4, r.bottom - 4]];
    return points.some(([x, y]) => { const hit = document.elementFromPoint(x, y); return !!hit && !screen.contains(hit); });
  }

  function onScreen(): boolean {
    if (!el.isConnected || el.classList.contains("hidden")) return false;
    const r = screen.getBoundingClientRect();
    return r.width > 100 && r.height > 100 && !covered(r);
  }

  /** Put every open screen where it belongs (or hide it). */
  function place() {
    for (const [id, s] of live) {
      const visible = current?.id === id && onScreen();
      const a = area(id);
      const key = visible ? `${a.x},${a.y},${a.width},${a.height},${a.ratio},${a.fixedWidth ?? 0}` : "hidden";
      if (key === s.sent) continue;
      s.sent = key;
      api.rdpEmbedPlace(id, a, visible).catch(() => { s.sent = ""; });
    }
  }

  async function look() {
    if (asking) return;
    asking = true;
    try {
      for (const [id, s] of [...live]) {
        const r = await api.rdpEmbedState(id);
        if (!live.has(id)) continue;
        if (r.state === "closed") {
          live.delete(id);
          notes.set(id, (s.connected ? t("연결이 끊어졌습니다.") : t("연결하지 못했습니다. 주소·계정·비밀번호를 확인하세요.")) + (r.reason ? t(" (코드 {0})", r.reason) : ""));
          await api.rdpEmbedClose(id);
          render();
          hooks.changed();
        } else {
          if (r.state === "connected" && !s.connected) {
            s.connected = true;
            render();
          }
          s.sent = ""; // put back on top, should anything have moved over it
        }
      }
    } catch (e) {
      toast(errText(e), "err");
    } finally {
      asking = false;
    }
  }

  function run() {
    if (live.size && timer === undefined) {
      timer = window.setInterval(() => {
        place();
        if (++ticks % 7 === 0) void look();
        if (!live.size) { window.clearInterval(timer); timer = undefined; }
      }, 150);
    }
  }

  // a dialog or menu that appears must not be hidden under the remote screen for even a moment
  new MutationObserver(() => { if (live.size) place(); }).observe(document.body, { childList: true });

  async function close(id: string) {
    if (!live.delete(id)) return;
    notes.delete(id);
    render();
    hooks.changed();
    try { await api.rdpEmbedClose(id); } catch (e) { toast(errText(e), "err"); }
  }

  async function connect(x: RdpHost) {
    current = x;
    page = "screen";
    el.classList.remove("hidden");
    if (live.has(x.id) || opening.has(x.id)) {
      render();
      if (live.has(x.id)) await fitWindow(x.id);
      render();
      place();
      return;
    }
    opening.add(x.id);
    notes.delete(x.id);
    render();
    const mine = generation;
    try {
      if (!(await rdpCertOk(x)) || mine !== generation) return;
      await fitWindow(x.id);
      if (mine !== generation) return;
      await api.rdpEmbedOpen(x.id, area(x.id));
      // the vault was locked while the screen was being made
      if (mine !== generation) { await api.rdpEmbedCloseWindow(); return; }
      live.set(x.id, { connected: false, sent: "" });
      run();
      place();
    } catch (e) {
      notes.set(x.id, errText(e));
    } finally {
      opening.delete(x.id);
      render();
      hooks.changed();
    }
  }

  async function sizeMenu(x: RdpHost, at: DOMRect) {
    let room: [number, number];
    try { room = await api.rdpWindowRoom(); } catch (e) { toast(errText(e), "err"); return; }
    const now = sizeOf(x.id);
    contextMenu(at.left, at.bottom + 4, [null, ...SIZES].map((size) => {
      const big = !!size && !fits(size, room);
      return {
        label: `${size === now ? "✓ " : "　"}${sizeText(size)}`,
        hint: big ? t("모니터보다 큼") : undefined,
        disabled: big,
        onClick: async () => {
          chooseSize(x.id, size);
          await fitWindow(x.id);
          const s = live.get(x.id);
          if (s) s.sent = "";
          render();
          place();
        },
      };
    }));
  }

  function render() {
    clear(title);
    clear(buttons);
    clear(screen);
    status.textContent = "";
    clear(pages);
    const x = current;
    screen.classList.toggle("hidden", !!x && page !== "screen");
    manage.show(x, x && page !== "screen" ? page : null);
    if (!x) {
      screen.append(h("div", { class: "rv-empty" }, h("p", {}, t("왼쪽에서 Windows PC 를 고르세요"))));
      return;
    }
    const who = x.user ? (x.domain ? `${x.domain}\\${x.user}` : x.user) : t("계정 없음");
    title.append(h("b", {}, x.name), h("span", { class: "mono muted" }, `${x.host}${x.port === 3389 ? "" : `:${x.port}`} · ${who}`));
    const s = live.get(x.id);
    const busy = opening.has(x.id);
    const tab = (p: "screen" | WinWhat, label: string) => h("button", { class: `rv-page ${page === p ? "on" : ""}`, type: "button", "data-page": p, onclick: () => { page = p; render(); place(); } }, label);
    pages.append(tab("screen", t("원격 화면")), tab("status", t("상태")), tab("accounts", t("계정")));
    status.textContent = s ? (s.connected ? t("연결됨") : t("연결하는 중…")) : busy ? t("연결하는 중…") : "";
    if (page !== "screen") {
      buttons.append(h("button", { class: "btn small ghost", onclick: () => hooks.edit(x) }, t("편집")));
      return;
    }
    buttons.append(
      s ? h("button", { class: "btn small", onclick: () => void close(x.id) }, t("연결 해제"))
        : h("button", { class: "btn small primary", disabled: busy, onclick: () => void connect(x) }, t("연결")),
      h("button", { class: "btn small ghost rv-size", title: t("원격 화면의 해상도"), onclick: (e: Event) => void sizeMenu(x, (e.currentTarget as HTMLElement).getBoundingClientRect()) }, `${t("해상도")}: ${sizeText(sizeOf(x.id))} ▾`),
      h("button", { class: "btn small ghost", title: t("Windows 원격 데스크톱(mstsc) 창을 따로 엽니다"), onclick: () => hooks.external(x) }, t("새 창으로")),
      h("button", { class: "btn small ghost", onclick: () => hooks.edit(x) }, t("편집")));
    screen.append(h("div", { class: "rv-empty" },
      s ? h("p", {}, s.connected ? t("메뉴나 팝업이 떠 있는 동안에는 원격 화면을 잠시 숨깁니다.") : t("연결하는 중…"))
        : h("p", {}, t("‘연결’ 을 누르면 이 자리에 원격 화면이 나옵니다.")),
      !s && notes.has(x.id) ? h("p", { class: "rv-note" }, notes.get(x.id)!) : null));
  }

  return {
    el,
    connect,
    close,
    isLive: (id: string) => live.has(id),
    /** Which PC the screen shows (`null` with `on` shows the "choose one" text). */
    show(x: RdpHost | null, on: boolean) {
      el.classList.toggle("hidden", !on);
      const other = on && current?.id !== x?.id;
      if (on) current = x;
      render();
      place();
      // another connected PC is shown: the window takes that PC's resolution
      if (other && x && live.has(x.id)) void fitWindow(x.id).then(() => { render(); place(); });
    },
    /** An entry was edited: what was read with its old address or account is dropped. */
    changedEntry(id: string) { manage.forget(id); },
    /** Sessions of entries that no longer exist are ended. */
    prune(ids: string[]) {
      for (const id of [...live.keys()]) if (!ids.includes(id)) void close(id);
    },
    /** The vault locked: every screen of this window goes. */
    closeAll() {
      generation++;
      const any = live.size > 0 || opening.size > 0;
      live.clear();
      notes.clear();
      manage.clear();
      page = "screen";
      current = null;
      el.classList.add("hidden");
      if (any) void api.rdpEmbedCloseWindow().catch(() => {});
    },
  };
}
