import "./style.css";
import { api, events, type Overview } from "./api";
import { aiIsOpen, mountAi, resetAi, toggleAi } from "./aichat";
import { renderJumpHosts } from "./jumppage";
import { renderKeys } from "./keys";
import { chooseFirewallServer, renderFirewall } from "./firewallpage";
import { renderSecurity } from "./securitypage";
import { renderLogs } from "./logpage";
import { renderStatus } from "./statuspage";
import { showLock } from "./lock";
import { renderSettings } from "./settings";
import { chooseToolsServer, renderTools } from "./toolspage";
import { checkSilently, getAvailableUpdate, onUpdateChange, updateDialog } from "./updates";
import { clear, h, modal, toast } from "./util";
import { bindWorkspace, connectById, disposeAllSessions, openSessionCount, renderWorkspace } from "./workspace";

import { t } from "./i18n";
type View = "servers" | "jump" | "logs" | "status" | "security" | "firewall" | "keys" | "tools" | "settings";

const root = document.getElementById("app")!;
let view: View = "servers";
let overview: Overview | null = null;
let appVersion = "?";

async function load(): Promise<Overview> {
  overview = await api.overview();
  return overview;
}

async function reload() {
  try {
    await load();
  } catch {
    return void (await lockedScreen());
  }
  paintContent();
  paintNav();
}

let content: HTMLElement;
let nav: HTMLElement;

window.addEventListener("ess-ai-toggle", () => document.querySelector(".nav .nav-ai")?.classList.toggle("on", aiIsOpen()));


// ---- menu order: press and hold an item, then drag it to a new place (saved on this PC) ----
const NAV_DEFAULT = ["servers", "jump", "logs", "status", "security", "firewall", "keys", "tools", "settings"];
let navDragged = false;

function navOrder(): string[] {
  try {
    const saved = JSON.parse(localStorage.getItem("ess.navOrder") ?? "[]") as unknown;
    if (Array.isArray(saved)) {
      const known = saved.filter((x): x is string => typeof x === "string" && NAV_DEFAULT.includes(x));
      // a menu added by a newer version shows up at its default place
      const merged = [...new Set(known)];
      for (const id of NAV_DEFAULT) if (!merged.includes(id)) merged.splice(Math.min(NAV_DEFAULT.indexOf(id), merged.length), 0, id);
      return merged;
    }
  } catch { /* ignore */ }
  return [...NAV_DEFAULT];
}

function attachNavDrag(el: HTMLElement, id: string) {
  el.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const startX = ev.clientX, startY = ev.clientY;
    let dragging = false;
    let timer: number | undefined = window.setTimeout(() => {
      dragging = true;
      navDragged = true;
      el.classList.add("nav-lift");
      nav.classList.add("nav-sorting");
      try { el.setPointerCapture(ev.pointerId); } catch { /* ignore */ }
    }, 380);
    const siblings = () => [...nav.querySelectorAll<HTMLElement>("button.item")];
    const slotAt = (y: number) => {
      const list = siblings().filter((x) => x !== el);
      let before: HTMLElement | null = null;
      for (const x of list) { const r = x.getBoundingClientRect(); if (y < r.top + r.height / 2) { before = x; break; } }
      return before;
    };
    const mark = (before: HTMLElement | null) => {
      for (const x of siblings()) x.classList.remove("nav-drop-before", "nav-drop-after");
      const list = siblings().filter((x) => x !== el);
      if (before) before.classList.add("nav-drop-before"); else list[list.length - 1]?.classList.add("nav-drop-after");
    };
    const move = (e: PointerEvent) => {
      if (!dragging) {
        if (Math.hypot(e.clientX - startX, e.clientY - startY) > 6) done(false); // a normal click / scroll, not a drag
        return;
      }
      el.style.transform = `translateY(${e.clientY - startY}px)`;
      mark(slotAt(e.clientY));
    };
    const done = (drop: boolean, e?: PointerEvent) => {
      window.clearTimeout(timer); timer = undefined;
      el.removeEventListener("pointermove", move); el.removeEventListener("pointerup", up); el.removeEventListener("pointercancel", cancel);
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      if (dragging) {
        const before = drop && e ? slotAt(e.clientY) : undefined;
        el.classList.remove("nav-lift"); el.style.transform = "";
        nav.classList.remove("nav-sorting");
        for (const x of siblings()) x.classList.remove("nav-drop-before", "nav-drop-after");
        if (before !== undefined) {
          const ids = siblings().map((x) => x.dataset.view!).filter((x) => x !== id);
          const at = before ? ids.indexOf(before.dataset.view!) : ids.length;
          ids.splice(at, 0, id);
          try { localStorage.setItem("ess.navOrder", JSON.stringify(ids)); } catch { /* ignore */ }
          paintNav();
        }
        // the click that follows the release must not open the page
        window.setTimeout(() => { navDragged = false; }, 0);
      }
    };
    const up = (e: PointerEvent) => done(true, e);
    const cancel = () => done(false);
    el.addEventListener("pointermove", move); el.addEventListener("pointerup", up); el.addEventListener("pointercancel", cancel);
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  });
}

function paintNav() {
  if (!overview) return;
  const due = overview.keys.filter((k) => k.due_for_rotation).length;
  clear(nav);
  nav.append(h("div", { class: "logo" }, "Easy", h("b", {}, "Secure"), "SSH"));
  const item = (v: View, label: string, badge = 0) =>
    h("button", { class: `item ${view === v ? "active" : ""}`, "data-view": v, onclick: () => { if (navDragged) return; view = v; paintContent(); paintNav(); } }, h("span", {}, label), badge ? h("span", { class: "badge", title: t("회전 권장 키 {0}개", badge) }, String(badge)) : null);
  const items: Record<string, HTMLElement> = {
    servers: item("servers", t("🖥  서버")), jump: item("jump", t("🚪 경유 서버")), logs: item("logs", t("📜 로그")), status: item("status", t("📊 서버 상태")),
    security: item("security", t("🔍 보안 리포트")), firewall: item("firewall", t("🛡 방화벽")), keys: item("keys", t("🔑 키"), due), tools: item("tools", t("🧰 도구")), settings: item("settings", t("⚙  설정")),
  };
  const order = navOrder();
  for (const id of order) { const el = items[id]; if (el) { attachNavDrag(el, id); nav.append(el); } }
  nav.append(h("div", { class: "spacer" }));
  const upd = getAvailableUpdate();
  if (upd) {
    nav.append(h("button", { class: "btn primary", style: "margin-bottom:8px", title: t("새 버전이 있습니다"), onclick: () => void updateDialog(upd) }, t("⬆ 새 버전 v{0}", upd.version)));
  }
  // Claude Code sits right above 프로그램 종료 so it opens the same way from every page
  nav.append(h("button", { class: `btn ai-toggle nav-ai ${aiIsOpen() ? "on" : ""}`, title: t("Claude Code 창 열기·닫기 (내 PC의 Claude Code 로 질문). 지금 보고 있는 화면을 함께 보냅니다"), onclick: () => toggleAi() }, "Claude Code"));
  nav.append(h("button", { class: "btn quit", title: t("볼트를 잠그고 연결을 모두 끊은 뒤 프로그램을 완전히 종료합니다"), onclick: () => void quitApp() }, t("⏻ 프로그램 종료")));
}

function paintContent() {
  if (!overview) return;
  bindWorkspace(overview, reload);
  if (view === "servers") renderWorkspace(content, overview, reload);
  else if (view === "jump") renderJumpHosts(content, overview, (id) => { view = "servers"; paintContent(); paintNav(); connectById(id); });
  else if (view === "logs") renderLogs(content, overview);
  else if (view === "status") renderStatus(content, overview);
  else if (view === "security") renderSecurity(content, overview, (page, id) => {
    if (page === "firewall") chooseFirewallServer(id); else chooseToolsServer(id);
    view = page; paintContent(); paintNav();
  });
  else if (view === "firewall") renderFirewall(content, overview);
  else if (view === "keys") renderKeys(content, overview, reload);
  else if (view === "tools") renderTools(content, overview);
  else renderSettings(content, overview, appVersion, reload);
}

async function showApp() {
  clear(root);
  nav = h("div", { class: "nav" });
  content = h("div", { class: "main" });
  const shell = h("div", { class: "shell" }, nav, content);
  root.append(shell);
  mountAi(shell, () => overview, () => { if (overview) paintNav(); });
  try {
    await load();
  } catch (e) {
    return void toast(String(e), "err");
  }
  paintNav();
  paintContent();
  if (overview?.settings.check_updates) void checkSilently();
}

async function lockedScreen(notice?: string) {
  disposeAllSessions();
  resetAi();
  overview = null;
  const st = await api.status();
  showLock(root, st.exists, () => void showApp(), notice);
}

/** Fully close the program: wipes keys from memory and drops every connection. */
async function quitApp() {
  const open = openSessionCount();
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, t("프로그램을 완전히 종료합니다.")),
    open > 0 ? h("div", { class: "callout warn" }, t("열려 있는 서버 연결 {0}개가 끊깁니다. 진행 중인 업로드도 취소됩니다.", open)) : null,
    h("div", { class: "muted" }, t("볼트는 잠기며, 다음에 실행할 때 마스터 비밀번호가 필요합니다.")));
  const choice = await modal(t("프로그램 종료"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("종료"), kind: "danger" },
  ]);
  if (choice !== 1) return;
  try {
    await api.quitApp(); // the process exits; an error only comes back when quitting is refused
  } catch (e) {
    toast(String(e), "err");
  }
}

async function boot() {
  onUpdateChange(() => { if (overview) paintNav(); });
  appVersion = await api.appVersion().catch(() => "?");
  await events.onLocked(() => void lockedScreen(t("일정 시간 사용이 없어 자동으로 잠겼습니다.")));
  const st = await api.status();
  if (st.unlocked) await showApp();
  else showLock(root, st.exists, () => void showApp());
}

// Keep the idle timer honest: any user input counts as activity on the Rust side.
let lastPing = 0;
for (const ev of ["mousedown", "keydown"] as const) {
  window.addEventListener(ev, () => {
    const now = Date.now();
    if (overview && now - lastPing > 5000) {
      lastPing = now;
      void api.touch().catch(() => {});
    }
  }, true);
}

void boot();
