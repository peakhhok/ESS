import { bgActive, bgSummary } from "./bgtasks";
import { forgetAdmin } from "./admin";
import "./style.css";
import "./themes.css";
import { applyAppTheme } from "./theme";
import { api, errText, events, setPageProvider, winLabel, type Overview, type ServerError } from "./api";
import { aiIsOpen, mountAi, resetAi, setAiView, toggleAi } from "./aichat";
import { chooseFirewallServer, renderFirewall } from "./firewallpage";
import { renderDisks, renderGroups, resetDisks } from "./groupdisk";
import { forgetAcctAll, renderAcctAll } from "./acctall";
import { chooseSudoServer, chosenSudoServer, renderSudo } from "./sudopage";
import { chooseSecurityServer, forgetSecurityPick, renderSecurity } from "./securitypage";
import { renderFleet } from "./fleetpage";
import { presetRotateDue, renderBatch } from "./batchpage";
import { renderDashboard } from "./dashboard";
import { chooseOpsServer, pickedOpsServer, type OpsPage, renderAccounts, renderCerts, renderContainers, renderSchedules, renderServices, renderUpdates, renderVulns } from "./opspages";
import { renderLogs } from "./logpage";
import { renderEssLog } from "./esslogpage";
import { chooseStatusServer, renderStatus } from "./statuspage";
import { osKind, osPage, setOsKind, chooseWinServer } from "./winpage";
import { justCreated, rememberCheckUpdates, showLock } from "./lock";
import { renderSettings } from "./settings";
import { orgIsHost, refreshOrgHost, renderOrg, setOrgTab } from "./orgpage";
import { edition, loadEdition } from "./edition";
import { chooseToolsServer, focusTool, renderTools } from "./toolspage";
import { checkManually, checkSilently, clearAvailableUpdate, getAvailableUpdate, onUpdateChange, updateDialog } from "./updates";
import { isAirgap, needsInternet, setAirgap } from "./airgap";
import { clear, h, modal, toast } from "./util";
import { bindWorkspace, disposeAllSessions, openServerNow, renderWorkspace } from "./workspace";
import { connectNode, disposeSwitchSessions, renderSwitch } from "./switchpage";
import { renderNetmap } from "./netmappage";
import { renderNetlab } from "./netlabpage";
import { renderSandbox, sandboxMenuOn } from "./sandboxpage";

import { t } from "./i18n";
import { startIcons } from "./iconize";
type View = "dashboard" | "servers" | "switch" | "netmap" | "netlab" | "sandbox" | "logs" | "customlogs" | "status" | "security" | "saved" | "fleet" | "services" | "containers" | "updates" | "batch" | "certs" | "vulns" | "schedules" | "accounts" | "groups" | "acctall" | "disks" | "firewall" | "sudo" | "tools" | "esslog" | "org" | "orgdash" | "orgservers" | "orggrants" | "orgaudit" | "orgsessions" | "orgsettings" | "settings";

// The browser's own right-click menu (back, reload, save as, print, developer tools) means nothing in this app.
// Menus the app draws itself call preventDefault first; what is left is plain space. Text fields and a selected
// piece of text keep the native menu so copy and paste still work.
document.addEventListener("contextmenu", (e) => {
  if (e.defaultPrevented) return;
  const el = e.target instanceof Element ? e.target : null;
  if (el?.closest("input, textarea, select, [contenteditable=''], [contenteditable='true']")) return;
  if (!(window.getSelection()?.isCollapsed ?? true)) return;
  e.preventDefault();
});

const root = document.getElementById("app")!;
let view: View = "dashboard";
let overview: Overview | null = null;
let appVersion = "?";

/** Organization-member mode: this PC is a member's, and what is open is the empty temporary workspace (the personal vault stays shut). */
let workspace = false;
/** In that mode: is the member signed in to the organization? Until then only the login is shown, no menu. */
let memberSignedIn = false;
/** Pages that belong to the personal vault and have no place in the workspace. */
const WORKSPACE_HIDDEN: View[] = ["switch", "netmap", "netlab", "sandbox", "dashboard", "customlogs", "esslog", "saved", "fleet", "sudo", "acctall", "vulns", "batch"];
function applyShellMode() {
  const shell = root.querySelector<HTMLElement>(".shell");
  shell?.classList.toggle("ws-login", workspace && !memberSignedIn);
}

async function load(): Promise<Overview> {
  overview = await api.overview();
  workspace = overview.workspace === true;
  setAirgap(overview.settings.airgap === true);
  window.setTimeout(() => void refreshErrBadge(), 0);
  return overview;
}

/** The organization menu belongs to the two organization products (host and member); the personal product has none. */
async function decideOrg() {
  const on = edition !== "personal";
  if (on) await refreshOrgHost();
  orgOn = on;
}
// the organization was dissolved or this PC forgot its host: the menu follows
window.addEventListener("ess-org-feature", () => { void decideOrg().then(() => { if (orgOn && !orgPollTimer) orgPollTimer = window.setInterval(() => void pollOrgLogin(), 60_000); if (!orgOn && isOrgView(view)) view = "dashboard"; else if (orgOn && !orgIsHost && isOrgView(view) && view !== "org") view = "org"; paintNav(); paintContent(); }); });

// the member page tells whether somebody is signed in: without a login the workspace shows only the login screen
window.addEventListener("ess-member-state", (e) => {
  const on = (e as CustomEvent<boolean>).detail === true;
  if (!workspace || on === memberSignedIn) return;
  const was = memberSignedIn;
  memberSignedIn = on;
  applyShellMode();
  if (on && !was) { view = "servers"; paintNav(); paintContent(); } else paintNav();
});

let orgPollTimer = 0;
/** On a member PC: keep the listed organization servers in step with what the host allows. A login the host
 * ended (the member was removed, disabled, or the session ran out) takes its servers out of the list at once. */
async function pollOrgLogin() {
  if (!orgOn || edition !== "member") return;
  try {
    const st = await api.org<{ signed_in: boolean; stage: string | null }>("m_status");
    if (workspace && memberSignedIn !== (st.signed_in && st.stage === "ready")) { memberSignedIn = st.signed_in && st.stage === "ready"; applyShellMode(); if (!memberSignedIn) { view = "org"; paintNav(); paintContent(); } }
    if (!st.signed_in) return;
    const r = await api.org<{ changed: boolean }>("m_servers");
    if (r.changed) { await load(); if (view === "servers") paintContent(); }
  } catch (e) {
    if (!String(e).includes("로그인이 끝났습니다")) return; // the host cannot be reached right now: keep what is listed
    await load().catch(() => {});
    if (workspace) {
      memberSignedIn = false; applyShellMode();
      toast(t("조직 로그인이 끝났습니다. 구성원에서 제외되었거나 접속이 끊겼을 수 있습니다. 다시 로그인하세요."), "err");
      view = "org"; paintNav(); paintContent();
      return;
    }
    toast(t("조직 로그인이 끝났습니다. 구성원에서 제외되었거나 접속이 끊겼을 수 있습니다. 조직 화면에서 다시 로그인하세요."), "err");
    if (view === "servers" || isOrgView(view)) paintContent();
  }
}

applyAppTheme();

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
// Top level: 서버 (a group holding the pages that only make sense with servers), 보안 리포트, 도구, 설정.
const NAV_DEFAULT = ["dashboard", "servers", "network", "sandbox", "security", "ops", "tools", "esslog", "settings"];
/** The beta build (with the organization feature) adds 조직 after 도구. */
let orgOn = false;
/** The pages of the organization (host PC), each a page of the left menu. */
const ORG_TABS = { orgdash: "dashboard", org: "members", orgservers: "servers", orggrants: "grants", orgsessions: "sessions", orgaudit: "audit", orgsettings: "settings" } as const;
const isOrgView = (v: View): v is keyof typeof ORG_TABS => v in ORG_TABS;
window.addEventListener("ess-org-tab", (e) => {
  const tab = (e as CustomEvent<string>).detail;
  const v = (Object.keys(ORG_TABS) as (keyof typeof ORG_TABS)[]).find((k) => ORG_TABS[k] === tab);
  // the organization's overview is part of the dashboard on the administrator's product
  if (v) { view = v === "orgdash" ? "dashboard" : v; paintContent(); paintNav(); }
});
window.addEventListener("ess-org-mode", () => paintNav());
// the 샌드박스 menu was switched on or off in the settings
window.addEventListener("ess-menu-changed", () => { if (!sandboxMenuOn() && (view === "sandbox" || view === "netlab")) view = "servers"; paintNav(); });
// go to another page of the app (the organization's backup reminder points at the settings)
window.addEventListener("ess-goto", (e) => {
  const v = (e as CustomEvent<string>).detail as View;
  if (v === "settings") { view = v; paintContent(); paintNav(); }
});
// the servers an organization login may reach were (re)listed: the server list picks them up
window.addEventListener("ess-org-listed", () => { void load().then(() => { if (view === "servers") paintContent(); }).catch(() => {}); });
const navDefault = () => (orgOn ? ["dashboard", "servers", "network", "sandbox", "security", "ops", "tools", "org", "esslog", "settings"] : NAV_DEFAULT);
/** The pages inside the 서버 group, in this order. */
const SERVER_PAGES: View[] = ["servers", "accounts", "logs", "customlogs", "status", "disks", "firewall"];
/** 계정·권한: one menu entry; three tabs on one server and one over many (통합) (their own menu entries were folded into it). */
const PERM_VIEWS: View[] = ["accounts", "groups", "sudo", "acctall"];
const PERM_TABS: [View, string][] = [["accounts", "👤 계정"], ["groups", "👥 그룹"], ["sudo", "🔑 sudo 규칙"], ["acctall", "📋 통합"]];
const inServerGroup = (v: View) => SERVER_PAGES.includes(v) || PERM_VIEWS.includes(v);
// Every group starts folded each time the app is opened: what was open when it was closed is not remembered.
let serverFolded = true;
function setServerFolded(v: boolean) {
  serverFolded = v;
}
/** The other groups (보안 리포트, 서버 운영, …), by id; folded until the person opens one in this run. */
const GROUP_FOLD: Record<string, boolean> = {};
const groupFolded = (id: string) => GROUP_FOLD[id] ?? true;
function setGroupFolded(id: string, v: boolean) {
  GROUP_FOLD[id] = v;
}

let navDragged = false;

/** The saved order of a menu list: unknown names dropped, a menu added by a newer version at its default place. */
function savedOrder(key: string, defaults: readonly string[]): string[] {
  try {
    const saved = JSON.parse(localStorage.getItem(key) ?? "[]") as unknown;
    if (Array.isArray(saved)) {
      const known = saved.filter((x): x is string => typeof x === "string" && defaults.includes(x));
      const merged = [...new Set(known)];
      for (const id of defaults) if (!merged.includes(id)) merged.splice(Math.min(defaults.indexOf(id), merged.length), 0, id);
      return merged;
    }
  } catch { /* ignore */ }
  return [...defaults];
}
// the member workspace has its own short menu (the organization first), not the order saved for the personal side
const WORKSPACE_NAV = ["org", "servers", "security", "ops", "tools", "settings"];
const navOrder = () => (workspace ? WORKSPACE_NAV : savedOrder("ess.navOrder", navDefault()));
const subOrder = () => (savedOrder("ess.navSubOrder", SERVER_PAGES) as View[]).filter((v) => !(workspace && WORKSPACE_HIDDEN.includes(v)));

/** Which list an item belongs to: the top-level menu, or the pages inside the 서버 group. */
interface NavScope { parent: () => HTMLElement; sel: string; key: string }
const TOP_SCOPE: NavScope = { parent: () => nav.querySelector<HTMLElement>(".nav-scroll") ?? nav, sel: ".nav-unit", key: "ess.navOrder" };
const SUB_SCOPE: NavScope = { parent: () => nav.querySelector<HTMLElement>(".nav-sub") ?? nav, sel: "button.item.sub", key: "ess.navSubOrder" };

function attachNavDrag(el: HTMLElement, id: string, handle: HTMLElement = el, scope: NavScope = TOP_SCOPE) {
  handle.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const startX = ev.clientX, startY = ev.clientY;
    let dragging = false;
    let moved = false; // a press that was held but never moved is a click, not a move
    let timer: number | undefined = window.setTimeout(() => {
      dragging = true;
      navDragged = true;
      el.classList.add("nav-lift");
      nav.classList.add("nav-sorting");
      try { handle.setPointerCapture(ev.pointerId); } catch { /* ignore */ }
    }, 380);
    const siblings = () => [...scope.parent().querySelectorAll<HTMLElement>(`:scope > ${scope.sel}`)];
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
      if (Math.hypot(e.clientX - startX, e.clientY - startY) > 6) moved = true;
      el.style.transform = `translateY(${e.clientY - startY}px)`;
      mark(slotAt(e.clientY));
    };
    const done = (drop: boolean, e?: PointerEvent) => {
      window.clearTimeout(timer); timer = undefined;
      handle.removeEventListener("pointermove", move); handle.removeEventListener("pointerup", up); handle.removeEventListener("pointercancel", cancel);
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      if (dragging) {
        const before = drop && e && moved ? slotAt(e.clientY) : undefined;
        el.classList.remove("nav-lift"); el.style.transform = "";
        nav.classList.remove("nav-sorting");
        for (const x of siblings()) x.classList.remove("nav-drop-before", "nav-drop-after");
        if (before !== undefined) {
          const ids = siblings().map((x) => x.dataset.view!).filter((x) => x !== id);
          const at = before ? ids.indexOf(before.dataset.view!) : ids.length;
          ids.splice(at, 0, id);
          try { localStorage.setItem(scope.key, JSON.stringify(ids)); } catch { /* ignore */ }
          paintNav();
        }
        // the click that follows a real move must not open the page; after a held press that did not move it should
        if (moved) window.setTimeout(() => { navDragged = false; }, 0); else navDragged = false;
      }
    };
    const up = (e: PointerEvent) => done(true, e);
    const cancel = () => done(false);
    handle.addEventListener("pointermove", move); handle.addEventListener("pointerup", up); handle.addEventListener("pointercancel", cancel);
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  });
}

// The red "!" on the ESS 로그 menu: errors written to the log since the log page was last opened (kept on this PC).
let errUnseen = 0;
const ERR_SEEN_KEY = "ess.errSeen";
function errSeenAt(): number {
  try { return Number(localStorage.getItem(ERR_SEEN_KEY) ?? "0") || 0; } catch { return 0; }
}
function markErrSeen() {
  try { localStorage.setItem(ERR_SEEN_KEY, String(Math.floor(Date.now() / 1000))); } catch { /* the mark just stays */ }
  if (errUnseen !== 0 || alerts.size) { errUnseen = 0; alerts.clear(); paintNav(); }
}
let errBusy = false;
async function refreshErrBadge() {
  if (errBusy || !overview) return;
  errBusy = true;
  try {
    if (view === "esslog") { markErrSeen(); return; }
    const n = await api.activityErrorCount(errSeenAt());
    if (n !== errUnseen) { errUnseen = n; paintNav(); }
  } catch { /* locked or offline: no mark */ } finally { errBusy = false; }
}
let errSoon: number | undefined;
window.addEventListener("ess-cmd-failed", () => { window.clearTimeout(errSoon); errSoon = window.setTimeout(() => void refreshErrBadge(), 700); });
window.setInterval(() => void refreshErrBadge(), 30_000);

// A page where a server error happened: its menu icon blinks red until that menu is clicked (or the ESS 로그 is opened).
const alerts = new Map<string, string>(); // page -> the last error there
const logged = new Map<string, number>(); // "page|server|error" -> when it was last seen
/** What the user asked for by hand: every failed try is written. Anything else that keeps failing (a page that
 *  refreshes itself) is written, and blinks, once, until it has been quiet for 90 seconds. */
const BY_HAND = new Set(["open_terminal", "rdp_connect"]);
setPageProvider(() => view);
window.addEventListener("ess-server-error", (e) => {
  const { cmd, server, message, view: at } = (e as CustomEvent<ServerError>).detail;
  // a connection is made from the server list, whichever page the button was on
  const page = BY_HAND.has(cmd) ? "servers" : PERM_VIEWS.includes(at as View) ? "accounts" : at;
  if (page === "esslog") return;
  const key = `${page}|${server}|${message}`;
  const again = Date.now() - (logged.get(key) ?? 0) < 90_000;
  logged.set(key, Date.now());
  if (again && !BY_HAND.has(cmd)) return;
  const name = BY_HAND.has(cmd) ? t("접속") : (nav.querySelector(`button[data-view="${page}"] > span`)?.textContent ?? "").trim();
  if (page) alerts.set(page, message);
  paintAlerts();
  void api.activityServerError(server, `${name ? `${name} — ` : ""}${t("실패")}: ${errText(message).split("\n")[0].slice(0, 300)}`).then(() => refreshErrBadge()).catch(() => { /* locked: nothing is written */ });
});

/** Put the blinking mark on the buttons of `alerts`; a folded group's header carries it for its pages. */
function paintAlerts() {
  nav.querySelectorAll(".nav-alert").forEach((e) => { e.classList.remove("nav-alert"); e.removeAttribute("title"); });
  const heads = [...nav.querySelectorAll<HTMLElement>("button.nav-head[data-members]")];
  for (const [v, message] of alerts) {
    const btn = nav.querySelector(`button.item.sub[data-view="${v}"], button.item.nav-unit[data-view="${v}"]`) ?? heads.find((x) => (x.dataset.members ?? "").split(",").includes(v));
    btn?.classList.add("nav-alert");
    btn?.setAttribute("title", errText(message));
  }
}

/** Thin progress bars under the pages whose long jobs are still running (see bgtasks.ts): drawn in place, no repaint of the menu. */
function paintBg() {
  nav.querySelectorAll(".nav-prog").forEach((e) => e.remove());
  nav.querySelectorAll(".has-prog-t").forEach((e) => e.classList.remove("has-prog-t"));
  const mark = (btn: Element, list: ReturnType<typeof bgActive>) => {
    const sum = bgSummary(list);
    const bar = h("span", { class: `nav-prog${sum.pct === null ? " indet" : ""}`, title: sum.label }, h("i", { style: sum.pct === null ? "" : `width:${sum.pct}%` }));
    btn.append(bar);
    const shown = list.filter((x) => x.show);
    if (shown.length) { btn.classList.add("has-prog-t"); btn.append(h("span", { class: "nav-prog nav-prog-t" }, shown.map((x) => x.label).join(" · "))); }
  };
  const byView = new Map<string, ReturnType<typeof bgActive>>();
  for (const x of bgActive()) byView.set(x.view, [...(byView.get(x.view) ?? []), x]);
  // a folded group has no button for its pages: its header carries the bar instead
  const heads = [...nav.querySelectorAll<HTMLElement>("button.nav-head[data-members]")];
  for (const [v, list] of byView) {
    const own = nav.querySelector(`button.item.sub[data-view="${v}"], button.item.nav-unit[data-view="${v}"]`);
    if (own) { mark(own, list); continue; }
    const head = heads.find((x) => (x.dataset.members ?? "").split(",").includes(v));
    if (head) mark(head, list);
  }
}
window.addEventListener("ess-bg", () => paintBg());

/** Switch between the 계정·권한 tabs; the server picked on one goes along to the next. */
function goPerm(v: View) {
  const pickedNow = (x: View): string | null => (x === "sudo" ? chosenSudoServer() : pickedOpsServer(x as OpsPage));
  const sid = pickedNow(view);
  if (sid) { if (v === "sudo") chooseSudoServer(sid); else chooseOpsServer(v as OpsPage, sid); }
  view = v; paintContent(); paintNav();
}
window.addEventListener("ess-goto-perm", (e) => { const v = (e as CustomEvent<string>).detail as View; if (PERM_VIEWS.includes(v)) goPerm(v); });

function paintNav() {
  if (!overview) return;
  const keepScroll = nav.querySelector<HTMLElement>(".nav-scroll")?.scrollTop ?? 0; // a repaint must not jump the menu back to the top
  const due = overview.keys.filter((k) => k.due_for_rotation).length;
  clear(nav);
  nav.append(h("div", { class: "logo-row" }, h("div", { class: "logo" }, "Easy", h("b", {}, "Secure"), "SSH"), airgapSwitch()));
  const go = (v: View) => { if (navDragged) return; alerts.delete(v); view = v; paintContent(); paintNav(); };
  const item = (v: View, label: string, badge = 0, sub = false) =>
    h("button", { class: `item ${sub ? "sub" : "nav-unit"} ${view === v || (v === "accounts" && PERM_VIEWS.includes(view)) ? "active" : ""}`, "data-view": v, onclick: () => go(v) }, h("span", {}, label), badge ? h("span", { class: "badge", title: t("회전 권장 키 {0}개 — 눌러서 일괄 회전에서 확인", badge), onclick: (ev: Event) => { ev.stopPropagation(); if (navDragged) return; presetRotateDue(); view = "batch"; paintContent(); paintNav(); } }, String(badge)) : null);
  // 서버: clicking the header folds / unfolds the pages below it (unfolding from another page also opens the server list).
  const serverGroup = () => {
    const open = !serverFolded;
    const onPage = inServerGroup(view);
    const head = h("button", { class: `item nav-head ${onPage && !open ? "active" : ""}`, "data-view": "servers", "data-members": subOrder().join(","), onclick: (e: MouseEvent) => {
      if (navDragged) return;
      void e;
      // the whole header folds and unfolds the group; unfolding from another page also shows the server list
      if (open) { setServerFolded(true); paintNav(); return; }
      setServerFolded(false);
      if (!onPage) view = "servers";
      paintContent(); paintNav();
    } }, h("span", {}, t("🖥  서버")),
      h("span", { class: "nav-right" },
        h("span", { class: "fold", title: open ? t("접기") : t("펼치기") }, open ? "▾" : "▸")));
    const subItems: Record<string, HTMLElement> = {
      servers: item("servers", t("🖥 서버 목록"), 0, true), accounts: item("accounts", t("👤 계정·권한"), 0, true), disks: item("disks", t("💽 디스크 관리"), 0, true),
      logs: item("logs", t("📜 서버 로그"), 0, true), customlogs: item("customlogs", t("🗂 커스텀 로그"), 0, true), status: item("status", t("📊 서버 상태"), 0, true), firewall: item("firewall", t("🛡 방화벽"), 0, true),
    };
    // press and hold a page to move it within the group (the list is built before it is attached, so the scope finds it)
    const subs = h("div", { class: "nav-sub" }, ...subOrder().map((v) => subItems[v]));
    for (const v of subOrder()) attachNavDrag(subItems[v], v, subItems[v], { ...SUB_SCOPE, parent: () => subs });
    const g = h("div", { class: "nav-unit nav-group", "data-view": "servers" }, head, open ? subs : null);
    attachNavDrag(g, "servers", head);
    return g;
  };
  // A group of pages under one header (보안 리포트, 서버 운영, …): the header folds / unfolds it, or opens its first page from
  // elsewhere. EVERY group built here lets its pages be moved by pressing and holding (the order is kept per group on this
  // PC), so a new group made with `pageGroup` gets that without doing anything. Keep it that way for any new sub-menu.
  const pageGroup = (id: string, label: string, subs: [View, string][]) => {
    const open = !groupFolded(id);
    const key = `ess.navSubOrder.${id}`;
    const ordered = savedOrder(key, subs.map(([v]) => v)) as View[];
    const labels = new Map(subs);
    const onPage = ordered.includes(view);
    const head = h("button", { class: `item nav-head ${onPage && !open ? "active" : ""}`, "data-view": id, "data-members": ordered.join(","), onclick: () => {
      if (navDragged) return;
      // an open group folds at once (even from another page, without opening anything); a folded one unfolds,
      // and from another page it also opens its first page. The other groups are left as they are.
      if (open) { setGroupFolded(id, true); paintNav(); return; }
      setGroupFolded(id, false);
      if (!onPage) view = ordered[0];
      paintContent(); paintNav();
    } }, h("span", {}, label), h("span", { class: "nav-right" }, !open && due && id === "ops" ? h("span", { class: "badge", title: t("회전 권장 키 {0}개", due) }, String(due)) : null, h("span", { class: "fold", title: open ? t("접기") : t("펼치기") }, open ? "▾" : "▸")));
    const buttons = ordered.map((v) => item(v, labels.get(v) ?? "", v === "batch" ? due : 0, true));
    const list = h("div", { class: "nav-sub" }, ...buttons);
    ordered.forEach((v, i) => attachNavDrag(buttons[i], v, buttons[i], { parent: () => list, sel: "button.item.sub", key }));
    return h("div", { class: "nav-unit nav-group", "data-view": id }, head, open ? list : null);
  };
  const items: Record<string, HTMLElement> = {
    dashboard: item("dashboard", t("🏠 대시보드")),
    servers: serverGroup(),
    ...(!workspace ? { network: pageGroup("network", t("🌐 네트워크"), [["netmap", t("🗺 구성도")], ["switch", t("🔀 스위치 연결")]]) } : {}),
    ...(sandboxMenuOn() && !workspace ? { sandbox: pageGroup("sandbox", t("🧪 샌드박스"), [["sandbox", t("🐧 리눅스")], ["netlab", t("🔀 스위치")]]) } : {}),
    security: workspace ? item("security", t("🔍 보안 리포트")) : pageGroup("security", t("🔍 보안 리포트"), [["security", "📝 " + t("개별 점검")], ["fleet", t("🧭 일괄 점검")], ["saved", t("🗂 저장된 리포트")], ["vulns", t("🛡 취약점")]]),
    ops: pageGroup("ops", t("🛠 서버 운영"), [["services", t("🧩 서비스")], ["containers", t("🐳 컨테이너")], ["updates", t("⬆ 업데이트")], ["schedules", t("⏰ 예약 작업")], ["certs", t("🔐 인증서")], ["batch", t("📜 일괄 작업")]]), tools: item("tools", t("🧰 운용 도구")), esslog: (() => { const b = item("esslog", t("📋 ESS 로그")); if (errUnseen > 0 && view !== "esslog") b.append(h("span", { class: "badge bad", title: t("새 오류가 {0}건 있습니다. 눌러서 확인하세요", errUnseen) }, "!")); return b; })(), ...(orgOn ? { org: orgIsHost ? pageGroup("org", t("🏢 조직"), [["org", "👥 " + t("구성원")], ["orgservers", "🖥 " + t("서버")], ["orggrants", "🎫 " + t("접속 권한")], ["orgsessions", "🎬 " + t("세션 기록")], ["orgaudit", "📒 " + t("감사")], ["orgsettings", "⚙ " + t("조직 설정")]]) : item("org", t("🏢 조직")) } : {}), settings: item("settings", t("⚙  설정")),
  };
  const order = navOrder();
  // the menu scrolls by itself when everything is open; the Claude Code and version buttons below stay in place
  const scroller = h("div", { class: "nav-scroll" });
  nav.append(scroller);
  for (const id of order) {
    const el = items[id];
    if (!el) continue;
    if (id === "security" || id === "ops" || id === "network" || id === "sandbox" || (id === "org" && orgIsHost)) attachNavDrag(el, id, el.querySelector<HTMLElement>(".nav-head") ?? el);
    else if (id !== "servers") attachNavDrag(el, id);
    scroller.append(el);
  }
  scroller.scrollTop = keepScroll;
  paintBg();
  paintAlerts();
  const upd = isAirgap() ? null : getAvailableUpdate();
  if (upd) {
    nav.append(h("button", { class: "btn primary", style: "margin-bottom:8px", title: t("새 버전이 있습니다"), onclick: () => void updateDialog(upd) }, t("⬆ 새 버전 v{0}", upd.version)));
  }
  // Claude Code sits right above the version button so it opens the same way from every page
  const multi = h("button", { class: "btn nav-multi", "data-act": "multi", title: t("같은 금고로 ESS 창을 하나 더 엽니다. 서버를 나란히 두고 쓰거나 모니터를 나눠 쓸 때 편하고, 동시 입력은 창을 넘어서도 됩니다"), onclick: () => void api.openWindow().catch((e) => toast(errText(e), "err")) }, t("🪟 멀티"));
  // the member program has no vault of its own: there the way out is the organization's 로그아웃
  if (edition === "member" || workspace) nav.append(multi);
  else nav.append(h("div", { class: "nav-row" }, multi,
    h("button", { class: "btn", "data-act": "lock", title: t("지금 잠급니다. 열린 연결은 끊깁니다"), onclick: () => void lockNow() }, t("🔒 잠금"))));
  nav.append(needsInternet(h("button", { class: `btn ai-toggle nav-ai ${aiIsOpen() ? "on" : ""}`, title: t("Claude Code 창 열기·닫기 (내 PC의 Claude Code 로 질문). 지금 보고 있는 화면을 함께 보냅니다"), onclick: () => toggleAi() }, "Claude Code")));
  nav.append(needsInternet(h("button", { class: "btn ver", title: t("눌러서 새 버전이 있는지 확인합니다 (우클릭: 프로젝트 페이지 열기)"), onclick: () => void checkManually(), oncontextmenu: (e: Event) => { e.preventDefault(); void api.openProjectPage().catch((er) => toast(String(er), "err")); } }, `ESS v${appVersion}`)));
}

/** The lock button: asks first only when locking would cut something off. */
async function lockNow() {
  try {
    const open = await api.openWork();
    const jobs = bgActive().length;
    const lost = [
      open.connections ? t("열린 연결 {0}개가 끊깁니다.", open.connections) : "",
      open.transfers ? t("파일 전송 {0}개가 취소됩니다.", open.transfers) : "",
      jobs ? t("진행 중인 작업 {0}개의 결과를 못 볼 수 있습니다.", jobs) : "",
    ].filter(Boolean);
    if (lost.length) {
      const ok = await modal(t("잠그기"), h("p", { style: "margin:0;white-space:pre-line" }, lost.join("\n")), [{ label: t("취소"), kind: "ghost" }, { label: t("잠그기"), kind: "primary" }]);
      if (ok !== 1) return;
    }
    await api.lock();
  } catch (e) { toast(errText(e), "err"); }
}

/** The slide switch next to the logo: normal mode (left) or closed-network mode (right). */
function airgapSwitch(): HTMLElement {
  const on = isAirgap();
  const sw = h("button", {
    class: `airgap-switch ${on ? "on" : ""}`, type: "button", role: "switch", "aria-checked": String(on),
    title: on ? t("폐쇄망 모드 켜짐 — 인터넷이 필요한 기능(업데이트·도구 설치·Claude Code)을 쓰지 않습니다. 눌러서 일반 모드로") : t("일반 모드 — 눌러서 폐쇄망 모드(인터넷 없는 환경)로 바꿉니다"),
    onclick: async () => {
      if (!overview) return;
      const next = !isAirgap();
      try {
        await api.updateSettings({ ...overview.settings, airgap: next });
      } catch (e) {
        toast(errText(e), "err");
        return;
      }
      overview.settings.airgap = next;
      setAirgap(next);
      if (next) {
        toggleAi(false);
        clearAvailableUpdate();
        toast(t("폐쇄망 모드: 인터넷이 필요한 기능은 꺼졌습니다"));
      } else {
        toast(t("일반 모드"));
      }
      paintContent();
      paintNav();
    },
  }, h("span", { class: "airgap-thumb" }, on ? "🔒" : "🌐"));
  return sw;
}

/** The page painted last, to tell a repaint of the same page from leaving it. */
let shownView: View | null = null;
function paintContent() {
  if (!overview) return;
  if (workspace && (WORKSPACE_HIDDEN.includes(view) || !memberSignedIn)) view = memberSignedIn ? "servers" : "org";
  if ((shownView === "security" || shownView === "saved") && view !== shownView) forgetSecurityPick();
  shownView = view;
  bindWorkspace(overview, reload);
  setAiView(view);
  // servers added with "계정 없이 연결" have no stored login: the pages that work on a server by themselves do not list them
  const autoOv: Overview = { ...overview, servers: overview.servers.filter((s) => !s.ask_login) };
  // 계정·권한: a tab bar on top, the chosen page under it (the picked server goes along from tab to tab)
  // Windows has the account list and 통합: groups and sudo rules are Linux pages
  const windows = !workspace && osKind() === "windows";
  if (windows && (view === "groups" || view === "sudo")) view = "accounts";
  const permBody = (): HTMLElement => {
    const tabs = h("div", { class: "perm-tabs" }, ...PERM_TABS.filter(([v]) => !(workspace && WORKSPACE_HIDDEN.includes(v)) && (!windows || v === "accounts" || v === "acctall")).map(([v, label]) =>
      h("button", { class: `perm-tab ${view === v ? "active" : ""}`, type: "button", "data-view": v, onclick: () => goPerm(v) }, t(label))));
    const body = h("div", { class: "perm-body" });
    clear(content);
    content.append(h("div", { class: "perm-wrap" }, tabs, body));
    return body;
  };
  // 서버 상태 and 계정·권한 have a Linux | Windows switch
  const osHooks = { reload, repaint: () => { paintContent(); paintNav(); } };
  const permPage = (linux: (box: HTMLElement) => void) => { const box = permBody(); osPage(box, autoOv, "accounts", t("👤 계정·권한"), () => linux(box), osHooks); };
  if (view === "dashboard") renderDashboard(content, autoOv, (page, id) => {
    if (id) { if (page === "security" || page === "saved") { setOsKind("linux"); chooseSecurityServer(id); } else if (page === "status") { setOsKind("linux"); chooseStatusServer(id); } else if (page === "vulns") chooseOpsServer("vulns", id); }
    if (page === "keys") { presetRotateDue(); view = "batch"; paintContent(); paintNav(); return; } // 교체 권장 키: 일괄 작업의 일괄 회전
    view = page; paintContent(); paintNav();
  });
  else if (view === "servers") renderWorkspace(content, overview, reload);
  else if (view === "switch") renderSwitch(content, overview, reload);
  else if (view === "netmap") renderNetmap(content, overview, { connect: (n) => { view = "switch"; paintContent(); paintNav(); connectNode(n); } });
  else if (view === "netlab") renderNetlab(content, overview, () => { view = "sandbox"; paintContent(); paintNav(); });
  else if (view === "sandbox") renderSandbox(content, overview, reload, {
    terminal: (id) => { view = "servers"; paintContent(); paintNav(); openServerNow(id); },
    report: (id) => { chooseSecurityServer(id); view = "security"; paintContent(); paintNav(); },
  });
  else if (view === "logs") renderLogs(content, autoOv, "server");
  else if (view === "customlogs") renderLogs(content, autoOv, "custom");
  else if (view === "status") osPage(content, autoOv, "status", t("📊 서버 상태"), () => renderStatus(content, autoOv), osHooks);
  else if (view === "security" || view === "saved") renderSecurity(content, autoOv, (page, id, tool) => {
    if (page === "firewall") {
      if ((overview?.rdp ?? []).some((x) => x.id === id)) chooseWinServer(id);
      else { setOsKind("linux"); chooseFirewallServer(id); }
    } else if (page === "updates") { setOsKind("linux"); chooseOpsServer("updates", id); }
    else { chooseToolsServer(id); if (tool) focusTool(tool); }
    view = page; paintContent(); paintNav();
  }, view === "saved" ? "saved" : "check", osHooks);
  else if (view === "fleet") renderFleet(content, autoOv, (id, focus) => { chooseSecurityServer(id, focus); view = "security"; paintContent(); paintNav(); });
  else if (view === "services") renderServices(content, autoOv);
  else if (view === "containers") renderContainers(content, autoOv);
  else if (view === "updates") renderUpdates(content, autoOv);
  else if (view === "batch") renderBatch(content, autoOv);
  else if (view === "certs") renderCerts(content, autoOv);
  else if (view === "vulns") renderVulns(content, autoOv, (id) => { chooseOpsServer("updates", id); view = "updates"; paintContent(); paintNav(); });
  else if (view === "schedules") renderSchedules(content, autoOv);
  else if (view === "accounts") permPage((box) => renderAccounts(box, autoOv, reload));
  else if (view === "groups") permPage((box) => renderGroups(box, autoOv));
  else if (view === "disks") osPage(content, autoOv, "disks", t("💽 디스크 관리"), () => renderDisks(content, autoOv), osHooks);
  else if (view === "firewall") osPage(content, autoOv, "firewall", t("🛡 방화벽"), () => renderFirewall(content, autoOv), osHooks);
  else if (view === "sudo") permPage((box) => renderSudo(box, autoOv));
  else if (view === "acctall") renderAcctAll(permBody(), autoOv, osHooks);
  else if (view === "tools") renderTools(content, overview);
  else if (view === "esslog") { renderEssLog(content); markErrSeen(); }
  else if (isOrgView(view)) { setOrgTab(ORG_TABS[view]); void renderOrg(content, overview, async (id) => {
    await load();
    view = "servers";
    paintContent(); paintNav();
    if (id) openServerNow(id);
  }); }
  else renderSettings(content, overview, appVersion, reload);
}

async function showApp() {
  lockShown = false;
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
  await decideOrg();
  if (orgOn && !orgPollTimer) orgPollTimer = window.setInterval(() => void pollOrgLogin(), 60_000);
  if (workspace) {
    // the login comes first; what is already signed in (the window was reloaded) goes straight to the servers
    memberSignedIn = await api.org<{ signed_in: boolean; stage: string | null }>("m_status").then((m) => m.signed_in && m.stage === "ready").catch(() => false);
    view = memberSignedIn ? "servers" : "org";
    applyShellMode();
  } else if (edition === "host" && !orgIsHost) {
    // the administrator's product with no organization yet starts where one is made
    view = "org";
  }
  // no automatic update check before the closed-network switch has been in front of the user: right after a vault is
  // made, and on a member PC that is not connected to its organization yet
  const fresh = justCreated || (workspace && !(await api.org<{ configured: boolean }>("m_status").then((m) => m.configured).catch(() => false)));
  if (overview) rememberCheckUpdates(!fresh && overview.settings.check_updates);
  paintNav();
  paintContent();
  if (!fresh && overview?.settings.check_updates && !isAirgap()) void checkSilently();
}

// A vault that stays unlocked for hours would never notice a release made in the meantime: look again every hour.
window.setInterval(() => { if (overview?.settings.check_updates && !isAirgap()) void checkSilently(); }, 60 * 60_000);

/** The lock screen is showing in this window (another window may unlock the vault). */
let lockShown = false;

async function lockedScreen(notice?: string) {
  lockShown = true;
  disposeAllSessions();
  resetDisks();
  disposeSwitchSessions();
  resetAi();
  overview = null;
  workspace = false;
  memberSignedIn = false;
  view = "dashboard";
  const st = await api.status();
  showLock(root, st.exists, () => void showApp(), notice);
}

/** Member product: open the temporary workspace and the organization login (there is no personal vault). */
async function enterWorkspace(notice?: string): Promise<boolean> {
  let opened = false;
  try { opened = await api.workspaceOpen(); } catch (e) { toast(errText(e), "err"); }
  if (!opened) return false;
  await showApp();
  if (notice) toast(notice);
  return true;
}

async function boot() {
  startIcons();
  onUpdateChange(() => { if (overview) paintNav(); });
  appVersion = await api.appVersion().catch(() => "?");
  await loadEdition();
  await events.onUnlocked((from) => { if (lockShown && from !== winLabel()) void showApp(); });
  await events.onLocked((why) => {
    forgetAdmin();
    forgetAcctAll();
    // the workspace has nothing to unlock: after the idle lock it asks for the organization login again
    if (workspace) { disposeAllSessions(); resetDisks(); disposeSwitchSessions(); resetAi(); overview = null; void enterWorkspace(t("일정 시간 사용이 없어 조직에서 로그아웃되었습니다.")).then((ok) => { if (!ok) void lockedScreen(); }); return; }
    void lockedScreen(why === "manual" ? undefined : t("일정 시간 사용이 없어 자동으로 잠겼습니다."));
  });
  const st = await api.status();
  if (st.unlocked) await showApp();
  else if (edition === "member") { if (!(await enterWorkspace())) toast(t("작업 공간을 열지 못했습니다."), "err"); }
  else await lockedScreen();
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
