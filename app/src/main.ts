import "./style.css";
import { api, events, type Overview } from "./api";
import { renderKeys } from "./keys";
import { showLock } from "./lock";
import { renderSettings } from "./settings";
import { checkSilently, getAvailableUpdate, onUpdateChange, updateDialog } from "./updates";
import { clear, h, toast } from "./util";
import { disposeAllSessions, renderWorkspace } from "./workspace";

type View = "servers" | "keys" | "settings";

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

function paintNav() {
  if (!overview) return;
  const due = overview.keys.filter((k) => k.due_for_rotation).length;
  clear(nav);
  nav.append(h("div", { class: "logo" }, "Easy", h("b", {}, "Secure"), "SSH"));
  const item = (v: View, label: string, badge = 0) =>
    h("button", { class: `item ${view === v ? "active" : ""}`, onclick: () => { view = v; paintContent(); paintNav(); } }, h("span", {}, label), badge ? h("span", { class: "badge", title: `회전 권장 키 ${badge}개` }, String(badge)) : null);
  nav.append(item("servers", "🖥  서버"), item("keys", "🔑 키", due), item("settings", "⚙  설정"), h("div", { class: "spacer" }));
  const upd = getAvailableUpdate();
  if (upd) {
    nav.append(h("button", { class: "btn primary", style: "margin-bottom:8px", title: "새 버전이 있습니다", onclick: () => void updateDialog(upd) }, `⬆ 새 버전 v${upd.version}`));
  }
  nav.append(h("button", { class: "btn", onclick: () => void lockNow() }, "🔒 지금 잠그기"));
}

function paintContent() {
  if (!overview) return;
  if (view === "servers") renderWorkspace(content, overview, reload);
  else if (view === "keys") renderKeys(content, overview, reload);
  else renderSettings(content, overview, appVersion, reload);
}

async function showApp() {
  clear(root);
  nav = h("div", { class: "nav" });
  content = h("div", { class: "main" });
  root.append(h("div", { class: "shell" }, nav, content));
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
  overview = null;
  const st = await api.status();
  showLock(root, st.exists, () => void showApp(), notice);
}

async function lockNow() {
  try {
    await api.lock();
  } catch (e) {
    return void toast(String(e), "err");
  }
  await lockedScreen();
}

async function boot() {
  onUpdateChange(() => { if (overview) paintNav(); });
  appVersion = await api.appVersion().catch(() => "?");
  await events.onLocked(() => void lockedScreen("일정 시간 사용이 없어 자동으로 잠겼습니다."));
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
