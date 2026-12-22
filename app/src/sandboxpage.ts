// 🧪 샌드박스: a throw-away Linux on this PC (WSL) to practice on, or to try a change on before it goes to a real server.
// Each sandbox also shows up in the server list, so the terminal, the security report, the firewall page… work on it as on any server.
import { bgEnd, bgSet, bgStart } from "./bgtasks";
import { api, errText, type Overview, type Sandbox, type SandboxInstalled, type ScenarioInfo, type WslStatus } from "./api";
import { isAirgap } from "./airgap";
import { LAB_BOX } from "./labbox";
import { lang, t } from "./i18n";
import { clear, copyText, field, h, modal, toast } from "./util";

/** Where a sandbox's own buttons lead: another page of the app, on that sandbox's server entry. */
export interface SandboxNav {
  terminal: (serverId: string) => void;
  report: (serverId: string) => void;
}

let ov: Overview;
let reload: () => Promise<void> = async () => {};
let nav: SandboxNav = { terminal: () => {}, report: () => {} };
let wsl: WslStatus | null = null;
let installed: SandboxInstalled[] = [];
/** What is being made right now (the page may be repainted meanwhile), or null. */
// sandboxes asked for while another one is being made: they are made one after the other (the engine does one at a time)
let queued: { name: string; source: string; scenarios: string[] }[] = [];
let building: { name: string; step: string; pct: number | null; order: string[]; began: number } | null = null;
let buildTimer = 0;
/** The last 해결 확인 of each sandbox: which planted problems were still there and which were gone. */
const checks = new Map<string, { present: string[]; fixed: string[]; at: number }>();
/** Sandbox ids with an action running, and which one. */
const busy = new Map<string, string>();
/** Hardware virtualization (BIOS), asked only while WSL is not ready; null = unknown. */
let virt: boolean | null = null;
/** WSL setup in progress (text), the last setup message and a pending restart. */
let setupBusy = "";
let setupNote: { kind: "ok" | "warn"; text: string } | null = null;
let msiName = "";
let needRestart = false;
let paint: () => void = () => {};
let unlisten: (() => void) | null = null;

const STEPS: Record<string, string> = {
  import: "이미지를 가져오는 중… (몇 분 걸릴 수 있습니다)",
  setup: "접속 환경을 설정하는 중… (sshd, 접속용 계정)",
  snapshot: "처음 상태를 저장하는 중…",
  start: "시작하는 중…",
  scenarios: "시나리오를 심는 중…",
};
const stepText = (s: string) => t(STEPS[s] ?? "만드는 중…");

const pick = (ko: string, en: string) => (lang() === "en" ? en : ko);
const REASONS: Record<string, string> = {
  airgap: "폐쇄망 모드에서는 쓸 수 없음 (인터넷이 필요함)",
  engine: "WSL 에서는 심을 수 없음",
  family: "이 배포판 계열에서는 지원하지 않음",
};

const MENU_KEY = "ess.sandboxMenu";
/** The 🧪 샌드박스 menu is on unless it was switched off in the settings. */
export function sandboxMenuOn(): boolean {
  try { return localStorage.getItem(MENU_KEY) !== "0"; } catch { return true; }
}
export function setSandboxMenuOn(on: boolean) {
  try { localStorage.setItem(MENU_KEY, on ? "1" : "0"); } catch { /* private mode: stays for this run only */ }
  window.dispatchEvent(new Event("ess-menu-changed"));
}

/** How many sandboxes are running, for the language-change and quit warnings. */
export const sandboxRunning = () => installed.filter((i) => i.running).length;

async function refreshState() {
  try { wsl = await api.sandboxStatus(); } catch { wsl = { state: "error", version: "", can_name_install: false, detail: "", windows: true }; }
  try { installed = wsl.state === "ready" ? await api.sandboxInstalled() : []; } catch { installed = []; }
  virt = null;
  if (wsl.state !== "ready" && wsl.windows) { try { virt = await api.sandboxVirtualization(); } catch { virt = null; } }
}

export function renderSandbox(container: HTMLElement, overview: Overview, onReload: () => Promise<void>, go: SandboxNav) {
  ov = overview;
  reload = onReload;
  nav = go;
  clear(container);
  const top = h("div", { class: "sbx-top" });
  const banner = h("div", { class: "sbx-banner" });
  const listEl = h("div", { class: "sbx-list" });
  container.append(h("div", { class: "page sbx" }, top, banner, listEl));

  paint = () => {
    if (!listEl.isConnected) return;
    clear(top); clear(banner); clear(listEl);
    const ready = wsl?.state === "ready";
    top.append(
      h("h2", {}, t("🧪 샌드박스")),
      h("div", { class: "muted" }, t("이 PC 안에 연습용 리눅스를 만들어 두고 마음껏 설정하고 부숴 볼 수 있습니다. 실제 서버에는 영향이 없습니다.")),
      h("div", { class: "sbx-actions" },
        h("button", { class: "btn primary", disabled: !ready, title: ready ? (building ? t("지금 만드는 것이 끝나면 이어서 만듭니다 (대기열)") : "") : t("먼저 WSL 이 준비되어야 합니다"), onclick: () => void createDialog() }, t("＋ 새 샌드박스")),
        wsl?.state === "ready" ? h("span", { class: "chip", title: wsl.detail }, wsl.version ? `WSL ${wsl.version}` : "WSL") : null,
        h("button", { class: "btn small ghost", title: t("WSL 상태를 다시 확인합니다"), onclick: () => void refreshState().then(paint) }, t("↻ 새로고침"))));
    if (wsl === null) banner.append(h("div", { class: "callout" }, t("WSL 상태를 확인하는 중…")));
    else if (wsl.state !== "ready") banner.append(wslHelp(wsl));
    else if (oldWslHelp()) banner.append(oldWslHelp()!);
    else if (isAirgap()) banner.append(h("div", { class: "callout" }, t("폐쇄망 모드: 인터넷에서 내려받지 않고, 미리 받아 둔 이미지 파일(.tar)로만 만듭니다.")));
    if (building) {
      const n = building.order.length, i = Math.max(0, building.order.indexOf(building.step));
      const pct = building.pct, secs = Math.floor((Date.now() - building.began) / 1000);
      const elapsed = secs >= 60 ? t("{0}분 {1}초", Math.floor(secs / 60), secs % 60) : t("{0}초", secs);
      const label = building.step === "import" && pct !== null ? t("이미지를 내려받는 중… {0}%", Math.floor(pct)) : stepText(building.step);
      // finished steps are solid; the running one fills with its real percentage when wsl.exe reports one, otherwise it pulses
      const bar = h("div", { class: "sbx-bar", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(((i + (pct ?? 0) / 100) / n) * 100)) },
        h("i", { class: "done", style: `width:${(i / n) * 100}%` }),
        h("i", { class: pct === null ? "cur pulse" : "cur", style: `left:${(i / n) * 100}%;width:${(pct === null ? 1 : pct / 100) / n * 100}%` }));
      listEl.append(h("div", { class: "sbx-card building" },
        h("div", { class: "sbx-name" }, `⏳ ${building.name}`),
        h("div", { class: "sbx-step" }, h("b", {}, t("{0}/{1} 단계", i + 1, n)), ` | ${elapsed} | ${label}`),
        bar));
    }
    queued.forEach((q, qi) => listEl.append(h("div", { class: "sbx-card queued", "data-queued": q.name },
      h("div", { class: "sbx-name" }, `🕒 ${q.name}`),
      h("div", { class: "sbx-step" }, t("대기 중 — {0}번째 (앞의 것이 끝나면 이어서 만듭니다)", qi + 1)),
      h("button", { class: "btn small ghost", "data-act": "unqueue", onclick: () => { queued = queued.filter((x) => x !== q); paint(); } }, t("대기 취소")))));
    const list = [...(ov.sandboxes ?? [])].filter((x) => x.name !== LAB_BOX).sort((a, b) => a.created_at - b.created_at);
    if (list.length === 0 && !building) {
      listEl.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, t("아직 샌드박스가 없습니다"))), h("p", {}, t("＋ 새 샌드박스로 연습용 리눅스를 만드세요. 처음에는 깨끗한 상태로 시작하고, 원하면 만들 때 연습 문제를 심을 수도 있습니다.")))));
    }
    for (const s of list) listEl.append(card(s));
  };
  paint();
  void refreshState().then(paint);
  // the names of the scenarios planted in the sandboxes listed here
  void api.sandboxScenarios("file").then((l) => { for (const x of l) known.set(x.id, x); paint(); }).catch(() => {});
  // follow what is going on (a sandbox started or stopped outside the app) while this page is open
  const timer = window.setInterval(() => {
    if (!listEl.isConnected) { window.clearInterval(timer); return; }
    if (wsl?.state === "ready" && !building && busy.size === 0) void api.sandboxInstalled().then((l) => { installed = l; paint(); }).catch(() => {});
  }, 8000);
}

function wslHelp(w: WslStatus): HTMLElement {
  const box = h("div", { class: "callout warn sbx-setup" });
  if (!w.windows) {
    box.append(h("p", {}, h("b", {}, t("이 PC에서는 WSL 을 쓸 수 없습니다"))),
      h("p", {}, t("샌드박스는 WSL(Windows 의 리눅스 기능)이 있는 Windows PC 에서만 쓸 수 있습니다.")));
    return box;
  }
  const air = isAirgap();
  const row = (ok: boolean | null, label: string, note?: string) =>
    h("div", { class: "sbx-chk" }, h("span", { class: `sbx-mark ${ok === true ? "ok" : ok === false ? "no" : ""}` }, ok === true ? "✔" : ok === false ? "✖" : "?"), h("span", {}, label), note ? h("span", { class: "muted small" }, ` — ${note}`) : null);
  box.append(h("p", {}, h("b", {}, t("샌드박스를 쓰려면 WSL 을 준비해야 합니다"))),
    row(false, t("WSL (Windows 의 리눅스 기능)"), t("아직 설치되어 있지 않거나 꺼져 있습니다")),
    row(virt, t("가상화 (BIOS 의 Intel VT-x / AMD-V)"), virt === false ? t("꺼져 있습니다. PC 를 다시 켜고 BIOS 설정에서 켜야 합니다 (앱이 바꿀 수 없습니다)") : virt === null ? t("확인하지 못했습니다") : undefined));
  if (setupNote) box.append(h("div", { class: `callout ${setupNote.kind === "warn" ? "warn" : ""} sbx-note` }, setupNote.text));
  if (setupBusy) {
    box.append(h("p", { class: "muted" }, `⏳ ${setupBusy}`));
  } else {
    box.append(h("div", { class: "sbx-setup-actions" },
      h("button", { class: "btn primary", disabled: air, title: air ? t("폐쇄망 모드에서는 내려받을 수 없습니다. 아래 'msi 파일로 설치'를 쓰세요") : "", onclick: () => void runSetup("install") }, t("WSL 설치")),
      h("button", { class: "btn", title: t("인터넷이 안 되는 PC: 미리 받아 둔 wsl.<버전>.x64.msi 파일로 설치합니다"), onclick: () => void pickAndInstallMsi() }, msiName ? `${t("msi 파일로 설치")}: ${msiName}` : t("msi 파일로 설치…")),
      h("button", { class: "btn ghost", onclick: () => void refreshState().then(paint) }, t("↻ 다시 확인"))));
    box.append(h("div", { class: "muted small" }, t("‘WSL 설치’를 누르면 Windows 가 관리자 권한을 묻습니다. ‘예’를 한 번 누르면 설치가 진행됩니다. 처음 켤 때는 PC 를 다시 시작해야 합니다.")));
  }
  if (needRestart) {
    box.append(h("div", { class: "sbx-setup-actions" },
      h("button", { class: "btn primary", onclick: () => void restartNow() }, t("지금 다시 시작")),
      h("span", { class: "muted small" }, t("30초 뒤에 다시 시작합니다 (취소: 관리자 PowerShell 에서 shutdown /a). 열려 있는 작업을 먼저 저장하세요."))));
  }
  if (w.detail) box.append(h("details", {}, h("summary", {}, t("WSL 이 알려 준 내용")), h("pre", { class: "mono small" }, w.detail)));
  box.append(h("details", {}, h("summary", {}, t("직접 하려면")),
    h("ol", {},
      h("li", {}, t("관리자 권한 PowerShell 에서 wsl --install --no-distribution 을 실행합니다.")),
      h("li", {}, t("PC 를 다시 시작합니다.")),
      h("li", {}, t("여기서 ↻ 다시 확인을 누릅니다."))),
    h("p", {}, t("인터넷이 안 되는 PC (폐쇄망) 에서 준비하기")),
    h("ol", {},
      h("li", {}, t("인터넷이 되는 PC 에서 github.com/microsoft/WSL 의 Releases 에서 최신 wsl.<버전>.x64.msi 를 받습니다 (예전 wsl_update_x64.msi 는 쓰지 마세요).")),
      h("li", {}, t("같은 PC 에서 쓸 리눅스 이미지(.tar)도 만들어 둡니다. sshd 와 sudo 가 들어 있어야 합니다.")),
      h("li", {}, t("이 화면의 ‘msi 파일로 설치…’로 msi 를 고르면 필요한 Windows 기능(DISM)과 WSL 을 함께 설치합니다. 끝나면 다시 시작합니다.")),
      h("li", {}, t("다시 시작한 뒤 ↻ 다시 확인을 누르고 ‘파일에서 가져오기’로 이미지를 고릅니다."))),
    h("button", { class: "btn small", onclick: () => void copyText("https://github.com/microsoft/WSL/releases") }, t("릴리스 주소 복사"))));
  return box;
}

async function runSetup(kind: "install" | "update" | "msi") {
  setupBusy = t("관리자 권한 확인 창에서 ‘예’를 눌러 주세요. 설치에는 몇 분 걸릴 수 있습니다…");
  setupNote = null;
  paint();
  try {
    const r = await api.sandboxWslSetup(kind);
    wsl = r.status;
    if (r.outcome === "declined") setupNote = { kind: "warn", text: t("관리자 권한 확인을 거절해서 설치하지 않았습니다. 다시 눌러 ‘예’를 선택하세요.") };
    else if (r.outcome === "failed") setupNote = { kind: "warn", text: t("설치가 끝나지 못했습니다 (종료 코드 {0}). 인터넷 연결과 가상화(BIOS) 설정을 확인하고 다시 시도하거나, 아래 ‘직접 하려면’을 따라 해 보세요.", r.code) };
    else if (r.status.state === "ready") { setupNote = { kind: "ok", text: t("WSL 이 준비되었습니다") }; needRestart = false; }
    else { setupNote = { kind: "ok", text: t("설치를 마쳤습니다. 적용하려면 PC 를 다시 시작해야 합니다. 다시 시작한 뒤 이 화면에서 ↻ 다시 확인을 누르세요.") }; needRestart = true; }
    await refreshState();
  } catch (e) { setupNote = { kind: "warn", text: errText(e) }; }
  setupBusy = "";
  paint();
}

async function pickAndInstallMsi() {
  try {
    const n = await api.sandboxPickMsi();
    if (!n) return;
    msiName = n;
  } catch (e) { toast(errText(e), "err"); return; }
  await runSetup("msi");
}

async function restartNow() {
  const ok = await modal(t("PC 다시 시작"), h("div", {}, t("30초 뒤에 Windows 를 다시 시작합니다. 저장하지 않은 작업이 있으면 먼저 저장하세요.")), [{ label: t("취소"), kind: "ghost" }, { label: t("다시 시작"), kind: "primary", run: () => true }]);
  if (!ok) return;
  try { await api.sandboxRestart(); toast(t("30초 뒤에 다시 시작합니다")); } catch (e) { toast(errText(e), "err"); }
}

/** WSL is there but too old for the Microsoft list: one button to update it. */
function oldWslHelp(): HTMLElement | null {
  if (!wsl || wsl.state !== "ready" || wsl.can_name_install || !wsl.windows || isAirgap()) return null;
  return h("div", { class: "callout warn" }, h("p", {}, t("WSL 이 오래되어 Microsoft 목록에서 고르는 기능을 쓸 수 없습니다 (2.4.4 이상 필요). 파일에서 가져오기는 그대로 됩니다.")),
    setupBusy ? h("p", { class: "muted" }, `⏳ ${setupBusy}`) : h("div", { class: "sbx-setup-actions" }, h("button", { class: "btn", onclick: () => void runSetup("update") }, t("WSL 업데이트"))));
}

function stateOf(s: Sandbox): { text: string; running: boolean; exists: boolean } {
  const i = installed.find((x) => x.distro === s.distro);
  if (wsl?.state !== "ready") return { text: t("WSL 을 쓸 수 없음"), running: false, exists: true };
  if (!i) return { text: t("WSL 에 없음 (삭제됨)"), running: false, exists: false };
  return i.running ? { text: t("실행 중"), running: true, exists: true } : { text: t("중지됨"), running: false, exists: true };
}

function card(s: Sandbox): HTMLElement {
  const st = stateOf(s);
  const doing = busy.get(s.id);
  const dis = !!doing || !!building;
  const scen = s.scenarios.map((id) => ({ id, title: scenarioTitle(id) }));
  return h("div", { class: `sbx-card ${st.running ? "on" : ""}` },
    h("div", { class: "sbx-head" },
      h("span", { class: `dot ${st.running ? "live" : ""}` }),
      h("b", { class: "sbx-name" }, s.name),
      h("span", { class: "muted small" }, `${s.base === "file" ? t("가져온 이미지") : s.base} · 127.0.0.1:${s.port}`),
      h("span", { class: "chip" }, doing ?? st.text)),
    scen.length ? h("div", { class: "sbx-scen" }, h("span", { class: "muted small" }, t("심어 둔 문제")), ...scen.map((x) => {
      const ck = checks.get(s.id);
      const st = ck?.fixed.includes(x.id) ? "fixed" : ck?.present.includes(x.id) ? "present" : "";
      return h("span", { class: `chip ${st ? `sc-${st}` : ""}`, "data-scen": x.id, title: st === "fixed" ? t("해결됨") : st === "present" ? t("아직 남아 있음") : "" }, st === "fixed" ? `✔ ${x.title}` : st === "present" ? `✖ ${x.title}` : x.title);
    })) : null,
    checkLine(s),
    h("div", { class: "sbx-actions" },
      st.running
        ? h("button", { class: "btn small", disabled: dis, onclick: () => void act(s, t("중지하는 중…"), () => api.sandboxStop(s.id)) }, t("중지"))
        : h("button", { class: "btn small primary", disabled: dis || !st.exists || wsl?.state !== "ready", onclick: () => void act(s, t("시작하는 중…"), () => api.sandboxStart(s.id), true) }, t("시작")),
      h("button", { class: "btn small", disabled: dis || !st.running, title: st.running ? t("서버 목록의 이 샌드박스로 터미널을 엽니다") : t("먼저 시작하세요"), onclick: () => nav.terminal(s.server_id) }, t("터미널")),
      h("button", { class: "btn small", disabled: dis || !st.running, title: st.running ? "" : t("먼저 시작하세요"), onclick: () => nav.report(s.server_id) }, t("보안 리포트")),
      scen.length ? h("button", { class: "btn small primary", "data-act": "check", disabled: dis || !st.running, title: st.running ? t("심어 둔 문제가 서버에서 아직 남아 있는지 확인합니다 (읽기만 하고 아무것도 바꾸지 않습니다)") : t("먼저 시작하세요"), onclick: () => void checkIt(s) }, t("✅ 해결 확인")) : null,
      h("button", { class: "btn small", disabled: dis || !st.exists, title: t("처음 만들었을 때의 상태로 되돌리고 시나리오를 다시 심습니다"), onclick: () => void resetIt(s) }, t("처음 상태로")),
      h("button", { class: "btn small danger", disabled: dis, onclick: () => void removeIt(s, st.exists) }, t("🗑 삭제"))));
}

function checkLine(s: Sandbox): HTMLElement | null {
  const ck = checks.get(s.id);
  if (!ck) return null;
  const left = ck.present.length;
  const when = new Date(ck.at).toLocaleTimeString();
  return h("div", { class: `sbx-check ${left ? "no" : "ok"}`, "data-check": left ? "left" : "done" },
    left ? t("아직 {0}개가 남아 있습니다 (해결 {1}개) · {2}", left, ck.fixed.length, when) : t("✔ 심어 둔 문제를 모두 해결했습니다 · {0}", when));
}

async function checkIt(s: Sandbox) {
  busy.set(s.id, t("확인하는 중…"));
  paint();
  try {
    const r = await api.sandboxCheck(s.id);
    checks.set(s.id, { ...r, at: Date.now() });
  } catch (e) { toast(errText(e), "err"); }
  busy.delete(s.id);
  paint();
}

function scenarioTitle(id: string): string {
  const s = known.get(id);
  return s ? pick(s.title_ko, s.title_en) : id;
}
/** Scenario titles seen so far, to name the chips of a sandbox card. */
const known = new Map<string, ScenarioInfo>();

/** `gauge`: a green bar with "<name> 실행 중" under 샌드박스 in the left menu while it starts, filled up when it is on. */
async function act(s: Sandbox, label: string, f: () => Promise<unknown>, gauge = false) {
  busy.set(s.id, label);
  paint();
  const bg = `sandbox:run:${s.id}`;
  let ramp = 0;
  if (gauge) {
    let pct = 6;
    bgStart(bg, "sandbox", t("{0} 실행 중", s.name), pct, true);
    // the length of a start is not known: creep towards 90 % and let the end fill the rest
    ramp = window.setInterval(() => { pct += (90 - pct) * 0.07; bgSet(bg, pct); }, 500);
  }
  let ok = true;
  try { await f(); } catch (e) { ok = false; toast(errText(e), "err"); }
  if (gauge) {
    window.clearInterval(ramp);
    if (ok) { bgSet(bg, 100, t("{0} 켜졌습니다", s.name)); window.setTimeout(() => bgEnd(bg), 2500); } else bgEnd(bg);
  }
  busy.delete(s.id);
  await refreshState();
  paint();
}

async function resetIt(s: Sandbox) {
  const i = await modal(t("처음 상태로 되돌리기"), h("div", {},
    h("p", {}, t("'{0}' 안에서 한 모든 변경이 사라지고, 처음 만들었을 때의 상태로 돌아갑니다.", s.name)),
    s.scenarios.length ? h("p", {}, t("처음에 골랐던 문제({0}개)는 다시 심어집니다.", s.scenarios.length)) : null),
    [{ label: t("취소"), kind: "ghost" }, { label: t("되돌리기"), kind: "danger" }]);
  if (i !== 1) return;
  busy.set(s.id, t("처음 상태로 되돌리는 중…"));
  paint();
  try {
    checks.delete(s.id);
    const r = await api.sandboxReset(s.id);
    toast(r.failed.length ? t("되돌렸습니다. 심지 못한 문제가 {0}개 있습니다", r.failed.length) : t("처음 상태로 되돌렸습니다"), r.failed.length ? "err" : "ok");
  } catch (e) { toast(errText(e), "err"); }
  busy.delete(s.id);
  await refreshState();
  paint();
}

async function removeIt(s: Sandbox, exists: boolean) {
  const i = await modal(t("샌드박스 삭제"), h("div", {},
    h("p", {}, t("'{0}' 와 그 안의 모든 내용을 지웁니다. 되돌릴 수 없습니다.", s.name)),
    h("p", { class: "muted" }, t("서버 목록의 이 샌드박스 항목과 접속용 키도 함께 지워집니다."))),
    [{ label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" }]);
  if (i !== 1) return;
  busy.set(s.id, t("삭제하는 중…"));
  paint();
  try {
    try { await api.sandboxDelete(s.id, false); }
    catch (e) {
      // WSL could not remove it (it is gone already, or WSL is): offer to forget the entry anyway
      const j = await modal(t("WSL 에서 지우지 못했습니다"), h("div", {}, h("p", {}, errText(e)), h("p", {}, exists ? t("목록에서만 지울까요? (WSL 에 남은 배포판은 wsl --unregister 로 직접 지워야 합니다)") : t("이미 WSL 에 없으니 목록에서 지웁니다."))),
        [{ label: t("취소"), kind: "ghost" }, { label: t("목록에서 지우기"), kind: "danger" }]);
      if (j !== 1) { busy.delete(s.id); paint(); return; }
      await api.sandboxDelete(s.id, true);
    }
    toast(t("삭제했습니다"));
  } catch (e) { toast(errText(e), "err"); }
  busy.delete(s.id);
  await refreshState();
  await reload();
}

// ---- making one ------------------------------------------------------------------------------

async function createDialog() {
  if (!wsl || wsl.state !== "ready") return;
  const airgap = isAirgap();
  const name = h("input", { type: "text", maxlength: "60", value: t("샌드박스 {0}", (ov.sandboxes ?? []).filter((x) => x.name !== LAB_BOX).length + queued.length + (building ? 1 : 0) + 1), spellcheck: false }) as HTMLInputElement;

  // where the image comes from
  const canOnline = !airgap && wsl.can_name_install;
  const online = h("input", { type: "radio", name: "sbx-src", value: "online", checked: canOnline, disabled: !canOnline }) as HTMLInputElement;
  const fromFile = h("input", { type: "radio", name: "sbx-src", value: "file", checked: !canOnline }) as HTMLInputElement;
  const distroSel = h("select", { disabled: !canOnline }, h("option", { value: "" }, t("목록을 불러오는 중…"))) as HTMLSelectElement;
  const onlineNote = h("div", { class: "hint" }, airgap ? t("폐쇄망 모드에서는 내려받을 수 없습니다.") : !wsl.can_name_install ? t("이 기능은 WSL 2.4.4 이상이 필요합니다. 관리자 PowerShell 에서 wsl --update 를 실행하세요.") : "");
  let picked = "";
  const fileName = h("span", { class: "muted small" }, t("고른 파일 없음"));
  const fileBtn = h("button", { class: "btn small", type: "button", onclick: async () => {
    try { const n = await api.sandboxPickImage(); if (n) { picked = n; fileName.textContent = n; fromFile.checked = true; void loadScenarios(); } } catch (e) { toast(errText(e), "err"); }
  } }, t("파일 고르기…"));

  if (canOnline) {
    void api.sandboxOnline().then((l) => {
      clear(distroSel);
      for (const d of l) distroSel.append(h("option", { value: d.name }, d.friendly && d.friendly !== d.name ? `${d.name} — ${d.friendly}` : d.name));
      const pref = l.find((d) => /^ubuntu-\d/i.test(d.name) && /lts/i.test(d.friendly)) ?? l.find((d) => d.name.toLowerCase() === "ubuntu") ?? l[0];
      if (pref) distroSel.value = pref.name;
      void loadScenarios();
    }).catch((e) => { clear(distroSel); distroSel.append(h("option", { value: "" }, t("목록을 불러오지 못했습니다"))); onlineNote.textContent = errText(e); });
  }

  // the scenarios: a button that opens the list; nothing is ticked at first
  const chosen = new Set<string>();
  let scen: ScenarioInfo[] = [];
  const scenBtn = h("button", { class: "btn small", type: "button", onclick: () => { scenBox.hidden = !scenBox.hidden; } }, "");
  const scenBox = h("div", { class: "sbx-scenlist" });
  scenBox.hidden = true;
  const baseNow = () => (fromFile.checked ? "file" : distroSel.value || "");
  const paintScen = () => {
    scenBtn.textContent = chosen.size ? t("연습 문제 심기 ({0}개 선택)", chosen.size) : t("연습 문제 심기… (선택 사항)");
    clear(scenBox);
    scenBox.append(h("div", { class: "muted small" }, t("고른 문제가 만들 때 심어집니다. 아무것도 고르지 않으면 설치 직후의 상태 그대로 시작합니다.")),
      h("div", { class: "sbx-scenbar" },
        h("button", { class: "btn small ghost", type: "button", onclick: () => { for (const s of scen) if (s.available) chosen.add(s.id); paintScen(); } }, t("모두 선택")),
        h("button", { class: "btn small ghost", type: "button", onclick: () => { chosen.clear(); paintScen(); } }, t("모두 해제"))));
    for (const s of scen) {
      const cb = h("input", { type: "checkbox", checked: chosen.has(s.id), disabled: !s.available, onchange: () => { if (cb.checked) chosen.add(s.id); else chosen.delete(s.id); paintScen(); } }) as HTMLInputElement;
      scenBox.append(h("label", { class: `sbx-scen-row ${s.available ? "" : "off"}` }, cb,
        h("span", {}, h("b", {}, pick(s.title_ko, s.title_en)), h("span", { class: "muted small" }, ` — ${pick(s.desc_ko, s.desc_en)}`),
          h("span", { class: "muted small" }, ` · ${t("리포트")}: ${pick(s.items_ko.join(", "), s.items_en.join(", "))}`),
          s.available ? null : h("span", { class: "sbx-why" }, ` ⛔ ${t(REASONS[s.reason] ?? "쓸 수 없음")}`))));
    }
  };
  async function loadScenarios() {
    try { scen = await api.sandboxScenarios(baseNow()); } catch { scen = []; }
    for (const s of scen) known.set(s.id, s);
    for (const id of [...chosen]) if (!scen.find((s) => s.id === id && s.available)) chosen.delete(id);
    paintScen();
  }
  online.addEventListener("change", () => void loadScenarios());
  fromFile.addEventListener("change", () => void loadScenarios());
  distroSel.addEventListener("change", () => void loadScenarios());
  void loadScenarios();

  const body = h("div", {},
    field(t("이름"), name),
    h("div", { class: "field" }, h("span", { class: "label" }, t("리눅스 이미지")),
      h("label", { class: "sbx-src" }, online, h("span", {}, t("Microsoft 목록에서 고르기")), distroSel), onlineNote,
      h("label", { class: "sbx-src" }, fromFile, h("span", {}, t("파일에서 가져오기")), fileBtn, fileName),
      h("div", { class: "hint" }, t("이미지에는 sshd 와 sudo 가 들어 있어야 합니다. 목록에서 고르면 WSL 이 내려받습니다."))),
    h("div", { class: "field" }, h("span", { class: "label" }, t("연습용 취약 설정")), scenBtn, scenBox),
    h("div", { class: "hint" }, t("만들어진 샌드박스는 이 PC 에서만 접속되며(127.0.0.1), Windows 드라이브와 프로그램에는 접근하지 못합니다. 접속은 키로만 합니다.")));

  await modal(t("새 샌드박스"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("만들기"), kind: "primary", run: () => {
      const n = name.value.trim();
      if (!n) { toast(t("이름을 입력하세요"), "err"); return false; }
      let source: string;
      if (fromFile.checked) {
        if (!picked) { toast(t("이미지 파일을 먼저 고르세요"), "err"); return false; }
        source = "file";
      } else {
        if (!distroSel.value) { toast(t("리눅스 배포판을 고르세요"), "err"); return false; }
        source = `online:${distroSel.value}`;
      }
      if (building) {
        queued.push({ name: n, source, scenarios: [...chosen] });
        toast(t("대기열에 넣었습니다 — 앞의 것이 끝나면 이어서 만듭니다 ({0}번째 대기)", queued.length));
        paint();
      } else void build(n, source, [...chosen]);
    } },
  ], { wide: true });
}

async function build(name: string, source: string, scenarios: string[]) {
  building = { name, step: "import", pct: null, order: ["import", "setup", "snapshot", "start", ...(scenarios.length ? ["scenarios"] : [])], began: Date.now() };
  paint();
  // the left menu follows the build from any page: the steps share the bar equally, the download fills its step
  const overall = () => { if (!building) return null; const n = building.order.length, i = Math.max(0, building.order.indexOf(building.step)); return ((i + (building.pct ?? 0) / 100) / n) * 100; };
  bgStart("sandbox:build", "sandbox", t("샌드박스 만드는 중 — {0}", name), 0);
  unlisten?.();
  let off = false;
  void api.onSandboxProgress((s, pct) => { if (building) { if (s !== building.step) building.pct = null; building.step = s; if (pct != null) building.pct = pct; bgSet("sandbox:build", overall()); paint(); } }).then((u) => { if (off) u(); else unlisten = u; });
  window.clearInterval(buildTimer);
  buildTimer = window.setInterval(() => paint(), 1000); // the elapsed time
  try {
    const r = await api.sandboxCreate(name, source, scenarios);
    toast(r.failed.length ? t("만들었습니다. 심지 못한 문제가 {0}개 있습니다", r.failed.length) : t("샌드박스를 만들었습니다"), r.failed.length ? "err" : "ok");
  } catch (e) {
    toast(errText(e), "err");
  }
  off = true;
  unlisten?.();
  unlisten = null;
  window.clearInterval(buildTimer);
  building = null;
  bgEnd("sandbox:build");
  await refreshState();
  await reload();
  const next = queued.shift();
  if (next) void build(next.name, next.source, next.scenarios);
}
