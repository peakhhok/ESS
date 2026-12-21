// The AI helper: a drawer on the right side with a plain chat to the user's own Claude Code.
// It can only advise. It cannot run anything on this PC or on a server.
import { api, errText, events, type AiEvent, type AiStatus, type AiWindow, type Chat, type ChatInfo, type ChatMessage, type ExecOut, type Overview, type PlannedCommand } from "./api";
import { renderMarkdown } from "./md";
import { clear, copyText, field, fmtDateTime, h, modal, toast } from "./util";
import { activeServerId, pasteToActiveTerminal, terminalText } from "./workspace";
import { pasteToSwitchTerminal, switchTerminalText } from "./switchpage";

import { t } from "./i18n";
import { airgapTip, isAirgap } from "./airgap";
/** Versions of the two notices. Raise one when its text changes in a way people must read again. */
export const ACK_ENABLE = 1;
export const ACK_EXEC = 1;

/** Remember that a notice was approved (kept in the vault settings, so it survives a restart). */
async function remember(field: "ai_ack_enable" | "ai_ack_exec", version: number) {
  const ov = getOv();
  if (!ov) return;
  try {
    await api.updateSettings({ ...ov.settings, [field]: version });
    ov.settings[field] = version;
  } catch { /* the notice simply shows again next time */ }
}

/** Most rounds of "AI asks for commands → results go back" for one question. */
const MAX_ROUNDS = 1;

interface Msg extends ChatMessage {
  /** Shown under the answer; not saved. */
  note?: string;
  stopped?: boolean;
}

interface Attach {
  title: string;
  text: string;
}

const LIMITS_KEY = "ess.ai.limits";

let shellEl: HTMLElement | null = null;
let getOv: () => Overview | null = () => null;
let onToggle: () => void = () => {};
let drawer: HTMLElement | null = null;
let open = false;

let status: AiStatus | null = null;
let checking = false;
let chats: ChatInfo[] = [];
let cur: { id: string; title: string; created: number; messages: Msg[] } = fresh();
let pending: Attach[] = [];
let draft = "";
let busyId: string | null = null;
let execServers: string[] = [];
let execTarget = "";
let abortExec = false;
let execLive = "";
/** Bumped when the vault locks, so a loop that was running stops. */
let gen = 0;
let execEl: HTMLElement | null = null;
let limits: { five_hour: AiWindow | null; seven_day: AiWindow | null; status: string | null } = readLimits();

function fresh() {
  return { id: `c${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, title: "", created: Math.floor(Date.now() / 1000), messages: [] as Msg[] };
}

function readLimits() {
  try {
    const j = JSON.parse(localStorage.getItem(LIMITS_KEY) ?? "null");
    if (j && typeof j === "object") return { five_hour: j.five_hour ?? null, seven_day: j.seven_day ?? null, status: j.status ?? null };
  } catch { /* storage may be unavailable */ }
  return { five_hour: null, seven_day: null, status: null };
}

function writeLimits() {
  try { localStorage.setItem(LIMITS_KEY, JSON.stringify(limits)); } catch { /* ignore */ }
}

// ---- public API ---------------------------------------------------------------------

/** Put the drawer into the app shell (called once, when the shell is built). */
export function mountAi(shell: HTMLElement, ovGetter: () => Overview | null, toggled: () => void) {
  shellEl = shell;
  getOv = ovGetter;
  onToggle = toggled;
  drawer = h("aside", { class: "ai" });
  shell.append(drawer, aiHandle());
  setAiWidth(savedAiWidth(), false);
  shell.classList.toggle("ai-open", open);
  if (open) paint();
}

// ---- width: drag the drawer's left edge ---------------------------------------------

const AI_WIDTH_KEY = "ess.ai.width";
const AI_DEFAULT = 400;
const AI_MIN = 320;
/** The drawer may take most of the window, but the work area keeps this much. */
const AI_KEEP = 200 + 360;

function aiMax(): number {
  return Math.max(AI_MIN, window.innerWidth - AI_KEEP);
}

function savedAiWidth(): number {
  try {
    const n = Number(localStorage.getItem(AI_WIDTH_KEY));
    if (Number.isFinite(n) && n > 0) return n;
  } catch { /* nothing saved */ }
  return AI_DEFAULT;
}

function setAiWidth(w: number, save: boolean) {
  const width = Math.round(Math.min(Math.max(w, AI_MIN), aiMax()));
  shellEl?.style.setProperty("--ai-w", `${width}px`);
  if (save) { try { localStorage.setItem(AI_WIDTH_KEY, String(width)); } catch { /* not saved */ } }
}

window.addEventListener("resize", () => setAiWidth(savedAiWidth(), false));

function aiHandle(): HTMLElement {
  const handle = h("div", { class: "ai-resize", title: t("끌어서 너비 조절 · 더블클릭: 기본 너비"), role: "separator", "aria-orientation": "vertical" });
  handle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    handle.classList.add("dragging");
    document.body.classList.add("resizing");
  });
  handle.addEventListener("pointermove", (e) => {
    if (!handle.hasPointerCapture(e.pointerId)) return;
    const right = shellEl?.getBoundingClientRect().right ?? window.innerWidth;
    setAiWidth(right - e.clientX, false);
  });
  const end = (e: PointerEvent) => {
    if (!handle.hasPointerCapture(e.pointerId)) return;
    handle.releasePointerCapture(e.pointerId);
    handle.classList.remove("dragging");
    document.body.classList.remove("resizing");
    const w = Number.parseFloat(shellEl?.style.getPropertyValue("--ai-w") ?? "");
    if (Number.isFinite(w)) setAiWidth(w, true);
    window.dispatchEvent(new Event("resize"));
  };
  handle.addEventListener("pointerup", end);
  handle.addEventListener("pointercancel", end);
  handle.addEventListener("dblclick", () => setAiWidth(AI_DEFAULT, true));
  return handle;
}

export function aiIsOpen(): boolean {
  return open;
}

export function toggleAi(force?: boolean) {
  open = force ?? !open;
  if (open && isAirgap()) { open = false; toast(airgapTip()); }
  shellEl?.classList.toggle("ai-open", open);
  if (open) {
    status = null;
    paint();
  }
  window.dispatchEvent(new Event("ess-ai-toggle"));
  onToggle();
}

/** Re-draw after the settings changed. */
export function repaintAi() {
  if (open) paint();
}

/** Forget everything in memory (the vault was locked). Saved conversations stay in the vault. */
export function resetAi() {
  gen++;
  abortExec = true;
  execServers = [];
  execTarget = "";
  execLive = "";
  if (busyId && busyId !== "exec") void api.aiCancel(busyId).catch(() => {});
  busyId = null;
  open = false;
  status = null;
  chats = [];
  cur = fresh();
  pending = [];
  draft = "";
  shellEl?.classList.remove("ai-open");
  drawer = null;
  shellEl = null;
  window.dispatchEvent(new Event("ess-ai-toggle"));
}

// The AI always sees the page the user is looking at (sent with every question); the small
// indicator under the box shows what that is and can pause it.
const SCREEN_KEY = "ess.ai.screen.off";
function screenShareOn(): boolean {
  try { return localStorage.getItem(SCREEN_KEY) !== "1"; } catch { return true; }
}
function setScreenShare(on: boolean) {
  try { localStorage.setItem(SCREEN_KEY, on ? "0" : "1"); } catch { /* ignore */ }
}

/** The text of the ESS page the user is looking at (not the AI drawer): the terminal when one is in
 * front, the numbered lines on the log page, otherwise the page's visible text. */
export function screenText(): { title: string; text: string } | null {
  const main = document.querySelector<HTMLElement>(".shell .main");
  if (!main) return null;
  const active = document.querySelector(".nav button.item.active:not([title^='AI'])")?.textContent ?? "";
  const label = active.replace(/^[^\p{L}\p{N}]+/u, "").trim() || t("화면");
  if (main.querySelector(".term-area")) {
    // the 스위치 menu has its own terminal area: never read (or type into) an SSH session that is not on screen
    const tt = main.querySelector(".switch-area") ? switchTerminalText() : terminalText();
    if (tt) return { title: t("화면: {0} · {1}", label, tt.title), text: tt.text };
  }
  const rows = [...main.querySelectorAll<HTMLElement>(".lg-line")];
  if (rows.length) {
    const shown = rows.slice(-600);
    const n = (r: HTMLElement) => Number(r.dataset.n);
    const w = String(n(shown[shown.length - 1])).length;
    const head = (main.querySelector<HTMLElement>(".lg-name")?.innerText ?? "").replace(/\s+/g, " ").trim();
    return { title: t("화면: {0} {1}~{2}번째 줄", label, n(shown[0]), n(shown[shown.length - 1])), text: `${head}\n${shown.map((r) => `${String(n(r)).padStart(w)}: ${r.textContent ?? ""}`).join("\n")}`.trim() };
  }
  let text = main.innerText.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
  if (!text) return null;
  if (text.length > 30000) text = t("[… 앞부분 생략 …]\n{0}", text.slice(-30000));
  return { title: t("화면: {0}", label), text };
}

let screenEl: HTMLElement | null = null;
let screenTimer: number | undefined;

/** The indicator: what the AI would see right now. */
function paintScreen() {
  if (!screenEl) return;
  const on = screenShareOn();
  const scr = on ? screenText() : null;
  screenEl.classList.toggle("off", !on);
  screenEl.textContent = !on ? t("👁 화면 공유 꺼짐") : scr ? t("👁 {0} 보는 중", scr.title.replace(t("화면: {0}", ""), "")) : t("👁 볼 화면 없음");
  screenEl.title = on ? t("질문을 보낼 때 지금 보고 있는 ESS 화면(로그 화면이면 줄 번호 포함)을 Claude Code 에게 같이 보냅니다. 누르면 잠시 끕니다.") : t("눌러서 다시 켭니다");
}

/** Add text (a report, log lines…) to the next question and open the drawer. */
export function attachToAi(title: string, text: string) {
  if (!text.trim()) return toast(t("붙일 내용이 없습니다"), "err");
  pending = [...pending.filter((a) => a.title !== title), { title, text }];
  if (!open) toggleAi(true);
  else paint();
}

// ---- consent ------------------------------------------------------------------------

/** What is sent, said plainly. Resolves true when the user agrees. */
export async function consentDialog(): Promise<boolean> {
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, t("이 창은 이 PC에 설치된 Claude Code 를 그대로 실행해 질문을 보냅니다. ESS 는 로그인 정보나 토큰을 읽거나 저장하지 않습니다.")),
    h("div", { class: "callout" }, h("b", {}, t("Anthropic 으로 전송되는 것")),
      h("ul", { class: "ai-list" },
        h("li", {}, t("내가 쓴 질문과 이전 대화 내용")),
        h("li", {}, t("내가 직접 첨부한 것 (보안 리포트, 로그 일부)")),
        h("li", {}, t("질문할 때 내가 보고 있는 ESS 화면의 글자 (터미널이면 화면 아래쪽, 로그면 줄 번호 포함). 입력창 아래의 \"👁 … 보는 중\"을 누르면 끌 수 있습니다")))),
    h("div", { class: "callout" }, h("b", {}, t("보내기 전에 가려지는 것")),
      h("ul", { class: "ai-list" },
        h("li", {}, t("보관 중인 sudo·로그인 비밀번호, 개인키 본문, 흔한 API 키 모양 (자동으로 [hidden] 처리)")),
        h("li", {}, t("그 밖의 민감한 내용이 로그에 섞여 있을 수 있으니 첨부 전에 한 번 확인하세요")))),
    h("div", { class: "callout warn" }, h("b", {}, t("할 수 없는 것")),
      h("div", { style: "margin-top:4px" }, t("Claude Code 는 기본적으로 조언만 합니다. 서버 명령 실행은 서버별로 따로 켜야 하고, 이 PC 의 파일은 읽을 수 없습니다. 답은 틀릴 수 있으니, 제안된 명령은 이해한 뒤에 직접 실행하세요."))),
    h("div", { class: "muted", style: "font-size:12px" }, t("대화는 암호화된 볼트에만 저장됩니다 (설정에서 끄거나 삭제할 수 있음). 사용량은 본인의 Claude 구독/계정에서 차감됩니다.")));
  return (await modal(t("Claude Code 켜기"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("이해했고 사용합니다"), kind: "primary" }])) === 1;
}

/** Turn the helper on (after consent) or off. Returns the resulting state. */
export async function setAiEnabled(on: boolean): Promise<boolean> {
  const ov = getOv();
  if (!ov) return false;
  const known = (ov.settings.ai_ack_enable ?? 0) >= ACK_ENABLE;
  if (on && !known && !(await consentDialog())) return false;
  try {
    await api.updateSettings({ ...ov.settings, ai_enabled: on, ai_ack_enable: on ? ACK_ENABLE : ov.settings.ai_ack_enable ?? 0 });
    ov.settings.ai_enabled = on;
    if (on) ov.settings.ai_ack_enable = ACK_ENABLE;
  } catch (e) {
    toast(errText(e), "err");
    return !on;
  }
  if (!on) {
    for (const sid of execServers) void api.aiExecSet(sid, false).catch(() => {});
    execServers = [];
    if (busyId && busyId !== "exec") void api.aiCancel(busyId).catch(() => {});
    abortExec = true;
    if (open) toggleAi(false);
  } else {
    status = null;
  }
  repaintAi();
  return on;
}

// ---- drawing ------------------------------------------------------------------------

function head(extra: Node[] = []): HTMLElement {
  return h("div", { class: "ai-head" },
    h("b", {}, "Claude Code"),
    h("span", { class: "spacer" }),
    ...extra,
    h("button", { class: "btn small ghost", type: "button", title: t("닫기"), onclick: () => toggleAi(false) }, "✕"));
}

function paint() {
  if (!drawer || !open) return;
  const ov = getOv();
  clear(drawer);
  if (!ov) return;
  if (!ov.settings.ai_enabled) {
    drawer.append(head(), h("div", { class: "ai-body" },
      h("p", {}, t("서버 관리 중 막히는 것을 바로 물어볼 수 있는 도우미입니다. 내 PC의 Claude Code 를 그대로 사용합니다.")),
      h("ul", { class: "ai-list" },
        h("li", {}, t("보안 리포트·로그·터미널 화면을 붙여서 물어보기")),
        h("li", {}, t("답에 나온 명령은 복사하거나 터미널에 입력해 두기 (실행은 직접)")),
        h("li", {}, t("대화 기록은 암호화된 볼트에 저장"))),
      h("button", { class: "btn primary", type: "button", onclick: () => void setAiEnabled(true) }, t("켜기…"))));
    return;
  }
  if (!status) {
    drawer.append(head(), h("div", { class: "ai-body muted" }, t("Claude Code 를 확인하는 중…")));
    if (!checking) void check();
    return;
  }
  if (!status.available) return void paintSetup(drawer, false);
  if (status.logged_in === false) return void paintSetup(drawer, true);
  setupNote = "";
  paintChat(drawer, ov, status);
}

async function check() {
  checking = true;
  try {
    status = await api.aiStatus();
  } catch (e) {
    toast(errText(e), "err");
    status = { available: false, version: null, logged_in: null, auth_method: null, api_key_env: false, platform: "" };
  }
  checking = false;
  try { execServers = await api.aiExecServers(); } catch { execServers = []; }
  if (status.available && status.logged_in !== false) void loadChats();
  paint();
}

async function loadChats() {
  try { chats = await api.chatList(); } catch { chats = []; }
  if (open && status?.available) paintSelect();
}

function cmdRow(label: string, command: string): HTMLElement {
  return h("div", { class: "ai-cmd" },
    h("div", { class: "muted", style: "font-size:12px" }, label),
    h("div", { class: "ai-cmdline" }, h("code", {}, command), h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText(command, t("복사했습니다")) }, t("복사"))));
}

// ---- sign-in and install, started from the setup screen ----------------------------------------
/** What the setup screen is doing right now. */
let setupBusy: "login" | "install" | null = null;
/** What `claude auth login` printed (the address to open by hand, for example). */
let loginLines: string[] = [];
/** Why the last attempt did not finish. */
let setupNote = "";
let installTimer: number | null = null;

async function startLogin() {
  if (setupBusy) return;
  setupBusy = "login";
  loginLines = [];
  setupNote = "";
  paint();
  let un: (() => void) | null = null;
  try { un = await events.onAiLogin((l) => { loginLines.push(l); paint(); }); } catch { /* the lines are only a convenience */ }
  let end: string = "failed";
  try { end = await api.aiLogin(); } catch (e) { setupNote = errText(e); }
  un?.();
  setupBusy = null;
  if (end === "cancelled") setupNote = t("로그인을 취소했습니다.");
  else if (end === "timed_out") setupNote = t("5분 안에 로그인이 끝나지 않아 멈췄습니다. 다시 시도하세요.");
  else if (end !== "done" && !setupNote) setupNote = t("로그인이 끝나지 않았습니다. 터미널에서 직접 `claude auth login` 을 실행해 보세요.");
  status = null; // look again: a finished sign-in turns this screen into the chat
  paint();
}

function stopInstallWatch() {
  if (installTimer !== null) { clearInterval(installTimer); installTimer = null; }
}

async function startInstall() {
  if (setupBusy) return;
  let cmd = "";
  try { cmd = await api.aiInstallCommand(); } catch (e) { return void toast(errText(e), "err"); }
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, t("Claude 가 안내하는 설치 명령을 새 PowerShell 창에서 실행합니다. 아래 명령 그대로이고, 다른 것은 실행하지 않습니다.")),
    h("pre", { class: "mono snippet" }, cmd),
    h("p", { class: "muted", style: "font-size:13px" }, t("인터넷에서 받은 스크립트를 실행하는 명령입니다. 창에서 진행 상황이 보이고, 닫으면 중단됩니다. 끝나면 이 창이 자동으로 확인합니다.")));
  if ((await modal(t("Claude Code 설치"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("PowerShell 에서 설치"), kind: "primary" }])) !== 1) return;
  try { await api.aiInstallOpen(cmd); } catch (e) { setupNote = errText(e); return paint(); }
  setupBusy = "install";
  setupNote = "";
  paint();
  const t0 = Date.now();
  stopInstallWatch();
  installTimer = window.setInterval(async () => {
    let s: AiStatus | null = null;
    try { s = await api.aiStatus(); } catch { /* try again */ }
    if (s?.available) {
      stopInstallWatch(); setupBusy = null; status = s; execServers = []; paint();
      if (s.logged_in !== false) void check();
    } else if (Date.now() - t0 > 10 * 60 * 1000) {
      stopInstallWatch(); setupBusy = null;
      setupNote = t("설치가 확인되지 않았습니다. PowerShell 창의 메시지를 확인하세요.");
      paint();
    }
  }, 3000);
}

function paintSetup(into: HTMLElement, installed: boolean) {
  const plat = status?.platform ?? "";
  const rows: HTMLElement[] = [];
  if (!installed) {
    if (plat === "windows") {
      rows.push(cmdRow("PowerShell", "irm https://claude.ai/install.ps1 | iex"), cmdRow(t("또는 WinGet"), "winget install Anthropic.ClaudeCode"));
    } else {
      rows.push(cmdRow(t("터미널"), "curl -fsSL https://claude.ai/install.sh | bash"));
    }
  }
  rows.push(cmdRow(installed ? t("터미널에서 로그인") : t("설치 후 로그인"), "claude auth login"));
  const canInstall = !installed && plat === "windows";
  const action: HTMLElement[] = [];
  if (setupBusy === "login") {
    action.push(h("div", { class: "callout" }, t("브라우저가 열립니다. 로그인을 마치면 이 창이 자동으로 바뀝니다.")));
    if (loginLines.length) action.push(h("pre", { class: "mono snippet", style: "max-height:140px;overflow:auto;white-space:pre-wrap;word-break:break-all" }, loginLines.map((l) => (l.length > 110 ? l.slice(0, 110) + t("… (전체는 '주소 복사')") : l)).join("\n")));
    const url = loginLines.map((l) => l.match(/https?:\/\/\S+/)?.[0]).find((u) => !!u);
    action.push(h("div", { class: "toolbar" },
      url ? h("button", { class: "btn", type: "button", onclick: () => void copyText(url, t("주소를 복사했습니다")) }, t("주소 복사")) : null,
      h("button", { class: "btn ghost", type: "button", onclick: () => void api.aiLoginCancel().catch(() => {}) }, t("로그인 취소"))));
    if (url) action.push(h("p", { class: "muted", style: "font-size:12px" }, t("브라우저가 열리지 않았다면 위 주소를 복사해 직접 여세요. 다만 그 주소로 로그인하면 화면에 코드가 나오는데, ESS 는 코드를 받지 않습니다. 그때는 '로그인 취소' 후 PowerShell 에서 claude auth login 을 직접 실행하세요.")));
  } else if (setupBusy === "install") {
    action.push(h("div", { class: "callout" }, t("PowerShell 창에서 설치가 진행 중입니다. 끝나면 이 창이 자동으로 확인합니다.")));
    action.push(h("div", { class: "toolbar" }, h("button", { class: "btn ghost", type: "button", onclick: () => { stopInstallWatch(); setupBusy = null; paint(); } }, t("기다리지 않기"))));
  } else if (installed || canInstall) {
    action.push(h("div", { class: "toolbar" }, installed
      ? h("button", { class: "btn primary", type: "button", onclick: () => void startLogin() }, t("로그인 시작"))
      : h("button", { class: "btn primary", type: "button", onclick: () => void startInstall() }, t("설치 시작"))));
  }
  if (setupNote) action.push(h("div", { class: "callout warn" }, setupNote));
  into.append(head(), h("div", { class: "ai-body" },
    h("div", { class: "callout warn" }, installed ? t("Claude Code 는 설치돼 있지만 아직 로그인하지 않았습니다.") : t("이 PC에서 Claude Code 를 찾지 못했습니다.")),
    h("p", { class: "muted", style: "font-size:13px" }, t("ESS 는 내 PC의 Claude Code 를 그대로 실행할 뿐, 로그인과 요금은 Claude 쪽에서 처리됩니다. 아래 버튼으로 바로 진행하거나, 명령을 터미널(PowerShell)에서 직접 실행해도 됩니다.")),
    ...action,
    h("div", { class: "muted", style: "font-size:12px;margin:10px 0 2px" }, t("직접 하려면")),
    ...rows,
    plat === "windows" ? h("p", { class: "muted", style: "font-size:12px" }, installed ? t("Windows 에서는 설치 프로그램(claude.exe)으로 설치한 Claude Code 만 지원합니다 (npm 으로 설치한 .cmd 는 안 됩니다).") : t("Windows 에서는 위 방법으로 설치되는 claude.exe 만 지원합니다 (npm 으로 설치한 .cmd 는 안 됩니다).")) : null,
    h("div", { class: "toolbar", style: "margin-top:12px" },
      h("button", { class: "btn primary", type: "button", onclick: () => { setupNote = ""; status = null; paint(); } }, t("다시 확인")),
      h("button", { class: "btn ghost", type: "button", onclick: () => void setAiEnabled(false) }, t("끄기")))));
}

let selectEl: HTMLSelectElement | null = null;
let msgsEl: HTMLElement | null = null;
let chipsEl: HTMLElement | null = null;
let inputEl: HTMLTextAreaElement | null = null;
let sendBtn: HTMLButtonElement | null = null;
let limitEl: HTMLElement | null = null;
let hintEl: HTMLElement | null = null;

function fmtPct(w: AiWindow): string {
  return `${Math.round(w.utilization * 100)}%`;
}

function paintLimits() {
  if (!limitEl) return;
  clear(limitEl);
  const badge = (label: string, w: AiWindow | null) => {
    if (!w) return null;
    const cls = w.utilization >= 0.9 ? "bad" : w.utilization >= 0.7 ? "warn" : "";
    const reset = w.resets_at ? t(" · {0} 에 초기화", fmtDateTime(w.resets_at)) : "";
    return h("span", { class: `ai-lim ${cls}`, title: t("{0} 사용 한도의 {1}{2}", label, fmtPct(w), reset) }, `${label} ${fmtPct(w)}`);
  };
  const a = badge(t("5시간"), limits.five_hour);
  const b = badge(t("7일"), limits.seven_day);
  if (a || b) limitEl.append(h("span", { class: "muted", style: "font-size:12px" }, t("사용량")), ...[a, b].filter((x): x is HTMLElement => !!x));
  if (limits.status === "rejected") limitEl.append(h("span", { class: "ai-lim bad" }, t("한도 도달")));
}

function paintSelect() {
  if (!selectEl) return;
  clear(selectEl);
  selectEl.append(h("option", { value: "" }, t("＋ 새 대화")));
  const known = chats.some((c) => c.id === cur.id);
  if (!known && cur.messages.length) selectEl.append(h("option", { value: cur.id, selected: true }, cur.title || t("(제목 없음)")));
  for (const c of chats) selectEl.append(h("option", { value: c.id, selected: c.id === cur.id }, t("{0} · 메시지 {1}개", c.title || t("(제목 없음)"), c.count)));
  if (!cur.messages.length) selectEl.value = "";
}

function paintChat(into: HTMLElement, ov: Overview, st: AiStatus) {
  const warns: Node[] = [];
  if (st.api_key_env) warns.push(h("div", { class: "callout warn ai-warn" }, t("환경변수 ANTHROPIC_API_KEY 가 설정돼 있습니다. Claude Code 가 구독 대신 이 키로 동작하면 API 요금이 청구될 수 있습니다.")));
  else if (st.auth_method && /api|key/i.test(st.auth_method)) warns.push(h("div", { class: "callout warn ai-warn" }, t("Claude Code 가 API 키로 인증돼 있어 사용량만큼 과금됩니다.")));

  selectEl = h("select", { class: "ai-select", onchange: () => void switchChat(selectEl!.value) });
  limitEl = h("div", { class: "ai-limits" });
  msgsEl = h("div", { class: "ai-msgs" });
  chipsEl = h("div", { class: "ai-chips" });
  hintEl = h("div", { class: "ai-hint muted" });
  inputEl = h("textarea", { class: "ai-input", rows: 3, placeholder: t("물어볼 내용… (Enter 전송 · Shift+Enter 줄바꿈)"), spellcheck: false });
  inputEl.value = draft;
  inputEl.addEventListener("input", () => { draft = inputEl!.value; });
  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      void send();
    }
  });
  sendBtn = h("button", { class: "btn primary", type: "button", onclick: () => (busyId === "exec" ? (abortExec = true) : busyId ? void api.aiCancel(busyId) : void send()) }, busyId ? t("■ 중지") : t("보내기"));

  into.append(
    head([
      h("button", { class: "btn small ghost", type: "button", title: t("이 대화 삭제"), onclick: () => void deleteCurrent() }, "🗑"),
    ]),
    h("div", { class: "ai-sub" }, selectEl, limitEl),
    execEl = h("div", { class: "ai-exec" }),
    ...warns,
    msgsEl,
    chipsEl,
    h("div", { class: "ai-composer" }, inputEl,
      h("div", { class: "ai-actions" },
        screenEl = h("button", { class: "ai-screen", type: "button", onclick: () => { setScreenShare(!screenShareOn()); paintScreen(); } }),
        hintEl,
        h("span", { class: "spacer" }),
        sendBtn)));
  paintSelect();
  paintLimits();
  paintScreen();
  window.clearInterval(screenTimer);
  screenTimer = window.setInterval(() => (open ? paintScreen() : window.clearInterval(screenTimer)), 1000);
  paintChips();
  paintMsgs();
  paintExec();
  if (ov.settings.ai_model) hintEl.textContent = t("모델 {0}", ov.settings.ai_model);
  if (!chats.length && !checking) void loadChats();
}

function paintChips() {
  if (!chipsEl) return;
  clear(chipsEl);
  for (const a of pending) {
    chipsEl.append(h("span", { class: "ai-chip", title: t("{0}자", a.text.length.toLocaleString()) },
      `📎 ${a.title}`,
      h("button", { class: "ai-x", type: "button", title: t("빼기"), onclick: () => { pending = pending.filter((p) => p !== a); paintChips(); } }, "×")));
  }
}

function pasteCode(code: string) {
  const go = () => {
    const onSwitch = !!document.querySelector(".shell .main .switch-area");
    if (!(onSwitch ? pasteToSwitchTerminal(code) : pasteToActiveTerminal(code))) toast(t("열려 있는 터미널이 없습니다"), "err");
    else toast(t("터미널에 입력했습니다 — Enter 는 직접 누르세요"));
  };
  if (!code.includes("\n")) return go();
  void modal(t("여러 줄을 터미널에 입력"), h("div", {},
    h("p", { style: "margin-top:0" }, t("여러 줄입니다. 서버에 따라 줄바꿈마다 바로 실행될 수 있으니 내용을 확인하세요.")),
    h("pre", { class: "ai-pre" }, code)), [{ label: t("취소"), kind: "ghost" }, { label: t("입력"), kind: "primary", run: () => { go(); } }], { wide: true });
}

function msgNode(m: Msg): HTMLElement {
  if (m.kind === "exec") {
    const n = m.text.split("\n").filter((l) => l.startsWith("$ ")).length;
    return h("details", { class: "ai-msg exec" }, h("summary", {}, t("🖥 서버 명령 결과 ({0}개)", n)), h("pre", { class: "ai-pre" }, m.text));
  }
  if (m.role === "user") {
    return h("div", { class: "ai-msg user" },
      h("div", { class: "ai-text" }, m.text),
      m.attachments.length ? h("div", { class: "ai-atts" }, ...m.attachments.map((t) => h("span", { class: "ai-chip small" }, `📎 ${t}`))) : null);
  }
  const body = h("div", { class: "ai-md" });
  renderMarkdown(body, m.text, { onPaste: pasteCode });
  const foot: string[] = [];
  if (m.input_tokens || m.output_tokens) foot.push(t("입력 {0} · 출력 {1} 토큰", m.input_tokens.toLocaleString(), m.output_tokens.toLocaleString()));
  if (m.stopped) foot.push(t("중지됨"));
  return h("div", { class: "ai-msg assistant" }, body,
    m.note ? h("div", { class: "ai-note" }, m.note) : null,
    foot.length ? h("div", { class: "ai-foot muted" }, foot.join(" · "), h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText(m.text, t("답변을 복사했습니다")) }, t("복사"))) : null);
}

function paintMsgs(stick = true) {
  if (!msgsEl) return;
  const el = msgsEl;
  const nearEnd = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  clear(el);
  if (!cur.messages.length) {
    el.append(h("div", { class: "ai-empty muted" },
      h("div", {}, t("무엇이든 물어보세요.")),
      h("div", { style: "font-size:12px;margin-top:6px" }, t("예: “이 서버 보안 리포트에서 가장 급한 것부터 알려줘” — 보안 리포트·로그 화면의 ‘Claude Code 에게 묻기’ 로 내용을 붙일 수 있어요."))));
    return;
  }
  for (const m of cur.messages) el.append(msgNode(m));
  if (execLive) el.append(h("div", { class: "ai-typing muted" }, execLive));
  else if (busyId && busyId !== "exec" && !cur.messages[cur.messages.length - 1].text) el.append(h("div", { class: "ai-typing muted" }, t("답변을 만드는 중…")));
  if (stick || nearEnd) el.scrollTop = el.scrollHeight;
}

// ---- conversations ------------------------------------------------------------------

async function switchChat(id: string) {
  if (busyId) return toast(t("답변이 끝난 뒤에 바꿀 수 있습니다"), "err");
  if (!id) {
    cur = fresh();
  } else {
    try {
      const c = await api.chatGet(id);
      if (c) cur = { id: c.id, title: c.title, created: c.created, messages: c.messages.map((m) => ({ ...m })) };
    } catch (e) {
      toast(errText(e), "err");
    }
  }
  paintSelect();
  paintMsgs();
}

async function deleteCurrent() {
  if (busyId) return;
  if (!cur.messages.length) return;
  const ok = await modal(t("대화 삭제"), h("p", { style: "margin:0" }, t("“{0}” 대화를 삭제합니다. 되돌릴 수 없습니다.", cur.title || t("제목 없음"))), [{ label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" }]);
  if (ok !== 1) return;
  try { await api.chatDelete(cur.id); } catch (e) { return void toast(errText(e), "err"); }
  cur = fresh();
  await loadChats();
  paintSelect();
  paintMsgs();
}

async function persist() {
  const ov = getOv();
  if (!ov?.settings.ai_save_history) return;
  const messages = cur.messages.filter((m) => m.text.trim()).map(({ role, text, at, attachments, input_tokens, output_tokens, kind }) => ({ role, text, at, attachments, input_tokens, output_tokens, kind }));
  if (!messages.length) return;
  const chat: Chat = { id: cur.id, title: cur.title, created: cur.created, updated: Math.floor(Date.now() / 1000), messages };
  try {
    await api.chatSave(chat);
    await loadChats();
  } catch (e) {
    toast(t("대화를 저장하지 못했습니다: {0}", errText(e)), "err");
  }
}

// ---- running commands for the AI ----------------------------------------------------

/** The page in front: the practice pages (🧪 샌드박스) must not offer the real servers to the AI. */
let aiView = "";
let execShown = "";
export function setAiView(v: string) {
  aiView = v;
  // repaint only when what is offered changed (the page changed, or a sandbox came or went)
  if (open && execChoices().map((x) => x.id).join(",") + "|" + v !== execShown) paintExec();
}

/** Servers the AI could be given (jump hosts are for passing through, not for working on).
 * On the 🧪 샌드박스 pages: only the sandboxes' own servers, and nothing on the simulated-switch page. */
function execChoices(): { id: string; name: string }[] {
  if (aiView === "netlab") return [];
  const ov = getOv();
  const only = aiView === "sandbox" ? new Set((ov?.sandboxes ?? []).map((s) => s.server_id)) : null;
  return (ov?.servers ?? []).filter((x) => !x.jump_only && !x.ask_login && (!only || only.has(x.id))).map((x) => ({ id: x.id, name: x.name }));
}

function paintExec() {
  if (!execEl) return;
  clear(execEl);
  const list = execChoices();
  execShown = list.map((x) => x.id).join(",") + "|" + aiView;
  if (!list.length) {
    if (aiView === "sandbox") execEl.append(h("div", { class: "muted small" }, t("샌드박스를 시작하면 여기서 Claude Code 가 그 샌드박스에서 명령을 실행하게 할 수 있습니다.")));
    return;
  }
  if (!list.some((x) => x.id === execTarget)) execTarget = list.find((x) => x.id === activeServerId())?.id ?? list[0].id;
  const on = execServers.includes(execTarget);
  const name = list.find((x) => x.id === execTarget)?.name ?? "";
  const sel = h("select", { class: "ai-select", disabled: !!busyId, onchange: async () => {
    if (execServers.includes(execTarget)) { await api.aiExecSet(execTarget, false).catch(() => {}); execServers = await api.aiExecServers().catch(() => []); }
    execTarget = sel.value;
    paintExec();
  } }, ...list.map((x) => h("option", { value: x.id, selected: x.id === execTarget }, x.name))) as HTMLSelectElement;
  const box = h("input", { type: "checkbox", checked: on, disabled: !!busyId, onchange: async () => {
    try {
      if (box.checked) {
        if ((getOv()?.settings.ai_ack_exec ?? 0) < ACK_EXEC) {
          if (!(await execConsent(name))) { box.checked = false; return; }
          void remember("ai_ack_exec", ACK_EXEC);
        }
        await api.aiExecSet(execTarget, true);
      } else {
        await api.aiExecSet(execTarget, false);
      }
    } catch (e) {
      box.checked = !box.checked;
      toast(errText(e), "err");
    }
    execServers = await api.aiExecServers().catch(() => []);
    paintExec();
  } }) as HTMLInputElement;
  execEl.append(
    h("label", { class: "ai-exec-row", title: t("켜면 Claude Code 가 이 서버에서 명령을 실행해 달라고 요청할 수 있습니다. 읽기 전용 명령만 자동 실행되고, 그 밖의 것은 매번 승인을 받습니다. 잠그거나 종료하면 꺼집니다.") },
      box, h("span", {}, t("Claude Code 가 서버에서 명령 실행")), sel));
}

async function execConsent(server: string): Promise<boolean> {
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, t("Claude Code 가 서버 “{0}” 에서 명령을 실행해 달라고 요청할 수 있게 합니다. Claude Code 가 직접 실행하는 것은 아니고, 요청을 ESS 가 받아 아래 규칙대로 처리합니다.", server)),
    h("div", { class: "callout" }, h("b", {}, t("자동으로 실행되는 것")),
      h("div", { style: "margin-top:4px" }, t("정해진 읽기 전용 명령만 (df, free, ss, journalctl, systemctl status, ufw status, /var/log·/etc 파일 읽기 등). 셸 기호(; && > $() 등)가 들어 있으면 자동 실행되지 않습니다."))),
    h("div", { class: "callout warn" }, h("b", {}, t("매번 승인을 받는 것")),
      h("div", { style: "margin-top:4px" }, t("그 밖의 모든 명령. 정확한 명령이 창에 뜨고 ‘실행’ 을 눌러야만 실행됩니다. 승인은 그 명령 한 번에만 적용되며 ‘앞으로 전부 허용’ 같은 옵션은 없습니다. sudo·삭제·재시작·방화벽/SSH 변경은 빨간색으로 경고합니다."))),
    h("div", { class: "callout bad" }, h("b", {}, t("아예 실행하지 않는 것")),
      h("div", { style: "margin-top:4px" }, t("시스템 폴더 통째 삭제, 디스크 포맷·직접 쓰기, 여러 줄 스크립트, 옵션 붙은 sudo 등."))),
    h("ul", { class: "ai-list muted" },
      h("li", {}, t("명령 결과(비밀번호·키·해시는 가림)가 Anthropic 으로 전송됩니다.")),
      h("li", {}, t("실행한 명령과 거부한 명령은 모두 방화벽 화면의 변경 기록에 남습니다.")),
      h("li", {}, t("이 설정은 앱을 잠그거나 종료하면 꺼집니다. 한 질문에서는 명령을 한 번만 실행하고, 더 확인할 것이 있으면 직접 이어서 물어봅니다."))));
  return (await modal(t("Claude Code 명령 실행 켜기"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("이해했고 켭니다"), kind: "primary" }], { wide: true })) === 1;
}

/** The dialog for a command that needs the user's say. Resolves to the sudo password (or null) when approved, `false` when refused. */
async function approval(serverId: string, p: PlannedCommand): Promise<{ sudo: string | null } | false> {
  const server = getOv()?.servers.find((x) => x.id === serverId);
  const kept = (getOv()?.sudo_servers ?? []).includes(serverId);
  const needPw = p.root && !kept && server?.user !== "root";
  const pw = needPw ? (h("input", { type: "password", autocomplete: "off", placeholder: t("이번 한 번만 사용합니다") }) as HTMLInputElement) : null;
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, t("Claude Code 가 서버 “{0}” 에서 아래 명령을 실행하려고 합니다.", server?.name ?? "")),
    h("pre", { class: "ai-pre" }, p.command),
    p.level === "danger" ? h("div", { class: "callout bad" }, t("⚠ 위험: {0}", p.reason)) : h("div", { class: "callout" }, p.reason),
    p.root ? h("div", { class: "callout warn" }, t("관리자(sudo) 권한으로 실행합니다. 줄 전체가 root 로 실행됩니다.")) : null,
    pw ? field(t("sudo 비밀번호"), pw) : null,
    h("div", { class: "muted", style: "font-size:12px" }, t("‘실행’ 을 눌러야만 실행됩니다. 이 승인은 이 명령 한 번에만 적용되고, 결과는 변경 기록에 남습니다.")));
  const c = await modal(t("Claude Code 명령 승인"), body, [
    { label: t("거부"), kind: "ghost" },
    { label: t("실행"), kind: p.level === "danger" ? "danger" : "primary", run: () => { if (pw && !pw.value) { toast(t("sudo 비밀번호를 입력하세요"), "err"); return false; } } },
  ], { wide: true });
  return c === 1 ? { sudo: pw?.value || null } : false;
}

interface Result {
  command: string;
  how: string;
  out: ExecOut | null;
  text: string;
}

async function runPlan(serverId: string, plan: PlannedCommand[], myGen: number): Promise<Result[]> {
  const results: Result[] = [];
  for (const p of plan) {
    if (abortExec || gen !== myGen) break;
    if (p.level === "blocked") {
      results.push({ command: p.command, how: t("실행하지 않음"), out: null, text: t("실행할 수 없는 명령입니다: {0}", p.reason) });
      continue;
    }
    let approved = false;
    let sudo: string | null = null;
    if (p.level !== "auto") {
      execLive = t("승인을 기다리는 중…");
      paintMsgs();
      const a = await approval(serverId, p);
      if (gen !== myGen) break;
      if (!a) {
        await api.aiExecDeny(serverId, p.command).catch(() => {});
        results.push({ command: p.command, how: t("사용자가 거부함"), out: null, text: t("사용자가 이 명령의 실행을 거부했습니다. 다른 방법을 제안하거나 이유를 물어보세요.") });
        continue;
      }
      approved = true;
      sudo = a.sudo;
    }
    execLive = t("서버에서 실행 중: {0}", p.command.length > 70 ? p.command.slice(0, 70) + "…" : p.command);
    paintMsgs();
    const how = approved ? t("승인 후 실행") : t("자동 실행");
    try {
      const out = await api.aiExecRun(serverId, p.command, approved, sudo);
      results.push({ command: p.command, how, out, text: out.output });
    } catch (e) {
      results.push({ command: p.command, how: t("실행 실패"), out: null, text: errText(e) });
    }
  }
  execLive = "";
  return results;
}

function formatResults(server: string, results: Result[]): string {
  const parts = results.map((r) => {
    const meta = r.out ? `${r.how} · ${r.out.timed_out ? t("시간 제한") : r.out.ran ? (r.out.no_match ? t("일치하는 결과 없음 (grep 종료 코드 1, 오류 아님)") : t("종료 코드 {0}", r.out.code ?? "?")) : t("실행하지 못함")}${r.out.truncated ? t(" · 가운데 생략") : ""}` : r.how;
    return `$ ${r.command}\n(${meta})\n${r.text.trim() ? r.text : t("(출력 없음)")}`;
  });
  return t("[서버 명령 실행 결과 — {0}]\n\n{1}", server, parts.join("\n\n"));
}

// ---- asking -------------------------------------------------------------------------

function applyLimits(e: Extract<AiEvent, { t: "limits" }>) {
  limits = { five_hour: e.five_hour ?? limits.five_hour, seven_day: e.seven_day ?? limits.seven_day, status: e.status ?? limits.status };
  writeLimits();
  paintLimits();
}

const now = () => Math.floor(Date.now() / 1000);

function historyOf(msgs: Msg[]) {
  return msgs.filter((m) => m.text.trim()).map((m) => ({ role: m.role, text: m.text }));
}

/** One question to the AI; streams the answer into a new assistant message. */
async function answerTurn(question: string, atts: Attach[], history: { role: string; text: string }[], execServerId: string | null): Promise<{ answer: Msg; failure: string; stopped: boolean }> {
  const answer: Msg = { role: "assistant", text: "", at: now(), attachments: [], input_tokens: 0, output_tokens: 0, kind: "" };
  cur.messages.push(answer);
  const id = `q${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
  busyId = id;
  if (sendBtn) sendBtn.textContent = t("■ 중지");
  paintMsgs();
  let failure = "";
  let raf = 0;
  const redraw = () => {
    raf = 0;
    paintMsgs(false);
  };
  const un = await events.onAi(id, (ev) => {
    if (ev.t === "text") {
      answer.text += ev.text;
      if (!raf) raf = requestAnimationFrame(redraw);
    } else if (ev.t === "usage") {
      answer.input_tokens = ev.input_tokens;
      answer.output_tokens = ev.output_tokens;
    } else if (ev.t === "limits") {
      applyLimits(ev);
    } else if (ev.t === "error") {
      failure = ev.message;
    } else if (ev.t === "prepared") {
      const bits: string[] = [];
      if (ev.redacted > 0) bits.push(t("비밀번호·키 {0}건을 가리고 보냈습니다", ev.redacted));
      if (ev.truncated) bits.push(t("너무 긴 내용은 일부만 보냈습니다"));
      if (bits.length) answer.note = bits.join(" · ");
    }
  });
  let stopped = false;
  try {
    const r = await api.aiAsk({ id, question, history, attachments: atts, exec_server_id: execServerId });
    stopped = r.cancelled;
    if (r.failed && !failure) failure = t("답변을 받지 못했습니다.");
  } catch (e) {
    failure = errText(e);
  } finally {
    un();
    if (raf) cancelAnimationFrame(raf);
  }
  busyId = null;
  return { answer, failure, stopped };
}

async function send() {
  if (busyId || !inputEl) return;
  const question = inputEl.value.trim();
  if (!question) return;
  const myGen = gen;
  // what is on screen goes along, unless something was attached on purpose (a report, a log excerpt)
  if (screenShareOn() && !pending.length) {
    const t = screenText();
    if (t) pending = [t];
  }
  const atts = pending;
  const history = historyOf(cur.messages);
  const userMsg: Msg = { role: "user", text: question, at: now(), attachments: atts.map((a) => a.title), input_tokens: 0, output_tokens: 0, kind: "" };
  if (!cur.title) cur.title = question.replace(/\s+/g, " ").slice(0, 40);
  cur.messages.push(userMsg);
  pending = [];
  draft = "";
  inputEl.value = "";
  abortExec = false;
  paintChips();
  paintExec();

  const execId = execServers.includes(execTarget) ? execTarget : null;
  let r = await answerTurn(question, atts, history, execId);
  if (gen !== myGen) return;
  if ((r.failure || r.stopped) && !r.answer.text.trim()) {
    // nothing came back: take the question back out so the conversation stays clean, and give it back to edit
    cur.messages.splice(cur.messages.indexOf(userMsg), 2);
    pending = atts;
    draft = question;
    if (inputEl) inputEl.value = question;
    finish();
    paintChips();
    return void (r.failure && toast(r.failure, "err"));
  }
  settle(r);
  void persist();

  // The AI may ask for commands; run them (as allowed) and hand the results back, a few rounds at most.
  if (execId && !r.failure && !r.stopped) {
    const serverName = execChoices().find((x) => x.id === execId)?.name ?? "";
    for (let round = 1; ; round++) {
      let plan: PlannedCommand[] = [];
      try { plan = await api.aiExecPlan(r.answer.text); } catch { break; }
      if (!plan.length || gen !== myGen) break;
      if (round > MAX_ROUNDS) {
        r.answer.note = [r.answer.note, t("한 질문에서는 명령을 한 번만 실행합니다. 더 확인하려면 '계속'이라고 보내 주세요.")].filter(Boolean).join(" · ");
        break;
      }
      busyId = "exec";
      if (sendBtn) sendBtn.textContent = t("■ 중지");
      const results = await runPlan(execId, plan, myGen);
      if (gen !== myGen) return;
      if (!results.length) { busyId = null; break; }
      const before = historyOf(cur.messages);
      const text = formatResults(serverName, results);
      cur.messages.push({ role: "user", text, at: now(), attachments: [], input_tokens: 0, output_tokens: 0, kind: "exec" });
      paintMsgs();
      if (abortExec) { busyId = null; r.answer.note = [r.answer.note, t("중지해서 결과를 Claude Code 에게 보내지 않았습니다.")].filter(Boolean).join(" · "); break; }
      r = await answerTurn(t("위 명령 결과로 처음 질문에 답하세요: \"{0}\"\n이 결과로 답하고 끝내세요. 부족하면 무엇을 더 확인해야 하는지 말로만 알려 주세요(명령 블록은 쓰지 마세요). 다른 것을 더 조사하거나 바꾸지 마세요.", question.slice(0, 300)), [{ title: t("명령 결과"), text }], before, execId);
      if (gen !== myGen) return;
      if ((r.failure || r.stopped) && !r.answer.text.trim()) {
        cur.messages.splice(cur.messages.indexOf(r.answer), 1);
        if (r.failure) toast(r.failure, "err");
        break;
      }
      settle(r);
      void persist();
      if (r.failure || r.stopped) break;
    }
  }
  finish();
  void persist();
}

function settle(r: { answer: Msg; failure: string; stopped: boolean }) {
  if (r.stopped) r.answer.stopped = true;
  if (r.failure) r.answer.note = [r.answer.note, r.failure].filter(Boolean).join(" · ");
  paintMsgs();
}

function finish() {
  busyId = null;
  execLive = "";
  if (sendBtn) sendBtn.textContent = t("보내기");
  paintExec();
  paintMsgs();
}
