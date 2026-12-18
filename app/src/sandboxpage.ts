// 🧪 샌드박스: a throw-away Linux on this PC (WSL) to practice on, or to try a change on before it goes to a real server.
// Each sandbox also shows up in the server list, so the terminal, the security report, the firewall page… work on it as on any server.
import { api, errText, type Overview, type Sandbox, type SandboxInstalled, type ScenarioInfo, type WslStatus } from "./api";
import { isAirgap } from "./airgap";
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
let building: { name: string; step: string } | null = null;
/** Sandbox ids with an action running, and which one. */
const busy = new Map<string, string>();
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
/** The 🧪 샌드박스 menu is off until it is switched on in the settings: most people never need it. */
export function sandboxMenuOn(): boolean {
  try { return localStorage.getItem(MENU_KEY) === "1"; } catch { return false; }
}
export function setSandboxMenuOn(on: boolean) {
  try { localStorage.setItem(MENU_KEY, on ? "1" : "0"); } catch { /* private mode: stays for this run only */ }
  window.dispatchEvent(new Event("ess-menu-changed"));
}

/** How many sandboxes are running, for the language-change and quit warnings. */
export const sandboxRunning = () => installed.filter((i) => i.running).length;

async function refreshState() {
  try { wsl = await api.sandboxStatus(); } catch { wsl = { state: "error", version: "", can_name_install: false, detail: "" }; }
  try { installed = wsl.state === "ready" ? await api.sandboxInstalled() : []; } catch { installed = []; }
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
      h("div", { class: "muted" }, t("연습용 리눅스를 이 PC 안에 만들어 두고, 설정을 바꿔 보거나 보안 리포트를 연습합니다. 실제 서버에는 영향이 없습니다.")),
      h("div", { class: "sbx-actions" },
        h("button", { class: "btn primary", disabled: !ready || !!building, title: ready ? "" : t("먼저 WSL 이 준비되어야 합니다"), onclick: () => void createDialog() }, t("＋ 새 샌드박스")),
        wsl?.state === "ready" ? h("span", { class: "chip", title: wsl.detail }, wsl.version ? `WSL ${wsl.version}` : "WSL") : null,
        h("button", { class: "btn small ghost", title: t("WSL 상태를 다시 확인합니다"), onclick: () => void refreshState().then(paint) }, t("↻ 새로고침"))));
    if (wsl === null) banner.append(h("div", { class: "callout" }, t("WSL 상태를 확인하는 중…")));
    else if (wsl.state !== "ready") banner.append(wslHelp(wsl));
    else if (isAirgap()) banner.append(h("div", { class: "callout" }, t("폐쇄망 모드: 인터넷에서 내려받지 않고, 미리 받아 둔 이미지 파일(.tar)로만 만듭니다.")));
    if (building) {
      listEl.append(h("div", { class: "sbx-card building" }, h("div", { class: "sbx-name" }, `⏳ ${building.name}`), h("div", { class: "muted" }, stepText(building.step))));
    }
    const list = [...(ov.sandboxes ?? [])].sort((a, b) => a.created_at - b.created_at);
    if (list.length === 0 && !building) {
      listEl.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, t("아직 샌드박스가 없습니다"))), h("p", {}, t("＋ 새 샌드박스로 연습용 리눅스를 만드세요. 만들 때 연습할 문제(시나리오)를 골라 심을 수도 있습니다.")))));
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
  const box = h("div", { class: "callout warn" });
  if (w.state === "missing") {
    box.append(h("p", {}, h("b", {}, t("이 PC에서는 WSL 을 쓸 수 없습니다"))),
      h("p", {}, t("샌드박스는 WSL(Windows 의 리눅스 기능)이 있는 Windows PC 에서만 쓸 수 있습니다.")));
  } else {
    box.append(h("p", {}, h("b", {}, t("WSL 이 문제를 알려 왔습니다"))), w.detail ? h("pre", { class: "mono small" }, w.detail) : h("span", {}));
  }
  const steps = h("ol", {},
    h("li", {}, t("관리자 권한 PowerShell 에서 wsl --install 을 실행합니다 (Windows 기능 'Linux용 Windows 하위 시스템'과 '가상 머신 플랫폼'이 켜집니다).")),
    h("li", {}, t("PC 를 다시 시작합니다. BIOS 에서 가상화(Intel VT-x / AMD-V)가 꺼져 있으면 켭니다.")),
    h("li", {}, t("여기서 ↻ 새로고침을 누릅니다.")));
  box.append(h("p", {}, t("준비하는 방법")), steps);
  const offline = h("details", {}, h("summary", {}, t("인터넷이 안 되는 PC (폐쇄망) 에서 준비하기")),
    h("ol", {},
      h("li", {}, t("인터넷이 되는 PC 에서 github.com/microsoft/WSL 의 Releases 에서 최신 wsl.<버전>.x64.msi 를 받습니다 (예전 wsl_update_x64.msi 는 쓰지 마세요).")),
      h("li", {}, t("같은 PC 에서 쓸 리눅스 이미지(.tar)도 만들어 둡니다. sshd 와 sudo 가 들어 있어야 합니다.")),
      h("li", {}, t("폐쇄망 PC 에서 관리자 PowerShell 로 dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart 와 dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart 를 실행하고 재부팅합니다.")),
      h("li", {}, t("msi 를 설치한 뒤, 여기서 ↻ 새로고침을 누르고 '파일에서 가져오기'로 이미지를 고릅니다."))),
    h("button", { class: "btn small", onclick: () => void copyText("https://github.com/microsoft/WSL/releases") }, t("릴리스 주소 복사")));
  box.append(offline);
  return box;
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
    scen.length ? h("div", { class: "sbx-scen" }, h("span", { class: "muted small" }, t("심어 둔 문제")), ...scen.map((x) => h("span", { class: "chip" }, x.title))) : h("div", { class: "muted small" }, t("처음 상태 그대로 (심어 둔 문제 없음)")),
    h("div", { class: "sbx-actions" },
      st.running
        ? h("button", { class: "btn small", disabled: dis, onclick: () => void act(s, t("중지하는 중…"), () => api.sandboxStop(s.id)) }, t("중지"))
        : h("button", { class: "btn small primary", disabled: dis || !st.exists || wsl?.state !== "ready", onclick: () => void act(s, t("시작하는 중…"), () => api.sandboxStart(s.id)) }, t("시작")),
      h("button", { class: "btn small", disabled: dis || !st.running, title: st.running ? t("서버 목록의 이 샌드박스로 터미널을 엽니다") : t("먼저 시작하세요"), onclick: () => nav.terminal(s.server_id) }, t("터미널")),
      h("button", { class: "btn small", disabled: dis || !st.running, title: st.running ? "" : t("먼저 시작하세요"), onclick: () => nav.report(s.server_id) }, t("보안 리포트")),
      h("button", { class: "btn small", disabled: dis || !st.exists, title: t("처음 만들었을 때의 상태로 되돌리고 시나리오를 다시 심습니다"), onclick: () => void resetIt(s) }, t("처음 상태로")),
      h("button", { class: "btn small danger", disabled: dis, onclick: () => void removeIt(s, st.exists) }, t("🗑 삭제"))));
}

function scenarioTitle(id: string): string {
  const s = known.get(id);
  return s ? pick(s.title_ko, s.title_en) : id;
}
/** Scenario titles seen so far, to name the chips of a sandbox card. */
const known = new Map<string, ScenarioInfo>();

async function act(s: Sandbox, label: string, f: () => Promise<unknown>) {
  busy.set(s.id, label);
  paint();
  try { await f(); } catch (e) { toast(errText(e), "err"); }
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
  const name = h("input", { type: "text", maxlength: "60", value: t("연습 {0}", (ov.sandboxes?.length ?? 0) + 1), spellcheck: false }) as HTMLInputElement;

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
    scenBtn.textContent = chosen.size ? t("시나리오 ({0}개 선택)", chosen.size) : t("시나리오 (선택 안 함 = 처음 상태)");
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
    h("div", { class: "field" }, h("span", { class: "label" }, t("연습 문제")), scenBtn, scenBox),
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
      void build(n, source, [...chosen]);
    } },
  ], { wide: true });
}

async function build(name: string, source: string, scenarios: string[]) {
  building = { name, step: "import" };
  paint();
  unlisten?.();
  let off = false;
  void api.onSandboxProgress((s) => { if (building) { building.step = s; paint(); } }).then((u) => { if (off) u(); else unlisten = u; });
  try {
    const r = await api.sandboxCreate(name, source, scenarios);
    toast(r.failed.length ? t("만들었습니다. 심지 못한 문제가 {0}개 있습니다", r.failed.length) : t("샌드박스를 만들었습니다"), r.failed.length ? "err" : "ok");
  } catch (e) {
    toast(errText(e), "err");
  }
  off = true;
  unlisten?.();
  unlisten = null;
  building = null;
  await refreshState();
  await reload();
}
