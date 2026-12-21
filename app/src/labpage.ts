// 🔀 스위치 → 리눅스 랩: practice networks made of REAL containers (Docker) inside one of the sandboxes.
//
// The routers are FRRouting (a real routing suite with an IOS-like `vtysh`), the hosts are small Alpine containers.
// Nothing here is simulated: a ping that arrives, arrived through a real kernel. The backend (`ess-ssh` lab) builds and
// checks the lab over SSH; this page only drives it.
import { api, errText, type LabCheckResult, type LabNodeState, type LabStatus, type LabTemplate, type Overview, type Sandbox } from "./api";
import { isAirgap } from "./airgap";
import { LAB_BOX, pickLabDistro } from "./labbox";
import { labMap, route, type Packet } from "./labmap";
import { t } from "./i18n";
import { clear, h, toast } from "./util";

interface Line { cmd: string; out: string; ok: boolean }

let templates: LabTemplate[] = [];
let sandboxId = "";
let status: LabStatus | null = null;
let statusErr = "";
let busy = "";
let activeNode = "";
let logs = new Map<string, Line[]>();
let history = new Map<string, string[]>();
let shellMode = new Set<string>(); // routers whose console is in `sh` instead of vtysh
let results: LabCheckResult[] | null = null;
let showSolution = false;
let packet: Packet | null = null;
let packetText = "";
let pingFrom = "";
let pingTo = "";
let goSandbox: () => void = () => {};
/** The lab Linux made or deleted on this page, until the overview is read again. */
let madeBox: Sandbox | null = null;
let goneBox = new Set<string>();
let canAuto: boolean | null = null; // can ESS make the lab Linux itself? (null = not known yet)
let autoDistro = "";
let autoTried = "";
let paint: () => void = () => {};

const lastSandbox = () => { try { return localStorage.getItem("ess.lab.sandbox") ?? ""; } catch { return ""; } };
const saveSandbox = (id: string) => { try { localStorage.setItem("ess.lab.sandbox", id); } catch { /* the choice just is not remembered */ } };

async function refresh() {
  if (!sandboxId) return;
  statusErr = "";
  try {
    status = await api.labStatus(sandboxId);
  } catch (e) {
    status = null;
    statusErr = errText(e);
  }
  const names = new Set((status?.nodes ?? []).map((n) => n.name));
  if (!names.has(activeNode)) activeNode = status?.nodes.find((n) => n.name.startsWith("pc") || n.name === "a")?.name ?? status?.nodes[0]?.name ?? "";
  paint();
}

async function work<T extends { ok: boolean; detail: string }>(what: string, f: () => Promise<T>, done?: string) {
  busy = what;
  paint();
  try {
    const r = await f();
    if (!r.ok) toast(r.detail, "err");
    else if (done) toast(done);
  } catch (e) {
    toast(errText(e), "err");
  } finally {
    busy = "";
    await refresh();
  }
}

const current = () => templates.find((x) => x.id === status?.lab) ?? null;

async function runLine(tpl: LabTemplate, node: string, line: string) {
  const isRouter = tpl.nodes.find((n) => n.name === node)?.kind === "router";
  const vtysh = isRouter && !shellMode.has(node);
  const log = logs.get(node) ?? [];
  logs.set(node, log);
  try {
    const r = await api.labExec(sandboxId, node, line, vtysh);
    log.push({ cmd: line, out: r.detail && !r.out ? r.detail : r.out, ok: r.ok });
  } catch (e) {
    log.push({ cmd: line, out: errText(e), ok: false });
  }
}

function consolePane(tpl: LabTemplate) {
  const node = activeNode;
  const def = tpl.nodes.find((n) => n.name === node);
  const isRouter = def?.kind === "router";
  const vtysh = isRouter && !shellMode.has(node);
  const screen = h("div", { class: "nl-screen", "data-lab-screen": node });
  for (const l of logs.get(node) ?? []) {
    screen.append(h("div", { class: "nl-cmd" }, `${vtysh ? `${node}#` : `${node}$`} ${l.cmd}`));
    if (l.out) screen.append(h("pre", { class: l.ok ? "nl-out" : "nl-out lab-fail" }, l.out));
  }
  const input = h("input", { class: "nl-input", type: "text", spellcheck: "false", autocomplete: "off", "aria-label": t("명령 입력") }) as HTMLInputElement;
  let hi = -1;
  input.addEventListener("keydown", async (ev) => {
    const hs = history.get(node) ?? [];
    if (ev.key === "Enter") {
      const line = input.value.trim();
      if (!line) return;
      input.value = ""; hi = -1;
      input.disabled = true;
      hs.push(line); history.set(node, hs.slice(-100));
      await runLine(tpl, node, line);
      paint();
      queueMicrotask(() => document.querySelector<HTMLInputElement>(".nl-input")?.focus());
    } else if (ev.key === "ArrowUp" && hs.length) {
      ev.preventDefault();
      hi = hi < 0 ? hs.length - 1 : Math.max(0, hi - 1);
      input.value = hs[hi];
    } else if (ev.key === "ArrowDown" && hs.length) {
      ev.preventDefault();
      hi = hi < 0 ? -1 : hi + 1;
      input.value = hi >= 0 && hi < hs.length ? hs[hi] : "";
      if (hi >= hs.length) hi = -1;
    }
  });
  const tabs = h("div", { class: "nl-tabs" }, ...tpl.nodes.map((n) =>
    h("button", { class: `btn small${n.name === node ? " primary" : " ghost"}`, "data-tab": n.name, onclick: () => { activeNode = n.name; paint(); } }, n.name)));
  const modeBtn = isRouter
    ? h("button", { class: "btn small ghost", "data-act": "mode", title: t("라우터 안의 명령(vtysh)과 리눅스 셸 중 어디에 입력할지 고릅니다"), onclick: () => { if (shellMode.has(node)) shellMode.delete(node); else shellMode.add(node); paint(); } }, vtysh ? t("vtysh (IOS 스타일)") : t("리눅스 셸"))
    : null;
  const hint = isRouter && vtysh
    ? t("vtysh 명령입니다. 여러 줄은 ; 로 이어 쓰세요. 예: configure terminal ; router ospf ; network 10.77.10.0/24 area 0 ; end")
    : t("이 컨테이너 안의 리눅스 셸입니다. 예: ip addr · ip route · ping -c 3 <주소> · traceroute <주소>");
  queueMicrotask(() => { screen.scrollTop = screen.scrollHeight; input.focus(); });
  return h("div", { class: "nl-wrap" },
    h("div", { class: "nl-console" }, h("div", { class: "lab-tabrow" }, tabs, modeBtn), screen,
      h("div", { class: "nl-row" }, h("span", { class: "nl-prompt" }, vtysh ? `${node}#` : `${node}$`), input)),
    h("div", { class: "muted small nl-keys" }, hint));
}

function nodeCard(tpl: LabTemplate, n: LabNodeState | undefined, name: string) {
  const def = tpl.nodes.find((x) => x.name === name);
  const icon = def?.kind === "router" ? "📡" : "🖥";
  const up = n?.state === "running";
  return h("div", { class: `nl-dev ${def?.kind ?? ""}${name === activeNode ? " on" : ""}`, "data-dev": name, title: t("눌러서 이 컨테이너의 콘솔을 엽니다"), onclick: () => { activeNode = name; paint(); } },
    h("div", { class: "nl-dev-name" }, `${icon} ${name} `, h("span", { class: `pill ${up ? "lab-up" : "lab-down"}` }, up ? t("켜짐") : (n?.state ?? t("없음")))),
    h("div", { class: "muted small" }, def?.note ?? ""),
    ...(n?.nets ?? []).map(([net, ip], i) => h("div", { class: "nl-line" }, `eth${i}: ${ip} (${net})`)));
}

/** The IP of `to` on the network the packet reaches it through. */
function targetIp(tpl: LabTemplate, from: string, to: string): string {
  const path = route(tpl, from, to);
  const net = path.length >= 2 ? path[path.length - 2].slice(2) : "";
  const node = tpl.nodes.find((n) => n.name === to);
  return (node?.nets.find((a) => a.net === net) ?? node?.nets[0])?.ip ?? "";
}

async function sendPacket(tpl: LabTemplate) {
  const ip = targetIp(tpl, pingFrom, pingTo);
  if (!ip) { packetText = t("서로 이어져 있지 않습니다"); packet = null; paint(); return; }
  packet = { from: pingFrom, to: pingTo, ok: null };
  packetText = `ping ${ip} …`;
  paint();
  try {
    const r = await api.labExec(sandboxId, pingFrom, `ping -c 2 -W 2 ${ip}`, false);
    const loss = /(\d+)% packet loss/.exec(r.out);
    const ok = !!loss && loss[1] !== "100";
    packet = { from: pingFrom, to: pingTo, ok };
    packetText = ok ? t("{0} → {1} ({2}) 도착했고 답이 왔습니다", pingFrom, pingTo, ip) : t("{0} → {1} ({2}) 답이 오지 않았습니다. 가는 길의 라우터에 경로가 있는지, 주소가 맞는지 살펴보세요", pingFrom, pingTo, ip);
    const lines = logs.get(pingFrom) ?? [];
    lines.push({ cmd: `ping -c 2 -W 2 ${ip}`, out: r.out || r.detail, ok });
    logs.set(pingFrom, lines);
  } catch (e) {
    packet = null;
    packetText = errText(e);
  }
  paint();
}

function mapPane(tpl: LabTemplate, states: Map<string, LabNodeState>) {
  if (!pingFrom || !tpl.nodes.some((n) => n.name === pingFrom)) pingFrom = tpl.nodes[0].name;
  if (!pingTo || !tpl.nodes.some((n) => n.name === pingTo) || pingTo === pingFrom) pingTo = tpl.nodes.find((n) => n.name !== pingFrom)?.name ?? pingFrom;
  const pick = (value: string, attr: string, on: (v: string) => void) => {
    const sel = h("select", { "data-ping": attr, "aria-label": attr === "from" ? t("보내는 쪽") : t("받는 쪽") }, ...tpl.nodes.map((n) => h("option", { value: n.name }, n.name))) as HTMLSelectElement;
    sel.value = value;
    sel.addEventListener("change", () => { on(sel.value); packet = null; packetText = ""; paint(); });
    return sel;
  };
  return h("div", { class: "lab-mapbox" },
    labMap(tpl, states, { active: activeNode, packet, onPick: (n) => { activeNode = n; paint(); } }) as unknown as HTMLElement,
    h("div", { class: "lab-ping" },
      h("span", { class: "muted small" }, t("패킷 보내 보기")),
      pick(pingFrom, "from", (v) => { pingFrom = v; }),
      h("span", {}, "→"),
      pick(pingTo, "to", (v) => { pingTo = v; }),
      h("button", { class: "btn small primary", "data-act": "ping", disabled: !!busy || pingFrom === pingTo || packet?.ok === null, onclick: () => void sendPacket(tpl) }, t("▶ 보내기")),
      packetText ? h("span", { class: `lab-pingtext ${packet?.ok === true ? "ok" : packet?.ok === false ? "bad" : ""}`, "data-ping-result": "1" }, packetText) : null));
}

function resultsPane() {
  const box = h("div", { class: "nl-results" });
  if (!results) return box;
  const ok = results.every((r) => r.pass);
  box.append(h("div", { class: `nl-summary ${ok ? "ok" : "no"}` }, ok ? t("✔ 모든 목표를 달성했습니다") : t("아직 달성하지 못한 목표가 있습니다 ({0}/{1})", results.filter((r) => r.pass).length, results.length)));
  for (const r of results) {
    box.append(h("div", { class: `nl-goal ${r.pass ? "pass" : "fail"}`, "data-goal": r.label },
      h("div", { class: "nl-goal-head" }, h("span", { class: "nl-mark" }, r.pass ? "✔" : "✖"), h("span", {}, r.label)),
      !r.pass && r.hint ? h("div", { class: "nl-hint" }, `💡 ${r.hint}`) : null,
      !r.pass && r.detail ? h("div", { class: "nl-goal-detail" }, r.detail) : null));
  }
  return box;
}

function labView(tpl: LabTemplate) {
  const states = new Map((status?.nodes ?? []).map((n) => [n.name, n]));
  const wrap = h("div", { class: "lab-run" },
    h("div", { class: "nl-head" }, h("h3", {}, tpl.title),
      h("button", { class: "btn small", "data-act": "destroy", disabled: !!busy, onclick: () => { results = null; showSolution = false; logs = new Map(); packet = null; packetText = ""; void work(t("지우는 중…"), () => api.labDestroy(sandboxId), t("랩을 지웠습니다")); } }, t("✕ 연습 끝내기"))),
    h("div", { class: "nl-story" }, tpl.story),
    h("div", { class: "nl-goals-list" }, h("b", {}, t("목표")), ...tpl.goals.map((g) => h("div", { class: "nl-line" }, `· ${g}`))),
    mapPane(tpl, states),
    h("div", { class: "nl-devs" }, ...tpl.nodes.map((n) => nodeCard(tpl, states.get(n.name), n.name))),
    consolePane(tpl),
    h("div", { class: "nl-actions" },
      h("button", { class: "btn primary", "data-act": "check", disabled: !!busy, onclick: async () => {
        busy = t("점검하는 중…"); paint();
        try { results = await api.labCheck(sandboxId, tpl.id); } catch (e) { toast(errText(e), "err"); } finally { busy = ""; paint(); }
      } }, t("▶ 점검")),
      tpl.solution.length ? h("button", { class: "btn small ghost", "data-act": "solution", onclick: () => { showSolution = !showSolution; paint(); } }, showSolution ? t("정답 숨기기") : t("정답 보기")) : null,
      h("button", { class: "btn small ghost", "data-act": "reset", disabled: !!busy, onclick: () => void work(t("처음 상태로 다시 만드는 중…"), () => api.labApply(sandboxId, tpl.id), t("처음 상태로 되돌렸습니다")) }, t("처음부터 다시"))),
    resultsPane());
  if (showSolution) {
    wrap.append(h("div", { class: "nl-solution" },
      ...tpl.solution.flatMap((s) => [h("b", {}, s.node), h("pre", {}, s.lines.join("\n"))]),
      h("button", { class: "btn small", "data-act": "apply-solution", disabled: !!busy, onclick: () => void work(t("정답을 넣는 중…"), () => api.labSolve(sandboxId, tpl.id), t("정답 설정을 넣었습니다. 점검을 눌러 보세요.")) }, t("정답을 라우터에 넣기"))));
  }
  wrap.append(h("div", { class: "lab-tips" }, h("b", {}, t("해 볼 것")), ...tpl.tips.map((x) => h("div", { class: "muted small" }, `· ${x}`)),
    h("div", { class: "muted small" }, t("직접 접속하려면 이 샌드박스의 터미널에서: sudo docker exec -it ess-lab-{0} sh (라우터는 vtysh)", activeNode || tpl.nodes[0].name))));
  return wrap;
}

function chooser() {
  return h("div", { class: "nl-list lab-choose" }, ...templates.map((x) =>
    h("div", { class: "nl-card", "data-tpl": x.id },
      h("b", {}, x.title),
      h("div", { class: "muted small" }, x.story),
      h("div", { class: "muted small" }, x.nodes.some((n) => n.kind === "router") ? t("라우터(FRRouting) 포함 · 처음에는 이미지를 받느라 몇 분 걸릴 수 있습니다") : t("작은 컨테이너만 사용")),
      h("button", { class: "btn small primary", "data-act": "start", disabled: !!busy, onclick: () => { results = null; showSolution = false; logs = new Map(); packet = null; packetText = ""; void work(t("랩을 만드는 중… (처음에는 이미지를 받느라 몇 분 걸립니다)"), () => api.labApply(sandboxId, x.id)); } }, t("시작")))));
}

export function renderLinuxLab(container: HTMLElement, ov: Overview, go: () => void) {
  goSandbox = go;
  clear(container);
  const body = h("div", { class: "lab" });
  container.append(body);
  const all = () => [...ov.sandboxes, ...(madeBox && !ov.sandboxes.some((x) => x.id === madeBox!.id) ? [madeBox] : [])].filter((x) => !goneBox.has(x.id));
  const own = () => all().find((x) => x.name === LAB_BOX) ?? null;
  const others = () => all().filter((x) => x.name !== LAB_BOX);
  const syncPick = () => {
    const o = own();
    if (o) { sandboxId = o.id; return; }
    const b = others();
    if (!b.some((x) => x.id === sandboxId)) sandboxId = b.find((x) => x.id === lastSandbox())?.id ?? b[0]?.id ?? "";
  };
  syncPick();
  paint = () => {
    if (!body.isConnected) return;
    clear(body);
    const boxes = others();
    const mine = own();
    body.append(h("div", { class: "muted" }, t("샌드박스 리눅스 안에 도커 컨테이너로 진짜 네트워크를 만들어 연습합니다. 라우터는 실제 라우팅 프로그램(FRRouting)이고, 흉내 낸 것이 아닙니다. 인터넷이 되는 곳에서만 쓸 수 있습니다.")));
    if (!mine && canAuto) {
      // nothing to choose: ESS makes its own light Linux for the lab, once
      body.append(h("div", { class: "nl-card lab-setup", "data-lab": "prepare" },
        h("b", {}, t("연습용 리눅스를 준비합니다")),
        h("div", { class: "muted small" }, t("스위치 연습에 쓸 가벼운 리눅스({0})를 ESS가 알아서 만들고, 그 안에 도커를 설치합니다. 처음 한 번만 하면 되고, 인터넷이 필요하며 몇 분 걸립니다. 🐧 리눅스 목록에는 나오지 않습니다.", autoDistro)),
        h("button", { class: "btn primary", "data-act": "prepare", disabled: !!busy, onclick: () => void prepare() }, t("준비하기"))));
      if (busy) body.append(h("div", { class: "lab-busy", "data-busy": "1" }, `⏳ ${busy}`));
      return;
    }
    if (!mine && canAuto === null) { body.append(h("div", { class: "muted" }, t("연습용 리눅스를 만들 수 있는지 확인하는 중…"))); return; }
    if (mine) {
      body.append(h("div", { class: "nl-bar" }, h("span", { class: "muted small" }, t("연습용 리눅스")), h("b", {}, `${mine.name} (${mine.base})`),
        h("button", { class: "btn small ghost", "data-act": "refresh", disabled: !!busy, onclick: () => void refresh() }, t("↻ 새로고침")),
        h("button", { class: "btn small ghost", "data-act": "drop-box", disabled: !!busy, title: t("이 연습용 리눅스를 통째로 지웁니다. 다시 준비할 수 있습니다."), onclick: () => void dropBox(mine) }, t("연습용 리눅스 지우기"))));
    } else {
      if (!boxes.length) {
        body.append(h("div", { class: "empty" }, h("p", {}, h("b", {}, t("먼저 샌드박스가 필요합니다"))), h("p", {}, t("랩은 샌드박스(연습용 리눅스) 안에서 돌아갑니다. 🐧 리눅스에서 샌드박스를 하나 만든 뒤 오세요.")), h("button", { class: "btn primary", "data-act": "go-sandbox", onclick: () => goSandbox() }, t("🐧 리눅스로 가기"))));
        return;
      }
      const pick = h("select", { class: "lab-pick", "aria-label": t("랩을 돌릴 샌드박스") }, ...boxes.map((s) => h("option", { value: s.id }, `${s.name} (${s.base === "file" ? t("가져온 이미지") : s.base})`))) as HTMLSelectElement;
      pick.value = sandboxId;
      pick.addEventListener("change", () => { sandboxId = pick.value; saveSandbox(sandboxId); status = null; results = null; logs = new Map(); packet = null; packetText = ""; void refresh(); paint(); });
      body.append(h("div", { class: "nl-bar" }, h("span", { class: "muted small" }, t("돌릴 샌드박스")), pick, h("button", { class: "btn small ghost", "data-act": "refresh", disabled: !!busy, onclick: () => void refresh() }, t("↻ 새로고침"))));
    }
    if (busy) body.append(h("div", { class: "lab-busy", "data-busy": "1" }, `⏳ ${busy}`));
    if (statusErr) {
      body.append(h("div", { class: "sbx-banner err" }, `${statusErr} — ${t("샌드박스가 켜져 있는지 확인하세요 (🐧 리눅스에서 시작)")}`));
      return;
    }
    if (!status) { body.append(h("div", { class: "muted" }, t("상태를 확인하는 중…"))); return; }
    if (status.detail && !status.docker && !status.pm) { body.append(h("div", { class: "sbx-banner err" }, status.detail)); return; }
    if (!status.docker) {
      body.append(h("div", { class: "nl-card lab-setup" },
        h("b", {}, t("이 리눅스에는 도커가 없습니다")),
        h("div", { class: "muted small" }, status.pm ? t("도커를 설치하면 컨테이너로 네트워크를 만들 수 있습니다. 인터넷이 필요하고 몇 분 걸립니다.") : t("이 리눅스의 패키지 관리자를 알 수 없어 자동 설치가 되지 않습니다. 직접 도커를 설치해 주세요.")),
        status.pm ? h("button", { class: "btn primary", "data-act": "install", disabled: !!busy, onclick: () => void work(t("도커를 설치하는 중… (몇 분 걸립니다)"), () => api.labInstallDocker(sandboxId), t("도커를 준비했습니다")) }, t("도커 설치")) : null));
      return;
    }
    if (!status.daemon) {
      body.append(h("div", { class: "nl-card lab-setup" },
        h("b", {}, t("도커가 꺼져 있습니다")),
        h("div", { class: "muted small" }, t("도커 서비스를 켭니다.")),
        h("button", { class: "btn primary", "data-act": "install", disabled: !!busy, onclick: () => void work(t("도커를 켜는 중…"), () => api.labInstallDocker(sandboxId), t("도커를 켰습니다")) }, t("도커 켜기"))));
      return;
    }
    const tpl = current();
    body.append(h("div", { class: "muted small lab-ver" }, status.version));
    body.append(tpl ? labView(tpl) : chooser());
  };
  const STEP: Record<string, string> = { import: t("리눅스 이미지를 가져오는 중"), setup: t("기본 프로그램을 설치하는 중"), snapshot: t("상태를 저장하는 중"), start: t("시작하는 중") };
  /** Make the lab Linux (a small online distribution) and put Docker into it. */
  const prepare = async () => {
    if (busy || !autoDistro) return;
    busy = t("연습용 리눅스를 만드는 중… (몇 분 걸립니다)");
    paint();
    const t0 = Date.now();
    let step = "";
    const tick = window.setInterval(() => { busy = `${t("연습용 리눅스를 만드는 중")} | ${Math.floor((Date.now() - t0) / 1000)}${t("초")}${step ? ` | ${STEP[step] ?? step}` : ""}`; paint(); }, 1000);
    const un = await api.onSandboxProgress((st) => { step = st; });
    try {
      const r = await api.sandboxCreate(LAB_BOX, `online:${autoDistro}`, []);
      madeBox = r.sandbox;
      sandboxId = r.sandbox.id;
    } catch (e) {
      toast(errText(e), "err");
      window.clearInterval(tick); un(); busy = ""; paint();
      return;
    }
    window.clearInterval(tick); un();
    busy = "";
    status = null; results = null; logs = new Map(); packet = null; packetText = "";
    paint();
    await work(t("도커를 설치하는 중… (몇 분 걸립니다)"), () => api.labInstallDocker(sandboxId), t("스위치 연습용 리눅스가 준비됐습니다"));
  };
  const dropBox = async (b: Sandbox) => {
    if (busy) return;
    busy = t("연습용 리눅스를 지우는 중…");
    paint();
    try {
      await api.sandboxDelete(b.id, true);
      goneBox.add(b.id);
      if (madeBox?.id === b.id) madeBox = null;
      sandboxId = ""; status = null; results = null; logs = new Map(); packet = null; packetText = "";
      toast(t("연습용 리눅스를 지웠습니다"));
    } catch (e) {
      toast(errText(e), "err");
    }
    busy = "";
    paint();
  };
  /** Can ESS make the lab Linux itself: only with the Microsoft list reachable (not offline mode) and a WSL that can install by name. */
  const detect = async () => {
    if (own()) return;
    canAuto = false;
    if (!isAirgap()) {
      try {
        const st = await api.sandboxStatus();
        if (st.state === "ready" && st.can_name_install) {
          autoDistro = pickLabDistro(await api.sandboxOnline());
          canAuto = !!autoDistro;
        }
      } catch { /* then the sandbox has to be chosen by hand, as before */ }
    }
    syncPick();
    paint();
  };
  if (!own()) canAuto = null;
  paint();
  const start = async () => {
    if (!templates.length) {
      try { templates = await api.labTemplates(); } catch (e) { toast(errText(e), "err"); }
    }
    await detect();
    // the lab Linux may be switched off: start it once by itself
    if (own() && sandboxId && autoTried !== sandboxId) {
      autoTried = sandboxId;
      await refresh();
      if (statusErr) { try { await api.sandboxStart(sandboxId); } catch { /* the message below says what to do */ } await refresh(); }
      return;
    }
    await refresh();
  };
  void start();
}
