// 🕹 네트워크 연습: type switch/router commands and see whether packets arrive, like Packet Tracer's activities.
//
// Not an emulator of a real device: the backend (ess-core `netlab`) keeps a small model of the lab (VLANs, trunks,
// SVIs, routes…) and the typed commands change that model. "테스트 시작" sends test packets through it and says
// where and why one stopped. Nothing here talks to a real switch.
import { api, errText, type NetlabExercise, type NetlabGoalResult, type NetlabGraph, type NetlabPing, type NetlabStarted, type Overview } from "./api";
import { simMap } from "./labmap";
import { renderLinuxLab } from "./labpage";
import { t } from "./i18n";
import { clear, h, toast } from "./util";

interface Line { prompt: string; cmd: string; out: string }

let exercises: NetlabExercise[] = [];
let current: NetlabStarted | null = null;
let logs = new Map<string, Line[]>();
let prompts = new Map<string, string>();
let history = new Map<string, string[]>();
let activeDev = "";
let results: NetlabGoalResult[] | null = null;
let solution: { device: string; commands: string[] }[] | null = null;
let showHints = false;
let helperFilter = "";
const helperOn = () => { try { return localStorage.getItem("ess.netlab.helper") !== "0"; } catch { return true; } };
const setHelperOn = (v: boolean) => { try { localStorage.setItem("ess.netlab.helper", v ? "1" : "0"); } catch { /* keep going without it */ } };
let graph: NetlabGraph = { links: [] };
let pingFrom = "";
let pingTo = "";
let pingRes: { from: string; to: string; r: NetlabPing } | null = null;
let pingText = "";
let paint: () => void = () => {};

async function refreshGraph() {
  try { graph = await api.netlabGraph(); } catch { /* the picture keeps what it had */ }
}

async function start(id: string) {
  try {
    const s = await api.netlabStart(id);
    current = s;
    logs = new Map(s.devices.filter((d) => d.console).map((d) => [d.name, []]));
    prompts = new Map(Object.entries(s.prompts));
    history = new Map();
    activeDev = s.devices.find((d) => d.console)?.name ?? "";
    results = null;
    solution = null;
    showHints = false;
    pingRes = null; pingText = ""; pingFrom = ""; pingTo = "";
    await refreshGraph();
    paint();
  } catch (e) { toast(errText(e), "err"); }
}

async function run(dev: string, cmd: string) {
  const prompt = prompts.get(dev) ?? "";
  try {
    const r = await api.netlabExec(dev, cmd);
    logs.get(dev)?.push({ prompt, cmd, out: r.out });
    prompts.set(dev, r.prompt);
    await refreshGraph();
    pingRes = null; pingText = "";
    if (cmd.trim()) { const hs = history.get(dev) ?? []; hs.push(cmd); history.set(dev, hs.slice(-100)); }
  } catch (e) { logs.get(dev)?.push({ prompt, cmd, out: errText(e) }); }
}

async function runTest() {
  try { results = await api.netlabTest(); showHints = false; paint(); } catch (e) { toast(errText(e), "err"); }
}

function deviceCard(d: NetlabStarted["devices"][number]) {
  const icon = d.kind === "switch" ? "🔀" : d.kind === "router" ? "📡" : "🖥";
  return h("div", { class: `nl-dev ${d.kind}${d.name === activeDev ? " on" : ""}`, "data-dev": d.name, title: d.console ? t("눌러서 이 장비의 콘솔을 엽니다") : "" , onclick: () => { if (d.console) { activeDev = d.name; paint(); } } },
    h("div", { class: "nl-dev-name" }, `${icon} ${d.name}`),
    h("div", { class: "muted small" }, d.model),
    ...d.lines.map((l) => h("div", { class: "nl-line" }, l)));
}

async function sendPing() {
  try {
    const r = await api.netlabPing(pingFrom, pingTo);
    pingRes = { from: pingFrom, to: pingTo, r };
    const d = r.forward.drop ?? (r.back?.drop ?? null);
    pingText = r.ok ? t("{0} → {1} 도착했고 답이 돌아왔습니다", pingFrom, pingTo) : t("{0} → {1} 에서 막혔습니다 ({2}): {3}", pingFrom, pingTo, d?.at ?? "", d?.why ?? "");
  } catch (e) { pingRes = null; pingText = errText(e); }
  paint();
}

function mapPane() {
  const devs = current?.devices ?? [];
  if (!devs.length) return h("div", {});
  if (!pingFrom || !devs.some((d) => d.name === pingFrom)) pingFrom = (devs.find((d) => d.kind === "host") ?? devs[0]).name;
  if (!pingTo || !devs.some((d) => d.name === pingTo) || pingTo === pingFrom) pingTo = devs.find((d) => d.name !== pingFrom && d.kind === "host")?.name ?? devs.find((d) => d.name !== pingFrom)?.name ?? pingFrom;
  const pick = (value: string, attr: string, on: (v: string) => void) => {
    const sel = h("select", { "data-ping": attr, "aria-label": attr === "from" ? t("보내는 쪽") : t("받는 쪽") }, ...devs.map((d) => h("option", { value: d.name }, d.name))) as HTMLSelectElement;
    sel.value = value;
    sel.addEventListener("change", () => { on(sel.value); pingRes = null; pingText = ""; paint(); });
    return sel;
  };
  return h("div", { class: "lab-mapbox", "data-simmap": "1" },
    simMap(devs, graph, { active: activeDev, ping: pingRes, onPick: (n) => { const d = devs.find((x) => x.name === n); if (d?.console) { activeDev = n; paint(); } } }) as unknown as HTMLElement,
    h("div", { class: "lab-ping" },
      h("span", { class: "muted small" }, t("패킷 보내 보기")),
      pick(pingFrom, "from", (v) => { pingFrom = v; }),
      h("span", {}, "→"),
      pick(pingTo, "to", (v) => { pingTo = v; }),
      h("button", { class: "btn small primary", "data-act": "ping", disabled: pingFrom === pingTo, onclick: () => void sendPing() }, t("▶ 보내기")),
      pingText ? h("span", { class: `lab-pingtext ${pingRes?.r.ok ? "ok" : pingRes ? "bad" : ""}`, "data-ping-result": "1" }, pingText) : null));
}

function consolePane() {
  const dev = activeDev;
  const log = logs.get(dev) ?? [];
  const screen = h("div", { class: "nl-screen" });
  for (const l of log) {
    screen.append(h("div", { class: "nl-cmd" }, `${l.prompt} ${l.cmd}`));
    if (l.out) screen.append(h("pre", { class: "nl-out" }, l.out));
  }
  const input = h("input", { class: "nl-input", type: "text", spellcheck: "false", autocomplete: "off", "aria-label": t("명령 입력") }) as HTMLInputElement;
  let hi = -1;
  input.addEventListener("keydown", async (ev) => {
    const hs = history.get(dev) ?? [];
    if (ev.key === "Enter") {
      const cmd = input.value;
      input.value = ""; hi = -1;
      await run(dev, cmd);
      paint();
      queueMicrotask(() => document.querySelector<HTMLInputElement>(".nl-input")?.focus());
    } else if (ev.key === "Tab") {
      // finish the word being typed; when several words fit, extend as far as they agree and list them (like a real console)
      ev.preventDefault();
      try {
        const typed = input.value;
        const r = await api.netlabComplete(dev, typed);
        input.value = r.line;
        if (r.options.length > 1) {
          const out = r.options.join("   ");
          logs.get(dev)?.push({ prompt: prompts.get(dev) ?? "", cmd: typed, out });
          screen.append(h("div", { class: "nl-cmd" }, `${prompts.get(dev) ?? ""} ${typed}`), h("pre", { class: "nl-out" }, out));
          screen.scrollTop = screen.scrollHeight;
        }
      } catch { /* the console keeps what was typed */ }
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
  const tabs = h("div", { class: "nl-tabs" }, ...(current?.devices ?? []).filter((d) => d.console).map((d) =>
    h("button", { class: `btn small${d.name === dev ? " primary" : " ghost"}`, "data-tab": d.name, onclick: () => { activeDev = d.name; paint(); } }, d.name)));
  const pane = h("div", { class: "nl-console" }, tabs, screen, h("div", { class: "nl-row" }, h("span", { class: "nl-prompt" }, prompts.get(dev) ?? ""), input));
  queueMicrotask(() => { screen.scrollTop = screen.scrollHeight; input.focus(); });
  const hint = h("div", { class: "muted small nl-keys" }, t("Tab: 명령 완성 · ?: 다음에 올 수 있는 것 · ↑↓: 이전 명령 · 줄여 써도 됩니다 (예: conf t, sh vlan br)"));
  const wrap = h("div", { class: "nl-wrap" }, pane, hint);
  if (helperOn()) wrap.append(helperPane(dev, input));
  return wrap;
}

/** 📖 The commands usable at the current prompt, as a strip under the console (like the Linux helper); a click puts the command in the input. */
function helperPane(dev: string, input: HTMLInputElement) {
  const box = h("div", { class: "helper nl-helper", "data-helper": "1" }, h("div", { class: "muted small" }, t("불러오는 중…")));
  void api.netlabCommands(dev).then((c) => {
    clear(box);
    // the placeholders in a usage line (<포트>, <주소>) are words, not commands: shown in the language in use
    const word = (x: string) => { const w = t(x); return /^[A-Z][a-z]/.test(w) ? w.toLowerCase() : w; };
    for (const i of c.items) i.usage = i.usage.replace(/<([^>]+)>/g, (_, x: string) => `<${word(x)}>`);
    const list = h("div", { class: "hp-list" });
    const fill = () => {
      clear(list);
      const q = helperFilter.trim().toLowerCase();
      const rows = c.items.filter((i) => !q || i.usage.toLowerCase().includes(q) || i.desc.toLowerCase().includes(q));
      if (!rows.length) list.append(h("div", { class: "muted small" }, t("맞는 명령이 없습니다")));
      for (const i of rows) {
        const usage = h("code", { class: "hp-k nl-h-use" });
        for (const part of i.usage.split(/(<[^>]+>)/)) if (part) usage.append(part.startsWith("<") ? h("span", { class: "hp-ph" }, part) : part);
        list.append(h("button", { class: "hp-item nl-h-row", type: "button", "data-usage": i.usage, title: `${i.usage} — ${i.desc}\n${t("누르면 입력창에 넣습니다")}`, onclick: () => {
          const cut = i.usage.indexOf("<");
          input.value = cut < 0 ? i.usage : i.usage.slice(0, cut);
          input.focus();
        } }, usage, h("span", { class: "hp-d" }, i.desc)));
      }
    };
    const filter = h("input", { type: "text", class: "nl-h-filter", placeholder: t("명령 찾기"), value: helperFilter, spellcheck: "false" }) as HTMLInputElement;
    filter.addEventListener("input", () => { helperFilter = filter.value; fill(); });
    const close = h("button", { class: "hp-x", type: "button", title: t("도우미 숨기기"), onclick: () => { setHelperOn(false); paint(); } }, "✕");
    box.append(
      h("div", { class: "hp-top" }, h("div", { class: "hp-head" }, h("b", { class: "nl-h-mode" }, c.mode), ` · ${c.tip}`), filter, close),
      list);
    fill();
  }).catch(() => { clear(box); });
  return box;
}

function resultsPane() {
  const box = h("div", { class: "nl-results" });
  if (!results) return box;
  const ok = results.every((r) => r.pass);
  box.append(h("div", { class: `nl-summary ${ok ? "ok" : "no"}` }, ok ? t("✔ 모든 목표를 달성했습니다") : t("아직 달성하지 못한 목표가 있습니다 ({0}/{1})", results.filter((r) => r.pass).length, results.length)));
  for (const r of results) {
    box.append(h("div", { class: `nl-goal ${r.pass ? "pass" : "fail"}`, "data-goal": r.label },
      h("div", { class: "nl-goal-head" }, h("span", { class: "nl-mark" }, r.pass ? "✔" : "✖"), h("span", {}, r.label)),
      h("div", { class: "nl-goal-detail" }, `${r.reached ? t("도착") : t("도착하지 못함")}: ${r.detail}`),
      !r.pass && showHints && r.hint ? h("div", { class: "nl-hint" }, `💡 ${r.hint}`) : null));
  }
  if (!ok && !showHints) box.append(h("button", { class: "btn small", onclick: () => { showHints = true; paint(); } }, t("💡 힌트 보기")));
  return box;
}

const modeOf = () => { try { return localStorage.getItem("ess.netlab.mode") === "linux" ? "linux" : "sim"; } catch { return "sim"; } };

/** 🔀 스위치: two kinds of practice side by side. "IOS 시뮬레이션" is the built-in model; "리눅스 랩" is real containers in a sandbox. */
export function renderNetlab(container: HTMLElement, ov: Overview, goSandbox: () => void) {
  clear(container);
  const inner = h("div", { class: "nl-mode-body" });
  const tabs = h("div", { class: "nl-modes", role: "tablist" });
  const draw = () => {
    const m = modeOf();
    clear(tabs);
    for (const [id, label, tip] of [["sim", t("IOS 시뮬레이션"), t("Cisco 스위치·라우터 명령을 입력하는 연습용 모델 (인터넷·도커 필요 없음)")], ["linux", t("리눅스 랩 (도커)"), t("샌드박스 안에 진짜 컨테이너와 라우터(FRRouting)로 만드는 실제 네트워크")]] as const) {
      tabs.append(h("button", { class: `btn small${m === id ? " primary" : " ghost"}`, role: "tab", "data-mode": id, title: tip, onclick: () => { try { localStorage.setItem("ess.netlab.mode", id); } catch { /* the choice is just not remembered */ } draw(); } }, label));
    }
    if (m === "linux") { clear(inner); const box = h("div", { class: "page nl" }, h("h2", {}, t("🕹 네트워크 연습"), " ", h("span", { class: "pill nl-real", title: t("흉내가 아니라 진짜 리눅스 컨테이너입니다") }, t("실제 컨테이너")))); inner.append(box); const lab = h("div", {}); box.append(lab); renderLinuxLab(lab, ov, goSandbox); }
    else renderSim(inner);
  };
  container.append(h("div", { class: "page nl-top" }, tabs), inner);
  draw();
}

function renderSim(container: HTMLElement) {
  clear(container);
  const body = h("div", { class: "page nl" });
  container.append(body);
  paint = () => {
    if (!body.isConnected) return;
    clear(body);
    body.append(
      h("h2", {}, t("🕹 네트워크 연습"), " ", h("span", { class: "pill nl-sim", title: t("실제 장비가 아니라 동작을 흉내 낸 모델입니다") }, t("시뮬레이션"))));
    const pick = h("select", { class: "nl-pick", "aria-label": t("연습 선택") }, ...exercises.map((e) => h("option", { value: e.id }, e.title))) as HTMLSelectElement;
    if (current) pick.value = current.id;
    const vendor = h("select", { class: "nl-vendor", "aria-label": t("장비 종류") }, h("option", { value: "cisco" }, "Cisco IOS"), h("option", { value: "junos", disabled: true }, t("Juniper Junos (준비 중)")), h("option", { value: "eos", disabled: true }, t("Arista EOS (준비 중)")), h("option", { value: "aruba", disabled: true }, t("Aruba (준비 중)")), h("option", { value: "mikrotik", disabled: true }, t("MikroTik (준비 중)")));
    body.append(h("div", { class: "nl-bar" }, vendor, pick,
      h("button", { class: "btn primary", "data-act": "start", onclick: () => void start(pick.value) }, current ? t("처음부터 다시") : t("연습 시작")),
      current ? h("button", { class: "btn", "data-act": "end", title: t("이 연습을 끝내고 연습 목록으로 돌아갑니다"), onclick: () => { current = null; results = null; solution = null; pingRes = null; pingText = ""; paint(); } }, t("✕ 연습 끝내기")) : null));
    if (!current) {
      body.append(h("div", { class: "nl-list" }, ...exercises.map((e) => h("div", { class: "nl-card" }, h("b", {}, e.title), h("div", { class: "muted small" }, e.story), h("button", { class: "btn small", onclick: () => void start(e.id) }, t("시작"))))));
      return;
    }
    body.append(
      h("div", { class: "nl-story" }, current.story),
      h("div", { class: "nl-goals-list" }, h("b", {}, t("목표")), ...current.goals.map((g) => h("div", { class: "nl-line" }, `· ${g}`))),
      mapPane(),
      h("div", { class: "nl-devs" }, ...current.devices.map(deviceCard)),
      consolePane(),
      h("div", { class: "nl-actions" },
        h("button", { class: "btn small ghost", "data-act": "helper", onclick: () => { setHelperOn(!helperOn()); paint(); } }, helperOn() ? t("📖 명령어 도우미 숨기기") : t("📖 명령어 도우미 보기")),
        h("button", { class: "btn primary", "data-act": "test", onclick: () => void runTest() }, t("▶ 테스트 시작")),
        h("button", { class: "btn small ghost", "data-act": "solution", onclick: async () => { try { solution = solution ? null : await api.netlabSolution(); paint(); } catch (e) { toast(errText(e), "err"); } } }, solution ? t("정답 숨기기") : t("정답 보기"))),
      resultsPane());
    if (solution) body.append(h("div", { class: "nl-solution" }, ...solution.flatMap((s) => [h("b", {}, s.device), h("pre", {}, s.commands.join("\n"))])));
  };
  paint();
  if (!exercises.length) void api.netlabList().then((l) => { exercises = l; paint(); }).catch((e) => toast(errText(e), "err"));
}
