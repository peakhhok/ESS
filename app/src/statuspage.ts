// "서버 상태" page: a small btop for one server — CPU (total and per core), memory, temperatures,
// disks, network speed and the busiest processes, refreshed every few seconds. Strictly read-only
// (one script reading /proc and /sys as the login user). The history graphs are kept here only,
// for as long as the page is open.

import { api, errText, type Overview, type ServerStats, type StatProc } from "./api";
import { clear, h } from "./util";
import { renderDiskDetail } from "./diskdetail";
import { fmtBytes } from "./transfers";

import { t } from "./i18n";
const HISTORY = 60;
let chosen: string | null = null;
let timer: number | null = null;
let intervalSecs = 3;
let paused = false;
let detail: "disk" | null = null;

interface Hist { cpu: number[]; mem: number[]; rx: number[]; tx: number[] }
const hist = new Map<string, Hist>();
const histOf = (id: string): Hist => {
  let x = hist.get(id);
  if (!x) hist.set(id, (x = { cpu: [], mem: [], rx: [], tx: [] }));
  return x;
};
// Which cards to show (edit button): stored on this PC only.
const CARD_IDS = ["cpu", "mem", "temp", "disk", "net", "procs"] as const;
type CardId = (typeof CARD_IDS)[number];
const cardName = (c: CardId) => ({ cpu: t("CPU"), mem: t("메모리"), temp: t("온도"), disk: t("디스크"), net: t("네트워크"), procs: t("프로세스") })[c];
function shownCards(): Set<CardId> {
  try {
    const raw = JSON.parse(localStorage.getItem("ess.statusCards") ?? "null") as unknown;
    if (Array.isArray(raw)) return new Set(CARD_IDS.filter((c) => raw.includes(c)));
  } catch { /* ignore */ }
  return new Set(CARD_IDS);
}
function saveShown(set: Set<CardId>) {
  try { localStorage.setItem("ess.statusCards", JSON.stringify([...set])); } catch { /* ignore */ }
}

const push = (a: number[], v: number) => { a.push(v); while (a.length > HISTORY) a.shift(); };

const grade = (pct: number) => (pct >= 85 ? "bad" : pct >= 60 ? "warn" : "good");
const tempGrade = (c: number) => (c >= 85 ? "bad" : c >= 70 ? "warn" : "good");
const fmtPct = (n: number) => `${n >= 100 ? n.toFixed(0) : n.toFixed(1)}%`;
const fmtRate = (n: number) => `${fmtBytes(Math.round(n))}/s`;

function fmtUptime(s: number): string {
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? t("{0}일 {1}시간", d, hh) : hh ? t("{0}시간 {1}분", hh, m) : t("{0}분", m);
}

const SVG = "http://www.w3.org/2000/svg";
/** A small filled line graph of `values` (0..max). */
function spark(values: number[], max: number, cls: string, height = 46): SVGElement {
  const w = 240;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${height}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", `st-spark ${cls}`);
  const top = Math.max(max, 1e-9);
  const pts = values.map((v, i) => {
    const x = values.length <= 1 ? w : (i / (HISTORY - 1)) * w + (w - ((values.length - 1) / (HISTORY - 1)) * w);
    return `${x.toFixed(1)},${(height - 2 - (Math.min(v, top) / top) * (height - 4)).toFixed(1)}`;
  });
  if (pts.length >= 2) {
    const area = document.createElementNS(SVG, "polygon");
    area.setAttribute("points", `${pts[0].split(",")[0]},${height} ${pts.join(" ")} ${w},${height}`);
    area.setAttribute("class", "fill");
    const line = document.createElementNS(SVG, "polyline");
    line.setAttribute("points", pts.join(" "));
    line.setAttribute("class", "line");
    svg.append(area, line);
  }
  return svg;
}

function bar(pct: number, cls = grade(pct), label?: string): HTMLElement {
  return h("div", { class: `st-bar ${cls}`, title: label ?? fmtPct(pct) }, h("div", { class: "fill", style: `width:${Math.max(0, Math.min(100, pct)).toFixed(1)}%` }));
}

function card(title: string, ...kids: (Node | null)[]): HTMLElement {
  return h("div", { class: "st-card" }, h("div", { class: "st-ct" }, title), ...kids);
}

/** A card that opens a detail view when clicked. */
function linkCard(title: string, onOpen: () => void, ...kids: (Node | null)[]): HTMLElement {
  const c = h("div", { class: "st-card st-link", role: "button", tabindex: "0", title: t("눌러서 자세히 보기"), onclick: onOpen, onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") onOpen(); } },
    h("div", { class: "st-ct" }, title, h("span", { class: "spacer" }), h("span", { class: "st-more" }, t("자세히 ›"))), ...kids);
  return c;
}

export function renderStatus(container: HTMLElement, ov: Overview) {
  clear(container);
  if (timer !== null) { window.clearInterval(timer); timer = null; }
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("📊 서버 상태")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요. 서버를 고르면 CPU·메모리·온도·디스크·프로세스를 한눈에 볼 수 있습니다."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main st-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("📊 서버 상태")), listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    for (const s of servers) {
      listEl.append(h("button", { class: `lg-server ${chosen === s.id ? "on" : ""}`, type: "button", onclick: () => { chosen = s.id; detail = null; paintList(); open(s.id); } },
        h("div", { class: "name" }, `${s.jump_only ? "🚪 " : ""}${s.name}`),
        h("div", { class: "addr mono muted" }, `${s.user}@${s.host}`)));
    }
  };

  function open(id: string) {
    if (timer !== null) { window.clearInterval(timer); timer = null; }
    const server = servers.find((s) => s.id === id)!;
    if (detail === "disk") {
      renderDiskDetail(mainEl, server, ov, () => { detail = null; open(id); });
      return;
    }
    let token = 0;
    let inflight = false;
    let last: ServerStats | null = null;
    let sortKey: "cpu" | "mem" | "pid" = "cpu";
    let filter = "";
    let showAll = false;

    const head = h("div", { class: "st-head" });
    const shown = shownCards();
    let editing = false;
    const editEl = h("div", { class: "st-edit" });
    const editBtn = h("button", { class: "btn small", type: "button", title: t("보고 싶은 항목만 골라서 봅니다"), onclick: () => { editing = !editing; paintEdit(); } }, t("✎ 편집"));
    const errEl = h("div", {});
    const cpuEl = h("div", {});
    const memEl = h("div", {});
    const tempEl = h("div", {});
    const diskEl = h("div", {});
    const netEl = h("div", {});
    const procBody = h("tbody", {});
    const procInfo = h("div", { class: "muted st-pinfo" });
    const search = h("input", { type: "text", placeholder: t("프로세스 이름·사용자·PID 검색"), oninput: () => { filter = search.value.trim().toLowerCase(); paintProcs(); } });
    const sortBtn = (key: typeof sortKey, label: string) => h("th", { class: "sortable", onclick: () => { sortKey = key; paintProcs(); } }, label);
    const intervalSel = h("select", { onchange: () => { intervalSecs = Number(intervalSel.value); setTimer(); } },
      ...[[2, t("2초")], [3, t("3초")], [5, t("5초")], [10, t("10초")]].map(([n, l]) => h("option", { value: String(n), selected: n === intervalSecs }, String(l))));
    const pauseBtn = h("button", { class: "btn small", type: "button", onclick: () => { paused = !paused; pauseBtn.textContent = paused ? t("▶ 계속") : t("⏸ 멈춤"); } }, paused ? t("▶ 계속") : t("⏸ 멈춤"));

    const procCard = h("div", { class: "st-card st-procs" },
        h("div", { class: "st-ct" }, t("프로세스"), h("span", { class: "spacer" }), search),
        h("div", { class: "st-scroll" }, h("table", { class: "st-table" },
          h("thead", {}, h("tr", {}, sortBtn("pid", "PID"), h("th", {}, t("사용자")), sortBtn("cpu", "CPU %"), sortBtn("mem", t("메모리 %")), h("th", {}, t("메모리")), h("th", {}, t("스레드")), h("th", {}, t("명령")))),
          procBody)),
        procInfo);
    const slots: Record<CardId, HTMLElement> = { cpu: cpuEl, mem: memEl, temp: tempEl, disk: diskEl, net: netEl, procs: procCard };
    const applyShown = () => { for (const c of CARD_IDS) slots[c].hidden = !shown.has(c); };
    function paintEdit() {
      editEl.replaceChildren();
      editBtn.classList.toggle("primary", editing);
      editBtn.textContent = editing ? t("✓ 완료") : t("✎ 편집");
      if (!editing) return;
      editEl.append(h("span", { class: "muted" }, t("볼 항목을 고르세요")),
        ...CARD_IDS.map((c) => h("label", { class: "st-pick" }, h("input", { type: "checkbox", checked: shown.has(c), onchange: (e: Event) => {
          if ((e.target as HTMLInputElement).checked) shown.add(c); else shown.delete(c);
          saveShown(shown); applyShown();
        } }), cardName(c))));
    }
    mainEl.replaceChildren(head, editEl, errEl, h("div", { class: "st-grid" }, cpuEl, memEl, tempEl, diskEl, netEl), procCard);
    applyShown(); paintEdit();
    head.append(h("b", {}, server.name), h("span", { class: "muted" }, `  ${server.user}@${server.host}`), h("span", { class: "spacer" }),
      h("span", { class: "muted" }, t("갱신 간격")), intervalSel, pauseBtn, editBtn);
    cpuEl.append(h("div", { class: "muted st-wait" }, t("서버에 연결해 읽는 중…")));

    function paintProcs() {
      if (!last) return;
      const q = filter;
      let rows: StatProc[] = last.procs.filter((p) => !q || `${p.name} ${p.user} ${p.pid} ${p.cmd}`.toLowerCase().includes(q));
      rows = [...rows].sort((a, b) => (sortKey === "pid" ? a.pid - b.pid : sortKey === "mem" ? b.rss - a.rss : b.cpu - a.cpu || b.rss - a.rss));
      const total = rows.length;
      if (!showAll && !q) rows = rows.slice(0, 25);
      clear(procBody);
      for (const p of rows) {
        procBody.append(h("tr", { title: p.cmd || p.name },
          h("td", { class: "mono" }, String(p.pid)), h("td", {}, p.user || "?"),
          h("td", { class: `mono num ${p.cpu >= 50 ? "bad" : p.cpu >= 20 ? "warn" : ""}` }, p.cpu.toFixed(1)),
          h("td", { class: "mono num" }, p.mem.toFixed(1)), h("td", { class: "mono num" }, fmtBytes(p.rss)),
          h("td", { class: "mono num" }, String(p.threads)), h("td", { class: "mono st-cmd" }, p.cmd || p.name)));
      }
      clear(procInfo);
      procInfo.append(t("전체 {0}개 중 {1}개를 읽었고 {2}개를 표시합니다 ({3} 순). CPU 100% = 코어 1개.", last.proc_total, last.procs.length, rows.length, sortKey === "cpu" ? "CPU" : sortKey === "mem" ? t("메모리") : "PID"));
      if (!q && total > 25) procInfo.append(h("button", { class: "btn small ghost", type: "button", onclick: () => { showAll = !showAll; paintProcs(); } }, showAll ? t("접기") : t("전체 {0}개 보기", total)));
    }

    function paint(s: ServerStats) {
      const hs = histOf(id);
      const memPct = s.mem.total ? (s.mem.used / s.mem.total) * 100 : 0;
      clear(head);
      head.append(h("b", {}, server.name), h("span", { class: "muted" }, t("  {0} · {1} · 커널 {2}", s.host || server.host, s.os || t("리눅스"), s.kernel)), h("span", { class: "spacer" }),
        h("span", { class: "muted" }, t("가동 {0} · 부하 {1}", fmtUptime(s.uptime_secs), s.load.map((x) => x.toFixed(2)).join(" "))), intervalSel, pauseBtn, editBtn);

      // CPU
      const cores = s.cpu.per_core;
      cpuEl.replaceChildren(card(t("CPU{0} ({1}코어)", s.cpu_model ? ` · ${s.cpu_model}` : "", s.cores),
        h("div", { class: "st-big" }, h("span", { class: `v ${grade(s.cpu.total)}` }, fmtPct(s.cpu.total)),
          h("span", { class: "muted st-sub" }, t("사용자 {0} · 시스템 {1} · I/O대기 {2}{3}", s.cpu.user.toFixed(1), s.cpu.system.toFixed(1), s.cpu.iowait.toFixed(1), s.cpu.steal > 0.1 ? t(" · 도둑 {0}", s.cpu.steal.toFixed(1)) : ""))),
        spark(hs.cpu, 100, grade(s.cpu.total)),
        cores.length > 1 ? h("div", { class: "st-cores" }, ...cores.map((c, i) => h("div", { class: "st-core", title: t("코어 {0}: {1}", i, fmtPct(c)) }, h("span", { class: "muted" }, String(i)), bar(c), h("span", { class: "mono" }, `${Math.round(c)}`)))) : null));

      // memory
      const m = s.mem;
      const usedP = m.total ? (m.used / m.total) * 100 : 0, cacheP = m.total ? (Math.min(m.cached + m.buffers, m.total - m.used) / m.total) * 100 : 0;
      memEl.replaceChildren(card(t("메모리"),
        h("div", { class: "st-big" }, h("span", { class: `v ${grade(memPct)}` }, fmtPct(memPct)), h("span", { class: "muted st-sub" }, t("{0} 사용 / {1} · 여유 {2}", fmtBytes(m.used), fmtBytes(m.total), fmtBytes(m.available)))),
        h("div", { class: "st-stack", title: t("프로그램 {0} · 캐시 {1}", fmtBytes(m.used), fmtBytes(m.cached + m.buffers)) },
          h("div", { class: `used ${grade(memPct)}`, style: `width:${usedP.toFixed(1)}%` }), h("div", { class: "cache", style: `width:${cacheP.toFixed(1)}%` })),
        h("div", { class: "muted st-sub" }, t("■ 프로그램 {0}  ■ 캐시 {1} (필요하면 비워짐)", fmtBytes(m.used), fmtBytes(m.cached + m.buffers))),
        spark(hs.mem, 100, grade(memPct)),
        m.swap_total ? h("div", { class: "st-row" }, h("span", {}, t("스왑")), bar((m.swap_used / m.swap_total) * 100, m.swap_used / m.swap_total > 0.5 ? "warn" : "good"), h("span", { class: "mono" }, `${fmtBytes(m.swap_used)} / ${fmtBytes(m.swap_total)}`)) : h("div", { class: "muted st-sub" }, t("스왑 없음"))));

      // temperatures
      tempEl.replaceChildren(card(t("온도"), ...(s.temps.length
        ? s.temps.slice(0, 10).map((t) => h("div", { class: "st-row" }, h("span", { title: t.name }, `${t.cpu ? "🔥 " : ""}${t.name}`), bar(Math.min(100, (t.celsius / 100) * 100), tempGrade(t.celsius), `${t.celsius}°C`), h("span", { class: `mono ${tempGrade(t.celsius)}` }, `${t.celsius.toFixed(0)}°C`)))
        : [h("div", { class: "muted st-sub" }, t("읽을 수 있는 온도 센서가 없습니다 (가상 머신·일부 장비는 센서를 보여 주지 않습니다)."))])));

      // disks
      diskEl.replaceChildren(linkCard(t("디스크"), () => { detail = "disk"; open(id); }, ...(s.disks.length
        ? s.disks.map((d) => {
          const p = d.total ? (d.used / d.total) * 100 : 0;
          return h("div", { class: "st-disk", title: `${d.device} (${d.fstype})` },
            h("div", { class: "st-row" }, h("span", { class: "mono" }, d.mount), bar(p), h("span", { class: "mono" }, fmtPct(p))),
            h("div", { class: "muted st-sub" }, t("{0} 사용 / {1} · {2}", fmtBytes(d.used), fmtBytes(d.total), d.device)));
        })
        : [h("div", { class: "muted st-sub" }, t("디스크 정보를 읽지 못했습니다."))])));

      // network
      const top = Math.max(1024, ...hs.rx, ...hs.tx);
      netEl.replaceChildren(card(t("네트워크"),
        h("div", { class: "st-big" }, h("span", { class: "v rx" }, `▼ ${fmtRate(s.net.rx_bps)}`), h("span", { class: "v tx" }, `▲ ${fmtRate(s.net.tx_bps)}`)),
        h("div", { class: "st-twin" }, spark(hs.rx, top, "rx"), spark(hs.tx, top, "tx")),
        ...s.net.ifaces.slice(0, 5).map((i) => h("div", { class: "st-row" }, h("span", { class: "mono" }, i.name), h("span", {}), h("span", { class: "mono muted" }, `▼ ${fmtRate(i.rx_bps)}  ▲ ${fmtRate(i.tx_bps)}`)))));

      paintProcs();
    }

    async function tick() {
      if (!mainEl.isConnected) { if (timer !== null) { window.clearInterval(timer); timer = null; } return; }
      if (inflight || paused || chosen !== id) return;
      inflight = true;
      const my = ++token;
      try {
        const s = await api.serverStats(id);
        if (my !== token || chosen !== id || !mainEl.isConnected) return;
        const hs = histOf(id);
        push(hs.cpu, s.cpu.total);
        push(hs.mem, s.mem.total ? (s.mem.used / s.mem.total) * 100 : 0);
        push(hs.rx, s.net.rx_bps);
        push(hs.tx, s.net.tx_bps);
        last = s;
        errEl.replaceChildren();
        paint(s);
      } catch (e) {
        if (chosen === id && mainEl.isConnected) errEl.replaceChildren(h("div", { class: "callout bad" }, t("서버 상태를 읽지 못했습니다: {0}", errText(e))));
      } finally {
        inflight = false;
      }
    }
    function setTimer() {
      if (timer !== null) window.clearInterval(timer);
      timer = window.setInterval(() => void tick(), intervalSecs * 1000);
    }
    void tick();
    setTimer();
  }

  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) open(chosen);
  else mainEl.append(h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르면 실시간 상태가 나옵니다. (읽기 전용 · 약 1초 동안 두 번 읽어 속도를 계산합니다)")));
}
