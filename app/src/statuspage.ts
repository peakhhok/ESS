// "서버 상태" page: a small btop for one server — CPU (total and per core), memory, temperatures,
// disks, network speed and the busiest processes, refreshed every few seconds. Strictly read-only
// (one script reading /proc and /sys as the login user). The history graphs are kept here only,
// for as long as the page is open.

import { api, errText, type DetailKind, type Overview, type ServerStats, type StatProc } from "./api";
import { clear, h } from "./util";
import { paintServerList } from "./serverlist";
import { renderDiskDetail } from "./diskdetail";
import { renderRecHistory } from "./rechistory";
import { renderStatDetail, showProcess } from "./statdetail";
import { fmtBytes } from "./transfers";
import { bar, fmtPct, fmtRate, fmtUptime, grade, histOf, push, spark, tempGrade } from "./statlib";
import { HOLD_MS, holdDrag, onScrollbar } from "./board";
import { CARD_IDS, COLS, fit, loadLayout, MIN, resetLayout, rows, saveLayout, settle, type Box, type CardId, type Layout } from "./statlayout";

import { t } from "./i18n";
import { waiting } from "./waiting";
let chosen: string | null = null;
/** Open 서버 상태 with this server already picked. */
export function chooseStatusServer(id: string) { chosen = id; }
let timer: number | null = null;
let intervalSecs = 3;
let paused = false;
let detail: "disk" | "history" | DetailKind | null = null;

// Which cards to show, and where they sit (edit button): stored on this PC only.
// Grid sizes of the cards: a cell is CELL_H px high with GAP between cells.
const CELL_H = 20;
const GAP = 10;
/** Below this width the cards are simply stacked. */
const STACK_BELOW = 620;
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

/** A card that opens a detail view when clicked. */
/** The programs that hold the most memory right now: fills the lower part of the memory card, which is tall. */
function topMem(procs: StatProc[]): HTMLElement | null {
  const rows = [...procs].sort((a, b) => b.rss - a.rss).filter((p) => p.rss > 0).slice(0, 8);
  if (!rows.length) return null;
  const rowEls = rows.map((p) => h("div", { class: "st-row", title: `${p.cmd}\n${p.user} · PID ${p.pid}` }, h("span", { class: "mono" }, p.name), bar(Math.min(100, p.mem)), h("span", { class: "mono" }, fmtBytes(p.rss))));
  const head = h("div", { class: "muted st-sub", style: "margin:6px 0 4px" }, t("메모리를 많이 쓰는 프로그램"));
  const box = h("div", { class: "st-memtop" }, head, ...rowEls);
  // only as many rows as the card has room for (the card's height is the person's layout): no cut-off row, no scrolling
  const fit = () => {
    const card = box.parentElement;
    if (!card) return;
    for (const r of rowEls) r.hidden = false;
    head.hidden = false;
    const room = card.getBoundingClientRect().bottom - 12;
    let shown = 0;
    for (const r of rowEls) { if (r.getBoundingClientRect().bottom > room) r.hidden = true; else shown++; }
    head.hidden = shown === 0;
  };
  requestAnimationFrame(() => {
    fit();
    const card = box.parentElement;
    if (card && typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(() => { if (!box.isConnected) { ro.disconnect(); return; } fit(); });
      ro.observe(card);
    }
  });
  return box;
}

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
    paintServerList(listEl, servers, chosen, (s) => { chosen = s.id; detail = null; paintList(); open(s.id); }, paintList);
  };

  function open(id: string) {
    if (timer !== null) { window.clearInterval(timer); timer = null; }
    const server = servers.find((s) => s.id === id)!;
    if (detail === "history") {
      renderRecHistory(mainEl, server, () => { detail = null; open(id); });
      return;
    }
    if (detail === "disk") {
      renderDiskDetail(mainEl, server, () => { detail = null; open(id); });
      return;
    }
    if (detail) {
      renderStatDetail(mainEl, server, detail, () => { detail = null; open(id); });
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
    const editBtn = h("button", { class: "btn small", type: "button", title: t("카드를 빼거나 더하고 배치를 초기화합니다. 옮기기는 카드를 꾹 눌러 끌고, 크기는 오른쪽 아래 모서리를 끌면 됩니다(편집을 켜지 않아도 됩니다)."), onclick: () => { editing = !editing; paintEdit(); } }, t("✎ 편집"));
    const histBtn = h("button", { class: "btn small", type: "button", title: t("서버가 1분마다 적어 둔 로그로 지난 며칠의 그래프와 요약을 봅니다 (서버에 로그 수집기를 켜야 합니다)"), onclick: () => { detail = "history"; open(id); } }, t("📈 로그"));
    const errEl = h("div", {});
    const cpuEl = h("div", {});
    const memEl = h("div", {});
    const tempEl = h("div", { class: "st-temp" });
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
    const bodies: Record<CardId, HTMLElement> = { cpu: cpuEl, mem: memEl, temp: tempEl, disk: diskEl, net: netEl, procs: procCard };
    // every card sits in a slot that is placed on the grid; the right and bottom edges and the corner resize it
    const slots = Object.fromEntries(CARD_IDS.map((c) => [c, h("div", { class: "st-slot", "data-card": c }, bodies[c],
      h("button", { class: "dbw-x st-x", type: "button", title: t("이 카드 숨기기"), onclick: (e: Event) => { e.stopPropagation(); shown.delete(c); saveShown(shown); applyShown(); paintEdit(); } }, "✕"),
      h("div", { class: "st-rz r", title: t("끌어서 크기 조절") }), h("div", { class: "st-rz b", title: t("끌어서 크기 조절") }), h("div", { class: "st-rz", title: t("끌어서 크기 조절") }))])) as unknown as Record<CardId, HTMLElement>;
    const dash = h("div", { class: "st-dash" }, ...CARD_IDS.map((c) => slots[c]));
    const ghost = h("div", { class: "st-ghost", hidden: true });
    dash.append(ghost);
    let layout: Layout = loadLayout();
    const visible = () => CARD_IDS.filter((c) => shown.has(c));
    const stacked = () => dash.clientWidth < STACK_BELOW;
    const pitch = () => { const w = dash.clientWidth; const col = (w - GAP * (COLS - 1)) / COLS; return { col, px: col + GAP, py: CELL_H + GAP }; };
    const place = (el: HTMLElement, b: Box) => {
      const m = pitch();
      el.style.left = `${b.x * m.px}px`; el.style.top = `${b.y * m.py}px`;
      el.style.width = `${b.w * m.col + (b.w - 1) * GAP}px`; el.style.height = `${b.h * CELL_H + (b.h - 1) * GAP}px`;
    };
    /** Put every visible card where `l` says (the one being dragged is left to the pointer). */
    function applyLayout(l: Layout, skip?: CardId) {
      const ids = visible();
      dash.classList.toggle("stack", stacked());
      if (stacked()) {
        for (const c of CARD_IDS) { const st = slots[c].style; st.left = st.top = st.width = st.height = ""; }
        dash.style.height = "";
        // the cards in reading order: top to bottom, left to right
        [...ids].sort((a, b) => l[a].y - l[b].y || l[a].x - l[b].x).forEach((c) => dash.append(slots[c]));
        dash.append(ghost);
        return;
      }
      for (const c of ids) if (c !== skip) place(slots[c], l[c]);
      dash.style.height = `${Math.max(1, rows(l, ids)) * (CELL_H + GAP) - GAP}px`;
    }
    const relayout = () => { layout = settle(layout, visible()); applyLayout(layout); };
    const applyShown = () => { for (const c of CARD_IDS) slots[c].hidden = !shown.has(c); relayout(); };

    let justDragged = false; // the click that ends a drag must not open the card
    /** Drag a card (move) or its corner (resize); the others make room, and the grid cell it would take shows as a ghost. */
    function startDrag(id: CardId, mode: "move" | "resize", ev: PointerEvent, axis: "xy" | "x" | "y" = "xy") {
      if (stacked() || ev.button !== 0) return;
      // outside "편집" a card comes loose when it is pressed and held (so a click still opens it); buttons, fields,
      // links and the process table keep working as they do
      const hold = mode === "move" && !editing ? HOLD_MS : 0;
      if (hold && ((ev.target as HTMLElement).closest("input, button, select, textarea, a, th.sortable, tr.dt-click, .st-scroll") || onScrollbar(ev))) return;
      if (!hold) ev.preventDefault();
      const el = slots[id];
      const m = pitch();
      const from = { ...layout[id] };
      let trial = layout;
      holdDrag(el, ev, {
        hold,
        lift: () => { el.classList.add("dragging"); dash.classList.add("busy"); },
        move: (dx, dy) => {
          let want: Box;
          if (mode === "move") {
            el.style.left = `${from.x * m.px + dx}px`; el.style.top = `${Math.max(0, from.y * m.py + dy)}px`;
            want = { ...from, x: from.x + dx / m.px, y: from.y + dy / m.py };
          } else {
            // the right edge changes only the width, the bottom edge only the height, the corner both
            const rx = axis === "y" ? 0 : dx, ry = axis === "x" ? 0 : dy;
            const w = Math.max(MIN[id].w * m.col, from.w * m.col + (from.w - 1) * GAP + rx), hgt = Math.max(MIN[id].h * CELL_H, from.h * CELL_H + (from.h - 1) * GAP + ry);
            el.style.width = `${w}px`; el.style.height = `${hgt}px`;
            want = { ...from, w: from.w + rx / m.px, h: from.h + ry / m.py };
          }
          const snapped = fit(id, want);
          trial = settle({ ...layout, [id]: snapped }, visible(), id);
          applyLayout(trial, id);
          place(ghost, trial[id]); ghost.hidden = false;
        },
        end: (moved) => {
          el.classList.remove("dragging"); dash.classList.remove("busy"); ghost.hidden = true;
          if (!moved) return; // held, but never moved: still a click
          justDragged = true; window.setTimeout(() => { justDragged = false; }, 60);
          layout = settle(trial, visible());
          saveLayout(layout);
          applyLayout(layout);
        },
      });
    }
    for (const c of CARD_IDS) {
      slots[c].addEventListener("pointerdown", (e) => {
        if ((e.target as HTMLElement).closest(".st-x")) return;
        const grip = (e.target as HTMLElement).closest(".st-rz");
        startDrag(c, grip ? "resize" : "move", e, grip?.classList.contains("r") ? "x" : grip?.classList.contains("b") ? "y" : "xy");
      });
      // while arranging, a click must not open the card's detail view
      slots[c].addEventListener("click", (e) => { if (justDragged || (editing && !(e.target as HTMLElement).closest(".st-x"))) { e.stopPropagation(); e.preventDefault(); } }, true);
    }
    new ResizeObserver(() => { if (!dash.isConnected) return; applyLayout(layout); }).observe(dash);

    function paintEdit() {
      editEl.replaceChildren();
      editBtn.classList.toggle("primary", editing);
      editBtn.textContent = editing ? t("✓ 완료") : t("✎ 편집");
      dash.classList.toggle("editing", editing);
      if (!editing) return;
      editEl.append(h("span", { class: "muted" }, t("볼 항목을 고르세요")),
        ...CARD_IDS.map((c) => h("label", { class: "st-pick" }, h("input", { type: "checkbox", checked: shown.has(c), onchange: (e: Event) => {
          if ((e.target as HTMLInputElement).checked) shown.add(c); else shown.delete(c);
          saveShown(shown); applyShown();
        } }), cardName(c))),
        h("span", { class: "spacer" }),
        h("span", { class: "muted" }, stacked() ? t("창이 좁아 카드를 한 줄로 쌓아 보여 줍니다") : t("✕ 로 카드를 빼고 위 체크로 다시 넣습니다. 옮기기·크기 조절은 평소에도 됩니다")),
        h("button", { class: "btn small ghost", type: "button", onclick: () => { resetLayout(); layout = loadLayout(); relayout(); } }, t("배치 초기화")));
    }
    // the cards stay out of sight until the first reading is in (they keep their width, which the layout is worked out from)
    let wait: HTMLElement | null = waiting(t("서버에 연결해 읽는 중…"));
    const ready = () => { wait?.remove(); wait = null; };
    dash.classList.add("loading");
    mainEl.replaceChildren(head, editEl, errEl, wait, dash);
    applyShown(); paintEdit();
    head.append(h("b", {}, server.name), h("span", { class: "muted" }, `  ${server.user}@${server.host}`), h("span", { class: "spacer" }),
      h("span", { class: "muted" }, t("갱신 간격")), intervalSel, pauseBtn, histBtn, editBtn);

    function paintProcs() {
      if (!last) return;
      const q = filter;
      let rows: StatProc[] = last.procs.filter((p) => !q || `${p.name} ${p.user} ${p.pid} ${p.cmd}`.toLowerCase().includes(q));
      rows = [...rows].sort((a, b) => (sortKey === "pid" ? a.pid - b.pid : sortKey === "mem" ? b.rss - a.rss : b.cpu - a.cpu || b.rss - a.rss));
      const total = rows.length;
      if (!showAll && !q) rows = rows.slice(0, 25);
      clear(procBody);
      for (const p of rows) {
        procBody.append(h("tr", { class: "dt-click", title: `${p.cmd || p.name}\n${t("눌러서 자세히 보기")}`, onclick: () => void showProcess(server, p.pid, p.name) },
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
        h("span", { class: "muted" }, t("가동 {0} · 부하 {1}", fmtUptime(s.uptime_secs), s.load.map((x) => x.toFixed(2)).join(" "))), intervalSel, pauseBtn, histBtn, editBtn);

      // CPU
      const cores = s.cpu.per_core;
      cpuEl.replaceChildren(linkCard(t("CPU{0} ({1}코어)", s.cpu_model ? ` · ${s.cpu_model}` : "", s.cores), () => { detail = "cpu"; open(id); },
        h("div", { class: "st-big" }, h("span", { class: `v ${grade(s.cpu.total)}` }, fmtPct(s.cpu.total)),
          h("span", { class: "muted st-sub" }, t("사용자 {0} · 시스템 {1} · I/O대기 {2}{3}", s.cpu.user.toFixed(1), s.cpu.system.toFixed(1), s.cpu.iowait.toFixed(1), s.cpu.steal > 0.1 ? t(" · 도둑 {0}", s.cpu.steal.toFixed(1)) : ""))),
        spark(hs.cpu, 100, grade(s.cpu.total)),
        cores.length > 1 ? h("div", { class: "st-cores" }, ...cores.map((c, i) => h("div", { class: "st-core", title: t("코어 {0}: {1}", i, fmtPct(c)) }, h("span", { class: "muted" }, String(i)), bar(c), h("span", { class: "mono" }, `${Math.round(c)}`)))) : null));

      // memory
      const m = s.mem;
      const usedP = m.total ? (m.used / m.total) * 100 : 0, cacheP = m.total ? (Math.min(m.cached + m.buffers, m.total - m.used) / m.total) * 100 : 0;
      memEl.replaceChildren(linkCard(t("메모리"), () => { detail = "mem"; open(id); },
        h("div", { class: "st-big" }, h("span", { class: `v ${grade(memPct)}` }, fmtPct(memPct)), h("span", { class: "muted st-sub" }, t("{0} 사용 / {1} · 여유 {2}", fmtBytes(m.used), fmtBytes(m.total), fmtBytes(m.available)))),
        h("div", { class: "st-stack", title: t("프로그램 {0} · 캐시 {1}", fmtBytes(m.used), fmtBytes(m.cached + m.buffers)) },
          h("div", { class: `used ${grade(memPct)}`, style: `width:${usedP.toFixed(1)}%` }), h("div", { class: "cache", style: `width:${cacheP.toFixed(1)}%` })),
        h("div", { class: "muted st-sub" }, t("■ 프로그램 {0}  ■ 캐시 {1} (필요하면 비워짐)", fmtBytes(m.used), fmtBytes(m.cached + m.buffers))),
        spark(hs.mem, 100, grade(memPct)),
        m.swap_total ? h("div", { class: "st-row" }, h("span", {}, t("스왑")), bar((m.swap_used / m.swap_total) * 100, m.swap_used / m.swap_total > 0.5 ? "warn" : "good"), h("span", { class: "mono" }, `${fmtBytes(m.swap_used)} / ${fmtBytes(m.swap_total)}`)) : h("div", { class: "muted st-sub" }, t("스왑 없음")), topMem(s.procs)));

      // temperatures
      tempEl.replaceChildren(linkCard(t("온도"), () => { detail = "temp"; open(id); }, ...(s.temps.length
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
      netEl.replaceChildren(linkCard(t("네트워크"), () => { detail = "net"; open(id); },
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
        push(hs.temp, Math.max(0, ...s.temps.map((x) => x.celsius)));
        last = s;
        errEl.replaceChildren();
        ready();
        dash.classList.remove("loading");
        paint(s);
      } catch (e) {
        ready();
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
