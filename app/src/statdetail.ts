// Detail views of the "서버 상태" page (CPU, memory, temperatures, network) and of one process.
// Each shows a live part at the top (the same readings and graphs as the card, larger, refreshed while
// the view is open) and, below it, what the server says in detail: read once and again on refresh.
// The report has one generic shape (findings + sections), so one renderer draws all of them.

import { api, errText, type DetailKind, type DetailReport, type DetailSection, type Server, type ServerStats, type StatProc } from "./api";
import { bar, fmtPct, fmtRate, fmtUptime, grade, histOf, push, spark, tempGrade } from "./statlib";
import { fmtBytes } from "./transfers";
import { clear, h, modal } from "./util";
import { t, tr } from "./i18n";
import { cronHuman } from "./cron";

const TITLE: Record<DetailKind, () => string> = { cpu: () => t("🧠 CPU"), mem: () => t("🧮 메모리"), temp: () => t("🌡 온도"), net: () => t("🌐 네트워크") };

function sectionEl(s: DetailSection): HTMLElement {
  const kids: (Node | null)[] = [h("div", { class: "st-ct" }, s.title)];
  if (s.pairs.length) kids.push(h("div", { class: "dt-pairs" }, ...s.pairs.flatMap(([k, v]) => [h("div", { class: "muted" }, k), h("div", { class: "mono dt-v" }, v)])));
  if (s.columns.length) {
    const cron = s.cron_col ?? -1;
    // A schedule can be turned into plain words: click one (or the column title) to show / hide the explanation.
    const cells: { cell: HTMLElement; say: HTMLElement; text: string }[] = [];
    let all = false;
    const paintAll = () => { for (const c of cells) c.say.hidden = !(all || c.cell.classList.contains("on")); };
    const head = s.columns.map((c, i) => i === cron
      ? h("th", { class: "dt-cron-h", title: t("누르면 모든 주기를 쉬운 말로 풀어 보여 줍니다"), onclick: () => { all = !all; for (const c of cells) c.cell.classList.toggle("on", all); paintAll(); } }, `${c} ⓘ`)
      : h("th", {}, c));
    const body = s.rows.map((r, ri) => {
      const tone = s.row_tone?.[ri] ?? "";
      const tip = s.row_tip?.[ri] ?? "";
      return h("tr", { class: tone ? `dt-${tone}` : "", title: tip ? tr(tip) : "" }, ...r.map((c, i) => {
        if (i === cron && c) {
          const text = cronHuman(c.replace(/\s+/g, " ").trim());
          const say = h("div", { class: "dt-cron-say" }, text ?? t("이 형식은 쉬운 말로 풀지 못했습니다"));
          say.hidden = true;
          const cell = h("td", { class: "mono dt-cron", title: text ?? "" }, h("span", { class: "dt-cron-x" }, c), say);
          cell.addEventListener("click", () => { cell.classList.toggle("on"); paintAll(); });
          cells.push({ cell, say, text: text ?? "" });
          return cell;
        }
        return h("td", { class: i === 0 ? "mono" : "" }, c);
      }));
    });
    kids.push(h("div", { class: "st-scroll" }, h("table", { class: "st-table dk-table dt-sec" }, h("thead", {}, h("tr", {}, ...head)), h("tbody", {}, ...body))));
  }
  if (s.lines.length) kids.push(h("pre", { class: "dk-pre mono" }, s.lines.join("\n")));
  if (s.note) kids.push(h("div", { class: "muted st-sub" }, s.note));
  return h("div", { class: "st-card" }, ...kids);
}

/** Findings and sections of a report (used by the detail views and the process dialog). */
export function reportEls(r: DetailReport): HTMLElement[] {
  const icon = { bad: "✕", warn: "⚠", info: "ℹ", good: "✓" };
  const out: HTMLElement[] = [];
  if (r.findings.length) out.push(h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("요약")), h("div", { class: "dk-finds" },
    ...r.findings.map((f) => h("div", { class: `dk-find ${f.level}` }, h("b", {}, `${icon[f.level]} ${f.title}`), f.detail ? h("div", { class: "muted" }, f.detail) : null)))));
  for (const s of r.sections) out.push(sectionEl(s));
  return out;
}

/** The busiest processes of the last reading; a click opens that process. */
function procTable(server: Server, rows: StatProc[], key: "cpu" | "rss"): HTMLElement {
  return h("table", { class: "st-table dk-table" },
    h("thead", {}, h("tr", {}, ...[t("PID"), t("이름"), t("사용자"), t("CPU %"), t("메모리"), t("스레드")].map((x, i) => h("th", { class: i >= 3 ? "num" : "" }, x)))),
    h("tbody", {}, ...[...rows].sort((a, b) => (key === "cpu" ? b.cpu - a.cpu : b.rss - a.rss)).slice(0, 8).map((p) =>
      h("tr", { class: "dt-click", title: p.cmd || p.name, onclick: () => void showProcess(server, p.pid, p.name) },
        h("td", { class: "mono" }, String(p.pid)), h("td", {}, p.name), h("td", {}, p.user || "?"),
        h("td", { class: `mono num ${p.cpu >= 50 ? "bad" : p.cpu >= 20 ? "warn" : ""}` }, p.cpu.toFixed(1)),
        h("td", { class: "mono num" }, fmtBytes(p.rss)), h("td", { class: "mono num" }, String(p.threads))))));
}

/** One process in a dialog: what `/proc/<pid>` says. */
export async function showProcess(server: Server, pid: number, name: string): Promise<void> {
  const body = h("div", { class: "dt-proc" }, h("div", { class: "muted st-wait" }, t("서버에 연결해 읽는 중…")));
  void modal(`${name} (PID ${pid})`, body, [{ label: t("닫기") }], { wide: true });
  try {
    body.replaceChildren(...reportEls(await api.processDetail(server.id, pid)));
  } catch (e) {
    body.replaceChildren(h("div", { class: "callout bad" }, errText(e)));
  }
}

export function renderStatDetail(container: HTMLElement, server: Server, kind: DetailKind, back: () => void): void {
  const id = server.id;
  const live = h("div", {});
  const body = h("div", {});
  const refresh = h("button", { class: "btn small", type: "button", onclick: () => void load() }, t("↻ 새로고침"));
  clear(container);
  container.append(h("div", { class: "st-head" },
    h("button", { class: "btn small ghost", type: "button", onclick: back }, t("← 서버 상태")),
    h("b", {}, TITLE[kind]()), h("span", { class: "muted" }, `  ${server.name} · ${server.user}@${server.host}`), h("span", { class: "spacer" }), refresh), live, body);

  const paintLive = (s: ServerStats) => {
    const hs = histOf(id);
    const kids: (Node | null)[] = [];
    if (kind === "cpu") {
      const c = s.cpu;
      kids.push(h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("지금 ({0}코어 · 가동 {1})", s.cores, fmtUptime(s.uptime_secs))),
        h("div", { class: "st-big" }, h("span", { class: `v ${grade(c.total)}` }, fmtPct(c.total)),
          h("span", { class: "muted st-sub" }, t("사용자 {0} · 시스템 {1} · I/O대기 {2}{3}", c.user.toFixed(1), c.system.toFixed(1), c.iowait.toFixed(1), c.steal > 0.1 ? t(" · 도둑 {0}", c.steal.toFixed(1)) : ""))),
        spark(hs.cpu, 100, grade(c.total), 90),
        c.per_core.length > 1 ? h("div", { class: "st-cores" }, ...c.per_core.map((x, i) => h("div", { class: "st-core", title: t("코어 {0}: {1}", i, fmtPct(x)) }, h("span", { class: "muted" }, String(i)), bar(x), h("span", { class: "mono" }, `${Math.round(x)}`)))) : null,
        h("div", { class: "muted st-sub" }, t("부하 평균 {0}", s.load.map((x) => x.toFixed(2)).join(" · ")))),
        h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("CPU 를 많이 쓰는 프로세스 (눌러서 자세히)")), h("div", { class: "st-scroll" }, procTable(server, s.procs, "cpu"))));
    } else if (kind === "mem") {
      const m = s.mem;
      const pct = m.total ? (m.used / m.total) * 100 : 0;
      const usedP = pct, cacheP = m.total ? (Math.min(m.cached + m.buffers, m.total - m.used) / m.total) * 100 : 0;
      kids.push(h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("지금")),
        h("div", { class: "st-big" }, h("span", { class: `v ${grade(pct)}` }, fmtPct(pct)), h("span", { class: "muted st-sub" }, t("{0} 사용 / {1} · 여유 {2}", fmtBytes(m.used), fmtBytes(m.total), fmtBytes(m.available)))),
        h("div", { class: "st-stack" }, h("div", { class: `used ${grade(pct)}`, style: `width:${usedP.toFixed(1)}%` }), h("div", { class: "cache", style: `width:${cacheP.toFixed(1)}%` })),
        h("div", { class: "muted st-sub" }, t("■ 프로그램 {0}  ■ 캐시 {1} (필요하면 비워짐)", fmtBytes(m.used), fmtBytes(m.cached + m.buffers))),
        spark(hs.mem, 100, grade(pct), 90),
        m.swap_total ? h("div", { class: "st-row" }, h("span", {}, t("스왑")), bar((m.swap_used / m.swap_total) * 100, m.swap_used / m.swap_total > 0.5 ? "warn" : "good"), h("span", { class: "mono" }, `${fmtBytes(m.swap_used)} / ${fmtBytes(m.swap_total)}`)) : h("div", { class: "muted st-sub" }, t("스왑 없음"))),
        h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("메모리를 많이 쓰는 프로세스 (눌러서 자세히)")), h("div", { class: "st-scroll" }, procTable(server, s.procs, "rss"))));
    } else if (kind === "temp") {
      const hot = Math.max(0, ...s.temps.map((x) => x.celsius));
      kids.push(h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("지금")),
        s.temps.length ? h("div", { class: "st-big" }, h("span", { class: `v ${tempGrade(hot)}` }, `${hot.toFixed(0)}°C`), h("span", { class: "muted st-sub" }, t("가장 뜨거운 곳"))) : null,
        s.temps.length ? spark(hs.temp, 100, tempGrade(hot), 90) : h("div", { class: "muted st-sub" }, t("읽을 수 있는 온도 센서가 없습니다 (가상 머신·일부 장비는 센서를 보여 주지 않습니다).")),
        ...s.temps.map((x) => h("div", { class: "st-row" }, h("span", { title: x.name }, `${x.cpu ? "🔥 " : ""}${x.name}`), bar(Math.min(100, x.celsius), tempGrade(x.celsius), `${x.celsius}°C`), h("span", { class: `mono ${tempGrade(x.celsius)}` }, `${x.celsius.toFixed(0)}°C`)))));
    } else {
      const top = Math.max(1024, ...hs.rx, ...hs.tx);
      kids.push(h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("지금")),
        h("div", { class: "st-big" }, h("span", { class: "v rx" }, `▼ ${fmtRate(s.net.rx_bps)}`), h("span", { class: "v tx" }, `▲ ${fmtRate(s.net.tx_bps)}`)),
        h("div", { class: "st-twin" }, spark(hs.rx, top, "rx", 90), spark(hs.tx, top, "tx", 90)),
        h("div", { class: "muted st-sub" }, t("그래프 높이 = {0}/s (최근 {1}회 읽은 값 중 최대)", fmtBytes(Math.round(top)), hs.rx.length)),
        ...s.net.ifaces.map((i) => h("div", { class: "st-row" }, h("span", { class: "mono" }, i.name), h("span", {}), h("span", { class: "mono muted" }, `▼ ${fmtRate(i.rx_bps)}  ▲ ${fmtRate(i.tx_bps)}`)))));
    }
    live.replaceChildren(...(kids.filter((x) => x !== null) as Node[]));
  };

  let timer: number | null = null;
  let inflight = false;
  const tick = async () => {
    if (!live.isConnected) { if (timer !== null) window.clearInterval(timer); timer = null; return; }
    if (inflight) return;
    inflight = true;
    try {
      const s = await api.serverStats(id);
      if (!live.isConnected) return;
      const hs = histOf(id);
      push(hs.cpu, s.cpu.total);
      push(hs.mem, s.mem.total ? (s.mem.used / s.mem.total) * 100 : 0);
      push(hs.rx, s.net.rx_bps);
      push(hs.tx, s.net.tx_bps);
      push(hs.temp, Math.max(0, ...s.temps.map((x) => x.celsius)));
      paintLive(s);
    } catch (e) {
      if (live.isConnected && !live.firstChild) live.replaceChildren(h("div", { class: "callout bad" }, t("서버 상태를 읽지 못했습니다: {0}", errText(e))));
    } finally {
      inflight = false;
    }
  };

  let token = 0;
  async function load() {
    const my = ++token;
    refresh.disabled = true;
    body.replaceChildren(h("div", { class: "muted st-wait" }, t("서버에 연결해 읽는 중…")));
    try {
      const r = await api.serverDetail(id, kind);
      if (my !== token || !body.isConnected) return;
      body.replaceChildren(...reportEls(r));
    } catch (e) {
      if (my === token) body.replaceChildren(h("div", { class: "callout bad" }, t("자세한 정보를 읽지 못했습니다: {0}", errText(e))));
    } finally {
      if (my === token) refresh.disabled = false;
    }
  }
  void tick();
  timer = window.setInterval(() => void tick(), 3000);
  void load();
}
