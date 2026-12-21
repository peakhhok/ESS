// The "📈 로그" view of 서버 상태: what the optional recorder on the server wrote down. Without the recorder this
// page offers to turn it on (and says exactly what is installed); with it, it shows the last hours or days as graphs
// plus a short list of what was noteworthy. Read-only except for the two buttons that install / remove the recorder.

import { api, errText, type Overview, type RecChange, type RecFinding, type RecHistory, type RecPoint, type RecStatus, type Server } from "./api";
import { fmtBytes } from "./transfers";
import { clear, h, modal, toast } from "./util";
import { t } from "./i18n";

const RANGES: [number, string][] = [[1, "1시간"], [6, "6시간"], [24, "24시간"], [168, "7일"], [336, "14일"]];
let hours = 24;

const p2 = (n: number) => String(n).padStart(2, "0");
const clock = (s: number) => { const d = new Date(s * 1000); return `${p2(d.getHours())}:${p2(d.getMinutes())}`; };
const dayClock = (s: number) => { const d = new Date(s * 1000); return `${d.getMonth() + 1}/${d.getDate()} ${clock(s)}`; };

/** "3시간 20분" style length from minutes. */
function mins(m: number): string {
  const x = Math.round(m);
  return x >= 60 ? t("{0}시간 {1}분", Math.floor(x / 60), x % 60) : t("{0}분", x);
}

const whoText = (n: string) => (n ? t(" (주로 {0})", n) : "");

/** One finding in words. The server sends numbers and times; the wording and the time zone are this screen's. */
export function findingText(f: RecFinding): { title: string; detail: string } {
  switch (f.kind) {
    case "cpu_high":
      return { title: t("CPU 사용률이 90%를 넘은 구간이 {0}번 있었습니다", f.count), detail: t("가장 길었던 것: {0}부터 {1} 동안{2}", dayClock(f.t), mins(f.value), whoText(f.name)) };
    case "mem_low":
      return { title: t("쓸 수 있는 메모리가 10% 아래로 내려간 구간이 {0}번 있었습니다", f.count), detail: t("가장 길었던 것: {0}부터 {1} 동안{2}", dayClock(f.t), mins(f.value), f.name ? t(" (메모리를 가장 많이 쓴 것: {0})", f.name) : "") };
    case "temp_high":
      return { title: t("온도가 85°C 이상이던 구간이 {0}번 있었습니다", f.count), detail: t("가장 길었던 것: {0}부터 {1} 동안", dayClock(f.t), mins(f.value)) };
    case "disk_fill":
      return { title: t("디스크 {0}: 지금 속도라면 약 {1}일 뒤 가득 찹니다", f.name, Math.max(1, Math.round(f.value))), detail: t("수집된 기간 동안 계속 늘어난 속도로 계산한 예상입니다. 큰 파일·로그·백업이 쌓이고 있는지 확인하세요.") };
    case "disk_high":
      return { title: t("디스크 {0} 가 {1}% 찼습니다", f.name, Math.round(f.value)), detail: t("가득 차면 서비스가 멈추거나 로그·데이터가 저장되지 않을 수 있습니다.") };
    case "reboot":
      return { title: t("서버가 {0}번 다시 시작되었습니다", f.count), detail: t("마지막으로 켜진 시각: {0}", dayClock(f.t)) };
    case "gap":
      return { title: t("로그가 끊긴 구간이 {0}번 있습니다 (합계 약 {1})", f.count, mins(f.value)), detail: t("서버가 꺼져 있었거나 로그 수집기가 멈췄을 수 있습니다. 마지막으로 끊긴 시각: {0}", dayClock(f.t)) };
    default:
      return { title: t("눈에 띄는 문제가 없습니다"), detail: "" };
  }
}

const SVG = "http://www.w3.org/2000/svg";
const W = 600, H = 120;

interface Series { name: string; cls: string; get: (p: RecPoint) => number | null }

/** A line graph of `series` over the time range of `hist`, with a hover read-out (time, values, busiest programs). */
function chart(title: string, hist: RecHistory, series: Series[], opts: { max: number | null; fmt: (n: number) => string; busy?: boolean }): HTMLElement {
  const { from, to, step, points } = hist;
  const span = Math.max(1, to - from);
  const vals = points.flatMap((p) => series.map((s) => s.get(p))).filter((v): v is number => v !== null);
  const top = opts.max ?? Math.max(1, ...vals) * 1.1;
  const x = (tm: number) => ((tm - from) / span) * W;
  const y = (v: number) => H - 2 - (Math.min(v, top) / top) * (H - 6);
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", "rh-svg");
  for (const f of [0.25, 0.5, 0.75]) {
    const l = document.createElementNS(SVG, "line");
    l.setAttribute("x1", "0"); l.setAttribute("x2", String(W)); l.setAttribute("y1", String(H * f)); l.setAttribute("y2", String(H * f)); l.setAttribute("class", "rh-grid");
    svg.append(l);
  }
  for (const s of series) {
    // a stretch with no data (the server was off, the recorder stopped) is left empty, not bridged
    let run: string[] = [];
    let prev = -1;
    const flush = () => {
      if (run.length >= 2) {
        const line = document.createElementNS(SVG, "polyline");
        line.setAttribute("points", run.join(" "));
        line.setAttribute("class", `rh-line ${s.cls}`);
        svg.append(line);
      } else if (run.length === 1) {
        const [cx, cy] = run[0].split(",");
        const dot = document.createElementNS(SVG, "circle");
        dot.setAttribute("cx", cx); dot.setAttribute("cy", cy); dot.setAttribute("r", "1.6"); dot.setAttribute("class", `rh-dot ${s.cls}`);
        svg.append(dot);
      }
      run = [];
    };
    for (const p of points) {
      const v = s.get(p);
      if (v === null || (prev >= 0 && p.t - prev > step * 2.5)) flush();
      if (v !== null) { run.push(`${x(p.t).toFixed(1)},${y(v).toFixed(1)}`); prev = p.t; }
    }
    flush();
  }
  const cursor = h("div", { class: "rh-cursor", hidden: true });
  const tip = h("div", { class: "rh-tip", hidden: true });
  const area = h("div", { class: "rh-area" }, svg, cursor, tip);
  area.addEventListener("mousemove", (e) => {
    if (!points.length) return;
    const r = area.getBoundingClientRect();
    const frac = Math.max(0, Math.min(1, (e.clientX - r.left) / Math.max(1, r.width)));
    const tm = from + frac * span;
    let best = points[0];
    for (const p of points) if (Math.abs(p.t - tm) < Math.abs(best.t - tm)) best = p;
    if (Math.abs(best.t - tm) > Math.max(step * 2.5, span / 60)) { cursor.hidden = true; tip.hidden = true; return; }
    cursor.hidden = false; tip.hidden = false;
    cursor.style.left = `${(x(best.t) / W) * 100}%`;
    const lines: (string | HTMLElement)[] = [h("b", {}, dayClock(best.t)) as HTMLElement];
    for (const s of series) { const v = s.get(best); if (v !== null) lines.push(h("div", {}, `${s.name}: ${opts.fmt(v)}`)); }
    if (opts.busy && best.top_cpu.length) lines.push(h("div", { class: "rh-top" }, t("CPU: {0}", best.top_cpu.map(([n, v]) => `${n} ${Math.round(v)}%`).join(", "))));
    if (opts.busy && best.top_mem.length) lines.push(h("div", { class: "rh-top" }, t("메모리: {0}", best.top_mem.map(([n, v]) => `${n} ${Math.round(v)}MB`).join(", "))));
    tip.replaceChildren(...lines);
    tip.style.left = frac > 0.6 ? "auto" : `${(x(best.t) / W) * 100 + 2}%`;
    tip.style.right = frac > 0.6 ? `${100 - (x(best.t) / W) * 100 + 2}%` : "auto";
  });
  area.addEventListener("mouseleave", () => { cursor.hidden = true; tip.hidden = true; });
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => from + f * span);
  const fmtT = (s: number) => (span > 36 * 3600 ? dayClock(s) : clock(s));
  const legend = series.length > 1 ? h("span", { class: "rh-legend" }, ...series.map((s) => h("span", {}, h("i", { class: `rh-sw ${s.cls}` }), s.name))) : null;
  return h("div", { class: "st-card rh-card" },
    h("div", { class: "st-ct" }, title, h("span", { class: "spacer" }), legend, h("span", { class: "muted rh-max" }, t("최대 {0}", opts.fmt(top)))),
    area,
    h("div", { class: "rh-x" }, ...ticks.map((s) => h("span", {}, fmtT(s)))));
}

const pct = (n: number) => `${n.toFixed(n >= 10 ? 0 : 1)}%`;

function paintCharts(hist: RecHistory): HTMLElement {
  const mounts = [...new Set(hist.points.flatMap((p) => p.disks.map((d) => d[0])))].slice(0, 5);
  const classes = ["s1", "s2", "s3", "s4", "s5"];
  return h("div", { class: "rh-charts" },
    chart(t("CPU 사용률"), hist, [{ name: t("평균"), cls: "s1", get: (p) => p.cpu }, ...(hist.step > 60 ? [{ name: t("최고"), cls: "s3", get: (p: RecPoint) => p.cpu_max }] : [])], { max: 100, fmt: pct, busy: true }),
    chart(t("메모리 사용률"), hist, [{ name: t("메모리"), cls: "s1", get: (p) => p.mem }, { name: t("스왑"), cls: "s3", get: (p) => p.swap }], { max: 100, fmt: pct, busy: true }),
    chart(t("부하 (1분 평균)"), hist, [{ name: t("부하"), cls: "s1", get: (p) => p.load }], { max: null, fmt: (n) => n.toFixed(2) }),
    chart(t("네트워크"), hist, [{ name: t("받기"), cls: "s2", get: (p) => p.rx }, { name: t("보내기"), cls: "s1", get: (p) => p.tx }], { max: null, fmt: (n) => `${fmtBytes(Math.round(n))}/s` }),
    chart(t("디스크 사용률"), hist, mounts.map((m, i) => ({ name: m, cls: classes[i % classes.length], get: (p: RecPoint) => p.disks.find((d) => d[0] === m)?.[1] ?? null })), { max: 100, fmt: pct }),
    hist.points.some((p) => p.temp !== null) ? chart(t("온도"), hist, [{ name: t("가장 높은 센서"), cls: "s3", get: (p) => p.temp }], { max: null, fmt: (n) => `${n.toFixed(0)}°C` }) : null);
}

const SCHED_TEXT: Record<string, string> = {
  systemd: "systemd 타이머 (ess-rec.timer)",
  cron: "cron (/etc/cron.d/ess-rec)",
  crontabs: "cron (/etc/crontabs/ess-rec)",
};

export function renderRecHistory(container: HTMLElement, server: Server, ov: Overview, back: () => void): void {
  const stored = ov.sudo_servers.includes(server.id) || server.user === "root";
  let token = 0;
  const body = h("div", { class: "rh-body" });
  const refresh = h("button", { class: "btn small", type: "button", onclick: () => void load() }, t("↻ 새로고침"));
  clear(container);
  container.append(
    h("div", { class: "st-head" },
      h("button", { class: "btn small ghost", type: "button", onclick: back }, t("← 서버 상태")),
      h("b", {}, t("📈 로그")), h("span", { class: "muted" }, `  ${server.name} · ${server.user}@${server.host}`), h("span", { class: "spacer" }), refresh),
    body);

  /** Ask for the sudo password when this server has none saved; resolves to the password ("" = use the saved one) or null (cancelled). */
  const askAdmin = (title: string, intro: Node[], okLabel: string, run: (pw: string | null) => Promise<RecChange>, danger = false): Promise<RecChange | null> => {
    let result: RecChange | null = null;
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이번 작업에만 사용, 저장 안 함)") }) as HTMLInputElement;
    const err = h("div", { class: "callout bad", hidden: true });
    const content = h("div", {}, ...intro, stored ? null : h("div", { class: "rh-pw" }, pw), err);
    return modal(title, content, [
      { label: t("취소") },
      { label: okLabel, kind: danger ? "danger" : "primary", run: async () => {
        if (!stored && !pw.value) { err.hidden = false; err.textContent = t("sudo 비밀번호를 입력하세요."); return false; }
        try {
          const r = await run(stored ? null : pw.value);
          if (!r.ok) { err.hidden = false; err.textContent = r.detail; return false; }
          result = r;
        } catch (e) { err.hidden = false; err.textContent = errText(e); return false; }
        return true;
      } },
    ], { wide: true }).then(() => result);
  };

  const turnOn = async (st: RecStatus) => {
    const how = st.can === "systemd" ? "systemd 타이머" : "cron";
    const r = await askAdmin(t("📈 로그 켜기"), [
      h("p", {}, t("이 서버에 아주 작은 로그 수집기를 설치합니다. 1분마다 CPU·메모리·디스크·네트워크·온도와 가장 바쁜 프로그램의 이름을 한 줄 적고, 14일이 지난 기록은 지웁니다.")),
      h("ul", { class: "rh-list" },
        h("li", {}, t("로그 스크립트: /usr/local/bin/ess-rec (읽기만 하는 짧은 셸 스크립트)")),
        h("li", {}, t("실행: {0}, 1분마다. 전용 계정 ess-rec (로그인 불가, sudo 없음)", how)),
        h("li", {}, t("로그 파일: /var/lib/ess-rec (하루 한 파일, 합쳐서 최대 몇 MB)")),
        h("li", {}, t("열린 포트 없음 · 서버가 바깥으로 보내는 것 없음 · 명령줄 인자는 기록하지 않음 (프로그램 이름만)"))),
      h("p", { class: "muted" }, t("언제든 ‘로그 끄기’로 스크립트·타이머·계정·로그 파일을 모두 지울 수 있습니다.")),
    ], t("로그 켜기"), (pw) => api.recInstall(server.id, pw));
    if (r) { toast(r.detail); await load(); }
  };

  const turnOff = async () => {
    let keep = false;
    const sel = h("select", { onchange: () => { keep = sel.value === "keep"; } },
      h("option", { value: "all" }, t("로그 파일과 전용 계정까지 모두 지우기")),
      h("option", { value: "keep" }, t("로그 수집만 끄고 지금까지의 로그 파일은 남기기"))) as HTMLSelectElement;
    const r = await askAdmin(t("로그 끄기"), [h("p", {}, t("1분마다 도는 로그 수집을 멈추고 서버에서 지웁니다.")), sel], t("로그 끄기"), (pw) => api.recRemove(server.id, keep, pw), true);
    if (r) { toast(r.detail); await load(); }
  };

  const intro = (st: RecStatus): HTMLElement => {
    const can = st.can === "systemd" || st.can === "cron" || st.can === "crontabs";
    return h("div", { class: "st-card rh-intro" },
      h("div", { class: "st-ct" }, t("로그가 꺼져 있습니다")),
      h("p", {}, t("서버 상태는 지금 이 순간을 보여 줍니다. 로그를 켜면 서버가 1분마다 스스로 수치를 적어 두고, 여기서 지난 며칠의 그래프와 ‘언제 CPU가 튀었는지, 디스크가 며칠 뒤 가득 차는지’ 같은 요약을 볼 수 있습니다.")),
      h("ul", { class: "rh-list" },
        h("li", {}, t("에이전트가 아니라 서버에 놓이는 작은 스크립트와 1분 타이머입니다. 열린 포트도, 바깥으로 보내는 데이터도 없습니다.")),
        h("li", {}, t("프로그램 이름만 적습니다(명령줄·내용은 적지 않음). 14일만 보관하고 하루 약 300KB 입니다.")),
        h("li", {}, t("설치와 제거에는 sudo 권한이 필요합니다."))),
      can
        ? h("div", {}, h("button", { class: "btn primary", type: "button", onclick: () => void turnOn(st) }, t("📈 로그 켜기…")), h("span", { class: "muted" }, t("  이 서버는 {0} 로 돌립니다.", st.can === "systemd" ? "systemd 타이머" : "cron")))
        : h("div", { class: "callout" }, t("이 서버에는 1분마다 일을 돌려 줄 곳(systemd 또는 실행 중인 cron)이 없어 로그를 켤 수 없습니다. 윈도우 서버나 일부 컨테이너가 여기에 해당합니다.")));
  };

  function paintOn(st: RecStatus, hist: RecHistory | null) {
    const range = h("select", { onchange: () => { hours = Number(range.value); void load(); } },
      ...RANGES.map(([n, l]) => h("option", { value: String(n), selected: n === hours }, t(l)))) as HTMLSelectElement;
    const stale = st.last_age !== null && st.last_age > 240;
    const info = h("div", { class: "rh-bar" },
      h("span", { class: stale ? "bad" : "good" }, stale ? t("⚠ 로그 수집이 {0} 전에 멈춘 것 같습니다", mins((st.last_age ?? 0) / 60)) : t("● 로그 수집 중")),
      h("span", { class: "muted" }, ` · ${t(SCHED_TEXT[st.sched] ?? "")} · ${t("로그 파일 {0}개 · {1}", st.files, fmtBytes(st.bytes))}${st.last_age !== null ? ` · ${t("마지막 기록 {0} 전", mins(st.last_age / 60))}` : ""}`),
      h("span", { class: "spacer" }), t("기간"), range,
      h("button", { class: "btn small", type: "button", onclick: () => void turnOff() }, t("로그 끄기…")));
    const parts: (Node | null)[] = [info];
    if (!hist || !hist.has_data) {
      parts.push(h("div", { class: "callout" }, t("로그 수집기는 켜져 있지만 아직 읽을 로그가 없습니다. 1~2분 뒤 ↻ 새로고침을 눌러 보세요.")));
    } else {
      parts.push(h("div", { class: "dk-finds rh-finds" }, ...hist.findings.map((f) => {
        const x = findingText(f);
        return h("div", { class: `dk-find ${f.level}` }, h("b", {}, `${{ bad: "✕", warn: "⚠", info: "ℹ", good: "✓" }[f.level]} ${x.title}`), x.detail ? h("div", { class: "muted" }, x.detail) : null);
      })));
      parts.push(h("div", { class: "muted rh-note" }, t("{0} 부터 {1} 까지 · 로그 {2}줄. 서버 시각 기준의 로그를 이 PC 의 시간대로 보여 줍니다. 그래프 위에 마우스를 올리면 그 시각의 값과 가장 바쁜 프로그램이 나옵니다.", dayClock(hist.from), dayClock(hist.to), hist.samples)));
      parts.push(paintCharts(hist));
    }
    body.replaceChildren(...parts.filter((x): x is Node => x !== null));
  }

  async function load() {
    const my = ++token;
    body.replaceChildren(h("div", { class: "muted st-wait" }, t("서버에서 로그를 읽는 중…")));
    try {
      const st = await api.recStatus(server.id);
      if (my !== token || !container.isConnected) return;
      if (!st.installed) { body.replaceChildren(intro(st)); return; }
      const [st2, hist] = await api.recHistory(server.id, hours);
      if (my !== token || !container.isConnected) return;
      paintOn(st2, hist);
    } catch (e) {
      if (my !== token || !container.isConnected) return;
      body.replaceChildren(h("div", { class: "callout bad" }, t("로그를 읽지 못했습니다: {0}", errText(e))));
    }
  }
  void load();
}
