// 상태 and 계정 of a Windows server, read over WinRM with the account saved for the entry. Reading only.
import { api, errText, type RdpHost, type WinAccounts, type WinAnswer, type WinError, type WinStatus } from "./api";
import { clear, copyText, h, toast } from "./util";
import { createBoard } from "./board";
import { fmtBytes } from "./transfers";
import { t } from "./i18n";
import { waiting } from "./waiting";

export type WinWhat = "status" | "accounts";

type Entry = { busy: boolean; answer?: WinAnswer<WinStatus & WinAccounts>; at?: string };

const command = (text: string) => h("div", { class: "wm-cmd" }, h("pre", { class: "snippet" }, text),
  h("button", { class: "btn small", type: "button", onclick: () => void copyText(text) }, t("복사")));

/** Why the server was not read, and what to do about it. `retry` reads it again. */
export function winFailure(x: RdpHost, err: WinError, hooks: { edit: (x: RdpHost) => void; retry: () => Promise<void> | void }): HTMLElement {
  const box = h("div", { class: "wm-fail" });
  const title = (s: string) => box.append(h("p", {}, h("b", {}, s)));
  const say = (s: string) => box.append(h("p", { class: "muted" }, s));
  if (err.kind === "no_account") {
    title(t("계정과 비밀번호가 필요합니다"));
    say(t("이 서버의 로컬 관리자 계정(보통 Administrator)과 비밀번호를 저장해 주세요."));
    box.append(h("button", { class: "btn small primary", onclick: () => hooks.edit(x) }, t("편집")));
    return box;
  }
  if (err.kind === "untrusted") {
    title(t("이 PC 에서 한 번 등록해야 하는 서버입니다"));
    say(t("도메인에 속하지 않은 서버는 이 PC 의 WinRM ‘신뢰 대상’ 에 올려야 접속할 수 있습니다. 이 서버의 주소 하나만 추가하며, Windows 가 관리자 승인을 한 번 묻습니다."));
    const b = h("button", { class: "btn small primary" }, t("{0} 등록하고 다시 시도", x.host));
    b.onclick = async () => {
      b.disabled = true;
      try { await api.winTrust(x.id); await hooks.retry(); }
      catch (e) { toast(errText(e), "err"); b.disabled = false; }
    };
    box.append(b);
    return box;
  }
  if (err.kind === "unreachable" || err.kind === "timeout") {
    title(err.kind === "timeout" ? t("시간 안에 답이 오지 않았습니다") : t("서버에 연결하지 못했습니다"));
    say(err.message);
    say(t("주소가 맞고 서버가 켜져 있다면, 서버에서 원격 관리(WinRM)가 꺼져 있거나 방화벽이 5985 포트를 막고 있을 수 있습니다. 서버의 관리자 PowerShell 에서 켭니다:"));
    box.append(command("Enable-PSRemoting -SkipNetworkProfileCheck -Force"));
    say(t("서버의 네트워크가 ‘공용’ 이면 같은 대역에서만 접속됩니다. 다른 대역이면 이 PC 의 IP 만 허용해 주세요:"));
    box.append(command(`Set-NetFirewallRule -Name 'WINRM-HTTP-In-TCP-PUBLIC' -RemoteAddress <${t("이 PC 의 IP")}>`));
  } else if (err.kind === "denied") {
    title(t("서버가 접속을 거절했습니다"));
    say(t("계정과 비밀번호를 확인해 주세요. Administrator 가 아닌 관리자 계정은 서버에서 아래 설정을 한 번 해야 원격으로 관리할 수 있습니다(그 서버의 로컬 관리자 계정 전체에 원격 관리자 권한을 허용하는 설정입니다):"));
    box.append(command("New-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force"));
    box.append(h("button", { class: "btn small", onclick: () => hooks.edit(x) }, t("편집")));
  } else {
    title(t("읽지 못했습니다"));
    say(err.message);
  }
  return box;
}

export function createWinManage(hooks: { edit: (x: RdpHost) => void }) {
  const el = h("div", { class: "wm hidden" });
  /** What was read last, per server and page, until the vault locks. */
  const seen = new Map<string, Entry>();
  let current: { x: RdpHost; what: WinWhat } | null = null;
  let generation = 0;

  const keyOf = (id: string, what: WinWhat) => `${id} ${what}`;

  async function load(x: RdpHost, what: WinWhat) {
    const key = keyOf(x.id, what);
    if (seen.get(key)?.busy) return;
    const mine = generation;
    const old = seen.get(key);
    seen.set(key, { ...old, busy: true });
    paint();
    let answer: WinAnswer<WinStatus & WinAccounts>;
    try { answer = await api.winQuery<WinStatus & WinAccounts>(x.id, what); }
    catch (e) { answer = { error: { kind: "other", message: errText(e) } }; }
    // the vault was locked, or the entry changed, while the server was answering
    if (mine !== generation || !seen.has(key)) return;
    seen.set(key, { busy: false, answer, at: new Date().toLocaleTimeString() });
    paint();
  }

  const pct = (used: number, all: number) => (all > 0 ? Math.min(100, Math.max(0, Math.round((used / all) * 100))) : 0);
  const gauge = (value: number) => h("div", { class: "wm-gauge" }, h("i", { class: value >= 90 ? "bad" : value >= 75 ? "warn" : "", style: `width:${value}%` }));
  const card = (title: string, ...body: (Node | string | null)[]) => h("section", { class: "wm-card" }, h("h4", {}, title), ...body);
  const table = (head: string[], rows: (Node | string)[][]) => h("table", { class: "report" },
    h("thead", {}, h("tr", {}, ...head.map((x) => h("th", {}, x)))),
    h("tbody", {}, ...rows.map((r) => h("tr", {}, ...r.map((c) => h("td", {}, c))))));

  function uptime(s: number): string {
    const d = Math.floor(s / 86400), hr = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? t("{0}일 {1}시간", d, hr) : t("{0}시간 {1}분", hr, m);
  }

  // 상태: cards that are moved and resized by hand, like the 대시보드's (the arrangement is kept on this PC)
  const slot = () => {
    const title = h("b", {}), body = h("div", { class: "wm-body" });
    return { title, body, el: h("div", { class: "db-card" }, h("div", { class: "db-card-h" }, title), body) };
  };
  const slots = { server: slot(), mem: slot(), cpu: slot(), disks: slot(), stopped: slot(), procs: slot() };
  type SlotId = keyof typeof slots;
  const present = new Set<string>();
  const boardCard = (id: SlotId, title: string, def: [number, number, number, number]) => ({ id, title, el: slots[id].el, min: [3, 3] as [number, number], def, fit: true });
  const board = createBoard({
    key: "ess.winStatusLayout",
    stackBelow: 560,
    shown: Object.keys(slots),
    available: (id) => present.has(id),
    cards: [
      boardCard("server", t("서버"), [0, 0, 6, 4]),
      boardCard("mem", t("메모리"), [6, 0, 6, 4]),
      boardCard("cpu", "CPU", [0, 4, 6, 4]),
      boardCard("disks", t("디스크"), [6, 4, 6, 5]),
      boardCard("stopped", t("멈춘 서비스"), [0, 8, 6, 8]),
      boardCard("procs", t("프로세스"), [6, 9, 6, 10]),
    ],
  });

  function fillStatus(d: WinStatus) {
    present.clear();
    const fill = (id: SlotId, title: string, ...body: (Node | string | null)[]) => {
      present.add(id);
      slots[id].title.textContent = title;
      slots[id].body.replaceChildren(...body.filter((x): x is Node | string => x !== null));
    };
    const o = d.os;
    if (o) {
      const used = o.mem_total - o.mem_free;
      fill("server", t("서버"),
        h("div", {}, h("b", {}, o.caption), h("span", { class: "muted" }, ` ${o.version}`)),
        h("div", { class: "muted" }, `${o.name} · ${o.domain ? t("도메인 가입") : t("작업 그룹")} · ${t("가동 {0}", uptime(o.uptime))}`),
        d.ips?.length ? h("div", { class: "mono muted small" }, d.ips.join("  ")) : null);
      fill("mem", t("메모리"), h("div", {}, `${fmtBytes(used)} / ${fmtBytes(o.mem_total)} (${pct(used, o.mem_total)}%)`), gauge(pct(used, o.mem_total)));
    }
    if (d.cpu) fill("cpu", "CPU", h("div", {}, t("사용률 {0}% · 논리 프로세서 {1}개", d.cpu.load, d.cpu.cores)), gauge(d.cpu.load), h("div", { class: "muted small" }, d.cpu.name));
    if (d.disks) fill("disks", t("디스크"), ...d.disks.map((k) => h("div", { class: "wm-disk" },
      h("div", {}, h("b", {}, k.id), k.label ? ` ${k.label}` : "", h("span", { class: "muted" }, ` · ${t("남음 {0} / {1}", fmtBytes(k.free), fmtBytes(k.size))}`)),
      gauge(pct(k.size - k.free, k.size)))));
    if (d.stopped) fill("stopped", t("자동 시작인데 멈춰 있는 서비스 ({0})", d.stopped.length),
      d.stopped.length ? table([t("이름"), t("표시 이름")], d.stopped.map((s) => [s.name, s.display])) : h("div", { class: "muted" }, t("없습니다")),
      d.stopped.length ? h("div", { class: "muted small" }, t("필요할 때만 켜지는 서비스는 멈춰 있는 것이 정상입니다.")) : null);
    if (d.procs) fill("procs", t("메모리를 많이 쓰는 프로세스"), table([t("이름"), "PID", t("메모리")], d.procs.map((p) => [p.name, String(p.pid), fmtBytes(p.mem)])));
  }

  function accounts(d: WinAccounts): HTMLElement {
    const tags = (a: WinAccounts["accounts"][number]) => {
      const out = h("span", { class: "wm-tags" });
      const tag = (s: string, kind = "") => out.append(h("span", { class: `pill ${kind}` }, s));
      if (a.admin) tag(t("관리자"), "warn");
      if (a.builtin_admin) tag(t("기본 Administrator"));
      if (a.disabled) tag(t("사용 안 함"));
      else tag(t("사용 중"), "ok");
      if (a.locked) tag(t("잠김"), "bad");
      if (a.no_password_needed && !a.disabled) tag(t("빈 암호 허용"), "warn");
      if (a.no_expire && !a.disabled) tag(t("암호 만료 없음"));
      return out;
    };
    const list = [...d.accounts].sort((a, b) => Number(a.disabled) - Number(b.disabled) || Number(b.admin) - Number(a.admin) || a.name.localeCompare(b.name));
    return h("div", { class: "wm-cards one wm-accounts" }, card(t("로컬 계정 ({0})", list.length),
      table([t("계정"), t("상태"), t("그룹"), t("마지막 로그인"), t("암호 사용 일수")], list.map((a) => [
        h("div", {}, h("b", {}, a.name), a.description ? h("div", { class: "muted small" }, a.description) : null),
        tags(a),
        a.groups.join(", ") || "-",
        a.last_login ?? t("기록 없음"),
        a.password_days == null ? "-" : t("{0}일", a.password_days),
      ]))));
  }

  function paint() {
    clear(el);
    if (!current) return;
    const { x, what } = current;
    const e = seen.get(keyOf(x.id, what));
    const bar = h("div", { class: "wm-bar" },
      what === "status" && e?.answer?.data ? board.tools : null,
      h("span", { class: "muted" }, e?.busy ? (e.answer?.data ? t("서버에서 읽는 중…") : "") : e?.at ? t("{0} 에 읽음", e.at) : ""),
      h("button", { class: "btn small", disabled: !!e?.busy, onclick: () => void load(x, what) }, t("새로 고침")));
    el.append(bar);
    const a = e?.answer;
    if (e?.busy && !a?.data) { el.append(waiting(t("서버에서 읽는 중…"))); return; }
    if (!a) return;
    if (a.error) { el.append(winFailure(x, a.error, { edit: hooks.edit, retry: () => load(x, what) })); return; }
    if (!a.data) return;
    const missing = a.data.errors ?? [];
    if (missing.length) el.append(h("div", { class: "wm-partial" }, t("일부는 읽지 못했습니다:"), ...missing.map((m) => h("div", { class: "muted small" }, `${m.section}: ${m.message}`))));
    if (what !== "status") { el.append(accounts(a.data)); return; }
    fillStatus(a.data);
    el.append(board.el);
    board.relayout(); // once it is on the page, so that it knows its width
  }

  return {
    el,
    /** Show a page of a server (`null`: nothing). The first time it is read at once, later what was read is shown. */
    show(x: RdpHost | null, what: WinWhat | null) {
      current = x && what ? { x, what } : null;
      el.classList.toggle("hidden", !current);
      paint();
      if (current && !seen.has(keyOf(current.x.id, current.what))) void load(current.x, current.what);
    },
    /** The entry was edited or removed: what was read with the old values is dropped. */
    forget(id: string) {
      seen.delete(keyOf(id, "status"));
      seen.delete(keyOf(id, "accounts"));
    },
    clear() {
      generation++;
      seen.clear();
      current = null;
      el.classList.add("hidden");
      clear(el);
    },
  };
}
