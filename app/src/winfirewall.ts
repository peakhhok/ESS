// 방화벽 of a Windows server: the three profiles, the inbound rules and what listens, read over WinRM; rules are
// added, turned on or off and (ESS's own) removed. Every change is confirmed over a new connection, and the server
// undoes it by itself when that fails.
import { api, errText, type ChangeRecord, type RdpHost, type WinError, type WinFirewall, type WinFwAction, type WinFwRule } from "./api";
import { clear, fmtDateTime, h, toast } from "./util";
import { winFailure } from "./winmanage";
import { t, tr } from "./i18n";
import { waiting } from "./waiting";

interface Entry {
  busy: boolean;
  error?: WinError;
  data?: WinFirewall;
  history: ChangeRecord[];
  /** How the last change ended. */
  message?: { kind: "ok" | "warn" | "bad"; text: string };
  changing?: boolean;
  query: string;
  all: boolean;
}

const SAFE = () => t("바꾸기 전에 서버가 방화벽 설정 전체를 백업하고, 바꾼 뒤 ESS 가 새로 접속해 성공해야 확정합니다. 접속이 안 되면 서버가 약 2분 뒤 스스로 되돌립니다.");
const PRESETS: [string, string][] = [["HTTP 80", "80"], ["HTTPS 443", "443"], [t("원격 데스크톱 3389"), "3389"], ["SQL Server 1433", "1433"], [t("파일 공유 445"), "445"]];

const profileName = (n: string) => (n === "Domain" ? t("도메인") : n === "Private" ? t("개인") : n === "Public" ? t("공용") : n);
const portText = (r: WinFwRule) => {
  const proto = r.proto && r.proto !== "Any" ? r.proto : "";
  const ports = r.ports && r.ports !== "Any" ? r.ports : t("모든 포트");
  return proto ? `${ports} / ${proto}` : ports;
};
const fromText = (f: string) => (!f || f === "Any" ? t("모든 곳") : f);

export function createWinFirewall(hooks: { edit: (x: RdpHost) => void }) {
  const el = h("div", { class: "wm wf hidden" });
  const seen = new Map<string, Entry>();
  let current: RdpHost | null = null;
  let generation = 0;

  async function load(x: RdpHost) {
    let e = seen.get(x.id);
    if (e?.busy) return;
    const mine = generation;
    e = { history: [], query: "", all: false, ...e, busy: true, error: undefined };
    seen.set(x.id, e);
    paint();
    try {
      const a = await api.winFirewall(x.id);
      if (mine !== generation || seen.get(x.id) !== e) return;
      e.data = a.data ?? e.data;
      e.error = a.error;
    } catch (err) {
      e.error = { kind: "other", message: errText(err) };
    }
    try { e.history = (await api.changeHistory(x.id)).filter((r) => r.kind === "firewall").slice(0, 50); } catch { /* the list stays */ }
    e.busy = false;
    paint();
  }

  /** Ask, apply (the backend confirms over a new connection), and read again. */
  async function change(x: RdpHost, action: WinFwAction, ask: string, label: string) {
    const e = seen.get(x.id);
    if (!e || e.changing || e.busy) return;
    if (!confirm(`${ask}\n\n${SAFE()}\n\n${t("계속할까요?")}`)) return;
    const mine = generation;
    e.changing = true;
    e.message = undefined;
    paint();
    try {
      const r = await api.winFirewallChange(x.id, action, label);
      const head = { applied: t("✓ 적용했습니다"), not_applied: t("바꾸지 않았습니다"), rolled_back: t("원래대로 되돌렸습니다"), auto_restore_pending: t("확정하지 못했습니다") }[r.outcome];
      e.message = { kind: r.outcome === "applied" ? "ok" : r.outcome === "not_applied" ? "warn" : "bad", text: `${head} — ${r.detail}` };
    } catch (err) {
      e.message = { kind: "bad", text: errText(err) };
    }
    if (mine !== generation || seen.get(x.id) !== e) return;
    e.changing = false;
    void load(x);
  }

  function rulesTable(x: RdpHost, e: Entry, d: WinFirewall, box: HTMLElement) {
    const q = e.query.trim().toLowerCase();
    const rank = (r: WinFwRule) => (r.name.startsWith("ESS-") ? 0 : 1);
    const rows = (d.rules ?? [])
      .filter((r) => (e.all || r.on) && (!q || [r.title, r.ports, r.from, r.group, r.program, r.name].some((s) => s.toLowerCase().includes(q))))
      .sort((a, b) => rank(a) - rank(b) || (parseInt(a.ports, 10) || 1e9) - (parseInt(b.ports, 10) || 1e9) || a.title.localeCompare(b.title));
    clear(box);
    box.append(h("div", { class: "fw-row wf-row fw-th" }, h("span", {}, t("대상 (포트)")), h("span", {}, t("동작")), h("span", {}, t("출발지")), h("span", {}, t("규칙 이름")), h("span", {})));
    for (const r of rows.slice(0, 200)) {
      const own = r.name.startsWith("ESS-");
      const what = `${r.title} (${portText(r)})`;
      box.append(h("div", { class: `fw-row wf-row ${r.on ? "" : "wf-off"}` },
        h("span", { class: "mono" }, portText(r)),
        h("span", { class: `fw-act ${r.allow ? "ok" : "bad"}` }, r.allow ? t("허용") : t("차단")),
        h("span", { class: "mono" }, fromText(r.from)),
        h("span", { title: `${r.name}${r.program && r.program !== "Any" ? `\n${r.program}` : ""}\n${r.profile}` }, r.title, r.on ? null : h("span", { class: "pill muted", style: "margin-left:6px" }, t("꺼짐"))),
        h("span", { class: "fw-btns" },
          h("button", { class: "btn small ghost", type: "button", disabled: !!e.changing, onclick: () => void change(x, { kind: "toggle", name: r.name, on: !r.on }, r.on ? t("규칙을 끕니다: {0}", what) : t("규칙을 켭니다: {0}", what), r.on ? t("규칙 끄기 {0}", what) : t("규칙 켜기 {0}", what)) }, r.on ? t("끄기") : t("켜기")),
          own ? h("button", { class: "btn small ghost danger", type: "button", title: t("이 규칙 지우기"), disabled: !!e.changing, onclick: () => void change(x, { kind: "delete", name: r.name }, t("규칙을 지웁니다: {0}", what), t("규칙 지우기 {0}", what)) }, "🗑") : null)));
    }
    if (!rows.length) box.append(h("div", { class: "muted fw-empty" }, t("해당하는 규칙이 없습니다.")));
    else if (rows.length > 200) box.append(h("div", { class: "muted fw-empty" }, t("{0}개 중 200개만 보입니다. 검색으로 좁혀 주세요.", rows.length)));
  }

  function addForm(x: RdpHost, e: Entry, d: WinFirewall): HTMLElement {
    const verb = h("select", {}, h("option", { value: "allow" }, t("허용")), h("option", { value: "deny" }, t("차단"))) as HTMLSelectElement;
    const port = h("input", { type: "text", class: "wf-port", placeholder: t("포트 (80, 443, 6000-6007)"), spellcheck: false }) as HTMLInputElement;
    const proto = h("select", {}, h("option", { value: "tcp" }, "TCP"), h("option", { value: "udp" }, "UDP")) as HTMLSelectElement;
    const from = h("input", { type: "text", class: "wf-from", placeholder: t("출발지 (비우면 모든 곳 · 예: 192.168.0.0/24)"), spellcheck: false }) as HTMLInputElement;
    const go = () => {
      const p = port.value.trim();
      if (!p) { toast(t("포트를 입력하세요"), "err"); return; }
      const allow = verb.value === "allow", src = from.value.trim();
      const what = `${p}/${proto.value.toUpperCase()} · ${src || t("모든 곳")}`;
      void change(x, { kind: "add", allow, proto: proto.value as "tcp" | "udp", ports: p, from: src },
        allow ? t("허용 규칙을 추가합니다: {0}", what) : t("차단 규칙을 추가합니다: {0}\n\nWindows 는 차단 규칙이 허용 규칙보다 먼저입니다.", what),
        allow ? t("허용 규칙 추가 {0}", what) : t("차단 규칙 추가 {0}", what));
    };
    for (const i of [port, from]) i.addEventListener("keydown", (ev) => { if ((ev as KeyboardEvent).key === "Enter") go(); });
    const pick = (p: string) => { port.value = p; proto.value = "tcp"; port.focus(); };
    const listening = d.listening ?? [];
    return h("div", { class: "fw-add" },
      h("div", { class: "fw-sec" }, t("규칙 추가")),
      h("div", { class: "lg-bar" }, verb, port, proto, from, h("button", { class: "btn primary small", type: "button", disabled: !!e.changing, onclick: go }, t("추가"))),
      h("div", { class: "lg-chips" }, h("span", { class: "muted" }, t("자주 쓰는 포트:")), ...PRESETS.map(([label, p]) => h("button", { class: "pill lg-chip", type: "button", onclick: () => pick(p) }, label))),
      listening.length ? h("div", { class: "lg-chips" }, h("span", { class: "muted" }, t("이 서버가 듣고 있는 TCP 포트:")),
        ...listening.slice(0, 60).map((l) => h("button", { class: "pill lg-chip", type: "button", onclick: () => pick(String(l.port)) }, l.process ? `${l.port} ${l.process}` : String(l.port)))) : null);
  }

  function historyBox(e: Entry): HTMLElement | null {
    if (!e.history.length) return null;
    const label: Record<string, [string, string]> = { applied: ["ok", t("적용됨")], rolled_back: ["bad", t("되돌림")], auto_restore_pending: ["bad", t("확인 못 함")], not_applied: ["warn", t("바꾸지 않음")], error: ["bad", t("실패")] };
    return h("div", { class: "fw-hist" }, h("div", { class: "fw-sec" }, t("변경 기록 {0}", `(${e.history.length})`)),
      h("div", { class: "fw-rules fw-histlist" }, ...e.history.map((r) => {
        const [cls, text] = label[r.outcome] ?? ["", r.outcome];
        return h("div", { class: "fw-hrow", title: r.detail },
          h("span", { class: "mono muted" }, fmtDateTime(r.at)),
          h("span", { class: "fw-hsum" }, tr(r.summary), h("div", { class: "muted fw-hdet" }, r.detail)), h("span", { class: `pill ${cls}` }, text));
      })));
  }

  function paint() {
    clear(el);
    const x = current;
    if (!x) return;
    const e = seen.get(x.id);
    el.append(h("div", { class: "wm-bar" },
      h("span", { class: "muted" }, e?.changing ? t("적용하고 새로 접속해 확인하는 중…") : e?.busy && e.data ? t("서버에서 읽는 중…") : ""),
      h("button", { class: "btn small", type: "button", disabled: !!(e?.busy || e?.changing), onclick: () => void load(x) }, t("새로 고침"))));
    if (!e) return;
    if (e.busy && !e.data) { el.append(waiting(t("서버에서 읽는 중…"))); return; }
    if (e.message) el.append(h("div", { class: `callout ${e.message.kind === "ok" ? "" : e.message.kind}` }, e.message.text));
    if (e.error) { el.append(winFailure(x, e.error, { edit: hooks.edit, retry: () => load(x) })); return; }
    const d = e.data;
    if (!d) return;
    const missing = d.errors ?? [];
    if (missing.length) el.append(h("div", { class: "wm-partial" }, t("일부는 읽지 못했습니다:"), ...missing.map((m) => h("div", { class: "muted small" }, `${m.section}: ${m.message}`))));
    const profiles = d.profiles ?? [];
    const allOn = profiles.length > 0 && profiles.every((p) => p.on);
    const anyOn = profiles.some((p) => p.on);
    el.append(h("div", { class: "fw-head" },
      ...profiles.map((p) => h("span", { class: `pill ${p.on ? "ok" : "warn"}`, title: p.inbound === "Allow" ? t("들어오는 연결 기본: {0}", t("허용 (차단한 것만 막힘)")) : t("들어오는 연결 기본: {0}", t("차단 (허용한 것만 통과)")) }, `${profileName(p.name)} ${p.on ? t("켜짐") : t("꺼짐")}`)),
      h("span", { class: "spacer" }),
      allOn ? null : h("button", { class: "btn small primary", type: "button", disabled: !!e.changing, onclick: () => void change(x, { kind: "profiles", on: true }, t("Windows 방화벽을 모든 프로필에서 켭니다. 켜기 전에 지금 접속 중인 이 PC 의 주소에 원격 관리(5985)와 원격 데스크톱을 허용하는 규칙을 넣습니다. 허용 규칙이 없는 다른 서비스는 접속이 막힙니다."), t("방화벽 켜기")) }, t("모두 켜기")),
      anyOn ? h("button", { class: "btn small", type: "button", disabled: !!e.changing, onclick: () => void change(x, { kind: "profiles", on: false }, t("Windows 방화벽을 모든 프로필에서 끕니다. 모든 포트가 열린 상태가 됩니다."), t("방화벽 끄기")) }, t("모두 끄기")) : null));
    if (!anyOn) el.append(h("div", { class: "muted small" }, t("방화벽이 꺼져 있어서 지금은 규칙이 적용되지 않습니다.")));
    el.append(addForm(x, e, d));
    const table = h("div", { class: "fw-rules" });
    const search = h("input", { type: "text", class: "gd-search", placeholder: t("이름·포트·주소로 찾기"), spellcheck: false, value: e.query }) as HTMLInputElement;
    search.addEventListener("input", () => { e.query = search.value; rulesTable(x, e, d, table); });
    const all = h("input", { type: "checkbox", checked: e.all }) as HTMLInputElement;
    all.addEventListener("change", () => { e.all = all.checked; rulesTable(x, e, d, table); });
    el.append(h("div", { class: "gd-bar" }, h("b", {}, t("들어오는 연결 규칙")), search, h("label", { class: "gd-all" }, all, t("꺼진 규칙도 보기"))), table);
    rulesTable(x, e, d, table);
    const history = historyBox(e);
    if (history) el.append(history);
    el.append(h("div", { class: "muted small" }, t("안전 장치: {0}", SAFE()), " ", t("Windows 가 원래 가진 규칙은 지우지 않고 끄고 켜기만 합니다. 나가는 연결 규칙은 다루지 않습니다.")));
  }

  return {
    el,
    show(x: RdpHost | null) {
      current = x;
      el.classList.toggle("hidden", !x);
      paint();
      if (x && !seen.has(x.id)) void load(x);
    },
    forget(id: string) { seen.delete(id); },
    clear() {
      generation++;
      seen.clear();
      current = null;
      el.classList.add("hidden");
      clear(el);
    },
  };
}
