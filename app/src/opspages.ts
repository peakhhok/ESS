// "서버 운영" pages: 서비스 (systemd), 컨테이너 (Docker / Podman), 업데이트, 예약 작업 and 계정 목록.
// Each picks one server on the left. Listing is read-only; starting / stopping something and applying
// updates ask first, need administrator rights (sudo password: kept one, or typed here and used once) and
// are written to the ESS 로그. Nothing here is done by itself.

import { api, errText, type AccountListReport, type ContainersReport, type OpResult, type Overview, type PkgUpdate, type Server, type ServerAccount, type ServiceUnit, type ServicesReport, type SshdAdmin, type UpdatesReport } from "./api";
import { adminProblem } from "./sshd";
import { accountPanel } from "./accountpanel";
import { paintServerList } from "./serverlist";
import { reportEls } from "./statdetail";
import { clear, h, modal, toast } from "./util";
import { t, tr } from "./i18n";
import { roleTags } from "./roles";

export type OpsPage = "services" | "containers" | "updates" | "schedules" | "accounts";

/** The server picked on each page (kept while the app runs). */
const picked: Partial<Record<OpsPage, string>> = {};
export function chooseOpsServer(page: OpsPage, id: string) { picked[page] = id; }

interface Frame { main: HTMLElement; server: () => Server | null; sudo: SudoBar; repaint: () => void }

/** What a server answered the last time it was asked for administrator rights (kept while the app runs). */
const adminIssue = new Map<string, "wrong_password" | "no_sudo">();

/** Remember the answer of a server about administrator rights, and redraw the list when the mark changes. */
function noteAdmin(f: Frame, s: Server, a: SshdAdmin | undefined | null) {
  if (typeof a !== "string") return;
  const before = adminIssue.get(s.id);
  if (a === "wrong_password" || a === "no_sudo") adminIssue.set(s.id, a);
  else if (a === "sudo" || a === "root") adminIssue.delete(s.id);
  if (adminIssue.get(s.id) !== before) f.repaint();
}

/** Why this server cannot do things as administrator yet, or null when nothing is known to be missing. */
function sudoWhy(ov: Overview, s: Server): string | null {
  if (s.jump_only || s.user === "root") return null;
  const kept = ov.sudo_servers.includes(s.id);
  const bad = adminIssue.get(s.id);
  if (bad === "wrong_password") return kept ? t("저장된 sudo 비밀번호가 맞지 않습니다. 서버 편집 창에서 다시 저장하세요.") : t("입력한 sudo 비밀번호가 맞지 않았습니다.");
  if (bad === "no_sudo") return t("이 계정은 sudo(관리자 권한)를 쓸 수 없어서, 서버를 바꾸는 작업을 할 수 없습니다.");
  if (!kept) return t("저장된 sudo 비밀번호가 없습니다. 목록을 보는 것은 되지만, 서버를 바꾸는 작업을 하려면 비밀번호를 입력해야 합니다.");
  return null;
}

/** The sudo password of this page: the kept one is used when there is one, root needs none, otherwise it is typed here. */
interface SudoBar { el: HTMLElement; needed: (s: Server) => boolean; value: () => string | null; paint: (s: Server | null) => void }

/** One short line under each page title: what the page is. */
const DESC: Record<OpsPage, () => string> = {
  services: () => t("서버에서 실행 중인 서비스의 목록입니다."),
  containers: () => t("서버에서 돌아가는 Docker·Podman 컨테이너의 목록입니다."),
  updates: () => t("서버에 설치할 수 있는 업데이트의 목록입니다."),
  schedules: () => t("서버에 예약된 작업(cron·타이머·at)의 목록입니다."),
  accounts: () => t("서버에 등록된 계정의 목록입니다."),
};

function sudoBar(ov: Overview, page: OpsPage): SudoBar {
  const el = h("div", { class: "ops-sudo" });
  // What was typed belongs to the ONE server it was typed for: it is cleared when another server is picked, and
  // it is handed on only while its input is on the screen (never for a root login or a kept password).
  let typed = "";
  let shownFor: string | null = null;
  const needed = (s: Server) => s.user !== "root" && !ov.sudo_servers.includes(s.id);
  const paint = (s: Server | null) => {
    clear(el);
    typed = "";
    shownFor = null;
    if (!s) return;
    el.append(h("div", { class: "muted ops-desc" }, DESC[page]()));
    if (s.user === "root" || ov.sudo_servers.includes(s.id)) return; // nothing to ask: root, or a kept password
    shownFor = s.id;
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이 서버에만 사용, 저장 안 함)"), oninput: () => { typed = pw.value; } }) as HTMLInputElement;
    el.append(pw, h("span", { class: "muted" }, t(" 목록 보기는 필요 없고, 바꾸는 작업이나 '관리자 권한으로 보기'에만 씁니다.")));
  };
  return { el, needed, value: () => (shownFor ? typed : "") || null, paint };
}

/** Left: the servers; right: the page. `load` runs when a server is picked. */
function frame(container: HTMLElement, ov: Overview, page: OpsPage, title: string, sub: string, load: (f: Frame, s: Server) => void): void {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, title), h("div", { class: "sub" }, t("서버를 먼저 추가하세요."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const main = h("div", { class: "lg-main sr-main ops-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, title), listEl), main));
  const sudo = sudoBar(ov, page);
  const server = () => servers.find((s) => s.id === picked[page]) ?? null;
  const paintList = () => {
    clear(listEl);
    paintServerList(listEl, servers, picked[page] ?? null, (s) => { picked[page] = s.id; paintList(); start(s); }, paintList, undefined, (s) => sudoWhy(ov, s));
  };
  const f: Frame = { main, server, sudo, repaint: paintList };
  const start = (s: Server) => {
    clear(main);
    sudo.paint(s);
    load(f, s);
  };
  paintList();
  const cur = server();
  if (cur) start(cur);
  else main.append(h("div", { class: "page-head" }, h("h2", {}, title)), h("div", { class: "muted lg-pad" }, sub));
}

/** Words from the server that may become a style name on the screen; anything else is shown as "unknown". */
const STATES = new Set(["active", "inactive", "failed", "activating", "deactivating", "reloading", "running", "exited", "paused", "created", "enabled", "disabled", "static", "masked", "restarting", "dead"]);
const cls = (v: string) => (STATES.has(v) ? v : "unknown");

const head = (title: string, s: Server, ...extra: (Node | null)[]) => h("div", { class: "fw-head" }, h("div", { class: "fw-title" }, `${title} — ${s.name}`), h("span", { class: "spacer" }), ...extra);
const waiting = (msg: string) => h("div", { class: "muted lg-pad" }, msg);
const failed = (e: unknown, retry: () => void) => h("div", {}, h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))), h("button", { class: "btn small", type: "button", onclick: retry }, t("다시 시도")));
/** Action buttons in fixed slots, so the same kind of button sits in the same place on every row. */
const slots = (n: number, ...b: (Node | null)[]) => h("span", { class: `ops-acts slots-${n}` }, ...Array.from({ length: n }, (_, i) => b[i] ?? h("span", {})));
const btn = (label: string, onclick: () => void, cls = "") => h("button", { class: `btn small ${cls}`, type: "button", onclick }, label);

/** A message for a change that could not even start for lack of administrator rights. */
function adminText(a: SshdAdmin): string { return adminProblem(a) ?? ""; }

/** Ask, run, and report a change (service, container, updates). Returns true when it ran and succeeded. */
let changing = false; // a change is running on a server: a second one waits (two apt runs at once would clash)

async function change(f: Frame, s: Server, title: string, body: Node, confirm: string, danger: boolean, run: (pw: string | null) => Promise<OpResult>, done: () => void): Promise<void> {
  if (changing) { toast(t("다른 작업이 진행 중입니다. 끝난 뒤에 다시 시도하세요"), "err"); return; }
  if (f.sudo.needed(s) && !f.sudo.value()) { toast(t("먼저 위에 sudo 비밀번호를 입력하세요"), "err"); return; }
  const i = await modal(title, body, [{ label: t("취소"), kind: "ghost" }, { label: confirm, kind: danger ? "danger" : "primary" }]);
  if (i !== 1) return;
  if (changing) { toast(t("다른 작업이 진행 중입니다. 끝난 뒤에 다시 시도하세요"), "err"); return; }
  changing = true;
  toast(t("실행 중…"));
  try {
    const r = await run(f.sudo.value());
    noteAdmin(f, s, r.admin);
    const reason = !r.ok && typeof r.admin === "string" && r.admin !== "sudo" && r.admin !== "root" ? adminText(r.admin) : "";
    if (r.ok) toast(tr(r.detail));
    await modal(r.ok ? t("완료") : t("실패"), h("div", {}, h("div", { class: r.ok ? "" : "bad" }, reason || tr(r.detail)),
      r.reboot_required ? h("div", { class: "callout warn", style: "margin-top:8px" }, t("서버를 다시 시작해야 완전히 적용되는 업데이트가 있습니다. (자동으로 다시 시작하지 않습니다)")) : null,
      r.output ? h("pre", { class: "mono ops-out" }, r.output) : null), [{ label: t("닫기") }], { wide: true });
  } catch (e) {
    toast(errText(e), "err");
  } finally {
    changing = false;
  }
  done();
}

// ---- 서비스 --------------------------------------------------------------------------------------------------------

const STATE_LABEL: Record<string, string> = { active: t("실행 중"), failed: t("실패"), inactive: t("중지됨"), activating: t("시작 중"), deactivating: t("끄는 중"), reloading: t("다시 읽는 중") };
/** Services whose stop would likely cut the way back into the server. */
const CRITICAL = /^(ssh|sshd|networking|network|networkmanager|systemd-networkd|systemd-resolved|systemd-logind|dbus|dbus-broker|polkit|ufw|firewalld|nftables|iptables|ip6tables|netfilter-persistent|dhcpcd|dhclient|wpa_supplicant|tailscaled|zerotier-one|(ssh|sshd|ifup|wg-quick|openvpn)@.+|openvpn(-.+)?)\.service$/i;
let svcFilter = "all";
let svcQuery = "";

export function renderServices(container: HTMLElement, ov: Overview) {
  frame(container, ov, "services", t("🧩 서비스"), t("왼쪽에서 서버를 고르면 systemd 서비스 목록을 읽어 옵니다. (읽기만 합니다)"), (f, s) => {
    const body = h("div", { class: "ops-body" });
    let rep: ServicesReport | null = null;
    const paintBody = () => {
      clear(body);
      if (!rep) return;
      if (!rep.systemd) { body.append(h("div", { class: "callout warn" }, t("이 서버는 systemd 를 쓰지 않는 것 같습니다. (OpenRC·SysV init 등은 아직 지원하지 않습니다)"))); return; }
      const count = (k: string) => rep!.units.filter((u) => k === "all" || (k === "failed" ? u.active === "failed" : k === "running" ? u.active === "active" : u.active !== "active" && u.active !== "failed")).length;
      const chips = h("div", { class: "lg-tabs al-kinds" }, ...[["all", t("전체")], ["running", t("실행 중")], ["failed", t("실패")], ["stopped", t("중지됨")]].map(([k, l]) =>
        h("button", { class: `btn small ${svcFilter === k ? "primary" : "ghost"}`, type: "button", onclick: () => { svcFilter = k; paintBody(); } }, `${l} ${count(k)}`)));
      const search = h("input", { type: "text", placeholder: t("검색 (서비스 이름, 설명)"), value: svcQuery, oninput: () => { svcQuery = search.value; paintRows(); } }) as HTMLInputElement;
      const table = h("div", { class: "ops-table" });
      const paintRows = () => {
        clear(table);
        const q2 = svcQuery.trim().toLowerCase();
        const rows = rep!.units.filter((u) => (svcFilter === "all" || (svcFilter === "failed" ? u.active === "failed" : svcFilter === "running" ? u.active === "active" : u.active !== "active" && u.active !== "failed")) && (!q2 || `${u.name} ${u.description}`.toLowerCase().includes(q2)))
          .sort((a, b) => Number(b.active === "failed") - Number(a.active === "failed") || a.name.localeCompare(b.name));
        if (!rows.length) { table.append(h("div", { class: "muted lg-pad" }, t("조건에 맞는 서비스가 없습니다"))); return; }
        for (const u of rows) table.append(svcRow(u));
      };
      body.append(chips, h("div", { class: "lg-bar" }, search, h("span", { class: "muted lg-info" }, t("{0}건", rep.units.length))), table);
      paintRows();
    };
    const svcRow = (u: ServiceUnit) => {
      const running = u.active === "active";
      const crit = CRITICAL.test(u.name);
      const act = (action: string, label: string, danger = false) => btn(label, () => void doAction(u, action, label, danger), danger ? "danger" : "");
      return h("div", { class: `ops-row ${cls(u.active)}` },
        h("span", { class: `ops-dot ${cls(u.active)}`, title: STATE_LABEL[u.active] ?? u.active }),
        h("div", { class: "ops-name" }, h("b", {}, u.name), h("div", { class: "muted" }, u.description)),
        h("span", { class: "ops-state" }, STATE_LABEL[u.active] ?? u.active, h("span", { class: "muted" }, ` · ${u.sub}`)),
        h("span", { class: `pill ops-en ${cls(u.enabled)}`, title: t("부팅할 때 자동으로 시작되는지") }, u.enabled ? tr(({ enabled: t("자동 시작"), disabled: t("자동 시작 안 함"), static: t("고정(static)"), masked: t("차단됨(masked)") } as Record<string, string>)[u.enabled] ?? u.enabled) : "—"),
        slots(4,
          btn(t("상세"), () => void detail(u), "ghost"),
          running ? act("restart", t("재시작"), crit) : act("start", t("시작")),
          running ? act("stop", t("중지"), true) : null,
          u.enabled === "enabled" ? act("disable", t("자동 시작 끄기"), crit) : u.enabled === "disabled" ? act("enable", t("자동 시작 켜기")) : null));
    };
    const detail = async (u: ServiceUnit) => {
      const pre = h("pre", { class: "mono ops-out" }, t("읽는 중…"));
      void modal(u.name, pre, [{ label: t("닫기") }], { wide: true });
      try { pre.textContent = await api.serviceStatus(s.id, u.name); } catch (e) { pre.textContent = errText(e); }
    };
    const doAction = async (u: ServiceUnit, action: string, label: string, danger: boolean) => {
      const crit = CRITICAL.test(u.name) && action !== "start" && action !== "enable";
      await change(f, s, `${u.name} — ${label}`,
        h("div", {}, h("div", {}, t("{0} 서비스를 '{1}' 합니다. 서버에서 관리자 권한으로 실행됩니다.", u.name, label)),
          crit ? h("div", { class: "callout bad", style: "margin-top:8px" }, t("이 서비스는 서버로 들어오는 연결이나 네트워크에 쓰입니다. 잘못하면 이 서버에 다시 접속하지 못할 수 있습니다.")) : null),
        label, danger || crit, (pw) => api.serviceAction(s.id, u.name, action, pw), () => void load());
    };
    const load = async () => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      clear(f.main);
      f.main.append(head(t("🧩 서비스"), s, btn(t("새로 고침"), () => void load()), ), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      try {
        rep = await api.servicesList(s.id);
        if (f.server()?.id !== s.id) return;
        f.main.replaceChildren(head(t("🧩 서비스"), s, btn(t("새로 고침"), () => void load())), f.sudo.el, body);
        paintBody();
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        f.main.replaceChildren(head(t("🧩 서비스"), s), failed(e, () => void load()));
      }
    };
    void load();
  });
}

// ---- 컨테이너 ------------------------------------------------------------------------------------------------------

const asAdminOf = new Map<string, boolean>();

export function renderContainers(container: HTMLElement, ov: Overview) {
  frame(container, ov, "containers", t("🐳 컨테이너"), t("왼쪽에서 서버를 고르면 Docker·Podman 컨테이너 목록을 읽어 옵니다. (읽기만 합니다)"), (f, s) => {
    let rep: ContainersReport | null = null;
    const admin = () => asAdminOf.get(s.id) === true;
    const load = async () => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      f.main.replaceChildren(head(t("🐳 컨테이너"), s, btn(t("새로 고침"), () => void load())), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      try {
        const pw = admin() ? f.sudo.value() : null;
        rep = await api.containersList(s.id, admin(), pw);
        if (f.server()?.id !== s.id) return;
        if (admin()) noteAdmin(f, s, rep.admin);
        if (rep.need_admin && admin()) asAdminOf.delete(s.id); // refused: the next read starts as the login user again
        paint();
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        f.main.replaceChildren(head(t("🐳 컨테이너"), s), failed(e, () => void load()));
      }
    };
    const readAsAdmin = () => {
      if (f.sudo.needed(s) && !f.sudo.value()) { toast(t("먼저 위에 sudo 비밀번호를 입력하세요"), "err"); return; }
      asAdminOf.set(s.id, true);
      void load();
    };
    const logs = async (c: { id: string; name: string }) => {
      const pre = h("pre", { class: "mono ops-out" }, t("읽는 중…"));
      void modal(t("{0} 의 로그 (마지막 300줄)", c.name), pre, [{ label: t("닫기") }], { wide: true });
      try { pre.textContent = (await api.containerLogs(s.id, rep!.engine!, c.id, admin(), admin() ? f.sudo.value() : null)) || t("(출력 없음)"); } catch (e) { pre.textContent = errText(e); }
    };
    const act = async (c: { id: string; name: string }, action: string, label: string, danger: boolean) => {
      await change(f, s, `${c.name} — ${label}`, h("div", {}, t("컨테이너 {0} 을(를) '{1}' 합니다.", c.name, label)), label, danger, (pw) => api.containerAction(s.id, rep!.engine!, c.id, action, admin(), pw), () => void load());
    };
    const paint = () => {
      const r = rep!;
      const bar: Node[] = [head(t("🐳 컨테이너"), s, r.engine ? h("span", { class: "pill" }, r.engine) : null, btn(t("새로 고침"), () => void load())), f.sudo.el];
      if (r.need_admin) {
        bar.push(h("div", { class: "callout warn" }, r.engine ? t("이 계정은 {0} 에 접근할 권한이 없습니다. (docker 그룹이 아니면 관리자 권한이 필요합니다)", r.engine) : t("관리자 권한으로 읽지 못했습니다."),
          h("div", { style: "margin-top:8px" }, btn(t("관리자 권한으로 보기"), readAsAdmin, "primary"))));
        if (r.error) bar.push(h("pre", { class: "mono ops-out" }, r.error));
      } else if (!r.engine) bar.push(h("div", { class: "callout warn" }, t("이 서버에 Docker나 Podman이 감지되지 않습니다."))); else if (r.error) bar.push(h("div", { class: "callout bad" }, r.error));
      else if (!r.containers.length) bar.push(h("div", { class: "muted lg-pad" }, t("컨테이너가 없습니다.")));
      else {
        const run = r.containers.filter((c) => c.state === "running").length;
        bar.push(h("div", { class: "muted lg-info" }, t("전체 {0}개 · 실행 중 {1}개", r.containers.length, run)),
          h("div", { class: "ops-table" }, ...r.containers.map((c) => {
            const on = c.state === "running";
            return h("div", { class: `ops-row ${on ? "active" : c.state === "exited" ? "inactive" : cls(c.state)}` },
              h("span", { class: `ops-dot ${on ? "active" : "inactive"}`, title: c.state }),
              h("div", { class: "ops-name" }, h("b", {}, c.name), h("div", { class: "muted mono" }, `${c.image} · ${c.id.slice(0, 12)}`)),
              h("span", { class: "ops-state" }, c.status),
              h("span", { class: "mono ops-ports" }, c.ports || "—"),
              slots(3, btn(t("로그"), () => void logs(c), "ghost"),
                on ? btn(t("재시작"), () => void act(c, "restart", t("재시작"), false)) : btn(t("시작"), () => void act(c, "start", t("시작"), false)),
                on ? btn(t("중지"), () => void act(c, "stop", t("중지"), true), "danger") : null));
          })));
      }
      f.main.replaceChildren(...bar);
    };
    void load();
  });
}

// ---- 업데이트 ------------------------------------------------------------------------------------------------------

export function renderUpdates(container: HTMLElement, ov: Overview) {
  frame(container, ov, "updates", t("⬆ 업데이트"), t("왼쪽에서 서버를 고르면 설치할 수 있는 업데이트 목록을 읽어 옵니다. 처음에는 모두 선택되어 있고, 빼고 싶은 것만 체크를 풀면 됩니다."), (f, s) => {
    let rep: UpdatesReport | null = null;
    const off = new Set<string>(); // unchecked ones
    const load = async (refresh: boolean) => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      if (refresh && f.sudo.needed(s) && !f.sudo.value()) { toast(t("먼저 위에 sudo 비밀번호를 입력하세요"), "err"); return; }
      f.main.replaceChildren(head(t("⬆ 업데이트"), s), f.sudo.el, waiting(refresh ? t("새 업데이트를 확인하는 중… (몇십 초 걸릴 수 있습니다)") : t("서버에 연결해 읽는 중…")));
      try {
        const r = await api.updatesList(s.id, refresh, refresh ? f.sudo.value() : null);
        if (f.server()?.id !== s.id) return;
        if (refresh) noteAdmin(f, s, r.admin);
        if (refresh && typeof r.admin === "string" && r.admin !== "sudo" && r.admin !== "root") toast(adminText(r.admin), "err");
        rep = r;
        off.clear();
        paint();
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        f.main.replaceChildren(head(t("⬆ 업데이트"), s), failed(e, () => void load(refresh)));
      }
    };
    /** Refreshing the lists runs a program on the server as administrator: it asks first and is written to the ESS 로그. */
    const refreshRepos = async () => {
      if (f.sudo.needed(s) && !f.sudo.value()) { toast(t("먼저 위에 sudo 비밀번호를 입력하세요"), "err"); return; }
      const i = await modal(t("새 업데이트 확인"), h("div", {}, t("서버가 저장소에 새 업데이트가 나왔는지 지금 확인합니다. 아무것도 설치하지 않습니다. 몇십 초 걸릴 수 있습니다.")), [{ label: t("취소"), kind: "ghost" }, { label: t("확인"), kind: "primary" }]);
      if (i === 1) void load(true);
    };
    /** What one update changes: the package manager's own change history (apt, dnf, yum) or description; read-only. */
    const showChanges = async (p: PkgUpdate) => {
      const pm = rep?.pm;
      if (!pm) return;
      const body = h("div", {}, h("div", { class: "muted" }, t("서버에서 가져오는 중… (서버가 인터넷에 접속할 수 있어야 합니다)")));
      void modal(`${p.name}  ${p.from ? `${p.from} → ${p.to}` : p.to}`, body, [{ label: t("닫기") }], { wide: true });
      try {
        const r = await api.updatesChangelog(s.id, pm, p.name);
        const asText = pm === "apt" || pm === "dnf" || pm === "yum";
        body.replaceChildren(
          r.ok ? h("div", { class: "muted", style: "margin-bottom:6px" }, asText ? t("배포판이 이 패키지에 적어 둔 변경 이력입니다. 맨 위가 가장 최근 것입니다.") : t("이 패키지 관리자는 변경 이력 대신 패키지 설명을 보여 줍니다.")) : h("div", { class: "callout warn" }, t("변경 내용을 가져오지 못했습니다. 서버가 인터넷에 접속하지 못하거나, 저장소가 이 패키지의 변경 이력을 제공하지 않는 경우입니다.")),
          h("pre", { class: "mono ops-out" }, r.text || t("(출력 없음)")));
      } catch (e) {
        body.replaceChildren(h("div", { class: "callout bad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))));
      }
    };
    const paint = () => {
      const r = rep!;
      const all = r.pm === "pacman"; // Arch is only ever upgraded as a whole
      const sel = () => (all ? r.packages : r.packages.filter((p) => !off.has(p.name)));
      const count = h("span", { class: "muted lg-info" });
      const apply = h("button", { class: "btn small primary", type: "button", onclick: () => void doApply() }, t("업데이트"));
      const boxes = new Map<string, HTMLInputElement>();
      const sync = () => { count.textContent = t("선택 {0} / {1}", sel().length, r.packages.length); (apply as HTMLButtonElement).disabled = !sel().length; };
      const setAll = (pick: (p: PkgUpdate) => boolean) => { for (const p of r.packages) { if (pick(p)) off.delete(p.name); else off.add(p.name); boxes.get(p.name)!.checked = pick(p); } sync(); };
      const security = r.packages.filter((p) => p.security).length;
      const bar: Node[] = [head(t("⬆ 업데이트"), s, r.pm ? h("span", { class: "pill" }, r.pm) : null, btn(t("새 업데이트 확인"), () => void refreshRepos()), btn(t("다시 읽기"), () => void load(false))), f.sudo.el];
      if (!r.pm) { f.main.replaceChildren(...bar, h("div", { class: "callout warn" }, tr(r.note ?? ""))); return; }
      if (r.reboot_required) bar.push(h("div", { class: "callout warn" }, t("이 서버는 다시 시작이 필요한 상태입니다. (/var/run/reboot-required)")));
      if (!r.packages.length) { f.main.replaceChildren(...bar, h("div", { class: "callout ok" }, t("✓ 설치할 업데이트가 없습니다.")), ...(r.note ? [h("div", { class: "muted lg-pad" }, tr(r.note))] : [])); return; }
      bar.push(h("div", { class: "lg-bar" }, count, h("span", { style: "flex:1" }),
        ...(all ? [] : [btn(t("모두 선택"), () => setAll(() => true), "ghost"), btn(t("모두 해제"), () => setAll(() => false), "ghost")]),
        security && !all ? btn(t("보안 업데이트만"), () => setAll((p) => p.security), "ghost") : null, apply));
      const list = h("div", { class: "ops-table" }, ...r.packages.map((p) => {
        const cb = h("input", { type: "checkbox", checked: true, disabled: all, onchange: () => { if (cb.checked) off.delete(p.name); else off.add(p.name); sync(); } }) as HTMLInputElement;
        boxes.set(p.name, cb);
        return h("label", { class: "ops-row ops-pkg" }, cb, h("div", { class: "ops-name" }, h("b", {}, p.name), p.security ? h("span", { class: "pill bad ops-sec", title: t("보안 저장소에서 온 업데이트입니다") }, t("보안")) : null),
          h("span", { class: "mono ops-ver" }, p.from ? `${p.from} → ${p.to}` : p.to),
          h("span", { class: "ops-repo" }, h("span", { class: "muted" }, p.repo), h("button", { class: "btn small ghost", type: "button", title: t("이 업데이트가 무엇을 바꾸는지 서버에서 가져옵니다 (서버가 인터넷에 접속할 수 있어야 합니다)"), onclick: (ev: Event) => { ev.preventDefault(); void showChanges(p); } }, t("변경 내용"))));
      }));
      bar.push(list);
      if (r.note) bar.push(h("div", { class: "muted lg-pad" }, tr(r.note)));
      f.main.replaceChildren(...bar);
      sync();
      async function doApply() {
        const chosen = sel();
        if (!chosen.length) return;
        const names = chosen.map((p) => p.name);
        const shown = names.slice(0, 12).join(", ") + (names.length > 12 ? t(" 외 {0}개", names.length - 12) : "");
        await change(f, s, t("업데이트"), h("div", {}, all ? t("Arch 는 일부만 올리면 시스템이 깨질 수 있어 전체({0}개)를 한꺼번에 업데이트합니다. 서버에서 관리자 권한으로 실행되며, 몇 분 걸릴 수 있습니다. 끝날 때까지 이 창을 닫지 마세요.", chosen.length) : t("선택한 패키지 {0}개를 업데이트합니다. 서버에서 관리자 권한으로 실행되며, 몇 분 걸릴 수 있습니다. 끝날 때까지 이 창을 닫지 마세요.", chosen.length),
          h("div", { class: "mono muted ops-names" }, shown),
          chosen.length === r.packages.length ? null : h("div", { class: "muted", style: "margin-top:6px" }, t("체크를 푼 {0}개는 올리지 않습니다.", r.packages.length - chosen.length)),
          h("div", { class: "muted", style: "margin-top:6px" }, t("서비스가 다시 시작되거나 커널이 바뀌면 서버를 다시 시작해야 할 수 있습니다. 자동으로 다시 시작하지는 않습니다."))),
          t("업데이트"), false, (pw) => api.updatesApply(s.id, r.pm!, names, pw), () => void load(false));
      }
    };
    void load(false);
  });
}

// ---- 예약 작업 ------------------------------------------------------------------------------------------------------

export function renderSchedules(container: HTMLElement, ov: Overview) {
  frame(container, ov, "schedules", t("⏰ 예약 작업"), t("왼쪽에서 서버를 고르면 cron·systemd 타이머·at 로 예약된 작업을 읽어 옵니다. (읽기만 합니다)"), (f, s) => {
    // Nothing is asked here: with a kept sudo password (or a root login) every account's crontab is read too,
    // otherwise only what the login account itself can see.
    const wide = !f.sudo.needed(s);
    const load = async () => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      f.main.replaceChildren(head(t("⏰ 예약 작업"), s, btn(t("새로 고침"), () => void load())), waiting(t("서버에 연결해 읽는 중…")));
      try {
        const r = await api.schedulesList(s.id, wide, null);
        if (f.server()?.id !== s.id) return;
        if (wide) noteAdmin(f, s, r.admin);
        const worked = typeof r.admin === "string" && (r.admin === "sudo" || r.admin === "root");
        f.main.replaceChildren(head(t("⏰ 예약 작업"), s, btn(t("새로 고침"), () => void load())),
          h("div", { class: "muted ops-desc" }, DESC.schedules()),
          ...(!wide ? [h("div", { class: "muted lg-info" }, t("저장된 sudo 비밀번호가 없어 이 계정이 직접 볼 수 있는 예약 작업만 보여 줍니다."))] : []),
          ...(wide && r.admin && !worked ? [h("div", { class: "muted lg-info" }, t("저장된 sudo 비밀번호를 쓰지 못해 이 계정이 볼 수 있는 것만 보여 줍니다."))] : []),
          ...reportEls(r.report));
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        f.main.replaceChildren(head(t("⏰ 예약 작업"), s), failed(e, () => void load()));
      }
    };
    void load();
  });
}

// ---- 계정 목록 -------------------------------------------------------------------------------------------------------

const PW: Record<ServerAccount["password"], string> = { set: t("있음"), locked: t("잠김"), empty: t("비어 있음!"), none: t("없음"), unknown: t("확인 못 함") };

export function renderAccounts(container: HTMLElement, ov: Overview) {
  frame(container, ov, "accounts", t("👤 계정 목록"), t("왼쪽에서 서버를 고르면 계정 목록을 읽어 옵니다. 계정을 누르면 기록을 보고 잠그거나 삭제할 수 있습니다(관리자 권한으로 읽었을 때)."), (f, s) => {
    let open: string | null = null;
    const load = async (withSudo: boolean) => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      f.main.replaceChildren(head(t("👤 계정 목록"), s), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      try {
        const r: AccountListReport = await api.accountList(s.id, withSudo ? f.sudo.value() : null);
        if (f.server()?.id !== s.id) return;
        paint(r);
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        f.main.replaceChildren(head(t("👤 계정 목록"), s), failed(e, () => void load(withSudo)));
      }
    };
    const paint = (r: AccountListReport) => {
      const bar: Node[] = [head(t("👤 계정 목록"), s, r.os ? h("span", { class: "muted" }, r.os) : null, btn(t("새로 고침"), () => void load(r.privileged))), f.sudo.el];
      if (!r.privileged) bar.push(h("div", { class: "callout warn" }, t("관리자 권한 없이 읽을 수 있는 것만 보입니다(비밀번호 상태·sudo 권한·다른 계정의 키는 '확인 못 함'). "),
        btn(t("관리자 권한으로 다시 읽기"), () => { if (f.sudo.needed(s) && !f.sudo.value()) { toast(t("먼저 위에 sudo 비밀번호를 입력하세요"), "err"); return; } void load(true); }, "primary")));
      if (!r.accounts.length) { f.main.replaceChildren(...bar, h("div", { class: "muted lg-pad" }, t("계정 정보를 읽지 못했습니다."))); return; }
      const head2 = h("tr", {}, ...[t("계정"), t("권한"), t("비밀번호"), t("SSH 키"), t("마지막 로그인"), t("비고")].map((c) => h("th", {}, c)));
      const rows: HTMLElement[] = [];
      // The record / lock / delete panel acts with the kept sudo password only (it never gets the typed one).
      const canAct = r.privileged && !f.sudo.needed(s);
      if (r.privileged && !canAct) bar.push(h("div", { class: "muted lg-info" }, t("입력한 비밀번호로는 읽기만 합니다. 계정 기록·잠그기·삭제는 서버 편집 창에 sudo 비밀번호를 저장하면 쓸 수 있습니다.")));
      for (const a of r.accounts) {
        const tr0 = h("tr", { class: a.flags.length ? "flag" : "" },
          h("td", {}, h("b", {}, a.name), a.logged_in ? h("span", { class: "pill ok sr-on" }, t("접속 중")) : null, h("div", { class: "muted" }, `UID ${a.uid} · ${a.can_login ? a.shell.split("/").pop() : t("로그인 셸 없음")}`)),
          h("td", {}, roleTags(a.roles) ?? h("span", { class: "muted" }, t("일반"))),
          h("td", { class: a.password === "empty" ? "bad" : a.password === "unknown" ? "muted" : "" }, PW[a.password]),
          h("td", {}, a.keys === null ? h("span", { class: "muted" }, t("확인 못 함")) : a.keys.length ? h("span", { title: a.keys.map((k) => `${k.kind} ${k.fingerprint} ${k.comment}`).join("\n") }, t("{0}개", a.keys.length)) : h("span", { class: "muted" }, t("없음"))),
          h("td", { class: a.last_login ? "" : "muted" }, a.last_login ?? (a.last_checked ? t("기록 없음") : t("확인 못 함"))),
          h("td", {}, ...a.flags.map((x) => h("div", { class: "bad" }, `⚠ ${tr(x)}`)), ...a.notes.map((x) => h("div", { class: "muted" }, tr(x)))));
        const more = h("tr", { class: "acp-row" }, h("td", { colspan: "6" }));
        const toggle = () => {
          const on = !more.isConnected;
          if (on) { tr0.after(more); more.firstElementChild!.replaceChildren(accountPanel(s.id, a.name, () => { open = a.name; void load(true); })); open = a.name; } else { more.remove(); open = null; }
          tr0.classList.toggle("open", on);
        };
        if (canAct) {
          tr0.classList.add("clickable");
          tr0.title = t("눌러서 이 계정의 기록을 보고, 잠그거나 삭제합니다");
          tr0.addEventListener("click", (ev) => { if (!(ev.target as HTMLElement).closest("button,a,input")) toggle(); });
          if (open === a.name) queueMicrotask(toggle);
        }
        rows.push(tr0);
      }
      f.main.replaceChildren(...bar, h("div", { class: "sr-card sr-accts" }, h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct" }, h("thead", {}, head2), h("tbody", {}, ...rows)))));
    };
    void load(false);
  });
}
