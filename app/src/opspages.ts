// "서버 운영" pages: 서비스 (systemd), 컨테이너 (Docker / Podman), 업데이트, 예약 작업 and 계정 목록.
// Each picks one server on the left. Listing is read-only; starting / stopping something and applying
// updates ask first, need administrator rights (the sudo password kept in the server's edit window, if any) and
// are written to the ESS 로그. Nothing here is done by itself.

import { bgEnd, bgRun, bgSet, bgStart } from "./bgtasks";
import { api, errText, events, type VulnGrade, type VulnGroup, type VulnItem, type VulnOutcome, type VulnProgress, type VulnView, type ReportNote, type RiskyReport, type RiskyService, type AccountListReport, type CertsReport, type ContainersReport, type OpResult, type Overview, type PkgUpdate, type Server, type ServerAccount, type ServiceUnit, type ServicesReport, type ServiceAccount, type SshdAdmin, type UpdatesReport } from "./api";
import { adminProblem } from "./sshd";
import { isAdmin, lacksAdmin, noteAdmin, probeAdmin } from "./admin";
import { accountPanel, accountNotes, accountMark } from "./accountpanel";
import { paintServerList } from "./serverlist";
import { reportEls } from "./statdetail";
import { clear, fmtDateTime, foldedPre, h, modal, toast } from "./util";
import { t, tr } from "./i18n";
import { isAirgap, needsInternet } from "./airgap";
import { roleTags } from "./roles";
import { csvField } from "./reportexport";
import { accountsCtl } from "./vaultaccts";
import { waiting } from "./waiting";

export type OpsPage = "services" | "containers" | "updates" | "vulns" | "schedules" | "accounts" | "certs" | "groups" | "disks";

/** The server picked on each page (kept while the app runs). */
const picked: Partial<Record<OpsPage, string>> = {};
export function chooseOpsServer(page: OpsPage, id: string) { picked[page] = id; }
export const pickedOpsServer = (page: OpsPage) => picked[page] ?? null;

export interface Frame { page: OpsPage; main: HTMLElement; server: () => Server | null; sudo: SudoBar; repaint: () => void }

/** Keep what a page's answer said about administrator rights, and redraw the list when the mark changes. */
function note(f: Frame, s: Server, a: SshdAdmin | undefined | null) {
  if (noteAdmin(s, a)) f.repaint();
}

/** The line that says what a page is. */
interface SudoBar { el: HTMLElement; paint: (s: Server | null) => void }

/** One short line under each page title: what the page is. */
const DESC: Record<OpsPage, () => string> = {
  services: () => t("서버에서 실행 중인 서비스의 목록입니다."),
  containers: () => t("서버에서 돌아가는 Docker·Podman 컨테이너의 목록입니다."),
  updates: () => t("서버에 설치할 수 있는 업데이트의 목록입니다."),
  vulns: () => t("서버에 설치된 패키지에 알려진 취약점(CVE)이 있는지 보여 줍니다."),
  schedules: () => t("서버에 예약된 작업(cron·타이머·at)의 목록입니다."),
  accounts: () => t("서버의 계정 목록입니다. ESS 에 등록한 계정은 비밀번호·키를 여기서 보고 바꿉니다. 초록색 이름은 ESS 가 이 서버에 접속할 때 쓰는 계정입니다."),
  certs: () => t("서버가 가진 TLS 인증서와 만료일입니다."),
  groups: () => t("서버의 그룹과 그 그룹에 들어 있는 계정입니다. 계정을 그룹에 넣고 뺄 수 있습니다."),
  disks: () => t("서버의 폴더를 들여다보며 권한·소유자·용량을 봅니다. (읽기만 합니다)"),
};

function sudoBar(page: OpsPage): SudoBar {
  const el = h("div", { class: "ops-sudo" });
  const paint = (s: Server | null) => {
    clear(el);
    if (s) el.append(h("div", { class: "muted ops-desc" }, DESC[page]()));
  };
  return { el, paint };
}

/** Left: the servers; right: the page. `load` runs when a server is picked. */
export function frame(container: HTMLElement, ov: Overview, page: OpsPage, title: string, sub: string, load: (f: Frame, s: Server) => void, sideAction?: Node): void {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, title), h("div", { class: "sub" }, t("서버를 먼저 추가하세요.")), sideAction ?? null));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const main = h("div", { class: "lg-main sr-main ops-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, title), sideAction ? h("div", { style: "padding:0 10px 8px" }, sideAction) : null, listEl), main));
  const sudo = sudoBar(page);
  const server = () => servers.find((s) => s.id === picked[page]) ?? null;
  const paintList = () => {
    clear(listEl);
    paintServerList(listEl, servers, picked[page] ?? null, (s) => { picked[page] = s.id; paintList(); start(s); }, paintList);
  };
  const f: Frame = { page, main, server, sudo, repaint: paintList };
  const start = (s: Server) => {
    clear(main);
    settled(f, false);
    sudo.paint(s);
    load(f, s);
  };
  paintList();
  const cur = server();
  if (cur) start(cur);
  else main.append(h("div", { class: "page-head" }, h("h2", {}, title)), h("div", { class: "muted lg-pad" }, sub));
}

/** Reading again what is already on screen keeps it (dimmed) until the answer is there: no blank page, no jump to the top. */
export function loading(f: Frame, ...view: Node[]): void {
  if (f.main.dataset.shown) f.main.classList.add("reloading");
  else f.main.replaceChildren(...view);
}
export function settled(f: Frame, ok = true): void {
  f.main.classList.remove("reloading");
  if (ok) f.main.dataset.shown = "1"; else delete f.main.dataset.shown;
}

/** Words from the server that may become a style name on the screen; anything else is shown as "unknown". */
const STATES = new Set(["active", "inactive", "failed", "activating", "deactivating", "reloading", "running", "exited", "paused", "created", "enabled", "disabled", "static", "masked", "restarting", "dead"]);
const cls = (v: string) => (STATES.has(v) ? v : "unknown");

export const head = (title: string, s: Server, ...extra: (Node | null)[]) => h("div", { class: "fw-head" }, h("div", { class: "fw-title" }, `${title} — ${s.name}`), h("span", { class: "spacer" }), ...extra);
export { waiting };
export const failed = (e: unknown, retry: () => void) => h("div", {}, h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))), h("button", { class: "btn small", type: "button", onclick: retry }, t("다시 시도")));
/** Action buttons in fixed slots, so the same kind of button sits in the same place on every row. */
const slots = (n: number, ...b: (Node | null)[]) => h("span", { class: `ops-acts slots-${n}` }, ...Array.from({ length: n }, (_, i) => b[i] ?? h("span", {})));
export const btn = (label: string, onclick: () => void, cls = "") => h("button", { class: `btn small ${cls}`, type: "button", onclick }, label);

/** A message for a change that could not even start for lack of administrator rights. */
function adminText(a: SshdAdmin): string {
  if (a === "need_password") return t("이 계정은 sudo에 비밀번호가 필요한데 저장된 비밀번호가 없습니다. 계정 관리에서 접속 계정의 비밀번호를 등록해 주세요.");
  if (a === "wrong_password") return t("저장된 sudo 비밀번호가 맞지 않습니다. 계정 관리에서 접속 계정의 비밀번호를 갱신해 주세요.");
  return adminProblem(a) ?? "";
}

/** Ask, run, and report a change (service, container, updates). Returns true when it ran and succeeded. */
let changing = false; // a change is running on a server: a second one waits (two apt runs at once would clash)

export async function change(f: Frame, s: Server, title: string, body: Node, confirm: string, danger: boolean, run: (pw: string | null) => Promise<OpResult>, done: () => void): Promise<void> {
  if (changing) { toast(t("다른 작업이 진행 중입니다. 끝난 뒤에 다시 시도하세요"), "err"); return; }
  const i = await modal(title, body, [{ label: t("취소"), kind: "ghost" }, { label: confirm, kind: danger ? "danger" : "primary" }]);
  if (i !== 1) return;
  if (changing) { toast(t("다른 작업이 진행 중입니다. 끝난 뒤에 다시 시도하세요"), "err"); return; }
  changing = true;
  toast(t("실행 중…"));
  try {
    const r = await bgRun(`ops:${f.page}:${s.id}`, f.page, `${title} — ${s.name}`, run(null));
    note(f, s, r.admin);
    const reason = !r.ok && typeof r.admin === "string" && r.admin !== "sudo" && r.admin !== "root" ? adminText(r.admin) : "";
    if (r.ok) toast(tr(r.detail));
    await modal(r.ok ? t("완료") : t("실패"), h("div", {}, h("div", { class: r.ok ? "" : "bad" }, reason || tr(r.detail)),
      r.reboot_required ? h("div", { class: "callout warn", style: "margin-top:8px" }, t("서버를 다시 시작해야 완전히 적용되는 업데이트가 있습니다. (자동으로 다시 시작하지 않습니다)")) : null,
      r.output ? foldedPre(r.output, "mono ops-out") : null), [{ label: t("닫기") }], { wide: true });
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
const CRITICAL = /^(ssh|sshd|networking|network|networkmanager|systemd-networkd|systemd-resolved|systemd-logind|dbus|dbus-broker|polkit|ufw|firewalld|nftables|iptables|ip6tables|netfilter-persistent|dhcpcd|dhclient|wpa_supplicant|tailscaled|zerotier-one|(ssh|sshd|ifup|wg-quick|openvpn)@.+|openvpn(-.+)?)(\.service)?$/i;
let svcFilter = "all";
let svcQuery = "";

export function renderServices(container: HTMLElement, ov: Overview) {
  frame(container, ov, "services", t("🧩 서비스"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    const body = h("div", { class: "ops-body" });
    let rep: ServicesReport | null = null;
    const paintBody = () => {
      clear(body);
      if (!rep) return;
      if (!rep.systemd && rep.init !== "openrc") { body.append(h("div", { class: "callout warn" }, t("이 서버는 systemd 나 OpenRC 를 쓰지 않는 것 같습니다. (SysV init 등은 아직 지원하지 않습니다)"))); return; }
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
      loading(f, head(t("🧩 서비스"), s, btn(t("새로 고침"), () => void load())), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      try {
        rep = await api.servicesList(s.id);
        if (f.server()?.id !== s.id) return;
        settled(f);
        f.main.replaceChildren(head(t("🧩 서비스"), s, btn(t("새로 고침"), () => void load())), f.sudo.el, body);
        paintBody();
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        settled(f, false);
        f.main.replaceChildren(head(t("🧩 서비스"), s), failed(e, () => void load()));
      }
    };
    void load();
  });
}

// ---- 컨테이너 ------------------------------------------------------------------------------------------------------

export function renderContainers(container: HTMLElement, ov: Overview) {
  frame(container, ov, "containers", t("🐳 컨테이너"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    let rep: ContainersReport | null = null;
    let asAdmin = false; // the login account may not see the containers: they are read (and changed) with administrator rights
    const admin = () => asAdmin;
    const load = async () => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      loading(f, head(t("🐳 컨테이너"), s, btn(t("새로 고침"), () => void load())), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      try {
        // as the login account first (a member of the docker group, or its own rootless containers), else as administrator
        asAdmin = false;
        rep = await api.containersList(s.id, false, null);
        if (rep.need_admin) {
          await probeAdmin(s);
          if (isAdmin(s)) {
            asAdmin = true;
            rep = await api.containersList(s.id, true, null);
            note(f, s, rep.admin);
          }
        }
        if (f.server()?.id !== s.id) return;
        settled(f);
        paint();
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        settled(f, false);
        f.main.replaceChildren(head(t("🐳 컨테이너"), s), failed(e, () => void load()));
      }
    };
    const logs = async (c: { id: string; name: string }) => {
      const pre = h("pre", { class: "mono ops-out" }, t("읽는 중…"));
      void modal(t("{0} 의 로그 (마지막 300줄)", c.name), pre, [{ label: t("닫기") }], { wide: true });
      try { pre.textContent = (await api.containerLogs(s.id, rep!.engine!, c.id, admin(), null)) || t("(출력 없음)"); } catch (e) { pre.textContent = errText(e); }
    };
    const act = async (c: { id: string; name: string }, action: string, label: string, danger: boolean) => {
      await change(f, s, `${c.name} — ${label}`, h("div", {}, t("컨테이너 {0} 을(를) '{1}' 합니다.", c.name, label)), label, danger, (pw) => api.containerAction(s.id, rep!.engine!, c.id, action, admin(), pw), () => void load());
    };
    const paint = () => {
      const r = rep!;
      const bar: Node[] = [head(t("🐳 컨테이너"), s, r.engine ? h("span", { class: "pill" }, r.engine) : null, btn(t("새로 고침"), () => void load())), f.sudo.el];
      if (r.need_admin) {
        bar.push(h("div", { class: "callout warn" }, r.engine ? t("이 계정은 {0} 에 접근할 권한이 없습니다.", r.engine) : t("컨테이너를 읽지 못했습니다.")));
        if (r.error) bar.push(h("pre", { class: "mono ops-out" }, r.error));
      } else if (!r.engine) bar.push(h("div", { class: "callout warn" }, t("이 서버에 Docker나 Podman이 감지되지 않습니다."))); else if (r.error) bar.push(h("div", { class: "callout bad" }, r.error));
      else if (!r.containers.length) bar.push(h("div", { class: "muted lg-pad" }, t("컨테이너가 없습니다.")));
      else {
        const run = r.containers.filter((c) => c.state === "running").length;
        bar.push(h("div", { class: "muted lg-info" }, t("전체 {0}개 · 실행 중 {1}개", r.containers.length, run)),
          h("div", { class: "ops-table" }, ...r.containers.map((c) => {
            const on = c.state === "running";
            return h("div", { class: `ops-row ops-ct ${on ? "active" : c.state === "exited" ? "inactive" : cls(c.state)}` },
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
  frame(container, ov, "updates", t("⬆ 업데이트"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    let rep: UpdatesReport | null = null;
    const off = new Set<string>(); // unchecked ones
    const load = async (refresh: boolean) => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      if (refresh) settled(f, false);
      loading(f, head(t("⬆ 업데이트"), s), f.sudo.el, waiting(refresh ? t("새 업데이트를 확인하는 중… (몇십 초 걸릴 수 있습니다)") : t("서버에 연결해 읽는 중…")));
      try {
        const listing = api.updatesList(s.id, refresh, null);
        const r = await (refresh ? bgRun(`ops:updates-check:${s.id}`, "updates", t("새 업데이트 확인 — {0}", s.name), listing) : listing);
        if (f.server()?.id !== s.id) return;
        if (refresh) note(f, s, r.admin);
        if (refresh && typeof r.admin === "string" && r.admin !== "sudo" && r.admin !== "root") toast(adminText(r.admin), "err");
        rep = r;
        off.clear();
        settled(f);
        paint();
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        settled(f, false);
        f.main.replaceChildren(head(t("⬆ 업데이트"), s), failed(e, () => void load(refresh)));
      }
    };
    /** Refreshing the lists runs a program on the server as administrator: it asks first and is written to the ESS 로그. */
    const refreshRepos = async () => {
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
          ...(r.ok ? (asText ? [] : [h("div", { class: "muted", style: "margin-bottom:6px" }, t("이 패키지 관리자는 변경 이력 대신 패키지 설명을 보여 줍니다."))]) : [h("div", { class: "callout warn" }, t("변경 내용을 가져오지 못했습니다. 서버가 인터넷에 접속하지 못하거나, 저장소가 이 패키지의 변경 이력을 제공하지 않는 경우입니다."))]),
          foldedPre(r.text || t("(출력 없음)"), "mono ops-out"));
      } catch (e) {
        body.replaceChildren(h("div", { class: "callout bad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))));
      }
    };
    const paint = () => {
      const r = rep!;
      const all = r.pm === "pacman"; // Arch is only ever upgraded as a whole
      const sel = () => (all ? r.packages : r.packages.filter((p) => !off.has(p.name)));
      const count = h("span", { class: "muted lg-info" });
      const apply = needsInternet(h("button", { class: "btn small primary", type: "button", onclick: () => void doApply() }, t("업데이트")));
      const boxes = new Map<string, HTMLInputElement>();
      const sync = () => { count.textContent = t("선택 {0} / {1}", sel().length, r.packages.length); (apply as HTMLButtonElement).disabled = !sel().length || isAirgap(); };
      const setAll = (pick: (p: PkgUpdate) => boolean) => { for (const p of r.packages) { if (pick(p)) off.delete(p.name); else off.add(p.name); boxes.get(p.name)!.checked = pick(p); } sync(); };
      const security = r.packages.filter((p) => p.security).length;
      const bar: Node[] = [...(isAirgap() ? [h("div", { class: "callout warn" }, t("폐쇄망 모드: 새 업데이트 확인·변경 내용·업데이트 설치는 꺼져 있습니다. 서버에 이미 받아 둔 목록만 읽어 보여 줍니다."))] : []), head(t("⬆ 업데이트"), s, r.pm ? h("span", { class: "pill" }, r.pm) : null, needsInternet(btn(t("새 업데이트 확인"), () => void refreshRepos())), btn(t("다시 읽기"), () => void load(false))), f.sudo.el];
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
          h("span", { class: "ops-repo" }, h("span", { class: "muted" }, p.repo), needsInternet(h("button", { class: "btn small ghost", type: "button", title: t("이 업데이트가 무엇을 바꾸는지 서버에서 가져옵니다 (서버가 인터넷에 접속할 수 있어야 합니다)"), onclick: (ev: Event) => { ev.preventDefault(); void showChanges(p); } }, t("변경 내용")))));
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
  frame(container, ov, "schedules", t("⏰ 예약 작업"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    const load = async () => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      loading(f, head(t("⏰ 예약 작업"), s, btn(t("새로 고침"), () => void load())), waiting(t("서버에 연결해 읽는 중…")));
      try {
        // with administrator rights every account's crontab is read too, without them what the login account can see
        await probeAdmin(s);
        const r = await api.schedulesList(s.id, !lacksAdmin(s), null);
        if (f.server()?.id !== s.id) return;
        note(f, s, r.admin);
        settled(f);
        f.main.replaceChildren(head(t("⏰ 예약 작업"), s, btn(t("새로 고침"), () => void load())),
          h("div", { class: "muted ops-desc" }, DESC.schedules()),
          ...reportEls(r.report));
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        settled(f, false);
        f.main.replaceChildren(head(t("⏰ 예약 작업"), s), failed(e, () => void load()));
      }
    };
    void load();
  });
}

// ---- 인증서 ---------------------------------------------------------------------------------------------------------

/** How urgent a certificate is, from the days it has left. */
export function certLevel(days: number | null): "bad" | "warn" | "ok" | "unknown" {
  if (days === null) return "unknown";
  return days < 0 || days <= 14 ? "bad" : days <= 30 ? "warn" : "ok";
}
const certWhen = (days: number | null) => (days === null ? t("날짜를 읽지 못함") : days < 0 ? t("{0}일 전에 만료됨", -days) : days === 0 ? t("오늘 만료") : t("{0}일 남음", days));

export function renderCerts(container: HTMLElement, ov: Overview) {
  let soonOnly = false;
  frame(container, ov, "certs", t("🔐 인증서"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    const load = async () => {
      if (f.server()?.id !== s.id) return;
      loading(f, head(t("🔐 인증서"), s, btn(t("새로 고침"), () => void load())), waiting(t("서버에 연결해 읽는 중… (몇십 초 걸릴 수 있습니다)")));
      try {
        await probeAdmin(s);
        const o = await api.certsList(s.id, !lacksAdmin(s), null);
        if (f.server()?.id !== s.id) return;
        note(f, s, o.admin);
        settled(f);
        paint(o.report, o.admin);
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        settled(f, false);
        f.main.replaceChildren(head(t("🔐 인증서"), s), failed(e, () => void load()));
      }
    };
    const csv = async (r: CertsReport) => {
      const rows = [[t("서버"), t("위치"), t("이름"), t("발급자"), t("만료일"), t("남은 일"), t("상태")].map(csvField).join(",")];
      for (const c of r.certs) rows.push([s.name, tr(c.source), c.names.join(" "), c.issuer, c.expires ? new Date(c.expires * 1000).toISOString().slice(0, 10) : "", c.days_left === null ? "" : String(c.days_left), certWhen(c.days_left)].map(csvField).join(","));
      const d = new Date();
      const p2 = (n: number) => String(n).padStart(2, "0");
      const name = t("인증서-{0}-{1}.csv", s.name.replace(/[^\p{L}\p{N}_-]+/gu, "_").slice(0, 40), `${d.getFullYear()}${p2(d.getMonth() + 1)}${p2(d.getDate())}`);
      try {
        const saved = await api.saveExport(t("인증서 목록 저장"), name, "CSV", "csv", rows.join("\r\n") + "\r\n", true, t("인증서 만료 목록을 CSV 로 내보냈습니다 ({0})", s.name), s.id);
        if (saved) toast(t("저장했습니다: {0}", saved));
      } catch (e) { toast(errText(e), "err"); }
    };
    const paint = (r: CertsReport, admin: SshdAdmin | null) => {
      const near = r.certs.filter((c) => certLevel(c.days_left) !== "ok").length;
      const bar = head(t("🔐 인증서"), s, r.certs.length ? btn(t("CSV 로 저장"), () => void csv(r)) : null, btn(t("새로 고침"), () => void load()));
      const out: Node[] = [bar, h("div", { class: "muted ops-desc" }, DESC.certs())];
      if (r.note) out.push(h("div", { class: "callout warn" }, tr(r.note)));
      if (r.openssl && !r.certs.length) {
        out.push(h("div", { class: "muted lg-pad" }, t("찾은 인증서가 없습니다. (살펴본 곳: /etc/letsencrypt, /etc/nginx, /etc/apache2, /etc/httpd, /etc/ssl, /etc/pki, /etc/haproxy, /etc/postfix, /etc/dovecot, /opt 와 443·8443·993·995·465 포트)")));
      } else if (r.certs.length) {
        const only = h("input", { type: "checkbox", checked: soonOnly, onchange: () => { soonOnly = only.checked; paint(r, admin); } }) as HTMLInputElement;
        out.push(h("div", { class: "ops-sum" },
          near ? h("span", { class: "pill bad" }, t("30일 안에 만료되거나 이미 만료 {0}", near)) : h("span", { class: "pill ok" }, t("30일 안에 만료되는 인증서 없음")),
          h("span", { class: "muted" }, t(" 전체 {0}개", r.certs.length)),
          h("label", { class: "muted", style: "margin-left:auto" }, only, t(" 임박·만료만 보기"))));
        const rows = r.certs.filter((c) => !soonOnly || certLevel(c.days_left) !== "ok");
        const table = h("div", { class: "ops-table cert-table" });
        for (const c of rows) {
          const lv = certLevel(c.days_left);
          table.append(h("div", { class: `cert-row ${lv}`, "data-level": lv },
            h("span", { class: `pill cert-when ${lv === "ok" ? "ok" : lv === "unknown" ? "" : lv}` }, certWhen(c.days_left)),
            h("div", { class: "ops-name" },
              h("b", {}, c.names[0] ?? (c.subject || t("(이름 없음)"))),
              c.kind === "port" ? h("span", { class: "pill ok", style: "margin-left:6px", title: t("서버가 실제로 내놓고 있는 인증서입니다") }, t("서비스 중")) : null,
              c.self_signed ? h("span", { class: "pill", style: "margin-left:6px", title: t("발급자와 이름이 같습니다. 스스로 서명한 인증서입니다") }, t("자체 서명")) : null,
              h("div", { class: "muted mono small", style: "overflow-wrap:anywhere" }, tr(c.source)),
              c.names.length > 1 ? h("div", { class: "muted small" }, c.names.slice(1).join(", ")) : null),
            h("div", { class: "muted small cert-end" },
              c.expires ? new Date(c.expires * 1000).toLocaleDateString() : "—",
              h("div", {}, c.issuer ? t("발급: {0}", c.issuer) : ""))));
        }
        out.push(table);
      }
      f.main.replaceChildren(...out);
    };
    void load();
  });
}

// ---- 계정 목록 -------------------------------------------------------------------------------------------------------

const PW: Record<ServerAccount["password"], string> = { set: t("있음"), locked: t("잠김"), empty: t("비어 있음!"), none: t("없음"), unknown: t("확인 못 함") };

/** The account row the next 계정 page of this server opens (coming from 계정·권한 > 통합). */
let wanted: { server: string; name: string | null } | null = null;
export function openAccountOn(serverId: string, name: string | null) {
  chooseOpsServer("accounts", serverId);
  wanted = { server: serverId, name };
}

export function renderAccounts(container: HTMLElement, ov: Overview, onReload: () => Promise<void> = async () => {}) {
  frame(container, ov, "accounts", t("👤 계정 관리"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    let open: string | null = wanted?.server === s.id ? wanted.name : null;
    let scrollTo = open;
    wanted = null;
    let last: AccountListReport | null = null;
    // the accounts registered in ESS (local to this PC: shown at once, whatever the server says)
    const ctl = ov.workspace || s.ask_login ? null : accountsCtl(ov, s, onReload, () => void load(), () => { if (last && f.server()?.id === s.id) paint(last); });
    const top = (...more: (Node | null)[]) => [head(t("👤 계정 관리"), s, ...more, ctl ? ctl.createButton() : null)];
    const load = async () => {
      if (f.server()?.id !== s.id) return; // another server was picked: this one's screen is no longer wanted
      loading(f, ...top(), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      if (ctl) await ctl.load();
      try {
        await probeAdmin(s);
        const r: AccountListReport = await api.accountList(s.id, null);
        if (f.server()?.id !== s.id) return;
        last = r;
        if (ctl) ctl.loadRules(r.accounts, r.privileged);
        settled(f);
        paint(r);
      } catch (e) {
        if (f.server()?.id !== s.id) return;
        last = null;
        settled(f, false);
        const mine = ctl ? ctl.rows([], false) : [];
        f.main.replaceChildren(...top(), f.sudo.el, failed(e, () => void load()),
          ...(mine.length && ctl ? [h("div", { class: "sr-card sr-accts va-card" }, h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct va-table" }, h("thead", {}, ctl.head()), h("tbody", {}, ...mine.map((x) => x.tr)))))] : []));
      }
    };
    const paint = (r: AccountListReport) => {
      const bar: Node[] = [...top(r.os ? h("span", { class: "muted" }, r.os) : null, btn(t("새로 고침"), () => void load())), f.sudo.el];
      const hint = ctl?.hint();
      if (hint) bar.push(hint);
      if (!r.accounts.length && !(ctl && ctl.list().length)) { f.main.replaceChildren(...bar, h("div", { class: "muted lg-pad" }, t("계정 정보를 읽지 못했습니다."))); return; }
      const canAct = r.privileged;
      const rows: HTMLElement[] = [];
      const items = ctl ? ctl.rows(r.accounts, r.privileged) : r.accounts.map((a) => ({ srv: a, name: a.name, tr: legacyRow(a) }));
      for (const { srv: a, tr: tr0 } of items) {
        if (!a) { rows.push(tr0); continue; }
        const more = h("tr", { class: "acp-row" }, h("td", { colspan: ctl ? "7" : "5" }));
        const toggle = () => {
          const on = !more.isConnected;
          if (on) { tr0.after(more); more.firstElementChild!.replaceChildren(...[accountNotes(a), canAct ? accountPanel(s.id, a.name, () => { open = a.name; void load(); }) : null].filter((x): x is HTMLElement => !!x)); open = a.name; } else { more.remove(); open = null; }
          tr0.classList.toggle("open", on);
        };
        tr0.classList.add("clickable");
        tr0.title = canAct ? t("눌러서 비고와 이 계정의 기록을 보고, 잠그거나 삭제합니다") : t("눌러서 비고 보기");
        tr0.addEventListener("click", (ev) => { if (!(ev.target as HTMLElement).closest("button,a,input,.va-icon,code")) toggle(); });
        if (open === a.name) queueMicrotask(() => { toggle(); if (scrollTo === a.name) { scrollTo = null; tr0.scrollIntoView({ block: "center" }); } });
        rows.push(tr0);
      }
      const thead = ctl ? ctl.head() : h("tr", {}, ...[t("계정"), t("권한"), t("비밀번호"), t("SSH 키"), t("마지막 로그인")].map((c) => h("th", {}, c)));
      f.main.replaceChildren(...bar, h("div", { class: "sr-card sr-accts" }, h("div", { class: "sr-acct-wrap" }, h("table", { class: ctl ? "sr-acct va-table" : "sr-acct" }, h("thead", {}, thead), h("tbody", {}, ...rows)))), serviceAccounts(r.services ?? [], r.privileged));
    };
    /** The plain row (no registered accounts: the temporary workspace of an organization login). */
    const legacyRow = (a: ServerAccount) => h("tr", { class: a.flags.length ? "flag" : "" },
      h("td", {}, h("b", {}, a.name), a.logged_in ? h("span", { class: "pill ok sr-on" }, t("접속 중")) : null, h("div", { class: "muted" }, `UID ${a.uid} · ${a.can_login ? a.shell.split("/").pop() : t("로그인 셸 없음")}`), accountMark(a)),
      h("td", {}, roleTags(a.roles) ?? h("span", { class: "muted" }, t("일반"))),
      h("td", { class: a.password === "empty" ? "bad" : a.password === "unknown" ? "muted" : "" }, PW[a.password]),
      h("td", {}, a.keys === null ? h("span", { class: "muted" }, t("확인 못 함")) : a.keys.length ? h("span", { title: a.keys.map((k) => `${k.kind} ${k.fingerprint} ${k.comment}`).join("\n") }, t("{0}개", a.keys.length)) : h("span", { class: "muted" }, t("없음"))),
      h("td", { class: a.last_login ? "" : "muted" }, a.last_login ?? (a.last_checked ? t("기록 없음") : t("확인 못 함"))));
    void load();
  });
}


/** The accounts that are there for programs (no login shell): folded away, with a one-line verdict on whether they are shut. */
function serviceAccounts(list: ServiceAccount[], privileged: boolean): Node {
  if (!list.length) return h("span");
  const odd = list.filter((a) => a.flags.length).length;
  const pw: Record<string, string> = { locked: t("잠김"), set: t("설정됨"), empty: t("비어 있음"), none: t("없음"), unknown: t("확인 못 함") };
  const rows = list.map((a) => h("tr", { class: a.flags.length ? "flag" : "" },
    h("td", {}, h("b", {}, a.name), a.flags.length ? h("div", { class: "small bad" }, a.flags.join(" · ")) : null),
    h("td", { class: "mono" }, String(a.uid)),
    h("td", { class: "mono" }, a.shell || "—"),
    h("td", { class: a.password === "set" || a.password === "empty" ? "bad" : a.password === "unknown" ? "muted" : "" }, pw[a.password] ?? a.password),
    h("td", { class: a.keys ? "bad" : "muted" }, a.keys === null ? t("확인 못 함") : a.keys ? t("{0}개", a.keys) : t("없음"))));
  const head = h("summary", { class: "sr-svc-sum" }, t("서비스 계정"), " ", h("span", { class: "pill" }, String(list.length)), " ",
    odd ? h("span", { class: "pill warn" }, t("확인 필요 {0}", odd)) : h("span", { class: "pill ok" }, privileged ? t("모두 잠겨 있음") : t("로그인 셸 없음")),
    h("span", { class: "muted small" }, privileged ? t(" — 프로그램용 계정(로그인 셸 없음): 비밀번호·키가 막혀 있는지 봅니다") : t(" — 프로그램용 계정입니다. 관리자 권한으로 읽으면 비밀번호·키 상태까지 확인합니다")));
  return h("details", { class: "sr-card sr-svc" }, head, h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct" },
    h("thead", {}, h("tr", {}, ...[t("계정"), "UID", t("셸"), t("비밀번호"), t("SSH 키")].map((c) => h("th", {}, c)))), h("tbody", {}, ...rows))));
}

// ---------------------------------------------------------------- 🛡 취약점

const GRADE_LABEL: Record<VulnGrade, () => string> = { critical: () => t("위험"), high: () => t("높음"), medium: () => t("중간"), low: () => t("낮음"), unknown: () => t("미분류") };
const GRADES: VulnGrade[] = ["critical", "high", "medium", "low", "unknown"];
const SECTION = "취약점"; // the section name of the report notes kept for this page
const NOTE_LABEL: Record<string, () => string> = { fixed: () => t("조치 완료"), false_positive: () => t("오탐"), accepted: () => t("위험 감수") };

const gradePill = (g: VulnGrade, score: number | null) =>
  h("span", { class: `vt-sev ${g}`, title: score === null ? t("점수 없이 배포판이 매긴 등급만 있습니다") : `CVSS ${score.toFixed(1)}` }, GRADE_LABEL[g](), score === null ? "" : ` ${score.toFixed(1)}`);

/** Two lines that never wrap inside themselves: 현재 … / 고침 … */
const versionCell = (installed: string, fixed: string | null, none: string) =>
  h("div", { class: "vt-ver mono" },
    h("div", {}, h("span", { class: "muted" }, t("현재")), " ", installed),
    h("div", {}, h("span", { class: "muted" }, t("고침")), " ", fixed ?? h("span", { class: "vt-nofix" }, none)));

/** Lookups in progress, by server: a second one for the same server joins the first. */
const vulnRuns = new Map<string, Promise<VulnOutcome>>();
/** Where each stage of the lookup sits on the 0–100 bar (the stages are not equally long). */
const weights: Record<string, [number, number]> = { "서버에서 패키지 목록 읽기": [0, 8], "패키지 확인": [8, 30], "취약점 정보 읽기": [30, 94], "심각도 보충": [94, 99] };

/** "5분 전", "3시간 전", "2일 전" — how long ago a unix time was. */
const ago = (unix: number): string => {
  const m = Math.max(0, Math.floor((Date.now() / 1000 - unix) / 60));
  if (m < 1) return t("방금");
  if (m < 60) return t("{0}분 전", m);
  if (m < 60 * 24) return t("{0}시간 전", Math.floor(m / 60));
  return t("{0}일 전", Math.floor(m / 1440));
};

/** Above the vulnerability list: the services the guide says to switch off, as far as this server has them. */
function riskyCard(f: Frame, s: Server, cves: (x: RiskyService) => number): { el: HTMLElement; paint: () => void } {
  const el = h("div", { class: "sr-card risky" });
  let rep: RiskyReport | null = null;
  let err: unknown = null;
  const act = (x: RiskyService, remove: boolean) => {
    const label = remove ? t("삭제") : t("끄기");
    const on = x.units.filter((u) => u.active || u.enabled).map((u) => u.name);
    const body = h("div", {},
      h("div", {}, remove ? t("다음 서버 패키지를 지웁니다. 설정 파일은 남기고, 다른 패키지가 필요로 하면 지우지 않습니다.") : t("지금 멈추고, 부팅할 때 시작되지 않게 합니다. 아무것도 지우지 않습니다.")),
      h("div", { class: "mono", style: "margin-top:6px" }, (remove ? x.packages : on).join(", ")),
      x.check_use ? h("div", { class: "callout warn", style: "margin-top:8px" }, x.id === "nis" ? t("NIS 로 로그인하는 계정은 접속하지 못하게 됩니다. 쓰고 있지 않은지 먼저 확인하세요.") : t("업무에 쓰는 경우가 있는 서비스입니다. 쓰고 있지 않은지 먼저 확인하세요.")) : null,
      x.connections ? h("div", { class: "callout bad", style: "margin-top:8px" }, t("지금 접속이 {0}건 있습니다.", x.connections)) : null);
    void change(f, s, `${x.label} — ${label}`, body, label, remove || x.check_use || x.connections > 0, (pw) => api.riskyAction(s.id, x.id, remove, pw), () => void load());
  };
  const row = (x: RiskyService) => {
    const running = x.processes.length > 0 || x.units.some((u) => u.active);
    const boot = x.units.some((u) => u.enabled);
    const n = cves(x);
    const pill = (text: string, tone = "") => h("span", { class: `pill ${tone}`.trim() }, text);
    const on = running || boot || x.ports.length > 0 || x.inetd.length > 0;
    return h("div", { class: "risky-row" },
      h("div", { class: "ops-name" }, h("b", {}, x.label), " ", h("span", { class: "muted" }, x.item)),
      h("div", { class: "risky-pills" },
        running ? pill(t("실행 중"), "warn") : null,
        boot ? pill(t("자동 시작"), "warn") : null,
        ...x.ports.map((p) => pill(p)),
        x.connections ? pill(t("접속 {0}건", x.connections), "bad") : null,
        x.inetd.length ? h("span", { class: "pill warn", title: x.inetd.join("\n") }, t("inetd 설정")) : null,
        on ? null : pill(t("꺼짐 · 설치돼 있음"), "ok"),
        x.check_use ? pill(t("사용 확인 필요")) : null,
        n ? pill(t("CVE {0}건", n), "bad") : null),
      h("span", { class: "risky-acts" },
        rep!.init && x.units.some((u) => u.active || u.enabled) ? btn(t("끄기"), () => act(x, false), "danger") : h("span", {}),
        x.packages.length ? h("button", { class: "btn small danger", type: "button", title: x.packages.join(", "), onclick: () => act(x, true) }, t("삭제")) : h("span", {})),
      // inetd opens these itself: there is no service to stop, only a line to take out
      x.inetd.length ? h("div", { class: "risky-note muted" }, t("끄려면 {0} 의 해당 줄을 주석 처리(xinetd 는 disable = yes)한 뒤 inetd 를 다시 시작하세요.", [...new Set(x.inetd.map((l) => l.split(":")[0]))].join(", "))) : null);
  };
  const paint = () => {
    el.replaceChildren(h("div", { class: "sr-card-h" }, h("b", {}, t("끄는 것이 권장되는 서비스")), rep ? h("span", { class: "pill" }, String(rep.services.length)) : null, btn(t("새로 고침"), () => void load(), "ghost")),
      err ? h("div", { class: "lg-pad bad" }, errText(err))
      : !rep ? h("div", { class: "lg-pad muted" }, t("서버에 연결해 읽는 중…"))
      : rep.services.length ? h("div", {}, rep.init ? null : h("div", { class: "lg-pad muted" }, t("이 서버는 systemd·OpenRC 를 쓰지 않아 끄기는 지원하지 않습니다.")), ...rep.services.map(row))
      : h("div", { class: "lg-pad muted" }, t("해당하는 서비스가 없습니다.")));
  };
  const load = async () => {
    if (f.server()?.id !== s.id) return;
    rep = null; err = null;
    paint();
    try { rep = await api.riskyServices(s.id); } catch (e) { err = e; }
    paint();
  };
  void load();
  return { el, paint };
}

export function renderVulns(container: HTMLElement, ov: Overview, toUpdates: (serverId: string) => void) {
  frame(container, ov, "vulns", t("🛡 취약점"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    const title = t("🛡 취약점");
    const mine = () => f.server()?.id === s.id;
    let view: VulnView | null = null;
    const notes = new Map<string, ReportNote>();
    const hidden = new Set<VulnGrade>();
    let hideMarked = true;
    const open = new Set<string>();
    const off = isAirgap();
    const enabled = ov.settings.vuln_check === true && !off;
    const nkey = (pkg: string, cve: string) => `${pkg} ${cve}`;
    const risky = riskyCard(f, s, (x) => (view?.groups ?? []).filter((g) => x.packages.includes(g.package) || x.sources.includes(g.package)).reduce((n, g) => n + g.items.length, 0));
    /** Every state of the page keeps the card under the title. */
    const show = (...nodes: Node[]) => f.main.replaceChildren(...nodes.slice(0, 1), risky.el, ...nodes.slice(1));

    const loadNotes = async () => {
      notes.clear();
      try { for (const n of await api.reportNotes(s.id)) if (n.section === SECTION) notes.set(n.title, n); } catch { /* marks are optional */ }
    };

    /** Why the lookup cannot start (null = it can). */
    const why = () => off ? t("폐쇄망 모드가 켜져 있어 조회할 수 없습니다. 이 PC 는 인터넷으로 나가는 경로를 만들지 않습니다. 이전에 조회해 둔 결과는 아래에서 볼 수 있습니다.")
      : !enabled ? t("취약점 조회가 꺼져 있습니다. 설정 → ‘🛡 취약점 조회’에서 켜면 됩니다. (켜기 전에 무엇을 보내는지 안내가 나옵니다.)") : null;

    const scanBtn = (label: string, reuse = false) => {
      const b = h("button", { class: "btn small primary", type: "button", onclick: () => void scan(reuse) }, label) as HTMLButtonElement;
      const w = why();
      if (w) { b.disabled = true; b.title = w; }
      return b;
    };

    /** Progress: the stages are weighted so the bar moves steadily; the numbers say exactly where it is. */
    const scan = async (reuse: boolean) => {
      if (!mine()) return;
      const bar = h("div", { class: "vt-bar" }, h("div", { class: "vt-fill" }));
      const fill = bar.firstElementChild as HTMLElement;
      const stageEl = h("div", { class: "vt-stage" }, t("시작하는 중…"));
      const timeEl = h("div", { class: "muted vt-time" });
      const t0 = Date.now();
      const tick = window.setInterval(() => { timeEl.textContent = t("{0}초 지남 · 서버 한 대에 보통 1~2분 걸립니다", Math.round((Date.now() - t0) / 1000)); }, 500);
      show(head(title, s), h("div", { class: "vt-progress" }, stageEl, bar, timeEl));
      const un = await events.onVulnProgress((p: VulnProgress) => {
        if (!mine()) return;
        const [a, b] = weights[p.stage] ?? [0, 99];
        const frac = p.total > 0 ? Math.min(1, p.done / p.total) : 0;
        fill.style.width = `${a + (b - a) * frac}%`;
        fill.classList.toggle("indet", p.total === 0);
        stageEl.textContent = p.total > 0 ? t("{0} — {1} / {2}", tr(p.stage), p.done, p.total) : `${tr(p.stage)}…`;
      });
      let r: VulnOutcome | null = null;
      let err: unknown = null;
      // choosing the same server again while it is being read joins that lookup instead of starting a second one
      let run = vulnRuns.get(s.id);
      if (!run) {
        // the left menu shows this lookup's progress even after another page is opened (the page's own bar above goes away with the page)
        const bgId = `vuln:${s.id}`;
        bgStart(bgId, "vulns", t("취약점 조회 — {0}", s.name));
        const unBg = await events.onVulnProgress((p: VulnProgress) => {
          const [a, b] = weights[p.stage] ?? [0, 99];
          bgSet(bgId, p.total > 0 ? a + (b - a) * Math.min(1, p.done / p.total) : null);
        });
        run = api.vulnScan(s.id, reuse);
        vulnRuns.set(s.id, run);
        const done = () => { unBg(); bgEnd(bgId); if (vulnRuns.get(s.id) === run) vulnRuns.delete(s.id); };
        run.then(done, done);
      }
      try { r = await run; } catch (e) { err = e; }
      window.clearInterval(tick);
      un();
      if (!mine()) return;
      if (err) { show(head(title, s), failed(err, () => void scan(false))); return; }
      if (r && r.kind === "ok" && r.view) { view = r.view; await loadNotes(); paint(); return; }
      if (r && r.kind === "unsupported") { show(head(title, s), h("div", { class: "callout warn lg-pad" }, tr(r.message)), h("div", { class: "muted lg-pad" }, r.os ? t("읽은 배포판: {0}", r.os) : "")); return; }
      show(head(title, s), h("div", { class: "callout bad lg-pad" }, tr(r?.message ?? "")),
        h("div", { class: "lg-pad muted" }, t("서버에서 읽은 패키지 {0}개의 목록은 그대로 남아 있습니다. 연결을 확인한 뒤 다시 시도하면 서버에 다시 접속하지 않고 이어서 조회합니다.", r?.installed ?? 0)),
        h("div", { class: "lg-pad" }, scanBtn(t("다시 시도"), true)));
    };

    const markDialog = async (g: VulnGroup, it: VulnItem) => {
      const key = nkey(g.package, it.cve);
      const cur = notes.get(key);
      let status: string = cur?.status ?? "accepted";
      const opts: [string, string][] = [
        ["fixed", t("서버에서 이미 조치했습니다. 다음 조회에서 사라졌는지 확인합니다.")],
        ["false_positive", t("이 서버에서는 해당되지 않습니다 (오탐).")],
        ["accepted", t("알고 있지만 이유가 있어 그대로 둡니다 (위험 감수).")],
      ];
      const radios = opts.map(([v, d]) => {
        const i = h("input", { type: "radio", name: "vt-st", value: v, checked: v === status }) as HTMLInputElement;
        i.addEventListener("change", () => { status = v; });
        return h("label", { class: "sr-opt" }, i, h("span", {}, h("b", {}, NOTE_LABEL[v]()), h("div", { class: "muted" }, d)));
      });
      const reason = h("textarea", { class: "sr-reason", rows: 3, maxLength: 500, placeholder: t("사유 (예: 외부에 열려 있지 않은 서버 · 다음 점검일에 업데이트 예정)") }) as HTMLTextAreaElement;
      reason.value = cur?.reason ?? "";
      const actions: { label: string; kind?: "primary" | "ghost" | "danger"; run?: () => Promise<void> }[] = [{ label: t("저장"), kind: "primary", run: async () => { await api.setReportNote(s.id, SECTION, key, status, reason.value); } }];
      if (cur) actions.push({ label: t("표시 지우기"), kind: "danger", run: async () => { await api.setReportNote(s.id, SECTION, key, "", ""); } });
      actions.push({ label: t("취소"), kind: "ghost" });
      const i = await modal(t("{0} · 항목 표시", `${g.package} ${it.cve}`), h("div", { class: "sr-markbox" }, ...radios, reason), actions);
      if (i < 0 || i === actions.length - 1) return;
      await loadNotes();
      if (mine()) paint();
    };

    const itemRow = (g: VulnGroup, it: VulnItem) => {
      const n = notes.get(nkey(g.package, it.cve));
      const link = it.url ? h("a", { href: it.url, target: "_blank", rel: "noreferrer noopener", class: "mono" }, it.cve) : h("span", { class: "mono" }, it.cve);
      return h("tr", { class: `vt-item${n ? " marked" : ""}` },
        h("td", {}, link, it.new ? h("span", { class: "pill warn vt-new" }, t("새로")) : null),
        h("td", {}, gradePill(it.grade, it.score)),
        h("td", {}, h("span", { class: "mono" }, it.fixed ?? t("아직 패치 없음"))),
        h("td", { class: "vt-desc" }, it.summary || h("span", { class: "muted" }, "—"), n ? h("div", { class: "vt-note" }, `[${NOTE_LABEL[n.status]?.() ?? n.status}${n.reason ? `: ${n.reason}` : ""}]`) : null),
        h("td", {}, h("button", { class: "btn small ghost", type: "button", onclick: () => void markDialog(g, it) }, n ? t("표시 변경") : t("표시"))));
    };

    /** What the distribution says about a vulnerability it has no patch for. */
    const VERDICT: Record<string, [() => string, string]> = {
      open: [() => t("배포판 인정 · 패치 대기"), "warn"],
      wait: [() => t("판단 대기"), ""],
      skip: [() => t("영향 낮음"), ""],
    };

    const unpatchedRow = (g: VulnGroup, it: VulnItem) => {
      const n = notes.get(nkey(g.package, it.cve));
      const link = it.url ? h("a", { href: it.url, target: "_blank", rel: "noreferrer noopener", class: "mono" }, it.cve) : h("span", { class: "mono" }, it.cve);
      const [label, tone] = VERDICT[it.state] ?? VERDICT.wait;
      return h("tr", { class: `vt-item${n ? " marked" : ""}` },
        h("td", {}, link),
        h("td", {}, h("span", { class: `pill ${tone}`.trim() }, label())),
        h("td", {}, gradePill(it.grade, it.score)),
        h("td", { class: "vt-desc" }, it.summary || h("span", { class: "muted" }, "—"), n ? h("div", { class: "vt-note" }, `[${NOTE_LABEL[n.status]?.() ?? n.status}${n.reason ? `: ${n.reason}` : ""}]`) : null),
        h("td", {}, h("button", { class: "btn small ghost", type: "button", onclick: () => void markDialog(g, it) }, n ? t("표시 변경") : t("표시"))));
    };

    /** The part under the list: everything without a patch yet. It is built only when opened (there can be hundreds). */
    const unpatchedBody = (v: VulnView) => {
      const rows: Node[] = [];
      for (const g of v.groups) {
        const items = g.items.filter((it) => it.state !== "fix" && !(hideMarked && notes.has(nkey(g.package, it.cve))));
        if (!items.length) continue;
        const key = `u:${g.package}`;
        const isOpen = open.has(key);
        const by = (st: string) => items.filter((i) => i.state === st).length;
        const parts = [by("open") ? t("배포판 인정 {0}", by("open")) : "", by("skip") ? t("영향 낮음 {0}", by("skip")) : ""].filter(Boolean);
        rows.push(h("tr", { class: "vt-pkg", onclick: () => { if (isOpen) open.delete(key); else open.add(key); paint(); } },
          h("td", {}, h("span", { class: "vt-caret" }, isOpen ? "▾" : "▸"), " ", h("b", {}, g.package)),
          h("td", {}, t("CVE {0}건", items.length), h("span", { class: "muted" }, ` · ${parts.join(" · ")}`)),
          h("td", {}, h("span", { class: "mono" }, g.installed))));
        if (isOpen) rows.push(h("tr", { class: "vt-sub" }, h("td", { colspan: "3" }, h("div", { class: "vt-scroll" }, h("table", { class: "vt vt-inner" },
          h("thead", {}, h("tr", {}, ...[t("CVE"), t("배포판 판단"), t("심각도(참고)"), t("설명"), ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, ...items.map((it) => unpatchedRow(g, it))))))));
      }
      return rows.length ? h("div", { class: "vt-scroll" }, h("table", { class: "vt" }, h("thead", {}, h("tr", {}, ...[t("패키지"), t("취약점"), t("설치된 버전")].map((x) => h("th", {}, x)))), h("tbody", {}, ...rows))) : h("div", { class: "muted lg-pad" }, t("표시할 항목이 없습니다."));
    };

    let unpatchedOpen = false;

    const paint = () => {
      const v = view;
      const rep = v?.report;
      const bar: Node[] = [];
      const w = why();
      bar.push(head(title, s, rep ? h("span", { class: "pill" }, rep.os) : null));
      if (w) bar.push(h("div", { class: "callout warn" }, w));
      if (!v || !rep) { show(...bar, h("div", { class: "muted lg-pad" }, t("아직 조회한 결과가 없습니다.")), h("div", { class: "lg-pad" }, scanBtn(t("지금 조회")))); return; }
      // right under the title: how old this result is, and the button that makes a new one
      bar.push(h("div", { class: "vt-fresh" },
        h("span", {}, t("🕒 {0} 조회한 결과입니다 — 다시 조회하기 전까지는 이 결과를 그대로 보여 줍니다.", ago(rep.at))),
        scanBtn(t("다시 조회"))));
      const marked = (g: VulnGroup, it: VulnItem) => { const n = notes.get(nkey(g.package, it.cve)); return !!n; };
      const counts: Record<VulnGrade, number> = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
      let total = 0;
      for (const g of v.groups) for (const it of g.items) if (it.state === "fix" && !marked(g, it)) { counts[it.grade]++; total++; }
      // the report's header: which server, where, what was read and when
      const fact = (k: string, val: Node | string) => [h("dt", {}, k), h("dd", {}, val)];
      bar.push(h("div", { class: "vt-report" },
        h("div", { class: "vt-rtitle" }, t("취약점 점검 보고서")),
        h("dl", { class: "vt-facts" },
          ...fact(t("서버"), h("b", {}, s.name)),
          ...fact(t("주소"), h("span", { class: "mono" }, `${s.user}@${s.host}${s.port && s.port !== 22 ? `:${s.port}` : ""}`)),
          ...fact(t("배포판"), rep.os || "—"),
          ...fact(t("조회 일시"), fmtDateTime(rep.at)),
          ...fact(t("점검 범위"), t("설치된 패키지 {0}개 중 {1}개 조회", rep.installed, rep.asked)),
          ...fact(t("이전 조회와 비교"), v.prev_at ? t("{0} 대비 새로 {1}건 · 해결 {2}건", fmtDateTime(v.prev_at), v.new_count, v.resolved) : t("첫 조회라 비교할 이전 결과가 없습니다")))));
      const chips = GRADES.map((g) => h("button", { class: `vt-chip ${g}${hidden.has(g) ? " off" : ""}`, type: "button", title: t("누르면 이 등급을 숨기거나 다시 보입니다"), onclick: () => { if (hidden.has(g)) hidden.delete(g); else hidden.add(g); paint(); } }, `${GRADE_LABEL[g]()} ${counts[g]}`));
      bar.push(h("div", { class: "vt-sum" },
        h("div", { class: "vt-total" }, total ? t("패치가 나온 취약점 {0}건", total) : t("✓ 지금 패치할 수 있는 취약점이 없습니다"), h("span", { class: "muted" }, t(" · 패키지 {0}개에 해당", v.groups.filter((g) => g.fix > 0).length))),
        h("div", { class: "vt-chips" }, ...chips)));
      bar.push(h("div", { class: "vt-filters" },
        h("label", {}, h("input", { type: "checkbox", checked: hideMarked, onchange: (e: Event) => { hideMarked = (e.target as HTMLInputElement).checked; paint(); } }), " ", t("표시한 항목 숨기기"))));
      const rows: Node[] = [];
      for (const g of v.groups) {
        const items = g.items.filter((it) => it.state === "fix" && !hidden.has(it.grade) && !(hideMarked && marked(g, it)));
        if (!items.length) continue;
        const isOpen = open.has(g.package);
        const newN = items.filter((i) => i.new).length;
        rows.push(h("tr", { class: "vt-pkg", onclick: () => { if (isOpen) open.delete(g.package); else open.add(g.package); paint(); } },
          h("td", {}, h("span", { class: "vt-caret" }, isOpen ? "▾" : "▸"), " ", h("b", {}, g.package)),
          h("td", {}, gradePill(g.grade, g.score)),
          h("td", {}, t("CVE {0}건", items.length), newN ? h("span", { class: "pill warn vt-new" }, t("새로 {0}", newN)) : null),
          h("td", {}, versionCell(g.installed, g.fixed, t("아직 패치 없음"))),
          h("td", {}, h("button", { class: "btn small", type: "button", title: t("이 서버의 ⬆ 업데이트 메뉴로 이동합니다"), onclick: (ev: Event) => { ev.stopPropagation(); toUpdates(s.id); toast(t("업데이트 목록에서 {0} 을(를) 찾으세요", g.package)); } }, t("업데이트로 해결")))));
        if (isOpen) rows.push(h("tr", { class: "vt-sub" }, h("td", { colspan: "5" }, h("div", { class: "vt-scroll" }, h("table", { class: "vt vt-inner" },
          h("thead", {}, h("tr", {}, ...[t("CVE"), t("심각도"), t("고침 버전"), t("설명"), ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, ...items.map((it) => itemRow(g, it))))))));
      }
      if (rows.length) bar.push(h("div", { class: "vt-scroll" }, h("table", { class: "vt" }, h("thead", {}, h("tr", {}, ...[t("패키지"), t("심각도"), t("취약점"), t("버전"), ""].map((x) => h("th", {}, x)))), h("tbody", {}, ...rows))));
      else if (total) bar.push(h("div", { class: "muted lg-pad" }, t("조건에 맞는 항목이 없습니다.")));
      if (v.unpatched) {
        const det = h("details", { class: "vt-unpatched" }, h("summary", {}, t("패치 없음 · 영향 낮음 — {0}건", v.unpatched), h("span", { class: "muted" }, t(" (패치가 아직 없거나 배포판이 급하지 않다고 본 항목)")))) as HTMLDetailsElement;
        const fill = () => { det.querySelector(".vt-ubody")?.remove(); if (det.open) det.append(h("div", { class: "vt-ubody" }, unpatchedBody(v))); };
        det.open = unpatchedOpen;
        det.addEventListener("toggle", () => { if (unpatchedOpen !== det.open) { unpatchedOpen = det.open; fill(); } });
        fill();
        bar.push(det);
      }
      bar.push(h("div", { class: "muted vt-limits" },
        t("확인 대상: 배포판 저장소로 설치한 패키지({0}개 중 {1}개 조회). 직접 빌드한 소프트웨어, 컨테이너 안의 프로그램, pip·npm 패키지는 포함되지 않습니다. 같은 패키지가 여러 버전 설치된 경우(커널 등)는 가장 새 버전만 확인합니다. 심각도는 CVSS 점수이며, 점수 없이 배포판 등급만 있으면 점수 칸이 비어 있습니다.", rep.installed, rep.asked)));
      if (v.history.length > 1) bar.push(h("details", { class: "vt-hist" }, h("summary", {}, t("이전 조회 기록")), ...[...v.history].reverse().map((p) => h("div", { class: "muted" }, `${fmtDateTime(p.at)} — ${t("패치가 나온 취약점 {0}건 (위험 {1} · 높음 {2})", p.total, p.critical, p.high)}`))));
      show(...bar);
    };

    // show what was saved; with nothing saved yet the lookup starts by itself (when it is switched on)
    show(head(title, s), waiting(t("저장된 결과를 읽는 중…")));
    void (async () => {
      try {
        view = await api.vulnLatest(s.id);
        await loadNotes();
      } catch (e) {
        if (mine()) show(head(title, s), failed(e, () => void 0));
        return;
      }
      if (!mine()) return;
      if (!view?.report && !why()) { void scan(false); return; }
      paint();
    })();
  });
}
