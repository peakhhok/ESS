// "조직" page (beta build only): create the organization on this PC, see the pyramid (root → sub-admins →
// users), register servers, decide who may reach which server, read the certificate log and keep a backup.
// The PC that shows this page is the host: its root administrator does everything here.

import { api, errText, type AffectedServer, type Overview, type OrgAccess, type OrgGrant, type OrgMember, type OrgNewMember, type OrgServerView, type OrgSync, type OrgView } from "./api";
import { clear, contextMenu, copyText, field, fmtDate, fmtDateTime, h, modal, strengthHint, toast, type MenuEntry } from "./util";
import { t } from "./i18n";
import { memberStatus, paintMember } from "./orgmember";
import { edition } from "./edition";

type Tab = "members" | "servers" | "grants" | "dashboard" | "sessions" | "audit" | "log" | "settings";
let tab: Tab = "dashboard";
/** Which page of the organization the left menu asked for. */
export function setOrgTab(t: Tab) { tab = t; }
/** Is this PC the host (an organization file exists)? Decides how the left menu shows 조직. */
export let orgIsHost = false;
export async function refreshOrgHost(): Promise<boolean> {
  try { orgIsHost = (await api.org<{ exists: boolean }>("status")).exists; } catch { /* keep */ }
  return orgIsHost;
}
const goTab = (t: Tab) => window.dispatchEvent(new CustomEvent("ess-org-tab", { detail: t }));
let view: OrgView | null = null;

const ROLE: Record<string, string> = { root: "root", subadmin: "관리자", user: "사용자" };
const roleText = (r: string) => t(ROLE[r] ?? r);
/** The name shown for a person (the account name when no other name was given). */
const shownName = (m: OrgMember) => m.display_name || m.username;
const splitTags = (text: string) => text.split(/[,，]/).map((x) => x.trim()).filter(Boolean);
/** The labels already used, offered as suggestions while typing a new one. */
function tagList(id: string, all: OrgMember[]): HTMLElement {
  return h("datalist", { id }, ...[...new Set(all.flatMap((m) => m.tags))].sort().map((x) => h("option", { value: x })));
}

type Sudo = { sudo_password?: string | null; use_login_password?: boolean };

let working = false;
/** A click handler for a button that starts a long operation (a login to a server can take a minute): the button is
 *  disabled while it runs and no other such button starts something meanwhile, so nothing runs twice at once. */
function busy(fn: () => Promise<void>): (ev: Event) => void {
  return (ev) => {
    const b = ev.currentTarget as HTMLButtonElement | null;
    if (working) { toast(t("다른 작업이 끝나기를 기다리는 중입니다. 잠시 뒤에 다시 누르세요."), "err"); return; }
    working = true;
    if (b) b.disabled = true;
    void fn().catch((e) => toast(errText(e), "err")).finally(() => { working = false; if (b) b.disabled = false; });
  };
}

/** Run a server operation; when the server wants a sudo password, ask for it and try again (a wrong one is told, not asked for for ever). */
async function withSudo<T>(label: string, run: (s: Sudo) => Promise<T>, needsAsk: (r: T) => string | null = () => null): Promise<T | null> {
  const wants = (m: string) => /sudo 비밀번호|sudo password/i.test(m);
  let sudo: Sudo = {};
  for (let attempt = 0; attempt < 3; attempt++) {
    let msg: string | null = null;
    let result: T | undefined;
    try {
      result = await run(sudo);
      msg = needsAsk(result);
    } catch (e) {
      msg = errText(e);
      if (!wants(msg)) throw e;
    }
    if (!msg || !wants(msg)) return result as T;
    if (attempt === 2) throw new Error(t("sudo 비밀번호가 맞지 않거나 이 계정에 sudo 권한이 없습니다. 서버에서 확인한 뒤 다시 하세요."));
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호") });
    const body = h("div", {}, h("p", { class: "hint" }, `${label}: ${msg}`), field(t("서버 관리자(sudo) 비밀번호"), pw, t("이번 작업에만 쓰고 저장하지 않습니다. 서버 설정에 sudo 비밀번호를 저장해 두었다면 묻지 않습니다.")));
    const pick = await modal(t("관리자 권한이 필요합니다"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("계속"), kind: "primary" }]);
    if (pick !== 1 || !pw.value) return null;
    sudo = { sudo_password: pw.value, use_login_password: false };
  }
  return null;
}

async function load(): Promise<OrgView> {
  view = await api.org<OrgView>("view");
  return view;
}

/** `openServer`: show a server that was just opened by an organization login in the terminal view. */
export async function renderOrg(container: HTMLElement, ov: Overview, openServer: (id: string) => Promise<void> = async () => {}) {
  clear(container);
  const page = h("div", { class: "page org" });
  container.append(page);
  const repaint = async () => { await renderOrg(container, ov, openServer); };
  let st: { exists: boolean; unlocked: boolean };
  try {
    st = await api.org<{ exists: boolean; unlocked: boolean }>("status");
  } catch (e) {
    page.append(h("h1", {}, t("🏢 조직")), h("p", { class: "err" }, errText(e)));
    return;
  }
  const wasHost = orgIsHost;
  orgIsHost = st.exists;
  if (wasHost !== orgIsHost) window.dispatchEvent(new Event("ess-org-mode"));
  if (!st.exists) {
    // No organization file here. Each product has one way in: the member client logs in to a host, the
    // administrator's product creates the organization.
    if (edition === "member") {
      let m;
      try { m = await memberStatus(); } catch (e) { page.append(h("h1", {}, t("🏢 조직")), h("p", { class: "err" }, errText(e))); return; }
      return void (await paintMember(page, m, repaint, openServer, null));
    }
    return void paintCreate(page, repaint);
  }
  if (!st.unlocked) return void paintLocked(page, repaint);
  try {
    await load();
  } catch (e) {
    page.append(h("h1", {}, t("🏢 조직")), h("p", { class: "err" }, errText(e)));
    return;
  }
  paintMain(page, ov, repaint);
}

// ---------------------------------------------------------------------------------------------------------

function intro(page: HTMLElement) {
  page.append(
    h("h1", {}, t("🏢 조직")),
    h("div", { class: "sub" }, t("이 PC 를 조직의 중심으로 삼아, 사람마다 서버에 접속할 권한을 주고 거둡니다. 사용자는 서버에 개인 키를 두지 않고, 짧게 쓰고 사라지는 SSH 인증서로 들어갑니다.")),
    h("div", { class: "org-beta" }, t("베타 기능입니다. 호스트(이 PC)에서 조직·구성원·서버·권한을 관리하고, 구성원이 자기 PC 에서 로그인해 접속하는 부분까지 만들어져 있습니다. 테스트 중이니 중요한 서버에는 아직 쓰지 마세요.")),
  );
}

function paintCreate(page: HTMLElement, repaint: () => Promise<void>, back?: () => void) {
  intro(page);
  const name = h("input", { type: "text", maxlength: "80", placeholder: t("예: 우리 회사 인프라팀") });
  const user = h("input", { type: "text", maxlength: "31", spellcheck: false, placeholder: t("영문 소문자로 시작, 2~31자") });
  const go = h("button", { class: "btn primary", onclick: async () => {
    go.disabled = true;
    try {
      const made = await api.org<{ link_error?: string | null }>("create", { name: name.value, root_username: user.value.trim() });
      if (made?.link_error) toast(t("구성원 접속을 다시 켜지 못했습니다: {0}", made.link_error), "err");
      toast(t("조직을 만들었습니다. 설정의 '백업 파일 만들기'에서 '조직 포함'으로 백업해 두세요."));
      await repaint();
    } catch (e) {
      toast(errText(e), "err");
      go.disabled = false;
    }
  } }, t("조직 만들기"));
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, t("조직 만들기")),
    field(t("조직 이름"), name),
    field(t("나(root)의 사용자 이름"), user, t("조직의 최고 관리자입니다. 'root' 같은 시스템 이름은 쓸 수 없습니다.")),
    h("p", { class: "hint" }, t("조직은 이 금고가 지킵니다. 금고를 열면 조직도 열리고, 따로 비밀번호를 묻지 않습니다. 다른 PC 로 옮기려면 설정의 백업 파일에 조직을 포함하세요.")),
    h("div", { class: "actions" }, go, back ? h("button", { class: "btn ghost", onclick: back }, t("뒤로")) : null)));
}

function paintLocked(page: HTMLElement, repaint: () => Promise<void>) {
  intro(page);
  const pw = h("input", { type: "password", autocomplete: "current-password" });
  const open = async () => {
    try {
      const r = await api.org<{ link_error?: string | null }>("unlock", { password: pw.value });
      if (r?.link_error) toast(t("구성원 접속을 다시 켜지 못했습니다: {0}", r.link_error), "err");
      await repaint();
    } catch (e) { toast(errText(e), "err"); pw.select(); }
  };
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter") void open(); });
  page.append(h("div", { class: "card org-form" }, h("h2", {}, t("조직 파일 열기")),
    h("p", { class: "hint" }, t("이 조직은 예전 방식으로 만들어져 비밀번호가 필요합니다. 한 번만 입력하면 그 뒤로는 금고를 열 때 조직도 저절로 열립니다.")),
    field(t("조직 파일 비밀번호"), pw), h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: () => void open() }, t("열기")))));
  pw.focus();
}

// ---------------------------------------------------------------------------------------------------------

function paintMain(page: HTMLElement, ov: Overview, repaint: () => Promise<void>) {
  const v = view!;
  const titles: Record<Tab, string> = { members: t("구성원"), servers: t("서버"), grants: t("접속 권한"), dashboard: t("현황"), sessions: t("세션 기록"), audit: t("감사"), log: t("발급 기록"), settings: t("조직 설정") };
  page.append(h("div", { class: "org-head" },
    h("div", {}, h("h1", {}, `🏢 ${v.name} · ${titles[tab]}`), h("div", { class: "sub" }, t("구성원 {0}명 · 서버 {1}대 · 권한 {2}개", v.members.length, v.servers.length, v.grants.length)))));
  if (v.backup_warning) page.append(h("div", { class: "org-warn" }, v.backup_warning, " ", h("button", { class: "btn", onclick: () => window.dispatchEvent(new CustomEvent("ess-goto", { detail: "settings" })) }, t("백업하러 가기"))));
  const body = h("div", { class: "org-body" });
  page.append(body);
  if (tab === "members") paintMembers(body, v, repaint);
  else if (tab === "servers") paintServers(body, v, ov, repaint);
  else if (tab === "grants") paintGrants(body, v, repaint);
  else if (tab === "dashboard") paintDashboard(body, v, repaint);
  else if (tab === "sessions") void paintRecordings(body, v);
  else if (tab === "audit") paintAuditTab(body, v);
  else if (tab === "log") paintLog(body, v);
  else paintSettings(body, v, repaint);
}

/** Organization-wide choices: the first password of new members, the authenticator-app requirement, closing and dissolving. */
function paintSettings(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: v.settings.default_password_set ? t("설정됨 (바꾸려면 새로 입력)") : t("10자 이상") });
  const hint = h("span", { class: "hint" });
  pw.addEventListener("input", () => { hint.textContent = strengthHint(pw.value, 10); });
  const otp = h("input", { type: "checkbox" }) as HTMLInputElement;
  otp.checked = v.settings.otp_required;
  body.append(
    h("div", { class: "card org-form" },
      h("h2", {}, t("사용자 기본 비밀번호")),
      h("p", { class: "hint" }, t("새 구성원은 모두 이 비밀번호로 처음 로그인하고, 그때 본인만 아는 비밀번호로 바꿉니다. 정해 두어야 구성원을 추가할 수 있습니다. 구성원이 첫 로그인을 하기 전에는 이 비밀번호를 아는 사람이 그 계정으로 들어올 수 있으니, 추가한 뒤 바로 알려 주고 로그인하게 하세요.")),
      h("div", { class: "field" }, h("span", { class: "label" }, t("기본 비밀번호")),
        h("div", { class: "org-inline" }, pw, h("button", { class: "btn primary", onclick: busy(async () => {
          await api.org("settings_set", { default_password: pw.value }); toast(t("저장했습니다")); await repaint();
        }) }, t("저장"))), hint)),
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 OTP")),
      h("p", { class: "hint" }, t("켜면 그 순간부터 로그인할 때 인증 앱(Google Authenticator)의 6자리 코드가 필요합니다. 구성원은 다음 로그인 때 QR 코드로 인증 앱을 등록합니다. 꺼 두면 이름과 비밀번호만으로 로그인합니다.")),
      h("div", { class: "org-inline" }, h("label", { class: "check", style: "flex:1" }, otp, " ", t("조직 OTP 사용")),
        h("button", { class: "btn primary", onclick: busy(async () => {
          await api.org("settings_set", { otp_required: otp.checked }); toast(otp.checked ? t("OTP 를 켰습니다") : t("OTP 를 껐습니다")); await repaint();
        }) }, t("저장")))));
  const hours = h("input", { type: "number", min: "1", max: "24", step: "1", value: String(v.settings.cert_hours), style: "width:5em" }) as HTMLInputElement;
  const bind = h("input", { type: "checkbox" }) as HTMLInputElement;
  bind.checked = v.settings.cert_bind_ip;
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("접속 인증서")),
    h("p", { class: "hint" }, t("구성원이 서버에 들어갈 때 받는 인증서의 유효 시간입니다(1~24시간). 짧을수록 권한을 거둔 뒤 서버에 닿지 못했을 때의 위험이 줄고, 길수록 이 PC 가 꺼져 있어도 오래 쓸 수 있습니다. 바꾼 뒤 새로 받는 인증서부터 적용됩니다.")),
    h("div", { class: "field" }, h("span", { class: "label" }, t("유효 시간")), h("div", { class: "org-inline" }, hours, h("span", {}, t("시간")))),
    h("p", { class: "hint" }, t("서버에서도 구성원의 허용 IP 에서만 쓰이게 하려면 아래를 켜세요. 서버가 보는 주소와 호스트가 보는 주소가 다른 환경(공유기 뒤, VPN 등)에서는 켜면 로그인이 막힐 수 있으니 확인한 뒤에 켜세요.")),
    h("div", { class: "org-inline" }, h("label", { class: "check", style: "flex:1" }, bind, " ", t("인증서도 허용 IP 에서만 쓰게 하기")),
      h("button", { class: "btn primary", onclick: busy(async () => {
        await api.org("cert_policy_set", { hours: Number(hours.value), bind_ip: bind.checked }); toast(t("저장했습니다")); await repaint();
      }) }, t("저장")))));
  const ipOpt = h("input", { type: "checkbox" }) as HTMLInputElement;
  ipOpt.checked = v.settings.ip_optional;
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("로그인 IP 제한")),
    h("p", { class: "hint" }, t("기본은 구성원마다 로그인할 수 있는 IP 를 꼭 정하는 방식입니다. 이동이 잦거나 휴대폰에서 쓰는 사람, 여러 PC 에서 같은 계정을 쓰는 사람이 있다면 켜서 그 사람의 IP 칸을 비워 둘 수 있게 하세요. IP 제한이 없는 구성원은 아이디·비밀번호만으로 어디에서든 들어올 수 있으니, 보안이 중요하면 조직 설정에서 인증 앱 코드(2단계 인증)를 켜세요. 처음 보는 주소에서의 로그인은 감사 로그에 남습니다. 호스트의 접속 포트는 어디에서나 닿는 상태가 됩니다.")),
    h("div", { class: "org-inline" }, h("label", { class: "check", style: "flex:1" }, ipOpt, " ", t("구성원의 IP 제한을 선택 사항으로 하기")),
      h("button", { class: "btn primary", onclick: busy(async () => {
        await api.org("ip_optional_set", { on: ipOpt.checked }); toast(t("저장했습니다")); await repaint();
      }) }, t("저장")))));
  const lockMin = h("input", { type: "number", min: "0", max: "240", step: "1", value: String(v.settings.member_lock_minutes), style: "width:5em" }) as HTMLInputElement;
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("구성원 자동 잠금")),
    h("p", { class: "hint" }, t("구성원이 이 시간(분) 동안 아무것도 하지 않으면 조직에서 로그아웃되고 열려 있던 터미널이 닫힙니다. 0 이면 강제하지 않고 각자의 설정을 따릅니다. 구성원은 이보다 짧게는 바꿀 수 있지만 길게는 못 바꿉니다. 이미 로그인한 구성원은 다음 로그인부터 적용됩니다.")),
    h("div", { class: "field" }, h("span", { class: "label" }, t("아무 조작이 없으면")), h("div", { class: "org-inline" }, lockMin, h("span", {}, t("분 뒤 잠금 (0~240, 0 은 강제 안 함)")),
      h("button", { class: "btn primary", onclick: busy(async () => {
        await api.org("member_lock_set", { minutes: Number(lockMin.value) }); toast(t("저장했습니다")); await repaint();
      }) }, t("저장"))))));
  const recOn = h("input", { type: "checkbox" }) as HTMLInputElement;
  recOn.checked = v.settings.record_sessions;
  const recReq = h("input", { type: "checkbox" }) as HTMLInputElement;
  recReq.checked = v.settings.record_required;
  const recDays = h("input", { type: "number", min: "1", max: "3650", step: "1", value: String(v.settings.record_days), style: "width:5em" }) as HTMLInputElement;
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("구성원 터미널 기록")),
    h("p", { class: "hint" }, t("켜면 구성원이 조직 서버에서 연 터미널에 나온 내용(입력한 명령은 서버가 되돌려 보여 주는 것까지)이 이 PC 에 암호화되어 저장되고, '세션 기록'에서 볼 수 있습니다. 비밀번호처럼 화면에 나오지 않는 입력은 남지 않고, vim·top 같은 전체 화면 프로그램의 화면은 처음 256 KiB 까지만 남습니다. 구성원에게는 로그인할 때와 터미널을 열 때마다 기록된다고 알립니다. 터미널을 새로 열 때부터 적용됩니다.")),
    h("div", { class: "org-inline" }, h("label", { class: "check", style: "flex:1" }, recOn, " ", t("구성원 터미널 기록하기"))),
    h("div", { class: "field" }, h("span", { class: "label" }, t("보관 기간")), h("div", { class: "org-inline" }, recDays, h("span", {}, t("일 (지나면 자동으로 지웁니다)")))),
    h("div", { class: "org-inline" }, h("label", { class: "check", style: "flex:1" }, recReq, " ", t("기록할 수 없으면 터미널을 열지 못하게 하기")),
      h("button", { class: "btn primary", onclick: busy(async () => {
        await api.org("record_set", { on: recOn.checked, days: Number(recDays.value), required: recReq.checked }); toast(t("저장했습니다")); await repaint();
      }) }, t("저장"))),
    h("p", { class: "hint" }, t("기록은 이 PC(호스트)가 켜져 있고 구성원 PC 와 연결되어 있어야 남습니다. 마지막 항목을 켜면 호스트에 닿지 못할 때 구성원이 서버에 접속하지 못하고, 접속 중에 1분 넘게 기록을 보내지 못하면 그 터미널이 닫힙니다. 이 항목은 구성원이 ESS 의 터미널로 접속할 때만 적용되고, 앱 밖에서 직접 ssh 로 접속하는 것까지 막지는 못합니다. 그런 접속은 서버의 감사 로그(auditd)로 확인하세요. 저장 공간(구성원당 100 MB, 전체 500 MB)이 차면 새 기록을 만들지 않으니 오래된 기록을 지우세요.")),
    h("p", { class: "hint" }, t("이 PC 에서 직접(관리자 제품으로) 연 터미널은 이 기록에 들어가지 않습니다. 서버의 sshd 접속 기록과는 별개입니다."))));
  paintSyslog(body, v, repaint);
  paintRetired(body, v, repaint);
  // the organization file itself: CA, backup, its password
  paintFile(body, v);
  body.append(
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 해체")),
      h("p", { class: "hint" }, t("모든 서버에서 구성원 접속 권한과 조직 인증서 신뢰 설정을 풀고, 조직 파일을 지웁니다. 되돌릴 수 없습니다. 지우기 전에 받아 둔 백업 파일은 그대로 남습니다.")),
      h("div", { class: "actions" }, h("button", { class: "btn danger", onclick: busy(() => dissolveFlow(v, repaint)) }, t("조직 해체…")))));
}

/** Send the audit log lines to a syslog collector as well. */
function paintSyslog(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  const sys = v.settings.syslog;
  const host = h("input", { type: "text", placeholder: t("예: log.example.com 또는 10.0.0.5"), value: sys?.host ?? "", style: "min-width:220px" }) as HTMLInputElement;
  const port = h("input", { type: "number", min: "1", max: "65535", value: String(sys?.port ?? 514), style: "width:6em" }) as HTMLInputElement;
  const proto = h("select", {}, h("option", { value: "udp" }, "UDP"), h("option", { value: "tcp", selected: !!sys?.tcp }, "TCP")) as HTMLSelectElement;
  const status = h("p", { class: "hint" }, "");
  const showStatus = async () => {
    try {
      const r = await api.org<{ last: { at: number; error: string } | null }>("syslog_status");
      status.textContent = !sys ? "" : !r.last ? t("아직 보낸 적이 없습니다.") : r.last.error ? t("마지막 전달 실패 ({0}): {1}", fmtDateTime(r.last.at), r.last.error) : t("마지막 전달 성공 ({0})", fmtDateTime(r.last.at));
    } catch { /* the line is only a hint */ }
  };
  const run = (f: () => Promise<void>) => async (ev: Event) => {
    const b = ev.currentTarget as HTMLButtonElement; b.disabled = true;
    try { await f(); } catch (e) { toast(errText(e), "err"); } finally { b.disabled = false; }
  };
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("감사 기록 전달 (syslog)")),
    h("p", { class: "hint" }, t("감사 기록에 한 줄이 생길 때마다 syslog 수집 서버로도 보냅니다(RFC 5424, 시설 13). 수집 서버에 따로 쌓이면 이 PC 의 파일이 지워져도 사본이 남습니다. 주소를 비워 저장하면 전달을 끕니다. 보내지 못해도 감사 기록 자체는 정상으로 남고, 전달 결과는 아래에 표시됩니다. UDP 는 도착을 확인하지 않고, TCP 는 한 줄에 한 메시지로 보냅니다. 암호화는 하지 않으니 같은 사내망의 수집 서버에만 보내세요.")),
    h("div", { class: "field" }, h("span", { class: "label" }, t("수신 서버")), h("div", { class: "org-inline" }, host, h("span", {}, ":"), port, proto)),
    h("div", { class: "actions" },
      h("button", { class: "btn primary", onclick: run(async () => { await api.org("syslog_set", { host: host.value, port: Number(port.value), tcp: proto.value === "tcp" }); toast(t("저장했습니다")); await repaint(); }) }, t("저장")),
      sys ? h("button", { class: "btn", onclick: run(async () => { await api.org("syslog_test"); toast(t("시험 메시지를 보냈습니다")); await showStatus(); }) }, t("시험 전송")) : null),
    status));
  void showStatus();
}

async function dissolveFlow(v: OrgView, repaint: () => Promise<void>) {
  const typed = h("input", { type: "text", autocomplete: "off", spellcheck: false });
  const pick = await modal(t("조직 해체"), h("div", {}, h("p", { class: "err" }, t("'{0}' 조직을 해체합니다. 서버 {1}대에서 접속 권한과 조직 설정을 풀고, 조직 파일을 지웁니다. 되돌릴 수 없습니다.", v.name, v.servers.length)), field(t("확인을 위해 조직 이름을 그대로 입력하세요"), typed)), [{ label: t("취소"), kind: "ghost" }, { label: t("해체"), kind: "danger" }]);
  if (pick !== 1) return;
  if (typed.value.trim() !== v.name) return toast(t("조직 이름이 다릅니다"), "err");
  try {
    let stopped: string | null = null;
    for (const s of v.servers) {
      if (!(await dropServer(s))) { stopped = s.name; break; }
    }
    if (stopped !== null) toast(t("서버 '{0}' 을 빼지 못해 해체를 멈췄습니다. 그 서버를 정리한 뒤 다시 하세요.", stopped), "err");
    else {
      await api.org("dissolve");
      toast(t("조직을 해체했습니다"));
      window.dispatchEvent(new Event("ess-org-feature")); // the menu follows: no organization here any more
    }
  } catch (e) { toast(errText(e), "err"); }
  await repaint(); // servers already taken out must not be listed any more
}

/** The server does not have exactly what the organization says (who may log in, and who of them may use sudo). */
function serverDiffers(s: OrgServerView): boolean {
  const same = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
  return !same(s.wanted, s.installed) || !same(s.wanted_sudo ?? [], s.installed_sudo ?? []);
}

type LinkStatus = { port: number; listening: string | null; error: string | null; fingerprint: string; ips: string[] };

/** What needs a look: servers not set up, servers that differ from the organization, names waiting to be checked. */
export function orgTodoItems(v: OrgView, repaint: () => Promise<void>): Node[] {
  const todo: Node[] = [];
  for (const s of v.servers) {
    if (s.enrolled_at === null) { todo.push(h("div", { class: "org-todo" }, h("span", {}, t("'{0}' 서버는 아직 조직에 설정되지 않았습니다", s.name)), h("button", { class: "btn small", onclick: () => goTab("servers") }, t("서버 탭")))); continue; }
    if (serverDiffers(s)) {
      todo.push(h("div", { class: "org-todo" }, h("span", {}, t("'{0}' 서버의 접속 권한이 조직과 다릅니다", s.name)), h("button", { class: "btn small primary", onclick: busy(() => syncServer(s, repaint)) }, t("서버에 반영"))));
    }
  }
  if (v.retired.length) todo.push(h("div", { class: "org-todo" }, h("span", {}, t("삭제한 구성원 이름 {0}개가 서버 확인을 기다립니다", v.retired.length)), h("button", { class: "btn small", onclick: () => goTab("settings") }, t("조직 설정"))));
  return todo;
}

/** The switch for members' PCs to sign in (listening on or off, the address and port to give them). */
export function orgDoorCard(cls = "card org-form"): HTMLElement {
  const box = h("div", { class: cls }, h("div", { class: "hint" }, t("불러오는 중…")));
  const draw = async () => {
    let l: LinkStatus;
    try { l = await api.org<LinkStatus>("link_status"); } catch (e) { clear(box); box.append(h("p", { class: "err" }, errText(e))); return; }
    clear(box);
    const port = h("input", { type: "number", min: "1024", max: "65535", value: String(l.port), style: "width:6.5em" }) as HTMLInputElement;
    const apply = busy(async () => { await api.org("link_start", { port: Number(port.value) }); await draw(); });
    box.append(
      h("h2", {}, t("구성원 접속"), " ", h("span", { class: `pill ${l.listening ? "ok" : "warn"}` }, l.listening ? t("켜짐") : t("꺼짐"))),
      h("p", { class: "hint" }, t("조직 파일이 열려 있는 동안 구성원이 자기 PC 에서 이 PC 로 로그인해 접속 인증서를 받습니다. 이 프로그램을 끄면 접속도 끝나고, 금고를 잠가도 접속은 계속됩니다. 처음 열 때 Windows 방화벽이 허용 여부를 물으면 허용해야 구성원이 들어올 수 있습니다.")),
      ...(l.error ? [h("p", { class: "err" }, l.error)] : []),
      ...(l.ips.length ? l.ips.map((ip) => h("div", { class: "org-kv" }, h("span", { class: "k" }, t("호스트 주소")), h("code", { class: "v" }, `${ip}:${l.port}`), h("button", { class: "btn small", onclick: () => void copyText(`${ip}:${l.port}`) }, t("복사")))) : [h("div", { class: "hint" }, t("이 PC 의 주소를 알아내지 못했습니다. 직접 알려 주세요."))]),
      h("div", { class: "actions" }, h("span", { class: "hint", style: "align-self:center" }, t("포트")), port,
        h("button", { class: "btn primary", onclick: apply }, l.listening ? t("포트 바꾸기") : t("다시 열기"))));
  };
  void draw();

  return box;
}

/** The last certificates the host issued. */
export function orgIssuedCard(v: OrgView, cls = "card org-form"): HTMLElement | null {
  if (!v.issued.length) return null;
  return h("div", { class: cls }, h("h2", {}, t("최근 발급")),
    ...v.issued.slice(0, 5).map((c) => h("div", { class: "org-todo" }, h("span", {}, h("b", {}, c.username), " ", h("span", { class: "hint" }, c.servers.join(", "))), h("span", { class: "hint" }, fmtDateTime(c.issued_at)))));
}

/** The organization as the dashboard needs it (null when it cannot be read: no organization, or the file is locked). */
export async function loadOrgForDashboard(): Promise<OrgView | null> {
  try { return await api.org<OrgView>("view"); } catch { return null; }
}
export const orgGoTab = goTab;

/** 현황 (kept for the organization page itself; on the administrator's product the dashboard shows all of this). */
function paintDashboard(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  const tile = (n: number, label: string, sub = "", go?: Tab) => h("button", { class: "org-tile", type: "button", disabled: !go, onclick: () => { if (go) goTab(go); } },
    h("b", {}, String(n)), h("span", {}, label), sub ? h("small", {}, sub) : null);
  const off = v.members.filter((m) => m.disabled).length;
  const setUp = v.servers.filter((s) => s.enrolled_at !== null).length;
  const activeGrants = v.grants.filter((g) => g.active);
  body.append(h("div", { class: "org-tiles" },
    tile(v.members.length, t("구성원"), off ? t("비활성 {0}", off) : "", "members"),
    tile(v.servers.length, t("서버"), v.servers.length ? t("설정됨 {0}", setUp) : "", "servers"),
    tile(activeGrants.length, t("접속 권한"), activeGrants.some((g) => g.sudo) ? t("sudo {0}", activeGrants.filter((g) => g.sudo).length) : "", "grants"),
    tile(v.issued.length, t("최근 발급"), "", "log")));

  body.append(h("div", { class: "card org-form" }, h("h2", {}, t("확인할 일")),
    ...((todo => todo.length ? todo : [h("p", { class: "hint", style: "margin:0" }, t("지금 처리할 일이 없습니다."))])(orgTodoItems(v, repaint)))));
  body.append(orgDoorCard());
  const iss = orgIssuedCard(v);
  if (iss) body.append(iss);
}

async function showNewMember(m: OrgNewMember, title: string) {
  const row = (label: string, value: string) => h("div", { class: "org-kv" }, h("span", { class: "k" }, label), h("code", { class: "v" }, value), h("button", { class: "btn small", onclick: () => void copyText(value) }, t("복사")));
  const body = h("div", {},
    h("p", {}, t("{0} 님에게 아래 정보를 안전하게 전달하세요. 이 창을 닫으면 다시 볼 수 없습니다.", m.username)),
    row(t("처음 비밀번호"), m.initial_password),
    h("p", { class: "hint" }, t("조직의 기본 비밀번호입니다. 본인이 첫 로그인에서 비밀번호를 바꿉니다. 조직 OTP 를 쓰는 경우 그다음에 인증 앱을 직접 등록하며, 관리자는 인증 비밀키와 복구 코드를 볼 수 없습니다.")));
  await modal(title, body, [{ label: t("전달했습니다"), kind: "primary" }], { wide: true });
}

/** After a member was disabled/enabled/removed: bring every server they touch in line right now, and say clearly
 *  which ones could not be reached — until those are fixed the person may still be able to get in there. */
async function bringInLine(affected: AffectedServer[], repaint: () => Promise<void>, who: string, what: "disable" | "enable" | "remove") {
  const todo = (affected ?? []).filter((a) => view?.servers.find((s) => s.id === a.id)?.enrolled_at != null);
  const failed: string[] = [];
  for (const a of todo) {
    try {
      const r = await withSudo(a.name, (sd) => api.org<OrgSync>("sync", { server_id: a.id, ...sd }));
      if (!r || r.results.some((x) => !x.ok)) failed.push(a.name);
    } catch (e) {
      failed.push(`${a.name} (${errText(e)})`);
    }
  }
  await repaint();
  if (!failed.length) {
    toast(todo.length ? t("{0} 님의 접속 권한을 서버 {1}곳에 반영했습니다", who, todo.length) : t("반영할 서버가 없습니다"));
    return;
  }
  if (what === "enable") return void toast(t("일부 서버에 아직 반영하지 못했습니다: {0}", failed.join(", ")), "err");
  await modal(t("아직 서버에 반영되지 않았습니다"), h("div", {}, h("p", { class: "err" }, t("아래 서버에는 {0} 님의 접속 권한이 아직 남아 있을 수 있습니다. 서버에 연결되는 대로 '서버' 탭의 '접속 권한 동기화'를 다시 실행하세요.", who)), h("ul", { class: "org-list" }, ...failed.map((f) => h("li", {}, f)))), [{ label: t("확인"), kind: "primary" }]);
}

/** Whether members may have no allowed address (set when the member list is painted). */
let ipOptional = false;

/** What can be done to one member (the buttons of the edit window and the right-click menu share this). */
function memberTools(m: OrgMember, repaint: () => Promise<void>, all: OrgMember[]) {
  const act = (label: string, fn: () => Promise<void>, kind = "") => ({ label, fn, kind });
  const actions: ReturnType<typeof act>[] = [];
  if (m.role !== "root") {
    actions.push(act(m.disabled ? t("활성화") : t("비활성화"), async () => {
      const r = await api.org<{ affected: AffectedServer[] }>("set_disabled", { id: m.id, disabled: !m.disabled });
      await bringInLine(r.affected, repaint, m.username, m.disabled ? "enable" : "disable");
    }));
    actions.push(act(t("허용 IP"), async () => {
      const ip = h("input", { type: "text", spellcheck: false, value: m.allowed_ip ?? "", placeholder: t("예: 203.0.113.7 또는 10.0.0.0/24") });
      const pick = await modal(t("허용 IP 바꾸기"), h("div", {}, field(t("{0} 님이 로그인할 수 있는 주소", m.username), ip, t("IP 주소 하나나 대역 하나만 적습니다. 바꾸면 지금 열려 있는 로그인은 끝납니다. 이미 받은 인증서는 만료될 때까지 서버에서 쓸 수 있습니다."))), [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary" }]);
      if (pick !== 1) return;
      await api.org("set_member_net", { id: m.id, allowed_ip: ip.value.trim() });
      try { localStorage.setItem("ess.org.lastNet", ip.value.trim()); } catch { /* ignore */ }
      toast(t("허용 IP 를 저장했습니다"));
      await repaint();
    }));
    actions.push(act(t("초기화"), async () => {
      const pick = await modal(t("초기화"), h("p", {}, t("{0} 님의 비밀번호·2단계 인증·복구 코드를 새로 만듭니다. 이전 값은 쓸 수 없게 됩니다.", m.username)), [{ label: t("취소"), kind: "ghost" }, { label: t("초기화"), kind: "primary" }]);
      if (pick !== 1) return;
      const nm = await api.org<OrgNewMember>("reset_member", { id: m.id });
      await showNewMember(nm, t("새 정보"));
      await repaint();
    }));
    if (m.role === "user") {
      const parents = all.filter((x) => x.role !== "user" && x.id !== m.parent);
      if (parents.length) actions.push(act(t("옮기기"), async () => {
        const sel = h("select", {}, ...parents.map((p) => h("option", { value: p.id }, `${shownName(p)} (${roleText(p.role)})`))) as HTMLSelectElement;
        const pick = await modal(t("사용자 옮기기"), field(t("새 상위"), sel), [{ label: t("취소"), kind: "ghost" }, { label: t("옮기기"), kind: "primary" }]);
        if (pick !== 1) return;
        const r = await api.org<{ affected: AffectedServer[] }>("move_user", { id: m.id, new_parent: sel.value });
        await bringInLine(r.affected, repaint, m.username, "disable");
      }));
    }
    actions.push(act(t("삭제"), async () => {
      const pick = await modal(t("구성원 삭제"), h("p", {}, t("{0} 님을 조직에서 지웁니다. 맡은 서버에서 이 사람의 계정을 잠그고 실행 중인 접속을 끊습니다(서버마다 sudo 비밀번호를 물을 수 있습니다). 이전에 받아 둔 백업 파일은 그 시점의 구성원 정보를 그대로 담고 있으니, 필요 없다면 지우세요.", m.username)), [{ label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" }]);
      if (pick !== 1) return;
      const r = await api.org<{ affected: AffectedServer[] }>("remove_member", { id: m.id });
      await bringInLine(r.affected, repaint, m.username, "remove");
    }, "danger"));
  }
  // One small button. The window has three parts: what is set day to day (one form, one save button), the things you do
  // to the account (rarely), and the delete at the very bottom.
  const edit = async () => {
    let chosen: (() => Promise<void>) | null = null;
    const closeWith = (e: Event, fn: (() => Promise<void>) | null) => {
      chosen = fn;
      (e.currentTarget as HTMLElement).closest(".overlay")?.querySelector<HTMLButtonElement>(".modal-actions .btn")?.click();
    };
    const parts: HTMLElement[] = [];
    if (m.role !== "root") {
      const nameIn = h("input", { type: "text", maxlength: "40", "data-f": "display", value: m.display_name === m.username ? "" : m.display_name, placeholder: m.username }) as HTMLInputElement;
      const tagsIn = h("input", { type: "text", "data-f": "tags", value: m.tags.join(", "), placeholder: t("예: 영업, 서울"), list: "org-tag-list" }) as HTMLInputElement;
      const ipIn = h("input", { type: "text", "data-f": "ip", spellcheck: false, value: m.allowed_ip ?? "", placeholder: t("예: 203.0.113.7 또는 10.0.0.0/24") }) as HTMLInputElement;
      const save = (e: Event) => {
        const fns: (() => Promise<void>)[] = [];
        const nameNow = nameIn.value.trim(), tagsNow = splitTags(tagsIn.value), ipNow = ipIn.value.trim();
        if (nameNow !== (m.display_name === m.username ? "" : m.display_name) || tagsNow.join("\n") !== m.tags.join("\n")) fns.push(async () => { await api.org("set_member_profile", { id: m.id, display_name: nameNow, tags: tagsNow }); });
        if (ipNow !== (m.allowed_ip ?? "")) fns.push(async () => {
          await api.org("set_member_net", { id: m.id, allowed_ip: ipNow });
          try { localStorage.setItem("ess.org.lastNet", ipNow); } catch { /* ignore */ }
        });
        if (!fns.length) return void toast(t("바뀐 내용이 없습니다"));
        closeWith(e, async () => { for (const f of fns) await f(); toast(t("저장했습니다")); await repaint(); });
      };
      parts.push(h("section", { class: "org-edit-sec", "data-sec": "daily" },
        h("div", { class: "org-edit-head" }, h("b", {}, t("기본 정보")),
          h("button", { type: "button", class: "btn small primary", "data-save": "1", onclick: save }, t("저장"))),
        h("div", { class: "org-kv" }, h("span", { class: "k" }, t("계정명")), h("code", { class: "v" }, m.username), h("span", { class: "hint" }, t("서버에서 쓰는 이름이라 바꿀 수 없습니다"))),
        h("div", { class: "org-edit-grid" },
          field(t("표시 이름"), nameIn, t("화면에 보이는 이름. 비우면 계정명")),
          field(t("태그"), tagsIn, t("부서 같은 꼬리표. 쉼표로 나눔"))),
        field(t("로그인할 수 있는 IP"), ipIn, m.allowed_ip ? t("IP 주소 하나나 대역 하나만 적습니다. 바꾸면 지금 열려 있는 로그인은 끝납니다.") : ipOptional ? t("비워 두면 어디에서든 로그인할 수 있습니다(등록된 PC 에서만).") : t("아직 정하지 않았습니다. 정해야 로그인할 수 있습니다."))));
    }
    const about: Record<string, [string, string]> = {
      [t("비활성화")]: [t("로그인 막기"), t("이 사람의 로그인을 막고 서버 접속 권한도 멈춥니다. 언제든 다시 활성화할 수 있습니다.")],
      [t("활성화")]: [t("다시 켜기"), t("로그인과 서버 접속 권한을 다시 열어 줍니다.")],
      [t("초기화")]: [t("비밀번호·2단계 인증 초기화"), t("처음 비밀번호와 2단계 인증을 새로 만듭니다. 이전 값은 쓸 수 없게 됩니다.")],
      [t("옮기기")]: [t("다른 관리자 아래로 옮기기"), t("구성원 화면에서 사용자 상자를 끌어 놓아도 됩니다.")],
      [t("삭제")]: [t("조직에서 삭제"), t("맡은 서버의 계정을 잠그고 접속을 끊습니다.")],
    };
    const rowFor = (a: ReturnType<typeof act>) => {
      const [title, hint] = about[a.label] ?? [a.label, ""];
      return h("div", { class: `org-edit-row ${a.kind}` },
        h("div", { class: "org-edit-text" }, h("b", {}, title), h("span", { class: "hint" }, hint)),
        h("button", { type: "button", class: `btn small ${a.kind}`, "data-edit": a.label, onclick: (e: Event) => closeWith(e, a.fn) }, a.label));
    };
    const doing = actions.filter((a) => a.label !== t("허용 IP") && a.kind !== "danger");
    const del = actions.find((a) => a.kind === "danger");
    if (doing.length) parts.push(h("section", { class: "org-edit-sec", "data-sec": "account" }, h("div", { class: "org-edit-head" }, h("b", {}, t("계정 관리"))), ...doing.map(rowFor)));
    if (del) parts.push(h("section", { class: "org-edit-sec danger", "data-sec": "danger" }, rowFor(del)));
    await modal(t("{0} 수정", shownName(m)), h("div", { class: "org-edit" }, tagList("org-tag-list", all), ...parts), [{ label: t("닫기"), kind: "ghost" }], { wide: true });
    const run = chosen as (() => Promise<void>) | null;
    if (run) { try { await run(); } catch (e) { toast(errText(e), "err"); } }
  };
  return { actions, edit };
}

/** Right-click on a box of the diagram: the everyday things done to that person without opening anything first. */
function memberMenu(m: OrgMember, repaint: () => Promise<void>, all: OrgMember[], x: number, y: number) {
  if (m.role === "root") return;
  const { actions, edit } = memberTools(m, repaint, all);
  const run = (fn: () => Promise<void>) => () => { void (async () => { try { await fn(); } catch (e) { toast(errText(e), "err"); } })(); };
  const names: Record<string, string> = { [t("초기화")]: t("비밀번호·2단계 인증 초기화"), [t("옮기기")]: t("다른 관리자 아래로 옮기기…"), [t("허용 IP")]: t("허용 IP 바꾸기…") };
  const entries: MenuEntry[] = [{ heading: shownName(m) }, { label: t("수정…"), onClick: run(edit) }, "sep"];
  for (const a of actions.filter((x) => x.kind !== "danger")) entries.push({ label: names[a.label] ?? a.label, onClick: run(a.fn) });
  const del = actions.find((x) => x.kind === "danger");
  if (del) entries.push("sep", { label: t("삭제…"), danger: true, onClick: run(del.fn) });
  contextMenu(x, y, entries);
}

function memberRow(m: OrgMember, repaint: () => Promise<void>, all: OrgMember[]): HTMLElement {
  const pills: HTMLElement[] = [h("span", { class: `pill role-${m.role}` }, roleText(m.role))];
  if (m.disabled) pills.push(h("span", { class: "pill bad" }, t("비활성")));
  if (m.role !== "root" && !m.totp_enrolled) pills.push(h("span", { class: "pill warn", title: t("본인이 인증 앱에 등록하는 단계가 아직 없는 상태입니다") }, t("2단계 미등록")));
  if (m.must_change_password) pills.push(h("span", { class: "pill warn" }, t("처음 비밀번호")));
  if (m.role !== "root") pills.push(m.allowed_ip
    ? h("span", { class: "pill", title: t("이 주소에서만 로그인할 수 있습니다") }, t("허용 IP {0}", m.allowed_ip))
    : ipOptional
      ? h("span", { class: "pill", title: t("어느 주소에서든 로그인할 수 있습니다. 아이디·비밀번호(조직이 켜면 인증 앱 코드)만 맞으면 됩니다") }, t("IP 제한 없음"))
      : h("span", { class: "pill bad", title: t("허용 IP 를 정해야 로그인할 수 있습니다") }, t("허용 IP 없음 — 로그인 불가")));
  const { actions, edit } = memberTools(m, repaint, all);
  return h("div", { class: `org-member ${m.disabled ? "off" : ""}`, "data-user": m.username },
    h("div", { class: "org-person" }, h("span", { class: "org-name" }, shownName(m)), m.display_name !== m.username ? h("span", { class: "hint mono" }, `@${m.username}`) : null, ...m.tags.map((x) => h("span", { class: "pill tag", title: t("태그") }, x)), ...pills, m.last_login ? h("span", { class: "hint" }, t("마지막 로그인 {0}", fmtDateTime(m.last_login))) : null),
    actions.length ? h("button", { type: "button", class: "btn small", "data-edit-open": "1", onclick: busy(edit) }, t("수정")) : null);
}

let pickedMember: string | null = null;
/** Only the people with this tag stand out in the diagram (the others are dimmed). */
let tagFilter: string | null = null;
let lastOpened: string | null = null;
const foldedAdmins = new Set<string>();
// The look of the tree (zoom and position) is kept while the page repaints after an action.
let zoom = 1, panX = 0, panY = 0, fitted = false;

/** What one person can reach. A user under an admin takes over the admin's servers by default: every server is ticked,
 *  and unticking one + 저장 closes that single server for this person (the admin keeps it). */
function accessPanel(m: OrgMember, v: OrgView, repaint: () => Promise<void>): HTMLElement {
  const box = h("div", { class: "org-access" });
  if (m.role === "root") {
    box.append(h("p", { class: "hint" }, t("root 는 모든 서버({0}대)에 들어갈 수 있습니다.", v.servers.length)));
    return box;
  }
  const uniq = (list: OrgView["grants"]) => {
    const seen = new Set<string>();
    return list.filter((g) => !seen.has(g.server_id) && (seen.add(g.server_id), true));
  };
  const admin = m.role === "user" && m.parent ? v.members.find((x) => x.id === m.parent && x.role === "subadmin") : undefined;
  const own = uniq(v.grants.filter((g) => g.user_id === m.id && !g.inherited));
  box.append(h("h3", {}, t("접근할 수 있는 서버")));

  if (admin) {
    if (admin.disabled) box.append(h("p", { class: "hint warn", "data-admin-off": "1" }, t("{0} 관리자가 비활성이라 서버 상속이 멈춰 있습니다. 관리자를 다시 활성화하면 이어집니다. 이 사람에게 직접 준 권한은 그대로입니다.", admin.username)));
    const theirs = uniq(v.grants.filter((g) => g.user_id === admin.id && !g.inherited));
    if (!theirs.length) {
      box.append(h("p", { class: "hint" }, t("{0} 관리자에게 아직 맡긴 서버가 없습니다. 서버를 맡기면 이 사람도 기본으로 받습니다.", admin.username)));
    } else {
      const shown = (id: string) => m.inherit && !m.inherit_off.includes(id);
      const want = new Map(theirs.map((g) => [g.server_id, shown(g.server_id)]));
      const save = h("button", { class: "btn primary small", "data-access-save": "1", disabled: true }, t("저장")) as HTMLButtonElement;
      const undo = h("button", { class: "btn ghost small", disabled: true }, t("되돌리기")) as HTMLButtonElement;
      const marks = new Map<string, HTMLInputElement>();
      const refresh = () => {
        const changed = theirs.some((g) => want.get(g.server_id) !== shown(g.server_id));
        save.disabled = !changed;
        undo.disabled = !changed;
      };
      const list = h("div", { class: "org-srv-list" });
      for (const g of theirs) {
        const one = h("input", { type: "checkbox", "data-inherit-server": g.server_name }) as HTMLInputElement;
        one.checked = want.get(g.server_id)!;
        one.addEventListener("change", () => { want.set(g.server_id, one.checked); refresh(); });
        marks.set(g.server_id, one);
        list.append(h("label", { class: "org-srv" }, one, h("span", {}, g.server_name), g.expires_at ? h("span", { class: "hint" }, t("기한 {0}", fmtDate(g.expires_at))) : null));
      }
      undo.onclick = () => { for (const g of theirs) { want.set(g.server_id, shown(g.server_id)); marks.get(g.server_id)!.checked = shown(g.server_id); } refresh(); };
      save.onclick = busy(async () => {
        const touched = new Map<string, AffectedServer>();
        const take = (r: { affected: AffectedServer[] } | undefined) => { for (const a of r?.affected ?? []) touched.set(a.id, a); };
        // a person whose "take everything" switch was off (older versions) starts from everything on
        if (!m.inherit) take(await api.org<{ affected: AffectedServer[] }>("set_inherit", { id: m.id, server_id: null, on: true }));
        let closed = false;
        for (const g of theirs) {
          const now = want.get(g.server_id)!;
          const before = m.inherit ? !m.inherit_off.includes(g.server_id) : true;
          if (now === before) continue;
          if (!now) closed = true;
          take(await api.org<{ affected: AffectedServer[] }>("set_inherit", { id: m.id, server_id: g.server_id, on: now }));
        }
        await bringInLine([...touched.values()], repaint, m.username, closed ? "disable" : "enable");
      });
      box.append(list, h("div", { class: "org-access-bar" }, save, undo,
        h("span", { class: "hint" }, t("체크를 빼고 저장하면 그 서버에는 이 사람만 접속할 수 없게 됩니다. 관리자의 서버는 그대로입니다."))));
    }
  } else if (m.role === "subadmin") {
    const mine = uniq(v.grants.filter((g) => g.user_id === m.id && !g.inherited));
    if (!mine.length) box.append(h("p", { class: "hint" }, t("아직 맡은 서버가 없습니다. '접속 권한' 탭에서 서버를 맡기면 아래 사용자도 기본으로 받습니다.")));
    else box.append(h("div", { class: "org-srv-list" }, ...mine.map((g) => h("div", { class: "org-srv ro" }, h("span", {}, g.server_name), g.sudo ? h("span", { class: "pill warn" }, "sudo") : null, g.expires_at ? h("span", { class: "hint" }, t("기한 {0}", fmtDate(g.expires_at))) : null))),
      h("p", { class: "hint" }, t("여기 있는 서버는 이 관리자 아래 사용자 모두가 기본으로 받습니다. 맡기거나 빼는 것은 '접속 권한' 탭에서 합니다.")));
  }
  if (admin && own.length) {
    box.append(h("h4", {}, t("직접 준 권한")),
      h("div", { class: "org-srv-list" }, ...own.map((g) => h("div", { class: "org-srv ro" }, h("span", {}, g.server_name), g.sudo ? h("span", { class: "pill warn" }, "sudo") : null, g.expires_at ? h("span", { class: "hint" }, t("기한 {0}", fmtDate(g.expires_at))) : null))),
      h("p", { class: "hint" }, t("직접 준 권한은 '접속 권한' 탭에서 바꿉니다. sudo 는 상속되지 않고 거기서 따로 줍니다.")));
  }
  return box;
}

/** One box of the diagram: only who it is (role, name, tags). Everything else is in the detail under the diagram. */
function personBox(m: OrgMember, v: OrgView, pick: (id: string) => void, menu?: (m: OrgMember, x: number, y: number) => void): HTMLElement {
  const small: HTMLElement[] = [];
  if (m.disabled) small.push(h("span", { class: "pill bad" }, t("비활성")));
  const boss = m.role === "user" ? v.members.find((x) => x.id === m.parent && x.role === "subadmin") : undefined;
  if (boss?.disabled && m.inherit) small.push(h("span", { class: "pill bad", title: t("관리자가 비활성이라 상속이 멈춰 있습니다") }, t("상속 멈춤")));
  else if (boss && !m.inherit) small.push(h("span", { class: "pill warn", title: t("관리자의 서버를 받지 않습니다") }, t("상속 꺼짐")));
  return h("button", { type: "button", class: `org-box role-${m.role} ${m.disabled ? "off" : ""} ${pickedMember === m.id ? "picked" : ""} ${tagFilter && !m.tags.includes(tagFilter) ? "dim" : ""}`, "data-user": m.username, "data-id": m.id, "data-role": m.role, "data-tags": m.tags.join("\n"), title: m.display_name !== m.username ? `${m.display_name} · ${m.username}` : "", onclick: () => pick(m.id), oncontextmenu: (e: MouseEvent) => { if (!menu) return; e.preventDefault(); menu(m, e.clientX, e.clientY); } },
    h("span", { class: "org-box-role" }, roleText(m.role)),
    h("span", { class: "org-box-name" }, shownName(m)),
    m.display_name !== m.username ? h("span", { class: "org-box-acct mono" }, `@${m.username}`) : null,
    m.tags.length ? h("span", { class: "org-box-tags" }, ...m.tags.map((x) => h("span", { class: "org-tag" }, x))) : null,
    ...small);
}

/** Zoom with the wheel, move the picture by dragging the background, and move a user to another admin by dragging the
 *  user's box onto the admin's box (done with pointer events: the browser's own drag and drop is unreliable in the app). */
function liveTree(vp: HTMLElement, canvas: HTMLElement, onMove: (userId: string, adminId: string) => void) {
  const apply = () => { canvas.style.transform = `translate(${panX}px, ${panY}px) scale(${zoom})`; };
  const fit = () => {
    const w = canvas.offsetWidth, hh = canvas.offsetHeight;
    zoom = Math.min(1, (vp.clientWidth - 16) / Math.max(1, w), (vp.clientHeight - 16) / Math.max(1, hh));
    zoom = Math.max(0.4, zoom);
    panX = Math.max(8, (vp.clientWidth - w * zoom) / 2);
    panY = 8;
    fitted = true;
    apply();
  };
  const zoomAt = (factor: number, cx: number, cy: number) => {
    const next = Math.min(2.2, Math.max(0.35, zoom * factor));
    const k = next / zoom;
    panX = cx - (cx - panX) * k;
    panY = cy - (cy - panY) * k;
    zoom = next;
    apply();
  };
  vp.addEventListener("wheel", (e) => {
    e.preventDefault();
    const r = vp.getBoundingClientRect();
    zoomAt(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top);
  }, { passive: false });
  const tools = h("div", { class: "org-zoom-tools" },
    h("button", { type: "button", class: "btn small ghost", title: t("확대"), "data-zoom": "in", onclick: () => zoomAt(1.2, vp.clientWidth / 2, vp.clientHeight / 2) }, "＋"),
    h("button", { type: "button", class: "btn small ghost", title: t("축소"), "data-zoom": "out", onclick: () => zoomAt(1 / 1.2, vp.clientWidth / 2, vp.clientHeight / 2) }, "－"),
    h("button", { type: "button", class: "btn small ghost", title: t("화면에 맞추기"), "data-zoom": "fit", onclick: fit }, t("맞춤")));
  vp.append(tools);

  let suppress = false;
  vp.addEventListener("click", (e) => { if (suppress) { e.stopPropagation(); e.preventDefault(); suppress = false; } }, true);
  vp.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || (e.target as HTMLElement).closest(".org-zoom-tools, .org-fold")) return;
    const box = (e.target as HTMLElement).closest<HTMLElement>(".org-box");
    const sx = e.clientX, sy = e.clientY;
    const startPanX = panX, startPanY = panY;
    const userBox = box && box.dataset.role === "user" ? box : null;
    if (box && !userBox) return; // admins and root: a plain click
    let moved = false;
    let ghost: HTMLElement | null = null;
    let over: HTMLElement | null = null;
    const hit = (x: number, y: number) => document.elementFromPoint(x, y)?.closest<HTMLElement>('.org-box[data-role="subadmin"]') ?? null;
    const move = (ev: PointerEvent) => {
      const dx = ev.clientX - sx, dy = ev.clientY - sy;
      if (!moved && Math.hypot(dx, dy) < 6) return;
      if (!moved) {
        moved = true;
        if (userBox) {
          ghost = userBox.cloneNode(true) as HTMLElement;
          ghost.classList.add("org-ghost");
          (ghost.style as CSSStyleDeclaration & { zoom: string }).zoom = String(zoom);
          document.body.append(ghost);
          vp.classList.add("dragging");
        } else vp.classList.add("panning");
      }
      if (userBox && ghost) {
        ghost.style.left = `${ev.clientX + 10}px`;
        ghost.style.top = `${ev.clientY + 10}px`;
        const target = hit(ev.clientX, ev.clientY);
        if (target !== over) { over?.classList.remove("drop"); over = target && target.dataset.id !== userBox.dataset.parent ? target : null; over?.classList.add("drop"); }
      } else {
        panX = startPanX + dx;
        panY = startPanY + dy;
        apply();
      }
    };
    const up = (ev: PointerEvent) => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", up);
      ghost?.remove();
      over?.classList.remove("drop");
      vp.classList.remove("dragging", "panning");
      if (moved) {
        suppress = true;
        setTimeout(() => { suppress = false; }, 0);
        if (userBox && ev.type === "pointerup") {
          const target = hit(ev.clientX, ev.clientY);
          if (target && target.dataset.id && target.dataset.id !== userBox.dataset.parent) onMove(userBox.dataset.id!, target.dataset.id);
        }
      }
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", up);
  });
  requestAnimationFrame(() => { if (!fitted) fit(); else apply(); });
}

function paintMembers(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  ipOptional = v.settings.ip_optional;
  const root = v.members.find((m) => m.role === "root")!;
  const subs = v.members.filter((m) => m.role === "subadmin");
  const usersOf = (id: string) => v.members.filter((m) => m.role === "user" && m.parent === id);
  const add = async (role: "subadmin" | "user") => {
    if (!v.settings.default_password_set) {
      const go = await modal(t("먼저 기본 비밀번호를 정하세요"), h("p", {}, t("새 구성원이 처음 로그인할 때 쓸 '사용자 기본 비밀번호'를 조직 설정에서 먼저 정해야 합니다.")), [{ label: t("취소"), kind: "ghost" }, { label: t("조직 설정으로 가기"), kind: "primary" }]);
      if (go === 1) goTab("settings");
      return;
    }
    if (role === "user" && !subs.length) {
      await modal(t("관리자가 먼저 필요합니다"), h("p", {}, t("사용자는 관리자 아래에만 둘 수 있습니다. 먼저 '＋ 관리자'로 관리자를 만든 뒤, 그 아래에 사용자를 추가하세요.")), [{ label: t("확인"), kind: "primary" }]);
      return;
    }
    const shown = h("input", { type: "text", maxlength: "40", "data-f": "display", placeholder: t("예: 박 과장 (비우면 계정명이 보입니다)") }) as HTMLInputElement;
    const name = h("input", { type: "text", maxlength: "31", "data-f": "account", spellcheck: false, placeholder: t("영문 소문자로 시작, 2~31자") }) as HTMLInputElement;
    const tagsIn = h("input", { type: "text", "data-f": "tags", placeholder: t("예: 영업, 서울 (선택)"), list: "org-tag-list" }) as HTMLInputElement;
    const parent = h("select", {}, ...subs.map((s) => h("option", { value: s.id, selected: s.id === pickedMember || undefined }, `${shownName(s)} (${t("관리자")})`))) as HTMLSelectElement;
    let last = "";
    try { last = localStorage.getItem("ess.org.lastNet") ?? ""; } catch { /* ignore */ }
    const ip = h("input", { type: "text", spellcheck: false, value: last, placeholder: t("예: 203.0.113.7 또는 10.0.0.0/24") });
    const fields = [
      field(t("표시 이름"), shown, t("화면에 보이는 이름입니다. 나중에 언제든 바꿀 수 있습니다.")),
      field(t("계정명"), name, t("서버에서 이 이름으로 계정이 만들어지고 로그인에도 씁니다. 영문 소문자·숫자·_·- 만 쓰며, 만든 뒤에는 바꿀 수 없습니다.")),
    ];
    if (role === "user") fields.push(field(t("속할 관리자"), parent, t("이 관리자가 가진 서버는 기본으로 모두 이 사용자에게도 열립니다. 만든 뒤 사람별·서버별로 끌 수 있습니다.")));
    fields.push(field(t("태그"), tagsIn, t("부서 같은 꼬리표입니다. 쉼표로 나누어 적습니다.")));
    fields.push(field(v.settings.ip_optional ? t("로그인할 수 있는 IP (선택)") : t("로그인할 수 있는 IP (필수)"), ip, v.settings.ip_optional ? t("비워 두면 어디에서든 로그인할 수 있습니다(여러 PC 에서 같은 계정을 쓸 수 있습니다). 정하면 그 주소에서만 로그인할 수 있습니다. IP 주소 하나(203.0.113.7)나 대역 하나(10.0.0.0/24)만 적습니다.") : t("이 사람은 이 주소에서만 호스트에 로그인할 수 있습니다. IP 주소 하나(203.0.113.7)나 대역 하나(10.0.0.0/24)만 적습니다. 보통 조직의 사내망 대역을 적습니다.")));
    const pick = await modal(role === "subadmin" ? t("관리자 추가") : t("사용자 추가"), h("div", {}, tagList("org-tag-list", v.members), ...fields), [{ label: t("취소"), kind: "ghost" }, { label: t("추가"), kind: "primary" }]);
    if (pick !== 1) return;
    try {
      const m = await api.org<OrgNewMember>("add_member", { role, username: name.value.trim(), display_name: shown.value.trim(), tags: splitTags(tagsIn.value), parent_id: role === "user" ? parent.value : null, allowed_ip: ip.value.trim() });
      try { localStorage.setItem("ess.org.lastNet", ip.value.trim()); } catch { /* ignore */ }
      await repaint();
      await showNewMember(m, t("새 구성원"));
    } catch (e) { toast(errText(e), "err"); }
  };
  body.append(h("div", { class: "org-bar" },
    h("button", { class: "btn primary", onclick: () => void add("subadmin") }, t("＋ 관리자")),
    h("button", { class: "btn primary", onclick: () => void add("user") }, t("＋ 사용자")),
    h("span", { class: "spacer" }),
    h("span", { class: "hint" }, t("사용자 상자를 끌어 다른 관리자 위에 놓으면 옮겨집니다. 휠로 확대·축소, 빈 곳을 끌면 이동합니다."))));
  // Tags: pressing one makes the people who have it stand out (a class change only: the diagram is not drawn again).
  const allTags = [...new Set(v.members.flatMap((m) => m.tags))].sort();
  if (tagFilter && !allTags.includes(tagFilter)) tagFilter = null;
  if (allTags.length) {
    const chipRow = h("div", { class: "org-tagbar", "data-tagbar": "1" }, h("span", { class: "hint" }, t("태그로 보기")));
    const apply = () => {
      for (const c of chipRow.querySelectorAll<HTMLElement>(".org-tagchip")) c.classList.toggle("on", c.dataset.tag === tagFilter);
      for (const b of body.querySelectorAll<HTMLElement>(".org-box")) b.classList.toggle("dim", !!tagFilter && !(b.dataset.tags ?? "").split("\n").includes(tagFilter));
    };
    for (const tg of allTags) chipRow.append(h("button", { type: "button", class: "org-tagchip", "data-tag": tg, onclick: () => { tagFilter = tagFilter === tg ? null : tg; apply(); } }, `${tg} ${v.members.filter((m) => m.tags.includes(tg)).length}`));
    body.append(chipRow);
  }
  const stray = usersOf(root.id);
  if (stray.length) body.append(h("p", { class: "hint warn", "data-stray": "1" }, t("관리자 없이 root 아래에 바로 있는 사용자가 {0}명 있습니다({1}). 사용자는 관리자 아래에 있어야 합니다. 관리자를 만들고 그 관리자 위로 끌어 옮기세요. 옮기기 전까지는 예전처럼 동작합니다.", stray.length, stray.map((u) => u.username).join(", "))));

  // Pressing a box only changes the highlight and the detail underneath: the tree is not drawn again (which made the
  // whole page flash). The detail is the one place that is rebuilt, from the view that was just read for this page.
  const detailHost = h("div", {});
  const showDetail = () => {
    clear(detailHost);
    const who = pickedMember ? v.members.find((m) => m.id === pickedMember) : null;
    if (who) {
      const fresh = lastOpened !== who.id;
      lastOpened = who.id;
      const card = (m: OrgMember, extra = "") => h("div", { class: `org-detail card ${extra}`, "data-detail": m.username }, memberRow(m, repaint, v.members), accessPanel(m, v, repaint));
      detailHost.append(card(who, fresh ? "opening" : ""));
      // an admin also shows what is under them; a user shows only themselves
      if (who.role === "subadmin") {
        const under = usersOf(who.id);
        detailHost.append(h("h4", { class: "org-under", "data-under": who.username }, t("{0} 아래 사용자 {1}명", shownName(who), under.length)),
          ...under.map((u) => card(u, "under")));
      }
    } else {
      lastOpened = null;
      detailHost.append(h("p", { class: "hint" }, t("상자를 누르면 그 사람의 정보가 아래에 나옵니다. 관리자를 누르면 그 아래 사용자의 정보도 함께 나옵니다.")));
    }
  };
  const pick = (id: string) => {
    pickedMember = pickedMember === id ? null : id;
    for (const b of body.querySelectorAll<HTMLElement>(".org-box")) b.classList.toggle("picked", b.dataset.id === pickedMember);
    showDetail();
    if (pickedMember) detailHost.querySelector(".org-detail")?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  };
  const rowMenu = (m: OrgMember, x: number, y: number) => memberMenu(m, repaint, v.members, x, y);
  const kidBox = (u: OrgMember) => h("div", { class: "org-kid" }, personBox(u, v, pick, rowMenu));
  const branches = h("div", { class: "org-branches" });
  for (const s of subs) {
    const folded = foldedAdmins.has(s.id);
    const users = usersOf(s.id);
    const head = h("div", { class: "org-admin-head" }, personBox(s, v, pick, rowMenu),
      users.length ? h("button", { type: "button", class: "org-fold", title: folded ? t("펼치기") : t("접기"), "data-fold": s.username, onclick: () => { if (folded) foldedAdmins.delete(s.id); else foldedAdmins.add(s.id); void repaint(); } }, folded ? `＋${users.length}` : "－") : null);
    const col = h("div", { class: "org-branch", "data-admin": s.username }, head);
    if (!folded) {
      const kids = h("div", { class: "org-kids" });
      for (const u of users) kids.append(kidBox(u));
      if (!users.length) kids.append(h("span", { class: "hint" }, t("아직 사용자가 없습니다")));
      col.append(kids);
    }
    branches.append(col);
  }
  if (stray.length) {
    const kids = h("div", { class: "org-kids" });
    for (const u of stray) kids.append(kidBox(u));
    branches.append(h("div", { class: "org-branch stray" }, h("div", { class: "org-admin-head" }, h("span", { class: "org-stray-label" }, t("관리자 없음 (끌어서 옮기세요)"))), kids));
  }
  if (!subs.length && !stray.length) branches.append(h("p", { class: "hint" }, t("아직 관리자가 없습니다. '＋ 관리자'로 먼저 만드세요.")));
  const canvas = h("div", { class: "org-canvas" }, h("div", { class: "org-top" }, personBox(root, v, pick, rowMenu)), h("div", { class: "org-stem" }), branches);
  // the users of an admin know who they belong to (a drop on the same admin does nothing)
  for (const b of canvas.querySelectorAll<HTMLElement>(".org-box.role-user")) {
    const u = v.members.find((x) => x.id === b.dataset.id);
    if (u?.parent) b.dataset.parent = u.parent;
  }
  const vp = h("div", { class: "org-zoom" }, canvas);
  body.append(vp);
  liveTree(vp, canvas, (userId, adminId) => {
    const u = v.members.find((x) => x.id === userId);
    const to = v.members.find((x) => x.id === adminId);
    if (!u || !to) return;
    const from = v.members.find((x) => x.id === u.parent);
    void (async () => {
      const ok = await modal(t("사용자 옮기기"), h("div", {},
        h("p", {}, from ? t("{0} 님을 {1} 관리자 아래에서 {2} 관리자 아래로 옮길까요?", u.username, from.username, to.username) : t("{0} 님을 {1} 관리자 아래로 옮길까요?", u.username, to.username)),
        h("p", { class: "hint" }, t("이전 관리자에게서 받던 서버 접속은 사라지고, 새 관리자의 서버를 기본으로 받습니다(서버에 바로 반영합니다)."))),
        [{ label: t("취소"), kind: "ghost" }, { label: t("옮기기"), kind: "primary" }]);
      if (ok !== 1) return;
      try {
        const r = await api.org<{ affected: AffectedServer[] }>("move_user", { id: u.id, new_parent: to.id });
        pickedMember = u.id;
        await bringInLine(r.affected, repaint, u.username, "disable");
      } catch (e) { toast(errText(e), "err"); }
    })();
  });

  showDetail();
  body.append(detailHost);
  body.append(h("p", { class: "hint" }, t("root 는 모든 서버에 들어갈 수 있고, 관리자는 자기 아래 사용자만 관리합니다. 사용자는 반드시 관리자 아래에 있으며, 관리자가 가진 서버는 기본으로 아래 사용자 모두에게 열립니다(사람별·서버별로 끌 수 있음).")));
}

/** Servers where a removed member's account was seen again by the last look on this screen (kept until the page is left). */
const stillThere = new Map<string, Set<string>>();

/** 삭제한 구성원: the names of removed members, where they had access, whether the account is still on each server, and
 *  letting a name be used again. A name is held back because the account and files of the old member may remain. */
function paintRetired(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  if (!v.retired.length) return;
  const servers = v.servers.filter((s) => s.enrolled_at !== null);
  const check = async () => {
    let failed = 0;
    for (const srv of servers) {
      try {
        const r = await withSudo(srv.name, (sd) => api.org<{ present: string[] }>("retired_check", { server_id: srv.id, ...sd }));
        if (!r) { failed++; continue; }
        for (const n of v.retired.map((x) => x.name)) {
          const set = stillThere.get(n) ?? new Set<string>();
          if (r.present.includes(n)) set.add(srv.id); else set.delete(srv.id);
          stillThere.set(n, set);
        }
      } catch (e) { failed++; toast(`${srv.name}: ${errText(e)}`, "err"); }
    }
    if (!failed) toast(t("서버를 모두 확인했습니다"));
    await repaint();
  };
  const purge = async (name: string, srv: OrgServerView) => {
    try {
      const p = await offerCleanup(srv, [name]);
      if (p) {
        if (p.results.every((x) => x.ok)) stillThere.get(name)?.delete(srv.id);
        reportPurge(p);
      }
    } catch (e) { toast(errText(e), "err"); }
    await repaint();
  };
  const release = async (name: string, ready: boolean) => {
    const pick = await modal(t("'{0}' 이름 다시 쓰기", name), h("div", {},
      h("p", {}, ready
        ? t("모든 서버에서 이 이름의 계정이 없는 것을 확인했습니다. 이제 같은 이름의 새 구성원을 만들 수 있습니다.")
        : t("아직 모든 서버에서 확인하지 않았습니다. 이 이름으로 있던 구성원의 서버 계정과 그 안의 파일이 서버에 남아 있을 수 있고, 같은 이름의 새 구성원은 그 계정을 이어받아 예전 파일을 볼 수 있게 됩니다. 시험용이거나 이미 서버에서 정리했다면 그대로 풀 수 있습니다."))),
      [{ label: t("취소"), kind: "ghost" }, { label: ready ? t("다시 쓸 수 있게 하기") : t("그래도 풀기"), kind: ready ? "primary" : "danger" }]);
    if (pick !== 1) return;
    try { await api.org("release_name", { username: name }); stillThere.delete(name); toast(t("'{0}' 이름을 다시 쓸 수 있습니다", name)); await repaint(); } catch (e) { toast(errText(e), "err"); }
  };
  const row = (r: OrgView["retired"][number]) => {
    const there = stillThere.get(r.name) ?? new Set<string>();
    const ready = servers.length > 0 && servers.every((s) => r.clean.includes(s.id) && !there.has(s.id));
    const chips = servers.map((s) => {
      const left = there.has(s.id);
      const clean = r.clean.includes(s.id) && !left;
      const had = r.had.includes(s.id);
      return h("span", { class: `pill ${left ? "warn" : clean ? "ok" : ""}`, title: had ? t("이 구성원이 접속할 수 있던 서버") : "" },
        `${had ? "● " : ""}${s.name} · ${left ? t("계정 남음") : clean ? t("정리됨") : t("확인 전")}`,
        left ? h("button", { class: "btn small", style: "margin-left:6px", onclick: busy(() => purge(r.name, s)) }, t("정리…")) : null);
    });
    return h("div", { class: "org-member" },
      h("span", { class: "org-name" }, r.name),
      h("div", { class: "org-pick-inline" }, ...(chips.length ? chips : [h("span", { class: "hint" }, t("설정된 서버가 없습니다"))])),
      h("span", { class: "spacer" }),
      ready ? h("span", { class: "pill ok" }, t("다시 쓸 수 있음")) : null,
      h("button", { class: `btn small ${ready ? "primary" : "ghost"}`, onclick: () => void release(r.name, ready) }, t("다시 쓰기")));
  };
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("삭제한 구성원")),
    h("p", { class: "hint" }, t("삭제한 구성원의 이름은 서버에 남은 계정과 파일을 보호하려고 바로 다시 쓸 수 없습니다. 서버를 확인해 계정이 없는 것이 확인되면 다시 쓸 수 있습니다. ● 표시는 그 구성원이 접속할 수 있던 서버입니다.")),
    h("div", { class: "org-tree" }, ...v.retired.map(row)),
    h("div", { class: "actions" }, h("button", { class: "btn", disabled: servers.length === 0, onclick: busy(check) }, t("서버에서 확인")))));
}

// ---------------------------------------------------------------------------------------------------------

function reportSync(r: OrgSync) {
  if (r.note) toast(r.note, "err");
  if (r.in_line) return toast(t("이미 서버와 같습니다"));
  const bad = r.results.filter((x) => !x.ok);
  if (!bad.length) return toast(t("서버에 반영했습니다 ({0}건)", r.results.length));
  void modal(t("일부를 반영하지 못했습니다"), h("div", {}, ...r.results.map((x: OrgAccess) => h("p", { class: x.ok ? "" : "err" }, `${x.account}: ${x.message}`))), [{ label: t("확인"), kind: "primary" }]);
}

/** Accounts that removed members left on the server: offer to delete them (with a choice for the home folders). */
async function offerCleanup(srv: OrgServerView, names: string[]): Promise<OrgSync | null> {
  let home = "archive";
  const opt = (value: string, label: string, hint: string) => {
    const r = h("input", { type: "radio", name: "orghome", value, checked: value === home, onchange: () => { home = value; } }) as HTMLInputElement;
    return h("label", { class: "org-opt" }, r, h("span", {}, h("b", {}, label), " ", h("span", { class: "hint" }, hint)));
  };
  const pick = await modal(t("삭제한 구성원의 계정이 서버에 남아 있습니다"), h("div", {},
    h("p", {}, t("서버 '{0}' 에 삭제한 구성원이 쓰던 계정이 있습니다: {1}", srv.name, names.join(", "))),
    h("p", { class: "hint" }, t("ESS 가 만든 계정만 지웁니다. 지우면 그 이름을 다시 쓸 수 있게 됩니다(모든 서버가 정리되면 자동으로). 홈 폴더를 어떻게 할까요?")),
    opt("archive", t("압축 보관 후 지우기"), t("서버의 /var/backups 에 보관합니다")),
    opt("keep", t("계정만 지우고 홈 폴더는 남기기"), t("파일은 그대로 있고 소유자만 번호로 보입니다")),
    opt("remove", t("계정과 홈 폴더 모두 지우기"), t("되돌릴 수 없습니다"))),
    [{ label: t("나중에"), kind: "ghost" }, { label: t("정리"), kind: "danger" }]);
  if (pick !== 1) return null;
  return await withSudo(srv.name, (s) => api.org<OrgSync>("purge", { server_id: srv.id, names, home, ...s }));
}

function reportPurge(r: OrgSync) {
  void modal(t("계정 정리 결과"), h("div", {}, ...r.results.map((x: OrgAccess) => h("p", { class: x.ok ? "" : "err" }, `${x.account}: ${x.message}`)),
    r.ready?.length ? h("p", { class: "hint" }, t("모든 서버에서 정리된 이름: {0} (조직 설정 → 삭제한 구성원에서 다시 쓸 수 있습니다)", r.ready.join(", "))) : null),
    [{ label: t("확인"), kind: "primary" }]);
}

async function syncServer(srv: OrgServerView, repaint: () => Promise<void>) {
  try {
    const r = await withSudo(srv.name, (s) => api.org<OrgSync>("sync", { server_id: srv.id, ...s }));
    if (r) {
      if (r.note) toast(r.note, "err");
      if (r.in_line && !r.leftovers?.length) toast(r.ready?.length ? t("서버와 같습니다. 모든 서버에서 정리된 이름: {0} (조직 설정 → 삭제한 구성원)", r.ready.join(", ")) : t("이미 서버와 같습니다"));
      else if (!r.in_line) reportSync(r);
      if (r.leftovers?.length) {
        const p = await offerCleanup(srv, r.leftovers);
        if (p) reportPurge(p);
      } else if (r.ready?.length && !r.in_line) toast(t("모든 서버에서 정리된 이름: {0} (조직 설정 → 삭제한 구성원)", r.ready.join(", ")));
    }
  } catch (e) { toast(errText(e), "err"); }
  await repaint();
}

/** Take one server out of the organization: its access first, then the organization's settings on it. Asks again with
 *  "force" when the server cannot be reached. `true` when it is out. */
async function dropServer(s: OrgServerView): Promise<boolean> {
  const doit = async (force: boolean) => withSudo(s.name, (sd) => api.org<{ note: string }>("remove_server", { server_id: s.id, force, ...sd }));
  try {
    const r = await doit(false);
    if (r) { toast(r.note || t("조직에서 제외했습니다")); return true; }
    return false;
  } catch (e) {
    const again = await modal(t("회수하지 못했습니다"), h("p", {}, errText(e)), [{ label: t("취소"), kind: "ghost" }, { label: t("강제로 제외"), kind: "danger" }]);
    if (again === 1) { await doit(true); toast(t("조직에서 제외했습니다")); return true; }
    return false;
  }
}

/** The organization's emergency key: made once, installed on every prepared server for the host's own account,
 *  its private half sealed in the organization file under its own passphrase. */
function emergencyPanel(v: OrgView, repaint: () => Promise<void>): HTMLElement {
  const em = v.emergency;
  const act = (label: string, fn: () => Promise<void>, kind = "", title = "") => h("button", { class: `btn small ${kind}`, title, onclick: busy(fn) }, label);
  const box = h("div", { class: "org-server", "data-emergency": em.exists ? "yes" : "no" });
  if (!em.exists) {
    box.append(h("div", { class: "org-srow" }, h("b", {}, t("비상 키")), h("span", { class: "pill warn" }, t("아직 없음")), h("span", { class: "spacer" }),
      act(t("비상 키 만들기…"), async () => {
        const p1 = h("input", { type: "password", autocomplete: "new-password", placeholder: t("비상 키 암호 (10자 이상)") }) as HTMLInputElement;
        const p2 = h("input", { type: "password", autocomplete: "new-password", placeholder: t("한 번 더") }) as HTMLInputElement;
        const pick = await modal(t("비상 키 만들기"), h("div", {},
          h("p", {}, t("조직의 모든 서버에 '호스트 전용' 비상 열쇠를 하나 넣어 둡니다. 서버를 조직 전용으로 잠가도, 이 PC에서 암호를 한 번 더 입력하면 이 열쇠로 조직 관리 계정에 들어갈 수 있습니다.")),
          h("ul", { class: "org-list" },
            h("li", {}, t("열쇠의 공개 부분만 서버에 놓이고, 개인 부분은 조직 파일 안에 이 암호로 잠겨 보관됩니다")),
            h("li", {}, t("이 암호는 조직 파일을 여는 비밀번호와 별개입니다. 잊으면 열쇠를 열 수 없습니다 — 그때는 새로 만들어 서버에 다시 넣어야 합니다")),
            h("li", {}, t("이미 등록된 서버에는 지금 바로 넣고, 앞으로 등록하는 서버에는 등록할 때 함께 넣습니다"))),
          field(t("암호"), p1), field(t("암호 확인"), p2)), [{ label: t("취소"), kind: "ghost" }, { label: t("만들기"), kind: "primary" }]);
        if (pick !== 1) return;
        if (p1.value.length < 10) { toast(t("비상 키 암호는 10자 이상이어야 합니다"), "err"); return; }
        if (p1.value !== p2.value) { toast(t("두 암호가 같지 않습니다"), "err"); return; }
        const r = await api.org<{ results: { server: string; ok: boolean; message: string }[] }>("emergency_create", { passphrase: p1.value });
        const bad = r.results.filter((x) => !x.ok);
        if (bad.length) toast(t("비상 키를 만들었습니다. 다음 서버에는 넣지 못했습니다: {0}", bad.map((x) => `${x.server} (${x.message})`).join(", ")), "err");
        else toast(t("비상 키를 만들고 {0}대 서버에 넣었습니다", String(r.results.length)), "ok");
        await repaint();
      }, "primary")));
    box.append(h("div", { class: "hint" }, t("서버를 '조직 전용'으로 잠그려면 먼저 비상 키를 만드세요. 잠긴 서버에 들어갈 마지막 길이 됩니다.")));
    return box;
  }
  box.append(h("div", { class: "org-srow" }, h("b", {}, t("비상 키")),
    em.active ? h("span", { class: "pill warn", title: t("서버에 접속할 때 인증서 대신 실제 비상 키를 씁니다") }, t("비상 접속 중")) : h("span", { class: "pill ok" }, t("준비됨")),
    h("span", { class: "spacer" }),
    em.active
      ? act(t("비상 접속 끄기"), async () => { await api.org("emergency_close"); await repaint(); })
      : act(t("비상 접속…"), async () => {
        const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("비상 키 암호") }) as HTMLInputElement;
        const pick = await modal(t("비상 접속"), h("div", {},
          h("p", {}, t("암호를 입력하면 이 PC에서 조직의 서버에 접속할 때 인증서 대신 실제 비상 키로 조직 관리 계정에 로그인합니다. 호스트의 인증서 경로가 막혔을 때 쓰세요.")),
          h("p", { class: "hint" }, t("조직 파일을 닫거나 금고를 잠그면 꺼집니다.")), field(t("비상 키 암호"), pw)), [{ label: t("취소"), kind: "ghost" }, { label: t("열기"), kind: "primary" }]);
        if (pick !== 1 || !pw.value) return;
        await api.org("emergency_open", { passphrase: pw.value });
        toast(t("비상 접속을 켰습니다"), "ok");
        await repaint();
      })));
  box.append(h("div", { class: "hint" }, t("지문 {0} · 만든 날 {1} · 비상 키가 들어 있는 서버: {2}/{3}", em.fingerprint ?? "", em.created_at ? fmtDate(em.created_at) : "", String(v.servers.filter((s) => s.emergency_installed).length), String(v.servers.filter((s) => s.enrolled_at !== null).length))));
  return box;
}

/** Members connect straight to the address the organization stores, so one that only this PC can use is a problem. */
function addressWarning(host: string, viaHop: boolean): HTMLElement | string {
  const local = /^(localhost|127\.\d+\.\d+\.\d+|::1|\[::1\])$/i.test(host.trim());
  if (!local && !viaHop) return "";
  return h("div", { class: "callout warn" }, local
    ? t("이 서버의 주소는 '{0}' 입니다. 구성원은 이 주소로 자기 PC 에서 직접 접속하므로, 이 PC 안에서만 통하는 주소라면 구성원이 접속하지 못합니다(10061 오류). 구성원 PC 에서 닿는 주소로 서버 주소를 바꾼 뒤 등록하세요.", host)
    : t("이 서버는 다른 서버를 거쳐(경유) 접속하도록 되어 있습니다. 구성원은 경유 없이 서버 주소로 직접 접속하므로, 구성원 PC 에서 그 주소로 바로 닿지 않으면 접속하지 못합니다."));
}

function paintServers(body: HTMLElement, v: OrgView, ov: Overview, repaint: () => Promise<void>) {
  // Every server of the vault is listed. Those not prepared yet are dimmed with a "조직 서버로 등록" button, which also
  // puts the server into the organization (no separate import step).
  const used = new Set(v.servers.map((s) => s.vault_server_id));
  const candidates = ov.servers.filter((s) => !used.has(s.id) && !s.jump_only && !s.id.startsWith("org:"));
  if (!v.servers.length && !candidates.length) body.append(h("p", { class: "hint" }, t("금고에 등록된 서버가 없습니다. 먼저 '서버' 메뉴에서 서버를 추가하세요.")));
  else body.append(h("p", { class: "hint" }, t("금고의 서버가 모두 보입니다. 흐린 서버는 '조직 서버로 등록'을 누르면 이 조직의 인증서를 믿도록 설정되어 조직에 등록됩니다.")));
  if (v.servers.length) body.append(emergencyPanel(v, repaint));
  const prepareModal = (name: string, host = "", viaHop = false) => modal(t("조직 서버로 등록"), h("div", {}, h("p", {}, t("{0} 서버가 이 조직의 인증서를 믿도록 설정합니다.", name)), addressWarning(host, viaHop), h("ul", { class: "org-list" }, h("li", {}, t("CA 공개키 파일(/etc/ssh/ess_ca.pub)과 접속 허용 목록 폴더(/etc/ssh/auth_principals)를 만듭니다")), h("li", {}, t("sshd 설정(00-ess.conf)에 두 줄을 더합니다. 서버가 AllowUsers·AllowGroups 로 접속을 제한하고 있어도 이 조직의 계정(ess-members 그룹)은 들어올 수 있도록 표시된 Match 블록도 더합니다")), h("li", {}, t("조직 전용 관리 계정 '{0}' 을 만듭니다. 인증서로만 로그인하고(비밀번호 없음) 비밀번호 없이 sudo 를 쓰며, 이후 권한 관리는 이 계정으로 합니다 — 그 뒤로는 sudo 비밀번호를 묻지 않습니다", v.admin_account)), h("li", {}, t("기존 키·비밀번호 로그인은 그대로입니다")))), [{ label: t("취소"), kind: "ghost" }, { label: t("조직 서버로 등록"), kind: "primary" }]);
  const enrollNow = async (serverId: string, name: string) => {
    const rep = await withSudo(name, (sd) => api.org<{ outcome: string; detail: string }>("enroll", { server_id: serverId, ...sd }), (r) => (r.outcome === "not_applied" ? r.detail : null));
    if (rep) toast(rep.detail, rep.outcome === "applied" ? "ok" : "err");
    return rep?.outcome === "applied";
  };
  const dim = [...candidates].sort((x, y) => x.name.localeCompare(y.name));
  const ready = [...v.servers];
  const paintDim = () => { for (const c of dim) {
    body.append(h("div", { class: "org-server dim", "data-server": c.name },
      h("div", { class: "org-srow" }, h("b", {}, c.name), h("span", { class: "hint" }, `${c.host}:${c.port}`),
        h("span", { class: "pill warn", title: t("'조직 서버로 등록'을 눌러야 구성원이 접속할 수 있습니다") }, t("등록 전")), h("span", { class: "spacer" }),
        h("button", { class: "btn small primary", onclick: busy(async () => {
          if ((await prepareModal(c.name, c.host, !!c.via)) !== 1) return;
          let id = "";
          try {
            id = (await api.org<{ id: string }>("add_server", { vault_server_id: c.id })).id;
            if (!(await enrollNow(id, c.name))) throw new Error("not applied");
          } catch (e) {
            // not prepared: take it out of the organization again, so it stays a plain dimmed server
            if (id) await api.org("remove_server", { server_id: id, force: true }).catch(() => {});
            if (!(e instanceof Error && e.message === "not applied")) toast(errText(e), "err");
          }
          await repaint();
        }) }, t("조직 서버로 등록")))));
  } };
  for (const s of ready) {
    const differs = serverDiffers(s);
    const enrolled = s.enrolled_at !== null;
    const act = (label: string, fn: () => Promise<void>, kind = "", title = "") => h("button", { class: `btn small ${kind}`, title, onclick: busy(fn) }, label);
    const actions: HTMLElement[] = [];
    actions.push(act(enrolled ? t("서버 인증서 갱신") : t("조직 서버로 등록"), async () => {
      if ((await prepareModal(s.name, s.host, false)) !== 1) return;
      await enrollNow(s.id, s.name);
      await repaint();
    }, enrolled ? "" : "primary", enrolled ? t("서버가 조직 인증서를 믿는 설정을 처음부터 다시 합니다. 설정이 지워졌거나 문제가 있을 때만 쓰세요") : t("이 서버가 조직이 발급한 인증서로 로그인을 받아 주도록 설정합니다. 서버를 조직에 넣은 뒤 한 번만 하면 됩니다")));
    if (enrolled) actions.push(act(t("접속 권한 동기화"), () => syncServer(s, repaint), differs ? "primary" : "", t("이 서버에 실제로 설치된 접속 권한을 조직의 접속 권한 설정과 같게 맞춥니다. 권한을 주거나 거둘 때는 자동으로 하므로, 서버가 다르다고 표시될 때 누르세요")));
    // only members that still exist can be checked (an account left by a removed member has nobody to issue a certificate for)
    const checkable = s.installed.filter((u) => v.members.some((m) => m.username === u));
    if (enrolled && checkable.length) actions.push(act(t("접속 확인"), async () => {
      const sel = h("select", {}, ...checkable.map((u) => h("option", { value: v.members.find((m) => m.username === u)!.id }, u))) as HTMLSelectElement;
      const pick = await modal(t("접속 확인"), h("div", {}, h("p", { class: "hint" }, t("그 사용자 이름으로 5분짜리 인증서를 만들어 서버에 실제로 접속해 보고, 곧바로 끊습니다. 발급 기록에 남습니다.")), field(t("사용자"), sel)), [{ label: t("취소"), kind: "ghost" }, { label: t("확인"), kind: "primary" }]);
      if (pick !== 1) return;
      const r = await api.org<{ ok: boolean; message: string }>("check", { user_id: sel.value, server_id: s.id });
      toast(r.message, r.ok ? "ok" : "err");
      await repaint();
    }));
    if (enrolled && s.admin_account) {
      if (v.emergency.exists && !s.emergency_installed) actions.push(act(t("비상 키 넣기"), async () => { await api.org("emergency_put", { server_id: s.id }); toast(t("비상 키를 서버에 넣었습니다"), "ok"); await repaint(); }, "", t("이 서버에 조직의 비상 키(공개 부분)를 넣습니다. 조직 서버로 등록할 때 함께 들어가지만, 비상 키를 나중에 만들었거나 넣지 못했을 때 씁니다")));
      if (s.locked) {
        actions.push(act(t("잠금 풀기"), async () => {
          const pick = await modal(t("조직 전용 잠금 풀기"), h("p", {}, t("{0} 서버의 잠금을 풉니다. 비밀번호 로그인과 개인 키 로그인이 설정대로 다시 가능해집니다. 조직 인증서 로그인과 비상 키는 그대로입니다.", s.name)), [{ label: t("취소"), kind: "ghost" }, { label: t("잠금 풀기"), kind: "primary" }]);
          if (pick !== 1) return;
          const r = await api.org<{ outcome: string; detail: string }>("unlock_server", { server_id: s.id });
          toast(r.detail, r.outcome === "applied" ? "ok" : "err");
          await repaint();
        }));
      } else if (v.emergency.exists) {
        actions.push(act(t("조직 전용으로 잠그기…"), async () => {
          const pick = await modal(t("조직 전용으로 잠그기"), h("div", {},
            h("p", {}, t("{0} 서버를 조직이 발급한 인증서(구성원, 조직 관리 계정)로만 들어올 수 있게 합니다.", s.name)),
            h("ul", { class: "org-list" },
              h("li", {}, t("비밀번호 로그인과 사용자 개인 키(authorized_keys)로 들어오던 모든 접속이 막힙니다. 자동 배포·백업용 키도 포함입니다")),
              h("li", {}, t("이 PC(호스트)가 꺼져 있거나 CA 를 잃으면 구성원은 들어올 수 없습니다. 호스트는 비상 키(암호 필요)나 서버 콘솔로 들어갑니다")),
              h("li", {}, t("잠그기 직전에 새 인증서로 로그인해 보고, 되지 않으면 서버가 스스로 되돌립니다")),
              h("li", {}, t("이 PC 에서 이 서버에 접속할 때는 금고의 키 대신 조직 관리 계정(인증서)으로 들어갑니다")))),
            [{ label: t("취소"), kind: "ghost" }, { label: t("잠그기"), kind: "danger" }]);
          if (pick !== 1) return;
          const r = await api.org<{ outcome: string; detail: string }>("lock_server", { server_id: s.id });
          toast(r.detail, r.outcome === "applied" ? "ok" : "err");
          await repaint();
        }, "", t("비밀번호와 개인 키 로그인을 막고, 조직 인증서와 호스트의 비상 키로만 들어오게 합니다")));
      }
    }
    actions.push(act(t("조직에서 제외"), async () => {
      const pick = await modal(t("조직에서 제외"), h("p", {}, t("{0} 서버를 조직에서 제외합니다. 먼저 이 조직이 설치한 접속 권한을 서버에서 회수하고, 서버가 조직 인증서를 믿는 설정도 풀어 줍니다. 서버 자체는 지워지지 않고 금고에 그대로 있습니다.", s.name)), [{ label: t("취소"), kind: "ghost" }, { label: t("제외"), kind: "danger" }]);
      if (pick !== 1) return;
      await dropServer(s);
      await repaint();
    }, "danger"));
    body.append(h("div", { class: `org-server ${enrolled ? "" : "dim"}`, "data-server": s.name },
      h("div", { class: "org-srow" }, h("b", {}, s.name), h("span", { class: "hint" }, `${s.host}:${s.port}`),
        enrolled ? h("span", { class: "pill ok" }, t("등록됨 {0}", fmtDate(s.enrolled_at!))) : h("span", { class: "pill warn", title: t("'조직 서버로 등록'을 눌러야 구성원이 접속할 수 있습니다") }, t("등록 전")),
        s.locked ? h("span", { class: "pill ok", title: t("이 서버는 조직이 발급한 인증서(와 호스트의 비상 키)로만 들어올 수 있습니다") }, t("🔒 조직 전용")) : null,
        differs && enrolled ? h("span", { class: "pill warn", title: t("조직의 접속 권한 설정과 서버가 다릅니다. '접속 권한 동기화'를 누르세요") }, t("서버와 다름")) : null, h("span", { class: "spacer" }), ...actions),
      enrolled ? h("div", { class: "hint" }, s.admin_account ? t("조직 관리 계정: {0}", s.admin_account) : t("조직 관리 계정이 아직 없습니다 — '서버 인증서 갱신'을 누르면 만들고, 그 뒤로는 sudo 비밀번호를 묻지 않습니다")) : null,
      h("div", { class: "hint" }, s.installed.length ? t("접속할 수 있는 구성원: {0}", s.installed.join(", ")) : t("아직 이 서버에 접속할 수 있는 구성원이 없습니다. '접속 권한'에서 추가하세요."), differs && s.wanted.length ? ` · ${t("조직 기준: {0}", s.wanted.join(", "))}` : "")));
  }
  paintDim();
}

// ---------------------------------------------------------------------------------------------------------

const EXPIRY: [string, number][] = [[t("기한 없음"), 0], [t("1일"), 1], [t("7일"), 7], [t("30일"), 30], [t("90일"), 90]];

function paintGrants(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  const users = v.members.filter((m) => m.role !== "root" && !m.disabled);
  const servers = v.servers.filter((x) => x.enrolled_at !== null);
  const user = h("select", {}, ...users.map((m) => h("option", { value: m.id, class: m.role === "subadmin" ? "org-gold" : "" }, m.role === "subadmin" ? `★ ${m.username}` : m.username))) as HTMLSelectElement;
  const goldIfAdmin = () => user.classList.toggle("org-gold", users.find((m) => m.id === user.value)?.role === "subadmin");
  user.addEventListener("change", goldIfAdmin);
  goldIfAdmin();
  const srv = h("select", {}, ...servers.map((s) => h("option", { value: s.id }, s.name))) as HTMLSelectElement;
  const exp = h("select", {}, ...EXPIRY.map(([l, d]) => h("option", { value: String(d) }, l))) as HTMLSelectElement;
  const perm = h("select", {}, h("option", { value: "none" }, t("일반")), h("option", { value: "sudo" }, "sudo")) as HTMLSelectElement;
  const permHint = h("p", { class: "hint warn", hidden: true }, t("sudo 를 허용하면 그 사용자는 이 서버에서 비밀번호 없이 root 권한으로 무엇이든 실행할 수 있습니다. 사실상 그 서버의 관리자입니다. 꼭 필요한 사람에게만 주세요."));
  perm.addEventListener("change", () => { permHint.hidden = perm.value !== "sudo"; });
  const ok = users.length > 0 && servers.length > 0;
  body.append(h("div", { class: "org-bar grant-bar" },
    field(t("사용자"), user), field(t("서버"), srv), field(t("기한"), exp), field(t("권한"), perm),
    h("button", { class: "btn primary", disabled: !ok, title: ok ? "" : t("구성원(사용자)과 서버가 먼저 있어야 합니다"), onclick: busy(async () => {
      const days = Number(exp.value);
      const expires = days ? Math.floor(Date.now() / 1000) + days * 86400 : null;
      try {
        const r = await withSudo(srv.selectedOptions[0]?.textContent ?? "", (s) => api.org<OrgSync>("grant", { user_id: user.value, server_id: srv.value, expires_at: expires, grant_sudo: perm.value === "sudo", ...s }));
        if (r) reportSync(r);
      } catch (e) { toast(errText(e), "err"); }
      await repaint();
    }) }, t("권한 주기"))), permHint);
  if (!v.grants.length) body.append(h("p", { class: "hint" }, t("아직 준 권한이 없습니다.")));
  // The admin on top, the people who take over the admin's servers right under (indented), then people's own grants.
  const byId = new Map(v.members.map((m) => [m.id, m]));
  const cmp = (a: OrgGrant, b: OrgGrant) => a.username.localeCompare(b.username) || a.server_name.localeCompare(b.server_name);
  const ordered: { g: OrgGrant; depth: number; admin: boolean }[] = [];
  const placed = new Set<OrgGrant>();
  const put = (g: OrgGrant, depth: number, admin: boolean) => { if (!placed.has(g)) { placed.add(g); ordered.push({ g, depth, admin }); } };
  for (const a of v.members.filter((m) => m.role === "subadmin").sort((x, y) => x.username.localeCompare(y.username))) {
    const own = v.grants.filter((g) => g.user_id === a.id && !g.inherited).sort(cmp);
    for (const g of own) {
      put(g, 0, true);
      for (const k of v.grants.filter((x) => x.inherited && x.from_name === a.username && x.server_id === g.server_id).sort(cmp)) put(k, 1, false);
    }
    for (const g of v.grants.filter((x) => !x.inherited && byId.get(x.user_id)?.parent === a.id && byId.get(x.user_id)?.role === "user").sort(cmp)) put(g, 1, false);
  }
  for (const g of [...v.grants].sort(cmp)) put(g, 0, byId.get(g.user_id)?.role === "subadmin");
  const table = h("table", { class: "org-table grants" }, h("thead", {}, h("tr", {}, ...[t("사용자"), t("서버"), t("기한"), t("권한"), t("상태"), ""].map((x) => h("th", {}, x)))));
  const tb = h("tbody", {});
  for (const { g, depth, admin } of ordered) {
    tb.append(h("tr", { class: `${depth ? "grant-sub" : "grant-top"} ${admin ? "grant-admin" : ""}`, "data-grant": `${g.username}@${g.server_name}`, ...(g.inherited ? { "data-inherited": "1" } : {}) },
      h("td", { class: `${admin ? "org-gold" : ""} ${depth ? "indent" : ""}` }, g.username),
      h("td", {}, g.server_name), h("td", {}, g.expires_at ? fmtDate(g.expires_at) : t("없음")),
      h("td", {}, g.sudo ? h("span", { class: "pill warn", title: t("이 서버에서 비밀번호 없이 root 권한으로 실행할 수 있습니다") }, "sudo") : h("span", { class: "pill" }, t("일반"))),
      h("td", {}, g.active ? h("span", { class: "pill ok" }, t("유효")) : h("span", { class: "pill bad" }, t("만료"))),
      h("td", { class: "r" }, g.inherited ? h("span", { class: "hint grant-act", title: t("{0} 관리자의 서버를 상속받은 접속입니다. 끄려면 구성원 화면에서 그 사람의 서버 체크를 뺍니다.", g.from_name ?? "") }, t("상속")) : h("button", { class: "btn small danger grant-act", onclick: busy(async () => {
        try {
          const r = await withSudo(g.server_name, (s) => api.org<OrgSync>("revoke", { user_id: g.user_id, server_id: g.server_id, ...s }));
          if (r) reportSync(r);
        } catch (e) { toast(errText(e), "err"); }
        await repaint();
      }) }, t("회수")))));
  }
  const rows = ordered;
  table.append(tb);
  if (rows.length) body.append(table);
  body.append(h("p", { class: "hint" }, t("권한을 주면 그 서버에 사용자 이름과 같은 계정이 비밀번호 없이 만들어지고(기본은 sudo 없음), 그 사용자의 인증서만 들어올 수 있게 됩니다. 이미 준 권한의 sudo 는 같은 사용자·서버로 '권한 주기'를 다시 눌러 바꿉니다. 기한이 지나면 새 인증서가 나오지 않으며, 이미 받은 인증서는 최대 8시간 안에 끝납니다. 만료된 권한은 '접속 권한 동기화'로 서버에서도 지웁니다. 회수하면 접속 중인 세션도 끊습니다.")));
}

type OrgSession = { at: number; ended_at: number | null; account: string; from: string; key_id: string; serial: number | null };

/** Who logged in to a server with a certificate of this organization and when, read from that server's own log. */
type OrgRec = { id: string; server_id: string; server_name: string; member: string; started: number; bytes: number; source: string; cert_serial: number | null; ended: number | null };

function fmtSpan(sec: number): string {
  if (sec < 60) return t("{0}초", sec);
  if (sec < 3600) return t("{0}분 {1}초", Math.floor(sec / 60), sec % 60);
  return t("{0}시간 {1}분", Math.floor(sec / 3600), Math.floor((sec % 3600) / 60));
}

/** How long a recording ran, or why that is not known: no end record means still open, or cut off. */
const recSpan = (r: { started: number; ended: number | null }) => (r.ended != null ? fmtSpan(Math.max(0, r.ended - r.started)) : t("끝 기록 없음"));

/** The recorded terminals of members (what the organization setting "구성원 터미널 기록" saves), newest first. */
async function paintRecordings(body: HTMLElement, v: OrgView) {
  const box = h("div", { class: "card org-form" }, h("h2", {}, t("터미널 기록")));
  body.append(box);
  const list = h("div", {});
  let recs: OrgRec[] = [];
  /** ids (with the first matching line) of a text search over all recordings; null = no search active */
  let found: Map<string, string> | null = null;
  const member = h("select", {}, h("option", { value: "" }, t("모든 사용자"))) as HTMLSelectElement;
  const server = h("select", {}, h("option", { value: "" }, t("모든 서버"))) as HTMLSelectElement;
  const period = h("select", {}, ...[["", t("전체 기간")], ["1", t("오늘")], ["7", t("최근 7일")], ["30", t("최근 30일")]].map(([d, l]) => h("option", { value: d }, l))) as HTMLSelectElement;
  const q = h("input", { type: "search", placeholder: t("기록 본문에서 찾기 (Enter)"), style: "min-width:220px", onkeydown: (e: Event) => { if ((e as KeyboardEvent).key === "Enter") void searchBody(); } }) as HTMLInputElement;
  const info = h("span", { class: "hint" }, "");
  for (const el of [member, server, period]) el.addEventListener("change", () => paintTable());
  const bar = h("div", { class: "rotbar" }, member, server, period, q,
    h("button", { class: "btn small", onclick: () => void searchBody() }, t("본문 검색")),
    h("button", { class: "btn small ghost", onclick: () => { q.value = ""; found = null; paintTable(); } }, t("검색 해제")), info);
  box.append(bar, list);

  const searchBody = async () => {
    const text = q.value.trim();
    if (!text) { found = null; return paintTable(); }
    info.textContent = t("찾는 중…");
    try {
      const res = await api.org<{ hits: { id: string; line: string }[] }>("rec_search", { query: text });
      found = new Map(res.hits.map((x) => [x.id, x.line]));
    } catch (e) { info.textContent = ""; return void toast(errText(e), "err"); }
    paintTable();
  };

  const open = async (r: OrgRec) => {
    let res: { text: string; cut: boolean; started: number; member: string; server_name: string; source: string; cert_serial: number | null; ended: number | null };
    try { res = await api.org("rec_read", { id: r.id }); } catch (e) { return void toast(errText(e), "err"); }
    const needleBox = h("input", { type: "search", placeholder: t("이 기록 안에서 검색"), value: q.value.trim() }) as HTMLInputElement;
    const count = h("span", { class: "hint" }, "");
    const pre = h("div", { class: "mono sl-text", style: "max-height:50vh;overflow:auto;white-space:pre-wrap;word-break:break-all;margin:0;font-size:12.5px" });
    const paint = () => {
      clear(pre);
      const needle = needleBox.value.trim().toLowerCase();
      if (!res.text) { pre.append(t("(비어 있음)")); count.textContent = ""; return; }
      const lines = res.text.split("\n");
      let shown = 0;
      const frag = document.createDocumentFragment();
      for (const l of lines) {
        if (needle && !l.toLowerCase().includes(needle)) continue;
        shown++;
        const row = h("div", {});
        if (needle) { const k = l.toLowerCase().indexOf(needle); row.append(l.slice(0, k), h("mark", {}, l.slice(k, k + needle.length)), l.slice(k + needle.length)); } else row.append(l || " ");
        frag.append(row);
      }
      pre.append(frag);
      count.textContent = needle ? t("{0}줄 일치", shown) : t("{0}줄", lines.length);
    };
    needleBox.addEventListener("input", paint);
    paint();
    const pick = await modal(`${res.member} · ${res.server_name} · ${fmtDateTime(res.started)}`, h("div", { style: "min-width:min(720px,80vw)" },
      h("p", { class: "hint" }, [
        t("접속 주소: {0}", res.source || "-"),
        t("인증서 일련번호: {0}", res.cert_serial != null ? String(res.cert_serial) : "-"),
        res.ended != null ? t("끝: {0} ({1})", fmtDateTime(res.ended), recSpan(res)) : t("끝 기록 없음 — 아직 진행 중이거나 중간에 끊긴 기록입니다."),
      ].join(" · ")),
      res.cut ? h("p", { class: "hint" }, t("기록이 커서 앞부분만 보여 줍니다. ‘텍스트로 내보내기’에는 전체가 들어갑니다.")) : null,
      h("div", { class: "rotbar" }, needleBox, count), pre),
      [{ label: t("삭제"), kind: "danger" }, { label: t("복사"), kind: "ghost" }, { label: t("텍스트로 내보내기…"), kind: "ghost" }, { label: t("닫기"), kind: "primary" }]);
    if (pick === 1) return void (await copyText(res.text, t("기록을 복사했습니다")));
    if (pick === 2) return void (await exportRec(r));
    if (pick === 0) {
      if ((await modal(t("기록 삭제"), h("div", {}, t("이 기록을 삭제할까요? 되돌릴 수 없습니다.")), [{ label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" }])) !== 1) return;
      try { await api.org("rec_delete", { id: r.id }); } catch (e) { toast(errText(e), "err"); }
      await load();
    }
  };

  const exportRec = async (r: OrgRec) => {
    const i = await modal(t("텍스트로 내보내기"), h("div", {},
      h("p", {}, t("내보낸 파일은 암호화되지 않은 일반 텍스트입니다. 구성원 터미널에 나온 내용(서버가 보낸 비밀 값이 있었다면 그것도)이 그대로 들어 있으니 보관과 전달에 주의하세요.")),
      h("p", { class: "muted" }, t("파일 위치는 다음 창에서 고릅니다."))), [{ label: t("취소"), kind: "ghost" }, { label: t("내보내기"), kind: "primary" }]);
    if (i !== 1) return;
    try { const res = await api.org<{ saved: string | null }>("rec_export", { id: r.id }); if (res.saved) toast(t("저장했습니다: {0}", res.saved)); } catch (e) { toast(errText(e), "err"); }
  };

  const paintTable = () => {
    clear(list);
    const now = Math.floor(Date.now() / 1000);
    const days = Number(period.value || 0);
    const since = days === 1 ? Math.floor(new Date().setHours(0, 0, 0, 0) / 1000) : days ? now - days * 86_400 : 0; // "today" starts at local midnight
    const rows = recs.filter((r) => (!member.value || r.member === member.value) && (!server.value || r.server_id === server.value) && r.started >= since && (!found || found.has(r.id)));
    info.textContent = t("{0}개 / 전체 {1}개", rows.length, recs.length);
    if (!recs.length) {
      list.append(h("p", { class: "hint" }, v.settings.record_sessions
        ? t("아직 기록된 터미널이 없습니다. 구성원이 조직 서버에서 터미널을 열면 여기에 쌓입니다.")
        : t("기록이 꺼져 있습니다. 위쪽 '조직 설정' 탭의 '구성원 터미널 기록하기'를 켜고 저장하면, 그 뒤로 구성원이 연 터미널이 여기에 쌓입니다(이미 지나간 접속은 기록되지 않습니다).")));
      return;
    }
    if (!rows.length) return void list.append(h("p", { class: "hint" }, t("조건에 맞는 기록이 없습니다.")));
    const table = h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("시작"), t("길이"), t("사용자"), t("서버"), t("접속 주소"), t("크기")].map((x) => h("th", {}, x)))));
    const tb = h("tbody", {});
    for (const r of rows) {
      tb.append(h("tr", { class: "clickable", style: "cursor:pointer", onclick: () => void open(r) }, h("td", {}, fmtDateTime(r.started)), h("td", {}, recSpan(r)), h("td", {}, r.member || "-"), h("td", {}, r.server_name), h("td", {}, r.source || "-"), h("td", {}, `${Math.max(1, Math.round(r.bytes / 1024))} KB`)));
      const line = found?.get(r.id);
      if (line) tb.append(h("tr", {}, h("td", { colspan: "6", class: "hint mono", style: "padding-top:0" }, `↳ ${line}`)));
    }
    table.append(tb);
    list.append(table, h("p", { class: "hint" }, t("줄을 누르면 내용을 볼 수 있습니다. 기록은 {0}일 뒤 자동으로 지워집니다.", v.settings.record_days)));
  };

  const load = async () => {
    try { recs = (await api.org<{ recordings: OrgRec[] }>("rec_list")).recordings; } catch (e) { clear(list); return void list.append(h("p", { class: "err" }, errText(e))); }
    const keep = [member.value, server.value];
    const names = [...new Set(recs.map((r) => r.member).filter(Boolean))].sort();
    const servers = [...new Map(recs.map((r) => [r.server_id, r.server_name])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
    member.replaceChildren(h("option", { value: "" }, t("모든 사용자")), ...names.map((n) => h("option", { value: n }, n)));
    server.replaceChildren(h("option", { value: "" }, t("모든 서버")), ...servers.map(([id, name]) => h("option", { value: id }, name)));
    member.value = names.includes(keep[0]) ? keep[0] : "";
    server.value = servers.some(([id]) => id === keep[1]) ? keep[1] : "";
    paintTable();
  };
  await load();
}

type AuditEntry = { n: number; t: number; who: string; what: string; detail: string };
type AuditReport = { entries: number; ok: boolean; problem: string; recent: AuditEntry[]; rebased: AuditEntry | null };
const AUDIT_LABELS: Record<string, string> = {
  rec_view: "기록을 열람함", rec_search: "본문을 검색함", rec_export: "텍스트 파일로 내보냄", rec_delete: "기록을 삭제함",
  rec_delete_failed: "기록 삭제에 실패함", rec_prune: "보관 기간이 지나 자동 삭제됨", rec_policy: "기록 규칙을 바꿈", syslog_set: "감사 기록 전달 대상을 바꿈", audit_rebased: "감사 기록을 새로 시작함(이전 기록과 이어지지 않음)",
};

/** What the administrator did with the recordings and the recording rules, in a log that notices later edits. */
async function paintAudit(body: HTMLElement) {
  const box = h("div", { class: "card org-form" }, h("h2", {}, t("감사 기록")));
  body.append(box);
  let r: AuditReport;
  try { r = await api.org<AuditReport>("audit_report"); } catch (e) { return void box.append(h("p", { class: "err" }, errText(e))); }
  if (!r.ok) box.append(h("div", { class: "callout warn" }, t("감사 기록이 바뀐 흔적이 있습니다: {0}", r.problem)));
  // a new chain after a mismatch is healthy from then on, but what came before it is not in this file
  if (r.rebased) box.append(h("div", { class: "callout warn" }, t("{0}에 감사 기록이 이전 기록과 이어지지 않아 새로 시작했습니다. 그 이전 기록은 이 파일에 없습니다(옛 파일은 org-audit-*.jsonl.old 로 따로 남아 있을 수 있습니다). 사유: {1}", fmtDateTime(r.rebased.t), r.rebased.detail)));
  if (r.ok) box.append(h("p", { class: "hint" }, r.rebased
    ? t("{0}건 · 새로 시작한 뒤로는 이어짐 정상입니다.", r.entries)
    : t("{0}건 · 이어짐 정상: 중간에 고치거나 지운 흔적이 없습니다.", r.entries)));
  if (r.recent.length) {
    const tb = h("tbody", {});
    for (const e of r.recent) tb.append(h("tr", {}, h("td", {}, fmtDateTime(e.t)), h("td", {}, e.who), h("td", {}, t(AUDIT_LABELS[e.what] ?? e.what)), h("td", { class: "hint" }, e.detail)));
    box.append(h("div", { style: "max-height:260px;overflow:auto" }, h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("시각"), t("사람"), t("한 일"), t("상세 내용")].map((x) => h("th", {}, x)))), tb)));
  }
  box.append(h("p", { class: "hint" }, t("기록은 앞 항목과 해시로 이어져 있고, 끝 위치는 암호화된 조직 파일에도 적혀 있어 일부를 고치거나 끝을 잘라 내면 위 표시가 바뀝니다. 다만 조직 비밀번호를 아는 사람이 파일과 조직 파일을 함께 고치는 것까지는 막지 못합니다. 기록 본문을 검색한 글자는 남기지 않고 검색했다는 사실만 남깁니다.")));
}

/** The audit tab: what the administrator did (hash-chained), who signed in to the servers, and the latest certificates. */
function paintAuditTab(body: HTMLElement, v: OrgView) {
  void paintAudit(body);
  paintServerAccess(body, v);
  paintRecentIssued(body, v);
}

function paintRecentIssued(body: HTMLElement, v: OrgView) {
  const recent = [...v.issued].sort((a, b) => b.issued_at - a.issued_at).slice(0, 10);
  const box = h("div", { class: "card org-form" }, h("h2", {}, t("최근 발급한 인증서")));
  body.append(box);
  if (!recent.length) return void box.append(h("p", { class: "hint" }, t("아직 발급한 인증서가 없습니다. '서버' 탭의 '접속 확인'이 인증서를 한 번 만들어 봅니다.")));
  const tb = h("tbody", {});
  for (const c of recent) tb.append(h("tr", {}, h("td", {}, String(c.serial)), h("td", {}, c.username), h("td", {}, fmtDateTime(c.issued_at)), h("td", {}, fmtDateTime(c.valid_before)), h("td", {}, c.servers.join(", "))));
  box.append(
    h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("번호"), t("사용자"), t("발급"), t("만료 시각"), t("서버")].map((x) => h("th", {}, x)))), tb),
    h("p", { class: "hint" }, t("전체 목록은 '발급 기록' 탭에 있습니다. 서버의 sshd 로그에는 같은 키 ID 로 남아, 누가 언제 들어왔는지 맞춰 볼 수 있습니다.")));
}

function paintServerAccess(body: HTMLElement, v: OrgView) {
  const servers = v.servers.filter((s) => s.enrolled_at != null);
  if (!servers.length) return void body.append(h("div", { class: "card org-form" }, h("h2", {}, t("서버 접속 기록")), h("p", { class: "hint" }, t("조직에 설정된 서버가 아직 없습니다. '서버' 탭에서 서버를 설정하면 그 서버의 접속 기록을 볼 수 있습니다."))));
  const srv = h("select", {}, ...servers.map((s) => h("option", { value: s.id }, s.name))) as HTMLSelectElement;
  const days = h("select", {}, ...[[1, t("1일")], [7, t("7일")], [30, t("30일")], [90, t("90일")]].map(([d, l]) => h("option", { value: String(d), selected: d === 7 }, String(l)))) as HTMLSelectElement;
  const who = h("select", {}, h("option", { value: "" }, t("모든 사용자")), ...v.members.filter((m) => m.role !== "root").map((m) => h("option", { value: m.username }, m.username))) as HTMLSelectElement;
  const out = h("div", {});
  let last: OrgSession[] = [];
  const draw = () => {
    clear(out);
    const rows = last.filter((x) => !who.value || x.account === who.value);
    if (!rows.length) return void out.append(h("p", { class: "hint" }, last.length ? t("선택한 사용자의 기록이 없습니다.") : t("이 기간에 조직 인증서로 접속한 기록이 없습니다.")));
    const table = h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("접속 시작"), t("끝"), t("사용자"), t("접속한 주소"), t("인증서")].map((x) => h("th", {}, x)))));
    const tb = h("tbody", {});
    for (const x of rows) {
      tb.append(h("tr", {},
        h("td", {}, fmtDateTime(x.at)),
        h("td", {}, x.ended_at ? fmtDateTime(x.ended_at) : h("span", { class: "hint" }, t("기록 없음(접속 중일 수 있음)"))),
        h("td", {}, x.account), h("td", {}, x.from), h("td", {}, h("code", {}, x.serial != null ? `#${x.serial} ${x.key_id}` : x.key_id))));
    }
    table.append(tb);
    out.append(table);
  };
  who.addEventListener("change", draw);
  const load = h("button", { class: "btn primary", onclick: busy(async () => {
    const name = srv.selectedOptions[0]?.textContent ?? "";
    try {
      const r = await withSudo(name, (s) => api.org<{ sessions: OrgSession[]; other: number }>("sessions", { server_id: srv.value, days: Number(days.value), ...s }));
      if (!r) return;
      last = r.sessions;
      draw();
      if (r.other) toast(t("이 조직이 아닌 인증서로 접속한 {0}건은 표시하지 않았습니다", r.other));
    } catch (e) { toast(errText(e), "err"); }
  }) }, t("기록 불러오기"));
  body.append(h("div", { class: "card org-form" },
    h("h2", {}, t("서버 접속 기록")),
    h("p", { class: "hint" }, t("'세션 기록' 탭의 터미널 기록(터미널에 나온 내용)과 다른 것입니다. 서버가 남긴 로그에서 조직 인증서로 접속한 시각·사용자·주소만 보여 줍니다.")),
    h("div", { class: "org-bar" }, field(t("서버"), srv), field(t("기간"), days), field(t("사용자"), who), load),
    out,
    h("p", { class: "hint" }, t("서버의 로그(journald 또는 /var/log/auth.log)에서 읽어 오므로 서버가 로그를 보관하는 기간까지만 보입니다. 서버의 관리자 권한(sudo)이 필요하며, 이 기록은 조직 파일에 저장하지 않습니다. 접속 시각은 서버가 남긴 그대로입니다."))));
}

function paintLog(body: HTMLElement, v: OrgView) {
  if (!v.issued.length) return void body.append(h("p", { class: "hint" }, t("아직 발급한 인증서가 없습니다. '서버' 탭의 '접속 확인'이 인증서를 한 번 만들어 봅니다.")));
  const table = h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("번호"), t("사용자"), t("발급"), t("만료 시각"), t("서버"), t("키 ID")].map((x) => h("th", {}, x)))));
  const tb = h("tbody", {});
  for (const c of v.issued) tb.append(h("tr", {}, h("td", {}, String(c.serial)), h("td", {}, c.username), h("td", {}, fmtDateTime(c.issued_at)), h("td", {}, fmtDateTime(c.valid_before)), h("td", {}, c.servers.join(", ")), h("td", {}, h("code", {}, c.key_id))));
  table.append(tb);
  body.append(table, h("p", { class: "hint" }, t("서버의 sshd 로그에는 같은 키 ID 로 남아, 누가 언제 들어왔는지 이 기록과 맞춰 볼 수 있습니다.")));
}

function paintFile(body: HTMLElement, v: OrgView) {
  body.append(
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 CA")),
      h("p", { class: "hint" }, t("이 조직의 인증서를 발급하는 열쇠의 공개키입니다. 서버는 이것을 믿도록 설정되어, 이 CA 가 서명한 인증서만 받아 줍니다. 비밀키는 조직 파일 안에만 있습니다.")),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("지문")), h("code", { class: "v" }, v.ca_fingerprint), h("button", { class: "btn small", onclick: () => void copyText(v.ca_fingerprint) }, t("복사"))),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("공개키")), h("code", { class: "v" }, v.ca_public), h("button", { class: "btn small", onclick: () => void copyText(v.ca_public) }, t("복사"))),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("파일")), h("code", { class: "v" }, v.path))),
    h("div", { class: "card org-form" },
      h("h2", {}, t("백업")),
      h("p", { class: "hint" }, t("조직은 금고의 백업 파일에 들어갑니다. 설정의 '백업 파일 만들기'에서 '조직 포함'을 켜세요. CA 키를 잃으면 모든 서버를 다시 설정해야 합니다.")),
      h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: () => window.dispatchEvent(new CustomEvent("ess-goto", { detail: "settings" })) }, t("설정에서 백업하기")))));
}
