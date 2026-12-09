// "조직" page (beta build only): create the organization on this PC, see the pyramid (root → sub-admins →
// users), register servers, decide who may reach which server, read the certificate log and keep a backup.
// The PC that shows this page is the host: its root administrator does everything here.

import { api, errText, type AffectedServer, type Overview, type OrgAccess, type OrgGrant, type OrgMember, type OrgNewMember, type OrgServerView, type OrgSync, type OrgView } from "./api";
import { clear, copyText, field, fmtDate, fmtDateTime, h, modal, strengthHint, toast } from "./util";
import { t } from "./i18n";
import { memberStatus, paintMember } from "./orgmember";

type Tab = "members" | "servers" | "grants" | "link" | "sessions" | "log" | "settings";
let tab: Tab = "members";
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

const ROLE: Record<string, string> = { root: "root", subadmin: "부관리자", user: "사용자" };
const roleText = (r: string) => t(ROLE[r] ?? r);

type Sudo = { sudo_password?: string | null; use_login_password?: boolean };

/** Run a server operation; when the server wants a sudo password, ask for it once and try again. */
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
    // No organization file here: this PC is either about to become a host or a member's PC.
    let m;
    try { m = await memberStatus(); } catch (e) { page.append(h("h1", {}, t("🏢 조직")), h("p", { class: "err" }, errText(e))); return; }
    if (m.configured || entry === "member") return void (await paintMember(page, m, repaint, openServer, m.configured ? null : () => { entry = "choose"; void repaint(); }));
    if (entry === "create") return void paintCreate(page, repaint, () => { entry = "choose"; void repaint(); });
    return void paintChoose(page, repaint);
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

let entry: "choose" | "create" | "member" = "choose";

function paintChoose(page: HTMLElement, repaint: () => Promise<void>) {
  page.append(h("h1", {}, t("🏢 조직")), h("div", { class: "sub" }, t("이 PC 는 어떤 역할로 쓰나요?")));
  const card = (title: string, text: string, label: string, go: () => void) => h("div", { class: "card org-form" }, h("h2", {}, title), h("p", { class: "hint" }, text), h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: go }, label)));
  page.append(
    card(t("조직 관리자 (호스트)"), t("이 PC 에 조직을 만들고, 사람마다 서버에 접속할 권한을 주고 거둡니다. 구성원은 이 PC 에 접속해 인증서를 받습니다."), t("새 조직 만들기"), () => { entry = "create"; void repaint(); }),
    card(t("조직 구성원"), t("관리자가 만든 조직에 로그인해서, 허락받은 서버에 인증서로 접속합니다. 관리자에게서 호스트 주소·지문·사용자 이름·처음 비밀번호를 받아야 합니다."), t("조직에 로그인하기"), () => { entry = "member"; void repaint(); }),
  );
}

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
  const pw = h("input", { type: "password", autocomplete: "new-password" });
  const pw2 = h("input", { type: "password", autocomplete: "new-password" });
  const hint = h("span", { class: "hint" });
  pw.addEventListener("input", () => { hint.textContent = strengthHint(pw.value, 10); });
  const go = h("button", { class: "btn primary", onclick: async () => {
    if (pw.value !== pw2.value) return toast(t("비밀번호 확인이 다릅니다"), "err");
    go.disabled = true;
    try {
      const r = await api.org<{ recovery_key: string }>("create", { name: name.value, root_username: user.value.trim(), password: pw.value });
      await showRecovery(r.recovery_key);
      await repaint();
    } catch (e) {
      toast(errText(e), "err");
      go.disabled = false;
    }
  } }, t("조직 만들기"));
  const restore = h("button", { class: "btn", onclick: async () => {
    const p = h("input", { type: "password", autocomplete: "off" });
    const pick = await modal(t("백업에서 복원"), h("div", {}, h("p", { class: "hint" }, t("조직 백업 파일(.essorg)을 고르고, 그 조직 파일의 비밀번호를 입력합니다.")), field(t("조직 파일 비밀번호"), p)), [{ label: t("취소"), kind: "ghost" }, { label: t("파일 고르기"), kind: "primary" }]);
    if (pick !== 1 || !p.value) return;
    try {
      const r = await api.org<{ path: string | null }>("backup_import", { password: p.value });
      if (r.path) { toast(t("복원했습니다")); await repaint(); }
    } catch (e) { toast(errText(e), "err"); }
  } }, t("백업 파일에서 복원"));
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, t("조직 만들기")),
    field(t("조직 이름"), name),
    field(t("나(root)의 사용자 이름"), user, t("조직의 최고 관리자입니다. 'root' 같은 시스템 이름은 쓸 수 없습니다.")),
    field(t("조직 파일 비밀번호"), pw, undefined), hint,
    field(t("비밀번호 확인"), pw2),
    h("p", { class: "hint" }, t("조직 파일은 금고와 같은 방식으로 암호화됩니다. 이 비밀번호는 금고 비밀번호와 별개이고, 잃어버리면 만들 때 보여 주는 복구 키가 필요합니다.")),
    h("div", { class: "actions" }, go, restore, back ? h("button", { class: "btn ghost", onclick: back }, t("뒤로")) : null)));
}

async function showRecovery(key: string) {
  const saved = h("input", { type: "checkbox", id: "org-saved" });
  const body = h("div", {},
    h("p", {}, t("복구 키입니다. 조직 파일 비밀번호를 잊었을 때만 쓰며, 지금 한 번만 보여 줍니다. 안전한 곳에 적어 두세요.")),
    h("pre", { class: "org-secret" }, key),
    h("label", { class: "check" }, saved, " ", t("복구 키를 안전한 곳에 보관했습니다")));
  await modal(t("복구 키"), body, [
    { label: t("복사"), kind: "ghost", run: () => { void copyText(key); return false; } },
    { label: t("확인"), kind: "primary", run: () => { if (!saved.checked) { toast(t("보관했는지 확인해 주세요"), "err"); return false; } } },
  ]);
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
  const rec = h("button", { class: "btn ghost", onclick: async () => {
    const k = h("input", { type: "text", spellcheck: false, autocomplete: "off" });
    const n = h("input", { type: "password", autocomplete: "new-password" });
    const pick = await modal(t("복구 키로 열기"), h("div", {}, field(t("복구 키"), k), field(t("새 조직 파일 비밀번호"), n)), [{ label: t("취소"), kind: "ghost" }, { label: t("열기"), kind: "primary" }]);
    if (pick !== 1) return;
    try { await api.org("unlock_recovery", { recovery_key: k.value.trim(), new_password: n.value }); await repaint(); } catch (e) { toast(errText(e), "err"); }
  } }, t("비밀번호를 잊었습니다"));
  page.append(h("div", { class: "card org-form" }, h("h2", {}, t("조직 파일 열기")), field(t("조직 파일 비밀번호"), pw), h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: () => void open() }, t("열기")), rec)));
  pw.focus();
}

// ---------------------------------------------------------------------------------------------------------

function paintMain(page: HTMLElement, ov: Overview, repaint: () => Promise<void>) {
  const v = view!;
  const titles: Record<Tab, string> = { members: t("구성원"), servers: t("서버"), grants: t("접속 권한"), link: t("구성원 접속"), sessions: t("세션 기록"), log: t("발급 기록"), settings: t("조직 설정") };
  page.append(h("div", { class: "org-head" },
    h("div", {}, h("h1", {}, `🏢 ${v.name} · ${titles[tab]}`), h("div", { class: "sub" }, t("구성원 {0}명 · 서버 {1}대 · 권한 {2}개", v.members.length, v.servers.length, v.grants.length)))));
  if (v.backup_warning) page.append(h("div", { class: "org-warn" }, v.backup_warning, " ", h("button", { class: "btn", onclick: () => goTab("settings") }, t("백업하러 가기"))));
  const body = h("div", { class: "org-body" });
  page.append(body);
  if (tab === "members") paintMembers(body, v, repaint);
  else if (tab === "servers") paintServers(body, v, ov, repaint);
  else if (tab === "grants") paintGrants(body, v, repaint);
  else if (tab === "link") void paintLink(body);
  else if (tab === "sessions") paintSessions(body, v);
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
      field(t("기본 비밀번호"), pw), hint,
      h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: async () => {
        try { await api.org("settings_set", { default_password: pw.value }); toast(t("저장했습니다")); await repaint(); } catch (e) { toast(errText(e), "err"); }
      } }, t("저장")))),
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 OTP")),
      h("p", { class: "hint" }, t("켜면 그 순간부터 로그인할 때 인증 앱(Google Authenticator)의 6자리 코드가 필요합니다. 구성원은 다음 로그인 때 QR 코드로 인증 앱을 등록합니다. 꺼 두면 이름과 비밀번호만으로 로그인합니다.")),
      h("label", { class: "check" }, otp, " ", t("조직 OTP 사용")),
      h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: async () => {
        try { await api.org("settings_set", { otp_required: otp.checked }); toast(otp.checked ? t("OTP 를 켰습니다") : t("OTP 를 껐습니다")); await repaint(); } catch (e) { toast(errText(e), "err"); }
      } }, t("저장")))));
  // the organization file itself: CA, backup, its password
  paintFile(body, v, repaint);
  body.append(
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 닫기")),
      h("p", { class: "hint" }, t("조직 파일을 닫습니다. 구성원 접속이 꺼지고 로그인해 있던 구성원도 모두 끊깁니다. 다시 열려면 조직 파일 비밀번호가 필요합니다. 구성원 접속을 켜 둔 동안에는 금고를 잠가도 조직 파일이 열려 있습니다(접속이 끊기지 않도록). 구성원 접속이 꺼져 있으면 금고를 잠글 때 같이 닫힙니다.")),
      h("div", { class: "actions" }, h("button", { class: "btn", onclick: async () => { await api.org("lock"); await repaint(); } }, t("🔒 조직 닫기")))),
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 해체")),
      h("p", { class: "hint" }, t("모든 서버에서 구성원 접속 권한과 조직 인증서 신뢰 설정을 풀고, 조직 파일을 지웁니다. 되돌릴 수 없습니다. 지우기 전에 받아 둔 백업 파일은 그대로 남습니다.")),
      h("div", { class: "actions" }, h("button", { class: "btn danger", onclick: () => void dissolveFlow(v, repaint) }, t("조직 해체…")))));
}

async function dissolveFlow(v: OrgView, repaint: () => Promise<void>) {
  const typed = h("input", { type: "text", autocomplete: "off", spellcheck: false });
  const pick = await modal(t("조직 해체"), h("div", {}, h("p", { class: "err" }, t("'{0}' 조직을 해체합니다. 서버 {1}대에서 접속 권한과 조직 설정을 풀고, 조직 파일을 지웁니다. 되돌릴 수 없습니다.", v.name, v.servers.length)), field(t("확인을 위해 조직 이름을 그대로 입력하세요"), typed)), [{ label: t("취소"), kind: "ghost" }, { label: t("해체"), kind: "danger" }]);
  if (pick !== 1) return;
  if (typed.value.trim() !== v.name) return toast(t("조직 이름이 다릅니다"), "err");
  try {
    for (const s of v.servers) {
      if (!(await dropServer(s))) return toast(t("서버 '{0}' 을 빼지 못해 해체를 멈췄습니다. 그 서버를 정리한 뒤 다시 하세요.", s.name), "err");
    }
    await api.org("dissolve");
    toast(t("조직을 해체했습니다"));
    entry = "choose";
  } catch (e) { toast(errText(e), "err"); }
  await repaint();
}

type LinkStatus = { port: number; enabled: boolean; listening: string | null; fingerprint: string; ips: string[] };

/** The host's door for members' PCs: switch it on, read out the address and fingerprint to each member. */
async function paintLink(body: HTMLElement) {
  const box = h("div", { class: "card org-form" }, h("div", { class: "hint" }, t("불러오는 중…")));
  body.append(box);
  const draw = async () => {
    let l: LinkStatus;
    try { l = await api.org<LinkStatus>("link_status"); } catch (e) { clear(box); box.append(h("p", { class: "err" }, errText(e))); return; }
    clear(box);
    const row = (label: string, value: string) => h("div", { class: "org-kv" }, h("span", { class: "k" }, label), h("code", { class: "v" }, value), h("button", { class: "btn small", onclick: () => void copyText(value) }, t("복사")));
    const port = h("input", { type: "number", min: "1024", max: "65535", value: String(l.port), style: "width:7em" }) as HTMLInputElement;
    const act = async (op: "link_start" | "link_stop") => {
      try { await api.org(op, { port: Number(port.value) }); await draw(); } catch (e) { toast(errText(e), "err"); }
    };
    box.append(
      h("h2", {}, t("구성원 접속")),
      h("p", { class: "hint" }, t("켜 두면 구성원이 자기 PC 에서 이 PC 로 로그인해 접속 인증서를 받을 수 있습니다. 조직 파일이 열려 있고 이 프로그램이 켜져 있는 동안에만 받습니다. 금고를 잠가도(직접 잠그기·자동 잠금·화면 잠금) 켜 둔 동안은 구성원 접속이 끊기지 않으며, 그동안 이 PC 에서 조직을 관리하는 화면은 금고를 열어야 쓸 수 있습니다. 완전히 멈추려면 '끄기'나 '조직 닫기'를 하세요. 방화벽에서 이 포트의 접속을 허용해야 할 수 있습니다.")),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("상태")), h("span", { class: `pill ${l.listening ? "ok" : "warn"}` }, l.listening ? t("켜짐 ({0})", l.listening) : t("꺼짐"))),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("포트")), port),
      h("div", { class: "actions" }, l.listening ? h("button", { class: "btn", onclick: () => void act("link_stop") }, t("끄기")) : null, h("button", { class: "btn primary", onclick: () => void act("link_start") }, l.listening ? t("포트 바꿔 다시 켜기") : t("켜기"))),
      h("h3", {}, t("구성원에게 알려 줄 것")),
      ...(l.ips.length ? l.ips.map((ip) => row(t("호스트 주소"), `${ip}:${l.port}`)) : [h("div", { class: "hint" }, t("이 PC 의 주소를 알아내지 못했습니다. 직접 알려 주세요."))]),
      row(t("호스트 지문"), l.fingerprint),
      h("p", { class: "hint" }, t("구성원은 지문을 입력하지 않습니다. 처음 연결한 호스트의 지문을 기억해 두고, 이후 같은 호스트일 때만 연결합니다. 참고용으로 보여 드립니다.")));
  };
  await draw();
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
  const todo = affected.filter((a) => view?.servers.find((s) => s.id === a.id)?.enrolled_at != null);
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

function memberRow(m: OrgMember, repaint: () => Promise<void>, depth: number, all: OrgMember[]): HTMLElement {
  const pills: HTMLElement[] = [h("span", { class: `pill role-${m.role}` }, roleText(m.role))];
  if (m.disabled) pills.push(h("span", { class: "pill bad" }, t("비활성")));
  if (m.role !== "root" && !m.totp_enrolled) pills.push(h("span", { class: "pill warn", title: t("본인이 인증 앱에 등록하는 단계가 아직 없는 상태입니다") }, t("2단계 미등록")));
  if (m.must_change_password) pills.push(h("span", { class: "pill warn" }, t("처음 비밀번호")));
  const act = (label: string, fn: () => Promise<void>, kind = "") => h("button", { class: `btn small ${kind}`, onclick: async () => { try { await fn(); } catch (e) { toast(errText(e), "err"); } } }, label);
  const actions: HTMLElement[] = [];
  if (m.role !== "root") {
    actions.push(act(m.disabled ? t("활성화") : t("비활성화"), async () => {
      const r = await api.org<{ affected: AffectedServer[] }>("set_disabled", { id: m.id, disabled: !m.disabled });
      await bringInLine(r.affected, repaint, m.username, m.disabled ? "enable" : "disable");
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
        const sel = h("select", {}, ...parents.map((p) => h("option", { value: p.id }, `${p.username} (${roleText(p.role)})`))) as HTMLSelectElement;
        const pick = await modal(t("사용자 옮기기"), field(t("새 상위"), sel), [{ label: t("취소"), kind: "ghost" }, { label: t("옮기기"), kind: "primary" }]);
        if (pick !== 1) return;
        await api.org("move_user", { id: m.id, new_parent: sel.value });
        await repaint();
      }));
    }
    actions.push(act(t("삭제"), async () => {
      const pick = await modal(t("구성원 삭제"), h("p", {}, t("{0} 님을 조직에서 지웁니다. 맡은 서버에서 이 사람의 계정을 잠그고 실행 중인 접속을 끊습니다(서버마다 sudo 비밀번호를 물을 수 있습니다). 이전에 받아 둔 백업 파일은 그 시점의 구성원 정보를 그대로 담고 있으니, 필요 없다면 지우세요.", m.username)), [{ label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" }]);
      if (pick !== 1) return;
      const r = await api.org<{ affected: AffectedServer[] }>("remove_member", { id: m.id });
      await bringInLine(r.affected, repaint, m.username, "remove");
    }, "danger"));
  }
  return h("div", { class: `org-member depth-${depth} ${m.disabled ? "off" : ""}`, "data-user": m.username },
    h("span", { class: "org-name" }, m.username), ...pills, m.last_login ? h("span", { class: "hint" }, t("마지막 로그인 {0}", fmtDateTime(m.last_login))) : null,
    h("span", { class: "spacer" }), ...actions);
}

function paintMembers(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  const root = v.members.find((m) => m.role === "root")!;
  const subs = v.members.filter((m) => m.role === "subadmin");
  const usersOf = (id: string) => v.members.filter((m) => m.role === "user" && m.parent === id);
  const add = async (role: "subadmin" | "user") => {
    if (!v.settings.default_password_set) {
      const go = await modal(t("먼저 기본 비밀번호를 정하세요"), h("p", {}, t("새 구성원이 처음 로그인할 때 쓸 '사용자 기본 비밀번호'를 조직 설정에서 먼저 정해야 합니다.")), [{ label: t("취소"), kind: "ghost" }, { label: t("조직 설정으로 가기"), kind: "primary" }]);
      if (go === 1) goTab("settings");
      return;
    }
    const name = h("input", { type: "text", maxlength: "31", spellcheck: false, placeholder: t("영문 소문자로 시작, 2~31자") });
    const parent = h("select", {}, h("option", { value: root.id }, `${root.username} (root)`), ...subs.map((s) => h("option", { value: s.id }, `${s.username} (${t("부관리자")})`))) as HTMLSelectElement;
    const fields = [field(t("사용자 이름"), name, t("서버에서 이 이름으로 계정이 만들어집니다. 영문 소문자·숫자·_·- 만 쓰며, 만든 뒤에는 바꿀 수 없습니다."))];
    if (role === "user") fields.push(field(t("속할 곳"), parent));
    const pick = await modal(role === "subadmin" ? t("부관리자 추가") : t("사용자 추가"), h("div", {}, ...fields), [{ label: t("취소"), kind: "ghost" }, { label: t("추가"), kind: "primary" }]);
    if (pick !== 1) return;
    try {
      const m = await api.org<OrgNewMember>("add_member", { role, username: name.value.trim(), parent_id: role === "user" ? parent.value : null });
      await repaint();
      await showNewMember(m, t("새 구성원"));
    } catch (e) { toast(errText(e), "err"); }
  };
  body.append(h("div", { class: "org-bar" }, h("button", { class: "btn primary", onclick: () => void add("subadmin") }, t("＋ 부관리자")), h("button", { class: "btn primary", onclick: () => void add("user") }, t("＋ 사용자"))));
  const tree = h("div", { class: "org-tree" });
  tree.append(memberRow(root, repaint, 0, v.members));
  for (const u of usersOf(root.id)) tree.append(memberRow(u, repaint, 1, v.members));
  for (const s of subs) {
    tree.append(memberRow(s, repaint, 1, v.members));
    for (const u of usersOf(s.id)) tree.append(memberRow(u, repaint, 2, v.members));
  }
  body.append(tree);
  if (v.retired_usernames.length) {
    const release = async (name: string) => {
      const pick = await modal(t("'{0}' 이름 다시 쓰기", name), h("div", {},
        h("p", {}, t("이 이름으로 있던 구성원의 서버 계정과 그 안의 파일이 서버에 남아 있을 수 있습니다. 같은 이름의 새 구성원은 그 계정을 이어받으므로, 예전 파일을 볼 수 있게 됩니다. 필요하면 먼저 서버에서 그 계정과 파일을 정리하세요."))),
        [{ label: t("취소"), kind: "ghost" }, { label: t("다시 쓸 수 있게 풀기"), kind: "danger" }]);
      if (pick !== 1) return;
      try { await api.org("release_name", { username: name }); toast(t("'{0}' 이름을 다시 쓸 수 있습니다", name)); await repaint(); } catch (e) { toast(errText(e), "err"); }
    };
    body.append(h("div", { class: "card" },
      h("h3", {}, t("예전에 쓰던 이름")),
      h("p", { class: "hint" }, t("삭제한 구성원의 이름은 서버에 남은 계정과 파일을 보호하려고 그냥은 다시 쓸 수 없습니다. 시험용이거나 서버를 정리했다면 풀 수 있습니다.")),
      h("div", { class: "org-pick" }, ...v.retired_usernames.map((n) => h("span", { class: "pill" }, n, " ", h("button", { class: "btn small", onclick: () => void release(n) }, t("다시 쓰기")))))));
  }
  body.append(h("p", { class: "hint" }, t("root 는 모든 서버에 들어갈 수 있고, 부관리자는 자기 아래 사용자만 관리합니다(이 베타에서는 부관리자 본인이 로그인하는 화면이 없어, 관리는 root 인 이 PC 에서 합니다). 사용자는 맡은 서버에만 접속합니다.")));
}

// ---------------------------------------------------------------------------------------------------------

function reportSync(r: OrgSync) {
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
    r.released?.length ? h("p", { class: "hint" }, t("이제 다시 쓸 수 있는 이름: {0}", r.released.join(", "))) : null),
    [{ label: t("확인"), kind: "primary" }]);
}

async function syncServer(srv: OrgServerView, repaint: () => Promise<void>) {
  try {
    const r = await withSudo(srv.name, (s) => api.org<OrgSync>("sync", { server_id: srv.id, ...s }));
    if (r) {
      if (r.in_line && !r.leftovers?.length) toast(r.released?.length ? t("서버와 같습니다. 이제 다시 쓸 수 있는 이름: {0}", r.released.join(", ")) : t("이미 서버와 같습니다"));
      else if (!r.in_line) reportSync(r);
      if (r.leftovers?.length) {
        const p = await offerCleanup(srv, r.leftovers);
        if (p) reportPurge(p);
      } else if (r.released?.length && !r.in_line) toast(t("이제 다시 쓸 수 있는 이름: {0}", r.released.join(", ")));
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

function paintServers(body: HTMLElement, v: OrgView, ov: Overview, repaint: () => Promise<void>) {
  const used = new Set(v.servers.map((s) => s.vault_server_id));
  const candidates = ov.servers.filter((s) => !used.has(s.id) && !s.jump_only && !s.id.startsWith("org:"));
  body.append(h("div", { class: "org-bar" }, h("button", { class: "btn primary", disabled: candidates.length === 0, title: candidates.length ? t("금고의 서버 목록에서 조직에 넣을 서버를 고릅니다") : t("금고에 등록된 서버가 모두 조직에 들어 있거나, 서버가 없습니다"), onclick: async () => {
    const boxes = candidates.map((s) => ({ s, box: h("input", { type: "checkbox" }) as HTMLInputElement }));
    const all = h("input", { type: "checkbox", onchange: (e: Event) => boxes.forEach((b) => { b.box.checked = (e.target as HTMLInputElement).checked; }) });
    const list = h("div", { class: "org-pick" }, ...boxes.map((b) => h("label", { class: "check" }, b.box, " ", `${b.s.name} (${b.s.user}@${b.s.host})`)));
    const pick = await modal(t("서버 목록 가져오기"), h("div", {}, h("p", { class: "hint" }, t("금고에 있는 서버 중 조직에 넣을 것을 고르세요. 그 서버로 접속하는 계정(과 sudo)이 이 조직의 서버 관리를 맡습니다. 키·비밀번호는 금고 밖으로 나가지 않습니다.")), h("label", { class: "check" }, all, " ", t("모두 선택")), list), [{ label: t("취소"), kind: "ghost" }, { label: t("가져오기"), kind: "primary" }]);
    if (pick !== 1) return;
    let n = 0;
    const failed: string[] = [];
    for (const b of boxes.filter((x) => x.box.checked)) {
      try { await api.org("add_server", { vault_server_id: b.s.id }); n++; } catch (e) { failed.push(`${b.s.name}: ${errText(e)}`); }
    }
    if (failed.length) toast(failed.join("\n"), "err"); else if (n) toast(t("서버 {0}대를 가져왔습니다", n));
    await repaint();
  } }, t("🔄 서버 목록 가져오기"))));
  if (!v.servers.length) body.append(h("p", { class: "hint" }, t("아직 조직에 서버가 없습니다. '서버 목록 가져오기'로 서버를 넣고, '서버 준비'로 이 조직의 인증서를 믿도록 만든 뒤 접속 권한을 줍니다.")));
  for (const s of v.servers) {
    const differs = s.wanted.join() !== s.installed.join();
    const enrolled = s.enrolled_at !== null;
    const act = (label: string, fn: () => Promise<void>, kind = "", title = "") => h("button", { class: `btn small ${kind}`, title, onclick: async () => { try { await fn(); } catch (e) { toast(errText(e), "err"); } } }, label);
    const actions: HTMLElement[] = [];
    actions.push(act(enrolled ? t("서버 인증서 갱신") : t("서버 준비"), async () => {
      const pick = await modal(t("서버 준비"), h("div", {}, h("p", {}, t("{0} 서버가 이 조직의 인증서를 믿도록 설정합니다.", s.name)), h("ul", { class: "org-list" }, h("li", {}, t("CA 공개키 파일(/etc/ssh/ess_ca.pub)과 접속 허용 목록 폴더(/etc/ssh/auth_principals)를 만듭니다")), h("li", {}, t("sshd 설정(00-ess.conf)에 두 줄을 더합니다")), h("li", {}, t("기존 키·비밀번호 로그인은 그대로입니다"))), h("p", { class: "hint" }, t("바꾸기 전에 백업하고, 바꾼 뒤 새로 접속해 보아 성공해야만 확정합니다. 실패하면 되돌리고, 연결이 끊겨도 서버가 약 90초 뒤 스스로 되돌립니다."))), [{ label: t("취소"), kind: "ghost" }, { label: t("준비"), kind: "primary" }]);
      if (pick !== 1) return;
      const rep = await withSudo(s.name, (sd) => api.org<{ outcome: string; detail: string }>("enroll", { server_id: s.id, ...sd }), (r) => (r.outcome === "not_applied" ? r.detail : null));
      if (rep) toast(rep.detail, rep.outcome === "applied" ? "ok" : "err");
      await repaint();
    }, enrolled ? "" : "primary", enrolled ? t("서버가 조직 인증서를 믿는 설정을 처음부터 다시 합니다. 설정이 지워졌거나 문제가 있을 때만 쓰세요") : t("이 서버가 조직이 발급한 인증서로 로그인을 받아 주도록 설정합니다. 서버를 조직에 넣은 뒤 한 번만 하면 됩니다")));
    if (enrolled) actions.push(act(t("접속 권한 동기화"), () => syncServer(s, repaint), differs ? "primary" : "", t("이 서버에 실제로 설치된 접속 권한을 조직의 접속 권한 설정과 같게 맞춥니다. 권한을 주거나 거둘 때는 자동으로 하므로, 서버가 다르다고 표시될 때 누르세요")));
    if (enrolled && s.installed.length) actions.push(act(t("접속 확인"), async () => {
      const sel = h("select", {}, ...s.installed.map((u) => h("option", { value: v.members.find((m) => m.username === u)?.id ?? "" }, u))) as HTMLSelectElement;
      const pick = await modal(t("접속 확인"), h("div", {}, h("p", { class: "hint" }, t("그 사용자 이름으로 5분짜리 인증서를 만들어 서버에 실제로 접속해 보고, 곧바로 끊습니다. 발급 기록에 남습니다.")), field(t("사용자"), sel)), [{ label: t("취소"), kind: "ghost" }, { label: t("확인"), kind: "primary" }]);
      if (pick !== 1) return;
      const r = await api.org<{ ok: boolean; message: string }>("check", { user_id: sel.value, server_id: s.id });
      toast(r.message, r.ok ? "ok" : "err");
      await repaint();
    }));
    actions.push(act(t("조직에서 제외"), async () => {
      const pick = await modal(t("조직에서 제외"), h("p", {}, t("{0} 서버를 조직에서 제외합니다. 먼저 이 조직이 설치한 접속 권한을 서버에서 회수하고, 서버가 조직 인증서를 믿는 설정도 풀어 줍니다. 서버 자체는 지워지지 않고 금고에 그대로 있습니다.", s.name)), [{ label: t("취소"), kind: "ghost" }, { label: t("제외"), kind: "danger" }]);
      if (pick !== 1) return;
      await dropServer(s);
      await repaint();
    }, "danger"));
    body.append(h("div", { class: "org-server", "data-server": s.name },
      h("div", { class: "org-srow" }, h("b", {}, s.name), h("span", { class: "hint" }, `${s.host}:${s.port}`),
        enrolled ? h("span", { class: "pill ok" }, t("준비됨 {0}", fmtDate(s.enrolled_at!))) : h("span", { class: "pill warn", title: t("'서버 준비'를 눌러야 구성원이 접속할 수 있습니다") }, t("준비 전")),
        differs && enrolled ? h("span", { class: "pill warn", title: t("조직의 접속 권한 설정과 서버가 다릅니다. '접속 권한 동기화'를 누르세요") }, t("서버와 다름")) : null, h("span", { class: "spacer" }), ...actions),
      h("div", { class: "hint" }, s.installed.length ? t("접속할 수 있는 구성원: {0}", s.installed.join(", ")) : t("아직 이 서버에 접속할 수 있는 구성원이 없습니다. '접속 권한'에서 추가하세요."), differs && s.wanted.length ? ` · ${t("조직 기준: {0}", s.wanted.join(", "))}` : "")));
  }
}

// ---------------------------------------------------------------------------------------------------------

const EXPIRY: [string, number][] = [[t("기한 없음"), 0], [t("1일"), 1], [t("7일"), 7], [t("30일"), 30], [t("90일"), 90]];

function paintGrants(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  const users = v.members.filter((m) => m.role !== "root" && !m.disabled);
  const servers = v.servers;
  const user = h("select", {}, ...users.map((m) => h("option", { value: m.id }, `${m.username} (${roleText(m.role)})`))) as HTMLSelectElement;
  const srv = h("select", {}, ...servers.map((s) => h("option", { value: s.id }, s.name))) as HTMLSelectElement;
  const exp = h("select", {}, ...EXPIRY.map(([l, d]) => h("option", { value: String(d) }, l))) as HTMLSelectElement;
  const perm = h("select", {}, h("option", { value: "none" }, t("일반 (sudo 없음)")), h("option", { value: "sudo" }, t("sudo 허용"))) as HTMLSelectElement;
  const permHint = h("p", { class: "hint warn", hidden: true }, t("sudo 를 허용하면 그 사용자는 이 서버에서 비밀번호 없이 root 권한으로 무엇이든 실행할 수 있습니다. 사실상 그 서버의 관리자입니다. 꼭 필요한 사람에게만 주세요."));
  perm.addEventListener("change", () => { permHint.hidden = perm.value !== "sudo"; });
  const ok = users.length > 0 && servers.length > 0;
  body.append(h("div", { class: "org-bar" },
    field(t("사용자"), user), field(t("서버"), srv), field(t("기한"), exp), field(t("권한"), perm),
    h("button", { class: "btn primary", disabled: !ok, title: ok ? "" : t("구성원(사용자)과 서버가 먼저 있어야 합니다"), onclick: async () => {
      const days = Number(exp.value);
      const expires = days ? Math.floor(Date.now() / 1000) + days * 86400 : null;
      try {
        const r = await withSudo(srv.selectedOptions[0]?.textContent ?? "", (s) => api.org<OrgSync>("grant", { user_id: user.value, server_id: srv.value, expires_at: expires, grant_sudo: perm.value === "sudo", ...s }));
        if (r) reportSync(r);
      } catch (e) { toast(errText(e), "err"); }
      await repaint();
    } }, t("권한 주기"))), permHint);
  if (!v.grants.length) body.append(h("p", { class: "hint" }, t("아직 준 권한이 없습니다.")));
  const rows = [...v.grants].sort((a, b) => a.username.localeCompare(b.username) || a.server_name.localeCompare(b.server_name));
  const table = h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("사용자"), t("서버"), t("기한"), t("권한"), t("상태"), ""].map((x) => h("th", {}, x)))));
  const tb = h("tbody", {});
  for (const g of rows as OrgGrant[]) {
    tb.append(h("tr", { "data-grant": `${g.username}@${g.server_name}` },
      h("td", {}, g.username), h("td", {}, g.server_name), h("td", {}, g.expires_at ? fmtDate(g.expires_at) : t("없음")),
      h("td", {}, g.sudo ? h("span", { class: "pill warn", title: t("이 서버에서 비밀번호 없이 root 권한으로 실행할 수 있습니다") }, "sudo") : h("span", { class: "pill" }, t("일반"))),
      h("td", {}, g.active ? h("span", { class: "pill ok" }, t("유효")) : h("span", { class: "pill bad" }, t("만료"))),
      h("td", { class: "r" }, h("button", { class: "btn small danger", onclick: async () => {
        try {
          const r = await withSudo(g.server_name, (s) => api.org<OrgSync>("revoke", { user_id: g.user_id, server_id: g.server_id, ...s }));
          if (r) reportSync(r);
        } catch (e) { toast(errText(e), "err"); }
        await repaint();
      } }, t("회수")))));
  }
  table.append(tb);
  if (rows.length) body.append(table);
  body.append(h("p", { class: "hint" }, t("권한을 주면 그 서버에 사용자 이름과 같은 계정이 비밀번호 없이 만들어지고(기본은 sudo 없음), 그 사용자의 인증서만 들어올 수 있게 됩니다. 이미 준 권한의 sudo 는 같은 사용자·서버로 '권한 주기'를 다시 눌러 바꿉니다. 기한이 지나면 새 인증서가 나오지 않으며, 이미 받은 인증서는 최대 8시간 안에 끝납니다. 만료된 권한은 '접속 권한 동기화'로 서버에서도 지웁니다. 회수하면 접속 중인 세션도 끊습니다.")));
}

type OrgSession = { at: number; ended_at: number | null; account: string; from: string; key_id: string; serial: number | null };

/** Who logged in to a server with a certificate of this organization and when, read from that server's own log. */
function paintSessions(body: HTMLElement, v: OrgView) {
  const servers = v.servers.filter((s) => s.enrolled_at != null);
  if (!servers.length) return void body.append(h("p", { class: "hint" }, t("조직에 설정된 서버가 아직 없습니다. '서버' 탭에서 서버를 설정하면 그 서버의 접속 기록을 볼 수 있습니다.")));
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
  const load = h("button", { class: "btn primary", onclick: async () => {
    const name = srv.selectedOptions[0]?.textContent ?? "";
    try {
      const r = await withSudo(name, (s) => api.org<{ sessions: OrgSession[]; other: number }>("sessions", { server_id: srv.value, days: Number(days.value), ...s }));
      if (!r) return;
      last = r.sessions;
      draw();
      if (r.other) toast(t("이 조직이 아닌 인증서로 접속한 {0}건은 표시하지 않았습니다", r.other));
    } catch (e) { toast(errText(e), "err"); }
  } }, t("기록 불러오기"));
  body.append(
    h("div", { class: "org-bar" }, field(t("서버"), srv), field(t("기간"), days), field(t("사용자"), who), load),
    out,
    h("p", { class: "hint" }, t("서버의 로그(journald 또는 /var/log/auth.log)에서 읽어 오므로 서버가 로그를 보관하는 기간까지만 보입니다. 서버의 관리자 권한(sudo)이 필요하며, 이 기록은 조직 파일에 저장하지 않습니다. 접속 시각은 서버가 남긴 그대로입니다.")));
}

function paintLog(body: HTMLElement, v: OrgView) {
  if (!v.issued.length) return void body.append(h("p", { class: "hint" }, t("아직 발급한 인증서가 없습니다. '서버' 탭의 '접속 확인'이 인증서를 한 번 만들어 봅니다.")));
  const table = h("table", { class: "org-table" }, h("thead", {}, h("tr", {}, ...[t("번호"), t("사용자"), t("발급"), t("끝나는 때"), t("서버"), t("키 ID")].map((x) => h("th", {}, x)))));
  const tb = h("tbody", {});
  for (const c of v.issued) tb.append(h("tr", {}, h("td", {}, String(c.serial)), h("td", {}, c.username), h("td", {}, fmtDateTime(c.issued_at)), h("td", {}, fmtDateTime(c.valid_before)), h("td", {}, c.servers.join(", ")), h("td", {}, h("code", {}, c.key_id))));
  table.append(tb);
  body.append(table, h("p", { class: "hint" }, t("서버의 sshd 로그에는 같은 키 ID 로 남아, 누가 언제 들어왔는지 이 기록과 맞춰 볼 수 있습니다.")));
}

function paintFile(body: HTMLElement, v: OrgView, repaint: () => Promise<void>) {
  body.append(
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 CA")),
      h("p", { class: "hint" }, t("이 조직의 인증서를 발급하는 열쇠의 공개키입니다. 서버는 이것을 믿도록 설정되어, 이 CA 가 서명한 인증서만 받아 줍니다. 비밀키는 조직 파일 안에만 있습니다.")),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("지문")), h("code", { class: "v" }, v.ca_fingerprint), h("button", { class: "btn small", onclick: () => void copyText(v.ca_fingerprint) }, t("복사"))),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("공개키")), h("code", { class: "v" }, v.ca_public), h("button", { class: "btn small", onclick: () => void copyText(v.ca_public) }, t("복사"))),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("파일")), h("code", { class: "v" }, v.path))),
    h("div", { class: "card org-form" },
      h("h2", {}, t("백업")),
      h("p", { class: "hint" }, t("CA 키를 잃으면 모든 서버를 다시 설정해야 합니다. 백업 파일은 조직 파일과 같은 비밀번호로 암호화되어 있습니다.")),
      h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: async () => {
        try {
          const r = await api.org<{ path: string | null }>("backup_export");
          if (r.path) toast(t("백업을 저장했습니다: {0}", r.path));
          await repaint();
        } catch (e) { toast(errText(e), "err"); }
      } }, t("백업 내보내기")))),
    h("div", { class: "card org-form" },
      h("h2", {}, t("조직 파일 비밀번호")),
      h("div", { class: "actions" }, h("button", { class: "btn", onclick: async () => {
        const n = h("input", { type: "password", autocomplete: "new-password" });
        const n2 = h("input", { type: "password", autocomplete: "new-password" });
        const nh = h("span", { class: "hint" });
        n.addEventListener("input", () => { nh.textContent = strengthHint(n.value, 10); });
        const pick = await modal(t("비밀번호 바꾸기"), h("div", {}, field(t("새 비밀번호"), n), nh, field(t("새 비밀번호 확인"), n2)), [{ label: t("취소"), kind: "ghost" }, { label: t("바꾸기"), kind: "primary" }]);
        if (pick !== 1) return;
        if (n.value !== n2.value) return toast(t("비밀번호 확인이 다릅니다"), "err");
        try { await api.org("change_password", { new_password: n.value }); toast(t("바꿨습니다")); } catch (e) { toast(errText(e), "err"); }
      } }, t("비밀번호 바꾸기")))));
}
