// The member side of the "조직" page (beta build): this PC connects to an organization host, signs in (password +
// authentication-app code), and opens the servers the administrator allowed with a short-lived certificate.
// Nothing secret is kept on this PC: the host's address and fingerprint, and the member's own name.

import { api, errText } from "./api";
import { clear, contextMenu, field, fmtDateTime, h, modal, strengthHint, toast, type MenuEntry, copySecret } from "./util";
import { t } from "./i18n";
import { updateBanner } from "./lock";
import qrcode from "qrcode-generator";

export type MemberStatus = {
  configured: boolean;
  addr: string | null;
  fingerprint: string | null;
  org: string | null;
  username: string | null;
  signed_in: boolean;
  stage: "change_password" | "totp_setup" | "ready" | null;
  role: string | null;
  record?: boolean;
  record_required?: boolean;
};

type MemberServer = { id: string; name: string; host: string; port: number; account: string; expires_at: number | null };


export async function memberStatus(): Promise<MemberStatus> {
  return api.org<MemberStatus>("m_status");
}

/** The whole member screen. `repaint` redraws the page, `openServer` shows an opened server in the terminal view. */
export async function paintMember(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>, _openServer: (id: string) => Promise<void>, back: (() => void) | null) {
  // the member-only workspace shows its menu only while somebody is fully signed in (see main.ts)
  window.dispatchEvent(new CustomEvent("ess-member-state", { detail: st.configured && st.signed_in && st.stage === "ready" }));
  page.append(
    h("h1", {}, t("🏢 조직")),
    h("div", { class: "sub" }, t("조직의 관리자가 허락한 서버에, 개인 키 없이 짧게 쓰고 사라지는 인증서로 접속합니다.")),
  );
  // the menu (with its "new version" button) is hidden until somebody has signed in, so a new version is announced here
  if (!st.configured || !st.signed_in) page.append(updateBanner());
  if (!st.configured) return paintPair(page, repaint, back);
  if (!st.signed_in) return paintSignIn(page, st, repaint);
  if (st.stage === "change_password") return paintChangePassword(page, st, repaint);
  if (st.stage === "totp_setup") return paintTotpSetup(page, st, repaint);
  await paintServers(page, st, repaint);
}

// ---- step 1: find the host ------------------------------------------------------------------------------

function paintPair(page: HTMLElement, repaint: () => Promise<void>, back: (() => void) | null) {
  const host = h("input", { type: "text", spellcheck: false, placeholder: t("예: 192.168.0.10") }) as HTMLInputElement;
  const port = h("input", { type: "number", min: "1", max: "65535", step: "1", value: "8443", style: "width:7em" }) as HTMLInputElement;
  const user = h("input", { type: "text", spellcheck: false, maxlength: "31", placeholder: t("관리자가 알려준 내 사용자 이름") });
  // an address pasted with its port ("192.168.0.10:8443") fills both boxes
  host.addEventListener("change", () => {
    const m = /^\[?([^\]\s]+?)\]?:(\d{1,5})$/.exec(host.value.trim());
    if (m && !m[1].includes(":")) { host.value = m[1]; port.value = m[2]; }
  });
  const hostAddr = () => {
    const hv = host.value.trim().replace(/^\[|\]$/g, "");
    const pn = Number(port.value);
    if (!hv || /\s/.test(hv)) throw new Error(t("호스트 주소를 입력하세요"));
    if (!Number.isInteger(pn) || pn < 1 || pn > 65535) throw new Error(t("포트는 1~65535 사이의 숫자로 입력하세요"));
    return `${hv.includes(":") ? `[${hv}]` : hv}:${pn}`; // an IPv6 address goes in brackets
  };
  const go = async () => {
    connect.disabled = true;
    try {
      const addr = hostAddr();
      // the host's fingerprint is taken the first time and checked on every later connection
      const r = await api.org<{ fingerprint: string }>("m_peek", { addr });
      await api.org("m_connect", { addr, fingerprint: r.fingerprint, username: user.value.trim() });
      await repaint();
    } catch (e) { toast(errText(e), "err"); connect.disabled = false; }
  };
  const connect = h("button", { class: "btn primary", onclick: () => void go() }, t("연결"));
  for (const i of [host, port, user]) i.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") void go(); });
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, t("호스트에 연결")),
    h("p", { class: "hint" }, t("관리자에게서 받은 호스트 주소와 사용자 이름을 입력하세요. 처음 연결한 호스트는 기억해 두고, 이후에는 같은 호스트일 때만 연결합니다.")),
    field(t("호스트 주소"), host, t("호스트 PC 의 IP 주소나 이름")),
    field(t("포트"), port, t("호스트가 알려 준 포트입니다. 따로 정하지 않았다면 8443 입니다.")),
    field(t("내 사용자 이름"), user),
    h("div", { class: "actions" }, connect, back ? h("button", { class: "btn ghost", onclick: back }, t("뒤로")) : null)));
  host.focus();
}

// ---- step 2: sign in -------------------------------------------------------------------------------------

function paintSignIn(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>) {
  const user = h("input", { type: "text", spellcheck: false, value: st.username ?? "", autocomplete: "username" });
  const pw = h("input", { type: "password", autocomplete: "current-password" });
  const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "20", placeholder: t("인증 앱의 6자리 코드") });
  // the code box only appears once the name and password were right and the host asks for a code
  const codeRow = field(t("인증 코드"), code, t("인증 앱(Google Authenticator)의 6자리 코드입니다. 복구 코드를 쓰면 한 번만 들어가고, 바로 인증 앱을 다시 설정해야 합니다."));
  codeRow.style.display = "none";
  let signing = false; // Enter pressed twice must not send the same one-time code twice
  const go = async () => {
    if (signing) return;
    signing = true;
    try {
      const r = await api.org<{ need_code?: boolean }>("m_login", { username: user.value.trim(), password: pw.value, code: code.value.trim() });
      if (r && r.need_code) {
        codeRow.style.display = "";
        toast(t("인증 앱의 6자리 코드를 입력하세요"), "ok");
        code.focus();
        return;
      }
      await repaint();
    } catch (e) {
      toast(errText(e), "err");
      // with the code box open only the code is typed again; otherwise start over
      code.value = "";
      if (codeRow.style.display === "none") pw.value = "";
      else code.focus();
    }
    finally { signing = false; }
  };
  for (const i of [user, pw, code]) i.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") void go(); });
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, st.org ? t("{0} 에 로그인", st.org) : t("로그인")),
    h("div", { class: "hint" }, t("호스트 {0}", st.addr ?? "")),
    field(t("사용자 이름"), user),
    field(t("비밀번호"), pw),
    codeRow,
    h("div", { class: "actions" },
      h("button", { class: "btn primary", onclick: () => void go() }, t("로그인")),
      h("button", { class: "btn ghost", onclick: async () => {
        const pick = await modal(t("호스트 연결 해제"), h("p", {}, t("이 PC 에 저장된 호스트 정보(주소·지문)를 지웁니다. 다른 호스트에 연결하거나 처음부터 다시 하려는 경우에만 하세요.")), [{ label: t("취소"), kind: "ghost" }, { label: t("해제"), kind: "danger" }]);
        if (pick !== 1) return;
        try {
          await api.org("m_forget");
          window.dispatchEvent(new Event("ess-org-feature")); // the menu follows (nothing of the organization is left on this PC)
          await repaint();
        } catch (e) { toast(errText(e), "err"); }
      } }, t("다른 호스트에 연결")))));
  pw.focus();
}

// ---- step 3: the member's own password -------------------------------------------------------------------

function paintChangePassword(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>) {
  const old = h("input", { type: "password", autocomplete: "current-password" });
  const n1 = h("input", { type: "password", autocomplete: "new-password" });
  const n2 = h("input", { type: "password", autocomplete: "new-password" });
  const hint = h("span", { class: "hint" });
  n1.addEventListener("input", () => { hint.textContent = strengthHint(n1.value, 10); });
  const go = h("button", { class: "btn primary", onclick: async () => {
    if (n1.value !== n2.value) return toast(t("비밀번호 확인이 다릅니다"), "err");
    go.disabled = true;
    try {
      await api.org("m_change_password", { old: old.value, new: n1.value });
      await repaint();
    } catch (e) { toast(errText(e), "err"); go.disabled = false; }
  } }, t("비밀번호 바꾸기"));
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, t("1/2 · 내 비밀번호 정하기")),
    h("p", { class: "hint" }, t("관리자가 알려 준 처음 비밀번호는 한 번만 씁니다. 나만 아는 새 비밀번호를 정하세요. 관리자도 이 비밀번호를 알 수 없습니다.")),
    field(t("처음 비밀번호"), old), field(t("새 비밀번호"), n1), hint, field(t("새 비밀번호 확인"), n2),
    h("div", { class: "actions" }, go, logoutButton(repaint))));
  void st;
}

// ---- step 4: the second factor (made here, shown once) ---------------------------------------------------

function paintTotpSetup(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>) {
  const body = h("div", { class: "card org-form" }, h("h2", {}, t("2/2 · 2단계 인증 설정")));
  page.append(body);
  const start = h("button", { class: "btn primary", onclick: async () => {
    start.disabled = true;
    try {
      const r = await api.org<{ secret: string; uri: string; recovery_codes: string[] }>("m_totp_begin");
      showSetup(body, r, repaint);
    } catch (e) { toast(errText(e), "err"); start.disabled = false; }
  } }, t("시작"));
  body.append(
    h("p", { class: "hint" }, st.org ? t("로그인할 때마다 인증 앱(Google Authenticator, Microsoft Authenticator 등)의 6자리 코드가 필요합니다. 비밀키와 복구 코드는 이 PC 에서 만들어 지금 한 번만 보여 주며, 관리자도 볼 수 없습니다.") : ""),
    h("div", { class: "actions" }, start, logoutButton(repaint)));
}

function showSetup(body: HTMLElement, r: { secret: string; uri: string; recovery_codes: string[] }, repaint: () => Promise<void>) {
  clear(body);
  const codes = r.recovery_codes.join("\n");
  const saved = h("input", { type: "checkbox" });
  const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "10", placeholder: "123456" });
  const done = h("button", { class: "btn primary", onclick: async () => {
    if (!(saved as HTMLInputElement).checked) return toast(t("복구 코드를 보관했는지 확인해 주세요"), "err");
    try {
      await api.org("m_totp_confirm", { code: code.value.trim() });
      toast(t("2단계 인증을 설정했습니다"));
      await repaint();
    } catch (e) { toast(errText(e), "err"); code.select(); }
  } }, t("확인하고 마치기"));
  // the QR code is drawn here, on this PC: the secret goes nowhere else
  const qr = qrcode(0, "M");
  qr.addData(r.uri);
  qr.make();
  const qrBox = h("div", { class: "org-qr" });
  qrBox.innerHTML = qr.createSvgTag({ cellSize: 5, margin: 4, scalable: true });
  body.append(
    h("h2", {}, t("2/2 · 2단계 인증 설정")),
    h("p", {}, t("1. 폰의 인증 앱(Google Authenticator)에서 '+' → 'QR 코드 스캔'을 눌러 아래 QR 코드를 비추세요.")),
    qrBox,
    h("details", { class: "org-manual" }, h("summary", {}, t("QR 을 스캔할 수 없나요? 설정 키를 직접 입력")), h("div", { class: "org-kv" }, h("span", { class: "k" }, t("설정 키")), h("code", { class: "v" }, r.secret), h("button", { class: "btn small", onclick: () => void copySecret(r.secret) }, t("복사")))),
    h("p", {}, t("2. 복구 코드 {0}개를 안전한 곳에 적어 두세요. 폰을 잃어버렸을 때 한 번씩만 쓸 수 있습니다. 이 화면을 벗어나면 다시 볼 수 없습니다.", r.recovery_codes.length)),
    h("pre", { class: "org-secret" }, codes),
    h("div", { class: "actions" }, h("button", { class: "btn small", onclick: () => void copySecret(codes) }, t("복구 코드 복사"))),
    h("label", { class: "check" }, saved, " ", t("복구 코드를 안전한 곳에 보관했습니다")),
    h("p", {}, t("3. 인증 앱에 나온 6자리 코드를 입력하면 설정이 끝납니다.")),
    field(t("인증 코드"), code),
    h("div", { class: "actions" }, done));
  code.focus();
}

// ---- ready: the servers I may open -----------------------------------------------------------------------

function logoutButton(repaint: () => Promise<void>, corner = false): HTMLElement {
  return h("button", { class: `btn small ghost${corner ? " org-logout" : ""}`, onclick: async () => {
    try { await api.org("m_logout"); } catch (e) { toast(errText(e), "err"); }
    await repaint();
  } }, t("로그아웃"));
}

let listedSig = "";

async function paintServers(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>) {
  page.append(h("div", { class: "org-head" },
    h("div", {}, h("h2", {}, `${st.org ?? ""} · ${st.username ?? ""}`), h("div", { class: "sub" }, t("아래 서버는 서버 목록에서 접속할 수 있습니다."))),
    logoutButton(repaint, true)));
  if (st.record) page.append(h("div", { class: "callout warn" }, st.record_required
    ? t("이 조직은 터미널에 나오는 내용을 기록합니다. 기록을 보낼 수 없으면 터미널이 열리지 않거나 닫힙니다.")
    : t("이 조직은 터미널에 나오는 내용을 기록합니다. 비밀번호처럼 화면에 나오지 않는 입력은 남지 않습니다.")));
  const box = h("div", { class: "card org-form" }, h("div", { class: "hint" }, t("불러오는 중…")));
  page.append(box);
  // a sub-admin also sees their own part of the organization (read only for now)
  if (st.role === "subadmin") {
    const teamBox = h("div", { class: "card org-form", "data-team": "1" }, h("div", { class: "hint" }, t("불러오는 중…")));
    page.append(teamBox);
    void paintTeam(teamBox);
  }
  let list: MemberServer[];
  try {
    const r = await api.org<{ servers: MemberServer[]; changed: boolean }>("m_servers");
    list = r.servers;
    // the server list shows them too: bring it up to date once, when what the host allows has changed
    const sig = JSON.stringify(list.map((x) => [x.id, x.name, x.host, x.port, x.account]));
    if (r.changed || sig !== listedSig) window.dispatchEvent(new Event("ess-org-listed"));
    listedSig = sig;
  } catch (e) {
    const msg = errText(e).replace(/^invalid input: /, "");
    if (msg.includes("로그인이 끝났습니다")) {
      // the host ended this login (removed, disabled, timed out): back to the sign-in, and the server list forgets them
      window.dispatchEvent(new Event("ess-org-listed"));
      listedSig = "";
      toast(t("조직 로그인이 끝났습니다. 구성원에서 제외되었거나 접속이 끊겼을 수 있습니다. 다시 로그인하세요."), "err");
      await repaint();
      return;
    }
    clear(box);
    box.append(h("p", { class: "err" }, msg), h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => void repaint() }, t("다시 시도"))));
    return;
  }
  clear(box);
  box.append(h("h3", {}, t("접속 가능한 서버 목록")));
  if (!list.length) {
    box.append(h("p", { class: "hint" }, t("아직 접속이 허락된 서버가 없습니다. 관리자에게 요청하세요.")));
    return;
  }
  for (const s of list) {
    box.append(h("div", { class: "org-member", "data-server": s.name },
      h("span", { class: "org-name" }, s.name),
      h("span", { class: "hint" }, `${s.account}@${s.host}${s.port === 22 ? "" : `:${s.port}`}`),
      s.expires_at ? h("span", { class: "pill warn" }, t("권한 만료 {0}", fmtDateTime(s.expires_at))) : null));
  }
}


// ---- a sub-admin's own team ---------------------------------------------------------------------------------

type TeamServer = { id: string; name: string; expires_at: number | null; sudo: boolean; inherited: boolean };
type TeamPerson = { id: string; username: string; role: string; display_name: string; tags: string[]; disabled: boolean; totp_enrolled: boolean; must_change_password: boolean; last_login: number | null; allowed_ip: string | null; servers: TeamServer[] };
type Team = { me: string; org: string; ip_optional?: boolean; members: TeamPerson[]; pending?: { name: string; error: string | null }[] };

/** The organization as far as this sub-admin is responsible for it: themselves at the top and their users below, with
 *  what each one reaches. The host answers only about this subtree. */
async function paintTeam(box: HTMLElement) {
  let team: Team;
  try { team = await api.org<Team>("m_team"); } catch (e) {
    clear(box);
    box.append(h("h3", {}, t("우리 조직")), h("p", { class: "err" }, errText(e).replace(/^invalid input: /, "")));
    return;
  }
  clear(box);
  const me = team.members.find((m) => m.id === team.me);
  const users = team.members.filter((m) => m.id !== team.me);
  const tagsOf = [...new Set(users.flatMap((u) => u.tags))].sort();
  let filter: string | null = null;
  const again = () => paintTeam(box);
  box.append(h("div", { class: "org-edit-head" }, h("h3", {}, t("우리 조직")),
    h("button", { type: "button", class: "btn small primary", "data-add-user": "1", onclick: () => void addUser(team, again) }, t("＋ 사용자"))),
  h("p", { class: "hint" }, t("내가 맡은 사용자와 그들이 접속할 수 있는 서버입니다. 다른 부서의 사람은 보이지 않습니다.")));
  if (team.pending?.length) {
    box.append(h("div", { class: "callout warn", "data-pending": "1" }, t("서버에 반영하는 중입니다: {0}", team.pending.map((p) => p.error ? `${p.name} (${p.error})` : p.name).join(", ")),
      h("button", { type: "button", class: "btn small ghost", onclick: () => void again() }, t("새로 고침"))));
    window.setTimeout(() => { if (box.isConnected) void again(); }, 10_000);
  }
  const chips = h("div", { class: "org-tagbar" });
  const list = h("div", { class: "org-team" });
  const draw = () => {
    clear(chips); clear(list);
    if (tagsOf.length) {
      chips.append(h("span", { class: "hint" }, t("태그로 보기")));
      for (const tg of tagsOf) chips.append(h("button", { type: "button", class: `org-tagchip ${filter === tg ? "on" : ""}`, "data-tag": tg, onclick: () => { filter = filter === tg ? null : tg; draw(); } }, tg));
    }
    const shown = users.filter((u) => !filter || u.tags.includes(filter));
    if (me) list.append(person(me, true, team, again));
    for (const u of shown) list.append(person(u, false, team, again));
    if (!users.length) list.append(h("p", { class: "hint" }, t("아직 내 아래에 사용자가 없습니다. 사용자는 조직 관리자가 추가합니다.")));
  };
  box.append(chips, list);
  draw();
}

function person(m: TeamPerson, self: boolean, team: Team, again: () => Promise<void>): HTMLElement {
  const pills: HTMLElement[] = [];
  if (self) pills.push(h("span", { class: "pill role-subadmin" }, t("나 (관리자)")));
  if (m.disabled) pills.push(h("span", { class: "pill bad" }, t("비활성")));
  if (!self && !m.totp_enrolled) pills.push(h("span", { class: "pill warn" }, t("2단계 미등록")));
  if (!self && m.must_change_password) pills.push(h("span", { class: "pill warn" }, t("처음 비밀번호")));
  if (!self) pills.push(m.allowed_ip ? h("span", { class: "pill" }, t("허용 IP {0}", m.allowed_ip)) : team.ip_optional ? h("span", { class: "pill", title: t("어느 주소에서든 로그인할 수 있습니다. 아이디·비밀번호(조직이 켜면 인증 앱 코드)만 맞으면 됩니다") }, t("IP 제한 없음")) : h("span", { class: "pill bad" }, t("허용 IP 없음 — 로그인 불가")));
  const menu = (e: MouseEvent) => {
    if (self) return;
    e.preventDefault();
    const act = (fn: () => Promise<void>) => () => { void (async () => { try { await fn(); } catch (er) { toast(errText(er).replace(/^invalid input: /, ""), "err"); } await again(); })(); };
    const entries: MenuEntry[] = [{ heading: m.display_name }, { label: t("수정…"), onClick: () => void editUser(m, team, again) }, "sep",
      m.disabled
        ? { label: t("활성화"), onClick: act(async () => { await api.org("m_team_act", { act: "set_disabled", user_id: m.id, disabled: false }); toast(t("활성화했습니다")); }) }
        : { label: t("비활성화"), onClick: act(async () => { await api.org("m_team_act", { act: "set_disabled", user_id: m.id, disabled: true }); toast(t("비활성화했습니다")); }) },
      { label: t("비밀번호·2단계 인증 초기화"), onClick: act(async () => {
        const ok = await modal(t("초기화"), h("p", {}, t("{0} 님의 비밀번호·2단계 인증을 새로 만듭니다. 이전 값은 쓸 수 없게 됩니다.", m.username)), [{ label: t("취소"), kind: "ghost" }, { label: t("초기화"), kind: "primary" }]);
        if (ok !== 1) return;
        const r = await api.org<{ username: string; initial_password: string }>("m_team_act", { act: "reset", user_id: m.id });
        await showInitial(r.username, r.initial_password, t("새 정보"));
      }) }];
    contextMenu(e.clientX, e.clientY, entries);
  };
  return h("div", { class: `org-member org-team-row ${m.disabled ? "off" : ""}`, "data-user": m.username, oncontextmenu: menu },
    h("div", { class: "org-person" },
      h("span", { class: "org-name" }, m.display_name),
      m.display_name !== m.username ? h("span", { class: "hint mono" }, `@${m.username}`) : null,
      ...m.tags.map((x) => h("span", { class: "pill tag" }, x)), ...pills,
      m.last_login ? h("span", { class: "hint" }, t("마지막 로그인 {0}", fmtDateTime(m.last_login))) : null,
      self ? null : h("span", { class: "spacer" }), self ? null : h("button", { type: "button", class: "btn small", "data-edit-user": m.username, onclick: () => void editUser(m, team, again) }, t("수정"))),
    h("div", { class: "org-team-servers" }, ...(m.servers.length
      ? m.servers.map((s) => h("span", { class: `pill ${s.inherited ? "" : "role-user"}`, title: [s.inherited ? t("관리자에게서 이어받음") : t("직접 부여"), s.sudo ? "sudo" : "", s.expires_at ? t("권한 만료 {0}", fmtDateTime(s.expires_at)) : ""].filter(Boolean).join(" · ") }, s.name + (s.sudo ? " ⚡" : "")))
      : [h("span", { class: "hint" }, t("접속 가능한 서버 없음"))])));
}

const splitTags = (text: string) => text.split(/[,，]/).map((x) => x.trim()).filter(Boolean);

/** Run one change on the host, then redraw the team (errors are shown, nothing is hidden). */
async function teamAct(args: Record<string, unknown>, again: () => Promise<void>, done?: string): Promise<Record<string, unknown> | null> {
  try {
    const r = await api.org<Record<string, unknown>>("m_team_act", args);
    if (done) toast(done);
    await again();
    return r;
  } catch (e) {
    toast(errText(e).replace(/^invalid input: /, ""), "err");
    await again();
    return null;
  }
}

async function showInitial(username: string, password: string, title: string) {
  const row = h("div", { class: "org-kv" }, h("span", { class: "k" }, t("처음 비밀번호")), h("code", { class: "v" }, password), h("button", { class: "btn small", onclick: () => void copySecret(password) }, t("복사")));
  await modal(title, h("div", {}, h("p", {}, t("{0} 님에게 아래 정보를 안전하게 전달하세요. 이 창을 닫으면 다시 볼 수 없습니다.", username)), row,
    h("p", { class: "hint" }, t("본인이 첫 로그인에서 비밀번호를 바꾸고, 2단계 인증을 직접 등록합니다."))), [{ label: t("전달했습니다"), kind: "primary" }]);
}

async function addUser(team: Team, again: () => Promise<void>) {
  const shown = h("input", { type: "text", maxlength: "40", "data-f": "display", placeholder: t("예: 박 과장 (비우면 계정명이 보입니다)") }) as HTMLInputElement;
  const name = h("input", { type: "text", maxlength: "31", "data-f": "account", spellcheck: false, placeholder: t("영문 소문자로 시작, 2~31자") }) as HTMLInputElement;
  const tags = h("input", { type: "text", "data-f": "tags", placeholder: t("예: 영업, 서울 (선택)") }) as HTMLInputElement;
  let last = "";
  try { last = localStorage.getItem("ess.org.lastNet") ?? ""; } catch { /* ignore */ }
  const ip = h("input", { type: "text", "data-f": "ip", spellcheck: false, value: last, placeholder: t("예: 203.0.113.7 또는 10.0.0.0/24") }) as HTMLInputElement;
  const pick = await modal(t("사용자 추가"), h("div", {},
    field(t("표시 이름"), shown, t("화면에 보이는 이름입니다. 나중에 언제든 바꿀 수 있습니다.")),
    field(t("계정명"), name, t("서버에서 이 이름으로 계정이 만들어지고 로그인에도 씁니다. 영문 소문자·숫자·_·- 만 쓰며, 만든 뒤에는 바꿀 수 없습니다.")),
    field(t("태그"), tags, t("부서 같은 꼬리표입니다. 쉼표로 나누어 적습니다.")),
    field(team.ip_optional ? t("로그인할 수 있는 IP (선택)") : t("로그인할 수 있는 IP (필수)"), ip, team.ip_optional ? t("비워 두면 어디에서든 로그인할 수 있습니다(여러 PC 에서 같은 계정을 쓸 수 있습니다). 정하면 그 주소에서만 로그인할 수 있습니다. IP 주소 하나(203.0.113.7)나 대역 하나(10.0.0.0/24)만 적습니다.") : t("이 사람은 이 주소에서만 호스트에 로그인할 수 있습니다. IP 주소 하나(203.0.113.7)나 대역 하나(10.0.0.0/24)만 적습니다.")),
    h("p", { class: "hint" }, t("새 사용자는 내가 접속할 수 있는 서버를 기본으로 이어받습니다."))), [{ label: t("취소"), kind: "ghost" }, { label: t("추가"), kind: "primary" }]);
  if (pick !== 1) return;
  const r = await teamAct({ act: "add_user", username: name.value.trim(), display_name: shown.value.trim(), tags: splitTags(tags.value), allowed_ip: ip.value.trim() }, again);
  if (!r) return;
  try { localStorage.setItem("ess.org.lastNet", ip.value.trim()); } catch { /* ignore */ }
  await showInitial(String(r.username), String(r.initial_password), t("새 구성원"));
  void team;
}

/** One user: the everyday settings in one form (one save), what can be done to the account, and the servers. */
async function editUser(u: TeamPerson, team: Team, again: () => Promise<void>) {
  let chosen: (() => Promise<void>) | null = null;
  const closeWith = (e: Event, fn: () => Promise<void>) => {
    chosen = fn;
    (e.currentTarget as HTMLElement).closest(".overlay")?.querySelector<HTMLButtonElement>(".modal-actions .btn")?.click();
  };
  const own = team.members.find((m) => m.id === team.me);
  const nameIn = h("input", { type: "text", maxlength: "40", "data-f": "display", value: u.display_name === u.username ? "" : u.display_name, placeholder: u.username }) as HTMLInputElement;
  const tagsIn = h("input", { type: "text", "data-f": "tags", value: u.tags.join(", "), placeholder: t("예: 영업, 서울") }) as HTMLInputElement;
  const ipIn = h("input", { type: "text", "data-f": "ip", spellcheck: false, value: u.allowed_ip ?? "", placeholder: t("예: 203.0.113.7 또는 10.0.0.0/24") }) as HTMLInputElement;
  const save = (e: Event) => {
    const fns: (() => Promise<unknown>)[] = [];
    const nm = nameIn.value.trim(), tg = splitTags(tagsIn.value), ipn = ipIn.value.trim();
    if (nm !== (u.display_name === u.username ? "" : u.display_name) || tg.join("\n") !== u.tags.join("\n")) fns.push(() => api.org("m_team_act", { act: "set_profile", user_id: u.id, display_name: nm, tags: tg }));
    if (ipn !== (u.allowed_ip ?? "")) fns.push(() => api.org("m_team_act", { act: "set_net", user_id: u.id, allowed_ip: ipn }));
    if (!fns.length) return void toast(t("바뀐 내용이 없습니다"));
    closeWith(e, async () => { for (const f of fns) await f(); toast(t("저장했습니다")); });
  };
  const direct = u.servers.filter((s) => !s.inherited);
  const heldIds = new Set(u.servers.map((s) => s.id));
  const grantable = (own?.servers ?? []).filter((s) => !direct.some((d) => d.id === s.id));
  const pickSrv = h("select", { "data-f": "server" }, ...grantable.map((s) => h("option", { value: s.id }, s.name + (heldIds.has(s.id) ? ` (${t("이어받음")})` : "")))) as HTMLSelectElement;
  const days = h("input", { type: "number", min: "1", max: "3650", placeholder: t("무기한"), style: "width:90px", "data-f": "days" }) as HTMLInputElement;
  const rows = (sec: string, kids: HTMLElement[]) => h("section", { class: "org-edit-sec", "data-sec": sec }, ...kids);
  const actionRow = (title: string, hint: string, label: string, fn: () => Promise<void>) => h("div", { class: "org-edit-row" },
    h("div", { class: "org-edit-text" }, h("b", {}, title), h("span", { class: "hint" }, hint)),
    h("button", { type: "button", class: "btn small", "data-edit": label, onclick: (e: Event) => closeWith(e, fn) }, label));
  const body = h("div", { class: "org-edit" },
    rows("daily", [
      h("div", { class: "org-edit-head" }, h("b", {}, t("기본 정보")), h("button", { type: "button", class: "btn small primary", "data-save": "1", onclick: save }, t("저장"))),
      h("div", { class: "org-kv" }, h("span", { class: "k" }, t("계정명")), h("code", { class: "v" }, u.username), h("span", { class: "hint" }, t("서버에서 쓰는 이름이라 바꿀 수 없습니다"))),
      h("div", { class: "org-edit-grid" }, field(t("표시 이름"), nameIn, t("화면에 보이는 이름. 비우면 계정명")), field(t("태그"), tagsIn, t("부서 같은 꼬리표. 쉼표로 나눔"))),
      field(t("로그인할 수 있는 IP"), ipIn, t("IP 주소 하나나 대역 하나만 적습니다. 바꾸면 지금 열려 있는 로그인은 끝납니다.")),
    ]),
    rows("servers", [
      h("div", { class: "org-edit-head" }, h("b", {}, t("접속할 수 있는 서버"))),
      ...(u.servers.length ? u.servers.map((s) => h("div", { class: "org-edit-row", "data-srv": s.name },
        h("div", { class: "org-edit-text" }, h("b", {}, s.name), h("span", { class: "hint" }, s.inherited ? t("내 서버를 이어받음 (이어받기는 조직 관리자가 끌 수 있습니다)") : [t("직접 부여"), s.expires_at ? t("권한 만료 {0}", fmtDateTime(s.expires_at)) : ""].filter(Boolean).join(" · "))),
        s.inherited ? null : h("button", { type: "button", class: "btn small", "data-revoke": s.name, onclick: (e: Event) => closeWith(e, async () => { await api.org("m_team_act", { act: "revoke", user_id: u.id, server_id: s.id }); toast(t("접속 권한을 회수했습니다")); }) }, t("회수")))) : [h("span", { class: "hint" }, t("접속 가능한 서버 없음"))]),
      grantable.length ? h("div", { class: "org-edit-row" }, h("div", { class: "org-edit-text" }, h("b", {}, t("서버 허용")), h("span", { class: "hint" }, t("내가 접속할 수 있는 서버만 줄 수 있습니다. sudo 권한은 조직 관리자만 줍니다."))),
        h("div", { class: "org-grant-add" }, pickSrv, days, h("span", { class: "hint" }, t("일")),
          h("button", { type: "button", class: "btn small primary", "data-grant": "1", onclick: (e: Event) => closeWith(e, async () => { await api.org("m_team_act", { act: "grant", user_id: u.id, server_id: pickSrv.value, days: days.value ? Number(days.value) : null }); toast(t("접속을 허용했습니다")); }) }, t("허용")))) : null,
    ].filter((x): x is HTMLElement => x !== null)),
    rows("account", [
      h("div", { class: "org-edit-head" }, h("b", {}, t("계정 관리"))),
      u.disabled
        ? actionRow(t("다시 켜기"), t("로그인과 서버 접속 권한을 다시 열어 줍니다."), t("활성화"), async () => { await api.org("m_team_act", { act: "set_disabled", user_id: u.id, disabled: false }); toast(t("활성화했습니다")); })
        : actionRow(t("로그인 막기"), t("이 사람의 로그인을 막고 서버 접속 권한도 멈춥니다. 언제든 다시 활성화할 수 있습니다."), t("비활성화"), async () => { await api.org("m_team_act", { act: "set_disabled", user_id: u.id, disabled: true }); toast(t("비활성화했습니다")); }),
      actionRow(t("비밀번호·2단계 인증 초기화"), t("처음 비밀번호와 2단계 인증을 새로 만듭니다. 이전 값은 쓸 수 없게 됩니다."), t("초기화"), async () => {
        const r = await api.org<{ username: string; initial_password: string }>("m_team_act", { act: "reset", user_id: u.id });
        await showInitial(r.username, r.initial_password, t("새 정보"));
      }),
    ]));
  await modal(t("{0} 수정", u.display_name), h("div", {}, body), [{ label: t("닫기"), kind: "ghost" }], { wide: true });
  const run = chosen as (() => Promise<void>) | null;
  if (run) { try { await run(); } catch (e) { toast(errText(e).replace(/^invalid input: /, ""), "err"); } }
  await again();
}
