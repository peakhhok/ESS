// The member side of the "조직" page (beta build): this PC connects to an organization host, signs in (password +
// authentication-app code), and opens the servers the administrator allowed with a short-lived certificate.
// Nothing secret is kept on this PC: the host's address and fingerprint, and the member's own name.

import { api, errText } from "./api";
import { clear, copyText, field, fmtDateTime, h, modal, strengthHint, toast } from "./util";
import { t } from "./i18n";

export type MemberStatus = {
  configured: boolean;
  addr: string | null;
  fingerprint: string | null;
  org: string | null;
  username: string | null;
  signed_in: boolean;
  stage: "change_password" | "totp_setup" | "ready" | null;
  role: string | null;
};

type MemberServer = { id: string; name: string; host: string; port: number; account: string; expires_at: number | null };

const asciiFp = (s: string) => s.replace(/[\s:-]/g, "").replace(/^SHA256/i, "").toUpperCase();

export async function memberStatus(): Promise<MemberStatus> {
  return api.org<MemberStatus>("m_status");
}

/** The whole member screen. `repaint` redraws the page, `openServer` shows an opened server in the terminal view. */
export async function paintMember(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>, openServer: (id: string) => Promise<void>, back: (() => void) | null) {
  page.append(
    h("h1", {}, t("🏢 조직")),
    h("div", { class: "sub" }, t("조직의 관리자가 허락한 서버에, 개인 키 없이 짧게 쓰고 사라지는 인증서로 접속합니다.")),
  );
  if (!st.configured) return paintPair(page, repaint, back);
  if (!st.signed_in) return paintSignIn(page, st, repaint);
  if (st.stage === "change_password") return paintChangePassword(page, st, repaint);
  if (st.stage === "totp_setup") return paintTotpSetup(page, st, repaint);
  await paintServers(page, st, repaint, openServer);
}

// ---- step 1: find the host and check its fingerprint ----------------------------------------------------

function paintPair(page: HTMLElement, repaint: () => Promise<void>, back: (() => void) | null) {
  const addr = h("input", { type: "text", spellcheck: false, placeholder: t("예: 192.168.0.10:8443") });
  const user = h("input", { type: "text", spellcheck: false, maxlength: "31", placeholder: t("관리자가 알려준 내 사용자 이름") });
  const fpBox = h("div", { class: "org-fp" });
  const typed = h("input", { type: "text", spellcheck: false, placeholder: t("관리자에게서 받은 지문 (AB:CD:…)") });
  let seen = "";
  const connect = h("button", { class: "btn primary", disabled: true, onclick: async () => {
    try {
      await api.org("m_connect", { addr: addr.value.trim(), fingerprint: seen, username: user.value.trim() });
      await repaint();
    } catch (e) { toast(errText(e), "err"); }
  } }, t("이 호스트에 연결"));
  const verdict = h("div", { class: "hint" });
  const compare = () => {
    const a = asciiFp(typed.value);
    const same = !!seen && a.length > 0 && a === asciiFp(seen);
    connect.disabled = !same;
    verdict.className = `hint ${same ? "ok" : a ? "err" : ""}`;
    verdict.textContent = same ? t("지문이 같습니다.") : a ? t("지문이 다릅니다. 다른 곳에 연결됐거나 중간에서 가로채이고 있을 수 있습니다. 연결하지 마세요.") : "";
  };
  typed.addEventListener("input", compare);
  const peek = h("button", { class: "btn", onclick: async () => {
    clear(fpBox);
    seen = "";
    compare();
    try {
      const r = await api.org<{ fingerprint: string }>("m_peek", { addr: addr.value.trim() });
      seen = r.fingerprint;
      fpBox.append(h("div", { class: "hint" }, t("이 호스트가 보여 주는 지문:")), h("pre", { class: "org-secret" }, seen), h("div", { class: "actions" }, h("button", { class: "btn small", onclick: () => void copyText(seen) }, t("복사"))));
      compare();
    } catch (e) { toast(errText(e), "err"); }
  } }, t("지문 확인"));
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, t("호스트에 연결")),
    h("p", { class: "hint" }, t("관리자에게서 호스트 주소·지문·사용자 이름·처음 비밀번호를 받았나요? 지문은 이 호스트가 진짜인지 확인하는 값입니다. 전화나 메신저 등 호스트와 다른 경로로 받은 값과 같은지 꼭 비교하세요.")),
    field(t("호스트 주소"), addr, t("호스트 PC 의 주소와 포트")),
    h("div", { class: "actions" }, peek),
    fpBox,
    field(t("받은 지문 붙여넣기"), typed), verdict,
    field(t("내 사용자 이름"), user),
    h("div", { class: "actions" }, connect, back ? h("button", { class: "btn ghost", onclick: back }, t("뒤로")) : null)));
}

// ---- step 2: sign in -------------------------------------------------------------------------------------

function paintSignIn(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>) {
  const user = h("input", { type: "text", spellcheck: false, value: st.username ?? "", autocomplete: "username" });
  const pw = h("input", { type: "password", autocomplete: "current-password" });
  const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "20", placeholder: t("인증 앱의 6자리 코드") });
  const go = async () => {
    try {
      await api.org("m_login", { username: user.value.trim(), password: pw.value, code: code.value.trim() });
      await repaint();
    } catch (e) { toast(errText(e), "err"); pw.value = ""; code.value = ""; }
  };
  for (const i of [user, pw, code]) i.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") void go(); });
  page.append(h("div", { class: "card org-form" },
    h("h2", {}, st.org ? t("{0} 에 로그인", st.org) : t("로그인")),
    h("div", { class: "hint" }, t("호스트 {0}", st.addr ?? "")),
    field(t("사용자 이름"), user),
    field(t("비밀번호"), pw),
    field(t("인증 코드"), code, t("처음 로그인할 때는 비워 두세요. 복구 코드를 쓰면 한 번만 들어가고, 바로 인증 앱을 다시 설정해야 합니다.")),
    h("div", { class: "actions" },
      h("button", { class: "btn primary", onclick: () => void go() }, t("로그인")),
      h("button", { class: "btn ghost", onclick: async () => {
        const pick = await modal(t("호스트 연결 해제"), h("p", {}, t("이 PC 에 저장된 호스트 정보(주소·지문)를 지웁니다. 다른 호스트에 연결하거나 처음부터 다시 하려는 경우에만 하세요.")), [{ label: t("취소"), kind: "ghost" }, { label: t("해제"), kind: "danger" }]);
        if (pick !== 1) return;
        await api.org("m_forget");
        await repaint();
      } }, t("다른 호스트에 연결")))));
  pw.focus();
}

// ---- step 3: the member's own password -------------------------------------------------------------------

function paintChangePassword(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>) {
  const old = h("input", { type: "password", autocomplete: "current-password" });
  const n1 = h("input", { type: "password", autocomplete: "new-password" });
  const n2 = h("input", { type: "password", autocomplete: "new-password" });
  const hint = h("span", { class: "hint" });
  n1.addEventListener("input", () => { hint.textContent = strengthHint(n1.value); });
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
  const copy = (label: string, value: string) => h("div", { class: "org-kv" }, h("span", { class: "k" }, label), h("code", { class: "v" }, value), h("button", { class: "btn small", onclick: () => void copyText(value) }, t("복사")));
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
  body.append(
    h("h2", {}, t("2/2 · 2단계 인증 설정")),
    h("p", {}, t("1. 인증 앱에서 '직접 입력(설정 키)'을 골라 아래 키를 넣으세요.")),
    copy(t("설정 키"), r.secret),
    copy(t("otpauth 주소"), r.uri),
    h("p", {}, t("2. 복구 코드 {0}개를 안전한 곳에 적어 두세요. 폰을 잃어버렸을 때 한 번씩만 쓸 수 있습니다. 이 화면을 벗어나면 다시 볼 수 없습니다.", r.recovery_codes.length)),
    h("pre", { class: "org-secret" }, codes),
    h("div", { class: "actions" }, h("button", { class: "btn small", onclick: () => void copyText(codes) }, t("복구 코드 복사"))),
    h("label", { class: "check" }, saved, " ", t("복구 코드를 안전한 곳에 보관했습니다")),
    h("p", {}, t("3. 인증 앱에 나온 6자리 코드를 입력하면 설정이 끝납니다.")),
    field(t("인증 코드"), code),
    h("div", { class: "actions" }, done));
  code.focus();
}

// ---- ready: the servers I may open -----------------------------------------------------------------------

function logoutButton(repaint: () => Promise<void>): HTMLElement {
  return h("button", { class: "btn ghost", onclick: async () => { await api.org("m_logout"); await repaint(); } }, t("로그아웃"));
}

async function paintServers(page: HTMLElement, st: MemberStatus, repaint: () => Promise<void>, openServer: (id: string) => Promise<void>) {
  page.append(h("div", { class: "org-head" },
    h("div", {}, h("h2", {}, `${st.org ?? ""} · ${st.username ?? ""}`), h("div", { class: "sub" }, t("접속할 서버를 고르면 이 PC 에서 새 임시 키를 만들고, 호스트가 인증서를 발급합니다. 인증서는 몇 시간 뒤 저절로 쓸 수 없게 됩니다."))),
    h("div", {}, logoutButton(repaint))));
  const box = h("div", { class: "card" }, h("div", { class: "hint" }, t("불러오는 중…")));
  page.append(box);
  let list: MemberServer[];
  try {
    list = await api.org<MemberServer[]>("m_servers");
  } catch (e) {
    clear(box);
    box.append(h("p", { class: "err" }, errText(e)), h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => void repaint() }, t("다시 시도"))));
    return;
  }
  clear(box);
  if (!list.length) {
    box.append(h("p", { class: "hint" }, t("아직 접속이 허락된 서버가 없습니다. 관리자에게 요청하세요.")));
    return;
  }
  for (const s of list) {
    const btn = h("button", { class: "btn primary small", onclick: async () => {
      btn.disabled = true;
      try {
        const r = await api.org<{ id: string }>("m_connect_server", { server_id: s.id });
        await openServer(r.id);
      } catch (e) { toast(errText(e), "err"); btn.disabled = false; }
    } }, t("접속"));
    box.append(h("div", { class: "org-member", "data-server": s.name },
      h("span", { class: "org-name" }, s.name),
      h("span", { class: "hint" }, `${s.account}@${s.host}${s.port === 22 ? "" : `:${s.port}`}`),
      s.expires_at ? h("span", { class: "pill warn" }, t("권한 만료 {0}", fmtDateTime(s.expires_at))) : null,
      h("span", { class: "spacer" }), btn));
  }
}
