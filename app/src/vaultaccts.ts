// 계정 관리: 서버의 계정을 한 줄씩 — ESS 에 등록한 계정은 비밀번호·키를, 아직 등록하지 않은 계정은 [ESS에 등록] 을 보여 준다.
//
//   이름(ESS 접속 계정은 초록색) | 권한 | UID·홈·셸 |     ↻ ●●●●●●●● 👁 ✔    변경일    [키 관리] [편집]
//
// sudo 표시는 색으로만 구분한다(녹색 = 비밀번호를 묻는다, 주황 = 묻지 않는다).
import { api, errText, type AccountCreateReport, type KeyInfo, type Overview, type PasswordCheck, type PasswordPolicy, type Server, type ServerAccount, type SudoMode, type VaultAccount } from "./api";
import { accountFlagIcon } from "./accountpanel";
import { describe, passwordEntryActions } from "./keys";
import { t } from "./i18n";
import { loginMethodsOf, loginChoiceOf, loginChoiceText, type LoginRules } from "./loginmethods";
import { roleTags, sudoBadge, sudoModeOfRoles } from "./roles";
import { clear, copyText, field, fmtDate, h, modal, toast, type ModalAction } from "./util";

const MASK = "••••••••";
const DEFAULT_POLICY: PasswordPolicy = { min_len: 16, upper: true, lower: true, digit: true, symbol: true, no_ambiguous: true, max_age_days: 90 };
const SHOWN_MS = 10_000;


export interface AcctRow { tr: HTMLElement; srv: ServerAccount | null; name: string }

/** Ask for the vault password again (null = cancelled). */
async function askMaster(title: string): Promise<string | null> {
  const master = h("input", { type: "password", autocomplete: "off", placeholder: t("마스터 비밀번호") }) as HTMLInputElement;
  let out: string | null = null;
  await modal(title, field(t("마스터 비밀번호"), master, t("볼트를 연 비밀번호를 한 번 더 입력해야 보여 줍니다.")),
    [{ label: t("취소"), kind: "ghost" }, { label: t("보기"), kind: "primary", run: () => {
      if (!master.value) { toast(t("마스터 비밀번호를 입력하세요"), "err"); return false; }
      out = master.value;
      master.value = "";
    } }]);
  return out;
}

const iconBtn = (label: string, tip: string, on: () => void, cls = "btn small ghost") => h("button", { class: cls, type: "button", title: tip, onclick: on }, label);
const glyph = (g: string, tip: string, on: () => void) => h("button", { class: "va-icon", type: "button", title: tip, "aria-label": tip, onclick: on }, g);

function policyForm(p0: PasswordPolicy) {
  const len = h("input", { type: "number", min: "8", max: "64", value: String(p0.min_len), style: "width:80px" }) as HTMLInputElement;
  const box = (label: string, on: boolean) => { const c = h("input", { type: "checkbox", checked: on }) as HTMLInputElement; return { c, el: h("label", { style: "display:inline-flex;gap:6px;margin-right:14px" }, c, label) }; };
  const up = box(t("대문자"), p0.upper), lo = box(t("소문자"), p0.lower), di = box(t("숫자"), p0.digit), sy = box(t("기호"), p0.symbol), am = box(t("헷갈리는 글자(0 O 1 l I |) 빼기"), p0.no_ambiguous);
  const age = h("input", { type: "number", min: "0", max: "3650", value: String(p0.max_age_days), style: "width:80px" }) as HTMLInputElement;
  const get = (): PasswordPolicy => ({ min_len: Math.floor(Number(len.value) || 16), upper: up.c.checked, lower: lo.c.checked, digit: di.c.checked, symbol: sy.c.checked, no_ambiguous: am.c.checked, max_age_days: Math.max(0, Math.floor(Number(age.value) || 0)) });
  return { get, len: field(t("길이"), len), kinds: field(t("들어갈 글자"), h("div", {}, up.el, lo.el, di.el, sy.el, am.el)), age: field(t("교체 알림 주기(일)"), age, t("0 = 알리지 않음. 이 기간이 지나면 '교체 권장'이 표시됩니다.")) };
}

/** Two boxes on one line: what the account may do with sudo. Neither ticked = no sudo; ticking one unticks the other. */
function sudoPicker(current: SudoMode | null, canChange: boolean) {
  const opts: [SudoMode, string, string][] = [
    ["ask", t("비밀번호 묻기"), t("sudo 를 쓸 때 이 계정의 비밀번호를 묻습니다.")],
    ["nopasswd", t("묻지 않기 (NOPASSWD)"), t("비밀번호 없이 sudo 를 쓸 수 있습니다. 계정이 뚫리면 서버 전체가 뚫리니 꼭 필요한 계정에만 주세요.")],
  ];
  const inputs = opts.map(([v]) => h("input", { type: "checkbox", value: v, ...(v === current ? { checked: true } : {}), ...(canChange ? {} : { disabled: true }) }) as HTMLInputElement);
  inputs.forEach((i) => i.addEventListener("change", () => { if (i.checked) inputs.filter((o) => o !== i).forEach((o) => (o.checked = false)); }));
  const el = h("div", { class: "va-sudo-pick" }, ...opts.map(([, label, tip], i) => h("label", { title: tip }, inputs[i], h("b", {}, label))));
  return { el, value: (): SudoMode => (inputs.find((i) => i.checked)?.value as SudoMode) ?? "none" };
}

/** Two boxes on one line: how the account may log in. Ticked 키 = a key works, ticked 비밀번호 = the password works; at least one stays on. */
type LoginChoice = "key" | "password" | "either" | "both";
function loginPicker(current: LoginChoice | null, canChange: boolean) {
  const mk = (label: string, tip: string, on: boolean) => {
    const input = h("input", { type: "checkbox", ...(on ? { checked: true } : {}), ...(canChange ? {} : { disabled: true }) }) as HTMLInputElement;
    return { input, el: h("label", { title: tip }, input, h("b", {}, label)) };
  };
  const key = mk(t("키"), t("체크하면 키로 로그인할 수 있습니다."), current === "key" || current === "either" || current === "both");
  const pw = mk(t("비밀번호"), t("체크하면 비밀번호로 로그인할 수 있습니다."), current === "password" || current === "either" || current === "both");
  const el = h("div", { class: "va-sudo-pick" }, key.el, pw.el);
  const value = (): "key" | "password" | "either" | null => (key.input.checked && pw.input.checked ? "either" : key.input.checked ? "key" : pw.input.checked ? "password" : null);
  return { el, value, key: key.input, pw: pw.input };
}

/**
 * The accounts of one server as they are drawn on the 계정 관리 page.
 * `again` re-reads the server and redraws everything; `repaint` redraws from what is known.
 */
export function accountsCtl(ov: Overview, server: Server, onReload: () => Promise<void>, again: () => void, repaint: () => void) {
  let list: VaultAccount[] = [];
  let failed: string | null = null;
  let marks = new Map<string, PasswordCheck["state"]>();
  let verify: "pending" | "done" | "none" = "none";
  /** How sshd treats each account: undefined = not read yet, null = could not be read. */
  let rules: Map<string, LoginRules> | null | undefined;
  const timers: number[] = [];
  const loginKey = (): KeyInfo | undefined => ov.keys.find((k) => k.id === server.key_id);
  const pwLogin = () => loginKey()?.kind === "password";

  const load = async () => {
    try { list = await api.vaultAcctList(server.id); failed = null; } catch (e) { list = []; failed = errText(e); }
    marks = new Map();
    rules = undefined;
    verify = list.length && !server.ask_login && !pwLogin() ? "pending" : "none";
    if (verify === "pending") {
      api.vaultAcctVerify(server.id).then((r) => {
        if (r) { for (const c of r) marks.set(c.user, c.state); verify = "done"; } else verify = "none";
        repaint();
      }).catch(() => { verify = "none"; repaint(); });
    }
  };

  /** Read, as administrator, how sshd treats the accounts (afterwards the rows are redrawn with the 로그인 방식 column). */
  const loadRules = (accounts: ServerAccount[], privileged: boolean) => {
    if (!privileged) { rules = null; return; }
    const users = accounts.filter((a) => a.can_login).map((a) => a.name);
    if (!users.length) { rules = null; return; }
    rules = undefined;
    api.accountLoginRules(server.id, users).then((r) => { rules = r ? new Map(r.map((x) => [x.user, x])) : null; repaint(); }).catch(() => { rules = null; repaint(); });
  };

  const when = (a: { changed_at: number | null; created_at: number }) => h("span", { class: "muted", title: a.changed_at ? t("ESS 가 마지막으로 바꾼 날") : t("등록한 날 (ESS 가 바꾼 적은 없습니다)") }, fmtDate(a.changed_at ?? a.created_at));

  // ---- dialogs ------------------------------------------------------------------------------

  /** ＋ 계정 만들기: the account is really made on the server. */
  const createDialog = async () => {
    const name = h("input", { type: "text", autocomplete: "off", placeholder: t("예: deploy") }) as HTMLInputElement;
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 ESS 가 규칙에 맞게 만듭니다") }) as HTMLInputElement;
    const pf = policyForm(DEFAULT_POLICY);
    const sudo = sudoPicker("none", true);
    const withKey = h("input", { type: "checkbox" }) as HTMLInputElement;
    const result = h("div", { style: "margin-top:10px" });
    await modal(t("＋ 계정 만들기 — {0}", server.name), h("div", {},
      h("div", { class: "callout warn" }, t("서버에 새 계정을 실제로 만듭니다. ESS 가 접속 계정({0})으로 들어가 관리자 권한으로 만들고, 비밀번호는 볼트에 보관합니다. 이미 있는 계정을 ESS 에 올리려면 목록에서 [ESS에 등록] 을 쓰세요.", server.user)),
      field(t("계정 이름"), name), field(t("비밀번호"), pw), pf.len, pf.kinds, pf.age,
      field(t("sudo 권한"), sudo.el),
      h("label", { style: "display:flex;gap:8px;margin:8px 0" }, withKey, h("span", {}, t("이 계정의 키도 함께 만들어 넣기"), h("div", { class: "hint" }, t("계정 전용 키를 새로 만들어 서버에 넣고, 개인키는 볼트에 보관합니다.")))),
      result),
      [{ label: t("닫기"), kind: "ghost" }, { label: t("계정 만들기"), kind: "primary", run: async () => {
        if (!name.value.trim()) { toast(t("계정 이름을 입력하세요"), "err"); return false; }
        clear(result);
        result.append(h("div", { class: "muted" }, t("서버에 적용하는 중입니다… (창을 닫지 마세요)")));
        try {
          const r: AccountCreateReport = await api.vaultAcctCreate(server.id, name.value.trim(), pw.value || null, pf.get(), sudo.value(), withKey.checked, null);
          pw.value = "";
          clear(result);
          result.append(h("div", { class: `callout ${r.steps.every((s) => s.ok) ? "" : "warn"}` }, ...r.steps.map((s) => h("div", {}, `${s.ok ? "✔" : "✕"} ${s.what}: ${s.detail}`))));
          if (r.created) again();
        } catch (e) { clear(result); toast(errText(e), "err"); }
        return false;
      } }], { wide: true });
  };

  const rotateDialog = async (a: VaultAccount) => {
    const pf = policyForm(a.policy ?? DEFAULT_POLICY);
    const result = h("div", { style: "margin-top:10px" });
    await modal(t("'{0}' 비밀번호 회전", a.user), h("div", {},
      a.pending ? h("div", { class: "callout warn" }, t("이전 회전이 중간에 멈춰 있습니다. 같은 새 비밀번호로 이어서 진행하며, 아래 규칙은 이번에는 쓰이지 않습니다.")) : null,
      h("div", { class: "callout" }, t("새 비밀번호를 만들어 서버의 '{0}' 계정에 실제로 적용합니다. ESS 가 접속 계정({1})으로 들어가 관리자 권한으로 바꾸고, 서버에 반영된 것을 확인한 뒤에야 볼트의 비밀번호를 바꿉니다. 실패하면 아무것도 바꾸지 않습니다.", a.user, server.user)),
      pf.len, pf.kinds, pf.age, result),
      [{ label: t("닫기"), kind: "ghost" }, { label: t("회전 실행"), kind: "primary", run: async () => {
        clear(result);
        result.append(h("div", { class: "muted" }, t("서버에 적용하고 확인하는 중입니다…")));
        try {
          const r = await api.vaultAcctRotate(server.id, a.id, pf.get(), null);
          clear(result);
          result.append(h("div", { class: `callout ${r.outcome === "applied" ? "" : "warn"}` }, r.outcome === "applied" ? `✔ ${r.detail}` : `✕ ${r.detail}`,
            r.pending ? h("div", { class: "hint" }, t("새 비밀번호가 볼트에 남아 있습니다. 다시 회전하면 이어서 진행합니다.")) : null,
            r.outcome === "applied" ? null : h("div", { class: "hint" }, t("서버와 볼트의 비밀번호는 바뀌지 않았습니다."))));
          again();
        } catch (e) { clear(result); toast(errText(e), "err"); }
        return false;
      } }], { wide: true });
  };

  /** 키 관리 of the account ESS logs in with: its key is the server's key. */
  const loginKeyDialog = async (k: KeyInfo) => {
    const shared = k.servers_using > 1;
    const result = h("div", { style: "margin-top:10px" });
    await modal(t("'{0}' 키 관리", server.user), h("div", {},
      keyFacts(k.label, k.algorithm, k.fingerprint, k.created_at),
      h("div", { class: "callout", style: "margin-top:10px" }, shared
        ? t("지금 키 '{0}' 는 다른 서버 {1}대도 씁니다. 이 서버에만 새 키를 만들어 등록하고, 새 키로 로그인되는 것을 확인한 뒤에 이 서버의 키를 바꿉니다. 다른 서버는 그대로입니다.", k.label, k.servers_using - 1)
        : t("새 키를 만들어 '{0}' 서버에 등록하고, 새 키로 로그인되는 것을 확인한 뒤에 옛 키를 지웁니다. 중간에 실패하면 옛 키가 그대로 남아 접속이 끊기지 않습니다.", server.name)),
      result),
      [copyPub(k.public_openssh), { label: shared ? t("이 서버 전용 키로 바꾸기") : t("새 키로 교체"), kind: "primary", run: async () => {
        clear(result);
        result.append(h("div", { class: "muted" }, t("서버에 적용하고 확인하는 중입니다… (창을 닫지 마세요)")));
        try {
          const rep = await api.rotate(k.id, null, [server.id]);
          clear(result);
          const d = rep.servers[0] ? describe(rep.servers[0].outcome) : { text: t("건너뜀"), kind: "warn" as const };
          result.append(h("div", { class: `callout ${d.kind === "ok" ? "" : "warn"}` }, d.kind === "ok" ? `✔ ${d.text}` : `✕ ${d.text}`));
          await onReload();
        } catch (e) { clear(result); toast(errText(e), "err"); }
        return false;
      } }], { wide: true, corner: true });
  };

  const keyFacts = (label: string, algorithm: string, fingerprint: string, created: number) => h("div", {},
    h("div", {}, h("b", {}, label)),
    h("div", { class: "muted mono small" }, `${algorithm.replace("ssh-", "")} · ${fingerprint}`),
    h("div", { class: "muted small" }, t("만든 날 {0}", fmtDate(created))));

  /** 공개키 복사: a footer button that copies and keeps the dialog open. */
  const copyPub = (pub: string): ModalAction => ({ label: t("공개키 복사"), kind: "ghost", run: () => { void copyText(pub, t("공개키를 복사했습니다")); return false; } });

  /** 키 관리 of any other registered account: its own key (made here, kept in the vault, put in its authorized_keys). */
  const accountKeyDialog = async (a: VaultAccount, srv: ServerAccount | null) => {
    const k = a.key_id ? ov.keys.find((x) => x.id === a.key_id) : undefined;
    const result = h("div", { style: "margin-top:10px" });
    const others = srv?.keys?.length ?? 0;
    await modal(t("'{0}' 키 관리", a.user), h("div", {},
      k ? keyFacts(k.label, k.algorithm, k.fingerprint, k.created_at)
        : h("div", { class: "muted" }, t("이 계정에는 ESS 가 만든 키가 없습니다."), others ? ` ${t("(서버에는 이 계정에 등록된 다른 키 {0}개가 있습니다 — ESS 는 그 키를 건드리지 않습니다.)", others)}` : ""),
      h("div", { class: "callout", style: "margin-top:10px" }, k
        ? t("새 키를 만들어 이 계정의 authorized_keys 에 넣고, 옛 키는 그 파일에서 뺍니다. 키는 이 계정 전용이고 다른 계정·서버와 나누지 않습니다. 개인키는 볼트에만 보관됩니다.")
        : t("이 계정 전용 키를 새로 만들어 서버의 authorized_keys 에 넣습니다. 개인키는 볼트에만 보관됩니다. 비밀번호로 쓰던 계정을 키로 바꾸는 첫 단계로도 쓸 수 있습니다.")),
      result),
      [...(k ? [copyPub(k.public_openssh)] : []), { label: k ? t("새 키로 교체") : t("키 만들기"), kind: "primary", run: async () => {
        clear(result);
        result.append(h("div", { class: "muted" }, t("서버에 적용하는 중입니다… (창을 닫지 마세요)")));
        try {
          const r = await api.vaultAcctKeySet(server.id, a.id, null);
          clear(result);
          result.append(h("div", { class: `callout ${r.outcome === "applied" ? "" : "warn"}` }, r.outcome === "applied" ? `✔ ${r.detail}` : `✕ ${r.detail}`));
          await onReload();
          again();
        } catch (e) { clear(result); toast(errText(e), "err"); }
        return false;
      } }], { wide: true, corner: true });
  };

  /** 편집: for an account ESS keeps (`a`) or one it does not know yet (`a` null) — setting anything there registers it. */
  const editDialog = async (a0: VaultAccount | null, name: string, srv: ServerAccount | null, privileged: boolean) => {
    let a = a0;
    const isLogin = name === server.user;
    const note = h("input", { type: "text", autocomplete: "off", value: a?.note ?? "" }) as HTMLInputElement;
    const pf = policyForm(a?.policy ?? DEFAULT_POLICY);
    const known = !!srv && privileged;
    const current: SudoMode | null = known ? sudoModeOfRoles(srv!.roles) : null;
    const viaGroup = !!srv && srv.roles.some((r) => /^관리자\((sudo|wheel|admin) 그룹\)$/.test(r));
    const sudo = sudoPicker(current, known);
    const ur = rules?.get(name);
    const canLogin = !!srv?.can_login && !!ur;
    const nowLogin = ur ? loginChoiceOf(ur) : null;
    const lm = loginPicker(nowLogin, canLogin);
    // a way in for an account that has none yet, or the password it uses now (to keep it), when it is not registered
    const noWay = !a && srv?.password === "locked";
    const mkKey = h("input", { type: "checkbox" }) as HTMLInputElement;
    const mkPw = h("input", { type: "checkbox" }) as HTMLInputElement;
    const keepPw = h("input", { type: "password", autocomplete: "off", placeholder: t("(선택) 지금 쓰는 비밀번호를 볼트에 보관") }) as HTMLInputElement;
    const way = (box: HTMLInputElement, title: string, tip: string) => h("label", { class: "va-adopt-opt" }, box, h("span", {}, h("b", {}, title), h("span", { class: "muted small" }, ` — ${tip}`)));
    // a way in that the login method forbids is no way in: making a key turns 키 on there (and 비밀번호 for a password)
    // One way chosen: that one is forced on in 로그인 방식 (it cannot be unticked). Both chosen: both on, and free to change.
    // None chosen: the boxes are as the server has them.
    if (canLogin) {
      const k0 = lm.key.checked, p0 = lm.pw.checked;
      const sync = () => {
        const k = mkKey.checked, w = mkPw.checked;
        lm.key.disabled = k && !w; lm.pw.disabled = w && !k;
        if (k) lm.key.checked = true;
        if (w) lm.pw.checked = true;
        if (!k && !w) { lm.key.checked = k0; lm.pw.checked = p0; }
      };
      mkKey.addEventListener("change", sync);
      mkPw.addEventListener("change", sync);
    }
    const wayField: Node | null = a ? null : noWay
      ? field(t("로그인 수단 만들기"), h("div", {},
        way(mkKey, t("키"), t("ESS 가 이 계정 전용 키를 만들어 서버에 넣습니다. 비밀번호는 필요 없습니다.")),
        way(mkPw, t("비밀번호"), t("ESS 가 안전한 비밀번호를 만들어 서버에 적용하고 볼트에 보관합니다(잠금이 풀립니다)."))),
        t("지금은 이 계정으로 로그인할 방법이 없습니다(비밀번호가 잠겨 있고 키도 없음). 고르지 않으면 만들지 않습니다."))
      : field(t("비밀번호 보관"), keepPw, t("적으면 ESS 의 볼트에 보관만 합니다(서버는 바꾸지 않음). 나중에 여기서 보거나 새로 바꿀 수 있습니다."));
    await modal(t("'{0}' 계정 편집", name), h("div", {},
      !a ? h("div", { class: "callout" }, t("이 계정은 아직 ESS 에 등록되어 있지 않습니다. 여기서 무언가 설정하면 자동으로 ESS 에 등록됩니다. 아무것도 바꾸지 않고 닫으면 그대로입니다.")) : null,
      field(t("메모"), note), pf.age, wayField,
      field(t("sudo 권한"), sudo.el, known ? (viaGroup ? t("이 계정은 서버의 관리자 그룹(sudo·wheel)에도 들어 있습니다. 둘 다 끄더라도 그 그룹의 권한은 ESS 가 바꾸지 않습니다.") : t("서버에 규칙 파일(essrule-acct-…)을 써서 정합니다. 둘 다 끄면 ESS 가 준 규칙을 지웁니다.")) : t("관리자 권한으로 읽어야 바꿀 수 있습니다.")),
      field(t("로그인 방식"), lm.el, canLogin
        ? t("둘 다 켜면 둘 중 하나로 로그인할 수 있습니다. 하나는 꼭 켜 두세요. 바꾸면 이 계정에만 적용되는 설정을 서버에 씁니다 (검사하고, 로그인이 되는지 확인한 뒤 확정하며, 실패하면 되돌립니다).")
        : t("이 서버의 로그인 설정을 읽지 못했거나 로그인할 수 없는 계정이라 바꿀 수 없습니다.")),
      a ? h("div", { style: "margin-top:10px" }, h("button", { class: "btn small danger", type: "button", onclick: async (ev: Event) => {
        if (!confirm(t("'{0}' 계정을 ESS 의 목록에서 뺄까요? 서버의 계정은 그대로 두고, 볼트에 보관한 비밀번호와 ESS 가 만든 키만 지웁니다.", name))) return;
        try { await api.vaultAcctRemove(server.id, a!.id); (ev.target as HTMLElement).closest(".modal")?.querySelector<HTMLElement>(".modal-actions .btn.ghost")?.click(); await onReload(); again(); } catch (e) { toast(errText(e), "err"); }
      } }, t("목록에서 빼기"))) : null),
      [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
        const mode = sudo.value();
        const choice = lm.value();
        const loginChanged = canLogin && nowLogin !== null && !(choice === nowLogin || (choice === "either" && nowLogin === "both"));
        const sudoChanged = known && mode !== current;
        const prevAge = (a?.policy ?? DEFAULT_POLICY).max_age_days;
        if (!a) {
          // nothing set: nothing done, nothing registered
          const asked = mkKey.checked || mkPw.checked || !!keepPw.value || !!note.value.trim() || pf.get().max_age_days !== prevAge || sudoChanged || loginChanged;
          if (!asked) return true;
          try {
            if (mkKey.checked || mkPw.checked) {
              const r = await api.vaultAcctAdopt(server.id, name, mkKey.checked && mkPw.checked ? "both" : mkKey.checked ? "key" : "password", mkPw.checked ? pf.get() : null, null);
              if (r.outcome !== "applied") { toast(`${r.detail} ${t("서버와 볼트는 바뀌지 않았습니다.")}`, "err"); return false; }
              toast(r.detail, "ok");
            } else if (keepPw.value) await api.vaultAcctAdd(server.id, name, keepPw.value, note.value, pf.get());
            else await api.vaultAcctAddKeyOnly(server.id, name, pf.get());
            keepPw.value = "";
            a = (await api.vaultAcctList(server.id)).find((x) => x.user === name) ?? null;
          } catch (e) { toast(errText(e), "err"); return false; }
        }
        if (a) {
          try {
            const prev = a.policy ?? DEFAULT_POLICY;
            await api.vaultAcctUpdate(server.id, a.id, note.value, { ...prev, max_age_days: pf.get().max_age_days });
          } catch (e) { toast(errText(e), "err"); return false; }
        }
        if (sudoChanged) {
          const ok = await confirmSudo(name, mode, isLogin);
          if (ok) {
            try {
              const r = await api.vaultAcctSudoSet(server.id, name, mode, null);
              toast(r.detail, r.outcome === "applied" ? "ok" : "err");
            } catch (e) { toast(errText(e), "err"); }
          }
        }
        if (loginChanged) {
          if (!choice) { toast(t("키와 비밀번호 중 하나는 켜 두어야 합니다. 로그인 방식은 바꾸지 않았습니다."), "err"); again(); return; }
          if (confirm(t("'{0}' 계정의 로그인 방식을 '{1}'(으)로 바꿉니다. 서버의 sshd 설정에 이 계정만의 항목을 쓰고, 검사한 뒤 새로 로그인해 보고 확정합니다. 진행할까요?", name, loginChoiceText(choice)))) {
            try {
              const r = await api.vaultAcctLoginMethod(server.id, name, choice);
              toast(r.detail, r.outcome === "applied" ? "ok" : "err");
            } catch (e) { toast(errText(e), "err"); }
          }
        }
        again();
      } }], { wide: true });
  };

  /** Show what a sudo choice writes on the server and ask once more. */
  const confirmSudo = async (user: string, mode: SudoMode, isLogin: boolean): Promise<boolean> => {
    let pv: Awaited<ReturnType<typeof api.vaultAcctSudoPreview>> = null;
    try { pv = await api.vaultAcctSudoPreview(user, mode); } catch (e) { toast(errText(e), "err"); return false; }
    const body = h("div", {},
      mode === "none"
        ? h("div", { class: "callout" }, t("'{0}' 계정에 ESS 가 준 sudo 규칙 파일(essrule-acct-…)을 서버에서 지웁니다.", user))
        : h("div", { class: "callout" }, t("서버의 {0} 에 다음 한 줄을 씁니다. visudo 로 검사하고, 문제가 있으면 되돌립니다.", pv?.file ?? "/etc/sudoers.d"), h("pre", { class: "mono", style: "margin:6px 0 0;white-space:pre-wrap" }, pv?.line ?? "")),
      ...(pv?.warnings ?? []).map((w) => h("div", { class: "callout warn" }, w)),
      isLogin && mode === "none" ? h("div", { class: "callout warn" }, t("이 계정은 ESS 가 서버에 접속할 때 쓰는 계정입니다. sudo 를 없애면 ESS 는 서버를 바꾸는 작업을 할 수 없게 됩니다.")) : null,
      isLogin && mode === "nopasswd" ? h("div", { class: "callout warn" }, t("ESS 접속 계정에 비밀번호 없는 sudo 를 주면, 이 PC 의 키가 유출되었을 때 서버 전체가 넘어갑니다.")) : null);
    const i = await modal(t("sudo 권한 적용 — {0}", user), body, [{ label: t("취소"), kind: "ghost" }, { label: t("서버에 적용"), kind: "primary" }]);
    return i === 1;
  };

  // ---- rows ----------------------------------------------------------------------------------

  const row = (srv: ServerAccount | null, reg: VaultAccount | null, privileged: boolean): HTMLElement => {
    const name = srv?.name ?? reg!.user;
    const isLogin = name === server.user;
    const lk = loginKey();
    const loginPw = isLogin && pwLogin() && lk ? lk : null; // ESS logs in with a password: the credential is the key entry
    const roles = srv?.roles ?? [];
    const keyed = (isLogin && lk?.kind === "key") || !!reg?.key_id || (srv?.keys?.length ?? 0) > 0;
    const keyTip = [reg?.key_id ? t("ESS 가 만든 키: {0}", ov.keys.find((k) => k.id === reg.key_id)?.label ?? "") : "", isLogin && lk?.kind === "key" ? t("ESS 접속 키: {0}", lk.label) : "", srv?.keys?.length ? t("서버의 authorized_keys: {0}개", srv.keys.length) : ""].filter(Boolean).join("\n");

    // fixed columns, each thing always in its own place (an empty cell stays empty, nothing shifts): 계정 | 권한 | UID·홈·셸
    const nameCell = h("td", {},
      h("div", { class: "va-name" },
        h("b", isLogin ? { class: "va-main", title: t("ESS가 이 서버에 접속할 때 쓰는 계정") } : {}, name),
        accountFlagIcon(srv, [srv ? "" : t("서버의 계정 목록에서 찾지 못했습니다"), reg?.note ?? ""].filter(Boolean)),
        srv?.logged_in ? h("span", { class: "pill ok sr-on" }, t("접속 중")) : null));
    const sudoGo = privileged && srv ? sudoBadge(roles) : null;
    if (sudoGo) { sudoGo.style.cursor = "pointer"; sudoGo.title = `${sudoGo.title ? sudoGo.title + "\n" : ""}${t("눌러서 이 서버의 sudo 규칙 탭 열기")}`; sudoGo.addEventListener("click", () => window.dispatchEvent(new CustomEvent("ess-goto-perm", { detail: "sudo" }))); }
    const roleCell = h("td", {}, h("div", { class: "va-roles" }, sudoGo, srv ? roleTags(roles, { sudo: false }) : null));
    // one line of /etc/passwd (name:x:uid:gid:comment:home:shell), every field in its own colour
    const f = (cls: string, text: string, tip: string) => h("span", { class: `pw-f ${cls}`, title: tip }, text);
    const sep = () => h("span", { class: "pw-sep" }, ":");
    const idCell = h("td", {}, srv
      ? h("div", { class: "va-pw-id", title: `${srv.name}:x:${srv.uid}:${srv.gid}:${srv.comment}:${srv.home}:${srv.shell}` },
        f("pw-n", srv.name, t("계정 이름")), sep(), f("pw-x", "x", t("비밀번호는 /etc/shadow 에 따로 있습니다")), sep(),
        f("pw-u", String(srv.uid), t("UID (사용자 번호)")), sep(), f("pw-g", String(srv.gid), t("GID (기본 그룹 번호)")), sep(),
        f("pw-c", srv.comment, t("설명(GECOS)")), sep(), f("pw-h", srv.home, t("홈 폴더")), sep(), f("pw-s", srv.shell, t("로그인 셸")))
      : h("span", { class: "muted small" }, "—"));

    // password
    let pwCell: HTMLElement;
    const state = marks.get(name);
    const mark = reg && state === "ok" ? h("span", { class: "va-mark ok", title: t("서버에 기록된 비밀번호와 일치합니다") }, "✔")
      : reg && state === "mismatch" ? h("span", { class: "va-mark bad", title: t("보관한 비밀번호가 서버와 다릅니다. ↻ 로 새로 바꾸거나, 편집에서 보관한 값을 바로잡으세요.") }, "⚠") : null;
    if (reg || loginPw) {
      const act = loginPw ? passwordEntryActions(loginPw, ov, onReload) : null;
      const mask = h("span", { class: "mono" }, MASK);
      const holder = h("div", { class: "va-pw" });
      const idle = () => {
        clear(holder);
        if (reg && !reg.has_password) {
          holder.append(glyph("↻", t("비밀번호를 정해 서버에 적용하고 볼트에 보관합니다"), () => void rotateDialog(reg)), h("span", { class: "muted", title: t("이 계정은 키로만 등록되어 있어 보관한 비밀번호가 없습니다") }, t("없음 (키 전용)")));
          return;
        }
        holder.append(
          glyph("↻", t("서버의 비밀번호를 새 값으로 바꿉니다"), () => (act ? void act.rotate() : void rotateDialog(reg!))),
          mask,
          glyph("👁", t("마스터 비밀번호를 입력하면 잠시 보여 줍니다"), () => (act ? void act.reveal() : void reveal(reg!, holder, idle))),
          ...(mark ? [mark] : []));
      };
      idle();
      pwCell = h("td", {}, holder);
    } else {
      // not registered: only the state is shown here; 편집 (right end) is where one sets anything, which registers it
      const st = srv && privileged ? srv.password : "unknown";
      pwCell = h("td", {}, h("div", { class: "va-pw" },
        st === "locked" ? h("span", { class: "va-locked" }, h("span", { class: "muted", title: t("비밀번호로는 로그인할 수 없는 계정입니다 (키로만 접속하거나 막 만든 계정).") }, t("잠김")))
          : st === "empty" ? h("span", { class: "bad", title: t("비밀번호가 비어 있어 누구나 로그인할 수 있는 상태입니다. 서버에서 비밀번호를 정하거나 계정을 잠그세요.") }, t("비어 있음!"))
          : h("span", { class: "muted", title: t("ESS 에 등록되어 있지 않습니다. 오른쪽 [편집]에서 설정하면 등록됩니다.") }, "—")));
    }

    // 로그인 방식
    const lm = loginMethodsOf(srv ?? ({ name, can_login: true, keys: null, password: "unknown" } as unknown as ServerAccount), (rules ?? undefined)?.get(name));
    const chip = (text: string, cls: string, tip: string) => h("span", { class: `va-lm ${cls}`, title: tip }, text);
    const lmKids: Node[] = [];
    if (!srv || !privileged) lmKids.push(h("span", { class: "muted", title: t("관리자 권한으로 읽으면 보입니다") }, "—"));
    else if (rules === undefined && lm === null) lmKids.push(h("span", { class: "muted" }, "…"));
    else if (!lm) lmKids.push(h("span", { class: "muted", title: t("서버의 sshd 설정을 읽지 못했습니다 (sshd 를 찾지 못했거나 읽을 권한이 없습니다)") }, "—"));
    else if (lm.none) lmKids.push(chip(t("불가"), "off", lm.none));
    else if (lm.both) lmKids.push(chip(t("키 + 비밀번호"), "both", t("두 가지를 차례로 모두 통과해야 로그인됩니다 (서버 설정 AuthenticationMethods).")));
    else {
      if (lm.key === "yes") lmKids.push(chip(t("키"), "key", t("키로 로그인할 수 있습니다")));
      if (lm.password === "yes") lmKids.push(chip(t("비밀번호"), "pw", t("비밀번호로 로그인할 수 있습니다")));
      if (lm.key === "unknown" || lm.password === "unknown") lmKids.push(chip("?", "unk", [lm.key === "unknown" ? t("키 로그인 여부를 확인하지 못했습니다") : "", lm.password === "unknown" ? t("비밀번호 로그인 여부를 확인하지 못했습니다") : ""].filter(Boolean).join("\n")));
      if (!lmKids.length) lmKids.push(chip(t("불가"), "off", [lm.keyWhy, lm.passwordWhy].filter(Boolean).join("\n")));
      // it holds a key, but the server does not let a key in: grey, so that the key is not taken for a way in
      else if (lm.key === "no" && keyed) lmKids.unshift(chip(t("키 막힘"), "off", lm.keyWhy));
    }
    if (lm && !lm.none && lm.caveats.length) lmKids.push(h("span", { class: "va-lm-note", title: lm.caveats.join("\n") }, "ⓘ"));
    const offTip = lm && !lm.none ? [lm.key === "no" ? `${t("키")}: ${lm.keyWhy}` : "", lm.password === "no" ? `${t("비밀번호")}: ${lm.passwordWhy}` : ""].filter(Boolean).join("\n") : "";
    const lmCell = h("td", { title: [offTip, keyed ? t("서버에 SSH 키가 등록되어 있습니다.") + (keyTip ? "\n" + keyTip : "") : ""].filter(Boolean).join("\n") }, h("div", { class: "va-lms" }, ...lmKids));

    // date
    const dateKids: (Node | string | null)[] = [];
    if (reg) {
      dateKids.push(when(reg));
      if (reg.due) dateKids.push(h("span", { class: "pill warn", style: "margin-left:6px", title: t("정한 교체 주기가 지났습니다") }, t("교체 권장")));
      if (reg.pending) dateKids.push(h("span", { class: "pill bad", style: "margin-left:6px", title: t("중단된 회전의 새 비밀번호가 볼트에 남아 있습니다") }, t("회전 중단됨")));
    } else if (loginPw) {
      dateKids.push(h("span", { class: "muted" }, fmtDate(loginPw.changed_at ?? loginPw.created_at)));
      if (loginPw.due_for_rotation) dateKids.push(h("span", { class: "pill warn", style: "margin-left:6px" }, t("교체 권장")));
    } else if (srv?.pw_changed) dateKids.push(h("span", { class: "muted", title: t("서버에 기록된 비밀번호 변경일") }, fmtDate(srv.pw_changed)));
    const dateCell = h("td", {}, ...dateKids);

    // buttons
    const acts: HTMLElement[] = [];
    if (isLogin && lk?.kind === "key") acts.push(iconBtn(t("키 관리"), t("이 서버에 접속하는 키를 보고 바꿉니다"), () => void loginKeyDialog(lk)));
    else if (reg) acts.push(iconBtn(t("키 관리"), t("이 계정 전용 키를 보고, 만들고, 바꿉니다"), () => void accountKeyDialog(reg, srv)));
    if (reg || srv) acts.push(iconBtn(t("편집"), reg ? t("메모·알림 주기·sudo 권한·로그인 방식 바꾸기, 목록에서 빼기") : t("sudo 권한·로그인 방식 바꾸기. 무언가 설정하면 ESS 에 등록됩니다"), () => void editDialog(reg, name, srv, privileged)));
    const actCell = h("td", { class: "va-act" }, ...acts);

    return h("tr", { class: srv?.flags.length ? "flag" : "" }, nameCell, roleCell, idCell, pwCell, lmCell, dateCell, actCell);
  };

  /** Show a stored password in place for a few seconds. */
  const reveal = async (a: VaultAccount, holder: HTMLElement, idle: () => void) => {
    const master = await askMaster(t("'{0}' 비밀번호 보기", a.user));
    if (!master) return;
    try {
      const r = await api.vaultAcctReveal(server.id, a.id, master);
      const value = r.pending ?? r.current;
      clear(holder);
      let timer = 0;
      const hide = () => { window.clearTimeout(timer); if (holder.isConnected) idle(); };
      // The shown value can be typed over; only the copy kept in the vault changes, never the server.
      const edit = h("input", { type: "text", class: "mono va-pw-edit", value, autocomplete: "off", spellcheck: "false", style: "letter-spacing:0" }) as HTMLInputElement;
      const save = glyph("💾", t("보관한 값만 바꿉니다 (서버의 비밀번호는 바꾸지 않습니다)"), async () => {
        if (!edit.value || edit.value === value) return;
        try { await api.vaultAcctSetPassword(server.id, a.id, edit.value); toast(t("보관한 비밀번호를 바꿨습니다. 서버는 그대로입니다."), "ok"); window.clearTimeout(timer); await onReload(); again(); }
        catch (e) { toast(errText(e), "err"); }
      });
      save.style.display = "none";
      edit.addEventListener("input", () => { window.clearTimeout(timer); save.style.display = edit.value && edit.value !== value ? "" : "none"; });
      holder.append(
        edit,
        glyph("⧉", t("복사"), () => void copyText(edit.value, t("복사했습니다 (클립보드는 잠시 뒤 비워 주세요)"))),
        save,
        glyph("✕", t("가리기"), hide),
        ...(r.pending ? [h("span", { class: "pill warn", title: t("중단된 회전이 남아 있습니다. 서버에는 이 새 비밀번호가 이미 적용되어 있을 수 있습니다.") }, t("회전 중"))] : []));
      timer = window.setTimeout(hide, SHOWN_MS);
      timers.push(timer);
    } catch (e) { toast(errText(e), "err"); }
  };

  /** One row per account of the server, then the registered accounts the server does not list. */
  const rows = (accounts: ServerAccount[], privileged: boolean): AcctRow[] => {
    timers.splice(0).forEach((x) => window.clearTimeout(x));
    const byName = new Map(list.map((a) => [a.user, a]));
    const out: AcctRow[] = accounts.map((a) => ({ srv: a, name: a.name, tr: row(a, byName.get(a.name) ?? null, privileged) }));
    const seen = new Set(accounts.map((a) => a.name));
    for (const reg of list) if (!seen.has(reg.user)) out.push({ srv: null, name: reg.user, tr: row(null, reg, privileged) });
    return out;
  };

  const head = () => h("tr", {}, ...[t("계정"), t("권한"), t("계정정보"), t("비밀번호"), t("로그인 방식"), t("변경일"), ""].map((c) => h("th", {}, c)));
  const createButton = () => h("button", { class: "btn small", type: "button", title: t("서버에 새 계정을 실제로 만듭니다"), onclick: () => void createDialog() }, t("＋ 계정 만들기"));
  const hint = (): HTMLElement | null => {
    if (failed) return h("div", { class: "callout bad" }, failed);
    if (verify === "pending") return h("div", { class: "muted small", style: "margin:4px 2px" }, t("보관한 비밀번호가 서버와 맞는지 확인하는 중…"));
    if (list.length && verify === "none" && !server.ask_login && !pwLogin()) return h("div", { class: "muted small", style: "margin:4px 2px" }, t("보관한 비밀번호가 서버와 맞는지는 확인하지 못했습니다 (관리자 권한을 쓸 수 없거나 서버에 확인 도구(perl·python)가 없습니다)."));
    return null;
  };

  return { load, loadRules, rows, head, createButton, hint, list: () => list };
}
