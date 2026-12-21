// 서버별 계정 목록 맨 위: ESS 에 등록한 계정과 비밀번호 (접속 계정·sudo 비밀번호 포함).
import { api, errText, type KeyInfo, type Overview, type PasswordPolicy, type Server, type VaultAccount } from "./api";
import { describe, passwordEntryActions } from "./keys";
import { t } from "./i18n";
import { clear, copyText, field, fmtDate, h, modal, toast } from "./util";

const MASK = "••••••••";
const DEFAULT_POLICY: PasswordPolicy = { min_len: 16, upper: true, lower: true, digit: true, symbol: true, no_ambiguous: true, max_age_days: 90 };

/** Ask for the vault password again, then show the value for 30 seconds. */
async function revealWith(title: string, fetch: (master: string) => Promise<{ current: string; pending?: string | null }>) {
  const master = h("input", { type: "password", autocomplete: "off", placeholder: t("마스터 비밀번호") }) as HTMLInputElement;
  const shown = h("div", { style: "display:none" });
  let timer: number | undefined;
  const hide = () => { shown.style.display = "none"; clear(shown); };
  const line = (label: string, value: string) => h("div", { style: "display:flex;gap:8px;align-items:center;margin:6px 0" },
    h("span", { class: "hint", style: "min-width:90px" }, label),
    h("code", { class: "mono", style: "user-select:all;word-break:break-all;flex:1" }, value),
    h("button", { class: "btn small", type: "button", onclick: () => void copyText(value, t("복사했습니다 (클립보드는 잠시 뒤 비워 주세요)")) }, t("복사")));
  await modal(title, h("div", {},
    field(t("마스터 비밀번호"), master, t("볼트를 연 비밀번호를 한 번 더 입력해야 보여 줍니다. 값은 30초 뒤에 다시 가려집니다.")), shown),
    [{ label: t("닫기"), kind: "ghost" }, { label: t("보기"), kind: "primary", run: async () => {
      try {
        const r = await fetch(master.value);
        master.value = "";
        clear(shown);
        shown.append(line(t("현재 비밀번호"), r.current));
        if (r.pending) shown.append(line(t("회전 중인 새 비밀번호"), r.pending), h("div", { class: "hint" }, t("중단된 회전이 남아 있습니다. 서버에는 이 새 비밀번호가 이미 적용되어 있을 수 있습니다.")));
        shown.style.display = "";
        window.clearTimeout(timer);
        timer = window.setTimeout(hide, 30_000);
      } catch (e) { toast(errText(e), "err"); }
      return false;
    } }]);
  window.clearTimeout(timer);
  hide();
}

/** The card shown at the top of the account list of `server`. */
export function vaultAccountsCard(ov: Overview, server: Server, onReload: () => Promise<void>): HTMLElement {
  const card = h("div", { class: "sr-card va-card" });
  let list: VaultAccount[] = [];
  let failed: string | null = null;

  const refresh = async () => {
    try { list = await api.vaultAcctList(server.id); failed = null; } catch (e) { failed = errText(e); }
    paint();
  };

  const loginKey = (): KeyInfo | undefined => ov.keys.find((k) => k.id === server.key_id);

  const when = (a: { changed_at: number | null; created_at: number }) => h("span", { class: "muted", title: a.changed_at ? t("ESS 가 마지막으로 바꾼 날") : t("등록한 날 (ESS 가 바꾼 적은 없습니다)") }, fmtDate(a.changed_at ?? a.created_at));
  const iconBtn = (label: string, tip: string, on: () => void) => h("button", { class: "btn small ghost", type: "button", title: tip, onclick: on }, label);

  const policyForm = (p0: PasswordPolicy) => {
    const len = h("input", { type: "number", min: "8", max: "64", value: String(p0.min_len), style: "width:80px" }) as HTMLInputElement;
    const box = (label: string, on: boolean) => { const c = h("input", { type: "checkbox", checked: on }) as HTMLInputElement; return { c, el: h("label", { style: "display:inline-flex;gap:6px;margin-right:14px" }, c, label) }; };
    const up = box(t("대문자"), p0.upper), lo = box(t("소문자"), p0.lower), di = box(t("숫자"), p0.digit), sy = box(t("기호"), p0.symbol), am = box(t("헷갈리는 글자(0 O 1 l I |) 빼기"), p0.no_ambiguous);
    const age = h("input", { type: "number", min: "0", max: "3650", value: String(p0.max_age_days), style: "width:80px" }) as HTMLInputElement;
    const get = (): PasswordPolicy => ({ min_len: Math.floor(Number(len.value) || 16), upper: up.c.checked, lower: lo.c.checked, digit: di.c.checked, symbol: sy.c.checked, no_ambiguous: am.c.checked, max_age_days: Math.max(0, Math.floor(Number(age.value) || 0)) });
    return { get, len: field(t("길이"), len), kinds: field(t("들어갈 글자"), h("div", {}, up.el, lo.el, di.el, sy.el, am.el)), age: field(t("교체 알림 주기(일)"), age, t("0 = 알리지 않음. 이 기간이 지나면 '교체 권장'이 표시됩니다.")) };
  };

  const addDialog = async (preset?: string) => {
    const user = h("input", { type: "text", autocomplete: "off", placeholder: t("예: deploy"), ...(preset ? { value: preset, readonly: "" } : {}) }) as HTMLInputElement;
    const pw = h("input", { type: "password", autocomplete: "off" }) as HTMLInputElement;
    const note = h("input", { type: "text", autocomplete: "off", placeholder: t("예: 배포용 · 홍길동") }) as HTMLInputElement;
    const pf = policyForm(DEFAULT_POLICY);
    await modal(t("계정 등록 — {0}", server.name), h("div", {},
      h("div", { class: "callout" }, t("서버에는 아무것도 하지 않고, 이 계정이 지금 쓰고 있는 비밀번호를 볼트에 기록만 합니다. 나중에 여기서 보거나, ESS 가 서버의 비밀번호를 새로 바꿀 수 있습니다.")),
      field(t("계정 이름"), user), field(t("현재 비밀번호"), pw), field(t("메모 (선택)"), note), pf.age),
      [{ label: t("취소"), kind: "ghost" }, { label: t("등록"), kind: "primary", run: async () => {
        if (!user.value.trim() || !pw.value) { toast(t("계정 이름과 비밀번호를 입력하세요"), "err"); return false; }
        try { await api.vaultAcctAdd(server.id, user.value, pw.value, note.value, pf.get()); } catch (e) { toast(errText(e), "err"); return false; }
        pw.value = "";
        await refresh();
      } }]);
  };

  const editDialog = async (a: VaultAccount) => {
    const note = h("input", { type: "text", autocomplete: "off", value: a.note }) as HTMLInputElement;
    const pf = policyForm(a.policy ?? DEFAULT_POLICY);
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("바꾸지 않으려면 비워 두세요") }) as HTMLInputElement;
    await modal(t("'{0}' 계정 편집", a.user), h("div", {},
      field(t("메모"), note), pf.age,
      field(t("보관한 비밀번호 바로잡기"), pw, t("서버에서 직접 비밀번호를 바꿨다면 여기에 새 값을 적어 두세요. 서버는 바꾸지 않고 볼트의 기록만 바꿉니다.")),
      h("div", { style: "margin-top:10px" }, h("button", { class: "btn small danger", type: "button", onclick: async (ev: Event) => {
        if (!confirm(t("'{0}' 계정을 ESS 의 목록에서 뺄까요? 서버의 계정은 그대로 두고, 볼트에 보관한 비밀번호만 지웁니다.", a.user))) return;
        try { await api.vaultAcctRemove(server.id, a.id); (ev.target as HTMLElement).closest(".modal")?.querySelector<HTMLElement>(".modal-actions .btn.ghost")?.click(); await refresh(); } catch (e) { toast(errText(e), "err"); }
      } }, t("목록에서 빼기")))),
      [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
        try {
          const prev = a.policy ?? DEFAULT_POLICY;
          await api.vaultAcctUpdate(server.id, a.id, note.value, { ...prev, max_age_days: pf.get().max_age_days });
          if (pw.value) await api.vaultAcctSetPassword(server.id, a.id, pw.value);
        } catch (e) { toast(errText(e), "err"); return false; }
        pw.value = "";
        await refresh();
      } }]);
  };

  const rotateDialog = async (a: VaultAccount) => {
    const pf = policyForm(a.policy ?? DEFAULT_POLICY);
    const sudo = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 서버에 저장해 둔 sudo 비밀번호를 씁니다") }) as HTMLInputElement;
    const result = h("div", { style: "margin-top:10px" });
    const root = server.user === "root";
    await modal(t("'{0}' 비밀번호 회전", a.user), h("div", {},
      a.pending ? h("div", { class: "callout warn" }, t("이전 회전이 중간에 멈춰 있습니다. 같은 새 비밀번호로 이어서 진행하며, 아래 규칙은 이번에는 쓰이지 않습니다.")) : null,
      h("div", { class: "callout" }, t("새 비밀번호를 만들어 서버의 '{0}' 계정에 실제로 적용합니다. ESS 가 접속 계정({1})으로 들어가 관리자 권한으로 바꾸고, 서버에 반영된 것을 확인한 뒤에야 볼트의 비밀번호를 바꿉니다. 실패하면 아무것도 바꾸지 않습니다.", a.user, server.user)),
      pf.len, pf.kinds, pf.age,
      root ? null : field(t("sudo 비밀번호 (선택)"), sudo, t("접속 계정이 root 가 아니면 sudo 로 바꿉니다. 비밀번호 없이 sudo 가 되는 서버는 비워 두세요.")), result),
      [{ label: t("닫기"), kind: "ghost" }, { label: t("회전 실행"), kind: "primary", run: async () => {
        clear(result);
        result.append(h("div", { class: "muted" }, t("서버에 적용하고 확인하는 중입니다…")));
        try {
          const r = await api.vaultAcctRotate(server.id, a.id, pf.get(), sudo.value || null);
          sudo.value = "";
          clear(result);
          result.append(h("div", { class: `callout ${r.outcome === "applied" ? "" : "warn"}` }, r.outcome === "applied" ? `✔ ${r.detail}` : `✕ ${r.detail}`,
            r.pending ? h("div", { class: "hint" }, t("새 비밀번호가 볼트에 남아 있습니다. 다시 회전하면 이어서 진행합니다.")) : null,
            r.outcome === "applied" ? null : h("div", { class: "hint" }, t("서버와 볼트의 비밀번호는 바뀌지 않았습니다."))));
          await refresh();
        } catch (e) { clear(result); toast(errText(e), "err"); }
        return false;
      } }], { wide: true });
  };

  /** Replace the key this account logs in with (a new key for this server only; an old key other servers still use stays). */
  const keyDialog = async (k: KeyInfo) => {
    const shared = k.servers_using > 1;
    const result = h("div", { style: "margin-top:10px" });
    await modal(shared ? t("이 서버 전용 키로 바꾸기") : t("접속 키 교체"), h("div", {},
      h("div", { class: "callout" }, shared
        ? t("지금 키 '{0}' 는 다른 서버 {1}대도 씁니다. 이 서버에만 새 키를 만들어 등록하고, 새 키로 로그인되는 것을 확인한 뒤에 이 서버의 키를 바꿉니다. 다른 서버는 그대로입니다.", k.label, k.servers_using - 1)
        : t("새 키를 만들어 '{0}' 서버에 등록하고, 새 키로 로그인되는 것을 확인한 뒤에 옛 키를 지웁니다. 중간에 실패하면 옛 키가 그대로 남아 접속이 끊기지 않습니다.", server.name)),
      result),
      [{ label: t("닫기"), kind: "ghost" }, { label: t("실행"), kind: "primary", run: async () => {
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
      } }], { wide: true });
  };

  const check = async (a: VaultAccount, btn: HTMLElement) => {
    btn.setAttribute("disabled", "");
    try {
      const r = await api.vaultAcctCheck(server.id, a.id);
      toast(r.detail, r.ok ? "ok" : "err");
    } catch (e) { toast(errText(e), "err"); }
    btn.removeAttribute("disabled");
  };

  const status = (a: VaultAccount) => h("span", {}, when(a),
    a.due ? h("span", { class: "pill warn", style: "margin-left:6px", title: t("정한 교체 주기가 지났습니다") }, t("교체 권장")) : null,
    a.pending ? h("span", { class: "pill bad", style: "margin-left:6px", title: t("중단된 회전의 새 비밀번호가 볼트에 남아 있습니다") }, t("회전 중단됨")) : null);

  const paint = () => {
    clear(card);
    const lk = loginKey();
    const pwLogin = lk && lk.kind === "password";
    const sudoKept = ov.sudo_servers.includes(server.id);
    const rows: HTMLElement[] = [];
    // 1. the account ESS logs in with
    const act = lk && pwLogin ? passwordEntryActions(lk, ov, onReload) : null;
    const acctRow = (a: VaultAccount, isLogin: boolean) => h("tr", {},
      h("td", {}, h("b", {}, a.user), isLogin ? h("span", { class: "pill sr-on", style: "margin-left:6px" }, t("ESS 접속 계정")) : null, a.note ? h("div", { class: "muted" }, a.note) : null),
      h("td", { class: "mono" }, MASK),
      h("td", {}, status(a)),
      h("td", { class: "va-act" },
        iconBtn(t("보기"), t("마스터 비밀번호를 한 번 더 입력하면 보여 줍니다"), () => void revealWith(t("'{0}' 비밀번호 보기", a.user), (m) => api.vaultAcctReveal(server.id, a.id, m))),
        iconBtn(t("회전"), t("서버의 비밀번호를 새로 바꿉니다"), () => void rotateDialog(a)),
        (() => { const b = iconBtn(t("확인"), t("보관한 비밀번호로 서버에 로그인되는지 시험합니다 (아무것도 바꾸지 않습니다)"), () => void check(a, b)); return b; })(),
        iconBtn(t("편집"), t("메모·알림 주기 바꾸기, 목록에서 빼기"), () => void editDialog(a))));
    const mine = pwLogin ? undefined : list.find((a) => a.user === server.user);
    if (mine) rows.push(acctRow(mine, true));
    else rows.push(h("tr", {},
      h("td", {}, h("b", {}, server.user), h("span", { class: "pill sr-on", style: "margin-left:6px" }, t("ESS 접속 계정"))),
      h("td", { class: pwLogin ? "mono" : "muted" }, pwLogin ? MASK : t("키로 접속 중")),
      h("td", {}, pwLogin && lk ? status({ changed_at: lk.changed_at ?? null, created_at: lk.created_at, due: lk.due_for_rotation, pending: !!lk.rotation_pending } as VaultAccount) : ""),
      h("td", { class: "va-act" }, act
        ? h("span", {}, iconBtn(t("보기"), t("마스터 비밀번호를 한 번 더 입력하면 보여 줍니다"), () => void act.reveal()), iconBtn(t("회전"), t("서버의 비밀번호도 바꿉니다"), () => void act.rotate()))
        : iconBtn(t("비밀번호 등록"), t("이 계정의 비밀번호를 볼트에 보관합니다 (접속은 계속 키로 합니다)"), () => void addDialog(server.user)))));
    // the key the account logs in with (one key per account; a key other servers also use is flagged)
    if (lk && lk.kind === "key") {
      rows.push(h("tr", {},
        h("td", {}, h("b", {}, t("접속 키"))),
        h("td", {}, h("span", { class: "mono", title: lk.fingerprint }, lk.label), h("div", { class: "muted" }, `${lk.algorithm.replace("ssh-", "")} · ${lk.fingerprint.slice(0, 22)}…`)),
        h("td", {}, h("span", { class: "muted", title: t("키를 만든 날") }, fmtDate(lk.created_at)),
          lk.due_for_rotation ? h("span", { class: "pill warn", style: "margin-left:6px", title: t("정한 교체 주기가 지났습니다") }, t("교체 권장")) : null,
          lk.servers_using > 1 ? h("span", { class: "pill warn", style: "margin-left:6px", title: t("키는 서버마다 따로 쓰는 것이 안전합니다") }, t("다른 서버 {0}대와 공유 중", lk.servers_using - 1)) : null),
        h("td", { class: "va-act" },
          iconBtn(t("공개키 복사"), t("서버의 authorized_keys 에 들어 있는 공개키입니다"), () => void copyText(lk.public_openssh, t("공개키를 복사했습니다"))),
          iconBtn(lk.servers_using > 1 ? t("전용 키로 바꾸기") : t("교체"), lk.servers_using > 1 ? t("이 서버만 새 키로 옮깁니다") : t("새 키를 만들어 이 서버에 적용합니다"), () => void keyDialog(lk)))));
    }
    // 2. the sudo password kept for this server
    rows.push(h("tr", {},
      h("td", {}, h("b", {}, t("sudo 비밀번호")), h("div", { class: "muted" }, t("관리자 권한이 필요할 때 쓰는 비밀번호"))),
      h("td", { class: sudoKept ? "mono" : "muted" }, sudoKept ? MASK : t("저장 안 함")),
      h("td", {}, ""),
      h("td", { class: "va-act" }, sudoKept ? iconBtn(t("보기"), t("마스터 비밀번호를 한 번 더 입력하면 보여 줍니다"), () => void revealWith(t("'{0}' sudo 비밀번호 보기", server.name), async (m) => ({ current: await api.sudoReveal(server.id, m) }))) : h("span", { class: "muted" }, t("서버 편집에서 저장")))));
    // 3. accounts the user registered (the login account's own password is shown in the first row when kept)
    for (const a of list) if (a.user !== server.user || pwLogin) rows.push(acctRow(a, false));
    card.append(
      h("div", { class: "sr-card-h" }, h("b", {}, t("🔑 ESS 에 등록한 계정")), h("span", { class: "spacer" }), h("button", { class: "btn small", type: "button", onclick: () => void addDialog() }, t("＋ 계정 등록"))),
      ...(failed ? [h("div", { class: "callout bad" }, failed)] : []),
      h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct va-table" }, h("thead", {}, h("tr", {}, ...[t("계정"), t("비밀번호"), t("변경일"), ""].map((c) => h("th", {}, c)))), h("tbody", {}, ...rows))));
  };

  paint();
  void refresh();
  return card;
}
