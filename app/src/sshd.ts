import { api, errText, type ChangeRecord, type ChangeReport, type Server, type SshdAdmin, type SshdChangeKind, type SshdStatus } from "./api";
import { field, fmtDateTime, h, modal, toast } from "./util";

import { t } from "./i18n";
import { ADVANCED, currentOf, previousOf, valuesPanel } from "./sshvalues";

/** Plain-language reason when we could not read the effective settings. */
export function adminProblem(a: SshdAdmin): string | null {
  if (a === "root" || a === "sudo") return null;
  if (a === "need_password") return t("이 계정은 sudo에 비밀번호가 필요합니다. 계정 관리에서 접속 계정의 비밀번호를 등록해 두거나, 이 창에서 입력하고 다시 조회하세요.");
  if (a === "wrong_password") return t("sudo 비밀번호가 맞지 않습니다. (openSUSE·SLES 는 기본 설정이 root 의 비밀번호를 요구합니다.)");
  if (a === "no_sudo") return t("이 계정은 sudo(관리자 권한)를 쓸 수 없어서 서버의 실제 설정을 읽을 수 없습니다. sudo 가 설치되어 있지 않은 서버(예: Alpine)는 서버에 sudo 를 설치하면 모든 기능을 쓸 수 있습니다.");
  if (a === "no_sshd") return t("이 서버에서 sshd(SSH 서버 프로그램)를 찾지 못했습니다. 접속만 받는 쪽이 아닐 수 있습니다.");
  return t("조회에 실패했습니다: {0}", a.failed);
}

const value = (st: SshdStatus, key: string) => st.effective?.find(([k]) => k === key)?.[1];
const passwordsAllowed = (st: SshdStatus) => value(st, "passwordauthentication") === "yes" || value(st, "kbdinteractiveauthentication") === "yes";

const CHANGE_TEXT: Record<SshdChangeKind, { title: string; what: string }> = {
  password_login_off: { title: t("비밀번호 로그인 끄기"), what: t("이 서버가 비밀번호로는 로그인을 받지 않고 키로만 받도록 바꿉니다.") },
  root_login_off: { title: t("root 직접 로그인 막기"), what: t("root 계정으로 바로 로그인하는 것을 막습니다. (일반 계정으로 들어와 sudo 사용)") },
  password_login_on: { title: t("비밀번호 로그인 켜기"), what: t("비밀번호로도 로그인할 수 있게 합니다.") },
  root_login_key_only: { title: t("root 로그인을 키로만 허용"), what: t("root 로그인을 키가 있을 때만 허용합니다.") },
  revert: { title: t("ESS가 바꾼 설정 되돌리기"), what: t("ESS가 만든 설정 파일(00-ess.conf)을 지워 원래대로 돌립니다.") },
};

const SAFETY = t("안전 장치: 바꾸기 전에 설정을 백업하고, sshd가 새 설정을 받아들이는지·실제로 적용되는지 확인한 뒤, 새로 접속해 보고 성공해야만 확정합니다. 하나라도 실패하면 자동으로 원래대로 되돌리며, 연결이 끊겨도 서버가 약 90초 뒤 스스로 되돌립니다.");

/**
 * The server's SSH security status, with the option to change it (safely) and to turn a password
 * login into a key login. `loginIsPassword`: the stored login of this server is a password.
 * `stored`: a sudo password is kept for this server (then it is used without asking).
 */
export async function sshdDialog(server: Server, loginIsPassword: boolean, stored: boolean, onChanged: () => Promise<void> = async () => {}, onBack?: () => void) {
  let isPw = loginIsPassword;
  const sudoPw = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 sudo 비밀번호 없이 시도") });
  const useLogin = h("input", { type: "checkbox" });
  const result = h("div", {}, h("div", { class: "muted" }, stored || server.user === "root" ? "" : t("아래 '조회'를 누르면 서버의 현재 SSH 설정을 읽어 옵니다. 조회만으로는 아무것도 바뀌지 않습니다.")));
  const actions = h("div", { class: "sshd-actions" });
  const outcome = h("div", {});
  const pwArg = () => (sudoPw.value || null);

  const showReport = (r: ChangeReport) => {
    const kind = r.outcome === "applied" ? "ok" : r.outcome === "not_applied" ? "warn" : "bad";
    const head = { applied: t("✓ 적용했습니다"), not_applied: t("바꾸지 않았습니다"), rolled_back: t("원래대로 되돌렸습니다"), auto_restore_pending: t("확정하지 못했습니다") }[r.outcome];
    outcome.replaceChildren(h("div", { class: `callout ${kind === "ok" ? "" : kind}` }, h("b", {}, head), h("div", {}, r.detail)));
  };

  const doChange = async (change: SshdChangeKind) => {
    const ct = CHANGE_TEXT[change];
    if (!confirm(t("{0}\n\n{1}\n\n{2}\n\n계속할까요?", ct.title, ct.what, SAFETY))) return;
    outcome.replaceChildren(h("div", { class: "muted" }, t("적용하고 확인하는 중… (최대 1~2분)")));
    try {
      const r = await api.sshdChange(server.id, change, pwArg(), useLogin.checked);
      showReport(r);
      if (r.outcome === "applied") await query(true);
    } catch (e) {
      outcome.replaceChildren(h("div", { class: "callout bad" }, errText(e)));
    }
  };

  const convert = async () => {
    const disable = h("input", { type: "checkbox", checked: true }) as HTMLInputElement;
    disable.checked = true;
    let go = false;
    await modal(t("키로 전환"), h("div", {},
      h("p", {}, t("이 서버를 비밀번호 대신 키로 접속하도록 바꿉니다.")),
      h("ol", { class: "steps" },
        h("li", {}, t("새 키를 만들고, 지금의 비밀번호 로그인으로 서버에 등록합니다.")),
        h("li", {}, t("새 키로 실제 로그인이 되는지 확인합니다. 안 되면 등록한 키를 지우고 멈춥니다.")),
        h("li", {}, t("확인되면 이 서버의 접속 방식을 새 키로 바꿉니다. (저장된 비밀번호 항목은 그대로 남습니다)")),
        h("li", {}, t("선택하면 서버의 비밀번호 로그인도 끕니다. (sudo 비밀번호 필요, 위의 안전 절차 적용)"))),
      h("label", { class: "check" }, disable, t(" 전환 뒤 서버의 비밀번호 로그인도 끄기 (권장)")),
      h("div", { class: "muted", style: "font-size:12px;margin-top:6px" }, t("끄려면 위 입력칸에 sudo 비밀번호를 넣거나 '저장된 로그인 비밀번호 사용'을 체크해 두세요."))),
      [{ label: t("취소"), kind: "ghost" }, { label: t("전환 시작"), kind: "primary", run: async () => { go = true; } }]);
    if (!go) return;
    outcome.replaceChildren(h("div", { class: "muted" }, t("키를 만들고 서버에 등록하는 중…")));
    try {
      const r = await api.convertToKey(server.id, disable.checked, pwArg(), useLogin.checked);
      isPw = false;
      useLogin.checked = false;
      await onChanged();
      const parts: Node[] = [h("div", { class: "callout" }, h("b", {}, t("✓ 키로 전환했습니다")), h("div", {}, t("새 키 '{0}'(으)로 로그인이 확인되어, 이 서버는 이제 키로 접속합니다.", r.key_label)))];
      if (r.password_login) parts.push(h("div", { class: `callout ${r.password_login.outcome === "applied" ? "" : "warn"}` }, h("b", {}, t("비밀번호 로그인 끄기: ") + { applied: t("완료"), not_applied: t("하지 않음"), rolled_back: t("되돌림"), auto_restore_pending: t("확정 못 함") }[r.password_login.outcome]), h("div", {}, r.password_login.detail)));
      if (r.password_login_error) parts.push(h("div", { class: "callout warn" }, t("비밀번호 로그인은 끄지 못했습니다: {0}", r.password_login_error)));
      outcome.replaceChildren(...parts);
      renderActions(null);
      toast(t("키로 전환했습니다"));
      // The stored password is no longer this server's login, so "use the login password" is gone:
      // refresh the status only when a sudo password was typed.
      if (sudoPw.value) await query(true);
      else result.replaceChildren(h("div", { class: "muted" }, t("새 상태를 보려면 sudo 비밀번호를 입력하고 '조회'를 누르세요.")));
    } catch (e) {
      outcome.replaceChildren(h("div", { class: "callout bad" }, t("전환하지 못했습니다(서버는 그대로입니다): {0}", errText(e))));
    }
  };

  const renderActions = (st: SshdStatus | null) => {
    actions.replaceChildren();
    if (isPw) {
      actions.append(h("div", { class: "callout" },
        h("div", {}, h("b", {}, t("이 서버는 비밀번호로 접속 중입니다."))),
        h("div", { class: "muted", style: "margin:4px 0 8px" }, t("키로 바꾸면 비밀번호 추측 공격이 통하지 않고 키 회전도 쓸 수 있습니다.")),
        h("button", { class: "btn small primary", type: "button", onclick: () => void convert() }, t("🔑 키로 전환…"))));
    }
    if (!st || !st.effective) return;
    const btns: HTMLElement[] = [];
    const add = (c: SshdChangeKind, primary = false) => btns.push(h("button", { class: `btn small ${primary ? "primary" : ""}`, type: "button", onclick: () => void doChange(c) }, CHANGE_TEXT[c].title));
    if (!isPw && passwordsAllowed(st)) add("password_login_off", true);
    if (value(st, "permitrootlogin") !== "no" && server.user !== "root") add("root_login_off");
    if (btns.length) {
      actions.append(h("div", { class: "callout" },
        h("div", {}, h("b", {}, t("설정 바꾸기"))),
        h("div", { class: "muted", style: "font-size:12px;margin:4px 0 8px" }, t("바꾸기 전 백업 → 새 접속 확인 → 실패하면 자동 복구")),
        h("div", { style: "display:flex;gap:8px;flex-wrap:wrap" }, ...btns)));
    }
  };

  /** The free-form lines (Match …) kept last in ESS's own file; saved with the same safe procedure. */
  const advancedBox = (st: SshdStatus): HTMLElement => {
    const ta = h("textarea", { rows: "5", spellcheck: false, class: "mono adv-text", placeholder: "MaxSessions 4" }) as HTMLTextAreaElement;
    ta.value = st.advanced;
    ta.addEventListener("keydown", (e) => e.stopPropagation());
    const go = h("button", { class: "btn small primary", type: "button", onclick: async () => {
      const text = ta.value;
      if (text.trim() === st.advanced.trim()) { toast(t("바뀐 내용이 없습니다")); return; }
      if (!confirm(t("서버 설정(ESS 전용 파일의 맨 끝)에 아래 내용을 {0}.\n\n{1}\n\n{2}\n\n계속할까요?", text.trim() ? t("저장합니다") : t("지웁니다(비웁니다)"), text.trim() || t("(비어 있음)"), SAFETY))) return;
      outcome.replaceChildren(h("div", { class: "muted" }, t("적용하고 확인하는 중… (최대 1~2분)")));
      try {
        showReport(await api.sshdSet(server.id, [[ADVANCED, text]], previousOf(st, [ADVANCED]), pwArg(), useLogin.checked));
        await query(true);
      } catch (e) { outcome.replaceChildren(h("div", { class: "callout bad" }, errText(e))); }
    } }, t("반영"));
    return h("details", { open: st.advanced.trim() !== "" },
      h("summary", { class: "muted", style: "cursor:pointer" }, t("고급: 직접 입력")),
      h("div", { class: "muted", style: "font-size:12px;margin:4px 0" }, t("위 목록에 없는 설정을 한 줄에 하나씩 직접 적습니다. 위의 값과 따로 저장되고, 비우고 반영하면 지워집니다. 반영 뒤 새 접속 확인은 {0} 계정으로 합니다.", server.user)),
      ta, h("div", { style: "margin-top:6px" }, go));
  };

  const HIST: Record<string, string> = { applied: t("적용됨"), rolled_back: t("되돌려짐"), auto_restore_pending: t("확정 못 함"), not_applied: t("바꾸지 않음"), error: t("오류") };
  /** What ESS changed on this server and when, each with an undo that hands the old values back. */
  const historyBox = (st: SshdStatus, list: ChangeRecord[]): HTMLElement | null => {
    const rows = list.filter((r) => r.kind === "sshd").slice(0, 12);
    if (!rows.length) return null;
    const undo = async (r: ChangeRecord) => {
      const pairs = r.revert!;
      const now = (n: string) => currentOf(st, n) ?? "";
      const lines = pairs.map(([n, v]) => n === ADVANCED ? t("직접 입력한 고급 설정 → 이전 내용") : `${n}: ${now(n) || t("(없음)")} → ${v || t("(없음)")}`);
      if (!confirm(t("이 변경을 되돌립니다.\n\n{0}\n\n{1}\n\n계속할까요?", lines.join("\n"), SAFETY))) return;
      outcome.replaceChildren(h("div", { class: "muted" }, t("적용하고 확인하는 중… (최대 1~2분)")));
      try {
        showReport(await api.sshdSet(server.id, pairs, previousOf(st, pairs.map(([n]) => n)), pwArg(), useLogin.checked));
        await query(true);
      } catch (e) { outcome.replaceChildren(h("div", { class: "callout bad" }, errText(e))); }
    };
    /** null = it can be undone; otherwise the sentence saying why not. */
    const whyNot = (r: ChangeRecord): string | null => {
      if (r.outcome !== "applied") return t("서버에 적용되지 않은 변경이라 되돌릴 것이 없습니다.");
      if (!r.revert) return t("이 변경은 바꾸기 전 값을 남기지 않아 되돌릴 수 없습니다. (이전 버전에서 바꾼 기록이거나 빠른 변경 버튼으로 바꾼 것입니다.)");
      const same = r.revert.every(([n, v]) => n === ADVANCED ? st.advanced.trim() === v.trim() : (currentOf(st, n) ?? "") === v);
      if (same) return t("지금 값이 이미 바꾸기 전 값과 같아서 되돌릴 것이 없습니다.");
      return null;
    };
    return h("div", { class: "callout", style: "margin-top:10px" },
      h("div", { style: "font-weight:600;margin-bottom:4px" }, t("변경 타임라인")),
      ...rows.map((r) => {
        const why = whyNot(r);
        const btn = why
          ? h("button", { class: "btn small undo no", type: "button", "aria-disabled": "true", onclick: () => toast(why, "err") }, t("되돌리기"))
          : h("button", { class: "btn small undo ok", type: "button", title: t("이 변경을 바꾸기 전 값으로 되돌립니다"), onclick: () => void undo(r) }, t("되돌리기"));
        if (why) btn.title = why;
        return h("div", { class: "sshd-hrow", title: r.detail },
          h("span", { class: "mono muted" }, fmtDateTime(r.at)),
          h("span", { class: "sshd-hsum" }, r.summary.replace(/^SSH 설정 변경: /, "")),
          h("span", { class: `pill ${r.outcome === "applied" ? "" : "warn"}` }, HIST[r.outcome] ?? r.outcome),
          btn);
      }));
  };

  let drawn = 0;
  const render = (st: SshdStatus) => {
    result.replaceChildren();
    const problem = adminProblem(st.admin);
    if (st.version) result.append(h("div", { class: "muted", style: "font-size:12px" }, st.version));
    if (problem) result.append(h("div", { class: "callout warn" }, problem));
    if (st.effective) {
      result.append(valuesPanel(st, server, isPw, {
        editable: true,
        title: t("현재 설정값"),
        auth: () => ({ sudoPassword: pwArg(), useLoginPassword: useLogin.checked }),
        done: async (report, error) => {
          if (report) showReport(report); else outcome.replaceChildren(h("div", { class: "callout bad" }, error ?? ""));
          await query(true);
        },
      }));
      result.append(advancedBox(st));
    }
    if (st.has_match) {
      result.append(h("div", { class: "callout" }, t("설정 파일에 'Match' 블록이 있습니다. 특정 사용자·주소에만 다른 설정이 적용될 수 있습니다. (위 결과는 이 접속 계정 기준입니다.)")));
    }
    if (st.effective) {
      result.append(h("details", {}, h("summary", { class: "muted", style: "cursor:pointer" }, t("실제 적용된 설정 전체 ({0}개)", st.effective.length)),
        h("div", { class: "muted", style: "font-size:11px;margin:4px 0" }, t("읽기 전용입니다. 바꿀 수 있는 항목은 위 '현재 설정값'의 ✎ 편집에서 바꿉니다.")),
        h("pre", { class: "mono snippet" }, st.effective.map(([k, v]) => `${k} ${v}`).join("\n"))));
    }
    if (st.lines.length) {
      result.append(h("details", {}, h("summary", { class: "muted", style: "cursor:pointer" }, t("설정 파일에서 관련된 줄")),
        h("pre", { class: "mono snippet" }, st.lines.map((l) => `${l.file}:${l.line}  ${l.text}`).join("\n"))));
    }
    renderActions(st);
    // The history is read afterwards; skip it if the view was redrawn meanwhile.
    const mine = ++drawn;
    void api.changeHistory(server.id).then((list) => {
      if (mine !== drawn) return;
      const box = historyBox(st, list);
      if (box) result.append(box);
    }).catch(() => {});
  };

  /** `keep`: keep the previous message (e.g. the result of a change) while refreshing the status. */
  const query = async (keep = false) => {
    if (!keep) outcome.replaceChildren();
    result.replaceChildren(h("div", { class: "muted" }, t("서버에서 읽는 중…")));
    try {
      render(await api.sshdStatus(server.id, pwArg(), useLogin.checked));
    } catch (e) {
      result.replaceChildren(h("div", { class: "callout bad" }, errText(e)));
    }
  };

  renderActions(null);
  const sudoField = field(t("sudo 비밀번호 (선택)"), sudoPw, t("서버의 실제 설정을 읽고 바꾸려면 관리자 권한이 필요합니다. 비워 두면 sudo 비밀번호 없이 시도합니다. 여기에 입력한 값은 저장되지 않고 이 창을 닫으면 사라집니다. (계정 관리에서 접속 계정의 비밀번호를 등록해 두면 다음부터 묻지 않습니다)"));
  // With a kept password there is nothing to ask: say so, and only offer a different one on request.
  const keptNote = h("div", { class: "callout" }, t("✓ 저장된 sudo 비밀번호를 사용합니다. "),
    h("button", { class: "btn small ghost", type: "button", onclick: () => { keptNote.classList.add("hidden"); sudoField.classList.remove("hidden"); sudoPw.focus(); } }, t("다른 비밀번호 입력")));
  sudoField.classList.toggle("hidden", stored);
  keptNote.classList.toggle("hidden", !stored);
  const body = h("div", {},
    h("div", { class: "sub" }, `${server.name} (${server.user}@${server.host})`),
    keptNote, sudoField,
    loginIsPassword
      ? h("label", { class: "check" }, useLogin, t(" 저장된 로그인 비밀번호를 sudo 비밀번호로 사용 (대부분 같은 비밀번호입니다)"))
      : null,
    h("div", { style: "margin:8px 0" }, h("button", { class: "btn primary", type: "button", onclick: () => void query() }, stored ? t("다시 조회") : t("조회"))),
    outcome, result, actions);
  if (stored || server.user === "root") void query();
  const choice = await modal(t("서버 SSH 보안 상태"), body,
    onBack ? [{ label: t("← 요약으로"), kind: "ghost" }, { label: t("닫기"), kind: "ghost" }] : [{ label: t("닫기"), kind: "ghost" }], { wide: true });
  sudoPw.value = "";
  if (onBack && choice === 0) onBack();
}
