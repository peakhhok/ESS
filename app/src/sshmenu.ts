import { api, errText, type Server, type SshdChangeKind, type SshdStatus } from "./api";
import { h, type MenuCustom } from "./util";
import { SAFE, findingsList, val, passwordsAllowed } from "./sshvalues";

import { t } from "./i18n";
const WHAT: Record<SshdChangeKind, { title: string; text: string; weaker?: boolean }> = {
  password_login_off: { title: t("비밀번호 로그인 끄기"), text: t("비밀번호로는 로그인할 수 없게 하고 키로만 받습니다.") },
  password_login_on: { title: t("비밀번호 로그인 켜기"), text: t("비밀번호로도 로그인할 수 있게 합니다."), weaker: true },
  root_login_off: { title: t("root 직접 로그인 막기"), text: t("root 계정으로 바로 들어오는 것을 막습니다.") },
  root_login_key_only: { title: t("root 로그인을 키로만 허용"), text: t("root 로그인을 키가 있을 때만 허용합니다."), weaker: true },
  revert: { title: t("ESS가 바꾼 설정 되돌리기"), text: t("ESS가 만든 설정 파일을 지워 원래대로 돌립니다.") },
};

/**
 * Collapsed "SSH 설정" entry for the server context menu. Opening it reads the server's real
 * sshd settings (with the `sudo` password kept in the vault) and shows checkboxes that change them.
 * `onDetails` opens the full dialog (key conversion, raw settings).
 */
export function sshSettingsEntry(server: Server, loginIsPassword: boolean, onDetails: () => void, startOpen = false): MenuCustom {
  return {
    custom: ({ fit, close }) => {
      let open = false;
      let loaded = false;
      let busy = false;
      const toggle = h("button", { class: "ctx-item ssh-toggle", type: "button", "aria-expanded": "false" },
        h("span", { class: "ctx-label" }, t("🔐 SSH 설정")), h("span", { class: "ctx-hint" }, "▸"));
      const body = h("div", { class: "ssh-body" });
      body.hidden = true;
      const root = h("div", { class: "ssh-panel" }, toggle, body);

      const setOpen = (v: boolean) => {
        open = v;
        body.hidden = !v;
        toggle.setAttribute("aria-expanded", String(v));
        toggle.lastElementChild!.textContent = v ? "▾" : "▸";
        if (v && !loaded) { loaded = true; void load(); }
        fit();
      };
      toggle.addEventListener("click", () => setOpen(!open));

      const say = (kind: "muted" | "ok" | "warn" | "bad", text: string) => h("div", { class: `ssh-msg ${kind}` }, text);
      const result = h("div", {});

      async function load(keepResult = false) {
        if (!keepResult) result.replaceChildren();
        body.replaceChildren(say("muted", t("서버에서 읽는 중…")), result);
        fit();
        try {
          render(await api.sshdStatus(server.id, null, false));
        } catch (e) {
          body.replaceChildren(say("bad", errText(e)), result, footer(null));
        }
        fit();
      }

      function registerBox(st: SshdStatus): HTMLElement {
        const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호") }) as HTMLInputElement;
        const same = h("input", { type: "checkbox" }) as HTMLInputElement;
        const msg = h("div", {});
        const submit = async () => {
          msg.replaceChildren(say("muted", t("확인하는 중…")));
          try {
            const r = await api.sshdRegisterSudo(server.id, pw.value || null, same.checked);
            pw.value = "";
            if (r.admin === "sudo" || r.admin === "root") { render(r); fit(); return; }
            msg.replaceChildren(say("bad", r.admin === "wrong_password" ? t("비밀번호가 맞지 않습니다.") : t("관리자 권한을 얻지 못했습니다.")));
          } catch (e) { msg.replaceChildren(say("bad", errText(e))); }
          fit();
        };
        pw.addEventListener("keydown", (e) => { e.stopPropagation(); if (e.key === "Enter") void submit(); });
        const why = st.admin === "wrong_password" ? t("저장된 sudo 비밀번호가 맞지 않습니다. 새로 등록하세요.")
          : st.admin === "no_sudo" ? t("이 계정은 sudo(관리자 권한)를 쓸 수 없어 설정을 읽거나 바꿀 수 없습니다. sudo 가 설치되어 있지 않은 서버(예: Alpine)는 서버에 sudo 를 설치하면 모든 기능을 쓸 수 있습니다.")
          : st.admin === "no_sshd" ? t("이 서버에서 sshd(SSH 서버 프로그램)를 찾지 못했습니다.")
          : t("설정을 읽고 바꾸려면 sudo 비밀번호가 필요합니다. 한 번 등록하면 암호화된 볼트에 보관되어 다음부터는 묻지 않습니다.");
        const wrap = h("div", {}, say(st.admin === "need_password" ? "muted" : "warn", why));
        if (st.admin === "need_password" || st.admin === "wrong_password") {
          wrap.append(pw);
          if (loginIsPassword) wrap.append(h("label", { class: "ssh-check" }, same, t(" 로그인 비밀번호와 같음")));
          wrap.append(h("button", { class: "btn small primary", type: "button", onclick: () => void submit() }, t("등록")), msg);
        }
        return wrap;
      }

      function footer(st: SshdStatus | null): HTMLElement {
        const kids: HTMLElement[] = [
          h("button", { class: "btn small ghost", type: "button", onclick: () => void load() }, t("↻ 새로고침")),
        ];
        if (st && (st.admin === "sudo")) {
          kids.push(h("button", { class: "btn small ghost", type: "button", title: t("볼트에 보관된 sudo 비밀번호를 지웁니다"),
            onclick: async () => { try { await api.sshdForgetSudo(server.id); } catch { /* ignore */ } void load(); } }, t("sudo 비밀번호 지우기")));
        }
        return h("div", { class: "ssh-foot" }, ...kids);
      }

      /** Ask first, then change. The checkbox itself only flips once the server confirms. */
      function ask(change: SshdChangeKind) {
        if (busy) return;
        const w = WHAT[change];
        const go = h("button", { class: "btn small primary", type: "button" }, t("바꾸기"));
        const no = h("button", { class: "btn small ghost", type: "button" }, t("취소"));
        const bar = h("div", { class: "ssh-confirm" },
          h("div", {}, h("b", {}, w.title), ` — ${w.text}`),
          w.weaker ? h("div", { class: "ssh-msg warn" }, t("보안이 약해지는 방향입니다.")) : null,
          h("div", { class: "muted", style: "font-size:11px" }, SAFE),
          h("div", { class: "ssh-confirm-btns" }, go, no));
        result.replaceChildren(bar);
        no.addEventListener("click", () => { result.replaceChildren(); fit(); });
        go.addEventListener("click", async () => {
          busy = true;
          result.replaceChildren(say("muted", t("적용하고 새로 접속해 확인하는 중… (최대 1~2분)")));
          fit();
          try {
            const r = await api.sshdChange(server.id, change, null, false);
            const head = { applied: t("✓ 적용했습니다"), not_applied: t("바꾸지 않았습니다"), rolled_back: t("원래대로 되돌렸습니다"), auto_restore_pending: t("확정하지 못했습니다") }[r.outcome];
            busy = false;
            await load(true);
            result.replaceChildren(say(r.outcome === "applied" ? "ok" : r.outcome === "not_applied" ? "warn" : "bad", `${head} — ${r.detail}`));
          } catch (e) {
            busy = false;
            result.replaceChildren(say("bad", errText(e)));
          }
          fit();
        });
        fit();
      }

      function check(label: string, on: boolean, hint: string, action: SshdChangeKind | null, disabledWhy?: string): HTMLElement {
        const box = h("input", { type: "checkbox", disabled: action === null || !!disabledWhy }) as HTMLInputElement;
        box.checked = on;
        // The visible state only changes after the change really happened (the list is re-read).
        box.addEventListener("click", (e) => { e.preventDefault(); if (action) ask(action); });
        return h("label", { class: `ssh-check row${box.disabled ? " off" : ""}`, title: disabledWhy ?? "" },
          box, h("span", { class: "ssh-lbl" }, label), h("span", { class: "ssh-hint" }, disabledWhy ?? hint));
      }

      function render(st: SshdStatus) {
        body.replaceChildren();
        if (!st.effective) {
          body.append(registerBox(st), result, footer(st));
          return;
        }
        const rootVal = val(st, "permitrootlogin") ?? "";
        const pwOn = passwordsAllowed(st);
        const rootOn = rootVal !== "no";
        const hasEss = !!st.ess_inline || st.lines.some((l) => l.file.endsWith("/00-ess.conf"));
        body.append(
          h("div", { class: "ssh-sec" }, t("체크로 켜고 끄기")),
          check(t("비밀번호로 로그인 허용"), pwOn, pwOn ? t("끄면 키로만 접속") : t("꺼짐 — 키로만 접속"),
            pwOn ? "password_login_off" : "password_login_on",
            pwOn && loginIsPassword ? t("지금 비밀번호로 접속 중 — 먼저 키로 전환") : undefined),
          check(t("root로 직접 로그인 허용"), rootOn, rootOn ? (rootVal === "yes" ? t("비밀번호도 허용 중") : t("키로만")) : t("막힘"),
            rootOn ? "root_login_off" : "root_login_key_only",
            rootOn && server.user === "root" ? t("지금 root로 접속 중") : undefined),
          check(t("키(공개키)로 로그인"), val(st, "pubkeyauthentication") !== "no", t("ESS 접속에 필요 — 바꿀 수 없음"), null),
        );
        if (hasEss) body.append(h("button", { class: "btn small ghost", type: "button", onclick: () => ask("revert") }, t("ESS가 바꾼 설정 되돌리기")));
        body.append(result);
        body.append(h("div", { class: "ssh-sec-row" },
          h("div", { class: "ssh-sec", title: t("이 서버의 SSH 설정을 읽어 위험한 점과 괜찮은 점을 요약한 것입니다. 실제 설정값 전체와 편집은 '자세히'에서 합니다.") }, t("요약")),
          h("span", { class: "spacer" }),
          h("button", { class: "btn small ghost", type: "button", title: t("현재 설정값 전체 보기 · 편집 · 키 전환"), onclick: () => { close(); onDetails(); } }, t("자세히"))));
        if (st.findings.length) body.append(findingsList(st));
        body.append(footer(st));
        if (st.has_match) body.append(say("muted", t("설정 파일에 Match 블록이 있어 특정 사용자·주소에는 다르게 적용될 수 있습니다. (위는 이 접속 계정 기준)")));
        if (st.version) body.append(h("div", { class: "muted", style: "font-size:11px;margin-top:4px" }, st.version));
      }

      if (startOpen) setTimeout(() => setOpen(true), 0);
      return root;
    },
  };
}
