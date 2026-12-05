import { api, errText, type Server, type SshdChangeKind, type SshdStatus } from "./api";
import { h, type MenuCustom } from "./util";

import { t } from "./i18n";
/** How a setting reads in plain words. */
const YES_NO = (v: string) => (v === "yes" ? t("허용") : v === "no" ? t("막힘") : v);
const ROWS: [string, string, (v: string) => string][] = [
  ["port", t("포트"), (v) => v],
  ["passwordauthentication", t("비밀번호 로그인"), YES_NO],
  ["kbdinteractiveauthentication", t("키보드 입력(PAM) 로그인"), YES_NO],
  ["pubkeyauthentication", t("키(공개키) 로그인"), YES_NO],
  ["permitrootlogin", t("root 직접 로그인"), (v) => ({ yes: t("허용"), no: t("막힘"), "prohibit-password": t("키로만"), "without-password": t("키로만"), "forced-commands-only": t("지정 명령만") } as Record<string, string>)[v] ?? v],
  ["permitemptypasswords", t("빈 비밀번호"), YES_NO],
  ["usepam", t("PAM 사용"), (v) => (v === "yes" ? t("예") : t("아니오"))],
  ["authenticationmethods", t("인증 방식 조합"), (v) => (v === "any" ? t("제한 없음") : v)],
  ["allowusers", t("접속 허용 사용자"), (v) => v],
  ["allowgroups", t("접속 허용 그룹"), (v) => v],
  ["denyusers", t("접속 거부 사용자"), (v) => v],
  ["denygroups", t("접속 거부 그룹"), (v) => v],
  ["maxauthtries", t("로그인 시도 허용 횟수"), (v) => t("{0}번", v)],
  ["logingracetime", t("로그인 제한 시간"), (v) => t("{0}초", v)],
  ["allowtcpforwarding", t("포트 전달(터널)"), (v) => (v === "yes" || v === "all" ? t("허용") : v === "no" ? t("막힘") : v)],
  ["x11forwarding", t("X11 화면 전달"), YES_NO],
  ["clientaliveinterval", t("접속 유지 확인 간격"), (v) => (v === "0" ? t("안 함") : t("{0}초", v))],
  ["maxsessions", t("연결당 최대 세션"), (v) => v],
];

/** Settings that can be edited by hand: the same table the app enforces (ess-ssh `SSHD_OPTIONS`), with plain-language labels. */
type Editor = { name: string; choices?: [string, string][]; int?: [number, number]; unit?: string; list?: boolean };
const YN: [string, string][] = [["yes", t("허용")], ["no", t("막힘")]];
const EDIT: Record<string, Editor> = {
  passwordauthentication: { name: "PasswordAuthentication", choices: YN },
  kbdinteractiveauthentication: { name: "KbdInteractiveAuthentication", choices: YN },
  permitrootlogin: { name: "PermitRootLogin", choices: [["yes", t("허용")], ["prohibit-password", t("키로만")], ["no", t("막힘")]] },
  permitemptypasswords: { name: "PermitEmptyPasswords", choices: YN },
  maxauthtries: { name: "MaxAuthTries", int: [1, 20], unit: t("번") },
  logingracetime: { name: "LoginGraceTime", int: [5, 600], unit: t("초") },
  maxsessions: { name: "MaxSessions", int: [1, 100] },
  clientaliveinterval: { name: "ClientAliveInterval", int: [0, 3600], unit: t("초 (0=안 함)") },
  allowtcpforwarding: { name: "AllowTcpForwarding", choices: [["yes", t("허용")], ["local", t("로컬만")], ["remote", t("원격만")], ["no", t("막힘")]] },
  x11forwarding: { name: "X11Forwarding", choices: YN },
  allowusers: { name: "AllowUsers", list: true },
};

/** What each setting does, in a sentence (shown when the pointer rests on its name). */
const DESC: Record<string, string> = {
  port: t("서버가 접속을 기다리는 번호입니다. 기본값은 22 입니다."),
  passwordauthentication: t("비밀번호로 로그인하는 것을 허용할지 정합니다. 막으면 키로만 들어올 수 있어 무차별 대입 공격에 강해집니다."),
  kbdinteractiveauthentication: t("서버가 질문을 던지는 방식(PAM, 비밀번호 입력 등)의 로그인입니다. 켜져 있으면 비밀번호 로그인을 막아도 이 길로 비밀번호가 통할 수 있습니다."),
  pubkeyauthentication: t("키 파일로 로그인하는 방식입니다. ESS 가 접속하는 데 필요해서 바꿀 수 없습니다."),
  permitrootlogin: t("root 계정으로 바로 로그인하는 것을 허용할지 정합니다. 일반 계정으로 들어와 sudo 를 쓰는 편이 안전합니다."),
  permitemptypasswords: t("비밀번호가 비어 있는 계정의 로그인을 허용할지 정합니다. 항상 막아 두는 것이 안전합니다."),
  usepam: t("로그인할 때 PAM(계정·세션 규칙 모듈)을 거칠지 정합니다."),
  authenticationmethods: t("로그인에 필요한 인증 단계의 조합입니다 (예: 키 + 비밀번호 둘 다). 제한 없음이면 한 가지만 통과하면 됩니다."),
  allowusers: t("여기 적힌 계정만 로그인할 수 있게 합니다. 목록이 없으면 (다른 규칙에 막히지 않는 한) 모든 계정이 들어올 수 있습니다. 지금 접속 중인 계정은 반드시 넣어야 합니다."),
  allowgroups: t("이 그룹에 속한 계정만 로그인할 수 있게 합니다."),
  denyusers: t("여기 적힌 계정은 로그인하지 못하게 막습니다."),
  denygroups: t("이 그룹에 속한 계정은 로그인하지 못하게 막습니다."),
  maxauthtries: t("한 번 접속하는 동안 인증에 틀려도 되는 횟수입니다. 넘으면 연결이 끊깁니다."),
  logingracetime: t("접속한 뒤 로그인을 끝내야 하는 제한 시간입니다. 넘으면 연결이 끊깁니다."),
  allowtcpforwarding: t("ssh 로 포트를 터널로 연결하는 기능입니다. 경유 서버(바스티온)를 거쳐 가려면 경유 서버에서 켜져 있어야 합니다."),
  x11forwarding: t("원격 프로그램의 창을 내 화면에 띄우는 기능(X11)입니다. 쓰지 않으면 막아 두는 것이 안전합니다."),
  clientaliveinterval: t("접속이 살아 있는지 서버가 확인 신호를 보내는 간격입니다. 0 이면 보내지 않습니다."),
  maxsessions: t("하나의 연결 안에서 열 수 있는 세션(터미널·파일 전송 등) 수입니다."),
};
const SAYS = (e: Editor, v: string) => e.choices?.find(([x]) => x === v)?.[1] ?? (e.int ? `${v}${e.unit?.split(" ")[0] ?? ""}` : v);

const val = (st: SshdStatus, key: string) => st.effective?.find(([k]) => k === key)?.[1];
/** `sshd -T` prints a list option (AllowUsers a b) once per name: gather every line, not just the first. */
const LISTS = new Set(["port", "allowusers", "allowgroups", "denyusers", "denygroups"]);
const valAll = (st: SshdStatus, key: string) => {
  const lines = st.effective?.filter(([k]) => k === key).map(([, v]) => v) ?? [];
  return lines.length ? [...new Set(lines.flatMap((v) => v.split(/\s+/)).filter(Boolean))].join(", ") : undefined;
};
const passwordsAllowed = (st: SshdStatus) => val(st, "passwordauthentication") === "yes" || val(st, "kbdinteractiveauthentication") === "yes";

const WHAT: Record<SshdChangeKind, { title: string; text: string; weaker?: boolean }> = {
  password_login_off: { title: t("비밀번호 로그인 끄기"), text: t("비밀번호로는 로그인할 수 없게 하고 키로만 받습니다.") },
  password_login_on: { title: t("비밀번호 로그인 켜기"), text: t("비밀번호로도 로그인할 수 있게 합니다."), weaker: true },
  root_login_off: { title: t("root 직접 로그인 막기"), text: t("root 계정으로 바로 들어오는 것을 막습니다.") },
  root_login_key_only: { title: t("root 로그인을 키로만 허용"), text: t("root 로그인을 키가 있을 때만 허용합니다."), weaker: true },
  revert: { title: t("ESS가 바꾼 설정 되돌리기"), text: t("ESS가 만든 설정 파일을 지워 원래대로 돌립니다.") },
};

const SAFE = t("바꾸기 전에 설정을 백업하고, 새로 접속해서 성공해야만 확정합니다. 실패하면 자동으로 되돌리고, 연결이 끊겨도 서버가 약 90초 뒤 스스로 되돌립니다.");

/**
 * Collapsed "SSH 설정" entry for the server context menu. Opening it reads the server's real
 * sshd settings (with the `sudo` password kept in the vault) and shows checkboxes that change them.
 * `onDetails` opens the full dialog (key conversion, raw settings).
 */
export function sshSettingsEntry(server: Server, loginIsPassword: boolean, onDetails: () => void): MenuCustom {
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
          : st.admin === "no_sudo" ? t("이 계정은 sudo(관리자 권한)를 쓸 수 없어 설정을 읽거나 바꿀 수 없습니다.")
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
          h("button", { class: "btn small ghost", type: "button", onclick: () => { close(); onDetails(); } }, t("자세히 · 키 전환…")),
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
        const hasEss = st.lines.some((l) => l.file.endsWith("/00-ess.conf"));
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
        const rows = ROWS.map(([k, label, fmt]) => ({ k, label, fmt, v: LISTS.has(k) ? valAll(st, k) : val(st, k) })).filter((r) => r.v !== undefined && r.v !== "" || r.k === "allowusers"); // AllowUsers is always shown: it is where a restriction is added
        const shown = (k: string, v: string | undefined) => (EDIT[k]?.list ? (v ? v : t("제한 없음")) : SAYS(EDIT[k], v ?? ""));
        // Values the user changed in the list but has not saved yet: key -> new value.
        const pending = new Map<string, string>();
        const saveBox = h("div", {});
        const rowEls = new Map<string, HTMLElement>();
        const refreshSave = () => {
          rowEls.forEach((el, k) => el.classList.toggle("changed", pending.has(k)));
          if (pending.size === 0) { saveBox.replaceChildren(); fit(); return; }
          const list = [...pending].map(([k, v]) => `${rows.find((r) => r.k === k)!.label}: ${shown(k, EDIT[k].list ? (valAll(st, k) ?? "") : val(st, k))} → ${shown(k, EDIT[k].list ? v.split(" ").join(", ") : v)}`);
          const go = h("button", { class: "btn small primary", type: "button" }, t("{0}개 서버에 반영", pending.size));
          const no = h("button", { class: "btn small ghost", type: "button" }, t("취소"));
          saveBox.replaceChildren(h("div", { class: "ssh-save" },
            h("div", {}, h("b", {}, t("바꿀 내용"))),
            ...list.map((t) => h("div", {}, `· ${t}`)),
            h("div", { class: "muted", style: "font-size:11px" }, SAFE),
            h("div", { class: "ssh-confirm-btns" }, go, no)));
          no.addEventListener("click", () => void load());
          go.addEventListener("click", async () => {
            if (busy) return;
            busy = true;
            saveBox.replaceChildren(say("muted", t("적용하고 새로 접속해 확인하는 중… (최대 1~2분)")));
            fit();
            const settings = [...pending].map(([k, v]) => [EDIT[k].name, v] as [string, string]);
            try {
              const r = await api.sshdSet(server.id, settings, null, false);
              const head = { applied: t("✓ 적용했습니다"), not_applied: t("바꾸지 않았습니다"), rolled_back: t("원래대로 되돌렸습니다"), auto_restore_pending: t("확정하지 못했습니다") }[r.outcome];
              busy = false;
              await load(true);
              result.replaceChildren(say(r.outcome === "applied" ? "ok" : r.outcome === "not_applied" ? "warn" : "bad", `${head} — ${r.detail}`));
            } catch (e) {
              busy = false;
              await load(true);
              result.replaceChildren(say("bad", errText(e)));
            }
            fit();
          });
          fit();
        };
        const control = (k: string, cur: string): HTMLElement | null => {
          const ed = EDIT[k];
          if (!ed) return null;
          const set = (v: string) => { if (v === cur || v === "") pending.delete(k); else pending.set(k, v); refreshSave(); };
          if (ed.list) {
            // names separated by spaces or commas; empty = no restriction. The account used to log in must stay in it.
            const now = (cur ?? "").split(/[\s,]+/).filter(Boolean);
            const inp = h("input", { type: "text", value: now.join(" "), placeholder: t("제한 없음 — 허용할 계정을 띄어 써서 입력"), spellcheck: false, style: "width:100%" }) as HTMLInputElement;
            const commit = () => {
              const names = inp.value.split(/[\s,]+/).filter(Boolean);
              const okName = (x: string) => /^[A-Za-z0-9._@*?!:/-]{1,96}$/.test(x) && !x.startsWith("-");
              const lower = names.map((x) => x.toLowerCase());
              const mine = names.length === 0 || names.some((x) => x === "*" || x === server.user || x.startsWith(server.user + "@"));
              const why = names.some((x) => !okName(x)) ? t("계정 이름에 쓸 수 없는 글자가 있습니다") : new Set(lower).size !== lower.length ? t("같은 이름이 두 번 들어 있습니다") : !mine ? t("지금 접속 중인 계정({0})을 빼면 이 앱이 다시 접속하지 못합니다", server.user) : "";
              inp.classList.toggle("bad", why !== "");
              inp.title = why;
              if (why) { pending.delete(k); refreshSave(); return; }
              if (names.join(" ") === now.join(" ")) pending.delete(k); else pending.set(k, names.join(" "));
              refreshSave();
            };
            inp.addEventListener("input", commit);
            inp.addEventListener("keydown", (e) => e.stopPropagation());
            return inp;
          }
          if (ed.choices) {
            const sel = h("select", {}) as HTMLSelectElement;
            const list = ed.choices.some(([x]) => x === cur) ? ed.choices : [[cur, cur] as [string, string], ...ed.choices];
            for (const [x, lbl] of list) {
              const locked = (k === "passwordauthentication" && x === "no" && loginIsPassword) || (k === "permitrootlogin" && x === "no" && server.user === "root");
              const o = h("option", { value: x, selected: x === cur, disabled: locked }, locked ? t("{0} (지금 접속 중이라 불가)", lbl) : lbl);
              sel.append(o);
            }
            sel.value = cur;
            sel.addEventListener("change", () => set(sel.value));
            return sel;
          }
          const [lo, hi] = ed.int!;
          const inp = h("input", { type: "number", min: String(lo), max: String(hi), value: cur }) as HTMLInputElement;
          const commit = () => {
            const n = Math.floor(Number(inp.value));
            if (inp.value.trim() === "" || !Number.isFinite(n) || n < lo || n > hi) { inp.classList.add("bad"); inp.title = t("{0}~{1} 사이의 숫자", lo, hi); pending.delete(k); refreshSave(); return; }
            inp.classList.remove("bad"); inp.title = "";
            set(String(n));
          };
          inp.addEventListener("input", commit);
          inp.addEventListener("keydown", (e) => e.stopPropagation());
          return h("span", {}, inp, ed.unit ? h("span", { class: "muted", style: "margin-left:4px" }, ed.unit) : null);
        };
        body.append(
          h("div", { class: "ssh-sec", title: t("이 서버의 sshd 가 지금 실제로 적용하고 있는 설정입니다. 항목 이름에 마우스를 올리면 설명이 나오고, 값을 고르거나 입력해 바꿀 수 있습니다. (바꾸기 전에 백업하고, 새로 접속해 확인한 뒤에만 확정합니다)") }, t("현재 설정값 (값을 고르면 바꿀 수 있어요)")),
          h("div", { class: "ssh-list" }, ...rows.map((r) => {
            const c = control(r.k, r.v!);
            const row = h("div", { class: `ssh-row${c ? " editable" : ""}` }, h("span", { class: "ssh-name", title: DESC[r.k] ?? "" }, r.label), c ?? h("b", {}, r.fmt(r.v!)));
            rowEls.set(r.k, row);
            return row;
          })),
          saveBox,
        );
        if (st.has_match) body.append(say("muted", t("설정 파일에 Match 블록이 있어 특정 사용자·주소에는 다르게 적용될 수 있습니다. (위는 이 접속 계정 기준)")));
        if (st.version) body.append(h("div", { class: "muted", style: "font-size:11px;margin-top:4px" }, st.version));
        body.append(footer(st));
      }

      return root;
    },
  };
}
