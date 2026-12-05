// The sshd settings of one server in plain words: the table of what each setting is (names, what it
// does, how it can be edited) and the panel that shows the current values — read-only in the right-click
// menu (a summary) and with an "편집" button in the full dialog.

import { api, errText, type ChangeReport, type Server, type SshdStatus } from "./api";
import { h } from "./util";
import { t } from "./i18n";

/** How a setting reads in plain words. */
export const YES_NO = (v: string) => (v === "yes" ? t("허용") : v === "no" ? t("막힘") : v);
export const ROWS: [string, string, (v: string) => string][] = [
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
  ["allowagentforwarding", t("에이전트 전달"), YES_NO],
  ["x11forwarding", t("X11 화면 전달"), YES_NO],
  ["clientaliveinterval", t("접속 유지 확인 간격"), (v) => (v === "0" ? t("안 함") : t("{0}초", v))],
  ["clientalivecountmax", t("접속 유지 확인 무응답 허용 횟수"), (v) => t("{0}번", v)],
  ["maxsessions", t("연결당 최대 세션"), (v) => v],
];

/** Settings that can be edited by hand: the same table the app enforces (ess-ssh `SSHD_OPTIONS`), with plain-language labels. */
export type Editor = { name: string; choices?: [string, string][]; int?: [number, number]; unit?: string; list?: boolean };
export const YN: [string, string][] = [["yes", t("허용")], ["no", t("막힘")]];
export const EDIT: Record<string, Editor> = {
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
  allowagentforwarding: { name: "AllowAgentForwarding", choices: YN },
  clientalivecountmax: { name: "ClientAliveCountMax", int: [0, 100], unit: t("번") },
  allowusers: { name: "AllowUsers", list: true },
};

/** What each setting does, in a sentence (shown when the pointer rests on its name). */
export const DESC: Record<string, string> = {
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
  allowagentforwarding: t("ssh -A 로 내 PC 의 키를 이 서버에서 빌려 쓰는 기능입니다. 쓰지 않으면 막아 두는 것이 안전합니다."),
  clientalivecountmax: t("확인 신호에 응답이 없어도 기다리는 횟수입니다. 넘으면 연결을 끊습니다. (간격 × 횟수 = 끊기까지의 시간)"),
  clientaliveinterval: t("접속이 살아 있는지 서버가 확인 신호를 보내는 간격입니다. 0 이면 보내지 않습니다."),
  maxsessions: t("하나의 연결 안에서 열 수 있는 세션(터미널·파일 전송 등) 수입니다."),
};
export const SAYS = (e: Editor, v: string) => e.choices?.find(([x]) => x === v)?.[1] ?? (e.int ? `${v}${e.unit?.split(" ")[0] ?? ""}` : v);

export const val = (st: SshdStatus, key: string) => st.effective?.find(([k]) => k === key)?.[1];
/** `sshd -T` prints a list option (AllowUsers a b) once per name: gather every line, not just the first. */
export const LISTS = new Set(["port", "allowusers", "allowgroups", "denyusers", "denygroups"]);
export const valAll = (st: SshdStatus, key: string) => {
  const lines = st.effective?.filter(([k]) => k === key).map(([, v]) => v) ?? [];
  return lines.length ? [...new Set(lines.flatMap((v) => v.split(/\s+/)).filter(Boolean))].join(", ") : undefined;
};
/** The value a setting has now, in the form `sshdSet` takes back (used to undo a change); `undefined` when unknown. */
export function currentOf(st: SshdStatus, name: string): string | undefined {
  if (name === ADVANCED) return st.advanced;
  const k = Object.keys(EDIT).find((x) => EDIT[x].name === name);
  if (!k) return undefined;
  if (EDIT[k].list) return (valAll(st, k) ?? "").split(", ").filter(Boolean).join(" ");
  const v = val(st, k);
  return v === "all" ? "yes" : v;
}
/** The pairs to remember with a change: what the named settings are now (those that cannot be read are left out). */
export function previousOf(st: SshdStatus, names: string[]): [string, string][] {
  return names.flatMap((n) => { const v = currentOf(st, n); return v === undefined ? [] : [[n, v] as [string, string]]; });
}
/** The name under which the free-form block travels with the other settings. */
export const ADVANCED = "@advanced";

export const passwordsAllowed = (st: SshdStatus) => val(st, "passwordauthentication") === "yes" || val(st, "kbdinteractiveauthentication") === "yes";


export const SAFE = t("바꾸기 전에 설정을 백업하고, 새로 접속해서 성공해야만 확정합니다. 실패하면 자동으로 되돌리고, 연결이 끊겨도 서버가 약 90초 뒤 스스로 되돌립니다.");

export interface PanelOpts {
  /** Show the "편집" button (the dialog); without it the panel is a read-only summary (the menu). */
  editable: boolean;
  title: string;
  /** Next to the title (a button). */
  headExtra?: HTMLElement | null;
  /** Credentials for the change (the menu uses the kept sudo password, the dialog what is typed there). */
  auth: () => { sudoPassword: string | null; useLoginPassword: boolean };
  /** A change was tried: `report` or `error` says how it ended. The caller shows it and reads the server again. */
  done: (report: ChangeReport | null, error: string | null) => Promise<void>;
  fit?: () => void;
}

/**
 * The server's current sshd settings in plain words. Read-only, or (with `editable`) with an
 * "편집" button that turns the values into inputs and offers to apply what was changed.
 */
export function valuesPanel(st: SshdStatus, server: Server, loginIsPassword: boolean, o: PanelOpts): HTMLElement {
  const fit = o.fit ?? (() => {});
  const rows = ROWS.map(([k, label, fmt]) => ({ k, label, fmt, v: LISTS.has(k) ? valAll(st, k) : val(st, k) }))
    // AllowUsers is always listed while editing: it is where a restriction is added
    .filter((r) => (r.v !== undefined && r.v !== "") || (r.k === "allowusers" && o.editable));
  const shown = (k: string, v: string | undefined) => (EDIT[k]?.list ? (v ? v : t("제한 없음")) : SAYS(EDIT[k], v ?? ""));
  let editing = false;
  let busy = false;
  // Values changed but not saved yet: key -> new value.
  const pending = new Map<string, string>();
  const saveBox = h("div", {});
  const list = h("div", { class: "ssh-list" });
  const rowEls = new Map<string, HTMLElement>();
  const editBtn = h("button", { class: "btn small", type: "button", onclick: () => { editing = !editing; pending.clear(); paint(); refreshSave(); } }, t("✎ 편집"));

  const refreshSave = () => {
    rowEls.forEach((el, k) => el.classList.toggle("changed", pending.has(k)));
    if (pending.size === 0) { saveBox.replaceChildren(); fit(); return; }
    const lines = [...pending].map(([k, v]) => `${rows.find((r) => r.k === k)!.label}: ${shown(k, EDIT[k].list ? (valAll(st, k) ?? "") : val(st, k))} → ${shown(k, EDIT[k].list ? v.split(" ").join(", ") : v)}`);
    const go = h("button", { class: "btn small primary", type: "button" }, t("{0}개 서버에 반영", pending.size));
    const no = h("button", { class: "btn small ghost", type: "button" }, t("취소"));
    saveBox.replaceChildren(h("div", { class: "ssh-save" },
      h("div", {}, h("b", {}, t("바꿀 내용"))),
      ...lines.map((x) => h("div", {}, `· ${x}`)),
      h("div", { class: "muted", style: "font-size:11px" }, SAFE),
      h("div", { class: "ssh-confirm-btns" }, go, no)));
    no.addEventListener("click", () => { pending.clear(); paint(); refreshSave(); });
    go.addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      saveBox.replaceChildren(h("div", { class: "ssh-msg muted" }, t("적용하고 새로 접속해 확인하는 중… (최대 1~2분)")));
      fit();
      const settings = [...pending].map(([k, v]) => [EDIT[k].name, v] as [string, string]);
      try {
        const a = o.auth();
        await o.done(await api.sshdSet(server.id, settings, previousOf(st, settings.map(([n]) => n)), a.sudoPassword, a.useLoginPassword), null);
      } catch (e) {
        await o.done(null, errText(e));
      }
      busy = false;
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

  const paint = () => {
    rowEls.clear();
    editBtn.textContent = editing ? t("✕ 편집 끝내기") : t("✎ 편집");
    list.replaceChildren(...rows.map((r) => {
      const c = editing ? control(r.k, r.k === "allowtcpforwarding" && r.v === "all" ? "yes" : (r.v ?? "")) : null;
      const row = h("div", { class: `ssh-row${c ? " editable" : ""}` }, h("span", { class: "ssh-name", title: DESC[r.k] ?? "" }, r.label), c ?? h("b", {}, r.v ? r.fmt(r.v) : r.k === "allowusers" ? t("제한 없음") : r.fmt("")));
      rowEls.set(r.k, row);
      return row;
    }));
    fit();
  };
  paint();
  const heading = h("div", { class: "ssh-sec-row" },
    h("div", { class: "ssh-sec", title: t("이 서버의 sshd 가 지금 실제로 적용하고 있는 설정입니다. 항목 이름에 마우스를 올리면 설명이 나옵니다. '편집'을 누르면 값을 고르거나 입력해 바꿀 수 있습니다. (바꾸기 전에 백업하고, 새로 접속해 확인한 뒤에만 확정합니다)") }, o.title),
    h("span", { class: "spacer" }), o.editable ? editBtn : null, o.headExtra ?? null);
  return h("div", {}, heading, list, saveBox);
}

const ICON = { good: "✓", info: "ℹ", warn: "⚠", bad: "✕" } as const;
/** The plain-language findings (✓ 비밀번호 로그인 꺼짐 …): the summary shown in the menu and at the top of the dialog. */
export function findingsList(st: SshdStatus): HTMLElement {
  return h("div", { class: "sshd-findings" }, ...st.findings.map((f) =>
    h("div", { class: `sshd-f ${f.level}` }, h("span", { class: "ic" }, ICON[f.level]), h("div", {}, h("div", { class: "t" }, f.title), h("div", { class: "d" }, f.detail)))));
}
