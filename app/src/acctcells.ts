// The two things an account row shows the same way on 계정 and on 통합: its /etc/passwd line in colour, and how it
// can log in as two blocks (비밀번호 · 키) - green when that way works, grey when it does not.
import type { LoginMethods } from "./loginmethods";
import { h } from "./util";
import { t } from "./i18n";

/** One line of /etc/passwd (name:x:uid:gid:comment:home:shell), every field in its own colour. */
export function passwdLine(a: { name: string; uid: number; gid: number; comment: string; home: string; shell: string }): HTMLElement {
  const f = (cls: string, text: string, tip: string) => h("span", { class: `pw-f ${cls}`, title: tip }, text);
  const sep = () => h("span", { class: "pw-sep" }, ":");
  return h("div", { class: "va-pw-id", title: `${a.name}:x:${a.uid}:${a.gid}:${a.comment}:${a.home}:${a.shell}` },
    f("pw-n", a.name, t("계정 이름")), sep(), f("pw-x", "x", t("비밀번호는 /etc/shadow 에 따로 있습니다")), sep(),
    f("pw-u", String(a.uid), t("UID (사용자 번호)")), sep(), f("pw-g", String(a.gid), t("GID (기본 그룹 번호)")), sep(),
    f("pw-c", a.comment, `${t("설명(GECOS)")}: ${a.comment}`), sep(), f("pw-h", a.home, `${t("홈 폴더")}: ${a.home}`), sep(), f("pw-s", a.shell, t("로그인 셸")));
}

export interface LoginBlockInfo {
  /** Keys registered for the account; null or absent: not known. */
  keys?: number | null;
  /** More about those keys, for the tooltip. */
  keyTip?: string;
  /** The password is empty. */
  empty?: boolean;
  expired?: boolean;
  /** Why nothing is known, when `lm` is null. */
  unknownWhy?: string;
}

type State = "on" | "off" | "unk";

/** `lm` is null when the server's login rules could not be read: that is "?", never "off". */
export function loginBlocks(lm: LoginMethods | null, info: LoginBlockInfo = {}): HTMLElement {
  const of = (way: "password" | "key"): { state: State; tip: string } => {
    if (info.expired) return { state: "off", tip: t("만료된 계정이라 로그인할 수 없습니다.") };
    if (!lm) return { state: "unk", tip: info.unknownWhy || t("관리자 권한으로 읽으면 보입니다") };
    if (lm.none) return { state: "off", tip: lm.none };
    const can = way === "key" ? lm.key : lm.password;
    const why = way === "key" ? lm.keyWhy : lm.passwordWhy;
    if (can === "yes") return { state: "on", tip: way === "key" ? t("키로 로그인할 수 있습니다") : t("비밀번호로 로그인할 수 있습니다") };
    if (can === "no") return { state: "off", tip: why };
    return { state: "unk", tip: why || (way === "key" ? t("키 로그인 여부를 확인하지 못했습니다") : t("비밀번호 로그인 여부를 확인하지 못했습니다")) };
  };
  const block = (way: string, state: State, text: string, tip: string) => h("span", { class: `lg-b ${state}`, "data-way": way, "data-state": state, title: tip }, text);
  const pw = of("password");
  const key = of("key");
  // an empty password is a finding of its own, whether or not sshd lets it in
  const pwBlock = info.empty
    ? h("span", { class: "lg-b bad", "data-way": "password", "data-state": "empty", title: [t("비밀번호가 비어 있습니다."), pw.tip].join("\n") }, t("비밀번호 없음!"))
    : block("password", pw.state, pw.state === "unk" ? t("비밀번호 ?") : t("비밀번호"), pw.tip);
  const count = info.keys ? t("키 {0}", info.keys) : t("키");
  const keyBlock = block("key", key.state, key.state === "unk" ? t("{0} ?", count) : count, [key.tip, info.keyTip].filter(Boolean).join("\n"));
  return h("span", { class: "lg-blocks" }, pwBlock,
    lm?.both && !info.expired ? h("span", { class: "lg-plus", title: t("두 가지를 차례로 모두 통과해야 로그인됩니다 (서버 설정 AuthenticationMethods).") }, "+") : null,
    keyBlock,
    lm && !lm.none && lm.caveats.length ? h("span", { class: "va-lm-note", title: lm.caveats.join("\n") }, "ⓘ") : null);
}
