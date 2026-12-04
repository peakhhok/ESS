import { api, errText, type Server, type SshdAdmin, type SshdStatus } from "./api";
import { field, h, modal } from "./util";

const ICON = { good: "✓", info: "ℹ", warn: "⚠", bad: "✕" } as const;

/** Plain-language reason when we could not read the effective settings. */
export function adminProblem(a: SshdAdmin): string | null {
  if (a === "root" || a === "sudo") return null;
  if (a === "need_password") return "이 계정은 sudo에 비밀번호가 필요합니다. 아래에 sudo 비밀번호를 입력하고 다시 조회하세요.";
  if (a === "wrong_password") return "sudo 비밀번호가 맞지 않습니다.";
  if (a === "no_sudo") return "이 계정은 sudo(관리자 권한)를 쓸 수 없어서 서버의 실제 설정을 읽을 수 없습니다.";
  if (a === "no_sshd") return "이 서버에서 sshd(SSH 서버 프로그램)를 찾지 못했습니다. 접속만 받는 쪽이 아닐 수 있습니다.";
  return `조회에 실패했습니다: ${a.failed}`;
}

/** The server's SSH security status (read-only). `loginIsPassword`: the stored login is a password. */
export async function sshdDialog(server: Server, loginIsPassword: boolean) {
  const sudoPw = h("input", { type: "password", autocomplete: "off", placeholder: "비워 두면 sudo 비밀번호 없이 시도" });
  const useLogin = h("input", { type: "checkbox" });
  const result = h("div", {}, h("div", { class: "muted" }, "아래 '조회'를 누르면 서버의 현재 SSH 설정을 읽어 옵니다. 읽기만 하고 아무것도 바꾸지 않습니다."));

  const render = (st: SshdStatus) => {
    result.replaceChildren();
    const problem = adminProblem(st.admin);
    if (st.version) result.append(h("div", { class: "muted", style: "font-size:12px" }, st.version));
    if (problem) result.append(h("div", { class: "callout warn" }, problem));
    if (st.findings.length) {
      result.append(h("div", { class: "sshd-findings" }, ...st.findings.map((f) =>
        h("div", { class: `sshd-f ${f.level}` }, h("span", { class: "ic" }, ICON[f.level]), h("div", {}, h("div", { class: "t" }, f.title), h("div", { class: "d" }, f.detail))))));
    }
    if (st.has_match) {
      result.append(h("div", { class: "callout" }, "설정 파일에 'Match' 블록이 있습니다. 특정 사용자·주소에만 다른 설정이 적용될 수 있습니다. (위 결과는 이 접속 계정 기준입니다.)"));
    }
    if (st.effective) {
      result.append(h("details", {}, h("summary", { class: "muted", style: "cursor:pointer" }, `실제 적용된 설정 전체 (${st.effective.length}개)`),
        h("pre", { class: "mono snippet" }, st.effective.map(([k, v]) => `${k} ${v}`).join("\n"))));
    }
    if (st.lines.length) {
      result.append(h("details", {}, h("summary", { class: "muted", style: "cursor:pointer" }, "설정 파일에서 관련된 줄"),
        h("pre", { class: "mono snippet" }, st.lines.map((l) => `${l.file}:${l.line}  ${l.text}`).join("\n"))));
    }
  };

  const query = async () => {
    result.replaceChildren(h("div", { class: "muted" }, "서버에서 읽는 중…"));
    try {
      const st = await api.sshdStatus(server.id, sudoPw.value || null, useLogin.checked);
      sudoPw.value = "";
      render(st);
    } catch (e) {
      result.replaceChildren(h("div", { class: "callout bad" }, errText(e)));
    }
  };

  const body = h("div", {},
    h("div", { class: "sub" }, `${server.name} (${server.user}@${server.host})`),
    field("sudo 비밀번호 (선택)", sudoPw, "서버의 실제 설정을 읽으려면 관리자 권한이 필요합니다. 입력한 비밀번호는 저장되지 않고, 이 조회 한 번에만 쓰인 뒤 사라집니다."),
    loginIsPassword
      ? h("label", { class: "check" }, useLogin, " 저장된 로그인 비밀번호를 sudo 비밀번호로 사용 (대부분 같은 비밀번호입니다)")
      : null,
    h("div", { style: "margin:8px 0" }, h("button", { class: "btn primary", type: "button", onclick: () => void query() }, "조회")),
    result);
  await modal("서버 SSH 보안 상태", body, [{ label: "닫기", kind: "ghost" }], { wide: true });
}
