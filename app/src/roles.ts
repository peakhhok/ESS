// The "권한" column of the account tables: what an account may do, as a few short tags instead of sentences.
// The backend's sentences stay as the tooltip. `sudo` stands for the sudo group and every sudo rule (a warning
// when one lets it run everything without a password); groups that are as good as root are marked as a warning.

import { h } from "./util";
import { t, tr } from "./i18n";

export function roleTags(roles: string[]): HTMLElement | null {
  const tags: { text: string; tip: string; warn: boolean }[] = [];
  const sudoRoles = roles.filter((r) => /^관리자\((sudo|wheel|admin) 그룹\)$/.test(r) || r.startsWith("sudo:"));
  const nopass = roles.includes("sudo: 비밀번호 없이 모든 명령");
  for (const r of roles) {
    let m: RegExpMatchArray | null;
    if (r === "최고 관리자(root)") tags.push({ text: "root", tip: tr(r), warn: false });
    else if (r.startsWith("UID 0")) tags.push({ text: "UID 0", tip: tr(r), warn: true });
    else if ((m = r.match(/^(docker|lxd|disk) 그룹/))) tags.push({ text: m[1], tip: tr(r), warn: true });
  }
  // always just "sudo"; orange when it needs no password (the hover text says so)
  if (sudoRoles.length) tags.push({ text: "sudo", tip: (nopass ? t("NOPASSWD: 비밀번호 없이 모든 명령을 sudo 로 실행할 수 있습니다.") + "\n" : "") + sudoRoles.map((r) => tr(r)).join("\n"), warn: nopass });
  if (!tags.length) return null;
  return h("div", { class: "sr-roles" }, ...tags.map((x) => h("span", { class: `sr-role${x.warn ? " warn" : ""}`, title: x.tip }, x.text)));
}
