// The "권한" column of the account tables: what an account may do, as a few short tags instead of sentences.
// The backend's sentences stay as the tooltip. `sudo` stands for the sudo group and every sudo rule (a warning
// when one lets it run everything without a password); groups that are as good as root are marked as a warning.

import { h } from "./util";
import { t, tr } from "./i18n";

/** What an account may do with sudo, read from the server's role sentences: `none`, `ask` (password needed) or `nopasswd`. */
export function sudoModeOfRoles(roles: string[]): "none" | "ask" | "nopasswd" {
  if (roles.includes("sudo: 비밀번호 없이 모든 명령")) return "nopasswd";
  if (roles.some((r) => /^관리자\((sudo|wheel|admin) 그룹\)$/.test(r) || r.startsWith("sudo:"))) return "ask";
  return "none";
}

/** The little "sudo" mark: green when sudo asks for a password, orange when it does not (colour only, same text). */
export function sudoBadge(roles: string[]): HTMLElement | null {
  const mode = sudoModeOfRoles(roles);
  if (mode === "none") return null;
  const tip = roles.filter((r) => /^관리자\((sudo|wheel|admin) 그룹\)$/.test(r) || r.startsWith("sudo:")).map((r) => tr(r)).join("\n");
  return h("span", { class: `sr-role va-sudo ${mode === "nopasswd" ? "nopw" : "ask"}`, title: (mode === "nopasswd" ? t("비밀번호 없이 sudo 를 쓸 수 있습니다 (NOPASSWD)") : t("sudo 를 쓸 때 비밀번호를 묻습니다")) + (tip ? "\n" + tip : "") }, "sudo");
}

export function roleTags(roles: string[], opts: { sudo?: boolean } = {}): HTMLElement | null {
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
  const sudo = opts.sudo === false ? null : sudoBadge(roles);
  void sudoRoles; void nopass;
  if (!tags.length && !sudo) return null;
  return h("div", { class: "sr-roles" }, ...tags.map((x) => h("span", { class: `sr-role${x.warn ? " warn" : ""}`, title: x.tip }, x.text)), ...(sudo ? [sudo] : []));
}
