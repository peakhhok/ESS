// The "권한" column of the account tables: what an account may do, as short tags instead of long sentences.
// The backend's sentences are kept as the tooltip. A sudo group that only repeats a "sudo: everything" rule
// is not shown twice; tags that mean "as good as root" or "no password" are marked as a warning.

import { h } from "./util";
import { t, tr } from "./i18n";

interface Tag { text: string; tip: string; warn: boolean }

export function roleTags(roles: string[]): HTMLElement | null {
  if (!roles.length) return null;
  const allRule = roles.some((r) => /^sudo: (비밀번호 없이 모든 명령|모든 명령)/.test(r));
  const tags: Tag[] = [];
  for (const r of roles) {
    const tip = tr(r);
    let m: RegExpMatchArray | null;
    if (r === "최고 관리자(root)") tags.push({ text: "root", tip, warn: false });
    else if (r.startsWith("UID 0")) tags.push({ text: "UID 0", tip, warn: true });
    else if ((m = r.match(/^관리자\((\S+) 그룹\)$/))) { if (!allRule) tags.push({ text: t("{0} 그룹", m[1]), tip, warn: false }); }
    else if ((m = r.match(/^(docker|lxd|disk) 그룹/))) tags.push({ text: t("{0} 그룹", m[1]), tip, warn: true });
    else if ((m = r.match(/^(\S+) 그룹/))) tags.push({ text: t("{0} 그룹", m[1]), tip, warn: false });
    else if (r === "sudo: 비밀번호 없이 모든 명령") tags.push({ text: t("sudo 전체 · 비밀번호 없음"), tip, warn: true });
    else if (r === "sudo: 모든 명령 (비밀번호 필요)") tags.push({ text: t("sudo 전체"), tip, warn: false });
    else if (r.startsWith("sudo: 비밀번호 없이 ")) tags.push({ text: t("sudo 일부 · 비밀번호 없음"), tip: r.slice("sudo: 비밀번호 없이 ".length), warn: false });
    else tags.push({ text: tip, tip, warn: false });
  }
  const seen = new Set<string>();
  const uniq = tags.filter((x) => (seen.has(x.text) ? false : (seen.add(x.text), true)));
  return h("div", { class: "sr-roles" }, ...uniq.map((x) => h("span", { class: `sr-role${x.warn ? " warn" : ""}`, title: x.tip }, x.text)));
}
