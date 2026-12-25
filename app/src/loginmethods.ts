// 로그인 방식: how each account of a server can log in — with a key, with a password, or not at all — as sshd itself decides
// (`sshd -T -C user=…`, so `Match` blocks count), combined with what the account has (authorized_keys, a password).
import type { ServerAccount } from "./api";
import { t } from "./i18n";

export interface LoginRules { user: string; values: [string, string][] }
type Yes = "yes" | "no" | "unknown";
export interface LoginMethods {
  /** Can log in with a key / a password. */
  key: Yes;
  password: Yes;
  /** Both are needed one after the other (AuthenticationMethods "publickey,password"). */
  both: boolean;
  /** Cannot log in at all, and why. */
  none: string | null;
  keyWhy: string;
  passwordWhy: string;
  /** Things that may change the answer and that ESS did not evaluate (group lists, a Match on the address). */
  caveats: string[];
}

/** Only the settings read below: what 통합 keeps of each account's rules (sshd prints a hundred or so). */
const READ = new Set(["denyusers", "allowusers", "allowgroups", "denygroups", "pubkeyauthentication", "usepam", "kbdinteractiveauthentication", "challengeresponseauthentication", "passwordauthentication", "permitrootlogin", "authenticationmethods", "permitemptypasswords"]);
export const slimRules = (r: LoginRules): LoginRules => ({ user: r.user, values: r.values.filter(([k]) => READ.has(k)) });

const last = (r: LoginRules, k: string): string | undefined => [...r.values].reverse().find(([x]) => x === k)?.[1];
const all = (r: LoginRules, k: string): string[] => r.values.filter(([x]) => x === k).flatMap(([, v]) => v.split(/[\s,]+/)).filter(Boolean);

/** A sshd pattern list entry (`*`, `?`, `!name`, `name@host`) against a user name. */
function matches(pat: string, user: string): boolean {
  if (pat.startsWith("!")) return false;
  const name = pat.split("@")[0];
  const re = new RegExp(`^${name.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
  return re.test(user);
}

export function loginMethodsOf(a: ServerAccount, rules: LoginRules | undefined): LoginMethods | null {
  const out: LoginMethods = { key: "unknown", password: "unknown", both: false, none: null, keyWhy: "", passwordWhy: "", caveats: [] };
  if (!a.can_login) return { ...out, key: "no", password: "no", none: t("로그인 셸이 없는 계정입니다 (서비스용). 로그인할 수 없습니다.") };
  if (!rules) return null;

  const deny = all(rules, "denyusers"), allow = all(rules, "allowusers");
  if (deny.some((p) => matches(p, a.name))) return { ...out, key: "no", password: "no", none: t("서버 설정(DenyUsers)이 이 계정의 로그인을 막고 있습니다.") };
  if (allow.length && !allow.some((p) => matches(p, a.name))) return { ...out, key: "no", password: "no", none: t("서버 설정(AllowUsers)에 이 계정이 없어 로그인할 수 없습니다.") };
  if (all(rules, "allowgroups").length || all(rules, "denygroups").length) out.caveats.push(t("서버에 AllowGroups/DenyGroups 설정이 있어, 계정이 속한 그룹에 따라 로그인이 막힐 수 있습니다 (ESS 는 그룹까지는 따지지 않았습니다)."));

  let keyOk = (last(rules, "pubkeyauthentication") ?? "yes") === "yes";
  out.keyWhy = keyOk ? "" : t("서버가 키 로그인을 끄고 있습니다 (PubkeyAuthentication no).");
  const usepam = last(rules, "usepam") === "yes";
  const kbd = (last(rules, "kbdinteractiveauthentication") ?? last(rules, "challengeresponseauthentication")) === "yes";
  let pwOk = last(rules, "passwordauthentication") === "yes" || (kbd && usepam);
  out.passwordWhy = pwOk ? "" : t("서버가 비밀번호 로그인을 끄고 있습니다 (PasswordAuthentication no).");

  const root = a.name === "root";
  const prl = last(rules, "permitrootlogin");
  if (root && prl === "no") return { ...out, key: "no", password: "no", none: t("서버 설정(PermitRootLogin no)이 root 의 로그인을 막고 있습니다.") };
  if (root && (prl === "prohibit-password" || prl === "without-password")) { pwOk = false; out.passwordWhy = t("root 는 비밀번호로 로그인할 수 없습니다 (PermitRootLogin {0}).", prl); }
  if (root && prl === "forced-commands-only") { out.caveats.push(t("root 는 정해진 명령만 실행하는 키로만 들어올 수 있습니다 (PermitRootLogin forced-commands-only).")); pwOk = false; out.passwordWhy = t("root 는 비밀번호로 로그인할 수 없습니다 (PermitRootLogin forced-commands-only)."); }

  const methods = last(rules, "authenticationmethods");
  if (methods && methods !== "any") {
    const alts = methods.split(/\s+/).map((x) => x.split(","));
    const hasKey = alts.some((x) => x.includes("publickey"));
    const hasPw = alts.some((x) => x.includes("password") || x.includes("keyboard-interactive"));
    if (!hasKey) { keyOk = false; out.keyWhy = t("서버의 AuthenticationMethods 에 키 로그인이 없습니다."); }
    if (!hasPw) { pwOk = false; out.passwordWhy = t("서버의 AuthenticationMethods 에 비밀번호 로그인이 없습니다."); }
    out.both = alts.every((x) => x.includes("publickey") && (x.includes("password") || x.includes("keyboard-interactive")));
  }

  // what the account itself has
  if (!keyOk) out.key = "no";
  else if (a.keys === null) { out.key = "unknown"; out.keyWhy = t("키 목록을 읽지 못했습니다."); }
  else if (a.keys.length) out.key = "yes";
  else { out.key = "no"; out.keyWhy = t("이 계정의 authorized_keys 에 키가 없습니다."); }

  if (!pwOk) out.password = "no";
  else if (a.password === "set") out.password = "yes";
  else if (a.password === "empty") { out.password = last(rules, "permitemptypasswords") === "yes" ? "yes" : "no"; out.passwordWhy = out.password === "yes" ? t("비밀번호가 비어 있는데 서버가 빈 비밀번호를 허용합니다!") : t("비밀번호가 비어 있고 서버는 빈 비밀번호를 허용하지 않습니다."); }
  else if (a.password === "locked" || a.password === "none") { out.password = "no"; out.passwordWhy = t("이 계정에는 로그인에 쓸 비밀번호가 없습니다 (잠겨 있음)."); }
  else out.password = "unknown";
  if (out.both && (out.key !== "yes" || out.password !== "yes")) { out.key = out.key === "yes" ? "no" : out.key; out.both = false; out.passwordWhy = out.passwordWhy || t("키와 비밀번호를 둘 다 요구하는 설정인데 한쪽이 없습니다."); }
  if (out.key === "no" && out.password === "no") out.none = [out.keyWhy, out.passwordWhy].filter(Boolean).join("\n");
  return out;
}

/** What sshd's own rules for the account amount to: key only / password only / either / both one after the other. */
export function loginChoiceOf(r: LoginRules): "key" | "password" | "either" | "both" | null {
  const key = (last(r, "pubkeyauthentication") ?? "yes") === "yes";
  const kbd = (last(r, "kbdinteractiveauthentication") ?? last(r, "challengeresponseauthentication")) === "yes";
  const pw = last(r, "passwordauthentication") === "yes" || (kbd && last(r, "usepam") === "yes");
  const m = last(r, "authenticationmethods");
  if (m && m !== "any") {
    const alts = m.split(/\s+/).map((x) => x.split(","));
    if (alts.every((x) => x.includes("publickey") && (x.includes("password") || x.includes("keyboard-interactive")))) return "both";
    const hasKey = alts.some((x) => x.includes("publickey")), hasPw = alts.some((x) => x.includes("password") || x.includes("keyboard-interactive"));
    if (hasKey && !hasPw) return "key";
    if (hasPw && !hasKey) return "password";
    return hasKey && hasPw ? "either" : null;
  }
  if (key && pw) return "either";
  if (key) return "key";
  if (pw) return "password";
  return null;
}

export function loginChoiceText(c: string): string {
  return c === "key" ? t("키만") : c === "password" ? t("비밀번호만") : c === "either" ? t("키 또는 비밀번호") : c === "both" ? t("키와 비밀번호 둘 다") : t("서버 설정대로");
}
