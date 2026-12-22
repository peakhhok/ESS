/**
 * Whether the account a server is reached with can act as administrator. ESS uses that by itself (root, a sudo that asks
 * for nothing, or the password of the account kept in the vault): no page asks for it. It is asked once per server, when
 * the server is picked, and kept while the app runs; a server that cannot is shown in yellow in the server lists.
 */
import { api, type Server, type SshdAdmin } from "./api";
import { t } from "./i18n";

const state = new Map<string, SshdAdmin>();
const asking = new Map<string, Promise<SshdAdmin | undefined>>();
let generation = 0;

const lacking = (a: SshdAdmin | undefined) => a === "need_password" || a === "wrong_password" || a === "no_sudo";

/** Ask (or remember) what a server answers about administrator rights. `undefined` = it could not be asked. */
export function probeAdmin(s: Server): Promise<SshdAdmin | undefined> {
  if (s.jump_only) return Promise.resolve(undefined);
  if (s.user === "root") return Promise.resolve("root");
  const known = state.get(s.id);
  if (known) return Promise.resolve(known);
  let p = asking.get(s.id);
  if (!p) {
    const gen = generation;
    p = api.adminProbe(s.id).then((a) => {
      if (gen === generation && a) state.set(s.id, a);
      return a ?? undefined;
    }, () => undefined);
    const mine = p;
    void p.finally(() => { if (asking.get(s.id) === mine) asking.delete(s.id); });
    asking.set(s.id, p);
  }
  return p;
}

/** Keep what a page's own answer said. Returns true when the server's mark changed. */
export function noteAdmin(s: Server, a: SshdAdmin | undefined | null): boolean {
  if (typeof a !== "string" || a === "no_sshd") return false;
  const before = lacking(state.get(s.id));
  state.set(s.id, a);
  return lacking(a) !== before;
}

/** Root, or a sudo that has answered. */
export function isAdmin(s: Server): boolean {
  const a = state.get(s.id);
  return s.user === "root" || a === "root" || a === "sudo";
}

/** Known to be unable to act as administrator. */
export const lacksAdmin = (s: Server): boolean => s.user !== "root" && lacking(state.get(s.id));

/** Why a server is shown in yellow, or null. */
export function adminWhy(s: Server): string | null {
  if (s.jump_only || s.user === "root") return null;
  const a = state.get(s.id);
  if (a === "wrong_password") return t("sudo 가 ESS 에 보관한 비밀번호를 받지 않았습니다. 계정 관리에서 접속 계정의 비밀번호를 확인해 주세요.");
  if (a === "no_sudo") return t("접속 계정에 sudo 권한이 없습니다. 관리자 권한이 필요한 항목은 '확인 못 함'으로 나오고 서버를 바꾸는 작업은 할 수 없습니다.");
  if (a === "need_password") return t("sudo 에 비밀번호가 필요한데 ESS 에 보관한 것이 없습니다. 계정 관리에서 접속 계정을 [편집]해 비밀번호를 보관해 주세요.");
  return null;
}

export function forgetAdmin(): void {
  generation++;
  state.clear();
  asking.clear();
}

// something ESS keeps about an account changed: ask again
window.addEventListener("ess-creds-changed", forgetAdmin);
