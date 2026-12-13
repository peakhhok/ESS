// Closed-network mode ("폐쇄망 모드"): for PCs and servers that have no internet. Everything that would need it
// (this app's own update check, installing or updating packages on a server, the AI helper) stays visible but
// cannot be pressed, and the security report does not grade those items. The setting lives in the vault
// (`settings.airgap`); the backend refuses the same actions too, so this only makes the state obvious.

import { t } from "./i18n";

/** The setting lives in the vault, which is shut on the lock screen: its last value is mirrored here so that screen
 *  does not look for updates on a PC that is meant to stay off the internet. */
export const AIRGAP_KEY = "ess.airgap";
export const airgapRemembered = () => { try { return localStorage.getItem(AIRGAP_KEY) === "1"; } catch { return false; } };
let on = false;
const listeners: Array<() => void> = [];

export const isAirgap = () => on;
export const onAirgapChange = (f: () => void) => void listeners.push(f);

export function setAirgap(v: boolean) {
  if (on === v) return;
  on = v;
  try { localStorage.setItem(AIRGAP_KEY, v ? "1" : "0"); } catch { /* not saved */ }
  document.body.classList.toggle("airgap", v);
  listeners.forEach((f) => f());
}

export const airgapTip = () => t("폐쇄망 모드가 켜져 있어 쓸 수 없습니다 (인터넷이 필요한 기능)");

/** Grey out a control that needs the internet while closed-network mode is on. Returns the same element. */
export function needsInternet<T extends HTMLElement>(el: T): T {
  if (on) {
    (el as unknown as HTMLButtonElement).disabled = true;
    el.title = airgapTip();
    el.classList.add("airgap-off");
  }
  return el;
}
