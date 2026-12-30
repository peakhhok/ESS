import { api, errText } from "./api";
import { clear, field, h, modal, strengthHint, copySecret } from "./util";

import { airgapRemembered, isAirgap } from "./airgap";
import { checkSilently, getAvailableUpdate, getCheckError, onUpdateChange, updateDialog } from "./updates";
import { t } from "./i18n";

/** The update check also runs here, before the vault is open, so a new version can be installed without logging in twice.
 *  The "check for updates" setting lives inside the vault, so its last value is mirrored in localStorage. */
const CHECK_KEY = "ess.checkUpdates";
export function rememberCheckUpdates(on: boolean) { try { localStorage.setItem(CHECK_KEY, on ? "1" : "0"); } catch { /* not saved */ } }
// Nothing remembered (first start, or a vault copied to another PC) = no check before the vault is opened: the PC may be
// on a closed network, and that setting can only be read once it is open.
const checkWanted = () => { if (airgapRemembered()) return false; try { return localStorage.getItem(CHECK_KEY) === "1"; } catch { return false; } };
let lastCheck = 0;
/** The vault was made in this run: the closed-network switch has not been in front of the user yet. */
export let justCreated = false;

export function updateBanner(): HTMLElement {
  const box = h("div", { class: "callout lock-update", hidden: true });
  const paint = () => {
    const u = getAvailableUpdate();
    const err = getCheckError();
    box.hidden = !u && !(err && !isAirgap());
    if (!u) return void box.replaceChildren(h("span", { class: "muted" }, err ?? ""));
    box.replaceChildren(
      h("span", {}, t("새 버전 v{0}이 있습니다. ", u.version)),
      h("button", { class: "btn small primary", type: "button", onclick: () => void updateDialog(u, true) }, t("지금 업데이트")));
  };
  paint();
  // an answer can arrive before the box is on the page: paint anyway, and stop only once it has been there and is gone
  let seen = false;
  onUpdateChange(() => { if (box.isConnected) seen = true; else if (seen) return; paint(); });
  const check = () => { if (checkWanted() && Date.now() - lastCheck > 10 * 60_000) { lastCheck = Date.now(); void checkSilently(); } };
  check();
  // a window left on this screen (locked by the timer, or just never unlocked) would never hear of a release made later:
  // look again every 10 minutes for as long as this screen is shown
  const again = window.setInterval(() => { if (box.isConnected) check(); else if (seen) window.clearInterval(again); }, 10 * 60_000);
  return box;
}

/** Create / unlock / recover screen. Calls `onUnlocked` once the vault is open. */
export function showLock(root: HTMLElement, exists: boolean, onUnlocked: () => void, notice?: string) {
  clear(root);
  if (!exists) return renderCreate(root, onUnlocked);
  renderUnlock(root, onUnlocked, notice);
}

function renderUnlock(root: HTMLElement, onUnlocked: () => void, notice?: string) {
  const pw = h("input", { type: "password", autocomplete: "current-password", placeholder: t("마스터 비밀번호") });
  const err = h("div", { class: "error" }, notice ?? "");
  if (notice) err.style.color = "var(--muted)";
  const btn = h("button", { class: "btn primary", type: "submit" }, t("잠금 해제"));
  const form = h("form", {}, field(t("마스터 비밀번호"), pw), err, h("div", { class: "actions" }, btn));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true;
    err.style.color = "";
    err.textContent = "";
    try {
      await api.unlock(pw.value);
      pw.value = "";
      onUnlocked();
    } catch (ex) {
      err.textContent = errText(ex);
      btn.disabled = false;
      pw.select();
    }
  });
  const forgot = h("button", { class: "link", type: "button", onclick: () => renderRecovery(root, onUnlocked) }, t("비밀번호를 잊었나요? 복구 키 사용"));
  root.append(
    h("div", { class: "center-screen" }, h("div", { class: "card" },
      h("h1", { class: "logo" }, "Easy", h("b", {}, "Secure"), "SSH"),
      h("div", { class: "sub" }, t("볼트가 잠겨 있습니다.")),
      updateBanner(), form, forgot)),
  );
  pw.focus();
}

function renderCreate(root: HTMLElement, onUnlocked: () => void) {
  const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: t("8자 이상") });
  const pw2 = h("input", { type: "password", autocomplete: "new-password", placeholder: t("한 번 더") });
  const hint = h("div", { class: "pw-hint" });
  const err = h("div", { class: "error" });
  const btn = h("button", { class: "btn primary", type: "submit" }, t("볼트 만들기"));
  pw.addEventListener("input", () => (hint.textContent = strengthHint(pw.value)));
  const form = h("form", {}, field(t("마스터 비밀번호"), pw), hint, field(t("비밀번호 확인"), pw2), err, h("div", { class: "actions" }, btn));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    if (pw.value !== pw2.value) return void (err.textContent = t("두 비밀번호가 일치하지 않습니다"));
    btn.disabled = true;
    try {
      const recovery = await api.create(pw.value);
      pw.value = pw2.value = "";
      await showRecoveryKey(recovery, t("볼트가 만들어졌습니다"));
      justCreated = true;
      onUnlocked();
    } catch (ex) {
      err.textContent = errText(ex);
      btn.disabled = false;
    }
  });
  root.append(
    h("div", { class: "center-screen" }, h("div", { class: "card" },
      h("h1", { class: "logo" }, "Easy", h("b", {}, "Secure"), "SSH"),
      h("div", { class: "sub" }, t("처음 오셨네요. 모든 SSH 키는 이 비밀번호로 암호화됩니다. 비밀번호는 어디에도 저장되지 않으며, 잊으면 복구 키 없이는 되돌릴 수 없습니다.")),
      updateBanner(), form)),
  );
  pw.focus();
}

function renderRecovery(root: HTMLElement, onUnlocked: () => void) {
  clear(root);
  const rk = h("textarea", { placeholder: "XXXXX-XXXXX-XXXXX-…", rows: 3, spellcheck: false, class: "mono" });
  const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: t("새 마스터 비밀번호 (8자 이상)") });
  const hint = h("div", { class: "pw-hint" });
  const err = h("div", { class: "error" });
  const btn = h("button", { class: "btn primary", type: "submit" }, t("복구하고 열기"));
  pw.addEventListener("input", () => (hint.textContent = strengthHint(pw.value)));
  const form = h("form", {}, field(t("복구 키"), rk), field(t("새 마스터 비밀번호"), pw), hint, err,
    h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => showLock(root, true, onUnlocked) }, t("취소")), btn));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true;
    err.textContent = "";
    try {
      const fresh = await api.unlockWithRecovery(rk.value, pw.value);
      rk.value = pw.value = "";
      await showRecoveryKey(fresh, t("복구되었습니다. 새 복구 키가 발급되었습니다"));
      onUnlocked();
    } catch (ex) {
      err.textContent = errText(ex);
      btn.disabled = false;
    }
  });
  root.append(h("div", { class: "center-screen" }, h("div", { class: "card" },
    h("h1", {}, t("복구 키로 열기")),
    h("div", { class: "sub" }, t("출력해 두었던 복구 키를 입력하세요. 열고 나면 새 비밀번호와 새 복구 키가 설정되며, 예전 복구 키는 무효가 됩니다.")),
    form)));
  rk.focus();
}

/** Show a recovery key once; the user must confirm they stored it. */
export async function showRecoveryKey(key: string, title: string): Promise<void> {
  const box = h("div", {},
    h("p", {}, t("이 복구 키는 "), h("b", {}, t("지금 한 번만")), t(" 표시됩니다. 마스터 비밀번호를 잊었을 때 볼트를 여는 유일한 방법입니다.")),
    h("div", { class: "recovery mono" }, key),
    h("div", { class: "callout warn" }, t("종이에 출력하거나 비밀번호 관리자·금고에 보관하세요. 이 PC의 파일이나 클라우드 메모에 평문으로 두지 마세요.")),
  );
  const confirmBox = h("input", { type: "checkbox", id: "saved" });
  box.append(h("label", { style: "display:flex;gap:8px;align-items:center;margin-top:8px" }, confirmBox, t("안전한 곳에 보관했습니다")));
  await modal(title, box, [
    { label: t("복사"), kind: "ghost", run: () => { void copySecret(key); return false; } },
    { label: t("확인"), kind: "primary", run: () => (confirmBox.checked ? true : (confirmBox.focus(), false)) },
  ]);
}
