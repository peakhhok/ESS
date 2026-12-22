import { api, errText, events, type UpdateInfo } from "./api";
import { h, modal, toast } from "./util";

import { t } from "./i18n";
/** The newest update found so far (silent check or manual), shown in the navigation. */
let available: UpdateInfo | null = null;
/** Why the last quiet check failed (offline, feed unreachable, ...), or null when it worked. */
let checkError: string | null = null;
export const getCheckError = () => checkError;
const listeners: (() => void)[] = [];

export const getAvailableUpdate = () => available;
export const clearAvailableUpdate = () => set(null);
export const onUpdateChange = (f: () => void) => void listeners.push(f);

function set(u: UpdateInfo | null) {
  available = u;
  listeners.forEach((f) => f());
}

/** Quiet check (e.g. at startup): failures such as being offline are ignored. */
export async function checkSilently() {
  try {
    checkError = null;
    set(await api.checkUpdate());
  } catch (e) {
    // offline or feed unreachable: not worth a pop-up, but the lock screen says so in a line
    checkError = errText(e);
    set(available);
  }
}

/** Manual check from settings: tells the user what happened either way. */
export async function checkManually(): Promise<void> {
  try {
    const u = await api.checkUpdate();
    set(u);
    if (u) await updateDialog(u);
    else toast(t("최신 버전입니다"));
  } catch (e) {
    toast(errText(e), "err");
  }
}

function mb(n: number): string {
  return (n / 1024 / 1024).toFixed(1);
}

export async function updateDialog(info: UpdateInfo, atLockScreen = false): Promise<void> {
  const bar = h("progress", { max: "1", value: "0", class: "hidden" });
  const status = h("div", { class: "muted", style: "margin-top:6px" });
  const notes = h("div", { class: "mono", style: "white-space:pre-wrap;max-height:200px;overflow:auto;background:var(--panel-2);border:1px solid var(--line);border-radius:8px;padding:10px;font-size:12px" }, info.notes?.trim() || t("변경 내용이 기재되지 않았습니다."));
  const body = h("div", {},
    h("p", {}, `v${info.current_version} → `, h("b", {}, `v${info.version}`)),
    notes,
    atLockScreen ? null : h("div", { class: "callout warn" }, t("업데이트하면 볼트가 잠기고 열린 터미널 연결이 끊긴 뒤 앱이 다시 시작됩니다. 키 회전 중이라면 끝난 뒤에 하세요.")),
    h("div", { class: "muted", style: "font-size:12px" }, t("다운로드한 파일은 앱에 내장된 공개키로 서명을 검증하며, 검증에 실패하면 설치하지 않습니다.")),
    bar, status);

  const unlisten = events.onUpdateProgress((p) => {
    bar.classList.remove("hidden");
    if (p.total) {
      bar.max = p.total;
      bar.value = p.downloaded;
      status.textContent = t("다운로드 중… {0} / {1} MB", mb(p.downloaded), mb(p.total));
    } else {
      status.textContent = t("다운로드 중… {0} MB", mb(p.downloaded));
    }
  });
  await modal(t("새 버전이 있습니다"), body, [
    { label: t("나중에"), kind: "ghost" },
    {
      label: t("지금 업데이트"),
      kind: "primary",
      run: async () => {
        status.textContent = t("준비 중…");
        try {
          await api.installUpdate();
          status.textContent = t("설치 중… 잠시 후 앱이 다시 시작됩니다");
          return false; // keep the dialog; the process is about to be replaced
        } catch (e) {
          status.textContent = "";
          toast(errText(e), "err");
          return false;
        }
      },
    },
  ]);
  (await unlisten)();
}
