// 🪟 원격 데스크톱 (the RDP tab of the server list): Windows machines opened with the system's own mstsc. ESS keeps the address and the account (the password
// stays in the encrypted vault, never shown again) and hands them to mstsc for the one connection; ESS draws no desktop itself.
import { api, errText, type RdpHost } from "./api";
import { field, h, modal, toast } from "./util";
import { t } from "./i18n";

/** What the caller does with the list the backend returns (keeps `ov.rdp` current and repaints). */
export type RdpDone = (list: RdpHost[]) => void;

export async function rdpConnect(x: RdpHost) {
  try {
    await api.rdpConnect(x.id);
    toast(t("{0} 에 연결합니다 (mstsc)", x.name));
  } catch (e) { toast(errText(e), "err"); }
}

export async function rdpRemove(x: RdpHost, done: RdpDone) {
  const i = await modal(t("원격 데스크톱 항목 삭제"), h("div", {}, t("‘{0}’ 을(를) 삭제할까요? 저장된 비밀번호도 금고에서 지워집니다. 그 PC 자체에는 아무 영향이 없습니다.", x.name)), [
    { label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" },
  ]);
  if (i !== 1) return;
  try { done(await api.rdpDelete(x.id)); } catch (e) { toast(errText(e), "err"); }
}

export async function rdpEdit(x: RdpHost | undefined, done: RdpDone) {
  const inp = (v: string, ph = "", extra: Record<string, string> = {}) => h("input", { type: "text", value: v, placeholder: ph, spellcheck: false, autocomplete: "off", ...extra }) as HTMLInputElement;
  const name = inp(x?.name ?? "", t("예) 회계 PC"), { maxlength: "80" });
  const host = inp(x?.host ?? "", t("예) 10.0.0.8 또는 pc01.corp.local"), { class: "mono" });
  const port = inp(String(x?.port ?? 3389), "3389", { class: "mono", inputmode: "numeric" });
  const domain = inp(x?.domain ?? "", t("없으면 비워 둡니다"));
  const user = inp(x?.user ?? "", t("예) kim"));
  const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: x?.has_password ? t("저장되어 있음 — 바꿀 때만 입력") : t("비워 두면 연결할 때 mstsc 가 묻습니다"), spellcheck: false }) as HTMLInputElement;
  let clearPw = false;
  const clearBox = h("input", { type: "checkbox", onchange: () => { clearPw = clearBox.checked; pw.disabled = clearPw; } }) as HTMLInputElement;
  const note = h("textarea", { rows: "2", maxlength: "500", placeholder: t("메모 (선택)") }, x?.note ?? "") as HTMLTextAreaElement;
  const body = h("div", {},
    field(t("이름"), name),
    field(t("주소"), host, t("호스트 이름이나 IP 주소입니다.")),
    field(t("포트"), port, t("기본값은 3389 입니다.")),
    field(t("도메인"), domain, t("회사 도메인 계정이면 도메인 이름을, PC 의 로컬 계정이면 비워 두거나 PC 이름을 넣습니다.")),
    field(t("계정"), user),
    field(t("비밀번호"), pw, t("금고에 암호화해 저장하고, 화면에는 다시 보여 주지 않습니다.")),
    x?.has_password ? h("label", { class: "check", style: "display:flex;gap:6px;align-items:center;margin:2px 0 8px" }, clearBox, t("저장된 비밀번호 지우기")) : null,
    field(t("메모"), note));
  await modal(x ? t("원격 데스크톱 편집") : t("원격 데스크톱 추가"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("저장"), kind: "primary", run: async () => {
      const p = Number(port.value.trim());
      if (!name.value.trim() || !host.value.trim()) { toast(t("이름과 주소를 입력하세요"), "err"); return false; }
      if (!Number.isInteger(p) || p < 1 || p > 65535) { toast(t("포트는 1~65535 사이의 숫자입니다"), "err"); return false; }
      try {
        done(await api.rdpSave({ id: x?.id ?? "", name: name.value, host: host.value, port: p, user: user.value, domain: domain.value, note: note.value, password: clearPw ? "" : pw.value ? pw.value : null }));
        pw.value = "";
      } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
}
