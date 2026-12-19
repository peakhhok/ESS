// 🪟 원격 데스크톱: Windows machines opened with the system's own mstsc. ESS keeps the address and the account (the password
// stays in the encrypted vault, never shown again) and hands them to mstsc for the one connection; ESS draws no desktop itself.
import { api, errText, type Overview, type RdpHost } from "./api";
import { clear, contextMenu, field, h, modal, toast } from "./util";
import { t } from "./i18n";

let ov: Overview;
let box: HTMLElement | null = null;
let filter = "";

function paint() {
  if (!box || !box.isConnected) return;
  clear(box);
  const all = ov.rdp ?? [];
  const q = filter.trim().toLowerCase();
  const list = all.filter((x) => !q || `${x.name} ${x.host} ${x.user} ${x.domain} ${x.note}`.toLowerCase().includes(q));
  const search = h("input", { type: "text", class: "rdp-filter", placeholder: t("이름·주소 검색"), value: filter, spellcheck: false, oninput: () => { filter = (search as HTMLInputElement).value; paint(); (box!.querySelector(".rdp-filter") as HTMLInputElement | null)?.focus(); } });
  box.append(h("div", { class: "fw-head" },
    h("div", { class: "fw-title" }, t("🪟 원격 데스크톱")),
    h("span", { class: "spacer" }),
    all.length > 4 ? search : null,
    h("button", { class: "btn small primary", type: "button", "data-act": "add", onclick: () => void edit(undefined) }, t("＋ 추가"))));
  box.append(h("div", { class: "callout rdp-note" }, t("Windows 의 원격 데스크톱 연결(mstsc)을 그대로 씁니다. 저장한 계정 정보를 연결할 때 한 번만 넘기고, 화면은 mstsc 가 그립니다. 회사 정책으로 저장된 자격 증명을 쓰지 못하게 해 두었다면 mstsc 가 비밀번호를 다시 물을 수 있습니다.")));
  if (!all.length) { box.append(h("div", { class: "empty" }, h("div", {}, h("b", {}, t("저장된 Windows PC 가 없습니다")), h("div", { class: "muted" }, t("＋ 추가로 주소와 계정을 넣어 두면 버튼 한 번으로 접속합니다."))))); return; }
  if (!list.length) { box.append(h("div", { class: "muted", style: "padding:12px" }, t("검색 결과가 없습니다"))); return; }
  for (const x of list) box.append(card(x));
}

function card(x: RdpHost): HTMLElement {
  const who = x.user ? (x.domain ? `${x.domain}\\${x.user}` : x.user) : t("계정 없음");
  return h("div", { class: "keycard rdp-card", "data-id": x.id, ondblclick: () => void connect(x), oncontextmenu: (e: MouseEvent) => {
    e.preventDefault();
    contextMenu(e.clientX, e.clientY, [
      { label: t("연결"), onClick: () => void connect(x) },
      { label: t("편집…"), onClick: () => void edit(x) },
      "sep",
      { label: t("삭제…"), danger: true, onClick: () => void remove(x) },
    ]);
  } },
    h("div", { style: "flex:1;min-width:180px" },
      h("div", {}, h("b", {}, x.name), x.has_password ? h("span", { class: "pill ok", style: "margin-left:8px", title: t("비밀번호가 금고에 저장되어 있어 연결할 때 자동으로 넘깁니다") }, t("🔒 비밀번호 저장됨")) : h("span", { class: "pill", style: "margin-left:8px", title: t("연결할 때 mstsc 가 비밀번호를 묻습니다") }, t("비밀번호 입력 필요"))),
      h("div", { class: "mono muted small" }, `${x.host}${x.port === 3389 ? "" : `:${x.port}`} · ${who}`),
      x.note ? h("div", { class: "muted small" }, x.note) : null),
    h("button", { class: "btn small primary", type: "button", "data-act": "connect", onclick: () => void connect(x) }, t("연결")),
    h("button", { class: "btn small", type: "button", "data-act": "edit", onclick: () => void edit(x) }, t("편집")),
    h("button", { class: "btn small danger", type: "button", "data-act": "delete", onclick: () => void remove(x) }, t("삭제")));
}

async function connect(x: RdpHost) {
  try {
    await api.rdpConnect(x.id);
    toast(t("{0} 에 연결합니다 (mstsc)", x.name));
  } catch (e) { toast(errText(e), "err"); }
}

async function remove(x: RdpHost) {
  const i = await modal(t("원격 데스크톱 항목 삭제"), h("div", {}, t("‘{0}’ 을(를) 삭제할까요? 저장된 비밀번호도 금고에서 지워집니다. 그 PC 자체에는 아무 영향이 없습니다.", x.name)), [
    { label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" },
  ]);
  if (i !== 1) return;
  try { ov.rdp = await api.rdpDelete(x.id); paint(); } catch (e) { toast(errText(e), "err"); }
}

async function edit(x: RdpHost | undefined) {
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
        ov.rdp = await api.rdpSave({ id: x?.id ?? "", name: name.value, host: host.value, port: p, user: user.value, domain: domain.value, note: note.value, password: clearPw ? "" : pw.value ? pw.value : null });
        pw.value = "";
        paint();
      } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
}

export function renderRdp(container: HTMLElement, overview: Overview) {
  ov = overview;
  clear(container);
  box = h("div", { class: "page rdp-page" });
  container.append(box);
  paint();
}
