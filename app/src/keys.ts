import { api, errText, events, type KeyInfo, type Outcome, type Overview, type RotationReport } from "./api";
import { importFlow } from "./backup";
import { ageDays, clear, copyText, field, fmtDate, h, modal, toast } from "./util";

import { t } from "./i18n";
let ov: Overview;
let reload: () => Promise<void>;

export function renderKeys(container: HTMLElement, overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  clear(container);
  const active = ov.keys.filter((k) => k.retired_at === null);
  const retired = ov.keys.filter((k) => k.retired_at !== null);
  const page = h("div", { class: "page" },
    h("h1", {}, t("키 · 비밀번호")),
    h("div", { class: "sub" }, t("키는 마스터 비밀번호로 암호화되어 이 PC에만 저장됩니다. 회전하면 새 키를 모든 서버에 배포·검증한 뒤에야 옛 키를 지웁니다.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn primary", onclick: () => void generateDialog() }, t("＋ 새 키 생성")),
      h("button", { class: "btn", onclick: () => void importDialog() }, t("기존 키 가져오기")),
      h("button", { class: "btn", title: t("다른 PC의 ESS에서 내보낸 키 파일을 불러옵니다"), onclick: () => void importFlow(reload) }, t("ESS 키 파일 불러오기")),
      h("button", { class: "btn", onclick: () => void passwordDialog() }, t("＋ 비밀번호 등록")),
      h("button", { class: "btn", title: t("회전하고 남은 옛 키를 며칠 보관한 뒤 지울지"), onclick: () => void retiredDialog() }, t("🗄 퇴역 키 보관 설정")),
    ),
    active.length === 0 ? h("div", { class: "callout" }, t("아직 키가 없습니다. 새로 만들거나, 서버에서 이미 쓰고 있는 키를 가져오세요 (현재 Ed25519 키만 지원).")) : null,
    ...active.map(card),
    retired.length ? h("h3", { style: "margin:22px 0 10px" }, t("퇴역한 키")) : null,
    retired.length ? h("div", { class: "sub" }, retentionText()) : null,
    ...retired.map(card),
  );
  container.append(page);
}

const DAY = 86_400;

function retentionText(): string {
  const d = ov.settings.retired_key_days ?? 0;
  return d > 0
    ? t("회전 직후 문제가 생겼을 때를 대비한 보관본입니다. 퇴역 {0}일 뒤 자동으로 삭제됩니다(서버가 아직 쓰는 키는 제외). 위의 '퇴역 키 보관 설정'에서 바꿀 수 있어요.", d)
    : t("회전 직후 문제가 생겼을 때를 대비한 보관본입니다. 필요 없어지면 삭제하세요. 위의 '퇴역 키 보관 설정'에서 자동 삭제일을 정할 수 있어요.");
}

/** "3일 뒤 자동 삭제 (2026-01-02)" for a retired key, or "" when auto-delete is off or a server still needs it. */
function expiryLabel(k: KeyInfo): string {
  const d = ov.settings.retired_key_days ?? 0;
  if (d <= 0 || k.retired_at === null || k.servers_using > 0 || k.stale_on > 0) return "";
  const at = k.retired_at + d * DAY;
  const left = Math.ceil((at - Date.now() / 1000) / DAY);
  return left > 0 ? t("{0}일 뒤 자동 삭제 ({1})", left, fmtDate(at)) : t("곧 자동 삭제");
}

async function retiredDialog() {
  const cur = ov.settings.retired_key_days ?? 0;
  const days = h("input", { type: "number", min: "0", max: "3650", value: String(cur), style: "width:110px" });
  const preset = (d: number, label: string) => h("button", { class: "btn small ghost", type: "button", onclick: () => { days.value = String(d); } }, label);
  const body = h("div", {},
    field(t("퇴역한 지 며칠 뒤에 자동 삭제할까요?"), days, t("0 = 자동 삭제 안 함 (직접 삭제할 때까지 보관). 삭제는 되돌릴 수 없으니, 회전한 뒤 문제가 없는지 확인할 기간을 넉넉히 잡으세요.")),
    h("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin:-4px 0 12px" }, preset(0, t("자동 삭제 안 함")), preset(7, t("7일")), preset(30, t("30일")), preset(90, t("90일"))),
    h("div", { class: "callout" }, t("자동 삭제 대상은 '퇴역'한 키뿐이며, 서버가 아직 쓰고 있거나 서버에 옛 키가 남아 있는 키는 기간이 지나도 지우지 않습니다. 지우는 시점은 앱을 쓰는 중에 확인됩니다.")));
  await modal(t("퇴역 키 보관 설정"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
    const n = Math.max(0, Math.min(3650, Math.floor(Number(days.value) || 0)));
    try {
      await api.updateSettings({ ...ov.settings, retired_key_days: n });
      await reload();
      toast(n > 0 ? t("퇴역 {0}일 뒤 자동 삭제합니다", n) : t("자동 삭제를 껐습니다"));
    } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

function card(k: KeyInfo): HTMLElement {
  const days = ageDays(k.created_at);
  const pw = k.kind === "password";
  const btns = h("div", { class: "btns" },
    pw ? h("button", { class: "btn small", onclick: () => void changePasswordDialog(k) }, t("저장된 비밀번호 바꾸기"))
       : h("button", { class: "btn small", onclick: () => void copyText(k.public_openssh, t("공개키를 복사했습니다")) }, t("공개키 복사")),
    h("button", { class: "btn small", onclick: () => void renameDialog(k) }, t("이름 변경")),
    h("button", { class: "btn small", onclick: () => void exportDialog(k) }, t("내보내기")),
  );
  if (!pw && k.retired_at === null && k.servers_using > 0) {
    btns.append(h("button", { class: `btn small ${k.due_for_rotation ? "primary" : ""}`, onclick: () => void rotateDialog(k) }, t("🔄 회전 ({0}대)", k.servers_using)));
  }
  if (k.servers_using === 0 && k.stale_on === 0) {
    btns.append(h("button", { class: "btn small danger", onclick: () => void deleteDialog(k) }, t("삭제")));
  }
  return h("div", { class: `keycard ${k.retired_at !== null ? "retired" : ""}` },
    h("div", { class: "top" },
      h("h3", {}, k.label),
      pw ? h("span", { class: "pill warn" }, t("비밀번호 방식")) : h("span", { class: "pill ok" }, t("키 방식")),
      k.retired_at !== null ? h("span", { class: "pill" }, t("퇴역 {0}", fmtDate(k.retired_at))) : null,
      k.retired_at !== null && expiryLabel(k) ? h("span", { class: "pill warn" }, expiryLabel(k)) : null,
      k.due_for_rotation ? h("span", { class: "pill warn" }, t("{0}일 경과 · 회전 권장", days)) : null,
      k.stale_on > 0 ? h("span", { class: "pill bad" }, t("서버 {0}대에 옛 키 잔존", k.stale_on)) : null),
    pw ? h("div", { class: "fp" }, t("계정 비밀번호 · 암호화된 볼트에만 저장됩니다. 키보다 약하므로 가능하면 키로 바꾸세요."))
       : h("div", { class: "fp mono" }, `${k.algorithm} · ${k.fingerprint}`),
    h("div", { class: "stats" },
      h("span", {}, t("생성 {0} ({1}일 전)", fmtDate(k.created_at), days)),
      h("span", {}, t("사용 중인 서버 {0}대", k.servers_using))),
    btns);
}

async function generateDialog() {
  const label = h("input", { type: "text", placeholder: t("예: prod-fleet"), value: "" });
  const choice = await modal(t("새 Ed25519 키 생성"), h("div", {}, field(t("이름"), label, t("서버를 추가할 때 이 이름으로 고릅니다. 공개키를 서버의 authorized_keys 에 직접 넣어야 접속할 수 있습니다."))),
    [{ label: t("취소"), kind: "ghost" }, { label: t("생성"), kind: "primary", run: async () => {
      try { await api.generateKey(label.value); await reload(); toast(t("키를 만들었습니다")); } catch (e) { toast(errText(e), "err"); return false; }
    } }]);
  void choice;
}

async function importDialog() {
  const label = h("input", { type: "text", placeholder: t("예: legacy-deploy") });
  const text = h("textarea", { placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----\n…", spellcheck: false, class: "mono", rows: 6 });
  const pass = h("input", { type: "password", placeholder: t("키에 암호가 걸려 있다면 입력"), autocomplete: "off" });
  const file = h("input", { type: "file", onchange: async () => { const f = file.files?.[0]; if (f && f.size < 100_000) { text.value = await f.text(); if (!label.value) label.value = f.name.replace(/\.(pem|key)$/i, ""); } } });
  const body = h("div", {},
    field(t("이름"), label),
    field(t("개인키 파일 선택"), file),
    field(t("또는 붙여넣기"), text, t("가져온 키는 암호화된 볼트 안에만 저장됩니다. 가져온 뒤 원본 파일은 직접 안전하게 삭제하세요.")),
    field(t("키 암호 (선택)"), pass));
  await modal(t("기존 키 가져오기"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("가져오기"), kind: "primary", run: async () => {
    try {
      await api.importKey(label.value, text.value, pass.value || null);
      text.value = ""; pass.value = "";
      await reload(); toast(t("키를 가져왔습니다"));
    } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

async function passwordDialog() {
  const label = h("input", { type: "text", placeholder: t("예: 사무실 NAS 비밀번호") });
  const pass = h("input", { type: "password", autocomplete: "off" });
  await modal(t("비밀번호 등록"), h("div", {},
    field(t("이름"), label, t("서버를 추가할 때 이 이름으로 고릅니다.")),
    field(t("계정 비밀번호"), pass, t("서버 계정의 로그인 비밀번호입니다. 마스터 비밀번호로 암호화된 볼트 안에만 저장되고, 화면에는 다시 표시되지 않습니다. 서버 설정에 따라 일반 비밀번호 방식 또는 키보드 입력(PAM) 방식으로 로그인합니다."))),
    [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
      try { await api.addPassword(label.value, pass.value); pass.value = ""; await reload(); toast(t("비밀번호를 등록했습니다")); } catch (e) { toast(errText(e), "err"); return false; }
    } }]);
}

async function changePasswordDialog(k: KeyInfo) {
  const pass = h("input", { type: "password", autocomplete: "off" });
  await modal(t("'{0}' 비밀번호 바꾸기", k.label), field(t("새 비밀번호"), pass, t("서버에서 비밀번호를 바꾼 뒤 여기 저장된 값도 맞춰 주세요. (서버의 비밀번호를 대신 바꿔 주지는 않습니다.)")),
    [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
      try { await api.setPassword(k.id, pass.value); pass.value = ""; await reload(); toast(t("저장했습니다")); } catch (e) { toast(errText(e), "err"); return false; }
    } }]);
}

async function renameDialog(k: KeyInfo) {
  const label = h("input", { type: "text", value: k.label });
  await modal(t("키 이름 변경"), field(t("이름"), label), [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
    try { await api.renameKey(k.id, label.value); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

async function exportDialog(k: KeyInfo) {
  const master = h("input", { type: "password", placeholder: t("마스터 비밀번호"), autocomplete: "current-password" });
  const p1 = h("input", { type: "password", autocomplete: "new-password" });
  const p2 = h("input", { type: "password", autocomplete: "new-password" });
  const pw = k.kind === "password";
  const body = h("div", {},
    h("p", {}, pw ? t("'{0}' 비밀번호를 암호화한 파일로 저장합니다. 다른 PC의 ESS에서만 열 수 있습니다.", k.label) : t("'{0}' 키를 암호화한 파일로 저장합니다. 다른 PC의 ESS에서만 열 수 있고, 일반 SSH 프로그램에서는 쓸 수 없습니다.", k.label)),
    h("div", { class: "callout" }, t("파일은 아래 '파일 비밀번호'로 암호화됩니다. 마스터 비밀번호와 다른, 긴 비밀번호를 쓰세요. 이 파일과 비밀번호를 가진 사람은 이 키로 접속할 수 있으니, 비밀번호는 파일과 다른 경로로 전하세요. 파일 비밀번호를 잊으면 열 수 없습니다.")),
    field(t("마스터 비밀번호 (확인용)"), master),
    field(t("파일 비밀번호"), p1, t("8자 이상, 12자 이상을 권합니다")),
    field(t("파일 비밀번호 확인"), p2));
  let saved: string | null = null;
  await modal(t("키 내보내기"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("내보내기"), kind: "primary", run: async () => {
    if (p1.value !== p2.value) { toast(t("파일 비밀번호가 일치하지 않습니다"), "err"); return false; }
    try {
      saved = await api.keyExport(k.id, master.value, p1.value);
      master.value = ""; p1.value = ""; p2.value = "";
      if (saved === null) return false; // the save dialog was closed: stay here
    } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
  if (saved) toast(t("저장했습니다: {0}", saved));
}

async function deleteDialog(k: KeyInfo) {
  const body = h("div", {}, h("p", {}, t("'{0}' 키를 영구 삭제합니다.", k.label)), h("div", { class: "callout warn" }, t("삭제하면 되돌릴 수 없습니다. 이 키로만 접속되는 서버가 있다면 접속할 수 없게 됩니다.")));
  await modal(t("키 삭제"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("영구 삭제"), kind: "danger", run: async () => {
    try { await api.deleteKey(k.id); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

// ---- rotation -------------------------------------------------------------------------

function describe(o: Outcome): { text: string; kind: "ok" | "warn" | "bad" } {
  if (o === "Rotated") return { text: t("완료"), kind: "ok" };
  if (o === "Skipped") return { text: t("건너뜀"), kind: "warn" };
  if ("RotatedOldKeyStillAuthorized" in o) return { text: t("새 키 적용됨, 옛 키 제거 실패: {0}", o.RotatedOldKeyStillAuthorized.error), kind: "warn" };
  const f = o.Failed;
  return { text: t("{0} 실패 (옛 키는 그대로): {1}{2}", f.stage === "Authorize" ? t("새 키 등록") : t("새 키 검증"), f.error, f.cleaned_up ? "" : t(" — 서버에 새 키가 남았을 수 있음")), kind: "bad" };
}

async function rotateDialog(k: KeyInfo, resumeKeyId: string | null = null) {
  const bar = h("progress", { max: "1", value: "0" });
  const status = h("div", { class: "muted", style: "margin-top:6px" }, t("대기 중"));
  const body = h("div", {},
    h("p", {}, t("'{0}' 키를 쓰는 서버 {1}대에서 새 키로 교체합니다.", k.label, k.servers_using)),
    h("ol", { class: "muted" },
      h("li", {}, t("새 키를 만들어 볼트에 먼저 저장")),
      h("li", {}, t("각 서버에 새 공개키 등록 (설정한 서버 측 제한 포함)")),
      h("li", {}, t("새 키로 실제 로그인되는지 검증")),
      h("li", {}, t("검증된 서버에서만 옛 키 제거"))),
    h("div", { class: "callout" }, t("중간에 실패해도 해당 서버의 옛 키는 그대로 남아 접속이 끊기지 않습니다.")),
    bar, status);
  const unlistenP = events.onRotateProgress((p) => { bar.max = p.total || 1; bar.value = p.done; status.textContent = t("{0} / {1} 서버 처리", p.done, p.total); });
  let report: RotationReport | null = null;
  const choice = await modal(resumeKeyId ? t("실패한 서버 재시도") : t("키 회전"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: resumeKeyId ? t("재시도") : t("회전 시작"), kind: "primary", run: async () => {
      try {
        status.textContent = t("진행 중… (창을 닫지 마세요)");
        report = await api.rotate(k.id, resumeKeyId);
      } catch (e) { status.textContent = errText(e); toast(errText(e), "err"); return false; }
    } },
  ]);
  (await unlistenP)();
  if (choice !== 1 || !report) return;
  await reload();
  await showReport(k, report);
}

async function showReport(k: KeyInfo, r: RotationReport) {
  const bad = r.servers.filter((s) => describe(s.outcome).kind !== "ok");
  const failed = r.servers.filter((s) => typeof s.outcome === "object" && "Failed" in s.outcome);
  const rows = r.servers.map((s) => { const d = describe(s.outcome); return h("tr", {}, h("td", {}, s.server_name), h("td", {}, h("span", { class: `pill ${d.kind}` }, d.text))); });
  const body = h("div", {},
    h("div", { class: `callout ${bad.length ? "warn" : ""}` }, bad.length === 0
      ? t("서버 {0}대 모두 새 키로 교체했습니다. {1}", r.servers.length, r.old_key_retired ? t("옛 키는 '퇴역'으로 보관됩니다.") : "")
      : t("{0}대 완료, {1}대는 확인이 필요합니다. 옛 키는 아직 필요하므로 퇴역하지 않았습니다.", r.servers.length - bad.length, bad.length)),
    h("table", { class: "report" }, h("tbody", {}, ...rows)));
  const actions: { label: string; kind?: "primary" | "ghost"; run?: () => void }[] = [{ label: t("닫기"), kind: "primary" }];
  if (failed.length > 0 && r.new_key_id) {
    const newKey = r.new_key_id;
    actions.unshift({ label: t("실패한 {0}대 재시도", failed.length), kind: "ghost", run: () => { setTimeout(() => void retry(k, newKey), 0); } });
  }
  await modal(t("회전 결과"), body, actions, { wide: true });
}

async function retry(k: KeyInfo, newKeyId: string) {
  // Refresh counts, then resume with the same new key so no extra key is created.
  const fresh = ov.keys.find((x) => x.id === k.id) ?? k;
  await rotateDialog(fresh, newKeyId);
}
