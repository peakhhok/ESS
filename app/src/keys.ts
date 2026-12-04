import { api, errText, events, type KeyInfo, type Outcome, type Overview, type RotationReport } from "./api";
import { ageDays, clear, copyText, field, fmtDate, h, modal, toast } from "./util";

let ov: Overview;
let reload: () => Promise<void>;

export function renderKeys(container: HTMLElement, overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  clear(container);
  const active = ov.keys.filter((k) => k.retired_at === null);
  const retired = ov.keys.filter((k) => k.retired_at !== null);
  const page = h("div", { class: "page" },
    h("h1", {}, "키 · 비밀번호"),
    h("div", { class: "sub" }, "키는 마스터 비밀번호로 암호화되어 이 PC에만 저장됩니다. 회전하면 새 키를 모든 서버에 배포·검증한 뒤에야 옛 키를 지웁니다."),
    h("div", { class: "toolbar" },
      h("button", { class: "btn primary", onclick: () => void generateDialog() }, "＋ 새 키 생성"),
      h("button", { class: "btn", onclick: () => void importDialog() }, "기존 키 가져오기"),
      h("button", { class: "btn", onclick: () => void passwordDialog() }, "＋ 비밀번호 저장"),
      h("button", { class: "btn", title: "회전하고 남은 옛 키를 며칠 보관한 뒤 지울지", onclick: () => void retiredDialog() }, "🗄 퇴역 키 보관 설정"),
    ),
    active.length === 0 ? h("div", { class: "callout" }, "아직 키가 없습니다. 새로 만들거나, 서버에서 이미 쓰고 있는 키를 가져오세요 (현재 Ed25519 키만 지원).") : null,
    ...active.map(card),
    retired.length ? h("h3", { style: "margin:22px 0 10px" }, "퇴역한 키") : null,
    retired.length ? h("div", { class: "sub" }, retentionText()) : null,
    ...retired.map(card),
  );
  container.append(page);
}

const DAY = 86_400;

function retentionText(): string {
  const d = ov.settings.retired_key_days ?? 0;
  return d > 0
    ? `회전 직후 문제가 생겼을 때를 대비한 보관본입니다. 퇴역 ${d}일 뒤 자동으로 삭제됩니다(서버가 아직 쓰는 키는 제외). 위의 '퇴역 키 보관 설정'에서 바꿀 수 있어요.`
    : "회전 직후 문제가 생겼을 때를 대비한 보관본입니다. 필요 없어지면 삭제하세요. 위의 '퇴역 키 보관 설정'에서 자동 삭제일을 정할 수 있어요.";
}

/** "3일 뒤 자동 삭제 (2026-01-02)" for a retired key, or "" when auto-delete is off or a server still needs it. */
function expiryLabel(k: KeyInfo): string {
  const d = ov.settings.retired_key_days ?? 0;
  if (d <= 0 || k.retired_at === null || k.servers_using > 0 || k.stale_on > 0) return "";
  const at = k.retired_at + d * DAY;
  const left = Math.ceil((at - Date.now() / 1000) / DAY);
  return left > 0 ? `${left}일 뒤 자동 삭제 (${fmtDate(at)})` : "곧 자동 삭제";
}

async function retiredDialog() {
  const cur = ov.settings.retired_key_days ?? 0;
  const days = h("input", { type: "number", min: "0", max: "3650", value: String(cur), style: "width:110px" });
  const preset = (d: number, label: string) => h("button", { class: "btn small ghost", type: "button", onclick: () => { days.value = String(d); } }, label);
  const body = h("div", {},
    field("퇴역한 지 며칠 뒤에 자동 삭제할까요?", days, "0 = 자동 삭제 안 함 (직접 삭제할 때까지 보관). 삭제는 되돌릴 수 없으니, 회전한 뒤 문제가 없는지 확인할 기간을 넉넉히 잡으세요."),
    h("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin:-4px 0 12px" }, preset(0, "자동 삭제 안 함"), preset(7, "7일"), preset(30, "30일"), preset(90, "90일")),
    h("div", { class: "callout" }, "자동 삭제 대상은 '퇴역'한 키뿐이며, 서버가 아직 쓰고 있거나 서버에 옛 키가 남아 있는 키는 기간이 지나도 지우지 않습니다. 지우는 시점은 앱을 쓰는 중에 확인됩니다."));
  await modal("퇴역 키 보관 설정", body, [{ label: "취소", kind: "ghost" }, { label: "저장", kind: "primary", run: async () => {
    const n = Math.max(0, Math.min(3650, Math.floor(Number(days.value) || 0)));
    try {
      await api.updateSettings({ ...ov.settings, retired_key_days: n });
      await reload();
      toast(n > 0 ? `퇴역 ${n}일 뒤 자동 삭제합니다` : "자동 삭제를 껐습니다");
    } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

function card(k: KeyInfo): HTMLElement {
  const days = ageDays(k.created_at);
  const pw = k.kind === "password";
  const btns = h("div", { class: "btns" },
    pw ? h("button", { class: "btn small", onclick: () => void changePasswordDialog(k) }, "저장된 비밀번호 바꾸기")
       : h("button", { class: "btn small", onclick: () => void copyText(k.public_openssh, "공개키를 복사했습니다") }, "공개키 복사"),
    h("button", { class: "btn small", onclick: () => void renameDialog(k) }, "이름 변경"),
    pw ? null : h("button", { class: "btn small", onclick: () => void exportDialog(k) }, "개인키 내보내기"),
  );
  if (!pw && k.retired_at === null && k.servers_using > 0) {
    btns.append(h("button", { class: `btn small ${k.due_for_rotation ? "primary" : ""}`, onclick: () => void rotateDialog(k) }, `🔄 회전 (${k.servers_using}대)`));
  }
  if (k.servers_using === 0 && k.stale_on === 0) {
    btns.append(h("button", { class: "btn small danger", onclick: () => void deleteDialog(k) }, "삭제"));
  }
  return h("div", { class: `keycard ${k.retired_at !== null ? "retired" : ""}` },
    h("div", { class: "top" },
      h("h3", {}, k.label),
      pw ? h("span", { class: "pill warn" }, "비밀번호") : null,
      k.retired_at !== null ? h("span", { class: "pill" }, `퇴역 ${fmtDate(k.retired_at)}`) : null,
      k.retired_at !== null && expiryLabel(k) ? h("span", { class: "pill warn" }, expiryLabel(k)) : null,
      k.due_for_rotation ? h("span", { class: "pill warn" }, `${days}일 경과 · 회전 권장`) : null,
      k.stale_on > 0 ? h("span", { class: "pill bad" }, `서버 ${k.stale_on}대에 옛 키 잔존`) : null),
    pw ? h("div", { class: "fp" }, "계정 비밀번호 · 암호화된 볼트에만 저장됩니다. 키보다 약하므로 가능하면 키로 바꾸세요.")
       : h("div", { class: "fp mono" }, `${k.algorithm} · ${k.fingerprint}`),
    h("div", { class: "stats" },
      h("span", {}, `생성 ${fmtDate(k.created_at)} (${days}일 전)`),
      h("span", {}, `사용 중인 서버 ${k.servers_using}대`)),
    btns);
}

async function generateDialog() {
  const label = h("input", { type: "text", placeholder: "예: prod-fleet", value: "" });
  const choice = await modal("새 Ed25519 키 생성", h("div", {}, field("이름", label, "서버를 추가할 때 이 이름으로 고릅니다. 공개키를 서버의 authorized_keys 에 직접 넣어야 접속할 수 있습니다.")),
    [{ label: "취소", kind: "ghost" }, { label: "생성", kind: "primary", run: async () => {
      try { await api.generateKey(label.value); await reload(); toast("키를 만들었습니다"); } catch (e) { toast(errText(e), "err"); return false; }
    } }]);
  void choice;
}

async function importDialog() {
  const label = h("input", { type: "text", placeholder: "예: legacy-deploy" });
  const text = h("textarea", { placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----\n…", spellcheck: false, class: "mono", rows: 6 });
  const pass = h("input", { type: "password", placeholder: "키에 암호가 걸려 있다면 입력", autocomplete: "off" });
  const file = h("input", { type: "file", onchange: async () => { const f = file.files?.[0]; if (f && f.size < 100_000) { text.value = await f.text(); if (!label.value) label.value = f.name.replace(/\.(pem|key)$/i, ""); } } });
  const body = h("div", {},
    field("이름", label),
    field("개인키 파일 선택", file),
    field("또는 붙여넣기", text, "가져온 키는 암호화된 볼트 안에만 저장됩니다. 가져온 뒤 원본 파일은 직접 안전하게 삭제하세요."),
    field("키 암호 (선택)", pass));
  await modal("기존 키 가져오기", body, [{ label: "취소", kind: "ghost" }, { label: "가져오기", kind: "primary", run: async () => {
    try {
      await api.importKey(label.value, text.value, pass.value || null);
      text.value = ""; pass.value = "";
      await reload(); toast("키를 가져왔습니다");
    } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

async function passwordDialog() {
  const label = h("input", { type: "text", placeholder: "예: 사무실 NAS 비밀번호" });
  const pass = h("input", { type: "password", autocomplete: "off" });
  await modal("비밀번호 저장", h("div", {},
    field("이름", label, "서버를 추가할 때 이 이름으로 고릅니다."),
    field("계정 비밀번호", pass, "서버 계정의 로그인 비밀번호입니다. 마스터 비밀번호로 암호화된 볼트 안에만 저장되고, 화면에는 다시 표시되지 않습니다. 서버 설정에 따라 일반 비밀번호 방식 또는 키보드 입력(PAM) 방식으로 로그인합니다.")),
    [{ label: "취소", kind: "ghost" }, { label: "저장", kind: "primary", run: async () => {
      try { await api.addPassword(label.value, pass.value); pass.value = ""; await reload(); toast("비밀번호를 저장했습니다"); } catch (e) { toast(errText(e), "err"); return false; }
    } }]);
}

async function changePasswordDialog(k: KeyInfo) {
  const pass = h("input", { type: "password", autocomplete: "off" });
  await modal(`'${k.label}' 비밀번호 바꾸기`, field("새 비밀번호", pass, "서버에서 비밀번호를 바꾼 뒤 여기 저장된 값도 맞춰 주세요. (서버의 비밀번호를 대신 바꿔 주지는 않습니다.)"),
    [{ label: "취소", kind: "ghost" }, { label: "저장", kind: "primary", run: async () => {
      try { await api.setPassword(k.id, pass.value); pass.value = ""; await reload(); toast("저장했습니다"); } catch (e) { toast(errText(e), "err"); return false; }
    } }]);
}

async function renameDialog(k: KeyInfo) {
  const label = h("input", { type: "text", value: k.label });
  await modal("키 이름 변경", field("이름", label), [{ label: "취소", kind: "ghost" }, { label: "저장", kind: "primary", run: async () => {
    try { await api.renameKey(k.id, label.value); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

async function exportDialog(k: KeyInfo) {
  const pass = h("input", { type: "password", placeholder: "마스터 비밀번호", autocomplete: "off" });
  const body = h("div", {},
    h("p", {}, `'${k.label}' 키의 개인키를 이 PC의 파일로 저장합니다. ESS 없이 ssh -i 등으로 로그인할 때 쓸 수 있습니다.`),
    h("div", { class: "callout warn" }, "내보낸 파일은 암호화되지 않은 평문입니다. 가진 사람은 누구나 이 키로 로그인할 수 있으니, 보관과 삭제는 직접 책임져야 합니다. 이 키를 회전해도 이미 내보낸 파일은 따라 바뀌지 않습니다."),
    field("마스터 비밀번호", pass, "저장 위치: 내 사용자 폴더의 .ssh 폴더 (같은 이름의 파일이 있으면 덮어쓰지 않습니다)"));
  await modal("개인키 내보내기", body, [{ label: "취소", kind: "ghost" }, { label: "내보내기", kind: "primary", run: async () => {
    try {
      const path = await api.exportKey(k.id, pass.value);
      pass.value = "";
      toast(`저장했습니다: ${path}`);
    } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

async function deleteDialog(k: KeyInfo) {
  const body = h("div", {}, h("p", {}, `'${k.label}' 키를 영구 삭제합니다.`), h("div", { class: "callout warn" }, "삭제하면 되돌릴 수 없습니다. 이 키로만 접속되는 서버가 있다면 접속할 수 없게 됩니다."));
  await modal("키 삭제", body, [{ label: "취소", kind: "ghost" }, { label: "영구 삭제", kind: "danger", run: async () => {
    try { await api.deleteKey(k.id); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

// ---- rotation -------------------------------------------------------------------------

function describe(o: Outcome): { text: string; kind: "ok" | "warn" | "bad" } {
  if (o === "Rotated") return { text: "완료", kind: "ok" };
  if (o === "Skipped") return { text: "건너뜀", kind: "warn" };
  if ("RotatedOldKeyStillAuthorized" in o) return { text: `새 키 적용됨, 옛 키 제거 실패: ${o.RotatedOldKeyStillAuthorized.error}`, kind: "warn" };
  const f = o.Failed;
  return { text: `${f.stage === "Authorize" ? "새 키 등록" : "새 키 검증"} 실패 (옛 키는 그대로): ${f.error}${f.cleaned_up ? "" : " — 서버에 새 키가 남았을 수 있음"}`, kind: "bad" };
}

async function rotateDialog(k: KeyInfo, resumeKeyId: string | null = null) {
  const bar = h("progress", { max: "1", value: "0" });
  const status = h("div", { class: "muted", style: "margin-top:6px" }, "대기 중");
  const body = h("div", {},
    h("p", {}, `'${k.label}' 키를 쓰는 서버 ${k.servers_using}대에서 새 키로 교체합니다.`),
    h("ol", { class: "muted" },
      h("li", {}, "새 키를 만들어 볼트에 먼저 저장"),
      h("li", {}, "각 서버에 새 공개키 등록 (설정한 서버 측 제한 포함)"),
      h("li", {}, "새 키로 실제 로그인되는지 검증"),
      h("li", {}, "검증된 서버에서만 옛 키 제거")),
    h("div", { class: "callout" }, "중간에 실패해도 해당 서버의 옛 키는 그대로 남아 접속이 끊기지 않습니다."),
    bar, status);
  const unlistenP = events.onRotateProgress((p) => { bar.max = p.total || 1; bar.value = p.done; status.textContent = `${p.done} / ${p.total} 서버 처리`; });
  let report: RotationReport | null = null;
  const choice = await modal(resumeKeyId ? "실패한 서버 재시도" : "키 회전", body, [
    { label: "취소", kind: "ghost" },
    { label: resumeKeyId ? "재시도" : "회전 시작", kind: "primary", run: async () => {
      try {
        status.textContent = "진행 중… (창을 닫지 마세요)";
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
      ? `서버 ${r.servers.length}대 모두 새 키로 교체했습니다. ${r.old_key_retired ? "옛 키는 '퇴역'으로 보관됩니다." : ""}`
      : `${r.servers.length - bad.length}대 완료, ${bad.length}대는 확인이 필요합니다. 옛 키는 아직 필요하므로 퇴역하지 않았습니다.`),
    h("table", { class: "report" }, h("tbody", {}, ...rows)));
  const actions: { label: string; kind?: "primary" | "ghost"; run?: () => void }[] = [{ label: "닫기", kind: "primary" }];
  if (failed.length > 0 && r.new_key_id) {
    const newKey = r.new_key_id;
    actions.unshift({ label: `실패한 ${failed.length}대 재시도`, kind: "ghost", run: () => { setTimeout(() => void retry(k, newKey), 0); } });
  }
  await modal("회전 결과", body, actions, { wide: true });
}

async function retry(k: KeyInfo, newKeyId: string) {
  // Refresh counts, then resume with the same new key so no extra key is created.
  const fresh = ov.keys.find((x) => x.id === k.id) ?? k;
  await rotateDialog(fresh, newKeyId);
}
