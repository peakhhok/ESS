import { api, errText, events, type KeyInfo, type Outcome, type PasswordPolicy, type PasswordRotationReport, type Overview, type RotationReport, type Server } from "./api";
import { ageDays, clear, copyText, field, fmtDate, h, modal, toast } from "./util";

import { t } from "./i18n";
let ov: Overview;
let reload: () => Promise<void>;

export function renderKeys(container: HTMLElement, overview: Overview, onReload: () => Promise<void>, back?: () => void) {
  ov = overview;
  reload = onReload;
  clear(container);
  const active = ov.keys.filter((k) => k.retired_at === null);
  const retired = ov.keys.filter((k) => k.retired_at !== null);
  const page = h("div", { class: "page" },
    h("h1", {}, t("🗝 키 보관함")),
    h("div", { class: "sub" }, t("키는 마스터 비밀번호로 암호화되어 이 PC에만 저장됩니다. 회전하면 새 키를 고른 서버에 배포·검증한 뒤에야 옛 키를 지웁니다.")),
    h("div", { class: "toolbar" },
      back ? h("button", { class: "btn", onclick: back }, t("← 계정 관리")) : null,
      h("button", { class: "btn primary", onclick: () => void generateDialog() }, t("＋ 새 키 생성")),
      h("button", { class: "btn", onclick: () => void importDialog() }, t("기존 키 가져오기")),
      h("button", { class: "btn", onclick: () => void passwordDialog() }, t("＋ 비밀번호 등록")),
      h("button", { class: "btn", title: t("서버를 골라 새 키로 교체합니다"), onclick: () => void rotateDialog() }, t("🔄 키 회전…")),
      h("button", { class: "btn", title: t("회전하고 남은 옛 키를 며칠 보관한 뒤 지울지"), onclick: () => void retiredDialog() }, t("🗄 퇴역 키 보관 설정")),
    ),
    active.length === 0 ? h("div", { class: "callout" }, t("아직 키가 없습니다. 새로 만들거나, 서버에서 이미 쓰고 있는 키를 가져오세요 (현재 Ed25519 키만 지원).")) : null,
    keySearch(),
    ...active.map(card),
    retired.length ? h("h3", { style: "margin:22px 0 10px" }, t("퇴역한 키")) : null,
    retired.length ? h("div", { class: "sub" }, retentionText()) : null,
    ...retired.map(card),
  );
  container.append(page);
}

/** The reveal / rotate dialogs of a password entry, for the screens that show it next to a server (계정 목록). */
export function passwordEntryActions(k: KeyInfo, overview: Overview, onReload: () => Promise<void>) {
  return { reveal: () => { ov = overview; reload = onReload; return revealDialog(k); }, rotate: () => { ov = overview; reload = onReload; return rotatePasswordDialog(k); } };
}

/** A filter box, shown once the list is long enough to need one (per-server keys add up). */
function keySearch(): HTMLElement | null {
  if (ov.keys.length < 8) return null;
  const q = h("input", { type: "search", placeholder: t("키 이름·지문으로 찾기"), class: "keysearch", oninput: () => {
    const v = q.value.trim().toLowerCase();
    document.querySelectorAll<HTMLElement>(".keycard").forEach((el) => { el.style.display = !v || (el.dataset.q ?? "").includes(v) ? "" : "none"; });
  } }) as HTMLInputElement;
  return h("div", { class: "keysearch-row" }, q, h("span", { class: "hint" }, t("키 {0}개", ov.keys.length)));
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

/** 설정 › 키: what the removed 키 보관함 page still offered besides the per-account key buttons. */
export async function importKeyDialog(overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  await importDialog();
}

/** The retired keys (kept after a replacement) and how long they are kept. */
export async function retiredKeysDialog(overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  const retired = ov.keys.filter((k) => k.retired_at !== null);
  const body = h("div", {},
    h("div", { class: "sub" }, retentionText()),
    h("div", { style: "margin:8px 0" }, h("button", { class: "btn small", type: "button", onclick: () => void retiredDialog() }, t("🗄 퇴역 키 보관 설정"))),
    retired.length ? h("div", {}, ...retired.map(card)) : h("div", { class: "muted" }, t("퇴역한 키가 없습니다.")));
  await modal(t("퇴역한 키"), body, [{ label: t("닫기"), kind: "ghost" }], { wide: true });
}

function card(k: KeyInfo): HTMLElement {
  const days = ageDays(k.created_at);
  const pw = k.kind === "password";
  const icon = (glyph: string, title: string, cls: string, run: () => void) => h("button", { class: `kicon ${cls}`, title, "aria-label": title, onclick: run }, glyph);
  const short = k.fingerprint.length > 24 ? `${k.fingerprint.slice(0, 22)}…` : k.fingerprint;
  const canDelete = k.servers_using === 0 && k.stale_on === 0;
  return h("div", { class: `keycard ${k.retired_at !== null ? "retired" : ""}`, "data-q": `${k.label} ${k.fingerprint}`.toLowerCase() },
    h("h3", { class: "kname", title: k.label }, k.label),
    icon("✎", t("이름 변경"), "", () => void renameDialog(k)),
    pw ? h("span", { class: "pill warn", title: t("계정 비밀번호 · 암호화된 볼트에만 저장됩니다. 키보다 약하므로 가능하면 키로 바꾸세요.") }, t("비밀번호 방식")) : h("span", { class: "pill ok" }, t("키 방식")),
    k.retired_at !== null ? h("span", { class: "pill" }, t("퇴역 {0}", fmtDate(k.retired_at))) : null,
    k.retired_at !== null && expiryLabel(k) ? h("span", { class: "pill warn" }, expiryLabel(k)) : null,
    k.due_for_rotation ? h("span", { class: "pill warn" }, t("{0}일 경과 · 회전 권장", pw && k.changed_at ? ageDays(k.changed_at) : days)) : null,
    k.rotation_pending ? h("span", { class: "pill bad", title: t("회전하다가 멈췄습니다. 다시 회전하면 이어서 진행합니다.") }, t("중단된 회전 있음")) : null,
    k.stale_on > 0 ? h("span", { class: "pill bad" }, t("서버 {0}대에 옛 키 잔존", k.stale_on)) : null,
    h("span", { class: "kinfo mono", title: pw ? "" : `${k.algorithm} · ${k.fingerprint}` }, pw ? "" : `${k.algorithm.replace("ssh-", "")} · ${short}`),
    pw && k.retired_at === null ? icon("👁", t("비밀번호 보기 (마스터 비밀번호 필요)"), "", () => void revealDialog(k)) : null,
    pw && k.retired_at === null ? icon("🔄", t("비밀번호 회전 (서버의 비밀번호도 바꿉니다)"), "", () => void rotatePasswordDialog(k)) : null,
    pw ? icon("🔑", t("저장된 비밀번호 바꾸기"), "", () => void changePasswordDialog(k)) : icon("⧉", t("공개키 복사"), "", () => void copyText(k.public_openssh, t("공개키를 복사했습니다"))),
    h("span", { class: "kinfo", title: t("생성 {0} ({1}일 전)", fmtDate(k.created_at), days) }, `${fmtDate(k.created_at)} · ${t("서버 {0}대", k.servers_using)}`),
    canDelete ? icon("🗑", t("삭제"), "danger", () => void deleteDialog(k)) : null);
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

const DEFAULT_POLICY: PasswordPolicy = { min_len: 16, upper: true, lower: true, digit: true, symbol: true, no_ambiguous: true, max_age_days: 90 };

/** Show a stored password after the master password is typed again; it hides itself again after a while. */
async function revealDialog(k: KeyInfo) {
  const master = h("input", { type: "password", autocomplete: "off", placeholder: t("마스터 비밀번호") }) as HTMLInputElement;
  const shown = h("div", { style: "display:none" });
  let timer: number | undefined;
  const hide = () => { shown.style.display = "none"; clear(shown); };
  const show = (label: string, value: string) => h("div", { style: "display:flex;gap:8px;align-items:center;margin:6px 0" },
    h("span", { class: "hint", style: "min-width:90px" }, label),
    h("code", { class: "mono", style: "user-select:all;word-break:break-all;flex:1" }, value),
    h("button", { class: "btn small", type: "button", onclick: () => void copyText(value, t("복사했습니다 (클립보드는 잠시 뒤 비워 주세요)")) }, t("복사")));
  await modal(t("'{0}' 비밀번호 보기", k.label), h("div", {},
    field(t("마스터 비밀번호"), master, t("볼트를 연 비밀번호를 한 번 더 입력해야 보여 줍니다. 값은 30초 뒤에 다시 가려집니다.")),
    shown),
    [{ label: t("닫기"), kind: "ghost" }, { label: t("보기"), kind: "primary", run: async () => {
      try {
        const r = await api.passwordReveal(k.id, master.value);
        master.value = "";
        clear(shown);
        shown.append(show(t("현재 비밀번호"), r.current));
        if (r.pending) shown.append(show(t("회전 중인 새 비밀번호"), r.pending), h("div", { class: "hint" }, t("중단된 회전이 남아 있습니다. 어떤 서버에는 이 새 비밀번호가 이미 적용되어 있을 수 있습니다.")));
        shown.style.display = "";
        window.clearTimeout(timer);
        timer = window.setTimeout(hide, 30_000);
      } catch (e) { toast(errText(e), "err"); }
      return false;
    } }]);
  window.clearTimeout(timer);
  hide();
}

/** Pick the rules, then change the password on every server that uses this entry (each is checked with a new login). */
async function rotatePasswordDialog(k: KeyInfo) {
  const p0 = k.policy ?? DEFAULT_POLICY;
  const servers = ov.servers.filter((s) => s.key_id === k.id);
  if (!servers.length) return void toast(t("이 비밀번호를 쓰는 서버가 없습니다"), "err");
  const len = h("input", { type: "number", min: "8", max: "64", value: String(p0.min_len), style: "width:80px" }) as HTMLInputElement;
  const box = (label: string, on: boolean) => { const c = h("input", { type: "checkbox", checked: on }) as HTMLInputElement; return { c, el: h("label", { class: "rotrow", style: "display:inline-flex;gap:6px;margin-right:14px" }, c, label) }; };
  const up = box(t("대문자"), p0.upper), lo = box(t("소문자"), p0.lower), di = box(t("숫자"), p0.digit), sy = box(t("기호"), p0.symbol), am = box(t("헷갈리는 글자(0 O 1 l I |) 빼기"), p0.no_ambiguous);
  const age = h("input", { type: "number", min: "0", max: "3650", value: String(p0.max_age_days), style: "width:80px" }) as HTMLInputElement;
  const sudo = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 서버에 저장해 둔 것 → 로그인 비밀번호 순서로 씁니다") }) as HTMLInputElement;
  const result = h("div", { style: "margin-top:10px" });
  const policy = (): PasswordPolicy => ({ min_len: Math.floor(Number(len.value) || 16), upper: up.c.checked, lower: lo.c.checked, digit: di.c.checked, symbol: sy.c.checked, no_ambiguous: am.c.checked, max_age_days: Math.max(0, Math.floor(Number(age.value) || 0)) });
  const names = servers.map((s) => `${s.name} (${s.user}@${s.host})`).join(", ");
  const body = h("div", {},
    k.rotation_pending ? h("div", { class: "callout warn" }, t("이전 회전이 중간에 멈춰 있습니다. 같은 새 비밀번호로 이어서 진행하며, 아래 규칙은 이번에는 쓰이지 않습니다.")) : null,
    h("div", { class: "callout" }, t("새 비밀번호를 만들어 아래 서버의 계정 비밀번호를 실제로 바꿉니다. 서버마다 새 비밀번호로 다시 로그인되는지 확인하고, 한 곳이라도 실패하면 이미 바꾼 서버도 원래대로 되돌립니다. 모두 성공했을 때만 볼트의 비밀번호를 바꿉니다.")),
    field(t("대상 서버 {0}대", servers.length), h("div", { class: "hint" }, names)),
    field(t("길이"), len),
    field(t("들어갈 글자"), h("div", {}, up.el, lo.el, di.el, sy.el, am.el)),
    field(t("회전 권장 주기(일)"), age, t("0 = 알리지 않음. 이 기간이 지나면 이 항목에 '회전 권장'이 표시됩니다.")),
    field(t("sudo 비밀번호 (선택)"), sudo, t("로그인 계정이 root 가 아니면 sudo 로 비밀번호를 바꿉니다. 이 서버들의 sudo 비밀번호가 로그인 비밀번호와 같다면 비워 두세요.")),
    result);
  const render = (r: PasswordRotationReport) => {
    clear(result);
    const label = (o: string) => ({ applied: t("바뀜"), not_applied: t("바꾸지 않음"), rolled_back: t("원래대로 되돌림"), error: t("오류"), revert_failed: t("되돌리지 못함"), skipped: t("건드리지 않음"), auto_restore_pending: t("확인 필요") } as Record<string, string>)[o] ?? o;
    result.append(h("div", { class: `callout ${r.ok ? "" : "warn"}` }, r.ok
      ? t("모든 서버의 비밀번호를 바꾸고 새 비밀번호로 로그인되는 것을 확인했습니다. 볼트에도 저장했습니다.")
      : r.pending ? t("회전을 끝내지 못했고, 일부 서버를 원래대로 되돌리지 못했습니다. 아래를 확인하고, 다시 회전하면 이어서 진행합니다.") : t("회전하지 못했습니다. 서버와 볼트의 비밀번호는 원래대로입니다.")),
      ...r.servers.map((s) => h("div", { class: "hint", style: "margin:4px 0" }, `${s.outcome === "applied" ? "✔" : s.outcome === "skipped" ? "–" : "✕"} ${s.name} — ${label(s.outcome)}: ${s.detail}`)));
  };
  await modal(t("'{0}' 비밀번호 회전", k.label), body, [{ label: t("닫기"), kind: "ghost" }, { label: t("회전 실행"), kind: "primary", run: async () => {
    clear(result);
    result.append(h("div", { class: "muted" }, t("서버마다 바꾸고 새 비밀번호로 로그인해 확인하는 중입니다…")));
    try {
      const r = await api.passwordRotate(k.id, policy(), sudo.value || null);
      sudo.value = "";
      render(r);
      await reload();
    } catch (e) { clear(result); toast(errText(e), "err"); }
    return false;
  } }], { wide: true });
}

async function renameDialog(k: KeyInfo) {
  const label = h("input", { type: "text", value: k.label });
  await modal(t("키 이름 변경"), field(t("이름"), label), [{ label: t("취소"), kind: "ghost" }, { label: t("저장"), kind: "primary", run: async () => {
    try { await api.renameKey(k.id, label.value); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

async function deleteDialog(k: KeyInfo) {
  const body = h("div", {}, h("p", {}, t("'{0}' 키를 영구 삭제합니다.", k.label)), h("div", { class: "callout warn" }, t("삭제하면 되돌릴 수 없습니다. 이 키로만 접속되는 서버가 있다면 접속할 수 없게 됩니다.")));
  await modal(t("키 삭제"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("영구 삭제"), kind: "danger", run: async () => {
    try { await api.deleteKey(k.id); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
  } }]);
}

// ---- rotation -------------------------------------------------------------------------

export function describe(o: Outcome): { text: string; kind: "ok" | "warn" | "bad" } {
  if (o === "Rotated") return { text: t("완료"), kind: "ok" };
  if (o === "Skipped") return { text: t("건너뜀"), kind: "warn" };
  if ("RotatedOldKeyStillAuthorized" in o) return { text: t("새 키 적용됨, 옛 키 제거 실패: {0}", o.RotatedOldKeyStillAuthorized.error), kind: "warn" };
  const f = o.Failed;
  return { text: t("{0} 실패 (옛 키는 그대로): {1}{2}", f.stage === "Authorize" ? t("새 키 등록") : t("새 키 검증"), f.error, f.cleaned_up ? "" : t(" — 서버에 새 키가 남았을 수 있음")), kind: "bad" };
}

type Merged = { servers: RotationReport["servers"]; retired: number; newKeys: Record<string, string>; skipped?: { names: string[]; why: string } };

/** Pick servers (any number, across keys) and move them onto new keys. `only` limits the list (a retry of the failures);
 * `resume` names, per old key, the new key an earlier run already made, so a retry does not make another. */
async function rotateDialog(only: string[] | null = null, resume: Record<string, string> = {}) {
  const keyOf = (s: Server) => ov.keys.find((k) => k.id === s.key_id);
  const rows = ov.servers
    .map((s) => ({ s, k: keyOf(s) }))
    .filter((r): r is { s: Server; k: KeyInfo } => !!r.k && r.k.kind === "key" && r.k.retired_at === null && (!only || only.includes(r.s.id)))
    .sort((a, b) => Number(b.k.due_for_rotation) - Number(a.k.due_for_rotation) || a.s.name.localeCompare(b.s.name));
  if (!rows.length) return void toast(t("회전할 수 있는 키 방식 서버가 없습니다"), "err");
  const bar = h("progress", { max: "1", value: "0" });
  const status = h("div", { class: "muted", style: "margin-top:6px" }, t("대기 중"));
  const picks = new Map<string, HTMLInputElement>();
  const count = h("span", { class: "hint" }, "");
  const note = h("div", { class: "callout", style: "display:none" }, "");
  const refresh = () => {
    const chosen = rows.filter((r) => picks.get(r.s.id)?.checked);
    count.textContent = t("선택 {0}대", chosen.length);
    const partial = [...new Set(chosen.map((r) => r.k.id))].map((id) => ov.keys.find((k) => k.id === id)!).filter((k) => chosen.filter((r) => r.k.id === k.id).length < k.servers_using);
    // another entry for the same account on the same machine (e.g. also reached through a bastion) shares the
    // account's authorized_keys: rotating one entry takes the old key away from the other one
    const pickedIds = new Set(chosen.map((r) => r.s.id));
    const twins = new Set<string>();
    for (const r of chosen) {
      for (const o of ov.servers) {
        if (!pickedIds.has(o.id) && o.id !== r.s.id && o.key_id === r.k.id && o.host.toLowerCase() === r.s.host.toLowerCase() && o.port === r.s.port && o.user === r.s.user) twins.add(o.name);
      }
    }
    const msgs: string[] = [];
    const same = chosen.filter((r) => r.k.id === target.value);
    if (same.length) msgs.push(t("{0}대는 이미 고른 키를 쓰고 있어 옮길 수 없습니다. 선택에서 빼 주세요: {1}", same.length, same.map((r) => r.s.name).join(", ")));
    if (partial.length) msgs.push(t("여러 서버가 함께 쓰는 키({0})는 고른 서버만 새 키로 바뀌고, 나머지 서버는 옛 키를 그대로 씁니다.", partial.map((k) => k.label).join(", ")));
    if (twins.size) msgs.push(t("같은 주소·계정의 다른 항목({0})도 함께 고르세요. 서버의 같은 계정에서 옛 키가 지워지면 그 항목은 접속하지 못합니다.", [...twins].join(", ")));
    note.style.display = msgs.length ? "" : "none";
    note.textContent = msgs.join(" ");
  };
  const list = h("div", { class: "rotlist" }, ...rows.map((r) => {
    const cb = h("input", { type: "checkbox", checked: !!only || r.k.due_for_rotation, onchange: refresh }) as HTMLInputElement;
    picks.set(r.s.id, cb);
    return h("label", { class: "rotrow", "data-q": `${r.s.name} ${r.k.label}`.toLowerCase() }, cb,
      h("span", { class: "rname" }, r.s.name),
      h("span", { class: "hint" }, t("키 {0}", r.k.label)),
      h("span", { class: "hint" }, t("{0}일 전", ageDays(r.k.created_at))),
      r.k.due_for_rotation ? h("span", { class: "pill warn" }, t("회전 권장")) : null);
  }));
  const setAll = (f: (r: { s: Server; k: KeyInfo }) => boolean) => { rows.forEach((r) => { picks.get(r.s.id)!.checked = f(r); }); refresh(); };
  const q = h("input", { type: "search", class: "keysearch", placeholder: t("서버·키 이름으로 찾기"), oninput: () => {
    const v = q.value.trim().toLowerCase();
    list.querySelectorAll<HTMLElement>(".rotrow").forEach((el) => { el.style.display = !v || (el.dataset.q ?? "").includes(v) ? "" : "none"; });
  } }) as HTMLInputElement;
  // where the servers go: a key made now (the default), or a key that already exists in the vault
  const targets = ov.keys.filter((k) => k.kind === "key" && k.retired_at === null);
  const target = h("select", { onchange: () => refresh() }, h("option", { value: "" }, t("새 키를 만들어서 바꾸기")),
    ...targets.map((k) => h("option", { value: k.id }, t("기존 키로 바꾸기: {0} ({1} · {2})", k.label, fmtDate(k.created_at), k.fingerprint.slice(0, 16))))) as HTMLSelectElement;
  const body = h("div", {},
    h("p", {}, t("새 키로 바꿀 서버를 고르세요. 서버마다 새 키를 만들어 등록하고, 새 키로 로그인되는지 확인한 서버에서만 옛 키를 지웁니다.")),
    only ? null : field(t("바꿀 키"), target, t("이미 있는 키를 고르면 새 키를 만들지 않고 고른 서버를 그 키로 옮깁니다. 그 키를 서버에 등록하고, 로그인되는지 확인한 서버에서만 옛 키를 지웁니다.")),
    h("div", { class: "rotbar" }, rows.length > 8 ? q : null,
      h("button", { class: "btn small", onclick: () => setAll(() => true) }, t("전체 선택")),
      h("button", { class: "btn small", onclick: () => setAll((r) => r.k.due_for_rotation) }, t("회전 권장만")),
      h("button", { class: "btn small", onclick: () => setAll(() => false) }, t("모두 해제")),
      count),
    list, note,
    h("div", { class: "callout" }, t("중간에 실패해도 해당 서버의 옛 키는 그대로 남아 접속이 끊기지 않습니다.")),
    bar, status);
  refresh();
  let base = 0;
  let totalAll = 1;
  const unlistenP = events.onRotateProgress((p) => { bar.max = totalAll; bar.value = base + p.done; status.textContent = t("{0} / {1} 서버 처리", base + p.done, totalAll); });
  const merged: Merged = { servers: [], retired: 0, newKeys: { ...resume } };
  let ran = false;
  const choice = await modal(only ? t("실패한 서버 재시도") : t("키 회전"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: only ? t("재시도") : t("회전 시작"), kind: "primary", run: async () => {
      const chosen = rows.filter((r) => picks.get(r.s.id)?.checked);
      if (!chosen.length) { toast(t("회전할 서버를 고르세요"), "err"); return false; }
      if (chosen.some((r) => r.k.id === target.value)) { toast(t("이미 고른 키를 쓰는 서버는 선택에서 빼 주세요"), "err"); return false; }
      const byKey = new Map<string, string[]>();
      chosen.forEach((r) => byKey.set(r.k.id, [...(byKey.get(r.k.id) ?? []), r.s.id]));
      totalAll = chosen.length;
      base = 0;
      const doneKeys = new Set<string>();
      try {
        status.textContent = t("진행 중… (창을 닫지 마세요)");
        for (const [keyId, ids] of byKey) {
          const rep = await api.rotate(keyId, (only ? null : target.value) || (merged.newKeys[keyId] ?? null), ids);
          ran = true;
          doneKeys.add(keyId);
          merged.servers.push(...rep.servers);
          if (rep.new_key_id) merged.newKeys[keyId] = rep.new_key_id;
          if (rep.old_key_retired) merged.retired++;
          base += ids.length;
        }
      } catch (e) {
        status.textContent = errText(e);
        toast(errText(e), "err");
        if (!ran) return false;
        // some keys were done and a later one was not: the report must not read as "all done"
        merged.skipped = { names: chosen.filter((r) => !doneKeys.has(r.k.id)).map((r) => r.s.name), why: errText(e) };
      }
    } },
  ]);
  (await unlistenP)();
  if (choice !== 1 || !ran) return;
  await reload();
  await showReport(merged);
}

async function showReport(r: Merged) {
  r.servers.sort((a, b) => a.server_name.localeCompare(b.server_name));
  const bad = r.servers.filter((s) => describe(s.outcome).kind !== "ok");
  const skipped = r.skipped?.names ?? [];
  const failed = r.servers.filter((s) => typeof s.outcome === "object" && "Failed" in s.outcome);
  const rows = r.servers.map((s) => { const d = describe(s.outcome); return h("tr", {}, h("td", {}, s.server_name), h("td", {}, h("span", { class: `pill ${d.kind}` }, d.text))); });
  const body = h("div", {},
    ...(skipped.length ? [h("div", { class: "callout warn" }, t("서버 {0}대는 처리하지 못했습니다(일부는 서버에 이미 반영됐을 수 있습니다): {1}. 이유: {2}. 키 목록에서 상태를 확인한 뒤 다시 회전하세요.", skipped.length, skipped.join(", "), r.skipped!.why))] : []),
    h("div", { class: `callout ${bad.length || skipped.length ? "warn" : ""}` }, bad.length === 0
      ? (skipped.length ? t("처리한 서버 {0}대는 새 키로 교체했습니다.", r.servers.length) : t("서버 {0}대 모두 새 키로 교체했습니다. {1}", r.servers.length, r.retired ? t("옛 키는 '퇴역'으로 보관됩니다.") : ""))
      : t("{0}대 완료, {1}대는 확인이 필요합니다. 옛 키는 아직 필요하므로 퇴역하지 않았습니다.", r.servers.length - bad.length, bad.length)),
    h("table", { class: "report" }, h("tbody", {}, ...rows)));
  const actions: { label: string; kind?: "primary" | "ghost"; run?: () => void }[] = [{ label: t("닫기"), kind: "primary" }];
  if (failed.length > 0) {
    const ids = failed.map((f) => f.server_id);
    actions.unshift({ label: t("실패한 {0}대 재시도", failed.length), kind: "ghost", run: () => { setTimeout(() => void rotateDialog(ids, r.newKeys), 0); } });
  }
  await modal(t("회전 결과"), body, actions, { wide: true });
}
