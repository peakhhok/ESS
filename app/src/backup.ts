import { api, errText, type BackupOptions, type BackupSummary } from "./api";
import { ageDays, copyText, field, fmtDate, h, modal, toast } from "./util";
import { t } from "./i18n";

/** Settings section: make a backup file / load one. `reload` refreshes the lists after loading. */
export function backupSection(reload: () => Promise<void>): HTMLElement {
  return h("div", { style: "max-width:620px" },
    statusBox(),
    h("p", { class: "muted", style: "margin-top:0" }, t("서버 목록과 설정을 암호화된 파일 하나로 내보내고, 다른 PC 나 다시 설치한 ESS 에서 불러올 수 있습니다. 불러올 때는 없는 것만 더하고, 있는 것은 바꾸지 않습니다.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn", onclick: () => void exportDialog() }, t("백업 파일 만들기…")),
      h("button", { class: "btn", onclick: () => void importFlow(reload) }, t("백업 파일 불러오기…"))));
}

/** Where the vault is and how fresh the last backup that included the keys is. Read-only. */
function statusBox(): HTMLElement {
  const box = h("div", { class: "callout", style: "margin-bottom:12px" }, t("금고 상태를 불러오는 중…"));
  void api.vaultInfo().then((i) => {
    const days = i.last_backup_at ? ageDays(i.last_backup_at) : null;
    const old = days === null || days > 30;
    box.className = `callout${old ? " warn" : ""}`;
    box.replaceChildren(
      h("div", {}, h("b", {}, t("볼트 파일")), " ", h("span", { class: "mono", style: "word-break:break-all" }, i.path), " ",
        h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText(i.path, t("경로를 복사했습니다")) }, t("경로 복사"))),
      h("div", { style: "margin-top:6px" }, h("b", {}, t("마지막 백업")), " ",
        days === null ? t("키를 포함한 백업을 아직 만든 적이 없습니다. 아래에서 ‘키와 비밀번호 포함’으로 한 번 만들어 두세요.")
          : t("{0} ({1}일 전)", fmtDate(i.last_backup_at), days) + (old ? " — " + t("오래됐습니다. 키를 추가하거나 회전했다면 새로 만들어 두세요.") : "")),
      h("div", { class: "muted", style: "margin-top:6px;font-size:12px" }, t("볼트 파일 또는 키를 포함한 백업 파일과, 마스터 비밀번호·복구 키를 따로 보관하세요. 키는 평문 파일로 꺼낼 수 없어서, 이 둘을 모두 잃으면 서버에 들어갈 방법이 없습니다.")));
  }).catch(() => box.remove());
  return box;
}

function checkbox(label: string, hint: string, checked = false): { box: HTMLInputElement; row: HTMLElement } {
  const box = h("input", { type: "checkbox", checked }) as HTMLInputElement;
  const row = h("div", { style: "margin-bottom:8px" },
    h("label", { style: "display:flex;gap:8px;align-items:flex-start" }, box, h("span", {}, label)),
    h("div", { class: "muted", style: "font-size:12px;margin-left:24px" }, hint));
  return { box, row };
}

async function exportDialog() {
  // the organization (beta build): the box is only there on a PC that has one
  let orgOn = false;
  try { orgOn = (await api.org<{ exists: boolean }>("status")).exists; } catch { orgOn = false; }
  const keys = checkbox(t("키와 비밀번호 포함"), t("개인키와 저장해 둔 비밀번호가 파일에 들어갑니다. 켜면 새 PC 에서 바로 접속할 수 있지만, 이 파일과 백업 비밀번호가 새면 서버에 들어올 수 있습니다. 끄면 서버 목록만 옮기고 키는 새 PC 에서 다시 등록합니다."));
  const sudo = checkbox(t("sudo 비밀번호 포함"), t("서버마다 보관해 둔 sudo 비밀번호와, 계정 목록에 등록해 둔 계정의 비밀번호입니다."));
  const hist = checkbox(t("변경 기록과 보안 리포트 메모 포함"), t("이 앱에서 바꾼 방화벽·SSH 설정 기록과 조치 완료·오탐 표시입니다."), true);
  const chats = checkbox(t("Claude Code 대화 기록 포함"), t("저장해 둔 대화입니다."));
  const org = checkbox(t("조직 포함"), t("이 PC 의 조직(CA 키·구성원·서버·접속 권한)입니다. 조직을 쓰는 PC 에서는 켜 두세요. CA 키를 잃으면 모든 서버를 다시 설정해야 합니다. 새 PC 에 조직이 아직 없을 때만 복원됩니다."), orgOn);
  const master = h("input", { type: "password", autocomplete: "current-password" });
  const p1 = h("input", { type: "password", autocomplete: "new-password" });
  const p2 = h("input", { type: "password", autocomplete: "new-password" });
  const body = h("div", {},
    h("div", { class: "callout" }, t("서버 목록과 설정은 항상 들어갑니다. 파일은 아래에 정하는 백업 비밀번호로 암호화되며, 마스터 비밀번호와는 별개입니다. 백업 비밀번호를 잊으면 파일을 열 수 없습니다.")),
    keys.row, sudo.row, hist.row, chats.row, ...(orgOn ? [org.row] : []),
    field(t("마스터 비밀번호 (확인용)"), master),
    field(t("백업 비밀번호"), p1),
    field(t("백업 비밀번호 확인"), p2));
  let saved: string | null = null;
  await modal(t("백업 파일 만들기"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("만들기"), kind: "primary", run: async () => {
      if (p1.value !== p2.value) { toast(t("백업 비밀번호가 일치하지 않습니다"), "err"); return false; }
      const opts: BackupOptions = { keys: keys.box.checked, sudo: sudo.box.checked, history: hist.box.checked, chats: chats.box.checked, org: orgOn && org.box.checked };
      try {
        saved = await api.backupExport(master.value, p1.value, opts);
        if (saved === null) return false; // the save dialog was closed: stay here
      } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
  if (saved) toast(t("백업 파일을 만들었습니다: {0}", saved));
}

async function importFlow(reload: () => Promise<void>) {
  let name: string | null;
  try { name = await api.backupPick(); } catch (e) { toast(errText(e), "err"); return; }
  if (!name) return;
  const pw = h("input", { type: "password", autocomplete: "off" });
  let summary: BackupSummary | null = null;
  await modal(t("백업 파일 열기"), h("div", {}, h("div", { class: "muted", style: "margin-bottom:8px" }, name), field(t("백업 비밀번호"), pw)), [
    { label: t("취소"), kind: "ghost" },
    { label: t("열기"), kind: "primary", run: async () => {
      try { summary = await api.backupOpen(pw.value); } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
  if (!summary) { void api.backupCancel(); return; }
  const sum: BackupSummary = summary;
  const inc = sum.includes;
  const line = (label: string, n: number, included: boolean) => h("li", {}, included ? t("{0}: {1}개", label, n) : t("{0}: 파일에 없음", label));
  const settings = checkbox(t("설정도 가져오기"), t("자동 잠금 시간 같은 설정입니다. 지금 설정을 덮어씁니다. Claude Code 켜기와 안내 승인은 가져오지 않습니다."), true);
  const body = h("div", {},
    h("div", { class: "muted", style: "margin-bottom:8px" }, t("{0} 에 만든 백업", new Date(sum.created_at * 1000).toLocaleString())),
    h("ul", { style: "margin:0 0 12px 18px" },
      line(t("서버"), sum.servers, true),
      line(t("커스텀 명령어"), sum.commands, true),
      line(t("스위치"), sum.consoles ?? 0, true),
      line(t("원격 데스크톱"), sum.rdp ?? 0, true),
      line(t("개인키"), sum.keys, inc.keys),
      line(t("저장된 비밀번호"), sum.passwords, inc.keys),
      line(t("sudo 비밀번호"), sum.sudo, inc.sudo),
      line(t("등록한 계정 비밀번호"), sum.accounts ?? 0, inc.sudo),
      line(t("변경 기록"), sum.history, inc.history),
      line(t("대화 기록"), sum.chats, inc.chats),
      ...(sum.org ? [h("li", {}, t("조직: 들어 있음 (이 PC 에 조직이 없을 때만 복원)"))] : [])),
    h("div", { class: "muted", style: "font-size:12px;margin-bottom:10px" }, t("이미 있는 서버·키는 그대로 두고, 없는 것만 더합니다.")),
    settings.row);
  let done = false;
  await modal(t("백업 불러오기"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("불러오기"), kind: "primary", run: async () => {
      try {
        const r = await api.backupLoad({ settings: settings.box.checked });
        done = true;
        await reload();
        const parts = [t("서버 {0}개 추가", r.servers_added)];
        if (r.commands_added) parts.push(t("커스텀 명령어 {0}개 추가", r.commands_added));
        if (r.consoles_added) parts.push(t("스위치 {0}개 추가", r.consoles_added));
        if (r.rdp_added) parts.push(t("원격 데스크톱 {0}개 추가", r.rdp_added));
        if (r.keys_added) parts.push(t("키 {0}개 추가", r.keys_added));
        if (r.org_restored) parts.push(t("조직 복원"));
        if (r.org_skipped) parts.push(t("이 PC 에 이미 조직이 있어 백업의 조직은 가져오지 않음"));
        if (r.servers_skipped) parts.push(t("이미 있는 서버 {0}개는 그대로", r.servers_skipped));
        if (r.servers_invalid) parts.push(t("잘못된 서버 {0}개는 건너뜀", r.servers_invalid));
        toast(parts.join(" · "));
        if (r.servers_without_key) toast(t("키가 없는 서버가 {0}개 있습니다. 서버를 편집해 접속할 키를 고르세요.", r.servers_without_key));
      } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
  if (!done) void api.backupCancel();
}
