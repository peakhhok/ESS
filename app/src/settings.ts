import { repaintAi, setAiEnabled } from "./aichat";
import { api, errText, type Overview } from "./api";
import { rememberCheckUpdates, showRecoveryKey } from "./lock";
import { helperEnabled, setHelperEnabled } from "./helper";
import { checkManually } from "./updates";
import { needsInternet } from "./airgap";
import { backupSection } from "./backup";
import { clear, field, h, modal, strengthHint, toast } from "./util";
import { CURSORS, FONT_CHOICES, fontInstalled, lookOf, THEMES, themeLabel } from "./termlook";

import { langPref, setLangPref, systemLang, t, type LangPref } from "./i18n";
import { openSessionCount } from "./workspace";
import { openSwitchCount } from "./switchpage";
import { sandboxMenuOn, setSandboxMenuOn } from "./sandboxpage";

const LOCK_CHOICES: [number, string][] = [[60, t("1분")], [300, t("5분")], [900, t("15분")], [1800, t("30분")], [3600, t("1시간")], [0, t("자동 잠금 안 함 (비권장)")]];

export function renderSettings(container: HTMLElement, ov: Overview, version: string, reload: () => Promise<void>) {
  clear(container);
  const s = ov.settings;
  const lock = h("select", {}, ...LOCK_CHOICES.map(([v, l]) => h("option", { value: String(v), selected: v === s.auto_lock_secs }, l)));
  if (!LOCK_CHOICES.some(([v]) => v === s.auto_lock_secs)) lock.append(h("option", { value: String(s.auto_lock_secs), selected: true }, t("{0}초", s.auto_lock_secs)));
  const days = h("input", { type: "number", min: "0", max: "3650", value: String(s.rotation_reminder_days) });
  const opts = h("input", { type: "text", spellcheck: false, placeholder: t('예: from="10.0.0.0/16"'), value: s.default_authorized_options ?? "" });
  const logDays = h("input", { type: "number", min: "0", max: "3650", value: String(s.session_log_days ?? 90) });
  // 터미널 모양: shown in a small sample so the choice can be judged before saving
  const fontSize = h("input", { type: "number", min: "8", max: "32", value: String(s.term_font_size ?? 14) });
  // the installed ones among a longer list; the font saved earlier stays selectable even when it is gone
  const savedFont = (s.term_font ?? "").trim();
  const fontFam = h("select", {}, ...FONT_CHOICES.filter((f) => f === "" || f === savedFont || fontInstalled(f)).map((f) => {
    const missing = f !== "" && !fontInstalled(f);
    return h("option", { value: f, selected: f === savedFont }, f === "" ? t("자동 (Consolas · Cascadia Mono)") : missing ? t("{0} (이 PC에 없음)", f) : f);
  })) as HTMLSelectElement;
  if (savedFont && !FONT_CHOICES.includes(savedFont)) fontFam.append(h("option", { value: savedFont, selected: true }, t("{0} (직접 입력했던 글꼴)", savedFont)));
  const themeSel = h("select", {}, ...Object.keys(THEMES).map((id) => h("option", { value: id, selected: id === (s.term_theme ?? "dark") }, themeLabel(id)))) as HTMLSelectElement;
  const cursorSel = h("select", {}, ...CURSORS.map(([id, label]) => h("option", { value: id, selected: id === (s.term_cursor ?? "block") }, label()))) as HTMLSelectElement;
  const scrollback = h("input", { type: "number", min: "1000", max: "200000", step: "1000", value: String(s.term_scrollback ?? 20000) });
  const cursorEl = h("span", { class: "term-cursor block" }, " ");
  const sample = h("pre", { class: "term-sample" }, "ops@web-01:~$ ls -la\ndrwxr-xr-x  5 ops ops 4096 Dec  6 14:02 .ssh\n-rw-r--r--  1 ops ops  220 Dec  1 09:12 .bash_logout\nops@web-01:~$ ", cursorEl);
  const paintSample = () => {
    const look = lookOf({ term_font_size: Number(fontSize.value) || 14, term_font: fontFam.value, term_theme: themeSel.value, term_cursor: cursorSel.value, term_scrollback: 0 });
    sample.style.background = look.theme.background ?? "";
    sample.style.color = look.theme.foreground ?? "";
    sample.style.fontFamily = look.fontFamily;
    sample.style.fontSize = `${Math.max(8, Math.min(32, look.fontSize))}px`;
    // the cursor blinks in the sample, in the chosen shape and the theme's cursor colour
    cursorEl.className = `term-cursor ${look.cursorStyle}`;
    cursorEl.style.setProperty("--cur", look.theme.cursor ?? "currentColor");
  };
  for (const el of [fontSize, fontFam, themeSel, cursorSel]) el.addEventListener("input", paintSample);
  paintSample();

  // Lives in its own section, so it saves immediately instead of waiting for the form's button.
  const autoCheck = h("input", { type: "checkbox", checked: s.check_updates, onchange: async () => {
    try {
      await api.updateSettings({ ...s, check_updates: autoCheck.checked });
      s.check_updates = autoCheck.checked;
      rememberCheckUpdates(autoCheck.checked);
      toast(t("저장했습니다"));
    } catch (e) {
      autoCheck.checked = !autoCheck.checked;
      toast(errText(e), "err");
    }
  } });
  // 🛡 취약점 조회: the only feature that sends anything out (package names + versions); off until confirmed once
  const vulnBox = h("input", { type: "checkbox", checked: s.vuln_check === true, disabled: s.airgap === true, onchange: async () => {
    const want = vulnBox.checked;
    if (want) {
      const i = await modal(t("취약점 조회를 켤까요?"), h("div", {},
        h("p", { style: "margin-top:0" }, t("서버에 설치된 패키지가 알려진 취약점(CVE)에 해당하는지, 공개 취약점 DB(api.osv.dev)에 물어 봅니다.")),
        h("ul", { style: "padding-left:18px;line-height:1.7" },
          h("li", {}, t("보내는 것: 패키지 이름 · 버전 · 배포판 이름 (예: openssl 3.0.2 · Ubuntu 22.04)")),
          h("li", {}, t("보내지 않는 것: 서버 이름 · 주소 · 계정 · 조직 정보 · 키 · 비밀번호")),
          h("li", {}, t("이 PC 에서 api.osv.dev 로만, HTTPS 로 나갑니다. 사용자 에이전트는 ‘EasySecureSSH’ 라는 일반 이름입니다.")),
          h("li", {}, t("폐쇄망 모드에서는 켤 수 없고, 켜 둔 상태에서 폐쇄망 모드를 켜면 즉시 막힙니다."))),
        h("p", { class: "muted", style: "margin-bottom:0" }, t("서버 자체는 인터넷에 나가지 않습니다. 패키지 목록은 서버에서 읽기만 합니다."))),
        [{ label: t("취소"), kind: "ghost" }, { label: t("켜기"), kind: "primary" }]);
      if (i !== 1) { vulnBox.checked = false; return; }
    }
    try {
      await api.updateSettings({ ...s, vuln_check: want });
      s.vuln_check = want;
      toast(t("저장했습니다"));
    } catch (e) {
      vulnBox.checked = !want;
      toast(errText(e), "err");
    }
  } }) as HTMLInputElement;
  const autoTrack = h("input", { type: "checkbox", checked: s.auto_cwd_tracking, onchange: async () => {
    try {
      await api.updateSettings({ ...s, auto_cwd_tracking: autoTrack.checked });
      s.auto_cwd_tracking = autoTrack.checked;
      toast(t("저장했습니다"));
    } catch (e) {
      autoTrack.checked = !autoTrack.checked;
      toast(errText(e), "err");
    }
  } });
  const autoVi = h("input", { type: "checkbox", checked: s.auto_fix_vi, onchange: async () => {
    try {
      await api.updateSettings({ ...s, auto_fix_vi: autoVi.checked });
      s.auto_fix_vi = autoVi.checked;
      toast(t("저장했습니다"));
    } catch (e) {
      autoVi.checked = !autoVi.checked;
      toast(errText(e), "err");
    }
  } });
  const aiBox = h("input", { type: "checkbox", checked: s.ai_enabled, onchange: async () => { aiBox.checked = await setAiEnabled(aiBox.checked); } }) as HTMLInputElement;
  const aiHist = h("input", { type: "checkbox", checked: s.ai_save_history, onchange: async () => {
    try {
      await api.updateSettings({ ...s, ai_save_history: aiHist.checked });
      s.ai_save_history = aiHist.checked;
      toast(t("저장했습니다"));
    } catch (e) {
      aiHist.checked = !aiHist.checked;
      toast(errText(e), "err");
    }
  } }) as HTMLInputElement;
  const aiModel = h("input", { type: "text", spellcheck: false, placeholder: t("비워 두면 Claude Code 기본값 (예: sonnet, opus)"), value: s.ai_model, style: "max-width:320px" }) as HTMLInputElement;
  aiModel.addEventListener("change", async () => {
    try {
      await api.updateSettings({ ...s, ai_model: aiModel.value.trim() });
      s.ai_model = aiModel.value.trim();
      repaintAi();
      toast(t("저장했습니다"));
    } catch (e) {
      aiModel.value = s.ai_model;
      toast(errText(e), "err");
    }
  });
  const aiWipe = h("button", { class: "btn small danger", type: "button", onclick: async () => {
    const ok = await modal(t("대화 기록 모두 삭제"), h("p", { style: "margin:0" }, t("저장된 Claude Code 대화를 모두 삭제합니다. 되돌릴 수 없습니다.")), [{ label: t("취소"), kind: "ghost" }, { label: t("모두 삭제"), kind: "danger" }]);
    if (ok !== 1) return;
    try { await api.chatDelete(null); repaintAi(); toast(t("삭제했습니다")); } catch (e) { toast(errText(e), "err"); }
  } }, t("대화 기록 모두 삭제"));
  const aiAgain = h("button", { class: "btn small", type: "button", onclick: async () => {
    try {
      await api.updateSettings({ ...s, ai_ack_enable: 0, ai_ack_exec: 0 });
      s.ai_ack_enable = 0;
      s.ai_ack_exec = 0;
      toast(t("다음에 켤 때 안내문이 다시 나옵니다"));
    } catch (e) { toast(errText(e), "err"); }
  } }, t("안내문 다시 보기"));
  const sandboxBox = h("input", { type: "checkbox", checked: sandboxMenuOn(), onchange: () => setSandboxMenuOn(sandboxBox.checked) });
  const helperBox = h("input", { type: "checkbox", checked: helperEnabled(), onchange: () => setHelperEnabled(helperBox.checked) });
  const save = h("button", { class: "btn primary", onclick: async () => {
    try {
      // Start from the current settings so options saved elsewhere on this page are never reset.
      await api.updateSettings({
        ...s,
        auto_lock_secs: Number(lock.value),
        rotation_reminder_days: Math.max(0, Math.floor(Number(days.value) || 0)),
        session_log_days: Math.max(0, Math.floor(Number(logDays.value) || 0)),
        term_font_size: Math.max(8, Math.min(32, Math.floor(Number(fontSize.value) || 14))),
        term_font: fontFam.value.trim(),
        term_theme: themeSel.value,
        term_cursor: cursorSel.value,
        term_scrollback: Math.max(1000, Math.min(200000, Math.floor(Number(scrollback.value) || 20000))),
        default_authorized_options: opts.value.trim() || null,
      });
      await reload();
      toast(t("저장했습니다"));
    } catch (e) { toast(errText(e), "err"); }
  } }, t("저장"));

  // The language is applied by reloading the window (see i18n.ts); open terminals would be lost, so ask first.
  const langSel = h("select", {}, 
    h("option", { value: "auto", selected: langPref() === "auto" }, t("시스템 언어에 맞춤 ({0})", systemLang() === "ko" ? t("한국어") : "English")),
    h("option", { value: "ko", selected: langPref() === "ko" }, t("한국어")),
    h("option", { value: "en", selected: langPref() === "en" }, "English")) as HTMLSelectElement;
  langSel.addEventListener("change", async () => {
    const next = langSel.value as LangPref;
    const open = openSessionCount() + openSwitchCount();
    if (open > 0) {
      const ok = await modal(t("언어 바꾸기"), h("p", { style: "margin:0" }, t("화면을 다시 불러오므로 열려 있는 서버 연결 {0}개가 끊깁니다. 계속할까요?", open)), [{ label: t("취소"), kind: "ghost" }, { label: t("바꾸기"), kind: "primary" }]);
      if (ok !== 1) { langSel.value = langPref(); return; }
    }
    setLangPref(next);
    window.location.reload();
  });
  if (ov.workspace) {
    // Organization-member mode: nothing personal is open, so what the vault would keep (terminal look, auto lock, backups,
    // the master password) has no place here. It is changed in the personal vault, which opens after logging out of the organization.
    container.append(h("div", { class: "page" },
      h("h1", {}, t("설정")),
      h("div", { class: "callout" }, t("조직 구성원으로 사용 중입니다. 터미널 모양·자동 잠금·백업·마스터 비밀번호 같은 개인 설정은 조직에서 로그아웃하면 열리는 개인 볼트에서 바꿉니다.")),
      h("div", { style: "max-width:520px;margin-top:14px" }, field(t("언어 / Language"), langSel, t("화면 글자를 한국어 또는 English 로 바꿉니다. 바꾸면 화면을 다시 불러옵니다. 기본은 시스템(윈도우) 언어를 따릅니다."))),
      h("h3", { style: "margin:28px 0 10px" }, t("업데이트")),
      h("div", { style: "max-width:520px" },
        h("p", { class: "muted", style: "margin-top:0" }, t("현재 버전 v{0}", version)),
        needsInternet(h("button", { class: "btn", onclick: () => void checkManually() }, t("지금 업데이트 확인"))), " ",
        h("button", { class: "btn ghost", onclick: () => void api.openProjectPage().catch((e) => toast(errText(e), "err")) }, t("프로젝트 페이지 열기"))),
      h("h3", { style: "margin:28px 0 10px" }, t("도움")),
      h("button", { class: "btn", onclick: () => void api.openIssuePage().catch((e) => toast(errText(e), "err")) }, t("문제 신고 (GitHub)"))));
    return;
  }
  container.append(h("div", { class: "page" },
    h("h1", {}, t("설정")),
    h("div", { class: "sub" }, t("보안 관련 기본값을 조정합니다.")),
    h("div", { style: "max-width:520px" },
      field(t("언어 / Language"), langSel, t("화면 글자를 한국어 또는 English 로 바꿉니다. 바꾸면 화면을 다시 불러옵니다. 기본은 시스템(윈도우) 언어를 따릅니다.")),
      field(t("자동 잠금"), lock, t("아무 입력이 없으면 볼트를 잠그고 열려 있는 터미널 연결을 모두 끊습니다.")),
      field(t("키 회전 권장 주기 (일)"), days, t("이 기간이 지난 키에 '회전 권장' 표시와 알림 배지가 뜹니다. 0 = 알리지 않음.")),
      field(t("세션 기록 보관 기간 (일)"), logDays, t("서버 편집에서 ‘세션 기록 저장’을 켠 서버의 기록을 이 기간이 지나면 지웁니다. 0 = 기간으로는 지우지 않음(전체 500MB 를 넘으면 오래된 것부터 지움).")),
      h("h3", { style: "margin:22px 0 8px" }, t("터미널 모양")),
      h("div", { class: "row" }, field(t("글자 크기"), fontSize, t("8~32. 터미널에서 Ctrl + 마우스 휠로도 바꿉니다.")), field(t("스크롤 보관 줄 수"), scrollback)),
      field(t("글꼴"), fontFam, t("자주 쓰는 고정폭 글꼴 몇 가지입니다. 이 PC에 설치되어 있어야 보이고, 없는 글꼴을 고르면 자동 글꼴로 보입니다.")),
      h("div", { class: "row" }, field(t("색 테마"), themeSel), field(t("커서 모양"), cursorSel)),
      sample,
      field(t("서버 측 제한 기본값 (authorized_keys 옵션)"), opts, t('서버별 설정이 없을 때 회전 시 심는 옵션입니다. 예: from="10.0.0.0/16",no-port-forwarding')),
      save),
    h("h3", { style: "margin:28px 0 10px" }, t("터미널 / 파일 업로드")),
    h("div", { style: "max-width:560px" },
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, autoTrack,
        h("span", {}, t("서버에 접속할 때 '폴더 추적'을 자동으로 설치"))),
      h("div", { class: "muted", style: "font-size:12px;margin-left:24px" },
        t("서버의 ~/.bashrc 에 표시된 블록을 한 번 추가해, 파일을 끌어다 놓으면 터미널의 현재 폴더로 올라가게 합니다. 이미 있으면 건드리지 않고, 서버 편집 → 자동 설정 관리에서 '제거'한 서버에는 다시 설치하지 않습니다."))),
    h("div", { style: "max-width:560px;margin-top:14px" },
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, autoVi,
        h("span", {}, t("서버의 vi가 Vi 호환 모드이면 접속할 때 자동으로 고침"))),
      h("div", { class: "muted", style: "font-size:12px;margin-left:24px" },
        t("Debian 계열 서버의 기본 vi는 ~/.vimrc 가 없으면 입력 중 Insert·방향키가 이상하게 동작합니다. 감지하면 셸이 시작되기 전에 ~/.vimrc (set nocompatible, set showmode)를 만듭니다. 설정 파일이 이미 있으면 건드리지 않고, 서버 편집 → 자동 설정 관리에서 되돌릴 수 있습니다. 끄면 안내만 표시합니다."))),
    h("div", { style: "max-width:560px;margin-top:14px" },
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, helperBox,
        h("span", {}, t("리눅스 도우미 (터미널 아래에 명령어·옵션 설명 보기)"))),
      h("div", { class: "muted", style: "font-size:12px;margin-left:24px" },
        t("명령어의 앞글자를 입력하면 후보와 설명이, 명령어를 다 입력하면 옵션 설명이 나옵니다. mysql·psql·sqlite3 안에서는 SQL 명령을 보여 줘요. 항목을 클릭하면 입력됩니다. 화면에 보이는 글자만 읽으며 어디에도 저장·전송하지 않습니다. 터미널 아래 ✕ 로도 끌 수 있어요."))),
    h("div", { style: "max-width:560px;margin-top:14px" },
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, sandboxBox,
        h("span", {}, t("🧪 샌드박스 메뉴 표시 (연습용 리눅스·스위치)"))),
      h("div", { class: "muted", style: "font-size:12px;margin-left:24px" },
        t("이 PC 의 WSL 안에 연습용 리눅스를 만들어, 설정을 바꿔 보거나 보안 리포트를 연습합니다. 실제 서버에는 영향이 없습니다. 필요 없으면 꺼 두세요 (기본은 켜져 있어요)."))),
    h("h3", { style: "margin:28px 0 10px" }, "Claude Code"),
    h("div", { style: "max-width:560px" },
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, aiBox,
        h("span", {}, t("Claude Code 사용 (내 PC의 Claude Code 로 질문)"))),
      h("div", { class: "muted", style: "font-size:12px;margin-left:24px;margin-bottom:12px" },
        t("왼쪽 메뉴 아래 ‘Claude Code’ 버튼(버전 표시 위)으로 어느 화면에서든 엽니다. 내 PC 의 Claude Code 를 그대로 실행하며 ESS 는 로그인 정보를 다루지 않습니다. 기본은 조언만 하고, 서버 명령 실행은 Claude Code 창에서 서버별로 따로 켜야 합니다. 비밀번호·개인키는 보내기 전에 가립니다.")),
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, aiHist,
        h("span", {}, t("대화 기록을 볼트에 저장"))),
      h("div", { style: "margin:10px 0 4px" }, field(t("모델"), aiModel, t("Claude Code 의 --model 값입니다. 모르면 비워 두세요."))),
      h("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-top:8px" }, aiWipe, aiAgain),
      h("div", { class: "muted", style: "font-size:12px;margin-top:6px" }, t("켜기 안내문은 한 번 승인하면 다시 나오지 않습니다(안내문이 바뀌면 다시 나옵니다). 명령 실행은 승인해도 서버별 체크박스가 매번 꺼진 채로 시작합니다."))),
    h("h3", { style: "margin:28px 0 10px" }, t("🛡 취약점 조회")),
    h("div", { style: "max-width:560px" },
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;margin-bottom:6px" }, vulnBox,
        h("span", {}, t("취약점 조회 사용 (보안 리포트 → 🛡 취약점)"))),
      h("div", { class: "muted", style: "font-size:12px;margin-left:24px" },
        s.airgap ? t("폐쇄망 모드가 켜져 있어 사용할 수 없습니다. 인터넷으로 나가는 경로를 아예 막아 둔 상태입니다.") : t("기본은 꺼져 있습니다. 켜면 패키지 이름·버전·배포판만 공개 취약점 DB(api.osv.dev)로 보내 확인합니다."))),
    h("h3", { style: "margin:28px 0 10px" }, t("업데이트")),
    h("div", { style: "max-width:520px" },
      h("p", { class: "muted", style: "margin-top:0" }, t("현재 버전 v{0}", version)),
      h("label", { style: "display:flex;gap:8px;align-items:center;margin-bottom:10px" }, needsInternet(autoCheck), t("새 버전을 자동으로 확인 (로그인 화면에서도)")),
      needsInternet(h("button", { class: "btn", onclick: () => void checkManually() }, t("지금 업데이트 확인"))), " ",
      h("button", { class: "btn ghost", onclick: () => void api.openProjectPage().catch((e) => toast(errText(e), "err")) }, t("프로젝트 페이지 열기"))),
    h("h3", { style: "margin:28px 0 10px" }, t("백업")),
    backupSection(reload),
    h("h3", { style: "margin:28px 0 10px" }, t("도움")),
    h("div", { style: "max-width:620px" },
      h("p", { class: "muted", style: "margin-top:0" }, t("다른 PC로 옮길 때: 위 ‘백업 파일 만들기’에서 ‘키와 비밀번호 포함’을 켜서 암호화된 파일을 만들고, 새 PC의 ESS에서 불러옵니다. 키는 평문 파일로 나가지 않습니다.")),
      h("button", { class: "btn", onclick: () => void api.openIssuePage().catch((e) => toast(errText(e), "err")) }, t("문제 신고 (GitHub)"))),
    h("h3", { style: "margin:28px 0 10px" }, t("마스터 비밀번호 / 복구 키")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn", onclick: () => void changePasswordDialog() }, t("마스터 비밀번호 변경")),
      h("button", { class: "btn", onclick: () => void newRecoveryDialog() }, t("복구 키 다시 발급"))),
    h("h3", { style: "margin:28px 0 10px" }, t("보안 정보")),
    h("div", { class: "muted", style: "max-width:620px" },
      t("볼트는 Argon2id(64 MiB)로 강화한 마스터 비밀번호에서 만든 키로 XChaCha20-Poly1305 암호화됩니다. 키는 이 앱의 프로세스 밖으로 나가지 않으며(ssh-agent·임시 파일 없음), 서버의 호스트 키는 처음 확인한 지문에 고정됩니다.")),
  ));
}

async function changePasswordDialog() {
  const cur = h("input", { type: "password", autocomplete: "current-password" });
  const n1 = h("input", { type: "password", autocomplete: "new-password" });
  const n2 = h("input", { type: "password", autocomplete: "new-password" });
  const hint = h("div", { class: "pw-hint" });
  n1.addEventListener("input", () => (hint.textContent = strengthHint(n1.value)));
  await modal(t("마스터 비밀번호 변경"), h("div", {}, field(t("현재 비밀번호"), cur), field(t("새 비밀번호"), n1), hint, field(t("새 비밀번호 확인"), n2)), [
    { label: t("취소"), kind: "ghost" },
    { label: t("변경"), kind: "primary", run: async () => {
      if (n1.value !== n2.value) { toast(t("새 비밀번호가 일치하지 않습니다"), "err"); return false; }
      try { await api.changePassword(cur.value, n1.value); toast(t("변경했습니다")); } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
}

async function newRecoveryDialog() {
  const cur = h("input", { type: "password", autocomplete: "current-password" });
  let key: string | null = null;
  await modal(t("복구 키 다시 발급"), h("div", {}, h("div", { class: "callout warn" }, t("새 복구 키를 발급하면 이전 복구 키는 즉시 무효가 됩니다.")), field(t("현재 마스터 비밀번호"), cur)), [
    { label: t("취소"), kind: "ghost" },
    { label: t("발급"), kind: "primary", run: async () => {
      try { key = await api.newRecoveryKey(cur.value); } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
  if (key) await showRecoveryKey(key, t("새 복구 키"));
}
