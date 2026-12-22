// "sudo 권한" page: pick a server, see who may use sudo for what, and add / change / remove rules with a form.
// The app only writes its own files (/etc/sudoers.d/essrule-*); everything else is shown read-only. Every change is
// checked with visudo before and after, and is undone by the server side script if it would break sudo.

import { api, errText, type Overview, type SudoEntry, type SudoFile, type SudoReport, type SudoRule, type SudoStatus } from "./api";
import { adminProblem } from "./sshd";
import { clear, field, foldedPre, h, modal, toast } from "./util";
import { paintServerList } from "./serverlist";

import { t } from "./i18n";

const SAFE = t("바꾸기 전에 서버의 sudo 설정 전체가 올바른지 검사하고, 새 규칙도 문법을 검사(visudo)한 뒤에만 넣습니다. 넣은 뒤 다시 검사해서 실패하거나, 지금 접속에 쓰는 계정이 sudo 를 쓸 수 없게 되면 자동으로 원래대로 되돌립니다. 이전 파일은 서버의 /var/backups/ess-sudoers 에 보관합니다.");

let chosen: string | null = null;

/** Open the page on this server. */
export function chooseSudoServer(id: string) { chosen = id; }
export const chosenSudoServer = () => chosen;

const EXAMPLES: [string, string][] = [
  [t("서비스 재시작"), "/usr/bin/systemctl restart nginx"],
  [t("로그 보기"), "/usr/bin/journalctl -u nginx --no-pager"],
  [t("패키지 목록 갱신"), "/usr/bin/apt update"],
  [t("재부팅"), "/usr/sbin/reboot \"\""],
  [t("백업 스크립트"), "/usr/local/bin/backup.sh"],
];

const whoText = (who: string) => (who.startsWith("%") ? t("그룹 {0}", who.slice(1)) : who);
const passText = (e: { nopasswd: boolean | null }) => (e.nopasswd === true ? t("비밀번호 없이") : t("비밀번호 필요"));

function cmdChips(cmds: string[]): HTMLElement {
  return h("span", { class: "sd-cmds" }, ...cmds.map((c) => h("code", { class: c === "ALL" ? "sd-cmd all" : "sd-cmd" }, c === "ALL" ? t("모든 명령 (ALL)") : c)));
}

const OUTCOME: Record<SudoReport["outcome"], [string, string]> = {
  applied: ["ok", t("✓ 적용했습니다")], not_applied: ["warn", t("바꾸지 않았습니다")], rolled_back: ["bad", t("원래대로 되돌렸습니다")], auto_restore_pending: ["bad", t("확정하지 못했습니다")],
};

function reportBox(r: SudoReport): HTMLElement {
  const [kind, head] = OUTCOME[r.outcome];
  const box = h("div", { class: `callout ${kind === "ok" ? "" : kind}` }, h("div", {}, `${head} — ${r.detail}`));
  for (const w of r.warnings) box.append(h("div", { class: "sd-warn" }, `⚠ ${w}`));
  if (r.effective) box.append(h("div", { class: "muted", style: "margin-top:6px;font-size:12px" }, t("이 계정에 지금 적용되는 sudo 권한 (서버가 알려 준 내용):")), foldedPre(r.effective, "sd-pre"));
  return box;
}

export function renderSudo(container: HTMLElement, ov: Overview) {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("🔑 sudo 권한")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요. 서버를 고르면 그 서버의 sudo 규칙을 보고 바꿀 수 있습니다."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const statusEl = h("div", { class: "fw-status" });
  const mainEl = h("div", { class: "lg-main fw-main" }, statusEl);
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("🔑 sudo 권한")), listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    paintServerList(listEl, servers, chosen, (s) => { chosen = s.id; paintList(); void openServer(s.id); }, paintList);
  };
  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void openServer(chosen);
  else statusEl.append(h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르세요.")));

  async function openServer(id: string, typedSudo = "", message: HTMLElement | null = null) {
    const server = servers.find((s) => s.id === id)!;
    clear(statusEl);
    statusEl.append(h("div", { class: "muted lg-pad" }, t("서버에 연결해 sudo 설정을 읽는 중…")));
    let st: SudoStatus;
    try {
      st = await api.sudoStatus(id, typedSudo || null, false);
    } catch (e) {
      if (chosen !== id) return;
      statusEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))));
      return;
    }
    if (chosen !== id) return;
    clear(statusEl);

    const problem = adminProblem(st.admin);
    if (problem) {
      const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이번 조회·변경에만 사용)") }) as HTMLInputElement;
      const go = () => { if (pw.value) void openServer(id, pw.value); };
      pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      statusEl.append(
        h("div", { class: "fw-title" }, t("{0} 의 sudo 권한", server.name)),
        h("div", { class: "callout warn" }, t("sudo 규칙은 관리자 권한이 있어야 읽고 바꿀 수 있습니다. {0}", problem)),
        h("div", { class: "callout lg-sudo" }, pw, h("button", { class: "btn small primary", type: "button", onclick: go }, t("조회")),
          h("span", { class: "muted" }, t(" 계정 관리에서 접속 계정의 비밀번호를 등록해 두면 다음부터 묻지 않습니다."))));
      return;
    }

    const canChange = st.visudo && st.include_ok && st.valid;
    const result = h("div", {});
    if (message) result.append(message);
    const reload = (msg: HTMLElement) => void openServer(id, typedSudo, msg);

    statusEl.append(h("div", { class: "fw-head" },
      h("div", { class: "fw-title" }, t("{0} 의 sudo 권한", server.name)),
      h("span", { class: `pill ${st.valid ? "ok" : "bad"}` }, st.valid ? t("설정 정상") : t("설정 오류")),
      h("span", { class: "spacer" }),
      h("button", { class: "btn small primary", type: "button", disabled: !canChange, onclick: () => void editRule(null) }, t("＋ 규칙 추가"))));
    statusEl.append(h("div", { class: "muted", style: "font-size:12px" }, t("이 앱이 서버에 접속할 때 쓰는 계정은 {0} 입니다. 이 계정이 sudo 를 쓸 수 없게 되는 변경은 자동으로 되돌립니다.", st.login_user)));
    if (!st.visudo) statusEl.append(h("div", { class: "callout warn" }, t("이 서버에는 visudo 가 없어 문법 검사를 할 수 없으므로, 규칙을 바꾸는 기능을 쓸 수 없습니다. (sudo 패키지를 설치하면 됩니다.)")));
    else if (!st.include_ok) statusEl.append(h("div", { class: "callout warn" }, t("/etc/sudoers 가 /etc/sudoers.d 폴더를 읽도록 되어 있지 않아, 여기서 만든 규칙이 적용되지 않습니다. 그래서 바꾸는 기능을 막았습니다. 읽기만 할 수 있습니다.")));
    else if (!st.valid) statusEl.append(h("div", { class: "callout bad" }, t("이 서버의 sudo 설정에 이미 오류가 있습니다. 더 나빠지지 않도록 바꾸는 기능을 막았습니다. 먼저 서버에서 직접 고치세요(visudo -c 로 확인)."), st.problem ? foldedPre(st.problem, "sd-pre") : null));
    if (st.valid && st.notes.length) statusEl.append(h("div", { class: "callout warn" }, t("서버의 sudo 설정에 경고가 있지만 바꾸는 기능은 그대로 쓸 수 있습니다. 보통 /etc/sudoers.d 안 파일의 권한이 0440 이 아니라는 안내이며 서버에서 chmod 440 으로 고칠 수 있습니다. 0644 처럼 root 만 고칠 수 있는 파일은 sudo 가 그대로 읽지만, 소유자가 root 가 아니거나 다른 사람이 고칠 수 있는 파일은 sudo 가 무시합니다(그런 파일은 아래 목록에 따로 표시됩니다)."), foldedPre(st.notes.join("\n"), "sd-pre")));
    statusEl.append(result);

    // ---- the rules this app wrote ----
    const mine = st.files.filter((f) => f.kind === "rule");
    statusEl.append(h("div", { class: "fw-sec" }, t("이 앱으로 만든 규칙 {0}", mine.length ? `(${mine.length})` : "")));
    if (!mine.length) statusEl.append(h("div", { class: "muted fw-empty" }, t("아직 없습니다. '＋ 규칙 추가'로 특정 계정이나 그룹에 필요한 명령만 열어 줄 수 있습니다.")));
    else {
      const tbl = h("div", { class: "fw-rules sd-rules" });
      tbl.append(h("div", { class: "sd-row fw-th" }, h("span", {}, t("이름")), h("span", {}, t("대상")), h("span", {}, t("비밀번호")), h("span", {}, t("허용 명령")), h("span", {})));
      for (const f of mine) {
        const id = f.name.replace(/^essrule-/, "");
        const r = f.rule;
        const del = h("button", { class: "btn small ghost danger", type: "button", disabled: !canChange, title: t("이 규칙 지우기"), onclick: () => void removeRule(id) }, "🗑");
        if (r) {
          tbl.append(h("div", { class: "sd-row", "data-rule": id },
            h("span", { class: "mono" }, id, id.startsWith("acct-") ? h("span", { class: "pill", style: "margin-left:6px", title: t("계정 관리에서 계정의 sudo 설정을 바꾸면 만들어지는 규칙입니다") }, t("계정 관리")) : null, r.note ? h("div", { class: "muted sd-note" }, r.note) : null),
            h("span", {}, whoText(r.who), r.run_as !== "ALL" ? h("div", { class: "muted sd-note" }, t("{0} 권한으로", r.run_as)) : null),
            h("span", {}, h("span", { class: `pill ${r.nopasswd ? "warn" : ""}` }, passText(r)), r.noexec ? h("span", { class: "pill", style: "margin-left:4px", title: t("이 명령이 다른 프로그램을 실행하지 못하게 합니다") }, "NOEXEC") : null),
            cmdChips(r.commands),
            h("span", { class: "fw-btns" }, h("button", { class: "btn small ghost", type: "button", disabled: !canChange, title: t("고치기"), onclick: () => void editRule(r) }, "✎"), del)));
        } else {
          tbl.append(h("div", { class: "sd-row", "data-rule": id },
            h("span", { class: "mono" }, id),
            h("span", { class: "muted", style: "grid-column: 2 / 5" }, t("서버에서 직접 고친 파일이라 여기서 편집할 수 없습니다. 원문은 아래 '서버의 모든 sudo 파일'에서 볼 수 있고, 지우는 것은 가능합니다.")),
            h("span", { class: "fw-btns" }, del)));
        }
      }
      statusEl.append(tbl);
    }

    // ---- everything else, read-only ----
    statusEl.append(h("div", { class: "fw-sec", style: "margin-top:10px" }, t("서버의 모든 sudo 파일 (읽기 전용)")));
    statusEl.append(h("div", { class: "muted", style: "font-size:12px" }, t("여기에 나오는 파일은 이 앱이 바꾸지 않습니다. sudo 는 /etc/sudoers 를 먼저 읽고, 이어서 /etc/sudoers.d 안의 파일을 이름 순서(숫자·영문 순)로 읽습니다. 같은 계정에 규칙이 여러 개면 나중에 읽은 규칙이 이깁니다. 그래서 파일 이름 앞에 90- 같은 숫자를 붙여 순서를 정하기도 합니다. 규칙 줄마다 무슨 뜻인지 풀어 적었습니다. Defaults 같은 설정 줄은 규칙이 아니라서 '규칙 n줄'에 세지 않고, '원문 보기'에서 볼 수 있습니다.")));
    for (const f of st.files) statusEl.append(fileBox(f));
    statusEl.append(h("div", { class: "muted", style: "font-size:12px;margin-top:6px" }, t("안전 장치: {0}", SAFE)));

    async function removeRule(ruleId: string) {
      if (!confirm(t("규칙 '{0}' 을(를) 지웁니다.\n\n{1}\n\n계속할까요?", ruleId, SAFE))) return;
      result.replaceChildren(h("div", { class: "muted" }, t("검사하고 적용하는 중…")));
      try {
        const r = await api.sudoRuleDelete(id, ruleId, typedSudo || null, false);
        reload(reportBox(r));
      } catch (e) { reload(h("div", { class: "callout bad" }, errText(e))); }
    }

    /** The form for one rule (new, or the one being changed). */
    async function editRule(existing: SudoRule | null) {
      const name = h("input", { type: "text", spellcheck: false, maxlength: "32", value: existing?.id ?? "", disabled: !!existing, placeholder: t("예: web-restart") }) as HTMLInputElement;
      const who = h("input", { type: "text", spellcheck: false, list: "sd-who", value: existing?.who ?? "", placeholder: t("계정 이름, 또는 %그룹이름") }) as HTMLInputElement;
      const dl = h("datalist", { id: "sd-who" }, ...st.users.map((u) => h("option", { value: u })), ...st.groups.map((g) => h("option", { value: `%${g}` })));
      const all = h("input", { type: "radio", name: "sd-mode", checked: !!existing && existing.commands[0] === "ALL" }) as HTMLInputElement;
      const some = h("input", { type: "radio", name: "sd-mode", checked: !existing || existing.commands[0] !== "ALL" }) as HTMLInputElement;
      const cmds = h("textarea", { rows: 4, spellcheck: false, placeholder: t("한 줄에 하나씩. 절대 경로로 적습니다.\n예) /usr/bin/systemctl restart nginx"), value: existing && existing.commands[0] !== "ALL" ? existing.commands.join("\n") : "" }) as HTMLTextAreaElement;
      const pass = h("select", {}, h("option", { value: "ask" }, t("비밀번호를 물어봄 (기본, 안전)")), h("option", { value: "none" }, t("비밀번호 없이 (NOPASSWD)"))) as HTMLSelectElement;
      pass.value = existing?.nopasswd ? "none" : "ask";
      const noexec = h("input", { type: "checkbox", checked: !!existing?.noexec }) as HTMLInputElement;
      const runas = h("input", { type: "text", spellcheck: false, value: existing?.run_as ?? "ALL" }) as HTMLInputElement;
      const note = h("input", { type: "text", maxlength: "200", value: existing?.note ?? "", placeholder: t("(선택) 무엇을 위한 규칙인지") }) as HTMLInputElement;
      const preview = h("div", { class: "sd-preview" });
      const chips = h("div", { class: "lg-chips" }, h("span", { class: "muted" }, t("예시 넣기:")),
        ...EXAMPLES.map(([label, c]) => h("button", { class: "pill lg-chip", type: "button", onclick: () => { some.checked = true; cmds.value = (cmds.value.trim() ? cmds.value.trimEnd() + "\n" : "") + c; refresh(); } }, label)));

      const build = (): SudoRule => ({
        id: name.value.trim() || who.value.trim().replace(/^%/, "g-").replace(/[^a-z0-9_-]/gi, "-").toLowerCase().slice(0, 32),
        who: who.value.trim(),
        run_as: runas.value.trim() || "ALL",
        nopasswd: pass.value === "none",
        noexec: noexec.checked,
        commands: all.checked ? ["ALL"] : cmds.value.split("\n").map((l) => l.trim()).filter(Boolean),
        note: note.value.trim(),
      });
      let seq = 0;
      const refresh = () => {
        cmds.disabled = all.checked;
        const mine = ++seq;
        const r = build();
        if (!r.who || !r.commands.length) { preview.replaceChildren(h("span", { class: "muted" }, t("대상과 명령을 정하면 만들어질 규칙이 여기에 보입니다."))); return; }
        api.sudoRulePreview(r).then((p) => {
          if (mine !== seq) return;
          preview.replaceChildren(h("div", { class: "muted", style: "font-size:12px" }, t("서버에 이렇게 적힙니다:")), h("pre", { class: "sd-pre" }, p.line),
            ...p.warnings.map((w) => h("div", { class: "sd-warn" }, `⚠ ${w}`)));
        }, (e) => { if (mine === seq) preview.replaceChildren(h("div", { class: "sd-warn bad" }, errText(e))); });
      };
      for (const el of [name, who, all, some, cmds, pass, noexec, runas, note]) el.addEventListener("input", refresh);
      for (const el of [all, some]) el.addEventListener("change", refresh);
      refresh();

      const form = h("div", { class: "sd-form" },
        field(t("규칙 이름"), name, t("파일 이름으로 쓰입니다(영문 소문자·숫자·_·-). 비우면 대상 이름으로 정합니다. 만든 뒤에는 바꿀 수 없습니다.")),
        field(t("누구에게"), who, t("서버에 있는 계정 이름이나 %그룹이름. 목록에서 고르거나 직접 적습니다.")), dl,
        h("div", { class: "field" }, h("span", { class: "label" }, t("무엇을 허용할까요")),
          h("label", { class: "ssh-check" }, some, t(" 아래 명령만")), cmds, chips,
          h("label", { class: "ssh-check" }, all, t(" 모든 명령 (ALL) — 사실상 관리자 권한"))),
        field(t("비밀번호"), pass, t("'비밀번호 없이'는 이 계정에 접속할 수 있는 사람이 비밀번호 없이 그 명령을 실행하게 합니다.")),
        h("label", { class: "ssh-check" }, noexec, t(" NOEXEC — 허용한 프로그램이 다른 프로그램(쉘 등)을 실행하지 못하게 함")),
        field(t("어느 권한으로 실행"), runas, t("보통 ALL(모든 권한) 이나 root. 특정 계정(예: www-data)으로만 실행하게 할 수도 있습니다.")),
        field(t("메모"), note), preview);
      let report = null as SudoReport | null;
      const pick = await modal(existing ? t("sudo 규칙 고치기") : t("sudo 규칙 추가"), form, [
        { label: t("취소"), kind: "ghost" },
        { label: t("서버에 적용"), kind: "primary", run: async () => {
          const r = build();
          let p;
          try { p = await api.sudoRulePreview(r); } catch (e) { toast(errText(e), "err"); return false; }
          const warn = p.warnings.length ? `\n\n${p.warnings.map((w) => `⚠ ${w}`).join("\n")}` : "";
          if (!confirm(t("서버 {0} 에 다음 규칙을 적용합니다.\n\n{1}{2}\n\n{3}\n\n계속할까요?", server.name, p.line, warn, SAFE))) return false;
          try { report = await api.sudoRuleSave(id, r, typedSudo || null, false); } catch (e) { toast(errText(e), "err"); return false; }
          return true;
        } },
      ], { wide: true });
      if (pick === 1 && report) reload(reportBox(report));
    }
  }
}

/** One plain sentence for a rule line: who, with or without a password, as whom, what, and how far that reaches. */
function explain(e: SudoEntry): { level: "high" | "mid" | "low"; label: string; text: string } {
  const group = e.who.startsWith("%");
  const who = group ? t("{0} 그룹에 속한 모든 계정은", e.who.slice(1)) : e.who === "ALL" ? t("모든 계정은") : t("{0} 계정은", e.who);
  const nopw = e.nopasswd === true;
  const pw = nopw ? t("비밀번호 확인 없이") : t("자기 계정의 비밀번호를 입력하면");
  const asRoot = !e.run_as || e.run_as === "ALL" || e.run_as === "ALL:ALL" || e.run_as === "root";
  const as = asRoot ? t("root(최고 관리자) 권한으로") : t("{0} 의 권한으로", e.run_as);
  const all = e.commands.includes("ALL");
  const what = all ? t("모든 명령을") : t("아래 {0}개 명령만", e.commands.length);
  // one template, so that the English can put the words in its own order
  const line = t("{0} {1} {2} {3} 실행할 수 있습니다.", who, pw, as, what);
  if (e.who === "root") return { level: "low", label: t("기본"), text: t("root 는 원래 모든 권한을 가지고 있어서, 이 줄은 형식상 있는 것입니다.") };
  if (all) {
    return nopw && asRoot
      ? { level: "high", label: t("위험 높음"), text: `${line} ${t("사실상 비밀번호가 없는 root 입니다. 이 계정에 접속할 수 있는 사람은 누구나 서버를 완전히 제어할 수 있습니다.")}` }
      : { level: "mid", label: asRoot ? t("관리자급") : t("주의"), text: `${line} ${asRoot ? t("서버 관리자와 같은 권한이지만, 실행할 때마다 비밀번호를 확인합니다.") : ""}`.trim() };
  }
  return { level: nopw ? "mid" : "low", label: nopw ? t("주의") : t("제한적"), text: `${line} ${t("그 밖의 명령은 sudo 로 실행할 수 없습니다.")}` };
}

/** What a file is, in words. */
function fileNote(f: SudoFile): string {
  if (f.kind === "main") return t("sudo 의 기본 설정 파일입니다. sudo 는 이 파일을 가장 먼저 읽습니다. 보통 root 와 관리자 그룹(sudo·wheel)에 전체 권한을 주고, 끝에서 /etc/sudoers.d 폴더의 파일들을 이어서 읽어 옵니다.");
  if (f.kind === "org") return t("조직 화면에서 sudo 를 준 계정의 파일입니다. 여기서 바꾸지 않고 조직 화면의 '접속 권한'에서 바꿉니다.");
  if (f.kind === "rule") return t("이 앱이 만든 규칙입니다. 위의 '이 앱으로 만든 규칙'에서 고치거나 지웁니다.");
  if (!f.entries.length) return f.name === "README" ? t("이 폴더에 대한 안내 문서입니다. 설명뿐이라 sudo 권한에는 영향이 없습니다.") : t("규칙이 없는 파일입니다. 설명(# 로 시작하는 줄)이나 Defaults(sudo 의 기본 동작 설정)만 들어 있어서 누구에게도 권한을 주지 않습니다. 내용은 '원문 보기'에서 볼 수 있습니다.");
  return t("서버에서 직접 만들었거나 다른 프로그램이 만든 파일입니다. 누가 만들었는지는 이 화면으로 알 수 없습니다. 이 파일의 규칙도 sudo 는 그대로 적용합니다.");
}

function fileBox(f: SudoFile): HTMLElement {
  const kind = f.kind === "main" ? t("기본 파일") : f.kind === "org" ? t("조직 기능이 관리") : f.kind === "rule" ? t("이 앱의 규칙") : t("그 밖의 파일");
  const rows = f.entries.map((e: SudoEntry) => {
    const x = explain(e);
    return h("div", { class: "sd-entry" },
      h("div", { class: "sd-row sd-ro" },
        h("span", {}, whoText(e.who)),
        h("span", { class: "muted" }, e.hosts === "ALL" ? "" : t("호스트 {0}", e.hosts)),
        h("span", {}, h("span", { class: `pill ${e.nopasswd === true ? "warn" : ""}` }, passText(e)), e.run_as && e.run_as !== "ALL" && e.run_as !== "ALL:ALL" ? h("span", { class: "muted", style: "margin-left:6px" }, t("{0} 권한으로", e.run_as)) : null),
        cmdChips(e.commands)),
      h("div", { class: `sd-explain ${x.level}` }, h("span", { class: `pill sd-lv ${x.level}` }, x.label), h("span", {}, x.text)));
  });
  return h("details", { class: "sd-file", "data-file": f.name },
    h("summary", {}, h("span", { class: "mono" }, f.name), h("span", { class: "pill", style: "margin-left:8px" }, kind), h("span", { class: "muted", style: "margin-left:8px" }, f.entries.length ? t("규칙 {0}줄", f.entries.length) : t("규칙 없음")), f.ignored ? h("span", { class: "pill bad", style: "margin-left:8px" }, t("무시됨")) : null),
    ...(f.ignored ? [h("div", { class: "callout bad sd-ignored" }, h("b", {}, t("sudo 가 이 파일을 무시하고 있습니다. ")), f.ignored)] : []),
    h("div", { class: "muted sd-fnote" }, fileNote(f)),
    h("div", { class: "fw-rules" }, ...rows),
    h("details", { class: "sd-raw" }, h("summary", { class: "muted" }, t("원문 보기")), foldedPre(f.text, "sd-pre")));
}
