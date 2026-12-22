// The panel that opens under an account in the security report's "계정 현황": what the account has
// left behind on the server (logins, processes, scheduled jobs, sudo rights, keys, files …), a one-line
// impression (looks unused / looks in use) with the signs behind it, and — for the user to decide —
// 잠그기 (reversible) and 삭제 (asks for the account name, and what to do with the home folder).
// Looking changes nothing. Acting uses the sudo password kept for the server (none is typed here);
// when that is not enough the reason is shown.

import { api, errText, type ServerAccount, type AccountInfo, type AccountInfoSection, type AccountReport, type HomeAction } from "./api";
import { clear, foldedLines, h, modal, toast } from "./util";
import { t, tr } from "./i18n";

const size = (kb: number | null) => (kb === null ? "?" : kb < 1024 ? `${kb} KB` : kb < 1024 * 1024 ? `${(kb / 1024).toFixed(1)} MB` : `${(kb / 1024 / 1024).toFixed(1)} GB`);

const HOME_CHOICES: { id: HomeAction; label: string; hint: string }[] = [
  { id: "keep", label: t("남기기 (기본)"), hint: t("계정만 지우고 홈 폴더와 파일은 그대로 둡니다. 나중에 필요하면 꺼내 볼 수 있습니다.") },
  { id: "archive", label: t("압축 보관 후 삭제"), hint: t("홈 폴더를 /var/backups 에 압축 파일(본인만 읽기)로 보관한 뒤 지웁니다.") },
  { id: "remove", label: t("바로 삭제"), hint: t("홈 폴더와 그 안의 파일을 모두 지웁니다. 되돌릴 수 없습니다.") },
];

/**
 * @param serverId  the server the report is about
 * @param name      the account
 * @param done      called after something was changed on the server (the report is checked again)
 */
export function accountPanel(serverId: string, name: string, done: () => void): HTMLElement {
  const root = h("div", { class: "acp", "data-account": name });
  const messageEl = h("div", {});
  const view = h("div", {});
  root.append(view, messageEl);
  let info: AccountInfo | null = null;
  let history: AccountInfoSection[] | null = null;

  const say = (r: AccountReport) => {
    clear(messageEl);
    messageEl.append(h("div", { class: `callout ${r.ok ? "ok" : "warn"}` }, h("b", {}, tr(r.message)),
      r.archive ? h("div", { class: "muted mono" }, t("보관 파일: {0}", r.archive)) : null,
      ...r.notes.map((n) => h("div", { class: "muted" }, `· ${tr(n)}`))));
  };
  const failed = (e: unknown) => {
    const msg = errText(e);
    const noPassword = /sudo/.test(msg) && /비밀번호가 필요|needs a password|password for sudo/.test(msg);
    clear(messageEl);
    messageEl.append(h("div", { class: "callout bad" }, noPassword ? t("사유: sudo 권한이 없습니다 (sudo 에 비밀번호가 필요한데 저장된 것이 없습니다. 계정 관리에서 접속 계정의 비밀번호를 등록해 두세요)") : t("사유: {0}", msg)));
  };

  async function load() {
    view.replaceChildren(h("div", { class: "muted" }, t("이 계정의 기록을 불러오는 중…")));
    try {
      info = await api.accountInfo(serverId, name);
    } catch (e) {
      view.replaceChildren(h("div", { class: "callout bad" }, t("읽지 못했습니다. 사유: {0}", errText(e))), h("button", { class: "btn small", type: "button", onclick: () => void load() }, t("다시 시도")));
      return;
    }
    paint();
  }

  function paint() {
    const i = info!;
    clear(view);
    view.append(
      h("div", { class: `acp-verdict ${i.verdict.idle ? "idle" : "used"}` }, h("b", {}, tr(i.verdict.text))),
      h("ul", { class: "acp-signs muted" }, ...i.verdict.signs.map((s) => h("li", {}, tr(s)))),
      h("div", { class: "acp-grid" }, ...i.sections.map((s) => h("div", { class: "acp-sec", "data-sec": s.id },
        h("div", { class: "acp-sec-h" }, tr(s.title)),
        s.lines.length ? foldedLines(s.lines, "acp-lines mono") : h("div", { class: "muted" }, t("없음"))))),
      historyBox(),
      actions());
  }

  /** The commands the account typed are not read unless asked: they can hold passwords typed on a command line. */
  function historyBox(): HTMLElement {
    const box = h("div", { class: "acp-hist" });
    const show = () => {
      if (!history) {
        const b = h("button", { class: "btn small", type: "button" }, t("최근 명령 보기"));
        b.addEventListener("click", async () => {
          b.disabled = true;
          try { history = await api.accountHistory(serverId, name); } catch (e) { b.disabled = false; failed(e); return; }
          show();
        });
        box.replaceChildren(b, h("span", { class: "muted", style: "margin-left:8px;font-size:11px" }, t("명령 기록에는 비밀번호 같은 민감한 내용이 섞여 있을 수 있어 눌렀을 때만 읽습니다.")));
        return;
      }
      box.replaceChildren(...history.map((s) => h("div", { class: "acp-sec" }, h("div", { class: "acp-sec-h" }, tr(s.title)),
        s.lines.length ? foldedLines(s.lines, "acp-lines mono") : h("div", { class: "muted" }, t("기록 없음")))));
    };
    show();
    return box;
  }

  function actions(): HTMLElement {
    const i = info!;
    const bar = h("div", { class: "acp-actions" });
    const lockBtn = h("button", { class: "btn small", type: "button", disabled: !!i.block_lock && !i.locked_by_ess }, i.locked_by_ess ? t("계정 잠금 풀기") : t("계정 잠그기"));
    if (i.locked_by_ess) lockBtn.title = t("원래 로그인 셸과 만료일로 되돌립니다");
    else if (i.block_lock) lockBtn.title = tr(i.block_lock);
    else lockBtn.title = t("비밀번호 잠금 + 로그인 불가 셸 + 만료. 접속 중인 세션은 끊깁니다. 언제든 풀 수 있습니다.");
    lockBtn.addEventListener("click", async () => {
      // locking cuts the account's open sessions: asked first (unlocking only restores what was there)
      if (!i.locked_by_ess) {
        const ok = await modal(t("계정 잠그기"), h("div", {}, t("계정 {0} 을(를) 잠급니다. 접속 중인 세션은 끊깁니다. 언제든 풀 수 있습니다.", name)), [{ label: t("취소"), kind: "ghost" }, { label: t("계정 잠그기"), kind: "danger" }]);
        if (ok !== 1) return;
      }
      lockBtn.disabled = true;
      try {
        const r = await api.accountAct(serverId, name, i.locked_by_ess ? "unlock" : "lock");
        say(r);
        if (r.ok) { toast(r.message); done(); }
      } catch (e) { failed(e); }
      lockBtn.disabled = false;
    });
    const delBtn = h("button", { class: "btn small danger", type: "button", disabled: !!i.block_delete }, t("계정 삭제"));
    if (i.block_delete) delBtn.title = tr(i.block_delete);
    delBtn.addEventListener("click", () => void deleteDialog(i));
    bar.append(lockBtn, delBtn);
    const why = [i.locked_by_ess ? null : i.block_lock, i.block_delete].filter((x, k, a): x is string => !!x && a.indexOf(x) === k);
    for (const w of why) bar.append(h("div", { class: "muted acp-why" }, `· ${tr(w)}`));
    return bar;
  }

  async function deleteDialog(i: AccountInfo) {
    let home: HomeAction = "keep";
    const typed = h("input", { type: "text", class: "acp-type", placeholder: i.name, autocomplete: "off", spellcheck: "false" }) as HTMLInputElement;
    const hint = h("div", { class: "muted", style: "font-size:12px" });
    const choice = h("div", { class: "acp-choices" }, ...HOME_CHOICES.map((c) => {
      const r = h("input", { type: "radio", name: "acp-home", value: c.id }) as HTMLInputElement;
      r.checked = c.id === home;
      r.addEventListener("change", () => { home = c.id; hint.textContent = c.hint; });
      return h("label", { class: "acp-choice" }, r, " ", c.label);
    }));
    hint.textContent = HOME_CHOICES[0].hint;
    const content = h("div", { class: "acp-del" },
      h("div", {}, h("b", {}, t("계정 '{0}' 을(를) 삭제합니다.", i.name))),
      h("div", { class: "muted" }, t("홈: {0} · {1} · 파일 {2}개", i.home, size(i.home_kb), i.home_files ?? "?")),
      h("div", { style: "margin-top:8px" }, h("b", {}, t("홈 폴더는 어떻게 할까요?"))), choice, hint,
      i.outside_files ? h("div", { class: "callout warn" }, t("홈 밖에도 이 계정 소유의 파일이 {0}개{1} 있습니다. 계정을 지워도 그대로 남고, 소유자는 번호로만 보이게 됩니다.", i.outside_files, i.outside_more ? "+" : "")) : null,
      h("div", { style: "margin-top:8px" }, t("실수를 막기 위해 계정 이름을 그대로 입력하세요.")), typed);
    const res = await modal(t("계정 삭제"), content, [
      { label: t("취소"), kind: "ghost" },
      { label: t("계정 삭제"), kind: "danger", run: () => { if (typed.value.trim() !== i.name) { typed.focus(); toast(t("계정 이름이 맞지 않습니다"), "err"); return false; } } },
    ]);
    if (res !== 1) return;
    view.replaceChildren(h("div", { class: "muted" }, t("삭제하는 중…")));
    try {
      const r = await api.accountAct(serverId, name, { delete: { home } });
      if (r.ok) {
        toast(r.message);
        root.replaceChildren(h("div", { class: "callout ok" }, h("b", {}, tr(r.message)),
          r.archive ? h("div", { class: "muted mono" }, t("보관 파일: {0}", r.archive)) : null,
          ...r.notes.map((n) => h("div", { class: "muted" }, `· ${tr(n)}`))),
          h("button", { class: "btn small", type: "button", onclick: () => done() }, t("리포트 다시 점검")));
        return;
      }
      paint();
      say(r);
    } catch (e) {
      paint();
      failed(e);
    }
  }

  void load();
  return root;
}

/** The notes about an account (warnings, remarks, home folder, expiry): shown when the account is opened, not as a table column. */
export function accountNotes(a: ServerAccount): HTMLElement | null {
  const day = (secs: number) => new Date(secs * 1000).toLocaleDateString();
  const lines: HTMLElement[] = [
    ...a.flags.map((x) => h("div", { class: "bad" }, `⚠ ${tr(x)}`)),
    ...a.notes.map((x) => h("div", { class: "muted" }, tr(x))),
    ...(a.home_created ? [h("div", { class: "muted" }, t("홈 폴더 생성 {0}", day(a.home_created)))] : []),
    ...(a.expires ? [h("div", { class: "muted" }, t("계정 종료일 {0}", day(a.expires)))] : []),
  ];
  return lines.length ? h("div", { class: "acp-notes" }, h("div", { class: "muted small" }, t("비고")), ...lines) : null;
}

/** A small marker under the account name, so a flagged account is noticed before it is opened. */
export function accountMark(a: ServerAccount): HTMLElement | null {
  if (a.flags.length) return h("div", { class: "bad small" }, t("⚠ 주의 {0}", a.flags.length));
  if (a.notes.length) return h("div", { class: "muted small" }, t("ⓘ 비고 {0}", a.notes.length));
  return null;
}

/** A small ⚠ / ⓘ right beside the account name (the text is in its tooltip), or nothing when there is nothing to say. */
export function accountFlagIcon(a: ServerAccount | null | undefined, extra: string[] = []): HTMLElement | null {
  const bad = a?.flags ?? [];
  const lines = [...bad.map((x) => `⚠ ${tr(x)}`), ...(a?.notes ?? []).map((x) => tr(x)), ...extra];
  if (!lines.length) return null;
  return h("span", { class: bad.length ? "va-flag bad" : "va-flag", title: lines.join("\n") }, bad.length ? "⚠" : "ⓘ");
}
