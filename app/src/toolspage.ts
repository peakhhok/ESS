// "도구" page: handy command-line programs, whether the chosen server has them, and a button that installs
// them with that server's own package manager. Nothing is hidden: every row shows the exact command.

import { api, errText, type Overview } from "./api";
import { packageFor, installCommand, type ToolsInfo } from "./install-help";
import { TOOL_GROUPS, type Tool } from "./tools-catalog";
import { COMMAND_MAP } from "./cmd-help";
import { activeServerId, fetchTools } from "./workspace";
import { clear, copyText, h, toast } from "./util";
import { serverOptions } from "./serverlist";

import { t } from "./i18n";
import { airgapTip, isAirgap, needsInternet } from "./airgap";
let chosen: string | null = null;

/** Open the page on this server (used by the security report's shortcuts). */
export function chooseToolsServer(id: string) { chosen = id; }
/** Open the page with this tool brought up: the list shows it, scrolled into view, marked, and (if the server lacks it) ticked ready to install. */
let focusCmd: string | null = null;
export function focusTool(cmd: string) { focusCmd = cmd; filter = ""; onlyMissing = false; }
let filter = "";
let onlyMissing = false;

export function renderTools(container: HTMLElement, ov: Overview) {
  clear(container);
  if (!ov.servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("🧰 운용 도구")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요. 서버를 고르면 그 서버에 없는 도구를 한 번에 설치할 수 있습니다."))));
    return;
  }
  if (!chosen || !ov.servers.some((s) => s.id === chosen)) chosen = activeServerId() ?? ov.servers[0].id;
  const server = () => ov.servers.find((s) => s.id === chosen)!;

  // What was typed or ticked belongs to the ONE server it was entered for: it is cleared when another server is chosen.
  const pick = h("select", { onchange: () => { chosen = pick.value; typedSudo = ""; keepOn = false; sameOn = false; void check(); } },
    ...serverOptions(ov.servers, chosen));
  const env = h("div", { class: "muted tl-env" });
  const sudoBox = h("div", {});
  const list = h("div", {});
  const search = h("input", { type: "text", placeholder: t("도구 찾기"), value: filter, oninput: () => { filter = search.value; paint(); } });
  const only = h("input", { type: "checkbox", checked: onlyMissing, onchange: () => { onlyMissing = only.checked; paint(); } });
  const selected = new Set<string>();
  const bulk = h("button", { class: "btn primary", onclick: () => void installMany([...selected]) }, "");
  const status = h("div", {});

  let info: ToolsInfo | null = null;
  let busy = false;
  let typedSudo = "";
  let keepOn = false; // "keep it encrypted for this server"
  let sameOn = false; // "same as the login password"
  let checkToken = 0;

  const all = TOOL_GROUPS.flatMap((g) => g.tools);
  const find = (cmd: string) => all.find((t) => t.cmd === cmd)!;

  async function check() {
    const my = ++checkToken;
    info = null; selected.clear();
    env.textContent = t("서버를 확인하는 중…");
    paint();
    try {
      const got = await fetchTools(chosen!);
      if (my !== checkToken) return; // another server was chosen meanwhile
      info = got;
      env.textContent = t("{0} · 패키지 관리자: {1} · {2}", info.os ?? t("알 수 없는 운영체제"), info.pm ?? t("찾지 못함"), info.root ? t("root 로 접속 (sudo 불필요)") : t("일반 계정 (설치에는 sudo 필요)"));
    } catch (e) {
      if (my !== checkToken) return;
      env.textContent = "";
      list.replaceChildren(h("div", { class: "callout bad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))));
      return;
    }
    paint();
    if (focusCmd) {
      const cmd = focusCmd; focusCmd = null;
      if (info?.missing.has(cmd)) { selected.add(cmd); paint(); }
      const row = list.querySelector<HTMLElement>(`.tl-row[data-cmd="${cmd}"]`);
      row?.classList.add("tl-focus");
      row?.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }

  /** Shown on the install buttons while no sudo password is saved or typed for a normal (non-root) account. */
  const SUDO_TIP = t("sudo 권한이 필요합니다. 위에 sudo 비밀번호를 입력하세요.");

  function needsPassword(): boolean {
    return !!info && !info.root && !ov.sudo_servers.includes(chosen!) && !typedSudo && !sameOn;
  }

  function paintSudo() {
    sudoBox.replaceChildren();
    if (!info || info.root || ov.sudo_servers.includes(chosen!)) {
      return;
    }
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (설치에만 사용, 저장 안 함)"), oninput: () => { typedSudo = pw.value; paintBulk(); } });
    const keep = h("input", { type: "checkbox", checked: keepOn, onchange: () => { keepOn = keep.checked; } }) as HTMLInputElement;
    pw.value = typedSudo;
    const sv = server();
    const isPw = ov.keys.find((k) => k.id === sv.key_id)?.kind === "password";
    const same = h("input", { type: "checkbox", checked: sameOn, onchange: () => { sameOn = same.checked; paintBulk(); } }) as HTMLInputElement;
    sudoBox.append(h("div", { class: "callout" },
      h("div", {}, t("일반 계정이라 설치할 때 관리자(sudo) 비밀번호가 필요합니다.")),
      h("div", { class: "tl-pw" }, pw),
      isPw ? h("label", { class: "ssh-check" }, same, h("span", {}, t("접속 비밀번호와 같음")), ) : null,
      h("label", { class: "ssh-check" }, keep, h("span", {}, t("이 서버용으로 암호화해 보관 (다음부터 묻지 않음)"))),
    ));
  }
  const useSame = () => sameOn;
  const wantKeep = () => keepOn;

  function row(tool: Tool): HTMLElement {
    const missing = !!info && info.missing.has(tool.cmd);
    const known = !!info;
    const cmd = info ? installCommand(tool.cmd, info.pm, info.root) : null;
    const ex = COMMAND_MAP.get(tool.cmd)?.ex;
    const pkg = info ? packageFor(tool.cmd, info.pm) : null;
    const box = missing ? h("input", { type: "checkbox", checked: selected.has(tool.cmd), onchange: (e: Event) => {
      if ((e.target as HTMLInputElement).checked) selected.add(tool.cmd); else selected.delete(tool.cmd);
      paintBulk();
    } }) : h("span", { class: "tl-nobox" });
    const action = !known ? h("span", { class: "muted" }, "…")
      : !missing ? h("span", { class: "tl-ok" }, t("✓ 설치됨"))
      : !cmd ? h("span", { class: "muted", title: t("이 서버의 패키지 관리자를 알 수 없습니다") }, t("설치 불가"))
      : needsInternet(h("button", { class: `btn small primary tl-inst ${needsPassword() ? "nosudo" : ""}`, title: needsPassword() ? SUDO_TIP : "", disabled: busy, onclick: () => void installMany([tool.cmd]) }, t("설치")));
    return h("div", { class: `tl-row ${missing ? "missing" : ""}`, "data-cmd": tool.cmd },
      box,
      h("div", { class: "tl-main" },
        h("div", { class: "tl-title" }, h("b", {}, tool.name), h("span", { class: "mono tl-cmd" }, tool.cmd), tool.admin ? h("span", { class: "tag", title: t("실행할 때도 관리자 권한이 필요합니다") }, t("sudo 로 실행")) : null),
        h("div", { class: "muted" }, tool.desc),
        missing && cmd ? h("div", { class: "tl-install" },
          h("code", { class: "mono" }, cmd.text),
          h("button", { class: "btn small ghost tl-copy", title: t("설치 명령 복사 (터미널에 직접 붙여넣어도 됩니다)"), onclick: () => void copyText(cmd.text, t("설치 명령을 복사했습니다")) }, t("복사")),
          cmd.guess ? h("span", { class: "muted", title: t("패키지 이름 {0}은(는) 추정입니다", pkg?.name ?? "") }, t("· 패키지 이름 추정")) : null) : null,
        !missing && known && ex ? h("div", { class: "tl-ex" }, t("예) "), h("span", { class: "mono" }, ex)) : null),
      h("div", { class: "tl-act" }, action));
  }

  function paintBulk() {
    const n = selected.size;
    bulk.textContent = n ? t("선택한 {0}개 설치", n) : t("선택한 것 설치");
    (bulk as HTMLButtonElement).disabled = busy || n === 0 || !info?.pm || isAirgap();
    const lacks = !!info && needsPassword();
    bulk.classList.toggle("nosudo", lacks);
    bulk.title = isAirgap() ? airgapTip() : lacks ? SUDO_TIP : "";
    // the per-row buttons follow the same state (typing the password turns them back on)
    for (const b of list.querySelectorAll<HTMLElement>(".tl-inst")) { b.classList.toggle("nosudo", lacks); b.title = lacks ? SUDO_TIP : ""; }
  }

  function paint() {
    paintSudo();
    list.replaceChildren();
    if (!info) { list.append(h("div", { class: "muted" }, "…")); paintBulk(); return; }
    const q = filter.trim().toLowerCase();
    let shown = 0;
    for (const g of TOOL_GROUPS) {
      const tools = g.tools.filter((t) => (!q || `${t.name} ${t.cmd} ${t.desc}`.toLowerCase().includes(q)) && (!onlyMissing || info!.missing.has(t.cmd)));
      if (!tools.length) continue;
      shown += tools.length;
      const miss = g.tools.filter((t) => info!.missing.has(t.cmd)).length;
      list.append(h("div", { class: "tl-group" },
        h("h3", {}, g.title, h("span", { class: "muted" }, miss ? t("  ·  없는 것 {0}개", miss) : t("  ·  모두 설치됨"))),
        ...tools.map(row)));
    }
    if (!shown) list.append(h("div", { class: "muted" }, t("조건에 맞는 도구가 없습니다.")));
    paintBulk();
  }

  async function installMany(cmds: string[]) {
    if (!info || !info.pm || !cmds.length || busy) return;
    if (needsPassword()) { toast(t("먼저 sudo 비밀번호를 입력하세요"), "err"); return; }
    const pkgs = [...new Set(cmds.map((c) => packageFor(c, info!.pm).name))];
    busy = true;
    const label = cmds.length === 1 ? t("{0} 설치 중…", find(cmds[0]).name) : t("{0}개 설치 중…", cmds.length);
    status.replaceChildren(h("div", { class: "callout" }, h("span", { class: "tl-spin" }), t(" {0} 서버의 패키지 관리자가 내려받는 중이라 1분 이상 걸릴 수 있습니다.", label)));
    paint();
    const sv = server();
    const pw = typedSudo || null;
    try {
      const r = await api.installTools(sv.id, info.pm, pkgs, cmds, pw, useSame());
      if (r.admin === "need_password" || r.admin === "wrong_password" || r.admin === "no_sudo" || typeof r.admin === "object") {
        status.replaceChildren(h("div", { class: "callout bad" }, r.detail));
        if (r.admin === "wrong_password") typedSudo = "";
      } else {
        if ((pw || useSame()) && wantKeep() && r.have.length) {
          try {
            await api.sshdRegisterSudo(sv.id, pw, useSame());
            if (!ov.sudo_servers.includes(sv.id)) ov.sudo_servers.push(sv.id);
            typedSudo = ""; keepOn = false; sameOn = false;
          } catch { /* the install itself worked */ }
        }
        void afterInstall(r);
        return;
      }
    } catch (e) {
      status.replaceChildren(h("div", { class: "callout bad" }, errText(e)));
    }
    busy = false;
    paint();
  }

  async function afterInstall(r: Awaited<ReturnType<typeof api.installTools>>) {
    busy = false;
    selected.clear();
    const box = h("div", { class: `callout ${r.ok ? "" : "warn"}` }, h("b", {}, r.ok ? "✓ " : "! "), r.detail);
    if (r.have.length) {
      const first = r.have.find((c) => COMMAND_MAP.has(c)) ?? r.have[0];
      box.append(h("div", { class: "muted", style: "margin-top:6px" },
        t("터미널에서 {0} 를 입력하면 도우미가 사용법을 보여 줍니다.", first)));
    }
    if (r.log) box.append(h("details", { class: "tl-log" }, h("summary", {}, t("설치 기록 보기")), h("pre", { class: "mono" }, r.log)));
    status.replaceChildren(box);
    try { info = await fetchTools(chosen!); } catch { /* keep what we had */ }
    paint();
    if (r.ok) toast(t("설치했습니다"));
  }

  const head = h("div", { class: "tl-head" },
    h("div", { class: "tl-pick" }, h("span", { class: "muted" }, t("서버")), pick,
      h("button", { class: "btn small ghost", title: t("서버에 다시 물어 현재 상태로 갱신합니다"), onclick: () => void check() }, t("↻ 다시 확인"))),
    env,
    h("div", { class: "tl-tools" }, search, h("label", { class: "ssh-check" }, only, h("span", {}, t("없는 것만"))), bulk));
  container.append(h("div", { class: "page tl" },
    h("h1", {}, t("🧰 운용 도구")),
    isAirgap() ? h("div", { class: "callout warn" }, t("폐쇄망 모드: 설치 버튼은 꺼져 있습니다. 서버에 이미 있는 도구가 무엇인지는 볼 수 있습니다.")) : null,
    h("div", { class: "sub" }, t("서버에 기본으로 없는 편리한 프로그램들입니다. [설치]를 누르면 그 서버의 패키지 관리자(apt·dnf 등)에 맞는 명령으로 설치합니다. 설치한 뒤에는 터미널 아래 도우미가 그 명령의 사용법을 설명합니다.")),
    head, sudoBox, status, list));
  void check();
}
