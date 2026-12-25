// 커스텀 명령어: the user's own command lines, in a drawer under the terminal. A click puts one into the
// terminal in front (never presses Enter); ✎ edits it and a right-click edits, copies, moves or deletes it.
// The drawer takes its height from the terminal instead of covering it: the line being typed stays visible.
import { api, errText, type CustomCommand } from "./api";
import { contextMenu, copyText, field, h, modal, toast } from "./util";
import { t } from "./i18n";

/** `{포트}` marks a value asked for when the command is used. Not `${HOME}`, `{1..5}`, `{a,b}`, `{print $1}`. */
const PLACEHOLDER = /(?<!\$)\{([^\s{}$'"`,.;|&<>()\\]+)\}/g;

export function placeholdersOf(command: string): string[] {
  return [...new Set([...command.matchAll(PLACEHOLDER)].map((m) => m[1]))];
}

export function fillPlaceholders(command: string, values: Record<string, string>): string {
  return command.replace(PLACEHOLDER, (all, name: string) => (name in values ? values[name] : all));
}

export interface CommandPaneDeps {
  /** Whether a terminal is in front to type into. */
  hasTerminal: () => boolean;
  /** Type `text` into the terminal in front (no Enter). */
  insert: (text: string) => boolean;
  /** The list changed (the server returned the new one). */
  changed: (list: CustomCommand[]) => void;
}

/** Add (`existing` undefined) or change a command. Resolves when the dialog is closed. */
async function commandDialog(existing: CustomCommand | undefined, onSaved: (list: CustomCommand[]) => void) {
  const name = h("input", { type: "text", maxlength: "80", value: existing?.name ?? "", placeholder: t("예) nginx 재시작"), spellcheck: false });
  const command = h("input", { type: "text", class: "mono", maxlength: "2000", value: existing?.command ?? "", placeholder: t("예) sudo systemctl restart {서비스}"), spellcheck: false, autocomplete: "off" });
  const body = h("div", {},
    field(t("이름"), name, t("블록에 크게 보이는 이름입니다.")),
    field(t("명령어"), command, t("한 줄로 씁니다. 쓸 때마다 달라지는 곳은 {포트} 처럼 중괄호로 적으면 누를 때 물어봅니다. Enter 는 자동으로 누르지 않습니다.")));
  await modal(existing ? t("커스텀 명령어 편집") : t("커스텀 명령어 추가"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("저장"), kind: "primary", run: async () => {
      const n = name.value.trim(), c = command.value.trim();
      if (!n || !c) { toast(t("이름과 명령어를 모두 입력하세요"), "err"); return false; }
      try { onSaved(await api.commandSave(existing?.id ?? null, n, c)); } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ]);
}

/** Ask for the values of `{...}` marks, then resolve with the finished line (null = cancelled). */
async function askValues(c: CustomCommand): Promise<string | null> {
  const names = placeholdersOf(c.command);
  if (names.length === 0) return c.command;
  const inputs = names.map((n) => h("input", { type: "text", spellcheck: false, autocomplete: "off", "data-name": n }));
  const body = h("div", {},
    h("div", { class: "muted mono", style: "margin-bottom:10px;word-break:break-all" }, c.command),
    ...names.map((n, i) => field(n, inputs[i])));
  let out: string | null = null;
  await modal(c.name, body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("입력"), kind: "primary", run: () => {
      const values: Record<string, string> = {};
      names.forEach((n, i) => { values[n] = inputs[i].value.replace(/[\r\n]+/g, " ").trim(); });
      if (names.some((n) => !values[n])) { toast(t("모든 칸을 채우세요"), "err"); return false; }
      out = fillPlaceholders(c.command, values);
    } },
  ]);
  return out;
}

async function confirmDelete(c: CustomCommand): Promise<boolean> {
  const i = await modal(t("커스텀 명령어 삭제"), h("div", {}, t("‘{0}’ 을(를) 삭제할까요?", c.name)), [
    { label: t("취소"), kind: "ghost" },
    { label: t("삭제"), kind: "danger" },
  ]);
  return i === 1;
}

export interface CommandDrawer {
  el: HTMLElement;
  /** The list may have changed (the overview was read again). */
  refresh: () => void;
  /** The vault locked: close and drop what is shown. */
  reset: () => void;
}

/** The bar under the terminal and the panel that comes up from it. `resized`: the terminal got taller or shorter. */
export function commandDrawer(getList: () => CustomCommand[], deps: CommandPaneDeps & { resized: () => void }): CommandDrawer {
  let open = false;
  let q = "";
  const grid = h("div", { class: "cmd-grid" });
  const count = h("span", { class: "kind-n" });
  const caret = h("span", { class: "cmd-caret", "aria-hidden": "true" }, "▲");
  const apply = (list: CustomCommand[]) => { deps.changed(list); paint(); };

  const use = async (c: CustomCommand) => {
    if (!deps.hasTerminal()) return void toast(t("먼저 서버에 연결하세요"));
    const text = await askValues(c);
    if (text === null) return;
    if (!deps.insert(text)) toast(t("먼저 서버에 연결하세요"));
  };

  const menu = (x: number, y: number, c: CustomCommand) => {
    const list = getList();
    const at = list.findIndex((z) => z.id === c.id);
    const move = (to: number) => {
      const ids = list.map((z) => z.id);
      ids.splice(to, 0, ids.splice(at, 1)[0]);
      void api.commandOrder(ids).then(apply).catch((e) => toast(errText(e), "err"));
    };
    contextMenu(x, y, [
      { label: t("✎ 편집"), onClick: () => void commandDialog(c, apply) },
      { label: t("📋 복사"), onClick: () => void copyText(c.command) },
      "sep",
      { label: t("↑ 위로"), disabled: at <= 0, onClick: () => move(at - 1) },
      { label: t("↓ 아래로"), disabled: at < 0 || at >= list.length - 1, onClick: () => move(at + 1) },
      "sep",
      { label: t("🗑 삭제"), danger: true, onClick: () => void confirmDelete(c).then(async (yes) => {
        if (!yes) return;
        try { apply(await api.commandDelete(c.id)); } catch (e) { toast(errText(e), "err"); }
      }) },
    ]);
  };

  const paint = () => {
    const list = getList();
    count.textContent = String(list.length);
    grid.replaceChildren();
    if (!open) return;
    const needle = q.trim().toLowerCase();
    const shown = list.filter((c) => !needle || c.name.toLowerCase().includes(needle) || c.command.toLowerCase().includes(needle));
    if (shown.length === 0) {
      grid.append(h("div", { class: "cmd-none muted" }, list.length === 0
        ? h("div", {}, h("p", {}, h("b", {}, t("아직 커스텀 명령어가 없습니다"))), h("p", {}, t("자주 입력하는 명령을 ＋ 로 저장해 두면 블록을 눌러 터미널에 입력할 수 있습니다.")))
        : h("div", {}, t("검색 결과가 없습니다"))));
      return;
    }
    for (const c of shown) {
      grid.append(h("div", {
        class: "cmd-block", tabindex: "0",
        title: t("{0}\n\n누르면 터미널에 입력합니다 (Enter 는 누르지 않음) · 우클릭: 편집·복사·삭제", c.command),
        onclick: () => void use(c),
        onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter" && e.target === e.currentTarget) { e.preventDefault(); void use(c); } },
        oncontextmenu: (e: MouseEvent) => { e.preventDefault(); menu(e.clientX, e.clientY, c); },
      },
        h("div", { class: "cmd-text" }, h("div", { class: "cmd-name" }, c.name), h("div", { class: "cmd-line mono" }, c.command)),
        h("button", { class: "btn small ghost cmd-edit", type: "button", title: t("✎ 편집"), onclick: (e: MouseEvent) => { e.stopPropagation(); void commandDialog(c, apply); } }, "✎")));
    }
  };

  const search = h("input", { type: "text", class: "cmd-search", placeholder: t("검색 (이름, 명령어)"), spellcheck: false, autocomplete: "off", oninput: (e: Event) => { q = (e.target as HTMLInputElement).value; paint(); } });
  const panel = h("div", { class: "cmd-panel hidden" },
    h("div", { class: "cmd-tools" }, search,
      h("button", { class: "btn small primary cmd-add", type: "button", title: t("커스텀 명령어 추가"), onclick: () => void commandDialog(undefined, apply) }, t("＋ 추가"))),
    grid);
  const bar = h("button", { class: "cmd-bar", type: "button", "aria-expanded": "false", onclick: () => show(!open) },
    h("span", {}, t("⚡ 커스텀 명령어")), count, caret);
  const el = h("div", { class: "cmd-drawer" }, bar, panel);

  function show(next: boolean) {
    open = next;
    bar.setAttribute("aria-expanded", String(open));
    caret.textContent = open ? "▼" : "▲";
    panel.classList.toggle("hidden", !open);
    paint();
    deps.resized();
  }

  return {
    el,
    refresh: paint,
    reset: () => { q = ""; search.value = ""; show(false); count.textContent = ""; },
  };
}
