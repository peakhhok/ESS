// A dialog to pick a file or a folder on a server while looking at its directories (the same SFTP read
// the folder panel uses). Nothing is changed on the server; it only lists.

import { accessLegend } from "./accesscolor";
import { api, errText, type FileEntry } from "./api";
import { clear, fmtDate, h, modal } from "./util";
import { fmtBytes } from "./transfers";
import { t } from "./i18n";

export interface Picked { path: string; dir: boolean; label: string }

const join = (dir: string, name: string) => (dir === "/" ? `/${name}` : `${dir}/${name}`);
const parentOf = (p: string) => (p.replace(/\/+$/, "").replace(/\/[^/]*$/, "") || "/");

/**
 * Open the picker for `serverId`. Resolves with the chosen file or folder (and the name the user gave it),
 * or null when cancelled. `title` and `okLabel` say what the choice is for.
 */
export async function pickServerPath(serverId: string, serverName: string, opts: { title: string; okLabel: string; start?: string }): Promise<Picked | null> {
  let browser: { id: string; home: string } | null = null;
  let cwd = "/";
  let entries: FileEntry[] = [];
  let hidden = 0;
  let selected: { path: string; dir: boolean } | null = null;
  let token = 0;
  let result: Picked | null = null;

  const pathBox = h("input", { type: "text", class: "dp-path mono", spellcheck: "false", "aria-label": t("경로") }) as HTMLInputElement;
  const list = h("div", { class: "dp-list" });
  const chosen = h("div", { class: "dp-chosen" });
  const nameBox = h("input", { type: "text", maxlength: "40", placeholder: t("이름 (비우면 파일·폴더 이름)") }) as HTMLInputElement;
  const err = h("div", { class: "callout bad hidden dp-err" });

  const paintChosen = () => {
    const sel = selected ?? { path: cwd, dir: true };
    chosen.replaceChildren(h("span", { class: "muted" }, sel.dir ? t("고른 폴더") : t("고른 파일")), h("b", { class: "mono" }, sel.path));
  };

  const go = async (path: string) => {
    if (!browser) return;
    const my = ++token;
    err.classList.add("hidden");
    list.replaceChildren(h("div", { class: "muted dp-pad" }, t("불러오는 중…")));
    try {
      const l = await api.browserList(browser.id, path);
      if (my !== token) return;
      cwd = l.path || path;
      entries = [...l.entries].sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name));
      hidden = l.hidden;
      selected = null;
      pathBox.value = cwd;
      paintList();
    } catch (e) {
      if (my !== token) return;
      list.replaceChildren();
      err.textContent = errText(e);
      err.classList.remove("hidden");
    }
    paintChosen();
  };

  const paintList = () => {
    clear(list);
    if (cwd !== "/") list.append(row("↰", "..", t("위 폴더"), "", () => void go(parentOf(cwd))));
    for (const e of entries) {
      const p = join(cwd, e.name);
      const isDir = e.is_dir;
      const r = row(isDir ? "📁" : "📄", e.name, isDir ? "" : fmtBytes(e.size), e.modified ? fmtDate(e.modified) : "", () => {
        if (isDir) { selected = { path: p, dir: true }; paintList(); paintChosen(); }
        else { selected = { path: p, dir: false }; paintList(); paintChosen(); }
      }, isDir ? () => void go(p) : undefined);
      if (e.access === "none") { r.classList.add("noacc"); r.title = t("권한이 없어 열 수 없습니다"); }
      else if (e.access === "read") { r.classList.add("roacc"); r.title = t("읽기만 가능합니다"); }
      if (selected?.path === p) r.classList.add("sel");
      list.append(r);
    }
    if (!entries.length) list.append(h("div", { class: "muted dp-pad" }, t("비어 있는 폴더입니다.")));
    if (hidden) list.append(h("div", { class: "muted dp-pad" }, t("목록이 길어 {0}개는 보이지 않습니다. 경로를 직접 입력하세요.", hidden)));
  };

  const row = (icon: string, name: string, size: string, date: string, onClick: () => void, onOpen?: () => void) =>
    h("div", { class: "dp-row", role: "button", tabindex: "0", onclick: onClick, ondblclick: onOpen ?? (() => {}), onkeydown: (ev: KeyboardEvent) => { if (ev.key === "Enter") (onOpen ?? onClick)(); } },
      h("span", { class: "dp-ic" }, icon), h("span", { class: "dp-name" }, name), h("span", { class: "muted dp-size" }, size), h("span", { class: "muted dp-date" }, date),
      onOpen ? h("button", { class: "btn small ghost dp-open", type: "button", title: t("이 폴더 안으로"), onclick: (ev: Event) => { ev.stopPropagation(); onOpen(); } }, "›") : null);

  pathBox.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); void go(pathBox.value.trim() || "/"); } });

  const body = h("div", { class: "dp" },
    h("div", { class: "muted dp-sub" }, t("{0} 의 폴더입니다. 폴더를 눌러 고르거나 › 로 안으로 들어가고, 파일을 눌러 고르세요. 서버에는 아무것도 바꾸지 않습니다.", serverName)),
    h("div", { class: "dp-bar" },
      h("button", { class: "btn small", type: "button", onclick: () => void go(parentOf(cwd)) }, t("↑ 위로")),
      h("button", { class: "btn small", type: "button", onclick: () => browser && void go(browser.home) }, t("홈")),
      h("button", { class: "btn small", type: "button", onclick: () => void go("/var/log") }, "/var/log"),
      pathBox),
    err, list, accessLegend(), chosen, h("label", { class: "dp-name-row" }, h("span", {}, t("이름")), nameBox));

  try {
    browser = await api.browserOpen(serverId);
  } catch (e) {
    err.textContent = t("서버에 연결하지 못했습니다: {0}", errText(e));
    err.classList.remove("hidden");
  }
  const id = browser?.id;
  void go(opts.start || browser?.home || "/");

  await modal(opts.title, body, [
    { label: t("취소"), kind: "ghost" },
    { label: opts.okLabel, kind: "primary", run: () => {
      const sel = selected ?? { path: cwd, dir: true };
      if (!browser) return false;
      result = { path: sel.path, dir: sel.dir, label: nameBox.value.trim() };
      return true;
    } },
  ], { wide: true });
  if (id) void api.browserClose(id).catch(() => {});
  return result;
}
