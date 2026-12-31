import { invoke } from "@tauri-apps/api/core";
import { t } from "./i18n";
/** Tiny DOM helpers. Text is always set via textContent/createTextNode, never innerHTML. */

type Child = Node | string | null | undefined | false;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, unknown> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = String(v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v as EventListener);
    else if (k in el && k !== "list") (el as unknown as Record<string, unknown>)[k] = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return el;
}

export function clear(el: Element) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

export function fmtDate(unix: number): string {
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export function fmtDateTime(unix: number): string {
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${fmtDate(unix)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function ageDays(unix: number): number {
  return Math.floor((Date.now() / 1000 - unix) / 86400);
}

export function toast(msg: string, kind: "ok" | "err" = "ok") {
  const t = h("div", { class: `toast ${kind}`, role: "status" }, msg);
  document.body.append(t);
  setTimeout(() => t.classList.add("show"), 10);
  setTimeout(() => {
    t.classList.remove("show");
    setTimeout(() => t.remove(), 300);
  }, kind === "err" ? 6000 : 2500);
}

export async function copyText(text: string, what = t("복사했습니다")) {
  try {
    await navigator.clipboard.writeText(text);
    toast(what);
  } catch {
    toast(t("클립보드에 복사하지 못했습니다"), "err");
  }
}

/** Copy a password or key: kept out of the clipboard history and taken off again after 30 seconds. */
export async function copySecret(text: string) {
  try {
    if (await invoke<boolean>("copy_secret", { text })) toast(t("복사했습니다. 클립보드 기록에 남기지 않고 30초 뒤 지웁니다"));
    else await copyText(text, t("복사했습니다 (붙여넣은 뒤 클립보드를 비우세요)"));
  } catch {
    toast(t("클립보드에 복사하지 못했습니다"), "err");
  }
}

export interface ModalAction {
  label: string;
  kind?: "primary" | "danger" | "ghost";
  /** Return false to keep the dialog open (e.g. validation failed). */
  run?: () => boolean | void | Promise<boolean | void>;
}

/** Show a modal dialog. Resolves with the index of the clicked action (or -1 when dismissed). */
export function modal(title: string, content: Node, actions: ModalAction[], opts: { wide?: boolean; corner?: boolean } = {}): Promise<number> {
  return new Promise((resolve) => {
    const body = h("div", { class: "modal-body" }, content);
    const footer = h("div", { class: "modal-actions" });
    const x = opts.corner ? h("button", { class: "modal-x", type: "button", title: t("닫기"), "aria-label": t("닫기"), onclick: () => { if (!running) close(-1); } }, "✕") : null;
    const box = h("div", { class: `modal ${opts.wide ? "wide" : ""}${opts.corner ? " has-x" : ""}`, role: "dialog", "aria-modal": "true" }, x, h("h2", {}, title), body, footer);
    const overlay = h("div", { class: "overlay" }, box);
    const prevFocus = document.activeElement as HTMLElement | null;

    const close = (i: number) => {
      overlay.remove();
      document.removeEventListener("keydown", onKey);
      prevFocus?.focus?.();
      resolve(i);
    };
    // While an action is running (a login to a server can take minutes) the dialog cannot be dismissed: the work
    // would go on unseen, with nobody to read how it ended.
    let running = false;
    const buttons: HTMLButtonElement[] = [];
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !running) close(-1);
    };
    document.addEventListener("keydown", onKey);

    actions.forEach((a, i) => {
      const b = h("button", { class: `btn ${a.kind ?? ""}`, type: "button" }, a.label) as HTMLButtonElement;
      b.addEventListener("click", async () => {
        if (running) return;
        running = true;
        buttons.forEach((x) => { x.disabled = true; });
        try {
          const r = a.run ? await a.run() : undefined;
          if (r === false) { running = false; buttons.forEach((x) => { x.disabled = false; }); }
          else close(i);
        } catch (e) {
          running = false;
          buttons.forEach((x) => { x.disabled = false; });
          toast(String(e), "err");
        }
      });
      buttons.push(b);
      footer.append(b);
    });
    document.body.append(overlay);
    (box.querySelector("input, textarea, select, .btn.primary, .btn") as HTMLElement | null)?.focus();
  });
}

export function field(label: string, input: HTMLElement, hint?: string): HTMLElement {
  // A <label> hands a click anywhere inside it to its first control, so a group of checkboxes or buttons must not sit in one:
  // pressing the empty space beside them would tick the first box. Only a single plain control gets a label.
  const single = ["INPUT", "SELECT", "TEXTAREA"].includes(input.tagName);
  return h(single ? "label" : "div", { class: "field" }, h("span", { class: "label" }, label), input, hint ? h("span", { class: "hint" }, hint) : null);
}

/** `min`: the shortest password the place accepts (the vault takes 8, an organization file 10). */
export function strengthHint(pw: string, min = 8): string {
  if (pw.length === 0) return "";
  if (pw.length < min) return min === 8 ? t("최소 8자 이상이어야 합니다 (현재 {0}자)", pw.length) : t("최소 {0}자 이상이어야 합니다 (현재 {1}자)", min, pw.length);
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  if (pw.length >= 16 || (pw.length >= 12 && classes >= 3)) return t("좋은 비밀번호입니다");
  return t("사용 가능하지만, 더 길게 만들면 안전합니다 (문장형 비밀번호를 추천합니다)");
}

export function b64encode(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin);
}

export function b64decode(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---- context menu -----------------------------------------------------------------------

export interface MenuItem {
  label: string;
  /** Small muted text on the right (e.g. a folder). */
  hint?: string;
  disabled?: boolean;
  danger?: boolean;
  onClick?: () => void;
  /** A second, small button at the end of the row (e.g. "✕" to close that one session). */
  secondary?: { label: string; title: string; onClick: () => void };
}
/** A block of our own content inside the menu (e.g. a collapsible panel); `fit` re-places the menu after it grew. */
export interface MenuCustom { custom: (ctx: { fit: () => void; close: () => void }) => HTMLElement }
export type MenuEntry = MenuItem | "sep" | { heading: string } | MenuCustom;

let closeMenu: (() => void) | null = null;

/** Show a context menu at (x, y). Closes on outside click, Escape, resize, scroll or window blur. */
export function contextMenu(x: number, y: number, entries: MenuEntry[]): void {
  closeMenu?.();
  const prevFocus = document.activeElement as HTMLElement | null;
  const menu = h("div", { class: "ctxmenu", role: "menu" });
  // A right-click on our own menu must not pop up the browser's default menu (Inspect, Reload...).
  menu.addEventListener("contextmenu", (e) => e.preventDefault());
  const buttons: HTMLButtonElement[] = [];

  const close = () => {
    menu.remove();
    closeMenu = null;
    document.removeEventListener("pointerdown", onOutside, true);
    document.removeEventListener("keydown", onKey, true);
    window.removeEventListener("resize", close);
    window.removeEventListener("blur", close);
    window.removeEventListener("wheel", onWheel, true);
  };
  const run = (f?: () => void) => () => { close(); prevFocus?.focus?.(); f?.(); };
  // Scrolling inside the menu (a tall panel) must not close it; scrolling anywhere else does.
  const onWheel = (e: Event) => { if (!menu.contains(e.target as Node)) close(); };
  const onOutside = (e: Event) => { if (!menu.contains(e.target as Node)) close(); };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") { e.preventDefault(); close(); prevFocus?.focus?.(); return; }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const enabled = buttons.filter((b) => !b.disabled);
    if (!enabled.length) return;
    const i = enabled.indexOf(document.activeElement as HTMLButtonElement);
    const next = e.key === "ArrowDown" ? (i + 1) % enabled.length : (i - 1 + enabled.length) % enabled.length;
    enabled[i < 0 ? 0 : next].focus();
  };

  for (const entry of entries) {
    if (entry === "sep") {
      menu.append(h("div", { class: "ctx-sep", role: "separator" }));
    } else if ("custom" in entry) {
      menu.append(entry.custom({ fit, close }));
    } else if ("heading" in entry) {
      menu.append(h("div", { class: "ctx-heading" }, entry.heading));
    } else {
      const main = h("button", { class: `ctx-item ${entry.danger ? "danger" : ""}`, role: "menuitem", type: "button", disabled: entry.disabled === true, onclick: run(entry.onClick) },
        h("span", { class: "ctx-label" }, entry.label), entry.hint ? h("span", { class: "ctx-hint mono" }, entry.hint) : null);
      buttons.push(main);
      const row = h("div", { class: "ctx-row" }, main);
      if (entry.secondary) {
        const sec = h("button", { class: "ctx-secondary", type: "button", role: "menuitem", title: entry.secondary.title, "aria-label": entry.secondary.title, onclick: run(entry.secondary.onClick) }, entry.secondary.label);
        buttons.push(sec);
        row.append(sec);
      }
      menu.append(row);
    }
  }

  document.body.append(menu);
  // Keep it inside the window (and survive a missing/odd position, e.g. a keyboard-opened menu).
  const px = Number.isFinite(x) ? x : 4;
  const py = Number.isFinite(y) ? y : 4;
  function fit() {
    const r = menu.getBoundingClientRect();
    menu.style.left = `${Math.max(4, Math.min(px, window.innerWidth - r.width - 4))}px`;
    menu.style.top = `${Math.max(4, Math.min(py, window.innerHeight - r.height - 4))}px`;
  }
  fit();

  closeMenu = close;
  document.addEventListener("pointerdown", onOutside, true);
  document.addEventListener("keydown", onKey, true);
  window.addEventListener("resize", close);
  window.addEventListener("blur", close);
  window.addEventListener("wheel", onWheel, true);
  buttons.find((b) => !b.disabled)?.focus();
}

/** A block of text from a server: the first lines, then "나머지 N줄 보기" that opens the rest (nothing is cut off). */
export function foldedPre(text: string, cls: string, keep = 5): HTMLElement {
  const lines = text.split("\n");
  if (lines.length <= keep + 1) return h("pre", { class: cls }, text);
  const pre = h("pre", { class: `${cls} folded` }, lines.slice(0, keep).join("\n"));
  const btn = h("button", { class: "btn small ghost fold-more", type: "button" }, t("나머지 {0}줄 보기", lines.length - keep));
  let open = false;
  btn.addEventListener("click", () => {
    open = !open;
    pre.textContent = open ? text : lines.slice(0, keep).join("\n");
    pre.classList.toggle("folded", !open);
    btn.textContent = open ? t("접기") : t("나머지 {0}줄 보기", lines.length - keep);
  });
  return h("div", { class: "fold-wrap" }, pre, btn);
}

/** Lines of server text as rows; past `keep`+1 rows the rest hides behind "나머지 N줄 보기". */
export function foldedLines(lines: string[], cls: string, keep = 5): HTMLElement {
  const rows = lines.map((l) => h("div", {}, l));
  const box = h("div", { class: cls }, ...rows);
  if (rows.length <= keep + 1) return box;
  const hide = (on: boolean) => rows.slice(keep).forEach((r) => { r.hidden = on; });
  hide(true);
  const btn = h("button", { class: "btn small ghost fold-more", type: "button" }, t("나머지 {0}줄 보기", rows.length - keep));
  btn.addEventListener("click", () => {
    const open = rows[keep].hidden;
    hide(!open);
    btn.textContent = open ? t("접기") : t("나머지 {0}줄 보기", rows.length - keep);
  });
  return h("div", { class: "fold-wrap" }, box, btn);
}

/** "3일 전" style age of a unix time. */
export function ago(unix: number): string {
  const s = Math.max(0, Math.floor(Date.now() / 1000) - unix);
  if (s < 60) return t("방금");
  if (s < 3600) return t("{0}분 전", Math.floor(s / 60));
  if (s < 86400) return t("{0}시간 전", Math.floor(s / 3600));
  return t("{0}일 전", Math.floor(s / 86400));
}

/** A long list drawn in parts: `first` entries at once, the next `step` as the end of what is drawn comes near.
 *  Ten thousand rows at once held the window for seconds, again on every click. `box` gets nothing after the
 *  entries. Returns how many are drawn, so a redraw can draw as many again and keep the scroll position. */
export function drawInParts<T>(box: Element, items: readonly T[], make: (item: T) => Node, step: number, first = step): () => number {
  let drawn = 0;
  const more = (count: number) => {
    const part = document.createDocumentFragment();
    for (const end = Math.min(items.length, drawn + count); drawn < end; drawn++) part.append(make(items[drawn]));
    box.append(part);
    const last = box.lastElementChild;
    if (drawn >= items.length || !last) return;
    // `scrollMargin` reaches into the box that scrolls, so the next part is there before the end is
    const near = new IntersectionObserver((seen) => {
      if (!seen.some((e) => e.isIntersecting)) return;
      near.disconnect();
      more(step);
    }, { rootMargin: "800px", scrollMargin: "800px" } as IntersectionObserverInit);
    near.observe(last);
  };
  more(first);
  return () => drawn;
}
