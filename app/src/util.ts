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

export async function copyText(text: string, what = "복사했습니다") {
  try {
    await navigator.clipboard.writeText(text);
    toast(what);
  } catch {
    toast("클립보드에 복사하지 못했습니다", "err");
  }
}

export interface ModalAction {
  label: string;
  kind?: "primary" | "danger" | "ghost";
  /** Return false to keep the dialog open (e.g. validation failed). */
  run?: () => boolean | void | Promise<boolean | void>;
}

/** Show a modal dialog. Resolves with the index of the clicked action (or -1 when dismissed). */
export function modal(title: string, content: Node, actions: ModalAction[], opts: { wide?: boolean } = {}): Promise<number> {
  return new Promise((resolve) => {
    const body = h("div", { class: "modal-body" }, content);
    const footer = h("div", { class: "modal-actions" });
    const box = h("div", { class: `modal ${opts.wide ? "wide" : ""}`, role: "dialog", "aria-modal": "true" }, h("h2", {}, title), body, footer);
    const overlay = h("div", { class: "overlay" }, box);
    const prevFocus = document.activeElement as HTMLElement | null;

    const close = (i: number) => {
      overlay.remove();
      document.removeEventListener("keydown", onKey);
      prevFocus?.focus?.();
      resolve(i);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close(-1);
    };
    document.addEventListener("keydown", onKey);

    actions.forEach((a, i) => {
      const b = h("button", { class: `btn ${a.kind ?? ""}`, type: "button" }, a.label);
      b.addEventListener("click", async () => {
        b.disabled = true;
        try {
          const r = a.run ? await a.run() : undefined;
          if (r === false) b.disabled = false;
          else close(i);
        } catch (e) {
          b.disabled = false;
          toast(String(e), "err");
        }
      });
      footer.append(b);
    });
    document.body.append(overlay);
    (box.querySelector("input, textarea, select, .btn.primary, .btn") as HTMLElement | null)?.focus();
  });
}

export function field(label: string, input: HTMLElement, hint?: string): HTMLElement {
  return h("label", { class: "field" }, h("span", { class: "label" }, label), input, hint ? h("span", { class: "hint" }, hint) : null);
}

export function strengthHint(pw: string): string {
  if (pw.length === 0) return "";
  if (pw.length < 10) return `최소 10자 이상이어야 합니다 (현재 ${pw.length}자)`;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  if (pw.length >= 16 || classes >= 3) return "좋은 비밀번호입니다";
  return "사용 가능하지만, 더 길게 만들면 안전합니다 (문장형 비밀번호를 추천합니다)";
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
