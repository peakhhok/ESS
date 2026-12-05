// A small, safe Markdown renderer for the AI answers. It builds DOM nodes only (never innerHTML),
// so nothing an answer contains can run as script or load anything. Links are shown as text.
import { copyText, h } from "./util";

import { t } from "./i18n";
export interface MdOptions {
  /** Show "터미널에 붙여넣기" under shell code blocks. */
  onPaste?: (code: string) => void;
}

const SHELL = new Set(["", "bash", "sh", "shell", "console", "zsh", "terminal"]);

/** `code`, **bold**, *italic* inside a line. */
function inline(text: string): Node[] {
  const out: Node[] = [];
  const re = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\*[^*\n]+\*)/g;
  let last = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m.index > last) out.push(document.createTextNode(text.slice(last, m.index)));
    const t = m[0];
    if (m[1]) out.push(h("code", { class: "md-code" }, t.slice(1, -1)));
    else if (m[2]) out.push(h("b", {}, t.slice(2, -2)));
    else out.push(h("i", {}, t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(document.createTextNode(text.slice(last)));
  return out;
}

function codeBlock(lang: string, code: string, opts: MdOptions): HTMLElement {
  const run = lang === "ess-run";
  const bar = h("div", { class: "md-bar" }, h("span", { class: run ? "md-run" : "muted" }, run ? t("▶ 서버에서 실행 요청") : lang || t("코드")), h("span", { class: "spacer" }),
    h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText(code, t("복사했습니다")) }, t("복사")));
  if (opts.onPaste && SHELL.has(lang.toLowerCase())) {
    bar.append(h("button", { class: "btn small", type: "button", title: t("터미널에 입력만 해 둡니다 (Enter 는 직접 누르세요)"), onclick: () => opts.onPaste!(code) }, t("터미널에 붙여넣기")));
  }
  return h("div", { class: "md-block" }, bar, h("pre", {}, h("code", {}, code)));
}

/** Render `src` into `into` (replacing what was there). */
export function renderMarkdown(into: HTMLElement, src: string, opts: MdOptions = {}) {
  const lines = src.replace(/\r\n/g, "\n").split("\n");
  const nodes: Node[] = [];
  let para: string[] = [];
  let list: { ordered: boolean; el: HTMLElement } | null = null;
  const flushPara = () => {
    if (!para.length) return;
    const p = h("p", {});
    para.forEach((l, i) => {
      if (i) p.append(h("br", {}));
      p.append(...inline(l));
    });
    nodes.push(p);
    para = [];
  };
  const flushList = () => {
    if (list) nodes.push(list.el);
    list = null;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const fence = /^\s*```\s*([\w+-]*)\s*$/.exec(line);
    if (fence) {
      flushPara();
      flushList();
      const body: string[] = [];
      for (i++; i < lines.length && !/^\s*```\s*$/.test(lines[i]); i++) body.push(lines[i]);
      nodes.push(codeBlock(fence[1], body.join("\n"), opts)); // an unterminated block (still streaming) shows what there is
      continue;
    }
    if (!line.trim()) {
      flushPara();
      flushList();
      continue;
    }
    const head = /^(#{1,4})\s+(.*)$/.exec(line);
    if (head) {
      flushPara();
      flushList();
      nodes.push(h("div", { class: `md-h md-h${head[1].length}` }, ...inline(head[2])));
      continue;
    }
    const item = /^\s*(?:([-*•])|(\d+)[.)])\s+(.*)$/.exec(line);
    if (item) {
      flushPara();
      const ordered = !!item[2];
      if (!list || list.ordered !== ordered) {
        flushList();
        list = { ordered, el: h(ordered ? "ol" : "ul", { class: "md-list" }) };
      }
      list.el.append(h("li", {}, ...inline(item[3])));
      continue;
    }
    if (/^\s*>\s?/.test(line)) {
      flushPara();
      flushList();
      nodes.push(h("blockquote", {}, ...inline(line.replace(/^\s*>\s?/, ""))));
      continue;
    }
    flushList();
    para.push(line);
  }
  flushPara();
  flushList();
  into.replaceChildren(...nodes);
}
