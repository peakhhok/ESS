// Swaps the emoji in everything that is drawn for the matching icon (see icons.ts), so the whole app has one icon style.
// It works on the finished page: the texts and their translations stay as they are, and anything that is not in the
// table (arrows, triangles, dots, other emoji) is left alone.
import { iconEl, ICON_OF } from "./icons";

const marks = Object.keys(ICON_OF).sort((a, b) => b.length - a.length).map((m) => m.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
// a mark may be followed by the "emoji style" selector
const RE = new RegExp(`(?:${marks.join("|")})\\uFE0F?`, "gu");
const TEST = new RegExp(`(?:${marks.join("|")})`, "u");
/** Places where text is data or code, not a label: never touched. */
const SKIP = "option,textarea,input,select,script,style,pre,code,svg,title,[contenteditable=true],[data-noicon],.xterm,.cm-editor,.ic";

function swap(text: Text) {
  const parent = text.parentElement;
  if (!parent || parent.closest(SKIP)) return;
  const s = text.data;
  if (!TEST.test(s)) return;
  const frag = document.createDocumentFragment();
  let last = 0;
  for (const m of s.matchAll(RE)) {
    const at = m.index ?? 0;
    const name = ICON_OF[m[0].replace(/\uFE0F$/u, "")];
    const el = name ? iconEl(name) : null;
    if (!el) continue;
    if (at > last) frag.append(s.slice(last, at));
    frag.append(el);
    last = at + m[0].length;
  }
  if (last === 0) return;
  if (last < s.length) frag.append(s.slice(last));
  text.replaceWith(frag);
}

function scan(root: Node) {
  if (root.nodeType === Node.TEXT_NODE) { swap(root as Text); return; }
  if (root.nodeType !== Node.ELEMENT_NODE) return;
  if ((root as Element).closest(SKIP)) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const found: Text[] = [];
  for (let n = walker.nextNode(); n; n = walker.nextNode()) if (TEST.test((n as Text).data)) found.push(n as Text);
  for (const t of found) swap(t);
}

let started = false;
export function startIcons() {
  if (started) return;
  started = true;
  scan(document.body);
  new MutationObserver((list) => {
    for (const r of list) {
      if (r.type === "characterData") scan(r.target);
      else r.addedNodes.forEach((n) => scan(n));
    }
  }).observe(document.body, { childList: true, subtree: true, characterData: true });
}
