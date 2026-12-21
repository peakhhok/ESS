// The strip under a switch console: explains the Cisco command being typed (same look as the Linux helper).
//
// Like helper.ts it reads the terminal screen, not the keystrokes: the cursor line is cut at the cursor, the prompt
// (`Switch#`, `Switch(config-if)#` …) tells the mode, and the rest is what is being typed. Clicking an entry types
// text into the terminal; Enter is never pressed for the person.
import { addHelperGrip } from "./helpersize";
import { analyze, holeHint, insertText, MODE_NAME, parsePrompt, recipeList, specialNote, startList, tagsFor, TAGS, type Mode, type Recipe } from "./cisco-help";
import { helperEnabled, setHelperEnabled } from "./helper";
import { h } from "./util";
import { t } from "./i18n";

/** The part of an xterm `Terminal` that is read. */
interface TermLike {
  buffer: { active: {
    baseY: number; cursorY: number; cursorX: number;
    getLine(y: number): { isWrapped: boolean; translateToString(trimRight?: boolean, start?: number, end?: number): string } | undefined;
  } };
}

/** The line the cursor is on, cut at the cursor (a line that wrapped is joined with the lines above it). */
export function cursorLine(term: TermLike): string | null {
  const buf = term.buffer.active;
  let y = buf.baseY + buf.cursorY;
  let line = buf.getLine(y);
  if (!line) return null;
  let text = line.translateToString(false, 0, buf.cursorX);
  let guard = 0;
  while (line.isWrapped && y > 0 && guard++ < 8) {
    y--;
    line = buf.getLine(y);
    if (!line) break;
    text = line.translateToString(false) + text;
  }
  return text;
}

export interface CiscoHelperUi {
  el: HTMLElement;
  schedule(term: TermLike | null): void;
  refresh(): void;
}

const MODE_HINT: Record<Mode, () => string> = {
  U: () => t("먼저 enable 을 입력해 관리자 모드(#)로 들어가세요. 설정은 거기서 바꿉니다"),
  P: () => t("설정을 바꾸려면 configure terminal (conf t). 바꾼 뒤에는 꼭 저장하세요 (copy running-config startup-config)"),
  C: () => t("앞에 no 를 붙이면 설정을 되돌립니다 · do 로 show 같은 명령을 여기서 실행 · end 로 빠져나가기"),
  I: () => t("지금 고른 포트에 적용됩니다. no shutdown 으로 켜고, end 로 빠져나가세요"),
  V: () => t("지금 만들거나 고른 VLAN 의 설정입니다"),
  L: () => t("콘솔/원격 접속 라인의 설정입니다"),
  R: () => t("라우팅 프로토콜 설정입니다"),
  X: () => t("하위 설정 모드입니다. exit 로 한 단계, end 로 모두 빠져나갑니다"),
};

export function createCiscoHelper(insert: (text: string) => void): CiscoHelperUi {
  const head = h("div", { class: "hp-head" });
  const note = h("div", { class: "hp-note muted" });
  const tagsEl = h("div", { class: "hp-tags" });
  const list = h("div", { class: "hp-list" });
  const moreEl = h("span", { class: "hp-more muted" });
  const close = h("button", { class: "hp-x", title: t("도우미 끄기 (설정에서 다시 켤 수 있어요)"), onclick: () => setHelperEnabled(false) }, "✕");
  const el = h("div", { class: "helper cisco-helper" }, h("div", { class: "hp-top" }, head, moreEl, close), note, tagsEl, list);
  addHelperGrip(el);
  tagsEl.addEventListener("wheel", (e) => { tagsEl.scrollLeft += e.deltaY; e.preventDefault(); }, { passive: false });

  let term: TermLike | null = null;
  let raf = 0;
  let sig = "";
  /** The tag picked on the empty prompt: null = recommended, "순서" = the step lists. */
  let picked: string | null = null;
  let openRecipe: string | null = null;

  const item = (key: HTMLElement | string, desc: string, text: string | null, title?: string): HTMLElement =>
    text === null
      ? h("div", { class: "hp-item static", title: title ?? desc }, h("code", { class: "hp-k hole" }, key), h("span", { class: "hp-d" }, desc))
      : h("button", {
        class: "hp-item",
        title: title ?? desc,
        // a click here must not take the keyboard away from the terminal
        onmousedown: (e: Event) => e.preventDefault(),
        onclick: () => insert(text),
      }, h("code", { class: "hp-k" }, key), h("span", { class: "hp-d" }, desc));

  const chip = (label: string, value: string | null): HTMLElement => h("button", {
    class: `hp-chip${picked === value ? " on" : ""}`,
    onmousedown: (e: Event) => e.preventDefault(),
    onclick: () => { picked = value; openRecipe = null; sig = ""; render(); },
  }, label);

  function renderRecipes() {
    head.append(h("b", {}, t("작업 순서")), h("span", { class: "muted" }, t(" — 줄을 누르면 터미널에 입력됩니다 (Enter 는 직접)")));
    const open = openRecipe ? recipeList().find((r: Recipe) => r.id === openRecipe) : null;
    if (!open) {
      note.textContent = t("자주 하는 작업을 순서대로 보여 줍니다. 이름·번호는 환경에 맞게 바꿔 입력하세요");
      for (const r of recipeList()) {
        list.append(h("button", { class: "hp-item", onmousedown: (e: Event) => e.preventDefault(), onclick: () => { openRecipe = r.id; sig = ""; render(); } },
          h("code", { class: "hp-k" }, "▸"), h("span", { class: "hp-d" }, `${r.title}  (${t("{0}단계", r.steps.length)})`)));
      }
      return;
    }
    note.textContent = open.title;
    list.append(h("button", { class: "hp-item", onmousedown: (e: Event) => e.preventDefault(), onclick: () => { openRecipe = null; sig = ""; render(); } },
      h("code", { class: "hp-k" }, "←"), h("span", { class: "hp-d" }, t("다른 작업 고르기"))));
    open.steps.forEach((s, i) => {
      const where = s.mode === "U" ? ">" : s.mode === "P" ? "#" : s.mode === "C" ? "(config)#" : s.mode === "I" ? "(config-if)#" : s.mode === "V" ? "(config-vlan)#" : s.mode === "L" ? "(config-line)#" : "(config-router)#";
      list.append(item(`${i + 1}. ${s.line}`, `${s.note}  [${where}]`, s.line, `${s.line}\n${s.note}`));
    });
  }

  function render() {
    raf = 0;
    const line = term ? cursorLine(term) : null;
    const pr = line === null ? null : parsePrompt(line);
    const help = pr ? analyze(pr.mode, pr.rest) : null;
    const special = line !== null && !pr ? specialNote(line) : null;
    const s = JSON.stringify([pr?.mode ?? "", help ? JSON.stringify(help) : "", special ?? "", line !== null && !pr ? line.trim() === "" : "", picked, openRecipe]);
    if (s === sig) return;
    sig = s;
    list.replaceChildren();
    list.scrollTop = 0;
    note.textContent = "";
    note.classList.remove("lack");
    moreEl.textContent = "";
    head.replaceChildren();
    tagsEl.replaceChildren();
    const start = !!pr && !!help && help.kind === "start";
    el.classList.toggle("with-tags", start);

    if (!pr || !help) {
      head.append(h("b", {}, t("스위치 도우미")));
      note.textContent = special ?? t("Enter 를 눌러 프롬프트(Switch> 또는 Switch#)가 나오게 하세요. 부팅 중이면 잠시 기다립니다");
      return;
    }
    const mode = pr.mode;
    switch (help.kind) {
      case "start": {
        head.append(h("b", {}, MODE_NAME[mode]()));
        tagsEl.append(chip(t("추천"), null), ...tagsFor(mode).map((x) => chip(t(x), x)), chip(t("순서"), "순서"));
        if (picked === "순서") { head.replaceChildren(); renderRecipes(); break; }
        const tag = picked && (TAGS as string[]).includes(picked) ? picked : null;
        const items = startList(mode, tag as typeof TAGS[number] | null);
        if (tag) head.append(h("span", { class: "muted" }, ` #${t(tag)} ${t("{0}개", items.length)}`));
        head.append(h("span", { class: "muted" }, ` — ${MODE_HINT[mode]()}`));
        for (const e of items) list.append(item(e.cmd, e.d, insertText(e), `${e.cmd}\n${e.d}`));
        break;
      }
      case "next": {
        head.append(h("b", {}, MODE_NAME[mode]()));
        const typed = [...help.typed, help.cur].filter(Boolean).join(" ");
        if (typed) head.append(h("span", { class: "muted" }, ` — ${typed}`));
        if (help.done) {
          head.replaceChildren(h("b", {}, help.done.cmd), h("span", { class: "muted" }, ` — ${help.done.d}`));
          note.textContent = t("값을 모두 입력했습니다. Enter 로 실행합니다");
          break;
        }
        note.textContent = help.hole ? holeHint(help.hole) : help.negated ? t("no — 설정을 되돌립니다") : help.viaDo ? t("do — 관리자 모드 명령을 설정 모드에서 실행합니다") : t("눌러서 이어 쓰기 — 줄여 써도(sh ip int br) 장비가 알아듣습니다. ? 를 입력하면 장비가 직접 도움말을 보여 줍니다");
        for (const n of help.items) {
          const key = n.hole ? n.word : h("span", {}, h("b", {}, n.word.slice(0, help.cur.length)), n.word.slice(help.cur.length));
          list.append(item(key, n.d, n.hole ? null : n.insert, `${n.word}\n${n.d}`));
        }
        if (help.more > 0) moreEl.textContent = t("…외 {0}개 (더 입력하면 줄어듭니다)", help.more);
        break;
      }
      case "pipe": {
        head.append(h("b", {}, "|"), h("span", { class: "muted" }, t(" — 결과에서 줄 골라 보기")));
        note.textContent = t("긴 결과에서 필요한 줄만 거릅니다");
        for (const [p, d] of help.items) list.append(item(p, d, "\x7f".repeat(help.cur.length) + p.split(" ")[0] + (p.includes(" ") ? " " : ""), `${p}\n${d}`));
        break;
      }
      case "note":
        head.append(h("b", {}, MODE_NAME[mode]()));
        note.textContent = help.text;
        break;
      case "unknown":
        head.append(h("b", {}, `“${help.typed}”`), h("span", { class: "muted" }, t(" — 이 모드에서 알 수 없는 명령입니다")));
        note.textContent = mode === "U" ? t("사용자 모드(>)에서는 보기 명령만 됩니다. enable 로 관리자 모드(#)에 들어가세요") : t("줄 끝에 ? 를 입력하면 장비가 가능한 명령을 알려 줍니다. 설정 모드 안인지(config) 확인하세요");
        break;
      case "idle":
        head.append(h("b", {}, t("스위치 도우미")));
        break;
    }
  }

  function schedule(t2: TermLike | null) {
    term = t2;
    if (!helperEnabled()) return;
    if (raf === 0) raf = requestAnimationFrame(render);
  }

  return { el, schedule, refresh: () => { sig = ""; schedule(term); } };
}
