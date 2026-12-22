// Built-in text editor for remote files: a CodeMirror 6 view over the text the backend read through
// SFTP. Loaded on demand (the first "편집"), so the rest of the app does not pay for it.
//
// Nothing is written to this PC: the text lives in memory and goes back to the server on save.

import { Compartment, EditorState, Prec, type Extension, type Text } from "@codemirror/state";
import {
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { StreamLanguage, bracketMatching, indentUnit } from "@codemirror/language";
import { highlightSelectionMatches, searchKeymap } from "@codemirror/search";
import { oneDark } from "@codemirror/theme-one-dark";
import { api, errText, type TextFile } from "./api";
import { fmtBytes } from "./transfers";
import { h, modal, toast } from "./util";

import { t } from "./i18n";
export interface EditorTarget {
  browserId: string;
  serverName: string;
  /** Absolute folder and the file's name inside it. */
  dir: string;
  name: string;
  /** Put the cursor on this line (1-based) after opening, e.g. a content-search hit. */
  line?: number;
  /** Called after a successful save (so the file list can refresh). */
  onSaved?: () => void;
}

/** Discards the open editor without asking (the vault locked, or the server connection is gone). */
let closeNow: (() => void) | null = null;
export const discardEditor = () => closeNow?.();
export const editorOpen = () => closeNow !== null;

// ---- language by file name -------------------------------------------------------------------

type Lang = { label: string; load: () => Promise<Extension> };

const legacy = async (mod: Promise<Record<string, unknown>>, key: string): Promise<Extension> =>
  StreamLanguage.define((await mod)[key] as Parameters<typeof StreamLanguage.define>[0]);

const LANGS: Record<string, Lang> = {
  shell: { label: "Shell", load: () => legacy(import("@codemirror/legacy-modes/mode/shell"), "shell") },
  nginx: { label: "nginx", load: () => legacy(import("@codemirror/legacy-modes/mode/nginx"), "nginx") },
  ini: { label: t("설정 (ini)"), load: () => legacy(import("@codemirror/legacy-modes/mode/properties"), "properties") },
  toml: { label: "TOML", load: () => legacy(import("@codemirror/legacy-modes/mode/toml"), "toml") },
  docker: { label: "Dockerfile", load: () => legacy(import("@codemirror/legacy-modes/mode/dockerfile"), "dockerFile") },
  lua: { label: "Lua", load: () => legacy(import("@codemirror/legacy-modes/mode/lua"), "lua") },
  perl: { label: "Perl", load: () => legacy(import("@codemirror/legacy-modes/mode/perl"), "perl") },
  ruby: { label: "Ruby", load: () => legacy(import("@codemirror/legacy-modes/mode/ruby"), "ruby") },
  go: { label: "Go", load: () => legacy(import("@codemirror/legacy-modes/mode/go"), "go") },
  rust: { label: "Rust", load: () => legacy(import("@codemirror/legacy-modes/mode/rust"), "rust") },
  c: { label: "C", load: () => legacy(import("@codemirror/legacy-modes/mode/clike"), "c") },
  cpp: { label: "C++", load: () => legacy(import("@codemirror/legacy-modes/mode/clike"), "cpp") },
  java: { label: "Java", load: () => legacy(import("@codemirror/legacy-modes/mode/clike"), "java") },
  diff: { label: "diff", load: () => legacy(import("@codemirror/legacy-modes/mode/diff"), "diff") },
  powershell: { label: "PowerShell", load: () => legacy(import("@codemirror/legacy-modes/mode/powershell"), "powerShell") },
  json: { label: "JSON", load: async () => (await import("@codemirror/lang-json")).json() },
  js: { label: "JavaScript", load: async () => (await import("@codemirror/lang-javascript")).javascript() },
  ts: { label: "TypeScript", load: async () => (await import("@codemirror/lang-javascript")).javascript({ typescript: true }) },
  html: { label: "HTML", load: async () => (await import("@codemirror/lang-html")).html() },
  css: { label: "CSS", load: async () => (await import("@codemirror/lang-css")).css() },
  xml: { label: "XML", load: async () => (await import("@codemirror/lang-xml")).xml() },
  md: { label: "Markdown", load: async () => (await import("@codemirror/lang-markdown")).markdown() },
  python: { label: "Python", load: async () => (await import("@codemirror/lang-python")).python() },
  sql: { label: "SQL", load: async () => (await import("@codemirror/lang-sql")).sql() },
  yaml: { label: "YAML", load: async () => (await import("@codemirror/lang-yaml")).yaml() },
};

const BY_EXT: Record<string, string> = {
  sh: "shell", bash: "shell", zsh: "shell", ksh: "shell", env: "shell",
  conf: "ini", cfg: "ini", ini: "ini", cnf: "ini", properties: "ini", service: "ini", timer: "ini", socket: "ini", desktop: "ini", repo: "ini",
  toml: "toml", dockerfile: "docker", lua: "lua", pl: "perl", pm: "perl", rb: "ruby", go: "go", rs: "rust",
  c: "c", h: "c", cpp: "cpp", cc: "cpp", hpp: "cpp", java: "java", diff: "diff", patch: "diff", ps1: "powershell",
  json: "json", jsonc: "json", js: "js", mjs: "js", cjs: "js", jsx: "js", ts: "ts", tsx: "ts",
  html: "html", htm: "html", css: "css", xml: "xml", svg: "xml", xsd: "xml", md: "md", markdown: "md",
  py: "python", sql: "sql", yml: "yaml", yaml: "yaml",
};

const BY_NAME: Record<string, string> = {
  ".bashrc": "shell", ".bash_profile": "shell", ".profile": "shell", ".zshrc": "shell", ".bash_aliases": "shell", ".bash_logout": "shell",
  ".zprofile": "shell", "crontab": "shell", "dockerfile": "docker", "sshd_config": "ini", "ssh_config": "ini", "environment": "ini",
  "nginx.conf": "nginx", "sudoers": "ini", "fstab": "ini", "my.cnf": "ini",
};

const SHEBANG: [RegExp, string][] = [
  [/^#!.*\b(ba|z|k|da|a)?sh\b/, "shell"],
  [/^#!.*\bpython/, "python"],
  [/^#!.*\bnode\b/, "js"],
  [/^#!.*\bperl\b/, "perl"],
  [/^#!.*\bruby\b/, "ruby"],
];

/** Which language to colour a file as (by name, folder, or the `#!` line), or null for plain text. */
export function languageKey(dir: string, name: string, text: string): string | null {
  const lower = name.toLowerCase();
  if (lower.endsWith(".conf") && /nginx/i.test(dir)) return "nginx";
  if (BY_NAME[lower]) return BY_NAME[lower];
  if (lower.startsWith("dockerfile")) return "docker";
  const dot = lower.lastIndexOf(".");
  if (dot > 0 && BY_EXT[lower.slice(dot + 1)]) return BY_EXT[lower.slice(dot + 1)];
  const first = text.slice(0, 200).split("\n", 1)[0];
  for (const [re, key] of SHEBANG) if (re.test(first)) return key;
  return null;
}

/** Indentation the file already uses (a tab, or its smallest space step); two spaces when unknown. */
export function detectIndent(text: string): string {
  let min = 0;
  let lines = 0;
  for (const ln of text.split("\n", 400)) {
    if (ln.startsWith("\t")) return "\t";
    const m = /^( +)\S/.exec(ln);
    if (m && lines++ < 200) min = min === 0 ? m[1].length : Math.min(min, m[1].length);
  }
  return min >= 2 && min <= 8 ? " ".repeat(min) : "  ";
}

// ---- the editor window -----------------------------------------------------------------------

const pref = (key: string, fallback: boolean): boolean => {
  try {
    const v = localStorage.getItem(key);
    return v === null ? fallback : v === "1";
  } catch {
    return fallback;
  }
};
const setPref = (key: string, on: boolean) => {
  try { localStorage.setItem(key, on ? "1" : "0"); } catch { /* not saved */ }
};

const theme = EditorView.theme(
  {
    "&": { height: "100%", backgroundColor: "var(--ed-bg, #0d1424)", color: "var(--text)", fontSize: "13.5px" },
    ".cm-scroller": { fontFamily: 'Consolas, "Cascadia Mono", "D2Coding", ui-monospace, monospace', lineHeight: "1.55" },
    ".cm-gutters": { backgroundColor: "var(--ed-gutter, #0b1020)", color: "var(--muted)", border: "none" },
    ".cm-content": { caretColor: "var(--text)" },
    ".cm-cursor": { borderLeftColor: "var(--text)" },
    ".cm-activeLine": { backgroundColor: "var(--ed-line, #13203a)" },
    ".cm-activeLineGutter": { backgroundColor: "var(--ed-line, #13203a)", color: "var(--text)" },
    "&.cm-focused": { outline: "none" },
    ".cm-panels": { backgroundColor: "var(--panel-2)", color: "var(--text)" },
    ".cm-panels input, .cm-panels button": { fontSize: "12px" },
  },
  { dark: true },
);

/** Opens the editor on a file. Resolves when it is closed. */
export async function openEditor(tgt: EditorTarget): Promise<void> {
  if (closeNow) {
    toast(t("이미 열려 있는 편집기를 먼저 닫아 주세요"), "err");
    return;
  }
  let file: TextFile;
  try {
    file = await api.browserReadText(tgt.browserId, tgt.dir, tgt.name);
  } catch (e) {
    toast(errText(e), "err");
    return;
  }

  return new Promise<void>((resolve) => {
    let seen = { size: file.size, mtime: file.mtime };
    let view: EditorView;
    let saved: Text;
    let saving = false;
    let finished = false;
    let backup = pref("ess.edit.backup", true);

    const wrapC = new Compartment();
    const langC = new Compartment();
    const roC = new Compartment();
    const dirty = () => !view.state.doc.eq(saved);

    // -- chrome
    const title = h("div", { class: "ed-title", title: `${tgt.dir === "/" ? "" : tgt.dir}/${tgt.name}` },
      h("b", {}, tgt.name), h("span", { class: "muted" }, `  ${tgt.serverName} · ${tgt.dir}`));
    const mark = h("span", { class: "ed-dirty hidden", title: t("저장하지 않은 변경이 있습니다") }, t("● 수정됨"));
    const saveBtn = h("button", { class: "btn small primary", title: t("저장 (Ctrl+S)"), onclick: () => void save(false) }, t("저장"));
    const closeBtn = h("button", { class: "btn small ghost", title: t("닫기 (Esc)"), onclick: () => void requestClose() }, t("닫기"));
    const backupBox = h("input", { type: "checkbox", id: "ed-backup" });
    backupBox.checked = backup;
    backupBox.addEventListener("change", () => { backup = backupBox.checked; setPref("ess.edit.backup", backup); });
    const wrapBox = h("input", { type: "checkbox", id: "ed-wrap" });
    wrapBox.checked = pref("ess.edit.wrap", true);
    wrapBox.addEventListener("change", () => {
      setPref("ess.edit.wrap", wrapBox.checked);
      view.dispatch({ effects: wrapC.reconfigure(wrapBox.checked ? EditorView.lineWrapping : []) });
    });
    const head = h("div", { class: "ed-head" }, title, mark,
      h("label", { class: "ed-opt", title: t("저장하기 전 내용을 같은 폴더에 '이름.ess-bak'으로 한 벌 남깁니다") }, backupBox, t("백업(.ess-bak)")),
      h("label", { class: "ed-opt" }, wrapBox, t("줄바꿈")),
      saveBtn, closeBtn);

    const notices = h("div", { class: "ed-notices" });
    if (file.readonly) notices.append(h("div", { class: "callout warn" }, t("이 파일은 쓰기 권한이 없어 읽기 전용으로 열었습니다. 저장할 수 없습니다.")));
    if (file.mixed_eol) notices.append(h("div", { class: "callout warn" }, t("줄바꿈 방식이 섞여 있습니다. 저장하면 모두 LF(리눅스 방식)로 통일됩니다.")));

    const foot = h("div", { class: "ed-foot muted" });
    const status = () => {
      const sel = view.state.selection.main;
      const ln = view.state.doc.lineAt(sel.head);
      foot.textContent = t("줄 {0}, 열 {1}  ·  {2}줄  ·  {3}  ·  UTF-8 {4}  ·  {5}{6}", ln.number, sel.head - ln.from + 1, view.state.doc.lines, fmtBytes(seen.size), file.crlf ? "· CRLF" : "· LF", langLabel, file.readonly ? t("  ·  읽기 전용") : "");
    };
    let langLabel = t("일반 텍스트");

    const host = h("div", { class: "ed-host" });
    const box = h("div", { class: "editor", role: "dialog", "aria-modal": "true" }, head, notices, host, foot);
    const overlay = h("div", { class: "overlay editor-overlay" }, box);

    // -- behaviour
    const refreshMark = () => {
      mark.classList.toggle("hidden", !dirty());
      saveBtn.disabled = saving || file.readonly;
    };

    const finish = () => {
      if (finished) return;
      finished = true;
      closeNow = null;
      view.destroy();
      overlay.remove();
      resolve();
    };

    async function requestClose() {
      if (!dirty() || file.readonly) return finish();
      const c = await modal(t("저장하지 않은 변경"), h("p", { style: "margin-top:0" }, t("'{0}'에 저장하지 않은 변경이 있습니다.", tgt.name)), [
        { label: t("계속 편집"), kind: "ghost" },
        { label: t("버리고 닫기"), kind: "danger" },
        { label: t("저장 후 닫기"), kind: "primary" },
      ]);
      if (c === 1) finish();
      else if (c === 2 && (await save(false))) finish();
    }

    /** Returns true when the text is on the server now. */
    async function save(force: boolean): Promise<boolean> {
      if (saving || file.readonly || finished) return false;
      saving = true;
      refreshMark();
      try {
        const text = view.state.doc.toString();
        const r = await api.browserWriteText(tgt.browserId, tgt.dir, tgt.name, text, seen, file.crlf, force, backup);
        if (r.conflict) {
          saving = false;
          refreshMark();
          return await resolveConflict();
        }
        seen = { size: r.size, mtime: r.mtime };
        saved = view.state.doc;
        toast(r.backup ? t("저장했습니다 (이전 내용: {0})", r.backup) : t("저장했습니다"));
        tgt.onSaved?.();
        status();
        return true;
      } catch (e) {
        toast(errText(e), "err");
        return false;
      } finally {
        saving = false;
        refreshMark();
      }
    }

    /** The file changed on the server after it was opened. */
    async function resolveConflict(): Promise<boolean> {
      const c = await modal(t("서버의 파일이 바뀌었습니다"),
        h("div", {},
          h("p", { style: "margin-top:0" }, t("이 파일을 연 뒤에 다른 곳에서 내용이 바뀌었습니다. 그대로 저장하면 그 변경이 사라집니다.")),
          h("div", { class: "callout warn" }, t("'다시 불러오기'는 지금 편집한 내용을 버리고 서버의 최신 내용을 엽니다. 편집한 내용을 남기고 싶으면 '취소'한 뒤 복사해 두세요."))),
        [
          { label: t("취소"), kind: "ghost" },
          { label: t("다시 불러오기"), kind: "danger" },
          { label: t("덮어쓰기"), kind: "primary" },
        ]);
      if (c === 2) return await save(true);
      if (c === 1) {
        try {
          const fresh = await api.browserReadText(tgt.browserId, tgt.dir, tgt.name);
          file = fresh;
          seen = { size: fresh.size, mtime: fresh.mtime };
          view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: fresh.content } });
          saved = view.state.doc;
          view.dispatch({ effects: roC.reconfigure(EditorState.readOnly.of(fresh.readonly)) });
          status();
        } catch (e) {
          toast(errText(e), "err");
        }
      }
      return false;
    }

    saved = EditorState.create({ doc: file.content }).doc;
    view = new EditorView({
      parent: host,
      state: EditorState.create({
        doc: file.content,
        extensions: [
          lineNumbers(),
          highlightActiveLineGutter(),
          highlightSpecialChars(),
          history(),
          drawSelection(),
          highlightActiveLine(),
          bracketMatching(),
          highlightSelectionMatches(),
          indentUnit.of(detectIndent(file.content)),
          oneDark,
          Prec.highest(theme), // our colours over One Dark's background
          wrapC.of(wrapBox.checked ? EditorView.lineWrapping : []),
          langC.of([]),
          roC.of(EditorState.readOnly.of(file.readonly)),
          keymap.of([
            { key: "Mod-s", preventDefault: true, run: () => { void save(false); return true; } },
            ...searchKeymap,
            ...historyKeymap,
            indentWithTab,
            ...defaultKeymap,
          ]),
          EditorView.updateListener.of((u) => {
            if (u.docChanged) refreshMark();
            if (u.docChanged || u.selectionSet) status();
          }),
        ],
      }),
    });

    // Esc closes the editor — unless it is what closes the search box (CodeMirror's own Esc handling runs
    // first and removes the box, so whether it was open is noted before that, in the capture phase).
    let searchWasOpen = false;
    overlay.addEventListener("keydown", (e) => { searchWasOpen = e.key === "Escape" && !!host.querySelector(".cm-search"); }, true);
    overlay.addEventListener("keydown", (e) => {
      // Ctrl+S also works when the focus is on a button or checkbox in the header.
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && !e.defaultPrevented) {
        e.preventDefault();
        void save(false);
        return;
      }
      if (e.key === "Escape" && !searchWasOpen) {
        e.preventDefault();
        // Later: a dialog opened right now would receive this same Esc and close itself at once.
        setTimeout(() => void requestClose(), 0);
      }
    });
    // A click on the dark backdrop must not close it: unsaved text is too easy to lose.
    closeNow = finish;
    document.body.append(overlay);
    refreshMark();
    status();

    // Colours arrive a moment later (the language pack loads on demand).
    const key = languageKey(tgt.dir, tgt.name, file.content);
    if (key) {
      void LANGS[key].load().then((ext) => {
        if (finished) return;
        langLabel = LANGS[key].label;
        view.dispatch({ effects: langC.reconfigure(ext) });
        status();
      }).catch(() => { /* plain text is fine */ });
    }

    // Go to the line a search hit pointed at.
    if (tgt.line && tgt.line >= 1) {
      const ln = view.state.doc.line(Math.min(tgt.line, view.state.doc.lines));
      view.dispatch({ selection: { anchor: ln.from }, effects: EditorView.scrollIntoView(ln.from, { y: "center" }) });
    }
    view.focus();
  });
}
