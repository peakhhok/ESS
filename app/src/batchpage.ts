// 📜 일괄 작업: send files to, run a command or script on, and bring files back from many servers at once.
// Left: the servers (tick the ones to work on). Right: first pick ONE kind of work — 파일 보내기, 명령 실행, 파일 가져오기,
// 스크립트 작업 (upload, run, bring the results back, delete) or 일괄 회전 — then fill in that one form. All but 회전 work
// as administrator (root), so they take only servers whose account can use `sudo`: each is asked when it is ticked.
// While it runs, one row per server shows its state; afterwards the table can be grouped by identical output. Fetched files are saved on this PC under
// `일괄실행/날짜-시간/서버이름/…` (the folder is chosen in a native dialog); nothing is kept in the page.

import { bgEnd, bgSet, bgStart } from "./bgtasks";
import { api, errText, events, type BatchJob, type BatchServerResult, type LoginCheckRow, type BatchStaged, type Overview, type RotateItem, type Server, type SshdAdmin } from "./api";
import { clear, fmtDate, h, modal, toast } from "./util";
import { t } from "./i18n";

type Task = "send" | "run" | "get" | "script" | "rotate";

interface Form {
  /** The kind of work picked on the first screen (`null` = still choosing). */
  task: Task | null;
  send: { on: boolean; files: BatchStaged[]; dest: string; ifExists: "skip" | "backup" | "overwrite"; mode: string; owner: string };
  run: { on: boolean; command: string; cwd: string; minutes: number };
  get: { on: boolean; paths: string };
  /** 스크립트 작업: a script of this PC, run in a temporary folder of the server that is removed afterwards. */
  script: { on: boolean; script: BatchStaged | null; helpers: BatchStaged[]; collect: boolean; paths: string; minutes: number };
  /** 일괄 회전: which kinds are listed, what was ticked, and what the servers have (cached per server). */
  rotate: { keys: boolean; passwords: boolean; sel: Set<string>; cache: Map<string, RotateItem[]>; loading: boolean; error: string; dueFirst: boolean };
  canary: boolean;
  stopOnFail: boolean;
}

const form: Form = {
  task: null,
  send: { on: false, files: [], dest: "", ifExists: "skip", mode: "", owner: "" },
  run: { on: false, command: "", cwd: "", minutes: 5 },
  get: { on: false, paths: "" },
  script: { on: false, script: null, helpers: [], collect: true, paths: "", minutes: 10 },
  rotate: { keys: true, passwords: true, sel: new Set(), cache: new Map(), loading: false, error: "", dueFirst: false },
  canary: true,
  stopOnFail: false,
};

interface Run {
  id: string;
  rows: Map<string, BatchServerResult>;
  order: string[];
  finished: boolean;
  stopped: boolean;
  /** The first server is done and the page waits for "continue" (its outcome). */
  canary: { ok: boolean } | null;
  folder: string | null;
  summary: string;
  startedAt: number;
  group: boolean;
  open: Set<string>;
  outputs: Map<string, string>;
}

let run: Run | null = null;
/** Servers that could not be logged in to in the last check (shown with a red mark; cleared when unticked). */
let failures = new Map<string, LoginCheckRow>();
let checking = false;
let picked: Set<string> | null = null;
let filter = "";
let repaintRight: (() => void) | null = null;
let listening = false;

/** Whether the account a server is reached with can act as administrator (asked when it is ticked). */
type Sudo = { state: "checking" | "ok" | "password" | "no" | "error"; why: string };
const sudo = new Map<string, Sudo>();
const sudoQueue: string[] = [];
let sudoRunning = 0;
const needsSudo = () => form.task !== null && form.task !== "rotate";

function sudoOf(a: SshdAdmin): Sudo {
  if (a === "root" || a === "sudo") return { state: "ok", why: "" };
  if (a === "need_password" || a === "wrong_password") return { state: "password", why: "" };
  if (a === "no_sudo") return { state: "no", why: "" };
  return { state: "error", why: typeof a === "object" ? a.failed : a };
}

/** The start button and the list follow what is known (the form stays as it is). */
function sudoChanged() {
  if (run) return;
  if (needsSudo()) for (const id of picked ?? []) checkSudo(id); // one whose answer was dropped is asked again
  repaintLeft?.();
  refreshStart();
}

// a password was kept or changed somewhere: ask again where it was not settled
window.addEventListener("ess-creds-changed", () => {
  for (const [id, x] of [...sudo]) if (x.state === "password" || x.state === "error") sudo.delete(id);
  if (document.querySelector(".bt-page")) sudoChanged();
});

function checkSudo(id: string) {
  if (sudo.has(id)) return;
  sudo.set(id, { state: "checking", why: "" });
  sudoQueue.push(id);
  pumpSudo();
}

function pumpSudo() {
  while (sudoRunning < 6 && sudoQueue.length) {
    const id = sudoQueue.shift()!;
    sudoRunning++;
    void api.batchAdminCheck(id, null)
      .then((a) => void sudo.set(id, sudoOf(a)))
      .catch((e) => void sudo.set(id, { state: "error", why: errText(e) }))
      .finally(() => { sudoRunning--; pumpSudo(); sudoChanged(); });
  }
}

async function askSudo(server: Server) {
  const input = h("input", { type: "password", id: "bt-sudo-pw", autocomplete: "off" }) as HTMLInputElement;
  const i = await modal(t("sudo 비밀번호"), h("div", {},
    h("p", {}, t("{0} 서버의 sudo 비밀번호를 넣으세요. 서버가 받아들이면 이 서버의 sudo 비밀번호로 암호화해 보관합니다.", server.name)), input),
    [{ label: t("취소"), kind: "ghost" }, { label: t("확인"), kind: "primary" }]);
  const pw = input.value;
  input.value = "";
  if (i !== 1 || !pw) return;
  sudo.set(server.id, { state: "checking", why: "" });
  sudoChanged();
  try {
    const next = sudoOf(await api.batchAdminCheck(server.id, pw));
    // the password is kept now: the other pages ask this server again
    if (next.state === "ok") window.dispatchEvent(new Event("ess-creds-changed"));
    sudo.set(server.id, next);
    if (next.state === "password") toast(t("{0}: sudo 비밀번호가 맞지 않습니다", server.name), "err");
  } catch (e) {
    sudo.set(server.id, { state: "error", why: errText(e) });
  }
  sudoChanged();
}

/** The ticked servers this task can work on. */
const targets = () => [...(picked ?? [])].filter((id) => !needsSudo() || sudo.get(id)?.state === "ok");

/** The start button: whether it can be pressed, and what it says. */
function startState(): [boolean, string] {
  if (checking) return [false, t("접속 확인 중…")];
  if (form.task === "rotate") {
    const n = rotateTicked().length;
    return n ? [true, t("선택한 {0}개 회전…", n)] : [false, t("회전할 항목을 고르세요")];
  }
  const states = [...(picked ?? [])].map((id) => sudo.get(id)?.state);
  if (states.some((x) => x === undefined || x === "checking")) return [false, t("sudo 확인 중…")];
  if (states.includes("password")) return [false, t("sudo 비밀번호를 넣거나 체크를 푸세요")];
  if (states.includes("error")) return [false, t("확인하지 못한 서버의 체크를 푸세요")];
  const n = targets().length;
  return n ? [true, t("선택한 {0}대에서 시작…", n)] : [false, t("왼쪽에서 서버를 고르세요")];
}

const pathLines = (text: string) => text.split("\n").map((l) => l.trim()).filter(Boolean);

const DONE = new Set(["ok", "failed", "error", "skipped", "stopped"]);
const STATE_TEXT: Record<string, string> = { waiting: "대기", running: "진행 중", ok: "성공", failed: "실패", error: "실행 못 함", skipped: "건너뜀", stopped: "중지됨" };

const sizeText = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);
const stampNow = () => {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
};

function listen() {
  if (listening) return;
  listening = true;
  void events.onBatchProgress((p) => {
    if (!run || run.id !== p.batch_id) return;
    run.rows.set(p.result.server_id, p.result);
    bgSet(`batch:${run.id}`, (run.rows.size / Math.max(1, run.order.length)) * 100);
    repaintRight?.();
  });
  void events.onBatchCanary((p) => {
    if (!run || run.id !== p.batch_id) return;
    run.canary = { ok: p.ok };
    repaintRight?.();
  });
  void events.onBatchFinished((p) => {
    if (!run || run.id !== p.batch_id) return;
    run.finished = true;
    bgEnd(`batch:${run.id}`);
    run.stopped = p.stopped;
    run.canary = null;
    void api.batchState(p.batch_id).then((s) => {
      if (!run || run.id !== p.batch_id) return;
      run.folder = s.folder;
      for (const r of s.results) run.rows.set(r.server_id, r);
      repaintRight?.();
    }).catch(() => repaintRight?.());
  });
}

/** What the job would do, in words (for the confirmation). */
function whatLines(): string[] {
  const out: string[] = [];
  if (form.task === "rotate") {
    const its = rotateTicked();
    return [t("🔄 키 {0}개 · 비밀번호 {1}개를 새 값으로 바꿉니다", its.filter((i) => i.kind === "key").length, its.filter((i) => i.kind === "password").length)];
  }
  if (form.send.on) out.push(t("📤 파일 {0}개를 {1} 에 보냅니다", form.send.files.length, form.send.dest.trim()));
  if (form.run.on) out.push(t("▶ 명령을 실행합니다"));
  if (form.get.on) out.push(t("📥 파일을 가져옵니다"));
  if (form.script.on) {
    out.push(t("📜 스크립트를 올려 실행합니다"));
    if (form.script.collect || pathLines(form.script.paths).length) out.push(t("📥 결과 파일을 가져옵니다"));
    out.push(t("🧹 올린 파일과 임시 폴더를 지웁니다"));
  }
  return out;
}

function validate(): string | null {
  if (form.task === "rotate") return rotateTicked().length ? null : t("회전할 항목을 하나 이상 고르세요.");
  if (!form.send.on && !form.run.on && !form.get.on && !form.script.on) return t("먼저 할 일을 고르세요.");
  if (form.send.on) {
    if (!form.send.files.length) return t("보낼 파일을 고르세요.");
    if (!form.send.dest.trim().startsWith("/")) return t("받는 폴더는 서버의 절대 경로(/로 시작)로 적으세요. 예: /opt/chk");
  }
  if (form.run.on) {
    if (!form.run.command.trim()) return t("실행할 명령을 적으세요.");
    if (form.run.cwd.trim() && !form.run.cwd.trim().startsWith("/")) return t("실행 위치는 서버의 절대 경로(/로 시작)로 적으세요.");
  }
  if (form.get.on && !pathLines(form.get.paths).length) return t("가져올 파일 경로를 적으세요.");
  if (form.script.on && !form.script.script) return t("실행할 스크립트 파일을 고르세요.");
  return null;
}

function buildJob(servers: string[]): BatchJob {
  const r = form.run;
  const sc = form.script;
  return {
    servers,
    command: r.on ? r.command : null,
    script_id: sc.on ? sc.script?.id ?? null : null,
    helper_ids: sc.on ? sc.helpers.map((x) => x.id) : [],
    cwd: (r.on && r.cwd.trim()) || null,
    timeout_secs: Math.max(1, Math.round((sc.on ? sc.minutes : r.minutes) * 60)),
    admin: true,
    sudo_password: null,
    collect_dir: sc.on && sc.collect,
    collect_paths: form.get.on ? pathLines(form.get.paths) : sc.on ? pathLines(sc.paths) : [],
    send: form.send.on ? { dest: form.send.dest.trim(), if_exists: form.send.ifExists, mode: form.send.mode.trim() || null, owner: form.send.owner.trim() || null, file_ids: form.send.files.map((x) => x.id) } : null,
    canary: form.canary,
    stop_on_fail: form.stopOnFail,
    stamp: stampNow(),
  };
}

/** The listed items that are shown (kind boxes) and ticked. */
function rotateTicked(): RotateItem[] {
  return rotateShown().filter((i) => i.eligible && form.rotate.sel.has(i.key));
}

function rotateShown(): RotateItem[] {
  const r = form.rotate;
  const ids = [...(picked ?? [])];
  return ids.flatMap((id) => r.cache.get(id) ?? []).filter((i) => (i.kind === "key" ? r.keys : r.passwords));
}

async function start(idsIn: string[]) {
  const rot = form.task === "rotate";
  const ids = rot ? [...new Set(rotateTicked().map((i) => i.server_id))] : idsIn;
  const bad = validate();
  if (bad) { toast(bad, "err"); return; }
  const lines = whatLines();
  const left = rot ? 0 : [...(picked ?? [])].filter((id) => sudo.get(id)?.state === "no").length;
  const fetch = form.get.on ? pathLines(form.get.paths) : form.script.on ? pathLines(form.script.paths) : [];
  const body = h("div", {},
    h("div", {}, t("서버 {0}대에서 아래 일을 합니다.", ids.length)),
    h("ul", { class: "bt-confirm" }, ...lines.map((l) => h("li", {}, l))),
    form.run.on ? h("pre", { class: "bt-cmd" }, form.run.command.trim().split("\n").slice(0, 8).join("\n")) : null,
    form.script.on && form.script.script ? h("div", { class: "muted" }, t("스크립트 {0} (SHA-256 {1}…)", form.script.script.name, form.script.script.sha256.slice(0, 12))) : null,
    fetch.length ? h("pre", { class: "bt-cmd" }, fetch.slice(0, 8).join("\n")) : null,
    rot ? null : h("div", { class: "callout" }, t("관리자(root) 권한으로 합니다.")),
    left ? h("div", { class: "muted" }, t("sudo 를 쓸 수 없는 {0}대는 빼고 합니다.", left)) : null,
    rot ? h("div", { class: "callout" }, t("키는 서버마다 새 키를 따로 만들어 넣고, 새 키로 로그인되는 것을 확인한 뒤에 옛 키를 지웁니다. 비밀번호는 새 값을 서버에 적용해 확인한 뒤에야 볼트에 기록합니다. 실패하면 옛 값이 그대로 남습니다.")) : null,
    form.canary && ids.length > 1 ? h("div", { class: "muted" }, t("먼저 1대만 실행하고, 결과를 보여 드린 뒤 계속할지 묻습니다.")) : null,
    h("div", { class: "muted bt-note" }, t("실행한 내용은 ESS 로그에 파일 이름·크기·스크립트 해시만 남습니다. 명령 내용과 파일 내용은 남기지 않습니다.")));
  const i = await modal(t("일괄 작업 시작"), body, [{ label: t("취소"), kind: "ghost" }, { label: t("시작"), kind: form.run.on || form.script.on ? "danger" : "primary" }]);
  if (i !== 1) return;
  // every chosen server is tried once; if even one cannot be logged in to, nothing is started
  failures = new Map();
  checking = true;
  repaintLeft?.();
  repaintRight?.();
  let rows: LoginCheckRow[] = [];
  try {
    rows = await api.batchPrecheck(ids);
  } catch (e) {
    checking = false;
    repaintRight?.();
    toast(errText(e), "err");
    return;
  }
  checking = false;
  for (const r of rows) if (!r.ok) failures.set(r.server_id, r);
  if (failures.size) {
    repaintLeft?.();
    repaintRight?.();
    return;
  }
  repaintRight?.();
  try {
    const id = rot ? await api.rotateBatchStart(ids, rotateTicked().map((i) => i.key), null, form.canary, form.stopOnFail) : await api.batchStart(buildJob(ids), false);
    if (!id) return;
    run = { id, rows: new Map(), order: ids, finished: false, stopped: false, canary: null, folder: null, summary: lines.join(" · "), startedAt: Date.now(), group: false, open: new Set(), outputs: new Map() };
    bgStart(`batch:${id}`, "batch", t("일괄 작업 — 서버 {0}대", ids.length), 0);
    const snap = await api.batchState(id).catch(() => null);
    if (snap && run) {
      if (rot) run.order = snap.results.map((r) => r.server_id); // one row per rotated item
      for (const r of snap.results) if (!run.rows.has(r.server_id)) run.rows.set(r.server_id, r);
    }
    if (rot) form.rotate.cache.clear();
    repaintRight?.();
  } catch (e) {
    toast(errText(e), "err");
  }
}

// ---- the form ---------------------------------------------------------------------------------------------------

function field(label: string, input: Node, hint?: string) {
  return h("label", { class: "bt-field" }, h("span", { class: "bt-l" }, label), input, hint ? h("span", { class: "muted bt-hint" }, hint) : null);
}

function textInput(get: () => string, set: (v: string) => void, placeholder: string, extra: Record<string, unknown> = {}) {
  const el = h("input", { type: "text", value: get(), placeholder, spellcheck: false, autocomplete: "off", ...extra }) as HTMLInputElement;
  el.addEventListener("input", () => set(el.value));
  return el;
}

function fileList(files: BatchStaged[], remove: (f: BatchStaged) => void) {
  return h("div", { class: "bt-files" }, ...files.map((f) => h("div", { class: "bt-file" },
    h("span", { class: "bt-fn" }, f.name), h("span", { class: "muted" }, sizeText(f.size)),
    h("button", { class: "btn small ghost", type: "button", title: t("목록에서 뺍니다"), onclick: () => remove(f) }, "✕"))));
}

/** Picks the one kind of work; the others are switched off. */
function chooseTask(task: Task) {
  form.task = task;
  form.rotate.dueFirst = false;
  form.send.on = task === "send";
  form.run.on = task === "run";
  form.get.on = task === "get";
  form.script.on = task === "script";
}

function paintForm(main: HTMLElement, servers: Server[], repaint: () => void) {
  const fix = () => paintForm(main, servers, repaint);

  const sendBody = () => {
    const s = form.send;
    return h("div", {},
      h("div", { class: "bt-row" },
        h("button", { class: "btn small", type: "button", onclick: async () => {
          try {
            const got = await api.batchStage(true, t("서버로 보낼 파일 선택"));
            s.files = [...s.files, ...got.filter((g) => !s.files.some((x) => x.name === g.name))];
            fix();
          } catch (e) { toast(errText(e), "err"); }
        } }, t("파일 고르기…")),
        s.files.length ? h("span", { class: "muted" }, t("{0}개 · 합계 {1}", s.files.length, sizeText(s.files.reduce((a, f) => a + f.size, 0)))) : h("span", { class: "muted" }, t("한 파일 최대 4 MB, 전체 6 MB까지"))),
      fileList(s.files, (f) => { s.files = s.files.filter((x) => x !== f); void api.batchUnstage([f.id]); fix(); }),
      field(t("받는 폴더 (서버)"), textInput(() => s.dest, (v) => (s.dest = v), "/opt/chk"), t("없으면 만듭니다")),
      h("div", { class: "bt-cols" },
        field(t("같은 이름이 이미 있으면"), (() => {
          const sel = h("select", {}, h("option", { value: "skip" }, t("건너뛰기")), h("option", { value: "backup" }, t("복사본을 남기고 덮어쓰기")), h("option", { value: "overwrite" }, t("그냥 덮어쓰기"))) as HTMLSelectElement;
          sel.value = s.ifExists;
          sel.addEventListener("change", () => (s.ifExists = sel.value as Form["send"]["ifExists"]));
          return sel;
        })()),
        field(t("권한"), textInput(() => s.mode, (v) => (s.mode = v), "644", { size: 6 }), t("스크립트면 755")),
        field(t("소유자"), textInput(() => s.owner, (v) => (s.owner = v), t("(그대로)")), t("관리자 권한이 필요합니다"))));
  };

  const minutes = (of: { minutes: number }) => field(t("제한 시간 (분)"), (() => {
    const n = h("input", { type: "number", min: 1, max: 360, value: of.minutes, class: "bt-num" }) as HTMLInputElement;
    n.addEventListener("input", () => (of.minutes = Math.max(1, Number(n.value) || 1)));
    return n;
  })(), t("넘으면 중단합니다"));

  const pathsInput = (of: { paths: string }, placeholder: string) => {
    const ta = h("textarea", { class: "bt-ta", rows: 3, placeholder, spellcheck: false }) as HTMLTextAreaElement;
    ta.value = of.paths;
    ta.addEventListener("input", () => (of.paths = ta.value));
    return ta;
  };

  const saveHint = () => h("div", { class: "muted bt-hint" }, t("시작할 때 이 PC의 저장 폴더를 고릅니다. 그 안에 일괄실행/날짜-시간/서버이름/ 으로 저장됩니다."));

  const runBody = () => {
    const r = form.run;
    const ta = h("textarea", { class: "bt-ta", rows: 4, placeholder: "cd /opt/chk && ./run.sh", spellcheck: false }) as HTMLTextAreaElement;
    ta.value = r.command;
    ta.addEventListener("input", () => (r.command = ta.value));
    return h("div", {},
      field(t("명령 입력"), ta, t("서버에 있는 스크립트는 경로를 적어 실행합니다. PC의 스크립트를 올려 돌리려면 [스크립트 작업]을 쓰세요.")),
      field(t("실행 위치 (서버의 폴더)"), textInput(() => r.cwd, (v) => (r.cwd = v), t("비워 두면 서버의 임시 폴더에서 실행하고 끝나면 지웁니다")), t("예: /opt/chk")),
      h("div", { class: "bt-cols" }, minutes(r)));
  };

  const getBody = () => h("div", {},
    field(t("가져올 파일 (한 줄에 하나, * ? 사용 가능)"), pathsInput(form.get, "/opt/chk/*.txt\n/var/log/audit/summary.log"), t("절대 경로만. 한 파일 4 MB, 전체 8 MB, 200개까지 가져옵니다")),
    saveHint());

  const scriptBody = () => {
    const s = form.script;
    const collect = h("input", { type: "checkbox", checked: s.collect, "data-collect": "1" }) as HTMLInputElement;
    collect.addEventListener("change", () => { s.collect = collect.checked; fix(); });
    return h("div", {},
      h("div", { class: "bt-row" },
        h("button", { class: "btn small", type: "button", onclick: async () => {
          try {
            const got = await api.batchStage(false, t("실행할 스크립트 선택"));
            if (got[0]) { if (s.script) void api.batchUnstage([s.script.id]); s.script = got[0]; fix(); }
          } catch (e) { toast(errText(e), "err"); }
        } }, t("스크립트 고르기…")),
        s.script ? h("span", {}, `${s.script.name} `, h("span", { class: "muted" }, `${sizeText(s.script.size)} · SHA-256 ${s.script.sha256.slice(0, 12)}…`)) : h("span", { class: "muted" }, t("고른 파일이 없습니다"))),
      h("div", { class: "bt-row" },
        h("button", { class: "btn small ghost", type: "button", onclick: async () => {
          try {
            const got = await api.batchStage(true, t("스크립트와 같이 올릴 파일 선택"));
            s.helpers = [...s.helpers, ...got.filter((g) => !s.helpers.some((x) => x.name === g.name))];
            fix();
          } catch (e) { toast(errText(e), "err"); }
        } }, t("같이 쓸 파일 추가…")), h("span", { class: "muted" }, t("스크립트가 쓰는 설정·목록 파일 (선택)"))),
      fileList(s.helpers, (f) => { s.helpers = s.helpers.filter((x) => x !== f); void api.batchUnstage([f.id]); fix(); }),
      h("div", { class: "bt-addon" }, h("label", { class: "bt-radio" }, collect, t("스크립트가 임시 폴더에 만든 파일을 이 PC로 가져오기"))),
      field(t("그 밖에 가져올 파일 (선택, 한 줄에 하나)"), pathsInput(s, "/var/tmp/report_*.txt"), t("임시 폴더 밖에 만드는 결과가 있으면 절대 경로로 적으세요")),
      h("div", { class: "bt-cols" }, minutes(s)),
      h("div", { class: "muted bt-hint" }, t("서버의 임시 폴더에 올려 실행하고, 끝나면 그 폴더를 지웁니다. 스크립트가 임시 폴더 밖에 만든 파일은 지우지 않습니다.")),
      saveHint());
  };

  /** 일괄 회전: the keys and passwords ESS manages on the chosen servers, with who uses them and when they were changed. */
  const rotateBody = () => {
    const r = form.rotate;
    const need = [...picked!].filter((id) => !r.cache.has(id));
    if (need.length && !r.loading) {
      r.loading = true;
      r.error = "";
      void api.rotateItems(need).then((rows) => {
        for (const id of need) r.cache.set(id, rows.filter((x) => x.server_id === id));
        if (r.dueFirst) {
          r.dueFirst = false;
          r.sel = new Set(rows.filter((x) => x.eligible && x.due).map((x) => x.key));
          picked = new Set([...picked!].filter((id) => rows.some((x) => x.server_id === id && x.eligible && x.due)));
          repaintLeft?.();
        }
      }).catch((e) => { r.error = errText(e); }).finally(() => { r.loading = false; fix(); });
    }
    const tick = (label: string, on: boolean, set: (v: boolean) => void, id: string) => {
      const cb = h("input", { type: "checkbox", checked: on, id }) as HTMLInputElement;
      cb.addEventListener("change", () => { set(cb.checked); fix(); });
      return h("label", { class: "bt-radio" }, cb, label);
    };
    const items = rotateShown();
    const sorted = [...items].sort((a, b) => a.server_name.localeCompare(b.server_name) || Number(a.kind === "key") - Number(b.kind === "key") || a.account.localeCompare(b.account));
    const rowEl = (i: RotateItem) => {
      const cb = h("input", { type: "checkbox", checked: r.sel.has(i.key), disabled: !i.eligible, "data-item": i.key }) as HTMLInputElement;
      cb.addEventListener("change", () => { if (cb.checked) r.sel.add(i.key); else r.sel.delete(i.key); refreshStart(); });
      return h("tr", { class: i.eligible ? "" : "muted", title: i.eligible ? "" : i.why },
        h("td", {}, cb), h("td", {}, i.server_name), h("td", {}, h("b", {}, i.account)),
        h("td", {}, i.kind === "key" ? t("🗝 키") : t("🔑 비밀번호"), i.label ? h("div", { class: "muted small" }, i.label) : null),
        h("td", {}, i.changed_at ? fmtDate(i.changed_at) : "—", i.due ? h("span", { class: "pill warn", style: "margin-left:6px" }, t("교체 권장")) : null,
          i.eligible ? null : h("div", { class: "muted small" }, i.why)));
    };
    const loadedAll = need.length === 0;
    return h("div", {},
      h("div", { class: "bt-row" }, tick(t("비밀번호"), r.passwords, (v) => (r.passwords = v), "bt-r-pw"), tick(t("키"), r.keys, (v) => (r.keys = v), "bt-r-key"),
        h("span", { class: "spacer" }),
        h("button", { class: "btn small ghost", type: "button", id: "bt-r-due", onclick: () => { r.sel = new Set(items.filter((i) => i.eligible && i.due).map((i) => i.key)); fix(); } }, t("교체 권장만 고르기")),
        h("button", { class: "btn small ghost", type: "button", id: "bt-r-all", onclick: () => { const all = items.filter((i) => i.eligible); const every = all.every((i) => r.sel.has(i.key)); for (const i of all) { if (every) r.sel.delete(i.key); else r.sel.add(i.key); } fix(); } }, t("전체 선택/해제"))),
      r.error ? h("div", { class: "callout bad" }, r.error) : null,
      !picked!.size ? h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르면 ESS 가 관리하는 키와 비밀번호가 나옵니다."))
        : !loadedAll ? h("div", { class: "muted lg-pad" }, t("목록을 읽는 중…"))
        : !items.length ? h("div", { class: "muted lg-pad" }, t("선택한 서버에서 회전할 항목이 없습니다. (비밀번호 항목은 [계정 관리]에서 ESS 에 등록한 계정만 나옵니다.)"))
        : h("div", { class: "sr-acct-wrap" }, h("table", { class: "sr-acct bt-rtable" }, h("thead", {}, h("tr", {}, ...["", t("서버"), t("계정"), t("종류"), t("마지막 변경")].map((c) => h("th", {}, c)))), h("tbody", {}, ...sorted.map(rowEl)))),
      h("div", { class: "muted bt-hint", style: "margin-top:8px" }, t("키는 서버마다 새 키를 따로 만듭니다(키 하나를 여러 서버가 나눠 쓰지 않습니다). 비밀번호는 계정의 교체 규칙대로 새로 만들어 서버에 적용합니다.")));
  };

  if (form.task === null) {
    const tile = (task: Task, icon: string, title: string, desc: string) =>
      h("button", { class: "bt-tile", type: "button", "data-task": task, onclick: () => { chooseTask(task); fix(); } },
        h("span", { class: "bt-tile-i" }, icon), h("span", { class: "bt-tile-t" }, title), h("span", { class: "muted bt-tile-d" }, desc));
    clear(main);
    main.append(h("div", { class: "page bt-page" }, h("h1", {}, t("📜 일괄 작업")),
      h("div", { class: "sub" }, t("서버 여러 대에 할 일을 고르세요. 서버는 왼쪽에서 고릅니다. 회전을 뺀 작업은 sudo(관리자 권한)를 쓸 수 있는 서버에서만 되고 root 권한으로 합니다.")),
      h("div", { class: "bt-tiles" },
        tile("send", "📤", t("파일 보내기"), t("PC의 파일을 서버의 원하는 폴더에 올립니다")),
        tile("run", "▶", t("명령 실행"), t("명령을 적어 서버에서 실행합니다")),
        tile("get", "📥", t("파일 가져오기"), t("서버에 있는 파일을 이 PC로 가져옵니다 (서버마다 폴더가 따로 만들어집니다)")),
        tile("script", "📜", t("스크립트 작업"), t("PC의 스크립트를 올려 실행하고, 결과 파일을 가져온 뒤 서버에서 지웁니다")),
        tile("rotate", "🔄", t("일괄 회전"), t("선택한 서버의 키와 비밀번호를 새 값으로 바꿉니다 (바꾼 날짜가 오래된 것부터 고를 수 있습니다)")))));
    repaintLeft?.();
    void repaint;
    return;
  }
  if (needsSudo()) for (const id of picked!) checkSudo(id);
  const taskInfo: Record<Task, [string, string]> = { send: ["📤", t("파일 보내기")], run: ["▶", t("명령 실행")], get: ["📥", t("파일 가져오기")], script: ["📜", t("스크립트 작업")], rotate: ["🔄", t("일괄 회전")] };
  const body = form.task === "send" ? sendBody() : form.task === "run" ? runBody() : form.task === "rotate" ? rotateBody() : form.task === "script" ? scriptBody() : getBody();
  const head = h("div", { class: "bt-task-h" },
    h("button", { class: "btn small ghost", type: "button", id: "bt-back", onclick: () => { form.task = null; fix(); } }, t("← 작업 고르기")),
    h("span", { class: "bt-card-t" }, `${taskInfo[form.task][0]} ${taskInfo[form.task][1]}`));
  const taskBox = h("div", { class: "bt-card bt-task" }, h("div", { class: "bt-card-b" }, body));

  const safe = h("div", { class: "bt-safe" },
    (() => {
      const cb = h("input", { type: "checkbox", checked: form.canary, "data-canary": "1" }) as HTMLInputElement;
      cb.addEventListener("change", () => (form.canary = cb.checked));
      return h("label", { class: "bt-radio" }, cb, t("먼저 1대로 시험하고, 결과를 본 뒤 계속할지 묻기"));
    })(),
    (() => {
      const cb = h("input", { type: "checkbox", checked: form.stopOnFail, "data-stop": "1" }) as HTMLInputElement;
      cb.addEventListener("change", () => (form.stopOnFail = cb.checked));
      return h("label", { class: "bt-radio" }, cb, t("한 대라도 실패하면 아직 시작하지 않은 서버는 건너뛰기"));
    })());

  const [can, label] = startState();
  const go = h("button", { class: "btn primary", type: "button", id: "bt-start", disabled: !can }, label);
  go.onclick = () => void start(targets());

  clear(main);
  const failBox = failures.size
    ? h("div", { class: "callout bad bt-fail" },
      h("div", {}, t("접속이 안 되는 서버가 {0}대 있어 아무것도 시작하지 않았습니다. 왼쪽에서 ! 표시된 서버의 체크를 풀고 다시 시작하세요.", failures.size)),
      h("ul", { class: "bt-confirm" }, ...[...failures.values()].map((f) => h("li", {}, `${f.name || f.server_id}${f.user ? ` (${f.user})` : ""} — ${f.reason}`))))
    : null;
  main.append(h("div", { class: "page bt-page" }, h("h1", {}, t("📜 일괄 작업")),
    h("div", { class: "sub" }, t("서버 여러 대에 할 일을 고르세요. 서버는 왼쪽에서 고릅니다.")),
    ...(failBox ? [failBox] : []), head,
    ...(needsSudo() ? [h("div", { class: "muted bt-hint" }, t("sudo(관리자 권한)를 쓸 수 있는 서버에서만 되고, root 권한으로 합니다."))] : []),
    taskBox, safe, h("div", { class: "bt-go" }, go)));
  repaintLeft?.();
  void repaint;
}

// ---- running and the result --------------------------------------------------------------------------------------

const pill = (state: string) => h("span", { class: `bt-pill ${state}` }, t(STATE_TEXT[state] ?? state));

async function loadOutput(r: Run, serverId: string, into: HTMLElement) {
  let text = r.outputs.get(serverId);
  if (text === undefined) {
    try { text = await api.batchOutput(r.id, serverId); } catch (e) { text = errText(e); }
    r.outputs.set(serverId, text);
  }
  clear(into);
  into.append(h("pre", { class: "bt-out" }, text || t("(출력 없음)")));
}

function rowOf(r: Run, x: BatchServerResult) {
  const open = r.open.has(x.server_id);
  const detail = h("div", { class: "bt-detail" });
  if (open) {
    const bits: Node[] = [];
    if (x.message) bits.push(h("div", { class: "bad" }, x.message));
    for (const p of x.put) bits.push(h("div", { class: "muted" }, `📤 ${p.path} — ${p.state === "ok" ? t("보냈습니다") : p.state === "skipped" ? t("이미 있어 건너뜀") : t("실패")}`));
    if (x.fetched.length) bits.push(h("div", { class: "muted" }, `📥 ${x.fetched.map((f) => `${f.name} (${sizeText(f.size)})`).join(", ")}`));
    for (const l of x.left_out) bits.push(h("div", { class: "muted" }, `⚠ ${l.name} — ${l.why === "too_big" ? t("너무 커서 가져오지 않음") : l.why === "limit" ? t("개수·용량 한도로 가져오지 않음") : t("읽을 수 없음")}`));
    detail.append(...bits, h("div", { class: "bt-out-slot" }));
    void loadOutput(r, x.server_id, detail.querySelector(".bt-out-slot") as HTMLElement);
  }
  const first = x.output_head.split("\n").find((l) => l.trim()) ?? "";
  return h("div", { class: `bt-rowwrap ${x.state}` },
    h("div", { class: "bt-trow", "data-server": x.name, onclick: () => { if (r.open.has(x.server_id)) r.open.delete(x.server_id); else r.open.add(x.server_id); repaintRight?.(); } },
      h("span", { class: "bt-name" }, x.name), pill(x.state),
      h("span", { class: "muted bt-code" }, x.code === null ? "" : t("종료 {0}", x.code)),
      h("span", { class: "muted bt-n" }, x.fetched.length ? t("📥 {0}개", x.fetched.length) : ""),
      h("span", { class: "bt-first" }, first || x.message),
      h("span", { class: "muted bt-secs" }, DONE.has(x.state) && x.secs ? `${x.secs}s` : "")),
    detail);
}

function paintRun(main: HTMLElement, servers: Server[]) {
  const r = run!;
  const rows = r.order.map((id) => r.rows.get(id)).filter((x): x is BatchServerResult => !!x);
  const done = rows.filter((x) => DONE.has(x.state)).length;
  const total = r.order.length;
  const ok = rows.filter((x) => x.state === "ok").length;
  const bad = rows.filter((x) => x.state === "failed" || x.state === "error").length;
  const pct = total ? Math.round((done / total) * 100) : 0;

  const head = h("div", { class: "bt-run-h" },
    h("div", { class: "bt-run-t" }, r.finished ? (r.stopped ? t("중지했습니다") : t("끝났습니다")) : t("진행 중… {0}/{1}", done, total)),
    h("span", { class: "muted" }, r.summary),
    h("span", { class: "spacer" }),
    !r.finished ? h("button", { class: "btn small", type: "button", id: "bt-stop", onclick: async () => { try { await api.batchStop(r.id); } catch (e) { toast(errText(e), "err"); } } }, t("중지")) : null);
  const bar = h("div", { class: "fl-bar", title: `${done}/${total}` }, h("div", { class: "fl-bar-in", style: `width:${pct}%` }));

  const canary = r.canary && !r.finished
    ? h("div", { class: `callout ${r.canary.ok ? "good" : "bad"} bt-canary` },
      h("div", {}, r.canary.ok ? t("첫 번째 서버에서 성공했습니다. 아래 결과를 확인하고 나머지 {0}대로 계속할까요?", total - 1) : t("첫 번째 서버에서 문제가 있었습니다. 나머지 {0}대로 계속할까요?", total - 1)),
      h("div", { class: "bt-row" },
        h("button", { class: "btn primary small", type: "button", id: "bt-go-on", onclick: async () => { try { await api.batchContinue(r.id, true); r.canary = null; repaintRight?.(); } catch (e) { toast(errText(e), "err"); } } }, t("계속하기")),
        h("button", { class: "btn small ghost", type: "button", id: "bt-halt", onclick: async () => { try { await api.batchContinue(r.id, false); r.canary = null; repaintRight?.(); } catch (e) { toast(errText(e), "err"); } } }, t("여기서 멈추기"))))
    : null;

  const summary = r.finished
    ? h("div", { class: "bt-sum" },
      h("span", { class: "bt-pill ok" }, t("성공 {0}", ok)), h("span", { class: `bt-pill ${bad ? "failed" : "waiting"}` }, t("실패 {0}", bad)),
      rows.length - ok - bad ? h("span", { class: "bt-pill stopped" }, t("그 밖 {0}", rows.length - ok - bad)) : null,
      h("span", { class: "spacer" }),
      r.folder ? h("button", { class: "btn small", type: "button", onclick: () => void api.batchOpenFolder(r.id).catch((e) => toast(errText(e), "err")) }, t("📂 저장 폴더 열기")) : null,
      h("button", { class: "btn small", type: "button", onclick: async () => { try { if (await api.batchExportCsv(r.id)) toast(t("저장했습니다")); } catch (e) { toast(errText(e), "err"); } } }, t("CSV로 저장")),
      bad ? h("button", { class: "btn small", type: "button", id: "bt-retry", onclick: () => { picked = new Set(rows.filter((x) => x.state === "failed" || x.state === "error" || x.state === "stopped" || x.state === "skipped").map((x) => x.server_id)); run = null; repaintLeft?.(); repaintRight?.(); } }, t("실패한 서버만 다시")) : null,
      h("button", { class: "btn small ghost", type: "button", id: "bt-new", onclick: () => { run = null; form.task = null; form.rotate.cache.clear(); form.rotate.sel.clear(); repaintRight?.(); } }, t("새 작업")))
    : null;

  // the same output on many servers is shown once
  const groupToggle = r.finished && rows.some((x) => x.output_hash)
    ? (() => {
      const cb = h("input", { type: "checkbox", checked: r.group, id: "bt-group" }) as HTMLInputElement;
      cb.addEventListener("change", () => { r.group = cb.checked; repaintRight?.(); });
      return h("label", { class: "bt-radio" }, cb, t("같은 출력끼리 묶기"));
    })()
    : null;

  let table: Node;
  if (r.group) {
    const groups = new Map<string, BatchServerResult[]>();
    for (const x of rows) groups.set(x.output_hash || "—", [...(groups.get(x.output_hash || "—") ?? []), x]);
    const ordered = [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
    const first = ordered[0]?.[1].length ?? 0;
    table = h("div", { class: "bt-table" },
      h("div", { class: "muted bt-gsum" }, ordered.length === 1 ? t("모든 서버의 출력이 같습니다") : t("{0}대 동일 · 다른 출력 {1}종류", first, ordered.length - 1)),
      ...ordered.map(([hash, xs]) => {
        const key = `g:${hash}`;
        const open = r.open.has(key);
        const rep = xs[0];
        const slot = h("div", { class: "bt-detail" });
        if (open && hash !== "—") { slot.append(h("div", { class: "bt-out-slot" })); void loadOutput(r, rep.server_id, slot.querySelector(".bt-out-slot") as HTMLElement); }
        return h("div", { class: "bt-rowwrap" },
          h("div", { class: "bt-trow bt-grp", "data-group": String(xs.length), onclick: () => { if (open) r.open.delete(key); else r.open.add(key); repaintRight?.(); } },
            h("span", { class: "bt-name" }, t("{0}대", xs.length)),
            h("span", { class: "bt-first" }, hash === "—" ? t("(출력 없음)") : (rep.output_head.split("\n").find((l) => l.trim()) ?? "")),
            h("span", { class: "muted" }, `${rep.output_lines}${t("줄")}`)),
          h("div", { class: "bt-members" }, ...xs.map((x) => h("span", { class: `bt-chip ${x.state}` }, x.name))),
          slot);
      }));
  } else {
    table = h("div", { class: "bt-table" }, ...rows.map((x) => rowOf(r, x)));
  }

  clear(main);
  main.append(h("div", { class: "page bt-page" }, h("h1", {}, t("📜 일괄 작업")), head, bar, ...(canary ? [canary] : []), ...(summary ? [summary] : []), ...(groupToggle ? [groupToggle] : []), table));
  void servers;
}

let repaintLeft: (() => void) | null = null;

/** The start button follows the selection (the rest of the form stays as it is). */
function refreshStart() {
  const b = document.querySelector<HTMLButtonElement>("#bt-start");
  if (!b || !picked) return;
  const [can, label] = startState();
  b.disabled = !can;
  b.textContent = label;
}

/** Open 일괄 작업 on 일괄 회전 with everything that is due ticked (from the dashboard and the menu badge). */
export function presetRotateDue() {
  run = null;
  chooseTask("rotate");
  form.rotate.cache.clear();
  form.rotate.sel.clear();
  form.rotate.keys = true;
  form.rotate.passwords = true;
  form.rotate.dueFirst = true;
  picked = null; // renderBatch picks every server, then narrows to the ones that have something due
  presetAll = true;
}
let presetAll = false;

export function renderBatch(container: HTMLElement, ov: Overview) {
  listen();
  clear(container);
  const servers = ov.servers.filter((s) => !s.jump_only).sort((a, b) => a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("📜 일괄 작업")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요."))));
    return;
  }
  if (!picked) picked = presetAll ? new Set(servers.filter((s) => !s.ask_login).map((s) => s.id)) : new Set();
  presetAll = false;
  for (const id of [...picked]) if (!servers.some((s) => s.id === id)) picked.delete(id);
  // opening the page again asks anew where it was not settled (rights may have been given since)
  for (const [id, x] of [...sudo]) if (x.state !== "ok" && x.state !== "checking") sudo.delete(id);

  const listEl = h("div", { class: "bt-list" });
  const main = h("div", { class: "lg-main sr-main ops-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("📜 일괄 작업")), listEl), main));

  const paintLeft = () => {
    clear(listEl);
    const locked = !!run && !run.finished;
    const shown = servers.filter((s) => !filter || s.name.toLowerCase().includes(filter.toLowerCase()) || s.host.toLowerCase().includes(filter.toLowerCase()) || s.tags.some((x) => x.toLowerCase().includes(filter.toLowerCase())));
    const off = (id: string) => needsSudo() && sudo.get(id)?.state === "no";
    const all = h("input", { type: "checkbox", id: "bt-all", disabled: locked }) as HTMLInputElement;
    const usable = shown.filter((s) => !off(s.id));
    const n = usable.filter((s) => picked!.has(s.id)).length;
    all.checked = usable.length > 0 && n === usable.length;
    all.indeterminate = n > 0 && n < usable.length;
    const picksChanged = () => {
      if (needsSudo() && !run) for (const id of picked!) checkSudo(id);
      paintLeft();
      if (!run) { if (form.task === "rotate") repaintRight?.(); else refreshStart(); }
    };
    // unticking a server that could not be settled forgets the answer, so ticking it again asks again
    const forget = (id: string) => { const x = sudo.get(id)?.state; if (x === "password" || x === "error") sudo.delete(id); };
    all.addEventListener("change", () => { for (const s of usable) { if (all.checked) picked!.add(s.id); else { picked!.delete(s.id); forget(s.id); } } picksChanged(); });
    const search = h("input", { type: "search", class: "bt-search", placeholder: t("서버 찾기"), value: filter, disabled: locked }) as HTMLInputElement;
    search.addEventListener("input", () => { filter = search.value; const pos = search.selectionStart; paintLeft(); const s2 = listEl.querySelector<HTMLInputElement>(".bt-search"); s2?.focus(); if (pos !== null) s2?.setSelectionRange(pos, pos); });
    listEl.append(search, h("label", { class: "bt-pickrow bt-all" }, all, h("span", {}, t("전체 선택")), h("span", { class: "muted" }, `${picked!.size}/${servers.length}`)));
    for (const s of shown) {
      const no = off(s.id);
      const cb = h("input", { type: "checkbox", disabled: locked || no, "data-server": s.name }) as HTMLInputElement;
      cb.checked = picked!.has(s.id) && !no;
      cb.addEventListener("change", () => {
        if (cb.checked) picked!.add(s.id); else { picked!.delete(s.id); forget(s.id); if (failures.delete(s.id)) repaintRight?.(); }
        picksChanged();
      });
      const bad = failures.get(s.id);
      const x = needsSudo() && !locked && (picked!.has(s.id) || no) ? sudo.get(s.id) : undefined;
      const mark = !x ? null
        : x.state === "checking" ? h("span", { class: "muted bt-sudo" }, t("확인 중"))
        : x.state === "ok" ? h("span", { class: "bt-sudo ok", title: t("관리자 권한을 쓸 수 있습니다") }, "sudo")
        : x.state === "no" ? h("span", { class: "bt-sudo no" }, t("sudo 없음"))
        : x.state === "password" ? h("button", { class: "bt-sudo ask", type: "button", "data-ask": s.name, onclick: (e: Event) => { e.preventDefault(); void askSudo(s); } }, t("sudo 비밀번호"))
        : h("span", { class: "bt-bang", title: x.why, "data-bang": s.name }, "!");
      listEl.append(h("label", { class: no ? "bt-pickrow bt-no" : "bt-pickrow", title: no ? t("sudo(관리자 권한)를 쓸 수 없는 계정이라 이 작업에는 쓸 수 없습니다") : "" }, cb, h("span", { class: "bt-sname" }, s.name),
        bad ? h("span", { class: "bt-bang", title: `${bad.user ? `${bad.user} — ` : ""}${bad.reason}`, "data-bang": s.name }, "!") : mark, h("span", { class: "muted bt-addr" }, s.port && s.port !== 22 ? `${s.host}:${s.port}` : s.host)));
    }
  };
  repaintLeft = paintLeft;
  const paintRight = () => {
    if (run) paintRun(main, servers);
    else paintForm(main, servers, paintRight);
    if (run) paintLeft();
    // the start button follows the selection without repainting the whole form
  };
  repaintRight = paintRight;
  paintLeft();
  paintRight();
}
