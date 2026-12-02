import { api, errText, events, type UploadReport } from "./api";
import { clear, field, h, modal, toast } from "./util";

/** Where a dropped file goes: the terminal that is currently in front. */
export interface UploadTarget {
  serverId: string;
  serverName: string;
  /// Directory reported by the shell (OSC 7), if the server has folder tracking installed.
  cwd: string | null;
  /// Type into the remote shell (only used when the user clicks "ls").
  type: (text: string) => void;
  isOpen: () => boolean;
}

interface Row {
  id: string;
  el: HTMLElement;
  bar: HTMLProgressElement;
  text: HTMLElement;
  buttons: HTMLElement;
  startedAt: number;
}

// ---- status bar under the terminal ----------------------------------------------------

const cwdLine = h("div", { class: "cwdline" });
const rows = h("div", { class: "transfers" });
/** Mounted under the terminal panes. */
export const statusBar = h("div", { class: "statusbar hidden" }, cwdLine, rows);

const live = new Map<string, Row>();

function refreshBarVisibility() {
  statusBar.classList.toggle("hidden", cwdLine.childNodes.length === 0 && rows.childNodes.length === 0);
}

/** Show the current directory of the active terminal (null = no terminal in front). */
export function showCwd(session: { cwd: string | null } | null) {
  clear(cwdLine);
  if (session) {
    cwdLine.append(
      session.cwd
        ? h("span", {}, "📁 ", h("span", { class: "mono" }, session.cwd), h("span", { class: "muted" }, "  · 여기로 파일을 끌어다 놓으면 업로드됩니다"))
        : h("span", { class: "muted" }, "📁 현재 폴더를 알 수 없음 — 업로드 기본 위치는 홈(~)입니다. 서버 편집(✎)에서 '폴더 추적'을 설치하면 자동으로 인식합니다."),
    );
  }
  refreshBarVisibility();
}

// ---- formatting -------------------------------------------------------------------------

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

/** Quote for a POSIX shell: wrap in single quotes, escape embedded single quotes. */
export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

// ---- progress events (subscribed once) ----------------------------------------------------

let subscribed = false;
export async function initTransfers() {
  if (subscribed) return;
  subscribed = true;
  await events.onTransferProgress(({ id, progress }) => {
    const r = live.get(id);
    if (!r) return;
    r.bar.max = progress.bytes_total || 1;
    r.bar.value = progress.bytes_done;
    const secs = Math.max((Date.now() - r.startedAt) / 1000, 0.001);
    const speed = progress.bytes_done / secs;
    const pct = progress.bytes_total ? Math.floor((progress.bytes_done / progress.bytes_total) * 100) : 100;
    r.text.textContent = `${pct}%  ·  ${fmtBytes(progress.bytes_done)} / ${fmtBytes(progress.bytes_total)}  ·  ${fmtBytes(speed)}/s  ·  파일 ${progress.files_done}/${progress.files_total}`;
  });
}

// ---- the drop -----------------------------------------------------------------------------

/** The user dropped files onto a terminal: confirm, then upload in the background. */
export async function handleDrop(paths: string[], target: UploadTarget) {
  let info;
  try {
    info = await api.dropInfo(paths);
  } catch (e) {
    toast(errText(e), "err");
    return;
  }
  if (info.files === 0 && info.dirs === 0) {
    toast("업로드할 파일이 없습니다 (바로가기 링크는 제외됩니다)", "err");
    return;
  }

  const dest = h("input", { type: "text", value: target.cwd ?? "~", spellcheck: false, class: "mono" });
  const replace = h("input", { type: "checkbox" });
  const more = info.names.length < info.files + info.dirs ? `  … 외 ${info.files + info.dirs - info.names.length}개` : "";
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, h("b", {}, target.serverName), " 서버로 업로드합니다."),
    h("div", { class: "droplist mono" }, ...info.names.map((n) => h("div", {}, n)), more ? h("div", { class: "muted" }, more.trim()) : null),
    h("div", { class: "muted", style: "margin:6px 0 12px" },
      `파일 ${info.files}개${info.dirs ? ` · 폴더 ${info.dirs}개` : ""} · ${fmtBytes(info.total_bytes)}`),
    info.left_out.length
      ? h("div", { class: "callout warn" }, `제외됨 ${info.left_out.length}개: 바로가기(심볼릭 링크) 등은 보안상 따라가지 않습니다.`)
      : null,
    field("업로드 위치", dest, target.cwd
      ? "터미널의 현재 폴더입니다. 없는 폴더는 만들어집니다."
      : "폴더 추적이 꺼져 있어 홈(~)이 기본값입니다. 없는 폴더는 만들어집니다."),
    h("label", { style: "display:flex;gap:8px;align-items:center" }, replace, "같은 이름의 파일이 있으면 덮어쓰기 (끄면 건너뜀)"),
  );
  const choice = await modal("파일 업로드", body, [
    { label: "취소", kind: "ghost" },
    { label: "업로드", kind: "primary", run: () => (dest.value.trim() ? true : (dest.focus(), false)) },
  ]);
  if (choice !== 1) return;
  void startUpload(paths, dest.value.trim(), replace.checked, info.names, info.files + info.dirs, target);
}

async function startUpload(paths: string[], dest: string, replace: boolean, names: string[], itemCount: number, target: UploadTarget) {
  const id = crypto.randomUUID();
  const label = names.length === 0 ? "파일" : names[0] + (itemCount > 1 ? ` 외 ${itemCount - 1}개` : "");

  const bar = h("progress", { max: "1", value: "0" }) as HTMLProgressElement;
  const text = h("div", { class: "tx-text muted" }, "연결하는 중…");
  const buttons = h("div", { class: "tx-buttons" });
  const el = h("div", { class: "tx" },
    h("div", { class: "tx-head" }, h("span", { class: "tx-name" }, `↑ ${label}`), h("span", { class: "muted tx-dest mono" }, `→ ${dest}`), buttons),
    bar, text);
  const row: Row = { id, el, bar, text, buttons, startedAt: Date.now() };
  live.set(id, row);
  buttons.append(h("button", { class: "btn small danger", onclick: () => void api.sftpCancel(id) }, "취소"));
  rows.append(el);
  refreshBarVisibility();

  try {
    const report = await api.sftpUpload(id, target.serverId, paths, dest, replace);
    finish(row, report, target);
  } catch (e) {
    fail(row, errText(e));
  }
}

function closeButton(row: Row): HTMLElement {
  return h("button", { class: "btn small ghost", onclick: () => { live.delete(row.id); row.el.remove(); refreshBarVisibility(); } }, "닫기");
}

function fail(row: Row, message: string) {
  row.bar.classList.add("hidden");
  row.el.classList.add("bad");
  row.text.className = "tx-text";
  row.text.textContent = `✗ 업로드 실패: ${message}`;
  clear(row.buttons);
  row.buttons.append(closeButton(row));
}

function finish(row: Row, r: UploadReport, target: UploadTarget) {
  clear(row.buttons);
  row.text.className = "tx-text";
  const parts: string[] = [];
  if (r.uploaded) parts.push(`${r.uploaded}개 업로드 (${fmtBytes(r.bytes)})`);
  if (r.skipped_existing) parts.push(`${r.skipped_existing}개 이미 있어 건너뜀`);
  if (r.failed.length) parts.push(`${r.failed.length}개 실패`);
  const summary = parts.join(" · ") || "변경 없음";

  if (r.cancelled) {
    row.bar.classList.add("hidden");
    row.el.classList.add("warn");
    row.text.textContent = `⏹ 취소됨 — ${summary}. 중간 파일은 서버에서 정리했습니다.`;
  } else if (r.failed.length) {
    row.bar.value = row.bar.max;
    row.el.classList.add("warn");
    row.text.textContent = `⚠ ${summary}`;
    const first = r.failed[0];
    row.text.append(h("div", { class: "muted" }, `${first.path}: ${first.error}${r.failed.length > 1 ? ` … 외 ${r.failed.length - 1}건` : ""}`));
  } else {
    row.bar.value = row.bar.max;
    row.el.classList.add("ok");
    row.text.textContent = `✓ ${summary}`;
  }

  if (!r.cancelled && (r.uploaded > 0 || r.skipped_existing > 0)) {
    // Typing into the shell is only done on an explicit click: the shell may be in vim or a prompt.
    const sameDir = target.cwd !== null && target.cwd.replace(/\/+$/, "") === r.dest.replace(/\/+$/, "");
    const cmd = sameDir ? "ls -lh" : `ls -lh -- ${shQuote(r.dest)}`;
    const ls = h("button", {
      class: "btn small",
      title: `터미널에 \`${cmd}\` 를 입력합니다`,
      onclick: () => {
        if (!target.isOpen()) return void toast("연결이 끊겨 입력할 수 없습니다", "err");
        target.type(cmd + "\n");
      },
    }, "ls 실행");
    row.buttons.append(ls);
  }
  row.buttons.append(closeButton(row));
}

/** Drop everything (used when the vault locks): running transfers were cancelled in the backend. */
export function resetTransfers() {
  live.clear();
  clear(rows);
  clear(cwdLine);
  refreshBarVisibility();
}
