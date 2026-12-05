import { api, errText, events, type DownloadReport, type UploadReport } from "./api";
import { clear, h, toast } from "./util";

import { t, tr } from "./i18n";
/** Where a dropped file goes: the terminal that is currently in front. */
export interface UploadTarget {
  serverId: string;
  serverName: string;
  /// Directory reported by the shell (OSC 7), if the server has folder tracking installed.
  cwd: string | null;
  /// Type into the remote shell (only used when the user clicks "ls").
  type: (text: string) => void;
  isOpen: () => boolean;
  /// Upload here instead of the terminal's folder (e.g. the folder shown in the file panel).
  dest?: string;
  /// Called when something was uploaded, so a file listing can refresh.
  onDone?: () => void;
}

interface Row {
  id: string;
  el: HTMLElement;
  bar: HTMLProgressElement;
  text: HTMLElement;
  /** Messages for the user (why a file starts over ...). */
  note: HTMLElement;
  buttons: HTMLElement;
  destEl: HTMLElement;
  startedAt: number;
  /** Upload (else download): chooses the words of the "continuing" text. */
  up: boolean;
}

/** What a transfer was started with, so "overwrite and retry" can run it again. */
interface Job {
  paths: string[];
  names: string[];
  itemCount: number;
  target: UploadTarget;
  /** Chosen in the "내 PC" panel: `names` inside this folder (then `paths` is empty). */
  panel?: { localDir: string };
}

// ---- status bar under the terminal ----------------------------------------------------

const tipLine = h("div", { class: "tipline" });
const cwdLine = h("div", { class: "cwdline" });
const rows = h("div", { class: "transfers" });
/** Mounted under the terminal panes. */
export const statusBar = h("div", { class: "statusbar hidden" }, tipLine, cwdLine, rows);

const live = new Map<string, Row>();

function refreshBarVisibility() {
  statusBar.classList.toggle(
    "hidden",
    tipLine.childNodes.length === 0 && cwdLine.childNodes.length === 0 && rows.childNodes.length === 0,
  );
}

/** A one-line hint above the status line (null clears it). */
export function showTip(el: HTMLElement | null) {
  clear(tipLine);
  if (el) tipLine.append(el);
  refreshBarVisibility();
}

/** Show the current directory of the active terminal (null = no terminal in front). */
export function showCwd(session: { cwd: string | null; trackingError?: string } | null) {
  clear(cwdLine);
  if (session) {
    cwdLine.append(
      session.cwd
        ? h("span", {}, "📁 ", h("span", { class: "mono" }, session.cwd), h("span", { class: "muted" }, t("  · 여기로 파일을 끌어다 놓으면 업로드됩니다")))
        : session.trackingError
          ? h("span", { class: "muted" }, t("📁 이 서버에는 폴더 추적을 설치하지 못했습니다 ({0}) — 업로드는 홈(~)으로 올라갑니다.", session.trackingError))
          : h("span", { class: "muted" }, t("📁 현재 폴더를 알 수 없음 — 업로드는 홈(~)으로 올라갑니다. (이 서버에서 폴더 추적을 제거했거나 설정에서 자동 설치를 껐다면 서버 편집 → 자동 설정 관리에서 설치하세요)")),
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
    // Bytes that were already there from an earlier attempt did not cross the network now: leave them out of the speed.
    const secs = Math.max((Date.now() - r.startedAt) / 1000, 0.001);
    const speed = Math.max(progress.bytes_done - (progress.resumed ?? 0), 0) / secs;
    const pct = progress.bytes_total ? Math.floor((progress.bytes_done / progress.bytes_total) * 100) : 100;
    const main = t("{0}%  ·  {1} / {2}  ·  {3}/s  ·  파일 {4}/{5}", pct, fmtBytes(progress.bytes_done), fmtBytes(progress.bytes_total), fmtBytes(speed), progress.files_done, progress.files_total);
    const from = progress.resume_from;
    r.text.textContent = from != null && from > 0
      ? `${r.up ? t("이어올리는 중 ({0}부터)", fmtBytes(from)) : t("이어받는 중 ({0}부터)", fmtBytes(from))}  ·  ${main}`
      : main;
    if (progress.notice) {
      r.note.textContent = tr(progress.notice);
      r.note.classList.remove("hidden");
    }
  });
}

// ---- rows in the transfer list --------------------------------------------------------------

function newRow(o: { arrow: string; label: string; dest: string; first: string; up: boolean }): Row {
  const id = crypto.randomUUID();
  const bar = h("progress", { max: "1", value: "0" }) as HTMLProgressElement;
  const text = h("div", { class: "tx-text muted" }, o.first);
  const note = h("div", { class: "tx-note hidden" });
  const buttons = h("div", { class: "tx-buttons" });
  const destEl = h("span", { class: "muted tx-dest mono" }, o.dest);
  const el = h("div", { class: "tx" },
    h("div", { class: "tx-head" }, h("span", { class: "tx-name" }, `${o.arrow} ${o.label}`), destEl, buttons),
    bar, text, note);
  const row: Row = { id, el, bar, text, note, buttons, destEl, startedAt: Date.now(), up: o.up };
  live.set(id, row);
  buttons.append(h("button", { class: "btn small danger", onclick: () => void api.sftpCancel(id) }, t("취소")));
  rows.append(el);
  refreshBarVisibility();
  return row;
}

function dropRow(row: Row) {
  live.delete(row.id);
  row.el.remove();
  refreshBarVisibility();
}

function closeButton(row: Row): HTMLElement {
  return h("button", { class: "btn small ghost", onclick: () => dropRow(row) }, t("닫기"));
}

/** One-line messages from the transfer (why a file started over ...), shown under the result. */
function showNotes(row: Row, notes: string[]) {
  if (notes.length === 0) return;
  row.note.classList.remove("hidden");
  clear(row.note);
  for (const n of notes.slice(0, 3)) row.note.append(h("div", {}, `ⓘ ${n}`));
  if (notes.length > 3) row.note.append(h("div", {}, t("… 외 {0}건", notes.length - 3)));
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
    toast(t("업로드할 파일이 없습니다 (바로가기 링크는 제외됩니다)"), "err");
    return;
  }

  // No confirmation dialog: the files go straight to the terminal's current folder (or the home
  // folder when the server has no folder tracking). Existing files are never overwritten silently;
  // the result row offers "overwrite" when something was skipped. The row's cancel button stops it.
  void startUpload({ paths, names: info.names, itemCount: info.files + info.dirs, target }, target.dest ?? target.cwd ?? "~", false);
}

/** Upload files and folders chosen in the "내 PC" panel (`names` inside `localDir`) to the server folder `dest`. */
export function startPanelUpload(o: { serverId: string; serverName: string; localDir: string; names: string[]; dest: string; onDone?: () => void }) {
  const target: UploadTarget = { serverId: o.serverId, serverName: o.serverName, cwd: null, type: () => {}, isOpen: () => false, dest: o.dest, onDone: o.onDone };
  void startUpload({ paths: [], names: o.names, itemCount: o.names.length, target, panel: { localDir: o.localDir } }, o.dest, false);
}

async function startUpload(job: Job, dest: string, replace: boolean) {
  const { paths, names, itemCount, target } = job;
  const label = names.length === 0 ? t("파일") : names[0] + (itemCount > 1 ? t(" 외 {0}개", itemCount - 1) : "");
  const row = newRow({ arrow: "↑", label, dest: `→ ${dest}`, first: t("연결하는 중…"), up: true });

  try {
    const report = job.panel
      ? await api.sftpUploadPanel(row.id, target.serverId, job.panel.localDir, names, dest, replace)
      : await api.sftpUpload(row.id, target.serverId, paths, dest, replace);
    finish(row, report, job);
  } catch (e) {
    fail(row, errText(e));
  }
}

function fail(row: Row, message: string) {
  row.bar.classList.add("hidden");
  row.el.classList.add("bad");
  row.text.className = "tx-text";
  row.text.textContent = t("✗ 업로드 실패: {0}", message);
  clear(row.buttons);
  row.buttons.append(closeButton(row));
}

function finish(row: Row, r: UploadReport, job: Job) {
  const { target } = job;
  if (r.uploaded > 0 || r.kept_partial.length > 0) target.onDone?.();
  clear(row.buttons);
  row.text.className = "tx-text";
  row.destEl.textContent = `→ ${r.dest}`; // the resolved absolute path (`~` expanded)
  const parts: string[] = [];
  if (r.uploaded) parts.push(t("{0}개 업로드 ({1})", r.uploaded, fmtBytes(r.bytes)));
  if (r.resumed) parts.push(t("{0}개는 이어서 올림", r.resumed));
  if (r.skipped_existing) parts.push(t("{0}개 이미 있어 건너뜀", r.skipped_existing));
  if (r.failed.length) parts.push(t("{0}개 실패", r.failed.length));
  if (r.left_out.length) parts.push(t("{0}개 제외(바로가기 등)", r.left_out.length));
  const summary = parts.join(" · ") || t("변경 없음");
  const keptMsg = t("올리던 파일 {0}개는 서버에 숨김 임시 파일(.이름.ess-part)로 남아 있습니다. 같은 파일을 다시 올리면 이어서 올라갑니다.", r.kept_partial.length);

  if (r.cancelled) {
    row.bar.classList.add("hidden");
    row.el.classList.add("warn");
    row.text.textContent = r.kept_partial.length > 0 ? t("⏹ 취소됨 — {0}", summary) : t("⏹ 취소됨 — {0}. 중간 파일은 서버에서 정리했습니다.", summary);
  } else if (r.failed.length) {
    row.bar.value = row.bar.max;
    row.el.classList.add("warn");
    row.text.textContent = `⚠ ${summary}`;
    const first = r.failed[0];
    row.text.append(h("div", { class: "muted" }, `${first.path}: ${first.error}${r.failed.length > 1 ? t(" … 외 {0}건", r.failed.length - 1) : ""}`));
  } else {
    row.bar.value = row.bar.max;
    row.el.classList.add("ok");
    row.text.textContent = `✓ ${summary}`;
  }
  clear(row.note);
  row.note.classList.add("hidden");
  showNotes(row, r.notes);
  if (r.kept_partial.length > 0) {
    row.text.append(h("div", { class: "tx-resume" }, `⏯ ${t("이어올리기 가능")} — ${keptMsg}`));
    row.buttons.append(h("button", {
      class: "btn small primary",
      title: t("남은 임시 파일을 확인하고 이어서 올립니다 (원본이 바뀌었으면 처음부터)"),
      onclick: () => { dropRow(row); void startUpload(job, r.dest, false); },
    }, t("이어올리기")));
  }

  if (!r.cancelled && r.skipped_existing > 0) {
    // Files that already existed were left alone; replacing them is a deliberate second step.
    row.buttons.append(h("button", {
      class: "btn small",
      title: t("서버에 이미 있던 같은 이름의 파일을 새 파일로 바꿉니다"),
      onclick: () => {
        dropRow(row);
        void startUpload(job, r.dest, true);
      },
    }, t("덮어쓰기로 다시")));
  }

  if (!r.cancelled && !job.panel && (r.uploaded > 0 || r.skipped_existing > 0)) {
    // Typing into the shell is only done on an explicit click: the shell may be in vim or a prompt.
    const sameDir = target.cwd !== null && target.cwd.replace(/\/+$/, "") === r.dest.replace(/\/+$/, "");
    const cmd = sameDir ? "ls -lh" : `ls -lh -- ${shQuote(r.dest)}`;
    const ls = h("button", {
      class: "btn small",
      title: t("터미널에 `{0}` 를 입력합니다", cmd),
      onclick: () => {
        if (!target.isOpen()) return void toast(t("연결이 끊겨 입력할 수 없습니다"), "err");
        target.type(cmd + "\n");
      },
    }, t("ls 실행"));
    row.buttons.append(ls);
  }
  row.buttons.append(closeButton(row));
}

// ---- download -----------------------------------------------------------------------------

export interface DownloadJob {
  serverId: string;
  /// Remote folder the names are in (absolute).
  dir: string;
  names: string[];
  /// Save into this folder of the "내 PC" panel instead of asking (the backend only accepts the folder that panel shows).
  localDir?: string;
  /// Called when something was saved, so a file listing can refresh.
  onDone?: () => void;
}

/// Download files/folders from a server's folder. Without `localDir` a native folder picker asks where to
/// save them (the app, not this page, picks the local path); `reuseDir` repeats the previous choice.
export async function startDownload(job: DownloadJob, replace = false, reuseDir = false) {
  const label = job.names[0] + (job.names.length > 1 ? t(" 외 {0}개", job.names.length - 1) : "");
  const row = newRow({
    arrow: "↓", label, dest: `← ${job.dir}`, up: false,
    first: job.localDir || reuseDir ? t("연결하는 중…") : t("저장할 폴더를 선택하세요…"),
  });
  try {
    const report = job.localDir
      ? await api.sftpDownloadPanel(row.id, job.serverId, job.dir, job.names, job.localDir, replace)
      : await api.sftpDownload(row.id, job.serverId, job.dir, job.names, replace, reuseDir);
    if (report === null) {
      // The user closed the folder picker: nothing happened.
      dropRow(row);
      return;
    }
    finishDownload(row, report, job);
  } catch (e) {
    row.bar.classList.add("hidden");
    row.el.classList.add("bad");
    row.text.className = "tx-text";
    row.text.textContent = t("✗ 받기 실패: {0}", errText(e));
    clear(row.buttons);
    row.buttons.append(closeButton(row));
  }
}

function finishDownload(row: Row, r: DownloadReport, job: DownloadJob) {
  if (r.downloaded > 0 || r.kept_partial.length > 0) job.onDone?.();
  clear(row.buttons);
  row.text.className = "tx-text";
  row.destEl.textContent = `→ ${r.dest}`;
  const parts: string[] = [];
  if (r.downloaded) parts.push(t("{0}개 저장 ({1})", r.downloaded, fmtBytes(r.bytes)));
  if (r.resumed) parts.push(t("{0}개는 이어서 받음", r.resumed));
  if (r.skipped_existing) parts.push(t("{0}개 이미 있어 건너뜀", r.skipped_existing));
  if (r.failed.length) parts.push(t("{0}개 실패", r.failed.length));
  if (r.left_out.length) parts.push(t("{0}개 제외(바로가기·저장할 수 없는 이름 등)", r.left_out.length));
  const summary = parts.join(" · ") || t("변경 없음");
  const keptMsg = t("받던 파일 {0}개는 받는 폴더에 숨김 임시 파일(.이름.ess-part)로 남아 있습니다. 같은 파일을 다시 받으면 이어서 받습니다.", r.kept_partial.length);
  if (r.cancelled) {
    row.bar.classList.add("hidden");
    row.el.classList.add("warn");
    row.text.textContent = r.kept_partial.length > 0 ? t("⏹ 취소됨 — {0}", summary) : t("⏹ 취소됨 — {0}. 중간 파일은 지웠습니다.", summary);
  } else if (r.failed.length) {
    row.bar.value = row.bar.max;
    row.el.classList.add("warn");
    row.text.textContent = `⚠ ${summary}`;
    const first = r.failed[0];
    row.text.append(h("div", { class: "muted" }, `${first.path}: ${first.error}${r.failed.length > 1 ? t(" … 외 {0}건", r.failed.length - 1) : ""}`));
  } else {
    row.bar.value = row.bar.max;
    row.el.classList.add("ok");
    row.text.textContent = `✓ ${summary}`;
  }
  clear(row.note);
  row.note.classList.add("hidden");
  showNotes(row, r.notes);
  if (r.kept_partial.length > 0) {
    row.text.append(h("div", { class: "tx-resume" }, `⏯ ${t("이어받기 가능")} — ${keptMsg}`));
    row.buttons.append(h("button", {
      class: "btn small primary",
      title: t("남은 임시 파일을 확인하고 이어서 받습니다 (원본이 바뀌었으면 처음부터)"),
      onclick: () => { dropRow(row); void startDownload(job, false, true); },
    }, t("이어받기")));
  }
  if (!r.cancelled && r.skipped_existing > 0) {
    row.buttons.append(h("button", {
      class: "btn small",
      title: t("이 PC에 이미 있던 같은 이름의 파일을 새로 받은 파일로 바꿉니다"),
      onclick: () => { dropRow(row); void startDownload(job, true, true); },
    }, t("덮어쓰기로 다시")));
  }
  row.buttons.append(closeButton(row));
}

/** Drop everything (used when the vault locks): running transfers were cancelled in the backend. */
export function resetTransfers() {
  live.clear();
  clear(rows);
  clear(cwdLine);
  clear(tipLine);
  refreshBarVisibility();
}
