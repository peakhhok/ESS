import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { tr, trDeep, trFields } from "./i18n";
import { emit as tauriEmit, listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";

/** Commands whose answer is data (logs, files, chats) or is translated where it is drawn (the security report). */
const AS_IS = new Set(["batch_stage", "batch_unstage", "batch_start", "batch_state", "batch_output", "batch_continue", "batch_stop", "batch_export_csv", "save_export", "batch_open_folder", "vuln_scan", "vuln_latest", "open_window", "window_count", "diagram_get", "diagram_save", "lab_exec", "security_report", "win_security_report", "win_volumes", "win_folder", "win_firewall", "certs_list", "report_notes", "fetch_logs", "log_sources", "custom_log_list", "custom_log_files", "browser_list", "local_list", "local_roots", "browser_read_text", "browser_search", "chat_get", "chat_list", "ai_ask", "overview", "forward_list", "command_help", "terminal_write", "account_names", "account_history", "session_log_read", "session_log_list", "activity_list", "report_saved_list", "report_saved_latest", "services_list", "service_status", "risky_services", "groups_list", "fs_usage", "dir_sizes", "containers_list", "container_logs", "updates_list", "account_list", "acct_overview_get", "report_saved_read", "command_save", "command_delete", "command_order", "org_call", "serial_ports", "console_save", "console_delete", "rdp_save", "rdp_delete", "rdp_connect", "rdp_cert_check", "vaultacct_list", "vaultacct_add", "vaultacct_add_keyonly", "sudo_reveal", "backup_export", "backup_pick", "csv_save_template", "sandbox_pick_msi", "sandbox_pick_image", "session_log_export", "drop_info", "vi_vimrc_text", "vault_info"]);
/** Of those, the fields that hold a sentence ESS wrote: they are translated, the rest stays as it came. */
const SENTENCES: Record<string, readonly string[]> = {
  batch_state: ["message", "summary"], lab_exec: ["detail"], custom_log_files: ["note"], dir_sizes: ["error"],
  risky_services: ["label"], overview: ["import_error"], win_volumes: ["message"], win_folder: ["message"], win_firewall: ["message"],
  org_call: ["message", "detail", "note", "error", "link_error"],
  csv_pick_servers: ["message"], ai_exec_plan: ["reason"],
  // a rule's `text` is sent back to find the rule again, so it stays as the server wrote it
  firewall_status: ["note", "to", "from", "action", "default_in", "tools"],
};

// The practice network's devices are looked up by name. A Korean name is shown in the language in use
// everywhere (also inside composed lines) and turned back when it is sent to the backend again.
const SIM_NAMES = ["PC-영업1", "PC-영업2", "PC-경리", "서버1", "서버2"];
const simReal = (shown: string) => SIM_NAMES.find((n) => tr(n) === shown) ?? shown;
function simShown<T>(v: T): T {
  if (typeof v === "string") return SIM_NAMES.reduce<string>((s, n) => s.split(n).join(tr(n)), v) as unknown as T;
  if (Array.isArray(v)) return v.map(simShown) as unknown as T;
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, simShown(x)])) as T;
  return v;
}

/** Commands that change which passwords or accounts ESS keeps for a server. */
const CREDS = /^(vaultacct_(add|adopt|update|remove|rotate|create|set_password|sudo_set|key_set|login_method)|add_server|update_server|set_password|set_sudo|set_root|server_passwords_save|sshd_(register|forget)_sudo|sudo_rule_(save|delete)|account_act|group_act|convert_to_key|rotate_key|rotate_batch_start|password_rotate|backup_load|unlock)/;

// ---- errors from servers: written to the ESS 로그, and the menu icon of the page that asked blinks (see main.ts)

/** Which page is open: main.ts says. Read when a command starts, as the user may have moved on when it fails. */
let pageNow: () => string = () => "";
export function setPageProvider(f: () => string) { pageNow = f; }

export interface ServerError { cmd: string; server: string | null; message: string; view: string }
/** The connection to a server (or to the organization's host) failed, or the server refused or did not finish something. */
const FROM_SERVER = /^(remote error|host key problem):/;
/** Not faults: a first connection asks to trust the fingerprint, and a sudo password is asked for when needed. */
const EXPECTED = /not trusted yet|아직 확인하지 않았|sudo.*(비밀번호|password)|(비밀번호|password).*sudo|취소/i;
/** Looking around a folder or asking the helper: only a lost connection counts there, not "no such file". */
const LOOKING = /^(browser_|command_help|netlab_|lab_|ai_)/;
const LOST = /timed out|refused|unreachable|no route|disconnect|reset|닿을 수 없/i;
const serverOf = (args?: Record<string, unknown>): string | null => {
  const v = args?.serverId ?? args?.server_id ?? args?.id;
  return typeof v === "string" ? v : null;
};
function serverError(cmd: string, args: Record<string, unknown> | undefined, message: string, view: string) {
  // a terminal that dropped says so itself; its typing and resizing are not another error
  if (cmd.startsWith("terminal_") || EXPECTED.test(message) || (LOOKING.test(cmd) && !LOST.test(message))) return;
  // a member asks the organization's host by itself, from whatever page is open: that is about 조직
  const about = cmd === "org_call" && String(args?.op ?? "").startsWith("m_") ? "org" : view;
  window.dispatchEvent(new CustomEvent<ServerError>("ess-server-error", { detail: { cmd, server: serverOf(args), message, view: about } }));
}

/** Where the remote screen goes in this page: CSS pixels, and the page's pixel ratio. */
export interface RdpArea { x: number; y: number; width: number; height: number; ratio: number; fixedWidth?: number; fixedHeight?: number }

/** `invoke`, with the sentences the backend wrote (Korean) shown in the language in use. */
async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  // Errors are passed on as they are (the screens show them through `errText`, which translates).
  let r: T;
  const view = pageNow();
  try {
    r = await tauriInvoke<T>(cmd, args);
  } catch (err) {
    const msg = typeof err === "string" ? err : "";
    if (FROM_SERVER.test(msg)) serverError(cmd, args, msg, view);
    // a command that failed may have written an error to the ESS 로그: let the menu look again
    if (cmd !== "activity_error_count") window.dispatchEvent(new Event("ess-cmd-failed"));
    throw err;
  }
  // a Windows server's failure comes back inside the answer
  const win = (r as { error?: { kind?: string; message?: string } } | null)?.error;
  if (cmd.startsWith("win_") && win?.message && ["unreachable", "timeout", "denied", "other"].includes(win.kind ?? "")) serverError(cmd, args, win.message, view);
  // the passwords or accounts ESS keeps may have changed: what a server answered about administrator rights is asked again
  if (CREDS.test(cmd)) window.dispatchEvent(new Event("ess-creds-changed"));
  if (SENTENCES[cmd]) return trFields(r, SENTENCES[cmd]);
  if (AS_IS.has(cmd)) return r;
  return cmd.startsWith("netlab_") ? simShown(trDeep(r)) : trDeep(r);
}

// 📜 일괄 작업
export interface BatchStaged { id: string; name: string; size: number; sha256: string }
export interface BatchJob {
  servers: string[];
  command: string | null;
  script_id: string | null;
  helper_ids: string[];
  cwd: string | null;
  timeout_secs: number;
  admin: boolean;
  sudo_password: string | null;
  collect_dir: boolean;
  collect_paths: string[];
  send: { dest: string; if_exists: "skip" | "backup" | "overwrite"; mode: string | null; owner: string | null; file_ids: string[] } | null;
  canary: boolean;
  stop_on_fail: boolean;
  stamp: string;
}
export type BatchState = "waiting" | "running" | "ok" | "failed" | "error" | "skipped" | "stopped";
export interface BatchServerResult {
  server_id: string;
  name: string;
  state: BatchState;
  code: number | null;
  timed_out: boolean;
  output_head: string;
  output_lines: number;
  output_cut: boolean;
  output_hash: string;
  fetched: { name: string; size: number; saved: boolean }[];
  left_out: { name: string; size: number; why: string }[];
  put: { path: string; state: string }[];
  incomplete: boolean;
  message: string;
  secs: number;
}
/** One server's answer to "can ESS log in?" (before a batch starts). */
export interface LoginCheckRow { server_id: string; name: string; user: string; ok: boolean; reason: string }
export interface BatchSnapshot { results: BatchServerResult[]; finished: boolean; folder: string | null; summary: string }

export interface Server {
  id: string;
  name: string;
  host: string;
  port: number;
  user: string;
  key_id: string;
  tags: string[];
  host_key_fingerprint: string | null;
  authorized_options: string | null;
  stale_key_ids: string[];
  note: string;
  /** Id of the jump host this server is reached through, or null for a direct connection. */
  via: string | null;
  /** Marked as a jump host (bastion): listed apart from the servers one logs into. */
  jump_only: boolean;
  /** "계정 없이 연결": no account or key is stored; the login is typed each time a terminal opens. */
  ask_login?: boolean;
  /** Saved local port forwards (ssh -L) of this server. */
  forwards: Forward[];
  /** Record this server's terminal sessions, encrypted (세션 기록). */
  session_log: boolean;
  /** Colour marking the server: "" = automatic (red for prod), "none", or a colour name. */
  color: string;
  /** Not empty = the CSV import could not switch this server to a key (the reason); it waits for a retry or delete. */
  import_error: string;
}

/** One saved terminal recording. */
export interface SessionLogInfo { id: string; server_id: string; server_name: string; started: number; bytes: number }
export interface SessionLogText { server_name: string; started: number; text: string; cut: boolean }

/** A saved port forward: 127.0.0.1:local_port on this PC -> dest_host:dest_port as seen from the server. */
export interface Forward {
  id: string;
  name: string;
  local_port: number;
  dest_host: string;
  dest_port: number;
}
export type ForwardInput = Omit<Forward, "id">;
/** Live state of a forward that is on (a forward that is off has no entry). */
export interface ForwardStatus {
  server_id: string;
  forward_id: string;
  state: "starting" | "running" | "dropped";
  /** Why it dropped. */
  detail: string;
  /** Latest problem of a single connection (the forward keeps working). */
  last_error: string | null;
  active: number;
  total: number;
}

export type SshdAdmin = "root" | "sudo" | "need_password" | "wrong_password" | "no_sudo" | "no_sshd" | { failed: string };

export interface SshdFinding {
  level: "good" | "info" | "warn" | "bad";
  title: string;
  detail: string;
}

export interface SshdStatus {
  admin: SshdAdmin;
  sshd_path: string | null;
  version: string | null;
  effective: [string, string][] | null;
  lines: { file: string; line: number; text: string }[];
  has_match: boolean;
  findings: SshdFinding[];
  /** The free-form lines (Match …) kept at the end of ESS's own sshd drop-in file. */
  advanced: string;
  ess_inline?: boolean;
}

export type SshdChangeKind = "password_login_off" | "password_login_on" | "root_login_off" | "root_login_key_only" | "revert";

export interface ChangeReport {
  outcome: "applied" | "rolled_back" | "auto_restore_pending" | "not_applied";
  detail: string;
}

/** One sudo rule the app can write: `who ALL=(run_as) [NOPASSWD:] [NOEXEC:] commands`. */
export interface SudoRule { id: string; who: string; run_as: string; nopasswd: boolean; noexec: boolean; commands: string[]; note: string }
export interface SudoEntry { who: string; hosts: string; run_as: string; nopasswd: boolean | null; tags: string[]; commands: string[] }
export interface SudoFile { path: string; name: string; kind: "main" | "rule" | "org" | "other"; entries: SudoEntry[]; text: string; rule: SudoRule | null; ignored: string }
export interface SudoStatus { admin: SshdAdmin; message: string; valid: boolean; problem: string; notes: string[]; include_ok: boolean; visudo: boolean; login_user: string; files: SudoFile[]; users: string[]; groups: string[] }
export interface SudoPreview { line: string; file: string; warnings: string[] }
export interface SudoReport { outcome: ChangeReport["outcome"]; detail: string; warnings: string[]; effective: string }
/** What an account may do with sudo: nothing, with its password, or without asking. */
export type SudoMode = "none" | "ask" | "nopasswd";

export interface ConvertReport {
  key_label: string;
  password_login: ChangeReport | null;
  password_login_error: string | null;
}

export interface KeyInfo {
  id: string;
  label: string;
  /** `key` = SSH key pair, `password` = account password. */
  kind: "key" | "password";
  algorithm: string;
  fingerprint: string;
  public_openssh: string;
  created_at: number;
  retired_at: number | null;
  servers_using: number;
  stale_on: number;
  due_for_rotation: boolean;
  /** Password entries: the rules a rotation follows, when the password was last changed, and an interrupted rotation. */
  policy?: PasswordPolicy | null;
  changed_at?: number | null;
  rotation_pending?: boolean;
}

/** An account the user registered on a server (the password itself never comes here). */
export interface VaultAccount {
  id: string;
  user: string;
  note: string;
  created_at: number;
  changed_at: number | null;
  policy: PasswordPolicy | null;
  /** Older than its policy's reminder. */
  due: boolean;
  /** A new password of an interrupted rotation is waiting in the vault. */
  pending: boolean;
  /** The key this account logs in with (an entry of `Overview.keys`), if it has one of its own. */
  key_id: string | null;
  /** The vault keeps a password for it (false = registered by key only). */
  has_password: boolean;
}

/** One thing 일괄 회전 can rotate. */
export interface RotateItem {
  key: string;
  server_id: string;
  server_name: string;
  kind: "key" | "password";
  account: string;
  account_id: string | null;
  label: string;
  changed_at: number;
  due: boolean;
  eligible: boolean;
  why: string;
}

export type { LoginRules } from "./loginmethods";
import type { LoginRules } from "./loginmethods";
export interface PasswordCheck { user: string; state: "ok" | "mismatch" | "locked" | "unknown" }
export interface AccountCreateReport { created: boolean; steps: { what: string; ok: boolean; detail: string }[] }

export interface PasswordPolicy {
  min_len: number;
  upper: boolean;
  lower: boolean;
  digit: boolean;
  symbol: boolean;
  no_ambiguous: boolean;
  /** Days until a rotation is recommended; 0 = never. */
  max_age_days: number;
}

export interface PasswordRotationReport {
  ok: boolean;
  resumed: boolean;
  pending: boolean;
  servers: { server_id: string; name: string; outcome: "applied" | "not_applied" | "rolled_back" | "error" | "revert_failed" | "skipped" | "auto_restore_pending"; detail: string }[];
}

export interface Settings {
  auto_lock_secs: number;
  rotation_reminder_days: number;
  default_authorized_options: string | null;
  check_updates: boolean;
  /** Closed-network mode: features that need the internet are off. */
  airgap: boolean;
  /** 🛡 취약점: ask the public vulnerability database (api.osv.dev) about a server's packages. Off by default. */
  vuln_check: boolean;
  auto_cwd_tracking: boolean;
  auto_fix_vi: boolean;
  /** Delete a retired key this many days after retirement; 0 = keep until deleted by hand. */
  retired_key_days: number;
  /** Delete session recordings older than this many days; 0 = keep until deleted by hand. */
  session_log_days: number;
  /** Terminal look: font size (pt), font family list ("" = built-in), theme id, cursor shape, scrollback lines. */
  term_font_size: number;
  term_font: string;
  term_theme: string;
  term_cursor: string;
  term_scrollback: number;
  /** The AI helper (the user's own Claude Code) is on. */
  ai_enabled: boolean;
  /** Model name for Claude Code; empty = its default. */
  ai_model: string;
  /** Keep conversations in the vault. */
  ai_save_history: boolean;
  /** Version of the 'turn Claude Code on' notice the user approved (0 = never). */
  ai_ack_enable?: number;
  /** Version of the 'run commands' notice the user approved (0 = never). */
  ai_ack_exec?: number;
}

export interface AiStatus {
  available: boolean;
  version: string | null;
  logged_in: boolean | null;
  auth_method: string | null;
  api_key_env: boolean;
  platform: string;
}

export interface AiWindow {
  utilization: number;
  resets_at: number | null;
}

export type AiEvent =
  | { t: "prepared"; redacted: number; truncated: boolean }
  | { t: "text"; text: string }
  | { t: "usage"; input_tokens: number; output_tokens: number }
  | { t: "limits"; five_hour: AiWindow | null; seven_day: AiWindow | null; status: "ok" | "warning" | "rejected" | null }
  | { t: "error"; message: string }
  | { t: "done" };

export interface ChatMessage {
  role: "user" | "assistant";
  text: string;
  at: number;
  attachments: string[];
  input_tokens: number;
  output_tokens: number;
  /** "exec" = results of commands run on a server (data for the AI). */
  kind: string;
}

export type ExecLevel = "auto" | "approve" | "danger" | "blocked";

/** One command the AI asked for, and what would happen to it. */
export interface PlannedCommand {
  command: string;
  level: ExecLevel;
  root: boolean;
  reason: string;
  run: string;
}

export interface ExecOut {
  ran: boolean;
  code: number | null;
  output: string;
  truncated: boolean;
  timed_out: boolean;
  /** `grep` found nothing: an answer, not a failure. */
  no_match: boolean;
}

export interface Chat {
  id: string;
  title: string;
  created: number;
  updated: number;
  messages: ChatMessage[];
}

export interface ChatInfo {
  id: string;
  title: string;
  updated: number;
  count: number;
}

export interface AiAsk {
  id: string;
  question: string;
  history: { role: string; text: string }[];
  attachments: { title: string; text: string }[];
  exec_server_id: string | null;
}

/** Result of "make sure folder tracking is installed" when a terminal opens. */
export type Tracking =
  | { state: "skipped" | "installed" | "already_present" }
  | { state: "failed"; detail: string };

/** The server's `vi`: "compat" = Vi-compatible mode (Insert/arrow keys misbehave while typing); "fixed" = it was, and ~/.vimrc was created just now. */
export type ViState = "skipped" | "ok" | "compat" | "fixed" | "missing" | "unknown";
export type VimrcOutcome = "created" | "already_exists" | "removed" | "absent" | "changed_by_user";

export interface OpenInfo {
  tracking: Tracking;
  vi: ViState;
  /** The account the terminal was really entered with (an organization server uses the organization's admin account). */
  login_user: string;
  /** The organization's account was refused, so the server's own entry in the vault was used instead. */
  fell_back: boolean;
}

export interface UpdateInfo {
  version: string;
  current_version: string;
  notes: string | null;
  date: string | null;
}

export interface Overview {
  servers: Server[];
  /** Ids of servers whose sudo password is kept in the vault. */
  sudo_servers: string[];
  /** Servers whose root password is stored (for a `sudo` that asks for it). */
  root_servers?: string[];
  keys: KeyInfo[];
  settings: Settings;
  /** 커스텀 명령어, in the order shown. */
  commands: CustomCommand[];
  /** 스위치: devices reached through a serial (COM) port. Never SSH servers. */
  consoles: Console[];
  /** 원격 데스크톱: Windows machines opened with mstsc (the password stays in the vault). */
  rdp: RdpHost[];
  /** 샌드박스: throw-away Linux systems on this PC (each also appears in `servers`). */
  sandboxes: Sandbox[];
  /** Organization-member mode: this is the empty temporary workspace, not the personal vault. */
  workspace: boolean;
}

/** A switch or router console: how to talk to it through a serial port (a Cisco console is 9600 8N1, no flow control). */
export interface Console {
  id: string; name: string; port: string; baud: number; data_bits: number;
  parity: "none" | "odd" | "even"; stop_bits: number; flow: "none" | "hardware" | "software";
  /** Device type, so the helper knows its commands: "cisco", or "" for none. */
  vendor: "" | "cisco"; note: string;
}
/** A Windows machine opened with the system's mstsc. */
export interface RdpHost { id: string; name: string; host: string; port: number; user: string; domain: string; note: string; has_password: boolean }
export interface WinError { kind: "unreachable" | "untrusted" | "denied" | "timeout" | "unsupported" | "no_account" | "other"; message: string }
export type WinAnswer<T> = { data?: T; error?: WinError };
export interface WinStatus {
  os?: { name: string; caption: string; version: string; uptime: number; mem_total: number; mem_free: number; domain: boolean };
  cpu?: { name: string; cores: number; load: number };
  disks?: { id: string; label: string; size: number; free: number }[];
  ips?: string[];
  procs?: { name: string; pid: number; mem: number }[];
  stopped?: { name: string; display: string }[];
  errors: { section: string; message: string }[];
}
export interface WinAccount {
  name: string; description: string; disabled: boolean; locked: boolean; no_password_needed: boolean; no_expire: boolean;
  builtin_admin: boolean; admin: boolean; groups: string[]; last_login: string | null; password_days: number | null;
}
export interface WinAccounts { accounts: WinAccount[]; admin_group: string; errors: { section: string; message: string }[] }
export interface WinPartial { section: string; message: string }
export interface WinVolumes {
  volumes?: { id: string; label: string; fs: string; size: number; free: number; removable: boolean }[];
  disks?: { name: string; media: string; size: number; health: string; status: string }[];
  errors: WinPartial[];
}
export interface WinFolderEntry { name: string; dir: boolean; link: boolean; hidden: boolean; size: number | null; partial: boolean; modified: number; owner: string; access: string[] }
export interface WinFolder { path: string; entries: WinFolderEntry[]; more: number }
export interface WinFwRule { name: string; title: string; group: string; on: boolean; allow: boolean; proto: string; ports: string; from: string; program: string; profile: string }
export interface WinFirewall {
  profiles?: { name: string; on: boolean; inbound: string }[];
  rules?: WinFwRule[];
  listening?: { port: number; process: string }[];
  errors: WinPartial[];
}
export type WinFwAction =
  | { kind: "add"; allow: boolean; proto: "tcp" | "udp"; ports: string; from: string }
  | { kind: "toggle"; name: string; on: boolean }
  | { kind: "delete"; name: string }
  | { kind: "profiles"; on: boolean };
/** `password`: null keeps the stored one, "" removes it. */
export interface RdpInput { id: string; name: string; host: string; port: number; user: string; domain: string; note: string; password: string | null }
export interface SerialPortEntry { name: string; description: string }

/** A throw-away Linux on this PC (WSL). It owns one ordinary server entry (`server_id`) at 127.0.0.1:`port`. */
export interface Sandbox {
  id: string; name: string; engine: "wsl"; distro: string;
  /** Its name in the Microsoft list, or "file". */
  base: string; port: number; user: string; server_id: string; key_id: string; created_at: number;
  /** The scenarios planted when it was made. */
  scenarios: string[]; note: string;
}
export interface WslStatus { state: "ready" | "missing" | "error"; version: string; can_name_install: boolean; detail: string; windows: boolean }
export interface WslSetupDone { outcome: "ok" | "declined" | "failed"; code: number; status: WslStatus }
export interface OnlineDistro { name: string; friendly: string }
export interface SandboxInstalled { distro: string; running: boolean }
/** A problem that can be planted; `reason` says why it cannot be picked here. */
export interface ScenarioInfo {
  id: string; title_ko: string; title_en: string; desc_ko: string; desc_en: string; items_ko: string[]; items_en: string[];
  available: boolean; reason: "" | "airgap" | "engine" | "family";
}
export interface SandboxMade { sandbox: Sandbox; applied: string[]; failed: string[] }

/** A command line the user keeps to put into a terminal with one click. */
export interface CustomCommand { id: string; name: string; command: string }

export interface ServerInput {
  name: string;
  host: string;
  port: number;
  user: string;
  key_id: string;
  tags: string[];
  authorized_options: string | null;
  note: string;
  via: string | null;
  jump_only: boolean;
  session_log?: boolean;
  color?: string;
  /** "계정 없이 연결": nothing but the name and place is stored. */
  ask_login?: boolean;
}

/** One usable line of the server CSV (the passwords are only in this window's memory while the import runs). */
export interface CsvRow {
  line: number; name: string; host: string; port: number; user: string;
  password: string; sudo_password: string; tags: string[]; note: string;
}
export interface CsvPicked { file: string; rows: CsvRow[]; problems: { line: number; message: string }[]; encoding: string }

export type Outcome =
  | "Rotated"
  | "Skipped"
  | { RotatedOldKeyStillAuthorized: { error: string } }
  | { Failed: { stage: "Authorize" | "Verify"; error: string; cleaned_up: boolean } };

export interface RotationReport {
  new_key_id: string | null;
  old_key_retired: boolean;
  servers: { server_id: string; server_name: string; outcome: Outcome }[];
}

export interface HostKeyScan {
  algorithm: string;
  fingerprint: string;
  pinned: string | null;
}

export interface DropInfo {
  files: number;
  dirs: number;
  total_bytes: number;
  names: string[];
  left_out: string[];
}

export interface TransferProgress {
  bytes_done: number;
  bytes_total: number;
  files_done: number;
  files_total: number;
  current: string;
  /** The file in progress continues an earlier attempt from this many bytes. */
  resume_from: number | null;
  /** Bytes in `bytes_done` that were already there from earlier attempts (not sent now). */
  resumed: number;
  /** A one-line message for the user, sent once (e.g. why a file starts over). */
  notice: string | null;
}

export interface UploadReport {
  dest: string;
  uploaded: number;
  skipped_existing: number;
  bytes: number;
  failed: { path: string; error: string }[];
  left_out: string[];
  cancelled: boolean;
  /** Files that continued an earlier attempt. */
  resumed: number;
  /** Files whose unfinished temporary file was kept on the server for the next attempt. */
  kept_partial: string[];
  notes: string[];
}

export interface FileEntry {
  name: string;
  is_dir: boolean;
  is_symlink: boolean;
  size: number;
  /** Unix seconds, if the server reports it. */
  modified: number | null;
  /** Permission bits (e.g. 0o755 = 493), if the server reports them. */
  mode: number | null;
  uid: number | null;
  gid: number | null;
  /** Owner / group names (from `getent` on the server); null = only the numbers are known. */
  owner: string | null;
  group: string | null;
  /** What the logged-in user may do: none = cannot open, read = view only, full; null = unknown (links, no `id` on the server). */
  access: "none" | "read" | "full" | null;
}

export interface TextFile {
  /** All line breaks as "\n"; see `crlf`. */
  content: string;
  size: number;
  mtime: number | null;
  mode: number | null;
  readonly: boolean;
  crlf: boolean;
  mixed_eol: boolean;
}

export interface SaveOutcome {
  saved: boolean;
  conflict: boolean;
  size: number;
  mtime: number | null;
  backup: string | null;
}

export interface SearchHit {
  path: string;
  is_dir: boolean;
  line: number | null;
  snippet: string | null;
}

export interface SearchResult {
  hits: SearchHit[];
  truncated: boolean;
  timed_out: boolean;
}

export interface Listing {
  /** Absolute path that was listed. */
  path: string;
  entries: FileEntry[];
  /** Entries left out because the listing limit was reached. */
  hidden: number;
}

export interface DownloadReport {
  /** Local folder the items were saved in. */
  dest: string;
  downloaded: number;
  skipped_existing: number;
  bytes: number;
  failed: { path: string; error: string }[];
  left_out: string[];
  cancelled: boolean;
  /** Files that continued an earlier attempt. */
  resumed: number;
  /** Files whose unfinished temporary file was kept here for the next attempt. */
  kept_partial: string[];
  notes: string[];
}

/** A file or folder on this PC (the "내 PC" panel). */
export interface LocalEntry {
  name: string;
  is_dir: boolean;
  is_symlink: boolean;
  size: number;
  modified: number | null;
}
export interface LocalListing {
  /** Full path of the folder that was listed. */
  path: string;
  /** The folder above it (null at the top). */
  parent: string | null;
  entries: LocalEntry[];
  hidden: number;
  /** Entries left out because they could not be read (link loops and the like). */
  skipped: number;
}
export interface LocalRoots {
  home: string | null;
  downloads: string | null;
  /** Windows drives (empty elsewhere). */
  drives: { path: string; label: string }[];
}

export interface DragPayload {
  paths?: string[];
  position?: { x: number; y: number };
}

export type TerminalMsg =
  | { kind: "data"; data: string }
  | { kind: "exit"; code: number | null }
  | { kind: "closed" };

/** Tauri rejects with the error string produced by the backend. */
export function errText(e: unknown): string {
  return tr(typeof e === "string" ? e : e instanceof Error ? e.message : String(e));
}

export interface InstallReport {
  ok: boolean;
  admin: SshdAdmin;
  have: string[];
  missing: string[];
  log: string;
  detail: string;
}

export interface DetailSection { title: string; note: string | null; pairs: [string, string][]; columns: string[]; rows: string[][]; lines: string[]; row_tone?: string[]; row_tip?: string[]; cron_col?: number | null }
export interface DetailReport { kind: string; findings: DiskFinding[]; sections: DetailSection[] }
export type DetailKind = "cpu" | "mem" | "temp" | "net";

export type FwBackend = "ufw" | "firewalld" | "nftables" | "iptables";
export interface FwRule { id: string; to: string; action: string; from: string; v6: boolean; text: string }
export interface FirewallStatus {
  admin: SshdAdmin;
  tools: string[];
  backend: FwBackend | null;
  active: boolean;
  default_in: string | null;
  ssh_ports: number[];
  rules: FwRule[];
  note: string | null;
  /** nftables / iptables as the server prints them (only when neither ufw nor firewalld is there). */
  raw: string | null;
  /** The tool that writes the rules (Shorewall, CSF, …): ESS then only reads. */
  manager: string | null;
  /** Ports Docker/Podman publishes (`8080/tcp`): the rules here do not stop them. */
  docker_ports: string[];
}
export type FwAction =
  | { kind: "allow" | "deny"; port: string; proto: "tcp" | "udp" | "any"; from: string | null }
  | { kind: "delete"; items: { id: string; expect: string }[] }
  | { kind: "reorder"; v4: { id: string; expect: string }[]; v6: { id: string; expect: string }[] }
  | { kind: "enable" }
  | { kind: "disable" };

/** One line of the change history kept in the vault (what this app changed on a server, and how it ended). */
export interface ChangeRecord {
  at: number;
  server_id: string;
  server_name: string;
  kind: "firewall" | "sshd" | "ai" | "account" | "sudo" | "fix" | "password";
  summary: string;
  outcome: "applied" | "rolled_back" | "auto_restore_pending" | "not_applied" | "error";
  detail: string;
  /** (name, old value) pairs that undo an applied sshd setting change when handed back to sshdSet. */
  revert?: [string, string][];
}

/** One saved security report in the list (at: unix seconds). */
export interface SavedReportInfo { id: string; server_id: string; server_name: string; at: number; score: number; good: number; info: number; warn: number; bad: number; unknown: number; standard?: string }

/** 서비스 · 컨테이너 · 업데이트 · 예약 작업 · 계정 목록 pages. */
export interface ServiceUnit { name: string; active: string; sub: string; enabled: string; description: string }
export interface ServicesReport { systemd: boolean; init: string; units: ServiceUnit[] }
/** A service the guide says to switch off when it is not needed, as found on one server. */
export interface RiskyService { id: string; label: string; item: string; check_use: boolean; processes: string[]; ports: string[]; connections: number; units: { name: string; active: boolean; enabled: boolean }[]; packages: string[]; sources: string[]; inetd: string[] }
export interface RiskyReport { init: string; services: RiskyService[] }
export interface ContainerInfo { id: string; name: string; image: string; state: string; status: string; ports: string }
export interface ContainersReport { engine: string | null; need_admin: boolean; containers: ContainerInfo[]; error: string | null; admin: SshdAdmin | null }
export interface PkgUpdate { name: string; from: string; to: string; security: boolean; repo: string }
export interface ChangelogReport { ok: boolean; text: string }
export interface UpdatesReport { pm: string | null; packages: PkgUpdate[]; reboot_required: boolean; note: string | null; admin: SshdAdmin | null; refreshed: boolean }
export interface OpResult { ok: boolean; admin: SshdAdmin; output: string; detail: string; reboot_required: boolean }
export interface SchedulesReport { report: DetailReport; admin: SshdAdmin | null }
export interface CertInfo { source: string; kind: "file" | "port"; subject: string; issuer: string; names: string[]; expires: number | null; days_left: number | null; self_signed: boolean }
export interface CertsReport { certs: CertInfo[]; privileged: boolean; openssl: boolean; server_now: number; note: string | null }
export interface CertsOutcome { report: CertsReport; admin: SshdAdmin | null }
/** An account for a program, not a person (no login): listed apart so that "are they all locked?" can be seen at a glance. */
export interface ServiceAccount { name: string; uid: number; shell: string; home: string; password: string; keys: number | null; flags: string[] }
export interface GroupInfo { name: string; gid: number; members: string[]; primary: string[]; system: boolean; admin: boolean }
export interface UserBrief { name: string; uid: number; gid: number; login: boolean }
export interface GroupsReport { groups: GroupInfo[]; users: UserBrief[]; first_normal: number }
export type GroupAction = { kind: "add_member"; group: string; user: string } | { kind: "remove_member"; group: string; user: string } | { kind: "create"; group: string } | { kind: "delete"; group: string };
export interface FsMount { device: string; mount: string; size_kb: number; used_kb: number; avail_kb: number; percent: number }
export interface DirSizes { sizes: { name: string; kb: number }[]; partial: string[]; timed_out: boolean; error: string | null }
export interface AccountListReport { accounts: ServerAccount[]; services: ServiceAccount[]; privileged: boolean; admin: SshdAdmin; os: string | null }

/** 계정·권한 > 통합: what one server answered at the last scan that reached it. */
export interface AccountOverviewServer {
  /** sshd's login settings per account (only the ones ESS reads). Null: could not be read; absent: kept by an earlier build. */
  rules?: LoginRules[] | null;
  /** When `accounts` were read (ms). 0: never. */
  at: number;
  accounts: ServerAccount[];
  services: ServiceAccount[];
  privileged: boolean;
  os: string | null;
  /** The newest try failed: what is above (if anything) is from `at`. */
  error: string | null;
}
/** The same for a Windows server (read over WinRM). */
export interface AccountOverviewWin {
  /** When `accounts` were read (ms). 0: never. */
  at: number;
  accounts: WinAccount[];
  admin_group: string;
  /** Parts the server did not answer. */
  partial: string[];
  error: string | null;
  /** What kind of failure `error` is. */
  kind: WinError["kind"] | null;
}
export interface AccountOverview { version: 1; servers: Record<string, AccountOverviewServer>; windows?: Record<string, AccountOverviewWin> }

/** One line of the ESS 로그: something the user did in the app. */
export interface ActivityEntry { at: number; kind: string; text: string; server?: string }

export type Grade = "good" | "info" | "warn" | "bad" | "unknown";
/** How a check was reached: a command that shows the same thing, and what the server printed. */
export interface SecurityEvidence { command: string; lines: string[]; note: string | null; files: string[] }
/** A fix the report can apply by itself: `kind` + `args` go back to the app unchanged, the rest is for the confirmation. */
/** A value of a fix the user may adjust: a number inside a range, or one of a few words (weakest first). */
export interface SecurityRemedyParam {
  name: string;
  label: string;
  kind: "number" | "choice" | "list";
  min: number;
  max: number;
  unit: string;
  options: string[];
  recommended: string;
  current: string | null;
  lower_is_stricter: boolean;
  /** `Key value` (sshd) or `Key=value` (shell file). */
  sep: string;
}
export interface SecurityRemedy { kind: string; args: string[]; label: string; preview: string[]; params?: SecurityRemedyParam[]; file?: string }
export interface SecurityCheck { grade: Grade; title: string; detail: string; fix: string | null; page: "firewall" | "tools" | "updates" | null; tool?: string | null; remedies?: SecurityRemedy[]; evidence?: SecurityEvidence; /** Titles of ESS findings folded into this KISA item. */ merged?: string[] }
export interface SecuritySection { id: string; title: string; checks: SecurityCheck[] }
export interface SecurityReport {
  admin: SshdAdmin;
  privileged: boolean;
  os: string | null;
  kernel: string | null;
  /** Set when the release no longer gets security updates (absent on reports saved before this). */
  eol?: string;
  /** `sudo` on this server asks for root's password (openSUSE, SLES). */
  asks_root?: boolean;
  score: number;
  /** The score is the share of judged items that pass (a Windows report), not points taken off. */
  ratio?: boolean;
  /** `linux` on a Linux report that holds the KISA items too; unset on older Linux reports and on Windows ones. */
  standard?: string;
  good: number;
  info: number;
  warn: number;
  bad: number;
  unknown: number;
  sections: SecuritySection[];
  /** The short "기본 점검" checklist. */
  baseline: SecurityBaseline[];
  accounts: ServerAccount[];
  notes: string[];
}

/** What is known about one account of a server (reads only) and whether it may be locked or deleted. */
export interface AccountInfoSection { id: string; title: string; lines: string[] }
export interface AccountVerdict { idle: boolean; text: string; signs: string[] }
export interface AccountInfo {
  name: string; uid: number; gid: number; home: string; shell: string; comment: string;
  locked: boolean; locked_by_ess: boolean; logged_in: boolean; processes: number;
  home_kb: number | null; home_files: number | null; outside_files: number; outside_more: boolean;
  block_lock: string | null; block_delete: string | null;
  verdict: AccountVerdict; sections: AccountInfoSection[];
}
export type HomeAction = "keep" | "archive" | "remove";
export type AccountAction = "lock" | "unlock" | { delete: { home: HomeAction } };
export interface AccountReport { ok: boolean; message: string; archive: string | null; notes: string[] }

/** The user's verdict on one finding (kept in the vault). */
export interface ReportNote { server_id: string; section: string; title: string; status: "fixed" | "false_positive" | "accepted"; reason: string; at: number }

/** 🛡 취약점 */
export type VulnGrade = "critical" | "high" | "medium" | "low" | "unknown";
export interface VulnItem { cve: string; ids: string[]; fixed: string | null; score: number | null; grade: VulnGrade; vector: string | null; summary: string; published: string | null; url: string | null; new: boolean; state: "fix" | "open" | "wait" | "skip" }
export interface VulnGroup { package: string; installed: string; fixed: string | null; unfixed: number; score: number | null; grade: VulnGrade; count: number; new: number; fix: number; open: number; wait: number; skip: number; items: VulnItem[] }
export interface VulnPoint { at: number; total: number; critical: number; high: number }
export interface VulnView {
  report: { id: string; server_id: string; server_name: string; at: number; os: string; installed: number; asked: number; cut: boolean } | null;
  groups: VulnGroup[]; total: number; unpatched: number; prev_at: number; new_count: number; resolved: number; history: VulnPoint[];
}
export interface VulnOutcome { kind: "ok" | "unsupported" | "network"; message: string; os: string; installed: number; view: VulnView | null }
export interface VulnProgress { stage: string; done: number; total: number }

export interface SecurityBaseline {
  label: string;
  state: "ok" | "bad" | "unknown" | "na";
  note: string;
  /** Where the details are: a section id (or `accounts-table`) and `|`-separated title fragments. */
  section: string;
  find: string;
}
export interface AccountKey { bits: number; kind: string; fingerprint: string; comment: string }
export interface ServerAccount {
  name: string;
  uid: number;
  gid: number;
  comment: string;
  shell: string;
  home: string;
  can_login: boolean;
  roles: string[];
  password: "set" | "locked" | "empty" | "none" | "unknown";
  pw_changed: number | null;
  expires: number | null;
  last_login: string | null;
  last_checked: boolean;
  /** null: authorized_keys exists but could not be read. */
  keys: AccountKey[] | null;
  home_created: number | null;
  logged_in: boolean;
  flags: string[];
  notes: string[];
}

export interface LogSources { journal: boolean; root: boolean; units: string[]; files: string[] }
export type LogSource = { kind: "system" } | { kind: "ssh" } | { kind: "kernel" } | { kind: "audit" } | { kind: "unit"; value: string } | { kind: "file"; value: string } | { kind: "path"; value: string };
export interface LogQuery { source: LogSource; lines: number; priority: number | null; since: "all" | "hour" | "day" | "week" | "boot" }
export interface LogReport { admin: SshdAdmin; privileged: boolean; lines: string[]; note: string | null }
/** A file or folder of a server that the user registered as a log. */
export interface CustomLog { id: string; label: string; path: string; dir: boolean }
export interface CustomLogFile { path: string; size: number; modified: number }
export interface CustomLogFiles { admin: SshdAdmin; privileged: boolean; files: CustomLogFile[]; note: string | null }

export interface CpuStats { total: number; user: number; system: number; iowait: number; steal: number; per_core: number[] }
export interface MemStats { total: number; used: number; available: number; cached: number; buffers: number; swap_total: number; swap_used: number }
export interface StatTemp { name: string; celsius: number; cpu: boolean }
export interface StatDisk { mount: string; device: string; fstype: string; total: number; used: number }
export interface StatNet { rx_bps: number; tx_bps: number; ifaces: { name: string; rx_bps: number; tx_bps: number }[] }
export interface StatProc { pid: number; user: string; name: string; cmd: string; cpu: number; mem: number; rss: number; threads: number; state: string }
export interface RecStatus { installed: boolean; sched: string; can: string; user: boolean; now: number | null; files: number; bytes: number; last_age: number | null }
export interface RecChange { ok: boolean; admin: SshdAdmin; sched: string; first: boolean; detail: string }
export interface RecPoint {
  t: number; cpu: number | null; cpu_max: number | null; mem: number | null; swap: number | null; load: number;
  rx: number | null; tx: number | null; temp: number | null; disks: [string, number][]; top_cpu: [string, number][]; top_mem: [string, number][];
}
export interface RecFinding { kind: string; level: "bad" | "warn" | "info" | "good"; count: number; t: number; value: number; name: string }
export interface RecHistory { has_data: boolean; from: number; to: number; step: number; samples: number; points: RecPoint[]; findings: RecFinding[] }
export interface ServerStats {
  host: string; os: string; kernel: string; cpu_model: string; cores: number; uptime_secs: number; load: [number, number, number];
  cpu: CpuStats; mem: MemStats; temps: StatTemp[]; disks: StatDisk[]; net: StatNet; procs: StatProc[]; proc_total: number;
}

export interface DiskDev { name: string; parent: string | null; kind: string; size: number; model: string; rotational: boolean | null; fstype: string; label: string; mount: string; read_only: boolean; depth: number }
export interface DiskFs { device: string; mount: string; fstype: string; total: number; used: number; avail: number; pct: number; inodes_total: number; inodes_used: number; inode_pct: number | null; read_only: boolean }
export interface DiskSmart { device: string; healthy: boolean | null; temp_c: number | null; power_on_hours: number | null; reallocated: number | null; pending: number | null; percent_used: number | null; note: string | null }
export interface DiskFinding { level: "bad" | "warn" | "info" | "good"; title: string; detail: string }
export interface DiskReport { devices: DiskDev[]; filesystems: DiskFs[]; raid: string[]; smart: DiskSmart[]; smart_state: "read" | "no_smartctl" | "need_admin" | "wrong_password"; note: string | null; findings: DiskFinding[] }

export interface BackupOptions { keys: boolean; sudo: boolean; history: boolean; chats: boolean; org?: boolean }
export type DiagKind = "switch" | "router" | "firewall" | "server" | "pc" | "ap" | "other" | "label" | "zone";
export interface DiagNode { id: string; kind: DiagKind; x: number; y: number; w: number; h: number; name: string; ip: string; model: string; location: string; note: string; port: string; baud: number; sync_location: boolean }
export interface DiagLink { id: string; a: string; b: string; a_port: string; b_port: string; note: string }
export interface Diagram { nodes: DiagNode[]; links: DiagLink[]; migrated: boolean }

/** 🔀 스위치 → 리눅스 랩 (Docker containers inside a sandbox). */
export interface LabNet { name: string; subnet: string }
export interface LabAttach { net: string; ip: string }
export interface LabNode { name: string; kind: "host" | "router"; image: string; nets: LabAttach[]; gw: string | null; note: string }
export interface LabCheckDef { label: string; node: string; wait: number }
export interface LabSolve { node: string; lines: string[] }
export interface LabTemplate { id: string; title: string; story: string; goals: string[]; nets: LabNet[]; nodes: LabNode[]; checks: LabCheckDef[]; solution: LabSolve[]; tips: string[] }
export interface LabNodeState { name: string; image: string; state: string; nets: [string, string][] }
export interface LabStatus { admin: unknown; detail: string; docker: boolean; daemon: boolean; version: string; pm: string; lab: string | null; nodes: LabNodeState[] }
export interface LabChange { ok: boolean; admin: unknown; detail: string }
export interface LabExec { ok: boolean; out: string; detail: string }
export interface LabCheckResult { label: string; pass: boolean; hint: string; detail: string }

export interface NetlabExercise { id: string; title: string; story: string }
export interface NetlabDevice { name: string; kind: "switch" | "router" | "host"; model: string; lines: string[]; console: boolean }
export interface NetlabStarted { id: string; title: string; story: string; devices: NetlabDevice[]; goals: string[]; prompts: Record<string, string> }
export interface NetlabCmd { usage: string; desc: string }
export interface NetlabCommands { mode: string; tip: string; items: NetlabCmd[] }
export interface NetlabLinkView { a: string; ap: string; a_note: string; b: string; bp: string; b_note: string; down: boolean }
export interface NetlabGraph { links: NetlabLinkView[] }
export interface NetlabDrop { at: string; why: string; hint: string; path: string[] }
export interface NetlabTrace { hops: string[]; drop: NetlabDrop | null }
export interface NetlabPing { ok: boolean; forward: NetlabTrace; back: NetlabTrace | null }
export interface NetlabGoalResult { label: string; expect: boolean; reached: boolean; pass: boolean; detail: string; hint: string }

export interface BackupSummary { created_at: number; includes: BackupOptions; servers: number; keys: number; passwords: number; sudo: number; accounts?: number; history: number; report_notes: number; chats: number; commands: number; consoles: number; rdp?: number; org?: boolean }
export interface MergeReport {
  servers_added: number; servers_skipped: number; servers_invalid: number; keys_added: number; keys_skipped: number;
  sudo_added: number; history_added: number; notes_added: number; chats_added: number; commands_added: number; consoles_added: number; rdp_added?: number; settings_applied: boolean; servers_without_key: number; org_restored?: boolean; org_skipped?: boolean;
}

/** The organization feature (beta build): one backend command, dispatched by name. */
export interface OrgMember { id: string; username: string; role: "root" | "subadmin" | "user"; parent: string | null; parent_name: string | null; disabled: boolean; totp_enrolled: boolean; must_change_password: boolean; last_login: number | null; allowed_ip: string | null; display_name: string; tags: string[]; inherit: boolean; inherit_off: string[] }
export interface OrgServerView { id: string; name: string; host: string; port: number; vault_server_id: string; enrolled_at: number | null; installed: string[]; wanted: string[]; installed_sudo: string[]; wanted_sudo: string[]; admin_account: string | null; locked: boolean; emergency_installed: boolean }
export interface OrgGrant { user_id: string; username: string; server_id: string; server_name: string; expires_at: number | null; active: boolean; sudo: boolean; inherited: boolean; from_name: string | null }
export interface OrgIssued { serial: number; username: string; key_id: string; issued_at: number; valid_before: number; servers: string[] }
export interface VaultInfo { path: string; size: number; modified: number; last_backup_at: number }
export interface OrgView { name: string; root_id: string; ca_public: string; ca_fingerprint: string; members: OrgMember[]; servers: OrgServerView[]; grants: OrgGrant[]; issued: OrgIssued[]; backup_warning: string | null; path: string; settings: { default_password_set: boolean; otp_required: boolean; cert_hours: number; cert_bind_ip: boolean; ip_optional: boolean; member_lock_minutes: number; record_sessions: boolean; record_days: number; record_required: boolean; syslog: { host: string; port: number; tcp: boolean } | null }; retired: { name: string; had: string[]; clean: string[] }[]; admin_account: string; emergency: { exists: boolean; fingerprint: string | null; created_at: number | null; active: boolean } }
export interface OrgNewMember { username: string; initial_password: string }
export interface OrgAccess { account: string; ok: boolean; created: boolean; message: string }
export interface AffectedServer { id: string; name: string }
export interface OrgSync { results: OrgAccess[]; in_line: boolean; leftovers?: string[]; ready?: string[]; note?: string | null }

export const api = {
  /** Which product this is: "personal", "host" (organization administrator) or "member" (organization client). */
  edition: () => invoke<string>("edition"),
  /** Member edition: open the empty temporary workspace (there is no personal vault). `false` = this edition has a vault. */
  workspaceOpen: () => invoke<boolean>("workspace_open"),
  org: <T = unknown>(op: string, args: Record<string, unknown> = {}) => invoke<T>("org_call", { op, args }),
  touch: () => invoke<void>("touch"),
  appVersion: () => invoke<string>("app_version"),
  checkUpdate: () => invoke<UpdateInfo | null>("check_update"),
  installUpdate: () => invoke<void>("install_update"),
  status: () => invoke<{ exists: boolean; unlocked: boolean; workspace: boolean }>("vault_status"),
  create: (password: string) => invoke<string>("create_vault", { password }),
  openWindow: () => invoke<string>("open_window"),
  windowCount: () => invoke<number>("window_count"),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  unlockWithRecovery: (recoveryKey: string, newPassword: string) =>
    invoke<string>("unlock_with_recovery", { recoveryKey, newPassword }),
  lock: () => invoke<void>("lock"),
  /** What locking now would cut off, over all windows. */
  openWork: () => invoke<{ connections: number; transfers: number }>("open_work"),
  changePassword: (current: string, next: string) => invoke<void>("change_password", { current, new: next }),
  newRecoveryKey: (currentPassword: string) => invoke<string>("new_recovery_key", { currentPassword }),
  overview: () => invoke<Overview>("overview"),
  generateKey: (label: string) => invoke<void>("generate_key", { label }),
  importKey: (label: string, text: string, passphrase: string | null) =>
    invoke<void>("import_key", { label, text, passphrase }),
  renameKey: (id: string, label: string) => invoke<void>("rename_key", { id, label }),
  addPassword: (label: string, password: string) => invoke<void>("add_password", { label, password }),
  setPassword: (id: string, password: string) => invoke<void>("set_password", { id, password }),
  passwordRotate: (keyId: string, policy: PasswordPolicy, sudoPassword: string | null) => invoke<PasswordRotationReport>("password_rotate", { keyId, policy, sudoPassword }),
  vaultAcctList: (serverId: string) => invoke<VaultAccount[]>("vaultacct_list", { serverId }),
  vaultAcctAddKeyOnly: (serverId: string, user: string, policy: PasswordPolicy | null) => invoke<VaultAccount>("vaultacct_add_keyonly", { serverId, user, policy }),
  vaultAcctAdd: (serverId: string, user: string, password: string, note: string, policy: PasswordPolicy | null) => invoke<VaultAccount>("vaultacct_add", { serverId, user, password, note, policy }),
  vaultAcctUpdate: (serverId: string, accountId: string, note: string, policy: PasswordPolicy | null) => invoke<void>("vaultacct_update", { serverId, accountId, note, policy }),
  vaultAcctSetPassword: (serverId: string, accountId: string, password: string) => invoke<void>("vaultacct_set_password", { serverId, accountId, password }),
  vaultAcctRemove: (serverId: string, accountId: string) => invoke<void>("vaultacct_remove", { serverId, accountId }),
  vaultAcctReveal: (serverId: string, accountId: string, masterPassword: string) => invoke<{ current: string; pending: string | null }>("vaultacct_reveal", { serverId, accountId, masterPassword }),
  vaultAcctAdopt: (serverId: string, name: string, method: "key" | "password" | "both", policy: PasswordPolicy | null, sudoPassword: string | null) => invoke<{ outcome: string; detail: string; pending: boolean }>("vaultacct_adopt", { serverId, name, method, policy, sudoPassword }),
  vaultAcctRotate: (serverId: string, accountId: string, policy: PasswordPolicy | null, sudoPassword: string | null) => invoke<{ outcome: string; detail: string; pending: boolean }>("vaultacct_rotate", { serverId, accountId, policy, sudoPassword }),
  /** null: cannot be checked here (no administrator rights, or no tool to hash with). */
  accountLoginRules: (serverId: string, users: string[]) => invoke<LoginRules[] | null>("account_login_rules", { serverId, users }),
  vaultAcctVerify: (serverId: string) => invoke<PasswordCheck[] | null>("vaultacct_verify", { serverId }),
  vaultAcctKeySet: (serverId: string, accountId: string, sudoPassword: string | null) => invoke<{ outcome: string; detail: string }>("vaultacct_key_set", { serverId, accountId, sudoPassword }),
  vaultAcctSudoPreview: (user: string, mode: SudoMode) => invoke<SudoPreview | null>("vaultacct_sudo_preview", { user, mode }),
  /** method: key | password | either | both | default (the server's own settings). */
  vaultAcctLoginMethod: (serverId: string, user: string, method: string) => invoke<ChangeReport>("vaultacct_login_method", { serverId, user, method }),
  vaultAcctSudoSet: (serverId: string, user: string, mode: SudoMode, sudoPassword: string | null) => invoke<SudoReport>("vaultacct_sudo_set", { serverId, user, mode, sudoPassword }),
  vaultAcctCreate: (serverId: string, name: string, password: string | null, policy: PasswordPolicy | null, sudoMode: SudoMode, withKey: boolean, sudoPassword: string | null) =>
    invoke<AccountCreateReport>("vaultacct_create", { serverId, name, password, policy, sudoMode, withKey, sudoPassword }),
  sudoReveal: (serverId: string, masterPassword: string) => invoke<string>("sudo_reveal", { serverId, masterPassword }),
  passwordReveal: (keyId: string, masterPassword: string) => invoke<{ current: string; pending: string | null }>("password_reveal", { keyId, masterPassword }),
  backupExport: (masterPassword: string, backupPassword: string, options: BackupOptions) => invoke<string | null>("backup_export", { masterPassword, backupPassword, options }),
  vaultInfo: () => invoke<VaultInfo>("vault_info"),
  backupPick: () => invoke<string | null>("backup_pick"),
  csvPickServers: () => invoke<CsvPicked | null>("csv_pick_servers"),
  csvSaveTemplate: () => invoke<string | null>("csv_save_template"),
  setImportError: (serverId: string, message: string) => invoke<void>("set_import_error", { serverId, message }),
  backupOpen: (password: string) => invoke<BackupSummary>("backup_open", { password }),
  backupLoad: (options: { settings: boolean }) => invoke<MergeReport>("backup_load", { options }),
  backupCancel: () => invoke<void>("backup_cancel"),
  deleteKey: (id: string) => invoke<void>("delete_key", { id }),
  addServer: (input: ServerInput) => invoke<string>("add_server", { input }),
  updateServer: (id: string, input: ServerInput) => invoke<void>("update_server", { id, input }),
  removeServer: (id: string) => invoke<void>("remove_server", { id }),
  updateSettings: (settings: Settings) => invoke<void>("update_settings", { settings }),
  scanHostKey: (serverId: string) => invoke<HostKeyScan>("scan_server_host_key", { serverId }),
  trustHostKey: (serverId: string, fingerprint: string) =>
    invoke<void>("trust_host_key", { serverId, fingerprint }),
  openTerminal: (sessionId: string, serverId: string, cols: number, rows: number, typedUser: string | null = null, typedPassword: string | null = null) =>
    invoke<OpenInfo>("open_terminal", { sessionId, serverId, cols, rows, typedUser, typedPassword }),
  terminalWrite: (id: string, data: string) => invoke<void>("terminal_write", { id, data }),
  terminalResize: (id: string, cols: number, rows: number) => invoke<void>("terminal_resize", { id, cols, rows }),
  terminalClose: (id: string) => invoke<void>("terminal_close", { id }),
  rdpSave: (host: RdpInput) => invoke<RdpHost[]>("rdp_save", { host }),
  rdpDelete: (id: string) => invoke<RdpHost[]>("rdp_delete", { id }),
  rdpConnect: (id: string) => invoke<void>("rdp_connect", { id }),
  // Windows 서버 관리 (WinRM): 읽기만 한다
  winQuery: <T>(id: string, what: "status" | "accounts") => invoke<WinAnswer<T>>("win_query", { id, what }),
  winTrust: (id: string) => invoke<void>("win_trust", { id }),
  winVolumes: (id: string) => invoke<WinAnswer<WinVolumes>>("win_volumes", { id }),
  winFolder: (id: string, path: string, measure: boolean) => invoke<WinAnswer<WinFolder>>("win_folder", { id, path, measure }),
  winFirewall: (id: string) => invoke<WinAnswer<WinFirewall>>("win_firewall", { id }),
  winFirewallChange: (id: string, action: WinFwAction, label: string) => invoke<ChangeReport>("win_firewall_change", { id, action, label }),
  winSecurityReport: (id: string) => invoke<WinAnswer<SecurityReport>>("win_security_report", { id }),
  winFix: (id: string, args: string[], label: string) => invoke<ChangeReport>("win_fix", { id, args, label }),
  // (테스트) the remote screen inside this window; `area` is where it goes, in CSS pixels
  rdpEmbedOpen: (id: string, area: RdpArea) => invoke<void>("rdp_embed_open", { id, area }),
  rdpEmbedPlace: (id: string, area: RdpArea, visible: boolean) => invoke<void>("rdp_embed_place", { id, area, visible }),
  rdpEmbedState: (id: string) => invoke<{ state: "connecting" | "connected" | "closed"; reason: number }>("rdp_embed_state", { id }),
  rdpEmbedClose: (id: string) => invoke<void>("rdp_embed_close", { id }),
  rdpEmbedCloseWindow: () => invoke<void>("rdp_embed_close_window"),
  rdpWindowRoom: () => invoke<[number, number]>("rdp_window_room"),
  rdpWindowGrow: (width: number, height: number) => invoke<void>("rdp_window_grow", { width, height }),
  rdpCertCheck: (id: string) => invoke<{ state: "trusted" | "new" | "changed" | "unchecked"; name: string; fingerprint: string; previous: string }>("rdp_cert_check", { id }),
  rdpCertTrust: (id: string, fingerprint: string) => invoke<void>("rdp_cert_trust", { id, fingerprint }),
  serialPorts: () => invoke<SerialPortEntry[]>("serial_ports"),
  diagramGet: () => invoke<Diagram>("diagram_get"),
  diagramSave: (diagram: Diagram) => invoke<Diagram>("diagram_save", { diagram }),
  labTemplates: () => invoke<LabTemplate[]>("lab_templates"),
  labStatus: (sandboxId: string) => invoke<LabStatus>("lab_status", { sandboxId }),
  labInstallDocker: (sandboxId: string) => invoke<LabChange>("lab_install_docker", { sandboxId }),
  labApply: (sandboxId: string, template: string) => invoke<LabChange>("lab_apply", { sandboxId, template }),
  labDestroy: (sandboxId: string) => invoke<LabChange>("lab_destroy", { sandboxId }),
  labExec: (sandboxId: string, node: string, line: string, vtysh: boolean) => invoke<LabExec>("lab_exec", { sandboxId, node, line, vtysh }),
  labCheck: (sandboxId: string, template: string) => invoke<LabCheckResult[]>("lab_check", { sandboxId, template }),
  labSolve: (sandboxId: string, template: string) => invoke<LabChange>("lab_solve", { sandboxId, template }),
  netlabList: () => invoke<NetlabExercise[]>("netlab_list"),
  netlabStart: (id: string) => invoke<NetlabStarted>("netlab_start", { id }),
  netlabExec: (device: string, line: string) => invoke<{ out: string; prompt: string }>("netlab_exec", { device, line }),
  netlabComplete: (device: string, line: string) => invoke<{ line: string; options: string[] }>("netlab_complete", { device, line }),
  netlabCommands: (device: string) => invoke<NetlabCommands>("netlab_commands", { device }),
  netlabTest: () => invoke<NetlabGoalResult[]>("netlab_test"),
  netlabGraph: () => invoke<NetlabGraph>("netlab_graph"),
  netlabPing: (from: string, to: string) => invoke<NetlabPing>("netlab_ping", { from: simReal(from), to: simReal(to) }),
  netlabSolution: () => invoke<{ device: string; commands: string[] }[]>("netlab_solution"),
  consoleOpenNow: (sessionId: string, device: Console) => invoke<void>("console_open_now", { sessionId, device }),
  terminalBreak: (id: string) => invoke<void>("terminal_break", { id }),
  sandboxStatus: () => invoke<WslStatus>("sandbox_status"),
  sandboxOnline: () => invoke<OnlineDistro[]>("sandbox_online"),
  sandboxInstalled: () => invoke<SandboxInstalled[]>("sandbox_installed"),
  sandboxScenarios: (base: string) => invoke<ScenarioInfo[]>("sandbox_scenarios", { base }),
  sandboxVirtualization: () => invoke<boolean | null>("sandbox_virtualization"),
  sandboxPickMsi: () => invoke<string | null>("sandbox_pick_msi"),
  sandboxWslSetup: (kind: "install" | "update" | "msi") => invoke<WslSetupDone>("sandbox_wsl_setup", { kind }),
  sandboxRestart: () => invoke<void>("sandbox_restart"),
  sandboxPickImage: () => invoke<string | null>("sandbox_pick_image"),
  sandboxCreate: (name: string, source: string, scenarios: string[]) => invoke<SandboxMade>("sandbox_create", { name, source, scenarios }),
  sandboxStart: (id: string) => invoke<void>("sandbox_start", { id }),
  sandboxStop: (id: string) => invoke<void>("sandbox_stop", { id }),
  saveExport: (title: string, fileName: string, label: string, ext: string, content: string, bom: boolean, log: string | null, server: string | null) => invoke<string | null>("save_export", { title, fileName, label, ext, content, bom, log, server }),
  sandboxCheck: (id: string) => invoke<{ present: string[]; fixed: string[] }>("sandbox_check", { id }),
  sandboxReset: (id: string) => invoke<{ applied: string[]; failed: string[] }>("sandbox_reset", { id }),
  sandboxDelete: (id: string, force: boolean) => invoke<void>("sandbox_delete", { id, force }),
  onSandboxProgress: (f: (step: string, pct: number | null) => void): Promise<UnlistenFn> => listen<{ step: string; pct?: number | null }>("sandbox-progress", (e) => f(tr(e.payload.step), e.payload.pct ?? null)),
  dropInfo: (paths: string[]) => invoke<DropInfo>("drop_info", { paths }),
  sftpUpload: (transferId: string, serverId: string, paths: string[], dest: string, replace: boolean) =>
    invoke<UploadReport>("sftp_upload", { transferId, serverId, paths, dest, replace }),
  browserOpen: (serverId: string) => invoke<{ id: string; home: string }>("browser_open", { serverId }),
  browserList: (id: string, path: string) => invoke<Listing>("browser_list", { id, path }),
  browserMkdir: (id: string, dir: string, name: string) => invoke<void>("browser_mkdir", { id, dir, name }),
  browserRename: (id: string, dir: string, old: string, newName: string) =>
    invoke<void>("browser_rename", { id, dir, old, new: newName }),
  browserRemove: (id: string, dir: string, name: string) => invoke<number>("browser_remove", { id, dir, name }),
  browserReadText: (id: string, dir: string, name: string) => invoke<TextFile>("browser_read_text", { id, dir, name }),
  browserWriteText: (id: string, dir: string, name: string, content: string, seen: { size: number; mtime: number | null }, crlf: boolean, force: boolean, backup: boolean) =>
    invoke<SaveOutcome>("browser_write_text", { id, dir, name, content, seenSize: seen.size, seenMtime: seen.mtime, crlf, force, backup }),
  browserSearch: (id: string, dir: string, query: string, kind: "name" | "content") =>
    invoke<SearchResult>("browser_search", { id, dir, query, kind }),
  browserClose: (id: string) => invoke<void>("browser_close", { id }),
  /** Opens a native folder picker (null = the user closed it without choosing). */
  sftpDownload: (transferId: string, serverId: string, dir: string, names: string[], replace: boolean, reuseDir: boolean) =>
    invoke<DownloadReport | null>("sftp_download", { transferId, serverId, dir, names, replace, reuseDir }),
  /** Upload files chosen in the "내 PC" panel: `names` inside `localDir` (the folder that panel listed last). */
  sftpUploadPanel: (transferId: string, serverId: string, localDir: string, names: string[], dest: string, replace: boolean) =>
    invoke<UploadReport>("sftp_upload_panel", { transferId, serverId, localDir, names, dest, replace }),
  /** Download into the folder the "내 PC" panel shows (or a plain folder directly in it): no folder picker. */
  sftpDownloadPanel: (transferId: string, serverId: string, dir: string, names: string[], localDir: string, replace: boolean) =>
    invoke<DownloadReport>("sftp_download_panel", { transferId, serverId, dir, names, localDir, replace }),
  localRoots: () => invoke<LocalRoots>("local_roots"),
  /** Look at a folder of this PC (read-only). */
  localList: (path: string) => invoke<LocalListing>("local_list", { path }),
  /** Folder compare, content check: SHA-256 of the same-named files on this PC and on the server (read-only). */
  compareHashes: (id: string, serverDir: string, localDir: string, names: string[]) =>
    invoke<{ name: string; verdict: "same" | "different" | "unknown"; note: string | null }[]>("compare_hashes", { id, serverDir, localDir, names }),
  sftpCancel: (transferId: string) => invoke<boolean>("sftp_cancel", { transferId }),
  cwdSnippet: () => invoke<string>("cwd_snippet"),
  cwdStatus: (serverId: string) => invoke<boolean>("cwd_status", { serverId }),
  cwdInstall: (serverId: string) => invoke<void>("cwd_install", { serverId }),
  cwdRemove: (serverId: string) => invoke<void>("cwd_remove", { serverId }),
  viVimrcText: () => invoke<string>("vi_vimrc_text"),
  viStatus: (serverId: string) => invoke<ViState>("vi_status", { serverId }),
  viFix: (serverId: string) => invoke<VimrcOutcome>("vi_fix", { serverId }),
  viUndo: (serverId: string) => invoke<VimrcOutcome>("vi_undo", { serverId }),
  viHintOff: (serverId: string, off: boolean) => invoke<void>("vi_hint_off", { serverId, off }),
  sshdStatus: (serverId: string, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<SshdStatus>("sshd_status", { serverId, sudoPassword, useLoginPassword }),
  sshdChange: (serverId: string, change: SshdChangeKind, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<ChangeReport>("sshd_change", { serverId, change, sudoPassword, useLoginPassword }),
  /** Hand-edited settings as [name, value] pairs (names/values from the fixed table in sshmenu.ts). */
  /** `previous`: the values before (kept with the history entry so the change can be undone). */
  sshdSet: (serverId: string, settings: [string, string][], previous: [string, string][] | null, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<ChangeReport>("sshd_set", { serverId, settings, previous, sudoPassword, useLoginPassword }),
  /** Apply one fix of the security report: change, check a new login works, undo when it does not. */
  reportFix: (serverId: string, remedy: SecurityRemedy, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<ChangeReport>("report_fix", { serverId, kind: remedy.kind, args: remedy.args, label: remedy.label, sudoPassword, useLoginPassword }),
  sudoStatus: (serverId: string, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<SudoStatus>("sudo_status", { serverId, sudoPassword, useLoginPassword }),
  sudoRulePreview: (rule: SudoRule) => invoke<SudoPreview>("sudo_rule_preview", { rule }),
  sudoRuleSave: (serverId: string, rule: SudoRule, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<SudoReport>("sudo_rule_save", { serverId, rule, sudoPassword, useLoginPassword }),
  sudoRuleDelete: (serverId: string, id: string, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<SudoReport>("sudo_rule_delete", { serverId, id, sudoPassword, useLoginPassword }),
  convertToKey: (serverId: string, disablePasswordLogin: boolean, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<ConvertReport>("convert_to_key", { serverId, disablePasswordLogin, sudoPassword, useLoginPassword }),
  sshdRegisterSudo: (serverId: string, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<SshdStatus>("sshd_register_sudo", { serverId, sudoPassword, useLoginPassword }),
  setSudo: (serverId: string, password: string | null) => invoke<void>("set_sudo", { serverId, password }),
  /** Keeps each only when the server is shown to have it; a text says why one was not. */
  savePasswords: (serverId: string, sudo: string | null, root: string | null) => invoke<{ user: string | null; root: string | null }>("server_passwords_save", { serverId, sudo, root }),
  setRoot: (serverId: string, password: string | null) => invoke<void>("set_root", { serverId, password }),
  sshdForgetSudo: (serverId: string) => invoke<void>("sshd_forget_sudo", { serverId }),
  accountInfo: (serverId: string, name: string) => invoke<AccountInfo>("account_info", { serverId, name, sudoPassword: null }),
  accountHistory: (serverId: string, name: string) => invoke<AccountInfoSection[]>("account_history", { serverId, name, sudoPassword: null }),
  accountAct: (serverId: string, name: string, action: AccountAction) => invoke<AccountReport>("account_act", { serverId, name, action, sudoPassword: null }),
  accountNames: (serverId: string, what: string) => invoke<{ name: string; id: number; detail: string }[]>("account_names", { serverId, what }),
  commandHelp: (serverId: string, name: string) => invoke<{ found: boolean; kind: string; text: string }>("command_help", { serverId, name }),
  serverTools: (serverId: string, names: string[]) =>
    invoke<{ package_manager: string | null; root: boolean; os: string | null; missing: string[]; sbin: string[] }>("server_tools", { serverId, names }),
  installTools: (serverId: string, pm: string, packages: string[], commands: string[], sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<InstallReport>("install_tools", { serverId, pm, packages, commands, sudoPassword, useLoginPassword }),
  firewallStatus: (serverId: string, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<FirewallStatus>("firewall_status", { serverId, sudoPassword, useLoginPassword }),
  firewallChange: (serverId: string, backend: FwBackend, action: FwAction, sudoPassword: string | null, useLoginPassword: boolean) =>
    invoke<ChangeReport>("firewall_change", { serverId, backend, action, sudoPassword, useLoginPassword }),
  changeHistory: (serverId: string) => invoke<ChangeRecord[]>("change_history", { serverId }),
  clearChangeHistory: (serverId: string) => invoke<void>("clear_change_history", { serverId }),
  serverDetail: (serverId: string, kind: DetailKind) => invoke<DetailReport>("server_detail", { serverId, kind }),
  processDetail: (serverId: string, pid: number) => invoke<DetailReport>("process_detail", { serverId, pid }),
  serverDisks: (serverId: string, sudoPassword: string | null) => invoke<DiskReport>("server_disks", { serverId, sudoPassword }),
  serverStats: (serverId: string) => invoke<ServerStats>("server_stats", { serverId }),
  recStatus: (serverId: string) => invoke<RecStatus>("rec_status", { serverId }),
  recHistory: (serverId: string, hours: number) => invoke<[RecStatus, RecHistory]>("rec_history", { serverId, hours }),
  recInstall: (serverId: string, sudoPassword: string | null) => invoke<RecChange>("rec_install", { serverId, sudoPassword, useLoginPassword: false }),
  recRemove: (serverId: string, keepData: boolean, sudoPassword: string | null) => invoke<RecChange>("rec_remove", { serverId, keepData, sudoPassword, useLoginPassword: false }),
  securityReport: (serverId: string, sudoPassword: string | null) => invoke<SecurityReport>("security_report", { serverId, sudoPassword }),
  groupsList: (serverId: string) => invoke<GroupsReport>("groups_list", { serverId }),
  groupAct: (serverId: string, action: GroupAction, sudoPassword: string | null) => invoke<OpResult>("group_act", { serverId, action, sudoPassword, useLoginPassword: false }),
  fsUsage: (serverId: string) => invoke<FsMount[]>("fs_usage", { serverId }),
  adminProbe: (serverId: string) => invoke<SshdAdmin>("admin_probe", { serverId }),
  /** 일괄 작업: can this server be worked on as administrator? A typed password is kept once the server accepts it. */
  batchAdminCheck: (serverId: string, password: string | null) => invoke<SshdAdmin>("batch_admin_check", { serverId, password }),
  dirSizes: (serverId: string, dir: string, asAdmin: boolean, sudoPassword: string | null) => invoke<DirSizes>("dir_sizes", { serverId, dir, asAdmin, sudoPassword, useLoginPassword: false }),
  servicesList: (serverId: string) => invoke<ServicesReport>("services_list", { serverId }),
  riskyServices: (serverId: string) => invoke<RiskyReport>("risky_services", { serverId }),
  riskyAction: (serverId: string, id: string, remove: boolean, sudoPassword: string | null) => invoke<OpResult>("risky_action", { serverId, id, remove, sudoPassword, useLoginPassword: false }),
  serviceStatus: (serverId: string, name: string) => invoke<string>("service_status", { serverId, name }),
  serviceAction: (serverId: string, name: string, action: string, sudoPassword: string | null) => invoke<OpResult>("service_action", { serverId, name, action, sudoPassword, useLoginPassword: false }),
  containersList: (serverId: string, asAdmin: boolean, sudoPassword: string | null) => invoke<ContainersReport>("containers_list", { serverId, asAdmin, sudoPassword, useLoginPassword: false }),
  containerLogs: (serverId: string, engine: string, id: string, asAdmin: boolean, sudoPassword: string | null) => invoke<string>("container_logs", { serverId, engine, id, asAdmin, sudoPassword, useLoginPassword: false }),
  containerAction: (serverId: string, engine: string, id: string, action: string, asAdmin: boolean, sudoPassword: string | null) => invoke<OpResult>("container_action", { serverId, engine, id, action, asAdmin, sudoPassword, useLoginPassword: false }),
  updatesChangelog: (serverId: string, pm: string, pkg: string) => invoke<ChangelogReport>("updates_changelog", { serverId, pm, package: pkg }),
  updatesList: (serverId: string, refresh: boolean, sudoPassword: string | null) => invoke<UpdatesReport>("updates_list", { serverId, refresh, sudoPassword, useLoginPassword: false }),
  updatesApply: (serverId: string, pm: string, packages: string[], sudoPassword: string | null) => invoke<OpResult>("updates_apply", { serverId, pm, packages, sudoPassword, useLoginPassword: false }),
  schedulesList: (serverId: string, asAdmin: boolean, sudoPassword: string | null) => invoke<SchedulesReport>("schedules_list", { serverId, asAdmin, sudoPassword, useLoginPassword: false }),
  certsList: (serverId: string, asAdmin: boolean, sudoPassword: string | null) => invoke<CertsOutcome>("certs_list", { serverId, asAdmin, sudoPassword, useLoginPassword: false }),
  accountList: (serverId: string, sudoPassword: string | null) => invoke<AccountListReport>("account_list", { serverId, sudoPassword }),
  acctOverviewGet: () => invoke<AccountOverview | null>("acct_overview_get"),
  acctOverviewSave: (snapshot: AccountOverview, scanned: number) => invoke<void>("acct_overview_save", { snapshot, scanned }),
  reportSavedList: (serverId: string | null) => invoke<SavedReportInfo[]>("report_saved_list", { serverId }),
  reportSavedLatest: () => invoke<SavedReportInfo[]>("report_saved_latest"),
  reportSavedRead: (id: string) => invoke<{ meta: Omit<SavedReportInfo, "id">; report: SecurityReport }>("report_saved_read", { id }),
  reportSavedDelete: (id: string) => invoke<void>("report_saved_delete", { id }),
  reportSavedDeleteServer: (serverId: string) => invoke<number>("report_saved_delete_server", { serverId }),
  activityList: (limit?: number) => invoke<ActivityEntry[]>("activity_list", { limit: limit ?? null }),
  activityClear: () => invoke<void>("activity_clear"),
  activityServerError: (serverId: string | null, text: string) => invoke<void>("activity_server_error", { serverId, text }),
  activityErrorCount: (since: number) => invoke<number>("activity_error_count", { since }),
  setSessionLog: (serverId: string, on: boolean) => invoke<void>("set_session_log", { serverId, on }),
  sessionLogList: (serverId: string | null) => invoke<SessionLogInfo[]>("session_log_list", { serverId }),
  sessionLogRead: (id: string) => invoke<SessionLogText>("session_log_read", { id }),
  sessionLogDelete: (id: string) => invoke<void>("session_log_delete", { id }),
  sessionLogDeleteServer: (serverId: string) => invoke<number>("session_log_delete_server", { serverId }),
  sessionLogExport: (id: string) => invoke<string | null>("session_log_export", { id }),
  commandSave: (id: string | null, name: string, command: string) => invoke<CustomCommand[]>("command_save", { id, name, command }),
  commandDelete: (id: string) => invoke<CustomCommand[]>("command_delete", { id }),
  commandOrder: (ids: string[]) => invoke<CustomCommand[]>("command_order", { ids }),
  batchStage: (multiple: boolean, title: string) => invoke<BatchStaged[]>("batch_stage", { multiple, title }),
  batchUnstage: (ids: string[]) => invoke<void>("batch_unstage", { ids }),
  /** `null`: a folder had to be chosen for the fetched files and the dialog was closed. */
  rotateItems: (servers: string[]) => invoke<RotateItem[]>("rotate_items", { servers }),
  rotateBatchStart: (servers: string[], keys: string[], sudoPassword: string | null, canary: boolean, stopOnFail: boolean) => invoke<string>("rotate_batch_start", { servers, keys, sudoPassword, canary, stopOnFail }),
  batchPrecheck: (servers: string[]) => invoke<LoginCheckRow[]>("batch_precheck", { servers }),
  batchStart: (job: BatchJob, reuseDir: boolean) => invoke<string | null>("batch_start", { job, reuseDir }),
  batchState: (batchId: string) => invoke<BatchSnapshot>("batch_state", { batchId }),
  batchOutput: (batchId: string, serverId: string) => invoke<string>("batch_output", { batchId, serverId }),
  batchContinue: (batchId: string, go: boolean) => invoke<void>("batch_continue", { batchId, go }),
  batchStop: (batchId: string) => invoke<void>("batch_stop", { batchId }),
  batchExportCsv: (batchId: string) => invoke<boolean>("batch_export_csv", { batchId }),
  batchOpenFolder: (batchId: string) => invoke<void>("batch_open_folder", { batchId }),
  vulnScan: (serverId: string, reuse: boolean) => invoke<VulnOutcome>("vuln_scan", { serverId, reuse }),
  vulnLatest: (serverId: string) => invoke<VulnView>("vuln_latest", { serverId }),
  reportNotes: (serverId: string) => invoke<ReportNote[]>("report_notes", { serverId }),
  /** `status` empty: remove the mark. */
  setReportNote: (serverId: string, section: string, title: string, status: string, reason: string) =>
    invoke<void>("set_report_note", { serverId, section, title, status, reason }),
  logSources: (serverId: string) => invoke<LogSources>("log_sources", { serverId }),
  fetchLogs: (serverId: string, query: LogQuery, sudoPassword: string | null) =>
    invoke<LogReport>("fetch_logs", { serverId, query, sudoPassword }),
  customLogList: (serverId: string) => invoke<CustomLog[]>("custom_log_list", { serverId }),
  customLogAdd: (serverId: string, label: string, path: string, dir: boolean) => invoke<string>("custom_log_add", { serverId, label, path, dir }),
  customLogRename: (serverId: string, id: string, label: string) => invoke<void>("custom_log_rename", { serverId, id, label }),
  customLogDelete: (serverId: string, id: string) => invoke<void>("custom_log_delete", { serverId, id }),
  customLogFiles: (serverId: string, dir: string, sudoPassword: string | null) => invoke<CustomLogFiles>("custom_log_files", { serverId, dir, sudoPassword }),
  aiStatus: () => invoke<AiStatus>("ai_status"),
  aiLogin: () => invoke<"done" | "failed" | "cancelled" | "timed_out">("ai_login"),
  aiLoginCancel: () => invoke<void>("ai_login_cancel"),
  aiInstallCommand: () => invoke<string>("ai_install_command"),
  aiInstallOpen: (command: string) => invoke<void>("ai_install_open", { command }),
  aiAsk: (ask: AiAsk) => invoke<{ text: string; cancelled: boolean; failed: boolean }>("ai_ask", { ask }),
  aiCancel: (id: string) => invoke<void>("ai_cancel", { id }),
  aiExecSet: (serverId: string, on: boolean) => invoke<void>("ai_exec_set", { serverId, on }),
  aiExecServers: () => invoke<string[]>("ai_exec_servers"),
  aiExecPlan: (text: string) => invoke<PlannedCommand[]>("ai_exec_plan", { text }),
  aiExecRun: (serverId: string, command: string, approved: boolean, sudoPassword: string | null) =>
    invoke<ExecOut>("ai_exec_run", { serverId, command, approved, sudoPassword }),
  aiExecDeny: (serverId: string, command: string) => invoke<void>("ai_exec_deny", { serverId, command }),
  chatList: () => invoke<ChatInfo[]>("chat_list"),
  chatGet: (id: string) => invoke<Chat | null>("chat_get", { id }),
  chatSave: (chat: Chat) => invoke<void>("chat_save", { chat }),
  chatDelete: (id: string | null) => invoke<void>("chat_delete", { id }),
  openProjectPage: () => invoke<void>("open_project_page"),
  /** A link clicked in the terminal (http/https only; the backend checks it again). */
  openLink: (url: string) => invoke<void>("open_link", { url }),
  openIssuePage: () => invoke<void>("open_issue_page"),
  forwardList: (serverId: string) => invoke<Forward[]>("forward_list", { serverId }),
  forwardSave: (serverId: string, id: string | null, input: ForwardInput) => invoke<string>("forward_save", { serverId, id, input }),
  forwardDelete: (serverId: string, id: string) => invoke<void>("forward_delete", { serverId, id }),
  forwardStart: (serverId: string, id: string) => invoke<void>("forward_start", { serverId, id }),
  forwardStop: (id: string) => invoke<void>("forward_stop", { id }),
  forwardStates: () => invoke<ForwardStatus[]>("forward_states"),
  rotate: (keyId: string, resumeKeyId: string | null, serverIds: string[] | null = null) =>
    invoke<RotationReport>("rotate_key", { keyId, resumeKeyId, serverIds }),
};

/** This window's label ("main", "ess-2"…). */
export const winLabel = (): string => { try { return getCurrentWebviewWindow().label; } catch { return "main"; } };
/** Messages between the windows of this program (everything typed in them stays inside the program). */
export const winEvents = {
  emit: (name: string, payload: unknown): Promise<void> => tauriEmit(name, payload).catch(() => {}),
  on: <T>(name: string, f: (p: T) => void): Promise<UnlistenFn> => listen<T>(name, (e) => f(e.payload)),
};

export const events = {
  onBatchProgress: (f: (p: { batch_id: string; result: BatchServerResult }) => void): Promise<UnlistenFn> => listen<{ batch_id: string; result: BatchServerResult }>("batch-progress", (e) => f(trFields(e.payload, ["message"]))),
  onBatchCanary: (f: (p: { batch_id: string; ok: boolean }) => void): Promise<UnlistenFn> => listen<{ batch_id: string; ok: boolean }>("batch-canary", (e) => f(e.payload)),
  onBatchFinished: (f: (p: { batch_id: string; stopped: boolean }) => void): Promise<UnlistenFn> => listen<{ batch_id: string; stopped: boolean }>("batch-finished", (e) => f(e.payload)),
  onVulnProgress: (f: (p: VulnProgress) => void): Promise<UnlistenFn> => listen<VulnProgress>("vuln-progress", (e) => f(e.payload)),
  onUnlocked: (f: (from: string) => void): Promise<UnlistenFn> => listen<{ from: string }>("unlocked", (e) => f(e.payload?.from ?? "")),
  /** `why` is "manual" for the lock button, empty for the idle or screen lock. */
  onLocked: (f: (why: string) => void): Promise<UnlistenFn> => listen<string | null>("locked", (e) => f(e.payload ?? "")),
  onTransferProgress: (f: (p: { id: string; progress: TransferProgress }) => void): Promise<UnlistenFn> =>
    listen<{ id: string; progress: TransferProgress }>("transfer-progress", (e) => f(e.payload)),
  /** OS-level file drag & drop over the window (Tauri delivers real file paths). */
  onDrag: (kind: "enter" | "over" | "leave" | "drop", f: (p: DragPayload) => void): Promise<UnlistenFn> =>
    // only this window's own drops (with several windows a drop must not reach the others)
    getCurrentWebviewWindow().listen<DragPayload>(`tauri://drag-${kind}`, (e) => f(e.payload ?? {})),
  onUpdateProgress: (f: (p: { downloaded: number; total: number | null }) => void): Promise<UnlistenFn> =>
    listen<{ downloaded: number; total: number | null }>("update-progress", (e) => f(e.payload)),
  onRotateProgress: (f: (p: { done: number; total: number }) => void): Promise<UnlistenFn> =>
    listen<{ done: number; total: number }>("rotate-progress", (e) => f(e.payload)),
  onAi: (id: string, f: (e: AiEvent) => void): Promise<UnlistenFn> => listen<AiEvent>(`ai-${id}`, (e) => f(e.payload)),
  onAiLogin: (f: (line: string) => void): Promise<UnlistenFn> => listen<{ line: string }>("ai-login", (e) => f(e.payload.line)),
  onTerminal: (id: string, f: (m: TerminalMsg) => void): Promise<UnlistenFn> =>
    listen<TerminalMsg>(`terminal-${id}`, (e) => f(e.payload)),
};
