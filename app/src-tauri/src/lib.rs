//! Tauri shell: thin command wrappers around [`service::Service`].
//! No private key ever crosses the IPC boundary to the web UI.

pub mod service;
mod compare;
mod rdp;
mod rdp_cert;
mod rdp_embed;
mod osv;
mod batchjob;
#[cfg(windows)]
mod winlock;
#[cfg(feature = "host")]
pub mod org;
#[cfg(feature = "host")]
mod org_cmds;
// The member client lives in the member product; the host product only compiles it to test both sides together.
#[cfg(any(feature = "member", all(test, feature = "host")))]
pub mod member;
#[cfg(feature = "member")]
mod member_cmds;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::model::Settings;
use ess_core::rotate::RotationReport;
use serde_json::json;
use service::{Overview, ServerInput, Service, Status};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;

/// What the organization side is in this product: the host's service (administrator) or the member client.
#[cfg(feature = "host")]
type OrgSide = org::OrgService;
#[cfg(feature = "member")]
type OrgSide = member::MemberService;

struct AppState {
    svc: Arc<Service>,
    #[cfg(any(feature = "host", feature = "member"))]
    org: Arc<OrgSide>,
}

/// Which product this is: "personal", "host" (organization administrator) or "member" (organization client).
/// Copy something secret: kept out of the clipboard history, gone after 30 seconds.
/// `false` where that is not possible and the screen should copy the ordinary way.
#[tauri::command]
fn copy_secret(window: tauri::WebviewWindow, text: String) -> std::result::Result<bool, String> {
    #[cfg(windows)]
    let owner = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let owner = {
        let _ = window;
        0
    };
    let text = zeroize::Zeroizing::new(text);
    ess_clip::copy_secret(owner, &text, Duration::from_secs(30))
}

#[tauri::command]
fn edition() -> &'static str {
    service::EDITION
}

/// Member edition: there is no personal vault, so the app starts in the empty temporary workspace and the
/// organization login comes first. `true` = opened; `false` = this edition has a vault (or one is already open).
#[tauri::command]
fn workspace_open(state: State<'_, AppState>) -> R<bool> {
    if !service::MEMBER_EDITION || state.svc.status().unlocked {
        return Ok(false);
    }
    state.svc.workspace_open().map_err(e)?;
    Ok(true)
}

/// All organization operations (beta build only; see `org_cmds`).
#[tauri::command]
async fn org_call(app: AppHandle, state: State<'_, AppState>, op: String, args: serde_json::Value) -> R<serde_json::Value> {
    #[cfg(feature = "host")]
    {
        org_cmds::call(app, state, &op, args).await
    }
    #[cfg(feature = "member")]
    {
        let _ = app;
        member_cmds::call(state, &op, args).await
    }
    #[cfg(not(any(feature = "host", feature = "member")))]
    {
        let _ = (app, state, op, args);
        Err("이 제품에는 조직 기능이 들어 있지 않습니다".into())
    }
}

/// Public key that update signatures are verified against: `plugins.updater.pubkey` in
/// `tauri.conf.json`, which is compiled into the app. An attacker who controls the update
/// server still cannot make this build accept their file. Empty = updates not configured.
/// (The Tauri CLI reads the very same value when it signs the installer.)
fn updater_pubkey(app: &AppHandle) -> Option<String> {
    app.config()
        .plugins
        .0
        .get("updater")?
        .get("pubkey")?
        .as_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
}

/// The update found by the last check, waiting for the user to confirm installation.
#[derive(Default)]
struct PendingUpdate(tokio::sync::Mutex<Option<tauri_plugin_updater::Update>>);

#[derive(serde::Serialize)]
struct UpdateInfo {
    version: String,
    current_version: String,
    notes: Option<String>,
    date: Option<String>,
}

type R<T> = std::result::Result<T, String>;

fn e(err: ess_core::Error) -> String {
    err.to_string()
}

/// Argon2 and file I/O are blocking; keep them off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> ess_core::Result<T> + Send + 'static) -> R<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?.map_err(e)
}

// ---- lifecycle ----------------------------------------------------------------------

/// Called on user input so the idle auto-lock timer reflects real activity.
#[tauri::command]
fn touch(state: State<AppState>) {
    state.svc.touch();
}

#[tauri::command]
fn vault_status(state: State<AppState>) -> Status {
    state.svc.status()
}

#[tauri::command]
async fn create_vault(state: State<'_, AppState>, password: String) -> R<String> {
    let password = zeroize::Zeroizing::new(password);
    let svc = state.svc.clone();
    blocking(move || svc.create(&password)).await
}

#[tauri::command]
async fn unlock(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, password: String) -> R<()> {
    let password = zeroize::Zeroizing::new(password);
    let svc = state.svc.clone();
    blocking(move || svc.unlock(&password)).await?;
    // Opening the vault opens the organization (and starts serving members again if that was switched on).
    #[cfg(feature = "host")]
    let _ = org_cmds::auto_open(&state.svc, &state.org).await;
    // other windows of this program that sit on the lock screen continue too
    let _ = app.emit("unlocked", json!({ "from": window.label() }));
    Ok(())
}

#[tauri::command]
async fn unlock_with_recovery(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, recovery_key: String, new_password: String) -> R<String> {
    let (recovery_key, new_password) = (zeroize::Zeroizing::new(recovery_key), zeroize::Zeroizing::new(new_password));
    let svc = state.svc.clone();
    let r = blocking(move || svc.unlock_with_recovery(&recovery_key, &new_password)).await?;
    #[cfg(feature = "host")]
    let _ = org_cmds::auto_open(&state.svc, &state.org).await;
    let _ = app.emit("unlocked", json!({ "from": window.label() }));
    Ok(r)
}

#[tauri::command]
async fn lock(app: AppHandle, state: State<'_, AppState>) -> R<()> {
    state.svc.lock().map_err(e)?;
    let _ = app.run_on_main_thread(rdp_embed::close_all);
    #[cfg(any(feature = "host", feature = "member"))]
    state.org.vault_locked();
    state.svc.close_all_terminals().await;
    Ok(())
}

#[tauri::command]
async fn change_password(state: State<'_, AppState>, current: String, new: String) -> R<()> {
    let (current, new) = (zeroize::Zeroizing::new(current), zeroize::Zeroizing::new(new));
    let svc = state.svc.clone();
    blocking(move || svc.change_password(&current, &new)).await
}

#[tauri::command]
async fn new_recovery_key(state: State<'_, AppState>, current_password: String) -> R<String> {
    let current_password = zeroize::Zeroizing::new(current_password);
    let svc = state.svc.clone();
    blocking(move || svc.new_recovery_key(&current_password)).await
}

// ---- data ---------------------------------------------------------------------------

#[tauri::command]
fn overview(state: State<AppState>) -> R<Overview> {
    // Retired keys past their keep period (off unless chosen). Best effort: a running rotation or a
    // locked vault just means "not now"; the next call tries again.
    let _ = state.svc.purge_retired_keys();
    state.svc.overview().map_err(e)
}

#[tauri::command]
fn generate_key(state: State<AppState>, label: String) -> R<()> {
    state.svc.generate_key(&label).map_err(e)
}

#[tauri::command]
fn add_password(state: State<AppState>, label: String, password: String) -> R<()> {
    let password = zeroize::Zeroizing::new(password);
    state.svc.add_password(&label, &password).map_err(e)
}

#[tauri::command]
fn set_password(state: State<AppState>, id: String, password: String) -> R<()> {
    let password = zeroize::Zeroizing::new(password);
    state.svc.set_password(&id, &password).map_err(e)
}

#[tauri::command]
fn import_key(state: State<AppState>, label: String, text: String, passphrase: Option<String>) -> R<()> {
    let text = zeroize::Zeroizing::new(text);
    let passphrase = passphrase.map(zeroize::Zeroizing::new);
    state.svc.import_key(&label, &text, passphrase.as_ref().map(|p| p.as_str())).map_err(e)
}

/// Make a backup file of the servers and settings (plus what `options` adds), after re-checking the master
/// password. The file's place is chosen in a native "save as" dialog opened from here. Returns the path, or
/// `None` when the user closed the dialog.
#[tauri::command]
async fn backup_export(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    backup_password: String,
    options: ess_core::backup::BackupOptions,
) -> R<Option<String>> {
    let (master_password, backup_password) = (zeroize::Zeroizing::new(master_password), zeroize::Zeroizing::new(backup_password));
    let svc = state.svc.clone();
    #[cfg(feature = "host")]
    let org_file = Some(state.org.path().to_path_buf());
    #[cfg(not(feature = "host"))]
    let org_file: Option<std::path::PathBuf> = None;
    let bytes = blocking(move || svc.make_backup(&master_password, &backup_password, options, org_file.as_deref())).await?;
    let app2 = app.clone();
    let day = chrono_like_date();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app2.dialog()
            .file()
            .set_title("ESS 백업 파일 저장")
            .set_file_name(format!("ESS-backup-{day}.essbackup"))
            .add_filter("ESS 백업", &["essbackup"])
            .blocking_save_file()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let tmp = path.with_extension("essbackup.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })?;
    if options.keys {
        let _ = state.svc.note_backup(); // only for the reminder: the file is already safe on disk
    }
    #[cfg(feature = "host")]
    if options.org {
        let _ = state.org.note_backed_up();
    }
    Ok(Some(path.display().to_string()))
}

/// Where the vault file is and when the last backup was made.
#[tauri::command]
fn vault_info(state: State<AppState>) -> R<service::VaultInfo> {
    state.svc.vault_info().map_err(e)
}

// ---- 세션 기록 ------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct LogText {
    server_name: String,
    started: u64,
    text: String,
    cut: bool,
}

#[tauri::command]
fn session_log_list(state: State<AppState>, server_id: Option<String>) -> R<Vec<ess_core::sesslog::LogInfo>> {
    state.svc.session_logs(server_id.as_deref()).map_err(e)
}

#[tauri::command]
async fn session_log_read(state: State<'_, AppState>, id: String) -> R<LogText> {
    let svc = state.svc.clone();
    let (server_name, started, text, cut) = blocking(move || svc.session_log_text(&id)).await?;
    Ok(LogText { server_name, started, text, cut })
}

#[tauri::command]
fn session_log_delete(state: State<AppState>, id: String) -> R<()> {
    state.svc.session_log_delete(&id).map_err(e)
}

#[tauri::command]
fn session_log_delete_server(state: State<AppState>, server_id: String) -> R<usize> {
    state.svc.session_log_delete_server(&server_id).map_err(e)
}

/// Save one recording as a plain text file (the place is chosen in a native dialog). The file is not
/// encrypted: the page says so before this is called. Returns the file's name, or `None` when the
/// dialog was closed.
#[tauri::command]
async fn session_log_export(app: AppHandle, state: State<'_, AppState>, id: String) -> R<Option<String>> {
    let svc = state.svc.clone();
    let (server_name, started, text) = blocking(move || svc.session_log_full_text(&id)).await?;
    let safe: String = server_name.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(40).collect();
    let name = format!("ESS-session-{safe}-{started}.txt");
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app2.dialog().file().set_title("세션 기록 저장").set_file_name(name).add_filter("텍스트", &["txt"]).blocking_save_file()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    std::fs::write(&path, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(Some(path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()))
}

/// Save a text file the page made (a report as HTML or CSV): the place is chosen in a native dialog; the page never names a path.
/// `log` is a line for the ESS 로그 (what was exported, never its content). Returns the file's name, or `None` when the dialog was closed.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn save_export(app: AppHandle, state: State<'_, AppState>, title: String, file_name: String, label: String, ext: String, content: String, bom: bool, log: Option<String>, server: Option<String>) -> R<Option<String>> {
    if content.len() > 32 * 1024 * 1024 {
        return Err("파일이 너무 큽니다 / The file is too large.".into());
    }
    if !ext.chars().all(|c| c.is_ascii_alphanumeric()) || ext.is_empty() || ext.len() > 8 {
        return Err("invalid extension".into());
    }
    let safe: String = file_name.chars().map(|c| if c.is_control() || "\\/:*?\"<>|".contains(c) { '_' } else { c }).take(120).collect();
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || app2.dialog().file().set_title(title).set_file_name(safe).add_filter(label, &[ext.as_str()]).blocking_save_file())
        .await
        .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let mut bytes = Vec::with_capacity(content.len() + 3);
    if bom {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(content.as_bytes());
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    if let Some(l) = log {
        state.svc.activity("export", &l.chars().take(200).collect::<String>(), server.as_deref());
    }
    Ok(Some(path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()))
}

/// Pick a backup file in a native dialog and keep it in memory. Returns its file name, or `None` when the
/// dialog was closed.
#[tauri::command]
async fn backup_pick(app: AppHandle, state: State<'_, AppState>) -> R<Option<String>> {
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app2.dialog().file().set_title("ESS 백업 파일 선택").add_filter("ESS 백업", &["essbackup"]).blocking_pick_file()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let len = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
    if len > ess_core::backup::MAX_BACKUP_BYTES as u64 {
        return Err("backup file is too large".into());
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    state.svc.stage_backup(bytes).map_err(e)?;
    Ok(Some(path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()))
}

/// What the CSV import screen gets: the lines that can be used and the ones that cannot.
#[derive(serde::Serialize)]
struct CsvPicked {
    file: String,
    #[serde(flatten)]
    parsed: ess_core::csvimport::CsvParsed,
}

/// Pick a CSV file of servers in a native dialog, read it on this PC (nothing is sent anywhere) and split it into
/// lines. `None` = the dialog was closed.
#[tauri::command]
async fn csv_pick_servers(app: AppHandle) -> R<Option<CsvPicked>> {
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app2.dialog().file().set_title("서버 목록 CSV 선택").add_filter("CSV", &["csv", "txt"]).blocking_pick_file()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let len = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
    if len > ess_core::csvimport::MAX_BYTES as u64 {
        return Err("CSV 파일이 너무 큽니다(최대 1 MB)".into());
    }
    let bytes = zeroize::Zeroizing::new(std::fs::read(&path).map_err(|e| e.to_string())?);
    let (text, encoding) = ess_core::csvimport::decode(&bytes)?;
    let text = zeroize::Zeroizing::new(text);
    let parsed = ess_core::csvimport::parse(&text, encoding);
    Ok(Some(CsvPicked { file: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), parsed }))
}

/// Save the fill-in sheet for the CSV import. Returns where it was saved, `None` = the dialog was closed.
#[tauri::command]
async fn csv_save_template(app: AppHandle) -> R<Option<String>> {
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app2.dialog().file().set_title("서버 목록 틀 저장").set_file_name("ESS-servers.csv").add_filter("CSV", &["csv"]).blocking_save_file()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    std::fs::write(&path, ess_core::csvimport::template()).map_err(|e| e.to_string())?;
    Ok(Some(path.display().to_string()))
}

/// Mark (or, with an empty text, unmark) a server the CSV import could not switch to a key.
#[tauri::command]
fn set_import_error(state: State<AppState>, server_id: String, message: String) -> R<()> {
    state.svc.set_import_error(&server_id, &message).map_err(e)
}

#[tauri::command]
async fn backup_open(state: State<'_, AppState>, password: String) -> R<ess_core::backup::BackupSummary> {
    let password = zeroize::Zeroizing::new(password);
    let svc = state.svc.clone();
    blocking(move || svc.open_staged_backup(&password)).await
}

#[tauri::command]
async fn backup_load(state: State<'_, AppState>, options: ess_core::backup::MergeOptions) -> R<ess_core::backup::MergeReport> {
    #[cfg(feature = "host")]
    let org_file = Some(state.org.path().to_path_buf());
    #[cfg(not(feature = "host"))]
    let org_file: Option<std::path::PathBuf> = None;
    let rep = state.svc.load_staged_backup(options, org_file.as_deref()).map_err(e)?;
    #[cfg(feature = "host")]
    if rep.org_restored {
        let _ = org_cmds::auto_open(&state.svc, &state.org).await;
    }
    Ok(rep)
}

#[tauri::command]
fn backup_cancel(state: State<AppState>) {
    state.svc.drop_staged_backup();
}

/// Today's local date as `YYYYMMDD` for a default file name (no time-zone database needed: UTC is fine).
fn chrono_like_date() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}")
}

#[tauri::command]
fn rename_key(state: State<AppState>, id: String, label: String) -> R<()> {
    state.svc.rename_key(&id, &label).map_err(e)
}

#[tauri::command]
fn delete_key(state: State<AppState>, id: String) -> R<()> {
    state.svc.delete_key(&id).map_err(e)
}

#[tauri::command]
fn add_server(state: State<AppState>, input: ServerInput) -> R<String> {
    state.svc.add_server(input).map_err(e)
}

/// Saved security reports (one server or all), newest first.
#[tauri::command]
fn report_saved_list(state: State<AppState>, server_id: Option<String>) -> R<Vec<ess_core::reportstore::Info>> {
    state.svc.saved_reports(server_id.as_deref()).map_err(e)
}

/// The newest saved report of each server (the dashboard's "last check").
#[tauri::command]
fn report_saved_latest(state: State<AppState>) -> R<Vec<ess_core::reportstore::Info>> {
    state.svc.saved_reports_latest().map_err(e)
}

#[derive(serde::Serialize)]
struct SavedReport {
    meta: ess_core::reportstore::Meta,
    report: serde_json::Value,
}

#[tauri::command]
fn report_saved_read(state: State<AppState>, id: String) -> R<SavedReport> {
    let (meta, report) = state.svc.saved_report(&id).map_err(e)?;
    Ok(SavedReport { meta, report })
}

#[tauri::command]
fn report_saved_delete(state: State<AppState>, id: String) -> R<()> {
    state.svc.saved_report_delete(&id).map_err(e)
}

#[tauri::command]
fn report_saved_delete_server(state: State<AppState>, server_id: String) -> R<usize> {
    state.svc.saved_reports_delete_server(&server_id).map_err(e)
}

/// The newest entries of the ESS 로그 (what was done in this app), newest first.
#[tauri::command]
fn activity_list(state: State<AppState>, limit: Option<usize>) -> R<Vec<ess_core::activity::Entry>> {
    state.svc.activity_list(limit.unwrap_or(2000).min(20_000)).map_err(e)
}

/// How many errors were written to the ESS 로그 after `since` (unix seconds): the red mark of the ESS 로그 menu.
#[tauri::command]
fn activity_error_count(state: State<AppState>, since: u64) -> R<u32> {
    let list = state.svc.activity_list(2000).map_err(e)?;
    Ok(list.iter().filter(|x| x.kind == "error" && x.at > since).count() as u32)
}

#[tauri::command]
fn activity_clear(state: State<AppState>) -> R<()> {
    state.svc.activity_clear().map_err(e)
}

#[tauri::command]
fn set_session_log(state: State<AppState>, server_id: String, on: bool) -> R<()> {
    state.svc.set_session_log(&server_id, on).map_err(e)
}

#[tauri::command]
fn update_server(state: State<AppState>, id: String, input: ServerInput) -> R<()> {
    state.svc.update_server(&id, input).map_err(e)
}

#[tauri::command]
async fn remove_server(state: State<'_, AppState>, id: String) -> R<()> {
    state.svc.remove_server(&id).map_err(e)?;
    // Its port forwards (memory only) go with it.
    state.svc.stop_forwards(Some(&id)).await;
    Ok(())
}

// ---- port forwarding (ssh -L) ---------------------------------------------------------

/// Errors of the forward commands are plain Korean sentences: show them without the
/// English "invalid input:" / "remote error:" heading the other commands carry.
fn fe(err: ess_core::Error) -> String {
    match err {
        ess_core::Error::Invalid(m) | ess_core::Error::Remote(m) | ess_core::Error::HostKey(m) => m,
        other => other.to_string(),
    }
}

#[tauri::command]
fn custom_log_list(state: State<AppState>, server_id: String) -> R<Vec<ess_core::CustomLog>> {
    state.svc.custom_log_list(&server_id).map_err(fe)
}

/// Register a file or folder of the server (picked in its folder view) as a custom log. Returns its id.
#[tauri::command]
fn custom_log_add(state: State<AppState>, server_id: String, label: String, path: String, dir: bool) -> R<String> {
    let id = state.svc.custom_log_add(&server_id, &label, &path, dir).map_err(fe)?;
    state.svc.activity("change", "커스텀 로그를 등록했습니다", Some(&server_id));
    Ok(id)
}

#[tauri::command]
fn custom_log_rename(state: State<AppState>, server_id: String, id: String, label: String) -> R<()> {
    state.svc.custom_log_rename(&server_id, &id, &label).map_err(fe)
}

#[tauri::command]
fn custom_log_delete(state: State<AppState>, server_id: String, id: String) -> R<()> {
    state.svc.custom_log_delete(&server_id, &id).map_err(fe)
}

/// The files of a registered folder, newest first. Read-only; sudo password as in `fetch_logs`.
#[tauri::command]
async fn custom_log_files(state: State<'_, AppState>, server_id: String, dir: String, sudo_password: Option<String>) -> R<ess_ssh::CustomLogFiles> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    ess_ssh::custom_log_files(&server, &key, &via, pw.as_deref(), &dir, ess_ssh::Timeouts::default()).await.map_err(e)
}

#[tauri::command]
fn forward_list(state: State<AppState>, server_id: String) -> R<Vec<ess_core::Forward>> {
    state.svc.forward_list(&server_id).map_err(fe)
}

/// Add (`id` = null) or change a saved forward. Returns its id.
#[tauri::command]
fn forward_save(state: State<AppState>, server_id: String, id: Option<String>, input: ess_core::ForwardInput) -> R<String> {
    state.svc.forward_save(&server_id, id.as_deref(), input).map_err(fe)
}

#[tauri::command]
async fn forward_delete(state: State<'_, AppState>, server_id: String, id: String) -> R<()> {
    state.svc.forward_delete(&server_id, &id).await.map_err(fe)
}

/// Switch a forward on. Takes as long as the SSH connection does; answers when it listens.
#[tauri::command]
async fn forward_start(state: State<'_, AppState>, server_id: String, id: String) -> R<()> {
    state.svc.forward_start(&server_id, &id).await.map_err(fe)?;
    state.svc.activity("connect", "포트 전달을 켰습니다", Some(&server_id));
    Ok(())
}

#[tauri::command]
async fn forward_stop(state: State<'_, AppState>, id: String) -> R<()> {
    state.svc.stop_forward(&id).await;
    Ok(())
}

/// Live state of the forwards that are on (the screen polls this while its menu is open).
#[tauri::command]
async fn forward_states(state: State<'_, AppState>) -> R<Vec<service::ForwardStatus>> {
    Ok(state.svc.forward_states().await)
}

#[tauri::command]
fn update_settings(state: State<AppState>, settings: Settings) -> R<()> {
    state.svc.update_settings(settings).map_err(e)
}

// ---- AI helper (the user's own Claude Code) --------------------------------------------

/// Running questions, so the stop button can reach them.
#[derive(Default)]
struct AiCancels(std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Notify>>>);

/// Is Claude Code installed and logged in on this PC? (Costs no usage.)
#[tauri::command]
async fn ai_status(state: State<'_, AppState>) -> R<ess_ai::AiStatus> {
    // closed-network mode: Claude Code is not even started (asking it for its version may already reach out)
    let cli = if state.svc.settings().map_err(e)?.airgap { None } else { ess_ai::find_claude() };
    Ok(ess_ai::status(cli.as_deref()).await)
}

fn require_ai_on(state: &AppState) -> R<()> {
    let s = state.svc.settings().map_err(e)?;
    if s.airgap {
        return Err(AIRGAP_MSG.into());
    }
    if !s.ai_enabled {
        return Err("Claude Code 가 꺼져 있습니다. 설정에서 켜세요.".into());
    }
    Ok(())
}

const AIRGAP_MSG: &str = "폐쇄망 모드가 켜져 있어 인터넷이 필요한 기능은 쓸 수 없습니다 / Closed-network mode is on: features that need the internet are off.";

/// The update check and the installer also run on the lock screen, where the vault (and with it the closed-network
/// setting) cannot be read: the screen itself skips them when the setting was on at the last unlock.
fn require_online_or_locked(state: &AppState) -> R<()> {
    match state.svc.settings() {
        Ok(s) if s.airgap => Err(AIRGAP_MSG.into()),
        _ => Ok(()),
    }
}

/// Closed-network mode (see `Settings::airgap`): refuse what needs the internet, whatever the screen shows.
fn require_online(state: &AppState) -> R<()> {
    if state.svc.settings().map_err(e)?.airgap {
        return Err(AIRGAP_MSG.into());
    }
    Ok(())
}

/// Sign in to Claude Code from the setup screen: runs the user's own `claude auth login`. Claude
/// Code opens the browser and keeps the login; the lines it prints stream back as `ai-login`
/// events. Nothing is typed to it, and no token or code passes through this app.
#[tauri::command]
async fn ai_login(app: AppHandle, state: State<'_, AppState>, cancels: State<'_, AiCancels>) -> R<ess_ai::LoginEnd> {
    require_ai_on(&state)?;
    let cli = ess_ai::find_claude().ok_or("Claude Code 를 찾지 못했습니다. 먼저 설치하세요.")?;
    let cancel = Arc::new(tokio::sync::Notify::new());
    {
        let mut m = cancels.0.lock().unwrap();
        if m.contains_key("login") {
            return Err("이미 로그인이 진행 중입니다.".into());
        }
        m.insert("login".into(), cancel.clone());
    }
    let handle = app.clone();
    let r = ess_ai::login(&cli, ess_ai::LOGIN_TIMEOUT, &cancel, move |l| {
        let _ = handle.emit("ai-login", json!({ "line": l }));
    })
    .await;
    cancels.0.lock().unwrap().remove("login");
    r
}

#[tauri::command]
fn ai_login_cancel(cancels: State<AiCancels>) {
    if let Some(n) = cancels.0.lock().unwrap().get("login") {
        n.notify_one();
    }
}

/// The one install command this app will open (shown to the user before anything runs).
#[tauri::command]
fn ai_install_command() -> &'static str {
    ess_ai::INSTALL_POWERSHELL
}

/// Open that install command in its own visible PowerShell window (Windows). The app does not
/// capture it; it just looks again for Claude Code afterwards.
#[tauri::command]
fn ai_install_open(state: State<AppState>, command: String) -> R<()> {
    require_ai_on(&state)?;
    ess_ai::open_install_window(&command)
}

#[derive(serde::Deserialize)]
struct AiAsk {
    /// Names the stream: events arrive as `ai-<id>`.
    id: String,
    question: String,
    #[serde(default)]
    history: Vec<ess_ai::HistoryItem>,
    #[serde(default)]
    attachments: Vec<ess_ai::Attachment>,
    /// The server the AI may run commands on (only honoured while the user has switched it on).
    #[serde(default)]
    exec_server_id: Option<String>,
}

#[derive(serde::Serialize)]
struct AiAnswer {
    text: String,
    cancelled: bool,
    failed: bool,
}

/// Ask one question. Secrets the vault knows are blanked out first; the answer streams back as
/// `ai-<id>` events (`{t:"text"|"usage"|"limits"|"error"|"prepared"}`).
#[tauri::command]
async fn ai_ask(app: AppHandle, state: State<'_, AppState>, cancels: State<'_, AiCancels>, ask: AiAsk) -> R<AiAnswer> {
    let settings = state.svc.settings().map_err(e)?;
    if !settings.ai_enabled {
        return Err("Claude Code 가 꺼져 있습니다. 설정에서 켜세요.".into());
    }
    if ask.id.is_empty() || ask.id.len() > 64 || !ask.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("잘못된 요청입니다.".into());
    }
    if ask.question.trim().is_empty() {
        return Err("질문이 비어 있습니다.".into());
    }
    let cli = ess_ai::find_claude().ok_or("Claude Code 를 찾지 못했습니다. 먼저 설치하세요.")?;
    let secrets = state.svc.ai_secrets().map_err(e)?;
    let prepared = ess_ai::build_prompt(&ask.history, &ask.attachments, &ask.question, &secrets);
    drop(secrets);
    let event = format!("ai-{}", ask.id);
    let _ = app.emit(&event, json!({ "t": "prepared", "redacted": prepared.redacted, "truncated": prepared.truncated }));
    let cancel = Arc::new(tokio::sync::Notify::new());
    cancels.0.lock().unwrap().insert(ask.id.clone(), cancel.clone());
    let model = Some(settings.ai_model.trim().to_string()).filter(|m| !m.is_empty());
    let handle = app.clone();
    let ev2 = event.clone();
    let mut system = ess_ai::system_prompt();
    if let Some(sid) = ask.exec_server_id.as_deref().filter(|sid| state.svc.ai_exec_enabled(sid)) {
        let (server, _, _) = state.svc.terminal_target(sid).map_err(e)?;
        system.push_str(&ess_ai::exec::exec_prompt(&server.name, &server.user));
    }
    let r = ess_ai::ask(&cli, &system, model.as_deref(), &prepared.prompt, &cancel, ess_ai::ASK_TIMEOUT, move |x| {
        let _ = handle.emit(&ev2, &x);
    })
    .await;
    cancels.0.lock().unwrap().remove(&ask.id);
    let a = r?;
    let _ = app.emit(&event, json!({ "t": "done" }));
    Ok(AiAnswer { text: a.text, cancelled: a.cancelled, failed: a.failed })
}

#[tauri::command]
fn ai_cancel(cancels: State<AiCancels>, id: String) {
    if let Some(n) = cancels.0.lock().unwrap().get(&id) {
        n.notify_one();
    }
}

/// Switch "the AI may run commands on this server" on or off. Off by default, per server, and
/// forgotten when the vault locks or the app quits.
#[tauri::command]
fn ai_exec_set(state: State<AppState>, server_id: String, on: bool) -> R<()> {
    state.svc.ai_exec_set(&server_id, on).map_err(e)
}

#[tauri::command]
fn ai_exec_servers(state: State<AppState>) -> Vec<String> {
    state.svc.ai_exec_servers()
}

/// What would happen to each command the AI asked for in `text` (nothing is run).
#[tauri::command]
fn ai_exec_plan(text: String) -> Vec<ess_ai::exec::Planned> {
    ess_ai::exec::plan(&text)
}

#[derive(serde::Serialize)]
struct ExecOut {
    ran: bool,
    code: Option<i32>,
    output: String,
    truncated: bool,
    timed_out: bool,
    /// `grep` found nothing (exit 1, no output): an answer, not a failure.
    no_match: bool,
}

fn clip_chars(s: &str, n: usize) -> String {
    let mut t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        t.push('…');
    }
    t
}

/// Run one command the AI asked for. The judgement is made again here: an automatic command runs
/// by itself, anything else only with `approved` (the user pressed the button in the dialog), and
/// a refused command never runs. Output is cleaned of secrets before it is returned, and every
/// run (or refusal) is written to the change history.
#[tauri::command]
async fn ai_exec_run(state: State<'_, AppState>, server_id: String, command: String, approved: bool, sudo_password: Option<String>) -> R<ExecOut> {
    use ess_ai::exec::{classify, Level};
    if !state.svc.ai_exec_enabled(&server_id) {
        return Err("이 서버에서는 Claude Code 명령 실행이 꺼져 있습니다.".into());
    }
    let v = classify(&command);
    match v.level {
        Level::Blocked => return Err(format!("실행할 수 없는 명령입니다: {}", v.reason)),
        Level::Auto => {}
        Level::Approve | Level::Danger if approved => {}
        _ => return Err("사용자의 승인이 필요한 명령입니다.".into()),
    }
    let secrets = with_typed_secret(state.svc.ai_secrets().map_err(e)?, sudo_password.as_deref());
    let shown = clip_chars(&ess_ai::redact(&command, &secrets).0, 200);
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = if v.root { pick_sudo(&state.svc, &server_id, &key, sudo_password, false) } else { zeroize::Zeroizing::new(None) };
    let limit = Duration::from_secs(if v.level == Level::Auto { 30 } else { 60 });
    let how = if v.level == Level::Auto { "자동 실행(읽기 전용)" } else { "사용자 승인 후 실행" };
    let r = ess_ssh::run_command(&server, &key, &via, ess_ssh::RunRequest { command: &v.run, root: v.root, sudo_password: pw.as_deref(), limit }, ess_ssh::Timeouts::default()).await;
    match r {
        Ok(res) => {
            let (output, _) = ess_ai::redact(&res.output, &secrets);
            let no_match = res.ran && !res.timed_out && ess_ai::exec::no_match(&v.run, res.code, &output);
            let (outcome, detail) = if !res.ran {
                ("not_applied", format!("{how} · 실행하지 못함: {}", clip_chars(&output, 200)))
            } else if res.timed_out {
                ("error", format!("{how} · 시간 제한으로 끝남"))
            } else if res.code == Some(0) {
                ("applied", format!("{how} · 종료 코드 0"))
            } else if no_match {
                ("applied", format!("{how} · 일치하는 결과 없음 (grep 종료 코드 1)"))
            } else {
                ("error", format!("{how} · 종료 코드 {}", res.code.map(|c| c.to_string()).unwrap_or_else(|| "?".into())))
            };
            state.svc.record_change(&server_id, "ai", &shown, outcome, &detail);
            Ok(ExecOut { ran: res.ran, code: res.code, output, truncated: res.truncated, timed_out: res.timed_out, no_match })
        }
        Err(err) => {
            state.svc.record_change(&server_id, "ai", &shown, "error", &format!("{how} · {}", clip_chars(&err.to_string(), 200)));
            Err(e(err))
        }
    }
}

/// The user refused a command the AI asked for: note it in the history.
#[tauri::command]
fn ai_exec_deny(state: State<AppState>, server_id: String, command: String) -> R<()> {
    let secrets = state.svc.ai_secrets().map_err(e)?;
    let shown = clip_chars(&ess_ai::redact(&command, &secrets).0, 200);
    state.svc.record_change(&server_id, "ai", &shown, "not_applied", "사용자가 거부했습니다");
    Ok(())
}

#[tauri::command]
fn chat_list(state: State<AppState>) -> R<Vec<service::ChatInfo>> {
    state.svc.chat_list().map_err(e)
}

#[tauri::command]
fn chat_get(state: State<AppState>, id: String) -> R<Option<ess_core::Chat>> {
    state.svc.chat_get(&id).map_err(e)
}

/// Keep a conversation (only if the user keeps history).
#[tauri::command]
fn chat_save(state: State<AppState>, chat: ess_core::Chat) -> R<()> {
    if !state.svc.settings().map_err(e)?.ai_save_history {
        return Ok(());
    }
    state.svc.chat_save(chat).map_err(e)
}

/// Delete one conversation, or all of them when no id is given.
#[tauri::command]
fn chat_delete(state: State<AppState>, id: Option<String>) -> R<()> {
    state.svc.chat_delete(id.as_deref()).map_err(e)
}

// ---- host keys ----------------------------------------------------------------------

/// Fetch the server's current host key so the user can compare and confirm it.
#[tauri::command]
async fn scan_server_host_key(state: State<'_, AppState>, server_id: String) -> R<serde_json::Value> {
    let (server, _, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let info = ess_ssh::scan_host_key(&via, &server.host, server.port, Duration::from_secs(10)).await.map_err(e)?;
    Ok(json!({
        "algorithm": info.algorithm,
        "fingerprint": info.fingerprint,
        "pinned": server.host_key_fingerprint,
    }))
}

#[tauri::command]
fn trust_host_key(state: State<AppState>, server_id: String, fingerprint: String) -> R<()> {
    state.svc.trust_host_key(&server_id, &fingerprint).map_err(e)
}

// ---- terminals ----------------------------------------------------------------------

/// What the UI learns when a terminal opens.
#[derive(serde::Serialize)]
struct OpenInfo {
    /// Folder tracking: `skipped`, `installed` (just now), `already_present` or `failed`.
    tracking: ess_ssh::Tracking,
    /// The server's `vi`: `compat` means Insert/arrow keys misbehave while typing (see the UI hint).
    vi: ess_ssh::ViState,
    /// The account the terminal was entered with.
    login_user: String,
    /// The organization account was refused and the vault's own entry was used instead.
    fell_back: bool,
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // each one is a separate field of the command's JSON arguments
async fn open_terminal(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    session_id: String,
    server_id: String,
    cols: u16,
    rows: u16,
    typed_user: Option<String>,
    typed_password: Option<String>,
) -> R<OpenInfo> {
    // The UI picks the id and subscribes to `terminal-<id>` *before* calling us, so the
    // first output (banner/prompt) cannot be lost. Restrict it to the event-name charset.
    if session_id.is_empty()
        || session_id.len() > 64
        || !session_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("invalid session id".into());
    }
    own_terminal(&app, &window, &session_id);
    // A server added as "계정 없이 연결": the account and password come with this call and are not kept.
    let typed = match (typed_user, typed_password) {
        (Some(u), Some(p)) => Some(state.svc.terminal_target_typed(&server_id, &u, &p).map_err(e)?),
        _ => None,
    };
    let (mut server, key, via, second) = match typed {
        Some((s, k, v)) => (s, k, v, None),
        None => state.svc.terminal_target_session(&server_id).map_err(e)?,
    };
    // Install folder tracking on first connect unless the user switched it off (globally, or by
    // removing it from this server). It is idempotent, so a server that has it is left untouched.
    let options = ess_ssh::OpenOptions {
        ensure_tracking: state.svc.should_auto_track(&server_id).map_err(e)?,
        // Look at `vi` (read-only) so the Vi-compatible-mode trap can be explained or repaired.
        probe_vi: state.svc.should_probe_vi(&server_id).map_err(e)?,
        // Repair it before the shell starts (creates ~/.vimrc only if no vim config exists), unless the
        // user switched that off globally or for this server.
        fix_vi: state.svc.should_auto_fix_vi(&server_id).map_err(e)?,
    };
    // Member product: an organization that records its members' terminals starts the recording before anything
    // connects (and, when it requires one, refuses the terminal if it cannot be started).
    #[cfg(feature = "member")]
    let rec = match server_id.strip_prefix(service::ORG_CONN_PREFIX) {
        Some(org_id) => state.org.rec_begin(org_id).await.map_err(e)?,
        None => None,
    };
    let mut fell_back = false;
    let mut first = ess_ssh::open_terminal_with(&server, &key, &via, cols, rows, ess_ssh::Timeouts::default(), options).await;
    // the organization's account was refused: the vault's own entry is the way back (not for a locked server)
    if let (Err(_), Some((s2, k2))) = (&first, second) {
        first = ess_ssh::open_terminal_with(&s2, &k2, &via, cols, rows, ess_ssh::Timeouts::default(), options).await;
        if first.is_ok() {
            server = s2;
            fell_back = true;
        }
    }
    let opened = match first {
        Ok(o) => o,
        Err(err) => {
            #[cfg(feature = "member")]
            if let Some(r) = &rec {
                r.finish();
            }
            return Err(e(err));
        }
    };
    let (handle, mut rx, tracking, vi) = (opened.handle, opened.events, opened.tracking, opened.vi);
    let id = session_id;
    state.svc.register_terminal(id.clone(), handle).await;
    state.svc.activity("connect", "터미널을 열었습니다", Some(&server_id));

    // 세션 기록: only for a server that has it switched on. Trouble here must never stop the terminal.
    #[cfg_attr(not(feature = "member"), allow(unused_mut))]
    let (mut logw, mut log_note) = match state.svc.session_log_writer(&server_id) {
        Ok(w) => (w, None),
        Err(err) => (None, Some(format!("\r\n[ESS] 세션 기록을 시작하지 못했습니다: {err} / Could not start the session recording.\r\n"))),
    };
    #[cfg(feature = "member")]
    if rec.is_some() {
        log_note = Some("\r\n[ESS] 이 조직은 이 터미널의 화면을 기록합니다. / This organization records what this terminal shows.\r\n".to_string());
    }

    let svc = state.svc.clone();
    let sid = id;
    tauri::async_runtime::spawn(async move {
        let event = format!("terminal-{sid}");
        if let Some(n) = log_note {
            let _ = app.emit(&event, json!({ "kind": "data", "data": B64.encode(n) }));
        }
        loop {
            // the organization requires the recording and it cannot be delivered: the terminal ends here
            // (checked every second, also while the terminal is quiet)
            #[cfg(feature = "member")]
            if rec.as_ref().is_some_and(|r| r.failed()) {
                let _ = app.emit(&event, json!({ "kind": "data", "data": B64.encode("\r\n[ESS] 조직이 요구하는 터미널 기록을 보낼 수 없어 터미널을 닫습니다. / The required recording cannot be delivered; closing this terminal.\r\n") }));
                if let Ok(h) = svc.terminal(&sid).await {
                    h.close().await;
                }
                break;
            }
            // wake up now and then so output that is waiting gets written even when the server goes quiet
            let ev = match tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await {
                Ok(Some(ev)) => ev,
                Ok(None) => break,
                Err(_) => {
                    if logw.as_ref().is_some_and(|w| w.due()) && logw.as_mut().is_some_and(|w| w.flush().is_err()) {
                        logw = None;
                    }
                    continue;
                }
            };
            if let (ess_ssh::TerminalEvent::Data(d), Some(w)) = (&ev, logw.as_mut()) {
                if w.write(d).is_err() {
                    logw = None;
                }
            }
            #[cfg(feature = "member")]
            if let Some(r) = rec.as_ref() {
                if let ess_ssh::TerminalEvent::Data(d) = &ev {
                    r.push(d);
                }
            }
            let payload = match ev {
                ess_ssh::TerminalEvent::Data(d) => json!({ "kind": "data", "data": B64.encode(d) }),
                ess_ssh::TerminalEvent::Exit(c) => json!({ "kind": "exit", "code": c }),
                ess_ssh::TerminalEvent::Closed => json!({ "kind": "closed" }),
            };
            let _ = app.emit(&event, payload);
        }
        if let Some(w) = logw.take() {
            let _ = w.finish();
        }
        #[cfg(feature = "member")]
        if let Some(r) = rec.as_ref() {
            r.finish();
        }
        svc.forget_terminal(&sid).await;
    });
    Ok(OpenInfo { tracking, vi, login_user: server.user.clone(), fell_back })
}

// ---- 스위치: serial console ---------------------------------------------------------------

/// The serial ports this PC has right now (for the port picker).
#[tauri::command]
async fn serial_ports() -> R<Vec<ess_ssh::SerialPortEntry>> {
    tauri::async_runtime::spawn_blocking(ess_ssh::list_serial_ports).await.map_err(|e| e.to_string())?.map_err(e)
}

// ---- network practice (a simplified model of switches/routers, nothing is sent to a real device) ------

#[derive(Default)]
struct NetLab(std::sync::Mutex<Option<ess_core::netlab::practice::Practice>>);

#[tauri::command]
fn netlab_list() -> Vec<ess_core::netlab::practice::ExerciseInfo> {
    ess_core::netlab::practice::list()
}

#[tauri::command]
fn netlab_start(lab: State<NetLab>, id: String) -> R<ess_core::netlab::practice::Started> {
    let p = ess_core::netlab::practice::Practice::start(&id).ok_or("알 수 없는 연습입니다")?;
    let info = p.info();
    *lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")? = Some(p);
    Ok(info)
}

#[tauri::command]
fn netlab_exec(lab: State<NetLab>, device: String, line: String) -> R<ess_core::netlab::practice::Reply> {
    if line.len() > 500 {
        return Err("명령이 너무 깁니다".into());
    }
    let mut g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    g.as_mut().ok_or("연습을 먼저 시작하세요")?.exec(&device, &line).ok_or_else(|| "이 장비에는 콘솔이 없습니다".to_string())
}

#[tauri::command]
fn netlab_complete(lab: State<NetLab>, device: String, line: String) -> R<ess_core::netlab::cisco::Completion> {
    if line.len() > 500 {
        return Err("명령이 너무 깁니다".into());
    }
    let g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    g.as_ref().ok_or("연습을 먼저 시작하세요")?.complete(&device, &line).ok_or_else(|| "이 장비에는 콘솔이 없습니다".to_string())
}

#[tauri::command]
fn netlab_commands(lab: State<NetLab>, device: String) -> R<ess_core::netlab::cisco::CommandList> {
    let g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    g.as_ref().ok_or("연습을 먼저 시작하세요")?.commands(&device).ok_or_else(|| "이 장비에는 콘솔이 없습니다".to_string())
}

#[tauri::command]
fn netlab_test(lab: State<NetLab>) -> R<Vec<ess_core::netlab::scenarios::GoalResult>> {
    let g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    Ok(g.as_ref().ok_or("연습을 먼저 시작하세요")?.test())
}

#[tauri::command]
fn netlab_graph(lab: State<NetLab>) -> R<ess_core::netlab::practice::Graph> {
    let g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    Ok(g.as_ref().ok_or("연습을 먼저 시작하세요")?.graph())
}

#[tauri::command]
fn netlab_ping(lab: State<NetLab>, from: String, to: String) -> R<ess_core::netlab::reach::PingResult> {
    let g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    g.as_ref().ok_or("연습을 먼저 시작하세요")?.ping(&from, &to)
}

#[tauri::command]
fn netlab_solution(lab: State<NetLab>) -> R<Vec<ess_core::netlab::practice::Solution>> {
    let g = lab.0.lock().map_err(|_| "연습 상태를 읽을 수 없습니다")?;
    Ok(g.as_ref().ok_or("연습을 먼저 시작하세요")?.solution())
}

#[tauri::command]
fn diagram_get(state: State<AppState>) -> R<ess_core::Diagram> {
    state.svc.diagram().map_err(e)
}

#[tauri::command]
fn diagram_save(state: State<AppState>, diagram: ess_core::Diagram) -> R<ess_core::Diagram> {
    state.svc.save_diagram(&diagram).map_err(e)
}

#[tauri::command]
fn console_save(state: State<AppState>, device: ess_core::Console) -> R<Vec<ess_core::Console>> {
    state.svc.save_console(&device).map_err(e)
}

#[tauri::command]
fn console_delete(state: State<AppState>, id: String) -> R<Vec<ess_core::Console>> {
    state.svc.delete_console(&id).map_err(e)
}

#[tauri::command]
fn rdp_save(state: State<AppState>, host: ess_core::RdpInput) -> R<Vec<ess_core::RdpInfo>> {
    let list = state.svc.save_rdp(&host).map_err(e)?;
    state.svc.activity("rdp", &format!("원격 데스크톱 항목을 저장했습니다: {}", host.name.trim().chars().take(80).collect::<String>()), None);
    Ok(list)
}

#[tauri::command]
fn rdp_delete(state: State<AppState>, id: String) -> R<Vec<ess_core::RdpInfo>> {
    let name = state.svc.rdp_host(&id).map(|h| h.name).unwrap_or_default();
    let list = state.svc.delete_rdp(&id).map_err(e)?;
    state.svc.activity("rdp", &format!("원격 데스크톱 항목을 지웠습니다: {name}"), None);
    Ok(list)
}

/// Open the host with the system's `mstsc`, the stored account handed over for this one connection.
#[tauri::command]
fn rdp_connect(state: State<AppState>, id: String) -> R<()> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    rdp::launch(&h)?;
    state.svc.activity("rdp", &format!("원격 데스크톱 연결: {} ({})", h.name, h.target()), None);
    Ok(())
}

/// Read a Windows server's status or local accounts over WinRM, with the account saved for the entry. Reading only.
/// Answers `{"data": …}` or `{"error": {"kind", "message"}}` so that the screen can say what to do.
#[tauri::command]
async fn win_query(state: State<'_, AppState>, id: String, what: String) -> R<serde_json::Value> {
    let q = ess_core::winrm::Query::parse(&what).ok_or("unknown query")?;
    let h = state.svc.rdp_host(&id).map_err(e)?;
    if h.user.is_empty() || h.password.is_none() {
        return Ok(serde_json::json!({ "error": { "kind": "no_account", "message": "" } }));
    }
    let (name, target) = (h.name.clone(), h.host.clone());
    let answer = tauri::async_runtime::spawn_blocking(move || {
        let password = h.password.as_ref().map(|p| p.expose()).unwrap_or_default();
        ess_core::winrm::run(&h.host, &h.login_name(), password, q)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(match answer {
        Ok(data) => {
            let what = match q { ess_core::winrm::Query::Status => "상태", ess_core::winrm::Query::Accounts => "계정 목록", ess_core::winrm::Query::Audit => "보안 설정" };
            state.svc.activity("rdp", &format!("Windows 서버의 {what}을 읽었습니다: {name} ({target})"), None);
            serde_json::json!({ "data": data })
        }
        Err(error) => serde_json::json!({ "error": error }),
    })
}

/// The security report of a Windows server (KISA W-01 ~ W-64). Read-only; kept like the Linux one.
/// Answers `{"data": …}` or `{"error": {"kind", "message"}}`, as `win_query` does.
#[tauri::command]
async fn win_security_report(state: State<'_, AppState>, id: String) -> R<serde_json::Value> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    if h.user.is_empty() || h.password.is_none() {
        return Ok(serde_json::json!({ "error": { "kind": "no_account", "message": "" } }));
    }
    let answer = tauri::async_runtime::spawn_blocking(move || {
        let password = h.password.as_ref().map(|p| p.expose()).unwrap_or_default();
        ess_ssh::windows_security_report(&h.host, &h.login_name(), password)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(match answer {
        Ok(report) => {
            state.svc.activity("check", &format!("Windows 보안 리포트를 점검했습니다 (점수 {})", report.score), Some(&id));
            let json = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            state.svc.save_report(&id, &json);
            serde_json::json!({ "data": json })
        }
        Err(error) => serde_json::json!({ "error": error }),
    })
}

/// One fix offered by the Windows security report (see `ess_ssh::windows_fix`): change, undo when a step fails. The
/// result, with the old values, is written to the change history.
#[tauri::command]
async fn win_fix(state: State<'_, AppState>, id: String, args: Vec<String>, label: String) -> R<ess_ssh::ChangeReport> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    if h.user.is_empty() || h.password.is_none() {
        return Err("이 서버의 계정과 비밀번호를 먼저 저장해 주세요".into());
    }
    let done = tauri::async_runtime::spawn_blocking(move || {
        let password = h.password.as_ref().map(|p| p.expose()).unwrap_or_default();
        ess_ssh::windows_fix(&h.host, &h.login_name(), password, &args)
    })
    .await
    .map_err(|e| e.to_string())??;
    let label: String = label.chars().filter(|c| !c.is_control()).take(80).collect();
    logged(&state.svc, &id, "fix", &format!("Windows 보안 리포트에서 고침: {label}"), Ok(done))
}

/// Read something from a Windows server with the entry's account: `{"data": …}` or `{"error": {"kind", "message"}}`.
async fn win_read(
    state: &AppState,
    id: &str,
    what: &str,
    read: impl FnOnce(&str, &str, &str) -> Result<serde_json::Value, ess_core::winrm::WinError> + Send + 'static,
) -> R<serde_json::Value> {
    let h = state.svc.rdp_host(id).map_err(e)?;
    if h.user.is_empty() || h.password.is_none() {
        return Ok(serde_json::json!({ "error": { "kind": "no_account", "message": "" } }));
    }
    let (name, target) = (h.name.clone(), h.host.clone());
    let answer = tauri::async_runtime::spawn_blocking(move || {
        let password = h.password.as_ref().map(|p| p.expose()).unwrap_or_default();
        read(&h.host, &h.login_name(), password)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(match answer {
        Ok(data) => {
            state.svc.activity("rdp", &format!("Windows 서버의 {what}을 읽었습니다: {name} ({target})"), None);
            serde_json::json!({ "data": data })
        }
        Err(error) => serde_json::json!({ "error": error }),
    })
}

#[tauri::command]
async fn win_volumes(state: State<'_, AppState>, id: String) -> R<serde_json::Value> {
    win_read(&state, &id, "디스크", ess_ssh::windows_volumes).await
}

#[tauri::command]
async fn win_folder(state: State<'_, AppState>, id: String, path: String, measure: bool) -> R<serde_json::Value> {
    win_read(&state, &id, "폴더", move |h, u, p| ess_ssh::windows_folder(h, u, p, &path, measure)).await
}

#[tauri::command]
async fn win_firewall(state: State<'_, AppState>, id: String) -> R<serde_json::Value> {
    win_read(&state, &id, "방화벽 설정", ess_ssh::windows_firewall).await
}

/// One change to a Windows server's firewall, confirmed over a new connection (the server undoes it otherwise).
#[tauri::command]
async fn win_firewall_change(state: State<'_, AppState>, id: String, action: ess_ssh::WinFwAction, label: String) -> R<ess_ssh::ChangeReport> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    if h.user.is_empty() || h.password.is_none() {
        return Err("이 서버의 계정과 비밀번호를 먼저 저장해 주세요".into());
    }
    let done = tauri::async_runtime::spawn_blocking(move || {
        let password = h.password.as_ref().map(|p| p.expose()).unwrap_or_default();
        ess_ssh::windows_firewall_change(&h.host, &h.login_name(), password, &action)
    })
    .await
    .map_err(|e| e.to_string())??;
    let label: String = label.chars().filter(|c| !c.is_control()).take(160).collect();
    logged(&state.svc, &id, "firewall", &format!("Windows 방화벽: {label}"), Ok(done))
}

/// Add the entry's address to this PC's WinRM `TrustedHosts` (Windows asks for administrator approval).
#[tauri::command]
async fn win_trust(state: State<'_, AppState>, id: String) -> R<()> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    let host = h.host.clone();
    tauri::async_runtime::spawn_blocking(move || ess_core::winrm::trust_host(&host))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.message)?;
    state.svc.activity("rdp", &format!("이 PC 의 WinRM 신뢰 대상에 등록했습니다: {} ({})", h.name, h.host), None);
    Ok(())
}

#[derive(serde::Serialize)]
struct RdpCertCheck {
    /// "trusted" (go on) | "new" | "changed" (ask) | "unchecked" (could not look: Windows checks as it always did)
    state: &'static str,
    name: String,
    fingerprint: String,
    previous: String,
}

/// Ask the PC for its certificate and compare it with the one accepted before.
#[tauri::command]
async fn rdp_cert_check(state: State<'_, AppState>, id: String) -> R<RdpCertCheck> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    let (host, port) = (h.host.clone(), h.port);
    let looked = tauri::async_runtime::spawn_blocking(move || rdp_cert::probe(&host, port)).await.map_err(|e| e.to_string())?;
    let done = |state| RdpCertCheck { state, name: String::new(), fingerprint: String::new(), previous: String::new() };
    let Ok(seen) = looked else { return Ok(done("unchecked")) };
    if seen.windows_trusts {
        return Ok(done("trusted"));
    }
    let fingerprint = seen.fingerprint();
    let previous = h.cert.clone().unwrap_or_default();
    if previous == fingerprint {
        rdp::trust_certificate(&h.host, h.port, &seen.sha1, &seen.sha256);
        return Ok(done("trusted"));
    }
    if !previous.is_empty() {
        state.svc.activity("rdp", &format!("원격 데스크톱 인증서가 바뀌었습니다: {} ({})", h.name, h.target()), None);
    }
    let answer = RdpCertCheck { state: if previous.is_empty() { "new" } else { "changed" }, name: seen.name.clone(), fingerprint, previous };
    rdp_cert::pending().lock().map_err(|e| e.to_string())?.insert(id, seen);
    Ok(answer)
}

/// The person accepted the certificate shown by the last check.
#[tauri::command]
fn rdp_cert_trust(state: State<AppState>, id: String, fingerprint: String) -> R<()> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    let seen = rdp_cert::pending().lock().map_err(|e| e.to_string())?.remove(&id);
    let seen = seen.filter(|s| s.fingerprint() == fingerprint).ok_or("인증서를 다시 확인해 주세요")?;
    state.svc.set_rdp_cert(&id, &fingerprint).map_err(e)?;
    rdp::trust_certificate(&h.host, h.port, &seen.sha1, &seen.sha256);
    state.svc.activity("rdp", &format!("원격 데스크톱 인증서를 신뢰했습니다: {} ({})", h.name, h.target()), None);
    Ok(())
}

/// Run on the UI thread and wait for the answer (the remote screen's control lives there).
async fn on_ui<T: Send + 'static>(app: &AppHandle, f: impl FnOnce() -> T + Send + 'static) -> R<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.run_on_main_thread(move || {
        let _ = tx.send(f());
    })
    .map_err(|e| e.to_string())?;
    rx.await.map_err(|_| "원격 화면 작업이 중단되었습니다".to_string())
}

/// (테스트) Connect and show the remote screen inside this window, over `area`.
#[tauri::command]
async fn rdp_embed_open(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, id: String, area: rdp_embed::Area) -> R<()> {
    let h = state.svc.rdp_host(&id).map_err(e)?;
    let (name, target) = (h.name.clone(), h.target());
    #[cfg(windows)]
    let parent = window.hwnd().map_err(|e| e.to_string())?.0 as isize;
    #[cfg(not(windows))]
    let parent = 0isize;
    let label = window.label().to_string();
    on_ui(&app, move || rdp_embed::open(parent, &label, &h, area)).await??;
    state.svc.activity("rdp", &format!("원격 데스크톱 연결(앱 안): {name} ({target})"), None);
    Ok(())
}

#[tauri::command]
async fn rdp_embed_place(app: AppHandle, window: tauri::Window, id: String, area: rdp_embed::Area, visible: bool) -> R<()> {
    let label = window.label().to_string();
    on_ui(&app, move || rdp_embed::place(&label, &id, area, visible)).await
}

#[tauri::command]
async fn rdp_embed_state(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, id: String) -> R<rdp_embed::State> {
    let label = window.label().to_string();
    let now = on_ui(&app, move || rdp_embed::state(&label, &id)).await?;
    // input into the remote screen never reaches the page: count it here, or the idle lock would close a session in use
    if now.in_use {
        state.svc.touch();
    }
    Ok(now)
}

#[tauri::command]
async fn rdp_embed_close(app: AppHandle, window: tauri::Window, id: String) -> R<()> {
    let label = window.label().to_string();
    on_ui(&app, move || rdp_embed::close(&label, &id)).await
}

/// Where this window may be: the work area of its monitor, one side border, and the height the frame adds (screen pixels).
struct WindowLimits {
    area: tauri::PhysicalRect<i32, u32>,
    side: u32,
    frame: u32,
}

/// `None` when the monitor cannot be told.
fn window_limits(window: &tauri::Window) -> tauri::Result<Option<WindowLimits>> {
    let Some(monitor) = window.current_monitor()? else { return Ok(None) };
    let (inner, outer) = (window.inner_size()?, window.outer_size()?);
    let side = outer.width.saturating_sub(inner.width) / 2;
    Ok(Some(WindowLimits { area: *monitor.work_area(), side, frame: outer.height.saturating_sub(inner.height) }))
}

/// How much (screen pixels, width and height) the window can still grow; negative when it already hangs over.
#[tauri::command]
fn rdp_window_room(window: tauri::Window) -> R<(i32, i32)> {
    let text = |x: tauri::Error| x.to_string();
    let inner = window.inner_size().map_err(text)?;
    let Some(WindowLimits { area, side, frame }) = window_limits(&window).map_err(text)? else { return Ok((0, 0)) };
    // the side and bottom borders are invisible and may hang outside; the title bar may not
    let title = frame.saturating_sub(side);
    Ok((area.size.width as i32 - inner.width as i32, area.size.height.saturating_sub(title) as i32 - inner.height as i32))
}

/// Make the window this much bigger or smaller (a chosen Remote Desktop resolution is shown 1:1), staying on its monitor.
#[tauri::command]
fn rdp_window_grow(window: tauri::Window, width: i32, height: i32) -> R<()> {
    let text = |x: tauri::Error| x.to_string();
    let inner = window.inner_size().map_err(text)?;
    let (room_w, room_h) = rdp_window_room(window.clone())?;
    let limits = window_limits(&window).map_err(text)?;
    let new_w = (inner.width as i32 + width.min(room_w)).max(1) as u32;
    let new_h = (inner.height as i32 + height.min(room_h)).max(1) as u32;
    if window.is_maximized().map_err(text)? {
        window.unmaximize().map_err(text)?;
    }
    window.set_size(tauri::PhysicalSize::new(new_w, new_h)).map_err(text)?;
    if let Some(WindowLimits { area, side, frame }) = limits {
        let at = window.outer_position().map_err(text)?;
        let (left, top, side) = (area.position.x, area.position.y, side as i32);
        let x = at.x.min(left + area.size.width as i32 - new_w as i32 - side).max(left - side);
        let y = at.y.min(top + area.size.height as i32 - (new_h + frame) as i32 + side).max(top);
        window.set_position(tauri::PhysicalPosition::new(x, y)).map_err(text)?;
    }
    Ok(())
}

/// Every remote screen of this window (it is going back to the lock screen).
#[tauri::command]
async fn rdp_embed_close_window(app: AppHandle, window: tauri::Window) -> R<()> {
    let label = window.label().to_string();
    on_ui(&app, move || rdp_embed::close_window(&label)).await
}

/// Open the serial port of a console device in a terminal. Same event stream (`terminal-<id>`) and same
/// `terminal_write` / `terminal_close` as an SSH terminal; nothing is recorded or installed on the device.
#[tauri::command]
async fn console_open(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, session_id: String, console_id: String) -> R<()> {
    let dev = state.svc.console(&console_id).map_err(e)?;
    own_terminal(&app, &window, &session_id);
    open_console(app, state.svc.clone(), session_id, dev).await
}

/// Connect to a serial port straight away from the settings typed in the quick-connect box; nothing is saved.
#[tauri::command]
async fn console_open_now(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, session_id: String, device: ess_core::Console) -> R<()> {
    let dev = device.checked().map_err(e)?;
    own_terminal(&app, &window, &session_id);
    open_console(app, state.svc.clone(), session_id, dev).await
}

async fn open_console(app: AppHandle, svc: Arc<Service>, session_id: String, dev: ess_core::Console) -> R<()> {
    if session_id.is_empty() || session_id.len() > 64 || !session_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("invalid session id".into());
    }
    let d2 = dev.clone();
    let (handle, mut rx) = tauri::async_runtime::spawn_blocking(move || ess_ssh::open_serial(&d2)).await.map_err(|e| e.to_string())?.map_err(e)?;
    svc.register_terminal(session_id.clone(), handle).await;
    svc.activity("connect", &format!("스위치 콘솔을 열었습니다: {} ({})", dev.name, dev.port), None);
    tauri::async_runtime::spawn(async move {
        let event = format!("terminal-{session_id}");
        while let Some(ev) = rx.recv().await {
            let payload = match ev {
                ess_ssh::TerminalEvent::Data(d) => json!({ "kind": "data", "data": B64.encode(d) }),
                ess_ssh::TerminalEvent::Exit(c) => json!({ "kind": "exit", "code": c }),
                ess_ssh::TerminalEvent::Closed => json!({ "kind": "closed" }),
            };
            let _ = app.emit(&event, payload);
        }
        svc.forget_terminal(&session_id).await;
    });
    Ok(())
}

/// A serial break (Cisco: interrupts the boot into ROMMON; Ctrl+Break in PuTTY).
#[tauri::command]
async fn terminal_break(state: State<'_, AppState>, id: String) -> R<()> {
    state.svc.terminal(&id).await.map_err(e)?.send_break().await.map_err(e)
}

// ---- 샌드박스 ---------------------------------------------------------------------------

/// The image file the user picked in the dialog for the next sandbox (the page never supplies a local path).
static SANDBOX_IMAGE: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);
/// Only one sandbox is made (or reset) at a time: ports and the WSL install are shared.
static SANDBOX_BUSY: AtomicBool = AtomicBool::new(false);

struct SandboxBusy;
impl SandboxBusy {
    fn take() -> R<SandboxBusy> {
        if SANDBOX_BUSY.swap(true, Ordering::SeqCst) {
            return Err("다른 샌드박스 작업이 진행 중입니다 / Another sandbox operation is running.".into());
        }
        Ok(SandboxBusy)
    }
}
impl Drop for SandboxBusy {
    fn drop(&mut self) {
        SANDBOX_BUSY.store(false, Ordering::SeqCst);
    }
}

async fn wsl_blocking<T: Send + 'static>(f: impl FnOnce(&ess_ssh::sandbox::SystemRunner) -> ess_core::Result<T> + Send + 'static) -> R<T> {
    tauri::async_runtime::spawn_blocking(move || f(&ess_ssh::sandbox::SystemRunner)).await.map_err(|e| e.to_string())?.map_err(e)
}

/// Can WSL be used on this PC? (No `wsl.exe` = `missing`.)
#[tauri::command]
async fn sandbox_status() -> R<ess_ssh::sandbox::WslStatus> {
    tauri::async_runtime::spawn_blocking(|| ess_ssh::sandbox::wsl_status(&ess_ssh::sandbox::SystemRunner)).await.map_err(|e| e.to_string())
}

/// The distros Microsoft offers (needs the internet).
#[tauri::command]
async fn sandbox_online(state: State<'_, AppState>) -> R<Vec<ess_ssh::sandbox::OnlineDistro>> {
    require_online(&state)?;
    wsl_blocking(|r| ess_ssh::sandbox::list_online(r)).await
}

/// The sandbox distros WSL has right now, and which run.
#[tauri::command]
async fn sandbox_installed() -> R<Vec<ess_ssh::sandbox::Installed>> {
    wsl_blocking(|r| ess_ssh::sandbox::installed(r)).await
}

/// The scenarios, each marked usable or not for this distro (`base` = its name in the list, or `file`) and this mode.
#[tauri::command]
fn sandbox_scenarios(state: State<AppState>, base: String) -> R<Vec<ess_core::scenarios::ScenarioInfo>> {
    let airgap = state.svc.settings().map_err(e)?.airgap;
    Ok(ess_core::scenarios::list(ess_core::scenarios::Where { airgap, engine: "wsl", family: ess_core::sandbox::family_for_base(&base) }))
}

/// Pick the image file (a root file system archive) in a native dialog and remember it for `sandbox_create`.
#[tauri::command]
async fn sandbox_pick_image(app: AppHandle) -> R<Option<String>> {
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app2.dialog().file().set_title("리눅스 이미지 선택 (.tar, .tar.gz, .tgz, .tar.xz)").add_filter("Linux root file system", &["tar", "gz", "tgz", "xz"]).blocking_pick_file()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    if !ess_ssh::sandbox::archive_ok(&path) {
        return Err("이미지 파일은 .tar, .tar.gz, .tgz, .tar.xz 이어야 합니다 / The image must be a .tar, .tar.gz, .tgz or .tar.xz file.".into());
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    *SANDBOX_IMAGE.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    Ok(Some(name))
}

/// The `.msi` picked for an offline WSL setup (the page never supplies a path of its own).
static SANDBOX_MSI: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

async fn host_blocking<T: Send + 'static>(f: impl FnOnce(&ess_ssh::wslsetup::SystemHost) -> ess_core::Result<T> + Send + 'static) -> R<T> {
    tauri::async_runtime::spawn_blocking(move || f(&ess_ssh::wslsetup::SystemHost)).await.map_err(|e| e.to_string())?.map_err(e)
}

/// Is hardware virtualization on? (`None` = could not tell.) Only asked when WSL is not ready, to name the likely cause.
#[tauri::command]
async fn sandbox_virtualization() -> R<Option<bool>> {
    host_blocking(|h| Ok(ess_ssh::wslsetup::virtualization(h))).await
}

/// Pick the `wsl.<version>.x64.msi` for a PC without internet.
#[tauri::command]
async fn sandbox_pick_msi(app: AppHandle) -> R<Option<String>> {
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || app2.dialog().file().set_title("WSL 설치 파일 선택 (wsl.<버전>.x64.msi)").add_filter("Windows Installer", &["msi"]).blocking_pick_file())
        .await
        .map_err(|e| e.to_string())?;
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return Ok(None) };
    if !ess_ssh::wslsetup::msi_ok(&path) {
        return Err("WSL 설치 파일(.msi)을 골라 주세요 / Pick the WSL installer (.msi).".into());
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    *SANDBOX_MSI.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    Ok(Some(name))
}

#[derive(serde::Serialize)]
struct WslSetupDone {
    outcome: String,
    code: i32,
    status: ess_ssh::sandbox::WslStatus,
}

/// Set WSL up with administrator rights (Windows asks once): `install`, `update`, or `msi` (the file picked before).
/// Install and update download from the internet and are refused in closed-network mode.
#[tauri::command]
async fn sandbox_wsl_setup(state: State<'_, AppState>, kind: String) -> R<WslSetupDone> {
    let _busy = SandboxBusy::take()?;
    let msi = match kind.as_str() {
        "install" | "update" => {
            require_online(&state)?;
            None
        }
        "msi" => Some(SANDBOX_MSI.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or("먼저 .msi 파일을 고르세요 / Pick the .msi file first.")?),
        _ => return Err("unknown setup step".into()),
    };
    state.svc.activity("sandbox", &format!("WSL setup: {kind}"), None);
    tauri::async_runtime::spawn_blocking(move || {
        let host = ess_ssh::wslsetup::SystemHost;
        let step = match (&msi, kind.as_str()) {
            (Some(p), _) => ess_ssh::wslsetup::Setup::Msi(p),
            (None, "update") => ess_ssh::wslsetup::Setup::Update,
            _ => ess_ssh::wslsetup::Setup::Install,
        };
        let r = ess_ssh::wslsetup::run_setup(&host, &step).map_err(e)?;
        let status = ess_ssh::sandbox::wsl_status(&ess_ssh::sandbox::SystemRunner);
        Ok::<_, String>(WslSetupDone { outcome: r.outcome, code: r.code, status })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Restart Windows in 30 seconds (the page asks first).
#[tauri::command]
async fn sandbox_restart() -> R<()> {
    host_blocking(|h| ess_ssh::wslsetup::restart(h)).await
}

#[derive(serde::Serialize)]
struct SandboxMade {
    sandbox: ess_core::Sandbox,
    applied: Vec<String>,
    failed: Vec<String>,
}

/// A command that fails after a long job (making a sandbox, turning the recorder on …) is written to the ESS 로그 as an
/// error, so the reason can still be read after the message on the screen is gone (and the ESS 로그 menu shows a mark).
fn logged_error<T>(state: &AppState, what: &str, r: R<T>) -> R<T> {
    if let Err(err) = &r {
        state.svc.activity("error", &format!("{what} — 실패: {err}"), None);
    }
    r
}

/// "name (distro)" of a sandbox for the log, or just its id when it is already gone.
fn sandbox_label(state: &AppState, id: &str) -> String {
    state.svc.sandbox(id).map(|s| format!("{} ({})", s.name, if s.base.is_empty() { "?" } else { &s.base })).unwrap_or_else(|_| id.to_string())
}

fn sandbox_progress(app: &AppHandle, step: &str, pct: Option<f32>) {
    let _ = app.emit("sandbox-progress", json!({ "step": step, "pct": pct }));
}

/// Make a sandbox: put the image under its own name, set it up (sshd, a key-only login, no Windows access), start it, trust
/// its host key, add it to the server list and plant the chosen scenarios. Takes minutes; `sandbox-progress` events say where it is.
#[tauri::command]
async fn sandbox_create(app: AppHandle, state: State<'_, AppState>, name: String, source: String, scenarios: Vec<String>) -> R<SandboxMade> {
    let base = source.strip_prefix("online:").unwrap_or("이미지 파일");
    let what = format!("샌드박스 만들기: {name} ({base})");
    let r = sandbox_create_run(app, &state, name, source, scenarios).await;
    logged_error(&state, &what, r)
}

async fn sandbox_create_run(app: AppHandle, state: &AppState, name: String, source: String, scenarios: Vec<String>) -> R<SandboxMade> {
    let _busy = SandboxBusy::take()?;
    let airgap = state.svc.settings().map_err(e)?.airgap;
    let src = if let Some(n) = source.strip_prefix("online:") {
        require_online(state)?;
        ess_ssh::sandbox::Source::Online(n.to_string())
    } else if source == "file" {
        let p = SANDBOX_IMAGE.lock().unwrap_or_else(|e| e.into_inner()).take().ok_or("이미지 파일을 먼저 고르세요 / Pick the image file first.")?;
        ess_ssh::sandbox::Source::File(p)
    } else {
        return Err("unknown source".into());
    };
    let base = match &src {
        ess_ssh::sandbox::Source::Online(n) => n.clone(),
        ess_ssh::sandbox::Source::File(_) => "file".to_string(),
    };
    let w = ess_core::scenarios::Where { airgap, engine: "wsl", family: ess_core::sandbox::family_for_base(&base) };
    ess_core::scenarios::apply_script(&scenarios, w).map_err(e)?; // unknown or unusable scenarios are refused before anything is made
    let (id, port, key) = state.svc.sandbox_prepare().map_err(e)?;
    let distro = ess_core::sandbox::distro_for(&id);
    let dir = state.svc.sandbox_dir(&id).map_err(e)?;
    let public_key = key.public_openssh.clone();

    let (d, dr, a2) = (distro.clone(), dir.clone(), app.clone());
    let made = wsl_blocking(move |r| ess_ssh::sandbox::create_with(r, &d, &dr, &src, port, &public_key, airgap, &mut |s, p| sandbox_progress(&a2, s, p))).await;
    made?;

    // From here a half-made sandbox is taken apart again on any failure.
    let undo = |distro: String, dir: std::path::PathBuf| async move {
        let _ = wsl_blocking(move |r| ess_ssh::sandbox::delete(r, &distro, &dir)).await;
    };
    sandbox_progress(&app, "start", None);
    let (d, a) = (distro.clone(), port);
    if let Err(err) = wsl_blocking(move |r| ess_ssh::sandbox::start(r, &d, a)).await {
        undo(distro, dir).await;
        return Err(err);
    }
    let host_key = match ess_ssh::scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(10)).await {
        Ok(k) => k.fingerprint,
        Err(err) => {
            undo(distro, dir).await;
            return Err(e(err));
        }
    };
    let sb = ess_core::Sandbox { id: id.clone(), name, engine: "wsl".into(), distro: distro.clone(), base, port, user: ess_core::sandbox::SANDBOX_USER.into(), server_id: String::new(), key_id: String::new(), created_at: 0, scenarios: vec![], note: String::new() };
    let added = match state.svc.sandbox_add(&sb, key, Some(host_key)) {
        Ok(a) => a,
        Err(err) => {
            undo(distro, dir).await;
            return Err(e(err));
        }
    };
    // The sandbox's account is one ESS made, so it is registered from the start (key only: its password is locked and
    // the vault keeps none); a failure here only leaves it for the user to register by hand.
    {
        let (s, sid) = (state.svc.clone(), added.server_id.clone());
        let _ = blocking(move || s.account_add_keyonly(&sid, ess_core::sandbox::SANDBOX_USER, None)).await;
    }
    let mut run = ess_ssh::sandbox::ScenarioRun::default();
    if !scenarios.is_empty() {
        sandbox_progress(&app, "scenarios", None);
        run = match state.svc.terminal_target(&added.server_id) {
            Ok((server, skey, _)) => ess_ssh::sandbox::apply_scenarios(&server, &skey, &scenarios, w, ess_ssh::Timeouts::default()).await.unwrap_or_else(|_| ess_ssh::sandbox::ScenarioRun { applied: vec![], failed: scenarios.clone() }),
            Err(_) => ess_ssh::sandbox::ScenarioRun { applied: vec![], failed: scenarios.clone() },
        };
        let _ = state.svc.sandbox_set_scenarios(&id, run.applied.clone());
    }
    let sandbox = state.svc.sandbox(&id).map_err(e)?;
    Ok(SandboxMade { sandbox, applied: run.applied, failed: run.failed })
}

#[tauri::command]
async fn sandbox_start(state: State<'_, AppState>, id: String) -> R<()> {
    let r: R<_> = async {
        let _busy = SandboxBusy::take()?;
        let s = state.svc.sandbox(&id).map_err(e)?;
        let (d, p) = (s.distro.clone(), s.port);
        wsl_blocking(move |r| ess_ssh::sandbox::start(r, &d, p)).await
    }
    .await;
    { let what = format!("샌드박스 시작: {}", sandbox_label(&state, &id)); logged_error(&state, &what, r) }
}

#[tauri::command]
async fn sandbox_stop(state: State<'_, AppState>, id: String) -> R<()> {
    let s = state.svc.sandbox(&id).map_err(e)?;
    wsl_blocking(move |r| ess_ssh::sandbox::stop(r, &s.distro)).await
}

/// Back to how it was when it was made, then the scenarios chosen for it are planted again.
#[tauri::command]
async fn sandbox_reset(state: State<'_, AppState>, id: String) -> R<SandboxMadeAgain> {
    let r: R<_> = async {
        let _busy = SandboxBusy::take()?;
        let s = state.svc.sandbox(&id).map_err(e)?;
        let dir = state.svc.sandbox_dir(&id).map_err(e)?;
        let (d, p) = (s.distro.clone(), s.port);
        wsl_blocking(move |r| ess_ssh::sandbox::reset(r, &d, &dir, p)).await?;
        // the server's host key is new after the import: trust it again
        if let Ok(k) = ess_ssh::scan_host_key(&[], "127.0.0.1", s.port, Duration::from_secs(10)).await {
            let _ = state.svc.trust_host_key(&s.server_id, &k.fingerprint);
        }
        let airgap = state.svc.settings().map_err(e)?.airgap;
        let w = ess_core::scenarios::Where { airgap, engine: "wsl", family: ess_core::sandbox::family_for_base(&s.base) };
        let mut run = ess_ssh::sandbox::ScenarioRun::default();
        if !s.scenarios.is_empty() {
            run = match state.svc.terminal_target(&s.server_id) {
                Ok((server, key, _)) => ess_ssh::sandbox::apply_scenarios(&server, &key, &s.scenarios, w, ess_ssh::Timeouts::default()).await.unwrap_or_else(|_| ess_ssh::sandbox::ScenarioRun { applied: vec![], failed: s.scenarios.clone() }),
                Err(_) => ess_ssh::sandbox::ScenarioRun { applied: vec![], failed: s.scenarios.clone() },
            };
        }
        state.svc.activity("sandbox", &format!("샌드박스를 처음 상태로 되돌렸습니다: {}", s.name), Some(&s.server_id));
        Ok(SandboxMadeAgain { applied: run.applied, failed: run.failed })
    }
    .await;
    { let what = format!("샌드박스 초기화: {}", sandbox_label(&state, &id)); logged_error(&state, &what, r) }
}

/// Ask a running sandbox which of its planted problems are fixed by now (read only).
#[tauri::command]
async fn sandbox_check(state: State<'_, AppState>, id: String) -> R<ess_ssh::sandbox::ScenarioCheck> {
    let s = state.svc.sandbox(&id).map_err(e)?;
    if s.scenarios.is_empty() {
        return Ok(ess_ssh::sandbox::ScenarioCheck::default());
    }
    let (server, key, _) = state.svc.terminal_target(&s.server_id).map_err(e)?;
    let r = ess_ssh::sandbox::check_scenarios(&server, &key, &s.scenarios, ess_ssh::Timeouts::default()).await.map_err(e)?;
    state.svc.activity("sandbox", &format!("샌드박스 문제 해결 확인: {} (남음 {}개, 해결 {}개)", s.name, r.present.len(), r.fixed.len()), Some(&s.server_id));
    Ok(r)
}

#[derive(serde::Serialize)]
struct SandboxMadeAgain {
    applied: Vec<String>,
    failed: Vec<String>,
}

/// Remove the distro and forget the sandbox with its server entry and key. `force` forgets it even when WSL cannot remove
/// the distro (WSL is gone, or the distro is already gone).
#[tauri::command]
async fn sandbox_delete(state: State<'_, AppState>, id: String, force: bool) -> R<()> {
    let r: R<_> = async {
        let _busy = SandboxBusy::take()?;
        let s = state.svc.sandbox(&id).map_err(e)?;
        let dir = state.svc.sandbox_dir(&id).map_err(e)?;
        let d = s.distro.clone();
        if let Err(err) = wsl_blocking(move |r| ess_ssh::sandbox::delete(r, &d, &dir)).await {
            if !force {
                return Err(err);
            }
        }
        state.svc.sandbox_forget(&id).map_err(e)
    }
    .await;
    { let what = format!("샌드박스 삭제: {}", sandbox_label(&state, &id)); logged_error(&state, &what, r) }
}

/// Remember which window a terminal belongs to: it is closed with that window.
fn own_terminal(app: &AppHandle, window: &tauri::Window, id: &str) {
    if let Some(o) = app.try_state::<TermOwners>() {
        if let Ok(mut m) = o.0.lock() {
            m.insert(id.to_string(), window.label().to_string());
        }
    }
}

/// Terminals opened by each window (session id → window label), so that closing a window closes its terminals.
#[derive(Default)]
struct TermOwners(std::sync::Mutex<std::collections::HashMap<String, String>>);

static WINDOW_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(2);

/// What WebView2 is started with. The windows only ever show the program's own files (everything that does go out,
/// like the update check, is done by the Rust side), so the web view gets no way out: no host name resolves, no proxy
/// is looked for (WPAD), and its own background requests are off. Without this it calls Microsoft even in
/// closed-network mode. The first switch is what wry passes by itself, which naming any argument replaces.
const WEBVIEW_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --no-proxy-server \
--host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE *.localhost\" --disable-background-networking \
--disable-component-update --disable-domain-reliability --disable-sync --no-pings";

/// 멀티: another window of the same program. It shares the unlocked vault and every setting; each window has its
/// own tabs and terminals.
#[tauri::command]
async fn open_window(app: AppHandle) -> R<String> {
    if app.webview_windows().len() >= 6 {
        return Err("창은 6개까지 열 수 있습니다".into());
    }
    let n = WINDOW_SEQ.fetch_add(1, Ordering::SeqCst);
    let label = format!("ess-{n}");
    // "ESS_멀티_01", "ESS_멀티_02" …: the smallest number no open window uses (a closed window's number is reused)
    let taken: std::collections::HashSet<u32> = app
        .webview_windows()
        .values()
        .filter_map(|w| w.title().ok())
        .filter_map(|t| t.strip_prefix("ESS_멀티_").and_then(|x| x.parse().ok()))
        .collect();
    let k = (1u32..).find(|k| !taken.contains(k)).unwrap_or(n);
    tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("index.html".into()))
        .title(format!("ESS_멀티_{k:02}"))
        .inner_size(1180.0, 740.0)
        .min_inner_size(860.0, 540.0)
        // WebView2 refuses a second window whose arguments differ from the first one's
        .additional_browser_args(app.config().app.windows.first().and_then(|w| w.additional_browser_args.as_deref()).unwrap_or(WEBVIEW_ARGS))
        .build()
        .map_err(|e| e.to_string())?;
    Ok(label)
}

#[tauri::command]
fn window_count(app: AppHandle) -> usize {
    app.webview_windows().len()
}

#[tauri::command]
async fn terminal_write(state: State<'_, AppState>, id: String, data: String) -> R<()> {
    let bytes = B64.decode(data).map_err(|e| e.to_string())?;
    state.svc.terminal(&id).await.map_err(e)?.write(bytes).await.map_err(e)
}

#[tauri::command]
async fn terminal_resize(state: State<'_, AppState>, id: String, cols: u16, rows: u16) -> R<()> {
    state.svc.terminal(&id).await.map_err(e)?.resize(cols, rows).await.map_err(e)
}

#[tauri::command]
async fn terminal_close(state: State<'_, AppState>, id: String) -> R<()> {
    if let Ok(h) = state.svc.terminal(&id).await {
        h.close().await;
    }
    Ok(())
}

// ---- rotation -----------------------------------------------------------------------

#[tauri::command]
async fn rotate_key(
    app: AppHandle,
    state: State<'_, AppState>,
    key_id: String,
    resume_key_id: Option<String>,
    server_ids: Option<Vec<String>>,
    concurrency: Option<usize>,
) -> R<RotationReport> {
    let svc = state.svc.clone();
    let conc = concurrency.unwrap_or(8).clamp(1, 32);
    let note = svc.clone();
    let r = blocking(move || {
        svc.rotate(&key_id, resume_key_id, server_ids, conc, ess_ssh::Timeouts::default(), |done, total| {
            let _ = app.emit("rotate-progress", json!({ "done": done, "total": total }));
        })
    })
    .await;
    note.activity("key", if r.is_ok() { "키 교체를 실행했습니다" } else { "키 교체가 실패했습니다" }, None);
    r
}

// ---- password rotation ------------------------------------------------------------------

#[derive(serde::Serialize)]
struct PasswordServerResult {
    server_id: String,
    name: String,
    /// `applied`, `not_applied`, `rolled_back`, `error`, `revert_failed` or `skipped`.
    outcome: String,
    detail: String,
}

#[derive(serde::Serialize)]
struct PasswordRotationReport {
    /// Every server has the new password and the vault holds it.
    ok: bool,
    /// An interrupted rotation's new password was used again.
    resumed: bool,
    servers: Vec<PasswordServerResult>,
    /// A new password is still waiting in the vault (some server could not be put back).
    pending: bool,
}

/// The sudo password to use on one server: typed, else the one kept for the server, else the login password.
fn rotation_sudo(svc: &service::Service, server_id: &str, typed: Option<&str>, login: &str) -> zeroize::Zeroizing<String> {
    offer_root(svc, server_id, typed.is_some_and(|t| !t.is_empty()));
    if let Some(t) = typed.filter(|t| !t.is_empty()) {
        return zeroize::Zeroizing::new(t.to_string());
    }
    if let Ok(Some(k)) = svc.sudo_password(server_id) {
        return k;
    }
    zeroize::Zeroizing::new(login.to_string())
}

fn password_entry_with(key: &ess_core::model::KeyEntry, password: &str) -> ess_core::model::KeyEntry {
    let mut k = key.clone();
    k.private_openssh = ess_core::model::Secret::new(password);
    k
}

/// Rotate a stored password: choose a new one by the entry's rules, change it on every server that uses it
/// (checking each with a new login), and keep it in the vault only when all of them accepted it. When one server
/// fails, the ones already changed are put back.
#[tauri::command]
async fn password_rotate(
    state: State<'_, AppState>,
    key_id: String,
    policy: Option<ess_core::pwpolicy::PasswordPolicy>,
    sudo_password: Option<String>,
) -> R<PasswordRotationReport> {
    let svc = state.svc.clone();
    let plan = {
        let (s, id) = (svc.clone(), key_id.clone());
        blocking(move || s.password_rotation_start(&id, policy)).await?
    };
    let t = ess_ssh::Timeouts::default();
    let mut rows: Vec<PasswordServerResult> = Vec::new();
    let mut done: Vec<(String, zeroize::Zeroizing<String>)> = Vec::new(); // (server id, sudo password used)
    let mut failed = false;
    // a server that may or may not have the new password: it must not be thrown away
    let mut unsure = false;
    let label = format!("비밀번호 회전: {}", plan.label);
    for (sid, name) in &plan.servers {
        let mut row = PasswordServerResult { server_id: sid.clone(), name: name.clone(), outcome: "skipped".into(), detail: "앞의 서버에서 멈춰서 건드리지 않았습니다.".into() };
        if !failed {
            let sudo = rotation_sudo(&svc, sid, sudo_password.as_deref(), &plan.old);
            let r = match svc.terminal_target(sid) {
                Ok((server, key, via)) if key.id == key_id => ess_ssh::change_login_password(&server, &key, &via, &plan.new, Some(&sudo), t).await,
                Ok(_) => Err(ess_core::Error::Invalid("이 서버는 다른 계정으로 접속하도록 되어 있어 비밀번호를 바꾸지 않았습니다.".into())),
                Err(err) => Err(err),
            };
            match &r {
                Ok(rep) if rep.outcome == ess_ssh::ChangeOutcome::Applied => {
                    row.outcome = "applied".into();
                    row.detail = rep.detail.clone();
                    done.push((sid.clone(), sudo));
                }
                Ok(rep) => {
                    unsure |= rep.outcome == ess_ssh::ChangeOutcome::AutoRestorePending;
                    row.outcome = outcome_key(rep.outcome).into();
                    row.detail = rep.detail.clone();
                    failed = true;
                }
                Err(err) => {
                    row.outcome = "error".into();
                    row.detail = err.to_string();
                    failed = true;
                }
            }
            match &r {
                Ok(rep) => svc.record_change(sid, "password", &label, outcome_key(rep.outcome), &rep.detail),
                Err(err) => svc.record_change(sid, "password", &label, "error", &err.to_string()),
            }
        }
        rows.push(row);
    }

    let ids: Vec<String> = done.iter().map(|(s, _)| s.clone()).collect();
    if !failed {
        let (s, id) = (svc.clone(), key_id.clone());
        let ids2 = ids.clone();
        blocking(move || s.password_rotation_finish(&id, Some(&ids2))).await?;
        return Ok(PasswordRotationReport { ok: true, resumed: plan.resumed, servers: rows, pending: false });
    }

    // one server refused: put the others back, newest first
    let mut all_back = true;
    for (sid, sudo) in done.iter().rev() {
        let back_sudo = if sudo.as_str() == plan.old.as_str() { plan.new.as_str() } else { sudo.as_str() };
        let r = match svc.terminal_target(sid) {
            Ok((server, key, via)) => ess_ssh::change_login_password(&server, &password_entry_with(&key, &plan.new), &via, &plan.old, Some(back_sudo), t).await,
            Err(err) => Err(err),
        };
        let (outcome, detail) = match &r {
            Ok(rep) if rep.outcome == ess_ssh::ChangeOutcome::Applied => ("rolled_back", "다른 서버가 새 비밀번호를 받지 않아 이 서버도 옛 비밀번호로 되돌렸습니다.".to_string()),
            Ok(rep) => ("revert_failed", rep.detail.clone()),
            Err(err) => ("revert_failed", err.to_string()),
        };
        all_back &= outcome == "rolled_back";
        if let Some(row) = rows.iter_mut().find(|r| &r.server_id == sid) {
            row.outcome = outcome.into();
            row.detail = detail.clone();
        }
        svc.record_change(sid, "password", &format!("{label} (되돌림)"), if outcome == "rolled_back" { "rolled_back" } else { "error" }, &detail);
    }
    // A resumed rotation may have changed servers in an earlier run that we did not reach this time, so its new
    // password stays in the vault until the user finishes it.
    let drop_pending = all_back && !unsure && !plan.resumed;
    if drop_pending {
        let (s, id) = (svc.clone(), key_id.clone());
        blocking(move || s.password_rotation_finish(&id, None)).await?;
    }
    Ok(PasswordRotationReport { ok: false, resumed: plan.resumed, servers: rows, pending: !drop_pending })
}

/// The rules of a password entry (`None` removes them).
#[tauri::command]
async fn password_policy_set(state: State<'_, AppState>, key_id: String, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> R<()> {
    let svc = state.svc.clone();
    blocking(move || svc.password_policy_set(&key_id, policy)).await
}

#[derive(serde::Serialize)]
struct PasswordReveal {
    current: String,
    pending: Option<String>,
}

/// Show a stored password after the master password is typed again.
#[tauri::command]
async fn password_reveal(state: State<'_, AppState>, key_id: String, master_password: String) -> R<PasswordReveal> {
    let svc = state.svc.clone();
    let master = zeroize::Zeroizing::new(master_password);
    blocking(move || {
        let (cur, next) = svc.password_reveal(&key_id, &master)?;
        Ok(PasswordReveal { current: cur.to_string(), pending: next.map(|p| p.to_string()) })
    })
    .await
}

// ---- accounts the user registered on a server (passwords kept in the vault) ----------

#[tauri::command]
async fn vaultacct_list(state: State<'_, AppState>, server_id: String) -> R<Vec<service::AccountInfo>> {
    let svc = state.svc.clone();
    blocking(move || svc.accounts_list(&server_id)).await
}

#[tauri::command]
async fn vaultacct_add(state: State<'_, AppState>, server_id: String, user: String, password: String, note: String, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> R<service::AccountInfo> {
    let svc = state.svc.clone();
    let password = zeroize::Zeroizing::new(password);
    blocking(move || svc.account_add(&server_id, &user, &password, &note, policy)).await
}

/// Register an account the vault keeps no password for (a key-only one): what 편집 does for an account ESS did not know yet.
#[tauri::command]
async fn vaultacct_add_keyonly(state: State<'_, AppState>, server_id: String, user: String, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> R<service::AccountInfo> {
    let svc = state.svc.clone();
    blocking(move || svc.account_add_keyonly(&server_id, &user, policy)).await
}

#[tauri::command]
async fn vaultacct_update(state: State<'_, AppState>, server_id: String, account_id: String, note: String, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> R<()> {
    let svc = state.svc.clone();
    blocking(move || svc.account_update(&server_id, &account_id, &note, policy)).await
}

/// The password was changed outside ESS: keep what the user types (nothing is sent to the server).
#[tauri::command]
async fn vaultacct_set_password(state: State<'_, AppState>, server_id: String, account_id: String, password: String) -> R<()> {
    let svc = state.svc.clone();
    let password = zeroize::Zeroizing::new(password);
    blocking(move || svc.account_set_password(&server_id, &account_id, &password)).await
}

#[tauri::command]
async fn vaultacct_remove(state: State<'_, AppState>, server_id: String, account_id: String) -> R<()> {
    let svc = state.svc.clone();
    blocking(move || svc.account_remove(&server_id, &account_id)).await
}

#[tauri::command]
async fn vaultacct_reveal(state: State<'_, AppState>, server_id: String, account_id: String, master_password: String) -> R<PasswordReveal> {
    let svc = state.svc.clone();
    let master = zeroize::Zeroizing::new(master_password);
    blocking(move || {
        let (cur, next) = svc.account_reveal(&server_id, &account_id, &master)?;
        Ok(PasswordReveal { current: cur.to_string(), pending: next.map(|p| p.to_string()) })
    })
    .await
}

/// The kept `sudo` password of a server, after the vault password is typed again.
#[tauri::command]
async fn sudo_reveal(state: State<'_, AppState>, server_id: String, master_password: String) -> R<String> {
    let svc = state.svc.clone();
    let master = zeroize::Zeroizing::new(master_password);
    blocking(move || Ok(svc.sudo_reveal(&server_id, &master)?.to_string())).await
}

#[derive(serde::Serialize)]
struct AccountRotationReport {
    /// `applied`, `not_applied` or `error`.
    outcome: String,
    detail: String,
    /// A new password is still waiting in the vault (an interrupted rotation that could not be finished).
    pending: bool,
}

/// Set a new password on the registered account, prove it, and only then keep it in the vault.
pub(crate) async fn account_password_flow(svc: &std::sync::Arc<service::Service>, server_id: &str, account_id: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>, sudo_password: Option<&str>) -> R<AccountRotationReport> {
    let plan = {
        let (s, sid, aid) = (svc.clone(), server_id.to_string(), account_id.to_string());
        blocking(move || s.account_rotation_start(&sid, &aid, policy)).await?
    };
    let label = format!("비밀번호 회전: {} 계정", plan.user);
    let sudo = rotation_sudo(svc, server_id, sudo_password, "");
    let r = match svc.terminal_target(server_id) {
        Ok((server, key, via)) => ess_ssh::change_account_password(&server, &key, &via, &plan.user, &plan.new, Some(&sudo), ess_ssh::Timeouts::default()).await,
        Err(err) => Err(err),
    };
    let (outcome, detail, applied) = match &r {
        Ok(rep) if rep.outcome == ess_ssh::ChangeOutcome::Applied => ("applied", rep.detail.clone(), true),
        Ok(rep) => (outcome_key(rep.outcome), rep.detail.clone(), false),
        Err(err) => ("error", err.to_string(), false),
    };
    svc.record_change(server_id, "password", &label, outcome, &detail);
    // A resumed rotation may already have changed the server in the earlier run, so its new password stays until the
    // user decides (another try, or typing the real one); a fresh one that failed leaves nothing behind.
    let drop_pending = !applied && !plan.resumed && outcome != outcome_key(ess_ssh::ChangeOutcome::AutoRestorePending);
    let keep = applied || drop_pending;
    if keep {
        let (s, sid, aid) = (svc.clone(), server_id.to_string(), account_id.to_string());
        blocking(move || s.account_rotation_finish(&sid, &aid, applied)).await?;
    }
    Ok(AccountRotationReport { outcome: outcome.into(), detail, pending: !keep })
}

#[tauri::command]
async fn vaultacct_rotate(
    state: State<'_, AppState>,
    server_id: String,
    account_id: String,
    policy: Option<ess_core::pwpolicy::PasswordPolicy>,
    sudo_password: Option<String>,
) -> R<AccountRotationReport> {
    account_password_flow(&state.svc, &server_id, &account_id, policy, sudo_password.as_deref()).await
}

/// Compare the registered passwords of a server with what the server has (its password records, read as root through the
/// login account). `None`: it cannot be checked here (no administrator rights, or no tool to hash with) — the screen then
/// shows nothing instead of a mark.
#[tauri::command]
async fn vaultacct_verify(state: State<'_, AppState>, server_id: String) -> R<Option<Vec<ess_ssh::PasswordCheck>>> {
    let svc = state.svc.clone();
    let (items, sudo) = {
        let (s, sid) = (svc.clone(), server_id.clone());
        blocking(move || s.accounts_with_passwords(&sid)).await?
    };
    if items.is_empty() {
        return Ok(Some(vec![]));
    }
    let (server, key, via) = svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::verify_account_passwords(&server, &key, &via, &items, sudo.as_deref().map(|s| s.as_str()), ess_ssh::Timeouts::default()).await.map_err(e)
}

/// How sshd treats each account (password / key / root login, allow and deny lists), read with administrator rights.
/// `None` when it cannot be read; the page then shows no login-method column.
#[tauri::command]
async fn account_login_rules(state: State<'_, AppState>, server_id: String, users: Vec<String>) -> R<Option<Vec<ess_ssh::LoginRules>>> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    // (the page asks this by itself: a kept password `sudo` has just turned down is not sent again)
    let sudo = pick_sudo(&state.svc, &server_id, &key, None, false);
    ess_ssh::account_login_rules(&server, &key, &via, &users, sudo.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)
}

#[derive(serde::Serialize)]
struct AccountActionReport {
    /// `applied`, `not_applied` or `error`.
    outcome: String,
    detail: String,
}

/// Give a registered account a key of its own (or a new one): the key is made and kept first, installed in the account's
/// `authorized_keys`, and only then recorded as the account's key.
/// `(applied, unsure, detail)`: unsure = the answer was lost, so the server may or may not have the new key.
pub(crate) async fn account_key_flow(svc: &std::sync::Arc<service::Service>, server_id: &str, account_id: &str, sudo_password: Option<&str>) -> R<(bool, bool, String)> {
    let plan = {
        let (s, sid, aid) = (svc.clone(), server_id.to_string(), account_id.to_string());
        blocking(move || s.account_key_begin(&sid, &aid)).await?
    };
    let sudo = rotation_sudo(svc, server_id, sudo_password, "");
    let new_id = plan.new.id.clone();
    let r = match svc.terminal_target(server_id) {
        Ok((server, key, via)) => ess_ssh::account_key_set(&server, &key, &via, &plan.user, &plan.new, plan.old_public.as_deref(), Some(&sudo), ess_ssh::Timeouts::default()).await,
        Err(err) => Err(err),
    };
    let label = format!("계정 키 {}: {}", if plan.old_public.is_some() { "교체" } else { "만들기" }, plan.user);
    let (outcome, detail, applied) = match &r {
        Ok(rep) if rep.outcome == ess_ssh::ChangeOutcome::Applied => ("applied", rep.detail.clone(), true),
        Ok(rep) => (outcome_key(rep.outcome), rep.detail.clone(), false),
        Err(err) => ("error", err.to_string(), false),
    };
    svc.record_change(server_id, "key", &label, outcome, &detail);
    // unsure: the new key stays in the vault. An account that had no key points to it; one that had keeps the old one.
    let unsure = matches!(&r, Ok(rep) if rep.outcome == ess_ssh::ChangeOutcome::AutoRestorePending);
    if !unsure || plan.old_public.is_none() {
        let (s, sid, aid, kid) = (svc.clone(), server_id.to_string(), account_id.to_string(), new_id);
        blocking(move || s.account_key_finish(&sid, &aid, &kid, applied || unsure)).await?;
    }
    Ok((applied, unsure, detail))
}

#[tauri::command]
async fn vaultacct_key_set(state: State<'_, AppState>, server_id: String, account_id: String, sudo_password: Option<String>) -> R<AccountActionReport> {
    let (applied, unsure, detail) = account_key_flow(&state.svc, &server_id, &account_id, sudo_password.as_deref()).await?;
    let outcome = if applied { "applied" } else if unsure { "auto_restore_pending" } else { "not_applied" };
    Ok(AccountActionReport { outcome: outcome.into(), detail })
}

/// The rule name of an account's sudo permission: `acct-<name>` (lowercase letters, digits, `_` and `-`).
fn acct_rule_id(user: &str) -> String {
    let body: String = user.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    format!("acct-{body}")
}

fn acct_rule(user: &str, nopasswd: bool) -> ess_ssh::SudoRule {
    ess_ssh::SudoRule { id: acct_rule_id(user), who: user.to_string(), run_as: "ALL".into(), nopasswd, noexec: false, commands: vec!["ALL".into()], note: format!("ESS 계정 관리: {user}") }
}

/// What a sudo choice for an account would write on the server (nothing is sent).
#[tauri::command]
fn vaultacct_sudo_preview(user: String, mode: String) -> R<Option<ess_ssh::SudoPreview>> {
    match mode.as_str() {
        "ask" | "nopasswd" => ess_ssh::sudo_rule_preview(&acct_rule(&user, mode == "nopasswd")).map(Some).map_err(e),
        _ => Ok(None),
    }
}

/// Set what an account may do with sudo: `none` (the rule this app wrote is removed), `ask` (asks for the account's
/// password) or `nopasswd`. Written with the same safe procedure as every sudo rule (checked with visudo, rolled back).
async fn account_sudo_flow(svc: &std::sync::Arc<service::Service>, server_id: &str, user: &str, mode: &str, sudo_password: Option<&str>) -> R<ess_ssh::SudoReport> {
    let (server, key, via) = svc.terminal_target(server_id).map_err(e)?;
    let pw = pick_sudo(svc, server_id, &key, sudo_password.map(str::to_string), false);
    let id = acct_rule_id(user);
    match mode {
        "none" => {
            let r = ess_ssh::sudo_rule_delete(&server, &key, &via, pw.as_deref(), &id, ess_ssh::Timeouts::default()).await;
            logged_sudo(svc, server_id, &format!("{user} 계정의 sudo 권한 규칙 삭제"), r)
        }
        "ask" | "nopasswd" => {
            let rule = acct_rule(user, mode == "nopasswd");
            let r = ess_ssh::sudo_rule_save(&server, &key, &via, pw.as_deref(), &rule, ess_ssh::Timeouts::default()).await;
            logged_sudo(svc, server_id, &format!("{user} 계정에 sudo 권한 주기 ({})", if mode == "nopasswd" { "비밀번호 묻지 않음" } else { "비밀번호 물음" }), r)
        }
        _ => Err("unknown sudo mode".into()),
    }
}

#[tauri::command]
async fn vaultacct_sudo_set(state: State<'_, AppState>, server_id: String, user: String, mode: String, sudo_password: Option<String>) -> R<ess_ssh::SudoReport> {
    account_sudo_flow(&state.svc, &server_id, &user, &mode, sudo_password.as_deref()).await
}

#[derive(serde::Serialize)]
struct AccountCreateStep {
    what: String,
    ok: bool,
    detail: String,
}

#[derive(serde::Serialize)]
struct AccountCreateReport {
    /// The account exists on the server now.
    created: bool,
    steps: Vec<AccountCreateStep>,
}

/// Make a new account on the server for real: the account, its password (kept in the vault), optionally sudo and a key.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn vaultacct_create(
    state: State<'_, AppState>,
    server_id: String,
    name: String,
    password: Option<String>,
    policy: Option<ess_core::pwpolicy::PasswordPolicy>,
    sudo_mode: String,
    with_key: bool,
    sudo_password: Option<String>,
) -> R<AccountCreateReport> {
    let svc = state.svc.clone();
    let name = name.trim().to_string();
    let mut steps: Vec<AccountCreateStep> = Vec::new();
    let mut step = |what: &str, ok: bool, detail: String| steps.push(AccountCreateStep { what: what.into(), ok, detail });
    if !ess_ssh::valid_login_name(&name) {
        return Err("계정 이름은 영문자·숫자와 . _ - 만 쓸 수 있습니다.".into());
    }
    if !matches!(sudo_mode.as_str(), "none" | "ask" | "nopasswd") {
        return Err("unknown sudo mode".into());
    }
    let pw = match password.filter(|p| !p.is_empty()) {
        Some(p) => p,
        None => policy.unwrap_or_default().generate().map_err(e)?,
    };
    let sudo = rotation_sudo(&svc, &server_id, sudo_password.as_deref(), "");
    let (server, key, via) = svc.terminal_target(&server_id).map_err(e)?;
    let made = ess_ssh::account_create(&server, &key, &via, &name, Some(&sudo), ess_ssh::Timeouts::default()).await;
    let (ok, detail) = match &made {
        Ok(r) => (r.outcome == ess_ssh::ChangeOutcome::Applied, r.detail.clone()),
        Err(err) => (false, err.to_string()),
    };
    let outcome = made.as_ref().map_or("not_applied", |r| outcome_key(r.outcome));
    svc.record_change(&server_id, "account", &format!("계정 만들기: {name}"), outcome, &detail);
    step("계정 만들기", ok, detail);
    if !ok {
        return Ok(AccountCreateReport { created: false, steps });
    }
    // keep the password in the vault first, then set it on the server
    let info = {
        let (s, sid, n, p) = (svc.clone(), server_id.clone(), name.clone(), pw.clone());
        blocking(move || s.account_add(&sid, &n, &p, "", policy)).await
    };
    let account_id = match info {
        Ok(i) => i.id,
        Err(err) => {
            step("ESS에 등록", false, err);
            return Ok(AccountCreateReport { created: true, steps });
        }
    };
    let set = ess_ssh::change_account_password(&server, &key, &via, &name, &pw, Some(&sudo), ess_ssh::Timeouts::default()).await;
    let (ok, outcome, detail) = match &set {
        Ok(r) => (r.outcome == ess_ssh::ChangeOutcome::Applied, outcome_key(r.outcome), r.detail.clone()),
        Err(err) => (false, "not_applied", err.to_string()),
    };
    svc.record_change(&server_id, "password", &format!("새 계정의 비밀번호 설정: {name}"), outcome, &detail);
    step("비밀번호 설정", ok, if ok { detail } else { format!("{detail} 계정 목록의 ⟳ 로 다시 설정할 수 있습니다.") });
    if sudo_mode != "none" {
        match account_sudo_flow(&svc, &server_id, &name, &sudo_mode, sudo_password.as_deref()).await {
            Ok(r) => step("sudo 권한", r.outcome == ess_ssh::ChangeOutcome::Applied, r.detail),
            Err(err) => step("sudo 권한", false, err),
        }
    }
    if with_key {
        match account_key_flow(&svc, &server_id, &account_id, sudo_password.as_deref()).await {
            Ok((ok, _, d)) => step("키 만들기", ok, d),
            Err(err) => step("키 만들기", false, err),
        }
    }
    Ok(AccountCreateReport { created: true, steps })
}

/// Register an account that cannot log in yet (made with a plain `useradd`: locked, no key), with the way in the user
/// picks: `password` (ESS makes one by the rules, sets it on the server, keeps it in the vault), `key` (ESS makes a key of
/// its own for the account and puts its public half on the server; the vault keeps no password) or `both`.
/// Whatever the server does not take is not registered: a failed attempt leaves nothing half-way.
#[tauri::command]
async fn vaultacct_adopt(
    state: State<'_, AppState>,
    server_id: String,
    name: String,
    method: String,
    policy: Option<ess_core::pwpolicy::PasswordPolicy>,
    sudo_password: Option<String>,
) -> R<AccountRotationReport> {
    let svc = state.svc.clone();
    let name = name.trim().to_string();
    if !ess_ssh::valid_login_name(&name) {
        return Err("계정 이름은 영문자·숫자와 . _ - 만 쓸 수 있습니다.".into());
    }
    let (want_pw, want_key) = match method.as_str() {
        "password" => (true, false),
        "key" => (false, true),
        "both" => (true, true),
        _ => return Err("unknown method".into()),
    };
    let sudo = rotation_sudo(&svc, &server_id, sudo_password.as_deref(), "");
    let pw = zeroize::Zeroizing::new(if want_pw { policy.unwrap_or_default().generate().map_err(e)? } else { String::new() });
    let info = {
        let (s, sid, n, p, pol) = (svc.clone(), server_id.clone(), name.clone(), pw.clone(), policy);
        blocking(move || if p.is_empty() { s.account_add_keyonly(&sid, &n, pol) } else { s.account_add(&sid, &n, &p, "", pol) }).await?
    };
    let remove = |svc: std::sync::Arc<service::Service>, sid: String, aid: String| async move {
        let _ = blocking(move || svc.account_remove(&sid, &aid)).await;
    };
    let mut details: Vec<String> = Vec::new();
    if want_pw {
        let r = match svc.terminal_target(&server_id) {
            Ok((server, key, via)) => ess_ssh::change_account_password(&server, &key, &via, &name, &pw, Some(&sudo), ess_ssh::Timeouts::default()).await,
            Err(err) => Err(err),
        };
        let (ok, outcome, detail) = match &r {
            Ok(rep) => (rep.outcome == ess_ssh::ChangeOutcome::Applied, outcome_key(rep.outcome), rep.detail.clone()),
            Err(err) => (false, "not_applied", err.to_string()),
        };
        svc.record_change(&server_id, "password", &format!("잠긴 계정 등록·비밀번호 설정: {name}"), outcome, &detail);
        // the answer was lost: the server may have this password, so the registration that holds it stays
        if matches!(&r, Ok(rep) if rep.outcome == ess_ssh::ChangeOutcome::AutoRestorePending) {
            return Ok(AccountRotationReport { outcome: outcome.into(), detail, pending: false });
        }
        if !ok {
            remove(svc.clone(), server_id.clone(), info.id.clone()).await;
            return Ok(AccountRotationReport { outcome: "not_applied".into(), detail, pending: false });
        }
        details.push(detail);
    }
    if want_key {
        match account_key_flow(&svc, &server_id, &info.id, sudo_password.as_deref()).await {
            Ok((true, _, d)) => details.push(d),
            // the answer was lost: the registration and its new key stay
            Ok((false, true, d)) => {
                details.push(d);
                return Ok(AccountRotationReport { outcome: "auto_restore_pending".into(), detail: details.join(" "), pending: false });
            }
            Ok((false, false, d)) => {
                if want_pw {
                    // the password is on the server already: the account stays registered with it, without a key
                    details.push(format!("키는 만들지 못했습니다: {d}"));
                } else {
                    remove(svc.clone(), server_id.clone(), info.id.clone()).await;
                    return Ok(AccountRotationReport { outcome: "not_applied".into(), detail: d, pending: false });
                }
            }
            Err(err) => {
                if !want_pw {
                    remove(svc.clone(), server_id.clone(), info.id.clone()).await;
                }
                return Ok(AccountRotationReport { outcome: if want_pw { "applied" } else { "not_applied" }.into(), detail: err, pending: false });
            }
        }
    }
    Ok(AccountRotationReport { outcome: "applied".into(), detail: details.join(" "), pending: false })
}

// ---- file upload (SFTP) -------------------------------------------------------------

#[derive(serde::Serialize)]
struct DropInfo {
    files: usize,
    dirs: usize,
    total_bytes: u64,
    /// Top-level names only (for the confirmation dialog).
    names: Vec<String>,
    left_out: Vec<String>,
}

fn to_paths(paths: Vec<String>) -> Vec<std::path::PathBuf> {
    paths.into_iter().map(std::path::PathBuf::from).collect()
}

/// Describe what was dropped so the UI can ask for confirmation.
#[tauri::command]
async fn drop_info(paths: Vec<String>) -> R<DropInfo> {
    let paths = to_paths(paths);
    let plan = blocking(move || ess_ssh::plan_local(&paths)).await?;
    let names = plan
        .entries
        .iter()
        .filter(|en| !en.remote_rel.contains('/'))
        .map(|en| if en.is_dir { format!("{}/", en.remote_rel) } else { en.remote_rel.clone() })
        .take(12)
        .collect();
    Ok(DropInfo { files: plan.files, dirs: plan.dirs, total_bytes: plan.total_bytes, names, left_out: plan.skipped })
}

/// Upload dropped files/folders. Progress is pushed as `transfer-progress` events.
#[tauri::command]
async fn sftp_upload(
    app: AppHandle,
    state: State<'_, AppState>,
    transfer_id: String,
    server_id: String,
    paths: Vec<String>,
    dest: String,
    replace: bool,
) -> R<ess_ssh::UploadReport> {
    run_upload(app, &state, transfer_id, server_id, to_paths(paths), dest, replace).await
}

/// Upload files and folders chosen in the "내 PC" panel: `names` inside the folder `local_dir`, which
/// must be the folder that panel listed last (the page never supplies other local paths).
#[tauri::command]
#[allow(clippy::too_many_arguments)] // each one is a separate field of the command's JSON arguments
async fn sftp_upload_panel(
    app: AppHandle,
    state: State<'_, AppState>,
    transfer_id: String,
    server_id: String,
    local_dir: String,
    names: Vec<String>,
    dest: String,
    replace: bool,
) -> R<ess_ssh::UploadReport> {
    let paths = state.svc.panel_sources(&local_dir, &names)?;
    run_upload(app, &state, transfer_id, server_id, paths, dest, replace).await
}

async fn run_upload(
    app: AppHandle,
    state: &AppState,
    transfer_id: String,
    server_id: String,
    paths: Vec<std::path::PathBuf>,
    dest: String,
    replace: bool,
) -> R<ess_ssh::UploadReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let plan = blocking(move || ess_ssh::plan_local(&paths)).await?;
    let cancel = state.svc.begin_transfer(&transfer_id).map_err(e)?;
    let policy = if replace { ess_ssh::Overwrite::Replace } else { ess_ssh::Overwrite::Skip };

    let id = transfer_id.clone();
    let mut last_emit = std::time::Instant::now() - Duration::from_secs(1);
    let req = ess_ssh::UploadRequest { plan: &plan, dest: &dest, policy, timeouts: ess_ssh::Timeouts::default() };
    let result = ess_ssh::upload(&server, &key, &via, &req, &cancel, &mut |p| {
        // The UI does not need every 256 KiB chunk (but never misses a message for the user).
        if last_emit.elapsed() >= Duration::from_millis(80) || p.bytes_done == p.bytes_total || p.notice.is_some() {
            last_emit = std::time::Instant::now();
            let _ = app.emit("transfer-progress", json!({ "id": id, "progress": p }));
        }
    })
    .await;
    state.svc.end_transfer(&transfer_id);
    match &result {
        Ok(r) => state.svc.activity("file", &format!("서버로 올렸습니다: {}개 → {}{}", r.uploaded, r.dest, if r.cancelled { " (중단됨)" } else { "" }), Some(&server_id)),
        Err(_) => state.svc.activity("file", &format!("서버로 올리지 못했습니다 → {dest}"), Some(&server_id)),
    }
    result.map_err(e)
}

#[tauri::command]
fn sftp_cancel(state: State<AppState>, transfer_id: String) -> bool {
    state.svc.cancel_transfer(&transfer_id)
}

// ---- folder panel -------------------------------------------------------------------

fn join_path(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

/// One line of the ESS 로그 for a folder panel action (which server it is open on is looked up).
fn note_file(state: &State<'_, AppState>, browser_id: &str, text: String) {
    let server = state.svc.browser_server(browser_id);
    state.svc.activity("file", &text, server.as_deref());
}

#[derive(serde::Serialize)]
struct BrowserInfo {
    id: String,
    home: String,
}

#[tauri::command]
async fn browser_open(state: State<'_, AppState>, server_id: String) -> R<BrowserInfo> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let browser = ess_ssh::Browser::open(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)?;
    let home = browser.home().to_string();
    let id = state.svc.register_browser(browser, &server_id).await;
    state.svc.activity("file", "폴더 창을 열었습니다", Some(&server_id));
    Ok(BrowserInfo { id, home })
}

#[tauri::command]
async fn browser_list(state: State<'_, AppState>, id: String, path: String) -> R<ess_ssh::Listing> {
    state.svc.browser(&id).await.map_err(e)?.list(&path).await.map_err(e)
}

#[tauri::command]
async fn browser_mkdir(state: State<'_, AppState>, id: String, dir: String, name: String) -> R<()> {
    state.svc.browser(&id).await.map_err(e)?.mkdir(&dir, &name).await.map_err(e)?;
    note_file(&state, &id, format!("폴더를 만들었습니다: {}", join_path(&dir, &name)));
    Ok(())
}

#[tauri::command]
async fn browser_rename(state: State<'_, AppState>, id: String, dir: String, old: String, new: String) -> R<()> {
    state.svc.browser(&id).await.map_err(e)?.rename(&dir, &old, &new).await.map_err(e)?;
    note_file(&state, &id, format!("이름을 바꿨습니다: {} → {}", join_path(&dir, &old), new));
    Ok(())
}

#[tauri::command]
async fn browser_remove(state: State<'_, AppState>, id: String, dir: String, name: String) -> R<usize> {
    let n = state.svc.browser(&id).await.map_err(e)?.remove(&dir, &name).await.map_err(e)?;
    note_file(&state, &id, format!("삭제했습니다: {} ({}개 항목)", join_path(&dir, &name), n));
    Ok(n)
}

/// Open a small UTF-8 text file in the built-in editor (see `ess_ssh::TextFile` for the limits).
#[tauri::command]
async fn browser_read_text(state: State<'_, AppState>, id: String, dir: String, name: String) -> R<ess_ssh::TextFile> {
    state.svc.browser(&id).await.map_err(e)?.read_text(&dir, &name).await.map_err(e)
}

/// Save the editor's text. `seen_size`/`seen_mtime` describe the file as it was opened: a file that
/// changed on the server since is reported as a conflict instead of being overwritten (unless `force`).
#[tauri::command]
#[allow(clippy::too_many_arguments)] // each one is a separate field of the command's JSON arguments
async fn browser_write_text(
    state: State<'_, AppState>,
    id: String,
    dir: String,
    name: String,
    content: String,
    seen_size: u64,
    seen_mtime: Option<u32>,
    crlf: bool,
    force: bool,
    backup: bool,
) -> R<ess_ssh::SaveOutcome> {
    let seen = ess_ssh::Seen { size: seen_size, mtime: seen_mtime };
    let req = ess_ssh::SaveRequest { dir: &dir, name: &name, content: &content, seen, crlf, force, backup };
    let saved = state.svc.browser(&id).await.map_err(e)?.write_text(&req).await.map_err(e)?;
    note_file(&state, &id, format!("파일을 저장했습니다: {}", join_path(req.dir, req.name)));
    Ok(saved)
}

/// Search below `dir` by file name or by file contents (runs `find`/`grep` on the server).
#[tauri::command]
async fn browser_search(state: State<'_, AppState>, id: String, dir: String, query: String, kind: ess_ssh::SearchKind) -> R<ess_ssh::SearchResult> {
    state.svc.browser(&id).await.map_err(e)?.search(&dir, &query, kind).await.map_err(e)
}

#[tauri::command]
async fn browser_close(state: State<'_, AppState>, id: String) -> R<()> {
    state.svc.close_browser(&id).await;
    Ok(())
}

/// Download `names` from the remote folder `dir`. The local folder is chosen by the user in a native
/// dialog opened from here (the UI never names a local path); `reuse_dir` repeats the last choice.
/// Returns `None` when the user closed the dialog without choosing.
#[tauri::command]
#[allow(clippy::too_many_arguments)] // each one is a separate field of the command's JSON arguments
async fn sftp_download(
    app: AppHandle,
    state: State<'_, AppState>,
    transfer_id: String,
    server_id: String,
    dir: String,
    names: Vec<String>,
    replace: bool,
    reuse_dir: bool,
) -> R<Option<ess_ssh::DownloadReport>> {
    let local = match state.svc.download_dir().filter(|_| reuse_dir) {
        Some(d) => d,
        None => {
            let app2 = app.clone();
            let picked = tauri::async_runtime::spawn_blocking(move || {
                app2.dialog().file().set_title("받은 파일을 저장할 폴더").blocking_pick_folder()
            })
            .await
            .map_err(|e| e.to_string())?;
            match picked.and_then(|p| p.into_path().ok()) {
                Some(p) => p,
                None => return Ok(None),
            }
        }
    };
    state.svc.set_download_dir(local.clone());
    run_download(app, &state, transfer_id, server_id, dir, names, local, replace).await.map(Some)
}

/// Download into the folder the "내 PC" panel shows (or a plain folder directly inside it), without
/// asking. `local_dir` must come from that panel's last listing; the page cannot name other folders.
#[tauri::command]
#[allow(clippy::too_many_arguments)] // each one is a separate field of the command's JSON arguments
async fn sftp_download_panel(
    app: AppHandle,
    state: State<'_, AppState>,
    transfer_id: String,
    server_id: String,
    dir: String,
    names: Vec<String>,
    local_dir: String,
    replace: bool,
) -> R<ess_ssh::DownloadReport> {
    let local = state.svc.panel_target(&local_dir)?;
    run_download(app, &state, transfer_id, server_id, dir, names, local, replace).await
}

#[allow(clippy::too_many_arguments)]
async fn run_download(
    app: AppHandle,
    state: &AppState,
    transfer_id: String,
    server_id: String,
    dir: String,
    names: Vec<String>,
    local: std::path::PathBuf,
    replace: bool,
) -> R<ess_ssh::DownloadReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let cancel = state.svc.begin_transfer(&transfer_id).map_err(e)?;
    let policy = if replace { ess_ssh::Overwrite::Replace } else { ess_ssh::Overwrite::Skip };

    let id = transfer_id.clone();
    let mut last_emit = std::time::Instant::now() - Duration::from_secs(1);
    let req = ess_ssh::DownloadRequest { dir: &dir, names: &names, local_dir: &local, policy, timeouts: ess_ssh::Timeouts::default() };
    let result = ess_ssh::download(&server, &key, &via, &req, &cancel, &mut |p| {
        if last_emit.elapsed() >= Duration::from_millis(80) || p.bytes_done == p.bytes_total || p.notice.is_some() {
            last_emit = std::time::Instant::now();
            let _ = app.emit("transfer-progress", json!({ "id": id, "progress": p }));
        }
    })
    .await;
    state.svc.end_transfer(&transfer_id);
    match &result {
        Ok(r) => state.svc.activity("file", &format!("서버에서 받았습니다: {}개 ← {}{}", r.downloaded, dir, if r.cancelled { " (중단됨)" } else { "" }), Some(&server_id)),
        Err(_) => state.svc.activity("file", &format!("서버에서 받지 못했습니다 ← {dir}"), Some(&server_id)),
    }
    result.map_err(e)
}

// ---- this PC's folders (the "내 PC" panel: look and move only) ------------------------------

/// Home folder, Downloads folder and (on Windows) the drives: where the panel can start.
#[tauri::command]
async fn local_roots() -> R<ess_core::localfs::LocalRoots> {
    tauri::async_runtime::spawn_blocking(ess_core::localfs::roots).await.map_err(|e| e.to_string())
}

/// List a folder of this PC. The folder listed last is remembered: transfers started from the panel
/// may only use files in it. Nothing here changes any file.
#[tauri::command]
async fn local_list(state: State<'_, AppState>, path: String) -> R<ess_core::localfs::LocalListing> {
    let listing = tauri::async_runtime::spawn_blocking(move || ess_core::localfs::list(&path))
        .await
        .map_err(|e| e.to_string())??;
    state.svc.set_local_panel_dir(Some(listing.path.clone()));
    Ok(listing)
}

// ---- folder tracking on the server (OSC 7) ----------------------------------------

#[tauri::command]
fn cwd_snippet() -> String {
    ess_ssh::cwd_tracking_snippet()
}

#[tauri::command]
async fn cwd_status(state: State<'_, AppState>, server_id: String) -> R<bool> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::cwd_tracking_installed(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

#[tauri::command]
async fn cwd_install(state: State<'_, AppState>, server_id: String) -> R<()> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::install_cwd_tracking(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)?;
    // Installing on purpose cancels an earlier "removed, do not reinstall".
    state.svc.set_auto_tracking_off(&server_id, false).map_err(e)
}

#[tauri::command]
async fn cwd_remove(state: State<'_, AppState>, server_id: String) -> R<()> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::remove_cwd_tracking(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)?;
    // Removing on purpose must stick: do not put it back the next time the user connects.
    state.svc.set_auto_tracking_off(&server_id, true).map_err(e)
}

// ---- vi in Vi-compatible mode -------------------------------------------------------

/// The exact text that "fix" would put into `~/.vimrc` (shown to the user first).
#[tauri::command]
fn vi_vimrc_text() -> String {
    ess_ssh::vimrc_text()
}

/// Look at the server's `vi` on demand (the check that also runs when a terminal opens).
#[tauri::command]
async fn vi_status(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::ViState> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::vi_state(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Which password `sudo` gets: one typed just now, else (if asked) the stored login password,
/// else the one the user keeps for this server. Wiped when dropped.
/// A password typed into the approval dialog is not in the vault, so it must be hidden too.
fn with_typed_secret(mut secrets: zeroize::Zeroizing<Vec<String>>, typed: Option<&str>) -> zeroize::Zeroizing<Vec<String>> {
    if let Some(t) = typed.filter(|t| !t.is_empty()) {
        secrets.push(t.to_string());
    }
    secrets
}

fn pick_sudo(
    svc: &service::Service,
    server_id: &str,
    key: &ess_core::model::KeyEntry,
    typed: Option<String>,
    use_login_password: bool,
) -> zeroize::Zeroizing<Option<String>> {
    let typed = typed.filter(|t| !t.is_empty());
    offer_root(svc, server_id, typed.is_some());
    if let Some(t) = typed {
        return zeroize::Zeroizing::new(Some(t));
    }
    // a server that turned the login password down (SUSE asks for root's) gets the kept `sudo` password instead
    if use_login_password && key.is_password() && !was_rejected(server_id, key.private_openssh.expose()) {
        return zeroize::Zeroizing::new(Some(key.private_openssh.expose().to_string()));
    }
    let kept = svc.sudo_password(server_id).ok().flatten().map(|p| p.to_string()).filter(|p| !was_rejected(server_id, p));
    zeroize::Zeroizing::new(kept)
}

/// Hand the kept root password over for a `sudo` that asks for root's (openSUSE, SLES). What the user just typed goes
/// first, so nothing is handed over then.
fn offer_root(svc: &service::Service, server_id: &str, typed: bool) {
    let kept = if typed { None } else { svc.root_password(server_id).ok().flatten().filter(|p| !was_rejected(server_id, p)) };
    ess_ssh::set_root_password(server_id, kept.as_deref().map(String::as_str));
}

/// Keep a typed password the server has taken: as the root password where `sudo` asks for root's, so that it never
/// ends up as the login account's own password.
fn keep_typed(svc: &service::Service, server_id: &str, password: &str) -> ess_core::Result<()> {
    if ess_ssh::sudo_asks_root(server_id) {
        svc.set_root_password(server_id, Some(password))
    } else {
        svc.set_sudo_password(server_id, Some(password))
    }
}

/// Kept passwords a server has just turned down (only a fingerprint, only in memory, for ten minutes): pages do not send
/// the same wrong password again and again, which would lock the account out on servers that count failures.
fn rejected_sudo() -> &'static std::sync::Mutex<std::collections::HashMap<(String, u64), std::time::Instant>> {
    static R: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<(String, u64), std::time::Instant>>> = std::sync::OnceLock::new();
    R.get_or_init(Default::default)
}

/// The user saved or typed a password themselves: it gets another try, whatever the server said before.
fn try_again(server_id: &str) {
    rejected_sudo().lock().unwrap().retain(|(id, _), _| id != server_id);
    ess_ssh::forget_sudo(server_id);
}

fn fingerprint(password: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    password.hash(&mut h);
    h.finish()
}

fn was_rejected(server_id: &str, password: &str) -> bool {
    rejected_sudo().lock().unwrap().get(&(server_id.to_string(), fingerprint(password))).is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(600))
}

/// Whether the account a server is reached with can act as administrator (asked when the server is picked in a menu).
#[tauri::command]
async fn admin_probe(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::Admin> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, None, false);
    let admin = ess_ssh::admin_probe(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)?;
    if let (ess_ssh::Admin::WrongPassword, Some(p)) = (&admin, pw.as_deref()) {
        rejected_sudo().lock().unwrap().insert((server_id.clone(), fingerprint(p)), std::time::Instant::now());
    }
    Ok(admin)
}

/// Whether 일괄 작업 can work on a server: its account must be able to act as administrator. Asked when the server is
/// ticked there. A password typed for it is kept once the server accepts it, and one it turned down is not tried again.
#[tauri::command]
async fn batch_admin_check(state: State<'_, AppState>, server_id: String, password: Option<String>) -> R<ess_ssh::Admin> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let typed = password.filter(|p| !p.is_empty());
    let was_typed = typed.is_some();
    if was_typed {
        try_again(&server_id);
    }
    let pw = pick_sudo(&state.svc, &server_id, &key, typed, true);
    let admin = ess_ssh::admin_probe(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)?;
    match (&admin, pw.as_deref()) {
        (ess_ssh::Admin::WrongPassword, Some(p)) => {
            // where `sudo` asked for root's, it is the kept root password that was turned down
            let root = state.svc.root_password(&server_id).ok().flatten().filter(|_| !was_typed && ess_ssh::sudo_asks_root(&server_id));
            let refused = root.as_deref().map_or(p, String::as_str);
            rejected_sudo().lock().unwrap().insert((server_id.clone(), fingerprint(refused)), std::time::Instant::now());
        }
        (ess_ssh::Admin::Sudo, Some(p)) if was_typed => keep_typed(&state.svc, &server_id, p).map_err(e)?,
        _ => {}
    }
    Ok(admin)
}

/// Which of the helper's known commands are missing on the server, and its package manager.
#[tauri::command]
async fn server_tools(state: State<'_, AppState>, server_id: String, names: Vec<String>) -> R<ess_ssh::ToolsReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::probe_tools(&server, &key, &via, &names, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The built-in help of one command, read on the server (`name --help`, falling back to `-h`, the manual page, the shell's `help`).
#[tauri::command]
async fn command_help(state: State<'_, AppState>, server_id: String, name: String) -> R<ess_ssh::CommandHelp> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::command_help(&server, &key, &via, &name, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Group or account names of a server (`what`: "group" | "user") for the helper's suggestions. Read-only.
#[tauri::command]
async fn account_names(state: State<'_, AppState>, server_id: String, what: String) -> R<Vec<ess_ssh::AccountName>> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::account_names(&server, &key, &via, &what, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// What logs a server offers (journal, services, files under /var/log). Read-only.
#[tauri::command]
async fn log_sources(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::LogSources> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::log_sources(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Read the newest lines of one log. Uses the kept (or typed) sudo password, if any, so that every
/// log is visible; without one the logs are read as the login user. Read-only.
#[tauri::command]
async fn fetch_logs(
    state: State<'_, AppState>,
    server_id: String,
    query: ess_ssh::LogQuery,
    sudo_password: Option<String>,
) -> R<ess_ssh::LogReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    ess_ssh::fetch_logs(&server, &key, &via, pw.as_deref(), &query, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// One frame of live server status (CPU, memory, temperatures, disks, network, processes).
/// Read-only, runs as the login user.
#[tauri::command]
async fn server_stats(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::Stats> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::server_stats(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Whether the optional recorder is on for a server (read-only, as the login user).
#[tauri::command]
async fn rec_status(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::RecStatus> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::rec_status(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The recorded history of the last `hours` hours (read-only, as the login user).
#[tauri::command]
async fn rec_history(state: State<'_, AppState>, server_id: String, hours: u64) -> R<(ess_ssh::RecStatus, ess_ssh::RecHistory)> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::rec_history(&server, &key, &via, hours, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Turn the recorder on (needs administrator rights on the server).
#[tauri::command]
async fn rec_install(state: State<'_, AppState>, server_id: String, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::RecChange> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let rep = logged_error(&state, "서버 상태 기록 켜기", ess_ssh::rec_install(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e))?;
    if rep.ok {
        state.svc.activity("change", "서버 상태 기록을 켰습니다", Some(&server_id));
    } else if !matches!(rep.admin, ess_ssh::Admin::NeedPassword | ess_ssh::Admin::WrongPassword) {
        state.svc.activity("error", &format!("서버 상태 기록 켜기 — 실패: {}", rep.detail), Some(&server_id));
    }
    Ok(rep)
}

/// Turn the recorder off (and delete what it recorded unless `keep_data`).
#[tauri::command]
async fn rec_remove(state: State<'_, AppState>, server_id: String, keep_data: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::RecChange> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let rep = logged_error(&state, "서버 상태 기록 끄기", ess_ssh::rec_remove(&server, &key, &via, pw.as_deref(), keep_data, ess_ssh::Timeouts::default()).await.map_err(e))?;
    if rep.ok {
        state.svc.activity("change", "서버 상태 기록을 껐습니다", Some(&server_id));
    } else if !matches!(rep.admin, ess_ssh::Admin::NeedPassword | ess_ssh::Admin::WrongPassword) {
        state.svc.activity("error", &format!("서버 상태 기록 끄기 — 실패: {}", rep.detail), Some(&server_id));
    }
    Ok(rep)
}

/// 🔀 스위치 → 리눅스 랩: the practices on offer (static data).
#[tauri::command]
fn lab_templates() -> Vec<ess_core::lab::LabTemplate> {
    ess_core::lab::templates()
}

/// The login target of a sandbox. The lab only ever runs on a sandbox (it has `sudo` without a password), never on a real server.
fn lab_target(state: &AppState, sandbox_id: &str) -> R<(ess_core::model::Server, ess_core::model::KeyEntry, Vec<ess_core::model::Hop>, String)> {
    let sb = state.svc.sandbox(sandbox_id).map_err(e)?;
    let (server, key, via) = state.svc.terminal_target(&sb.server_id).map_err(e)?;
    Ok((server, key, via, sb.name))
}

#[tauri::command]
async fn lab_status(state: State<'_, AppState>, sandbox_id: String) -> R<ess_ssh::LabStatus> {
    let (server, key, via, _) = lab_target(&state, &sandbox_id)?;
    ess_ssh::lab_status(&server, &key, &via, None, ess_ssh::Timeouts::default()).await.map_err(e)
}

#[tauri::command]
async fn lab_install_docker(state: State<'_, AppState>, sandbox_id: String) -> R<ess_ssh::LabChange> {
    require_online(&state)?;
    let (server, key, via, name) = lab_target(&state, &sandbox_id)?;
    let what = format!("리눅스 랩 도커 설치: {name}");
    let r = logged_error(&state, &what, ess_ssh::lab_install_docker(&server, &key, &via, None, ess_ssh::Timeouts::default()).await.map_err(e))?;
    if r.ok {
        state.svc.activity("sandbox", &format!("{what} — 성공"), Some(&sandbox_server(&state, &sandbox_id)));
    } else {
        state.svc.activity("error", &format!("{what} — 실패: {}", r.detail), None);
    }
    Ok(r)
}

fn sandbox_server(state: &AppState, sandbox_id: &str) -> String {
    state.svc.sandbox(sandbox_id).map(|s| s.server_id).unwrap_or_default()
}

#[tauri::command]
async fn lab_apply(state: State<'_, AppState>, sandbox_id: String, template: String) -> R<ess_ssh::LabChange> {
    let t = ess_core::lab::template(&template).ok_or("알 수 없는 실습입니다")?;
    let (server, key, via, name) = lab_target(&state, &sandbox_id)?;
    let what = format!("리눅스 랩 켜기: {} ({name})", t.title);
    let r = logged_error(&state, &what, ess_ssh::lab_apply(&server, &key, &via, &t, state.svc.settings().map_err(e)?.airgap, None, ess_ssh::Timeouts::default()).await.map_err(e))?;
    if r.ok {
        state.svc.activity("sandbox", &format!("{what} — 성공"), Some(&sandbox_server(&state, &sandbox_id)));
    } else {
        state.svc.activity("error", &format!("{what} — 실패: {}", r.detail), None);
    }
    Ok(r)
}

#[tauri::command]
async fn lab_destroy(state: State<'_, AppState>, sandbox_id: String) -> R<ess_ssh::LabChange> {
    let (server, key, via, name) = lab_target(&state, &sandbox_id)?;
    let what = format!("리눅스 랩 지우기: {name}");
    let r = logged_error(&state, &what, ess_ssh::lab_destroy(&server, &key, &via, None, ess_ssh::Timeouts::default()).await.map_err(e))?;
    if r.ok {
        state.svc.activity("sandbox", &format!("{what} — 성공"), Some(&sandbox_server(&state, &sandbox_id)));
    }
    Ok(r)
}

#[tauri::command]
async fn lab_exec(state: State<'_, AppState>, sandbox_id: String, node: String, line: String, vtysh: bool) -> R<ess_ssh::LabExec> {
    let (server, key, via, _) = lab_target(&state, &sandbox_id)?;
    ess_ssh::lab_exec(&server, &key, &via, &node, &line, vtysh, None, ess_ssh::Timeouts::default()).await.map_err(e)
}

#[tauri::command]
async fn lab_check(state: State<'_, AppState>, sandbox_id: String, template: String) -> R<Vec<ess_ssh::LabCheckResult>> {
    let t = ess_core::lab::template(&template).ok_or("알 수 없는 실습입니다")?;
    let (server, key, via, _) = lab_target(&state, &sandbox_id)?;
    let (_, r) = ess_ssh::lab_check(&server, &key, &via, &t, None, ess_ssh::Timeouts::default()).await.map_err(e)?;
    Ok(r)
}

#[tauri::command]
async fn lab_solve(state: State<'_, AppState>, sandbox_id: String, template: String) -> R<ess_ssh::LabChange> {
    let t = ess_core::lab::template(&template).ok_or("알 수 없는 실습입니다")?;
    let (server, key, via, _) = lab_target(&state, &sandbox_id)?;
    ess_ssh::lab_solve(&server, &key, &via, &t, None, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The storage layout and state of one server (the disk detail of 서버 상태). Read-only; SMART is
/// read too when a sudo password is kept/typed (or the login is root).
#[tauri::command]
async fn server_disks(state: State<'_, AppState>, server_id: String, sudo_password: Option<String>) -> R<ess_ssh::DiskReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    ess_ssh::server_disks(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)
}

/// A detail view of 서버 상태 (`cpu`, `mem`, `temp` or `net`), read once. Read-only, no admin rights.
#[tauri::command]
async fn server_detail(state: State<'_, AppState>, server_id: String, kind: String) -> R<ess_ssh::DetailReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::server_detail(&server, &key, &via, &kind, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// What `/proc/<pid>` tells about one process of a server.
#[tauri::command]
async fn process_detail(state: State<'_, AppState>, server_id: String, pid: u32) -> R<ess_ssh::DetailReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::process_detail(&server, &key, &via, pid, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The security basics of one server in one report (SSH, firewall, accounts, login protection,
/// updates, open ports, and the KISA items). Read-only; uses the kept (or typed) sudo password when there is one.
#[tauri::command]
async fn security_report(state: State<'_, AppState>, server_id: String, sudo_password: Option<String>) -> R<ess_ssh::SecurityReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    let mut r = ess_ssh::security_report(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)?;
    // closed-network mode: what only makes sense with the internet (pending updates, automatic updates) is not graded
    if state.svc.settings().map_err(e)?.airgap {
        ess_ssh::leave_out_internet_items(&mut r);
    }
    state.svc.activity("check", &format!("보안 리포트를 점검했습니다 (점수 {})", r.score), Some(&server_id));
    if let Ok(json) = serde_json::to_value(&r) {
        state.svc.save_report(&server_id, &json);
    }
    Ok(r)
}

/// One fix offered by the security report (see `ess_ssh::fix_apply`): change, check that a new login
/// still works, undo when it does not. The result is written to the change history.
#[tauri::command]
async fn report_fix(state: State<'_, AppState>, server_id: String, kind: String, mut args: Vec<String>, label: String, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::ChangeReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    // closed-network mode: a fix may change settings, but not fetch a package
    if kind == "kisa" && state.svc.settings().map_err(e)?.airgap {
        args.push(ess_ssh::FIX_OFFLINE_ARG.into());
    }
    let r = ess_ssh::fix_apply(&server, &key, &via, pw.as_deref(), &kind, &args, ess_ssh::Timeouts::default()).await;
    let label: String = label.chars().filter(|c| !c.is_control()).take(80).collect();
    logged(&state.svc, &server_id, "fix", &format!("보안 리포트에서 고침: {label}"), r)
}

fn outcome_key(o: ess_ssh::ChangeOutcome) -> &'static str {
    use ess_ssh::ChangeOutcome::*;
    match o {
        Applied => "applied",
        RolledBack => "rolled_back",
        AutoRestorePending => "auto_restore_pending",
        NotApplied => "not_applied",
    }
}

/// Note a finished change in the history and hand its result back unchanged.
fn logged(svc: &service::Service, server_id: &str, kind: &str, summary: &str, r: ess_core::Result<ess_ssh::ChangeReport>) -> R<ess_ssh::ChangeReport> {
    logged_with(svc, server_id, kind, summary, None, r)
}

/// [`logged`], keeping `revert` (the old values) with the entry when the change was applied.
fn logged_with(svc: &service::Service, server_id: &str, kind: &str, summary: &str, revert: Option<Vec<(String, String)>>, r: ess_core::Result<ess_ssh::ChangeReport>) -> R<ess_ssh::ChangeReport> {
    match &r {
        Ok(rep) => {
            let undo = if rep.outcome == ess_ssh::ChangeOutcome::Applied { revert } else { None };
            svc.record_change_with(server_id, kind, summary, outcome_key(rep.outcome), &rep.detail, undo)
        }
        Err(err) => svc.record_change(server_id, kind, summary, "error", &err.to_string()),
    }
    r.map_err(e)
}

/// Why the vulnerability check may not run right now. Checked first thing in every command that could reach the
/// internet: closed-network mode refuses outright (nothing is read, no connection or name lookup is tried), and the
/// check has to have been turned on in the settings.
fn vuln_gate(s: &Settings) -> std::result::Result<(), String> {
    if s.airgap {
        return Err(AIRGAP_MSG.into());
    }
    if !s.vuln_check {
        return Err("취약점 조회가 꺼져 있습니다. 설정에서 ‘취약점 조회 사용’을 켜세요.".into());
    }
    Ok(())
}

/// What one vulnerability check came to, for the screen.
#[derive(serde::Serialize)]
struct VulnOutcome {
    /// `ok`, `unsupported` (distribution not covered) or `network` (the database could not be reached).
    kind: &'static str,
    message: String,
    os: String,
    installed: usize,
    view: Option<ess_core::vuln::VulnView>,
}

/// Packages read from a server, kept in memory so a retry after a network failure does not read them again.
static VULN_INVENTORY: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, ess_ssh::VulnInventory>>> = std::sync::OnceLock::new();

/// 🛡 취약점: read the packages of a server and ask the public vulnerability database about them.
#[tauri::command]
async fn vuln_scan(app: AppHandle, state: State<'_, AppState>, server_id: String, reuse: bool) -> R<VulnOutcome> {
    vuln_gate(&state.svc.settings().map_err(e)?)?;
    let cache = VULN_INVENTORY.get_or_init(Default::default);
    let cached = if reuse { cache.lock().unwrap_or_else(|x| x.into_inner()).get(&server_id).cloned() } else { None };
    let inv = match cached {
        Some(i) => i,
        None => {
            let _ = app.emit("vuln-progress", json!({ "stage": "서버에서 패키지 목록 읽기", "done": 0, "total": 0 }));
            let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
            let i = ess_ssh::vuln_inventory(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)?;
            cache.lock().unwrap_or_else(|x| x.into_inner()).insert(server_id.clone(), i.clone());
            i
        }
    };
    let installed = inv.packages.len();
    let target = match inv.target.clone() {
        Some(Ok(t)) => t,
        Some(Err(message)) => return Ok(VulnOutcome { kind: "unsupported", message, os: inv.os, installed, view: None }),
        None => return Err("서버에서 배포판 정보를 읽지 못했습니다.".into()),
    };
    let progress: osv::Progress = {
        let app = app.clone();
        Arc::new(move |stage: &str, done: usize, total: usize| {
            let _ = app.emit("vuln-progress", json!({ "stage": stage, "done": done, "total": total }));
        })
    };
    // the gate is looked at once more right before the connection: closed-network mode may have been switched on meanwhile
    vuln_gate(&state.svc.settings().map_err(e)?)?;
    match osv::scan(osv::BASE, &target, &inv.packages, progress).await {
        Ok(findings) => {
            let n = findings.len();
            let view = state.svc.vuln_store(&server_id, &inv.os, installed, installed, findings).map_err(e)?;
            state.svc.activity("check", &format!("취약점 조회 — 패키지 {installed}개 중 {n}건 발견"), Some(&server_id));
            Ok(VulnOutcome { kind: "ok", message: String::new(), os: inv.os, installed, view: Some(view) })
        }
        Err(message) => {
            state.svc.activity("check", "취약점 조회 — 취약점 DB에 연결하지 못함", Some(&server_id));
            Ok(VulnOutcome { kind: "network", message, os: inv.os, installed, view: None })
        }
    }
}

/// The saved vulnerability result of one server (newest compared with the one before). Reads only the vault.
#[tauri::command]
fn vuln_latest(state: State<AppState>, server_id: String) -> R<ess_core::vuln::VulnView> {
    state.svc.vuln_view(&server_id).map_err(e)
}

/// The change history of one server (firewall and sshd changes made from this app), newest first.
#[tauri::command]
fn change_history(state: State<AppState>, server_id: String) -> R<Vec<ess_core::ChangeRecord>> {
    state.svc.change_history(&server_id).map_err(e)
}

/// The user's notes on security report findings of one server (조치 완료 · 오탐 · 위험 감수).
#[tauri::command]
fn report_notes(state: State<AppState>, server_id: String) -> R<Vec<ess_core::ReportNote>> {
    state.svc.report_notes(&server_id).map_err(e)
}

/// Mark one finding (`status` empty: remove the mark).
#[tauri::command]
fn set_report_note(state: State<AppState>, server_id: String, section: String, title: String, status: String, reason: String) -> R<()> {
    let sr = if status.is_empty() { None } else { Some((status.as_str(), reason.as_str())) };
    state.svc.set_report_note(&server_id, &section, &title, sr).map_err(e)
}

/// Add (`id` empty) or change a custom command; returns the whole list.
#[tauri::command]
fn command_save(state: State<AppState>, id: Option<String>, name: String, command: String) -> R<Vec<ess_core::CustomCommand>> {
    state.svc.save_command(id.as_deref(), &name, &command).map_err(e)
}

#[tauri::command]
fn command_delete(state: State<AppState>, id: String) -> R<Vec<ess_core::CustomCommand>> {
    state.svc.delete_command(&id).map_err(e)
}

/// Set the order of the custom commands (ids from first to last).
#[tauri::command]
fn command_order(state: State<AppState>, ids: Vec<String>) -> R<Vec<ess_core::CustomCommand>> {
    state.svc.order_commands(&ids).map_err(e)
}

#[tauri::command]
fn clear_change_history(state: State<AppState>, server_id: String) -> R<()> {
    state.svc.clear_history(&server_id).map_err(e)
}

/// Read a server's firewall (ufw / firewalld). Needs administrator rights: the kept or typed sudo password.
#[tauri::command]
async fn firewall_status(
    state: State<'_, AppState>,
    server_id: String,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::FirewallStatus> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::firewall_status(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Change a server's firewall with the safe procedure (backup, new-login check, automatic undo).
#[tauri::command]
async fn firewall_change(
    state: State<'_, AppState>,
    server_id: String,
    backend: ess_ssh::FwBackend,
    action: ess_ssh::FwAction,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::ChangeReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::firewall_change(&server, &key, &via, pw.as_deref(), backend, &action, ess_ssh::Timeouts::default()).await;
    let name = match backend {
        ess_ssh::FwBackend::Ufw => "ufw",
        ess_ssh::FwBackend::Firewalld => "firewalld",
        ess_ssh::FwBackend::Nftables => "nftables",
        ess_ssh::FwBackend::Iptables => "iptables",
    };
    logged(&state.svc, &server_id, "firewall", &format!("[{name}] {}", action.summary()), r)
}

/// Install tools on a server with its own package manager (needs administrator rights). The
/// package manager and package names come from the page; the library validates them again.
#[tauri::command]
async fn install_tools(
    state: State<'_, AppState>,
    server_id: String,
    pm: String,
    packages: Vec<String>,
    commands: Vec<String>,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::InstallReport> {
    require_online(&state)?;
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let rep = ess_ssh::install_packages(&server, &key, &via, pw.as_deref(), &pm, &packages, &commands, ess_ssh::Timeouts::default().connect).await.map_err(e)?;
    state.svc.activity("change", &format!("도구를 설치했습니다: {}", packages.join(", ")), Some(&server_id));
    Ok(rep)
}

// ---- 서비스 · 컨테이너 · 업데이트 · 예약 작업 · 계정 목록 ------------------------------------------------------------

/// The systemd services of a server (read-only, as the login user).
#[tauri::command]
async fn services_list(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::ServicesReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::services_list(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// `systemctl status` and the recent journal of one service (read-only).
#[tauri::command]
async fn service_status(state: State<'_, AppState>, server_id: String, name: String) -> R<String> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::service_status(&server, &key, &via, &name, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Start / stop / restart / reload, enable / disable a service (administrator rights).
#[tauri::command]
async fn service_action(
    state: State<'_, AppState>,
    server_id: String,
    name: String,
    action: String,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::OpResult> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::service_action(&server, &key, &via, pw.as_deref(), &name, &action, ess_ssh::Timeouts::default()).await;
    state.svc.activity("change", &format!("서비스 {name}: {action} — {}", change_outcome(&r)), Some(&server_id));
    r.map_err(e)
}

/// The services the guide says to switch off, as far as this server has them (read-only).
#[tauri::command]
async fn risky_services(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::RiskyReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::risky_services(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Switch one of them off (`remove` false) or remove its server packages (`remove` true), with administrator rights.
#[tauri::command]
async fn risky_action(state: State<'_, AppState>, server_id: String, id: String, remove: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::OpResult> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let t = ess_ssh::Timeouts::default();
    let r = if remove { ess_ssh::risky_remove(&server, &key, &via, pw.as_deref(), &id, t).await } else { ess_ssh::risky_off(&server, &key, &via, pw.as_deref(), &id, t).await };
    let what = if remove { "삭제" } else { "끄기" };
    state.svc.activity("change", &format!("권장 정리 서비스 {id}: {what} — {}", change_outcome(&r)), Some(&server_id));
    r.map_err(e)
}

/// The containers of a server (Docker or Podman). `as_admin` reads them with administrator rights.
#[tauri::command]
async fn containers_list(state: State<'_, AppState>, server_id: String, as_admin: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::ContainersReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::containers_list(&server, &key, &via, pw.as_deref(), as_admin, ess_ssh::Timeouts::default()).await.map_err(e)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn container_logs(state: State<'_, AppState>, server_id: String, engine: String, id: String, as_admin: bool, sudo_password: Option<String>, use_login_password: bool) -> R<String> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::container_logs(&server, &key, &via, pw.as_deref(), as_admin, &engine, &id, ess_ssh::Timeouts::default()).await.map_err(e)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn container_action(state: State<'_, AppState>, server_id: String, engine: String, id: String, action: String, as_admin: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::OpResult> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::container_action(&server, &key, &via, pw.as_deref(), as_admin, &engine, &id, &action, ess_ssh::Timeouts::default()).await;
    state.svc.activity("change", &format!("컨테이너 {engine} {id}: {action} — {}", change_outcome(&r)), Some(&server_id));
    r.map_err(e)
}

/// The updates a server has waiting. `refresh` first updates the package lists (administrator rights).
#[tauri::command]
async fn updates_list(state: State<'_, AppState>, server_id: String, refresh: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::UpdatesReport> {
    if refresh {
        require_online(&state)?;
    }
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::updates_list(&server, &key, &via, pw.as_deref(), refresh, ess_ssh::Timeouts::default()).await;
    if refresh {
        // refreshing the package lists runs a program as administrator on the server: it is written down
        let how = match &r {
            Ok(x) if x.refreshed => "성공",
            Ok(x) if x.admin.as_ref().is_some_and(|a| !matches!(a, ess_ssh::Admin::Sudo | ess_ssh::Admin::Root)) => "관리자 권한이 없어 실행하지 못함",
            Ok(_) => "목록을 새로 받지 못함",
            Err(_) => "연결하지 못함",
        };
        state.svc.activity("change", &format!("패키지 목록 새로 고침 — {how}"), Some(&server_id));
    }
    r.map_err(e)
}

/// The change history of one pending update (read-only; the server needs the internet for it).
#[tauri::command]
async fn updates_changelog(state: State<'_, AppState>, server_id: String, pm: String, package: String) -> R<ess_ssh::ChangelogReport> {
    require_online(&state)?;
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::updates_changelog(&server, &key, &via, &pm, &package, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// How a change that ran as administrator on a server ended, in the words the ESS log uses: done, refused for
/// lack of rights (nothing ran), failed, or no answer (the outcome is then unknown). Written whatever came of it.
fn change_outcome(r: &std::result::Result<ess_ssh::OpResult, ess_core::Error>) -> &'static str {
    match r {
        Ok(x) if x.ok => "성공",
        Ok(x) if !matches!(x.admin, ess_ssh::Admin::Sudo | ess_ssh::Admin::Root) => "관리자 권한이 없어 실행하지 못함",
        Ok(_) => "실패",
        Err(_) => "연결 오류 — 결과를 알 수 없음",
    }
}

/// Install the new versions of exactly the named packages (administrator rights).
#[tauri::command]
async fn updates_apply(state: State<'_, AppState>, server_id: String, pm: String, packages: Vec<String>, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::OpResult> {
    require_online(&state)?;
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let list = if pm == "pacman" { "전체 패키지".to_string() } else if packages.len() > 6 { format!("{}개", packages.len()) } else { packages.join(", ") };
    // written first: an update can run for many minutes, and the log must show it was started even if this window is closed meanwhile
    state.svc.activity("change", &format!("업데이트 시작 ({pm}: {list})"), Some(&server_id));
    let r = ess_ssh::updates_apply(&server, &key, &via, pw.as_deref(), &pm, &packages, ess_ssh::Timeouts::default()).await;
    state.svc.activity("change", &format!("업데이트 적용 ({list}) — {}", change_outcome(&r)), Some(&server_id));
    r.map_err(e)
}

#[derive(serde::Serialize)]
struct Schedules {
    report: ess_ssh::DetailReport,
    admin: Option<ess_ssh::Admin>,
}

/// Everything scheduled on a server (cron, systemd timers, at). Read-only; `as_admin` also reads other accounts' crontabs.
#[tauri::command]
async fn schedules_list(state: State<'_, AppState>, server_id: String, as_admin: bool, sudo_password: Option<String>, use_login_password: bool) -> R<Schedules> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let (report, admin) = ess_ssh::schedules_list(&server, &key, &via, pw.as_deref(), as_admin, ess_ssh::Timeouts::default()).await.map_err(e)?;
    Ok(Schedules { report, admin })
}

/// The TLS certificates a server keeps in files or serves on its own ports, with their expiry (read-only; `as_admin` also opens the root-only folders).
#[tauri::command]
async fn certs_list(state: State<'_, AppState>, server_id: String, as_admin: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::CertsOutcome> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::certs_list(&server, &key, &via, pw.as_deref(), as_admin, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// 계정·권한 > 통합: the last scan (`null`: never scanned).
#[tauri::command]
fn acct_overview_get(state: State<AppState>) -> R<Option<serde_json::Value>> {
    state.svc.account_overview().map_err(e)
}

/// Keep the scan the screen just made from `account_list` answers.
#[tauri::command]
fn acct_overview_save(state: State<AppState>, snapshot: serde_json::Value, scanned: usize) -> R<()> {
    state.svc.save_account_overview(&snapshot, scanned).map_err(e)
}

/// The accounts of a server (read-only; with a sudo password the password state, roles and keys are read too).
#[tauri::command]
async fn account_list(state: State<'_, AppState>, server_id: String, sudo_password: Option<String>) -> R<ess_ssh::AccountList> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    ess_ssh::account_list(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Read the server's effective sshd settings. The sudo password (or, with `use_login_password`,
/// the stored login password) lives only for this call.
#[tauri::command]
async fn sshd_status(
    state: State<'_, AppState>,
    server_id: String,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::SshdStatus> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::sshd_status(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Check a `sudo` password on the server and, if it works, keep it (encrypted in the vault) so the
/// user need not type it again. With `use_login_password` the stored login password is used.
#[tauri::command]
async fn sshd_register_sudo(
    state: State<'_, AppState>,
    server_id: String,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::SshdStatus> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let typed = sudo_password.filter(|p| !p.is_empty());
    if typed.is_some() {
        try_again(&server_id);
    }
    let pw = zeroize::Zeroizing::new(match (&typed, use_login_password && key.is_password()) {
        (Some(t), _) => Some(t.clone()),
        (None, true) => Some(key.private_openssh.expose().to_string()),
        (None, false) => None,
    });
    offer_root(&state.svc, &server_id, typed.is_some());
    let st = ess_ssh::sshd_status(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)?;
    if matches!(st.admin, ess_ssh::Admin::Sudo) {
        if let Some(t) = typed.as_deref() {
            keep_typed(&state.svc, &server_id, t).map_err(e)?;
        } else if let Some(p) = pw.as_deref().filter(|_| !ess_ssh::sudo_asks_root(&server_id)) {
            state.svc.set_sudo_password(&server_id, Some(p)).map_err(e)?;
        }
    }
    Ok(st)
}

/// Keep (or, with an empty value, forget) a server's `sudo` password without testing it: the server
/// form saves it before any connection exists. A wrong one is reported the first time it is used.
#[tauri::command]
fn set_sudo(state: State<AppState>, server_id: String, password: Option<String>) -> R<()> {
    let pw = password.filter(|p| !p.is_empty());
    try_again(&server_id);
    match pw.as_deref() {
        Some(pw) => state.svc.set_sudo_password(&server_id, Some(pw)).map_err(e),
        None => state.svc.erase_sudo_password(&server_id).map_err(e),
    }
}

/// Keep or forget the root password of a server (for a `sudo` that asks for it).
#[tauri::command]
fn set_root(state: State<AppState>, server_id: String, password: Option<String>) -> R<()> {
    let pw = password.filter(|p| !p.is_empty());
    try_again(&server_id);
    ess_ssh::set_root_password(&server_id, None);
    state.svc.set_root_password(&server_id, pw.as_deref()).map_err(e)
}

/// Passwords typed in the server dialog: each is kept only when the server is shown to have it, and what comes back says
/// why one was not. A server that cannot be reached changes nothing.
#[tauri::command]
async fn server_passwords_save(state: State<'_, AppState>, server_id: String, sudo: Option<String>, root: Option<String>) -> R<ess_ssh::PasswordTest> {
    let sudo = zeroize::Zeroizing::new(sudo.filter(|p| !p.is_empty()));
    let root = zeroize::Zeroizing::new(root.filter(|p| !p.is_empty()));
    let svc = state.svc.clone();
    let (server, key, via) = svc.terminal_target(&server_id).map_err(e)?;
    let kept = svc.sudo_password(&server_id).map_err(e)?;
    let kept_root = svc.root_password(&server_id).map_err(e)?;
    try_again(&server_id);
    let test = ess_ssh::check_new_passwords(
        &server,
        &key,
        &via,
        sudo.as_deref(),
        root.as_deref(),
        kept.as_deref().map(String::as_str),
        kept_root.as_deref().map(String::as_str),
        ess_ssh::Timeouts::default(),
    )
    .await
    .map_err(|err| ess_ssh::login_failure_reason(&err))?;
    if let (Some(p), None) = (sudo.as_deref(), &test.user) {
        svc.keep_verified_password(&server_id, p).map_err(e)?;
    }
    if let (Some(p), None) = (root.as_deref(), &test.root) {
        svc.set_root_password(&server_id, Some(p)).map_err(e)?;
    }
    Ok(test)
}

/// Forget the kept `sudo` password of a server.
#[tauri::command]
fn sshd_forget_sudo(state: State<AppState>, server_id: String) -> R<()> {
    state.svc.set_sudo_password(&server_id, None).map_err(e)
}

/// Change sshd settings with the safe procedure (see `ess_ssh::sshd_change`).
#[tauri::command]
async fn sshd_change(
    state: State<'_, AppState>,
    server_id: String,
    change: ess_ssh::SshdChange,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::ChangeReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::sshd_change(&server, &key, &via, pw.as_deref(), change, ess_ssh::Timeouts::default()).await;
    logged(&state.svc, &server_id, "sshd", change.summary(), r)
}

/// Edit several sshd settings by hand (yes/no words and numbers from a fixed table) with the same
/// safe procedure as `sshd_change`.
#[tauri::command]
async fn sshd_set(
    state: State<'_, AppState>,
    server_id: String,
    settings: Vec<(String, String)>,
    previous: Option<Vec<(String, String)>>,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ess_ssh::ChangeReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::sshd_set(&server, &key, &via, pw.as_deref(), &settings, ess_ssh::Timeouts::default()).await;
    let old = |k: &str| previous.as_ref().and_then(|p| p.iter().find(|(n, _)| n == k)).map(|(_, v)| v.as_str());
    let what = settings
        .iter()
        .map(|(k, v)| {
            if k == ess_ssh::SSHD_ADVANCED_KEY {
                return "직접 입력한 고급 설정".to_string();
            }
            match old(k) {
                Some(o) => format!("{k} {} → {}", if o.is_empty() { "(없음)" } else { o }, if v.trim().is_empty() { "(없음)" } else { v.trim() }),
                None => format!("{k} → {}", v.trim()),
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    // Only a complete "before" can be used to undo it.
    let revert = previous.filter(|p| settings.iter().all(|(k, _)| p.iter().any(|(n, _)| n == k)));
    logged_with(&state.svc, &server_id, "sshd", &format!("SSH 설정 변경: {what}"), revert, r)
}

/// Let one account log in only with a key, only with its password, with either, or with both (`method` = "key" |
/// "password" | "either" | "both"; "default" takes the account back to the server's own settings). Safe procedure of
/// `sshd_set`: checked with `sshd -t` and `sshd -T -C user=…`, a timer that restores the old settings, a fresh login before it is kept.
#[tauri::command]
async fn vaultacct_login_method(state: State<'_, AppState>, server_id: String, user: String, method: String) -> R<ess_ssh::ChangeReport> {
    let m = if method == "default" { None } else { Some(ess_ssh::LoginMethod::parse(&method).ok_or_else(|| "unknown login method".to_string())?) };
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, None, true);
    let r = ess_ssh::sshd_login_method(&server, &key, &via, pw.as_deref(), &user, m, ess_ssh::Timeouts::default()).await;
    let what = match method.as_str() {
        "key" => "키로만",
        "password" => "비밀번호로만",
        "either" => "키 또는 비밀번호",
        "both" => "키와 비밀번호 둘 다",
        _ => "서버 설정대로",
    };
    logged(&state.svc, &server_id, "sshd", &format!("{user} 계정의 로그인 방식: {what}"), r)
}

/// The groups of a server and who is in them (read-only).
#[tauri::command]
async fn groups_list(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::GroupsReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::groups_list(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Put an account into a group / take it out, make a group, delete one (administrator rights; refusals decided on the server).
#[tauri::command]
async fn group_act(state: State<'_, AppState>, server_id: String, action: ess_ssh::GroupAction, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::OpResult> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::group_act(&server, &key, &via, pw.as_deref(), &action, ess_ssh::Timeouts::default()).await;
    match &r {
        Ok(rep) => state.svc.record_change(&server_id, "group", &action.summary(), if rep.ok { "applied" } else { "not_applied" }, &rep.detail),
        Err(err) => state.svc.record_change(&server_id, "group", &action.summary(), "error", &err.to_string()),
    }
    r.map_err(e)
}

/// How full the file systems of a server are (read-only).
#[tauri::command]
async fn fs_usage(state: State<'_, AppState>, server_id: String) -> R<Vec<ess_ssh::FsMount>> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::fs_usage(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The size of every entry of one folder (read-only; `as_admin` also measures what the login user may not read).
#[tauri::command]
async fn dir_sizes(state: State<'_, AppState>, server_id: String, dir: String, as_admin: bool, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::DirSizes> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::dir_sizes(&server, &key, &via, pw.as_deref(), as_admin, &dir, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The sudo rules of a server: every file as it is, and the ones this app wrote as editable rules.
#[tauri::command]
async fn sudo_status(state: State<'_, AppState>, server_id: String, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::SudoStatus> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    ess_ssh::sudo_status(&server, &key, &via, pw.as_deref(), ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The line and file a rule would become, and what to think about before saving it (no server involved).
#[tauri::command]
fn sudo_rule_preview(rule: ess_ssh::SudoRule) -> R<ess_ssh::SudoPreview> {
    ess_ssh::sudo_rule_preview(&rule).map_err(e)
}

fn logged_sudo(svc: &service::Service, server_id: &str, summary: &str, r: ess_core::Result<ess_ssh::SudoReport>) -> R<ess_ssh::SudoReport> {
    match &r {
        Ok(rep) => svc.record_change_with(server_id, "sudo", summary, outcome_key(rep.outcome), &rep.detail, None),
        Err(err) => svc.record_change(server_id, "sudo", summary, "error", &err.to_string()),
    }
    r.map_err(e)
}

/// Add or replace one sudo rule with the safe procedure (see `ess_ssh::sudo_rule_save`).
#[tauri::command]
async fn sudo_rule_save(state: State<'_, AppState>, server_id: String, rule: ess_ssh::SudoRule, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::SudoReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::sudo_rule_save(&server, &key, &via, pw.as_deref(), &rule, ess_ssh::Timeouts::default()).await;
    let line = ess_ssh::sudo_rule_preview(&rule).map(|p| p.line).unwrap_or_else(|_| rule.id.clone());
    logged_sudo(&state.svc, &server_id, &format!("sudo 규칙 '{}' 저장: {line}", rule.id), r)
}

/// Remove one sudo rule file that this app wrote.
#[tauri::command]
async fn sudo_rule_delete(state: State<'_, AppState>, server_id: String, id: String, sudo_password: Option<String>, use_login_password: bool) -> R<ess_ssh::SudoReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, use_login_password);
    let r = ess_ssh::sudo_rule_delete(&server, &key, &via, pw.as_deref(), &id, ess_ssh::Timeouts::default()).await;
    logged_sudo(&state.svc, &server_id, &format!("sudo 규칙 '{id}' 삭제"), r)
}

/// What is known about one account of a server (logins, processes, scheduled jobs, files …) and
/// whether it may be locked or deleted. Reads only.
#[tauri::command]
async fn account_info(state: State<'_, AppState>, server_id: String, name: String, sudo_password: Option<String>) -> R<ess_ssh::AccountInfo> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    ess_ssh::account_info(&server, &key, &via, pw.as_deref(), &name, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// The last commands an account typed (asked for explicitly; they may contain secrets, so nothing is logged).
#[tauri::command]
async fn account_history(state: State<'_, AppState>, server_id: String, name: String, sudo_password: Option<String>) -> R<Vec<ess_ssh::InfoSection>> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    ess_ssh::account_history(&server, &key, &via, pw.as_deref(), &name, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Lock, unlock or delete one account. Every try is written to the change history.
#[tauri::command]
async fn account_act(state: State<'_, AppState>, server_id: String, name: String, action: ess_ssh::AccountAction, sudo_password: Option<String>) -> R<ess_ssh::AccountReport> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let pw = pick_sudo(&state.svc, &server_id, &key, sudo_password, false);
    let r = ess_ssh::account_act(&server, &key, &via, pw.as_deref(), &name, action, ess_ssh::Timeouts::default()).await;
    let what = match action {
        ess_ssh::AccountAction::Lock => format!("계정 잠금: {name}"),
        ess_ssh::AccountAction::Unlock => format!("계정 잠금 풀기: {name}"),
        ess_ssh::AccountAction::Delete { home } => format!(
            "계정 삭제: {name} (홈 폴더: {})",
            match home {
                ess_ssh::HomeAction::Keep => "남김",
                ess_ssh::HomeAction::Archive => "압축 보관 후 삭제",
                ess_ssh::HomeAction::Remove => "삭제",
            }
        ),
    };
    match &r {
        Ok(rep) => {
            let mut detail = rep.message.clone();
            if let Some(a) = &rep.archive {
                detail.push_str(&format!(" 보관 파일: {a}"));
            }
            for n in &rep.notes {
                detail.push_str(&format!(" · {n}"));
            }
            state.svc.record_change(&server_id, "account", &what, if rep.ok { "applied" } else { "not_applied" }, &detail);
        }
        Err(err) => state.svc.record_change(&server_id, "account", &what, "error", &err.to_string()),
    }
    r.map_err(e)
}

#[derive(serde::Serialize)]
struct ConvertReport {
    key_label: String,
    /// What happened when asked to turn password login off afterwards (`None` = not asked).
    password_login: Option<ess_ssh::ChangeReport>,
    password_login_error: Option<String>,
}

/// "Password server -> key": install a fresh key over the password login, prove it works, switch
/// the server to it, and optionally turn password login off.
#[tauri::command]
async fn convert_to_key(
    state: State<'_, AppState>,
    server_id: String,
    disable_password_login: bool,
    sudo_password: Option<String>,
    use_login_password: bool,
) -> R<ConvertReport> {
    use ess_core::rotate::RemoteExecutor;
    let (server, pw_entry, via, key) = state.svc.prepare_conversion(&server_id).map_err(e)?;
    let sudo_pw = pick_sudo(&state.svc, &server_id, &pw_entry, sudo_password, use_login_password);
    {
        let (server, pw_entry, via, key) = (server.clone(), pw_entry.clone(), via.clone(), key.clone());
        blocking(move || {
            let exec = ess_ssh::SshExecutor::new(ess_ssh::Timeouts::default())?;
            let line = ess_core::keys::authorized_line(&key.public_openssh, server.authorized_options.as_deref())?;
            exec.authorize(&server, &pw_entry, &via, &line)?;
            if let Err(err) = exec.verify(&server, &key, &via) {
                // Do not leave an unused key behind on the server.
                if let Ok(blob) = ess_core::keys::key_blob(&key.public_openssh) {
                    let _ = exec.revoke(&server, &pw_entry, &via, &blob);
                }
                return Err(err);
            }
            Ok(())
        })
        .await?;
    }
    let key_label = key.label.clone();
    state.svc.finish_conversion(&server_id, key.clone()).map_err(e)?;
    let mut out = ConvertReport { key_label, password_login: None, password_login_error: None };
    if disable_password_login {
        match ess_ssh::sshd_change(&server, &key, &via, sudo_pw.as_deref(), ess_ssh::SshdChange::PasswordLoginOff, ess_ssh::Timeouts::default()).await {
            Ok(r) => out.password_login = Some(r),
            Err(err) => out.password_login_error = Some(err.to_string()),
        }
    }
    Ok(out)
}

/// Create `~/.vimrc` on the server. Never overwrites an existing vim configuration.
#[tauri::command]
async fn vi_fix(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::VimrcOutcome> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    ess_ssh::create_vimrc(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)
}

/// Undo [`vi_fix`]; only removes a file that is exactly what was created.
#[tauri::command]
async fn vi_undo(state: State<'_, AppState>, server_id: String) -> R<ess_ssh::VimrcOutcome> {
    let (server, key, via) = state.svc.terminal_target(&server_id).map_err(e)?;
    let outcome = ess_ssh::remove_vimrc(&server, &key, &via, ess_ssh::Timeouts::default()).await.map_err(e)?;
    // Undoing on purpose must stick: do not repair this server again behind the user's back.
    state.svc.set_vi_hint_off(&server_id, true).map_err(e)?;
    Ok(outcome)
}

/// "Don't show the vi hint again" (`off = true`) or show it again (`false`).
#[tauri::command]
fn vi_hint_off(state: State<AppState>, server_id: String, off: bool) -> R<()> {
    state.svc.set_vi_hint_off(&server_id, off).map_err(e)
}

// ---- quit ---------------------------------------------------------------------------

/// Open an address in the default browser. Callers pass either a fixed address or one that `web_link_ok` accepted
/// (a link the user clicked in the terminal, after confirming it).
fn open_in_browser(url: &str) -> R<()> {
    #[cfg(windows)]
    let mut cmd = {
        // No shell in between: `cmd /C start` would expand `%..%` and treat `&` specially in the address.
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // CREATE_NO_WINDOW
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = { let mut c = std::process::Command::new("open"); c.arg(url); c };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut cmd = { let mut c = std::process::Command::new("xdg-open"); c.arg(url); c };
    cmd.spawn().map(|_| ()).map_err(|x| x.to_string())
}

/// The address a link in the terminal may open: `http://` or `https://` with a host, no spaces or control
/// characters, not absurdly long. Anything else (`file:`, `javascript:`, `ms-msdt:` and other handlers the
/// system would run) is refused: what a server prints is not trusted.
fn web_link_ok(url: &str) -> bool {
    if url.len() > 2048 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") { r } else if let Some(r) = lower.strip_prefix("https://") { r } else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(""); // `user@host` is the host after the `@`
    !host.is_empty() && !host.starts_with(':')
}

/// Open a link the user clicked in the terminal (after the screen showed them the address and they agreed).
#[tauri::command]
fn open_link(url: String) -> R<()> {
    if !web_link_ok(&url) {
        return Err("http:// 또는 https:// 주소만 열 수 있습니다".into());
    }
    open_in_browser(&url)
}

/// Open the project page in the default browser.
#[tauri::command]
fn open_project_page() -> R<()> {
    open_in_browser("https://github.com/peakhhok/ESS")
}

/// Open a new GitHub issue with only the app version and the operating system filled in (nothing from the vault).
#[tauri::command]
fn open_issue_page() -> R<()> {
    let os = if cfg!(windows) { "Windows" } else if cfg!(target_os = "macos") { "macOS" } else { "Linux" };
    let body = format!("ESS v{} / {}\n\n무슨 일이 있었나요?\n\n\n다시 해 보려면?\n\n\n(서버 주소, 비밀번호, 키 같은 개인 정보는 적지 마세요)", env!("CARGO_PKG_VERSION"), os);
    let enc: String = body.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    open_in_browser(&format!("https://github.com/peakhhok/ESS/issues/new?body={enc}"))
}

// ---- updates ------------------------------------------------------------------------

#[tauri::command]
fn app_version(app: AppHandle) -> String {
    app.package_info().version.to_string()
}

/// Ask the release feed whether a newer, correctly signed version exists.
#[tauri::command]
async fn check_update(app: AppHandle, state: State<'_, AppState>, pending: State<'_, PendingUpdate>) -> R<Option<UpdateInfo>> {
    require_online_or_locked(&state)?;
    if updater_pubkey(&app).is_none() {
        return Err("이 빌드에는 업데이트 서명 키가 설정되어 있지 않아 업데이트를 확인할 수 없습니다".into());
    }
    let updater = app.updater().map_err(|e| e.to_string())?;
    let found = updater.check().await.map_err(|e| format!("업데이트 확인 실패: {e}"))?;
    let info = found.as_ref().map(|u| UpdateInfo {
        version: u.version.clone(),
        current_version: u.current_version.clone(),
        notes: u.body.clone(),
        date: u.date.map(|d| d.to_string()),
    });
    *pending.0.lock().await = found;
    Ok(info)
}

/// Download (signature verified), then lock the vault, close terminals and run the installer.
/// On Windows the installer ends this process and starts the new version.
#[tauri::command]
async fn install_update(app: AppHandle, state: State<'_, AppState>, pending: State<'_, PendingUpdate>) -> R<()> {
    require_online_or_locked(&state)?;
    if state.svc.is_rotating() {
        return Err("키 회전이 진행 중입니다. 끝난 뒤에 업데이트하세요".into());
    }
    let update = pending
        .0
        .lock()
        .await
        .take()
        .ok_or_else(|| "확인된 업데이트가 없습니다. 먼저 업데이트를 확인하세요".to_string())?;

    let mut downloaded = 0usize;
    let bytes = update
        .download(
            |chunk, total| {
                downloaded += chunk;
                let _ = app.emit("update-progress", json!({ "downloaded": downloaded, "total": total }));
            },
            || {},
        )
        .await
        .map_err(|e| format!("다운로드/서명 검증 실패: {e}"))?;

    // Verified. From here the app is about to be replaced: nothing may stay unlocked or connected.
    state.svc.lock().map_err(e)?;
    #[cfg(any(feature = "host", feature = "member"))]
    state.org.lock();
    state.svc.close_all_terminals().await;
    update.install(bytes).map_err(|e| format!("설치 실패: {e}"))?;
    Ok(())
}

// ---- app ----------------------------------------------------------------------------

pub fn run() {
    let mut context = tauri::generate_context!();
    for w in &mut context.config_mut().app.windows {
        // arguments a build's own config names (the closed-network test's debugging port) come after ours
        let own = w.additional_browser_args.take().unwrap_or_default();
        w.additional_browser_args = Some(format!("{WEBVIEW_ARGS} {own}").trim_end().to_string());
    }

    let builder = tauri::Builder::default();
    // One process per product: two would each hold the whole vault in memory, and whichever saved last would take the
    // other's changes (a rotated key among them) off the disk. Must be the first plugin. 멀티 windows are the same process.
    #[cfg(windows)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        if let Some(w) = app.get_webview_window("main").or_else(|| app.webview_windows().into_values().next()) {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }));
    builder
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
        .manage(PendingUpdate::default())
        .manage(AiCancels::default())
        .manage(NetLab::default())
        .manage(TermOwners::default())
        .on_window_event(|window, event| {
            // A window of its own (멀티) takes its terminals with it.
            if let tauri::WindowEvent::Destroyed = event {
                let label = window.label().to_string();
                let app = window.app_handle().clone();
                let ids: Vec<String> = app
                    .try_state::<TermOwners>()
                    .and_then(|o| o.0.lock().ok().map(|mut m| {
                        let mine: Vec<String> = m.iter().filter(|(_, l)| **l == label).map(|(i, _)| i.clone()).collect();
                        for i in &mine {
                            m.remove(i);
                        }
                        mine
                    }))
                    .unwrap_or_default();
                if !ids.is_empty() {
                    tauri::async_runtime::spawn(async move {
                        if let Some(st) = app.try_state::<AppState>() {
                            for id in ids {
                                if let Ok(h) = st.svc.terminal(&id).await {
                                    h.close().await;
                                }
                            }
                        }
                    });
                }
            }
            // Closing the window ends the program. While a key rotation is running that can leave servers
            // half-updated, so ask first (the dialog is native: the page may be busy or already gone).
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle().clone();
                let rotating = app.try_state::<AppState>().is_some_and(|s| s.svc.is_rotating());
                if rotating {
                    api.prevent_close();
                    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
                    let app2 = app.clone();
                    app.dialog()
                        .message("키 회전이 진행 중입니다. 지금 종료하면 일부 서버에만 새 키가 들어간 채로 멈출 수 있습니다. 끝날 때까지 기다리는 것을 권장합니다.\n\nA key rotation is running. Quitting now can leave only some servers updated. Waiting for it to finish is recommended.")
                        .title("ESS")
                        .kind(MessageDialogKind::Warning)
                        .buttons(MessageDialogButtons::OkCancelCustom("그래도 종료 / Quit anyway".into(), "계속 기다리기 / Wait".into()))
                        .show(move |quit| {
                            if quit {
                                app2.exit(0);
                            }
                        });
                }
            }
        })
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            let svc = Arc::new(Service::new(dir.join("vault.ess")));
            app.manage(AppState {
                svc: svc.clone(),
                #[cfg(feature = "host")]
                org: Arc::new(org::OrgService::new(dir.join("organization.ess-org"))),
                #[cfg(feature = "member")]
                org: Arc::new(member::MemberService::new(dir.clone())),
            });
            #[cfg(any(feature = "host", feature = "member"))]
            let org_svc = app.state::<AppState>().org.clone();
            // a server the organization locked is reached through the organization's own account
            #[cfg(feature = "host")]
            {
                let o = org_svc.clone();
                svc.set_login_hook(Some(Arc::new(move |id: &str| o.login_override(id))));
                let o = org_svc.clone();
                svc.set_session_hook(Some(Arc::new(move |id: &str| o.login_for_terminal(id))));
            }

            // Lock at once when Windows locks the screen or goes to sleep (the same rules as the idle lock:
            // a running transfer or rotation delays it, and auto-lock "never" switches it off).
            #[cfg(windows)]
            {
                let svc = svc.clone();
                let handle = app.handle().clone();
                #[cfg(any(feature = "host", feature = "member"))]
                let org_svc = org_svc.clone();
                winlock::start(move || {
                    if svc.lock_for_screen_lock() {
                        #[cfg(any(feature = "host", feature = "member"))]
                        org_svc.vault_locked();
                        let (svc, handle) = (svc.clone(), handle.clone());
                        let _ = handle.run_on_main_thread(rdp_embed::close_all);
                        tauri::async_runtime::spawn(async move {
                            svc.close_all_terminals().await;
                            let _ = handle.emit("locked", ());
                        });
                    }
                });
            }

            // A sub-admin changed something from their PC: the servers it touches are brought in line here, with the
            // organization's own account (nobody is at this PC to type a sudo password).
            #[cfg(feature = "host")]
            {
                let handle = app.handle().clone();
                let o = org_svc.clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        for id in o.due_pending() {
                            let state = handle.state::<AppState>();
                            match org_cmds::sync_for_team(&state, &id).await {
                                Ok(()) => o.pending_done(&id),
                                Err(why) => o.pending_failed(&id, why),
                            }
                        }
                    }
                });
            }

            // Idle auto-lock watchdog.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    // The vault's idle lock closes the organization file too, unless this PC is serving members (then it
                    // stays open for them; the screens still need the vault).
                    let locked_now = svc.tick();
                    #[cfg(any(feature = "host", feature = "member"))]
                    if locked_now || !svc.status().unlocked {
                        org_svc.vault_locked();
                    }
                    if locked_now {
                        svc.close_all_terminals().await;
                        let _ = handle.emit("locked", ());
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            edition,
            copy_secret,
            workspace_open,
            org_call,
            touch,
            app_version,
            check_update,
            install_update,
            vault_status,
            create_vault,
            unlock,
            unlock_with_recovery,
            open_window,
            window_count,
            lock,
            change_password,
            new_recovery_key,
            overview,
            generate_key,
            import_key,
            add_password,
            set_password,
            rename_key,
            delete_key,
            backup_export,
            vault_info,
            backup_pick,
            csv_pick_servers,
            csv_save_template,
            set_import_error,
            backup_open,
            backup_load,
            backup_cancel,
            browser_open,
            browser_list,
            browser_mkdir,
            browser_rename,
            browser_remove,
            browser_read_text,
            browser_write_text,
            browser_search,
            browser_close,
            sftp_download,
            sftp_download_panel,
            sftp_upload_panel,
            local_roots,
            local_list,
            compare::compare_hashes,
            add_server,
            update_server,
            set_session_log,
            activity_list,
            report_saved_list,
            services_list,
            service_status,
            service_action,
            risky_services,
            risky_action,
            containers_list,
            container_logs,
            container_action,
            updates_list,
            updates_changelog,
            updates_apply,
            schedules_list,
            certs_list,
            account_list,
            acct_overview_get,
            acct_overview_save,
            report_saved_latest,
            report_saved_read,
            report_saved_delete,
            report_saved_delete_server,
            activity_clear,
            activity_error_count,
            remove_server,
            update_settings,
            scan_server_host_key,
            trust_host_key,
            open_terminal,
            terminal_write,
            serial_ports,
            diagram_get,
            diagram_save,
            console_save,
            netlab_list,
            netlab_start,
            netlab_exec,
            netlab_complete,
            netlab_commands,
            netlab_test,
            netlab_solution,
            netlab_graph,
            netlab_ping,
            console_delete,
            rdp_save,
            rdp_delete,
            rdp_connect,
            rdp_embed_open,
            rdp_embed_place,
            rdp_embed_state,
            rdp_embed_close,
            rdp_embed_close_window,
            rdp_cert_check,
            rdp_cert_trust,
            rdp_window_room,
            rdp_window_grow,
            win_query,
            win_trust,
            win_security_report,
            win_fix,
            win_volumes,
            win_folder,
            win_firewall,
            win_firewall_change,
            console_open,
            console_open_now,
            terminal_break,
            sandbox_status,
            sandbox_online,
            sandbox_installed,
            sandbox_scenarios,
            sandbox_pick_image,
            sandbox_virtualization,
            sandbox_pick_msi,
            sandbox_wsl_setup,
            sandbox_restart,
            sandbox_create,
            sandbox_start,
            sandbox_stop,
            sandbox_reset,
            sandbox_check,
            save_export,
            sandbox_delete,
            terminal_resize,
            terminal_close,
            rotate_key,
            drop_info,
            sftp_upload,
            sftp_cancel,
            cwd_snippet,
            cwd_status,
            cwd_install,
            cwd_remove,
            vi_vimrc_text,
            vi_status,
            server_tools,
            command_help,
            account_names,
            install_tools,
            log_sources,
            fetch_logs,
            custom_log_list,
            custom_log_add,
            custom_log_rename,
            custom_log_delete,
            custom_log_files,
            server_stats,
            rec_status,
            rec_history,
            rec_install,
            rec_remove,
            lab_templates,
            lab_status,
            lab_install_docker,
            lab_apply,
            lab_destroy,
            lab_exec,
            lab_check,
            lab_solve,
            server_disks, admin_probe,
            server_detail,
            process_detail,
            security_report,
            sshd_status,
            sshd_register_sudo,
            sshd_forget_sudo,
            set_sudo,
            set_root,
            server_passwords_save,
            sshd_change,
            sshd_set,
            groups_list,
            group_act,
            fs_usage,
            dir_sizes,
            vaultacct_login_method,
            password_rotate,
            password_policy_set,
            password_reveal,
            vaultacct_list,
            vaultacct_add,
            vaultacct_add_keyonly,
            vaultacct_update,
            vaultacct_set_password,
            vaultacct_remove,
            vaultacct_reveal,
            vaultacct_rotate,
            vaultacct_verify,
            account_login_rules,
            vaultacct_key_set,
            vaultacct_sudo_preview,
            vaultacct_sudo_set,
            vaultacct_create,
        vaultacct_adopt,
            sudo_reveal,
            report_fix,
            sudo_status,
            sudo_rule_preview,
            sudo_rule_save,
            sudo_rule_delete,
            account_info,
            account_history,
            account_act,
            firewall_status,
            firewall_change,
            change_history,
            ai_status,
            ai_login,
            ai_login_cancel,
            ai_install_command,
            ai_install_open,
            ai_ask,
            ai_cancel,
            ai_exec_set,
            ai_exec_servers,
            ai_exec_plan,
            ai_exec_run,
            ai_exec_deny,
            chat_list,
            chat_get,
            chat_save,
            chat_delete,
            clear_change_history,
            report_notes,
            vuln_scan,
            vuln_latest,
            batchjob::batch_stage,
            batchjob::batch_unstage,
            batchjob::batch_precheck,
            batch_admin_check,
            batchjob::batch_start,
            batchjob::rotate_items,
            batchjob::rotate_batch_start,
            batchjob::batch_state,
            batchjob::batch_output,
            batchjob::batch_continue,
            batchjob::batch_stop,
            batchjob::batch_export_csv,
            batchjob::batch_open_folder,
            session_log_list,
            session_log_read,
            session_log_delete,
            session_log_delete_server,
            session_log_export,
            command_save,
            command_delete,
            command_order,
            set_report_note,
            convert_to_key,
            vi_fix,
            vi_undo,
            vi_hint_off,
            open_project_page,
            open_link,
            open_issue_page,
            forward_list,
            forward_save,
            forward_delete,
            forward_start,
            forward_stop,
            forward_states,
        ])
        .build(context)
        .expect("error while building EasySecureSSH")
        .run(|app, event| {
            // Quitting while an AI answer or login is still running: stop that `claude` process too, so it does not
            // outlive the app (killing a child only happens when its task is cancelled, and a quitting process never gets there).
            if let tauri::RunEvent::Exit = event {
                // a copied password does not stay behind on the clipboard
                ess_clip::clear_if_ours();
                // sandboxes started by this run stop with the app (WSL would keep them awake otherwise)
                ess_ssh::sandbox::stop_all(&ess_ssh::sandbox::SystemRunner);
                if let Some(c) = app.try_state::<AiCancels>() {
                    let running: Vec<_> = c.0.lock().map(|m| m.values().cloned().collect()).unwrap_or_default();
                    for n in &running {
                        n.notify_one();
                    }
                    if !running.is_empty() {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_vulnerability_check_is_off_by_default_and_never_runs_in_closed_network_mode() {
        let mut s = Settings::default();
        assert!(vuln_gate(&s).unwrap_err().contains("꺼져"), "off until the user turns it on");
        s.vuln_check = true;
        assert!(vuln_gate(&s).is_ok());
        s.airgap = true;
        assert_eq!(vuln_gate(&s).unwrap_err(), AIRGAP_MSG, "closed-network mode refuses before anything is read or sent");
    }

    use super::{web_link_ok, with_typed_secret};

    #[test]
    fn only_plain_web_addresses_open_from_the_terminal() {
        assert!(web_link_ok("https://example.com/a?b=c#d"));
        assert!(web_link_ok("http://10.0.0.5:8080/"));
        assert!(web_link_ok("HTTPS://Example.com"));
        for bad in ["file:///c:/windows/system32/calc.exe", "javascript:alert(1)", "ms-msdt:/id", "ftp://x.org", "https://", "https:///x", "http://:80/", "https://a b.com", "https://a.com/\u{0}", "//example.com", "example.com", "https://a.com/\nrun", ""] {
            assert!(!web_link_ok(bad), "{bad:?}");
        }
        assert!(!web_link_ok(&format!("https://a.com/{}", "x".repeat(2100))));
    }

    #[test]
    fn a_password_typed_for_one_command_is_hidden_from_the_ai() {
        let kept = || zeroize::Zeroizing::new(vec!["kept-pw".to_string()]);
        let s = with_typed_secret(kept(), Some("typed-once"));
        let (out, n) = ess_ai::redact("sudo said typed-once and kept-pw", &s);
        assert_eq!(n, 2);
        assert!(!out.contains("typed-once") && !out.contains("kept-pw"), "{out}");
        assert_eq!(*with_typed_secret(kept(), Some("")), *kept(), "an empty password adds nothing");
        assert_eq!(*with_typed_secret(kept(), None), *kept());
    }
}
