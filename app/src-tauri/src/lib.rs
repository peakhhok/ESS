//! Tauri shell: thin command wrappers around [`service::Service`].
//! No private key ever crosses the IPC boundary to the web UI.

pub mod service;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::model::Settings;
use ess_core::rotate::RotationReport;
use serde_json::json;
use service::{Overview, ServerInput, Service, Status};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State};

struct AppState {
    svc: Arc<Service>,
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
    let svc = state.svc.clone();
    blocking(move || svc.create(&password)).await
}

#[tauri::command]
async fn unlock(state: State<'_, AppState>, password: String) -> R<()> {
    let svc = state.svc.clone();
    blocking(move || svc.unlock(&password)).await
}

#[tauri::command]
async fn unlock_with_recovery(state: State<'_, AppState>, recovery_key: String, new_password: String) -> R<String> {
    let svc = state.svc.clone();
    blocking(move || svc.unlock_with_recovery(&recovery_key, &new_password)).await
}

#[tauri::command]
async fn lock(state: State<'_, AppState>) -> R<()> {
    state.svc.lock().map_err(e)?;
    state.svc.close_all_terminals().await;
    Ok(())
}

#[tauri::command]
async fn change_password(state: State<'_, AppState>, current: String, new: String) -> R<()> {
    let svc = state.svc.clone();
    blocking(move || svc.change_password(&current, &new)).await
}

#[tauri::command]
async fn new_recovery_key(state: State<'_, AppState>, current_password: String) -> R<String> {
    let svc = state.svc.clone();
    blocking(move || svc.new_recovery_key(&current_password)).await
}

// ---- data ---------------------------------------------------------------------------

#[tauri::command]
fn overview(state: State<AppState>) -> R<Overview> {
    state.svc.overview().map_err(e)
}

#[tauri::command]
fn generate_key(state: State<AppState>, label: String) -> R<()> {
    state.svc.generate_key(&label).map_err(e)
}

#[tauri::command]
fn import_key(state: State<AppState>, label: String, text: String, passphrase: Option<String>) -> R<()> {
    state.svc.import_key(&label, &text, passphrase.as_deref()).map_err(e)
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

#[tauri::command]
fn update_server(state: State<AppState>, id: String, input: ServerInput) -> R<()> {
    state.svc.update_server(&id, input).map_err(e)
}

#[tauri::command]
fn remove_server(state: State<AppState>, id: String) -> R<()> {
    state.svc.remove_server(&id).map_err(e)
}

#[tauri::command]
fn update_settings(state: State<AppState>, settings: Settings) -> R<()> {
    state.svc.update_settings(settings).map_err(e)
}

// ---- host keys ----------------------------------------------------------------------

/// Fetch the server's current host key so the user can compare and confirm it.
#[tauri::command]
async fn scan_server_host_key(state: State<'_, AppState>, server_id: String) -> R<serde_json::Value> {
    let (server, _) = state.svc.terminal_target(&server_id).map_err(e)?;
    let info = ess_ssh::scan_host_key(&server.host, server.port, Duration::from_secs(10)).await.map_err(e)?;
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

#[tauri::command]
async fn open_terminal(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    server_id: String,
    cols: u16,
    rows: u16,
) -> R<()> {
    // The UI picks the id and subscribes to `terminal-<id>` *before* calling us, so the
    // first output (banner/prompt) cannot be lost. Restrict it to the event-name charset.
    if session_id.is_empty()
        || session_id.len() > 64
        || !session_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("invalid session id".into());
    }
    let (server, key) = state.svc.terminal_target(&server_id).map_err(e)?;
    let (handle, mut rx) = ess_ssh::open_terminal(&server, &key, cols, rows, ess_ssh::Timeouts::default())
        .await
        .map_err(e)?;
    let id = session_id;
    state.svc.register_terminal(id.clone(), handle).await;

    let svc = state.svc.clone();
    let sid = id;
    tauri::async_runtime::spawn(async move {
        let event = format!("terminal-{sid}");
        while let Some(ev) = rx.recv().await {
            let payload = match ev {
                ess_ssh::TerminalEvent::Data(d) => json!({ "kind": "data", "data": B64.encode(d) }),
                ess_ssh::TerminalEvent::Exit(c) => json!({ "kind": "exit", "code": c }),
                ess_ssh::TerminalEvent::Closed => json!({ "kind": "closed" }),
            };
            let _ = app.emit(&event, payload);
        }
        svc.forget_terminal(&sid).await;
    });
    Ok(())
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
    concurrency: Option<usize>,
) -> R<RotationReport> {
    let svc = state.svc.clone();
    let conc = concurrency.unwrap_or(8).clamp(1, 32);
    blocking(move || {
        svc.rotate(&key_id, resume_key_id, conc, ess_ssh::Timeouts::default(), |done, total| {
            let _ = app.emit("rotate-progress", json!({ "done": done, "total": total }));
        })
    })
    .await
}

// ---- app ----------------------------------------------------------------------------

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            let svc = Arc::new(Service::new(dir.join("vault.ess")));
            app.manage(AppState { svc: svc.clone() });

            // Idle auto-lock watchdog.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if svc.tick() {
                        svc.close_all_terminals().await;
                        let _ = handle.emit("locked", ());
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            touch,
            vault_status,
            create_vault,
            unlock,
            unlock_with_recovery,
            lock,
            change_password,
            new_recovery_key,
            overview,
            generate_key,
            import_key,
            rename_key,
            delete_key,
            add_server,
            update_server,
            remove_server,
            update_settings,
            scan_server_host_key,
            trust_host_key,
            open_terminal,
            terminal_write,
            terminal_resize,
            terminal_close,
            rotate_key,
        ])
        .run(tauri::generate_context!())
        .expect("error while running EasySecureSSH");
}
