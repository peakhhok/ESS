//! 📜 일괄 작업: send files to, run a command or script on, and bring files back from many servers at once.
//!
//! The three steps are independent (a job may contain any of them). The local files to send are chosen by the user in a
//! native dialog opened from here (the page never names a local path); the folder that receives fetched files is chosen
//! the same way. Each server gets one SSH exec of one generated script (see `ess_ssh::batch`), a few servers at a time.
//! The ESS 로그 gets names, sizes and the SHA-256 of the script, never the script's text or the contents of any file.

use crate::service::Service;
use crate::{e, pick_sudo, AppState, R};
use ess_ssh::{BatchSpec, IfExists, Source};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_dialog::DialogExt;

/// How many servers run at the same time.
const PARALLEL: usize = 4;
/// What one result event carries of a program's output (the full text is fetched on demand).
const HEAD_CHARS: usize = 600;
const MAX_SERVERS: usize = 500;
/// How much of one server's output is kept (and shown / saved).
const KEEP_OUTPUT: usize = 256 * 1024;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

// ---- local files chosen for sending ------------------------------------------------------------------------------

/// A chosen local file. Its content stays on disk until it is sent.
struct Staged {
    name: String,
    path: PathBuf,
    size: u64,
    sha256: String,
}

impl Staged {
    fn source(&self) -> Source {
        Source::Local { path: self.path.clone(), size: self.size, sha256: self.sha256.clone() }
    }
}

/// Size and SHA-256 of a file, read piece by piece.
fn digest_file(path: &Path) -> std::io::Result<(u64, String)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, hex(&h.finalize())))
}

static STAGED: OnceLock<Mutex<HashMap<String, Staged>>> = OnceLock::new();

fn staged() -> std::sync::MutexGuard<'static, HashMap<String, Staged>> {
    STAGED.get_or_init(Default::default).lock().unwrap_or_else(|x| x.into_inner())
}

#[derive(Serialize)]
pub struct StagedInfo {
    id: String,
    name: String,
    size: u64,
    sha256: String,
}

fn new_id(prefix: &str) -> String {
    let mut b = [0u8; 8];
    getrandom_fill(&mut b);
    format!("{prefix}{}", hex(&b))
}

fn getrandom_fill(b: &mut [u8]) {
    // a unique id is all that is needed here (not a secret): the clock plus a counter
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let v = t ^ N.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed).rotate_left(17);
    b.copy_from_slice(&v.to_le_bytes()[..b.len()]);
}

/// Let the user choose local files (`multiple`: several). Only what they are (name, size, hash) is read now; the
/// content is read while it is sent. An empty list means that the dialog was closed.
#[tauri::command]
pub async fn batch_stage(app: AppHandle, multiple: bool, title: String) -> R<Vec<StagedInfo>> {
    let app2 = app.clone();
    let chosen: Vec<R<Staged>> = tauri::async_runtime::spawn_blocking(move || {
        let d = app2.dialog().file().set_title(title);
        let picked: Vec<PathBuf> = if multiple {
            d.blocking_pick_files().unwrap_or_default().into_iter().filter_map(|p| p.into_path().ok()).collect()
        } else {
            d.blocking_pick_file().and_then(|p| p.into_path().ok()).into_iter().collect()
        };
        picked
            .into_iter()
            .map(|path| {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if !path.is_file() {
                    return Err(format!("{name}: 폴더는 보낼 수 없습니다. 파일을 고르세요."));
                }
                let (size, sha256) = digest_file(&path).map_err(|x| format!("{name}: {x}"))?;
                Ok(Staged { name, path, size, sha256 })
            })
            .collect()
    })
    .await
    .map_err(|x| x.to_string())?;
    let chosen = chosen.into_iter().collect::<R<Vec<_>>>()?;
    let mut out = Vec::new();
    for f in chosen {
        let id = new_id("f");
        out.push(StagedInfo { id: id.clone(), name: f.name.clone(), size: f.size, sha256: f.sha256.clone() });
        staged().insert(id, f);
    }
    Ok(out)
}

#[tauri::command]
pub fn batch_unstage(ids: Vec<String>) {
    let mut s = staged();
    for i in ids {
        s.remove(&i);
    }
}

// ---- the job -----------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SendIn {
    dest: String,
    if_exists: String,
    mode: Option<String>,
    owner: Option<String>,
    file_ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct JobIn {
    servers: Vec<String>,
    /// A command typed in the page.
    command: Option<String>,
    /// Or a local script chosen with `batch_stage`.
    script_id: Option<String>,
    helper_ids: Vec<String>,
    /// Where to run (an absolute folder on the server); empty: a private temporary folder.
    cwd: Option<String>,
    timeout_secs: u64,
    admin: bool,
    /// One sudo password for all servers (empty: what is saved for each server).
    sudo_password: Option<String>,
    collect_dir: bool,
    collect_paths: Vec<String>,
    send: Option<SendIn>,
    /// Run the first server alone and ask before going on.
    canary: bool,
    stop_on_fail: bool,
    /// `YYYYMMDD-HHMMSS` from the page's clock, for the folder name.
    stamp: String,
}

#[derive(Serialize, Clone, Default)]
pub struct FileRow {
    name: String,
    size: u64,
    saved: bool,
}

#[derive(Serialize, Clone, Default)]
pub struct ServerResult {
    server_id: String,
    name: String,
    /// `waiting`, `running`, `ok`, `failed` (the program ended with an error), `error` (could not run), `skipped`, `stopped`.
    state: String,
    code: Option<i32>,
    timed_out: bool,
    output_head: String,
    output_lines: usize,
    output_cut: bool,
    /// Same value = same output.
    output_hash: String,
    fetched: Vec<FileRow>,
    left_out: Vec<ess_ssh::Skipped>,
    put: Vec<ess_ssh::Put>,
    incomplete: bool,
    message: String,
    secs: u64,
}

struct Batch {
    job_servers: Vec<(String, String)>, // (id, name)
    results: Mutex<Vec<ServerResult>>,
    outputs: Mutex<HashMap<String, String>>,
    stop: AtomicBool,
    /// 0 = waiting, 1 = go on, 2 = stop
    decision: AtomicU8,
    wake: tokio::sync::Notify,
    dir: Option<PathBuf>,
    summary: String,
    finished: AtomicBool,
}

static BATCHES: OnceLock<Mutex<HashMap<String, Arc<Batch>>>> = OnceLock::new();

fn batches() -> std::sync::MutexGuard<'static, HashMap<String, Arc<Batch>>> {
    BATCHES.get_or_init(Default::default).lock().unwrap_or_else(|x| x.into_inner())
}

fn get(id: &str) -> R<Arc<Batch>> {
    batches().get(id).cloned().ok_or_else(|| "이 일괄 작업의 기록이 없습니다.".to_string())
}

fn stamp_ok(s: &str) -> bool {
    s.len() == 15 && s.bytes().enumerate().all(|(i, c)| if i == 8 { c == b'-' } else { c.is_ascii_digit() })
}

/// Names of the folders (one per server) inside the results folder: plain, and different from each other.
fn folder_names(servers: &[(String, String)]) -> HashMap<String, String> {
    let mut used = HashSet::new();
    let mut out = HashMap::new();
    for (id, name) in servers {
        let base = ess_ssh::local_rel(name).join("_");
        let mut n = base.clone();
        let mut i = 2;
        while !used.insert(n.to_lowercase()) {
            n = format!("{base}-{i}");
            i += 1;
        }
        out.insert(id.clone(), n);
    }
    out
}

fn lf(b: &[u8]) -> Vec<u8> {
    // a script written on Windows ends its lines with CR LF, which `sh` does not understand
    let s = String::from_utf8_lossy(b);
    s.replace("\r\n", "\n").into_bytes()
}

fn build_spec(job: &JobIn) -> R<(BatchSpec, String)> {
    let mut spec = BatchSpec { timeout_secs: job.timeout_secs.clamp(1, 6 * 3600), admin: job.admin, ..Default::default() };
    let mut hashes = Vec::new();
    {
        let st = staged();
        let command = job.command.as_deref().map(str::trim).filter(|c| !c.is_empty());
        if let Some(c) = command {
            let mut body = lf(c.as_bytes());
            body.push(b'\n');
            hashes.push(sha(&body));
            spec.script = Some(("command.sh".into(), body));
        } else if let Some(id) = job.script_id.as_deref().filter(|i| !i.is_empty()) {
            let s = st.get(id).ok_or("고른 스크립트 파일을 찾을 수 없습니다. 다시 고르세요.")?;
            let name = if s.name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) && !s.name.starts_with('-') && !s.name.starts_with('.') { s.name.clone() } else { "script.sh".to_string() };
            // the script travels inside the job: it is read now, and must still be the file that was chosen
            let data = std::fs::read(&s.path).map_err(|x| format!("{}: {x}", s.name))?;
            if sha(&data) != s.sha256 {
                return Err(format!("{}: 고른 뒤에 파일이 바뀌었습니다. 다시 고르세요.", s.name));
            }
            let body = lf(&data);
            hashes.push(sha(&body));
            spec.script = Some((name, body));
        }
        for id in &job.helper_ids {
            let s = st.get(id).ok_or("고른 파일을 찾을 수 없습니다. 다시 고르세요.")?;
            hashes.push(s.sha256.clone());
            spec.helpers.push((s.name.clone(), s.source()));
        }
        if let Some(sd) = &job.send {
            let policy = match sd.if_exists.as_str() {
                "overwrite" => IfExists::Overwrite,
                "backup" => IfExists::Backup,
                _ => IfExists::Skip,
            };
            let mut files = Vec::new();
            for id in &sd.file_ids {
                let s = st.get(id).ok_or("고른 파일을 찾을 수 없습니다. 다시 고르세요.")?;
                hashes.push(s.sha256.clone());
                files.push((s.name.clone(), s.source()));
            }
            if !files.is_empty() {
                spec.send = Some(ess_ssh::BatchSend {
                    dest: sd.dest.trim().to_string(),
                    if_exists: Some(policy),
                    mode: sd.mode.clone().filter(|m| !m.trim().is_empty()),
                    owner: sd.owner.clone().filter(|m| !m.trim().is_empty()),
                    files,
                });
            }
        }
    }
    spec.cwd = job.cwd.clone().map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
    spec.collect_dir = job.collect_dir;
    spec.collect_paths = job.collect_paths.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    if spec.script.is_none() && spec.send.is_none() && spec.collect_paths.is_empty() {
        return Err("할 일이 없습니다. 보낼 파일, 실행할 명령, 가져올 파일 중 하나는 있어야 합니다.".into());
    }
    let combined = sha(hashes.join(",").as_bytes());
    Ok((spec, combined[..12].to_string()))
}

fn what_it_does(spec: &BatchSpec) -> String {
    let mut p = Vec::new();
    if let Some(s) = &spec.send {
        p.push(format!("파일 {}개 보내기", s.files.len()));
    }
    if spec.script.is_some() {
        p.push("명령 실행".to_string());
    }
    if spec.collect_dir || !spec.collect_paths.is_empty() {
        p.push("파일 가져오기".to_string());
    }
    p.join(" · ")
}

fn emit_result(app: &AppHandle, id: &str, r: &ServerResult) {
    let _ = app.emit("batch-progress", serde_json::json!({ "batch_id": id, "result": r }));
}

fn set_result(app: &AppHandle, b: &Batch, id: &str, r: ServerResult) {
    {
        let mut g = b.results.lock().unwrap_or_else(|x| x.into_inner());
        if let Some(slot) = g.iter_mut().find(|x| x.server_id == r.server_id) {
            *slot = r.clone();
        }
    }
    emit_result(app, id, &r);
}

#[allow(clippy::too_many_arguments)]
async fn run_one(app: AppHandle, svc: Arc<Service>, batch_id: String, b: Arc<Batch>, server_id: String, spec: BatchSpec, typed: Option<String>, run_id: String, folder: String, script_hash: String) {
    let started = std::time::Instant::now();
    let name = b.job_servers.iter().find(|s| s.0 == server_id).map(|s| s.1.clone()).unwrap_or_default();
    let mut r = ServerResult { server_id: server_id.clone(), name: name.clone(), state: "running".into(), ..Default::default() };
    set_result(&app, &b, &batch_id, r.clone());
    let target = svc.terminal_target(&server_id);
    // fetched files are written here as they arrive
    let own = b.dir.as_ref().map(|d| d.join(&folder));
    let out = match target {
        Err(x) => Err(x.to_string()),
        Ok((server, key, via)) => {
            let sudo = if spec.admin { pick_sudo(&svc, &server_id, &key, typed, true) } else { zeroize::Zeroizing::new(None) };
            ess_ssh::batch_run(&server, &key, &via, sudo.as_deref(), &spec, &run_id, own.as_deref(), ess_ssh::Timeouts::default()).await.map_err(|x| x.to_string())
        }
    };
    r.secs = started.elapsed().as_secs();
    match out {
        Err(m) => {
            r.state = "error".into();
            r.message = m;
        }
        Ok(mut o) => {
            // what is kept in memory per server is capped (the whole text of 500 servers would be a lot)
            if o.output.len() > KEEP_OUTPUT {
                let mut cut = KEEP_OUTPUT;
                while !o.output.is_char_boundary(cut) {
                    cut -= 1;
                }
                o.output.truncate(cut);
                o.output_cut = true;
            }
            r.code = o.code;
            r.timed_out = o.timed_out;
            r.incomplete = o.incomplete;
            r.output_cut = o.output_cut;
            r.output_lines = o.output.lines().count();
            r.output_head = o.output.chars().take(HEAD_CHARS).collect();
            r.output_hash = if o.output.is_empty() { String::new() } else { sha(o.output.as_bytes())[..16].to_string() };
            r.left_out = o.skipped.clone();
            r.put = o.put.clone();
            r.message = o.problem.clone().unwrap_or_default();
            r.fetched = o.fetched.iter().map(|f| FileRow { name: f.name.clone(), size: f.size, saved: f.saved }).collect();
            r.state = if o.problem.is_some() {
                "error"
            } else if o.timed_out || matches!(o.code, Some(c) if c != 0) || o.incomplete || o.put.iter().any(|p| p.state == "failed") {
                "failed"
            } else {
                "ok"
            }
            .into();
            if let Some(d) = &b.dir {
                if !o.output.is_empty() {
                    let _ = std::fs::create_dir_all(d.join(&folder));
                    let _ = std::fs::write(d.join(&folder).join("출력.txt"), o.output.as_bytes());
                }
            }
            b.outputs.lock().unwrap_or_else(|x| x.into_inner()).insert(server_id.clone(), o.output);
        }
    }
    let line = format!(
        "일괄 작업 — {} · {} (스크립트 SHA-256 {}…, 가져온 파일 {}개 {} 바이트)",
        what_it_does(&spec),
        match r.state.as_str() { "ok" => "성공", "failed" => "실패", _ => "실행하지 못함" },
        script_hash,
        r.fetched.len(),
        r.fetched.iter().map(|f| f.size).sum::<u64>()
    );
    svc.activity("check", &line, Some(&server_id));
    set_result(&app, &b, &batch_id, r);
}

// ---- 일괄 회전 -----------------------------------------------------------------------------------------------------

/// What can be rotated on these servers (passwords of registered accounts, keys), with the day each was last changed.
#[tauri::command]
pub async fn rotate_items(state: State<'_, AppState>, servers: Vec<String>) -> R<Vec<crate::service::RotateItem>> {
    let svc = state.svc.clone();
    crate::blocking(move || svc.rotation_items(&servers)).await
}

/// Only one login-key rotation at a time (the vault is locked while one runs).
static KEY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn rotate_summary(items: &[crate::service::RotateItem]) -> String {
    let (k, p) = (items.iter().filter(|i| i.kind == "key").count(), items.iter().filter(|i| i.kind == "password").count());
    let servers: HashSet<&str> = items.iter().map(|i| i.server_id.as_str()).collect();
    format!("일괄 회전 — 키 {k}개 · 비밀번호 {p}개 · 서버 {}대", servers.len())
}

/// Rotate one item; returns (ok, detail).
async fn rotate_one_item(svc: &Arc<Service>, it: &crate::service::RotateItem, sudo: Option<&str>) -> (bool, String) {
    match (it.kind.as_str(), it.account_id.as_deref()) {
        ("password", Some(aid)) => match crate::account_password_flow(svc, &it.server_id, aid, None, sudo).await {
            Ok(r) => (r.outcome == "applied", r.detail),
            Err(m) => (false, m),
        },
        ("key", Some(aid)) => match crate::account_key_flow(svc, &it.server_id, aid, sudo).await {
            Ok((ok, _, d)) => (ok, d),
            Err(m) => (false, m),
        },
        ("key", None) => {
            // the key ESS logs in with: a brand-new key for this server only
            let Some(old) = svc.with_server_key(&it.server_id) else { return (false, "이 서버의 접속 키를 찾지 못했습니다.".into()) };
            let _g = KEY_LOCK.lock().await;
            let (s2, sid) = (svc.clone(), it.server_id.clone());
            let r = crate::blocking(move || s2.rotate(&old, None, Some(vec![sid]), 1, ess_ssh::Timeouts::default(), |_, _| {})).await;
            match r {
                Ok(rep) => match rep.servers.first().map(|x| &x.outcome) {
                    Some(ess_core::rotate::Outcome::Rotated) => (true, "새 키를 만들어 서버에 넣고, 새 키로 로그인되는 것을 확인한 뒤 옛 키를 지웠습니다.".into()),
                    Some(ess_core::rotate::Outcome::RotatedOldKeyStillAuthorized { error }) => (true, format!("새 키로 바뀌었습니다. 다만 옛 키를 서버에서 지우지 못했습니다: {error}")),
                    Some(ess_core::rotate::Outcome::Failed { error, cleaned_up, .. }) => (false, format!("{error} (옛 키는 그대로입니다{})", if *cleaned_up { "" } else { " — 서버에 새 키가 남았을 수 있습니다" })),
                    _ => (false, "건너뛰었습니다.".into()),
                },
                Err(m) => (false, m),
            }
        }
        _ => (false, "이 항목은 회전할 수 없습니다.".into()),
    }
}

/// Start rotating the chosen items (ids from `rotate_items`). Items of one server run one after the other (the login key
/// last); servers run a few at a time. With `canary` the first server goes alone and the page asks before the rest.
#[tauri::command]
pub async fn rotate_batch_start(app: AppHandle, state: State<'_, AppState>, servers: Vec<String>, keys: Vec<String>, sudo_password: Option<String>, canary: bool, stop_on_fail: bool) -> R<String> {
    if keys.is_empty() {
        return Err("회전할 항목을 하나 이상 고르세요.".into());
    }
    if servers.len() > MAX_SERVERS {
        return Err(format!("한 번에 {MAX_SERVERS}대까지 할 수 있습니다."));
    }
    if servers.iter().any(|id| id.starts_with(crate::service::ORG_CONN_PREFIX)) {
        return Err("조직 접속으로 연 서버에는 쓸 수 없습니다.".into());
    }
    let svc = state.svc.clone();
    let all = { let (s, v) = (svc.clone(), servers.clone()); crate::blocking(move || s.rotation_items(&v)).await? };
    let want: HashSet<&String> = keys.iter().collect();
    let mut items: Vec<crate::service::RotateItem> = all.into_iter().filter(|i| want.contains(&i.key)).collect();
    if let Some(bad) = items.iter().find(|i| !i.eligible) {
        return Err(format!("{} · {}: {}", bad.server_name, bad.account, bad.why));
    }
    if items.is_empty() {
        return Err("고른 항목을 찾지 못했습니다. 목록을 다시 불러오세요.".into());
    }
    // login key last on each server
    items.sort_by_key(|i| (i.server_name.clone(), i.kind == "key" && i.account_id.is_none(), i.account.clone()));
    let name_of = |i: &crate::service::RotateItem| format!("{} · {} ({})", i.server_name, i.account, if i.kind == "key" { "키" } else { "비밀번호" });
    let rows: Vec<(String, String)> = items.iter().map(|i| (i.key.clone(), name_of(i))).collect();
    let id = new_id("r");
    let summary = rotate_summary(&items);
    let batch = Arc::new(Batch {
        results: Mutex::new(rows.iter().map(|(i, n)| ServerResult { server_id: i.clone(), name: n.clone(), state: "waiting".into(), ..Default::default() }).collect()),
        job_servers: rows.clone(),
        outputs: Mutex::new(HashMap::new()),
        stop: AtomicBool::new(false),
        decision: AtomicU8::new(0),
        wake: tokio::sync::Notify::new(),
        dir: None,
        summary: summary.clone(),
        finished: AtomicBool::new(false),
    });
    batches().insert(id.clone(), batch.clone());
    svc.activity("key", &format!("일괄 작업 시작 — {summary}"), None);

    // group by server, in order
    let mut groups: Vec<(String, Vec<crate::service::RotateItem>)> = Vec::new();
    for it in items {
        match groups.iter_mut().find(|g| g.0 == it.server_id) {
            Some(g) => g.1.push(it),
            None => groups.push((it.server_id.clone(), vec![it])),
        }
    }
    let typed = sudo_password.filter(|p| !p.is_empty());
    let canary = canary && groups.len() > 1;
    let (app2, bid) = (app.clone(), id.clone());
    tauri::async_runtime::spawn(async move {
        let failed = Arc::new(AtomicBool::new(false));
        let run_group = {
            let (app, svc, batch, bid, typed, failed) = (app2.clone(), svc.clone(), batch.clone(), bid.clone(), typed.clone(), failed.clone());
            move |group: Vec<crate::service::RotateItem>| {
                let (app, svc, batch, bid, typed, failed) = (app.clone(), svc.clone(), batch.clone(), bid.clone(), typed.clone(), failed.clone());
                async move {
                    let mut stop_here = false;
                    for it in group {
                        let name = batch.job_servers.iter().find(|s| s.0 == it.key).map(|s| s.1.clone()).unwrap_or_default();
                        if batch.stop.load(Ordering::SeqCst) {
                            return;
                        }
                        if stop_here || (stop_on_fail && failed.load(Ordering::SeqCst)) {
                            set_result(&app, &batch, &bid, ServerResult { server_id: it.key.clone(), name, state: "skipped".into(), message: "앞선 항목에서 실패해 건너뛰었습니다.".into(), ..Default::default() });
                            continue;
                        }
                        set_result(&app, &batch, &bid, ServerResult { server_id: it.key.clone(), name: name.clone(), state: "running".into(), ..Default::default() });
                        let t0 = std::time::Instant::now();
                        let (ok, detail) = rotate_one_item(&svc, &it, typed.as_deref()).await;
                        batch.outputs.lock().unwrap_or_else(|x| x.into_inner()).insert(it.key.clone(), detail.clone());
                        svc.activity("key", &format!("일괄 회전 — {} · {} ({}) · {}", it.server_name, it.account, if it.kind == "key" { "키" } else { "비밀번호" }, if ok { "성공" } else { "실패" }), Some(&it.server_id));
                        set_result(&app, &batch, &bid, ServerResult { server_id: it.key.clone(), name, state: if ok { "ok" } else { "failed" }.into(), message: detail.chars().take(400).collect(), output_head: detail.chars().take(HEAD_CHARS).collect(), secs: t0.elapsed().as_secs(), ..Default::default() });
                        if !ok {
                            failed.store(true, Ordering::SeqCst);
                            stop_here = true;
                        }
                    }
                }
            }
        };
        let mut rest: &[(String, Vec<crate::service::RotateItem>)] = &groups;
        if canary {
            run_group(groups[0].1.clone()).await;
            rest = &groups[1..];
            let ok = groups[0].1.iter().all(|i| batch.results.lock().unwrap_or_else(|x| x.into_inner()).iter().any(|r| r.server_id == i.key && r.state == "ok"));
            let _ = app2.emit("batch-canary", serde_json::json!({ "batch_id": bid, "ok": ok }));
            while batch.decision.load(Ordering::SeqCst) == 0 && !batch.stop.load(Ordering::SeqCst) {
                batch.wake.notified().await;
            }
            if batch.decision.load(Ordering::SeqCst) == 2 {
                batch.stop.store(true, Ordering::SeqCst);
            }
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
        let mut joins = Vec::new();
        for (_, group) in rest {
            if batch.stop.load(Ordering::SeqCst) {
                break;
            }
            let (sem3, run) = (sem.clone(), run_group.clone());
            let g = group.clone();
            joins.push(tauri::async_runtime::spawn(async move {
                let Ok(_p) = sem3.acquire_owned().await else { return };
                run(g).await;
            }));
        }
        for h in joins {
            let _ = h.await;
        }
        let stopped = batch.stop.load(Ordering::SeqCst);
        let leftovers: Vec<ServerResult> = {
            let g = batch.results.lock().unwrap_or_else(|x| x.into_inner());
            g.iter().filter(|r| r.state == "waiting" || r.state == "running").cloned().collect()
        };
        for mut r in leftovers {
            r.state = "stopped".into();
            r.message = if stopped { "중지했습니다. (이미 서버에서 시작된 작업은 끝까지 진행됩니다.)".into() } else { "끝나지 않았습니다.".into() };
            set_result(&app2, &batch, &bid, r);
        }
        batch.finished.store(true, Ordering::SeqCst);
        let (ok, total) = {
            let g = batch.results.lock().unwrap_or_else(|x| x.into_inner());
            (g.iter().filter(|r| r.state == "ok").count(), g.len())
        };
        svc.activity("key", &format!("일괄 작업 끝 — {} · 성공 {ok}/{total}{}", batch.summary, if stopped { " (중지됨)" } else { "" }), None);
        let _ = app2.emit("batch-finished", serde_json::json!({ "batch_id": bid, "stopped": stopped }));
    });
    Ok(id)
}

/// One server's answer to "can ESS log in?".
#[derive(Serialize)]
pub struct LoginCheckRow {
    server_id: String,
    name: String,
    /// The account ESS logs in with.
    user: String,
    ok: bool,
    /// Why not, in plain words (empty when it worked).
    reason: String,
}

/// Before a job starts: try to log in to every chosen server once (a few at a time). Every server is tried even when
/// an earlier one fails; the page decides what to do with the answers (it starts nothing when one failed).
#[tauri::command]
pub async fn batch_precheck(state: State<'_, AppState>, servers: Vec<String>) -> R<Vec<LoginCheckRow>> {
    if servers.is_empty() {
        return Err("서버를 하나 이상 고르세요.".into());
    }
    if servers.len() > MAX_SERVERS {
        return Err(format!("한 번에 {MAX_SERVERS}대까지 할 수 있습니다."));
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut seen = HashSet::new();
    let mut joins = Vec::new();
    for id in servers {
        if !seen.insert(id.clone()) {
            continue;
        }
        let svc = state.svc.clone();
        let sem = sem.clone();
        joins.push(tauri::async_runtime::spawn(async move {
            let _permit = sem.acquire_owned().await;
            match svc.terminal_target(&id) {
                Err(x) => LoginCheckRow { server_id: id, name: String::new(), user: String::new(), ok: false, reason: x.to_string() },
                Ok((server, key, via)) => {
                    let r = ess_ssh::check_login(&server, &key, &via, ess_ssh::Timeouts::default()).await;
                    LoginCheckRow { server_id: id, name: server.name.clone(), user: server.user.clone(), ok: r.is_ok(), reason: r.err().unwrap_or_default() }
                }
            }
        }));
    }
    let mut rows = Vec::new();
    for j in joins {
        if let Ok(r) = j.await {
            rows.push(r);
        }
    }
    let bad = rows.iter().filter(|r| !r.ok).count();
    state.svc.activity("check", &format!("일괄 작업 — 접속 확인 {}대 중 {}대 실패", rows.len(), bad), None);
    Ok(rows)
}

/// Start a job. Returns `None` when a folder had to be chosen for the fetched files and the dialog was closed.
#[tauri::command]
pub async fn batch_start(app: AppHandle, state: State<'_, AppState>, job: JobIn, reuse_dir: bool) -> R<Option<String>> {
    if job.servers.is_empty() {
        return Err("서버를 하나 이상 고르세요.".into());
    }
    if job.servers.len() > MAX_SERVERS {
        return Err(format!("한 번에 {MAX_SERVERS}대까지 할 수 있습니다."));
    }
    if !stamp_ok(&job.stamp) {
        return Err("시각 표기가 올바르지 않습니다.".into());
    }
    let (spec, script_hash) = build_spec(&job)?;
    // every server must exist before anything starts
    let mut servers = Vec::new();
    let mut seen = HashSet::new();
    for id in &job.servers {
        if !seen.insert(id.clone()) {
            continue;
        }
        // an organization's session recording must not be bypassed by a bulk command: org connections are not allowed here
        if id.starts_with(crate::service::ORG_CONN_PREFIX) {
            return Err("조직 접속으로 연 서버에는 일괄 작업을 쓸 수 없습니다. (조직의 세션 기록을 거치지 않는 접속이 되기 때문입니다.)".into());
        }
        let (s, _, _) = state.svc.terminal_target(id).map_err(e)?;
        servers.push((id.clone(), s.name));
    }
    // files to bring back need a place on this PC
    let wants_files = spec.collect_dir || !spec.collect_paths.is_empty();
    let dir = if wants_files {
        let base = match state.svc.download_dir().filter(|_| reuse_dir) {
            Some(d) => d,
            None => {
                let app2 = app.clone();
                let picked = tauri::async_runtime::spawn_blocking(move || app2.dialog().file().set_title("가져온 파일을 저장할 폴더").blocking_pick_folder())
                    .await
                    .map_err(|x| x.to_string())?;
                match picked.and_then(|p| p.into_path().ok()) {
                    Some(p) => p,
                    None => return Ok(None),
                }
            }
        };
        state.svc.set_download_dir(base.clone());
        let d = base.join("일괄실행").join(&job.stamp);
        std::fs::create_dir_all(&d).map_err(|x| format!("저장 폴더를 만들지 못했습니다: {x}"))?;
        Some(d)
    } else {
        None
    };
    let id = new_id("b");
    let summary = what_it_does(&spec);
    let batch = Arc::new(Batch {
        results: Mutex::new(servers.iter().map(|(i, n)| ServerResult { server_id: i.clone(), name: n.clone(), state: "waiting".into(), ..Default::default() }).collect()),
        job_servers: servers.clone(),
        outputs: Mutex::new(HashMap::new()),
        stop: AtomicBool::new(false),
        decision: AtomicU8::new(0),
        wake: tokio::sync::Notify::new(),
        dir: dir.clone(),
        summary: summary.clone(),
        finished: AtomicBool::new(false),
    });
    batches().insert(id.clone(), batch.clone());
    // the files that were chosen are in the job now
    {
        let mut st = staged();
        let all: Vec<String> = job.script_id.iter().chain(job.helper_ids.iter()).chain(job.send.iter().flat_map(|s| s.file_ids.iter())).cloned().collect();
        for i in all {
            st.remove(&i);
        }
    }
    state.svc.activity("check", &format!("일괄 작업 시작 — {summary} · 서버 {}대 (스크립트 SHA-256 {script_hash}…)", servers.len()), None);

    // one folder per server, named `name-address`
    let labels: Vec<(String, String)> = servers
        .iter()
        .map(|(id, name)| {
            let host = state.svc.terminal_target(id).map(|(s, _, _)| s.host).unwrap_or_default();
            (id.clone(), if host.is_empty() || host == *name { name.clone() } else { format!("{name}-{host}") })
        })
        .collect();
    let folders = folder_names(&labels);
    let st = state.svc.clone();
    let app2 = app.clone();
    let bid = id.clone();
    let typed = job.sudo_password.clone().filter(|p| !p.is_empty());
    let canary = job.canary && servers.len() > 1;
    let stop_on_fail = job.stop_on_fail;
    tauri::async_runtime::spawn(async move {
        let run_id = format!("{:08x}", u32::from_le_bytes({ let mut x = [0u8; 4]; getrandom_fill(&mut x); x }));
        let order: Vec<String> = servers.iter().map(|s| s.0.clone()).collect();
        let failed = Arc::new(AtomicBool::new(false));
        let mut rest: &[String] = &order;
        if canary {
            let first = order[0].clone();
            run_one(app2.clone(), st.clone(), bid.clone(), batch.clone(), first.clone(), spec.clone(), typed.clone(), run_id.clone(), folders[&first].clone(), script_hash.clone()).await;
            rest = &order[1..];
            let ok = batch.results.lock().unwrap_or_else(|x| x.into_inner()).iter().find(|r| r.server_id == first).map(|r| r.state == "ok").unwrap_or(false);
            let _ = app2.emit("batch-canary", serde_json::json!({ "batch_id": bid, "ok": ok }));
            while batch.decision.load(Ordering::SeqCst) == 0 && !batch.stop.load(Ordering::SeqCst) {
                batch.wake.notified().await;
            }
            if batch.decision.load(Ordering::SeqCst) == 2 {
                batch.stop.store(true, Ordering::SeqCst);
            }
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
        let mut joins = Vec::new();
        for sid in rest {
            if batch.stop.load(Ordering::SeqCst) {
                break;
            }
            let (app3, st3, b3, bid3, spec3, typed3, run3, sem3, failed3, hash3) = (app2.clone(), st.clone(), batch.clone(), bid.clone(), spec.clone(), typed.clone(), run_id.clone(), sem.clone(), failed.clone(), script_hash.clone());
            let (sid3, folder3) = (sid.clone(), folders[sid].clone());
            let h = tauri::async_runtime::spawn(async move {
                let Ok(_permit) = sem3.acquire_owned().await else { return };
                if b3.stop.load(Ordering::SeqCst) {
                    return;
                }
                if stop_on_fail && failed3.load(Ordering::SeqCst) {
                    let name = b3.job_servers.iter().find(|s| s.0 == sid3).map(|s| s.1.clone()).unwrap_or_default();
                    set_result(&app3, &b3, &bid3, ServerResult { server_id: sid3, name, state: "skipped".into(), message: "앞선 서버에서 실패해 건너뛰었습니다.".into(), ..Default::default() });
                    return;
                }
                run_one(app3.clone(), st3, bid3, b3.clone(), sid3.clone(), spec3, typed3, run3, folder3, hash3).await;
                let bad = b3.results.lock().unwrap_or_else(|x| x.into_inner()).iter().find(|r| r.server_id == sid3).map(|r| r.state != "ok").unwrap_or(false);
                if bad {
                    failed3.store(true, Ordering::SeqCst);
                }
            });
            joins.push(h);
        }
        // "stop" aborts the servers that are still running (a handle can only be awaited once, so the abort handles are
        // taken first and a small watcher uses them)
        let aborts: Vec<_> = joins.iter().filter_map(|h| match h { tauri::async_runtime::JoinHandle::Tokio(t) => Some(t.abort_handle()), #[allow(unreachable_patterns)] _ => None }).collect();
        let stopper = batch.clone();
        let stop_watch = tauri::async_runtime::spawn(async move {
            while !stopper.stop.load(Ordering::SeqCst) && !stopper.finished.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            if stopper.stop.load(Ordering::SeqCst) {
                for a in aborts {
                    a.abort();
                }
            }
        });
        for h in joins {
            let _ = h.await;
        }
        // whatever did not finish was stopped
        let stopped = batch.stop.load(Ordering::SeqCst);
        let leftovers: Vec<ServerResult> = {
            let g = batch.results.lock().unwrap_or_else(|x| x.into_inner());
            g.iter().filter(|r| r.state == "waiting" || r.state == "running").cloned().collect()
        };
        for mut r in leftovers {
            r.state = "stopped".into();
            r.message = if stopped { "중지했습니다. (이미 서버에서 시작된 작업은 계속될 수 있습니다.)".into() } else { "끝나지 않았습니다.".into() };
            set_result(&app2, &batch, &bid, r);
        }
        batch.finished.store(true, Ordering::SeqCst);
        stop_watch.abort();
        if let Some(d) = &batch.dir {
            let _ = std::fs::write(d.join("일괄실행-요약.csv"), csv_of(&batch));
        }
        let (ok, total) = {
            let g = batch.results.lock().unwrap_or_else(|x| x.into_inner());
            (g.iter().filter(|r| r.state == "ok").count(), g.len())
        };
        st.activity("check", &format!("일괄 작업 끝 — {} · 성공 {ok}/{total}대{}", batch.summary, if stopped { " (중지됨)" } else { "" }), None);
        let _ = app2.emit("batch-finished", serde_json::json!({ "batch_id": bid, "stopped": stopped }));
    });
    Ok(Some(id))
}

fn q(s: &str) -> String {
    // a cell that a spreadsheet would run as a formula is made plain text
    let mut t = s.replace('"', "\"\"");
    if t.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        t.insert(0, '\'');
    }
    format!("\"{t}\"")
}

fn csv_of(b: &Batch) -> String {
    let mut out = String::from("\u{feff}서버,상태,종료코드,걸린 시간(초),가져온 파일,출력 첫 줄,메시지\r\n");
    let outs = b.outputs.lock().unwrap_or_else(|x| x.into_inner());
    for r in b.results.lock().unwrap_or_else(|x| x.into_inner()).iter() {
        let state = match r.state.as_str() {
            "ok" => "성공",
            "failed" => "실패",
            "error" => "실행하지 못함",
            "skipped" => "건너뜀",
            "stopped" => "중지됨",
            _ => "대기",
        };
        let first = outs.get(&r.server_id).and_then(|o| o.lines().find(|l| !l.trim().is_empty())).unwrap_or("");
        let first: String = first.chars().take(200).collect();
        out.push_str(&format!("{},{},{},{},{},{},{}\r\n", q(&r.name), state, r.code.map(|c| c.to_string()).unwrap_or_default(), r.secs, r.fetched.len(), q(&first), q(&r.message)));
    }
    out
}

#[derive(Serialize)]
pub struct Snapshot {
    results: Vec<ServerResult>,
    finished: bool,
    folder: Option<String>,
    summary: String,
}

/// Where a job stands (for a page that was closed and opened again).
#[tauri::command]
pub fn batch_state(batch_id: String) -> R<Snapshot> {
    let b = get(&batch_id)?;
    let results = b.results.lock().unwrap_or_else(|x| x.into_inner()).clone();
    Ok(Snapshot { results, finished: b.finished.load(Ordering::SeqCst), folder: b.dir.as_ref().map(|d| d.display().to_string()), summary: b.summary.clone() })
}

/// The whole output of one server.
#[tauri::command]
pub fn batch_output(batch_id: String, server_id: String) -> R<String> {
    let b = get(&batch_id)?;
    let g = b.outputs.lock().unwrap_or_else(|x| x.into_inner());
    Ok(g.get(&server_id).cloned().unwrap_or_default())
}

/// After the first server: go on with the others (`go`) or stop.
#[tauri::command]
pub fn batch_continue(batch_id: String, go: bool) -> R<()> {
    let b = get(&batch_id)?;
    b.decision.store(if go { 1 } else { 2 }, Ordering::SeqCst);
    b.wake.notify_waiters();
    b.wake.notify_one();
    Ok(())
}

#[tauri::command]
pub fn batch_stop(batch_id: String) -> R<()> {
    let b = get(&batch_id)?;
    b.stop.store(true, Ordering::SeqCst);
    b.wake.notify_waiters();
    b.wake.notify_one();
    Ok(())
}

/// Save the result table as CSV (the user chooses where). Returns whether a file was written.
#[tauri::command]
pub async fn batch_export_csv(app: AppHandle, batch_id: String) -> R<bool> {
    let b = get(&batch_id)?;
    let csv = csv_of(&b);
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || app2.dialog().file().set_title("결과 저장").set_file_name("일괄작업-결과.csv").add_filter("CSV", &["csv"]).blocking_save_file())
        .await
        .map_err(|x| x.to_string())?;
    let Some(p) = picked.and_then(|p| p.into_path().ok()) else { return Ok(false) };
    std::fs::write(p, csv).map_err(|x| x.to_string())?;
    Ok(true)
}

/// Open the folder that holds the fetched files.
#[tauri::command]
pub fn batch_open_folder(batch_id: String) -> R<()> {
    let b = get(&batch_id)?;
    let d = b.dir.clone().ok_or("가져온 파일이 없습니다.")?;
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer");
        c.arg(&d);
        std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = { let mut c = std::process::Command::new("open"); c.arg(&d); c };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut cmd = { let mut c = std::process::Command::new("xdg-open"); c.arg(&d); c };
    cmd.spawn().map(|_| ()).map_err(|x| x.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_are_plain_and_never_repeat() {
        let s = vec![("1".to_string(), "web 01".to_string()), ("2".to_string(), "Web 01".to_string()), ("3".to_string(), "../../etc".to_string()), ("4".to_string(), "".to_string())];
        let m = folder_names(&s);
        let mut v: Vec<_> = m.values().map(|x| x.to_lowercase()).collect();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), 4, "{m:?}");
        assert!(m.values().all(|n| !n.contains("..") && !n.contains('/')), "{m:?}");
    }

    #[test]
    fn spreadsheet_formulas_in_a_cell_are_made_plain_text() {
        assert_eq!(q("=1+1"), "\"'=1+1\"");
        assert_eq!(q("a\"b"), "\"a\"\"b\"");
    }

    #[test]
    fn stamps_are_checked() {
        assert!(stamp_ok("20261219-041500"));
        assert!(!stamp_ok("../../x") && !stamp_ok("20261219041500x") && !stamp_ok(""));
    }

    #[test]
    fn a_windows_script_is_made_ready_for_sh() {
        assert_eq!(lf(b"a\r\nb\r\n"), b"a\nb\n");
    }
}
