//! Application logic, independent of Tauri so it can be unit-tested.
//!
//! The vault is held unlocked in memory only while the user is active: it is
//! dropped (and thereby zeroized) on manual lock or after the idle timeout.

use ess_core::keys::{generate_key, import_private_key};
use ess_core::model::{validate_authorized_options, Hop, KeyEntry, NewServer, Server, Settings};
use ess_core::rotate::{rotate_key, RotateOptions, RotationReport};
use ess_core::{Error, Forward, ForwardInput, Result, Vault};
use ess_ssh::{Browser, ForwardHandle, ForwardPhase, SshExecutor, TerminalHandle, Timeouts};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MIN_PASSWORD_LEN: usize = 8;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where the vault lives and how fresh the user's backup is.
#[derive(Debug, Serialize)]
pub struct VaultInfo {
    pub path: String,
    pub size: u64,
    /// When the vault file was last written (unix seconds).
    pub modified: u64,
    /// When a backup file was last made (unix seconds; 0 = never).
    pub last_backup_at: u64,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub exists: bool,
    pub unlocked: bool,
    /// The open vault is the temporary workspace of a member PC (nothing personal in it, nothing saved).
    pub workspace: bool,
}

/// Key metadata for the UI. Never contains the private key.
/// A saved AI conversation, as listed.
#[derive(Debug, Serialize)]
pub struct ChatInfo {
    pub id: String,
    pub title: String,
    pub updated: u64,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct KeyInfo {
    pub id: String,
    pub label: String,
    /// `key` or `password`.
    pub kind: ess_core::model::CredKind,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_openssh: String,
    pub created_at: u64,
    pub retired_at: Option<u64>,
    pub servers_using: usize,
    pub stale_on: usize,
    pub due_for_rotation: bool,
    /// Password entries: the rules a rotation follows, when the password was last changed, and whether a
    /// rotation was interrupted (a new password is waiting in the vault).
    pub policy: Option<ess_core::pwpolicy::PasswordPolicy>,
    pub changed_at: Option<u64>,
    pub rotation_pending: bool,
}

/// What a password rotation is about to do (see [`Service::password_rotation_start`]).
pub struct PasswordPlan {
    pub label: String,
    pub old: zeroize::Zeroizing<String>,
    pub new: zeroize::Zeroizing<String>,
    /// (server id, name) of every server that logs in with this entry.
    pub servers: Vec<(String, String)>,
    /// A new password from an interrupted rotation is being used again.
    pub resumed: bool,
}

/// What rotating a registered account's password is about to do (see [`Service::account_rotation_start`]).
pub struct AccountPlan {
    pub user: String,
    pub old: zeroize::Zeroizing<String>,
    pub new: zeroize::Zeroizing<String>,
    pub resumed: bool,
}

/// A registered account as the screen sees it: never the password.
#[derive(Debug, Serialize)]
pub struct AccountInfo {
    pub id: String,
    pub user: String,
    pub note: String,
    pub created_at: u64,
    pub changed_at: Option<u64>,
    pub policy: Option<ess_core::pwpolicy::PasswordPolicy>,
    pub due: bool,
    /// A new password from an interrupted rotation is waiting in the vault.
    pub pending: bool,
    /// The key this account logs in with (an entry of the vault's keys), if it has one of its own.
    pub key_id: Option<String>,
    /// The vault keeps a password for it (false = a key-only account that ESS registered without one).
    pub has_password: bool,
}

impl AccountInfo {
    fn of(a: &ess_core::ManagedAccount, now: u64) -> Self {
        Self { id: a.id.clone(), user: a.user.clone(), note: a.note.clone(), created_at: a.created_at, changed_at: a.changed_at, policy: a.policy, due: a.due(now), pending: a.next_password.is_some(), key_id: a.key_id.clone(), has_password: !a.password.expose().is_empty() }
    }
}

/// One thing 일괄 회전 can rotate: a server's login key, a registered account's password, or an account's own key.
#[derive(Debug, Serialize, Clone)]
pub struct RotateItem {
    /// Stable id of the item (`server|kind|account`).
    pub key: String,
    pub server_id: String,
    pub server_name: String,
    /// `key` or `password`.
    pub kind: String,
    pub account: String,
    pub account_id: Option<String>,
    /// The name of the key (kind `key`).
    pub label: String,
    /// When it was last changed (unix seconds).
    pub changed_at: u64,
    /// Older than the reminder period.
    pub due: bool,
    pub eligible: bool,
    /// Why it cannot be rotated (when not eligible).
    pub why: String,
}

/// A new key for an account, made and kept in the vault before the server learns about it.
pub struct AccountKeyPlan {
    pub user: String,
    pub new: KeyEntry,
    /// The public key line the account has now (to be taken out of its `authorized_keys`), if it has a key of its own.
    pub old_public: Option<String>,
}

fn account_password_ok(p: &str) -> Result<()> {
    if p.is_empty() || p.len() > 256 || p.contains(['\n', '\r', '\0']) {
        return Err(Error::Invalid("비밀번호가 비어 있거나, 너무 길거나, 줄바꿈이 들어 있습니다.".into()));
    }
    Ok(())
}

fn account_mut<'a>(d: &'a mut ess_core::VaultData, server_id: &str, account_id: &str) -> Result<&'a mut ess_core::ManagedAccount> {
    d.accounts.get_mut(server_id).and_then(|l| l.iter_mut().find(|a| a.id == account_id)).ok_or_else(|| Error::NotFound("account".into()))
}

/// Servers where ESS can answer a `sudo` password prompt: a separate kept password, or the login account is registered.
fn servers_with_sudo_password(d: &ess_core::VaultData) -> Vec<String> {
    let mut out: Vec<String> = d.sudo.keys().cloned().collect();
    for s in &d.servers {
        if !out.contains(&s.id) && account_secret(d, s).is_some() {
            out.push(s.id.clone());
        }
    }
    out
}

/// The password of the account a server is reached with, as far as the vault knows it: the one registered for that
/// account, else the login password of a server that signs in with a password.
fn account_secret<'a>(d: &'a ess_core::VaultData, s: &ess_core::model::Server) -> Option<&'a str> {
    let registered = d.accounts.get(&s.id).and_then(|l| l.iter().find(|a| a.user == s.user && !a.password.expose().is_empty())).map(|a| a.password.expose());
    registered.or_else(|| d.keys.iter().find(|k| k.id == s.key_id && k.is_password()).map(|k| k.private_openssh.expose()))
}

/// A separate per-server `sudo` password is dropped once the login account's own password changes (it would be stale);
/// so is a root password kept apart from the `root` account.
fn forget_separate_sudo(d: &mut ess_core::VaultData, server_id: &str, user: &str) {
    if d.server(server_id).map(|s| s.user == user).unwrap_or(false) {
        d.sudo.remove(server_id);
    }
    if user == ROOT {
        d.root.remove(server_id);
    }
}

const ROOT: &str = "root";

/// The root password of a server as far as the vault knows it: the one of its registered `root` account (one kept
/// apart, where that account cannot be registered, goes first).
fn root_secret<'a>(d: &'a ess_core::VaultData, server_id: &str) -> Option<&'a str> {
    let apart = d.root.get(server_id).map(|p| p.expose());
    apart.or_else(|| d.accounts.get(server_id).and_then(|l| l.iter().find(|a| a.user == ROOT && !a.password.expose().is_empty())).map(|a| a.password.expose()))
}

/// Keep a root password as the password of the server's `root` account, registering it when it is not yet. Where ESS
/// signs in as root with a password, that account is managed on the keys page: the value is kept apart.
fn keep_root_password(d: &mut ess_core::VaultData, server_id: &str, password: &str) -> Result<()> {
    let srv = d.server(server_id)?;
    let (login, key_id) = (srv.user.clone(), srv.key_id.clone());
    if login == ROOT && d.key(&key_id).map(|k| k.is_password()).unwrap_or(false) {
        d.root.insert(server_id.to_string(), ess_core::model::Secret::new(password));
        return Ok(());
    }
    d.root.remove(server_id);
    let list = d.accounts.entry(server_id.to_string()).or_default();
    match list.iter_mut().find(|a| a.user == ROOT) {
        Some(a) => {
            if a.password.expose() != password {
                a.password = ess_core::model::Secret::new(password);
                a.next_password = None;
            }
        }
        None => list.push(ess_core::ManagedAccount {
            id: ess_core::model::new_id(),
            user: ROOT.to_string(),
            note: String::new(),
            created_at: now(),
            changed_at: None,
            policy: None,
            password: ess_core::model::Secret::new(password),
            next_password: None,
            key_id: None,
        }),
    }
    Ok(())
}

/// Forget a server's root password. A registration that holds something else (a key, a note, rules) stays without one.
fn forget_root_password(d: &mut ess_core::VaultData, server_id: &str) -> Result<()> {
    d.root.remove(server_id);
    let Some(list) = d.accounts.get_mut(server_id) else { return Ok(()) };
    let Some(i) = list.iter().position(|a| a.user == ROOT) else { return Ok(()) };
    if list[i].next_password.is_some() {
        return Err(Error::Invalid("root 계정의 비밀번호 회전이 끝나지 않았습니다. 계정 관리에서 마친 뒤에 지워 주세요.".into()));
    }
    if list[i].key_id.is_none() && list[i].note.is_empty() && list[i].policy.is_none() {
        list.remove(i);
    } else {
        list[i].password = ess_core::model::Secret::new("");
    }
    if list.is_empty() {
        d.accounts.remove(server_id);
    }
    Ok(())
}

/// Delete a vault key nothing uses any more (no server, no account, not kept as a stale authorization).
fn drop_key_if_unused(d: &mut ess_core::VaultData, key_id: &str) {
    let used = d.servers.iter().any(|s| s.key_id == key_id || s.stale_key_ids.iter().any(|x| x == key_id)) || d.account_uses_key(key_id);
    if !used {
        d.keys.retain(|k| k.id != key_id);
    }
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub servers: Vec<Server>,
    /// Ids of servers whose `sudo` password is stored (the password itself never leaves the vault).
    pub sudo_servers: Vec<String>,
    /// Ids of servers whose root password is stored.
    pub root_servers: Vec<String>,
    pub keys: Vec<KeyInfo>,
    pub settings: Settings,
    /// 커스텀 명령어, in the order shown.
    pub commands: Vec<ess_core::CustomCommand>,
    /// 스위치: console devices reached through a serial port (never SSH servers).
    pub consoles: Vec<ess_core::Console>,
    /// 원격 데스크톱: Windows machines opened with mstsc (the password never leaves the vault).
    pub rdp: Vec<ess_core::RdpInfo>,
    /// 샌드박스: throw-away Linux systems on this PC (each also appears in `servers`).
    pub sandboxes: Vec<ess_core::Sandbox>,
    /// Member-only mode: this is the temporary workspace, not the personal vault.
    pub workspace: bool,
}

#[derive(Debug, Deserialize)]
pub struct ServerInput {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key_id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub authorized_options: Option<String>,
    #[serde(default)]
    pub note: String,
    /// Id of the jump host this server is reached through (`None` = direct).
    #[serde(default)]
    pub via: Option<String>,
    /// Marked as a jump host that is rarely logged into directly.
    #[serde(default)]
    pub jump_only: bool,
    /// Record this server's terminals (세션 기록), encrypted.
    #[serde(default)]
    pub session_log: bool,
    /// "" = automatic, "none", or a colour name (see `ess_core::model::SERVER_COLORS`).
    #[serde(default)]
    pub color: String,
    /// "계정 없이 연결": no account or key is stored (the login is typed each time a terminal opens).
    #[serde(default)]
    pub ask_login: bool,
}

/// A switched-on port forward. Memory only: it ends with the vault lock and with the app.
struct ActiveForward {
    server_id: String,
    name: String,
    local_port: u16,
    handle: ForwardHandle,
}

/// How a forward looks to the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardState {
    /// Being switched on (connecting).
    Starting,
    Running,
    /// The connection broke; `detail` says why.
    Dropped,
}

/// The live state of one saved forward that is switched on (or being switched on).
#[derive(Debug, Clone, Serialize)]
pub struct ForwardStatus {
    pub server_id: String,
    pub forward_id: String,
    pub state: ForwardState,
    pub detail: String,
    pub last_error: Option<String>,
    pub active: usize,
    pub total: u64,
}

struct Inner {
    vault: Option<Vault>,
    last_activity: Instant,
    rotating: bool,
    /// A backup file the user picked, read into memory but not opened yet (the page never names a path).
    backup_file: Option<Vec<u8>>,
    /// The same file once opened with its password, waiting for the user to confirm loading it.
    backup_open: Option<ess_core::backup::Backup>,
    /// Windows locked the screen or went to sleep: lock as soon as nothing (a transfer, a rotation) is in the way.
    lock_requested: bool,
    /// Member PC: the organization requires an idle lock of at most this many seconds (the PC's own setting can only be shorter).
    org_idle_cap: Option<u64>,
}

/// The idle time that really applies: the PC's own setting (0 = never), shortened to the organization's requirement.
fn effective_idle_secs(own: u64, org_cap: Option<u64>) -> u64 {
    match org_cap {
        Some(c) if c > 0 => if own == 0 { c } else { own.min(c) },
        _ => own,
    }
}

pub struct Service {
    path: PathBuf,
    inner: Mutex<Inner>,
    terminals: tokio::sync::Mutex<HashMap<String, TerminalHandle>>,
    /// Open folder panels (one SFTP connection each): id -> browser.
    browsers: tokio::sync::Mutex<HashMap<String, Arc<Browser>>>,
    /// Which server each open folder panel belongs to (for the ESS 로그).
    browser_servers: Mutex<HashMap<String, String>>,
    /// The local folder the user last picked for a download, so "overwrite and retry" does not
    /// have to ask again (the UI never supplies a local path for downloads).
    last_download_dir: Mutex<Option<PathBuf>>,
    /// The folder the "내 PC" panel listed last. Transfers started from that panel may only name files
    /// in it (or a plain folder directly inside it): the page never supplies other local paths.
    local_panel_dir: Mutex<Option<String>>,
    /// Running file transfers: id -> cancel flag.
    transfers: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Servers on which the user switched on "the AI may run commands". Memory only: gone when
    /// the vault locks and when the app quits.
    ai_exec: Mutex<std::collections::HashSet<String>>,
    /// Switched-on port forwards: forward id -> forward. Memory only.
    forwards: tokio::sync::Mutex<HashMap<String, ActiveForward>>,
    /// Forwards that are connecting right now: forward id -> (local port, server id, name). Kept apart
    /// from `forwards` so a status poll never waits for a slow connection.
    forwards_starting: Mutex<HashMap<String, (u16, String, String)>>,
    /// Servers reached through an organization login (a short-lived certificate): id (`org:…`) -> server and
    /// credential. Memory only and never part of the vault: it empties when the vault locks.
    org_conns: Mutex<HashMap<String, (Server, KeyEntry)>>,
    /// The servers an organization login may reach, shown in the server list before any certificate exists
    /// (memory only). Connecting asks the host for a certificate first.
    org_listed: Mutex<Vec<Server>>,
    /// Asked for every login to a server of the vault: for a server the organization locked, the vault's own key
    /// no longer gets in, so the host's login goes through the organization's account instead (user and credential).
    login_hook: Mutex<Option<LoginHook>>,
    /// Asked only when a terminal is opened (a person's action, not a poll): the organization account for a server
    /// that has one even though the server is not locked. The vault's own entry stays as the way back.
    session_hook: Mutex<Option<LoginHook>>,
}

/// What [`Service::set_login_hook`] takes: vault server id -> (user name, credential) to log in with instead.
pub type LoginHook = Arc<dyn Fn(&str) -> Option<(String, KeyEntry)> + Send + Sync>;

/// The prefix of a server id that comes from an organization login rather than from the vault.
pub const ORG_CONN_PREFIX: &str = "org:";

#[cfg(all(feature = "host", feature = "member"))]
compile_error!("build one edition at a time: the `host` and `member` features exclude each other");

/// Which product this build is (see docs/EDITIONS.md).
pub const EDITION: &str = if cfg!(feature = "member") {
    "member"
} else if cfg!(feature = "host") {
    "host"
} else {
    "personal"
};

/// The organization client has no personal vault: nothing is created, opened or restored from disk.
pub const MEMBER_EDITION: bool = cfg!(feature = "member");

fn no_personal_vault() -> Result<()> {
    if MEMBER_EDITION {
        return Err(Error::Invalid("이 제품(조직 구성원용)에는 개인 금고가 없습니다. 조직에 로그인해서 사용하세요.".into()));
    }
    Ok(())
}

fn check_new_password(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD_LEN {
        return Err(Error::Invalid(format!("master password must be at least {MIN_PASSWORD_LEN} characters")));
    }
    Ok(())
}

impl Service {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            inner: Mutex::new(Inner { vault: None, last_activity: Instant::now(), rotating: false, backup_file: None, backup_open: None, lock_requested: false, org_idle_cap: None }),
            terminals: tokio::sync::Mutex::new(HashMap::new()),
            browsers: tokio::sync::Mutex::new(HashMap::new()),
            browser_servers: Mutex::new(HashMap::new()),
            last_download_dir: Mutex::new(None),
            local_panel_dir: Mutex::new(None),
            transfers: Mutex::new(HashMap::new()),
            ai_exec: Mutex::new(std::collections::HashSet::new()),
            forwards: tokio::sync::Mutex::new(HashMap::new()),
            forwards_starting: Mutex::new(HashMap::new()),
            org_conns: Mutex::new(HashMap::new()),
            login_hook: Mutex::new(None),
            session_hook: Mutex::new(None),
            org_listed: Mutex::new(Vec::new()),
        }
    }

    // ---- servers reached by an organization login (memory only) -----------------------------

    fn org_conns(&self) -> std::sync::MutexGuard<'_, HashMap<String, (Server, KeyEntry)>> {
        self.org_conns.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Make a server reachable for this session with a certificate credential. Only while the vault is open.
    pub fn org_conn_put(&self, server: Server, key: KeyEntry) -> Result<()> {
        if !server.id.starts_with(ORG_CONN_PREFIX) || !key.is_cert() {
            return Err(Error::Invalid("not an organization connection".into()));
        }
        self.with_vault(|_| Ok(()))?;
        self.org_conns().insert(server.id.clone(), (server, key));
        Ok(())
    }

    /// The host key a member confirmed for an organization server (kept for this session only).
    fn org_conn_trust(&self, server_id: &str, fingerprint: &str) -> bool {
        match self.org_conns().get_mut(server_id) {
            Some((s, _)) => {
                s.host_key_fingerprint = Some(fingerprint.to_string());
                true
            }
            None => false,
        }
    }

    pub fn org_conn_clear(&self) {
        self.org_conns().clear();
        self.org_listed.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Replace the list of servers this organization login may reach. Returns whether it changed.
    pub fn org_list_set(&self, servers: Vec<Server>) -> Result<bool> {
        if servers.iter().any(|s| !s.id.starts_with(ORG_CONN_PREFIX)) {
            return Err(Error::Invalid("not an organization connection".into()));
        }
        self.with_vault(|_| Ok(()))?;
        // A server the host no longer allows must not stay in the list because of an earlier "connect" (that
        // entry only holds the certificate of the last connection). Never held together with the other lock.
        let dropped = {
            let mut conns = self.org_conns();
            let before = conns.len();
            conns.retain(|id, _| servers.iter().any(|s| &s.id == id));
            conns.len() != before
        };
        let mut g = self.org_listed.lock().unwrap_or_else(|e| e.into_inner());
        let same = !dropped && g.len() == servers.len() && g.iter().zip(&servers).all(|(a, b)| a.id == b.id && a.name == b.name && a.host == b.host && a.port == b.port && a.user == b.user && a.host_key_fingerprint == b.host_key_fingerprint);
        *g = servers;
        Ok(!same)
    }

    // ---- AI command execution switch ---------------------------------------------------

    /// Switch "the AI may run commands" on or off for one server (only while the vault is open).
    pub fn ai_exec_set(&self, server_id: &str, on: bool) -> Result<()> {
        if on {
            self.with_vault(|v| v.data.server(server_id).map(|_| ()))?;
            self.ai_exec.lock().unwrap_or_else(|e| e.into_inner()).insert(server_id.to_string());
        } else {
            self.ai_exec.lock().unwrap_or_else(|e| e.into_inner()).remove(server_id);
        }
        Ok(())
    }

    pub fn ai_exec_enabled(&self, server_id: &str) -> bool {
        self.ai_exec.lock().unwrap_or_else(|e| e.into_inner()).contains(server_id)
    }

    pub fn ai_exec_servers(&self) -> Vec<String> {
        self.ai_exec.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }

    // ---- file transfers ----------------------------------------------------------------

    fn transfers(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<AtomicBool>>> {
        self.transfers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a transfer. Returns its cancel flag. The vault must be unlocked.
    pub fn begin_transfer(&self, id: &str) -> Result<Arc<AtomicBool>> {
        if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(Error::Invalid("invalid transfer id".into()));
        }
        {
            let mut g = self.inner();
            if g.vault.is_none() {
                return Err(Error::Invalid("vault is locked".into()));
            }
            g.last_activity = Instant::now();
        }
        // Check before inserting: a rejected duplicate must not replace the running transfer's flag.
        let mut transfers = self.transfers();
        if transfers.contains_key(id) {
            return Err(Error::Invalid("duplicate transfer id".into()));
        }
        let flag = Arc::new(AtomicBool::new(false));
        transfers.insert(id.to_string(), flag.clone());
        Ok(flag)
    }

    /// Unregister a transfer; the idle timer starts over so auto-lock does not fire right away.
    pub fn end_transfer(&self, id: &str) {
        self.transfers().remove(id);
        self.touch();
    }

    pub fn cancel_transfer(&self, id: &str) -> bool {
        match self.transfers().get(id) {
            Some(f) => {
                f.store(true, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    pub fn cancel_all_transfers(&self) {
        for f in self.transfers().values() {
            f.store(true, Ordering::Relaxed);
        }
    }

    pub fn active_transfers(&self) -> usize {
        self.transfers().len()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock must not brick the app.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn status(&self) -> Status {
        let g = self.inner();
        Status { exists: self.path.exists(), unlocked: g.vault.is_some(), workspace: g.vault.as_ref().is_some_and(Vault::is_ephemeral) }
    }

    fn install(&self, vault: Vault) {
        let mut g = self.inner();
        let was_workspace = g.vault.as_ref().is_some_and(Vault::is_ephemeral);
        g.vault = Some(vault);
        g.org_idle_cap = None;
        g.last_activity = Instant::now();
        drop(g);
        if was_workspace {
            self.org_conn_clear(); // what the organization allowed does not carry over into the personal vault
        }
    }

    /// Member-only mode: open an empty, temporary workspace so the organization's servers can be used on a
    /// PC that has no personal vault open. Nothing in it is saved, and it holds no personal server or key.
    pub fn workspace_open(&self) -> Result<()> {
        if self.inner().vault.is_some() {
            return Err(Error::Invalid("a vault is already open".into()));
        }
        let mut vault = Vault::workspace()?;
        vault.data.settings.airgap = self.workspace_airgap_mark().exists();
        self.install(vault);
        Ok(())
    }

    /// The one thing of the workspace that is kept: that this PC is in closed-network mode. A new workspace starts
    /// with default settings, and the app would otherwise look for updates again after every restart.
    fn workspace_airgap_mark(&self) -> PathBuf {
        self.path.with_file_name("closed-network")
    }


    // ---- ESS 로그 (what the user did) ---------------------------------------------------

    fn activity_root(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default()
    }

    /// Write a line of the ESS 로그 for an unlocked vault. Best effort: the action it describes has
    /// already happened, so a failure here never turns it into an error. Never put a secret in `text`.
    fn activity_in(&self, v: &Vault, kind: &str, text: &str, server_id: Option<&str>) {
        if v.is_ephemeral() {
            return; // the temporary workspace keeps no log: it could never be read again
        }
        let name = server_id.and_then(|id| v.data.server(id).ok().map(|s| s.name.clone()));
        let _ = ess_core::activity::append(&self.activity_root(), &v.activity_log_key(), now(), kind, text, name.as_deref());
    }

    /// [`activity_in`] for the current vault (nothing is written while it is locked).
    pub fn activity(&self, kind: &str, text: &str, server_id: Option<&str>) {
        let g = self.inner();
        if let Some(v) = g.vault.as_ref() {
            self.activity_in(v, kind, text, server_id);
        }
    }

    /// The newest entries of the ESS 로그, newest first.
    pub fn activity_list(&self, limit: usize) -> Result<Vec<ess_core::activity::Entry>> {
        let key = self.with_vault(|v| Ok(v.activity_log_key()))?;
        Ok(ess_core::activity::list(&self.activity_root(), &key, limit))
    }

    /// Delete the whole ESS 로그 (one line says that it was done).
    pub fn activity_clear(&self) -> Result<()> {
        self.with_vault(|_| Ok(()))?;
        ess_core::activity::clear(&self.activity_root())?;
        self.activity("vault", "ESS 로그를 모두 지웠습니다", None);
        Ok(())
    }

    /// `r` as it is; when it is `Ok`, also write the line.
    fn logged<T>(&self, r: Result<T>, kind: &str, text: &str, server_id: Option<&str>) -> Result<T> {
        if r.is_ok() {
            self.activity(kind, text, server_id);
        }
        r
    }

    // ---- lifecycle -------------------------------------------------------------------

    /// Create the vault. Returns the one-time recovery key.
    pub fn create(&self, password: &str) -> Result<String> {
        no_personal_vault()?;
        if self.path.exists() {
            return Err(Error::Invalid("a vault already exists".into()));
        }
        check_new_password(password)?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let (vault, recovery) = Vault::create(password)?;
        vault.save(&self.path)?;
        self.install(vault);
        self.activity("vault", "볼트를 새로 만들었습니다", None);
        Ok(recovery)
    }

    pub fn unlock(&self, password: &str) -> Result<()> {
        no_personal_vault()?;
        let vault = Vault::load(&self.path, password)?;
        self.install(vault);
        self.retire_auto_switches();
        self.activity("vault", "볼트를 열었습니다", None);
        Ok(())
    }

    /// Folder tracking and the `vi` repair are no longer switched globally: they are part of how a terminal works,
    /// and a server that must stay untouched is excluded in its own "자동 설정 관리". Somebody who had switched one off
    /// in the old settings keeps that choice: it moves to every server they have now.
    fn retire_auto_switches(&self) {
        let _ = self.with_vault_mut(|v| {
            let (no_track, no_vi) = (!v.data.settings.auto_cwd_tracking, !v.data.settings.auto_fix_vi);
            if !no_track && !no_vi {
                return Ok(());
            }
            v.data.settings.auto_cwd_tracking = true;
            v.data.settings.auto_fix_vi = true;
            for sv in v.data.servers.iter_mut() {
                sv.auto_tracking_off |= no_track;
                sv.vi_hint_off |= no_vi;
            }
            v.save(&self.path)
        });
    }

    /// Forgotten password: open with the recovery key, set a new password and issue a new recovery key.
    pub fn unlock_with_recovery(&self, recovery_key: &str, new_password: &str) -> Result<String> {
        no_personal_vault()?;
        check_new_password(new_password)?;
        let bytes = std::fs::read(&self.path)?;
        let mut vault = Vault::open_with_recovery(&bytes, recovery_key)?;
        vault.change_password(new_password)?;
        let new_recovery = vault.rotate_recovery_key()?;
        vault.save(&self.path)?;
        self.install(vault);
        self.activity("vault", "복구 키로 볼트를 열고 비밀번호를 새로 정했습니다", None);
        Ok(new_recovery)
    }

    pub fn change_password(&self, current: &str, new: &str) -> Result<()> {
        check_new_password(new)?;
        // Re-verify the current password against the file, not just the unlocked session.
        drop(Vault::load(&self.path, current)?);
        let r = self.with_vault_mut(|v| {
            v.change_password(new)?;
            v.save(&self.path)
        });
        self.logged(r, "vault", "마스터 비밀번호를 바꿨습니다", None)
    }

    pub fn new_recovery_key(&self, current_password: &str) -> Result<String> {
        drop(Vault::load(&self.path, current_password)?);
        let r = self.with_vault_mut(|v| {
            let rk = v.rotate_recovery_key()?;
            v.save(&self.path)?;
            Ok(rk)
        });
        self.logged(r, "vault", "복구 키를 새로 만들었습니다", None)
    }

    /// Lock now. Returns the terminal handles that must be closed (async) by the caller.
    pub fn lock(&self) -> Result<()> {
        let mut g = self.inner();
        if g.rotating {
            return Err(Error::Invalid("a key rotation is running; wait until it finishes".into()));
        }
        if let Some(v) = g.vault.as_ref() {
            self.activity_in(v, "vault", "볼트를 잠갔습니다", None);
        }
        g.vault = None; // Vault's Drop zeroizes the data-encryption key and secrets
        ess_ssh::forget_root_passwords();
        g.backup_file = None;
        g.backup_open = None;
        g.lock_requested = false;
        drop(g);
        self.ai_exec.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.org_conn_clear();
        self.set_local_panel_dir(None);
        self.cancel_all_transfers();
        Ok(())
    }

    /// Called periodically. Returns true if the vault was auto-locked just now.
    pub fn tick(&self) -> bool {
        // A running upload keeps the vault open (bounded by the upload itself); the idle timer
        // restarts when it finishes.
        if self.active_transfers() > 0 {
            return false;
        }
        let mut g = self.inner();
        let requested = g.lock_requested;
        let Some(v) = g.vault.as_ref() else {
            g.lock_requested = false;
            return false;
        };
        let secs = effective_idle_secs(v.data.settings.auto_lock_secs, g.org_idle_cap);
        if secs == 0 {
            g.lock_requested = false; // "never lock" is the user's choice, for the screen lock too
            return false;
        }
        if g.rotating || (!requested && g.last_activity.elapsed() < Duration::from_secs(secs)) {
            return false;
        }
        self.activity_in(v, "vault", if requested { "화면 잠금·절전으로 볼트를 잠갔습니다" } else { "사용이 없어 볼트를 자동으로 잠갔습니다" }, None);
        g.lock_requested = false;
        g.vault = None;
        g.backup_file = None;
        g.backup_open = None;
        self.ai_exec.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.org_conn_clear();
        true
    }

    /// The organization's idle-lock requirement for this member sign-in (`None` or 0: none). Takes effect at once and
    /// ends with the workspace.
    pub fn set_org_idle_cap(&self, secs: Option<u64>) {
        self.inner().org_idle_cap = secs.filter(|s| *s > 0);
    }

    pub fn is_rotating(&self) -> bool {
        self.inner().rotating
    }

    pub fn touch(&self) {
        let mut g = self.inner();
        g.last_activity = Instant::now();
        g.lock_requested = false; // the user is back: a lock still waiting for a transfer is dropped
    }

    /// Windows locked the screen or is going to sleep. Locks right away like the idle lock does (so it
    /// waits for a running transfer or key rotation, and does nothing if auto-lock is set to "never").
    /// Returns true if the vault was locked just now.
    pub fn lock_for_screen_lock(&self) -> bool {
        {
            let mut g = self.inner();
            if g.vault.is_none() {
                return false;
            }
            g.lock_requested = true;
        }
        self.tick()
    }

    // ---- vault access ------------------------------------------------------------------

    fn with_vault<T>(&self, f: impl FnOnce(&Vault) -> Result<T>) -> Result<T> {
        // Read only: this does NOT count as activity. The screens poll in the background (status, lists), and
        // that must not keep the idle lock from ever firing. Real use reaches us through `touch()` (mouse/keys).
        let g = self.inner();
        let v = g.vault.as_ref().ok_or_else(|| Error::Invalid("vault is locked".into()))?;
        f(v)
    }

    fn with_vault_mut<T>(&self, f: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        let mut g = self.inner();
        g.last_activity = Instant::now();
        if g.rotating {
            return Err(Error::Invalid("a key rotation is running; try again when it finishes".into()));
        }
        let v = g.vault.as_mut().ok_or_else(|| Error::Invalid("vault is locked".into()))?;
        f(v)
    }

    pub fn overview(&self) -> Result<Overview> {
        self.with_vault(|v| {
            let now = now();
            let due: Vec<&str> = v.data.keys_due_for_rotation(now).iter().map(|k| k.id.as_str()).collect();
            let keys = v
                .data
                .keys
                .iter()
                .map(|k| KeyInfo {
                    id: k.id.clone(),
                    label: k.label.clone(),
                    kind: k.kind,
                    algorithm: k.algorithm.clone(),
                    fingerprint: k.fingerprint.clone(),
                    public_openssh: k.public_openssh.clone(),
                    created_at: k.created_at,
                    retired_at: k.retired_at,
                    servers_using: v.data.servers.iter().filter(|s| s.key_id == k.id).count(),
                    stale_on: v.data.servers.iter().filter(|s| s.stale_key_ids.contains(&k.id)).count(),
                    due_for_rotation: due.contains(&k.id.as_str()) || k.password_due(now),
                    policy: k.policy,
                    changed_at: k.changed_at,
                    rotation_pending: k.next_password.is_some(),
                })
                .collect();
            let mut servers = v.data.servers.clone();
            let conns = self.org_conns();
            let mut org: Vec<Server> = conns.values().map(|(s, _)| s.clone()).collect();
            org.extend(self.org_listed.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|s| !conns.contains_key(&s.id)).cloned());
            drop(conns);
            org.sort_by(|a, b| a.name.cmp(&b.name));
            servers.extend(org);
            Ok(Overview { servers, sudo_servers: servers_with_sudo_password(&v.data), root_servers: v.data.servers.iter().filter(|s| root_secret(&v.data, &s.id).is_some()).map(|s| s.id.clone()).collect(), keys, settings: v.data.settings.clone(), commands: v.data.commands.clone(), consoles: v.data.consoles.clone(), rdp: v.data.rdp_infos(), sandboxes: v.data.sandboxes.clone(), workspace: v.is_ephemeral() })
        })
    }

    // ---- keys ----------------------------------------------------------------------------

    pub fn generate_key(&self, label: &str) -> Result<()> {
        let r = self.with_vault_mut(|v| {
            v.data.add_key(generate_key(label, now())?);
            v.save(&self.path)
        });
        self.logged(r, "key", &format!("새 키를 만들었습니다: {label}"), None)
    }

    pub fn import_key(&self, label: &str, text: &str, passphrase: Option<&str>) -> Result<()> {
        let r = self.with_vault_mut(|v| {
            let key = import_private_key(label, text, passphrase, now())?;
            if v.data.keys.iter().any(|k| k.fingerprint == key.fingerprint) {
                return Err(Error::Invalid("this key is already in the vault".into()));
            }
            v.data.add_key(key);
            v.save(&self.path)
        });
        self.logged(r, "key", &format!("키를 가져왔습니다: {label}"), None)
    }

    /// Store an account password as a vault entry (it can then be picked for a server like a key).
    pub fn add_password(&self, label: &str, password: &str) -> Result<()> {
        let r = self.with_vault_mut(|v| {
            v.data.add_key(ess_core::keys::new_password_entry(label, password, now())?);
            v.save(&self.path)
        });
        self.logged(r, "key", &format!("비밀번호 항목을 추가했습니다: {label}"), None)
    }

    /// Replace the password stored in a password entry (after changing it on the server).
    pub fn set_password(&self, id: &str, password: &str) -> Result<()> {
        if password.is_empty() {
            return Err(Error::Invalid("password is empty".into()));
        }
        let r = self.with_vault_mut(|v| {
            let k = v.data.keys.iter_mut().find(|k| k.id == id).ok_or_else(|| Error::NotFound(format!("key {id}")))?;
            if !k.is_password() {
                return Err(Error::Invalid("this entry is a key, not a password".into()));
            }
            k.private_openssh = ess_core::model::Secret::new(password);
            let label = k.label.clone();
            v.save(&self.path)?;
            Ok(label)
        });
        match r {
            Ok(label) => {
                self.activity("key", &format!("비밀번호 항목의 비밀번호를 바꿨습니다: {label}"), None);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Start a password rotation: choose the new password (or take the one an interrupted rotation left behind) and
    /// write it to the vault **before** any server is touched, so no crash can lose it.
    pub fn password_rotation_start(&self, id: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> Result<PasswordPlan> {
        self.with_vault_mut(|v| {
            let servers: Vec<(String, String)> = v.data.servers.iter().filter(|s| s.key_id == id).map(|s| (s.id.clone(), s.name.clone())).collect();
            let k = v.data.keys.iter_mut().find(|k| k.id == id).ok_or_else(|| Error::NotFound(format!("key {id}")))?;
            if !k.is_password() {
                return Err(Error::Invalid("this entry is a key, not a password".into()));
            }
            if servers.is_empty() {
                return Err(Error::Invalid("no server uses this password".into()));
            }
            let resumed = k.next_password.is_some();
            if !resumed {
                let p = policy.or(k.policy).unwrap_or_default();
                p.validate()?;
                k.policy = Some(p);
                k.next_password = Some(ess_core::model::Secret::new(p.generate()?));
            }
            let plan = PasswordPlan {
                label: k.label.clone(),
                old: zeroize::Zeroizing::new(k.private_openssh.expose().to_string()),
                new: zeroize::Zeroizing::new(k.next_password.as_ref().map(|p| p.expose().to_string()).unwrap_or_default()),
                servers,
                resumed,
            };
            v.save(&self.path)?;
            Ok(plan)
        })
    }

    /// End a rotation. `Some(server ids)`: every server now has the new password - it becomes the entry's password
    /// (and a kept `sudo` password that was the same as the login password follows). `None`: everything was put back,
    /// so the unused new password is dropped.
    pub fn password_rotation_finish(&self, id: &str, changed: Option<&[String]>) -> Result<()> {
        let label = self.with_vault_mut(|v| {
            let now = now();
            let k = v.data.keys.iter_mut().find(|k| k.id == id).ok_or_else(|| Error::NotFound(format!("key {id}")))?;
            let label = k.label.clone();
            let old = k.private_openssh.expose().to_string();
            match changed {
                Some(ids) => {
                    let Some(new) = k.next_password.take() else { return Err(Error::Invalid("no rotation is pending".into())) };
                    k.private_openssh = new.clone();
                    k.changed_at = Some(now);
                    for sid in ids {
                        if let Some(p) = v.data.sudo.get_mut(sid) {
                            if p.expose() == old {
                                *p = new.clone();
                            }
                        }
                    }
                }
                None => k.next_password = None,
            }
            v.save(&self.path)?;
            Ok(label)
        })?;
        match changed {
            Some(ids) => self.activity("key", &format!("비밀번호를 회전했습니다: {label} (서버 {}대)", ids.len()), None),
            None => self.activity("key", &format!("비밀번호 회전을 취소하고 원래대로 되돌렸습니다: {label}"), None),
        }
        Ok(())
    }

    /// Save (or, with `None`, remove) the rules a password entry follows.
    pub fn password_policy_set(&self, id: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> Result<()> {
        if let Some(p) = &policy {
            p.validate()?;
        }
        let label = self.with_vault_mut(|v| {
            let k = v.data.keys.iter_mut().find(|k| k.id == id).ok_or_else(|| Error::NotFound(format!("key {id}")))?;
            if !k.is_password() {
                return Err(Error::Invalid("this entry is a key, not a password".into()));
            }
            k.policy = policy;
            let label = k.label.clone();
            v.save(&self.path)?;
            Ok(label)
        })?;
        self.activity("key", &format!("비밀번호 규칙을 저장했습니다: {label}"), None);
        Ok(())
    }

    /// Show a stored password: only after the vault (master) password is typed again. Returns the current password
    /// and, when a rotation was interrupted, the pending one. The value is never written to the activity log.
    pub fn password_reveal(&self, id: &str, master_password: &str) -> Result<(zeroize::Zeroizing<String>, Option<zeroize::Zeroizing<String>>)> {
        no_personal_vault()?;
        drop(Vault::load(&self.path, master_password)?);
        let (label, cur, next) = self.with_vault(|v| {
            let k = v.data.key(id)?;
            if !k.is_password() {
                return Err(Error::Invalid("this entry is a key, not a password".into()));
            }
            Ok((k.label.clone(), zeroize::Zeroizing::new(k.private_openssh.expose().to_string()), k.next_password.as_ref().map(|p| zeroize::Zeroizing::new(p.expose().to_string()))))
        })?;
        self.activity("key", &format!("저장된 비밀번호를 열어 보았습니다: {label}"), None);
        Ok((cur, next))
    }

    // ---- accounts the user registered on a server (their passwords live in the vault) ----------------

    /// The accounts registered on one server, without any password.
    pub fn accounts_list(&self, server_id: &str) -> Result<Vec<AccountInfo>> {
        if !server_id.starts_with(ORG_CONN_PREFIX) {
            // best effort: a failure to save must not hide the list
            let _ = self.migrate_sudo_password(server_id);
            let _ = self.migrate_root_password(server_id);
        }
        self.with_vault(|v| {
            v.data.server(server_id)?;
            let t = now();
            Ok(v.data.accounts.get(server_id).map(|l| l.iter().map(|a| AccountInfo::of(a, t)).collect()).unwrap_or_default())
        })
    }

    /// Older versions kept a separate `sudo` password per server. That is the login account's own password: move it
    /// into the registered login account (made now when there is none). When the login account is registered with a
    /// different password, the separate one keeps working as it did (it goes first when sudo needs a password).
    fn migrate_sudo_password(&self, server_id: &str) -> Result<()> {
        let needs = self.with_vault(|v| {
            let Some(pw) = v.data.sudo.get(server_id) else { return Ok(false) };
            let srv = v.data.server(server_id)?;
            if srv.ask_login || v.data.key(&srv.key_id).map(|k| k.is_password()).unwrap_or(true) {
                return Ok(false);
            }
            let _ = pw;
            Ok(!v.data.accounts.get(server_id).is_some_and(|l| l.iter().any(|a| a.user == srv.user)))
        })?;
        if !needs {
            return Ok(());
        }
        self.with_vault_mut(|v| {
            let Some(pw) = v.data.sudo.get(server_id).map(|p| p.expose().to_string()) else { return Ok(()) };
            let user = v.data.server(server_id)?.user.clone();
            v.data.accounts.entry(server_id.to_string()).or_default().push(ess_core::ManagedAccount {
                id: ess_core::model::new_id(),
                user,
                note: String::new(),
                created_at: now(),
                changed_at: None,
                policy: None,
                password: ess_core::model::Secret::new(pw),
                next_password: None,
                key_id: None,
            });
            v.data.sudo.remove(server_id);
            v.save(&self.path)
        })
    }

    /// 1.33.0 kept the root password apart from the account list: move it onto the `root` account.
    fn migrate_root_password(&self, server_id: &str) -> Result<()> {
        if !self.with_vault(|v| Ok(v.data.root.contains_key(server_id)))? {
            return Ok(());
        }
        self.with_vault_mut(|v| {
            let Some(pw) = v.data.root.get(server_id).map(|p| zeroize::Zeroizing::new(p.expose().to_string())) else { return Ok(()) };
            keep_root_password(&mut v.data, server_id, &pw)?;
            v.save(&self.path)
        })
    }

    /// Register an account (nothing is changed on the server: the user types the password the account has now).
    pub fn account_add(&self, server_id: &str, user: &str, password: &str, note: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> Result<AccountInfo> {
        self.account_add_with(server_id, user, password, note, policy, false)
    }

    /// Register an account that logs in with a key only: the vault keeps no password for it (an empty one).
    pub fn account_add_keyonly(&self, server_id: &str, user: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> Result<AccountInfo> {
        self.account_add_with(server_id, user, "", "", policy, true)
    }

    fn account_add_with(&self, server_id: &str, user: &str, password: &str, note: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>, allow_empty: bool) -> Result<AccountInfo> {
        no_personal_vault()?;
        let user = user.trim();
        if !ess_ssh::valid_login_name(user) {
            return Err(Error::Invalid("계정 이름은 영문자·숫자와 . _ - 만 쓸 수 있습니다.".into()));
        }
        if !(allow_empty && password.is_empty()) {
            account_password_ok(password)?;
        }
        if let Some(p) = &policy {
            p.validate()?;
        }
        let r = self.with_vault_mut(|v| {
            let srv = v.data.server(server_id)?;
            let (login, key_id) = (srv.user.clone(), srv.key_id.clone());
            // When ESS logs in with a password, that password is the credential itself (managed on the keys page);
            // with a key, the account's own password is just another one the user wants to keep.
            if login == user && v.data.key(&key_id).map(|k| k.is_password()).unwrap_or(false) {
                return Err(Error::Invalid("ESS가 비밀번호로 접속하는 계정은 접속 비밀번호 항목에서 관리합니다.".into()));
            }
            let list = v.data.accounts.entry(server_id.to_string()).or_default();
            if list.iter().any(|a| a.user == user) {
                return Err(Error::Invalid(format!("'{user}' 계정은 이미 등록되어 있습니다.")));
            }
            if list.len() >= 50 {
                return Err(Error::Invalid("서버 하나에 등록할 수 있는 계정은 50개까지입니다.".into()));
            }
            let a = ess_core::ManagedAccount {
                id: ess_core::model::new_id(),
                user: user.to_string(),
                note: note.trim().chars().take(200).collect(),
                created_at: now(),
                changed_at: None,
                policy,
                password: ess_core::model::Secret::new(password),
                next_password: None,
                key_id: None,
            };
            let info = AccountInfo::of(&a, now());
            list.push(a);
            v.save(&self.path)?;
            Ok(info)
        });
        self.logged(r, "server", &format!("계정을 등록했습니다: {user}"), Some(server_id))
    }

    /// Change the note and the rules of a registered account.
    pub fn account_update(&self, server_id: &str, account_id: &str, note: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> Result<()> {
        if let Some(p) = &policy {
            p.validate()?;
        }
        self.with_vault_mut(|v| {
            let a = account_mut(&mut v.data, server_id, account_id)?;
            a.note = note.trim().chars().take(200).collect();
            a.policy = policy;
            v.save(&self.path)
        })
    }

    /// The user says the account's password is now something else (it was changed outside ESS): keep that. Nothing is
    /// sent to the server.
    pub fn account_set_password(&self, server_id: &str, account_id: &str, password: &str) -> Result<()> {
        no_personal_vault()?;
        account_password_ok(password)?;
        let user = self.with_vault_mut(|v| {
            let a = account_mut(&mut v.data, server_id, account_id)?;
            a.password = ess_core::model::Secret::new(password);
            a.next_password = None;
            let user = a.user.clone();
            forget_separate_sudo(&mut v.data, server_id, &user);
            v.save(&self.path)?;
            Ok(user)
        })?;
        self.activity("server", &format!("등록한 계정의 비밀번호 기록을 바꿨습니다: {user}"), Some(server_id));
        Ok(())
    }

    pub fn account_remove(&self, server_id: &str, account_id: &str) -> Result<()> {
        let user = self.with_vault_mut(|v| {
            v.data.server(server_id)?;
            let list = v.data.accounts.get_mut(server_id).ok_or_else(|| Error::NotFound("account".into()))?;
            let i = list.iter().position(|a| a.id == account_id).ok_or_else(|| Error::NotFound("account".into()))?;
            let a = list.remove(i);
            if list.is_empty() {
                v.data.accounts.remove(server_id);
            }
            if a.user == ROOT {
                v.data.root.remove(server_id);
            }
            if let Some(k) = &a.key_id {
                drop_key_if_unused(&mut v.data, k);
            }
            v.save(&self.path)?;
            Ok(a.user.clone())
        })?;
        self.activity("server", &format!("등록한 계정을 목록에서 뺐습니다: {user} (서버의 계정은 그대로입니다)"), Some(server_id));
        Ok(())
    }

    /// Show a registered account's password after the vault password is typed again.
    pub fn account_reveal(&self, server_id: &str, account_id: &str, master_password: &str) -> Result<(zeroize::Zeroizing<String>, Option<zeroize::Zeroizing<String>>)> {
        no_personal_vault()?;
        drop(Vault::load(&self.path, master_password)?);
        let (user, cur, next) = self.with_vault(|v| {
            let a = v.data.accounts.get(server_id).and_then(|l| l.iter().find(|a| a.id == account_id)).ok_or_else(|| Error::NotFound("account".into()))?;
            Ok((a.user.clone(), zeroize::Zeroizing::new(a.password.expose().to_string()), a.next_password.as_ref().map(|p| zeroize::Zeroizing::new(p.expose().to_string()))))
        })?;
        self.activity("server", &format!("등록한 계정의 비밀번호를 열어 보았습니다: {user}"), Some(server_id));
        Ok((cur, next))
    }

    /// Show the kept `sudo` password of a server after the vault password is typed again.
    pub fn sudo_reveal(&self, server_id: &str, master_password: &str) -> Result<zeroize::Zeroizing<String>> {
        no_personal_vault()?;
        drop(Vault::load(&self.path, master_password)?);
        let pw = self.sudo_password(server_id)?.ok_or_else(|| Error::NotFound("sudo password".into()))?;
        self.activity("server", "저장해 둔 sudo 비밀번호를 열어 보았습니다", Some(server_id));
        Ok(pw)
    }

    /// Start rotating a registered account's password: choose the new one (or take the one an interrupted rotation left)
    /// and keep it in the vault before the server is touched.
    pub fn account_rotation_start(&self, server_id: &str, account_id: &str, policy: Option<ess_core::pwpolicy::PasswordPolicy>) -> Result<AccountPlan> {
        no_personal_vault()?;
        self.with_vault_mut(|v| {
            let a = account_mut(&mut v.data, server_id, account_id)?;
            let resumed = a.next_password.is_some();
            if !resumed {
                let p = policy.or(a.policy).unwrap_or_default();
                p.validate()?;
                a.policy = Some(p);
                a.next_password = Some(ess_core::model::Secret::new(p.generate()?));
            }
            let plan = AccountPlan {
                user: a.user.clone(),
                old: zeroize::Zeroizing::new(a.password.expose().to_string()),
                new: zeroize::Zeroizing::new(a.next_password.as_ref().map(|p| p.expose().to_string()).unwrap_or_default()),
                resumed,
            };
            v.save(&self.path)?;
            Ok(plan)
        })
    }

    /// End a rotation: `applied` = the server has the new password (it becomes the account's password); otherwise the
    /// unused new password is dropped.
    pub fn account_rotation_finish(&self, server_id: &str, account_id: &str, applied: bool) -> Result<()> {
        let user = self.with_vault_mut(|v| {
            let a = account_mut(&mut v.data, server_id, account_id)?;
            if applied {
                let Some(new) = a.next_password.take() else { return Err(Error::Invalid("no rotation is pending".into())) };
                a.password = new;
                a.changed_at = Some(now());
            } else {
                a.next_password = None;
            }
            let user = a.user.clone();
            if applied {
                forget_separate_sudo(&mut v.data, server_id, &user);
            }
            v.save(&self.path)?;
            Ok(user)
        })?;
        self.activity("server", &if applied { format!("등록한 계정의 비밀번호를 회전했습니다: {user}") } else { format!("등록한 계정의 비밀번호 회전을 취소했습니다: {user}") }, Some(server_id));
        Ok(())
    }

    /// The id of the key ESS logs in with on a server.
    pub fn with_server_key(&self, server_id: &str) -> Option<String> {
        self.with_vault(|v| Ok(v.data.server(server_id).ok().map(|s| s.key_id.clone()))).ok().flatten()
    }

    /// Everything on these servers that 일괄 회전 can rotate, with the day it was last changed.
    pub fn rotation_items(&self, server_ids: &[String]) -> Result<Vec<RotateItem>> {
        self.with_vault(|v| {
            let t = now();
            let due_keys: Vec<&str> = v.data.keys_due_for_rotation(t).iter().map(|k| k.id.as_str()).collect();
            let mut out = Vec::new();
            for id in server_ids {
                let s = v.data.server(id)?;
                let mk = |kind: &str, account: &str, account_id: Option<&str>| RotateItem {
                    key: format!("{}|{kind}|{}", s.id, account_id.unwrap_or(account)),
                    server_id: s.id.clone(),
                    server_name: s.name.clone(),
                    kind: kind.into(),
                    account: account.into(),
                    account_id: account_id.map(str::to_string),
                    label: String::new(),
                    changed_at: 0,
                    due: false,
                    eligible: true,
                    why: String::new(),
                };
                // the account ESS logs in with: its key (or, with a password login, its password)
                if s.ask_login {
                    let mut it = mk("key", &s.user, None);
                    it.eligible = false;
                    it.why = "‘계정 없이 연결’ 서버라 ESS 가 접속 정보를 가지고 있지 않습니다.".into();
                    out.push(it);
                } else if let Ok(k) = v.data.key(&s.key_id) {
                    if k.is_password() {
                        let mut it = mk("password", &s.user, None);
                        it.changed_at = k.changed_at.unwrap_or(k.created_at);
                        it.due = k.password_due(t);
                        it.eligible = false;
                        it.why = "비밀번호로 접속하는 서버입니다. 먼저 키 방식으로 바꾼 뒤에 쓸 수 있습니다.".into();
                        out.push(it);
                    } else if k.is_key() {
                        let mut it = mk("key", &s.user, None);
                        it.label = k.label.clone();
                        it.changed_at = k.created_at;
                        it.due = due_keys.contains(&k.id.as_str());
                        if !k.is_active() {
                            it.eligible = false;
                            it.why = "이 키는 이미 퇴역했습니다.".into();
                        }
                        out.push(it);
                    }
                }
                for a in v.data.accounts.get(&s.id).map(|l| l.as_slice()).unwrap_or(&[]) {
                    // a key-only account has no password of its own to rotate
                    if !a.password.expose().is_empty() {
                        let mut p = mk("password", &a.user, Some(&a.id));
                        p.changed_at = a.changed_at.unwrap_or(a.created_at);
                        p.due = a.due(t);
                        if s.ask_login {
                            p.eligible = false;
                            p.why = "‘계정 없이 연결’ 서버입니다.".into();
                        }
                        out.push(p);
                    }
                    if let Some(k) = a.key_id.as_deref().and_then(|k| v.data.key(k).ok()) {
                        let mut it = mk("key", &a.user, Some(&a.id));
                        it.label = k.label.clone();
                        it.changed_at = k.created_at;
                        it.due = due_keys.contains(&k.id.as_str());
                        out.push(it);
                    }
                }
            }
            Ok(out)
        })
    }

    /// The registered accounts of a server with their passwords (to compare with the server), and the password `sudo`
    /// needs. Accounts in the middle of a rotation are left out: their server-side state is not settled.
    #[allow(clippy::type_complexity)]
    pub fn accounts_with_passwords(&self, server_id: &str) -> Result<(Vec<(String, String)>, Option<zeroize::Zeroizing<String>>)> {
        let items = self.with_vault(|v| {
            v.data.server(server_id)?;
            Ok(v.data.accounts.get(server_id).map(|l| l.iter().filter(|a| a.next_password.is_none() && !a.password.expose().is_empty()).map(|a| (a.user.clone(), a.password.expose().to_string())).collect()).unwrap_or_default())
        })?;
        Ok((items, self.sudo_password(server_id)?))
    }

    /// Start giving a registered account a key of its own (or a new one): make the key and keep it in the vault BEFORE the
    /// server learns its public half.
    pub fn account_key_begin(&self, server_id: &str, account_id: &str) -> Result<AccountKeyPlan> {
        no_personal_vault()?;
        self.with_vault_mut(|v| {
            let srv = v.data.server(server_id)?;
            let server_name = srv.name.clone();
            let a = v.data.accounts.get(server_id).and_then(|l| l.iter().find(|a| a.id == account_id)).ok_or_else(|| Error::NotFound("account".into()))?;
            let (user, old) = (a.user.clone(), a.key_id.clone());
            let old_public = old.as_ref().and_then(|k| v.data.key(k).ok()).map(|k| k.public_openssh.clone()).filter(|p| !p.trim().is_empty());
            let t = now();
            let (y, m, d) = ess_core::keys::ymd(t);
            let new = ess_core::keys::generate_key(&format!("{server_name} · {user} ({y:04}-{m:02}-{d:02})"), t)?;
            v.data.add_key(new.clone());
            v.save(&self.path)?;
            Ok(AccountKeyPlan { user, new, old_public })
        })
    }

    /// End it: `applied` = the server has the new key (the account now uses it and the old one is dropped from the
    /// vault); otherwise the unused new key is dropped.
    pub fn account_key_finish(&self, server_id: &str, account_id: &str, new_key_id: &str, applied: bool) -> Result<()> {
        let user = self.with_vault_mut(|v| {
            let a = account_mut(&mut v.data, server_id, account_id)?;
            let user = a.user.clone();
            let old = a.key_id.clone();
            if applied {
                a.key_id = Some(new_key_id.to_string());
                if let Some(o) = old.filter(|o| o != new_key_id) {
                    drop_key_if_unused(&mut v.data, &o);
                }
            } else {
                drop_key_if_unused(&mut v.data, new_key_id);
            }
            v.save(&self.path)?;
            Ok(user)
        })?;
        self.activity("server", &if applied { format!("계정의 키를 새로 만들어 바꿨습니다: {user}") } else { format!("계정의 키 만들기를 취소했습니다: {user}") }, Some(server_id));
        Ok(())
    }

    /// What ESS needs to try logging in as a registered account with its password.
    pub fn account_login_target(&self, server_id: &str, account_id: &str) -> Result<(Server, KeyEntry, Vec<ess_core::model::Hop>)> {
        let (mut server, key, via) = self.terminal_target(server_id)?;
        let (user, pw) = self.with_vault(|v| {
            let a = v.data.accounts.get(server_id).and_then(|l| l.iter().find(|a| a.id == account_id)).ok_or_else(|| Error::NotFound("account".into()))?;
            if a.password.expose().is_empty() {
                return Err(Error::Invalid("이 계정은 키로만 등록되어 있어 보관한 비밀번호가 없습니다.".into()));
            }
            Ok((a.user.clone(), a.password.expose().to_string()))
        })?;
        server.user = user.clone();
        let mut k = key;
        k.kind = ess_core::model::CredKind::Password;
        k.private_openssh = ess_core::model::Secret::new(pw);
        Ok((server, k, via))
    }

    pub fn rename_key(&self, id: &str, label: &str) -> Result<()> {
        if label.trim().is_empty() {
            return Err(Error::Invalid("label is empty".into()));
        }
        let r = self.with_vault_mut(|v| {
            let k = v.data.keys.iter_mut().find(|k| k.id == id).ok_or_else(|| Error::NotFound(format!("key {id}")))?;
            let old = std::mem::replace(&mut k.label, label.trim().to_string());
            v.save(&self.path)?;
            Ok(old)
        });
        match r {
            Ok(old) => {
                self.activity("key", &format!("키 이름을 바꿨습니다: {} → {}", old, label.trim()), None);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Permanently delete a key. Only allowed when no server uses or still has it authorized.
    pub fn delete_key(&self, id: &str) -> Result<()> {
        let r = self.with_vault_mut(|v| {
            let label = v.data.key(id)?.label.clone();
            if v.data.servers.iter().any(|s| s.key_id == id || s.stale_key_ids.iter().any(|k| k == id)) {
                return Err(Error::Invalid("this key is still used by (or authorized on) a server".into()));
            }
            v.data.keys.retain(|k| k.id != id);
            v.save(&self.path)?;
            Ok(label)
        });
        match r {
            Ok(label) => {
                self.activity("key", &format!("키를 삭제했습니다: {label}"), None);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    // ---- vault status ---------------------------------------------------------------------

    /// Remember that a backup file was just made (the settings page shows how long ago).
    pub fn note_backup(&self) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.last_backup_at = now();
            v.save(&self.path)
        })
    }

    /// Where the vault file is and when it was last backed up, for the "vault status" part of the settings.
    pub fn vault_info(&self) -> Result<VaultInfo> {
        let last_backup_at = self.with_vault(|v| Ok(v.data.last_backup_at))?;
        let meta = std::fs::metadata(&self.path).ok();
        Ok(VaultInfo {
            path: self.path.display().to_string(),
            size: meta.as_ref().map_or(0, |m| m.len()),
            modified: meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs()),
            last_backup_at,
        })
    }

    // ---- backup file -------------------------------------------------------------------

    /// Encrypt servers + settings (and what `opts` adds) into a backup file's bytes. The vault's master
    /// password is asked again (like exporting a key), and `backup_password` protects the file.
    ///
    /// With `opts.org` and `org_file` (the organization file's place on this PC) the organization goes in too:
    /// the file as it is on disk and the key that opens it, which the vault holds.
    pub fn make_backup(&self, master_password: &str, backup_password: &str, opts: ess_core::backup::BackupOptions, org_file: Option<&std::path::Path>) -> Result<Vec<u8>> {
        no_personal_vault()?;
        drop(Vault::load(&self.path, master_password)?);
        check_new_password(backup_password).map_err(|_| Error::Invalid(format!("backup password must be at least {MIN_PASSWORD_LEN} characters")))?;
        let data = self.with_vault(|v| Ok(v.data.clone()))?;
        let org = match (opts.org, org_file, data.org_key.as_ref()) {
            (true, Some(path), Some(key)) if path.exists() => Some(ess_core::backup::OrgBlob::new(key.clone(), &std::fs::read(path).map_err(|e| Error::Invalid(format!("organization file: {e}")))?)),
            (true, Some(path), None) if path.exists() => return Err(Error::Invalid("조직 파일을 열 열쇠가 금고에 없습니다. 조직 화면에서 조직 파일을 한 번 열고 다시 시도하세요".into())),
            _ => None,
        };
        let out = ess_core::backup::create_with_org(&data, opts, org, backup_password, now())?;
        self.activity("backup", "백업 파일을 만들었습니다", None);
        Ok(out)
    }

    /// Remember a backup file the user picked (not opened yet).
    pub fn stage_backup(&self, bytes: Vec<u8>) -> Result<()> {
        no_personal_vault()?;
        self.with_vault(|_| Ok(()))?;
        let mut g = self.inner();
        g.backup_file = Some(bytes);
        g.backup_open = None;
        Ok(())
    }

    /// Open the staged file with its password and say what is in it.
    pub fn open_staged_backup(&self, password: &str) -> Result<ess_core::backup::BackupSummary> {
        self.with_vault(|_| Ok(()))?;
        let bytes = self.inner().backup_file.clone().ok_or_else(|| Error::Invalid("no backup file was chosen".into()))?;
        let b = ess_core::backup::open(&bytes, password)?;
        let sum = b.summary();
        self.inner().backup_open = Some(b);
        Ok(sum)
    }

    /// Add what the opened backup has to the vault (nothing is replaced) and save.
    ///
    /// An organization in the backup is restored only when this PC has none yet (`org_file` is where it goes and
    /// does not exist): the file is written and its key goes into the vault. Otherwise it is left alone and the
    /// report says so.
    pub fn load_staged_backup(&self, opts: ess_core::backup::MergeOptions, org_file: Option<&std::path::Path>) -> Result<ess_core::backup::MergeReport> {
        let backup = self.inner().backup_open.take().ok_or_else(|| Error::Invalid("the backup was not opened yet".into()))?;
        let blob = backup.org().cloned();
        let rep = self.with_vault_mut(|v| {
            let before = v.data.clone();
            let mut rep = ess_core::backup::merge(&mut v.data, backup, opts);
            let mut written: Option<std::path::PathBuf> = None;
            // Anything that fails here puts the vault's data back as it was: a half-merged vault must not be saved later.
            let mut org_step = || -> Result<()> {
                if let (Some(b), Some(path)) = (blob.as_ref(), org_file) {
                    if path.exists() || v.data.org_key.is_some() {
                        rep.org_skipped = true;
                    } else {
                        let bytes = b.file_bytes()?;
                        if let Some(dir) = path.parent() {
                            let _ = std::fs::create_dir_all(dir);
                        }
                        std::fs::write(path, &bytes).map_err(|e| Error::Invalid(format!("organization file: {e}")))?;
                        written = Some(path.to_path_buf());
                        v.data.org_key = Some(b.key.clone());
                        rep.org_restored = true;
                    }
                }
                Ok(())
            };
            if let Err(e) = org_step() {
                v.data = before;
                return Err(e);
            }
            if let Err(e) = v.save(&self.path) {
                v.data = before;
                if let Some(p) = written {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
            Ok(rep)
        })?;
        self.inner().backup_file = None;
        self.activity("backup", "백업 파일에서 가져왔습니다", None);
        Ok(rep)
    }

    /// The key that opens the organization file, if the vault holds one.
    pub fn org_key(&self) -> Option<zeroize::Zeroizing<String>> {
        self.with_vault(|v| Ok(v.data.org_key.as_ref().map(|k| zeroize::Zeroizing::new(k.expose().to_string())))).ok().flatten()
    }

    /// Keep the key of the organization file in the vault (`None` forgets it).
    pub fn set_org_key(&self, key: Option<&str>) -> Result<()> {
        self.with_vault_mut(|v| {
            let before = v.data.org_key.clone();
            v.data.org_key = key.map(ess_core::model::Secret::new);
            if let Err(e) = v.save(&self.path) {
                v.data.org_key = before;
                return Err(e);
            }
            Ok(())
        })
    }

    /// Forget a staged / opened backup (the user closed the dialog).
    pub fn drop_staged_backup(&self) {
        let mut g = self.inner();
        g.backup_file = None;
        g.backup_open = None;
    }

    // ---- servers -----------------------------------------------------------------------

    fn clean_options(o: Option<String>) -> Result<Option<String>> {
        match o.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            Some(s) => {
                validate_authorized_options(&s)?;
                Ok(Some(s))
            }
            None => Ok(None),
        }
    }

    pub fn add_server(&self, input: ServerInput) -> Result<String> {
        let name = input.name.clone();
        let r = self.with_vault_mut(|v| {
            // Work on a copy so a rejected jump host leaves no half-added server behind.
            let mut data = v.data.clone();
            let id = if input.ask_login {
                data.add_ask_login_server(&input.name, input.host.trim(), input.port, input.tags)?
            } else {
                data.add_server(NewServer {
                    name: input.name,
                    host: input.host.trim().to_string(),
                    port: input.port,
                    user: input.user.trim().to_string(),
                    key_id: input.key_id,
                    tags: input.tags,
                    authorized_options: Self::clean_options(input.authorized_options)?,
                })?
            };
            data.server_mut(&id)?.note = input.note;
            data.server_mut(&id)?.jump_only = input.jump_only;
            data.server_mut(&id)?.session_log = input.session_log && !input.jump_only;
            data.server_mut(&id)?.color = ess_core::model::clean_color(&input.color);
            data.set_via(&id, input.via)?;
            v.data = data;
            v.save(&self.path)?;
            Ok(id)
        });
        match r {
            Ok(id) => {
                self.activity("server", &format!("서버를 추가했습니다: {name}"), Some(&id));
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    pub fn update_server(&self, id: &str, input: ServerInput) -> Result<()> {
        if id.starts_with(ORG_CONN_PREFIX) {
            return Err(Error::Invalid("조직 서버는 여기서 바꾸거나 지울 수 없습니다. 조직 관리자가 관리합니다.".into()));
        }
        let r = self.update_server_inner(id, input);
        self.logged(r, "server", "서버 설정을 바꿨습니다", Some(id))
    }

    fn update_server_inner(&self, id: &str, input: ServerInput) -> Result<()> {
        self.with_vault_mut(|v| {
            // A server without a stored account only has a name, a place, tags, a note and a colour.
            if v.data.server(id)?.ask_login {
                let mut scratch = v.data.clone();
                scratch.servers.retain(|s| s.id != id);
                let probe = scratch.add_ask_login_server(&input.name, input.host.trim(), input.port, input.tags.clone())?;
                let validated = scratch.server(&probe)?.clone();
                let s = v.data.server_mut(id)?;
                if s.host != validated.host || s.port != validated.port {
                    s.host_key_fingerprint = None;
                }
                s.name = validated.name;
                s.host = validated.host;
                s.port = validated.port;
                s.tags = validated.tags;
                s.note = input.note;
                s.color = ess_core::model::clean_color(&input.color);
                return v.save(&self.path);
            }
            // Validate through the same path as creation, on a scratch copy.
            let mut scratch = v.data.clone();
            scratch.server(id)?;
            scratch.servers.retain(|s| s.id != id);
            let probe = scratch.add_server(NewServer {
                name: input.name.clone(),
                host: input.host.trim().to_string(),
                port: input.port,
                user: input.user.trim().to_string(),
                key_id: input.key_id.clone(),
                tags: input.tags.clone(),
                authorized_options: Self::clean_options(input.authorized_options.clone())?,
            })?;
            let validated = scratch.server(&probe)?.clone();
            let before = v.data.server(id)?.clone();
            let s = v.data.server_mut(id)?;
            // A changed host/port invalidates the pinned host key.
            if s.host != validated.host || s.port != validated.port {
                s.host_key_fingerprint = None;
            }
            s.name = validated.name;
            s.host = validated.host;
            s.port = validated.port;
            s.user = validated.user;
            s.key_id = validated.key_id;
            s.tags = validated.tags;
            s.authorized_options = validated.authorized_options;
            s.note = input.note;
            s.jump_only = input.jump_only;
            s.session_log = input.session_log && !input.jump_only;
            s.color = ess_core::model::clean_color(&input.color);
            // Rejected (loop, too deep, unknown) -> restore what was there, nothing is saved.
            if let Err(e) = v.data.set_via(id, input.via) {
                *v.data.server_mut(id)? = before;
                return Err(e);
            }
            v.save(&self.path)
        })
    }

    pub fn remove_server(&self, id: &str) -> Result<()> {
        if id.starts_with(ORG_CONN_PREFIX) {
            return Err(Error::Invalid("조직 서버는 여기서 바꾸거나 지울 수 없습니다. 조직 관리자가 관리합니다.".into()));
        }
        let name = self.with_vault(|v| Ok(v.data.server(id)?.name.clone()))?;
        self.with_vault_mut(|v| {
            v.data.remove_server(id)?;
            v.save(&self.path)
        })?;
        self.activity("server", &format!("서버를 삭제했습니다: {name}"), None);
        // The recordings of a server that is gone go with it (they are listed per server).
        let _ = ess_core::sesslog::delete_server(&self.log_root(), id);
        let _ = ess_core::reportstore::delete_server(&self.report_root(), id);
        Ok(())
    }

    // ---- 계정·권한 > 통합 (the last scan of several servers' accounts) ------------------------

    fn account_overview_file(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default().join("accounts-overview.essacc")
    }

    /// The last scan, without servers that are gone since (`None`: never scanned).
    pub fn account_overview(&self) -> Result<Option<serde_json::Value>> {
        use std::collections::HashSet;
        let (key, linux, windows) = self.with_vault(|v| {
            let linux: HashSet<_> = v.data.servers.iter().map(|s| s.id.clone()).collect();
            let windows: HashSet<_> = v.data.rdp.iter().map(|x| x.id.clone()).collect();
            Ok((v.account_snapshot_key(), linux, windows))
        })?;
        let mut snap = ess_core::acctsnap::load(&self.account_overview_file(), &key);
        for (side, known) in [("servers", &linux), ("windows", &windows)] {
            if let Some(entries) = snap.as_mut().and_then(|v| v.get_mut(side)).and_then(|v| v.as_object_mut()) {
                entries.retain(|id, _| known.contains(id));
            }
        }
        Ok(snap)
    }

    /// Keep what a scan put together.
    pub fn save_account_overview(&self, snapshot: &serde_json::Value, scanned: usize) -> Result<()> {
        let key = self.with_vault(|v| Ok((!v.is_ephemeral()).then(|| v.account_snapshot_key())))?;
        if let Some(key) = key {
            ess_core::acctsnap::save(&self.account_overview_file(), &key, snapshot)?;
        }
        self.activity("check", &format!("서버 {scanned}대의 계정·권한을 모아서 읽었습니다 (통합)"), None);
        Ok(())
    }

    // ---- saved security reports (저장된 리포트) --------------------------------------------

    fn report_root(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default().join("saved-reports")
    }

    /// Keep a security report that was just run (the JSON the screen gets). Best effort: the report is
    /// already on the screen, so a failure to store it is not an error for the caller.
    pub fn save_report(&self, server_id: &str, report: &serde_json::Value) {
        let count = |k: &str| report.get(k).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let _ = self.with_vault(|v| {
            if v.is_ephemeral() {
                return Ok(());
            }
            let meta = ess_core::reportstore::Meta {
                server_id: server_id.to_string(),
                server_name: match v.data.rdp_host(server_id) {
                    Some(h) => h.name.clone(),
                    None => v.data.server(server_id)?.name.clone(),
                },
                at: now(),
                score: report.get("score").and_then(|x| x.as_u64()).unwrap_or(0).min(100) as u8,
                good: count("good"),
                info: count("info"),
                warn: count("warn"),
                bad: count("bad"),
                unknown: count("unknown"),
                standard: report.get("standard").and_then(|x| x.as_str()).map(str::to_string),
            };
            ess_core::reportstore::save(&self.report_root(), &v.report_store_key(), &meta, report)?;
            Ok(())
        });
    }

    pub fn saved_reports(&self, server_id: Option<&str>) -> Result<Vec<ess_core::reportstore::Info>> {
        let key = self.with_vault(|v| Ok(v.report_store_key()))?;
        Ok(ess_core::reportstore::list(&self.report_root(), &key, server_id))
    }

    /// The newest saved report of every server.
    pub fn saved_reports_latest(&self) -> Result<Vec<ess_core::reportstore::Info>> {
        let key = self.with_vault(|v| Ok(v.report_store_key()))?;
        Ok(ess_core::reportstore::latest(&self.report_root(), &key))
    }

    pub fn saved_report(&self, id: &str) -> Result<(ess_core::reportstore::Meta, serde_json::Value)> {
        let key = self.with_vault(|v| Ok(v.report_store_key()))?;
        ess_core::reportstore::read(&self.report_root(), &key, id)
    }

    pub fn saved_report_delete(&self, id: &str) -> Result<()> {
        self.with_vault(|_| Ok(()))?;
        ess_core::reportstore::delete(&self.report_root(), id)?;
        self.activity("check", "저장된 리포트 하나를 삭제했습니다", id.split('/').next());
        Ok(())
    }

    pub fn saved_reports_delete_server(&self, server_id: &str) -> Result<usize> {
        self.with_vault(|_| Ok(()))?;
        let n = ess_core::reportstore::delete_server(&self.report_root(), server_id)?;
        self.activity("check", &format!("저장된 리포트 {n}개를 삭제했습니다"), Some(server_id));
        Ok(n)
    }

    // ---- session recordings (세션 기록) ---------------------------------------------------

    fn log_root(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_default().join("session-logs")
    }

    /// A writer for a new session of this server, if the server records its sessions. Old recordings
    /// are cleaned up first (age and total size). `None` = this server is not recorded.
    pub fn session_log_writer(&self, server_id: &str) -> Result<Option<ess_core::sesslog::LogWriter>> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return Ok(None);
        }
        let (key, name, days) = {
            let g = self.with_vault(|v| {
                let s = v.data.server(server_id)?;
                Ok((s.session_log && !v.is_ephemeral()).then(|| (v.session_log_key(), s.name.clone(), v.data.settings.session_log_days)))
            })?;
            match g {
                Some(x) => x,
                None => return Ok(None),
            }
        };
        let root = self.log_root();
        let now = now();
        ess_core::sesslog::prune(&root, days, ess_core::sesslog::MAX_TOTAL_BYTES, now);
        Ok(Some(ess_core::sesslog::LogWriter::create(&root, key, server_id, &name, now)?))
    }

    /// Switch the recording of a server's terminal sessions on or off (what the server edit dialog's
    /// "세션 기록 저장" does, without touching anything else). Jump-only servers have no terminal.
    pub fn set_session_log(&self, server_id: &str, on: bool) -> Result<()> {
        self.with_vault_mut(|v| {
            let s = v.data.server_mut(server_id)?;
            if on && s.jump_only {
                return Err(Error::Invalid("a jump-only server has no terminal to record".into()));
            }
            s.session_log = on;
            v.save(&self.path)
        })?;
        self.activity("settings", if on { "세션 기록을 켰습니다" } else { "세션 기록을 껐습니다" }, Some(server_id));
        Ok(())
    }

    pub fn session_logs(&self, server_id: Option<&str>) -> Result<Vec<ess_core::sesslog::LogInfo>> {
        let key = self.with_vault(|v| Ok(v.session_log_key()))?;
        Ok(ess_core::sesslog::list(&self.log_root(), &key, server_id))
    }

    /// One recording as text for the screen: (server name, start, text, cut short).
    pub fn session_log_text(&self, id: &str) -> Result<(String, u64, String, bool)> {
        let key = self.with_vault(|v| Ok(v.session_log_key()))?;
        let (meta, text, cut) = ess_core::sesslog::read_text(&self.log_root(), &key, id, ess_core::sesslog::MAX_TEXT_BYTES)?;
        Ok((meta.server_name, meta.started, text, cut))
    }

    /// The whole recording as text, for saving to a file (not cut at the screen limit).
    pub fn session_log_full_text(&self, id: &str) -> Result<(String, u64, String)> {
        let key = self.with_vault(|v| Ok(v.session_log_key()))?;
        let (meta, text, _) = ess_core::sesslog::read_text(&self.log_root(), &key, id, ess_core::sesslog::MAX_LOG_BYTES as usize + 4096)?;
        Ok((meta.server_name, meta.started, text))
    }

    pub fn session_log_delete(&self, id: &str) -> Result<()> {
        self.with_vault(|_| Ok(()))?; // only while unlocked
        ess_core::sesslog::delete(&self.log_root(), id)?;
        self.activity("settings", "세션 기록 하나를 삭제했습니다", id.split('/').next());
        Ok(())
    }

    pub fn session_log_delete_server(&self, server_id: &str) -> Result<usize> {
        self.with_vault(|_| Ok(()))?;
        let n = ess_core::sesslog::delete_server(&self.log_root(), server_id)?;
        self.activity("settings", &format!("세션 기록 {n}개를 삭제했습니다"), Some(server_id));
        Ok(n)
    }

    /// Store the host key fingerprint the user confirmed.
    pub fn trust_host_key(&self, server_id: &str, fingerprint: &str) -> Result<()> {
        if !fingerprint.starts_with("SHA256:") || fingerprint.len() > 100 || fingerprint.contains(char::is_whitespace) {
            return Err(Error::Invalid("malformed host key fingerprint".into()));
        }
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return if self.org_conn_trust(server_id, fingerprint) { Ok(()) } else { Err(Error::Invalid("server not found".into())) };
        }
        let r = self.with_vault_mut(|v| {
            v.data.server_mut(server_id)?.host_key_fingerprint = Some(fingerprint.to_string());
            v.save(&self.path)
        });
        self.logged(r, "connect", &format!("서버의 호스트 키를 믿기로 했습니다 ({fingerprint})"), Some(server_id))
    }

    /// Delete the retired keys whose keep period is over (`Settings::retired_key_days`, off by default).
    /// Only keys no server uses or still has authorized go, like a manual delete. Returns how many.
    pub fn purge_retired_keys(&self) -> Result<usize> {
        self.with_vault_mut(|v| {
            let gone = v.data.expired_retired_keys(now());
            if gone.is_empty() {
                return Ok(0);
            }
            v.data.keys.retain(|k| !gone.contains(&k.id));
            v.save(&self.path)?;
            Ok(gone.len())
        })
    }

    pub fn settings(&self) -> Result<Settings> {
        self.with_vault(|v| Ok(v.data.settings.clone()))
    }

    pub fn update_settings(&self, settings: Settings) -> Result<()> {
        if let Some(o) = &settings.default_authorized_options {
            validate_authorized_options(o)?;
        }
        let mut settings = settings;
        // the vulnerability check calls a public web service: it cannot be turned on in closed-network mode
        if settings.airgap && settings.vuln_check && !self.settings()?.vuln_check {
            return Err(Error::Invalid("폐쇄망 모드에서는 취약점 조회를 켤 수 없습니다.".into()));
        }
        settings.retired_key_days = settings.retired_key_days.min(3650);
        settings.session_log_days = settings.session_log_days.min(3650);
        ess_core::model::clean_term_settings(&mut settings);
        // the model name ends up on a command line: keep only a plain name
        settings.ai_model = settings.ai_model.trim().to_string();
        if !settings.ai_model.is_empty() && !ess_ai::model_ok(&settings.ai_model) {
            return Err(Error::Invalid("모델 이름은 영문·숫자와 . _ - : 만 쓸 수 있습니다.".into()));
        }
        let r = self.with_vault_mut(|v| {
            if v.is_ephemeral() {
                let mark = self.workspace_airgap_mark();
                if settings.airgap {
                    // a member PC just installed has no data folder yet: nothing else writes there before the login
                    if let Some(dir) = mark.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    std::fs::write(&mark, b"")?;
                } else if mark.exists() {
                    std::fs::remove_file(&mark)?;
                }
            }
            v.data.settings = settings;
            v.save(&self.path)
        });
        self.logged(r, "settings", "설정을 바꿨습니다", None)
    }

    pub fn set_login_hook(&self, hook: Option<LoginHook>) {
        *self.login_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    pub fn set_session_hook(&self, hook: Option<LoginHook>) {
        *self.session_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// [`Self::terminal_target`] for opening a terminal: a server that has an organization account is entered with it,
    /// and the vault's own entry comes back as the second try (`.3`) in case the organization's login is refused.
    /// A server that is locked (or in emergency mode) already goes through the organization and has no second try.
    #[allow(clippy::type_complexity)]
    pub fn terminal_target_session(&self, server_id: &str) -> Result<(Server, KeyEntry, Vec<Hop>, Option<(Server, KeyEntry)>)> {
        let (plain_s, plain_k, _) = self.terminal_target_plain(server_id)?;
        let (mut s, mut k, via) = self.terminal_target(server_id)?;
        if server_id.starts_with(ORG_CONN_PREFIX) || s.user != plain_s.user || k.id != plain_k.id {
            return Ok((s, k, via, None));
        }
        let hook = self.session_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some((user, key)) = hook.and_then(|h| h(server_id)) {
            s.user = user;
            k = key;
            return Ok((s, k, via, Some((plain_s, plain_k))));
        }
        Ok((s, k, via, None))
    }

    /// What a connection needs: the server, its key and the jump hosts (with their keys) in front of it. A server
    /// the organization locked is reached through the organization's account (see [`Self::set_login_hook`]).
    pub fn terminal_target(&self, server_id: &str) -> Result<(Server, KeyEntry, Vec<Hop>)> {
        let (mut s, mut k, via) = self.terminal_target_plain(server_id)?;
        if !server_id.starts_with(ORG_CONN_PREFIX) {
            let hook = self.login_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some((user, key)) = hook.and_then(|h| h(server_id)) {
                s.user = user;
                k = key;
            }
        }
        Ok((s, k, via))
    }

    /// [`Self::terminal_target`] with the vault's own entry always (what the organization's set-up work needs).
    pub fn terminal_target_plain(&self, server_id: &str) -> Result<(Server, KeyEntry, Vec<Hop>)> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            self.with_vault(|_| Ok(()))?;
            let g = self.org_conns();
            let (s, k) = g.get(server_id).ok_or_else(|| Error::Invalid("이 서버의 조직 접속이 끝났습니다. 조직 화면에서 다시 접속하세요.".into()))?;
            return Ok((s.clone(), k.clone(), Vec::new()));
        }
        self.with_vault(|v| {
            let s = v.data.server(server_id)?.clone();
            if s.ask_login {
                return Err(Error::Invalid("이 서버는 계정 없이 연결하도록 등록되어 있어, 접속할 때 계정과 비밀번호를 입력해야 하는 기능만 쓸 수 있습니다.".into()));
            }
            let k = v.data.key(&s.key_id)?.clone();
            let via = v.data.route_for(server_id)?;
            Ok((s, k, via))
        })
    }

    /// A server added as "계정 없이 연결": the account and password typed now, used for this connection only (nothing is saved).
    pub fn terminal_target_typed(&self, server_id: &str, user: &str, password: &str) -> Result<(Server, KeyEntry, Vec<Hop>)> {
        let user = user.trim();
        if !ess_ssh::valid_login_name(user) {
            return Err(Error::Invalid("계정 이름은 영문자·숫자와 . _ - 만 쓸 수 있습니다.".into()));
        }
        if password.is_empty() {
            return Err(Error::Invalid("비밀번호를 입력하세요.".into()));
        }
        let mut s = self.with_vault(|v| {
            let s = v.data.server(server_id)?.clone();
            if !s.ask_login {
                return Err(Error::Invalid("이 서버에는 저장된 계정이 있습니다.".into()));
            }
            Ok(s)
        })?;
        s.user = user.to_string();
        let k = ess_core::keys::new_password_entry("typed", password, now())?;
        Ok((s, k, Vec::new()))
    }

    /// First half of "password server -> key": checks the server logs in with a stored password and
    /// makes a fresh key for it (not saved anywhere yet). Returns (server, password entry, route, new key).
    pub fn prepare_conversion(&self, server_id: &str) -> Result<(Server, KeyEntry, Vec<Hop>, KeyEntry)> {
        let (server, pw, via) = self.terminal_target(server_id)?;
        if !pw.is_password() {
            return Err(Error::Invalid("this server already logs in with a key".into()));
        }
        let key = generate_key(&server.name, now())?;
        Ok((server, pw, via, key))
    }

    /// Second half: the key is installed on the server and proven to work — keep it and make the
    /// server use it. The password entry stays in the vault (other servers may still use it).
    pub fn finish_conversion(&self, server_id: &str, key: KeyEntry) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.server(server_id)?;
            let id = v.data.add_key(key);
            let s = v.data.server_mut(server_id)?;
            s.key_id = id;
            s.import_error.clear();
            v.save(&self.path)
        })
    }

    /// Mark a server the CSV import could not switch to a key (`message` = why), or clear the mark (empty).
    /// Kept short and on one line: it is shown next to the server.
    pub fn set_import_error(&self, server_id: &str, message: &str) -> Result<()> {
        let clean: String = message.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect();
        self.with_vault_mut(|v| {
            v.data.server_mut(server_id)?.import_error = clean.trim().to_string();
            v.save(&self.path)
        })
    }

    /// The stored `sudo` password of a server, if the user keeps one.
    ///
    /// The password `sudo` asks for is the login account's own: the registered password of that account. (A separate
    /// one an older version kept is used first while it exists — it is what worked then.)
    pub fn sudo_password(&self, server_id: &str) -> Result<Option<zeroize::Zeroizing<String>>> {
        self.with_vault(|v| {
            if let Some(p) = v.data.sudo.get(server_id) {
                return Ok(Some(zeroize::Zeroizing::new(p.expose().to_string())));
            }
            let Ok(srv) = v.data.server(server_id) else { return Ok(None) };
            Ok(account_secret(&v.data, srv).map(|p| zeroize::Zeroizing::new(p.to_string())))
        })
    }

    /// Keep (`Some`) or forget (`None`) a server's `sudo` password.
    /// Write one line of the change history (what the app changed on a server). Best effort: it must
    /// never turn a change that already happened on the server into an error.
    pub fn record_change(&self, server_id: &str, kind: &str, summary: &str, outcome: &str, detail: &str) {
        self.record_change_with(server_id, kind, summary, outcome, detail, None);
    }

    /// [`record_change`] with the values to hand back to undo it (see `ChangeRecord::revert`).
    pub fn record_change_with(&self, server_id: &str, kind: &str, summary: &str, outcome: &str, detail: &str, revert: Option<Vec<(String, String)>>) {
        let result = match outcome {
            "applied" => "적용함",
            "not_applied" => "적용하지 않음",
            "rolled_back" => "되돌림",
            "error" => "실패",
            _ => "결과 확인 필요",
        };
        self.activity(if kind == "ai" { "ai" } else { "change" }, &format!("{summary} — {result}"), Some(server_id));
        let _ = self.with_vault_mut(|v| {
            let server_name = match v.data.rdp_host(server_id) {
                Some(h) => h.name.clone(),
                None => v.data.server(server_id).map(|s| s.name.clone()).unwrap_or_else(|_| server_id.to_string()),
            };
            v.data.push_history(ess_core::ChangeRecord { at: now(), server_id: server_id.to_string(), server_name, kind: kind.to_string(), summary: summary.to_string(), outcome: outcome.to_string(), detail: detail.to_string(), revert });
            v.save(&self.path)
        });
    }

    /// The history of one server, newest first.
    pub fn change_history(&self, server_id: &str) -> Result<Vec<ess_core::ChangeRecord>> {
        self.with_vault(|v| Ok(v.data.history.iter().rev().filter(|r| r.server_id == server_id).cloned().collect()))
    }

    /// Forget the history of one server.
    pub fn clear_history(&self, server_id: &str) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.history.retain(|r| r.server_id != server_id);
            v.save(&self.path)
        })
    }

    /// Add (`id` `None`) or change a custom command.
    pub fn save_command(&self, id: Option<&str>, name: &str, command: &str) -> Result<Vec<ess_core::CustomCommand>> {
        self.with_vault_mut(|v| {
            v.data.save_command(id, name, command)?;
            v.save(&self.path)?;
            Ok(v.data.commands.clone())
        })
    }

    pub fn delete_command(&self, id: &str) -> Result<Vec<ess_core::CustomCommand>> {
        self.with_vault_mut(|v| {
            v.data.delete_command(id);
            v.save(&self.path)?;
            Ok(v.data.commands.clone())
        })
    }

    // ---- 스위치 (console devices) --------------------------------------------------------

    pub fn console(&self, id: &str) -> Result<ess_core::Console> {
        self.with_vault(|v| v.data.console(id).cloned().ok_or_else(|| Error::NotFound("console device".into())))
    }

    /// Add (empty `id`) or change a console device. Returns the whole list.
    pub fn save_console(&self, c: &ess_core::Console) -> Result<Vec<ess_core::Console>> {
        self.with_vault_mut(|v| {
            v.data.save_console(c)?;
            v.save(&self.path)?;
            Ok(v.data.consoles.clone())
        })
    }

    pub fn delete_console(&self, id: &str) -> Result<Vec<ess_core::Console>> {
        self.with_vault_mut(|v| {
            v.data.delete_console(id);
            v.save(&self.path)?;
            Ok(v.data.consoles.clone())
        })
    }

    // ---- 원격 데스크톱 (mstsc) -----------------------------------------------------------

    /// Add (empty `id`) or change a host. Returns the whole list (without passwords).
    pub fn save_rdp(&self, i: &ess_core::RdpInput) -> Result<Vec<ess_core::RdpInfo>> {
        self.with_vault_mut(|v| {
            v.data.save_rdp(i)?;
            v.save(&self.path)?;
            Ok(v.data.rdp_infos())
        })
    }

    pub fn delete_rdp(&self, id: &str) -> Result<Vec<ess_core::RdpInfo>> {
        let list = self.with_vault_mut(|v| {
            v.data.delete_rdp(id);
            v.save(&self.path)?;
            Ok(v.data.rdp_infos())
        })?;
        // its saved reports go with it, as a removed server's do
        let _ = ess_core::reportstore::delete_server(&self.report_root(), id);
        Ok(list)
    }

    /// Keep the certificate the person accepted for a host.
    pub fn set_rdp_cert(&self, id: &str, fingerprint: &str) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.set_rdp_cert(id, fingerprint)?;
            v.save(&self.path)
        })
    }

    /// The host with its password, for handing to mstsc (never returned to the screen).
    pub fn rdp_host(&self, id: &str) -> Result<ess_core::RdpHost> {
        self.with_vault(|v| v.data.rdp_host(id).cloned().ok_or_else(|| Error::NotFound("remote desktop host".into())))
    }

    // ---- 구성도 (network diagram) --------------------------------------------------------

    pub fn diagram(&self) -> Result<ess_core::Diagram> {
        self.with_vault(|v| Ok(v.data.diagram.clone()))
    }

    /// Replace the whole drawing (checked and tidied); returns what was stored.
    pub fn save_diagram(&self, d: &ess_core::Diagram) -> Result<ess_core::Diagram> {
        let d = d.checked()?;
        self.with_vault_mut(|v| {
            v.data.diagram = d.clone();
            v.save(&self.path)?;
            Ok(d)
        })
    }

    // ---- 샌드박스 --------------------------------------------------------------------------

    pub fn sandbox(&self, id: &str) -> Result<ess_core::Sandbox> {
        self.with_vault(|v| v.data.sandbox(id).cloned().ok_or_else(|| Error::NotFound("sandbox".into())))
    }

    /// Where the files of a sandbox live (its distro disk and the saved copy for 초기화): next to the vault file.
    pub fn sandbox_dir(&self, id: &str) -> Result<PathBuf> {
        if id.is_empty() || id.len() > 32 || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(Error::Invalid("invalid sandbox id".into()));
        }
        Ok(self.activity_root().join("sandboxes").join(id))
    }

    /// A new id, the lowest free port and a new key for a sandbox that is about to be made (nothing is stored yet).
    pub fn sandbox_prepare(&self) -> Result<(String, u16, KeyEntry)> {
        let port = self.with_vault(|v| v.data.free_sandbox_port().ok_or_else(|| Error::Invalid("no free sandbox port".into())))?;
        let key = ess_core::keys::generate_key("샌드박스", now())?;
        Ok((ess_core::model::new_id(), port, key))
    }

    /// Store a finished sandbox with its server entry and key.
    pub fn sandbox_add(&self, s: &ess_core::Sandbox, key: KeyEntry, host_key: Option<String>) -> Result<ess_core::Sandbox> {
        let r = self.with_vault_mut(|v| {
            let added = v.data.add_sandbox(s, key, host_key, now())?;
            v.save(&self.path)?;
            Ok(added)
        });
        if let Ok(a) = &r {
            self.activity("sandbox", &format!("샌드박스를 만들었습니다: {}", a.name), None);
        }
        r
    }

    /// The scenarios that are planted in a sandbox now.
    pub fn sandbox_set_scenarios(&self, id: &str, scenarios: Vec<String>) -> Result<()> {
        self.with_vault_mut(|v| {
            let s = v.data.sandboxes.iter_mut().find(|s| s.id == id).ok_or_else(|| Error::NotFound("sandbox".into()))?;
            s.scenarios = scenarios;
            v.save(&self.path)
        })
    }

    /// Forget a sandbox (its server entry and key too).
    pub fn sandbox_forget(&self, id: &str) -> Result<()> {
        let removed = self.with_vault_mut(|v| {
            let r = v.data.remove_sandbox(id);
            v.save(&self.path)?;
            Ok(r)
        })?;
        if let Some(s) = removed {
            self.activity("sandbox", &format!("샌드박스를 지웠습니다: {}", s.name), None);
        }
        Ok(())
    }

    pub fn order_commands(&self, ids: &[String]) -> Result<Vec<ess_core::CustomCommand>> {
        self.with_vault_mut(|v| {
            v.data.order_commands(ids);
            v.save(&self.path)?;
            Ok(v.data.commands.clone())
        })
    }

    /// The user's notes on report findings of one server.
    pub fn report_notes(&self, server_id: &str) -> Result<Vec<ess_core::ReportNote>> {
        self.with_vault(|v| Ok(v.data.report_notes.iter().filter(|n| n.server_id == server_id).cloned().collect()))
    }

    pub fn set_report_note(&self, server_id: &str, section: &str, title: &str, status_reason: Option<(&str, &str)>) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.set_report_note(server_id, section, title, status_reason, now())?;
            v.save(&self.path)
        })
    }

    /// 🛡 취약점: keep a new report and return the server's view (newest compared with the one before).
    pub fn vuln_store(&self, server_id: &str, os: &str, installed: usize, asked: usize, findings: Vec<ess_core::vuln::Finding>) -> Result<ess_core::vuln::VulnView> {
        self.with_vault_mut(|v| {
            let name = v.data.server(server_id)?.name.clone();
            let at = now();
            v.data.add_vuln_report(ess_core::vuln::VulnReport { id: ess_core::model::new_id(), server_id: server_id.to_string(), server_name: name, at, os: os.to_string(), installed, asked, findings, cut: false });
            v.save(&self.path)?;
            Ok(ess_core::vuln::view_of(v.data.vuln_reports.iter().filter(|r| r.server_id == server_id).cloned().collect()))
        })
    }

    pub fn vuln_view(&self, server_id: &str) -> Result<ess_core::vuln::VulnView> {
        self.with_vault(|v| Ok(ess_core::vuln::view_of(v.data.vuln_reports.iter().filter(|r| r.server_id == server_id).cloned().collect())))
    }

    /// Everything the app holds that must never be sent to an AI: kept sudo passwords and the
    /// passwords of password-type entries. (Private keys are caught by their own armour.)
    pub fn ai_secrets(&self) -> Result<zeroize::Zeroizing<Vec<String>>> {
        self.with_vault(|v| {
            let mut out: Vec<String> = v.data.sudo.values().chain(v.data.root.values()).map(|p| p.expose().to_string()).collect();
            out.extend(v.data.keys.iter().filter(|k| k.is_password()).map(|k| k.private_openssh.expose().to_string()));
            // registered accounts' passwords (the sudo password is the login account's own) and the ones waiting to be applied
            for a in v.data.accounts.values().flatten() {
                out.push(a.password.expose().to_string());
                out.extend(a.next_password.as_ref().map(|p| p.expose().to_string()));
            }
            out.retain(|p| !p.is_empty());
            Ok(zeroize::Zeroizing::new(out)) // every string is wiped when the list is dropped
        })
    }

    /// Saved conversations, most recently used first (without their messages).
    pub fn chat_list(&self) -> Result<Vec<ChatInfo>> {
        self.with_vault(|v| {
            let mut l: Vec<ChatInfo> = v.data.chats.iter().map(|c| ChatInfo { id: c.id.clone(), title: c.title.clone(), updated: c.updated, count: c.messages.len() }).collect();
            l.sort_by_key(|c| std::cmp::Reverse(c.updated));
            Ok(l)
        })
    }

    pub fn chat_get(&self, id: &str) -> Result<Option<ess_core::Chat>> {
        self.with_vault(|v| Ok(v.data.chats.iter().find(|c| c.id == id).cloned()))
    }

    pub fn chat_save(&self, chat: ess_core::Chat) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.save_chat(chat);
            v.save(&self.path)
        })
    }

    /// Delete one conversation (`Some(id)`) or all of them (`None`).
    pub fn chat_delete(&self, id: Option<&str>) -> Result<()> {
        self.with_vault_mut(|v| {
            match id {
                Some(id) => v.data.chats.retain(|c| c.id != id),
                None => v.data.chats.clear(),
            }
            v.save(&self.path)
        })
    }

    /// The kept root password of a server: for a `sudo` that asks for root's password.
    pub fn root_password(&self, server_id: &str) -> Result<Option<zeroize::Zeroizing<String>>> {
        self.with_vault(|v| Ok(root_secret(&v.data, server_id).map(|p| zeroize::Zeroizing::new(p.to_string()))))
    }

    /// Keep (`Some`) or forget (`None`) a server's root password.
    pub fn set_root_password(&self, server_id: &str, password: Option<&str>) -> Result<()> {
        let password = password.filter(|p| !p.is_empty());
        let r = self.with_vault_mut(|v| {
            v.data.server(server_id)?;
            match password {
                Some(p) => keep_root_password(&mut v.data, server_id, p)?,
                None => forget_root_password(&mut v.data, server_id)?,
            }
            v.save(&self.path)
        });
        self.logged(r, "server", if password.is_some() { "root 비밀번호를 저장했습니다" } else { "저장해 둔 root 비밀번호를 지웠습니다" }, Some(server_id))
    }

    pub fn set_sudo_password(&self, server_id: &str, password: Option<&str>) -> Result<()> {
        let saved = password.is_some_and(|p| !p.is_empty());
        let r = self.set_sudo_password_inner(server_id, password);
        self.logged(r, "server", if saved { "sudo 비밀번호를 저장했습니다" } else { "저장해 둔 sudo 비밀번호를 지웠습니다" }, Some(server_id))
    }

    fn set_sudo_password_inner(&self, server_id: &str, password: Option<&str>) -> Result<()> {
        self.with_vault_mut(|v| {
            let srv = v.data.server(server_id)?;
            let (user, via_key) = (srv.user.clone(), v.data.key(&srv.key_id).map(|k| !k.is_password()).unwrap_or(false));
            match password.filter(|p| !p.is_empty()) {
                // the login account is logged in with a key: its own password is the sudo password, kept as the
                // registered account's password (made now when it is not registered yet)
                Some(p) if via_key && ess_ssh::valid_login_name(&user) => {
                    let list = v.data.accounts.entry(server_id.to_string()).or_default();
                    match list.iter_mut().find(|a| a.user == user) {
                        Some(a) => {
                            if a.password.expose() != p {
                                a.password = ess_core::model::Secret::new(p);
                                a.next_password = None;
                            }
                        }
                        None => list.push(ess_core::ManagedAccount {
                            id: ess_core::model::new_id(),
                            user: user.clone(),
                            note: String::new(),
                            created_at: now(),
                            changed_at: None,
                            policy: None,
                            password: ess_core::model::Secret::new(p),
                            next_password: None,
                            key_id: None,
                        }),
                    }
                    v.data.sudo.remove(server_id);
                }
                Some(p) => {
                    v.data.sudo.insert(server_id.to_string(), ess_core::model::Secret::new(p));
                }
                None => {
                    v.data.sudo.remove(server_id);
                }
            }
            v.save(&self.path)
        })
    }

    /// A password typed in the server dialog that the server has been shown to have: keep it. On a server ESS signs
    /// in to with a password it is the login password from now on (unless other servers share that entry).
    pub fn keep_verified_password(&self, server_id: &str, password: &str) -> Result<()> {
        let adopted = self.with_vault_mut(|v| {
            let kid = v.data.server(server_id)?.key_id.clone();
            let shared = v.data.servers.iter().any(|s| s.id != server_id && s.key_id == kid);
            let Some(k) = v.data.keys.iter_mut().find(|k| k.id == kid) else { return Ok(false) };
            if !k.is_password() || shared || k.next_password.is_some() {
                return Ok(false);
            }
            k.private_openssh = ess_core::model::Secret::new(password);
            v.data.sudo.remove(server_id);
            v.save(&self.path)?;
            Ok(true)
        })?;
        if !adopted {
            return self.set_sudo_password(server_id, Some(password));
        }
        self.activity("server", "접속 비밀번호 기록을 바꿨습니다", Some(server_id));
        Ok(())
    }

    /// The password box of the server dialog was erased: forget the kept `sudo` password and the one registered for the
    /// login account (the registration itself stays). A password the server is logged in with is not touched.
    pub fn erase_sudo_password(&self, server_id: &str) -> Result<()> {
        let r = self.with_vault_mut(|v| {
            let user = v.data.server(server_id)?.user.clone();
            if let Some(a) = v.data.accounts.get_mut(server_id).and_then(|l| l.iter_mut().find(|a| a.user == user)) {
                if a.next_password.is_some() {
                    return Err(Error::Invalid("이 계정의 비밀번호 회전이 끝나지 않았습니다. 계정 관리에서 마친 뒤에 지워 주세요.".into()));
                }
                a.password = ess_core::model::Secret::new("");
            }
            v.data.sudo.remove(server_id);
            v.save(&self.path)
        });
        self.logged(r, "server", "저장해 둔 sudo 비밀번호를 지웠습니다", Some(server_id))
    }

    /// Should connecting to this server install folder tracking if it is missing?
    /// Yes unless the user removed it from this server on purpose (there is no global switch any more).
    pub fn should_auto_track(&self, server_id: &str) -> Result<bool> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            // an organization login leaves nothing behind on the server: no tracking hook, no ~/.vimrc
            return self.with_vault(|_| Ok(false));
        }
        self.with_vault(|v| {
            // Look the server up first so an unknown id is an error whatever the setting says.
            let opted_out = v.data.server(server_id)?.auto_tracking_off;
            Ok(!opted_out)
        })
    }

    /// Should connecting look at this server's `vi` (read-only) to hint about Vi-compatible mode?
    pub fn should_probe_vi(&self, server_id: &str) -> Result<bool> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return self.with_vault(|_| Ok(false));
        }
        self.with_vault(|v| Ok(!v.data.server(server_id)?.vi_hint_off))
    }

    /// Should connecting repair a Vi-compatible `vi` by creating `~/.vimrc`? Yes unless the user switched it off
    /// for this server (by undoing the fix or silencing the hint).
    pub fn should_auto_fix_vi(&self, server_id: &str) -> Result<bool> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return self.with_vault(|_| Ok(false));
        }
        self.with_vault(|v| Ok(!v.data.server(server_id)?.vi_hint_off))
    }

    /// "Don't show the vi hint again" for this server.
    pub fn set_vi_hint_off(&self, server_id: &str, off: bool) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.server_mut(server_id)?.vi_hint_off = off;
            v.save(&self.path)
        })
    }

    /// Remember that the user removed (`off = true`) or deliberately installed (`false`) folder
    /// tracking on this server, so connecting does not undo their choice.
    pub fn set_auto_tracking_off(&self, server_id: &str, off: bool) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.server_mut(server_id)?.auto_tracking_off = off;
            v.save(&self.path)
        })
    }

    // ---- rotation ----------------------------------------------------------------------

    /// Rotate `old_key_id` across all servers using it. Blocking; run on a worker thread.
    /// `progress(done, total)` is called after every server.
    pub fn rotate(
        &self,
        old_key_id: &str,
        resume_key_id: Option<String>,
        only_servers: Option<Vec<String>>,
        concurrency: usize,
        timeouts: Timeouts,
        mut progress: impl FnMut(usize, usize) + Send,
    ) -> Result<RotationReport> {
        // Take a working copy; block other mutations while the rotation runs.
        let mut data = {
            let mut g = self.inner();
            if g.rotating {
                return Err(Error::Invalid("a rotation is already running".into()));
            }
            let v = g.vault.as_ref().ok_or_else(|| Error::Invalid("vault is locked".into()))?;
            let data = v.data.clone();
            g.rotating = true;
            g.last_activity = Instant::now();
            data
        };
        let picked = |s: &Server| only_servers.as_ref().map_or(true, |ids| ids.contains(&s.id));
        let total = data.servers.iter().filter(|s| s.key_id == old_key_id && picked(s)).count();
        let old = old_key_id.to_string();
        let ids = only_servers.clone();

        let result = (|| {
            let exec = SshExecutor::new(timeouts)?;
            let mut opts = RotateOptions::new(now());
            opts.concurrency = concurrency;
            opts.resume_key_id = resume_key_id;
            opts.only_servers = ids;
            let mut persist = |d: &ess_core::VaultData| -> Result<()> {
                let mut g = self.inner();
                g.last_activity = Instant::now();
                let v = g.vault.as_mut().ok_or_else(|| Error::Invalid("vault was locked during rotation".into()))?;
                v.data = d.clone();
                v.save(&self.path)?;
                let done = total.saturating_sub(d.servers.iter().filter(|s| s.key_id == old && picked(s)).count());
                progress(done, total);
                Ok(())
            };
            rotate_key(&mut data, old_key_id, &exec, &opts, &mut persist)
        })();

        self.inner().rotating = false;
        result
    }

    // ---- terminals ---------------------------------------------------------------------

    pub async fn register_terminal(&self, id: String, handle: TerminalHandle) {
        self.terminals.lock().await.insert(id, handle);
    }

    pub async fn terminal(&self, id: &str) -> Result<TerminalHandle> {
        self.touch();
        self.terminals.lock().await.get(id).cloned().ok_or_else(|| Error::NotFound("terminal session".into()))
    }

    pub async fn forget_terminal(&self, id: &str) {
        self.terminals.lock().await.remove(id);
    }

    /// Close every terminal, folder panel and port forward (lock, quit, auto-lock).
    pub async fn close_all_terminals(&self) {
        self.stop_forwards(None).await;
        let all: Vec<_> = self.terminals.lock().await.drain().map(|(_, h)| h).collect();
        for h in all {
            h.close().await;
        }
        self.browser_servers.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let browsers: Vec<_> = self.browsers.lock().await.drain().map(|(_, b)| b).collect();
        for b in browsers {
            if let Some(b) = Arc::into_inner(b) {
                b.close().await;
            }
        }
    }

    // ---- custom logs -----------------------------------------------------------------

    /// The custom logs registered for a server (servers that come from an organization have none).
    pub fn custom_log_list(&self, server_id: &str) -> Result<Vec<ess_core::CustomLog>> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return Ok(Vec::new());
        }
        self.with_vault(|v| Ok(v.data.custom_logs(server_id)?.to_vec()))
    }

    /// Register a file or folder of a server as a custom log. Returns its id.
    pub fn custom_log_add(&self, server_id: &str, label: &str, path: &str, dir: bool) -> Result<String> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return Err(Error::Invalid("조직이 허락한 서버에는 커스텀 로그를 등록할 수 없습니다.".into()));
        }
        self.with_vault_mut(|v| {
            let id = v.data.add_custom_log(server_id, label, path, dir)?;
            v.save(&self.path)?;
            Ok(id)
        })
    }

    pub fn custom_log_rename(&self, server_id: &str, id: &str, label: &str) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.rename_custom_log(server_id, id, label)?;
            v.save(&self.path)
        })
    }

    pub fn custom_log_delete(&self, server_id: &str, id: &str) -> Result<()> {
        self.with_vault_mut(|v| {
            v.data.delete_custom_log(server_id, id)?;
            v.save(&self.path)
        })
    }

    // ---- port forwards ---------------------------------------------------------------

    /// The saved forwards of a server.
    pub fn forward_list(&self, server_id: &str) -> Result<Vec<Forward>> {
        if server_id.starts_with(ORG_CONN_PREFIX) {
            return Ok(Vec::new());
        }
        self.with_vault(|v| Ok(v.data.server(server_id)?.forwards.clone()))
    }

    /// Add (`id` = `None`) or change a saved forward. A switched-on forward cannot be changed.
    pub fn forward_save(&self, server_id: &str, id: Option<&str>, input: ForwardInput) -> Result<String> {
        if let Some(id) = id {
            if self.forward_in_use(id) {
                return Err(Error::Invalid("켜져 있는 포워딩은 고칠 수 없습니다. 먼저 끄세요.".into()));
            }
        }
        self.with_vault_mut(|v| {
            let fid = v.data.save_forward(server_id, id, input)?;
            v.save(&self.path)?;
            Ok(fid)
        })
    }

    /// Delete a saved forward (switching it off first if it is on).
    pub async fn forward_delete(&self, server_id: &str, id: &str) -> Result<()> {
        self.with_vault(|v| v.data.forward(server_id, id).map(|_| ()))?;
        self.stop_forward(id).await;
        self.with_vault_mut(|v| {
            v.data.delete_forward(server_id, id)?;
            v.save(&self.path)
        })
    }

    fn forward_in_use(&self, id: &str) -> bool {
        self.forwards_starting.lock().unwrap_or_else(|e| e.into_inner()).contains_key(id)
            || self.forwards.try_lock().map(|m| m.get(id).is_some_and(|a| a.handle.info().phase == ForwardPhase::Running)).unwrap_or(true)
    }

    /// Switch a saved forward on: its own SSH connection (through the jump hosts, with host key
    /// pinning, like a terminal), listening on 127.0.0.1 only.
    pub async fn forward_start(&self, server_id: &str, id: &str) -> Result<()> {
        let (server, key, via, fwd) = self.with_vault(|v| {
            let fwd = v.data.forward(server_id, id)?.clone();
            let s = v.data.server(server_id)?.clone();
            let k = v.data.key(&s.key_id)?.clone();
            let via = v.data.route_for(server_id)?;
            Ok((s, k, via, fwd))
        })?;
        {
            // A forward that dropped is replaced by the new attempt; one that works is left alone.
            let mut active = self.forwards.lock().await;
            if let Some(a) = active.get(id) {
                if a.handle.info().phase == ForwardPhase::Running {
                    return Err(Error::Invalid("이미 켜져 있습니다.".into()));
                }
                if let Some(old) = active.remove(id) {
                    old.handle.stop().await;
                }
            }
            let mut starting = self.forwards_starting.lock().unwrap_or_else(|e| e.into_inner());
            if starting.contains_key(id) {
                return Err(Error::Invalid("지금 켜는 중입니다.".into()));
            }
            // Name the culprit when it is another forward of this app (the OS would only say "in use").
            let taken = active
                .values()
                .filter(|a| a.handle.info().phase == ForwardPhase::Running)
                .map(|a| (a.local_port, a.name.clone()))
                .chain(starting.values().map(|(port, _, name)| (*port, name.clone())))
                .find(|(port, _)| *port == fwd.local_port);
            if let Some((port, name)) = taken {
                return Err(Error::Invalid(format!("이 PC의 {port}번 포트는 이미 '{name}' 포워딩이 쓰고 있습니다. 그것을 먼저 끄거나 다른 출발지 포트를 고르세요.")));
            }
            starting.insert(id.to_string(), (fwd.local_port, server_id.to_string(), fwd.name.clone()));
        }
        self.touch();
        let started = ess_ssh::start_forward(&server, &key, &via, &fwd, Timeouts::default()).await;
        let mut active = self.forwards.lock().await;
        self.forwards_starting.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        let handle = started?;
        // The vault may have been locked while we connected: nothing may stay on then. Checked while
        // holding the map, which `stop_forwards` also needs, so a lock cannot slip in between.
        if self.inner().vault.is_none() {
            handle.stop().await;
            return Err(Error::Invalid("볼트가 잠겨 포워딩을 켜지 않았습니다.".into()));
        }
        active.insert(id.to_string(), ActiveForward { server_id: server_id.to_string(), name: fwd.name, local_port: fwd.local_port, handle });
        Ok(())
    }

    /// Switch a forward off (also forgets a dropped one). Nothing happens if it is not on.
    pub async fn stop_forward(&self, id: &str) {
        let a = self.forwards.lock().await.remove(id);
        if let Some(a) = a {
            a.handle.stop().await;
        }
        self.touch();
    }

    /// Switch off every forward (`None`) or those of one server.
    pub async fn stop_forwards(&self, server_id: Option<&str>) {
        let all: Vec<_> = {
            let mut m = self.forwards.lock().await;
            let ids: Vec<String> = m.iter().filter(|(_, a)| server_id.map_or(true, |s| a.server_id == s)).map(|(k, _)| k.clone()).collect();
            ids.into_iter().filter_map(|k| m.remove(&k)).collect()
        };
        for a in all {
            a.handle.stop().await;
        }
    }

    /// Live state of every forward that is on, dropped or connecting. Does not count as user
    /// activity (the screen polls it).
    pub async fn forward_states(&self) -> Vec<ForwardStatus> {
        let mut out: Vec<ForwardStatus> = self
            .forwards_starting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, (_, sid, _))| ForwardStatus {
                server_id: sid.clone(),
                forward_id: id.clone(),
                state: ForwardState::Starting,
                detail: String::new(),
                last_error: None,
                active: 0,
                total: 0,
            })
            .collect();
        for (id, a) in self.forwards.lock().await.iter() {
            let i = a.handle.info();
            out.push(ForwardStatus {
                server_id: a.server_id.clone(),
                forward_id: id.clone(),
                state: match i.phase {
                    ForwardPhase::Running => ForwardState::Running,
                    ForwardPhase::Dropped => ForwardState::Dropped,
                },
                detail: i.detail,
                last_error: i.last_error,
                active: i.active,
                total: i.total,
            });
        }
        out
    }

    // ---- folder panels ---------------------------------------------------------------

    pub async fn register_browser(&self, browser: Browser, server_id: &str) -> String {
        let id = ess_core::model::new_id();
        self.browsers.lock().await.insert(id.clone(), Arc::new(browser));
        self.browser_servers.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), server_id.to_string());
        id
    }

    /// The server a folder panel is open on.
    pub fn browser_server(&self, id: &str) -> Option<String> {
        self.browser_servers.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }

    pub async fn browser(&self, id: &str) -> Result<Arc<Browser>> {
        self.touch();
        self.browsers.lock().await.get(id).cloned().ok_or_else(|| Error::NotFound("folder panel".into()))
    }

    pub async fn close_browser(&self, id: &str) {
        self.browser_servers.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        let b = self.browsers.lock().await.remove(id);
        if let Some(b) = b.and_then(Arc::into_inner) {
            b.close().await;
        }
    }

    pub fn set_download_dir(&self, dir: PathBuf) {
        *self.last_download_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir);
    }

    pub fn download_dir(&self) -> Option<PathBuf> {
        self.last_download_dir.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_local_panel_dir(&self, dir: Option<String>) {
        *self.local_panel_dir.lock().unwrap_or_else(|e| e.into_inner()) = dir;
    }

    /// Local files to upload from the panel (see `ess_core::localfs::panel_sources`).
    pub fn panel_sources(&self, dir: &str, names: &[String]) -> std::result::Result<Vec<PathBuf>, String> {
        let listed = self.local_panel_dir.lock().unwrap_or_else(|e| e.into_inner()).clone();
        ess_core::localfs::panel_sources(listed.as_deref(), dir, names)
    }

    /// The local folder a download from the panel may be saved in (see `ess_core::localfs::panel_target`).
    pub fn panel_target(&self, dir: &str) -> std::result::Result<PathBuf, String> {
        let listed = self.local_panel_dir.lock().unwrap_or_else(|e| e.into_inner()).clone();
        ess_core::localfs::panel_target(listed.as_deref(), dir)
    }
}

/// The member product has no personal vault: only what it still has is tested there (see `member_edition_tests`).
#[cfg(all(test, feature = "member"))]
mod member_edition_tests {
    use super::*;

    #[test]
    fn the_member_product_has_no_personal_vault_only_the_temporary_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let s = Service::new(dir.path().join("vault.ess"));
        assert_eq!(EDITION, "member");
        assert!(s.create("a-long-password").unwrap_err().to_string().contains("개인 금고가 없습니다"));
        assert!(s.unlock("a-long-password").is_err());
        assert!(s.unlock_with_recovery("x", "a-long-password").is_err());
        assert!(s.stage_backup(vec![1, 2, 3]).is_err());
        assert!(s.make_backup("a", "b", Default::default(), None).is_err());
        assert!(!dir.path().join("vault.ess").exists(), "nothing is ever written");
        // what it has: the empty workspace in memory
        s.workspace_open().unwrap();
        assert!(s.status().unlocked && s.status().workspace);
        s.generate_key("k").ok();
        assert!(!dir.path().join("vault.ess").exists(), "the workspace never reaches the disk");
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none(), "no file of any kind");
    }
}

#[cfg(all(test, not(feature = "member")))]
mod tests {
    use super::*;

    fn svc() -> (Service, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (Service::new(dir.path().join("vault.ess")), dir)
    }

    #[test]
    fn the_kept_account_overview_drops_only_servers_that_are_gone() {
        let (s, _dir) = svc();
        s.create("correct horse battery").unwrap();
        let rdp = s
            .save_rdp(&ess_core::RdpInput { id: String::new(), name: "win".into(), host: "10.0.0.9".into(), port: 3389, user: String::new(), domain: String::new(), note: String::new(), password: None })
            .unwrap();
        let id = rdp[0].id.clone();
        let mut windows = serde_json::Map::new();
        windows.insert(id.clone(), serde_json::json!({ "at": 1 }));
        windows.insert("gone".into(), serde_json::json!({ "at": 1 }));
        s.save_account_overview(&serde_json::json!({ "version": 1, "servers": { "gone": {} }, "windows": windows }), 1).unwrap();
        let kept = s.account_overview().unwrap().unwrap();
        assert_eq!(kept["windows"].as_object().unwrap().keys().collect::<Vec<_>>(), vec![&id]);
        assert!(kept["servers"].as_object().unwrap().is_empty());
    }

    fn input(key_id: &str) -> ServerInput {
        ServerInput {
            name: "web".into(),
            host: "10.0.0.1".into(),
            port: 22,
            user: "root".into(),
            key_id: key_id.into(),
            tags: vec![],
            authorized_options: None,
            note: String::new(),
            via: None,
            jump_only: false,
            session_log: false,
            color: String::new(),
            ask_login: false,
        }
    }

    fn first_key(s: &Service) -> String {
        s.overview().unwrap().keys[0].id.clone()
    }

    #[test]
    fn the_member_workspace_holds_nothing_personal_and_writes_nothing() {
        let (s, d) = svc();
        s.workspace_open().unwrap();
        let st = s.status();
        assert!(st.unlocked && st.workspace && !st.exists);
        let ov = s.overview().unwrap();
        assert!(ov.workspace && ov.servers.is_empty() && ov.keys.is_empty());
        // things that would normally leave a trace on disk
        s.activity("vault", "x", None);
        s.save_report("nope", &serde_json::json!({ "score": 50 }));
        assert!(s.activity_list(10).unwrap().is_empty());
        s.lock().unwrap();
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0, "nothing may be written for a workspace");
        assert!(!s.status().unlocked);
        // a vault that is open already is not replaced
        s.create("a-long-password").unwrap();
        assert!(s.workspace_open().is_err());
        assert!(!s.overview().unwrap().workspace);
    }

    #[test]
    fn a_workspace_stays_in_closed_network_mode_after_a_restart() {
        let (s, d) = svc();
        s.workspace_open().unwrap();
        let mut set = s.settings().unwrap();
        assert!(!set.airgap);
        set.airgap = true;
        s.update_settings(set.clone()).unwrap();
        s.lock().unwrap();
        s.workspace_open().unwrap();
        assert!(s.settings().unwrap().airgap, "the choice is kept");
        set.airgap = false;
        s.update_settings(set).unwrap();
        s.lock().unwrap();
        s.workspace_open().unwrap();
        assert!(!s.settings().unwrap().airgap);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0, "off again: nothing is left behind");
    }

    #[test]
    fn closed_network_mode_can_be_chosen_on_a_pc_with_no_data_folder_yet() {
        let dir = tempfile::tempdir().unwrap();
        let s = Service::new(dir.path().join("not-made-yet").join("vault.ess"));
        s.workspace_open().unwrap();
        let mut set = s.settings().unwrap();
        set.airgap = true;
        s.update_settings(set).unwrap();
        s.lock().unwrap();
        s.workspace_open().unwrap();
        assert!(s.settings().unwrap().airgap);
    }

    #[test]
    fn unlocking_the_personal_vault_drops_what_the_workspace_connected() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.lock().unwrap();
        s.workspace_open().unwrap();
        assert!(s.org_conns().is_empty());
        s.unlock("a-long-password").unwrap();
        assert!(!s.status().workspace);
    }

    #[test]
    fn create_lock_unlock_cycle() {
        let (s, _d) = svc();
        assert!(!s.status().exists);
        let rk = s.create("a-long-password").unwrap();
        assert!(!rk.is_empty() && s.status().unlocked && s.status().exists);
        s.generate_key("main").unwrap();
        s.lock().unwrap();
        assert!(!s.status().unlocked);
        assert!(s.overview().is_err(), "locked vault serves nothing");
        assert!(s.unlock("wrong-password!!").is_err());
        s.unlock("a-long-password").unwrap();
        assert_eq!(s.overview().unwrap().keys.len(), 1);
        assert!(s.create("another-long-password").is_err(), "must not overwrite an existing vault");
    }

    #[test]
    fn backup_file_moves_servers_to_a_new_vault_and_needs_both_passwords() {
        use ess_core::backup::{BackupOptions, MergeOptions};
        let (a, _da) = svc();
        a.create("master-password-a").unwrap();
        a.generate_key("main").unwrap();
        let kid = first_key(&a);
        a.add_server(input(&kid)).unwrap();
        // the master password is asked again, and the backup password must be long enough
        assert!(a.make_backup("not-the-master-pw", "backup-password-1", BackupOptions::default(), None).is_err());
        assert!(a.make_backup("master-password-a", "short", BackupOptions::default(), None).is_err());
        let bytes = a.make_backup("master-password-a", "backup-password-1", BackupOptions::default(), None).unwrap();

        let (b, _db) = svc();
        b.create("master-password-b").unwrap();
        assert!(b.open_staged_backup("backup-password-1").is_err(), "nothing staged yet");
        b.stage_backup(bytes.clone()).unwrap();
        assert!(b.open_staged_backup("master-password-a").is_err(), "the backup has its own password");
        let sum = b.open_staged_backup("backup-password-1").unwrap();
        assert_eq!((sum.servers, sum.keys), (1, 0));
        let rep = b.load_staged_backup(MergeOptions { settings: true }, None).unwrap();
        assert_eq!((rep.servers_added, rep.servers_without_key), (1, 1));
        // it was saved: still there after a lock and unlock
        b.lock().unwrap();
        b.unlock("master-password-b").unwrap();
        assert_eq!(b.overview().unwrap().servers.len(), 1);
        // a locked vault takes no backup, and locking forgets a staged file
        b.stage_backup(bytes).unwrap();
        b.lock().unwrap();
        assert!(b.open_staged_backup("backup-password-1").is_err());
    }

    #[test]
    fn the_organization_travels_in_the_vault_backup_and_its_key_stays_in_the_vault() {
        use ess_core::backup::{BackupOptions, MergeOptions};
        let (a, da) = svc();
        a.create("master-password-a").unwrap();
        let org_a = da.path().join("organization.ess-org");
        std::fs::write(&org_a, b"pretend this is the encrypted organization file").unwrap();
        // no key in the vault yet: asking for the organization is refused rather than leaving it out silently
        let opts = BackupOptions { org: true, ..Default::default() };
        assert!(a.make_backup("master-password-a", "backup-password-1", opts, Some(&org_a)).is_err());
        assert!(a.org_key().is_none());
        a.set_org_key(Some("the-key-of-the-org-file")).unwrap();
        assert_eq!(a.org_key().unwrap().as_str(), "the-key-of-the-org-file");
        // the key survives a lock and unlock (it lives in the encrypted vault)
        a.lock().unwrap();
        a.unlock("master-password-a").unwrap();
        assert_eq!(a.org_key().unwrap().as_str(), "the-key-of-the-org-file");
        // without the option the organization stays out
        let plain = a.make_backup("master-password-a", "backup-password-1", BackupOptions::default(), Some(&org_a)).unwrap();
        let bytes = a.make_backup("master-password-a", "backup-password-1", opts, Some(&org_a)).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("pretend"), "the file is encrypted with the backup");

        let (b, db) = svc();
        b.create("master-password-b").unwrap();
        let org_b = db.path().join("organization.ess-org");
        b.stage_backup(plain).unwrap();
        assert!(!b.open_staged_backup("backup-password-1").unwrap().org);
        b.load_staged_backup(MergeOptions::default(), Some(&org_b)).unwrap();
        assert!(!org_b.exists() && b.org_key().is_none());
        b.stage_backup(bytes.clone()).unwrap();
        assert!(b.open_staged_backup("backup-password-1").unwrap().org);
        let rep = b.load_staged_backup(MergeOptions::default(), Some(&org_b)).unwrap();
        assert!(rep.org_restored && !rep.org_skipped);
        assert_eq!(std::fs::read(&org_b).unwrap(), b"pretend this is the encrypted organization file");
        assert_eq!(b.org_key().unwrap().as_str(), "the-key-of-the-org-file");
        // loading it again never replaces an organization this PC already has
        b.stage_backup(bytes).unwrap();
        b.open_staged_backup("backup-password-1").unwrap();
        let rep = b.load_staged_backup(MergeOptions::default(), Some(&org_b)).unwrap();
        assert!(rep.org_skipped && !rep.org_restored);
    }

    #[test]
    fn weak_passwords_rejected() {
        let (s, _d) = svc();
        assert!(s.create("short").is_err());
        assert!(!s.status().exists);
    }

    #[test]
    fn recovery_flow_resets_password_and_recovery_key() {
        let (s, _d) = svc();
        let rk = s.create("first-password-1").unwrap();
        s.generate_key("k").unwrap();
        s.lock().unwrap();
        let rk2 = s.unlock_with_recovery(&rk, "second-password-2").unwrap();
        assert_ne!(rk, rk2);
        s.lock().unwrap();
        assert!(s.unlock("first-password-1").is_err());
        s.unlock("second-password-2").unwrap();
        assert_eq!(s.overview().unwrap().keys.len(), 1);
        s.lock().unwrap();
        assert!(s.unlock_with_recovery(&rk, "third-password-3").is_err(), "old recovery key is dead");
    }

    #[test]
    fn change_password_requires_current() {
        let (s, _d) = svc();
        s.create("original-password").unwrap();
        assert!(s.change_password("not-the-password", "new-password-123").is_err());
        s.change_password("original-password", "new-password-123").unwrap();
        s.lock().unwrap();
        assert!(s.unlock("original-password").is_err());
        assert!(s.unlock("new-password-123").is_ok());
    }

    #[test]
    fn a_screen_lock_locks_at_once_but_waits_for_a_rotation_and_respects_never() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.inner().rotating = true;
        assert!(!s.lock_for_screen_lock() && s.status().unlocked, "a running rotation is never cut off");
        s.inner().rotating = false;
        assert!(s.tick() && !s.status().unlocked, "the waiting lock happens as soon as the rotation is over");

        s.unlock("a-long-password").unwrap();
        assert!(s.lock_for_screen_lock(), "locks at once although the idle time (300 s) is far from over");
        assert!(!s.status().unlocked);
        assert!(!s.lock_for_screen_lock(), "nothing to lock when already locked");

        s.unlock("a-long-password").unwrap();
        s.inner().rotating = true;
        assert!(!s.lock_for_screen_lock());
        s.inner().rotating = false;
        s.touch();
        assert!(!s.tick() && s.status().unlocked, "the user came back before the lock happened: it is dropped");

        let mut st = s.overview().unwrap().settings;
        st.auto_lock_secs = 0;
        s.update_settings(st).unwrap();
        assert!(!s.lock_for_screen_lock());
        assert!(s.status().unlocked, "auto-lock \"never\" is respected");
        assert!(!s.tick(), "and no lock request is left waiting");
    }

    #[test]
    fn vault_info_shows_the_file_and_remembers_the_last_backup() {
        let (s, d) = svc();
        s.create("a-long-password").unwrap();
        let i = s.vault_info().unwrap();
        assert_eq!(i.path, d.path().join("vault.ess").display().to_string());
        assert!(i.size > 0 && i.modified > 0);
        assert_eq!(i.last_backup_at, 0, "no backup yet");
        s.note_backup().unwrap();
        assert!(s.vault_info().unwrap().last_backup_at > 0);
        s.lock().unwrap();
        assert!(s.vault_info().is_err(), "nothing is shown while locked");
        s.unlock("a-long-password").unwrap();
        assert!(s.vault_info().unwrap().last_backup_at > 0, "it survives a restart (it is saved in the vault)");
    }

    #[test]
    fn the_organization_can_only_shorten_the_idle_lock() {
        assert_eq!(effective_idle_secs(300, None), 300);
        assert_eq!(effective_idle_secs(300, Some(0)), 300);
        assert_eq!(effective_idle_secs(300, Some(60)), 60, "shorter wins");
        assert_eq!(effective_idle_secs(30, Some(600)), 30, "a member cannot be made to wait longer than they chose");
        assert_eq!(effective_idle_secs(0, Some(600)), 600, "'never' does not escape the requirement");
        assert_eq!(effective_idle_secs(0, None), 0);
    }

    #[test]
    fn the_organization_requirement_locks_an_idle_workspace() {
        let (s, _d) = svc();
        s.workspace_open().unwrap();
        {
            let mut g = s.inner();
            g.vault.as_mut().unwrap().data.settings.auto_lock_secs = 0; // the PC itself never locks
            g.last_activity -= Duration::from_secs(1000);
        }
        assert!(!s.tick(), "nothing is required yet");
        s.set_org_idle_cap(Some(600));
        assert!(s.tick(), "the organization's ten minutes are over");
        assert!(!s.status().unlocked);
    }

    #[test]
    fn auto_lock_after_idle() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        assert!(!s.tick(), "fresh activity keeps it open");
        let mut st = s.overview().unwrap().settings;
        st.auto_lock_secs = 1;
        s.update_settings(st).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(s.tick());
        assert!(!s.status().unlocked);
        s.unlock("a-long-password").unwrap();
        let mut st = s.overview().unwrap().settings;
        st.auto_lock_secs = 0;
        s.update_settings(st).unwrap();
        s.inner().last_activity -= Duration::from_secs(10_000);
        assert!(!s.tick(), "0 disables auto-lock");
    }

    #[test]
    fn background_reads_do_not_keep_the_vault_unlocked() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        let mut st = s.overview().unwrap().settings;
        st.auto_lock_secs = 60;
        s.update_settings(st).unwrap();
        s.inner().last_activity -= Duration::from_secs(10_000);
        let _ = s.overview().unwrap(); // a screen polling in the background
        assert!(s.tick(), "polling must not reset the idle timer");
        assert!(!s.status().unlocked);
    }

    #[test]
    fn server_crud_and_validation() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        assert!(s.add_server(ServerInput { host: "-oProxyCommand=evil".into(), ..input(&kid) }).is_err());
        assert!(s.add_server(ServerInput { user: "a b".into(), ..input(&kid) }).is_err());
        assert!(s.add_server(ServerInput { authorized_options: Some("a b".into()), ..input(&kid) }).is_err());
        assert!(s.add_server(input("nonexistent")).is_err());
        let id = s.add_server(ServerInput { authorized_options: Some("  from=\"10.0.0.0/8\" ".into()), ..input(&kid) }).unwrap();
        s.trust_host_key(&id, "SHA256:abc").unwrap();
        assert!(s.trust_host_key(&id, "md5:xx").is_err());

        // editing the name keeps the pinned key; changing the host drops it
        s.update_server(&id, ServerInput { name: "renamed".into(), ..input(&kid) }).unwrap();
        assert_eq!(s.overview().unwrap().servers[0].host_key_fingerprint.as_deref(), Some("SHA256:abc"));
        s.update_server(&id, ServerInput { host: "10.9.9.9".into(), ..input(&kid) }).unwrap();
        let o = s.overview().unwrap();
        assert_eq!(o.servers[0].host_key_fingerprint, None);
        assert_eq!(o.servers[0].name, "web");
        assert_eq!(o.keys[0].servers_using, 1);

        s.remove_server(&id).unwrap();
        assert!(s.overview().unwrap().servers.is_empty());
    }

    #[test]
    fn changes_survive_restart() {
        let (s, d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        s.add_server(input(&kid)).unwrap();
        drop(s);
        let s2 = Service::new(d.path().join("vault.ess"));
        assert!(s2.status().exists && !s2.status().unlocked);
        s2.unlock("a-long-password").unwrap();
        assert_eq!(s2.overview().unwrap().servers.len(), 1);
    }

    #[test]
    fn auto_tracking_respects_the_setting_and_a_deliberate_removal() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let sid = s.add_server(input(&kid)).unwrap();
        let other = s.add_server(ServerInput { name: "other".into(), host: "10.0.0.9".into(), ..input(&kid) }).unwrap();

        assert!(s.should_auto_track(&sid).unwrap(), "on by default");
        s.set_auto_tracking_off(&sid, true).unwrap();
        assert!(!s.should_auto_track(&sid).unwrap(), "removed on purpose: never put back");
        assert!(s.should_auto_track(&other).unwrap(), "other servers are unaffected");
        s.set_auto_tracking_off(&sid, false).unwrap();
        assert!(s.should_auto_track(&sid).unwrap(), "installing again clears the opt-out");

        // somebody who had the old global switch off keeps it off: the choice moves to the servers they have
        let mut st = s.overview().unwrap().settings;
        st.auto_cwd_tracking = false;
        s.update_settings(st).unwrap();
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert!(!s.should_auto_track(&sid).unwrap() && !s.should_auto_track(&other).unwrap(), "old global switch off carried over");
        assert!(s.overview().unwrap().settings.auto_cwd_tracking, "the global flag is retired");
        let later = s.add_server(ServerInput { name: "later".into(), host: "10.0.0.7".into(), ..input(&kid) }).unwrap();
        assert!(s.should_auto_track(&later).unwrap(), "a server added later gets it");
        s.set_auto_tracking_off(&sid, false).unwrap();

        // the choice survives a restart
        s.set_auto_tracking_off(&other, true).unwrap();
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert!(s.overview().unwrap().servers.iter().find(|x| x.id == other).unwrap().auto_tracking_off);
        assert!(s.should_auto_track("nope").is_err());
    }

    #[test]
    fn the_vi_hint_can_be_silenced_per_server_and_the_choice_persists() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let a = s.add_server(input(&kid)).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), host: "10.0.0.8".into(), ..input(&kid) }).unwrap();
        assert!(s.should_probe_vi(&a).unwrap() && s.should_probe_vi(&b).unwrap(), "on by default");
        s.set_vi_hint_off(&a, true).unwrap();
        assert!(!s.should_probe_vi(&a).unwrap());
        assert!(s.should_probe_vi(&b).unwrap(), "other servers are unaffected");
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert!(!s.should_probe_vi(&a).unwrap(), "survives a restart");
        s.set_vi_hint_off(&a, false).unwrap();
        assert!(s.should_probe_vi(&a).unwrap());
        assert!(s.should_probe_vi("nope").is_err());
    }

    #[test]
    fn auto_fixing_vi_respects_the_setting_and_a_servers_opt_out() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let a = s.add_server(input(&kid)).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), host: "10.0.0.8".into(), ..input(&kid) }).unwrap();
        assert!(s.should_auto_fix_vi(&a).unwrap(), "on by default");

        // undoing the fix / silencing the hint on one server stops automatic repair there only
        s.set_vi_hint_off(&a, true).unwrap();
        assert!(!s.should_auto_fix_vi(&a).unwrap());
        assert!(s.should_auto_fix_vi(&b).unwrap());

        // the old global switch, if it was off, becomes "off on every server that exists" when the vault is opened
        let mut st = s.overview().unwrap().settings;
        st.auto_fix_vi = false;
        s.update_settings(st).unwrap();
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert!(!s.should_auto_fix_vi(&b).unwrap() && !s.should_auto_fix_vi(&a).unwrap(), "old global off carried over");
        s.set_vi_hint_off(&a, false).unwrap();
        assert!(s.should_auto_fix_vi(&a).unwrap(), "and can be switched on again per server");
        // unknown servers are an error whatever the setting says
        assert!(s.should_auto_fix_vi("nope").is_err());
        // (the hint is silenced with the same per-server flag)
    }

    #[test]
    fn transfers_need_an_unlocked_vault_and_a_clean_id() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        assert!(s.begin_transfer("").is_err());
        assert!(s.begin_transfer("a b").is_err());
        assert!(s.begin_transfer("../x").is_err());
        assert!(s.begin_transfer(&"a".repeat(65)).is_err());
        let flag = s.begin_transfer("t-1").unwrap();
        assert!(s.begin_transfer("t-1").is_err(), "duplicate id");
        assert!(!flag.load(Ordering::Relaxed));
        assert!(s.cancel_transfer("t-1"));
        assert!(flag.load(Ordering::Relaxed));
        assert!(!s.cancel_transfer("nope"));
        s.end_transfer("t-1");
        assert_eq!(s.active_transfers(), 0);
        s.lock().unwrap();
        assert!(s.begin_transfer("t-2").is_err(), "locked");
    }

    #[test]
    fn locking_cancels_running_transfers() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        let a = s.begin_transfer("a").unwrap();
        let b = s.begin_transfer("b").unwrap();
        s.lock().unwrap();
        assert!(a.load(Ordering::Relaxed) && b.load(Ordering::Relaxed));
    }

    #[test]
    fn auto_lock_waits_for_transfers_then_restarts_the_idle_timer() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        let mut st = s.overview().unwrap().settings;
        st.auto_lock_secs = 1;
        s.update_settings(st).unwrap();
        s.begin_transfer("up").unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        assert!(!s.tick(), "an upload is running: do not lock");
        assert!(s.status().unlocked);
        s.end_transfer("up");
        assert!(!s.tick(), "idle timer restarted when the upload ended");
        std::thread::sleep(Duration::from_millis(1200));
        assert!(s.tick(), "and still locks afterwards");
    }

    #[test]
    fn key_deletion_rules_and_import_dedup() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        s.add_server(input(&kid)).unwrap();
        assert!(s.delete_key(&kid).is_err(), "in use");
        s.generate_key("spare").unwrap();
        let spare = s.overview().unwrap().keys.iter().find(|k| k.label == "spare").unwrap().id.clone();
        s.delete_key(&spare).unwrap();
        assert_eq!(s.overview().unwrap().keys.len(), 1);

        // importing the same key twice is refused
        let (state, _) = {
            let g = s.inner();
            let k = g.vault.as_ref().unwrap().data.keys[0].private_openssh.expose().to_string();
            (k, ())
        };
        assert!(s.import_key("again", &state, None).is_err());
    }

    #[test]
    fn conversations_are_kept_in_the_vault_and_what_must_not_be_sent_is_listed() {
        let (s, d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let id = s.add_server(input(&kid)).unwrap();
        s.set_sudo_password(&id, Some("sudo-secret-1")).unwrap();
        let secrets = s.ai_secrets().unwrap();
        assert!(secrets.contains(&"sudo-secret-1".to_string()), "kept sudo passwords are never sent");
        let chat = ess_core::Chat { id: "c1".into(), title: "첫 대화".into(), created: 5, updated: 9, messages: vec![ess_core::ChatMessage { role: "user".into(), text: "hi".into(), at: 5, attachments: vec![], input_tokens: 0, output_tokens: 0, kind: String::new() }] };
        s.chat_save(chat.clone()).unwrap();
        assert_eq!(s.chat_list().unwrap().iter().map(|c| (c.id.as_str(), c.count)).collect::<Vec<_>>(), vec![("c1", 1)]);
        drop(s);
        let s2 = Service::new(d.path().join("vault.ess"));
        s2.unlock("a-long-password").unwrap();
        assert_eq!(s2.chat_get("c1").unwrap(), Some(chat), "saved in the encrypted vault");
        let raw = std::fs::read(d.path().join("vault.ess")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("첫 대화"), "not readable on disk");
        s2.chat_delete(Some("c1")).unwrap();
        assert!(s2.chat_get("c1").unwrap().is_none());
        let mut st = s2.settings().unwrap();
        assert!(!st.ai_enabled, "off until chosen");
        st.ai_model = "--tools".into();
        assert!(s2.update_settings(st.clone()).is_err(), "a model name cannot be an option");
        st.ai_model = " sonnet ".into();
        s2.update_settings(st).unwrap();
        assert_eq!(s2.settings().unwrap().ai_model, "sonnet");
    }

    #[test]
    fn the_ai_may_run_commands_only_where_switched_on_and_never_after_a_lock() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let id = s.add_server(input(&kid)).unwrap();
        assert!(!s.ai_exec_enabled(&id), "off by default");
        assert!(s.ai_exec_set("no-such-server", true).is_err(), "only a known server can be switched on");
        s.ai_exec_set(&id, true).unwrap();
        assert!(s.ai_exec_enabled(&id) && s.ai_exec_servers() == vec![id.clone()]);
        s.ai_exec_set(&id, false).unwrap();
        assert!(!s.ai_exec_enabled(&id));
        s.ai_exec_set(&id, true).unwrap();
        s.lock().unwrap();
        assert!(!s.ai_exec_enabled(&id), "locking the vault switches it off");
        s.unlock("a-long-password").unwrap();
        assert!(!s.ai_exec_enabled(&id), "and it stays off after unlocking");
        // the history keeps what the AI did
        s.record_change(&id, "ai", "df -h", "applied", "자동 실행(읽기 전용) · 종료 코드 0");
        assert_eq!(s.change_history(&id).unwrap()[0].kind, "ai");
    }

    #[test]
    fn overview_never_leaks_private_keys() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let json = serde_json::to_string(&s.overview().unwrap()).unwrap();
        assert!(!json.contains("PRIVATE KEY"));
        assert!(json.contains("ssh-ed25519"));
    }

    #[test]
    fn a_temporary_certificate_login_is_neither_exported_nor_ever_saved_in_the_vault() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        let eph = ess_core::keys::EphemeralKey::generate(now()).unwrap();
        let cert = eph.with_certificate("ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ alice#1").unwrap();
        let id = cert.id.clone();
        {
            // Only a bug could put one here; check that it still cannot get out or be written.
            let mut g = s.inner();
            g.vault.as_mut().unwrap().data.add_key(cert);
        }
        assert!(s.rename_key(&id, "x").is_err(), "saving a vault that holds one fails instead of writing the key");
    }

    #[test]
    fn an_organization_login_is_listed_and_usable_while_open_but_never_saved_and_gone_after_a_lock() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        let key = ess_core::keys::EphemeralKey::generate(now()).unwrap().with_certificate("ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ alice#1").unwrap();
        let mk = |id: &str, key_id: &str| Server { id: id.into(), name: "web (조직)".into(), host: "10.0.0.1".into(), port: 22, user: "park".into(), key_id: key_id.into(), tags: vec!["org".into()], host_key_fingerprint: None, authorized_options: None, stale_key_ids: vec![], note: String::new(), auto_tracking_off: true, vi_hint_off: true, via: None, jump_only: false, forwards: vec![], session_log: false, color: String::new(), custom_logs: vec![], import_error: String::new(), ask_login: false };
        assert!(s.org_conn_put(mk("plain-id", &key.id), key.clone()).is_err(), "only org: ids");
        s.org_conn_put(mk("org:web", &key.id), key.clone()).unwrap();
        assert!(s.overview().unwrap().servers.iter().any(|x| x.id == "org:web"));
        let (srv, k, via) = s.terminal_target("org:web").unwrap();
        assert!(k.is_cert() && via.is_empty() && srv.user == "park");
        // a host key the member confirms is kept for the session only
        // everything a terminal asks about the server works for it, and nothing touches the server
        assert!(!s.should_auto_track("org:web").unwrap() && !s.should_probe_vi("org:web").unwrap() && !s.should_auto_fix_vi("org:web").unwrap());
        assert!(s.session_log_writer("org:web").unwrap().is_none());
        assert!(s.forward_list("org:web").unwrap().is_empty());
        s.trust_host_key("org:web", "SHA256:abc").unwrap();
        assert_eq!(s.terminal_target("org:web").unwrap().0.host_key_fingerprint.as_deref(), Some("SHA256:abc"));
        // the vault file still saves (nothing org-related is in it) and does not mention the login
        s.generate_key("k").unwrap();
        let text = std::fs::read(&s.path).unwrap();
        assert!(!String::from_utf8_lossy(&text).contains("org:web"));
        // the host stops allowing it: it disappears from the list even though it was connected before
        assert!(s.overview().unwrap().servers.iter().any(|x| x.id == "org:web"));
        assert!(s.org_list_set(vec![]).unwrap(), "that is a change");
        assert!(!s.overview().unwrap().servers.iter().any(|x| x.id == "org:web"), "no stale entry");
        s.org_conn_put(mk("org:web", &key.id), key.clone()).unwrap();
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert!(s.terminal_target("org:web").is_err());
        assert!(!s.overview().unwrap().servers.iter().any(|x| x.id == "org:web"));
    }

    #[test]
    fn retired_keys_are_purged_after_their_keep_period_and_survive_a_restart() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("old").unwrap();
        s.generate_key("kept").unwrap();
        let ids: Vec<String> = s.overview().unwrap().keys.iter().map(|k| k.id.clone()).collect();
        {
            let mut g = s.inner();
            let v = g.vault.as_mut().unwrap();
            v.data.keys[0].retired_at = Some(1_000); // retired long ago
            v.data.keys[1].retired_at = Some(now()); // retired just now
        }
        assert_eq!(s.purge_retired_keys().unwrap(), 0, "off by default: nothing is ever deleted by itself");
        let mut st = s.overview().unwrap().settings;
        st.retired_key_days = 30;
        s.update_settings(st).unwrap();
        assert_eq!(s.purge_retired_keys().unwrap(), 1);
        let left: Vec<String> = s.overview().unwrap().keys.iter().map(|k| k.id.clone()).collect();
        assert_eq!(left, vec![ids[1].clone()], "only the one past its keep period went");
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert_eq!(s.overview().unwrap().keys.len(), 1, "the deletion was saved");
        let mut st = s.overview().unwrap().settings;
        st.retired_key_days = 999_999;
        s.update_settings(st).unwrap();
        assert_eq!(s.overview().unwrap().settings.retired_key_days, 3650, "capped");
    }

    #[test]
    fn the_change_history_is_kept_per_server_newest_first_and_survives_a_restart() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let a = s.add_server(ServerInput { name: "a".into(), ..input(&kid) }).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), ..input(&kid) }).unwrap();
        s.record_change(&a, "firewall", "허용 443/tcp (모든 곳)", "applied", "ok");
        s.record_change(&b, "sshd", "비밀번호 로그인 끄기", "rolled_back", "되돌렸습니다");
        s.record_change(&a, "firewall", "방화벽 켜기", "applied", "ok");
        let h = s.change_history(&a).unwrap();
        assert_eq!(h.iter().map(|r| r.summary.as_str()).collect::<Vec<_>>(), ["방화벽 켜기", "허용 443/tcp (모든 곳)"], "only this server, newest first");
        assert_eq!(h[0].server_name, "a");
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert_eq!(s.change_history(&a).unwrap().len(), 2, "saved in the vault");
        s.clear_history(&a).unwrap();
        assert!(s.change_history(&a).unwrap().is_empty());
        assert_eq!(s.change_history(&b).unwrap().len(), 1, "the other server's history stays");
        // a server that no longer exists is still recorded (by id) and never makes recording fail
        s.record_change("gone", "firewall", "x", "applied", "");
        assert_eq!(s.change_history("gone").unwrap()[0].server_name, "gone");
    }

    #[test]
    fn rotating_blocks_mutation_and_lock() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.inner().rotating = true;
        assert!(s.generate_key("x").is_err());
        assert!(s.lock().is_err());
        assert!(!s.tick());
        s.inner().rotating = false;
        assert!(s.generate_key("x").is_ok());
    }

    #[test]
    fn password_entries_can_be_stored_and_changed_but_not_rotated() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.add_password("nas", "first-pw").unwrap();
        assert!(s.add_password("", "x").is_err() && s.add_password("a", "").is_err());
        let k = s.overview().unwrap().keys.remove(0);
        assert_eq!(k.kind, ess_core::model::CredKind::Password);
        assert!(!k.due_for_rotation);
        s.set_password(&k.id, "second-pw").unwrap();
        assert!(s.set_password(&k.id, "").is_err());
        s.generate_key("real").unwrap();
        let real = s.overview().unwrap().keys.into_iter().find(|x| x.label == "real").unwrap();
        assert!(s.set_password(&real.id, "x").is_err(), "a key is not a password");
        // survives lock / unlock
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert_eq!(s.overview().unwrap().keys.iter().filter(|k| k.kind == ess_core::model::CredKind::Password).count(), 1);
    }

    #[test]
    fn server_colour_and_terminal_look_are_saved_cleaned_and_kept_across_a_lock() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let plain = s.add_server(input(&kid)).unwrap();
        let red = s.add_server(ServerInput { name: "r".into(), host: "10.0.0.2".into(), color: "RED".into(), ..input(&kid) }).unwrap();
        let bad = s.add_server(ServerInput { name: "b".into(), host: "10.0.0.3".into(), color: "javascript:x".into(), ..input(&kid) }).unwrap();
        let colour = |id: &str| s.overview().unwrap().servers.into_iter().find(|x| x.id == id).unwrap().color;
        assert_eq!((colour(&plain).as_str(), colour(&red).as_str(), colour(&bad).as_str()), ("", "red", ""));
        s.update_server(&plain, ServerInput { color: "none".into(), ..input(&kid) }).unwrap();
        assert_eq!(colour(&plain), "none");
        let mut st = s.settings().unwrap();
        st.term_font_size = 99;
        st.term_theme = "light".into();
        st.term_font = "JetBrains Mono".into();
        s.update_settings(st).unwrap();
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        let st = s.settings().unwrap();
        assert_eq!((st.term_font_size, st.term_theme.as_str(), st.term_font.as_str()), (32, "light", "JetBrains Mono"));
        assert_eq!(colour(&red), "red");
    }

    #[test]
    fn the_ess_log_records_what_was_done_without_secrets_and_only_while_unlocked() {
        let (s, d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("laptop").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let sid = s.add_server(input(&kid)).unwrap();
        s.set_sudo_password(&sid, Some("hunter2-sudo")).unwrap();
        s.record_change(&sid, "firewall", "[ufw] 22/tcp 허용", "applied", "ok");
        s.remove_server(&sid).unwrap();
        s.lock().unwrap();
        assert!(s.activity_list(10).is_err(), "locked: unreadable");
        s.activity("vault", "must not be written while locked", None);
        s.unlock("a-long-password").unwrap();
        let log = s.activity_list(100).unwrap();
        let texts: Vec<&str> = log.iter().map(|e| e.text.as_str()).collect();
        for want in ["볼트를 새로 만들었습니다", "볼트를 잠갔습니다", "볼트를 열었습니다", "[ufw] 22/tcp 허용 — 적용함", "sudo 비밀번호를 저장했습니다"] {
            assert!(texts.contains(&want), "missing {want}: {texts:?}");
        }
        assert!(texts.iter().any(|t| t.starts_with("새 키를 만들었습니다: laptop")));
        assert!(texts.iter().any(|t| t.starts_with("서버를 추가했습니다")) && texts.iter().any(|t| t.starts_with("서버를 삭제했습니다")));
        assert!(!texts.iter().any(|t| t.contains("must not be written")));
        // the server's name stays readable after it was removed; no secret reached the file
        assert!(log.iter().any(|e| e.kind == "change" && e.server.is_some()));
        let disk = std::fs::read(d.path().join("activity.esslog")).unwrap();
        assert!(!String::from_utf8_lossy(&disk).contains("볼트"), "encrypted on disk");
        // a new master password keeps the log readable (the key comes from the data key)
        s.change_password("a-long-password", "another-long-password").unwrap();
        s.lock().unwrap();
        s.unlock("another-long-password").unwrap();
        assert!(s.activity_list(100).unwrap().len() >= log.len());
        s.activity_clear().unwrap();
        assert_eq!(s.activity_list(10).unwrap().len(), 1);
    }

    #[test]
    fn session_recordings_are_per_server_opt_in_encrypted_and_survive_a_password_change() {
        let (s, d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let off = s.add_server(input(&kid)).unwrap();
        let on = s.add_server(ServerInput { name: "rec".into(), host: "10.0.0.9".into(), session_log: true, ..input(&kid) }).unwrap();
        assert!(s.session_log_writer(&off).unwrap().is_none(), "off by default");
        let mut w = s.session_log_writer(&on).unwrap().expect("switched on");
        w.write(b"hello from the server\r\n").unwrap();
        w.finish().unwrap();
        let list = s.session_logs(None).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].server_id.as_str(), list[0].server_name.as_str()), (on.as_str(), "rec"));
        assert_eq!(s.session_log_text(&list[0].id).unwrap().2, "hello from the server\n");
        let disk = std::fs::read(d.path().join("session-logs").join(&list[0].id).with_extension("esslog")).unwrap();
        assert!(!String::from_utf8_lossy(&disk).contains("hello from"), "encrypted on disk");

        // a jump host is never recorded; the flag follows edits
        let jump = s.add_server(ServerInput { name: "j".into(), host: "10.0.0.8".into(), jump_only: true, session_log: true, ..input(&kid) }).unwrap();
        assert!(s.session_log_writer(&jump).unwrap().is_none());
        s.update_server(&on, ServerInput { name: "rec".into(), host: "10.0.0.9".into(), session_log: false, ..input(&kid) }).unwrap();
        assert!(s.session_log_writer(&on).unwrap().is_none(), "switched off again");
        // the button on the recordings page flips only this flag
        let flag = |id: &str| s.overview().unwrap().servers.iter().find(|x| x.id == id).unwrap().session_log;
        s.set_session_log(&on, true).unwrap();
        assert!(flag(&on));
        s.set_session_log(&on, false).unwrap();
        assert!(!flag(&on));
        assert!(s.set_session_log(&jump, true).is_err(), "a jump host cannot be recorded");

        // locked: nothing can be listed or read; a new master password keeps old recordings readable
        let id = list[0].id.clone();
        s.lock().unwrap();
        assert!(s.session_logs(None).is_err() && s.session_log_text(&id).is_err());
        s.unlock("a-long-password").unwrap();
        s.change_password("a-long-password", "another-long-password").unwrap();
        s.lock().unwrap();
        s.unlock("another-long-password").unwrap();
        assert_eq!(s.session_log_text(&id).unwrap().2, "hello from the server\n");

        // removing the server removes its recordings; deleting one works
        s.session_log_delete(&id).unwrap();
        assert!(s.session_logs(None).unwrap().is_empty());
        s.update_server(&on, ServerInput { name: "rec".into(), host: "10.0.0.9".into(), session_log: true, ..input(&kid) }).unwrap();
        s.session_log_writer(&on).unwrap().unwrap().finish().unwrap();
        assert_eq!(s.session_logs(Some(&on)).unwrap().len(), 1);
        s.remove_server(&on).unwrap();
        assert!(s.session_logs(None).unwrap().is_empty());
    }

    #[test]
    fn converting_a_password_server_swaps_in_the_new_key_and_keeps_the_password_entry() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.add_password("nas pw", "pw1").unwrap();
        s.generate_key("real").unwrap();
        let ov = s.overview().unwrap();
        let pw_id = ov.keys.iter().find(|k| k.label == "nas pw").unwrap().id.clone();
        let key_id = ov.keys.iter().find(|k| k.label == "real").unwrap().id.clone();
        let nas = s.add_server(ServerInput { name: "nas".into(), ..input(&pw_id) }).unwrap();
        let keyed = s.add_server(ServerInput { name: "keyed".into(), host: "10.0.0.7".into(), ..input(&key_id) }).unwrap();

        assert!(s.prepare_conversion(&keyed).is_err(), "already a key server");
        assert!(s.prepare_conversion("nope").is_err());
        let (server, pw, _via, key) = s.prepare_conversion(&nas).unwrap();
        assert_eq!(server.id, nas);
        assert!(pw.is_password() && !key.is_password());
        assert_eq!(key.label, "nas");
        // Nothing is saved until the key has been proven on the server.
        assert_eq!(s.overview().unwrap().keys.len(), 2);

        s.finish_conversion(&nas, key.clone()).unwrap();
        let ov = s.overview().unwrap();
        assert_eq!(ov.keys.len(), 3);
        assert_eq!(ov.servers.iter().find(|x| x.id == nas).unwrap().key_id, key.id);
        assert!(ov.keys.iter().any(|k| k.id == pw_id), "the password entry stays");
        assert!(s.prepare_conversion(&nas).is_err(), "now a key server");
    }

    #[test]
    fn a_server_the_import_could_not_finish_is_marked_until_it_is_converted_or_deleted() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.add_password("web pw", "pw1").unwrap();
        let pw_id = s.overview().unwrap().keys[0].id.clone();
        let web = s.add_server(ServerInput { name: "web".into(), ..input(&pw_id) }).unwrap();
        assert!(s.overview().unwrap().servers[0].import_error.is_empty());

        // one line, bounded, control characters turned into spaces
        s.set_import_error(&web, "인증 거부\n두 번째 줄\t끝").unwrap();
        let shown = s.overview().unwrap().servers[0].import_error.clone();
        assert_eq!(shown, "인증 거부 두 번째 줄 끝");
        s.set_import_error(&web, &"x".repeat(1000)).unwrap();
        assert_eq!(s.overview().unwrap().servers[0].import_error.chars().count(), 300);
        assert!(s.set_import_error("nope", "x").is_err());

        // editing the server keeps the mark (only the conversion or an explicit clear removes it)
        s.update_server(&web, ServerInput { name: "web2".into(), ..input(&pw_id) }).unwrap();
        assert!(!s.overview().unwrap().servers[0].import_error.is_empty());

        // a finished conversion clears it
        let (_server, _pw, _via, key) = s.prepare_conversion(&web).unwrap();
        s.finish_conversion(&web, key).unwrap();
        assert!(s.overview().unwrap().servers[0].import_error.is_empty());

        // the mark survives a lock and re-open (it is part of the vault)
        s.set_import_error(&web, "again").unwrap();
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert_eq!(s.overview().unwrap().servers[0].import_error, "again");
        s.set_import_error(&web, "").unwrap();
        assert!(s.overview().unwrap().servers[0].import_error.is_empty());
    }

    #[test]
    fn a_server_without_an_account_keeps_nothing_and_takes_the_login_per_connection() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        let mut i = input("");
        i.user = String::new();
        i.ask_login = true;
        let sid = s.add_server(i).unwrap();
        let sv = s.overview().unwrap().servers[0].clone();
        assert!(sv.ask_login && sv.user.is_empty() && sv.key_id.is_empty());
        // the saved-login paths refuse it
        assert!(s.terminal_target_plain(&sid).is_err());
        // a typed login is checked, then used only in memory
        assert!(s.terminal_target_typed(&sid, "bad name", "pw").is_err());
        assert!(s.terminal_target_typed(&sid, "guest", "").is_err());
        let (srv, key, via) = s.terminal_target_typed(&sid, "guest", "typed-pw-1").unwrap();
        assert_eq!(srv.user, "guest");
        assert!(key.is_password() && via.is_empty());
        let saved = serde_json::to_string(&s.overview().unwrap()).unwrap();
        assert!(!saved.contains("typed-pw-1") && !saved.contains("guest"));
        // a server with a stored account cannot be opened with a typed one
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let other = s.add_server(input(&kid)).unwrap();
        assert!(s.terminal_target_typed(&other, "guest", "pw").is_err());
    }

    #[test]
    fn an_account_registered_by_key_only_keeps_no_password_and_is_left_out_of_password_work() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let sid = s.add_server(input(&kid)).unwrap();
        let a = s.account_add_keyonly(&sid, "tester", None).unwrap();
        assert!(!a.has_password);
        assert!(s.account_add_keyonly(&sid, "tester", None).is_err(), "no duplicates");
        assert!(s.account_add_keyonly(&sid, "bad name", None).is_err());
        // an ordinary registration still needs a password
        assert!(s.account_add(&sid, "svc", "", "", None).is_err());
        let b = s.account_add(&sid, "svc", "svc-secret-1", "", None).unwrap();
        assert!(b.has_password);
        // password checks and the rotation list only take the account that has one
        let (items, _) = s.accounts_with_passwords(&sid).unwrap();
        assert_eq!(items.iter().map(|(u, _)| u.as_str()).collect::<Vec<_>>(), vec!["svc"]);
        let list = s.rotation_items(std::slice::from_ref(&sid)).unwrap();
        assert!(list.iter().all(|i| !(i.kind == "password" && i.account == "tester")));
        assert!(list.iter().any(|i| i.kind == "password" && i.account == "svc"));
        // there is nothing to log in with by password
        assert!(s.account_login_target(&sid, &a.id).is_err());
    }

    #[test]
    fn registered_accounts_keep_their_passwords_in_the_vault_and_show_only_after_the_master_password() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let sid = s.add_server(input(&kid)).unwrap();
        let login = s.overview().unwrap().servers[0].user.clone();
        assert!(s.accounts_list(&sid).unwrap().is_empty());
        // checks
        assert!(s.account_add(&sid, "bad name", "pw", "", None).is_err());
        assert!(s.account_add(&sid, "svc", "", "", None).is_err());
        assert!(s.account_add(&sid, "svc", "a\nb", "", None).is_err());
        // the server is entered with a key, so its login account may keep its own password like any other
        let own = s.account_add(&sid, &login, "own-pw-1", "", None).unwrap();
        assert!(s.account_add(&sid, &login, "again", "", None).is_err(), "no duplicates");
        s.account_remove(&sid, &own.id).unwrap();
        assert!(s.account_add("nope", "svc", "pw", "", None).is_err());
        let a = s.account_add(&sid, "svc", "svc-secret-1", "deploy", None).unwrap();
        assert!(s.account_add(&sid, "svc", "other", "", None).is_err(), "no duplicates");
        let list = s.accounts_list(&sid).unwrap();
        assert_eq!((list.len(), list[0].user.as_str(), list[0].note.as_str()), (1, "svc", "deploy"));
        assert!(!serde_json::to_string(&list).unwrap().contains("svc-secret-1"), "the list never carries the password");
        // reveal needs the vault password
        assert!(s.account_reveal(&sid, &a.id, "wrong-password").is_err());
        let (cur, next) = s.account_reveal(&sid, &a.id, "a-long-password").unwrap();
        assert_eq!((cur.as_str(), next.is_none()), ("svc-secret-1", true));
        // survives lock/unlock
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert_eq!(s.accounts_list(&sid).unwrap().len(), 1);
        // a rotation keeps the new password before the server is touched, and an interrupted one is resumed
        let plan = s.account_rotation_start(&sid, &a.id, None).unwrap();
        assert!(!plan.resumed && plan.new.len() >= 8 && plan.new.as_str() != "svc-secret-1" && plan.old.as_str() == "svc-secret-1");
        assert!(s.accounts_list(&sid).unwrap()[0].pending);
        let again = s.account_rotation_start(&sid, &a.id, None).unwrap();
        assert!(again.resumed && again.new.as_str() == plan.new.as_str());
        let (cur, next) = s.account_reveal(&sid, &a.id, "a-long-password").unwrap();
        assert_eq!((cur.as_str(), next.as_deref().map(String::as_str)), ("svc-secret-1", Some(plan.new.as_str())));
        // the server refused: the new password is dropped, the old one stays
        s.account_rotation_finish(&sid, &a.id, false).unwrap();
        assert_eq!(s.account_reveal(&sid, &a.id, "a-long-password").unwrap().0.as_str(), "svc-secret-1");
        // the server accepted: the new one becomes the password and the date is set
        let plan = s.account_rotation_start(&sid, &a.id, None).unwrap();
        s.account_rotation_finish(&sid, &a.id, true).unwrap();
        assert_eq!(s.account_reveal(&sid, &a.id, "a-long-password").unwrap().0.as_str(), plan.new.as_str());
        let info = &s.accounts_list(&sid).unwrap()[0];
        assert!(info.changed_at.is_some() && !info.pending && !info.due);
        assert!(s.account_rotation_finish(&sid, &a.id, true).is_err(), "nothing pending");
        // a typed correction replaces it without a rotation
        s.account_set_password(&sid, &a.id, "typed-1").unwrap();
        assert_eq!(s.account_reveal(&sid, &a.id, "a-long-password").unwrap().0.as_str(), "typed-1");
        // sudo password reveal
        assert!(s.sudo_reveal(&sid, "a-long-password").is_err(), "none kept");
        s.set_sudo_password(&sid, Some("sudo-x")).unwrap();
        assert!(s.sudo_reveal(&sid, "bad").is_err());
        assert_eq!(s.sudo_reveal(&sid, "a-long-password").unwrap().as_str(), "sudo-x");
        // removing the entry leaves the server alone; deleting the server drops everything
        s.account_remove(&sid, &a.id).unwrap();
        // (keeping the sudo password above registered the login account too)
        let rest = s.accounts_list(&sid).unwrap();
        assert_eq!(rest.len(), 1);
        s.account_remove(&sid, &rest[0].id).unwrap();
        assert!(s.accounts_list(&sid).unwrap().is_empty());
        s.account_add(&sid, "svc2", "x1", "", None).unwrap();
        s.remove_server(&sid).unwrap();
        assert!(s.with_vault(|v| Ok(v.data.accounts.is_empty())).unwrap());
    }

    #[test]
    fn the_sudo_password_is_the_login_accounts_own_registered_password() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let sid = s.add_server(ServerInput { user: "ops".into(), ..input(&kid) }).unwrap();
        // keeping a sudo password registers the login account with it (the one list shows it, rotation renews it)
        s.set_sudo_password(&sid, Some("pw-1")).unwrap();
        let list = s.accounts_list(&sid).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].user, "ops");
        assert!(s.with_vault(|v| Ok(v.data.sudo.is_empty())).unwrap(), "no separate sudo password any more");
        assert_eq!(s.sudo_password(&sid).unwrap().as_deref().map(String::as_str), Some("pw-1"));
        assert!(s.overview().unwrap().sudo_servers.contains(&sid));
        // an older vault kept the password apart: it moves into the login account when the list is opened
        let sid2 = s.add_server(ServerInput { name: "old".into(), host: "10.0.0.9".into(), user: "ops".into(), ..input(&kid) }).unwrap();
        s.with_vault_mut(|v| { v.data.sudo.insert(sid2.clone(), ess_core::model::Secret::new("old-pw")); v.save(&s.path) }).unwrap();
        assert_eq!(s.sudo_password(&sid2).unwrap().as_deref().map(String::as_str), Some("old-pw"));
        let l2 = s.accounts_list(&sid2).unwrap();
        assert_eq!(l2.len(), 1);
        assert!(s.with_vault(|v| Ok(!v.data.sudo.contains_key(&sid2))).unwrap());
        assert_eq!(s.sudo_password(&sid2).unwrap().as_deref().map(String::as_str), Some("old-pw"));
        // a different registered password for the login account: the separate one keeps working until the account's own changes
        s.account_remove(&sid2, &l2[0].id).unwrap();
        let a = s.account_add(&sid2, "ops", "other", "", None).unwrap();
        s.with_vault_mut(|v| { v.data.sudo.insert(sid2.clone(), ess_core::model::Secret::new("old-pw")); v.save(&s.path) }).unwrap();
        s.accounts_list(&sid2).unwrap();
        assert_eq!(s.sudo_password(&sid2).unwrap().as_deref().map(String::as_str), Some("old-pw"));
        s.account_set_password(&sid2, &a.id, "fresh").unwrap();
        assert_eq!(s.sudo_password(&sid2).unwrap().as_deref().map(String::as_str), Some("fresh"), "the stale separate one is dropped");
    }

    #[test]
    fn an_accounts_own_key_is_kept_before_the_server_hears_of_it_and_cleaned_up_after() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let sid = s.add_server(ServerInput { user: "ops".into(), ..input(&kid) }).unwrap();
        let a = s.account_add(&sid, "deploy", "pw-d", "", None).unwrap();
        let keys0 = s.overview().unwrap().keys.len();
        // a failed install leaves nothing behind
        let plan = s.account_key_begin(&sid, &a.id).unwrap();
        assert!(plan.old_public.is_none());
        assert_eq!(s.overview().unwrap().keys.len(), keys0 + 1, "stored first");
        s.account_key_finish(&sid, &a.id, &plan.new.id, false).unwrap();
        assert_eq!(s.overview().unwrap().keys.len(), keys0);
        assert!(s.accounts_list(&sid).unwrap()[0].key_id.is_none());
        // a good one is recorded; replacing it drops the old one from the vault
        let p1 = s.account_key_begin(&sid, &a.id).unwrap();
        s.account_key_finish(&sid, &a.id, &p1.new.id, true).unwrap();
        assert_eq!(s.accounts_list(&sid).unwrap()[0].key_id.as_deref(), Some(p1.new.id.as_str()));
        let p2 = s.account_key_begin(&sid, &a.id).unwrap();
        assert_eq!(p2.old_public.as_deref(), Some(p1.new.public_openssh.as_str()), "the old public key is what gets taken out of authorized_keys");
        s.account_key_finish(&sid, &a.id, &p2.new.id, true).unwrap();
        let ov = s.overview().unwrap();
        assert!(ov.keys.iter().any(|k| k.id == p2.new.id) && !ov.keys.iter().any(|k| k.id == p1.new.id));
        // the key counts as "in use" for the reminder, and goes when the account is taken off the list
        assert!(s.with_vault(|v| Ok(v.data.account_uses_key(&p2.new.id))).unwrap());
        s.account_remove(&sid, &a.id).unwrap();
        assert!(!s.overview().unwrap().keys.iter().any(|k| k.id == p2.new.id));
        assert!(s.overview().unwrap().keys.iter().any(|k| k.id == kid), "the login key is untouched");
    }

    #[test]
    fn rotation_items_list_keys_and_passwords_with_the_reason_when_one_cannot_be_rotated() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let sid = s.add_server(ServerInput { user: "ops".into(), ..input(&kid) }).unwrap();
        let a = s.account_add(&sid, "deploy", "pw-d", "", None).unwrap();
        let p = s.account_key_begin(&sid, &a.id).unwrap();
        s.account_key_finish(&sid, &a.id, &p.new.id, true).unwrap();
        let items = s.rotation_items(std::slice::from_ref(&sid)).unwrap();
        let kinds: Vec<(&str, &str, bool)> = items.iter().map(|i| (i.kind.as_str(), i.account.as_str(), i.eligible)).collect();
        assert_eq!(kinds, vec![("key", "ops", true), ("password", "deploy", true), ("key", "deploy", true)]);
        assert!(items.iter().all(|i| i.key.starts_with(&sid)), "ids name the server");
        let keys: std::collections::HashSet<_> = items.iter().map(|i| i.key.clone()).collect();
        assert_eq!(keys.len(), items.len(), "every item has its own id");
        assert!(s.rotation_items(&["nope".into()]).is_err());
    }

    #[test]
    fn a_verified_password_becomes_the_login_password_where_one_signs_in_with_it() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.add_password("login", "old-pw-1").unwrap();
        let kid = s.with_vault(|v| Ok(v.data.keys.iter().find(|k| k.label == "login").unwrap().id.clone())).unwrap();
        let a = s.add_server(ServerInput { user: "ops".into(), ..input(&kid) }).unwrap();
        s.keep_verified_password(&a, "new-pw-2").unwrap();
        let login = s.with_vault(|v| Ok(v.data.key(&kid).unwrap().private_openssh.expose().to_string())).unwrap();
        assert_eq!(login, "new-pw-2");
        assert_eq!(s.sudo_password(&a).unwrap().as_deref().map(String::as_str), Some("new-pw-2"));
    }

    #[test]
    fn the_root_password_is_the_root_accounts_own() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let c = s.add_server(ServerInput { user: "ops".into(), ..input(&kid) }).unwrap();
        assert!(s.set_root_password("nope", Some("x")).is_err());
        s.set_root_password(&c, Some("root-pw-9")).unwrap();
        let with_root = s.overview().unwrap();
        assert_eq!(with_root.root_servers, vec![c.clone()]);
        assert!(!serde_json::to_string(&with_root).unwrap().contains("root-pw-9"), "never sent to the UI");
        assert!(s.ai_secrets().unwrap().iter().any(|x| x == "root-pw-9"), "never sent to an AI");
        assert_eq!(s.root_password(&c).unwrap().as_deref().map(String::as_str), Some("root-pw-9"));
        s.set_root_password(&c, None).unwrap();
        assert!(s.root_password(&c).unwrap().is_none() && s.overview().unwrap().root_servers.is_empty());
        let root_row = |s: &Service| s.accounts_list(&c).unwrap().into_iter().find(|x| x.user == "root");
        assert!(root_row(&s).is_none(), "nothing else was kept for it: off the list again");
        // the root password is the `root` account's own: kept in the server dialog, listed with the accounts
        s.set_root_password(&c, Some("root-pw-1")).unwrap();
        let row = root_row(&s).expect("registered by keeping the password");
        assert_eq!(s.account_reveal(&c, &row.id, "a-long-password").unwrap().0.as_str(), "root-pw-1");
        // ... and changing it there changes what `sudo` is given
        s.account_set_password(&c, &row.id, "root-pw-2").unwrap();
        assert_eq!(s.root_password(&c).unwrap().as_deref().map(String::as_str), Some("root-pw-2"));
        s.account_rotation_start(&c, &row.id, None).unwrap();
        assert!(s.set_root_password(&c, None).is_err(), "the new password of a rotation under way is not thrown away");
        s.account_rotation_finish(&c, &row.id, true).unwrap();
        assert_ne!(s.root_password(&c).unwrap().as_deref().map(String::as_str), Some("root-pw-2"));
        // with rules kept, forgetting the password leaves the registration
        s.set_root_password(&c, None).unwrap();
        assert!(root_row(&s).is_some() && s.root_password(&c).unwrap().is_none());
        s.account_remove(&c, &row.id).unwrap();
        // what 1.33.0 kept apart moves onto the account when the list is opened
        s.with_vault_mut(|v| { v.data.root.insert(c.clone(), ess_core::model::Secret::new("kept-apart")); v.save(&s.path) }).unwrap();
        let row = root_row(&s).expect("moved onto the list");
        assert!(s.with_vault(|v| Ok(v.data.root.is_empty())).unwrap());
        assert_eq!(s.root_password(&c).unwrap().as_deref().map(String::as_str), Some("kept-apart"));
        s.account_remove(&c, &row.id).unwrap();
        assert!(s.root_password(&c).unwrap().is_none(), "taken off the list: forgotten");
    }

    #[test]
    fn a_kept_sudo_password_stays_in_the_vault_and_goes_with_its_server() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let a = s.add_server(input(&kid)).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), host: "10.0.0.8".into(), ..input(&kid) }).unwrap();
        assert!(s.sudo_password(&a).unwrap().is_none());
        s.set_sudo_password(&a, Some("sudo-pw")).unwrap();
        assert_eq!(s.sudo_password(&a).unwrap().as_deref().map(String::as_str), Some("sudo-pw"));
        assert!(s.sudo_password(&b).unwrap().is_none(), "per server");
        assert!(s.set_sudo_password("nope", Some("x")).is_err());
        let ov = s.overview().unwrap();
        assert_eq!(ov.sudo_servers, vec![a.clone()]);
        assert!(!serde_json::to_string(&ov).unwrap().contains("sudo-pw"), "never sent to the UI");
        // survives lock/unlock
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        assert!(s.sudo_password(&a).unwrap().is_some());
        // forgetting, and deleting the server, both drop it
        // the kept password is the login account's registered one: it goes when that account is taken off the list
        s.set_sudo_password(&a, None).unwrap();
        let reg = s.accounts_list(&a).unwrap();
        assert_eq!(reg.len(), 1, "the login account was registered by keeping the password");
        assert!(s.sudo_password(&a).unwrap().is_some(), "forgetting the separate one leaves the account's own");
        s.erase_sudo_password(&a).unwrap();
        assert!(s.sudo_password(&a).unwrap().is_none(), "erased in the server dialog");
        assert_eq!(s.accounts_list(&a).unwrap().len(), 1, "the registration stays");
        s.account_remove(&a, &reg[0].id).unwrap();
        assert!(s.sudo_password(&a).unwrap().is_none());
        s.set_sudo_password(&b, Some("pw2")).unwrap();
        s.remove_server(&b).unwrap();
        assert!(s.overview().unwrap().sudo_servers.is_empty());
    }


    #[test]
    fn the_login_hook_replaces_the_vaults_login_for_servers_the_organization_locked_and_plain_targets_ignore_it() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let a = s.add_server(ServerInput { name: "a".into(), ..input(&kid) }).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), ..input(&kid) }).unwrap();
        let (srv_a, key_a, _) = s.terminal_target(&a).unwrap();
        let cert = ess_core::keys::EphemeralKey::generate(now()).unwrap().with_certificate("ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ acme-hhok#1").unwrap();
        let (c2, locked) = (cert.clone(), a.clone());
        s.set_login_hook(Some(Arc::new(move |id: &str| (id == locked).then(|| ("acme-hhok".to_string(), c2.clone())))));
        let (srv, key, _) = s.terminal_target(&a).unwrap();
        assert_eq!(srv.user, "acme-hhok");
        assert!(key.is_cert() && srv.host == srv_a.host);
        // other servers and the organization's own set-up work still use the vault's entry
        assert_eq!(s.terminal_target(&b).unwrap().0.user, srv_a.user);
        let (plain_srv, plain_key, _) = s.terminal_target_plain(&a).unwrap();
        assert_eq!(plain_srv.user, srv_a.user);
        assert_eq!(plain_key.id, key_a.id);
        s.set_login_hook(None);
        assert_eq!(s.terminal_target(&a).unwrap().0.user, srv_a.user);
    }

    #[test]
    fn a_terminal_uses_the_organization_account_when_there_is_one_and_keeps_the_vault_entry_as_the_way_back() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let a = s.add_server(ServerInput { name: "a".into(), ..input(&kid) }).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), ..input(&kid) }).unwrap();
        let (plain, plain_key, _) = s.terminal_target_plain(&a).unwrap();
        // no hook: the vault's entry, no way back needed
        let (srv, _, _, back) = s.terminal_target_session(&a).unwrap();
        assert_eq!(srv.user, plain.user);
        assert!(back.is_none());

        let cert = ess_core::keys::EphemeralKey::generate(now()).unwrap().with_certificate("ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ acme-hhok#1").unwrap();
        let (c2, only) = (cert.clone(), a.clone());
        s.set_session_hook(Some(Arc::new(move |id: &str| (id == only).then(|| ("acme-master".to_string(), c2.clone())))));
        let (srv, key, _, back) = s.terminal_target_session(&a).unwrap();
        assert_eq!(srv.user, "acme-master");
        assert!(key.is_cert() && srv.host == plain.host);
        let (bs, bk) = back.expect("the vault entry is kept as the way back");
        assert_eq!((bs.user.as_str(), bk.id.as_str()), (plain.user.as_str(), plain_key.id.as_str()));
        // another server and the organization's own set-up path are untouched
        assert_eq!(s.terminal_target_session(&b).unwrap().0.user, plain.user);
        assert_eq!(s.terminal_target_plain(&a).unwrap().0.user, plain.user);
        assert_eq!(s.terminal_target(&a).unwrap().0.user, plain.user);

        // a server the organization locked already goes through its own account: no second guess
        let (c3, locked) = (cert.clone(), a.clone());
        s.set_login_hook(Some(Arc::new(move |id: &str| (id == locked).then(|| ("acme-locked".to_string(), c3.clone())))));
        let (srv, _, _, back) = s.terminal_target_session(&a).unwrap();
        assert_eq!(srv.user, "acme-locked");
        assert!(back.is_none());
    }

    #[test]
    fn jump_host_is_validated_and_a_rejected_change_changes_nothing() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = first_key(&s);
        let bastion = s.add_server(ServerInput { name: "bastion".into(), ..input(&kid) }).unwrap();
        let inner = s.add_server(ServerInput { name: "inner".into(), via: Some(bastion.clone()), ..input(&kid) }).unwrap();

        let (server, _, route) = s.terminal_target(&inner).unwrap();
        assert_eq!(server.via.as_deref(), Some(bastion.as_str()));
        assert_eq!(route.len(), 1);
        assert_eq!(route[0].server.name, "bastion");
        assert!(s.terminal_target(&bastion).unwrap().2.is_empty());

        // unknown jump host on create: nothing is added
        let n = s.overview().unwrap().servers.len();
        assert!(s.add_server(ServerInput { via: Some("nope".into()), ..input(&kid) }).is_err());
        assert_eq!(s.overview().unwrap().servers.len(), n);

        // loop: bastion via inner is refused and bastion stays as it was
        let err = s.update_server(&bastion, ServerInput { name: "renamed".into(), via: Some(inner.clone()), ..input(&kid) });
        assert!(err.is_err());
        let after = s.overview().unwrap().servers.into_iter().find(|x| x.id == bastion).unwrap();
        assert_eq!((after.name.as_str(), after.via.as_deref()), ("bastion", None), "rejected edit must not stick");

        // marking a server as a jump host is stored, can be changed, and older vaults default to false
        assert!(!s.overview().unwrap().servers.iter().find(|x| x.id == bastion).unwrap().jump_only);
        s.update_server(&bastion, ServerInput { jump_only: true, ..input(&kid) }).unwrap();
        assert!(s.overview().unwrap().servers.iter().find(|x| x.id == bastion).unwrap().jump_only);
        s.update_server(&bastion, ServerInput { jump_only: false, ..input(&kid) }).unwrap();
        // editing the jump host itself (not its via) is fine
        s.update_server(&bastion, ServerInput { name: "bastion2".into(), ..input(&kid) }).unwrap();

        // a jump host in use cannot be removed; once nothing uses it, it can
        assert!(s.remove_server(&bastion).is_err());
        s.update_server(&inner, ServerInput { name: "inner".into(), via: None, ..input(&kid) }).unwrap();
        s.remove_server(&bastion).unwrap();
    }

    fn fwd_input(port: u16) -> ForwardInput {
        ForwardInput { name: "db".into(), local_port: port, dest_host: "127.0.0.1".into(), dest_port: 5432 }
    }

    #[test]
    fn saved_forwards_belong_to_the_server_and_survive_a_lock() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let a = s.add_server(input(&kid)).unwrap();
        let b = s.add_server(ServerInput { name: "b".into(), host: "10.0.0.8".into(), ..input(&kid) }).unwrap();
        let f = s.forward_save(&a, None, fwd_input(15432)).unwrap();
        assert!(s.forward_save(&a, None, fwd_input(15432)).is_err(), "출발지 포트 is unique per server");
        assert!(s.forward_save(&b, None, fwd_input(15432)).is_ok(), "...but another server may use it");
        assert!(s.forward_save(&a, None, ForwardInput { dest_host: "a b".into(), ..fwd_input(15433) }).is_err());
        s.forward_save(&a, Some(&f), ForwardInput { name: "renamed".into(), ..fwd_input(15432) }).unwrap();
        // The screen gets them with the server list too, and they are in the vault after a lock.
        assert_eq!(s.overview().unwrap().servers.iter().find(|x| x.id == a).unwrap().forwards.len(), 1);
        s.lock().unwrap();
        s.unlock("a-long-password").unwrap();
        let list = s.forward_list(&a).unwrap();
        assert_eq!((list.len(), list[0].name.as_str(), list[0].dest_port), (1, "renamed", 5432));
        // Editing a server keeps its forwards; deleting a forward / the server removes them.
        s.update_server(&a, ServerInput { name: "web2".into(), ..input(&kid) }).unwrap();
        assert_eq!(s.forward_list(&a).unwrap().len(), 1);
        tauri::async_runtime::block_on(s.forward_delete(&a, &f)).unwrap();
        assert!(s.forward_list(&a).unwrap().is_empty());
        assert!(tauri::async_runtime::block_on(s.forward_delete(&a, &f)).is_err());
        s.remove_server(&b).unwrap();
        assert!(s.forward_list(&b).is_err());
    }

    #[test]
    fn switching_a_forward_on_fails_in_plain_words_and_leaves_nothing_behind() {
        let (s, _d) = svc();
        s.create("a-long-password").unwrap();
        s.generate_key("k").unwrap();
        let kid = s.overview().unwrap().keys[0].id.clone();
        let a = s.add_server(input(&kid)).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let f = s.forward_save(&a, None, fwd_input(port)).unwrap();
        let go = |sid: &str, fid: &str| tauri::async_runtime::block_on(s.forward_start(sid, fid));
        // The server's host key was never confirmed: refused before anything is sent.
        let err = go(&a, &f).unwrap_err().to_string();
        assert!(err.contains("호스트 키를 아직 확인하지 않았습니다"), "{err}");
        assert!(tauri::async_runtime::block_on(s.forward_states()).is_empty(), "a failed start is not 'on'");
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(), "the port was given back");
        // The failed attempt did not leave the forward stuck as 'starting': it can be tried again.
        assert!(go(&a, &f).is_err());
        assert!(go(&a, "nope").is_err());
        // Locked vault: nothing starts, nothing is listed.
        s.lock().unwrap();
        assert!(go(&a, &f).is_err());
        assert!(tauri::async_runtime::block_on(s.forward_states()).is_empty());
        tauri::async_runtime::block_on(s.stop_forwards(None));
    }
}
