//! Organization feature (beta build only: Cargo feature `org`).
//!
//! The PC that runs this build is the *host* of the organization: its root administrator creates the
//! organization file (encrypted like the vault, own password), adds sub-admins and users, registers the
//! target servers (each one is a server already in the vault, whose key and `sudo` password do the
//! administrative work), decides who may reach which server, and the host's CA issues short-lived SSH
//! certificates. This module is the state and the rules; the network side is `ess_ssh::org_*`.
//!
//! Source of truth is the organization (members, servers, grants). `access` records what is *actually*
//! installed on each server (which accounts have a principals file); `sync_plan` compares the two, so a
//! step that failed halfway is simply retried with "서버와 맞추기".

use ess_core::model::KeyEntry;
use ess_core::{Error, Result};
use ess_host::authz::{self, Action};
use ess_host::emergency::EmergencyKey;
use ess_host::ca::{issue_user_certificate, CaKey, CertRequest, DEFAULT_LIFETIME_SECS};
use ess_host::lockout::Lockouts;
use ess_host::org::{new_id, Grant, IssuedCert, Member, Org, OrgServer, Role};
use ess_host::password::{check_policy, generate_initial_password, hash_password};
use ess_host::store::{OrgStore, Unlock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub mod link;
pub mod net;
#[cfg(all(test, unix))]
mod e2e;
#[cfg(all(test, unix))]
mod e2e_multi;

/// How many certificate lines the screen shows.
const LOG_LINES: usize = 100;
/// A backup older than this many days is nagged about.
const BACKUP_MAX_AGE_DAYS: u64 = 30;
/// The certificate made by "접속 확인": long enough for one login, short enough to be harmless.
const CHECK_LIFETIME_SECS: u64 = 5 * 60;

/// The result of the last send to the syslog collector: (when, error text or empty when it went out).
static SYSLOG_LAST: std::sync::Mutex<Option<(u64, String)>> = std::sync::Mutex::new(None);

fn set_syslog_status(r: std::result::Result<(), String>) {
    *SYSLOG_LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some((now(), r.err().unwrap_or_default()));
}

pub fn syslog_status() -> Option<(u64, String)> {
    SYSLOG_LAST.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn host_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Said when a member is added without an administrator above them.
const NEED_ADMIN_ABOVE: &str = "구성원은 관리자(부관리자) 아래에만 만들 수 있습니다. 먼저 관리자를 만들고, 그 아래에 추가하세요";
const NEED_DEFAULT_PASSWORD: &str = "먼저 '조직 설정'에서 사용자 기본 비밀번호를 정하세요. 새 구성원은 이 비밀번호로 처음 로그인하고, 그때 본인 비밀번호로 바꿉니다.";

fn inv(s: impl Into<String>) -> Error {
    Error::Invalid(s.into())
}

fn org_err(e: impl std::fmt::Display) -> Error {
    Error::Invalid(e.to_string())
}

/// What the organization file holds besides the secrets.
#[derive(Serialize, Deserialize)]
pub struct Payload {
    pub org: Org,
    /// Server id -> when the server was set up to trust the CA.
    #[serde(default)]
    pub enrolled: BTreeMap<String, u64>,
    /// Server id -> user names that really have a principals file on it.
    #[serde(default)]
    pub access: BTreeMap<String, BTreeSet<String>>,
    /// Server id -> user names that really have a sudo file (written by ESS) on it.
    #[serde(default)]
    pub sudo_access: BTreeMap<String, BTreeSet<String>>,
    /// The host's own TLS identity and where it listens for members (made on first use).
    #[serde(default)]
    pub link: Option<link::LinkConfig>,
    /// What the administrator decided for the whole organization.
    #[serde(default)]
    pub settings: OrgSettings,
    /// Retired user name -> servers where no account of that name was left (checked or cleaned up). When every
    /// server of the organization is on the list, the name is ready to be used again (the administrator releases it).
    #[serde(default)]
    pub retired_clean: BTreeMap<String, BTreeSet<String>>,
    /// Retired user name -> servers the member had access to when they were removed (shown so the administrator
    /// knows where to look; names removed before this was recorded have no entry).
    #[serde(default)]
    pub retired_on: BTreeMap<String, BTreeSet<String>>,
    /// Servers where the organization's own administration account exists and was seen to log in with a
    /// certificate and use sudo. Work on those servers goes through it; the others still use the vault's account.
    #[serde(default)]
    pub admin_on: BTreeSet<String>,
    /// Servers locked to the organization: only certificates of the organization (and the emergency key for the
    /// host's own account) get in; passwords and the users' own keys are switched off on them.
    #[serde(default)]
    pub locked: BTreeSet<String>,
    /// The organization's emergency key (public half in the clear, private half sealed with its own passphrase).
    #[serde(default)]
    pub emergency: Option<EmergencyKey>,
    /// Servers that have the emergency key's public half installed (for the host's account).
    #[serde(default)]
    pub emergency_on: BTreeSet<String>,
    /// Member id -> the one IP or range (see [`net::AllowedNet`]) the member may sign in from. A member without
    /// an entry cannot sign in at all (members made before this existed have to be given one).
    #[serde(default)]
    pub allowed_ips: BTreeMap<String, String>,
    /// Member id -> the name shown for the person (free to change; the account name `username` is what servers,
    /// certificates and the audit log use and never changes). Without an entry the account name is shown.
    #[serde(default)]
    pub display_names: BTreeMap<String, String>,
    /// Member id -> free-form labels (e.g. departments) to filter and group by. They grant nothing.
    #[serde(default)]
    pub tags: BTreeMap<String, Vec<String>>,
    /// Member id -> the addresses (newest last, at most [`SEEN_IPS`]) a member without an allowed address has signed in
    /// from; a sign-in from a new one is written to the audit log.
    #[serde(default)]
    pub seen_ips: BTreeMap<String, Vec<String>>,
    /// The newest entry of the audit log file (see `ess_host::auditlog`): keeping it here, inside the encrypted file,
    /// is what lets a log that was cut short be noticed.
    #[serde(default)]
    pub audit_head: Option<ess_host::auditlog::Head>,
}

/// The name of the account the organization works through on its servers: `<organization>-<root user>`,
/// reduced to what an account name may contain (`[a-z][a-z0-9_-]{1,30}`).
pub fn admin_account_name(org_name: &str, root_username: &str) -> String {
    let mut slug: String = org_name.chars().filter_map(|c| if c.is_ascii_alphanumeric() { Some(c.to_ascii_lowercase()) } else { None }).collect();
    if slug.is_empty() {
        slug = "ess".into();
    }
    if !slug.starts_with(|c: char| c.is_ascii_lowercase()) {
        slug.insert(0, 'o');
    }
    let root: String = root_username.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-').collect();
    let root = if root.is_empty() { "admin".to_string() } else { root };
    // keep the root name whole; the organization part gives way when the whole would be too long
    let room = 31usize.saturating_sub(root.len() + 1).max(1);
    slug.truncate(room);
    let name = format!("{slug}-{root}");
    name.chars().take(31).collect()
}

/// How many sign-in addresses are remembered per member without an allowed address.
pub const SEEN_IPS: usize = 20;

/// Organization-wide choices (kept inside the encrypted file).
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct OrgSettings {
    /// The first password every new member gets (they must change it at the first sign-in). Needed to add anyone.
    #[serde(default)]
    pub default_password: Option<String>,
    /// Sign-in needs a code from an authenticator app (Google Authenticator and the like). Off: name and password only.
    #[serde(default)]
    pub otp_required: bool,
    /// How long a member's certificate lasts, in hours (`None`: the default of 8).
    #[serde(default)]
    pub cert_hours: Option<u32>,
    /// Also limit each certificate to the member's allowed IP on the servers (`source-address`).
    #[serde(default)]
    pub cert_bind_ip: bool,
    /// A member may have no allowed address (then they sign in from anywhere, and the second factor is always asked
    /// of them). Off: every member needs one, as before.
    #[serde(default)]
    pub ip_optional: bool,
    /// Members are signed out after this many idle minutes (0: leave it to each PC's own setting). A member PC can
    /// only shorten it, never lengthen it.
    #[serde(default)]
    pub member_lock_minutes: u32,
    /// Record what members' terminals show (stored encrypted on this PC, read under 세션 기록).
    #[serde(default)]
    pub record_sessions: bool,
    /// How many days recordings are kept (`None`: [`RECORD_DAYS_DEFAULT`]).
    #[serde(default)]
    pub record_days: Option<u32>,
    /// A member whose session cannot be recorded may not open a terminal at all.
    #[serde(default)]
    pub record_required: bool,
    /// Where the audit log lines are also sent (a syslog collector); `None`: nowhere.
    #[serde(default)]
    pub syslog: Option<ess_host::auditlog::SyslogTarget>,
}

pub const RECORD_DAYS_DEFAULT: u32 = 90;
pub const RECORD_DAYS_MAX: u32 = 3650;

/// The longest idle time the administrator may require, in minutes.
pub const MEMBER_LOCK_MAX: u32 = 240;

/// The shortest and longest certificate life the administrator may choose, in hours.
pub const CERT_HOURS_MIN: u32 = 1;
pub const CERT_HOURS_MAX: u32 = 24;

impl OrgSettings {
    pub fn cert_lifetime_secs(&self) -> u64 {
        match self.cert_hours {
            Some(h) => (h.clamp(CERT_HOURS_MIN, CERT_HOURS_MAX) as u64) * 3600,
            None => DEFAULT_LIFETIME_SECS,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SettingsView {
    pub default_password_set: bool,
    pub otp_required: bool,
    pub cert_hours: u32,
    pub cert_bind_ip: bool,
    pub ip_optional: bool,
    pub member_lock_minutes: u32,
    pub record_sessions: bool,
    pub record_days: u32,
    pub record_required: bool,
    pub syslog: Option<ess_host::auditlog::SyslogTarget>,
}

#[derive(Debug, Serialize)]
pub struct OrgStatus {
    pub exists: bool,
    pub unlocked: bool,
}

#[derive(Debug, Serialize)]
pub struct MemberView {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub parent: Option<String>,
    pub parent_name: Option<String>,
    pub disabled: bool,
    pub totp_enrolled: bool,
    pub must_change_password: bool,
    pub last_login: Option<u64>,
    /// The IP or range the member may sign in from (none: they cannot sign in until one is set).
    pub allowed_ip: Option<String>,
    /// The name shown for the person (the account name when none was given).
    pub display_name: String,
    /// Free-form labels such as departments.
    pub tags: Vec<String>,
    /// For a person under a sub-admin: whether they take over the sub-admin's servers (unless a server is
    /// switched off below). `false` also for everybody else.
    pub inherit: bool,
    /// Servers (ids) this person does not take over from the sub-admin although `inherit` is on.
    pub inherit_off: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ServerView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    /// The server entry of the vault that does the administrative work.
    pub vault_server_id: String,
    pub enrolled_at: Option<u64>,
    /// User names that have access installed on the server right now.
    pub installed: Vec<String>,
    /// Users who should have access according to the organization (active grants, not disabled).
    pub wanted: Vec<String>,
    /// Of those, who has (installed) / should have (wanted) sudo: a server whose sudo differs is not in line either.
    pub installed_sudo: Vec<String>,
    pub wanted_sudo: Vec<String>,
    /// The organization's own administration account on this server, once it is in place and was seen to work.
    pub admin_account: Option<String>,
    /// Locked to the organization (see [`Payload::locked`]).
    pub locked: bool,
    /// The emergency key's public half is installed on this server.
    pub emergency_installed: bool,
}

#[derive(Debug, Serialize)]
pub struct GrantView {
    pub user_id: String,
    pub username: String,
    pub server_id: String,
    pub server_name: String,
    pub expires_at: Option<u64>,
    pub active: bool,
    /// The member may also use sudo on that server.
    pub sudo: bool,
    /// Not given to this person: the sub-admin's access, taken over.
    #[serde(default)]
    pub inherited: bool,
    /// For an inherited one: the sub-admin it comes from.
    #[serde(default)]
    pub from_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IssuedView {
    pub serial: u64,
    pub username: String,
    pub key_id: String,
    pub issued_at: u64,
    pub valid_before: u64,
    pub servers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct OrgView {
    pub name: String,
    pub root_id: String,
    pub ca_public: String,
    pub ca_fingerprint: String,
    pub members: Vec<MemberView>,
    pub servers: Vec<ServerView>,
    pub grants: Vec<GrantView>,
    pub issued: Vec<IssuedView>,
    /// Plain-language reminder when there is no recent backup of the organization file.
    pub backup_warning: Option<String>,
    pub path: String,
    pub settings: SettingsView,
    /// Names used before (their accounts and files may still be on the servers): not given out again unless released.
    pub retired: Vec<RetiredView>,
    /// The account name the organization uses on prepared servers.
    pub admin_account: String,
    pub emergency: EmergencyInfo,
}

/// The organization's emergency key as the screen sees it (never the private half).
#[derive(Debug, Serialize)]
pub struct EmergencyInfo {
    pub exists: bool,
    pub fingerprint: Option<String>,
    pub created_at: Option<u64>,
    /// The real key is open right now (the passphrase was typed): logins on servers that carry it go through it.
    pub active: bool,
}

/// A removed member's name and what is known about it on the servers.
#[derive(Debug, Serialize)]
pub struct RetiredView {
    pub name: String,
    /// Servers the member had access to when removed (empty when that was not recorded).
    pub had: Vec<String>,
    /// Servers where no account of that name was found at the last check or clean-up.
    pub clean: Vec<String>,
}

/// Shown once when a member is created or reset.
#[derive(Debug, Serialize)]
pub struct NewMember {
    pub username: String,
    pub initial_password: String,
}

/// A server whose access list may have to change after a member was disabled, enabled or removed.
#[derive(Debug, Clone, Serialize)]
pub struct AffectedServer {
    pub id: String,
    pub name: String,
}

/// What a scan of one server found: who may log in, and who has sudo.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub access: BTreeSet<String>,
    pub sudo: BTreeSet<String>,
    /// The label group each account is in on the server (see `ess_ssh::ROOT_GROUP`); an account in none is not listed.
    pub roles: BTreeMap<String, ess_ssh::OrgRole>,
    /// The organization name the server has on file; `None` = not looked at (then the name is never compared).
    pub label: Option<String>,
}

/// What to do on one server to make it match the organization.
#[derive(Debug)]
pub struct SyncPlan {
    pub server_id: String,
    pub vault_server_id: String,
    pub allow: Vec<String>,
    /// The members of `allow` who also get sudo (the others have it taken away).
    pub sudo: BTreeSet<String>,
    pub deny: Vec<String>,
    /// What each member of `allow` is in the organization (picks the label group on the server).
    pub roles: BTreeMap<String, ess_ssh::OrgRole>,
    /// The organization's name for the server's label file (cleaned).
    pub label: String,
}

impl SyncPlan {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }
}

pub struct OrgService {
    path: PathBuf,
    state: Mutex<Option<OrgStore<Payload>>>,
    lockouts: Mutex<Lockouts>,
    link: link::LinkState,
    /// The emergency key while the host works with it (memory only; gone when the file locks or on request).
    emergency_session: Mutex<Option<KeyEntry>>,
    /// Servers whose access has to be brought in line after a sub-admin changed something remotely (server id -> when to
    /// try next, and the last error). The host app works through these by itself; see [`OrgService::due_pending`].
    pending: Mutex<BTreeMap<String, (u64, Option<String>)>>,
}

impl OrgService {
    pub fn new(path: PathBuf) -> Self {
        Self { path, state: Mutex::new(None), lockouts: Mutex::new(Lockouts::new()), link: link::LinkState::default(), emergency_session: Mutex::new(None), pending: Mutex::new(BTreeMap::new()) }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, Option<OrgStore<Payload>>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn with<T>(&self, f: impl FnOnce(&mut OrgStore<Payload>) -> Result<T>) -> Result<T> {
        let mut g = self.guard();
        let s = g.as_mut().ok_or_else(|| inv("조직 파일이 잠겨 있습니다"))?;
        f(s)
    }

    /// Remember servers that have to be brought in line (a remote change was made on the organization file).
    pub fn mark_pending(&self, ids: impl IntoIterator<Item = String>) {
        let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        for id in ids {
            g.entry(id).or_insert((0, None));
        }
    }

    /// The servers to try now (not tried in the last minute).
    pub fn due_pending(&self) -> Vec<String> {
        let t = now();
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(_, (next, _))| *next <= t).map(|(id, _)| id.clone()).collect()
    }

    pub fn pending_done(&self, id: &str) {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    pub fn pending_failed(&self, id: &str, why: String) {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string(), (now() + 60, Some(why)));
    }

    /// Names of the servers still waiting to be brought in line, with the last error if there was one.
    pub fn pending_names(&self) -> Vec<(String, Option<String>)> {
        let g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let names: BTreeMap<String, String> = self.with(|s| Ok(s.data().org.servers.iter().map(|x| (x.id.clone(), x.name.clone())).collect())).unwrap_or_default();
        g.iter().map(|(id, (_, err))| (names.get(id).cloned().unwrap_or_else(|| id.clone()), err.clone())).collect()
    }

    /// The servers a member's access touches (where a change to the member has to be carried out).
    pub fn servers_of(&self, id: &str) -> Result<Vec<AffectedServer>> {
        self.with(|s| Ok(Self::servers_touching(s, id)))
    }

    pub fn status(&self) -> OrgStatus {
        OrgStatus { exists: self.path.exists(), unlocked: self.guard().is_some() }
    }

    pub fn lock(&self) {
        self.emergency_close();
        self.link_reset();
        *self.guard() = None;
    }

    /// The vault was locked (by hand, idle, or the screen lock). A host that is serving members keeps its
    /// organization file open and keeps answering them: otherwise locking the host PC would cut every member
    /// off. Nothing else is reachable meanwhile: the screens and commands need the unlocked vault. Anywhere
    /// that is not serving (a member PC, a host with the listener off) it locks the file as before.
    pub fn vault_locked(&self) {
        self.emergency_close();
        if self.link_listening().is_none() {
            self.lock();
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // ---- create / open ----------------------------------------------------------------------

    /// Create the organization file. Returns the recovery key (shown once).
    pub fn create(&self, org_name: &str, root_username: &str, password: &str) -> Result<String> {
        if self.path.exists() {
            return Err(inv("조직 파일이 이미 있습니다"));
        }
        if org_name.trim().is_empty() || org_name.chars().count() > 80 {
            return Err(inv("조직 이름을 1~80자로 적으세요"));
        }
        check_policy(password, root_username).map_err(org_err)?;
        let hash = hash_password(password).map_err(org_err)?;
        let org = Org::new(org_name.trim(), new_id(), root_username, hash, now()).map_err(org_err)?;
        let ca = CaKey::generate().map_err(org_err)?;
        let payload = Payload { org, enrolled: BTreeMap::new(), access: BTreeMap::new(), sudo_access: BTreeMap::new(), link: None, settings: OrgSettings::default(), retired_clean: BTreeMap::new(), retired_on: BTreeMap::new(), admin_on: BTreeSet::new(), locked: BTreeSet::new(), emergency: None, emergency_on: BTreeSet::new(), allowed_ips: BTreeMap::new(), display_names: BTreeMap::new(), tags: BTreeMap::new(), seen_ips: BTreeMap::new(), audit_head: None };
        // an audit log left by an earlier organization at this place is not continued: it is put aside
        let old_audit = self.audit_path();
        if old_audit.exists() {
            let _ = std::fs::rename(&old_audit, old_audit.with_file_name(format!("org-audit-{}.jsonl.old", now())));
        }
        // the recordings of an earlier organization here cannot be opened with the new CA key, yet they would count
        // against the storage limit: they are put aside too
        if let Some(dir) = self.path.parent() {
            let old = dir.join("org-session-logs");
            if old.exists() {
                let _ = std::fs::rename(&old, dir.join(format!("org-session-logs-{}.old", now())));
            }
        }
        let (mut store, recovery) = OrgStore::create(&self.path, password, payload).map_err(org_err)?;
        store.secrets_mut().set_ca_private_openssh(ca.private_openssh_zeroizing().to_string());
        store.save().map_err(org_err)?;
        *self.guard() = Some(store);
        Ok(recovery.to_string())
    }

    fn open_checked(&self, f: impl FnOnce() -> ess_host::store::Result<OrgStore<Payload>>) -> Result<()> {
        let t = now();
        self.lockouts.lock().unwrap_or_else(|e| e.into_inner()).check("host", t).map_err(|l| inv(format!("비밀번호를 여러 번 틀려 잠시 막혔습니다 ({l:?})")))?;
        match f() {
            Ok(store) => {
                store.data().org.validate().map_err(org_err)?;
                self.lockouts.lock().unwrap_or_else(|e| e.into_inner()).success("host");
                *self.guard() = Some(store);
                Ok(())
            }
            Err(e) => {
                self.lockouts.lock().unwrap_or_else(|e| e.into_inner()).fail("host", t, true);
                Err(org_err(e))
            }
        }
    }

    pub fn unlock(&self, password: &str) -> Result<()> {
        if self.guard().is_some() {
            return Ok(()); // already open (the file lock is ours; opening it a second time would be refused)
        }
        self.open_checked(|| OrgStore::open(&self.path, password))
    }

    /// Forgotten password: the recovery key opens the file and `new_password` replaces the old one.
    pub fn unlock_with_recovery(&self, recovery_key: &str, new_password: &str) -> Result<()> {
        let root = {
            // The root's user name is not known before opening; the policy only needs it for the "same as name" rule.
            String::new()
        };
        check_policy(new_password, &root).map_err(org_err)?;
        if self.guard().is_some() {
            return Err(inv("조직 파일이 이미 열려 있습니다"));
        }
        self.open_checked(|| OrgStore::open_with_recovery(&self.path, recovery_key, new_password))
    }

    /// May the acting administrator (always the root of this PC for now) do `action`? Every command that is
    /// not about one member asks this first, so a sub-admin screen later cannot reach it by accident.
    pub fn authorize(&self, action: Action) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &action, now()).map_err(org_err)
        })
    }

    pub fn change_password(&self, new_password: &str) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::ChangeOrgSettings, now()).map_err(org_err)?;
            let root = s.data().org.root().username.clone();
            check_policy(new_password, &root).map_err(org_err)?;
            let hash = hash_password(new_password).map_err(org_err)?;
            s.change_password(new_password).map_err(org_err)?;
            let rid = s.data().org.root().id.clone();
            if let Some(m) = s.data_mut().org.member_mut(&rid) {
                m.password_hash = hash;
            }
            s.save().map_err(org_err)
        })
    }

    // ---- reading ------------------------------------------------------------------------------

    fn ca(s: &OrgStore<Payload>) -> Result<CaKey> {
        CaKey::from_openssh(s.secrets().ca_private_openssh()).map_err(org_err)
    }

    pub fn ca_public(&self) -> Result<String> {
        self.with(|s| Ok(Self::ca(s)?.public_openssh()))
    }

    fn wanted(org: &Org, server_id: &str, t: u64) -> BTreeSet<String> {
        org.members
            .iter()
            .filter(|m| !m.disabled && m.role != Role::Root)
            .filter(|m| org.effective_grant(&m.id, server_id, t).is_some())
            .map(|m| m.username.clone())
            .collect()
    }

    /// What each member is in the organization, for the label groups on the servers (the root's own account is handled apart).
    fn role_of(org: &Org) -> BTreeMap<String, ess_ssh::OrgRole> {
        org.members
            .iter()
            .map(|m| (m.username.clone(), if m.role == Role::SubAdmin { ess_ssh::OrgRole::Admin } else { ess_ssh::OrgRole::Member }))
            .collect()
    }

    /// Who should be able to use sudo on `server_id` (a subset of [`Self::wanted`]). Sudo is only ever a person's own grant.
    fn wanted_sudo(org: &Org, server_id: &str, t: u64) -> BTreeSet<String> {
        org.members
            .iter()
            .filter(|m| !m.disabled && m.role != Role::Root)
            .filter(|m| org.effective_grant(&m.id, server_id, t).is_some_and(|g| g.sudo))
            .map(|m| m.username.clone())
            .collect()
    }

    pub fn view(&self) -> Result<OrgView> {
        self.with(|s| {
            let t = now();
            let ca = Self::ca(s)?;
            let p = s.data();
            let org = &p.org;
            let name_of = |id: &str| org.member(id).map(|m| m.username.clone());
            let mut members: Vec<MemberView> = org
                .members
                .iter()
                .map(|m| MemberView {
                    id: m.id.clone(),
                    username: m.username.clone(),
                    role: m.role,
                    parent: m.parent.clone(),
                    parent_name: m.parent.as_deref().and_then(name_of),
                    disabled: m.disabled,
                    totp_enrolled: m.totp_enrolled,
                    must_change_password: m.must_change_password,
                    last_login: m.last_login,
                    allowed_ip: p.allowed_ips.get(&m.id).cloned(),
                    display_name: p.display_names.get(&m.id).filter(|d| !d.is_empty()).cloned().unwrap_or_else(|| m.username.clone()),
                    tags: p.tags.get(&m.id).cloned().unwrap_or_default(),
                    inherit: org.inherits_from(&m.id).is_some() && !org.inherit_off.iter().any(|o| o.user_id == m.id && o.server_id.is_none()),
                    inherit_off: org.inherit_off.iter().filter(|o| o.user_id == m.id).filter_map(|o| o.server_id.clone()).collect(),
                })
                .collect();
            members.sort_by(|a, b| (role_rank(a.role), a.username.as_str()).cmp(&(role_rank(b.role), b.username.as_str())));
            let servers = org
                .servers
                .iter()
                .map(|sv| ServerView {
                    id: sv.id.clone(),
                    name: sv.name.clone(),
                    host: sv.host.clone(),
                    port: sv.port,
                    vault_server_id: sv.admin_key_ref.clone(),
                    enrolled_at: p.enrolled.get(&sv.id).copied(),
                    installed: p.access.get(&sv.id).map(|a| a.iter().cloned().collect()).unwrap_or_default(),
                    wanted: Self::wanted(org, &sv.id, t).into_iter().collect(),
                    installed_sudo: p.sudo_access.get(&sv.id).map(|a| a.iter().cloned().collect()).unwrap_or_default(),
                    wanted_sudo: Self::wanted_sudo(org, &sv.id, t).into_iter().collect(),
                    admin_account: p.admin_on.contains(&sv.id).then(|| admin_account_name(&org.name, &org.root().username)),
                    locked: p.locked.contains(&sv.id),
                    emergency_installed: p.emergency_on.contains(&sv.id),
                })
                .collect();
            let mut grants: Vec<GrantView> = org
                .grants
                .iter()
                .map(|g| GrantView {
                    user_id: g.user_id.clone(),
                    username: name_of(&g.user_id).unwrap_or_default(),
                    server_id: g.server_id.clone(),
                    server_name: org.server(&g.server_id).map(|x| x.name.clone()).unwrap_or_default(),
                    expires_at: g.expires_at,
                    active: g.is_active(t),
                    sudo: g.sudo,
                    inherited: false,
                    from_name: None,
                })
                .collect();
            // what people take over from their sub-admin (only where they have no grant of their own on that server)
            for m in org.members.iter().filter(|m| m.role == Role::User) {
                for g in org.effective_grants(&m.id, t).into_iter().filter(|g| g.inherited) {
                    grants.push(GrantView {
                        user_id: m.id.clone(),
                        username: m.username.clone(),
                        server_id: g.server_id.clone(),
                        server_name: org.server(&g.server_id).map(|x| x.name.clone()).unwrap_or_default(),
                        expires_at: g.expires_at,
                        active: true,
                        sudo: false,
                        inherited: true,
                        from_name: g.from.as_deref().and_then(name_of),
                    });
                }
            }
            let issued = org
                .issued
                .iter()
                .rev()
                .take(LOG_LINES)
                .map(|c| IssuedView {
                    serial: c.serial,
                    username: c.key_id.split('#').next().unwrap_or("").to_string(),
                    key_id: c.key_id.clone(),
                    issued_at: c.issued_at,
                    valid_before: c.valid_before,
                    servers: c.server_ids.iter().filter_map(|id| org.server(id).map(|x| x.name.clone())).collect(),
                })
                .collect();
            Ok(OrgView {
                name: org.name.clone(),
                root_id: org.root().id.clone(),
                ca_public: ca.public_openssh(),
                ca_fingerprint: ca.fingerprint(),
                members,
                servers,
                grants,
                issued,
                backup_warning: s.backup_warning(t, BACKUP_MAX_AGE_DAYS).map(|w| w.to_string()),
                path: self.path.display().to_string(),
                settings: SettingsView { default_password_set: p.settings.default_password.is_some(), otp_required: p.settings.otp_required, cert_hours: (p.settings.cert_lifetime_secs() / 3600) as u32, cert_bind_ip: p.settings.cert_bind_ip, ip_optional: p.settings.ip_optional, member_lock_minutes: p.settings.member_lock_minutes, record_sessions: p.settings.record_sessions, record_days: p.settings.record_days.unwrap_or(RECORD_DAYS_DEFAULT), record_required: p.settings.record_required, syslog: p.settings.syslog.clone() },
                admin_account: admin_account_name(&org.name, &org.root().username),
                emergency: EmergencyInfo { exists: p.emergency.is_some(), fingerprint: p.emergency.as_ref().map(|k| k.fingerprint.clone()), created_at: p.emergency.as_ref().map(|k| k.created_at), active: self.emergency_active() },
                retired: org
                    .retired_usernames
                    .iter()
                    .map(|n| RetiredView {
                        name: n.clone(),
                        had: p.retired_on.get(n).map(|x| x.iter().cloned().collect()).unwrap_or_default(),
                        clean: p.retired_clean.get(n).map(|x| x.iter().cloned().collect()).unwrap_or_default(),
                    })
                    .collect(),
            })
        })
    }

    // ---- organization settings, dissolving ------------------------------------------------------

    /// Change what applies to the whole organization (`None` leaves a value as it is).
    pub fn set_settings(&self, default_password: Option<&str>, otp_required: Option<bool>) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            let before = s.data().settings.clone();
            if let Some(pw) = default_password {
                check_policy(pw, "").map_err(org_err)?;
                s.data_mut().settings.default_password = Some(pw.to_string());
            }
            if let Some(o) = otp_required {
                s.data_mut().settings.otp_required = o;
            }
            if s.save().is_err() {
                s.data_mut().settings = before;
                return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
            }
            Ok(())
        })
    }

    /// How long certificates last and whether they are also tied to the member's IP on the servers (`None` leaves a value).
    pub fn set_cert_policy(&self, hours: Option<u32>, bind_ip: Option<bool>) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            let before = s.data().settings.clone();
            if let Some(h) = hours {
                if !(CERT_HOURS_MIN..=CERT_HOURS_MAX).contains(&h) {
                    return Err(inv(format!("인증서 유효 시간은 {CERT_HOURS_MIN}~{CERT_HOURS_MAX}시간 사이로 정하세요")));
                }
                s.data_mut().settings.cert_hours = Some(h);
            }
            if let Some(b) = bind_ip {
                s.data_mut().settings.cert_bind_ip = b;
            }
            if s.save().is_err() {
                s.data_mut().settings = before;
                return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
            }
            Ok(())
        })
    }

    /// Recording of members' terminals: on or off, how many days to keep it, and whether a session that cannot be
    /// recorded is refused (`None` leaves a value). Applies to terminals opened from now on.
    pub fn set_record_policy(&self, on: Option<bool>, days: Option<u32>, required: Option<bool>) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            let before = s.data().settings.clone();
            if let Some(d) = days {
                if !(1..=RECORD_DAYS_MAX).contains(&d) {
                    return Err(inv(format!("보관 기간은 1~{RECORD_DAYS_MAX}일 사이로 정하세요")));
                }
                s.data_mut().settings.record_days = Some(d);
            }
            if let Some(b) = on {
                s.data_mut().settings.record_sessions = b;
            }
            if let Some(b) = required {
                s.data_mut().settings.record_required = b;
            }
            let after = s.data().settings.clone();
            let onoff = |b: bool| if b { "켬" } else { "끔" };
            let mut changes = Vec::new();
            if before.record_sessions != after.record_sessions {
                changes.push(format!("기록 {}→{}", onoff(before.record_sessions), onoff(after.record_sessions)));
            }
            if before.record_required != after.record_required {
                changes.push(format!("기록 필수 {}→{}", onoff(before.record_required), onoff(after.record_required)));
            }
            if before.record_days != after.record_days {
                changes.push(format!("보관 기간 {}일→{}일", before.record_days.unwrap_or(RECORD_DAYS_DEFAULT), after.record_days.unwrap_or(RECORD_DAYS_DEFAULT)));
            }
            // the change and its audit entry are saved together (audit_in saves the file); neither stays without the other
            let saved = if changes.is_empty() { s.save().map_err(|_| inv("저장하지 못했습니다. 다시 시도하세요")) } else { self.audit_in(s, "rec_policy", &changes.join(", ")) };
            if let Err(e) = saved {
                s.data_mut().settings = before;
                return Err(e);
            }
            Ok(())
        })
    }

    /// Require members to be signed out after this many idle minutes (0 switches the requirement off). Applies from
    /// each member's next sign-in.
    pub fn set_member_lock_minutes(&self, minutes: u32) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            if minutes > MEMBER_LOCK_MAX {
                return Err(inv(format!("자동 잠금 시간은 0~{MEMBER_LOCK_MAX}분 사이로 정하세요 (0 은 강제하지 않음)")));
            }
            let before = s.data().settings.clone();
            s.data_mut().settings.member_lock_minutes = minutes;
            if s.save().is_err() {
                s.data_mut().settings = before;
                return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
            }
            Ok(())
        })
    }

    /// Allow a previously used name to be given out again (root only; the screen warns first).
    pub fn release_username(&self, username: &str) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            if !s.data_mut().org.release_username(username) {
                return Err(inv("예전에 쓰던 이름 목록에 없습니다"));
            }
            s.data_mut().retired_clean.remove(username);
            s.data_mut().retired_on.remove(username);
            s.save().map_err(org_err)?;
            Ok(())
        })
    }

    // ---- what removed members left on the servers ---------------------------------------------------

    /// Names of removed members whose leftovers on `server_id` are not known to be cleaned up yet.
    pub fn leftover_candidates(&self, server_id: &str) -> Result<Vec<String>> {
        self.with(|s| {
            let p = s.data();
            Ok(p.org.retired_usernames.iter().filter(|n| !p.retired_clean.get(*n).is_some_and(|c| c.contains(server_id))).cloned().collect())
        })
    }

    /// All names of removed members.
    pub fn retired_names(&self) -> Result<Vec<String>> {
        self.with(|s| Ok(s.data().org.retired_usernames.clone()))
    }

    /// Whether `name` is one of the removed members' names (only those may ever be cleaned up).
    pub fn is_retired_name(&self, name: &str) -> Result<bool> {
        self.with(|s| Ok(s.data().org.retired_usernames.iter().any(|n| n == name)))
    }

    /// What a look at `server_id` found: `clean` names have no account left there (or were cleaned up), `present`
    /// names still have one. Names that are clean on every set-up server are returned: they can be used again
    /// (the administrator decides; nothing is released here).
    pub fn record_scan(&self, server_id: &str, clean: &[String], present: &[String]) -> Result<Vec<String>> {
        self.with(|s| {
            for n in clean {
                if s.data().org.retired_usernames.contains(n) {
                    s.data_mut().retired_clean.entry(n.clone()).or_default().insert(server_id.to_string());
                }
            }
            for n in present {
                if let Some(c) = s.data_mut().retired_clean.get_mut(n) {
                    c.remove(server_id);
                }
            }
            let enrolled: Vec<String> = s.data().enrolled.keys().cloned().collect();
            let ready = if enrolled.is_empty() { Vec::new() } else { Self::ready_names(s.data(), &enrolled) };
            s.save().map_err(org_err)?;
            Ok(ready)
        })
    }

    fn ready_names(p: &Payload, enrolled: &[String]) -> Vec<String> {
        p.org.retired_usernames.iter().filter(|n| p.retired_clean.get(*n).is_some_and(|c| enrolled.iter().all(|e| c.contains(e)))).cloned().collect()
    }

    /// Delete the organization file. Only an organization without servers can be dissolved (the screen takes the
    /// access off every server first), so no server is left trusting a CA nobody holds any more.
    pub fn dissolve(&self) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            if !s.data().org.servers.is_empty() {
                return Err(inv("서버가 남아 있습니다. 먼저 모든 서버를 조직에서 제외하세요"));
            }
            Ok(())
        })?;
        self.lock();
        std::fs::remove_file(&self.path).map_err(|e| inv(format!("조직 파일을 지우지 못했습니다: {e}")))?;
        let mut lockfile = self.path.clone().into_os_string();
        lockfile.push(".lock");
        let _ = std::fs::remove_file(lockfile);
        Ok(())
    }

    // ---- members --------------------------------------------------------------------------------

    fn root_id(s: &OrgStore<Payload>) -> String {
        s.data().org.root().id.clone()
    }

    fn audit_path(&self) -> std::path::PathBuf {
        self.path.with_file_name("org-audit.jsonl")
    }

    /// Write one line of the audit log (the administrator's own doing: a recording opened, exported, deleted, the
    /// recording rules changed ...) and save where it ended. Whoever calls this has not done the thing yet: when
    /// this fails, the thing is not done.
    pub(crate) fn audit_in(&self, s: &mut OrgStore<Payload>, what: &str, detail: &str) -> Result<()> {
        self.audit_in_to(s, what, detail, None, None)
    }

    /// [`audit_in`], written in the name of `who` (a sub-admin acting through the link): who did it is part of the record.
    pub(crate) fn audit_in_by(&self, s: &mut OrgStore<Payload>, who: &str, what: &str, detail: &str) -> Result<()> {
        self.audit_in_to(s, what, detail, None, Some(who.to_string()))
    }

    /// The key the audit chain is sealed with: derived from a secret inside the encrypted organization file, so a
    /// line cannot be made up by someone who only has the files.
    fn audit_key(s: &OrgStore<Payload>) -> Vec<u8> {
        ess_host::auditlog::derive_key(s.secrets().ca_private_openssh().as_bytes())
    }

    /// [`audit_in`], and the line also goes to `also` (the collector that was set before a change of the target).
    fn audit_in_to(&self, s: &mut OrgStore<Payload>, what: &str, detail: &str, also: Option<ess_host::auditlog::SyslogTarget>, by: Option<String>) -> Result<()> {
        let who = by.unwrap_or_else(|| s.data().org.root().username.clone());
        let key = Self::audit_key(s);
        let done = ess_host::auditlog::append(&self.audit_path(), &key, s.data().audit_head.as_ref(), now(), &who, what, detail).map_err(|e| inv(format!("감사 기록을 쓰지 못해 중단했습니다: {e}")))?;
        s.data_mut().audit_head = Some(done.head);
        s.save().map_err(|_| inv("감사 기록의 끝 위치를 저장하지 못해 중단했습니다"))?;
        // also to the collector(s), if set: in the background and best effort (the file above is the record)
        let mut targets: Vec<(ess_host::auditlog::SyslogTarget, bool)> = s.data().settings.syslog.iter().cloned().map(|t| (t, true)).collect();
        if let Some(t) = also {
            if !targets.iter().any(|(x, _)| *x == t) {
                targets.push((t, false)); // the previous collector gets this line too, but its result is not the status
            }
        }
        if !targets.is_empty() {
            let entries = done.written;
            std::thread::spawn(move || {
                for (target, current) in targets {
                    for entry in &entries {
                        let res = ess_host::auditlog::send_syslog(&target, &ess_host::auditlog::syslog_message(entry, &host_name()));
                        if current {
                            set_syslog_status(res.map_err(|e| e.to_string()));
                        }
                    }
                }
            });
        }
        Ok(())
    }

    /// Choose where audit lines are also sent (`None` switches it off). The change itself is an audit entry.
    pub fn set_syslog(&self, target: Option<ess_host::auditlog::SyslogTarget>) -> Result<()> {
        if let Some(t) = &target {
            t.check().map_err(inv)?;
        }
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            let before = s.data().settings.syslog.clone();
            if before == target {
                return Ok(());
            }
            let what = match &target {
                Some(t) => format!("감사 기록 전달 대상: {}", t.label()),
                None => "감사 기록 전달을 껐습니다".to_string(),
            };
            s.data_mut().settings.syslog = target;
            // the collector that was used until now hears about it too (switching forwarding off or to another host
            // must not be something it never learns)
            if let Err(e) = self.audit_in_to(s, "syslog_set", &what, before.clone(), None) {
                s.data_mut().settings.syslog = before;
                return Err(e);
            }
            Ok(())
        })
    }

    /// Send one test line to the collector that is set now and say what happened.
    pub fn syslog_test(&self) -> Result<()> {
        let target = self.with(|s| Ok(s.data().settings.syslog.clone()))?.ok_or_else(|| inv("전달 대상이 정해져 있지 않습니다"))?;
        let entry = ess_host::auditlog::Entry { n: 0, t: now(), who: "ess".into(), what: "syslog_test".into(), detail: "ESS 감사 기록 전달 시험".into(), prev: String::new(), h: String::new() };
        let r = ess_host::auditlog::send_syslog(&target, &ess_host::auditlog::syslog_message(&entry, &host_name())).map_err(|e| e.to_string());
        set_syslog_status(r.clone());
        r.map_err(|e| inv(format!("보내지 못했습니다: {e}")))
    }

    pub fn audit(&self, what: &str, detail: &str) -> Result<()> {
        self.with(|s| self.audit_in(s, what, detail))
    }

    /// The audit log as it stands: the newest entries and whether the chain is intact.
    pub fn audit_report(&self) -> Result<ess_host::auditlog::Report> {
        self.with(|s| Ok(ess_host::auditlog::verify(&self.audit_path(), &Self::audit_key(s), s.data().audit_head.as_ref(), 200)))
    }

    /// A fresh initial password for `member`; stored hashed in the encrypted file, returned in plain text to
    /// be shown once. The second factor is *not* made here: the person sets it up themselves at the first
    /// login (so the administrator never sees the TOTP secret or the recovery codes), and any earlier
    /// secret, recovery code or accepted time step is dropped.
    fn credentials_for(m: &mut Member, default_password: &str) -> Result<NewMember> {
        let pw = default_password;
        m.password_hash = hash_password(pw).map_err(org_err)?;
        m.must_change_password = true;
        m.totp_secret = None;
        m.totp_enrolled = false;
        m.totp_last_step = None;
        m.recovery_hashes = Vec::new();
        Ok(NewMember { username: m.username.clone(), initial_password: pw.to_string() })
    }

    /// Add a sub-admin (`parent_id` ignored: always under root) or a user (under root or a sub-admin), who may sign
    /// in from `allowed_ip` only: one address or one range.
    pub fn add_member_in(&self, role: Role, username: &str, parent_id: Option<&str>, allowed_ip: &str) -> Result<NewMember> {
        let net = self.net_choice(allowed_ip)?;
        self.add_member_inner(role, username, parent_id, net)
    }

    /// The allowed address as typed: a valid IP or range, or (only when the organization lets members have none)
    /// nothing at all.
    pub(crate) fn net_choice(&self, text: &str) -> Result<Option<String>> {
        if text.trim().is_empty() {
            let optional = self.with(|s| Ok(s.data().settings.ip_optional))?;
            if optional {
                return Ok(None);
            }
        }
        Ok(Some(net::AllowedNet::parse(text).map_err(inv)?.text()))
    }

    /// Whether members may have no allowed address (root's choice; off by default).
    pub fn set_ip_optional(&self, on: bool) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            if !on {
                let without = s.data().org.members.iter().filter(|m| m.role != Role::Root && !s.data().allowed_ips.contains_key(&m.id)).count();
                if without > 0 {
                    return Err(inv(format!("허용 IP 가 없는 구성원이 {without}명 있습니다. 먼저 그분들의 허용 IP 를 정하세요")));
                }
            }
            let before = s.data().settings.ip_optional;
            s.data_mut().settings.ip_optional = on;
            if let Err(err) = self.audit_in(s, "ip_optional", if on { "허용 IP 없이도 구성원을 둘 수 있음" } else { "구성원마다 허용 IP 필수" }) {
                s.data_mut().settings.ip_optional = before;
                return Err(err);
            }
            Ok(())
        })
    }

    /// A member with no allowed address yet (cannot sign in until one is set): for tests of everything else.
    ///
    /// A user without a given sub-admin goes under a stand-in sub-admin (`deskadm`, made on first use): users
    /// can only live under a sub-admin, and most tests do not care which. Call `add_member_inner` directly
    /// to see the rule itself.
    #[cfg(test)]
    pub fn add_member(&self, role: Role, username: &str, parent_id: Option<&str>) -> Result<NewMember> {
        if role == Role::User && parent_id.is_none() {
            let desk = self.desk()?;
            return self.add_member_inner(role, username, Some(&desk), None);
        }
        self.add_member_inner(role, username, parent_id, None)
    }

    /// A user (who may sign in from `allowed_ip`) under the stand-in sub-admin, for tests of everything else.
    #[cfg(test)]
    pub fn add_desk_user(&self, username: &str, allowed_ip: &str) -> Result<NewMember> {
        let desk = self.desk()?;
        self.add_member_in(Role::User, username, Some(&desk), allowed_ip)
    }

    #[cfg(test)]
    fn desk(&self) -> Result<String> {
        if let Some(m) = self.view()?.members.iter().find(|m| m.username == "deskadm") {
            return Ok(m.id.clone());
        }
        self.add_member_inner(Role::SubAdmin, "deskadm", None, None)?;
        self.view()?.members.iter().find(|m| m.username == "deskadm").map(|m| m.id.clone()).ok_or_else(|| inv("deskadm"))
    }

    fn add_member_inner(&self, role: Role, username: &str, parent_id: Option<&str>, allowed: Option<String>) -> Result<NewMember> {
        self.add_member_core(None, role, username, parent_id, allowed)
    }

    /// [`add_member_inner`], done by `actor_in` (a sub-admin adding a user of their own) instead of the root.
    pub(crate) fn add_member_core(&self, actor_in: Option<&str>, role: Role, username: &str, parent_id: Option<&str>, allowed: Option<String>) -> Result<NewMember> {
        self.with(|s| {
            let default_pw = s.data().settings.default_password.clone().ok_or_else(|| inv(NEED_DEFAULT_PASSWORD))?;
            if username == admin_account_name(&s.data().org.name, &s.data().org.root().username) {
                return Err(inv("이 이름은 조직이 서버에서 관리용으로 쓰는 계정 이름입니다. 다른 이름을 쓰세요"));
            }
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            let t = now();
            let id = new_id();
            // An account can only be created with a hash; the real one is made right after.
            let placeholder = hash_password(&generate_initial_password()).map_err(org_err)?;
            let parent = match role {
                Role::SubAdmin => {
                    authz::can(&s.data().org, &actor, &Action::CreateSubAdmin, t).map_err(org_err)?;
                    s.data_mut().org.add_subadmin(&id, username, placeholder, t).map_err(org_err)?;
                    actor
                }
                Role::User => {
                    let p = parent_id.map(str::to_string).ok_or_else(|| inv(NEED_ADMIN_ABOVE))?;
                    authz::can(&s.data().org, &actor, &Action::CreateUser { parent: p.clone() }, t).map_err(org_err)?;
                    s.data_mut().org.add_user(&id, username, &p, placeholder, t).map_err(org_err)?;
                    p
                }
                Role::Root => return Err(inv("root 는 하나뿐입니다")),
            };
            let _ = parent;
            let m = s.data_mut().org.member_mut(&id).ok_or_else(|| inv("member vanished"))?;
            let shown = Self::credentials_for(m, &default_pw)?;
            if let Some(a) = &allowed {
                s.data_mut().allowed_ips.insert(id.clone(), a.clone());
            }
            s.data().org.validate().map_err(org_err)?;
            s.save().map_err(org_err)?;
            Ok(shown)
        })
    }

    /// Check a display name and labels, and return them cleaned (trimmed, empty and repeated labels dropped).
    pub fn check_profile(&self, display_name: &str, tags: &[String]) -> Result<(String, Vec<String>)> {
        let name = display_name.trim().to_string();
        if name.chars().count() > 40 || name.chars().any(char::is_control) {
            return Err(inv("표시 이름은 40자 이내로, 줄바꿈 없이 적으세요"));
        }
        let mut clean: Vec<String> = Vec::new();
        for t in tags {
            let t = t.trim().to_string();
            if t.is_empty() || clean.contains(&t) {
                continue;
            }
            if t.chars().count() > 24 || t.chars().any(|c| c.is_control() || c == ',') {
                return Err(inv("태그는 24자 이내로, 쉼표 없이 적으세요"));
            }
            clean.push(t);
        }
        if clean.len() > 10 {
            return Err(inv("태그는 한 사람에 10개까지 붙일 수 있습니다"));
        }
        Ok((name, clean))
    }

    /// The name shown for a member and the labels (e.g. departments) put on them. Neither changes who the person
    /// is on the servers: the account name stays. An empty name means "show the account name".
    pub fn set_member_profile(&self, id: &str, display_name: &str, tags: &[String]) -> Result<()> {
        self.set_member_profile_as(None, id, display_name, tags)
    }

    pub fn set_member_profile_as(&self, actor_in: Option<&str>, id: &str, display_name: &str, tags: &[String]) -> Result<()> {
        let (name, clean) = self.check_profile(display_name, tags)?;
        self.with(|s| {
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            authz::can(&s.data().org, &actor, &Action::SetDisabled { user: id.to_string() }, now()).map_err(org_err)?;
            let m = s.data().org.member(id).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?;
            let account = m.username.clone();
            let before = (s.data().display_names.get(id).cloned(), s.data().tags.get(id).cloned());
            if name.is_empty() { s.data_mut().display_names.remove(id); } else { s.data_mut().display_names.insert(id.to_string(), name.clone()); }
            if clean.is_empty() { s.data_mut().tags.remove(id); } else { s.data_mut().tags.insert(id.to_string(), clean.clone()); }
            let done = self.audit_in(s, "member_profile", &format!("{account}: name '{name}', tags [{}]", clean.join(", ")));
            if let Err(err) = done {
                match before.0 { Some(b) => s.data_mut().display_names.insert(id.to_string(), b), None => s.data_mut().display_names.remove(id) };
                match before.1 { Some(b) => s.data_mut().tags.insert(id.to_string(), b), None => s.data_mut().tags.remove(id) };
                return Err(err);
            }
            Ok(())
        })
    }

    /// Change the one address or range a member may sign in from. What the member has open ends now.
    pub fn set_member_net(&self, id: &str, allowed_ip: &str) -> Result<()> {
        self.set_member_net_as(None, id, allowed_ip)
    }

    pub fn set_member_net_as(&self, actor_in: Option<&str>, id: &str, allowed_ip: &str) -> Result<()> {
        let net = self.net_choice(allowed_ip)?;
        self.with(|s| {
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            authz::can(&s.data().org, &actor, &Action::SetDisabled { user: id.to_string() }, now()).map_err(org_err)?;
            let m = s.data().org.member(id).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?;
            if m.role == Role::Root {
                return Err(inv("root 는 이 PC 에서만 쓰므로 허용 IP 가 필요 없습니다"));
            }
            let before = s.data().allowed_ips.get(id).cloned();
            match &net {
                Some(n) => s.data_mut().allowed_ips.insert(id.to_string(), n.clone()),
                None => s.data_mut().allowed_ips.remove(id),
            };
            if s.save().is_err() {
                match before {
                    Some(b) => s.data_mut().allowed_ips.insert(id.to_string(), b),
                    None => s.data_mut().allowed_ips.remove(id),
                };
                return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
            }
            Ok(())
        })?;
        self.link_forget_member(id);
        Ok(())
    }

    /// A new initial password, and the second factor is cleared so the person sets it up again (a lost phone, a forgotten password).
    pub fn reset_member(&self, id: &str) -> Result<NewMember> {
        self.reset_member_as(None, id)
    }

    pub fn reset_member_as(&self, actor_in: Option<&str>, id: &str) -> Result<NewMember> {
        let shown = self.reset_member_inner(actor_in, id)?;
        // a reset is what an administrator does after a suspected compromise: whatever is open ends now
        self.link_forget_member(id);
        Ok(shown)
    }

    fn reset_member_inner(&self, actor_in: Option<&str>, id: &str) -> Result<NewMember> {
        self.with(|s| {
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            let t = now();
            authz::can(&s.data().org, &actor, &Action::ResetPassword { user: id.to_string() }, t).map_err(org_err)?;
            authz::can(&s.data().org, &actor, &Action::ResetTotp { user: id.to_string() }, t).map_err(org_err)?;
            if id == actor {
                return Err(inv("root 의 비밀번호는 '조직 파일 비밀번호 바꾸기'로 바꿉니다"));
            }
            let default_pw = s.data().settings.default_password.clone().ok_or_else(|| inv(NEED_DEFAULT_PASSWORD))?;
            let m = s.data_mut().org.member_mut(id).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?;
            let shown = Self::credentials_for(m, &default_pw)?;
            s.save().map_err(org_err)?;
            Ok(shown)
        })
    }

    /// Servers on which `user_id` has a grant or an installed access: where a change to the member
    /// (disabled, removed) has to be carried out.
    fn servers_touching(s: &OrgStore<Payload>, user_id: &str) -> Vec<AffectedServer> {
        let Some(m) = s.data().org.member(user_id) else { return Vec::new() };
        let p = s.data();
        p.org
            .servers
            .iter()
            .filter(|sv| {
                let own = p.org.grants.iter().any(|g| g.user_id == user_id && g.server_id == sv.id);
                let passed = p.org.inherits_from(user_id).is_some_and(|par| p.org.grants.iter().any(|g| g.user_id == par.id && g.server_id == sv.id));
                own || passed || p.access.get(&sv.id).is_some_and(|a| a.contains(&m.username))
            })
            .map(|sv| AffectedServer { id: sv.id.clone(), name: sv.name.clone() })
            .collect()
    }

    /// Disable or enable. Returns the servers that now have to be brought in line (the caller does that).
    pub fn set_disabled(&self, id: &str, disabled: bool) -> Result<Vec<AffectedServer>> {
        self.set_disabled_as(None, id, disabled)
    }

    pub fn set_disabled_as(&self, actor_in: Option<&str>, id: &str, disabled: bool) -> Result<Vec<AffectedServer>> {
        let r = self.set_disabled_inner(actor_in, id, disabled);
        if r.is_ok() && disabled {
            self.link_forget_member(id);
        }
        r
    }

    fn set_disabled_inner(&self, actor_in: Option<&str>, id: &str, disabled: bool) -> Result<Vec<AffectedServer>> {
        self.with(|s| {
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            authz::can(&s.data().org, &actor, &Action::SetDisabled { user: id.to_string() }, now()).map_err(org_err)?;
            let affected = Self::servers_touching(s, id);
            s.data_mut().org.set_disabled(id, disabled).map_err(org_err)?;
            s.save().map_err(org_err)?;
            Ok(affected)
        })
    }

    /// Moving a user to another sub-admin changes which servers they take over: returns the servers they touched before
    /// or touch now, which have to be brought in line (the caller does that, like after a disable).
    pub fn move_user(&self, id: &str, new_parent: &str) -> Result<Vec<AffectedServer>> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::MoveUser { user: id.to_string(), new_parent: new_parent.to_string() }, now()).map_err(org_err)?;
            let mut affected = Self::servers_touching(s, id);
            s.data_mut().org.move_user(id, new_parent).map_err(org_err)?;
            s.save().map_err(org_err)?;
            affected.extend(Self::servers_touching(s, id));
            Ok(Self::dedup_servers(affected))
        })
    }

    fn dedup_servers(mut v: Vec<AffectedServer>) -> Vec<AffectedServer> {
        let mut seen = std::collections::HashSet::new();
        v.retain(|a| seen.insert(a.id.clone()));
        v
    }

    /// Switch a person's taking over of their sub-admin's servers on or off: everything (`server_id` `None`) or one
    /// server. Returns the servers whose access changes (before or after), which have to be brought in line.
    pub fn set_inherit(&self, user_id: &str, server_id: Option<&str>, on: bool) -> Result<Vec<AffectedServer>> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::SetInherit, now()).map_err(org_err)?;
            let mut affected = Self::servers_touching(s, user_id);
            s.data_mut().org.set_inherit(user_id, server_id, on).map_err(org_err)?;
            s.save().map_err(org_err)?;
            affected.extend(Self::servers_touching(s, user_id));
            Ok(Self::dedup_servers(affected))
        })
    }

    /// Remove a member (and, with a sub-admin, nothing else: its users must be moved first). The grants go
    /// with them; the servers are brought in line afterwards with [`OrgService::sync_plan`].
    pub fn remove_member(&self, id: &str) -> Result<Vec<AffectedServer>> {
        let r = self.remove_member_inner(id);
        if r.is_ok() {
            self.link_forget_member(id);
        }
        r
    }

    fn remove_member_inner(&self, id: &str) -> Result<Vec<AffectedServer>> {
        self.with(|s| {
            let actor = Self::root_id(s);
            let t = now();
            let role = s.data().org.member(id).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?.role;
            if role == Role::SubAdmin {
                authz::can(&s.data().org, &actor, &Action::DismissSubAdmin, t).map_err(org_err)?;
            } else {
                authz::can(&s.data().org, &actor, &Action::DeleteUser { user: id.to_string() }, t).map_err(org_err)?;
            }
            if !s.data().org.children_of(id).is_empty() {
                return Err(inv("이 부관리자 아래에 사용자가 있습니다. 먼저 다른 곳으로 옮기거나 지우세요"));
            }
            let affected = Self::servers_touching(s, id);
            let name = s.data().org.member(id).map(|m| m.username.clone());
            s.data_mut().org.remove_member(id).map_err(org_err)?;
            s.data_mut().allowed_ips.remove(id);
            s.data_mut().display_names.remove(id);
            s.data_mut().tags.remove(id);
            s.data_mut().seen_ips.remove(id);
            if let Some(n) = name {
                s.data_mut().retired_clean.remove(&n); // a fresh start: nothing is known to be cleaned up yet
                s.data_mut().retired_on.insert(n, affected.iter().map(|a| a.id.clone()).collect());
            }
            s.save().map_err(org_err)?;
            Ok(affected)
        })
    }

    // ---- servers ----------------------------------------------------------------------------------

    pub fn add_server(&self, name: &str, host: &str, port: u16, vault_server_id: &str) -> Result<String> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::AddServer, now()).map_err(org_err)?;
            if s.data().org.servers.iter().any(|x| x.admin_key_ref == vault_server_id) {
                return Err(inv("이 서버는 이미 조직에 등록돼 있습니다"));
            }
            let id = new_id();
            s.data_mut()
                .org
                .add_server(OrgServer { id: id.clone(), name: name.trim().to_string(), host: host.to_string(), port, admin_key_ref: vault_server_id.to_string(), host_key_fingerprint: None })
                .map_err(org_err)?;
            s.save().map_err(org_err)?;
            Ok(id)
        })
    }

    pub fn server_vault_id(&self, server_id: &str) -> Result<String> {
        self.with(|s| Ok(s.data().org.server(server_id).ok_or_else(|| inv("서버를 찾을 수 없습니다"))?.admin_key_ref.clone()))
    }

    pub fn is_enrolled(&self, server_id: &str) -> Result<bool> {
        self.with(|s| Ok(s.data().enrolled.contains_key(server_id)))
    }

    /// Remember the host key the host PC trusts for a server (what member PCs will pin).
    pub fn set_host_key(&self, server_id: &str, fingerprint: Option<&str>) -> Result<()> {
        self.with(|s| {
            let Some(sv) = s.data_mut().org.servers.iter_mut().find(|x| x.id == server_id) else { return Ok(()) };
            let new = fingerprint.map(str::to_string);
            if sv.host_key_fingerprint != new {
                sv.host_key_fingerprint = new;
                s.save().map_err(org_err)?;
            }
            Ok(())
        })
    }

    pub fn mark_enrolled(&self, server_id: &str) -> Result<()> {
        self.with(|s| {
            s.data_mut().enrolled.insert(server_id.to_string(), now());
            s.save().map_err(org_err)
        })
    }

    /// Remove a server from the organization. Its grants go too; the caller has already taken the access
    /// away on the server (or the user chose to leave it).
    pub fn remove_server(&self, server_id: &str) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::RemoveServer, now()).map_err(org_err)?;
            s.data_mut().org.remove_server(server_id).map_err(org_err)?;
            s.data_mut().enrolled.remove(server_id);
            s.data_mut().access.remove(server_id);
            s.data_mut().admin_on.remove(server_id);
            s.data_mut().locked.remove(server_id);
            s.data_mut().emergency_on.remove(server_id);
            s.data_mut().sudo_access.remove(server_id);
            for set in s.data_mut().retired_clean.values_mut() {
                set.remove(server_id);
            }
            for set in s.data_mut().retired_on.values_mut() {
                set.remove(server_id);
            }
            s.save().map_err(org_err)
        })
    }

    /// The account the organization works through on its servers.
    pub fn admin_account(&self) -> Result<String> {
        self.with(|s| Ok(admin_account_name(&s.data().org.name, &s.data().org.root().username)))
    }

    /// The file paths on target servers, with the organization's name for the server's label file.
    pub fn server_paths(&self) -> ess_ssh::OrgPaths {
        let label = self.with(|s| Ok(ess_ssh::clean_org_label(&s.data().org.name))).unwrap_or_default();
        ess_ssh::OrgPaths { org_label: label, ..Default::default() }
    }

    /// Whether work on this server goes through the organization's own account.
    pub fn has_admin(&self, server_id: &str) -> Result<bool> {
        self.with(|s| Ok(s.data().admin_on.contains(server_id)))
    }

    pub fn set_admin(&self, server_id: &str, on: bool) -> Result<()> {
        self.with(|s| {
            if on {
                s.data_mut().admin_on.insert(server_id.to_string());
            } else {
                s.data_mut().admin_on.remove(server_id);
            }
            s.save().map_err(org_err)
        })
    }

    /// The emergency key as stored (public half readable), if one was made.
    pub fn emergency(&self) -> Result<Option<EmergencyKey>> {
        self.with(|s| Ok(s.data().emergency.clone()))
    }

    /// Make the organization's emergency key, sealed with `passphrase`. Refused when one exists (it would orphan
    /// the copies already installed on the servers).
    pub fn emergency_create(&self, passphrase: &str) -> Result<EmergencyKey> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::RemoveServer, now()).map_err(org_err)?;
            if s.data().emergency.is_some() {
                return Err(inv("비상 키가 이미 있습니다."));
            }
            let key = EmergencyKey::create(passphrase, now())?;
            s.data_mut().emergency = Some(key.clone());
            s.save().map_err(org_err)?;
            Ok(key)
        })
    }

    /// The private key, for the host's own login (needs the passphrase).
    pub fn emergency_open(&self, passphrase: &str) -> Result<KeyEntry> {
        self.with(|s| s.data().emergency.as_ref().ok_or_else(|| inv("비상 키가 아직 없습니다."))?.open(passphrase))
    }

    pub fn set_emergency_on(&self, server_id: &str, on: bool) -> Result<()> {
        self.with(|s| {
            if on {
                s.data_mut().emergency_on.insert(server_id.to_string());
            } else {
                s.data_mut().emergency_on.remove(server_id);
            }
            s.save().map_err(org_err)
        })
    }

    /// Work with the real emergency key from now on (after the passphrase): servers that carry it are logged into with
    /// it, as the administration account, instead of with a certificate or the vault's key.
    pub fn emergency_unlock(&self, passphrase: &str) -> Result<()> {
        let key = self.emergency_open(passphrase)?;
        *self.emergency_session.lock().unwrap_or_else(|e| e.into_inner()) = Some(key);
        Ok(())
    }

    pub fn emergency_close(&self) {
        *self.emergency_session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn emergency_info(&self) -> Result<EmergencyInfo> {
        self.with(|s| {
            let em = s.data().emergency.as_ref();
            Ok(EmergencyInfo { exists: em.is_some(), fingerprint: em.map(|k| k.fingerprint.clone()), created_at: em.map(|k| k.created_at), active: self.emergency_active() })
        })
    }

    pub fn emergency_active(&self) -> bool {
        self.emergency_session.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// The organization's account for a terminal the host opens on one of its own vault servers that has one but is not
    /// locked: `None` when there is none, or when the organization file is not open (the vault's entry is used then).
    pub fn login_for_terminal(&self, vault_id: &str) -> Option<(String, KeyEntry)> {
        let server_id = self
            .with(|s| {
                let p = s.data();
                Ok(p.org.servers.iter().find(|x| x.admin_key_ref == vault_id && p.admin_on.contains(&x.id) && !p.locked.contains(&x.id)).map(|x| x.id.clone()))
            })
            .ok()
            .flatten()?;
        self.issue_admin(&server_id).ok()
    }

    /// Vault server id -> the organization account it is entered with (for the server list).
    pub fn admin_logins(&self) -> Vec<(String, String)> {
        self.with(|s| {
            let p = s.data();
            let account = admin_account_name(&p.org.name, &p.org.root().username);
            Ok(p.org.servers.iter().filter(|x| p.admin_on.contains(&x.id)).map(|x| (x.admin_key_ref.clone(), account.clone())).collect())
        })
        .unwrap_or_default()
    }

    /// How the host logs into one of its own vault servers when the vault's key is not the way in: a locked server
    /// (only the organization's certificates get in) or emergency mode. `None` = use the vault's entry as usual.
    pub fn login_override(&self, vault_id: &str) -> Option<(String, KeyEntry)> {
        let emergency = self.emergency_session.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (server_id, locked, has_admin, em_on, account) = self
            .with(|s| {
                let p = s.data();
                let sv = p.org.servers.iter().find(|x| x.admin_key_ref == vault_id);
                Ok(sv.map(|sv| (sv.id.clone(), p.locked.contains(&sv.id), p.admin_on.contains(&sv.id), p.emergency_on.contains(&sv.id), admin_account_name(&p.org.name, &p.org.root().username))))
            })
            .ok()
            .flatten()?;
        if !has_admin {
            return None;
        }
        if let (Some(key), true) = (emergency, em_on) {
            return Some((account, key));
        }
        if !locked {
            return None;
        }
        self.issue_admin(&server_id).ok()
    }

    pub fn is_locked(&self, server_id: &str) -> Result<bool> {
        self.with(|s| Ok(s.data().locked.contains(server_id)))
    }

    pub fn set_locked(&self, server_id: &str, on: bool) -> Result<()> {
        self.with(|s| {
            if on {
                s.data_mut().locked.insert(server_id.to_string());
            } else {
                s.data_mut().locked.remove(server_id);
            }
            s.save().map_err(org_err)
        })
    }

    /// A short-lived login for the administration account (account name and a temporary key with its certificate).
    /// Written to the issuance log under the root member, with the account name in the key ID.
    pub fn issue_admin(&self, server_id: &str) -> Result<(String, KeyEntry)> {
        self.with(|s| {
            let t = now();
            let (account, root_id) = {
                let org = &s.data().org;
                (admin_account_name(&org.name, &org.root().username), org.root().id.clone())
            };
            let ca = Self::ca(s)?;
            let eph = ess_core::keys::EphemeralKey::generate(t)?;
            // the account's own short certificates are issued on every operation: the ones that expired a day ago are
            // not kept (the log of members' certificates is never trimmed)
            let keep_from = t.saturating_sub(86_400);
            s.data_mut().org.issued.retain(|c| !(c.user_id == root_id && c.key_id.starts_with(&format!("{account}#")) && c.valid_before < keep_from));
            let serial = s.data_mut().org.next_serial_at(t);
            let issued = issue_user_certificate(&ca, &CertRequest::new(&account, eph.public_openssh(), serial, t).with_lifetime(CHECK_LIFETIME_SECS.min(DEFAULT_LIFETIME_SECS))).map_err(org_err)?;
            s.data_mut()
                .org
                .record_issued(IssuedCert {
                    serial,
                    user_id: root_id,
                    key_id: issued.record.key_id.clone(),
                    issued_at: t,
                    valid_after: issued.record.valid_after,
                    valid_before: issued.record.valid_before,
                    server_ids: vec![server_id.to_string()],
                })
                .map_err(org_err)?;
            s.save().map_err(org_err)?;
            Ok((account, eph.with_certificate(&issued.certificate_openssh)?))
        })
    }

    /// Does the server have this member's access installed right now?
    pub fn is_installed(&self, user_id: &str, server_id: &str) -> Result<bool> {
        self.with(|s| {
            let name = s.data().org.member(user_id).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?.username.clone();
            Ok(s.data().access.get(server_id).is_some_and(|a| a.contains(&name)))
        })
    }

    /// Everything installed on the server, to be taken away before it leaves the organization.
    pub fn installed_on(&self, server_id: &str) -> Result<Vec<String>> {
        self.with(|s| Ok(s.data().access.get(server_id).map(|a| a.iter().cloned().collect()).unwrap_or_default()))
    }

    // ---- grants -------------------------------------------------------------------------------------

    pub fn grant(&self, user_id: &str, server_id: &str, expires_at: Option<u64>, sudo: bool) -> Result<()> {
        self.grant_as(None, user_id, server_id, expires_at, sudo)
    }

    pub fn grant_as(&self, actor_in: Option<&str>, user_id: &str, server_id: &str, expires_at: Option<u64>, sudo: bool) -> Result<()> {
        self.with(|s| {
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            let t = now();
            authz::can_grant(&s.data().org, &actor, user_id, server_id, sudo, t).map_err(org_err)?;
            s.data_mut().org.grant(Grant { user_id: user_id.to_string(), server_id: server_id.to_string(), granted_by: actor, expires_at, sudo }, t).map_err(org_err)?;
            s.save().map_err(org_err)
        })
    }

    pub fn revoke(&self, user_id: &str, server_id: &str) -> Result<()> {
        self.revoke_as(None, user_id, server_id)
    }

    pub fn revoke_as(&self, actor_in: Option<&str>, user_id: &str, server_id: &str) -> Result<()> {
        self.with(|s| {
            let actor = actor_in.map(str::to_string).unwrap_or_else(|| Self::root_id(s));
            authz::can(&s.data().org, &actor, &Action::RevokeServer { user: user_id.to_string(), server: server_id.to_string() }, now()).map_err(org_err)?;
            s.data_mut().org.revoke(user_id, server_id).map_err(org_err)?;
            s.save().map_err(org_err)
        })
    }

    /// Whether this member has a grant on this server (a revoke that finds none still brings the server in line).
    pub fn has_grant(&self, user_id: &str, server_id: &str) -> Result<bool> {
        self.with(|s| Ok(s.data().org.grants.iter().any(|g| g.user_id == user_id && g.server_id == server_id)))
    }

    /// Whether a member's name (or a removed member's name) equals the organization's own account name: such a
    /// member would get that account's rights, so the organization account is not set up while it holds.
    pub fn admin_name_taken(&self) -> Result<bool> {
        self.with(|s| {
            let org = &s.data().org;
            let name = admin_account_name(&org.name, &org.root().username);
            Ok(org.members.iter().any(|m| m.username == name) || org.retired_usernames.contains(&name))
        })
    }

    // ---- keeping the servers in line --------------------------------------------------------------

    /// What has to change on `server_id` so that exactly the users who should have access have it.
    pub fn sync_plan(&self, server_id: &str) -> Result<SyncPlan> {
        self.sync_plan_with(server_id, None)
    }

    /// Like [`OrgService::sync_plan`]; with `found` (what a scan of the server really showed) that is the truth
    /// about the server instead of the host's own record.
    pub fn sync_plan_with(&self, server_id: &str, found: Option<&Found>) -> Result<SyncPlan> {
        self.with(|s| {
            let t = now();
            let sv = s.data().org.server(server_id).ok_or_else(|| inv("서버를 찾을 수 없습니다"))?;
            let wanted = Self::wanted(&s.data().org, server_id, t);
            let wanted_sudo = Self::wanted_sudo(&s.data().org, server_id, t);
            let (have, have_sudo) = match found {
                Some(f) => (f.access.clone(), f.sudo.clone()),
                None => (s.data().access.get(server_id).cloned().unwrap_or_default(), s.data().sudo_access.get(server_id).cloned().unwrap_or_default()),
            };
            // Allow whoever lacks access, and whoever has access but the wrong sudo state.
            let roles = Self::role_of(&s.data().org);
            let label = ess_ssh::clean_org_label(&s.data().org.name);
            // A scan also tells which label group each account is in and which organization name the server has on file: an
            // account set up by an older version (no label yet) is looked at again, once, so the label gets written.
            let stale = |u: &String| match found {
                Some(f) => f.roles.get(u).copied().unwrap_or(ess_ssh::OrgRole::Member) != roles.get(u).copied().unwrap_or(ess_ssh::OrgRole::Member) || f.label.as_ref().is_some_and(|l| !label.is_empty() && *l != label),
                None => false,
            };
            let allow: Vec<String> = wanted.iter().filter(|u| !have.contains(*u) || wanted_sudo.contains(*u) != have_sudo.contains(*u) || stale(u)).cloned().collect();
            // Deny whoever should not have access — and whoever has a sudo file without any right to be there.
            let deny: Vec<String> = have.union(&have_sudo).filter(|u| !wanted.contains(*u)).cloned().collect();
            Ok(SyncPlan { server_id: server_id.to_string(), vault_server_id: sv.admin_key_ref.clone(), allow, sudo: wanted_sudo, deny, roles, label })
        })
    }

    /// The server was scanned: from now on the record says exactly what is there (a file edited by hand, a
    /// reinstalled server or a save that failed halfway all end up here as the truth).
    pub fn reconcile_access(&self, server_id: &str, found: &Found) -> Result<()> {
        self.with(|s| {
            let same = s.data().access.get(server_id).cloned().unwrap_or_default() == found.access && s.data().sudo_access.get(server_id).cloned().unwrap_or_default() == found.sudo;
            if same {
                return Ok(());
            }
            s.data_mut().access.insert(server_id.to_string(), found.access.clone());
            s.data_mut().sudo_access.insert(server_id.to_string(), found.sudo.clone());
            s.save().map_err(org_err)
        })
    }

    /// Record what the server reported: `(user, ok)` for each allow (`allowed = true`) or deny.
    pub fn record_sync(&self, server_id: &str, allowed: bool, results: &[(String, bool)]) -> Result<()> {
        self.with(|s| {
            let set = s.data_mut().access.entry(server_id.to_string()).or_default();
            for (user, _) in results.iter().filter(|(_, ok)| *ok) {
                if allowed {
                    set.insert(user.clone());
                } else {
                    set.remove(user);
                }
            }
            s.save().map_err(org_err)
        })
    }

    /// Record which accounts the server says have sudo now (`(user, sudo)` of each operation that succeeded).
    pub fn record_sudo(&self, server_id: &str, results: &[(String, bool)]) -> Result<()> {
        self.with(|s| {
            let set = s.data_mut().sudo_access.entry(server_id.to_string()).or_default();
            for (user, on) in results {
                if *on {
                    set.insert(user.clone());
                } else {
                    set.remove(user);
                }
            }
            s.save().map_err(org_err)
        })
    }

    // ---- certificates ------------------------------------------------------------------------------

    /// Issue a short certificate for `user_id` (who must be allowed on `server_id` now) for a brand-new
    /// temporary key, log it, and return the credential. Used by "접속 확인"; a later client login uses
    /// the same path.
    pub fn issue_check(&self, user_id: &str, server_id: &str) -> Result<(String, KeyEntry)> {
        self.with(|s| {
            let t = now();
            let (username, disabled) = {
                let m = s.data().org.member(user_id).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?;
                (m.username.clone(), m.disabled)
            };
            if disabled {
                return Err(inv("비활성화된 구성원입니다"));
            }
            if s.data().org.effective_grant(user_id, server_id, t).is_none() {
                return Err(inv("이 서버에 대한 권한이 없거나 만료됐습니다"));
            }
            let ca = Self::ca(s)?;
            let eph = ess_core::keys::EphemeralKey::generate(t)?;
            let serial = s.data_mut().org.next_serial_at(t);
            let issued = issue_user_certificate(&ca, &CertRequest::new(&username, eph.public_openssh(), serial, t).with_lifetime(CHECK_LIFETIME_SECS.min(DEFAULT_LIFETIME_SECS))).map_err(org_err)?;
            s.data_mut()
                .org
                .record_issued(IssuedCert {
                    serial,
                    user_id: user_id.to_string(),
                    key_id: issued.record.key_id.clone(),
                    issued_at: t,
                    valid_after: issued.record.valid_after,
                    valid_before: issued.record.valid_before,
                    server_ids: vec![server_id.to_string()],
                })
                .map_err(org_err)?;
            s.save().map_err(org_err)?;
            let cred = eph.with_certificate(&issued.certificate_openssh)?;
            Ok((username, cred))
        })
    }

    // ---- backup --------------------------------------------------------------------------------------

    /// The vault's backup file now holds this organization: the reminder to back it up goes quiet.
    pub fn note_backed_up(&self) -> Result<()> {
        self.with(|s| s.mark_backed_up(now()).map_err(org_err))
    }

    pub fn export_backup(&self, dest: &Path) -> Result<()> {
        self.with(|s| {
            let actor = Self::root_id(s);
            authz::can(&s.data().org, &actor, &Action::Backup, now()).map_err(org_err)?;
            s.export_backup(dest, now()).map_err(org_err)
        })
    }

    /// Restore a backup file to this PC's organization location (only when there is none yet).
    pub fn import_backup(&self, src: &Path, password: &str) -> Result<()> {
        if self.guard().is_some() {
            return Err(inv("조직 파일이 이미 열려 있습니다"));
        }
        // The backup is checked before anything is written, so a damaged one does not leave a file that is in the way.
        let store = OrgStore::<Payload>::import_backup_checked(src, &self.path, Unlock::Password(password), false, |p| p.org.validate().map_err(|e| e.to_string())).map_err(org_err)?;
        *self.guard() = Some(store);
        Ok(())
    }
}

fn role_rank(r: Role) -> u8 {
    match r {
        Role::Root => 0,
        Role::SubAdmin => 1,
        Role::User => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc() -> (tempfile::TempDir, OrgService) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("organization.ess-org");
        (d, OrgService::new(p))
    }

    const PW: &str = "correct horse battery staple";
    const DPW: &str = "Welcome-Acme-2026";

    #[test]
    fn a_member_has_a_free_display_name_and_labels_while_the_account_name_stays_what_servers_use() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        let u = s.add_desk_user("park", "10.0.0.0/24").unwrap();
        assert_eq!(u.username, "park");
        let id = s.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let m = s.view().unwrap().members.into_iter().find(|m| m.id == id).unwrap();
        assert_eq!((m.display_name.as_str(), m.tags.len()), ("park", 0), "no name given: the account name is shown");
        s.set_member_profile(&id, "  박 과장 ", &["영업".into(), " 영업 ".into(), "".into(), "서울".into()]).unwrap();
        let m = s.view().unwrap().members.into_iter().find(|m| m.id == id).unwrap();
        assert_eq!(m.display_name, "박 과장");
        assert_eq!(m.tags, vec!["영업".to_string(), "서울".to_string()], "trimmed, empty and repeated labels dropped");
        assert_eq!(m.username, "park", "the account name never follows the display name");
        // the change is in the audit log and survives a lock
        assert!(s.audit_report().unwrap().recent.iter().any(|e| e.what == "member_profile" && e.detail.contains("park")));
        s.lock();
        s.unlock(PW).unwrap();
        assert_eq!(s.view().unwrap().members.iter().find(|m| m.id == id).unwrap().display_name, "박 과장");
        // bad input changes nothing
        assert!(s.set_member_profile(&id, &"가".repeat(41), &[]).is_err());
        assert!(s.set_member_profile(&id, "ok", &["a,b".into()]).is_err());
        assert!(s.set_member_profile(&id, "ok", &(0..11).map(|i| format!("t{i}")).collect::<Vec<_>>()).is_err());
        assert!(s.set_member_profile("nobody", "x", &[]).is_err());
        assert_eq!(s.view().unwrap().members.iter().find(|m| m.id == id).unwrap().display_name, "박 과장");
        // emptying both goes back to the account name
        s.set_member_profile(&id, "", &[]).unwrap();
        let m = s.view().unwrap().members.into_iter().find(|m| m.id == id).unwrap();
        assert_eq!((m.display_name.as_str(), m.tags.len()), ("park", 0));
    }

    #[test]
    fn recording_rule_changes_are_written_to_a_log_that_notices_edits() {
        let (d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        assert!(s.audit_report().unwrap().ok, "nothing written yet is fine");
        s.set_record_policy(Some(true), Some(30), None).unwrap();
        s.set_record_policy(Some(true), Some(30), None).unwrap(); // the same again: not a change, not an entry
        s.set_record_policy(None, None, Some(true)).unwrap();
        s.audit("rec_view", "park · web").unwrap();
        let r = s.audit_report().unwrap();
        assert!(r.ok, "{}", r.problem);
        assert_eq!(r.entries, 3);
        assert_eq!((r.recent[0].what.as_str(), r.recent[0].who.as_str()), ("rec_view", "hhok"));
        assert!(r.recent[2].detail.contains("기록 끔→켬") && r.recent[2].detail.contains("보관 기간 90일→30일"), "{}", r.recent[2].detail);
        assert!(r.recent[1].detail.contains("기록 필수 끔→켬"), "{}", r.recent[1].detail);
        // the head lives in the encrypted file: it survives a lock and unlock
        s.lock();
        s.unlock(PW).unwrap();
        assert!(s.audit_report().unwrap().ok);
        // a rejected change leaves no entry
        assert!(s.set_record_policy(None, Some(0), None).is_err());
        assert_eq!(s.audit_report().unwrap().entries, 3);
        // edits to the file are found: a line changed, the end cut off, the file removed
        let p = d.path().join("org-audit.jsonl");
        let orig = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, orig.replace("park · web", "someone else")).unwrap();
        assert!(!s.audit_report().unwrap().ok);
        let lines: Vec<&str> = orig.lines().collect();
        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
        assert!(s.audit_report().unwrap().problem.contains("끝 1건"));
        std::fs::remove_file(&p).unwrap();
        assert!(!s.audit_report().unwrap().ok);
        std::fs::write(&p, &orig).unwrap();
        assert!(s.audit_report().unwrap().ok);
        // the next entry carries on the chain
        s.audit("rec_export", "x").unwrap();
        assert!(s.audit_report().unwrap().ok);
    }

    #[test]
    fn audit_lines_also_go_to_the_syslog_collector_that_is_set() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        u.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let port = u.local_addr().unwrap().port();
        assert!(s.set_syslog(Some(ess_host::auditlog::SyslogTarget { host: "bad host".into(), port, tcp: false })).is_err());
        assert!(s.syslog_test().is_err(), "no target yet");
        s.set_syslog(Some(ess_host::auditlog::SyslogTarget { host: "127.0.0.1".into(), port, tcp: false })).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        // the change of the target is itself an entry and is sent; then a test line; then another action
        s.syslog_test().unwrap();
        s.audit("rec_view", "park · web").unwrap();
        for _ in 0..3 {
            let n = u.recv(&mut buf).unwrap();
            got.push(String::from_utf8_lossy(&buf[..n]).to_string());
        }
        assert!(got.iter().all(|m| m.starts_with("<110>1 ")), "{got:?}");
        assert!(got.iter().any(|m| m.contains("what=\"syslog_set\"") && m.contains(&format!("127.0.0.1:{port} (UDP)"))), "{got:?}");
        assert!(got.iter().any(|m| m.contains("what=\"syslog_test\"")), "{got:?}");
        assert!(got.iter().any(|m| m.contains("what=\"rec_view\"") && m.ends_with("park · web") && m.contains("who=\"hhok\"")), "{got:?}");
        assert!(syslog_status().is_some_and(|(_, e)| e.is_empty()));
        // switched off: nothing more is sent, and the log still records
        s.set_syslog(None).unwrap();
        u.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
        let _ = u.recv(&mut buf); // the "switched off" line itself may or may not have been sent before the setting changed
        s.audit("rec_view", "again").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut extra = 0;
        while u.recv(&mut buf).is_ok() {
            extra += 1;
        }
        assert_eq!(extra, 0, "nothing after it was switched off");
        assert!(s.audit_report().unwrap().ok);
        assert!(s.view().unwrap().settings.syslog.is_none());
    }

    #[test]
    fn create_lock_unlock_and_the_pyramid() {
        let (_d, s) = svc();
        assert!(!s.status().exists);
        let rk = s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        assert!(!rk.is_empty());
        assert!(s.status().exists && s.status().unlocked);
        assert!(s.create("Again", "hhok", PW).is_err(), "no second organization");
        s.lock();
        assert!(s.view().is_err(), "locked");
        assert!(s.unlock("wrong password here").is_err());
        s.unlock(PW).unwrap();
        let v = s.view().unwrap();
        assert_eq!(v.name, "Acme");
        assert!(v.ca_public.starts_with("ssh-ed25519 ") && v.ca_fingerprint.starts_with("SHA256:"));
        assert!(v.backup_warning.is_some(), "nobody has backed it up yet");

        let sub = s.add_member(Role::SubAdmin, "kim", None).unwrap();
        assert!(!sub.initial_password.is_empty());
        let v = s.view().unwrap();
        let kim = v.members.iter().find(|m| m.username == "kim").unwrap().id.clone();
        s.add_member(Role::User, "lee", Some(&kim)).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        assert!(s.add_member(Role::User, "lee", None).is_err(), "names are unique");
        assert!(s.add_member(Role::User, "root", None).is_err(), "reserved");
        let v = s.view().unwrap();
        let lee = v.members.iter().find(|m| m.username == "lee").unwrap();
        assert_eq!(lee.parent_name.as_deref(), Some("kim"));
        // a sub-admin with users cannot be removed
        assert!(s.remove_member(&kim).is_err());
        let lee_id = lee.id.clone();
        s.remove_member(&lee_id).unwrap();
        s.remove_member(&kim).unwrap();
        // survives a restart
        s.lock();
        s.unlock(PW).unwrap();
        assert_eq!(s.view().unwrap().members.len(), 3);
    }

    #[test]
    fn grants_drive_the_sync_plan_and_expiry_and_disabling_take_access_away() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let park = s.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        assert!(s.add_server("web2", "10.0.0.1", 22, "vault-web").is_err(), "one entry per vault server");
        assert!(s.sync_plan(&web).unwrap().is_empty());

        s.grant(&park, &web, None, false).unwrap();
        let plan = s.sync_plan(&web).unwrap();
        assert_eq!((plan.allow.as_slice(), plan.deny.len()), (&["park".to_string()][..], 0));
        assert_eq!(plan.vault_server_id, "vault-web");
        s.record_sync(&web, true, &[("park".into(), true)]).unwrap();
        assert!(s.sync_plan(&web).unwrap().is_empty(), "in line now");

        // a failed step is not recorded, so it is tried again
        s.add_member(Role::User, "choi", None).unwrap();
        let choi = s.view().unwrap().members.iter().find(|m| m.username == "choi").unwrap().id.clone();
        s.grant(&choi, &web, None, false).unwrap();
        s.record_sync(&web, true, &[("choi".into(), false)]).unwrap();
        assert_eq!(s.sync_plan(&web).unwrap().allow, vec!["choi".to_string()]);

        // disabling takes the access away on the next sync
        s.set_disabled(&park, true).unwrap();
        assert_eq!(s.sync_plan(&web).unwrap().deny, vec!["park".to_string()]);
        assert!(s.issue_check(&park, &web).is_err());
        s.set_disabled(&park, false).unwrap();
        assert!(s.sync_plan(&web).unwrap().deny.is_empty());

        // revoking
        s.revoke(&park, &web).unwrap();
        assert_eq!(s.sync_plan(&web).unwrap().deny, vec!["park".to_string()]);
        s.record_sync(&web, false, &[("park".into(), true)]).unwrap();
        assert!(s.revoke(&park, &web).is_err(), "nothing left to revoke");

        // the root has no grants; a past expiry is refused
        let root = s.view().unwrap().root_id;
        assert!(s.grant(&root, &web, None, false).is_err());
        assert!(s.grant(&choi, &web, Some(1), false).is_err());
    }

    #[test]
    fn a_user_needs_an_admin_above_and_takes_over_the_admins_servers_unless_switched_off() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        let root = s.view().unwrap().root_id;
        // no user without an admin: not with no parent, not with root
        let e = s.add_member_inner(Role::User, "orphan", None, None).unwrap_err().to_string();
        assert!(e.contains("관리자"), "{e}");
        assert!(s.add_member_inner(Role::User, "orphan", Some(&root), None).is_err(), "root is no parent for a user");
        s.add_member(Role::SubAdmin, "kim", None).unwrap();
        let kim = id_of(&s, "kim");
        s.add_member(Role::User, "park", Some(&kim)).unwrap();
        s.add_member(Role::User, "choi", Some(&kim)).unwrap();
        let (park, choi) = (id_of(&s, "park"), id_of(&s, "choi"));
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        let db = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();

        // the admin gets two servers: both users follow without any grant of their own
        s.grant(&kim, &web, None, false).unwrap();
        s.grant(&kim, &db, None, true).unwrap();
        let mut a = s.sync_plan(&web).unwrap().allow;
        a.sort();
        assert_eq!(a, vec!["choi".to_string(), "kim".to_string(), "park".to_string()]);
        let v = s.view().unwrap();
        let pv = v.members.iter().find(|m| m.id == park).unwrap();
        assert!(pv.inherit && pv.inherit_off.is_empty());
        let rows: Vec<_> = v.grants.iter().filter(|g| g.user_id == park).collect();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|g| g.inherited && g.from_name.as_deref() == Some("kim") && !g.sudo), "sudo never passes down");
        assert!(s.issue_check(&park, &web).is_ok(), "a certificate for an inherited server");
        assert!(s.sync_plan(&db).unwrap().allow.contains(&"park".to_string()));
        assert!(!s.sync_plan(&db).unwrap().sudo.contains("park"));

        // one server off for park: only that, only him
        let aff = s.set_inherit(&park, Some(&db), false).unwrap();
        assert_eq!(aff.iter().map(|a| a.id.clone()).collect::<Vec<_>>().len(), 2, "both servers were touched before, the screen must bring them in line");
        assert!(aff.iter().any(|a| a.id == db), "the server that was switched off is among them");
        assert!(s.issue_check(&park, &db).is_err());
        assert!(s.issue_check(&park, &web).is_ok());
        assert!(s.issue_check(&choi, &db).is_ok());
        assert_eq!(s.view().unwrap().members.iter().find(|m| m.id == park).unwrap().inherit_off, vec![db.clone()]);
        // everything off, then back on (the single switch is still remembered)
        s.set_inherit(&park, None, false).unwrap();
        assert!(s.issue_check(&park, &web).is_err());
        assert!(!s.view().unwrap().members.iter().find(|m| m.id == park).unwrap().inherit);
        s.set_inherit(&park, None, true).unwrap();
        assert!(s.issue_check(&park, &web).is_ok() && s.issue_check(&park, &db).is_err());
        // a root's own user (or a sub-admin) has nothing to switch
        assert!(s.set_inherit(&kim, None, false).is_err());

        // the person's own grant adds to what is inherited (and may carry sudo)
        s.grant(&park, &db, None, true).unwrap();
        assert!(s.issue_check(&park, &db).is_ok());
        assert!(s.sync_plan(&db).unwrap().sudo.contains("park"));

        // a disabled admin passes nothing down (and the servers show the difference to bring in line)
        s.set_disabled(&kim, true).unwrap();
        assert!(s.issue_check(&choi, &web).is_err(), "no inherited access while the admin is disabled");
        assert!(s.issue_check(&park, &db).is_ok(), "park's own grant stays");
        assert!(s.sync_plan(&web).unwrap().allow.is_empty());
        s.set_disabled(&kim, false).unwrap();
        assert!(s.issue_check(&choi, &web).is_ok());
        // revoking the admin's server takes it from everyone under them
        s.revoke(&kim, &web).unwrap();
        assert!(s.issue_check(&choi, &web).is_err() && s.issue_check(&park, &web).is_err());
        assert_eq!(s.sync_plan(&web).unwrap().deny.len(), 0, "nothing was installed yet");
    }

    #[test]
    fn moving_a_user_to_another_admin_changes_what_they_take_over() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::SubAdmin, "kim", None).unwrap();
        s.add_member(Role::SubAdmin, "lee", None).unwrap();
        let (kim, lee) = (id_of(&s, "kim"), id_of(&s, "lee"));
        s.add_member(Role::User, "park", Some(&kim)).unwrap();
        let park = id_of(&s, "park");
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        let db = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();
        s.grant(&kim, &web, None, false).unwrap();
        s.grant(&lee, &db, None, false).unwrap();
        assert!(s.issue_check(&park, &web).is_ok() && s.issue_check(&park, &db).is_err());
        let aff = s.move_user(&park, &lee).unwrap();
        let ids: Vec<_> = aff.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&web.as_str()) && ids.contains(&db.as_str()) && ids.len() == 2, "the old and the new admin's servers: {ids:?}");
        assert!(s.issue_check(&park, &web).is_err() && s.issue_check(&park, &db).is_ok());
        // a user cannot be moved under root any more
        let root = s.view().unwrap().root_id;
        assert!(s.move_user(&park, &root).is_err());
        // removing the server drops the switch that pointed at it
        s.set_inherit(&park, Some(&db), false).unwrap();
        s.remove_server(&db).unwrap();
        assert!(s.view().unwrap().members.iter().find(|m| m.id == park).unwrap().inherit_off.is_empty());
    }

    #[test]
    fn a_certificate_is_issued_logged_and_only_for_a_live_grant() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let park = s.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        assert!(s.issue_check(&park, &web).is_err(), "no grant yet");
        s.grant(&park, &web, None, false).unwrap();
        let (name, cred) = s.issue_check(&park, &web).unwrap();
        assert_eq!(name, "park");
        assert!(cred.is_cert());
        let v = s.view().unwrap();
        assert_eq!(v.issued.len(), 1);
        assert_eq!(v.issued[0].username, "park");
        assert!(v.issued[0].key_id.starts_with("park#"));
        assert_eq!(v.issued[0].servers, vec!["web".to_string()]);
        // serials never repeat
        s.issue_check(&park, &web).unwrap();
        let v = s.view().unwrap();
        assert_eq!(v.issued.len(), 2);
        assert!(v.issued[0].serial > v.issued[1].serial);
    }

    #[test]
    fn a_reset_gives_new_secrets_and_a_backup_round_trips() {
        let (d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        let first = s.add_member(Role::User, "park", None).unwrap();
        let park = s.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let second = s.reset_member(&park).unwrap();
        assert_eq!(first.initial_password, second.initial_password, "a reset hands out the organization's default password again");
        assert!(s.with(|st| Ok(st.data().org.member(&park).unwrap().must_change_password)).unwrap(), "and it has to be changed at the next sign-in");
        assert!(s.reset_member(&s.view().unwrap().root_id).is_err());

        let backup = d.path().join("org.backup");
        s.export_backup(&backup).unwrap();
        assert!(s.view().unwrap().backup_warning.is_none(), "just backed up");
        // a backup made elsewhere (the vault's backup file) quiets the reminder too
        let (_d2, s2) = svc();
        s2.create("Beta", "hhok", PW).unwrap();
        assert!(s2.view().unwrap().backup_warning.is_some());
        s2.note_backed_up().unwrap();
        assert!(s2.view().unwrap().backup_warning.is_none());
        // restoring over an existing organization is refused; onto a new PC it works
        assert!(s.import_backup(&backup, PW).is_err());
        let other = OrgService::new(d.path().join("other.ess-org"));
        other.import_backup(&backup, PW).unwrap();
        assert_eq!(other.view().unwrap().members.len(), 3);
        assert_eq!(other.ca_public().unwrap(), s.ca_public().unwrap(), "the same CA");
        let bad = OrgService::new(d.path().join("bad.ess-org"));
        assert!(bad.import_backup(&backup, "not the password").is_err());
        assert!(!bad.status().exists);
    }

    #[test]
    fn the_password_policy_and_recovery_work() {
        let (_d, s) = svc();
        assert!(s.create("Acme", "hhok", "short").is_err());
        assert!(!s.status().exists);
        let rk = s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.lock();
        s.unlock_with_recovery(&rk, "another long passphrase 42").unwrap();
        s.lock();
        assert!(s.unlock(PW).is_err());
        s.unlock("another long passphrase 42").unwrap();
        s.change_password("a third passphrase 777").unwrap();
        s.lock();
        s.unlock("a third passphrase 777").unwrap();
    }

    fn id_of(s: &OrgService, name: &str) -> String {
        s.view().unwrap().members.iter().find(|m| m.username == name).unwrap().id.clone()
    }

    #[test]
    fn a_removed_name_stays_taken_and_disabling_or_removing_reports_the_servers_to_bring_in_line() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let park = id_of(&s, "park");
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        let db = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();
        s.grant(&park, &web, None, false).unwrap();
        s.record_sync(&db, true, &[("park".into(), true)]).unwrap(); // installed, though no grant any more
        let mut names: Vec<_> = s.set_disabled(&park, true).unwrap().into_iter().map(|a| a.name).collect();
        names.sort();
        assert_eq!(names, ["db", "web"], "a grant or an installed access: both need the server to be touched");
        assert!(s.set_disabled(&park, false).unwrap().len() == 2);
        // removing: the same servers are reported, the name can never be handed to somebody else
        let aff = s.remove_member(&park).unwrap();
        assert_eq!(aff.len(), 2);
        let err = s.add_member(Role::User, "park", None).unwrap_err().to_string();
        assert!(err.contains("예전에 쓰던 이름"), "{err}");
        // the server's installed record still says park: the next sync takes it away
        assert_eq!(s.sync_plan(&db).unwrap().deny, vec!["park".to_string()]);
        // survives a restart
        s.lock();
        s.unlock(PW).unwrap();
        assert!(s.add_member(Role::User, "park", None).is_err());
        // the administrator can release the name on purpose; it then works again (and survives a restart)
        assert_eq!(s.view().unwrap().retired.iter().map(|r| r.name.clone()).collect::<Vec<_>>(), vec!["park".to_string()]);
        assert_eq!(s.view().unwrap().retired[0].had.len(), 2, "where the member had access is remembered");
        assert!(s.release_username("nobody").is_err());
        s.release_username("park").unwrap();
        assert!(s.view().unwrap().retired.is_empty());
        s.lock();
        s.unlock(PW).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
    }

    #[test]
    fn a_removed_name_is_ready_once_every_server_is_clean_of_it_and_is_released_only_on_request() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let park = id_of(&s, "park");
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        let db = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();
        s.mark_enrolled(&web).unwrap();
        s.mark_enrolled(&db).unwrap();
        s.remove_member(&park).unwrap();
        assert_eq!(s.leftover_candidates(&web).unwrap(), vec!["park".to_string()]);
        assert!(s.is_retired_name("park").unwrap() && !s.is_retired_name("hhok").unwrap(), "only removed members' names may be cleaned up");
        // clean on one server only: not ready
        assert!(s.record_scan(&web, &["park".to_string()], &[]).unwrap().is_empty());
        assert!(s.leftover_candidates(&web).unwrap().is_empty() && s.leftover_candidates(&db).unwrap() == vec!["park".to_string()]);
        assert!(s.add_member(Role::User, "park", None).is_err());
        // clean on the other too: ready, but still held back until the administrator releases it
        assert_eq!(s.record_scan(&db, &["park".to_string()], &[]).unwrap(), vec!["park".to_string()]);
        assert_eq!(s.view().unwrap().retired.len(), 1);
        assert!(s.add_member(Role::User, "park", None).is_err());
        // an account found again on one server takes the name out of "ready"
        assert!(s.record_scan(&web, &[], &["park".to_string()]).unwrap().is_empty());
        assert_eq!(s.leftover_candidates(&web).unwrap(), vec!["park".to_string()]);
        s.record_scan(&web, &["park".to_string()], &[]).unwrap();
        s.release_username("park").unwrap();
        assert!(s.view().unwrap().retired.is_empty());
        s.add_member(Role::User, "park", None).unwrap();
        // removing the new park starts from scratch: nothing is known to be clean any more
        let park2 = id_of(&s, "park");
        s.remove_member(&park2).unwrap();
        assert_eq!(s.leftover_candidates(&web).unwrap(), vec!["park".to_string()]);
        // survives a restart
        s.lock();
        s.unlock(PW).unwrap();
        assert_eq!(s.leftover_candidates(&db).unwrap(), vec!["park".to_string()]);
    }

    #[test]
    fn a_revoke_without_a_grant_is_known_and_the_account_name_clash_is_seen_and_a_removed_server_leaves_no_records() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let park = s.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        assert!(!s.has_grant(&park, &web).unwrap());
        s.grant(&park, &web, None, true).unwrap();
        assert!(s.has_grant(&park, &web).unwrap());
        s.revoke(&park, &web).unwrap();
        assert!(!s.has_grant(&park, &web).unwrap(), "a second revoke (after a sudo password was asked for) is skipped by the caller");

        // a name that equals the organization's own account, from before the rule or from an imported backup
        assert!(!s.admin_name_taken().unwrap());
        s.with(|st| {
            st.data_mut().org.retired_usernames.push("acme-hhok".into());
            Ok(())
        })
        .unwrap();
        assert!(s.admin_name_taken().unwrap());

        // taking the server out leaves nothing about it in the records
        s.mark_enrolled(&web).unwrap();
        s.record_sudo(&web, &[("park".into(), true)]).unwrap();
        s.with(|st| {
            st.data_mut().retired_clean.entry("old".into()).or_default().insert(web.clone());
            st.data_mut().retired_on.entry("old".into()).or_default().insert(web.clone());
            Ok(())
        })
        .unwrap();
        s.remove_server(&web).unwrap();
        s.with(|st| {
            let d = st.data();
            assert!(d.sudo_access.is_empty() && d.access.is_empty() && d.admin_on.is_empty());
            assert!(d.retired_clean.values().all(|c| c.is_empty()) && d.retired_on.values().all(|c| c.is_empty()));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn the_organizations_own_account_has_a_valid_name_logs_in_with_a_short_certificate_and_cannot_be_a_member() {
        // <organization>-<root user>, reduced to what an account name may contain
        assert_eq!(admin_account_name("Acme", "hhok"), "acme-hhok");
        assert_eq!(admin_account_name("우리 회사", "master"), "ess-master");
        assert_eq!(admin_account_name("123 Corp", "kim"), "o123corp-kim");
        assert_eq!(admin_account_name("A Very Long Organization Name Inc", "administrator"), "averylongorganiza-administrator");
        for (o, r) in [("Acme", "hhok"), ("우리", "x"), ("A Very Long Organization Name Inc", "administrator"), ("", "root")] {
            let n = admin_account_name(o, r);
            let b = n.as_bytes();
            assert!((2..=31).contains(&b.len()) && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_'), "{n}");
        }
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        assert_eq!(s.admin_account().unwrap(), "acme-hhok");
        assert_eq!(s.view().unwrap().admin_account, "acme-hhok");
        // nobody can take that name
        assert!(s.add_member(Role::User, "acme-hhok", None).unwrap_err().to_string().contains("관리용"));
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        assert!(!s.has_admin(&web).unwrap() && s.view().unwrap().servers[0].admin_account.is_none());
        // a login for it: its own principal, short, and written to the log under that name
        let (acct, cred) = s.issue_admin(&web).unwrap();
        assert_eq!(acct, "acme-hhok");
        assert!(cred.certificate.is_some());
        let log = s.view().unwrap().issued;
        assert_eq!(log[0].username, "acme-hhok");
        assert!(log[0].valid_before - log[0].issued_at <= 5 * 60 + 60, "short-lived");
        // switched on after it was seen to work; gone with the server
        s.set_admin(&web, true).unwrap();
        assert_eq!(s.view().unwrap().servers[0].admin_account.as_deref(), Some("acme-hhok"));
        s.lock();
        s.unlock(PW).unwrap();
        assert!(s.has_admin(&web).unwrap(), "survives a restart");
        s.remove_server(&web).unwrap();
        assert!(!s.has_admin(&web).unwrap());
    }


    #[test]
    fn a_locked_server_logs_the_host_in_through_the_organizations_account_and_the_emergency_key_comes_only_with_its_passphrase() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        let db = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();
        assert!(!s.is_locked(&web).unwrap() && s.emergency().unwrap().is_none());
        assert!(s.emergency_open("whatever passphrase").is_err(), "no key yet");
        assert!(s.emergency_create("short").is_err());
        // nothing is overridden before the server is locked
        s.set_admin(&web, true).unwrap();
        assert!(s.login_override("vault-web").is_none());
        let em = s.emergency_create("a long enough passphrase").unwrap();
        assert!(s.emergency_create("another long passphrase").is_err(), "one emergency key only");
        assert!(!serde_json::to_string(&s.emergency().unwrap()).unwrap().contains("PRIVATE KEY"));
        // locked: the vault's entry is replaced by the administration account's certificate
        s.set_locked(&web, true).unwrap();
        let v = s.view().unwrap();
        assert!(v.servers.iter().find(|x| x.id == web).unwrap().locked && !v.servers.iter().find(|x| x.id == db).unwrap().locked);
        let (user, cred) = s.login_override("vault-web").unwrap();
        assert_eq!(user, "acme-hhok");
        assert!(cred.certificate.is_some());
        assert!(s.login_override("vault-db").is_none() && s.login_override("vault-other").is_none());
        // the real emergency key: only after the passphrase, and only on servers that carry it
        assert!(s.emergency_unlock("wrong passphrase here").is_err() && !s.emergency_active());
        s.emergency_unlock("a long enough passphrase").unwrap();
        assert!(s.emergency_active());
        assert_eq!(s.login_override("vault-web").map(|(_, k)| k.certificate.is_some()), Some(true), "not installed there: still the certificate");
        s.set_emergency_on(&web, true).unwrap();
        let (user, key) = s.login_override("vault-web").unwrap();
        assert_eq!(user, "acme-hhok");
        assert!(key.certificate.is_none() && key.public_openssh == em.public);
        // survives a restart (sealed) but the open key does not
        s.lock();
        assert!(!s.emergency_active());
        s.unlock(PW).unwrap();
        assert!(s.is_locked(&web).unwrap() && s.emergency().unwrap().is_some());
        assert!(s.login_override("vault-web").map(|(_, k)| k.certificate.is_some()).unwrap());
        // gone with the server
        s.remove_server(&web).unwrap();
        assert!(!s.is_locked(&web).unwrap());
        assert!(!s.view().unwrap().servers.iter().any(|x| x.id == web));
    }

    #[test]
    fn what_a_scan_found_is_the_truth_not_the_hosts_record() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        s.add_member(Role::User, "choi", None).unwrap();
        let (park, choi) = (id_of(&s, "park"), id_of(&s, "choi"));
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        s.grant(&park, &web, None, false).unwrap();
        s.grant(&choi, &web, None, false).unwrap();
        // the record says park is installed (a save was lost); the server shows choi and a stranger the host never knew
        s.record_sync(&web, true, &[("park".into(), true)]).unwrap();
        let found = Found { access: ["choi".to_string(), "olduser".to_string()].into(), sudo: BTreeSet::new(), ..Default::default() };
        let plan = s.sync_plan_with(&web, Some(&found)).unwrap();
        assert_eq!(plan.allow, vec!["park".to_string()], "park is missing on the server");
        assert_eq!(plan.deny, vec!["olduser".to_string()], "an orphan the host lost track of is taken away");
        s.reconcile_access(&web, &found).unwrap();
        assert_eq!(s.installed_on(&web).unwrap(), vec!["choi".to_string(), "olduser".to_string()]);
    }

    #[test]
    fn a_server_set_up_before_the_labels_is_looked_at_again_once_and_then_left_alone() {
        use ess_ssh::OrgRole;
        let (_d, s) = svc();
        s.create("Acme 본사", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::SubAdmin, "boss", None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let (boss, park) = (id_of(&s, "boss"), id_of(&s, "park"));
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        s.grant(&boss, &web, None, false).unwrap();
        s.grant(&park, &web, None, false).unwrap();
        // what an older version left: both have access, no label group (the name is on file here, so only the role differs)
        let old = Found { access: ["boss".to_string(), "park".to_string()].into(), label: Some("Acme 본사".into()), ..Default::default() };
        let plan = s.sync_plan_with(&web, Some(&old)).unwrap();
        assert_eq!(plan.allow, vec!["boss".to_string()], "only the one whose role is not what the server shows is done again");
        assert_eq!(plan.roles.get("boss"), Some(&OrgRole::Admin));
        assert_eq!(plan.roles.get("park"), Some(&OrgRole::Member));
        assert_eq!(plan.label, "Acme 본사");
        // the name on file is missing (or another): everybody is written again, once, so the name gets there
        let nameless = Found { access: old.access.clone(), roles: [("boss".to_string(), OrgRole::Admin)].into(), label: Some(String::new()), ..Default::default() };
        assert_eq!(s.sync_plan_with(&web, Some(&nameless)).unwrap().allow, vec!["boss".to_string(), "park".to_string()]);
        // in line: labels and name match, nothing to do
        let now = Found { access: old.access.clone(), roles: [("boss".to_string(), OrgRole::Admin)].into(), label: Some("Acme 본사".into()), ..Default::default() };
        assert!(s.sync_plan_with(&web, Some(&now)).unwrap().is_empty());
        // a scan that did not look at the name (None) never makes work by itself
        let unseen = Found { access: old.access.clone(), roles: now.roles.clone(), label: None, ..Default::default() };
        assert!(s.sync_plan_with(&web, Some(&unseen)).unwrap().is_empty());
    }

    #[test]
    fn sudo_is_a_per_grant_choice_and_the_plan_follows_it() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        s.add_member(Role::User, "choi", None).unwrap();
        let (park, choi) = (id_of(&s, "park"), id_of(&s, "choi"));
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        // no sudo unless asked for
        s.grant(&park, &web, None, false).unwrap();
        s.grant(&choi, &web, None, true).unwrap();
        let g = s.view().unwrap().grants;
        assert!(!g.iter().find(|x| x.username == "park").unwrap().sudo);
        assert!(g.iter().find(|x| x.username == "choi").unwrap().sudo);
        let plan = s.sync_plan_with(&web, None).unwrap();
        assert_eq!(plan.allow, vec!["choi".to_string(), "park".to_string()]);
        assert_eq!(plan.sudo, BTreeSet::from(["choi".to_string()]));
        // the server has both, choi without sudo: only choi needs another allow (to get the sudo file)
        let found = Found { access: ["park".to_string(), "choi".to_string()].into(), sudo: BTreeSet::new(), ..Default::default() };
        let plan = s.sync_plan_with(&web, Some(&found)).unwrap();
        assert_eq!(plan.allow, vec!["choi".to_string()]);
        // in line when choi has the sudo file; and park holding a sudo file nobody granted is put right
        let found = Found { access: ["park".to_string(), "choi".to_string()].into(), sudo: ["choi".to_string()].into(), ..Default::default() };
        assert!(s.sync_plan_with(&web, Some(&found)).unwrap().is_empty());
        let found = Found { access: ["park".to_string(), "choi".to_string()].into(), sudo: ["choi".to_string(), "park".to_string()].into(), ..Default::default() };
        assert_eq!(s.sync_plan_with(&web, Some(&found)).unwrap().allow, vec!["park".to_string()]);
        // taking the sudo away (grant again without it) shows up as one more allow
        s.grant(&choi, &web, None, false).unwrap();
        let found = Found { access: ["park".to_string(), "choi".to_string()].into(), sudo: ["choi".to_string()].into(), ..Default::default() };
        assert_eq!(s.sync_plan_with(&web, Some(&found)).unwrap().allow, vec!["choi".to_string()]);
        // a sudo file left by somebody who has no access at all is removed through a deny
        let found = Found { access: BTreeSet::new(), sudo: ["ghost".to_string()].into(), ..Default::default() };
        assert_eq!(s.sync_plan_with(&web, Some(&found)).unwrap().deny, vec!["ghost".to_string()]);
        // the record follows what the server says
        s.record_sudo(&web, &[("choi".into(), true), ("park".into(), false)]).unwrap();
        s.reconcile_access(&web, &Found { access: ["choi".to_string()].into(), sudo: ["choi".to_string()].into(), ..Default::default() }).unwrap();
        // a disabled member loses sudo with the rest
        s.set_disabled(&choi, true).unwrap();
        let plan = s.sync_plan_with(&web, None).unwrap();
        assert!(plan.deny.contains(&"choi".to_string()));
    }

    #[test]
    fn serials_stay_ahead_of_an_older_copy_and_a_second_instance_is_refused() {
        let (d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        s.add_member(Role::User, "park", None).unwrap();
        let park = id_of(&s, "park");
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        s.grant(&park, &web, None, false).unwrap();
        let before = now(); // taken before issuing: a slow machine may tick over to the next second in between
        s.issue_check(&park, &web).unwrap();
        let serial = s.view().unwrap().issued[0].serial;
        assert!(serial >= before, "serials follow the clock: {serial} < {before}");
        // another process (here: another service object) cannot open the same file while this one has it
        let second = OrgService::new(d.path().join("organization.ess-org"));
        let err = second.unlock(PW).unwrap_err().to_string();
        assert!(err.contains("열어 두고 있습니다"), "{err}");
        // opening again with the same object is harmless
        s.unlock(PW).unwrap();
        s.lock();
        second.unlock(PW).unwrap();
        assert!(s.unlock(PW).is_err(), "now the first is the one that is refused");
    }

    #[test]
    fn nobody_can_be_added_before_the_default_password_is_set_and_everybody_gets_that_password() {
        let (_d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        assert!(!s.view().unwrap().settings.default_password_set);
        let e = s.add_member(Role::User, "park", None).unwrap_err().to_string();
        assert!(e.contains(NEED_DEFAULT_PASSWORD), "guides to the settings: {e}");
        // too weak to be a password
        assert!(s.set_settings(Some("short"), None).is_err());
        s.set_settings(Some(DPW), None).unwrap();
        let v = s.view().unwrap();
        assert!(v.settings.default_password_set && !v.settings.otp_required);
        assert_eq!(s.add_member(Role::User, "park", None).unwrap().initial_password, DPW);
        assert_eq!(s.add_member(Role::SubAdmin, "kim", None).unwrap().initial_password, DPW);
        // changing it later does not touch what existing members were given, only new ones
        s.set_settings(Some("Another-Default-77"), Some(true)).unwrap();
        assert!(s.view().unwrap().settings.otp_required);
        assert_eq!(s.add_member(Role::User, "lee", None).unwrap().initial_password, "Another-Default-77");
        // the choices survive a close and reopen
        s.lock();
        s.unlock(PW).unwrap();
        assert!(s.view().unwrap().settings.otp_required);
    }

    #[test]
    fn an_organization_with_servers_cannot_be_dissolved_but_an_empty_one_is_gone_for_good() {
        let (d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        assert!(s.dissolve().is_err(), "servers must be taken out first");
        assert!(s.status().exists);
        s.remove_server(&web).unwrap();
        s.dissolve().unwrap();
        assert!(!s.status().exists);
        assert!(!d.path().join("org.ess-org").exists() || !s.status().exists);
        // a new organization can be made afterwards
        s.create("Next", "hhok", PW).unwrap();
        assert_eq!(s.view().unwrap().name, "Next");
    }

    #[test]
    fn a_backup_that_cannot_be_used_leaves_no_file_behind() {
        let (d, s) = svc();
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), None).unwrap();
        let backup = d.path().join("org.backup");
        s.export_backup(&backup).unwrap();
        // a file that decrypts fine but whose organization is broken (no root)
        let broken = d.path().join("broken.backup");
        {
            let p = d.path().join("tmp-broken.ess-org");
            let payload = Payload { org: Org { name: "x".into(), members: vec![], servers: vec![], grants: vec![], issued: vec![], next_serial: 1, retired_usernames: vec![], inherit_off: vec![] }, enrolled: BTreeMap::new(), access: BTreeMap::new(), sudo_access: BTreeMap::new(), link: None, settings: OrgSettings::default(), retired_clean: BTreeMap::new(), retired_on: BTreeMap::new(), admin_on: BTreeSet::new(), locked: BTreeSet::new(), emergency: None, emergency_on: BTreeSet::new(), allowed_ips: BTreeMap::new(), display_names: BTreeMap::new(), tags: BTreeMap::new(), seen_ips: BTreeMap::new(), audit_head: None };
            let (st, _) = OrgStore::create(&p, PW, payload).unwrap();
            drop(st);
            std::fs::copy(&p, &broken).unwrap();
        }
        let fresh = OrgService::new(d.path().join("new.ess-org"));
        assert!(fresh.import_backup(&broken, PW).is_err());
        assert!(!fresh.status().exists, "nothing was written, so the good backup can still be imported");
        fresh.import_backup(&backup, PW).unwrap();
        assert!(fresh.status().exists);
    }
}
