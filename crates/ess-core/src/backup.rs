//! Backup file: the servers and settings (and, if asked, the keys and more) in one encrypted file that
//! can be loaded into another vault — e.g. after changing the PC.
//!
//! The file has its own password, chosen when it is made, and is not tied to the vault it came from
//! (it is *not* the vault file: the vault's data key and recovery key are never in it).
//!
//! ```text
//! { magic, version, kdf{m_kib,t,p}, salt, body = AEAD(Argon2id(password, salt), JSON(Body)) }
//! ```
//!
//! What goes in is chosen by [`BackupOptions`]. Servers, settings, the custom commands and the console devices are always there; keys and
//! passwords, `sudo` passwords, the change history and the AI conversations are opt-in. Loading never
//! replaces anything: it adds what is missing ([`merge`]).

use crate::commands::{command_is_sane, COMMANDS_MAX};
use crate::console::{port_is_sane, CONSOLES_MAX};
use crate::crypto::{self, derive_kek, KdfParams, Sealed, SALT_LEN};
use crate::error::{Error, Result};
use crate::model::{
    ChangeRecord, Chat, CredKind, KeyEntry, ReportNote, Server, Settings, VaultData, CHATS_MAX, HISTORY_MAX, REPORT_NOTES_MAX,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAGIC: &str = "ESS-BACKUP";
pub const FORMAT_VERSION: u32 = 1;
/// Longest backup file read (a vault with thousands of servers and full chats stays far below it).
pub const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;
/// Most servers / keys loaded from one file.
const MAX_ITEMS: usize = 20_000;

/// What to put in a backup besides the servers and settings (which are always in it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupOptions {
    /// Private keys and stored passwords. Everything secret of the vault ends up in the file.
    #[serde(default)]
    pub keys: bool,
    /// `sudo` passwords kept for servers.
    #[serde(default)]
    pub sudo: bool,
    /// The change history and the notes on security report findings.
    #[serde(default)]
    pub history: bool,
    /// Conversations with the AI helper.
    #[serde(default)]
    pub chats: bool,
    /// The organization (CA key, members, access): the organization file and the key that opens it.
    #[serde(default)]
    pub org: bool,
}

/// The organization file and its key, as carried in a backup (the file is encrypted with the key, the whole
/// backup with the backup password).
#[derive(Clone, Serialize, Deserialize)]
pub struct OrgBlob {
    pub key: crate::model::Secret,
    /// The organization file's exact bytes, base64.
    pub file: String,
}

impl OrgBlob {
    pub fn new(key: crate::model::Secret, file: &[u8]) -> Self {
        Self { key, file: B64.encode(file) }
    }
    pub fn file_bytes(&self) -> Result<Vec<u8>> {
        B64.decode(&self.file).map_err(|_| Error::Format("organization data in the backup is unreadable".into()))
    }
}

#[derive(Serialize, Deserialize)]
struct Body {
    created_at: u64,
    includes: BackupOptions,
    data: VaultData,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    org: Option<OrgBlob>,
}

#[derive(Serialize, Deserialize)]
struct FileRepr {
    magic: String,
    version: u32,
    kdf: KdfParams,
    salt: String,
    body: Sealed,
}

fn aad(version: u32, kdf: &KdfParams) -> Vec<u8> {
    format!("{MAGIC}|{version}|{}|{}|{}|body", kdf.m_kib, kdf.t, kdf.p).into_bytes()
}

/// What a backup holds, for the preview before loading it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BackupSummary {
    pub created_at: u64,
    pub includes: BackupOptions,
    pub servers: usize,
    /// Private keys (not counting stored passwords).
    pub keys: usize,
    pub passwords: usize,
    pub sudo: usize,
    /// Accounts registered on servers (with their passwords).
    pub accounts: usize,
    pub history: usize,
    pub report_notes: usize,
    pub chats: usize,
    pub commands: usize,
    pub consoles: usize,
    pub rdp: usize,
    /// The backup carries an organization.
    pub org: bool,
}

/// A decrypted backup, ready to be [`merge`]d.
pub struct Backup {
    created_at: u64,
    includes: BackupOptions,
    data: VaultData,
    org: Option<OrgBlob>,
}

impl Backup {
    /// The organization in the backup, if it was put in.
    pub fn org(&self) -> Option<&OrgBlob> {
        self.org.as_ref()
    }

    pub fn summary(&self) -> BackupSummary {
        let d = &self.data;
        BackupSummary {
            created_at: self.created_at,
            includes: self.includes,
            servers: d.servers.len(),
            keys: d.keys.iter().filter(|k| k.is_key()).count(),
            passwords: d.keys.iter().filter(|k| k.is_password()).count(),
            sudo: d.sudo.len() + d.root.len(),
            accounts: d.accounts.values().map(Vec::len).sum(),
            history: d.history.len(),
            report_notes: d.report_notes.len(),
            chats: d.chats.len(),
            commands: d.commands.len(),
            consoles: d.consoles.len(),
            rdp: d.rdp.len(),
            org: self.org.is_some(),
        }
    }
}

/// Encrypt `data` (only the parts `opts` allows) with `password`.
pub fn create(data: &VaultData, opts: BackupOptions, password: &str, now: u64) -> Result<Vec<u8>> {
    create_with_params(data, opts, password, now, KdfParams::default())
}

/// Like [`create`], with the organization put in when `opts.org` is set and `org` is given.
pub fn create_with_org(data: &VaultData, opts: BackupOptions, org: Option<OrgBlob>, password: &str, now: u64) -> Result<Vec<u8>> {
    build(data, opts, org, password, now, KdfParams::default())
}

#[doc(hidden)]
pub fn create_with_params(data: &VaultData, opts: BackupOptions, password: &str, now: u64, kdf: KdfParams) -> Result<Vec<u8>> {
    build(data, opts, None, password, now, kdf)
}

fn build(data: &VaultData, opts: BackupOptions, org: Option<OrgBlob>, password: &str, now: u64, kdf: KdfParams) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::Invalid("backup password is empty".into()));
    }
    // A sandbox exists on this PC only: its server entry and key stay out of a backup (they would point at nothing elsewhere).
    let (sb_servers, sb_keys) = (data.sandbox_server_ids(), data.sandbox_key_ids());
    let mut part = VaultData { servers: data.servers.iter().filter(|s| !sb_servers.contains(s.id.as_str())).cloned().collect(), settings: data.settings.clone(), commands: data.commands.clone(), consoles: data.consoles.clone(), diagram: data.diagram.clone(), ..Default::default() };
    // Windows hosts (원격 데스크톱) go along; their passwords only with the keys (the same choice as the other passwords).
    part.rdp = data.rdp.iter().cloned().map(|mut h| { if !opts.keys { h.password = None; } h }).collect();
    if opts.keys {
        // A temporary certificate login lives in memory only and is never part of a backup.
        part.keys = data.keys.iter().filter(|k| k.kind != CredKind::Cert && !sb_keys.contains(k.id.as_str())).cloned().collect();
    }
    if opts.sudo {
        part.sudo = data.sudo.clone();
        part.root = data.root.clone();
        // the passwords of accounts registered on servers go with the stored `sudo` passwords (the same "saved passwords" choice)
        part.accounts = data.accounts.clone();
    }
    if opts.history {
        part.history = data.history.clone();
        part.report_notes = data.report_notes.clone();
    }
    if opts.chats {
        part.chats = data.chats.clone();
    }
    let plain = crypto::json_zeroizing(&Body { created_at: now, includes: opts, data: part, org: if opts.org { org } else { None } })?;
    let salt: [u8; SALT_LEN] = crypto::random_bytes();
    let kek = derive_kek(password.as_bytes(), &salt, &kdf)?;
    let body = crypto::seal(&kek, &aad(FORMAT_VERSION, &kdf), &plain)?;
    Ok(serde_json::to_vec_pretty(&FileRepr { magic: MAGIC.into(), version: FORMAT_VERSION, kdf, salt: B64.encode(salt), body })?)
}

/// Decrypt a backup file. A wrong password and a damaged file give the same error.
pub fn open(bytes: &[u8], password: &str) -> Result<Backup> {
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(Error::Format("backup file is too large".into()));
    }
    let f: FileRepr = serde_json::from_slice(bytes).map_err(|_| Error::Format("not an ESS backup file".into()))?;
    if f.magic != MAGIC {
        return Err(Error::Format("not an ESS backup file".into()));
    }
    if f.version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(f.version));
    }
    f.kdf.validate()?;
    let salt = B64.decode(&f.salt).map_err(|_| Error::Decrypt)?;
    let kek = derive_kek(password.as_bytes(), &salt, &f.kdf)?;
    let plain = crypto::open(&kek, &aad(f.version, &f.kdf), &f.body)?;
    let body: Body = serde_json::from_slice(&plain).map_err(|e| Error::Format(format!("backup data unreadable (line {}, column {}, {:?})", e.line(), e.column(), e.classify())))?; // never the serde text: it can quote values
    Ok(Backup { created_at: body.created_at, includes: body.includes, data: body.data, org: body.org })
}

/// How to load a backup into the vault.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct MergeOptions {
    /// Take the backup's settings. The AI switch and its approved notices are never taken: AI is
    /// switched on by the user on this PC, not by a file.
    #[serde(default)]
    pub settings: bool,
}

/// What loading a backup did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MergeReport {
    pub servers_added: usize,
    pub servers_skipped: usize,
    /// Entries that did not look valid (empty host or user, a control character in a name, …).
    pub servers_invalid: usize,
    pub keys_added: usize,
    pub keys_skipped: usize,
    pub sudo_added: usize,
    pub accounts_added: usize,
    pub history_added: usize,
    pub notes_added: usize,
    pub chats_added: usize,
    pub commands_added: usize,
    pub consoles_added: usize,
    pub rdp_added: usize,
    pub settings_applied: bool,
    /// Servers now in the vault whose login key is not there (a backup without keys): they need a key
    /// chosen (edit the server) before they can connect.
    pub servers_without_key: usize,
    /// The organization in the backup was restored on this PC (it had none).
    pub org_restored: bool,
    /// The backup has an organization but this PC already has one, so it was not loaded.
    pub org_skipped: bool,
}

fn clean_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(|c| c.is_control())
}

fn server_is_sane(s: &Server) -> bool {
    clean_text(&s.id, 100)
        && clean_text(&s.name, 200)
        && crate::model::valid_host(&s.host)
        // "계정 없이 연결": no account is stored for it, so its user name is empty
        && (if s.ask_login { s.user.is_empty() } else { crate::model::valid_user(&s.user) })
        && s.port != 0
        && s.tags.len() <= 50
        && s.authorized_options.as_deref().map_or(true, |o| crate::model::validate_authorized_options(o).is_ok())
}

/// Add what `backup` has and `vault` lacks. Nothing in the vault is replaced or removed; items are
/// matched by their id (and, for keys, by fingerprint, so the same key is not stored twice).
pub fn merge(vault: &mut VaultData, backup: Backup, opts: MergeOptions) -> MergeReport {
    let mut r = MergeReport::default();
    let b = backup.data;

    // Keys first, so servers can be pointed at the key the vault already has for the same fingerprint.
    let mut key_remap: HashMap<String, String> = HashMap::new();
    for k in b.keys.into_iter().take(MAX_ITEMS) {
        if k.kind == CredKind::Cert || !clean_text(&k.id, 100) {
            continue;
        }
        if vault.keys.iter().any(|x| x.id == k.id) {
            r.keys_skipped += 1;
            continue;
        }
        if k.is_key() {
            if let Some(same) = vault.keys.iter().find(|x| x.is_key() && !k.fingerprint.is_empty() && x.fingerprint == k.fingerprint) {
                key_remap.insert(k.id.clone(), same.id.clone());
                r.keys_skipped += 1;
                continue;
            }
        }
        vault.keys.push(KeyEntry { certificate: None, ..k });
        r.keys_added += 1;
    }

    let mut known_servers: HashSet<String> = vault.servers.iter().map(|s| s.id.clone()).collect();
    for mut s in b.servers.into_iter().take(MAX_ITEMS) {
        if !server_is_sane(&s) {
            r.servers_invalid += 1;
            continue;
        }
        if known_servers.contains(&s.id) {
            r.servers_skipped += 1;
            continue;
        }
        if let Some(to) = key_remap.get(&s.key_id) {
            s.key_id = to.clone();
        }
        for id in &mut s.stale_key_ids {
            if let Some(to) = key_remap.get(id) {
                *id = to.clone();
            }
        }
        known_servers.insert(s.id.clone());
        vault.servers.push(s);
        r.servers_added += 1;
    }
    // A jump host that is not in the vault would make the server unreachable: connect it directly instead
    // of keeping a dangling link (the user sees and can fix that in the server's settings).
    for s in &mut vault.servers {
        if s.via.as_ref().is_some_and(|v| !known_servers.contains(v)) {
            s.via = None;
        }
    }

    for (id, pw) in b.sudo {
        if known_servers.contains(&id) && !vault.sudo.contains_key(&id) {
            vault.sudo.insert(id, pw);
            r.sudo_added += 1;
        }
    }
    for (id, pw) in b.root {
        if known_servers.contains(&id) && !vault.root.contains_key(&id) {
            vault.root.insert(id, pw);
            r.sudo_added += 1;
        }
    }

    for (sid, list) in b.accounts {
        if !known_servers.contains(&sid) {
            continue;
        }
        let mine = vault.accounts.entry(sid).or_default();
        for mut a in list {
            // the account's own key: follow the id it got here, and let go of it when the backup carried no such key
            if let Some(k) = a.key_id.take() {
                let k = key_remap.get(&k).cloned().unwrap_or(k);
                if vault.keys.iter().any(|x| x.id == k) {
                    a.key_id = Some(k);
                }
            }
            if !mine.iter().any(|x| x.user == a.user) {
                mine.push(a);
                r.accounts_added += 1;
            }
        }
    }

    let have: HashSet<(u64, String, String, String)> =
        vault.history.iter().map(|h| (h.at, h.server_id.clone(), h.summary.clone(), h.outcome.clone())).collect();
    let mut new_hist: Vec<ChangeRecord> =
        b.history.into_iter().filter(|h| !have.contains(&(h.at, h.server_id.clone(), h.summary.clone(), h.outcome.clone()))).collect();
    r.history_added = new_hist.len();
    vault.history.append(&mut new_hist);
    vault.history.sort_by_key(|h| h.at);
    if vault.history.len() > HISTORY_MAX {
        let extra = vault.history.len() - HISTORY_MAX;
        vault.history.drain(..extra);
    }

    for n in b.report_notes {
        let same = |x: &ReportNote| x.server_id == n.server_id && x.section == n.section && x.title == n.title;
        match vault.report_notes.iter().position(same) {
            Some(i) if vault.report_notes[i].at >= n.at => {}
            Some(i) => {
                vault.report_notes[i] = n;
                r.notes_added += 1;
            }
            None => {
                vault.report_notes.push(n);
                r.notes_added += 1;
            }
        }
    }
    if vault.report_notes.len() > REPORT_NOTES_MAX {
        vault.report_notes.sort_by_key(|n| n.at);
        let extra = vault.report_notes.len() - REPORT_NOTES_MAX;
        vault.report_notes.drain(..extra);
    }

    for c in b.chats {
        if !vault.chats.iter().any(|x: &Chat| x.id == c.id) {
            vault.save_chat(c);
            r.chats_added += 1;
        }
    }
    if vault.chats.len() > CHATS_MAX {
        vault.chats.sort_by_key(|c| std::cmp::Reverse(c.updated));
        vault.chats.truncate(CHATS_MAX);
    }

    let mut known_commands: HashSet<String> = vault.commands.iter().map(|c| c.id.clone()).collect();
    for c in b.commands.into_iter().take(MAX_ITEMS) {
        if vault.commands.len() >= COMMANDS_MAX {
            break;
        }
        if command_is_sane(&c) && known_commands.insert(c.id.clone()) {
            vault.commands.push(c);
            r.commands_added += 1;
        }
    }

    let mut known_consoles: HashSet<String> = vault.consoles.iter().map(|c| c.id.clone()).collect();
    for c in b.consoles.into_iter().take(MAX_ITEMS) {
        if vault.consoles.len() >= CONSOLES_MAX {
            break;
        }
        if !c.id.is_empty() && port_is_sane(&c.port) && c.checked().is_ok() && known_consoles.insert(c.id.clone()) {
            vault.consoles.push(c);
            r.consoles_added += 1;
        }
    }

    let mut known_rdp: HashSet<String> = vault.rdp.iter().map(|c| c.id.clone()).collect();
    for h in b.rdp.into_iter().take(MAX_ITEMS) {
        if vault.rdp.len() >= crate::rdp::RDP_MAX {
            break;
        }
        let ok = !h.id.is_empty() && crate::rdp::host_is_sane(&h.host) && h.port != 0 && !h.name.trim().is_empty() && h.name.chars().count() <= crate::rdp::RDP_NAME_MAX;
        if ok && known_rdp.insert(h.id.clone()) {
            vault.rdp.push(h);
            r.rdp_added += 1;
        }
    }

    vault.diagram.merge_from(b.diagram);

    if opts.settings {
        let keep = vault.settings.clone();
        let mut s: Settings = b.settings;
        s.ai_enabled = keep.ai_enabled;
        s.ai_ack_enable = keep.ai_ack_enable;
        s.ai_ack_exec = keep.ai_ack_exec;
        vault.settings = s;
        r.settings_applied = true;
    }

    r.servers_without_key = vault.servers.iter().filter(|s| !s.ask_login && !vault.keys.iter().any(|k| k.id == s.key_id)).count();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_key;
    use crate::model::{NewServer, Secret};

    fn fast() -> KdfParams {
        KdfParams::insecure_fast_for_tests()
    }

    #[test]
    fn a_server_without_a_stored_account_is_loaded_too() {
        let (mut d, _, _) = data_with_server();
        d.add_ask_login_server("ask", "10.0.0.7", 22, vec![]).unwrap();
        let file = open(&create_with_params(&d, BackupOptions::default(), "backup-password-1", 1, fast()).unwrap(), "backup-password-1").unwrap();
        let mut into = VaultData::default();
        let report = merge(&mut into, file, MergeOptions::default());
        assert_eq!(report.servers_invalid, 0, "{report:?}");
        assert!(into.servers.iter().any(|s| s.name == "ask" && s.ask_login && s.user.is_empty() && s.key_id.is_empty()));
    }

    fn data_with_server() -> (VaultData, String, String) {
        let mut d = VaultData::default();
        let k = generate_key("main", 10).unwrap();
        let kid = k.id.clone();
        d.keys.push(k);
        let sid = d
            .add_server(NewServer { name: "web".into(), host: "10.0.0.5".into(), port: 22, user: "ops".into(), key_id: kid.clone(), tags: vec!["prod".into()], authorized_options: None })
            .unwrap();
        (d, sid, kid)
    }

    #[test]
    fn a_sandbox_stays_out_of_the_backup_but_ordinary_servers_stay_in() {
        let (mut d, sid, kid) = data_with_server();
        let sb = crate::Sandbox { id: String::new(), name: "연습".into(), engine: "wsl".into(), distro: String::new(), base: "Ubuntu-24.04".into(), port: 22200, user: "lab".into(), server_id: String::new(), key_id: String::new(), created_at: 0, scenarios: vec![], note: String::new() };
        let made = d.add_sandbox(&sb, generate_key("샌드박스", 1).unwrap(), None, 1).unwrap();
        let opts = BackupOptions { keys: true, ..Default::default() };
        let bytes = create_with_params(&d, opts, "backup-pw", 5, fast()).unwrap();
        let b = open(&bytes, "backup-pw").unwrap();
        assert!(b.data.servers.iter().all(|x| x.id != made.server_id), "the sandbox server entry is not in the backup");
        assert!(b.data.keys.iter().all(|k| k.id != made.key_id), "the sandbox key is not in the backup");
        assert!(b.data.sandboxes.is_empty());
        assert!(b.data.servers.iter().any(|x| x.id == sid) && b.data.keys.iter().any(|k| k.id == kid));
    }

    #[test]
    fn round_trip_without_keys_carries_servers_and_settings_only() {
        let (mut d, _sid, _kid) = data_with_server();
        d.settings.auto_lock_secs = 777;
        d.sudo.insert("x".into(), Secret::new("pw"));
        let bytes = create_with_params(&d, BackupOptions::default(), "backup-pw", 5, fast()).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("OPENSSH"), "no key material in the file");
        let b = open(&bytes, "backup-pw").unwrap();
        let s = b.summary();
        assert_eq!((s.servers, s.keys, s.passwords, s.sudo, s.chats), (1, 0, 0, 0, 0));
        let mut fresh = VaultData::default();
        let rep = merge(&mut fresh, b, MergeOptions { settings: true });
        assert_eq!((rep.servers_added, rep.keys_added, rep.servers_without_key), (1, 0, 1));
        assert!(rep.settings_applied && fresh.settings.auto_lock_secs == 777);
    }

    #[test]
    fn keys_sudo_history_and_chats_only_when_asked() {
        let (mut d, sid, _kid) = data_with_server();
        d.sudo.insert(sid.clone(), Secret::new("s3cret"));
        d.push_history(ChangeRecord { at: 1, server_id: sid.clone(), server_name: "web".into(), kind: "sshd".into(), summary: "x".into(), outcome: "applied".into(), detail: String::new(), revert: None });
        let all = BackupOptions { keys: true, sudo: true, history: true, chats: true, org: false };
        let s = open(&create_with_params(&d, all, "pw", 1, fast()).unwrap(), "pw").unwrap().summary();
        assert_eq!((s.servers, s.keys, s.sudo, s.history), (1, 1, 1, 1));
        let s = open(&create_with_params(&d, BackupOptions { keys: true, ..Default::default() }, "pw", 1, fast()).unwrap(), "pw").unwrap().summary();
        assert_eq!((s.keys, s.sudo, s.history), (1, 0, 0));
        // a root password goes along with the saved passwords, and only then
        d.root.insert(sid.clone(), Secret::new("r00t-s3cret"));
        let with = open(&create_with_params(&d, all, "pw", 1, fast()).unwrap(), "pw").unwrap();
        assert_eq!(with.summary().sudo, 2);
        let mut fresh = VaultData::default();
        merge(&mut fresh, with, MergeOptions { settings: false });
        assert_eq!(fresh.root.get(&sid).map(|p| p.expose()), Some("r00t-s3cret"));
        let without = open(&create_with_params(&d, BackupOptions { keys: true, ..Default::default() }, "pw", 1, fast()).unwrap(), "pw").unwrap();
        assert_eq!(without.summary().sudo, 0);
    }

    #[test]
    fn registered_accounts_travel_with_the_saved_passwords_choice_and_merge_without_duplicates() {
        let (mut d, sid, _kid) = data_with_server();
        let acct = |user: &str, pw: &str| crate::model::ManagedAccount { id: crate::model::new_id(), user: user.into(), note: String::new(), created_at: 1, changed_at: None, policy: None, password: Secret::new(pw), next_password: None, key_id: None };
        d.accounts.insert(sid.clone(), vec![acct("svc", "pw-svc"), acct("root", "pw-root")]);
        let without = open(&create_with_params(&d, BackupOptions { keys: true, ..Default::default() }, "pw", 1, fast()).unwrap(), "pw").unwrap();
        assert_eq!(without.summary().accounts, 0);
        let with = open(&create_with_params(&d, BackupOptions { keys: true, sudo: true, ..Default::default() }, "pw", 1, fast()).unwrap(), "pw").unwrap();
        assert_eq!(with.summary().accounts, 2);
        // into a vault that has the server and already one of the accounts: only the missing one is added
        let mut mine = d.clone();
        mine.accounts.insert(sid.clone(), vec![acct("svc", "mine")]);
        let rep = merge(&mut mine, with, MergeOptions { settings: false });
        assert_eq!(rep.accounts_added, 1);
        let list = &mine.accounts[&sid];
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().find(|a| a.user == "svc").unwrap().password.expose(), "mine", "an existing entry is never replaced");
    }

    #[test]
    fn wrong_password_garbage_and_tampering_are_refused() {
        let (d, ..) = data_with_server();
        let bytes = create_with_params(&d, BackupOptions::default(), "right", 1, fast()).unwrap();
        assert!(matches!(open(&bytes, "wrong"), Err(Error::Decrypt)));
        assert!(matches!(open(b"{\"hello\":1}", "right"), Err(Error::Format(_))));
        assert!(matches!(open(b"\x00\x01", "right"), Err(Error::Format(_))));
        // A changed KDF parameter breaks the authentication of the body.
        let mut f: FileRepr = serde_json::from_slice(&bytes).unwrap();
        f.kdf.t += 1;
        assert!(open(&serde_json::to_vec(&f).unwrap(), "right").is_err());
        // A vault file is not a backup file.
        let (v, _) = crate::vault::Vault::create_with_params("pw", fast()).unwrap();
        assert!(matches!(open(&v.to_bytes().unwrap(), "pw"), Err(Error::Format(_))));
        assert!(create_with_params(&d, BackupOptions::default(), "", 1, fast()).is_err());
    }

    #[test]
    fn merge_adds_missing_and_never_replaces() {
        let (d, sid, kid) = data_with_server();
        let all = BackupOptions { keys: true, ..Default::default() };
        let bytes = create_with_params(&d, all, "pw", 1, fast()).unwrap();
        // Same vault again: everything already there.
        let mut same = d.clone();
        same.servers[0].note = "mine".into();
        let rep = merge(&mut same, open(&bytes, "pw").unwrap(), MergeOptions { settings: true });
        assert_eq!((rep.servers_added, rep.servers_skipped, rep.keys_added, rep.keys_skipped), (0, 1, 0, 1));
        assert_eq!(same.servers[0].note, "mine");
        // A new vault gets both, linked.
        let mut fresh = VaultData::default();
        let rep = merge(&mut fresh, open(&bytes, "pw").unwrap(), MergeOptions::default());
        assert_eq!((rep.servers_added, rep.keys_added, rep.servers_without_key), (1, 1, 0));
        assert_eq!(fresh.servers[0].id, sid);
        assert_eq!(fresh.keys[0].id, kid);
        // Loading twice adds nothing the second time.
        let rep = merge(&mut fresh, open(&bytes, "pw").unwrap(), MergeOptions::default());
        assert_eq!((rep.servers_added, rep.keys_added), (0, 0));
        assert_eq!((fresh.servers.len(), fresh.keys.len()), (1, 1));
    }

    #[test]
    fn the_same_key_under_another_id_is_not_stored_twice_and_servers_follow_it() {
        let (d, _sid, kid) = data_with_server();
        let bytes = create_with_params(&d, BackupOptions { keys: true, ..Default::default() }, "pw", 1, fast()).unwrap();
        let mut other = VaultData::default();
        let mut twin = d.keys[0].clone();
        twin.id = "my-own-id".into();
        other.keys.push(twin);
        let rep = merge(&mut other, open(&bytes, "pw").unwrap(), MergeOptions::default());
        assert_eq!((rep.keys_added, rep.keys_skipped, rep.servers_added, rep.servers_without_key), (0, 1, 1, 0));
        assert_eq!(other.keys.len(), 1);
        assert_eq!(other.servers[0].key_id, "my-own-id", "not the backup's id {kid}");
    }

    #[test]
    fn settings_never_switch_the_ai_on_and_invalid_servers_are_dropped() {
        let (mut d, ..) = data_with_server();
        d.settings.ai_enabled = true;
        d.settings.ai_ack_enable = 9;
        d.settings.retired_key_days = 30;
        let mut bad = d.servers[0].clone();
        bad.id = "bad".into();
        bad.host = "-oProxyCommand=evil".into();
        let mut bad2 = d.servers[0].clone();
        bad2.id = "bad2".into();
        bad2.user = "a b".into();
        let mut bad3 = d.servers[0].clone();
        bad3.id = "bad3".into();
        bad3.name = "x\ny".into();
        d.servers.extend([bad, bad2, bad3]);
        let bytes = create_with_params(&d, BackupOptions::default(), "pw", 1, fast()).unwrap();
        let mut fresh = VaultData::default();
        let rep = merge(&mut fresh, open(&bytes, "pw").unwrap(), MergeOptions { settings: true });
        assert_eq!((rep.servers_added, rep.servers_invalid), (1, 3));
        assert!(!fresh.settings.ai_enabled && fresh.settings.ai_ack_enable == 0);
        assert_eq!(fresh.settings.retired_key_days, 30);
    }

    #[test]
    fn a_missing_jump_host_link_is_cut_and_history_is_not_duplicated() {
        let (mut d, sid, _kid) = data_with_server();
        d.servers[0].via = Some("gone".into());
        d.push_history(ChangeRecord { at: 5, server_id: sid, server_name: "web".into(), kind: "sshd".into(), summary: "s".into(), outcome: "applied".into(), detail: String::new(), revert: None });
        let bytes = create_with_params(&d, BackupOptions { history: true, ..Default::default() }, "pw", 1, fast()).unwrap();
        let mut fresh = VaultData::default();
        merge(&mut fresh, open(&bytes, "pw").unwrap(), MergeOptions::default());
        assert!(fresh.servers[0].via.is_none());
        let rep = merge(&mut fresh, open(&bytes, "pw").unwrap(), MergeOptions::default());
        assert_eq!((rep.history_added, fresh.history.len()), (0, 1));
    }

    #[test]
    fn custom_commands_always_travel_and_are_added_once_without_bad_ones() {
        let (mut d, _sid, _kid) = data_with_server();
        let a = d.save_command(None, "디스크", "df -h").unwrap();
        d.commands.push(crate::commands::CustomCommand { id: "bad".into(), name: "x".into(), command: "ls\nrm -rf /".into() });
        let bytes = create_with_params(&d, BackupOptions::default(), "pw", 1, fast()).unwrap();
        let b = open(&bytes, "pw").unwrap();
        assert_eq!(b.summary().commands, 2);
        let mut fresh = VaultData::default();
        let rep = merge(&mut fresh, b, MergeOptions::default());
        assert_eq!((rep.commands_added, fresh.commands.len(), fresh.commands[0].id.as_str()), (1, 1, a.id.as_str()));
        let rep = merge(&mut fresh, open(&bytes, "pw").unwrap(), MergeOptions::default());
        assert_eq!((rep.commands_added, fresh.commands.len()), (0, 1), "loading twice adds nothing");
    }
}
