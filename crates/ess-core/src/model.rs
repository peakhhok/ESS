//! Data stored inside the encrypted vault.

use crate::crypto;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A string that is wiped from memory on drop and never printed.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// An account the user registered on a server besides the one ESS logs in with (a service account, a colleague's,
/// root …), whose password the vault keeps so it can be looked up and rotated. Registering one changes nothing on
/// the server: it only records what the user already knows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedAccount {
    pub id: String,
    pub user: String,
    #[serde(default)]
    pub note: String,
    pub created_at: u64,
    /// When ESS last set this password on the server (rotation); `None` = never, `created_at` counts then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::pwpolicy::PasswordPolicy>,
    pub password: Secret,
    /// The new password of a rotation that is under way (written to the vault before the server is touched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_password: Option<Secret>,
    /// The key this account logs in with (a vault key of its own; the account's own key, never shared). `None` = no key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

impl ManagedAccount {
    /// Older than its policy's reminder (`max_age_days`, 0 = none).
    pub fn due(&self, now: u64) -> bool {
        match &self.policy {
            Some(p) if p.max_age_days > 0 => now.saturating_sub(self.changed_at.unwrap_or(self.created_at)) > p.max_age_days as u64 * 86_400,
            _ => false,
        }
    }
}

pub fn new_id() -> String {
    data_encoding::HEXLOWER.encode(&crypto::random_bytes::<8>())
}

/// What a credential holds: an SSH key pair, or a plain account password in the vault; or, only
/// in memory, a short-lived key pair together with the OpenSSH user certificate that vouches for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredKind {
    #[default]
    Key,
    Password,
    /// Ephemeral key + certificate (organisation login). Never part of a vault file: the variant
    /// cannot be serialised, so an attempt to save one fails instead of writing the key to disk.
    #[serde(skip)]
    Cert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    pub id: String,
    pub label: String,
    /// Older vaults have no `kind`: those entries are keys.
    #[serde(default)]
    pub kind: CredKind,
    pub algorithm: String,
    /// OpenSSH-format private key (unencrypted *inside* the encrypted vault). For a password
    /// entry this holds the password itself.
    pub private_openssh: Secret,
    pub public_openssh: String,
    pub fingerprint: String,
    pub created_at: u64,
    /// Retired keys are kept for a grace period so a bad rotation can be rolled back.
    #[serde(default)]
    pub retired_at: Option<u64>,
    /// OpenSSH user certificate (`ssh-ed25519-cert-v01@openssh.com AAAA…`) for `public_openssh`;
    /// set exactly when `kind` is [`CredKind::Cert`]. Memory only: never written to the vault.
    #[serde(skip)]
    pub certificate: Option<String>,
    /// Password entries: the rules a new password must follow (also used to remind of rotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::pwpolicy::PasswordPolicy>,
    /// Password entries: when the password was last changed through ESS (rotation); `created_at` before that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<u64>,
    /// Password entries: the new password of a rotation that is under way (or was interrupted). It is
    /// written to the vault *before* any server is touched, so a crash can never lose it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_password: Option<Secret>,
}

impl KeyEntry {
    /// A password older than its policy's reminder (`max_age_days`, 0 = none).
    pub fn password_due(&self, now: u64) -> bool {
        match (&self.policy, self.is_password()) {
            (Some(p), true) if p.max_age_days > 0 && self.is_active() => now.saturating_sub(self.changed_at.unwrap_or(self.created_at)) > p.max_age_days as u64 * 86_400,
            _ => false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.retired_at.is_none()
    }
    pub fn is_password(&self) -> bool {
        self.kind == CredKind::Password
    }
    /// A short-lived key + certificate that lives in memory only.
    pub fn is_cert(&self) -> bool {
        self.kind == CredKind::Cert
    }
    /// A key pair kept in the vault: the only kind that can be rotated, exported or installed on a
    /// server's `authorized_keys`.
    pub fn is_key(&self) -> bool {
        self.kind == CredKind::Key
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Server {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Key currently used to log in.
    pub key_id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Trusted host key fingerprint (SHA256:...). `None` until first trusted connection.
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    /// authorized_keys options enforced by the *server*, e.g. `from="10.0.0.0/16"`.
    #[serde(default)]
    pub authorized_options: Option<String>,
    /// Older keys that may still be authorized on this host (failed revocation).
    #[serde(default)]
    pub stale_key_ids: Vec<String>,
    #[serde(default)]
    pub note: String,
    /// Set when the user removed folder tracking from this server on purpose, so connecting
    /// never installs it again behind their back. Installing it manually clears the flag.
    #[serde(default)]
    pub auto_tracking_off: bool,
    /// The user chose "don't show again" for the Vi-compatible-mode hint on this server.
    #[serde(default)]
    pub vi_hint_off: bool,
    /// Jump host: id of the server this one is reached through (like `ssh -J`). `host`/`port`
    /// are then as seen from that server. `None` = direct connection.
    #[serde(default)]
    pub via: Option<String>,
    /// A server that exists to be jumped through (a bastion): listed apart from the ones people log
    /// into, since one rarely opens a terminal on it.
    #[serde(default)]
    pub jump_only: bool,
    /// Saved local port forwards (`ssh -L`). Older vaults have none.
    #[serde(default)]
    pub forwards: Vec<crate::forward::Forward>,
    /// Record what happens in this server's terminals, encrypted on this PC (세션 기록). Off by default.
    #[serde(default)]
    pub session_log: bool,
    /// Colour that marks this server's tab and terminal: "" = automatic (red for a prod server, none
    /// otherwise), "none" = never, or one of `SERVER_COLORS`.
    #[serde(default)]
    pub color: String,
    /// Logs of this server's own programs that the user registered (a file, or a folder), opened in the 서버 로그 page.
    #[serde(default)]
    pub custom_logs: Vec<crate::customlog::CustomLog>,
    /// Set when this server came in through the CSV import and could not be switched to a key: why it failed.
    /// The server is then still logged into with the password entry kept in the vault, and is shown with a red
    /// mark until it is retried or deleted. Empty = nothing wrong.
    #[serde(default)]
    pub import_error: String,
    /// "계정 없이 연결": ESS stores no account or key for this server (`user` and `key_id` are empty). The account and
    /// password are typed each time a terminal is opened and never saved; nothing that works on its own with a stored
    /// login (security report, firewall, logs, ...) is available for it.
    #[serde(default)]
    pub ask_login: bool,
}

/// The colours a server can be marked with.
pub const SERVER_COLORS: [&str; 6] = ["red", "orange", "yellow", "green", "blue", "purple"];

/// A server colour as stored: only "", "none" or a known name survive.
pub fn clean_color(c: &str) -> String {
    let c = c.trim().to_ascii_lowercase();
    if c == "none" || SERVER_COLORS.contains(&c.as_str()) { c } else { String::new() }
}

/// Terminal looks the app offers.
pub const TERM_THEMES: [&str; 5] = ["dark", "light", "solarized", "contrast", "dracula"];
pub const TERM_CURSORS: [&str; 3] = ["block", "bar", "underline"];

/// Keep terminal look settings inside what the screen can use (a hand-edited or newer vault may hold anything).
pub fn clean_term_settings(s: &mut Settings) {
    s.term_font_size = s.term_font_size.clamp(8, 32);
    s.term_scrollback = s.term_scrollback.clamp(1_000, 200_000);
    if !TERM_THEMES.contains(&s.term_theme.as_str()) { s.term_theme = default_theme(); }
    if !TERM_CURSORS.contains(&s.term_cursor.as_str()) { s.term_cursor = default_cursor(); }
    // a font family is a list of names: letters, digits, spaces and a few separators only
    s.term_font = s.term_font.trim().chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | ',' | '.' | '_' | '-' | '\'' | '"')).take(120).collect();
}

/// Most jump hosts one connection may pass through.
pub const MAX_HOPS: usize = 3;

/// One jump host on the way to a server: where to log in and with which key.
#[derive(Debug, Clone)]
pub struct Hop {
    pub server: Server,
    pub key: KeyEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewServer {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key_id: String,
    pub tags: Vec<String>,
    pub authorized_options: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Lock the vault (and clear ssh-agent keys) after this many idle seconds. 0 = never.
    pub auto_lock_secs: u64,
    /// Remind to rotate keys older than this many days. 0 = never.
    pub rotation_reminder_days: u32,
    /// Default `authorized_keys` options applied when rotating (can be overridden per server).
    pub default_authorized_options: Option<String>,
    /// Look for a new app version after unlocking. Older vaults lack this field: default on.
    #[serde(default = "default_true")]
    pub check_updates: bool,
    /// Install the folder-tracking block (`~/.bashrc`) on a server when connecting, unless it is
    /// already there or the user removed it from that server. Older vaults: default on.
    #[serde(default = "default_true")]
    pub auto_cwd_tracking: bool,
    /// When connecting, create `~/.vimrc` on a server whose `vi` runs in Vi-compatible mode
    /// (only if no vim config exists). Older vaults: default on.
    #[serde(default = "default_true")]
    pub auto_fix_vi: bool,
    /// Delete a retired key this many days after it was retired. 0 = keep until deleted by hand
    /// (the default: deleting is permanent, so it must be chosen).
    #[serde(default)]
    pub retired_key_days: u32,
    /// The AI helper (the user's own Claude Code) is switched on. Off until the user has read what
    /// is sent and agreed.
    #[serde(default)]
    pub ai_enabled: bool,
    /// Model name passed to Claude Code (`sonnet`, `opus`, …). Empty = Claude Code's own default.
    #[serde(default)]
    pub ai_model: String,
    /// Keep conversations (in this encrypted vault). Older vaults: on.
    #[serde(default = "default_true")]
    pub ai_save_history: bool,
    /// Version of the "turn Claude Code on" notice the user approved. 0 = never; the notice is
    /// shown again when the app's current version is newer (its text changed).
    #[serde(default)]
    pub ai_ack_enable: u32,
    /// Same for the "let Claude Code ask to run commands" notice. Approving it never switches the
    /// feature on by itself: the per-server checkbox still starts off in every session.
    #[serde(default)]
    pub ai_ack_exec: u32,
    /// Delete session recordings older than this many days. 0 = keep until deleted by hand (or the
    /// size limit). Older vaults: 90.
    #[serde(default = "default_log_days")]
    pub session_log_days: u32,
    /// Terminal look (font size in pt, font family list — empty = built-in list, colour theme, cursor
    /// shape, lines kept for scrolling back). Older vaults: the values the app always used.
    #[serde(default = "default_font_size")]
    pub term_font_size: u16,
    #[serde(default)]
    pub term_font: String,
    #[serde(default = "default_theme")]
    pub term_theme: String,
    #[serde(default = "default_cursor")]
    pub term_cursor: String,
    #[serde(default = "default_scrollback")]
    pub term_scrollback: u32,
    /// Closed-network mode: nothing that needs the internet (this app's update check, installing or updating
    /// packages on a server, the AI helper) is offered, and the security report leaves those items out.
    #[serde(default)]
    pub airgap: bool,
    /// 🛡 취약점: ask the public vulnerability database (api.osv.dev) about the packages of a server. Off until the
    /// user turns it on (and confirms what is sent); never works in closed-network mode.
    #[serde(default)]
    pub vuln_check: bool,
}

fn default_font_size() -> u16 {
    14
}

fn default_theme() -> String {
    "dark".into()
}

fn default_cursor() -> String {
    "block".into()
}

fn default_scrollback() -> u32 {
    20_000
}

fn default_true() -> bool {
    true
}

fn default_log_days() -> u32 {
    90
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_secs: 300,
            rotation_reminder_days: 90,
            default_authorized_options: None,
            check_updates: true,
            airgap: false,
            vuln_check: false,
            auto_cwd_tracking: true,
            auto_fix_vi: true,
            retired_key_days: 0,
            ai_enabled: false,
            ai_model: String::new(),
            ai_save_history: true,
            ai_ack_enable: 0,
            ai_ack_exec: 0,
            session_log_days: 90,
            term_font_size: default_font_size(),
            term_font: String::new(),
            term_theme: default_theme(),
            term_cursor: default_cursor(),
            term_scrollback: default_scrollback(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default)]
    pub servers: Vec<Server>,
    #[serde(default)]
    pub keys: Vec<KeyEntry>,
    #[serde(default)]
    pub settings: Settings,
    /// `sudo` passwords the user chose to keep, by server id (encrypted with the rest of the vault,
    /// never sent to the UI).
    #[serde(default)]
    pub sudo: std::collections::HashMap<String, Secret>,
    /// Root passwords the user chose to keep, by server id: given only where `sudo` asks for root's password
    /// (openSUSE, SLES). Never sent to the UI.
    #[serde(default)]
    pub root: std::collections::HashMap<String, Secret>,
    /// Accounts the user registered per server (id → accounts), with their passwords. Encrypted with the vault,
    /// never sent to the UI as a value.
    #[serde(default)]
    pub accounts: std::collections::HashMap<String, Vec<ManagedAccount>>,
    /// What the app changed on servers (firewall, sshd settings), newest last. Kept in the vault so
    /// it is encrypted and stays on this PC. Capped at [`HISTORY_MAX`] entries.
    #[serde(default)]
    pub history: Vec<ChangeRecord>,
    /// Conversations with the AI helper, oldest first. Encrypted with the rest of the vault.
    #[serde(default)]
    pub chats: Vec<Chat>,
    /// What the user said about security report findings (fixed, false alarm, risk accepted).
    #[serde(default)]
    pub report_notes: Vec<ReportNote>,
    /// Results of 🛡 취약점 checks, oldest first (a few per server).
    #[serde(default)]
    pub vuln_reports: Vec<crate::vuln::VulnReport>,
    /// The user's own command snippets (커스텀 명령어), in the order shown.
    #[serde(default)]
    pub commands: Vec<crate::commands::CustomCommand>,
    /// Switches and routers reached through a serial port (콘솔 장비). Never touched by anything that uses SSH.
    #[serde(default)]
    pub consoles: Vec<crate::console::Console>,
    /// 원격 데스크톱: Windows machines opened with the system's `mstsc` (the password is kept here, encrypted with the rest). Never touched by anything that uses SSH.
    #[serde(default)]
    pub rdp: Vec<crate::rdp::RdpHost>,
    /// 구성도: the user's own picture of the network (blocks, cables, notes).
    #[serde(default)]
    pub diagram: crate::diagram::Diagram,
    /// 샌드박스: throw-away Linux systems on this PC. Each owns a server entry and a key; none of the three is ever part of a backup.
    #[serde(default)]
    pub sandboxes: Vec<crate::sandbox::Sandbox>,
    /// When the user last made a backup file (unix seconds; 0 = never). Only for the "vault status" reminder.
    #[serde(default)]
    pub last_backup_at: u64,
    /// The key that opens this PC's organization file (organization feature): the vault is what protects it,
    /// so opening the vault opens the organization too. Never part of a backup's vault data (the backup
    /// carries it separately, see `backup::OrgBlob`) and never sent to the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_key: Option<Secret>,
}

/// Most report notes kept; the oldest go first.
pub const REPORT_NOTES_MAX: usize = 500;
/// Longest reason kept (characters).
pub const REPORT_REASON_MAX: usize = 500;

/// The user's verdict on one finding of a security report, matched by section and exact title.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportNote {
    pub server_id: String,
    pub section: String,
    pub title: String,
    /// `fixed` (조치 완료), `false_positive` (오탐) or `accepted` (위험 감수).
    pub status: String,
    pub reason: String,
    /// Unix seconds.
    pub at: u64,
}

/// Most conversations kept; the least recently used go first.
pub const CHATS_MAX: usize = 100;
/// Most messages kept in one conversation; the oldest go first.
pub const CHAT_MESSAGES_MAX: usize = 200;
/// Longest text of one message kept (characters).
pub const CHAT_TEXT_MAX: usize = 60_000;

/// One conversation with the AI helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chat {
    pub id: String,
    pub title: String,
    /// Unix seconds.
    pub created: u64,
    pub updated: u64,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    /// `user` or `assistant`.
    pub role: String,
    pub text: String,
    pub at: u64,
    /// Titles of what was attached to this question (the attached text itself is not kept).
    #[serde(default)]
    pub attachments: Vec<String>,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    /// Empty for an ordinary message; `exec` for the results of commands run on a server (sent
    /// back to the AI as data).
    #[serde(default)]
    pub kind: String,
}

/// Most entries kept in [`VaultData::history`]; the oldest go first.
pub const HISTORY_MAX: usize = 1000;

/// One change the app made (or tried to make) on a server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeRecord {
    /// Unix seconds.
    pub at: u64,
    pub server_id: String,
    /// The name at that time (the server may be renamed or removed later).
    pub server_name: String,
    /// `firewall` or `sshd`.
    pub kind: String,
    /// What was asked for, in words ("허용 443/tcp (모든 곳)").
    pub summary: String,
    /// `applied`, `rolled_back`, `auto_restore_pending`, `not_applied` or `error`.
    pub outcome: String,
    /// The explanation shown to the user.
    pub detail: String,
    /// What the settings were before an applied sshd change (name, old value): handing these back to
    /// `sshd_set` undoes it. `None` for everything that cannot be undone that way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revert: Option<Vec<(String, String)>>,
}

impl VaultData {
    /// Insert or replace the note on one finding (`None`: remove it).
    pub fn set_report_note(&mut self, server_id: &str, section: &str, title: &str, status_reason: Option<(&str, &str)>, at: u64) -> Result<()> {
        // a Linux server, or a Windows entry (its report has marks too)
        if self.rdp_host(server_id).is_none() {
            self.server(server_id)?;
        }
        self.report_notes.retain(|n| !(n.server_id == server_id && n.section == section && n.title == title));
        if let Some((status, reason)) = status_reason {
            if !matches!(status, "fixed" | "false_positive" | "accepted") {
                return Err(Error::Invalid(format!("unknown report note status {status}")));
            }
            let clean = |t: &str, n: usize| t.chars().filter(|c| !c.is_control() || *c == '\n').take(n).collect::<String>();
            self.report_notes.push(ReportNote { server_id: server_id.to_string(), section: clean(section, 40), title: clean(title, 300), status: status.to_string(), reason: clean(reason.trim(), REPORT_REASON_MAX), at });
            if self.report_notes.len() > REPORT_NOTES_MAX {
                let extra = self.report_notes.len() - REPORT_NOTES_MAX;
                self.report_notes.drain(..extra);
            }
        }
        Ok(())
    }

    /// Insert or replace a conversation, trimming it and the list to their limits.
    pub fn save_chat(&mut self, mut chat: Chat) {
        chat.title = chat.title.chars().filter(|c| !c.is_control()).take(80).collect();
        if chat.messages.len() > CHAT_MESSAGES_MAX {
            let extra = chat.messages.len() - CHAT_MESSAGES_MAX;
            chat.messages.drain(..extra);
        }
        for m in &mut chat.messages {
            if m.text.chars().count() > CHAT_TEXT_MAX {
                m.text = m.text.chars().take(CHAT_TEXT_MAX).collect();
            }
            m.role = if m.role == "assistant" { "assistant".into() } else { "user".into() };
            m.kind = if m.kind == "exec" { "exec".into() } else { String::new() };
            m.attachments.truncate(10);
        }
        match self.chats.iter_mut().find(|c| c.id == chat.id) {
            Some(c) => *c = chat,
            None => self.chats.push(chat),
        }
        if self.chats.len() > CHATS_MAX {
            self.chats.sort_by_key(|c| std::cmp::Reverse(c.updated));
            self.chats.truncate(CHATS_MAX);
            self.chats.sort_by_key(|c| c.created);
        }
    }

    /// Add a record and drop the oldest ones beyond [`HISTORY_MAX`].
    pub fn push_history(&mut self, rec: ChangeRecord) {
        self.history.push(rec);
        if self.history.len() > HISTORY_MAX {
            let extra = self.history.len() - HISTORY_MAX;
            self.history.drain(..extra);
        }
    }
}

/// Host names are passed to `ssh`; reject anything that could be parsed as an option.
pub(crate) fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

pub(crate) fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('-')
        && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// `authorized_keys` options must stay on one line and cannot smuggle extra fields.
pub fn validate_authorized_options(o: &str) -> Result<()> {
    if o.is_empty() || o.chars().any(|c| c == '\n' || c == '\r' || c == '\0') || o.trim() != o {
        return Err(Error::Invalid("authorized options must be a single trimmed line".into()));
    }
    // Options are comma separated; an unquoted space would start the key-type field.
    let mut in_quotes = false;
    for c in o.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                return Err(Error::Invalid("unquoted whitespace in authorized options".into()))
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err(Error::Invalid("unbalanced quote in authorized options".into()));
    }
    Ok(())
}

impl VaultData {
    pub fn key(&self, id: &str) -> Result<&KeyEntry> {
        self.keys.iter().find(|k| k.id == id).ok_or_else(|| Error::NotFound(format!("key {id}")))
    }

    pub fn server(&self, id: &str) -> Result<&Server> {
        self.servers.iter().find(|s| s.id == id).ok_or_else(|| Error::NotFound(format!("server {id}")))
    }

    pub fn server_mut(&mut self, id: &str) -> Result<&mut Server> {
        self.servers
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| Error::NotFound(format!("server {id}")))
    }

    pub fn add_key(&mut self, key: KeyEntry) -> String {
        let id = key.id.clone();
        self.keys.push(key);
        id
    }

    pub fn add_server(&mut self, new: NewServer) -> Result<String> {
        if new.name.trim().is_empty() {
            return Err(Error::Invalid("server name is empty".into()));
        }
        if !valid_host(&new.host) {
            return Err(Error::Invalid(format!("invalid host: {}", new.host)));
        }
        if !valid_user(&new.user) {
            return Err(Error::Invalid(format!("invalid user: {}", new.user)));
        }
        if new.port == 0 {
            return Err(Error::Invalid("port must be 1-65535".into()));
        }
        if let Some(o) = &new.authorized_options {
            validate_authorized_options(o)?;
        }
        if !self.key(&new.key_id)?.is_active() {
            return Err(Error::Invalid("cannot use a retired key".into()));
        }
        let id = new_id();
        self.servers.push(Server {
            id: id.clone(),
            name: new.name.trim().to_string(),
            host: new.host,
            port: new.port,
            user: new.user,
            key_id: new.key_id,
            tags: new.tags,
            host_key_fingerprint: None,
            authorized_options: new.authorized_options,
            stale_key_ids: vec![],
            note: String::new(),
            auto_tracking_off: false,
            vi_hint_off: false,
            via: None,
            jump_only: false,
            forwards: vec![],
            session_log: false,
            color: String::new(),
            custom_logs: vec![],
            import_error: String::new(),
            ask_login: false,
        });
        Ok(id)
    }

    /// A server without a stored account ("계정 없이 연결"): only a name and where it is.
    pub fn add_ask_login_server(&mut self, name: &str, host: &str, port: u16, tags: Vec<String>) -> Result<String> {
        if name.trim().is_empty() {
            return Err(Error::Invalid("server name is empty".into()));
        }
        if !valid_host(host) {
            return Err(Error::Invalid(format!("invalid host: {host}")));
        }
        if port == 0 {
            return Err(Error::Invalid("port must be 1-65535".into()));
        }
        let id = new_id();
        self.servers.push(Server {
            id: id.clone(),
            name: name.trim().to_string(),
            host: host.to_string(),
            port,
            user: String::new(),
            key_id: String::new(),
            tags,
            host_key_fingerprint: None,
            authorized_options: None,
            stale_key_ids: vec![],
            note: String::new(),
            auto_tracking_off: true,
            vi_hint_off: true,
            via: None,
            jump_only: false,
            forwards: vec![],
            session_log: false,
            color: String::new(),
            custom_logs: vec![],
            import_error: String::new(),
            ask_login: true,
        });
        Ok(id)
    }

    /// The jump hosts to pass through to reach `server_id`, first one to connect to first.
    /// Empty = direct. Fails on a dangling reference, a loop or more than [`MAX_HOPS`] hops.
    pub fn route_for(&self, server_id: &str) -> Result<Vec<Hop>> {
        let mut hops = Vec::new();
        let mut seen = vec![server_id.to_string()];
        let mut cur = self.server(server_id)?;
        while let Some(via) = cur.via.as_deref() {
            if seen.iter().any(|s| s == via) {
                return Err(Error::Invalid(format!("jump hosts of {} form a loop", self.server(server_id)?.name)));
            }
            let hop = self
                .server(via)
                .map_err(|_| Error::Invalid(format!("jump host of {} no longer exists", cur.name)))?;
            if hops.len() >= MAX_HOPS {
                return Err(Error::Invalid(format!("{} needs more than {MAX_HOPS} jump hosts", self.server(server_id)?.name)));
            }
            hops.push(Hop { server: hop.clone(), key: self.key(&hop.key_id)?.clone() });
            seen.push(via.to_string());
            cur = hop;
        }
        hops.reverse();
        Ok(hops)
    }

    /// Set (or clear) a server's jump host. Rejected, and nothing changed, if any server's
    /// route would become invalid (unknown host, loop, too many hops).
    pub fn set_via(&mut self, id: &str, via: Option<String>) -> Result<()> {
        let via = via.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        if let Some(v) = &via {
            self.server(v).map_err(|_| Error::Invalid("the chosen jump host does not exist".into()))?;
        }
        let old = std::mem::replace(&mut self.server_mut(id)?.via, via);
        let checked = self.servers.iter().try_for_each(|s| self.route_for(&s.id).map(|_| ()));
        if checked.is_err() {
            self.server_mut(id)?.via = old;
        }
        checked
    }

    /// Keep a new vulnerability report: a few per server and a bounded number in all, the oldest go first.
    pub fn add_vuln_report(&mut self, mut r: crate::vuln::VulnReport) {
        if r.findings.len() > crate::vuln::FINDINGS_MAX {
            r.findings.truncate(crate::vuln::FINDINGS_MAX);
            r.cut = true;
        }
        let sid = r.server_id.clone();
        self.vuln_reports.push(r);
        let mine = self.vuln_reports.iter().filter(|x| x.server_id == sid).count();
        for _ in crate::vuln::REPORTS_PER_SERVER..mine {
            if let Some(i) = self.vuln_reports.iter().position(|x| x.server_id == sid) {
                self.vuln_reports.remove(i);
            }
        }
        while self.vuln_reports.len() > crate::vuln::REPORTS_MAX {
            self.vuln_reports.remove(0);
        }
    }

    pub fn remove_server(&mut self, id: &str) -> Result<()> {
        if let Some(user) = self.servers.iter().find(|s| s.via.as_deref() == Some(id)) {
            return Err(Error::Invalid(format!("{} is the jump host of {}; change that first", self.server(id).map(|s| s.name.as_str()).unwrap_or(id), user.name)));
        }
        let before = self.servers.len();
        self.servers.retain(|s| s.id != id);
        if self.servers.len() == before {
            return Err(Error::NotFound(format!("server {id}")));
        }
        self.sudo.remove(id);
        self.root.remove(id);
        self.accounts.remove(id);
        self.report_notes.retain(|n| n.server_id != id);
        self.vuln_reports.retain(|r| r.server_id != id);
        Ok(())
    }

    /// Retired keys whose keep period (`retired_key_days`) is over. A key that a server still uses
    /// or still has authorized is never listed, same rule as a manual delete.
    pub fn expired_retired_keys(&self, now: u64) -> Vec<String> {
        let days = self.settings.retired_key_days as u64;
        if days == 0 {
            return vec![];
        }
        self.keys
            .iter()
            .filter(|k| matches!(k.retired_at, Some(at) if now.saturating_sub(at) >= days * 86_400))
            .filter(|k| !self.servers.iter().any(|s| s.key_id == k.id || s.stale_key_ids.contains(&k.id)))
            .filter(|k| !self.account_uses_key(&k.id))
            .map(|k| k.id.clone())
            .collect()
    }

    /// Keys older than the configured reminder threshold that are still in use.
    pub fn keys_due_for_rotation(&self, now: u64) -> Vec<&KeyEntry> {
        let days = self.settings.rotation_reminder_days as u64;
        if days == 0 {
            return vec![];
        }
        self.keys
            .iter()
            .filter(|k| k.is_active() && k.is_key() && now.saturating_sub(k.created_at) > days * 86_400)
            .filter(|k| self.servers.iter().any(|s| s.key_id == k.id) || self.account_uses_key(&k.id))
            .collect()
    }

    /// Does a registered account log in with this key?
    pub fn account_uses_key(&self, key_id: &str) -> bool {
        self.accounts.values().flatten().any(|a| a.key_id.as_deref() == Some(key_id))
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn terminal_look_settings_have_old_defaults_and_stay_in_range() {
        // an older vault holds none of the new fields
        let old: Settings = serde_json::from_str(r#"{"auto_lock_secs":300,"rotation_reminder_days":90,"default_authorized_options":null}"#).unwrap();
        assert_eq!((old.term_font_size, old.term_theme.as_str(), old.term_cursor.as_str(), old.term_scrollback), (14, "dark", "block", 20_000));
        assert!(old.term_font.is_empty());
        let mut s = Settings { term_font_size: 400, term_scrollback: 5, term_theme: "nope".into(), term_cursor: "x".into(), term_font: "  Fira Code, \"Cascadia Mono\"; } body{x:y}  ".into(), ..Settings::default() };
        clean_term_settings(&mut s);
        assert_eq!((s.term_font_size, s.term_scrollback, s.term_theme.as_str(), s.term_cursor.as_str()), (32, 1_000, "dark", "block"));
        assert_eq!(s.term_font, "Fira Code, \"Cascadia Mono\"  bodyxy", "braces, semicolons and colons are dropped");
        s.term_font = "a".repeat(500);
        clean_term_settings(&mut s);
        assert_eq!(s.term_font.len(), 120);
    }

    #[test]
    fn server_colours_are_only_known_names() {
        assert_eq!(clean_color(" RED "), "red");
        assert_eq!(clean_color("none"), "none");
        assert_eq!(clean_color(""), "");
        assert_eq!(clean_color("#ff0000"), "", "anything else falls back to automatic");
        assert_eq!(clean_color("red; x"), "");
    }
    use super::*;

    #[test]
    fn only_vault_keys_are_due_for_rotation_not_passwords_or_certificates() {
        use crate::keys::{generate_key, new_password_entry};
        let mut d = VaultData::default();
        d.settings.rotation_reminder_days = 1;
        let key = d.add_key(generate_key("k", 1).unwrap());
        let pw = d.add_key(new_password_entry("p", "pw", 1).unwrap());
        let mut cert = generate_key("c", 1).unwrap();
        cert.kind = CredKind::Cert;
        cert.certificate = Some("ssh-ed25519-cert-v01@openssh.com AAAA".into());
        let cert = d.add_key(cert);
        for k in [&key, &pw, &cert] {
            d.add_server(NewServer { name: format!("s-{k}"), host: "h".into(), port: 22, user: "u".into(), key_id: k.clone(), tags: vec![], authorized_options: None }).unwrap();
        }
        let due: Vec<&str> = d.keys_due_for_rotation(10 * 86_400).iter().map(|k| k.id.as_str()).collect();
        assert_eq!(due, [key.as_str()]);
    }

    #[test]
    fn vuln_reports_are_capped_per_server_and_go_with_their_server() {
        use crate::vuln::{VulnReport, REPORTS_PER_SERVER};
        let mk = |sid: &str, at: u64| VulnReport { id: format!("{sid}{at}"), server_id: sid.into(), server_name: "n".into(), at, os: "Ubuntu 22.04".into(), installed: 1, asked: 1, findings: vec![], cut: false };
        let mut d = VaultData::default();
        for at in 0..(REPORTS_PER_SERVER as u64 + 3) {
            d.add_vuln_report(mk("a", at));
        }
        d.add_vuln_report(mk("b", 1));
        assert_eq!(d.vuln_reports.iter().filter(|r| r.server_id == "a").count(), REPORTS_PER_SERVER);
        assert_eq!(d.vuln_reports.iter().filter(|r| r.server_id == "a").map(|r| r.at).min(), Some(3), "the oldest went first");
        assert!(!VaultData::default().settings.vuln_check, "the check is off until the user turns it on");
        let old: VaultData = serde_json::from_str("{}").unwrap();
        assert!(old.vuln_reports.is_empty() && !old.settings.vuln_check, "an older vault has none");
    }

    #[test]
    fn report_notes_replace_validate_and_go_with_their_server() {
        use crate::keys::generate_key;
        let mut d = VaultData::default();
        let k = d.add_key(generate_key("k", 1).unwrap());
        let srv = d.add_server(NewServer { name: "s".into(), host: "h".into(), port: 22, user: "u".into(), key_id: k, tags: vec![], authorized_options: None }).unwrap();
        d.set_report_note(&srv, "accounts", "확인이 필요한 계정이 있습니다: postgres", Some(("false_positive", "  패키지 계정\u{7}  ")), 10).unwrap();
        d.set_report_note(&srv, "accounts", "확인이 필요한 계정이 있습니다: postgres", Some(("accepted", "알고 둠")), 20).unwrap();
        assert_eq!(d.report_notes.len(), 1, "one note per finding");
        assert_eq!((d.report_notes[0].status.as_str(), d.report_notes[0].reason.as_str(), d.report_notes[0].at), ("accepted", "알고 둠", 20));
        assert!(d.set_report_note(&srv, "x", "y", Some(("whatever", "")), 1).is_err());
        assert!(d.set_report_note("nope", "x", "y", Some(("fixed", "")), 1).is_err());
        d.set_report_note(&srv, "ssh", "root", Some(("fixed", &"가".repeat(900))), 1).unwrap();
        assert_eq!(d.report_notes[1].reason.chars().count(), REPORT_REASON_MAX);
        d.set_report_note(&srv, "ssh", "root", None, 1).unwrap();
        assert_eq!(d.report_notes.len(), 1);
        let old: VaultData = serde_json::from_str("{}").unwrap();
        assert!(old.report_notes.is_empty(), "an older vault has none");
        d.remove_server(&srv).unwrap();
        assert!(d.report_notes.is_empty(), "notes go with their server");
    }

    #[test]
    fn settings_from_an_older_vault_get_defaults_for_new_fields() {
        let old = r#"{"auto_lock_secs":60,"rotation_reminder_days":30,"default_authorized_options":null}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.auto_lock_secs, 60);
        assert!(s.check_updates, "new field must default to on");
        assert!(s.auto_cwd_tracking, "new field must default to on");
        assert!(s.auto_fix_vi, "new field must default to on");
        assert_eq!(s.retired_key_days, 0, "deleting keys by itself must be opt-in");
    }

    #[test]
    fn retired_keys_expire_only_when_chosen_and_unused() {
        use crate::keys::generate_key;
        let mut d = VaultData::default();
        let old = d.add_key(generate_key("old", 1).unwrap());
        let fresh = d.add_key(generate_key("fresh", 1).unwrap());
        let held = d.add_key(generate_key("held", 1).unwrap());
        let live = d.add_key(generate_key("live", 1).unwrap());
        let day = 86_400;
        for (id, at) in [(&old, 1_000), (&fresh, 1_000 + 29 * day), (&held, 1_000)] {
            d.keys.iter_mut().find(|k| &k.id == id).unwrap().retired_at = Some(at);
        }
        let srv = d.add_server(NewServer { name: "s".into(), host: "h".into(), port: 22, user: "u".into(), key_id: live.clone(), tags: vec![], authorized_options: None }).unwrap();
        d.servers.iter_mut().find(|s| s.id == srv).unwrap().stale_key_ids.push(held.clone());
        let now = 1_000 + 30 * day;
        assert!(d.expired_retired_keys(now).is_empty(), "0 days = never");
        d.settings.retired_key_days = 30;
        assert_eq!(d.expired_retired_keys(now), vec![old.clone()], "only the old, unused, retired key");
        assert!(d.expired_retired_keys(now - 1).is_empty(), "not a second early");
    }

    #[test]
    fn conversations_are_limited_and_older_vaults_have_none() {
        let mut d = VaultData::default();
        assert!(d.chats.is_empty() && !d.settings.ai_enabled && d.settings.ai_save_history, "the helper is off until chosen");
        let old: VaultData = serde_json::from_str(r#"{"servers":[],"keys":[]}"#).unwrap();
        assert!(old.chats.is_empty());
        let old_settings: Settings = serde_json::from_str(r#"{"auto_lock_secs":1,"rotation_reminder_days":1,"default_authorized_options":null}"#).unwrap();
        assert!(!old_settings.ai_enabled && old_settings.ai_save_history && old_settings.ai_model.is_empty());
        assert!(old_settings.ai_ack_enable == 0 && old_settings.ai_ack_exec == 0, "older vaults have approved no notice yet");
        let msg = |i: u64, role: &str| ChatMessage { role: role.into(), text: "x".repeat(if i == 0 { CHAT_TEXT_MAX + 5 } else { 1 }), at: i, attachments: vec!["a".into(); 20], input_tokens: 0, output_tokens: 0, kind: String::new() };
        let chat = Chat { id: "c1".into(), title: "t\nitle".into(), created: 1, updated: 1, messages: (0..CHAT_MESSAGES_MAX as u64 + 3).map(|i| msg(i, if i % 2 == 0 { "user" } else { "robot" })).collect() };
        d.save_chat(chat.clone());
        assert_eq!(d.chats[0].messages.len(), CHAT_MESSAGES_MAX, "the oldest messages go first");
        assert_eq!(d.chats[0].messages[0].at, 3);
        assert_eq!(d.chats[0].title, "title");
        assert!(d.chats[0].messages.iter().all(|m| m.role == "user" || m.role == "assistant") && d.chats[0].messages[0].attachments.len() == 10);
        let mut again = chat;
        again.title = "new".into();
        d.save_chat(again);
        assert_eq!(d.chats.len(), 1, "same id: replaced");
        for i in 0..CHATS_MAX as u64 + 5 {
            d.save_chat(Chat { id: format!("n{i}"), title: String::new(), created: 10 + i, updated: 10 + i, messages: vec![] });
        }
        assert_eq!(d.chats.len(), CHATS_MAX);
        assert!(!d.chats.iter().any(|c| c.id == "c1"), "the least recently used conversation went");
        assert!(d.chats.iter().any(|c| c.id == format!("n{}", CHATS_MAX + 4)));
    }

    #[test]
    fn history_is_capped_and_older_vaults_have_none() {
        let d: VaultData = serde_json::from_str(r#"{"servers":[],"keys":[]}"#).unwrap();
        assert!(d.history.is_empty());
        let mut d = VaultData::default();
        for i in 0..(HISTORY_MAX as u64 + 5) {
            d.push_history(ChangeRecord { at: i, server_id: "s".into(), server_name: "n".into(), kind: "firewall".into(), summary: String::new(), outcome: "applied".into(), detail: String::new(), revert: None });
        }
        assert_eq!(d.history.len(), HISTORY_MAX);
        assert_eq!(d.history[0].at, 5, "the oldest went first");
    }

    #[test]
    fn servers_from_an_older_vault_do_not_opt_out_of_tracking() {
        let old = r#"{"id":"a","name":"n","host":"h","port":22,"user":"u","key_id":"k"}"#;
        let s: Server = serde_json::from_str(old).unwrap();
        assert!(!s.auto_tracking_off);
        assert!(!s.vi_hint_off, "older vaults must still show the hint");
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use crate::keys::generate_key;

    fn data(names: &[&str]) -> VaultData {
        let mut d = VaultData::default();
        let k = d.add_key(generate_key("k", 1).unwrap());
        for n in names {
            d.add_server(NewServer { name: (*n).into(), host: format!("{n}.lan"), port: 22, user: "u".into(), key_id: k.clone(), tags: vec![], authorized_options: None }).unwrap();
        }
        d
    }
    fn id(d: &VaultData, name: &str) -> String {
        d.servers.iter().find(|s| s.name == name).unwrap().id.clone()
    }

    #[test]
    fn direct_servers_have_no_route() {
        let d = data(&["a"]);
        assert!(d.route_for(&id(&d, "a")).unwrap().is_empty());
    }

    #[test]
    fn route_lists_hops_outermost_first() {
        let mut d = data(&["inner", "mid", "edge"]);
        let (inner, mid, edge) = (id(&d, "inner"), id(&d, "mid"), id(&d, "edge"));
        d.set_via(&inner, Some(mid.clone())).unwrap();
        d.set_via(&mid, Some(edge)).unwrap();
        let names: Vec<_> = d.route_for(&inner).unwrap().into_iter().map(|h| h.server.name).collect();
        assert_eq!(names, ["edge", "mid"]);
    }

    #[test]
    fn loops_self_reference_unknown_and_too_deep_are_rejected_without_change() {
        let mut d = data(&["a", "b", "c", "d", "e"]);
        let ids: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|n| id(&d, n)).collect();
        assert!(d.set_via(&ids[0], Some(ids[0].clone())).is_err(), "self");
        assert!(d.set_via(&ids[0], Some("nope".into())).is_err(), "unknown");
        d.set_via(&ids[0], Some(ids[1].clone())).unwrap();
        assert!(d.set_via(&ids[1], Some(ids[0].clone())).is_err(), "loop");
        assert_eq!(d.server(&ids[1]).unwrap().via, None, "rejected change must not stick");
        // a -> b -> c -> d is 3 hops (b, c, d): fine; adding e makes 4: too many.
        d.set_via(&ids[1], Some(ids[2].clone())).unwrap();
        d.set_via(&ids[2], Some(ids[3].clone())).unwrap();
        assert_eq!(d.route_for(&ids[0]).unwrap().len(), 3);
        assert!(d.set_via(&ids[3], Some(ids[4].clone())).is_err(), "would deepen a's route to 4");
        assert_eq!(d.server(&ids[3]).unwrap().via, None);
    }

    #[test]
    fn a_jump_host_in_use_cannot_be_removed() {
        let mut d = data(&["inner", "edge"]);
        let (inner, edge) = (id(&d, "inner"), id(&d, "edge"));
        d.set_via(&inner, Some(edge.clone())).unwrap();
        assert!(d.remove_server(&edge).is_err());
        d.set_via(&inner, None).unwrap();
        d.remove_server(&edge).unwrap();
    }

    #[test]
    fn servers_from_an_older_vault_are_direct() {
        let old = r#"{"id":"a","name":"n","host":"h","port":22,"user":"u","key_id":"k"}"#;
        assert_eq!(serde_json::from_str::<Server>(old).unwrap().via, None);
    }
}
