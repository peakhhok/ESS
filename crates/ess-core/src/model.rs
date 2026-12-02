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

pub fn new_id() -> String {
    data_encoding::HEXLOWER.encode(&crypto::random_bytes::<8>())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    pub id: String,
    pub label: String,
    pub algorithm: String,
    /// OpenSSH-format private key (unencrypted *inside* the encrypted vault).
    pub private_openssh: Secret,
    pub public_openssh: String,
    pub fingerprint: String,
    pub created_at: u64,
    /// Retired keys are kept for a grace period so a bad rotation can be rolled back.
    #[serde(default)]
    pub retired_at: Option<u64>,
}

impl KeyEntry {
    pub fn is_active(&self) -> bool {
        self.retired_at.is_none()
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
}

fn default_true() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_secs: 300,
            rotation_reminder_days: 90,
            default_authorized_options: None,
            check_updates: true,
            auto_cwd_tracking: true,
            auto_fix_vi: true,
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
}

/// Host names are passed to `ssh`; reject anything that could be parsed as an option.
fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

fn valid_user(u: &str) -> bool {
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
        });
        Ok(id)
    }

    pub fn remove_server(&mut self, id: &str) -> Result<()> {
        let before = self.servers.len();
        self.servers.retain(|s| s.id != id);
        if self.servers.len() == before {
            return Err(Error::NotFound(format!("server {id}")));
        }
        Ok(())
    }

    /// Keys older than the configured reminder threshold that are still in use.
    pub fn keys_due_for_rotation(&self, now: u64) -> Vec<&KeyEntry> {
        let days = self.settings.rotation_reminder_days as u64;
        if days == 0 {
            return vec![];
        }
        self.keys
            .iter()
            .filter(|k| k.is_active() && now.saturating_sub(k.created_at) > days * 86_400)
            .filter(|k| self.servers.iter().any(|s| s.key_id == k.id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_from_an_older_vault_get_defaults_for_new_fields() {
        let old = r#"{"auto_lock_secs":60,"rotation_reminder_days":30,"default_authorized_options":null}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.auto_lock_secs, 60);
        assert!(s.check_updates, "new field must default to on");
        assert!(s.auto_cwd_tracking, "new field must default to on");
        assert!(s.auto_fix_vi, "new field must default to on");
    }

    #[test]
    fn servers_from_an_older_vault_do_not_opt_out_of_tracking() {
        let old = r#"{"id":"a","name":"n","host":"h","port":22,"user":"u","key_id":"k"}"#;
        let s: Server = serde_json::from_str(old).unwrap();
        assert!(!s.auto_tracking_off);
        assert!(!s.vi_hint_off, "older vaults must still show the hint");
    }
}
