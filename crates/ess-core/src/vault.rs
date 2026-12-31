//! Encrypted vault file.
//!
//! Layout (JSON container, all binary fields base64):
//!
//! ```text
//! { magic, version, kdf{m_kib,t,p}, pw_salt, rec_salt,
//!   pw_wrap  = AEAD(KEK_password , DEK),
//!   rec_wrap = AEAD(KEK_recovery , DEK),
//!   body     = AEAD(DEK, JSON(VaultData)) }
//! ```
//!
//! A random data-encryption key (DEK) encrypts the body. The DEK is wrapped twice:
//! once by a key derived from the master password (Argon2id), once by the recovery
//! key. Changing the password only re-wraps the DEK; forgetting it is survivable
//! with the recovery key. Header fields are bound as AEAD associated data, so
//! tampering with version/KDF parameters makes decryption fail.

use crate::crypto::{self, derive_kek, KdfParams, RecoveryKey, Sealed, SecretKey, SALT_LEN};
use crate::error::{Error, Result};
use crate::model::VaultData;
use crate::newer::Newer;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &str = "ESS-VAULT";
pub const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Serialize, Deserialize)]
struct Meta {
    magic: String,
    version: u32,
    kdf: KdfParams,
    pw_salt: String,
    rec_salt: String,
    pw_wrap: Sealed,
    rec_wrap: Sealed,
}

#[derive(Serialize, Deserialize)]
struct FileRepr {
    #[serde(flatten)]
    meta: Meta,
    body: Sealed,
}

fn aad(meta_magic: &str, version: u32, kdf: &KdfParams, purpose: &str) -> Vec<u8> {
    format!("{meta_magic}|{version}|{}|{}|{}|{purpose}", kdf.m_kib, kdf.t, kdf.p).into_bytes()
}

fn dek_from(plain: Zeroizing<Vec<u8>>) -> Result<SecretKey> {
    if plain.len() != crypto::KEY_LEN {
        return Err(Error::Decrypt);
    }
    let mut k = Zeroizing::new([0u8; crypto::KEY_LEN]);
    k.copy_from_slice(&plain);
    Ok(k)
}

/// An unlocked vault. Dropping it wipes the data-encryption key and secrets.
pub struct Vault {
    dek: SecretKey,
    meta: Meta,
    pub data: VaultData,
    /// A workspace vault lives in memory only: it never reaches the disk and has no password to change.
    ephemeral: bool,
    /// Fields a newer version stored that this one does not have: written back on save (see [`crate::newer`]).
    newer: Option<Newer>,
}

impl Vault {
    /// An empty, throw-away vault for a member PC that signed in to the organization but never opened
    /// the personal vault. Random key, nothing stored; [`Vault::save`] does nothing for it, and it
    /// refuses to be exported or have its password changed.
    pub fn workspace() -> Result<Self> {
        let pw: [u8; 32] = crypto::random_bytes();
        let kdf = KdfParams { m_kib: 8, t: 1, p: 1 };
        let (mut v, _recovery) = Self::create_with_params(&B64.encode(pw), kdf)?;
        v.ephemeral = true;
        Ok(v)
    }

    /// True for a [`Vault::workspace`]: nothing in it is kept, and nothing sealed with its keys can be read later.
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// The key that seals session recordings: derived from the data key, so it changes only if the data
    /// key does (a password change keeps it, so old recordings stay readable). Lives in memory only.
    pub fn session_log_key(&self) -> SecretKey {
        crate::sesslog::derive_key(&self.dek)
    }

    /// The key that seals the ESS 로그 (what the user did): derived from the data key like the recordings' key.
    pub fn activity_log_key(&self) -> SecretKey {
        crate::activity::derive_key(&self.dek)
    }

    /// The key that seals the saved security reports (see [`crate::reportstore`]).
    pub fn report_store_key(&self) -> SecretKey {
        crate::reportstore::derive_key(&self.dek)
    }

    /// The key that seals the last 계정·권한 > 통합 scan (see [`crate::acctsnap`]).
    pub fn account_snapshot_key(&self) -> SecretKey {
        crate::acctsnap::derive_key(&self.dek)
    }

    /// Create a new empty vault. Returns it together with the one-time recovery key
    /// that the caller must show to the user.
    pub fn create(password: &str) -> Result<(Self, String)> {
        Self::create_with_params(password, KdfParams::default())
    }

    pub fn create_with_params(password: &str, kdf: KdfParams) -> Result<(Self, String)> {
        if password.is_empty() {
            return Err(Error::Invalid("master password is empty".into()));
        }
        let dek: SecretKey = Zeroizing::new(crypto::random_bytes());
        let pw_salt: [u8; SALT_LEN] = crypto::random_bytes();
        let rec_salt: [u8; SALT_LEN] = crypto::random_bytes();
        let recovery = RecoveryKey::generate();

        let kek_pw = derive_kek(password.as_bytes(), &pw_salt, &kdf)?;
        let kek_rec = recovery.kek(&rec_salt)?;
        let pw_wrap = crypto::seal(&kek_pw, &aad(MAGIC, FORMAT_VERSION, &kdf, "pw-wrap"), dek.as_slice())?;
        let rec_wrap = crypto::seal(&kek_rec, &aad(MAGIC, FORMAT_VERSION, &kdf, "rec-wrap"), dek.as_slice())?;

        let vault = Self {
            dek,
            meta: Meta {
                magic: MAGIC.into(),
                version: FORMAT_VERSION,
                kdf,
                pw_salt: B64.encode(pw_salt),
                rec_salt: B64.encode(rec_salt),
                pw_wrap,
                rec_wrap,
            },
            data: VaultData::default(),
            ephemeral: false,
            newer: None,
        };
        Ok((vault, recovery.to_display()))
    }

    fn parse(bytes: &[u8]) -> Result<FileRepr> {
        let f: FileRepr = serde_json::from_slice(bytes).map_err(|e| Error::Format(e.to_string()))?;
        if f.meta.magic != MAGIC {
            return Err(Error::Format("not an ESS vault".into()));
        }
        if f.meta.version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(f.meta.version));
        }
        f.meta.kdf.validate()?;
        Ok(f)
    }

    fn finish_open(file: FileRepr, dek: SecretKey) -> Result<Self> {
        let body_aad = aad(&file.meta.magic, file.meta.version, &file.meta.kdf, "body");
        let plain = crypto::open(&dek, &body_aad, &file.body)?;
        let data: VaultData = serde_json::from_slice(&plain).map_err(|e| Error::Format(format!("vault data unreadable (line {}, column {}, {:?})", e.line(), e.column(), e.classify())))?; // never the serde text: it can quote values
        // (what this version writes for what it read is only compared against, never kept unless there is a difference)
        let newer = match (serde_json::from_slice(&plain), serde_json::to_value(&data)) {
            (Ok(read), Ok(known)) => Newer::find(read, known),
            _ => None,
        };
        Ok(Self { dek, meta: file.meta, data, ephemeral: false, newer })
    }

    pub fn open(bytes: &[u8], password: &str) -> Result<Self> {
        let file = Self::parse(bytes)?;
        let salt = B64.decode(&file.meta.pw_salt).map_err(|_| Error::Decrypt)?;
        let kek = derive_kek(password.as_bytes(), &salt, &file.meta.kdf)?;
        let a = aad(&file.meta.magic, file.meta.version, &file.meta.kdf, "pw-wrap");
        let dek = dek_from(crypto::open(&kek, &a, &file.meta.pw_wrap)?)?;
        Self::finish_open(file, dek)
    }

    /// Open using the recovery key (e.g. forgotten password). Follow up with
    /// [`Vault::change_password`] and [`Vault::rotate_recovery_key`].
    pub fn open_with_recovery(bytes: &[u8], recovery_key: &str) -> Result<Self> {
        let file = Self::parse(bytes)?;
        let rk = RecoveryKey::parse(recovery_key)?;
        let salt = B64.decode(&file.meta.rec_salt).map_err(|_| Error::Decrypt)?;
        let kek = rk.kek(&salt)?;
        let a = aad(&file.meta.magic, file.meta.version, &file.meta.kdf, "rec-wrap");
        let dek = dek_from(crypto::open(&kek, &a, &file.meta.rec_wrap)?)?;
        Self::finish_open(file, dek)
    }

    /// Serialize and encrypt. A fresh nonce is used on every call.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.ephemeral {
            return Err(Error::Invalid("the temporary workspace is not saved".into()));
        }
        let plain = match &self.newer {
            None => crypto::json_zeroizing(&self.data)?,
            Some(newer) => {
                let mut now = serde_json::to_value(&self.data)?;
                newer.restore(&mut now);
                crypto::json_zeroizing(&now)?
            }
        };
        let body_aad = aad(&self.meta.magic, self.meta.version, &self.meta.kdf, "body");
        let body = crypto::seal(&self.dek, &body_aad, &plain)?;
        Ok(serde_json::to_vec_pretty(&FileRepr { meta: self.meta.clone(), body })?)
    }

    pub fn change_password(&mut self, new_password: &str) -> Result<()> {
        if self.ephemeral {
            return Err(Error::Invalid("the temporary workspace has no password".into()));
        }
        if new_password.is_empty() {
            return Err(Error::Invalid("master password is empty".into()));
        }
        let salt: [u8; SALT_LEN] = crypto::random_bytes();
        let kek = derive_kek(new_password.as_bytes(), &salt, &self.meta.kdf)?;
        let a = aad(&self.meta.magic, self.meta.version, &self.meta.kdf, "pw-wrap");
        self.meta.pw_wrap = crypto::seal(&kek, &a, self.dek.as_slice())?;
        self.meta.pw_salt = B64.encode(salt);
        Ok(())
    }

    /// Invalidate the old recovery key and return a new one (shown once).
    pub fn rotate_recovery_key(&mut self) -> Result<String> {
        if self.ephemeral {
            return Err(Error::Invalid("the temporary workspace has no recovery key".into()));
        }
        let salt: [u8; SALT_LEN] = crypto::random_bytes();
        let rk = RecoveryKey::generate();
        let a = aad(&self.meta.magic, self.meta.version, &self.meta.kdf, "rec-wrap");
        self.meta.rec_wrap = crypto::seal(&rk.kek(&salt)?, &a, self.dek.as_slice())?;
        self.meta.rec_salt = B64.encode(salt);
        Ok(rk.to_display())
    }

    /// Atomic save: write a temp file, fsync, keep the previous file as `.bak`, then rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        if self.ephemeral {
            return Ok(()); // nothing of a temporary workspace is ever written
        }
        let bytes = self.to_bytes()?;
        let tmp = path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        if path.exists() {
            std::fs::copy(path, path.with_extension("bak"))?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn load(path: &Path, password: &str) -> Result<Self> {
        Self::open(&std::fs::read(path)?, password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_key;
    use crate::model::NewServer;

    fn fast_vault(pw: &str) -> (Vault, String) {
        Vault::create_with_params(pw, KdfParams::insecure_fast_for_tests()).unwrap()
    }

    fn populate(v: &mut Vault) {
        let k = generate_key("main", 1_700_000_000).unwrap();
        let kid = v.data.add_key(k);
        v.data
            .add_server(NewServer {
                name: "web-1".into(),
                host: "10.0.0.5".into(),
                port: 22,
                user: "deploy".into(),
                key_id: kid,
                tags: vec!["web".into()],
                authorized_options: Some("from=\"10.0.0.0/16\"".into()),
            })
            .unwrap();
    }

    #[test]
    fn roundtrip_preserves_data() {
        let (mut v, _) = fast_vault("correct horse");
        populate(&mut v);
        let bytes = v.to_bytes().unwrap();
        let v2 = Vault::open(&bytes, "correct horse").unwrap();
        assert_eq!(v2.data.servers.len(), 1);
        assert_eq!(v2.data.keys.len(), 1);
        assert_eq!(
            v2.data.keys[0].private_openssh.expose(),
            v.data.keys[0].private_openssh.expose()
        );
    }

    #[test]
    fn file_never_contains_plaintext_secrets() {
        let (mut v, _) = fast_vault("pw");
        populate(&mut v);
        let text = String::from_utf8(v.to_bytes().unwrap()).unwrap();
        assert!(!text.contains("PRIVATE KEY"));
        assert!(!text.contains("web-1"));
        assert!(!text.contains("10.0.0.5"));
    }

    #[test]
    fn wrong_password_fails() {
        let (v, _) = fast_vault("right");
        let bytes = v.to_bytes().unwrap();
        assert!(matches!(Vault::open(&bytes, "wrong"), Err(Error::Decrypt)));
    }

    #[test]
    fn recovery_key_opens_and_password_can_be_reset() {
        let (mut v, rk) = fast_vault("old");
        populate(&mut v);
        let bytes = v.to_bytes().unwrap();

        let mut rec = Vault::open_with_recovery(&bytes, &rk).unwrap();
        assert_eq!(rec.data.servers.len(), 1);
        rec.change_password("new").unwrap();
        let new_rk = rec.rotate_recovery_key().unwrap();
        let bytes2 = rec.to_bytes().unwrap();

        assert!(Vault::open(&bytes2, "old").is_err());
        assert_eq!(Vault::open(&bytes2, "new").unwrap().data.servers.len(), 1);
        // the old recovery key is dead, the new one works
        assert!(Vault::open_with_recovery(&bytes2, &rk).is_err());
        assert!(Vault::open_with_recovery(&bytes2, &new_rk).is_ok());
    }

    #[test]
    fn wrong_recovery_key_fails() {
        let (v, _) = fast_vault("pw");
        let other = RecoveryKey::generate().to_display();
        assert!(Vault::open_with_recovery(&v.to_bytes().unwrap(), &other).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let (mut v, _) = fast_vault("pw");
        populate(&mut v);
        let bytes = v.to_bytes().unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        // change a KDF parameter (bound as AAD / changes derived key)
        let mut j = json.clone();
        j["kdf"]["t"] = serde_json::json!(2);
        assert!(Vault::open(&serde_json::to_vec(&j).unwrap(), "pw").is_err());

        // flip a ciphertext byte in the body
        let ct = json["body"]["ct"].as_str().unwrap().to_string();
        let mut raw = B64.decode(ct).unwrap();
        raw[3] ^= 0x80;
        json["body"]["ct"] = serde_json::json!(B64.encode(raw));
        assert!(Vault::open(&serde_json::to_vec(&json).unwrap(), "pw").is_err());
    }

    #[test]
    fn rejects_garbage_and_future_versions() {
        assert!(matches!(Vault::open(b"not json", "x"), Err(Error::Format(_))));
        let (v, _) = fast_vault("pw");
        let mut j: serde_json::Value = serde_json::from_slice(&v.to_bytes().unwrap()).unwrap();
        j["version"] = serde_json::json!(99);
        assert!(matches!(
            Vault::open(&serde_json::to_vec(&j).unwrap(), "pw"),
            Err(Error::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn each_save_uses_a_fresh_nonce() {
        let (v, _) = fast_vault("pw");
        let a: serde_json::Value = serde_json::from_slice(&v.to_bytes().unwrap()).unwrap();
        let b: serde_json::Value = serde_json::from_slice(&v.to_bytes().unwrap()).unwrap();
        assert_ne!(a["body"]["nonce"], b["body"]["nonce"]);
    }

    #[test]
    fn atomic_save_keeps_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.ess");
        let (mut v, _) = fast_vault("pw");
        v.save(&path).unwrap();
        populate(&mut v);
        v.save(&path).unwrap();
        assert!(path.with_extension("bak").exists());
        assert!(!path.with_extension("tmp").exists());
        assert_eq!(Vault::load(&path, "pw").unwrap().data.servers.len(), 1);
        // backup still holds the previous (empty) state and is itself a valid vault
        let bak = std::fs::read(path.with_extension("bak")).unwrap();
        assert_eq!(Vault::open(&bak, "pw").unwrap().data.servers.len(), 0);
    }

    #[test]
    fn a_workspace_vault_is_never_written_or_exported() {
        let mut w = Vault::workspace().unwrap();
        assert!(w.is_ephemeral());
        let dir = std::env::temp_dir().join(format!("ess-ws-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("v.ess");
        w.save(&p).unwrap();
        assert!(!p.exists(), "a workspace vault must not create a file");
        assert!(w.to_bytes().is_err());
        assert!(w.change_password("x").is_err());
        assert!(w.rotate_recovery_key().is_err());
        // two workspaces never share keys
        let w2 = Vault::workspace().unwrap();
        assert_ne!(w.session_log_key().as_slice(), w2.session_log_key().as_slice());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_password_rejected() {
        assert!(Vault::create_with_params("", KdfParams::insecure_fast_for_tests()).is_err());
    }

    /// A vault saved by a newer version keeps what this one does not know, through changes and saves.
    #[test]
    fn what_a_newer_version_stored_survives_saving_here() {
        let (mut v, _) = Vault::create_with_params("a-long-password", KdfParams::insecure_fast_for_tests()).unwrap();
        for name in ["one", "two"] {
            v.data.add_ask_login_server(name, "10.0.0.1", 22, vec![]).unwrap();
        }
        let line = |at| crate::model::ChangeRecord { at, server_id: "s".into(), server_name: "s".into(), kind: "sshd".into(), summary: "x".into(), outcome: "applied".into(), detail: String::new(), revert: None };
        v.data.history = vec![line(1), line(2)];
        // write it the way a newer version would: extra fields at the top, in the settings, on servers and on a history line
        let mut newer = serde_json::to_value(&v.data).unwrap();
        newer["snippets"] = serde_json::json!([{"id": "n1"}]);
        newer["settings"]["density"] = "compact".into();
        newer["servers"][0]["icon"] = "db".into();
        newer["servers"][1]["icon"] = "web".into();
        newer["history"][1]["by"] = "kim".into();
        v.data = VaultData::default();
        let body_aad = aad(&v.meta.magic, v.meta.version, &v.meta.kdf, "body");
        let body = crypto::seal(&v.dek, &body_aad, &serde_json::to_vec(&newer).unwrap()).unwrap();
        let file = serde_json::to_vec(&FileRepr { meta: v.meta.clone(), body }).unwrap();

        let mut here = Vault::open(&file, "a-long-password").unwrap();
        here.data.servers.remove(0); // removed here: its extra field must not bring it back
        here.data.servers[0].name = "renamed".into();
        here.data.history.push(line(3));
        here.data.settings.auto_lock_secs = 60;
        let saved = Vault::open(&here.to_bytes().unwrap(), "a-long-password").unwrap();
        let plain = crypto::open(&saved.dek, &body_aad, &Vault::parse(&here.to_bytes().unwrap()).unwrap().body).unwrap();
        let got: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(got["snippets"], newer["snippets"]);
        assert_eq!(got["settings"]["density"], "compact");
        assert_eq!(got["settings"]["auto_lock_secs"], 60);
        assert_eq!(got["servers"].as_array().unwrap().len(), 1);
        assert_eq!((got["servers"][0]["name"].as_str(), got["servers"][0]["icon"].as_str()), (Some("renamed"), Some("web")));
        assert_eq!(got["history"][1]["by"], "kim");
        assert_eq!(got["history"].as_array().unwrap().len(), 3);
    }
}
