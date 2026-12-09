//! The encrypted organization file: open, save, change the password, back up and restore.
//!
//! This reuses the personal vault's crypto (see `docs/CRYPTO.md` and `ess_core::vault`) with
//! three differences: the magic is `ESS-ORG`, the format has its own version number, and the
//! body holds an [`OrgFile`] made of two parts so that the CA private key and other secrets
//! ([`HostSecrets`]) are kept apart from the plain organization data (`T`).
//!
//! Layout (JSON container, all binary fields base64):
//!
//! ```text
//! { magic: "ESS-ORG", version, kdf{m_kib,t,p}, pw_salt, rec_salt,
//!   pw_wrap  = AEAD(KEK_password, DEK),
//!   rec_wrap = AEAD(KEK_recovery, DEK),
//!   body     = AEAD(DEK, JSON(OrgFile<T>)) }
//! ```
//!
//! Every ciphertext is bound to `magic|version|m_kib|t|p|purpose` as AEAD associated data, so
//! changing the version or the KDF cost, or moving a ciphertext into another slot, makes
//! decryption fail. A vault file can never be opened as an organization file (different magic).
//!
//! # Backup format (decision)
//!
//! A backup is **the same file format** as the store itself, not a different one. It is the
//! current in-memory state serialized with a fresh nonce and the *current* wraps of the data
//! key. So a backup:
//!
//! * is fully self-contained (CA key, organization data, accounts: everything is in `body`);
//! * opens on a fresh PC with the master password **or** the recovery key that were valid when
//!   it was exported; no other file, machine key or account is involved;
//! * is protected exactly like the store: Argon2id over the master password (or a 256-bit
//!   recovery key) and XChaCha20-Poly1305. Anyone who can guess the password can read it, so
//!   keep it with the same care as the store.
//!
//! The consequence of reusing the wraps: after `change_password` or `rotate_recovery_key`, an
//! *older* backup still opens with the *older* password / recovery key (same caveat as the
//! `.bak` file, see `docs/CRYPTO.md`). Export a new backup after changing either.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::crypto::{self, derive_kek, KdfParams, RecoveryKey, Sealed, SecretKey, SALT_LEN};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Magic string of an organization file (the personal vault uses `ESS-VAULT`).
pub const MAGIC: &str = "ESS-ORG";
/// Format version of the organization file. Unknown versions are refused.
pub const FORMAT_VERSION: u32 = 1;

/// The recovery key as shown to the user, once. Wiped on drop.
pub type RecoveryKeyText = Zeroizing<String>;

const SECS_PER_DAY: u64 = 86_400;

// ---------------------------------------------------------------------------------------------
// errors

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Error)]
pub enum StoreError {
    /// Deliberately vague: a wrong password and a tampered file are indistinguishable.
    #[error("비밀번호(또는 복구 키)가 틀렸거나 조직 파일이 손상되었습니다")]
    Decrypt,
    #[error("복구 키 형식이 올바르지 않습니다")]
    InvalidRecoveryKey,
    #[error("지원하지 않는 조직 파일 버전입니다: {0}")]
    UnsupportedVersion(u32),
    #[error("조직 파일 형식이 올바르지 않습니다: {0}")]
    Format(String),
    #[error("입력이 올바르지 않습니다: {0}")]
    Invalid(String),
    #[error("암호 처리 오류: {0}")]
    Crypto(String),
    #[error("이미 파일이 있어 덮어쓰지 않았습니다: {}", .0.display())]
    AlreadyExists(PathBuf),
    #[error("다른 ESS 창이나 프로그램이 이 조직 파일을 열어 두고 있습니다. 하나만 열 수 있습니다: {}", .0.display())]
    Locked(PathBuf),
    #[error("파일 입출력 오류: {0}")]
    Io(#[from] std::io::Error),
    #[error("직렬화 오류: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<ess_core::Error> for StoreError {
    fn from(e: ess_core::Error) -> Self {
        use ess_core::Error as E;
        match e {
            E::Decrypt => Self::Decrypt,
            E::InvalidRecoveryKey => Self::InvalidRecoveryKey,
            E::UnsupportedVersion(v) => Self::UnsupportedVersion(v),
            E::Format(s) => Self::Format(s),
            E::Invalid(s) => Self::Invalid(s),
            E::Io(e) => Self::Io(e),
            E::Json(e) => Self::Json(e),
            other => Self::Crypto(other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// payload

/// Secrets of the host, kept apart from the organization data so they can be handled (and
/// later perhaps stored or unlocked) separately. Zeroized on drop and deliberately **not**
/// `Debug` (and not `Clone`), so a stray `{:?}` or copy cannot leak the CA key.
#[derive(Default, Serialize, Deserialize)]
pub struct HostSecrets {
    /// OpenSSH-format private key of the SSH certificate authority.
    #[serde(default, serialize_with = "ser_secret", deserialize_with = "de_secret")]
    pub ca_private_openssh: Zeroizing<String>,
    /// Credentials the host needs for administering target servers, by an opaque id chosen by
    /// the caller (the id is not secret, the value is).
    #[serde(
        default,
        serialize_with = "ser_secret_map",
        deserialize_with = "de_secret_map"
    )]
    pub admin_credentials: BTreeMap<String, Zeroizing<String>>,
}

// Every secret field wipes itself on drop; this marks the struct as such.
impl ZeroizeOnDrop for HostSecrets {}

impl Zeroize for HostSecrets {
    fn zeroize(&mut self) {
        self.ca_private_openssh.zeroize();
        for v in self.admin_credentials.values_mut() {
            v.zeroize();
        }
        self.admin_credentials.clear();
    }
}

impl HostSecrets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_ca_private_openssh(&mut self, openssh: String) {
        self.ca_private_openssh = Zeroizing::new(openssh);
    }

    pub fn ca_private_openssh(&self) -> &str {
        &self.ca_private_openssh
    }

    pub fn set_admin_credential(&mut self, id: impl Into<String>, secret: String) {
        self.admin_credentials
            .insert(id.into(), Zeroizing::new(secret));
    }

    pub fn admin_credential(&self, id: &str) -> Option<&str> {
        self.admin_credentials.get(id).map(|s| s.as_str())
    }

    pub fn remove_admin_credential(&mut self, id: &str) -> bool {
        self.admin_credentials.remove(id).is_some()
    }

    pub fn admin_credential_ids(&self) -> impl Iterator<Item = &str> {
        self.admin_credentials.keys().map(|k| k.as_str())
    }
}

fn ser_secret<S: Serializer>(v: &Zeroizing<String>, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(v.as_str())
}

fn de_secret<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn ser_secret_map<S: Serializer>(
    m: &BTreeMap<String, Zeroizing<String>>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = s.serialize_map(Some(m.len()))?;
    for (k, v) in m {
        map.serialize_entry(k, v.as_str())?;
    }
    map.end()
}

fn de_secret_map<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, Zeroizing<String>>, D::Error> {
    let raw = BTreeMap::<String, String>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect())
}

/// Bookkeeping about backups, stored *inside* the encrypted body (not in the header) so it
/// cannot be altered without the key.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    /// Unix time (seconds) of the last successful [`OrgStore::export_backup`].
    #[serde(default)]
    pub last_exported_at: Option<u64>,
}

/// How long ago the last backup was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Age {
    pub secs: u64,
}

impl Age {
    /// Whole days.
    pub fn days(&self) -> u64 {
        self.secs / SECS_PER_DAY
    }
}

/// Why the UI should nag about a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupWarning {
    /// No backup was ever exported.
    NoBackupYet,
    /// The last backup is older than the allowed age.
    Stale { age_days: u64, max_age_days: u64 },
}

impl fmt::Display for BackupWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBackupYet => f.write_str(
                "아직 백업이 없습니다. CA 키를 잃으면 모든 대상 서버를 다시 설정해야 하니 백업을 내보내세요.",
            ),
            Self::Stale { age_days, max_age_days } => write!(
                f,
                "마지막 백업이 {age_days}일 전입니다(권장: {max_age_days}일 이내). 새 백업을 내보내세요."
            ),
        }
    }
}

impl BackupInfo {
    /// Time since the last export; `None` when there never was one. A clock that went
    /// backwards counts as age 0 rather than underflowing.
    pub fn age(&self, now: u64) -> Option<Age> {
        self.last_exported_at.map(|t| Age {
            secs: now.saturating_sub(t),
        })
    }

    /// `None` when the backup is recent enough, otherwise what to tell the user.
    pub fn warning(&self, now: u64, max_age_days: u64) -> Option<BackupWarning> {
        match self.age(now) {
            None => Some(BackupWarning::NoBackupYet),
            Some(age) if age.secs > max_age_days.saturating_mul(SECS_PER_DAY) => {
                Some(BackupWarning::Stale {
                    age_days: age.days(),
                    max_age_days,
                })
            }
            Some(_) => None,
        }
    }
}

/// The decrypted body: the organization data, the secrets, and backup bookkeeping.
#[derive(Serialize, Deserialize)]
pub struct OrgFile<T> {
    pub data: T,
    pub secrets: HostSecrets,
    #[serde(default)]
    pub backup: BackupInfo,
}

// ---------------------------------------------------------------------------------------------
// container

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

fn aad(magic: &str, version: u32, kdf: &KdfParams, purpose: &str) -> Vec<u8> {
    format!(
        "{magic}|{version}|{}|{}|{}|{purpose}",
        kdf.m_kib, kdf.t, kdf.p
    )
    .into_bytes()
}

/// Same bounds as ess-core (whose own check is crate-private): a tampered file must not be
/// able to ask for gigabytes of Argon2 memory. Checked before any key derivation.
fn validate_kdf(kdf: &KdfParams) -> Result<()> {
    if kdf.m_kib > 1024 * 1024
        || kdf.t == 0
        || kdf.t > 20
        || kdf.p == 0
        || kdf.p > 16
        || kdf.m_kib < 8 * kdf.p
    {
        return Err(StoreError::Format(
            "KDF 비용이 허용 범위를 벗어났습니다".into(),
        ));
    }
    Ok(())
}

fn dek_from(plain: Zeroizing<Vec<u8>>) -> Result<SecretKey> {
    if plain.len() != crypto::KEY_LEN {
        return Err(StoreError::Decrypt);
    }
    let mut k = Zeroizing::new([0u8; crypto::KEY_LEN]);
    k.copy_from_slice(&plain);
    Ok(k)
}

fn parse(bytes: &[u8]) -> Result<FileRepr> {
    let f: FileRepr =
        serde_json::from_slice(bytes).map_err(|e| StoreError::Format(e.to_string()))?;
    if f.meta.magic != MAGIC {
        return Err(StoreError::Format("ESS 조직 파일이 아닙니다".into()));
    }
    if f.meta.version != FORMAT_VERSION {
        return Err(StoreError::UnsupportedVersion(f.meta.version));
    }
    validate_kdf(&f.meta.kdf)?;
    Ok(f)
}

/// What unlocks an organization file.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    /// The host's master password.
    Password(&'a str),
    /// The recovery key text as shown at creation (typos are caught by its checksum).
    RecoveryKey(&'a str),
}

/// Decrypt a whole file. Nothing is written anywhere.
fn unlock<T: DeserializeOwned>(
    bytes: &[u8],
    how: Unlock<'_>,
) -> Result<(Meta, SecretKey, OrgFile<T>)> {
    let file = parse(bytes)?;
    let m = &file.meta;
    let dek = match how {
        Unlock::Password(pw) => {
            let salt = B64.decode(&m.pw_salt).map_err(|_| StoreError::Decrypt)?;
            let kek = derive_kek(pw.as_bytes(), &salt, &m.kdf)?;
            let a = aad(&m.magic, m.version, &m.kdf, "pw-wrap");
            dek_from(crypto::open(&kek, &a, &m.pw_wrap)?)?
        }
        Unlock::RecoveryKey(text) => {
            let rk = RecoveryKey::parse(text)?;
            let salt = B64.decode(&m.rec_salt).map_err(|_| StoreError::Decrypt)?;
            let kek = rk.kek(&salt)?;
            let a = aad(&m.magic, m.version, &m.kdf, "rec-wrap");
            dek_from(crypto::open(&kek, &a, &m.rec_wrap)?)?
        }
    };
    let body_aad = aad(&m.magic, m.version, &m.kdf, "body");
    let plain = crypto::open(&dek, &body_aad, &file.body)?;
    // The body authenticated, so a parse failure here means "not the payload type we expect".
    let org: OrgFile<T> =
        serde_json::from_slice(&plain).map_err(|e| StoreError::Format(e.to_string()))?;
    Ok((file.meta, dek, org))
}

/// Atomic write: temp file, fsync, keep the previous file as `.bak`, then rename. Same
/// approach as `ess_core::Vault::save`; 0600 on unix.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if path.exists() {
        std::fs::copy(path, path.with_extension("bak"))?;
    }
    std::fs::rename(&tmp, path)?;
    // Make the rename itself durable: a power cut right after a certificate was handed out must not
    // bring back the previous file (and with it an older serial counter).
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Take the exclusive lock that says "this process has the organization file open". Two ESS
/// instances (or an ESS and a leftover process) must never both hold it: each would keep its own
/// copy of the state and the last save would silently undo the other's (even hand out the same
/// certificate serial twice). The lock lives as long as the returned file and is released by the
/// system if the process dies.
fn acquire_lock(path: &Path) -> Result<std::fs::File> {
    use fs4::{FileExt, TryLockError};
    let lock_path = {
        let mut o = path.as_os_str().to_owned();
        o.push(".lock");
        PathBuf::from(o)
    };
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path)?;
    match FileExt::try_lock(&f) {
        Ok(()) => Ok(f),
        Err(TryLockError::WouldBlock) => Err(StoreError::Locked(path.to_path_buf())),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// store

/// An unlocked organization file. Dropping it wipes the data key and the secrets.
///
/// Mutations (`file_mut`, `change_password`, `rotate_recovery_key`) change memory only; call
/// [`OrgStore::save`] to persist them.
pub struct OrgStore<T> {
    path: PathBuf,
    dek: SecretKey,
    meta: Meta,
    file: OrgFile<T>,
    /// Held while the store is open (see [`acquire_lock`]).
    _lock: std::fs::File,
}

impl<T> fmt::Debug for OrgStore<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrgStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl<T: Serialize + DeserializeOwned> OrgStore<T> {
    /// Create a new organization file at `path` (which must not exist yet) and write it.
    /// Returns the open store and the one-time recovery key to show to the user. The secrets
    /// start empty; fill `file_mut().secrets` and `save()`.
    pub fn create(path: &Path, password: &str, payload: T) -> Result<(Self, RecoveryKeyText)> {
        Self::create_with_params(path, password, payload, KdfParams::default())
    }

    /// Like [`OrgStore::create`] with explicit Argon2 cost (tests use the cheap one).
    pub fn create_with_params(
        path: &Path,
        password: &str,
        payload: T,
        kdf: KdfParams,
    ) -> Result<(Self, RecoveryKeyText)> {
        if password.is_empty() {
            return Err(StoreError::Invalid(
                "마스터 비밀번호가 비어 있습니다".into(),
            ));
        }
        validate_kdf(&kdf)?;
        if path.exists() {
            return Err(StoreError::AlreadyExists(path.to_path_buf()));
        }
        let lock = acquire_lock(path)?;
        if path.exists() {
            return Err(StoreError::AlreadyExists(path.to_path_buf()));
        }
        let dek: SecretKey = Zeroizing::new(crypto::random_bytes());
        let pw_salt: [u8; SALT_LEN] = crypto::random_bytes();
        let rec_salt: [u8; SALT_LEN] = crypto::random_bytes();
        let recovery = RecoveryKey::generate();

        let kek_pw = derive_kek(password.as_bytes(), &pw_salt, &kdf)?;
        let kek_rec = recovery.kek(&rec_salt)?;
        let pw_wrap = crypto::seal(
            &kek_pw,
            &aad(MAGIC, FORMAT_VERSION, &kdf, "pw-wrap"),
            dek.as_slice(),
        )?;
        let rec_wrap = crypto::seal(
            &kek_rec,
            &aad(MAGIC, FORMAT_VERSION, &kdf, "rec-wrap"),
            dek.as_slice(),
        )?;

        let store = Self {
            path: path.to_path_buf(),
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
            file: OrgFile {
                data: payload,
                secrets: HostSecrets::default(),
                backup: BackupInfo::default(),
            },
            _lock: lock,
        };
        // Write before the recovery key is shown: a key for a file that does not exist is useless.
        store.save()?;
        Ok((store, Zeroizing::new(recovery.to_display())))
    }

    /// Open with the master password.
    pub fn open(path: &Path, password: &str) -> Result<Self> {
        let lock = acquire_lock(path)?;
        let bytes = std::fs::read(path)?;
        let (meta, dek, file) = unlock::<T>(&bytes, Unlock::Password(password))?;
        Ok(Self {
            path: path.to_path_buf(),
            dek,
            meta,
            file,
            _lock: lock,
        })
    }

    /// Forgotten password: open with the recovery key, set `new_password` and save at once
    /// (a recovery that is not persisted would be lost on the next lock). The recovery key
    /// stays valid; call [`OrgStore::rotate_recovery_key`] + `save()` afterwards if it may
    /// have been seen by someone else.
    pub fn open_with_recovery(
        path: &Path,
        recovery_text: &str,
        new_password: &str,
    ) -> Result<Self> {
        if new_password.is_empty() {
            return Err(StoreError::Invalid(
                "마스터 비밀번호가 비어 있습니다".into(),
            ));
        }
        let lock = acquire_lock(path)?;
        let bytes = std::fs::read(path)?;
        let (meta, dek, file) = unlock::<T>(&bytes, Unlock::RecoveryKey(recovery_text))?;
        let mut store = Self {
            path: path.to_path_buf(),
            dek,
            meta,
            file,
            _lock: lock,
        };
        store.change_password(new_password)?;
        store.save()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file(&self) -> &OrgFile<T> {
        &self.file
    }

    pub fn file_mut(&mut self) -> &mut OrgFile<T> {
        &mut self.file
    }

    pub fn data(&self) -> &T {
        &self.file.data
    }

    pub fn data_mut(&mut self) -> &mut T {
        &mut self.file.data
    }

    pub fn secrets(&self) -> &HostSecrets {
        &self.file.secrets
    }

    pub fn secrets_mut(&mut self) -> &mut HostSecrets {
        &mut self.file.secrets
    }

    pub fn backup_info(&self) -> BackupInfo {
        self.file.backup
    }

    /// Serialize and encrypt the current state. A fresh nonce is used on every call.
    fn to_bytes(&self) -> Result<Vec<u8>> {
        let plain = crypto::json_zeroizing(&self.file)?;
        let body_aad = aad(&self.meta.magic, self.meta.version, &self.meta.kdf, "body");
        let body = crypto::seal(&self.dek, &body_aad, &plain)?;
        Ok(serde_json::to_vec_pretty(&FileRepr {
            meta: self.meta.clone(),
            body,
        })?)
    }

    /// Atomic save to [`OrgStore::path`]; the previous file is kept as `.bak`.
    pub fn save(&self) -> Result<()> {
        write_atomic(&self.path, &self.to_bytes()?)
    }

    /// Re-wrap the data key under a new master password (memory only; `save()` persists).
    /// The body is not re-encrypted. Older copies (`.bak`, earlier backups) still open with
    /// the old password.
    pub fn change_password(&mut self, new_password: &str) -> Result<()> {
        if new_password.is_empty() {
            return Err(StoreError::Invalid(
                "마스터 비밀번호가 비어 있습니다".into(),
            ));
        }
        let salt: [u8; SALT_LEN] = crypto::random_bytes();
        let kek = derive_kek(new_password.as_bytes(), &salt, &self.meta.kdf)?;
        let a = aad(
            &self.meta.magic,
            self.meta.version,
            &self.meta.kdf,
            "pw-wrap",
        );
        self.meta.pw_wrap = crypto::seal(&kek, &a, self.dek.as_slice())?;
        self.meta.pw_salt = B64.encode(salt);
        Ok(())
    }

    /// Invalidate the old recovery key and return a new one (shown once). Memory only;
    /// `save()` persists.
    pub fn rotate_recovery_key(&mut self) -> Result<RecoveryKeyText> {
        let salt: [u8; SALT_LEN] = crypto::random_bytes();
        let rk = RecoveryKey::generate();
        let a = aad(
            &self.meta.magic,
            self.meta.version,
            &self.meta.kdf,
            "rec-wrap",
        );
        self.meta.rec_wrap = crypto::seal(&rk.kek(&salt)?, &a, self.dek.as_slice())?;
        self.meta.rec_salt = B64.encode(salt);
        Ok(Zeroizing::new(rk.to_display()))
    }

    // -- backup ------------------------------------------------------------------------------

    /// Time since the last export; `None` when there never was one.
    pub fn backup_age(&self, now: u64) -> Option<Age> {
        self.file.backup.age(now)
    }

    /// What to show the user when the backup is missing or older than `max_age_days`.
    pub fn backup_warning(&self, now: u64, max_age_days: u64) -> Option<BackupWarning> {
        self.file.backup.warning(now, max_age_days)
    }

    /// Record that a backup containing this organization was made elsewhere (the vault's backup file), so the
    /// reminder to back up goes quiet. The time is kept in the store file.
    pub fn mark_backed_up(&mut self, now: u64) -> Result<()> {
        let previous = self.file.backup;
        self.file.backup.last_exported_at = Some(now);
        let saved = self.save();
        if saved.is_err() {
            self.file.backup = previous;
        }
        saved
    }

    /// Write a self-contained backup to `dest` (see the module docs for the format) and
    /// record `now` as the last export time, in both the backup and the store file.
    ///
    /// The backup holds the in-memory state, including changes not yet saved, and is written
    /// atomically (an existing file at `dest` is kept as `.bak`). It is read back and compared
    /// before success is reported. `dest` must not be the store file itself or its `.bak`.
    pub fn export_backup(&mut self, dest: &Path, now: u64) -> Result<()> {
        if same_file(dest, &self.path)
            || same_file(dest, &self.path.with_extension("bak"))
            || same_file(dest, &self.path.with_extension("tmp"))
        {
            return Err(StoreError::Invalid(
                "백업 위치가 조직 파일 자신과 같습니다".into(),
            ));
        }
        let previous = self.file.backup;
        self.file.backup.last_exported_at = Some(now);
        let written = self.to_bytes().and_then(|bytes| {
            write_atomic(dest, &bytes)?;
            if std::fs::read(dest)? != bytes {
                return Err(StoreError::Format(
                    "백업 파일을 다시 읽었더니 내용이 다릅니다".into(),
                ));
            }
            Ok(())
        });
        if let Err(e) = written {
            self.file.backup = previous;
            return Err(e);
        }
        // The backup exists; persist the timestamp in the store too (error is reported).
        self.save()
    }

    /// Restore a backup into `dest` (for example on a new PC). The backup is fully verified
    /// first, with the master password or recovery key it was exported under: it must decrypt
    /// and its payload must parse as `T`. Only then is `dest` written, atomically and with the
    /// backup's exact bytes. If `dest` exists it is left untouched unless `overwrite` is true,
    /// in which case the old file is kept as `.bak`. Returns the opened store at `dest`.
    pub fn import_backup(
        src: &Path,
        dest: &Path,
        how: Unlock<'_>,
        overwrite: bool,
    ) -> Result<Self> {
        Self::import_backup_checked(src, dest, how, overwrite, |_| Ok(()))
    }

    /// Like [`OrgStore::import_backup`], and `check` looks at the decrypted payload *before* anything is
    /// written: a backup that decrypts but is not usable (damaged, from another version) must not
    /// leave an unusable file at `dest` that then blocks a second try.
    pub fn import_backup_checked(
        src: &Path,
        dest: &Path,
        how: Unlock<'_>,
        overwrite: bool,
        check: impl FnOnce(&T) -> std::result::Result<(), String>,
    ) -> Result<Self> {
        if same_file(src, dest) {
            return Err(StoreError::Invalid(
                "가져올 파일과 저장 위치가 같습니다".into(),
            ));
        }
        if dest.exists() && !overwrite {
            return Err(StoreError::AlreadyExists(dest.to_path_buf()));
        }
        let lock = acquire_lock(dest)?;
        let bytes = std::fs::read(src)?;
        let (meta, dek, file) = unlock::<T>(&bytes, how)?;
        check(&file.data).map_err(StoreError::Invalid)?;
        // Re-check right before writing: the verification above can take a while.
        if dest.exists() && !overwrite {
            return Err(StoreError::AlreadyExists(dest.to_path_buf()));
        }
        write_atomic(dest, &bytes)?;
        Ok(Self {
            path: dest.to_path_buf(),
            dek,
            meta,
            file,
            _lock: lock,
        })
    }
}

// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
    struct TestOrg {
        name: String,
        members: Vec<String>,
    }

    #[derive(Serialize, Deserialize)]
    struct OtherPayload {
        unrelated: u32,
    }

    fn fast() -> KdfParams {
        KdfParams::insecure_fast_for_tests()
    }

    fn sample() -> TestOrg {
        TestOrg {
            name: "acme".into(),
            members: vec!["alice".into(), "bob".into()],
        }
    }

    fn new_store(dir: &Path, pw: &str) -> (OrgStore<TestOrg>, RecoveryKeyText) {
        OrgStore::create_with_params(&dir.join("org.ess"), pw, sample(), fast()).unwrap()
    }

    fn read_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn write_json(path: &Path, v: &serde_json::Value) {
        std::fs::write(path, serde_json::to_vec(v).unwrap()).unwrap();
    }

    fn flip_ct(v: &mut serde_json::Value, slot: &str) {
        let mut raw = B64.decode(v[slot]["ct"].as_str().unwrap()).unwrap();
        raw[3] ^= 0x80;
        v[slot]["ct"] = serde_json::json!(B64.encode(raw));
    }

    #[test]
    fn roundtrip_preserves_data_and_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "correct horse");
        s.secrets_mut()
            .set_ca_private_openssh("-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n".into());
        s.secrets_mut()
            .set_admin_credential("srv-1", "sudo-pw \"quoted\" ünï".into());
        s.data_mut().members.push("carol".into());
        s.save().unwrap();
        drop(s);

        let o = OrgStore::<TestOrg>::open(&dir.path().join("org.ess"), "correct horse").unwrap();
        assert_eq!(o.data().members.len(), 3);
        assert_eq!(
            o.secrets().ca_private_openssh(),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n"
        );
        assert_eq!(
            o.secrets().admin_credential("srv-1"),
            Some("sudo-pw \"quoted\" ünï")
        );
        assert_eq!(
            o.secrets().admin_credential_ids().collect::<Vec<_>>(),
            ["srv-1"]
        );
    }

    #[test]
    fn file_has_org_magic_and_no_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        s.secrets_mut()
            .set_ca_private_openssh("PRIVATE KEY MATERIAL".into());
        s.save().unwrap();
        let text = std::fs::read_to_string(dir.path().join("org.ess")).unwrap();
        assert!(text.contains("\"ESS-ORG\""));
        assert!(!text.contains("PRIVATE KEY MATERIAL"));
        assert!(!text.contains("acme"));
        assert!(!text.contains("alice"));
    }

    #[test]
    fn wrong_password_fails() {
        let dir = tempfile::tempdir().unwrap();
        drop(new_store(dir.path(), "right"));
        let r = OrgStore::<TestOrg>::open(&dir.path().join("org.ess"), "wrong");
        assert!(matches!(r, Err(StoreError::Decrypt)));
    }

    #[test]
    fn create_refuses_to_overwrite_and_empty_password() {
        let dir = tempfile::tempdir().unwrap();
        let (_s, _) = new_store(dir.path(), "pw");
        // (the file exists already: reported as such even though this process still has it open)
        let again =
            OrgStore::create_with_params(&dir.path().join("org.ess"), "pw", sample(), fast());
        assert!(matches!(again, Err(StoreError::AlreadyExists(_))));
        let empty = OrgStore::create_with_params(&dir.path().join("x.ess"), "", sample(), fast());
        assert!(matches!(empty, Err(StoreError::Invalid(_))));
    }

    #[test]
    fn a_personal_vault_is_not_an_org_file() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = ess_core::Vault::create_with_params("pw", fast()).unwrap();
        let p = dir.path().join("vault.ess");
        v.save(&p).unwrap();
        assert!(matches!(
            OrgStore::<TestOrg>::open(&p, "pw"),
            Err(StoreError::Format(_))
        ));
    }

    #[test]
    fn recovery_opens_and_new_password_is_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (mut s, rk) = new_store(dir.path(), "old");
        s.secrets_mut().set_ca_private_openssh("CA".into());
        s.save().unwrap();
        drop(s);

        let r = OrgStore::<TestOrg>::open_with_recovery(&path, &rk, "new").unwrap();
        assert_eq!(r.secrets().ca_private_openssh(), "CA");
        drop(r);
        assert!(OrgStore::<TestOrg>::open(&path, "old").is_err());
        assert_eq!(
            OrgStore::<TestOrg>::open(&path, "new").unwrap().data(),
            &sample()
        );
        // recovery key is still valid until rotated
        assert!(OrgStore::<TestOrg>::open_with_recovery(&path, &rk, "newer").is_ok());
        // empty new password and wrong/garbled recovery keys
        assert!(matches!(
            OrgStore::<TestOrg>::open_with_recovery(&path, &rk, ""),
            Err(StoreError::Invalid(_))
        ));
        let other = RecoveryKey::generate().to_display();
        assert!(matches!(
            OrgStore::<TestOrg>::open_with_recovery(&path, &other, "x"),
            Err(StoreError::Decrypt)
        ));
        assert!(matches!(
            OrgStore::<TestOrg>::open_with_recovery(&path, "not a key", "x"),
            Err(StoreError::InvalidRecoveryKey)
        ));
    }

    #[test]
    fn change_password_and_rotate_recovery_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (mut s, rk) = new_store(dir.path(), "old");
        s.change_password("new").unwrap();
        let new_rk = s.rotate_recovery_key().unwrap();
        assert!(matches!(s.change_password(""), Err(StoreError::Invalid(_))));
        s.save().unwrap();
        drop(s);

        assert!(OrgStore::<TestOrg>::open(&path, "old").is_err());
        assert!(OrgStore::<TestOrg>::open(&path, "new").is_ok());
        let bytes = std::fs::read(&path).unwrap();
        assert!(unlock::<TestOrg>(&bytes, Unlock::RecoveryKey(&rk)).is_err());
        assert!(unlock::<TestOrg>(&bytes, Unlock::RecoveryKey(&new_rk)).is_ok());
    }

    #[test]
    fn tampering_with_each_part_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (_s, rk) = new_store(dir.path(), "pw");
        let pristine = read_json(&path);

        let try_open = |v: &serde_json::Value| {
            let p = dir.path().join("tampered.ess");
            write_json(&p, v);
            (
                OrgStore::<TestOrg>::open(&p, "pw").map(|_| ()),
                OrgStore::<TestOrg>::open_with_recovery(&p, &rk, "x").map(|_| ()),
            )
        };
        let both_fail = |v: &serde_json::Value| {
            let (a, b) = try_open(v);
            assert!(a.is_err() && b.is_err());
        };

        // header: version and magic
        let mut v = pristine.clone();
        v["version"] = serde_json::json!(2);
        assert!(matches!(
            try_open(&v).0,
            Err(StoreError::UnsupportedVersion(2))
        ));
        let mut v = pristine.clone();
        v["magic"] = serde_json::json!("ESS-VAULT");
        assert!(matches!(try_open(&v).0, Err(StoreError::Format(_))));

        // header: KDF cost (a legal value that differs from the real one)
        for (field, val) in [("t", 2), ("m_kib", 16), ("p", 2)] {
            let mut v = pristine.clone();
            v["kdf"][field] = serde_json::json!(val);
            both_fail(&v);
        }

        // ciphertext bits in every part
        for slot in ["pw_wrap", "rec_wrap", "body"] {
            let mut v = pristine.clone();
            flip_ct(&mut v, slot);
            let (a, b) = try_open(&v);
            match slot {
                "pw_wrap" => assert!(a.is_err()),
                "rec_wrap" => assert!(b.is_err()),
                _ => assert!(a.is_err() && b.is_err()),
            }
        }

        // swapping ciphertexts between slots (AAD purpose binding)
        for (x, y) in [
            ("pw_wrap", "rec_wrap"),
            ("pw_wrap", "body"),
            ("rec_wrap", "body"),
        ] {
            let mut v = pristine.clone();
            let (a, b) = (v[x].clone(), v[y].clone());
            v[x] = b;
            v[y] = a;
            both_fail(&v);
        }

        // a wrapped DEK (and its salt) transplanted from another store whose password is the
        // same: the password slot then yields the other store's DEK, which cannot open our body.
        // (The recovery slot is untouched, so only the password path must fail here.)
        let other_dir = tempfile::tempdir().unwrap();
        let (_o, _) = new_store(other_dir.path(), "pw");
        let other = read_json(&other_dir.path().join("org.ess"));
        let mut v = pristine.clone();
        v["pw_wrap"] = other["pw_wrap"].clone();
        v["pw_salt"] = other["pw_salt"].clone();
        assert!(try_open(&v).0.is_err());
        let mut v = pristine.clone();
        v["body"] = other["body"].clone();
        both_fail(&v);

        // the untouched file still opens
        assert!(try_open(&pristine).0.is_ok());
    }

    #[test]
    fn absurd_kdf_costs_are_rejected_before_deriving() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (_s, _) = new_store(dir.path(), "pw");
        let pristine = read_json(&path);
        let evil = [
            ("m_kib", serde_json::json!(u32::MAX)),
            ("m_kib", serde_json::json!(1024 * 1024 + 1)),
            ("m_kib", serde_json::json!(0)),
            ("t", serde_json::json!(21)),
            ("t", serde_json::json!(0)),
            ("p", serde_json::json!(0)),
            ("p", serde_json::json!(17)),
        ];
        for (field, val) in evil {
            let mut v = pristine.clone();
            v["kdf"][field] = val;
            let p = dir.path().join("evil.ess");
            write_json(&p, &v);
            let start = std::time::Instant::now();
            assert!(
                matches!(
                    OrgStore::<TestOrg>::open(&p, "pw"),
                    Err(StoreError::Format(_))
                ),
                "{field}"
            );
            assert!(matches!(
                OrgStore::<TestOrg>::open_with_recovery(
                    &p,
                    &RecoveryKey::generate().to_display(),
                    "x"
                ),
                Err(StoreError::Format(_))
            ));
            assert!(start.elapsed().as_secs() < 5);
        }
        assert!(matches!(
            OrgStore::create_with_params(
                &dir.path().join("new.ess"),
                "pw",
                sample(),
                KdfParams {
                    m_kib: u32::MAX,
                    t: 1,
                    p: 1
                }
            ),
            Err(StoreError::Format(_))
        ));
    }

    #[test]
    fn garbage_is_a_format_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("org.ess");
        std::fs::write(&p, b"not json").unwrap();
        assert!(matches!(
            OrgStore::<TestOrg>::open(&p, "x"),
            Err(StoreError::Format(_))
        ));
        assert!(matches!(
            OrgStore::<TestOrg>::open(&dir.path().join("missing"), "x"),
            Err(StoreError::Io(_))
        ));
    }

    #[test]
    fn save_keeps_a_backup_copy_and_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (mut s, _) = new_store(dir.path(), "pw");
        assert!(!path.with_extension("bak").exists());
        s.data_mut().members.push("carol".into());
        s.save().unwrap();
        assert!(path.with_extension("bak").exists());
        assert!(!path.with_extension("tmp").exists());
        drop(s);
        assert_eq!(
            OrgStore::<TestOrg>::open(&path, "pw")
                .unwrap()
                .data()
                .members
                .len(),
            3
        );
        // the .bak holds the previous state and is itself a valid store
        let bak = std::fs::read(path.with_extension("bak")).unwrap();
        let (_, _, old) = unlock::<TestOrg>(&bak, Unlock::Password("pw")).unwrap();
        assert_eq!(old.data.members.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        let b = dir.path().join("backup.essbak");
        s.export_backup(&b, 1).unwrap();
        for p in [dir.path().join("org.ess"), b, dir.path().join("org.bak")] {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }
    }

    #[test]
    fn each_save_uses_a_fresh_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (s, _) = new_store(dir.path(), "pw");
        let a = read_json(&path);
        s.save().unwrap();
        let b = read_json(&path);
        assert_ne!(a["body"]["nonce"], b["body"]["nonce"]);
        assert_eq!(a["pw_wrap"], b["pw_wrap"]); // wraps unchanged, only the body is resealed
    }

    // Compile-time check that HostSecrets is not Debug: if it were, both impls below would
    // apply and `check()` would be ambiguous (a compile error).
    #[test]
    fn host_secrets_is_not_debug() {
        trait AmbiguousIfDebug<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
        impl<T: ?Sized + fmt::Debug> AmbiguousIfDebug<u8> for T {}
        <HostSecrets as AmbiguousIfDebug<_>>::check();
        // and the store's own Debug does not print secrets
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        s.secrets_mut().set_ca_private_openssh("TOPSECRET".into());
        assert!(!format!("{s:?}").contains("TOPSECRET"));
    }

    #[test]
    fn host_secrets_zeroize_wipes_values() {
        let mut s = HostSecrets::new();
        s.set_ca_private_openssh("abc".into());
        s.set_admin_credential("a", "pw".into());
        s.zeroize();
        assert_eq!(s.ca_private_openssh(), "");
        assert!(s.admin_credentials.is_empty());
        assert!(!s.remove_admin_credential("a"));
        fn assert_zod<T: ZeroizeOnDrop>() {}
        assert_zod::<HostSecrets>();
    }

    // -- backup ------------------------------------------------------------------------------

    #[test]
    fn backup_warning_reports_missing_and_old_backups() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        let day = SECS_PER_DAY;
        assert_eq!(s.backup_age(1_000), None);
        assert_eq!(
            s.backup_warning(1_000, 30),
            Some(BackupWarning::NoBackupYet)
        );

        let b = dir.path().join("b.essbak");
        s.export_backup(&b, 10 * day).unwrap();
        assert_eq!(s.backup_age(13 * day + 5).unwrap().days(), 3);
        assert_eq!(s.backup_warning(13 * day, 30), None);
        assert_eq!(s.backup_warning(40 * day, 30), None); // exactly 30 days: still fine
        assert_eq!(
            s.backup_warning(41 * day + 1, 30),
            Some(BackupWarning::Stale {
                age_days: 31,
                max_age_days: 30
            })
        );
        // clock went backwards: age 0, no underflow
        assert_eq!(s.backup_age(day).unwrap().secs, 0);
        assert!(BackupWarning::NoBackupYet.to_string().contains("백업"));
        assert!(BackupWarning::Stale {
            age_days: 31,
            max_age_days: 30
        }
        .to_string()
        .contains("31일"));
    }

    #[test]
    fn export_records_time_in_store_and_backup() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        let b = dir.path().join("b.essbak");
        s.export_backup(&b, 12_345).unwrap();
        assert_eq!(s.backup_info().last_exported_at, Some(12_345));
        drop(s);
        let reopened = OrgStore::<TestOrg>::open(&dir.path().join("org.ess"), "pw").unwrap();
        assert_eq!(reopened.backup_info().last_exported_at, Some(12_345));
        let from_backup = OrgStore::<TestOrg>::open(&b, "pw").unwrap();
        assert_eq!(from_backup.backup_info().last_exported_at, Some(12_345));
    }

    #[test]
    fn export_includes_unsaved_changes_and_refuses_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        s.data_mut().members.push("unsaved".into());
        let b = dir.path().join("b.essbak");
        s.export_backup(&b, 1).unwrap();
        assert!(OrgStore::<TestOrg>::open(&b, "pw")
            .unwrap()
            .data()
            .members
            .contains(&"unsaved".into()));

        let own = dir.path().join("org.ess");
        assert!(matches!(
            s.export_backup(&own, 2),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            s.export_backup(&own.with_extension("bak"), 2),
            Err(StoreError::Invalid(_))
        ));
        assert_eq!(s.backup_info().last_exported_at, Some(1)); // failed export leaves it alone
                                                               // failing destination (a directory) also leaves the timestamp alone
        assert!(s.export_backup(dir.path(), 3).is_err());
        assert_eq!(s.backup_info().last_exported_at, Some(1));
    }

    #[test]
    fn backup_exported_on_one_dir_imports_on_another_with_password_and_recovery() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (mut s, rk) = new_store(dir_a.path(), "master");
        s.secrets_mut().set_ca_private_openssh("CA-PRIVATE".into());
        s.secrets_mut()
            .set_admin_credential("srv", "root-pw".into());
        let backup = dir_a.path().join("backup.essbak");
        s.export_backup(&backup, 777).unwrap();
        drop(s);

        // fresh "PC": only the backup file travels
        let moved = dir_b.path().join("incoming.essbak");
        std::fs::copy(&backup, &moved).unwrap();

        let dest1 = dir_b.path().join("pc1").join("org.ess");
        std::fs::create_dir_all(dest1.parent().unwrap()).unwrap();
        let restored =
            OrgStore::<TestOrg>::import_backup(&moved, &dest1, Unlock::Password("master"), false)
                .unwrap();
        assert_eq!(restored.data(), &sample());
        assert_eq!(restored.secrets().ca_private_openssh(), "CA-PRIVATE");
        assert_eq!(restored.secrets().admin_credential("srv"), Some("root-pw"));
        assert_eq!(restored.path(), dest1);
        drop(restored);
        assert!(OrgStore::<TestOrg>::open(&dest1, "master").is_ok());
        assert!(OrgStore::<TestOrg>::open(&dest1, "wrong").is_err());

        let dest2 = dir_b.path().join("pc2").join("org.ess");
        std::fs::create_dir_all(dest2.parent().unwrap()).unwrap();
        let r2 =
            OrgStore::<TestOrg>::import_backup(&moved, &dest2, Unlock::RecoveryKey(&rk), false)
                .unwrap();
        assert_eq!(r2.secrets().ca_private_openssh(), "CA-PRIVATE");
        drop(r2);
        // the restored file is a normal store: the master password opens it, and so does the key
        assert!(OrgStore::<TestOrg>::open(&dest2, "master").is_ok());
        assert!(OrgStore::<TestOrg>::open_with_recovery(&dest2, &rk, "fresh-pw").is_ok());
        assert!(OrgStore::<TestOrg>::open(&dest2, "fresh-pw").is_ok());
    }

    #[test]
    fn import_never_overwrites_without_the_flag_and_keeps_old_as_bak() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir_a.path(), "master");
        let backup = dir_a.path().join("b.essbak");
        s.export_backup(&backup, 1).unwrap();

        // an existing, different store at the destination
        let dest = dir_b.path().join("org.ess");
        let (existing, _) = OrgStore::create_with_params(
            &dest,
            "other",
            TestOrg {
                name: "existing".into(),
                members: vec![],
            },
            fast(),
        )
        .unwrap();
        existing.save().unwrap();
        drop(existing);
        let before = std::fs::read(&dest).unwrap();

        let r =
            OrgStore::<TestOrg>::import_backup(&backup, &dest, Unlock::Password("master"), false);
        assert!(matches!(r, Err(StoreError::AlreadyExists(_))));
        assert_eq!(std::fs::read(&dest).unwrap(), before);
        assert!(!dest.with_extension("tmp").exists());

        let r =
            OrgStore::<TestOrg>::import_backup(&backup, &dest, Unlock::Password("master"), true)
                .unwrap();
        assert_eq!(r.data().name, "acme");
        drop(r);
        assert_eq!(std::fs::read(dest.with_extension("bak")).unwrap(), before);
        assert!(OrgStore::<TestOrg>::open(&dest, "master").is_ok());
    }

    #[test]
    fn import_of_bad_input_leaves_the_existing_store_untouched() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (mut s, rk) = new_store(dir_a.path(), "master");
        let backup = dir_a.path().join("b.essbak");
        s.export_backup(&backup, 1).unwrap();

        let dest = dir_b.path().join("org.ess");
        drop(OrgStore::create_with_params(&dest, "other", sample(), fast()).unwrap());
        let before = std::fs::read(&dest).unwrap();
        let assert_untouched = |r: Result<OrgStore<TestOrg>>| {
            assert!(r.is_err());
            assert_eq!(std::fs::read(&dest).unwrap(), before);
            assert!(!dest.with_extension("bak").exists());
            assert!(!dest.with_extension("tmp").exists());
        };
        let import =
            |src: &Path, how: Unlock<'_>| OrgStore::<TestOrg>::import_backup(src, &dest, how, true);

        // corrupted ciphertext, truncated file, garbage, missing file
        let bad = dir_b.path().join("bad.essbak");
        let mut v = read_json(&backup);
        flip_ct(&mut v, "body");
        write_json(&bad, &v);
        assert_untouched(import(&bad, Unlock::Password("master")));
        assert_untouched(import(&bad, Unlock::RecoveryKey(&rk)));

        let full = std::fs::read(&backup).unwrap();
        std::fs::write(&bad, &full[..full.len() / 2]).unwrap();
        assert_untouched(import(&bad, Unlock::Password("master")));
        std::fs::write(&bad, b"hello").unwrap();
        assert_untouched(import(&bad, Unlock::Password("master")));
        assert_untouched(import(
            &dir_b.path().join("nope"),
            Unlock::Password("master"),
        ));

        // wrong password / wrong recovery key on a good backup
        assert_untouched(import(&backup, Unlock::Password("nope")));
        assert_untouched(import(
            &backup,
            Unlock::RecoveryKey(&RecoveryKey::generate().to_display()),
        ));

        // absurd KDF in the backup header
        let mut v = read_json(&backup);
        v["kdf"]["m_kib"] = serde_json::json!(u32::MAX);
        write_json(&bad, &v);
        assert_untouched(import(&bad, Unlock::Password("master")));

        // a valid, decryptable file whose payload is not what we expect
        let (mut other, _) = OrgStore::create_with_params(
            &dir_a.path().join("o.ess"),
            "master",
            OtherPayload { unrelated: 1 },
            fast(),
        )
        .unwrap();
        let wrong_type = dir_a.path().join("wrong.essbak");
        other.export_backup(&wrong_type, 1).unwrap();
        assert_untouched(import(&wrong_type, Unlock::Password("master")));

        // importing a file onto itself
        assert!(matches!(
            OrgStore::<TestOrg>::import_backup(&backup, &backup, Unlock::Password("master"), true),
            Err(StoreError::Invalid(_))
        ));

        // and a good one still works afterwards
        assert!(import(&backup, Unlock::Password("master")).is_ok());
    }

    #[test]
    fn a_second_open_of_the_same_file_is_refused_until_the_first_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.ess");
        let (first, _) = new_store(dir.path(), "pw");
        // Two instances would each keep their own copy and the last save would undo the other's.
        assert!(matches!(OrgStore::<TestOrg>::open(&path, "pw"), Err(StoreError::Locked(_))));
        assert!(matches!(OrgStore::<TestOrg>::open_with_recovery(&path, "x", "n"), Err(StoreError::Locked(_))));
        drop(first);
        let again = OrgStore::<TestOrg>::open(&path, "pw").unwrap();
        // a different file is unaffected
        let other = dir.path().join("other.ess");
        assert!(OrgStore::create_with_params(&other, "pw", sample(), fast()).is_ok());
        drop(again);
    }

    #[test]
    fn a_backup_that_decrypts_but_fails_the_check_leaves_nothing_behind() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir_a.path(), "master");
        let backup = dir_a.path().join("b.essbak");
        s.export_backup(&backup, 1).unwrap();
        let dest = dir_b.path().join("org.ess");
        let r = OrgStore::<TestOrg>::import_backup_checked(&backup, &dest, Unlock::Password("master"), false, |_| Err("not usable".into()));
        assert!(matches!(r, Err(StoreError::Invalid(m)) if m == "not usable"));
        assert!(!dest.exists(), "nothing was written, so a second try is possible");
        let r = OrgStore::<TestOrg>::import_backup_checked(&backup, &dest, Unlock::Password("master"), false, |d| {
            assert_eq!(d.name, "acme");
            Ok(())
        });
        assert!(r.is_ok() && dest.exists());
    }

    #[test]
    fn exported_backup_has_its_own_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_store(dir.path(), "pw");
        let b = dir.path().join("b.essbak");
        s.export_backup(&b, 1).unwrap();
        let store_file = read_json(&dir.path().join("org.ess"));
        let backup = read_json(&b);
        // same content, but each serialization seals the body with a fresh nonce
        assert_ne!(store_file["body"]["nonce"], backup["body"]["nonce"]);
    }
}
