//! 계정·권한 > 통합: what the accounts of several servers looked like at the last scan, so the screen can show it
//! again without connecting to anything.
//!
//! One file: `"ESSACC1\n"` and then `nonce(24) || AEAD ciphertext` of the JSON the screen put together. The key
//! comes from the vault's data key ([`derive_key`]), so it can be read only while the vault is unlocked. It is a
//! cache: a file that does not open (another vault, damaged) counts as "never scanned".

use crate::crypto::{self, SecretKey, KEY_LEN};
use crate::error::{Error, Result};
use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha256;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ESSACC1\n";
/// A snapshot larger than this is neither written nor read.
const MAX_FILE: usize = 16 * 1024 * 1024;

pub fn derive_key(dek: &SecretKey) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(b"ESS account overview"), dek.as_slice());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"ESS account overview key v1", &mut *out).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

pub fn save(path: &Path, key: &SecretKey, value: &Value) -> Result<()> {
    let json = serde_json::to_vec(value)?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&crypto::seal_bytes(key, MAGIC, &json)?);
    if out.len() > MAX_FILE {
        return Err(Error::Invalid("account overview too large".into()));
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &out)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load(path: &Path, key: &SecretKey) -> Option<Value> {
    if fs::metadata(path).ok()?.len() > MAX_FILE as u64 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let sealed = bytes.strip_prefix(MAGIC.as_slice())?;
    let plain = crypto::open_bytes(key, MAGIC, sealed).ok()?;
    serde_json::from_slice(&plain).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_encrypted_and_read_back_only_with_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounts-overview.essacc");
        let key = derive_key(&Zeroizing::new([7u8; KEY_LEN]));
        assert!(load(&path, &key).is_none(), "never scanned");
        let v = serde_json::json!({"servers": {"a1": {"accounts": [{"name": "kim-the-admin"}]}}});
        save(&path, &key, &v).unwrap();
        assert_eq!(load(&path, &key).unwrap(), v);
        assert!(!fs::read(&path).unwrap().windows(13).any(|w| w == b"kim-the-admin"), "names are not readable in the file");
        assert!(load(&path, &derive_key(&Zeroizing::new([8u8; KEY_LEN]))).is_none());
        fs::write(&path, b"ESSACC1\nshort").unwrap();
        assert!(load(&path, &key).is_none());
    }
}
