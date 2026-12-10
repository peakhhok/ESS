//! The organization's emergency key.
//!
//! One ordinary SSH key pair that belongs to the organization's host. Its *public* half is installed on
//! every server of the organization (for the host's own administration account only), so the host can
//! still get in when the certificate route is not available: the CA is lost, this PC is gone, or the
//! administration account has trouble. Its *private* half is kept only in sealed form (Argon2id +
//! XChaCha20-Poly1305) inside the organization file, under its own passphrase: whoever has the
//! organization file open still has to type the passphrase once more before the key can be used.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::crypto::{derive_kek, open_bytes, random_bytes, seal_bytes, KdfParams, SALT_LEN};
use ess_core::model::KeyEntry;
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The shortest passphrase accepted: the sealed key sits in a file that can be copied, so it must resist guessing.
pub const MIN_PASSPHRASE_CHARS: usize = 10;

const AAD: &[u8] = b"ess-org-emergency-key-v1";

/// The emergency key as stored: the public half in the clear, the private half sealed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyKey {
    /// `ssh-ed25519 AAAA… comment`: what the servers get.
    pub public: String,
    pub fingerprint: String,
    pub created_at: u64,
    kdf: KdfParams,
    salt: String,
    blob: String,
}

fn check_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(Error::Invalid(format!("비상 키 암호는 {MIN_PASSPHRASE_CHARS}자 이상이어야 합니다.")));
    }
    Ok(())
}

impl EmergencyKey {
    /// A fresh key pair, its private half sealed with `passphrase`.
    pub fn create(passphrase: &str, now: u64) -> Result<Self> {
        Self::create_with(passphrase, now, KdfParams::default())
    }

    #[doc(hidden)]
    pub fn create_fast_for_tests(passphrase: &str, now: u64) -> Result<Self> {
        Self::create_with(passphrase, now, KdfParams::insecure_fast_for_tests())
    }

    fn create_with(passphrase: &str, now: u64, kdf: KdfParams) -> Result<Self> {
        check_passphrase(passphrase)?;
        let key = ess_core::keys::generate_key("ess-organization-emergency", now)?;
        let json = ess_core::crypto::json_zeroizing(&key)?;
        let salt: [u8; SALT_LEN] = random_bytes();
        let kek = derive_kek(passphrase.as_bytes(), &salt, &kdf)?;
        let blob = seal_bytes(&kek, AAD, &json)?;
        Ok(Self { public: key.public_openssh.clone(), fingerprint: key.fingerprint.clone(), created_at: now, kdf, salt: B64.encode(salt), blob: B64.encode(blob) })
    }

    /// The private key, for a login. A wrong passphrase and a damaged file look the same on purpose.
    pub fn open(&self, passphrase: &str) -> Result<KeyEntry> {
        let salt = B64.decode(&self.salt).map_err(|_| Error::Decrypt)?;
        let blob = B64.decode(&self.blob).map_err(|_| Error::Decrypt)?;
        let kek = derive_kek(passphrase.as_bytes(), &salt, &self.kdf)?;
        let plain: Zeroizing<Vec<u8>> = open_bytes(&kek, AAD, &blob).map_err(|_| Error::Invalid("비상 키 암호가 맞지 않습니다.".into()))?;
        let entry: KeyEntry = serde_json::from_slice(&plain).map_err(|_| Error::Decrypt)?;
        if entry.public_openssh != self.public {
            return Err(Error::Decrypt);
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_opens_only_with_its_passphrase() {
        let k = EmergencyKey::create_fast_for_tests("correct horse battery", 1_700_000_000).unwrap();
        assert!(k.public.starts_with("ssh-ed25519 "));
        let e = k.open("correct horse battery").unwrap();
        assert_eq!(e.public_openssh, k.public);
        assert!(e.private_openssh.expose().contains("OPENSSH PRIVATE KEY"));
        assert!(k.open("correct horse batterz").is_err());
        assert!(k.open("").is_err());
    }

    #[test]
    fn short_passphrases_are_refused_and_each_key_is_new() {
        assert!(EmergencyKey::create_fast_for_tests("short", 1).is_err());
        let a = EmergencyKey::create_fast_for_tests("0123456789", 1).unwrap();
        let b = EmergencyKey::create_fast_for_tests("0123456789", 1).unwrap();
        assert_ne!(a.public, b.public);
    }

    #[test]
    fn the_stored_form_does_not_hold_the_private_key_in_the_clear() {
        let k = EmergencyKey::create_fast_for_tests("0123456789", 1).unwrap();
        let s = serde_json::to_string(&k).unwrap();
        assert!(!s.contains("PRIVATE KEY"));
        let back: EmergencyKey = serde_json::from_str(&s).unwrap();
        assert!(back.open("0123456789").is_ok());
        // A tampered blob is refused.
        let mut t = back.clone();
        t.blob = B64.encode(b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        assert!(t.open("0123456789").is_err());
    }
}
