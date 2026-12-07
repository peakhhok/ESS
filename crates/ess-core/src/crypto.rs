//! Cryptographic primitives. Only well-reviewed RustCrypto building blocks are used:
//! Argon2id (password KDF), XChaCha20-Poly1305 (AEAD), HKDF-SHA256 (recovery key).

use crate::error::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// Argon2id cost parameters, stored in the vault header so they can be raised later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB, 3 passes: comfortably above the OWASP minimum, ~0.2-0.5 s on a mini PC.
        Self { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

impl KdfParams {
    /// Very cheap parameters. ONLY for tests; never use for real vaults.
    #[doc(hidden)]
    pub fn insecure_fast_for_tests() -> Self {
        Self { m_kib: 8, t: 1, p: 1 }
    }

    /// Reject absurd values from a tampered file (memory-exhaustion DoS) or weak ones.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.m_kib > 1024 * 1024 || self.t > 20 || self.p == 0 || self.p > 16 {
            return Err(Error::Format("kdf parameters out of range".into()));
        }
        Ok(())
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn derive_kek(password: &[u8], salt: &[u8], p: &KdfParams) -> Result<SecretKey> {
    p.validate()?;
    let params = Params::new(p.m_kib, p.t, p.p, Some(KEY_LEN))
        .map_err(|e| Error::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, &mut *out)
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(out)
}

/// A nonce + ciphertext pair, base64 encoded for the JSON container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: String,
    pub ct: String,
}

/// A growing byte buffer that wipes every earlier block when it has to move to a bigger one.
/// `serde_json::to_vec` grows a plain `Vec` by reallocating, which leaves each outgrown copy of
/// the (secret) JSON behind in freed memory; this writer does not.
struct WipingBuf(Zeroizing<Vec<u8>>);

impl std::io::Write for WipingBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let need = self.0.len() + data.len();
        if need > self.0.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(need.max(self.0.capacity() * 2).max(4096)));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger; // the old block is zeroed as it is dropped
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `serde_json::to_vec` for secret data: the result is wiped on drop and no half-finished copy is
/// left behind while it grows.
pub fn json_zeroizing<T: serde::Serialize + ?Sized>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut w = WipingBuf(Zeroizing::new(Vec::with_capacity(4096)));
    serde_json::to_writer(&mut w, value)?;
    Ok(w.0)
}

/// Encrypt with a fresh random 192-bit nonce (safe to generate randomly with XChaCha).
/// `aad` is authenticated but not encrypted; it binds the ciphertext to its context.
pub fn seal(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Crypto("encryption failed".into()))?;
    Ok(Sealed { nonce: B64.encode(nonce), ct: B64.encode(ct) })
}

/// Like [`seal`], but as raw bytes `nonce || ciphertext` (for files that hold many small records).
pub fn seal_bytes(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Crypto("encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_bytes(key: &SecretKey, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(Error::Decrypt);
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

pub fn open(key: &SecretKey, aad: &[u8], sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = B64.decode(&sealed.nonce).map_err(|_| Error::Decrypt)?;
    if nonce.len() != NONCE_LEN {
        return Err(Error::Decrypt);
    }
    let ct = B64.decode(&sealed.ct).map_err(|_| Error::Decrypt)?;
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// 256-bit random recovery secret, shown once to the user (print it, store it offline).
/// Displayed as base32 groups with a 2-byte checksum so typos are caught before use.
pub struct RecoveryKey(SecretKey);

impl RecoveryKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random_bytes()))
    }

    fn checksum(key: &[u8; KEY_LEN]) -> [u8; 2] {
        let d = Sha256::digest(key);
        [d[0], d[1]]
    }

    pub fn to_display(&self) -> String {
        let mut raw = Zeroizing::new(Vec::with_capacity(KEY_LEN + 2));
        raw.extend_from_slice(self.0.as_slice());
        raw.extend_from_slice(&Self::checksum(&self.0));
        let s = data_encoding::BASE32_NOPAD.encode(&raw);
        s.as_bytes()
            .chunks(5)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn parse(input: &str) -> Result<Self> {
        let cleaned: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let raw = data_encoding::BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|_| Error::InvalidRecoveryKey)?;
        let raw = Zeroizing::new(raw);
        if raw.len() != KEY_LEN + 2 {
            return Err(Error::InvalidRecoveryKey);
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&raw[..KEY_LEN]);
        if raw[KEY_LEN..] != Self::checksum(&key) {
            return Err(Error::InvalidRecoveryKey);
        }
        Ok(Self(key))
    }

    /// Derive the key-encryption key for the vault's recovery slot.
    pub fn kek(&self, salt: &[u8]) -> Result<SecretKey> {
        let hk = Hkdf::<Sha256>::new(Some(salt), self.0.as_slice());
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(b"ess-recovery-kek-v1", &mut *out)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams::insecure_fast_for_tests()
    }

    #[test]
    fn seal_open_roundtrip() {
        let k = derive_kek(b"pw", &[1; 16], &fast()).unwrap();
        let s = seal(&k, b"ctx", b"hello").unwrap();
        assert_eq!(open(&k, b"ctx", &s).unwrap().as_slice(), b"hello");
    }

    #[test]
    fn wrong_key_aad_or_tamper_fails() {
        let k = derive_kek(b"pw", &[1; 16], &fast()).unwrap();
        let k2 = derive_kek(b"pw2", &[1; 16], &fast()).unwrap();
        let s = seal(&k, b"ctx", b"hello").unwrap();
        assert!(matches!(open(&k2, b"ctx", &s), Err(Error::Decrypt)));
        assert!(matches!(open(&k, b"other", &s), Err(Error::Decrypt)));
        let mut bad = s.clone();
        let mut ct = B64.decode(&bad.ct).unwrap();
        ct[0] ^= 1;
        bad.ct = B64.encode(ct);
        assert!(matches!(open(&k, b"ctx", &bad), Err(Error::Decrypt)));
    }

    #[test]
    fn nonces_are_unique() {
        let k = derive_kek(b"pw", &[1; 16], &fast()).unwrap();
        let a = seal(&k, b"", b"x").unwrap();
        let b = seal(&k, b"", b"x").unwrap();
        assert_ne!(a.nonce, b.nonce);
    }

    #[test]
    fn recovery_key_roundtrip_and_typo_detection() {
        let rk = RecoveryKey::generate();
        let shown = rk.to_display();
        let parsed = RecoveryKey::parse(&shown.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(parsed.kek(&[7; 16]).unwrap().as_slice(), rk.kek(&[7; 16]).unwrap().as_slice());
        // flip one character
        let mut chars: Vec<char> = shown.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(RecoveryKey::parse(&typo).is_err());
        assert!(RecoveryKey::parse("not a key").is_err());
    }

    #[test]
    fn kdf_params_are_bounded() {
        let evil = KdfParams { m_kib: u32::MAX, t: 1, p: 1 };
        assert!(derive_kek(b"x", &[0; 16], &evil).is_err());
    }

    #[test]
    fn json_zeroizing_matches_to_vec_for_small_and_large_values() {
        let small = serde_json::json!({"a": 1, "b": ["x", "y"]});
        assert_eq!(&**json_zeroizing(&small).unwrap(), &serde_json::to_vec(&small).unwrap()[..]);
        let large: Vec<String> = (0..5000).map(|i| format!("secret-value-{i}")).collect();
        let got = json_zeroizing(&large).unwrap();
        assert_eq!(&**got, &serde_json::to_vec(&large).unwrap()[..]);
        assert!(got.len() > 4096 * 2, "grew several times");
    }
}
