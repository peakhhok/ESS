//! Login passwords: Argon2id hashing, verification, policy and initial-password generation.
//!
//! Pure functions only: no I/O, no clock. The stored form is a PHC string
//! (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`), so the parameters travel with the hash and
//! can be raised later; [`needs_rehash`] tells the caller to re-hash after a successful login.
//!
//! # Cost parameters
//!
//! The vault KDF in `ess-core` uses 64 MiB / 3 passes because it runs once per unlock and guards
//! the whole vault. A host login runs for every sign-in and the host is an ordinary Windows PC,
//! so we use **48 MiB (49152 KiB), 3 passes, 1 lane**: three quarters of the vault KDF's memory
//! with the same pass count. Measured with the ignored `timing_report` test: about 105 ms per
//! hash on a 4-core cloud sandbox (release build); a mini PC is typically 1.5-3x slower, i.e.
//! roughly 150-300 ms, inside the 100-300 ms target. This is well above the OWASP minimum for
//! Argon2id (19 MiB, t = 2, p = 1), and the lockout module limits online guessing in addition.
//! Stored hashes carry their parameters, so raising them later is just a new constant plus
//! [`needs_rehash`].

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use ess_core::crypto::random_bytes;
use thiserror::Error;
use zeroize::Zeroizing;

/// Memory cost of newly created hashes, in KiB (48 MiB).
pub const PARAMS_M_KIB: u32 = 48 * 1024;
/// Number of passes of newly created hashes.
pub const PARAMS_T: u32 = 3;
/// Degree of parallelism of newly created hashes.
pub const PARAMS_P: u32 = 1;

/// Minimum password length, counted in characters (not bytes).
pub const MIN_LENGTH: usize = 10;
/// Maximum accepted length in characters. Keeps a hostile client from sending megabytes.
pub const MAX_LENGTH: usize = 256;

/// Upper bounds accepted from a stored hash when verifying: a damaged or tampered file must not
/// make the host allocate gigabytes. Generous compared with [`PARAMS_M_KIB`] so old/new hashes work.
const VERIFY_MAX_M_KIB: u32 = 256 * 1024;
const VERIFY_MAX_T: u32 = 20;
const VERIFY_MAX_P: u32 = 16;

/// Readable alphabet for generated passwords: no `0 O 1 I` look-alikes (32 symbols = 5 bits each).
const READABLE: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Passwords of at least [`MIN_LENGTH`] characters that are still on every attacker's list.
/// Compared case-insensitively. Deliberately short: a real breach list belongs to a later step.
const COMMON: &[&str] = &[
    "1234567890",
    "0123456789",
    "12345678910",
    "123456789a",
    "1234567890123",
    "12345678901234",
    "0987654321",
    "1q2w3e4r5t",
    "1qaz2wsx3edc",
    "qwertyuiop",
    "qwertyuiopasdf",
    "qwerty1234",
    "qwerty12345",
    "qwerty123456",
    "asdfghjkl1",
    "asdfghjklqwerty",
    "abcdefghij",
    "abcd123456",
    "password12",
    "password123",
    "password1234",
    "password12345",
    "passw0rd123",
    "p@ssw0rd12",
    "p@ssword123",
    "iloveyou12",
    "iloveyou123",
    "letmein123",
    "welcome123",
    "welcome1234",
    "changeme123",
    "administrator",
    "adminadmin",
    "admin12345",
    "admin123456",
    "administrator1",
    "superadmin1",
    "easysecuressh",
    "easysecuressh1",
    "ess1234567",
    "dragon1234",
    "monkey1234",
    "football123",
    "baseball123",
    "sunshine123",
    "trustno1234",
    "zaq12wsxcde3",
    "000000000000",
    "1111111111",
    "aaaaaaaaaa",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PasswordError {
    #[error("비밀번호는 {min}자 이상이어야 합니다")]
    TooShort { min: usize },
    #[error("비밀번호는 {max}자를 넘을 수 없습니다")]
    TooLong { max: usize },
    #[error("비밀번호가 사용자 이름과 같습니다")]
    SameAsUsername,
    #[error("너무 흔하거나 추측하기 쉬운 비밀번호입니다")]
    TooCommon,
    #[error("비밀번호를 해시하지 못했습니다: {0}")]
    Hash(String),
}

pub type Result<T> = std::result::Result<T, PasswordError>;

fn current_params() -> Params {
    // The constants are valid by construction; `Params::new` only fails on out-of-range values.
    Params::new(PARAMS_M_KIB, PARAMS_T, PARAMS_P, None)
        .expect("constant argon2 parameters are valid")
}

fn hash_with(password: &str, params: Params) -> Result<String> {
    let salt_bytes: [u8; 16] = random_bytes();
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|e| PasswordError::Hash(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| PasswordError::Hash(e.to_string()))
}

/// Hash a password with Argon2id and a fresh random salt. Returns a PHC string for storage.
///
/// This does not apply the policy; call [`check_policy`] first for user-chosen passwords.
pub fn hash_password(password: &str) -> Result<String> {
    hash_with(password, current_params())
}

/// Check a password against a stored PHC hash. Comparison is constant time (done by the
/// `argon2` crate). A malformed or implausible hash string yields `false`; this never panics.
pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    let Ok(params) = Params::try_from(&parsed) else {
        return false;
    };
    if params.m_cost() > VERIFY_MAX_M_KIB
        || params.t_cost() > VERIFY_MAX_T
        || params.p_cost() > VERIFY_MAX_P
    {
        return false;
    }
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// True when the stored hash should be replaced after a successful login: it is not Argon2id
/// v19, its parameters differ from the current ones, or it cannot be parsed at all.
pub fn needs_rehash(hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return true;
    };
    if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(0x13) {
        return true;
    }
    match Params::try_from(&parsed) {
        Ok(p) => p.m_cost() != PARAMS_M_KIB || p.t_cost() != PARAMS_T || p.p_cost() != PARAMS_P,
        Err(_) => true,
    }
}

/// Policy for user-chosen passwords: length 10..=256 characters, not the user name
/// (case-insensitive), not on the short common-password list, not one repeated character.
pub fn check_policy(password: &str, username: &str) -> Result<()> {
    let len = password.chars().count();
    if len < MIN_LENGTH {
        return Err(PasswordError::TooShort { min: MIN_LENGTH });
    }
    if len > MAX_LENGTH {
        return Err(PasswordError::TooLong { max: MAX_LENGTH });
    }
    let lower = password.to_lowercase();
    if !username.is_empty() && lower == username.to_lowercase() {
        return Err(PasswordError::SameAsUsername);
    }
    let mut chars = lower.chars();
    let first = chars.next();
    if chars.all(|c| Some(c) == first) || COMMON.contains(&lower.as_str()) {
        return Err(PasswordError::TooCommon);
    }
    Ok(())
}

/// A random initial password an administrator can read out or print: four groups of four
/// symbols such as `K7QM-X3TD-9WEA-HP4R` (80 bits of entropy, no `0 O 1 I`). The user must
/// change it at first login.
pub fn generate_initial_password() -> Zeroizing<String> {
    let bytes: Zeroizing<[u8; 16]> = Zeroizing::new(random_bytes());
    let mut out = Zeroizing::new(String::with_capacity(19));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        // 32 symbols: the low 5 bits are uniform, no modulo bias.
        out.push(READABLE[(b & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters so unit tests stay fast; never used outside tests.
    fn fast_hash(pw: &str) -> String {
        hash_with(pw, Params::new(8, 1, 1, None).unwrap()).unwrap()
    }

    #[test]
    fn hash_and_verify_roundtrip_with_real_parameters() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=49152,t=3,p=1$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("correct horse batterz", &h));
        assert!(!needs_rehash(&h));
    }

    #[test]
    fn salts_differ() {
        assert_ne!(fast_hash("same password!"), fast_hash("same password!"));
    }

    #[test]
    fn verify_rejects_garbage_without_panicking() {
        for bad in [
            "",
            "plain",
            "$argon2id$",
            "$argon2id$v=19$m=8,t=1,p=1$$",
            "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$",
            "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
            "\u{0}\u{1}\u{2}",
        ] {
            assert!(!verify_password("x", bad), "{bad:?}");
        }
    }

    #[test]
    fn verify_refuses_absurd_parameters() {
        // 4 GiB memory request must be rejected before any allocation.
        let h = "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(!verify_password("x", h));
    }

    #[test]
    fn verify_is_exact_about_the_password() {
        let h = fast_hash("Exact-Case-Password");
        assert!(verify_password("Exact-Case-Password", &h));
        assert!(!verify_password("exact-case-password", &h));
        assert!(!verify_password("Exact-Case-Password ", &h));
        assert!(!verify_password("", &h));
    }

    #[test]
    fn unicode_and_empty_passwords_hash() {
        let h = fast_hash("비밀번호-열자-이상입니다");
        assert!(verify_password("비밀번호-열자-이상입니다", &h));
        let e = fast_hash("");
        assert!(verify_password("", &e));
        assert!(!verify_password("a", &e));
    }

    #[test]
    fn needs_rehash_detects_old_or_foreign_hashes() {
        assert!(needs_rehash(&fast_hash("whatever-password")));
        assert!(needs_rehash(""));
        assert!(needs_rehash("not a hash"));
        let wrong_kind = hash_with_algo_argon2i();
        assert!(needs_rehash(&wrong_kind));
    }

    fn hash_with_algo_argon2i() -> String {
        let salt = SaltString::encode_b64(&[7u8; 16]).unwrap();
        Argon2::new(
            Algorithm::Argon2i,
            Version::V0x13,
            Params::new(PARAMS_M_KIB, PARAMS_T, PARAMS_P, None).unwrap(),
        )
        .hash_password(b"x", &salt)
        .unwrap()
        .to_string()
    }

    #[test]
    fn policy_length_boundary() {
        assert_eq!(
            check_policy("abcdefg12", "bob"),
            Err(PasswordError::TooShort { min: 10 })
        );
        assert_eq!(
            check_policy("", "bob"),
            Err(PasswordError::TooShort { min: 10 })
        );
        assert!(check_policy("abcdefg123", "bob").is_ok());
        // Characters, not bytes: 10 Hangul syllables are 30 bytes but exactly 10 characters.
        assert!(check_policy("가나다라마바사아자차", "bob").is_ok());
        assert!(check_policy("가나다라마바사아자", "bob").is_err());
    }

    #[test]
    fn policy_maximum_length() {
        let ok = "aB3".repeat(80); // 240 chars
        assert!(check_policy(&ok, "bob").is_ok());
        let at_max: String = ok
            .chars()
            .chain("xxxxxxxxxxxxxxxx".chars())
            .take(MAX_LENGTH)
            .collect();
        assert!(check_policy(&at_max, "bob").is_ok());
        let over: String = at_max + "x";
        assert_eq!(
            check_policy(&over, "bob"),
            Err(PasswordError::TooLong { max: 256 })
        );
    }

    #[test]
    fn policy_rejects_username_and_common() {
        assert_eq!(
            check_policy("alice-admin", "Alice-Admin"),
            Err(PasswordError::SameAsUsername)
        );
        assert_eq!(
            check_policy("Password123", "bob"),
            Err(PasswordError::TooCommon)
        );
        assert_eq!(
            check_policy("QWERTYUIOP", "bob"),
            Err(PasswordError::TooCommon)
        );
        assert_eq!(
            check_policy("1234567890", "bob"),
            Err(PasswordError::TooCommon)
        );
        assert_eq!(
            check_policy("zzzzzzzzzzzz", "bob"),
            Err(PasswordError::TooCommon)
        );
        assert!(check_policy("Tr0ub4dor&3-horse", "bob").is_ok());
    }

    #[test]
    fn username_match_with_empty_username_is_ignored() {
        assert!(check_policy("Tr0ub4dor&3-horse", "").is_ok());
    }

    #[test]
    fn common_list_entries_are_lowercase_and_long_enough() {
        for c in COMMON {
            assert_eq!(*c, c.to_lowercase());
            assert!(
                c.chars().count() >= MIN_LENGTH,
                "{c} would be rejected as too short anyway"
            );
        }
    }

    #[test]
    fn initial_password_shape_and_policy() {
        for _ in 0..50 {
            let p = generate_initial_password();
            assert_eq!(p.len(), 19);
            let groups: Vec<&str> = p.split('-').collect();
            assert_eq!(groups.len(), 4);
            for g in groups {
                assert_eq!(g.len(), 4);
                assert!(g.bytes().all(|b| READABLE.contains(&b)));
            }
            assert!(!p.contains(['0', 'O', '1', 'I', 'l']));
            assert!(check_policy(&p, "alice").is_ok());
        }
        assert_ne!(*generate_initial_password(), *generate_initial_password());
    }

    #[test]
    fn readable_alphabet_has_32_unique_symbols() {
        let mut v = READABLE.to_vec();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), 32);
    }

    /// Run with `cargo test --release -p ess-host timing_report -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn timing_report() {
        let t = std::time::Instant::now();
        let h = hash_password("timing-test-password").unwrap();
        let hash_ms = t.elapsed().as_millis();
        let t = std::time::Instant::now();
        assert!(verify_password("timing-test-password", &h));
        println!("hash {hash_ms} ms, verify {} ms", t.elapsed().as_millis());
    }
}
