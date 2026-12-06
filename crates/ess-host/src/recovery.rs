//! One-time recovery codes for when the authenticator app is lost.
//!
//! [`generate`] returns the codes to show **once** and the hashes to store. [`consume`] checks an
//! entered code against the stored hashes and removes the one that matched, so a code works once.
//!
//! # Why a fast hash is acceptable here
//!
//! Passwords are low-entropy and need a slow, memory-hard hash (see `password`). A recovery code
//! is 8 symbols drawn uniformly from a 32-symbol alphabet straight from the OS random generator:
//! 40 bits of entropy that no dictionary or pattern shortens. A slow hash adds nothing to such
//! input except cost; what protects it is that the hash list is only ever stored inside the
//! encrypted organization file, that using a code still needs the account password, and that the
//! login lockout limits online guessing. The hash is domain separated (`ess-recovery-v1`) so the
//! same digest cannot be reused from, or for, any other SHA-256 use.
//!
//! Honest limit: if the hash list ever leaked *and* an attacker had a GPU farm, 2^40 guesses is
//! hours of work, not impossible. That is why the list lives only inside the encrypted
//! organization file and why a recovery code never replaces the password.

use ess_core::crypto::random_bytes;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// How many codes a user gets (`docs/ORG_DESIGN.md`).
pub const CODE_COUNT: usize = 10;
/// Symbols per code, without the hyphen: 8 x 5 bits = 40 bits of entropy.
pub const CODE_CHARS: usize = 8;

/// 32 symbols (5 bits each), no look-alikes: no `0 O 1 I`.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const DOMAIN: &[u8] = b"ess-recovery-v1\0";

/// Uppercase and drop hyphens and whitespace, so `abcd-efgh`, `ABCD EFGH` and `ABCDEFGH` are equal.
fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .flat_map(char::to_uppercase)
        .collect()
}

/// Lowercase hex SHA-256 over the domain tag and the normalized code.
fn hash_normalized(normalized: &str) -> String {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(normalized.as_bytes());
    data_encoding::HEXLOWER.encode(&h.finalize())
}

fn random_code() -> String {
    let bytes: [u8; CODE_CHARS] = random_bytes();
    let mut s = String::with_capacity(CODE_CHARS + 1);
    for (i, b) in bytes.iter().enumerate() {
        if i == CODE_CHARS / 2 {
            s.push('-');
        }
        // 32 symbols: the low 5 bits are uniform, no modulo bias.
        s.push(ALPHABET[(b & 31) as usize] as char);
    }
    s
}

/// Create `count` distinct codes (`XXXX-XXXX`). Returns `(shown_once, hashes)`: show the first
/// list to the user a single time and never store it; store the second, in the same order.
pub fn generate(count: usize) -> (Vec<String>, Vec<String>) {
    let mut codes: Vec<String> = Vec::with_capacity(count);
    let mut hashes: Vec<String> = Vec::with_capacity(count);
    while codes.len() < count {
        let code = random_code();
        let hash = hash_normalized(&normalize(&code));
        // A repeat among a handful of 40-bit codes is astronomically unlikely, but cheap to rule out.
        if hashes.contains(&hash) {
            continue;
        }
        codes.push(code);
        hashes.push(hash);
    }
    (codes, hashes)
}

/// Check `entered` against all stored hashes and remove the matching one. Returns `true` when a
/// code was accepted. Every stored hash is compared in constant time without stopping at the
/// first match, so timing does not reveal which entry (or how many) matched. A code that was
/// already consumed is no longer in the list and therefore fails.
pub fn consume(hashes: &mut Vec<String>, entered: &str) -> bool {
    let normalized = normalize(entered);
    // Length and alphabet of the *input* are not secret; reject cheaply and never hash junk.
    if normalized.len() != CODE_CHARS || !normalized.bytes().all(|b| ALPHABET.contains(&b)) {
        return false;
    }
    let candidate = hash_normalized(&normalized);
    let mut found: Option<usize> = None;
    for (i, stored) in hashes.iter().enumerate() {
        if bool::from(stored.as_bytes().ct_eq(candidate.as_bytes())) {
            found = Some(i);
        }
    }
    match found {
        Some(i) => {
            hashes.remove(i);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ten_distinct_well_formed_codes() {
        let (codes, hashes) = generate(CODE_COUNT);
        assert_eq!(codes.len(), 10);
        assert_eq!(hashes.len(), 10);
        for c in &codes {
            assert_eq!(c.len(), 9);
            assert_eq!(c.as_bytes()[4], b'-');
            assert!(
                c.bytes()
                    .filter(|b| *b != b'-')
                    .all(|b| ALPHABET.contains(&b)),
                "{c}"
            );
            assert!(!c.contains(['0', 'O', '1', 'I']));
        }
        let mut sorted = codes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 10);
        let mut hs = hashes.clone();
        hs.sort();
        hs.dedup();
        assert_eq!(hs.len(), 10);
    }

    #[test]
    fn entropy_is_at_least_40_bits() {
        assert!(CODE_CHARS as u32 * ALPHABET.len().ilog2() >= 40);
        let mut v = ALPHABET.to_vec();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), 32);
    }

    #[test]
    fn hashes_are_sha256_hex_and_never_contain_the_code() {
        let (codes, hashes) = generate(3);
        for (c, h) in codes.iter().zip(&hashes) {
            assert_eq!(h.len(), 64);
            assert!(h
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
            assert!(!h.to_uppercase().contains(&normalize(c)));
        }
    }

    #[test]
    fn known_hash_vector() {
        // Pins the exact construction: SHA-256 over the domain tag, then the normalized code.
        let mut h = Sha256::new();
        h.update(b"ess-recovery-v1\0ABCDEFGH");
        assert_eq!(
            hash_normalized("ABCDEFGH"),
            data_encoding::HEXLOWER.encode(&h.finalize())
        );
        assert_ne!(hash_normalized("ABCDEFGH"), hash_normalized("ABCDEFGJ"));
    }

    #[test]
    fn zero_codes() {
        let (c, h) = generate(0);
        assert!(c.is_empty() && h.is_empty());
    }

    #[test]
    fn consume_accepts_once_then_fails() {
        let (codes, mut hashes) = generate(CODE_COUNT);
        assert!(consume(&mut hashes, &codes[3]));
        assert_eq!(hashes.len(), 9);
        assert!(!consume(&mut hashes, &codes[3]), "second use must fail");
        assert_eq!(hashes.len(), 9);
        // The other nine still work, in any order.
        for i in (0..10).rev().filter(|i| *i != 3) {
            assert!(consume(&mut hashes, &codes[i]), "code {i}");
        }
        assert!(hashes.is_empty());
        assert!(!consume(&mut hashes, &codes[0]));
    }

    #[test]
    fn consume_normalizes_input() {
        let (codes, mut hashes) = generate(4);
        let c = &codes[0];
        let no_hyphen = c.replace('-', "").to_lowercase();
        assert!(consume(&mut hashes, &no_hyphen));
        let spaced = format!("  {}  ", codes[1].replace('-', " ").to_lowercase());
        assert!(consume(&mut hashes, &spaced));
        assert!(consume(&mut hashes, &codes[2].to_lowercase()));
        assert_eq!(hashes.len(), 1);
    }

    #[test]
    fn consume_rejects_wrong_and_malformed_input_and_keeps_hashes() {
        let (codes, mut hashes) = generate(CODE_COUNT);
        let before = hashes.clone();
        let mut near = codes[0].clone().into_bytes();
        near[0] = if near[0] == b'A' { b'B' } else { b'A' };
        let near = String::from_utf8(near).unwrap();
        let junk = [
            "",
            "-",
            "ABCD",
            "ABCD-EFGH-JKLM",
            "0000-0000",
            "ABCD-EFG!",
            "😀😀😀😀-😀😀😀😀",
            &"A".repeat(100_000),
            &near,
        ];
        for j in junk {
            assert!(!consume(&mut hashes, j), "{j:.20?}");
        }
        assert_eq!(hashes, before);
    }

    #[test]
    fn consume_with_empty_list_or_garbage_entries() {
        let mut empty: Vec<String> = Vec::new();
        assert!(!consume(&mut empty, "ABCD-EFGH"));
        let mut garbage = vec!["short".to_string(), String::new(), "x".repeat(200)];
        assert!(!consume(&mut garbage, "ABCD-EFGH"));
        assert_eq!(garbage.len(), 3);
    }

    #[test]
    fn duplicate_hash_entries_only_lose_one() {
        let h = hash_normalized("ABCDEFGH");
        let mut hashes = vec![h.clone(), h];
        assert!(consume(&mut hashes, "ABCD-EFGH"));
        assert_eq!(hashes.len(), 1);
    }

    #[test]
    fn codes_from_one_set_do_not_open_another() {
        let (codes_a, _) = generate(5);
        let (_, mut hashes_b) = generate(5);
        for c in &codes_a {
            assert!(!consume(&mut hashes_b, c));
        }
    }
}
