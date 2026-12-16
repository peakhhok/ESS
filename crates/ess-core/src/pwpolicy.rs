//! Rules a stored account password must follow, and generating one that does.
//!
//! The rules are kept with the vault entry, so a rotation always produces a password the server's
//! own policy (length, upper case, digits …) will accept. Generation uses the operating system's
//! random source; every required kind of character is guaranteed to appear.

use crate::crypto::random_bytes;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGIT: &str = "0123456789";
/// Symbols every shell, PAM stack and `chpasswd` handles without trouble (no quotes, backslash, space or colon).
const SYMBOL: &str = "!@#%^*-_=+.,?";
/// Characters that are easy to mix up when read aloud or typed from paper.
const AMBIGUOUS: &str = "0O1lI|";

pub const MIN_LEN: u8 = 8;
pub const MAX_LEN: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// Length of a generated password (8–64).
    pub min_len: u8,
    pub upper: bool,
    pub lower: bool,
    pub digit: bool,
    pub symbol: bool,
    /// Leave out characters such as `0 O 1 l I |`.
    pub no_ambiguous: bool,
    /// Days after which the password is reminded to be rotated; 0 = never.
    pub max_age_days: u32,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { min_len: 16, upper: true, lower: true, digit: true, symbol: true, no_ambiguous: true, max_age_days: 90 }
    }
}

/// An unbiased random number in `0..n`.
fn below(n: usize) -> usize {
    let n = n as u32;
    let limit = u32::MAX - (u32::MAX % n);
    loop {
        let v = u32::from_le_bytes(random_bytes::<4>());
        if v < limit {
            return (v % n) as usize;
        }
    }
}

impl PasswordPolicy {
    pub fn validate(&self) -> Result<()> {
        if !(MIN_LEN..=MAX_LEN).contains(&self.min_len) {
            return Err(Error::Invalid(format!("password length must be {MIN_LEN}–{MAX_LEN}")));
        }
        if !(self.upper || self.lower || self.digit || self.symbol) {
            return Err(Error::Invalid("pick at least one kind of character".into()));
        }
        if self.max_age_days > 3650 {
            return Err(Error::Invalid("rotation reminder must be at most 3650 days".into()));
        }
        Ok(())
    }

    /// The character sets that are switched on (ambiguous characters removed when asked).
    fn classes(&self) -> Vec<Vec<char>> {
        [(self.upper, UPPER), (self.lower, LOWER), (self.digit, DIGIT), (self.symbol, SYMBOL)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, set)| set.chars().filter(|c| !(self.no_ambiguous && AMBIGUOUS.contains(*c))).collect())
            .collect()
    }

    /// A new random password that satisfies the policy.
    pub fn generate(&self) -> Result<String> {
        self.validate()?;
        let classes = self.classes();
        let all: Vec<char> = classes.iter().flatten().copied().collect();
        let mut out: Vec<char> = classes.iter().map(|c| c[below(c.len())]).collect();
        while out.len() < self.min_len as usize {
            out.push(all[below(all.len())]);
        }
        // Fisher–Yates, so the guaranteed characters do not always sit at the front.
        for i in (1..out.len()).rev() {
            out.swap(i, below(i + 1));
        }
        Ok(out.into_iter().collect())
    }

    /// What `password` lacks, in plain words (empty = it follows the policy).
    pub fn unmet(&self, password: &str) -> Vec<&'static str> {
        let mut v = Vec::new();
        if password.chars().count() < self.min_len as usize {
            v.push("길이가 모자랍니다");
        }
        let has = |set: &str| password.chars().any(|c| set.contains(c));
        if self.upper && !has(UPPER) {
            v.push("대문자가 없습니다");
        }
        if self.lower && !has(LOWER) {
            v.push("소문자가 없습니다");
        }
        if self.digit && !has(DIGIT) {
            v.push("숫자가 없습니다");
        }
        if self.symbol && !password.chars().any(|c| !c.is_ascii_alphanumeric()) {
            v.push("기호가 없습니다");
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_password_always_follows_the_policy() {
        for (len, u, l, d, s) in [(16, true, true, true, true), (8, true, true, true, true), (12, true, false, true, false), (20, false, false, false, true), (64, true, true, true, true), (8, false, true, false, false)] {
            let p = PasswordPolicy { min_len: len, upper: u, lower: l, digit: d, symbol: s, no_ambiguous: true, max_age_days: 0 };
            for _ in 0..200 {
                let pw = p.generate().unwrap();
                assert_eq!(pw.chars().count(), len as usize);
                assert!(p.unmet(&pw).is_empty(), "{pw}: {:?}", p.unmet(&pw));
                assert!(!pw.chars().any(|c| AMBIGUOUS.contains(c)), "{pw}");
                assert!(pw.chars().all(|c| (u && UPPER.contains(c)) || (l && LOWER.contains(c)) || (d && DIGIT.contains(c)) || (s && SYMBOL.contains(c))), "{pw}");
            }
        }
    }

    #[test]
    fn ambiguous_characters_come_back_when_allowed_and_two_passwords_differ() {
        let p = PasswordPolicy { no_ambiguous: false, ..Default::default() };
        let seen: String = (0..400).map(|_| p.generate().unwrap()).collect();
        assert!(AMBIGUOUS.chars().any(|c| seen.contains(c)));
        assert_ne!(p.generate().unwrap(), p.generate().unwrap());
    }

    #[test]
    fn nonsense_policies_are_refused() {
        assert!(PasswordPolicy { min_len: 7, ..Default::default() }.generate().is_err());
        assert!(PasswordPolicy { min_len: 65, ..Default::default() }.generate().is_err());
        assert!(PasswordPolicy { upper: false, lower: false, digit: false, symbol: false, ..Default::default() }.validate().is_err());
        assert!(PasswordPolicy { max_age_days: 5000, ..Default::default() }.validate().is_err());
        assert!(PasswordPolicy::default().validate().is_ok());
    }

    #[test]
    fn unmet_names_what_is_missing() {
        let p = PasswordPolicy::default();
        assert_eq!(p.unmet("abc"), ["길이가 모자랍니다", "대문자가 없습니다", "숫자가 없습니다", "기호가 없습니다"]);
        assert!(p.unmet("Abcdefghijklmn1!").is_empty());
    }

    #[test]
    fn the_distribution_is_not_obviously_biased() {
        let mut counts = [0usize; 10];
        for _ in 0..20_000 {
            counts[below(10)] += 1;
        }
        assert!(counts.iter().all(|&c| (1700..2300).contains(&c)), "{counts:?}");
    }
}
