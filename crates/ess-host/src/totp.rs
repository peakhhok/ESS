//! TOTP (RFC 6238) exactly as Google Authenticator and compatible apps expect it:
//! HMAC-SHA1, 6 digits, 30 second step, 20-byte secret, base32 for manual entry.
//!
//! Pure functions: the current time is a parameter (unix seconds), never read from a clock.
//!
//! One-time use is enforced by the caller storing the step returned by [`verify`] as
//! `last_used_step` and passing it back next time; any code whose step is not newer is rejected.
//! That also rejects the older neighbouring step after a login, which is intended.

use ess_core::crypto::random_bytes;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use zeroize::Zeroizing;

/// Length of the shared secret in bytes (160 bits, the RFC 4226 recommendation).
pub const SECRET_LEN: usize = 20;
/// Digits shown by the authenticator app.
pub const DIGITS: u32 = 6;
/// Seconds per time step.
pub const STEP_SECS: u64 = 30;
/// How many steps before and after the current one are accepted (clock drift tolerance).
pub const WINDOW: u64 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TotpError {
    /// Not exactly 6 ASCII digits.
    #[error("인증 코드는 숫자 6자리여야 합니다")]
    BadFormat,
    /// Well-formed but does not match any accepted step.
    #[error("인증 코드가 올바르지 않습니다")]
    Mismatch,
    /// The code is valid but its step was already used (or is older than the last used one).
    #[error("이미 사용한 인증 코드입니다. 다음 코드가 나올 때까지 기다리세요")]
    Replayed,
}

/// A fresh random 20-byte secret. Wiped from memory on drop.
pub fn generate_secret() -> Zeroizing<[u8; SECRET_LEN]> {
    Zeroizing::new(random_bytes())
}

/// Base32 for manual entry in an authenticator app: uppercase, no padding.
pub fn base32(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// Percent-encode everything except RFC 3986 unreserved characters (UTF-8 bytes, uppercase hex).
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `otpauth://` URI for the QR code, following the Google Authenticator key-URI format.
/// The label is `issuer:account`; a `:` inside either part is percent-encoded so the label stays
/// unambiguous. Algorithm, digits and period are written out explicitly (they are the defaults).
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    let issuer = percent_encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        account = percent_encode(account),
        secret = base32(secret),
    )
}

/// HOTP (RFC 4226) with dynamic truncation, for 1..=9 digits.
fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 10u32.pow(digits)
}

fn format_code(value: u32, digits: u32) -> String {
    format!("{value:0width$}", width = digits as usize)
}

fn step_of(unix_time: u64) -> u64 {
    unix_time / STEP_SECS
}

/// The code an authenticator app shows at `unix_time`, as 6 zero-padded digits.
pub fn code_at(secret: &[u8], unix_time: u64) -> String {
    format_code(hotp(secret, step_of(unix_time), DIGITS), DIGITS)
}

/// Check a user-entered code at `unix_time`.
///
/// Accepts the current step and one step either side (about ±30 s). Returns the matched step,
/// which the caller must store and pass back as `last_used_step`; any step `<= last_used_step`
/// is rejected as [`TotpError::Replayed`]. Surrounding whitespace is ignored. Input that is not
/// exactly 6 ASCII digits is [`TotpError::BadFormat`]. The comparison against all candidate
/// steps is constant time and does not stop at the first match.
pub fn verify(
    secret: &[u8],
    code: &str,
    unix_time: u64,
    last_used_step: Option<u64>,
) -> Result<u64, TotpError> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TotpError::BadFormat);
    }
    let now_step = step_of(unix_time);
    let first = now_step.saturating_sub(WINDOW);
    let last = now_step.saturating_add(WINDOW);

    let mut best_fresh: Option<u64> = None;
    let mut any_match = Choice::from(0);
    for step in first..=last {
        let expected = format_code(hotp(secret, step, DIGITS), DIGITS);
        let hit = expected.as_bytes().ct_eq(code.as_bytes());
        any_match |= hit;
        let fresh = last_used_step.map_or(true, |l| step > l);
        if bool::from(hit) && fresh {
            // Later steps win so an accepted code always moves `last_used_step` forward.
            best_fresh = Some(step);
        }
    }
    match (best_fresh, bool::from(any_match)) {
        (Some(step), _) => Ok(step),
        (None, true) => Err(TotpError::Replayed),
        (None, false) => Err(TotpError::Mismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    /// RFC 6238 appendix B, SHA1 rows (8-digit values).
    const RFC_VECTORS: &[(u64, u32)] = &[
        (59, 94287082),
        (1111111109, 7081804),
        (1111111111, 14050471),
        (1234567890, 89005924),
        (2000000000, 69279037),
        (20000000000, 65353130),
    ];

    #[test]
    fn rfc6238_sha1_vectors_8_digits() {
        for &(t, expected) in RFC_VECTORS {
            assert_eq!(hotp(RFC_SECRET, t / STEP_SECS, 8), expected, "t={t}");
        }
    }

    #[test]
    fn rfc4226_hotp_vectors() {
        // RFC 4226 appendix D, 6 digits, counters 0..=9.
        let expected = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (counter, want) in expected.iter().enumerate() {
            assert_eq!(hotp(RFC_SECRET, counter as u64, 6), *want);
        }
    }

    #[test]
    fn six_digit_codes_match_rfc_vectors() {
        // The 6-digit code is the last six digits of the 8-digit one.
        assert_eq!(code_at(RFC_SECRET, 59), "287082");
        assert_eq!(code_at(RFC_SECRET, 1111111109), "081804");
        assert_eq!(code_at(RFC_SECRET, 1111111111), "050471");
        assert_eq!(code_at(RFC_SECRET, 1234567890), "005924");
        assert_eq!(code_at(RFC_SECRET, 2000000000), "279037");
        assert_eq!(code_at(RFC_SECRET, 20000000000), "353130");
    }

    #[test]
    fn base32_of_the_rfc_secret_is_the_well_known_string() {
        assert_eq!(base32(RFC_SECRET), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32(&[0xff; 20]).len(), 32);
        assert!(!base32(&[1, 2, 3]).contains('='));
    }

    #[test]
    fn base32_roundtrips_and_is_uppercase() {
        let s = generate_secret();
        let enc = base32(&*s);
        assert_eq!(enc.len(), 32);
        assert_eq!(enc, enc.to_uppercase());
        assert_eq!(
            data_encoding::BASE32_NOPAD.decode(enc.as_bytes()).unwrap(),
            s.to_vec()
        );
    }

    #[test]
    fn secrets_are_20_bytes_and_distinct() {
        let a = generate_secret();
        let b = generate_secret();
        assert_eq!(a.len(), SECRET_LEN);
        assert_ne!(*a, *b);
    }

    #[test]
    fn otpauth_uri_shape() {
        let uri = otpauth_uri("ESS", "alice", RFC_SECRET);
        assert_eq!(
            uri,
            "otpauth://totp/ESS:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ESS&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn otpauth_uri_percent_encodes() {
        let uri = otpauth_uri("My Org & Co", "홍길동@a:b/c?d", RFC_SECRET);
        assert!(uri.starts_with("otpauth://totp/My%20Org%20%26%20Co:"));
        assert!(uri.contains(":%ED%99%8D%EA%B8%B8%EB%8F%99%40a%3Ab%2Fc%3Fd?secret="));
        assert!(uri.contains("&issuer=My%20Org%20%26%20Co&"));
        // Exactly one query-string start and no raw separators leaking from the inputs.
        assert_eq!(uri.matches('?').count(), 1);
        assert_eq!(uri.matches('&').count(), 4);
        assert!(uri.is_ascii());
    }

    #[test]
    fn verify_accepts_current_and_neighbouring_steps() {
        let t = 1_700_000_010; // step 56_666_667, 10 s into the step
        let step = t / 30;
        for (delta, ok) in [(-2i64, false), (-1, true), (0, true), (1, true), (2, false)] {
            let s = (step as i64 + delta) as u64;
            let code = format_code(hotp(RFC_SECRET, s, 6), 6);
            let r = verify(RFC_SECRET, &code, t, None);
            if ok {
                assert_eq!(r, Ok(s), "delta {delta}");
            } else {
                assert_eq!(r, Err(TotpError::Mismatch), "delta {delta}");
            }
        }
    }

    #[test]
    fn step_boundaries_at_exact_seconds() {
        // Code for step 10 (t = 300..=329) is accepted from the first second of step 9 (t = 270)
        // up to the last second of step 11 (t = 359), and not before or after.
        let code10 = code_at(RFC_SECRET, 300);
        assert_eq!(verify(RFC_SECRET, &code10, 299, None), Ok(10)); // step 9, next step accepted
        assert_eq!(verify(RFC_SECRET, &code10, 270, None), Ok(10)); // first second of step 9
        assert_eq!(
            verify(RFC_SECRET, &code10, 269, None),
            Err(TotpError::Mismatch)
        ); // last second of step 8
        assert_eq!(verify(RFC_SECRET, &code10, 330, None), Ok(10));
        assert_eq!(verify(RFC_SECRET, &code10, 359, None), Ok(10));
        assert_eq!(
            verify(RFC_SECRET, &code10, 360, None),
            Err(TotpError::Mismatch)
        );
        // And the 29/30 second edge of the step itself.
        assert_eq!(code_at(RFC_SECRET, 329), code10);
        assert_ne!(code_at(RFC_SECRET, 330), code10);
        assert_ne!(code_at(RFC_SECRET, 299), code10);
    }

    #[test]
    fn replay_is_rejected() {
        let t = 1_700_000_010;
        let code = code_at(RFC_SECRET, t);
        let step = verify(RFC_SECRET, &code, t, None).unwrap();
        assert_eq!(step, t / 30);
        // Same code again, same or later time inside the window.
        assert_eq!(
            verify(RFC_SECRET, &code, t, Some(step)),
            Err(TotpError::Replayed)
        );
        assert_eq!(
            verify(RFC_SECRET, &code, t + 30, Some(step)),
            Err(TotpError::Replayed)
        );
        // An older step than the last used one is also refused.
        let older = format_code(hotp(RFC_SECRET, step - 1, 6), 6);
        assert_eq!(
            verify(RFC_SECRET, &older, t, Some(step)),
            Err(TotpError::Replayed)
        );
        // The next step's code works and advances.
        let next = format_code(hotp(RFC_SECRET, step + 1, 6), 6);
        assert_eq!(verify(RFC_SECRET, &next, t, Some(step)), Ok(step + 1));
        // A wrong code stays a mismatch, not a replay.
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let wrong = if wrong == next || wrong == older {
            "999999"
        } else {
            wrong
        };
        assert_eq!(
            verify(RFC_SECRET, wrong, t, Some(step)),
            Err(TotpError::Mismatch)
        );
    }

    #[test]
    fn last_used_step_boundary() {
        let t = 3000; // step 100
        let code = code_at(RFC_SECRET, t);
        assert_eq!(verify(RFC_SECRET, &code, t, Some(99)), Ok(100));
        assert_eq!(
            verify(RFC_SECRET, &code, t, Some(100)),
            Err(TotpError::Replayed)
        );
        assert_eq!(
            verify(RFC_SECRET, &code, t, Some(101)),
            Err(TotpError::Replayed)
        );
        assert_eq!(
            verify(RFC_SECRET, &code, t, Some(u64::MAX)),
            Err(TotpError::Replayed)
        );
    }

    #[test]
    fn bad_format_never_panics() {
        for bad in [
            "",
            " ",
            "12345",
            "1234567",
            "12345a",
            "12 456",
            "١٢٣٤٥٦",
            "１２３４５６",
            "+12345",
            "-12345",
            "12345\n6",
            "\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}",
            "😀😀",
            "0x1234",
            "1e5555",
        ] {
            assert_eq!(
                verify(RFC_SECRET, bad, 59, None),
                Err(TotpError::BadFormat),
                "{bad:?}"
            );
        }
        let long = "1".repeat(100_000);
        assert_eq!(
            verify(RFC_SECRET, &long, 59, None),
            Err(TotpError::BadFormat)
        );
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(verify(RFC_SECRET, " 287082\n", 59, None), Ok(1));
    }

    #[test]
    fn leading_zero_codes_work() {
        assert_eq!(
            verify(RFC_SECRET, "005924", 1234567890, None),
            Ok(1234567890 / 30)
        );
        assert_eq!(
            verify(RFC_SECRET, "5924", 1234567890, None),
            Err(TotpError::BadFormat)
        );
    }

    #[test]
    fn time_zero_and_extreme_times_do_not_overflow() {
        let c = code_at(RFC_SECRET, 0);
        assert_eq!(verify(RFC_SECRET, &c, 0, None), Ok(0));
        // Step 0 is the earliest; "step -1" must not wrap around to a huge number.
        let c1 = code_at(RFC_SECRET, 30);
        assert_eq!(verify(RFC_SECRET, &c1, 0, None), Ok(1));
        let c_max = code_at(RFC_SECRET, u64::MAX);
        assert_eq!(
            verify(RFC_SECRET, &c_max, u64::MAX, None),
            Ok(u64::MAX / 30)
        );
    }
}
