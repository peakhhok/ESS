//! SSH key generation and `authorized_keys` line construction.

use crate::error::{Error, Result};
use crate::model::{new_id, validate_authorized_options, KeyEntry, Secret};
use rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

fn ssh_err(e: ssh_key::Error) -> Error {
    Error::SshKey(e.to_string())
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's civil-from-days.
fn ymd(unix: u64) -> (i64, u32, u32) {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn date_stamp(unix: u64) -> String {
    let (y, m, d) = ymd(unix);
    format!("{y:04}{m:02}{d:02}")
}

fn sanitize_label(label: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' })
        .collect();
    if s.is_empty() { "key".into() } else { s }
}

/// Generate a fresh Ed25519 key. The public-key comment carries a recognisable
/// `ess:<label>:<date>` tag so old keys can be found and removed precisely.
pub fn generate_key(label: &str, now: u64) -> Result<KeyEntry> {
    if label.trim().is_empty() {
        return Err(Error::Invalid("key label is empty".into()));
    }
    let mut sk = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).map_err(ssh_err)?;
    let id = new_id();
    sk.set_comment(format!("ess:{}:{}:{}", sanitize_label(label), date_stamp(now), id));
    let private = sk.to_openssh(LineEnding::LF).map_err(ssh_err)?;
    let public = sk.public_key().to_openssh().map_err(ssh_err)?;
    Ok(KeyEntry {
        id,
        label: label.trim().to_string(),
        algorithm: "ssh-ed25519".into(),
        private_openssh: Secret::new(private.as_str()),
        public_openssh: public,
        fingerprint: sk.fingerprint(HashAlg::Sha256).to_string(),
        created_at: now,
        retired_at: None,
    })
}

/// The base64 body of the public key. This is what identifies a key inside
/// `authorized_keys` regardless of options or comment.
pub fn key_blob(public_openssh: &str) -> Result<String> {
    let mut it = public_openssh.split_whitespace();
    let (_, blob) = (it.next(), it.next());
    blob.map(str::to_string).ok_or_else(|| Error::SshKey("malformed public key".into()))
}

/// Full `authorized_keys` line, optionally prefixed with server-enforced options
/// such as `from="10.0.0.0/16"`.
pub fn authorized_line(public_openssh: &str, options: Option<&str>) -> Result<String> {
    let pk = public_openssh.trim();
    if pk.contains('\n') || pk.contains('\r') {
        return Err(Error::SshKey("public key must be a single line".into()));
    }
    match options {
        Some(o) => {
            validate_authorized_options(o)?;
            Ok(format!("{o} {pk}"))
        }
        None => Ok(pk.to_string()),
    }
}

/// Parse a stored private key (used when loading it into ssh-agent / signing).
pub fn parse_private(entry: &KeyEntry) -> Result<PrivateKey> {
    PrivateKey::from_openssh(entry.private_openssh.expose()).map_err(ssh_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_stamp_known_values() {
        assert_eq!(date_stamp(0), "19700101");
        assert_eq!(date_stamp(951_782_400), "20000229"); // leap day
        assert_eq!(date_stamp(1_764_633_600), "20251202");
    }

    #[test]
    fn generated_key_is_valid_and_consistent() {
        let k = generate_key("my server key", 1_764_633_600).unwrap();
        let parsed = parse_private(&k).unwrap();
        assert_eq!(parsed.public_key().to_openssh().unwrap(), k.public_openssh);
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert!(k.public_openssh.starts_with("ssh-ed25519 "));
        assert!(k.public_openssh.contains(&format!("ess:my-server-key:20251202:{}", k.id)));
        assert!(!format!("{k:?}").contains("PRIVATE KEY"), "Debug must not leak the key");
    }

    #[test]
    fn keys_are_unique() {
        let a = generate_key("a", 0).unwrap();
        let b = generate_key("a", 0).unwrap();
        assert_ne!(a.fingerprint, b.fingerprint);
    }

    #[test]
    fn authorized_line_options() {
        let k = generate_key("a", 0).unwrap();
        let line = authorized_line(&k.public_openssh, Some("from=\"10.0.0.0/16\",no-port-forwarding")).unwrap();
        assert!(line.starts_with("from=\"10.0.0.0/16\",no-port-forwarding ssh-ed25519 "));
        assert_eq!(authorized_line(&k.public_openssh, None).unwrap(), k.public_openssh);
        assert!(authorized_line(&k.public_openssh, Some("from=1.2.3.4 ssh-rsa EVIL")).is_err());
        assert!(authorized_line(&k.public_openssh, Some("a\nb")).is_err());
        assert!(authorized_line(&k.public_openssh, Some("from=\"1.2.3.4")).is_err());
    }

    #[test]
    fn blob_extraction() {
        let k = generate_key("a", 0).unwrap();
        let blob = key_blob(&k.public_openssh).unwrap();
        assert!(k.public_openssh.contains(&blob));
        assert!(key_blob("garbage").is_err());
    }
}
