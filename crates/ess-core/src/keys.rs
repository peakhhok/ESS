//! SSH key generation and `authorized_keys` line construction.

use crate::error::{Error, Result};
use crate::model::{new_id, validate_authorized_options, CredKind, KeyEntry, Secret};
use rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

fn ssh_err(e: ssh_key::Error) -> Error {
    Error::SshKey(e.to_string())
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's civil-from-days.
pub(crate) fn ymd(unix: u64) -> (i64, u32, u32) {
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
        kind: CredKind::Key,
        algorithm: "ssh-ed25519".into(),
        private_openssh: Secret::new(private.as_str()),
        public_openssh: public,
        fingerprint: sk.fingerprint(HashAlg::Sha256).to_string(),
        created_at: now,
        retired_at: None,
        certificate: None,
        policy: None,
        changed_at: None,
        next_password: None,
    })
}

/// The only certificate type accepted for a temporary key: ed25519. RSA would be signed with SHA-1,
/// which modern sshd rejects.
pub const ED25519_CERT_PREFIX: &str = "ssh-ed25519-cert-v01@openssh.com";

/// A throw-away ed25519 key pair for one certificate login (organisation feature). It lives in
/// memory only: the private half is wiped on drop and is never written to the vault. Send
/// [`public_openssh`](Self::public_openssh) to the host for signing, then turn the pair and the
/// certificate it returns into a connection credential with [`with_certificate`](Self::with_certificate).
pub struct EphemeralKey {
    entry: KeyEntry,
}

impl EphemeralKey {
    /// A fresh key pair made by the same code as vault keys (`generate_key`).
    pub fn generate(now: u64) -> Result<Self> {
        Ok(Self { entry: generate_key("ephemeral", now)? })
    }

    /// The public key in OpenSSH text form: what the host signs.
    pub fn public_openssh(&self) -> &str {
        &self.entry.public_openssh
    }

    /// The private key, for tests and tooling that need the raw text. It is wiped on drop.
    pub fn private_openssh(&self) -> &str {
        self.entry.private_openssh.expose()
    }

    /// A connection credential of kind [`CredKind::Cert`]: this key plus `certificate` (the single
    /// line the host returned). Pass it to `ess_ssh` wherever a `KeyEntry` is wanted; it is not
    /// meant for the vault and cannot be saved into one.
    pub fn with_certificate(self, certificate: &str) -> Result<KeyEntry> {
        let cert = certificate.trim();
        let mut parts = cert.split(' ');
        let ok = cert.lines().count() == 1
            && parts.next() == Some(ED25519_CERT_PREFIX)
            && parts.next().is_some_and(|b| !b.is_empty());
        if !ok {
            return Err(Error::SshKey(
                "인증서가 올바르지 않습니다 (한 줄짜리 ed25519 OpenSSH 사용자 인증서 'ssh-ed25519-cert-v01@openssh.com …' 이어야 합니다)".into(),
            ));
        }
        let mut entry = self.entry;
        entry.kind = CredKind::Cert;
        entry.label = "인증서 로그인".into();
        entry.certificate = Some(cert.to_string());
        Ok(entry)
    }
}

/// A vault entry that holds an account password instead of a key pair.
pub fn new_password_entry(label: &str, password: &str, now: u64) -> Result<KeyEntry> {
    if label.trim().is_empty() {
        return Err(Error::Invalid("label is empty".into()));
    }
    if password.is_empty() {
        return Err(Error::Invalid("password is empty".into()));
    }
    Ok(KeyEntry {
        id: new_id(),
        label: label.trim().to_string(),
        kind: CredKind::Password,
        algorithm: "password".into(),
        private_openssh: Secret::new(password),
        public_openssh: String::new(),
        fingerprint: String::new(),
        created_at: now,
        retired_at: None,
        certificate: None,
        policy: None,
        changed_at: None,
        next_password: None,
    })
}

/// Import an existing OpenSSH private key (optionally passphrase-protected).
/// Only Ed25519 is supported for now; the key is stored unencrypted *inside* the
/// encrypted vault, so the original passphrase is not needed again.
pub fn import_private_key(label: &str, openssh_text: &str, passphrase: Option<&str>, now: u64) -> Result<KeyEntry> {
    if label.trim().is_empty() {
        return Err(Error::Invalid("key label is empty".into()));
    }
    let text = openssh_text.trim();
    let mut sk = match PrivateKey::from_openssh(text) {
        Ok(k) => k,
        Err(first) => {
            // ssh-keygen on a non-UTF-8 Windows (e.g. Korean code page 949) writes the comment in that code page, which
            // the parser rejects. The comment is only a label, so retry with its non-ASCII bytes dropped.
            let retry = ascii_comment(text).and_then(|t| PrivateKey::from_openssh(&t).ok());
            match retry {
                Some(k) => k,
                None => {
                    let _ = first;
                    return Err(Error::SshKey(
                        "not a valid OpenSSH private key (expected '-----BEGIN OPENSSH PRIVATE KEY-----')".into(),
                    ));
                }
            }
        }
    };
    if sk.is_encrypted() {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::SshKey("this key is passphrase-protected; enter its passphrase".into()))?;
        sk = sk.decrypt(pass).map_err(|_| Error::SshKey("wrong passphrase".into()))?;
    }
    if sk.algorithm() != Algorithm::Ed25519 {
        return Err(Error::SshKey(format!(
            "unsupported key type {} (only ssh-ed25519 is supported for now)",
            sk.algorithm()
        )));
    }
    let id = new_id();
    if sk.comment().is_empty() {
        sk.set_comment(format!("imported:{}:{}", sanitize_label(label), id));
    }
    let private = sk.to_openssh(LineEnding::LF).map_err(ssh_err)?;
    Ok(KeyEntry {
        id,
        label: label.trim().to_string(),
        kind: CredKind::Key,
        algorithm: "ssh-ed25519".into(),
        private_openssh: Secret::new(private.as_str()),
        public_openssh: sk.public_key().to_openssh().map_err(ssh_err)?,
        fingerprint: sk.fingerprint(HashAlg::Sha256).to_string(),
        created_at: now,
        retired_at: None,
        certificate: None,
        policy: None,
        changed_at: None,
        next_password: None,
    })
}

/// For an unencrypted `openssh-key-v1` Ed25519 key whose comment is not valid UTF-8, the same key with the comment
/// reduced to its ASCII bytes. `None` when the text is not such a key, or the comment is fine already.
fn ascii_comment(text: &str) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let body: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let raw = STANDARD.decode(body.as_bytes()).ok()?;
    let rest = raw.strip_prefix(MAGIC)?;
    struct Rd<'a>(&'a [u8]);
    impl<'a> Rd<'a> {
        fn u32(&mut self) -> Option<u32> {
            if self.0.len() < 4 {
                return None;
            }
            let (h, t) = self.0.split_at(4);
            self.0 = t;
            Some(u32::from_be_bytes([h[0], h[1], h[2], h[3]]))
        }
        fn string(&mut self) -> Option<&'a [u8]> {
            let n = self.u32()? as usize;
            if n > self.0.len() {
                return None;
            }
            let (h, t) = self.0.split_at(n);
            self.0 = t;
            Some(h)
        }
    }
    let mut r = Rd(rest);
    if r.string()? != b"none" || r.string()? != b"none" || !r.string()?.is_empty() || r.u32()? != 1 {
        return None;
    }
    let public = r.string()?;
    let private = r.string()?;
    let mut p = Rd(private);
    let (c1, c2) = (p.u32()?, p.u32()?);
    let ktype = p.string()?;
    if ktype != b"ssh-ed25519" {
        return None;
    }
    let (pk, secret, comment) = (p.string()?, p.string()?, p.string()?);
    if std::str::from_utf8(comment).is_ok() {
        return None;
    }
    let comment: Vec<u8> = comment.iter().copied().filter(u8::is_ascii).collect();
    let put = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    };
    let mut inner = Vec::new();
    inner.extend_from_slice(&c1.to_be_bytes());
    inner.extend_from_slice(&c2.to_be_bytes());
    put(&mut inner, ktype);
    put(&mut inner, pk);
    put(&mut inner, secret);
    put(&mut inner, &comment);
    let mut pad = 1u8;
    while inner.len() % 8 != 0 {
        inner.push(pad);
        pad += 1;
    }
    let mut out = MAGIC.to_vec();
    for s in [&b"none"[..], b"none", b""] {
        put(&mut out, s);
    }
    out.extend_from_slice(&1u32.to_be_bytes());
    put(&mut out, public);
    put(&mut out, &inner);
    let b64 = STANDARD.encode(out);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).ok()?);
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    Some(pem)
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
    fn password_entries_are_marked_and_validated() {
        let p = new_password_entry(" nas ", "s3cret!", 5).unwrap();
        assert!(p.is_password() && p.is_active());
        assert_eq!(p.label, "nas");
        assert_eq!(p.private_openssh.expose(), "s3cret!");
        assert!(p.public_openssh.is_empty());
        assert!(new_password_entry("x", "", 5).is_err(), "empty password");
        assert!(new_password_entry("  ", "pw", 5).is_err(), "empty label");
        assert!(!generate_key("k", 1).unwrap().is_password());
    }

    #[test]
    fn ephemeral_keys_become_cert_credentials_that_never_reach_a_vault() {
        use crate::model::VaultData;
        let eph = EphemeralKey::generate(1_764_633_600).unwrap();
        assert!(eph.public_openssh().starts_with("ssh-ed25519 "));
        assert!(eph.private_openssh().contains("PRIVATE KEY"));
        let cert = format!("{ED25519_CERT_PREFIX} AAAAIHNzaC1lZDI1NTE5LWNlcnQ alice#1\n");
        for bad in ["", "ssh-rsa-cert-v01@openssh.com AAAA", "ssh-ed25519 AAAA", "ssh-ed25519-cert-v01@openssh.com", "a\nb"] {
            assert!(EphemeralKey::generate(1).unwrap().with_certificate(bad).is_err(), "{bad:?}");
        }
        let entry = eph.with_certificate(&cert).unwrap();
        assert!(entry.is_cert() && !entry.is_key() && !entry.is_password() && entry.is_active());
        assert_eq!(entry.certificate.as_deref(), Some(cert.trim()));
        assert!(!format!("{entry:?}").contains("PRIVATE KEY"));
        // Neither the entry nor a vault holding it can be serialised: nothing can be saved by accident.
        assert!(serde_json::to_string(&entry).is_err());
        let mut d = VaultData::default();
        d.add_key(entry);
        assert!(serde_json::to_string(&d).is_err());
    }

    #[test]
    fn a_key_with_a_non_utf8_comment_still_imports() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let original = generate_key("k", 1).unwrap();
        let sk = PrivateKey::from_openssh(original.private_openssh.expose()).unwrap();
        let kp = sk.key_data().ed25519().unwrap();
        let (public, secret) = (kp.public.0.to_vec(), kp.private.to_bytes());
        let put = |o: &mut Vec<u8>, b: &[u8]| {
            o.extend_from_slice(&(b.len() as u32).to_be_bytes());
            o.extend_from_slice(b);
        };
        let mut pubblob = Vec::new();
        put(&mut pubblob, b"ssh-ed25519");
        put(&mut pubblob, &public);
        let mut inner = vec![1, 2, 3, 4, 1, 2, 3, 4];
        put(&mut inner, b"ssh-ed25519");
        put(&mut inner, &public);
        let mut sec = secret.to_vec();
        sec.extend_from_slice(&public);
        put(&mut inner, &sec);
        // "peakh@현호" in code page 949
        put(&mut inner, &[b'p', b'e', b'a', b'k', b'h', b'@', 0xC7, 0xF6, 0xC8, 0xA3]);
        let mut pad = 1u8;
        while inner.len() % 8 != 0 {
            inner.push(pad);
            pad += 1;
        }
        let mut raw = b"openssh-key-v1\0".to_vec();
        for x in [&b"none"[..], b"none", b""] {
            put(&mut raw, x);
        }
        raw.extend_from_slice(&1u32.to_be_bytes());
        put(&mut raw, &pubblob);
        put(&mut raw, &inner);
        let b64 = STANDARD.encode(&raw);
        let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\r\n");
        for c in b64.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(c).unwrap());
            pem.push_str("\r\n");
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\r\n");
        assert!(PrivateKey::from_openssh(&pem).is_err(), "the parser itself must still reject it");
        let imported = import_private_key("korean", &pem, None, 3).unwrap();
        assert_eq!(imported.public_openssh.split_whitespace().nth(1), original.public_openssh.split_whitespace().nth(1));
        assert!(imported.public_openssh.contains("peakh@"), "{}", imported.public_openssh);
        // garbage that merely looks like a key is still refused
        assert!(import_private_key("x", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", None, 0).is_err());
    }

    #[test]
    fn a_vault_key_serialises_exactly_as_before_the_certificate_field_existed() {
        let k = generate_key("k", 1).unwrap();
        let v = serde_json::to_value(&k).unwrap();
        let mut names: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["algorithm", "created_at", "fingerprint", "id", "kind", "label", "private_openssh", "public_openssh", "retired_at"]);
        assert_eq!(v["kind"], "key");
        let p = serde_json::to_value(new_password_entry("n", "pw", 1).unwrap()).unwrap();
        assert_eq!(p["kind"], "password");
        // A file that says "cert" is refused rather than loaded as a stored credential.
        let mut forged = v.clone();
        forged["kind"] = "cert".into();
        assert!(serde_json::from_value::<KeyEntry>(forged).is_err());
    }

    #[test]
    fn entries_from_older_vaults_without_kind_are_keys() {
        let k = generate_key("k", 1).unwrap();
        let mut v: serde_json::Value = serde_json::to_value(&k).unwrap();
        v.as_object_mut().unwrap().remove("kind");
        let back: KeyEntry = serde_json::from_value(v).unwrap();
        assert_eq!(back.kind, CredKind::Key);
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
    fn import_plain_and_encrypted_keys() {
        let original = generate_key("orig", 1).unwrap();
        let imported = import_private_key("legacy", original.private_openssh.expose(), None, 7).unwrap();
        assert_eq!(imported.fingerprint, original.fingerprint);
        assert_eq!(imported.created_at, 7);
        assert_ne!(imported.id, original.id);

        // passphrase-protected key
        let sk = parse_private(&original).unwrap();
        let enc = sk.encrypt(&mut OsRng, "s3cret").unwrap().to_openssh(LineEnding::LF).unwrap();
        assert!(import_private_key("x", &enc, None, 0).unwrap_err().to_string().contains("passphrase"));
        assert!(import_private_key("x", &enc, Some("nope"), 0).unwrap_err().to_string().contains("wrong passphrase"));
        let ok = import_private_key("x", &enc, Some("s3cret"), 0).unwrap();
        assert_eq!(ok.fingerprint, original.fingerprint);
        assert!(!ok.private_openssh.expose().contains("ENCRYPTED"));
    }

    #[test]
    fn import_rejects_garbage_and_other_algorithms() {
        assert!(import_private_key("x", "hello", None, 0).is_err());
        assert!(import_private_key("", "-----BEGIN OPENSSH PRIVATE KEY-----", None, 0).is_err());
        // the error must never echo the key material
        let e = import_private_key("x", "secret-looking-garbage", None, 0).unwrap_err().to_string();
        assert!(!e.contains("secret-looking-garbage"));
    }

    #[test]
    fn blob_extraction() {
        let k = generate_key("a", 0).unwrap();
        let blob = key_blob(&k.public_openssh).unwrap();
        assert!(k.public_openssh.contains(&blob));
        assert!(key_blob("garbage").is_err());
    }
}
