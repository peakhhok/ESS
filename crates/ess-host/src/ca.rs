//! The organization's SSH certificate authority: an ed25519 CA key and short-lived user certificates.
//!
//! Rules (see `docs/ORG_DESIGN.md`, "인증서 모양" and "함정 목록"):
//!
//! * certificate type user, exactly ONE principal = the user name;
//! * key ID `<username>#<serial>` (ASCII, no spaces; sshd logs it at INFO, the log collector reads it);
//! * valid from `now - 300 s` (clock skew) until `now + lifetime` (default 8 h, 5 min ..= 30 days);
//! * extensions exactly `permit-pty` and `permit-port-forwarding`, no critical options (except an optional `source-address`);
//! * only ed25519 user keys (an RSA key would be signed with SHA-1 by clients and refused by OpenSSH 8.8+).
//!
//! Signing uses `ssh-key` 0.6 (the version `ess-core` uses). `tests/ca_real_sshd.rs` proves that a real
//! sshd accepts what this module issues. Certificates and keys cross crate boundaries as OpenSSH text only.

use crate::principals::is_valid_username;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::{Algorithm, Certificate, HashAlg, LineEnding, PrivateKey, PublicKey};
use thiserror::Error;
use zeroize::Zeroizing;

/// Start of the validity window before "now", to absorb clock differences between host and servers.
pub const BACKDATE_SECS: u64 = 300;
pub const DEFAULT_LIFETIME_SECS: u64 = 8 * 3600;
pub const MIN_LIFETIME_SECS: u64 = 5 * 60;
pub const MAX_LIFETIME_SECS: u64 = 30 * 24 * 3600;
/// The only extensions a certificate carries (no agent, X11 or user-rc forwarding).
pub const EXTENSIONS: [&str; 2] = ["permit-pty", "permit-port-forwarding"];
/// Comment stored in the CA key (visible in `ess_ca.pub`).
const CA_COMMENT: &str = "ess-ca";

#[derive(Debug, Error)]
pub enum CaError {
    #[error("사용자 이름이 올바르지 않습니다: {0:?}")]
    InvalidUsername(String),
    #[error("사용자의 임시 공개키를 읽을 수 없습니다: OpenSSH 공개키 한 줄이어야 합니다")]
    InvalidPublicKey,
    #[error("지원하지 않는 키 종류입니다: {0} (임시 키는 ssh-ed25519 만 쓸 수 있습니다)")]
    UnsupportedKeyType(String),
    #[error("인증서 유효 시간이 범위를 벗어났습니다: {0}초 (최소 {MIN_LIFETIME_SECS}초, 최대 {MAX_LIFETIME_SECS}초)")]
    LifetimeOutOfRange(u64),
    #[error("시각 값이 올바르지 않습니다")]
    InvalidTime,
    #[error("CA 키를 읽을 수 없습니다: {0}")]
    InvalidCaKey(String),
    #[error("인증서를 만들지 못했습니다: {0}")]
    Sign(String),
    #[error("인증서를 읽을 수 없습니다: {0}")]
    InvalidCertificate(String),
    #[error("이 CA 가 발급한 인증서가 아니거나 서명이 올바르지 않습니다")]
    NotIssuedByThisCa,
    #[error("ESS 가 발급하는 모양의 인증서가 아닙니다: {0}")]
    UnexpectedShape(&'static str),
}

pub type Result<T> = std::result::Result<T, CaError>;

fn sign_err(e: ssh_key::Error) -> CaError {
    CaError::Sign(e.to_string())
}

/// The CA's ed25519 key pair. The private half is zeroized on drop by `ssh-key` and is never printed
/// (`Debug` shows the fingerprint only).
pub struct CaKey {
    key: PrivateKey,
}

impl std::fmt::Debug for CaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CaKey({})", self.fingerprint())
    }
}

impl CaKey {
    /// A fresh CA key from the operating system's random source.
    pub fn generate() -> Result<Self> {
        let mut key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).map_err(sign_err)?;
        key.set_comment(CA_COMMENT);
        Ok(CaKey { key })
    }

    /// Load a CA key written by [`CaKey::private_openssh_zeroizing`]. Passphrase-protected keys and
    /// anything but ed25519 are refused.
    pub fn from_openssh(text: &str) -> Result<Self> {
        let key = PrivateKey::from_openssh(text.trim())
            .map_err(|_| CaError::InvalidCaKey("OpenSSH 개인키 형식이 아닙니다".into()))?;
        if key.is_encrypted() {
            return Err(CaError::InvalidCaKey(
                "암호가 걸린 키는 쓸 수 없습니다".into(),
            ));
        }
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(CaError::InvalidCaKey(format!(
                "{} 는 쓸 수 없습니다 (ssh-ed25519 만 가능)",
                key.algorithm()
            )));
        }
        Ok(CaKey { key })
    }

    /// The public key as one OpenSSH line (no trailing newline), for `TrustedUserCAKeys`.
    pub fn public_openssh(&self) -> String {
        // Encoding a public key into text cannot fail for an ed25519 key.
        self.key
            .public_key()
            .to_openssh()
            .expect("ed25519 public key encodes")
    }

    /// The private key as OpenSSH text with LF endings, for the store module to persist (it belongs
    /// inside the encrypted organization file). Wiped when dropped.
    pub fn private_openssh_zeroizing(&self) -> Zeroizing<String> {
        self.key
            .to_openssh(LineEnding::LF)
            .expect("ed25519 private key encodes")
    }

    /// `SHA256:…` fingerprint of the public key, as sshd logs it after `CA ED25519`.
    pub fn fingerprint(&self) -> String {
        self.key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }
}

/// What a person asks for: a certificate for their temporary key.
#[derive(Debug, Clone)]
pub struct CertRequest {
    /// The ESS user name; becomes the only principal and the first part of the key ID.
    pub username: String,
    /// The user's temporary public key, OpenSSH text (`ssh-ed25519 AAAA… [comment]`).
    pub public_key_openssh: String,
    /// Issue number, chosen by the host (a counter); the caller guarantees it is never reused.
    pub serial: u64,
    /// Current time, Unix seconds (injected so tests need no clock).
    pub now: u64,
    /// How long the certificate is valid from `now`, seconds.
    pub lifetime_secs: u64,
    /// When set, the certificate only works from these addresses (`source-address`: comma-separated IPs / CIDR).
    pub source_address: Option<String>,
}

impl CertRequest {
    /// A request with the default lifetime of 8 hours.
    pub fn new(
        username: impl Into<String>,
        public_key_openssh: impl Into<String>,
        serial: u64,
        now: u64,
    ) -> Self {
        CertRequest {
            username: username.into(),
            public_key_openssh: public_key_openssh.into(),
            serial,
            now,
            lifetime_secs: DEFAULT_LIFETIME_SECS,
            source_address: None,
        }
    }

    /// Only let the certificate be used from `addr` (an IP or a CIDR range), checked by the server's sshd.
    pub fn with_source_address(mut self, addr: impl Into<String>) -> Self {
        self.source_address = Some(addr.into());
        self
    }

    pub fn with_lifetime(mut self, secs: u64) -> Self {
        self.lifetime_secs = secs;
        self
    }
}

/// The issuance record the host stores for each certificate (matched against sshd logs by serial).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceRecord {
    pub username: String,
    pub serial: u64,
    pub key_id: String,
    pub valid_after: u64,
    pub valid_before: u64,
    /// `SHA256:…` of the user's temporary public key.
    pub public_key_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    /// The certificate as OpenSSH text (`ssh-ed25519-cert-v01@openssh.com AAAA…`), one line, no newline.
    pub certificate_openssh: String,
    pub record: IssuanceRecord,
}

/// The key ID for `username` and `serial`.
pub fn key_id_for(username: &str, serial: u64) -> String {
    format!("{username}#{serial}")
}

/// Issue a user certificate for `req`, signed by `ca`.
pub fn issue_user_certificate(ca: &CaKey, req: &CertRequest) -> Result<IssuedCertificate> {
    if !is_valid_username(&req.username) {
        return Err(CaError::InvalidUsername(req.username.clone()));
    }
    if !(MIN_LIFETIME_SECS..=MAX_LIFETIME_SECS).contains(&req.lifetime_secs) {
        return Err(CaError::LifetimeOutOfRange(req.lifetime_secs));
    }
    let valid_after = req
        .now
        .checked_sub(BACKDATE_SECS)
        .ok_or(CaError::InvalidTime)?;
    let valid_before = req
        .now
        .checked_add(req.lifetime_secs)
        .ok_or(CaError::InvalidTime)?;

    let text = req.public_key_openssh.trim();
    // One line only: the text is parsed as a public key, not searched for one.
    if text.is_empty() || text.contains(['\r', '\n']) {
        return Err(CaError::InvalidPublicKey);
    }
    let user_key = PublicKey::from_openssh(text).map_err(|_| CaError::InvalidPublicKey)?;
    if user_key.algorithm() != Algorithm::Ed25519 {
        return Err(CaError::UnsupportedKeyType(
            user_key.algorithm().to_string(),
        ));
    }

    let key_id = key_id_for(&req.username, req.serial);
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut b = Builder::new(
        nonce.to_vec(),
        user_key.key_data().clone(),
        valid_after,
        valid_before,
    )
    .map_err(sign_err)?;
    b.serial(req.serial).map_err(sign_err)?;
    b.key_id(key_id.clone()).map_err(sign_err)?;
    b.cert_type(CertType::User).map_err(sign_err)?;
    b.valid_principal(req.username.clone()).map_err(sign_err)?;
    if let Some(addr) = &req.source_address {
        b.critical_option("source-address", addr.clone()).map_err(sign_err)?;
    }
    for e in EXTENSIONS {
        b.extension(e, "").map_err(sign_err)?;
    }
    let cert = b.sign(&ca.key).map_err(sign_err)?;
    let certificate_openssh = cert.to_openssh().map_err(sign_err)?;

    Ok(IssuedCertificate {
        certificate_openssh,
        record: IssuanceRecord {
            username: req.username.clone(),
            serial: req.serial,
            key_id,
            valid_after,
            valid_before,
            public_key_fingerprint: user_key.fingerprint(HashAlg::Sha256).to_string(),
        },
    })
}

/// What [`verify_issued`] found in a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// The single principal (= user name).
    pub principal: String,
    pub key_id: String,
    pub serial: u64,
    pub valid_after: u64,
    pub valid_before: u64,
    pub extensions: Vec<String>,
    /// `SHA256:…` of the certified (user) key.
    pub public_key_fingerprint: String,
    /// `SHA256:…` of the signing CA.
    pub ca_fingerprint: String,
    /// The `source-address` the certificate is limited to, when it has one.
    pub source_address: Option<String>,
}

impl CertInfo {
    /// `valid_after <= now < valid_before`, the same test sshd applies.
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.valid_after <= now && now < self.valid_before
    }
}

/// Parse `cert_text`, check its signature against `ca_public` (the text of `TrustedUserCAKeys`) and
/// check that it has the shape this module issues: user certificate, one valid principal, key ID
/// `<principal>#<serial>`, the two extensions and nothing else, no critical options, ed25519 user key.
/// The validity window is returned, not enforced: use [`CertInfo::is_valid_at`].
pub fn verify_issued(ca_public: &str, cert_text: &str) -> Result<CertInfo> {
    let ca = PublicKey::from_openssh(ca_public.trim())
        .map_err(|_| CaError::InvalidCaKey("공개키를 읽을 수 없습니다".into()))?;
    if ca.algorithm() != Algorithm::Ed25519 {
        return Err(CaError::InvalidCaKey(format!(
            "{} 는 쓸 수 없습니다 (ssh-ed25519 만 가능)",
            ca.algorithm()
        )));
    }
    let cert = Certificate::from_openssh(cert_text.trim())
        .map_err(|e| CaError::InvalidCertificate(e.to_string()))?;

    // Signature, and that the signer is exactly this CA. `validate_at` also checks the time against the
    // window; the window's own start is always inside it unless the window is empty.
    let ca_fp = ca.fingerprint(HashAlg::Sha256);
    cert.validate_at(cert.valid_after(), [&ca_fp])
        .map_err(|_| CaError::NotIssuedByThisCa)?;
    if cert.signature_key() != ca.key_data() {
        return Err(CaError::NotIssuedByThisCa);
    }

    if cert.cert_type() != CertType::User {
        return Err(CaError::UnexpectedShape("사용자 인증서가 아닙니다"));
    }
    let [principal] = cert.valid_principals() else {
        return Err(CaError::UnexpectedShape(
            "principal 이 정확히 하나여야 합니다",
        ));
    };
    if !is_valid_username(principal) {
        return Err(CaError::UnexpectedShape(
            "principal 이 사용자 이름 규칙에 맞지 않습니다",
        ));
    }
    if cert.key_id() != key_id_for(principal, cert.serial()) {
        return Err(CaError::UnexpectedShape(
            "키 ID 가 <사용자이름>#<발급번호> 가 아닙니다",
        ));
    }
    // the only critical option this module ever sets is `source-address`
    if cert.critical_options().keys().any(|k| k != "source-address") {
        return Err(CaError::UnexpectedShape("source-address 밖의 critical option 이 있습니다"));
    }
    let source_address = cert.critical_options().get("source-address").cloned();
    let mut extensions: Vec<String> = cert.extensions().keys().cloned().collect();
    extensions.sort();
    let mut expected: Vec<String> = EXTENSIONS.iter().map(|s| s.to_string()).collect();
    expected.sort();
    if extensions != expected || cert.extensions().values().any(|v| !v.is_empty()) {
        return Err(CaError::UnexpectedShape(
            "확장이 permit-pty, permit-port-forwarding 두 개가 아닙니다",
        ));
    }
    if cert.public_key().algorithm() != Algorithm::Ed25519 {
        return Err(CaError::UnexpectedShape("사용자 키가 ed25519 가 아닙니다"));
    }
    if cert.valid_before() <= cert.valid_after() {
        return Err(CaError::UnexpectedShape("유효 기간이 비어 있습니다"));
    }
    Ok(CertInfo {
        principal: principal.clone(),
        key_id: cert.key_id().to_string(),
        serial: cert.serial(),
        valid_after: cert.valid_after(),
        valid_before: cert.valid_before(),
        extensions,
        public_key_fingerprint: cert.public_key().fingerprint(HashAlg::Sha256).to_string(),
        ca_fingerprint: ca_fp.to_string(),
        source_address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn user_key() -> (PrivateKey, String) {
        let k = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let p = k.public_key().to_openssh().unwrap();
        (k, p)
    }

    fn issue(ca: &CaKey, name: &str, serial: u64) -> IssuedCertificate {
        issue_user_certificate(ca, &CertRequest::new(name, user_key().1, serial, NOW)).unwrap()
    }

    #[test]
    fn ca_key_roundtrip_and_public_text() {
        let ca = CaKey::generate().unwrap();
        let pubtext = ca.public_openssh();
        assert!(pubtext.starts_with("ssh-ed25519 ") && !pubtext.contains('\n'));
        assert!(ca.fingerprint().starts_with("SHA256:"));
        let secret = ca.private_openssh_zeroizing();
        assert!(
            secret.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") && !secret.contains('\r')
        );
        let again = CaKey::from_openssh(&secret).unwrap();
        assert_eq!(again.public_openssh(), pubtext);
        assert_eq!(again.fingerprint(), ca.fingerprint());
        // Two CAs differ.
        assert_ne!(CaKey::generate().unwrap().fingerprint(), ca.fingerprint());
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let ca = CaKey::generate().unwrap();
        let secret = ca.private_openssh_zeroizing();
        let d = format!("{ca:?}");
        assert_eq!(d, format!("CaKey({})", ca.fingerprint()));
        assert!(!d.contains("PRIVATE") && !secret.lines().any(|l| l.len() > 20 && d.contains(l)));
    }

    #[test]
    fn from_openssh_refuses_bad_input() {
        assert!(CaKey::from_openssh("").is_err());
        assert!(CaKey::from_openssh("nonsense").is_err());
        let (_, public) = user_key();
        assert!(CaKey::from_openssh(&public).is_err());
        // Passphrase-protected key.
        let k = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
            .unwrap()
            .encrypt(&mut OsRng, "pw")
            .unwrap();
        let text = k.to_openssh(LineEnding::LF).unwrap();
        assert!(matches!(
            CaKey::from_openssh(&text),
            Err(CaError::InvalidCaKey(_))
        ));
        // Wrong algorithm.
        let ec = PrivateKey::random(
            &mut OsRng,
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        );
        if let Ok(ec) = ec {
            let text = ec.to_openssh(LineEnding::LF).unwrap();
            assert!(matches!(
                CaKey::from_openssh(&text),
                Err(CaError::InvalidCaKey(_))
            ));
        }
    }

    #[test]
    fn issued_certificate_has_exactly_the_specified_shape() {
        let ca = CaKey::generate().unwrap();
        let (_, upub) = user_key();
        let issued =
            issue_user_certificate(&ca, &CertRequest::new("alice", upub.clone(), 4242, NOW))
                .unwrap();
        assert!(issued
            .certificate_openssh
            .starts_with("ssh-ed25519-cert-v01@openssh.com "));
        assert!(!issued.certificate_openssh.contains('\n'));

        let r = &issued.record;
        assert_eq!(
            (r.username.as_str(), r.serial, r.key_id.as_str()),
            ("alice", 4242, "alice#4242")
        );
        assert_eq!(r.valid_after, NOW - 300);
        assert_eq!(r.valid_before, NOW + 8 * 3600);
        assert_eq!(
            r.public_key_fingerprint,
            PublicKey::from_openssh(&upub)
                .unwrap()
                .fingerprint(HashAlg::Sha256)
                .to_string()
        );

        let cert = Certificate::from_openssh(&issued.certificate_openssh).unwrap();
        assert_eq!(cert.cert_type(), CertType::User);
        assert_eq!(cert.valid_principals(), ["alice".to_string()]);
        assert_eq!(cert.key_id(), "alice#4242");
        assert_eq!(cert.serial(), 4242);
        assert_eq!(
            (cert.valid_after(), cert.valid_before()),
            (NOW - 300, NOW + 8 * 3600)
        );
        assert!(cert.critical_options().is_empty());
        let ext: Vec<&str> = cert.extensions().keys().map(|s| s.as_str()).collect();
        assert_eq!(
            ext,
            ["permit-port-forwarding", "permit-pty"],
            "sorted by the map; exactly these two"
        );
        assert!(cert.extensions().values().all(|v| v.is_empty()));
        assert_eq!(
            cert.public_key(),
            PublicKey::from_openssh(&upub).unwrap().key_data()
        );
        assert_eq!(cert.signature_key(), ca.key.public_key().key_data());
        assert!(cert.comment().is_empty());
        cert.verify_signature().unwrap();
    }

    #[test]
    fn a_source_address_is_the_one_critical_option_allowed() {
        let ca = CaKey::generate().unwrap();
        let (_, upub) = user_key();
        let issued = issue_user_certificate(&ca, &CertRequest::new("alice", upub.clone(), 7, NOW).with_source_address("10.0.0.0/24")).unwrap();
        let info = verify_issued(&ca.public_openssh(), &issued.certificate_openssh).unwrap();
        assert_eq!(info.source_address.as_deref(), Some("10.0.0.0/24"));
        let plain = issue_user_certificate(&ca, &CertRequest::new("alice", upub, 8, NOW)).unwrap();
        assert_eq!(verify_issued(&ca.public_openssh(), &plain.certificate_openssh).unwrap().source_address, None);
    }

    #[test]
    fn key_id_is_plain_ascii_without_spaces() {
        let ca = CaKey::generate().unwrap();
        for (n, s) in [("alice", 0), ("a-b_c9", 7), ("zz", u64::MAX)] {
            let id = issue(&ca, n, s).record.key_id;
            assert!(
                id.is_ascii()
                    && !id
                        .chars()
                        .any(|c| c.is_whitespace() || c == '"' || c.is_control()),
                "{id}"
            );
            assert_eq!(
                crate::principals::username_from_key_id(&id),
                Some((n.to_string(), s))
            );
        }
    }

    #[test]
    fn lifetime_default_min_max() {
        let ca = CaKey::generate().unwrap();
        let (_, p) = user_key();
        let at = |secs: u64| {
            issue_user_certificate(
                &ca,
                &CertRequest::new("alice", p.clone(), 1, NOW).with_lifetime(secs),
            )
        };
        assert_eq!(
            at(MIN_LIFETIME_SECS).unwrap().record.valid_before,
            NOW + 300
        );
        assert_eq!(
            at(MAX_LIFETIME_SECS).unwrap().record.valid_before,
            NOW + 30 * 86400
        );
        assert_eq!(at(3600).unwrap().record.valid_before, NOW + 3600);
        for bad in [0, 1, MIN_LIFETIME_SECS - 1, MAX_LIFETIME_SECS + 1, u64::MAX] {
            assert!(
                matches!(at(bad), Err(CaError::LifetimeOutOfRange(_))),
                "{bad}"
            );
        }
        assert_eq!(
            CertRequest::new("alice", "x", 1, NOW).lifetime_secs,
            8 * 3600
        );
    }

    #[test]
    fn bad_times_are_errors_not_panics() {
        let ca = CaKey::generate().unwrap();
        let (_, p) = user_key();
        assert!(matches!(
            issue_user_certificate(&ca, &CertRequest::new("alice", p.clone(), 1, 100)),
            Err(CaError::InvalidTime)
        ));
        assert!(
            issue_user_certificate(&ca, &CertRequest::new("alice", p.clone(), 1, u64::MAX))
                .is_err()
        );
        assert!(
            issue_user_certificate(&ca, &CertRequest::new("alice", p, 1, i64::MAX as u64)).is_err()
        );
    }

    #[test]
    fn username_is_validated() {
        let ca = CaKey::generate().unwrap();
        let (_, p) = user_key();
        for bad in [
            "", "a", "Alice", "alice\r", "ali ce", "alice#1", "../x", "1abc", "al,ice", "*",
        ] {
            let r = issue_user_certificate(&ca, &CertRequest::new(bad, p.clone(), 1, NOW));
            assert!(matches!(r, Err(CaError::InvalidUsername(_))), "{bad:?}");
        }
    }

    #[test]
    fn only_ed25519_public_keys_are_accepted() {
        let ca = CaKey::generate().unwrap();
        let req =
            |text: &str| issue_user_certificate(&ca, &CertRequest::new("alice", text, 1, NOW));
        let ec = PrivateKey::random(
            &mut OsRng,
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        );
        if let Ok(ec) = ec {
            let t = ec.public_key().to_openssh().unwrap();
            assert!(
                matches!(req(&t), Err(CaError::UnsupportedKeyType(_))),
                "ecdsa"
            );
        }
        // A real RSA public key line (2048 bit, made with ssh-keygen).
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCuymgNMK0sHbDFCJrHs6H33y3EeSNCeKRmKjiekrlTNJsOtw4GLmm1X4L/VhEINmqLvktyWQi9vacwE7rKmIXMqNXkmR5dmLKqLqeyLt3h0R6kTB8Npswy3Ptd8nfjP69SS9SL9jXsEt01Bw7WJs4D8SltfaSVrhscmwNNdoyYtvtMdm81g0dvxhI3RNsmeTIG3nhKX/uSLfREpspjhsjzsfX+6IR8ynoplb1meEFZRaj3htbc7tTVHpDuAI3HR4rtGQlZw4Cag+Msc7GKKSFo05gtJzBLVXD7MlJB2G0ldHHQ9OxkR8fNMa4W4VEOS5iPnA54b9+PixffYvatkl4j test";
        assert!(
            matches!(req(rsa), Err(CaError::UnsupportedKeyType(t)) if t.contains("rsa")),
            "rsa"
        );
        for bad in [
            "",
            "   ",
            "garbage",
            "ssh-ed25519",
            "ssh-ed25519 AAAA",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ] {
            assert!(
                matches!(req(bad), Err(CaError::InvalidPublicKey)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn public_key_text_must_be_a_single_line_and_not_a_certificate() {
        let ca = CaKey::generate().unwrap();
        let (_, p) = user_key();
        let two = format!("{p}\n{p}");
        assert!(matches!(
            issue_user_certificate(&ca, &CertRequest::new("alice", two, 1, NOW)),
            Err(CaError::InvalidPublicKey)
        ));
        // The key's own trailing newline and a comment are fine.
        assert!(issue_user_certificate(
            &ca,
            &CertRequest::new("alice", format!("{p} laptop\n"), 1, NOW)
        )
        .is_ok());
        let c = issue(&ca, "alice", 1).certificate_openssh;
        assert!(issue_user_certificate(&ca, &CertRequest::new("alice", c, 2, NOW)).is_err());
    }

    #[test]
    fn two_certificates_for_the_same_key_differ_in_nonce_only_where_expected() {
        let ca = CaKey::generate().unwrap();
        let (_, p) = user_key();
        let a = issue_user_certificate(&ca, &CertRequest::new("alice", p.clone(), 1, NOW)).unwrap();
        let b = issue_user_certificate(&ca, &CertRequest::new("alice", p, 1, NOW)).unwrap();
        assert_ne!(a.certificate_openssh, b.certificate_openssh, "random nonce");
        assert_eq!(a.record, b.record);
    }

    #[test]
    fn verify_issued_accepts_what_we_issue() {
        let ca = CaKey::generate().unwrap();
        let issued = issue(&ca, "alice", 77);
        let info = verify_issued(&ca.public_openssh(), &issued.certificate_openssh).unwrap();
        assert_eq!(info.principal, "alice");
        assert_eq!(info.key_id, "alice#77");
        assert_eq!(info.serial, 77);
        assert_eq!(
            (info.valid_after, info.valid_before),
            (NOW - 300, NOW + 8 * 3600)
        );
        assert_eq!(info.extensions, ["permit-port-forwarding", "permit-pty"]);
        assert_eq!(info.ca_fingerprint, ca.fingerprint());
        assert_eq!(
            info.public_key_fingerprint,
            issued.record.public_key_fingerprint
        );
        assert!(
            info.is_valid_at(NOW) && info.is_valid_at(NOW - 300) && !info.is_valid_at(NOW - 301)
        );
        assert!(info.is_valid_at(NOW + 8 * 3600 - 1) && !info.is_valid_at(NOW + 8 * 3600));
        // Surrounding whitespace/newline (as read from a file) is fine.
        verify_issued(
            &format!("{}\n", ca.public_openssh()),
            &format!("{}\n", issued.certificate_openssh),
        )
        .unwrap();
    }

    #[test]
    fn verify_issued_rejects_another_ca_and_tampering() {
        let ca = CaKey::generate().unwrap();
        let other = CaKey::generate().unwrap();
        let issued = issue(&ca, "alice", 1);
        assert!(matches!(
            verify_issued(&other.public_openssh(), &issued.certificate_openssh),
            Err(CaError::NotIssuedByThisCa)
        ));

        // A certificate that claims our principal but was signed by the other CA.
        let (_, upub) = user_key();
        let mut b = Builder::new(
            vec![1; 32],
            PublicKey::from_openssh(&upub).unwrap().key_data().clone(),
            NOW - 300,
            NOW + 3600,
        )
        .unwrap();
        standard(&mut b, "alice", "alice#5");
        let forged = b.sign(&other.key).unwrap().to_openssh().unwrap();
        assert!(matches!(
            verify_issued(&ca.public_openssh(), &forged),
            Err(CaError::NotIssuedByThisCa)
        ));
        // Flip a byte of the base64 body.
        let text = issued.certificate_openssh.clone();
        let mut bytes = text.into_bytes();
        let i = bytes.len() / 2;
        bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
        let broken = String::from_utf8(bytes).unwrap();
        assert!(verify_issued(&ca.public_openssh(), &broken).is_err());
        assert!(verify_issued(&ca.public_openssh(), "").is_err());
        assert!(verify_issued("nonsense", &issued.certificate_openssh).is_err());
    }

    /// Build a certificate signed by `ca` with arbitrary content, to check the shape rules.
    fn custom(ca: &CaKey, f: impl FnOnce(&mut Builder)) -> String {
        let (_, upub) = user_key();
        let mut b = Builder::new(
            vec![9; 32],
            PublicKey::from_openssh(&upub).unwrap().key_data().clone(),
            NOW - 300,
            NOW + 3600,
        )
        .unwrap();
        f(&mut b);
        b.sign(&ca.key).unwrap().to_openssh().unwrap()
    }

    fn standard(b: &mut Builder, principal: &str, id: &str) {
        b.serial(5).unwrap();
        b.key_id(id).unwrap();
        b.cert_type(CertType::User).unwrap();
        b.valid_principal(principal).unwrap();
        for e in EXTENSIONS {
            b.extension(e, "").unwrap();
        }
    }

    #[test]
    fn verify_issued_enforces_the_shape() {
        let ca = CaKey::generate().unwrap();
        let p = ca.public_openssh();
        // Sanity: the helper's baseline passes.
        verify_issued(&p, &custom(&ca, |b| standard(b, "alice", "alice#5"))).unwrap();
        let shape = |s: String| matches!(verify_issued(&p, &s), Err(CaError::UnexpectedShape(_)));
        // Host certificate.
        let host = custom(&ca, |b| {
            b.serial(5).unwrap();
            b.key_id("alice#5").unwrap();
            b.cert_type(CertType::Host).unwrap();
            b.valid_principal("alice").unwrap();
            for e in EXTENSIONS {
                b.extension(e, "").unwrap();
            }
        });
        assert!(shape(host), "host cert");
        // Two principals, none (wildcard), a bad principal name.
        assert!(shape(custom(&ca, |b| {
            standard(b, "alice", "alice#5");
            b.valid_principal("bob").unwrap();
        })));
        assert!(shape(custom(&ca, |b| {
            standard(b, "alice", "alice#5");
            b.all_principals_valid().unwrap();
        })));
        assert!(shape(custom(&ca, |b| standard(b, "Root", "Root#5"))));
        // Key ID not matching principal/serial.
        assert!(shape(custom(&ca, |b| standard(b, "alice", "alice#6"))));
        assert!(shape(custom(&ca, |b| standard(b, "alice", "bob#5"))));
        // Critical option, missing/extra extensions, extension with data.
        assert!(shape(custom(&ca, |b| {
            standard(b, "alice", "alice#5");
            b.critical_option("force-command", "ls").unwrap();
        })));
        assert!(shape(custom(&ca, |b| {
            standard(b, "alice", "alice#5");
            b.extension("permit-agent-forwarding", "").unwrap();
        })));
        assert!(shape(custom(&ca, |b| {
            b.serial(5).unwrap();
            b.key_id("alice#5").unwrap();
            b.valid_principal("alice").unwrap();
            b.extension("permit-pty", "").unwrap();
        })));
        assert!(shape(custom(&ca, |b| {
            b.serial(5).unwrap();
            b.key_id("alice#5").unwrap();
            b.valid_principal("alice").unwrap();
        })));
    }

    #[test]
    fn backdated_start_means_a_slow_server_clock_still_accepts() {
        let ca = CaKey::generate().unwrap();
        let info = verify_issued(
            &ca.public_openssh(),
            &issue(&ca, "alice", 1).certificate_openssh,
        )
        .unwrap();
        // A server whose clock is 4 minutes behind still sees the window open.
        assert!(info.is_valid_at(NOW - 240));
    }
}
