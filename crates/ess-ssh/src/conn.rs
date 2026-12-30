//! Connection setup: host key pinning + in-memory public key / password / certificate authentication.

use ess_core::model::{CredKind, Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh::client::{self, Handle};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) fn remote<E: std::fmt::Display>(e: E) -> Error {
    Error::Remote(e.to_string())
}

/// Fingerprint of a server key in OpenSSH `SHA256:...` form.
pub(crate) fn fingerprint_of(k: &PublicKeyOrCertificate) -> Option<String> {
    match k {
        PublicKeyOrCertificate::PublicKey { key, .. } => Some(key.fingerprint(HashAlg::Sha256).to_string()),
        // Host certificates are not supported yet; refuse rather than guess.
        PublicKeyOrCertificate::Certificate(_) => None,
    }
}

/// What the handler saw / decided, readable after the connection attempt.
#[derive(Default)]
pub(crate) struct Seen {
    pub fingerprint: Option<String>,
    pub algorithm: Option<String>,
}

/// Handler that accepts only the pinned fingerprint (or, when `pinned` is `None`,
/// records whatever it sees and rejects - used by the host key scan).
pub(crate) struct Pinned {
    pub pinned: Option<String>,
    pub accept_any: bool,
    pub seen: Arc<Mutex<Seen>>,
}

impl client::Handler for Pinned {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> std::result::Result<bool, Self::Error> {
        let Some(fp) = fingerprint_of(key) else { return Ok(false) };
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
            self.seen.lock().unwrap().algorithm = Some(key.algorithm().to_string());
        }
        self.seen.lock().unwrap().fingerprint = Some(fp.clone());
        Ok(self.accept_any || self.pinned.as_deref() == Some(fp.as_str()))
    }
}

pub(crate) fn client_config(keepalive: bool) -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: if keepalive { None } else { Some(Duration::from_secs(120)) },
        keepalive_interval: if keepalive { Some(Duration::from_secs(30)) } else { None },
        keepalive_max: 4,
        nodelay: true,
        preferred: preferred(),
        ..Default::default()
    })
}

/// The library's algorithms, and after them what it leaves out that hardened servers insist on: a server limited to the
/// NIST curves for the key exchange, or to `aes128-gcm`. Added at the end, so a server that could be reached before
/// still agrees on what it did.
fn preferred() -> russh::Preferred {
    use russh::{cipher, kex};
    let mut p = russh::Preferred::DEFAULT;
    let mut k = p.kex.to_vec();
    k.extend([kex::ECDH_SHA2_NISTP256, kex::ECDH_SHA2_NISTP384, kex::ECDH_SHA2_NISTP521]);
    p.kex = k.into();
    let mut c = p.cipher.to_vec();
    c.push(cipher::AES_128_GCM);
    p.cipher = c.into();
    p
}

/// A handshake that failed, in words the user can act on where there is something to do about it.
fn handshake_failed(e: russh::Error) -> Error {
    let russh::Error::NoCommonAlgo { kind, theirs, .. } = &e else { return remote(e) };
    use russh::AlgorithmKind as K;
    let (what, option, ours) = match kind {
        K::Kex => ("키 교환", "KexAlgorithms", "curve25519-sha256 · ecdh-sha2-nistp256"),
        K::Key => ("서버 호스트 키", "HostKeyAlgorithms", "ssh-ed25519 · ecdsa-sha2-nistp256 · rsa-sha2-256"),
        K::Cipher => ("암호화", "Ciphers", "aes256-gcm@openssh.com · aes256-ctr"),
        K::Mac => ("무결성 확인", "MACs", "hmac-sha2-256-etm@openssh.com · hmac-sha2-512-etm@openssh.com"),
        K::Compression => ("압축", "Compression", "none"),
    };
    Error::Remote(format!(
        "서버와 {what} 방식이 하나도 겹치지 않아 접속할 수 없습니다. 서버가 허용하는 방식: {}. 서버의 sshd 설정 {option} 에 {ours} 중 하나를 추가해야 합니다.",
        theirs.join(", ")
    ))
}

/// Translate a failed handshake into an actionable error.
fn explain(server: &Server, seen: &Seen, e: russh::Error) -> Error {
    match (&server.host_key_fingerprint, &seen.fingerprint) {
        (Some(pinned), Some(actual)) if pinned != actual => Error::HostKey(format!(
            "host key of {} CHANGED (pinned {pinned}, got {actual}). Possible man-in-the-middle; \
             connection refused.",
            server.name
        )),
        _ => handshake_failed(e),
    }
}

/// An authenticated connection, possibly through jump hosts. The jump host connections must
/// stay open as long as the connection that is tunnelled through them, so they live here.
/// Field order matters: the inner connection is dropped before the ones carrying it.
pub(crate) struct Session {
    handle: Handle<Pinned>,
    _hops: Vec<Handle<Pinned>>,
    /// Server id and login account, on lines of their own: what `sudo` answered is remembered by this.
    identity: String,
    login_is_root: bool,
}

impl Session {
    pub(crate) fn identity(&self) -> &str {
        &self.identity
    }

    pub(crate) fn login_is_root(&self) -> bool {
        self.login_is_root
    }
}

impl std::ops::Deref for Session {
    type Target = Handle<Pinned>;
    fn deref(&self) -> &Handle<Pinned> {
        &self.handle
    }
}

/// Same error kind, with the jump host named so the user knows which leg failed.
fn in_hop(e: Error, hop: &Server) -> Error {
    let tag = |m: String| format!("경유 서버 '{}': {m}", hop.name);
    match e {
        Error::Remote(m) => Error::Remote(tag(m)),
        Error::HostKey(m) => Error::HostKey(tag(m)),
        Error::Invalid(m) => Error::Invalid(tag(m)),
        other => other,
    }
}

/// Why a leg failed to come up: the tunnel could not be opened, or the SSH handshake failed.
enum DialError {
    Tunnel(Error),
    Ssh(russh::Error),
}

/// Open a TCP-like stream to `host:port` and run the SSH handshake on it: directly, or as a
/// channel of the previous hop (`direct-tcpip`, i.e. `ssh -J`).
async fn dial<H>(
    via: Option<(&Handle<Pinned>, &Server)>,
    host: &str,
    port: u16,
    keepalive: bool,
    handler: H,
) -> std::result::Result<Handle<H>, DialError>
where
    H: client::Handler<Error = russh::Error> + Send + 'static,
{
    let host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    match via {
        None => client::connect(client_config(keepalive), (host, port), handler).await.map_err(DialError::Ssh),
        Some((hop, hop_server)) => {
            let ch = match hop.channel_open_direct_tcpip(host.clone(), port as u32, "127.0.0.1", 0).await {
                Ok(ch) => ch,
                Err(e) => {
                    // sshd forwards nothing for an account whose password has expired
                    let why = match crate::executor::why_refused(hop).await {
                        Some(Error::Remote(m)) => format!("경유 서버 '{}': {m}", hop_server.name),
                        _ => format!(
                            "경유 서버 '{}'가 {host}:{port} 로의 연결을 열어 주지 않았습니다 \
                             (그 서버의 sshd 포트 전달이 막혀 있거나 허용 대상이 아닙니다): {e}",
                            hop_server.name
                        ),
                    };
                    return Err(DialError::Tunnel(Error::Remote(why)));
                }
            };
            client::connect_stream(client_config(keepalive), ch.into_stream(), handler).await.map_err(DialError::Ssh)
        }
    }
}

/// What a leg logs in with.
enum Login {
    Password,
    Key(PrivateKey),
    /// A temporary key and the user certificate issued for it (organisation login).
    Cert(PrivateKey, Box<Certificate>),
}

/// Read the credential `key` stands for. For a certificate login everything that can be checked
/// without the server is checked here, so the user gets a precise message instead of a bare
/// "permission denied": only ed25519 (RSA would be signed with SHA-1, which sshd 8.8+ refuses),
/// a user certificate, and a certificate that really belongs to the private key.
fn login_for(key: &KeyEntry) -> Result<Login> {
    let private = |k: &KeyEntry| PrivateKey::from_openssh(k.private_openssh.expose()).map_err(|e| Error::SshKey(e.to_string()));
    match key.kind {
        CredKind::Password => Ok(Login::Password),
        CredKind::Key => Ok(Login::Key(private(key)?)),
        CredKind::Cert => {
            let private = private(key)?;
            if private.algorithm() != Algorithm::Ed25519 {
                return Err(Error::Invalid(format!(
                    "인증서 로그인의 임시 키는 ed25519 만 쓸 수 있습니다 ({} 는 SHA-1 로 서명되어 최신 sshd 가 거부합니다)",
                    private.algorithm()
                )));
            }
            let text = key.certificate.as_deref().ok_or_else(|| Error::SshKey("인증서 로그인용 항목에 인증서가 없습니다".into()))?;
            let cert = Certificate::from_openssh(text.trim()).map_err(|e| Error::SshKey(format!("인증서를 읽을 수 없습니다: {e}")))?;
            if !cert.cert_type().is_user() {
                return Err(Error::SshKey("호스트 인증서는 로그인에 쓸 수 없습니다 (사용자 인증서가 필요합니다)".into()));
            }
            if cert.public_key() != private.public_key().key_data() {
                return Err(Error::SshKey("이 인증서는 이 임시 키에 대해 발급된 것이 아닙니다 (인증서를 새로 받으세요)".into()));
            }
            Ok(Login::Cert(private, Box::new(cert)))
        }
    }
}

/// Connect, verify the pinned host key, authenticate with `key` - one leg, direct or via `prev`.
async fn connect_one(
    server: &Server,
    key: &KeyEntry,
    prev: Option<(&Handle<Pinned>, &Server)>,
    connect_timeout: Duration,
    keepalive: bool,
) -> Result<Handle<Pinned>> {
    let Some(pinned) = server.host_key_fingerprint.clone() else {
        return Err(Error::HostKey(format!(
            "host key of {} is not trusted yet; scan and confirm it first",
            server.name
        )));
    };
    let login = login_for(key)?;

    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = Pinned { pinned: Some(pinned), accept_any: false, seen: seen.clone() };

    let attempt = tokio::time::timeout(connect_timeout, dial(prev, &server.host, server.port, keepalive, handler)).await;
    let mut session = match attempt {
        Err(_) => return Err(Error::Remote(format!("connection to {} timed out", server.name))),
        Ok(Err(DialError::Tunnel(e))) => return Err(e),
        Ok(Err(DialError::Ssh(e))) => return Err(explain(server, &seen.lock().unwrap(), e)),
        Ok(Ok(s)) => s,
    };

    let is_cert = matches!(login, Login::Cert(..));
    let ok = match login {
        Login::Key(private) => session
            .authenticate_publickey(&server.user, PrivateKeyWithHashAlg::new(Arc::new(private), None))
            .await
            .map_err(remote)?
            .success(),
        Login::Cert(private, cert) => session.authenticate_openssh_cert(&server.user, Arc::new(private), *cert).await.map_err(remote)?.success(),
        Login::Password => password_login(&mut session, &server.user, key.private_openssh.expose()).await?,
    };
    if !ok && is_cert {
        return Err(Error::Remote(format!(
            "{} 서버가 인증서 로그인을 거부했습니다 (permission denied): 인증서의 principal 이 '{}' 계정에 허용돼 있지 않거나, \
             유효기간이 지났거나(PC 와 서버의 시계도 확인), 서버가 이 인증서를 발급한 CA 를 믿지 않습니다.",
            server.name, server.user
        )));
    }
    if !ok {
        return Err(Error::Remote(format!("authentication rejected by {} (permission denied)", server.name)));
    }
    Ok(session)
}

/// Password login: the plain `password` method first, then `keyboard-interactive` (many sshd
/// setups, e.g. with PAM, only offer that one) answering every prompt with the password.
async fn password_login(session: &mut Handle<Pinned>, user: &str, password: &str) -> Result<bool> {
    if session.authenticate_password(user, password).await.map_err(remote)?.success() {
        return Ok(true);
    }
    let mut reply = session.authenticate_keyboard_interactive_start(user, None).await.map_err(remote)?;
    // A server may ask a few times; it must never loop forever.
    for _ in 0..4 {
        match reply {
            russh::client::KeyboardInteractiveAuthResponse::Success => return Ok(true),
            russh::client::KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            russh::client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| password.to_string()).collect();
                reply = session.authenticate_keyboard_interactive_respond(answers).await.map_err(remote)?;
            }
        }
    }
    Ok(false)
}

/// Log in to every jump host in order, each one through the previous.
async fn open_hops(via: &[Hop], connect_timeout: Duration, keepalive: bool) -> Result<Vec<Handle<Pinned>>> {
    let mut hops: Vec<Handle<Pinned>> = Vec::with_capacity(via.len());
    for (i, hop) in via.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| (&hops[j], &via[j].server));
        let h = connect_one(&hop.server, &hop.key, prev, connect_timeout, keepalive)
            .await
            .map_err(|e| in_hop(e, &hop.server))?;
        hops.push(h);
    }
    Ok(hops)
}

/// Connect (through the jump hosts `via`, if any), verify the pinned host key of every leg and
/// authenticate each with its own key. Refuses servers whose host key has not been trusted yet.
pub(crate) async fn connect(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    connect_timeout: Duration,
    keepalive: bool,
) -> Result<Session> {
    let hops = open_hops(via, connect_timeout, keepalive).await?;
    let prev = hops.last().zip(via.last()).map(|(h, s)| (h, &s.server));
    let handle = connect_one(server, key, prev, connect_timeout, keepalive).await?;
    let identity = format!("{}\n{}@{}:{}", server.id, server.user, server.host, server.port);
    Ok(Session { handle, _hops: hops, identity, login_is_root: server.user == "root" })
}

/// Connect to `host:port` (through `via`) without authenticating and report its host key.
pub(crate) async fn scan(
    via: &[Hop],
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(Option<String>, Option<String>)> {
    let hops = open_hops(via, timeout, false).await?;
    let prev = hops.last().zip(via.last()).map(|(h, s)| (h, &s.server));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = Pinned { pinned: None, accept_any: true, seen: seen.clone() };
    let session = tokio::time::timeout(timeout, dial(prev, host, port, false, handler))
        .await
        .map_err(|_| Error::Remote(format!("connection to {host}:{port} timed out")))?
        .map_err(|e| match e {
            DialError::Tunnel(e) => e,
            DialError::Ssh(e) => handshake_failed(e),
        })?;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let s = seen.lock().unwrap();
    Ok((s.algorithm.clone(), s.fingerprint.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ess_core::keys::{generate_key, new_password_entry, EphemeralKey};
    use russh::keys::ssh_key::certificate::{Builder, CertType};

    /// A certificate for `user_pub`, signed by a throw-away CA.
    fn issue(user_pub: &str, cert_type: CertType) -> String {
        let ca = PrivateKey::from_openssh(generate_key("ca", 1).unwrap().private_openssh.expose()).unwrap();
        let user = russh::keys::PublicKey::from_openssh(user_pub).unwrap();
        let mut b = Builder::new(vec![7u8; 32], user.key_data().clone(), 0, u64::MAX / 2).unwrap();
        b.serial(1).unwrap();
        b.key_id("alice#1").unwrap();
        b.cert_type(cert_type).unwrap();
        b.valid_principal("alice").unwrap();
        b.sign(&ca).unwrap().to_openssh().unwrap()
    }

    fn err_text(key: &KeyEntry) -> String {
        match login_for(key) {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn each_credential_kind_picks_its_authentication_method() {
        assert!(matches!(login_for(&generate_key("k", 1).unwrap()).unwrap(), Login::Key(_)));
        assert!(matches!(login_for(&new_password_entry("p", "pw", 1).unwrap()).unwrap(), Login::Password));
        let eph = EphemeralKey::generate(1).unwrap();
        let cert = issue(eph.public_openssh(), CertType::User);
        assert!(matches!(login_for(&eph.with_certificate(&cert).unwrap()).unwrap(), Login::Cert(..)));
    }

    #[test]
    fn a_certificate_login_with_something_wrong_in_it_says_what() {
        let eph = EphemeralKey::generate(1).unwrap();
        let good = issue(eph.public_openssh(), CertType::User);
        let other = issue(EphemeralKey::generate(1).unwrap().public_openssh(), CertType::User);
        let host = issue(eph.public_openssh(), CertType::Host);
        let entry = eph.with_certificate(&good).unwrap();

        let mut e = entry.clone();
        e.certificate = None;
        assert!(err_text(&e).contains("인증서가 없습니다"));
        e.certificate = Some("ssh-ed25519-cert-v01@openssh.com AAAAnotacert".into());
        assert!(err_text(&e).contains("인증서를 읽을 수 없습니다"));
        e.certificate = Some(other);
        assert!(err_text(&e).contains("이 임시 키에 대해 발급된 것이 아닙니다"));
        e.certificate = Some(host);
        assert!(err_text(&e).contains("호스트 인증서"));
    }
}
