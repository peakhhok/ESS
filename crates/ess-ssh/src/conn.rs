//! Connection setup: host key pinning + in-memory public key authentication.

use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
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
        ..Default::default()
    })
}

/// Translate a failed handshake into an actionable error.
fn explain(server: &Server, seen: &Seen, e: russh::Error) -> Error {
    match (&server.host_key_fingerprint, &seen.fingerprint) {
        (Some(pinned), Some(actual)) if pinned != actual => Error::HostKey(format!(
            "host key of {} CHANGED (pinned {pinned}, got {actual}). Possible man-in-the-middle; \
             connection refused.",
            server.name
        )),
        _ => remote(e),
    }
}

/// An authenticated connection, possibly through jump hosts. The jump host connections must
/// stay open as long as the connection that is tunnelled through them, so they live here.
/// Field order matters: the inner connection is dropped before the ones carrying it.
pub(crate) struct Session {
    handle: Handle<Pinned>,
    _hops: Vec<Handle<Pinned>>,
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
            let ch = hop.channel_open_direct_tcpip(host.clone(), port as u32, "127.0.0.1", 0).await.map_err(|e| {
                DialError::Tunnel(Error::Remote(format!(
                    "경유 서버 '{}'가 {host}:{port} 로의 연결을 열어 주지 않았습니다 \
                     (그 서버의 sshd 포트 전달이 막혀 있거나 허용 대상이 아닙니다): {e}",
                    hop_server.name
                )))
            })?;
            client::connect_stream(client_config(keepalive), ch.into_stream(), handler).await.map_err(DialError::Ssh)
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
    let private = if key.is_password() {
        None
    } else {
        Some(PrivateKey::from_openssh(key.private_openssh.expose()).map_err(|e| Error::SshKey(e.to_string()))?)
    };

    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = Pinned { pinned: Some(pinned), accept_any: false, seen: seen.clone() };

    let attempt = tokio::time::timeout(connect_timeout, dial(prev, &server.host, server.port, keepalive, handler)).await;
    let mut session = match attempt {
        Err(_) => return Err(Error::Remote(format!("connection to {} timed out", server.name))),
        Ok(Err(DialError::Tunnel(e))) => return Err(e),
        Ok(Err(DialError::Ssh(e))) => return Err(explain(server, &seen.lock().unwrap(), e)),
        Ok(Ok(s)) => s,
    };

    let ok = match private {
        Some(private) => session
            .authenticate_publickey(&server.user, PrivateKeyWithHashAlg::new(Arc::new(private), None))
            .await
            .map_err(remote)?
            .success(),
        None => password_login(&mut session, &server.user, key.private_openssh.expose()).await?,
    };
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
    Ok(Session { handle, _hops: hops })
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
            DialError::Ssh(e) => remote(e),
        })?;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let s = seen.lock().unwrap();
    Ok((s.algorithm.clone(), s.fingerprint.clone()))
}
