//! Connection setup: host key pinning + in-memory public key authentication.

use ess_core::model::{KeyEntry, Server};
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

/// Connect, verify the pinned host key, authenticate with `key`. Refuses servers
/// whose host key has not been trusted yet.
pub(crate) async fn connect(
    server: &Server,
    key: &KeyEntry,
    connect_timeout: Duration,
    keepalive: bool,
) -> Result<Handle<Pinned>> {
    let Some(pinned) = server.host_key_fingerprint.clone() else {
        return Err(Error::HostKey(format!(
            "host key of {} is not trusted yet; scan and confirm it first",
            server.name
        )));
    };
    let private = PrivateKey::from_openssh(key.private_openssh.expose())
        .map_err(|e| Error::SshKey(e.to_string()))?;

    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = Pinned { pinned: Some(pinned), accept_any: false, seen: seen.clone() };
    let addr = (server.host.trim_matches(|c| c == '[' || c == ']').to_string(), server.port);

    let mut session = match tokio::time::timeout(
        connect_timeout,
        client::connect(client_config(keepalive), addr, handler),
    )
    .await
    {
        Err(_) => return Err(Error::Remote(format!("connection to {} timed out", server.name))),
        Ok(Err(e)) => return Err(explain(server, &seen.lock().unwrap(), e)),
        Ok(Ok(s)) => s,
    };

    let auth = session
        .authenticate_publickey(&server.user, PrivateKeyWithHashAlg::new(Arc::new(private), None))
        .await
        .map_err(remote)?;
    if !auth.success() {
        return Err(Error::Remote(format!("authentication rejected by {} (permission denied)", server.name)));
    }
    Ok(session)
}
