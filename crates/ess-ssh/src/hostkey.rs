//! Host key discovery for trust-on-first-use. The caller must show the fingerprint
//! to the user and only store it after explicit confirmation.

use crate::conn::{client_config, remote, Pinned, Seen};
use ess_core::{Error, Result};
use russh::client;
use serde::Serialize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostKeyInfo {
    pub algorithm: String,
    /// `SHA256:...`, identical to what `ssh-keygen -lf` prints.
    pub fingerprint: String,
}

/// Connect without authenticating and report the server's host key.
pub async fn scan_host_key(host: &str, port: u16, timeout: Duration) -> Result<HostKeyInfo> {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = Pinned { pinned: None, accept_any: true, seen: seen.clone() };
    let addr = (host.trim_matches(|c| c == '[' || c == ']').to_string(), port);
    let session = tokio::time::timeout(timeout, client::connect(client_config(false), addr, handler))
        .await
        .map_err(|_| Error::Remote(format!("connection to {host}:{port} timed out")))?
        .map_err(remote)?;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let s = seen.lock().unwrap();
    match (&s.algorithm, &s.fingerprint) {
        (Some(a), Some(f)) => Ok(HostKeyInfo { algorithm: a.clone(), fingerprint: f.clone() }),
        _ => Err(Error::HostKey("server did not present a usable host key".into())),
    }
}
