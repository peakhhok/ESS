//! Host key discovery for trust-on-first-use. The caller must show the fingerprint
//! to the user and only store it after explicit confirmation.

use crate::conn::scan;
use ess_core::model::Hop;
use ess_core::{Error, Result};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostKeyInfo {
    pub algorithm: String,
    /// `SHA256:...`, identical to what `ssh-keygen -lf` prints.
    pub fingerprint: String,
}

/// Connect without authenticating and report the server's host key. With jump hosts in `via`
/// the scan goes through them (they must be trusted and loggable-in already).
pub async fn scan_host_key(via: &[Hop], host: &str, port: u16, timeout: Duration) -> Result<HostKeyInfo> {
    match scan(via, host, port, timeout).await? {
        (Some(a), Some(f)) => Ok(HostKeyInfo { algorithm: a, fingerprint: f }),
        _ => Err(Error::HostKey("server did not present a usable host key".into())),
    }
}
