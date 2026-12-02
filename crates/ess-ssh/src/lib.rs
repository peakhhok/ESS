//! EasySecureSSH SSH layer: host key pinning, remote execution for key rotation,
//! and interactive terminal sessions. Private keys never leave this process:
//! authentication is done in memory, so no ssh-agent or temp key files are needed.

mod conn;
mod cwd;
mod executor;
mod hostkey;
mod sftp;
mod terminal;

pub use cwd::{cwd_tracking_installed, install_cwd_tracking, remove_cwd_tracking, snippet as cwd_tracking_snippet, Tracking};
pub use executor::SshExecutor;
pub use hostkey::{scan_host_key, HostKeyInfo};
pub use sftp::{plan_local, upload, Failure, LocalEntry, Overwrite, Plan, Progress, UploadReport, UploadRequest};
pub use terminal::{open_terminal, open_terminal_with, OpenedTerminal, TerminalEvent, TerminalHandle};

use std::time::Duration;

/// Network timeouts used for every connection.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub command: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { connect: Duration::from_secs(10), command: Duration::from_secs(30) }
    }
}
