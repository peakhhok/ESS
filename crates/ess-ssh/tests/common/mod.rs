//! Shared by the tests that start their own sshd.
#![allow(dead_code)]

use std::process::Command;

/// The installed OpenSSH is at least `major.minor` (from `ssh -V`, e.g. "OpenSSH_10.2p1 ...").
pub fn openssh_at_least(major: u32, minor: u32) -> bool {
    let out = Command::new("ssh").arg("-V").output().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    let Some(v) = out.split("OpenSSH_").nth(1) else { return false };
    let mut it = v.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse::<u32>().unwrap_or(0));
    let (a, b) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    (a, b) >= (major, minor)
}

/// A line for the test sshd's config (with its trailing newline, or empty). OpenSSH 9.8+ refuses a source address for a
/// while after a few failed logins (PerSourcePenalties); the tests fail logins on purpose and reconnect from 127.0.0.1
/// at once, so that address is exempt where the option exists (older versions would reject the unknown option).
pub fn loopback_exemption() -> &'static str {
    if openssh_at_least(9, 8) { "PerSourcePenaltyExemptList 127.0.0.0/8,::1\n" } else { "" }
}
