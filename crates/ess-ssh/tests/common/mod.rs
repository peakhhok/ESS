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

/// The test sshd's `Include` of its drop-in folder (with its newline), on the versions that have it. OpenSSH before 8.2
/// does not (CentOS 7, Ubuntu 18.04, Debian 10): the app writes into the main file there.
pub fn include_line(dir: &str) -> String {
    let line = format!("Include {dir}/sshd_config.d/*.conf\n");
    let probe = format!("{dir}/include-probe");
    if std::fs::write(&probe, &line).is_err() {
        return line;
    }
    let out = Command::new("/usr/sbin/sshd").args(["-t", "-f", &probe]).output();
    let unknown = out.is_ok_and(|o| String::from_utf8_lossy(&o.stderr).contains("Bad configuration option: Include"));
    if unknown { String::new() } else { line }
}

/// What the app has written into the test sshd's configuration: its drop-in file, or (a sshd without `Include`) its
/// blocks inside the main file.
pub fn ess_written(conf: &str, dropin_dir: &str) -> std::io::Result<String> {
    let dropin = std::fs::read_to_string(format!("{dropin_dir}/00-ess.conf"));
    if dropin.is_ok() {
        return dropin;
    }
    let (mut inside, mut out) = (false, String::new());
    for l in std::fs::read_to_string(conf)?.lines() {
        match l {
            "# ESS-INLINE-BEGIN" | "# ESS-INLINE-TAIL-BEGIN" => inside = true,
            "# ESS-INLINE-END" | "# ESS-INLINE-TAIL-END" => inside = false,
            _ if inside => {
                out.push_str(l);
                out.push('\n');
            }
            _ => {}
        }
    }
    if out.is_empty() { dropin } else { Ok(out) }
}
