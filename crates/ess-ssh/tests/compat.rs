//! Runs ESS's read-only server features against ANY reachable sshd, to see how they behave on a
//! given Linux distribution. Ignored by default; `scripts/compat-docker.sh` starts one container
//! per distribution and runs this against each.
//!
//! Environment: `ESS_COMPAT_PORT`, `ESS_COMPAT_USER`, `ESS_COMPAT_KEY` (path of an OpenSSH private
//! key), `ESS_COMPAT_NAME` (a label for the output), `ESS_COMPAT_SUDO` (the account's sudo password,
//! so the root-only parts run too). Host is 127.0.0.1.

use ess_core::keys::import_private_key;
use ess_core::model::{NewServer, VaultData};
use ess_ssh::{
    command_help, fetch_logs, firewall_status, log_sources, probe_tools, scan_host_key, security_report, server_stats, sshd_status, Grade, LogQuery, LogSince,
    LogSource, Timeouts,
};
use std::time::Duration;

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

#[test]
#[ignore = "needs a running sshd; see scripts/compat-docker.sh"]
fn features_work_on_this_distribution() {
    let (Some(port), Some(user), Some(key_path)) = (env("ESS_COMPAT_PORT"), env("ESS_COMPAT_USER"), env("ESS_COMPAT_KEY")) else {
        eprintln!("SKIP: ESS_COMPAT_PORT / ESS_COMPAT_USER / ESS_COMPAT_KEY not set");
        return;
    };
    let name = env("ESS_COMPAT_NAME").unwrap_or_else(|| "?".into());
    let port: u16 = port.parse().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let key = import_private_key("compat", &std::fs::read_to_string(key_path).unwrap(), None, 1_700_000_000).unwrap();
    let mut data = VaultData::default();
    let kid = data.add_key(key);
    let hk = rt.block_on(scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(10))).unwrap();
    let sid = data
        .add_server(NewServer { name: name.clone(), host: "127.0.0.1".into(), port, user, key_id: kid, tags: vec![], authorized_options: None })
        .unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(hk.fingerprint);
    let server = data.server(&sid).unwrap().clone();
    let key = data.key(&server.key_id).unwrap().clone();
    let t = Timeouts { connect: Duration::from_secs(15), command: Duration::from_secs(60) };
    let sudo = env("ESS_COMPAT_SUDO");
    let sudo = sudo.as_deref();
    let mut problems: Vec<String> = Vec::new();
    let say = |s: String| println!("[{name}] {s}");

    // server status (/proc, df, ...)
    match rt.block_on(server_stats(&server, &key, &[], t)) {
        Ok(s) => {
            say(format!("status: os={:?} cores={} mem={}MiB disks={} procs={} net_ifaces={}", s.os, s.cores, s.mem.total / 1048576, s.disks.len(), s.procs.len(), s.net.ifaces.len()));
            if s.cores == 0 || s.mem.total == 0 {
                problems.push("status: cores or memory not read".into());
            }
            if s.procs.is_empty() {
                problems.push("status: no processes listed".into());
            }
        }
        Err(e) => problems.push(format!("status failed: {e}")),
    }

    // package manager / tools
    let names: Vec<String> = ["htop", "curl", "jq", "tmux"].iter().map(|s| s.to_string()).collect();
    match rt.block_on(probe_tools(&server, &key, &[], &names, t)) {
        Ok(r) => {
            say(format!("tools: pm={:?} os={:?} missing={:?}", r.package_manager, r.os, r.missing));
            if r.package_manager.is_none() {
                problems.push("tools: no package manager recognised".into());
            }
        }
        Err(e) => problems.push(format!("tools failed: {e}")),
    }

    // "name ?" in the helper: a command's own help text
    for name in ["basename", "ls", "tar", "cd", "grep"] {
        match rt.block_on(command_help(&server, &key, &[], name, t)) {
            Ok(h) => {
                say(format!("help {name}: found={} kind={} first={:?}", h.found, h.kind, h.text.lines().next().unwrap_or("").chars().take(60).collect::<String>()));
                // tar is missing from some minimal images and cd needs bash for its help; the rest must be readable
                if !h.found && name != "tar" && name != "cd" {
                    problems.push(format!("help: nothing read for {name}"));
                }
            }
            Err(e) => problems.push(format!("help {name} failed: {e}")),
        }
    }

    // logs
    match rt.block_on(log_sources(&server, &key, &[], t)) {
        Ok(l) => say(format!("logs: journal={} units={} files={}", l.journal, l.units.len(), l.files.len())),
        Err(e) => problems.push(format!("log sources failed: {e}")),
    }
    for src in [LogSource::System, LogSource::Ssh] {
        let q = LogQuery { source: src.clone(), lines: 50, priority: None, since: LogSince::All };
        match rt.block_on(fetch_logs(&server, &key, &[], sudo, &q, t)) {
            Ok(r) => say(format!("log {:?}: {} lines, admin={:?}, note={:?}", src, r.lines.len(), r.admin, r.note)),
            Err(e) => problems.push(format!("log {src:?} failed: {e}")),
        }
    }

    // firewall
    match rt.block_on(firewall_status(&server, &key, &[], sudo, t)) {
        Ok(f) => say(format!("firewall: tools={:?} backend={:?} active={} rules={} ssh_ports={:?} docker_ports={:?} note={:?}", f.tools, f.backend, f.active, f.rules.len(), f.ssh_ports, f.docker_ports, f.note)),
        Err(e) => problems.push(format!("firewall failed: {e}")),
    }

    // sshd settings
    match rt.block_on(sshd_status(&server, &key, &[], sudo, t)) {
        Ok(s) => {
            say(format!("sshd: path={:?} version={:?} effective={} lines={} findings={}", s.sshd_path, s.version, s.effective.as_ref().map_or(0, |e| e.len()), s.lines.len(), s.findings.len()));
            if s.effective.is_none() {
                problems.push("sshd: effective settings (sshd -T) not read".into());
            }
        }
        Err(e) => problems.push(format!("sshd status failed: {e}")),
    }

    // the security report
    match rt.block_on(security_report(&server, &key, &[], sudo, t)) {
        Ok(r) => {
            say(format!(
                "report: admin={:?} privileged={} os={:?} score={} good={} info={} warn={} bad={} unknown={} baseline={} accounts={}",
                r.admin, r.privileged, r.os, r.score, r.good, r.info, r.warn, r.bad, r.unknown, r.baseline.len(), r.accounts.len()
            ));
            for s in &r.sections {
                for c in &s.checks {
                    if c.grade == Grade::Unknown {
                        say(format!("  unknown in {}: {} — {}", s.title, c.title, c.detail.lines().next().unwrap_or("")));
                    }
                }
            }
            for n in &r.notes {
                say(format!("  note: {n}"));
            }
            if r.sections.is_empty() {
                problems.push("report: no sections".into());
            }
            if r.baseline.len() < 9 {
                problems.push(format!("report: baseline has {} items", r.baseline.len()));
            }
            if r.os.is_none() {
                problems.push("report: os not read".into());
            }
        }
        Err(e) => problems.push(format!("security report failed: {e}")),
    }

    for p in &problems {
        println!("[{name}] PROBLEM: {p}");
    }
    assert!(problems.is_empty(), "{name}: {problems:#?}");
}
