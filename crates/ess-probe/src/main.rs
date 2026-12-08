//! ess-probe: runs ESS's READ-ONLY server features against real servers (any distribution) and prints
//! what each one answered, flagging what looks wrong. It changes nothing on the servers: no package is
//! installed, no service touched, no setting written. Only `--refresh` asks the server to refresh its
//! package lists (what the app's "새 업데이트 확인" button does).
//!
//! It logs in with a plain OpenSSH private key file you give it (an unencrypted throw-away key made for
//! this test), NOT with the keys in your ESS vault. Nothing secret is printed.
//!
//!   ess-probe --key probe_key [--sudo PASSWORD | --no-sudo] [--refresh] [--changelogs N] [--out report.md]
//!             name=user@host[:port] [name=user@host[:port] ...]
//!
//! `--sudo` (default value "ess-probe") is handed to the features that can use administrator rights, the
//! way a kept sudo password is in the app. Accounts with NOPASSWD sudo (EC2's default) ignore the value.
//! `--no-sudo` shows what a login without any sudo password gets.

use ess_core::keys::import_private_key;
use ess_core::model::{NewServer, VaultData};
use ess_ssh::{
    account_list, containers_list, fetch_logs, firewall_status, log_sources, probe_tools, scan_host_key, schedules_list, security_report, server_stats, services_list,
    sshd_status, updates_changelog, updates_list, Grade, LogQuery, LogSince, LogSource, Timeouts,
};
use std::time::{Duration, Instant};

struct Opts {
    key: String,
    sudo: Option<String>,
    refresh: bool,
    changelogs: usize,
    out: Option<String>,
    targets: Vec<(String, String, String, u16)>, // name, user, host, port
}

fn usage() -> ! {
    eprintln!("usage: ess-probe --key KEYFILE [--sudo PASSWORD | --no-sudo] [--refresh] [--changelogs N] [--out report.md] name=user@host[:port] ...");
    std::process::exit(2);
}

fn parse() -> Opts {
    let mut o = Opts { key: String::new(), sudo: Some("ess-probe".into()), refresh: false, changelogs: 1, out: None, targets: vec![] };
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--key" => o.key = a.next().unwrap_or_else(|| usage()),
            "--sudo" => o.sudo = Some(a.next().unwrap_or_else(|| usage())),
            "--no-sudo" => o.sudo = None,
            "--refresh" => o.refresh = true,
            "--changelogs" => o.changelogs = a.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
            "--out" => o.out = Some(a.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            t => {
                let Some((name, rest)) = t.split_once('=') else { usage() };
                let Some((user, hostport)) = rest.split_once('@') else { usage() };
                let (host, port) = match hostport.rsplit_once(':') {
                    Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h, p.parse().unwrap_or(22)),
                    _ => (hostport, 22),
                };
                o.targets.push((name.to_string(), user.to_string(), host.to_string(), port));
            }
        }
    }
    if o.key.is_empty() || o.targets.is_empty() {
        usage();
    }
    o
}

/// The lines one server produced, and the problems among them.
struct Outcome {
    name: String,
    lines: Vec<String>,
    problems: Vec<String>,
    secs: u64,
}

fn first(s: &str) -> String {
    s.lines().next().unwrap_or("").chars().take(100).collect()
}

fn probe_one(o: &Opts, key_pem: &str, name: &str, user: &str, host: &str, port: u16) -> Outcome {
    let started = Instant::now();
    let mut lines: Vec<String> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    let mut say = |s: String| lines.push(s);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let t = Timeouts { connect: Duration::from_secs(20), command: Duration::from_secs(90) };

    let key = match import_private_key("probe", key_pem, None, 1_700_000_000) {
        Ok(k) => k,
        Err(e) => return Outcome { name: name.into(), lines, problems: vec![format!("could not read the key file: {e}")], secs: 0 },
    };
    let mut data = VaultData::default();
    let kid = data.add_key(key);
    let hk = match rt.block_on(scan_host_key(&[], host, port, Duration::from_secs(20))) {
        Ok(h) => h,
        Err(e) => return Outcome { name: name.into(), lines, problems: vec![format!("cannot reach {host}:{port}: {e}")], secs: started.elapsed().as_secs() },
    };
    say(format!("host key {} {}", hk.fingerprint, host));
    let sid = match data.add_server(NewServer { name: name.into(), host: host.into(), port, user: user.into(), key_id: kid, tags: vec![], authorized_options: None }) {
        Ok(s) => s,
        Err(e) => return Outcome { name: name.into(), lines, problems: vec![format!("bad server entry: {e}")], secs: 0 },
    };
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(hk.fingerprint);
    let server = data.server(&sid).unwrap().clone();
    let key = data.key(&server.key_id).unwrap().clone();
    let sudo = o.sudo.as_deref();

    // status
    match rt.block_on(server_stats(&server, &key, &[], t)) {
        Ok(s) => {
            say(format!("status: os={:?} kernel={} cores={} mem={}MiB disks={} procs={} ifaces={}", s.os, s.kernel, s.cores, s.mem.total / 1048576, s.disks.len(), s.procs.len(), s.net.ifaces.len()));
            if s.cores == 0 || s.mem.total == 0 {
                problems.push("status: cores or memory not read".into());
            }
            if s.procs.is_empty() {
                problems.push("status: no processes listed".into());
            }
        }
        Err(e) => problems.push(format!("status failed: {e}")),
    }

    // package manager and tools
    let names: Vec<String> = ["htop", "curl", "jq", "tmux"].iter().map(|s| s.to_string()).collect();
    let mut pm_seen: Option<String> = None;
    match rt.block_on(probe_tools(&server, &key, &[], &names, t)) {
        Ok(r) => {
            say(format!("tools: pm={:?} root={} os={:?} missing={:?}", r.package_manager, r.root, r.os, r.missing));
            if r.package_manager.is_none() {
                problems.push("tools: no package manager recognised".into());
            }
            pm_seen = r.package_manager;
        }
        Err(e) => problems.push(format!("tools failed: {e}")),
    }

    // services (the 서비스 page)
    match rt.block_on(services_list(&server, &key, &[], t)) {
        Ok(r) => {
            let running = r.units.iter().filter(|u| u.active == "active").count();
            let failed = r.units.iter().filter(|u| u.active == "failed").count();
            say(format!("services: init={:?} systemd={} units={} running={} failed={} unknown_state={}", r.init, r.systemd, r.units.len(), running, failed, r.units.iter().filter(|u| u.active.is_empty()).count()));
            if !r.init.is_empty() && r.units.is_empty() {
                problems.push(format!("services: {} but no units read", r.init));
            }
        }
        Err(e) => problems.push(format!("services failed: {e}")),
    }

    // containers (the 컨테이너 page), as the login user and as administrator
    for admin in [false, true] {
        if admin && sudo.is_none() && user != "root" {
            continue;
        }
        match rt.block_on(containers_list(&server, &key, &[], sudo, admin, t)) {
            Ok(r) => say(format!("containers{}: engine={:?} need_admin={} count={} admin={:?}", if admin { " (admin)" } else { "" }, r.engine, r.need_admin, r.containers.len(), r.admin)),
            Err(e) => problems.push(format!("containers{} failed: {e}", if admin { " (admin)" } else { "" })),
        }
    }

    // updates (the 업데이트 page) and the "변경 내용" button
    match rt.block_on(updates_list(&server, &key, &[], sudo, o.refresh, t)) {
        Ok(r) => {
            say(format!(
                "updates: pm={:?} packages={} security={} reboot_required={} refreshed={} admin={:?} note={:?}",
                r.pm, r.packages.len(), r.packages.iter().filter(|p| p.security).count(), r.reboot_required, r.refreshed, r.admin, r.note.as_deref().map(first)
            ));
            if r.pm.is_none() {
                problems.push("updates: no package manager recognised".into());
            }
            if let (Some(pm), Some(seen)) = (&r.pm, &pm_seen) {
                let same = pm == seen || (pm == "apt" && seen == "apt");
                if !same {
                    say(format!("  note: updates says pm={pm}, tools says pm={seen}"));
                }
            }
            if let Some(pm) = r.pm.clone() {
                for p in r.packages.iter().take(o.changelogs) {
                    match rt.block_on(updates_changelog(&server, &key, &[], &pm, &p.name, t)) {
                        Ok(c) => {
                            say(format!("changelog {}: ok={} {} chars, first line: {}", p.name, c.ok, c.text.chars().count(), first(&c.text)));
                            if !c.ok {
                                problems.push(format!("changelog {} not read: {}", p.name, first(&c.text)));
                            }
                        }
                        Err(e) => problems.push(format!("changelog {} failed: {e}", p.name)),
                    }
                }
            }
        }
        Err(e) => problems.push(format!("updates failed: {e}")),
    }

    // scheduled jobs (예약 작업), as the login user and (with sudo) for every account
    for admin in [false, true] {
        if admin && sudo.is_none() && user != "root" {
            continue;
        }
        match rt.block_on(schedules_list(&server, &key, &[], sudo, admin, t)) {
            Ok((r, adm)) => {
                let rows: usize = r.sections.iter().map(|s| s.rows.len() + s.lines.len() + s.pairs.len()).sum();
                say(format!("schedules{}: sections={} items={} findings={} admin={:?}", if admin { " (admin)" } else { "" }, r.sections.len(), rows, r.findings.len(), adm));
            }
            Err(e) => problems.push(format!("schedules{} failed: {e}", if admin { " (admin)" } else { "" })),
        }
    }

    // accounts (계정 목록)
    match rt.block_on(account_list(&server, &key, &[], sudo, t)) {
        Ok(r) => {
            let login = r.accounts.iter().filter(|a| a.can_login).count();
            let unknown_pw = r.accounts.iter().filter(|a| a.password == "unknown").count();
            say(format!("accounts: total={} can_login={} privileged={} admin={:?} password_unknown={} os={:?}", r.accounts.len(), login, r.privileged, r.admin, unknown_pw, r.os));
            if r.accounts.is_empty() {
                problems.push("accounts: none read".into());
            }
            if !r.accounts.iter().any(|a| a.name == user) {
                problems.push(format!("accounts: the login account {user} is not in the list"));
            }
        }
        Err(e) => problems.push(format!("accounts failed: {e}")),
    }

    // logs
    match rt.block_on(log_sources(&server, &key, &[], t)) {
        Ok(l) => say(format!("logs: journal={} units={} files={}", l.journal, l.units.len(), l.files.len())),
        Err(e) => problems.push(format!("log sources failed: {e}")),
    }
    for src in [LogSource::System, LogSource::Ssh] {
        let q = LogQuery { source: src.clone(), lines: 50, priority: None, since: LogSince::All };
        match rt.block_on(fetch_logs(&server, &key, &[], sudo, &q, t)) {
            Ok(r) => say(format!("log {:?}: {} lines, admin={:?}, note={:?}", src, r.lines.len(), r.admin, r.note.as_deref().map(first))),
            Err(e) => problems.push(format!("log {src:?} failed: {e}")),
        }
    }

    // firewall
    match rt.block_on(firewall_status(&server, &key, &[], sudo, t)) {
        Ok(f) => say(format!("firewall: tools={:?} backend={:?} active={} default_in={:?} rules={} ssh_ports={:?} note={:?}", f.tools, f.backend, f.active, f.default_in, f.rules.len(), f.ssh_ports, f.note.as_deref().map(first))),
        Err(e) => problems.push(format!("firewall failed: {e}")),
    }

    // sshd
    match rt.block_on(sshd_status(&server, &key, &[], sudo, t)) {
        Ok(s) => {
            say(format!("sshd: path={:?} version={:?} effective={} lines={} findings={}", s.sshd_path, s.version, s.effective.as_ref().map_or(0, |e| e.len()), s.lines.len(), s.findings.len()));
            if s.effective.is_none() && !matches!(s.admin, ess_ssh::Admin::NoSudo) {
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
                        say(format!("  unknown in {}: {} - {}", s.title, c.title, first(&c.detail)));
                    }
                    if c.grade == Grade::Bad {
                        say(format!("  BAD in {}: {} - {}", s.title, c.title, first(&c.detail)));
                    }
                }
            }
            for b in r.baseline.iter().filter(|b| b.state == "unknown") {
                say(format!("  baseline unknown: {} - {}", b.label, first(&b.note)));
            }
            for n in &r.notes {
                say(format!("  note: {}", first(n)));
            }
            if r.sections.is_empty() {
                problems.push("report: no sections".into());
            }
            if r.os.is_none() {
                problems.push("report: os not read".into());
            }
        }
        Err(e) => problems.push(format!("security report failed: {e}")),
    }

    Outcome { name: name.into(), lines, problems, secs: started.elapsed().as_secs() }
}

fn main() {
    let o = parse();
    let key_pem = match std::fs::read_to_string(&o.key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("cannot read the key file {}: {e}", o.key);
            std::process::exit(2);
        }
    };
    let mode = match (&o.sudo, o.refresh) {
        (Some(_), true) => "with a sudo password, refreshing package lists",
        (Some(_), false) => "with a sudo password",
        (None, _) => "login user only (no sudo password)",
    };
    let header = format!("ess-probe {} - {} server(s), {mode}. Read only: nothing is installed or changed.", env!("CARGO_PKG_VERSION"), o.targets.len());
    println!("{header}\n");

    // every server in its own thread, so a slow one does not hold the others up
    let results: Vec<Outcome> = std::thread::scope(|sc| {
        let hs: Vec<_> = o.targets.iter().map(|(n, u, h, p)| sc.spawn(|| probe_one(&o, &key_pem, n, u, h, *p))).collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Outcome { name: "?".into(), lines: vec![], problems: vec!["the probe crashed on this server".into()], secs: 0 })).collect()
    });

    let mut md = format!("# {header}\n\n");
    let mut bad_total = 0;
    for r in &results {
        println!("== {} ({} s)", r.name, r.secs);
        md.push_str(&format!("## {} ({} s)\n\n```\n", r.name, r.secs));
        for l in &r.lines {
            println!("   {l}");
            md.push_str(&format!("{l}\n"));
        }
        md.push_str("```\n\n");
        for p in &r.problems {
            println!("   PROBLEM: {p}");
            md.push_str(&format!("- **PROBLEM**: {p}\n"));
        }
        if r.problems.is_empty() {
            println!("   (no problems found)");
            md.push_str("No problems found.\n");
        }
        md.push('\n');
        println!();
        bad_total += r.problems.len();
    }
    println!("== summary");
    md.push_str("## Summary\n\n");
    for r in &results {
        let line = format!("{:<14} {}", r.name, if r.problems.is_empty() { "ok".to_string() } else { format!("{} problem(s)", r.problems.len()) });
        println!("   {line}");
        md.push_str(&format!("- {line}\n"));
    }
    if let Some(path) = &o.out {
        match std::fs::write(path, md) {
            Ok(()) => println!("\nreport written to {path}"),
            Err(e) => eprintln!("could not write {path}: {e}"),
        }
    }
    std::process::exit(if bad_total == 0 { 0 } else { 1 });
}
