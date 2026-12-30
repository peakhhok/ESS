//! Closed-network mode, measured on a server: every operation the app still sends with the mode on, one at a time, and
//! after each the number of packets that tried to leave the server. `scripts/distro/offline.sh` puts an sshd into a
//! network namespace of its own whose way out leads nowhere and is counted, and runs this against it. It changes
//! accounts, sshd and the firewall: never run it on a machine you care about.
//!
//! Environment: `ESS_OFF_KEY` (OpenSSH private key of `essp` and `root`), `ESS_OFF_PW` (their password; `essp`'s sudo
//! asks for it), `ESS_OFF_HOST` (the sshd in the namespace), `ESS_OFF_COUNT` (command printing that namespace's
//! `/proc/net/dev`), `ESS_OFF_DUMP` (optional: what tcpdump saw on the way out).
//!
//! Lines: `V OK|FAIL <step> :: packets=N ...`. FAIL = something left the server during that step.

use ess_core::keys::import_private_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::*;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

static LEAKS: AtomicUsize = AtomicUsize::new(0);
static SEEN: AtomicUsize = AtomicUsize::new(0);

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " / ").chars().take(200).collect()
}

fn sh(cmd: &str) -> String {
    String::from_utf8_lossy(&Command::new("sh").args(["-c", cmd]).output().expect("sh").stdout).into_owned()
}

/// Packets sent on `off0`, the namespace's only way out.
fn sent() -> u64 {
    let dev = sh(&env("ESS_OFF_COUNT"));
    let line = dev.lines().find_map(|l| l.trim().strip_prefix("off0:")).unwrap_or_else(|| panic!("no off0 in: {dev}"));
    line.split_whitespace().nth(9).and_then(|n| n.parse().ok()).expect("tx packets")
}

/// New lines of the capture, for saying where a packet went.
fn captured() -> String {
    let all = std::fs::read_to_string(env("ESS_OFF_DUMP")).unwrap_or_default();
    let new: Vec<&str> = all.lines().skip(SEEN.load(Ordering::SeqCst)).collect();
    SEEN.store(all.lines().count(), Ordering::SeqCst);
    new.iter().take(6).copied().collect::<Vec<_>>().join(" | ")
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(1500)).await;
}

/// Runs one operation and says what left the server while it ran. An operation that did not work is said so too: it
/// proves less.
async fn step<T, E: std::fmt::Display>(name: &str, op: impl std::future::Future<Output = Result<T, E>>) -> Option<T> {
    let _ = captured();
    let before = sent();
    let r = op.await;
    settle().await;
    let n = sent() - before;
    let ran = r.as_ref().err().map(|e| format!("did not run: {}", one_line(&e.to_string()))).unwrap_or_else(|| "ran".into());
    if n == 0 {
        println!("V OK {name} :: packets=0 {ran}");
    } else {
        LEAKS.fetch_add(1, Ordering::SeqCst);
        println!("V FAIL {name} :: packets={n} {ran} :: {}", one_line(&captured()));
    }
    r.ok()
}

fn server_for(user: &str, key: &KeyEntry, fingerprint: &str) -> Server {
    let mut data = VaultData::default();
    data.keys.push(key.clone());
    let new = NewServer { name: "offline".into(), host: env("ESS_OFF_HOST"), port: 22, user: user.into(), key_id: key.id.clone(), tags: vec![], authorized_options: None };
    let sid = data.add_server(new).expect("server").to_string();
    data.server_mut(&sid).expect("server").host_key_fingerprint = Some(fingerprint.to_string());
    data.servers[0].clone()
}

fn t() -> Timeouts {
    Timeouts { connect: Duration::from_secs(30), command: Duration::from_secs(300) }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes accounts, sshd and the firewall of this machine; see scripts/distro/offline.sh"]
async fn nothing_leaves_a_server_in_closed_network_mode() {
    let key = import_private_key("offline", &std::fs::read_to_string(env("ESS_OFF_KEY")).expect("ESS_OFF_KEY"), None, 1_700_000_000).expect("key");
    let pw = env("ESS_OFF_PW");
    let sudo = Some(pw.as_str());
    let host = scan_host_key(&[], &env("ESS_OFF_HOST"), 22, Duration::from_secs(30)).await.expect("host key");
    let essp = server_for("essp", &key, &host.fingerprint);
    let root = server_for("root", &key, &host.fingerprint);
    let (s, k) = (&essp, &key);

    // what the server sends by itself on any login (Ubuntu's login message looks for a new release, once a day):
    // a plain ssh, without ESS, so that it is not taken for something ESS does
    let before = sent();
    sh(&format!("rm -f /var/lib/ubuntu-release-upgrader/release-upgrade-available; ssh -i {} -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null essp@{} true </dev/null >/dev/null 2>&1", env("ESS_OFF_KEY"), env("ESS_OFF_HOST")));
    tokio::time::sleep(Duration::from_secs(20)).await;
    println!("V INFO plain-ssh-login :: packets={} {}", sent() - before, one_line(&captured()));

    // the measure itself: a command that asks for a name must be counted, or every zero below means nothing
    let control = BatchSpec {
        script: Some(("control.sh".into(), b"getent hosts ess-control.invalid; ping -c 1 -W 1 192.0.2.9; true\n".to_vec())),
        helpers: vec![],
        collect_dir: false,
        collect_paths: vec![],
        send: None,
        cwd: None,
        admin: false,
        timeout_secs: 60,
    };
    let _ = captured();
    let before = sent();
    let ran = batch_run(s, k, &[], None, &control, "0ff11e", None, t()).await;
    settle().await;
    let n = sent() - before;
    println!("V {} control :: packets={n} ran={} :: {}", if n > 0 && ran.as_ref().is_ok() { "OK" } else { "FAIL" }, ran.map(|_| "yes".to_string()).unwrap_or_else(|e| one_line(&e.to_string())), one_line(&captured()));
    step("quiet", async { tokio::time::sleep(Duration::from_secs(20)).await; Ok::<(), ess_core::Error>(()) }).await;

    // ---- everything that only reads
    step("login", check_login(s, k, &[], t())).await;
    let opts = OpenOptions { ensure_tracking: true, probe_vi: true, fix_vi: false };
    step("terminal", async {
        let mut o = open_terminal_with(s, k, &[], 100, 30, t(), opts).await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = o.handle.write(b"ls /\r".to_vec()).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        while o.events.try_recv().is_ok() {}
        o.handle.close().await;
        Ok::<(), ess_core::Error>(())
    })
    .await;
    step("status", server_stats(s, k, &[], t())).await;
    for kind in ["cpu", "mem", "temp", "net"] {
        step(&format!("status-{kind}"), server_detail(s, k, &[], kind, t())).await;
    }
    step("process", process_detail(s, k, &[], 1, t())).await;
    step("disks", server_disks(s, k, &[], sudo, t())).await;
    step("filesystems", fs_usage(s, k, &[], t())).await;
    step("dir-sizes", dir_sizes(s, k, &[], sudo, true, "/etc", t())).await;
    step("log-sources", log_sources(s, k, &[], t())).await;
    for (name, source) in [("system", LogSource::System), ("ssh", LogSource::Ssh), ("kernel", LogSource::Kernel), ("audit", LogSource::Audit)] {
        let q = LogQuery { source, lines: 200, priority: None, since: LogSince::All };
        step(&format!("log-{name}"), fetch_logs(s, k, &[], sudo, &q, t())).await;
    }
    step("log-custom", custom_log_files(s, k, &[], sudo, "/var/log", t())).await;
    let names: Vec<String> = ["ls", "vim", "docker", "nginx"].iter().map(|n| n.to_string()).collect();
    step("tools", probe_tools(s, k, &[], &names, t())).await;
    step("command-help", command_help(s, k, &[], "ls", t())).await;
    for what in ["user", "group"] {
        step(&format!("names-{what}"), account_names(s, k, &[], what, t())).await;
    }
    step("groups", groups_list(s, k, &[], t())).await;
    step("certs", certs_list(s, k, &[], sudo, true, t())).await;
    step("recording-status", rec_status(s, k, &[], t())).await;
    step("recording-history", rec_history(s, k, &[], 24, t())).await;
    step("services", services_list(s, k, &[], t())).await;
    step("service-status", service_status(s, k, &[], "cron", t())).await;
    step("containers", containers_list(s, k, &[], sudo, true, t())).await;
    step("schedules", schedules_list(s, k, &[], sudo, true, t())).await;
    step("risky-services", risky_services(s, k, &[], t())).await;
    step("package-inventory", vuln_inventory(s, k, &[], t())).await;
    step("lab-status", lab_status(s, k, &[], sudo, t())).await;
    step("account-list", account_list(s, k, &[], sudo, t())).await;
    step("account-info", account_info(s, k, &[], sudo, "essp", t())).await;
    step("account-history", account_history(s, k, &[], sudo, "essp", t())).await;
    step("sudo-status", sudo_status(s, k, &[], sudo, t())).await;
    step("sshd-status", sshd_status(s, k, &[], sudo, t())).await;
    step("firewall-status", firewall_status(s, k, &[], sudo, t())).await;

    // ---- files
    step("files-list-search-read-write", async {
        let b = Browser::open(s, k, &[], t()).await?;
        b.list("/etc").await?;
        b.search("/etc/ssh", "sshd", SearchKind::Name).await?;
        b.search("/etc/ssh", "Port", SearchKind::Content).await?;
        b.read_text("/etc", "hostname").await.ok();
        b.sha256_files("/etc", &["hosts".to_string()]).await?;
        b.mkdir("/tmp", "essoff").await.ok();
        b.remove("/tmp", "essoff").await?;
        b.close().await;
        Ok::<(), ess_core::Error>(())
    })
    .await;
    let dir = std::env::temp_dir().join("essoff-local");
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(dir.join("up.txt"), "up\n").expect("local file");
    let cancel = AtomicBool::new(false);
    step("upload", async {
        let plan = plan_local(&[dir.join("up.txt")])?;
        upload(s, k, &[], &UploadRequest { plan: &plan, dest: "/tmp", policy: Overwrite::Replace, timeouts: t() }, &cancel, &mut |_| {}).await
    })
    .await;
    let want = vec!["up.txt".to_string()];
    step("download", download(s, k, &[], &DownloadRequest { dir: "/tmp", names: &want, local_dir: &dir, policy: Overwrite::Replace, timeouts: t() }, &cancel, &mut |_| {})).await;

    // ---- the settings ESS puts into an account
    step("cwd-tracking", async {
        install_cwd_tracking(s, k, &[], t()).await?;
        cwd_tracking_installed(s, k, &[], t()).await?;
        remove_cwd_tracking(s, k, &[], t()).await
    })
    .await;
    step("vimrc", async {
        create_vimrc(s, k, &[], t()).await?;
        vi_state(s, k, &[], t()).await?;
        remove_vimrc(s, k, &[], t()).await
    })
    .await;

    // ---- the report, and every button it offers, with the mode on
    let report = step("report", security_report(s, k, &[], sudo, t())).await;
    step("report-as-root", security_report(&root, k, &[], None, t())).await;
    let mut done = std::collections::BTreeSet::new();
    for remedy in report.iter().flat_map(|r| &r.sections).flat_map(|x| &x.checks).flat_map(|c| &c.remedies) {
        let mut args = remedy.args.clone();
        if remedy.kind == "kisa" {
            args.push(FIX_OFFLINE_ARG.to_string());
        }
        if done.insert((remedy.kind.clone(), args.clone())) {
            step(&format!("fix-{}-{}", remedy.kind, args.first().cloned().unwrap_or_default()), fix_apply(s, k, &[], sudo, &remedy.kind, &args, t())).await;
        }
    }
    println!("V INFO fixes applied :: {}", done.len());
    step("report-after-fixes", security_report(&root, k, &[], None, t())).await;

    // ---- the other changes
    step("account-create", account_create(s, k, &[], "essoffacct", sudo, t())).await;
    step("group-create", group_act(s, k, &[], sudo, &GroupAction::Create { group: "essoffgrp".into() }, t())).await;
    step("account-delete", account_act(s, k, &[], sudo, "essoffacct", AccountAction::Delete { home: HomeAction::Remove }, t())).await;
    step("service-restart", service_action(s, k, &[], sudo, "cron", "restart", t())).await;
    for r in step("risky-again", risky_services(s, k, &[], t())).await.iter().flat_map(|r| &r.services) {
        step(&format!("risky-off-{}", r.id), risky_off(&root, k, &[], None, &r.id, t())).await;
    }
    let found = step("firewall-find", firewall_status(s, k, &[], sudo, t())).await.and_then(|f| f.backend);
    match found {
        Some(backend) => {
            let allow = FwAction::Allow { port: "8123".into(), proto: "tcp".into(), from: None };
            step("firewall-allow", firewall_change(s, k, &[], sudo, backend, &allow, t())).await;
            step("firewall-enable", firewall_change(s, k, &[], sudo, backend, &FwAction::Enable, t())).await;
            step("firewall-status-on", firewall_status(s, k, &[], sudo, t())).await;
            step("firewall-disable", firewall_change(s, k, &[], sudo, backend, &FwAction::Disable, t())).await;
        }
        None => println!("V INFO firewall :: none to change"),
    }
    step("quiet-after", async { tokio::time::sleep(Duration::from_secs(90)).await; Ok::<(), ess_core::Error>(()) }).await;

    println!("V DONE leaks={}", LEAKS.load(Ordering::SeqCst));
}
