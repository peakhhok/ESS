#![cfg(unix)]
//! The connection is lost in the middle of a change, at every step, against a real `sshd`: the server must stay
//! reachable with the old or the new credential, and what ESS is told must match what the server has.
//! Needs `/usr/sbin/sshd` and root; without them every test skips itself.

mod common;
#[path = "common/cut.rs"]
mod cut;
use ess_core::keys::generate_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_core::rotate::{rotate_key, RotateOptions};
use ess_ssh::{scan_host_key, SshExecutor, Timeouts};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SUDO_PW: &str = "Sudo-pass-1";

struct Sshd {
    child: Child,
    user: String,
    home: String,
    port: u16,
    dir: tempfile::TempDir,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = Command::new("pkill").args(["-KILL", "-u", &self.user]).output();
        let _ = Command::new("userdel").args(["-f", "-r", &self.user]).output();
        let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-test-{}", self.user));
    }
}

/// A sshd with password and key login, and an account that may `sudo` (with its password), behind a relay that can be
/// cut at any command. `server` goes through the relay.
struct Fx {
    sshd: Sshd,
    server: Server,
    key: KeyEntry,
    paths: ess_ssh::SshdPaths,
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

fn cut_fixture(extra: &str) -> Option<(Fx, cut::Cut)> {
    if !std::path::Path::new("/usr/sbin/sshd").exists() || Command::new("id").arg("-u").output().ok()?.stdout != b"0\n" {
        if std::env::var_os("ESS_REQUIRE_REAL").is_some() {
            panic!("ESS_REQUIRE_REAL is set, but sshd or root not available");
        }
        eprintln!("SKIP: sshd or root not available");
        return None;
    }
    let cut = cut::Cut::new();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display().to_string();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let user = format!("essd{}x{}", std::process::id() % 100000, N.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
    let key = generate_key("it", 1_700_000_000).unwrap();
    let home = format!("/home/{user}");
    sh(&format!("useradd -m -s /bin/bash {user} && echo '{user}:{SUDO_PW}' | chpasswd"));
    sh(&format!(
        "mkdir -p {home}/.ssh && echo '{}' > {home}/.ssh/authorized_keys && chmod 700 {home}/.ssh && chmod 600 {home}/.ssh/authorized_keys && chown -R {user}: {home}/.ssh",
        key.public_openssh
    ));
    std::fs::write(format!("/etc/sudoers.d/ess-test-{user}"), format!("{user} ALL=(ALL) ALL\n")).unwrap();
    sh(&format!("chmod 440 /etc/sudoers.d/ess-test-{user} && ssh-keygen -q -t ed25519 -N '' -f {d}/host_key && mkdir -p /run/sshd {d}/sshd_config.d"));
    // not a port the system hands out by itself: a reload closes the listening socket and opens it again
    let port = (0..10_000u32)
        .map(|i| 30000 + (std::process::id().wrapping_mul(131).wrapping_add(N.fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u32 * 7 + i) % 2000) as u16)
        .find(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .expect("a free port");
    std::fs::write(
        format!("{d}/sshd_config"),
        format!(
            "{}Port {port}\n{}ListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.own.pid\n{}\n{extra}\n\
             PasswordAuthentication yes\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\nAllowUsers {user}\nLogLevel ERROR\n",
            common::include_line(&d),
            common::loopback_exemption(),
            cut.force_command()
        ),
    )
    .unwrap();
    let child = Command::new("/usr/sbin/sshd").args(["-D", "-e", "-f", &format!("{d}/sshd_config")]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::fs::write(format!("{d}/sshd.pid"), child.id().to_string()).unwrap();
    let sshd = Sshd { child, user: user.clone(), home, port, dir };
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let fp = rt().block_on(scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(5))).unwrap().fingerprint;
    let relay = cut.relay(port);
    let mut data = VaultData::default();
    let kid = data.add_key(key.clone());
    let sid = data.add_server(NewServer { name: "local".into(), host: "127.0.0.1".into(), port: relay, user, key_id: kid, tags: vec![], authorized_options: None }).unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(fp);
    let server = data.server(&sid).unwrap().clone();
    let d = sshd.dir.path().display().to_string();
    let paths = ess_ssh::SshdPaths {
        conf: format!("{d}/sshd_config"),
        dropin_dir: format!("{d}/sshd_config.d"),
        backup_dir: format!("{d}/ess-backup"),
        sshd_args: format!("-f {d}/sshd_config"),
        reload_pidfile: format!("{d}/sshd.pid"),
        restore_after_secs: 5,
    };
    Some((Fx { sshd, server, key, paths }, cut))
}

/// After a reload sshd re-executes itself and refuses connections for a moment.
fn settle(fx: &Fx) {
    let mut good = 0;
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", fx.sshd.port)).is_ok() { good += 1 } else { good = 0 }
        if good >= 2 {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn dropin(fx: &Fx) -> String {
    common::ess_written(&fx.paths.conf, &fx.paths.dropin_dir).unwrap_or_default()
}

/// A login with a password, straight to the sshd (not through the relay).
fn logs_in(fx: &Fx, user: &str, password: &str) -> bool {
    let mut server = fx.server.clone();
    server.port = fx.sshd.port;
    server.user = user.to_string();
    let entry = ess_core::keys::new_password_entry("pw", password, 1).unwrap();
    rt().block_on(ess_ssh::check_login(&server, &entry, &[], Timeouts::default())).is_ok()
}

/// What ESS goes on to believe after a password change, checked against the server. It forgets the new password when
/// the change failed outright or was not applied, and forgets the old one when it was applied; "not confirmed" keeps
/// both.
fn password_record_holds(r: &ess_core::Result<ess_ssh::ChangeReport>, has_old: bool, has_new: bool) -> bool {
    use ess_ssh::ChangeOutcome::*;
    (has_old || has_new)
        && match r.as_ref().map(|r| r.outcome) {
            Ok(Applied) => has_new,
            Ok(AutoRestorePending) => true,
            Ok(NotApplied | RolledBack) | Err(_) => has_old,
        }
}

fn short() -> Timeouts {
    Timeouts { connect: Duration::from_secs(5), command: Duration::from_secs(20) }
}

#[test]
fn a_connection_lost_while_changing_an_accounts_password_keeps_the_record_true() {
    let Some((fx, cut)) = cut_fixture("AllowUsers esscut*") else { return };
    let target = format!("esscut{}", std::process::id());
    let made = Command::new("useradd").args(["-M", "-s", "/bin/bash", &target]).status().unwrap();
    assert!(made.success());
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            sh(&format!("echo '{target}:Old-pass-1' | chpasswd"));
            cut.arm(k, at);
            let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], &target, "New-pass-2", Some(SUDO_PW), short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            let (old, new) = (logs_in(&fx, &target, "Old-pass-1"), logs_in(&fx, &target, "New-pass-2"));
            if !password_record_holds(&r, old, new) {
                wrong.push(format!("{at:?} at command {k}: server old={old} new={new}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
            }
        }
    }
    let _ = Command::new("userdel").args(["-f", &target]).output();
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_while_changing_the_login_password_keeps_the_record_true() {
    let Some((fx, cut)) = cut_fixture("") else { return };
    let user = fx.sshd.user.clone();
    let old = ess_core::keys::new_password_entry("pw", "Old-pass-1", 1).unwrap();
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            sh(&format!("echo '{user}:Old-pass-1' | chpasswd"));
            cut.arm(k, at);
            let r = rt().block_on(ess_ssh::change_login_password(&fx.server, &old, &[], "New-pass-2", Some("Old-pass-1"), short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            let (has_old, has_new) = (logs_in(&fx, &user, "Old-pass-1"), logs_in(&fx, &user, "New-pass-2"));
            if !password_record_holds(&r, has_old, has_new) {
                wrong.push(format!("{at:?} at command {k}: server old={has_old} new={has_new}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
            }
        }
    }
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_during_a_key_rotation_never_leaves_ess_without_a_working_key() {
    let Some((fx, cut)) = cut_fixture("") else { return };
    let (sshd, first) = (&fx.sshd, fx.key.clone());
    let port = fx.server.port;
    let fp = fx.server.host_key_fingerprint.clone().unwrap();
    let exec = SshExecutor::new(short()).unwrap();
    let authorized_path = format!("{}/.ssh/authorized_keys", sshd.home);
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            std::fs::write(&authorized_path, format!("{}\n", first.public_openssh)).unwrap();
            let mut data = VaultData::default();
            let old = data.add_key(first.clone());
            let sid = data
                .add_server(NewServer { name: "local".into(), host: "127.0.0.1".into(), port, user: sshd.user.clone(), key_id: old.clone(), tags: vec![], authorized_options: None })
                .unwrap();
            data.server_mut(&sid).unwrap().host_key_fingerprint = Some(fp.clone());
            cut.arm(k, at);
            let mut saved = data.clone();
            let mut persist = |d: &VaultData| -> ess_core::Result<()> {
                saved = d.clone();
                Ok(())
            };
            let r = rotate_key(&mut data, &old, &exec, &RotateOptions::new(1_800_000_000), &mut persist);
            if !cut.heal() {
                break;
            }
            cuts += 1;
            // what ESS wrote down: the key it will log in with must log in
            let works = |d: &VaultData, kid: &str| {
                let mut server = d.server(&sid).unwrap().clone();
                server.port = sshd.port;
                rt().block_on(ess_ssh::check_login(&server, d.key(kid).unwrap(), &[], short())).is_ok()
            };
            let using = saved.server(&sid).unwrap().key_id.clone();
            if !works(&saved, &using) {
                wrong.push(format!("{at:?} at command {k}: the recorded key does not log in ({:?})", r.as_ref().map(|r| &r.servers)));
            }
            // an old key that the server still takes must be written down as such, not forgotten
            if using != old && works(&saved, &old) && !saved.servers[0].stale_key_ids.contains(&old) {
                wrong.push(format!("{at:?} at command {k}: the old key still logs in and ESS does not know"));
            }
            // and once the network is back, running it again finishes the job
            if using == old {
                let resume = saved.keys.iter().find(|key| key.id != old).map(|key| key.id.clone());
                let mut opts = RotateOptions::new(1_800_000_100);
                opts.resume_key_id = resume;
                let mut again = saved.clone();
                let r = rotate_key(&mut again, &old, &exec, &opts, &mut |_| Ok(()));
                let now = again.server(&sid).unwrap().key_id.clone();
                if now == old || !works(&again, &now) {
                    wrong.push(format!("{at:?} at command {k}: running it again did not finish: {:?}", r.map(|r| r.servers).map_err(|e| e.to_string())));
                }
            }
        }
    }
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_during_an_sshd_change_keeps_the_way_in_and_tells_the_truth() {
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some((fx, cut)) = cut_fixture("") else { return };
    let user = fx.sshd.user.clone();
    let original = std::fs::read_to_string(&fx.paths.conf).unwrap();
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            // from the start, also after the run that was not cut
            std::fs::write(&fx.paths.conf, &original).unwrap();
            let _ = std::fs::remove_file(format!("{}/00-ess.conf", fx.paths.dropin_dir));
            let _ = std::fs::remove_dir_all(&fx.paths.backup_dir);
            sh(&format!("kill -HUP $(cat {})", fx.paths.reload_pidfile));
            std::thread::sleep(Duration::from_millis(500));
            settle(&fx);
            cut.arm(k, at);
            let r = rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            // the server's own timer has had its say
            std::thread::sleep(Duration::from_secs(u64::from(fx.paths.restore_after_secs) + 3));
            settle(&fx);
            let changed = dropin(&fx).contains("PasswordAuthentication no");
            if logs_in(&fx, &user, SUDO_PW) == changed {
                wrong.push(format!("{at:?} at command {k}: the configuration and the running sshd disagree (changed={changed})"));
            }
            let mut direct = fx.server.clone();
            direct.port = fx.sshd.port;
            if rt().block_on(ess_ssh::check_login(&direct, &fx.key, &[], short())).is_err() {
                wrong.push(format!("{at:?} at command {k}: the key no longer logs in"));
            }
            let told = r.as_ref().map(|r| r.outcome);
            let truthful = match told {
                Ok(ChangeOutcome::Applied) => changed,
                // the answer to "keep it" was lost: said to be unknown, so either is what was told
                Ok(ChangeOutcome::AutoRestorePending) if r.as_ref().is_ok_and(|r| r.detail.contains("확정 전에 끊겼다면")) => true,
                // "the server puts it back by itself", "nothing changed", an error: all mean the old settings
                _ => !changed,
            };
            if !truthful {
                wrong.push(format!("{at:?} at command {k}: server changed={changed}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
            }
        }
    }
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_during_a_report_fix_leaves_nothing_half_done() {
    use ess_ssh::{fix_apply, ChangeOutcome};
    let Some((fx, cut)) = cut_fixture("") else { return };
    // U-62 writes a warning into two files, one after the other, with a line of progress in between
    let files = ["/etc/motd", "/etc/issue.net"];
    let had: Vec<Option<String>> = files.iter().map(|f| std::fs::read_to_string(f).ok()).collect();
    let undo_timers = "/var/lib/ess/fix/.*/rollback.sh delayed";
    let restore = || {
        let _ = Command::new("pkill").args(["-f", undo_timers]).status();
        for (f, text) in files.iter().zip(&had) {
            match text {
                Some(t) => std::fs::write(f, t).unwrap(),
                None => drop(std::fs::remove_file(f)),
            }
        }
    };
    let warned = |f: &str| std::fs::read_to_string(f).unwrap_or_default().contains("WARNING");
    let args = vec!["U-62".to_string()];
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            restore();
            for f in files {
                std::fs::write(f, "Debian\n").unwrap();
            }
            let _ = std::fs::remove_dir_all("/var/lib/ess/fix");
            cut.arm(k, at);
            let r = rt().block_on(fix_apply(&fx.server, &fx.key, &[], Some(SUDO_PW), "kisa", &args, short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            let (motd, issue) = (warned(files[0]), warned(files[1]));
            let armed = Command::new("pgrep").args(["-f", undo_timers]).output().unwrap().status.success();
            let confirmed = std::fs::read_dir("/var/lib/ess/fix").map(|d| d.flatten().any(|e| e.path().join("ok").exists())).unwrap_or(false);
            let told = r.as_ref().map(|r| (r.outcome, r.detail.clone())).map_err(|e| e.to_string());
            let mut say = |what: &str| wrong.push(format!("{at:?} at command {k}: {what} (motd={motd}, issue.net={issue}, undo armed={armed}), ESS was told {told:?}"));
            if motd != issue {
                say("only half of the fix is there");
            }
            if (motd || issue) && !armed {
                say("changed, and nothing will take it back");
            }
            match &r {
                Ok(r) if r.outcome == ChangeOutcome::Applied && !(motd && issue) => say("told it was done"),
                Ok(r) if matches!(r.outcome, ChangeOutcome::NotApplied | ChangeOutcome::RolledBack) && (motd || issue) && !armed => say("told nothing changed"),
                Ok(r) if r.outcome == ChangeOutcome::AutoRestorePending && confirmed && !r.detail.contains("확정 전에 끊겼다면") => say("told it will be undone, but it was confirmed"),
                _ => {}
            }
        }
    }
    restore();
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_while_saving_a_sudo_rule_leaves_sudo_sound_and_tells_the_truth() {
    use ess_ssh::{sudo_rule_save, ChangeOutcome, SudoRule};
    let Some((fx, cut)) = cut_fixture("") else { return };
    let id = format!("tcut{}", std::process::id() % 100000);
    let rule = SudoRule { id: id.clone(), who: fx.sshd.user.clone(), run_as: "root".into(), nopasswd: false, noexec: false, commands: vec!["/usr/bin/id".into()], note: String::new() };
    let file = format!("/etc/sudoers.d/essrule-{id}");
    // some machines (CI runners) already have a file that `visudo -c` complains about: only a change for the worse counts
    let visudo = |args: &[&str]| Command::new("visudo").args(args).output().unwrap().status.success();
    let was_sound = visudo(&["-c"]);
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            let _ = std::fs::remove_file(&file);
            cut.arm(k, at);
            let r = rt().block_on(sudo_rule_save(&fx.server, &fx.key, &[], Some(SUDO_PW), &rule, short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            let there = std::path::Path::new(&file).exists();
            let sound = visudo(&["-c"]) == was_sound && (!there || visudo(&["-cf", &file]));
            let truthful = match r.as_ref().map(|r| r.outcome) {
                Ok(ChangeOutcome::Applied) => there,
                Ok(ChangeOutcome::NotApplied | ChangeOutcome::RolledBack) => !there,
                Ok(ChangeOutcome::AutoRestorePending) | Err(_) => true,
            };
            if !sound || !truthful {
                wrong.push(format!("{at:?} at command {k}: sound={sound} rule there={there}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
            }
        }
    }
    let _ = std::fs::remove_file(&file);
    assert!(cuts >= 3, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_during_a_firewall_change_keeps_the_record_true() {
    use ess_ssh::{firewall_change_with, ChangeOutcome, FwAction, FwBackend, FwPaths};
    let Some((fx, cut)) = cut_fixture("") else { return };
    // the stand-in ufw of the firewall tests
    let source = include_str!("real_sshd.rs");
    let ufw = source.split("const FAKE_UFW: &str = r#\"").nth(1).unwrap().split("\"#;").next().unwrap();
    let d = fx.sshd.dir.path().display().to_string();
    let (bin, state) = (format!("{d}/fwbin"), format!("{d}/fwstate"));
    sh(&format!("mkdir -p {bin} {state} && chmod 755 {d}"));
    std::fs::write(format!("{bin}/ufw"), ufw.replace("@ST@", &state)).unwrap();
    sh(&format!("chmod 755 {bin}/ufw"));
    let paths = FwPaths { backup_dir: format!("{d}/fw-backup"), ufw_dir: state.clone(), bin_dir: bin, ssh_ports: "22 2222".into(), restore_after_secs: 5, ..Default::default() };
    let action = FwAction::Deny { port: "8080".into(), proto: "tcp".into(), from: None };
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            std::fs::write(format!("{state}/rules"), "22/tcp|ALLOW IN|Anywhere\n").unwrap();
            std::fs::write(format!("{state}/active"), "").unwrap();
            let _ = std::fs::remove_dir_all(&paths.backup_dir);
            cut.arm(k, at);
            let r = rt().block_on(firewall_change_with(&paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), FwBackend::Ufw, &action, short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            std::thread::sleep(Duration::from_secs(u64::from(paths.restore_after_secs) + 3));
            let changed = std::fs::read_to_string(format!("{state}/rules")).unwrap().contains("8080");
            let truthful = match r.as_ref().map(|r| r.outcome) {
                Ok(ChangeOutcome::Applied) => changed,
                Ok(ChangeOutcome::AutoRestorePending) if r.as_ref().is_ok_and(|r| r.detail.contains("확정 전에 끊겼다면")) => true,
                _ => !changed,
            };
            if !truthful {
                wrong.push(format!("{at:?} at command {k}: changed={changed}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
            }
        }
    }
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_while_changing_an_accounts_key_keeps_a_key_that_works() {
    use ess_ssh::ChangeOutcome::*;
    let Some((fx, cut)) = cut_fixture("AllowUsers esskey*") else { return };
    let target = format!("esskey{}", std::process::id());
    let made = Command::new("useradd").args(["-m", "-s", "/bin/bash", &target]).status().unwrap();
    assert!(made.success());
    sh(&format!("usermod -p '*' {target}"));
    let (old, new) = (generate_key("old", 1_700_000_000).unwrap(), generate_key("new", 1_700_000_000).unwrap());
    let works = |key: &KeyEntry| {
        let mut server = fx.server.clone();
        server.port = fx.sshd.port;
        server.user = target.clone();
        rt().block_on(ess_ssh::check_login(&server, key, &[], Timeouts::default())).is_ok()
    };
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for at in cut::ALL {
        for k in 1.. {
            sh(&format!("mkdir -p /home/{target}/.ssh && echo '{}' > /home/{target}/.ssh/authorized_keys && chown -R {target}: /home/{target}/.ssh && chmod 700 /home/{target}/.ssh && chmod 600 /home/{target}/.ssh/authorized_keys", old.public_openssh));
            cut.arm(k, at);
            let r = rt().block_on(ess_ssh::account_key_set(&fx.server, &fx.key, &[], &target, &new, Some(&old.public_openssh), Some(SUDO_PW), short()));
            if !cut.heal() {
                break;
            }
            cuts += 1;
            // ESS drops the old key when told it was applied, the new one when told it was not, and keeps both when
            // it could not be told
            let (has_old, has_new) = (works(&old), works(&new));
            let holds = match r.as_ref().map(|r| r.outcome) {
                Ok(Applied) => has_new,
                Ok(AutoRestorePending) => has_old || has_new,
                Ok(NotApplied | RolledBack) | Err(_) => has_old,
            };
            if !holds {
                wrong.push(format!("{at:?} at command {k}: old works={has_old} new works={has_new}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
            }
        }
    }
    let _ = Command::new("pkill").args(["-KILL", "-u", &target]).output();
    let _ = Command::new("userdel").args(["-f", "-r", &target]).output();
    assert!(cuts >= 5, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_connection_lost_during_a_permission_or_timeout_fix_never_claims_what_is_not_there() {
    use ess_ssh::{fix_apply, ChangeOutcome};
    let Some((fx, cut)) = cut_fixture("") else { return };
    let timeout_file = "/etc/profile.d/ess-timeout.sh";
    let had_timeout = std::path::Path::new(timeout_file).exists();
    let home = fx.sshd.home.clone();
    let mode = || String::from_utf8_lossy(&Command::new("stat").args(["-c", "%a", &home]).output().unwrap().stdout).trim().to_string();
    let chmod_args = vec![format!("~{}:go-w", fx.sshd.user)];
    let mut wrong = Vec::new();
    let mut cuts = 0;
    for kind in ["chmod", "tmout"] {
        for at in cut::ALL {
            for k in 1.. {
                sh(&format!("chmod 775 {home}"));
                if !had_timeout {
                    let _ = std::fs::remove_file(timeout_file);
                }
                let args: &[String] = if kind == "chmod" { &chmod_args } else { &[] };
                cut.arm(k, at);
                let r = rt().block_on(fix_apply(&fx.server, &fx.key, &[], Some(SUDO_PW), kind, args, short()));
                if !cut.heal() {
                    break;
                }
                cuts += 1;
                let changed = if kind == "chmod" { mode() == "755" } else { std::path::Path::new(timeout_file).exists() };
                let truthful = match r.as_ref().map(|r| r.outcome) {
                    Ok(ChangeOutcome::Applied) => changed,
                    Ok(ChangeOutcome::NotApplied | ChangeOutcome::RolledBack) => !changed || had_timeout,
                    // an error says nothing either way, but it must not say "no administrator rights"
                    _ => true,
                };
                // the way in is never touched
                let mut server = fx.server.clone();
                server.port = fx.sshd.port;
                let login = rt().block_on(ess_ssh::check_login(&server, &fx.key, &[], Timeouts::default())).is_ok();
                if !truthful || !login {
                    wrong.push(format!("{kind} {at:?} at command {k}: changed={changed} login={login}, ESS was told {:?}", r.map(|r| (r.outcome, r.detail)).map_err(|e| e.to_string())));
                }
            }
        }
    }
    if !had_timeout {
        let _ = std::fs::remove_file(timeout_file);
    }
    assert!(cuts >= 10, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
