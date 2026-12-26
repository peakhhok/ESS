#![cfg(unix)]
//! Reading and changing the sudo rules of a real server (a real `sshd`, the real `sudo` and `visudo` of this machine).
//! Needs `/usr/sbin/sshd`, `ssh-keygen`, `sudo` and root; without them every test skips itself. The tests run one at a
//! time: some of them deliberately leave a broken sudo configuration in place for a moment.

mod common;
use ess_core::keys::generate_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{scan_host_key, sudo_rule_delete, sudo_rule_save, sudo_status, Admin, ChangeOutcome, SudoFileKind, SudoRule, Timeouts};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SUDO_PW: &str = "Sudo-pass-1";

#[allow(dead_code)] // `dir` only keeps the sshd test folder alive
struct Fx {
    child: Child,
    admin: String,
    port: u16,
    dir: tempfile::TempDir,
    server: Server,
    key: KeyEntry,
    extra_users: std::sync::Mutex<Vec<String>>,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for u in self.extra_users.lock().unwrap().iter().chain(std::iter::once(&self.admin)) {
            let _ = Command::new("pkill").args(["-KILL", "-u", u]).output();
            let _ = Command::new("userdel").args(["-f", "-r", u]).output();
        }
        let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-test-{}", self.admin));
        if let Ok(rd) = std::fs::read_dir("/etc/sudoers.d") {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(&format!("essrule-t{}", std::process::id() % 100000)) || e.file_name().to_string_lossy().starts_with(&format!("zz-essbroken-{}", std::process::id() % 100000)) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

fn start() -> Option<Fx> {
    let have = Path::new("/usr/sbin/sshd").exists()
        && Command::new("ssh-keygen").arg("-?").output().is_ok()
        && Command::new("id").arg("-u").output().ok()?.stdout == b"0\n";
    if !have {
        if std::env::var_os("ESS_REQUIRE_REAL").is_some() {
            panic!("ESS_REQUIRE_REAL is set, but sshd, ssh-keygen or root not available");
        }
        eprintln!("SKIP: sshd, ssh-keygen or root not available");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let admin = format!("essad{}x{n}", std::process::id() % 100000);
    let key = generate_key("it", 1_700_000_000).unwrap();
    sh(&format!("useradd -m -s /bin/bash {admin} && usermod -p '*' {admin}"));
    sh(&format!("echo '{admin}:{SUDO_PW}' | chpasswd"));
    std::fs::write(format!("/etc/sudoers.d/ess-test-{admin}"), format!("{admin} ALL=(ALL) ALL\n")).unwrap();
    sh(&format!("chmod 440 /etc/sudoers.d/ess-test-{admin}"));
    let home = format!("/home/{admin}");
    sh(&format!(
        "mkdir -p {home}/.ssh && chmod 700 {home}/.ssh && cat > {home}/.ssh/authorized_keys <<'EOF'\n{}\nEOF\nchmod 600 {home}/.ssh/authorized_keys && chown -R {admin}: {home}/.ssh",
        key.public_openssh
    ));
    let d = dir.path().display().to_string();
    sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/host_key && ssh-keygen -q -t ed25519 -N '' -f {d}/ca"));
    sh("mkdir -p /run/sshd");
    std::fs::create_dir_all(format!("{d}/sshd_config.d")).unwrap();

    static STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let pen = common::loopback_exemption();
        let inc = common::include_line(&d);
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "{inc}Port {port}\n{pen}ListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
                 PasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\nLogLevel ERROR\n\
                 Subsystem sftp /usr/lib/openssh/sftp-server\n"
            ),
        )
        .unwrap();
        let mut child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-E", &format!("{d}/sshd.log"), "-f", &format!("{d}/sshd_config")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!("sshd exited early ({status}) on port {port}, attempt {attempt}: retrying");
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() && matches!(child.try_wait(), Ok(None)) {
                let host_key = match rt().block_on(scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(5))) {
                    Ok(k) => k,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                };
                let mut data = VaultData::default();
                let kid = data.add_key(key.clone());
                let sid = data
                    .add_server(NewServer { name: "t".into(), host: "127.0.0.1".into(), port, user: admin.clone(), key_id: kid, tags: vec![], authorized_options: None })
                    .unwrap();
                data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
                let server = data.server(&sid).unwrap().clone();
                return Some(Fx { child, admin, port, dir, server, key, extra_users: Default::default() });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start after 5 attempts");
}

static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn pid() -> u32 {
    std::process::id() % 100000
}

impl Fx {
    fn status(&self) -> ess_ssh::SudoStatus {
        rt().block_on(sudo_status(&self.server, &self.key, &[], Some(SUDO_PW), Timeouts::default())).unwrap()
    }
    fn save(&self, r: &SudoRule) -> ess_ssh::SudoReport {
        rt().block_on(sudo_rule_save(&self.server, &self.key, &[], Some(SUDO_PW), r, Timeouts::default())).unwrap()
    }
    fn delete(&self, id: &str) -> ess_ssh::SudoReport {
        rt().block_on(sudo_rule_delete(&self.server, &self.key, &[], Some(SUDO_PW), id, Timeouts::default())).unwrap()
    }
    fn user(&self, tag: &str) -> String {
        let n = format!("esso{}{tag}", pid());
        sh(&format!("useradd -m -s /bin/bash {n}"));
        self.extra_users.lock().unwrap().push(n.clone());
        n
    }
}

fn rule(id: &str, who: &str, cmds: &[&str]) -> SudoRule {
    SudoRule { id: format!("t{}{id}", pid()), who: who.into(), run_as: "ALL".into(), nopasswd: true, noexec: false, commands: cmds.iter().map(|c| c.to_string()).collect(), note: String::new() }
}

/// Can `user` run `cmd` through sudo without a password right now (the real sudo of this machine answers)?
fn can_run(user: &str, cmd: &str) -> bool {
    Command::new("runuser").args(["-u", user, "--", "sudo", "-n"]).args(cmd.split(' ')).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success()
}

fn rule_path(r: &SudoRule) -> String {
    format!("/etc/sudoers.d/essrule-{}", r.id)
}

#[test]
fn reading_shows_every_file_the_way_it_is_and_changes_nothing() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let bob = fx.user("rd");
    let before = std::fs::read_to_string("/etc/sudoers").unwrap();
    let s = fx.status();
    assert!(matches!(s.admin, Admin::Sudo | Admin::Root), "{:?}", s.admin);
    assert!(s.valid && s.include_ok && s.visudo, "{s:?}");
    assert_eq!(s.login_user, fx.admin);
    let main = s.files.iter().find(|f| f.kind == SudoFileKind::Main).expect("the main file is shown");
    assert!(main.text.contains("includedir"), "{}", main.text);
    assert!(main.entries.iter().any(|e| e.who == "root"), "{:?}", main.entries);
    // the admin of this test gets sudo from a file that is not ours: shown, read-only
    let mine = s.files.iter().find(|f| f.name == format!("ess-test-{}", fx.admin)).expect("the admin's own file is shown");
    assert_eq!(mine.kind, SudoFileKind::Other);
    assert!(mine.rule.is_none() && mine.entries.iter().any(|e| e.who == fx.admin && e.commands == ["ALL"]), "{mine:?}");
    assert!(s.users.contains(&bob) && s.users.contains(&fx.admin), "{:?}", s.users);
    assert_eq!(std::fs::read_to_string("/etc/sudoers").unwrap(), before, "reading changes nothing");
}

#[test]
fn a_rule_really_opens_exactly_what_it_says_and_closing_it_closes_it_again() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let bob = fx.user("rl");
    assert!(!can_run(&bob, "/usr/bin/uptime"), "nothing yet");
    let mut r = rule("a", &bob, &["/usr/bin/uptime"]);
    r.note = "점검 담당".into();
    let rep = fx.save(&r);
    assert_eq!(rep.outcome, ChangeOutcome::Applied, "{rep:?}");
    assert!(rep.effective.contains("/usr/bin/uptime"), "sudo -l says what the account may do now: {}", rep.effective);
    // the file is what we said, and sudo itself agrees
    let path = rule_path(&r);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("# Managed by ESS-RULES") && text.contains("# ESS-NOTE: 점검 담당") && text.contains(&format!("{bob} ALL=(ALL) NOPASSWD: /usr/bin/uptime")), "{text}");
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(&path).unwrap();
    assert_eq!((md.mode() & 0o777, md.uid()), (0o440, 0), "sudo refuses a sudoers file with other modes");
    assert!(can_run(&bob, "/usr/bin/uptime"), "allowed");
    assert!(!can_run(&bob, "/usr/bin/id"), "and only that");
    // it is listed and read back as the same rule
    let s = fx.status();
    let f = s.files.iter().find(|f| f.name == format!("essrule-{}", r.id)).expect("listed");
    assert_eq!(f.kind, SudoFileKind::Rule);
    assert_eq!(f.rule.as_ref(), Some(&r));
    // changing it: the old file is kept, the new one takes over
    let mut r2 = r.clone();
    r2.commands = vec!["/usr/bin/id".into()];
    let rep = fx.save(&r2);
    assert_eq!(rep.outcome, ChangeOutcome::Applied, "{rep:?}");
    assert!(can_run(&bob, "/usr/bin/id") && !can_run(&bob, "/usr/bin/uptime"));
    let kept: Vec<_> = std::fs::read_dir("/var/backups/ess-sudoers").unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&format!("essrule-{}.", r.id))).collect();
    assert_eq!(kept.len(), 1, "the old version is in the backup folder");
    assert!(std::fs::read_to_string(kept[0].path()).unwrap().contains("/usr/bin/uptime"));
    // with a password required it asks (so -n fails), without NOEXEC/with it nothing else changes
    r2.nopasswd = false;
    assert_eq!(fx.save(&r2).outcome, ChangeOutcome::Applied);
    assert!(!can_run(&bob, "/usr/bin/id"), "now asks for a password");
    // closing
    let rep = fx.delete(&r.id);
    assert_eq!(rep.outcome, ChangeOutcome::Applied, "{rep:?}");
    assert!(!Path::new(&path).exists() && !can_run(&bob, "/usr/bin/id"));
    assert!(fx.status().files.iter().all(|f| f.name != format!("essrule-{}", r.id)));
    let again = fx.delete(&r.id);
    assert_eq!(again.outcome, ChangeOutcome::NotApplied);
    assert!(again.detail.contains("없습니다"), "{again:?}");
}

#[test]
fn a_group_rule_is_written_and_works_for_its_members() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let bob = fx.user("gr");
    let grp = format!("essg{}", pid());
    sh(&format!("groupadd {grp} && usermod -aG {grp} {bob}"));
    let r = rule("g", &format!("%{grp}"), &["/usr/bin/uptime"]);
    let rep = fx.save(&r);
    let ok = rep.outcome == ChangeOutcome::Applied;
    let works = can_run(&bob, "/usr/bin/uptime");
    let _ = fx.delete(&r.id);
    let _ = Command::new("groupdel").arg(&grp).status();
    assert!(ok, "{rep:?}");
    assert!(works, "a member of the group may run it");
    assert!(rep.effective.is_empty(), "no per-account listing for a group");
}

#[test]
fn what_the_server_cannot_vouch_for_is_never_touched() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let bob = fx.user("fx");
    // a file with our name that is not ours
    let r = rule("f", &bob, &["/usr/bin/uptime"]);
    std::fs::write(rule_path(&r), "# somebody's own rule\nbob2 ALL=(ALL) ALL\n").unwrap();
    sh(&format!("chmod 440 {}", rule_path(&r)));
    let rep = fx.save(&r);
    assert_eq!(rep.outcome, ChangeOutcome::NotApplied, "{rep:?}");
    assert!(rep.detail.contains("이 앱이 만든 것이 아니라"), "{}", rep.detail);
    assert!(std::fs::read_to_string(rule_path(&r)).unwrap().contains("somebody's own rule"));
    assert_eq!(fx.delete(&r.id).outcome, ChangeOutcome::NotApplied);
    assert!(Path::new(&rule_path(&r)).exists(), "not deleted either");
    std::fs::remove_file(rule_path(&r)).unwrap();

    // a configuration that is already broken is left alone
    let broken = format!("/etc/sudoers.d/zz-essbroken-{}", pid());
    std::fs::write(&broken, "this is not sudoers syntax ((\n").unwrap();
    sh(&format!("chmod 440 {broken}"));
    // sudo 1.8 stops working altogether on such a file: ESS can then only pass sudo's own words on
    if !std::process::Command::new("sudo").args(["-n", "true"]).status().is_ok_and(|s| s.success()) {
        let _ = std::fs::remove_file(&broken);
        return;
    }
    let rep = fx.save(&r);
    let after = Path::new(&rule_path(&r)).exists();
    let st = fx.status();
    let _ = std::fs::remove_file(&broken);
    assert_eq!(rep.outcome, ChangeOutcome::NotApplied, "{rep:?}");
    assert!(rep.detail.contains("이미 올바르지 않아"), "{}", rep.detail);
    assert!(!after, "nothing was written");
    assert!(!st.valid && !st.problem.is_empty(), "the status says so too: {st:?}");
    assert!(fx.status().valid, "and is fine again once the broken file is gone");
}

#[test]
fn a_file_with_the_wrong_mode_is_only_a_hint_not_a_broken_configuration() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    // `visudo -c` exits 1 for this, but the configuration is fine (the real-life case: a leftover 0644 file)
    let loose = format!("/etc/sudoers.d/zz-essbroken-{}", pid());
    std::fs::write(&loose, "# harmless\n").unwrap();
    sh(&format!("chmod 644 {loose}"));
    let st = fx.status();
    assert!(st.valid, "not broken: {}", st.problem);
    assert!(st.problem.is_empty());
    // the note is whatever `visudo -c` says about it: sudo's own visudo warns, sudo-rs's (Ubuntu 25.10+) does not
    let says = std::process::Command::new("visudo").arg("-c").output().map(|o| String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default().contains("bad permissions");
    assert_eq!(st.notes.iter().any(|n| n.contains("bad permissions")), says, "{:?}", st.notes);
    let f = st.files.iter().find(|f| f.path == loose).unwrap();
    assert!(f.ignored.is_empty(), "0644 root:root is still read by sudo: {}", f.ignored);
    // and changing still works, and closing again too
    let r = rule("m", &fx.admin, &["/usr/bin/uptime"]);
    let rep = fx.save(&r);
    let del = fx.delete(&r.id);
    let _ = std::fs::remove_file(&loose);
    assert_eq!(rep.outcome, ChangeOutcome::Applied, "{rep:?}");
    assert_eq!(del.outcome, ChangeOutcome::Applied, "{del:?}");
}

#[test]
fn a_file_sudo_ignores_is_marked_as_dead() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let bob = fx.user("ig");
    let dead = format!("/etc/sudoers.d/zz-essbroken-{}", pid());
    std::fs::write(&dead, format!("{bob} ALL=(ALL) NOPASSWD: /usr/bin/uptime\n")).unwrap();
    sh(&format!("chmod 666 {dead}"));
    let st = fx.status();
    let seen = st.files.iter().find(|f| f.path == dead).map(|f| f.ignored.clone());
    let really = can_run(&bob, "/usr/bin/uptime");
    // owned by somebody else (root group-writable is fine, another owner is not)
    sh(&format!("chmod 440 {dead} && chown {bob} {dead}"));
    let st2 = fx.status();
    let seen2 = st2.files.iter().find(|f| f.path == dead).map(|f| f.ignored.clone());
    let really2 = can_run(&bob, "/usr/bin/uptime");
    let _ = std::fs::remove_file(&dead);
    assert!(!really && seen.as_deref().is_some_and(|r| r.contains("모든 사용자가 고칠 수")), "world-writable: sudo ignores it, we say so: {seen:?} / {really}");
    assert!(!really2 && seen2.as_deref().is_some_and(|r| r.contains("소유자가 root 가 아니라서")), "foreign owner: {seen2:?} / {really2}");
}

#[test]
fn a_rule_that_would_make_a_passwordless_login_ask_for_a_password_is_undone() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    // the login uses sudo WITHOUT a password (like cloud images); the app has no password to give
    let own = format!("/etc/sudoers.d/ess-test-{}", fx.admin);
    let kept = std::fs::read_to_string(&own).unwrap();
    std::fs::write(&own, format!("{} ALL=(ALL) NOPASSWD: ALL\n", fx.admin)).unwrap();
    sh(&format!("chmod 440 {own}"));
    let mut r = rule("w", &fx.admin, &["ALL"]);
    r.nopasswd = false;
    let rep = fx.save(&r);
    let left = Path::new(&rule_path(&r)).exists();
    // the same rule without asking for a password changes nothing for the login: allowed
    let mut ok = rule("x", &fx.admin, &["/usr/bin/uptime"]);
    ok.nopasswd = true;
    let rep_ok = fx.save(&ok);
    let _ = fx.delete(&ok.id);
    std::fs::write(&own, kept).unwrap();
    sh(&format!("chmod 440 {own}"));
    assert_eq!(rep.outcome, ChangeOutcome::RolledBack, "{rep:?}");
    assert!(rep.detail.contains("비밀번호 없이 쓰던 sudo"), "{}", rep.detail);
    assert!(!left, "the rule file is gone again");
    assert_eq!(rep_ok.outcome, ChangeOutcome::Applied, "{rep_ok:?}");
}

#[test]
fn a_change_that_would_cost_the_login_its_sudo_is_undone() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    // the login's sudo comes from a rule of ours; the other source is taken away for the test
    let own = format!("/etc/sudoers.d/ess-test-{}", fx.admin);
    let mut r = rule("l", &fx.admin, &["ALL"]);
    r.nopasswd = false;
    assert_eq!(fx.save(&r).outcome, ChangeOutcome::Applied);
    let saved = std::fs::read_to_string(&own).unwrap();
    std::fs::remove_file(&own).unwrap();
    // one command left over is not sudo enough for the app (SUSE's cloud images give every account such a rule)
    let narrow = format!("/etc/sudoers.d/ess-test-narrow-{}", fx.admin);
    std::fs::write(&narrow, format!("{} ALL=(root) NOPASSWD: /usr/bin/uptime\n", fx.admin)).unwrap();
    sh(&format!("chmod 440 {narrow}"));
    let rep = fx.delete(&r.id);
    std::fs::remove_file(&narrow).unwrap();
    // put the other source back before anything can fail for a different reason
    std::fs::write(&own, &saved).unwrap();
    sh(&format!("chmod 440 {own}"));
    assert_eq!(rep.outcome, ChangeOutcome::RolledBack, "{rep:?}");
    assert!(rep.detail.contains("sudo 를 쓸 수 없게"), "{}", rep.detail);
    assert!(Path::new(&rule_path(&r)).exists(), "the rule file is back");
    assert!(fx.status().valid);
    assert_eq!(fx.delete(&r.id).outcome, ChangeOutcome::Applied, "with the other source back it may go");
}

#[test]
fn without_the_right_sudo_password_nothing_happens() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let r = rule("p", &fx.admin, &["/usr/bin/uptime"]);
    let none = rt().block_on(sudo_rule_save(&fx.server, &fx.key, &[], None, &r, Timeouts::default())).unwrap();
    assert_eq!(none.outcome, ChangeOutcome::NotApplied);
    assert!(none.detail.contains("비밀번호가 필요"), "{}", none.detail);
    let wrong = rt().block_on(sudo_rule_save(&fx.server, &fx.key, &[], Some("not-the-password"), &r, Timeouts::default())).unwrap();
    assert_eq!(wrong.outcome, ChangeOutcome::NotApplied);
    assert!(wrong.detail.contains("맞지 않습니다"), "{}", wrong.detail);
    assert!(!Path::new(&rule_path(&r)).exists());
    let st = rt().block_on(sudo_status(&fx.server, &fx.key, &[], None, Timeouts::default())).unwrap();
    assert!(st.files.is_empty() && !st.message.is_empty(), "{st:?}");
    // a rule that is not allowed is refused before the server is even asked
    let mut bad = r.clone();
    bad.commands = vec!["/bin/ls; reboot".into()];
    assert!(rt().block_on(sudo_rule_save(&fx.server, &fx.key, &[], Some(SUDO_PW), &bad, Timeouts::default())).is_err());
}
