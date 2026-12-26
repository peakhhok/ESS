#![cfg(unix)]
//! The organization feature on a real `sshd`: enrol a server (CA + principals through the safe sshd
//! change), create / allow / deny accounts, and log in with a certificate. Needs `/usr/sbin/sshd`,
//! `ssh-keygen` and root; without them every test skips itself.

mod common;
use ess_core::keys::{generate_key, EphemeralKey};
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{org_access, org_check_login, org_enroll, org_leftovers, org_purge, org_unenroll, HomeAction, OrgRole, scan_host_key, AccessOp, ChangeOutcome, OrgPaths, SshdPaths, Timeouts};
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::PrivateKey;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SUDO_PW: &str = "Sudo-pass-1";

struct Fx {
    child: Child,
    admin: String,
    port: u16,
    dir: tempfile::TempDir,
    server: Server,
    key: KeyEntry,
    paths: OrgPaths,
    extra_users: std::sync::Mutex<Vec<String>>,
}

impl Fx {
    fn d(&self) -> String {
        self.dir.path().display().to_string()
    }
    fn ca_public(&self) -> String {
        std::fs::read_to_string(format!("{}/ca.pub", self.d())).unwrap().trim().to_string()
    }
    fn cert_for(&self, principal: &str, serial: u64, valid_secs: u64) -> KeyEntry {
        let eph = EphemeralKey::generate(1_700_000_000).unwrap();
        let ca = PrivateKey::from_openssh(std::fs::read_to_string(format!("{}/ca", self.d())).unwrap()).unwrap();
        let user = russh::keys::PublicKey::from_openssh(eph.public_openssh()).unwrap();
        let mut nonce = [0u8; 32];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut nonce).unwrap();
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut b = Builder::new(nonce.to_vec(), user.key_data().clone(), t - 300, t + valid_secs).unwrap();
        b.serial(serial).unwrap();
        b.key_id(format!("{principal}#{serial}")).unwrap();
        b.cert_type(CertType::User).unwrap();
        b.valid_principal(principal).unwrap();
        for e in ["permit-pty", "permit-port-forwarding"] {
            b.extension(e, "").unwrap();
        }
        eph.with_certificate(&b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap()
    }
    fn login(&self, account: &str, cred: &KeyEntry) -> Result<String, ess_core::Error> {
        rt().block_on(org_check_login(&self.server, account, cred, &[], Timeouts::default()))
    }
    fn access(&self, ops: &[AccessOp]) -> Vec<ess_ssh::AccessResult> {
        rt().block_on(org_access(&self.server, &self.key, &[], Some(SUDO_PW), &self.paths, ops, Timeouts::default())).unwrap()
    }
    fn enrol(&self) -> ess_ssh::ChangeReport {
        rt().block_on(org_enroll(&self.server, &self.key, &[], Some(SUDO_PW), &self.ca_public(), &self.paths, Timeouts::default())).unwrap()
    }
    fn settle(&self) {
        let mut good = 0;
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", self.port)).is_ok() { good += 1 } else { good = 0 }
            if good >= 2 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn account(&self, tag: &str) -> String {
        let n = format!("esso{}{tag}", std::process::id() % 100000);
        self.extra_users.lock().unwrap().push(n.clone());
        n
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for u in self.extra_users.lock().unwrap().iter().chain(std::iter::once(&self.admin)) {
            let _ = Command::new("pkill").args(["-KILL", "-u", u]).output();
            let _ = Command::new("userdel").args(["-f", "-r", u]).output();
            let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-{u}"));
        }
        let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-test-{}", self.admin));
        let base = Path::new(&self.paths.ca_pub).parent().map(|p| p.to_path_buf());
        if let Some(b) = base {
            let _ = std::fs::remove_dir_all(b);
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

/// `/etc/sudoers.d` is shared by every test in this process (and unenrolling removes every file ESS wrote
/// there), so the tests that create or look at those files take turns.
static SUDO_FILES: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    let base = format!("/etc/ssh/ess-test-org-{}-{n}", std::process::id());

    static STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let pen = common::loopback_exemption();
        let inc = common::include_line(&d);
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "{inc}Port {port}\n{pen}ListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.own.pid\n\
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
        // SUSE's sshd removes its pid file on every reload and, under -D, writes none back: the reload reads one of our own
        std::fs::write(format!("{d}/sshd.pid"), child.id().to_string()).unwrap();
        for _ in 0..100 {
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!("sshd exited early ({status}) on port {port}, attempt {attempt}: retrying");
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() && matches!(child.try_wait(), Ok(None)) {
                let host_key = rt().block_on(scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(5))).unwrap();
                let mut data = VaultData::default();
                let kid = data.add_key(key.clone());
                let sid = data
                    .add_server(NewServer { name: "t".into(), host: "127.0.0.1".into(), port, user: admin.clone(), key_id: kid, tags: vec![], authorized_options: None })
                    .unwrap();
                data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
                let server = data.server(&sid).unwrap().clone();
                let paths = OrgPaths {
                    org_label: String::new(),
                    ca_pub: format!("{base}/ess_ca.pub"),
                    principals_dir: format!("{base}/auth_principals"),
                    emergency_dir: format!("{base}/ess-emergency"),
                    sshd: SshdPaths {
                        conf: format!("{d}/sshd_config"),
                        dropin_dir: format!("{d}/sshd_config.d"),
                        backup_dir: format!("{d}/ess-backup"),
                        sshd_args: format!("-f {d}/sshd_config"),
                        reload_pidfile: format!("{d}/sshd.pid"),
                        restore_after_secs: 30,
                    },
                };
                return Some(Fx { child, admin, port, dir, server, key, paths, extra_users: Default::default() });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start after 5 attempts");
}

#[test]
fn enrol_allow_login_deny_and_the_safety_rails() {
    let Some(fx) = start() else { return };
    let alice = fx.account("al");

    // Before enrolment nothing can be allowed: the principals directory does not exist yet.
    let early = rt().block_on(org_access(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }], Timeouts::default()));
    assert!(early.is_err(), "a server that is not enrolled refuses account changes");

    // Enrol: CA file + principals dir + sshd directives, through the safe procedure.
    let r = fx.enrol();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    let ca_file = std::fs::read_to_string(&fx.paths.ca_pub).unwrap();
    assert!(ca_file.starts_with("# Managed by ESS") && ca_file.contains(fx.ca_public().split(' ').nth(1).unwrap()), "{ca_file}");
    let dropin = common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap();
    assert!(dropin.contains("TrustedUserCAKeys") && dropin.contains("AuthorizedPrincipalsFile"), "{dropin}");
    // Repeating is harmless.
    let again = fx.enrol();
    assert_eq!(again.outcome, ChangeOutcome::Applied, "{}", again.detail);
    fx.settle();

    // Allow: the account is created without a password and only the certificate gets in.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && res[0].created, "{:?}", res[0]);
    let pr = std::fs::read_to_string(format!("{}/{alice}", fx.paths.principals_dir)).unwrap();
    assert!(pr.lines().any(|l| l == alice), "{pr}");
    let cred = fx.cert_for(&alice, 1, 3600);
    assert_eq!(fx.login(&alice, &cred).unwrap(), alice);
    // A certificate for somebody else's principal does not open this account.
    let other = fx.cert_for("mallory", 2, 3600);
    assert!(fx.login(&alice, &other).is_err());
    // Allowing again changes nothing and does not "create" it twice.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].created, "{:?}", res[0]);

    // Deny: the certificate stops working at once, and a second deny is a no-op.
    let res = fx.access(&[AccessOp::Deny { account: alice.clone() }]);
    assert!(res[0].ok, "{:?}", res[0]);
    assert!(fx.login(&alice, &cred).is_err(), "revoked");
    assert!(!Path::new(&format!("{}/{alice}", fx.paths.principals_dir)).exists());
    let res = fx.access(&[AccessOp::Deny { account: alice.clone() }]);
    assert!(res[0].ok);
    // The account (and its files) stay; allowing again brings the access back.
    assert!(Path::new(&format!("/home/{alice}")).exists());
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].created);
    assert_eq!(fx.login(&alice, &fx.cert_for(&alice, 3, 3600)).unwrap(), alice);

    // An account that already exists and was not made by ESS is left alone.
    let bob = fx.account("bo");
    sh(&format!("useradd -m -s /bin/bash {bob} && usermod -p '*' {bob}"));
    let res = fx.access(&[AccessOp::Allow { account: bob.clone(), principals: vec![bob.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(!res[0].ok && !res[0].created, "{:?}", res[0]);
    assert!(!Path::new(&format!("{}/{bob}", fx.paths.principals_dir)).exists());
    assert!(fx.login(&bob, &fx.cert_for(&bob, 4, 3600)).is_err());
}

#[test]
fn a_foreign_ca_file_is_not_overwritten() {
    let Some(fx) = start() else { return };
    let dir = Path::new(&fx.paths.ca_pub).parent().unwrap().to_path_buf();
    sh(&format!("mkdir -p {} && echo 'ssh-ed25519 AAAAsomebodyelse' > {}", dir.display(), fx.paths.ca_pub));
    let r = fx.enrol();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{}", r.detail);
    assert!(std::fs::read_to_string(&fx.paths.ca_pub).unwrap().contains("somebodyelse"));
    assert!(!Path::new(&format!("{}/00-ess.conf", fx.paths.sshd.dropin_dir)).exists(), "sshd was not touched");
}

/// Put `key` into the account's own `~/.ssh/authorized_keys`, as a user could do for themselves.
fn plant_key(account: &str, key: &KeyEntry) {
    let home = format!("/home/{account}");
    sh(&format!(
        "mkdir -p {home}/.ssh && chmod 700 {home}/.ssh && cat > {home}/.ssh/authorized_keys <<'EOF2'\n{}\nEOF2\nchmod 600 {home}/.ssh/authorized_keys && chown -R {account}: {home}/.ssh",
        key.public_openssh
    ));
}

fn live_processes(account: &str) -> usize {
    // Not counting zombies (killed, waiting for a parent that does not reap, e.g. PID 1 in a container).
    // Read from /proc: busybox's `ps` has no `-u`.
    let uid = String::from_utf8_lossy(&Command::new("id").args(["-u", account]).output().unwrap().stdout).trim().to_string();
    let owned_and_alive = |status: String| {
        let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.split_whitespace().next()).map(str::to_string);
        !uid.is_empty() && field("Uid:").as_deref() == Some(uid.as_str()) && field("State:").as_deref() != Some("Z")
    };
    std::fs::read_dir("/proc").unwrap().flatten().filter(|e| std::fs::read_to_string(e.path().join("status")).is_ok_and(owned_and_alive)).count()
}

#[test]
fn deny_locks_the_account_so_a_key_the_user_planted_stops_working_and_ends_their_processes() {
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let alice = fx.account("lk");
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && res[0].created, "{:?}", res[0]);

    // While allowed, the user plants an ordinary key of their own (that is their right on their own account).
    let own = generate_key("planted", 1_700_000_000).unwrap();
    plant_key(&alice, &own);
    assert_eq!(fx.login(&alice, &own).unwrap(), alice, "the planted key works while the account is open");
    // ... and has a process running.
    sh(&format!("runuser -u {alice} -- sh -c 'nohup sleep 600 >/dev/null 2>&1 &'"));
    std::thread::sleep(Duration::from_millis(300));
    assert!(live_processes(&alice) >= 1);

    // Deny: the certificate, the planted key and the processes are all gone.
    let res = fx.access(&[AccessOp::Deny { account: alice.clone() }]);
    assert!(res[0].ok, "{:?}", res[0]);
    assert!(fx.login(&alice, &own).is_err(), "a planted authorized_keys key must not work after a revoke");
    assert!(fx.login(&alice, &fx.cert_for(&alice, 9, 3600)).is_err());
    assert_eq!(live_processes(&alice), 0, "its processes are ended");
    let shell = String::from_utf8(Command::new("getent").args(["passwd", &alice]).output().unwrap().stdout).unwrap();
    assert!(shell.trim().ends_with("nologin") || shell.trim().ends_with("false"), "{shell}");

    // Allow opens it all again (the planted key included: the account is the user's again).
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].created, "{:?}", res[0]);
    assert_eq!(fx.login(&alice, &fx.cert_for(&alice, 10, 3600)).unwrap(), alice);
    assert_eq!(fx.login(&alice, &own).unwrap(), alice);
}

#[test]
fn a_forged_ess_label_does_not_make_somebody_elses_account_ours_and_a_half_made_account_is_repaired() {
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    // An account that carries "ESS managed" in its own description field (the owner can set that) is still not ours.
    let bob = fx.account("fg");
    sh(&format!("useradd -m -s /bin/bash -c 'ESS managed' {bob} && usermod -p '*' {bob}"));
    let res = fx.access(&[AccessOp::Allow { account: bob.clone(), principals: vec![bob.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(!res[0].ok, "{:?}", res[0]);
    assert!(fx.login(&bob, &fx.cert_for(&bob, 5, 3600)).is_err());
    let res = fx.access(&[AccessOp::Deny { account: bob.clone() }]);
    assert!(res[0].ok && res[0].message.contains("이미 허용돼 있지 않았습니다"), "{:?}", res[0]);

    // An account ESS made, then damaged (password field "!", expired): allowing again repairs it.
    let carol = fx.account("rp");
    assert!(fx.access(&[AccessOp::Allow { account: carol.clone(), principals: vec![carol.clone()], sudo: false, role: OrgRole::Member }])[0].created);
    sh(&format!("usermod -p '!' -e 1 {carol}"));
    assert!(fx.login(&carol, &fx.cert_for(&carol, 6, 3600)).is_err(), "expired account cannot log in");
    let res = fx.access(&[AccessOp::Allow { account: carol.clone(), principals: vec![carol.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].created, "{:?}", res[0]);
    assert_eq!(fx.login(&carol, &fx.cert_for(&carol, 7, 3600)).unwrap(), carol);
}

#[test]
fn the_scan_reports_what_is_really_installed_even_if_the_host_lost_track() {
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let scan = |fx: &Fx| rt().block_on(ess_ssh::org_scan(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, Timeouts::default())).unwrap().access;
    assert!(scan(&fx).is_empty());
    let alice = fx.account("sc");
    fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert_eq!(scan(&fx), vec![alice.clone()]);
    // A principals file that somebody else wrote is not ours and is not listed.
    sh(&format!("printf 'mallory\\n' > {}/stranger", fx.paths.principals_dir));
    assert_eq!(scan(&fx), vec![alice.clone()]);
    fx.access(&[AccessOp::Deny { account: alice.clone() }]);
    assert!(scan(&fx).is_empty());
    // Before enrolment there is nothing to scan.
    let fx2 = start().unwrap();
    assert!(rt().block_on(ess_ssh::org_scan(&fx2.server, &fx2.key, &[], Some(SUDO_PW), &fx2.paths, Timeouts::default())).is_err());
}

#[test]
fn a_server_that_already_trusts_another_ca_is_left_alone() {
    let Some(fx) = start() else { return };
    let d = fx.d();
    // somebody else's setup, in the main config
    let mut conf = std::fs::read_to_string(format!("{d}/sshd_config")).unwrap();
    conf.push_str("TrustedUserCAKeys /etc/ssh/company_ca.pub\n");
    std::fs::write(format!("{d}/sshd_config"), conf).unwrap();
    std::fs::write("/etc/ssh/company_ca.pub", "# not ours\n").unwrap();
    let r = fx.enrol();
    let _ = std::fs::remove_file("/etc/ssh/company_ca.pub");
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{}", r.detail);
    assert!(r.detail.contains("company_ca.pub"), "{}", r.detail);
    assert!(!Path::new(&format!("{}/00-ess.conf", fx.paths.sshd.dropin_dir)).exists(), "sshd was not touched");
    assert!(!Path::new(&fx.paths.ca_pub).exists(), "no file was written either");
}

#[test]
fn an_old_unconfirmed_change_whose_timer_died_does_not_block_the_server_for_ever() {
    let Some(fx) = start() else { return };
    let r = fx.enrol();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    // As after a reboot that killed the server-side timer: the marker is still there, and old.
    let b = &fx.paths.sshd.backup_dir;
    // (set from Rust: busybox's touch has no relative dates)
    std::fs::File::options().append(true).create(true).open(format!("{b}/pending")).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(1800)).unwrap();
    let again = fx.enrol();
    assert_eq!(again.outcome, ChangeOutcome::Applied, "{}", again.detail);
    fx.settle();
    assert!(!Path::new(&format!("{b}/pending")).exists());
    // a fresh marker still blocks (a change really is in progress)
    sh(&format!("touch {b}/pending"));
    let blocked = fx.enrol();
    assert_eq!(blocked.outcome, ChangeOutcome::NotApplied, "{}", blocked.detail);
    sh(&format!("rm -f {b}/pending"));
}

#[test]
fn unenrolling_stops_the_trust_and_removes_only_our_files() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let alice = fx.account("un");
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    assert!(fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }])[0].ok);
    let cred = fx.cert_for(&alice, 1, 3600);
    assert_eq!(fx.login(&alice, &cred).unwrap(), alice);
    // some other directive of ours in the same drop-in must survive
    let f = format!("{}/00-ess.conf", fx.paths.sshd.dropin_dir);
    let f = if Path::new(&f).exists() { f } else { fx.paths.sshd.conf.clone() };
    sh(&format!("printf 'MaxAuthTries 4\\n' >> {f}"));
    assert!(fx.access(&[AccessOp::Deny { account: alice.clone() }])[0].ok);
    let r = rt().block_on(org_unenroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, Timeouts::default())).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    let dropin = common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap();
    assert!(!dropin.contains("TrustedUserCAKeys") && !dropin.contains("AuthorizedPrincipalsFile"), "{dropin}");
    let kept = std::fs::read_to_string(&f).unwrap();
    assert!(kept.contains("MaxAuthTries 4"), "{kept}");
    assert!(!Path::new(&fx.paths.ca_pub).exists());
    // no principals file is left; only the marker of the account that still exists (it is locked, not deleted)
    let left: Vec<String> = std::fs::read_dir(&fx.paths.principals_dir).map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    assert_eq!(left, vec![".ess-managed".to_string()], "{left:?}");
    assert!(Path::new(&format!("{}/.ess-managed/{alice}", fx.paths.principals_dir)).exists(), "the account is still ours");
    assert!(fx.login(&alice, &fx.cert_for(&alice, 2, 3600)).is_err(), "the CA is not trusted any more");
    // the admin login still works and the server can be enrolled again, and the account made before is still recognised as ours
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let again = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(again[0].ok && !again[0].created, "{:?}", again[0]);
}

#[test]
fn a_server_with_its_own_allowusers_still_lets_the_organizations_accounts_in_and_unenrolling_takes_the_block_out() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    // (a group left behind by another test is not ours to remove: start without one, as on a fresh server)
    sh("groupdel ess-members 2>/dev/null; true");
    // The server only lets its own admin in (and its AllowGroups would shut everybody else out as well).
    let main = format!("{}/sshd_config", fx.d());
    // (SLES 12/15 put a new account into the shared group `users`, not into a group of its own name)
    sh(&format!("(getent group {a} >/dev/null || groupadd {a}) && usermod -g {a} {a}", a = fx.admin));
    sh(&format!("printf 'AllowUsers {}\\nAllowGroups {}\\n' >> {main}", fx.admin, fx.admin));
    sh(&format!("kill -HUP $(cat {}/sshd.pid)", fx.d()));
    fx.settle();
    let alice = fx.account("au");
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let dropin = common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap();
    assert!(dropin.contains("# ESS-ORG-BEGIN") && dropin.contains("Match Group ess-members") && dropin.contains("# ESS-ORG-END"), "{dropin}");
    // every later line of ours goes above the block, never into its Match
    assert!(dropin.find("TrustedUserCAKeys").unwrap() < dropin.find("# ESS-ORG-BEGIN").unwrap(), "{dropin}");
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].message.contains("그룹"), "{:?}", res[0]);
    assert_eq!(fx.login(&alice, &fx.cert_for(&alice, 1, 3600)).unwrap(), alice, "the Match Group block lets the account through the server's own lists");
    // somebody who is not in the group is still shut out by the server's lists
    let carol = fx.account("ca");
    sh(&format!("useradd -m -s /bin/bash {carol} && usermod -p '*' {carol} && mkdir -p {}", fx.paths.principals_dir));
    sh(&format!("echo {carol} > {}/{carol}", fx.paths.principals_dir));
    assert!(fx.login(&carol, &fx.cert_for(&carol, 2, 3600)).is_err(), "not in the group: the server's AllowUsers still applies");
    sh(&format!("rm -f {}/{carol}", fx.paths.principals_dir));
    // a repeat keeps exactly one block, and a later settings change does not end up inside its Match
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let dropin = common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap();
    assert_eq!(dropin.matches("# ESS-ORG-BEGIN").count(), 1, "{dropin}");
    // taking access away removes the account from the group; unenrolling removes the block and the group
    assert!(fx.access(&[AccessOp::Deny { account: alice.clone() }])[0].ok);
    assert!(!Command::new("id").args(["-Gn", &alice]).output().unwrap().stdout.windows(11).any(|w| w == b"ess-members"), "left the group");
    let r = rt().block_on(org_unenroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, Timeouts::default())).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    let dropin = common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap_or_default();
    assert!(!dropin.contains("ESS-ORG") && !dropin.contains("Match"), "{dropin}");
    // (other tests share this machine's group list and may make the group again at any moment: what must hold is that
    // the marker of the group ESS made here is gone with it)
    assert!(!Path::new(&format!("{}/.ess-managed/.group", fx.paths.principals_dir)).exists(), "the group marker is gone");
}

#[test]
fn a_server_that_trusts_another_ess_organization_is_not_taken_over() {
    let Some(fx) = start() else { return };
    let dir = Path::new(&fx.paths.ca_pub).parent().unwrap().to_path_buf();
    let other = format!("{}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIotherorgotherorgotherorgotherorgotherorgotherorg other-org\n", ess_ssh::CA_FILE_MARK);
    sh(&format!("mkdir -p {}", dir.display()));
    std::fs::write(&fx.paths.ca_pub, other).unwrap();
    let before = std::fs::read_to_string(&fx.paths.ca_pub).unwrap();
    assert!(before.contains("other-org"), "{before}");
    let r = fx.enrol();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{}", r.detail);
    assert!(r.detail.contains("다른 조직"), "{}", r.detail);
    assert_eq!(std::fs::read_to_string(&fx.paths.ca_pub).unwrap(), before, "the other organization's CA is untouched");
    assert!(!Path::new(&format!("{}/00-ess.conf", fx.paths.sshd.dropin_dir)).exists(), "sshd was not touched");
}

#[test]
fn what_a_removed_member_left_is_found_and_only_ess_made_accounts_are_deleted() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let gone = fx.account("pg");
    let foreign = fx.account("pf");
    let res = fx.access(&[AccessOp::Allow { account: gone.clone(), principals: vec![gone.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && res[0].created, "{:?}", res[0]);
    // an account somebody else made with the same kind of name: ESS never touches it
    sh(&format!("useradd -m -s /bin/bash {foreign}"));
    let ask = vec![gone.clone(), foreign.clone(), "nobodyhere".to_string()];
    let left = rt().block_on(org_leftovers(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &ask, Timeouts::default())).unwrap();
    assert_eq!(left, vec![gone.clone(), foreign.clone()], "a name that is in use is reported, made by ESS or not");

    // the home folder has something in it; archive first, then the account and its folder are gone
    sh(&format!("echo precious > /home/{gone}/note.txt && chown {gone}: /home/{gone}/note.txt"));
    let purge = |names: Vec<String>, home| rt().block_on(org_purge(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &names, home, Timeouts::default())).unwrap();
    let r = purge(vec![foreign.clone()], HomeAction::Remove);
    assert!(!r[0].ok && r[0].message.contains("만든 것이 아니라"), "an account that exists but is not ours is not 'clean': {:?}", r[0]);
    assert!(Command::new("id").args(["-u", &foreign]).output().unwrap().status.success(), "the foreign account is still there");
    let r = purge(vec![gone.clone()], HomeAction::Archive);
    assert!(r[0].ok && r[0].message.contains("보관"), "{:?}", r[0]);
    assert!(!Command::new("id").args(["-u", &gone]).output().unwrap().status.success(), "the account is gone");
    assert!(!Path::new(&format!("/home/{gone}")).exists(), "the home folder is gone after the archive");
    let archive = std::fs::read_dir("/var/backups").unwrap().filter_map(|e| e.ok()).find(|e| e.file_name().to_string_lossy().starts_with(&format!("ess-home-{gone}-")));
    let archive = archive.expect("an archive was made");
    let listing = String::from_utf8(Command::new("tar").arg("tzf").arg(archive.path()).output().unwrap().stdout).unwrap();
    assert!(listing.contains("note.txt"), "{listing}");
    let _ = std::fs::remove_file(archive.path());
    let left = rt().block_on(org_leftovers(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &ask, Timeouts::default())).unwrap();
    assert_eq!(left, vec![foreign.clone()], "only the account that is not ours is still there");
    // the account ESS logs in with can never be purged, even if it is on the list
    let r = purge(vec![fx.server.user.clone()], HomeAction::Remove);
    assert!(!r[0].ok && r[0].message.contains("만든 것이 아니라"), "not an ESS-made account: {:?}", r[0]);
    let r = purge(vec!["nobodyhere".to_string()], HomeAction::Remove);
    assert!(r[0].ok && r[0].message.contains("없습니다"), "{:?}", r[0]);
}

#[test]
fn sudo_is_given_only_when_asked_checked_before_use_and_taken_back_with_the_access() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let scan = |fx: &Fx| rt().block_on(ess_ssh::org_scan(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, Timeouts::default())).unwrap();
    let can_sudo = |a: &str| Command::new("runuser").args(["-u", a, "--", "sudo", "-n", "id", "-u"]).output().map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false);
    let alice = fx.account("su");
    let file = format!("/etc/sudoers.d/ess-{alice}");

    // No sudo unless it is asked for.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].sudo, "{:?}", res[0]);
    assert!(!Path::new(&file).exists() && !can_sudo(&alice));

    // Asked for: a checked file, 0440, and it works without a password (the account has none).
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: true, role: OrgRole::Member }]);
    assert!(res[0].ok && res[0].sudo, "{:?}", res[0]);
    let body = std::fs::read_to_string(&file).unwrap();
    assert!(body.starts_with("# Managed by ESS") && body.contains(&format!("{alice} ALL=(ALL) NOPASSWD: ALL")), "{body}");
    assert!(can_sudo(&alice), "sudo works");
    let sc = scan(&fx);
    assert_eq!(sc.access, vec![alice.clone()]);
    assert_eq!(sc.sudo, vec![alice.clone()]);

    // Allowed again without sudo: the sudo file goes, the access stays.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member }]);
    assert!(res[0].ok && !res[0].sudo, "{:?}", res[0]);
    assert!(!Path::new(&file).exists() && !can_sudo(&alice));
    assert!(scan(&fx).sudo.is_empty());

    // A file with that name that is not ours is not overwritten (and the failure is reported).
    std::fs::write(&file, "# mine\n").unwrap();
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: true, role: OrgRole::Member }]);
    assert!(!res[0].ok && !res[0].sudo, "{:?}", res[0]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "# mine\n");
    assert!(scan(&fx).sudo.is_empty(), "not ours: not listed");
    std::fs::remove_file(&file).unwrap();

    // Revoking takes the sudo away with everything else.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: true, role: OrgRole::Member }]);
    assert!(res[0].ok && res[0].sudo);
    let res = fx.access(&[AccessOp::Deny { account: alice.clone() }]);
    assert!(res[0].ok, "{:?}", res[0]);
    assert!(!Path::new(&file).exists() && !can_sudo(&alice));

    // Deleting a removed member's account takes the sudo file with it.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: true, role: OrgRole::Member }]);
    assert!(res[0].sudo);
    let r = rt().block_on(ess_ssh::org_purge(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, std::slice::from_ref(&alice), ess_ssh::HomeAction::Remove, Timeouts::default())).unwrap();
    assert!(r[0].ok, "{:?}", r[0]);
    assert!(!Path::new(&file).exists());

    // Unenrolling removes a sudo file ESS left behind.
    let carol = fx.account("sv");
    let res = fx.access(&[AccessOp::Allow { account: carol.clone(), principals: vec![carol.clone()], sudo: true, role: OrgRole::Member }]);
    assert!(res[0].sudo);
    let r = rt().block_on(ess_ssh::org_unenroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, Timeouts::default())).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    assert!(!Path::new(&format!("/etc/sudoers.d/ess-{carol}")).exists());
}

#[test]
fn the_organizations_own_account_works_as_root_with_a_certificate_and_no_password_and_goes_away_cleanly() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    let admin = fx.account("oa");
    // made once with the vault's account (it needs the sudo password), passwordless sudo, certificate login only
    let res = fx.access(&[AccessOp::Allow { account: admin.clone(), principals: vec![admin.clone()], sudo: true, role: OrgRole::Member }]);
    assert!(res[0].ok && res[0].sudo, "{:?}", res[0]);
    // from then on: a short certificate is all it needs, and it can act as root without any password
    let cred = fx.cert_for(&admin, 21, 300);
    let mut as_admin = fx.server.clone();
    as_admin.user = admin.clone();
    let sc = rt().block_on(ess_ssh::org_scan(&as_admin, &cred, &[], None, &fx.paths, Timeouts::default())).expect("the account can read the server's state as root");
    assert!(sc.access.contains(&admin) && sc.sudo.contains(&admin));
    // it can also change access (here: give and take back another account) with no password
    let other = fx.account("ob");
    let res = rt().block_on(ess_ssh::org_access(&as_admin, &cred, &[], None, &fx.paths, &[AccessOp::Allow { account: other.clone(), principals: vec![other.clone()], sudo: false, role: OrgRole::Member }], Timeouts::default())).unwrap();
    assert!(res[0].ok, "{:?}", res[0]);
    // a certificate for another principal does not get into it
    assert!(rt().block_on(ess_ssh::org_scan(&as_admin, &fx.cert_for("mallory", 22, 300), &[], None, &fx.paths, Timeouts::default())).is_err());
    // the vault's account removes it again (an account cannot delete itself while logged in as itself)
    let r = rt().block_on(ess_ssh::org_purge(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, std::slice::from_ref(&admin), ess_ssh::HomeAction::Remove, Timeouts::default())).unwrap();
    assert!(r[0].ok, "{:?}", r[0]);
    assert!(!Path::new(&format!("/etc/sudoers.d/ess-{admin}")).exists());
    assert!(rt().block_on(ess_ssh::org_scan(&as_admin, &fx.cert_for(&admin, 23, 300), &[], None, &fx.paths, Timeouts::default())).is_err(), "no account any more");
}

#[test]
fn a_locked_server_lets_only_the_organizations_certificates_and_the_emergency_key_in() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    assert_eq!(fx.enrol().outcome, ChangeOutcome::Applied);
    fx.settle();
    // the organization's own account (sudo without a password) and an ordinary member
    let adm = fx.account("lkadm");
    let alice = fx.account("lkal");
    let res = fx.access(&[
        AccessOp::Allow { account: adm.clone(), principals: vec![adm.clone()], sudo: true, role: OrgRole::Member },
        AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()], sudo: false, role: OrgRole::Member },
    ]);
    assert!(res.iter().all(|r| r.ok), "{res:?}");
    let mut as_adm = fx.server.clone();
    as_adm.user = adm.clone();
    let t = Timeouts::default();

    // no emergency key on the server yet: refused before anything is changed
    let early = rt().block_on(ess_ssh::org_lock(&as_adm, &fx.cert_for(&adm, 10, 600), &[], &fx.paths, t)).unwrap();
    assert_eq!(early.outcome, ChangeOutcome::NotApplied, "{}", early.detail);
    assert!(!common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap().contains("ESS-LOCK"), "nothing written without the way back in");

    // the emergency key: a plain key pair, its public half in a root-owned file for the administration account only
    let em = generate_key("emergency", 1_700_000_000).unwrap();
    rt().block_on(ess_ssh::org_emergency_install(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &adm, &em.public_openssh, t)).unwrap();
    let efile = format!("{}/{adm}", fx.paths.emergency_dir);
    let text = std::fs::read_to_string(&efile).unwrap();
    assert!(text.starts_with(ess_ssh::EMERGENCY_FILE_MARK) && text.contains("ssh-ed25519"), "{text}");
    // an account ESS did not make gets no emergency file
    assert!(rt().block_on(ess_ssh::org_emergency_install(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &fx.admin, &em.public_openssh, t)).is_err());

    // before the lock: the vault's own key logs in
    assert_eq!(fx.login(&fx.admin, &fx.key).unwrap(), fx.admin);

    let r = rt().block_on(ess_ssh::org_lock(&as_adm, &fx.cert_for(&adm, 11, 600), &[], &fx.paths, t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    let dropin = common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap();
    let lines: Vec<&str> = dropin.lines().collect();
    assert!(lines[1] == "# ESS-LOCK-BEGIN" && dropin.contains("# ESS-LOCK-END"), "the lock is the first thing sshd reads:\n{dropin}");
    assert!(dropin.contains(&format!("AuthorizedKeysFile {}/%u", fx.paths.emergency_dir)), "{dropin}");
    assert!(dropin.find("# ESS-LOCK-END").unwrap() < dropin.find("TrustedUserCAKeys").unwrap(), "{dropin}");

    // locked: the vault's key and every other key-file login are gone ...
    assert!(fx.login(&fx.admin, &fx.key).is_err(), "the server's own account with its authorized_keys key is shut out");
    let other = fx.account("lkot");
    sh(&format!("useradd -m -s /bin/bash {other} && usermod -p '*' {other}"));
    let ok = fx.key.public_openssh.clone();
    sh(&format!("mkdir -p /home/{other}/.ssh && echo '{ok}' > /home/{other}/.ssh/authorized_keys && chmod 700 /home/{other}/.ssh && chmod 600 /home/{other}/.ssh/authorized_keys && chown -R {other}: /home/{other}/.ssh"));
    assert!(fx.login(&other, &fx.key).is_err(), "a key in somebody's own authorized_keys no longer counts");
    // ... the organization's certificates still get in ...
    assert_eq!(fx.login(&alice, &fx.cert_for(&alice, 12, 600)).unwrap(), alice);
    assert_eq!(fx.login(&adm, &fx.cert_for(&adm, 13, 600)).unwrap(), adm);
    // ... and so does the emergency key, but only for the administration account
    assert_eq!(fx.login(&adm, &em).unwrap(), adm, "the emergency key works on the locked server");
    assert!(fx.login(&alice, &em).is_err(), "the emergency key is for the administration account only");

    // what the server says about itself
    let scan = rt().block_on(ess_ssh::org_scan(&as_adm, &fx.cert_for(&adm, 14, 600), &[], None, &fx.paths, t)).unwrap();
    assert!(scan.locked && scan.access.contains(&alice), "{scan:?}");
    // locking again changes nothing and is not an error
    let again = rt().block_on(ess_ssh::org_lock(&as_adm, &fx.cert_for(&adm, 15, 600), &[], &fx.paths, t)).unwrap();
    assert_eq!(again.outcome, ChangeOutcome::Applied, "{}", again.detail);
    fx.settle();
    assert_eq!(common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap().matches("# ESS-LOCK-BEGIN").count(), 1, "one block, however often it is set");

    // unlocking brings the old way back; the emergency file stays for the next lock
    let un = rt().block_on(ess_ssh::org_unlock(&as_adm, &fx.cert_for(&adm, 16, 600), &[], &fx.paths, t)).unwrap();
    assert_eq!(un.outcome, ChangeOutcome::Applied, "{}", un.detail);
    fx.settle();
    assert!(!common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).unwrap().contains("ESS-LOCK"));
    assert_eq!(fx.login(&fx.admin, &fx.key).unwrap(), fx.admin, "the vault's key logs in again");
    assert!(Path::new(&efile).exists());

    // locked once more; to leave the organization the app unlocks first (the vault's key cannot get in while locked)
    let r = rt().block_on(ess_ssh::org_lock(&as_adm, &fx.cert_for(&adm, 17, 600), &[], &fx.paths, t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    assert!(fx.login(&fx.admin, &fx.key).is_err());
    let un = rt().block_on(ess_ssh::org_unlock(&as_adm, &fx.cert_for(&adm, 18, 600), &[], &fx.paths, t)).unwrap();
    assert_eq!(un.outcome, ChangeOutcome::Applied, "{}", un.detail);
    fx.settle();
    let _ = rt().block_on(org_access(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &[AccessOp::Deny { account: alice.clone() }, AccessOp::Deny { account: adm.clone() }], t));
    let gone = rt().block_on(org_unenroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, t)).unwrap();
    assert_eq!(gone.outcome, ChangeOutcome::Applied, "{}", gone.detail);
    assert!(!Path::new(&fx.paths.emergency_dir).exists(), "the emergency key files go with the organization");
    assert!(!common::ess_written(&fx.paths.sshd.conf, &fx.paths.sshd.dropin_dir).map(|d| d.contains("ESS-LOCK")).unwrap_or(false));
}

fn groups_of(account: &str) -> Vec<String> {
    let o = Command::new("id").args(["-Gn", account]).output().unwrap();
    String::from_utf8_lossy(&o.stdout).split_whitespace().map(str::to_string).collect()
}

#[test]
fn roles_are_only_labels_a_foreign_group_is_never_filled_and_unenrolling_takes_the_labels_away() {
    let _turn = SUDO_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    sh("groupdel ess-root 2>/dev/null; groupdel ess-admins 2>/dev/null; true");
    let mut paths = fx.paths.clone();
    paths.org_label = "Acme '조직' $(reboot); (본사)".into();
    let enrol = |p: &OrgPaths| rt().block_on(org_enroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.ca_public(), p, Timeouts::default())).unwrap();
    let access = |ops: &[AccessOp]| rt().block_on(org_access(&fx.server, &fx.key, &[], Some(SUDO_PW), &paths, ops, Timeouts::default())).unwrap();
    let allow = |a: &str, role: OrgRole| AccessOp::Allow { account: a.to_string(), principals: vec![a.to_string()], sudo: false, role };
    let (root, adm, bob) = (fx.account("rt"), fx.account("ad"), fx.account("mb"));

    // A group of that name somebody else made is never filled: the account still gets in, with a hint in the message.
    sh("groupadd ess-admins");
    assert_eq!(enrol(&paths).outcome, ChangeOutcome::Applied);
    fx.settle();
    let label = format!("{}/.ess-org", fx.paths.principals_dir);
    assert_eq!(std::fs::read_to_string(&label).unwrap().trim(), "Acme 조직 (reboot) (본사)", "the name is cleaned to harmless characters");
    let r = access(&[allow(&adm, OrgRole::Admin)]);
    assert!(r[0].ok && r[0].message.contains("역할 표시"), "{:?}", r[0]);
    assert!(!groups_of(&adm).contains(&"ess-admins".to_string()), "a group ESS did not make is not touched");
    assert!(fx.login(&adm, &fx.cert_for(&adm, 1, 3600)).is_ok(), "the login never depends on the label");
    assert!(access(&[AccessOp::Deny { account: adm.clone() }])[0].ok);
    sh("groupdel ess-admins");

    // The three roles.
    let r = access(&[allow(&root, OrgRole::Root), allow(&adm, OrgRole::Admin), allow(&bob, OrgRole::Member)]);
    assert!(r.iter().all(|x| x.ok && !x.message.contains("역할 표시")), "{r:?}");
    let (g_root, g_adm, g_bob) = (groups_of(&root), groups_of(&adm), groups_of(&bob));
    assert!(g_root.contains(&"ess-root".to_string()) && !g_root.contains(&"ess-admins".to_string()), "{g_root:?}");
    assert!(g_adm.contains(&"ess-admins".to_string()) && !g_adm.contains(&"ess-root".to_string()), "{g_adm:?}");
    assert!(!g_bob.iter().any(|g| g == "ess-root" || g == "ess-admins"), "{g_bob:?}");
    for g in [&g_root, &g_adm, &g_bob] {
        assert!(g.contains(&"ess-members".to_string()), "everybody stays in the members group: {g:?}");
    }
    // the roles do not change what an account may do
    assert!(fx.login(&bob, &fx.cert_for(&bob, 2, 3600)).is_ok());
    // the scan reads them back, and the name
    let scan = rt().block_on(ess_ssh::org_scan(&fx.server, &fx.key, &[], Some(SUDO_PW), &paths, Timeouts::default())).unwrap();
    assert!(scan.roles.contains(&(root.clone(), OrgRole::Root)) && scan.roles.contains(&(adm.clone(), OrgRole::Admin)), "{:?}", scan.roles);
    assert!(!scan.roles.iter().any(|(a, _)| *a == bob));
    assert_eq!(scan.label, "Acme 조직 (reboot) (본사)");

    // A role that changes moves the account between the labels; a repeat changes nothing.
    assert!(access(&[allow(&adm, OrgRole::Member)])[0].ok);
    assert!(!groups_of(&adm).contains(&"ess-admins".to_string()));
    assert!(access(&[allow(&bob, OrgRole::Admin)])[0].ok);
    assert!(groups_of(&bob).contains(&"ess-admins".to_string()));
    assert!(access(&[allow(&bob, OrgRole::Root)])[0].ok);
    let g = groups_of(&bob);
    assert!(g.contains(&"ess-root".to_string()) && !g.contains(&"ess-admins".to_string()), "{g:?}");
    assert!(access(&[allow(&bob, OrgRole::Root)])[0].ok);

    // Taking the access away takes the labels away too.
    assert!(access(&[AccessOp::Deny { account: bob.clone() }])[0].ok);
    assert!(!groups_of(&bob).iter().any(|g| g == "ess-root" || g == "ess-admins" || g == "ess-members"), "{:?}", groups_of(&bob));

    // Unenrolling removes the groups ESS made, their markers and the name file.
    let r = rt().block_on(org_unenroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &paths, Timeouts::default())).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    let base = &fx.paths.principals_dir;
    assert!(!Path::new(&format!("{base}/.ess-org")).exists() && !Path::new(&format!("{base}/.ess-managed/.group-ess-root")).exists() && !Path::new(&format!("{base}/.ess-managed/.group-ess-admins")).exists());
    for g in ["ess-root", "ess-admins"] {
        assert!(!Command::new("getent").args(["group", g]).output().unwrap().status.success(), "{g} is gone");
    }
}
