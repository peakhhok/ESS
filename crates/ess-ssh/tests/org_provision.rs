#![cfg(unix)]
//! The organization feature on a real `sshd`: enrol a server (CA + principals through the safe sshd
//! change), create / allow / deny accounts, and log in with a certificate. Needs `/usr/sbin/sshd`,
//! `ssh-keygen` and root; without them every test skips itself.

use ess_core::keys::{generate_key, EphemeralKey};
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{org_access, org_check_login, org_enroll, scan_host_key, AccessOp, ChangeOutcome, OrgPaths, SshdPaths, Timeouts};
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

fn start() -> Option<Fx> {
    let have = Path::new("/usr/sbin/sshd").exists()
        && Command::new("ssh-keygen").arg("-?").output().is_ok()
        && Command::new("id").arg("-u").output().ok()?.stdout == b"0\n";
    if !have {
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
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "Include {d}/sshd_config.d/*.conf\nPort {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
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
                let host_key = rt().block_on(scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(5))).unwrap();
                let mut data = VaultData::default();
                let kid = data.add_key(key.clone());
                let sid = data
                    .add_server(NewServer { name: "t".into(), host: "127.0.0.1".into(), port, user: admin.clone(), key_id: kid, tags: vec![], authorized_options: None })
                    .unwrap();
                data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
                let server = data.server(&sid).unwrap().clone();
                let paths = OrgPaths {
                    ca_pub: format!("{base}/ess_ca.pub"),
                    principals_dir: format!("{base}/auth_principals"),
                    sshd: SshdPaths {
                        conf: format!("{d}/sshd_config"),
                        dropin_dir: format!("{d}/sshd_config.d"),
                        backup_dir: format!("{d}/ess-backup"),
                        sshd_args: format!("-f {d}/sshd_config"),
                        reload_pidfile: format!("{d}/sshd.pid"),
                        restore_after_secs: 8,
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
    let early = rt().block_on(org_access(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()] }], Timeouts::default()));
    assert!(early.is_err(), "a server that is not enrolled refuses account changes");

    // Enrol: CA file + principals dir + sshd directives, through the safe procedure.
    let r = fx.enrol();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    fx.settle();
    let ca_file = std::fs::read_to_string(&fx.paths.ca_pub).unwrap();
    assert!(ca_file.starts_with("# Managed by ESS") && ca_file.contains(fx.ca_public().split(' ').nth(1).unwrap()), "{ca_file}");
    let dropin = std::fs::read_to_string(format!("{}/00-ess.conf", fx.paths.sshd.dropin_dir)).unwrap();
    assert!(dropin.contains("TrustedUserCAKeys") && dropin.contains("AuthorizedPrincipalsFile"), "{dropin}");
    // Repeating is harmless.
    let again = fx.enrol();
    assert_eq!(again.outcome, ChangeOutcome::Applied, "{}", again.detail);
    fx.settle();

    // Allow: the account is created without a password and only the certificate gets in.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()] }]);
    assert!(res[0].ok && res[0].created, "{:?}", res[0]);
    let pr = std::fs::read_to_string(format!("{}/{alice}", fx.paths.principals_dir)).unwrap();
    assert!(pr.lines().any(|l| l == alice), "{pr}");
    let cred = fx.cert_for(&alice, 1, 3600);
    assert_eq!(fx.login(&alice, &cred).unwrap(), alice);
    // A certificate for somebody else's principal does not open this account.
    let other = fx.cert_for("mallory", 2, 3600);
    assert!(fx.login(&alice, &other).is_err());
    // Allowing again changes nothing and does not "create" it twice.
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()] }]);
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
    let res = fx.access(&[AccessOp::Allow { account: alice.clone(), principals: vec![alice.clone()] }]);
    assert!(res[0].ok && !res[0].created);
    assert_eq!(fx.login(&alice, &fx.cert_for(&alice, 3, 3600)).unwrap(), alice);

    // An account that already exists and was not made by ESS is left alone.
    let bob = fx.account("bo");
    sh(&format!("useradd -m -s /bin/bash {bob} && usermod -p '*' {bob}"));
    let res = fx.access(&[AccessOp::Allow { account: bob.clone(), principals: vec![bob.clone()] }]);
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
