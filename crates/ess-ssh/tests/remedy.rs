#![cfg(unix)]
//! The one-click fixes of the security report on a real `sshd`: they change things, check that a
//! new login still works, and put everything back when it does not. Needs `/usr/sbin/sshd`,
//! `ssh-keygen` and root; without them every test skips itself.

mod common;
use ess_core::keys::generate_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{fix_apply, scan_host_key, ChangeOutcome, Timeouts};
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

impl Fx {
    fn fix(&self, kind: &str, args: &[&str]) -> ess_ssh::ChangeReport {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        rt().block_on(fix_apply(&self.server, &self.key, &[], Some(SUDO_PW), kind, &args, Timeouts::default())).unwrap()
    }
    fn try_fix(&self, kind: &str, args: &[&str]) -> ess_core::Result<ess_ssh::ChangeReport> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        rt().block_on(fix_apply(&self.server, &self.key, &[], Some(SUDO_PW), kind, &args, Timeouts::default()))
    }
    fn mode(&self, path: &str) -> String {
        let o = Command::new("stat").args(["-c", "%a", path]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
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
                 PasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes no\nLogLevel ERROR\n\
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



#[test]
fn loose_permissions_are_tightened_and_a_new_login_is_checked() {
    let Some(fx) = start() else { return };
    let home = format!("/home/{}", fx.admin);
    sh(&format!("chmod 775 {home}"));
    let r = fx.fix("chmod", &[&format!("~{}:go-w", fx.admin)]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    assert!(r.detail.contains("775 → 755") && r.detail.contains("새로 접속"), "{}", r.detail);
    assert_eq!(fx.mode(&home), "755");
    // the same fix again has nothing left to do
    let again = fx.fix("chmod", &[&format!("~{}:go-w", fx.admin)]);
    assert_eq!(again.outcome, ChangeOutcome::NotApplied, "{}", again.detail);
}

#[test]
fn a_fix_that_locks_the_login_out_is_taken_back() {
    let Some(fx) = start() else { return };
    let ssh = format!("/home/{}/.ssh", fx.admin);
    // taking the owner's own access to ~/.ssh away makes sshd unable to read authorized_keys
    let r = fx.fix("chmod", &[&format!("~{}/.ssh:u-rwx", fx.admin)]);
    assert_eq!(r.outcome, ChangeOutcome::RolledBack, "{}", r.detail);
    assert_eq!(fx.mode(&ssh), "700", "the old permissions are back");
    // and the account still gets in
    let again = fx.fix("chmod", &[&format!("~{}:go-w", fx.admin)]);
    assert!(matches!(again.outcome, ChangeOutcome::Applied | ChangeOutcome::NotApplied), "{}", again.detail);
}

#[test]
fn only_checked_arguments_reach_the_server() {
    let Some(fx) = start() else { return };
    let marker = format!("/tmp/ess-remedy-{}", std::process::id());
    for (kind, args) in [
        ("chmod", vec![format!("/etc/passwd:o+w; touch {marker}")]),
        ("chmod", vec!["/etc/passwd:o+w".to_string()]),
        ("chmod", vec!["/tmp/x:o-w".to_string()]),
        ("chmod", vec![]),
        ("sshd", vec!["UsePAM=no".to_string()]),
        ("sshd", vec!["StrictModes=yes; touch /tmp/x".to_string()]),
        ("sshd", vec![format!("Ciphers=aes256-ctr; touch {marker}")]),
        ("sshd", vec!["Ciphers=".to_string()]),
        ("sshd", vec!["MACs=hmac-sha2-256,$(id)".to_string()]),
        ("rm-rf", vec![]),
    ] {
        let a: Vec<String> = args.clone();
        let r = rt().block_on(fix_apply(&fx.server, &fx.key, &[], Some(SUDO_PW), kind, &a, Timeouts::default()));
        assert!(r.is_err(), "{kind} {args:?} must be refused");
    }
    assert!(!Path::new(&marker).exists());
    assert_ne!(fx.mode("/etc/passwd").chars().last(), Some('6'), "passwd untouched");
}

#[test]
fn the_idle_timeout_and_at_files_are_new_files_only_and_can_be_taken_away_again() {
    let Some(fx) = start() else { return };
    // (the files live in the real /etc of the test machine: remove them first and afterwards)
    let _ = std::fs::remove_file("/etc/profile.d/ess-timeout.sh");
    let _ = std::fs::remove_file("/etc/at.allow");
    std::fs::create_dir_all("/etc/profile.d").unwrap();
    let r = fx.fix("tmout", &[]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    let t = std::fs::read_to_string("/etc/profile.d/ess-timeout.sh").unwrap();
    assert!(t.contains("TMOUT=600") && t.contains("readonly TMOUT"), "{t}");
    assert_eq!(fx.mode("/etc/profile.d/ess-timeout.sh"), "644");
    // the second time the file is there: it is not touched
    let again = fx.fix("tmout", &[]);
    assert_eq!(again.outcome, ChangeOutcome::NotApplied, "{}", again.detail);
    std::fs::write("/etc/profile.d/ess-timeout.sh", "# mine\n").unwrap();
    assert_eq!(fx.fix("tmout", &[]).outcome, ChangeOutcome::NotApplied);
    assert_eq!(std::fs::read_to_string("/etc/profile.d/ess-timeout.sh").unwrap(), "# mine\n", "a file that is already there is left alone");
    let _ = std::fs::remove_file("/etc/profile.d/ess-timeout.sh");

    // a value the user chose is used; one outside the allowed range is refused before the server is touched
    let r = fx.fix("tmout", &["TMOUT=1200"]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    let t = std::fs::read_to_string("/etc/profile.d/ess-timeout.sh").unwrap();
    assert!(t.contains("TMOUT=1200") && !t.contains("TMOUT=600"), "{t}");
    let _ = std::fs::remove_file("/etc/profile.d/ess-timeout.sh");
    for bad in ["TMOUT=5", "TMOUT=99999", "TMOUT=abc", "TMOUT=600; rm -rf /", "OTHER=600"] {
        assert!(fx.try_fix("tmout", &[bad]).is_err(), "{bad} must be refused");
    }
    assert!(!std::path::Path::new("/etc/profile.d/ess-timeout.sh").exists(), "nothing was written");

    let r = fx.fix("at_allow", &[]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    assert_eq!(std::fs::read_to_string("/etc/at.allow").unwrap(), "root\n");
    assert_eq!(fx.fix("at_allow", &[]).outcome, ChangeOutcome::NotApplied);
    let _ = std::fs::remove_file("/etc/at.allow");
}

#[test]
fn a_wrong_sudo_password_changes_nothing() {
    let Some(fx) = start() else { return };
    let home = format!("/home/{}", fx.admin);
    sh(&format!("chmod 775 {home}"));
    let args = vec![format!("~{}:go-w", fx.admin)];
    let r = rt().block_on(fix_apply(&fx.server, &fx.key, &[], Some("wrong-password"), "chmod", &args, Timeouts::default())).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{}", r.detail);
    assert_eq!(fx.mode(&home), "775");
}

#[test]
fn a_kisa_fix_is_confirmed_after_a_new_login() {
    let Some(fx) = start() else { return };
    let before = fx.mode("/etc/hosts");
    sh("chmod 666 /etc/hosts");
    let r = fx.fix("kisa", &["U-19"]);
    let after = fx.mode("/etc/hosts");
    sh(&format!("chmod {before} /etc/hosts"));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    assert!(r.detail.contains("666 → 644") && r.detail.contains("새로 접속"), "{}", r.detail);
    assert_eq!(after, "644");
    let again = fx.fix("kisa", &["U-19"]);
    assert_eq!(again.outcome, ChangeOutcome::NotApplied, "{}", again.detail);
}

/// The worst case: the change takes the account's shell away, so neither a new login nor the open connection
/// can run anything any more. The timer the script started on the server is what brings it back.
#[test]
fn a_kisa_fix_that_locks_the_login_out_comes_back_by_itself() {
    let Some(fx) = start() else { return };
    // the fix for U-11 only touches system accounts: make the test account one
    let uid = (700..999).rev().find(|u| !Command::new("id").arg(u.to_string()).output().unwrap().status.success()).unwrap();
    sh(&format!("usermod -u {uid} {0} && chown -R {0}: /home/{0}", fx.admin));
    let shell = || {
        let line = std::fs::read_to_string("/etc/passwd").unwrap().lines().find(|l| l.starts_with(&format!("{}:", fx.admin))).unwrap().to_string();
        line.rsplit(':').next().unwrap().to_string()
    };
    assert_eq!(shell(), "/bin/bash");
    let r = fx.fix("kisa", &["U-11", &format!("ACCOUNTS={}", fx.admin)]);
    assert!(matches!(r.outcome, ChangeOutcome::AutoRestorePending | ChangeOutcome::RolledBack), "{:?} {}", r.outcome, r.detail);
    for _ in 0..200 {
        if shell() == "/bin/bash" {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    panic!("the server did not take the change back: shell is {}", shell());
}
