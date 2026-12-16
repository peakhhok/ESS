#![cfg(unix)]
//! Certificate login through the PUBLIC `ess-ssh` API (exec, SFTP, terminal, jump hosts) against a real
//! `sshd` that trusts a CA - the client half of the planned organisation feature. `cert_login.rs`
//! shows that russh can do it; these tests show that the connection code of the app does.
//!
//! Like `cert_login.rs` this needs `/usr/sbin/sshd`, `ssh-keygen` and root; without them every test
//! skips itself. See `docs/ORG_DESIGN.md`, section "실험 결과: SSH 인증서 로그인".

mod common;
use ess_core::keys::{generate_key, EphemeralKey};
use ess_core::model::{CredKind, Hop, KeyEntry, NewServer, Secret, Server, VaultData};
use ess_ssh::{open_terminal_with, scan_host_key, Browser, OpenOptions, RunRequest, TerminalEvent, Timeouts};
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::PrivateKey;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Where the "which principal may log in as this account" files live (as in the design document).
const PRINCIPALS_DIR: &str = "/etc/ssh/auth_principals";

struct CertSshd {
    child: Child,
    user: String,
    home: String,
    port: u16,
    dir: tempfile::TempDir,
}

impl CertSshd {
    fn d(&self) -> String {
        self.dir.path().display().to_string()
    }
    /// A `Server` entry for this sshd with its host key pinned (as after "trust this host key").
    fn server(&self, name: &str) -> Server {
        let mut data = VaultData::default();
        let k = data.add_key(generate_key("placeholder", 1).unwrap());
        let id = data
            .add_server(NewServer { name: name.into(), host: "127.0.0.1".into(), port: self.port, user: self.user.clone(), key_id: k, tags: vec![], authorized_options: None })
            .unwrap();
        let fp = rt().block_on(scan_host_key(&[], "127.0.0.1", self.port, Duration::from_secs(5))).unwrap().fingerprint;
        let s = data.server_mut(&id).unwrap();
        s.host_key_fingerprint = Some(fp);
        s.clone()
    }
    /// What the app would hold after the host answered a signing request: a fresh in-memory key with a
    /// certificate for `principal` that carries `extensions` (the Rust builder adds none by itself).
    fn credential(&self, principal: &str, extensions: &[&str]) -> KeyEntry {
        let eph = EphemeralKey::generate(1_700_000_000).unwrap();
        let cert = self.issue(eph.public_openssh(), principal, extensions);
        eph.with_certificate(&cert).unwrap()
    }
    fn issue(&self, user_pub: &str, principal: &str, extensions: &[&str]) -> String {
        let ca = PrivateKey::from_openssh(std::fs::read_to_string(format!("{}/ca", self.d())).unwrap()).unwrap();
        let user = russh::keys::PublicKey::from_openssh(user_pub).unwrap();
        let mut nonce = [0u8; 32];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut nonce).unwrap();
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut b = Builder::new(nonce.to_vec(), user.key_data().clone(), t - 300, t + 3600).unwrap();
        b.serial(1).unwrap();
        b.key_id(format!("{principal}#1")).unwrap();
        b.cert_type(CertType::User).unwrap();
        b.valid_principal(principal).unwrap();
        for e in extensions {
            b.extension(*e, "").unwrap();
        }
        b.sign(&ca).unwrap().to_openssh().unwrap()
    }
}

impl Drop for CertSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = Command::new("pkill").args(["-KILL", "-u", &self.user]).output();
        let _ = Command::new("userdel").args(["-f", "-r", &self.user]).output();
        let _ = std::fs::remove_file(format!("{PRINCIPALS_DIR}/{}", self.user));
    }
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

/// An sshd that trusts its own CA; account `alice` is the only principal mapped to the test account.
/// There is no `authorized_keys` entry at all: certificates are the only way in.
fn start() -> Option<CertSshd> {
    let have_tools = Path::new("/usr/sbin/sshd").exists()
        && Command::new("ssh-keygen").arg("-?").output().is_ok()
        && Command::new("id").arg("-u").output().ok()?.stdout == b"0\n";
    if !have_tools {
        if std::env::var_os("ESS_REQUIRE_REAL").is_some() {
            panic!("ESS_REQUIRE_REAL is set, but sshd, ssh-keygen or root not available");
        }
        eprintln!("SKIP: sshd, ssh-keygen or root not available");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let user = format!("esscc{}x{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
    sh(&format!("useradd -m -s /bin/bash {user} && usermod -p '*' {user}"));
    let home = format!("/home/{user}");
    let d = dir.path().display().to_string();
    sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/host_key && ssh-keygen -q -t ed25519 -N '' -f {d}/ca"));
    sh(&format!("mkdir -p /run/sshd {PRINCIPALS_DIR} && chmod 755 {PRINCIPALS_DIR}"));
    std::fs::write(format!("{PRINCIPALS_DIR}/{user}"), "alice\n").unwrap();

    // Serialised start-up, as in cert_login.rs / real_sshd.rs: never hand two tests the same port.
    static STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let pen = common::loopback_exemption();
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "Port {port}\n{pen}ListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
                 PasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\n\
                 TrustedUserCAKeys {d}/ca.pub\nAuthorizedPrincipalsFile {PRINCIPALS_DIR}/%u\n\
                 AllowUsers {user}\nLogLevel ERROR\nSubsystem sftp /usr/lib/openssh/sftp-server\n"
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
                return Some(CertSshd { child, user, home, port, dir });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start after 5 attempts");
}

const FULL: &[&str] = &["permit-pty", "permit-port-forwarding"];
const T: Timeouts = Timeouts { connect: Duration::from_secs(10), command: Duration::from_secs(30) };

/// Run one command line through the public API; the output on success.
fn run(server: &Server, key: &KeyEntry, via: &[Hop], command: &str) -> Result<String, ess_core::Error> {
    let req = RunRequest { command, root: false, sudo_password: None, limit: Duration::from_secs(20) };
    let r = rt().block_on(ess_ssh::run_command(server, key, via, req, T))?;
    assert!(r.ran && r.code == Some(0), "{r:?}");
    Ok(r.output)
}

/// Open a terminal, type `echo ME=$(whoami); tty` and return what came back (or the open error).
fn terminal_says(server: &Server, key: &KeyEntry, via: &[Hop]) -> Result<String, ess_core::Error> {
    rt().block_on(async {
        let o = open_terminal_with(server, key, via, 80, 24, T, OpenOptions::default()).await?;
        o.handle.write(b"echo ME=$(whoami) TTY=$(tty); exit\n".to_vec()).await.unwrap();
        let mut rx = o.events;
        let mut out = String::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
                Ok(Some(TerminalEvent::Data(d))) => out.push_str(&String::from_utf8_lossy(&d)),
                Ok(Some(TerminalEvent::Closed)) | Ok(None) | Err(_) => break,
                Ok(Some(_)) => {}
            }
        }
        Ok(out)
    })
}

// ---------------------------------------------------------------------------------------------

#[test]
fn a_certificate_runs_a_shell_command_lists_over_sftp_and_opens_a_terminal() {
    let Some(s) = start() else { return };
    let server = s.server("org-server");
    let key = s.credential("alice", FULL);
    assert!(key.is_cert() && !key.is_key() && !key.is_password());

    // Shell command ("exec"): we are the mapped account although the account has no authorized_keys at all.
    assert_eq!(run(&server, &key, &[], "id -un").unwrap(), s.user);

    // SFTP listing of the account's home.
    std::fs::write(format!("{}/hello-from-cert.txt", s.home), "x").unwrap();
    sh(&format!("chown {u}: {h}/hello-from-cert.txt", u = s.user, h = s.home));
    let listing = rt().block_on(async {
        let b = Browser::open(&server, &key, &[], T).await.unwrap();
        assert_eq!(b.home(), s.home);
        let l = b.list(".").await.unwrap();
        b.close().await;
        l
    });
    assert!(listing.entries.iter().any(|e| e.name == "hello-from-cert.txt" && !e.is_dir), "{:?}", listing.entries);

    // A terminal (needs `permit-pty`): a real tty, as the account.
    let said = terminal_says(&server, &key, &[]).unwrap();
    assert!(said.contains(&format!("ME={}", s.user)) && said.contains("TTY=/dev/pts/"), "{said}");

    // The key never went anywhere: the credential still is memory-only.
    assert!(serde_json::to_string(&key).is_err());
}

#[test]
fn without_extensions_exec_and_sftp_still_work_but_a_terminal_gets_no_tty() {
    let Some(s) = start() else { return };
    let server = s.server("org-server");
    let bare = s.credential("alice", &[]);
    assert_eq!(run(&server, &bare, &[], "id -un").unwrap(), s.user, "exec needs no extension");
    rt().block_on(async {
        let b = Browser::open(&server, &bare, &[], T).await.unwrap();
        assert!(b.list(".").await.is_ok(), "sftp needs no extension");
        b.close().await;
    });
    // sshd refuses the pty request (no `permit-pty`). Whatever the terminal does then, it must not
    // look like a working tty.
    match terminal_says(&server, &bare, &[]) {
        Err(e) => eprintln!("terminal without permit-pty: error: {e}"),
        Ok(said) => {
            eprintln!("terminal without permit-pty: {said:?}");
            assert!(!said.contains("TTY=/dev/pts/"), "no pty was granted: {said}");
            assert!(said.contains("PTY") && said.contains("permit-pty"), "the user is told why there is no prompt: {said}");
        }
    }
}

#[test]
fn a_jump_host_login_works_with_certificates_on_both_legs_and_needs_permit_port_forwarding() {
    let (Some(bastion), Some(target)) = (start(), start()) else { return };
    let (b_server, t_server) = (bastion.server("bastion"), target.server("target"));
    let t_key = target.credential("alice", FULL);

    // Both legs by certificate (each sshd trusts only its own CA): ProxyJump / `direct-tcpip`.
    let hop = Hop { server: b_server.clone(), key: bastion.credential("alice", FULL) };
    assert_eq!(run(&t_server, &t_key, std::slice::from_ref(&hop), "id -un").unwrap(), target.user, "the command ran on the TARGET");
    let said = terminal_says(&t_server, &t_key, std::slice::from_ref(&hop)).unwrap();
    assert!(said.contains(&format!("ME={}", target.user)), "{said}");

    // A bastion certificate WITHOUT permit-port-forwarding logs in but cannot tunnel: a clear error naming the hop.
    let hop = Hop { server: b_server.clone(), key: bastion.credential("alice", &["permit-pty"]) };
    let err = run(&t_server, &t_key, std::slice::from_ref(&hop), "id -un").unwrap_err().to_string();
    assert!(err.contains("경유 서버 'bastion'") && err.contains("연결을 열어 주지 않았습니다"), "{err}");

    // A certificate for another person fails at the bastion, and says so (with the hop named).
    let hop = Hop { server: b_server, key: bastion.credential("bob", FULL) };
    let err = run(&t_server, &t_key, std::slice::from_ref(&hop), "id -un").unwrap_err().to_string();
    assert!(err.contains("경유 서버 'bastion'") && err.contains("인증서 로그인을 거부"), "{err}");
}

#[test]
fn a_certificate_for_the_wrong_principal_gives_a_readable_error() {
    let Some(s) = start() else { return };
    let server = s.server("org-server");
    let bob = s.credential("bob", FULL);
    let err = run(&server, &bob, &[], "id -un").unwrap_err().to_string();
    assert!(err.contains("org-server") && err.contains("인증서 로그인을 거부") && err.contains("principal") && err.contains(&s.user), "{err}");
    // Every entry point goes through the same code.
    let err = rt().block_on(async { Browser::open(&server, &bob, &[], T).await.err().map(|e| e.to_string()) }).unwrap();
    assert!(err.contains("인증서 로그인을 거부"), "{err}");
    // The right person still gets in afterwards (the server was not left in a bad state).
    assert_eq!(run(&server, &s.credential("alice", FULL), &[], "id -un").unwrap(), s.user);
}

#[test]
fn only_ed25519_temporary_keys_are_accepted_and_the_certificate_must_match_the_key() {
    let Some(s) = start() else { return };
    let server = s.server("org-server");
    // An RSA temporary key (SHA-1 signature, refused by modern sshd) is turned away before connecting.
    let d = s.d();
    sh(&format!("ssh-keygen -q -t rsa -b 2048 -N '' -f {d}/rsa && ssh-keygen -q -s {d}/ca -I alice#rsa -z 5 -n alice -V +1h {d}/rsa.pub"));
    let rsa = KeyEntry {
        kind: CredKind::Cert,
        algorithm: "ssh-rsa".into(),
        private_openssh: Secret::new(std::fs::read_to_string(format!("{d}/rsa")).unwrap()),
        public_openssh: std::fs::read_to_string(format!("{d}/rsa.pub")).unwrap(),
        certificate: Some(std::fs::read_to_string(format!("{d}/rsa-cert.pub")).unwrap().trim().to_string()),
        ..generate_key("rsa", 1).unwrap()
    };
    let err = run(&server, &rsa, &[], "id -un").unwrap_err().to_string();
    assert!(err.contains("ed25519 만 쓸 수 있습니다"), "{err}");

    // A certificate issued for a different key.
    let mut mixed = s.credential("alice", FULL);
    mixed.certificate = s.credential("alice", FULL).certificate;
    let err = run(&server, &mixed, &[], "id -un").unwrap_err().to_string();
    assert!(err.contains("이 임시 키에 대해 발급된 것이 아닙니다"), "{err}");

    // A Cert entry without its certificate.
    mixed.certificate = None;
    assert!(run(&server, &mixed, &[], "id -un").unwrap_err().to_string().contains("인증서가 없습니다"));
}
