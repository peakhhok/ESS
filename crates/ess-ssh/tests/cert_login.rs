#![cfg(unix)]
//! Feasibility tests for the planned "organisation" feature: login with a short-lived OpenSSH user
//! certificate (SSH CA) through russh, against a real `sshd` that trusts the CA and maps
//! certificate principals to accounts with `AuthorizedPrincipalsFile`.
//!
//! Like `real_sshd.rs` this needs `/usr/sbin/sshd`, `ssh-keygen` and root; without them every test
//! skips itself. See `docs/ORG_DESIGN.md`, section "실험 결과: SSH 인증서 로그인".

use ess_core::keys::generate_key;
use russh::client::{self, AuthResult, Handle};
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::ChannelMsg;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// Where the "which principal may log in as this account" files live (as in the design document).
const PRINCIPALS_DIR: &str = "/etc/ssh/auth_principals";

struct CertSshd {
    child: Child,
    user: String,
    port: u16,
    dir: tempfile::TempDir,
    /// Directory holding the per-account principals files (shared default, or private to one test).
    pdir: String,
    private_pdir: bool,
}

impl CertSshd {
    fn d(&self) -> String {
        self.dir.path().display().to_string()
    }
    fn log(&self) -> String {
        std::fs::read_to_string(format!("{}/sshd.log", self.d())).unwrap_or_default()
    }
    /// The log, once `needle` shows up (sshd writes it a moment after the reply on a slow machine).
    fn log_with(&self, needle: &str) -> String {
        for _ in 0..40 {
            let l = self.log();
            if l.contains(needle) {
                return l;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.log()
    }
    fn principals_file(&self) -> String {
        format!("{}/{}", self.pdir, self.user)
    }
    fn set_principals(&self, text: &str) {
        std::fs::write(self.principals_file(), text).unwrap();
    }
    /// Sign `user_pub` with the fixture CA exactly like the host would (`ssh-keygen -s`).
    /// `principals` may be empty (certificate without any principal).
    fn sign(&self, user_pub: &str, key_id: &str, serial: u64, principals: &str, validity: &str) -> String {
        let d = self.d();
        let pubf = format!("{d}/sign-{serial}.pub");
        std::fs::write(&pubf, user_pub).unwrap();
        let mut cmd = Command::new("ssh-keygen");
        cmd.args(["-q", "-s", &format!("{d}/ca"), "-I", key_id, "-z", &serial.to_string(), "-V", validity]);
        if !principals.is_empty() {
            cmd.args(["-n", principals]);
        }
        let out = cmd.arg(&pubf).output().unwrap();
        assert!(out.status.success(), "ssh-keygen -s failed: {}", String::from_utf8_lossy(&out.stderr));
        std::fs::read_to_string(format!("{d}/sign-{serial}-cert.pub")).unwrap()
    }
}

impl Drop for CertSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = Command::new("pkill").args(["-KILL", "-u", &self.user]).output();
        let _ = Command::new("userdel").args(["-f", "-r", &self.user]).output();
        let _ = std::fs::remove_file(self.principals_file());
        if self.private_pdir {
            let _ = std::fs::remove_dir_all(&self.pdir);
        }
    }
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

/// Start an sshd that trusts the fixture CA. The account `user` gets `authorized_keys` containing
/// `plain_pub` and a principals file containing `principals`. `log_level` goes to `LogLevel`,
/// `extra` is appended to sshd_config, `{d}` in it is replaced by the fixture directory.
fn start(plain_pub: &str, principals: &str, log_level: &str, extra: &str) -> Option<CertSshd> {
    start_in(plain_pub, principals, log_level, extra, false)
}

/// `private_pdir`: keep the principals files in a directory of their own instead of the shared
/// `/etc/ssh/auth_principals` - needed by a test that changes that directory's mode while others run.
fn start_in(plain_pub: &str, principals: &str, log_level: &str, extra: &str, private_pdir: bool) -> Option<CertSshd> {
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
    let user = format!("esscert{}x{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
    sh(&format!("useradd -m -s /bin/bash {user} && usermod -p '*' {user}"));
    let home = format!("/home/{user}");
    sh(&format!(
        "mkdir -p {home}/.ssh && chmod 700 {home}/.ssh && cat > {home}/.ssh/authorized_keys <<'EOF'\n{plain_pub}\nEOF\n\
         chmod 600 {home}/.ssh/authorized_keys && chown -R {user}: {home}/.ssh"
    ));
    let d = dir.path().display().to_string();
    sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/host_key && ssh-keygen -q -t ed25519 -N '' -f {d}/ca"));
    let pdir = if private_pdir { format!("{PRINCIPALS_DIR}.{user}") } else { PRINCIPALS_DIR.to_string() };
    sh(&format!("mkdir -p /run/sshd {pdir} && chmod 755 {pdir}"));
    std::fs::write(format!("{pdir}/{user}"), principals).unwrap();
    let mut extra = extra.replace("{d}", &d);
    // OpenSSH 9.8+ refuses a source address for a while after a few failed logins (PerSourcePenalties).
    // These tests fail logins on purpose and reconnect from 127.0.0.1 at once, so exempt it where the option exists.
    if openssh_at_least(9, 8) {
        extra.push_str("\nPerSourcePenaltyExemptList 127.0.0.0/8,::1");
    }

    // Same start-up discipline as real_sshd.rs: take a free port, start, and only accept the port when
    // OUR sshd is still alive; serialised so two tests are never handed the same port.
    static STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
                 PasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\n\
                 TrustedUserCAKeys {d}/ca.pub\nAuthorizedPrincipalsFile {pdir}/%u\n\
                 AllowUsers {user}\nLogLevel {log_level}\n{extra}\n"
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
                return Some(CertSshd { child, user, port, dir, pdir, private_pdir });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start after 5 attempts");
}

/// An ephemeral user key pair in memory, produced by the same code the vault uses.
struct Ephemeral {
    private: String,
    public: String,
}

fn ephemeral() -> Ephemeral {
    let k = generate_key("cert-test", 1_700_000_000).unwrap();
    Ephemeral { private: k.private_openssh.expose().to_string(), public: k.public_openssh.clone() }
}

/// The installed OpenSSH is at least `major.minor` (from `ssh -V`, e.g. "OpenSSH_10.2p1 ...").
fn openssh_at_least(major: u32, minor: u32) -> bool {
    let out = Command::new("ssh").arg("-V").output().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    let Some(v) = out.split("OpenSSH_").nth(1) else { return false };
    let mut it = v.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse::<u32>().unwrap_or(0));
    let (a, b) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    (a, b) >= (major, minor)
}

struct AcceptAny;

impl client::Handler for AcceptAny {
    type Error = russh::Error;
    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn open(port: u16) -> Handle<AcceptAny> {
    client::connect(Arc::new(client::Config::default()), ("127.0.0.1", port), AcceptAny).await.expect("ssh handshake")
}

/// Run `id -un` on an authenticated handle and return what the remote side says.
async fn whoami(h: &Handle<AcceptAny>) -> String {
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, "id -un").await.unwrap();
    let mut out = Vec::new();
    while let Some(m) = ch.wait().await {
        match m {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

/// Log in as `user` with the in-memory key + certificate text. `Some(account)` when accepted
/// (`account` is what the server says we are), `None` when the server rejected the authentication.
async fn login_cert(port: u16, user: &str, key: &str, cert: &str) -> Option<String> {
    let h = login_cert_handle(port, user, key, cert).await?;
    Some(whoami(&h).await)
}

/// Same, but keep the authenticated connection for further requests.
async fn login_cert_handle(port: u16, user: &str, key: &str, cert: &str) -> Option<Handle<AcceptAny>> {
    let private = Arc::new(PrivateKey::from_openssh(key).unwrap());
    let cert = Certificate::from_openssh(cert.trim()).unwrap();
    let mut h = open(port).await;
    match h.authenticate_openssh_cert(user, private, cert).await.unwrap() {
        AuthResult::Success => Some(h),
        AuthResult::Failure { .. } => None,
    }
}

async fn login_key(port: u16, user: &str, key: &str) -> Option<String> {
    let private = PrivateKey::from_openssh(key).unwrap();
    let mut h = open(port).await;
    match h.authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(private), None)).await.unwrap() {
        AuthResult::Success => Some(whoami(&h).await),
        AuthResult::Failure { .. } => None,
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

/// A different, never-trusted key for "plain key" fixtures.
fn unrelated_pub() -> String {
    generate_key("unrelated", 1_700_000_000).unwrap().public_openssh
}

// ---------------------------------------------------------------------------------------------
// 2 (a)(d): the happy path, and a re-issued certificate for the same person
// ---------------------------------------------------------------------------------------------

#[test]
fn a_certificate_with_the_mapped_principal_logs_in_and_reissue_lands_in_the_same_account() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let eph = ephemeral();
    let first = s.sign(&eph.public, "alice#1", 1001, "alice", "+8h");
    rt().block_on(async {
        // (a) the principal listed in the account's principals file gets in, as that account.
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &first).await.as_deref(), Some(s.user.as_str()));

        // (d) a newly issued certificate (other key ID and serial; also a fresh ephemeral key, as the
        // client would generate one per login) lands in the same account; the old one stays valid.
        let eph2 = ephemeral();
        let second = s.sign(&eph2.public, "alice#2", 1002, "alice", "+8h");
        assert_eq!(login_cert(s.port, &s.user, &eph2.private, &second).await.as_deref(), Some(s.user.as_str()));
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &first).await.as_deref(), Some(s.user.as_str()));

        // The same key may even be certified again (new serial) - nothing ties the account to a serial.
        let third = s.sign(&eph.public, "alice#3", 1003, "alice", "+8h");
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &third).await.as_deref(), Some(s.user.as_str()));
    });
}

// ---------------------------------------------------------------------------------------------
// 2 (b): other principals are refused for this account; principal-file edge cases
// ---------------------------------------------------------------------------------------------

#[test]
fn b_a_certificate_for_another_principal_is_refused() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let eph = ephemeral();
    let bob = s.sign(&eph.public, "bob#1", 2001, "bob", "+8h");
    // A certificate with no principal at all must not act as a wildcard when a principals file is used.
    let none = s.sign(&eph.public, "nobody#1", 2002, "", "+8h");
    // One that lists several principals is fine as long as one of them is mapped.
    let multi = s.sign(&eph.public, "alice+bob#1", 2003, "bob,alice", "+8h");
    rt().block_on(async {
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &bob).await, None, "other principal");
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &none).await, None, "no principal");
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &multi).await.as_deref(), Some(s.user.as_str()));
    });
}

#[test]
fn b_revoking_the_mapping_takes_effect_for_certificates_already_issued() {
    // The design's "revoke" step: removing the principal from the account's file locks that person out
    // at once, although their certificate is still valid for hours.
    let Some(s) = start(&unrelated_pub(), "alice\nbob\n", "ERROR", "") else { return };
    let eph = ephemeral();
    let cert = s.sign(&eph.public, "alice#1", 2101, "alice", "+8h");
    rt().block_on(async {
        assert!(login_cert(s.port, &s.user, &eph.private, &cert).await.is_some());
        s.set_principals("bob\n");
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &cert).await, None);
        s.set_principals("# managed by ESS\n  alice  \n");
        assert!(login_cert(s.port, &s.user, &eph.private, &cert).await.is_some(), "comments and padding are fine");
    });
}

#[test]
fn b_principals_file_pitfalls_crlf_and_permissions() {
    let Some(s) = start_in(&unrelated_pub(), "alice\n", "VERBOSE", "", true) else { return };
    let eph = ephemeral();
    let cert = s.sign(&eph.public, "alice#1", 2201, "alice", "+8h");
    rt().block_on(async {
        // A file written with Windows line endings (the host is a Windows PC!) silently matches nothing.
        s.set_principals("alice\r\n");
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &cert).await, None, "CRLF must be avoided");
        s.set_principals("alice\n");
        assert!(login_cert(s.port, &s.user, &eph.private, &cert).await.is_some());

        // StrictModes: a group/world-writable principals file is ignored, with a log line saying why.
        sh(&format!("chmod 666 {}", s.principals_file()));
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &cert).await, None, "world-writable file");
        assert!(s.log_with("bad ownership or modes for file").contains(&s.principals_file()));
        sh(&format!("chmod 644 {}", s.principals_file()));
        assert!(login_cert(s.port, &s.user, &eph.private, &cert).await.is_some());

        // ... and so is one inside a world-writable directory.
        sh(&format!("chmod 777 {}", s.pdir));
        let denied = login_cert(s.port, &s.user, &eph.private, &cert).await;
        sh(&format!("chmod 755 {}", s.pdir));
        assert_eq!(denied, None, "world-writable directory");
        assert!(s.log_with("bad ownership or modes for directory").contains(&s.pdir));

        // A missing file means nobody gets in by certificate (not "everybody").
        let _ = std::fs::remove_file(s.principals_file());
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &cert).await, None, "missing file");
    });
}

// ---------------------------------------------------------------------------------------------
// 2 (c): validity window
// ---------------------------------------------------------------------------------------------

#[test]
fn c_expired_and_not_yet_valid_certificates_are_refused_and_backdating_absorbs_clock_skew() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "INFO", "") else { return };
    let eph = ephemeral();
    let expired = s.sign(&eph.public, "alice#expired", 3001, "alice", "-3h:-2h");
    let future = s.sign(&eph.public, "alice#future", 3002, "alice", "+10m:+8h");
    let backdated = s.sign(&eph.public, "alice#backdated", 3003, "alice", "-5m:+8h");
    rt().block_on(async {
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &expired).await, None, "expired");
        assert!(s.log_with("Certificate invalid: expired").contains("Certificate invalid: expired"));
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &future).await, None, "not yet valid");
        assert!(s.log_with("Certificate invalid: not yet valid").contains("Certificate invalid: not yet valid"));
        // The window starts 5 minutes in the past, so a server clock that runs a bit behind still accepts it.
        assert!(login_cert(s.port, &s.user, &eph.private, &backdated).await.is_some());
    });
}

// ---------------------------------------------------------------------------------------------
// 2 (e): the old way keeps working
// ---------------------------------------------------------------------------------------------

#[test]
fn e_authorized_keys_login_still_works_with_the_ca_configured() {
    let plain = generate_key("plain", 1_700_000_000).unwrap();
    let Some(s) = start(&plain.public_openssh, "alice\n", "ERROR", "") else { return };
    rt().block_on(async {
        assert_eq!(login_key(s.port, &s.user, plain.private_openssh.expose()).await.as_deref(), Some(s.user.as_str()));
        // ... and a key that is neither in authorized_keys nor certified is still refused.
        assert_eq!(login_key(s.port, &s.user, &ephemeral().private).await, None);
    });
}

#[test]
fn e_authorized_keys_login_works_even_when_the_principals_file_is_missing() {
    // Worst case for lock-out: the principals file is gone/unreadable. Key logins must be unaffected.
    let plain = generate_key("plain", 1_700_000_000).unwrap();
    let Some(s) = start(&plain.public_openssh, "alice\n", "ERROR", "") else { return };
    std::fs::remove_file(s.principals_file()).unwrap();
    rt().block_on(async {
        assert!(login_key(s.port, &s.user, plain.private_openssh.expose()).await.is_some());
    });
}

// ---------------------------------------------------------------------------------------------
// 2 (f): a certificate not signed by the trusted CA
// ---------------------------------------------------------------------------------------------

#[test]
fn f_a_certificate_signed_by_an_untrusted_ca_is_refused() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "VERBOSE", "") else { return };
    let eph = ephemeral();
    let d = s.d();
    sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/evilca"));
    std::fs::write(format!("{d}/evil.pub"), &eph.public).unwrap();
    sh(&format!("ssh-keygen -q -s {d}/evilca -I alice#evil -z 4001 -n alice -V +8h {d}/evil.pub"));
    let evil = std::fs::read_to_string(format!("{d}/evil-cert.pub")).unwrap();
    // Self-signed in the strict sense: the user's own key signing its own certificate.
    std::fs::write(format!("{d}/selfkey"), format!("{}\n", eph.private)).unwrap();
    sh(&format!("chmod 600 {d}/selfkey"));
    sh(&format!("cp {d}/evil.pub {d}/selfkey.pub"));
    sh(&format!("ssh-keygen -q -s {d}/selfkey -I alice#self -z 4002 -n alice -V +8h {d}/evil.pub"));
    let selfsigned = std::fs::read_to_string(format!("{d}/evil-cert.pub")).unwrap();
    rt().block_on(async {
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &evil).await, None, "other CA");
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &selfsigned).await, None, "self-signed");
    });
    // The attempt is attributable: the (untrusted) ID is logged together with the CA that signed it.
    let log = s.log_with("alice#self");
    assert!(log.contains("ID alice#evil (serial 4001) CA ED25519 SHA256:"), "{log}");
}

// ---------------------------------------------------------------------------------------------
// Extra: certificates issued by Rust code (what the host will do) instead of ssh-keygen
// ---------------------------------------------------------------------------------------------

/// Issue a user certificate in-process with the `ssh-key` crate that russh re-exports.
fn issue_in_process(ca_private: &str, user_pub: &str, key_id: &str, serial: u64, principal: &str, valid: (u64, u64)) -> String {
    issue_with_extensions(ca_private, user_pub, key_id, serial, principal, valid, &["permit-pty"])
}

/// `ssh-keygen -s` adds the usual `permit-*` extensions by default; the `ssh-key` builder adds none.
#[allow(clippy::too_many_arguments)]
fn issue_with_extensions(
    ca_private: &str,
    user_pub: &str,
    key_id: &str,
    serial: u64,
    principal: &str,
    valid: (u64, u64),
    extensions: &[&str],
) -> String {
    let ca = PrivateKey::from_openssh(ca_private).unwrap();
    let user = russh::keys::PublicKey::from_openssh(user_pub).unwrap();
    let mut nonce = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut nonce).unwrap();
    let mut b = Builder::new(nonce.to_vec(), user.key_data().clone(), valid.0, valid.1).unwrap();
    b.serial(serial).unwrap();
    b.key_id(key_id).unwrap();
    b.cert_type(CertType::User).unwrap();
    b.valid_principal(principal).unwrap();
    for e in extensions {
        b.extension(*e, "").unwrap();
    }
    b.sign(&ca).unwrap().to_openssh().unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

#[test]
fn g_a_certificate_issued_in_process_by_rust_is_accepted() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "INFO", "") else { return };
    let eph = ephemeral();
    let ca = std::fs::read_to_string(format!("{}/ca", s.d())).unwrap();
    let ok = issue_in_process(&ca, &eph.public, "alice#rust-9", 9009, "alice", (now() - 300, now() + 8 * 3600));
    let other = issue_in_process(&ca, &eph.public, "bob#rust-10", 9010, "bob", (now() - 300, now() + 8 * 3600));
    rt().block_on(async {
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &ok).await.as_deref(), Some(s.user.as_str()));
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &other).await, None);
    });
    assert!(s.log_with("ID alice#rust-9 (serial 9009)").contains("ID alice#rust-9 (serial 9009)"));
}

#[test]
fn g_a_certificate_for_someone_elses_key_cannot_be_used_with_our_key() {
    // The ephemeral key is what proves possession: a stolen certificate text alone is useless.
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let victim = ephemeral();
    let attacker = ephemeral();
    let cert = s.sign(&victim.public, "alice#1", 5001, "alice", "+8h");
    rt().block_on(async {
        assert_eq!(login_cert(s.port, &s.user, &attacker.private, &cert).await, None);
        assert!(login_cert(s.port, &s.user, &victim.private, &cert).await.is_some());
    });
}

// ---------------------------------------------------------------------------------------------
// 3: what sshd logs
// ---------------------------------------------------------------------------------------------

#[test]
fn log_default_info_level_shows_key_id_and_serial_of_a_successful_login() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "INFO", "") else { return };
    let eph = ephemeral();
    let cert = s.sign(&eph.public, "alice#7", 4242, "alice", "+8h");
    rt().block_on(async {
        assert!(login_cert(s.port, &s.user, &eph.private, &cert).await.is_some());
    });
    let log = s.log_with("Accepted publickey");
    eprintln!("--- INFO log ---\n{log}");
    let line = log.lines().find(|l| l.contains("Accepted publickey")).expect("an Accepted line at INFO");
    assert!(line.contains(&format!("Accepted publickey for {} from 127.0.0.1 port", s.user)), "{line}");
    assert!(line.contains("ssh2: ED25519-CERT SHA256:"), "{line}");
    assert!(line.contains("ID alice#7 (serial 4242) CA ED25519 SHA256:"), "{line}");
}

#[test]
fn log_error_level_shows_nothing_about_the_certificate() {
    // The tests' usual LogLevel ERROR (and anything quieter than INFO) loses the key ID: the log level
    // of the target servers must be at least INFO, which is also the OpenSSH default.
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let eph = ephemeral();
    let cert = s.sign(&eph.public, "alice#7", 4242, "alice", "+8h");
    rt().block_on(async {
        assert!(login_cert(s.port, &s.user, &eph.private, &cert).await.is_some());
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(!s.log().contains("alice#7"), "{}", s.log());
}

#[test]
fn log_verbose_level_adds_the_accepted_certificate_line_and_failed_attempts_with_id() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "VERBOSE", "") else { return };
    let eph = ephemeral();
    let ok = s.sign(&eph.public, "alice#7", 4242, "alice", "+8h");
    let wrong = s.sign(&eph.public, "bob#1", 11, "bob", "+8h");
    rt().block_on(async {
        assert!(login_cert(s.port, &s.user, &eph.private, &ok).await.is_some());
        assert!(login_cert(s.port, &s.user, &eph.private, &wrong).await.is_none());
    });
    let log = s.log_with("Failed publickey");
    eprintln!("--- VERBOSE log ---\n{log}");
    assert!(log.contains("Accepted certificate ID \"alice#7\" (serial 4242) signed by ED25519 CA SHA256:"), "{log}");
    assert!(log.contains("Accepted publickey for"), "{log}");
    assert!(log.contains("Certificate does not contain an authorized principal"), "{log}");
    // At VERBOSE the refused attempt is attributable too ...
    assert!(log.contains("Failed publickey for") && log.contains("ID bob#1 (serial 11) CA ED25519 SHA256:"), "{log}");
}

#[test]
fn log_info_level_for_refused_certificates_has_the_reason_but_not_the_id() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "INFO", "") else { return };
    let eph = ephemeral();
    let wrong = s.sign(&eph.public, "bob#1", 11, "bob", "+8h");
    rt().block_on(async {
        assert!(login_cert(s.port, &s.user, &eph.private, &wrong).await.is_none());
    });
    let log = s.log_with("Certificate does not contain an authorized principal");
    eprintln!("--- INFO log, refused ---\n{log}");
    assert!(log.contains("Certificate does not contain an authorized principal"), "{log}");
    // OpenSSH up to 9.x leaves the refused certificate's ID out at INFO; 10.x names it. Either way no account is
    // granted, so only the older behaviour is asserted where it is known to hold.
    if !openssh_at_least(10, 0) {
        assert!(!log.contains("bob#1"), "INFO does not name the refused certificate: {log}");
    }
}

// ---------------------------------------------------------------------------------------------
// Algorithms
// ---------------------------------------------------------------------------------------------

#[test]
fn algorithm_ed25519_user_certificates_work_ecdsa_is_checked_too() {
    // ed25519 is covered above. Check that ECDSA P-256 user keys + certificates also go through
    // `authenticate_openssh_cert` (RSA is deliberately not used: it would sign with ssh-rsa/SHA-1).
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let d = s.d();
    sh(&format!("ssh-keygen -q -t ecdsa -b 256 -N '' -f {d}/ec"));
    sh(&format!("ssh-keygen -q -s {d}/ca -I alice#ec -z 6001 -n alice -V +8h {d}/ec.pub"));
    let cert = std::fs::read_to_string(format!("{d}/ec-cert.pub")).unwrap();
    let key = std::fs::read_to_string(format!("{d}/ec")).unwrap();
    rt().block_on(async {
        assert_eq!(login_cert(s.port, &s.user, &key, &cert).await.as_deref(), Some(s.user.as_str()));
    });
}

// ---------------------------------------------------------------------------------------------
// Behaviour traps worth knowing before building on this
// ---------------------------------------------------------------------------------------------

#[test]
fn trap_certificate_extensions_gate_pty_and_port_forwarding() {
    // A certificate signed by the Rust builder has no `permit-*` extensions unless asked for, and
    // sshd then refuses terminals and TCP forwarding (jump hosts!) - the host has to add them.
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let eph = ephemeral();
    let ca = std::fs::read_to_string(format!("{}/ca", s.d())).unwrap();
    let valid = (now() - 300, now() + 3600);
    let bare = issue_with_extensions(&ca, &eph.public, "alice#bare", 7001, "alice", valid, &[]);
    let full = issue_with_extensions(&ca, &eph.public, "alice#full", 7002, "alice", valid, &["permit-pty", "permit-port-forwarding"]);
    async fn pty_granted(h: &Handle<AcceptAny>) -> bool {
        let mut ch = h.channel_open_session().await.unwrap();
        ch.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.unwrap();
        while let Some(m) = ch.wait().await {
            match m {
                ChannelMsg::Success => return true,
                ChannelMsg::Failure | ChannelMsg::Close => return false,
                _ => {}
            }
        }
        false
    }
    rt().block_on(async {
        // Logging in works either way (and a plain exec too) ...
        let h = login_cert_handle(s.port, &s.user, &eph.private, &bare).await.expect("login without extensions");
        assert!(!pty_granted(&h).await, "no permit-pty -> no terminal");
        assert!(h.channel_open_direct_tcpip("127.0.0.1", s.port as u32, "127.0.0.1", 0).await.is_err(), "no permit-port-forwarding");
        let h = login_cert_handle(s.port, &s.user, &eph.private, &full).await.expect("login with extensions");
        assert!(pty_granted(&h).await, "permit-pty -> terminal");
        assert!(h.channel_open_direct_tcpip("127.0.0.1", s.port as u32, "127.0.0.1", 0).await.is_ok(), "permit-port-forwarding");
    });
}

#[test]
fn trap_expiry_is_checked_at_login_only_an_open_session_keeps_working() {
    let Some(s) = start(&unrelated_pub(), "alice\n", "ERROR", "") else { return };
    let eph = ephemeral();
    let ca = std::fs::read_to_string(format!("{}/ca", s.d())).unwrap();
    let t = now();
    let short = issue_in_process(&ca, &eph.public, "alice#short", 8001, "alice", (t - 300, t + 3));
    rt().block_on(async {
        let h = login_cert_handle(s.port, &s.user, &eph.private, &short).await.expect("valid right now");
        tokio::time::sleep(Duration::from_secs(5)).await;
        // New logins with it are refused, ...
        assert_eq!(login_cert(s.port, &s.user, &eph.private, &short).await, None, "expired");
        // ... but the session that was authenticated in time is not cut off, and can open new channels.
        assert_eq!(whoami(&h).await, s.user);
    });
}
