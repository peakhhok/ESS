#![cfg(unix)]
//! Do certificates signed by `ess-host` (`ssh-key` 0.6) work against a real OpenSSH `sshd`?
//!
//! The sshd side is configured with exactly what `principals` generates (the two drop-in lines and the
//! principals file), the CA is `ca::CaKey`, certificates come from `ca::issue_user_certificate`, and the
//! login is done with the real `ssh` command line client. Modelled on `ess-ssh/tests/cert_login.rs`.
//! Needs `/usr/sbin/sshd`, `ssh`, `ssh-keygen` and root; without them every test skips itself.

mod common;
use ess_host::ca::{issue_user_certificate, verify_issued, CaKey, CertRequest};
use ess_host::principals::{
    parse_accepted_line, principals_file_content, sshd_dropin_snippet, username_from_key_id,
};
use rand_core::OsRng;
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Sshd {
    child: Child,
    user: String,
    port: u16,
    dir: tempfile::TempDir,
    /// Principals directory private to this test (root:root 755), so tests never disturb each other.
    pdir: String,
    ca: CaKey,
    agent: Option<Child>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

impl Sshd {
    fn d(&self) -> String {
        self.dir.path().display().to_string()
    }
    fn log(&self) -> String {
        std::fs::read_to_string(format!("{}/sshd.log", self.d())).unwrap_or_default()
    }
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
    /// Replace the account's principals file with what `principals_file_content` makes for `names`.
    fn map_principals(&self, names: &[&str]) {
        let path = format!("{}/{}", self.pdir, self.user);
        std::fs::write(&path, principals_file_content(names).unwrap()).unwrap();
        sh(&format!("chown root:root {path} && chmod 644 {path}"));
    }
    /// A fresh ed25519 user key; returns the private key file and its public text.
    fn user_key(&self, name: &str) -> (String, String) {
        let k = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let file = format!("{}/{name}", self.d());
        std::fs::write(&file, k.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
        sh(&format!("chmod 600 {file}"));
        (file, k.public_key().to_openssh().unwrap())
    }
    /// Issue with `ca::issue_user_certificate`; the certificate is stored next to the key as `<key>-cert.pub`.
    fn issue(&self, key_file: &str, pubkey: &str, username: &str, serial: u64, at: u64) -> String {
        let issued =
            issue_user_certificate(&self.ca, &CertRequest::new(username, pubkey, serial, at))
                .unwrap();
        std::fs::write(
            format!("{key_file}-cert.pub"),
            format!("{}\n", issued.certificate_openssh),
        )
        .unwrap();
        issued.certificate_openssh
    }
    /// Run `ssh` with the certificate; `(exit ok, stdout, stderr)`.
    fn ssh(&self, key_file: &str, extra: &[&str], remote: &[&str]) -> (bool, String, String) {
        let mut cmd = Command::new("ssh");
        cmd.args([
            "-F",
            "/dev/null",
            "-p",
            &self.port.to_string(),
            "-i",
            key_file,
        ])
        .args(["-o", &format!("CertificateFile={key_file}-cert.pub")])
        .args([
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
        ])
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
        ])
        .args(["-o", "ConnectTimeout=10"])
        .args(extra)
        .arg(format!("{}@127.0.0.1", self.user))
        .args(remote)
        .stdin(Stdio::null());
        if self.agent.is_some() {
            cmd.env("SSH_AUTH_SOCK", format!("{}/agent.sock", self.d()));
        } else {
            cmd.env_remove("SSH_AUTH_SOCK");
        }
        let out = cmd.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into(),
            String::from_utf8_lossy(&out.stderr).into(),
        )
    }
    /// Log in and ask who we are: `Some(account)` when accepted.
    fn whoami(&self, key_file: &str) -> Option<String> {
        let (ok, out, _) = self.ssh(key_file, &[], &["id", "-un"]);
        ok.then(|| out.trim().to_string())
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(a) = &mut self.agent {
            let _ = a.kill();
            let _ = a.wait();
        }
        let _ = Command::new("pkill")
            .args(["-KILL", "-u", &self.user])
            .output();
        let _ = Command::new("userdel")
            .args(["-f", "-r", &self.user])
            .output();
        let _ = std::fs::remove_dir_all(&self.pdir);
    }
}

/// Start an sshd that trusts a fresh `ess-host` CA, configured with the `principals` module's output.
/// The account is mapped to `alice` only. `with_agent`: also run an ssh-agent for the client to forward.
fn start(log_level: &str, with_agent: bool) -> Option<Sshd> {
    let have_tools = Path::new("/usr/sbin/sshd").exists()
        && Command::new("ssh-keygen").arg("-?").output().is_ok()
        && Command::new("ssh").arg("-V").output().is_ok()
        && Command::new("id").arg("-u").output().ok()?.stdout == b"0\n";
    if !have_tools {
        if std::env::var_os("ESS_REQUIRE_REAL").is_some() {
            panic!("ESS_REQUIRE_REAL is set, but sshd, ssh, ssh-keygen or root not available");
        }
        eprintln!("SKIP: sshd, ssh, ssh-keygen or root not available");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let user = format!(
        "essca{}x{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    );
    sh(&format!(
        "useradd -m -s /bin/bash {user} && usermod -p '*' {user}"
    ));
    let d = dir.path().display().to_string();
    sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/host_key"));

    let ca = CaKey::generate().unwrap();
    let ca_pub_path = format!("{d}/ess_ca.pub");
    std::fs::write(&ca_pub_path, format!("{}\n", ca.public_openssh())).unwrap();
    let pdir = format!("/etc/ssh/auth_principals.{user}");
    sh(&format!(
        "mkdir -p /run/sshd {pdir} && chown root:root {pdir} && chmod 755 {pdir}"
    ));
    // The very two lines ESS would put into 00-ess.conf.
    let snippet = sshd_dropin_snippet(&ca_pub_path, &pdir).unwrap();

    static STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    for attempt in 1..=5 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let pen = common::loopback_exemption();
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "Port {port}\n{pen}ListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\n\
                 PasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\n\
                 {snippet}AllowUsers {user}\nLogLevel {log_level}\n"
            ),
        )
        .unwrap();
        let mut child = Command::new("/usr/sbin/sshd")
            .args([
                "-D",
                "-E",
                &format!("{d}/sshd.log"),
                "-f",
                &format!("{d}/sshd_config"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!(
                    "sshd exited early ({status}) on port {port}, attempt {attempt}: retrying"
                );
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
                && matches!(child.try_wait(), Ok(None))
            {
                let agent = with_agent.then(|| {
                    let a = Command::new("ssh-agent")
                        .args(["-D", "-a", &format!("{d}/agent.sock")])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    for _ in 0..100 {
                        if Path::new(&format!("{d}/agent.sock")).exists() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    a
                });
                let s = Sshd {
                    child,
                    user,
                    port,
                    dir,
                    pdir,
                    ca,
                    agent,
                };
                s.map_principals(&["alice"]);
                return Some(s);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start after 5 attempts");
}

// ---------------------------------------------------------------------------------------------

#[test]
fn certificate_issued_by_ess_host_logs_in_and_ssh_keygen_shows_the_specified_fields() {
    let Some(s) = start("INFO", false) else {
        return;
    };
    let (key, public) = s.user_key("k1");
    let t = now();
    let cert = s.issue(&key, &public, "alice", 4242, t);

    // A real sshd (OpenSSH 9.x) accepts the ssh-key 0.6 signature and maps principal alice to the account.
    assert_eq!(
        s.whoami(&key).as_deref(),
        Some(s.user.as_str()),
        "{}",
        s.log()
    );

    // What `ssh-keygen -L` prints, from the real tool, is exactly what was specified.
    let cert_file = format!("{key}-cert.pub");
    let out = Command::new("ssh-keygen")
        .args(["-L", "-f", &cert_file])
        .env("TZ", "UTC")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let date = |ts: u64| {
        let o = Command::new("date")
            .args(["-u", "-d", &format!("@{ts}"), "+%Y-%m-%dT%H:%M:%S"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    eprintln!("{text}");
    assert!(
        text.contains("Type: ssh-ed25519-cert-v01@openssh.com user certificate"),
        "{text}"
    );
    assert!(text.contains("Public key: ED25519-CERT SHA256:"), "{text}");
    assert!(
        text.contains(&format!(
            "Signing CA: ED25519 {} (using ssh-ed25519)",
            s.ca.fingerprint()
        )),
        "{text}"
    );
    assert!(text.contains("Key ID: \"alice#4242\""), "{text}");
    assert!(text.contains("Serial: 4242"), "{text}");
    assert!(
        text.contains(&format!(
            "Valid: from {} to {}",
            date(t - 300),
            date(t + 8 * 3600)
        )),
        "{text}"
    );
    let after = |label: &str| -> Vec<String> {
        let mut it = text.lines().skip_while(|l| l.trim() != label).skip(1);
        let mut v = Vec::new();
        for l in &mut it {
            if l.starts_with("                ") {
                v.push(l.trim().to_string());
            } else {
                break;
            }
        }
        v
    };
    assert_eq!(after("Principals:"), ["alice"], "{text}");
    assert!(text.contains("Critical Options: (none)"), "{text}");
    assert_eq!(
        after("Extensions:"),
        ["permit-port-forwarding", "permit-pty"],
        "{text}"
    );

    // And our own verifier agrees with the real tool.
    let info = verify_issued(&s.ca.public_openssh(), &cert).unwrap();
    assert_eq!((info.principal.as_str(), info.serial), ("alice", 4242));
}

#[test]
fn only_the_mapped_principal_gets_in_and_removing_the_mapping_locks_out_at_once() {
    let Some(s) = start("ERROR", false) else {
        return;
    };
    let (key, public) = s.user_key("k1");
    let (bkey, bpub) = s.user_key("kb");
    s.issue(&key, &public, "alice", 1, now());
    s.issue(&bkey, &bpub, "bob", 2, now());
    assert!(s.whoami(&key).is_some());
    assert_eq!(s.whoami(&bkey), None, "bob is not mapped to this account");

    // Granting bob (principals file now lists both, written by the module) lets him in too ...
    s.map_principals(&["bob", "alice"]);
    assert!(s.whoami(&bkey).is_some());
    // ... and revoking alice (file rewritten without her) refuses her certificate although it is valid.
    s.map_principals(&["bob"]);
    assert_eq!(s.whoami(&key), None);
    assert!(s.whoami(&bkey).is_some());
    // An empty mapping (header only) means nobody by certificate.
    s.map_principals(&[]);
    assert_eq!(s.whoami(&bkey), None);
}

#[test]
fn a_reissued_certificate_for_the_same_person_lands_in_the_same_account() {
    let Some(s) = start("ERROR", false) else {
        return;
    };
    let (k1, p1) = s.user_key("k1");
    let (k2, p2) = s.user_key("k2");
    s.issue(&k1, &p1, "alice", 10, now());
    s.issue(&k2, &p2, "alice", 11, now());
    assert_eq!(s.whoami(&k1).as_deref(), Some(s.user.as_str()));
    assert_eq!(s.whoami(&k2).as_deref(), Some(s.user.as_str()));
}

#[test]
fn validity_window_expired_future_and_backdating() {
    let Some(s) = start("INFO", false) else {
        return;
    };
    let (key, public) = s.user_key("k1");
    let t = now();
    // Issued "10 hours ago" with the default 8 h lifetime: expired two hours ago.
    s.issue(&key, &public, "alice", 20, t - 10 * 3600);
    assert_eq!(s.whoami(&key), None, "expired");
    assert!(s
        .log_with("Certificate invalid: expired")
        .contains("Certificate invalid: expired"));
    // Issued by a host whose clock is 10 minutes ahead: window starts 5 minutes in the future.
    s.issue(&key, &public, "alice", 21, t + 600);
    assert_eq!(s.whoami(&key), None, "not yet valid");
    assert!(s
        .log_with("Certificate invalid: not yet valid")
        .contains("Certificate invalid: not yet valid"));
    // The 5 minute backdating absorbs a host clock up to 5 minutes ahead of the server's.
    s.issue(&key, &public, "alice", 22, t + 240);
    assert!(
        s.whoami(&key).is_some(),
        "host clock 4 minutes ahead of the server is tolerated"
    );
    // Right now, of course.
    s.issue(&key, &public, "alice", 23, t);
    assert!(s.whoami(&key).is_some());
}

#[test]
fn certificates_from_another_ca_are_refused_and_so_is_one_with_a_swapped_key() {
    let Some(s) = start("ERROR", false) else {
        return;
    };
    let (key, public) = s.user_key("k1");
    let evil = CaKey::generate().unwrap();
    let issued =
        issue_user_certificate(&evil, &CertRequest::new("alice", public.clone(), 30, now()))
            .unwrap();
    std::fs::write(format!("{key}-cert.pub"), &issued.certificate_openssh).unwrap();
    assert_eq!(s.whoami(&key), None, "another CA");
    // A certificate for somebody else's key cannot be used with ours (possession is proven by the key).
    let (other, other_pub) = s.user_key("k2");
    s.issue(&other, &other_pub, "alice", 31, now());
    std::fs::copy(format!("{other}-cert.pub"), format!("{key}-cert.pub")).unwrap();
    assert_eq!(s.whoami(&key), None, "stolen certificate text");
}

#[test]
fn extensions_pty_and_port_forwarding_work_but_agent_forwarding_does_not() {
    let Some(s) = start("ERROR", true) else {
        return;
    };
    let (key, public) = s.user_key("k1");
    s.issue(&key, &public, "alice", 40, now());

    // permit-pty: a terminal is allocated.
    let (ok, out, err) = s.ssh(&key, &["-tt"], &["tty"]);
    assert!(ok && out.contains("/dev/pts/"), "pty: {out:?} {err:?}");
    // permit-port-forwarding: a direct-tcpip channel to sshd's own port shows its banner.
    let (ok, out, err) = s.ssh(&key, &["-W", &format!("127.0.0.1:{}", s.port)], &[]);
    assert!(
        ok && out.starts_with("SSH-2.0-OpenSSH"),
        "forwarding: {out:?} {err:?}"
    );
    // No permit-agent-forwarding: although the client forwards its agent (-A), the server sets no socket.
    let (ok, out, err) = s.ssh(&key, &["-A"], &["echo", "SOCK=${SSH_AUTH_SOCK}."]);
    assert!(
        ok && out.trim() == "SOCK=.",
        "agent forwarding must not be granted: {out:?} {err:?}"
    );

    // Controls that make the three checks above meaningful. A certificate signed by ssh-keygen with the
    // default extensions does get an agent socket ...
    let d = s.d();
    std::fs::write(
        format!("{d}/ca"),
        s.ca.private_openssh_zeroizing().as_bytes(),
    )
    .unwrap();
    sh(&format!("chmod 600 {d}/ca"));
    let (ckey, cpub) = s.user_key("k2");
    std::fs::write(format!("{d}/k2.pub"), &cpub).unwrap();
    sh(&format!(
        "ssh-keygen -q -s {d}/ca -I alice#41 -z 41 -n alice -V +1h {d}/k2.pub"
    ));
    let (ok, out, err) = s.ssh(&ckey, &["-A"], &["echo", "SOCK=${SSH_AUTH_SOCK}."]);
    assert!(
        ok && out.trim().len() > "SOCK=.".len(),
        "control: ssh-keygen default extensions allow the agent: {out:?} {err:?}"
    );
    // ... and one signed with `-O clear` (no extensions at all, what a bare `ssh-key` builder makes) gets neither pty nor forwarding.
    sh(&format!(
        "ssh-keygen -q -s {d}/ca -I alice#42 -z 42 -n alice -V +1h -O clear {d}/k2.pub"
    ));
    let (_, out, err) = s.ssh(&ckey, &["-tt"], &["tty"]);
    assert!(
        !out.contains("/dev/pts/"),
        "control: without permit-pty there is no terminal: {out:?} {err:?}"
    );
    let (_, out, _) = s.ssh(&ckey, &["-W", &format!("127.0.0.1:{}", s.port)], &[]);
    assert!(
        !out.starts_with("SSH-2.0"),
        "control: without permit-port-forwarding no forwarding: {out:?}"
    );
}

#[test]
fn the_sshd_info_log_line_of_a_login_parses_back_to_the_issuance_record() {
    let Some(s) = start("INFO", false) else {
        return;
    };
    let (key, public) = s.user_key("k1");
    let issued =
        issue_user_certificate(&s.ca, &CertRequest::new("alice", public, 4711, now())).unwrap();
    std::fs::write(format!("{key}-cert.pub"), &issued.certificate_openssh).unwrap();
    assert!(s.whoami(&key).is_some());
    // An ordinary key login (no certificate) on the same server must not parse as a certificate login.
    let log = s.log_with("Accepted publickey");
    let line = log
        .lines()
        .find(|l| l.contains("Accepted publickey"))
        .expect("Accepted line");
    let a = parse_accepted_line(line).unwrap_or_else(|| panic!("not parsed: {line}"));
    assert_eq!(a.account, s.user);
    assert_eq!(a.key_id, issued.record.key_id);
    assert_eq!(a.serial, issued.record.serial);
    assert_eq!(a.ca_fingerprint, s.ca.fingerprint());
    assert_eq!(
        username_from_key_id(&a.key_id),
        Some(("alice".to_string(), 4711))
    );
}

#[test]
fn an_ordinary_key_login_line_is_not_taken_for_a_certificate_login() {
    let Some(s) = start("INFO", false) else {
        return;
    };
    let (key, public) = s.user_key("plain");
    // Put the plain key into the account's authorized_keys and log in without any certificate.
    let home = format!("/home/{}", s.user);
    sh(&format!(
        "mkdir -p {home}/.ssh && chmod 700 {home}/.ssh && echo '{}' > {home}/.ssh/authorized_keys && chmod 600 {home}/.ssh/authorized_keys && chown -R {}: {home}/.ssh",
        public.trim(),
        s.user
    ));
    let _ = std::fs::remove_file(format!("{key}-cert.pub"));
    assert_eq!(
        s.whoami(&key).as_deref(),
        Some(s.user.as_str()),
        "{}",
        s.log()
    );
    let log = s.log_with("Accepted publickey");
    let line = log
        .lines()
        .find(|l| l.contains("Accepted publickey"))
        .expect("Accepted line");
    assert!(line.contains("ssh2: ED25519 SHA256:"), "{line}");
    assert_eq!(parse_accepted_line(line), None, "{line}");
}
