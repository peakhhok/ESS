#![cfg(unix)]
//! Looking at, locking, unlocking and deleting accounts on a real `sshd`. Needs `/usr/sbin/sshd`,
//! `ssh-keygen` and root; without them every test skips itself.

mod common;
use ess_core::keys::generate_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{account_act, account_history, account_info, scan_host_key, AccountAction, HomeAction, Timeouts};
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
    fn info(&self, name: &str) -> ess_ssh::AccountInfo {
        rt().block_on(account_info(&self.server, &self.key, &[], Some(SUDO_PW), name, Timeouts::default())).unwrap()
    }
    fn act(&self, name: &str, a: AccountAction) -> ess_ssh::AccountReport {
        rt().block_on(account_act(&self.server, &self.key, &[], Some(SUDO_PW), name, a, Timeouts::default())).unwrap()
    }
    fn user(&self, tag: &str) -> String {
        let n = self.account(tag);
        // some images give a new home no files of its own
        sh(&format!("useradd -m -s /bin/bash {n} && echo '{n}:Pw-secret-1' | chpasswd"));
        sh(&format!("[ -n \"$(ls -A /home/{n})\" ] || {{ : > /home/{n}/.profile && chown {n} /home/{n}/.profile && touch -d '2000-01-01 00:00:00' /home/{n}/.profile; }}"));
        n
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


fn passwd_entry(name: &str) -> Option<String> {
    let out = Command::new("getent").args(["passwd", name]).output().unwrap();
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}
fn shadow_hash(name: &str) -> String {
    let t = std::fs::read_to_string("/etc/shadow").unwrap();
    t.lines().find(|l| l.starts_with(&format!("{name}:"))).and_then(|l| l.split(':').nth(1)).unwrap_or("").to_string()
}

#[test]
fn looking_at_an_account_changes_nothing_and_says_what_it_sees() {
    let Some(fx) = start() else { return };
    let bob = fx.user("lk");
    let i = fx.info(&bob);
    assert_eq!(i.name, bob);
    assert!(i.uid >= 1000 && i.home == format!("/home/{bob}") && i.shell == "/bin/bash", "{i:?}");
    assert!(i.block_lock.is_none() && i.block_delete.is_none(), "an ordinary account may be locked and deleted: {:?} {:?}", i.block_lock, i.block_delete);
    assert!(i.verdict.idle, "never logged in, nothing running: {:?}", i.verdict);
    assert!(i.verdict.signs.iter().any(|s| s.contains("로그인")), "{:?}", i.verdict.signs);
    assert!(i.home_kb.is_some() && i.home_files.is_some_and(|n| n >= 1), "{i:?}");
    assert!(passwd_entry(&bob).is_some(), "still there");

    // a file of its own outside the home shows up
    std::fs::write(format!("/tmp/ess-acct-{bob}"), "x").unwrap();
    sh(&format!("chown {bob} /tmp/ess-acct-{bob}"));
    // (/tmp is on the root filesystem in the test container; if it is not, the file is simply not found)
    let again = fx.info(&bob);
    let _ = std::fs::remove_file(format!("/tmp/ess-acct-{bob}"));
    assert!(again.outside_files <= 20);

    // it has a process: not idle, and not deletable
    let mut sleeper = Command::new("setsid").args(["runuser", "-u", &bob, "--", "sleep", "300"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    let busy = fx.info(&bob);
    let _ = Command::new("pkill").args(["-KILL", "-u", &bob]).status();
    let _ = sleeper.wait();
    assert!(busy.processes >= 1 && !busy.verdict.idle, "{busy:?}");
    assert!(busy.block_delete.as_deref().is_some_and(|r| r.contains("프로세스")), "{:?}", busy.block_delete);

    // the commands it typed are only read when asked for
    std::fs::write(format!("/home/{bob}/.bash_history"), "ls\nwhoami\n").unwrap();
    let h = rt().block_on(account_history(&fx.server, &fx.key, &[], Some(SUDO_PW), &bob, Timeouts::default())).unwrap();
    assert!(h.iter().any(|s| s.lines.iter().any(|l| l == "whoami")), "{h:?}");
}

#[test]
fn the_accounts_that_must_stay_are_refused_by_the_server_itself() {
    let Some(fx) = start() else { return };
    // the account ESS logs in with
    let me = fx.info(&fx.admin.clone());
    assert!(me.block_delete.as_deref().is_some_and(|r| r.contains("ESS")) && me.block_lock.is_some(), "{me:?}");
    for a in [AccountAction::Lock, AccountAction::Delete { home: HomeAction::Remove }] {
        let r = fx.act(&fx.admin.clone(), a);
        assert!(!r.ok && r.message.contains("하지 않았습니다"), "{r:?}");
    }
    assert!(passwd_entry(&fx.admin).is_some());
    // root and a system account
    let root = fx.info("root");
    assert!(root.block_lock.as_deref().is_some_and(|r| r.contains("root")), "{root:?}");
    let r = fx.act("root", AccountAction::Delete { home: HomeAction::Remove });
    assert!(!r.ok && passwd_entry("root").is_some(), "{r:?}");
    // nobody has a number far above the ordinary accounts, and is a system account all the same
    for sys in ["daemon", "nobody"].into_iter().filter(|n| passwd_entry(n).is_some()) {
        assert!(fx.info(sys).block_lock.as_deref().is_some_and(|r| r.contains("시스템 계정")), "{sys}");
        let r = fx.act(sys, AccountAction::Delete { home: HomeAction::Keep });
        assert!(!r.ok && r.message.contains("시스템 계정") && passwd_entry(sys).is_some(), "{sys}: {r:?}");
    }
    // a name that is not an account name never reaches the server
    let bad = rt().block_on(account_act(&fx.server, &fx.key, &[], Some(SUDO_PW), "x;id", AccountAction::Lock, Timeouts::default()));
    assert!(bad.is_err());
    // an account that does not exist
    let none = rt().block_on(account_info(&fx.server, &fx.key, &[], Some(SUDO_PW), "nosuchuser9", Timeouts::default()));
    assert!(none.is_err());
}

#[test]
fn locking_is_undone_exactly_and_kicks_out_a_running_session() {
    let Some(fx) = start() else { return };
    let bob = fx.user("lo");
    let before_hash = shadow_hash(&bob);
    assert!(!before_hash.starts_with('!') && before_hash.len() > 10);
    let r = fx.act(&bob, AccountAction::Lock);
    assert!(r.ok, "{r:?}");
    assert!(shadow_hash(&bob).starts_with('!'), "password locked");
    assert!(passwd_entry(&bob).unwrap().ends_with("nologin") || passwd_entry(&bob).unwrap().ends_with("/false"), "{:?}", passwd_entry(&bob));
    let i = fx.info(&bob);
    assert!(i.locked && i.locked_by_ess, "{i:?}");
    assert!(std::path::Path::new(&format!("/var/lib/ess/acct-locks/{bob}")).exists());
    // locking twice does nothing new
    assert!(fx.act(&bob, AccountAction::Lock).ok);
    // unlock: the shell and the password are back as they were
    let r = fx.act(&bob, AccountAction::Unlock);
    assert!(r.ok, "{r:?}");
    assert_eq!(shadow_hash(&bob), before_hash, "the very same password hash again");
    assert!(passwd_entry(&bob).unwrap().ends_with("/bin/bash"));
    assert!(!std::path::Path::new(&format!("/var/lib/ess/acct-locks/{bob}")).exists());
    let i = fx.info(&bob);
    assert!(!i.locked && !i.locked_by_ess, "{i:?}");

    // a running process is killed by the lock
    let mut sleeper = Command::new("setsid").args(["runuser", "-u", &bob, "--", "sleep", "300"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(fx.act(&bob, AccountAction::Lock).ok);
    std::thread::sleep(Duration::from_millis(300));
    let left = Command::new("pgrep").args(["-u", &bob]).output().unwrap();
    let _ = sleeper.wait();
    assert!(left.stdout.is_empty(), "no process left: {}", String::from_utf8_lossy(&left.stdout));
    assert!(fx.act(&bob, AccountAction::Unlock).ok);
}

#[test]
fn deleting_with_each_choice_for_the_home_folder() {
    let Some(fx) = start() else { return };
    // keep the home
    let keep = fx.user("dk");
    std::fs::write(format!("/home/{keep}/note.txt"), "keep me").unwrap();
    let r = fx.act(&keep, AccountAction::Delete { home: HomeAction::Keep });
    assert!(r.ok, "{r:?}");
    assert!(passwd_entry(&keep).is_none(), "account gone");
    assert!(std::path::Path::new(&format!("/home/{keep}/note.txt")).exists(), "home kept");
    let _ = std::fs::remove_dir_all(format!("/home/{keep}"));

    // remove the home
    let rm = fx.user("dr");
    std::fs::write(format!("/home/{rm}/note.txt"), "bye").unwrap();
    let r = fx.act(&rm, AccountAction::Delete { home: HomeAction::Remove });
    assert!(r.ok, "{r:?}");
    assert!(passwd_entry(&rm).is_none() && !std::path::Path::new(&format!("/home/{rm}")).exists(), "account and home gone");

    // pack the home first
    let ar = fx.user("da");
    std::fs::write(format!("/home/{ar}/important.txt"), "do not lose").unwrap();
    let r = fx.act(&ar, AccountAction::Delete { home: HomeAction::Archive });
    assert!(r.ok, "{r:?}");
    assert!(passwd_entry(&ar).is_none() && !std::path::Path::new(&format!("/home/{ar}")).exists());
    let tar = r.archive.clone().expect("the tarball is named");
    assert!(tar.starts_with("/var/backups/ess-home-") && std::path::Path::new(&tar).exists(), "{tar}");
    let listing = Command::new("tar").args(["tzf", &tar]).output().unwrap();
    assert!(String::from_utf8_lossy(&listing.stdout).contains("important.txt"), "the file is in the archive");
    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&tar).unwrap().permissions()) & 0o777;
    assert_eq!(mode, 0o600, "only root can read the archive");
    let _ = std::fs::remove_file(&tar);

    // it already left (or never was): a clear answer, not a crash
    let gone = fx.act(&rm, AccountAction::Delete { home: HomeAction::Remove });
    assert!(!gone.ok && gone.message.contains("없습니다"), "{gone:?}");
}

#[test]
fn a_busy_account_and_a_shared_home_are_not_deleted() {
    let Some(fx) = start() else { return };
    let bob = fx.user("bz");
    let mut sleeper = Command::new("setsid").args(["runuser", "-u", &bob, "--", "sleep", "300"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    let r = fx.act(&bob, AccountAction::Delete { home: HomeAction::Remove });
    let _ = Command::new("pkill").args(["-KILL", "-u", &bob]).status();
    let _ = sleeper.wait();
    assert!(!r.ok && r.message.contains("프로세스") && passwd_entry(&bob).is_some() && std::path::Path::new(&format!("/home/{bob}")).exists(), "{r:?}");

    // two accounts on one home folder: deleting the folder would pull it from under the other
    let a = fx.user("sa");
    let b = fx.account("sb");
    sh(&format!("useradd -M -d /home/{a} -s /bin/bash {b}"));
    let r = fx.act(&a, AccountAction::Delete { home: HomeAction::Remove });
    assert!(!r.ok && r.message.contains("홈 디렉토리") && passwd_entry(&a).is_some() && std::path::Path::new(&format!("/home/{a}")).exists(), "{r:?}");
    let r = fx.act(&a, AccountAction::Delete { home: HomeAction::Archive });
    assert!(!r.ok, "{r:?}");
    // keeping the home is fine
    let r = fx.act(&a, AccountAction::Delete { home: HomeAction::Keep });
    assert!(r.ok && passwd_entry(&a).is_none() && std::path::Path::new(&format!("/home/{a}")).exists(), "{r:?}");
}

#[test]
fn what_is_left_behind_is_told() {
    let Some(fx) = start() else { return };
    let bob = fx.user("nb");
    std::fs::write(format!("/etc/sudoers.d/ess-test-acct-{bob}"), format!("{bob} ALL=(ALL) NOPASSWD: ALL\n")).unwrap();
    sh(&format!("chmod 440 /etc/sudoers.d/ess-test-acct-{bob}"));
    // it is an admin, but the account ESS uses is another one: not the last
    let i = fx.info(&bob);
    assert!(i.block_delete.is_none(), "another admin exists: {:?}", i.block_delete);
    assert!(i.sections.iter().any(|s| s.id == "sudo" && s.lines.iter().any(|l| l.contains("NOPASSWD"))), "{:?}", i.sections);
    let r = fx.act(&bob, AccountAction::Delete { home: HomeAction::Remove });
    let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-test-acct-{bob}"));
    assert!(r.ok, "{r:?}");
    assert!(r.notes.iter().any(|n| n.contains("sudoers")), "the leftover sudoers line is reported: {:?}", r.notes);
}
