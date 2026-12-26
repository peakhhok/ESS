#![cfg(unix)]
//! 📜 일괄 작업 on a real `sshd`: files are sent, a script runs (also as root through sudo), files come back.
//! Needs `/usr/sbin/sshd`, `ssh-keygen` and root; without them every test skips itself.

mod common;
use ess_core::keys::generate_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{batch_run, scan_host_key, BatchSend, BatchSpec, IfExists, Source, Timeouts};
use sha2::{Digest, Sha256};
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




/// The tests share /tmp on this machine (the server is this machine), so one runs at a time: one of them counts the run folders.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run(fx: &Fx, sudo: bool, spec: &BatchSpec) -> ess_ssh::BatchOutcome {
    run_save(fx, sudo, spec, None)
}

/// Fetched files are written under `save`.
fn run_save(fx: &Fx, sudo: bool, spec: &BatchSpec, save: Option<&Path>) -> ess_ssh::BatchOutcome {
    let pw = if sudo { Some(SUDO_PW) } else { None };
    rt().block_on(batch_run(&fx.server, &fx.key, &[], pw, spec, "ab01cd02", save, Timeouts::default())).unwrap()
}

/// Where a fetched file landed (a path of the server keeps its folders).
fn at(save: &Path, name: &str) -> std::path::PathBuf {
    ess_ssh::local_rel(name).iter().fold(save.to_path_buf(), |d, p| d.join(p))
}

fn left(pattern: &str) -> usize {
    let o = Command::new("sh").arg("-c").arg(format!("ls -d {pattern} 2>/dev/null | wc -l")).output().unwrap();
    String::from_utf8_lossy(&o.stdout).trim().parse().unwrap()
}

#[test]
fn send_run_and_fetch_over_a_real_login() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let dest = format!("/home/{}/chk", fx.admin);
    let spec = BatchSpec {
        send: Some(BatchSend { dest: dest.clone(), if_exists: Some(IfExists::Backup), mode: Some("755".into()), owner: None, files: vec![("check.sh".into(), b"#!/bin/sh\nuname -n > host.txt\necho \"files: $(ls | tr '\\n' ' ')\"\nexit 3\n".to_vec().into())] }),
        ..Default::default()
    };
    let o = run(&fx, false, &spec);
    assert!(o.problem.is_none() && !o.incomplete, "{o:?}");
    assert_eq!(o.put.len(), 1);
    assert_eq!(o.put[0].state, "ok");
    assert_eq!(o.code, None, "sending alone runs nothing");
    // run it from the folder it was sent to; bring back what it made there
    let spec = BatchSpec {
        script: Some(("run.sh".into(), b"./check.sh\n".to_vec())),
        cwd: Some(dest.clone()),
        collect_paths: vec![format!("{dest}/host.txt")],
        timeout_secs: 20,
        ..Default::default()
    };
    let got = tempfile::tempdir().unwrap();
    let o = run_save(&fx, false, &spec, Some(got.path()));
    assert!(o.problem.is_none() && !o.incomplete, "{o:?}");
    assert_eq!(o.code, Some(3));
    assert!(o.output.contains("check.sh"), "{}", o.output);
    assert_eq!(o.fetched.len(), 1, "{o:?}");
    assert!(!std::fs::read(at(got.path(), &o.fetched[0].name)).unwrap().is_empty());
    // the private folder is not left on the server
    let left = Command::new("sh").arg("-c").arg("ls -d /tmp/ess-run.* 2>/dev/null | wc -l").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&left.stdout).trim(), "0");
}

#[test]
fn a_script_in_its_own_folder_and_run_as_root() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let spec = BatchSpec {
        script: Some(("who.sh".into(), b"id -u > who.txt\necho done\n".to_vec())),
        collect_dir: true,
        admin: true,
        timeout_secs: 20,
        ..Default::default()
    };
    let got = tempfile::tempdir().unwrap();
    let o = run_save(&fx, true, &spec, Some(got.path()));
    assert!(o.problem.is_none() && !o.incomplete, "{o:?}");
    assert_eq!(o.code, Some(0), "{o:?}");
    assert!(o.output.contains("done"));
    assert_eq!(std::fs::read_to_string(got.path().join("who.txt")).expect("who.txt comes back").trim(), "0", "it ran as root");
    // without the password the run is refused cleanly (nothing runs)
    let refused = rt().block_on(batch_run(&fx.server, &fx.key, &[], Some("wrong-password"), &spec, "ab01cd03", None, Timeouts::default())).unwrap();
    assert!(refused.problem.is_some() || refused.code != Some(0), "{refused:?}");
}

#[test]
fn a_slow_script_is_stopped_at_the_time_limit() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let spec = BatchSpec { script: Some(("slow.sh".into(), b"sleep 30\n".to_vec())), timeout_secs: 2, ..Default::default() };
    let t = std::time::Instant::now();
    let o = run(&fx, false, &spec);
    assert!(t.elapsed() < Duration::from_secs(25), "stopped by the limit, not by waiting it out");
    assert!(o.timed_out || o.code == Some(124) || o.code == Some(137), "{o:?}");
}

#[test]
fn large_files_go_as_root_and_keep_sensible_owners() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("srv");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = format!("/home/{}", fx.admin);
    // bytes of every value, well over what one command-line argument may hold (128 KiB)
    let big: Vec<u8> = (0..2_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let send = |dest: String, files: Vec<(String, Vec<u8>)>| BatchSpec {
        admin: true,
        send: Some(BatchSend { dest, if_exists: Some(IfExists::Overwrite), mode: Some("644".into()), owner: None, files: files.into_iter().map(|(n, d)| (n, d.into())).collect() }),
        ..Default::default()
    };
    let admin_uid: u32 = String::from_utf8(Command::new("id").args(["-u", &fx.admin]).output().unwrap().stdout).unwrap().trim().parse().unwrap();

    // a folder only root may write: a new folder and file there are root's and others can read them
    let dest = format!("{}/a/b", root_dir.display());
    let o = run(&fx, true, &send(dest.clone(), vec![("big.bin".into(), big.clone()), ("two.bin".into(), big.clone())]));
    assert!(o.problem.is_none() && !o.incomplete && o.put.iter().all(|p| p.state == "ok"), "{o:?}");
    assert_eq!(std::fs::read(format!("{dest}/big.bin")).unwrap(), big, "every byte arrived");
    let m = std::fs::metadata(format!("{dest}/big.bin")).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o777), (0, 0o644));
    assert_eq!(std::fs::metadata(&dest).unwrap().mode() & 0o777, 0o755, "a new folder is readable");

    // in the account's own home: what is new belongs to the account, not to root
    let o = run(&fx, true, &send(format!("{home}/new/sub"), vec![("x.conf".into(), b"1\n".to_vec())]));
    assert!(o.put.iter().all(|p| p.state == "ok"), "{o:?}");
    for p in [format!("{home}/new"), format!("{home}/new/sub"), format!("{home}/new/sub/x.conf")] {
        assert_eq!(std::fs::metadata(&p).unwrap().uid(), admin_uid, "{p}");
    }
    // a replaced file keeps the owner it had
    std::os::unix::fs::chown(format!("{dest}/two.bin"), Some(admin_uid), None).unwrap();
    let o = run(&fx, true, &send(dest.clone(), vec![("two.bin".into(), b"new\n".to_vec())]));
    assert!(o.put.iter().all(|p| p.state == "ok"), "{o:?}");
    assert_eq!(std::fs::metadata(format!("{dest}/two.bin")).unwrap().uid(), admin_uid);

    // a large helper with a script, as root; what it makes comes back and the folder is gone
    let spec = BatchSpec {
        admin: true,
        script: Some(("check.sh".into(), b"#!/bin/sh\nid -u\nwc -c < data.bin > result.txt\npwd > where.txt\n".to_vec())),
        helpers: vec![("data.bin".into(), big.clone().into())],
        collect_dir: true,
        timeout_secs: 60,
        ..Default::default()
    };
    let got = tempfile::tempdir().unwrap();
    let o = run_save(&fx, true, &spec, Some(got.path()));
    assert!(o.problem.is_none() && !o.incomplete, "{o:?}");
    assert_eq!((o.code, o.output.lines().next()), (Some(0), Some("0")), "{o:?}");
    let file = |n: &str| std::fs::read_to_string(got.path().join(n)).unwrap().trim().to_string();
    assert_eq!(file("result.txt"), big.len().to_string());
    assert!(!Path::new(&file("where.txt")).exists(), "the run folder is removed");
}

/// A file of this computer, as the app hands it over.
fn local(dir: &Path, name: &str, data: &[u8]) -> Source {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    Source::Local { path, size: data.len() as u64, sha256: Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect() }
}

/// Files far beyond the old limits (6 MB sent, 8 MB fetched), both ways, streamed from and to this computer's disk.
#[test]
fn files_of_this_computer_are_streamed_both_ways_without_a_size_limit() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = start() else { return };
    let pc = tempfile::tempdir().unwrap();
    let big: Vec<u8> = (0..30_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 9) as u8).collect();
    let dest = format!("/home/{}/in", fx.admin);
    let (ups, runs) = (left("/var/tmp/ess-up.*"), left("/var/tmp/ess-run.*"));
    let spec = BatchSpec {
        admin: true,
        send: Some(BatchSend { dest: dest.clone(), if_exists: Some(IfExists::Overwrite), mode: None, owner: None, files: vec![("big.bin".into(), local(pc.path(), "big.bin", &big))] }),
        script: Some(("copy.sh".into(), b"cp data.bin out.bin\n".to_vec())),
        helpers: vec![("data.bin".into(), local(pc.path(), "data.bin", &big))],
        collect_dir: true,
        timeout_secs: 120,
        ..Default::default()
    };
    let got = tempfile::tempdir().unwrap();
    let o = run_save(&fx, true, &spec, Some(got.path()));
    assert!(o.problem.is_none() && !o.incomplete && o.code == Some(0), "{:?} {:?} {:?}", o.problem, o.code, o.output);
    assert!(std::fs::read(format!("{dest}/big.bin")).unwrap() == big, "every byte arrived on the server");
    assert_eq!(o.fetched.iter().map(|f| (f.name.as_str(), f.size, f.saved)).collect::<Vec<_>>(), vec![("out.bin", big.len() as u64, true)], "{:?}", o.skipped);
    assert!(std::fs::read(got.path().join("out.bin")).unwrap() == big, "every byte came back");
    assert_eq!((left("/var/tmp/ess-up.*"), left("/var/tmp/ess-run.*")), (ups, runs), "nothing stays on the server");

    // the file changed after it was chosen: nothing is put in place, and the upload is removed all the same
    let chosen = local(pc.path(), "changed.bin", b"before");
    std::fs::write(pc.path().join("changed.bin"), b"after!").unwrap();
    let spec = BatchSpec { admin: true, send: Some(BatchSend { dest: dest.clone(), if_exists: Some(IfExists::Overwrite), mode: None, owner: None, files: vec![("changed.bin".into(), chosen)] }), ..Default::default() };
    let o = run(&fx, true, &spec);
    assert!(o.problem.as_deref().unwrap_or("").contains("원본과 다릅니다"), "{o:?}");
    assert!(!Path::new(&format!("{dest}/changed.bin")).exists());
    assert_eq!(left("/var/tmp/ess-up.*"), ups);

    // sudo that only works on a terminal (RHEL 6, hardened servers)
    let rule = format!("/etc/sudoers.d/ess-test-{}", fx.admin);
    std::fs::write(&rule, format!("Defaults:{0} requiretty\n{0} ALL=(ALL) ALL\n", fx.admin)).unwrap();
    let spec = BatchSpec {
        admin: true,
        script: Some(("sum.sh".into(), b"wc -c < data.bin > n.txt; cp data.bin copy.bin\n".to_vec())),
        helpers: vec![("data.bin".into(), local(pc.path(), "data.bin", &big[..3_000_000]))],
        collect_dir: true,
        timeout_secs: 60,
        ..Default::default()
    };
    let got = tempfile::tempdir().unwrap();
    let o = run_save(&fx, true, &spec, Some(got.path()));
    assert!(o.problem.is_none() && !o.incomplete && o.code == Some(0), "{:?} {:?} {:?}", o.problem, o.code, o.output);
    assert!(std::fs::read(got.path().join("copy.bin")).unwrap() == big[..3_000_000], "intact through a terminal");
    assert_eq!(std::fs::read_to_string(got.path().join("n.txt")).unwrap().trim(), "3000000");
}
