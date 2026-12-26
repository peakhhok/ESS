//! Compatibility check of 일괄 작업 against the sshd of this machine, the way the app does it. Meant for a
//! throw-away test server: run it as root there (it makes test files under /opt and /root and checks them).
//!
//!   batch_dump prepare <keyfile>                  make a key, print its authorized_keys line
//!   batch_dump run <keyfile> <user> [sudopw|-]    log in as <user> and try every kind of job
//!   batch_dump noadmin <keyfile> <user> [sudopw]  an account without administrator rights: nothing may run
//!
//! `ESS_PORT` overrides port 22.

#[cfg(unix)]
mod imp {
    use ess_core::keys::{authorized_line, generate_key};
    use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
    use ess_ssh::{admin_probe, batch_run, local_rel, Admin, BatchOutcome, BatchSend, BatchSpec, IfExists, Source, Timeouts};
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    struct T {
        server: Server,
        key: KeyEntry,
        pw: Option<String>,
        pass: usize,
        fail: usize,
    }

    impl T {
        fn check(&mut self, name: &str, ok: bool, detail: impl FnOnce() -> String) {
            if ok {
                self.pass += 1;
                println!("PASS {name}");
            } else {
                self.fail += 1;
                let d = detail().replace('\n', " / ");
                println!("FAIL {name} :: {}", d.chars().take(600).collect::<String>());
            }
        }

        async fn job(&self, spec: &BatchSpec, save: Option<&Path>) -> Result<BatchOutcome, String> {
            let id: String = format!("{:08x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().subsec_nanos());
            batch_run(&self.server, &self.key, &[], self.pw.as_deref(), spec, &id, save, Timeouts::default()).await.map_err(|e| e.to_string())
        }
    }

    fn bytes(n: usize, seed: u32) -> Vec<u8> {
        (0..n as u32).map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 11) as u8).collect()
    }

    fn local(dir: &Path, name: &str, data: &[u8]) -> Source {
        let path = dir.join(name);
        std::fs::write(&path, data).expect("local file");
        Source::Local { path, size: data.len() as u64, sha256: Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect() }
    }

    fn at(save: &Path, name: &str) -> PathBuf {
        local_rel(name).iter().fold(save.to_path_buf(), |d, p| d.join(p))
    }

    fn same(path: &Path, want: &[u8]) -> bool {
        std::fs::read(path).map(|d| d == want).unwrap_or(false)
    }

    /// Temporary things ESS may have made (whatever the folder).
    fn leftovers() -> Vec<String> {
        let mut v = Vec::new();
        for dir in ["/tmp", "/var/tmp"] {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with("ess-run.") || n.starts_with("ess-up.") || n.starts_with("tmp.") || n.starts_with("ess.") {
                    v.push(format!("{dir}/{n}"));
                }
            }
        }
        v.sort();
        v
    }

    fn brief(o: &BatchOutcome) -> String {
        format!("code={:?} timed_out={} incomplete={} problem={:?} admin={:?} put={:?} fetched={:?} skipped={:?} out={:?}", o.code, o.timed_out, o.incomplete, o.problem, o.admin, o.put, o.fetched, o.skipped, o.output.chars().take(300).collect::<String>())
    }

    fn fine(o: &BatchOutcome) -> bool {
        o.problem.is_none() && !o.incomplete
    }

    async fn everything(t: &mut T, user: &str) {
        let work = PathBuf::from(format!("/root/ess-bt-{user}"));
        let _ = std::fs::remove_dir_all(&work);
        let pc = work.join("pc");
        std::fs::create_dir_all(&pc).expect("work folder");
        let before = leftovers();

        match admin_probe(&t.server, &t.key, &[], t.pw.as_deref(), Timeouts::default()).await {
            Ok(a) => t.check("probe", matches!(a, Admin::Root | Admin::Sudo), || format!("{a:?}")),
            Err(e) => t.check("probe", false, || e.to_string()),
        }

        // 명령 실행
        let spec = BatchSpec { admin: true, timeout_secs: 60, script: Some(("command.sh".into(), "id -u\necho 한글 출력\ndf -h /\nuname -r\n".as_bytes().to_vec())), ..Default::default() };
        match t.job(&spec, None).await {
            Ok(o) => t.check("command as root", fine(&o) && o.code == Some(0) && o.output.lines().any(|l| l.trim() == "0") && o.output.contains("한글 출력") && o.output.contains("Filesystem"), || brief(&o)),
            Err(e) => t.check("command as root", false, || e),
        }

        // 파일 보내기
        let dest = format!("/opt/ess-bt-{user}/a/b");
        let _ = std::fs::remove_dir_all(format!("/opt/ess-bt-{user}"));
        let big = bytes(5_000_000, 1);
        let conf = b"key=value\nsecond=2\n".to_vec();
        let send = |policy: IfExists, conf: &[u8]| BatchSpec {
            admin: true,
            timeout_secs: 120,
            send: Some(BatchSend { dest: dest.clone(), if_exists: Some(policy), mode: Some("640".into()), owner: None, files: vec![("big.bin".into(), local(&pc, "big.bin", &big)), ("설정 파일.conf".into(), local(&pc, "설정 파일.conf", conf))] }),
            ..Default::default()
        };
        match t.job(&send(IfExists::Overwrite, &conf), None).await {
            Ok(o) => {
                t.check("send new files", fine(&o) && o.put.len() == 2 && o.put.iter().all(|p| p.state == "ok"), || brief(&o));
                t.check("sent bytes are the same", same(Path::new(&format!("{dest}/big.bin")), &big) && same(Path::new(&format!("{dest}/설정 파일.conf")), &conf), || brief(&o));
                let m = std::fs::metadata(format!("{dest}/big.bin")).map(|m| (m.uid(), m.mode() & 0o777)).ok();
                t.check("sent owner and mode", m == Some((0, 0o640)), || format!("{m:?}"));
            }
            Err(e) => t.check("send new files", false, || e),
        }
        match t.job(&send(IfExists::Backup, b"changed\n"), None).await {
            Ok(o) => {
                let names: Vec<String> = std::fs::read_dir(&dest).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
                t.check("send with a backup", fine(&o) && o.put.iter().all(|p| p.state == "ok") && names.iter().any(|n| n.starts_with("설정 파일.conf.ess-bak-")) && same(Path::new(&format!("{dest}/설정 파일.conf")), b"changed\n"), || format!("{names:?} {}", brief(&o)));
            }
            Err(e) => t.check("send with a backup", false, || e),
        }
        match t.job(&send(IfExists::Skip, b"other\n"), None).await {
            Ok(o) => t.check("send skips what exists", fine(&o) && o.put.iter().all(|p| p.state == "skipped") && same(Path::new(&format!("{dest}/설정 파일.conf")), b"changed\n"), || brief(&o)),
            Err(e) => t.check("send skips what exists", false, || e),
        }

        // 스크립트 작업
        let data = bytes(20_000_000, 7);
        let script = "set -e\nwc -c < data.bin | tr -d ' ' > result.txt\nmkdir sub\necho deep > sub/deep.log\necho more >> list.txt\ncp data.bin copy.bin\necho ok > '보고 서.txt'\nid -u\necho finished\n";
        let spec = BatchSpec {
            admin: true,
            timeout_secs: 120,
            script: Some(("check.sh".into(), script.as_bytes().to_vec())),
            helpers: vec![("data.bin".into(), local(&pc, "data.bin", &data)), ("list.txt".into(), b"a\n".to_vec().into()), ("keep.txt".into(), b"same\n".to_vec().into())],
            collect_dir: true,
            ..Default::default()
        };
        let got = work.join("got-script");
        match t.job(&spec, Some(&got)).await {
            Ok(o) => {
                t.check("script job runs as root", fine(&o) && o.code == Some(0) && o.output.contains("finished") && o.output.lines().any(|l| l.trim() == "0"), || brief(&o));
                let mut names: Vec<&str> = o.fetched.iter().map(|f| f.name.as_str()).collect();
                names.sort();
                let mut want = vec!["copy.bin", "list.txt", "result.txt", "sub/deep.log", "보고 서.txt"];
                want.sort();
                t.check("only the new and changed files come back", names == want && o.fetched.iter().all(|f| f.saved), || brief(&o));
                t.check("fetched bytes are the same", same(&got.join("copy.bin"), &data) && same(&got.join("result.txt"), b"20000000\n") && same(&got.join("sub").join("deep.log"), b"deep\n") && same(&got.join("list.txt"), b"a\nmore\n"), || brief(&o));
            }
            Err(e) => t.check("script job runs as root", false, || e),
        }
        let spec = BatchSpec { admin: true, timeout_secs: 60, script: Some(("bad.sh".into(), b"echo partial > partial.txt\nexit 7\n".to_vec())), collect_dir: true, ..Default::default() };
        let got = work.join("got-fail");
        match t.job(&spec, Some(&got)).await {
            Ok(o) => t.check("a failing script still gives its files", fine(&o) && o.code == Some(7) && same(&got.join("partial.txt"), b"partial\n"), || brief(&o)),
            Err(e) => t.check("a failing script still gives its files", false, || e),
        }
        let spec = BatchSpec { admin: true, timeout_secs: 5, script: Some(("slow.sh".into(), b"echo start\nsleep 40\necho end\n".to_vec())), ..Default::default() };
        let began = Instant::now();
        match t.job(&spec, None).await {
            Ok(o) => {
                let secs = began.elapsed().as_secs();
                t.check("time limit stops the script", secs < 30 && (o.timed_out || matches!(o.code, Some(124 | 137 | 143))) && !o.output.lines().any(|l| l == "end"), || format!("secs={secs} {}", brief(&o)));
            }
            Err(e) => t.check("time limit stops the script", false, || e),
        }

        // 파일 가져오기
        let src = work.join("src");
        std::fs::create_dir_all(&src).expect("source folder");
        let secret = bytes(12_000_000, 3);
        std::fs::write(src.join("secret.bin"), &secret).expect("secret");
        std::fs::set_permissions(src.join("secret.bin"), std::fs::Permissions::from_mode(0o600)).expect("mode");
        std::fs::write(src.join("r_1.log"), b"one\n").expect("log");
        std::fs::write(src.join("r_2.log"), b"two\n").expect("log");
        std::fs::write(src.join("empty.txt"), b"").expect("empty");
        let s = src.display().to_string();
        let spec = BatchSpec { admin: true, timeout_secs: 60, collect_paths: vec![format!("{s}/secret.bin"), format!("{s}/r_*.log"), format!("{s}/empty.txt")], ..Default::default() };
        let got = work.join("got-paths");
        match t.job(&spec, Some(&got)).await {
            Ok(o) => {
                t.check("fetch root-only files and patterns", fine(&o) && o.fetched.len() == 4 && o.fetched.iter().all(|f| f.saved), || brief(&o));
                t.check("fetched paths are the same", same(&at(&got, &format!("{s}/secret.bin")), &secret) && same(&at(&got, &format!("{s}/r_2.log")), b"two\n") && same(&at(&got, &format!("{s}/empty.txt")), b""), || brief(&o));
            }
            Err(e) => t.check("fetch root-only files and patterns", false, || e),
        }

        // a moment for anything the time limit cut off
        tokio::time::sleep(Duration::from_secs(2)).await;
        let new: Vec<String> = leftovers().into_iter().filter(|p| !before.contains(p)).collect();
        t.check("nothing is left in the temporary folders", new.is_empty(), || format!("{new:?}"));
        let _ = std::fs::remove_dir_all(&work);
        let _ = std::fs::remove_dir_all(format!("/opt/ess-bt-{user}"));
    }

    /// Without administrator rights nothing may run or be written.
    async fn refused(t: &mut T) {
        let before = leftovers();
        match admin_probe(&t.server, &t.key, &[], t.pw.as_deref(), Timeouts::default()).await {
            Ok(a) => t.check("probe says no", !matches!(a, Admin::Root | Admin::Sudo), || format!("{a:?}")),
            Err(e) => t.check("probe says no", false, || e.to_string()),
        }
        let mark = "/tmp/essbt-must-not-exist";
        let _ = std::fs::remove_file(mark);
        let spec = BatchSpec { admin: true, timeout_secs: 30, script: Some(("command.sh".into(), format!("touch {mark}\n").into_bytes())), helpers: vec![("h.txt".into(), b"h".to_vec().into())], ..Default::default() };
        match t.job(&spec, None).await {
            Ok(o) => t.check("nothing runs", o.problem.is_some() && !Path::new(mark).exists(), || brief(&o)),
            Err(e) => t.check("nothing runs", !Path::new(mark).exists(), || e),
        }
        let new: Vec<String> = leftovers().into_iter().filter(|p| !before.contains(p)).collect();
        t.check("nothing is left behind", new.is_empty(), || format!("{new:?}"));
    }

    pub async fn main() {
        let a: Vec<String> = std::env::args().skip(1).collect();
        let mode = a.first().map(String::as_str).unwrap_or("");
        if mode == "prepare" {
            let key = generate_key("compat", 1_700_000_000).expect("key");
            std::fs::write(&a[1], serde_json::to_vec(&key).expect("json")).expect("write key");
            println!("{}", authorized_line(&key.public_openssh, None).expect("line"));
            return;
        }
        if (mode != "run" && mode != "noadmin") || a.len() < 3 {
            eprintln!("usage: batch_dump prepare <keyfile> | run <keyfile> <user> [sudopw|-] | noadmin <keyfile> <user> [sudopw]");
            std::process::exit(2);
        }
        let key: KeyEntry = serde_json::from_slice(&std::fs::read(&a[1]).expect("read key")).expect("key json");
        let port: u16 = std::env::var("ESS_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(22);
        let host = match ess_ssh::scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(15)).await {
            Ok(h) => h,
            Err(e) => return println!("FAIL host key :: {e}"),
        };
        let mut data = VaultData::default();
        let key_id = key.id.clone();
        data.keys.push(key.clone());
        let sid = data
            .add_server(NewServer { name: "compat".into(), host: "127.0.0.1".into(), port, user: a[2].clone(), key_id, tags: vec![], authorized_options: None })
            .expect("server");
        data.server_mut(&sid).expect("server").host_key_fingerprint = Some(host.fingerprint);
        let server = data.servers[0].clone();
        let pw = a.get(3).filter(|p| *p != "-").cloned();
        let mut t = T { server, key, pw, pass: 0, fail: 0 };
        let began = Instant::now();
        if mode == "run" {
            everything(&mut t, &a[2]).await;
        } else {
            refused(&mut t).await;
        }
        println!("SUMMARY user={} pass={} fail={} secs={}", a[2], t.pass, t.fail, began.elapsed().as_secs());
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() {
    imp::main().await;
}

#[cfg(not(unix))]
fn main() {
    eprintln!("batch_dump runs on the Linux server it tests");
}
