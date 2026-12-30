//! The whole organization story on one machine, with nothing faked on the way:
//!
//!   host (organization file, CA)  --TLS, pinned fingerprint-->  member PC (MemberService)
//!                 |                                                   |
//!                 | enrol / allow / deny over SSH                     | ssh with the certificate
//!                 v                                                   v
//!               a real `sshd` (own config, own port, real accounts) <-------
//!
//! It needs `/usr/sbin/sshd`, `ssh-keygen` and root (it creates and deletes Linux accounts); without them it
//! skips itself. Run it with `cargo test -p ess-app --features host org::e2e -- --nocapture` to read the
//! transcript: every step prints what happened and what was checked.

use super::{link, Found, OrgService};
use crate::member::MemberService;
use ess_core::keys::{generate_key, EphemeralKey};
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_host::ca::{issue_user_certificate, CaKey, CertRequest};
use ess_ssh::{org_access, org_check_login, org_enroll, org_scan, scan_host_key, AccessOp, ChangeOutcome, OrgPaths, SshdPaths, Timeouts};
use serde_json::Value;
use std::net::TcpListener as StdListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SUDO_PW: &str = "Sudo-pass-1";
const ORG_PW: &str = "correct horse battery staple";
const DEFAULT_PW: &str = "Welcome-Acme-2026";

macro_rules! say {
    ($($t:tt)*) => { println!("   {}", format!($($t)*)) };
}
macro_rules! step {
    ($($t:tt)*) => { println!("\n== {}", format!($($t)*)) };
}

pub(super) fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn sh(cmd: &str) {
    let st = Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    assert!(st.success(), "failed: {cmd}");
}

fn sh_out(cmd: &str) -> String {
    let o = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// A throw-away `sshd` of its own (own port, own config, own CA and principals paths) on this machine.
struct Sshd {
    child: Child,
    admin: String,
    port: u16,
    dir: tempfile::TempDir,
    server: Server,
    key: KeyEntry,
    paths: OrgPaths,
    accounts: Mutex<Vec<String>>,
}

impl Sshd {
    async fn start() -> Option<Self> {
        let have = Path::new("/usr/sbin/sshd").exists() && Command::new("ssh-keygen").arg("-?").output().is_ok() && Command::new("id").arg("-u").output().ok()?.stdout == b"0\n";
        if !have {
            if std::env::var_os("ESS_REQUIRE_REAL").is_some() {
                panic!("ESS_REQUIRE_REAL is set, but sshd, ssh-keygen or root not available");
            }
            eprintln!("SKIP: sshd, ssh-keygen or root not available");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let admin = format!("essad{}e2e", std::process::id() % 100000);
        let key = generate_key("it", 1_700_000_000).unwrap();
        sh(&format!("useradd -m -s /bin/bash {admin} && usermod -p '*' {admin}"));
        sh(&format!("echo '{admin}:{SUDO_PW}' | chpasswd"));
        std::fs::write(format!("/etc/sudoers.d/ess-test-{admin}"), format!("{admin} ALL=(ALL) ALL\n")).unwrap();
        sh(&format!("chmod 440 /etc/sudoers.d/ess-test-{admin}"));
        let home = format!("/home/{admin}");
        sh(&format!("mkdir -p {home}/.ssh && chmod 700 {home}/.ssh && cat > {home}/.ssh/authorized_keys <<'EOF'\n{}\nEOF\nchmod 600 {home}/.ssh/authorized_keys && chown -R {admin}: {home}/.ssh", key.public_openssh));
        let d = dir.path().display().to_string();
        sh(&format!("ssh-keygen -q -t ed25519 -N '' -f {d}/host_key"));
        sh("mkdir -p /run/sshd");
        std::fs::create_dir_all(format!("{d}/sshd_config.d")).unwrap();
        let base = format!("/etc/ssh/ess-test-e2e-{}", std::process::id());
        for _ in 0..5 {
            let port = StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            std::fs::write(
                format!("{d}/sshd_config"),
                format!("Include {d}/sshd_config.d/*.conf\nPort {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_key\nPidFile {d}/sshd.pid\nPasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes yes\nLogLevel INFO\nSubsystem sftp /usr/lib/openssh/sftp-server\n{}", loopback_exemption()),
            )
            .unwrap();
            let mut child = Command::new("/usr/sbin/sshd").args(["-D", "-E", &format!("{d}/sshd.log"), "-f", &format!("{d}/sshd_config")]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
            for _ in 0..100 {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    let hk = scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(5)).await.unwrap();
                    let mut data = VaultData::default();
                    let kid = data.add_key(key.clone());
                    let sid = data.add_server(NewServer { name: "web".into(), host: "127.0.0.1".into(), port, user: admin.clone(), key_id: kid, tags: vec![], authorized_options: None }).unwrap();
                    data.server_mut(&sid).unwrap().host_key_fingerprint = Some(hk.fingerprint);
                    let server = data.server(&sid).unwrap().clone();
                    let paths = OrgPaths {
                        org_label: String::new(),
                        ca_pub: format!("{base}/ess_ca.pub"),
                        principals_dir: format!("{base}/auth_principals"),
                        emergency_dir: format!("{base}/ess-emergency"),
                        sshd: SshdPaths { conf: format!("{d}/sshd_config"), dropin_dir: format!("{d}/sshd_config.d"), backup_dir: format!("{d}/ess-backup"), sshd_args: format!("-f {d}/sshd_config"), reload_pidfile: format!("{d}/sshd.pid"), restore_after_secs: 8 },
                    };
                    return Some(Self { child, admin, port, dir, server, key, paths, accounts: Mutex::new(vec![]) });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("sshd did not start");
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
        let n = format!("esse{}{tag}", std::process::id() % 100000);
        self.accounts.lock().unwrap().push(n.clone());
        n
    }

    fn log(&self) -> String {
        std::fs::read_to_string(format!("{}/sshd.log", self.dir.path().display())).unwrap_or_default()
    }

    /// As a member would: the server entry from the host's answer, the member's key and certificate, a real ssh login.
    async fn login(&self, srv: &Server, key: &KeyEntry, account: &str) -> Result<String, ess_core::Error> {
        org_check_login(srv, account, key, &[], Timeouts::default()).await
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for u in self.accounts.lock().unwrap().iter().chain(std::iter::once(&self.admin)) {
            let _ = Command::new("pkill").args(["-KILL", "-u", u]).output();
            let _ = Command::new("userdel").args(["-f", "-r", u]).output();
            let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-{u}"));
        }
        let _ = std::fs::remove_file(format!("/etc/sudoers.d/ess-test-{}", self.admin));
        if let Some(b) = Path::new(&self.paths.ca_pub).parent() {
            let _ = std::fs::remove_dir_all(b);
        }
    }
}

/// A relay between a member PC and the host that writes down every byte it passes: what a network eavesdropper sees.
async fn tap(upstream: String) -> (String, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = l.accept().await else { break };
            let (up, log) = (upstream.clone(), seen2.clone());
            tokio::spawn(async move {
                let Ok(s) = TcpStream::connect(up).await else { return };
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let l1 = log.clone();
                let a = tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    while let Ok(n) = cr.read(&mut b).await {
                        if n == 0 || sw.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                        l1.lock().unwrap().extend_from_slice(&b[..n]);
                    }
                });
                let l2 = log.clone();
                let b2 = tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    while let Ok(n) = sr.read(&mut b).await {
                        if n == 0 || cw.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                        l2.lock().unwrap().extend_from_slice(&b[..n]);
                    }
                });
                let _ = a.await;
                let _ = b2.await;
            });
        }
    });
    (addr, seen)
}

pub(super) fn contains(hay: &[u8], needle: &str) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// OpenSSH 9.8+ refuses a source address for a while after a few failed logins (PerSourcePenalties). This test fails
/// logins on purpose and reconnects from 127.0.0.1 at once, so that address is exempt where the option exists
/// (older versions would reject the unknown option).
fn loopback_exemption() -> &'static str {
    let out = Command::new("ssh").arg("-V").output().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    let Some(v) = out.split("OpenSSH_").nth(1) else { return "" };
    let mut it = v.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse::<u32>().unwrap_or(0));
    if (it.next().unwrap_or(0), it.next().unwrap_or(0)) >= (9, 8) { "PerSourcePenaltyExemptList 127.0.0.0/8,::1\n" } else { "" }
}

/// What the host does when the administrator presses "서버와 맞추기" (same steps as `org_cmds::sync`).
async fn sync(host: &OrgService, fx: &Sshd, server_id: &str) -> Vec<ess_ssh::AccessResult> {
    let scanned = org_scan(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, Timeouts::default()).await.unwrap();
    let found = Found { access: scanned.access.into_iter().collect(), sudo: scanned.sudo.into_iter().collect(), ..Default::default() };
    host.reconcile_access(server_id, &found).unwrap();
    let plan = host.sync_plan_with(server_id, Some(&found)).unwrap();
    let mut ops: Vec<AccessOp> = plan.allow.iter().map(|u| AccessOp::Allow { account: u.clone(), principals: vec![u.clone()], sudo: plan.sudo.contains(u), role: plan.roles.get(u).copied().unwrap_or(ess_ssh::OrgRole::Member) }).collect();
    ops.extend(plan.deny.iter().map(|u| AccessOp::Deny { account: u.clone() }));
    if ops.is_empty() {
        return vec![];
    }
    let results = org_access(&fx.server, &fx.key, &[], Some(SUDO_PW), &fx.paths, &ops, Timeouts::default()).await.unwrap();
    let allowed: Vec<(String, bool)> = results.iter().filter(|r| plan.allow.contains(&r.account)).map(|r| (r.account.clone(), r.ok)).collect();
    let denied: Vec<(String, bool)> = results.iter().filter(|r| plan.deny.contains(&r.account)).map(|r| (r.account.clone(), r.ok)).collect();
    host.record_sync(server_id, true, &allowed).unwrap();
    host.record_sync(server_id, false, &denied).unwrap();
    let sudo_now: Vec<(String, bool)> = results.iter().filter(|r| r.ok || plan.deny.contains(&r.account)).map(|r| (r.account.clone(), r.sudo)).collect();
    host.record_sudo(server_id, &sudo_now).unwrap();
    results
}

/// A member PC walking through the first login. Returns the TOTP secret (what the authenticator app holds).
async fn onboard(pc: &MemberService, username: &str, initial: &str, new_pw: &str) -> Vec<u8> {
    let st = pc.m_login(username, initial, "").await.unwrap();
    assert_eq!(st["stage"], "change_password");
    let st = pc.m_change_password(initial, new_pw).await.unwrap();
    assert_eq!(st["stage"], "totp_setup");
    let info = pc.m_totp_begin().await.unwrap();
    let secret = data_encoding::BASE32_NOPAD.decode(info["secret"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(info["recovery_codes"].as_array().unwrap().len(), 10);
    let st = pc.m_totp_confirm(&ess_host::totp::code_at(&secret, now())).await.unwrap();
    assert_eq!(st["stage"], "ready");
    secret
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn from_creating_the_organization_to_a_member_logging_in_and_being_shut_out_again() {
    let Some(fx) = Sshd::start().await else { return };
    let alice = fx.account("al");
    let bob = fx.account("bo");

    // ---- 1. the host PC: a new organization -------------------------------------------------------------------
    step!("1. 관리자(호스트 PC)가 조직을 만든다");
    let hd = tempfile::tempdir().unwrap();
    let org_file = hd.path().join("organization.ess-org");
    let host = Arc::new(OrgService::new(org_file.clone()));
    let recovery = host.create("Acme", "boss", ORG_PW).unwrap();
    let on_disk = std::fs::read(&org_file).unwrap();
    say!("조직 파일: {} 바이트, 복구 키 {}자 (화면에 한 번만 보임)", on_disk.len(), recovery.len());
    for secret in ["boss", "Acme", "ssh-ed25519", "PRIVATE KEY", ORG_PW] {
        assert!(!contains(&on_disk, secret), "'{secret}' must not be readable in the organization file");
    }
    say!("조직 파일에서 관리자 이름·조직 이름·CA 개인키·비밀번호가 평문으로 보이지 않음 (Argon2id + XChaCha20-Poly1305)");
    let ca_pub = host.ca_public().unwrap();
    say!("조직 CA 공개키: {}…", &ca_pub[..40]);
    host.lock();
    assert!(host.view().is_err(), "a locked organization shows nothing");
    assert!(host.unlock("wrong wrong wrong 1").is_err());
    assert!(host.view().is_err(), "a wrong password opens nothing");
    host.unlock(ORG_PW).unwrap();
    say!("잠그면 아무것도 읽히지 않고, 틀린 비밀번호로는 열리지 않음");

    host.set_settings(Some(DEFAULT_PW), Some(true)).unwrap();

    // ---- 2. the target server --------------------------------------------------------------------------------
    step!("2. 서버를 조직에 넣는다 (서버가 조직 CA 를 믿게 만든다)");
    let web = host.add_server("web", "127.0.0.1", fx.port, "vault-web").unwrap();
    host.set_host_key(&web, fx.server.host_key_fingerprint.as_deref()).unwrap();
    let rep = org_enroll(&fx.server, &fx.key, &[], Some(SUDO_PW), &ca_pub, &fx.paths, Timeouts::default()).await.unwrap();
    assert_eq!(rep.outcome, ChangeOutcome::Applied, "{}", rep.detail);
    fx.settle();
    host.mark_enrolled(&web).unwrap();
    let ca_file = std::fs::read_to_string(&fx.paths.ca_pub).unwrap();
    let dropin = std::fs::read_to_string(format!("{}/00-ess.conf", fx.paths.sshd.dropin_dir)).unwrap();
    say!("서버에 생긴 파일: {} (첫 줄 \"{}\")", fx.paths.ca_pub, ca_file.lines().next().unwrap());
    say!("sshd 설정 조각 00-ess.conf:\n{}", dropin.lines().map(|l| format!("        | {l}")).collect::<Vec<_>>().join("\n"));
    assert!(ca_file.contains(ca_pub.split(' ').nth(1).unwrap()));
    assert!(dropin.contains("TrustedUserCAKeys") && dropin.contains("AuthorizedPrincipalsFile"));
    say!("서버에 비밀은 없다: 놓인 것은 CA 공개키와 '누가 어느 계정으로 들어올 수 있는지' 목록뿐");

    // ---- 3. members and permissions --------------------------------------------------------------------------
    step!("3. 구성원을 만들고 서버 접속 권한을 준다");
    let na = host.add_desk_user(&alice, "127.0.0.1").unwrap();
    let nb = host.add_desk_user(&bob, "127.0.0.0/24").unwrap();
    say!("두 구성원 모두 같은 '사용자 기본 비밀번호'를 받는다 (첫 로그인에서 바꿔야 함): {}", if na.initial_password == nb.initial_password { "같음" } else { "다름" });
    assert_eq!(na.initial_password, DEFAULT_PW);
    let view = host.view().unwrap();
    let alice_id = view.members.iter().find(|m| m.username == alice).unwrap().id.clone();
    let bob_id = view.members.iter().find(|m| m.username == bob).unwrap().id.clone();
    assert!(std::fs::read_dir(&fx.paths.principals_dir).unwrap().flatten().all(|e| e.file_name().to_string_lossy().starts_with('.')), "granting nothing yet: no account, no principals file");
    host.grant(&alice_id, &web, None, false).unwrap();
    host.grant(&bob_id, &web, None, true).unwrap();
    say!("권한: {alice} → web (sudo 없음), {bob} → web (sudo 있음). 아직 서버에는 아무것도 만들어지지 않았다");
    assert!(sh_out(&format!("id -u {alice}")).contains("no such user"), "no account before the sync");

    step!("4. '서버와 맞추기': 서버에 계정과 접속 허용 목록이 생긴다");
    let res = sync(&host, &fx, &web).await;
    for r in &res {
        say!("{} → ok={} created={} sudo={} ({})", r.account, r.ok, r.created, r.sudo, r.message);
        assert!(r.ok && r.created);
    }
    let shadow = |a: &str| sh_out(&format!("getent shadow {a}")).trim().to_string();
    for a in [&alice, &bob] {
        let line = shadow(a);
        let pw = line.split(':').nth(1).unwrap_or("?").to_string();
        assert_eq!(pw, "*ESS*", "no password at all");
        say!("{a}: 비밀번호 필드 '{pw}' (비밀번호가 아예 없음 → 비밀번호 로그인 불가), 홈 {}", sh_out(&format!("getent passwd {a} | cut -d: -f6")).trim());
        let principals = std::fs::read_to_string(format!("{}/{a}", fx.paths.principals_dir)).unwrap();
        assert!(principals.lines().any(|l| l == a));
        say!("{a}: 허용 목록 {}/{a} = [{}]", fx.paths.principals_dir, principals.lines().filter(|l| !l.starts_with('#')).collect::<Vec<_>>().join(", "));
    }
    assert!(!Path::new(&format!("/etc/sudoers.d/ess-{alice}")).exists());
    let sudoers = std::fs::read_to_string(format!("/etc/sudoers.d/ess-{bob}")).unwrap();
    say!("sudo: {alice} 없음 / {bob} /etc/sudoers.d/ess-{bob} = \"{}\" (visudo 검사 후 설치)", sudoers.lines().last().unwrap());
    assert!(sudoers.contains(&format!("{bob} ALL=(ALL) NOPASSWD: ALL")));
    let sl = sh_out(&format!("sudo -l -U {alice}"));
    assert!(sl.contains("not allowed") || sl.contains("is not allowed"), "{sl}");

    // ---- 5. the member's PC: pairing and the first login over the pinned channel ------------------------------
    step!("5. 호스트가 구성원 접속을 받기 시작한다 (지문을 고정한 TLS)");
    let (identity, fp) = host.link_identity().unwrap();
    let h2 = host.clone();
    let handler: ess_link::Handler = Arc::new(move |ip, req| {
        let s = h2.clone();
        Box::pin(async move { link::handle(s, ip, req).await })
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = ess_link::start(listener, &identity, handler.clone()).unwrap();
    let host_addr = server.addr.to_string();
    say!("호스트 {host_addr}  TLS 인증서 지문 {fp}");
    let (tap_addr, wire) = tap(host_addr.clone()).await;
    say!("(중간에 모든 바이트를 기록하는 도청 장치를 {tap_addr} 에 둔다. 구성원은 이 주소로 접속한다)");

    step!("6. 구성원(alice)의 PC 가 호스트에 연결하고 첫 로그인을 한다");
    let md = tempfile::tempdir().unwrap();
    let pc = MemberService::new(md.path().to_path_buf());
    let shown = crate::member::peek(&tap_addr).await.unwrap();
    assert_eq!(shown, fp, "the tap relays, so the member sees the host's own certificate");
    pc.m_connect(&tap_addr, &shown, &alice).unwrap();
    let new_pw = "a brand new passphrase 77";
    let secret = onboard(&pc, &alice, &na.initial_password, new_pw).await;
    say!("기본 비밀번호 로그인 → 새 비밀번호 설정 → 인증 앱 등록(QR/비밀키, 복구 코드 10개) → 첫 코드 확인 → 완료");
    let on_host = host.view().unwrap().members.into_iter().find(|m| m.username == alice).unwrap();
    assert!(on_host.totp_enrolled && !on_host.must_change_password);
    say!("호스트 기록: 2단계 인증 등록 {}, 비밀번호 변경 필요 {}", on_host.totp_enrolled, on_host.must_change_password);

    step!("7. 구성원이 로그인하고 서버 목록을 받고, 접속용 임시 키로 인증서를 받는다");
    // a login in the next step (the setup code used up this one)
    pc.m_logout().await;
    let code = ess_host::totp::code_at(&secret, now() + 30);
    let st = pc.m_login(&alice, new_pw, &code).await.unwrap();
    assert_eq!(st["stage"], "ready");
    say!("비밀번호 + 인증 앱 코드로 로그인 → 단계 {}", st["stage"]);
    // the same code again, from somewhere else (an eavesdropper who saw it, if the channel were not encrypted)
    let pc2dir = tempfile::tempdir().unwrap();
    let pc2 = MemberService::new(pc2dir.path().to_path_buf());
    pc2.m_connect(&host_addr, &fp, &alice).unwrap();
    assert!(pc2.m_login(&alice, new_pw, &code).await.is_err(), "a one-time code works once");
    say!("같은 코드를 다른 곳에서 다시 쓰면 거부됨 (한 번 쓴 시간 구간은 기록해 둠)");
    let list = pc.m_servers().await.unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    say!("받은 서버 목록: {} (권한이 있는 서버만)", list[0]["name"]);
    let (srv, key) = pc.m_issue(&web).await.unwrap();
    let cert_text = key.certificate.clone().unwrap();
    let info = ess_host::ca::verify_issued(&ca_pub, &cert_text).unwrap();
    say!("발급된 인증서: 계정(principal)={} 키ID={} serial={} 유효 {}초 (유효기간 시작은 시계 오차를 위해 5분 앞당김)", info.principal, info.key_id, info.serial, info.valid_before - info.valid_after - 300);
    say!("  확장: {:?} (에이전트·X11·user-rc 전달 없음, critical option 없음), 서명 CA 지문 {}", info.extensions, info.ca_fingerprint);
    assert_eq!(info.principal, alice);
    assert!(info.is_valid_at(now()) && info.valid_before - now() <= 8 * 3600 + 5);
    assert_eq!(srv.host_key_fingerprint, fx.server.host_key_fingerprint, "the server's host key comes from the host, not from first sight");
    let cert_file = fx.dir.path().join("alice-cert.pub");
    std::fs::write(&cert_file, &cert_text).unwrap();
    let l = sh_out(&format!("ssh-keygen -L -f {}", cert_file.display()));
    say!("ssh-keygen -L 로 본 인증서:\n{}", l.lines().map(|x| format!("        | {x}")).collect::<Vec<_>>().join("\n"));
    assert!(l.contains("Type: ssh-ed25519-cert-v01@openssh.com user certificate") && l.contains(&format!("Principals:\n                {alice}")) || l.contains(&alice));

    step!("8. 도청한 사람이 본 것: 구성원↔호스트 통신에 비밀이 실려 있는가");
    let bytes = wire.lock().unwrap().clone();
    say!("도청 장치가 기록한 바이트: {} (TLS 레코드로 시작: {})", bytes.len(), bytes.first() == Some(&0x16));
    for (what, needle) in [
        ("사용자 이름", alice.as_str()),
        ("기본 비밀번호", na.initial_password.as_str()),
        ("새 비밀번호", new_pw),
        ("로그인 코드", code.as_str()),
        ("임시 공개키", "ssh-ed25519"),
        ("인증서", cert_text.split(' ').nth(1).unwrap()),
        ("서버 이름", "web"),
        ("요청 동작 이름", "\"op\""),
    ] {
        assert!(!contains(&bytes, needle), "{what} was visible on the wire");
        say!("  {what}: 안 보임");
    }
    assert!(bytes.len() > 500 && bytes[0] == 0x16 && bytes[1] == 0x03, "it really is a TLS exchange");

    step!("9. 가짜 호스트가 끼어들면: 지문이 다르면 대화 자체를 하지 않는다");
    let imp_id = ess_link::Identity::generate().unwrap();
    let hit = Arc::new(Mutex::new(0u32));
    let hit2 = hit.clone();
    let imp_handler: ess_link::Handler = Arc::new(move |_ip, req| {
        *hit2.lock().unwrap() += 1;
        let _ = req;
        Box::pin(async move { serde_json::json!({ "ok": true }) })
    });
    let imp = ess_link::start(TcpListener::bind("127.0.0.1:0").await.unwrap(), &imp_id, imp_handler).unwrap();
    let pc3dir = tempfile::tempdir().unwrap();
    let pc3 = MemberService::new(pc3dir.path().to_path_buf());
    pc3.m_connect(&imp.addr.to_string(), &fp, &alice).unwrap();
    let err = pc3.m_login(&alice, new_pw, &ess_host::totp::code_at(&secret, now() + 60)).await.unwrap_err().to_string();
    say!("가짜 호스트에 비밀번호를 보내려 하면: \"{err}\"");
    assert_eq!(*hit.lock().unwrap(), 0, "the impostor never received a request, so no password was handed over");
    say!("가짜 호스트가 받은 요청: 0건 (비밀번호가 건너가지 않음)");
    imp.stop();

    // ---- 10. the real login to the server ---------------------------------------------------------------------
    step!("10. 구성원이 인증서로 실제 서버에 ssh 접속한다 (sshd 가 직접 검사)");
    let who = fx.login(&srv, &key, &srv.user).await.unwrap();
    assert_eq!(who, alice);
    say!("접속 성공: 서버에서 whoami = {who}");
    let sshd_log = fx.log();
    let line = sshd_log.lines().rev().find(|l| l.contains("Accepted publickey") && l.contains(&alice)).unwrap_or("");
    say!("서버 sshd 로그: {line}");
    assert!(line.contains(&format!("{alice}#")) && line.contains("CA ED25519"), "the key ID and the CA appear in the log: {line}");

    step!("11. 안 되는 것들: 다른 사람 계정, 다른 CA 의 인증서, 비밀번호");
    let mut as_bob = srv.clone();
    as_bob.user = bob.clone();
    assert!(fx.login(&as_bob, &key, &bob).await.is_err());
    say!("alice 의 인증서로 {bob} 계정 접속: 거부 (허용 목록에 alice 의 이름만 있는 계정에서만 통함)");
    let other_ca = CaKey::generate().unwrap();
    let eph = EphemeralKey::generate(now()).unwrap();
    let forged = issue_user_certificate(&other_ca, &CertRequest::new(&alice, eph.public_openssh(), 9, now())).unwrap();
    let forged_key = eph.with_certificate(&forged.certificate_openssh).unwrap();
    assert!(fx.login(&srv, &forged_key, &alice).await.is_err());
    say!("다른 CA 가 같은 이름({alice})으로 만든 인증서: 거부 (이 서버는 조직 CA 만 믿음)");
    // a certificate tied to an address (the `source-address` option): the server's sshd keeps to it
    let ca = host.with(|s| OrgService::ca(s)).unwrap();
    for (addr, works) in [("10.0.0.0/24", false), ("127.0.0.1", true)] {
        let eph = EphemeralKey::generate(now()).unwrap();
        let c = issue_user_certificate(&ca, &CertRequest::new(&alice, eph.public_openssh(), 10, now()).with_source_address(addr)).unwrap();
        let tied = eph.with_certificate(&c.certificate_openssh).unwrap();
        assert_eq!(fx.login(&srv, &tied, &alice).await.is_ok(), works, "source-address {addr}");
        say!("source-address={addr} 로 묶은 인증서를 127.0.0.1 에서 쓰면: {}", if works { "통과" } else { "서버가 거부" });
    }
    let plain = generate_key("plain", now()).unwrap();
    assert!(fx.login(&srv, &plain, &alice).await.is_err());
    say!("인증서 없이 평범한 ssh 키로 {alice} 계정 접속: 거부 (계정에 authorized_keys 가 없음)");
    assert_eq!(shadow(&alice).split(':').nth(1).unwrap(), "*ESS*");
    say!("비밀번호 로그인: 계정에 비밀번호가 없고 서버도 PasswordAuthentication no");
    let sl = sh_out(&format!("sudo -l -U {alice}"));
    assert!(sl.contains("not allowed"), "{sl}");
    let slb = sh_out(&format!("sudo -l -U {bob}"));
    assert!(slb.contains("NOPASSWD: ALL"), "{slb}");
    say!("sudo: {alice} 는 없음, {bob} 는 NOPASSWD: ALL (권한을 줄 때 '관리자 권한'을 고른 경우만)");

    // ---- 12. grant expiry shortens certificates ----------------------------------------------------------------
    step!("12. 권한에 기간이 있으면 인증서는 그 기간을 넘지 않는다");
    let in_20_min = now() + 20 * 60;
    host.grant(&alice_id, &web, Some(in_20_min), false).unwrap();
    let (_s2, k2) = pc.m_issue(&web).await.unwrap();
    let i2 = ess_host::ca::verify_issued(&ca_pub, k2.certificate.as_deref().unwrap()).unwrap();
    assert!(i2.valid_before <= in_20_min + 1, "a certificate never outlives the permission");
    say!("권한 만료 20분 뒤 → 인증서 유효시간 {}초", i2.valid_before - now());
    host.grant(&alice_id, &web, Some(now() + 120), false).unwrap();
    assert!(pc.m_issue(&web).await.is_err());
    say!("권한이 2분 남으면: 인증서를 내주지 않음");
    host.grant(&alice_id, &web, None, false).unwrap();

    // ---- 13. take access away --------------------------------------------------------------------------------
    step!("13. 권한을 거두면: 이미 받은 인증서도 즉시 못 쓴다");
    host.revoke(&alice_id, &web).unwrap();
    let res = sync(&host, &fx, &web).await;
    for r in &res {
        say!("{} → ok={} ({})", r.account, r.ok, r.message);
        assert!(r.ok);
    }
    assert!(!Path::new(&format!("{}/{alice}", fx.paths.principals_dir)).exists());
    assert!(fx.login(&srv, &key, &alice).await.is_err(), "the certificate the member still holds stopped working at once");
    say!("서버의 허용 목록 파일 삭제 → 아직 유효기간이 남은 인증서로도 접속 거부");
    let after = shadow(&alice);
    say!("계정은 잠금(만료일 1, 로그인 셸 없음)으로 남는다(파일 보호): {after}");
    assert_eq!(after.split(':').nth(7), Some("1"));
    assert!(Path::new(&format!("/home/{alice}")).exists());
    assert!(pc.m_issue(&web).await.is_err());
    let list = pc.m_servers().await.unwrap();
    assert!(list.as_array().unwrap().is_empty());
    say!("호스트도 더는 인증서를 발급하지 않고 서버 목록에서 사라짐");

    step!("14. 구성원을 비활성화하면: 열려 있던 로그인도 끝난다");
    let pcb_dir = tempfile::tempdir().unwrap();
    let pcb = MemberService::new(pcb_dir.path().to_path_buf());
    pcb.m_connect(&host_addr, &fp, &bob).unwrap();
    let secret_b = onboard(&pcb, &bob, &nb.initial_password, "bobs own long passphrase 5").await;
    let _ = secret_b;
    let (srv_b, key_b) = pcb.m_issue(&web).await.unwrap();
    assert_eq!(fx.login(&srv_b, &key_b, &bob).await.unwrap(), bob);
    say!("{bob}: 로그인·인증서·접속 정상");
    host.set_disabled(&bob_id, true).unwrap();
    assert!(pcb.m_servers().await.is_err());
    say!("비활성화한 다음 요청부터: 로그인이 끝남");
    let res = sync(&host, &fx, &web).await;
    assert!(res.iter().all(|r| r.ok));
    assert!(fx.login(&srv_b, &key_b, &bob).await.is_err());
    assert!(!Path::new(&format!("/etc/sudoers.d/ess-{bob}")).exists());
    say!("서버에서도 허용 목록·sudo 파일이 지워져 가지고 있던 인증서로 접속 불가");

    step!("15. 발급 기록(누가·언제·어느 키로)");
    for i in host.view().unwrap().issued {
        say!("serial {} {} 키ID={} 발급 {} 만료 {}", i.serial, i.username, i.key_id, i.issued_at, i.valid_before);
    }
    server.stop();
    println!("\n== 끝: 모든 단계 확인");
}

/// What nothing on the member's PC may keep, and what the host may never say, checked in one place.
#[tokio::test]
async fn the_member_pc_keeps_no_secret_on_disk_and_the_host_answers_every_failure_the_same() {
    let hd = tempfile::tempdir().unwrap();
    let host = Arc::new(OrgService::new(hd.path().join("organization.ess-org")));
    host.create("Acme", "boss", ORG_PW).unwrap();
    host.set_settings(Some(DEFAULT_PW), Some(false)).unwrap();
    host.add_desk_user("carol", "127.0.0.1").unwrap();
    let (identity, fp) = host.link_identity().unwrap();
    let h2 = host.clone();
    let handler: ess_link::Handler = Arc::new(move |ip, req| {
        let s = h2.clone();
        Box::pin(async move { link::handle(s, ip, req).await })
    });
    let server = ess_link::start(TcpListener::bind("127.0.0.1:0").await.unwrap(), &identity, handler).unwrap();
    let addr = server.addr.to_string();
    let call = |v: Value| {
        let (a, f) = (addr.clone(), fp.clone());
        async move { ess_link::call(&a, &f, &v).await.unwrap() }
    };
    let unknown = call(serde_json::json!({ "op": "login", "username": "nobody", "password": "whatever whatever 1" })).await;
    let wrong = call(serde_json::json!({ "op": "login", "username": "carol", "password": "whatever whatever 1" })).await;
    assert_eq!(unknown, wrong, "an unknown name and a wrong password cannot be told apart");
    println!("   없는 이름과 틀린 비밀번호의 응답이 같다: {wrong}");
    for _ in 0..6 {
        call(serde_json::json!({ "op": "login", "username": "carol", "password": "whatever whatever 1" })).await;
    }
    let locked = call(serde_json::json!({ "op": "login", "username": "carol", "password": DEFAULT_PW })).await;
    assert_eq!(locked["ok"], false, "five wrong tries lock the name, even for the right password");
    println!("   5번 틀리면 올바른 비밀번호도 한동안 거부: {locked}");
    let root = call(serde_json::json!({ "op": "login", "username": "boss", "password": ORG_PW })).await;
    assert_eq!(root["ok"], false);
    println!("   조직 root(관리자)는 이 통로로 로그인할 수 없다: {root}");
    server.stop();
}
