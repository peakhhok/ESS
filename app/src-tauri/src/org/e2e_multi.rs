//! The organization story on separate machines, with nothing faked on the way:
//!
//!   two "servers" = two Docker containers, each with its own accounts, sudoers and a real OpenSSH server
//!   the host and three member PCs = this process (each PC with its own data folder),
//!   every PC reaches the host and the servers from a different source address (127.0.0.x, through a relay that binds it)
//!
//! It checks what one machine cannot: that a grant on server A does nothing on server B, that a member's
//! address is what the host and the server's sshd really see, and that taking access away on one server leaves
//! the others alone.
//!
//! Needs the containers of `scripts/org-multi-docker.sh` (it starts them, runs this test and removes them), so it
//! is `#[ignore]`d: a plain `cargo test` never touches Docker.

use super::e2e::contains;
use super::{link, Found, OrgService};
use crate::member::MemberService;
use ess_core::keys::generate_key;
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::{org_access, org_check_login, org_enroll, org_scan, scan_host_key, AccessOp, ChangeOutcome, OrgPaths, Timeouts};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket};

const SUDO_PW: &str = "Admin-Sudo-1";
const ORG_PW: &str = "correct horse battery staple";
const DEFAULT_PW: &str = "Welcome-Acme-2026";

macro_rules! say {
    ($($t:tt)*) => { println!("   {}", format!($($t)*)) };
}
macro_rules! step {
    ($($t:tt)*) => { println!("\n== {}", format!($($t)*)) };
}

/// A command inside a container; its output (stdout and stderr).
fn dx(container: &str, cmd: &str) -> String {
    let o = Command::new("docker").args(["exec", container, "sh", "-c", cmd]).output().unwrap();
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// One of the servers: a container with an sshd of its own.
struct Node {
    container: &'static str,
    addr: &'static str,
    port: u16,
    server: Server,
    key: KeyEntry,
    paths: OrgPaths,
}

impl Node {
    async fn new(container: &'static str, addr: &'static str, port: u16) -> Node {
        let up = (0..40).any(|_| {
            let ok = std::net::TcpStream::connect((addr, port)).is_ok();
            if !ok {
                std::thread::sleep(Duration::from_millis(250));
            }
            ok
        });
        assert!(up, "{addr}:{port} is not up: run scripts/org-multi-docker.sh, which starts the containers and this test");
        let key = generate_key("it", 1_700_000_000).unwrap();
        let out = dx(container, &format!("printf '%s\\n' '{}' > /home/essadmin/.ssh/authorized_keys && chown essadmin: /home/essadmin/.ssh/authorized_keys && chmod 600 /home/essadmin/.ssh/authorized_keys && echo installed", key.public_openssh));
        assert!(out.contains("installed"), "{out}");
        let hk = scan_host_key(&[], addr, port, Duration::from_secs(5)).await.unwrap();
        let mut data = VaultData::default();
        let kid = data.add_key(key.clone());
        let sid = data.add_server(NewServer { name: container.into(), host: addr.into(), port, user: "essadmin".into(), key_id: kid, tags: vec![], authorized_options: None }).unwrap();
        data.server_mut(&sid).unwrap().host_key_fingerprint = Some(hk.fingerprint);
        let server = data.server(&sid).unwrap().clone();
        let mut paths = OrgPaths::default();
        paths.sshd.reload_pidfile = "/run/sshd-ess.pid".into();
        paths.sshd.restore_after_secs = 8;
        Node { container, addr, port, server, key, paths }
    }

    fn settle(&self) {
        let mut good = 0;
        for _ in 0..100 {
            if std::net::TcpStream::connect((self.addr, self.port)).is_ok() { good += 1 } else { good = 0 }
            if good >= 2 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn has_account(&self, a: &str) -> bool {
        dx(self.container, &format!("getent passwd {a} >/dev/null && echo yes || echo no")).trim() == "yes"
    }
    fn principals(&self, a: &str) -> Option<String> {
        let o = dx(self.container, &format!("cat {}/{a} 2>/dev/null || echo __none__", self.paths.principals_dir));
        (!o.contains("__none__")).then_some(o)
    }
    fn sudoers(&self, a: &str) -> bool {
        dx(self.container, &format!("test -f /etc/sudoers.d/ess-{a} && echo yes || echo no")).trim() == "yes"
    }
    fn sshd_log(&self) -> String {
        let o = Command::new("docker").args(["logs", self.container]).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
    }

    /// "서버와 맞추기" for this server (the same steps as `org_cmds::sync`).
    async fn sync(&self, host: &OrgService, server_id: &str) -> Vec<ess_ssh::AccessResult> {
        let scanned = org_scan(&self.server, &self.key, &[], Some(SUDO_PW), &self.paths, Timeouts::default()).await.unwrap();
        let found = Found { access: scanned.access.into_iter().collect(), sudo: scanned.sudo.into_iter().collect(), ..Default::default() };
        host.reconcile_access(server_id, &found).unwrap();
        let plan = host.sync_plan_with(server_id, Some(&found)).unwrap();
        let mut ops: Vec<AccessOp> = plan.allow.iter().map(|u| AccessOp::Allow { account: u.clone(), principals: vec![u.clone()], sudo: plan.sudo.contains(u), role: plan.roles.get(u).copied().unwrap_or(ess_ssh::OrgRole::Member) }).collect();
        ops.extend(plan.deny.iter().map(|u| AccessOp::Deny { account: u.clone() }));
        if ops.is_empty() {
            return vec![];
        }
        let results = org_access(&self.server, &self.key, &[], Some(SUDO_PW), &self.paths, &ops, Timeouts::default()).await.unwrap();
        let allowed: Vec<(String, bool)> = results.iter().filter(|r| plan.allow.contains(&r.account)).map(|r| (r.account.clone(), r.ok)).collect();
        let denied: Vec<(String, bool)> = results.iter().filter(|r| plan.deny.contains(&r.account)).map(|r| (r.account.clone(), r.ok)).collect();
        host.record_sync(server_id, true, &allowed).unwrap();
        host.record_sync(server_id, false, &denied).unwrap();
        let sudo_now: Vec<(String, bool)> = results.iter().filter(|r| r.ok || plan.deny.contains(&r.account)).map(|r| (r.account.clone(), r.sudo)).collect();
        host.record_sudo(server_id, &sudo_now).unwrap();
        results
    }
}

/// A relay that opens its outgoing connections from `source` (an address of this machine, 127.0.0.x), so the far
/// end sees that address as the client. Returns the address to connect to.
async fn relay_from(source: &str, upstream: String) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let src: IpAddr = source.parse().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = l.accept().await else { break };
            let up = upstream.clone();
            tokio::spawn(async move {
                let sock = TcpSocket::new_v4().unwrap();
                sock.bind((src, 0).into()).unwrap();
                let Ok(s) = sock.connect(up.parse().unwrap()).await else { return };
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let a = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut cr, &mut sw).await;
                    let _ = sw.shutdown().await;
                });
                let b = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                    let _ = cw.shutdown().await;
                });
                let _ = a.await;
                let _ = b.await;
            });
        }
    });
    addr
}

/// A member's PC: its own data folder, and its own source address towards the host and the servers.
struct Pc {
    name: &'static str,
    ip: &'static str,
    svc: MemberService,
    dir: tempfile::TempDir,
}

impl Pc {
    async fn new(name: &'static str, ip: &'static str, host_addr: &str, fp: &str) -> Pc {
        let dir = tempfile::tempdir().unwrap();
        let svc = MemberService::new(dir.path().to_path_buf());
        let to_host = relay_from(ip, host_addr.to_string()).await;
        let seen = crate::member::peek(&to_host).await.unwrap();
        assert_eq!(seen, fp, "through the relay the PC sees the host's own certificate");
        svc.m_connect(&to_host, &seen, name).unwrap();
        Pc { name, ip, svc, dir }
    }

    /// First login: default password → own password (OTP is off in this scenario).
    async fn onboard(&self, initial: &str, new_pw: &str) {
        let st = self.svc.m_login(self.name, initial, "").await.unwrap();
        assert_eq!(st["stage"], "change_password");
        let st = self.svc.m_change_password(initial, new_pw).await.unwrap();
        assert_eq!(st["stage"], "ready", "{st}");
    }

    async fn server_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.svc.m_servers().await.unwrap().as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect();
        v.sort();
        v
    }

    /// The server entry (and the temporary key with its certificate) a connection would use, reaching `node`
    /// from this PC's own address.
    async fn ticket(&self, server_id: &str, node: &Node, via: &str) -> Result<(Server, KeyEntry), ess_core::Error> {
        let (mut srv, key) = self.svc.m_issue(server_id).await?;
        srv.host = via.split(':').next().unwrap().to_string();
        srv.port = via.split(':').nth(1).unwrap().parse().unwrap();
        srv.host_key_fingerprint = node.server.host_key_fingerprint.clone();
        Ok((srv, key))
    }
}

async fn ssh_as(srv: &Server, key: &KeyEntry, account: &str) -> Result<String, ess_core::Error> {
    org_check_login(srv, account, key, &[], Timeouts::default()).await
}

fn outcome(ok: bool) -> &'static str {
    if ok { "들어감" } else { "거부" }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the containers of scripts/org-multi-docker.sh"]
async fn two_servers_three_member_pcs_each_from_its_own_address() {
    // ---- 0. the machines ---------------------------------------------------------------------------------------
    step!("0. 기계들: 서버 A, 서버 B (각각 따로 만든 컨테이너, 자기만의 계정·sudoers·sshd)");
    let a = Node::new("ess-multi-a", "127.0.0.11", 22201).await;
    let b = Node::new("ess-multi-b", "127.0.0.12", 22202).await;
    for n in [&a, &b] {
        say!("{} {}:{} 호스트 키 {}", n.container, n.addr, n.port, n.server.host_key_fingerprint.as_deref().unwrap_or("?"));
    }
    assert_ne!(a.server.host_key_fingerprint, b.server.host_key_fingerprint, "two machines, two host keys");
    assert_ne!(dx(a.container, "cat /etc/ssh/ssh_host_ed25519_key.pub"), dx(b.container, "cat /etc/ssh/ssh_host_ed25519_key.pub"));
    say!("서버마다 파일 시스템·계정 목록·sshd 가 따로다 (같은 커널·네트워크를 쓰는 컨테이너이므로 주소만 127.0.0.11 / 127.0.0.12 로 나눔)");
    for n in [&a, &b] {
        assert!(!n.has_account("alice") && !n.has_account("bob") && !n.has_account("carol"), "clean machines");
    }

    // ---- 1. organization + servers ----------------------------------------------------------------------------
    step!("1. 관리자가 조직을 만들고 두 서버를 조직에 넣는다");
    let hd = tempfile::tempdir().unwrap();
    let org_file = hd.path().join("organization.ess-org");
    let host = Arc::new(OrgService::new(org_file.clone()));
    host.create("Acme", "boss", ORG_PW).unwrap();
    host.set_settings(Some(DEFAULT_PW), Some(false)).unwrap();
    let ca_pub = host.ca_public().unwrap();
    let mut ids = vec![];
    for n in [&a, &b] {
        let id = host.add_server(n.container, n.addr, n.port, &format!("vault-{}", n.container)).unwrap();
        host.set_host_key(&id, n.server.host_key_fingerprint.as_deref()).unwrap();
        let rep = org_enroll(&n.server, &n.key, &[], Some(SUDO_PW), &ca_pub, &n.paths, Timeouts::default()).await.unwrap();
        assert_eq!(rep.outcome, ChangeOutcome::Applied, "{}", rep.detail);
        n.settle();
        host.mark_enrolled(&id).unwrap();
        let ca_on = dx(n.container, &format!("cat {}", n.paths.ca_pub));
        assert!(ca_on.contains(ca_pub.split(' ').nth(1).unwrap()));
        say!("{}: 조직 CA 공개키를 신뢰하도록 설정됨 ({}, sshd 설정 조각 00-ess.conf)", n.container, n.paths.ca_pub);
        ids.push(id);
    }
    let (id_a, id_b) = (ids[0].clone(), ids[1].clone());

    // ---- 2. members, addresses and grants ----------------------------------------------------------------------
    step!("2. 구성원 3명: 각자 다른 허용 IP, 서버 권한도 서로 다르게");
    // alice: one address, server A only.  bob: a range, A without sudo and B with sudo.  carol: one address, B only.
    host.add_desk_user("alice", "127.0.0.21").unwrap();
    host.add_desk_user("bob", "127.0.0.32/28").unwrap();
    host.add_desk_user("carol", "127.0.0.50").unwrap();
    let view = host.view().unwrap();
    let mid = |n: &str| view.members.iter().find(|m| m.username == n).unwrap().id.clone();
    let (alice_id, bob_id, carol_id) = (mid("alice"), mid("bob"), mid("carol"));
    host.grant(&alice_id, &id_a, None, false).unwrap();
    host.grant(&bob_id, &id_a, None, false).unwrap();
    host.grant(&bob_id, &id_b, None, true).unwrap();
    host.grant(&carol_id, &id_b, None, false).unwrap();
    say!("alice 127.0.0.21 → A / bob 127.0.0.32/28 → A, B(sudo) / carol 127.0.0.50 → B");

    step!("3. '서버와 맞추기'를 서버마다 한다: 계정은 권한이 있는 서버에만 생겨야 한다");
    for (n, id) in [(&a, &id_a), (&b, &id_b)] {
        let res = n.sync(&host, id).await;
        say!("{}: {}", n.container, res.iter().map(|r| format!("{} ok={} created={} sudo={}", r.account, r.ok, r.created, r.sudo)).collect::<Vec<_>>().join(" / "));
        assert!(res.iter().all(|r| r.ok));
    }
    let want = [("alice", true, false), ("bob", true, true), ("carol", false, true)]; // (name, on A, on B)
    for (who, on_a, on_b) in want {
        assert_eq!(a.has_account(who), on_a, "{who} on A");
        assert_eq!(b.has_account(who), on_b, "{who} on B");
        assert_eq!(a.principals(who).is_some(), on_a);
        assert_eq!(b.principals(who).is_some(), on_b);
        say!("{who}: A에 계정 {} / B에 계정 {}", if on_a { "있음" } else { "없음" }, if on_b { "있음" } else { "없음" });
    }
    assert!(!a.sudoers("bob") && b.sudoers("bob"), "bob has sudo on B only");
    assert!(dx(b.container, "sudo -l -U bob").contains("NOPASSWD: ALL"));
    assert!(dx(a.container, "sudo -l -U bob").contains("not allowed"));
    say!("bob 의 sudo: A 에는 없음, B 에는 NOPASSWD: ALL (서버마다 따로 관리됨)");
    for n in [&a, &b] {
        assert_eq!(dx(n.container, "getent shadow alice bob carol | cut -d: -f2 | sort -u | tr '\\n' ' '").trim(), "*ESS*", "no password on any account");
    }
    say!("모든 계정의 비밀번호 필드가 '*ESS*' (비밀번호 로그인 불가)");

    // ---- 4. the host listens; every PC comes from its own address ------------------------------------------------
    step!("4. 호스트가 구성원 접속을 받고, 각 PC 는 자기 주소에서 접속한다");
    let (identity, fp) = host.link_identity().unwrap();
    let h2 = host.clone();
    let handler: ess_link::Handler = Arc::new(move |ip, req| {
        let s = h2.clone();
        Box::pin(async move { link::handle(s, ip, req).await })
    });
    let server = ess_link::start(TcpListener::bind("127.0.0.1:0").await.unwrap(), &identity, handler).unwrap();
    let host_addr = server.addr.to_string();
    let alice = Pc::new("alice", "127.0.0.21", &host_addr, &fp).await;
    let bob = Pc::new("bob", "127.0.0.40", &host_addr, &fp).await;
    let carol = Pc::new("carol", "127.0.0.50", &host_addr, &fp).await;
    let stranger = relay_from("127.0.0.99", host_addr.clone()).await;
    say!("호스트 {host_addr}. PC 주소: alice {} / bob {} / carol {} (모두 다른 PC, 각자 데이터 폴더)", alice.ip, bob.ip, carol.ip);

    step!("5. 허용 IP 밖에서는 로그인 자체가 안 된다 (비밀번호를 맞게 써도)");
    let outsider = |name: &'static str| {
        let (st, fp) = (stranger.clone(), fp.clone());
        async move {
            let dir = tempfile::tempdir().unwrap();
            let pc = MemberService::new(dir.path().to_path_buf());
            pc.m_connect(&st, &fp, name).unwrap();
            (pc.m_login(name, DEFAULT_PW, "").await.unwrap_err().to_string(), dir)
        }
    };
    let (e_right_pw_wrong_ip, _d1) = outsider("alice").await;
    let (e_unknown, _d2) = outsider("nobody").await;
    assert_eq!(e_right_pw_wrong_ip, e_unknown, "wrong address looks exactly like an unknown name");
    say!("127.0.0.99 에서 alice 의 올바른 비밀번호로: \"{e_right_pw_wrong_ip}\" (없는 이름과 같은 응답)");
    for _ in 0..8 {
        let (dir, st, fp2) = (tempfile::tempdir().unwrap(), stranger.clone(), fp.clone());
        let pc = MemberService::new(dir.path().to_path_buf());
        pc.m_connect(&st, &fp2, "alice").unwrap();
        let _ = pc.m_login("alice", "definitely wrong 1", "").await;
    }
    say!("낯선 주소에서 alice 이름으로 틀린 비밀번호를 8번 시도 → alice 는 잠기지 않아야 한다 (아래 로그인으로 확인)");
    // bob from alice's address: not in his range
    {
        let dir = tempfile::tempdir().unwrap();
        let pc = MemberService::new(dir.path().to_path_buf());
        let via = relay_from("127.0.0.21", host_addr.clone()).await;
        pc.m_connect(&via, &fp, "bob").unwrap();
        assert!(pc.m_login("bob", DEFAULT_PW, "").await.is_err());
        say!("bob 이 alice 의 주소(127.0.0.21, 자기 대역 밖)에서: 거부");
    }

    step!("6. 자기 주소에서는 로그인되고, 각자 권한이 있는 서버만 목록에 보인다");
    alice.onboard(DEFAULT_PW, "alice own passphrase 11").await;
    bob.onboard(DEFAULT_PW, "bob own passphrase 22").await;
    carol.onboard(DEFAULT_PW, "carol own passphrase 33").await;
    let (la, lb, lc) = (alice.server_names().await, bob.server_names().await, carol.server_names().await);
    say!("alice: {la:?} / bob: {lb:?} / carol: {lc:?}");
    assert_eq!(la, vec!["ess-multi-a"]);
    assert_eq!(lb, vec!["ess-multi-a", "ess-multi-b"]);
    assert_eq!(lc, vec!["ess-multi-b"]);
    say!("낯선 주소의 시도 8번 뒤에도 alice 가 정상 로그인됨 (남이 이름을 잠글 수 없음)");
    assert!(alice.svc.m_issue(&id_b).await.is_err(), "no certificate for a server the host did not grant");
    assert!(carol.svc.m_issue(&id_a).await.is_err());
    say!("권한 없는 서버의 인증서는 호스트가 아예 내주지 않음 (alice→B, carol→A)");

    // ---- 7. the real ssh matrix ------------------------------------------------------------------------------------
    step!("7. 실제 ssh 접속표: 구성원 × 서버 (인증서를 받아 sshd 가 직접 검사)");
    let direct = |n: &Node| format!("{}:{}", n.addr, n.port);
    let mut table = vec![];
    for (pc, id_ok, node_ok) in [(&alice, &id_a, &a), (&bob, &id_a, &a), (&bob, &id_b, &b), (&carol, &id_b, &b)] {
        let (srv, key) = pc.ticket(id_ok, node_ok, &direct(node_ok)).await.unwrap();
        let who = ssh_as(&srv, &key, pc.name).await.unwrap();
        assert_eq!(who, pc.name);
        table.push(format!("{}→{}: 들어감", pc.name, node_ok.container));
    }
    // a certificate is for a person, not for a server: carrying it to a server that holds no grant for that person fails
    let (srv_a, key_a) = alice.ticket(&id_a, &a, &direct(&b)).await.unwrap();
    assert!(ssh_as(&srv_a, &key_a, "alice").await.is_err());
    table.push("alice→B: 거부".into());
    let (srv_c, key_c) = carol.ticket(&id_b, &b, &direct(&a)).await.unwrap();
    assert!(ssh_as(&srv_c, &key_c, "carol").await.is_err());
    table.push("carol→A: 거부".into());
    for l in &table {
        say!("{l}");
    }
    say!("(alice 의 인증서를 B 에 들고 가도, carol 의 인증서를 A 에 들고 가도 거부 — 서버의 허용 목록에 이름이 없고 계정도 없음)");

    // ---- 8. certificates tied to the member's address -------------------------------------------------------------
    step!("8. 인증서를 허용 IP 에 묶으면(source-address): 인증서와 키를 훔쳐도 다른 주소에서는 서버가 거부한다");
    host.set_cert_policy(None, Some(true)).unwrap();
    for (pc, id, node, good_src, bad_src) in [(&alice, &id_a, &a, "127.0.0.21", "127.0.0.99"), (&bob, &id_a, &a, "127.0.0.40", "127.0.0.21")] {
        let (_, key) = pc.svc.m_issue(id).await.unwrap();
        let info = ess_host::ca::verify_issued(&ca_pub, key.certificate.as_deref().unwrap()).unwrap();
        say!("{}: 인증서의 source-address = {:?}", pc.name, info.source_address);
        assert!(info.source_address.is_some());
        let from_good = relay_from(good_src, direct(node)).await;
        let from_bad = relay_from(bad_src, direct(node)).await;
        let (srv_g, key_g) = pc.ticket(id, node, &from_good).await.unwrap();
        let ok_good = ssh_as(&srv_g, &key_g, pc.name).await.is_ok();
        let (srv_b, key_b) = pc.ticket(id, node, &from_bad).await.unwrap();
        let ok_bad = ssh_as(&srv_b, &key_b, pc.name).await.is_ok();
        say!("{}: 자기 주소 {good_src} 에서 {} / 훔친 인증서를 {bad_src} 에서 쓰면 {}", pc.name, outcome(ok_good), outcome(ok_bad));
        assert!(ok_good && !ok_bad);
    }
    let log = a.sshd_log();
    assert!(log.contains("not from a permitted source address"), "sshd says why it refused:\n{log}");
    say!("서버 A 의 sshd 로그에 거절 이유가 남음: {}", log.lines().rev().find(|l| l.contains("not from a permitted source address")).unwrap_or(""));
    host.set_cert_policy(None, Some(false)).unwrap();

    // ---- 9. take access away on one server only -------------------------------------------------------------------
    step!("9. bob 의 B 권한만 거둔다: B 는 막히고 A 는 그대로");
    let (srv_bb, key_bb) = bob.ticket(&id_b, &b, &direct(&b)).await.unwrap();
    assert!(ssh_as(&srv_bb, &key_bb, "bob").await.is_ok());
    host.revoke(&bob_id, &id_b).unwrap();
    let res = b.sync(&host, &id_b).await;
    assert!(res.iter().all(|r| r.ok));
    assert!(ssh_as(&srv_bb, &key_bb, "bob").await.is_err(), "the certificate bob still holds stopped working on B at once");
    assert!(!b.sudoers("bob") && b.principals("bob").is_none());
    let (srv_ba, key_ba) = bob.ticket(&id_a, &a, &direct(&a)).await.unwrap();
    assert!(ssh_as(&srv_ba, &key_ba, "bob").await.is_ok(), "A is untouched");
    assert!(a.has_account("bob") && a.principals("bob").is_some());
    let (srv_cb, key_cb) = carol.ticket(&id_b, &b, &direct(&b)).await.unwrap();
    assert!(ssh_as(&srv_cb, &key_cb, "carol").await.is_ok(), "carol on B is untouched");
    assert!(bob.svc.m_issue(&id_b).await.is_err());
    say!("bob→B: 서버가 즉시 거부, sudoers·허용 목록 삭제 / bob→A: 그대로 들어감 / carol→B: 그대로 들어감");
    say!("{}", format!("bob 의 서버 목록: {:?}", bob.server_names().await));
    assert_eq!(bob.server_names().await, vec!["ess-multi-a"]);

    // ---- 10. disable a member --------------------------------------------------------------------------------------
    step!("10. carol 을 비활성화: 열려 있던 로그인이 끝나고, 서버에서도 못 들어간다");
    host.set_disabled(&carol_id, true).unwrap();
    assert!(carol.svc.m_servers().await.is_err());
    for (n, id) in [(&a, &id_a), (&b, &id_b)] {
        assert!(n.sync(&host, id).await.iter().all(|r| r.ok));
    }
    assert!(ssh_as(&srv_cb, &key_cb, "carol").await.is_err());
    say!("carol: 호스트 요청 거부, B 의 허용 목록 삭제 → 가지고 있던 인증서로도 접속 불가");
    assert!(ssh_as(&srv_ba, &key_ba, "bob").await.is_ok());
    say!("다른 사람(bob→A)에게는 영향 없음");

    // ---- 11. what the PCs keep -------------------------------------------------------------------------------------
    step!("11. 구성원 PC 의 디스크에 남은 것");
    let secrets = [("alice", "alice own passphrase 11"), ("bob", "bob own passphrase 22"), ("carol", "carol own passphrase 33")];
    for (pc, (_, pw)) in [&alice, &bob, &carol].into_iter().zip(secrets) {
        let mut files = vec![];
        for e in std::fs::read_dir(pc.dir.path()).unwrap().flatten() {
            let p = e.path();
            if Path::new(&p).is_file() {
                files.push(std::fs::read(&p).unwrap());
                say!("{}: {} ({} 바이트)", pc.name, e.file_name().to_string_lossy(), files.last().unwrap().len());
            }
        }
        for bytes in &files {
            for needle in [pw, DEFAULT_PW, "PRIVATE KEY", "ssh-ed25519-cert", "ssh-ed25519 "] {
                assert!(!contains(bytes, needle), "{}'s PC keeps '{needle}' on disk", pc.name);
            }
        }
    }
    say!("세 PC 모두: 비밀번호·기본 비밀번호·개인키·인증서가 파일에 없음 (호스트 주소·지문·이름만)");
    let org_bytes = std::fs::read(&org_file).unwrap();
    // long needles only: a 3-letter name turns up by chance in any few kilobytes of random-looking bytes
    for needle in ["\"username\"", "alice own passphrase", "127.0.0.21", "127.0.0.32/28", "ess-multi-a", "PRIVATE KEY", ORG_PW] {
        assert!(!contains(&org_bytes, needle), "the organization file shows '{needle}'");
    }
    say!("호스트의 조직 파일에서도 구성원 이름·IP·서버 이름·비밀번호가 평문으로 안 보임");

    server.stop();
    println!("\n== 끝: 서버 2대 · PC 3대 · 서로 다른 주소에서 모든 단계 확인");
}
