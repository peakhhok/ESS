//! Local port forwarding (like `ssh -L`): connections to `127.0.0.1:<local port>` on this PC are
//! carried over an SSH connection and come out at `<dest host>:<dest port>` as seen from the server
//! (`direct-tcpip` channels).
//!
//! * Only the loopback address is ever bound: just programs on this PC can use a forward.
//! * Every forward has its OWN SSH connection (same `connect` as terminals and SFTP, so jump hosts and
//!   host key pinning work the same). It lives until [`ForwardHandle::stop`], until the handle is
//!   dropped, or until the connection breaks (then [`ForwardInfo::phase`] says `Dropped` and why).
//! * Nothing here runs a shell command and nothing is written to the server.
//! * All errors are plain Korean sentences.

use crate::conn::{connect, Session};
use crate::Timeouts;
use ess_core::forward::Forward;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

/// Most connections one forward carries at the same time. More are turned away, so a runaway local
/// program cannot exhaust the server's channels.
pub const MAX_CONNECTIONS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardPhase {
    /// Listening on this PC and connected to the server.
    Running,
    /// The connection to the server broke; nothing listens any more.
    Dropped,
}

/// A snapshot of a running forward, for the screen.
#[derive(Debug, Clone, Serialize)]
pub struct ForwardInfo {
    pub phase: ForwardPhase,
    /// Why it is [`ForwardPhase::Dropped`] (empty while running).
    pub detail: String,
    /// The latest per-connection problem, e.g. the destination refused a connection (the forward
    /// itself keeps working).
    pub last_error: Option<String>,
    /// Connections being carried right now.
    pub active: usize,
    /// Connections carried since it was switched on.
    pub total: u64,
}

struct Status {
    phase: ForwardPhase,
    detail: String,
    last_error: Option<String>,
}

struct Shared {
    status: Mutex<Status>,
    active: AtomicUsize,
    total: AtomicU64,
}

impl Shared {
    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Counts a connection as active for as long as it lives.
struct ActiveGuard(Arc<Shared>);

impl ActiveGuard {
    fn new(shared: &Arc<Shared>) -> Self {
        shared.active.fetch_add(1, Ordering::SeqCst);
        shared.total.fetch_add(1, Ordering::SeqCst);
        Self(shared.clone())
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A switched-on forward. Dropping it also switches it off (the task is told to stop).
pub struct ForwardHandle {
    local_port: u16,
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ForwardHandle {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn info(&self) -> ForwardInfo {
        let st = self.shared.status();
        ForwardInfo {
            phase: st.phase,
            detail: st.detail.clone(),
            last_error: st.last_error.clone(),
            active: self.shared.active.load(Ordering::SeqCst),
            total: self.shared.total.load(Ordering::SeqCst),
        }
    }

    /// Switch it off. When this returns, the local port is closed and the SSH connection is gone.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// "서버 'a'" or, when the message came from a jump host leg, "경유 서버 'b'".
fn who(message: &str, server: &Server) -> String {
    match message.strip_prefix("경유 서버 '").and_then(|m| m.split_once('\'')) {
        Some((name, _)) => format!("경유 서버 '{name}'"),
        None => format!("서버 '{}'", server.name),
    }
}

/// A failed connection attempt, as a sentence a person can act on.
fn explain_connect(err: Error, server: &Server) -> Error {
    match err {
        Error::HostKey(m) => {
            let who = who(&m, server);
            if m.contains("CHANGED") {
                Error::HostKey(format!("{who}의 호스트 키가 처음 확인한 것과 다릅니다. 서버가 바뀌었거나 누군가 가로채고 있을 수 있어 연결하지 않았습니다."))
            } else {
                Error::HostKey(format!("{who}의 호스트 키를 아직 확인하지 않았습니다. 서버 편집 창에서 먼저 확인하세요."))
            }
        }
        Error::Remote(m) => {
            // The jump host sentences are already Korean and say what to fix.
            if m.contains("열어 주지 않았습니다") {
                return Error::Remote(m);
            }
            let who = who(&m, server);
            Error::Remote(if m.contains("authentication rejected") {
                format!("{who}에서 로그인이 거부되었습니다. 이 서버에 쓰는 키나 비밀번호가 맞지 않습니다.")
            } else if m.contains("timed out") {
                format!("{who}에 연결하지 못했습니다. 응답이 없습니다. 주소와 포트, 네트워크를 확인하세요.")
            } else if m.contains("refused") {
                format!("{who}에 연결하지 못했습니다. 그 주소와 포트에서 SSH 서버가 받아 주지 않습니다.")
            } else {
                format!("{who}에 연결하지 못했습니다: {m}")
            })
        }
        other => other,
    }
}

/// Why the server would not open a tunnel to the destination.
fn explain_open(e: &russh::Error, dest: &str) -> String {
    match e {
        russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited) => {
            // old sshd (7.4 and before) answers this way for a destination it could not reach, too
            format!("서버가 {dest} 로의 연결을 거부했습니다. 서버 sshd 의 AllowTcpForwarding 이나 키의 permitopen 설정이 막고 있는지 확인하세요. OpenSSH 7.4 이하 서버는 그 주소에서 기다리는 프로그램이 없을 때도 같은 답을 합니다.")
        }
        russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ConnectFailed) => {
            format!("서버에서 {dest} 에 연결하지 못했습니다. 그 주소와 포트에서 기다리는 프로그램이 없거나 연결이 거부되었습니다.")
        }
        russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ResourceShortage) => {
            "서버가 연결을 더 받을 수 없습니다. 잠시 뒤에 다시 시도하세요.".to_string()
        }
        russh::Error::SendError | russh::Error::Disconnect | russh::Error::HUP => {
            "서버와의 연결이 끊어져 있습니다.".to_string()
        }
        other => format!("서버가 {dest} 로의 연결을 열어 주지 않았습니다: {other}"),
    }
}

/// Listen on the loopback address only: nothing but programs on this PC can reach a forward.
pub(crate) async fn bind_loopback(port: u16) -> Result<TcpListener> {
    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await.map_err(|e| explain_bind(&e, port))
}

fn explain_bind(e: &std::io::Error, port: u16) -> Error {
    use std::io::ErrorKind::*;
    Error::Invalid(match e.kind() {
        AddrInUse => format!("이 PC의 {port}번 포트는 이미 다른 프로그램이 쓰고 있습니다. 다른 출발지 포트를 고르거나 그 프로그램을 끄세요."),
        PermissionDenied => format!(
            "이 PC에서 {port}번 포트를 열 수 없습니다. 다른 프로그램이 쓰고 있거나, 1024 미만 번호라 관리자 권한이 필요한 것일 수 있습니다."
        ),
        _ => format!("이 PC의 {port}번 포트를 열지 못했습니다: {e}"),
    })
}

/// Switch a forward on: open the local port, connect (through the jump hosts, if any), and check
/// once that the server can reach the destination. Fails with a plain Korean sentence when the local
/// port is taken, the server cannot be logged in to, or the destination cannot be reached from it.
pub async fn start_forward(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    fwd: &Forward,
    timeouts: Timeouts,
) -> Result<ForwardHandle> {
    fwd.validate()?;
    let port = fwd.local_port;
    // Done first so "port in use" is answered at once.
    let listener = bind_loopback(port).await?;

    let session = connect(server, key, via, timeouts.connect, true).await.map_err(|e| explain_connect(e, server))?;
    let dest = fwd.dest_label();

    // One test channel: better to say "the destination is not reachable" now than at the first use.
    let probe = tokio::time::timeout(
        timeouts.connect,
        session.channel_open_direct_tcpip(fwd.dest_host.clone(), fwd.dest_port as u32, "127.0.0.1", 0),
    )
    .await;
    match probe {
        Ok(Ok(ch)) => {
            let _ = ch.close().await;
        }
        Ok(Err(e)) => {
            let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            return Err(Error::Remote(explain_open(&e, &dest)));
        }
        Err(_) => {
            let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            return Err(Error::Remote(format!("서버에서 {dest} 에 연결하는 데 시간이 너무 오래 걸립니다. 그 주소에 닿을 수 있는지 확인하세요.")));
        }
    }

    let shared = Arc::new(Shared {
        status: Mutex::new(Status { phase: ForwardPhase::Running, detail: String::new(), last_error: None }),
        active: AtomicUsize::new(0),
        total: AtomicU64::new(0),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(run(listener, Arc::new(session), fwd.dest_host.clone(), fwd.dest_port, dest, shared.clone(), stop_rx));
    Ok(ForwardHandle { local_port: port, shared, stop: stop_tx, task })
}

async fn run(
    listener: TcpListener,
    session: Arc<Session>,
    dest_host: String,
    dest_port: u16,
    dest: String,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    let mut conns: JoinSet<()> = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let dropped = loop {
        tokio::select! {
            // `Err` = the handle is gone: switch off as well.
            _ = stop.changed() => break false,
            _ = tick.tick() => {
                // Reap finished connection tasks; notice a broken SSH connection.
                while conns.try_join_next().is_some() {}
                if session.is_closed() { break true; }
            }
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => {
                    if shared.active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                        shared.status().last_error = Some(format!("동시 연결이 {MAX_CONNECTIONS}개를 넘어 새 연결을 받지 않았습니다."));
                        continue;
                    }
                    let guard = ActiveGuard::new(&shared);
                    conns.spawn(carry(session.clone(), tcp, peer, dest_host.clone(), dest_port, dest.clone(), shared.clone(), guard));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await, // e.g. out of file handles
            },
        }
    };
    // Close the local port first, then end the connections and the SSH link.
    drop(listener);
    conns.shutdown().await;
    if dropped {
        let mut st = shared.status();
        st.phase = ForwardPhase::Dropped;
        st.detail = "서버와의 연결이 끊어졌습니다. 네트워크가 끊겼거나 서버가 연결을 닫았습니다.".to_string();
    }
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
}

/// One accepted local connection: open a channel to the destination and copy both ways.
#[allow(clippy::too_many_arguments)]
async fn carry(
    session: Arc<Session>,
    mut tcp: TcpStream,
    peer: SocketAddr,
    dest_host: String,
    dest_port: u16,
    dest: String,
    shared: Arc<Shared>,
    _guard: ActiveGuard,
) {
    let _ = tcp.set_nodelay(true);
    match session.channel_open_direct_tcpip(dest_host, dest_port as u32, peer.ip().to_string(), peer.port() as u32).await {
        Ok(ch) => {
            let mut stream = ch.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
        }
        Err(e) => {
            // The local program just sees its connection closed; the screen shows why.
            shared.status().last_error = Some(explain_open(&e, &dest));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        let mut d = ess_core::VaultData::default();
        let key_id = d.add_key(ess_core::keys::generate_key("k", 1).unwrap());
        let id = d
            .add_server(ess_core::NewServer { name: "web".into(), host: "h".into(), port: 22, user: "u".into(), key_id, tags: vec![], authorized_options: None })
            .unwrap();
        d.server(&id).unwrap().clone()
    }

    #[test]
    fn connect_errors_become_plain_korean_sentences() {
        let s = server();
        let m = |e| explain_connect(e, &s).to_string();
        assert!(m(Error::Remote("authentication rejected by web (permission denied)".into())).contains("로그인이 거부"));
        assert!(m(Error::Remote("connection to web timed out".into())).contains("응답이 없습니다"));
        assert!(m(Error::Remote("경유 서버 'gate': authentication rejected by gate (permission denied)".into())).contains("경유 서버 'gate'에서 로그인이 거부"));
        assert!(m(Error::HostKey("host key of web CHANGED (pinned a, got b). x".into())).contains("호스트 키가 처음 확인한 것과 다릅니다"));
        assert!(m(Error::HostKey("host key of web is not trusted yet; scan and confirm it first".into())).contains("아직 확인하지 않았습니다"));
        let tunnel = "경유 서버 'gate'가 10.0.0.1:22 로의 연결을 열어 주지 않았습니다 (x): y";
        assert!(m(Error::Remote(tunnel.into())).contains(tunnel), "already Korean: kept as it is");
    }

    #[test]
    fn channel_refusals_name_the_destination() {
        let refused = explain_open(&russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ConnectFailed), "127.0.0.1:9");
        assert!(refused.contains("127.0.0.1:9") && refused.contains("거부"), "{refused}");
        let banned = explain_open(&russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited), "x:1");
        assert!(banned.contains("AllowTcpForwarding"), "{banned}");
    }

    #[tokio::test]
    async fn a_taken_local_port_is_explained_and_only_loopback_is_bound() {
        let first = bind_loopback(0).await.unwrap();
        let addr = first.local_addr().unwrap();
        assert!(addr.ip().is_loopback() && addr.is_ipv4(), "{addr}");
        let e = bind_loopback(addr.port()).await.unwrap_err().to_string();
        assert!(e.contains(&addr.port().to_string()) && e.contains("이미 다른 프로그램"), "{e}");
    }

    #[tokio::test]
    async fn invalid_forwards_are_refused_before_anything_is_opened() {
        let s = server();
        let key = ess_core::keys::generate_key("k", 1).unwrap();
        let f = Forward { id: "i".into(), name: "n".into(), local_port: 0, dest_host: "127.0.0.1".into(), dest_port: 1 };
        assert!(start_forward(&s, &key, &[], &f, Timeouts::default()).await.is_err());
        let f = Forward { local_port: 40000, dest_host: "a b; rm".into(), ..f };
        assert!(start_forward(&s, &key, &[], &f, Timeouts::default()).await.is_err());
    }
}
