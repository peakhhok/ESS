//! The channel between a member's PC and the organization's host PC.
//!
//! One request per connection: the client sends one JSON line, the host answers with one JSON line and
//! closes. The connection is TLS 1.3 with a certificate the host made for itself; there is no certificate
//! authority behind it. The client is given the host's *fingerprint* (SHA-256 of the certificate) out of
//! band and refuses any host whose certificate does not match, so nobody in the middle can read the
//! password or the one-time code, and nobody can pretend to be the host.
//!
//! Nothing here knows what the requests mean; the host application supplies a handler.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as provider, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// A request is one line, at most this long. Large enough for a terminal-recording chunk (256 KiB, base64).
pub const MAX_REQUEST: usize = 384 * 1024;
/// An answer is one line, at most this long (a member with many servers gets a long list).
pub const MAX_ANSWER: usize = 1024 * 1024;
/// The whole exchange (handshake, request, answer) must finish within this.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
/// A stranger gets this long to finish the TLS handshake and send the request line.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 256;
/// Connections one address may hold open at the same time; more are dropped without an answer.
pub const PER_IP_OPEN: usize = 32;
/// Connections one address may open per minute; more are dropped without an answer.
/// Sign-in attempts have their own, much tighter limit in the host.
pub const PER_IP_PER_MINUTE: usize = 1500;
const SNI: &str = "ess-host";

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("{0}")]
    Config(String),
    #[error("호스트에 연결하지 못했습니다: {0}")]
    Connect(String),
    #[error("호스트의 지문이 저장해 둔 것과 다릅니다. 중간에 다른 장치가 끼어 있거나 호스트가 바뀌었습니다")]
    WrongHost,
    #[error("호스트가 제때 답하지 않았습니다")]
    Timeout,
    #[error("호스트의 답을 이해하지 못했습니다")]
    BadAnswer,
}

pub type Result<T> = std::result::Result<T, LinkError>;

fn cfg(e: impl std::fmt::Display) -> LinkError {
    LinkError::Config(e.to_string())
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(provider::default_provider())
}

// ---- identity & fingerprint -------------------------------------------------------------------------

/// The host's own TLS certificate and key (DER). Stored inside the encrypted organization file.
#[derive(Clone)]
pub struct Identity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl Identity {
    /// A new self-signed ECDSA P-256 certificate, valid for a long time (the pin, not the dates, is what is trusted).
    pub fn generate() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(cfg)?;
        let mut params = rcgen::CertificateParams::new(vec![SNI.to_string()]).map_err(cfg)?;
        params.distinguished_name.push(rcgen::DnType::CommonName, "ESS organization host");
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2124, 1, 1);
        let cert = params.self_signed(&key).map_err(cfg)?;
        Ok(Self { cert_der: cert.der().to_vec(), key_der: key.serialize_der() })
    }

    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.cert_der)
    }
}

/// `AB:CD:…` (32 pairs): SHA-256 of the certificate.
pub fn fingerprint_of(cert_der: &[u8]) -> String {
    let d = Sha256::digest(cert_der);
    d.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Accepts what a person pastes: with or without colons, spaces, any case. `None` when it is not 64 hex digits.
pub fn normalize_fingerprint(text: &str) -> Option<String> {
    let hex: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != '-').collect::<String>().to_ascii_uppercase();
    let hex = hex.strip_prefix("SHA256").unwrap_or(&hex).to_string();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":"))
}

// ---- client ---------------------------------------------------------------------------------------

#[derive(Debug)]
struct Pinned {
    pin: Vec<u8>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _inter: &[CertificateDer<'_>], _name: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let got = Sha256::digest(end_entity.as_ref());
        // constant-time enough: both are public values
        if got.as_slice() == self.pin.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("pin mismatch".into()))
        }
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn pin_bytes(fingerprint: &str) -> Result<Vec<u8>> {
    let n = normalize_fingerprint(fingerprint).ok_or_else(|| LinkError::Config("호스트 지문 형식이 올바르지 않습니다".into()))?;
    let hex: String = n.chars().filter(|c| *c != ':').collect();
    data_encoding::HEXUPPER.decode(hex.as_bytes()).map_err(cfg)
}

/// What a client needs to know about the host without asking it: used to show the fingerprint the first time.
pub async fn peek_fingerprint(addr: &str) -> Result<String> {
    // Connect with a verifier that accepts anything and only reports the certificate; nothing is sent.
    #[derive(Debug)]
    struct Any(Arc<Mutex<Option<Vec<u8>>>>, rustls::crypto::WebPkiSupportedAlgorithms);
    impl ServerCertVerifier for Any {
        fn verify_server_cert(&self, e: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _n: &ServerName<'_>, _o: &[u8], _t: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> {
            *self.0.lock().unwrap_or_else(|x| x.into_inner()) = Some(e.as_ref().to_vec());
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.1)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.1)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.1.supported_schemes()
        }
    }
    let seen = Arc::new(Mutex::new(None));
    let prov = provider();
    let config = rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(cfg)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any(seen.clone(), prov.signature_verification_algorithms)))
        .with_no_client_auth();
    let exchange = async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| LinkError::Connect(e.to_string()))?;
        let name = ServerName::try_from(SNI).map_err(cfg)?;
        let tls = TlsConnector::from(Arc::new(config)).connect(name, tcp).await.map_err(|e| LinkError::Connect(e.to_string()))?;
        drop(tls);
        Ok::<_, LinkError>(())
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange).await.map_err(|_| LinkError::Timeout)??;
    let der = seen.lock().unwrap_or_else(|x| x.into_inner()).clone().ok_or(LinkError::BadAnswer)?;
    Ok(fingerprint_of(&der))
}

/// Send `request` to the host at `addr` (`host:port`) and return its answer. Fails unless the host's
/// certificate has exactly the fingerprint `pin`.
pub async fn call(addr: &str, pin: &str, request: &Value) -> Result<Value> {
    let prov = provider();
    let verifier = Pinned { pin: pin_bytes(pin)?, algs: prov.signature_verification_algorithms };
    let config = rustls::ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(cfg)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let mut line = serde_json::to_vec(request).map_err(cfg)?;
    if line.len() > MAX_REQUEST {
        return Err(LinkError::Config("요청이 너무 큽니다".into()));
    }
    line.push(b'\n');
    let exchange = async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| LinkError::Connect(e.to_string()))?;
        let name = ServerName::try_from(SNI).map_err(cfg)?;
        let mut tls = TlsConnector::from(Arc::new(config)).connect(name, tcp).await.map_err(|e| {
            let m = e.to_string();
            if m.contains("pin mismatch") || m.contains("invalid peer certificate") {
                LinkError::WrongHost
            } else {
                LinkError::Connect(m)
            }
        })?;
        tls.write_all(&line).await.map_err(|e| LinkError::Connect(e.to_string()))?;
        tls.flush().await.map_err(|e| LinkError::Connect(e.to_string()))?;
        let mut reader = BufReader::new(tls.take(MAX_ANSWER as u64 + 1));
        let mut answer = Vec::new();
        reader.read_until(b'\n', &mut answer).await.map_err(|e| LinkError::Connect(e.to_string()))?;
        if answer.is_empty() || answer.len() > MAX_ANSWER {
            return Err(LinkError::BadAnswer);
        }
        serde_json::from_slice::<Value>(&answer).map_err(|_| LinkError::BadAnswer)
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange).await.map_err(|_| LinkError::Timeout)?
}

// ---- server ---------------------------------------------------------------------------------------

/// What the host does with a request. `peer` is the sender's address.
pub type Handler = Arc<dyn Fn(IpAddr, Value) -> Pin<Box<dyn Future<Output = Value> + Send>> + Send + Sync>;

/// A running listener. Dropping it does not stop it; call [`ServerHandle::stop`].
pub struct ServerHandle {
    pub addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ServerHandle {
    pub fn stop(self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

/// Per address: how many connections in the current minute, and how many are open right now.
#[derive(Default)]
struct Rate {
    seen: HashMap<IpAddr, Window>,
}

struct Window {
    start: Instant,
    count: usize,
    open: usize,
}

impl Rate {
    /// Admit a connection from `ip`, or refuse it (too many this minute, or too many open at once).
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.seen.len() > 10_000 {
            self.seen.retain(|_, w| w.open > 0 || now.duration_since(w.start) < Duration::from_secs(60));
        }
        let w = self.seen.entry(ip).or_insert(Window { start: now, count: 0, open: 0 });
        if now.duration_since(w.start) >= Duration::from_secs(60) {
            w.start = now;
            w.count = 0;
        }
        if w.count >= PER_IP_PER_MINUTE || w.open >= PER_IP_OPEN {
            return false;
        }
        w.count += 1;
        w.open += 1;
        true
    }

    fn release(&mut self, ip: IpAddr) {
        if let Some(w) = self.seen.get_mut(&ip) {
            w.open = w.open.saturating_sub(1);
        }
    }
}

/// Gives the address's open-connection slot back when the exchange ends, however it ends.
struct OpenSlot {
    rate: Arc<Mutex<Rate>>,
    ip: IpAddr,
}

impl Drop for OpenSlot {
    fn drop(&mut self) {
        self.rate.lock().unwrap_or_else(|e| e.into_inner()).release(self.ip);
    }
}

/// Decides, before anything is read or any TLS work is done, whether a connection from this address is served at all.
pub type Admit = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Listen on `listener` with `identity`; every complete request is passed to `handler`.
pub fn start(listener: TcpListener, identity: &Identity, handler: Handler) -> Result<ServerHandle> {
    start_with(listener, identity, handler, None)
}

/// Like [`start`]; with `admit`, a connection from an address it refuses is closed at once, without a TLS handshake
/// (and without counting against anybody's limits), so addresses that can never be served cannot take up the listener.
pub fn start_with(listener: TcpListener, identity: &Identity, handler: Handler, admit: Option<Admit>) -> Result<ServerHandle> {
    let addr = listener.local_addr().map_err(cfg)?;
    let certs = vec![CertificateDer::from(identity.cert_der.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(cfg)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(cfg)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (stop, mut stopped) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let rate = Arc::new(Mutex::new(Rate::default()));
    let task = tokio::spawn(async move {
        loop {
            let (tcp, peer) = tokio::select! {
                r = listener.accept() => match r { Ok(x) => x, Err(_) => { tokio::time::sleep(Duration::from_millis(50)).await; continue } },
                _ = stopped.changed() => return,
            };
            let ip = peer.ip();
            if admit.as_ref().is_some_and(|a| !a(ip)) {
                continue;
            }
            if !rate.lock().unwrap_or_else(|e| e.into_inner()).admit(ip, Instant::now()) {
                continue;
            }
            let open = OpenSlot { rate: rate.clone(), ip };
            let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _open = open;
                let _ = tokio::time::timeout(EXCHANGE_TIMEOUT, serve_one(acceptor, tcp, ip, handler)).await;
            });
        }
    });
    Ok(ServerHandle { addr, stop, task })
}

async fn serve_one(acceptor: TlsAcceptor, tcp: TcpStream, ip: IpAddr, handler: Handler) {
    // A stranger who does not finish the handshake and the request line quickly gives up the slot.
    let first = async {
        let mut tls = acceptor.accept(tcp).await.ok()?;
        let (line, ok) = {
            let mut reader = BufReader::new((&mut tls).take(MAX_REQUEST as u64 + 1));
            let mut line = Vec::new();
            let n = reader.read_until(b'\n', &mut line).await.unwrap_or(0);
            let ok = n > 0 && n <= MAX_REQUEST && line.last() == Some(&b'\n');
            (line, ok)
        };
        ok.then_some((tls, line))
    };
    let Ok(Some((mut tls, line))) = tokio::time::timeout(REQUEST_TIMEOUT, first).await else { return };
    let Ok(request) = serde_json::from_slice::<Value>(&line) else { return };
    let answer = handler(ip, request).await;
    let mut out = serde_json::to_vec(&answer).unwrap_or_default();
    out.push(b'\n');
    let _ = tls.write_all(&out).await;
    let _ = tls.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn echo() -> Handler {
        Arc::new(|ip, req| Box::pin(async move { json!({ "ok": true, "echo": req, "from_loopback": ip.is_loopback() }) }))
    }

    async fn host() -> (ServerHandle, Identity, String) {
        let id = Identity::generate().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h = start(l, &id, echo()).unwrap();
        let addr = h.addr.to_string();
        (h, id, addr)
    }

    #[tokio::test]
    async fn the_right_fingerprint_gets_an_answer_and_a_wrong_one_is_refused_before_anything_is_sent() {
        let (h, id, addr) = host().await;
        let r = call(&addr, &id.fingerprint(), &json!({ "op": "ping" })).await.unwrap();
        assert_eq!(r["echo"]["op"], "ping");
        assert_eq!(r["from_loopback"], true);
        // pasted in a different shape
        let loose = id.fingerprint().replace(':', " ").to_lowercase();
        assert!(call(&addr, &loose, &json!({})).await.is_ok());
        // somebody else's certificate
        let other = Identity::generate().unwrap();
        let err = call(&addr, &other.fingerprint(), &json!({})).await.unwrap_err();
        assert!(matches!(err, LinkError::WrongHost), "{err}");
        // not a fingerprint at all
        assert!(matches!(call(&addr, "hello", &json!({})).await.unwrap_err(), LinkError::Config(_)));
        h.stop();
    }

    #[tokio::test]
    async fn peeking_shows_the_fingerprint_to_confirm_the_first_time() {
        let (h, id, addr) = host().await;
        assert_eq!(peek_fingerprint(&addr).await.unwrap(), id.fingerprint());
        h.stop();
    }

    #[tokio::test]
    async fn a_request_that_is_too_long_or_not_json_gets_no_answer_and_the_host_keeps_working() {
        let (h, id, addr) = host().await;
        let big = json!({ "x": "a".repeat(MAX_REQUEST) });
        assert!(call(&addr, &id.fingerprint(), &big).await.is_err());
        // raw garbage over a valid TLS session
        let prov = provider();
        let v = Pinned { pin: pin_bytes(&id.fingerprint()).unwrap(), algs: prov.signature_verification_algorithms };
        let config = rustls::ClientConfig::builder_with_provider(prov).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(v)).with_no_client_auth();
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let mut tls = TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(SNI).unwrap(), tcp).await.unwrap();
        tls.write_all(b"this is not json\n").await.unwrap();
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got).await;
        assert!(got.is_empty());
        assert!(call(&addr, &id.fingerprint(), &json!({ "op": "ping" })).await.is_ok());
        h.stop();
    }

    #[tokio::test]
    async fn too_many_connections_from_one_address_are_dropped() {
        let (h, id, addr) = host().await;
        let mut refused = 0;
        for _ in 0..PER_IP_PER_MINUTE + 10 {
            if call(&addr, &id.fingerprint(), &json!({})).await.is_err() {
                refused += 1;
            }
        }
        assert!(refused >= 5, "refused {refused}");
        h.stop();
    }

    #[tokio::test]
    async fn an_address_the_host_does_not_admit_is_closed_on_without_a_handshake() {
        let id = Identity::generate().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h = start_with(l, &id, echo(), Some(Arc::new(|ip: IpAddr| !ip.is_loopback()))).unwrap();
        let addr = h.addr.to_string();
        assert!(call(&addr, &id.fingerprint(), &json!({ "op": "ping" })).await.is_err());
        assert!(peek_fingerprint(&addr).await.is_err(), "not even the certificate is shown");
        h.stop();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h = start_with(l, &id, echo(), Some(Arc::new(|ip: IpAddr| ip.is_loopback()))).unwrap();
        assert!(call(&h.addr.to_string(), &id.fingerprint(), &json!({ "op": "ping" })).await.is_ok());
        h.stop();
    }

    #[tokio::test]
    async fn a_terminal_recording_sized_request_and_a_long_answer_get_through() {
        let (h, id, addr) = host().await;
        // 256 KiB of recording is about 350 KB once it is base64 inside a JSON line.
        let chunk = json!({ "op": "rec_data", "data": "A".repeat(350 * 1024) });
        let r = call(&addr, &id.fingerprint(), &chunk).await.unwrap();
        assert_eq!(r["echo"]["data"].as_str().unwrap().len(), 350 * 1024);
        h.stop();
    }

    #[tokio::test]
    async fn one_address_cannot_hold_more_than_a_few_connections_open_and_gives_the_slots_back() {
        let (h, id, addr) = host().await;
        // open connections that never say anything
        let mut idle = Vec::new();
        for _ in 0..PER_IP_OPEN {
            idle.push(TcpStream::connect(&addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // the next one from the same address is dropped without an answer…
        assert!(call(&addr, &id.fingerprint(), &json!({ "op": "ping" })).await.is_err());
        // …and once the idle ones are gone the address can talk again
        drop(idle);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(call(&addr, &id.fingerprint(), &json!({ "op": "ping" })).await.is_ok());
        h.stop();
    }

    #[test]
    fn fingerprints_are_normalised() {
        let f = "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89";
        assert_eq!(normalize_fingerprint(f).unwrap(), f.to_uppercase());
        assert_eq!(normalize_fingerprint(&f.replace(':', "")).unwrap(), f.to_uppercase());
        assert!(normalize_fingerprint("abc").is_none());
        assert!(normalize_fingerprint(&"zz".repeat(32)).is_none());
    }
}
