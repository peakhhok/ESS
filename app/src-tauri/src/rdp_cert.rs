//! Who a Windows PC says it is, asked before connecting to it (the Remote Desktop counterpart of an SSH host key).
//!
//! The opening of an RDP connection is spoken just far enough to reach TLS (MS-RDPBCGR 2.2.1.1 and 2.2.1.2), the
//! server's certificate is read, and the connection is dropped. Nothing about the account is sent. The handshake's
//! signature is checked, so the far end really holds the key of the certificate it shows.
//!
//! This only decides what ESS shows and remembers. The connection itself is made by the Windows control, which compares
//! the certificate it is given against the one remembered for that address and warns when they differ.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const CONNECT: Duration = Duration::from_secs(4);
const ANSWER: Duration = Duration::from_secs(6);

/// The certificate a PC showed.
#[derive(Debug, Clone)]
pub struct Seen {
    pub sha256: [u8; 32],
    /// What older Windows keeps in its own list of trusted PCs (current Windows keeps the SHA-256).
    pub sha1: [u8; 20],
    /// The name written in the certificate ("" when it has none).
    pub name: String,
    /// This PC already trusts it (a company certificate for this name): nothing to ask.
    pub windows_trusts: bool,
}

impl Seen {
    pub fn fingerprint(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Certificates waiting for the person's yes, by host id.
pub fn pending() -> &'static Mutex<HashMap<String, Seen>> {
    static PENDING: OnceLock<Mutex<HashMap<String, Seen>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The request that asks the server to continue with TLS or CredSSP: TPKT, X.224 connection request, negotiation request.
const HELLO: [u8; 19] = [3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];

/// Collects what the server shows. Whether to believe it is decided afterwards, by the person.
#[derive(Debug)]
struct Look(Arc<CryptoProvider>);

impl ServerCertVerifier for Look {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Ask `host:port` for its certificate. An error means "could not look" (off, no TLS, too old): the Windows control then
/// does its own checking as before.
pub fn probe(host: &str, port: u16) -> Result<Seen, String> {
    let fail = |e: std::io::Error| e.to_string();
    let addr = (host, port).to_socket_addrs().map_err(fail)?.next().ok_or("no address")?;
    let mut tcp = TcpStream::connect_timeout(&addr, CONNECT).map_err(fail)?;
    tcp.set_read_timeout(Some(ANSWER)).map_err(fail)?;
    tcp.set_write_timeout(Some(ANSWER)).map_err(fail)?;
    tcp.write_all(&HELLO).map_err(fail)?;

    let mut head = [0u8; 4];
    tcp.read_exact(&mut head).map_err(fail)?;
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if head[0] != 3 || !(11..=512).contains(&len) {
        return Err("not a Remote Desktop server".into());
    }
    let mut rest = vec![0u8; len - 4];
    tcp.read_exact(&mut rest).map_err(fail)?;
    // rest: X.224 connection confirm (7 bytes), then the negotiation answer (type, flags, length, protocol)
    if rest[1] != 0xD0 || rest.len() < 15 || rest[7] != 2 || rest[11] == 0 {
        return Err("the server does not use TLS".into());
    }

    let provider = Arc::new(ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Look(provider.clone())))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).unwrap_or_else(|_| ServerName::IpAddress(addr.ip().into()));
    let mut tls = ClientConnection::new(Arc::new(config), name.clone()).map_err(|e| e.to_string())?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(fail)?;
    }
    let chain = tls.peer_certificates().ok_or("no certificate")?;
    let cert = chain.first().ok_or("no certificate")?;
    let windows_trusts = rustls_platform_verifier::Verifier::new(provider)
        .and_then(|v| v.verify_server_cert(cert, &chain[1..], &name, &[], UnixTime::now()))
        .is_ok();
    let mut sha1 = [0u8; 20];
    sha1.copy_from_slice(&sha1::Sha1::digest(cert.as_ref()));
    Ok(Seen { sha256: Sha256::digest(cert.as_ref()).into(), sha1, name: common_name(cert.as_ref()), windows_trusts })
}

/// The certificate's own common name. A certificate lists who issued it before who it is, so the second one found is the
/// subject's (with only one, it is that one). Shown to the person; nothing is decided by it.
fn common_name(der: &[u8]) -> String {
    const OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut found = Vec::new();
    for at in 0..der.len().saturating_sub(OID.len() + 2) {
        if der[at..at + OID.len()] != OID {
            continue;
        }
        let (tag, len) = (der[at + 5], usize::from(der[at + 6]));
        let Some(value) = der.get(at + 7..at + 7 + len) else { continue };
        let text = match tag {
            0x0C | 0x13 | 0x14 | 0x16 if len < 0x80 => String::from_utf8_lossy(value).into_owned(),
            // BMPString: UTF-16, big end first
            0x1E if len < 0x80 => String::from_utf16_lossy(&value.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()),
            _ => continue,
        };
        found.push(text.chars().filter(|c| !c.is_control()).take(80).collect::<String>());
    }
    found.get(1).or_else(|| found.first()).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A stand-in Remote Desktop server: answers the negotiation with `protocol`, then speaks TLS with `cn`'s certificate.
    fn server(protocol: u8, cn: &str) -> (u16, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap().der().to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (der, key) = (cert.clone(), key.serialize_der());
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0u8; 19];
            s.read_exact(&mut hello).unwrap();
            assert_eq!(hello, HELLO);
            s.write_all(&[3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, protocol, 0, 0, 0]).unwrap();
            if protocol == 0 {
                return;
            }
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(der)], rustls::pki_types::PrivatePkcs8KeyDer::from(key).into())
                .unwrap();
            let mut tls = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            while tls.is_handshaking() {
                if tls.complete_io(&mut s).is_err() {
                    return;
                }
            }
            let _ = tls.complete_io(&mut s);
        });
        (port, cert)
    }

    #[test]
    fn the_certificate_of_a_remote_desktop_server_is_read_and_not_trusted_by_itself() {
        let (port, der) = server(2, "wintest");
        let seen = probe("127.0.0.1", port).unwrap();
        assert_eq!(seen.name, "wintest");
        assert_eq!(seen.sha256, <[u8; 32]>::from(Sha256::digest(&der)));
        assert_eq!(seen.fingerprint().len(), 64);
        assert!(!seen.windows_trusts);
    }

    #[test]
    fn a_server_without_tls_is_left_to_the_windows_control() {
        let (port, _) = server(0, "old");
        assert!(probe("127.0.0.1", port).unwrap_err().contains("TLS"));
    }
}
