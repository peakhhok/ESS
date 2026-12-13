//! Device keys: the key pair a PC (later: a phone) keeps for signing in to the organization host.
//!
//! The private half never leaves the device. At each sign-in the host sends a one-time challenge and the device
//! signs it together with the account name, so a stolen name and password are not enough to sign in from anywhere
//! else. The signature is an ordinary SSH signature (SSHSIG, Ed25519) made in its own namespace, so it can never be
//! mistaken for anything else a key of this kind signs.

use crate::error::{Error, Result};
use rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

/// The namespace the sign-in signatures are made in.
pub const NAMESPACE: &str = "ess-device-login@1";

fn err(e: ssh_key::Error) -> Error {
    Error::SshKey(e.to_string())
}

/// A new device key: the private half in OpenSSH text (to keep on the device) and the public half.
pub fn generate() -> Result<(String, String)> {
    let sk = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).map_err(err)?;
    let private = sk.to_openssh(LineEnding::LF).map_err(err)?.to_string();
    let public = sk.public_key().to_openssh().map_err(err)?;
    Ok((private, public))
}

/// What is signed: the account name, the challenge and the sign-in counter the device believes it is at, so a
/// signature fits one sign-in of one account only and the host can tell a copy of the key (which has a stale counter).
fn message(username: &str, challenge: &str, seq: u64) -> Vec<u8> {
    format!("ess-device-login\n{username}\n{challenge}\n{seq}").into_bytes()
}

/// Sign the host's `challenge` for `username` with the device's private key (OpenSSH text).
/// Returns the public key (OpenSSH text) and the signature (PEM).
pub fn sign(private_openssh: &str, username: &str, challenge: &str, seq: u64) -> Result<(String, String)> {
    let sk = PrivateKey::from_openssh(private_openssh).map_err(err)?;
    let sig = sk.sign(NAMESPACE, HashAlg::Sha512, &message(username, challenge, seq)).map_err(err)?;
    let pem = sig.to_pem(LineEnding::LF).map_err(err)?;
    let public = sk.public_key().to_openssh().map_err(err)?;
    Ok((public, pem))
}

/// Check that `signature_pem` is `public_openssh`'s signature over this challenge for this account, and that the
/// key is an Ed25519 one. Returns the key's SHA-256 fingerprint (`SHA256:...`), which names the device.
pub fn verify(public_openssh: &str, signature_pem: &str, username: &str, challenge: &str, seq: u64) -> Result<String> {
    if public_openssh.len() > 400 || signature_pem.len() > 2000 {
        return Err(Error::Invalid("device proof too large".into()));
    }
    let pk = PublicKey::from_openssh(public_openssh.trim()).map_err(err)?;
    if pk.algorithm() != Algorithm::Ed25519 {
        return Err(Error::Invalid("device key must be Ed25519".into()));
    }
    let sig = SshSig::from_pem(signature_pem).map_err(err)?;
    pk.verify(NAMESPACE, &message(username, challenge, seq), &sig).map_err(err)?;
    Ok(pk.fingerprint(HashAlg::Sha256).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_fits_one_challenge_of_one_account_and_one_key() {
        let (private, public) = generate().unwrap();
        let (pk, sig) = sign(&private, "park", "abc123", 7).unwrap();
        assert_eq!(pk, public);
        let fp = verify(&public, &sig, "park", "abc123", 7).unwrap();
        assert!(fp.starts_with("SHA256:"));
        assert!(verify(&public, &sig, "kim", "abc123", 7).is_err(), "another account");
        assert!(verify(&public, &sig, "park", "abc124", 7).is_err(), "another challenge");
        assert!(verify(&public, &sig, "park", "abc123", 8).is_err(), "another counter");
        let (_p2, other) = generate().unwrap();
        assert!(verify(&other, &sig, "park", "abc123", 7).is_err(), "another key");
        assert!(verify("not a key", &sig, "park", "abc123", 7).is_err());
        assert!(verify(&public, "not a signature", "park", "abc123", 7).is_err());
    }
}
