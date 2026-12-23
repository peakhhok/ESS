//! Open a Windows machine with the system's `mstsc`, with the account already filled in.
//!
//! `mstsc` looks for a stored credential called `TERMSRV/<address>` before it asks for a password. So, for the one
//! connection, ESS puts the account there (through the Credential Manager API, never on a command line where other
//! programs could read it), starts `mstsc /v:<address>`, and takes the entry out again a little later. If the user
//! already had an entry of their own for that address it is put back afterwards.
//!
//! Windows only. Group policy can still force a password prompt ("always prompt for credentials", or credential
//! delegation not allowed); then `mstsc` simply asks, as it always did.

use ess_core::RdpHost;

/// How long the stored entry stays: `mstsc` reads it in the first moments of the connection.
#[cfg_attr(not(windows), allow(dead_code))]
const KEEP_SECS: u64 = 20;
/// Marks an entry ESS wrote, so a leftover one (ESS closed too early) is recognised and removed next time.
#[cfg_attr(not(windows), allow(dead_code))]
const MARK: &str = "ESS-temporary";

/// The credential's secret part as Windows wants it: UTF-16 without a terminating zero.
#[cfg_attr(not(windows), allow(dead_code))]
fn utf16_blob(password: &str) -> Vec<u8> {
    password.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[cfg(not(windows))]
pub fn launch(_host: &RdpHost) -> Result<(), String> {
    Err("원격 데스크톱 연결은 Windows 에서만 쓸 수 있습니다 (mstsc 를 사용합니다)".into())
}

#[cfg(windows)]
pub fn launch(host: &RdpHost) -> Result<(), String> {
    win::launch(host)
}

/// What to put in Windows' list for an accepted certificate (`None`: leave what is there). Current Windows keeps the
/// SHA-256 of the certificate, older ones the SHA-1. SHA-256 is written, except where one of the two is already there
/// for this certificate: on an older Windows that is what it wrote itself after "do not ask again".
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_hash<'a>(kept: Option<&[u8]>, sha1: &[u8; 20], sha256: &'a [u8; 32]) -> Option<&'a [u8]> {
    match kept {
        Some(k) if k == sha1 || k == sha256 => None,
        _ => Some(sha256),
    }
}

/// Enter an accepted certificate in Windows' own list of trusted PCs (what ticking "do not ask again" in its warning
/// writes). Both `mstsc` and the control still compare the certificate they are shown with this one.
#[cfg(not(windows))]
pub fn trust_certificate(_host: &str, _port: u16, _sha1: &[u8; 20], _sha256: &[u8; 32]) {}

#[cfg(windows)]
pub fn trust_certificate(host: &str, port: u16, sha1: &[u8; 20], sha256: &[u8; 32]) {
    win::trust_certificate(host, port, sha1, sha256)
}

#[cfg(windows)]
mod win {
    use super::{utf16_blob, windows_hash, KEEP_SECS, MARK};
    use ess_core::RdpHost;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY, REG_OPTION_NON_VOLATILE};
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_SESSION, CRED_TYPE_GENERIC};
    use zeroize::Zeroize;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Text at a zero-terminated UTF-16 pointer ("" for null).
    unsafe fn text(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    /// An entry that was there before ours, to be put back.
    struct Saved {
        user: String,
        comment: String,
        blob: Vec<u8>,
        persist: u32,
    }

    impl Drop for Saved {
        fn drop(&mut self) {
            self.blob.zeroize();
        }
    }

    fn read(target: &str) -> Option<Saved> {
        let t = wide(target);
        let mut p: *mut CREDENTIALW = null_mut();
        // SAFETY: `t` is zero-terminated and lives through the call; the entry Windows returns is read, then freed.
        unsafe {
            if CredReadW(t.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) == 0 || p.is_null() {
                return None;
            }
            let c = &*p;
            let blob = if c.CredentialBlob.is_null() { Vec::new() } else { std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec() };
            let s = Saved { user: text(c.UserName), comment: text(c.Comment), blob, persist: c.Persist };
            CredFree(p as *const _);
            Some(s)
        }
    }

    fn write(target: &str, user: &str, comment: &str, blob: &[u8], persist: u32) -> Result<(), String> {
        let (mut t, mut u, mut c) = (wide(target), wide(user), wide(comment));
        let mut b = blob.to_vec();
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: t.as_mut_ptr(),
            Comment: c.as_mut_ptr(),
            LastWritten: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            CredentialBlobSize: b.len() as u32,
            CredentialBlob: b.as_mut_ptr(),
            Persist: persist,
            AttributeCount: 0,
            Attributes: null_mut(),
            TargetAlias: null_mut(),
            UserName: u.as_mut_ptr(),
        };
        // SAFETY: every pointer in `cred` points into a buffer that lives to the end of this function.
        let ok = unsafe { CredWriteW(&cred, 0) } != 0;
        b.zeroize();
        if ok { Ok(()) } else { Err(format!("Windows 자격 증명에 쓰지 못했습니다 (오류 {})", std::io::Error::last_os_error())) }
    }

    fn delete(target: &str) {
        let t = wide(target);
        // SAFETY: `t` is zero-terminated. A missing entry is not an error here.
        unsafe { CredDeleteW(t.as_ptr(), CRED_TYPE_GENERIC, 0) };
    }

    /// Remove entries of ours that a closed-too-early ESS left behind.
    pub fn sweep() {
        let filter = wide("TERMSRV/*");
        let (mut n, mut list): (u32, *mut *mut CREDENTIALW) = (0, null_mut());
        // SAFETY: the list Windows returns holds `n` valid entries and is freed once.
        unsafe {
            if CredEnumerateW(filter.as_ptr(), 0, &mut n, &mut list) == 0 || list.is_null() {
                return;
            }
            let mine: Vec<String> = (0..n as usize)
                .map(|i| &**list.add(i))
                .filter(|c| c.Type == CRED_TYPE_GENERIC && text(c.Comment) == MARK)
                .map(|c| text(c.TargetName))
                .collect();
            CredFree(list as *const _);
            for t in mine {
                delete(&t);
            }
        }
    }

    pub fn trust_certificate(host: &str, port: u16, sha1: &[u8; 20], sha256: &[u8; 32]) {
        let mut names = vec![host.to_string()];
        if port != 3389 {
            names.push(format!("{host}:{port}"));
        }
        for name in names {
            let (path, value) = (wide(&format!("Software\\Microsoft\\Terminal Server Client\\Servers\\{name}")), wide("CertHash"));
            let mut key: HKEY = null_mut();
            // SAFETY: `path` and `value` are zero-terminated and live through the calls, `kept` is as long as `size`
            // says, and the key opened here is closed.
            unsafe {
                if RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_QUERY_VALUE | KEY_SET_VALUE, std::ptr::null(), &mut key, null_mut()) != 0 {
                    continue;
                }
                let mut kept = [0u8; 64];
                let mut size = kept.len() as u32;
                let found = RegQueryValueExW(key, value.as_ptr(), std::ptr::null(), null_mut(), kept.as_mut_ptr(), &mut size) == 0;
                if let Some(hash) = windows_hash(found.then(|| &kept[..size as usize]), sha1, sha256) {
                    RegSetValueExW(key, value.as_ptr(), 0, REG_BINARY, hash.as_ptr(), hash.len() as u32);
                }
                RegCloseKey(key);
            }
        }
    }

    pub fn launch(h: &RdpHost) -> Result<(), String> {
        sweep();
        let target = format!("TERMSRV/{}", h.host);
        let mut set = false;
        let mut before: Option<Saved> = None;
        if let Some(pw) = &h.password {
            // an entry the user made themselves for this address is kept and put back; one of ours is just replaced
            before = read(&target).filter(|s| s.comment != MARK);
            let mut blob = utf16_blob(pw.expose());
            let r = write(&target, &h.login_name(), MARK, &blob, CRED_PERSIST_SESSION);
            blob.zeroize();
            r?;
            set = true;
        }
        let exe = std::env::var_os("SystemRoot").map(|r| std::path::PathBuf::from(r).join("System32").join("mstsc.exe")).filter(|p| p.is_file()).unwrap_or_else(|| "mstsc.exe".into());
        let mut cmd = std::process::Command::new(exe);
        cmd.arg(format!("/v:{}", h.target()));
        let child = cmd.spawn();
        if let Err(e) = &child {
            if set {
                delete(&target);
                restore(&target, before.as_ref());
            }
            return Err(format!("mstsc 를 시작하지 못했습니다: {e}"));
        }
        if set {
            std::thread::Builder::new().name("ess-rdp-cleanup".into()).spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(KEEP_SECS));
                delete(&target);
                restore(&target, before.as_ref());
            }).ok();
        }
        Ok(())
    }

    fn restore(target: &str, s: Option<&Saved>) {
        if let Some(s) = s {
            let _ = write(target, &s.user, &s.comment, &s.blob, s.persist);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_is_utf16_little_endian_without_a_terminator() {
        assert_eq!(utf16_blob("aB"), vec![b'a', 0, b'B', 0]);
        assert_eq!(utf16_blob("가"), vec![0x00, 0xAC]);
        assert!(utf16_blob("").is_empty());
    }

    #[test]
    fn windows_gets_the_sha256_unless_it_already_holds_this_certificate() {
        let (sha1, sha256) = ([1u8; 20], [2u8; 32]);
        assert_eq!(windows_hash(None, &sha1, &sha256), Some(&sha256[..]));
        assert_eq!(windows_hash(Some(&sha1), &sha1, &sha256), None);
        assert_eq!(windows_hash(Some(&sha256), &sha1, &sha256), None);
        // another certificate's hash (it changed, and the person accepted the new one) is replaced
        assert_eq!(windows_hash(Some(&[9u8; 32]), &sha1, &sha256), Some(&sha256[..]));
        assert_eq!(windows_hash(Some(&[9u8; 20]), &sha1, &sha256), Some(&sha256[..]));
    }

    #[cfg(not(windows))]
    #[test]
    fn it_says_plainly_that_this_is_for_windows() {
        let h = ess_core::RdpHost { id: "1".into(), name: "x".into(), host: "h".into(), port: 3389, user: String::new(), domain: String::new(), note: String::new(), password: None, cert: None };
        assert!(launch(&h).unwrap_err().contains("Windows"));
    }
}
