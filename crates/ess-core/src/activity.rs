//! ESS 로그: what the user did in ESS (unlocked the vault, added a server, opened a terminal, changed
//! a firewall rule …), kept encrypted on this PC like the session recordings.
//!
//! One file, `<root>/activity.esslog`: `"ESSACT1\n"` and then records `u32 BE length | nonce(24) ||
//! AEAD ciphertext` of a JSON [`Entry`]. The key comes from the vault's data key ([`derive_key`]), so
//! the log can be read (and written) only while the vault is unlocked.
//!
//! Only *what was done* is written: never a password, key, file content, command output or typed text.
//! When the file grows past [`MAX_BYTES`] the oldest half is dropped. (Records cut off the end or the
//! start cannot be noticed: the log is meant to be read, not to prove anything.)

use crate::crypto::{self, SecretKey, KEY_LEN};
use crate::error::{Error, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ESSACT1\n";
/// The file is trimmed (oldest half dropped) when it grows past this.
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
/// A single record is never longer than this (a damaged length cannot make the reader allocate a lot).
const MAX_RECORD: usize = 16 * 1024;
/// Longest text kept for one entry.
const MAX_TEXT_CHARS: usize = 400;

pub fn derive_key(dek: &SecretKey) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(b"ESS activity log"), dek.as_slice());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"ESS activity log key v1", &mut *out).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

/// One thing the user did.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    /// Unix seconds.
    pub at: u64,
    /// `vault`, `server`, `key`, `connect`, `file`, `change`, `ai`, `settings` or `backup` (the page filters by it).
    pub kind: String,
    /// What happened, in one sentence.
    pub text: String,
    /// The server it concerned, by name at that time (so it stays readable after the server is removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

fn file(root: &Path) -> PathBuf {
    root.join("activity.esslog")
}

fn aad() -> &'static [u8] {
    MAGIC
}

fn clip(s: &str) -> String {
    let one_line: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if one_line.chars().count() <= MAX_TEXT_CHARS {
        one_line
    } else {
        one_line.chars().take(MAX_TEXT_CHARS).collect::<String>() + "…"
    }
}

fn seal_record(key: &SecretKey, e: &Entry) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(e)?;
    let blob = crypto::seal_bytes(key, aad(), &json)?;
    let mut out = Vec::with_capacity(4 + blob.len());
    out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    out.extend_from_slice(&blob);
    Ok(out)
}

/// Every record that opens, oldest first. A damaged tail ends the list; a record that does not open
/// (wrong key) is skipped.
fn read_all(root: &Path, key: &SecretKey) -> Vec<Entry> {
    let Ok(bytes) = fs::read(file(root)) else { return Vec::new() };
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Vec::new();
    }
    let mut at = MAGIC.len();
    let mut out = Vec::new();
    while at + 4 <= bytes.len() {
        let n = u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as usize;
        at += 4;
        if n > MAX_RECORD || at + n > bytes.len() {
            break;
        }
        if let Ok(plain) = crypto::open_bytes(key, aad(), &bytes[at..at + n]) {
            if let Ok(e) = serde_json::from_slice::<Entry>(&plain) {
                out.push(e);
            }
        }
        at += n;
    }
    out
}

fn write_all(root: &Path, key: &SecretKey, entries: &[Entry]) -> Result<()> {
    let mut buf = MAGIC.to_vec();
    for e in entries {
        buf.extend_from_slice(&seal_record(key, e)?);
    }
    let tmp = root.join("activity.esslog.tmp");
    fs::write(&tmp, &buf)?;
    fs::rename(&tmp, file(root))?;
    Ok(())
}

/// Add one entry. Best effort by design for the caller (the action it describes has already happened).
pub fn append(root: &Path, key: &SecretKey, at: u64, kind: &str, text: &str, server: Option<&str>) -> Result<()> {
    let e = Entry { at, kind: kind.to_string(), text: clip(text), server: server.map(clip) };
    fs::create_dir_all(root)?;
    let path = file(root);
    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if size > MAX_BYTES {
        let all = read_all(root, key);
        let keep = &all[all.len() / 2..];
        write_all(root, key, keep)?;
    }
    let fresh = !path.exists() || fs::metadata(&path).map(|m| m.len()).unwrap_or(0) == 0;
    let mut f = fs::OpenOptions::new().create(true).append(true).open(&path).map_err(Error::from)?;
    if fresh {
        f.write_all(MAGIC)?;
    }
    f.write_all(&seal_record(key, &e)?)?;
    Ok(())
}

/// The newest `limit` entries, newest first.
pub fn list(root: &Path, key: &SecretKey, limit: usize) -> Vec<Entry> {
    let mut all = read_all(root, key);
    all.reverse();
    all.truncate(limit);
    all
}

/// Remove the whole log.
pub fn clear(root: &Path) -> Result<()> {
    match fs::remove_file(file(root)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> SecretKey {
        Zeroizing::new([b; KEY_LEN])
    }

    #[test]
    fn entries_are_encrypted_ordered_and_trimmed() {
        let d = tempfile::tempdir().unwrap();
        let k = key(7);
        append(d.path(), &k, 100, "vault", "볼트를 열었습니다", None).unwrap();
        append(d.path(), &k, 101, "server", "서버를 추가했습니다: 웹", Some("웹")).unwrap();
        append(d.path(), &k, 102, "connect", "터미널을 열었습니다\n둘째 줄", Some("웹")).unwrap();
        let l = list(d.path(), &k, 10);
        assert_eq!(l.iter().map(|e| e.at).collect::<Vec<_>>(), [102, 101, 100], "newest first");
        assert_eq!(l[0].text, "터미널을 열었습니다 둘째 줄", "one line");
        assert_eq!(l[1].server.as_deref(), Some("웹"));
        assert_eq!(list(d.path(), &k, 2).len(), 2);
        let disk = fs::read(d.path().join("activity.esslog")).unwrap();
        assert!(!String::from_utf8_lossy(&disk).contains("볼트"), "encrypted on disk");
        assert!(list(d.path(), &key(8), 10).is_empty(), "another key reads nothing");
        // a damaged tail loses only itself
        let mut cut = disk.clone();
        cut.truncate(cut.len() - 5);
        fs::write(d.path().join("activity.esslog"), &cut).unwrap();
        assert_eq!(list(d.path(), &k, 10).len(), 2);
        clear(d.path()).unwrap();
        assert!(list(d.path(), &k, 10).is_empty());
        clear(d.path()).unwrap();
    }

    #[test]
    fn a_long_text_is_cut_and_the_file_stays_bounded() {
        let d = tempfile::tempdir().unwrap();
        let k = key(1);
        let long = "가".repeat(1000);
        append(d.path(), &k, 1, "file", &long, None).unwrap();
        assert!(list(d.path(), &k, 1)[0].text.chars().count() <= MAX_TEXT_CHARS + 1);
        // fill past the limit: the oldest half goes, the newest stays
        let text = "x".repeat(MAX_TEXT_CHARS);
        let mut n = 0u64;
        while fs::metadata(d.path().join("activity.esslog")).unwrap().len() <= MAX_BYTES {
            n += 1;
            append(d.path(), &k, n + 10, "file", &text, None).unwrap();
        }
        append(d.path(), &k, 9_999_999, "file", "last", None).unwrap();
        let all = list(d.path(), &k, usize::MAX);
        assert_eq!(all[0].text, "last");
        assert!((all.len() as u64) < n, "trimmed ({} of {n})", all.len());
        assert!(fs::metadata(d.path().join("activity.esslog")).unwrap().len() < MAX_BYTES + 4096);
    }
}
