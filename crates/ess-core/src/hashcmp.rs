//! Content check for the folder compare ("정확히 비교(SHA-256)"): which files may be hashed, hashing a
//! file on this PC, and turning two hashes into a verdict. **Read-only**: files are only opened for
//! reading, nothing is created, changed or deleted.
//!
//! The server side is hashed by `ess-ssh` (`sha256sum` over SSH) and uses [`plan`] for the same limits.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

/// At most this many files are hashed in one comparison (the rest are left out and say so).
pub const MAX_FILES: usize = 200;
/// A file larger than this is not hashed.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// All hashed files together may not be larger than this.
pub const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Why a file was not hashed. The UI turns these into sentences.
pub const SKIP_COUNT: &str = "count";
pub const SKIP_BIG: &str = "big";
pub const SKIP_TOTAL: &str = "total";
pub const SKIP_LINK: &str = "link";
pub const SKIP_UNREADABLE: &str = "unreadable";
pub const SKIP_NAME: &str = "name";

/// The hash of one file, or the reason there is none (`note` is one of the `SKIP_*` codes).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HashResult {
    pub name: String,
    pub sha256: Option<String>,
    pub note: Option<String>,
}

impl HashResult {
    pub fn ok(name: &str, sha256: String) -> Self {
        Self { name: name.to_string(), sha256: Some(sha256), note: None }
    }
    pub fn skipped(name: &str, why: &str) -> Self {
        Self { name: name.to_string(), sha256: None, note: Some(why.to_string()) }
    }
}

/// A name that is one plain file name (no folder part, no control characters).
pub fn hashable_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains('/') && !n.chars().any(char::is_control)
}

/// On this PC a name must also have no `\` or `:` (a path on Windows).
fn local_name_ok(n: &str) -> bool {
    hashable_name(n) && !n.contains(['\\', ':'])
}

/// Decide which of `items` (name, size) are hashed: in the given order, at most [`MAX_FILES`] files,
/// each at most [`MAX_FILE_BYTES`], together at most [`MAX_TOTAL_BYTES`]. Returns the names to hash and
/// the ones left out (with the reason).
pub fn plan(items: &[(String, u64)]) -> (Vec<String>, Vec<HashResult>) {
    let (mut take, mut left) = (Vec::new(), Vec::new());
    let mut total = 0u64;
    for (name, size) in items {
        if take.len() >= MAX_FILES {
            left.push(HashResult::skipped(name, SKIP_COUNT));
        } else if *size > MAX_FILE_BYTES {
            left.push(HashResult::skipped(name, SKIP_BIG));
        } else if total + size > MAX_TOTAL_BYTES {
            left.push(HashResult::skipped(name, SKIP_TOTAL));
        } else {
            total += size;
            take.push(name.clone());
        }
    }
    (take, left)
}

/// SHA-256 (lower-case hex) of everything `r` yields.
pub fn sha256_reader(mut r: impl Read) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Hash `names` (plain file names) in the folder `dir` of this PC. Links, folders and unreadable files
/// are not hashed (they come back with a `note`). The result has one entry per name, in order.
pub fn local_hashes(dir: &Path, names: &[String]) -> Vec<HashResult> {
    let mut sized: Vec<(String, u64)> = Vec::new();
    let mut out: Vec<Option<HashResult>> = Vec::new();
    for n in names {
        if !local_name_ok(n) {
            out.push(Some(HashResult::skipped(n, SKIP_NAME)));
            continue;
        }
        match std::fs::symlink_metadata(dir.join(n)) {
            Ok(m) if m.file_type().is_symlink() => out.push(Some(HashResult::skipped(n, SKIP_LINK))),
            Ok(m) if m.is_file() => {
                sized.push((n.clone(), m.len()));
                out.push(None);
            }
            _ => out.push(Some(HashResult::skipped(n, SKIP_UNREADABLE))),
        }
    }
    let (take, left) = plan(&sized);
    let mut done: std::collections::HashMap<String, HashResult> = left.into_iter().map(|r| (r.name.clone(), r)).collect();
    for n in take {
        let r = match std::fs::File::open(dir.join(&n)).and_then(sha256_reader) {
            Ok(hex) => HashResult::ok(&n, hex),
            Err(_) => HashResult::skipped(&n, SKIP_UNREADABLE),
        };
        done.insert(n, r);
    }
    let mut sized_names = sized.into_iter().map(|(n, _)| n);
    out.into_iter()
        .map(|slot| slot.unwrap_or_else(|| {
            let n = sized_names.next().unwrap_or_default();
            done.remove(&n).unwrap_or_else(|| HashResult::skipped(&n, SKIP_UNREADABLE))
        }))
        .collect()
}

/// What the two hashes of one name say.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HashPair {
    pub name: String,
    /// `same`, `different`, or `unknown` (one side has no hash; `note` says why).
    pub verdict: &'static str,
    pub note: Option<String>,
}

/// Compare the hash of the PC's file with the server's.
pub fn pair(local: &HashResult, remote: &HashResult) -> HashPair {
    let name = local.name.clone();
    match (&local.sha256, &remote.sha256) {
        (Some(a), Some(b)) => HashPair { name, verdict: if a.eq_ignore_ascii_case(b) { "same" } else { "different" }, note: None },
        _ => HashPair { name, verdict: "unknown", note: local.note.clone().or_else(|| remote.note.clone()) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(v: &[(&str, u64)]) -> Vec<(String, u64)> {
        v.iter().map(|(n, s)| (n.to_string(), *s)).collect()
    }

    #[test]
    fn plan_caps_count_file_size_and_total() {
        let (take, left) = plan(&items(&[("a", 1), ("big", MAX_FILE_BYTES + 1), ("edge", MAX_FILE_BYTES)]));
        assert_eq!(take, vec!["a", "edge"]);
        assert_eq!(left, vec![HashResult::skipped("big", SKIP_BIG)]);

        let many: Vec<(String, u64)> = (0..MAX_FILES + 3).map(|i| (format!("f{i}"), 1)).collect();
        let (take, left) = plan(&many);
        assert_eq!(take.len(), MAX_FILES);
        assert_eq!(left.len(), 3);
        assert!(left.iter().all(|r| r.note.as_deref() == Some(SKIP_COUNT)));

        let heavy: Vec<(String, u64)> = (0..9).map(|i| (format!("h{i}"), MAX_FILE_BYTES)).collect();
        let (take, left) = plan(&heavy);
        assert_eq!(take.len(), 8, "8 x 256 MiB = 2 GiB fits, the ninth does not");
        assert_eq!(left[0].note.as_deref(), Some(SKIP_TOTAL));
    }

    #[test]
    fn sha256_matches_the_known_vectors() {
        assert_eq!(sha256_reader(&b""[..]).unwrap(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_reader(&b"abc"[..]).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn verdicts_follow_the_hashes() {
        let a = HashResult::ok("x", "AB".into());
        assert_eq!(pair(&a, &HashResult::ok("x", "ab".into())).verdict, "same", "case does not matter");
        assert_eq!(pair(&a, &HashResult::ok("x", "cd".into())).verdict, "different");
        let u = pair(&a, &HashResult::skipped("x", SKIP_BIG));
        assert_eq!((u.verdict, u.note.as_deref()), ("unknown", Some(SKIP_BIG)));
        let u = pair(&HashResult::skipped("x", SKIP_LINK), &HashResult::skipped("x", SKIP_BIG));
        assert_eq!(u.note.as_deref(), Some(SKIP_LINK));
    }

    #[test]
    fn local_hashes_keep_order_and_skip_links_folders_and_odd_names() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), b"abc").unwrap();
        std::fs::write(d.path().join("b.txt"), b"").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.path().join("a.txt"), d.path().join("lnk")).unwrap();
        let names: Vec<String> = ["a.txt", "sub", "../a.txt", "missing", "b.txt", "lnk"].iter().map(|s| s.to_string()).collect();
        let r = local_hashes(d.path(), &names);
        assert_eq!(r.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["a.txt", "sub", "../a.txt", "missing", "b.txt", "lnk"]);
        assert_eq!(r[0].sha256.as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(r[1].note.as_deref(), Some(SKIP_UNREADABLE));
        assert_eq!(r[2].note.as_deref(), Some(SKIP_NAME));
        assert_eq!(r[3].note.as_deref(), Some(SKIP_UNREADABLE));
        assert_eq!(r[4].sha256.as_deref(), Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        #[cfg(unix)]
        assert_eq!(r[5].note.as_deref(), Some(SKIP_LINK));
    }
}
