//! Resuming interrupted transfers (uploads and downloads alike).
//!
//! While a file is being transferred its data lives in a hidden temporary file next to the final one,
//! `.<name>.ess-part`, together with a tiny sidecar `.<name>.ess-part.json` that says which source the
//! data came from (where, how big, last changed). When the same transfer is started again the
//! temporary file is continued - but only after two checks:
//!
//!  1. the source is still the same file (same origin, size and modification time as when the
//!     sidecar was written), and
//!  2. the last [`TAIL_BYTES`] of what was already transferred are compared byte for byte with the
//!     same range of the source (the whole thing when it is shorter).
//!
//! If anything differs the transfer starts over from byte 0 and says why. When the file is complete
//! it is renamed to its final name and the sidecar is removed.
//!
//! What this does *not* protect against: a change in the middle of the already transferred part that
//! leaves size, modification time and the last 64 KiB alone.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::SystemTime;

pub(crate) const SUFFIX: &str = ".ess-part";
pub(crate) const SIDECAR_SUFFIX: &str = ".ess-part.json";
/// How much of the end of the transferred part is compared with the source.
pub(crate) const TAIL_BYTES: u64 = 64 * 1024;
const FORMAT: u32 = 1;

/// What the sidecar remembers about the source of a temporary file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Meta {
    pub v: u32,
    /// Where the data comes from: `user@host:port:/remote/path` for a download, the local path for an upload.
    pub origin: String,
    pub size: u64,
    /// Last modification of the source, in milliseconds since 1970 (servers only tell whole seconds).
    pub mtime_ms: Option<u64>,
}

impl Meta {
    pub fn new(origin: String, size: u64, mtime_ms: Option<u64>) -> Meta {
        Meta { v: FORMAT, origin, size, mtime_ms }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
    pub fn parse(bytes: &[u8]) -> Option<Meta> {
        if bytes.len() > 4096 {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }
}

pub(crate) fn mtime_ms(t: Option<SystemTime>) -> Option<u64> {
    t?.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_millis() as u64)
}

/// A stable 64-bit hash (FNV-1a) - only used to shorten very long names.
fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

/// Names of the temporary file and its sidecar for a file called `name` (no folder part).
pub(crate) fn part_names(name: &str) -> (String, String) {
    let base = if name.len() <= 235 {
        format!(".{name}")
    } else {
        // keep names within the 255-byte limit of common file systems
        let mut cut = 100;
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        format!(".{}-{:016x}", &name[..cut], fnv(name))
    };
    (format!("{base}{SUFFIX}"), format!("{base}{SIDECAR_SUFFIX}"))
}

/// Why a temporary file is not continued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// A temporary file without a (readable) sidecar.
    NoInfo,
    /// It belongs to another source (another server or path).
    OtherSource,
    /// The source has a different size or modification time now.
    SourceChanged,
    /// More bytes than the source has.
    TooLong,
    /// The end of the part differs from the source.
    TailDiffers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Nothing to continue: start from the beginning (no notice needed).
    Fresh,
    /// There is a temporary file but it must not be continued.
    Restart(Why),
    /// Continue after this many bytes (still subject to the tail check).
    Resume(u64),
}

/// Decide from what is on disk. `part_len` is the size of the temporary file (None = no such file).
pub(crate) fn judge(saved: Option<&Meta>, part_len: Option<u64>, now: &Meta) -> Plan {
    let len = match part_len {
        None | Some(0) => return Plan::Fresh,
        Some(n) => n,
    };
    let Some(saved) = saved else { return Plan::Restart(Why::NoInfo) };
    if saved.v != FORMAT {
        return Plan::Restart(Why::NoInfo);
    }
    if saved.origin != now.origin {
        return Plan::Restart(Why::OtherSource);
    }
    if saved.size != now.size || saved.mtime_ms != now.mtime_ms {
        return Plan::Restart(Why::SourceChanged);
    }
    if len > now.size {
        return Plan::Restart(Why::TooLong);
    }
    Plan::Resume(len)
}

/// The range compared before continuing at `len`: `(offset, byte count)`.
pub(crate) fn tail_range(len: u64) -> (u64, usize) {
    let n = len.min(TAIL_BYTES);
    (len - n, n as usize)
}

/// One-line explanation shown to the user when a transfer starts over. `up` = upload.
pub(crate) fn why_text(name: &str, why: Why, up: bool) -> String {
    match (why, up) {
        (Why::NoInfo, false) => format!("{name}: 남아 있던 임시 파일의 정보를 읽을 수 없어 처음부터 다시 받습니다"),
        (Why::NoInfo, true) => format!("{name}: 서버에 남아 있던 임시 파일의 정보를 읽을 수 없어 처음부터 다시 올립니다"),
        (Why::OtherSource, false) => format!("{name}: 남아 있던 임시 파일이 다른 파일의 것이라 처음부터 다시 받습니다"),
        (Why::OtherSource, true) => format!("{name}: 서버에 남아 있던 임시 파일이 다른 파일의 것이라 처음부터 다시 올립니다"),
        (Why::SourceChanged, false) => format!("{name}: 서버의 파일이 처음 받을 때와 달라져서 처음부터 다시 받습니다"),
        (Why::SourceChanged, true) => format!("{name}: 내 파일이 처음 올릴 때와 달라져서 처음부터 다시 올립니다"),
        (Why::TooLong, false) => format!("{name}: 받아 둔 부분이 원본보다 커서 처음부터 다시 받습니다"),
        (Why::TooLong, true) => format!("{name}: 올려 둔 부분이 원본보다 커서 처음부터 다시 올립니다"),
        (Why::TailDiffers, false) => format!("{name}: 받아 둔 부분의 끝이 원본과 달라서 처음부터 다시 받습니다"),
        (Why::TailDiffers, true) => format!("{name}: 올려 둔 부분의 끝이 원본과 달라서 처음부터 다시 올립니다"),
    }
}

// ---- one transfer at a time per temporary file -------------------------------------------------

static IN_USE: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// Held while a temporary file is being written, so two transfers of the same file cannot mix their data.
pub(crate) struct InUse(String);

pub(crate) fn claim(key: String) -> Option<InUse> {
    let mut g = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
    if g.get_or_insert_with(HashSet::new).insert(key.clone()) {
        Some(InUse(key))
    } else {
        None
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        let mut g = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = g.as_mut() {
            s.remove(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(origin: &str, size: u64, mtime: Option<u64>) -> Meta {
        Meta::new(origin.into(), size, mtime)
    }

    #[test]
    fn names_are_hidden_stable_and_fit_the_limit() {
        assert_eq!(part_names("a.txt"), (".a.txt.ess-part".to_string(), ".a.txt.ess-part.json".to_string()));
        assert_eq!(part_names("한글 파일.zip").0, ".한글 파일.zip.ess-part");
        let long = "x".repeat(250);
        let (p, s) = part_names(&long);
        assert!(p.len() <= 255 && s.len() <= 255, "{} {}", p.len(), s.len());
        assert_eq!(part_names(&long), (p.clone(), s), "stable");
        assert_ne!(part_names(&format!("{long}y")).0, p, "different long names do not collide");
        // a cut in the middle of a multi-byte character must not panic
        let korean = "가".repeat(120);
        assert!(part_names(&korean).0.len() <= 255);
    }

    #[test]
    fn judging_what_to_do_with_a_temporary_file() {
        let now = meta("o", 1000, Some(5000));
        assert_eq!(judge(None, None, &now), Plan::Fresh);
        assert_eq!(judge(Some(&now), None, &now), Plan::Fresh, "sidecar without data");
        assert_eq!(judge(Some(&now), Some(0), &now), Plan::Fresh, "empty part");
        assert_eq!(judge(None, Some(10), &now), Plan::Restart(Why::NoInfo));
        assert_eq!(judge(Some(&now), Some(400), &now), Plan::Resume(400));
        assert_eq!(judge(Some(&now), Some(1000), &now), Plan::Resume(1000), "complete but not renamed yet");
        assert_eq!(judge(Some(&now), Some(1001), &now), Plan::Restart(Why::TooLong));
        assert_eq!(judge(Some(&meta("other", 1000, Some(5000))), Some(400), &now), Plan::Restart(Why::OtherSource));
        assert_eq!(judge(Some(&meta("o", 999, Some(5000))), Some(400), &now), Plan::Restart(Why::SourceChanged));
        assert_eq!(judge(Some(&meta("o", 1000, Some(5001))), Some(400), &now), Plan::Restart(Why::SourceChanged));
        assert_eq!(judge(Some(&meta("o", 1000, None)), Some(400), &now), Plan::Restart(Why::SourceChanged));
        let mut old = now.clone();
        old.v = 99;
        assert_eq!(judge(Some(&old), Some(400), &now), Plan::Restart(Why::NoInfo));
    }

    #[test]
    fn the_tail_is_at_most_64k_and_never_before_the_start() {
        assert_eq!(tail_range(10), (0, 10));
        assert_eq!(tail_range(TAIL_BYTES), (0, TAIL_BYTES as usize));
        assert_eq!(tail_range(TAIL_BYTES + 1), (1, TAIL_BYTES as usize));
        assert_eq!(tail_range(10_000_000), (10_000_000 - TAIL_BYTES, TAIL_BYTES as usize));
    }

    #[test]
    fn the_sidecar_round_trips_and_garbage_is_ignored() {
        let m = meta("u@h:22:/a/b", 12345, Some(1_700_000_000_123));
        assert_eq!(Meta::parse(&m.to_bytes()), Some(m));
        assert_eq!(Meta::parse(b"not json"), None);
        assert_eq!(Meta::parse(b"{\"v\":1}"), None);
        assert_eq!(Meta::parse(&vec![b' '; 5000]), None, "oversized");
        assert_eq!(mtime_ms(Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(1500))), Some(1500));
        assert_eq!(mtime_ms(None), None);
    }

    #[test]
    fn one_transfer_per_temporary_file() {
        let a = claim("k1".into()).expect("free");
        assert!(claim("k1".into()).is_none(), "taken");
        assert!(claim("k2".into()).is_some(), "other file is independent");
        drop(a);
        assert!(claim("k1".into()).is_some(), "free again after the transfer ends");
    }

    #[test]
    fn texts_name_the_file_and_the_direction() {
        assert!(why_text("a.bin", Why::SourceChanged, false).contains("받"));
        assert!(why_text("a.bin", Why::SourceChanged, true).contains("올"));
        assert!(why_text("a.bin", Why::TailDiffers, false).starts_with("a.bin:"));
    }
}
