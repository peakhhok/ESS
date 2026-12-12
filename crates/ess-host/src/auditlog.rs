//! 조직 감사 기록: an append-only, hash-chained log of what the administrator did with the recordings and
//! with the recording settings (deleted, exported, searched, retention changed ...).
//!
//! One JSON object per line:
//!
//! ```text
//! {"n":3,"t":1700000000,"who":"hhok","what":"rec_delete","detail":"...","prev":"<hex>","h":"<hex>"}
//! h = HMAC-SHA256( key, JSON array [prev, n, t, who, what, detail] ),  prev of line 1 = 64 zeros
//! ```
//!
//! Every line commits to the one before it, so changing, removing or reordering a line in the middle breaks the
//! chain from there on. The key comes from a secret inside the encrypted organization file, so a line cannot be
//! made up (not even one appended at the end) without opening that file. The newest `(n, h)` is also kept as the
//! *head* inside the organization file (the caller stores it), so cutting lines off the end is noticed as well.
//!
//! A log that no longer fits its head (a backup restored on another PC, a file lost or replaced) is not silently
//! continued and not left broken for good: [`append`] puts the old file aside and starts a new chain whose first
//! entry, `audit_rebased`, says what was found.
//!
//! What this does **not** do: it cannot stop someone who holds the organization password from rewriting both the
//! file and the head, and it cannot prove nothing happened before the first line. It makes quiet edits by anyone
//! with access to the files alone show up.

use serde::{Deserialize, Serialize};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Longest `detail` kept (longer text is cut).
pub const MAX_DETAIL: usize = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub n: u64,
    pub t: u64,
    pub who: String,
    pub what: String,
    pub detail: String,
    pub prev: String,
    pub h: String,
}

/// The newest entry's number and hash, kept outside the log file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Head {
    pub n: u64,
    pub h: String,
}

fn digest(key: &[u8], prev: &str, n: u64, t: u64, who: &str, what: &str, detail: &str) -> String {
    let bytes = serde_json::to_vec(&(prev, n, t, who, what, detail)).unwrap_or_default();
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    m.update(&bytes);
    data_encoding::HEXLOWER.encode(&m.finalize().into_bytes())
}

impl Entry {
    fn sealed(&self, key: &[u8]) -> bool {
        self.h == digest(key, &self.prev, self.n, self.t, &self.who, &self.what, &self.detail)
    }
}

fn clean(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect()
}

fn read_lines(path: &Path) -> std::io::Result<Vec<String>> {
    match fs::read_to_string(path) {
        Ok(t) => Ok(t.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The last line of the file (read from the end, so a long log is not read in full).
fn last_entry(path: &Path) -> Option<Entry> {
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let take = len.min(8192);
    f.seek(SeekFrom::Start(len - take)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().rev().find(|l| !l.trim().is_empty())?;
    serde_json::from_str(line).ok()
}

/// The key a log is sealed with, derived from a secret that lives inside the encrypted organization file.
pub fn derive_key(secret: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC takes a key of any length");
    m.update(b"ess-org-audit-chain-v1");
    m.finalize().into_bytes().to_vec()
}

/// What [`append`] wrote: the new head, and every entry that went into the file (the entry itself, preceded by
/// an `audit_rebased` entry when a new chain had to be started), in order.
#[derive(Debug, Clone)]
pub struct Appended {
    pub head: Head,
    pub written: Vec<Entry>,
}

/// How the file stands against the head, looking only at its last line (cheap).
enum Tail {
    /// Continue after this head (`None` = a new log).
    Continue(Option<Head>),
    /// The file does not fit the head: why.
    Mismatch(String),
}

fn tail(path: &Path, key: &[u8], head: Option<&Head>) -> Tail {
    let last = last_entry(path);
    let file_end = last.as_ref().map_or("비어 있음".to_string(), |e| format!("{}번", e.n));
    match (head, last) {
        (None, None) => Tail::Continue(None),
        // the first entry was written, then the app stopped before it saved the head: one ahead of "nothing"
        (None, Some(l)) if l.n == 1 && l.sealed(key) && l.prev == GENESIS => Tail::Continue(Some(Head { n: l.n, h: l.h })),
        (None, Some(_)) => Tail::Mismatch(format!("조직 파일에는 기록된 끝 위치가 없는데 감사 기록 파일에는 항목이 있음(파일의 끝 {file_end})")),
        (Some(h), None) => Tail::Mismatch(format!("감사 기록 파일이 없거나 비어 있음(조직 파일의 끝 {}번)", h.n)),
        (Some(h), Some(l)) => {
            if l.n == h.n && l.h == h.h && l.sealed(key) {
                Tail::Continue(Some(h.clone()))
            } else if l.n == h.n + 1 && l.sealed(key) && l.prev == h.h {
                // one ahead of the head: written, then the head could not be saved (an interrupted save)
                Tail::Continue(Some(Head { n: l.n, h: l.h }))
            } else {
                Tail::Mismatch(format!("감사 기록 파일의 끝({file_end})이 조직 파일에 적어 둔 끝({}번)과 맞지 않음", h.n))
            }
        }
    }
}

fn write_line(path: &Path, e: &Entry) -> std::io::Result<()> {
    let line = serde_json::to_string(e).map_err(std::io::Error::other)?;
    let mut o = fs::OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(format!("{line}\n").as_bytes())?;
    f.sync_data()
}

fn seal(key: &[u8], prev: &str, n: u64, t: u64, who: &str, what: &str, detail: &str) -> Entry {
    let (who, what, detail) = (clean(who, 100), clean(what, 60), clean(detail, MAX_DETAIL));
    let h = digest(key, prev, n, t, &who, &what, &detail);
    Entry { n, t, who, what, detail, prev: prev.to_string(), h }
}

/// Add one entry after `head` (None = the log is new). The caller must save the new head (in the organization
/// file) *after* this returns: a crash in between leaves the file one entry ahead of the head, which the next
/// append (and [`verify`]) accepts as a normal interruption. When the file does not fit the head at all, the
/// file is put aside as `org-audit-<t>.jsonl.old` and a new chain starts with an `audit_rebased` entry.
pub fn append(path: &Path, key: &[u8], head: Option<&Head>, t: u64, who: &str, what: &str, detail: &str) -> std::io::Result<Appended> {
    let mut written = Vec::new();
    let mut base = match tail(path, key, head) {
        Tail::Continue(h) => h,
        Tail::Mismatch(why) => {
            let mut note = format!("이전 기록과 이어지지 않아 새 기록을 시작함: {why}");
            if path.exists() {
                let mut aside = path.with_file_name(format!("org-audit-{t}.jsonl.old"));
                let mut k = 1;
                while aside.exists() {
                    aside = path.with_file_name(format!("org-audit-{t}-{k}.jsonl.old"));
                    k += 1;
                }
                fs::rename(path, &aside)?;
                note.push_str(&format!(" · 이전 파일은 {} 로 보관", aside.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
            }
            let e = seal(key, GENESIS, 1, t, "ess", "audit_rebased", &note);
            write_line(path, &e)?;
            let h = Head { n: e.n, h: e.h.clone() };
            written.push(e);
            Some(h)
        }
    };
    let n = base.as_ref().map_or(1, |h| h.n + 1);
    let prev = base.take().map_or(GENESIS.to_string(), |h| h.h);
    let e = seal(key, &prev, n, t, who, what, detail);
    write_line(path, &e)?;
    let head = Head { n: e.n, h: e.h.clone() };
    written.push(e);
    Ok(Appended { head, written })
}

/// The state of the log.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Report {
    /// Entries in the file.
    pub entries: usize,
    /// Nothing is wrong.
    pub ok: bool,
    /// What is wrong, in words (empty when `ok`).
    pub problem: String,
    /// The newest entries, newest first.
    pub recent: Vec<Entry>,
    /// The log was started anew because the old file did not fit (the first entry is `audit_rebased`): the earlier
    /// history is not in this file, whatever `ok` says. It stays reported for as long as this file lives.
    pub rebased: Option<Entry>,
}

/// Read the whole log and check every link, then compare the end with `head`. `recent` is at most `keep` entries.
pub fn verify(path: &Path, key: &[u8], head: Option<&Head>, keep: usize) -> Report {
    let lines = match read_lines(path) {
        Ok(l) => l,
        Err(e) => return Report { entries: 0, ok: false, problem: format!("감사 기록 파일을 읽지 못했습니다: {e}"), recent: Vec::new(), rebased: None },
    };
    let mut entries: Vec<Entry> = Vec::new();
    let mut problem = String::new();
    let mut prev = GENESIS.to_string();
    for (i, line) in lines.iter().enumerate() {
        let Ok(e) = serde_json::from_str::<Entry>(line) else {
            problem = format!("{}번째 줄을 읽을 수 없습니다", i + 1);
            break;
        };
        if e.n != i as u64 + 1 {
            problem = format!("{}번째 줄의 번호가 맞지 않습니다 (빠지거나 순서가 바뀜)", i + 1);
            break;
        }
        if e.prev != prev || !e.sealed(key) {
            problem = format!("{}번 항목이 바뀌었거나 앞 항목과 이어지지 않습니다", e.n);
            break;
        }
        prev = e.h.clone();
        entries.push(e);
    }
    if problem.is_empty() {
        let last = entries.last().map(|e| (e.n, e.h.as_str()));
        match (head, last) {
            (None, None) => {}
            (None, Some((n, _))) if n <= 1 => {} // the first entry was written, then the app stopped before it saved the head
            (None, Some(_)) => problem = "감사 기록 파일에 항목이 있는데 조직 파일에는 기록된 끝 위치가 없습니다".into(),
            (Some(h), None) => problem = format!("감사 기록 파일이 비어 있습니다 (조직 파일에는 {}번까지 기록돼 있음)", h.n),
            (Some(h), Some((n, hash))) => {
                if n < h.n {
                    problem = format!("감사 기록의 끝 {}건이 사라졌습니다 (조직 파일에는 {}번까지 기록돼 있음)", h.n - n, h.n);
                } else if n == h.n {
                    if hash != h.h {
                        problem = format!("{n}번 항목의 내용이 조직 파일에 적어 둔 것과 다릅니다");
                    }
                } else if n == h.n + 1 {
                    // one entry ahead: written, then the head could not be saved (the next append carries on from it)
                } else {
                    problem = format!("조직 파일에 적어 둔 끝({}번)보다 항목이 {}건 더 있습니다", h.n, n - h.n);
                }
            }
        }
    }
    let total = entries.len();
    let rebased = entries.first().filter(|e| e.what == "audit_rebased").cloned();
    let recent: Vec<Entry> = entries.into_iter().rev().take(keep).collect();
    Report { entries: total, ok: problem.is_empty(), problem, recent, rebased }
}

/// The newest entry in the file (if it can be read).
pub fn last(path: &Path) -> Option<Entry> {
    last_entry(path)
}

// ---- forwarding to a syslog collector ---------------------------------------------------------------------------

/// Where the audit lines are also sent (RFC 5424 over UDP, or over TCP with one message per line).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyslogTarget {
    pub host: String,
    pub port: u16,
    pub tcp: bool,
}

impl SyslogTarget {
    pub fn check(&self) -> Result<(), String> {
        let h = self.host.trim();
        if h.is_empty() || h.len() > 253 || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':' || c == '_') {
            return Err("수신 서버 주소는 호스트 이름이나 IP 주소여야 합니다".into());
        }
        if self.port == 0 {
            return Err("포트는 1~65535 사이여야 합니다".into());
        }
        Ok(())
    }

    pub fn label(&self) -> String {
        format!("{}:{} ({})", self.host, self.port, if self.tcp { "TCP" } else { "UDP" })
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix time.
fn rfc3339(t: u64) -> String {
    let (days, rem) = ((t / 86_400) as i64, t % 86_400);
    // days since 1970-01-01 -> civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn sd_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace(']', "\\]")
}

/// One entry as an RFC 5424 message: facility 13 (log audit), severity 6 (informational).
pub fn syslog_message(e: &Entry, hostname: &str) -> String {
    let host: String = hostname.chars().filter(|c| c.is_ascii_graphic()).take(100).collect();
    let host = if host.is_empty() { "-".to_string() } else { host };
    format!("<110>1 {} {} ess - audit [ess@32473 n=\"{}\" who=\"{}\" what=\"{}\"] {}", rfc3339(e.t), host, e.n, sd_escape(&e.who), sd_escape(&e.what), e.detail)
}

/// Send one message. UDP is fire-and-forget; TCP waits up to a few seconds for the connection and the write.
pub fn send_syslog(target: &SyslogTarget, message: &str) -> std::io::Result<()> {
    use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
    use std::time::Duration;
    target.check().map_err(|m| std::io::Error::new(std::io::ErrorKind::InvalidInput, m))?;
    let addr = (target.host.trim(), target.port).to_socket_addrs()?.next().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "주소를 찾을 수 없습니다"))?;
    if target.tcp {
        let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        c.set_write_timeout(Some(Duration::from_secs(3)))?;
        c.write_all(format!("{message}\n").as_bytes())
    } else {
        let sock = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
        sock.send_to(message.as_bytes(), addr).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &[u8] = b"test key";

    fn add(p: &Path, head: &mut Option<Head>, what: &str) {
        *head = Some(append(p, K, head.as_ref(), 1000, "root", what, "x").unwrap().head);
    }

    #[test]
    fn entries_chain_and_verify() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let mut head = None;
        assert!(verify(&p, K, None, 10).ok, "no file, no head: fine");
        for w in ["one", "two", "three"] {
            add(&p, &mut head, w);
        }
        let r = verify(&p, K, head.as_ref(), 2);
        assert!(r.ok, "{}", r.problem);
        assert_eq!(r.entries, 3);
        assert_eq!(r.recent.iter().map(|e| e.what.as_str()).collect::<Vec<_>>(), ["three", "two"], "newest first, capped");
        assert_eq!(head.as_ref().unwrap().n, 3);
    }

    #[test]
    fn a_changed_removed_or_reordered_entry_is_found() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let mut head = None;
        for w in ["one", "two", "three", "four"] {
            add(&p, &mut head, w);
        }
        let orig = fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = orig.lines().collect();
        let check = |text: String| {
            fs::write(&p, text).unwrap();
            verify(&p, K, head.as_ref(), 10)
        };
        let r = check(orig.replace("\"two\"", "\"2\""));
        assert!(!r.ok && r.problem.contains("2번"), "{}", r.problem);
        let r = check(format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]));
        assert!(!r.ok, "an entry taken out of the middle");
        let r = check(format!("{}\n{}\n{}\n{}\n", lines[0], lines[2], lines[1], lines[3]));
        assert!(!r.ok, "reordered");
        let r = check(format!("{}\n{}\n", lines[0], lines[1]));
        assert!(!r.ok && r.problem.contains("끝 2건"), "the end cut off: {}", r.problem);
        let r = check(String::new());
        assert!(!r.ok, "emptied");
        let r = check(orig.clone());
        assert!(r.ok, "{}", r.problem);
        // a change of the last entry that keeps its own hash valid still disagrees with the head
        let forged = Entry { n: 4, t: 1000, who: "root".into(), what: "four".into(), detail: "other".into(), prev: serde_json::from_str::<Entry>(lines[2]).unwrap().h, h: String::new() };
        let forged = Entry { h: digest(K, &forged.prev, 4, 1000, "root", "four", "other"), ..forged };
        let r = check(format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], serde_json::to_string(&forged).unwrap()));
        assert!(!r.ok && r.problem.contains("4번"), "{}", r.problem);
    }

    #[test]
    fn an_interrupted_save_of_the_head_is_not_an_alarm_and_the_log_goes_on() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let mut head = None;
        add(&p, &mut head, "one");
        add(&p, &mut head, "two");
        let saved = head.clone();
        add(&p, &mut head, "three"); // written, but the caller never saved this head
        assert!(verify(&p, K, saved.as_ref(), 10).ok, "one ahead is a normal interruption");
        let next = append(&p, K, saved.as_ref(), 1001, "root", "four", "").unwrap().head;
        assert_eq!(next.n, 4, "carries on from the entry that was written");
        assert!(verify(&p, K, Some(&next), 10).ok);
        // the very first entry written and the head never saved
        let p2 = d.path().join("b.jsonl");
        append(&p2, K, None, 5, "root", "first", "").unwrap();
        assert!(verify(&p2, K, None, 10).ok);
        // two or more ahead is not an interruption
        let p3 = d.path().join("c.jsonl");
        let mut h3 = None;
        add(&p3, &mut h3, "a");
        let old = h3.clone();
        add(&p3, &mut h3, "b");
        add(&p3, &mut h3, "c");
        assert!(!verify(&p3, K, old.as_ref(), 10).ok);
    }

    #[test]
    fn a_line_made_up_without_the_key_is_not_accepted_not_even_one_at_the_end() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let mut head = None;
        add(&p, &mut head, "one");
        add(&p, &mut head, "two");
        // someone with the files but not the organization's secret appends a line that chains correctly, hashed with a key of their own
        let last = last_entry(&p).unwrap();
        let forged = seal(b"not the key", &last.h, 3, 1000, "root", "rec_delete", "x");
        let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "{}", serde_json::to_string(&forged).unwrap()).unwrap();
        let r = verify(&p, K, head.as_ref(), 10);
        assert!(!r.ok, "a forged newest entry must not pass as an interrupted save");
        // and the next real entry does not adopt it: the log starts a new chain and says why
        let a = append(&p, K, head.as_ref(), 2000, "root", "rec_view", "").unwrap();
        assert_eq!(a.written.len(), 2);
        assert_eq!(a.written[0].what, "audit_rebased");
        assert!(verify(&p, K, Some(&a.head), 10).ok);
        let aside: Vec<_> = fs::read_dir(d.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".jsonl.old")).collect();
        assert_eq!(aside.len(), 1, "the old file is kept");
    }

    #[test]
    fn a_log_that_does_not_fit_its_head_after_a_restore_starts_a_new_chain_instead_of_staying_broken() {
        let d = tempfile::tempdir().unwrap();
        // a backup restored on a new PC: the organization file says 5, there is no log file here
        let p = d.path().join("a.jsonl");
        let head = Head { n: 5, h: "ab".repeat(32) };
        assert!(!verify(&p, K, Some(&head), 10).ok);
        let a = append(&p, K, Some(&head), 1000, "root", "rec_view", "x").unwrap();
        assert_eq!(a.written.len(), 2);
        assert!(a.written[0].detail.contains("5번"), "{}", a.written[0].detail);
        let r = verify(&p, K, Some(&a.head), 10);
        assert!(r.ok, "{}", r.problem);
        assert_eq!(r.entries, 2);
        // a new chain is reported as such, however healthy it is: the earlier history is not in this file
        assert_eq!(r.rebased.as_ref().map(|e| e.what.as_str()), Some("audit_rebased"));
        // a truncated log is rebased as well (with the old file kept aside), and still reported
        let t = d.path().join("t.jsonl");
        let mut th = None;
        for w in ["a", "b", "c"] {
            add(&t, &mut th, w);
        }
        let kept: Vec<String> = fs::read_to_string(&t).unwrap().lines().take(1).map(String::from).collect();
        fs::write(&t, kept.join("\n") + "\n").unwrap();
        let a = append(&t, K, th.as_ref(), 7, "root", "x", "").unwrap();
        assert_eq!(a.written.len(), 2);
        let r = verify(&t, K, Some(&a.head), 10);
        assert!(r.ok && r.rebased.is_some(), "{}", r.problem);
        assert!(fs::read_dir(d.path()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".jsonl.old")));
        // the log on this PC is newer than the backup the organization file came from
        let q = d.path().join("b.jsonl");
        let mut h = None;
        for w in ["a", "b", "c", "d"] {
            add(&q, &mut h, w);
        }
        let old = Head { n: 2, h: serde_json::from_str::<Entry>(fs::read_to_string(&q).unwrap().lines().nth(1).unwrap()).unwrap().h };
        let a = append(&q, K, Some(&old), 1001, "root", "x", "").unwrap();
        assert_eq!(a.written.len(), 2);
        assert!(verify(&q, K, Some(&a.head), 10).ok);
        // a normal log is never rebased
        let r = d.path().join("c.jsonl");
        let mut h = None;
        add(&r, &mut h, "a");
        let a = append(&r, K, h.as_ref(), 5, "root", "b", "").unwrap();
        assert_eq!(a.written.len(), 1);
    }

    #[test]
    fn text_is_made_safe_and_bounded() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let h = append(&p, K, None, 1, "ro\not", "do\tit", &"가".repeat(2000)).unwrap().head;
        let r = verify(&p, K, Some(&h), 1);
        assert!(r.ok);
        assert_eq!((r.recent[0].who.as_str(), r.recent[0].what.as_str()), ("ro ot", "do it"));
        assert_eq!(r.recent[0].detail.chars().count(), MAX_DETAIL);
        assert_eq!(fs::read_to_string(&p).unwrap().lines().count(), 1, "one line per entry");
    }

    #[test]
    fn a_syslog_message_is_rfc5424_and_cannot_be_broken_by_the_text() {
        let e = Entry { n: 7, t: 1_700_000_000, who: "ho\"k".into(), what: "rec_delete".into(), detail: "park · web ] x".into(), prev: String::new(), h: String::new() };
        assert_eq!(syslog_message(&e, "ADMIN-PC"), "<110>1 2023-11-14T22:13:20Z ADMIN-PC ess - audit [ess@32473 n=\"7\" who=\"ho\\\"k\" what=\"rec_delete\"] park · web ] x");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400 + 86_399), "2000-02-29T23:59:59Z", "a leap day");
        assert!(syslog_message(&e, "").contains(" - ess "), "no host name: the dash");
    }

    #[test]
    fn targets_are_checked_and_messages_arrive_over_udp_and_tcp() {
        use std::io::BufRead;
        assert!(SyslogTarget { host: String::new(), port: 514, tcp: false }.check().is_err());
        assert!(SyslogTarget { host: "a b".into(), port: 514, tcp: false }.check().is_err());
        assert!(SyslogTarget { host: "log.example.com".into(), port: 0, tcp: true }.check().is_err());
        assert!(SyslogTarget { host: "10.0.0.5".into(), port: 514, tcp: false }.check().is_ok());
        // UDP
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        u.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let t = SyslogTarget { host: "127.0.0.1".into(), port: u.local_addr().unwrap().port(), tcp: false };
        send_syslog(&t, "<110>1 hello udp").unwrap();
        let mut buf = [0u8; 256];
        let n = u.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"<110>1 hello udp");
        // TCP, one message per line
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let t = SyslogTarget { host: "127.0.0.1".into(), port: l.local_addr().unwrap().port(), tcp: true };
        let h = std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(c).read_line(&mut line).unwrap();
            line
        });
        send_syslog(&t, "<110>1 hello tcp").unwrap();
        assert_eq!(h.join().unwrap(), "<110>1 hello tcp\n");
        // nobody listening over TCP: an error, not a hang
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port();
        drop(dead);
        assert!(send_syslog(&SyslogTarget { host: "127.0.0.1".into(), port, tcp: true }, "x").is_err());
    }
}
