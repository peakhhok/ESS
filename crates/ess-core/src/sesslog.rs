//! 세션 기록: what a terminal showed, kept encrypted on this PC.
//!
//! One file per session, `<root>/<server id>/<unix start>-<8 hex>.esslog`. The content is sealed
//! record by record with a key derived from the vault's data key ([`derive_key`]), so a recording can
//! be read only while the vault is unlocked, and a crash loses at most the last few seconds.
//!
//! ```text
//! "ESSLOG1\n" | file id (16 random bytes) | { u32 BE length | nonce(24) || AEAD ciphertext }*
//! record AAD  = "ESSLOG1\n" | file id | counter (u64 BE) | kind (1 byte)
//! kind 0 = meta (JSON), kind 1 = terminal output, kind 2 = note, kind 3 = end (JSON, last record of an organization
//! recording that was closed properly: a file without one was cut off or is still being written)
//! ```
//!
//! The counter in the associated data makes a record that is removed, repeated or moved fail to open.
//! (Cutting records off the end cannot be noticed; the file is meant to be read, not to prove anything.)
//!
//! Only what the server sent is recorded (which includes what the server echoes of typed input).
//! Text typed where nothing is echoed, such as a password, never appears. Output of full-screen
//! programs (`vim`, `top`: the terminal's "alternate screen") is left out: it is a picture of the screen,
//! not a log.

use crate::crypto::{self, SecretKey, KEY_LEN};
use crate::error::{Error, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ESSLOG1\n";
const KIND_META: u8 = 0;
const KIND_DATA: u8 = 1;
const KIND_NOTE: u8 = 2;
const KIND_END: u8 = 3;
/// A record is flushed to disk when this much output is waiting.
const FLUSH_BYTES: usize = 16 * 1024;
/// ... or when it has waited this long.
pub const FLUSH_EVERY: Duration = Duration::from_secs(2);
/// Largest record read back (a damaged length cannot make the reader allocate a lot).
const MAX_RECORD: usize = 4 * 1024 * 1024;
/// Most output recorded in one session; the recording then stops with a note.
pub const MAX_LOG_BYTES: u64 = 20 * 1024 * 1024;
/// Most disk space all recordings may use; the oldest are removed first.
pub const MAX_TOTAL_BYTES: u64 = 500 * 1024 * 1024;
/// What one member's organization recordings may take together: past this their own oldest ones go first, so one
/// member cannot make the shared limit delete everybody else's recordings.
pub const MAX_MEMBER_BYTES: u64 = 100 * 1024 * 1024;
/// Most text [`read_text`] returns to the screen.
pub const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;

/// The key that seals recordings, derived from the vault's data key.
pub fn derive_key(dek: &SecretKey) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(b"ESS session log"), dek.as_slice());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"ESS session log key v1", &mut *out).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

/// A key for recordings that are not tied to a vault (an organization's), derived from `ikm` (a secret of that organization).
pub fn derive_key_from(ikm: &[u8]) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(b"ESS org session log"), ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"ESS org session log key v1", &mut *out).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogMeta {
    pub server_id: String,
    pub server_name: String,
    /// Unix seconds the session started.
    pub started: u64,
    /// An organization recording: whose terminal it was (empty for a personal recording).
    #[serde(default)]
    pub member: String,
    /// An organization recording: the address the member's PC connected from (empty when unknown).
    #[serde(default)]
    pub source: String,
    /// An organization recording: the serial of the certificate that opened the session, as in the issuance log.
    #[serde(default)]
    pub cert_serial: Option<u64>,
}

/// What the organization knows about a session besides whose terminal it is.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub source: String,
    pub cert_serial: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct EndRecord {
    ended: u64,
}

/// One recording as listed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogInfo {
    /// `<server id>/<file name without extension>`: what the other functions take.
    pub id: String,
    pub server_id: String,
    pub server_name: String,
    pub started: u64,
    /// Whose terminal it was (organization recordings only; empty otherwise).
    pub member: String,
    /// Size of the file on disk.
    pub bytes: u64,
    /// Where the member's PC connected from (organization recordings; empty when unknown).
    pub source: String,
    /// The certificate that opened the session (organization recordings).
    pub cert_serial: Option<u64>,
    /// When the recording was closed properly. `None`: it is still being written, or it was cut off (a crash, a lost
    /// connection, or the end of the file removed).
    pub ended: Option<u64>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn aad(file_id: &[u8; 16], counter: u64, kind: u8) -> Vec<u8> {
    let mut a = Vec::with_capacity(8 + 16 + 8 + 1);
    a.extend_from_slice(MAGIC);
    a.extend_from_slice(file_id);
    a.extend_from_slice(&counter.to_be_bytes());
    a.push(kind);
    a
}

/// A short, stable mark of whose recording a file is, kept in its name (empty for a personal recording).
fn owner_tag(member: &str) -> String {
    if member.is_empty() {
        return String::new();
    }
    data_encoding::HEXLOWER.encode(&<Sha256 as sha2::Digest>::digest(member.as_bytes())[..4])
}

fn plain_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn file_for(root: &Path, id: &str) -> Result<PathBuf> {
    let (server, file) = id.split_once('/').ok_or_else(|| Error::Invalid("bad recording id".into()))?;
    if !plain_name(server) || !plain_name(file) {
        return Err(Error::Invalid("bad recording id".into()));
    }
    Ok(root.join(server).join(format!("{file}.esslog")))
}

fn private_new(path: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Appends a session's output to its recording.
pub struct LogWriter {
    file: fs::File,
    path: PathBuf,
    /// Where the last complete record ends: a write that fails half way is cut back to here.
    good_len: u64,
    /// Something other than output was written (a note), so the recording is worth keeping even without output.
    noted: bool,
    key: SecretKey,
    file_id: [u8; 16],
    counter: u64,
    buf: Vec<u8>,
    recorded: u64,
    capped: bool,
    /// Inside a full-screen program: output is dropped (organization recordings keep the start of it, see `keep_alt`).
    alt: bool,
    /// An organization recording keeps what a full-screen program prints (up to [`ALT_KEEP_BYTES`] per run), so a
    /// member cannot hide commands by switching to the alternate screen by hand.
    keep_alt: bool,
    alt_kept: usize,
    /// Closing writes an end record (organization recordings).
    ends: bool,
    /// The start of an escape sequence that the next chunk may finish.
    carry: Vec<u8>,
    last_flush: Instant,
}

impl LogWriter {
    pub fn create(root: &Path, key: SecretKey, server_id: &str, server_name: &str, now: u64) -> Result<Self> {
        Self::create_for(root, key, server_id, server_name, "", now)
    }

    /// Like [`Self::create`], for an organization recording of `member`'s terminal.
    pub fn create_for(root: &Path, key: SecretKey, server_id: &str, server_name: &str, member: &str, now: u64) -> Result<Self> {
        Self::create_with(root, key, server_id, server_name, member, &Origin::default(), now)
    }

    /// An organization recording that also says where the session came from and which certificate opened it. It is
    /// closed with an end record, so a file that lacks one is known to have been cut off.
    pub fn create_with(root: &Path, key: SecretKey, server_id: &str, server_name: &str, member: &str, origin: &Origin, now: u64) -> Result<Self> {
        if !plain_name(server_id) {
            return Err(Error::Invalid("bad server id".into()));
        }
        let dir = root.join(server_id);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(root, std::os::unix::fs::PermissionsExt::from_mode(0o700));
            let _ = fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        }
        let owner = owner_tag(member);
        let mut file = None;
        let mut path = PathBuf::new();
        for _ in 0..8 {
            let tag = data_encoding::HEXLOWER.encode(&crypto::random_bytes::<4>());
            path = dir.join(if owner.is_empty() { format!("{now}-{tag}.esslog") } else { format!("{now}-{owner}-{tag}.esslog") });
            match private_new(&path) {
                Ok(f) => {
                    file = Some(f);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let mut file = file.ok_or_else(|| Error::Invalid("could not create a recording file".into()))?;
        let file_id: [u8; 16] = crypto::random_bytes();
        file.write_all(MAGIC)?;
        file.write_all(&file_id)?;
        let mut w = Self { file, path, good_len: (MAGIC.len() + 16) as u64, noted: false, key, file_id, counter: 0, buf: Vec::new(), recorded: 0, capped: false, alt: false, keep_alt: !member.is_empty(), ends: !member.is_empty(), alt_kept: 0, carry: Vec::new(), last_flush: Instant::now() };
        let meta = serde_json::to_vec(&LogMeta { server_id: server_id.into(), server_name: server_name.chars().take(200).collect(), started: now, member: member.chars().take(100).collect(), source: origin.source.chars().take(64).collect(), cert_serial: origin.cert_serial })?;
        if let Err(e) = w.record(KIND_META, &meta) {
            let _ = fs::remove_file(&w.path);
            return Err(e);
        }
        Ok(w)
    }

    fn record(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        let blob = crypto::seal_bytes(&self.key, &aad(&self.file_id, self.counter, kind), payload)?;
        // One write for the length and the record, so a full disk cannot leave a length without its record.
        let mut piece = Vec::with_capacity(4 + blob.len());
        piece.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        piece.extend_from_slice(&blob);
        if let Err(e) = self.file.write_all(&piece) {
            // cut the file back to the last complete record so what is already recorded stays readable
            let _ = self.file.set_len(self.good_len);
            let _ = std::io::Seek::seek(&mut self.file, std::io::SeekFrom::Start(self.good_len));
            return Err(e.into());
        }
        self.good_len += piece.len() as u64;
        self.counter += 1;
        if kind == KIND_NOTE {
            self.noted = true;
        }
        Ok(())
    }

    /// Take output from the server. Drops full-screen program output, and stops at [`MAX_LOG_BYTES`].
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.capped {
            return Ok(());
        }
        let kept = self.filter(data);
        self.buf.extend_from_slice(&kept);
        if self.recorded + self.buf.len() as u64 >= MAX_LOG_BYTES {
            let room = MAX_LOG_BYTES.saturating_sub(self.recorded) as usize;
            self.buf.truncate(room);
            self.flush()?;
            self.record(KIND_NOTE, "\n[ESS] 기록 크기 한도에 도달해 여기서 기록을 멈췄습니다. / Size limit reached; recording stopped here.\n".as_bytes())?;
            self.capped = true;
            return Ok(());
        }
        if self.buf.len() >= FLUSH_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    /// Whether waiting output should be written now (called on a timer).
    pub fn due(&self) -> bool {
        !self.buf.is_empty() && self.last_flush.elapsed() >= FLUSH_EVERY
    }

    pub fn flush(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            let data = std::mem::take(&mut self.buf);
            if let Err(e) = self.record(KIND_DATA, &data) {
                self.buf = data; // not lost: the next flush tries again
                return Err(e);
            }
            self.recorded += data.len() as u64;
        }
        self.last_flush = Instant::now();
        Ok(())
    }

    /// How many more bytes this recording takes before it reaches [`MAX_LOG_BYTES`] (what is waiting counts).
    pub fn room(&self) -> usize {
        MAX_LOG_BYTES.saturating_sub(self.recorded).saturating_sub(self.buf.len() as u64) as usize
    }

    /// End the recording here because the next piece would not fit: what is waiting is written, a note says so, and
    /// nothing more is taken. The caller sends the piece that did not fit to a new recording, so none of it is lost.
    pub fn cap_now(&mut self) -> Result<()> {
        if self.capped {
            return Ok(());
        }
        self.flush()?;
        self.record(KIND_NOTE, "\n[ESS] 기록 크기 한도에 도달해 여기서 기록을 멈췄습니다. / Size limit reached; recording stopped here.\n".as_bytes())?;
        self.capped = true;
        Ok(())
    }

    /// The size limit was reached: nothing more is taken, so the next piece belongs in a new recording.
    pub fn is_capped(&self) -> bool {
        self.capped
    }

    /// What the other functions take to name this recording (`<server id>/<file name without extension>`).
    pub fn id(&self) -> String {
        let stem = self.path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let dir = self.path.parent().and_then(|d| d.file_name()).map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        format!("{dir}/{stem}")
    }

    /// Nothing has been recorded: no output and no note (a session that was opened and closed without a word).
    pub fn is_empty(&self) -> bool {
        self.recorded == 0 && self.buf.is_empty() && !self.noted && self.carry.is_empty()
    }

    /// Like [`Self::finish`], but a recording with nothing in it is removed instead of left as an empty file.
    pub fn finish_or_discard(self) -> Result<()> {
        self.finish_or_discard_at(unix_now())
    }

    /// [`Self::finish_or_discard`] with the time the session really ended (a recording closed later because the
    /// member's PC went quiet ends when it was last heard from).
    pub fn finish_or_discard_at(self, ended: u64) -> Result<()> {
        if self.is_empty() {
            let _ = fs::remove_file(&self.path);
            if let Some(dir) = self.path.parent() {
                let _ = fs::remove_dir(dir); // only if empty
            }
            return Ok(());
        }
        self.finish_at(ended)
    }

    /// Write what is left and close the recording.
    pub fn finish(self) -> Result<()> {
        self.finish_at(unix_now())
    }

    pub fn finish_at(mut self, ended: u64) -> Result<()> {
        if !self.alt && !self.capped && !self.carry.is_empty() {
            let c = std::mem::take(&mut self.carry);
            self.buf.extend_from_slice(&c);
        }
        self.flush()?;
        if self.ends {
            self.record(KIND_END, &serde_json::to_vec(&EndRecord { ended })?)?;
        }
        self.file.sync_data().ok();
        Ok(())
    }

    /// One byte of output: kept outside a full-screen program, and inside one only for organization recordings
    /// (and only the first [`ALT_KEEP_BYTES`] of each run, so `top` cannot fill the file).
    fn keep_byte(&mut self, out: &mut Vec<u8>, b: u8) {
        if !self.alt {
            out.push(b);
        } else if self.keep_alt && self.alt_kept < ALT_KEEP_BYTES {
            out.push(b);
            self.alt_kept += 1;
            if self.alt_kept == ALT_KEEP_BYTES {
                out.extend_from_slice(ALT_CUT_NOTE.as_bytes());
            }
        }
    }

    /// Output without what a full-screen program draws. `ESC [ ? 1049 h` (also 47 and 1047) enters it,
    /// `... l` leaves it; a sequence cut in two by a chunk boundary is joined with the next chunk.
    fn filter(&mut self, data: &[u8]) -> Vec<u8> {
        let mut work = std::mem::take(&mut self.carry);
        work.extend_from_slice(data);
        let mut out = Vec::with_capacity(work.len());
        let mut i = 0;
        while i < work.len() {
            if work[i] != 0x1b {
                self.keep_byte(&mut out, work[i]);
                i += 1;
                continue;
            }
            match alt_sequence(&work[i..]) {
                Seq::Toggle(on, len) => {
                    if on != self.alt {
                        // what a full-screen program draws is not kept, but that it ran is
                        out.extend_from_slice(if on { ALT_ON_NOTE } else { ALT_OFF_NOTE }.as_bytes());
                        self.noted = true;
                        self.alt_kept = 0;
                    }
                    self.alt = on;
                    i += len;
                }
                Seq::Partial => {
                    self.carry = work[i..].to_vec();
                    break;
                }
                Seq::Other => {
                    self.keep_byte(&mut out, 0x1b);
                    i += 1;
                }
            }
        }
        out
    }
}

const ALT_ON_NOTE: &str = "\n[ESS] 전체 화면 프로그램 시작 / full-screen program started\n";
const ALT_CUT_NOTE: &str = "\n[ESS] 전체 화면 프로그램의 출력이 길어 여기부터 기록하지 않습니다 / the rest of this full-screen program's output is not recorded\n";
/// How much of one full-screen program run an organization recording keeps.
const ALT_KEEP_BYTES: usize = 256 * 1024;
const ALT_OFF_NOTE: &str = "\n[ESS] 전체 화면 프로그램 종료 / full-screen program ended\n";

enum Seq {
    /// A full-screen switch: `true` = entering, and how many bytes it takes.
    Toggle(bool, usize),
    /// Could still become one if more bytes arrive.
    Partial,
    Other,
}

fn alt_sequence(r: &[u8]) -> Seq {
    const HEAD: &[u8] = b"\x1b[?";
    if r.len() < HEAD.len() {
        return if HEAD.starts_with(r) { Seq::Partial } else { Seq::Other };
    }
    if !r.starts_with(HEAD) {
        return Seq::Other;
    }
    let digits = r[HEAD.len()..].iter().take_while(|c| c.is_ascii_digit()).count();
    let end = HEAD.len() + digits;
    if end >= r.len() {
        return if digits <= 5 { Seq::Partial } else { Seq::Other };
    }
    let num = std::str::from_utf8(&r[HEAD.len()..end]).unwrap_or("");
    match (r[end], num) {
        (b'h', "47" | "1047" | "1049") => Seq::Toggle(true, end + 1),
        (b'l', "47" | "1047" | "1049") => Seq::Toggle(false, end + 1),
        _ => Seq::Other,
    }
}

/// What one file holds: its meta and the raw output.
fn read_file(path: &Path, key: &SecretKey, want_data: bool, max_data: usize) -> Result<(LogMeta, Vec<u8>, bool)> {
    let mut f = fs::File::open(path)?;
    let mut head = [0u8; 24];
    f.read_exact(&mut head).map_err(|_| Error::Format("not an ESS recording".into()))?;
    if &head[..8] != MAGIC {
        return Err(Error::Format("not an ESS recording".into()));
    }
    let mut file_id = [0u8; 16];
    file_id.copy_from_slice(&head[8..]);
    let mut counter = 0u64;
    let mut meta: Option<LogMeta> = None;
    let mut data = Vec::new();
    let mut cut = false;
    loop {
        let mut len = [0u8; 4];
        match f.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
        let n = u32::from_be_bytes(len) as usize;
        if n > MAX_RECORD {
            return Err(Error::Format("damaged recording".into()));
        }
        let mut blob = vec![0u8; n];
        if f.read_exact(&mut blob).is_err() {
            break; // the app stopped in the middle of a write: what came before is fine
        }
        let kind = if counter == 0 { KIND_META } else if want_data { KIND_DATA } else { break };
        // A note shares the counter space with data records: try the kind this record claims in turn.
        // A record that does not open means the file was changed: that is an error, never a quietly shorter recording.
        let plain = match crypto::open_bytes(key, &aad(&file_id, counter, kind), &blob) {
            Ok(p) => (kind, p),
            Err(_) if kind == KIND_DATA => match crypto::open_bytes(key, &aad(&file_id, counter, KIND_NOTE), &blob) {
                Ok(p) => (KIND_NOTE, p),
                Err(_) => (KIND_END, crypto::open_bytes(key, &aad(&file_id, counter, KIND_END), &blob)?),
            },
            Err(e) => return Err(e),
        };
        counter += 1;
        match plain.0 {
            KIND_META => meta = Some(serde_json::from_slice(&plain.1).map_err(|e| Error::Format(e.to_string()))?),
            KIND_END => {}
            _ => {
                if data.len() + plain.1.len() > max_data {
                    let room = max_data.saturating_sub(data.len());
                    data.extend_from_slice(&plain.1[..room.min(plain.1.len())]);
                    cut = true;
                    break;
                }
                data.extend_from_slice(&plain.1);
            }
        }
        if !want_data {
            break;
        }
    }
    Ok((meta.ok_or_else(|| Error::Format("recording has no header".into()))?, data, cut))
}

/// When a recording was closed properly: the last record, if it is an end record. Only the lengths of the records
/// before it are read, so listing many recordings stays cheap. `None` for a recording that was cut off.
fn file_end(path: &Path, key: &SecretKey) -> Option<u64> {
    let mut f = fs::File::open(path).ok()?;
    let total = f.metadata().ok()?.len();
    let mut head = [0u8; 24];
    f.read_exact(&mut head).ok()?;
    if &head[..8] != MAGIC {
        return None;
    }
    let mut file_id = [0u8; 16];
    file_id.copy_from_slice(&head[8..]);
    let mut pos = 24u64;
    let (mut counter, mut last): (u64, Option<(u64, u64, u64)>) = (0, None); // the last record: position, length, counter
    while pos + 4 <= total {
        let mut len = [0u8; 4];
        f.read_exact(&mut len).ok()?;
        let n = u32::from_be_bytes(len) as u64;
        if n as usize > MAX_RECORD || pos + 4 + n > total {
            return None;
        }
        last = Some((pos + 4, n, counter));
        counter += 1;
        pos += 4 + n;
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(pos)).ok()?;
    }
    let (at, n, c) = last?;
    if c == 0 {
        return None;
    }
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(at)).ok()?;
    let mut blob = vec![0u8; n as usize];
    f.read_exact(&mut blob).ok()?;
    let plain = crypto::open_bytes(key, &aad(&file_id, c, KIND_END), &blob).ok()?;
    serde_json::from_slice::<EndRecord>(&plain).ok().map(|e| e.ended)
}

/// All recordings (of one server, or of every server), newest first. Files that cannot be read are skipped.
pub fn list(root: &Path, key: &SecretKey, server_id: Option<&str>) -> Vec<LogInfo> {
    let mut out = Vec::new();
    let Ok(dirs) = fs::read_dir(root) else { return out };
    for d in dirs.flatten() {
        let sid = d.file_name().to_string_lossy().to_string();
        if !plain_name(&sid) || server_id.is_some_and(|s| s != sid) {
            continue;
        }
        let Ok(files) = fs::read_dir(d.path()) else { continue };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".esslog") else { continue };
            if !plain_name(stem) {
                continue;
            }
            let Ok(meta) = read_file(&f.path(), key, false, 0).map(|r| r.0) else { continue };
            let bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
            out.push(LogInfo { id: format!("{sid}/{stem}"), server_id: sid.clone(), server_name: meta.server_name, started: meta.started, member: meta.member, bytes, source: meta.source, cert_serial: meta.cert_serial, ended: file_end(&f.path(), key) });
        }
    }
    out.sort_by(|a, b| b.started.cmp(&a.started).then_with(|| b.id.cmp(&a.id)));
    out
}

/// What the list shows about one recording.
pub fn info(root: &Path, key: &SecretKey, id: &str) -> Result<LogInfo> {
    let path = file_for(root, id)?;
    let meta = read_file(&path, key, false, 0)?.0;
    let (sid, stem) = id.split_once('/').unwrap_or_default();
    Ok(LogInfo { id: format!("{sid}/{stem}"), server_id: sid.into(), server_name: meta.server_name, started: meta.started, member: meta.member, bytes: fs::metadata(&path).map(|m| m.len()).unwrap_or(0), source: meta.source, cert_serial: meta.cert_serial, ended: file_end(&path, key) })
}

/// One recording as plain text (control sequences removed), and whether it was cut at `max` bytes.
pub fn read_text(root: &Path, key: &SecretKey, id: &str, max: usize) -> Result<(LogMeta, String, bool)> {
    let (meta, data, cut) = read_file(&file_for(root, id)?, key, true, max)?;
    Ok((meta, to_text(&data), cut))
}

/// When the recording `id` was closed properly (see [`LogInfo::ended`]).
pub fn read_ended(root: &Path, key: &SecretKey, id: &str) -> Option<u64> {
    file_end(&file_for(root, id).ok()?, key)
}

/// One recording that contains a searched text.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SearchHit {
    pub id: String,
    /// The first line that matched (cut to a readable length).
    pub line: String,
}

/// The longest searched text.
pub const MAX_QUERY_CHARS: usize = 200;

/// Recordings whose text contains `needle` (case does not matter), newest first, at most `max_hits`. Each file is
/// read in full up to the per-recording size limit, so a hit near the end of a long recording is found too.
/// Recordings that cannot be read are skipped.
pub fn search(root: &Path, key: &SecretKey, needle: &str, max_hits: usize) -> Vec<SearchHit> {
    let needle = needle.trim().to_lowercase();
    if needle.is_empty() || needle.chars().count() > MAX_QUERY_CHARS {
        return Vec::new();
    }
    let mut out = Vec::new();
    for info in list(root, key, None) {
        if out.len() >= max_hits {
            break;
        }
        let Ok((_, text, _)) = read_text(root, key, &info.id, MAX_LOG_BYTES as usize + 4096) else { continue };
        if let Some(line) = text.lines().find(|l| l.to_lowercase().contains(&needle)) {
            out.push(SearchHit { id: info.id, line: line.trim().chars().take(160).collect() });
        }
    }
    out
}

pub fn delete(root: &Path, id: &str) -> Result<()> {
    let p = file_for(root, id)?;
    match fs::remove_file(&p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let _ = fs::remove_dir(p.parent().unwrap_or(root)); // only if empty
    Ok(())
}

/// Remove every recording of a server.
pub fn delete_server(root: &Path, server_id: &str) -> Result<usize> {
    if !plain_name(server_id) {
        return Err(Error::Invalid("bad server id".into()));
    }
    let dir = root.join(server_id);
    let n = fs::read_dir(&dir).map(|d| d.flatten().filter(|f| f.file_name().to_string_lossy().ends_with(".esslog")).count()).unwrap_or(0);
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

/// Remove recordings older than `max_age_days` (0 = no age limit), then the oldest ones until all
/// of them fit in `max_total` bytes. Returns how many files went.
pub fn prune(root: &Path, max_age_days: u32, max_total: u64, now: u64) -> usize {
    let mut files: Vec<(PathBuf, u64, u64)> = Vec::new(); // path, modified (unix), size
    let Ok(dirs) = fs::read_dir(root) else { return 0 };
    for d in dirs.flatten() {
        let Ok(inner) = fs::read_dir(d.path()) else { continue };
        for f in inner.flatten() {
            if !f.file_name().to_string_lossy().ends_with(".esslog") {
                continue;
            }
            let Ok(m) = f.metadata() else { continue };
            let t = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
            files.push((f.path(), t, m.len()));
        }
    }
    files.sort_by_key(|f| f.1);
    let mut gone = 0;
    let mut total: u64 = files.iter().map(|f| f.2).sum();
    let limit = max_age_days as u64 * 86_400;
    for (p, t, size) in &files {
        let too_old = max_age_days > 0 && now.saturating_sub(*t) > limit;
        if (too_old || total > max_total) && fs::remove_file(p).is_ok() {
            total = total.saturating_sub(*size);
            gone += 1;
            let _ = fs::remove_dir(p.parent().unwrap_or(root));
        }
    }
    gone
}

/// What the organization recordings take on disk: all of them, and those of `member` (named by their file names).
pub fn usage(root: &Path, member: &str) -> (u64, u64) {
    let tag = owner_tag(member);
    let (mut all, mut mine) = (0u64, 0u64);
    let Ok(dirs) = fs::read_dir(root) else { return (0, 0) };
    for d in dirs.flatten() {
        let Ok(inner) = fs::read_dir(d.path()) else { continue };
        for f in inner.flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".esslog") else { continue };
            let Ok(m) = f.metadata() else { continue };
            all += m.len();
            let mut parts = stem.split('-');
            if !tag.is_empty() && parts.nth(1) == Some(tag.as_str()) && parts.next().is_some() {
                mine += m.len();
            }
        }
    }
    (all, mine)
}

/// Terminal output as text: control sequences dropped, `\r`, backspace and "erase to end of line"
/// applied the way a terminal would, so a typed line reads as it appeared on screen.
pub fn to_text(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len());
    let mut line: Vec<char> = Vec::new();
    let mut col = 0usize;
    let mut it = s.chars().peekable();
    let flush_line = |line: &mut Vec<char>, out: &mut String| {
        let t: String = line.iter().collect();
        out.push_str(t.trim_end());
        line.clear();
    };
    while let Some(c) = it.next() {
        match c {
            '\x1b' => match it.peek().copied() {
                Some('[') => {
                    it.next();
                    let mut params = String::new();
                    let mut last = '\0';
                    for n in it.by_ref() {
                        if ('\x40'..='\x7e').contains(&n) {
                            last = n;
                            break;
                        }
                        params.push(n);
                    }
                    match last {
                        'K' if params.is_empty() || params == "0" => line.truncate(col),
                        'K' if params == "2" => {
                            line.clear();
                            col = 0;
                        }
                        'C' => col = (col + params.parse::<usize>().unwrap_or(1).max(1)).min(line.len()),
                        'D' => col = col.saturating_sub(params.parse::<usize>().unwrap_or(1).max(1)),
                        'P' => {
                            let n = params.parse::<usize>().unwrap_or(1).max(1);
                            let end = (col + n).min(line.len());
                            if col < end {
                                line.drain(col..end);
                            }
                        }
                        _ => {}
                    }
                }
                Some(']') => {
                    it.next();
                    while let Some(n) = it.next() {
                        if n == '\x07' {
                            break;
                        }
                        if n == '\x1b' {
                            it.next_if_eq(&'\\');
                            break;
                        }
                    }
                }
                // ESC ( B and friends pick a character set: one more byte
                Some('(' | ')' | '*' | '+') => {
                    it.next();
                    it.next();
                }
                Some(_) => {
                    it.next();
                }
                None => {}
            },
            '\r' => col = 0,
            '\n' => {
                flush_line(&mut line, &mut out);
                out.push('\n');
                col = 0;
            }
            '\x08' => col = col.saturating_sub(1),
            '\x07' => {}
            c if c.is_control() && c != '\t' => {}
            c => {
                if col < line.len() {
                    line[col] = c;
                } else {
                    line.push(c);
                }
                col += 1;
            }
        }
    }
    flush_line(&mut line, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretKey {
        derive_key(&Zeroizing::new([7u8; KEY_LEN]))
    }

    fn one(root: &Path, key: &SecretKey) -> LogInfo {
        let l = list(root, key, None);
        assert_eq!(l.len(), 1);
        l.into_iter().next().unwrap()
    }

    #[test]
    fn round_trip_lists_and_reads_back_as_text() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "srv1", "웹 서버", 1000).unwrap();
        w.write(b"ops@web:~$ ls\r\n").unwrap();
        w.write("a.txt  \x1b[0m\x1b[01;34mdocs\x1b[0m\r\n한글\r\n".as_bytes()).unwrap();
        w.finish().unwrap();
        let info = one(d.path(), &key());
        assert_eq!((info.server_id.as_str(), info.server_name.as_str(), info.started), ("srv1", "웹 서버", 1000));
        let (meta, text, cut) = read_text(d.path(), &key(), &info.id, MAX_TEXT_BYTES).unwrap();
        assert_eq!(meta.server_name, "웹 서버");
        assert_eq!(text, "ops@web:~$ ls\na.txt  docs\n한글\n");
        assert!(!cut);
    }

    #[test]
    fn an_organization_recording_names_the_member_and_old_ones_still_open() {
        let d = tempfile::tempdir().unwrap();
        let k = derive_key_from(b"org secret");
        assert_ne!(*k, *derive_key_from(b"another secret"));
        let mut w = LogWriter::create_for(d.path(), k.clone(), "srv1", "web", "park", 2000).unwrap();
        w.write(b"whoami\r\npark\r\n").unwrap();
        w.finish().unwrap();
        let info = one(d.path(), &k);
        assert_eq!(info.member, "park");
        assert_eq!(read_text(d.path(), &k, &info.id, MAX_TEXT_BYTES).unwrap().1, "whoami\npark\n");
        // a header written before `member` existed has none
        let old: LogMeta = serde_json::from_str(r#"{"server_id":"a","server_name":"b","started":1}"#).unwrap();
        assert_eq!(old.member, "");
    }

    #[test]
    fn the_file_holds_no_plain_text_and_needs_the_right_key() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "s", "name-visible?", 5).unwrap();
        w.write(b"SECRET-TOKEN-123").unwrap();
        w.finish().unwrap();
        let info = one(d.path(), &key());
        let bytes = fs::read(file_for(d.path(), &info.id).unwrap()).unwrap();
        let hay = String::from_utf8_lossy(&bytes);
        assert!(!hay.contains("SECRET-TOKEN") && !hay.contains("name-visible"), "neither output nor server name is readable");
        let other = derive_key(&Zeroizing::new([8u8; KEY_LEN]));
        assert!(list(d.path(), &other, None).is_empty(), "another key cannot even list it");
        assert!(read_text(d.path(), &other, &info.id, MAX_TEXT_BYTES).is_err());
    }

    #[test]
    fn an_organization_recording_says_where_it_came_from_and_when_it_was_closed() {
        let d = tempfile::tempdir().unwrap();
        let origin = Origin { source: "203.0.113.7".into(), cert_serial: Some(41) };
        let mut w = LogWriter::create_with(d.path(), key(), "s", "web", "park", &origin, 100).unwrap();
        w.write(b"hello\n").unwrap();
        w.flush().unwrap();
        let live = one(d.path(), &key());
        assert_eq!((live.source.as_str(), live.cert_serial, live.ended), ("203.0.113.7", Some(41), None), "still being written");
        w.finish_at(160).unwrap();
        let i = one(d.path(), &key());
        assert_eq!((i.member.as_str(), i.source.as_str(), i.cert_serial, i.ended), ("park", "203.0.113.7", Some(41), Some(160)));
        assert_eq!(read_ended(d.path(), &key(), &i.id), Some(160));
        let (meta, text, cut) = read_text(d.path(), &key(), &i.id, MAX_TEXT_BYTES).unwrap();
        assert_eq!((text.as_str(), cut, meta.cert_serial), ("hello\n", false, Some(41)), "the end record is not output");
        // a cut-off cap still ends properly
        let mut c = LogWriter::create_with(d.path(), key(), "s2", "db", "kim", &Origin::default(), 200).unwrap();
        c.write(b"x").unwrap();
        c.finish_at(210).unwrap();
        assert_eq!(list(d.path(), &key(), Some("s2"))[0].ended, Some(210));
    }

    #[test]
    fn a_text_search_finds_the_recordings_that_contain_it() {
        let d = tempfile::tempdir().unwrap();
        for (server, member, text, at) in [("s1", "park", "sudo systemctl restart nginx\n", 10u64), ("s2", "kim", "ls -la\nDROP TABLE users;\n", 20), ("s1", "kim", "uptime\n", 30)] {
            let mut w = LogWriter::create_with(d.path(), key(), server, "n", member, &Origin::default(), at).unwrap();
            w.write(text.as_bytes()).unwrap();
            w.finish_at(at + 5).unwrap();
        }
        let hit = search(d.path(), &key(), "drop table", 10);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].line, "DROP TABLE users;");
        assert_eq!(search(d.path(), &key(), "  NGINX ", 10).len(), 1, "case and outer spaces do not matter");
        assert!(search(d.path(), &key(), "nothing like this", 10).is_empty());
        assert!(search(d.path(), &key(), "", 10).is_empty());
        assert!(search(d.path(), &key(), &"a".repeat(MAX_QUERY_CHARS + 1), 10).is_empty());
        assert_eq!(search(d.path(), &key(), "s", 2).len(), 2, "capped");
        assert!(search(d.path(), &derive_key(&Zeroizing::new([9u8; KEY_LEN])), "uptime", 10).is_empty(), "the wrong key finds nothing");
    }

    #[test]
    fn a_recording_without_its_end_is_shown_as_cut_off() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create_with(d.path(), key(), "s", "web", "park", &Origin::default(), 100).unwrap();
        w.write(b"one\n").unwrap();
        w.flush().unwrap();
        w.write(b"two\n").unwrap();
        w.flush().unwrap();
        w.finish_at(150).unwrap();
        let id = one(d.path(), &key()).id;
        let p = file_for(d.path(), &id).unwrap();
        let full = fs::read(&p).unwrap();
        assert_eq!(read_ended(d.path(), &key(), &id), Some(150));
        // the end record taken off: the rest still reads, but nobody can claim it was closed
        let end_len = {
            let mut pos = 24usize;
            let mut last = 0usize;
            while pos < full.len() {
                last = pos;
                pos += 4 + u32::from_be_bytes(full[pos..pos + 4].try_into().unwrap()) as usize;
            }
            last
        };
        fs::write(&p, &full[..end_len]).unwrap();
        assert_eq!(read_ended(d.path(), &key(), &id), None);
        assert_eq!(read_text(d.path(), &key(), &id, MAX_TEXT_BYTES).unwrap().1, "one\ntwo\n");
        // a half-written last record is not an end either
        fs::write(&p, &full[..full.len() - 3]).unwrap();
        assert_eq!(read_ended(d.path(), &key(), &id), None);
        // a personal recording has no end record at all
        let d2 = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d2.path(), key(), "s", "n", 5).unwrap();
        w.write(b"a\n").unwrap();
        w.finish().unwrap();
        assert_eq!(one(d2.path(), &key()).ended, None);
    }

    #[test]
    fn a_changed_removed_or_reordered_record_fails() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "s", "n", 5).unwrap();
        for i in 0..3 {
            w.write(format!("line {i}\n").as_bytes()).unwrap();
            w.flush().unwrap();
        }
        w.finish().unwrap();
        let id = one(d.path(), &key()).id;
        let p = file_for(d.path(), &id).unwrap();
        let orig = fs::read(&p).unwrap();
        assert!(read_text(d.path(), &key(), &id, MAX_TEXT_BYTES).is_ok());

        let mut flipped = orig.clone();
        let at = flipped.len() - 5;
        flipped[at] ^= 1;
        fs::write(&p, &flipped).unwrap();
        assert!(read_text(d.path(), &key(), &id, MAX_TEXT_BYTES).is_err(), "a flipped byte");

        // remove the first data record (right after the meta record)
        let first = 24;
        let meta_len = u32::from_be_bytes(orig[first..first + 4].try_into().unwrap()) as usize;
        let rec2 = first + 4 + meta_len;
        let rec2_len = u32::from_be_bytes(orig[rec2..rec2 + 4].try_into().unwrap()) as usize;
        let mut cut = orig[..rec2].to_vec();
        cut.extend_from_slice(&orig[rec2 + 4 + rec2_len..]);
        fs::write(&p, &cut).unwrap();
        assert!(read_text(d.path(), &key(), &id, MAX_TEXT_BYTES).is_err(), "a record taken out of the middle");
    }

    #[test]
    fn a_write_cut_short_by_a_crash_still_reads_what_came_before() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "s", "n", 5).unwrap();
        w.write(b"first\n").unwrap();
        w.flush().unwrap();
        w.write(b"second\n").unwrap();
        w.flush().unwrap();
        drop(w);
        let id = one(d.path(), &key()).id;
        let p = file_for(d.path(), &id).unwrap();
        let bytes = fs::read(&p).unwrap();
        fs::write(&p, &bytes[..bytes.len() - 10]).unwrap();
        let (_, text, _) = read_text(d.path(), &key(), &id, MAX_TEXT_BYTES).unwrap();
        assert_eq!(text, "first\n");
    }

    #[test]
    fn full_screen_programs_are_left_out_even_when_the_switch_is_split() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "s", "n", 5).unwrap();
        w.write(b"before\r\n").unwrap();
        w.write(b"\x1b[?10").unwrap(); // the sequence is cut here
        w.write(b"49hVIM SCREEN GARBAGE\r\nmore garbage").unwrap();
        w.write(b"\x1b[?1049l").unwrap();
        w.write(b"after\r\n").unwrap();
        w.write(b"\x1b[?1h not alt \x1b[?2004h\r\n").unwrap();
        w.finish().unwrap();
        let id = one(d.path(), &key()).id;
        let (_, text, _) = read_text(d.path(), &key(), &id, MAX_TEXT_BYTES).unwrap();
        assert!(!text.contains("GARBAGE"), "{text}");
        assert!(text.contains("before") && text.contains("after") && text.contains("not alt"), "{text}");
    }

    #[test]
    fn the_size_limit_stops_the_recording_with_a_note() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "s", "n", 5).unwrap();
        let chunk = vec![b'x'; 1024 * 1024];
        for _ in 0..25 {
            w.write(&chunk).unwrap();
        }
        w.finish().unwrap();
        let id = one(d.path(), &key()).id;
        let (_, text, _) = read_text(d.path(), &key(), &id, 64 * 1024 * 1024).unwrap();
        assert!(text.len() as u64 <= MAX_LOG_BYTES + 400, "{}", text.len());
        assert!(text.contains("Size limit reached"));
    }

    #[test]
    fn reading_is_cut_at_the_screen_limit() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "s", "n", 5).unwrap();
        w.write(&vec![b'y'; 100_000]).unwrap();
        w.finish().unwrap();
        let id = one(d.path(), &key()).id;
        let (_, text, cut) = read_text(d.path(), &key(), &id, 1000).unwrap();
        assert!(cut && text.len() == 1000);
    }

    #[test]
    fn ids_cannot_leave_the_folder() {
        let d = tempfile::tempdir().unwrap();
        for bad in ["../x/y", "a/../b", "a/b/c", "/etc/passwd", "a", "a/", "/b", "a/b.c", ""] {
            assert!(file_for(d.path(), bad).is_err(), "{bad}");
        }
        assert!(delete(d.path(), "../../etc/passwd").is_err());
        assert!(LogWriter::create(d.path(), key(), "../evil", "n", 1).is_err());
        assert!(delete_server(d.path(), "..").is_err());
    }

    #[test]
    fn delete_and_prune() {
        let d = tempfile::tempdir().unwrap();
        for (sid, t) in [("a", 100u64), ("a", 200), ("b", 300)] {
            let mut w = LogWriter::create(d.path(), key(), sid, sid, t).unwrap();
            w.write(&vec![b'z'; 4000]).unwrap();
            w.finish().unwrap();
        }
        assert_eq!(list(d.path(), &key(), None).len(), 3);
        assert_eq!(list(d.path(), &key(), Some("a")).len(), 2);
        let first = list(d.path(), &key(), Some("b"))[0].id.clone();
        delete(d.path(), &first).unwrap();
        assert_eq!(list(d.path(), &key(), None).len(), 2);
        assert!(!d.path().join("b").exists(), "an emptied folder goes too");
        assert_eq!(delete_server(d.path(), "a").unwrap(), 2);
        assert!(list(d.path(), &key(), None).is_empty());

        // prune: by age, then by total size (files were just written, so "now" is moved forward)
        for t in [1u64, 2, 3] {
            let mut w = LogWriter::create(d.path(), key(), "p", "p", t).unwrap();
            w.write(&vec![b'q'; 5000]).unwrap();
            w.finish().unwrap();
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(prune(d.path(), 0, u64::MAX, now), 0, "no limits, nothing goes");
        assert_eq!(prune(d.path(), 30, u64::MAX, now), 0, "all are new");
        assert_eq!(prune(d.path(), 30, u64::MAX, now + 40 * 86_400), 3, "all are older than 30 days then");
        for t in [1u64, 2, 3] {
            let mut w = LogWriter::create(d.path(), key(), "p", "p", t).unwrap();
            w.write(&vec![b'q'; 5000]).unwrap();
            w.finish().unwrap();
        }
        let left = prune(d.path(), 0, 6000, now);
        assert!(left >= 1 && list(d.path(), &key(), None).len() <= 1, "oldest removed until it fits");
    }

    #[test]
    fn text_follows_the_terminal_for_returns_backspaces_and_erase() {
        assert_eq!(to_text(b"abc\rX\r\n"), "Xbc\n");
        assert_eq!(to_text(b"ls -z\x08\x08-l\r\n"), "ls -l\n", "backspace then retype overwrites");
        assert_eq!(to_text(b"hello\x1b[3D\x1b[Kp\r\n"), "hep\n");
        assert_eq!(to_text(b"\x1b]0;title\x07\x1b]7;file:///x\x1b\\prompt$ \r\n"), "prompt$\n", "OSC sequences go");
        assert_eq!(to_text(b"50%\r100%\r\ndone"), "100%\ndone");
        assert_eq!(to_text("tab\there\r\n".as_bytes()), "tab\there\n");
    }

    #[test]
    fn an_empty_recording_is_removed_but_one_that_ran_a_full_screen_program_is_kept_with_a_note() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        // opened and closed without a word
        let w = LogWriter::create(d.path(), k.clone(), "srv1", "web", 1000).unwrap();
        assert!(w.is_empty());
        w.finish_or_discard().unwrap();
        assert!(list(d.path(), &k, None).is_empty());
        assert!(!d.path().join("srv1").exists(), "the empty folder goes too");
        // only a full-screen program: the screen is not kept, the fact that it ran is
        let mut w = LogWriter::create(d.path(), k.clone(), "srv1", "web", 1001).unwrap();
        w.write(b"\x1b[?1049hVIM SCREEN CONTENT\x1b[?1049l").unwrap();
        assert!(!w.is_empty());
        w.finish_or_discard().unwrap();
        let info = one(d.path(), &k);
        let text = read_text(d.path(), &k, &info.id, MAX_TEXT_BYTES).unwrap().1;
        assert!(text.contains("전체 화면 프로그램 시작") && text.contains("종료"), "{text}");
        assert!(!text.contains("VIM SCREEN CONTENT"));
    }

    #[test]
    fn a_flush_that_fails_keeps_the_output_for_the_next_try() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create(d.path(), key(), "srv1", "web", 1000).unwrap();
        w.write(b"kept\r\n").unwrap();
        // make the file refuse writes: reopen it read-only in place of the writer's handle
        let ro = fs::File::open(&w.path).unwrap();
        let good = std::mem::replace(&mut w.file, ro);
        assert!(w.flush().is_err());
        assert_eq!(w.buf, b"kept\r\n");
        w.file = good;
        w.flush().unwrap();
        w.finish().unwrap();
        let info = one(d.path(), &key());
        assert_eq!(read_text(d.path(), &key(), &info.id, MAX_TEXT_BYTES).unwrap().1, "kept\n");
    }

    #[test]
    fn usage_is_counted_per_member_from_the_file_names() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let make = |member: &str, at: u64, text: &str| {
            let mut w = LogWriter::create_for(d.path(), k.clone(), "srv1", "web", member, at).unwrap();
            w.write(text.as_bytes()).unwrap();
            w.finish().unwrap();
        };
        make("park", 1000, &"park ".repeat(400));
        make("kim", 1001, "kim\r\n");
        make("park", 1002, &"park ".repeat(400));
        let l = list(d.path(), &k, None);
        let sum = |m: &str| l.iter().filter(|i| i.member == m).map(|i| i.bytes).sum::<u64>();
        let (all, mine) = usage(d.path(), "park");
        assert_eq!((all, mine), (sum("park") + sum("kim"), sum("park")));
        assert_eq!(usage(d.path(), "kim").1, sum("kim"));
        assert_eq!(usage(d.path(), "nobody").1, 0);
        assert_eq!(usage(d.path(), "").1, 0, "personal recordings have no owner");
    }

    #[test]
    fn an_organization_recording_keeps_the_start_of_a_full_screen_run() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let mut w = LogWriter::create_for(d.path(), k.clone(), "srv1", "web", "park", 1000).unwrap();
        w.write(b"\x1b[?1049hsecret-command-typed-on-the-alternate-screen\r\n").unwrap();
        w.write(&vec![b'x'; ALT_KEEP_BYTES]).unwrap();
        w.write(b"\x1b[?1049lback\r\n").unwrap();
        w.finish().unwrap();
        let info = one(d.path(), &k);
        let text = read_text(d.path(), &k, &info.id, MAX_TEXT_BYTES).unwrap().1;
        assert!(text.contains("secret-command-typed-on-the-alternate-screen"));
        assert!(text.contains("여기부터 기록하지 않습니다") && text.ends_with("back\n"), "{}", &text[text.len().saturating_sub(200)..]);
        assert!(w_is_small(&text), "the run is cut, not kept whole");
    }

    fn w_is_small(t: &str) -> bool {
        t.len() < ALT_KEEP_BYTES + 4096
    }

    #[test]
    fn a_recording_that_hit_the_size_limit_says_so_and_has_an_id() {
        let d = tempfile::tempdir().unwrap();
        let mut w = LogWriter::create_for(d.path(), key(), "srv1", "web", "park", 1000).unwrap();
        assert!(!w.is_capped());
        assert!(w.id().starts_with("srv1/1000-"), "{}", w.id());
        w.write(&vec![b'y'; MAX_LOG_BYTES as usize + 10]).unwrap();
        assert!(w.is_capped());
        w.finish().unwrap();
    }
}
