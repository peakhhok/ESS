//! SFTP uploads (files and folders) with progress and cancellation.
//!
//! Safety properties:
//!  - the server's host key must be pinned (same connection path as everything else);
//!  - data is written to a hidden temporary `.<name>.ess-part` file and renamed only when complete, so a
//!    dropped connection or cancel never leaves a half-written file under the real name; the temporary
//!    file is kept and continued by the next attempt after it has been checked (see `resume`);
//!  - symlinks on the local side are never followed (they could point outside the dropped folder);
//!  - remote paths are SFTP paths, never passed through a shell.

use crate::conn::{connect, remote};
use crate::resume::{self, Meta, Plan as Resume};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const CHUNK: usize = 256 * 1024;
const MAX_ENTRIES: usize = 50_000;
const MAX_DEPTH: usize = 64;

// ---- local scan -----------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct LocalEntry {
    #[serde(skip)]
    pub local: PathBuf,
    /// Path relative to the destination directory, `/`-separated.
    pub remote_rel: String,
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Plan {
    pub entries: Vec<LocalEntry>,
    pub files: usize,
    pub dirs: usize,
    pub total_bytes: u64,
    /// Symlinks, unreadable items and non-UTF-8 names that were left out.
    pub skipped: Vec<String>,
}

pub(crate) fn name_ok(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\0', '\n', '\r'])
}

/// Scan dropped paths. Folders are walked recursively in a stable order.
pub fn plan_local(paths: &[PathBuf]) -> Result<Plan> {
    let mut plan = Plan::default();
    if paths.is_empty() {
        return Err(Error::Invalid("nothing to upload".into()));
    }
    for p in paths {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| name_ok(n))
            .ok_or_else(|| Error::Invalid(format!("unsupported file name: {}", p.display())))?
            .to_string();
        walk(p, name, 0, &mut plan)?;
    }
    Ok(plan)
}

fn walk(path: &Path, rel: String, depth: usize, plan: &mut Plan) -> Result<()> {
    if plan.entries.len() >= MAX_ENTRIES {
        return Err(Error::Invalid(format!("too many items (limit {MAX_ENTRIES})")));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        plan.skipped.push(format!("{rel} (symlink)"));
        return Ok(());
    }
    if meta.is_dir() {
        if depth >= MAX_DEPTH {
            plan.skipped.push(format!("{rel} (too deep)"));
            return Ok(());
        }
        plan.dirs += 1;
        plan.entries.push(LocalEntry { local: path.to_path_buf(), remote_rel: rel.clone(), size: 0, is_dir: true });
        let mut children: Vec<_> = std::fs::read_dir(path)?.filter_map(|e| e.ok()).collect();
        children.sort_by_key(|e| e.file_name());
        for c in children {
            match c.file_name().to_str().filter(|n| name_ok(n)) {
                Some(n) => walk(&c.path(), format!("{rel}/{n}"), depth + 1, plan)?,
                None => plan.skipped.push(format!("{rel}/{} (unsupported name)", c.file_name().to_string_lossy())),
            }
        }
    } else if meta.is_file() {
        plan.files += 1;
        plan.total_bytes += meta.len();
        plan.entries.push(LocalEntry { local: path.to_path_buf(), remote_rel: rel, size: meta.len(), is_dir: false });
    } else {
        plan.skipped.push(format!("{rel} (not a regular file)"));
    }
    Ok(())
}

// ---- upload ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// Leave files that already exist on the server untouched.
    Skip,
    /// Replace existing files.
    Replace,
}

#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    pub current: String,
    /// The current file continues an earlier attempt from this many bytes.
    pub resume_from: Option<u64>,
    /// Bytes counted in `bytes_done` that were already there from earlier attempts (not sent now),
    /// so a speed can be worked out from the rest.
    pub resumed: u64,
    /// A one-line message for the user (e.g. why a file starts over). Sent once.
    pub notice: Option<String>,
}

/// What a transfer reports besides plain byte counts.
#[derive(Default)]
pub(crate) struct Track {
    pub resumed: u64,
    pub resume_from: Option<u64>,
    pub notice: Option<String>,
}

pub(crate) fn emit(
    progress: &mut (dyn FnMut(&Progress) + Send),
    track: &mut Track,
    done: u64,
    total: u64,
    files_done: usize,
    files_total: usize,
    current: &str,
) {
    progress(&Progress {
        bytes_done: done,
        bytes_total: total,
        files_done,
        files_total,
        current: current.to_string(),
        resume_from: track.resume_from,
        resumed: track.resumed,
        notice: track.notice.take(),
    });
}

#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadReport {
    /// Absolute remote directory the items were placed in.
    pub dest: String,
    pub uploaded: usize,
    pub skipped_existing: usize,
    pub bytes: u64,
    pub failed: Vec<Failure>,
    pub left_out: Vec<String>,
    pub cancelled: bool,
    /// Files that continued an earlier attempt instead of starting over.
    pub resumed: usize,
    /// Files whose unfinished temporary file was kept on the server for the next attempt.
    pub kept_partial: Vec<String>,
    /// One-line messages (e.g. why a file started over).
    pub notes: Vec<String>,
}

pub(crate) fn sftp_err<E: std::fmt::Display>(e: E) -> Error {
    remote(e)
}

/// Turn the user's destination into an absolute remote directory.
/// `~`, `~/x` and relative paths are relative to the login home; absolute paths stay as they are.
pub(crate) fn resolve_dest(home: &str, dest: &str) -> Result<String> {
    let d = dest.trim();
    if d.contains(['\0', '\n', '\r']) {
        return Err(Error::Invalid("invalid destination".into()));
    }
    let home = home.trim_end_matches('/');
    let joined = if d.is_empty() || d == "~" {
        home.to_string()
    } else if let Some(rest) = d.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else if d.starts_with('/') {
        d.to_string()
    } else {
        format!("{home}/{d}")
    };
    let trimmed = joined.trim_end_matches('/');
    Ok(if trimmed.is_empty() { "/".into() } else { trimmed.to_string() })
}

pub(crate) fn join(dir: &str, rel: &str) -> String {
    if dir == "/" { format!("/{rel}") } else { format!("{dir}/{rel}") }
}

pub(crate) async fn is_dir(sftp: &SftpSession, path: &str) -> bool {
    sftp.metadata(path).await.map(|m| m.is_dir()).unwrap_or(false)
}

/// `mkdir -p` over SFTP.
async fn mkdir_p(sftp: &SftpSession, dir: &str) -> Result<()> {
    if dir == "/" || is_dir(sftp, dir).await {
        return Ok(());
    }
    let mut cur = String::new();
    for part in dir.split('/').filter(|p| !p.is_empty()) {
        cur.push('/');
        cur.push_str(part);
        if !is_dir(sftp, &cur).await {
            sftp.create_dir(cur.clone()).await.map_err(|e| Error::Remote(format!("cannot create {cur}: {e}")))?;
        }
    }
    Ok(())
}

/// What to upload and how.
pub struct UploadRequest<'a> {
    pub plan: &'a Plan,
    /// Destination directory on the server (`~`, `~/x`, relative to home, or absolute).
    pub dest: &'a str,
    pub policy: Overwrite,
    pub timeouts: Timeouts,
}

/// Connect (through `via`) and start the SFTP subsystem.
/// The SFTP stream of a server whose startup files print text (a notice in `.bashrc`, which bash also reads for the
/// `sftp-server` that sshd starts through it). The text arrives before the first reply; that reply starts with its
/// length, whose first byte is zero, which text never holds. Everything before it is thrown away, once.
pub(crate) struct SkipNotice<S> {
    inner: S,
    started: bool,
    dropped: usize,
}

impl<S> SkipNotice<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self { inner, started: false, dropped: 0 }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for SkipNotice<S> {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        use std::task::{ready, Poll};
        loop {
            let before = buf.filled().len();
            ready!(std::pin::Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if self.started || buf.filled().len() == before {
                return Poll::Ready(Ok(()));
            }
            match buf.filled()[before..].iter().position(|&b| b == 0) {
                Some(n) => {
                    self.started = true;
                    let end = buf.filled().len();
                    buf.filled_mut().copy_within(before + n..end, before);
                    buf.set_filled(end - n);
                    return Poll::Ready(Ok(()));
                }
                None => {
                    self.dropped += buf.filled().len() - before;
                    buf.set_filled(before);
                    if self.dropped > 64 * 1024 {
                        return Poll::Ready(Err(std::io::Error::other("the server keeps sending text where SFTP replies belong")));
                    }
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for SkipNotice<S> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn open_sftp(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    timeouts: Timeouts,
) -> Result<(crate::conn::Session, SftpSession)> {
    let session = connect(server, key, via, timeouts.connect, true).await?;
    let channel = crate::executor::open_session(&session).await.map_err(remote)?;
    channel.request_subsystem(true, "sftp").await.map_err(|_| {
        Error::Remote("이 서버는 SFTP를 지원하지 않습니다 (sshd 설정의 `Subsystem sftp`를 확인하세요)".into())
    })?;
    let sftp = match SftpSession::new(SkipNotice::new(channel.into_stream())).await {
        Ok(s) => s,
        Err(e) => return Err(crate::executor::why_refused(&session).await.unwrap_or_else(|| sftp_err(e))),
    };
    sftp.set_timeout(60);
    Ok((session, sftp))
}

/// Upload `req.plan` to the server. Per-file problems are collected in the report;
/// only connection-level problems return `Err`.
pub async fn upload(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    req: &UploadRequest<'_>,
    cancel: &AtomicBool,
    progress: &mut (dyn FnMut(&Progress) + Send),
) -> Result<UploadReport> {
    let UploadRequest { plan, dest, policy, timeouts } = *req;
    let (session, sftp) = open_sftp(server, key, via, timeouts).await?;

    let who = format!("{}@{}:{}", server.user, server.host, server.port);
    let result = upload_inner(&sftp, &who, plan, dest, policy, cancel, progress).await;
    let _ = sftp.close().await;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

/// `/a/b/c` -> (`/a/b`, `c`).
pub(crate) fn split_remote(p: &str) -> (&str, &str) {
    match p.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some((d, n)) => (d, n),
        None => (".", p),
    }
}

/// Read a small remote file (the sidecar); anything wrong reads as "not there".
pub(crate) async fn read_remote_small(sftp: &SftpSession, path: &str) -> Option<Vec<u8>> {
    let f = sftp.open_with_flags(path.to_string(), OpenFlags::READ).await.ok()?;
    let mut out = Vec::new();
    f.take(4097).read_to_end(&mut out).await.ok()?;
    Some(out)
}

async fn write_remote_small(sftp: &SftpSession, path: &str, bytes: &[u8]) -> Result<()> {
    let mut f = sftp
        .open_with_flags(path.to_string(), OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE)
        .await
        .map_err(sftp_err)?;
    f.write_all(bytes).await.map_err(|e| Error::Remote(e.to_string()))?;
    f.shutdown().await.map_err(|e| Error::Remote(e.to_string()))
}

/// `n` bytes at `off` of a remote file, or None when they cannot be read (shorter file, broken link).
async fn read_remote_range(sftp: &SftpSession, path: &str, off: u64, n: usize) -> Option<Vec<u8>> {
    let mut f = sftp.open_with_flags(path.to_string(), OpenFlags::READ).await.ok()?;
    f.seek(std::io::SeekFrom::Start(off)).await.ok()?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

/// Same for a local file.
pub(crate) async fn read_local_range(path: &Path, off: u64, n: usize) -> Option<Vec<u8>> {
    let mut f = tokio::fs::File::open(path).await.ok()?;
    f.seek(std::io::SeekFrom::Start(off)).await.ok()?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

/// How one file ended.
enum End {
    Done { resumed: bool },
    Cancelled,
}

async fn upload_inner(
    sftp: &SftpSession,
    who: &str,
    plan: &Plan,
    dest: &str,
    policy: Overwrite,
    cancel: &AtomicBool,
    progress: &mut (dyn FnMut(&Progress) + Send),
) -> Result<UploadReport> {
    let home = sftp.canonicalize(".").await.map_err(sftp_err)?;
    let dest = resolve_dest(&home, dest)?;
    mkdir_p(sftp, &dest).await?;

    let mut report = UploadReport {
        dest: dest.clone(),
        uploaded: 0,
        skipped_existing: 0,
        bytes: 0,
        failed: vec![],
        left_out: plan.skipped.clone(),
        cancelled: false,
        resumed: 0,
        kept_partial: vec![],
        notes: vec![],
    };
    let mut done_bytes = 0u64;
    let mut files_done = 0usize;
    let mut consecutive_failures = 0;
    let mut buf = vec![0u8; CHUNK];
    let mut track = Track::default();
    let (total, files_total) = (plan.total_bytes, plan.files);

    emit(progress, &mut track, 0, total, 0, files_total, "");

    'entries: for entry in &plan.entries {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let target = join(&dest, &entry.remote_rel);

        if entry.is_dir {
            if let Err(e) = mkdir_p(sftp, &target).await {
                report.failed.push(Failure { path: entry.remote_rel.clone(), error: e.to_string() });
            }
            continue;
        }

        let exists = sftp.try_exists(target.clone()).await.unwrap_or(false);
        if exists && policy == Overwrite::Skip {
            report.skipped_existing += 1;
            done_bytes += entry.size;
            files_done += 1;
            emit(progress, &mut track, done_bytes, total, files_done, files_total, &entry.remote_rel);
            continue;
        }
        if exists && is_dir(sftp, &target).await {
            report.failed.push(Failure { path: entry.remote_rel.clone(), error: "a folder with this name already exists on the server".into() });
            done_bytes += entry.size;
            continue;
        }

        let (parent, fname) = split_remote(&target);
        let (part_n, side_n) = resume::part_names(fname);
        let (part, side) = (join(parent, &part_n), join(parent, &side_n));
        track.resume_from = None;
        // Another transfer is writing this very temporary file: leave it completely alone.
        let Some(_busy) = resume::claim(format!("up:{who}:{part}")) else {
            report.failed.push(Failure { path: entry.remote_rel.clone(), error: "같은 파일을 이미 올리는 중입니다".into() });
            done_bytes += entry.size;
            continue;
        };
        // Set once bytes were sent: then a broken connection leaves something worth continuing,
        // even though the connection is gone and the server cannot be asked.
        let mut sent = false;

        let outcome: Result<End> = async {
            let lmeta = tokio::fs::metadata(&entry.local).await?;
            let now = Meta::new(entry.local.display().to_string(), lmeta.len(), resume::mtime_ms(lmeta.modified().ok()));
            let part_len = sftp.metadata(part.clone()).await.ok().filter(|m| m.file_type().is_file()).map(|m| m.len());
            let saved = if part_len.is_some() { read_remote_small(sftp, &side).await.and_then(|b| Meta::parse(&b)) } else { None };
            let mut src = tokio::fs::File::open(&entry.local).await?;

            let mut decision = resume::judge(saved.as_ref(), part_len, &now);
            if let Resume::Resume(off) = decision {
                let (at, n) = resume::tail_range(off);
                let same = match (read_local_range(&entry.local, at, n).await, read_remote_range(sftp, &part, at, n).await) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                };
                if !same {
                    decision = Resume::Restart(resume::Why::TailDiffers);
                }
            }
            let start = match decision {
                Resume::Resume(off) => off,
                Resume::Restart(why) => {
                    let text = resume::why_text(&entry.remote_rel, why, true);
                    report.notes.push(text.clone());
                    track.notice = Some(text);
                    0
                }
                Resume::Fresh => 0,
            };

            let mut dst = if start > 0 {
                sftp.open_with_flags(part.clone(), OpenFlags::WRITE).await.map_err(sftp_err)?
            } else {
                write_remote_small(sftp, &side, &now.to_bytes()).await?;
                sftp.open_with_flags(part.clone(), OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE).await.map_err(sftp_err)?
            };
            if start > 0 {
                dst.seek(std::io::SeekFrom::Start(start)).await.map_err(|e| Error::Remote(e.to_string()))?;
                src.seek(std::io::SeekFrom::Start(start)).await?;
                track.resume_from = Some(start);
                track.resumed += start;
            }
            let mut file_done = start;
            sent = start > 0;
            emit(progress, &mut track, done_bytes + file_done, total, files_done, files_total, &entry.remote_rel);
            loop {
                if cancel.load(Ordering::Relaxed) {
                    let _ = dst.shutdown().await;
                    return Ok(End::Cancelled);
                }
                let n = src.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sent = true;
                dst.write_all(&buf[..n]).await.map_err(|e| Error::Remote(e.to_string()))?;
                file_done += n as u64;
                emit(progress, &mut track, done_bytes + file_done, total, files_done, files_total, &entry.remote_rel);
            }
            dst.shutdown().await.map_err(|e| Error::Remote(e.to_string()))?;
            drop(dst);

            // Publish atomically where the server supports it, else remove + rename.
            let renamed = matches!(sftp.posix_rename(part.clone(), target.clone()).await, Ok(true));
            if !renamed {
                if exists {
                    sftp.remove_file(target.clone()).await.map_err(sftp_err)?;
                }
                sftp.rename(part.clone(), target.clone()).await.map_err(sftp_err)?;
            }
            let _ = sftp.remove_file(side.clone()).await;
            Ok(End::Done { resumed: start > 0 })
        }
        .await;

        match outcome {
            Ok(End::Done { resumed }) => {
                report.uploaded += 1;
                report.resumed += usize::from(resumed);
                report.bytes += entry.size;
                done_bytes += entry.size;
                files_done += 1;
                consecutive_failures = 0;
                emit(progress, &mut track, done_bytes, total, files_done, files_total, &entry.remote_rel);
            }
            Ok(End::Cancelled) => {
                if keep_remote_part(sftp, &part, &side).await {
                    report.kept_partial.push(entry.remote_rel.clone());
                }
                report.cancelled = true;
                break 'entries;
            }
            Err(e) => {
                // (with a broken connection the server cannot be asked - and a silent one would make
                // that take a minute - so once bytes were sent that is taken as the answer)
                if sent || keep_remote_part(sftp, &part, &side).await {
                    report.kept_partial.push(entry.remote_rel.clone());
                }
                report.failed.push(Failure { path: entry.remote_rel.clone(), error: e.to_string() });
                done_bytes += entry.size;
                consecutive_failures += 1;
                if consecutive_failures >= 3 {
                    report.failed.push(Failure { path: "(rest)".into(), error: "stopped after repeated failures".into() });
                    break 'entries;
                }
            }
        }
    }
    Ok(report)
}

/// Is something worth continuing left on the server? A temporary file with no data in it is not:
/// it is removed together with its sidecar.
async fn keep_remote_part(sftp: &SftpSession, part: &str, side: &str) -> bool {
    match sftp.metadata(part.to_string()).await {
        Ok(m) if !m.is_empty() => true,
        Ok(_) => {
            let _ = sftp.remove_file(part.to_string()).await;
            let _ = sftp.remove_file(side.to_string()).await;
            false
        }
        Err(_) => {
            let _ = sftp.remove_file(side.to_string()).await;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn text_before_the_first_reply_is_thrown_away() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut server, client) = tokio::io::duplex(64);
        let mut read = SkipNotice::new(client);
        let sent = tokio::spawn(async move {
            server.write_all(b"authorized use only\n").await.unwrap();
            server.write_all(b"second line\n\0\0\0\x05\x02").await.unwrap();
            server.write_all(b"text\0 and more").await.unwrap();
        });
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        sent.await.unwrap();
        assert_eq!(got, b"\0\0\0\x05\x02text\0 and more");
    }

    #[test]
    fn dest_resolution() {
        assert_eq!(resolve_dest("/home/u", "").unwrap(), "/home/u");
        assert_eq!(resolve_dest("/home/u/", "~").unwrap(), "/home/u");
        assert_eq!(resolve_dest("/home/u", "~/a b/c/").unwrap(), "/home/u/a b/c");
        assert_eq!(resolve_dest("/home/u", "/srv/www").unwrap(), "/srv/www");
        assert_eq!(resolve_dest("/home/u", "rel/dir").unwrap(), "/home/u/rel/dir");
        assert_eq!(resolve_dest("/home/u", "/").unwrap(), "/");
        assert_eq!(resolve_dest("/", "~/x").unwrap(), "/x");
        assert!(resolve_dest("/home/u", "/a\nb").is_err());
        assert!(resolve_dest("/home/u", "/a\0b").is_err());
        assert_eq!(join("/", "f"), "/f");
        assert_eq!(join("/srv", "d/f"), "/srv/d/f");
    }

    #[test]
    fn plan_walks_folders_in_order_and_sums_sizes() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("project");
        std::fs::create_dir_all(root.join("src/sub")).unwrap();
        std::fs::create_dir_all(root.join("empty")).unwrap();
        std::fs::write(root.join("b.txt"), "12345").unwrap();
        std::fs::write(root.join("a.txt"), "123").unwrap();
        std::fs::write(root.join("src/sub/deep.rs"), "x").unwrap();
        let single = d.path().join("한글 파일.txt");
        std::fs::write(&single, "abcd").unwrap();

        let plan = plan_local(&[root.clone(), single]).unwrap();
        let rels: Vec<_> = plan.entries.iter().map(|e| e.remote_rel.as_str()).collect();
        assert_eq!(
            rels,
            ["project", "project/a.txt", "project/b.txt", "project/empty", "project/src", "project/src/sub", "project/src/sub/deep.rs", "한글 파일.txt"]
        );
        assert_eq!((plan.files, plan.dirs, plan.total_bytes), (4, 4, 3 + 5 + 1 + 4));
        assert!(plan.skipped.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn plan_never_follows_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("secret.txt");
        std::fs::write(&outside, "secret").unwrap();
        let dir = d.path().join("drop");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("ok.txt"), "ok").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(d.path(), dir.join("loop")).unwrap();

        let plan = plan_local(std::slice::from_ref(&dir)).unwrap();
        assert_eq!(plan.files, 1);
        assert_eq!(plan.skipped.len(), 2, "{:?}", plan.skipped);
        assert!(plan.entries.iter().all(|e| !e.remote_rel.contains("link") && !e.remote_rel.contains("loop")));
        // a dropped symlink itself is not followed either
        let only_link = plan_local(&[dir.join("link.txt")]).unwrap();
        assert_eq!(only_link.files, 0);
        assert_eq!(only_link.skipped.len(), 1);
    }

    #[test]
    fn plan_rejects_missing_and_empty_input() {
        assert!(plan_local(&[]).is_err());
        assert!(plan_local(&[PathBuf::from("/definitely/not/here/file.txt")]).is_err());
        assert!(plan_local(&[PathBuf::from("/")]).is_err(), "no file name");
    }
}
