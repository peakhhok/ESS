//! SFTP uploads (files and folders) with progress and cancellation.
//!
//! Safety properties:
//!  - the server's host key must be pinned (same connection path as everything else);
//!  - data is written to a temporary `*.ess-part-*` file and renamed only when complete, so a
//!    dropped connection or cancel never leaves a half-written file under the real name;
//!  - symlinks on the local side are never followed (they could point outside the dropped folder);
//!  - remote paths are SFTP paths, never passed through a shell.

use crate::conn::{connect, remote};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

fn part_name(final_path: &str) -> String {
    format!("{final_path}.ess-part-{}", ess_core::model::new_id())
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
pub(crate) async fn open_sftp(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    timeouts: Timeouts,
) -> Result<(crate::conn::Session, SftpSession)> {
    let session = connect(server, key, via, timeouts.connect, true).await?;
    let channel = session.channel_open_session().await.map_err(remote)?;
    channel.request_subsystem(true, "sftp").await.map_err(|_| {
        Error::Remote("이 서버는 SFTP를 지원하지 않습니다 (sshd 설정의 `Subsystem sftp`를 확인하세요)".into())
    })?;
    let sftp = SftpSession::new(channel.into_stream()).await.map_err(sftp_err)?;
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

    let result = upload_inner(&sftp, plan, dest, policy, cancel, progress).await;
    let _ = sftp.close().await;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

async fn upload_inner(
    sftp: &SftpSession,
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
    };
    let mut done_bytes = 0u64;
    let mut files_done = 0usize;
    let mut consecutive_failures = 0;
    let mut buf = vec![0u8; CHUNK];

    let emit = |done: u64, files_done: usize, current: &str, progress: &mut (dyn FnMut(&Progress) + Send)| {
        progress(&Progress {
            bytes_done: done,
            bytes_total: plan.total_bytes,
            files_done,
            files_total: plan.files,
            current: current.to_string(),
        });
    };
    emit(0, 0, "", progress);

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
            emit(done_bytes, files_done, &entry.remote_rel, progress);
            continue;
        }
        if exists && is_dir(sftp, &target).await {
            report.failed.push(Failure { path: entry.remote_rel.clone(), error: "a folder with this name already exists on the server".into() });
            done_bytes += entry.size;
            continue;
        }

        let tmp = part_name(&target);
        let outcome: Result<bool> = async {
            let mut src = tokio::fs::File::open(&entry.local).await?;
            let mut dst = sftp
                .open_with_flags(tmp.clone(), OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE)
                .await
                .map_err(sftp_err)?;
            let mut file_done = 0u64;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    let _ = dst.shutdown().await;
                    return Ok(false);
                }
                let n = src.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await.map_err(|e| Error::Remote(e.to_string()))?;
                file_done += n as u64;
                emit(done_bytes + file_done, files_done, &entry.remote_rel, progress);
            }
            dst.shutdown().await.map_err(|e| Error::Remote(e.to_string()))?;
            drop(dst);

            // Publish atomically where the server supports it, else remove + rename.
            let renamed = matches!(sftp.posix_rename(tmp.clone(), target.clone()).await, Ok(true));
            if !renamed {
                if exists {
                    sftp.remove_file(target.clone()).await.map_err(sftp_err)?;
                }
                sftp.rename(tmp.clone(), target.clone()).await.map_err(sftp_err)?;
            }
            Ok(true)
        }
        .await;

        match outcome {
            Ok(true) => {
                report.uploaded += 1;
                report.bytes += entry.size;
                done_bytes += entry.size;
                files_done += 1;
                consecutive_failures = 0;
                emit(done_bytes, files_done, &entry.remote_rel, progress);
            }
            Ok(false) => {
                let _ = sftp.remove_file(tmp).await;
                report.cancelled = true;
                break 'entries;
            }
            Err(e) => {
                let _ = sftp.remove_file(tmp).await;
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

#[cfg(test)]
mod tests {
    use super::*;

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
