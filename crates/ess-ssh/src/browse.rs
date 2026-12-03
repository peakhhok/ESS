//! Folder browsing over SFTP: list a directory, make a folder, rename, delete, and download.
//!
//! The server is not trusted: file names it reports are validated before they are ever used as a
//! local path (see [`safe_local_component`]), symlinks are listed but never followed, and every
//! path that is sent back to the server is built from a directory it listed plus one validated name.

use crate::conn::Session;
use crate::sftp::{is_dir, join, name_ok, open_sftp, resolve_dest, sftp_err, Failure, Overwrite, Progress};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHUNK: usize = 256 * 1024;
const MAX_LIST: usize = 20_000;
const MAX_TREE: usize = 50_000;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    /// Unix seconds, if the server reports it.
    pub modified: Option<u64>,
    /// Permission bits (`0o755`), if the server reports them.
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Owner / group names, when the server can tell them (`getent`); otherwise only the numbers.
    pub owner: Option<String>,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Listing {
    /// Absolute path that was listed.
    pub path: String,
    /// Directories first, then files, each sorted by name (case-insensitive).
    pub entries: Vec<Entry>,
    /// Entries left out because the listing limit was reached.
    pub hidden: usize,
}

/// A long-lived SFTP connection for browsing one server.
pub struct Browser {
    pub(crate) sftp: SftpSession,
    home: String,
    /// user / group names by number, asked from the server once (lazily).
    names: tokio::sync::OnceCell<Names>,
    // Declared after `sftp`: the SFTP channel goes first, then the connection (and jump hosts).
    pub(crate) session: Session,
}

#[derive(Default)]
struct Names {
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
}

/// `getent` prints `name:x:uid:...`; `cut` keeps `name:uid`. Servers without `getent` just give numbers.
async fn fetch_names(session: &Session) -> Names {
    const CMD: &str = "getent passwd | cut -d: -f1,3 | head -n 5000; echo '#--'; getent group | cut -d: -f1,3 | head -n 5000";
    let Ok(out) = crate::executor::run(&**session, CMD, b"", std::time::Duration::from_secs(15)).await else {
        return Names::default();
    };
    let mut names = Names::default();
    let mut groups = false;
    for line in out.stdout.lines() {
        if line == "#--" {
            groups = true;
            continue;
        }
        if let Some((name, id)) = line.rsplit_once(':') {
            if let Ok(id) = id.trim().parse::<u32>() {
                let map = if groups { &mut names.groups } else { &mut names.users };
                map.entry(id).or_insert_with(|| name.to_string());
            }
        }
    }
    names
}

fn bad_name(n: &str) -> Error {
    Error::Invalid(format!("invalid file name: {n:?}"))
}

pub(crate) fn check_name(n: &str) -> Result<()> {
    if name_ok(n) && !n.contains('\\') { Ok(()) } else { Err(bad_name(n)) }
}

impl Browser {
    pub async fn open(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<Browser> {
        let (session, sftp) = open_sftp(server, key, via, timeouts).await?;
        let home = sftp.canonicalize(".").await.map_err(sftp_err)?;
        Ok(Browser { sftp, home, names: tokio::sync::OnceCell::new(), session })
    }

    /// The login directory.
    pub fn home(&self) -> &str {
        &self.home
    }

    pub async fn close(self) {
        let _ = self.sftp.close().await;
        let _ = self.session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    }

    /// List `path` (`~`, `~/x`, relative to home, or absolute). Symlinks to folders are shown as
    /// folders you can open (that is what a file manager does); they are never followed by transfers.
    pub async fn list(&self, path: &str) -> Result<Listing> {
        let want = resolve_dest(&self.home, path)?;
        let abs = self.sftp.canonicalize(want.clone()).await.map_err(sftp_err)?;
        let dir = self.sftp.read_dir(abs.clone()).await.map_err(sftp_err)?;
        let names = self.names.get_or_init(|| fetch_names(&self.session)).await;
        let mut entries = Vec::new();
        let mut hidden = 0usize;
        for e in dir {
            let name = e.file_name();
            if entries.len() >= MAX_LIST {
                hidden += 1;
                continue;
            }
            let meta = e.metadata();
            let is_symlink = meta.file_type().is_symlink();
            // A link's own attributes say "link"; ask what it points at so a link to a folder can be opened.
            let is_dir_ = if is_symlink { is_dir(&self.sftp, &join(&abs, &name)).await } else { meta.file_type().is_dir() };
            entries.push(Entry {
                name,
                is_dir: is_dir_,
                is_symlink,
                size: meta.len(),
                modified: meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()),
                mode: meta.permissions.map(|m| m & 0o7777),
                uid: meta.uid,
                gid: meta.gid,
                owner: meta.user.clone().or_else(|| meta.uid.and_then(|u| names.users.get(&u).cloned())),
                group: meta.group.clone().or_else(|| meta.gid.and_then(|g| names.groups.get(&g).cloned())),
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.name.cmp(&b.name))));
        Ok(Listing { path: abs, entries, hidden })
    }

    /// Create folder `name` inside `dir`. Fails if something with that name exists.
    pub async fn mkdir(&self, dir: &str, name: &str) -> Result<()> {
        check_name(name)?;
        let target = join(dir, name);
        if self.sftp.try_exists(target.clone()).await.unwrap_or(false) {
            return Err(Error::Invalid(format!("'{name}' already exists")));
        }
        self.sftp.create_dir(target).await.map_err(sftp_err)
    }

    /// Rename `old` to `new` inside `dir`. Never overwrites.
    pub async fn rename(&self, dir: &str, old: &str, new: &str) -> Result<()> {
        check_name(old)?;
        check_name(new)?;
        let (from, to) = (join(dir, old), join(dir, new));
        if from == to {
            return Ok(());
        }
        if self.sftp.try_exists(to.clone()).await.unwrap_or(false) {
            return Err(Error::Invalid(format!("'{new}' already exists")));
        }
        self.sftp.rename(from, to).await.map_err(sftp_err)
    }

    /// Delete `name` inside `dir`; folders are deleted with everything in them. Symlinks are removed
    /// themselves, never followed. The login folder (or anything containing it) is refused.
    pub async fn remove(&self, dir: &str, name: &str) -> Result<usize> {
        check_name(name)?;
        let target = join(dir, name);
        if protects_home(&self.home, &target) {
            return Err(Error::Invalid("refusing to delete the login folder or a folder that contains it".into()));
        }
        let mut count = 0usize;
        remove_tree(&self.sftp, &target, 0, &mut count).await?;
        Ok(count)
    }
}

/// `target` is the home folder itself or one of its ancestors (e.g. `/`, `/home`).
fn protects_home(home: &str, target: &str) -> bool {
    let (h, t) = (home.trim_end_matches('/'), target.trim_end_matches('/'));
    t.is_empty() || h == t || h.starts_with(&format!("{t}/"))
}

fn remove_tree<'a>(
    sftp: &'a SftpSession,
    path: &'a str,
    depth: usize,
    count: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        *count += 1;
        if *count > MAX_TREE {
            return Err(Error::Invalid(format!("too many items to delete at once (limit {MAX_TREE})")));
        }
        // lstat: a symlink is removed as a link, whatever it points at.
        let meta = sftp.symlink_metadata(path.to_string()).await.map_err(sftp_err)?;
        if !meta.file_type().is_dir() {
            return sftp.remove_file(path.to_string()).await.map_err(sftp_err);
        }
        if depth >= MAX_DEPTH {
            return Err(Error::Invalid("folder is nested too deeply".into()));
        }
        let children = sftp.read_dir(path.to_string()).await.map_err(sftp_err)?;
        for c in children {
            let n = c.file_name();
            remove_tree(sftp, &join(path, &n), depth + 1, count).await?;
        }
        sftp.remove_dir(path.to_string()).await.map_err(sftp_err)
    })
}

// ---- download ---------------------------------------------------------------------------

/// A name from the server may be used as a local file name only if it is harmless on every
/// platform we run on: no separators or drive/stream syntax (`a:b`), no control characters, no
/// Windows device names, no trailing dot or space.
pub fn safe_local_component(n: &str) -> bool {
    if n.is_empty() || n == "." || n == ".." || n.len() > 255 {
        return false;
    }
    if n.chars().any(|c| c.is_control() || "<>:\"/\\|?*".contains(c)) {
        return false;
    }
    if n.ends_with('.') || n.ends_with(' ') {
        return false;
    }
    let stem = n.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit());
    !reserved
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadReport {
    /// Local folder the items were saved in.
    pub dest: String,
    pub downloaded: usize,
    pub skipped_existing: usize,
    pub bytes: u64,
    pub failed: Vec<Failure>,
    /// Symlinks, special files and names that cannot be saved on this PC.
    pub left_out: Vec<String>,
    pub cancelled: bool,
}

/// What to download: `names` inside the remote folder `dir`, into the local folder `local_dir`.
pub struct DownloadRequest<'a> {
    pub dir: &'a str,
    pub names: &'a [String],
    pub local_dir: &'a Path,
    pub policy: Overwrite,
    pub timeouts: Timeouts,
}

struct Item {
    /// Path relative to the local destination, components already validated.
    rel: Vec<String>,
    remote: String,
    size: u64,
    is_dir: bool,
}

#[derive(Default)]
struct Tree {
    items: Vec<Item>,
    files: usize,
    bytes: u64,
    left_out: Vec<String>,
}

fn scan<'a>(
    sftp: &'a SftpSession,
    remote: String,
    rel: Vec<String>,
    depth: usize,
    tree: &'a mut Tree,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if tree.items.len() >= MAX_TREE {
            return Err(Error::Invalid(format!("too many items (limit {MAX_TREE})")));
        }
        let shown = rel.join("/");
        let meta = sftp.symlink_metadata(remote.clone()).await.map_err(sftp_err)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            tree.left_out.push(format!("{shown} (symlink)"));
        } else if ft.is_dir() {
            if depth >= MAX_DEPTH {
                tree.left_out.push(format!("{shown} (too deep)"));
                return Ok(());
            }
            tree.items.push(Item { rel: rel.clone(), remote: remote.clone(), size: 0, is_dir: true });
            let mut kids: Vec<String> = Vec::new();
            for c in sftp.read_dir(remote.clone()).await.map_err(sftp_err)? {
                let n = c.file_name();
                if safe_local_component(&n) {
                    kids.push(n);
                } else {
                    tree.left_out.push(format!("{shown}/{n} (name cannot be saved on this PC)"));
                }
            }
            kids.sort();
            for n in kids {
                let mut r = rel.clone();
                r.push(n.clone());
                scan(sftp, join(&remote, &n), r, depth + 1, tree).await?;
            }
        } else if ft.is_file() {
            tree.files += 1;
            tree.bytes += meta.len();
            tree.items.push(Item { rel, remote, size: meta.len(), is_dir: false });
        } else {
            tree.left_out.push(format!("{shown} (not a regular file)"));
        }
        Ok(())
    })
}

/// Download files and folders. Per-file problems are collected in the report; only
/// connection-level problems return `Err`. Data goes to a temporary `.ess-part-*` file that is
/// renamed when complete, so a cancel or a dropped connection never leaves a half file.
pub async fn download(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    req: &DownloadRequest<'_>,
    cancel: &AtomicBool,
    progress: &mut (dyn FnMut(&Progress) + Send),
) -> Result<DownloadReport> {
    let DownloadRequest { dir, names, local_dir, policy, timeouts } = *req;
    if !tokio::fs::metadata(local_dir).await.map(|m| m.is_dir()).unwrap_or(false) {
        return Err(Error::Invalid("the destination is not a folder".into()));
    }
    let (session, sftp) = open_sftp(server, key, via, timeouts).await?;
    let result = download_inner(&sftp, dir, names, local_dir, policy, cancel, progress).await;
    let _ = sftp.close().await;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

async fn download_inner(
    sftp: &SftpSession,
    dir: &str,
    names: &[String],
    local_dir: &Path,
    policy: Overwrite,
    cancel: &AtomicBool,
    progress: &mut (dyn FnMut(&Progress) + Send),
) -> Result<DownloadReport> {
    let mut tree = Tree::default();
    for n in names {
        if !safe_local_component(n) {
            tree.left_out.push(format!("{n} (name cannot be saved on this PC)"));
            continue;
        }
        check_name(n)?;
        scan(sftp, join(dir, n), vec![n.clone()], 0, &mut tree).await?;
    }
    let mut report = DownloadReport {
        dest: local_dir.display().to_string(),
        downloaded: 0,
        skipped_existing: 0,
        bytes: 0,
        failed: vec![],
        left_out: tree.left_out.clone(),
        cancelled: false,
    };
    let (files_total, bytes_total) = (tree.files, tree.bytes);
    let (mut done_bytes, mut files_done, mut consecutive_failures) = (0u64, 0usize, 0);
    let mut buf = vec![0u8; CHUNK];
    let emit = |done: u64, files_done: usize, current: &str, progress: &mut (dyn FnMut(&Progress) + Send)| {
        progress(&Progress { bytes_done: done, bytes_total, files_done, files_total, current: current.to_string() });
    };
    emit(0, 0, "", progress);

    'items: for item in &tree.items {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let local: PathBuf = item.rel.iter().fold(local_dir.to_path_buf(), |p, c| p.join(c));
        let shown = item.rel.join("/");
        if item.is_dir {
            if let Err(e) = tokio::fs::create_dir_all(&local).await {
                report.failed.push(Failure { path: shown, error: e.to_string() });
            }
            continue;
        }
        let exists = tokio::fs::symlink_metadata(&local).await.is_ok();
        if exists && policy == Overwrite::Skip {
            report.skipped_existing += 1;
            done_bytes += item.size;
            files_done += 1;
            emit(done_bytes, files_done, &shown, progress);
            continue;
        }
        if exists && tokio::fs::metadata(&local).await.map(|m| m.is_dir()).unwrap_or(false) {
            report.failed.push(Failure { path: shown, error: "a folder with this name already exists here".into() });
            done_bytes += item.size;
            continue;
        }

        let tmp = local.with_file_name(format!(".{}.ess-part-{}", item.rel.last().map(String::as_str).unwrap_or("f"), ess_core::model::new_id()));
        let outcome: Result<bool> = async {
            let mut src = sftp.open_with_flags(item.remote.clone(), OpenFlags::READ).await.map_err(sftp_err)?;
            let mut dst = tokio::fs::File::create(&tmp).await?;
            let mut file_done = 0u64;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(false);
                }
                let n = src.read(&mut buf).await.map_err(|e| Error::Remote(e.to_string()))?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await?;
                file_done += n as u64;
                emit(done_bytes + file_done, files_done, &shown, progress);
            }
            dst.flush().await?;
            dst.sync_all().await?;
            drop(dst);
            // `rename` replaces an existing file on every platform we support.
            tokio::fs::rename(&tmp, &local).await?;
            Ok(true)
        }
        .await;

        match outcome {
            Ok(true) => {
                report.downloaded += 1;
                report.bytes += item.size;
                done_bytes += item.size;
                files_done += 1;
                consecutive_failures = 0;
                emit(done_bytes, files_done, &shown, progress);
            }
            Ok(false) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                report.cancelled = true;
                break 'items;
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                report.failed.push(Failure { path: shown, error: e.to_string() });
                done_bytes += item.size;
                consecutive_failures += 1;
                if consecutive_failures >= 3 {
                    report.failed.push(Failure { path: "(rest)".into(), error: "stopped after repeated failures".into() });
                    break 'items;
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
    fn hostile_server_names_are_never_local_paths() {
        for bad in ["", ".", "..", "a/b", "a\\b", "..\\x", "C:", "C:\\x", "a:stream", "x\u{0}y", "nl\nname", "tab\tname", "CON", "con.txt", "NUL", "Aux.tar.gz", "COM1", "lpt9.txt", "trail.", "trail ", "q?", "star*", "pipe|", "lt<", "gt>", "quote\""] {
            assert!(!safe_local_component(bad), "{bad:?} must be refused");
        }
        for good in ["a.txt", "한글 파일.txt", ".bashrc", "my file (1).tar.gz", "COM", "COM10", "console", "a-b_c", "README"] {
            assert!(safe_local_component(good), "{good:?} must be accepted");
        }
        assert!(!safe_local_component(&"a".repeat(256)));
    }

    #[test]
    fn the_login_folder_and_its_ancestors_cannot_be_deleted() {
        assert!(protects_home("/home/u", "/home/u"));
        assert!(protects_home("/home/u/", "/home/u"));
        assert!(protects_home("/home/u", "/home"));
        assert!(protects_home("/home/u", "/"));
        assert!(protects_home("/home/u", ""));
        assert!(!protects_home("/home/u", "/home/u/docs"));
        assert!(!protects_home("/home/u", "/home/user2"), "prefix of the name is not an ancestor");
        assert!(!protects_home("/root", "/etc"));
    }
}
