//! Folder browsing over SFTP: list a directory, make a folder, rename, delete, and download.
//!
//! The server is not trusted: file names it reports are validated before they are ever used as a
//! local path (see [`safe_local_component`]), symlinks are listed but never followed, and every
//! path that is sent back to the server is built from a directory it listed plus one validated name.

use crate::conn::Session;
use crate::resume::{self, Meta, Plan as Resume};
use crate::sftp::{emit, is_dir, join, name_ok, open_sftp, read_local_range, resolve_dest, sftp_err, Failure, Overwrite, Progress, Track};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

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
    /// What the logged-in user may do with it, when that can be worked out (not for links).
    pub access: Option<Access>,
}

/// How far the login user gets with an entry: `None` = cannot open it (no read for a file, no
/// search/`x` for a folder), `Read` = can open but not change, `Full` = can also change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    None,
    Read,
    Full,
}

/// The classic Unix permission check for the user `uid` with groups `gids` (the owner's bits apply
/// to the owner only, then the group's, then everybody else's; root may read and write anything).
/// ACLs are not looked at, so this is a good guide, not a guarantee.
pub(crate) fn access_for(mode: u32, owner: u32, group: u32, is_dir: bool, me: &Me) -> Access {
    let (r, w, x) = if me.uid == 0 {
        (true, true, mode & 0o111 != 0)
    } else {
        let bits = if me.uid == owner {
            (mode >> 6) & 7
        } else if me.gids.contains(&group) {
            (mode >> 3) & 7
        } else {
            mode & 7
        };
        (bits & 4 != 0, bits & 2 != 0, bits & 1 != 0)
    };
    let can_open = if is_dir { x } else { r };
    // Changing things in a folder needs write *and* search; a file needs write.
    let can_change = if is_dir { w && x } else { w };
    match (can_open, can_change) {
        (false, _) => Access::None,
        (true, false) => Access::Read,
        (true, true) => Access::Full,
    }
}

/// The logged-in user, from `id`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Me {
    pub uid: u32,
    pub gids: Vec<u32>,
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
    /// A second connection for commands, on a server that allows one session per connection: SFTP holds the first one's.
    side: Option<Session>,
}

#[derive(Default)]
struct Names {
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
    /// Who we are; `None` when the server has no `id`.
    me: Option<Me>,
}

/// `getent` prints `name:x:uid:...`; `cut` keeps `name:uid`. Servers without `getent` just give numbers.
/// The last two lines are `id -u` and `id -G` (our own user and groups).
async fn fetch_names(session: &Session) -> Names {
    const CMD: &str = "getent passwd | cut -d: -f1,3 | head -n 5000; echo '#--'; getent group | cut -d: -f1,3 | head -n 5000; echo '#--'; id -u; id -G";
    let Ok(out) = crate::executor::run(&**session, CMD, b"", std::time::Duration::from_secs(15)).await else {
        return Names::default();
    };
    parse_names(&out.stdout)
}

fn parse_names(text: &str) -> Names {
    let mut names = Names::default();
    let mut section = 0;
    let mut ids: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line == "#--" {
            section += 1;
            continue;
        }
        if section >= 2 {
            ids.push(line.trim());
        } else if let Some((name, id)) = line.rsplit_once(':') {
            if let Ok(id) = id.trim().parse::<u32>() {
                let map = if section == 1 { &mut names.groups } else { &mut names.users };
                map.entry(id).or_insert_with(|| name.to_string());
            }
        }
    }
    if let [uid, gids, ..] = ids.as_slice() {
        if let Ok(uid) = uid.parse::<u32>() {
            let gids = gids.split_whitespace().filter_map(|g| g.parse().ok()).collect();
            names.me = Some(Me { uid, gids });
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
        let side = match session.channel_open_session().await {
            Ok(ch) => {
                let _ = ch.close().await;
                None
            }
            Err(russh::Error::ChannelOpenFailure(_)) => crate::conn::connect(server, key, via, timeouts.connect, true).await.ok(),
            Err(_) => None,
        };
        Ok(Browser { sftp, home, names: tokio::sync::OnceCell::new(), session, side })
    }

    /// The connection commands run on.
    pub(crate) fn commands(&self) -> &Session {
        self.side.as_ref().unwrap_or(&self.session)
    }

    /// The login directory.
    pub fn home(&self) -> &str {
        &self.home
    }

    pub async fn close(self) {
        let _ = self.sftp.close().await;
        let _ = self.session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        if let Some(side) = self.side {
            let _ = side.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        }
    }

    /// List `path` (`~`, `~/x`, relative to home, or absolute). Symlinks to folders are shown as
    /// folders you can open (that is what a file manager does); they are never followed by transfers.
    pub async fn list(&self, path: &str) -> Result<Listing> {
        let want = resolve_dest(&self.home, path)?;
        let abs = self.sftp.canonicalize(want.clone()).await.map_err(sftp_err)?;
        let dir = self.sftp.read_dir(abs.clone()).await.map_err(sftp_err)?;
        let names = self.names.get_or_init(|| fetch_names(self.commands())).await;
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
                access: match (is_symlink, meta.permissions, meta.uid, meta.gid, &names.me) {
                    (false, Some(mode), Some(uid), Some(gid), Some(me)) => Some(access_for(mode & 0o7777, uid, gid, is_dir_, me)),
                    _ => None,
                },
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
    /// Files that continued an earlier attempt instead of starting over.
    pub resumed: usize,
    /// Files whose unfinished temporary file was kept in the destination for the next attempt.
    pub kept_partial: Vec<String>,
    /// One-line messages (e.g. why a file started over).
    pub notes: Vec<String>,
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
    mtime_ms: Option<u64>,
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
            tree.items.push(Item { rel: rel.clone(), remote: remote.clone(), size: 0, mtime_ms: None, is_dir: true });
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
            tree.items.push(Item { rel, remote, size: meta.len(), mtime_ms: resume::mtime_ms(meta.modified().ok()), is_dir: false });
        } else {
            tree.left_out.push(format!("{shown} (not a regular file)"));
        }
        Ok(())
    })
}

/// Download files and folders. Per-file problems are collected in the report; only
/// connection-level problems return `Err`. Data goes to a hidden temporary `.<name>.ess-part` file that
/// is renamed when complete, so a cancel or a dropped connection never leaves a half file under the
/// real name; the temporary file is kept and continued by the next attempt after it was checked.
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
    let who = format!("{}@{}:{}", server.user, server.host, server.port);
    let result = download_inner(&sftp, &who, dir, names, local_dir, policy, cancel, progress).await;
    let _ = sftp.close().await;
    let _ = session.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

/// How one file ended.
enum End {
    Done { resumed: bool },
    Cancelled,
}

#[allow(clippy::too_many_arguments)] // one call site; a struct would only rename the arguments
async fn download_inner(
    sftp: &SftpSession,
    who: &str,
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
        resumed: 0,
        kept_partial: vec![],
        notes: vec![],
    };
    let (files_total, bytes_total) = (tree.files, tree.bytes);
    let (mut done_bytes, mut files_done, mut consecutive_failures) = (0u64, 0usize, 0);
    let mut buf = vec![0u8; CHUNK];
    let mut track = Track::default();
    emit(progress, &mut track, 0, bytes_total, 0, files_total, "");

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
            emit(progress, &mut track, done_bytes, bytes_total, files_done, files_total, &shown);
            continue;
        }
        if exists && tokio::fs::metadata(&local).await.map(|m| m.is_dir()).unwrap_or(false) {
            report.failed.push(Failure { path: shown, error: "a folder with this name already exists here".into() });
            done_bytes += item.size;
            continue;
        }

        let (part_n, side_n) = resume::part_names(item.rel.last().map(String::as_str).unwrap_or("f"));
        let part = local.with_file_name(&part_n);
        let side = local.with_file_name(&side_n);
        track.resume_from = None;
        // Another transfer is writing this very temporary file: leave it completely alone.
        let Some(_busy) = resume::claim(format!("down:{}", part.display())) else {
            report.failed.push(Failure { path: shown, error: "같은 파일을 이미 받는 중입니다".into() });
            done_bytes += item.size;
            continue;
        };

        let outcome: Result<End> = async {
            let now = Meta::new(format!("{who}:{}", item.remote), item.size, item.mtime_ms);
            let part_len = tokio::fs::metadata(&part).await.ok().filter(|m| m.is_file()).map(|m| m.len());
            let saved = if part_len.is_some() { tokio::fs::read(&side).await.ok().and_then(|b| Meta::parse(&b)) } else { None };
            let mut src = sftp.open_with_flags(item.remote.clone(), OpenFlags::READ).await.map_err(sftp_err)?;

            let mut decision = resume::judge(saved.as_ref(), part_len, &now);
            if let Resume::Resume(off) = decision {
                // the end of what we already have must be what the server has at the same place
                let (at, n) = resume::tail_range(off);
                let remote = async {
                    src.seek(std::io::SeekFrom::Start(at)).await.ok()?;
                    let mut b = vec![0u8; n];
                    src.read_exact(&mut b).await.ok()?;
                    Some(b)
                }
                .await;
                let same = match (read_local_range(&part, at, n).await, remote) {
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
                    let text = resume::why_text(&shown, why, false);
                    report.notes.push(text.clone());
                    track.notice = Some(text);
                    0
                }
                Resume::Fresh => 0,
            };

            let mut dst = if start > 0 {
                let mut f = tokio::fs::OpenOptions::new().write(true).open(&part).await?;
                f.seek(std::io::SeekFrom::Start(start)).await?;
                f
            } else {
                tokio::fs::write(&side, now.to_bytes()).await?;
                tokio::fs::File::create(&part).await?
            };
            // (a read that was used for the check must start over at the right place)
            src.seek(std::io::SeekFrom::Start(start)).await.map_err(|e| Error::Remote(e.to_string()))?;
            if start > 0 {
                track.resume_from = Some(start);
                track.resumed += start;
            }
            let mut file_done = start;
            emit(progress, &mut track, done_bytes + file_done, bytes_total, files_done, files_total, &shown);
            loop {
                if cancel.load(Ordering::Relaxed) {
                    dst.flush().await?;
                    return Ok(End::Cancelled);
                }
                let n = src.read(&mut buf).await.map_err(|e| Error::Remote(e.to_string()))?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await?;
                file_done += n as u64;
                emit(progress, &mut track, done_bytes + file_done, bytes_total, files_done, files_total, &shown);
            }
            dst.flush().await?;
            dst.sync_all().await?;
            drop(dst);
            // `rename` replaces an existing file on every platform we support.
            tokio::fs::rename(&part, &local).await?;
            let _ = tokio::fs::remove_file(&side).await;
            Ok(End::Done { resumed: start > 0 })
        }
        .await;

        match outcome {
            Ok(End::Done { resumed }) => {
                report.downloaded += 1;
                report.resumed += usize::from(resumed);
                report.bytes += item.size;
                done_bytes += item.size;
                files_done += 1;
                consecutive_failures = 0;
                emit(progress, &mut track, done_bytes, bytes_total, files_done, files_total, &shown);
            }
            Ok(End::Cancelled) => {
                if keep_local_part(&part, &side).await {
                    report.kept_partial.push(shown);
                }
                report.cancelled = true;
                break 'items;
            }
            Err(e) => {
                if keep_local_part(&part, &side).await {
                    report.kept_partial.push(shown.clone());
                }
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

/// Is something worth continuing left in the destination? A temporary file with no data in it is not:
/// it is removed together with its sidecar.
async fn keep_local_part(part: &Path, side: &Path) -> bool {
    match tokio::fs::metadata(part).await {
        Ok(m) if m.len() > 0 => true,
        Ok(_) => {
            let _ = tokio::fs::remove_file(part).await;
            let _ = tokio::fs::remove_file(side).await;
            false
        }
        Err(_) => {
            let _ = tokio::fs::remove_file(side).await;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_follows_the_unix_rules() {
        let me = Me { uid: 1000, gids: vec![1000, 27] };
        // my own file: the owner bits count, even when the group/other bits are wider
        assert_eq!(access_for(0o600, 1000, 1000, false, &me), Access::Full);
        assert_eq!(access_for(0o400, 1000, 1000, false, &me), Access::Read);
        assert_eq!(access_for(0o077, 1000, 1000, false, &me), Access::None);
        // someone else's file: group bits if I am in the group, else the "other" bits
        assert_eq!(access_for(0o640, 0, 27, false, &me), Access::Read);
        assert_eq!(access_for(0o660, 0, 27, false, &me), Access::Full);
        assert_eq!(access_for(0o600, 0, 27, false, &me), Access::None);
        assert_eq!(access_for(0o640, 0, 5, false, &me), Access::None);
        assert_eq!(access_for(0o644, 0, 5, false, &me), Access::Read);
        // a folder needs the search bit to be entered, and write+search to be changed
        assert_eq!(access_for(0o700, 0, 0, true, &me), Access::None);
        assert_eq!(access_for(0o755, 0, 0, true, &me), Access::Read);
        assert_eq!(access_for(0o744, 0, 0, true, &me), Access::None);
        assert_eq!(access_for(0o777, 0, 0, true, &me), Access::Full);
        assert_eq!(access_for(0o722, 1000, 0, true, &me), Access::Full);
        assert_eq!(access_for(0o666, 0, 0, true, &me), Access::None);
        // root reads and writes everything; a folder is always enterable, a plain file needs an x bit only to run
        let root = Me { uid: 0, gids: vec![0] };
        assert_eq!(access_for(0o000, 1000, 1000, false, &root), Access::Full);
        assert_eq!(access_for(0o000, 1000, 1000, true, &root), Access::None);
        assert_eq!(access_for(0o100, 1000, 1000, true, &root), Access::Full);
    }

    #[test]
    fn who_am_i_is_read_from_the_end_of_the_output() {
        let n = parse_names("root:0\nhhok:1000\n#--\nroot:0\nsudo:27\n#--\n1000\n1000 27 100\n");
        assert_eq!(n.users.get(&1000).map(String::as_str), Some("hhok"));
        assert_eq!(n.groups.get(&27).map(String::as_str), Some("sudo"));
        assert_eq!(n.me, Some(Me { uid: 1000, gids: vec![1000, 27, 100] }));
        // a server without `id` still gives names
        let n = parse_names("hhok:1000\n#--\nusers:100\n#--\n");
        assert!(n.me.is_none() && n.users.len() == 1 && n.groups.len() == 1);
    }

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
