//! Looking at this PC's folders for the file panel: list a folder, find the home folder and the
//! drives. **Read-only**: nothing in here creates, changes or deletes a file.
//!
//! Every error is a plain Korean sentence (the UI shows it as it is). Symbolic links are never
//! followed to build a path (a path is always `canonicalize`d, so a link loop cannot make it grow) and
//! links that cannot be resolved (loops, dead links) are left out of the listing and counted.
//!
//! Local paths only come from folders the user opened in the panel: [`panel_sources`] and
//! [`panel_target`] check a request against the folder that was listed last.

use serde::Serialize;
use std::path::{Component, Path, PathBuf};

/// More entries than this in one folder are not listed (the rest are only counted).
pub const MAX_LIST: usize = 20_000;

#[derive(Debug, Clone, Serialize)]
pub struct LocalEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    /// Unix seconds.
    pub modified: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalListing {
    /// The folder that was listed, as a full path (what the next request must name).
    pub path: String,
    /// The folder above it; `None` at the top (a drive root, `/`).
    pub parent: Option<String>,
    /// Folders first, then files, each sorted by name (case-insensitive).
    pub entries: Vec<LocalEntry>,
    /// Entries left out because the listing limit was reached.
    pub hidden: usize,
    /// Entries left out because they could not be read (link loops, dead links, odd names).
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalDrive {
    /// `C:\`
    pub path: String,
    /// `C:`
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalRoots {
    pub home: Option<String>,
    /// The `Downloads` folder, if there is one.
    pub downloads: Option<String>,
    /// Windows drives (empty elsewhere).
    pub drives: Vec<LocalDrive>,
}

/// `\\?\C:\x` -> `C:\x`, `\\?\UNC\srv\share` -> `\\srv\share` (what `canonicalize` returns on Windows).
pub fn strip_verbatim(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = p.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return rest.to_string();
        }
    }
    p.to_string()
}

fn show(p: &Path) -> String {
    strip_verbatim(&p.to_string_lossy())
}

pub fn home_dir() -> Option<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("USERPROFILE")
        .or_else(|| var("HOME"))
        .or_else(|| match (var("HOMEDRIVE"), var("HOMEPATH")) {
            (Some(d), Some(p)) => Some(PathBuf::from(format!("{}{}", d.display(), p.display()))),
            _ => None,
        })
        .filter(|p| p.is_dir())
}

#[cfg(windows)]
fn drives() -> Vec<LocalDrive> {
    extern "system" {
        fn GetLogicalDrives() -> u32;
    }
    // SAFETY: a plain Win32 call without arguments; it returns a bit mask (bit 0 = A:, bit 1 = B: ...).
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| {
            let letter = (b'A' + i) as char;
            LocalDrive { path: format!(r"{letter}:\"), label: format!("{letter}:") }
        })
        .collect()
}

#[cfg(not(windows))]
fn drives() -> Vec<LocalDrive> {
    Vec::new()
}

pub fn roots() -> LocalRoots {
    let home = home_dir();
    let downloads = home.as_ref().map(|h| h.join("Downloads")).filter(|d| d.is_dir()).map(|d| show(&d));
    LocalRoots { home: home.as_deref().map(show), downloads, drives: drives() }
}

fn io_text(e: &std::io::Error, shown: &str) -> String {
    use std::io::ErrorKind::*;
    let looped = matches!(e.raw_os_error(), Some(40) | Some(1921)); // ELOOP / ERROR_CANT_RESOLVE_FILENAME
    match e.kind() {
        _ if looped => format!("바로가기가 서로를 가리키고 있어 열 수 없습니다: {shown}"),
        NotFound => format!("그런 폴더가 없습니다: {shown}"),
        PermissionDenied => format!("이 폴더를 열 권한이 없습니다: {shown}"),
        _ => format!("폴더를 열 수 없습니다: {shown} ({e})"),
    }
}

/// Turn what the user typed into a path: empty and `~` mean the home folder, `~/x` is below it.
fn resolve(path: &str) -> Result<PathBuf, String> {
    let p = path.trim();
    if p.contains('\0') {
        return Err("경로에 쓸 수 없는 문자가 들어 있습니다".into());
    }
    let home = || home_dir().ok_or_else(|| "내 폴더(홈)를 찾을 수 없습니다. 경로를 직접 입력해 주세요".to_string());
    if p.is_empty() || p == "~" {
        return home();
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        return Ok(home()?.join(rest));
    }
    // `C:` alone means "the current folder of drive C" on Windows; a drive's top folder is what is meant.
    let b = p.as_bytes();
    if cfg!(windows) && b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Ok(PathBuf::from(format!("{p}\\")));
    }
    let pb = PathBuf::from(p);
    if !pb.is_absolute() {
        return Err("전체 경로를 입력해 주세요 (예: C:\\Users\\이름)".into());
    }
    Ok(pb)
}

/// List the folder `path` (see [`resolve`]). Never follows a link to build the path.
pub fn list(path: &str) -> Result<LocalListing, String> {
    let want = resolve(path)?;
    let shown_want = show(&want);
    let canon = std::fs::canonicalize(&want).map_err(|e| io_text(&e, &shown_want))?;
    let shown = show(&canon);
    let meta = std::fs::metadata(&canon).map_err(|e| io_text(&e, &shown))?;
    if !meta.is_dir() {
        return Err(format!("폴더가 아닙니다: {shown}"));
    }
    let rd = std::fs::read_dir(&canon).map_err(|e| io_text(&e, &shown))?;
    let (mut entries, mut hidden, mut skipped) = (Vec::new(), 0usize, 0usize);
    for ent in rd {
        let Ok(ent) = ent else {
            skipped += 1;
            continue;
        };
        if entries.len() >= MAX_LIST {
            hidden += 1;
            continue;
        }
        // a name that is not valid text could not be sent back unchanged: leave it out
        let Ok(name) = ent.file_name().into_string() else {
            skipped += 1;
            continue;
        };
        let Ok(own) = ent.metadata() else {
            skipped += 1;
            continue;
        };
        let is_symlink = own.file_type().is_symlink();
        // a link shows what it points at; one that cannot be resolved (loop, dead link) is left out
        let real = if is_symlink {
            match std::fs::metadata(ent.path()) {
                Ok(m) => m,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            }
        } else {
            own
        };
        entries.push(LocalEntry {
            name,
            is_dir: real.is_dir(),
            is_symlink,
            size: if real.is_dir() { 0 } else { real.len() },
            modified: real.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()),
        });
    }
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.name.cmp(&b.name))));
    Ok(LocalListing { path: shown, parent: canon.parent().map(show), entries, hidden, skipped })
}

/// A single file or folder name, never a path.
fn plain_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\\', '\0', ':']) && Path::new(n).components().count() == 1
}

/// The items to upload from the panel: `names` inside `dir`, which must be the folder that was
/// listed last (`listed`). Links are not rejected here (the upload leaves them out and says so).
pub fn panel_sources(listed: Option<&str>, dir: &str, names: &[String]) -> Result<Vec<PathBuf>, String> {
    if listed != Some(dir) {
        return Err("로컬 디렉토리 패널의 폴더가 바뀌었습니다. 새로고침한 뒤 다시 시도해 주세요".into());
    }
    if names.is_empty() {
        return Err("올릴 파일을 고르지 않았습니다".into());
    }
    names
        .iter()
        .map(|n| if plain_name(n) { Ok(Path::new(dir).join(n)) } else { Err(format!("올릴 수 없는 이름입니다: {n}")) })
        .collect()
}

/// The folder a download may be saved in: the folder that was listed last, or a real (not linked)
/// folder directly inside it - what a drop on a folder row means.
pub fn panel_target(listed: Option<&str>, dir: &str) -> Result<PathBuf, String> {
    let bad = || "받을 폴더를 확인할 수 없습니다. 로컬 디렉토리 패널을 새로고침한 뒤 다시 시도해 주세요".to_string();
    let listed = listed.ok_or_else(bad)?;
    let target = Path::new(dir);
    if dir == listed {
        return Ok(target.to_path_buf());
    }
    let child = target.parent() == Some(Path::new(listed))
        && target.components().next_back().is_some_and(|c| matches!(c, Component::Normal(_)));
    if !child {
        return Err(bad());
    }
    match std::fs::symlink_metadata(target) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Ok(target.to_path_buf()),
        Ok(m) if m.file_type().is_symlink() => Err("바로가기 폴더에는 받을 수 없습니다. 폴더를 열어서 받아 주세요".into()),
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn verbatim_prefixes_are_removed_only_where_they_mean_nothing() {
        assert_eq!(strip_verbatim(r"\\?\C:\Users\me"), r"C:\Users\me");
        assert_eq!(strip_verbatim(r"\\?\UNC\srv\share\x"), r"\\srv\share\x");
        assert_eq!(strip_verbatim(r"\\?\Volume{1234}\x"), r"\\?\Volume{1234}\x");
        assert_eq!(strip_verbatim("/home/me"), "/home/me");
        assert_eq!(strip_verbatim("C:\\x"), "C:\\x");
    }

    #[test]
    fn lists_folders_first_sorted_by_name_with_sizes() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("Beta")).unwrap();
        std::fs::create_dir(d.path().join("alpha")).unwrap();
        std::fs::write(d.path().join("b.txt"), "12345").unwrap();
        std::fs::write(d.path().join("A.txt"), "").unwrap();
        std::fs::write(d.path().join("한글.txt"), "x").unwrap();
        let l = list(&s(d.path())).unwrap();
        let names: Vec<_> = l.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Beta", "A.txt", "b.txt", "한글.txt"]);
        assert!(l.entries[0].is_dir && l.entries[0].size == 0);
        assert_eq!(l.entries[3].size, 5);
        assert!(l.entries[3].modified.is_some());
        assert_eq!((l.hidden, l.skipped), (0, 0));
        assert_eq!(l.parent.as_deref(), std::fs::canonicalize(d.path()).unwrap().parent().map(show).as_deref());
    }

    #[test]
    fn dotdot_paths_are_normalised_and_the_top_has_no_parent() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("a")).unwrap();
        let weird = format!("{}/a/../a/.", d.path().display());
        let l = list(&weird).unwrap();
        assert!(l.path.ends_with("/a") || l.path.ends_with("\\a"), "{}", l.path);
        #[cfg(unix)]
        assert_eq!(list("/").unwrap().parent, None);
    }

    #[test]
    fn mistakes_get_plain_sentences() {
        let d = tempfile::tempdir().unwrap();
        let missing = list(&s(&d.path().join("nope"))).unwrap_err();
        assert!(missing.starts_with("그런 폴더가 없습니다"), "{missing}");
        std::fs::write(d.path().join("f.txt"), "x").unwrap();
        let file = list(&s(&d.path().join("f.txt"))).unwrap_err();
        assert!(file.starts_with("폴더가 아닙니다"), "{file}");
        assert!(list("relative/dir").unwrap_err().contains("전체 경로"));
        assert!(list("a\0b").unwrap_err().contains("쓸 수 없는 문자"));
    }

    #[cfg(unix)]
    #[test]
    fn links_are_shown_by_target_and_loops_are_skipped_not_followed() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("real")).unwrap();
        std::fs::write(d.path().join("real/f.txt"), "abc").unwrap();
        symlink(d.path().join("real"), d.path().join("to_dir")).unwrap();
        symlink(d.path().join("real/f.txt"), d.path().join("to_file")).unwrap();
        symlink(d.path().join("gone"), d.path().join("dead")).unwrap();
        symlink(d.path().join("loop_b"), d.path().join("loop_a")).unwrap();
        symlink(d.path().join("loop_a"), d.path().join("loop_b")).unwrap();
        symlink(d.path(), d.path().join("real/up")).unwrap(); // points at an ancestor: fine to list

        let l = list(&s(d.path())).unwrap();
        let by = |n: &str| l.entries.iter().find(|e| e.name == n);
        assert!(by("to_dir").unwrap().is_dir && by("to_dir").unwrap().is_symlink);
        assert!(!by("to_file").unwrap().is_dir && by("to_file").unwrap().size == 3);
        assert!(by("dead").is_none() && by("loop_a").is_none() && by("loop_b").is_none(), "unresolvable links are left out");
        assert_eq!(l.skipped, 3);

        // opening a loop gives a sentence, and a path through a link comes back as the real one
        let e = list(&s(&d.path().join("loop_a"))).unwrap_err();
        assert!(e.contains("바로가기가 서로를 가리키고"), "{e}");
        let through = list(&s(&d.path().join("real/up/real"))).unwrap();
        assert_eq!(through.path, show(&std::fs::canonicalize(d.path().join("real")).unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_without_permission_is_reported_not_crashed_on() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let locked = d.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = list(&s(&locked));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        // root may open anything: only check the message when it did fail
        if let Err(e) = r {
            assert!(e.contains("권한"), "{e}");
        }
    }

    #[test]
    fn home_and_tilde_resolve_when_a_home_exists() {
        if let Some(h) = home_dir() {
            assert_eq!(list("").unwrap().path, list("~").unwrap().path);
            assert_eq!(list("").unwrap().path, show(&std::fs::canonicalize(&h).unwrap()));
        }
        let r = roots();
        assert_eq!(r.home.is_some(), home_dir().is_some());
        if let Some(d) = &r.downloads {
            assert!(Path::new(d).is_dir());
        }
        #[cfg(not(windows))]
        assert!(r.drives.is_empty());
    }

    #[test]
    fn the_panel_only_hands_out_names_inside_the_folder_it_showed() {
        let d = tempfile::tempdir().unwrap();
        let dir = s(d.path());
        let names = vec!["a.txt".to_string(), "한글 폴더".to_string()];
        let got = panel_sources(Some(&dir), &dir, &names).unwrap();
        assert_eq!(got, vec![d.path().join("a.txt"), d.path().join("한글 폴더")]);
        // not the folder that was listed last
        assert!(panel_sources(Some("/other"), &dir, &names).is_err());
        assert!(panel_sources(None, &dir, &names).is_err());
        // nothing chosen, or names that are paths
        assert!(panel_sources(Some(&dir), &dir, &[]).is_err());
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", "C:x", "x\0y", "/etc/passwd"] {
            assert!(panel_sources(Some(&dir), &dir, &[bad.to_string()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_download_target_is_the_listed_folder_or_a_plain_folder_in_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("file.txt"), "x").unwrap();
        let dir = s(d.path());
        assert_eq!(panel_target(Some(&dir), &dir).unwrap(), d.path());
        assert_eq!(panel_target(Some(&dir), &s(&d.path().join("sub"))).unwrap(), d.path().join("sub"));
        assert!(panel_target(None, &dir).is_err());
        assert!(panel_target(Some(&dir), &s(&d.path().join("file.txt"))).is_err(), "a file is not a target");
        assert!(panel_target(Some(&dir), &s(&d.path().join("missing"))).is_err());
        assert!(panel_target(Some(&dir), &s(&d.path().join("sub/deeper"))).is_err(), "only one level");
        assert!(panel_target(Some(&dir), &format!("{dir}/sub/..")).is_err());
        assert!(panel_target(Some(&dir), "/").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/tmp", d.path().join("lnk")).unwrap();
            assert!(panel_target(Some(&dir), &s(&d.path().join("lnk"))).unwrap_err().contains("바로가기"));
        }
    }
}
