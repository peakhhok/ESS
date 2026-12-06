//! SHA-256 of files in one server folder, for the folder compare. **Read-only**: it only runs
//! `sha256sum` on the files named.
//!
//! The commands go to the server as a small POSIX `sh` script on stdin (like the search does), so the
//! login shell's quoting rules never matter. Every folder and file name is wrapped by [`quote`] (a
//! single-quoted word; names with control characters are not sent at all), and each file is passed as
//! `./<name>` so a name that starts with `-` (or is `-`, which `sha256sum` reads as stdin) is just a file.

use crate::browse::Browser;
use crate::sftp::{resolve_dest, sftp_err};
use ess_core::hashcmp::{self, HashResult};
use ess_core::{Error, Result};
use std::time::Duration;

/// Total time allowed for the hashing on the server.
const LIMIT_SECS: u64 = 180;

/// `'it'\''s'` - a word the shell passes on as exactly `s`, whatever it contains.
pub(crate) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The script: for the folder and every name, print `<index> <hash>` (the hash is empty when
/// `sha256sum` failed, e.g. no permission). `sha256sum` prints a `\` before the hash when the name
/// contains a backslash, so 65 characters are kept and [`parse`] drops the `\`.
pub(crate) fn script(dir: &str, names: &[String]) -> String {
    let mut s = format!("cd -- {} || exit 3\nif ! command -v sha256sum >/dev/null 2>&1; then exit 4; fi\n", quote(dir));
    for (i, n) in names.iter().enumerate() {
        s.push_str(&format!("printf '%s ' {i}; sha256sum -- {} </dev/null 2>/dev/null | cut -c1-65; echo\n", quote(&format!("./{n}"))));
    }
    s.push_str("exit 0\n");
    s
}

/// `<index> <hash>` lines -> the hash for each of `count` names (`None` = could not be read).
pub(crate) fn parse(out: &str, count: usize) -> Vec<Option<String>> {
    let mut hashes = vec![None; count];
    for line in out.lines() {
        let Some((i, rest)) = line.split_once(' ') else { continue };
        let Ok(i) = i.trim().parse::<usize>() else { continue };
        let h = rest.trim().trim_start_matches('\\');
        if i < count && h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
            hashes[i] = Some(h.to_ascii_lowercase());
        }
    }
    hashes
}

impl Browser {
    /// SHA-256 of `names` (plain file names) in the folder `dir` of the server. Up to
    /// [`hashcmp::MAX_FILES`] files of at most [`hashcmp::MAX_FILE_BYTES`] each are hashed; the others
    /// come back with a `note`. The result has one entry per name, in order. Nothing is changed.
    pub async fn sha256_files(&self, dir: &str, names: &[String]) -> Result<Vec<HashResult>> {
        let want = resolve_dest(self.home(), dir)?;
        let root = self.sftp.canonicalize(want).await.map_err(sftp_err)?;
        if !self.sftp.metadata(root.clone()).await.map(|m| m.is_dir()).unwrap_or(false) {
            return Err(Error::Invalid("폴더가 아닙니다".into()));
        }
        if root.chars().any(char::is_control) {
            return Err(Error::Invalid("이 폴더 경로는 내용을 비교할 수 없습니다 (이름에 줄바꿈 등)".into()));
        }
        // What can be hashed at all, with its size (a link, a folder or a missing file is left out).
        let mut sized: Vec<(String, u64)> = Vec::new();
        let mut skipped: std::collections::HashMap<String, HashResult> = std::collections::HashMap::new();
        for n in names {
            if !hashcmp::hashable_name(n) {
                skipped.insert(n.clone(), HashResult::skipped(n, hashcmp::SKIP_NAME));
                continue;
            }
            let path = if root == "/" { format!("/{n}") } else { format!("{}/{n}", root.trim_end_matches('/')) };
            match self.sftp.symlink_metadata(path).await {
                Ok(m) if m.file_type().is_symlink() => {
                    skipped.insert(n.clone(), HashResult::skipped(n, hashcmp::SKIP_LINK));
                }
                Ok(m) if m.file_type().is_file() => sized.push((n.clone(), m.len())),
                _ => {
                    skipped.insert(n.clone(), HashResult::skipped(n, hashcmp::SKIP_UNREADABLE));
                }
            }
        }
        let (take, left) = hashcmp::plan(&sized);
        for r in left {
            skipped.insert(r.name.clone(), r);
        }
        let mut hashed: std::collections::HashMap<String, HashResult> = std::collections::HashMap::new();
        if !take.is_empty() {
            let script = crate::cwd::lf(&script(&root, &take));
            let out = crate::executor::run(&*self.session, "sh -s", script.as_bytes(), Duration::from_secs(LIMIT_SECS)).await?;
            if out.code == Some(4) {
                return Err(Error::Invalid("이 서버에는 sha256sum 명령이 없어 내용을 비교할 수 없습니다".into()));
            }
            for (n, h) in take.iter().zip(parse(&out.stdout, take.len())) {
                hashed.insert(n.clone(), match h {
                    Some(h) => HashResult::ok(n, h),
                    None => HashResult::skipped(n, hashcmp::SKIP_UNREADABLE),
                });
            }
        }
        Ok(names
            .iter()
            .map(|n| hashed.remove(n).or_else(|| skipped.remove(n)).unwrap_or_else(|| HashResult::skipped(n, hashcmp::SKIP_UNREADABLE)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_single_quoted_whatever_they_contain() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("$(rm -rf ~) `x` \"y\" ; &"), "'$(rm -rf ~) `x` \"y\" ; &'");
        assert_eq!(quote(""), "''");
    }

    #[test]
    fn the_script_is_valid_sh_and_passes_names_as_dot_slash_words() {
        let names: Vec<String> = ["a b", "it's", "-rf", "-", "$(touch /tmp/x)", "back\\slash"].iter().map(|s| s.to_string()).collect();
        let s = script("/home/o'brien", &names);
        assert!(s.starts_with("cd -- '/home/o'\\''brien' || exit 3"));
        assert!(s.contains("sha256sum -- './-rf'") && s.contains("sha256sum -- './-'"));
        let st = std::process::Command::new("sh").arg("-n").arg("-c").arg(&s).status().unwrap();
        assert!(st.success(), "syntax error in:\n{s}");
    }

    #[test]
    fn output_lines_are_mapped_back_by_index() {
        let h = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let out = format!("0 {h}\n\n1 \n2 \\{h}\n3 {}\n9 {h}\nnoise\n", "g".repeat(64));
        let r = parse(&out, 4);
        assert_eq!(r, vec![Some(h.to_string()), None, Some(h.to_string()), None]);
    }

    // Windows cannot create files with such names, and the script is for a server's `sh` anyway.
    #[cfg(unix)]
    #[test]
    fn the_script_really_runs_here_and_never_runs_a_name() {
        use std::io::Write;
        let d = tempfile::tempdir().unwrap();
        let pwn = d.path().join("pwned");
        let weird = ["$(touch pwned)".to_string(), "it's \"q\"".to_string(), "-rf".to_string(), "-".to_string(), "a b".to_string(), "back\\slash".to_string()];
        for (i, n) in weird.iter().enumerate() {
            std::fs::write(d.path().join(n), format!("content {i}")).unwrap();
        }
        let mut names = weird.to_vec();
        names.insert(2, "missing".into());
        let mut child = std::process::Command::new("sh")
            .arg("-s")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(script(&d.path().to_string_lossy(), &names).as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let got = parse(&String::from_utf8_lossy(&out.stdout), names.len());
        assert!(!pwn.exists(), "a file name was executed");
        for (i, n) in names.iter().enumerate() {
            if n == "missing" {
                assert_eq!(got[i], None);
            } else {
                let want = ess_core::hashcmp::sha256_reader(std::fs::File::open(d.path().join(n)).unwrap()).unwrap();
                assert_eq!(got[i].as_deref(), Some(want.as_str()), "{n:?}");
            }
        }
    }
}
