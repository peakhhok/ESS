//! Searching below a folder on the server: by file name, or by what is inside the files.
//!
//! It runs `find` / `grep` on the server through a small POSIX `sh` script sent on stdin (the same
//! way the key rotation does), so the login shell's quoting rules never matter. The folder and the
//! search text are handed over as quoted here-document lines, never spliced into a command.

use crate::browse::Browser;
use crate::sftp::{resolve_dest, sftp_err};
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// Most hits returned (more are reported as "truncated").
pub const MAX_HITS: usize = 500;
/// Output cap on the server side, so a runaway match list cannot flood the connection.
const MAX_OUTPUT: usize = 400_000;
const SERVER_LIMIT_SECS: u64 = 20;
const MAX_QUERY: usize = 200;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    /// File and folder names that contain the text (case-insensitive).
    Name,
    /// Text files that contain the text (case-insensitive, first matching line shown).
    Content,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    /// Absolute path of the match.
    pub path: String,
    pub is_dir: bool,
    /// Content search: line number and a shortened copy of the first matching line.
    pub line: Option<u32>,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResult {
    pub hits: Vec<Hit>,
    /// There were more matches than are listed.
    pub truncated: bool,
    /// The server's time limit was reached, so the search may be incomplete.
    pub timed_out: bool,
}

/// `find -iname` treats `* ? [ ]` and `\` specially; the user typed plain text.
fn glob_escape(q: &str) -> String {
    let mut out = String::with_capacity(q.len() + 2);
    for c in q.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A here-document line must stay one line and must not contain the terminator.
fn line_ok(s: &str) -> bool {
    !s.is_empty() && !s.contains(['\n', '\r', '\0']) && !s.contains("ESS_EOF")
}

fn script(dir: &str, needle: &str, kind: SearchKind) -> String {
    let body = match kind {
        SearchKind::Name => {
            r#"$T sh -c 'find -P "$ESS_DIR" -xdev -iname "$ESS_Q" -printf "%y %p\0" 2>/dev/null | head -c 400000' </dev/null"#
        }
        SearchKind::Content => {
            r#"$T sh -c 'find -P "$ESS_DIR" -xdev -type f -size -3000k -print0 2>/dev/null | xargs -0 -r grep -HInZ -m1 -F -i -e "$ESS_Q" 2>/dev/null | cut -c1-1500 | head -c 400000' </dev/null"#
        }
    };
    format!(
        r#"IFS= read -r ESS_DIR <<'ESS_EOF'
{dir}
ESS_EOF
IFS= read -r ESS_Q <<'ESS_EOF'
{needle}
ESS_EOF
export ESS_DIR ESS_Q
T=""
if command -v timeout >/dev/null 2>&1; then T="timeout {limit}"; fi
{body}
exit 0
"#,
        limit = SERVER_LIMIT_SECS
    )
}

fn parse_name(out: &[u8], root: &str) -> Vec<Hit> {
    out.split(|b| *b == 0)
        .filter_map(|rec| {
            let rec = String::from_utf8_lossy(rec);
            let (ty, path) = rec.split_once(' ')?;
            if path.is_empty() || path == root || ty.len() != 1 {
                return None;
            }
            Some(Hit { path: path.to_string(), is_dir: ty == "d", line: None, snippet: None })
        })
        .collect()
}

/// `grep -HInZ` prints `path<NUL>line:text`.
fn parse_content(out: &[u8]) -> Vec<Hit> {
    out.split(|b| *b == b'\n')
        .filter_map(|ln| {
            let nul = ln.iter().position(|b| *b == 0)?;
            let path = String::from_utf8_lossy(&ln[..nul]).into_owned();
            let rest = String::from_utf8_lossy(&ln[nul + 1..]).into_owned();
            let (num, text) = rest.split_once(':')?;
            let line = num.parse::<u32>().ok()?;
            let mut snippet: String = text.trim().chars().take(160).collect();
            if text.trim().chars().count() > 160 {
                snippet.push('…');
            }
            (!path.is_empty()).then_some(Hit { path, is_dir: false, line: Some(line), snippet: Some(snippet) })
        })
        .collect()
}

impl Browser {
    /// Search below `dir` (an absolute folder the panel listed). At most [`MAX_HITS`] hits come back.
    pub async fn search(&self, dir: &str, query: &str, kind: SearchKind) -> Result<SearchResult> {
        let query = query.trim_matches(|c| c == ' ' || c == '\t');
        if query.is_empty() {
            return Err(Error::Invalid("검색할 내용을 입력하세요".into()));
        }
        if query.chars().count() > MAX_QUERY {
            return Err(Error::Invalid(format!("검색어는 {MAX_QUERY}자까지 입력할 수 있습니다")));
        }
        if !line_ok(query) {
            return Err(Error::Invalid("검색어에 줄바꿈이나 제어 문자를 넣을 수 없습니다".into()));
        }
        let want = resolve_dest(self.home(), dir)?;
        let root = self.sftp.canonicalize(want).await.map_err(sftp_err)?;
        if !self.sftp.metadata(root.clone()).await.map(|m| m.is_dir()).unwrap_or(false) {
            return Err(Error::Invalid("폴더가 아닙니다".into()));
        }
        if !line_ok(&root) {
            return Err(Error::Invalid("이 폴더 경로는 검색할 수 없습니다 (이름에 줄바꿈 등)".into()));
        }
        let needle = match kind {
            SearchKind::Name => glob_escape(query),
            SearchKind::Content => query.to_string(),
        };
        // `-iname` matches the whole name, so the text is wrapped in `*…*`.
        let needle = if kind == SearchKind::Name { format!("*{needle}*") } else { needle };
        let script = crate::cwd::lf(&script(&root, &needle, kind));
        let started = Instant::now();
        let out = crate::executor::run(&*self.session, "sh -s", script.as_bytes(), Duration::from_secs(SERVER_LIMIT_SECS + 10)).await?.stdout;
        let out = out.as_bytes();
        let timed_out = started.elapsed() >= Duration::from_secs(SERVER_LIMIT_SECS - 1);
        let mut hits = match kind {
            SearchKind::Name => parse_name(out, &root),
            SearchKind::Content => parse_content(out),
        };
        let truncated = hits.len() > MAX_HITS || out.len() >= MAX_OUTPUT;
        hits.truncate(MAX_HITS);
        // Folders first, then by path, so results read like a listing.
        hits.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase())));
        Ok(SearchResult { hits, truncated, timed_out })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_characters_are_escaped() {
        assert_eq!(glob_escape("a*b?[c]\\d"), "a\\*b\\?\\[c\\]\\\\d");
        assert_eq!(glob_escape("plain 한글.txt"), "plain 한글.txt");
    }

    #[test]
    fn only_single_clean_lines_may_reach_the_script() {
        assert!(line_ok("it's \"fine\" $(not run) `x`"));
        assert!(!line_ok("a\nb"));
        assert!(!line_ok("x ESS_EOF y"));
        assert!(!line_ok(""));
    }

    #[test]
    fn the_script_is_valid_posix_sh() {
        for kind in [SearchKind::Name, SearchKind::Content] {
            let s = script("/home/x", "a'b", kind);
            let st = std::process::Command::new("sh").arg("-n").arg("-c").arg(&s).status().unwrap();
            assert!(st.success(), "syntax error in:\n{s}");
        }
    }

    #[test]
    fn name_and_content_output_are_parsed() {
        let hits = parse_name(b"d /srv/a\0f /srv/a/b c.txt\0f /srv\0", "/srv");
        assert_eq!(hits.len(), 2);
        assert!(hits[0].is_dir && hits[1].path == "/srv/a/b c.txt");
        let hits = parse_content("/srv/x.conf\u{0}12:  listen 80;\n/srv/y\u{0}3:hello\nbroken line\n".as_bytes());
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].line, Some(12));
        assert_eq!(hits[0].snippet.as_deref(), Some("listen 80;"));
    }
}
