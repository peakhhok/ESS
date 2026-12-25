//! 📜 일괄 작업: run a command or a script on a server, send files to it, or fetch files from it.
//!
//! Everything travels over one ordinary SSH command per server (no SFTP): the files to send are written by the script
//! itself from base64 text, and the files to fetch are printed back as base64 after our own marker lines. What the
//! script itself prints never touches the framing: it goes to a file first and comes back as one base64 line, so a
//! program that prints `ESS_FILE=...` cannot forge a result.
//!
//! A run happens in a fresh private folder on the server (`mktemp -d`, mode 700). The script is started from inside it,
//! so what it creates "here" is collected from there, and the whole folder is deleted at the end.

use crate::ops::{exec, Ran};
use crate::sshd::Admin;
use crate::Timeouts;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::time::Duration;

/// Sizes that keep one server's answer well under the 16 MiB the SSH reader keeps (base64 is a third larger).
pub const MAX_FILE: usize = 4 * 1024 * 1024;
pub const MAX_TOTAL: usize = 8 * 1024 * 1024;
pub const MAX_FILES: usize = 200;
/// What is sent to a server in one go (script + helper files, or the files of "send").
pub const MAX_UPLOAD: usize = 6 * 1024 * 1024;
#[allow(dead_code)]
const MAX_OUTPUT: usize = 1_000_000;

/// What to do with a file that already exists on the server when sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IfExists {
    /// Replace it.
    Overwrite,
    /// Keep a copy next to it (`name.ess-bak-<time>`) and replace.
    Backup,
    /// Leave it and report.
    Skip,
}

#[derive(Debug, Clone, Default)]
pub struct Send {
    /// Absolute folder on the server.
    pub dest: String,
    pub if_exists: Option<IfExists>,
    /// Octal permissions, e.g. `644` (default 644).
    pub mode: Option<String>,
    /// `user` or `user:group`.
    pub owner: Option<String>,
    /// Relative path and content.
    pub files: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, Default)]
pub struct BatchSpec {
    /// A command or a script: the text and a file name for it (only used as its name on the server).
    pub script: Option<(String, Vec<u8>)>,
    /// Helper files that go next to the script.
    pub helpers: Vec<(String, Vec<u8>)>,
    /// Bring back what the run left in its folder.
    pub collect_dir: bool,
    /// Absolute paths or patterns (`/tmp/result_*`) to bring back.
    pub collect_paths: Vec<String>,
    pub send: Option<Send>,
    /// Run from this folder on the server (absolute) instead of the private run folder. Nothing is collected from the
    /// run folder then; fetch by path instead.
    pub cwd: Option<String>,
    pub admin: bool,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Fetched {
    /// Where it was on the server (relative to the run folder, or absolute for a pattern).
    pub name: String,
    pub size: usize,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Skipped {
    pub name: String,
    pub size: i64,
    /// `too_big`, `limit` or `unreadable`.
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Put {
    pub path: String,
    /// `ok`, `skipped` (exists) or `failed`.
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BatchOutcome {
    /// Exit code of the script (124 = ran out of time). `None` when nothing was run.
    pub code: Option<i32>,
    pub timed_out: bool,
    pub output: String,
    pub output_cut: bool,
    #[serde(skip)]
    pub files: Vec<Fetched>,
    pub fetched: Vec<Fetched>,
    pub skipped: Vec<Skipped>,
    pub put: Vec<Put>,
    /// The answer ended early (connection lost, output cut): what is here may be incomplete.
    pub incomplete: bool,
    /// Why nothing could start (no administrator rights, folder not creatable…).
    pub problem: Option<String>,
    pub admin: Option<Admin>,
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn wrap76(b: &[u8]) -> String {
    let t = B64.encode(b);
    let mut out = String::with_capacity(t.len() + t.len() / 76 + 2);
    for (i, c) in t.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(std::str::from_utf8(c).unwrap_or(""));
    }
    out
}

/// A relative path made of plain components, nothing that could climb out of the folder or reach into the shell.
pub fn rel_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= 120 && !c.starts_with('-') && c.chars().all(|ch| !ch.is_control() && !matches!(ch, '\'' | '\\' | '"' | '`' | '$' | '*' | '?' | '[' | ']' | '|' | ';' | '&' | '<' | '>' | '(' | ')' | '{' | '}' | '!' | '#' | '~')))
}

/// An absolute folder or file path on the server.
pub fn abs_ok(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 300 && p.split('/').all(|c| c != ".." && !c.chars().any(|ch| ch.is_control() || matches!(ch, '\'' | '\\' | '"' | '`' | '$' | '|' | ';' | '&' | '<' | '>' | '(' | ')' | '{' | '}' | '!' | '#' | '~' | ' ')))
}

/// A pattern for files to bring back: absolute, with only glob characters added to a plain path.
pub fn pattern_ok(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 300 && !p.contains("..") && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | ',' | ':' | '=' | '%' | '*' | '?' | '[' | ']'))
}

fn octal_ok(m: &str) -> bool {
    (3..=4).contains(&m.len()) && m.chars().all(|c| ('0'..='7').contains(&c))
}

fn owner_ok(o: &str) -> bool {
    let part = |s: &str| !s.is_empty() && s.len() <= 32 && s.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    let mut it = o.splitn(2, ':');
    let (u, g) = (it.next().unwrap_or(""), it.next());
    part(u) && g.map_or(true, part)
}

/// The interpreter named on the script's first line (`#!/bin/bash`, `#!/usr/bin/env python3`), or `sh`. Only plain
/// words are accepted; anything else falls back to `sh`.
pub fn interpreter(body: &[u8]) -> String {
    let first = body.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let Ok(line) = std::str::from_utf8(first) else { return "sh".into() };
    let Some(rest) = line.trim_end().strip_prefix("#!") else { return "sh".into() };
    let rest = rest.trim();
    let ok = !rest.is_empty() && rest.len() <= 80 && rest.split(' ').all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+')));
    if ok { rest.to_string() } else { "sh".into() }
}

/// The script (for `sh`) that does the whole job on one server. `run_id` names nothing on the server; it only makes
/// the heredoc marker unique.
pub fn build_script(spec: &BatchSpec, run_id: &str) -> Result<String> {
    if run_id.is_empty() || !run_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Invalid("bad run id".into()));
    }
    let mut upload = spec.script.as_ref().map_or(0, |s| s.1.len()) + spec.helpers.iter().map(|h| h.1.len()).sum::<usize>();
    if let Some(s) = &spec.send {
        upload += s.files.iter().map(|f| f.1.len()).sum::<usize>();
    }
    if upload > MAX_UPLOAD {
        return Err(Error::Invalid("too much to send to one server (limit 6 MB)".into()));
    }
    if let Some((name, _)) = &spec.script {
        if !rel_ok(name) || name.contains('/') {
            return Err(Error::Invalid("unusual script name".into()));
        }
    }
    for (n, _) in &spec.helpers {
        if !rel_ok(n) {
            return Err(Error::Invalid(format!("unusual file name: {n}")));
        }
    }
    for p in &spec.collect_paths {
        if !pattern_ok(p) {
            return Err(Error::Invalid(format!("unusual path to fetch: {p}")));
        }
    }
    if let Some(c) = &spec.cwd {
        if !abs_ok(c) {
            return Err(Error::Invalid("the folder to run in must be an absolute path without special characters".into()));
        }
    }
    let end = format!("ESS_B64_{run_id}");
    let secs = spec.timeout_secs.clamp(1, 6 * 3600);
    let mut s = String::new();
    s.push_str("umask 077\n");
    s.push_str("b64() { if command -v base64 >/dev/null 2>&1; then base64 | tr -d '\\n'; else openssl base64 -A; fi; }\n");
    s.push_str("dec() { if command -v base64 >/dev/null 2>&1; then base64 -d; else openssl base64 -d -A; fi; }\n");
    s.push_str("ESS_D=$(mktemp -d \"${TMPDIR:-/tmp}/ess-run.XXXXXX\") || { echo ESS_FAIL=mktemp; echo ESS_END; exit 0; }\n");
    s.push_str("chmod 700 \"$ESS_D\"; cd \"$ESS_D\" || { echo ESS_FAIL=cd; echo ESS_END; exit 0; }\n");
    s.push_str("ESS_N=0; ESS_T=0\n");
    // write a file: path relative to the current folder
    let write = |s: &mut String, name: &str, data: &[u8]| {
        if let Some((dir, _)) = name.rsplit_once('/') {
            s.push_str(&format!("mkdir -p {}\n", sq(dir)));
        }
        s.push_str(&format!("dec > {} <<'{end}'\n{}\n{end}\n", sq(name), wrap76(data)));
    };
    let mut skip_names: Vec<String> = Vec::new();
    if let Some((name, body)) = &spec.script {
        write(&mut s, name, body);
        skip_names.push(name.clone());
    }
    for (n, d) in &spec.helpers {
        write(&mut s, n, d);
        skip_names.push(n.clone());
    }
    if spec.collect_dir {
        for (i, n) in skip_names.iter().enumerate() {
            s.push_str(&format!("ESS_S{i}=$(cksum < {} 2>/dev/null)\n", sq(n)));
        }
    }
    // ---- sending files
    if let Some(send) = &spec.send {
        if !abs_ok(&send.dest) {
            return Err(Error::Invalid("the destination folder must be an absolute path without special characters".into()));
        }
        let mode = send.mode.clone().unwrap_or_else(|| "644".into());
        if !octal_ok(&mode) {
            return Err(Error::Invalid("permissions must be octal, like 644".into()));
        }
        if let Some(o) = &send.owner {
            if !owner_ok(o) {
                return Err(Error::Invalid("unusual owner".into()));
            }
        }
        for (n, _) in &send.files {
            if !rel_ok(n) {
                return Err(Error::Invalid(format!("unusual file name: {n}")));
            }
        }
        let policy = send.if_exists.unwrap_or(IfExists::Backup);
        s.push_str("mkd() { [ -d \"$1\" ] && return 0; mkd \"$(dirname \"$1\")\" || return 1; (umask 022; mkdir \"$1\") 2>/dev/null || [ -d \"$1\" ] || return 1; ESS_O=$(stat -c %u:%g \"$(dirname \"$1\")\" 2>/dev/null); [ -z \"$ESS_O\" ] || chown \"$ESS_O\" \"$1\" 2>/dev/null; return 0; }\n");
        s.push_str(&format!("ESS_DEST={}\nmkd \"$ESS_DEST\" || {{ echo ESS_FAIL=dest; echo ESS_END; cd /; rm -rf \"$ESS_D\"; exit 0; }}\n", sq(&send.dest)));
        for (i, (n, d)) in send.files.iter().enumerate() {
            let stage = format!(".ess-put-{i}");
            s.push_str(&format!("dec > {} <<'{end}'\n{}\n{end}\n", sq(&stage), wrap76(d)));
            let lbl = B64.encode(format!("{}/{}", send.dest.trim_end_matches('/'), n));
            let target = format!("\"$ESS_DEST\"/{}", sq(n));
            s.push_str(&format!("ESS_P={target}\n"));
            if let Some((dir, _)) = n.rsplit_once('/') {
                s.push_str(&format!("mkd \"$ESS_DEST\"/{}\n", sq(dir)));
            }
            // the backup name is made new: a link someone put there is not written through
            let backup = if policy == IfExists::Backup { "if [ -e \"$ESS_P\" ]; then ESS_B=\"$ESS_P.ess-bak-$(date +%Y%m%d%H%M%S)\"; [ ! -L \"$ESS_B\" ] || rm -f \"$ESS_B\"; cp -p \"$ESS_P\" \"$ESS_B\" 2>/dev/null; fi; " } else { "" };
            let chown = match &send.owner {
                Some(o) => format!("chown {} \"$ESS_TMP\" 2>/dev/null && ", sq(o)),
                // written as root: a replaced file keeps its owner, a new one belongs to whoever owns the folder
                None if spec.admin => "{ ESS_O=$(stat -c %u:%g \"$ESS_P\" 2>/dev/null || stat -c %u:%g \"$(dirname \"$ESS_P\")\" 2>/dev/null); [ -z \"$ESS_O\" ] || chown \"$ESS_O\" \"$ESS_TMP\" 2>/dev/null || true; } && ".to_string(),
                None => String::new(),
            };
            let exists = if policy == IfExists::Skip { "[ -e \"$ESS_P\" ] || [ -L \"$ESS_P\" ]" } else { "false" };
            s.push_str(&format!(
                "if {exists}; then echo ESS_PUT={lbl}\\ skipped; else {backup}ESS_TMP=$(mktemp \"$ESS_P.ess-tmp.XXXXXX\" 2>/dev/null); if [ -n \"$ESS_TMP\" ] && cp {stage} \"$ESS_TMP\" 2>/dev/null && {chown}chmod {mode} \"$ESS_TMP\" && mv -f \"$ESS_TMP\" \"$ESS_P\" 2>/dev/null; then echo ESS_PUT={lbl}\\ ok; else rm -f \"$ESS_TMP\"; echo ESS_PUT={lbl}\\ failed; fi; fi\n",
                stage = sq(&stage)
            ));
        }
    }
    // ---- running
    if let Some((name, body)) = &spec.script {
        let interp = interpreter(body);
        // the script file stays in the private folder; with a chosen folder the run starts from there
        let path = if spec.cwd.is_some() { format!("\"$ESS_D\"/{}", sq(name)) } else { format!("./{}", sq(name)) };
        let go = spec.cwd.as_ref().map(|c| format!("cd {} 2>/dev/null || {{ echo ESS_FAIL=cwd; echo ESS_END; cd /; rm -rf \"$ESS_D\" \"$ESS_D.out\"; exit 0; }}\n", sq(c))).unwrap_or_default();
        s.push_str(&go);
        s.push_str(&format!(
            "ESS_T0=$(date +%s)\nif command -v timeout >/dev/null 2>&1; then timeout -k 5 {secs} {interp} {path} </dev/null >\"$ESS_D.out\" 2>&1; else {interp} {path} </dev/null >\"$ESS_D.out\" 2>&1; fi\nESS_RC=$?\n"
        ));
        // busybox's timeout reports the signal it sent (143) where GNU's reports 124: the clock tells them apart
        s.push_str(&format!("[ \"$ESS_RC\" = 143 ] && [ $(($(date +%s) - ESS_T0)) -ge {secs} ] && ESS_RC=124\ncd \"$ESS_D\"\n"));
        s.push_str("echo \"ESS_CODE=$ESS_RC\"\n");
    } else {
        s.push_str(": > \"$ESS_D.out\"\n");
    }
    // ---- what the run (or the request) left
    s.push_str("ESS_MAXF=4194304; ESS_MAXT=8388608; ESS_MAXN=200\n");
    s.push_str(
        "emit() { f=\"$2\"; lbl=$(printf '%s' \"$1\" | b64)\n  if [ ! -f \"$f\" ] || [ -L \"$f\" ]; then return; fi\n  if [ ! -r \"$f\" ]; then echo \"ESS_SKIP=$lbl -1 unreadable\"; return; fi\n  sz=$(wc -c < \"$f\" | tr -d ' ')\n  if [ \"$sz\" -gt $ESS_MAXF ]; then echo \"ESS_SKIP=$lbl $sz too_big\"; return; fi\n  if [ $ESS_N -ge $ESS_MAXN ] || [ $((ESS_T + sz)) -gt $ESS_MAXT ]; then echo \"ESS_SKIP=$lbl $sz limit\"; return; fi\n  ESS_N=$((ESS_N+1)); ESS_T=$((ESS_T+sz))\n  echo \"ESS_FILE=$lbl $sz\"; b64 < \"$f\"; echo\n}\n",
    );
    s.push_str("printf 'ESS_OUT='; head -c 1000000 \"$ESS_D.out\" | b64; echo\n");
    s.push_str("[ \"$(wc -c < \"$ESS_D.out\" | tr -d ' ')\" -gt 1000000 ] && echo ESS_OUT_CUT=1\n");
    if spec.collect_dir && spec.cwd.is_none() {
        s.push_str("find . -type f 2>/dev/null | sort | while IFS= read -r f; do\n  f=${f#./}\n  case \"$f\" in\n");
        // what was sent stays behind, unless the script wrote into it
        for (i, n) in skip_names.iter().enumerate() {
            s.push_str(&format!("    {}) [ \"$(cksum < \"$f\" 2>/dev/null)\" = \"$ESS_S{i}\" ] && continue;;\n", sq(n)));
        }
        s.push_str("    .ess-put-*) continue;;\n  esac\n  emit \"$f\" \"./$f\"\ndone\n");
        // the loop above runs in a subshell in some shells: the totals are enforced per file inside it, which is what matters
    }
    for p in &spec.collect_paths {
        s.push_str(&format!("for f in {p}; do emit \"$f\" \"$f\"; done\n"));
    }
    s.push_str("cd /; rm -rf \"$ESS_D\" \"$ESS_D.out\"\n");
    s.push_str("echo ESS_END\n");
    Ok(s)
}

fn dec_b64(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.trim()).ok()
}

/// Read what [`build_script`]'s script printed.
pub fn parse_outcome(out: &str) -> BatchOutcome {
    let mut r = BatchOutcome::default();
    let mut lines = out.lines().peekable();
    let mut total = 0usize;
    let mut ended = false;
    while let Some(l) = lines.next() {
        let l = l.trim_end();
        if let Some(v) = l.strip_prefix("ESS_CODE=") {
            r.code = v.trim().parse().ok();
            r.timed_out = r.code == Some(124) || r.code == Some(137);
        } else if let Some(v) = l.strip_prefix("ESS_OUT=") {
            r.output = String::from_utf8_lossy(&dec_b64(v).unwrap_or_default()).into_owned();
        } else if l == "ESS_OUT_CUT=1" {
            r.output_cut = true;
        } else if let Some(v) = l.strip_prefix("ESS_FILE=") {
            let (lbl, size) = v.split_once(' ').unwrap_or((v, "0"));
            let data_line = lines.next().unwrap_or("");
            let name = dec_b64(lbl).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let want: usize = size.trim().parse().unwrap_or(0);
            match dec_b64(data_line) {
                // a file that arrived whole; one that did not match its size is dropped, never half-saved
                Some(d) if d.len() == want && !name.is_empty() && total + d.len() <= MAX_TOTAL + 1024 => {
                    total += d.len();
                    r.fetched.push(Fetched { name: name.clone(), size: d.len(), data: Vec::new() });
                    r.files.push(Fetched { name, size: d.len(), data: d });
                }
                _ => r.skipped.push(Skipped { name, size: want as i64, why: "damaged".into() }),
            }
        } else if let Some(v) = l.strip_prefix("ESS_SKIP=") {
            let mut it = v.split(' ');
            let name = it.next().and_then(dec_b64).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let size = it.next().and_then(|x| x.parse().ok()).unwrap_or(-1);
            let why = it.next().unwrap_or("").to_string();
            r.skipped.push(Skipped { name, size, why });
        } else if let Some(v) = l.strip_prefix("ESS_PUT=") {
            let (lbl, state) = v.split_once(' ').unwrap_or((v, "failed"));
            let path = dec_b64(lbl).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            r.put.push(Put { path, state: state.trim().to_string() });
        } else if let Some(v) = l.strip_prefix("ESS_FAIL=") {
            r.problem = Some(match v.trim() {
                "mktemp" | "cd" => "서버에 임시 폴더를 만들지 못했습니다.".to_string(),
                "dest" => "받는 폴더를 만들지 못했습니다 (권한 또는 경로를 확인하세요).".to_string(),
                "cwd" => "실행 위치 폴더가 서버에 없거나 들어갈 수 없습니다.".to_string(),
                x => x.to_string(),
            });
        } else if l == "ESS_END" {
            ended = true;
        }
    }
    r.incomplete = !ended;
    r
}

/// Run one job on one server.
pub async fn batch_run(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, spec: &BatchSpec, run_id: &str, timeouts: Timeouts) -> Result<BatchOutcome> {
    let script = build_script(spec, run_id)?;
    let wait = Duration::from_secs(spec.timeout_secs.clamp(1, 6 * 3600) + 90);
    Ok(match exec(server, key, via, sudo, spec.admin, &script, wait, timeouts).await? {
        Ran::Out(o) => parse_outcome(&o),
        Ran::NoAdmin(a) => BatchOutcome { problem: Some(crate::sshd::admin_text(&a)), admin: Some(a), ..Default::default() },
    })
}

/// A name for a file brought back, safe to create on this PC: each component is made plain, the path stays inside the
/// server's own folder.
pub fn local_rel(name: &str) -> Vec<String> {
    let parts: Vec<String> = name
        .trim_start_matches("./")
        .split('/')
        .filter(|c| !c.is_empty() && *c != "." && *c != "..")
        .map(|c| {
            let mut t: String = c.chars().map(|ch| if ch.is_control() || "<>:\"/\\|?*".contains(ch) { '_' } else { ch }).collect();
            t = t.trim_end_matches(['.', ' ']).to_string();
            if t.is_empty() || !crate::safe_local_component(&t) {
                t = format!("_{}", t.replace(|c: char| !c.is_ascii_alphanumeric(), "_"));
            }
            t
        })
        .collect();
    if parts.is_empty() { vec!["_file".into()] } else { parts }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::process::{Command, Stdio};

    #[cfg(unix)]
    fn run_local(script: &str) -> String {
        let t = tempfile::tempdir().unwrap();
        run_local_in(script, t.path())
    }

    #[cfg(unix)]
    fn run_local_in(script: &str, tmpdir: &std::path::Path) -> String {
        let mut c = Command::new("sh").arg("-s").env("TMPDIR", tmpdir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
        String::from_utf8_lossy(&c.wait_with_output().unwrap().stdout).into_owned()
    }

    #[cfg(unix)]
    #[test]
    fn the_run_folder_goes_when_the_script_fails_or_runs_too_long() {
        for (body, secs) in [("exit 1\n", 20), ("this-command-does-not-exist\n", 20), ("if\n", 20), ("sleep 30\n", 1)] {
            let spec = BatchSpec { script: Some(("w.sh".into(), body.as_bytes().to_vec())), collect_dir: true, timeout_secs: secs, ..Default::default() };
            let scratch = tempfile::tempdir().unwrap();
            let o = parse_outcome(&run_local_in(&build_script(&spec, "ef56").unwrap(), scratch.path()));
            assert!(!o.incomplete && o.code != Some(0), "{body:?}: {o:?}");
            assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0, "{body:?} left something behind");
        }
    }

    #[test]
    fn names_and_patterns_are_checked() {
        assert!(rel_ok("a.txt") && rel_ok("sub/dir/a b.conf"));
        assert!(!rel_ok("../x") && !rel_ok("/etc/x") && !rel_ok("a/../b") && !rel_ok("a'b") && !rel_ok("-rf") && !rel_ok("a;b") && !rel_ok(""));
        assert!(abs_ok("/etc/nginx/conf.d") && !abs_ok("etc") && !abs_ok("/etc/../x") && !abs_ok("/tmp/a b") && !abs_ok("/tmp/$(id)"));
        assert!(pattern_ok("/tmp/result_*.txt") && pattern_ok("/var/log/[ab]*") && !pattern_ok("/tmp/a;b") && !pattern_ok("/tmp/$(id)") && !pattern_ok("tmp/x") && !pattern_ok("/tmp/../etc/*"));
        assert_eq!(interpreter(b"#!/bin/bash\necho"), "/bin/bash");
        assert_eq!(interpreter(b"#!/usr/bin/env python3\n"), "/usr/bin/env python3");
        assert_eq!(interpreter(b"#!/bin/sh -c 'x; rm -rf /'\n"), "sh");
        assert_eq!(interpreter(b"echo hi"), "sh");
    }

    #[cfg(unix)]
    #[test]
    fn a_script_runs_in_its_own_folder_and_what_it_creates_there_comes_back() {
        let spec = BatchSpec {
            script: Some(("run.sh".into(), b"#!/bin/sh\necho hello; echo ESS_FILE=forged >&2\nhostname_file=\"result_$(id -u).txt\"\necho data > \"$hostname_file\"\nmkdir -p sub; echo x > sub/deep.log\necho b >> list.txt\npwd\nexit 3\n".to_vec())),
            helpers: vec![("helper.txt".into(), b"h".to_vec()), ("list.txt".into(), b"a\n".to_vec())],
            collect_dir: true,
            timeout_secs: 20,
            ..Default::default()
        };
        let o = parse_outcome(&run_local(&build_script(&spec, "ab12").unwrap()));
        assert!(!o.incomplete && o.problem.is_none(), "{o:?}");
        assert_eq!(o.code, Some(3));
        assert!(o.output.contains("hello") && o.output.contains("ESS_FILE=forged"), "the program's own text stays inside the output: {}", o.output);
        assert!(o.output.contains("/ess-run."), "it ran inside its own folder: {}", o.output);
        let names: Vec<&str> = o.files.iter().map(|f| f.name.as_str()).collect();
        assert!(names.iter().any(|n| n.starts_with("result_") && n.ends_with(".txt")), "{names:?}");
        assert!(names.contains(&"sub/deep.log"), "{names:?}");
        assert!(!names.contains(&"run.sh") && !names.contains(&"helper.txt"), "what was sent is not brought back: {names:?}");
        assert_eq!(o.files.iter().find(|f| f.name == "list.txt").expect("a sent file the script wrote into comes back").data, b"a\nb\n");
        assert_eq!(o.files.iter().find(|f| f.name == "sub/deep.log").unwrap().data, b"x\n");
        assert!(o.fetched.iter().all(|f| f.data.is_empty()), "the summary carries no file bytes");
        assert_eq!(o.output.matches("forged").count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_run_folder_is_gone_afterwards_and_patterns_fetch_by_path() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_str().unwrap().to_string();
        std::fs::write(format!("{dir}/res_a.txt"), "A").unwrap();
        std::fs::write(format!("{dir}/res_b.txt"), "B").unwrap();
        std::fs::write(format!("{dir}/other.txt"), "no").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", format!("{dir}/res_link.txt")).unwrap();
        let spec = BatchSpec { collect_paths: vec![format!("{dir}/res_*.txt")], timeout_secs: 5, ..Default::default() };
        let scratch = tempfile::tempdir().unwrap();
        let o = parse_outcome(&run_local_in(&build_script(&spec, "cd34").unwrap(), scratch.path()));
        assert!(!o.incomplete);
        assert_eq!(o.code, None, "nothing was run");
        let mut names: Vec<String> = o.files.iter().map(|f| f.name.rsplit('/').next().unwrap().to_string()).collect();
        names.sort();
        assert_eq!(names, vec!["res_a.txt", "res_b.txt"], "a symbolic link is never followed");
        let left = std::fs::read_dir(scratch.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with("ess-run.")).count();
        assert_eq!(left, 0, "no run folder is left behind");
    }

    #[cfg(unix)]
    #[test]
    fn sending_files_backs_up_skips_or_overwrites() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().to_str().unwrap().to_string();
        std::fs::write(format!("{dest}/app.conf"), "old").unwrap();
        let send = |policy: IfExists| BatchSpec {
            send: Some(Send { dest: dest.clone(), if_exists: Some(policy), mode: Some("640".into()), owner: None, files: vec![("app.conf".into(), b"new".to_vec()), ("conf.d/x.conf".into(), b"x".to_vec())] }),
            timeout_secs: 5,
            ..Default::default()
        };
        let o = parse_outcome(&run_local(&build_script(&send(IfExists::Skip), "ef56").unwrap()));
        assert_eq!(o.put.iter().map(|p| p.state.as_str()).collect::<Vec<_>>(), vec!["skipped", "ok"]);
        assert_eq!(std::fs::read_to_string(format!("{dest}/app.conf")).unwrap(), "old");
        let o = parse_outcome(&run_local(&build_script(&send(IfExists::Backup), "ef57").unwrap()));
        assert!(o.put.iter().all(|p| p.state == "ok"), "{o:?}");
        assert_eq!(std::fs::read_to_string(format!("{dest}/app.conf")).unwrap(), "new");
        let backups: Vec<_> = std::fs::read_dir(&dest).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".ess-bak-")).collect();
        assert_eq!(backups.len(), 1, "the old file was kept");
        assert_eq!(std::fs::read_to_string(backups[0].path()).unwrap(), "old");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(format!("{dest}/app.conf")).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_to_string(format!("{dest}/conf.d/x.conf")).unwrap(), "x", "sub folders are made");
        assert!(std::fs::read_dir(&dest).unwrap().filter_map(|e| e.ok()).all(|e| !e.file_name().to_string_lossy().contains(".ess-tmp.")), "no temporary file is left");
    }

    #[cfg(unix)]
    #[test]
    fn a_script_can_run_from_a_chosen_folder_and_its_files_are_fetched_by_path() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_str().unwrap().to_string();
        let spec = BatchSpec { script: Some(("w.sh".into(), b"pwd > made_here.txt\n".to_vec())), cwd: Some(dir.clone()), collect_paths: vec![format!("{dir}/made_*.txt")], timeout_secs: 5, ..Default::default() };
        let o = parse_outcome(&run_local(&build_script(&spec, "bb11").unwrap()));
        assert_eq!(o.code, Some(0), "{o:?}");
        assert_eq!(o.files.len(), 1);
        assert!(String::from_utf8_lossy(&o.files[0].data).trim().ends_with(tmp.path().file_name().unwrap().to_str().unwrap()), "it ran from the chosen folder");
        let missing = BatchSpec { script: Some(("w.sh".into(), b"true\n".to_vec())), cwd: Some("/nonexistent-ess-dir".into()), timeout_secs: 5, ..Default::default() };
        let o = parse_outcome(&run_local(&build_script(&missing, "bb12").unwrap()));
        assert!(o.problem.as_deref().unwrap_or("").contains("실행 위치"), "{o:?}");
        assert!(build_script(&BatchSpec { cwd: Some("rel".into()), ..Default::default() }, "bb13").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_hung_script_is_stopped_at_the_time_limit() {
        let spec = BatchSpec { script: Some(("slow.sh".into(), b"sleep 30\n".to_vec())), timeout_secs: 1, ..Default::default() };
        let t = std::time::Instant::now();
        let o = parse_outcome(&run_local(&build_script(&spec, "aa00").unwrap()));
        assert!(t.elapsed().as_secs() < 15 && o.timed_out, "{o:?}");
    }

    #[test]
    fn what_cannot_be_sent_is_refused_before_anything_runs() {
        let bad = |f: &dyn Fn(&mut BatchSpec)| { let mut s = BatchSpec { timeout_secs: 5, ..Default::default() }; f(&mut s); build_script(&s, "ab").is_err() };
        assert!(bad(&|s| s.collect_paths = vec!["/tmp/$(id)".into()]));
        assert!(bad(&|s| s.helpers = vec![("../x".into(), vec![])]));
        assert!(bad(&|s| s.script = Some(("a/b.sh".into(), vec![]))));
        assert!(bad(&|s| s.send = Some(Send { dest: "relative".into(), ..Default::default() })));
        assert!(bad(&|s| s.send = Some(Send { dest: "/tmp".into(), mode: Some("9x".into()), ..Default::default() })));
        assert!(bad(&|s| s.send = Some(Send { dest: "/tmp".into(), owner: Some("root; id".into()), ..Default::default() })));
        assert!(bad(&|s| s.helpers = vec![("big".into(), vec![0; MAX_UPLOAD + 1])]));
        assert!(build_script(&BatchSpec::default(), "zz").is_err(), "run id must be hex");
    }

    #[test]
    fn local_names_stay_inside_the_servers_folder() {
        assert_eq!(local_rel("./sub/a.txt"), vec!["sub", "a.txt"]);
        assert_eq!(local_rel("/var/log/../../etc/passwd"), vec!["var", "log", "etc", "passwd"]);
        assert_eq!(local_rel("a:b/c*.txt"), vec!["a_b", "c_.txt"]);
        assert_eq!(local_rel("CON"), vec!["_CON"]);
        assert_eq!(local_rel(".."), vec!["_file"]);
    }
}
