//! 📜 일괄 작업: run a command or a script on a server, send files to it, or fetch files from it.
//!
//! Everything travels over one ordinary SSH command per server (no SFTP): the files to send are written by the script
//! itself from base64 text, and the files to fetch are printed back as base64 after our own marker lines. What the
//! script itself prints never touches the framing: it goes to a file first and comes back as one base64 line, so a
//! program that prints `ESS_FILE=...` cannot forge a result.
//!
//! A run happens in a fresh private folder on the server (`mktemp -d`, mode 700). The script is started from inside it,
//! so what it creates "here" is collected from there, and the whole folder is deleted at the end.

use crate::executor::{run, run_into, upload, Sink};
use crate::sshd::{classify_sudo_error, root_command, Admin, ROOT_OUT};
use crate::conn::connect;
use crate::Timeouts;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where the content of a file to send comes from.
#[derive(Debug, Clone)]
pub enum Source {
    /// Held in memory and written inside the script itself (small things, tests).
    Bytes(Vec<u8>),
    /// A file of this computer, read while it is sent, so its size does not matter. `size` and `sha256` are what it was
    /// when it was chosen: the server checks that the same arrived.
    Local { path: PathBuf, size: u64, sha256: String },
}

impl From<Vec<u8>> for Source {
    fn from(data: Vec<u8>) -> Source {
        Source::Bytes(data)
    }
}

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
    pub files: Vec<(String, Source)>,
}

#[derive(Debug, Clone, Default)]
pub struct BatchSpec {
    /// A command or a script: the text and a file name for it (only used as its name on the server).
    pub script: Option<(String, Vec<u8>)>,
    /// Helper files that go next to the script.
    pub helpers: Vec<(String, Source)>,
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
    pub size: u64,
    /// Written to this computer.
    pub saved: bool,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Skipped {
    pub name: String,
    pub size: i64,
    /// `unreadable`, or `damaged` (it did not arrive whole).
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
#[cfg(test)]
fn build_script(spec: &BatchSpec, run_id: &str) -> Result<String> {
    script_for(spec, run_id, None)
}

/// The files of this computer that have to be on the server before the script runs, in the order it names them.
fn local_files(spec: &BatchSpec) -> Vec<&Path> {
    let send = spec.send.iter().flat_map(|s| s.files.iter());
    spec.helpers.iter().chain(send).filter_map(|(_, f)| match f {
        Source::Local { path, .. } => Some(path.as_path()),
        Source::Bytes(_) => None,
    })
    .collect()
}

/// `staged`: the folder on the server that holds the [`local_files`], named `0`, `1`, …
fn script_for(spec: &BatchSpec, run_id: &str, staged: Option<&str>) -> Result<String> {
    if run_id.is_empty() || !run_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Invalid("bad run id".into()));
    }
    let locals = local_files(spec).len();
    if locals > 0 && staged.is_none() {
        return Err(Error::Invalid("the files have to be uploaded first".into()));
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
    // file contents go in lines, so this computer can write them down as they arrive
    s.push_str("b64w() { if command -v base64 >/dev/null 2>&1; then base64; else openssl base64; fi; }\n");
    s.push_str("dec() { if command -v base64 >/dev/null 2>&1; then base64 -d; else openssl base64 -d -A; fi; }\n");
    // uploaded files may be large: /var/tmp is on disk where /tmp is often memory
    let place = if locals > 0 { "$(mktemp -d /var/tmp/ess-run.XXXXXX 2>/dev/null || mktemp -d \"${TMPDIR:-/tmp}/ess-run.XXXXXX\")" } else { "$(mktemp -d \"${TMPDIR:-/tmp}/ess-run.XXXXXX\")" };
    s.push_str(&format!("ESS_D={place} || {{ echo ESS_FAIL=mktemp; echo ESS_END; exit 0; }}\n"));
    s.push_str("chmod 700 \"$ESS_D\"; cd \"$ESS_D\" || { echo ESS_FAIL=cd; echo ESS_END; exit 0; }\n");
    if let Some(dir) = staged.filter(|_| locals > 0) {
        s.push_str(&format!("ESS_UP={}\n", sq(dir)));
        // copy an uploaded file in (the copy is root's own) and make sure it is what left this computer
        s.push_str("sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum < \"$1\"; elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r < \"$1\"; fi | cut -d' ' -f1; }\n");
        s.push_str("take() { if cp \"$ESS_UP/$2\" \"$1\" 2>/dev/null; then rm -f \"$ESS_UP/$2\"; if [ \"$(wc -c < \"$1\" | tr -d ' ')\" = \"$3\" ]; then ESS_H=$(sum \"$1\"); [ -z \"$ESS_H\" ] || [ \"$ESS_H\" = \"$4\" ] && return 0; fi; fi; echo ESS_FAIL=upload; echo ESS_END; cd /; rm -rf \"$ESS_D\"; exit 0; }\n");
    }
    // write a file: path relative to the current folder
    let write = |s: &mut String, name: &str, data: &[u8]| {
        if let Some((dir, _)) = name.rsplit_once('/') {
            s.push_str(&format!("mkdir -p {}\n", sq(dir)));
        }
        s.push_str(&format!("dec > {} <<'{end}'\n{}\n{end}\n", sq(name), wrap76(data)));
    };
    let mut next = 0usize;
    let mut place_file = |s: &mut String, name: &str, source: &Source| match source {
        Source::Bytes(data) => write(s, name, data),
        Source::Local { size, sha256, .. } => {
            if let Some((dir, _)) = name.rsplit_once('/') {
                s.push_str(&format!("mkdir -p {}\n", sq(dir)));
            }
            s.push_str(&format!("take {} {next} {size} {}\n", sq(name), sq(sha256)));
            next += 1;
        }
    };
    let mut skip_names: Vec<String> = Vec::new();
    if let Some((name, body)) = &spec.script {
        write(&mut s, name, body);
        skip_names.push(name.clone());
    }
    for (n, d) in &spec.helpers {
        place_file(&mut s, n, d);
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
            place_file(&mut s, &stage, d);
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
            "if timeout -k 5 1 true >/dev/null 2>&1; then TO=\"timeout -k 5 {secs}\"; elif timeout 1 true >/dev/null 2>&1; then TO=\"timeout {secs}\"; elif timeout -t 1 true >/dev/null 2>&1; then TO=\"timeout -t {secs}\"; else TO=; fi\nESS_T0=$(date +%s)\n$TO {interp} {path} </dev/null >\"$ESS_D.out\" 2>&1\nESS_RC=$?\n"
        ));
        // busybox's timeout reports the signal it sent (143) where GNU's reports 124: the clock tells them apart
        s.push_str(&format!("[ \"$ESS_RC\" = 143 ] && [ $(($(date +%s) - ESS_T0)) -ge {secs} ] && ESS_RC=124\ncd \"$ESS_D\"\n"));
        s.push_str("echo \"ESS_CODE=$ESS_RC\"\n");
    } else {
        s.push_str(": > \"$ESS_D.out\"\n");
    }
    // ---- what the run (or the request) left
    s.push_str(
        "emit() { f=\"$2\"; lbl=$(printf '%s' \"$1\" | b64)\n  if [ ! -f \"$f\" ] || [ -L \"$f\" ]; then return; fi\n  if [ ! -r \"$f\" ]; then echo \"ESS_SKIP=$lbl -1 unreadable\"; return; fi\n  sz=$(wc -c < \"$f\" | tr -d ' ')\n  echo \"ESS_FILE=$lbl $sz\"; b64w < \"$f\"; echo; echo ESS_FILE_END\n}\n",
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

/// One file that is arriving.
struct Incoming {
    name: String,
    want: u64,
    got: u64,
    /// Where it is written while it arrives, and where it goes once it is whole.
    to: Option<(std::fs::File, PathBuf, PathBuf)>,
    broken: bool,
}

/// Reads what [`build_script`]'s script prints, as it arrives. File contents are written under `save` right away;
/// nothing of them stays in memory.
struct Reader {
    save: Option<PathBuf>,
    /// The script runs through `sudo`: what comes before its marker is sudo's own talk.
    admin: bool,
    root_seen: bool,
    before: String,
    rc: Option<i32>,
    marked: bool,
    line: Vec<u8>,
    incoming: Option<Incoming>,
    taken: HashSet<String>,
    parts: usize,
    ended: bool,
    out: BatchOutcome,
}

/// No line of ours is longer (the longest is the program's output, about 1.4 MB as base64).
const MAX_LINE: usize = 4 * 1024 * 1024;

impl Reader {
    fn new(save: Option<&Path>, admin: bool) -> Reader {
        Reader { save: save.map(Path::to_path_buf), admin, root_seen: false, before: String::new(), rc: None, marked: false, line: Vec::new(), incoming: None, taken: HashSet::new(), parts: 0, ended: false, out: BatchOutcome::default() }
    }

    fn take_line(&mut self) {
        let raw = std::mem::take(&mut self.line);
        let text = String::from_utf8_lossy(&raw);
        let l = text.trim_end();
        if self.admin && !self.root_seen {
            if l == ROOT_OUT {
                self.root_seen = true;
            } else {
                if let Some(v) = l.strip_prefix("ESS_RC=") {
                    self.rc = v.trim().parse().ok();
                } else if self.before.len() < 4000 {
                    self.before.push_str(l);
                    self.before.push('\n');
                }
            }
            return;
        }
        if self.incoming.is_some() {
            if l == "ESS_FILE_END" {
                self.finish_file();
            } else if !l.is_empty() {
                self.file_line(l);
            }
            return;
        }
        if let Some(v) = l.strip_prefix("ESS_RC=") {
            self.rc = v.trim().parse().ok();
            return;
        }
        self.marked |= l.starts_with("ESS_");
        let r = &mut self.out;
        if let Some(v) = l.strip_prefix("ESS_CODE=") {
            r.code = v.trim().parse().ok();
            r.timed_out = r.code == Some(124) || r.code == Some(137);
        } else if let Some(v) = l.strip_prefix("ESS_OUT=") {
            r.output = String::from_utf8_lossy(&dec_b64(v).unwrap_or_default()).into_owned();
        } else if l == "ESS_OUT_CUT=1" {
            r.output_cut = true;
        } else if let Some(v) = l.strip_prefix("ESS_FILE=") {
            let (lbl, size) = v.split_once(' ').unwrap_or((v, "0"));
            let name = dec_b64(lbl).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let to = self.create(&name);
            self.incoming = Some(Incoming { broken: name.is_empty(), name, want: size.trim().parse().unwrap_or(0), got: 0, to });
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
                "upload" => "올린 파일이 원본과 다릅니다. 서버의 디스크 공간을 확인하고, 파일을 다시 골라 보세요.".to_string(),
                x => x.to_string(),
            });
        } else if l == "ESS_END" {
            self.ended = true;
        }
    }

    /// Open the file that is about to arrive (under a temporary name).
    fn create(&mut self, name: &str) -> Option<(std::fs::File, PathBuf, PathBuf)> {
        let base = self.save.as_ref()?;
        let mut parts = local_rel(name);
        let last = parts.pop().unwrap_or_else(|| "_file".into());
        let dir = parts.iter().fold(base.clone(), |d, p| d.join(p));
        std::fs::create_dir_all(&dir).ok()?;
        let mut to = dir.join(&last);
        let mut i = 2;
        while !self.taken.insert(to.to_string_lossy().to_lowercase()) {
            to = dir.join(format!("{i}-{last}"));
            i += 1;
        }
        self.parts += 1;
        let part = dir.join(format!(".ess-part-{}", self.parts));
        Some((std::fs::File::create(&part).ok()?, part, to))
    }

    fn file_line(&mut self, l: &str) {
        let Some(f) = self.incoming.as_mut() else { return };
        let Some(bytes) = dec_b64(l) else {
            f.broken = true;
            return;
        };
        f.got += bytes.len() as u64;
        // writing fails (disk full): keep reading, the file is reported as not saved
        if f.to.as_mut().is_some_and(|(file, _, _)| file.write_all(&bytes).is_err()) {
            if let Some((_, part, _)) = f.to.take() {
                let _ = std::fs::remove_file(part);
            }
        }
    }

    fn finish_file(&mut self) {
        let Some(f) = self.incoming.take() else { return };
        // a log that grew while it was read is fine; one that lost bytes on the way is never kept
        let whole = !f.broken && f.got >= f.want;
        let mut saved = false;
        if let Some((file, part, to)) = f.to {
            drop(file);
            saved = whole && std::fs::rename(&part, &to).is_ok();
            if !saved {
                let _ = std::fs::remove_file(part);
            }
        }
        if whole {
            self.out.fetched.push(Fetched { name: f.name, size: f.got, saved });
        } else {
            self.out.skipped.push(Skipped { name: f.name, size: f.want as i64, why: "damaged".into() });
        }
    }

    fn finish(mut self, gave_password: bool) -> BatchOutcome {
        if !self.line.is_empty() {
            self.take_line();
        }
        // a file that stopped half way
        if let Some(f) = self.incoming.take() {
            if let Some((file, part, _)) = f.to {
                drop(file);
                let _ = std::fs::remove_file(part);
            }
            self.out.skipped.push(Skipped { name: f.name, size: f.want as i64, why: "damaged".into() });
        }
        if self.admin && self.rc != Some(0) && !self.marked {
            let a = classify_sudo_error(&self.before, gave_password);
            return BatchOutcome { problem: Some(crate::sshd::admin_text(&a)), admin: Some(a), ..Default::default() };
        }
        self.out.incomplete = !self.ended;
        self.out
    }
}

impl Sink for Reader {
    fn data(&mut self, mut data: &[u8]) {
        while let Some(at) = data.iter().position(|b| *b == b'\n') {
            if self.line.len() + at <= MAX_LINE {
                self.line.extend_from_slice(&data[..at]);
            }
            self.take_line();
            data = &data[at + 1..];
        }
        if self.line.len() + data.len() <= MAX_LINE {
            self.line.extend_from_slice(data);
        }
    }

    fn restart(&mut self) {
        *self = Reader::new(self.save.as_deref(), self.admin);
    }
}

/// Read a whole answer at once. Fetched files are written under `save`.
#[cfg(test)]
fn parse_outcome(out: &str, save: Option<&Path>) -> BatchOutcome {
    let mut r = Reader::new(save, false);
    r.data(out.as_bytes());
    r.finish(false)
}

/// Run one job on one server. Fetched files are written under `save` (the folder for this server).
#[allow(clippy::too_many_arguments)]
pub async fn batch_run(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, spec: &BatchSpec, run_id: &str, save: Option<&Path>, timeouts: Timeouts) -> Result<BatchOutcome> {
    let locals = local_files(spec);
    // refuse what cannot be done before anything is sent
    script_for(spec, run_id, Some("/var/tmp/ess-up.check"))?;
    // the longest silence: the script's own time limit and a margin, and time to copy and check large uploads on the
    // server, which says nothing while it does
    let sending: u64 = spec.helpers.iter().chain(spec.send.iter().flat_map(|s| s.files.iter())).map(|(_, f)| match f {
        Source::Local { size, .. } => *size,
        Source::Bytes(d) => d.len() as u64,
    })
    .sum();
    let idle = Duration::from_secs(spec.timeout_secs.clamp(1, 6 * 3600) + 90 + sending / 5_000_000);
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let mut staged: Option<String> = None;
    let r: Result<BatchOutcome> = async {
        // before anything is uploaded: can this account become root at all?
        let password = match spec.admin {
            false => None,
            true => match crate::sudo::gate(&h, sudo, timeouts.command).await {
                crate::sudo::Gate::Run(p) => p,
                crate::sudo::Gate::Blocked(a) => return Ok(BatchOutcome { problem: Some(crate::sshd::admin_text(&a)), admin: Some(a), ..Default::default() }),
            },
        };
        if !locals.is_empty() {
            // the files are uploaded by the login account itself, next to each other in a private folder
            let made = run(&h, "sh -s", b"umask 077; d=$(mktemp -d /var/tmp/ess-up.XXXXXX 2>/dev/null || mktemp -d \"${TMPDIR:-/tmp}/ess-up.XXXXXX\") && echo \"ESS_UP=$d\"\n", timeouts.command).await?;
            let dir = made.stdout.lines().find_map(|l| l.strip_prefix("ESS_UP=")).map(str::trim).filter(|d| plain_path(d));
            let dir = dir.ok_or_else(|| Error::Remote("서버에 올릴 임시 폴더를 만들지 못했습니다.".into()))?.to_string();
            staged = Some(dir.clone());
            for (i, file) in locals.iter().enumerate() {
                upload(&h, &format!("sh -c 'cat > {dir}/{i}'"), file, idle).await?;
            }
        }
        let script = crate::cwd::lf(&script_for(spec, run_id, staged.as_deref())?);
        let mut reader = Reader::new(save, spec.admin);
        let gave = if spec.admin {
            let (command, stdin) = root_command(&script, password.as_ref().map(|p| p.as_str()));
            run_into(&h, &command, &stdin, idle, &mut reader).await?;
            !stdin.is_empty()
        } else {
            run_into(&h, "sh -s", script.as_bytes(), idle, &mut reader).await?;
            false
        };
        Ok(reader.finish(gave))
    }
    .await;
    // however it went: what was uploaded does not stay
    if let Some(dir) = &staged {
        let _ = run(&h, "sh -s", format!("rm -rf {}\n", sq(dir)).as_bytes(), timeouts.command).await;
    }
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

/// A folder name that can go into a command line as it is.
fn plain_path(p: &str) -> bool {
    p.starts_with('/') && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'))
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
            let o = parse_outcome(&run_local_in(&build_script(&spec, "ef56").unwrap(), scratch.path()), None);
            assert!(!o.incomplete && o.code != Some(0), "{body:?}: {o:?}");
            assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0, "{body:?} left something behind");
        }
    }

    #[test]
    fn a_fetched_file_of_any_size_is_written_as_it_arrives_and_a_broken_one_is_not_kept() {
        let body: Vec<u8> = (0..12_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        let lbl = |n: &str| B64.encode(n);
        let answer = |name: &str, said: usize, data: &[u8], end: bool| format!("ESS_FILE={} {said}\n{}\n{}", lbl(name), wrap76(data), if end { "\nESS_FILE_END\n" } else { "\n" });
        let text = format!(
            "{}{}{}{}ESS_END\n",
            answer("big.bin", body.len(), &body, true),
            answer("short.bin", 10, b"abc", true),
            answer("grown.log", 2, b"a longer log", true),
            answer("cut.bin", 100, b"abc", false),
        );
        let got = tempfile::tempdir().unwrap();
        let mut r = Reader::new(Some(got.path()), false);
        // in pieces that do not respect line ends, as a network delivers them
        for piece in text.as_bytes().chunks(4093) {
            r.data(piece);
        }
        let o = r.finish(false);
        assert_eq!(std::fs::read(got.path().join("big.bin")).unwrap(), body);
        assert_eq!(std::fs::read(got.path().join("grown.log")).unwrap(), b"a longer log", "a log that grew while being read is kept");
        assert_eq!(o.fetched.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["big.bin", "grown.log"]);
        assert!(o.skipped.iter().any(|s| s.name == "short.bin" && s.why == "damaged"));
        let mut left: Vec<String> = std::fs::read_dir(got.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, vec!["big.bin", "grown.log"], "nothing half arrived stays");
    }

    #[test]
    fn what_sudo_says_before_the_script_starts_is_not_read_as_an_answer() {
        let mut r = Reader::new(None, true);
        r.data(b"sudo: a password is required\nESS_RC=1\n");
        let o = r.finish(false);
        assert_eq!(o.admin, Some(Admin::NeedPassword), "{o:?}");
        let mut r = Reader::new(None, true);
        r.data(format!("lecture\nESS_FAIL=dest\n\n{ROOT_OUT}\nESS_CODE=0\nESS_END\nESS_RC=0\n").as_bytes());
        let o = r.finish(true);
        assert!(o.problem.is_none() && !o.incomplete && o.code == Some(0), "{o:?}");
    }

    #[cfg(unix)]
    #[test]
    fn an_uploaded_file_is_taken_over_only_if_it_is_what_left_this_computer() {
        use sha2::{Digest, Sha256};
        let data = b"some file\n".to_vec();
        let sum: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        let dest = tempfile::tempdir().unwrap();
        for (arrived, ok) in [(data.clone(), true), (b"some fila\n".to_vec(), false), (b"some".to_vec(), false)] {
            let up = tempfile::tempdir().unwrap();
            std::fs::write(up.path().join("0"), &arrived).unwrap();
            let file = Source::Local { path: "/unused".into(), size: data.len() as u64, sha256: sum.clone() };
            let spec = BatchSpec { send: Some(Send { dest: dest.path().to_str().unwrap().into(), if_exists: Some(IfExists::Overwrite), files: vec![("f.txt".into(), file)], ..Default::default() }), timeout_secs: 5, ..Default::default() };
            let o = parse_outcome(&run_local(&script_for(&spec, "ab", Some(up.path().to_str().unwrap())).unwrap()), None);
            assert_eq!(o.problem.is_none() && o.put.iter().all(|p| p.state == "ok") && o.put.len() == 1, ok, "{o:?}");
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
            helpers: vec![("helper.txt".into(), b"h".to_vec().into()), ("list.txt".into(), b"a\n".to_vec().into())],
            collect_dir: true,
            timeout_secs: 20,
            ..Default::default()
        };
        let got = tempfile::tempdir().unwrap();
        let o = parse_outcome(&run_local(&build_script(&spec, "ab12").unwrap()), Some(got.path()));
        assert!(!o.incomplete && o.problem.is_none(), "{o:?}");
        assert_eq!(o.code, Some(3));
        assert!(o.output.contains("hello") && o.output.contains("ESS_FILE=forged"), "the program's own text stays inside the output: {}", o.output);
        assert!(o.output.contains("/ess-run."), "it ran inside its own folder: {}", o.output);
        let names: Vec<&str> = o.fetched.iter().map(|f| f.name.as_str()).collect();
        assert!(names.iter().any(|n| n.starts_with("result_") && n.ends_with(".txt")), "{names:?}");
        assert!(names.contains(&"sub/deep.log"), "{names:?}");
        assert!(!names.contains(&"run.sh") && !names.contains(&"helper.txt"), "what was sent is not brought back: {names:?}");
        assert_eq!(std::fs::read(got.path().join("list.txt")).expect("a sent file the script wrote into comes back"), b"a\nb\n");
        assert_eq!(std::fs::read(got.path().join("sub").join("deep.log")).unwrap(), b"x\n");
        assert!(o.fetched.iter().all(|f| f.saved), "{:?}", o.fetched);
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
        let o = parse_outcome(&run_local_in(&build_script(&spec, "cd34").unwrap(), scratch.path()), None);
        assert!(!o.incomplete);
        assert_eq!(o.code, None, "nothing was run");
        let mut names: Vec<String> = o.fetched.iter().map(|f| f.name.rsplit('/').next().unwrap().to_string()).collect();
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
            send: Some(Send { dest: dest.clone(), if_exists: Some(policy), mode: Some("640".into()), owner: None, files: vec![("app.conf".into(), b"new".to_vec().into()), ("conf.d/x.conf".into(), b"x".to_vec().into())] }),
            timeout_secs: 5,
            ..Default::default()
        };
        let o = parse_outcome(&run_local(&build_script(&send(IfExists::Skip), "ef56").unwrap()), None);
        assert_eq!(o.put.iter().map(|p| p.state.as_str()).collect::<Vec<_>>(), vec!["skipped", "ok"]);
        assert_eq!(std::fs::read_to_string(format!("{dest}/app.conf")).unwrap(), "old");
        let o = parse_outcome(&run_local(&build_script(&send(IfExists::Backup), "ef57").unwrap()), None);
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
        let got = tempfile::tempdir().unwrap();
        let o = parse_outcome(&run_local(&build_script(&spec, "bb11").unwrap()), Some(got.path()));
        assert_eq!(o.code, Some(0), "{o:?}");
        assert_eq!(o.fetched.len(), 1);
        let fetched = local_rel(&o.fetched[0].name).iter().fold(got.path().to_path_buf(), |d, p| d.join(p));
        assert!(std::fs::read_to_string(fetched).unwrap().trim().ends_with(tmp.path().file_name().unwrap().to_str().unwrap()), "it ran from the chosen folder");
        let missing = BatchSpec { script: Some(("w.sh".into(), b"true\n".to_vec())), cwd: Some("/nonexistent-ess-dir".into()), timeout_secs: 5, ..Default::default() };
        let o = parse_outcome(&run_local(&build_script(&missing, "bb12").unwrap()), None);
        assert!(o.problem.as_deref().unwrap_or("").contains("실행 위치"), "{o:?}");
        assert!(build_script(&BatchSpec { cwd: Some("rel".into()), ..Default::default() }, "bb13").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_hung_script_is_stopped_at_the_time_limit() {
        let spec = BatchSpec { script: Some(("slow.sh".into(), b"sleep 30\n".to_vec())), timeout_secs: 1, ..Default::default() };
        let t = std::time::Instant::now();
        let o = parse_outcome(&run_local(&build_script(&spec, "aa00").unwrap()), None);
        assert!(t.elapsed().as_secs() < 15 && o.timed_out, "{o:?}");
    }

    #[test]
    fn what_cannot_be_sent_is_refused_before_anything_runs() {
        let bad = |f: &dyn Fn(&mut BatchSpec)| { let mut s = BatchSpec { timeout_secs: 5, ..Default::default() }; f(&mut s); build_script(&s, "ab").is_err() };
        assert!(bad(&|s| s.collect_paths = vec!["/tmp/$(id)".into()]));
        assert!(bad(&|s| s.helpers = vec![("../x".into(), vec![].into())]));
        assert!(bad(&|s| s.script = Some(("a/b.sh".into(), vec![]))));
        assert!(bad(&|s| s.send = Some(Send { dest: "relative".into(), ..Default::default() })));
        assert!(bad(&|s| s.send = Some(Send { dest: "/tmp".into(), mode: Some("9x".into()), ..Default::default() })));
        assert!(bad(&|s| s.send = Some(Send { dest: "/tmp".into(), owner: Some("root; id".into()), ..Default::default() })));
        assert!(bad(&|s| s.helpers = vec![("f".into(), Source::Local { path: "/x".into(), size: 1, sha256: String::new() })]), "a file of this computer needs uploading first");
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
