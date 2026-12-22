//! Reading a server's logs (the 로그 page): the systemd journal (everything, SSH logins, kernel, one
//! service) and plain files under `/var/log`. Strictly read-only. Every value that ends up in the
//! remote script is checked first; the free-text search happens in the app, never on the server.
//! Administrator rights (root, or `sudo -S` with the kept/typed password) are used only when the
//! caller has a password or the login is root; otherwise the logs are read as the login user and the
//! report says so.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::sshd::{admin_text, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// What the server offers to read.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct LogSources {
    /// `journalctl` exists (systemd).
    pub journal: bool,
    /// The login user is root.
    pub root: bool,
    /// Running (or failed) services, for the per-service view.
    pub units: Vec<String>,
    /// Plain log files under /var/log (rotated and compressed ones left out).
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum LogSource {
    /// The whole journal.
    System,
    /// SSH logins (the `ssh`/`sshd` service).
    Ssh,
    /// Kernel messages.
    Kernel,
    /// One service, e.g. `nginx`.
    Unit(String),
    /// The audit log of the kernel audit system (auditd), when the server has it.
    Audit,
    /// A file under /var/log.
    File(String),
    /// A file anywhere that the user registered as a custom log (checked by `ess_core::custom_log_path_ok`).
    Path(String),
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogSince {
    All,
    Hour,
    Day,
    Week,
    /// Since the last boot.
    Boot,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LogQuery {
    pub source: LogSource,
    /// How many of the newest lines (1..=5000).
    pub lines: u32,
    /// Journal priority: 0 (emergency) .. 7 (debug); only this level and worse are shown.
    #[serde(default)]
    pub priority: Option<u8>,
    #[serde(default = "since_all")]
    pub since: LogSince,
}

fn since_all() -> LogSince {
    LogSince::All
}

#[derive(Debug, Clone, Serialize)]
pub struct LogReport {
    /// Why administrator rights could not be used (`sudo`/`root` = fine).
    pub admin: Admin,
    /// The logs were read with administrator rights.
    pub privileged: bool,
    pub lines: Vec<String>,
    /// Something the user should know (no journal, file missing, nothing found, …).
    pub note: Option<String>,
}

fn unit_ok(u: &str) -> bool {
    !u.is_empty() && u.len() <= 100 && u.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | ':' | '-'))
}

fn path_ok(p: &str) -> bool {
    p.len() <= 200
        && p.starts_with("/var/log/")
        && !p.contains("..")
        && !p.contains("//")
        && !p.ends_with('/')
        && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-' | '+'))
}

pub(crate) fn script(q: &LogQuery) -> Result<String> {
    if q.lines == 0 || q.lines > 5000 {
        return Err(Error::Invalid("line count must be 1-5000".into()));
    }
    if q.priority.is_some_and(|p| p > 7) {
        return Err(Error::Invalid("priority must be 0-7".into()));
    }
    let n = q.lines;
    let head = r#"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
"#;
    let mut s = String::from(head);
    let journal = |units: &str, extra: &str| -> String {
        let since = match q.since {
            LogSince::All => "",
            LogSince::Hour => " --since \"-1 hour\"",
            LogSince::Day => " --since \"-1 day\"",
            LogSince::Week => " --since \"-7 day\"",
            LogSince::Boot => " -b",
        };
        let prio = q.priority.map(|p| format!(" -p {p}")).unwrap_or_default();
        format!(
            "command -v journalctl >/dev/null 2>&1 || {{ echo ESS_NO_JOURNAL; exit 0; }}\necho ESS_BEGIN\njournalctl --no-pager -o short-iso -n {n}{units}{extra}{since}{prio} 2>&1 | cut -c1-2000\necho ESS_END\n"
        )
    };
    match &q.source {
        LogSource::System => s.push_str(&journal("", "")),
        LogSource::Ssh => s.push_str(&journal(" -u ssh -u sshd", "")),
        LogSource::Kernel => s.push_str(&journal("", " -k")),
        LogSource::Unit(u) => {
            if !unit_ok(u) {
                return Err(Error::Invalid("unusual service name".into()));
            }
            s.push_str(&journal(&format!(" -u \"{u}\""), ""));
        }
        LogSource::Audit => {
            // /var/log/audit is only for root: unreadable for a normal login (the answer says so), absent without auditd
            s.push_str(&format!(
                "f=/var/log/audit/audit.log\nif [ -r \"$f\" ]; then echo ESS_BEGIN; tail -n {n} -- \"$f\" 2>&1 | cut -c1-2000; echo ESS_END\nelif command -v auditctl >/dev/null 2>&1 || [ -d /var/log/audit ]; then echo ESS_NO_READ\nelse echo ESS_NO_AUDIT; fi\n"
            ));
        }
        LogSource::Path(f) => {
            if !ess_core::custom_log_path_ok(f) {
                return Err(Error::Invalid("이 경로는 로그로 읽을 수 없습니다".into()));
            }
            s.push_str(&format!(
                "f=\"{f}\"\nif [ -d \"$f\" ]; then echo ESS_IS_DIR; exit 0; fi\nif [ ! -e \"$f\" ]; then echo ESS_NO_FILE; exit 0; fi\nif [ ! -f \"$f\" ]; then echo ESS_NOT_FILE; exit 0; fi\nif [ ! -r \"$f\" ]; then echo ESS_NO_READ; exit 0; fi\necho ESS_BEGIN\ntail -n {n} -- \"$f\" 2>&1 | cut -c1-2000\necho ESS_END\n"
            ));
        }
        LogSource::File(f) => {
            if !path_ok(f) {
                return Err(Error::Invalid("only plain files under /var/log can be read".into()));
            }
            s.push_str(&format!(
                "f=\"{f}\"\nif [ ! -f \"$f\" ]; then echo ESS_NO_FILE; exit 0; fi\necho ESS_BEGIN\ntail -n {n} -- \"$f\" 2>&1 | cut -c1-2000\necho ESS_END\n"
            ));
        }
    }
    Ok(s)
}

pub(crate) fn parse(out: &str, privileged: bool, admin: Admin) -> LogReport {
    let mut lines = Vec::new();
    let mut inside = false;
    let mut note = None;
    for l in out.replace('\r', "").lines() {
        if l == "ESS_BEGIN" {
            inside = true;
        } else if l == "ESS_END" {
            inside = false;
        } else if l == "ESS_NO_JOURNAL" {
            note = Some("이 서버에는 systemd 저널(journalctl)이 없습니다. '파일' 로그를 이용하세요.".to_string());
        } else if l == "ESS_NO_AUDIT" {
            note = Some("이 서버에는 감사(auditd)가 설치되어 있지 않습니다. 설치하면 누가 어떤 명령을 실행했는지 서버에 기록됩니다(보안 리포트에서도 권장합니다).".to_string());
        } else if l == "ESS_NO_FILE" {
            note = Some("이 파일을 찾지 못했습니다.".to_string());
        } else if l == "ESS_IS_DIR" {
            note = Some("폴더입니다. 폴더 안의 파일을 골라 여세요.".to_string());
        } else if l == "ESS_NOT_FILE" {
            note = Some("일반 파일이 아니라서 읽지 않았습니다.".to_string());
        } else if l == "ESS_NO_READ" {
            note = Some("이 파일을 읽을 권한이 없습니다. 계정 관리에서 접속 계정의 비밀번호를 등록하거나 아래에 입력하면 관리자 권한으로 읽습니다.".to_string());
        } else if inside && !l.starts_with("ESS_RC=") {
            lines.push(l.to_string());
        }
    }
    if note.is_none() && lines.iter().all(|l| l.trim().starts_with("-- No entries") || l.trim().is_empty()) {
        note = Some("조건에 맞는 로그가 없습니다.".into());
    }
    if note.is_none() && !privileged && lines.iter().any(|l| l.contains("not seeing messages from other users") || l.contains("Permission denied")) {
        note = Some("관리자 권한이 없어 일부 로그가 보이지 않습니다. 계정 관리에서 접속 계정의 비밀번호를 등록하면 전체를 볼 수 있습니다.".into());
    }
    LogReport { admin, privileged, lines, note }
}

const SOURCES_SCRIPT: &str = r##"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
echo "ESS_UID=$(id -u)"
command -v journalctl >/dev/null 2>&1 && echo ESS_JOURNAL=1
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running,failed --no-legend --plain --no-pager 2>/dev/null | while read -r _u _; do echo "ESS_UNIT=$_u"; done
fi
find /var/log -maxdepth 2 -type f ! -name "*.gz" ! -name "*.xz" ! -name "*.bz2" ! -name "*.zst" ! -name "*.[0-9]" ! -name "*.old" ! -name "*.journal" ! -name "*.journal~" ! -name "wtmp*" ! -name "btmp*" ! -name lastlog ! -name faillog 2>/dev/null | sort | head -300 | sed "s/^/ESS_FILE=/"
echo ESS_DONE
"##;

pub(crate) fn parse_sources(out: &str) -> Result<LogSources> {
    if !out.lines().any(|l| l.trim() == "ESS_DONE") {
        return Err(Error::Remote("log sources: unexpected answer from the server".into()));
    }
    let mut r = LogSources::default();
    for l in out.lines() {
        let l = l.trim_end();
        if let Some(v) = l.strip_prefix("ESS_UID=") {
            r.root = v.trim() == "0";
        } else if l == "ESS_JOURNAL=1" {
            r.journal = true;
        } else if let Some(v) = l.strip_prefix("ESS_UNIT=") {
            let u = v.trim().trim_end_matches(".service");
            if unit_ok(u) {
                r.units.push(u.to_string());
            }
        } else if let Some(v) = l.strip_prefix("ESS_FILE=") {
            if path_ok(v.trim()) {
                r.files.push(v.trim().to_string());
            }
        }
    }
    r.units.sort();
    r.units.dedup();
    Ok(r)
}

/// What can be read on the server (no administrator rights needed).
pub async fn log_sources(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<LogSources> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", lf(SOURCES_SCRIPT).as_bytes(), timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    parse_sources(&out?.stdout)
}

/// Read the newest lines of one log. `sudo_password` (when given, or when the login is root) makes
/// the read run as administrator so that everything is visible; it is used for this call only.
pub async fn fetch_logs(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    query: &LogQuery,
    timeouts: Timeouts,
) -> Result<LogReport> {
    let script = script(query)?;
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let long = Duration::from_secs(60).max(timeouts.command);
    let want_root = server.user == "root" || sudo_password.is_some_and(|p| !p.is_empty());
    let result = if want_root {
        match run_root(&h, &script, sudo_password, long).await {
            Ok(RootRun::Output(out)) => Ok(parse(&out, true, if server.user == "root" { Admin::Root } else { Admin::Sudo })),
            Ok(RootRun::NoAdmin(a)) => {
                let note = Some(admin_text(&a));
                Ok(LogReport { admin: a, privileged: false, lines: vec![], note })
            }
            Err(e) => Err(e),
        }
    } else {
        // No password to give: many servers (cloud images, the sandbox) let this account use sudo without one, and then
        // there is nothing to ask. If sudo does want a password it fails at once and the plain read below is used.
        match passwordless_sudo(&h, &format!("{}@{}:{}:{}", server.id, server.user, server.host, server.port)).await {
            true => match run_root(&h, &script, None, long).await {
                Ok(RootRun::Output(out)) => Ok(parse(&out, true, Admin::Sudo)),
                _ => run(&h, "sh -s", lf(&script).as_bytes(), long).await.map(|o| parse(&o.stdout, false, Admin::NeedPassword)),
            },
            false => run(&h, "sh -s", lf(&script).as_bytes(), long).await.map(|o| parse(&o.stdout, false, Admin::NeedPassword)),
        }
    };
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

/// Whether this account may use sudo without a password (cloud images, the sandbox). `sudo -n` never asks, so it cannot
/// count as a failed password (pam_faillock on RHEL would lock the account after a few) and it is the only way to find
/// out without trying a password. The answer is kept for a while: a page that refreshes every few seconds must not write
/// a line to the server's auth log each time.
async fn passwordless_sudo<H: russh::client::Handler>(h: &russh::client::Handle<H>, server_id: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    static KNOWN: OnceLock<Mutex<HashMap<String, (bool, Instant)>>> = OnceLock::new();
    let known = KNOWN.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some((yes, at)) = known.lock().unwrap().get(server_id) {
        if at.elapsed() < Duration::from_secs(600) {
            return *yes;
        }
    }
    let yes = run(h, "sh -s", b"sudo -n true >/dev/null 2>&1 && echo ESS_NOPASS\n", Duration::from_secs(20)).await.map(|o| o.stdout.lines().any(|l| l.trim() == "ESS_NOPASS")).unwrap_or(false);
    known.lock().unwrap().insert(server_id.to_string(), (yes, Instant::now()));
    yes
}

/// One file inside a registered folder.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CustomLogFile {
    pub path: String,
    pub size: u64,
    /// Unix seconds.
    pub modified: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomLogFiles {
    pub admin: Admin,
    pub privileged: bool,
    /// Newest first.
    pub files: Vec<CustomLogFile>,
    pub note: Option<String>,
}

fn dir_script(dir: &str) -> Result<String> {
    if !ess_core::custom_log_path_ok(dir) {
        return Err(Error::Invalid("이 경로는 로그로 읽을 수 없습니다".into()));
    }
    Ok(format!(
        r#"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
d="{dir}"
if [ ! -e "$d" ]; then echo ESS_NO_DIR; exit 0; fi
if [ -f "$d" ]; then echo ESS_IS_FILE; exit 0; fi
if [ ! -d "$d" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then echo ESS_NO_READ; exit 0; fi
echo ESS_BEGIN
find "$d" -maxdepth 3 -type f ! -name "*.gz" ! -name "*.xz" ! -name "*.bz2" ! -name "*.zst" ! -name "*.zip" ! -name "*.tgz" ! -name "*.journal" ! -name "*.journal~" -exec stat -c '%Y %s %n' {{}} + 2>/dev/null | sort -rn | head -300 | sed 's/^/ESS_F=/'
echo ESS_END
"#
    ))
}

pub(crate) fn parse_dir(out: &str, dir: &str, privileged: bool, admin: Admin) -> CustomLogFiles {
    let mut files = Vec::new();
    let mut note = None;
    let prefix = format!("{}/", dir.trim_end_matches('/'));
    for l in out.replace('\r', "").lines() {
        if l == "ESS_NO_DIR" {
            note = Some("이 폴더를 찾지 못했습니다.".to_string());
        } else if l == "ESS_IS_FILE" {
            note = Some("폴더가 아니라 파일입니다.".to_string());
        } else if l == "ESS_NO_READ" {
            note = Some("이 폴더를 읽을 권한이 없습니다. sudo 비밀번호를 입력하면 관리자 권한으로 봅니다.".to_string());
        } else if let Some(rest) = l.strip_prefix("ESS_F=") {
            let mut it = rest.splitn(3, ' ');
            if let (Some(m), Some(sz), Some(path)) = (it.next(), it.next(), it.next()) {
                if let (Ok(modified), Ok(size)) = (m.parse::<u64>(), sz.parse::<u64>()) {
                    if path.starts_with(&prefix) && ess_core::custom_log_path_ok(path) {
                        files.push(CustomLogFile { path: path.to_string(), size, modified });
                    }
                }
            }
        }
    }
    if note.is_none() && files.is_empty() {
        note = Some("이 폴더에는 읽을 수 있는 파일이 없습니다.".to_string());
    }
    CustomLogFiles { admin, privileged, files, note }
}

/// The files of a registered folder (up to three levels down), newest first. Read-only, same rights rules as
/// [`fetch_logs`].
pub async fn custom_log_files(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, dir: &str, timeouts: Timeouts) -> Result<CustomLogFiles> {
    let script = dir_script(dir)?;
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let long = Duration::from_secs(60).max(timeouts.command);
    let want_root = server.user == "root" || sudo_password.is_some_and(|p| !p.is_empty());
    let result = if want_root {
        match run_root(&h, &script, sudo_password, long).await {
            Ok(RootRun::Output(out)) => Ok(parse_dir(&out, dir, true, if server.user == "root" { Admin::Root } else { Admin::Sudo })),
            Ok(RootRun::NoAdmin(a)) => {
                let note = Some(admin_text(&a));
                Ok(CustomLogFiles { admin: a, privileged: false, files: vec![], note })
            }
            Err(e) => Err(e),
        }
    } else {
        match passwordless_sudo(&h, &format!("{}@{}:{}:{}", server.id, server.user, server.host, server.port)).await {
            true => match run_root(&h, &script, None, long).await {
                Ok(RootRun::Output(out)) => Ok(parse_dir(&out, dir, true, Admin::Sudo)),
                _ => run(&h, "sh -s", lf(&script).as_bytes(), long).await.map(|o| parse_dir(&o.stdout, dir, false, Admin::NeedPassword)),
            },
            false => run(&h, "sh -s", lf(&script).as_bytes(), long).await.map(|o| parse_dir(&o.stdout, dir, false, Admin::NeedPassword)),
        }
    };
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(source: LogSource) -> LogQuery {
        LogQuery { source, lines: 200, priority: None, since: LogSince::All }
    }

    #[test]
    fn journal_queries_are_built_from_checked_parts() {
        let s = script(&q(LogSource::System)).unwrap();
        assert!(s.contains("journalctl --no-pager -o short-iso -n 200 2>&1"));
        let s = script(&LogQuery { priority: Some(4), since: LogSince::Day, ..q(LogSource::Ssh) }).unwrap();
        assert!(s.contains("-n 200 -u ssh -u sshd --since \"-1 day\" -p 4 2>&1"), "{s}");
        assert!(script(&q(LogSource::Kernel)).unwrap().contains(" -k "));
        assert!(script(&LogQuery { since: LogSince::Boot, ..q(LogSource::System) }).unwrap().contains(" -b "));
        assert!(script(&q(LogSource::Unit("nginx".into()))).unwrap().contains("-u \"nginx\""));
        assert!(script(&q(LogSource::Unit("user@1000.service".into()))).is_ok());
    }

    #[test]
    fn nothing_unchecked_reaches_the_script() {
        for bad in ["", "-x", "a b", "a;b", "$(id)", "a\"b", "a`b`"] {
            assert!(script(&q(LogSource::Unit(bad.into()))).is_err(), "{bad:?}");
        }
        for bad in ["/etc/shadow", "/var/log/../etc/passwd", "/var/log/a b", "/var/log/x;id", "/var/log/", "/var/log//x", "var/log/x", "/var/logx/a", "/var/log/$(id)"] {
            assert!(script(&q(LogSource::File(bad.into()))).is_err(), "{bad:?}");
        }
        assert!(script(&q(LogSource::File("/var/log/auth.log".into()))).unwrap().contains("tail -n 200 -- \"$f\""));
        // the audit log: a fixed file (nothing the caller can steer), with answers for "no auditd" and "not allowed to read"
        let a = script(&q(LogSource::Audit)).unwrap();
        assert!(a.contains("f=/var/log/audit/audit.log") && a.contains("tail -n 200 -- \"$f\"") && a.contains("ESS_NO_AUDIT") && a.contains("ESS_NO_READ"));
        let r = parse("ESS_NO_AUDIT\n", false, Admin::Sudo);
        assert!(r.lines.is_empty() && r.note.as_deref().unwrap().contains("auditd"));
        assert!(script(&q(LogSource::File("/var/log/nginx/error.log".into()))).is_ok());
        assert!(script(&LogQuery { lines: 0, ..q(LogSource::System) }).is_err());
        assert!(script(&LogQuery { lines: 5001, ..q(LogSource::System) }).is_err());
        assert!(script(&LogQuery { priority: Some(8), ..q(LogSource::System) }).is_err());
    }

    #[test]
    fn a_registered_path_is_checked_and_quoted() {
        let s = script(&q(LogSource::Path("/opt/my app/logs/app.log".into()))).unwrap();
        assert!(s.contains("f=\"/opt/my app/logs/app.log\"") && s.contains("tail -n 200 -- \"$f\""), "{s}");
        assert!(s.contains("ESS_IS_DIR") && s.contains("ESS_NOT_FILE"), "directories and special files are not tailed");
        for bad in ["/etc/shadow", "/proc/1/environ", "/a/../b", "/a;id", "/a$(id)", "rel/x", "/", "/root/.ssh/id_ed25519"] {
            assert!(script(&q(LogSource::Path(bad.into()))).is_err(), "{bad:?}");
        }
        assert!(dir_script("/etc/shadow").is_err() && dir_script("/opt/app/logs").unwrap().contains("find \"$d\" -maxdepth 3 -type f"));
    }

    #[test]
    fn a_folder_listing_is_read_back_and_foreign_paths_are_dropped() {
        let out = "ESS_BEGIN\nESS_F=1700000300 2048 /opt/app/logs/new.log\nESS_F=1700000100 10 /opt/app/logs/sub dir/old.log\nESS_F=1 5 /etc/passwd\nESS_F=x 5 /opt/app/logs/bad\nESS_F=2 5 /opt/app/logs/../x\nESS_END\n";
        let r = parse_dir(out, "/opt/app/logs", false, Admin::NeedPassword);
        assert_eq!(r.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), vec!["/opt/app/logs/new.log", "/opt/app/logs/sub dir/old.log"]);
        assert_eq!((r.files[0].size, r.files[0].modified), (2048, 1_700_000_300));
        assert!(r.note.is_none());
        assert!(parse_dir("ESS_NO_DIR\n", "/x", false, Admin::NeedPassword).note.unwrap().contains("찾지"));
        assert!(parse_dir("ESS_BEGIN\nESS_END\n", "/x", false, Admin::NeedPassword).note.unwrap().contains("없습니다"));
        assert!(parse("ESS_NO_READ\n", false, Admin::NeedPassword).note.unwrap().contains("권한"));
        assert!(parse("ESS_IS_DIR\n", false, Admin::NeedPassword).note.unwrap().contains("폴더"));
    }

    #[cfg(unix)]
    #[test]
    fn the_custom_scripts_really_run_here() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("my logs");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.log"), "one\ntwo\nthree\n").unwrap();
        std::fs::write(root.join("sub/b.log"), "x\n").unwrap();
        std::fs::write(root.join("c.log.gz"), "zz").unwrap();
        let sh = |script: &str| String::from_utf8_lossy(&std::process::Command::new("/bin/sh").arg("-c").arg(script).output().unwrap().stdout).to_string();
        let dir = root.display().to_string();
        let r = parse_dir(&sh(&dir_script(&dir).unwrap()), &dir, false, Admin::NeedPassword);
        let mut names: Vec<String> = r.files.iter().map(|f| f.path.replace(&dir, "")).collect();
        names.sort();
        assert_eq!(names, vec!["/a.log", "/sub/b.log"], "compressed files are left out");
        let file = format!("{dir}/a.log");
        let r = parse(&sh(&script(&LogQuery { lines: 2, ..q(LogSource::Path(file.clone())) }).unwrap()), false, Admin::NeedPassword);
        assert_eq!(r.lines, vec!["two", "three"]);
        assert!(parse(&sh(&script(&q(LogSource::Path(dir.clone()))).unwrap()), false, Admin::NeedPassword).note.unwrap().contains("폴더"));
        assert!(parse(&sh(&script(&q(LogSource::Path(format!("{dir}/none.log")))).unwrap()), false, Admin::NeedPassword).note.unwrap().contains("찾지"));
        assert!(parse_dir(&sh(&dir_script(&file).unwrap()), &file, false, Admin::NeedPassword).note.unwrap().contains("파일"));
    }

    #[test]
    fn output_is_read_back() {
        let r = parse("ESS_BEGIN\n2026-12-04T10:00:00+0900 hhok sshd[1]: Accepted publickey\nline two\nESS_END\nESS_RC=0\n", true, Admin::Sudo);
        assert_eq!(r.lines.len(), 2);
        assert!(r.note.is_none() && r.privileged);
        let r = parse("ESS_NO_JOURNAL\n", false, Admin::NeedPassword);
        assert!(r.lines.is_empty() && r.note.as_deref().unwrap().contains("journalctl"));
        assert!(parse("ESS_NO_FILE\n", false, Admin::NeedPassword).note.unwrap().contains("파일"));
        let r = parse("ESS_BEGIN\n-- No entries --\nESS_END\n", false, Admin::NeedPassword);
        assert!(r.note.unwrap().contains("없습니다"));
        let r = parse("ESS_BEGIN\nHint: You are currently not seeing messages from other users and the system.\nsome line\nESS_END\n", false, Admin::NeedPassword);
        assert!(r.note.unwrap().contains("관리자 권한"));
    }

    #[test]
    fn sources_are_read_back() {
        let r = parse_sources("ESS_UID=1000\nESS_JOURNAL=1\nESS_UNIT=ssh.service\nESS_UNIT=cron.service\nESS_UNIT=ssh.service\nESS_FILE=/var/log/auth.log\nESS_FILE=/etc/passwd\nESS_FILE=/var/log/a b\nESS_DONE\n").unwrap();
        assert!(r.journal && !r.root);
        assert_eq!(r.units, vec!["cron", "ssh"]);
        assert_eq!(r.files, vec!["/var/log/auth.log"], "paths outside /var/log or with odd characters are dropped");
        assert!(parse_sources("junk").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_scripts_really_run_here() {
        let s = std::process::Command::new("/bin/sh").arg("-c").arg(SOURCES_SCRIPT).output().unwrap();
        let r = parse_sources(&String::from_utf8_lossy(&s.stdout)).unwrap();
        assert!(r.units.iter().all(|u| unit_ok(u)) && r.files.iter().all(|f| path_ok(f)));
        let dir = std::path::Path::new("/var/log");
        if dir.is_dir() {
            // tail a file that exists in any Linux container
            if let Some(f) = r.files.first() {
                let sc = script(&q(LogSource::File(f.clone()))).unwrap();
                let o = std::process::Command::new("/bin/sh").arg("-c").arg(&sc).output().unwrap();
                let rep = parse(&String::from_utf8_lossy(&o.stdout), false, Admin::NeedPassword);
                assert!(rep.note.is_none() || rep.lines.is_empty());
            }
        }
    }
}
