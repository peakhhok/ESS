//! Looking at and changing a server's sudo rules, the careful way.
//!
//! The app never edits `/etc/sudoers`. It only writes its own drop-in files `/etc/sudoers.d/essrule-<name>`
//! (first line `# Managed by ESS-RULES …`), each holding one rule built from a short, fixed set of choices
//! (who, which commands, with or without a password). Everything else on the server is shown, not touched.
//!
//! A broken sudoers file locks everybody out of sudo, so every change goes through the same steps:
//! the server's whole configuration must be valid before we start; the new file is written next to its place
//! and checked with `visudo -cf`; it is moved in; the whole configuration is checked again, and the account
//! the app logged in with must still be allowed to use sudo. If any of that fails the old file is put back.
//! All of this happens in one script that runs as root, so a lost connection cannot leave it half done.

use crate::conn::connect;
use crate::sshd::{admin_text, after, has, run_root, Admin, ChangeOutcome, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};

/// First line of every file the app writes.
pub const RULE_MARK: &str = "# Managed by ESS-RULES (EasySecureSSH). Edited from the app; manual changes are overwritten.";
const FILE_PREFIX: &str = "essrule-";
const DIR: &str = "/etc/sudoers.d";
/// `$M` = the main file `sudo` reads. SUSE keeps the vendor's under `/usr/etc`, read while `/etc/sudoers` is absent.
const MAIN_FILE: &str = "M=/etc/sudoers; [ -e \"$M\" ] || [ ! -e /usr/etc/sudoers ] || M=/usr/etc/sudoers";
const BACKUP_DIR: &str = "/var/backups/ess-sudoers";

/// One rule the app can write: `who ALL=(run_as) [NOPASSWD:] [NOEXEC:] commands`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoRule {
    /// Name of the rule = the end of the file name. Lowercase letters, digits, `_` and `-`.
    pub id: String,
    /// An account (`alice`) or a group (`%ops`).
    pub who: String,
    /// Who the commands may run as: `ALL`, `root`, `ALL:ALL`, `www-data` …
    #[serde(default = "all")]
    pub run_as: String,
    /// Run without asking for a password.
    #[serde(default)]
    pub nopasswd: bool,
    /// Programs started through sudo may not start other programs (stops the usual "open a shell from inside" tricks).
    #[serde(default)]
    pub noexec: bool,
    /// Absolute paths, each optionally followed by the arguments it is allowed with; `ALL` for everything.
    pub commands: Vec<String>,
    /// A line of text for people (kept in the file as a comment).
    #[serde(default)]
    pub note: String,
}

fn all() -> String {
    "ALL".into()
}

/// What a rule would look like, and what to think about before saving it. No server needed.
#[derive(Debug, Clone, Serialize)]
pub struct SudoPreview {
    /// The one sudoers line.
    pub line: String,
    /// The whole file as it would be written.
    pub file: String,
    pub warnings: Vec<String>,
}

/// One line of a sudoers file that names who may do what (comments and `Defaults` lines are not entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SudoEntry {
    pub who: String,
    pub hosts: String,
    pub run_as: String,
    /// `Some(true)` NOPASSWD, `Some(false)` PASSWD written out, `None` not said (the default applies).
    pub nopasswd: Option<bool>,
    pub tags: Vec<String>,
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// `/etc/sudoers` itself.
    Main,
    /// A rule file of this app: editable here.
    Rule,
    /// Written by the organization part of the app (`ess-<account>`): changed only there.
    Org,
    /// Anything else in `sudoers.d`: shown only.
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct SudoFile {
    pub path: String,
    pub name: String,
    pub kind: FileKind,
    /// The lines that name who may do what.
    pub entries: Vec<SudoEntry>,
    /// The file as it is (comments included), for "show the original".
    pub text: String,
    /// For [`FileKind::Rule`]: the rule as the app understands it (`None` if the file was changed by hand into
    /// something the app cannot show as one rule).
    pub rule: Option<SudoRule>,
    /// Non-empty when sudo does NOT read this file (wrong owner, or writable by others): the rules in it are dead.
    pub ignored: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SudoStatus {
    pub admin: Admin,
    /// Plain-language reason when nothing could be read or changes are not possible here.
    pub message: String,
    /// `visudo -c` accepts the configuration as it is now.
    pub valid: bool,
    /// Why not, when it is not valid.
    pub problem: String,
    /// Things `visudo -c` complains about that do not make the configuration unusable (a file
    /// in `sudoers.d` that is not mode 0440, …). Shown as a hint; changes stay possible.
    pub notes: Vec<String>,
    /// Rules written here can only take effect when `sudoers` includes the `sudoers.d` folder.
    pub include_ok: bool,
    pub visudo: bool,
    /// The account the app logs in with.
    pub login_user: String,
    pub files: Vec<SudoFile>,
    /// Accounts and groups to pick from (normal accounts, plus the usual admin groups).
    pub users: Vec<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SudoReport {
    pub outcome: ChangeOutcome,
    pub detail: String,
    /// Things to know that did not stop the change.
    pub warnings: Vec<String>,
    /// For a rule about an account: what `sudo -l -U account` says afterwards.
    pub effective: String,
}

fn report(outcome: ChangeOutcome, detail: impl Into<String>) -> SudoReport {
    SudoReport { outcome, detail: detail.into(), warnings: vec![], effective: String::new() }
}

// ---------------------------------------------------------------------------------------------
// Rules: checking, writing as text, reading back
// ---------------------------------------------------------------------------------------------

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-')) && !id.starts_with('-')
}

fn valid_who(who: &str) -> bool {
    let n = who.strip_prefix('%').unwrap_or(who);
    !n.is_empty()
        && n.len() <= 64
        && n != "ALL"
        && n.chars().all(name_char)
        && !n.starts_with(['-', '.'])
        && n.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
}

fn valid_run_as(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 100
        && r.split(':').count() <= 2
        && r.split(':').all(|p| !p.is_empty() && p.split(',').all(|u| u == "ALL" || (valid_who(u) && !u.starts_with('%'))))
}

/// One command entry: an absolute path with optional arguments, or `ALL`. A trailing `""` means "no arguments at all".
fn valid_command(c: &str) -> bool {
    if c == "ALL" {
        return true;
    }
    let body = c.strip_suffix(" \"\"").unwrap_or(c);
    if !body.starts_with('/') || body.len() > 400 {
        return false;
    }
    let ok = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | '+' | '-' | ' ' | '*' | '@' | '=');
    body.chars().all(ok) && !body.contains("  ") && !body.ends_with(' ') && !body.contains("..")
}

fn check_rule(r: &SudoRule) -> Result<()> {
    let bad = |m: &str| Err(Error::Invalid(m.into()));
    if !valid_id(&r.id) {
        return bad("규칙 이름은 영문 소문자·숫자·_·- 만 쓰고 32자 이하여야 합니다");
    }
    if !valid_who(&r.who) {
        return bad("대상은 계정 이름(alice) 이나 그룹(%ops) 하나여야 합니다");
    }
    if !valid_run_as(&r.run_as) {
        return bad("실행 대상은 ALL, root, ALL:ALL 같은 형태여야 합니다");
    }
    if r.commands.is_empty() || r.commands.len() > 100 {
        return bad("명령을 하나 이상 고르세요(모든 명령은 ALL)");
    }
    for c in &r.commands {
        if !valid_command(c) {
            return Err(Error::Invalid(format!("명령 '{c}' 은 쓸 수 없습니다. 절대 경로(/usr/bin/systemctl restart nginx)나 ALL 만 적고, 쉼표·따옴표·# 같은 문자는 쓸 수 없습니다")));
        }
    }
    if r.commands.iter().any(|c| c == "ALL") && r.commands.len() > 1 {
        return bad("ALL 과 다른 명령을 같이 적을 수 없습니다. ALL 은 모든 명령입니다");
    }
    if r.note.len() > 200 || r.note.chars().any(|c| c.is_control()) {
        return bad("메모는 한 줄 200자 이하여야 합니다");
    }
    Ok(())
}

/// The sudoers line for a rule.
fn rule_line(r: &SudoRule) -> String {
    let mut tags = String::new();
    if r.nopasswd {
        tags.push_str("NOPASSWD: ");
    }
    if r.noexec {
        tags.push_str("NOEXEC: ");
    }
    format!("{} ALL=({}) {}{}", r.who, r.run_as, tags, r.commands.join(", "))
}

fn rule_file(r: &SudoRule) -> String {
    let mut s = format!("{RULE_MARK}\n");
    if !r.note.trim().is_empty() {
        s.push_str(&format!("# ESS-NOTE: {}\n", r.note.trim()));
    }
    s.push_str(&rule_line(r));
    s.push('\n');
    s
}

/// Programs that hand out a shell or let you overwrite any file: allowing them is allowing root.
const ESCAPES: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "su", "sudo", "env", "vi", "vim", "view", "nvim", "nano", "pico", "emacs", "ed", "less", "more", "most", "man", "pager", "find",
    "awk", "gawk", "mawk", "perl", "python", "python3", "ruby", "php", "node", "lua", "tclsh", "gdb", "strace", "ltrace", "tcpdump", "nmap", "xargs", "nice", "ionice", "taskset", "timeout", "watch",
    "script", "screen", "tmux", "ssh", "scp", "sftp", "ftp", "git", "docker", "podman", "kubectl", "mount", "umount", "systemctl", "journalctl", "busybox", "openssl", "wget", "curl", "rsync",
    "tar", "zip", "unzip", "cp", "mv", "dd", "tee", "install", "chmod", "chown", "chgrp", "ln", "rm", "sed", "vipw", "visudo", "crontab", "at", "apt", "apt-get", "dpkg", "yum", "dnf", "rpm",
    "pip", "pip3", "npm", "gem", "mysql", "psql", "sqlite3",
];

/// What deserves a second look before saving. Plain language; the first entries matter most.
fn rule_warnings(r: &SudoRule) -> Vec<String> {
    let mut w = Vec::new();
    let everything = r.commands.iter().any(|c| c == "ALL");
    if everything && r.nopasswd {
        w.push("비밀번호 없이 모든 명령을 허용합니다. 이 계정에 접속할 수 있는 사람은 곧바로 root 가 됩니다. 정말 필요한 경우에만 쓰세요.".into());
    } else if everything {
        w.push("모든 명령을 허용합니다(비밀번호는 묻습니다). 사실상 서버 관리자 권한입니다.".into());
    }
    if !everything {
        let mut risky: Vec<String> = Vec::new();
        for c in &r.commands {
            let path = c.split(' ').next().unwrap_or("");
            let base = path.rsplit('/').next().unwrap_or("");
            if ESCAPES.contains(&base) && !risky.iter().any(|x| x == base) {
                risky.push(base.to_string());
            }
            if path.ends_with('/') {
                w.push(format!("'{path}' 는 폴더 전체입니다. 그 안의 모든 프로그램을 허용합니다."));
            }
            if c.contains('*') {
                w.push(format!("'{c}' 의 와일드카드(*)는 생각보다 넓게 맞아서, 의도하지 않은 인자까지 허용할 수 있습니다."));
            }
        }
        if !risky.is_empty() {
            w.push(format!(
                "{} — 이런 프로그램은 안에서 쉘을 열거나 아무 파일이나 덮어쓸 수 있어서, 허용하면 사실상 root 와 같습니다.{}",
                risky.join(", "),
                if r.noexec { " (NOEXEC 는 쉘 실행은 막지만 파일 덮어쓰기는 막지 못합니다.)" } else { " 쉘 실행은 NOEXEC 로 줄일 수 있습니다." }
            ));
        }
        if r.commands.iter().any(|c| !c.contains(' ') && c != "ALL") {
            w.push("인자 없이 적은 명령은 어떤 인자로든 실행할 수 있습니다. 인자를 막으려면 명령 뒤에 \"\" 를 붙이고, 특정 인자만 허용하려면 그 인자까지 적으세요.".into());
        }
    }
    if r.who.starts_with('%') && matches!(r.who.as_str(), "%users" | "%everyone" | "%nogroup" | "%nobody") {
        w.push("모든 사용자가 속한 그룹입니다. 누구나 이 규칙을 쓸 수 있게 됩니다.".into());
    }
    w
}

/// Build the line and the file for a rule and list what to think about; no server is contacted.
pub fn sudo_rule_preview(rule: &SudoRule) -> Result<SudoPreview> {
    check_rule(rule)?;
    Ok(SudoPreview { line: rule_line(rule), file: rule_file(rule), warnings: rule_warnings(rule) })
}

// ---------------------------------------------------------------------------------------------
// Reading what a file says
// ---------------------------------------------------------------------------------------------

/// Read one `who hosts=(runas) TAGS: commands` line. `None` for comments, blank lines, `Defaults`, aliases and includes.
fn parse_entry(line: &str) -> Option<SudoEntry> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') || l.starts_with('@') {
        return None;
    }
    let first = l.split_whitespace().next().unwrap_or("");
    if first.starts_with("Defaults")
        || matches!(first, "User_Alias" | "Runas_Alias" | "Host_Alias" | "Cmnd_Alias" | "Cmd_Alias")
    {
        return None;
    }
    let (left, right) = l.split_once('=')?;
    let left = left.trim_end();
    let cut = left.rfind(char::is_whitespace)?;
    let who = left[..cut].trim().to_string();
    let hosts = left[cut..].trim().to_string();
    if who.is_empty() {
        return None;
    }
    let mut rest = right.trim();
    let mut run_as = String::from("root");
    if let Some(r) = rest.strip_prefix('(') {
        let (inside, tail) = r.split_once(')')?;
        run_as = inside.trim().to_string();
        rest = tail.trim();
    }
    let mut tags = Vec::new();
    let mut nopasswd = None;
    while let Some((tag, tail)) = rest.split_once(':') {
        let t = tag.trim();
        if t.is_empty() || !t.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            break;
        }
        match t {
            "NOPASSWD" => nopasswd = Some(true),
            "PASSWD" => nopasswd = Some(false),
            _ => {}
        }
        tags.push(t.to_string());
        rest = tail.trim();
    }
    let commands = rest.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    Some(SudoEntry { who, hosts, run_as, nopasswd, tags, commands })
}

/// Read a file of this app back into a rule; `None` when it is no longer exactly one rule of the fixed shape.
fn rule_from_text(id: &str, text: &str) -> Option<SudoRule> {
    let mut note = String::new();
    let mut entries = Vec::new();
    for l in text.lines() {
        if let Some(n) = l.strip_prefix("# ESS-NOTE:") {
            note = n.trim().to_string();
        } else if let Some(e) = parse_entry(l) {
            entries.push(e);
        }
    }
    if entries.len() != 1 {
        return None;
    }
    let e = entries.remove(0);
    if e.hosts != "ALL" || e.tags.iter().any(|t| !matches!(t.as_str(), "NOPASSWD" | "NOEXEC")) {
        return None;
    }
    let rule = SudoRule { id: id.to_string(), who: e.who, run_as: e.run_as, nopasswd: e.nopasswd == Some(true), noexec: e.tags.iter().any(|t| t == "NOEXEC"), commands: e.commands, note };
    check_rule(&rule).ok()?;
    (rule_file(&rule).lines().filter(|l| !l.starts_with("# ESS-NOTE")).eq(text.lines().filter(|l| !l.starts_with("# ESS-NOTE")))).then_some(rule)
}

/// sudo skips a file that somebody other than root could have changed: not owned by root, writable by everyone, or
/// writable by a group that is not root's. (Plain "not 0440" such as 0644 is only a warning: it is still read.)
fn ignored_reason(mode: u32, uid: u32, gid: u32) -> String {
    if uid != 0 {
        format!("이 파일의 소유자가 root 가 아니라서(uid {uid}) sudo 가 이 파일을 읽지 않고 무시합니다. 안에 적힌 규칙은 효력이 없습니다.")
    } else if mode & 0o002 != 0 {
        format!("이 파일을 모든 사용자가 고칠 수 있는 권한({mode:o})이라서 sudo 가 이 파일을 읽지 않고 무시합니다. 안에 적힌 규칙은 효력이 없습니다.")
    } else if mode & 0o020 != 0 && gid != 0 {
        format!("이 파일을 root 가 아닌 그룹(gid {gid})이 고칠 수 있는 권한({mode:o})이라서 sudo 가 이 파일을 읽지 않고 무시합니다. 안에 적힌 규칙은 효력이 없습니다.")
    } else {
        String::new()
    }
}

fn classify(name: &str, text: &str) -> FileKind {
    let first = text.lines().next().unwrap_or("");
    if name == "sudoers" {
        FileKind::Main
    } else if name.starts_with(FILE_PREFIX) && first.starts_with("# Managed by ESS-RULES") {
        FileKind::Rule
    } else if name.starts_with("ess-") && first.starts_with("# Managed by ESS") {
        FileKind::Org
    } else {
        FileKind::Other
    }
}

/// Parse the output of [`STATUS_PAYLOAD`].
fn parse_status(out: &str) -> SudoStatus {
    let tag = |t: &str| out.lines().find_map(|l| l.strip_prefix(t)).map(|v| v.trim().to_string());
    let mut files = Vec::new();
    let mut cur: Option<(String, Vec<&str>)> = None;
    let mut meta: std::collections::HashMap<String, (u32, u32, u32)> = Default::default();
    for l in out.lines() {
        if let Some(m) = l.strip_prefix("ESS_FILE_META ") {
            // ESS_FILE_META <path> <octal mode> <uid> <gid>
            let mut it = m.rsplitn(4, ' ');
            let (gid, uid, mode, path) = (it.next(), it.next(), it.next(), it.next());
            if let (Some(g), Some(u), Some(md), Some(pa)) = (gid, uid, mode, path) {
                if let (Ok(g), Ok(u), Ok(md)) = (g.trim().parse(), u.trim().parse(), u32::from_str_radix(md, 8)) {
                    meta.insert(pa.to_string(), (md, u, g));
                }
            }
        } else if let Some(p) = l.strip_prefix("ESS_FILE_BEGIN ") {
            cur = Some((p.trim().to_string(), Vec::new()));
        } else if l.trim() == "ESS_FILE_END" {
            if let Some((path, lines)) = cur.take() {
                let text = lines.join("\n") + "\n";
                let name = path.rsplit('/').next().unwrap_or("").to_string();
                let kind = classify(&name, &text);
                let entries = text.lines().filter_map(parse_entry).collect();
                let rule = if kind == FileKind::Rule { rule_from_text(name.strip_prefix(FILE_PREFIX).unwrap_or(""), &text) } else { None };
                let ignored = meta.get(&path).map(|&(m, u, g)| ignored_reason(m, u, g)).unwrap_or_default();
                files.push(SudoFile { path, name, kind, entries, text, rule, ignored });
            }
        } else if let Some((_, lines)) = cur.as_mut() {
            lines.push(l);
        }
    }
    let list = |b: &str, e: &str| {
        let mut inside = false;
        let mut v: Vec<String> = Vec::new();
        for l in out.lines() {
            let t = l.trim();
            if t == b {
                inside = true;
            } else if t == e {
                inside = false;
            } else if inside && !t.is_empty() {
                v.push(t.to_string());
            }
        }
        v.sort();
        v.dedup();
        v
    };
    let problem = {
        let mut v = Vec::new();
        let mut inside = false;
        for l in out.lines() {
            let t = l.trim_end();
            if t == "ESS_CHECK_BAD" {
                inside = true;
            } else if t == "ESS_CHECK_END" {
                inside = false;
            } else if inside && !t.trim().is_empty() {
                v.push(t.to_string());
            }
        }
        v.join("\n")
    };
    let notes = list("ESS_CHECK_NOTES_BEGIN", "ESS_CHECK_NOTES_END");
    SudoStatus {
        admin: if tag("ESS_UID=").as_deref() == Some("0") { Admin::Root } else { Admin::Sudo },
        message: String::new(),
        valid: has(out, "ESS_CHECK_OK"),
        problem,
        notes,
        include_ok: has(out, "ESS_INCLUDE_OK"),
        visudo: has(out, "ESS_VISUDO_OK"),
        login_user: tag("ESS_LOGIN=").unwrap_or_default(),
        files,
        users: list("ESS_USERS_BEGIN", "ESS_USERS_END"),
        groups: list("ESS_GROUPS_BEGIN", "ESS_GROUPS_END"),
    }
}

// ---------------------------------------------------------------------------------------------
// The scripts that run on the server (as root)
// ---------------------------------------------------------------------------------------------

fn status_payload(login: &str) -> String {
    format!(
        r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
echo "ESS_UID=$(id -u)"
echo "ESS_LOGIN={login}"
command -v visudo >/dev/null 2>&1 && echo ESS_VISUDO_OK
{MAIN_FILE}
grep -qsE '^[[:space:]]*[#@]includedir[[:space:]]+{DIR}' "$M" && echo ESS_INCLUDE_OK
# `visudo -c` also exits 1 for a file that is merely not mode 0440 / not owned by root. That is a
# warning, not a broken configuration (sudo still reads it): only other complaints count as broken.
vc() {{
  VO=$(visudo -c 2>&1) && return 0
  [ -n "$VO" ] || return 1
  printf '%s\n' "$VO" | grep -vE 'parsed OK$|bad permissions, should be mode|wrong owner' | grep -q . && return 1
  return 0
}}
if command -v visudo >/dev/null 2>&1; then
  if vc; then
    echo ESS_CHECK_OK
    echo ESS_CHECK_NOTES_BEGIN; printf '%s\n' "$VO" | grep -E 'bad permissions, should be mode|wrong owner' | head -n 10; echo ESS_CHECK_NOTES_END
  else
    echo ESS_CHECK_BAD; printf '%s\n' "$VO" | grep -v 'parsed OK$' | head -n 8; echo ESS_CHECK_END
  fi
fi
show() {{ echo "ESS_FILE_META $1 $(stat -c '%a %u %g' "$1" 2>/dev/null)"; echo "ESS_FILE_BEGIN $1"; cat "$1" 2>/dev/null; echo ESS_FILE_END; }}
[ -f "$M" ] && show "$M"
for f in {DIR}/*; do
  [ -f "$f" ] || continue
  b=$(basename "$f")
  case "$b" in *.*|*~) continue;; esac
  show "$f"
done
echo ESS_USERS_BEGIN
getent passwd 2>/dev/null | while IFS=: read -r n _ u _; do [ "$u" -ge 1000 ] 2>/dev/null && [ "$u" -lt 60000 ] && echo "$n"; done
echo ESS_USERS_END
echo ESS_GROUPS_BEGIN
getent group 2>/dev/null | while IFS=: read -r n _ u _; do [ "$u" -ge 1000 ] 2>/dev/null && [ "$u" -lt 60000 ] && echo "$n"; done
for g in sudo wheel admin adm docker; do getent group "$g" >/dev/null 2>&1 && echo "$g"; done
echo ESS_GROUPS_END
echo ESS_DONE
"#
    )
}

/// Shared first part of every change: the setup must be usable and valid before we touch it.
fn guard_payload(login: &str) -> String {
    format!(
        r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
SD='{DIR}'; BK='{BACKUP_DIR}'; LU='{login}'
command -v visudo >/dev/null 2>&1 || {{ echo ESS_ERR_NOVISUDO; exit 0; }}
{MAIN_FILE}
[ -f "$M" ] && [ -d "$SD" ] || {{ echo ESS_ERR_NOSUDOERS; exit 0; }}
grep -qsE '^[[:space:]]*[#@]includedir[[:space:]]+{DIR}' "$M" || {{ echo ESS_ERR_NOINCLUDE; exit 0; }}
# `visudo -c` also exits 1 for a file that is merely not mode 0440 / not owned by root. That is a
# warning, not a broken configuration (sudo still reads it): only other complaints count as broken.
vc() {{
  VO=$(visudo -c 2>&1) && return 0
  [ -n "$VO" ] || return 1
  printf '%s\n' "$VO" | grep -vE 'parsed OK$|bad permissions, should be mode|wrong owner' | grep -q . && return 1
  return 0
}}
if ! vc; then echo ESS_ERR_BROKEN; printf '%s\n' "$VO" | grep -v 'parsed OK$' | head -n 6; exit 0; fi
# Can the account the app uses sudo now? (Only then is "still can" worth enforcing.)
can_sudo() {{ [ "$LU" = root ] && return 0; ! sudo -l -U "$LU" 2>&1 | grep -qiE 'not allowed to run sudo|may not run sudo|is not in the sudoers'; }}
base_ok=0; can_sudo && base_ok=1
# The app runs whole scripts as root, so a login that had every command must keep every command: "some sudo left" is
# not enough (SUSE's cloud images give every account one command of its own)
full_sudo() {{ [ "$LU" = root ] && return 0; sudo -l -U "$LU" 2>/dev/null | grep -v '!root' | grep -qE '^[[:space:]]*\(([^):]*[ ,])?(ALL|root)([ ,:][^)]*)?\)[[:space:]]+([A-Z_]+:[[:space:]]*)*(.*,[[:space:]]*)?ALL([[:space:]]*,|[[:space:]]*$)'; }}
base_full=0; full_sudo && base_full=1
# If the login uses sudo WITHOUT a password right now (cloud images do), a rule of ours that is read later and
# asks for one would shut the app out although `sudo -l` still lists the account: so test what really happens.
# only where a passwordless rule is listed: elsewhere the try itself can count as a failed login (sudo 1.9.9)
nopw_ok() {{ [ "$LU" = root ] && return 0; sudo -l -U "$LU" 2>/dev/null | grep -qE 'NOPASSWD|!authenticate' && sudo -u "$LU" sudo -n true >/dev/null 2>&1; }}
base_nopw=0; nopw_ok && base_nopw=1
mkdir -p "$BK" && chmod 700 "$BK" || {{ echo ESS_ERR_BACKUP; exit 0; }}
"#
    )
}

fn save_payload(rule: &SudoRule, login: &str) -> String {
    let name = format!("{FILE_PREFIX}{}", rule.id);
    let mut cmd_checks = String::new();
    for c in &rule.commands {
        let p = c.strip_suffix(" \"\"").unwrap_or(c).split(' ').next().unwrap_or("");
        if p.starts_with('/') && !p.contains('*') {
            cmd_checks.push_str(&format!("[ -e '{p}' ] || echo 'ESS_WARN_NOCMD {p}'\n"));
        }
    }
    let effective = if rule.who.starts_with('%') { String::new() } else { format!("echo ESS_EFF_BEGIN\nsudo -l -U '{}' 2>&1 | head -n 40\necho ESS_EFF_END\n", rule.who) };
    format!(
        r#"{guard}NAME='{name}'
T="$SD/$NAME"
if [ -e "$T" ] && ! head -n 1 "$T" | grep -q 'Managed by ESS-RULES'; then echo ESS_ERR_FOREIGN; exit 0; fi
TMP="$SD/.$NAME.tmp"
rm -f "$TMP"
( umask 277; cat > "$TMP" <<'ESS_RULE'
{file}ESS_RULE
) || {{ rm -f "$TMP"; echo ESS_ERR_WRITE; exit 0; }}
chmod 440 "$TMP"; chown 0:0 "$TMP" 2>/dev/null
if ! o=$(visudo -cf "$TMP" 2>&1); then rm -f "$TMP"; echo ESS_ERR_INVALID; echo "$o" | head -n 6; exit 0; fi
PREV=""
if [ -e "$T" ]; then PREV="$BK/$NAME.$(date +%Y%m%d%H%M%S)"; cp -p "$T" "$PREV" || {{ rm -f "$TMP"; echo ESS_ERR_BACKUP; exit 0; }}; fi
mv -f "$TMP" "$T" || {{ rm -f "$TMP"; echo ESS_ERR_WRITE; exit 0; }}
restore() {{ if [ -n "$PREV" ]; then cp -p "$PREV" "$T"; else rm -f "$T"; fi; }}
if ! vc; then restore; echo ESS_ERR_ROLLED_BACK; printf '%s\n' "$VO" | grep -v 'parsed OK$' | head -n 6; exit 0; fi
if [ "$base_ok" = 1 ] && ! can_sudo; then restore; echo ESS_ERR_LOCKOUT; exit 0; fi
if [ "$base_full" = 1 ] && ! full_sudo; then restore; echo ESS_ERR_LOCKOUT; exit 0; fi
if [ "$base_nopw" = 1 ] && ! nopw_ok; then restore; echo ESS_ERR_LOCKOUT_NOPW; exit 0; fi
ls -1t "$BK"/"$NAME".* 2>/dev/null | tail -n +21 | while read -r old; do rm -f "$old"; done
{cmd_checks}{effective}echo ESS_APPLIED
"#,
        guard = guard_payload(login),
        file = rule_file(rule),
    )
}

fn delete_payload(id: &str, login: &str) -> String {
    let name = format!("{FILE_PREFIX}{id}");
    format!(
        r#"{guard}NAME='{name}'
T="$SD/$NAME"
[ -e "$T" ] || {{ echo ESS_ERR_MISSING; exit 0; }}
head -n 1 "$T" | grep -q 'Managed by ESS-RULES' || {{ echo ESS_ERR_FOREIGN; exit 0; }}
PREV="$BK/$NAME.$(date +%Y%m%d%H%M%S)"
cp -p "$T" "$PREV" || {{ echo ESS_ERR_BACKUP; exit 0; }}
rm -f "$T"
restore() {{ cp -p "$PREV" "$T"; }}
if ! vc; then restore; echo ESS_ERR_ROLLED_BACK; printf '%s\n' "$VO" | grep -v 'parsed OK$' | head -n 6; exit 0; fi
if [ "$base_ok" = 1 ] && ! can_sudo; then restore; echo ESS_ERR_LOCKOUT; exit 0; fi
if [ "$base_full" = 1 ] && ! full_sudo; then restore; echo ESS_ERR_LOCKOUT; exit 0; fi
if [ "$base_nopw" = 1 ] && ! nopw_ok; then restore; echo ESS_ERR_LOCKOUT_NOPW; exit 0; fi
echo ESS_APPLIED
"#,
        guard = guard_payload(login),
    )
}

/// Why a change script said no, in plain language (`None` when it went through).
fn refusal(out: &str) -> Option<String> {
    let table: &[(&str, &str)] = &[
        ("ESS_ERR_NOVISUDO", "이 서버에는 visudo 가 없어 문법을 검사할 수 없으므로 아무것도 바꾸지 않았습니다. sudo 패키지를 설치하세요."),
        ("ESS_ERR_NOSUDOERS", "이 서버에서 /etc/sudoers 나 /etc/sudoers.d 를 찾지 못했습니다."),
        ("ESS_ERR_NOINCLUDE", "/etc/sudoers 가 /etc/sudoers.d 폴더를 읽도록 되어 있지 않아, 여기에 규칙을 넣어도 적용되지 않습니다. 아무것도 바꾸지 않았습니다."),
        ("ESS_ERR_BACKUP", "백업 폴더(/var/backups/ess-sudoers)를 만들거나 백업하지 못해 아무것도 바꾸지 않았습니다."),
        ("ESS_ERR_WRITE", "규칙 파일을 쓰지 못했습니다. 아무것도 바꾸지 않았습니다."),
        ("ESS_ERR_FOREIGN", "같은 이름의 파일이 이미 있는데 이 앱이 만든 것이 아니라 건드리지 않았습니다. 다른 이름을 쓰세요."),
        ("ESS_ERR_MISSING", "그 규칙 파일이 서버에 없습니다."),
        ("ESS_ERR_LOCKOUT_NOPW", "이 변경을 하면 지금 접속에 쓰는 계정이 비밀번호 없이 쓰던 sudo 가 막혀(비밀번호를 묻게 되어) 이 앱이 서버를 관리하지 못하게 되므로, 원래대로 되돌렸습니다. 이 계정에는 '비밀번호 없이(NOPASSWD)'로 규칙을 만들거나, 다른 계정에 규칙을 만드세요. 아무것도 바뀌지 않았습니다."),
        ("ESS_ERR_LOCKOUT", "이 변경을 하면 지금 접속에 쓰는 계정이 sudo 를 쓸 수 없게(또는 일부 명령만 쓸 수 있게) 되어, 원래대로 되돌렸습니다. 아무것도 바뀌지 않았습니다."),
    ];
    for (m, text) in table {
        if has(out, m) {
            return Some((*text).into());
        }
    }
    if has(out, "ESS_ERR_BROKEN") {
        return Some(format!("이 서버의 sudo 설정이 이미 올바르지 않아 건드리지 않았습니다. 먼저 직접 고치세요: {}", after(out, "ESS_ERR_BROKEN")));
    }
    if has(out, "ESS_ERR_INVALID") {
        return Some(format!("sudo 가 이 규칙의 문법을 받아들이지 않아 원래대로 두었습니다: {}", after(out, "ESS_ERR_INVALID")));
    }
    if has(out, "ESS_ERR_ROLLED_BACK") {
        return Some(format!("바꾼 뒤 전체 설정 검사(visudo -c)가 실패해 원래대로 되돌렸습니다: {}", after(out, "ESS_ERR_ROLLED_BACK")));
    }
    if !has(out, "ESS_APPLIED") {
        return Some("서버의 답을 이해하지 못했습니다. 바뀐 것이 없는지 목록을 다시 불러와 확인하세요.".into());
    }
    None
}

fn between(out: &str, begin: &str, end: &str) -> String {
    let mut inside = false;
    let mut v = Vec::new();
    for l in out.lines() {
        let t = l.trim_end();
        if t == begin {
            inside = true;
        } else if t == end {
            inside = false;
        } else if inside {
            v.push(l);
        }
    }
    v.join("\n").trim().to_string()
}

fn valid_login(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && u.chars().all(name_char) && !u.starts_with('-')
}

// ---------------------------------------------------------------------------------------------
// Public calls
// ---------------------------------------------------------------------------------------------

/// Read the sudo rules on a server. Needs administrator rights (`sudo_password` is used for this call only).
pub async fn sudo_status(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<SudoStatus> {
    if !valid_login(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r = run_root(&h, &status_payload(&server.user), sudo_password, timeouts.command.max(std::time::Duration::from_secs(60))).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(match r? {
        RootRun::NoAdmin(adm) => SudoStatus {
            message: admin_text(&adm),
            admin: adm,
            valid: false,
            problem: String::new(),
            notes: Vec::new(),
            include_ok: false,
            visudo: false,
            login_user: server.user.clone(),
            files: vec![],
            users: vec![],
            groups: vec![],
        },
        RootRun::Output(o) => parse_status(&o),
    })
}

async fn change(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, payload: String, rule: Option<&SudoRule>, timeouts: Timeouts) -> Result<SudoReport> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r = run_root(&h, &format!("{}{payload}", crate::sshd::ROOM), sudo_password, timeouts.command.max(std::time::Duration::from_secs(60))).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    // the rules may have changed what `sudo` asks of this account
    crate::sudo::forget_sudo(&server.id);
    let out = match r? {
        RootRun::NoAdmin(adm) => return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if let Some(why) = refusal(&out) {
        let outcome = if has(&out, "ESS_ERR_ROLLED_BACK") || has(&out, "ESS_ERR_LOCKOUT") || has(&out, "ESS_ERR_LOCKOUT_NOPW") { ChangeOutcome::RolledBack } else { ChangeOutcome::NotApplied };
        return Ok(report(outcome, why));
    }
    let mut rep = report(ChangeOutcome::Applied, "검사를 통과해 적용했습니다. 이전 파일은 서버의 /var/backups/ess-sudoers 에 보관했습니다.");
    if let Some(r) = rule {
        rep.warnings = rule_warnings(r);
    }
    for l in out.lines() {
        if let Some(p) = l.strip_prefix("ESS_WARN_NOCMD ") {
            rep.warnings.push(format!("서버에 '{}' 가 없습니다. 규칙은 저장했지만, 경로가 맞는지 확인하세요.", p.trim()));
        }
    }
    rep.effective = between(&out, "ESS_EFF_BEGIN", "ESS_EFF_END");
    Ok(rep)
}

/// Add a rule, or replace the rule with the same name.
pub async fn sudo_rule_save(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, rule: &SudoRule, timeouts: Timeouts) -> Result<SudoReport> {
    check_rule(rule)?;
    if !valid_login(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    change(server, key, via, sudo_password, save_payload(rule, &server.user), Some(rule), timeouts).await
}

/// Remove a rule file of this app (the old file is kept in the backup folder).
pub async fn sudo_rule_delete(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, id: &str, timeouts: Timeouts) -> Result<SudoReport> {
    if !valid_id(id) {
        return Err(Error::Invalid("규칙 이름이 올바르지 않습니다".into()));
    }
    if !valid_login(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    change(server, key, via, sudo_password, delete_payload(id, &server.user), None, timeouts).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(who: &str, cmds: &[&str]) -> SudoRule {
        SudoRule { id: "ops".into(), who: who.into(), run_as: "ALL".into(), nopasswd: false, noexec: false, commands: cmds.iter().map(|s| s.to_string()).collect(), note: String::new() }
    }

    #[test]
    fn a_rule_becomes_one_line_and_reads_back() {
        let mut r = rule("alice", &["/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u nginx"]);
        r.nopasswd = true;
        r.noexec = true;
        r.note = "웹 담당".into();
        assert_eq!(rule_line(&r), "alice ALL=(ALL) NOPASSWD: NOEXEC: /usr/bin/systemctl restart nginx, /usr/bin/journalctl -u nginx");
        let f = rule_file(&r);
        assert!(f.starts_with(RULE_MARK) && f.contains("# ESS-NOTE: 웹 담당"));
        assert_eq!(rule_from_text("ops", &f), Some(r));
        // a group, and "no arguments"
        let g = rule("%ops", &["/usr/bin/uptime \"\""]);
        assert_eq!(rule_from_text("ops", &rule_file(&g)), Some(g));
    }

    #[test]
    fn a_file_changed_by_hand_is_not_pretended_to_be_a_rule() {
        let f = rule_file(&rule("alice", &["/bin/ls"]));
        assert!(rule_from_text("ops", &format!("{f}bob ALL=(ALL) ALL\n")).is_none(), "two entries");
        assert!(rule_from_text("ops", &f.replace("ALL=(ALL)", "web1=(ALL)")).is_none(), "another host");
        assert!(rule_from_text("ops", &format!("{f}Defaults !authenticate\n")).is_none(), "extra line");
    }

    #[test]
    fn only_safe_shapes_are_accepted() {
        let ok = |r: &SudoRule| check_rule(r).is_ok();
        assert!(ok(&rule("alice", &["ALL"])));
        assert!(ok(&rule("%wheel", &["/usr/bin/apt update"])));
        for who in ["", "ALL", "a b", "alice,bob", "al;ice", "-x", "%", "al\nice", "!alice"] {
            assert!(!ok(&rule(who, &["ALL"])), "who {who:?}");
        }
        for c in ["ls", "/bin/ls, /bin/cat", "/bin/ls #x", "/bin/ls\n/bin/cat", "/bin/ls \"a\"", "/bin/ls;id", "/bin/../bin/ls", "/bin/ls  -l", "/bin/ls ", "/a'b", "/a$b", "(ALL) /bin/ls", "NOPASSWD: /bin/ls", "/bin/ls:x"] {
            assert!(!ok(&rule("alice", &[c])), "command {c:?}");
        }
        assert!(!ok(&rule("alice", &[])));
        assert!(!ok(&rule("alice", &["ALL", "/bin/ls"])));
        let mut r = rule("alice", &["ALL"]);
        for run_as in ["", "a b", "ALL:ALL:ALL", "root)", "%x"] {
            r.run_as = run_as.into();
            assert!(!ok(&r), "run_as {run_as:?}");
        }
        for run_as in ["ALL", "root", "ALL:ALL", "www-data", "root:wheel"] {
            r.run_as = run_as.into();
            assert!(ok(&r), "run_as {run_as:?}");
        }
        r.run_as = "ALL".into();
        for id in ["", "A", "a b", "a/b", "../x", "-x", &"x".repeat(33)] {
            r.id = id.into();
            assert!(!ok(&r), "id {id:?}");
        }
        r.id = "ok_1-b".into();
        r.note = "a\nb".into();
        assert!(!ok(&r), "a note is one line");
    }

    #[test]
    fn dangerous_choices_are_called_out() {
        let w = |r: &SudoRule| rule_warnings(r).join(" | ");
        let mut r = rule("alice", &["ALL"]);
        r.nopasswd = true;
        assert!(w(&r).contains("비밀번호 없이 모든 명령"));
        r.nopasswd = false;
        assert!(w(&r).contains("모든 명령을 허용"));
        let r = rule("alice", &["/usr/bin/vim /etc/hosts", "/usr/bin/systemctl restart nginx"]);
        let t = w(&r);
        assert!(t.contains("vim") && t.contains("systemctl") && t.contains("사실상 root"), "{t}");
        let mut r = rule("alice", &["/usr/bin/less /var/log/syslog"]);
        r.noexec = true;
        assert!(w(&r).contains("NOEXEC 는 쉘 실행은 막지만"), "{}", w(&r));
        assert!(w(&rule("alice", &["/usr/bin/foo *"])).contains("와일드카드"));
        assert!(w(&rule("alice", &["/usr/local/bin/"])).contains("폴더 전체"));
        assert!(w(&rule("alice", &["/usr/local/bin/backup"])).contains("인자 없이 적은 명령"));
        assert!(!w(&rule("alice", &["/usr/local/bin/backup \"\""])).contains("인자 없이"));
        assert!(w(&rule("%users", &["/bin/true \"\""])).contains("모든 사용자"));
        assert!(w(&rule("alice", &["/usr/local/bin/backup --daily"])).is_empty());
    }

    #[test]
    fn lines_of_any_sudoers_file_are_read_for_display() {
        let e = parse_entry("alice ALL=(ALL:ALL) NOPASSWD: /usr/bin/apt, /usr/bin/dpkg").unwrap();
        assert_eq!((e.who.as_str(), e.hosts.as_str(), e.run_as.as_str(), e.nopasswd), ("alice", "ALL", "ALL:ALL", Some(true)));
        assert_eq!(e.commands, vec!["/usr/bin/apt", "/usr/bin/dpkg"]);
        let e = parse_entry("%sudo ALL=(ALL:ALL) ALL").unwrap();
        assert_eq!((e.who.as_str(), e.nopasswd, e.commands.as_slice()), ("%sudo", None, &["ALL".to_string()][..]));
        let e = parse_entry("root\tALL=(ALL) ALL").unwrap();
        assert_eq!(e.who, "root");
        let e = parse_entry("bob web1,web2 = PASSWD: /bin/ls").unwrap();
        assert_eq!((e.who.as_str(), e.hosts.as_str(), e.nopasswd, e.run_as.as_str()), ("bob", "web1,web2", Some(false), "root"));
        for l in ["", "# alice ALL=(ALL) ALL", "Defaults env_reset", "Defaults:alice !authenticate", "User_Alias ADMINS = a, b", "Cmnd_Alias X = /bin/ls", "@includedir /etc/sudoers.d", "#includedir /etc/sudoers.d", "garbage line"] {
            assert!(parse_entry(l).is_none(), "{l:?}");
        }
    }

    #[test]
    fn the_status_output_is_sorted_into_files_users_and_checks() {
        let out = format!(
            "ESS_UID=0\nESS_LOGIN=admin\nESS_VISUDO_OK\nESS_INCLUDE_OK\nESS_CHECK_OK\n\
             ESS_FILE_BEGIN /etc/sudoers\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\nESS_FILE_END\n\
             ESS_FILE_BEGIN /etc/sudoers.d/essrule-ops\n{}ESS_FILE_END\n\
             ESS_FILE_BEGIN /etc/sudoers.d/ess-bob\n# Managed by ESS (EasySecureSSH). Manual changes are overwritten.\nbob ALL=(ALL) NOPASSWD: ALL\nESS_FILE_END\n\
             ESS_FILE_BEGIN /etc/sudoers.d/90-cloud\ncloud ALL=(ALL) NOPASSWD:ALL\nESS_FILE_END\n\
             ESS_USERS_BEGIN\nbob\nalice\nbob\nESS_USERS_END\nESS_GROUPS_BEGIN\nops\nsudo\nESS_GROUPS_END\nESS_DONE\n",
            rule_file(&rule("alice", &["/bin/ls"]))
        );
        let s = parse_status(&out);
        assert!(s.valid && s.include_ok && s.visudo && s.problem.is_empty());
        assert_eq!(s.login_user, "admin");
        assert_eq!(s.files.iter().map(|f| f.kind).collect::<Vec<_>>(), vec![FileKind::Main, FileKind::Rule, FileKind::Org, FileKind::Other]);
        assert_eq!(s.files[0].entries.len(), 1, "only the root line is an entry");
        assert_eq!(s.files[1].rule.as_ref().map(|r| r.who.as_str()), Some("alice"));
        assert!(s.files[2].rule.is_none() && s.files[3].rule.is_none());
        assert_eq!(s.users, vec!["alice", "bob"]);
        assert_eq!(s.groups, vec!["ops", "sudo"]);
        let bad = parse_status("ESS_UID=1000\nESS_CHECK_BAD\n>>> /etc/sudoers: syntax error near line 3 <<<\nESS_CHECK_END\nESS_DONE\n");
        assert!(!bad.valid && bad.problem.contains("syntax error") && bad.notes.is_empty());
        let warn = parse_status("ESS_UID=0\nESS_CHECK_OK\nESS_CHECK_NOTES_BEGIN\n/etc/sudoers.d/mc: bad permissions, should be mode 0440\nESS_CHECK_NOTES_END\nESS_DONE\n");
        assert!(warn.valid && warn.problem.is_empty() && warn.notes == vec!["/etc/sudoers.d/mc: bad permissions, should be mode 0440"]);
    }

    #[test]
    fn the_change_scripts_check_before_and_after_and_can_put_the_old_file_back() {
        let p = save_payload(&rule("alice", &["/bin/ls"]), "admin");
        // order: the whole setup is valid -> the new file is valid -> moved in -> everything valid again -> still can sudo
        let at = |needle: &str| p.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        assert!(at("if ! vc; then echo ESS_ERR_BROKEN") < at("visudo -cf \"$TMP\"") && at("visudo -cf \"$TMP\"") < at("mv -f \"$TMP\"") && at("mv -f \"$TMP\"") < at("restore() {") && at("restore() {") < at("ESS_ERR_LOCKOUT"));
        assert!(p.contains("ESS_ERR_FOREIGN") && p.contains("Managed by ESS-RULES") && p.contains("chmod 440"));
        assert!(!p.contains("ESS_PAYLOAD\n"), "must not end the outer heredoc");
        let d = delete_payload("ops", "admin");
        assert!(d.contains("cp -p \"$T\" \"$PREV\"") && d.contains("restore() { cp -p \"$PREV\" \"$T\"; }") && d.contains("ESS_ERR_LOCKOUT"));
        // never touches a file that is not ours, never the main file
        assert!(!p.contains("rm -f /etc/sudoers") && !d.contains("rm -f /etc/sudoers\n"));
        assert!(save_payload(&rule("%ops", &["/bin/ls"]), "admin").find("sudo -l -U '%").is_none(), "no per-account listing for a group");
    }

    #[test]
    fn refusals_are_told_in_plain_words() {
        assert!(refusal("ESS_APPLIED\n").is_none());
        assert!(refusal("ESS_ERR_INVALID\n>>> x: syntax error <<<\n").unwrap().contains("syntax error"));
        assert!(refusal("ESS_ERR_BROKEN\nbad\n").unwrap().contains("이미 올바르지 않아"));
        assert!(refusal("ESS_ERR_LOCKOUT\n").unwrap().contains("되돌렸습니다"));
        assert!(refusal("ESS_ERR_NOINCLUDE\n").unwrap().contains("/etc/sudoers.d"));
        assert!(refusal("something else\n").unwrap().contains("이해하지 못했습니다"));
    }
}
