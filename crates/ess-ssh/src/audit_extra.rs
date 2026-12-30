//! More of the security report: the account inventory, sudo rules read in plain words, recent
//! sudo use, and the short "기본 점검" checklist at the top. Everything here only interprets facts
//! the read-only script printed; when a fact could not be read it says so instead of guessing.

use super::*;
use crate::remedy::{chmod_remedy, Param, Remedy};

/// One line of the "기본 점검" checklist.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Baseline {
    pub label: String,
    /// `ok`, `bad`, `unknown` (could not read) or `na` (does not apply here).
    pub state: String,
    pub note: String,
    /// Where the details are: a section id, and title fragments (`|`-separated) of the check to
    /// jump to (`accounts-table` means the account inventory).
    pub section: String,
    pub find: String,
}

/// One key in an account's `authorized_keys`, as `ssh-keygen -l` reads it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccountKey {
    pub bits: u32,
    /// `ED25519`, `RSA`, `ECDSA`, `DSA`, …
    pub kind: String,
    /// `SHA256:…` (the same form ESS shows for its own keys).
    pub fingerprint: String,
    pub comment: String,
}

/// One account worth knowing about: root, every regular account, and anything else with a shell.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    /// The primary group number and the comment field of /etc/passwd (shown as `name:x:uid:gid:comment:home:shell`).
    pub gid: u32,
    pub comment: String,
    pub shell: String,
    pub home: String,
    /// Has a login shell (not nologin/false).
    pub can_login: bool,
    /// What it may do beyond a normal user (`관리자(sudo 그룹)`, `docker 그룹`, …).
    pub roles: Vec<String>,
    /// `set`, `locked`, `empty` or `unknown` (no administrator rights).
    pub password: String,
    /// When the password was last changed (unix seconds).
    pub pw_changed: Option<u64>,
    /// When the account stops working (unix seconds), if an end date is set.
    pub expires: Option<u64>,
    /// The newest line of `last` for it (terminal logins; plain command runs are not recorded).
    pub last_login: Option<String>,
    /// The login record could be read (`false`: `last_login` empty means "could not check").
    pub last_checked: bool,
    /// `None`: `authorized_keys` exists but could not be read.
    pub keys: Option<Vec<AccountKey>>,
    /// When the home folder was created, where the filesystem records it (unix seconds).
    pub home_created: Option<u64>,
    pub logged_in: bool,
    /// Things that need a look (shown in yellow/red).
    pub flags: Vec<String>,
    /// Facts worth seeing (recent changes and such).
    pub notes: Vec<String>,
}

const SHELLS: &[&str] = &["bash", "sh", "zsh", "fish", "ksh", "csh", "tcsh", "dash", "ash", "rbash", "mksh"];

pub(crate) fn is_login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or(shell);
    SHELLS.contains(&base)
}

/// Groups that make an account an administrator, or nearly one.
const ADMIN_GROUPS: &[(&str, &str)] = &[
    ("sudo", "관리자(sudo 그룹)"),
    ("wheel", "관리자(wheel 그룹)"),
    ("admin", "관리자(admin 그룹)"),
    ("docker", "docker 그룹 (root 와 거의 같은 권한)"),
    ("lxd", "lxd 그룹 (root 와 거의 같은 권한)"),
    ("libvirt", "libvirt 그룹 (가상 머신 관리)"),
    ("disk", "disk 그룹 (디스크 직접 접근: root 와 거의 같은 권한)"),
    ("adm", "adm 그룹 (시스템 로그 읽기)"),
];

/// Accounts that packages create with a login shell on purpose.
const PKG_SHELL: &[(&str, &str)] = &[("postgres", "PostgreSQL")];

// ---- sudo rules ---------------------------------------------------------------------------

/// One sudoers rule, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SudoRule {
    pub line: String,
    /// `hhok`, `%sudo` (a group), or an alias name.
    pub who: String,
    /// As whom the commands run (`ALL`, `root`, `ALL:ALL`).
    pub runas: String,
    pub nopasswd: bool,
    pub all: bool,
    pub cmds: Vec<String>,
}

pub(crate) fn sudo_rule(line: &str) -> Option<SudoRule> {
    let line = line.trim();
    let (who, rest) = line.split_once(char::is_whitespace)?;
    let (_, spec) = rest.split_once('=')?;
    let mut spec = spec.trim();
    let mut runas = "root".to_string();
    if let Some(r) = spec.strip_prefix('(') {
        let (inner, after) = r.split_once(')')?;
        runas = inner.trim().to_string();
        spec = after.trim();
    }
    let mut nopasswd = false;
    while let Some((tag, after)) = spec.split_once(':') {
        let tag = tag.trim();
        if !tag.is_empty() && tag.chars().all(|c| c.is_ascii_uppercase() || c == '_') && !after.starts_with(':') {
            if tag == "NOPASSWD" {
                nopasswd = true;
            }
            if tag == "PASSWD" {
                nopasswd = false;
            }
            spec = after.trim();
        } else {
            break;
        }
    }
    let cmds: Vec<String> = spec.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    if cmds.is_empty() {
        return None;
    }
    let all = cmds.iter().any(|c| c == "ALL");
    Some(SudoRule { line: line.to_string(), who: who.to_string(), runas, nopasswd, all, cmds })
}

/// Programs that can open a root shell (or write any file) when run through sudo.
const ESCAPES: &[&str] = &[
    "vi", "vim", "nvim", "view", "vimdiff", "rvim", "nano", "pico", "emacs", "less", "more", "most", "man", "mc", "find", "awk", "gawk", "mawk", "nawk",
    "perl", "python", "python2", "python3", "ruby", "lua", "php", "node", "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "tee", "cp", "mv",
    "dd", "tar", "zip", "unzip", "rsync", "git", "systemctl", "journalctl", "service", "docker", "podman", "chmod", "chown", "chgrp", "su", "sudo", "crontab",
    "apt", "apt-get", "aptitude", "dpkg", "rpm", "yum", "dnf", "pip", "pip3", "npm", "ssh", "scp", "mount", "nmap", "ed", "sed", "xargs", "nice", "timeout",
    "strace", "gdb", "wget", "curl", "install", "ln", "socat", "nc", "ncat", "openssl", "screen", "tmux", "script", "watch", "visudo", "passwd", "useradd",
    "usermod", "chpasswd", "make", "ftp", "zsh", "busybox", "nohup", "setsid", "stdbuf", "taskset", "ionice", "flock", "time", "expect",
];

pub(crate) fn escapes(cmd: &str) -> bool {
    let prog = cmd.split_whitespace().next().unwrap_or(cmd);
    let base = prog.rsplit('/').next().unwrap_or(prog);
    ESCAPES.contains(&base)
}

fn who_text(who: &str) -> String {
    match who.strip_prefix('%') {
        Some(g) => format!("{g} 그룹의 모든 계정"),
        None => format!("{who} 계정"),
    }
}

/// The rule in plain words.
pub(crate) fn explain(r: &SudoRule) -> String {
    let as_whom = match r.runas.as_str() {
        "ALL" | "ALL:ALL" | "ALL : ALL" => "root(또는 다른 누구든)로",
        "root" | "root:root" => "root 로",
        other => return format!("{} 은(는) {other} 권한으로 {} 를 실행할 수 있습니다{}.", who_text(&r.who), r.cmds.join(", "), if r.nopasswd { " (비밀번호 없이)" } else { "" }),
    };
    let pw = if r.nopasswd { "비밀번호 없이" } else { "자기 비밀번호를 넣고" };
    if r.all {
        format!("{} 은(는) {pw} 어떤 명령이든 {as_whom} 실행할 수 있습니다.", who_text(&r.who))
    } else {
        format!("{} 은(는) {pw} {} 만 {as_whom} 실행할 수 있습니다.", who_text(&r.who), r.cmds.join(", "))
    }
}

pub(crate) fn rules_of(f: &Facts) -> Vec<SudoRule> {
    let src = if f.sudo_rules.is_empty() { &f.nopasswd } else { &f.sudo_rules };
    let mut out: Vec<SudoRule> = Vec::new();
    for l in src {
        if let Some(r) = sudo_rule(l) {
            if !out.iter().any(|x| x.line == r.line) {
                out.push(r);
            }
        }
    }
    out
}

/// `Defaults !authenticate`: sudo stops asking for a password at all — for everybody when it is
/// plain `Defaults`, for the named user/host/command when it is `Defaults:user` and the like.
pub(crate) fn noauth_global(line: &str) -> bool {
    let rest = line.trim_start().strip_prefix("Defaults").unwrap_or("");
    rest.starts_with(|c: char| c.is_whitespace())
}

fn noauth_check(f: &Facts, c: &mut Vec<Check>) {
    if f.sudo_noauth.is_empty() {
        return;
    }
    let global = f.sudo_noauth.iter().any(|l| noauth_global(l));
    let d = f.sudo_noauth.join("\n");
    if global {
        c.push(
            check(Grade::Bad, "sudo 가 비밀번호를 전혀 묻지 않도록 설정되어 있습니다 (Defaults !authenticate)", format!("{d}\n모든 sudo 사용자에게 적용됩니다. 어떤 계정이든(또는 그 SSH 키가) 털리면 비밀번호 없이 곧바로 root 권한까지 넘어갑니다."))
                .fix("해당 줄을 지우세요. 파일은 /etc/sudoers 또는 /etc/sudoers.d/ 아래에 있고, sudo visudo -f 파일 로 고칩니다."),
        );
    } else {
        c.push(
            check(Grade::Warn, "sudo 가 특정 계정·호스트에서는 비밀번호를 묻지 않도록 설정되어 있습니다 (Defaults !authenticate)", format!("{d}\n적용 대상이 좁혀져 있지만, 그 대상의 계정이 털리면 비밀번호 없이 root 권한까지 넘어갑니다."))
                .fix("꼭 필요하지 않다면 해당 줄을 지우세요(sudo visudo -f 파일)."),
        );
    }
}

/// A rule the organization part of ESS wrote itself (same text as in an `ess-<account>` file it marked).
fn is_org_rule(f: &Facts, r: &SudoRule) -> bool {
    f.sudo_org.iter().any(|l| l.trim() == r.line.trim())
}

/// Checks about sudo rules that need no password (replaces the plain count).
pub(crate) fn nopasswd_checks(f: &Facts, c: &mut Vec<Check>) {
    // no sudo on this server (Alpine uses doas, listed on its own line)
    if !f.sudoers_read && f.raw.contains_key("ELEVATE") {
        c.push(check(Grade::Info, "sudo 가 설치되어 있지 않습니다", "sudo 의 NOPASSWD 설정은 이 서버에 해당하지 않습니다."));
        return;
    }
    if !f.sudoers_read {
        c.push(check(Grade::Unknown, "sudo 설정(NOPASSWD)을 확인하지 못했습니다", "/etc/sudoers 는 관리자 권한이 있어야 읽을 수 있습니다."));
        return;
    }
    let (org, rules): (Vec<SudoRule>, Vec<SudoRule>) = rules_of(f).into_iter().filter(|r| r.nopasswd).partition(|r| is_org_rule(f, r));
    noauth_check(f, c);
    if !org.is_empty() {
        let who: Vec<String> = org.iter().map(|r| r.who.clone()).collect();
        let lines = org.iter().map(|r| format!("{}\n  → {}", r.line, explain(r))).collect::<Vec<_>>().join("\n");
        c.push(
            check(Grade::Info, format!("조직(ESS)이 준 sudo 권한 {}개: {}", org.len(), list(&who, 5)), format!("{lines}\n\nESS 의 조직 기능이 관리자가 준 권한대로 만든 설정입니다(/etc/sudoers.d/ess-계정, 첫 줄에 '# Managed by ESS'). 손으로 만든 설정과 구분해 경고에서 뺐습니다."))
                .fix("필요 없어지면 조직 화면에서 그 사람의 sudo 권한을 끄세요. 서버의 파일을 직접 고치면 다음 동기화 때 되돌려집니다."),
        );
    }
    if rules.is_empty() {
        if !f.sudo_noauth.is_empty() || !org.is_empty() {
            return;
        }
        c.push(check(Grade::Good, "비밀번호 없이 sudo 가 되는 설정이 없습니다", "sudo 를 쓸 때마다 자기 비밀번호를 넣어야 합니다."));
        return;
    }
    let all: Vec<&SudoRule> = rules.iter().filter(|r| r.all).collect();
    let risky: Vec<(&SudoRule, Vec<&String>)> = rules.iter().filter(|r| !r.all).map(|r| (r, r.cmds.iter().filter(|c| escapes(c)).collect::<Vec<_>>())).filter(|(_, v)| !v.is_empty()).collect();
    let narrow: Vec<&SudoRule> = rules.iter().filter(|r| !r.all && !r.cmds.iter().any(|c| escapes(c))).collect();
    let lines = |rs: &[&SudoRule]| rs.iter().map(|r| format!("{}\n  → {}", r.line, explain(r))).collect::<Vec<_>>().join("\n");
    if !all.is_empty() {
        // one account is often written in two files (the cloud image's and the administrator's): named once
        let mut who: Vec<String> = Vec::new();
        for r in &all {
            if !who.contains(&r.who) {
                who.push(r.who.clone());
            }
        }
        c.push(
            check(Grade::Warn, format!("비밀번호 없이 모든 명령을 sudo 로 실행할 수 있습니다: {}", list(&who, 5)), lines(&all))
                .fix("이 계정(또는 그 SSH 키)이 털리면 곧바로 root 권한까지 넘어갑니다. 꼭 필요한 명령만 적거나(예: NOPASSWD: /usr/sbin/ufw), NOPASSWD: 를 지워 비밀번호를 묻게 하세요. 파일은 보통 /etc/sudoers.d/ 아래에 있고, sudo visudo -f 파일 로 고칩니다."),
        );
    }
    if !risky.is_empty() {
        let names: Vec<String> = risky.iter().flat_map(|(_, v)| v.iter().map(|c| c.split_whitespace().next().unwrap_or(c).rsplit('/').next().unwrap_or(c).to_string())).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        let rs: Vec<&SudoRule> = risky.iter().map(|(r, _)| *r).collect();
        c.push(
            check(Grade::Warn, format!("비밀번호 없이 sudo 되는 명령 중 root 셸로 빠져나갈 수 있는 것이 있습니다: {}", list(&names, 6)), format!("{}\n이 프로그램들은 안에서 셸을 열거나 아무 파일이나 쓸 수 있어서, 사실상 모든 명령을 허용한 것과 같습니다.", lines(&rs)))
                .fix("정말 필요한 동작만 하는 명령(예: /usr/bin/systemctl restart nginx 처럼 인자까지 고정)으로 바꾸거나 NOPASSWD: 를 지우세요."),
        );
    }
    if !narrow.is_empty() {
        c.push(check(Grade::Info, format!("비밀번호 없이 정해진 명령만 sudo 로 실행할 수 있는 설정 {}개", narrow.len()), lines(&narrow)));
    }
}

// ---- recent sudo use ------------------------------------------------------------------------

/// (time, user, command, done by ESS itself)
pub(crate) fn sudo_log_entry(line: &str) -> Option<(String, String, String, bool)> {
    let cmd = line.split("COMMAND=").nth(1)?.trim().to_string();
    let first = line.split_whitespace().next()?;
    let time = if first.contains('T') { first.chars().take(16).collect::<String>().replace('T', " ") } else { line.split_whitespace().take(3).collect::<Vec<_>>().join(" ") };
    // "... sudo[123]:     hhok : TTY=pts/0 ; ..." or "... sudo:     hhok : ..."
    let after = line.split_once("sudo[").map(|(_, r)| r.split_once("]:").map(|(_, x)| x).unwrap_or(r)).or_else(|| line.split_once("sudo:").map(|(_, r)| r))?;
    let user = after.split(':').next()?.trim().to_string();
    let ess = cmd.contains(" /tmp/tmp.") && (cmd.ends_with(char::is_alphanumeric)) && cmd.split_whitespace().count() == 2 && cmd.split_whitespace().next().is_some_and(|p| p.ends_with("/sh") || p == "sh");
    Some((time, user, cmd, ess))
}

pub(crate) fn sudo_log_check(f: &Facts, c: &mut Vec<Check>) {
    if !f.root {
        c.push(check(Grade::Unknown, "최근 sudo 사용 기록을 확인하지 못했습니다", "기록(저널·auth.log)은 관리자 권한이 있어야 읽을 수 있습니다."));
        return;
    }
    let entries: Vec<_> = f.sudo_log.iter().filter_map(|l| sudo_log_entry(l)).collect();
    if entries.is_empty() {
        c.push(check(Grade::Info, "최근 7일 동안 sudo 사용 기록이 없습니다", "기록을 남기지 않는 서버이거나 정말로 쓰지 않았습니다."));
        return;
    }
    let ess = entries.iter().filter(|e| e.3).count();
    let mine: Vec<&(String, String, String, bool)> = entries.iter().filter(|e| !e.3).collect();
    let mut d = String::new();
    for (t, u, cmd, _) in mine.iter().rev().take(10) {
        d.push_str(&format!("{t} · {u} → {}\n", cmd.chars().take(120).collect::<String>()));
    }
    if ess > 0 {
        d.push_str(&format!("(이 밖에 ESS 가 점검·설정을 위해 실행한 것 {ess}번)"));
    }
    let users: Vec<String> = mine.iter().map(|e| e.1.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let title = if mine.is_empty() { "최근 7일 sudo 사용: ESS 작업만 있었습니다".to_string() } else { format!("최근 7일 sudo 사용 {}번 ({})", mine.len(), list(&users, 4)) };
    c.push(check(Grade::Info, title, d.trim().to_string()));
}

// ---- accounts ----------------------------------------------------------------------------

/// What the organization's label groups say the account is: `Some(true)` the organization's own management (ROOT) account,
/// `Some(false)` a sub-administrator, `None` neither (an ordinary member, or a server set up before the labels existed).
fn org_role_of(f: &Facts, name: &str) -> Option<bool> {
    let has = |g: &str| f.groups.iter().any(|(n, _, m)| n == g && m.iter().any(|x| x == name));
    if has(crate::orgsrv::ROOT_GROUP) {
        Some(true)
    } else if has(crate::orgsrv::ADMIN_GROUP) {
        Some(false)
    } else {
        None
    }
}

/// The note on an account ESS made: whose it is and what it is there. Without the organization's name or a label group
/// (an older server) it says only that the organization part of ESS made it.
fn org_account_note(label: &str, role: Option<bool>) -> String {
    let tail = "조직 기능이 만든 계정 — 조직 화면에서 관리하며 권한을 회수하면 잠기거나 정리됩니다";
    let org = if label.is_empty() { "조직".to_string() } else { format!("'{label}' 조직") };
    match role {
        Some(true) => format!("ESS 의 {org}의 ROOT(관리) 계정입니다 ({tail})"),
        Some(false) => format!("ESS 의 {org}의 관리자 계정입니다 ({tail})"),
        None if !label.is_empty() => format!("ESS 의 {org}의 구성원 계정입니다 ({tail})"),
        None => "ESS 의 조직 기능이 만든 계정입니다 (조직 화면에서 관리 — 권한을 회수하면 잠기거나 정리됩니다)".to_string(),
    }
}

/// An account that is there for a program, not for a person: no login shell, and nothing else that would let anyone in.
/// Listed apart from the people's accounts so that "are the service accounts really locked?" can be checked at a glance.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceAccount {
    pub name: String,
    pub uid: u32,
    pub shell: String,
    pub home: String,
    /// `set`, `locked`, `empty`, `none` or `unknown` (no administrator rights), as in [`Account::password`].
    pub password: String,
    /// SSH keys in `authorized_keys`; `None` when that could not be read.
    pub keys: Option<usize>,
    /// Things that need a look: a password or key on a service account, a shell that is neither a login nor a "no login".
    pub flags: Vec<String>,
}

/// The shells that mean "this account is not for logging in".
const NOLOGIN_SHELLS: &[&str] = &["nologin", "false", "true", "sync", "shutdown", "halt", ""];

/// Every account that [`accounts_of`] leaves out, checked for being as closed as a service account should be.
pub(crate) fn service_accounts_of(f: &Facts) -> Vec<ServiceAccount> {
    let listed: Vec<String> = accounts_of(f).into_iter().map(|a| a.name).collect();
    let mut out = Vec::new();
    for (name, uid, _gid, home, shell) in &f.accts {
        if listed.iter().any(|n| n == name) {
            continue;
        }
        let base = shell.rsplit('/').next().unwrap_or(shell);
        let password = match f.sh.get(name) {
            Some((state, _, _)) => state.clone(),
            None => (if f.shadow { "none" } else { "unknown" }).to_string(),
        };
        let nkeys = f.akeys.iter().filter(|(u, _)| u == name).count();
        let keys = if f.ak_files.get(name) == Some(&false) { None } else { Some(nkeys) };
        let mut flags = Vec::new();
        if !NOLOGIN_SHELLS.contains(&base) {
            flags.push(format!("로그인 셸도, 로그인 막는 셸(nologin)도 아닌 {shell} 입니다 — 무엇을 실행하는 계정인지 확인하세요"));
        }
        match password.as_str() {
            "empty" => flags.push("비밀번호가 비어 있습니다 — 서비스 계정은 비밀번호가 잠겨 있어야 합니다".to_string()),
            "set" => flags.push("비밀번호가 설정되어 있습니다 — 서비스 계정은 보통 잠겨 있어야 합니다 (직접 쓰는 계정이 아니라면 잠그세요)".to_string()),
            _ => {}
        }
        if nkeys > 0 {
            flags.push(format!("SSH 키가 {nkeys}개 등록되어 있습니다 — 서비스 계정에는 보통 없습니다"));
        }
        out.push(ServiceAccount { name: name.clone(), uid: *uid, shell: shell.clone(), home: home.clone(), password, keys, flags });
    }
    out.sort_by(|a, b| a.flags.is_empty().cmp(&b.flags.is_empty()).then(a.uid.cmp(&b.uid)).then(a.name.cmp(&b.name)));
    out
}

const DAY: u64 = 86_400;

pub(crate) fn accounts_of(f: &Facts) -> Vec<Account> {
    let rules = rules_of(f);
    let now = f.now.unwrap_or(0);
    let mut out = Vec::new();
    for (name, uid, gid, home, shell) in &f.accts {
        let can_login = is_login_shell(shell);
        let regular = (1000..60000).contains(uid);
        // an account without a login shell is only worth a row when something else could let it in
        // (a usable password or SSH keys); locked service accounts such as build users are noise
        let usable_pw = f.sh.get(name).is_some_and(|(st, _, _)| st == "set" || st == "empty");
        let has_keys = f.akeys.iter().any(|(u, _)| u == name) || f.ak_files.contains_key(name);
        if !(*uid == 0 || can_login || (regular && (usable_pw || has_keys))) {
            continue;
        }
        let mut roles = Vec::new();
        let mut flags = Vec::new();
        let mut notes = Vec::new();
        if *uid == 0 && name == "root" {
            roles.push("최고 관리자(root)".to_string());
        }
        if *uid == 0 && name != "root" {
            roles.push("UID 0 (root 와 같음)".to_string());
            flags.push("root 가 아닌데 UID 0 입니다 — root 와 똑같은 권한".to_string());
        }
        let mut my_groups: Vec<String> = Vec::new();
        for (g, ggid, members) in &f.groups {
            if members.iter().any(|m| m == name) || ggid == gid {
                my_groups.push(g.clone());
                if let Some((_, label)) = ADMIN_GROUPS.iter().find(|(n, _)| n == g) {
                    roles.push(label.to_string());
                }
            }
        }
        for r in &rules {
            let applies = r.who == *name || r.who.strip_prefix('%').is_some_and(|g| my_groups.iter().any(|m| m == g));
            if applies && r.nopasswd {
                roles.push(if r.all { "sudo: 비밀번호 없이 모든 명령".to_string() } else { format!("sudo: 비밀번호 없이 {}", r.cmds.join(", ")) });
            } else if applies && r.who == *name && r.all {
                roles.push("sudo: 모든 명령 (비밀번호 필요)".to_string());
            }
        }
        roles.dedup();
        if f.org_accts.iter().any(|a| a == name) {
            notes.push(org_account_note(&f.org_label, org_role_of(f, name)));
        }
        let (password, pw_changed, expires) = match f.sh.get(name) {
            Some((state, ch, exp)) => (state.clone(), ch.filter(|d| *d > 0).map(|d| d * DAY), exp.filter(|d| *d > 0).map(|d| d * DAY)),
            None => ((if f.shadow { "none" } else { "unknown" }).to_string(), None, None),
        };
        if *uid != 0 && *uid < 1000 && can_login {
            // some packages create their account with a shell on purpose; such an account is only
            // suspicious when it could actually be logged into (a password or SSH keys)
            let pkg = PKG_SHELL.iter().find(|(n, _)| n == name);
            let usable = matches!(password.as_str(), "set" | "empty") || f.akeys.iter().any(|(u, _)| u == name) || f.ak_files.get(name) == Some(&false);
            match pkg {
                Some((_, what)) if !usable && f.shadow => notes.push(format!("{what} 패키지가 만드는 계정이라 로그인 셸이 있는 것이 정상입니다 (비밀번호 잠김, SSH 키 없음)")),
                Some((_, what)) => flags.push(format!("{what} 패키지 계정인데 {} — 직접 설정한 게 아니라면 확인하세요", if f.shadow { "비밀번호나 SSH 키로 로그인할 수 있습니다" } else { "로그인 가능한지 확인하지 못했습니다" })),
                None => flags.push(format!("시스템 계정 번호(UID {uid})인데 로그인 셸({shell})이 있습니다 — 직접 만든 게 아니라면 확인하세요")),
            }
        }
        if password == "empty" {
            flags.push("비밀번호가 비어 있습니다 — 비밀번호 없이 로그인될 수 있습니다".to_string());
        }
        if let Some(e) = expires {
            notes.push(if e <= now { "계정 사용 기간이 끝났습니다 (로그인 불가)".to_string() } else { "계정 종료일이 정해져 있습니다".to_string() });
        }
        if let Some(ch) = pw_changed {
            if now > 0 && ch + 7 * DAY >= now {
                notes.push("최근 7일 안에 비밀번호가 설정·변경되었습니다".to_string());
            }
        }
        let home_created = f.home_birth.get(name).copied();
        if let Some(b) = home_created {
            if now > 0 && b + 7 * DAY >= now {
                notes.push("최근 7일 안에 홈 폴더가 만들어졌습니다".to_string());
            }
        }
        let keys = match f.ak_files.get(name) {
            Some(false) => None,
            _ => Some(f.akeys.iter().filter(|(u, _)| u == name).map(|(_, k)| k.clone()).collect::<Vec<_>>()),
        };
        if let Some(ks) = &keys {
            for k in ks {
                if k.kind == "DSA" {
                    flags.push(format!("DSA 키가 있습니다 ({}): 오래되어 안전하지 않은 방식", k.comment));
                } else if k.kind == "RSA" && k.bits < 2048 {
                    flags.push(format!("RSA {}비트 키가 있습니다 ({}): 너무 짧습니다", k.bits, k.comment));
                }
            }
        }
        let logged_in = f.who.iter().any(|w| w.split_whitespace().next() == Some(name.as_str()));
        out.push(Account {
            name: name.clone(),
            uid: *uid,
            gid: *gid,
            comment: f.gecos.get(name).cloned().unwrap_or_default(),
            shell: shell.clone(),
            home: home.clone(),
            can_login,
            roles,
            password,
            pw_changed,
            expires,
            last_login: f.last.get(name).cloned(),
            last_checked: f.last_ok,
            keys,
            home_created,
            logged_in,
            flags,
            notes,
        });
    }
    // root first, then by UID
    out.sort_by_key(|a| (a.uid != 0, a.uid));
    out
}

pub(crate) fn account_checks(accts: &[Account], c: &mut Vec<Check>) {
    if accts.is_empty() {
        return;
    }
    let flagged: Vec<&Account> = accts.iter().filter(|a| !a.flags.is_empty()).collect();
    if flagged.is_empty() {
        c.push(check(Grade::Good, format!("계정 {}개를 살펴봤고 이상한 점이 없습니다", accts.len()), "아래 '계정 현황'에서 각 계정의 권한·키·마지막 로그인을 확인하세요. 모르는 계정이 있다면 직접 만든 것인지 꼭 확인하세요."));
    } else {
        let d = flagged.iter().map(|a| format!("{}: {}", a.name, a.flags.join(" / "))).collect::<Vec<_>>().join("\n");
        c.push(check(Grade::Warn, format!("확인이 필요한 계정이 있습니다: {}", list(&flagged.iter().map(|a| a.name.clone()).collect::<Vec<_>>(), 5)), d).fix("직접 만든 계정이 아니라면 침입으로 생긴 계정일 수 있습니다. 잠그기: sudo usermod -L -e 1 계정 · 지우기: sudo userdel -r 계정"));
    }
}

// ---- the checklist ---------------------------------------------------------------------------

/// Each item, by its "all good" wording: how it reads when it is a problem, how it reads when it
/// could not be checked, and where its details are.
const ITEMS: &[(&str, &str, &str, &str, &str)] = &[
    ("SSH 비밀번호 대입 공격에 대비됨", "SSH 비밀번호 대입 공격에 대비되지 않음", "SSH 비밀번호 대입 공격 대비", "ssh", "비밀번호 로그인|키보드 입력"),
    ("root 로 바로 로그인할 수 없음", "root 로 바로 로그인할 수 있음", "root 직접 로그인", "ssh", "root"),
    ("방화벽이 켜져 있고 기본이 차단", "방화벽이 제대로 막고 있지 않음", "방화벽", "firewall", "방화벽"),
    ("위험한 서비스가 바깥에 열려 있지 않음", "위험한 서비스가 바깥에 열려 있음", "바깥에 열린 위험한 서비스", "ports", "서버 밖에서|막고 있는지"),
    ("대기 중인 보안 업데이트 없음", "설치하지 않은 보안 업데이트 있음", "대기 중인 보안 업데이트", "updates", "보안 업데이트|업데이트"),
    ("보안 업데이트 자동 설치", "보안 업데이트를 자동으로 설치하지 않음", "보안 업데이트 자동 설치", "updates", "자동"),
    ("비밀번호 없는 계정·숨은 root 계정 없음", "비밀번호 없는 계정이나 숨은 root 계정 있음", "비밀번호 없는 계정·숨은 root 계정", "accounts", "UID 0|비어 있는"),
    ("비밀번호 없이 모든 명령을 sudo 하는 계정 없음", "비밀번호 없이 모든 명령을 sudo 하는 계정 있음", "비밀번호 없는 sudo", "accounts", "비밀번호 없이 모든 명령|빠져나갈|sudo 설정|authenticate"),
    ("확인이 필요한 계정 없음", "확인이 필요한 계정 있음", "확인이 필요한 계정", "accounts-table", "확인이 필요한 계정"),
    ("IPv6 연결도 방화벽이 검사", "IPv6 연결은 방화벽이 검사하지 않음", "IPv6 방화벽", "ports", "IPv6"),
];

fn item(label: &str, state: &str, note: impl Into<String>) -> Baseline {
    let (label, section, find) = match ITEMS.iter().find(|i| i.0 == label) {
        Some((ok, bad, topic, sec, find)) => (
            match state {
                "ok" => *ok,
                "bad" => *bad,
                _ => *topic,
            },
            *sec,
            *find,
        ),
        None => (label, "", ""),
    };
    Baseline { label: label.to_string(), state: state.to_string(), note: note.into(), section: section.to_string(), find: find.to_string() }
}

pub(crate) fn baseline(f: &Facts, ssh: Option<&SshdStatus>, fw: Option<&FirewallStatus>, accts: &[Account]) -> Vec<Baseline> {
    let mut b = Vec::new();
    let pw = password_login(ssh);
    let f2b_ssh = f.reached("login") && f.f2b_bin && f.f2b_active.as_deref() == Some("active") && f.f2b_jails.as_deref().map_or(true, |j| j.contains("sshd"));
    b.push(match pw {
        Some(false) => item("SSH 비밀번호 대입 공격에 대비됨", "ok", "SSH 는 키로만 로그인합니다"),
        Some(true) if f2b_ssh => item("SSH 비밀번호 대입 공격에 대비됨", "ok", "비밀번호 로그인이 켜져 있지만 fail2ban 이 반복 시도를 막습니다"),
        Some(true) => item("SSH 비밀번호 대입 공격에 대비됨", "bad", "비밀번호 로그인이 켜져 있고 반복 시도를 막는 장치(fail2ban)가 없습니다"),
        None => item("SSH 비밀번호 대입 공격에 대비됨", "unknown", "SSH 설정을 읽지 못했습니다"),
    });
    b.push(match effective(ssh, "permitrootlogin") {
        Some("yes") => item("root 로 바로 로그인할 수 없음", "bad", "PermitRootLogin yes"),
        Some("no") => item("root 로 바로 로그인할 수 없음", "ok", "PermitRootLogin no"),
        Some(v) => item("root 로 바로 로그인할 수 없음", "ok", format!("PermitRootLogin {v}: 비밀번호로는 불가, 키로만")),
        None => item("root 로 바로 로그인할 수 없음", "unknown", "SSH 설정을 읽지 못했습니다"),
    });
    b.push(match fw {
        Some(x) if matches!(x.admin, Admin::Root | Admin::Sudo) => {
            if crate::audit::raw_firewall(x) {
                item("방화벽이 켜져 있고 기본이 차단", "unknown", "nftables/iptables 로 직접 관리하는 서버라 ESS 가 규칙을 읽지 못했습니다")
            } else if x.backend.is_none() {
                item("방화벽이 켜져 있고 기본이 차단", "bad", "방화벽 프로그램이 없습니다")
            } else if !crate::audit::switched_on(x) {
                item("방화벽이 켜져 있고 기본이 차단", "bad", "방화벽이 꺼져 있습니다")
            } else if !crate::audit::blocks_rest(x) {
                item("방화벽이 켜져 있고 기본이 차단", "bad", "들어오는 연결의 기본이 허용입니다")
            } else {
                item("방화벽이 켜져 있고 기본이 차단", "ok", format!("허용 규칙 {}개", x.rules.iter().filter(|r| !r.v6).count()))
            }
        }
        _ => item("방화벽이 켜져 있고 기본이 차단", "unknown", "관리자 권한이 있어야 읽을 수 있습니다"),
    });
    if !f.complete {
        for l in ["위험한 서비스가 바깥에 열려 있지 않음", "대기 중인 보안 업데이트 없음", "보안 업데이트 자동 설치", "비밀번호 없는 계정·숨은 root 계정 없음", "비밀번호 없이 모든 명령을 sudo 하는 계정 없음", "확인이 필요한 계정 없음"] {
            b.push(item(l, "unknown", "점검이 끝까지 돌지 않았습니다"));
        }
        return b;
    }
    // dangerous services reachable from outside
    if !f.listens_known {
        b.push(item("위험한 서비스가 바깥에 열려 있지 않음", "unknown", "열린 포트를 읽지 못했습니다"));
    } else {
        let mut open = Vec::new();
        let mut unsure = Vec::new();
        for l in f.listens.iter().filter(|l| l.scope != Scope::Loopback) {
            let Some(r) = RISKY.iter().find(|r| r.port == l.port) else { continue };
            if l.proto == "udp" && !matches!(l.port, 111 | 2049) {
                continue;
            }
            match cover(fw, l.port, &l.proto) {
                Cover::Open => open.push(format!("{}({})", r.name, l.port)),
                Cover::Unknown => unsure.push(format!("{}({})", r.name, l.port)),
                _ => {}
            }
        }
        open.dedup();
        unsure.dedup();
        b.push(if !open.is_empty() {
            item("위험한 서비스가 바깥에 열려 있지 않음", "bad", format!("열려 있음: {}", open.join(", ")))
        } else if !unsure.is_empty() {
            item("위험한 서비스가 바깥에 열려 있지 않음", "unknown", format!("방화벽이 막는지 확인 못 함: {}", unsure.join(", ")))
        } else {
            item("위험한 서비스가 바깥에 열려 있지 않음", "ok", "DB·Redis·Telnet·FTP 등이 바깥에서 닿지 않습니다")
        });
    }
    b.push(match (f.security_upgrades, f.upgrades) {
        (Some(0), _) => item("대기 중인 보안 업데이트 없음", "ok", ""),
        (Some(n), _) => item("대기 중인 보안 업데이트 없음", "bad", format!("보안 업데이트 {n}개가 기다리고 있습니다")),
        (None, Some(n)) => item("대기 중인 보안 업데이트 없음", "unknown", format!("업데이트 {n}개가 있지만, 이 배포판의 목록은 보안 업데이트를 따로 표시하지 않습니다")),
        _ => item("대기 중인 보안 업데이트 없음", "unknown", "서버에 저장된 패키지 목록이 없어 셀 수 없습니다"),
    });
    match f.pm.as_deref() {
        Some("apt") if f.unatt_bin && f.unatt_on => b.push(item("보안 업데이트 자동 설치", "ok", "unattended-upgrades 가 켜져 있습니다")),
        Some("apt") => b.push(item("보안 업데이트 자동 설치", "bad", if f.unatt_bin { "unattended-upgrades 가 설치되어 있지만 꺼져 있습니다" } else { "unattended-upgrades 가 없습니다" })),
        Some("dnf") if f.unatt_bin && f.unatt_on => b.push(item("보안 업데이트 자동 설치", "ok", "dnf-automatic 이 켜져 있습니다")),
        Some("dnf") => b.push(item("보안 업데이트 자동 설치", "bad", if f.unatt_bin { "dnf-automatic 이 설치되어 있지만 꺼져 있습니다" } else { "dnf-automatic 이 없습니다" })),
        _ => b.push(item("보안 업데이트 자동 설치", "unknown", "이 패키지 관리자는 자동 설치 여부를 확인하지 않습니다")),
    }
    b.push(if !f.uid0.is_empty() || !f.empty_pw.is_empty() {
        let mut v: Vec<String> = f.uid0.iter().map(|u| format!("{u}(UID 0)")).collect();
        v.extend(f.empty_pw.iter().map(|u| format!("{u}(빈 비밀번호)")));
        item("비밀번호 없는 계정·숨은 root 계정 없음", "bad", v.join(", "))
    } else if !f.shadow {
        item("비밀번호 없는 계정·숨은 root 계정 없음", "unknown", "/etc/shadow 를 읽으려면 관리자 권한이 필요합니다")
    } else {
        item("비밀번호 없는 계정·숨은 root 계정 없음", "ok", "")
    });
    b.push(if !f.sudoers_read && f.raw.contains_key("ELEVATE") {
        item("비밀번호 없이 모든 명령을 sudo 하는 계정 없음", "ok", "sudo 가 설치되어 있지 않습니다")
    } else if !f.sudoers_read {
        item("비밀번호 없이 모든 명령을 sudo 하는 계정 없음", "unknown", "/etc/sudoers 를 읽으려면 관리자 권한이 필요합니다")
    } else {
        let mut who: Vec<String> = rules_of(f).into_iter().filter(|r| r.nopasswd && (r.all || r.cmds.iter().any(|c| escapes(c)))).map(|r| r.who).collect();
        if !f.sudo_noauth.is_empty() {
            who.push(if f.sudo_noauth.iter().any(|l| noauth_global(l)) { "모든 계정(Defaults !authenticate)".to_string() } else { "일부 계정(Defaults !authenticate)".to_string() });
        }
        if who.is_empty() {
            item("비밀번호 없이 모든 명령을 sudo 하는 계정 없음", "ok", "")
        } else {
            item("비밀번호 없이 모든 명령을 sudo 하는 계정 없음", "bad", format!("해당: {}", who.join(", ")))
        }
    });
    let flagged: Vec<String> = accts.iter().filter(|a| !a.flags.is_empty()).map(|a| a.name.clone()).collect();
    b.push(if accts.is_empty() {
        item("확인이 필요한 계정 없음", "unknown", "계정 목록을 읽지 못했습니다")
    } else if flagged.is_empty() {
        item("확인이 필요한 계정 없음", "ok", format!("계정 {}개 확인", accts.len()))
    } else {
        item("확인이 필요한 계정 없음", "bad", format!("확인 필요: {}", flagged.join(", ")))
    });
    if let Some(g) = ipv6_gap(f, fw) {
        b.push(if g { item("IPv6 연결도 방화벽이 검사", "bad", "ufw 의 IPV6=no: IPv6 로 오는 연결은 검사하지 않습니다") } else { item("IPv6 연결도 방화벽이 검사", "ok", "") });
    }
    b
}

/// `Some(true)`: ufw is on but leaves IPv6 alone while something listens on IPv6.
/// `None`: does not apply (no ufw, IPv6 off, nothing on IPv6) or cannot tell.
pub(crate) fn ipv6_gap(f: &Facts, fw: Option<&FirewallStatus>) -> Option<bool> {
    let fw = fw?;
    if fw.backend != Some(crate::firewall::FwBackend::Ufw) || !fw.active {
        return None;
    }
    if f.sysctl.get("net.ipv6.conf.all.disable_ipv6").map(String::as_str) == Some("1") {
        return None;
    }
    if !f.listens.iter().any(|l| l.v6 && l.scope != Scope::Loopback) {
        return None;
    }
    Some(!f.ufw_ipv6?)
}

// ---- permissions of the files that decide who may log in or become root ----------------------

fn owner_parts(owner: &str) -> (&str, &str) {
    owner.split_once(':').unwrap_or((owner, ""))
}

/// `path mode owner:group` lines (from `stat`) → the ones whose permissions are too open.
/// `group_ok`: group names that may legitimately read/hold the file.
fn loose(items: &[(String, u32, String)], other_bits: u32, group_ok: &[&str], group_read_ok: bool) -> Vec<String> {
    let mut out = Vec::new();
    for (path, m, owner) in items {
        let (user, group) = owner_parts(owner);
        let mut why = Vec::new();
        if user != "root" {
            why.push("소유자가 root 가 아님");
        }
        if m & other_bits != 0 {
            why.push(if other_bits & 0o002 != 0 && other_bits & 0o005 == 0 { "누구나 수정 가능" } else { "아무나 접근 가능" });
        }
        if m & 0o020 != 0 && group != "root" {
            why.push("그룹이 수정 가능");
        }
        if !group_read_ok && m & 0o040 != 0 && !group_ok.contains(&group) {
            why.push("그룹이 읽을 수 있음");
        }
        if !why.is_empty() {
            out.push(format!("{path} ({}, {owner}) — {}", mode_text(*m), why.join(", ")));
        }
    }
    out
}

pub(crate) fn sudoers_d_check(f: &Facts, c: &mut Vec<Check>) {
    if f.sudoers_d.is_empty() {
        return;
    }
    let bad = loose(&f.sudoers_d, 0o002, &[], true);
    let targets: Vec<(String, &'static str)> = f.sudoers_d.iter().filter(|(_, m, _)| m & 0o022 != 0).map(|(p, _, _)| (p.clone(), "go-w")).collect();
    if bad.is_empty() {
        c.push(check(Grade::Good, "sudoers.d 폴더와 파일의 권한이 정상입니다", ""));
    } else {
        c.push(
            check(Grade::Warn, "sudoers.d 의 권한이 느슨해 누군가 sudo 규칙을 바꿀 수 있습니다", bad.join("\n"))
                .fix("sudo chown root:root 파일 && sudo chmod 440 파일 (폴더는 sudo chmod 755 /etc/sudoers.d). 규칙 파일을 아무나 고칠 수 있으면 곧바로 root 권한이 넘어갑니다.")
                .maybe(chmod_remedy("권한 줄이기", &targets)),
        );
    }
}

pub(crate) fn host_key_check(f: &Facts, c: &mut Vec<Check>) {
    if f.host_keys.is_empty() {
        return;
    }
    // other bits never; RHEL ships them 640 root:ssh_keys
    let bad = loose(&f.host_keys, 0o007, &["root", "ssh_keys"], false);
    let targets: Vec<(String, &'static str)> = f.host_keys.iter().filter(|(_, m, _)| m & 0o007 != 0).map(|(p, _, _)| (p.clone(), "o-rwx")).collect();
    if bad.is_empty() {
        c.push(check(Grade::Good, "SSH 호스트 키(개인 키) 파일의 권한이 정상입니다", ""));
    } else {
        c.push(
            check(Grade::Warn, "SSH 호스트 키(개인 키) 파일의 권한이 잘못되어 있습니다", format!("{}\n이 키가 새면 누구든 이 서버인 척할 수 있습니다(접속 내용 가로채기).", bad.join("\n")))
                .fix("sudo chown root:root /etc/ssh/ssh_host_*_key && sudo chmod 600 /etc/ssh/ssh_host_*_key (키를 이미 남이 읽었을 수 있다면 새로 만드는 것이 안전합니다)")
                .maybe(chmod_remedy("권한 줄이기", &targets)),
        );
    }
}

pub(crate) fn sshd_conf_d_check(f: &Facts, c: &mut Vec<Check>) {
    if f.sshd_conf_d.is_empty() {
        return;
    }
    let bad = loose(&f.sshd_conf_d, 0o002, &[], true);
    let targets: Vec<(String, &'static str)> = f.sshd_conf_d.iter().filter(|(_, m, _)| m & 0o022 != 0).map(|(p, _, _)| (p.clone(), "go-w")).collect();
    if bad.is_empty() {
        c.push(check(Grade::Good, "sshd_config.d 폴더와 설정 파일의 권한이 정상입니다", ""));
    } else {
        c.push(
            check(Grade::Warn, "sshd_config.d 의 설정 파일을 다른 사용자가 바꿀 수 있습니다", format!("{}\n여기를 고칠 수 있으면 SSH 서버 설정(예: 비밀번호 로그인, root 로그인)을 몰래 바꿀 수 있습니다.", bad.join("\n")))
                .fix("sudo chown root:root 파일 && sudo chmod 644 파일 (폴더는 sudo chmod 755 /etc/ssh/sshd_config.d)")
                .maybe(chmod_remedy("권한 줄이기", &targets)),
        );
    }
}

pub(crate) fn home_perm_check(f: &Facts, c: &mut Vec<Check>) {
    let bad: Vec<String> = f.home_perms.iter().filter(|(_, m)| m & 0o022 != 0).map(|(u, m)| format!("{u}: 홈 폴더 권한 {} (다른 사람이 수정할 수 있음)", mode_text(*m))).collect();
    if bad.is_empty() {
        return;
    }
    c.push(
        check(Grade::Warn, "다른 사용자가 고칠 수 있는 홈 폴더가 있습니다", format!("{}\n홈 폴더를 고칠 수 있으면 그 계정의 .ssh 나 .bashrc 를 바꿔 계정을 가로챌 수 있습니다.", bad.join("\n")))
            .fix("sudo chmod 750 /home/계정 (남이 읽지 못하게 하려면 700)")
            .maybe(chmod_remedy("쓰기 권한 줄이기", &f.home_perms.iter().filter(|(_, m)| m & 0o022 != 0).map(|(u, _)| (format!("~{u}"), "go-w")).collect::<Vec<_>>())),
    );
}

pub(crate) fn plain_key_check(f: &Facts, c: &mut Vec<Check>) {
    if f.plain_keys.is_empty() {
        return;
    }
    let lines: Vec<String> = f.plain_keys.iter().map(|(u, p)| format!("{u}: {p}")).collect();
    c.push(
        check(Grade::Info, "비밀번호(암호)로 보호되지 않은 개인 키가 서버에 저장되어 있습니다", format!("{}\n(키 내용은 읽지 않고 파일 머리말만 확인했습니다.) 서버가 뚫리면 이 키로 다른 서버에도 들어갈 수 있습니다. 다른 서버로 접속하는 데 꼭 필요한 키가 아니라면 지우세요.", lines.join("\n")))
            .fix("필요 없으면 삭제, 필요하면 ssh-keygen -p -f 키파일 로 암호를 거세요."),
    );
}

// ---- operating system and package sources ---------------------------------------------------

/// A release that no longer gets security updates (as far as the free channels go).
/// The dates are fixed here (checked 2026-12-27), so look them over before each release.
pub(crate) fn eol_note(id: &str, ver: &str) -> Option<&'static str> {
    let major = |s: &str| s.split('.').next().and_then(|x| x.parse::<u32>().ok());
    match id {
        "ubuntu" => {
            let eol = ["12.04", "14.04", "16.04", "18.04", "20.04", "20.10", "21.04", "21.10", "22.10", "23.04", "23.10", "24.10", "25.04", "25.10"];
            if !eol.contains(&ver) {
                return None;
            }
            Some(if matches!(ver, "16.04" | "18.04" | "20.04") { "무료 보안 업데이트가 끝났습니다(유료 Ubuntu Pro/ESM 을 쓰면 계속 받을 수 있습니다)." } else { "보안 업데이트가 끝났습니다." })
        }
        "debian" => major(ver).filter(|m| *m <= 11).map(|_| "보안 업데이트가 끝났습니다."),
        "centos" => major(ver).filter(|m| *m <= 8).map(|_| "보안 업데이트가 끝났습니다."),
        "rhel" => major(ver).filter(|m| *m <= 7).map(|_| "일반 보안 업데이트가 끝났습니다(유료 연장 지원 제외)."),
        "fedora" => major(ver).filter(|m| *m <= 43).map(|_| "보안 업데이트가 끝났습니다."),
        "ol" => major(ver).filter(|m| *m <= 7).map(|_| "일반 보안 업데이트가 끝났습니다(유료 연장 지원 제외)."),
        // Amazon Linux: "2" ended 2026-06-30, the first one has year numbers ("2018.03")
        "amzn" => major(ver).filter(|m| *m == 2 || (2000..2023).contains(m)).map(|_| "보안 업데이트가 끝났습니다."),
        "opensuse-leap" => major(ver).filter(|m| *m == 15 || *m == 42).map(|_| "보안 업데이트가 끝났습니다."),
        // SLES 12 and older, and 15 up to SP6 ("15.6", ended 2025-12-31); 15 SP7 and 16 are still supported
        "sles" | "sles_sap" | "sled" => {
            let mut p = ver.split('.').map(|x| x.parse::<u32>().ok());
            let (maj, sp) = (p.next().flatten()?, p.next().flatten().unwrap_or(0));
            (maj <= 14 && maj != 0 || maj == 15 && sp <= 6).then_some("일반 보안 업데이트가 끝났습니다(유료 연장 지원 제외).")
        }
        "alpine" => {
            let mut p = ver.split('.').map(|x| x.parse::<u32>().ok());
            let (maj, min) = (p.next().flatten()?, p.next().flatten()?);
            (maj < 3 || (maj == 3 && min <= 21)).then_some("보안 업데이트가 끝났습니다.")
        }
        _ => None,
    }
}

pub(crate) fn eol_check(f: &Facts, c: &mut Vec<Check>) {
    let (Some(id), Some(ver)) = (f.os_id.as_deref(), f.os_version.as_deref()) else { return };
    let Some(note) = eol_note(id, ver) else { return };
    let name = f.os.clone().unwrap_or_else(|| format!("{id} {ver}"));
    c.push(
        check(Grade::Warn, format!("지원이 끝난 운영체제입니다: {name}"), format!("{note} 새로 발견되는 취약점이 고쳐지지 않으므로 업데이트를 해도 위험이 남습니다."))
            .fix("지원되는 새 버전으로 업그레이드(예: do-release-upgrade)하거나 새 서버로 옮기세요. 당장 어렵다면 인터넷에서 접근할 수 있는 포트를 최소로 줄이세요."),
    );
}

pub(crate) fn repo_sig_check(f: &Facts, c: &mut Vec<Check>) {
    if f.repo_unsigned.is_empty() {
        return;
    }
    c.push(
        check(Grade::Warn, "패키지 저장소가 서명 검사를 건너뜁니다", format!("{}\n서명을 검사하지 않으면 중간에서 바꿔치기한 패키지도 그대로 설치됩니다.", f.repo_unsigned.join("\n")))
            .fix("해당 저장소의 서명 키(gpg)를 등록하고 trusted=yes / allow-insecure / gpgcheck=0 설정을 지우세요."),
    );
}

/// A recommendation (never a finding): without the audit daemon the server keeps no record of which commands
/// were run by whom, so after an incident there is nothing to look at.
pub(crate) fn auditd_check(f: &Facts, c: &mut Vec<Check>) {
    let (title, detail) = match f.auditd.as_deref() {
        Some("missing") => ("감사(auditd)가 설치되어 있지 않습니다 — 설치를 권장합니다", "감사 기능이 없으면 누가 어떤 명령을 실행했는지 서버에 남지 않아, 문제가 생겨도 되짚기 어렵습니다. 여러 사람이 쓰는 서버라면 켜 두는 것을 권장합니다."),
        Some("stopped") => ("감사(auditd)가 설치되어 있지만 꺼져 있습니다", "꺼져 있는 동안은 누가 어떤 명령을 실행했는지 남지 않습니다."),
        _ => return,
    };
    c.push(check(Grade::Info, title, detail).fix("sudo apt install auditd (또는 sudo dnf install audit) 후 sudo systemctl enable --now auditd. 설치 뒤 '서버 로그'의 '감사 로그'에서 볼 수 있습니다."));
}

// ---- extra SSH settings ---------------------------------------------------------------------

pub(crate) fn ssh_extra_checks(ssh: Option<&SshdStatus>, c: &mut Vec<Check>) {
    let Some(s) = ssh.filter(|s| s.effective.is_some()) else { return };
    let fix = "서버 목록에서 이 서버를 우클릭 → 'SSH 설정', 또는 sshd_config 를 직접 고친 뒤 sudo sshd -t && sudo systemctl reload sshd.";
    if effective(ssh, "strictmodes") == Some("no") {
        c.push(check(Grade::Warn, "StrictModes 가 꺼져 있습니다 (키·폴더 권한을 검사하지 않음)", "켜져 있으면 홈 폴더나 ~/.ssh 를 남이 고칠 수 있을 때 그 키를 거부합니다. 꺼 두면 느슨한 권한의 키도 그대로 받아들입니다.").fix(fix).remedy(Remedy::sshd("StrictModes 켜기", &[("StrictModes", "yes")], &["sshd 설정에 StrictModes yes 를 씁니다.", "홈 폴더나 ~/.ssh 를 남이 고칠 수 있는 계정의 키는 거부됩니다. 그런 계정이 있으면 먼저 '계정 · 권한'의 권한 항목을 고치세요(고친 뒤 로그인이 안 되면 서버가 스스로 되돌립니다).", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])));
    }
    if effective(ssh, "hostbasedauthentication") == Some("yes") {
        c.push(check(Grade::Warn, "호스트 기반 인증(HostbasedAuthentication)이 켜져 있습니다", "다른 서버가 '믿을 수 있는 호스트'라는 이유만으로 사용자를 들여보냅니다. 그 서버 하나가 뚫리면 이 서버도 뚫립니다.").fix(fix).remedy(Remedy::sshd("호스트 기반 인증 끄기", &[("HostbasedAuthentication", "no")], &["sshd 설정에 HostbasedAuthentication no 를 씁니다.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])));
    }
    if effective(ssh, "ignorerhosts") == Some("no") {
        c.push(check(Grade::Warn, "예전 방식의 .rhosts 파일을 무시하지 않습니다 (IgnoreRhosts no)", ".rhosts/.shosts 파일에 적힌 호스트를 믿고 들여보낼 수 있습니다.").fix(fix).remedy(Remedy::sshd("IgnoreRhosts 켜기", &[("IgnoreRhosts", "yes")], &["sshd 설정에 IgnoreRhosts yes 를 씁니다.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])));
    }
    match effective(ssh, "loglevel") {
        Some(v @ ("quiet" | "fatal")) => c.push(check(Grade::Warn, format!("SSH 로그 수준이 매우 낮습니다 (LogLevel {})", v.to_ascii_uppercase()), "로그인 실패·성공 기록이 거의 남지 않아, 공격을 받아도 알아채거나 되짚기 어렵습니다. 보통 INFO 를 씁니다.").fix(fix).remedy(Remedy::sshd("로그 수준 올리기", &[("LogLevel", "INFO")], &["sshd 설정에 LogLevel {LogLevel} 를 씁니다. 로그인 성공·실패가 로그에 남습니다.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."]).with_params("/etc/ssh/sshd_config.d/00-ess.conf", vec![Param::choice("LogLevel", "로그 수준", &["INFO", "VERBOSE"], "INFO", Some(&v.to_ascii_uppercase()))]))),
        Some("error") => c.push(check(Grade::Info, "SSH 로그 수준이 낮습니다 (LogLevel ERROR)", "오류만 기록합니다. 로그인 성공·실패 기록을 남기려면 INFO 로 두세요.")),
        _ => {}
    }
    if s.has_match {
        c.push(check(Grade::Info, "Match 블록이 있어 일부 값은 접속하는 사용자·주소에 따라 달라집니다", "여기 보이는 SSH 설정값은 지금 접속한 계정 기준입니다. 다른 계정이나 다른 주소에서는 Match 블록이 값을 바꿀 수 있으니 설정 파일의 Match 부분도 확인하세요."));
    }
}

// ---- umask, warning banner, at --------------------------------------------------------------

/// What new files get by default. Group write open is common (one private group per user), other write open is not.
pub(crate) fn umask_check(f: &Facts, c: &mut Vec<Check>) {
    let fix = "sudo 로 /etc/login.defs 의 UMASK 와 /etc/profile(또는 /etc/bashrc)의 umask 를 022 로(더 막으려면 027) 바꾸세요. 이미 만들어진 파일에는 영향이 없고, 새 로그인부터 적용됩니다.";
    if f.umask.is_empty() {
        // nothing written: the distribution's default (usually 022) applies, not worth a line
        return;
    }
    let lines: Vec<String> = f.umask.iter().map(|(file, how, m)| format!("{file}: {how} {m:03o}")).collect();
    let other_open: Vec<&String> = f.umask.iter().filter(|(_, _, m)| m & 0o002 == 0).map(|(file, _, _)| file).collect();
    let group_open = f.umask.iter().any(|(_, _, m)| m & 0o020 == 0);
    if !other_open.is_empty() {
        c.push(check(Grade::Warn, "기본 umask 가 느슨해 새 파일을 아무나 고칠 수 있습니다", format!("{}\n새로 만든 파일에 다른 사용자의 쓰기 권한이 붙는 값(002 보다 느슨)입니다. 보통 022 이상으로 둡니다.", lines.join("\n"))).fix(fix));
    } else if group_open {
        c.push(check(Grade::Info, "기본 umask 에 그룹 쓰기가 열려 있는 값이 있습니다 (002)", format!("{}\n사용자마다 개인 그룹을 쓰는 배포판(RHEL 계열)의 기본 동작이면 정상입니다. 다른 사람과 그룹을 공유하는 계정이 있다면 022 로 더 막으세요.", lines.join("\n"))).fix(fix));
    } else {
        c.push(check(Grade::Good, "기본 umask 가 022 이상으로 막혀 있습니다", lines.join("\n")));
    }
}

/// The warning shown before login (what the usual hardening lists ask for). Only the SSH banner decides: the
/// text of /etc/issue* is shown but not judged, a distribution's own name there is not a warning.
pub(crate) fn banner_check(f: &Facts, c: &mut Vec<Check>) {
    let Some((path, n)) = &f.banner else { return };
    let others: Vec<String> = f.issues.iter().map(|(p, n)| format!("{p}: 내용 {n}줄")).collect();
    let fix = "경고 문구를 /etc/issue.net 에 적고(예: 허가받지 않은 접속 금지) sshd_config 에 Banner /etc/issue.net 을 넣은 뒤 sudo sshd -t && sudo systemctl reload sshd. 서버 목록에서 우클릭 → 'SSH 설정'에서도 볼 수 있습니다.";
    if path != "none" && *n > 0 {
        c.push(check(Grade::Good, "SSH 접속 경고 배너가 설정되어 있습니다", format!("Banner {path} (내용 {n}줄)")));
    } else if path != "none" {
        c.push(check(Grade::Info, "SSH 접속 경고 배너 파일이 비어 있거나 없습니다", format!("Banner {path} 로 지정되어 있지만 내용이 없습니다.")).fix(fix).remedy(Remedy::banner()));
    } else {
        let more = if others.is_empty() { String::new() } else { format!("\n{} (내용만 보여 드리고 판단하지는 않습니다)", others.join(" · ")) };
        c.push(check(Grade::Info, "SSH 접속 경고 배너가 설정되어 있지 않습니다", format!("접속하는 사람에게 '허가받지 않은 접속 금지' 같은 경고를 보여 주지 않습니다. 보안 점검 기준에서 자주 요구하는 항목이며, 법적 대응에도 쓰입니다.{more}")).fix(fix).remedy(Remedy::banner()));
    }
}

/// `at` runs one-off jobs: its access lists are checked, not the jobs (the 예약 작업 page lists those).
pub(crate) fn at_check(f: &Facts, c: &mut Vec<Check>) {
    let Some(state) = f.at_state.as_deref() else { return };
    if state == "missing" {
        c.push(check(Grade::Good, "at(1회성 예약 실행)가 설치되어 있지 않습니다", "쓰지 않는 예약 실행 수단이 없어 공격에 쓰일 길이 하나 줄어 있습니다."));
        return;
    }
    let fix = "sudo 로 허용할 계정만 /etc/at.allow 에 적고(없으면 만들기) sudo chown root:root /etc/at.allow && sudo chmod 640 /etc/at.allow. 안 쓰면 sudo systemctl disable --now atd (또는 패키지 제거).";
    let mut problems: Vec<String> = Vec::new();
    for (path, m, owner, _) in &f.at_files {
        if m & 0o027 != 0 {
            problems.push(format!("{path} 권한 {} (640 이하여야 함)", mode_text(*m)));
        }
        if !owner.starts_with("root:") {
            problems.push(format!("{path} 소유자 {owner} (root 여야 함)"));
        }
    }
    let allow = f.at_files.iter().any(|(p, _, _, _)| p == "/etc/at.allow");
    let deny_lines = f.at_files.iter().find(|(p, _, _, _)| p == "/etc/at.deny").map(|(_, _, _, n)| *n);
    // with neither file only root may use at; an empty at.deny and no at.allow lets everybody
    let open_to_all = !allow && deny_lines == Some(0);
    let listing = || -> String { f.at_files.iter().map(|(p, m, o, n)| format!("{p} {} {o} (내용 {n}줄)", mode_text(*m))).collect::<Vec<_>>().join("\n") };
    if !problems.is_empty() {
        let targets: Vec<(String, &'static str)> = f.at_files.iter().filter(|(_, m, _, _)| m & 0o027 != 0).map(|(p, _, _, _)| (p.clone(), "g-w,o-rwx")).collect();
        c.push(check(Grade::Warn, "at 접근 제어 파일의 권한이 잘못되어 있습니다", format!("{}\n{}", problems.join("\n"), listing())).fix(fix).maybe(chmod_remedy("권한 줄이기", &targets)));
    } else if open_to_all {
        c.push(check(Grade::Warn, "at 를 모든 계정이 쓸 수 있습니다", format!("{}\nat.allow 가 없고 at.deny 가 비어 있으면 누구나 1회성 예약 작업을 만들 수 있습니다.", listing())).fix(fix).remedy(Remedy::at_allow()));
    } else if state == "running" {
        let who = if allow { "at.allow 에 적힌 계정만" } else { "root 만(또는 at.deny 에 없는 계정만)" };
        c.push(check(Grade::Info, "at(1회성 예약 실행)가 켜져 있습니다", format!("{who} 쓸 수 있도록 제한되어 있습니다. 쓰지 않는다면 꺼 두는 편이 안전합니다.\n{}", if f.at_files.is_empty() { "(접근 제어 파일 없음)".to_string() } else { listing() })).fix(fix));
    } else {
        c.push(check(Grade::Good, "at 는 설치되어 있지만 꺼져 있고, 접근 제어 파일에 문제가 없습니다", if f.at_files.is_empty() { String::new() } else { listing() }));
    }
}

// ---- identities, trust files, login files, idle timeout, /dev and logs ------------------------

/// Two accounts with one UID are one identity to the system; a PATH that runs programs from the current folder,
/// a loose /root, `.rhosts` trust.
pub(crate) fn identity_checks(f: &Facts, c: &mut Vec<Check>) {
    // UID 0 has its own finding
    let dup: Vec<String> = f.dup_uid.iter().filter(|(u, _)| u != "0").map(|(u, who)| format!("UID {u}: {who}")).collect();
    if !dup.is_empty() {
        c.push(
            check(Grade::Warn, "UID 가 같은 계정이 있습니다", format!("{}\n시스템은 같은 UID 를 한 사람으로 보므로, 한 계정으로 다른 계정의 파일과 프로세스를 마음대로 다룹니다. 누가 무엇을 했는지 기록으로도 구분되지 않습니다.", dup.join("\n")))
                .fix("sudo usermod -u 새UID 계정 (그 계정 소유의 파일은 sudo find / -xdev -uid 옛UID -exec chown 계정 {} + 로 함께 바꾸세요)").kisa(10));
    }
    if !f.path_dot.is_empty() {
        c.push(
            check(Grade::Warn, "root 의 PATH 에 현재 폴더(.)나 빈 항목이 들어 있습니다", format!("{}\nPATH 에 '.' 이나 빈 항목(::)이 있으면 어느 폴더에서든 그 폴더의 같은 이름 파일(예: ls)이 먼저 실행됩니다. 누군가 심어 둔 프로그램이 root 권한으로 돌 수 있습니다.", f.path_dot.join("\n")))
                .fix("해당 줄에서 '.' 과 빈 항목을 지우거나 PATH 의 맨 뒤로 옮기세요.").kisa(14));
    }
    if let Some((m, owner)) = &f.root_home {
        if m & 0o022 != 0 || !owner.starts_with("root:") {
            c.push(
                check(Grade::Warn, "root 홈 폴더(/root)의 권한이 느슨합니다", format!("/root {} {owner}\n다른 사용자가 root 의 홈 폴더를 고칠 수 있으면 root 의 .bashrc 등을 바꿔 root 권한을 얻을 수 있습니다.", mode_text(*m)))
                    .fix("sudo chown root:root /root && sudo chmod 700 /root")
                    .maybe(chmod_remedy("쓰기 권한 줄이기", &if m & 0o022 != 0 { vec![("/root".to_string(), "go-w")] } else { Vec::new() })),
            );
        }
    }
    let trust: Vec<String> = f.rhosts.iter().filter(|(_, n)| *n > 0).map(|(p, n)| format!("{p} ({n}줄)")).collect();
    if !trust.is_empty() {
        c.push(
            check(Grade::Warn, ".rhosts / hosts.equiv 로 접속을 믿어 주는 설정이 있습니다", format!("{}\n비밀번호 없이 다른 호스트·사용자를 믿어 주는 옛 방식(r 계열 서비스)입니다. 요즘에는 쓸 이유가 거의 없고, 한 곳이 뚫리면 번져 갑니다.", trust.join("\n")))
                .fix("파일을 지우세요(sudo rm /etc/hosts.equiv ~/.rhosts). r 계열 서비스(rsh·rlogin)도 쓰지 않는지 확인하세요.").kisa(27));
    }
}

/// Login files other users can edit run as that user at the next login.
pub(crate) fn login_file_checks(f: &Facts, c: &mut Vec<Check>) {
    if !f.env_perms.is_empty() {
        let lines: Vec<String> = f.env_perms.iter().map(|(p, m)| format!("{p} ({})", mode_text(*m))).collect();
        c.push(
            check(Grade::Warn, "다른 사용자가 고칠 수 있는 로그인 설정 파일이 있습니다", format!("{}\n.bashrc·.profile 같은 파일은 그 계정이 로그인할 때마다 실행됩니다. 남이 고칠 수 있으면 그 계정(root 라면 서버 전체)을 가로챌 수 있습니다.", lines.join("\n")))
                .fix("sudo chmod go-w 파일 (소유자도 그 계정이 맞는지 확인하세요)")
                .maybe(chmod_remedy("쓰기 권한 줄이기", &f.env_perms.iter().map(|(p, _)| (p.clone(), "go-w")).collect::<Vec<_>>())),
        );
    }
}

/// Idle sessions: TMOUT ends an idle shell; ClientAlive only drops a client that no longer answers.
pub(crate) fn session_timeout_check(f: &Facts, c: &mut Vec<Check>) {
    // None = the script did not run this read (an older answer): say nothing rather than guess
    if f.client_alive.is_none() {
        return;
    }
    let tmout_ok = f.tmout.iter().filter(|(_, n)| (1..=600).contains(n)).map(|(_, n)| *n).min();
    let alive = f.client_alive.and_then(|(i, m)| i.filter(|i| *i > 0).and_then(|i| m.unwrap_or(3).checked_mul(i)).filter(|t| *t > 0));
    let alive_ok = alive.filter(|t| *t <= 600);
    let mut lines: Vec<String> = f.tmout.iter().map(|(p, n)| format!("{p}: TMOUT={n}")).collect();
    if let Some((i, m)) = f.client_alive.filter(|(i, m)| i.is_some() || m.is_some()) {
        lines.push(format!("sshd_config: ClientAliveInterval {} · ClientAliveCountMax {}", i.map_or("(없음)".to_string(), |v| v.to_string()), m.map_or("(없음, 기본 3)".to_string(), |v| v.to_string())));
    }
    let fix = "/etc/profile.d/ess-timeout.sh 에 'TMOUT=600; readonly TMOUT; export TMOUT' 를 쓰세요(10분 동안 입력이 없으면 셸이 끝남, 새 로그인부터 적용). SSH 쪽은 sshd_config 의 ClientAliveInterval 300 · ClientAliveCountMax 2 도 함께 두면 응답 없는 접속도 정리됩니다.";
    if let Some(n) = tmout_ok {
        c.push(check(Grade::Good, format!("세션 종료 — 입력이 없으면 {n}초 뒤 셸이 끝납니다 (TMOUT)"), lines.join("\n")));
    } else if let Some(t) = alive_ok {
        c.push(
            check(Grade::Info, format!("세션 종료 — 응답이 없는 SSH 접속만 {t}초 뒤 끊습니다"), format!("{}\nClientAlive 는 연결이 끊긴 클라이언트를 정리할 뿐, 자리를 비운 채 열려 있는 세션은 그대로 둡니다. 입력이 없는 세션까지 끊으려면 셸의 TMOUT 이 필요합니다.", lines.join("\n")))
                .fix(fix)
                .remedy(Remedy::tmout(f.tmout.iter().map(|(_, n)| *n).min())),
        );
    } else {
        let detail = if lines.is_empty() { "TMOUT 도 SSH ClientAlive 도 설정되어 있지 않습니다.".to_string() } else { lines.join("\n") };
        c.push(check(Grade::Warn, "세션 종료 — 입력이 없어도 세션이 끊기지 않습니다", format!("{detail}\n자리를 비운 관리자 터미널이 열려 있으면 누구든 그 권한을 쓸 수 있습니다. 보통 10분(600초) 이하로 둡니다.")).fix(fix).remedy(Remedy::tmout(f.tmout.iter().map(|(_, n)| *n).min())).remedy(Remedy::sshd(
            "응답 없는 접속 정리 (SSH)",
            &[("ClientAliveInterval", "300"), ("ClientAliveCountMax", "2")],
            &["sshd 설정에 ClientAliveInterval {ClientAliveInterval} · ClientAliveCountMax {ClientAliveCountMax} 를 씁니다.", "{ClientAliveInterval}초마다 접속이 살아 있는지 물어보고, {ClientAliveCountMax}번 연속 응답이 없으면 그 접속을 끊습니다. 자리를 비운 채 열려 있는 세션은 그대로이므로 '셸 자동 종료'와 함께 쓰는 것이 좋습니다.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."],
        ).with_params("/etc/ssh/sshd_config.d/00-ess.conf", vec![
            Param::number("ClientAliveInterval", "응답을 물어보는 간격", "초", 300, f.client_alive.and_then(|(i, _)| i)),
            Param::number("ClientAliveCountMax", "연속으로 응답이 없을 때 끊는 횟수", "번", 2, f.client_alive.and_then(|(_, m)| m)),
        ])));
    }
}

pub(crate) fn dev_and_log_checks(f: &Facts, c: &mut Vec<Check>) {
    if !f.dev_files.is_empty() {
        c.push(
            check(Grade::Warn, "/dev 안에 장치가 아닌 일반 파일이 있습니다", format!("{}\n/dev 에는 장치 파일만 있어야 합니다. 공격자가 도구나 백도어를 숨기는 곳으로 자주 쓰입니다.", f.dev_files.join("\n")))
                .fix("무엇인지 확인하세요(ls -l, file). 직접 만든 것이 아니면 지우고, 침입 가능성을 의심해 로그를 살펴보세요.").kisa(26));
    }
    let mut bad: Vec<String> = f.log_ww.iter().map(|p| format!("{p} (누구나 수정 가능)")).collect();
    if let Some((m, o)) = &f.log_dir {
        if m & 0o002 != 0 && m & 0o1000 == 0 {
            bad.push(format!("/var/log ({}, {o}) 폴더를 누구나 고칠 수 있음", mode_text(*m)));
        }
    }
    if !bad.is_empty() {
        c.push(
            check(Grade::Warn, "로그 파일·폴더의 권한이 느슨합니다", format!("{}\n로그를 아무나 고치거나 지울 수 있으면 침입 흔적을 지울 수 있어 사고 뒤에 되짚을 수 없습니다.", bad.join("\n")))
                .fix("sudo chmod o-w 파일 (폴더는 sudo chmod 755 /var/log)")
                .maybe(chmod_remedy("쓰기 권한 줄이기", &f.log_ww.iter().map(|p| (p.clone(), "o-w")).collect::<Vec<_>>())).kisa(67));
    } else if f.log_dir.is_some() {
        c.push(check(Grade::Good, "로그 폴더(/var/log)와 로그 파일의 권한이 정상입니다", "").kisa(67));
    }
    if f.logging.as_deref() == Some("volatile") {
        c.push(
            check(Grade::Info, "로그가 재부팅하면 사라집니다 (로그 서비스 없음, 저널이 메모리에만 있음)", "rsyslog 같은 로그 서비스가 없고 systemd 저널도 /var/log/journal 이 없어 메모리에만 쌓입니다. 재부팅이나 침입 뒤 되짚을 기록이 남지 않습니다.")
                .fix("sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald (또는 rsyslog 설치)").kisa(66));
    }
}
