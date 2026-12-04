//! Looking at (and later changing) a server's `sshd` settings.
//!
//! Reading the *effective* settings needs root (`sshd -T`), so the script runs the command through
//! `sudo -S`, feeding the password on stdin. The password is only held for the one call: it is
//! never stored, logged, or put on a command line (where `ps` could show it).

use crate::conn::connect;
use crate::executor::run;
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use zeroize::Zeroizing;

/// How far we got with administrator rights on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Admin {
    /// The login user is root.
    Root,
    /// `sudo` worked (with the given password, or without one).
    Sudo,
    /// `sudo` wants a password and none was given.
    NeedPassword,
    /// The password given to `sudo` was wrong.
    WrongPassword,
    /// The user may not use `sudo` (not in sudoers / no `sudo` installed).
    NoSudo,
    /// There is no `sshd` on this machine (a client-only machine, or not in the usual places).
    NoSshd,
    /// Something else went wrong; the text is the server's own message.
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Good,
    Info,
    Warn,
    Bad,
}

/// One point of the plain-language assessment.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
}

/// A line of `sshd_config` (or a drop-in file) that sets something we care about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigLine {
    pub file: String,
    pub line: u32,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshdStatus {
    pub admin: Admin,
    pub sshd_path: Option<String>,
    pub version: Option<String>,
    /// Effective settings as `sshd -T` prints them (`key`, `value`); `None` when it could not run.
    pub effective: Option<Vec<(String, String)>>,
    pub lines: Vec<ConfigLine>,
    /// A `Match` block exists somewhere: settings after it may only apply to some users/addresses.
    pub has_match: bool,
    pub findings: Vec<Finding>,
}

/// Everything is read-only. No single quote may appear (the script is passed as `sh -c '...'`).
const STATUS_SCRIPT: &str = r#"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
S=$(command -v sshd 2>/dev/null)
if [ -z "$S" ]; then echo ESS_NO_SSHD; exit 0; fi
adm() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -S -k -p "" "$@"; fi; }
echo "ESS_SSHD=$S"
echo "ESS_UID=$(id -u)"
echo "ESS_VER=$(ssh -V 2>&1 | head -n 1)"
echo ESS_T_BEGIN
adm "$S" -T -C "user=$(id -un),host=localhost,addr=127.0.0.1" 2>&1
echo "ESS_T_RC=$?"
echo ESS_T_END
echo ESS_F_BEGIN
grep -rnHiE "^[[:space:]]*(include|match|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|pubkeyauthentication|usepam|authenticationmethods|permitemptypasswords|allowusers|allowgroups|denyusers|denygroups|port)[[:space:]=]" /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null
echo ESS_F_END
"#;

/// `sh -c '<script>'`, quoted so it survives the remote login shell.
pub(crate) fn sh_c(script: &str) -> String {
    format!("sh -c '{}'", script.replace('\'', r"'\''"))
}

fn between<'a>(text: &'a str, begin: &str, end: &str) -> Vec<&'a str> {
    let mut inside = false;
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim_end();
        if t == begin {
            inside = true;
        } else if t == end {
            inside = false;
        } else if inside {
            out.push(l);
        }
    }
    out
}

fn tagged<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.strip_prefix(tag)).map(str::trim)
}

fn classify_sudo_error(msg: &str, gave_password: bool) -> Admin {
    let m = msg.to_lowercase();
    if m.contains("incorrect password") || m.contains("sorry, try again") {
        Admin::WrongPassword
    } else if m.contains("not in the sudoers") || m.contains("may not run sudo") || m.contains("not allowed to execute") {
        Admin::NoSudo
    } else if m.contains("sudo: not found") || m.contains("command not found") || m.contains("sudo: command") {
        Admin::NoSudo
    } else if m.contains("a password is required") || m.contains("no password was provided") || m.contains("a terminal is required") {
        if gave_password { Admin::WrongPassword } else { Admin::NeedPassword }
    } else {
        Admin::Failed(msg.trim().chars().take(300).collect())
    }
}

/// Parse the output of [`STATUS_SCRIPT`].
pub(crate) fn parse_status(stdout: &str, gave_password: bool) -> SshdStatus {
    let mut st = SshdStatus {
        admin: Admin::Failed("no answer".into()),
        sshd_path: None,
        version: None,
        effective: None,
        lines: vec![],
        has_match: false,
        findings: vec![],
    };
    if stdout.lines().any(|l| l.trim() == "ESS_NO_SSHD") {
        st.admin = Admin::NoSshd;
        return st;
    }
    st.sshd_path = tagged(stdout, "ESS_SSHD=").map(str::to_string);
    st.version = tagged(stdout, "ESS_VER=").filter(|v| !v.is_empty()).map(str::to_string);
    let is_root = tagged(stdout, "ESS_UID=") == Some("0");

    for l in between(stdout, "ESS_F_BEGIN", "ESS_F_END") {
        // file:line:text
        let mut it = l.splitn(3, ':');
        if let (Some(file), Some(n), Some(text)) = (it.next(), it.next(), it.next()) {
            if let Ok(line) = n.parse::<u32>() {
                let text = text.trim().to_string();
                if text.to_lowercase().starts_with("match") {
                    st.has_match = true;
                }
                st.lines.push(ConfigLine { file: file.to_string(), line, text });
            }
        }
    }

    let t = between(stdout, "ESS_T_BEGIN", "ESS_T_END");
    let rc = t.iter().rev().find_map(|l| l.strip_prefix("ESS_T_RC=")).and_then(|v| v.trim().parse::<i32>().ok());
    if rc == Some(0) {
        let eff: Vec<(String, String)> = t
            .iter()
            .filter(|l| !l.starts_with("ESS_T_RC="))
            .filter_map(|l| {
                let (k, v) = l.split_once(' ').unwrap_or((l, ""));
                (!k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric())).then(|| (k.to_string(), v.trim().to_string()))
            })
            .collect();
        st.admin = if is_root { Admin::Root } else { Admin::Sudo };
        st.findings = assess(&eff);
        st.effective = Some(eff);
    } else {
        let msg = t.iter().filter(|l| !l.starts_with("ESS_T_RC=")).cloned().collect::<Vec<_>>().join("\n");
        st.admin = classify_sudo_error(&msg, gave_password);
    }
    st
}

fn first<'a>(eff: &'a [(String, String)], key: &str) -> Option<&'a str> {
    eff.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn all<'a>(eff: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    eff.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect()
}

fn f(level: Level, title: &str, detail: &str) -> Finding {
    Finding { level, title: title.into(), detail: detail.into() }
}

/// Plain-language reading of the effective settings.
pub(crate) fn assess(eff: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let yes = |k: &str| first(eff, k) == Some("yes");

    match first(eff, "passwordauthentication") {
        Some("yes") => out.push(f(Level::Warn, "비밀번호 로그인 가능", "누구나 비밀번호를 계속 시도해 볼 수 있습니다. 키로만 들어오게 바꾸면 이 위험이 사라집니다.")),
        Some(_) => out.push(f(Level::Good, "비밀번호 로그인 꺼짐", "비밀번호만으로는 들어올 수 없습니다.")),
        None => {}
    }
    if yes("kbdinteractiveauthentication") {
        let via_pam = yes("usepam");
        out.push(f(
            Level::Warn,
            "키보드 입력(PAM) 로그인 켜짐",
            if via_pam { "비밀번호 로그인을 꺼도 이 방식으로 비밀번호를 입력해 들어올 수 있습니다." } else { "비밀번호 대신 입력하는 인증 방식이 열려 있습니다." },
        ));
    }
    if let Some(m) = first(eff, "authenticationmethods") {
        if m != "any" {
            out.push(f(Level::Info, "인증 방식을 조합해서 요구함", &format!("AuthenticationMethods {m} — 한 가지만으로는 들어올 수 없습니다.")));
        }
    }
    if first(eff, "pubkeyauthentication") == Some("no") {
        out.push(f(Level::Bad, "키 로그인이 꺼져 있음", "이 서버는 키로 로그인할 수 없어서 키 회전·키 등록이 동작하지 않습니다."));
    }
    match first(eff, "permitrootlogin") {
        Some("yes") => out.push(f(Level::Bad, "root로 바로 로그인 가능", "root 계정은 모든 서버에서 공격 대상 1순위입니다. 일반 계정으로 들어와 sudo를 쓰는 편이 안전합니다.")),
        Some("no") => out.push(f(Level::Good, "root 로그인 막힘", "root로는 직접 들어올 수 없습니다.")),
        Some(v) => out.push(f(Level::Info, &format!("root 로그인: {v}"), "키가 있을 때만 root로 들어올 수 있습니다.")),
        None => {}
    }
    if yes("permitemptypasswords") {
        out.push(f(Level::Bad, "빈 비밀번호 허용", "비밀번호가 없는 계정으로도 들어올 수 있습니다."));
    }
    let ports = all(eff, "port");
    if !ports.is_empty() && ports != ["22"] {
        out.push(f(Level::Info, &format!("포트 {}", ports.join(", ")), "기본 포트(22)가 아닙니다."));
    }
    for (k, label) in [("allowusers", "접속 허용 사용자"), ("allowgroups", "접속 허용 그룹")] {
        if let Some(v) = first(eff, k) {
            out.push(f(Level::Info, &format!("{label} 제한: {v}"), "이 목록에 없는 계정은 들어올 수 없습니다."));
        }
    }
    match first(eff, "allowtcpforwarding") {
        Some("no") => out.push(f(Level::Info, "포트 전달 막힘", "이 서버는 경유 서버(바스티온)로 쓸 수 없습니다.")),
        Some("local") | Some("yes") | Some("all") => {}
        _ => {}
    }
    out
}

/// Ask the server for its sshd status. `sudo_password` is used for this call only.
pub async fn sshd_status(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    timeouts: Timeouts,
) -> Result<SshdStatus> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let mut stdin = Zeroizing::new(Vec::<u8>::new());
    if let Some(p) = sudo_password.filter(|p| !p.is_empty()) {
        stdin.extend_from_slice(p.as_bytes());
        stdin.push(b'\n');
    }
    let out = run(&h, &sh_c(STATUS_SCRIPT), &stdin, timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = out?;
    if out.stdout.trim().is_empty() {
        return Err(Error::Remote(format!("sshd status: no answer from the server ({})", out.stderr.trim())));
    }
    Ok(parse_status(&out.stdout, !stdin.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eff(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn script_can_be_wrapped_for_sh_c() {
        assert!(!STATUS_SCRIPT.contains('\''), "a single quote would end the sh -c argument");
        assert_eq!(sh_c("echo 'x'"), r"sh -c 'echo '\''x'\'''");
    }

    #[test]
    fn effective_settings_are_parsed_and_judged() {
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=1000\nESS_VER=OpenSSH_9.2p1 Debian\nESS_T_BEGIN\nport 22\npasswordauthentication yes\nkbdinteractiveauthentication yes\nusepam yes\npermitrootlogin no\npubkeyauthentication yes\nESS_T_RC=0\nESS_T_END\nESS_F_BEGIN\n/etc/ssh/sshd_config:12:PermitRootLogin no\n/etc/ssh/sshd_config.d/50-cloud-init.conf:1:PasswordAuthentication yes\n/etc/ssh/sshd_config:90:Match User bob\nESS_F_END\n";
        let s = parse_status(out, true);
        assert_eq!(s.admin, Admin::Sudo);
        assert_eq!(s.sshd_path.as_deref(), Some("/usr/sbin/sshd"));
        assert_eq!(s.version.as_deref(), Some("OpenSSH_9.2p1 Debian"));
        assert_eq!(s.lines.len(), 3);
        assert_eq!(s.lines[1].file, "/etc/ssh/sshd_config.d/50-cloud-init.conf");
        assert!(s.has_match);
        let titles: Vec<&str> = s.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"비밀번호 로그인 가능"));
        assert!(titles.contains(&"키보드 입력(PAM) 로그인 켜짐"));
        assert!(titles.contains(&"root 로그인 막힘"));
    }

    #[test]
    fn root_is_recognised() {
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=0\nESS_T_BEGIN\nport 22\nESS_T_RC=0\nESS_T_END\nESS_F_BEGIN\nESS_F_END\n";
        assert_eq!(parse_status(out, false).admin, Admin::Root);
    }

    #[test]
    fn sudo_failures_are_told_apart() {
        let case = |msg: &str, gave: bool| {
            let out = format!("ESS_SSHD=/usr/sbin/sshd\nESS_UID=1000\nESS_T_BEGIN\n{msg}\nESS_T_RC=1\nESS_T_END\nESS_F_BEGIN\nESS_F_END\n");
            parse_status(&out, gave).admin
        };
        assert_eq!(case("sudo: a password is required", false), Admin::NeedPassword);
        assert_eq!(case("sudo: no password was provided\nsudo: 1 incorrect password attempt", true), Admin::WrongPassword);
        assert_eq!(case("Sorry, try again.", true), Admin::WrongPassword);
        assert_eq!(case("sudo: no password was provided", true), Admin::WrongPassword);
        assert_eq!(case("hhok is not in the sudoers file.", true), Admin::NoSudo);
        assert_eq!(case("sh: 5: sudo: not found", false), Admin::NoSudo);
        assert!(matches!(case("something odd", false), Admin::Failed(_)));
        assert_eq!(parse_status("ESS_NO_SSHD\n", false).admin, Admin::NoSshd);
    }

    #[test]
    fn findings_cover_the_dangerous_cases() {
        let f = assess(&eff(&[("permitrootlogin", "yes"), ("permitemptypasswords", "yes"), ("pubkeyauthentication", "no"), ("port", "2222"), ("allowusers", "hhok")]));
        let bad = f.iter().filter(|x| x.level == Level::Bad).count();
        assert_eq!(bad, 3, "{f:#?}");
        assert!(f.iter().any(|x| x.title.contains("2222")));
        assert!(f.iter().any(|x| x.title.contains("hhok")));
        let good = assess(&eff(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "no"), ("permitrootlogin", "prohibit-password")]));
        assert!(good.iter().all(|x| x.level != Level::Bad && x.level != Level::Warn), "{good:#?}");
    }
}
