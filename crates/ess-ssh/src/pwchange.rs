//! Changing the login password of the account ESS connects with (password rotation).
//!
//! Procedure, like every other change ESS makes on a server:
//!
//! 1. log in with the current password and run `chpasswd` as root (directly, or through `sudo`),
//! 2. open a brand-new connection with the **new** password,
//! 3. if that does not work, put the old password back over the connection that is still open.
//!
//! Neither password is ever put on a command line: the script reads them from stdin, so they show
//! up in no process list and no shell history.

use crate::executor::tty_probe;
use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, classify_sudo_error, report, valid_login_name, Admin, ChangeOutcome, ChangeReport};
use crate::conn::Session;
use crate::sudo::{gate, Gate};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Secret, Server};
use ess_core::{Error, Result};
use std::time::Duration;
use zeroize::Zeroizing;

/// stdin: line 1 = sudo password (may be empty), line 2 = `user:password`.
const SCRIPT: &str = r#"IFS= read -r p; IFS= read -r l
if [ "$(id -u)" = 0 ]; then printf '%s\n' "$l" | chpasswd 2>&1
elif [ -z "$p" ]; then printf '%s\n' "$l" | LC_ALL=C LANGUAGE=C sudo -n chpasswd 2>&1
else printf '%s\n%s\n' "$p" "$l" | LC_ALL=C LANGUAGE=C sudo -S -k -p "
" chpasswd 2>&1
fi
echo "ESS_RC=$?""#;

fn password_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= 256 && !p.contains(['\n', '\r', '\0'])
}

/// The same credential with another password.
fn with_password(key: &KeyEntry, password: &str) -> KeyEntry {
    let mut k = key.clone();
    k.private_openssh = Secret::new(password);
    k
}

enum Step {
    Done,
    /// Nothing changed; why.
    Refused(String),
    /// The command went out and no answer came back: the password may or may not have changed.
    Unknown(String),
}

/// The connection was lost around the change. The new password has to be kept: the server may be using it.
fn unsure(user: &str, why: &str) -> ChangeReport {
    report(ChangeOutcome::AutoRestorePending, format!("연결이 끊겨 {user} 계정의 비밀번호가 바뀌었는지 확인하지 못했습니다. 새 비밀번호를 보관해 두었으니 다시 회전해 주세요. ({why})"))
}

async fn can_log_in(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> bool {
    match connect(server, key, via, timeouts.connect, false).await {
        Ok(b) => {
            let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            true
        }
        Err(_) => false,
    }
}

/// Run `chpasswd` for `user` as root over `handle`.
async fn set_on(handle: &Session, user: &str, password: &str, sudo_password: Option<&str>, timeout: Duration) -> Step {
    let admin = match gate(handle, sudo_password, timeout).await {
        Gate::Run(p) => p,
        Gate::Blocked(a) => return Step::Refused(admin_text(&a)),
    };
    let mut stdin = Zeroizing::new(Vec::<u8>::new());
    stdin.extend_from_slice(admin.as_ref().map_or("", |p| p.as_str()).as_bytes());
    stdin.push(b'\n');
    stdin.extend_from_slice(format!("{user}:{password}\n").as_bytes());
    let out = match run(handle, &crate::sshd::sh_c(SCRIPT), &stdin, timeout).await {
        Ok(out) => out,
        Err(e) => return Step::Unknown(e.to_string()),
    };
    // (the script always ends by saying how `chpasswd` went: without that line the answer was lost on the way)
    if !out.stdout.lines().any(|l| l.starts_with("ESS_RC=")) {
        return Step::Unknown("서버의 응답을 끝까지 받지 못했습니다".into());
    }
    let rc = out.stdout.lines().rev().find_map(|l| l.strip_prefix("ESS_RC=")).and_then(|v| v.trim().parse::<i32>().ok());
    if rc == Some(0) {
        // a password just changed: what the server said about the old and the new one no longer holds
        crate::sudo::forget_sudo(handle.identity().split('\n').next().unwrap_or(""));
        return Step::Done;
    }
    let text: String = out.stdout.lines().filter(|l| !l.starts_with("ESS_RC=")).collect::<Vec<_>>().join("\n");
    let given = admin.is_some();
    Step::Refused(match classify_sudo_error(&text, given) {
        Admin::Failed(m) => format!("서버가 비밀번호 변경을 받아들이지 않았습니다: {m}"),
        other => admin_text(&other),
    })
}

/// Change the password of `server.user` from `old` to `new_password`.
///
/// `sudo_password` is the administrator password for `sudo` (not needed for root or for a passwordless
/// sudoer). When the server already accepts `new_password` (an earlier, interrupted attempt) nothing
/// is changed and the result says so.
pub async fn change_login_password(
    server: &Server,
    old: &KeyEntry,
    via: &[Hop],
    new_password: &str,
    sudo_password: Option<&str>,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    if !old.is_password() {
        return Err(Error::Invalid("this server does not log in with a password".into()));
    }
    if !valid_login_name(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    if !password_ok(new_password) {
        return Err(Error::Invalid("the new password is empty or contains a line break".into()));
    }
    let new_key = with_password(old, new_password);
    let a = match connect(server, old, via, timeouts.connect, false).await {
        Ok(a) => a,
        Err(e) => {
            // An earlier run may have changed the password but not told us.
            return match connect(server, &new_key, via, timeouts.connect, false).await {
                Ok(b) => {
                    let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                    Ok(report(ChangeOutcome::Applied, "서버가 이미 새 비밀번호를 받아들이고 있어서 그대로 두었습니다."))
                }
                Err(_) => Err(e),
            };
        }
    };
    let limit = timeouts.command.max(Duration::from_secs(30));
    let r = async {
        match set_on(&a, &server.user, new_password, sudo_password, limit).await {
            Step::Refused(why) => return Ok(report(ChangeOutcome::NotApplied, why)),
            Step::Unknown(why) => {
                return Ok(if can_log_in(server, &new_key, via, timeouts).await {
                    report(ChangeOutcome::Applied, format!("{} 계정의 비밀번호를 바꿨고, 새 비밀번호로 로그인되는 것을 확인했습니다.", server.user))
                } else {
                    unsure(&server.user, &why)
                });
            }
            Step::Done => {}
        }
        // a brand-new login with the new password (the server may need a moment)
        let mut last = None;
        for i in 0..4 {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(800)).await;
            }
            match connect(server, &new_key, via, timeouts.connect, false).await {
                Ok(b) => {
                    let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                    return Ok(report(ChangeOutcome::Applied, format!("{} 계정의 비밀번호를 바꾸고, 새 비밀번호로 다시 로그인되는 것까지 확인했습니다.", server.user)));
                }
                Err(e) => last = Some(e),
            }
        }
        // put the old password back; the sudo password was the old one if it was the login password
        let old_pw = old.private_openssh.expose();
        let back_sudo = if sudo_password == Some(old_pw) { new_password } else { sudo_password.unwrap_or("") };
        let why = last.map(|e| e.to_string()).unwrap_or_default();
        match set_on(&a, &server.user, old_pw, Some(back_sudo), limit).await {
            Step::Done => Ok(report(ChangeOutcome::RolledBack, format!("새 비밀번호로 로그인되지 않아 옛 비밀번호로 되돌렸습니다. ({why})"))),
            Step::Refused(m) | Step::Unknown(m) => Ok(report(
                ChangeOutcome::AutoRestorePending,
                format!("새 비밀번호로 로그인되지 않았고, 옛 비밀번호로 되돌렸는지도 확인하지 못했습니다. 새 비밀번호를 보관해 두었으니 서버의 비밀번호가 어느 쪽인지 확인하세요. ({why}) ({m})"),
            )),
        }
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

// ---- an account the user registered (not the one ESS logs in with) ---------------------------------

/// stdin: line 1 = sudo password (may be empty), line 2 = user name. Prints the account's shadow hash (nothing when it
/// cannot be read) so a change can be proven by the hash changing.
const HASH_SCRIPT: &str = concat!("IFS= read -r p; IFS= read -r u\n", tty_probe!(), r#"if [ "$(id -u)" = 0 ]; then getent shadow "$u" 2>/dev/null
elif [ -z "$p" ]; then sudo -n getent shadow "$u" 2>/dev/null
else printf '%s\n' "$p" | sudo -S -k -p "" getent shadow "$u" 2>/dev/null
fi | head -n 1 | cut -d: -f2
echo "ESS_END""#);

async fn hash_of(handle: &Session, user: &str, sudo_password: Option<&str>, timeout: Duration) -> Result<Option<String>> {
    let admin = match gate(handle, sudo_password, timeout).await {
        Gate::Run(p) => p,
        Gate::Blocked(_) => return Ok(None),
    };
    let mut stdin = Zeroizing::new(Vec::<u8>::new());
    stdin.extend_from_slice(admin.as_ref().map_or("", |p| p.as_str()).as_bytes());
    stdin.push(b'\n');
    stdin.extend_from_slice(format!("{user}\n").as_bytes());
    let out = run(handle, &crate::sshd::sh_c(HASH_SCRIPT), &stdin, timeout).await?;
    // (on a terminal, what `sudo` warns about arrives among the output: only a password record counts)
    let h = out.stdout.lines().map(str::trim).find(|l| l.starts_with(['$', '!', '*'])).map(str::to_string);
    Ok(h)
}

/// Set a new password for `target` (an account other than the one `login_key` belongs to) with `chpasswd` as root,
/// and prove it took: the account's shadow hash must have changed (when the hash can be read), and, as a bonus, a
/// brand-new login as that account with the new password is tried (a server may well forbid password logins for it,
/// so that alone never fails the change).
///
/// `server` is the server as ESS logs in to it (its `user` is the login account).
pub async fn change_account_password(
    server: &Server,
    login_key: &KeyEntry,
    via: &[Hop],
    target: &str,
    new_password: &str,
    sudo_password: Option<&str>,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    if !valid_login_name(target) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    if !password_ok(new_password) {
        return Err(Error::Invalid("the new password is empty or contains a line break".into()));
    }
    let a = connect(server, login_key, via, timeouts.connect, false).await?;
    let limit = timeouts.command.max(Duration::from_secs(30));
    let r = async {
        let before = hash_of(&a, target, sudo_password, limit).await?;
        let mut as_target = server.clone();
        as_target.user = target.to_string();
        let mut k = login_key.clone();
        k.kind = ess_core::model::CredKind::Password;
        k.private_openssh = Secret::new(new_password);
        match set_on(&a, target, new_password, sudo_password, limit).await {
            Step::Refused(why) => return Ok(report(ChangeOutcome::NotApplied, why)),
            Step::Unknown(why) => {
                return Ok(if can_log_in(&as_target, &k, via, timeouts).await {
                    report(ChangeOutcome::Applied, format!("{target} 계정의 비밀번호를 바꿨고, 새 비밀번호로 로그인되는 것을 확인했습니다."))
                } else {
                    unsure(target, &why)
                });
            }
            Step::Done => {}
        }
        // the change is made: failing to read the record now only means it cannot be shown
        let after = hash_of(&a, target, sudo_password, limit).await.unwrap_or(None);
        let proven = match (&before, &after) {
            (Some(b), Some(n)) if b == n => return Ok(report(ChangeOutcome::NotApplied, format!("{target} 계정의 비밀번호가 바뀌지 않았습니다(서버의 비밀번호 기록이 그대로입니다)."))),
            (Some(_), Some(_)) => true,
            _ => false,
        };
        // a bonus check: a brand-new login as the account
        let login_ok = can_log_in(&as_target, &k, via, timeouts).await;
        let detail = match (proven, login_ok) {
            (_, true) => format!("{target} 계정의 비밀번호를 바꾸고, 새 비밀번호로 로그인되는 것까지 확인했습니다."),
            (true, false) => format!("{target} 계정의 비밀번호를 바꿨고 서버의 비밀번호 기록이 달라진 것을 확인했습니다. (이 계정은 비밀번호로 로그인할 수 없게 막혀 있어 로그인 시험은 하지 않았습니다.)"),
            (false, false) => format!("{target} 계정의 비밀번호 변경 명령이 성공했습니다. 다만 서버의 비밀번호 기록을 읽지 못하고 로그인도 시험할 수 없어, 바뀐 것을 직접 확인하지는 못했습니다."),
        };
        Ok(report(ChangeOutcome::Applied, detail))
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

/// Why a login did not work, in a few plain words (shown next to a red mark).
pub fn login_failure_reason(e: &Error) -> String {
    let m = e.to_string().to_lowercase();
    match e {
        Error::HostKey(_) if m.contains("changed") => "서버 지문이 바뀌었습니다(중간자 공격 가능성)".into(),
        Error::HostKey(_) => "서버 지문을 아직 신뢰하지 않았습니다".into(),
        _ if m.contains("authentication rejected") || m.contains("permission denied") => "계정·키·비밀번호가 거부되었습니다".into(),
        _ if m.contains("timed out") => "응답이 없습니다(시간 초과)".into(),
        _ if m.contains("refused") => "접속이 거부되었습니다(포트가 닫혀 있음)".into(),
        _ if m.contains("no route") || m.contains("unreachable") || m.contains("resolve") || m.contains("lookup") || m.contains("name or service") => "서버 주소에 닿을 수 없습니다".into(),
        _ => "접속하지 못했습니다".into(),
    }
}

/// Can ESS log in to `server` with `key` (through `via`)? Connects, authenticates and disconnects; nothing is run.
/// `Err` carries the reason in plain Korean.
pub async fn check_login(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> std::result::Result<(), String> {
    match connect(server, key, via, timeouts.connect, false).await {
        Ok(b) => {
            let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            Ok(())
        }
        Err(e) => Err(login_failure_reason(&e)),
    }
}

/// Does the server accept `password` for `user`? `Ok(true)` = a login worked, `Ok(false)` = it did not (wrong password,
/// or the server forbids password logins for this account), `Err` = the server could not be reached at all.
pub async fn check_account_login(server: &Server, key_for_hops: &KeyEntry, via: &[Hop], user: &str, password: &str, timeouts: Timeouts) -> Result<bool> {
    if !valid_login_name(user) || !password_ok(password) {
        return Err(Error::Invalid("unusual user name or password".into()));
    }
    let mut s = server.clone();
    s.user = user.to_string();
    let mut k = key_for_hops.clone();
    k.kind = ess_core::model::CredKind::Password;
    k.private_openssh = Secret::new(password);
    match connect(&s, &k, via, timeouts.connect, false).await {
        Ok(b) => {
            let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            Ok(true)
        }
        Err(e) => {
            // Tell "the server said no" from "could not reach the server".
            let m = e.to_string().to_lowercase();
            if m.contains("authentication") || m.contains("password") || m.contains("denied") || m.contains("permission") {
                Ok(false)
            } else {
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod login_check_tests {
    use super::*;

    #[test]
    fn a_failed_login_is_explained_in_plain_words() {
        let r = |e: Error| login_failure_reason(&e);
        assert!(r(Error::Remote("authentication rejected by web (permission denied)".into())).contains("거부"));
        assert!(r(Error::Remote("connection to web timed out".into())).contains("시간 초과"));
        assert!(r(Error::HostKey("host key of web CHANGED (pinned a, got b)".into())).contains("바뀌었"));
        assert!(r(Error::HostKey("host key of web is not trusted yet".into())).contains("신뢰"));
        assert!(r(Error::Remote("Connection refused (os error 111)".into())).contains("포트"));
        assert_eq!(r(Error::Remote("???".into())), "접속하지 못했습니다");
    }
}
