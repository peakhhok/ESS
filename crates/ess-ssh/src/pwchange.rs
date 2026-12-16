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

use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, classify_sudo_error, report, valid_login_name, Admin, ChangeOutcome, ChangeReport};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Secret, Server};
use ess_core::{Error, Result};
use std::time::Duration;
use zeroize::Zeroizing;

/// stdin: line 1 = sudo password (may be empty), line 2 = `user:password`.
const SCRIPT: &str = r#"IFS= read -r p; IFS= read -r l
if [ "$(id -u)" = 0 ]; then printf '%s\n' "$l" | chpasswd 2>&1
elif sudo -n true 2>/dev/null; then printf '%s\n' "$l" | sudo -n chpasswd 2>&1
else printf '%s\n%s\n' "$p" "$l" | sudo -S -k -p "" chpasswd 2>&1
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
}

/// Run `chpasswd` for `user` as root over `handle`.
async fn set_on<H: russh::client::Handler>(handle: &russh::client::Handle<H>, user: &str, password: &str, sudo_password: Option<&str>, timeout: Duration) -> Result<Step> {
    let mut stdin = Zeroizing::new(Vec::<u8>::new());
    stdin.extend_from_slice(sudo_password.unwrap_or("").as_bytes());
    stdin.push(b'\n');
    stdin.extend_from_slice(format!("{user}:{password}\n").as_bytes());
    let out = run(handle, &crate::sshd::sh_c(SCRIPT), &stdin, timeout).await?;
    let rc = out.stdout.lines().rev().find_map(|l| l.strip_prefix("ESS_RC=")).and_then(|v| v.trim().parse::<i32>().ok());
    if rc == Some(0) {
        return Ok(Step::Done);
    }
    let text: String = out.stdout.lines().filter(|l| !l.starts_with("ESS_RC=")).collect::<Vec<_>>().join("\n");
    let given = sudo_password.is_some_and(|p| !p.is_empty());
    Ok(Step::Refused(match classify_sudo_error(&text, given) {
        Admin::Failed(m) => format!("서버가 비밀번호 변경을 받아들이지 않았습니다: {m}"),
        other => admin_text(&other),
    }))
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
        match set_on(&a, &server.user, new_password, sudo_password, limit).await? {
            Step::Refused(why) => return Ok(report(ChangeOutcome::NotApplied, why)),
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
        match set_on(&a, &server.user, old_pw, Some(back_sudo), limit).await? {
            Step::Done => Ok(report(ChangeOutcome::RolledBack, format!("새 비밀번호로 로그인되지 않아 옛 비밀번호로 되돌렸습니다. ({why})"))),
            Step::Refused(m) => Err(Error::Remote(format!(
                "새 비밀번호로 로그인되지 않았고, 옛 비밀번호로 되돌리지도 못했습니다. 서버의 비밀번호가 지금 어느 쪽인지 직접 확인하세요. ({why}) ({m})"
            ))),
        }
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}
