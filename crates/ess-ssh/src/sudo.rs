//! One wrong `sudo` password, one failed login.
//!
//! `sudo -S` asks again when a password is wrong, and the end of its input then counts as a second failed attempt. Servers
//! with `pam_faillock` (RHEL family, Arch) lock an account after a few of those, and one page of ESS runs several things
//! at once. So a password is tried once, on its own, before any script gets it: `sudo -S … true` with its input held
//! open, and when it asks a second time it is ended before it can record anything. What the server said is remembered
//! for a while, so a wrong password is not sent again.

use crate::conn::{remote, Session};
use ess_core::Result;
use russh::ChannelMsg;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Says its process id and becomes `sudo` (every login shell reads this line the same way).
const CHECK: &str = r#"sh -c 'LC_ALL=C; export LC_ALL; echo ESS-SUDO-PID=$$; exec sudo -S -k -p "ESS-SUDO-PW: " true'"#;
const PROMPT: &str = "ESS-SUDO-PW";
/// The prompt of `sudo` itself, for a server whose PAM module words its own and so never shows ours twice.
const AGAIN: [&str; 2] = ["try again", "incorrect password"];
const TURNED_DOWN_FOR: Duration = Duration::from_secs(600);
const ACCEPTED_FOR: Duration = Duration::from_secs(300);

/// The password a script may be given.
pub(crate) struct Checked<'a> {
    /// `None`: there is none, or the server turns it down. Scripts then use `sudo -n`, which never counts as a failure.
    pub password: Option<&'a str>,
    /// The server turns the password down.
    pub rejected: bool,
}

/// (when, accepted)
type Verdict = Arc<tokio::sync::Mutex<Option<(Instant, bool)>>>;

fn verdicts() -> &'static Mutex<HashMap<(String, u64), Verdict>> {
    static V: OnceLock<Mutex<HashMap<(String, u64), Verdict>>> = OnceLock::new();
    V.get_or_init(Default::default)
}

fn fingerprint(password: &str) -> u64 {
    use std::hash::{BuildHasher, RandomState};
    static KEY: OnceLock<RandomState> = OnceLock::new();
    KEY.get_or_init(RandomState::new).hash_one(password)
}

/// Forget what a server said about passwords: one was changed, or the user saved one and wants it tried.
pub fn forget_sudo(server_id: &str) {
    let mine = format!("{server_id}\n");
    verdicts().lock().unwrap().retain(|(who, _), _| !who.starts_with(&mine));
}

/// Try `password` against `sudo` on this server, unless the answer is already known.
pub(crate) async fn checked<'a>(h: &Session, password: Option<&'a str>, limit: Duration) -> Checked<'a> {
    let Some(p) = password.filter(|p| !p.is_empty()) else { return Checked { password: None, rejected: false } };
    if h.login_is_root() {
        return Checked { password: Some(p), rejected: false };
    }
    let cell = verdicts().lock().unwrap().entry((h.identity().to_string(), fingerprint(p))).or_default().clone();
    // one question at a time: whoever comes while it is being asked gets the same answer
    let mut known = cell.lock().await;
    let fresh = known.filter(|(at, ok)| at.elapsed() < if *ok { ACCEPTED_FOR } else { TURNED_DOWN_FOR });
    let accepted = match fresh {
        Some((_, ok)) => Some(ok),
        None => {
            // a check that can not be made (no more channels, a dropped line) leaves it to the script itself
            let said = ask(h, p, limit).await.unwrap_or(None);
            if let Some(ok) = said {
                *known = Some((Instant::now(), ok));
            }
            said
        }
    };
    if accepted == Some(false) {
        Checked { password: None, rejected: true }
    } else {
        Checked { password: Some(p), rejected: false }
    }
}

struct Answer {
    accepted: Option<bool>,
    needs_terminal: bool,
}

async fn ask(h: &Session, password: &str, limit: Duration) -> Result<Option<bool>> {
    let limit = limit.clamp(Duration::from_secs(20), Duration::from_secs(60));
    let first = attempt(h, password, false, limit).await?;
    if !first.needs_terminal {
        return Ok(first.accepted);
    }
    // `requiretty` refused before asking for anything
    Ok(attempt(h, password, true, limit).await?.accepted)
}

async fn attempt(h: &Session, password: &str, terminal: bool, limit: Duration) -> Result<Answer> {
    let mut ch = h.channel_open_session().await.map_err(remote)?;
    if terminal {
        use russh::Pty::*;
        let raw = [ECHO, ICANON, ISIG, IEXTEN, IXON, ICRNL, INLCR, IGNCR, ISTRIP, OPOST].map(|m| (m, 0));
        ch.request_pty(false, "dumb", 80, 24, 0, 0, &raw).await.map_err(remote)?;
    }
    ch.exec(true, CHECK).await.map_err(remote)?;
    let mut line = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    line.extend_from_slice(password.as_bytes());
    line.push(b'\n');
    ch.data(&line[..]).await.map_err(remote)?;
    // the input stays open: its end would be a second wrong password
    let (mut said, mut code) = (Vec::<u8>::new(), None);
    let (mut ended, mut rejected, mut gave_up) = (false, false, false);
    loop {
        let msg = match tokio::time::timeout(limit, ch.wait()).await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            // something else is being asked for (a second factor): let it go on as it would without us
            Err(_) if !gave_up => {
                gave_up = true;
                let _ = ch.eof().await;
                continue;
            }
            Err(_) => break,
        };
        match msg {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } if said.len() < 16 * 1024 => said.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
        let text = String::from_utf8_lossy(&said);
        if !ended && asks_again(&text) {
            ended = true;
            rejected = true;
            if let Some(pid) = process_of(&text) {
                end(h, pid, limit).await;
            }
        }
    }
    let text = String::from_utf8_lossy(&said);
    let needs_terminal = !terminal && text.lines().any(|l| l.starts_with("sudo: sorry, you must have a tty"));
    let accepted = if rejected {
        Some(false)
    } else if code == Some(0) {
        Some(true)
    } else {
        None
    };
    Ok(Answer { accepted, needs_terminal })
}

fn asks_again(text: &str) -> bool {
    let low = text.to_lowercase();
    text.matches(PROMPT).count() >= 2 || AGAIN.iter().any(|w| low.contains(w))
}

fn process_of(text: &str) -> Option<u32> {
    text.lines().find_map(|l| l.split_once("ESS-SUDO-PID=")).and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
}

/// End the waiting `sudo`. It runs for the login account (its real user id), which may therefore end it.
async fn end(h: &Session, pid: u32, limit: Duration) {
    let kill = async {
        let mut ch = h.channel_open_session().await?;
        ch.exec(true, format!("kill -9 {pid}")).await?;
        while let Some(msg) = ch.wait().await {
            if matches!(msg, ChannelMsg::Close) {
                break;
            }
        }
        Ok::<_, russh::Error>(())
    };
    let _ = tokio::time::timeout(limit, kill).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_question_or_a_refusal_means_wrong() {
        assert!(!asks_again("ESS-SUDO-PID=12\nESS-SUDO-PW: "));
        assert!(asks_again("ESS-SUDO-PID=12\nESS-SUDO-PW: Sorry, try again.\n"));
        assert!(asks_again("ESS-SUDO-PW: ESS-SUDO-PW: "), "a server with its own wording for a wrong one");
        assert!(asks_again("sudo-rs: Authentication failed, try again."));
        assert!(asks_again("sudo: 1 incorrect password attempt"), "passwd_tries=1");
        assert!(!asks_again("Sorry, user ops is not allowed to execute '/bin/true' as root on web."));
        assert_eq!(process_of("lecture\nESS-SUDO-PID=4711\nESS-SUDO-PW: "), Some(4711));
        assert_eq!(process_of("ESS-SUDO-PW: "), None);
    }
}
