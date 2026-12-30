//! What `sudo` on a server wants, asked without ever being counted as a failed login more than once.
//!
//! Two things cost a failed login where `pam_faillock` counts them (RHEL family, Arch, hardened Ubuntu), and a few of
//! those lock the account: a wrong password, which `sudo -S` asks for again (and the end of its input then counts as a
//! second wrong one), and, with sudo 1.9.9 (Ubuntu 22.04), even `sudo -n`. So ESS asks in one place: `sudo -S … true`
//! with its input held open, ended at its first question when there is no password to give, and at its second when the
//! one given is wrong. The answer is remembered for a while, so neither is asked over and over.
//!
//! Where `sudo` asks for root's password (`Defaults targetpw` / `rootpw`, the default of openSUSE and SLES), its prompt
//! names `root`, and the root password kept for the server is given instead of the account's own.

use crate::conn::{remote, Session};
use crate::sshd::Admin;
use ess_core::Result;
use russh::{Channel, ChannelMsg};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Says its process id and becomes `sudo` (every login shell reads this line the same way).
const CHECK: &str = r#"sh -c 'LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE; echo ESS-SUDO-PID=$$; exec sudo -S -k -p "ESS-SUDO-PW %p: " true'"#;
const PROMPT: &str = "ESS-SUDO-PW";
/// The words of `sudo` itself for a wrong password, for a server whose PAM module words its own prompt.
const AGAIN: [&str; 2] = ["try again", "incorrect password"];
/// The password was right, and the account still may not run this.
const NOT_ALLOWED: [&str; 5] = ["not allowed to execute", "not in the sudoers", "may not run sudo", "not allowed to run sudo", "afraid i can't"];
/// How long `sudo` may take to ask.
const FIRST_WORD: Duration = Duration::from_secs(20);

/// What a script that needs root may do.
pub(crate) enum Gate {
    /// Go on: with this password, or (`None`) with `sudo -n` / `doas -n`.
    Run(Option<Zeroizing<String>>),
    /// Do not call `sudo` at all: it would only count against the account.
    Blocked(Admin),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    /// Runs without asking for a password.
    Free,
    /// Asked, and took the one given.
    Accepted,
    Rejected,
    /// Asks for a password, and there is none to give.
    Asks,
}

impl Said {
    fn kept_for(self) -> Duration {
        Duration::from_secs(match self {
            // a rule may be taken away on the server, and `sudo -n` would then count
            Said::Free => 60,
            Said::Accepted => 300,
            Said::Rejected => 600,
            // asking again costs nothing, and a rule added on the server must show at once
            Said::Asks => 0,
        })
    }
}

/// (when, what, whether the root password was the one given)
type Verdict = Arc<tokio::sync::Mutex<Option<(Instant, Said, bool)>>>;

/// Root passwords the app has handed over for the next calls, by server id (memory only).
fn roots() -> &'static Mutex<HashMap<String, Zeroizing<String>>> {
    static R: OnceLock<Mutex<HashMap<String, Zeroizing<String>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// Servers whose `sudo` was last seen asking for root's password.
fn ask_root() -> &'static Mutex<std::collections::HashSet<String>> {
    static A: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    A.get_or_init(Default::default)
}

/// The root password to give where `sudo` on this server asks for it (`None`: there is none).
pub fn set_root_password(server_id: &str, password: Option<&str>) {
    let mut roots = roots().lock().unwrap();
    match password.filter(|p| !p.is_empty()) {
        Some(p) => roots.insert(server_id.to_string(), Zeroizing::new(p.to_string())),
        None => roots.remove(server_id),
    };
}

/// Forget every root password handed over (the vault was locked).
pub fn forget_root_passwords() {
    roots().lock().unwrap().clear();
}

/// Whether `sudo` on this server asks for root's password (known once it has been asked).
pub fn sudo_asks_root(server_id: &str) -> bool {
    ask_root().lock().unwrap().contains(server_id)
}

/// The account named in our own prompt, once the whole prompt has arrived.
fn prompted(text: &str) -> Option<&str> {
    let rest = &text[text.find(PROMPT)? + PROMPT.len()..];
    Some(rest[..rest.find(':')?].trim())
}

fn verdicts() -> &'static Mutex<HashMap<(String, u64), Verdict>> {
    static V: OnceLock<Mutex<HashMap<(String, u64), Verdict>>> = OnceLock::new();
    V.get_or_init(Default::default)
}

fn fingerprint(password: &str) -> u64 {
    use std::hash::{BuildHasher, RandomState};
    static KEY: OnceLock<RandomState> = OnceLock::new();
    KEY.get_or_init(RandomState::new).hash_one(password)
}

/// Forget what a server said: a password or a `sudo` rule was changed, or the user wants a password tried again.
pub fn forget_sudo(server_id: &str) {
    let mine = format!("{server_id}\n");
    verdicts().lock().unwrap().retain(|(who, _), _| !who.starts_with(&mine));
}

/// Ask what `sudo` wants from this account (unless the answer is already known).
pub(crate) async fn gate(h: &Session, password: Option<&str>, limit: Duration) -> Gate {
    let password = password.filter(|p| !p.is_empty());
    let owned = |p: Option<&str>| p.map(|p| Zeroizing::new(p.to_string()));
    if h.login_is_root() {
        return Gate::Run(owned(password));
    }
    let server_id = h.identity().split('\n').next().unwrap_or("").to_string();
    let root = roots().lock().unwrap().get(&server_id).cloned();
    let root = root.as_ref().map(|r| r.as_str());
    let both = Zeroizing::new(format!("{}\0{}", password.unwrap_or(""), root.unwrap_or("")));
    let cell = verdicts().lock().unwrap().entry((h.identity().to_string(), fingerprint(&both))).or_default().clone();
    // one question at a time: whoever comes while it is being asked gets the same answer
    let mut known = cell.lock().await;
    let (said, as_root) = match known.filter(|(at, said, _)| at.elapsed() < said.kept_for()) {
        // a refused password is not sent again, but `sudo` may have stopped asking for one since
        Some((_, Said::Rejected, _)) if matches!(ask(h, None, None, limit).await, Ok((Some(Said::Free), _))) => return Gate::Run(None),
        Some((_, said, as_root)) => (Some(said), as_root),
        None => {
            // a check that can not be made (no more channels, a dropped line) leaves it to the script itself
            let (said, as_root) = ask(h, password, root, limit).await.unwrap_or((None, false));
            if let Some(said) = said {
                *known = Some((Instant::now(), said, as_root));
            }
            (said, as_root)
        }
    };
    let given = if as_root { root } else { password };
    match said {
        Some(Said::Free) => Gate::Run(None),
        Some(Said::Rejected) => Gate::Blocked(Admin::WrongPassword),
        Some(Said::Asks) if given.is_none() => Gate::Blocked(Admin::NeedPassword),
        _ => Gate::Run(owned(given)),
    }
}

/// What `sudo` said, and whether it was the root password that was given to it.
async fn ask(h: &Session, password: Option<&str>, root: Option<&str>, limit: Duration) -> Result<(Option<Said>, bool)> {
    let limit = limit.clamp(Duration::from_secs(20), Duration::from_secs(60));
    let first = attempt(h, password, root, false, limit).await?;
    if !first.needs_terminal {
        return Ok((first.said, first.as_root));
    }
    // `requiretty`: the same on a terminal
    let second = attempt(h, password, root, true, limit).await?;
    Ok((second.said, second.as_root))
}

struct Answer {
    said: Option<Said>,
    needs_terminal: bool,
    as_root: bool,
}

async fn give(ch: &mut Channel<russh::client::Msg>, password: &str) -> Result<()> {
    let mut line = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    line.extend_from_slice(password.as_bytes());
    line.push(b'\n');
    ch.data(&line[..]).await.map_err(remote)
}

async fn attempt(h: &Session, password: Option<&str>, root: Option<&str>, terminal: bool, limit: Duration) -> Result<Answer> {
    let mut ch = crate::executor::open_session(h).await.map_err(remote)?;
    if terminal {
        use russh::Pty::*;
        let raw = [ECHO, ICANON, ISIG, IEXTEN, IXON, ICRNL, INLCR, IGNCR, ISTRIP, OPOST].map(|m| (m, 0));
        ch.request_pty(false, "dumb", 80, 24, 0, 0, &raw).await.map_err(remote)?;
    }
    ch.exec(true, CHECK).await.map_err(remote)?;
    // the input stays open to the end: its end would count as a wrong password
    let (mut said, mut code) = (Vec::<u8>::new(), None);
    // the password is given when it is asked for: a terminal throws away what was typed before the question
    let (mut asked, mut sent, mut ended, mut rejected, mut gave_up) = (false, false, false, false, false);
    // what was asked for turned out to be something there is nothing to give for
    let (mut empty_handed, mut as_root) = (false, false);
    loop {
        let wait = if asked || sent { limit } else { FIRST_WORD };
        let msg = match tokio::time::timeout(wait, ch.wait()).await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(_) if !asked && !sent => {
                match password {
                    // a question worded by a PAM module is not ours: answer it all the same
                    Some(p) => {
                        give(&mut ch, p).await?;
                        sent = true;
                    }
                    None => {
                        asked = true;
                        ended = true;
                        let _ = ch.signal(russh::Sig::KILL).await;
                        if let Some(pid) = process_of(&String::from_utf8_lossy(&said)) {
                            if !end(h, pid, limit).await {
                                let _ = ch.close().await;
                                break;
                            }
                        }
                    }
                }
                continue;
            }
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
        if ended {
            continue;
        }
        let all = String::from_utf8_lossy(&said);
        let text = own(&all);
        let wrong = sent && asks_again(text);
        if let Some(user) = prompted(text).filter(|_| !wrong && !asked) {
            asked = true;
            let server_id = h.identity().split('\n').next().unwrap_or("").to_string();
            if user == "root" {
                ask_root().lock().unwrap().insert(server_id);
            } else {
                ask_root().lock().unwrap().remove(&server_id);
            }
            if !sent {
                let chosen = match root {
                    Some(r) if user == "root" => {
                        as_root = true;
                        Some(r)
                    }
                    _ => password,
                };
                match chosen {
                    Some(p) => {
                        give(&mut ch, p).await?;
                        sent = true;
                        continue;
                    }
                    None => empty_handed = true,
                }
            }
        }
        if wrong || empty_handed {
            ended = true;
            rejected = wrong;
            // the server ends what runs in this session (OpenSSH 7.9 on) …
            let _ = ch.signal(russh::Sig::KILL).await;
            // … and `kill` does it on an older one. Where neither can (one session per connection), closing is left:
            // `sudo` counts one more wrong password, and the session is free again
            if let Some(pid) = process_of(text) {
                if !end(h, pid, limit).await {
                    let _ = tokio::time::timeout(Duration::from_secs(3), async { while !matches!(ch.wait().await, Some(ChannelMsg::Close) | None) {} }).await;
                    let _ = ch.close().await;
                    // nothing more arrives for a channel that was closed from here: waiting would outlive the connection
                    break;
                }
            }
        }
    }
    // an expired password: sshd ran nothing of ours, so there is nothing to conclude about `sudo` (or to remember)
    if let Some(e) = crate::executor::expired_password(&said).filter(|_| !String::from_utf8_lossy(&said).contains("ESS-SUDO-PID=")) {
        return Err(e);
    }
    let all = String::from_utf8_lossy(&said);
    let text = own(&all);
    let needs_terminal = !terminal && text.lines().any(|l| l.starts_with("sudo: sorry, you must have a tty"));
    let has_password = sent || password.is_some();
    let said = judge(text, code, has_password, asked, sent, rejected);
    Ok(Answer { said: said.filter(|_| !needs_terminal || said == Some(Said::Rejected) || !has_password && asked), needs_terminal: needs_terminal && !rejected && !(!has_password && asked), as_root })
}

fn judge(text: &str, code: Option<u32>, has_password: bool, asked: bool, sent: bool, rejected: bool) -> Option<Said> {
    let low = text.to_lowercase();
    if rejected {
        Some(Said::Rejected)
    } else if !has_password && asked {
        Some(Said::Asks)
    } else if code == Some(0) {
        Some(if asked && sent { Said::Accepted } else { Said::Free })
    } else if asked && sent && code.is_some() && !NOT_ALLOWED.iter().any(|w| low.contains(w)) {
        // `sudo` gave up after one try (sudo-rs on a PAM error, a locked account): do not send it again
        Some(Said::Rejected)
    } else {
        None
    }
}

/// Our command's part of what the server printed: a notice written by the account's startup files comes before it, and
/// its words ("incorrect password attempts are logged") must not read as an answer of `sudo`.
fn own(text: &str) -> &str {
    text.find("ESS-SUDO-PID=").map_or(text, |i| &text[i..])
}

fn asks_again(text: &str) -> bool {
    let low = text.to_lowercase();
    text.matches(PROMPT).count() >= 2 || AGAIN.iter().any(|w| low.contains(w))
}

fn process_of(text: &str) -> Option<u32> {
    text.lines().find_map(|l| l.split_once("ESS-SUDO-PID=")).and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
}

/// End the waiting `sudo`. It runs for the login account (its real user id), which may therefore end it.
async fn end(h: &Session, pid: u32, limit: Duration) -> bool {
    let kill = async {
        let mut ch = crate::executor::open_session(h).await?;
        ch.exec(true, format!("kill -9 {pid}")).await?;
        while let Some(msg) = ch.wait().await {
            if matches!(msg, ChannelMsg::Close) {
                break;
            }
        }
        Ok::<_, russh::Error>(())
    };
    matches!(tokio::time::timeout(limit, kill).await, Ok(Ok(())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_notice_printed_at_login_is_not_read_as_an_answer_of_sudo() {
        let text = "incorrect password attempts are logged, try again later\nESS-SUDO-PID=12\n";
        assert!(!asks_again(own(text)));
        assert!(asks_again(own("ESS-SUDO-PID=12\nSorry, try again.\n")));
    }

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

    #[test]
    fn what_the_check_means() {
        let judged = |text, code, pw, asked, sent| judge(text, code, pw, asked, sent, false);
        assert_eq!(judged("", Some(0), false, false, false), Some(Said::Free));
        assert_eq!(judged("", Some(0), true, false, false), Some(Said::Free), "sudo never asked");
        assert_eq!(judged("ESS-SUDO-PW ops: ", Some(0), true, true, true), Some(Said::Accepted));
        assert_eq!(judged("ESS-SUDO-PW: ", None, false, true, false), Some(Said::Asks));
        // sudo-rs gives up at once when PAM says so: that password is not sent again
        assert_eq!(judged("[sudo: ESS-SUDO-PW:] Password: sudo: PAM error: Permission denied", Some(1), true, true, true), Some(Said::Rejected));
        assert_eq!(judged("ESS-SUDO-PW: Sorry, user ops is not allowed to execute '/bin/true' as root", Some(1), true, true, true), None);
        assert_eq!(judged("sh: exec: sudo: not found", Some(127), true, false, false), None);
    }

    #[test]
    fn the_prompt_says_whose_password_is_wanted() {
        assert_eq!(prompted("ESS-SUDO-PID=1\nESS-SUDO-PW root: "), Some("root"));
        assert_eq!(prompted("ESS-SUDO-PW ops: "), Some("ops"));
        assert_eq!(prompted("[sudo: ESS-SUDO-PW root: ] Password: "), Some("root"));
        assert_eq!(prompted("ESS-SUDO-PW ro"), None, "not all of it has arrived");
        assert_eq!(prompted("Password: "), None);
    }
}
