//! `RemoteExecutor` over SSH: edits `~/.ssh/authorized_keys` with small POSIX `sh`
//! scripts that are sent over stdin (`sh -s`), so no quoting depends on the login shell. `run` does the same for every
//! other command, too.

use crate::conn::{connect, remote};
use crate::Timeouts;
use ess_core::keys::key_blob;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::rotate::RemoteExecutor;
use ess_core::{Error, Result};
use russh::client::Handle;
use russh::ChannelMsg;
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

const OK_MARK: &str = "ESS_OK";

/// For a script that hides `sudo`'s messages: with `requiretty`, `sudo` says so on the error output, which [`run`]
/// must see to run the script again on a terminal. Stands after the line that reads the password into `p`.
macro_rules! tty_probe {
    () => {
        r#"if [ "$(id -u)" != 0 ]; then
  if [ -z "$p" ]; then e=$(LC_ALL=C sudo -n true 2>&1); else e=$(printf '%s\n' "$p" | LC_ALL=C sudo -S -k -p "" true 2>&1); fi
  case "$e" in *"sudo: sorry, you must have a tty"*) echo "sudo: sorry, you must have a tty to run sudo"; exit 1;; esac
fi
"#
    };
}
pub(crate) use tty_probe;

/// Printed by the server just before our command's own output. What the account's startup files wrote first (a notice in
/// `.bashrc`, which bash reads for a command sent over SSH) ends there, or it would be taken for the answer.
const BEGINS: &str = "ESS-OUT-BEGINS";
/// Give up waiting for that line after this much text: something ignores our command line (a forced command).
const NOTICE_LIMIT: usize = 64 * 1024;

/// Where the command's own output starts: after the [`BEGINS`] line. `None` while that line has not arrived.
fn after_begins(out: &[u8]) -> Option<usize> {
    let at = out.windows(BEGINS.len()).position(|w| w == BEGINS.as_bytes())? + BEGINS.len();
    out[at..].iter().position(|&b| b == b'\n').map(|n| at + n + 1)
}

/// A new session channel. A server that allows one per connection (`MaxSessions 1`, on hardened servers) frees the
/// place of the channel just closed a moment after the next one is asked for: asked again, it is given. One that was
/// closed while its command still ran (a wrong `sudo` password on CentOS 7) is freed only when that command has gone.
pub(crate) async fn open_session<H>(handle: &Handle<H>) -> std::result::Result<russh::Channel<russh::client::Msg>, russh::Error>
where
    H: russh::client::Handler,
{
    for wait in [20, 50, 100, 200, 400, 800, 1600, 3200, 6400] {
        match handle.channel_open_session().await {
            Err(russh::Error::ChannelOpenFailure(_)) => tokio::time::sleep(std::time::Duration::from_millis(wait)).await,
            other => return other,
        }
    }
    handle.channel_open_session().await
}

/// Synchronous facade over an internal tokio runtime, so it plugs into the
/// thread-based rotation engine. Call it from a blocking context (e.g. Tauri's
/// `spawn_blocking`), never from inside an async task.
pub struct SshExecutor {
    rt: Runtime,
    timeouts: Timeouts,
}

impl SshExecutor {
    pub fn new(timeouts: Timeouts) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|e| Error::Remote(e.to_string()))?;
        Ok(Self { rt, timeouts })
    }
}

pub(crate) struct Output {
    pub(crate) code: Option<u32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// What sshd says, in words of its own that are not translated, when it runs nothing because the account's password has expired.
const EXPIRED_MARK: &str = "Password change required but no TTY available.";
const EXPIRED: &str = "이 계정의 비밀번호가 만료되어 서버가 명령을 실행하지 않습니다. 터미널로 접속해 비밀번호를 바꾼 뒤 다시 시도하세요. 바꾼 비밀번호를 ESS 접속에 쓴다면 서버 편집에도 저장하세요.";

/// The error for it, if `said` (what a refused command left behind) says so.
pub(crate) fn expired_password(said: &[u8]) -> Option<Error> {
    String::from_utf8_lossy(said).contains(EXPIRED_MARK).then(|| Error::Remote(EXPIRED.into()))
}

/// Asked of a server that just refused something without saying why: is it because the password has expired?
pub(crate) async fn why_refused<H>(handle: &Handle<H>) -> Option<Error>
where
    H: russh::client::Handler,
{
    match run(handle, "true", b"", std::time::Duration::from_secs(20)).await {
        Err(Error::Remote(m)) if m == EXPIRED => Some(Error::Remote(m)),
        _ => None,
    }
}

const MAX_OUTPUT: usize = 16 * 1024 * 1024;
const LARGE: usize = 64 * 1024;
/// With a [`Sink`], only this much of the output is also kept in memory (enough to see why nothing started).
const HEAD: usize = 8 * 1024;

/// Takes a command's output as it arrives, for output of any size (files that are brought back).
pub(crate) trait Sink: std::marker::Send {
    fn data(&mut self, data: &[u8]);
    /// The command is about to run again (on a terminal): forget what arrived.
    fn restart(&mut self);
}

/// Runs `command` (plain `sh`) on the server, whatever the account's login shell is.
pub(crate) async fn run<H>(handle: &Handle<H>, command: &str, stdin: &[u8], timeout: std::time::Duration) -> Result<Output>
where
    H: russh::client::Handler,
{
    let (line, input) = portable(command, stdin, false);
    let out = send(handle, &line, &input, false, timeout, None).await?;
    if !wants_terminal(&out) {
        return Ok(out);
    }
    // sudo with `requiretty` (RHEL 6, hardened servers) refused before doing anything: the same again on a terminal
    let (line, input) = portable(&on_terminal(command, stdin), stdin, true);
    send(handle, &line, &input, true, timeout, None).await
}

/// [`run`] with the output handed to `sink`. There is no limit on the whole run: `idle` is the longest silence, so
/// a long transfer is not cut off while it keeps coming.
pub(crate) async fn run_into<H>(handle: &Handle<H>, command: &str, stdin: &[u8], idle: std::time::Duration, sink: &mut dyn Sink) -> Result<Output>
where
    H: russh::client::Handler,
{
    let (line, input) = portable(command, stdin, false);
    let out = send(handle, &line, &input, false, idle, Some(&mut *sink)).await?;
    if !wants_terminal(&out) {
        return Ok(out);
    }
    sink.restart();
    let (line, input) = portable(&on_terminal(command, stdin), stdin, true);
    send(handle, &line, &input, true, idle, Some(sink)).await
}

/// Send a file of this computer into `command`'s input. It is read piece by piece, so its size does not matter.
pub(crate) async fn upload<H>(handle: &Handle<H>, command: &str, file: &std::path::Path, idle: std::time::Duration) -> Result<()>
where
    H: russh::client::Handler,
{
    use tokio::io::AsyncReadExt;
    let late = || Error::Remote("upload timed out".into());
    let mut source = tokio::fs::File::open(file).await.map_err(|x| Error::Invalid(format!("{}: {x}", file.display())))?;
    let ch = tokio::time::timeout(idle, open_session(handle)).await.map_err(|_| late())?.map_err(remote)?;
    ch.exec(true, command).await.map_err(remote)?;
    let (mut from, to) = ch.split();
    // the server's messages are read while the file goes out, so that neither side waits for the other
    let write = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = source.read(&mut buf).await.map_err(|x| Error::Invalid(format!("{}: {x}", file.display())))?;
            if n == 0 {
                break;
            }
            tokio::time::timeout(idle, to.data(&buf[..n])).await.map_err(|_| late())?.map_err(remote)?;
        }
        to.eof().await.map_err(remote)?;
        Ok::<_, Error>(())
    };
    let read = async {
        let (mut code, mut err) = (None, Vec::new());
        while let Some(msg) = from.wait().await {
            match msg {
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                ChannelMsg::ExtendedData { data, .. } if err.len() < HEAD => err.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        (code, err)
    };
    let (sent, (code, err)) = tokio::join!(write, read);
    if code == Some(0) {
        sent
    } else {
        Err(expired_password(&err).unwrap_or_else(|| Error::Remote(format!("upload failed: {}", String::from_utf8_lossy(&err).trim()))))
    }
}

/// What goes over SSH for `command`. The server hands an `exec` request to the account's login shell, which may be csh or
/// fish and cannot read `sh` syntax. So the script goes over stdin and the command line is one every shell reads the same
/// way: `dd` takes exactly the script's bytes and leaves the rest (a sudo password) for the script to read.
///
/// A large script (files to send travel inside it) would take `dd` millions of reads, so there the input goes first and
/// `cat` takes all the rest. That needs the end of the stream, which a terminal (`terminal`) does not have.
fn portable(command: &str, stdin: &[u8], terminal: bool) -> (String, Zeroizing<Vec<u8>>) {
    let one_word = command.starts_with("echo ") && !command.trim_end().contains(['\n', ';', '$', '(']);
    if command == "sh -s" || one_word {
        return (command.to_string(), Zeroizing::new(stdin.to_vec()));
    }
    let mut input = Zeroizing::new(Vec::with_capacity(command.len() + stdin.len()));
    if command.len() > LARGE && !terminal {
        input.extend_from_slice(stdin);
        input.extend_from_slice(command.as_bytes());
        let line = if stdin.is_empty() {
            r#"sh -c 'eval "$(cat)"'"#.to_string()
        } else {
            format!(r#"sh -c '_in=$(dd bs=1 count={} 2>/dev/null; echo x); _cmd=$(cat); printf %s "${{_in%x}}" | eval "$_cmd"'"#, stdin.len())
        };
        return (line, input);
    }
    input.extend_from_slice(command.as_bytes());
    input.extend_from_slice(stdin);
    (format!(r#"sh -c 'eval "$(dd bs=1 count={} 2>/dev/null)"'"#, command.len()), input)
}

/// `command` for a run on a terminal. Its input still comes from a pipe that ends, so a wrong password can not leave
/// sudo waiting at the terminal for another one. The password passes through a shell variable and the built-in `printf`,
/// never through the arguments of a program.
fn on_terminal(command: &str, stdin: &[u8]) -> String {
    if stdin.is_empty() {
        format!("{{\n{command}\n}} </dev/null")
    } else {
        format!("_in=$(dd bs=1 count={} 2>/dev/null; echo x)\nprintf %s \"${{_in%x}}\" | {{\n{command}\n}}", stdin.len())
    }
}

fn wants_terminal(out: &Output) -> bool {
    // at the start of a line only: the same words appear inside sudo's own log lines, which a report reads
    out.stdout.lines().chain(out.stderr.lines()).any(|l| l.starts_with("sudo: sorry, you must have a tty to run sudo"))
}

async fn send<H>(handle: &Handle<H>, command: &str, stdin: &[u8], terminal: bool, timeout: std::time::Duration, mut sink: Option<&mut dyn Sink>) -> Result<Output>
where
    H: russh::client::Handler,
{
    let streaming = sink.is_some();
    let work = async {
        let mut ch = open_session(handle).await.map_err(remote)?;
        if terminal {
            // raw: nothing is echoed back (the password) or translated (line ends, control characters)
            use russh::Pty::*;
            let raw = [ECHO, ICANON, ISIG, IEXTEN, IXON, ICRNL, INLCR, IGNCR, ISTRIP, OPOST].map(|m| (m, 0));
            ch.request_pty(false, "dumb", 80, 24, 0, 0, &raw).await.map_err(remote)?;
        }
        // every login shell reads this the same way, csh and fish too
        ch.exec(true, format!("echo {BEGINS}; {command}")).await.map_err(remote)?;
        if !stdin.is_empty() {
            ch.data(stdin).await.map_err(remote)?;
        }
        // a terminal has no half-close: the command reads exactly the bytes it was told about
        if !terminal {
            ch.eof().await.map_err(remote)?;
        }
        let (mut out, mut err, mut code) = (Vec::new(), Vec::new(), None);
        let mut end = Vec::<u8>::new();
        // what came before the command's own output, held back from the sink until the line that ends it
        let mut held = streaming.then(Vec::<u8>::new);
        loop {
            let msg = if streaming { tokio::time::timeout(timeout, ch.wait()).await.map_err(|_| Error::Remote("command timed out".into()))? } else { ch.wait().await };
            let Some(msg) = msg else { break };
            match msg {
                ChannelMsg::Data { data } if streaming => {
                    let data = match held.as_mut() {
                        Some(h) => {
                            h.extend_from_slice(&data);
                            match after_begins(h) {
                                Some(n) => held.take().map(|h| h[n..].to_vec()).unwrap_or_default(),
                                None if h.len() > NOTICE_LIMIT => held.take().unwrap_or_default(),
                                None => continue,
                            }
                        }
                        None => data.to_vec(),
                    };
                    if let Some(s) = sink.as_mut() {
                        s.data(&data);
                    }
                    if out.len() < HEAD {
                        out.extend_from_slice(&data);
                    }
                }
                // A server that never stops talking can not fill this computer's memory: after 16 MiB only the
                // last few KiB are kept (our own result lines, like `ESS_RC=`, come last).
                ChannelMsg::Data { data } if out.len() < MAX_OUTPUT => out.extend_from_slice(&data),
                ChannelMsg::Data { data } => {
                    end.extend_from_slice(&data);
                    if end.len() > 8192 {
                        end.drain(..end.len() - 4096);
                    }
                }
                ChannelMsg::ExtendedData { data, .. } if err.len() < MAX_OUTPUT => err.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                _ => {}
            }
        }
        // our command never started: nothing it could have printed is mistaken for this
        let started = held.is_none() && (streaming || after_begins(&out).is_some());
        if let Some(e) = expired_password(&err).filter(|_| !started) {
            return Err(e);
        }
        out.extend_from_slice(&end);
        match held {
            // the line never came: all there is to show
            Some(h) => {
                if let Some(s) = sink.as_mut() {
                    s.data(&h);
                }
                out = h;
            }
            None if !streaming => {
                if let Some(n) = after_begins(&out) {
                    out.drain(..n);
                }
            }
            None => {}
        }
        Ok::<_, Error>(Output {
            code,
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
        })
    };
    if streaming {
        return work.await;
    }
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| Error::Remote("command timed out".into()))?
}

pub(crate) fn check_ok(out: Output, what: &str) -> Result<()> {
    if out.code == Some(0) && out.stdout.lines().any(|l| l.trim() == OK_MARK) {
        Ok(())
    } else {
        let msg = out.stderr.trim();
        Err(Error::Remote(format!(
            "{what} failed (exit {:?}){}{}",
            out.code,
            if msg.is_empty() { "" } else { ": " },
            msg
        )))
    }
}

/// Key bodies are base64; anything else must never reach a shell script.
fn safe_blob(blob: &str) -> Result<&str> {
    if !blob.is_empty() && blob.len() < 2048 && blob.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')) {
        Ok(blob)
    } else {
        Err(Error::Invalid("key body contains unexpected characters".into()))
    }
}

/// Removes every line containing `$blob`, preserving file mode/owner (content is
/// rewritten in place via `cat >`). `grep -v` exits 1 when nothing is left; that is fine.
fn strip_lines(blob: &str) -> String {
    format!(
        r#"{OVER}f="$HOME/.ssh/authorized_keys"
t="$f.ess-tmp.$$"
grep -vF -- "{blob}" "$f" > "$t" || [ $? -eq 1 ]
ess_over "$t" "$f"
rm -f "$t"
"#,
        OVER = crate::sshd::OVER
    )
}

fn authorize_script(line: &str, new_blob: &str) -> Result<String> {
    if line.contains('\n') || line.contains('\r') || line.contains("ESS_EOF") {
        return Err(Error::Invalid("authorized_keys line must be a single clean line".into()));
    }
    let new_blob = safe_blob(new_blob)?;
    Ok(format!(
        r#"set -e
umask 077
d="$HOME/.ssh"
f="$d/authorized_keys"
mkdir -p "$d"
chmod 700 "$d"
touch "$f"
chmod 600 "$f"
{over}t="$f.ess-tmp.$$"
trap 'rm -f "$t"' EXIT
grep -vF -- "{new_blob}" "$f" > "$t" || [ $? -eq 1 ]
IFS= read -r line <<'ESS_EOF'
{line}
ESS_EOF
printf '%s\n' "$line" >> "$t"
ess_over "$t" "$f"
echo {OK_MARK}
"#,
        over = crate::sshd::OVER
    ))
}

fn revoke_script(blob: &str) -> Result<String> {
    let blob = safe_blob(blob)?;
    Ok(format!(
        r#"set -e
umask 077
f="$HOME/.ssh/authorized_keys"
if [ ! -f "$f" ]; then echo {OK_MARK}; exit 0; fi
{strip}echo {OK_MARK}
"#,
        strip = strip_lines(blob)
    ))
}

impl SshExecutor {
    fn exec(&self, server: &Server, key: &KeyEntry, via: &[Hop], script: &str, what: &str) -> Result<()> {
        self.rt.block_on(async {
            let h = connect(server, key, via, self.timeouts.connect, false).await?;
            let out = run(&h, "sh -s", crate::cwd::lf(script).as_bytes(), self.timeouts.command).await;
            let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            check_ok(out?, what)
        })
    }
}

impl RemoteExecutor for SshExecutor {
    fn authorize(&self, server: &Server, using: &KeyEntry, via: &[Hop], line: &str) -> Result<()> {
        // `line` is "<options> <type> <blob> <comment>"; recover the blob of the key being added.
        let blob = line
            .split_whitespace()
            .find(|t| t.starts_with("AAAA"))
            .ok_or_else(|| Error::Invalid("no key body in authorized_keys line".into()))?;
        self.exec(server, using, via, &authorize_script(line, blob)?, "authorizing new key")
    }

    fn verify(&self, server: &Server, key: &KeyEntry, via: &[Hop]) -> Result<()> {
        self.exec(server, key, via, &format!("echo {OK_MARK}\n"), "login check")
    }

    fn revoke(&self, server: &Server, using: &KeyEntry, via: &[Hop], blob: &str) -> Result<()> {
        // Never saw off the branch we are sitting on.
        if !using.is_password() && key_blob(&using.public_openssh)? == blob {
            return Err(Error::Invalid("refusing to revoke the key used for this connection".into()));
        }
        self.exec(server, using, via, &revoke_script(blob)?, "revoking key")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_printed_at_login_ends_where_the_commands_output_begins() {
        let cut = |s: &str| super::after_begins(s.as_bytes()).map(|n| s[n..].to_string());
        assert_eq!(cut("ESS-OUT-BEGINS\nhello\n"), Some("hello\n".into()));
        assert_eq!(cut("authorized use only\nwelcome\nESS-OUT-BEGINS\r\nhello"), Some("hello".into()));
        assert_eq!(cut("ESS-OUT-BEGINS"), None, "the line is not whole yet");
        assert_eq!(cut("a notice\n"), None);
    }

    #[test]
    fn the_command_line_reads_the_same_in_every_login_shell() {
        let (line, input) = super::portable("if true; then\n  echo 'a'\nfi\n", b"pw\n", false);
        assert_eq!(line, r#"sh -c 'eval "$(dd bs=1 count=28 2>/dev/null)"'"#);
        assert_eq!(&input[..], b"if true; then\n  echo 'a'\nfi\npw\n");
        // nothing csh or fish treat specially outside or inside their single quotes
        assert!(!line.contains(['\n', '!', '\\']));
        assert_eq!(super::portable("sh -s", b"x", false).0, "sh -s");
        assert_eq!(super::portable("echo ESS_OK\n", b"", false).0, "echo ESS_OK\n");
        assert_ne!(super::portable("echo a; b", b"", false).0, "echo a; b");
    }

    #[cfg(unix)]
    #[test]
    fn what_goes_over_really_runs_with_its_input() {
        use std::io::Write;
        let run = |line: &str, input: &[u8]| {
            let mut c = std::process::Command::new("sh")
                .args(["-c", line])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(input).unwrap();
            let o = c.wait_with_output().unwrap();
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned())
        };
        let script = "read -r p\ncat <<'E'\nit's $HOME\nE\nprintf '%s\\n' \"got $p\"\nexit 3\n";
        let secret = b"a%s \\b'c\n";
        let (line, input) = super::portable(script, secret, false);
        assert_eq!(run(&line, &input), (Some(3), "it's $HOME\ngot a%s \\b'c\n".into()));
        // the variant for a terminal gives the command the same input, from a pipe that ends
        let (line, input) = super::portable(&super::on_terminal("read -r p; printf '%s\\n' \"got $p\"; cat; echo end", secret), secret, true);
        assert_eq!(run(&line, &input), (Some(0), "got a%s \\b'c\nend\n".into()));
        let (line, input) = super::portable(&super::on_terminal("cat; echo end", b""), b"", true);
        assert_eq!(run(&line, &input), (Some(0), "end\n".into()));
        // a large script (files travel inside it) reaches the shell whole, and its input is still its own
        let large = format!("{}read -r p\nprintf '%s\\n' \"got $p\"\nexit 3\n", "# 0123456789012345678901234567890123456789\n".repeat(200_000));
        let (line, input) = super::portable(&large, secret, false);
        assert!(line.contains("_cmd=$(cat)") && !line.contains(['\n', '!', '\\']), "{line}");
        assert_eq!(run(&line, &input), (Some(3), "got a%s \\b'c\n".into()));
        let (line, input) = super::portable(&large, b"", false);
        assert_eq!(run(&line, &input), (Some(3), "got \n".into()));
    }

    #[test]
    fn only_sudo_itself_asking_for_a_terminal_counts() {
        let out = |stdout: &str| super::Output { code: Some(1), stdout: stdout.into(), stderr: String::new() };
        assert!(super::wants_terminal(&out("lecture\nsudo: sorry, you must have a tty to run sudo\nESS_RC=1\n")));
        assert!(!super::wants_terminal(&out("ESS_SUDOLOG=... sudo: sorry, you must have a tty to run sudo ; COMMAND=/bin/ls\n")));
    }

    use super::*;

    #[test]
    fn scripts_reject_unsafe_input() {
        assert!(revoke_script("AAAA\"; rm -rf / #").is_err());
        assert!(revoke_script("").is_err());
        assert!(authorize_script("ssh-ed25519 AAAA x\nssh-rsa EVIL", "AAAA").is_err());
        assert!(authorize_script("ssh-ed25519 AAAA ESS_EOF", "AAAA").is_err());
        assert!(authorize_script("ssh-ed25519 AAAAC3Nza x", "AAAAC3Nza").is_ok());
    }

    #[test]
    fn scripts_are_valid_posix_sh() {
        let a = authorize_script("from=\"1.2.3.4\" ssh-ed25519 AAAAC3Nza c", "AAAAC3Nza").unwrap();
        let r = revoke_script("AAAAC3Nza").unwrap();
        for s in [a, r] {
            assert!(crate::sh_syntax_ok(&s).unwrap(), "syntax error in:\n{s}");
        }
    }
}
