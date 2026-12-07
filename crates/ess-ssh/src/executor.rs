//! `RemoteExecutor` over SSH: edits `~/.ssh/authorized_keys` with small POSIX `sh`
//! scripts that are sent over stdin (`sh -s`), so no quoting depends on the login shell.

use crate::conn::{connect, remote};
use crate::Timeouts;
use ess_core::keys::key_blob;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::rotate::RemoteExecutor;
use ess_core::{Error, Result};
use russh::client::Handle;
use russh::ChannelMsg;
use tokio::runtime::Runtime;

const OK_MARK: &str = "ESS_OK";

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

const MAX_OUTPUT: usize = 16 * 1024 * 1024;

pub(crate) async fn run<H>(handle: &Handle<H>, command: &str, stdin: &[u8], timeout: std::time::Duration) -> Result<Output>
where
    H: russh::client::Handler,
{
    let work = async {
        let mut ch = handle.channel_open_session().await.map_err(remote)?;
        ch.exec(true, command).await.map_err(remote)?;
        if !stdin.is_empty() {
            ch.data(stdin).await.map_err(remote)?;
        }
        ch.eof().await.map_err(remote)?;
        let (mut out, mut err, mut code) = (Vec::new(), Vec::new(), None);
        let mut end = Vec::<u8>::new();
        while let Some(msg) = ch.wait().await {
            match msg {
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
        out.extend_from_slice(&end);
        Ok::<_, Error>(Output {
            code,
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
        })
    };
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
        r#"f="$HOME/.ssh/authorized_keys"
t="$f.ess-tmp.$$"
grep -vF -- "{blob}" "$f" > "$t" || [ $? -eq 1 ]
cat "$t" > "$f"
rm -f "$t"
"#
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
if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi
{strip}IFS= read -r line <<'ESS_EOF'
{line}
ESS_EOF
printf '%s\n' "$line" >> "$f"
echo {OK_MARK}
"#,
        strip = strip_lines(new_blob)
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
            let st = std::process::Command::new("sh").arg("-n").arg("-c").arg(&s).status().unwrap();
            assert!(st.success(), "syntax error in:\n{s}");
        }
    }
}
