//! Optional, user-approved server setup that makes the remote shell report its current
//! directory to the terminal with the standard OSC 7 escape sequence. EasySecureSSH uses it
//! to know where dropped files should go.
//!
//! It appends one clearly marked block to `~/.bashrc` (and `~/.zshrc` if present), keeps a
//! one-time backup (`*.ess-backup`), is idempotent, and can be removed again completely.

use crate::conn::connect;
use crate::executor::{check_ok, run, Output};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;

pub const BEGIN: &str = "# >>> EasySecureSSH cwd tracking >>>";
pub const END: &str = "# <<< EasySecureSSH cwd tracking <<<";

/// Remote scripts must use plain `\n`. A Windows checkout can turn the string literals below into
/// `\r\n`, and a stray `\r` in a server's `.bashrc` makes every login print errors.
pub(crate) fn lf(s: &str) -> String {
    s.replace('\r', "")
}

/// The block that is appended to the rc file(s). Works in bash and zsh; prints nothing by itself.
pub fn snippet() -> String {
    lf(&snippet_raw())
}

fn snippet_raw() -> String {
    format!(
        r###"{BEGIN}
# Tells EasySecureSSH (through the standard OSC 7 escape sequence) which directory you are in,
# so files dropped onto the terminal land here. To remove: delete everything between the two
# marker lines, or use "Remove" in EasySecureSSH.
__ess_osc7() {{
  [ -n "${{ZSH_VERSION-}}" ] && setopt localoptions nomultibyte 2>/dev/null
  local LC_ALL=C s="$PWD" o="" c i
  case "$s" in
    *[!a-zA-Z0-9/._~-]*)
      for ((i = 0; i < ${{#s}}; i++)); do
        c="${{s:i:1}}"
        case "$c" in
          [a-zA-Z0-9/._~-]) o="$o$c" ;;
          # musl (Alpine) gives 0xDF80+ for a byte above 127: keep the low byte only
          *) o="$o$(printf '%%%02X' "$(( $(printf '%d' "'$c") & 255 ))")" ;;
        esac
      done ;;
    *) o="$s" ;;
  esac
  printf '\033]7;file://%s%s\033\\' "${{HOSTNAME:-${{HOST:-localhost}}}}" "$o"
}}
if [ -n "${{BASH_VERSION-}}" ]; then
  case ";${{PROMPT_COMMAND-}};" in
    *";__ess_osc7;"*) ;;
    *) PROMPT_COMMAND="__ess_osc7${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}" ;;
  esac
elif [ -n "${{ZSH_VERSION-}}" ]; then
  precmd_functions+=(__ess_osc7)
fi
{END}"###
    )
}

pub(crate) fn install_script() -> String {
    format!(
        r###"set -e
{over}BEGIN='{BEGIN}'
NEW=0
add_block() {{
  f="$1"
  if [ -f "$f" ] && grep -qF -- "$BEGIN" "$f"; then return 0; fi
  t="$f.ess-new.$$"
  trap 'rm -f "$t"' EXIT
  : > "$t"
  if [ -f "$f" ]; then
    [ -e "$f.ess-backup" ] || cp -p "$f" "$f.ess-backup"
    cat "$f" >> "$t"
    if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$t"; fi
  fi
  cat >> "$t" <<'ESS_BLOCK'
{snippet}
ESS_BLOCK
  # a file that exists keeps its owner and mode; a full disk leaves it as it was
  if [ -f "$f" ]; then ess_over "$t" "$f"; rm -f "$t"; else mv "$t" "$f"; fi
  NEW=1
}}
add_block "$HOME/.bashrc"
if [ -f "$HOME/.zshrc" ]; then add_block "$HOME/.zshrc"; fi
if [ "$NEW" = 1 ]; then echo ESS_NEW; else echo ESS_HAVE; fi
echo ESS_OK
"###,
        snippet = snippet(),
        over = crate::sshd::OVER
    )
}

pub(crate) fn remove_script() -> String {
    format!(
        r###"set -e
{over}for f in "$HOME/.bashrc" "$HOME/.zshrc"; do
  [ -f "$f" ] || continue
  grep -qF -- '{BEGIN}' "$f" || continue
  t="$f.ess-tmp.$$"
  skip=0
  while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in *'{BEGIN}'*) skip=1;; esac
    [ "$skip" = 1 ] || printf '%s\n' "$l"
    case "$l" in *'{END}'*) skip=0;; esac
  done < "$f" > "$t"
  ess_over "$t" "$f"
  rm -f "$t"
done
echo ESS_OK
"###,
        over = crate::sshd::OVER
    )
}

pub(crate) fn status_script() -> String {
    format!(
        r###"f="$HOME/.bashrc"
if [ -f "$f" ] && grep -qF -- '{BEGIN}' "$f"; then echo ESS_YES; else echo ESS_NO; fi
"###
    )
}

pub(crate) async fn exec(server: &Server, key: &KeyEntry, via: &[Hop], script: &str, timeouts: Timeouts) -> Result<Output> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", lf(script).as_bytes(), timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    out
}

/// What happened when a terminal was opened with "make sure folder tracking is installed".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Tracking {
    /// Not attempted (switched off for this server or in the settings).
    Skipped,
    /// The block was added just now.
    Installed,
    /// The block was already there; nothing was changed.
    AlreadyPresent,
    /// Best effort failed (unusual shell, read-only home, ...). The terminal still opens.
    Failed(String),
}

/// Install the block over an already authenticated connection, before the shell starts, so the very
/// first prompt already reports the directory. Never fails the connection: problems are returned.
pub(crate) async fn ensure_installed<H: russh::client::Handler>(handle: &russh::client::Handle<H>) -> Tracking {
    let limit = std::time::Duration::from_secs(8);
    match run(handle, "sh -s", lf(&install_script()).as_bytes(), limit).await {
        Ok(out) if out.code == Some(0) && out.stdout.lines().any(|l| l.trim() == "ESS_NEW") => Tracking::Installed,
        Ok(out) if out.code == Some(0) && out.stdout.lines().any(|l| l.trim() == "ESS_HAVE") => Tracking::AlreadyPresent,
        Ok(out) => {
            let err = out.stderr.trim();
            Tracking::Failed(if err.is_empty() { format!("exit {:?}", out.code) } else { err.to_string() })
        }
        Err(e) => Tracking::Failed(e.to_string()),
    }
}

/// Add the tracking block on the server (idempotent).
pub async fn install_cwd_tracking(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<()> {
    check_ok(exec(server, key, via, &install_script(), timeouts).await?, "installing folder tracking")
}

/// Remove the tracking block again.
pub async fn remove_cwd_tracking(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<()> {
    check_ok(exec(server, key, via, &remove_script(), timeouts).await?, "removing folder tracking")
}

/// Is the block currently present in the server's `~/.bashrc`?
pub async fn cwd_tracking_installed(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<bool> {
    let out = exec(server, key, via, &status_script(), timeouts).await?;
    Ok(out.stdout.lines().any(|l| l.trim() == "ESS_YES"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh_syntax_ok(script: &str) {
        assert!(crate::sh_syntax_ok(script).unwrap(), "syntax error in:\n{script}");
    }

    #[test]
    fn install_script_says_whether_it_changed_anything() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".bashrc"), "# mine\n").unwrap();
        let run = || {
            let o = std::process::Command::new("sh").arg("-c").arg(install_script()).env("HOME", dir.path()).output().unwrap();
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        let first = run();
        assert!(first.contains("ESS_NEW") && !first.contains("ESS_HAVE") && first.contains("ESS_OK"), "{first}");
        let second = run();
        assert!(second.contains("ESS_HAVE") && !second.contains("ESS_NEW") && second.contains("ESS_OK"), "{second}");
        // a second run really did not touch the file again
        assert_eq!(std::fs::read_to_string(dir.path().join(".bashrc")).unwrap().matches(BEGIN).count(), 1);
    }

    #[test]
    fn remote_text_never_contains_carriage_returns() {
        // Runs on every platform, including Windows CI where a CRLF checkout could sneak `\r` in.
        assert_eq!(lf("a\r\nb\rc\n"), "a\nbc\n");
        assert!(!snippet().contains('\r'), "the block written into .bashrc must be LF-only");
        assert_eq!(lf("x\r\ny"), "x\ny");
        assert_eq!(lf("no change\n"), "no change\n");
    }

    #[test]
    fn scripts_are_valid_sh() {
        sh_syntax_ok(&install_script());
        sh_syntax_ok(&remove_script());
        sh_syntax_ok(&status_script());
    }

    #[cfg(unix)] // runs bash; the snippet itself only ever runs on the Linux server
    #[test]
    fn snippet_is_valid_bash_and_has_both_markers() {
        let s = snippet();
        assert!(s.starts_with(BEGIN) && s.ends_with(END));
        let st = std::process::Command::new("bash").arg("-n").arg("-c").arg(&s).status().unwrap();
        assert!(st.success(), "bash syntax error:\n{s}");
    }

    #[cfg(unix)] // runs bash; the snippet itself only ever runs on the Linux server
    #[test]
    fn snippet_emits_a_properly_encoded_osc7() {
        let dir = tempfile::tempdir().unwrap();
        let tricky = dir.path().join("a b").join("한글%x");
        std::fs::create_dir_all(&tricky).unwrap();
        let script = format!("{}\ncd '{}'\n__ess_osc7\n", snippet(), tricky.display());
        let out = std::process::Command::new("bash").arg("-c").arg(&script).env("HOSTNAME", "box").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let got = String::from_utf8(out.stdout).unwrap();
        let enc = format!("{}/a%20b/%ED%95%9C%EA%B8%80%25x", dir.path().display());
        assert_eq!(got, format!("\x1b]7;file://box{enc}\x1b\\"));
    }

    #[cfg(unix)] // runs bash; the snippet itself only ever runs on the Linux server
    #[test]
    fn simple_paths_are_not_encoded() {
        let script = format!("{}\ncd /tmp\n__ess_osc7\n", snippet());
        let out = std::process::Command::new("bash").arg("-c").arg(&script).env("HOSTNAME", "h").output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "\x1b]7;file://h/tmp\x1b\\");
    }

    #[cfg(unix)] // runs bash; the snippet itself only ever runs on the Linux server
    #[test]
    fn prompt_command_hook_is_added_once_and_keeps_existing_hooks() {
        let script = format!("PROMPT_COMMAND='echo hi'\n{s}\n{s}\necho \"$PROMPT_COMMAND\"\n", s = snippet());
        let out = std::process::Command::new("bash").arg("-c").arg(&script).output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "__ess_osc7;echo hi");
    }

    #[test]
    fn remove_script_cuts_only_the_block() {
        let dir = tempfile::tempdir().unwrap();
        let rc = dir.path().join(".bashrc");
        std::fs::write(&rc, format!("before\n{}\nafter\n", snippet())).unwrap();
        let st = std::process::Command::new("sh")
            .arg("-c")
            .arg(remove_script())
            .env("HOME", dir.path())
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&st.stdout).contains("ESS_OK"));
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), "before\nafter\n");
    }

    #[test]
    fn install_script_is_idempotent_backs_up_and_fixes_missing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let rc = dir.path().join(".bashrc");
        std::fs::write(&rc, "alias ll='ls -l'").unwrap(); // no trailing newline
        let run = || {
            std::process::Command::new("sh").arg("-c").arg(install_script()).env("HOME", dir.path()).output().unwrap()
        };
        assert!(String::from_utf8_lossy(&run().stdout).contains("ESS_OK"));
        assert!(String::from_utf8_lossy(&run().stdout).contains("ESS_OK"));
        let text = std::fs::read_to_string(&rc).unwrap();
        assert!(text.starts_with("alias ll='ls -l'\n# >>> EasySecureSSH"), "{text}");
        assert_eq!(text.matches(BEGIN).count(), 1, "installed twice");
        assert_eq!(std::fs::read_to_string(dir.path().join(".bashrc.ess-backup")).unwrap(), "alias ll='ls -l'");
    }
}
