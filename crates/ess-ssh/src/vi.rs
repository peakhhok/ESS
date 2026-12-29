//! Debian/Ubuntu's default `vi` is `vim-tiny`, which starts in *Vi-compatible* mode when the user has
//! no `~/.vimrc`. In that mode the special keys that start with ESC (Insert, arrows, Home/End, ...)
//! are not understood while typing text, so vi seems to hang for a while and then does something
//! odd, and the `-- INSERT --` indicator is not shown. Most users never learn why.
//!
//! This module detects that state (read-only) and can create a tiny `~/.vimrc` that leaves
//! compatible mode. It never overwrites an existing config.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::{check_ok, run, Output};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;

/// What the server's `vi` looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ViState {
    /// Not checked (the user chose "don't show again").
    Skipped,
    /// Fine: `vi` starts with `nocompatible`.
    Ok,
    /// `vi` runs in Vi-compatible mode: Insert/arrow keys misbehave while typing.
    Compat,
    /// It was Vi-compatible and `~/.vimrc` was created just now (before the shell started).
    Fixed,
    /// No `vi` on this server.
    Missing,
    /// Could not tell (unusual `vi`, timeout, ...). Treated as "do nothing".
    Unknown,
}

/// The content that [`create_vimrc`] writes. The first line identifies it as ours.
pub const VIMRC_MARK: &str = "\" Created by EasySecureSSH";

pub fn vimrc_text() -> String {
    format!(
        "{VIMRC_MARK}: leaves Vi-compatible mode so Insert, arrow keys and Home/End work while typing\n\
         \" and the -- INSERT -- indicator is shown. Delete this file to undo.\n\
         set nocompatible\n\
         set showmode\n"
    )
}

/// Asks the real `vi` for its `compatible` option after a *real* startup (so `~/.vimrc`, system
/// vimrc and `defaults.vim` all count). `-es` would be simpler but skips all initialisation and
/// would keep reporting "compatible" even after the user's vimrc exists. `-s /dev/null` avoids
/// vim's 2-second "output is not a terminal" pause; `timeout` bounds an unusual `vi` that hangs.
pub(crate) fn probe_script() -> String {
    r###"if ! command -v vi >/dev/null 2>&1; then echo ESS_VI_MISSING; echo ESS_OK; exit 0; fi
T=""
if timeout 1 true >/dev/null 2>&1; then T="timeout"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t"; fi
# `-s /dev/null` (a script of keys to run, empty) makes vim start at once instead of pausing 2 seconds because there is
# no terminal; every vim has it, while --not-a-term is unknown before 8.0 (RHEL/CentOS 7, Ubuntu 14.04)
o=$(mktemp 2>/dev/null || echo "/tmp/.ess-vi.$$")
TERM=dumb ${T:+$T 2} vi -n -s /dev/null -c "redir! > $o" -c 'set cp?' -c 'redir END' -c 'qa!' </dev/null >/dev/null 2>&1
r=$(tr -d ' \r\n' < "$o" 2>/dev/null)
rm -f "$o"
case "$r" in
  nocompatible) echo ESS_VI_OK ;;
  compatible) echo ESS_VI_COMPAT ;;
  *) echo ESS_VI_UNKNOWN ;;
esac
echo ESS_OK
"###
    .to_string()
}

fn classify(out: &Output) -> ViState {
    if out.code != Some(0) {
        return ViState::Unknown;
    }
    let has = |m: &str| out.stdout.lines().any(|l| l.trim() == m);
    if has("ESS_VI_COMPAT") {
        ViState::Compat
    } else if has("ESS_VI_OK") {
        ViState::Ok
    } else if has("ESS_VI_MISSING") {
        ViState::Missing
    } else {
        ViState::Unknown
    }
}

/// Look at the server's `vi` over an already authenticated connection. Never fails the connection.
///
/// With `fix`, a Vi-compatible `vi` is repaired on the spot by creating `~/.vimrc` (only when no
/// vim config exists; the script refuses otherwise). If that does not work the state stays
/// `Compat`, so the UI can still explain the problem.
pub(crate) async fn probe<H: russh::client::Handler>(handle: &russh::client::Handle<H>, fix: bool) -> ViState {
    let limit = std::time::Duration::from_secs(8);
    let state = match run(handle, "sh -s", lf(&probe_script()).as_bytes(), limit).await {
        Ok(out) => classify(&out),
        Err(_) => ViState::Unknown,
    };
    if state != ViState::Compat || !fix {
        return state;
    }
    match run(handle, "sh -s", lf(&create_script()).as_bytes(), limit).await {
        Ok(out) if out.code == Some(0) && out.stdout.lines().any(|l| l.trim() == "ESS_VIMRC_CREATED") => ViState::Fixed,
        _ => ViState::Compat,
    }
}

fn create_script() -> String {
    format!(
        r###"set -e
f="$HOME/.vimrc"
if [ -e "$f" ] || [ -e "$HOME/.vim/vimrc" ]; then echo ESS_VIMRC_EXISTS; echo ESS_OK; exit 0; fi
t="$f.ess-new.$$"
trap 'rm -f "$t"' EXIT
cat > "$t" <<'ESS_VIMRC'
{text}ESS_VIMRC
mv "$t" "$f"
echo ESS_VIMRC_CREATED
echo ESS_OK
"###,
        text = vimrc_text()
    )
}

fn remove_script() -> String {
    // Only delete the file when it is byte-for-byte what we wrote; a file the user edited stays.
    format!(
        r###"set -e
f="$HOME/.vimrc"
if [ ! -e "$f" ]; then echo ESS_VIMRC_ABSENT; echo ESS_OK; exit 0; fi
t="$f.ess-cmp.$$"
cat > "$t" <<'ESS_VIMRC'
{text}ESS_VIMRC
if cmp -s "$t" "$f"; then rm -f "$f" "$t"; echo ESS_VIMRC_REMOVED; else rm -f "$t"; echo ESS_VIMRC_CHANGED; fi
echo ESS_OK
"###,
        text = vimrc_text()
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VimrcOutcome {
    /// `~/.vimrc` was created.
    Created,
    /// A vim config already exists: nothing was changed.
    AlreadyExists,
    /// The file was removed (it was exactly ours).
    Removed,
    /// There was nothing to remove.
    Absent,
    /// The file exists but is not exactly what we created: left alone.
    ChangedByUser,
}

async fn exec(server: &Server, key: &KeyEntry, via: &[Hop], script: &str, timeouts: Timeouts) -> Result<Output> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", lf(script).as_bytes(), timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    out
}

fn outcome(out: Output, what: &str, map: &[(&str, VimrcOutcome)]) -> Result<VimrcOutcome> {
    let found = map.iter().find(|(m, _)| out.stdout.lines().any(|l| l.trim() == *m)).map(|(_, o)| *o);
    match found {
        Some(o) if out.code == Some(0) => Ok(o),
        _ => check_ok(out, what).and(Err(Error::Remote(format!("{what}: unexpected answer from the server")))),
    }
}

/// Create `~/.vimrc` (only if no vim config exists).
pub async fn create_vimrc(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<VimrcOutcome> {
    let out = exec(server, key, via, &create_script(), timeouts).await?;
    outcome(out, "creating ~/.vimrc", &[("ESS_VIMRC_CREATED", VimrcOutcome::Created), ("ESS_VIMRC_EXISTS", VimrcOutcome::AlreadyExists)])
}

/// Undo [`create_vimrc`]: removes `~/.vimrc` only if it is exactly what we created.
pub async fn remove_vimrc(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<VimrcOutcome> {
    let out = exec(server, key, via, &remove_script(), timeouts).await?;
    outcome(
        out,
        "removing ~/.vimrc",
        &[("ESS_VIMRC_REMOVED", VimrcOutcome::Removed), ("ESS_VIMRC_ABSENT", VimrcOutcome::Absent), ("ESS_VIMRC_CHANGED", VimrcOutcome::ChangedByUser)],
    )
}

/// Check the server's `vi` on demand (the same probe that runs when a terminal opens).
pub async fn vi_state(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<ViState> {
    Ok(classify(&exec(server, key, via, &probe_script(), timeouts).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[cfg(unix)]
    fn sh(script: &str, home: &std::path::Path, path: Option<&str>) -> String {
        // Absolute path: with a custom PATH the child's `sh` lookup would otherwise fail.
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(script).env("HOME", home);
        if let Some(p) = path {
            c.env("PATH", p);
        }
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    }

    /// A PATH whose `vi` behaves like Debian's default `vi` (vim-tiny + `set compatible` in the
    /// system vimrc): Vi-compatible until the user has a `~/.vimrc`, and then it follows that file.
    /// Needs a real `vim` on the machine running the tests.
    #[cfg(unix)]
    fn debian_style_vi_path() -> Option<String> {
        use std::os::unix::fs::PermissionsExt;
        let vim = ["/usr/bin/vim", "/usr/local/bin/vim", "/usr/bin/vim.basic"].into_iter().find(|p| std::path::Path::new(p).exists())?;
        let dir = tempfile::tempdir().unwrap().keep();
        let script = format!(
            "#!/bin/sh\nif [ -e \"$HOME/.vimrc\" ]; then exec {vim} -u \"$HOME/.vimrc\" \"$@\"; else exec {vim} -C -u NONE \"$@\"; fi\n"
        );
        std::fs::write(dir.join("vi"), script).unwrap();
        std::fs::set_permissions(dir.join("vi"), std::fs::Permissions::from_mode(0o755)).unwrap();
        Some(format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default()))
    }

    /// A PATH containing a `vi` with the given shell body (for odd or hanging programs).
    #[cfg(unix)]
    fn custom_vi_path(body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap().keep();
        std::fs::write(dir.join("vi"), format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(dir.join("vi"), std::fs::Permissions::from_mode(0o755)).unwrap();
        format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default())
    }

    #[cfg(unix)]
    fn state_of(script_output: String) -> ViState {
        classify(&Output { code: Some(0), stdout: script_output, stderr: String::new() })
    }

    #[test]
    fn scripts_are_valid_sh() {
        for s in [probe_script(), create_script(), remove_script()] {
            assert!(crate::sh_syntax_ok(&s).unwrap(), "syntax error in:\n{s}");
        }
    }

    #[test]
    fn the_vimrc_text_is_ours_and_lf_only() {
        let t = vimrc_text();
        assert!(t.starts_with(VIMRC_MARK) && t.contains("set nocompatible") && t.contains("set showmode"));
        assert!(!t.contains('\r'));
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_vi_is_reported_not_guessed() {
        let home = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        // PATH without vi (but with the basic tools the script needs via absolute /bin/sh builtins)
        let out = sh(&probe_script(), home.path(), Some(empty.path().to_str().unwrap()));
        assert!(out.contains("ESS_VI_MISSING"), "{out}");
    }

    #[cfg(unix)]
    #[test]
    fn a_vi_compatible_vi_is_detected_then_fixed_then_undone() {
        let Some(path) = debian_style_vi_path() else { return eprintln!("SKIP: no vim on this machine") };
        let home = tempfile::tempdir().unwrap();
        let state = |h: &std::path::Path| state_of(sh(&probe_script(), h, Some(&path)));

        assert_eq!(state(home.path()), ViState::Compat, "fresh Debian-style vi with no vimrc");
        let created = sh(&create_script(), home.path(), Some(&path));
        assert!(created.contains("ESS_VIMRC_CREATED"), "{created}");
        assert_eq!(std::fs::read_to_string(home.path().join(".vimrc")).unwrap(), vimrc_text());
        assert_eq!(state(home.path()), ViState::Ok, "the generated .vimrc really leaves compatible mode");

        // Second run: nothing to do, file untouched.
        let again = sh(&create_script(), home.path(), Some(&path));
        assert!(again.contains("ESS_VIMRC_EXISTS"), "{again}");

        // Undo removes exactly our file ...
        assert!(sh(&remove_script(), home.path(), Some(&path)).contains("ESS_VIMRC_REMOVED"));
        assert!(!home.path().join(".vimrc").exists());
        assert_eq!(state(home.path()), ViState::Compat);
        assert!(sh(&remove_script(), home.path(), Some(&path)).contains("ESS_VIMRC_ABSENT"));
    }

    #[cfg(unix)]
    #[test]
    fn a_vim_without_not_a_term_is_still_read() {
        // vim 7.4 (RHEL/CentOS 7) ends with "Unknown option argument" when it is given --not-a-term, so it is not used
        let Some(path) = debian_style_vi_path() else { return eprintln!("SKIP: no vim on this machine") };
        let old = custom_vi_path(&format!(
            "case \" $* \" in *\" --not-a-term \"*) echo 'Unknown option argument' >&2; exit 1;; esac; PATH='{path}' exec vi \"$@\""
        ));
        let home = tempfile::tempdir().unwrap();
        assert_eq!(state_of(sh(&probe_script(), home.path(), Some(&old))), ViState::Compat);
        std::fs::write(home.path().join(".vimrc"), "set nocompatible\n").unwrap();
        assert_eq!(state_of(sh(&probe_script(), home.path(), Some(&old))), ViState::Ok);
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_follows_the_real_startup_not_a_shortcut() {
        // A user's own vimrc that stays Vi-compatible is still reported as compatible, and one that
        // switches it off is reported as fine: the answer comes from vim itself.
        let Some(path) = debian_style_vi_path() else { return eprintln!("SKIP: no vim on this machine") };
        let h1 = tempfile::tempdir().unwrap();
        std::fs::write(h1.path().join(".vimrc"), "set number\n").unwrap(); // vim -u keeps 'compatible' on
        assert_eq!(state_of(sh(&probe_script(), h1.path(), Some(&path))), ViState::Compat);
        let h2 = tempfile::tempdir().unwrap();
        std::fs::write(h2.path().join(".vimrc"), "set nocompatible\n").unwrap();
        assert_eq!(state_of(sh(&probe_script(), h2.path(), Some(&path))), ViState::Ok);
    }

    #[cfg(unix)]
    #[test]
    fn a_hanging_or_odd_vi_never_stalls_or_misleads() {
        let home = tempfile::tempdir().unwrap();
        // Not vim at all: exits with an error and prints nothing useful.
        let odd = custom_vi_path("echo not vim >&2; exit 3");
        assert_eq!(state_of(sh(&probe_script(), home.path(), Some(&odd))), ViState::Unknown);
        // Hangs forever: cut off by the timeout, and reported as unknown.
        let hang = custom_vi_path("sleep 30");
        let t0 = std::time::Instant::now();
        assert_eq!(state_of(sh(&probe_script(), home.path(), Some(&hang))), ViState::Unknown);
        assert!(t0.elapsed() < std::time::Duration::from_secs(6), "must not wait for the hung vi: {:?}", t0.elapsed());
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_is_fast_for_a_normal_vi() {
        let Some(path) = debian_style_vi_path() else { return eprintln!("SKIP: no vim on this machine") };
        let home = tempfile::tempdir().unwrap();
        let t0 = std::time::Instant::now();
        sh(&probe_script(), home.path(), Some(&path));
        assert!(t0.elapsed() < std::time::Duration::from_millis(1500), "vim's 2 s non-terminal pause must be avoided: {:?}", t0.elapsed());
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_or_edited_vim_config_is_never_touched() {
        let Some(path) = debian_style_vi_path() else { return eprintln!("SKIP: no vim on this machine") };
        let home = tempfile::tempdir().unwrap();

        // The user's own .vimrc: not overwritten, not removed.
        std::fs::write(home.path().join(".vimrc"), "set number\n").unwrap();
        assert!(sh(&create_script(), home.path(), Some(&path)).contains("ESS_VIMRC_EXISTS"));
        assert!(sh(&remove_script(), home.path(), Some(&path)).contains("ESS_VIMRC_CHANGED"));
        assert_eq!(std::fs::read_to_string(home.path().join(".vimrc")).unwrap(), "set number\n");

        // ~/.vim/vimrc counts as an existing config too.
        let home2 = tempfile::tempdir().unwrap();
        std::fs::create_dir(home2.path().join(".vim")).unwrap();
        std::fs::write(home2.path().join(".vim/vimrc"), "set ruler\n").unwrap();
        assert!(sh(&create_script(), home2.path(), Some(&path)).contains("ESS_VIMRC_EXISTS"));
        assert!(!home2.path().join(".vimrc").exists());

        // A file we created but the user then edited is also left alone on undo.
        let home3 = tempfile::tempdir().unwrap();
        sh(&create_script(), home3.path(), Some(&path));
        let mut edited = std::fs::read_to_string(home3.path().join(".vimrc")).unwrap();
        edited.push_str("set number\n");
        std::fs::write(home3.path().join(".vimrc"), &edited).unwrap();
        assert!(sh(&remove_script(), home3.path(), Some(&path)).contains("ESS_VIMRC_CHANGED"));
        assert_eq!(std::fs::read_to_string(home3.path().join(".vimrc")).unwrap(), edited);
    }
}
