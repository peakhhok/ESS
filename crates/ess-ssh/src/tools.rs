//! Which of the commands the helper knows are missing on a server, and which package manager the
//! server has (so the helper can show the right install command). Read-only, no sudo.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ToolsReport {
    /// `apt`, `dnf`, `yum`, `pacman`, `apk` or `zypper`; `None` when none was found.
    pub package_manager: Option<String>,
    /// The login user is root (so install commands need no `sudo`).
    pub root: bool,
    /// `PRETTY_NAME` from /etc/os-release.
    pub os: Option<String>,
    /// The asked-for commands that are not installed.
    pub missing: Vec<String>,
    /// Programs in the administrator folders (`/usr/sbin`, `/sbin`, `/usr/local/sbin`): installed, but
    /// usually not on an ordinary user's `PATH` ("command not found" until run with `sudo`).
    pub sbin: Vec<String>,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

pub(crate) fn script(names: &[String]) -> Result<String> {
    if names.len() > 400 || !names.iter().all(|n| valid_name(n)) {
        return Err(Error::Invalid("unusual command name".into()));
    }
    Ok(format!(
        r#"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
echo "ESS_UID=$(id -u)"
pm=""
for c in apt-get dnf yum pacman apk zypper; do
  if command -v "$c" >/dev/null 2>&1; then pm="$c"; break; fi
done
echo "ESS_PM=$pm"
echo "ESS_OS=$( . /etc/os-release 2>/dev/null && printf '%s' "$PRETTY_NAME" )"
for c in {names}; do
  command -v "$c" >/dev/null 2>&1 || echo "ESS_MISSING=$c"
done
for d in /usr/sbin /sbin /usr/local/sbin; do ls -1 "$d" 2>/dev/null; done | sort -u | sed 's/^/ESS_SBIN=/'
echo ESS_DONE
"#,
        names = names.join(" ")
    ))
}

pub(crate) fn parse(out: &str) -> Result<ToolsReport> {
    if !out.lines().any(|l| l.trim() == "ESS_DONE") {
        return Err(Error::Remote("tool check: unexpected answer from the server".into()));
    }
    let mut r = ToolsReport::default();
    for l in out.lines() {
        let l = l.trim_end();
        if let Some(v) = l.strip_prefix("ESS_UID=") {
            r.root = v.trim() == "0";
        } else if let Some(v) = l.strip_prefix("ESS_PM=") {
            r.package_manager = match v.trim() {
                "" => None,
                "apt-get" => Some("apt".into()),
                other => Some(other.into()),
            };
        } else if let Some(v) = l.strip_prefix("ESS_OS=") {
            r.os = Some(v.trim().to_string()).filter(|s| !s.is_empty());
        } else if let Some(v) = l.strip_prefix("ESS_MISSING=") {
            r.missing.push(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("ESS_SBIN=") {
            if !v.trim().is_empty() {
                r.sbin.push(v.trim().to_string());
            }
        }
    }
    Ok(r)
}

/// Check `names` on the server.
pub async fn probe_tools(server: &Server, key: &KeyEntry, via: &[Hop], names: &[String], timeouts: Timeouts) -> Result<ToolsReport> {
    let script = script(names)?;
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", lf(&script).as_bytes(), timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    parse(&out?.stdout)
}

/// The built-in help text of one command, read on the server ("what does `basename` take?").
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct CommandHelp {
    /// The command exists on the server.
    pub found: bool,
    /// Where the text came from: `help` (`--help`), `h` (`-h`), `man` (the manual page), `builtin`
    /// (the shell's own `help`), or empty when nothing was found.
    pub kind: String,
    pub text: String,
}

/// Commands that must never be started just to read their help: some versions ignore the option and
/// act, and the result would be a stopped server.
const NO_HELP_RUN: &[&str] = &["reboot", "poweroff", "halt", "shutdown", "init", "telinit", "kexec", "systemd"];

pub(crate) fn help_script(name: &str) -> Result<String> {
    if !valid_name(name) || NO_HELP_RUN.contains(&name) {
        return Err(Error::Invalid("this command's help is not read automatically".into()));
    }
    // `name` is checked above: letters, digits and . _ + - only, so it is safe to put in the script.
    Ok(format!(
        r#"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
PAGER=cat; MANPAGER=cat; GIT_PAGER=cat; export PAGER MANPAGER GIT_PAGER
# Korean text when the server has the Korean locale (otherwise whatever it uses, usually English)
L=$(locale -a 2>/dev/null | grep -iE '^ko_KR\.utf-?8$' | head -n 1)
if [ -n "$L" ]; then LANG="$L"; LC_ALL="$L"; LANGUAGE=ko; export LANG LC_ALL LANGUAGE; fi
c={name}
if timeout 1 true >/dev/null 2>&1; then T="timeout 8"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t 8"; else T=; fi
if command -v bash >/dev/null 2>&1; then
  k=$(bash -c 'type -t "$1"' _ "$c" 2>/dev/null </dev/null)
  if [ "$k" = builtin ] || [ "$k" = keyword ]; then
    echo ESS_KIND=builtin
    bash -c 'help "$1"' _ "$c" 2>&1 </dev/null | head -n 120
    echo ESS_DONE
    exit 0
  fi
fi
p=$(command -v "$c" 2>/dev/null)
case "$p" in /*) ;; *) echo ESS_KIND=none; echo ESS_DONE; exit 0 ;; esac
o=$($T "$c" --help 2>&1 </dev/null | head -c 20000 | head -n 160)
if [ -n "$o" ]; then echo ESS_KIND=help; printf '%s\n' "$o"; echo ESS_DONE; exit 0; fi
o=$($T "$c" -h 2>&1 </dev/null | head -c 20000 | head -n 160)
if [ -n "$o" ]; then echo ESS_KIND=h; printf '%s\n' "$o"; echo ESS_DONE; exit 0; fi
if command -v man >/dev/null 2>&1; then
  o=$(MANWIDTH=100 $T man "$c" 2>/dev/null </dev/null | (col -bx 2>/dev/null || cat) | head -n 120)
  if [ -n "$o" ]; then echo ESS_KIND=man; printf '%s\n' "$o"; echo ESS_DONE; exit 0; fi
fi
echo ESS_KIND=none
echo ESS_DONE
"#
    ))
}

/// Keeps text and line breaks; drops escape sequences and other control characters.
fn plain_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                for n in it.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

pub(crate) fn parse_help(out: &str) -> Result<CommandHelp> {
    let mut lines = out.lines();
    let mut kind = None;
    let mut body: Vec<&str> = Vec::new();
    let mut done = false;
    for l in lines.by_ref() {
        if l.trim_end() == "ESS_DONE" {
            done = true;
            break;
        }
        if kind.is_none() {
            if let Some(k) = l.trim_end().strip_prefix("ESS_KIND=") {
                kind = Some(k.to_string());
            }
            continue;
        }
        body.push(l);
    }
    let (true, Some(kind)) = (done, kind) else {
        return Err(Error::Remote("command help: unexpected answer from the server".into()));
    };
    if kind == "none" || kind.is_empty() {
        return Ok(CommandHelp::default());
    }
    let text: String = plain_text(&body.join("\n")).chars().take(20000).collect();
    Ok(CommandHelp { found: !text.trim().is_empty(), kind, text: text.trim_end().to_string() })
}

/// Read `name --help` (or `-h`, the manual page, the shell's `help`) from the server. `name` must be a plain
/// command name; a few dangerous commands are refused.
pub async fn command_help(server: &Server, key: &KeyEntry, via: &[Hop], name: &str, timeouts: Timeouts) -> Result<CommandHelp> {
    let script = help_script(name)?;
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", lf(&script).as_bytes(), timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    parse_help(&out?.stdout)
}

/// One account or group of a server, for the helper's name suggestions (`usermod -aG <group>`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AccountName {
    pub name: String,
    /// UID or GID.
    pub id: u32,
    /// Group: the members, comma separated. Account: the login shell.
    pub detail: String,
}

/// `groups` or `users` as listed by `getent` (falling back to the /etc file). Read-only, no sudo.
pub async fn account_names(server: &Server, key: &KeyEntry, via: &[Hop], what: &str, timeouts: Timeouts) -> Result<Vec<AccountName>> {
    let (cmd, file) = match what {
        "group" => ("group", "/etc/group"),
        "user" => ("passwd", "/etc/passwd"),
        _ => return Err(Error::Invalid("unknown kind of name".into())),
    };
    let script = format!("echo ESS_BEGIN\n(getent {cmd} 2>/dev/null || cat {file} 2>/dev/null)\necho ESS_END\n");
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", lf(&script).as_bytes(), timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    parse_accounts(&out?.stdout, what == "group")
}

pub(crate) fn parse_accounts(out: &str, group: bool) -> Result<Vec<AccountName>> {
    let mut seen_begin = false;
    let mut done = false;
    let mut v = Vec::new();
    for l in out.lines() {
        let l = l.trim_end();
        if l == "ESS_BEGIN" {
            seen_begin = true;
            continue;
        }
        if l == "ESS_END" {
            done = true;
            break;
        }
        if !seen_begin {
            continue;
        }
        let f: Vec<&str> = l.split(':').collect();
        // group: name:x:gid:members   passwd: name:x:uid:gid:gecos:home:shell
        let need = if group { 4 } else { 7 };
        if f.len() < need || !valid_account(f[0]) {
            continue;
        }
        let Ok(id) = f[2].parse::<u32>() else { continue };
        let detail = if group { f[3] } else { f[6] };
        v.push(AccountName { name: f[0].to_string(), id, detail: detail.chars().take(200).collect() });
        if v.len() >= 2000 {
            break;
        }
    }
    if !done {
        return Err(Error::Remote("account list: unexpected answer from the server".into()));
    }
    Ok(v)
}

/// Account and group names as `useradd` accepts them (plus `$` for Samba machine accounts, which we skip).
fn valid_account(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_names_are_checked_and_dangerous_commands_refused() {
        assert!(help_script("basename").is_ok());
        assert!(help_script("g++").is_ok());
        for bad in ["a;b", "$(x)", "-rf", "", "a b", "reboot", "poweroff", "shutdown", "init"] {
            assert!(help_script(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn groups_and_accounts_are_parsed() {
        let g = parse_accounts("ESS_BEGIN\nroot:x:0:\nsudo:x:27:hhok,bob\nbad name:x:1:\n+::\nESS_END\n", true).unwrap();
        assert_eq!(g.len(), 2);
        assert_eq!((g[1].name.as_str(), g[1].id, g[1].detail.as_str()), ("sudo", 27, "hhok,bob"));
        let u = parse_accounts("ESS_BEGIN\nhhok:x:1000:1000:H,,,:/home/hhok:/bin/bash\nshort:x:1\nESS_END\n", false).unwrap();
        assert_eq!(u.len(), 1);
        assert_eq!((u[0].id, u[0].detail.as_str()), (1000, "/bin/bash"));
        assert!(parse_accounts("ESS_BEGIN\nroot:x:0:\n", true).is_err(), "no end marker: not trusted");
    }

    #[test]
    fn help_answer_is_parsed_and_cleaned() {
        let r = parse_help("ESS_KIND=help\nUsage: x\n  \u{1b}[1mbold\u{1b}[0m a\tb\u{7}\nESS_DONE\n").unwrap();
        assert!(r.found && r.kind == "help");
        assert_eq!(r.text, "Usage: x\n  bold a\tb");
        let r = parse_help("ESS_KIND=none\nESS_DONE\n").unwrap();
        assert!(!r.found && r.text.is_empty());
        assert!(parse_help("ESS_KIND=help\nUsage").is_err(), "no end marker: not trusted");
        assert!(parse_help("garbage").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_help_script_really_runs_here() {
        let run_it = |name: &str| {
            let s = help_script(name).unwrap();
            let out = std::process::Command::new("/bin/sh").arg("-c").arg(&s).output().unwrap();
            parse_help(&String::from_utf8_lossy(&out.stdout)).unwrap()
        };
        let r = run_it("basename");
        assert!(r.found && r.kind == "help" && r.text.to_lowercase().contains("usage"), "{r:?}");
        let r = run_it("definitely-not-a-command-xyz");
        assert!(!r.found);
        if std::process::Command::new("bash").arg("-c").arg("true").status().is_ok() {
            let r = run_it("cd");
            assert!(r.found && r.kind == "builtin", "{r:?}");
        }
    }

    #[test]
    fn names_are_checked_and_listed() {
        let s = script(&["tree".into(), "g++".into(), "7z".into()]).unwrap();
        assert!(s.contains("for c in tree g++ 7z; do"));
        assert!(script(&["a;b".into()]).is_err());
        assert!(script(&["$(x)".into()]).is_err());
        assert!(script(&["-rf".into()]).is_err());
        assert!(script(&[String::new()]).is_err());
    }

    #[test]
    fn answer_is_parsed() {
        let r = parse("ESS_UID=1000\nESS_PM=apt-get\nESS_OS=Debian GNU/Linux 12 (bookworm)\nESS_MISSING=tree\nESS_MISSING=htop\nESS_DONE\n").unwrap();
        assert_eq!(r.package_manager.as_deref(), Some("apt"));
        assert!(!r.root);
        assert_eq!(r.os.as_deref(), Some("Debian GNU/Linux 12 (bookworm)"));
        assert_eq!(r.missing, vec!["tree", "htop"]);
        let r = parse("ESS_UID=0\nESS_PM=\nESS_OS=\nESS_DONE\n").unwrap();
        assert!(r.root && r.package_manager.is_none() && r.os.is_none() && r.missing.is_empty());
        assert!(parse("garbage").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_script_really_runs_here() {
        let s = script(&["sh".into(), "definitely-not-a-command-xyz".into()]).unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(&s).output().unwrap();
        let r = parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
        assert_eq!(r.missing, vec!["definitely-not-a-command-xyz"]);
        assert!(r.sbin.iter().any(|n| n == "sshd" || n == "ldconfig"), "the administrator folders are listed: {:?}", &r.sbin[..r.sbin.len().min(5)]);
    }

    #[test]
    fn administrator_programs_are_collected() {
        let r = parse("ESS_UID=1000\nESS_PM=apt-get\nESS_SBIN=faillock\nESS_SBIN=ufw\nESS_SBIN=\nESS_DONE\n").unwrap();
        assert_eq!(r.sbin, vec!["faillock", "ufw"]);
    }
}
