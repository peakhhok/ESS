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

#[cfg(test)]
mod tests {
    use super::*;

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
