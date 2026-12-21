//! Install packages on a server (the "useful tools" page). Runs the server's own package manager
//! as root (directly, or through `sudo -S` with the kept/typed password) and then checks, command
//! by command, what is really there. The package manager and package names are validated; nothing
//! the caller sends is ever put into the script unchecked.

use crate::conn::connect;
use crate::sshd::{admin_text, run_root, Admin, RootRun};
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    /// Everything asked for is now on the server.
    pub ok: bool,
    /// Why we could not run as administrator (only when nothing was tried).
    pub admin: Admin,
    /// Commands that exist after the install.
    pub have: Vec<String>,
    /// Commands that are still missing.
    pub missing: Vec<String>,
    /// The end of the package manager's own output (for the user to read when something failed).
    pub log: String,
    /// Plain-language summary.
    pub detail: String,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// (binary to look for, install command up to the package list, refresh command or "")
fn manager(pm: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match pm {
        "apt" => ("apt-get", "apt-get install -y -q", "apt-get update -q"),
        "dnf" => ("dnf", "dnf install -y -q", ""),
        "yum" => ("yum", "yum install -y -q", ""),
        "pacman" => ("pacman", "pacman -S --noconfirm --needed", "pacman -Sy --noconfirm"),
        "apk" => ("apk", "apk add", "apk update"),
        "zypper" => ("zypper", "zypper --non-interactive install", "zypper --non-interactive refresh"),
        _ => return None,
    })
}

pub(crate) fn payload(pm: &str, packages: &[String], commands: &[String]) -> Result<String> {
    let (bin, install, refresh) = manager(pm).ok_or_else(|| Error::Invalid("unknown package manager".into()))?;
    if packages.is_empty() || packages.len() > 40 || commands.len() > 40 || !packages.iter().chain(commands).all(|n| valid_name(n)) {
        return Err(Error::Invalid("unusual package or command name".into()));
    }
    let retry = if refresh.is_empty() {
        String::new()
    } else {
        format!("|| {{ {refresh}; {install} {pk}; }}", pk = packages.join(" "))
    };
    Ok(format!(
        r#"PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
if ! command -v {bin} >/dev/null 2>&1; then echo ESS_NO_PM; exit 0; fi
echo ESS_BEGIN
{install} {pk} 2>&1 {retry}
echo "ESS_INSTALL_RC=$?"
for c in {cmds}; do
  if command -v "$c" >/dev/null 2>&1; then echo "ESS_HAVE=$c"; else echo "ESS_MISSING=$c"; fi
done
echo ESS_DONE
"#,
        pk = packages.join(" "),
        cmds = if commands.is_empty() { "true".to_string() } else { commands.join(" ") },
    ))
}

/// The package managers' own words for "this repository has no such package".
fn not_in_repository(log: &str) -> bool {
    const SIGNS: [&str; 9] = [
        "No match for argument",
        "Unable to locate package",
        "has no installation candidate",
        "Unable to find a match",
        "No package ",
        "target not found",
        "unable to select packages",
        "nothing provides",
        "Couldn't find any package",
    ];
    SIGNS.iter().any(|s| log.contains(s))
}

pub(crate) fn parse(out: &str) -> InstallReport {
    let mut have = Vec::new();
    let mut missing = Vec::new();
    let mut log: Vec<&str> = Vec::new();
    let mut began = false;
    let out = out.replace('\r', "\n");
    for l in out.lines() {
        let t = l.trim_end();
        if t == "ESS_BEGIN" {
            began = true;
        } else if let Some(v) = t.strip_prefix("ESS_HAVE=") {
            have.push(v.to_string());
        } else if let Some(v) = t.strip_prefix("ESS_MISSING=") {
            missing.push(v.to_string());
        } else if began && !t.starts_with("ESS_") && !t.trim().is_empty() && !t.starts_with("(Reading database") {
            log.push(t);
        }
    }
    let skip = log.len().saturating_sub(30);
    let log = log[skip..].join("\n");
    let done = out.lines().any(|l| l.trim() == "ESS_DONE");
    let ok = done && missing.is_empty() && !have.is_empty();
    let detail = if !done {
        "설치가 끝까지 진행되지 않았습니다. 아래 기록을 확인하세요.".to_string()
    } else if ok {
        "설치를 마쳤습니다.".to_string()
    } else if have.is_empty() && not_in_repository(&log) {
        "이 서버의 저장소에는 해당 패키지가 없습니다. 연결이나 비밀번호 문제가 아니라, 이 배포판이 그 패키지를 제공하지 않는 경우입니다 (다른 저장소를 추가하거나 소스로 설치해야 합니다).".to_string()
    } else if have.is_empty() {
        "설치하지 못했습니다. 아래 기록에서 이유를 확인하세요 (인터넷에 연결되어 있는지, 저장소가 올바른지).".to_string()
    } else {
        format!("일부만 설치되었습니다 (없는 것: {}).", missing.join(", "))
    };
    InstallReport { ok, admin: Admin::Sudo, have, missing, log, detail }
}

/// Install `packages` with the server's package manager `pm`, then report which of `commands`
/// exist. `sudo_password` is used for this call only.
#[allow(clippy::too_many_arguments)]
pub async fn install_packages(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    pm: &str,
    packages: &[String],
    commands: &[String],
    connect_timeout: Duration,
) -> Result<InstallReport> {
    let payload = payload(pm, packages, commands)?;
    let h = connect(server, key, via, connect_timeout, false).await?;
    let run = run_root(&h, &payload, sudo_password, Duration::from_secs(900)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    match run? {
        RootRun::NoAdmin(a) => {
            let detail = admin_text(&a);
            Ok(InstallReport { ok: false, admin: a, have: vec![], missing: commands.to_vec(), log: String::new(), detail })
        }
        RootRun::Output(out) => {
            if out.lines().any(|l| l.trim() == "ESS_NO_PM") {
                return Ok(InstallReport { ok: false, admin: Admin::Sudo, have: vec![], missing: commands.to_vec(), log: String::new(), detail: "이 서버에서 패키지 관리자를 찾지 못했습니다.".into() });
            }
            Ok(parse(&out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn a_package_the_repository_does_not_have_is_said_so_not_blamed_on_the_network() {
        let out = "ESS_BEGIN\nFailed to resolve the transaction:\nNo match for argument: fail2ban\nESS_INSTALL_RC=1\nESS_MISSING=fail2ban-client\nESS_DONE\n";
        let r = parse(out);
        assert!(!r.ok && r.detail.contains("저장소에는 해당 패키지가 없습니다"), "{}", r.detail);
        // a network trouble keeps the general advice
        let net = parse("ESS_BEGIN\nCould not resolve host: mirror\nESS_INSTALL_RC=1\nESS_MISSING=tree\nESS_DONE\n");
        assert!(net.detail.contains("인터넷에 연결"), "{}", net.detail);
    }

    #[test]
    fn payload_uses_the_right_manager_and_retries_after_a_refresh() {
        let p = payload("apt", &s(&["tree", "dnsutils"]), &s(&["tree", "dig"])).unwrap();
        assert!(p.contains("apt-get install -y -q tree dnsutils 2>&1 || { apt-get update -q; apt-get install -y -q tree dnsutils; }"));
        assert!(p.contains("for c in tree dig; do"));
        assert!(payload("dnf", &s(&["tree"]), &s(&["tree"])).unwrap().contains("dnf install -y -q tree 2>&1 \n"));
        assert!(payload("pacman", &s(&["tree"]), &s(&["tree"])).unwrap().contains("pacman -S --noconfirm --needed tree"));
    }

    #[test]
    fn nothing_unchecked_reaches_the_script() {
        assert!(payload("apt", &s(&["tree; rm -rf /"]), &s(&["tree"])).is_err());
        assert!(payload("apt", &s(&["tree"]), &s(&["$(id)"])).is_err());
        assert!(payload("apt", &s(&["-oAPT::Foo"]), &s(&["x"])).is_err(), "no option-looking names");
        assert!(payload("brew", &s(&["tree"]), &s(&["tree"])).is_err());
        assert!(payload("apt", &[], &s(&["tree"])).is_err());
    }

    #[test]
    fn results_are_read_back() {
        let out = "ESS_BEGIN\nReading package lists...\nSetting up tree\nESS_INSTALL_RC=0\nESS_HAVE=tree\nESS_DONE\nESS_RC=0\n";
        let r = parse(out);
        assert!(r.ok && r.have == ["tree"] && r.missing.is_empty());
        assert!(r.log.contains("Setting up tree") && !r.log.contains("ESS_"));
        let out = "ESS_BEGIN\nE: Unable to locate package foo\nESS_INSTALL_RC=100\nESS_MISSING=foo\nESS_DONE\n";
        let r = parse(out);
        assert!(!r.ok && r.missing == ["foo"] && r.detail.contains("저장소에는 해당 패키지가 없습니다"));
        let out = "ESS_BEGIN\nESS_HAVE=a\nESS_MISSING=b\nESS_DONE\n";
        assert!(parse(out).detail.contains("일부만"));
        assert!(!parse("ESS_BEGIN\n").ok);
    }
}
