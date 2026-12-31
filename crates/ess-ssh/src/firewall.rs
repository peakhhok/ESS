//! A server's firewall (`ufw` on Debian/Ubuntu, `firewalld` on Fedora/RHEL): look at it and change
//! it the safe way.
//!
//! A wrong firewall change can lock the user out, so every change follows the same procedure as an
//! `sshd` change: remember the old state, apply, arm a timer on the *server* that puts the old state
//! back by itself, check that a brand-new login still works, and only then keep the change. If the
//! check fails (or we lose touch) the old state comes back. Everything that reaches the server's shell
//! is built here from validated parts: ports are numbers, sources are parsed IP addresses, protocols
//! are one of three words, rule texts to delete must match the server's own list.

use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, run_root, Admin, ChangeOutcome, ChangeReport, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FwBackend {
    Ufw,
    Firewalld,
    /// A native nftables `input` chain (`nft`), managed by hand on servers without ufw/firewalld.
    Nftables,
    /// The classic `iptables` / `ip6tables` `INPUT` chain.
    Iptables,
}

/// One rule as the user reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FwRule {
    /// What to give back to delete it (ufw: the rule number; firewalld: `port:80/tcp`, `service:ssh`
    /// or `rich:<text>`; nftables: `nft:<handle>`; iptables: `v4:<number>` / `v6:<number>`).
    pub id: String,
    /// What it applies to, e.g. `22/tcp`, `80`, `ssh`.
    pub to: String,
    /// `ALLOW`, `DENY` or `REJECT` (plus `IN`/`OUT` for ufw).
    pub action: String,
    /// `Anywhere` or the allowed/blocked source.
    pub from: String,
    /// IPv6 twin of a ufw rule (the same rule is listed once for each family).
    pub v6: bool,
    /// ufw / nftables / iptables: the rule's text as listed (spaces squeezed): give it back to delete, so a rule
    /// whose number changed in the meantime is never deleted by mistake. firewalld: empty.
    pub text: String,
}

/// What `default_in` says for firewalld (its zones drop whatever is not allowed). Read it with `denies_by_default`.
pub(crate) const FIREWALLD_DEFAULT_IN: &str = "차단 (허용한 것만 통과)";

/// True when the incoming default is "block": ufw says deny / reject / drop, firewalld the sentence above.
pub(crate) fn denies_by_default(d: &str) -> bool {
    matches!(d, "deny" | "reject" | "drop") || d == FIREWALLD_DEFAULT_IN
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallStatus {
    pub admin: Admin,
    /// Firewall programs found on the server (`ufw`, `firewall-cmd`, `nft`, `iptables`).
    pub tools: Vec<String>,
    /// The one we can manage (`None`: no firewall program is installed).
    pub backend: Option<FwBackend>,
    pub active: bool,
    /// What happens to incoming traffic nothing allows (`deny`, `allow`, `drop`, …).
    pub default_in: Option<String>,
    /// The ports sshd listens on (so the page can warn before they are closed).
    pub ssh_ports: Vec<u16>,
    pub rules: Vec<FwRule>,
    pub note: Option<String>,
    /// nftables / iptables as the server prints them (the original, next to ESS's own list of the rules).
    pub raw: Option<String>,
    /// `iptables -S INPUT` / `ip6tables -S INPUT` as the server prints them, whichever program manages the
    /// firewall: the report shows them.
    #[serde(skip)]
    pub input4: Vec<String>,
    #[serde(skip)]
    pub input6: Vec<String>,
    /// The whole filter table (`iptables -S` / `ip6tables -S`, without the lines that only ban one address),
    /// to follow jumps into other chains. Empty when it was too long to read whole.
    #[serde(skip)]
    pub table4: Vec<String>,
    #[serde(skip)]
    pub table6: Vec<String>,
    /// The network card of the default route: what arrives there comes from outside.
    #[serde(skip)]
    pub card: Option<String>,
    /// The tool that writes the iptables/nftables rules (Shorewall, CSF, …). ESS then only reads.
    pub manager: Option<String>,
    /// What is filtering incoming traffic right now, the main one first.
    #[serde(skip)]
    pub in_use: Vec<String>,
    /// Installed firewall programs that are not the ones filtering.
    #[serde(skip)]
    pub idle: Vec<String>,
    /// Tools that only shut out addresses that attacked (fail2ban, …).
    #[serde(skip)]
    pub bans: Vec<String>,
    /// Ports Docker (or rootful Podman) publishes to the network, as `8080/tcp`: the engine hands those to the container
    /// before the firewall's rules for incoming connections are looked at, so a rule made here does not stop them.
    pub docker_ports: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FwDeleteItem {
    pub id: String,
    /// The rule's text as it was shown (`22/tcp ALLOW IN Anywhere`): the delete only happens if the
    /// server's rule with that number still reads the same.
    pub expect: String,
}

/// What the user may ask for.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FwAction {
    /// `port`: `80` or `6000:6007`; `proto`: `tcp`, `udp` or `any`; `from`: an address or network
    /// (empty = from anywhere).
    Allow { port: String, proto: String, from: Option<String> },
    Deny { port: String, proto: String, from: Option<String> },
    Delete { items: Vec<FwDeleteItem> },
    /// Put rules in a new order (the first rule that matches wins, so the order is the priority).
    /// `v4` / `v6` list the rules of that family — number (or nft handle) and text as shown — in the order
    /// wanted; nftables has one list, in `v4`. ufw needs the whole listing; with iptables and nftables the
    /// listed rules swap places among themselves. firewalld has no rule order.
    Reorder { v4: Vec<FwDeleteItem>, v6: Vec<FwDeleteItem> },
    /// Turn the firewall on, after allowing the ports sshd listens on.
    Enable,
    Disable,
}

impl FwAction {
    /// What this action does, in words (for the change history).
    pub fn summary(&self) -> String {
        let proto_of = |p: &str| match p.trim().to_ascii_lowercase().as_str() {
            "tcp" => "/tcp".to_string(),
            "udp" => "/udp".to_string(),
            _ => String::new(),
        };
        let from_of = |f: &Option<String>| f.as_deref().map(str::trim).filter(|f| !f.is_empty()).map_or("모든 곳".to_string(), |f| format!("{f} 에서"));
        match self {
            FwAction::Allow { port, proto, from } => format!("허용 {}{} ({})", port.trim(), proto_of(proto), from_of(from)),
            FwAction::Deny { port, proto, from } => format!("차단 {}{} ({})", port.trim(), proto_of(proto), from_of(from)),
            FwAction::Delete { items } => {
                let mut texts: Vec<String> = items.iter().map(|i| if i.expect.trim().is_empty() { i.id.clone() } else { squeeze(&i.expect.replace(" (v6)", "")) }).collect();
                texts.dedup();
                format!("규칙 삭제: {}", texts.join(" / "))
            }
            FwAction::Reorder { v4, v6 } => {
                // A rule shown for both families is named once.
                let mut names: Vec<String> = Vec::new();
                for i in v4.iter().chain(v6.iter()) {
                    let n = squeeze(&i.expect.replace(" (v6)", ""));
                    if !names.contains(&n) {
                        names.push(n);
                    }
                }
                format!("규칙 순서 변경: {}", names.join(" → "))
            }
            FwAction::Enable => "방화벽 켜기".into(),
            FwAction::Disable => "방화벽 끄기".into(),
        }
    }
}

/// Where things live on the server. The defaults are the standard locations; the tests point them
/// at a throw-away copy.
#[derive(Debug, Clone)]
pub struct FwPaths {
    pub backup_dir: String,
    pub ufw_dir: String,
    /// Directory searched first for the firewall programs (empty = only the system's).
    pub bin_dir: String,
    /// Ports sshd listens on, separated by spaces (empty = ask `sshd -T`).
    pub ssh_ports: String,
    /// Seconds the server waits for our confirmation before it undoes the change itself.
    pub restore_after_secs: u32,
    /// `/etc` of the server: where the rules of nftables / iptables are kept for the next boot.
    pub etc_dir: String,
}

impl Default for FwPaths {
    fn default() -> Self {
        Self { backup_dir: "/var/lib/ess-fw".into(), ufw_dir: "/etc/ufw".into(), bin_dir: String::new(), ssh_ports: String::new(), restore_after_secs: 90, etc_dir: "/etc".into() }
    }
}

impl FwPaths {
    fn check(&self) -> Result<()> {
        let bad = |s: &str| s.chars().any(|c| matches!(c, '\'' | '\n' | '\r' | '\0' | '`' | '$' | '\\' | '"' | ';' | '&' | '|'));
        if [&self.backup_dir, &self.ufw_dir, &self.bin_dir, &self.etc_dir].into_iter().any(|s| bad(s)) || self.ssh_ports.chars().any(|c| !(c.is_ascii_digit() || c == ' ')) {
            return Err(Error::Invalid("unsafe character in a path".into()));
        }
        Ok(())
    }

    fn fill(&self, text: &str) -> String {
        let bin = if self.bin_dir.is_empty() { String::new() } else { format!("{}:", self.bin_dir) };
        text.replace("@BIN@", &bin)
            .replace("@BACKUP@", &self.backup_dir)
            .replace("@UFWDIR@", &self.ufw_dir)
            .replace("@MANAGERSFN@", MANAGERS_FN)
            .replace("@ETC@", &self.etc_dir)
            .replace("@LIMIT@", &TABLE_LIMIT.to_string())
            .replace("@SSHPORTSFN@", SSH_PORTS_FN)
            .replace("@NFTTARGET@", NFT_TARGET_FN)
            .replace("@NFTNUMERIC@", NFT_NUMERIC_FN)
            .replace("@DELAY@", &self.restore_after_secs.to_string())
            .replace("@SSHPORTS@", &self.ssh_ports)
    }
}

// ---- validation -----------------------------------------------------------------------------------

/// `80` or `6000:6007` (also `6000-6007`) → `(80, None)` / `(6000, Some(6007))`.
fn parse_port(text: &str) -> Result<(u16, Option<u16>)> {
    let t = text.trim();
    let one = |s: &str| -> Result<u16> {
        if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Invalid(format!("'{text}' is not a port number")));
        }
        s.parse::<u16>().ok().filter(|p| *p >= 1).ok_or_else(|| Error::Invalid(format!("port '{s}' must be 1-65535")))
    };
    match t.split_once([':', '-']) {
        None => Ok((one(t)?, None)),
        Some((a, b)) => {
            let (a, b) = (one(a)?, one(b)?);
            if a >= b {
                return Err(Error::Invalid("the first port of a range must be lower than the last".into()));
            }
            Ok((a, Some(b)))
        }
    }
}

fn parse_proto(text: &str) -> Result<&'static str> {
    match text.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp"),
        "udp" => Ok("udp"),
        "any" | "" => Ok("any"),
        _ => Err(Error::Invalid("protocol must be tcp, udp or any".into())),
    }
}

/// An IP address or `address/prefix`, returned in canonical form; `None` for "anywhere".
fn parse_source(text: &Option<String>) -> Result<Option<(String, bool)>> {
    let Some(t) = text.as_deref().map(str::trim).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("anywhere")) else { return Ok(None) };
    let (addr, prefix) = match t.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (t, None),
    };
    let ip: std::net::IpAddr = addr.parse().map_err(|_| Error::Invalid(format!("'{t}' is not an IP address or network")))?;
    let max = if ip.is_ipv6() { 128 } else { 32 };
    let canon = match prefix {
        None => ip.to_string(),
        Some(p) => {
            let n: u8 = p.parse().ok().filter(|n| *n <= max).ok_or_else(|| Error::Invalid(format!("'{t}': the network size must be 0-{max}")))?;
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Invalid(format!("'{t}' is not an IP address or network")));
            }
            format!("{ip}/{n}")
        }
    };
    Ok(Some((canon, ip.is_ipv6())))
}

/// Text copied from a listing that may go inside single quotes in the server's script.
fn safe_text(t: &str, extra: &str) -> bool {
    !t.is_empty() && t.len() <= 300 && t.chars().all(|c| c.is_ascii_alphanumeric() || " ./:_-#,()".contains(c) || extra.contains(c))
}

/// Text copied from a listing that goes inside single quotes: anything but a quote or a control character.
fn quote_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 600 && !t.chars().any(|c| c == '\'' || c.is_control())
}

fn squeeze(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Shell function: prints `family table chain` of the nftables `input` chain ESS manages (nothing when there is none).
/// The chains that iptables-nft makes (`INPUT`, upper case) and those of other tools (fail2ban, docker, …) are skipped;
/// the table called `filter` comes first, ESS's own table (`ess_fw`) last. The status and the change use the same
/// function so both talk about the same chain.
const NFT_TARGET_FN: &str = r#"nft_target() {
  nft list ruleset 2>/dev/null | while IFS= read -r _l; do
    set -f; set -- $_l; set +f
    case "$1" in table) _fam=$2; _tab=$3;; chain) _ch=$2;; esac
    case "$_l" in *"type filter hook input"*)
      [ "$_ch" = INPUT ] && continue
      case "$_tab" in f2b*|crowdsec*|cs-*|sshguard*|fail2ban*|firewalld*|docker*|kube*|cali*|cilium*|nixos-fw*) continue;; esac
      if [ "$_tab" = filter ]; then _r=1; elif [ "$_tab" = ess_fw ]; then _r=8; else _r=2; fi
      echo "$_r $_fam $_tab $_ch";;
    esac
  done | sort | head -n 1 | cut -d' ' -f2-
}"#;

/// Old nft (before 0.9.1: RHEL/CentOS 7, Amazon Linux 2, Ubuntu 18.04, Debian 10) lists port 22 as `ssh` and 80 as
/// `http`, so ports would not match what was asked for. There `-nn` (numbers for services) is added; its help is the one
/// that explains `-n` as "When specified once, ...". A newer nft must not get it: there it also turns `ct state
/// established` into `ct state 0x2`.
const NFT_NUMERIC_FN: &str = r#"if command -v nft >/dev/null 2>&1; then
  case "$(nft --help 2>&1)" in *"When specified once"*) nft() { command nft -nn "$@"; };; esac
fi"#;

/// The ports sshd listens on, one per line. `sshd -T` is the exact answer, but it fails on servers where sshd has no host
/// keys yet or `/run/sshd` does not exist (a sandbox or container where sshd was started by hand, an sshd that only runs
/// on demand), so the listening sockets and then the config files are asked too. Turning the firewall on without knowing
/// the port could lock the person out, so "no answer" stays a refusal.
const SSH_PORTS_FN: &str = r#"ssh_ports() {
  if [ -n "$SSHPORTS" ]; then echo $SSHPORTS; return; fi
  _p=""
  command -v sshd >/dev/null 2>&1 && _p=$(sshd -T 2>/dev/null | while read -r _k _v _; do case "$_k" in ([Pp][Oo][Rr][Tt]) echo "$_v";; esac; done)
  [ -n "$_p" ] || _p=$(ss -tlnp 2>/dev/null | tail -n +2 | grep '"sshd"' | while read -r _ _ _ _la _; do echo "${_la##*:}"; done | sort -u)
  [ -n "$_p" ] || _p=$(netstat -tlnp 2>/dev/null | grep sshd | while read -r _pr _ _ _la _; do case "$_pr" in (tcp*) echo "${_la##*:}";; esac; done | sort -u)
  if [ -z "$_p" ] && command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ]; then
    _p=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | while read -r _k _v _; do case "$_k" in ([Pp][Oo][Rr][Tt]) case "$_v" in (""|*[!0-9]*) :;; (*) echo "$_v";; esac;; esac; done | sort -u)
    [ -n "$_p" ] || _p=22
  fi
  echo $_p
}"#;

/// Shell function: the tools that are writing this server's rules right now, one per line. A change made
/// behind their back would be lost when they apply their own rules again, so ESS only reads then.
const MANAGERS_FN: &str = r#"legacy_only() {
  # only the old tables hold rules (`iptables` here is the nftables one): /proc lists them without loading anything
  grep -qx filter /proc/net/ip_tables_names 2>/dev/null && command -v iptables-legacy >/dev/null 2>&1 &&
    ! iptables -S 2>/dev/null | grep -q -e '^-A ' -e '^-P INPUT DROP' &&
    iptables-legacy -S 2>/dev/null | grep -q -e '^-A ' -e '^-P INPUT DROP'
}
managers_on() {
  _ipt=iptables; _old=; if legacy_only; then _ipt=iptables-legacy; _old=iptables-legacy; fi
  _marked=$($_ipt -S 2>/dev/null | while read -r _a _n _; do
      [ "$_a" = -N ] || continue
      case "$_n" in (shorewall) echo Shorewall;; (LOCALINPUT) echo CSF;; (TALLOW|TGALLOW) echo APF;; (EXT_INPUT_CHAIN) echo Arno;; (input_ext) echo SuSEfirewall2;; esac
    done)
  {
    [ -z "$_old" ] || echo "$_old"
    if [ -n "$_marked" ]; then echo "$_marked"; else
    if command -v ferm >/dev/null 2>&1 && [ -f "@ETC@/ferm/ferm.conf" ] && { systemctl is-enabled ferm >/dev/null 2>&1 || [ -e /etc/runlevels/default/ferm ] || [ -e /etc/runlevels/boot/ferm ]; }; then echo ferm; fi
    if [ -f "@ETC@/iptables/awall-save" ]; then echo awall; fi
    if command -v firehol >/dev/null 2>&1 && systemctl is-active firehol >/dev/null 2>&1; then echo FireHOL; fi
    fi
  } | sort -u
}"#;

/// Does anything here shut incoming traffic out: a blocking `INPUT` policy, or a drop/reject in a chain
/// that is not one of a container or ban tool's?
fn blocks_something<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    lines.into_iter().any(|l| {
        let l = l.trim();
        if l == "-P INPUT DROP" || l == "-P INPUT REJECT" {
            return true;
        }
        let Some((chain, rest)) = l.strip_prefix("-A ").and_then(|r| r.split_once(' ')) else { return false };
        let other = ["FORWARD", "OUTPUT", "DOCKER", "KUBE", "LIBVIRT", "ts-", "f2b", "fail2ban", "sshguard", "crowdsec", "CROWDSEC"].iter().any(|p| chain.starts_with(p));
        !other && [" -j DROP", " -j REJECT"].iter().any(|t| format!(" {rest}").contains(t))
    })
}

/// Lines of one whole table read; a longer one is not used (a cut table would give wrong answers).
const TABLE_LIMIT: usize = 5000;

// ---- reading --------------------------------------------------------------------------------------

/// The status script as it is sent, for trying it by hand on a server (see `examples/report_dump.rs`).
#[doc(hidden)]
pub fn firewall_script_by_hand() -> String {
    status_script(&FwPaths::default())
}

fn status_script(paths: &FwPaths) -> String {
    paths.fill(
        r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="@BIN@$PATH:/usr/sbin:/sbin:/usr/local/sbin"; export PATH
SSHPORTS='@SSHPORTS@'
@NFTNUMERIC@
@SSHPORTSFN@
@NFTTARGET@
@MANAGERSFN@
for t in ufw firewall-cmd nft iptables; do command -v $t >/dev/null 2>&1 && echo "ESS_TOOL=$t"; done
for p in $(ssh_ports); do echo "ESS_SSHPORT=$p"; done
# `docker ps` only when the daemon already runs (asking a socket-activated one would start it)
if timeout 1 true >/dev/null 2>&1; then _to='timeout 10'; elif timeout -t 1 true >/dev/null 2>&1; then _to='timeout -t 10'; else _to=; fi
if command -v docker >/dev/null 2>&1 && { pgrep -x dockerd || pidof dockerd; } >/dev/null 2>&1; then $_to docker ps --format 'ESS_CPORTS={{.Ports}}' 2>/dev/null | head -n 100; fi
if command -v podman >/dev/null 2>&1 && [ -d /var/lib/containers/storage ]; then $_to podman ps --format 'ESS_CPORTS={{.Ports}}' 2>/dev/null | head -n 100; fi
if grep -qsE '"iptables"[[:space:]]*:[[:space:]]*false' /etc/docker/daemon.json; then echo ESS_DOCKERNOFW=1; fi
if command -v ufw >/dev/null 2>&1; then
  echo ESS_UFW_BEGIN; ufw status numbered 2>&1; echo ESS_UFW_END
  echo ESS_UFWV_BEGIN; ufw status verbose 2>&1; echo ESS_UFWV_END
fi
if command -v nft >/dev/null 2>&1; then
  echo ESS_NFT_BEGIN; nft list ruleset 2>&1 | head -n 400; echo ESS_NFT_END
  set -- $(nft_target)
  if [ -n "$3" ]; then echo "ESS_NFT_TARGET=$1 $2 $3"; echo ESS_NFTC_BEGIN; nft -a list chain "$1" "$2" "$3" 2>&1 | head -n 400; echo ESS_NFTC_END; fi
fi
if command -v iptables >/dev/null 2>&1; then
  IPT=iptables; IPT6=ip6tables
  if legacy_only; then IPT=iptables-legacy; IPT6=ip6tables-legacy; fi
  echo ESS_IPT_BEGIN; $IPT -S 2>&1 | head -n 300
  if command -v $IPT6 >/dev/null 2>&1; then echo '# ip6tables'; $IPT6 -S 2>&1 | head -n 200; fi
  echo ESS_IPT_END
  echo ESS_IPT4_BEGIN; $IPT -S INPUT 2>&1 | head -n 400; echo ESS_IPT4_END
  if command -v $IPT6 >/dev/null 2>&1; then echo ESS_IPT6_BEGIN; $IPT6 -S INPUT 2>&1 | head -n 400; echo ESS_IPT6_END; fi
  # the whole table, without the lines that only ban one address (ban lists can be thousands long)
  _ban='^-A [^ ]+ (! -i lo )?-s [^ ]+ -j [A-Za-z_]*(DROP|REJECT)'
  echo ESS_TAB4_BEGIN; $IPT -S 2>/dev/null | grep -v -E "$_ban" | head -n @LIMIT@; echo ESS_TAB4_END
  if command -v $IPT6 >/dev/null 2>&1; then echo ESS_TAB6_BEGIN; $IPT6 -S 2>/dev/null | grep -v -E "$_ban" | head -n @LIMIT@; echo ESS_TAB6_END; fi
fi
if command -v ip >/dev/null 2>&1; then
  set -- $(ip route show default 2>/dev/null | head -n 1)
  while [ $# -gt 1 ]; do if [ "$1" = dev ]; then echo "ESS_DEFDEV=$2"; break; fi; shift; done
fi
for _m in $(managers_on); do echo "ESS_MGR=$_m"; done
for _t in shorewall csf apf awall ferm firehol arno-iptables-firewall SuSEfirewall2; do command -v $_t >/dev/null 2>&1 && echo "ESS_HAVE=$_t"; done
if command -v firewall-cmd >/dev/null 2>&1; then
  # A stopped firewalld: on Fedora, Arch and EL10 each firewall-cmd call then waits 10 s for a daemon that is not there.
  # systemd knows at once; a firewalld started by hand (systemd calls it off) is found by its process.
  _off=
  if command -v systemctl >/dev/null 2>&1; then
    case "$(systemctl is-active firewalld 2>/dev/null)" in inactive|failed) grep -qsx firewalld /proc/[0-9]*/comm || _off=1 ;; esac
  fi
  if [ -n "$_off" ]; then
    echo 'ESS_FWD_STATE=not running'
  else
    # firewall-cmd talks to a daemon and can hang (still booting, a stuck D-Bus): the other tools must still be read
    if timeout 1 true >/dev/null 2>&1; then _t="timeout 15"; elif timeout -t 1 true >/dev/null 2>&1; then _t="timeout -t 15"; else _t=; fi
    _st=$($_t firewall-cmd --state 2>&1); _rc=$?
    echo "ESS_FWD_STATE=$(printf '%s\n' "$_st" | head -n 1)"
    if [ $_rc != 124 ] && [ $_rc != 143 ]; then
      echo ESS_FWD_SERVICES; $_t firewall-cmd --list-services 2>&1
      echo ESS_FWD_PORTS; $_t firewall-cmd --list-ports 2>&1
      echo ESS_FWD_RICH; $_t firewall-cmd --list-rich-rules 2>&1
    fi
  fi
  echo ESS_FWD_END
fi
"#,
    )
}

fn between<'a>(text: &'a str, begin: &str, end: &str) -> Vec<&'a str> {
    let mut inside = false;
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim_end();
        if t == begin {
            inside = true;
        } else if t == end {
            inside = false;
        } else if inside {
            out.push(l);
        }
    }
    out
}

/// A table / chain name as nft prints it (no quoting needed, nothing a shell would treat specially).
fn name_ok(w: &str) -> bool {
    !w.is_empty() && w.len() <= 64 && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// What the server printed for nftables and iptables, kept next to the parsed rules (and used alone when neither is managed).
fn raw_listing(out: &str) -> Option<String> {
    let nft = between(out, "ESS_NFT_BEGIN", "ESS_NFT_END");
    let ipt = between(out, "ESS_IPT_BEGIN", "ESS_IPT_END");
    let mut raw = String::new();
    if !nft.is_empty() {
        raw.push_str("# nftables (nft list ruleset)\n");
        raw.push_str(&nft.join("\n"));
        raw.push('\n');
    }
    if !ipt.is_empty() {
        if !raw.is_empty() {
            raw.push('\n');
        }
        raw.push_str("# iptables (iptables -S)\n");
        raw.push_str(&ipt.join("\n"));
        raw.push('\n');
    }
    (!raw.is_empty()).then_some(raw)
}

/// `counter packets 12 bytes 800` changes all the time: it is written as plain `counter` so a rule keeps reading the same.
fn strip_counters(text: &str) -> String {
    let t: Vec<&str> = text.split_whitespace().collect();
    let mut out: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if t[i] == "counter" && t.get(i + 1) == Some(&"packets") && t.get(i + 3) == Some(&"bytes") {
            out.push("counter");
            i += 5;
        } else {
            out.push(t[i]);
            i += 1;
        }
    }
    out.join(" ")
}

/// The value after a keyword in a token list: one word, or the words of `{ a, b }` joined with commas.
fn take_value(t: &[&str], i: &mut usize) -> String {
    if t.get(*i) == Some(&"{") {
        let mut parts = Vec::new();
        *i += 1;
        while *i < t.len() {
            // nft before 0.8 closes the brace right after the last word: `{ 80, 443}`
            let last = t[*i].ends_with('}');
            let w = t[*i].trim_end_matches('}').trim_matches(',');
            if !w.is_empty() {
                parts.push(w.to_string());
            }
            *i += 1;
            if last {
                break;
            }
        }
        // (old nft lists a set in any order: ports read the same way every time)
        if parts.iter().all(|p| p.parse::<u16>().is_ok()) {
            parts.sort_by_key(|p| p.parse::<u16>().ok());
        }
        parts.join(",")
    } else {
        let v = t.get(*i).map(|w| w.trim_matches(',').to_string()).unwrap_or_default();
        *i += 1;
        v
    }
}

/// How a rule reads for the user, from the words of the rule: (to, action, from).
struct Reading {
    proto: Option<String>,
    port: Option<String>,
    from: Option<String>,
    /// Anything the form cannot express (an interface, a connection state, …).
    other: Vec<String>,
    /// ACCEPT / DROP / REJECT or the target of a jump.
    verdict: String,
}

/// Words that do nothing to who or what the rule applies to.
fn is_basic(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    let t = t.as_str();
    t.contains("ct state")
        || t.contains("ctstate")
        || t.contains("--state")
        || t.contains("icmp")
        || t.contains("iif \"lo\"")
        || t.contains("iifname \"lo\"")
        || t.contains("-i lo")
        || t.contains("iif lo")
}

fn describe(r: &Reading, text: &str) -> (String, String, String) {
    let verdict = r.verdict.to_ascii_lowercase();
    let allow = matches!(verdict.as_str(), "accept");
    let deny = matches!(verdict.as_str(), "drop");
    let reject = matches!(verdict.as_str(), "reject");
    let from = r.from.clone().or_else(|| if r.other.is_empty() { None } else { Some(r.other.join(" ")) }).unwrap_or_else(|| "Anywhere".into());
    // A rule about a port reads as one; one about a source only reads "from there to anywhere".
    let plain = r.port.is_some() || (r.proto.is_none() && r.other.is_empty());
    let to = match (&r.port, &r.proto) {
        (Some(p), Some(pr)) => format!("{p}/{pr}"),
        (Some(p), None) => p.clone(),
        _ if plain => "Anywhere".into(),
        _ => squeeze(text),
    };
    let kind = if allow { "ALLOW" } else if deny { "DENY" } else if reject { "REJECT" } else { "" };
    let action = if kind.is_empty() {
        format!("→ {}", r.verdict)
    } else if plain || r.port.is_some() {
        kind.to_string()
    } else if is_basic(text) {
        // Housekeeping (answers to our own connections, loopback, ping): not a statement about a port.
        format!("{}(기본)", match kind { "ALLOW" => "허용", "DENY" => "차단", _ => "거부" })
    } else {
        kind.to_string()
    };
    (to, action, from)
}

/// One line of `nft -a list chain …` → a rule (header, policy and `}` lines are not rules).
fn parse_nft_rule(line: &str) -> Option<FwRule> {
    let t = line.trim();
    let (body, handle) = t.rsplit_once(" # handle ")?;
    let handle: u64 = handle.trim().parse().ok()?;
    let body = strip_counters(body);
    let first = body.split_whitespace().next()?;
    if matches!(first, "chain" | "type" | "table" | "set" | "map" | "}" | "{") {
        return None;
    }
    let toks: Vec<&str> = body.split_whitespace().collect();
    let mut r = Reading { proto: None, port: None, from: None, other: vec![], verdict: String::new() };
    let mut i = 0;
    while i < toks.len() {
        match toks[i] {
            "accept" | "drop" | "reject" if r.verdict.is_empty() => {
                r.verdict = toks[i].to_string();
                break;
            }
            "jump" | "goto" if r.verdict.is_empty() => {
                r.verdict = toks.get(i + 1).copied().unwrap_or("?").to_string();
                break;
            }
            "ip" | "ip6" if toks.get(i + 1) == Some(&"saddr") => {
                i += 2;
                r.from = Some(take_value(&toks, &mut i));
            }
            "tcp" | "udp" | "sctp" | "th" if toks.get(i + 1) == Some(&"dport") => {
                if toks[i] != "th" {
                    r.proto = Some(toks[i].to_string());
                }
                i += 2;
                r.port = Some(take_value(&toks, &mut i));
            }
            "meta" if toks.get(i + 1) == Some(&"l4proto") => {
                i += 2;
                let v = take_value(&toks, &mut i);
                if v.contains("icmp") {
                    r.other.push(format!("l4proto {v}"));
                } else if !v.contains(',') {
                    r.proto = Some(v);
                }
            }
            "counter" | "log" => i += 1,
            "ct" if toks.get(i + 1) == Some(&"state") => {
                i += 2;
                let v = take_value(&toks, &mut i);
                if !v.split(',').any(|s| s == "new") {
                    r.other.push(format!("ct state {v}"));
                }
            }
            "comment" => {
                // The comment's text (quoted) is not a condition.
                i += 1;
                if toks.get(i).is_some_and(|w| w.starts_with('"') && !(w.len() > 1 && w.ends_with('"'))) {
                    while i < toks.len() && !toks[i].ends_with('"') {
                        i += 1;
                    }
                }
                i += 1;
            }
            w => {
                r.other.push(w.to_string());
                i += 1;
            }
        }
    }
    if r.verdict.is_empty() {
        return None;
    }
    let (to, action, from) = describe(&r, &body);
    Some(FwRule { id: format!("nft:{handle}"), to, action, from, v6: false, text: body })
}

/// A jump that does not decide about a port: LOG only writes, fail2ban & friends only ban single addresses.
pub(crate) fn passes_by(target: &str) -> bool {
    let t = target.to_ascii_lowercase();
    matches!(t.as_str(), "log" | "nflog" | "audit") || ["f2b", "fail2ban", "sshguard", "crowdsec"].iter().any(|p| t.starts_with(p))
}

/// `--state NEW,…` / `--ctstate NEW,…`: "a new connection", which is what a port rule is about anyway (RHEL's usual form).
fn new_connections(flag: Option<&&str>, value: Option<&&str>) -> bool {
    matches!(flag, Some(&"--state" | &"--ctstate")) && value.is_some_and(|v| v.split(',').any(|s| s == "NEW"))
}

/// `iptables -S INPUT` output → rules (`id` = `v4:<number>` / `v6:<number>`, the number counted among the `-A INPUT` lines).
fn parse_iptables_rules(lines: &[&str], v6: bool) -> Vec<FwRule> {
    let mut out = Vec::new();
    let mut n = 0u32;
    for l in lines {
        let Some(spec) = l.trim().strip_prefix("-A INPUT ") else { continue };
        n += 1;
        let text = squeeze(spec);
        let toks: Vec<&str> = text.split_whitespace().collect();
        let mut r = Reading { proto: None, port: None, from: None, other: vec![], verdict: String::new() };
        let mut i = 0;
        while i < toks.len() {
            match toks[i] {
                "-j" | "-g" => {
                    r.verdict = toks.get(i + 1).copied().unwrap_or("?").to_string();
                    break;
                }
                "-s" | "--source" => {
                    r.from = toks.get(i + 1).map(|s| s.to_string());
                    i += 2;
                }
                "-p" | "--protocol" => {
                    let p = toks.get(i + 1).copied().unwrap_or("").to_string();
                    if p.contains("icmp") {
                        r.other.push(format!("-p {p}"));
                    } else {
                        r.proto = Some(p);
                    }
                    i += 2;
                }
                "--dport" | "--dports" | "--destination-port" | "--destination-ports" => {
                    r.port = toks.get(i + 1).map(|s| s.to_string());
                    i += 2;
                }
                "-m" | "--match" => {
                    // tcp / udp / multiport / comment are not conditions of their own.
                    match toks.get(i + 1).copied().unwrap_or("") {
                        "tcp" | "udp" | "multiport" | "comment" | "limit" | "hashlimit" | "recent" => {}
                        "state" | "conntrack" if new_connections(toks.get(i + 2), toks.get(i + 3)) => {}
                        m => r.other.push(format!("-m {m}")),
                    }
                    i += 2;
                }
                "--state" | "--ctstate" if new_connections(toks.get(i), toks.get(i + 1)) && (i == 0 || toks[i - 1] != "!") => i += 2,
                "--comment" => {
                    i += 1;
                    if toks.get(i).is_some_and(|w| w.starts_with('"') && !(w.len() > 1 && w.ends_with('"'))) {
                        while i < toks.len() && !toks[i].ends_with('"') {
                            i += 1;
                        }
                    }
                    i += 1;
                }
                w => {
                    r.other.push(w.to_string());
                    i += 1;
                }
            }
        }
        if r.verdict.is_empty() {
            continue;
        }
        // `-m conntrack --ctstate RELATED,ESTABLISHED` etc.: the words after a module are its settings.
        let (to, action, from) = describe(&r, &text);
        out.push(FwRule { id: format!("{}:{n}", if v6 { "v6" } else { "v4" }), to, action, from, v6, text });
    }
    out
}

/// `[ 1] 22/tcp                     ALLOW IN    Anywhere` → a rule.
fn parse_ufw_rule(line: &str) -> Option<FwRule> {
    let rest = line.trim_start().strip_prefix('[')?;
    let (num, rest) = rest.split_once(']')?;
    let num = num.trim();
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Columns are separated by two or more spaces; single spaces live inside a column.
    let cols: Vec<&str> = rest.split("  ").map(str::trim).filter(|c| !c.is_empty()).collect();
    if cols.len() < 3 {
        return None;
    }
    let v6 = cols[0].contains("(v6)");
    Some(FwRule { id: num.to_string(), to: cols[0].replace(" (v6)", ""), action: cols[1].to_string(), from: cols[2].replace(" (v6)", ""), v6, text: squeeze(rest) })
}

/// `rule family="ipv4" source address="10.0.0.0/8" port port="22" protocol="tcp" accept` → (to, action, from).
fn rich_fields(text: &str) -> (String, String, String) {
    let attr = |key: &str| text.split(key).nth(1).and_then(|r| r.split('"').next()).map(str::to_string);
    let port = attr("port port=\"");
    let proto = attr("protocol=\"");
    let to = match (port, proto) {
        (Some(p), Some(pr)) => format!("{p}/{pr}"),
        (Some(p), None) => p,
        _ => attr("service name=\"").unwrap_or_else(|| "(복합 규칙)".into()),
    };
    let action = match text.split_whitespace().last() {
        Some("accept") => "ALLOW",
        Some("drop") => "DENY",
        Some("reject") => "REJECT",
        _ => "?",
    };
    (to, action.to_string(), attr("source address=\"").unwrap_or_else(|| "Anywhere".into()))
}

pub(crate) fn parse_status(out: &str, admin: Admin) -> FirewallStatus {
    let mut st = FirewallStatus { admin, tools: vec![], backend: None, active: false, default_in: None, ssh_ports: vec![], rules: vec![], note: None, raw: None, input4: vec![], input6: vec![], table4: vec![], table6: vec![], card: None, manager: None, in_use: vec![], idle: vec![], bans: vec![], docker_ports: vec![] };
    // (with `"iptables": false` Docker writes no rules of its own, and the firewall does apply)
    if !out.lines().any(|l| l == "ESS_DOCKERNOFW=1") {
        for l in out.lines().filter_map(|l| l.strip_prefix("ESS_CPORTS=")) {
            for (proto, addr, port) in crate::audit::published_ports(l) {
                let entry = format!("{port}/{proto}");
                if !addr.starts_with("127.") && addr != "::1" && !st.docker_ports.contains(&entry) {
                    st.docker_ports.push(entry);
                }
            }
        }
    }
    for l in out.lines() {
        if let Some(t) = l.strip_prefix("ESS_TOOL=") {
            st.tools.push(t.trim().to_string());
        } else if let Some(p) = l.strip_prefix("ESS_SSHPORT=").and_then(|p| p.trim().parse::<u16>().ok()) {
            if !st.ssh_ports.contains(&p) {
                st.ssh_ports.push(p);
            }
        }
    }
    let has = |t: &str| st.tools.iter().any(|x| x == t);
    let ufw_lines = between(out, "ESS_UFW_BEGIN", "ESS_UFW_END");
    let ufw_active = ufw_lines.iter().any(|l| l.trim().eq_ignore_ascii_case("status: active"));
    let fwd_state = out.lines().find_map(|l| l.strip_prefix("ESS_FWD_STATE=")).map(str::trim).unwrap_or("");
    let fwd_running = fwd_state == "running";
    // ufw wins unless it is off while firewalld is the one running. A stopped firewalld does not hide
    // hand-written rules either.
    let nft_target = out.lines().find_map(|l| l.strip_prefix("ESS_NFT_TARGET=")).map(|t| t.split_whitespace().map(str::to_string).collect::<Vec<_>>()).filter(|t| t.len() == 3 && t.iter().all(|w| name_ok(w)));
    let ipt4 = between(out, "ESS_IPT4_BEGIN", "ESS_IPT4_END");
    let ipt_readable = ipt4.iter().any(|l| l.trim().starts_with("-P INPUT "));
    let chain = |lines: &[&str]| lines.iter().map(|l| l.trim()).filter(|l| l.starts_with("-P INPUT ") || l.starts_with("-A INPUT ")).map(str::to_string).collect::<Vec<_>>();
    st.input4 = chain(&ipt4);
    st.input6 = chain(&between(out, "ESS_IPT6_BEGIN", "ESS_IPT6_END"));
    let whole = |begin: &str, end: &str| {
        let t = between(out, begin, end);
        if t.len() >= TABLE_LIMIT { Vec::new() } else { t.iter().map(|l| l.trim().to_string()).collect() }
    };
    st.table4 = whole("ESS_TAB4_BEGIN", "ESS_TAB4_END");
    st.table6 = whole("ESS_TAB6_BEGIN", "ESS_TAB6_END");
    st.card = out.lines().find_map(|l| l.strip_prefix("ESS_DEFDEV=")).map(|d| d.trim().to_string()).filter(|d| !d.is_empty());
    let managers: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("ESS_MGR=")).map(str::trim).filter(|m| !m.is_empty()).collect();
    st.manager = (!managers.is_empty()).then(|| managers.join("·"));
    // ufw installed but switched off, while nftables/iptables hold the rules that really apply (a policy that
    // drops, or rules of their own): those are the firewall to show, not an empty ufw.
    let nft_lines = between(out, "ESS_NFTC_BEGIN", "ESS_NFTC_END");
    let nft_in_use = nft_target.is_some()
        && (nft_lines.iter().any(|l| l.contains("hook input") && (l.contains("policy drop") || l.contains("policy reject"))) || nft_lines.iter().any(|l| parse_nft_rule(l).is_some()));
    let ipt_in_use = has("iptables")
        && ipt_readable
        && (ipt4.iter().any(|l| {
            let l = l.trim();
            // fail2ban's own jump is not "somebody runs a firewall here".
            let own = l.starts_with("-A INPUT ") && !l.split(" -j ").nth(1).or_else(|| l.split(" -g ").nth(1)).is_some_and(|t| passes_by(t.split_whitespace().next().unwrap_or("")));
            l == "-P INPUT DROP" || l == "-P INPUT REJECT" || own
        }));
    let native_in_use = nft_in_use || ipt_in_use;
    st.backend = if has("ufw") && (ufw_active || (!fwd_running && !native_in_use)) {
        Some(FwBackend::Ufw)
    } else if has("firewall-cmd") && (fwd_running || !native_in_use) {
        Some(FwBackend::Firewalld)
    } else if nft_target.is_some() && (nft_in_use || !ipt_in_use) {
        // A real nftables `input` chain: that is where the rules are. (iptables-nft only fills `INPUT` chains.)
        Some(FwBackend::Nftables)
    } else if has("iptables") && ipt_readable {
        Some(FwBackend::Iptables)
    } else if has("nft") {
        Some(FwBackend::Nftables)
    } else {
        None
    };
    // What is actually filtering. ufw, firewalld and the other tools are named; rules that none of them
    // wrote count only when they shut something out (Docker, fail2ban and the like add rules of their own).
    let mut in_use: Vec<String> = Vec::new();
    if ufw_active {
        in_use.push("ufw".into());
    }
    if fwd_running {
        in_use.push("firewalld".into());
    }
    in_use.extend(managers.iter().filter(|m| **m != "iptables-legacy").map(|m| m.to_string()));
    if in_use.is_empty() {
        if nft_in_use {
            in_use.push("nftables(직접 만든 규칙)".into());
        }
        if ipt_in_use && blocks_something(st.table4.iter().map(String::as_str).chain(ipt4.iter().copied())) {
            in_use.push("iptables(직접 넣은 규칙)".into());
        }
    }
    let used = |name: &str| in_use.iter().any(|u| u == name);
    st.idle = [("ufw", has("ufw"), "ufw"), ("firewalld", has("firewall-cmd"), "firewalld")]
        .into_iter()
        .filter(|(_, installed, name)| *installed && !used(name))
        .map(|(n, _, _)| n.to_string())
        .collect();
    for tool in out.lines().filter_map(|l| l.strip_prefix("ESS_HAVE=")).map(str::trim) {
        let name = match tool {
            "shorewall" => "Shorewall",
            "csf" => "CSF",
            "apf" => "APF",
            "firehol" => "FireHOL",
            "arno-iptables-firewall" => "Arno",
            other => other,
        };
        if !used(name) {
            st.idle.push(name.to_string());
        }
    }
    let jumps: Vec<&str> = ipt4.iter().copied().chain(st.table4.iter().map(String::as_str)).collect();
    for (mark, name) in [("f2b", "fail2ban"), ("sshguard", "sshguard"), ("crowdsec", "crowdsec")] {
        if jumps.iter().any(|l| l.contains(&format!("-j {mark}")) || l.starts_with(&format!("-N {mark}"))) {
            st.bans.push(name.into());
        }
    }
    st.in_use = in_use;
    match st.backend {
        Some(FwBackend::Ufw) => {
            st.active = ufw_active;
            st.rules = ufw_lines.iter().filter_map(|l| parse_ufw_rule(l)).collect();
            st.default_in = between(out, "ESS_UFWV_BEGIN", "ESS_UFWV_END")
                .iter()
                .find_map(|l| l.trim().strip_prefix("Default:"))
                .and_then(|d| d.split_whitespace().next())
                .map(|w| w.trim_end_matches(',').to_string());
        }
        Some(FwBackend::Firewalld) => {
            st.active = fwd_running;
            let section = |name: &str, next: &[&str]| -> Vec<String> {
                let mut inside = false;
                let mut v = vec![];
                for l in out.lines() {
                    if l.trim_end() == name {
                        inside = true;
                    } else if next.contains(&l.trim_end()) {
                        inside = false;
                    } else if inside && !l.trim().is_empty() {
                        v.push(l.trim().to_string());
                    }
                }
                v
            };
            if st.active {
                for s in section("ESS_FWD_SERVICES", &["ESS_FWD_PORTS", "ESS_FWD_RICH", "ESS_FWD_END"]).iter().flat_map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>()) {
                    st.rules.push(FwRule { id: format!("service:{s}"), to: s.clone(), action: "ALLOW".into(), from: "Anywhere".into(), v6: false, text: String::new() });
                }
                for p in section("ESS_FWD_PORTS", &["ESS_FWD_SERVICES", "ESS_FWD_RICH", "ESS_FWD_END"]).iter().flat_map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>()) {
                    st.rules.push(FwRule { id: format!("port:{p}"), to: p.clone(), action: "ALLOW".into(), from: "Anywhere".into(), v6: false, text: String::new() });
                }
                for r in section("ESS_FWD_RICH", &["ESS_FWD_SERVICES", "ESS_FWD_PORTS", "ESS_FWD_END"]) {
                    let (to, action, from) = rich_fields(&r);
                    st.rules.push(FwRule { id: format!("rich:{r}"), to, action, from, v6: false, text: String::new() });
                }
                st.default_in = Some(FIREWALLD_DEFAULT_IN.into());
            }
        }
        Some(FwBackend::Nftables) => {
            let lines = between(out, "ESS_NFTC_BEGIN", "ESS_NFTC_END");
            // `policy drop;` on the chain's own line is "the firewall is on".
            let policy = lines.iter().find(|l| l.contains("hook input")).and_then(|l| l.split("policy ").nth(1)).map(|p| p.trim().trim_end_matches(';').trim().to_ascii_lowercase());
            st.active = policy.as_deref().is_some_and(|p| matches!(p, "drop" | "reject"));
            st.default_in = Some(policy.unwrap_or_else(|| "accept".into()));
            st.rules = lines.iter().filter_map(|l| parse_nft_rule(l)).collect();
        }
        Some(FwBackend::Iptables) => {
            let ipt6 = between(out, "ESS_IPT6_BEGIN", "ESS_IPT6_END");
            let policy = ipt4.iter().find_map(|l| l.trim().strip_prefix("-P INPUT ")).map(|p| p.trim().to_ascii_lowercase());
            st.active = policy.as_deref().is_some_and(|p| matches!(p, "drop" | "reject"));
            st.default_in = Some(policy.unwrap_or_else(|| "accept".into()));
            st.rules = parse_iptables_rules(&ipt4, false);
            st.rules.extend(parse_iptables_rules(&ipt6, true));
        }
        None => {}
    }
    if matches!(st.backend, Some(FwBackend::Nftables | FwBackend::Iptables)) {
        st.raw = raw_listing(out);
    }
    if st.backend.is_none() {
        st.raw = raw_listing(out);
        st.note = Some(if has("iptables") && !ipt_readable {
            "iptables 가 있지만 규칙을 읽지 못했습니다(커널 모듈이 없거나 권한 문제일 수 있습니다). 서버에서 sudo iptables -S 를 직접 실행해 보세요.".into()
        } else {
            "이 서버에서 방화벽 프로그램을 찾지 못했습니다. ufw 를 설치하면 여기서 설정할 수 있습니다.".into()
        });
    }
    st
}

/// Read the firewall (needs administrator rights). `sudo_password` is used for this call only.
pub async fn firewall_status(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<FirewallStatus> {
    firewall_status_with(&FwPaths::default(), server, key, via, sudo_password, timeouts).await
}

#[doc(hidden)]
pub async fn firewall_status_with(paths: &FwPaths, server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<FirewallStatus> {
    paths.check()?;
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r = run_root(&h, &status_script(paths), sudo_password, Duration::from_secs(60).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(match r? {
        RootRun::Output(o) => parse_status(&o, if server.user == "root" { Admin::Root } else { Admin::Sudo }),
        RootRun::NoAdmin(a) => {
            let note = Some(admin_text(&a));
            FirewallStatus { admin: a, tools: vec![], backend: None, active: false, default_in: None, ssh_ports: vec![], rules: vec![], note, raw: None, input4: vec![], input6: vec![], table4: vec![], table6: vec![], card: None, manager: None, in_use: vec![], idle: vec![], bans: vec![], docker_ports: vec![] }
        }
    })
}

// ---- changing -------------------------------------------------------------------------------------

/// A change is "pending" until it is confirmed; the server's own timer (about `DELAY` seconds) undoes it otherwise. If
/// the timer died (reboot, killed) the marker stays and would block every later change: when it is far older than the
/// timer, undo the unconfirmed change the way the timer would have, and go on. (The same rule as for sshd.)
const STALE_PENDING: &str = r#"if [ -f "$B/pending" ]; then
  if [ -f "$B/rollback.sh" ] && [ -n "$(find "$B/pending" -mmin +$((DELAY / 60 + 3)) 2>/dev/null)" ]; then sh "$B/rollback.sh" >/dev/null 2>&1; rm -f "$B/pending"; fi
  if [ -f "$B/pending" ]; then echo ESS_ERR_PENDING; exit 0; fi
fi
"#;

const PRELUDE: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="@BIN@$PATH:/usr/sbin:/sbin:/usr/local/sbin"; export PATH
B='@BACKUP@'; UFWDIR='@UFWDIR@'; DELAY='@DELAY@'; SSHPORTS='@SSHPORTS@'
# The rule files are not always in /etc/ufw: Fedora's and EPEL's ufw keep them in /var/lib/ufw, ufw before 0.35
# (Ubuntu 14.04) in /lib/ufw. The backup, the rollback and the rule positions all need the real place.
UFWRULES="$UFWDIR"
if [ ! -f "$UFWDIR/user.rules" ] && [ "$UFWDIR" = /etc/ufw ]; then
  for _d in /var/lib/ufw /lib/ufw; do [ -f "$_d/user.rules" ] && { UFWRULES=$_d; break; }; done
fi
@NFTNUMERIC@
@SSHPORTSFN@
"#;

/// The nftables rule with that handle must still read the way it was shown.
fn nft_still_reads(handle: u64, expect: &str) -> String {
    format!(
        "cur=$(nft -a list chain $F $T $C 2>&1 | grep -E ' # handle {handle}$' | grep -v '^[[:space:]]*chain ' | head -n 1 | sed -E 's/ # handle [0-9]+$//; s/counter packets [0-9]+ bytes [0-9]+/counter/' | tr -s '[:space:]' ' ' | sed -E 's/^ //; s/ $//')\n[ \"$cur\" = '{expect}' ] || {{ case \"$cur\" in (*'{{'*) [ \"$(nft_canon \"$cur\")\" = \"$(nft_canon '{expect}')\" ];; (*) false;; esac; }} || fail ESS_ERR_CHANGED"
    )
}

/// The rules of a new order as `(number or handle, text shown)`, ids starting with `prefix`, none twice.
fn numbered(items: &[FwDeleteItem], prefix: &str) -> Result<Vec<(u64, String)>> {
    if items.len() >= 1_000 {
        return Err(Error::Invalid("too many rules to reorder".into()));
    }
    let mut v: Vec<(u64, String)> = Vec::new();
    for it in items {
        let n: u64 = it.id.strip_prefix(prefix).and_then(|n| n.parse().ok()).filter(|n| *n >= 1).ok_or_else(|| Error::Invalid("bad rule id".into()))?;
        let expect = squeeze(&it.expect);
        if !quote_ok(&expect) {
            return Err(Error::Invalid("unusual characters in the rule text".into()));
        }
        if v.iter().any(|x| x.0 == n) {
            return Err(Error::Invalid("a rule is listed twice".into()));
        }
        v.push((n, expect));
    }
    Ok(v)
}

/// `reorder_ipt SAVED RESTORE n…`: the rules numbered n… (of `-A INPUT`) take each other's positions in the
/// order given. One `iptables-restore --noflush` transaction empties INPUT and writes all its rules again, so no
/// moment exists with half the order, and nothing outside INPUT is touched. (Several `-R` in one transaction
/// lose rules on iptables 1.8.2, Debian 10.)
const IPT_REORDER_FN: &str = r#"reorder_ipt() {
  _saved=$1; _restore=$2; shift 2
  _slots=$(printf '%s\n' "$@" | sort -n)
  _all=$(grep '^-A INPUT ' "$_saved")
  _total=$(printf '%s\n' "$_all" | grep -c .)
  {
    echo '*filter'
    echo '-F INPUT'
    _i=1
    while [ $_i -le $_total ]; do
      _src=$_i; _j=1
      for _slot in $_slots; do [ "$_slot" = "$_i" ] && eval "_src=\${$_j}"; _j=$((_j+1)); done
      printf '%s\n' "$_all" | sed -n "${_src}p"
      _i=$((_i+1))
    done
    echo COMMIT
  } > "$B/reorder.ipt"
  o=$($_restore --noflush < "$B/reorder.ipt" 2>&1) || fail ESS_ERR_CMD "$o"
}"#;

/// `reorder_nft handle…`: the same for an nftables chain. Each position that changes gets a copy of its new
/// rule put in front of the old one, which is then deleted; `nft -f` does it all in one transaction.
/// (`position` is what every nft version understands; the rule text is read without `-nn`, as nft wrote it.)
const NFT_REORDER_FN: &str = r#"reorder_nft() {
  _raw=$(command nft -a list chain $F $T $C 2>/dev/null | grep -v '^[[:space:]]*chain ')
  _want=" $* "
  _slots=$(printf '%s\n' "$_raw" | sed -nE 's/.* # handle ([0-9]+)$/\1/p' | while read -r _h; do case "$_want" in (*" $_h "*) echo "$_h";; esac; done)
  _n=0; for _slot in $_slots; do _n=$((_n+1)); done
  [ "$_n" = "$#" ] || fail ESS_ERR_CHANGED
  : > "$B/reorder.nft"
  for _slot in $_slots; do
    _new=$1; shift
    [ "$_slot" = "$_new" ] && continue
    _rule=$(printf '%s\n' "$_raw" | grep -E " # handle $_new\$" | head -n 1 | sed -E 's/^[[:space:]]+//; s/ # handle [0-9]+$//')
    printf 'insert rule %s %s %s position %s %s\n' "$F" "$T" "$C" "$_slot" "$_rule" >> "$B/reorder.nft"
    printf 'delete rule %s %s %s handle %s\n' "$F" "$T" "$C" "$_slot" >> "$B/reorder.nft"
  done
  [ -s "$B/reorder.nft" ] || fail ESS_ERR_CMD "the order is unchanged"
  o=$(nft -f "$B/reorder.nft" 2>&1) || fail ESS_ERR_CMD "$o"
}"#;

/// `ufw_first V6ONLY verb rule…`: adds a ufw rule in front of the others. ufw skips a new rule when the same
/// traffic already has one with another action, so that one goes first. `prepend` is tried as it is (ufw 0.36 of
/// Ubuntu 18.04 and 20.04 has it without saying so in its help). Before 0.36 the rule is inserted at the first
/// place of its family (IPv6 rules are numbered after the IPv4 ones), where ufw refuses that place (nothing there
/// yet) it is simply added; a rule for both families goes in as its two halves, or the IPv6 one would end up last.
const UFW_FIRST_FN: &str = r#"ufw_at() { _at=$1; shift; _w=$1; shift; ufw insert $_at $_w "$@" 2>/dev/null || ufw $_w "$@"; }
ufw_v6pos() { _n=$(grep -c '^### tuple ###' "$UFWRULES/user.rules" 2>/dev/null); echo $((${_n:-0}+1)); }
ufw_first() {
  _six=$1; _v=$2; shift 2
  for _o in allow deny reject limit; do [ "$_o" = "$_v" ] || ufw delete $_o "$@" >/dev/null 2>&1; done
  _said=$(ufw prepend $_v "$@" 2>&1); _rc=$?
  case "$_said" in (*'Invalid syntax'*) ;; (*) printf '%s\n' "$_said"; return $_rc;; esac
  if [ "$_six" = 1 ]; then ufw_at "$(ufw_v6pos)" $_v "$@"; return; fi
  if [ $# != 1 ]; then ufw_at 1 $_v "$@"; return; fi
  case "$1" in (*/*) set -- to any port "${1%/*}" proto "${1#*/}";; (*) set -- to any port "$1";; esac
  ufw_at 1 $_v from 0.0.0.0/0 "$@" || return
  grep -qi '^IPV6="*yes' "${UFWDIR%/*}/default/ufw" 2>/dev/null || return 0
  ufw_at "$(ufw_v6pos)" $_v from ::/0 "$@"
}"#;

/// Shell lines for one action, plus whether it needs the SSH ports to exist.
fn commands(backend: FwBackend, action: &FwAction) -> Result<Vec<String>> {
    let mut v: Vec<String> = Vec::new();
    // A command that fails undoes everything and says why.
    let run = |c: String| format!("o=$({c} 2>&1) || fail ESS_ERR_CMD \"$o\"");
    match (backend, action) {
        (_, FwAction::Allow { port, proto, from }) | (_, FwAction::Deny { port, proto, from }) => {
            let allow = matches!(action, FwAction::Allow { .. });
            let (lo, hi) = parse_port(port)?;
            let proto = parse_proto(proto)?;
            let src = parse_source(from)?;
            if hi.is_some() && proto == "any" {
                return Err(Error::Invalid("a range of ports needs tcp or udp".into()));
            }
            match backend {
                FwBackend::Ufw => {
                    // Put first, as with iptables and nftables: a new rule appended at the end would do nothing
                    // where an earlier rule already covers the same traffic.
                    let verb = if allow { "allow" } else { "deny" };
                    let range = match hi { Some(h) => format!("{lo}:{h}"), None => lo.to_string() };
                    let spec = match (&src, proto) {
                        (None, "any") => range,
                        (None, p) => format!("{range}/{p}"),
                        (Some((s, _)), "any") => format!("from {s} to any port {range}"),
                        (Some((s, _)), p) => format!("proto {p} from {s} to any port {range}"),
                    };
                    let v6only = matches!(src, Some((_, true)));
                    v.push(UFW_FIRST_FN.to_string());
                    v.push(run(format!("ufw_first {} {verb} {spec}", u8::from(v6only))));
                }
                FwBackend::Nftables => {
                    let range = match hi { Some(h) => format!("{lo}-{h}"), None => lo.to_string() };
                    let protos: Vec<&str> = if proto == "any" { vec!["tcp", "udp"] } else { vec![proto] };
                    let verdict = if allow { "accept" } else { "drop" };
                    let saddr = match &src { Some((s, true)) => format!("ip6 saddr {s} "), Some((s, false)) => format!("ip saddr {s} "), None => String::new() };
                    for p in protos {
                        let rule = format!("{saddr}{p} dport {range} {verdict}");
                        // A rule that is already there is not added a second time.
                        v.push(format!("nft_has '{rule}' || {}", run(format!("nft insert rule $F $T $C {rule}"))));
                    }
                }
                FwBackend::Iptables => {
                    let range = match hi { Some(h) => format!("{lo}:{h}"), None => lo.to_string() };
                    let protos: Vec<&str> = if proto == "any" { vec!["tcp", "udp"] } else { vec![proto] };
                    let target = if allow { "ACCEPT" } else { "DROP" };
                    let (v4, v6) = match &src { Some((_, true)) => (false, true), Some(_) => (true, false), None => (true, true) };
                    let s = src.as_ref().map(|(s, _)| format!("-s {s} ")).unwrap_or_default();
                    for p in protos {
                        let args = format!("{s}-p {p} --dport {range} -j {target}");
                        if v4 {
                            v.push(run(format!("{{ i4 -C INPUT {args} >/dev/null 2>&1 || i4 -I INPUT 1 {args}; }}")));
                        }
                        if v6 {
                            let add = run(format!("{{ i6 -C INPUT {args} >/dev/null 2>&1 || i6 -I INPUT 1 {args}; }}"));
                            if v4 {
                                // No source: both families; a server without IPv6 gets the IPv4 rule only.
                                v.push(format!("if [ \"$HAS6\" = 1 ]; then {add}; fi"));
                            } else {
                                v.push("[ \"$HAS6\" = 1 ] || fail ESS_ERR_CMD \"이 서버에서는 ip6tables 를 쓸 수 없습니다\"".into());
                                v.push(add);
                            }
                        }
                    }
                }
                FwBackend::Firewalld => {
                    let range = match hi { Some(h) => format!("{lo}-{h}"), None => lo.to_string() };
                    let protos: Vec<&str> = if proto == "any" { vec!["tcp", "udp"] } else { vec![proto] };
                    for p in protos {
                        v.push(run(match (&src, allow) {
                            (None, true) => format!("firewall-cmd --add-port={range}/{p}"),
                            (src, _) => {
                                let family = match src { Some((_, true)) => "ipv6", Some(_) => "ipv4", None => "" };
                                let fam = if family.is_empty() { String::new() } else { format!("family=\"{family}\" ") };
                                let source = src.as_ref().map(|(s, _)| format!("source address=\"{s}\" ")).unwrap_or_default();
                                format!("firewall-cmd --add-rich-rule='rule {fam}{source}port port=\"{range}\" protocol=\"{p}\" {}'", if allow { "accept" } else { "drop" })
                            }
                        }));
                    }
                }
            }
        }
        (FwBackend::Ufw, FwAction::Delete { items }) => {
            let mut nums: Vec<(u32, String)> = Vec::new();
            for it in items {
                let n: u32 = it.id.parse().ok().filter(|n| *n >= 1 && *n < 10_000).ok_or_else(|| Error::Invalid("bad rule number".into()))?;
                let expect = squeeze(&it.expect);
                if !safe_text(&expect, "") {
                    return Err(Error::Invalid("unusual characters in the rule text".into()));
                }
                nums.push((n, expect));
            }
            if nums.is_empty() {
                return Err(Error::Invalid("nothing to delete".into()));
            }
            // Highest number first: deleting one renumbers the ones after it.
            nums.sort_by_key(|b| std::cmp::Reverse(b.0));
            nums.dedup_by_key(|x| x.0);
            for (n, expect) in nums {
                v.push(format!(
                    "cur=$(ufw status numbered 2>&1 | grep -E '^\\[ *{n}\\]' | sed -E 's/^\\[ *[0-9]+\\] *//' | tr -s ' ' | sed 's/ *$//')\n[ \"$cur\" = '{expect}' ] || fail ESS_ERR_CHANGED"
                ));
                v.push(run(format!("ufw --force delete {n}")));
            }
        }
        (FwBackend::Ufw, FwAction::Reorder { v4, v6 }) => {
            // Every row of the listing must be present, each number exactly once: IPv4 rows are
            // 1..=a, IPv6 rows a+1..=a+b (ufw lists the IPv4 rules first).
            let (a, b) = (v4.len() as u32, v6.len() as u32);
            if a + b == 0 || a + b >= 10_000 {
                return Err(Error::Invalid("nothing to reorder".into()));
            }
            // (shown number, position inside its file, text shown)
            let read = |items: &[FwDeleteItem], base: u32| -> Result<Vec<(u32, u32, String)>> {
                let mut v = Vec::new();
                for it in items {
                    let n: u32 = it.id.parse().map_err(|_| Error::Invalid("bad rule number".into()))?;
                    let expect = squeeze(&it.expect);
                    if n <= base || n > base + items.len() as u32 || !safe_text(&expect, "") {
                        return Err(Error::Invalid("bad rule number or text".into()));
                    }
                    v.push((n, n - base, expect));
                }
                let mut seen: Vec<u32> = v.iter().map(|x| x.0).collect();
                seen.sort_unstable();
                seen.dedup();
                if seen.len() != items.len() {
                    return Err(Error::Invalid("a rule is listed twice".into()));
                }
                Ok(v)
            };
            let (r4, r6) = (read(v4, 0)?, read(v6, a)?);
            let moved = |r: &[(u32, u32, String)]| r.windows(2).any(|w| w[0].0 > w[1].0);
            if !moved(&r4) && !moved(&r6) {
                return Err(Error::Invalid("the order is unchanged".into()));
            }
            v.push("st=$(ufw status numbered 2>&1)".into());
            v.push(format!(
                "c4=$(printf '%s\\n' \"$st\" | grep -E '^\\[ *[0-9]+\\]' | grep -vc '(v6)')\nc6=$(printf '%s\\n' \"$st\" | grep -E '^\\[ *[0-9]+\\]' | grep -c '(v6)')\n[ \"$c4\" = '{a}' ] && [ \"$c6\" = '{b}' ] || fail ESS_ERR_CHANGED"
            ));
            for (n, _, expect) in r4.iter().chain(r6.iter()) {
                v.push(format!(
                    "cur=$(printf '%s\\n' \"$st\" | grep -E '^\\[ *{n}\\]' | sed -E 's/^\\[ *[0-9]+\\] *//' | tr -s ' ' | sed 's/ *$//')\n[ \"$cur\" = '{expect}' ] || fail ESS_ERR_CHANGED"
                ));
            }
            // Rewrite one rules file with its `### tuple ###` blocks in the new order.
            v.push(
                r####"reorder() {
  [ -f "$1" ] || fail ESS_ERR_CHANGED
  # plain shell (no awk on a minimal image): head, one file per rule block, tail
  _d="$B/reorder"; rm -rf "$_d"; mkdir -p "$_d" || fail ESS_ERR_CHANGED
  _k=0; _mode=0; _ended=0; : > "$_d/head"; : > "$_d/tail"
  while IFS= read -r _l || [ -n "$_l" ]; do
    case "$_l" in "### tuple ###"*) _k=$((_k+1)); _mode=1; : > "$_d/b$_k";; "### END RULES ###"*) _mode=2; _ended=1;; esac
    case "$_mode" in 0) printf '%s\n' "$_l" >> "$_d/head";; 1) printf '%s\n' "$_l" >> "$_d/b$_k";; *) printf '%s\n' "$_l" >> "$_d/tail";; esac
  done < "$1"
  _n=0; for _x in $2; do _n=$((_n+1)); done
  [ "$_ended" = 1 ] && [ "$_k" = "$3" ] && [ "$_n" = "$_k" ] || fail ESS_ERR_CHANGED
  _seen=" "
  for _x in $2; do
    case "$_x" in ""|*[!0-9]*) fail ESS_ERR_CHANGED;; esac
    { [ "$_x" -ge 1 ] && [ "$_x" -le "$_k" ]; } || fail ESS_ERR_CHANGED
    case "$_seen" in *" $_x "*) fail ESS_ERR_CHANGED;; esac
    _seen="$_seen$_x "
  done
  { cat "$_d/head"; for _x in $2; do cat "$_d/b$_x"; done; cat "$_d/tail"; } > "$B/new.rules" || fail ESS_ERR_CHANGED
  cat "$B/new.rules" > "$1" || fail ESS_ERR_CMD "could not write $1"
}"####
                .to_string(),
            );
            let list = |r: &[(u32, u32, String)]| r.iter().map(|x| x.1.to_string()).collect::<Vec<_>>().join(" ");
            if moved(&r4) {
                v.push(format!("reorder \"$UFWRULES/user.rules\" '{}' {a}", list(&r4)));
            }
            if moved(&r6) {
                v.push(format!("reorder \"$UFWRULES/user6.rules\" '{}' {b}", list(&r6)));
            }
            v.push(run("ufw --force reload".into()));
            // What ufw lists now must be exactly what was asked for.
            let want: Vec<String> = r4.iter().chain(r6.iter()).map(|x| format!("'{}'", x.2)).collect();
            v.push(format!(
                "printf '%s\\n' {} > \"$B/expect.txt\"\nufw status numbered 2>&1 | grep -E '^\\[ *[0-9]+\\]' | sed -E 's/^\\[ *[0-9]+\\] *//' | tr -s ' ' | sed 's/ *$//' > \"$B/got.txt\"\ncmp -s \"$B/expect.txt\" \"$B/got.txt\" || fail ESS_ERR_CHANGED",
                want.join(" ")
            ));
        }
        (FwBackend::Firewalld, FwAction::Delete { items }) => {
            if items.is_empty() {
                return Err(Error::Invalid("nothing to delete".into()));
            }
            for it in items {
                let (kind, rest) = it.id.split_once(':').ok_or_else(|| Error::Invalid("bad rule id".into()))?;
                match kind {
                    "port" => {
                        let ok = rest.split_once('/').is_some_and(|(p, pr)| (pr == "tcp" || pr == "udp") && parse_port(p).is_ok());
                        if !ok {
                            return Err(Error::Invalid("bad port rule".into()));
                        }
                        v.push(format!("firewall-cmd --query-port={rest} >/dev/null 2>&1 || fail ESS_ERR_CHANGED"));
                        v.push(run(format!("firewall-cmd --remove-port={rest}")));
                    }
                    "service" => {
                        if rest.is_empty() || rest.len() > 40 || !rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                            return Err(Error::Invalid("bad service name".into()));
                        }
                        v.push(format!("firewall-cmd --query-service={rest} >/dev/null 2>&1 || fail ESS_ERR_CHANGED"));
                        v.push(run(format!("firewall-cmd --remove-service={rest}")));
                    }
                    "rich" => {
                        if !safe_text(rest, "=\"") {
                            return Err(Error::Invalid("unusual characters in the rule".into()));
                        }
                        v.push(format!("firewall-cmd --query-rich-rule='{rest}' >/dev/null 2>&1 || fail ESS_ERR_CHANGED"));
                        v.push(run(format!("firewall-cmd --remove-rich-rule='{rest}'")));
                    }
                    _ => return Err(Error::Invalid("bad rule id".into())),
                }
            }
        }
        (FwBackend::Nftables, FwAction::Delete { items }) => {
            if items.is_empty() {
                return Err(Error::Invalid("nothing to delete".into()));
            }
            for it in items {
                let handle: u64 = it.id.strip_prefix("nft:").and_then(|h| h.parse().ok()).ok_or_else(|| Error::Invalid("bad rule id".into()))?;
                let expect = squeeze(&it.expect);
                if !quote_ok(&expect) {
                    return Err(Error::Invalid("unusual characters in the rule text".into()));
                }
                v.push(nft_still_reads(handle, &expect));
                v.push(run(format!("nft delete rule $F $T $C handle {handle}")));
            }
        }
        (FwBackend::Iptables, FwAction::Delete { items }) => {
            // (family, number, text); highest number first, since deleting one renumbers the ones after it.
            let mut rows: Vec<(bool, u32, String)> = Vec::new();
            for it in items {
                let (fam, n) = it.id.split_once(':').ok_or_else(|| Error::Invalid("bad rule id".into()))?;
                let v6 = match fam {
                    "v4" => false,
                    "v6" => true,
                    _ => return Err(Error::Invalid("bad rule id".into())),
                };
                let n: u32 = n.parse().ok().filter(|n| *n >= 1 && *n < 10_000).ok_or_else(|| Error::Invalid("bad rule number".into()))?;
                let expect = squeeze(&it.expect);
                if !quote_ok(&expect) {
                    return Err(Error::Invalid("unusual characters in the rule text".into()));
                }
                rows.push((v6, n, expect));
            }
            if rows.is_empty() {
                return Err(Error::Invalid("nothing to delete".into()));
            }
            rows.sort_by_key(|b| (b.0, std::cmp::Reverse(b.1)));
            rows.dedup_by_key(|x| (x.0, x.1));
            for (v6, n, expect) in rows {
                let f = if v6 { "i6" } else { "i4" };
                v.push(format!(
                    "cur=$({f} -S INPUT 2>&1 | grep '^-A INPUT ' | sed -n '{n}p' | sed 's/^-A INPUT //' | tr -s '[:space:]' ' ' | sed -E 's/^ //; s/ $//')\n[ \"$cur\" = '{expect}' ] || fail ESS_ERR_CHANGED"
                ));
                v.push(run(format!("{f} -D INPUT {n}")));
            }
        }
        (FwBackend::Nftables, FwAction::Enable) => {
            v.push("ports=$(ssh_ports); [ -n \"$ports\" ] || fail ESS_ERR_NOSSHPORT".into());
            // Answers to our own connections, loopback, ping and the address the server gets from DHCP must keep working.
            for rule in ["ct state established,related accept", "iif lo accept", "meta l4proto icmp accept", "udp dport { 68, 546 } accept"] {
                v.push(format!("nft_has '{rule}' || {}", run(format!("nft insert rule $F $T $C {rule}"))));
            }
            v.push(format!("case $F in inet|ip6) nft_has 'meta l4proto ipv6-icmp accept' || {};; esac", run("nft insert rule $F $T $C meta l4proto ipv6-icmp accept".into())));
            v.push(format!("for p in $ports; do nft_has \"tcp dport $p accept\" || {}; done", run("nft insert rule $F $T $C tcp dport \"$p\" accept".into())));
            v.push(run("nft chain $F $T $C '{ policy drop; }'".into()));
        }
        (FwBackend::Nftables, FwAction::Disable) => v.push(run("nft chain $F $T $C '{ policy accept; }'".into())),
        (FwBackend::Iptables, FwAction::Enable) => {
            v.push("ports=$(ssh_ports); [ -n \"$ports\" ] || fail ESS_ERR_NOSSHPORT".into());
            let add = |fam: &str, args: &str| format!("{{ {fam} -C INPUT {args} >/dev/null 2>&1 || {fam} -I INPUT 1 {args}; }}");
            let both = |args: &str, v: &mut Vec<String>| {
                v.push(run(add("i4", args)));
                v.push(format!("if [ \"$HAS6\" = 1 ]; then {}; fi", run(add("i6", args))));
            };
            // Answers to our own connections, loopback, ping and the address the server gets from DHCP must keep working.
            v.push(run("{ i4 -C INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 || i4 -I INPUT 1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || i4 -I INPUT 1 -m state --state RELATED,ESTABLISHED -j ACCEPT; }".into()));
            v.push(format!("if [ \"$HAS6\" = 1 ]; then {}; fi", run("{ i6 -C INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 || i6 -I INPUT 1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || i6 -I INPUT 1 -m state --state RELATED,ESTABLISHED -j ACCEPT; }".into())));
            both("-i lo -j ACCEPT", &mut v);
            v.push(run(add("i4", "-p icmp -j ACCEPT")));
            v.push(run(add("i4", "-p udp --sport 67 --dport 68 -j ACCEPT")));
            v.push(format!("if [ \"$HAS6\" = 1 ]; then {}; {}; fi", run(add("i6", "-p ipv6-icmp -j ACCEPT")), run(add("i6", "-p udp -d fe80::/64 --dport 546 -j ACCEPT"))));
            v.push(format!("for p in $ports; do {}; if [ \"$HAS6\" = 1 ]; then {}; fi; done", run(add("i4", "-p tcp --dport \"$p\" -j ACCEPT")), run(add("i6", "-p tcp --dport \"$p\" -j ACCEPT"))));
            v.push(run("i4 -P INPUT DROP".into()));
            v.push(format!("if [ \"$HAS6\" = 1 ]; then {}; fi", run("i6 -P INPUT DROP".into())));
        }
        (FwBackend::Iptables, FwAction::Disable) => {
            v.push(run("i4 -P INPUT ACCEPT".into()));
            v.push(format!("if [ \"$HAS6\" = 1 ]; then {}; fi", run("i6 -P INPUT ACCEPT".into())));
        }
        (FwBackend::Ufw, FwAction::Enable) => {
            v.push("ports=$(ssh_ports); [ -n \"$ports\" ] || fail ESS_ERR_NOSSHPORT".into());
            v.push(format!("for p in $ports; do {}; done", run("ufw allow \"$p/tcp\"".into())));
            v.push(UFW_LEFTOVERS.into());
            v.push(run("ufw --force enable".into()));
        }
        (FwBackend::Ufw, FwAction::Disable) => v.push(run("ufw --force disable".into())),
        (FwBackend::Iptables, FwAction::Reorder { v4, v6 }) => {
            // Only the rules named here swap places among the positions they hold now; rules that are
            // not listed (and every other chain) stay where they are.
            let (r4, r6) = (numbered(v4, "v4:")?, numbered(v6, "v6:")?);
            let moved = |r: &[(u64, String)]| r.windows(2).any(|w| w[0].0 > w[1].0);
            if !moved(&r4) && !moved(&r6) {
                return Err(Error::Invalid("the order is unchanged".into()));
            }
            v.push(IPT_REORDER_FN.to_string());
            for (rows, f, saved, restore) in [(&r4, "i4", "ipt4.rules", "iptables-restore"), (&r6, "i6", "ipt6.rules", "ip6tables-restore")] {
                if !moved(rows) {
                    continue;
                }
                for (n, expect) in rows {
                    v.push(format!(
                        "cur=$({f} -S INPUT 2>&1 | grep '^-A INPUT ' | sed -n '{n}p' | sed 's/^-A INPUT //' | tr -s '[:space:]' ' ' | sed -E 's/^ //; s/ $//')\n[ \"$cur\" = '{expect}' ] || fail ESS_ERR_CHANGED"
                    ));
                }
                let order: Vec<String> = rows.iter().map(|r| r.0.to_string()).collect();
                v.push(format!("reorder_ipt \"$B/{saved}\" {restore} {}", order.join(" ")));
            }
        }
        (FwBackend::Nftables, FwAction::Reorder { v4, v6 }) => {
            if !v6.is_empty() {
                return Err(Error::Invalid("bad rule id".into()));
            }
            let rows = numbered(v4, "nft:")?;
            if rows.len() < 2 {
                return Err(Error::Invalid("nothing to reorder".into()));
            }
            for (handle, expect) in &rows {
                v.push(nft_still_reads(*handle, expect));
            }
            let order: Vec<String> = rows.iter().map(|r| r.0.to_string()).collect();
            v.push(NFT_REORDER_FN.to_string());
            v.push(format!("reorder_nft {}", order.join(" ")));
        }
        (FwBackend::Firewalld, FwAction::Reorder { .. }) => {
            return Err(Error::Invalid("firewalld has no rule order: a block always wins over an allow".into()));
        }
        (FwBackend::Firewalld, FwAction::Enable) => {
            v.push("ports=$(ssh_ports); [ -n \"$ports\" ] || fail ESS_ERR_NOSSHPORT".into());
            // two steps: old systemd (Debian 9) ignores `--now` for a service that also has a SysV script
            v.push(run("systemctl enable firewalld".into()));
            v.push(run("systemctl start firewalld".into()));
            // Debian 9 says it has started before it can be asked anything
            v.push("_n=0; until firewall-cmd --state >/dev/null 2>&1 || [ \"$_n\" -ge 30 ]; do sleep 1; _n=$((_n+1)); done".into());
            v.push(format!("for p in $ports; do {}; done", run("firewall-cmd --add-port=\"$p/tcp\"".into())));
        }
        (FwBackend::Firewalld, FwAction::Disable) => {
            v.push(run("systemctl disable firewalld".into()));
            v.push(run("systemctl stop firewalld".into()));
        }
    }
    Ok(v)
}

/// ufw chains left without the jumps to them (after `iptables -F`): ufw takes them to mean it is up already, sets the
/// default to drop and adds no way in, so that nothing gets in. They are removed, and ufw builds them afresh.
const UFW_LEFTOVERS: &str = r#"for _x in iptables:ufw ip6tables:ufw6; do
  _t=${_x%:*}; _u=${_x#*:}
  if $_t -S "$_u-before-input" >/dev/null 2>&1 && ! $_t -S INPUT 2>/dev/null | grep -q -e "-j $_u-before-input"; then
    _c=$($_t -S 2>/dev/null | while read -r _a _n _; do [ "$_a" != -N ] || case "$_n" in ("$_u"-*) echo "$_n";; esac; done)
    for _n in $_c; do $_t -F "$_n"; done
    for _n in $_c; do $_t -X "$_n"; done
  fi
done >/dev/null 2>&1"#;

fn rollback_body(backend: FwBackend) -> &'static str {
    match backend {
        FwBackend::Ufw => {
            r#"if [ "${1:-}" = delayed ]; then sleep "$DELAY"; [ "$(cat "$B/pending" 2>/dev/null)" = "$2" ] || exit 0; fi
if [ -d "$B/ufw" ]; then cp -a "$B/ufw/." "$UFWDIR/"; fi
if [ -d "$B/ufw-rules" ]; then cp -a "$B/ufw-rules/." "$UFWRULES/"; fi
if [ "$(cat "$B/was" 2>/dev/null)" = active ]; then ufw --force reload >/dev/null 2>&1; else ufw --force disable >/dev/null 2>&1; fi
# an enable that failed half way (a kernel without some module) leaves ufw's chains hooked in: there were none before
if [ -f "$B/nochains" ]; then
  for t in iptables ip6tables; do
    command -v $t >/dev/null 2>&1 || continue
    for c in INPUT OUTPUT FORWARD; do
      $t -S $c 2>/dev/null | sed -n 's/^-A \(.* -j ufw.*\)$/\1/p' | while read -r r; do $t -D $r >/dev/null 2>&1; done
    done
    chains=$($t -S 2>/dev/null | sed -n 's/^-N \(ufw.*\)$/\1/p')
    for c in $chains; do $t -F "$c" >/dev/null 2>&1; done
    for c in $chains; do $t -X "$c" >/dev/null 2>&1; done
  done
fi
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
        }
        FwBackend::Nftables => {
            r#"if [ "${1:-}" = delayed ]; then sleep "$DELAY"; [ "$(cat "$B/pending" 2>/dev/null)" = "$2" ] || exit 0; fi
read F T C mode < "$B/nft.meta" 2>/dev/null
if [ "$mode" = new ]; then nft delete table "$F" "$T" >/dev/null 2>&1; else nft -f "$B/nft.rules" >/dev/null 2>&1; fi
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
        }
        FwBackend::Iptables => {
            r#"if [ "${1:-}" = delayed ]; then sleep "$DELAY"; [ "$(cat "$B/pending" 2>/dev/null)" = "$2" ] || exit 0; fi
if [ -s "$B/ipt4.rules" ]; then iptables-restore < "$B/ipt4.rules" >/dev/null 2>&1; fi
if [ -s "$B/ipt6.rules" ]; then ip6tables-restore < "$B/ipt6.rules" >/dev/null 2>&1; fi
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
        }
        // Runtime changes vanish on a reload. The service and its start at boot go back to how they were: a disable that
        // fails half way (Debian 9, Ubuntu 16.04) has already taken the start at boot away.
        FwBackend::Firewalld => {
            r#"if [ "${1:-}" = delayed ]; then sleep "$DELAY"; [ "$(cat "$B/pending" 2>/dev/null)" = "$2" ] || exit 0; fi
boot=$(cat "$B/boot" 2>/dev/null)
case "$(cat "$B/was" 2>/dev/null)" in
  running)
    if [ "$boot" = enabled ]; then systemctl enable firewalld >/dev/null 2>&1; fi
    if [ "$boot" = disabled ]; then systemctl disable firewalld >/dev/null 2>&1; fi
    up=; [ -f "$B/keep-runtime" ] && [ "$(firewall-cmd --state 2>/dev/null)" = running ] && up=1
    if command -v systemctl >/dev/null 2>&1; then systemctl start firewalld >/dev/null 2>&1; fi
    # a reload that fails (Debian 10) leaves firewalld unusable: start it over
    [ -n "$up" ] || firewall-cmd --reload >/dev/null 2>&1 || systemctl restart firewalld >/dev/null 2>&1 ;;
  *)
    systemctl stop firewalld >/dev/null 2>&1
    if [ "$boot" = enabled ]; then systemctl enable firewalld >/dev/null 2>&1; else systemctl disable firewalld >/dev/null 2>&1; fi ;;
esac
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
        }
    }
}

fn apply_payload(paths: &FwPaths, backend: FwBackend, action: &FwAction) -> Result<String> {
    let cmds = commands(backend, action)?.join("\n");
    // Without systemd (Alpine) the service cannot be switched from here. Said before anything is armed: undoing a
    // failed switch reloads firewalld, which drops the rules that were never saved.
    let service = if backend == FwBackend::Firewalld && matches!(action, FwAction::Enable | FwAction::Disable) {
        "command -v systemctl >/dev/null 2>&1 || { echo ESS_ERR_NOSERVICE; exit 0; }\n"
    } else {
        ""
    };
    // firewalld changes are kept by writing its own configuration: where that can not be written (chattr +i), a change
    // would last only until the next reload, and take with it the rule that lets SSH in
    let writable = if backend == FwBackend::Firewalld && !matches!(action, FwAction::Disable) {
        "_z='@ETC@/firewalld'; [ -d \"$_z/zones\" ] && _z=\"$_z/zones\"\nif [ -d \"$_z\" ]; then _p=$(mktemp \"$_z/.ess-probe.XXXXXX\" 2>/dev/null) || { echo ESS_ERR_READONLY; exit 0; }; rm -f \"$_p\"; fi\n"
    } else {
        ""
    };
    // a switch-off that fails leaves firewalld running: reading its configuration again would drop unsaved rules
    let keep_runtime = if backend == FwBackend::Firewalld && matches!(action, FwAction::Disable) { ": >\"$B/keep-runtime\"\n" } else { "rm -f \"$B/keep-runtime\"\n" };
    // A disable/enable that was started stopped must also be undone when firewalld was off before.
    let snapshot = match backend {
        FwBackend::Ufw => {
            r#"command -v ufw >/dev/null 2>&1 || { echo ESS_ERR_NOTOOL; exit 0; }
was=inactive; ufw status 2>&1 | head -n 1 | grep -qi '^Status: active' && was=active
echo "$was" > "$B/was"
rm -f "$B/nochains"; if [ "$was" = inactive ] && ! iptables -S 2>/dev/null | grep -q '^-N ufw'; then : > "$B/nochains"; fi
rm -rf "$B/ufw" "$B/ufw-rules"; cp -a "$UFWDIR" "$B/ufw"
if [ "$UFWRULES" != "$UFWDIR" ]; then mkdir -p "$B/ufw-rules" && cp -a "$UFWRULES/user.rules" "$UFWRULES/user6.rules" "$B/ufw-rules/"; fi
"#
        }
        FwBackend::Firewalld => {
            r#"command -v firewall-cmd >/dev/null 2>&1 || { echo ESS_ERR_NOTOOL; exit 0; }
was=stopped; [ "$(firewall-cmd --state 2>/dev/null)" = running ] && was=running
echo "$was" > "$B/was"
boot=; command -v systemctl >/dev/null 2>&1 && boot=$(systemctl is-enabled firewalld 2>/dev/null)
echo "$boot" > "$B/boot"
"#
        }
        FwBackend::Nftables => {
            r#"command -v nft >/dev/null 2>&1 || { echo ESS_ERR_NOTOOL; exit 0; }
@MANAGERSFN@
_m=$(managers_on); [ -z "$_m" ] || { echo ESS_ERR_MANAGED; echo "$_m"; exit 0; }
@NFTTARGET@
# old nft lists the words of a `{ … }` set in any order: such rules are compared word by word, sorted
nft_canon() { printf '%s\n' "$1" | tr -s ' ,{}' '\n\n\n\n' | sort | tr '\n' ' '; }
nft_lines() { nft list chain $F $T $C 2>/dev/null | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/([^ ])[}]/\1 }/g; s/iif "lo"/iif lo/; s/ counter packets [0-9]+ bytes [0-9]+//'; }
nft_has() {
  nft_lines | grep -qxF -- "$1" && return 0
  case "$1" in (*'{'*) ;; (*) return 1;; esac
  _w=$(nft_canon "$1")
  nft_lines | grep -F '{' | while IFS= read -r _r; do [ "$(nft_canon "$_r")" = "$_w" ] && echo same; done | grep -q same
}
set -- $(nft_target); F=$1; T=$2; C=$3
if [ -n "$C" ]; then
  { echo "add table $F $T"; echo "delete table $F $T"; nft list table "$F" "$T"; } > "$B/nft.rules" 2>/dev/null || { echo ESS_ERR_CMD "could not read the nftables rules"; exit 0; }
  echo "$F $T $C keep" > "$B/nft.meta"
else
  F=inet; T=ess_fw; C=input
  echo "$F $T $C new" > "$B/nft.meta"
  o=$(nft add table "$F" "$T" 2>&1 && nft add chain "$F" "$T" "$C" '{ type filter hook input priority 0; policy accept; }' 2>&1) || { nft delete table "$F" "$T" >/dev/null 2>&1; echo ESS_ERR_CMD "$o"; exit 0; }
fi
"#
        }
        FwBackend::Iptables => {
            r#"command -v iptables >/dev/null 2>&1 && command -v iptables-save >/dev/null 2>&1 && command -v iptables-restore >/dev/null 2>&1 || { echo ESS_ERR_NOTOOL; exit 0; }
@MANAGERSFN@
_m=$(managers_on); [ -z "$_m" ] || { echo ESS_ERR_MANAGED; echo "$_m"; exit 0; }
W=; iptables -w -S INPUT >/dev/null 2>&1 && W=-w
i4() { iptables $W "$@"; }
i6() { ip6tables $W "$@"; }
HAS6=0; if command -v ip6tables >/dev/null 2>&1 && command -v ip6tables-save >/dev/null 2>&1 && ip6tables $W -S INPUT >/dev/null 2>&1; then HAS6=1; fi
iptables-save -t filter > "$B/ipt4.rules" 2>/dev/null || { echo ESS_ERR_CMD "could not read the iptables rules"; exit 0; }
: > "$B/ipt6.rules"
if [ "$HAS6" = 1 ]; then ip6tables-save -t filter > "$B/ipt6.rules" 2>/dev/null || { echo ESS_ERR_CMD "could not read the ip6tables rules"; exit 0; }; fi
"#
        }
    };
    let body = format!(
        r#"{PRELUDE}{STALE_PENDING}mkdir -p "$B"; chmod 700 "$B"
{service}{writable}{keep_runtime}{snapshot}{{
  printf "B='%s'\nUFWDIR='%s'\nUFWRULES='%s'\nDELAY='%s'\nPATH='%s'\n" "$B" "$UFWDIR" "$UFWRULES" "$DELAY" "$PATH"
  cat <<'ESS_RB'
{rollback}ESS_RB
}} > "$B/rollback.sh"
chmod 700 "$B/rollback.sh"
fail() {{ sh "$B/rollback.sh" >/dev/null 2>&1; echo "$1"; [ -n "$2" ] && echo "$2"; exit 0; }}
{cmds}
# the timer undoes only the change it was started for: one started by an earlier change must not undo this one
_tk="$$-$(date +%s)"; echo "$_tk" > "$B/pending"
if command -v setsid >/dev/null 2>&1; then SS=setsid; else SS=; fi
if command -v nohup >/dev/null 2>&1; then NH=nohup; else NH=; fi
$NH $SS sh "$B/rollback.sh" delayed "$_tk" </dev/null >/dev/null 2>&1 &
echo ESS_APPLIED
"#,
        rollback = rollback_body(backend)
    );
    Ok(paths.fill(&body))
}

/// Keeps what was just confirmed for the next boot, the way the server itself keeps its rules. Says
/// `ESS_PERSISTED` (and which file), or `ESS_NOT_PERSISTED` when the server has no way to keep them.
const PERSIST_NFT: &str = r#"ETC='@ETC@'
conf=
for f in "$ETC/nftables.conf" "$ETC/sysconfig/nftables.conf" "$ETC/nftables.nft"; do [ -f "$f" ] && { conf=$f; break; }; done
on=0
if command -v systemctl >/dev/null 2>&1; then systemctl is-enabled nftables >/dev/null 2>&1 && on=1
elif command -v rc-update >/dev/null 2>&1; then rc-update show 2>/dev/null | grep -q nftables && on=1
else on=1; fi
saved=0
if [ -n "$conf" ] && [ "$on" = 1 ]; then
  { echo '#!/usr/sbin/nft -f'; echo; echo 'flush ruleset'; echo; nft list ruleset; } > "$B/nft.persist" 2>/dev/null
  # nft before 0.8 has no -c (check only): the file is tried by loading it into an empty network of its own
  if nft -c -f "$B/nft.persist" >/dev/null 2>&1 || { ! nft --help 2>&1 | grep -q -- --check && command -v unshare >/dev/null 2>&1 && unshare -n nft -f "$B/nft.persist" >/dev/null 2>&1; }; then
    [ -f "$conf.ess-bak" ] || cp -p "$conf" "$conf.ess-bak" 2>/dev/null
    if cat "$B/nft.persist" > "$conf" 2>/dev/null; then saved=1; echo "ESS_PERSISTED $conf"; fi
  fi
fi
[ "$saved" = 1 ] || echo ESS_NOT_PERSISTED
"#;

const PERSIST_IPT: &str = r#"ETC='@ETC@'
saved=0
save4() { iptables-save > "$1" 2>/dev/null; }
save6() { command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > "$1" 2>/dev/null; }
if command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1; then saved=1; echo "ESS_PERSISTED netfilter-persistent"
elif [ -f "$ETC/sysconfig/iptables" ]; then
  save4 "$ETC/sysconfig/iptables" && saved=1
  [ -f "$ETC/sysconfig/ip6tables" ] && save6 "$ETC/sysconfig/ip6tables"
  [ "$saved" = 1 ] && echo "ESS_PERSISTED $ETC/sysconfig/iptables"
elif [ -f "$ETC/iptables/rules.v4" ]; then
  save4 "$ETC/iptables/rules.v4" && saved=1
  [ -f "$ETC/iptables/rules.v6" ] && save6 "$ETC/iptables/rules.v6"
  [ "$saved" = 1 ] && echo "ESS_PERSISTED $ETC/iptables/rules.v4"
elif [ -f "$ETC/iptables/iptables.rules" ]; then
  save4 "$ETC/iptables/iptables.rules" && saved=1
  [ -f "$ETC/iptables/ip6tables.rules" ] && save6 "$ETC/iptables/ip6tables.rules"
  [ "$saved" = 1 ] && echo "ESS_PERSISTED $ETC/iptables/iptables.rules"
elif command -v rc-service >/dev/null 2>&1 && [ -f "$ETC/conf.d/iptables" ] && rc-service iptables save >/dev/null 2>&1; then saved=1; echo "ESS_PERSISTED rc-service iptables"
fi
[ "$saved" = 1 ] || echo ESS_NOT_PERSISTED
"#;

fn confirm_payload(paths: &FwPaths, backend: FwBackend, action: &FwAction) -> String {
    // firewalld changes were made to the running state only: keep them for good now.
    let keep = match (backend, action) {
        (FwBackend::Firewalld, FwAction::Disable) => "",
        (FwBackend::Firewalld, _) => "firewall-cmd --runtime-to-permanent >/dev/null 2>&1 || echo ESS_NOT_SAVED\n",
        (FwBackend::Nftables, _) => PERSIST_NFT,
        (FwBackend::Iptables, _) => PERSIST_IPT,
        _ => "",
    };
    paths.fill(&format!(
        r#"{PRELUDE}if [ ! -f "$B/pending" ]; then echo ESS_ERR_ROLLED_BACK; exit 0; fi
rm -f "$B/pending"
{keep}echo ESS_CONFIRMED
"#
    ))
}

fn rollback_payload(paths: &FwPaths) -> String {
    paths.fill(&format!(
        r#"{PRELUDE}if [ -f "$B/rollback.sh" ]; then sh "$B/rollback.sh"; else echo ESS_ERR_NOROLLBACK; fi
"#
    ))
}

fn has(out: &str, marker: &str) -> bool {
    out.lines().any(|l| l.trim() == marker)
}

fn after(out: &str, marker: &str) -> String {
    let mut it = out.lines().skip_while(|l| l.trim() != marker);
    it.next();
    it.filter(|l| !l.starts_with("ESS_")).collect::<Vec<_>>().join("\n").trim().to_string()
}

fn refusal(out: &str) -> Option<String> {
    if has(out, "ESS_ERR_READONLY") {
        return Some("firewalld 설정 폴더에 쓸 수 없어 바꾸지 않았습니다(파일 잠금 chattr +i, 읽기 전용, 디스크 가득 참). 바꿔도 방화벽을 다시 읽거나 재부팅하면 사라집니다.".into());
    }
    if has(out, "ESS_ERR_NOSERVICE") {
        return Some("이 서버에는 systemd 가 없어 firewalld 를 여기서 켜거나 끌 수 없습니다. 바뀐 것은 없습니다. 서버에서 직접(예: rc-service firewalld start·stop) 하세요.".into());
    }
    if has(out, "ESS_ERR_NOTOOL") {
        return Some("이 서버에는 그 방화벽 프로그램이 없습니다.".into());
    }
    if has(out, "ESS_ERR_MANAGED") {
        return Some(format!("이 서버의 방화벽 규칙은 {} 쪽에 있습니다. 직접 바꾸면 적용되지 않거나 다시 사라질 수 있어 ESS 는 바꾸지 않았습니다. 설정은 그쪽에서 하세요.", after(out, "ESS_ERR_MANAGED").split_whitespace().collect::<Vec<_>>().join("·")));
    }
    if has(out, "ESS_ERR_PENDING") {
        return Some("이전 변경이 아직 확정되지 않았습니다. 잠시(약 1~2분) 뒤 다시 시도하세요.".into());
    }
    if has(out, "ESS_ERR_NOSSHPORT") {
        return Some("sshd 가 듣는 포트를 알아내지 못해 방화벽을 켜지 않았습니다(켜면 접속이 막힐 수 있습니다).".into());
    }
    if has(out, "ESS_ERR_CHANGED") {
        return Some("그 사이 서버의 규칙이 바뀌었습니다. 아무것도 바꾸지 않았습니다. 새로고침한 뒤 다시 시도하세요.".into());
    }
    if has(out, "ESS_ERR_CMD") {
        let why = after(out, "ESS_ERR_CMD");
        let hint = if why.contains("missing kernel module") {
            "\n(이 서버의 커널에 방화벽 규칙에 필요한 모듈이 없습니다. RHEL·Rocky·Alma 10 은 실행 중인 커널과 같은 버전의 `kernel-modules-extra` 패키지가 필요합니다.)"
        } else if why.contains("problem running") || why.contains("iptables-restore") || why.contains("Operation not supported") || why.contains("Protocol not supported") {
            "\n(이 서버의 커널이나 컨테이너가 방화벽 기능(netfilter)을 쓰지 못하게 막고 있을 수 있습니다. WSL·컨테이너 안의 샌드박스에서 흔합니다. 실제 서버라면 `ufw status verbose` 를 서버에서 직접 실행해 보세요.)"
        } else {
            ""
        };
        return Some(format!("서버가 명령을 받아들이지 않아 원래대로 되돌렸습니다: {why}{hint}"));
    }
    if !has(out, "ESS_APPLIED") {
        return Some("서버의 답을 이해하지 못했습니다. 아무것도 확정하지 않았습니다.".into());
    }
    None
}

fn report(outcome: ChangeOutcome, detail: impl Into<String>) -> ChangeReport {
    ChangeReport { outcome, detail: detail.into() }
}

/// Change the firewall the safe way (see the module comment). Needs administrator rights.
pub async fn firewall_change(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    backend: FwBackend,
    action: &FwAction,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    firewall_change_with(&FwPaths::default(), server, key, None, via, sudo_password, backend, action, timeouts).await
}

/// [`firewall_change`] with configurable paths. `verify_with` is the credential for the "can we still
/// log in?" check (default: `key`).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn firewall_change_with(
    paths: &FwPaths,
    server: &Server,
    key: &KeyEntry,
    verify_with: Option<&KeyEntry>,
    via: &[Hop],
    sudo_password: Option<&str>,
    backend: FwBackend,
    action: &FwAction,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    paths.check()?;
    let apply = apply_payload(paths, backend, action)?;
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let limit = timeouts.command.max(Duration::from_secs(60));
    let out = match run_root(&a, &format!("{}{apply}", crate::sshd::ROOM), sudo_password, limit).await {
        Ok(RootRun::NoAdmin(adm)) => {
            let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm)));
        }
        Ok(RootRun::Output(o)) => o,
        Err(e) => {
            let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            return Err(e);
        }
    };
    if let Some(why) = refusal(&out) {
        let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        return Ok(report(ChangeOutcome::NotApplied, why));
    }

    // Live now (and armed to undo itself). Prove that a new login still works.
    let checker = verify_with.unwrap_or(key);
    let mut verified = Err(Error::Remote("no attempt".into()));
    for attempt in 0..5 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        verified = async {
            let b = connect(server, checker, via, timeouts.connect, false).await?;
            let r = run(&b, "echo ESS_OK", b"", timeouts.command).await;
            Ok::<_, Error>((b, r?))
        }
        .await;
        if verified.is_ok() {
            break;
        }
    }
    let result = match verified {
        Ok((b, probe)) if probe.stdout.lines().any(|l| l.trim() == "ESS_OK") => {
            let confirm = run_root(&b, &confirm_payload(paths, backend, action), sudo_password, limit).await;
            let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            match confirm {
                Ok(RootRun::Output(o)) if has(&o, "ESS_CONFIRMED") => {
                    let mut text = String::from("새로 접속해서 확인했고, 변경을 확정했습니다.");
                    if let Some(file) = o.lines().find_map(|l| l.trim().strip_prefix("ESS_PERSISTED ")) {
                        text.push_str(&format!(" 재부팅 뒤에도 유지되도록 저장했습니다({}).", file.trim()));
                    } else if has(&o, "ESS_NOT_SAVED") {
                        text.push_str(" 다만 firewalld 의 저장 설정에는 쓰지 못해, 방화벽을 다시 읽거나 재부팅하면 이 변경은 사라집니다.");
                    } else if has(&o, "ESS_NOT_PERSISTED") {
                        text.push_str(" 다만 이 서버에는 규칙을 부팅 때 다시 불러오는 설정(iptables-persistent·iptables-services·nftables 서비스 등)이 없어 재부팅하면 이 변경은 사라집니다.");
                    }
                    report(ChangeOutcome::Applied, text)
                }
                Ok(RootRun::Output(o)) if has(&o, "ESS_ERR_ROLLED_BACK") => report(ChangeOutcome::RolledBack, "확인이 너무 오래 걸려 서버가 스스로 원래 설정으로 되돌렸습니다. 다시 시도하세요."),
                _ => report(
                    ChangeOutcome::AutoRestorePending,
                    format!("변경은 적용됐지만 확정 응답을 받지 못했습니다. 확정 전에 끊겼다면 약 {}초 뒤 서버가 원래 설정으로 되돌립니다. 지금 설정을 다시 확인하세요.", paths.restore_after_secs),
                ),
            }
        }
        other => {
            let why = match other {
                Err(e) => e.to_string(),
                Ok(_) => "unexpected answer".to_string(),
            };
            match run_root(&a, &rollback_payload(paths), sudo_password, limit).await {
                Ok(RootRun::Output(o)) if has(&o, "ESS_ROLLED_BACK") => report(ChangeOutcome::RolledBack, format!("바꾼 뒤 새로 접속해 보니 로그인이 되지 않아({why}) 원래 설정으로 되돌렸습니다.")),
                _ => report(
                    ChangeOutcome::AutoRestorePending,
                    format!("바꾼 뒤 새로 접속이 되지 않았고({why}) 바로 되돌리지도 못했습니다. 약 {}초 뒤 서버가 스스로 원래 설정으로 되돌립니다.", paths.restore_after_secs),
                ),
            }
        }
    };
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(port: &str, proto: &str, from: Option<&str>) -> FwAction {
        FwAction::Allow { port: port.into(), proto: proto.into(), from: from.map(String::from) }
    }

    #[cfg(unix)] // the lines are run by sh with real paths
    #[test]
    fn the_ufw_rule_files_are_found_where_the_package_keeps_them() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().display().to_string();
        let from = PRELUDE.find("UFWRULES=\"$UFWDIR\"").expect("start");
        let to = from + PRELUDE[from..].find("\nfi\n").expect("end") + 4;
        let lines = PRELUDE[from..to].replace("/etc/ufw", &format!("{root}/etc")).replace("/var/lib/ufw", &format!("{root}/var")).replace(" /lib/ufw", &format!(" {root}/lib"));
        let found = |have: &[&str]| {
            for d in ["etc", "var", "lib"] {
                let _ = std::fs::remove_dir_all(t.path().join(d));
                std::fs::create_dir_all(t.path().join(d)).unwrap();
            }
            for d in have {
                std::fs::write(t.path().join(d).join("user.rules"), "").unwrap();
            }
            let script = format!("UFWDIR='{root}/etc'\n{lines}echo \"$UFWRULES\"");
            String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(script).output().unwrap().stdout).trim().replace(&format!("{root}/"), "")
        };
        assert_eq!(found(&["etc"]), "etc");
        assert_eq!(found(&["var"]), "var", "Fedora and EPEL");
        assert_eq!(found(&["lib"]), "lib", "Ubuntu 14.04");
        assert_eq!(found(&["etc", "var"]), "etc");
        assert_eq!(found(&[]), "etc", "nothing anywhere");
    }

    #[test]
    fn ports_protocols_and_sources_are_checked() {
        assert_eq!(parse_port("80").unwrap(), (80, None));
        assert_eq!(parse_port(" 6000-6007 ").unwrap(), (6000, Some(6007)));
        assert_eq!(parse_port("6000:6007").unwrap(), (6000, Some(6007)));
        for bad in ["", "0", "65536", "-1", "80;id", "8 0", "9:3", "5:5", "a", "80/tcp", "$(id)", "1:2:3"] {
            assert!(parse_port(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_proto("TCP").unwrap(), "tcp");
        assert_eq!(parse_proto("").unwrap(), "any");
        assert!(parse_proto("icmp").is_err() && parse_proto("tcp;x").is_err());
        assert_eq!(parse_source(&Some("10.0.0.0/8".into())).unwrap(), Some(("10.0.0.0/8".into(), false)));
        assert_eq!(parse_source(&Some(" 192.168.0.5 ".into())).unwrap(), Some(("192.168.0.5".into(), false)));
        assert_eq!(parse_source(&Some("2001:db8::/32".into())).unwrap(), Some(("2001:db8::/32".into(), true)));
        assert_eq!(parse_source(&Some("Anywhere".into())).unwrap(), None);
        assert_eq!(parse_source(&Some("".into())).unwrap(), None);
        assert_eq!(parse_source(&None).unwrap(), None);
        for bad in ["10.0.0.0/33", "10.0.0.0/", "10.0.0.256", "a.b.c.d", "10.0.0.1; reboot", "10.0.0.1/8x", "$(id)", "10.0.0.1 /8", "::1/129", "10.0.0.1/+8"] {
            assert!(parse_source(&Some(bad.into())).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ufw_and_firewalld_commands_are_built_from_checked_parts() {
        let c = |b, a: &FwAction| commands(b, a).unwrap().join("\n");
        assert!(c(FwBackend::Ufw, &allow("80", "tcp", None)).contains("ufw_first 0 allow 80/tcp 2>&1"));
        assert!(c(FwBackend::Ufw, &allow("80", "any", None)).contains("ufw_first 0 allow 80 2>&1"));
        assert!(c(FwBackend::Ufw, &allow("22", "tcp", Some("10.0.0.0/8"))).contains("ufw_first 0 allow proto tcp from 10.0.0.0/8 to any port 22"));
        assert!(c(FwBackend::Ufw, &FwAction::Deny { port: "6000-6007".into(), proto: "udp".into(), from: None }).contains("ufw_first 0 deny 6000:6007/udp"));
        assert!(c(FwBackend::Firewalld, &allow("443", "tcp", None)).contains("firewall-cmd --add-port=443/tcp"));
        let both = c(FwBackend::Firewalld, &allow("53", "any", None));
        assert!(both.contains("--add-port=53/tcp") && both.contains("--add-port=53/udp"));
        let rich = c(FwBackend::Firewalld, &FwAction::Deny { port: "22".into(), proto: "tcp".into(), from: Some("1.2.3.4".into()) });
        assert!(rich.contains("rule family=\"ipv4\" source address=\"1.2.3.4\" port port=\"22\" protocol=\"tcp\" drop"), "{rich}");
        assert!(c(FwBackend::Firewalld, &allow("22", "tcp", Some("::1"))).contains("family=\"ipv6\""));
        // a range without a protocol, bad values and an empty delete are refused
        assert!(commands(FwBackend::Ufw, &allow("6000:6007", "any", None)).is_err());
        assert!(commands(FwBackend::Ufw, &allow("80; reboot", "tcp", None)).is_err());
        assert!(commands(FwBackend::Ufw, &allow("80", "tcp", Some("x; id"))).is_err());
        assert!(commands(FwBackend::Ufw, &FwAction::Delete { items: vec![] }).is_err());
        // enabling allows sshd's ports first
        let en = c(FwBackend::Ufw, &FwAction::Enable);
        assert!(en.find("ufw allow \"$p/tcp\"").unwrap() < en.find("ufw --force enable").unwrap(), "{en}");
        assert!(c(FwBackend::Firewalld, &FwAction::Enable).contains("systemctl start firewalld"));
        // taking a change back restores the service and its start at boot (a server script: run where there is a shell for it)
        if cfg!(unix) {
            let d = std::env::temp_dir().join(format!("ess-fwd-rb-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            for (was, boot, want) in [
                ("running", "enabled", "enable firewalld\nstart firewalld\nfirewall-cmd --reload\n"),
                ("running", "disabled", "disable firewalld\nstart firewalld\nfirewall-cmd --reload\n"),
                ("stopped", "disabled", "stop firewalld\ndisable firewalld\n"),
                ("stopped", "enabled", "stop firewalld\nenable firewalld\n"),
            ] {
                std::fs::write(d.join("was"), was).unwrap();
                std::fs::write(d.join("boot"), boot).unwrap();
                std::fs::write(d.join("log"), "").unwrap();
                let fakes = "systemctl() { echo \"$*\" >> \"$B/log\"; }\nfirewall-cmd() { echo \"firewall-cmd $*\" >> \"$B/log\"; }\n";
                let script = format!("B='{}'\n{fakes}{}", d.display(), rollback_body(FwBackend::Firewalld));
                // bash: a plain POSIX shell takes no function named `firewall-cmd`
                assert!(std::process::Command::new("bash").args(["-c", &script]).status().unwrap().success());
                assert_eq!(std::fs::read_to_string(d.join("log")).unwrap(), want, "{was} {boot}");
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn deleting_checks_what_it_deletes_and_goes_from_the_highest_number() {
        let items = vec![
            FwDeleteItem { id: "2".into(), expect: "80/tcp   ALLOW IN  Anywhere".into() },
            FwDeleteItem { id: "5".into(), expect: "80/tcp (v6) ALLOW IN Anywhere (v6)".into() },
        ];
        let s = commands(FwBackend::Ufw, &FwAction::Delete { items }).unwrap().join("\n");
        assert!(s.find("delete 5").unwrap() < s.find("delete 2").unwrap(), "{s}");
        assert!(s.contains("[ \"$cur\" = '80/tcp ALLOW IN Anywhere' ] || fail ESS_ERR_CHANGED"), "{s}");
        for bad in [
            FwDeleteItem { id: "1; reboot".into(), expect: "x".into() },
            FwDeleteItem { id: "0".into(), expect: "x".into() },
            FwDeleteItem { id: "1".into(), expect: "it's".into() },
            FwDeleteItem { id: "1".into(), expect: "$(id)".into() },
            FwDeleteItem { id: "1".into(), expect: "".into() },
        ] {
            assert!(commands(FwBackend::Ufw, &FwAction::Delete { items: vec![bad] }).is_err());
        }
        for (id, ok) in [("port:80/tcp", true), ("port:8000-8010/udp", true), ("service:ssh", true), ("service:a b", false), ("port:80", false), ("port:80/icmp", false), ("port:x/tcp", false), ("rich:rule family=\"ipv4\" port port=\"22\" protocol=\"tcp\" drop", true), ("rich:rule'; reboot; '", false), ("rich:$(id)", false), ("nope:1", false), ("noid", false)] {
            let r = commands(FwBackend::Firewalld, &FwAction::Delete { items: vec![FwDeleteItem { id: id.into(), expect: String::new() }] });
            assert_eq!(r.is_ok(), ok, "{id}");
        }
    }

    #[test]
    fn reordering_needs_the_whole_listing_and_checks_every_row() {
        let it = |n: u32, t: &str| FwDeleteItem { id: n.to_string(), expect: t.into() };
        let v4 = |order: &[(u32, &str)]| order.iter().map(|(n, t)| it(*n, t)).collect::<Vec<_>>();
        let (a, b, c) = ((1, "22/tcp ALLOW IN Anywhere"), (2, "80/tcp ALLOW IN Anywhere"), (3, "3306/tcp DENY IN 10.0.0.9"));
        let (a6, b6) = ((4, "22/tcp (v6) ALLOW IN Anywhere (v6)"), (5, "80/tcp (v6) ALLOW IN Anywhere (v6)"));
        let act = |v4: Vec<FwDeleteItem>, v6: Vec<FwDeleteItem>| commands(FwBackend::Ufw, &FwAction::Reorder { v4, v6 });
        let s = act(v4(&[c, a, b]), v4(&[a6, b6])).unwrap().join("\n");
        assert!(s.contains("reorder \"$UFWRULES/user.rules\" '3 1 2' 3"), "{s}");
        assert!(!s.contains("user6.rules"), "an unchanged family is left alone: {s}");
        assert!(s.contains("[ \"$c4\" = '3' ] && [ \"$c6\" = '2' ]"), "{s}");
        assert!(s.contains("[ \"$cur\" = '3306/tcp DENY IN 10.0.0.9' ] || fail ESS_ERR_CHANGED"), "{s}");
        assert!(s.contains("ufw --force reload"), "{s}");
        // IPv6 rows are positions inside user6.rules, not their shown numbers.
        let s = act(v4(&[a, b, c]), v4(&[b6, a6])).unwrap().join("\n");
        assert!(s.contains("reorder \"$UFWRULES/user6.rules\" '2 1' 2") && !s.contains("user.rules\" '"), "{s}");
        // Nothing moved, a row missing, a number twice, a stray number, odd text: all refused.
        assert!(act(v4(&[a, b, c]), v4(&[a6, b6])).is_err());
        assert!(act(v4(&[c, a]), v4(&[a6, b6])).is_err());
        assert!(act(v4(&[c, c, b]), v4(&[a6, b6])).is_err());
        assert!(act(v4(&[(9, "x"), a, b]), v4(&[a6, b6])).is_err());
        assert!(act(v4(&[c, a, (2, "80/tcp $(id)")]), v4(&[a6, b6])).is_err());
        assert!(act(vec![], vec![]).is_err());
        assert!(commands(FwBackend::Firewalld, &FwAction::Reorder { v4: v4(&[c, a, b]), v6: vec![] }).is_err());
        let sum = FwAction::Reorder { v4: v4(&[c, a, b]), v6: v4(&[a6, b6]) }.summary();
        assert_eq!(sum, "규칙 순서 변경: 3306/tcp DENY IN 10.0.0.9 → 22/tcp ALLOW IN Anywhere → 80/tcp ALLOW IN Anywhere", "{sum}");
    }

    #[test]
    fn ports_docker_publishes_are_named_unless_docker_leaves_the_firewall_alone() {
        let ps = "ESS_TOOL=ufw\nESS_CPORTS=0.0.0.0:8080->80/tcp, :::8080->80/tcp, 127.0.0.1:6379->6379/tcp, 9000/tcp\nESS_CPORTS=0.0.0.0:53->53/udp\n";
        assert_eq!(parse_status(ps, Admin::Root).docker_ports, ["8080/tcp", "53/udp"]);
        assert!(parse_status(&format!("{ps}ESS_DOCKERNOFW=1\n"), Admin::Root).docker_ports.is_empty());
        assert!(parse_status("ESS_TOOL=ufw\n", Admin::Root).docker_ports.is_empty());
    }

    const UFW_ON: &str = "ESS_TOOL=ufw\nESS_TOOL=iptables\nESS_SSHPORT=22\nESS_SSHPORT=2222\nESS_UFW_BEGIN\nStatus: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 80/tcp                     ALLOW IN    192.168.0.0/24\n[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)\n[ 4] 53                         DENY IN     10.0.0.5\nESS_UFW_END\nESS_UFWV_BEGIN\nStatus: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\nESS_UFWV_END\n";

    #[test]
    fn a_ufw_listing_is_read() {
        let st = parse_status(UFW_ON, Admin::Sudo);
        assert_eq!(st.backend, Some(FwBackend::Ufw));
        assert!(st.active);
        assert_eq!(st.default_in.as_deref(), Some("deny"));
        assert_eq!(st.ssh_ports, vec![22, 2222]);
        assert_eq!(st.rules.len(), 4);
        assert_eq!(st.rules[0], FwRule { id: "1".into(), to: "22/tcp".into(), action: "ALLOW IN".into(), from: "Anywhere".into(), v6: false, text: "22/tcp ALLOW IN Anywhere".into() });
        assert_eq!(st.rules[2].text, "22/tcp (v6) ALLOW IN Anywhere (v6)", "what a delete must send back");
        assert_eq!(st.rules[1].from, "192.168.0.0/24");
        assert!(st.rules[2].v6 && st.rules[2].to == "22/tcp" && st.rules[2].from == "Anywhere");
        assert_eq!((st.rules[3].action.as_str(), st.rules[3].from.as_str()), ("DENY IN", "10.0.0.5"));
        let off = parse_status("ESS_TOOL=ufw\nESS_UFW_BEGIN\nStatus: inactive\nESS_UFW_END\nESS_UFWV_BEGIN\nStatus: inactive\nESS_UFWV_END\n", Admin::Root);
        assert!(!off.active && off.rules.is_empty() && off.backend == Some(FwBackend::Ufw) && off.admin == Admin::Root);
    }

    #[test]
    fn a_firewalld_listing_is_read() {
        let out = "ESS_TOOL=firewall-cmd\nESS_SSHPORT=22\nESS_FWD_STATE=running\nESS_FWD_SERVICES\ndhcpv6-client ssh\nESS_FWD_PORTS\n80/tcp 8000-8010/udp\nESS_FWD_RICH\nrule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"3306\" protocol=\"tcp\" accept\nrule family=\"ipv4\" source address=\"1.2.3.4\" port port=\"22\" protocol=\"tcp\" drop\nESS_FWD_END\n";
        let st = parse_status(out, Admin::Sudo);
        assert_eq!(st.backend, Some(FwBackend::Firewalld));
        assert!(st.active);
        let ids: Vec<&str> = st.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(&ids[..4], ["service:dhcpv6-client", "service:ssh", "port:80/tcp", "port:8000-8010/udp"]);
        assert_eq!((st.rules[4].to.as_str(), st.rules[4].action.as_str(), st.rules[4].from.as_str()), ("3306/tcp", "ALLOW", "10.0.0.0/8"));
        assert_eq!((st.rules[5].to.as_str(), st.rules[5].action.as_str(), st.rules[5].from.as_str()), ("22/tcp", "DENY", "1.2.3.4"));
        assert!(st.rules[4].id.starts_with("rich:rule family="));
        let stopped = parse_status("ESS_TOOL=firewall-cmd\nESS_FWD_STATE=not running\nESS_FWD_SERVICES\nESS_FWD_PORTS\nESS_FWD_RICH\nESS_FWD_END\n", Admin::Sudo);
        assert!(!stopped.active && stopped.rules.is_empty() && stopped.backend == Some(FwBackend::Firewalld));
        // both installed: the one that is running wins
        let both = parse_status("ESS_TOOL=ufw\nESS_TOOL=firewall-cmd\nESS_UFW_BEGIN\nStatus: inactive\nESS_UFW_END\nESS_FWD_STATE=running\nESS_FWD_SERVICES\nssh\nESS_FWD_PORTS\nESS_FWD_RICH\nESS_FWD_END\n", Admin::Sudo);
        assert_eq!(both.backend, Some(FwBackend::Firewalld));
    }

    #[test]
    fn without_any_firewall_program_there_is_only_a_note() {
        let none = parse_status("", Admin::Sudo);
        assert!(none.backend.is_none() && none.note.as_deref().unwrap().contains("ufw 를 설치"));
        let unreadable = parse_status("ESS_TOOL=iptables\nESS_IPT4_BEGIN\niptables v1.8: can't initialize iptables table `filter': Permission denied\nESS_IPT4_END\n", Admin::Sudo);
        assert!(unreadable.backend.is_none() && unreadable.note.as_deref().unwrap().contains("읽지 못했습니다"));
    }

    const NFT_OUT: &str = "ESS_TOOL=nft\nESS_TOOL=iptables\nESS_NFT_TARGET=inet filter input\nESS_NFTC_BEGIN\ntable inet filter {\n\tchain input { # handle 1\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept # handle 2\n\t\tiif \"lo\" accept # handle 3\n\t\ttcp dport 22 accept # handle 6\n\t\ttcp dport { 80, 443 } counter packets 7 bytes 900 accept # handle 8\n\t\tip saddr 10.0.0.0/8 tcp dport 6000-6007 drop # handle 9\n\t\tip6 saddr 2001:db8::/32 udp dport 53 reject with icmpv6 port-unreachable # handle 10\n\t\tmeta l4proto { tcp, udp } th dport 8080 accept # handle 12\n\t\tiifname \"eth0\" tcp dport 25 accept comment \"hi there\" # handle 15\n\t\tip saddr 192.0.2.7 drop # handle 16\n\t\tiifname \"eth1\" accept # handle 17\n\t}\n}\nESS_NFTC_END\n";

    #[test]
    fn a_native_nftables_input_chain_is_read_as_rules() {
        let st = parse_status(NFT_OUT, Admin::Sudo);
        assert_eq!(st.backend, Some(FwBackend::Nftables));
        assert!(st.active, "policy drop = on");
        assert_eq!(st.default_in.as_deref(), Some("drop"));
        let r = |id: &str| st.rules.iter().find(|r| r.id == id).unwrap_or_else(|| panic!("{id}"));
        assert_eq!((r("nft:6").to.as_str(), r("nft:6").action.as_str(), r("nft:6").from.as_str()), ("22/tcp", "ALLOW", "Anywhere"));
        assert_eq!(r("nft:8").to, "80,443/tcp");
        assert_eq!(r("nft:8").text, "tcp dport { 80, 443 } counter accept", "counters are not part of the text");
        assert_eq!((r("nft:9").to.as_str(), r("nft:9").action.as_str(), r("nft:9").from.as_str()), ("6000-6007/tcp", "DENY", "10.0.0.0/8"));
        assert_eq!((r("nft:10").to.as_str(), r("nft:10").action.as_str(), r("nft:10").from.as_str()), ("53/udp", "REJECT", "2001:db8::/32"));
        assert_eq!(r("nft:12").to, "8080");
        // housekeeping is not a statement about a port; a source-only block is one about every port
        assert!(r("nft:2").action.contains("기본") && r("nft:3").action.contains("기본"));
        assert_eq!((r("nft:16").to.as_str(), r("nft:16").action.as_str(), r("nft:16").from.as_str()), ("Anywhere", "DENY", "192.0.2.7"));
        // a port rule limited to an interface is shown as limited; an interface-only accept is not hidden as "basic"
        assert_eq!(r("nft:15").to, "25/tcp");
        assert_eq!(r("nft:15").from, "iifname \"eth0\"");
        assert_eq!(r("nft:17").action, "ALLOW");
        assert!(r("nft:17").to.contains("eth1"));
        assert!(!st.rules.iter().any(|r| r.text.contains("type filter")), "the chain's own lines are not rules");
        // nft before 0.8 closes a set right after its last word: the rule was missing from the list
        let old = parse_nft_rule("ip saddr 203.0.113.9 tcp dport { 80, 443} counter packets 0 bytes 0 drop # handle 5").unwrap();
        assert_eq!((old.to.as_str(), old.action.as_str(), old.from.as_str()), ("80,443/tcp", "DENY", "203.0.113.9"));
    }

    #[test]
    fn an_iptables_input_chain_is_read_as_rules_for_both_families() {
        let out = "ESS_TOOL=iptables\nESS_IPT4_BEGIN\n-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -m comment --comment \"web ok\" -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -s 203.0.113.9/32 -j DROP\n-A INPUT -j DOCKER-USER\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\nESS_IPT4_END\nESS_IPT6_BEGIN\n-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nESS_IPT6_END\n";
        let st = parse_status(out, Admin::Sudo);
        assert_eq!(st.backend, Some(FwBackend::Iptables));
        assert!(st.active && st.default_in.as_deref() == Some("drop"), "the IPv4 policy decides");
        let ids: Vec<&str> = st.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["v4:1", "v4:2", "v4:3", "v4:4", "v4:5", "v4:6", "v4:7", "v4:8", "v6:1"]);
        let r = |id: &str| st.rules.iter().find(|r| r.id == id).unwrap();
        assert_eq!((r("v4:1").to.as_str(), r("v4:1").action.as_str()), ("22/tcp", "ALLOW"));
        assert_eq!((r("v4:3").to.as_str(), r("v4:3").from.as_str()), ("80,443/tcp", "10.0.0.0/8"));
        assert_eq!(r("v4:3").text, "-s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -m comment --comment \"web ok\" -j ACCEPT");
        assert!(r("v4:2").action.contains("기본") && r("v4:4").action.contains("기본") && r("v4:5").action.contains("기본"));
        assert_eq!((r("v4:6").to.as_str(), r("v4:6").action.as_str(), r("v4:6").from.as_str()), ("Anywhere", "DENY", "203.0.113.9/32"));
        assert!(r("v4:7").action.starts_with('→') && r("v4:7").action.contains("DOCKER-USER"));
        assert!(r("v6:1").v6 && !r("v4:1").v6);
    }

    #[test]
    fn an_idle_ufw_does_not_hide_rules_that_nftables_or_iptables_really_apply() {
        let idle = "ESS_TOOL=ufw\nESS_UFW_BEGIN\nStatus: inactive\nESS_UFW_END\n";
        // nothing else in use: ufw stays the one (it can be switched on from here)
        let empty = parse_status(&format!("ESS_TOOL=nft\nESS_TOOL=iptables\n{idle}ESS_IPT4_BEGIN\n-P INPUT ACCEPT\nESS_IPT4_END\n"), Admin::Root);
        assert_eq!(empty.backend, Some(FwBackend::Ufw));
        // iptables with its own rules: those are shown
        let ipt = parse_status(&format!("ESS_TOOL=iptables\n{idle}ESS_IPT4_BEGIN\n-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nESS_IPT4_END\n"), Admin::Root);
        assert_eq!(ipt.backend, Some(FwBackend::Iptables));
        // nftables chain that drops by default
        let nft = parse_status(&format!("ESS_TOOL=nft\n{idle}ESS_NFT_TARGET=inet filter input\nESS_NFTC_BEGIN\ntable inet filter {{\n\tchain input {{ # handle 1\n\t\ttype filter hook input priority filter; policy drop;\n\t}}\n}}\nESS_NFTC_END\n"), Admin::Root);
        assert_eq!(nft.backend, Some(FwBackend::Nftables));
        // ufw that is on keeps winning
        let on = parse_status("ESS_TOOL=ufw\nESS_TOOL=iptables\nESS_UFW_BEGIN\nStatus: active\nESS_UFW_END\nESS_IPT4_BEGIN\n-P INPUT DROP\n-A INPUT -j ufw-before-input\nESS_IPT4_END\n", Admin::Root);
        assert_eq!(on.backend, Some(FwBackend::Ufw));
    }

    #[test]
    fn a_stopped_firewalld_does_not_hide_rules_that_are_really_applied() {
        let stopped = "ESS_TOOL=firewall-cmd\nESS_TOOL=iptables\nESS_FWD_STATE=not running\n";
        let own = parse_status(&format!("{stopped}ESS_IPT4_BEGIN\n-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nESS_IPT4_END\n"), Admin::Root);
        assert_eq!(own.backend, Some(FwBackend::Iptables));
        // nothing but fail2ban's jump: firewalld stays (it can be switched on from here), and so does an idle ufw
        let ban = "ESS_IPT4_BEGIN\n-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\nESS_IPT4_END\n";
        assert_eq!(parse_status(&format!("{stopped}{ban}"), Admin::Root).backend, Some(FwBackend::Firewalld));
        assert_eq!(parse_status(&format!("ESS_TOOL=ufw\nESS_TOOL=iptables\nESS_UFW_BEGIN\nStatus: inactive\nESS_UFW_END\n{ban}"), Admin::Root).backend, Some(FwBackend::Ufw));
        // an empty native nftables chain next to iptables rules that really apply: iptables is shown
        let both = "ESS_TOOL=nft\nESS_TOOL=iptables\nESS_NFT_TARGET=inet filter input\nESS_NFTC_BEGIN\nESS_NFTC_END\nESS_IPT4_BEGIN\n-P INPUT DROP\nESS_IPT4_END\n";
        assert_eq!(parse_status(both, Admin::Root).backend, Some(FwBackend::Iptables));
    }

    #[test]
    fn which_backend_is_used_without_ufw_or_firewalld() {
        let st = |text: &str| parse_status(text, Admin::Root);
        let idle = "ESS_UFW_BEGIN\nStatus: inactive\nESS_UFW_END\n";
        // switched-off ufw, a hand-made iptables rule set is what works
        let a = st(&format!("ESS_TOOL=ufw\nESS_TOOL=iptables\n{idle}ESS_IPT4_BEGIN\n-P INPUT DROP\nESS_IPT4_END\n"));
        assert_eq!((a.in_use, a.idle), (vec!["iptables(직접 넣은 규칙)".to_string()], vec!["ufw".to_string()]));
        // an active ufw owns the iptables chains: they are not counted twice
        let b = st("ESS_TOOL=ufw\nESS_TOOL=iptables\nESS_UFW_BEGIN\nStatus: active\nESS_UFW_END\nESS_IPT4_BEGIN\n-P INPUT DROP\n-A INPUT -j ufw-before-input\nESS_IPT4_END\n");
        assert_eq!(b.in_use, vec!["ufw".to_string()]);
        // a tool that writes the rules is named, not "iptables"
        let c = st("ESS_TOOL=iptables\nESS_MGR=Shorewall\nESS_HAVE=shorewall\nESS_HAVE=ferm\nESS_IPT4_BEGIN\n-P INPUT DROP\nESS_IPT4_END\n");
        assert_eq!((c.in_use, c.idle), (vec!["Shorewall".to_string()], vec!["ferm".to_string()]));
        // rules in the old tables: ESS only reads, and that is not a second firewall
        let l = st("ESS_TOOL=iptables\nESS_MGR=ferm\nESS_MGR=iptables-legacy\nESS_IPT4_BEGIN\n-P INPUT DROP\nESS_IPT4_END\n");
        assert_eq!((l.in_use, l.manager), (vec!["ferm".to_string()], Some("ferm·iptables-legacy".to_string())));
        // ban lists and allow-only rules are not a firewall
        let d = st("ESS_TOOL=iptables\nESS_IPT4_BEGIN\n-P INPUT ACCEPT\n-A INPUT -p tcp -j f2b-sshd\n-A INPUT -j ts-input\nESS_IPT4_END\nESS_TAB4_BEGIN\n-P INPUT ACCEPT\n-N f2b-sshd\n-A f2b-sshd -j REJECT\n-A FORWARD -j DROP\nESS_TAB4_END\n");
        assert_eq!((d.in_use, d.bans), (Vec::<String>::new(), vec!["fail2ban".to_string()]));

        // a native input chain wins over iptables (iptables-nft only fills upper-case INPUT chains, which are skipped by the script)
        let both = "ESS_TOOL=nft\nESS_TOOL=iptables\nESS_NFT_TARGET=inet filter input\nESS_NFTC_BEGIN\nESS_NFTC_END\nESS_IPT4_BEGIN\n-P INPUT ACCEPT\nESS_IPT4_END\n";
        assert_eq!(parse_status(both, Admin::Sudo).backend, Some(FwBackend::Nftables));
        let ipt = "ESS_TOOL=nft\nESS_TOOL=iptables\nESS_IPT4_BEGIN\n-P INPUT ACCEPT\nESS_IPT4_END\n";
        assert_eq!(parse_status(ipt, Admin::Sudo).backend, Some(FwBackend::Iptables));
        // only nft, no ruleset yet: ESS makes its own table when the first rule is added
        let st = parse_status("ESS_TOOL=nft\nESS_NFT_BEGIN\nESS_NFT_END\n", Admin::Sudo);
        assert_eq!(st.backend, Some(FwBackend::Nftables));
        assert!(!st.active && st.rules.is_empty() && st.default_in.as_deref() == Some("accept"));
        // a table name that could not be quoted safely is not trusted
        let odd = parse_status("ESS_TOOL=nft\nESS_NFT_TARGET=inet a;b input\n", Admin::Sudo);
        assert_eq!(odd.backend, Some(FwBackend::Nftables));
        assert!(odd.rules.is_empty());
        // the original listing is kept for the "show as the server prints it" view
        let with_raw = parse_status("ESS_TOOL=iptables\nESS_IPT_BEGIN\n-P INPUT ACCEPT\nESS_IPT_END\nESS_IPT4_BEGIN\n-P INPUT ACCEPT\nESS_IPT4_END\n", Admin::Sudo);
        assert!(with_raw.raw.as_deref().unwrap().contains("# iptables"));
    }

    #[test]
    fn nftables_and_iptables_commands_are_built_from_checked_parts() {
        let c = |b, a: &FwAction| commands(b, a).unwrap().join("\n");
        let n = c(FwBackend::Nftables, &allow("80", "tcp", Some("10.0.0.0/8")));
        assert!(n.contains("nft insert rule $F $T $C ip saddr 10.0.0.0/8 tcp dport 80 accept"), "{n}");
        let n = c(FwBackend::Nftables, &allow("53", "any", None));
        assert!(n.contains("tcp dport 53 accept") && n.contains("udp dport 53 accept"));
        let n = c(FwBackend::Nftables, &FwAction::Deny { port: "6000-6007".into(), proto: "udp".into(), from: Some("2001:db8::/32".into()) });
        assert!(n.contains("ip6 saddr 2001:db8::/32 udp dport 6000-6007 drop"));
        let i = c(FwBackend::Iptables, &allow("80", "tcp", None));
        assert!(i.contains("i4 -I INPUT 1 -p tcp --dport 80 -j ACCEPT") && i.contains("i6 -I INPUT 1 -p tcp --dport 80 -j ACCEPT") && i.contains("-C INPUT"), "{i}");
        let i = c(FwBackend::Iptables, &FwAction::Deny { port: "6000-6007".into(), proto: "udp".into(), from: Some("10.0.0.0/8".into()) });
        assert!(i.contains("i4 -I INPUT 1 -s 10.0.0.0/8 -p udp --dport 6000:6007 -j DROP") && !i.contains("i6 -I"));
        let i = c(FwBackend::Iptables, &allow("22", "tcp", Some("2001:db8::1")));
        assert!(i.contains("i6 -I INPUT 1 -s 2001:db8::1 -p tcp --dport 22 -j ACCEPT") && !i.contains("i4 -I"));
        for b in [FwBackend::Nftables, FwBackend::Iptables] {
            assert!(commands(b, &allow("80;id", "tcp", None)).is_err());
            assert!(commands(b, &allow("80", "tcp", Some("1.2.3.4; reboot"))).is_err());
            assert!(commands(b, &allow("80-90", "any", None)).is_err());
            assert!(commands(b, &FwAction::Reorder { v4: vec![], v6: vec![] }).is_err());
            assert!(commands(b, &FwAction::Delete { items: vec![] }).is_err());
            let bad = |id: &str, expect: &str| commands(b, &FwAction::Delete { items: vec![FwDeleteItem { id: id.into(), expect: expect.into() }] });
            assert!(bad("x:1", "a").is_err() && bad("nft:1;id", "a").is_err() && bad("v4:0", "a").is_err() && bad("v5:1", "a").is_err());
            assert!(bad("nft:1", "it's").is_err() && bad("v4:1", "it's").is_err(), "a quote would end the quoted text");
        }
        let d = c(FwBackend::Nftables, &FwAction::Delete { items: vec![FwDeleteItem { id: "nft:8".into(), expect: "tcp dport 80 accept".into() }] });
        assert!(d.contains("grep -E ' # handle 8$'") && d.contains("handle 8") && d.contains("= 'tcp dport 80 accept'"));
        // highest number first, per family
        let d = c(FwBackend::Iptables, &FwAction::Delete { items: vec![
            FwDeleteItem { id: "v4:2".into(), expect: "a".into() }, FwDeleteItem { id: "v4:5".into(), expect: "b".into() }, FwDeleteItem { id: "v6:1".into(), expect: "c".into() } ] });
        let (p5, p2, p6) = (d.find("i4 -D INPUT 5").unwrap(), d.find("i4 -D INPUT 2").unwrap(), d.find("i6 -D INPUT 1").unwrap());
        assert!(p5 < p2 && p2 < p6);
        assert!(c(FwBackend::Nftables, &FwAction::Enable).contains("policy drop") && c(FwBackend::Iptables, &FwAction::Enable).contains("-P INPUT DROP"));
        assert!(c(FwBackend::Nftables, &FwAction::Disable).contains("policy accept") && c(FwBackend::Iptables, &FwAction::Disable).contains("-P INPUT ACCEPT"));
        assert!(c(FwBackend::Iptables, &FwAction::Enable).contains("ESS_ERR_NOSSHPORT"));
    }

    // ---- the payloads for real, in a throw-away network namespace of this machine ----------------------------

    #[cfg(target_os = "linux")]
    extern "C" {
        fn unshare(flags: i32) -> i32;
    }

    /// Puts this test's thread into a new, empty network namespace (so `nft` and `iptables` work on nothing
    /// real). `None` when that is not possible here (not root, no such tools).
    fn netns() -> Option<()> {
        let have = |c: &str| std::process::Command::new("sh").args(["-c", &format!("command -v {c} >/dev/null 2>&1")]).status().map(|s| s.success()).unwrap_or(false);
        if !["nft", "iptables", "ip6tables", "iptables-save", "iptables-restore"].iter().all(|c| have(c)) {
            return None;
        }
        // CLONE_NEWNET
        #[cfg(target_os = "linux")]
        {
            (unsafe { unshare(0x4000_0000) } == 0).then_some(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    struct Sandbox {
        paths: FwPaths,
        dir: tempfile::TempDir,
    }

    fn boxed(restore_after_secs: u32) -> Sandbox {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display().to_string();
        std::fs::create_dir_all(format!("{d}/etc/sysconfig")).unwrap();
        std::fs::create_dir_all(format!("{d}/bin")).unwrap();
        // a `systemctl` that says "enabled", so the nftables service counts as present
        std::fs::write(format!("{d}/bin/systemctl"), "#!/bin/sh\nexit 0\n").unwrap();
        std::process::Command::new("chmod").args(["+x", &format!("{d}/bin/systemctl")]).status().unwrap();
        Sandbox { paths: FwPaths { backup_dir: format!("{d}/b"), etc_dir: format!("{d}/etc"), bin_dir: format!("{d}/bin"), ssh_ports: "22".into(), restore_after_secs, ..Default::default() }, dir }
    }

    fn sh(script: &str) -> String {
        let o = std::process::Command::new("sh").arg("-c").arg(script).output().unwrap();
        String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)
    }

    #[cfg(unix)]
    #[test]
    fn a_stopped_firewalld_is_not_asked_over_dbus() {
        // each call to a stopped firewalld takes 10 s on Fedora, Arch and EL10
        let b = boxed(90);
        let bin = b.paths.bin_dir.clone();
        std::fs::write(format!("{bin}/firewall-cmd"), "#!/bin/sh\necho \"$1\" >> \"$(dirname \"$0\")/asked\"\necho running\n").unwrap();
        for (unit, asked) in [("inactive", false), ("failed", false), ("active", true), ("activating", true), ("", true)] {
            std::fs::write(format!("{bin}/systemctl"), format!("#!/bin/sh\n[ \"$1\" = is-active ] && echo {unit}\nexit 0\n")).unwrap();
            std::process::Command::new("chmod").args(["+x", &format!("{bin}/firewall-cmd"), &format!("{bin}/systemctl")]).status().unwrap();
            let _ = std::fs::remove_file(format!("{bin}/asked"));
            let out = sh(&status_script(&b.paths));
            assert_eq!(std::path::Path::new(&format!("{bin}/asked")).exists(), asked, "{unit}: {out}");
            let state = if asked { "ESS_FWD_STATE=running" } else { "ESS_FWD_STATE=not running" };
            assert!(out.lines().any(|l| l == state) && out.lines().any(|l| l == "ESS_FWD_END"), "{unit}: {out}");
        }
    }

    // the script runs on Linux servers only; a Windows git-bash cannot take a drive path (`D:\...`) in PATH, so stub commands are not found there
    #[cfg(unix)]
    #[test]
    fn the_ssh_port_is_found_from_the_listening_sockets_when_sshd_t_fails() {
        // a sandbox or container where `sshd -T` cannot run (no host keys yet, no /run/sshd) used to leave the port unknown,
        // and the firewall then refused to turn on
        let b = boxed(90);
        let bin = b.paths.bin_dir.clone();
        std::fs::write(format!("{bin}/sshd"), "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::write(format!("{bin}/ss"), "#!/bin/sh\necho 'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'\necho 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=7,fd=3))'\necho 'LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=8,fd=4))'\n").unwrap();
        for f in ["sshd", "ss"] {
            std::process::Command::new("chmod").args(["+x", &format!("{bin}/{f}")]).status().unwrap();
        }
        let paths = FwPaths { ssh_ports: String::new(), ..b.paths.clone() };
        let out = sh(&format!("{}\nssh_ports", paths.fill(PRELUDE)));
        assert_eq!(out.trim(), "2222", "{out}");
        let st = sh(&status_script(&paths));
        assert!(st.lines().any(|l| l == "ESS_SSHPORT=2222"), "{st}");
    }

    #[cfg(unix)]
    #[test]
    fn an_old_nft_that_names_ports_is_asked_for_numbers() {
        // nft 0.8 (RHEL 7, Ubuntu 18.04) prints `tcp dport ssh` unless it gets -nn
        let b = boxed(90);
        let nft = format!("{}/nft", b.paths.bin_dir);
        std::fs::write(&nft, "#!/bin/sh\ncase \"$*\" in *--help*) echo '  -n, --numeric When specified once, show addresses numerically'; exit 0;; esac\np=ssh; [ \"$1\" = -nn ] && p=22\nprintf 'table inet filter {\\n chain input {\\n  type filter hook input priority 0; policy accept;\\n  tcp dport %s accept # handle 2\\n }\\n}\\n' \"$p\"\n").unwrap();
        std::process::Command::new("chmod").args(["+x", &nft]).status().unwrap();
        let st = status(&b);
        assert!(rule_with(&st, "22/tcp", "ALLOW").is_some(), "{st:?}");
    }

    #[test]
    fn a_ufw_that_cannot_reach_netfilter_is_explained() {
        let r = refusal("ESS_ERR_CMD\nERROR: problem running\n").unwrap();
        assert!(r.contains("problem running") && r.contains("netfilter"), "{r}");
        assert!(!refusal("ESS_ERR_CMD\nERROR: Bad port\n").unwrap().contains("netfilter"));
        let m = refusal("ESS_ERR_CMD\nWarning: Extension conntrack revision 0 not supported, missing kernel module?\n").unwrap();
        assert!(m.contains("kernel-modules-extra"), "{m}");
    }

    fn status(b: &Sandbox) -> FirewallStatus {
        parse_status(&sh(&status_script(&b.paths)), Admin::Root)
    }

    /// Apply, then confirm (what `firewall_change` does when the new login works). Returns (apply output, confirm output).
    fn change(b: &Sandbox, backend: FwBackend, a: &FwAction) -> (String, String) {
        let applied = sh(&apply_payload(&b.paths, backend, a).unwrap());
        if !has(&applied, "ESS_APPLIED") {
            return (applied, String::new());
        }
        (applied, sh(&confirm_payload(&b.paths, backend, a)))
    }

    fn rule_with<'a>(st: &'a FirewallStatus, to: &str, action: &str) -> Option<&'a FwRule> {
        st.rules.iter().find(|r| r.to == to && r.action == action)
    }

    #[test]
    fn nftables_is_read_and_changed_for_real_with_the_safety_net() {
        if netns().is_none() {
            eprintln!("skipped: needs root, unshare(2) and nft/iptables");
            return;
        }
        // nft before 0.8 has no -c (check only): there the file is tried in an empty network, which needs `unshare`
        let keeps = sh("nft --help 2>&1").contains("check") || sh("command -v unshare").contains("unshare");
        let b = boxed(3);
        let etc = format!("{}/etc/nftables.conf", b.dir.path().display());
        std::fs::write(&etc, "#!/usr/sbin/nft -f\nflush ruleset\n").unwrap();
        sh("nft add table inet filter; nft 'add chain inet filter input { type filter hook input priority 0; policy accept; }'; nft add rule inet filter input tcp dport 22 accept");
        let st = status(&b);
        assert_eq!(st.backend, Some(FwBackend::Nftables), "{st:?}");
        assert!(!st.active && rule_with(&st, "22/tcp", "ALLOW").is_some());
        let allow = |p: &str, pr: &str, f: Option<&str>| FwAction::Allow { port: p.into(), proto: pr.into(), from: f.map(String::from) };

        // add rules: shown, kept for the next boot, not added twice
        for _ in 0..2 {
            let (a, c) = change(&b, FwBackend::Nftables, &allow("80", "tcp", None));
            assert!(has(&a, "ESS_APPLIED") && has(&c, "ESS_CONFIRMED"), "{a}{c}");
            assert!(c.contains(if keeps { "ESS_PERSISTED" } else { "ESS_NOT_PERSISTED" }), "{c}");
        }
        let (_, c) = change(&b, FwBackend::Nftables, &FwAction::Deny { port: "25".into(), proto: "tcp".into(), from: Some("203.0.113.9".into()) });
        assert!(has(&c, "ESS_CONFIRMED"), "{c}");
        let st = status(&b);
        assert_eq!(st.rules.iter().filter(|r| r.to == "80/tcp").count(), 1, "no duplicate");
        let deny = rule_with(&st, "25/tcp", "DENY").unwrap();
        assert_eq!(deny.from, "203.0.113.9");
        if keeps {
            let saved = std::fs::read_to_string(&etc).unwrap();
            assert!(saved.contains("tcp dport 80 accept") && saved.contains("flush ruleset"), "{saved}");
            assert!(std::path::Path::new(&format!("{etc}.ess-bak")).exists(), "the original file is kept");
        }

        // a stale delete is refused, a right one removes the rule
        let wrong = FwAction::Delete { items: vec![FwDeleteItem { id: deny.id.clone(), expect: "tcp dport 9999 accept".into() }] };
        let (a, _) = change(&b, FwBackend::Nftables, &wrong);
        assert!(has(&a, "ESS_ERR_CHANGED"), "{a}");
        // (undoing a refused change puts the table back, which numbers the rules anew: read again)
        let deny = rule_with(&status(&b), "25/tcp", "DENY").unwrap().clone();
        let right = FwAction::Delete { items: vec![FwDeleteItem { id: deny.id.clone(), expect: deny.text.clone() }] };
        let (a, c) = change(&b, FwBackend::Nftables, &right);
        assert!(has(&c, "ESS_CONFIRMED"), "{a}{c}");
        assert!(rule_with(&status(&b), "25/tcp", "DENY").is_none());

        // turn on: ssh and the basics first, then the policy
        let (_, c) = change(&b, FwBackend::Nftables, &FwAction::Enable);
        assert!(has(&c, "ESS_CONFIRMED"), "{c}");
        let st = status(&b);
        assert!(st.active && st.default_in.as_deref() == Some("drop"));
        assert!(st.rules.iter().any(|r| r.text.contains("ct state established")) && rule_with(&st, "22/tcp", "ALLOW").is_some());
        let n = st.rules.len();
        change(&b, FwBackend::Nftables, &FwAction::Enable);
        assert_eq!(status(&b).rules.len(), n, "turning it on twice adds nothing");
        let (_, c) = change(&b, FwBackend::Nftables, &FwAction::Disable);
        assert!(has(&c, "ESS_CONFIRMED"));
        assert!(!status(&b).active);

        // a command the server refuses undoes everything (an IPv6 source in an IPv4-only table)
        sh("nft flush ruleset; nft add table ip filter; nft 'add chain ip filter input { type filter hook input priority 0; policy accept; }'; nft add rule ip filter input tcp dport 22 accept");
        // iptables-nft 1.8.2 (Debian 10) makes its empty INPUT chain when it is first listed: list before comparing
        status(&b);
        // (only that table: putting it back moves it behind the tables iptables-nft made, which is no difference)
        let before = sh("nft list table ip filter");
        let (a, _) = change(&b, FwBackend::Nftables, &allow("3306", "tcp", Some("2001:db8::/32")));
        assert!(has(&a, "ESS_ERR_CMD") && !has(&a, "ESS_APPLIED"), "{a}");
        assert_eq!(sh("nft list table ip filter"), before);

        // not confirmed: the server undoes it by itself, and a second change meanwhile is refused
        let a = sh(&apply_payload(&b.paths, FwBackend::Nftables, &allow("8080", "tcp", None)).unwrap());
        assert!(has(&a, "ESS_APPLIED"));
        assert!(sh("nft -nn list ruleset").contains("8080"));
        let second = sh(&apply_payload(&b.paths, FwBackend::Nftables, &allow("9090", "tcp", None)).unwrap());
        assert!(has(&second, "ESS_ERR_PENDING"), "{second}");
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert_eq!(sh("nft list table ip filter"), before, "undone by the server's own timer");

        // the first rule on a server with no nftables rules at all makes ESS's own table, and undoing removes it again
        sh("nft flush ruleset; nft delete table ip filter");
        std::fs::remove_dir_all(format!("{}/b", b.dir.path().display())).ok();
        let a = sh(&apply_payload(&b.paths, FwBackend::Nftables, &allow("80", "tcp", None)).unwrap());
        assert!(has(&a, "ESS_APPLIED") && sh("nft list ruleset").contains("table inet ess_fw"), "{a}");
        let st = status(&b);
        assert_eq!(st.backend, Some(FwBackend::Nftables));
        assert!(rule_with(&st, "80/tcp", "ALLOW").is_some());
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert!(!sh("nft list ruleset").contains("ess_fw"));
    }

    #[test]
    fn iptables_is_read_and_changed_for_real_with_the_safety_net() {
        if netns().is_none() {
            eprintln!("skipped: needs root, unshare(2) and nft/iptables");
            return;
        }
        let b = boxed(3);
        let saved_file = format!("{}/etc/sysconfig/iptables", b.dir.path().display());
        std::fs::write(&saved_file, "").unwrap();
        sh("iptables -A INPUT -p tcp --dport 22 -j ACCEPT");
        let st = status(&b);
        assert_eq!(st.backend, Some(FwBackend::Iptables), "{st:?}");
        assert!(!st.active);
        let allow = |p: &str, pr: &str, f: Option<&str>| FwAction::Allow { port: p.into(), proto: pr.into(), from: f.map(String::from) };

        for _ in 0..2 {
            let (a, c) = change(&b, FwBackend::Iptables, &allow("80", "tcp", None));
            assert!(has(&a, "ESS_APPLIED") && has(&c, "ESS_CONFIRMED") && c.contains("ESS_PERSISTED"), "{a}{c}");
        }
        let (_, c) = change(&b, FwBackend::Iptables, &FwAction::Deny { port: "25".into(), proto: "tcp".into(), from: Some("203.0.113.9".into()) });
        assert!(has(&c, "ESS_CONFIRMED"), "{c}");
        let st = status(&b);
        assert_eq!(st.rules.iter().filter(|r| r.to == "80/tcp" && !r.v6).count(), 1, "no duplicate");
        assert_eq!(st.rules.iter().filter(|r| r.to == "80/tcp" && r.v6).count(), 1, "a rule without a source is for both families");
        let deny = rule_with(&st, "25/tcp", "DENY").unwrap().clone();
        assert!(!st.rules.iter().any(|r| r.to == "25/tcp" && r.v6), "a source of one family stays in that family");
        assert!(std::fs::read_to_string(&saved_file).unwrap().contains("--dport 80"), "saved for the next boot");

        let wrong = FwAction::Delete { items: vec![FwDeleteItem { id: deny.id.clone(), expect: "-p tcp -j DROP".into() }] };
        assert!(has(&change(&b, FwBackend::Iptables, &wrong).0, "ESS_ERR_CHANGED"));
        let (_, c) = change(&b, FwBackend::Iptables, &FwAction::Delete { items: vec![FwDeleteItem { id: deny.id.clone(), expect: deny.text.clone() }] });
        assert!(has(&c, "ESS_CONFIRMED"), "{c}");
        assert!(rule_with(&status(&b), "25/tcp", "DENY").is_none());
        // both copies of a rule go in one change, highest number first
        let st = status(&b);
        let twins: Vec<FwDeleteItem> = st.rules.iter().filter(|r| r.to == "80/tcp").map(|r| FwDeleteItem { id: r.id.clone(), expect: r.text.clone() }).collect();
        assert_eq!(twins.len(), 2);
        assert!(has(&change(&b, FwBackend::Iptables, &FwAction::Delete { items: twins }).1, "ESS_CONFIRMED"));
        assert!(rule_with(&status(&b), "80/tcp", "ALLOW").is_none() && rule_with(&status(&b), "22/tcp", "ALLOW").is_some());

        let (_, c) = change(&b, FwBackend::Iptables, &FwAction::Enable);
        assert!(has(&c, "ESS_CONFIRMED"), "{c}");
        let st = status(&b);
        assert!(st.active && st.default_in.as_deref() == Some("drop"));
        assert!(sh("ip6tables -S INPUT").contains("-P INPUT DROP"));
        assert!(st.rules.iter().any(|r| r.text.contains("RELATED,ESTABLISHED")) && st.rules.iter().any(|r| r.text.contains("-i lo")));
        let n = st.rules.len();
        change(&b, FwBackend::Iptables, &FwAction::Enable);
        assert_eq!(status(&b).rules.len(), n, "turning it on twice adds nothing");
        assert!(has(&change(&b, FwBackend::Iptables, &FwAction::Disable).1, "ESS_CONFIRMED"));
        assert!(!status(&b).active);

        // not confirmed: undone by the server's own timer, and the rest of the table is untouched
        let before = sh("iptables -S INPUT");
        let a = sh(&apply_payload(&b.paths, FwBackend::Iptables, &allow("8080", "tcp", None)).unwrap());
        assert!(has(&a, "ESS_APPLIED") && sh("iptables -S INPUT").contains("8080"));
        assert!(has(&sh(&apply_payload(&b.paths, FwBackend::Iptables, &allow("9090", "tcp", None)).unwrap()), "ESS_ERR_PENDING"));
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert_eq!(sh("iptables -S INPUT"), before);
        assert!(!sh("ip6tables -S INPUT").contains("8080"));
    }

    /// The listed rules as they would be sent after dragging: `order` names them by their position in the listing.
    fn reordered(st: &FirewallStatus, v6: bool, order: &[usize]) -> Vec<FwDeleteItem> {
        let of: Vec<&FwRule> = st.rules.iter().filter(|r| r.v6 == v6).collect();
        order.iter().map(|&i| FwDeleteItem { id: of[i].id.clone(), expect: of[i].text.clone() }).collect()
    }

    #[test]
    fn nftables_rules_are_put_in_a_new_order_for_real() {
        if netns().is_none() {
            eprintln!("skipped: needs root, unshare(2) and nft/iptables");
            return;
        }
        let b = boxed(3);
        // a rule without a verdict (only a counter) is not listed: it must stay where it is
        sh("nft add table ip filter; nft 'add chain ip filter input { type filter hook input priority 0; policy accept; }'; \
            nft add rule ip filter input tcp dport 22 accept; nft add rule ip filter input counter; \
            nft 'add rule ip filter input ip saddr 203.0.113.9 tcp dport { 80, 443 } counter drop'; \
            nft add rule ip filter input ct state established,related accept; nft 'add rule ip filter input tcp dport 80 accept'");
        let st = status(&b);
        assert_eq!(st.backend, Some(FwBackend::Nftables), "{st:?}");
        // (old nft lists a set's words in any order)
        let texts = |st: &FirewallStatus| st.rules.iter().map(|r| r.text.replace("{ 443, 80}", "{ 80, 443}")).collect::<Vec<_>>();
        let was = texts(&st);
        assert_eq!(was.len(), 4, "{was:?}");

        // the last rule (allow 80) goes above the block
        let want = vec![was[0].clone(), was[3].clone(), was[1].clone(), was[2].clone()];
        let act = FwAction::Reorder { v4: reordered(&st, false, &[0, 3, 1, 2]), v6: vec![] };
        let (a, c) = change(&b, FwBackend::Nftables, &act);
        assert!(has(&a, "ESS_APPLIED") && has(&c, "ESS_CONFIRMED"), "{a}{c}");
        let st = status(&b);
        assert_eq!(texts(&st), want);
        let listing = sh("nft list chain ip filter input");
        let lines: Vec<&str> = listing.lines().map(str::trim).filter(|l| l.ends_with("accept") || l.ends_with("drop") || l.starts_with("counter")).collect();
        assert!(lines.len() == 5 && lines[1].starts_with("counter"), "the unlisted rule kept its place: {listing}");

        // the same listing again is stale now (the handles moved): refused, nothing changes
        let (a, _) = change(&b, FwBackend::Nftables, &act);
        assert!(has(&a, "ESS_ERR_CHANGED"), "{a}");
        assert_eq!(texts(&status(&b)), want);

        // not confirmed: the server puts the old order back by itself
        let st = status(&b);
        let a = sh(&apply_payload(&b.paths, FwBackend::Nftables, &FwAction::Reorder { v4: reordered(&st, false, &[3, 2, 1, 0]), v6: vec![] }).unwrap());
        assert!(has(&a, "ESS_APPLIED"), "{a}");
        assert_eq!(texts(&status(&b)), want.iter().rev().cloned().collect::<Vec<_>>());
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert_eq!(texts(&status(&b)), want);
    }

    #[test]
    fn iptables_rules_are_put_in_a_new_order_for_real() {
        if netns().is_none() {
            eprintln!("skipped: needs root, unshare(2) and nft/iptables");
            return;
        }
        let b = boxed(3);
        let saved_file = format!("{}/etc/sysconfig/iptables", b.dir.path().display());
        std::fs::write(&saved_file, "").unwrap();
        // a chain of its own, a comment with spaces and a rule without a verdict (not listed: stays put)
        for f in ["iptables", "ip6tables"] {
            sh(&format!("{f} -N mine; {f} -A mine -j RETURN; {f} -A INPUT -p tcp --dport 22 -j ACCEPT; {f} -A INPUT -p udp --dport 9; \
                {f} -A INPUT -p tcp --dport 80 -m comment --comment 'web  site; \"old\"' -j DROP 2>/dev/null || {f} -A INPUT -p tcp --dport 80 -j DROP; \
                {f} -A INPUT -j mine; {f} -A INPUT -p tcp --dport 80 -j ACCEPT"));
        }
        let st = status(&b);
        assert_eq!(st.backend, Some(FwBackend::Iptables), "{st:?}");
        let input = |f: &str| sh(&format!("{f} -S INPUT"));
        let (was4, was6) = (input("iptables"), input("ip6tables"));
        let lines = |t: &str| t.lines().filter(|l| l.starts_with("-A ")).map(str::to_string).collect::<Vec<_>>();
        let permuted = |t: &str, order: [usize; 5]| order.iter().map(|&i| lines(t)[i].clone()).collect::<Vec<_>>();

        // IPv4 only: allow 80 above its block
        let act = FwAction::Reorder { v4: reordered(&st, false, &[0, 3, 1, 2]), v6: reordered(&st, true, &[0, 1, 2, 3]) };
        let (a, c) = change(&b, FwBackend::Iptables, &act);
        assert!(has(&a, "ESS_APPLIED") && has(&c, "ESS_CONFIRMED") && c.contains("ESS_PERSISTED"), "{a}{c}");
        assert_eq!(lines(&input("iptables")), permuted(&was4, [0, 1, 4, 2, 3]));
        assert_eq!(input("ip6tables"), was6);
        assert!(std::fs::read_to_string(&saved_file).unwrap().contains("-A mine -j RETURN"), "other chains are kept");

        // stale listing: refused
        assert!(has(&change(&b, FwBackend::Iptables, &act).0, "ESS_ERR_CHANGED"));

        // not confirmed: both families go back
        let st = status(&b);
        let now4 = input("iptables");
        let a = sh(&apply_payload(&b.paths, FwBackend::Iptables, &FwAction::Reorder { v4: reordered(&st, false, &[3, 2, 1, 0]), v6: reordered(&st, true, &[3, 2, 1, 0]) }).unwrap());
        assert!(has(&a, "ESS_APPLIED"), "{a}");
        assert_ne!(input("iptables"), now4);
        assert_ne!(input("ip6tables"), was6);
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert_eq!((input("iptables"), input("ip6tables")), (now4, was6));
    }

    #[test]
    fn rules_are_not_kept_for_the_next_boot_when_the_server_has_no_way_to() {
        if netns().is_none() {
            eprintln!("skipped: needs root, unshare(2) and nft/iptables");
            return;
        }
        let b = boxed(3);
        let (_, c) = change(&b, FwBackend::Iptables, &FwAction::Allow { port: "80".into(), proto: "tcp".into(), from: None });
        assert!(has(&c, "ESS_CONFIRMED") && has(&c, "ESS_NOT_PERSISTED"), "{c}");
        let (_, c) = change(&b, FwBackend::Nftables, &FwAction::Allow { port: "81".into(), proto: "tcp".into(), from: None });
        assert!(has(&c, "ESS_CONFIRMED") && has(&c, "ESS_NOT_PERSISTED"), "{c}");
    }

    #[test]
    fn actions_are_described_in_words() {
        assert_eq!(allow("443", "tcp", None).summary(), "허용 443/tcp (모든 곳)");
        assert_eq!(allow("53", "any", Some("10.0.0.0/8")).summary(), "허용 53 (10.0.0.0/8 에서)");
        assert_eq!(FwAction::Deny { port: "22".into(), proto: "tcp".into(), from: Some(" ".into()) }.summary(), "차단 22/tcp (모든 곳)");
        assert_eq!(FwAction::Enable.summary(), "방화벽 켜기");
        let del = FwAction::Delete { items: vec![FwDeleteItem { id: "3".into(), expect: "80/tcp (v6) ALLOW IN Anywhere (v6)".into() }, FwDeleteItem { id: "1".into(), expect: "80/tcp   ALLOW IN Anywhere".into() }, FwDeleteItem { id: "port:81/tcp".into(), expect: String::new() }] };
        assert_eq!(del.summary(), "규칙 삭제: 80/tcp ALLOW IN Anywhere / port:81/tcp", "{}", del.summary());
    }

    #[test]
    fn the_apply_script_arms_the_timer_and_the_confirm_keeps_firewalld_changes() {
        let p = FwPaths::default();
        let s = apply_payload(&p, FwBackend::Ufw, &allow("80", "tcp", None)).unwrap();
        assert!(s.contains("sh \"$B/rollback.sh\" delayed"), "{s}");
        assert!(s.find("ufw_first 0 allow 80/tcp 2>&1").unwrap() < s.find("> \"$B/pending\"").unwrap());
        assert!(s.contains("B='/var/lib/ess-fw'") && s.contains("DELAY='90'"));
        assert!(confirm_payload(&p, FwBackend::Firewalld, &allow("80", "tcp", None)).contains("--runtime-to-permanent"));
        assert!(!confirm_payload(&p, FwBackend::Firewalld, &FwAction::Disable).contains("--runtime-to-permanent"));
        assert!(!confirm_payload(&p, FwBackend::Ufw, &FwAction::Enable).contains("--runtime-to-permanent"));
        assert!(FwPaths { backup_dir: "/x'y".into(), ..FwPaths::default() }.check().is_err());
        assert!(FwPaths { ssh_ports: "22; id".into(), ..FwPaths::default() }.check().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_timer_left_from_an_earlier_change_does_not_undo_the_next_one() {
        let dir = std::env::temp_dir().join(format!("ess-fwtimer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = dir.display();
        for backend in [FwBackend::Ufw, FwBackend::Firewalld, FwBackend::Nftables, FwBackend::Iptables] {
            std::fs::write(dir.join("pending"), "new\n").unwrap();
            // (nothing to restore here: what matters is whether the script goes past the waiting part at all)
            let script = format!("B='{b}'; UFWDIR='{b}/none'; UFWRULES='{b}/none'; DELAY=0\n{}", rollback_body(backend));
            std::fs::write(dir.join("rollback.sh"), script).unwrap();
            let o = std::process::Command::new("/bin/sh").arg(dir.join("rollback.sh")).args(["delayed", "old"]).output().unwrap();
            assert!(!String::from_utf8_lossy(&o.stdout).contains("ESS_ROLLED_BACK") && dir.join("pending").exists(), "{backend:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run the "stale pending" fragment for real in a temp folder: a marker the timer left behind long ago is undone and
    /// removed; a fresh one still blocks.
    #[test]
    fn a_pending_change_whose_timer_died_is_undone_instead_of_blocking_everything() {
        let dir = std::env::temp_dir().join(format!("ess-fw-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = dir.display().to_string();
        std::fs::write(dir.join("rollback.sh"), format!("echo undone > '{b}/undone'\n")).unwrap();
        let run = || {
            let script = format!("B='{b}'; DELAY=90\n{STALE_PENDING}echo CLEAR\n");
            String::from_utf8(std::process::Command::new("sh").arg("-c").arg(script).output().unwrap().stdout).unwrap()
        };
        // fresh marker: the normal "a change is waiting for its confirmation" refusal, nothing undone
        std::fs::write(dir.join("pending"), "").unwrap();
        assert!(run().contains("ESS_ERR_PENDING"));
        assert!(!dir.join("undone").exists());
        // old marker (timer long dead): undone, marker gone, the new change may go on
        // (set from Rust: busybox's touch has no relative dates)
        std::fs::File::options().write(true).open(dir.join("pending")).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(600)).unwrap();
        let out = run();
        assert!(out.contains("CLEAR") && !out.contains("ESS_ERR_PENDING"), "{out}");
        assert!(dir.join("undone").exists() && !dir.join("pending").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
