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
}

/// One rule as the user reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FwRule {
    /// What to give back to delete it (ufw: the rule number; firewalld: `port:80/tcp`, `service:ssh`
    /// or `rich:<text>`).
    pub id: String,
    /// What it applies to, e.g. `22/tcp`, `80`, `ssh`.
    pub to: String,
    /// `ALLOW`, `DENY` or `REJECT` (plus `IN`/`OUT` for ufw).
    pub action: String,
    /// `Anywhere` or the allowed/blocked source.
    pub from: String,
    /// IPv6 twin of a ufw rule (the same rule is listed once for each family).
    pub v6: bool,
    /// ufw: the rule's text as listed (spaces squeezed): give it back to delete, so a rule whose
    /// number changed in the meantime is never deleted by mistake. firewalld: empty.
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
    /// The one we can manage (`None`: none of the two is installed).
    pub backend: Option<FwBackend>,
    pub active: bool,
    /// What happens to incoming traffic nothing allows (`deny`, `allow`, `drop`, …).
    pub default_in: Option<String>,
    /// The ports sshd listens on (so the page can warn before they are closed).
    pub ssh_ports: Vec<u16>,
    pub rules: Vec<FwRule>,
    pub note: Option<String>,
    /// nftables / iptables as the server prints them: shown read-only when neither ufw nor firewalld is there.
    pub raw: Option<String>,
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
    /// ufw only: put the rules in a new order (the first rule that matches wins, so the order is the
    /// priority). `v4` / `v6` list every rule of that family — its number and text as shown — in the
    /// order wanted. The whole listing must be given, so a list that changed meanwhile is refused.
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
}

impl Default for FwPaths {
    fn default() -> Self {
        Self { backup_dir: "/var/lib/ess-fw".into(), ufw_dir: "/etc/ufw".into(), bin_dir: String::new(), ssh_ports: String::new(), restore_after_secs: 90 }
    }
}

impl FwPaths {
    fn check(&self) -> Result<()> {
        let bad = |s: &str| s.chars().any(|c| matches!(c, '\'' | '\n' | '\r' | '\0' | '`' | '$' | '\\' | '"' | ';' | '&' | '|'));
        if [&self.backup_dir, &self.ufw_dir, &self.bin_dir].into_iter().any(|s| bad(s)) || self.ssh_ports.chars().any(|c| !(c.is_ascii_digit() || c == ' ')) {
            return Err(Error::Invalid("unsafe character in a path".into()));
        }
        Ok(())
    }

    fn fill(&self, text: &str) -> String {
        let bin = if self.bin_dir.is_empty() { String::new() } else { format!("{}:", self.bin_dir) };
        text.replace("@BIN@", &bin)
            .replace("@BACKUP@", &self.backup_dir)
            .replace("@UFWDIR@", &self.ufw_dir)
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

fn squeeze(t: &str) -> String {
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---- reading --------------------------------------------------------------------------------------

fn status_script(paths: &FwPaths) -> String {
    paths.fill(
        r#"LC_ALL=C; export LC_ALL
PATH="@BIN@$PATH:/usr/sbin:/sbin:/usr/local/sbin"; export PATH
for t in ufw firewall-cmd nft iptables; do command -v $t >/dev/null 2>&1 && echo "ESS_TOOL=$t"; done
if [ -n '@SSHPORTS@' ]; then for p in @SSHPORTS@; do echo "ESS_SSHPORT=$p"; done
elif command -v sshd >/dev/null 2>&1; then sshd -T 2>/dev/null | awk '$1=="port"{print "ESS_SSHPORT=" $2}'; fi
if command -v ufw >/dev/null 2>&1; then
  echo ESS_UFW_BEGIN; ufw status numbered 2>&1; echo ESS_UFW_END
  echo ESS_UFWV_BEGIN; ufw status verbose 2>&1; echo ESS_UFWV_END
fi
if command -v nft >/dev/null 2>&1; then echo ESS_NFT_BEGIN; nft list ruleset 2>&1 | head -n 400; echo ESS_NFT_END; fi
if command -v iptables >/dev/null 2>&1; then
  echo ESS_IPT_BEGIN; iptables -S 2>&1 | head -n 300
  if command -v ip6tables >/dev/null 2>&1; then echo '# ip6tables'; ip6tables -S 2>&1 | head -n 200; fi
  echo ESS_IPT_END
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  echo "ESS_FWD_STATE=$(firewall-cmd --state 2>&1 | head -n 1)"
  echo ESS_FWD_SERVICES; firewall-cmd --list-services 2>&1
  echo ESS_FWD_PORTS; firewall-cmd --list-ports 2>&1
  echo ESS_FWD_RICH; firewall-cmd --list-rich-rules 2>&1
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
    let mut st = FirewallStatus { admin, tools: vec![], backend: None, active: false, default_in: None, ssh_ports: vec![], rules: vec![], note: None, raw: None };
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
    // ufw wins unless it is off while firewalld is the one running.
    st.backend = if has("ufw") && (ufw_active || !fwd_running) {
        Some(FwBackend::Ufw)
    } else if has("firewall-cmd") {
        Some(FwBackend::Firewalld)
    } else {
        None
    };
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
        None => {}
    }
    if st.backend.is_none() {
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
        if !raw.is_empty() {
            // What incoming traffic meets when no rule matches, read from the same text.
            let policy = ipt.iter().find_map(|l| l.trim().strip_prefix("-P INPUT ")).map(|p| p.trim().to_ascii_lowercase()).or_else(|| {
                nft.iter().find(|l| l.contains("hook input")).and_then(|l| l.split("policy ").nth(1)).map(|p| p.trim_end_matches(';').trim().to_ascii_lowercase())
            });
            st.active = policy.as_deref().is_some_and(|p| matches!(p, "drop" | "reject")) || ipt.iter().any(|l| l.trim_start().starts_with("-A ")) || nft.iter().any(|l| {
                let l = l.trim();
                l.ends_with(" accept") || l.ends_with(" drop") || l.ends_with(" reject")
            });
            st.default_in = policy;
            st.raw = Some(raw);
        }
        st.note = Some(if has("nft") || has("iptables") {
            "이 서버에는 ufw·firewalld 가 없고 nftables/iptables 만 있습니다. 규칙은 아래에 서버가 출력한 그대로 읽기 전용으로 보여 줍니다(아직 여기서 바꾸지는 못합니다). 간편하게 쓰려면 ufw 를 설치하세요.".into()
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
            FirewallStatus { admin: a, tools: vec![], backend: None, active: false, default_in: None, ssh_ports: vec![], rules: vec![], note, raw: None }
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

const PRELUDE: &str = r#"LC_ALL=C; export LC_ALL
PATH="@BIN@$PATH:/usr/sbin:/sbin:/usr/local/sbin"; export PATH
B='@BACKUP@'; UFWDIR='@UFWDIR@'; DELAY='@DELAY@'; SSHPORTS='@SSHPORTS@'
ssh_ports() { if [ -n "$SSHPORTS" ]; then echo $SSHPORTS; elif command -v sshd >/dev/null 2>&1; then sshd -T 2>/dev/null | awk '$1=="port"{print $2}'; fi; }
"#;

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
                    let verb = if allow { "allow" } else { "deny" };
                    let range = match hi { Some(h) => format!("{lo}:{h}"), None => lo.to_string() };
                    v.push(run(match (&src, proto) {
                        (None, "any") => format!("ufw {verb} {range}"),
                        (None, p) => format!("ufw {verb} {range}/{p}"),
                        (Some((s, _)), "any") => format!("ufw {verb} from {s} to any port {range}"),
                        (Some((s, _)), p) => format!("ufw {verb} proto {p} from {s} to any port {range}"),
                    }));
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
                r#"reorder() {
  [ -f "$1" ] || fail ESS_ERR_CHANGED
  awk -v ord="$2" -v want="$3" '
    BEGIN { n = split(ord, o, " ") }
    /^### tuple ###/ { k++; mode = 1 }
    /^### END RULES ###/ { mode = 2; ended = 1 }
    { if (mode == 0) head = head $0 "\n"; else if (mode == 1) blk[k] = blk[k] $0 "\n"; else tail = tail $0 "\n" }
    END {
      if (!ended || k != want + 0 || n != k) exit 3
      for (i = 1; i <= n; i++) { x = o[i] + 0; if (x < 1 || x > k || seen[x]++) exit 3 }
      printf "%s", head
      for (i = 1; i <= n; i++) printf "%s", blk[o[i] + 0]
      printf "%s", tail
    }' "$1" > "$B/new.rules" || fail ESS_ERR_CHANGED
  cat "$B/new.rules" > "$1" || fail ESS_ERR_CMD "could not write $1"
}"#
                .to_string(),
            );
            let list = |r: &[(u32, u32, String)]| r.iter().map(|x| x.1.to_string()).collect::<Vec<_>>().join(" ");
            if moved(&r4) {
                v.push(format!("reorder \"$UFWDIR/user.rules\" '{}' {a}", list(&r4)));
            }
            if moved(&r6) {
                v.push(format!("reorder \"$UFWDIR/user6.rules\" '{}' {b}", list(&r6)));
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
        (FwBackend::Ufw, FwAction::Enable) => {
            v.push("ports=$(ssh_ports); [ -n \"$ports\" ] || fail ESS_ERR_NOSSHPORT".into());
            v.push(format!("for p in $ports; do {}; done", run("ufw allow \"$p/tcp\"".into())));
            v.push(run("ufw --force enable".into()));
        }
        (FwBackend::Ufw, FwAction::Disable) => v.push(run("ufw --force disable".into())),
        (FwBackend::Firewalld, FwAction::Reorder { .. }) => {
            return Err(Error::Invalid("firewalld rules have no order".into()));
        }
        (FwBackend::Firewalld, FwAction::Enable) => {
            v.push("ports=$(ssh_ports); [ -n \"$ports\" ] || fail ESS_ERR_NOSSHPORT".into());
            v.push(run("systemctl enable --now firewalld".into()));
            v.push(format!("for p in $ports; do {}; done", run("firewall-cmd --add-port=\"$p/tcp\"".into())));
        }
        (FwBackend::Firewalld, FwAction::Disable) => v.push(run("systemctl disable --now firewalld".into())),
    }
    Ok(v)
}

fn rollback_body(backend: FwBackend) -> &'static str {
    match backend {
        FwBackend::Ufw => {
            r#"if [ "${1:-}" = delayed ]; then sleep "$DELAY"; [ -f "$B/pending" ] || exit 0; fi
if [ -d "$B/ufw" ]; then cp -a "$B/ufw/." "$UFWDIR/"; fi
if [ "$(cat "$B/was" 2>/dev/null)" = active ]; then ufw --force reload >/dev/null 2>&1; else ufw --force disable >/dev/null 2>&1; fi
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
        }
        // Runtime changes vanish on a reload; a service we started is stopped again.
        FwBackend::Firewalld => {
            r#"if [ "${1:-}" = delayed ]; then sleep "$DELAY"; [ -f "$B/pending" ] || exit 0; fi
case "$(cat "$B/was" 2>/dev/null)" in
  running) firewall-cmd --reload >/dev/null 2>&1 ;;
  *) systemctl disable --now firewalld >/dev/null 2>&1 ;;
esac
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
        }
    }
}

fn apply_payload(paths: &FwPaths, backend: FwBackend, action: &FwAction) -> Result<String> {
    let cmds = commands(backend, action)?.join("\n");
    // A disable/enable that was started stopped must also be undone when firewalld was off before.
    let snapshot = match backend {
        FwBackend::Ufw => {
            r#"command -v ufw >/dev/null 2>&1 || { echo ESS_ERR_NOTOOL; exit 0; }
was=inactive; ufw status 2>&1 | head -n 1 | grep -qi '^Status: active' && was=active
echo "$was" > "$B/was"
rm -rf "$B/ufw"; cp -a "$UFWDIR" "$B/ufw"
"#
        }
        FwBackend::Firewalld => {
            r#"command -v firewall-cmd >/dev/null 2>&1 || { echo ESS_ERR_NOTOOL; exit 0; }
was=stopped; [ "$(firewall-cmd --state 2>/dev/null)" = running ] && was=running
echo "$was" > "$B/was"
"#
        }
    };
    let body = format!(
        r#"{PRELUDE}{STALE_PENDING}mkdir -p "$B"; chmod 700 "$B"
{snapshot}{{
  printf "B='%s'\nUFWDIR='%s'\nDELAY='%s'\nPATH='%s'\n" "$B" "$UFWDIR" "$DELAY" "$PATH"
  cat <<'ESS_RB'
{rollback}ESS_RB
}} > "$B/rollback.sh"
chmod 700 "$B/rollback.sh"
fail() {{ sh "$B/rollback.sh" >/dev/null 2>&1; echo "$1"; [ -n "$2" ] && echo "$2"; exit 0; }}
{cmds}
touch "$B/pending"
if command -v setsid >/dev/null 2>&1; then SS=setsid; else SS=; fi
if command -v nohup >/dev/null 2>&1; then NH=nohup; else NH=; fi
$NH $SS sh "$B/rollback.sh" delayed </dev/null >/dev/null 2>&1 &
echo ESS_APPLIED
"#,
        rollback = rollback_body(backend)
    );
    Ok(paths.fill(&body))
}

fn confirm_payload(paths: &FwPaths, backend: FwBackend, action: &FwAction) -> String {
    // firewalld changes were made to the running state only: keep them for good now.
    let keep = match (backend, action) {
        (FwBackend::Firewalld, FwAction::Disable) => "",
        (FwBackend::Firewalld, _) => "firewall-cmd --runtime-to-permanent >/dev/null 2>&1\n",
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
    if has(out, "ESS_ERR_NOTOOL") {
        return Some("이 서버에는 그 방화벽 프로그램이 없습니다.".into());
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
        return Some(format!("서버가 명령을 받아들이지 않아 원래대로 되돌렸습니다: {}", after(out, "ESS_ERR_CMD")));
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
    let out = match run_root(&a, &apply, sudo_password, limit).await {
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
                Ok(RootRun::Output(o)) if has(&o, "ESS_CONFIRMED") => report(ChangeOutcome::Applied, "새로 접속해서 확인했고, 변경을 확정했습니다."),
                Ok(RootRun::Output(o)) if has(&o, "ESS_ERR_ROLLED_BACK") => report(ChangeOutcome::RolledBack, "확인이 너무 오래 걸려 서버가 스스로 원래 설정으로 되돌렸습니다. 다시 시도하세요."),
                _ => report(
                    ChangeOutcome::AutoRestorePending,
                    format!("변경은 적용됐지만 확정하지 못했습니다. 약 {}초 뒤 서버가 스스로 원래 설정으로 되돌립니다. 다시 시도하세요.", paths.restore_after_secs),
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
        assert!(c(FwBackend::Ufw, &allow("80", "tcp", None)).contains("ufw allow 80/tcp 2>&1"));
        assert!(c(FwBackend::Ufw, &allow("80", "any", None)).contains("ufw allow 80 2>&1"));
        assert!(c(FwBackend::Ufw, &allow("22", "tcp", Some("10.0.0.0/8"))).contains("ufw allow proto tcp from 10.0.0.0/8 to any port 22"));
        assert!(c(FwBackend::Ufw, &FwAction::Deny { port: "6000-6007".into(), proto: "udp".into(), from: None }).contains("ufw deny 6000:6007/udp"));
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
        assert!(c(FwBackend::Firewalld, &FwAction::Enable).contains("systemctl enable --now firewalld"));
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
        assert!(s.contains("reorder \"$UFWDIR/user.rules\" '3 1 2' 3"), "{s}");
        assert!(!s.contains("user6.rules"), "an unchanged family is left alone: {s}");
        assert!(s.contains("[ \"$c4\" = '3' ] && [ \"$c6\" = '2' ]"), "{s}");
        assert!(s.contains("[ \"$cur\" = '3306/tcp DENY IN 10.0.0.9' ] || fail ESS_ERR_CHANGED"), "{s}");
        assert!(s.contains("ufw --force reload"), "{s}");
        // IPv6 rows are positions inside user6.rules, not their shown numbers.
        let s = act(v4(&[a, b, c]), v4(&[b6, a6])).unwrap().join("\n");
        assert!(s.contains("reorder \"$UFWDIR/user6.rules\" '2 1' 2") && !s.contains("user.rules\" '"), "{s}");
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
    fn without_ufw_or_firewalld_there_is_only_a_note() {
        let st = parse_status("ESS_TOOL=iptables\nESS_TOOL=nft\n", Admin::Sudo);
        assert!(st.backend.is_none() && st.note.as_deref().unwrap().contains("nftables") && st.raw.is_none());
        let none = parse_status("", Admin::Sudo);
        assert!(none.note.as_deref().unwrap().contains("ufw 를 설치"));

    #[test]
    fn nftables_and_iptables_are_shown_as_the_server_prints_them() {
        let out = "ESS_TOOL=nft\nESS_TOOL=iptables\nESS_NFT_BEGIN\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\nESS_NFT_END\nESS_IPT_BEGIN\n-P INPUT ACCEPT\n-A INPUT -p tcp --dport 80 -j ACCEPT\n# ip6tables\n-P INPUT ACCEPT\nESS_IPT_END\n";
        let st = parse_status(out, Admin::Sudo);
        assert!(st.backend.is_none());
        let raw = st.raw.as_deref().unwrap();
        assert!(raw.contains("# nftables") && raw.contains("tcp dport 22 accept") && raw.contains("# iptables") && raw.contains("--dport 80"));
        assert!(st.active, "a dropping policy and rules mean it is in use");
        assert_eq!(st.default_in.as_deref(), Some("accept"), "iptables is read first");
        let empty = parse_status("ESS_TOOL=iptables\nESS_IPT_BEGIN\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\nESS_IPT_END\n", Admin::Sudo);
        assert!(!empty.active && empty.default_in.as_deref() == Some("accept"));
    }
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
        assert!(s.find("ufw allow 80/tcp").unwrap() < s.find("touch \"$B/pending\"").unwrap());
        assert!(s.contains("B='/var/lib/ess-fw'") && s.contains("DELAY='90'"));
        assert!(confirm_payload(&p, FwBackend::Firewalld, &allow("80", "tcp", None)).contains("--runtime-to-permanent"));
        assert!(!confirm_payload(&p, FwBackend::Firewalld, &FwAction::Disable).contains("--runtime-to-permanent"));
        assert!(!confirm_payload(&p, FwBackend::Ufw, &FwAction::Enable).contains("--runtime-to-permanent"));
        assert!(FwPaths { backup_dir: "/x'y".into(), ..FwPaths::default() }.check().is_err());
        assert!(FwPaths { ssh_ports: "22; id".into(), ..FwPaths::default() }.check().is_err());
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
        let old = std::process::Command::new("touch").args(["-d", "10 minutes ago"]).arg(dir.join("pending")).status().unwrap();
        assert!(old.success());
        let out = run();
        assert!(out.contains("CLEAR") && !out.contains("ESS_ERR_PENDING"), "{out}");
        assert!(dir.join("undone").exists() && !dir.join("pending").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
