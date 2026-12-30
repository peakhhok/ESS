//! Services the official guide says to switch off when they are not needed (Telnet, FTP, rsh, TFTP, NFS, SNMP …).
//! Only this fixed list is ever shown, stopped or removed: nothing is guessed from how much a service is used.
//! Mail and DNS are left out on purpose: they are usually what the server is for.
//!
//! Reading needs no administrator rights. Switching off stops the units and keeps them from starting at boot.
//! Removing uses the package manager's own "exactly these" form (`dpkg --remove`, `rpm -e`, `apk del`,
//! `pacman -R`), which refuses when something else needs a package instead of taking that along.

use crate::ops::{exec, marker_last, no_admin, tail, OpResult, Ran};
use crate::sshd::Admin;
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::time::Duration;

struct Entry {
    id: &'static str,
    label: &'static str,
    /// The guide's item number.
    item: &'static str,
    /// Often in real use (file sharing, monitoring, login): look before switching it off.
    check_use: bool,
    procs: &'static [&'static str],
    tcp: &'static [u16],
    udp: &'static [u16],
    inetd: &'static [&'static str],
    /// systemd units, sockets first so that stopping one does not get it started again.
    units: &'static [&'static str],
    openrc: &'static [&'static str],
    /// Server packages only: removing one must not take a client program with it.
    deb: &'static [&'static str],
    rpm: &'static [&'static str],
    apk: &'static [&'static str],
    pacman: &'static [&'static str],
}

const NONE: Entry = Entry { id: "", label: "", item: "", check_use: false, procs: &[], tcp: &[], udp: &[], inetd: &[], units: &[], openrc: &[], deb: &[], rpm: &[], apk: &[], pacman: &[] };

const CATALOG: &[Entry] = &[
    Entry { id: "telnet", label: "Telnet", item: "U-52", procs: &["telnetd", "in.telnetd"], tcp: &[23], inetd: &["telnet"], units: &["telnet.socket", "telnetd.socket", "telnet.service", "telnetd.service", "inetutils-telnetd.service"], openrc: &["telnetd"], deb: &["telnetd", "inetutils-telnetd", "telnetd-ssl"], rpm: &["telnet-server"], ..NONE },
    Entry { id: "ftp", label: "FTP", item: "U-54", check_use: true, procs: &["vsftpd", "proftpd", "pure-ftpd"], tcp: &[21], inetd: &["ftp"], units: &["vsftpd.socket", "vsftpd.service", "proftpd.service", "pure-ftpd.service", "ftpd.service"], openrc: &["vsftpd", "proftpd", "pure-ftpd"], deb: &["vsftpd", "proftpd-basic", "proftpd-core", "proftpd", "pure-ftpd"], rpm: &["vsftpd", "proftpd", "pure-ftpd"], apk: &["vsftpd", "proftpd", "pure-ftpd"], pacman: &["vsftpd", "pure-ftpd"], ..NONE },
    // udp/514 is syslog: rsh is TCP only
    Entry { id: "rsh", label: "rsh · rlogin · rexec", item: "U-36", procs: &["rshd", "rlogind", "rexecd", "in.rshd", "in.rlogind", "in.rexecd", "mrshd", "mrlogind"], tcp: &[512, 513, 514], inetd: &["shell", "login", "exec"], units: &["rsh.socket", "rlogin.socket", "rexec.socket", "mrshd.socket", "mrlogind.socket"], deb: &["rsh-server", "rsh-redone-server"], rpm: &["rsh-server", "mrsh-server", "mrsh-rsh-server-compat"], ..NONE },
    Entry { id: "tftp", label: "TFTP · talk", item: "U-44", check_use: true, procs: &["tftpd", "in.tftpd", "atftpd", "talkd", "in.talkd", "ntalkd", "in.ntalkd"], udp: &[69, 517, 518], inetd: &["tftp", "talk", "ntalk"], units: &["tftp.socket", "tftp.service", "tftpd.socket", "tftpd.service", "tftpd-hpa.service", "atftpd.socket", "atftpd.service", "talk.socket", "ntalk.socket"], openrc: &["in.tftpd", "atftpd"], deb: &["tftpd-hpa", "atftpd", "tftpd", "talkd", "inetutils-talkd"], rpm: &["tftp-server", "talk-server"], apk: &["tftp-hpa"], pacman: &["tftp-hpa"], ..NONE },
    Entry { id: "finger", label: "finger", item: "U-34", procs: &["fingerd", "in.fingerd", "cfingerd", "efingerd"], tcp: &[79], inetd: &["finger"], units: &["finger.socket", "cfingerd.service", "efingerd.service"], deb: &["fingerd", "efingerd", "cfingerd", "inetutils-fingerd"], rpm: &["finger-server"], ..NONE },
    Entry { id: "simple", label: "echo · discard · daytime · chargen", item: "U-38", tcp: &[7, 9, 13, 19], udp: &[7, 9, 13, 19], inetd: &["echo", "discard", "daytime", "chargen"], units: &["echo.socket", "discard.socket", "daytime.socket", "chargen.socket"], ..NONE },
    Entry { id: "automount", label: "automountd (autofs)", item: "U-41", check_use: true, procs: &["automount"], units: &["autofs.service"], openrc: &["autofs"], deb: &["autofs"], rpm: &["autofs"], apk: &["autofs"], pacman: &["autofs"], ..NONE },
    // nfs-utils (rpm, apk, pacman) is the client too: switched off, never removed there
    Entry { id: "nfs", label: "NFS 서버", item: "U-39", check_use: true, procs: &["nfsd", "rpc.mountd"], tcp: &[2049], units: &["nfs-server.service", "nfs-kernel-server.service", "nfsserver.service"], openrc: &["nfs"], deb: &["nfs-kernel-server"], rpm: &["nfs-kernel-server"], ..NONE },
    // rpcbind and rpc.statd belong to the NFS client and are not listed
    Entry { id: "rpc", label: "rusers · rwall · rstat", item: "U-42", procs: &["rusersd", "rpc.rusersd", "walld", "rpc.rwalld", "sprayd", "rpc.sprayd", "rstatd", "rpc.rstatd", "rexd", "rpc.rexd", "sadmind"], inetd: &["rstatd", "rusersd", "walld", "sprayd", "rexd"], units: &["rstatd.service", "rusersd.service", "rwalld.service"], deb: &["rstatd", "rusersd", "rwalld"], rpm: &["rusers-server", "rwall-server"], ..NONE },
    Entry { id: "nis", label: "NIS", item: "U-43", check_use: true, procs: &["ypserv", "ypbind", "ypxfrd", "rpc.yppasswdd", "yppasswdd", "rpc.ypxfrd"], units: &["ypserv.service", "ypbind.service", "ypxfrd.service", "yppasswdd.service", "nis.service"], openrc: &["ypserv", "ypbind"], deb: &["nis", "ypserv", "ypbind-mt"], rpm: &["ypserv", "ypbind"], ..NONE },
    // the Perl binding needs the daemon package (openSUSE installs it along): left out, rpm would refuse to remove
    Entry { id: "snmp", label: "SNMP", item: "U-59", check_use: true, procs: &["snmpd"], udp: &[161], units: &["snmpd.service"], openrc: &["snmpd"], deb: &["snmpd"], rpm: &["net-snmp", "perl-SNMP", "net-snmp-perl"], apk: &["net-snmp"], pacman: &["net-snmp"], ..NONE },
];

fn entry(id: &str) -> Result<&'static Entry> {
    CATALOG.iter().find(|e| e.id == id).ok_or_else(|| Error::Invalid("unknown service".into()))
}

fn words(entries: &[&'static Entry], f: fn(&Entry) -> &'static [&'static str]) -> String {
    let mut v: Vec<&str> = entries.iter().flat_map(|e| f(e).iter().copied()).collect();
    v.sort_unstable();
    v.dedup();
    v.join(" ")
}

/// Which package manager, as `$PM`, and `installed <name>` printing "name source" for an installed package.
const PM_SH: &str = r#"PM=
if command -v apk >/dev/null 2>&1; then PM=apk
elif command -v rpm >/dev/null 2>&1 && rpm -q rpm >/dev/null 2>&1; then PM=rpm
elif command -v dpkg-query >/dev/null 2>&1; then PM=dpkg
elif command -v pacman >/dev/null 2>&1; then PM=pacman
fi
installed() {
  case $PM in
    apk) apk info -e "$1" >/dev/null 2>&1 && echo "$1 $1" ;;
    rpm) _s=$(rpm -q --qf '%{SOURCERPM}\n' "$1" 2>/dev/null) && echo "$1 $(printf '%s\n' "$_s" | head -n 1)" ;;
    # ${Status}: dpkg 1.17.5 (Ubuntu 14.04) has no ${db:Status-Status}
    dpkg) _s=$(dpkg-query -W -f='${Status}|${source:Package}\n' "$1" 2>/dev/null) && case "$_s" in *" installed|"*) _s=${_s#* installed|}; echo "$1 $_s" | head -n 1 ;; esac ;;
    pacman) pacman -Qq "$1" >/dev/null 2>&1 && echo "$1 $1" ;;
  esac
}
"#;

fn read_script(entries: &[&'static Entry]) -> String {
    let tcp: Vec<String> = entries.iter().flat_map(|e| e.tcp.iter()).map(|p| format!("{p:04X}")).collect();
    let pk = |f: fn(&Entry) -> &'static [&'static str]| words(entries, f);
    format!(
        r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
san() {{ sed 's/^ESS_/ESS-/' | cut -c1-300 | head -n 4000; }}
INIT=
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then INIT=systemd
elif command -v rc-service >/dev/null 2>&1; then INIT=openrc
fi
echo "ESS_INIT=$INIT"
echo ESS_PROCS
cat /proc/[0-9]*/comm 2>/dev/null | sort -u | san
echo ESS_LISTEN
for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
  [ -r "$f" ] || continue
  case "$f" in */tcp*) p=tcp; w=0A ;; *) p=udp; w=07 ;; esac
  grep " $w " "$f" 2>/dev/null | while read -r sl loc rem st rest; do
    [ "$st" = "$w" ] || continue
    case "${{loc%:*}}" in ??????7F|0000000000000000FFFF0000??????7F|00000000000000000000000001000000) continue ;; esac
    echo "$p/$((0x${{loc##*:}}))"
  done
done | sort -u
echo ESS_CONN
cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -E '^ *[0-9]+: [0-9A-F]+:({tcp}) [0-9A-F]+:[0-9A-F]+ 01 ' | head -n 2000 | while read -r sl loc rest; do
  echo "$((0x${{loc##*:}}))"
done
echo ESS_UNITS
if [ "$INIT" = systemd ]; then
  for u in {units}; do
    case "$(systemctl show -p LoadState "$u" 2>/dev/null)" in *=loaded|*=masked) ;; *) continue ;; esac
    a=$(systemctl is-active "$u" 2>/dev/null)
    n=$(systemctl show -p Id "$u" 2>/dev/null); n=${{n#Id=}}
    e=$(systemctl is-enabled "$u" 2>/dev/null) && [ -z "$e" ] && e=enabled
    echo "$u|$a|$(printf '%s\n' "$e" | tail -n 1)|$n"
  done
elif [ "$INIT" = openrc ]; then
  for u in {openrc}; do
    [ -x "/etc/init.d/$u" ] || continue
    a=inactive; rc-service "$u" status >/dev/null 2>&1 && a=active
    e=disabled; rc-update show 2>/dev/null | grep -qE "^[[:space:]]*$u[[:space:]]*\|[[:space:]]*[a-z]" && e=enabled
    echo "$u|$a|$e|$u"
  done
fi
{PM_SH}echo "ESS_PM=$PM"
echo ESS_PKGS
case $PM in apk) L="{apk}" ;; rpm) L="{rpm}" ;; dpkg) L="{deb}" ;; pacman) L="{pacman}" ;; *) L= ;; esac
for x in $L; do installed "$x"; done
echo ESS_INETD
case " $(cat /proc/[0-9]*/comm 2>/dev/null | sort -u | tr '\n' ' ') " in
  *" inetd "*|*" xinetd "*|*" openbsd-inetd "*|*" inetutils-inetd "*)
    for n in {inetd}; do
      grep -E "^[[:space:]]*$n(/[0-9-]+)?[[:space:]]" /etc/inetd.conf 2>/dev/null | head -n 3 | sed "s|^|$n\|/etc/inetd.conf: |"
      for f in /etc/xinetd.d/*; do
        [ -f "$f" ] || continue
        grep -qE "^[[:space:]]*service[[:space:]]+$n([[:space:]{{]|$)" "$f" 2>/dev/null || continue
        grep -qE '^[[:space:]]*disable[[:space:]]*=[[:space:]]*yes' "$f" 2>/dev/null || echo "$n|$f: service $n"
      done
    done | san ;;
esac
echo ESS_END
"#,
        tcp = tcp.join("|"),
        units = pk(|e| e.units),
        openrc = pk(|e| e.openrc),
        apk = pk(|e| e.apk),
        rpm = pk(|e| e.rpm),
        deb = pk(|e| e.deb),
        pacman = pk(|e| e.pacman),
        inetd = pk(|e| e.inetd),
    )
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RiskyUnit {
    pub name: String,
    pub active: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RiskyService {
    pub id: String,
    pub label: String,
    pub item: String,
    pub check_use: bool,
    pub processes: Vec<String>,
    /// "tcp/23"
    pub ports: Vec<String>,
    /// Established TCP connections to its ports right now.
    pub connections: u32,
    pub units: Vec<RiskyUnit>,
    /// Installed server packages that "삭제" would remove.
    pub packages: Vec<String>,
    /// Their source packages (what the vulnerability lookup groups by).
    pub sources: Vec<String>,
    /// Lines of inetd / xinetd settings that would start it.
    pub inetd: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct RiskyReport {
    /// `systemd`, `openrc`, or empty (ESS cannot switch services off there).
    pub init: String,
    pub services: Vec<RiskyService>,
}

fn section<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let mut it = out.lines().skip_while(|l| l.trim_end() != name);
    it.next();
    it.take_while(|l| !l.starts_with("ESS_")).map(str::trim_end).collect()
}

/// "vsftpd-3.0.5-5.el9.src.rpm" -> "vsftpd"; a deb source name is already plain.
fn source_name(s: &str) -> String {
    match s.strip_suffix(".src.rpm") {
        Some(n) => n.rsplitn(3, '-').last().unwrap_or(n).to_string(),
        None => s.to_string(),
    }
}

fn parse(out: &str, entries: &[&'static Entry]) -> Result<RiskyReport> {
    if !out.lines().any(|l| l.trim_end() == "ESS_END") {
        return Err(Error::Invalid("서비스 목록을 끝까지 읽지 못했습니다. 다시 시도하세요.".into()));
    }
    let procs = section(out, "ESS_PROCS");
    let listen = section(out, "ESS_LISTEN");
    let conns = section(out, "ESS_CONN");
    let units: Vec<Vec<&str>> = section(out, "ESS_UNITS").iter().map(|l| l.split('|').collect()).filter(|v: &Vec<&str>| v.len() == 4).collect();
    let pkgs: Vec<(&str, &str)> = section(out, "ESS_PKGS").iter().filter_map(|l| l.split_once(' ')).collect();
    let inetd: Vec<(&str, &str)> = section(out, "ESS_INETD").iter().filter_map(|l| l.split_once('|')).collect();
    let mut services = Vec::new();
    for e in entries {
        let mut seen: Vec<&str> = Vec::new();
        let mut own_units = Vec::new();
        // in the order of the catalog, an alias only once
        for name in e.units.iter().chain(e.openrc) {
            let Some(u) = units.iter().find(|u| u[0] == *name) else { continue };
            let real = if u[3].is_empty() { u[0] } else { u[3] };
            if seen.contains(&real) {
                continue;
            }
            seen.push(real);
            own_units.push(RiskyUnit { name: u[0].to_string(), active: matches!(u[1], "active" | "activating" | "reloading"), enabled: matches!(u[2], "enabled" | "enabled-runtime") });
        }
        let mut packages = Vec::new();
        let mut sources = Vec::new();
        for (p, s) in &pkgs {
            if e.deb.iter().chain(e.rpm).chain(e.apk).chain(e.pacman).any(|x| x == p) && !packages.iter().any(|x| x == p) {
                packages.push(p.to_string());
                sources.push(source_name(s));
            }
        }
        sources.sort();
        sources.dedup();
        // mrsh is rsh signed with MUNGE, used to start jobs across computing clusters: look before switching it off
        let cluster_rsh = e.id == "rsh" && packages.iter().map(|p| p.as_str()).chain(procs.iter().copied()).chain(own_units.iter().map(|u| u.name.as_str())).any(|n| n.starts_with("mrsh") || n.starts_with("mrlogin"));
        let svc = RiskyService {
            id: e.id.to_string(),
            label: e.label.to_string(),
            item: e.item.to_string(),
            check_use: e.check_use || cluster_rsh,
            processes: e.procs.iter().filter(|p| procs.contains(p)).map(|p| p.to_string()).collect(),
            ports: e.tcp.iter().map(|p| format!("tcp/{p}")).chain(e.udp.iter().map(|p| format!("udp/{p}"))).filter(|p| listen.contains(&p.as_str())).collect(),
            connections: conns.iter().filter(|c| c.parse::<u16>().is_ok_and(|c| e.tcp.contains(&c))).count() as u32,
            units: own_units,
            packages,
            sources,
            inetd: inetd.iter().filter(|(n, _)| e.inetd.contains(n)).map(|(_, l)| l.chars().take(200).collect()).collect(),
        };
        if is_on(&svc) || !svc.packages.is_empty() {
            services.push(svc);
        }
    }
    let init = marker_last(out, "ESS_INIT").unwrap_or_default();
    Ok(RiskyReport { init, services })
}

/// Running, listening, or set to start.
fn is_on(s: &RiskyService) -> bool {
    !s.processes.is_empty() || !s.ports.is_empty() || !s.inetd.is_empty() || s.units.iter().any(|u| u.active || u.enabled)
}

/// Which of the listed services this server has (read-only, as the login user).
pub async fn risky_services(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<RiskyReport> {
    let all: Vec<&'static Entry> = CATALOG.iter().collect();
    match exec(server, key, via, None, false, &read_script(&all), Duration::from_secs(90).max(timeouts.command), timeouts).await? {
        Ran::Out(o) => parse(&o, &all),
        Ran::NoAdmin(_) => Err(Error::Invalid("unexpected admin request".into())),
    }
}

fn off_script(e: &'static Entry) -> String {
    format!(
        r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
trap '' HUP PIPE
echo ESS_BEGIN
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  for u in {units}; do
    case "$(systemctl show -p LoadState "$u" 2>/dev/null)" in *=loaded) ;; *) continue ;; esac
    systemctl stop "$u" 2>&1
    case "$(systemctl is-enabled "$u" 2>/dev/null)" in static|indirect|alias|masked) ;; *) systemctl disable "$u" 2>&1 ;; esac
  done
elif command -v rc-service >/dev/null 2>&1; then
  for u in {openrc}; do
    [ -x "/etc/init.d/$u" ] || continue
    rc-service "$u" stop 2>&1
    for l in sysinit boot default; do rc-update del "$u" "$l" >/dev/null 2>&1; done
  done
fi
sleep 1
echo
echo ESS_AFTER
"#,
        units = e.units.join(" "),
        openrc = e.openrc.join(" "),
    )
}

fn off_result(label: &str, after: Option<&RiskyService>) -> (bool, String) {
    let Some(s) = after.filter(|s| is_on(s)) else { return (true, format!("{label}: 껐습니다.")) };
    if !s.inetd.is_empty() {
        return (false, format!("{label}: inetd 설정에 남아 있습니다({}). 그 줄을 주석 처리(xinetd 는 disable = yes)한 뒤 inetd 를 다시 시작하세요.", s.inetd.join(", ")));
    }
    let left: Vec<&str> = s.processes.iter().chain(&s.ports).map(String::as_str).chain(s.units.iter().filter(|u| u.active || u.enabled).map(|u| u.name.as_str())).collect();
    (false, format!("{label}: 아직 남아 있습니다({}). 서버에서 직접 확인하세요.", left.join(", ")))
}

/// Stop one listed service and keep it from starting at boot (administrator rights). Nothing is removed.
pub async fn risky_off(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, id: &str, timeouts: Timeouts) -> Result<OpResult> {
    let e = entry(id)?;
    let script = format!("{}{}", off_script(e), read_script(&[e]));
    Ok(match exec(server, key, via, sudo, true, &script, Duration::from_secs(180).max(timeouts.command), timeouts).await? {
        Ran::NoAdmin(a) => no_admin(a),
        Ran::Out(o) => {
            let (log, after) = o.split_once("\nESS_AFTER\n").unwrap_or((&o, ""));
            // the change has been made by now: a reading that fails is said, with what the service printed
            let (ok, detail) = match parse(after, &[e]) {
                Ok(report) => off_result(e.label, report.services.first()),
                Err(_) => (false, format!("{}: 끄는 명령은 실행했지만 결과를 확인하지 못했습니다. 새로 고침해 확인하세요.", e.label)),
            };
            OpResult { ok, admin: Admin::Sudo, output: tail(log, 20), detail, reboot_required: false }
        }
    })
}

fn remove_script(e: &'static Entry) -> String {
    format!(
        r#"export LC_ALL=C LANGUAGE=C DEBIAN_FRONTEND=noninteractive
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
trap '' HUP PIPE
{PM_SH}case $PM in apk) L="{apk}" ;; rpm) L="{rpm}" ;; dpkg) L="{deb}" ;; pacman) L="{pacman}" ;; *) L= ;; esac
P=
for x in $L; do [ -n "$(installed "$x")" ] && P="$P $x"; done
echo "ESS_WANT=$P"
[ -n "$P" ] || exit 0
echo ESS_BEGIN
case $PM in
  apk) apk del $P 2>&1 </dev/null ;;
  rpm) rpm -e $P 2>&1 </dev/null ;;
  dpkg) dpkg --remove $P 2>&1 </dev/null ;;
  pacman) pacman -R --noconfirm $P 2>&1 </dev/null ;;
esac
rc=$?
# rpm and pacman remove all or nothing: one package something else needs must not keep the others. Each alone,
# twice (one of them may need another); every try still refuses to take anything along.
for n in 1 2; do
  for x in $P; do
    [ -n "$(installed "$x")" ] || continue
    case $PM in rpm) rpm -e "$x" 2>&1 </dev/null ;; pacman) pacman -R --noconfirm "$x" 2>&1 </dev/null ;; esac
  done
done
echo
echo "ESS_RC=$rc"
LEFT=
for x in $P; do [ -n "$(installed "$x")" ] && LEFT="$LEFT $x"; done
echo "ESS_LEFT=$LEFT"
if [ -z "$LEFT" ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  for u in {units}; do systemctl stop "$u" >/dev/null 2>&1; done
  systemctl daemon-reload >/dev/null 2>&1
fi
echo ESS_DONE
"#,
        apk = e.apk.join(" "),
        rpm = e.rpm.join(" "),
        deb = e.deb.join(" "),
        pacman = e.pacman.join(" "),
        units = e.units.join(" "),
    )
}

fn remove_result(label: &str, out: &str) -> (bool, String) {
    let want = marker_last(out, "ESS_WANT").unwrap_or_default();
    if want.is_empty() {
        return (false, format!("{label}: 지울 서버 패키지가 없습니다."));
    }
    if !out.lines().any(|l| l.trim_end() == "ESS_DONE") {
        return (false, format!("{label}: 삭제가 끝났는지 확인하지 못했습니다. 다시 조회해 확인하세요."));
    }
    let left = marker_last(out, "ESS_LEFT").unwrap_or_default();
    let kept: Vec<&str> = left.split_whitespace().collect();
    let gone: Vec<&str> = want.split_whitespace().filter(|x| !kept.contains(x)).collect();
    if kept.is_empty() {
        (true, format!("{label}: 패키지를 지웠습니다({}). 설정 파일은 남겨 둡니다.", gone.join(", ")))
    } else if gone.is_empty() {
        (false, format!("{label}: 지우지 않았습니다. 다른 패키지가 필요로 하거나 패키지 관리자가 거절했습니다. 아래 기록을 확인하세요."))
    } else {
        (false, format!("{label}: {} 은(는) 지웠고, {} 은(는) 다른 패키지가 필요로 해 남겼습니다.", gone.join(", "), kept.join(", ")))
    }
}

/// Remove the server packages of one listed service (administrator rights). Only those packages go: when
/// something else depends on one, the package manager refuses and nothing is removed.
pub async fn risky_remove(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, id: &str, timeouts: Timeouts) -> Result<OpResult> {
    let e = entry(id)?;
    Ok(match exec(server, key, via, sudo, true, &remove_script(e), Duration::from_secs(900), timeouts).await? {
        Ran::NoAdmin(a) => no_admin(a),
        Ran::Out(o) => {
            let (ok, detail) = remove_result(e.label, &o);
            OpResult { ok, admin: Admin::Sudo, output: tail(&o, 30), detail, reboot_required: false }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<&'static Entry> {
        CATALOG.iter().collect()
    }

    const OUT: &str = "ESS_INIT=systemd\nESS_PROCS\nbash\nvsftpd\nsnmpd\nESS_LISTEN\ntcp/21\ntcp/22\nudp/514\nESS_CONN\n21\n21\nESS_UNITS\nvsftpd.service|active|enabled|vsftpd.service\ntelnet.socket|inactive|disabled|telnet.socket\nnfs-server.service|inactive|disabled|nfs-server.service\nnfs-kernel-server.service|inactive|alias|nfs-server.service\nESS_PM=rpm\nESS_PKGS\nvsftpd vsftpd-3.0.5-5.el9.src.rpm\ntelnet-server telnet-0.17-85.el9.src.rpm\nESS_INETD\nESS_END\n";

    #[test]
    fn only_what_the_server_has_is_listed_with_its_evidence() {
        let r = parse(OUT, &all()).unwrap();
        assert_eq!(r.init, "systemd");
        assert_eq!(r.services.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["telnet", "ftp", "snmp"]);
        let ftp = &r.services[1];
        assert_eq!((ftp.ports.as_slice(), ftp.connections, ftp.packages.as_slice(), ftp.sources.as_slice()), (&["tcp/21".to_string()][..], 2, &["vsftpd".to_string()][..], &["vsftpd".to_string()][..]));
        assert!(ftp.check_use && ftp.units == [RiskyUnit { name: "vsftpd.service".into(), active: true, enabled: true }]);
        // installed but switched off is still listed (it can be removed); syslog's udp/514 is not rsh
        assert!(!is_on(&r.services[0]) && r.services[0].sources == ["telnet"]);
        // a unit file alone (disabled, no package in the list) is nothing to act on
        assert!(!r.services.iter().any(|s| s.id == "nfs" || s.id == "rsh"));
        assert!(parse("ESS_INIT=systemd\nESS_PROCS\n", &all()).is_err());
    }

    #[test]
    fn mrsh_is_marked_to_be_looked_at_and_plain_rsh_is_not() {
        let out = |pkg: &str| format!("ESS_INIT=systemd\nESS_PROCS\nESS_LISTEN\nESS_CONN\nESS_UNITS\nESS_PM=rpm\nESS_PKGS\n{pkg} {pkg}-1.0-1.src.rpm\nESS_INETD\nESS_END\n");
        let rsh = |pkg: &str| parse(&out(pkg), &all()).unwrap().services.into_iter().find(|s| s.id == "rsh").unwrap().check_use;
        assert!(rsh("mrsh-server") && rsh("mrsh-rsh-server-compat"));
        assert!(!rsh("rsh-server"));
    }

    /// The inetd part of the script, run by a real shell against a settings file of this test's own.
    #[cfg(unix)]
    #[test]
    fn rpc_services_inetd_opens_are_read_with_their_versions() {
        let dir = std::env::temp_dir().join(format!("ess-risky-inetd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("inetd.conf");
        std::fs::write(&conf, "rusersd/2-3 dgram rpc/udp wait nobody /usr/sbin/tcpd /usr/sbin/rpc.rusersd\n#<off># walld/1 dgram rpc/udp wait nobody /usr/sbin/rpc.rwalld\nrstatd/1-5\tdgram\trpc/udp\twait\troot\t/usr/sbin/rpc.rstatd\n").unwrap();
        let script = read_script(&all());
        let body = script.split("echo ESS_INETD").nth(1).unwrap().split("echo ESS_END").next().unwrap();
        // pretend inetd is running, and read this file instead of the server's
        let body = body.replace("$(cat /proc/[0-9]*/comm 2>/dev/null | sort -u | tr '\\n' ' ')", "inetd").replace("/etc/inetd.conf 2>", &format!("{} 2>", conf.display()));
        let out = std::process::Command::new("sh").arg("-c").arg(format!("san() {{ cat; }}\n{body}")).output().unwrap();
        let out = String::from_utf8_lossy(&out.stdout);
        std::fs::remove_dir_all(&dir).ok();
        assert!(out.contains("rusersd|/etc/inetd.conf: rusersd/2-3"), "{out}");
        assert!(out.contains("rstatd|/etc/inetd.conf: rstatd/1-5"), "{out}");
        assert!(!out.contains("walld/1"), "a commented line is off: {out}");
    }

    #[test]
    fn what_is_left_after_switching_off_is_said() {
        let mut s = parse(OUT, &all()).unwrap().services.remove(1);
        let (ok, m) = off_result("FTP", Some(&s));
        assert!(!ok && m.contains("vsftpd") && m.contains("tcp/21"), "{m}");
        s.inetd = vec!["/etc/xinetd.d/ftp: service ftp".into()];
        assert!(off_result("FTP", Some(&s)).1.contains("disable = yes"));
        assert!(off_result("FTP", None).0);
        assert!(!remove_result("FTP", "ESS_WANT=\n").0);
        assert!(remove_result("FTP", "ESS_WANT= vsftpd\nESS_BEGIN\nESS_RC=0\nESS_LEFT=\nESS_DONE\n").0);
        assert!(!remove_result("FTP", "ESS_WANT= vsftpd\nESS_BEGIN\nESS_RC=1\nESS_LEFT= vsftpd\nESS_DONE\n").0);
        // a client tool needs one of them: the others are gone, and the message says which is which
        let (ok, text) = remove_result("NIS", "ESS_WANT= ypserv ypbind\nESS_BEGIN\nESS_RC=1\nESS_LEFT= ypbind\nESS_DONE\n");
        assert!(!ok && text.contains("ypserv 은(는) 지웠고") && text.contains("ypbind 은(는)") && !text.contains("지우지 않았습니다"), "{text}");
        assert!(!remove_result("FTP", "ESS_WANT= vsftpd\nESS_BEGIN\n").0);
    }

    #[test]
    fn names_in_the_scripts_come_from_the_list_only() {
        assert!(entry("vsftpd; rm -rf /").is_err());
        for e in CATALOG {
            for n in e.units.iter().chain(e.openrc).chain(e.inetd).chain(e.deb).chain(e.rpm).chain(e.apk).chain(e.pacman) {
                assert!(n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)), "{n}");
            }
            // never what the way in or the server's own work depends on, and no client program
            for n in e.units.iter().chain(e.openrc) {
                assert!(!n.starts_with("ssh") && !n.starts_with("rpcbind"), "{n}");
            }
            for n in e.deb.iter().chain(e.rpm).chain(e.apk).chain(e.pacman) {
                assert!(!["openssh-server", "openssh", "rpcbind", "nfs-common", "nfs-utils", "busybox", "busybox-extras", "tftp", "telnet", "ftp", "inetutils", "net-tools"].contains(n), "{n}");
            }
        }
    }
}
