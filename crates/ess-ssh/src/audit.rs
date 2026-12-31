//! The 보안 리포트 page: one read-only look at the basics of a server's security — SSH settings,
//! firewall, accounts and file permissions, login protection (faillock / fail2ban / failed logins),
//! updates, listening ports and a few system settings — turned into plain-language checks and a
//! rough score.
//!
//! Nothing is changed on the server. One shell script collects *facts* (`ESS_KEY=value` lines);
//! everything is judged here, in Rust, where it is unit-tested. Whatever the server prints is
//! untrusted text: it is only ever shown, never executed. SSH settings and the firewall come from
//! the existing readers (`sshd_status`, `firewall_status`). Administrator rights are used only when
//! a sudo password is given (or the login is root); without them the facts that need root are
//! reported as "could not check" instead of being guessed.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::firewall::{firewall_status, FirewallStatus};
use crate::remedy::{chmod_remedy, Param, Remedy};
use crate::sshd::{admin_text, run_root, sshd_status, Admin, Level, RootRun, SshdStatus};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Grade {
    Good,
    Info,
    Warn,
    Bad,
    /// Could not be checked (usually: needs administrator rights).
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub grade: Grade,
    pub title: String,
    pub detail: String,
    /// What to do about it, in words (may name a command).
    pub fix: Option<String>,
    /// Where in the app the fix can be done: `firewall` or `tools`.
    pub page: Option<String>,
    /// With `page` = `tools`: the command of the tool the "도구 열기" button should bring up (the page shows that row).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Fixes the app can apply from this report (button, preview, safe procedure).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remedies: Vec<crate::remedy::Remedy>,
    /// The KISA item that judges the same thing (0: none); used while the two are put together (`merge.rs`).
    #[serde(skip)]
    pub covers: u8,
    /// Titles of ESS findings folded into this item: a mark made on one of them is not "gone".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub merged: Vec<String>,
    /// The command that shows the same thing and what the server answered ("근거").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub id: String,
    pub title: String,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityReport {
    /// Whether administrator rights worked (`sudo`/`root`), or why not.
    pub admin: Admin,
    /// The facts were read with administrator rights.
    pub privileged: bool,
    pub os: Option<String>,
    pub kernel: Option<String>,
    /// Set when the release no longer gets security updates: shown at the top of the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eol: Option<String>,
    /// `sudo` on this server asks for root's password, not the account's own (openSUSE, SLES).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub asks_root: bool,
    /// 0..=100, rough: Bad −12, Warn −4. Only a guide to what to look at first.
    pub score: u8,
    /// The score is the share of judged items that pass (the Windows report), not points taken off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ratio: bool,
    /// `linux` on a Linux report that holds the KISA items too (`merge.rs`); absent on a Windows report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard: Option<String>,
    pub good: u32,
    pub info: u32,
    pub warn: u32,
    pub bad: u32,
    pub unknown: u32,
    pub sections: Vec<Section>,
    /// The short "기본 점검" checklist shown at the top.
    pub baseline: Vec<Baseline>,
    /// Every account worth knowing about (root, regular accounts, anything with a shell).
    pub accounts: Vec<Account>,
    /// Things worth saying about the report as a whole (no admin rights, a reader failed, …).
    pub notes: Vec<String>,
}

#[path = "audit_evidence.rs"]
mod evidence;
pub use evidence::Evidence;
#[path = "audit_db.rs"]
mod db;
#[path = "audit_extra.rs"]
mod extra;
pub use extra::{Account, AccountKey, Baseline, ServiceAccount};
use extra::*;

// ---------------------------------------------------------------------------------------------
// The script
// ---------------------------------------------------------------------------------------------

/// Read-only. Every line it prints that matters starts with `ESS_`.
/// The script the security report runs on a server (for tests that plant a problem and look for it in the output).
pub fn facts_script() -> &'static str {
    SCRIPT
}

pub(crate) const SCRIPT: &str = concat!(
r##"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
have() { command -v "$1" >/dev/null 2>&1; }
# a command that hangs (a slow journal, a stuck mount, systemd still starting) must not stop the whole check
if timeout -k 10 1 true >/dev/null 2>&1; then T="timeout -k 10 20"; elif timeout 1 true >/dev/null 2>&1; then T="timeout 20"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t 20"; else T=; fi
echo "ESS_UID=$(id -u)"
echo ESS_BEGIN
if [ -r /etc/os-release ]; then ( . /etc/os-release 2>/dev/null; echo "ESS_OS=${PRETTY_NAME:-$NAME}"; echo "ESS_OSID=$ID"; echo "ESS_OSVER=$VERSION_ID" )
else
  # old servers (RHEL / CentOS 6, SLES 11, ...) have no os-release
  for _f in /etc/oracle-release /etc/redhat-release /etc/system-release /etc/SuSE-release /etc/debian_version; do
    [ -r "$_f" ] || continue
    read -r _n < "$_f"
    case "$_f" in */debian_version) _n="Debian $_n" ;; esac
    case "$_n" in
      (CentOS*) _i=centos ;; ("Red Hat"*) _i=rhel ;; (Oracle*) _i=ol ;; (Amazon*) _i=amzn ;;
      (*SUSE*) _i=sles ;; (Debian*) _i=debian ;; (Fedora*) _i=fedora ;; (*) _i= ;;
    esac
    echo "ESS_OS=$_n"; echo "ESS_OSID=$_i"
    echo "ESS_OSVER=$(printf '%s\n' "$_n" | sed -n 's/^[^0-9]*\([0-9][0-9.]*\).*/\1/p')"
    break
  done
fi
echo "ESS_KERNEL=$(uname -r 2>/dev/null)"
# a machine whose kernel, clock and disks belong to something else (WSL, a container): some checks do not apply there
ENVK=
if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then ENVK=wsl
elif [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then ENVK=container
elif have systemd-detect-virt && systemd-detect-virt -cq 2>/dev/null; then ENVK=container; fi
[ -n "$ENVK" ] && echo "ESS_ENV=$ENVK"
echo "ESS_NOW=$(date +%s 2>/dev/null)"

# --- accounts ---
# openSUSE Leap 16 and SLES 16 keep the vendor sudoers under /usr/etc; sudo reads it only while /etc/sudoers is absent,
# and it includes both sudoers.d folders
SUDF=/etc/sudoers; SUDD=/etc/sudoers.d
if [ ! -e /etc/sudoers ] && [ -e /usr/etc/sudoers ]; then SUDF=/usr/etc/sudoers; SUDD="/usr/etc/sudoers.d /etc/sudoers.d"; fi
# "read" means all of it: the vendor file is open to everybody while the rules under sudoers.d are not, and what was
# only half read must not pass for "no such rule"
SUDR=
if [ -r "$SUDF" ]; then
  SUDR=1
  for dd in $SUDD; do
    [ -d "$dd" ] || continue
    { [ -r "$dd" ] && [ -x "$dd" ]; } || SUDR=
    for f in "$dd"/*; do [ ! -f "$f" ] || [ -r "$f" ] || SUDR=; done
  done
fi
# the readings below use plain shell loops, not awk: a minimal image (a fresh Fedora WSL rootfs) may not have it, and a check that
# silently reads nothing would look like "all fine"
ess_users() { while IFS=: read -r _n _p _u _g _c _h _s; do case "$_u" in ''|*[!0-9]*) continue;; esac; if [ "$_u" -ge 1000 ] && [ "$_u" -lt 60000 ]; then case "$_s" in *nologin|*false) ;; *) echo "$_n:$_h";; esac; fi; done </etc/passwd 2>/dev/null; }
while IFS=: read -r _n _p _u _r; do if [ "$_u" = 0 ] && [ "$_n" != root ]; then echo "ESS_UID0=$_n"; fi; done </etc/passwd 2>/dev/null
if [ -r /etc/shadow ]; then
  echo ESS_SHADOW=1
  while IFS=: read -r _n _p _r; do if [ -z "$_p" ]; then echo "ESS_EMPTYPW=$_n"; fi; done </etc/shadow 2>/dev/null
  while IFS=: read -r _n _p _r; do if [ "$_n" = root ]; then case "$_p" in '') _s=empty;; '!'*|'*'*) _s=locked;; *) _s=set;; esac; echo "ESS_ROOTPW=$_s"; fi; done </etc/shadow 2>/dev/null
fi
ess_users | while IFS=: read -r _n _h; do echo "ESS_LOGINUSER=$_n"; done
for g in sudo wheel admin; do getent group $g 2>/dev/null | while IFS=: read -r _gn _gp _gi _gm; do if [ -n "$_gm" ]; then echo "ESS_SUDOGRP=$_gn:$_gm"; fi; done; done
if [ -n "$SUDR" ]; then
  echo ESS_SUDOERS_READ=1
  grep -rhE '^[[:space:]]*[^#[:space:]].*NOPASSWD' "$SUDF" $SUDD 2>/dev/null | head -10 | sed 's/^[[:space:]]*//;s/^/ESS_NOPASSWD=/'
  grep -rhE '^[[:space:]]*Defaults[^#]*![[:space:]]*authenticate' "$SUDF" $SUDD 2>/dev/null | head -5 | sed 's/^[[:space:]]*//;s/^/ESS_SUDO_NOAUTH=/'
fi
for dd in $SUDD; do
  [ -d "$dd" ] || continue
  stat -L -c "ESS_SUDOERSD=%n %a %U:%G" "$dd" 2>/dev/null
  for f in "$dd"/*; do
    [ -f "$f" ] || continue
    b=${f##*/}
    case "$b" in *.*|*~) continue;; esac
    stat -L -c "ESS_SUDOERSD=%n %a %U:%G" "$f" 2>/dev/null
  done | head -40
done

# a server without sudo (Alpine: doas)
if ! have sudo; then if have doas; then echo ESS_ELEVATE=doas; else echo ESS_ELEVATE=none; fi; fi
if have doas; then
  for _f in /etc/doas.conf /etc/doas.d/*.conf; do
    [ -r "$_f" ] || continue
    while read -r _w _r || [ -n "$_w" ]; do case "$_w" in permit) echo "ESS_DOASRULE=$_w $_r";; esac; done < "$_f"
  done
fi

# --- account inventory ---
# (plain shell, no awk: a minimal image such as a fresh Fedora WSL rootfs may not have it, and without the account table the whole page would be empty)
while IFS=: read -r _n _p _u _g _c _h _s; do
  case "$_u" in ''|*[!0-9]*) continue;; esac
  echo "ESS_ACCT=$_n:$_u:$_g:$_h:$_s"
  echo "ESS_GECOS=$_n:$_c"
done </etc/passwd 2>/dev/null
getent group sudo wheel admin adm docker lxd libvirt disk ess-root ess-admins 2>/dev/null | sed 's/^/ESS_GRP=/'
if [ -r /etc/shadow ]; then
  while IFS=: read -r _n _p _c _a _b _w _i _e _r; do
    if [ -z "$_p" ]; then _st=empty; else case "$_p" in '!'*|'*'*) _st=locked;; *) _st=set;; esac; fi
    echo "ESS_SH=$_n:$_st:$_c:$_e"
  done </etc/shadow 2>/dev/null
fi
# accounts and sudo rules the organization part of ESS made (marked by its root-only marker files and in the
# header of its own sudoers file), so the report can tell them from hand-made ones
# (the comment field is the account owner's to change, so it only names candidates: ESS's own root-only marker decides)
PD=/etc/ssh/auth_principals
while IFS=: read -r _u _p _i _g _c _r; do if [ "$_c" = "ESS managed" ]; then echo "$_u"; fi; done </etc/passwd 2>/dev/null | while read -r _u; do
  if [ -f "$PD/.ess-managed/$_u" ] || { [ -f "$PD/$_u" ] && head -n 1 "$PD/$_u" 2>/dev/null | grep -q 'Managed by ESS'; }; then echo "ESS_ORGACCT=$_u"; fi
done
# the organization's name (a root-owned file next to the principals files; absent on servers set up by older versions)
[ -r "$PD/.ess-org" ] && head -n 1 "$PD/.ess-org" 2>/dev/null | cut -c1-200 | sed 's/^/ESS_ORGNAME=/'
if [ -n "$SUDR" ]; then
  for dd in $SUDD; do for f in "$dd"/ess-*; do
    [ -f "$f" ] || continue
    head -n 1 "$f" 2>/dev/null | grep -q '^# Managed by ESS (EasySecureSSH)' || continue
    grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -3 | sed 's/^[[:space:]]*//;s/^/ESS_SUDO_ORG=/'
  done; done
fi
if [ -n "$SUDR" ]; then
  { cat "$SUDF"; for dd in $SUDD; do cat "$dd"/*; done; } 2>/dev/null | grep -vE '^[[:space:]]*(#|$|Defaults|[A-Z_]+_Alias|@include)' | head -40 | sed 's/^[[:space:]]*//;s/^/ESS_SUDORULE=/'
fi
have last && $T last -n 1 >/dev/null 2>&1 && echo ESS_LASTCMD=1
while IFS=: read -r u _p _uid _g _c h _sh; do
  case "$_uid" in ''|*[!0-9]*) continue;; esac
  if { [ "$_uid" -ge 1000 ] && [ "$_uid" -lt 60000 ]; } || [ "$_uid" -eq 0 ]; then :; else
    case "$_sh" in */bash|*/sh|*/zsh|*/fish|*/ksh|*/csh|*/tcsh|*/dash|*/ash|*/rbash|*/mksh) ;; *) continue;; esac
  fi
  l=$($T last -w -n 1 "$u" 2>/dev/null | head -1)
  [ -n "$l" ] || l=$($T last -n 1 "$u" 2>/dev/null | head -1)
  case "$l" in "$u "*) echo "ESS_LAST=$u|$l";; esac
  if [ -n "$h" ] && [ -d "$h" ]; then
    b=$(stat -c %W "$h" 2>/dev/null)
    case "$b" in ''|0|-|*[!0-9]*) ;; *) echo "ESS_HOMEBIRTH=$u $b";; esac
  fi
  for k in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -n "$h" ] && [ -f "$k" ] || continue
    if [ -r "$k" ]; then
      echo "ESS_AKFILE=$u|ok"
      _kl=; have ssh-keygen && _kl=$(ssh-keygen -lf "$k" 2>/dev/null)
      # before OpenSSH 6.8 it prints MD5 (and only the first key): then the lines themselves are read here
      case "$_kl" in
        (*' SHA256:'*) printf '%s\n' "$_kl" | sed "s/^/ESS_AK=$u|/" ;;
        (*) grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$k" 2>/dev/null | head -n 100 | sed "s/^/ESS_AKL=$u|/" ;;
      esac
    else
      echo "ESS_AKFILE=$u|unreadable"
    fi
  done
done </etc/passwd 2>/dev/null
if have journalctl; then
  $T journalctl _COMM=sudo --since "-7 days" --no-pager -o short-iso 2>/dev/null | grep 'COMMAND=' | tail -n 300 | sed 's/^/ESS_SUDOLOG=/'
else
  for lf in /var/log/auth.log /var/log/secure; do
    [ -r "$lf" ] && grep 'sudo:.*COMMAND=' "$lf" 2>/dev/null | tail -n 300 | sed 's/^/ESS_SUDOLOG=/' && break
  done
fi
if [ -r /etc/default/ufw ]; then sed -n 's/^IPV6=\(.*\)/ESS_UFW_IPV6=\1/p' /etc/default/ufw | tr -d '"'; fi

echo ESS_STAGE=inventory
# --- password policy ---
if [ -r /etc/login.defs ]; then
  grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|ENCRYPT_METHOD)[[:space:]]' /etc/login.defs 2>/dev/null | while read -r _k _v _; do echo "ESS_LOGINDEFS=$_k=$_v"; done
fi
if [ -r /etc/security/pwquality.conf ]; then
  grep -E '^[[:space:]]*(minlen|minclass|dcredit|ucredit|lcredit|ocredit|maxrepeat|dictcheck)[[:space:]]*=' /etc/security/pwquality.conf 2>/dev/null | sed 's/[[:space:]]//g;s/^/ESS_PWQ=/'
fi
grep -lE '^[[:space:]]*[^#[:space:]].*(pam_pwquality|pam_cracklib|pam_passwdqc)' /etc/pam.d/* 2>/dev/null | head -3 | sed 's/^/ESS_PWQ_PAM=/'
grep -lE '^[[:space:]]*[^#[:space:]].*(pam_pwhistory|pam_unix.*remember=)' /etc/pam.d/* 2>/dev/null | head -3 | sed 's/^/ESS_PWHIST=/'
if [ -r /etc/shadow ]; then
  _ok=" root $(ess_users | cut -d: -f1 | tr '\n' ' ')"
  while IFS=: read -r _n _p _l _mn _mx _r; do
    case "$_ok" in *" $_n "*) ;; *) continue;; esac
    case "$_p" in ''|'!'*|'*'*) continue;; esac
    case "$_p" in '$'*) _h=$(printf '%.3s' "$_p");; *) _h=des;; esac
    echo "ESS_PWACCT=$_n $_l ${_mx:--} $_h"
  done </etc/shadow 2>/dev/null
fi

echo ESS_STAGE=password
# --- file permissions ---
for f in /etc/passwd /etc/shadow /etc/gshadow /etc/group /etc/sudoers /etc/ssh/sshd_config /etc/hosts /etc/services /etc/rsyslog.conf; do
  if [ -e "$f" ]; then stat -L -c "ESS_PERM=%n %a %U:%G" "$f" 2>/dev/null; fi
done
$T find /etc -xdev -type f -perm -0002 2>/dev/null | head -5 | sed 's/^/ESS_WW=/'
{ echo "root:/root"; ess_users; } | while IFS=: read u h; do
  [ -n "$h" ] && [ -d "$h/.ssh" ] || continue
  d=$(stat -L -c %a "$h/.ssh" 2>/dev/null)
  m=-; n=0
  if [ -f "$h/.ssh/authorized_keys" ]; then
    m=$(stat -L -c %a "$h/.ssh/authorized_keys" 2>/dev/null)
    if [ -r "$h/.ssh/authorized_keys" ]; then n=$(grep -cE '^[[:space:]]*(ssh-|ecdsa-|sk-)' "$h/.ssh/authorized_keys" 2>/dev/null); else n="?"; fi
  fi
  echo "ESS_SSHDIR=$u ${d:--} ${m:--} $n"
done
for f in /etc/ssh/ssh_host_*_key; do
  [ -f "$f" ] && stat -L -c "ESS_HOSTKEY=%n %a %U:%G" "$f" 2>/dev/null
done
if [ -d /etc/ssh/sshd_config.d ]; then
  stat -L -c "ESS_SSHCONFD=%n %a %U:%G" /etc/ssh/sshd_config.d 2>/dev/null
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -f "$f" ] && stat -L -c "ESS_SSHCONFD=%n %a %U:%G" "$f" 2>/dev/null
  done
fi
ess_users | while IFS=: read u h; do
  [ -n "$h" ] && [ -d "$h" ] || continue
  m=$(stat -L -c %a "$h" 2>/dev/null)
  [ -n "$m" ] && echo "ESS_HOMEPERM=$u $m"
done
# private keys lying on the server without a passphrase: only the first 200 bytes of a file are read, never shown
{ echo "root:/root"; ess_users; } | while IFS=: read u h; do
  [ -n "$h" ] && [ -d "$h/.ssh" ] || continue
  for k in "$h"/.ssh/*; do
    [ -f "$k" ] && [ -r "$k" ] || continue
    case "${k##*/}" in *.pub|known_hosts*|authorized_keys*|config*) continue;; esac
    hd=$(head -c 200 "$k" 2>/dev/null | tr -d '\r')
    case "$hd" in
      *"BEGIN OPENSSH PRIVATE KEY"*) case "$hd" in *b3BlbnNzaC1rZXktdjEAAAAABG5vbmU*) echo "ESS_PLAINKEY=$u $k";; esac;;
      *ENCRYPTED*) ;;
      *"BEGIN RSA PRIVATE KEY"*|*"BEGIN EC PRIVATE KEY"*|*"BEGIN DSA PRIVATE KEY"*|*"BEGIN PRIVATE KEY"*) echo "ESS_PLAINKEY=$u $k";;
    esac
  done
done | head -10
if timeout -k 10 1 true >/dev/null 2>&1; then T="timeout -k 10 20"; elif timeout 1 true >/dev/null 2>&1; then T="timeout 20"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t 20"; else T=; fi
# files inside container images and system containers are not this server's programs
{ { $T find / -xdev \( -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/containerd -o -path /var/lib/lxd -o -path /var/lib/lxc -o -path /var/snap/lxd -o -path '*/overlay2/*/diff' -o -path '*/containers/storage/overlay/*/diff' -o -path '*/containers/storage/vfs/dir' -o -path '*/docker/vfs/dir' -o -path '*/io.containerd.snapshotter.v1.overlayfs/snapshots' \) -prune -o -type f -perm -4000 -print 2>/dev/null; case $? in 124|127|137|143) echo ESS_SUID_PARTIAL=1 >&3 ;; esac; } | grep -vE '^/(usr/)?(s?bin|lib(exec|64)?)/|^/usr/lib' | head -10 | sed 's/^/ESS_SUID_ODD=/'; } 3>&1

echo ESS_STAGE=permissions
# --- login protection ---
if have faillock; then echo ESS_FAILLOCK_BIN=1; fi
if [ -r /etc/security/faillock.conf ]; then grep -E '^[[:space:]]*(deny|unlock_time|fail_interval|even_deny_root)' /etc/security/faillock.conf 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]//g;s/^/ESS_FAILLOCK_CONF=/'; fi
grep -lE '^[[:space:]]*[^#[:space:]].*(pam_faillock|pam_tally2|pam_tally\.so)' /etc/pam.d/* 2>/dev/null | head -5 | sed 's/^/ESS_FAILLOCK_PAM=/'
grep -hE '^[[:space:]]*[^#[:space:]].*pam_faillock' /etc/pam.d/* 2>/dev/null | grep -oE '(deny|unlock_time|fail_interval)=[0-9]+' | sort -u | sed 's/^/ESS_FAILLOCK_OPT=/'
if have fail2ban-client; then
  echo ESS_F2B_BIN=1
  if have systemctl; then echo "ESS_F2B_ACTIVE=$($T systemctl is-active fail2ban 2>/dev/null)"; fi
  fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*/ESS_F2B_JAILS=/p'
  fail2ban-client status sshd 2>/dev/null | sed -n 's/.*Currently banned:[[:space:]]*/ESS_F2B_BANNED=/p;s/.*Total banned:[[:space:]]*/ESS_F2B_TOTAL=/p'
fi
src=""
t=$(mktemp 2>/dev/null || echo /tmp/ess_fl.$$)
# not `: >`: where the file cannot be made (a full disk), `sh` leaves altogether after a failed redirection of `:`
true > "$t" 2>/dev/null
if have journalctl; then
  $T journalctl -u ssh -u sshd --since "-1 day" --no-pager -o cat > "$t" 2>/dev/null
  if [ -s "$t" ]; then src=journal; fi
fi
if [ -z "$src" ]; then
  for f in /var/log/auth.log /var/log/secure; do
    if [ -r "$f" ]; then tail -n 5000 "$f" > "$t" 2>/dev/null; src=file; break; fi
  done
fi
# Alpine and other syslog-only servers keep the sshd lines in the general log (only when they really are there)
if [ -z "$src" ] && [ -r /var/log/messages ] && grep -q 'sshd' /var/log/messages 2>/dev/null; then
  tail -n 20000 /var/log/messages | grep 'sshd' | tail -n 5000 > "$t" 2>/dev/null; src=file
fi
if [ -n "$src" ]; then
  echo "ESS_FAILED_SRC=$src"
  echo "ESS_FAILED_N=$(grep -cE 'Failed (password|publickey)|Invalid user|authentication failure|maximum authentication attempts' "$t")"
  echo "ESS_ACCEPTED_PW=$(grep -cE 'Accepted (password|keyboard-interactive)' "$t")"
  echo "ESS_ACCEPTED_KEY=$(grep -cE 'Accepted publickey' "$t")"
  grep -E 'Failed password|Invalid user' "$t" | grep -oE 'from [0-9a-fA-F:.]+' | sed 's/from //' | sort | uniq -c | sort -rn | head -5 | while read -r _c _v; do echo "ESS_FAILED_IP=$_v $_c"; done
  grep -E 'Failed password|Invalid user' "$t" | grep -oE '(Invalid user|Failed password for( invalid user)?) [^ ]+' | sed 's/.* //' | sort | uniq -c | sort -rn | head -5 | while read -r _c _v; do echo "ESS_FAILED_USER=$_v $_c"; done
fi
rm -f "$t"
$T who 2>/dev/null | head -10 | while read -r _w _r; do echo "ESS_WHO=$_w ${_r##* }"; done

echo ESS_STAGE=login
# --- updates ---
if have apt-get; then
  echo ESS_PM=apt
  if [ -f /var/run/reboot-required ]; then echo ESS_REBOOT=1; fi
  s=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst')
  echo "ESS_UPG_N=$(printf '%s\n' "$s" | grep -c '^Inst')"
  echo "ESS_UPG_SEC=$(printf '%s\n' "$s" | grep -ci security)"
  if [ -f /var/lib/apt/periodic/update-success-stamp ]; then echo "ESS_APT_STAMP=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null)"
  elif [ -d /var/lib/apt/lists ]; then echo "ESS_APT_STAMP=$(stat -c %Y /var/lib/apt/lists 2>/dev/null)"; fi
  if dpkg -s unattended-upgrades >/dev/null 2>&1; then echo ESS_UNATT_BIN=1; fi
  grep -rhE '^[[:space:]]*[^#/[:space:]].*Unattended-Upgrade[[:space:]]+"1"' /etc/apt/apt.conf.d 2>/dev/null | head -1 | sed 's/^/ESS_UNATT_ON=/'
elif have dnf; then
  echo ESS_PM=dnf
  # the file first and a time limit on rpm: a hung package manager keeps its database locked and rpm waits without end
  if [ -f /etc/dnf/automatic.conf ] || $T rpm -q dnf-automatic >/dev/null 2>&1; then
    echo ESS_UNATT_BIN=1
    # the install timer applies updates itself; the plain one only does so when automatic.conf says apply_updates = yes
    if $T systemctl is-enabled dnf-automatic-install.timer >/dev/null 2>&1; then echo ESS_UNATT_ON=install-timer
    elif $T systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1 && grep -qiE '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|1)' /etc/dnf/automatic.conf 2>/dev/null; then echo ESS_UNATT_ON=timer; fi
  fi
elif have yum; then
  echo ESS_PM=yum
  if [ -f /etc/yum/yum-cron.conf ] || $T rpm -q yum-cron >/dev/null 2>&1; then
    echo ESS_UNATT_BIN=1
    # yum-cron only installs what it downloads when yum-cron.conf says apply_updates = yes (the service must be on, too)
    if $T systemctl is-enabled yum-cron >/dev/null 2>&1 && grep -qiE '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|1)' /etc/yum/yum-cron.conf 2>/dev/null; then echo ESS_UNATT_ON=yum-cron; fi
  fi
elif have zypper; then
  echo ESS_PM=zypper
elif have pacman; then
  echo ESS_PM=pacman
elif have apk; then
  echo ESS_PM=apk
fi
# waiting updates, from the package list the server already has (no network, nothing is changed). A count is only printed
# when a list was really read; the security count only when the distribution's list can tell them apart.
if ! have apt-get; then
  _n=; _s=
  if have dnf || have yum; then
    if have dnf; then _m=dnf; else _m=yum; fi
    # Amazon Linux's release notice plugin asks cdn.amazonlinux.com even with -C (cache only)
    _np=; ls /usr/lib/python3*/site-packages/dnf-plugins/*release*notification* >/dev/null 2>&1 && _np=--disableplugin=release-notification
    # ... and Amazon Linux 2's updateinfo asks the instance metadata address. A query of the cache needs no network at all
    _dead=http://127.0.0.1:9
    # a server with no repository at all (an unregistered RHEL) "has no updates" only because it cannot know
    _repos=$($T $_m -q -C $_np repolist 2>/dev/null | grep -vE '^(repo id|repolist)' | grep -c .)
    _o=$($T $_m -q -C $_np check-update 2>/dev/null)
    _r=$?; [ "$_repos" -gt 0 ] || _r=1
    case $_r in 0|100) _n=$(printf '%s\n' "$_o" | sed -n '/^Obsoleting/q; /^[^ ][^ ]*\.[^ ][^ ]*[[:space:]]/p' | grep -c .) ;; esac
    if [ -n "$_n" ]; then
      if _o=$(http_proxy=$_dead https_proxy=$_dead $T $_m -q -C $_np updateinfo list security 2>/dev/null); then
        # one line per advisory and package: a package named by five advisories is still one update
        _c=$(printf '%s\n' "$_o" | grep -iE 'sec' | sed -n 's/.*[[:space:]]\([^[:space:]]*\)-[^-[:space:]]*-[^-[:space:]]*\.[A-Za-z0-9_]*[[:space:]]*$/\1/p' | sort -u | grep -c .)
        _id=$( . /etc/os-release 2>/dev/null; echo "$ID")
        if [ "$_c" -gt 0 ]; then _s=$_c; else case "$_id" in rhel|rocky|almalinux|ol|fedora|amzn) _s=0 ;; esac; fi
      fi
    fi
  elif have zypper; then
    _repos=$($T zypper --no-refresh -q lr -E 2>/dev/null | grep -c '^ *[0-9]')
    [ "$_repos" -gt 0 ] && _o=$($T zypper --no-refresh -q list-updates 2>/dev/null) && _n=$(printf '%s\n' "$_o" | grep -c '^v ')
    if [ -n "$_n" ]; then _o=$($T zypper --no-refresh -q list-patches --category security 2>/dev/null) && _s=$(printf '%s\n' "$_o" | grep -c '| security '); fi
    # repositories without any security patch information (an unregistered SLES) can not say there is none to install
    if [ "$_s" = 0 ] && [ "$_n" != 0 ]; then
      _o=$($T zypper --no-refresh -q patches 2>/dev/null)
      printf '%s\n' "$_o" | grep -q '| security ' || _s=
    fi
  elif have pacman; then
    if ls /var/lib/pacman/sync/*.db >/dev/null 2>&1; then _n=$($T pacman -Qu 2>/dev/null | grep -c .); fi
  elif have apk; then
    if ls /var/cache/apk/APKINDEX* /etc/apk/cache/APKINDEX* >/dev/null 2>&1; then _n=$($T apk version -l '<' 2>/dev/null | grep -v '^Installed' | grep -c .); fi
  fi
  if [ "$_n" = 0 ]; then _s=0; fi
  if [ -n "$_n" ]; then echo "ESS_UPG_N=$_n"; fi
  if [ -n "$_s" ]; then echo "ESS_UPG_SEC=$_s"; fi
fi
# package sources that are used without checking their signature (a local file: repository is left alone)
{
  grep -rhiE '^[[:space:]]*[^#[:space:]].*(trusted=yes|allow-insecure=yes)' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null | grep -v 'file:'
  grep -rhiE '^[[:space:]]*(Trusted|Allow-Insecure):[[:space:]]*yes' /etc/apt/sources.list.d 2>/dev/null
  grep -rhE '^[[:space:]]*[^#/[:space:]].*(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories)[^;]*"(true|1|yes)"' /etc/apt/apt.conf.d /etc/apt/apt.conf 2>/dev/null
} | head -5 | sed 's/^[[:space:]]*//;s/^/ESS_REPOSIG=/'
# the kernel audit system (who ran what): installed / running
if command -v auditctl >/dev/null 2>&1 || [ -x /sbin/auditd ] || [ -x /usr/sbin/auditd ]; then
  if ($T systemctl is-active auditd >/dev/null 2>&1) || pgrep -x auditd >/dev/null 2>&1; then echo ESS_AUDITD=running; else echo ESS_AUDITD=stopped; fi
else
  echo ESS_AUDITD=missing
fi
# default file mode of new files (umask), warning banner and the at scheduler: what the usual hardening lists ask about
while read -r _k _v _; do if [ "$_k" = UMASK ]; then case "$_v" in ''|*[!0-7]*) ;; *) echo "ESS_UMASK=/etc/login.defs UMASK $_v";; esac; fi; done </etc/login.defs 2>/dev/null
for f in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh; do
  [ -f "$f" ] && while read -r _k _v _; do case "$_k" in [Uu][Mm][Aa][Ss][Kk]) case "$_v" in ''|*[!0-7]*) ;; *) echo "ESS_UMASK=$f umask $_v";; esac;; esac; done <"$f" 2>/dev/null
done | head -8
bn=$(grep -hsiE '^[[:space:]]*Banner[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -1 | { read -r _k _v _; echo "$_v"; })
if [ -z "$bn" ] || [ "$bn" = none ]; then echo "ESS_BANNER=none 0"; elif [ -s "$bn" ]; then echo "ESS_BANNER=$bn $(grep -c '[^[:space:]]' "$bn" 2>/dev/null)"; else echo "ESS_BANNER=$bn 0"; fi
for f in /etc/issue /etc/issue.net /etc/motd; do
  [ -e "$f" ] && echo "ESS_ISSUE=$f $(grep -c '[^[:space:]]' "$f" 2>/dev/null)"
done
if command -v at >/dev/null 2>&1 || [ -x /usr/bin/at ]; then
  if ($T systemctl is-active atd >/dev/null 2>&1) || pgrep -x atd >/dev/null 2>&1; then echo ESS_AT=running; else echo ESS_AT=stopped; fi
else
  echo ESS_AT=missing
fi
for f in /etc/at.allow /etc/at.deny; do
  [ -e "$f" ] && echo "ESS_ATFILE=$(stat -L -c '%n %a %U:%G' "$f" 2>/dev/null) $(grep -c '[^[:space:]]' "$f" 2>/dev/null)"
done
# more items the usual hardening lists ask about: idle timeout, su, PATH, orphans, trust files, login files, /dev, logs
ca=$(grep -hsiE '^[[:space:]]*ClientAliveInterval[[:space:]]+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -1 | { read -r _k _v _; echo "$_v"; })
cm=$(grep -hsiE '^[[:space:]]*ClientAliveCountMax[[:space:]]+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -1 | { read -r _k _v _; echo "$_v"; })
echo "ESS_CLIENTALIVE=${ca:--} ${cm:--}"
for f in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh; do
  [ -f "$f" ] && [ -r "$f" ] && while IFS= read -r _l || [ -n "$_l" ]; do
    _t=${_l#"${_l%%[![:space:]]*}"}
    while :; do
      case "$_t" in
        readonly[[:space:]]*) _t=${_t#readonly};; export[[:space:]]*) _t=${_t#export};; *) break;;
      esac
      _t=${_t#"${_t%%[![:space:]]*}"}
    done
    case "$_t" in
      TMOUT=[0-9]*) _v=${_l##*TMOUT=}; _v=${_v%%[!0-9]*}; echo "ESS_TMOUT=$f $_v";;
    esac
  done < "$f"
done | head -4
{ _ln=0; while IFS=: read -r _n _x _u _r; do _ln=$((_ln+1)); [ -n "$_u" ] && echo "$_u $_ln $_n"; done < /etc/passwd; } 2>/dev/null | sort -k1,1 -k2,2n | {
  _pu=""; _names=""; _cnt=0
  while read -r _u _o _n; do
    if [ "$_u" = "$_pu" ]; then _names="$_names,$_n"; _cnt=$((_cnt+1))
    else [ "$_cnt" -gt 1 ] && echo "ESS_DUPUID=$_pu $_names"; _pu=$_u; _names=$_n; _cnt=1; fi
  done
  [ "$_cnt" -gt 1 ] && echo "ESS_DUPUID=$_pu $_names"
} | head -5
for f in /root/.bash_profile /root/.bashrc /root/.profile /etc/profile; do
  [ -r "$f" ] && { _ln=0; while IFS= read -r _l || [ -n "$_l" ]; do
    _ln=$((_ln+1)); _t=${_l#"${_l%%[![:space:]]*}"}
    case "$_t" in export[[:space:]]*) _t=${_t#export}; _t=${_t#"${_t%%[![:space:]]*}"};; esac
    case "$_t" in PATH=*) ;; *) continue;; esac
    _v=${_l#*=}; _v=$(printf '%s' "$_v" | tr -d "\"'")
    case "$_v" in *"#"*) _v=${_v%%"#"*}; _v=${_v%"${_v##*[![:space:]]}"};; esac
    _v=$(printf '%s' "$_v" | sed 's/\$[{]\{0,1\}PATH[}]\{0,1\}/X/g')
    [ -n "$_v" ] || continue
    case ":$_v:" in *:.:*|*::*) echo "ESS_PATHDOT=$f:$_ln: $_l";; esac
  done < "$f"; }
done | head -4
stat -L -c "ESS_ROOTHOME=%a %U:%G" /root 2>/dev/null
[ -f /etc/hosts.equiv ] && echo "ESS_RHOSTS=/etc/hosts.equiv $(grep -c '^[[:space:]]*[^#[:space:]]' /etc/hosts.equiv 2>/dev/null)"
{ echo "root:/root"; ess_users; } | while IFS=: read u h; do
  [ -n "$h" ] || continue
  [ -f "$h/.rhosts" ] && echo "ESS_RHOSTS=$h/.rhosts $(grep -c '^[[:space:]]*[^#[:space:]]' "$h/.rhosts" 2>/dev/null)"
  for f in .profile .bash_profile .bash_login .bashrc .bash_logout .zshrc .zprofile .kshrc .cshrc .login; do
    if [ -f "$h/$f" ]; then
      m=$(stat -L -c %a "$h/$f" 2>/dev/null)
      [ -n "$m" ] && [ $(( 0$m & 022 )) -ne 0 ] && echo "ESS_ENVPERM=$h/$f $m"
    fi
  done
done | head -8
$T find /dev -xdev -type f 2>/dev/null | head -5 | sed 's/^/ESS_DEVFILE=/'
$T find /var/log -xdev -type f -perm -0002 2>/dev/null | head -5 | sed 's/^/ESS_LOGWW=/'
stat -L -c "ESS_LOGDIR=%a %U:%G" /var/log 2>/dev/null
if ($T systemctl is-active rsyslog >/dev/null 2>&1) || pgrep -x rsyslogd >/dev/null 2>&1 || pgrep -x syslog-ng >/dev/null 2>&1; then echo ESS_LOGGING=syslog
elif [ -d /var/log/journal ]; then echo ESS_LOGGING=journal
elif [ -d /run/systemd/system ]; then echo ESS_LOGGING=volatile
fi
grep -rlE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*(0|no|false)[[:space:]]*$' /etc/yum.repos.d /etc/dnf/dnf.conf /etc/yum.conf /etc/zypp/repos.d 2>/dev/null | head -5 | sed 's/^/ESS_REPOSIG=gpgcheck=0 in /'

echo ESS_STAGE=updates
# --- listening ports ---
if have ss; then
  $T ss -tulnp 2>/dev/null | grep -v '^Netid' | head -150 | sed 's/^/ESS_LISTEN=/'
elif have netstat; then
  $T netstat -tulnp 2>/dev/null | grep -E '^(tcp|udp)' | head -150 | sed 's/^/ESS_NETSTAT=/'
else
  for p in tcp tcp6 udp udp6; do
    [ -r /proc/net/$p ] || continue
    { read -r _h; while read -r _sl _la _ra _st _; do
        case "$p" in tcp*) [ "$_st" = 0A ] || continue;; udp*) [ "$_st" = 07 ] || continue;; esac
        _ad=${_la%:*}; _po=${_la##*:}; _sc=ip
        case ${#_ad} in
          8) case "$_ad" in 00000000) _sc=wild;; ??????7F) _sc=lo;; esac;;
          32) case "$_ad" in 00000000000000000000000000000000) _sc=wild;; 00000000000000000000000001000000) _sc=lo;; esac;;
        esac
        echo "ESS_PROCNET=$p $_sc $((0x$_po))"
      done; } < /proc/net/$p 2>/dev/null
  done
fi
# A port that Docker (or rootful Podman) publishes is handed to the container before the firewall's own input rules are
# looked at. `docker ps` is only asked when the daemon already runs (asking a socket-activated one would start it).
if [ "$(id -u)" = 0 ]; then
  if have docker && { pgrep -x dockerd || pidof dockerd; } >/dev/null 2>&1; then $T docker ps --format 'ESS_CPORTS={{.Ports}}' 2>/dev/null | head -100; fi
  if have podman && [ -d /var/lib/containers/storage ]; then $T podman ps --format 'ESS_CPORTS={{.Ports}}' 2>/dev/null | head -100; fi
  if have iptables; then $T iptables -S DOCKER-USER 2>/dev/null | grep '^-A' | grep -v -e '-j RETURN$' | head -1 | sed 's/^/ESS_DOCKERUSER=/'; fi
  if grep -qsE '"iptables"[[:space:]]*:[[:space:]]*false' /etc/docker/daemon.json; then echo ESS_DOCKERNOFW=1; fi
fi
echo ESS_STAGE=ports

# the database part runs as a program of its own: whatever goes wrong inside it (and what it said) must not stop the rest of the check
ESS_DBF=$(mktemp 2>/dev/null) || ESS_DBF=/tmp/ess-db.$$
cat > "$ESS_DBF" <<'ESS_DBSCRIPT'
"##,
include_str!("audit_db.sh"),
r##"
ESS_DBSCRIPT
sh "$ESS_DBF" </dev/null 2>"$ESS_DBF.err"; ESS_DBRC=$?
if [ "$ESS_DBRC" != 0 ]; then echo "ESS_DBFAIL=$ESS_DBRC $(head -c 300 "$ESS_DBF.err" 2>/dev/null | tr '\n\r' '  ')"; fi
rm -f "$ESS_DBF" "$ESS_DBF.err"
echo ESS_STAGE=db
# --- system ---
for k in kernel.randomize_va_space net.ipv4.tcp_syncookies net.ipv4.ip_forward net.ipv6.conf.all.disable_ipv6; do
  v=$(sysctl -n $k 2>/dev/null) && echo "ESS_SYSCTL=$k $v"
done
if have getenforce; then echo "ESS_SELINUX=$(getenforce 2>/dev/null)"; fi
if have aa-status; then aa-status --enabled >/dev/null 2>&1 && echo ESS_APPARMOR=1; elif [ -d /sys/kernel/security/apparmor ]; then echo ESS_APPARMOR=1; fi
if have timedatectl; then echo "ESS_NTP=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"; fi
df -P 2>/dev/null | { read -r _h; while read -r _fs _b _u _a _pc _m _; do
  case "$_fs" in tmpfs*|devtmpfs*|overlay*|squashfs*|none*) continue;; esac
  _p=${_pc%%%*}; case "$_p" in ""|*[!0-9]*) continue;; esac
  [ "$_p" -ge 85 ] && echo "$_m $_pc"
done; } | head -5 | while read -r m p; do
  o=""; [ -r /proc/mounts ] && while read -r _d _mp _ty _op _; do [ "$_mp" = "$m" ] && o=$_op; done < /proc/mounts
  case ",$o," in *,ro,*) echo "ESS_DISK=$m $p ro";; *) echo "ESS_DISK=$m $p";; esac
done
echo ESS_STAGE=system
# a last line that did not end in a newline must not swallow the end marker
printf '\nESS_END\n'
"##
);

// ---------------------------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    Wild,
    Loopback,
    Specific,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listen {
    pub proto: String,
    pub scope: Scope,
    pub port: u16,
    pub process: Option<String>,
    /// The socket is IPv6 (`[::]`, `*`, `tcp6`).
    pub v6: bool,
    /// The local address as listed (`0.0.0.0`, `[::]`, `192.168.0.16`).
    pub addr: String,
}

/// One user's `~/.ssh`: its mode, the mode of `authorized_keys`, and how many keys it holds
/// (`None` = no such file / could not read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshDir {
    pub user: String,
    pub dir_mode: Option<u32>,
    pub keys_mode: Option<u32>,
    pub keys: Option<u32>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Facts {
    /// Every `ESS_<KEY>=value` line the script printed, by key (without `ESS_`), for the "근거".
    pub raw: BTreeMap<String, Vec<String>>,
    pub complete: bool,
    /// The last `ESS_<KEY>` the script printed: where it stopped when it did not finish.
    pub last_key: String,
    /// The exit code of the script as the wrapper reported it (when the check did not reach `ESS_END`, it says how it ended).
    pub rc: Option<i32>,
    /// The parts of the script that ran to their end (`ESS_STAGE=<name>`), in order.
    pub stages: Vec<String>,
    /// The last lines the server printed that are not ours (error messages of the shell, `sudo` ...): what it said when it stopped.
    pub noise: Vec<String>,
    pub root: bool,
    /// `wsl` or `container` when the script found one of those (some checks do not apply there).
    pub env: Option<String>,
    pub os: Option<String>,
    pub kernel: Option<String>,
    pub now: Option<u64>,
    pub uid0: Vec<String>,
    pub shadow: bool,
    pub empty_pw: Vec<String>,
    pub root_pw: Option<String>,
    pub login_users: Vec<String>,
    pub sudo_groups: Vec<(String, Vec<String>)>,
    pub sudoers_read: bool,
    pub nopasswd: Vec<String>,
    pub perms: Vec<(String, u32, String)>,
    pub world_writable: Vec<String>,
    pub ssh_dirs: Vec<SshDir>,
    pub suid_odd: Vec<String>,
    /// The search for them was cut off (time limit, or no `find`): "none found" means nothing then.
    pub suid_partial: bool,
    pub login_defs: BTreeMap<String, String>,
    pub pwq: BTreeMap<String, String>,
    pub pwq_pam: bool,
    pub pw_history: bool,
    /// (user, days since the password was changed, max days (None = never), hash prefix)
    pub pw_accts: Vec<(String, Option<u64>, Option<i64>, String)>,
    pub faillock_bin: bool,
    pub faillock_conf: BTreeMap<String, String>,
    pub faillock_pam: bool,
    pub f2b_bin: bool,
    pub f2b_active: Option<String>,
    pub f2b_jails: Option<String>,
    pub f2b_banned: Option<u32>,
    pub f2b_total: Option<u32>,
    pub failed_src: Option<String>,
    pub failed_n: u32,
    pub accepted_pw: u32,
    pub accepted_key: u32,
    pub failed_ips: Vec<(String, u32)>,
    pub failed_users: Vec<(String, u32)>,
    pub who: Vec<String>,
    pub pm: Option<String>,
    pub reboot: bool,
    pub upgrades: Option<u32>,
    pub security_upgrades: Option<u32>,
    pub apt_stamp: Option<u64>,
    pub unatt_bin: bool,
    pub unatt_on: bool,
    pub listens: Vec<Listen>,
    pub listens_known: bool,
    /// `(proto, port)` published by a container engine: redirected past the host firewall's input rules.
    pub container_ports: BTreeSet<(String, u16)>,
    /// Ports `docker ps` / `podman ps` list as published: `(proto, host address, port)`.
    pub published: Vec<(String, String, u16)>,
    /// The `DOCKER-USER` chain has rules of its own (they are applied to published ports).
    pub docker_user_rules: bool,
    /// Docker was told not to touch the firewall (`"iptables": false`): its ports are filtered like any other.
    pub docker_no_fw: bool,
    pub sysctl: BTreeMap<String, String>,
    pub selinux: Option<String>,
    pub apparmor: bool,
    pub ntp: Option<bool>,
    pub disks: Vec<(String, u32)>,
    /// Disks that are mounted read-only (an install image, a snap, WSL's kernel headers): full is normal there.
    pub disks_ro: Vec<(String, u32)>,
    /// Database servers found on the machine (see `audit_db.rs`).
    pub db: db::DbFacts,
    /// /etc/passwd: (name, uid, gid, home, shell)
    pub accts: Vec<(String, u32, u32, String, String)>,
    /// The comment (GECOS) field of /etc/passwd by account name.
    pub gecos: std::collections::HashMap<String, String>,
    /// (group, gid, members)
    pub groups: Vec<(String, u32, Vec<String>)>,
    /// /etc/shadow, without hashes: name -> (set|locked|empty, last change day, account end day)
    pub sh: BTreeMap<String, (String, Option<u64>, Option<u64>)>,
    pub sudo_rules: Vec<String>,
    /// Accounts the organization part of ESS made (comment field `ESS managed`).
    pub org_accts: Vec<String>,
    /// The organization's name the server has on file (cleaned; empty when it has none).
    pub org_label: String,
    /// The sudo rules in the sudoers files ESS wrote for those accounts.
    pub sudo_org: Vec<String>,
    pub last: BTreeMap<String, String>,
    /// `last` exists and its login record could be read
    pub last_ok: bool,
    pub home_birth: BTreeMap<String, u64>,
    /// user -> every authorized_keys file could be read
    pub ak_files: BTreeMap<String, bool>,
    pub akeys: Vec<(String, AccountKey)>,
    pub sudo_log: Vec<String>,
    pub ufw_ipv6: Option<bool>,
    pub os_id: Option<String>,
    pub os_version: Option<String>,
    /// `Defaults … !authenticate` lines of sudoers
    pub sudo_noauth: Vec<String>,
    /// /etc/sudoers.d and the files in it: (path, mode, owner:group)
    pub sudoers_d: Vec<(String, u32, String)>,
    /// private host keys under /etc/ssh
    pub host_keys: Vec<(String, u32, String)>,
    /// /etc/ssh/sshd_config.d and its `.conf` files
    pub sshd_conf_d: Vec<(String, u32, String)>,
    /// (login account, mode of its home folder)
    pub home_perms: Vec<(String, u32)>,
    /// (account, path) of private keys that lie on the server without a passphrase
    pub plain_keys: Vec<(String, String)>,
    /// package sources used without a signature check
    pub repo_unsigned: Vec<String>,
    /// `running`, `stopped` or `missing` for the audit daemon (auditd); None when the script did not say.
    pub auditd: Option<String>,
    /// (file, how it is set, value) for every `umask` the login files set
    pub umask: Vec<(String, String, u32)>,
    /// (path of the SSH warning banner or `none`, number of non-blank lines in it); None when the script did not say
    pub banner: Option<(String, usize)>,
    /// (/etc/issue, /etc/issue.net, /etc/motd, number of non-blank lines)
    pub issues: Vec<(String, usize)>,
    /// `running`, `stopped` or `missing` for the `at` scheduler; None when the script did not say
    pub at_state: Option<String>,
    /// (path, mode, owner:group, non-blank lines) of /etc/at.allow and /etc/at.deny
    pub at_files: Vec<(String, u32, String, usize)>,
    /// (ClientAliveInterval, ClientAliveCountMax) as written in the sshd config files (each None = not written); None = the script did not say
    pub client_alive: Option<(Option<u32>, Option<u32>)>,
    /// (file, seconds) of every `TMOUT=` the login files set
    pub tmout: Vec<(String, u32)>,
    /// (uid, accounts) that share one UID
    pub dup_uid: Vec<(String, String)>,
    /// root's startup lines that put the current folder (or an empty entry) into PATH
    pub path_dot: Vec<String>,
    /// mode and owner:group of /root
    pub root_home: Option<(u32, String)>,
    /// (path, lines) of .rhosts / hosts.equiv
    pub rhosts: Vec<(String, usize)>,
    /// (path, mode) of login files other users can change
    pub env_perms: Vec<(String, u32)>,
    /// ordinary files below /dev
    pub dev_files: Vec<String>,
    /// log files anybody can change
    pub log_ww: Vec<String>,
    /// mode and owner:group of /var/log
    pub log_dir: Option<(u32, String)>,
    /// `syslog`, `journal` (persistent) or `volatile`; None when unknown
    pub logging: Option<String>,
}

/// `path mode owner:group` (as the script's `stat -c` prints it; the path may hold spaces).
/// One `authorized_keys` line as `ssh-keygen -l` of a current OpenSSH shows it (SHA256), worked out here so that a
/// server with an old ssh-keygen gives the same answer. Options before the key type are passed over.
fn account_key(line: &str) -> Option<AccountKey> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use base64::Engine;
    use sha2::{Digest, Sha256};
    /// The length-prefixed fields of a public key blob.
    fn fields(mut b: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        while b.len() >= 4 {
            let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
            let Some(f) = b[4..].get(..n) else { break };
            out.push(f);
            b = &b[4 + n..];
        }
        out
    }
    let t: Vec<&str> = line.split_whitespace().collect();
    let (at, blob) = (1..t.len()).find_map(|i| {
        let blob = STANDARD.decode(t[i]).ok()?;
        (fields(&blob).first().copied() == Some(t[i - 1].as_bytes())).then_some((i, blob))
    })?;
    let parts = fields(&blob);
    // the size of a number: its bits without the leading zeros
    let width = |n: Option<&&[u8]>| {
        let n: Vec<u8> = n.map(|n| n.iter().copied().skip_while(|b| *b == 0).collect()).unwrap_or_default();
        n.first().map_or(0, |top| n.len() as u32 * 8 - top.leading_zeros())
    };
    let (kind, bits) = match t[at - 1] {
        "ssh-ed25519" => ("ED25519", 256),
        "sk-ssh-ed25519@openssh.com" => ("ED25519-SK", 256),
        "sk-ecdsa-sha2-nistp256@openssh.com" => ("ECDSA-SK", 256),
        "ssh-rsa" => ("RSA", width(parts.get(2))),
        "ssh-dss" => ("DSA", width(parts.get(1))),
        "ecdsa-sha2-nistp256" => ("ECDSA", 256),
        "ecdsa-sha2-nistp384" => ("ECDSA", 384),
        "ecdsa-sha2-nistp521" => ("ECDSA", 521),
        _ => return None,
    };
    Some(AccountKey { bits, kind: kind.to_string(), fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob))), comment: t[at + 1..].join(" ") })
}

fn perm_triplet(v: &str) -> Option<(String, u32, String)> {
    let mut it = v.rsplitn(3, ' ');
    let owner = it.next()?;
    let m = mode(it.next()?)?;
    let path = it.next()?;
    Some((path.to_string(), m, owner.to_string()))
}

fn clip(s: &str) -> String {
    s.trim().chars().take(300).collect()
}

fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.trim().parse().ok()
}

fn mode(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim(), 8).ok()
}

fn split_port(local: &str) -> Option<(String, u16)> {
    let (addr, port) = local.rsplit_once(':')?;
    Some((addr.to_string(), port.parse().ok()?))
}

fn scope_of(addr: &str) -> Scope {
    let a = addr.trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or(a);
    if a == "*" || a == "0.0.0.0" || a == "::" || a.is_empty() {
        Scope::Wild
    } else if a.starts_with("127.") || a == "::1" {
        Scope::Loopback
    } else {
        Scope::Specific
    }
}

/// `users:(("sshd",pid=614,fd=3))` -> `sshd`
/// The host side of `0.0.0.0:3306->3306/tcp, :::8000-8002->8000-8002/tcp, 80/tcp`: `(proto, address, port)`.
pub(crate) fn published_ports(list: &str) -> Vec<(String, String, u16)> {
    let mut out = Vec::new();
    for item in list.split(',') {
        let Some((host, inside)) = item.trim().split_once("->") else { continue };
        let Some((_, proto)) = inside.rsplit_once('/') else { continue };
        let Some((addr, ports)) = host.rsplit_once(':') else { continue };
        let (lo, hi) = ports.split_once('-').unwrap_or((ports, ports));
        let (Ok(lo), Ok(hi)) = (lo.parse::<u16>(), hi.parse::<u16>()) else { continue };
        for port in (lo..=hi).take(100) {
            out.push((proto.to_string(), addr.trim_matches(|c| c == '[' || c == ']').to_string(), port));
        }
    }
    out
}

/// Which listening ports belong to a container engine that redirects them itself. With Docker's proxy switched off
/// (`"userland-proxy": false`) nothing listens for a published port, so those are added from `docker ps`.
fn mark_container_ports(f: &mut Facts) {
    if f.docker_no_fw {
        return;
    }
    let loopback = |a: &str| a.starts_with("127.") || a == "::1";
    for (proto, addr, port) in f.published.clone() {
        if loopback(&addr) {
            continue;
        }
        if !f.listens.iter().any(|l| l.proto == proto && l.port == port && l.scope != Scope::Loopback) {
            let v6 = addr.contains(':');
            let scope = if addr == "0.0.0.0" || addr == "::" { Scope::Wild } else { Scope::Specific };
            f.listens.push(Listen { proto: proto.clone(), scope, port, process: Some("docker".into()), v6, addr });
            f.listens_known = true;
        }
        f.container_ports.insert((proto, port));
    }
    // without `docker ps` (not on the PATH) the engine's own listener still shows what it is (netstat cuts the name short)
    for l in &f.listens {
        if l.scope != Scope::Loopback && l.process.as_deref().is_some_and(|p| p.starts_with("docker-pr") || p == "conmon") {
            f.container_ports.insert((l.proto.clone(), l.port));
        }
    }
}

/// [`cover`], knowing that a container's published port is not stopped by what the firewall says about incoming
/// connections. The second value is true when that changed the answer.
fn cover_port(f: &Facts, fw: Option<&FirewallStatus>, port: u16, proto: &str) -> (Cover, bool) {
    let here = cover(fw, port, proto);
    if !matches!(here, Cover::Closed | Cover::Limited) || !f.container_ports.contains(&(proto.to_string(), port)) {
        return (here, false);
    }
    (if f.docker_user_rules { Cover::Unknown } else { Cover::Open }, true)
}

fn process_of(text: &str) -> Option<String> {
    let i = text.find("((\"")?;
    let rest = &text[i + 3..];
    let end = rest.find('"')?;
    let p = &rest[..end];
    (!p.is_empty()).then(|| p.to_string())
}

impl Facts {
    /// The environment name for "does not apply here" notes (`WSL`, `컨테이너`), when it is one of those.
    pub(crate) fn env_label(&self) -> Option<&'static str> {
        match self.env.as_deref() {
            Some("wsl") => Some("WSL"),
            Some("container") => Some("컨테이너"),
            _ => None,
        }
    }

    /// Is everything a part of the report reads here? A finished check has it all; a cut-off one only what ran to its end.
    pub(crate) fn reached(&self, stage: &str) -> bool {
        self.complete || self.stages.iter().any(|s| s == stage)
    }
}

pub(crate) fn parse_facts(out: &str) -> Facts {
    let mut f = Facts::default();
    for l in out.replace('\r', "").lines() {
        let l = l.trim_end();
        if !l.starts_with("ESS_") {
            if !l.trim().is_empty() {
                f.noise.push(clip(l.trim()));
                if f.noise.len() > 3 {
                    f.noise.remove(0);
                }
            }
            continue;
        }
        if l == "ESS_END" {
            f.complete = true;
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        if !k.starts_with("ESS_") {
            continue;
        }
        let v = clip(v);
        // the exit code the wrapper adds at the very end is not a place the check stopped at
        if k == "ESS_RC" {
            f.rc = v.trim().parse().ok();
            continue;
        }
        // "this part of the script is done": a check that was cut off still has every part that came before
        if k == "ESS_STAGE" {
            f.stages.push(v.trim().to_string());
            continue;
        }
        f.last_key = k["ESS_".len()..].to_string();
        f.raw.entry(k["ESS_".len()..].to_string()).or_default().push(v.clone());
        match k {
            "ESS_UID" => f.root = v == "0",
            "ESS_OS" => f.os = Some(v).filter(|s| !s.is_empty()),
            "ESS_KERNEL" => f.kernel = Some(v).filter(|s| !s.is_empty()),
            "ESS_ENV" => f.env = Some(v).filter(|s| s == "wsl" || s == "container"),
            "ESS_NOW" => f.now = num(&v),
            "ESS_UID0" => f.uid0.push(v),
            "ESS_SHADOW" => f.shadow = true,
            "ESS_LOGINDEFS" => {
                if let Some((a, b)) = v.split_once('=') {
                    f.login_defs.insert(a.to_string(), b.to_string());
                }
            }
            "ESS_PWQ" => {
                if let Some((a, b)) = v.split_once('=') {
                    f.pwq.insert(a.to_string(), b.to_string());
                }
            }
            "ESS_PWQ_PAM" => f.pwq_pam = true,
            "ESS_PWHIST" => f.pw_history = true,
            "ESS_PWACCT" => {
                let t: Vec<&str> = v.split_whitespace().collect();
                if t.len() == 4 {
                    f.pw_accts.push((t[0].to_string(), t[1].parse().ok(), t[2].parse().ok(), t[3].to_string()));
                }
            }
            "ESS_EMPTYPW" => f.empty_pw.push(v),
            "ESS_ROOTPW" => f.root_pw = Some(v),
            "ESS_LOGINUSER" => f.login_users.push(v),
            "ESS_SUDOGRP" => {
                if let Some((g, members)) = v.split_once(':') {
                    f.sudo_groups.push((g.to_string(), members.split(',').filter(|m| !m.is_empty()).map(str::to_string).collect()));
                }
            }
            "ESS_SUDOERS_READ" => f.sudoers_read = true,
            "ESS_NOPASSWD" => f.nopasswd.push(v),
            "ESS_PERM" => {
                let p: Vec<&str> = v.split(' ').collect();
                if let [path, m, owner] = p[..] {
                    if let Some(m) = mode(m) {
                        f.perms.push((path.to_string(), m, owner.to_string()));
                    }
                }
            }
            "ESS_WW" => f.world_writable.push(v),
            "ESS_SSHDIR" => {
                let p: Vec<&str> = v.split(' ').collect();
                if let [user, d, m, n] = p[..] {
                    f.ssh_dirs.push(SshDir { user: user.to_string(), dir_mode: mode(d), keys_mode: mode(m), keys: num(n) });
                }
            }
            "ESS_SUID_ODD" => f.suid_odd.push(v),
            "ESS_SUID_PARTIAL" => f.suid_partial = true,
            "ESS_FAILLOCK_BIN" => f.faillock_bin = true,
            "ESS_FAILLOCK_CONF" | "ESS_FAILLOCK_OPT" => {
                if let Some((a, b)) = v.split_once('=') {
                    f.faillock_conf.insert(a.to_string(), b.to_string());
                }
            }
            "ESS_FAILLOCK_PAM" => f.faillock_pam = true,
            "ESS_F2B_BIN" => f.f2b_bin = true,
            "ESS_F2B_ACTIVE" => f.f2b_active = Some(v),
            "ESS_F2B_JAILS" => f.f2b_jails = Some(v),
            "ESS_F2B_BANNED" => f.f2b_banned = num(&v),
            "ESS_F2B_TOTAL" => f.f2b_total = num(&v),
            "ESS_FAILED_SRC" => f.failed_src = Some(v),
            "ESS_FAILED_N" => f.failed_n = num(&v).unwrap_or(0),
            "ESS_ACCEPTED_PW" => f.accepted_pw = num(&v).unwrap_or(0),
            "ESS_ACCEPTED_KEY" => f.accepted_key = num(&v).unwrap_or(0),
            "ESS_FAILED_IP" | "ESS_FAILED_USER" => {
                if let Some((who, n)) = v.rsplit_once(' ') {
                    if let Some(n) = num(n) {
                        if k == "ESS_FAILED_IP" { f.failed_ips.push((who.to_string(), n)) } else { f.failed_users.push((who.to_string(), n)) }
                    }
                }
            }
            "ESS_WHO" => f.who.push(v),
            "ESS_ACCT" => {
                let p: Vec<&str> = v.splitn(5, ':').collect();
                if let [name, uid, gid, home, shell] = p[..] {
                    if let (Ok(uid), Ok(gid)) = (uid.parse(), gid.parse()) {
                        f.accts.push((name.to_string(), uid, gid, home.to_string(), shell.to_string()));
                    }
                }
            }
            "ESS_GECOS" => {
                if let Some((n, c)) = v.split_once(':') {
                    f.gecos.insert(n.to_string(), c.chars().take(120).collect());
                }
            }
            "ESS_GRP" => {
                let p: Vec<&str> = v.split(':').collect();
                if p.len() >= 3 {
                    if let Ok(gid) = p[2].parse() {
                        let members = p.get(3).map(|m| m.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect()).unwrap_or_default();
                        f.groups.push((p[0].to_string(), gid, members));
                    }
                }
            }
            "ESS_SH" => {
                let p: Vec<&str> = v.split(':').collect();
                if p.len() >= 2 {
                    f.sh.insert(p[0].to_string(), (p[1].to_string(), p.get(2).and_then(|x| x.parse().ok()), p.get(3).and_then(|x| x.parse().ok())));
                }
            }
            "ESS_SUDORULE" => f.sudo_rules.push(v),
            "ESS_ORGACCT" => f.org_accts.push(v),
            "ESS_ORGNAME" => f.org_label = crate::orgsrv::clean_org_label(&v),
            "ESS_SUDO_ORG" => f.sudo_org.push(v),
            "ESS_LASTCMD" => f.last_ok = true,
            "ESS_LAST" => {
                if let Some((u, l)) = v.split_once('|') {
                    let rest = l.trim().strip_prefix(u).unwrap_or(l).split_whitespace().collect::<Vec<_>>().join(" ");
                    f.last.insert(u.to_string(), rest);
                }
            }
            "ESS_HOMEBIRTH" => {
                if let Some((u, b)) = v.split_once(' ') {
                    if let Ok(b) = b.trim().parse() {
                        f.home_birth.insert(u.to_string(), b);
                    }
                }
            }
            "ESS_AKFILE" => {
                if let Some((u, st)) = v.split_once('|') {
                    let ok = st == "ok";
                    let e = f.ak_files.entry(u.to_string()).or_insert(true);
                    *e = *e && ok;
                }
            }
            "ESS_AK" => {
                // "user|256 SHA256:abc comment words (ED25519)"
                if let Some((u, l)) = v.split_once('|') {
                    let t: Vec<&str> = l.split_whitespace().collect();
                    if t.len() >= 3 {
                        let kind = t[t.len() - 1].trim_start_matches('(').trim_end_matches(')').to_string();
                        let comment = t[2..t.len() - 1].join(" ");
                        f.akeys.push((u.to_string(), AccountKey { bits: t[0].parse().unwrap_or(0), kind, fingerprint: t[1].to_string(), comment: if comment == "no comment" { String::new() } else { comment } }));
                    }
                }
            }
            "ESS_AKL" => {
                if let Some((u, k)) = v.split_once('|').and_then(|(u, l)| Some((u, account_key(l)?))) {
                    f.akeys.push((u.to_string(), k));
                }
            }
            "ESS_SUDOLOG" => f.sudo_log.push(v),
            "ESS_UFW_IPV6" => f.ufw_ipv6 = Some(v.trim().eq_ignore_ascii_case("yes")),
            "ESS_OSID" => f.os_id = Some(v.to_ascii_lowercase()).filter(|s| !s.is_empty()),
            "ESS_OSVER" => f.os_version = Some(v).filter(|s| !s.is_empty()),
            "ESS_SUDO_NOAUTH" => f.sudo_noauth.push(v),
            "ESS_SUDOERSD" => f.sudoers_d.extend(perm_triplet(&v)),
            "ESS_HOSTKEY" => f.host_keys.extend(perm_triplet(&v)),
            "ESS_SSHCONFD" => f.sshd_conf_d.extend(perm_triplet(&v)),
            "ESS_HOMEPERM" => {
                if let Some((u, m)) = v.split_once(' ') {
                    if let Some(m) = mode(m) {
                        f.home_perms.push((u.to_string(), m));
                    }
                }
            }
            "ESS_PLAINKEY" => {
                if let Some((u, path)) = v.split_once(' ') {
                    f.plain_keys.push((u.to_string(), path.to_string()));
                }
            }
            "ESS_REPOSIG" => f.repo_unsigned.push(v),
            "ESS_AUDITD" => f.auditd = Some(v),
            "ESS_UMASK" => {
                let p: Vec<&str> = v.split(' ').collect();
                if let [file, how, val] = p[..] {
                    if let Ok(m) = u32::from_str_radix(val, 8) {
                        f.umask.push((file.to_string(), how.to_string(), m & 0o777));
                    }
                }
            }
            "ESS_BANNER" => {
                if let Some((path, n)) = v.rsplit_once(' ') {
                    f.banner = Some((path.to_string(), num::<usize>(n).unwrap_or(0)));
                }
            }
            "ESS_ISSUE" => {
                if let Some((path, n)) = v.rsplit_once(' ') {
                    f.issues.push((path.to_string(), num::<usize>(n).unwrap_or(0)));
                }
            }
            "ESS_CLIENTALIVE" => {
                if let Some((a, b)) = v.split_once(' ') {
                    f.client_alive = Some((num::<u32>(a), num::<u32>(b)));
                }
            }
            "ESS_TMOUT" => {
                if let Some((file, n)) = v.rsplit_once(' ') {
                    if let Some(n) = num::<u32>(n) {
                        f.tmout.push((file.to_string(), n));
                    }
                }
            }
            "ESS_DUPUID" => {
                if let Some((u, who)) = v.split_once(' ') {
                    f.dup_uid.push((u.to_string(), who.to_string()));
                }
            }
            "ESS_PATHDOT" => f.path_dot.push(v),
            "ESS_ROOTHOME" => {
                if let Some((m, o)) = v.split_once(' ') {
                    if let Some(m) = mode(m) {
                        f.root_home = Some((m, o.to_string()));
                    }
                }
            }
            "ESS_RHOSTS" => {
                if let Some((path, n)) = v.rsplit_once(' ') {
                    f.rhosts.push((path.to_string(), num::<usize>(n).unwrap_or(0)));
                }
            }
            "ESS_ENVPERM" => {
                if let Some((path, m)) = v.rsplit_once(' ') {
                    if let Some(m) = mode(m) {
                        f.env_perms.push((path.to_string(), m));
                    }
                }
            }
            "ESS_DEVFILE" => f.dev_files.push(v),
            "ESS_LOGWW" => f.log_ww.push(v),
            "ESS_LOGDIR" => {
                if let Some((m, o)) = v.split_once(' ') {
                    if let Some(m) = mode(m) {
                        f.log_dir = Some((m, o.to_string()));
                    }
                }
            }
            "ESS_LOGGING" => f.logging = Some(v),
            "ESS_AT" => f.at_state = Some(v),
            "ESS_ATFILE" => {
                let p: Vec<&str> = v.split(' ').collect();
                if let [path, m, owner, n] = p[..] {
                    if let Some(m) = mode(m) {
                        f.at_files.push((path.to_string(), m, owner.to_string(), num::<usize>(n).unwrap_or(0)));
                    }
                }
            }
            "ESS_PM" => f.pm = Some(v),
            "ESS_REBOOT" => f.reboot = true,
            "ESS_UPG_N" => f.upgrades = num(&v),
            "ESS_UPG_SEC" => f.security_upgrades = num(&v),
            "ESS_APT_STAMP" => f.apt_stamp = num(&v),
            "ESS_UNATT_BIN" => f.unatt_bin = true,
            "ESS_UNATT_ON" => f.unatt_on = true,
            "ESS_CPORTS" => f.published.extend(published_ports(&v)),
            "ESS_DOCKERUSER" => f.docker_user_rules = true,
            "ESS_DOCKERNOFW" => f.docker_no_fw = true,
            "ESS_LISTEN" => {
                // ss: Netid State Recv-Q Send-Q Local:Port Peer:Port [Process]
                let p: Vec<&str> = v.split_whitespace().collect();
                if p.len() >= 5 {
                    if let Some((addr, port)) = split_port(p[4]) {
                        f.listens_known = true;
                        let v6 = addr.starts_with('[') || addr == "*";
                        f.listens.push(Listen { proto: p[0].trim_end_matches('6').to_string(), scope: scope_of(&addr), port, process: process_of(&v), v6, addr });
                    }
                }
            }
            "ESS_NETSTAT" => {
                // netstat: Proto Recv-Q Send-Q Local Foreign [State] [PID/Program]
                let p: Vec<&str> = v.split_whitespace().collect();
                if p.len() >= 4 {
                    if let Some((addr, port)) = split_port(p[3]) {
                        f.listens_known = true;
                        // "812/nginx: master": the token that starts with the PID and a slash
                        let process = p
                            .iter()
                            .rev()
                            .find_map(|t| t.split_once('/').filter(|(pid, _)| !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit())))
                            .map(|(_, n)| n.trim_end_matches(':').to_string())
                            .filter(|n| !n.is_empty());
                        f.listens.push(Listen { proto: p[0].trim_end_matches('6').to_string(), scope: scope_of(&addr), port, process, v6: p[0].ends_with('6'), addr });
                    }
                }
            }
            "ESS_PROCNET" => {
                let p: Vec<&str> = v.split(' ').collect();
                if let [proto, scope, port] = p[..] {
                    if let Some(port) = num::<u16>(port) {
                        f.listens_known = true;
                        let scope = match scope {
                            "wild" => Scope::Wild,
                            "lo" => Scope::Loopback,
                            _ => Scope::Specific,
                        };
                        f.listens.push(Listen { proto: proto.trim_end_matches('6').to_string(), scope, port, process: None, v6: proto.ends_with('6'), addr: String::new() });
                    }
                }
            }
            "ESS_SYSCTL" => {
                if let Some((a, b)) = v.split_once(' ') {
                    f.sysctl.insert(a.to_string(), b.trim().to_string());
                }
            }
            "ESS_SELINUX" => f.selinux = Some(v).filter(|s| !s.is_empty()),
            "ESS_APPARMOR" => f.apparmor = true,
            "ESS_NTP" => f.ntp = match v.as_str() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            },
            k if k.starts_with("ESS_DB_") => db::parse_line(&mut f.db, k, &v),
            "ESS_DISK" => {
                let (v, ro) = match v.strip_suffix(" ro") {
                    Some(rest) => (rest.to_string(), true),
                    None => (v.clone(), false),
                };
                if let Some((m, p)) = v.rsplit_once(' ') {
                    if let Some(p) = num::<u32>(p.trim_end_matches('%')) {
                        if ro {
                            f.disks_ro.push((m.to_string(), p));
                        } else {
                            f.disks.push((m.to_string(), p));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    mark_container_ports(&mut f);
    f
}

// ---------------------------------------------------------------------------------------------
// Firewall rules vs. ports
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cover {
    /// Reachable from anywhere (no firewall, or an allow rule for everyone).
    Open,
    /// Reachable only from certain addresses.
    Limited,
    /// Blocked by the firewall.
    Closed,
    /// A rule is written in a way we cannot read (application profile, unknown service).
    Unknown,
}

fn service_ports(name: &str) -> Option<&'static [u16]> {
    Some(match name {
        "ssh" => &[22],
        "http" => &[80],
        "https" => &[443],
        "mysql" => &[3306],
        "postgresql" => &[5432],
        "dns" => &[53],
        "smtp" => &[25],
        "ftp" => &[21],
        "cockpit" => &[9090],
        "samba" => &[139, 445],
        "nfs" => &[2049],
        "dhcpv6-client" => &[546],
        _ => return None,
    })
}

/// Does the rule target `to` (as the firewall lists it) cover `port`/`proto`?
/// `None`: cannot tell.
fn covers(to: &str, port: u16, proto: &str) -> Option<bool> {
    let to = to.trim();
    if to.is_empty() || to.eq_ignore_ascii_case("anywhere") {
        return Some(true);
    }
    let (ports, p) = match to.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (to, None),
    };
    if let Some(p) = p {
        if (p == "tcp" || p == "udp") && p != proto {
            return Some(false);
        }
    }
    if ports.chars().all(|c| c.is_ascii_digit() || matches!(c, ',' | ':' | '-')) && !ports.is_empty() {
        for part in ports.split(',') {
            let hit = match part.split_once([':', '-']) {
                Some((a, b)) => match (a.parse::<u16>(), b.parse::<u16>()) {
                    (Ok(a), Ok(b)) => (a..=b).contains(&port),
                    _ => return None,
                },
                None => part.parse::<u16>().map(|x| x == port).unwrap_or(false),
            };
            if hit {
                return Some(true);
            }
        }
        return Some(false);
    }
    if p.is_none() {
        if let Some(list) = service_ports(ports) {
            return Some(list.contains(&port));
        }
    }
    None
}

/// No ufw/firewalld, but nftables or iptables is there: somebody manages the firewall by hand. ESS
/// cannot read those rules, so it must not claim "there is no firewall".
pub(crate) fn raw_firewall(fw: &FirewallStatus) -> bool {
    fw.backend.is_none() && matches!(fw.admin, Admin::Root | Admin::Sudo) && fw.tools.iter().any(|t| t == "nft" || t == "iptables")
}

pub(crate) fn cover(fw: Option<&FirewallStatus>, port: u16, proto: &str) -> Cover {
    let Some(fw) = fw else { return Cover::Unknown };
    if raw_firewall(fw) {
        return Cover::Unknown;
    }
    // nftables / iptables have no off switch: with the default "accept" they still block what a rule says.
    if rule_based(fw) {
        return in_order(fw, port, proto);
    }
    // ufw / firewalld off = nothing is blocked.
    if fw.backend.is_none() || !fw.active {
        return Cover::Open;
    }
    let mut open = false;
    let mut limited = false;
    let mut unreadable = false;
    for r in &fw.rules {
        let act = r.action.to_ascii_lowercase();
        let allow = act.starts_with("allow") || act.starts_with("accept");
        let deny = act.starts_with("deny") || act.starts_with("reject") || act.starts_with("drop");
        if !allow && !deny {
            continue;
        }
        match covers(&r.to, port, proto) {
            Some(true) => {
                if deny {
                    return Cover::Closed;
                }
                if r.from == "Anywhere" || r.from.is_empty() {
                    open = true;
                } else {
                    limited = true;
                }
            }
            Some(false) => {}
            None => unreadable = true,
        }
    }
    if open {
        return Cover::Open;
    }
    if limited {
        return Cover::Limited;
    }
    let default_deny = fw.default_in.as_deref().is_some_and(crate::firewall::denies_by_default);
    if default_deny {
        if unreadable { Cover::Unknown } else { Cover::Closed }
    } else {
        Cover::Open
    }
}

fn rule_based(fw: &FirewallStatus) -> bool {
    matches!(fw.backend, Some(crate::firewall::FwBackend::Nftables | crate::firewall::FwBackend::Iptables))
}

fn from_everyone(from: &str) -> bool {
    from.is_empty() || from == "Anywhere"
}

/// iptables with the whole table at hand: jumps into other chains are followed, as the kernel does.
fn followed(fw: &FirewallStatus, port: u16, proto: &str) -> Option<Cover> {
    use crate::iptwalk::{reach, Reach};
    if fw.backend != Some(crate::firewall::FwBackend::Iptables) {
        return None;
    }
    let card = fw.card.as_deref();
    let (v4, _) = reach(&fw.table4, port, proto, card)?;
    // IPv4 first; a port an IPv6 rule opens to everyone is reachable all the same.
    if matches!(v4, Reach::Closed | Reach::Limited) && reach(&fw.table6, port, proto, card) == Some((Reach::Open, true)) {
        return Some(Cover::Open);
    }
    Some(match v4 {
        Reach::Open => Cover::Open,
        Reach::Limited => Cover::Limited,
        Reach::Closed => Cover::Closed,
        Reach::Unknown => Cover::Unknown,
    })
}

/// nftables / iptables chains: the first rule that matches decides, and the policy gets what is left.
/// A rule that cannot be read (or a jump into another chain) only makes the answer unsure when it could
/// have changed it.
fn in_order(fw: &FirewallStatus, port: u16, proto: &str) -> Cover {
    if let Some(c) = followed(fw, port, proto) {
        return c;
    }
    // IPv4 first; a port the IPv6 chain opens to everyone is reachable all the same.
    let v4 = walk(fw, false, port, proto).unwrap_or_else(|(limited, maybe_allow, maybe_deny)| {
        if fw.default_in.as_deref().is_some_and(crate::firewall::denies_by_default) {
            if maybe_allow { Cover::Unknown } else if limited { Cover::Limited } else { Cover::Closed }
        } else if maybe_deny {
            Cover::Unknown
        } else {
            Cover::Open
        }
    });
    if matches!(v4, Cover::Closed | Cover::Limited) && walk(fw, true, port, proto) == Ok(Cover::Open) {
        return Cover::Open;
    }
    v4
}

/// The verdict of the first rule of one family that decides for everyone; `Err((an address is let in,
/// an unread rule might accept, might drop))` when the chain runs to its end.
fn walk(fw: &FirewallStatus, v6: bool, port: u16, proto: &str) -> std::result::Result<Cover, (bool, bool, bool)> {
    let (mut limited, mut maybe_allow, mut maybe_deny) = (false, false, false);
    for r in fw.rules.iter().filter(|r| r.v6 == v6) {
        if let Some(target) = r.action.strip_prefix("→ ") {
            if !crate::firewall::passes_by(target) && covers(&r.to, port, proto) != Some(false) {
                (maybe_allow, maybe_deny) = (true, true);
            }
            continue;
        }
        let act = r.action.to_ascii_lowercase();
        let allow = act.starts_with("allow") || act.starts_with("accept");
        let deny = act.starts_with("deny") || act.starts_with("reject") || act.starts_with("drop");
        if !allow && !deny {
            continue;
        }
        match covers(&r.to, port, proto) {
            Some(false) => {}
            None => {
                maybe_allow |= allow;
                maybe_deny |= deny;
            }
            Some(true) if !from_everyone(&r.from) => limited |= allow,
            Some(true) if allow => return Ok(if maybe_deny { Cover::Unknown } else { Cover::Open }),
            Some(true) => return Ok(if maybe_allow { Cover::Unknown } else if limited { Cover::Limited } else { Cover::Closed }),
        }
    }
    Err((limited, maybe_allow, maybe_deny))
}

/// Policy "accept", but the chain ends everything else with a drop / reject for everyone: the same as a
/// "block" default.
pub(crate) fn ends_in_deny(fw: &FirewallStatus) -> bool {
    use crate::iptwalk::Reach;
    // with the whole table: is a port nobody would name shut by a rule?
    if fw.backend == Some(crate::firewall::FwBackend::Iptables) {
        if let Some((r, by_rule)) = crate::iptwalk::reach(&fw.table4, 65533, "tcp", fw.card.as_deref()) {
            return by_rule && matches!(r, Reach::Closed | Reach::Limited);
        }
    }
    rule_based(fw)
        && fw
            .rules
            .iter()
            .filter(|r| !r.v6 && r.to == "Anywhere" && from_everyone(&r.from))
            .find_map(|r| match r.action.as_str() {
                "ALLOW" => Some(false),
                "DENY" | "REJECT" => Some(true),
                _ => None,
            })
            .unwrap_or(false)
}

/// Is anything being blocked by default, and is the firewall "on".
pub(crate) fn blocks_rest(fw: &FirewallStatus) -> bool {
    fw.default_in.as_deref().is_some_and(crate::firewall::denies_by_default) || ends_in_deny(fw)
}

pub(crate) fn switched_on(fw: &FirewallStatus) -> bool {
    fw.active || ends_in_deny(fw)
}

// ---------------------------------------------------------------------------------------------
// Judging
// ---------------------------------------------------------------------------------------------

fn check(grade: Grade, title: impl Into<String>, detail: impl Into<String>) -> Check {
    Check { grade, title: title.into(), detail: detail.into(), fix: None, page: None, tool: None, remedies: Vec::new(), covers: 0, merged: Vec::new(), evidence: None }
}

impl Check {
    fn kisa(mut self, item: u8) -> Self {
        self.covers = item;
        self
    }
    fn fix(mut self, text: &str) -> Self {
        self.fix = Some(text.to_string());
        self
    }
    fn remedy(mut self, r: crate::remedy::Remedy) -> Self {
        self.remedies.push(r);
        self
    }
    fn maybe(self, r: Option<crate::remedy::Remedy>) -> Self {
        match r {
            Some(r) => self.remedy(r),
            None => self,
        }
    }
    fn tool(mut self, cmd: &str) -> Self {
        self.page = Some("tools".to_string());
        self.tool = Some(cmd.to_string());
        self
    }

    fn page(mut self, page: &str) -> Self {
        self.page = Some(page.to_string());
        self
    }
}

fn list(items: &[String], max: usize) -> String {
    if items.len() <= max {
        items.join(", ")
    } else {
        format!("{} 외 {}개", items[..max].join(", "), items.len() - max)
    }
}

fn effective<'a>(ssh: Option<&'a SshdStatus>, key: &str) -> Option<&'a str> {
    ssh?.effective.as_ref()?.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Is SSH password login on? `None` when the SSH settings could not be read.
///
/// A password can be typed in two ways: `PasswordAuthentication`, and keyboard-interactive which, with
/// `UsePAM`, asks for the very same password (Ubuntu keeps it on even when `PasswordAuthentication no`).
/// `AuthenticationMethods` that name neither of them close both.
fn password_login(ssh: Option<&SshdStatus>) -> Option<bool> {
    let pa = effective(ssh, "passwordauthentication")? == "yes";
    let kbd = effective(ssh, "kbdinteractiveauthentication").or_else(|| effective(ssh, "challengeresponseauthentication")) == Some("yes");
    let pam = effective(ssh, "usepam") == Some("yes");
    if let Some(m) = effective(ssh, "authenticationmethods") {
        if m != "any" && !m.contains("password") && !m.contains("keyboard-interactive") {
            return Some(false);
        }
    }
    Some(pa || (kbd && pam))
}

fn ssh_section(ssh: Option<&SshdStatus>, privileged: bool) -> Section {
    let mut checks = Vec::new();
    match ssh {
        Some(s) if s.effective.is_some() => {
            for f in &s.findings {
                let grade = match f.level {
                    Level::Good => Grade::Good,
                    Level::Info => Grade::Info,
                    Level::Warn => Grade::Warn,
                    Level::Bad => Grade::Bad,
                };
                let mut c = check(grade, f.title.clone(), f.detail.clone());
                c = match f.title.as_str() {
                    "비밀번호 로그인 가능" => c.remedy(Remedy::password_login_off()),
                    "빈 비밀번호 허용" => c.remedy(Remedy::sshd("빈 비밀번호 막기", &[("PermitEmptyPasswords", "no")], &["sshd 설정에 PermitEmptyPasswords no 를 씁니다.", "비밀번호가 비어 있는 계정으로는 더 이상 들어올 수 없습니다.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])),
                    "root로 바로 로그인 가능" => c.remedy(Remedy::sshd("root 로그인 막기", &[("PermitRootLogin", "no")], &["sshd 설정에 PermitRootLogin no 를 씁니다.", "root 로는 직접 들어올 수 없게 되고, 일반 계정으로 들어와 sudo 를 써야 합니다. 이 앱이 지금 root 로 접속 중이면 막히므로 먼저 일반 계정으로 바꾸세요.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])),
                    "사용자가 접속 환경 변수를 바꿀 수 있음" => c.remedy(Remedy::sshd("환경 변수 변경 막기", &[("PermitUserEnvironment", "no")], &["sshd 설정에 PermitUserEnvironment no 를 씁니다.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])),
                    "약한 암호 방식이 허용되어 있음" => match s.effective.as_deref().map(crate::sshd::weak_algo_fix).filter(|v| !v.is_empty()) {
                        Some(fix) => {
                            let settings: Vec<(&str, &str)> = fix.iter().map(|(k, _, rec)| (*k, rec.as_str())).collect();
                            let params = fix.iter().map(|(k, now, rec)| Param::list(k, k, rec, Some(now))).collect();
                            let mut preview: Vec<String> = vec![
                                "sshd 설정에 Ciphers · MACs · KexAlgorithms 줄을 씁니다(약한 방식이 남아 있는 것만).".into(),
                                "추천값은 지금 허용 중인 목록에서 아래의 약한 방식만 뺀 것입니다. 이 서버가 지원하는 안전한 방식은 그대로 남습니다.".into(),
                            ];
                            for (k, now, rec) in &fix {
                                let keep: std::collections::HashSet<&str> = rec.split(',').collect();
                                for a in now.split(',').filter(|a| !keep.contains(a)) {
                                    preview.push(format!("빼는 것 · {k} {a} — {}", crate::sshd::weak_reason(a)));
                                }
                            }
                            preview.push("아주 오래된 SSH 프로그램·장비는 이 서버에 접속하지 못할 수 있습니다(새 방식을 지원하지 않는 경우). 새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다.".into());
                            let preview: Vec<&str> = preview.iter().map(String::as_str).collect();
                            c.remedy(
                                Remedy::sshd("약한 방식 빼기", &settings, &preview)
                                .with_params("/etc/ssh/sshd_config.d/00-ess.conf", params),
                            )
                        }
                        None => c,
                    },
                    _ => c,
                };
                if matches!(grade, Grade::Warn | Grade::Bad) && c.remedies.is_empty() {
                    c = c.fix("서버 목록에서 이 서버를 우클릭 → 'SSH 설정'에서 값을 골라 바꿀 수 있습니다(바꾸기 전 백업, 실패하면 자동 복구).");
                }
                if f.title.starts_with("root") {
                    c = c.kisa(1);
                }
                checks.push(c);
            }
            extra::ssh_extra_checks(ssh, &mut checks);
        }
        Some(s) if s.sshd_path.is_none() && !matches!(s.admin, Admin::NeedPassword | Admin::WrongPassword | Admin::NoSudo) => {
            checks.push(check(Grade::Info, "이 서버에서 sshd 를 찾지 못했습니다", "SSH 서버 프로그램이 없거나 일반적인 위치에 없습니다."));
        }
        _ => {
            let why = match ssh.map(|s| &s.admin) {
                // the reason sshd itself or sudo gave, when there is one
                Some(a @ Admin::Failed(_)) => format!("sshd 설정을 읽지 못했습니다. {}", admin_text(a)),
                _ if privileged => "sshd 설정을 읽지 못했습니다.".to_string(),
                _ => "SSH 설정의 실제 적용값은 관리자 권한이 있어야 읽을 수 있습니다.".to_string(),
            };
            checks.push(check(Grade::Unknown, "SSH 설정을 확인하지 못했습니다", why));
        }
    }
    Section { id: "ssh".into(), title: "SSH 설정".into(), checks }
}

fn firewall_section(fw: Option<&FirewallStatus>) -> Section {
    let mut checks = Vec::new();
    match fw {
        None => checks.push(check(Grade::Unknown, "방화벽을 확인하지 못했습니다", "읽는 중 문제가 생겼습니다.")),
        Some(f) if !matches!(f.admin, Admin::Root | Admin::Sudo) => {
            checks.push(check(Grade::Unknown, "방화벽을 확인하지 못했습니다", "방화벽은 관리자 권한이 있어야 읽을 수 있습니다. 접속 계정에 sudo 권한이 있어야 합니다(비밀번호를 묻는 sudo 라면 계정 관리에서 접속 계정의 비밀번호를 보관해 주세요)."));
        }
        Some(f) if raw_firewall(f) => {
            let tools: Vec<&str> = f.tools.iter().map(String::as_str).filter(|t| matches!(*t, "nft" | "iptables")).collect();
            checks.push(check(
                Grade::Info,
                "nftables/iptables 규칙을 읽지 못했습니다",
                format!("ufw·firewalld 는 없고 {} 가 있지만 규칙을 읽지 못했습니다(커널 모듈이나 권한 문제일 수 있습니다). 방화벽이 켜져 있는지, 어떤 포트를 막는지 확인하지 못했습니다. 서버에서 직접 확인하세요(sudo nft list ruleset 또는 sudo iptables -S).", tools.join("·")),
            ));
        }
        Some(f) if f.backend.is_none() => {
            checks.push(
                check(Grade::Warn, "방화벽 프로그램이 없습니다", "ufw·firewalld 가 설치되어 있지 않아 모든 포트가 서버 안의 프로그램 설정에만 맡겨져 있습니다.")
                    .fix("방화벽 메뉴에서 ufw 를 설치하고 켤 수 있습니다(켜기 전에는 아무것도 막지 않으며, SSH 포트는 먼저 허용됩니다).")
                    .page("firewall"),
            );
        }
        Some(f) => {
            if !switched_on(f) {
                checks.push(
                    check(Grade::Warn, "방화벽이 꺼져 있습니다", "허용하지 않은 포트도 모두 열려 있는 상태입니다. 공유기 뒤의 집 안 장비라면 위험이 작지만, 인터넷에 직접 연결된 서버라면 켜는 것이 좋습니다.")
                        .fix("방화벽 메뉴에서 '켜기'를 누르면 SSH 포트를 먼저 허용한 뒤 켭니다.")
                        .page("firewall"),
                );
            } else {
                if blocks_rest(f) {
                    checks.push(check(Grade::Good, "방화벽이 켜져 있고 기본이 '차단'입니다", format!("허용한 것만 통과합니다. 규칙 {}개.", f.rules.len())));
                } else {
                    checks.push(
                        check(Grade::Warn, "방화벽은 켜져 있지만 들어오는 연결의 기본이 '허용'입니다", "차단 규칙을 넣은 것만 막힙니다. 기본을 차단으로 바꾸고 필요한 포트만 허용하는 것이 안전합니다.")
                            .fix("방화벽 메뉴에서 필요한 포트를 허용한 뒤, 서버에서 기본 정책을 '차단'으로 바꾸세요(sudo ufw default deny incoming).")
                            .page("firewall"),
                    );
                }
                if let Some(c) = rules_check(f) {
                    checks.push(c);
                }
                let ssh_open = if rule_based(f) {
                    f.ssh_ports.iter().any(|p| cover(Some(f), *p, "tcp") == Cover::Open)
                } else {
                    f.rules.iter().any(|r| r.action.to_ascii_lowercase().starts_with("allow") && r.from == "Anywhere" && f.ssh_ports.iter().any(|p| covers(&r.to, *p, "tcp") == Some(true)))
                };
                if ssh_open {
                    checks.push(check(Grade::Info, "SSH 포트가 모든 곳에 열려 있습니다", "접속하는 장소가 정해져 있다면(집·사무실 IP) 그 주소에서만 허용하면 무차별 대입 시도가 아예 닿지 않습니다.").page("firewall"));
                }
            }
        }
    }
    if let Some(c) = fw.and_then(in_use_check) {
        checks.insert(0, c);
    }
    if let Some(c) = fw.and_then(iptables_check) {
        checks.push(c);
    }
    // the two overview lines and the rule list stay lines of their own: folded into U-28 nobody would see them
    for c in checks.iter_mut().filter(|c| !["방화벽 규칙 ", "사용 중인 방화벽", "iptables 확인"].iter().any(|p| c.title.starts_with(p))) {
        c.covers = 28;
    }
    Section { id: "firewall".into(), title: "방화벽".into(), checks }
}

/// The first thing to know: is a firewall working here, and which one is in charge.
fn in_use_check(f: &FirewallStatus) -> Option<Check> {
    // not read (no rights, or the rules could not be listed): the other lines say so
    if !matches!(f.admin, Admin::Root | Admin::Sudo) || raw_firewall(f) {
        return None;
    }
    let mut detail: Vec<String> = Vec::new();
    let title = match f.in_use.split_first() {
        None => "사용 중인 방화벽 없음".to_string(),
        Some((main, [])) => format!("사용 중인 방화벽: {main}"),
        Some((main, rest)) => {
            detail.push(format!("{main} 와(과) {} 가 함께 켜져 있습니다. 서로 간섭할 수 있으니 하나만 쓰는 것이 좋습니다(어느 쪽이든 막으면 막힙니다).", rest.join(", ")));
            format!("사용 중인 방화벽: {main} (외 {})", rest.join(", "))
        }
    };
    if f.manager.is_some() {
        detail.push(format!("iptables/nftables 규칙은 {} 쪽에 있습니다. 설정은 그쪽에서 바꾸세요. ESS 는 읽기만 합니다.", f.manager.as_deref().unwrap_or_default()));
    }
    if !f.idle.is_empty() {
        detail.push(format!("설치돼 있지만 쓰지 않는 것: {}", f.idle.join(", ")));
    }
    if !f.bans.is_empty() {
        detail.push(format!("따로 {} 이(가) 공격한 주소만 막고 있습니다(방화벽을 대신하지는 않습니다).", f.bans.join(", ")));
    }
    detail.push("클라우드 보안 그룹·공유기처럼 서버 밖의 방화벽은 여기서 알 수 없습니다.".into());
    Some(check(Grade::Info, title, detail.join("\n")).page("firewall"))
}

/// What `iptables` itself holds, said in the report whichever program manages the firewall: a server with
/// "ufw is off" can still be asked "and iptables?".
fn iptables_check(f: &FirewallStatus) -> Option<Check> {
    let of = |name: &str, chain: &[String]| {
        let policy = chain.iter().find_map(|l| l.strip_prefix("-P INPUT "))?;
        let word = if policy == "ACCEPT" { "허용" } else { "차단" };
        Some(format!("{name}: 기본 {policy}({word}) · 규칙 {}개", chain.iter().filter(|l| l.starts_with("-A INPUT ")).count()))
    };
    let lines: Vec<String> = [of("IPv4", &f.input4), of("IPv6", &f.input6)].into_iter().flatten().collect();
    if lines.is_empty() {
        return None;
    }
    let mut detail = lines.join("\n");
    if f.input4.iter().chain(&f.input6).all(|l| l.starts_with("-P INPUT ") && l.ends_with(" ACCEPT")) {
        detail.push_str("\niptables 에는 들어오는 연결을 막는 것이 없습니다.");
    }
    Some(check(Grade::Info, "iptables 확인 (INPUT 체인)", detail).page("firewall"))
}

/// The rules in a short form (`ufw tcp/25525 allow`), one per line. The IPv6 twin of a rule is not
/// listed again.
fn rules_check(f: &FirewallStatus) -> Option<Check> {
    if f.rules.is_empty() {
        return None;
    }
    let tool = match f.backend {
        Some(crate::firewall::FwBackend::Firewalld) => "firewalld",
        Some(crate::firewall::FwBackend::Nftables) => "nft",
        Some(crate::firewall::FwBackend::Iptables) => "iptables",
        _ => "ufw",
    };
    let short = |to: &str| match to.split_once('/') {
        Some((n, p)) if p == "tcp" || p == "udp" => format!("{p}/{n}"),
        _ => to.to_string(),
    };
    let mut seen: Vec<(String, String, String)> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    for r in &f.rules {
        let action = r.action.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        let key = (r.to.clone(), r.action.clone(), r.from.clone());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let from = if r.from.eq_ignore_ascii_case("anywhere") { String::new() } else { format!(" 출발지 {}", r.from) };
        lines.push(format!("{tool} {} {action}{from}", short(&r.to)));
    }
    let n = lines.len();
    if n > 30 {
        lines.truncate(30);
        lines.push(format!("… 외 {}개 (방화벽 메뉴에서 전체 확인)", n - 30));
    }
    let mut d = String::new();
    if let Some(def) = &f.default_in {
        d.push_str(&format!("기본(들어오는 연결): {def}\n"));
    }
    // nftables / iptables rules apply whatever the policy says.
    if !f.active && !rule_based(f) {
        d.push_str("(방화벽이 꺼져 있어 아래 규칙은 아직 적용되지 않습니다)\n");
    }
    d.push_str(&lines.join("\n"));
    Some(check(Grade::Info, format!("방화벽 규칙 {n}개"), d).page("firewall"))
}

fn mode_text(m: u32) -> String {
    format!("{m:o}")
}

fn accounts_section(f: &Facts, login_user: &str) -> Section {
    let mut c = Vec::new();
    if let Some(rules) = f.raw.get("DOASRULE") {
        let open = rules.iter().any(|r| r.split_whitespace().any(|w| w == "nopass"));
        let grade = if open { Grade::Warn } else { Grade::Info };
        let title = if open { "비밀번호 없이 doas 로 관리자 권한을 쓰는 설정이 있습니다" } else { "doas 로 관리자 권한을 쓰는 설정" };
        let mut d = check(grade, title, format!("{}\n'permit' 뒤의 계정(':이름' 은 그룹)이 doas 로 root 권한을 씁니다. 필요한 것만 남겨 두세요.", rules.join("\n")));
        d.evidence = Some(Evidence { command: "cat /etc/doas.conf /etc/doas.d/*.conf".into(), lines: rules.iter().take(14).cloned().collect(), note: None, files: Vec::new() });
        c.push(d);
    }
    if f.uid0.is_empty() {
        c.push(check(Grade::Good, "root 말고 관리자(UID 0) 계정이 없습니다", "").kisa(5));
    } else {
        c.push(check(Grade::Bad, format!("root 와 같은 권한(UID 0)을 가진 계정이 있습니다: {}", list(&f.uid0, 5)), "UID 0 계정은 root 와 똑같이 무엇이든 할 수 있습니다. 직접 만든 게 아니라면 침입으로 생긴 계정일 수 있습니다.").fix("계정 목록(/etc/passwd)을 확인하고, 필요 없으면 지우거나 UID 를 바꾸세요.").kisa(5));
    }
    if !f.shadow {
        c.push(check(Grade::Unknown, "비밀번호가 비어 있는 계정을 확인하지 못했습니다", "/etc/shadow 는 관리자 권한이 있어야 읽을 수 있습니다."));
    } else if f.empty_pw.is_empty() {
        c.push(check(Grade::Good, "비밀번호가 비어 있는 계정이 없습니다", ""));
    } else {
        c.push(check(Grade::Bad, format!("비밀번호가 비어 있는 계정이 있습니다: {}", list(&f.empty_pw, 5)), "비밀번호 없이 로그인할 수 있는 계정입니다.").fix("sudo passwd -l 계정이름 (잠그기) 또는 sudo passwd 계정이름 (비밀번호 설정)"));
    }
    if let Some(p) = &f.root_pw {
        c.push(match p.as_str() {
            "locked" => check(Grade::Good, "root 계정의 비밀번호 로그인이 잠겨 있습니다", "root 는 sudo 로만 쓰는 구성입니다."),
            "empty" => check(Grade::Bad, "root 계정의 비밀번호가 비어 있습니다", "누구나 root 로 들어올 수 있는 상태입니다.").fix("sudo passwd -l root"),
            _ => check(Grade::Info, "root 계정에 비밀번호가 설정되어 있습니다", "SSH 에서 root 로그인을 막아 두면(SSH 설정) 큰 위험은 아니지만, 쓰지 않는다면 잠가 두는 편이 안전합니다."),
        });
    }
    nopasswd_checks(f, &mut c);
    extra::sudoers_d_check(f, &mut c);
    sudo_log_check(f, &mut c);
    let mut admins: Vec<String> = f.sudo_groups.iter().flat_map(|(_, m)| m.iter().cloned()).collect();
    admins.sort();
    admins.dedup();
    if !admins.is_empty() {
        c.push(check(Grade::Info, format!("관리자(sudo) 권한을 가진 계정: {}", list(&admins, 6)), "꼭 필요한 사람만 있는지 확인하세요.").kisa(8));
    }
    if !f.login_users.is_empty() {
        c.push(check(Grade::Info, format!("로그인할 수 있는 일반 계정 {}개: {}", f.login_users.len(), list(&f.login_users, 6)), "쓰지 않는 계정은 잠그거나 지우는 것이 좋습니다.").kisa(7));
    }

    // permissions of the files that matter
    let mut bad_perm: Vec<String> = Vec::new();
    let mut perm_fix: Vec<(String, &'static str)> = Vec::new();
    for (path, m, owner) in &f.perms {
        let (g, o) = ((m >> 3) & 7, m & 7);
        let wrong = match path.as_str() {
            "/etc/shadow" | "/etc/gshadow" => o != 0 || (g & 2) != 0,
            "/etc/sudoers" => o != 0 || (g & 2) != 0 || (m & 0o200) == 0o200 && !owner.starts_with("root"),
            "/etc/passwd" | "/etc/group" | "/etc/ssh/sshd_config" | "/etc/hosts" | "/etc/services" | "/etc/rsyslog.conf" => (g & 2) != 0 || (o & 2) != 0,
            _ => false,
        };
        if wrong {
            bad_perm.push(format!("{path} ({}, {owner})", mode_text(*m)));
            perm_fix.push((path.clone(), if matches!(path.as_str(), "/etc/shadow" | "/etc/gshadow" | "/etc/sudoers") { "g-w,o-rwx" } else { "go-w" }));
        }
    }
    if !f.world_writable.is_empty() {
        bad_perm.extend(f.world_writable.iter().map(|p| format!("{p} (누구나 수정 가능)")));
        perm_fix.extend(f.world_writable.iter().map(|p| (p.clone(), "o-w")));
    }
    // (the KISA item that looks at this file, 0 for the files no item looks at: each group becomes one line)
    let item_of = |line: &str| match line.split(' ').next().unwrap_or("") {
        "/etc/passwd" => 16,
        "/etc/shadow" => 18,
        "/etc/hosts" => 19,
        "/etc/rsyslog.conf" => 21,
        "/etc/services" => 22,
        "/etc/sudoers" => 63,
        _ if line.ends_with("(누구나 수정 가능)") => 25,
        _ => 0,
    };
    if bad_perm.is_empty() {
        if f.perms.is_empty() {
            c.push(check(Grade::Unknown, "중요 파일의 권한을 확인하지 못했습니다", ""));
        } else {
            c.push(check(Grade::Good, "중요 파일(/etc/passwd·shadow·group·sudoers·sshd_config·hosts·services·rsyslog.conf)의 권한이 정상입니다", "").kisa(16));
        }
    } else {
        let groups: Vec<(u8, Vec<String>)> = [16, 18, 19, 21, 22, 63, 25, 0].iter().map(|n| (*n, bad_perm.iter().filter(|l| item_of(l) == *n).cloned().collect::<Vec<_>>())).filter(|(_, l)| !l.is_empty()).collect();
        let several = groups.len() > 1;
        for (item, lines) in groups {
            // (a mark is kept by title: the file names only tell the lines apart when there is more than one)
            let names: Vec<String> = lines.iter().filter_map(|l| l.split(' ').next()).map(str::to_string).collect();
            let title = if several { format!("권한이 위험하게 열려 있는 중요 파일이 있습니다: {}", list(&names, 3)) } else { "권한이 위험하게 열려 있는 중요 파일이 있습니다".to_string() };
            let fixes: Vec<(String, &'static str)> = perm_fix.iter().filter(|(p, _)| lines.iter().any(|l| l.split(' ').next() == Some(p.as_str()))).cloned().collect();
            c.push(check(Grade::Bad, title, lines.join("\n")).fix("예: sudo chmod 640 /etc/shadow · sudo chmod 644 /etc/passwd · sudo chmod 440 /etc/sudoers").maybe(chmod_remedy("권한 줄이기", &fixes)).kisa(item));
        }
    }

    // ~/.ssh
    let mut ssh_problems = Vec::new();
    let mut ssh_fix: Vec<(String, &'static str)> = Vec::new();
    let mut key_counts = Vec::new();
    for SshDir { user, dir_mode: d, keys_mode: m, keys: n } in &f.ssh_dirs {
        if let Some(d) = d {
            if d & 0o077 != 0 {
                ssh_problems.push(format!("{user}: ~/.ssh 권한 {} (700 이어야 함)", mode_text(*d)));
                ssh_fix.push((format!("~{user}/.ssh"), "go-rwx"));
            }
        }
        if let Some(m) = m {
            if m & 0o022 != 0 {
                ssh_problems.push(format!("{user}: authorized_keys 권한 {} (다른 사람이 수정할 수 있음)", mode_text(*m)));
                ssh_fix.push((format!("~{user}/.ssh/authorized_keys"), "go-w"));
            }
        }
        if let Some(n) = n {
            key_counts.push((user.clone(), *n));
        }
    }
    if !ssh_problems.is_empty() {
        c.push(check(Grade::Warn, "SSH 키 폴더의 권한이 느슨합니다", ssh_problems.join("\n")).fix("chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys (권한이 느슨하면 sshd 가 그 키를 거부하기도 합니다)").maybe(chmod_remedy("권한 고치기", &ssh_fix)));
    } else if !f.ssh_dirs.is_empty() {
        c.push(check(Grade::Good, "SSH 키 폴더(~/.ssh)의 권한이 정상입니다", ""));
    }
    for (user, n) in &key_counts {
        if *n > 5 {
            c.push(check(Grade::Info, format!("{user} 에 등록된 SSH 키가 {n}개입니다", ), "예전 키나 안 쓰는 키가 남아 있지 않은지 확인하세요. 키·비밀번호 메뉴의 '키 교체'는 옛 키를 서버에서 자동으로 제거합니다."));
        }
    }
    if let Some(n) = key_counts.iter().find(|(u, _)| u == login_user).map(|(_, n)| *n) {
        if n == 0 {
            c.push(check(Grade::Info, format!("{login_user} 의 authorized_keys 에 키가 없습니다"), "이 계정은 키로 로그인하지 않고 있을 수 있습니다(비밀번호 로그인)."));
        }
    }
    extra::host_key_check(f, &mut c);
    extra::sshd_conf_d_check(f, &mut c);
    tagged(&mut c, 31, |c| extra::home_perm_check(f, c));
    extra::plain_key_check(f, &mut c);
    extra::identity_checks(f, &mut c);
    tagged(&mut c, 24, |c| extra::login_file_checks(f, c));
    if !f.suid_odd.is_empty() {
        c.push(check(Grade::Warn, "일반적인 위치 밖에 setuid 파일이 있습니다", f.suid_odd.join("\n")).fix("직접 설치한 프로그램이 아니라면 확인하세요. 필요 없으면 sudo chmod u-s 파일").kisa(23));
    } else if f.suid_partial {
        c.push(check(Grade::Unknown, "일반적인 위치 밖의 setuid 파일을 다 찾아보지 못했습니다", "디스크 검색이 제한 시간 안에 끝나지 않았거나 find 가 없습니다. '없음'이 아니라 '확인 못 함'입니다."));
    }
    Section { id: "accounts".into(), title: "계정 · 권한".into(), checks: c }
}

/// Run one of the extra checks and mark what it adds with the KISA item that judges the same thing.
fn tagged(c: &mut Vec<Check>, item: u8, add: impl FnOnce(&mut Vec<Check>)) {
    let from = c.len();
    add(c);
    c[from..].iter_mut().for_each(|c| c.covers = item);
}

fn threshold_text(f: &Facts) -> String {
    let mut parts = Vec::new();
    if let Some(d) = f.faillock_conf.get("deny") {
        parts.push(format!("{d}번 실패하면"));
    }
    if let Some(u) = f.faillock_conf.get("unlock_time") {
        parts.push(if u == "0" { "자동으로 풀리지 않음".to_string() } else { format!("{u}초 잠금") });
    }
    parts.join(" · ")
}

fn password_section(f: &Facts, pw_login: Option<bool>) -> Section {
    let mut c = Vec::new();
    let sure = pw_login == Some(true); // password logins are known to be on
    let weak = |g: Grade| if sure { g } else { Grade::Info };
    let days = |k: &str| f.login_defs.get(k).and_then(|v| v.parse::<i64>().ok());
    let max = days("PASS_MAX_DAYS");
    let warn_age = days("PASS_WARN_AGE").map(|d| format!(" 만료 {d}일 전부터 알려 줍니다.")).unwrap_or_default();
    // how long a password lives
    match max {
        Some(m) if (1..99999).contains(&m) => c.push(check(Grade::Good, format!("비밀번호는 {m}일마다 바꾸게 되어 있습니다"), format!("새로 만드는 계정과 비밀번호를 바꿀 때 적용되는 기본값입니다.{warn_age}")).kisa(2)),
        _ => c.push(check(
            Grade::Info,
            "비밀번호가 만료되지 않습니다 (최대 사용 기간 없음)",
            "새 계정의 기본값(PASS_MAX_DAYS)이 무제한입니다. 요즘 권장은 '주기적으로 바꾸기'보다 길고 겹치지 않는 비밀번호 + 유출이 의심될 때 바꾸기입니다. 주기를 두고 싶다면 /etc/login.defs 의 PASS_MAX_DAYS 와 기존 계정의 `sudo chage -M 일수 계정` 을 쓰세요.",
        ).kisa(2)),
    }
    // each account (needs administrator rights to read /etc/shadow)
    if !f.shadow {
        c.push(check(Grade::Unknown, "계정별 비밀번호 만료·암호 방식을 확인하지 못했습니다", "/etc/shadow 는 관리자 권한이 있어야 읽을 수 있습니다. 접속 계정에 sudo 권한이 있어야 합니다(비밀번호를 묻는 sudo 라면 계정 관리에서 접속 계정의 비밀번호를 보관해 주세요).").kisa(2));
    } else if f.pw_accts.is_empty() {
        c.push(check(Grade::Info, "비밀번호로 로그인할 수 있는 계정이 없습니다", "비밀번호가 잠겨 있거나 로그인 셸이 없는 계정뿐입니다."));
    } else {
        let today = f.now.map(|n| (n / 86400) as i64);
        let mut never = Vec::new();
        let mut expired = Vec::new();
        let mut weak_hash = Vec::new();
        for (user, changed, maxd, hash) in &f.pw_accts {
            match (maxd, changed, today) {
                (Some(m), Some(ch), Some(t)) if *m < 99999 && (*ch as i64) + m < t => expired.push(format!("{user} ({}일 지남)", t - (*ch as i64) - m)),
                (Some(m), _, _) if *m < 99999 => {}
                _ => never.push(user.clone()),
            }
            // $2a/$2b/$2y are all bcrypt, which is fine; only MD5, DES and the NT hash are weak
            if matches!(hash.as_str(), "$1$" | "des" | "$3$") {
                weak_hash.push(format!("{user} ({})", if hash == "$1$" { "MD5" } else if hash == "des" { "DES" } else { "오래된 방식" }));
            }
        }
        if !expired.is_empty() {
            c.push(check(Grade::Warn, format!("비밀번호 사용 기간이 지난 계정이 있습니다: {}", list(&expired, 5)), "다음 로그인 때 바꾸라고 하거나, 설정에 따라 로그인이 막힐 수 있습니다.").fix("sudo passwd 계정이름 (바꾸기) 또는 sudo chage -M 99999 계정이름 (기간 없애기)"));
        }
        if !weak_hash.is_empty() {
            c.push(check(Grade::Bad, format!("약한 방식으로 저장된 비밀번호가 있습니다: {}", list(&weak_hash, 5)), "MD5·DES 로 저장된 비밀번호는 유출되면 빠르게 풀립니다.").fix("sudo passwd 계정이름 으로 다시 설정하면 새 방식(SHA-512/yescrypt)으로 저장됩니다.").kisa(13));
        }
        if never.is_empty() && expired.is_empty() {
            c.push(check(Grade::Good, "모든 로그인 계정에 비밀번호 만료 기간이 있습니다", "").kisa(2));
        } else if !never.is_empty() {
            c.push(check(Grade::Info, format!("비밀번호가 만료되지 않는 계정: {}", list(&never, 6)), "이 계정들은 비밀번호 사용 기간이 무제한입니다. 의도한 것이면 그대로 두어도 됩니다.").fix("기간을 두려면 sudo chage -M 90 계정이름").kisa(2));
        }
        if weak_hash.is_empty() {
            c.push(check(Grade::Good, "비밀번호가 안전한 방식(SHA-512/yescrypt 등)으로 저장되어 있습니다", "").kisa(13));
        }
    }
    // new passwords: strength rules
    if f.pwq_pam {
        let minlen = f.pwq.get("minlen").and_then(|v| v.parse::<i64>().ok());
        let d = f.pwq.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
        let d = if d.is_empty() { "기본 규칙(8자 이상, 흔한 단어·사전 단어 거부)".to_string() } else { d };
        match minlen {
            Some(m) if m < 8 => c.push(check(weak(Grade::Warn), format!("비밀번호 최소 길이가 짧습니다 ({m}자)"), format!("{d}\n8자 미만은 쉽게 풀립니다. 12자 이상을 권장합니다.")).fix("/etc/security/pwquality.conf 에서 minlen = 12").kisa(2)),
            Some(m) if m < 12 => c.push(check(Grade::Info, format!("비밀번호 검사가 켜져 있습니다 (최소 {m}자)"), format!("{d}\n12자 이상이면 더 안전합니다.")).kisa(2)),
            _ => c.push(check(Grade::Good, "새 비밀번호의 강도를 검사합니다 (pwquality)", d).kisa(2)),
        }
    } else {
        c.push(
            check(weak(Grade::Warn), "새 비밀번호의 강도를 검사하지 않습니다", "짧거나 흔한 비밀번호도 그대로 만들 수 있습니다.").fix("sudo apt install libpam-pwquality (Debian·Ubuntu) / sudo dnf install libpwquality (RHEL 계열) 후 /etc/security/pwquality.conf 에서 minlen = 12").kisa(2));
    }
    // reuse
    if f.pw_history {
        c.push(check(Grade::Good, "이전에 쓴 비밀번호를 다시 쓰지 못하게 기억합니다", "").kisa(2));
    } else {
        c.push(check(Grade::Info, "같은 비밀번호를 다시 쓰는 것을 막지 않습니다 (선택)", "pam_pwhistory 의 remember=5 같은 설정으로 최근 비밀번호 재사용을 막을 수 있습니다. 비밀번호를 주기적으로 바꾸게 할 때 의미가 큽니다.").kisa(2));
    }
    Section { id: "password".into(), title: "비밀번호 정책".into(), checks: c }
}

fn login_section(f: &Facts, pw_login: Option<bool>) -> Section {
    let mut c = Vec::new();
    let pw_on = pw_login != Some(false);
    // faillock: a recommendation, never a warning (fail2ban or key-only SSH cover most of it)
    if f.faillock_pam {
        let t = threshold_text(f);
        c.push(check(Grade::Good, "로그인 실패 횟수 제한(faillock)이 켜져 있습니다", if t.is_empty() { "PAM 에 설정되어 있습니다.".to_string() } else { t }).kisa(3));
    } else if f.f2b_bin && f.f2b_active.as_deref() == Some("active") && f.f2b_jails.as_deref().map_or(true, |j| j.contains("sshd")) {
        c.push(check(
            Grade::Info,
            "로그인 실패 횟수 제한(faillock): 없어도 fail2ban 이 SSH 를 지키고 있습니다 (선택)",
            "둘 다 '실패를 반복하면 막는다'는 비슷한 일을 하지만 지키는 곳이 다릅니다. fail2ban 은 SSH 접속 실패가 쌓인 주소(IP)를 방화벽으로 막고, faillock 은 서버 안의 계정(콘솔·su·sudo 비밀번호 포함)을 잠깐 잠급니다. SSH 만 인터넷에 열려 있다면 fail2ban 하나로 충분하고, 둘을 함께 쓰면 더 촘촘할 뿐 필수는 아닙니다.",
        ).kisa(3));
    } else if pw_login == Some(false) {
        c.push(check(Grade::Info, "로그인 실패 횟수 제한(faillock): 설정하지 않아도 됩니다 (SSH 가 키 전용)", "SSH 가 키 전용이라 비밀번호 대입 공격이 통하지 않으므로 영향은 작습니다. 콘솔·su·sudo 비밀번호에는 적용되지 않는 점만 알아 두세요.").kisa(3));
    } else {
        let have = if f.faillock_bin { "faillock 프로그램은 있지만 PAM 에 연결되어 있지 않습니다." } else { "이 서버에는 설정이 없습니다." };
        c.push(
            check(Grade::Info, "로그인 실패 횟수 제한(faillock) 설정을 추천합니다", format!("{have} 비밀번호 로그인이 켜져 있다면 비밀번호를 계속 바꿔 가며 시도하는 공격을 늦추는 데 도움이 됩니다."))
                .fix("가장 쉬운 방법은 SSH 를 키 전용으로 바꾸는 것입니다(서버 우클릭 → SSH 설정). 비밀번호를 계속 쓴다면 fail2ban 을 설치하거나 PAM 에 pam_faillock 을 설정하세요.").kisa(3));
    }
    // fail2ban
    if f.f2b_bin {
        let active = f.f2b_active.as_deref() == Some("active");
        if active {
            let mut d = String::new();
            if let Some(j) = &f.f2b_jails {
                d.push_str(&format!("감시 항목(jail): {j}. "));
            }
            if let Some(b) = f.f2b_banned {
                d.push_str(&format!("지금 차단 중 {b}개"));
                if let Some(t) = f.f2b_total {
                    d.push_str(&format!(", 지금까지 {t}개"));
                }
                d.push('.');
            }
            c.push(check(Grade::Good, "fail2ban 이 동작 중입니다", d));
        } else {
            c.push(check(Grade::Warn, "fail2ban 이 설치되어 있지만 꺼져 있습니다", "접속 실패를 반복하는 주소를 자동으로 차단하는 서비스가 멈춰 있습니다.").fix("sudo systemctl enable --now fail2ban"));
        }
    } else if pw_on {
        c.push(check(Grade::Warn, "fail2ban 이 없습니다", "접속 실패를 반복하는 주소를 자동으로 막아 주는 도구입니다. 비밀번호 로그인이 켜져 있다면 특히 유용합니다.").fix("도구 메뉴에서 fail2ban 을 설치할 수 있습니다.").tool("fail2ban-client"));
    } else {
        c.push(check(Grade::Info, "fail2ban 이 없습니다", "SSH 가 키 전용이라 필수는 아니지만, 로그가 시도로 채워지는 것을 줄이려면 쓸 만합니다.").tool("fail2ban-client"));
    }
    // failed logins
    match f.failed_src.as_deref() {
        None => c.push(check(Grade::Unknown, "최근 로그인 실패 기록을 확인하지 못했습니다", "로그를 읽으려면 관리자 권한이 필요하거나, 이 서버에 SSH 로그가 없습니다.")),
        // the login this very check came in on is always logged: if even that is missing, the log
        // was not really readable, and "no failures" would be a false all-clear
        Some(_) if f.accepted_key + f.accepted_pw == 0 => c.push(check(
            Grade::Unknown,
            "최근 로그인 실패 기록을 제대로 읽지 못했습니다",
            "이 점검을 위해 방금 접속한 기록조차 보이지 않아, 로그를 일부만 읽은 것으로 봅니다. '실패 없음'으로 판단하지 않았습니다. 접속 계정에 로그를 모두 읽을 sudo 권한이 있어야 합니다.",
        )),
        Some(src) => {
            let span = if src == "journal" { "최근 24시간" } else { "최근 로그(약 5000줄)" };
            let mut d = String::new();
            if !f.failed_ips.is_empty() {
                d.push_str(&format!("많이 시도한 주소: {}\n", f.failed_ips.iter().map(|(ip, n)| format!("{ip} ({n}회)")).collect::<Vec<_>>().join(", ")));
            }
            if !f.failed_users.is_empty() {
                d.push_str(&format!("많이 시도한 계정: {}\n", f.failed_users.iter().map(|(u, n)| format!("{u} ({n}회)")).collect::<Vec<_>>().join(", ")));
            }
            let note = if pw_login == Some(false) { "SSH 가 키 전용이므로 이 시도들은 모두 실패합니다." } else if pw_login == Some(true) { "비밀번호 로그인이 켜져 있어 이런 시도가 실제로 위험할 수 있습니다." } else { "" };
            d.push_str(note);
            let d = d.trim().to_string();
            if f.failed_n == 0 {
                c.push(check(Grade::Good, format!("{span}에 로그인 실패 기록이 없습니다"), ""));
            } else if f.failed_n < 50 || pw_login == Some(false) {
                c.push(check(Grade::Info, format!("{span}에 로그인 실패가 {}번 있었습니다", f.failed_n), d));
            } else {
                c.push(check(Grade::Warn, format!("{span}에 로그인 실패가 {}번 있었습니다", f.failed_n), d).fix("fail2ban 설치, SSH 키 전용 전환, 방화벽에서 SSH 허용 범위 축소 중 하나 이상을 권합니다."));
            }
            if f.accepted_pw > 0 {
                c.push(check(Grade::Info, format!("{span}에 비밀번호로 로그인한 기록이 {}번 있습니다", f.accepted_pw), "키로 바꾸면 비밀번호 유출·대입 공격 걱정이 사라집니다(키·비밀번호 메뉴, 서버 우클릭의 '키 로그인으로 전환')."));
            }
        }
    }
    if !f.who.is_empty() {
        c.push(check(Grade::Info, format!("지금 접속 중인 세션 {}개", f.who.len()), f.who.join("\n")));
    }
    Section { id: "login".into(), title: "로그인 보호".into(), checks: c }
}

fn updates_section(f: &Facts) -> Section {
    let mut c = Vec::new();
    match f.pm.as_deref() {
        Some("apt") => {
            if f.reboot && f.env_label().is_none() {
                c.push(check(Grade::Warn, "재시작해야 적용되는 업데이트가 있습니다", "커널 등이 바뀌었지만 아직 옛 버전으로 돌고 있습니다.").fix("서비스에 영향이 없는 시간에 sudo reboot"));
            }
            let stale = match (f.now, f.apt_stamp) {
                (Some(n), Some(s)) if n > s => Some((n - s) / 86400),
                _ => None,
            };
            match (f.security_upgrades, f.upgrades) {
                (Some(s), Some(u)) if s > 0 => c.push(check(Grade::Warn, format!("보안 업데이트 {s}개가 대기 중입니다 (전체 {u}개)"), "알려진 취약점이 고쳐진 버전이 나와 있습니다.").fix("sudo apt update && sudo apt upgrade").kisa(64)),
                (Some(_), Some(u)) if u > 0 => c.push(check(Grade::Info, format!("일반 업데이트 {u}개가 대기 중입니다"), "보안 업데이트는 없습니다.").fix("sudo apt upgrade").kisa(64)),
                (Some(_), Some(_)) => c.push(check(Grade::Good, "대기 중인 업데이트가 없습니다", "").kisa(64)),
                _ => c.push(check(Grade::Unknown, "업데이트 상태를 확인하지 못했습니다", "").kisa(64)),
            }
            if let Some(d) = stale {
                if d >= 14 {
                    c.push(check(Grade::Info, format!("패키지 목록을 마지막으로 갱신한 지 {d}일이 지났습니다"), "목록이 오래되면 위의 '대기 중인 업데이트' 수가 실제보다 적게 보입니다.").fix("sudo apt update"));
                }
            }
            if f.unatt_bin && f.unatt_on {
                c.push(check(Grade::Good, "보안 업데이트 자동 설치가 켜져 있습니다 (unattended-upgrades)", ""));
            } else if f.unatt_bin {
                c.push(check(Grade::Warn, "unattended-upgrades 가 설치되어 있지만 자동 실행이 꺼져 있습니다", "").fix("sudo dpkg-reconfigure -plow unattended-upgrades"));
            } else {
                c.push(check(Grade::Warn, "보안 업데이트가 자동으로 설치되지 않습니다", "직접 업데이트하는 것을 잊으면 취약점이 오래 남습니다. unattended-upgrades 를 설치하면 보안 업데이트만 자동으로 적용합니다.").fix("도구 메뉴에서 unattended-upgrades 를 설치하세요.").tool("unattended-upgrade"));
            }
        }
        Some(pm) => {
            let (cmd, auto) = match pm {
                "dnf" => ("sudo dnf check-update --security", Some("dnf-automatic")),
                "yum" => ("sudo yum check-update --security", Some("yum-cron")),
                "zypper" => ("sudo zypper list-patches --category security", None),
                "pacman" => ("checkupdates  (pacman-contrib)", None),
                "apk" => ("apk version -l '<'", None),
                _ => ("", None),
            };
            let see = format!("서버에서 직접: {cmd}");
            match (f.security_upgrades, f.upgrades) {
                (Some(s), _) if s > 0 => c.push(check(Grade::Warn, format!("보안 업데이트 {s}개가 대기 중입니다"), "알려진 취약점이 고쳐진 버전이 나와 있습니다(서버에 저장된 패키지 목록 기준).").fix(&see).kisa(64)),
                (_, Some(0)) => c.push(check(Grade::Good, "대기 중인 업데이트가 없습니다", "서버에 저장된 패키지 목록 기준입니다.").kisa(64)),
                (Some(_), Some(u)) => c.push(check(Grade::Info, format!("일반 업데이트 {u}개가 대기 중입니다"), "보안 업데이트는 없습니다(서버에 저장된 패키지 목록 기준).").fix(&see).kisa(64)),
                (None, Some(u)) => c.push(check(Grade::Info, format!("업데이트 {u}개가 대기 중입니다"), "이 배포판의 패키지 목록에는 어느 것이 보안 업데이트인지 표시가 없습니다.").fix(&see).kisa(64)),
                _ => c.push(check(Grade::Unknown, "대기 중인 업데이트를 확인하지 못했습니다", "서버에 저장된 패키지 목록이 없습니다. 이 점검은 서버를 바꾸지 않아 목록을 새로 받지 않습니다.").fix(&see).kisa(64)),
            }
            if let Some(auto) = auto {
                if f.unatt_bin && f.unatt_on {
                    c.push(check(Grade::Good, format!("자동 업데이트({auto})가 켜져 있습니다"), ""));
                } else if f.unatt_bin && pm == "yum" {
                    c.push(check(Grade::Warn, format!("자동 업데이트({auto})가 설치되어 있지만 업데이트를 적용하지 않습니다"), "yum-cron 은 /etc/yum/yum-cron.conf 의 apply_updates = yes 이고 yum-cron 서비스가 켜져 있어야 내려받은 업데이트를 설치합니다."));
                } else if f.unatt_bin && pm == "dnf" {
                    c.push(check(Grade::Warn, format!("자동 업데이트({auto})가 설치되어 있지만 켜져 있지 않습니다"), "dnf-automatic-install.timer 를 켜야 업데이트가 자동으로 적용됩니다.").fix("sudo systemctl enable --now dnf-automatic-install.timer"));
                } else if f.unatt_bin {
                    c.push(check(Grade::Good, format!("자동 업데이트({auto})가 설치되어 있습니다"), ""));
                } else {
                    c.push(check(Grade::Info, "자동 업데이트가 설치되어 있지 않습니다", format!("{auto} 를 설치하면 보안 업데이트를 자동으로 적용할 수 있습니다.")));
                }
            }
        }
        None => c.push(check(Grade::Unknown, "패키지 관리자를 알 수 없어 업데이트를 확인하지 못했습니다", "").kisa(64)),
    }
    Section { id: "updates".into(), title: "업데이트".into(), checks: c }
}

struct Risky {
    port: u16,
    name: &'static str,
    /// Dangerous to leave open to everybody (Bad) rather than just worth a look (Warn).
    severe: bool,
}

const RISKY: &[Risky] = &[
    Risky { port: 21, name: "FTP", severe: true },
    Risky { port: 23, name: "Telnet", severe: true },
    Risky { port: 111, name: "rpcbind", severe: false },
    Risky { port: 139, name: "Samba(NetBIOS)", severe: false },
    Risky { port: 445, name: "Samba(SMB)", severe: false },
    Risky { port: 2049, name: "NFS", severe: false },
    Risky { port: 2375, name: "Docker API(암호화 없음)", severe: true },
    Risky { port: 3306, name: "MySQL/MariaDB", severe: true },
    Risky { port: 3389, name: "원격 데스크톱(RDP)", severe: false },
    Risky { port: 5432, name: "PostgreSQL", severe: true },
    Risky { port: 5900, name: "VNC", severe: false },
    Risky { port: 6379, name: "Redis", severe: true },
    Risky { port: 9200, name: "Elasticsearch", severe: true },
    Risky { port: 11211, name: "Memcached", severe: true },
    Risky { port: 27017, name: "MongoDB", severe: true },
];

/// Ports of UDP chatter that every desktop-ish server has; not worth a line.
const UDP_QUIET: &[u16] = &[68, 123, 323, 546, 1900, 5353];

fn well_known(port: u16) -> Option<&'static str> {
    Some(match port {
        22 => "SSH",
        25 => "메일(SMTP)",
        53 => "DNS",
        80 => "웹(HTTP)",
        443 => "웹(HTTPS)",
        8080 | 8000 | 8888 => "웹",
        631 => "프린터(CUPS)",
        _ => return RISKY.iter().find(|r| r.port == port).map(|r| r.name),
    })
}

/// What a well-known port is for, in a sentence (`None`: not a registered or common number).
fn port_info(port: u16, proto: &str) -> Option<&'static str> {
    let udp = proto == "udp";
    Some(match port {
        20 | 21 => "FTP: 파일 전송. 암호화가 없어 비밀번호가 그대로 지나갑니다",
        22 => "SSH: 암호화된 원격 접속",
        23 => "Telnet: 암호화 없는 원격 접속(오래된 방식)",
        25 => "SMTP: 메일 보내기",
        53 => "DNS: 도메인 이름을 주소로 바꿔 주는 서비스",
        67 | 68 => "DHCP: 네트워크 주소를 자동으로 받는 통신",
        80 => "HTTP: 웹(암호화 없음)",
        110 => "POP3: 메일 받기(암호화 없음)",
        111 => "rpcbind: NFS 같은 원격 호출 서비스의 안내 창구",
        123 => "NTP: 시계 맞추기",
        137..=139 => "NetBIOS: 윈도우 파일 공유(Samba)",
        143 => "IMAP: 메일 받기",
        161 => "SNMP: 장비 상태 모니터링",
        323 => "chrony: 시계 맞추기",
        443 if udp => "HTTP/3(QUIC): 웹",
        443 => "HTTPS: 암호화된 웹",
        445 => "SMB: 윈도우 파일 공유(Samba)",
        465 | 587 => "SMTP: 메일 보내기(암호화)",
        514 => "syslog: 로그 전송",
        546 | 547 => "DHCPv6: 네트워크 주소를 자동으로 받는 통신(IPv6)",
        631 => "CUPS: 프린터 공유",
        993 => "IMAPS: 메일 받기(암호화)",
        995 => "POP3S: 메일 받기(암호화)",
        1194 => "OpenVPN: VPN",
        1883 => "MQTT: IoT 메시지",
        1900 => "SSDP/UPnP: 네트워크 기기 자동 발견",
        2049 => "NFS: 리눅스 파일 공유",
        2375 => "Docker API: 암호화·인증 없음, 열려 있으면 서버를 통째로 넘겨주는 셈입니다",
        2376 => "Docker API(TLS)",
        3000 => "개발용 웹 서버에 흔한 번호(Node.js·Grafana 등)",
        3306 => "MySQL/MariaDB: 데이터베이스",
        3389 => "RDP: 윈도우 원격 데스크톱",
        5000 => "개발용 웹 서버에 흔한 번호(Flask·Docker 레지스트리 등)",
        5353 => "mDNS: 같은 네트워크의 기기 이름 찾기(Avahi·Bonjour)",
        5432 => "PostgreSQL: 데이터베이스",
        5900 => "VNC: 화면 원격 제어",
        6379 => "Redis: 메모리 데이터베이스",
        8000 | 8080 | 8888 => "웹 서버(개발용·프록시)에 흔한 번호",
        8443 => "HTTPS 대체 포트",
        9090 => "Prometheus 또는 웹 관리 화면에 흔한 번호",
        9100 => "node_exporter: 서버 상태 수집(Prometheus)",
        9200 => "Elasticsearch: 검색 엔진 데이터베이스",
        11211 => "Memcached: 캐시 서버",
        25565 => "마인크래프트 서버",
        25575 => "마인크래프트 RCON: 원격 관리 명령",
        27017 => "MongoDB: 데이터베이스",
        51820 => "WireGuard: VPN",
        _ => return None,
    })
}

/// How a (protocol, port) can be reached, and by which program.
type Exposure = (Scope, Option<String>);

fn ports_section(f: &Facts, fw: Option<&FirewallStatus>) -> Section {
    let mut c = Vec::new();
    if !f.listens_known {
        c.push(check(Grade::Unknown, "열려 있는 포트를 확인하지 못했습니다", "ss·netstat 이 없고 /proc 도 읽지 못했습니다."));
        return Section { id: "ports".into(), title: "열린 포트".into(), checks: c };
    }
    // merge IPv4/IPv6 and duplicates: (proto, port) -> (scope, process)
    let mut map: BTreeMap<(String, u16), Exposure> = BTreeMap::new();
    for l in &f.listens {
        let e = map.entry((l.proto.clone(), l.port)).or_insert((Scope::Loopback, None));
        if l.scope != Scope::Loopback && e.0 == Scope::Loopback {
            e.0 = l.scope;
        } else if l.scope == Scope::Wild {
            e.0 = Scope::Wild;
        }
        if e.1.is_none() {
            e.1 = l.process.clone();
        }
    }
    let exposed: Vec<(&(String, u16), &Exposure)> = map.iter().filter(|(k, v)| v.0 != Scope::Loopback && !(k.0 == "udp" && UDP_QUIET.contains(&k.1))).collect();
    // one line per port: rpcbind and NFS answer on TCP and on UDP, and the more open of the two counts
    let openness = |c: Cover| match c {
        Cover::Closed => 0,
        Cover::Limited => 1,
        Cover::Unknown => 2,
        Cover::Open => 3,
    };
    let mut risky: BTreeMap<u16, (Cover, bool)> = BTreeMap::new();
    for ((proto, port), _) in &exposed {
        if !RISKY.iter().any(|r| r.port == *port) || (proto == "udp" && !matches!(*port, 111 | 2049)) {
            continue;
        }
        let here = cover_port(f, fw, *port, proto);
        let in_container = f.container_ports.contains(&(proto.clone(), *port));
        let worst = risky.entry(*port).or_insert((here.0, in_container));
        if openness(here.0) > openness(worst.0) {
            *worst = (here.0, in_container);
        }
    }
    for (port, (covered, in_container)) in &risky {
        let Some(r) = RISKY.iter().find(|r| r.port == *port) else { continue };
        let title = format!("{}({port})이(가) 서버 밖에서 접근할 수 있게 열려 있습니다", r.name);
        let keep_local = format!("컨테이너를 127.0.0.1 에만 열거나(-p 127.0.0.1:{port}:…), 서버 바깥 방화벽에서 막으세요. 서버 방화벽으로는 막히지 않습니다.");
        match *covered {
            Cover::Unknown if *in_container && f.docker_user_rules && fw.is_some() => c.push(check(Grade::Warn, title, "컨테이너가 연 포트입니다. DOCKER-USER 규칙이 있어 막히는지는 확인하지 못했습니다.").fix("서버에서 sudo iptables -S DOCKER-USER 로 이 포트를 막는 규칙이 있는지 확인하세요.")),
            Cover::Open if *in_container => c.push(check(if r.severe { Grade::Bad } else { Grade::Warn }, title, "컨테이너(Docker·Podman)가 연 포트라 서버 방화벽(ufw·firewalld 등)의 차단 규칙이 적용되지 않습니다.").fix(&keep_local)),
            Cover::Closed => c.push(check(Grade::Info, format!("{}({port})은(는) 열려 있지만 방화벽이 막고 있습니다", r.name), "프로그램은 모든 곳에서 받도록 되어 있지만 방화벽이 바깥 연결을 막습니다. 방화벽을 끄면 곧바로 노출됩니다.")),
            Cover::Limited => c.push(check(Grade::Info, format!("{}({port})은(는) 특정 주소에서만 접근할 수 있습니다", r.name), "방화벽이 일부 주소만 허용합니다.")),
            Cover::Unknown => c.push(check(Grade::Warn, title, "방화벽이 막고 있는지 확인하지 못했습니다(관리자 권한 필요, 또는 규칙을 해석하지 못함).").fix("프로그램이 이 서버 안에서만 받도록 설정하세요(예: 127.0.0.1 로 바인드). 방화벽 메뉴에서 규칙도 확인하세요.").page("firewall")),
            Cover::Open => c.push(
                check(if r.severe { Grade::Bad } else { Grade::Warn }, title, if r.severe { "인터넷에서 누구나 접속을 시도할 수 있습니다. 이런 서비스는 보통 같은 서버 안에서만 쓰는 것이 안전합니다." } else { "필요 없는 서비스라면 끄는 것이 좋습니다." })
                    .fix("서비스 설정에서 127.0.0.1 에서만 받도록 바꾸거나, 방화벽 메뉴에서 이 포트를 차단·제한하세요.")
                    .page("firewall"),
            ),
        }
    }
    if risky.is_empty() {
        c.push(check(Grade::Good, "위험하다고 알려진 서비스(DB·Redis·Telnet·FTP 등)가 바깥에 열려 있지 않습니다", ""));
    }
    let mut names: Vec<String> = exposed
        .iter()
        .filter(|((proto, _), _)| proto == "tcp")
        .map(|((_, port), (_, process))| {
            let label = process.clone().or_else(|| well_known(*port).map(str::to_string));
            match label {
                Some(l) => format!("{port} {l}"),
                None => format!("{port}"),
            }
        })
        .collect();
    names.sort_by_key(|s| s.split(' ').next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0));
    // every port that can be reached from outside, one line each (quiet UDP chatter included, so the
    // numbers add up to what `ss` shows)
    let outside: Vec<(&(String, u16), &Exposure)> = map.iter().filter(|(_, v)| v.0 != Scope::Loopback).collect();
    let mut udp_names: Vec<String> = outside
        .iter()
        .filter(|((proto, _), _)| proto == "udp")
        .map(|((_, port), (_, process))| match process.clone().or_else(|| well_known(*port).map(str::to_string)) {
            Some(l) => format!("{port} {l}"),
            None => format!("{port}"),
        })
        .collect();
    udp_names.sort_by_key(|s| s.split(' ').next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0));
    // the addresses each port listens on, and whether the firewall lets the outside reach it
    let gap = ipv6_gap(f, fw) == Some(true);
    let mut d = String::new();
    if !f.root {
        d.push_str("(관리자 권한이 없어 프로그램 이름은 일부만 보입니다)\n");
    }
    let (mut reach, mut blocked, mut unsure) = (0, 0, 0);
    let mut lines: Vec<(u8, String)> = Vec::new();
    for ((proto, port), (_, process)) in &outside {
        let mut line = format!("{} {port}", proto.to_uppercase());
        if let Some(p) = process {
            line.push_str(&format!(" · {p}"));
        }
        if let Some(i) = port_info(*port, proto) {
            line.push_str(&format!(" — {i}"));
        }
        let mine: Vec<&Listen> = f.listens.iter().filter(|l| l.proto == *proto && l.port == *port && l.scope != Scope::Loopback).collect();
        let mut addrs: Vec<String> = mine.iter().map(|l| l.addr.clone()).filter(|a| !a.is_empty()).collect();
        addrs.dedup();
        let v6 = mine.iter().any(|l| l.v6);
        let (covered, passes) = cover_port(f, fw, *port, proto);
        let (rank, fwtext) = match covered {
            _ if fw.is_none() => (2, "방화벽: 확인 못 함 (관리자 권한 필요)".to_string()),
            Cover::Open if passes => (0, "방화벽: 컨테이너가 연 포트라 서버 방화벽을 지나감 → 어디서나 접속 가능".to_string()),
            Cover::Unknown if passes => (2, "방화벽: 컨테이너가 연 포트 · DOCKER-USER 규칙은 직접 확인".to_string()),
            Cover::Unknown if fw.is_some_and(raw_firewall) => (2, "방화벽: nftables/iptables 로 직접 관리 중이라 ESS 가 읽지 못해 확인 못 함".to_string()),
            Cover::Open if fw.is_some_and(|x| x.backend.is_none() || !switched_on(x)) => (0, "방화벽: 없음/꺼짐 → 어디서나 접속 가능".to_string()),
            Cover::Open => (0, "방화벽: 허용 → 어디서나 접속 가능".to_string()),
            Cover::Limited => (0, "방화벽: 일부 주소만 허용".to_string()),
            Cover::Closed if gap && v6 => (0, "방화벽: IPv4 는 막힘, IPv6 는 검사 안 함 → IPv6 로는 닿음".to_string()),
            Cover::Closed => (1, "방화벽: 막힘 → 바깥에서 닿지 않음".to_string()),
            Cover::Unknown => (2, "방화벽: 규칙을 해석하지 못해 확인 못 함".to_string()),
        };
        match rank {
            0 => reach += 1,
            1 => blocked += 1,
            _ => unsure += 1,
        }
        let addr = if addrs.is_empty() { String::new() } else { format!("주소 {} · ", addrs.join(", ")) };
        lines.push((rank, format!("{line}\n   {addr}{fwtext}")));
    }
    lines.sort_by_key(|(r, _)| *r);
    if fw.is_some() && !outside.is_empty() {
        let mut sum = vec![format!("실제로 바깥에서 닿음 {reach}개")];
        if blocked > 0 {
            sum.push(format!("방화벽이 막음 {blocked}개"));
        }
        if unsure > 0 {
            sum.push(format!("확인 못 함 {unsure}개"));
        }
        d.push_str(&format!("방화벽까지 따져 보면: {}\n(주소 0.0.0.0·[::]·* 는 '모든 네트워크에서 받음', 127.0.0.1·[::1] 은 '이 서버 안에서만')\n", sum.join(" · ")));
    }
    for (_, l) in &lines {
        d.push_str(l);
        d.push('\n');
    }
    if gap {
        let v6ports: Vec<String> = f.listens.iter().filter(|l| l.v6 && l.scope != Scope::Loopback).map(|l| format!("{} {}", l.proto.to_uppercase(), l.port)).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        c.push(
            check(Grade::Warn, "IPv6 로 오는 연결은 방화벽(ufw)이 검사하지 않습니다", format!("ufw 설정이 IPV6=no 인데, IPv6 로도 받는 포트가 있습니다: {}\n방화벽 규칙은 IPv4 에만 적용되므로, 서버에 IPv6 주소가 있으면 막아 둔 포트도 IPv6 로는 열려 있을 수 있습니다.", list(&v6ports, 10)))
                .fix("/etc/default/ufw 에서 IPV6=yes 로 바꾼 뒤 sudo ufw reload (규칙이 IPv6 에도 함께 적용됩니다)")
                .page("firewall"),
        );
    }
    let blocked_part = if blocked > 0 { format!(" (그중 방화벽이 막는 것 {blocked}개)") } else { String::new() };
    let udp_part = if udp_names.is_empty() { String::new() } else { format!(" · UDP 포트 {}개: {}", udp_names.len(), list(&udp_names, 8)) };
    let udp_part = format!("{udp_part}{blocked_part}");
    if names.is_empty() {
        c.push(check(Grade::Good, format!("바깥에서 접속할 수 있는 TCP 포트가 없습니다{udp_part}"), d.trim().to_string()));
    } else {
        c.push(check(Grade::Info, format!("바깥에서 접속할 수 있는 TCP 포트 {}개: {}{udp_part}", names.len(), list(&names, 12)), d.trim().to_string()).page("firewall"));
    }
    Section { id: "ports".into(), title: "열린 포트".into(), checks: c }
}

fn system_section(f: &Facts) -> Section {
    let mut c = Vec::new();
    match f.sysctl.get("kernel.randomize_va_space").map(String::as_str) {
        Some("2") => c.push(check(Grade::Good, "메모리 주소 무작위화(ASLR)가 완전히 켜져 있습니다", "")),
        Some(v) => c.push(check(Grade::Warn, format!("메모리 주소 무작위화(ASLR)가 약합니다 (값 {v})"), "공격 프로그램이 메모리 위치를 짐작하기 쉬워집니다.").fix("sudo sysctl -w kernel.randomize_va_space=2")),
        None => {}
    }
    if f.sysctl.get("net.ipv4.tcp_syncookies").map(String::as_str) == Some("0") {
        c.push(check(Grade::Info, "SYN 쿠키가 꺼져 있습니다", "대량의 접속 시도(SYN 폭주)에 약해집니다.").fix("sudo sysctl -w net.ipv4.tcp_syncookies=1"));
    }
    if f.sysctl.get("net.ipv4.ip_forward").map(String::as_str) == Some("1") {
        c.push(check(Grade::Info, "패킷 전달(ip_forward)이 켜져 있습니다", "Docker·VPN·라우터 용도라면 정상입니다. 아니라면 끄는 것이 좋습니다."));
    }
    let na = f.env_label();
    match f.selinux.as_deref() {
        _ if na.is_some() => c.push(check(Grade::Info, format!("SELinux·AppArmor 는 이 환경({})에서는 해당 없음", na.unwrap_or("")), "커널이 이 서버의 것이 아니라 여기서 켜거나 끌 수 없습니다. 점수에는 넣지 않았습니다.")),
        Some("Enforcing") => c.push(check(Grade::Good, "SELinux 가 강제(Enforcing) 모드입니다", "")),
        Some("Permissive") => c.push(check(Grade::Warn, "SELinux 가 허용(Permissive) 모드입니다", "위반을 기록만 하고 막지는 않습니다.").fix("sudo setenforce 1 (영구: /etc/selinux/config 의 SELINUX=enforcing)")),
        Some(v) => c.push(check(Grade::Warn, format!("SELinux 가 꺼져 있습니다 ({v})"), "").fix("/etc/selinux/config 의 SELINUX=enforcing 후 재부팅")),
        None => {
            if f.apparmor {
                c.push(check(Grade::Good, "AppArmor 가 켜져 있습니다", "프로그램이 건드릴 수 있는 범위를 제한합니다."));
            } else {
                c.push(check(Grade::Info, "SELinux·AppArmor 같은 접근 제한 장치가 확인되지 않습니다", "있으면 한 프로그램이 뚫려도 피해 범위를 줄여 줍니다."));
            }
        }
    }
    match f.ntp {
        _ if na.is_some() => c.push(check(Grade::Info, format!("시간 동기화는 이 환경({})에서는 해당 없음", na.unwrap_or("")), "시계는 이 서버를 돌리는 쪽(호스트)이 맞춥니다. 점수에는 넣지 않았습니다.").kisa(65)),
        Some(true) => c.push(check(Grade::Good, "시간이 자동으로 맞춰지고 있습니다", "").kisa(65)),
        Some(false) => c.push(check(Grade::Warn, "시간 동기화가 되고 있지 않습니다", "시간이 틀어지면 로그를 맞춰 보기 어렵고 인증서·2단계 인증이 실패할 수 있습니다.").fix("도구 메뉴에서 chrony 를 설치하거나 sudo timedatectl set-ntp true").tool("chronyc").kisa(65)),
        None => {}
    }
    for (mount, pct) in &f.disks {
        if *pct >= 97 {
            c.push(check(Grade::Bad, format!("디스크 {mount} 가 {pct}% 찼습니다"), "가득 차면 로그 기록·서비스·로그인이 실패할 수 있습니다.").fix("도구 메뉴의 ncdu 로 큰 폴더를 찾아 정리하세요.").tool("ncdu"));
        } else if *pct >= 90 {
            c.push(check(Grade::Warn, format!("디스크 {mount} 가 {pct}% 찼습니다"), "곧 가득 찰 수 있습니다.").fix("도구 메뉴의 ncdu 로 큰 폴더를 찾아 정리하세요.").tool("ncdu"));
        }
    }
    for (mount, pct) in f.disks_ro.iter().filter(|(_, p)| *p >= 90) {
        c.push(check(
            Grade::Info,
            format!("읽기 전용 디스크 {mount} 가 {pct}% 찼습니다"),
            "읽기 전용으로 붙은 디스크(설치 이미지·snap·WSL 이 붙여 둔 커널 파일 등)는 가득 차 있어도 정상입니다. 평소에는 쓰기가 되던 디스크라면 오류로 읽기 전용이 된 것일 수 있으니 dmesg 를 확인하세요.",
        ));
    }
    extra::eol_check(f, &mut c);
    extra::repo_sig_check(f, &mut c);
    extra::auditd_check(f, &mut c);
    tagged(&mut c, 30, |c| extra::umask_check(f, c));
    tagged(&mut c, 62, |c| extra::banner_check(f, c));
    tagged(&mut c, 37, |c| extra::at_check(f, c));
    tagged(&mut c, 12, |c| extra::session_timeout_check(f, c));
    extra::dev_and_log_checks(f, &mut c);
    if c.is_empty() {
        c.push(check(Grade::Unknown, "시스템 설정을 확인하지 못했습니다", ""));
    }
    Section { id: "system".into(), title: "시스템".into(), checks: c }
}

fn score_of(sections: &[Section]) -> (u8, [u32; 5]) {
    let mut n = [0u32; 5];
    let mut score: i32 = 100;
    for c in sections.iter().flat_map(|s| &s.checks) {
        match c.grade {
            Grade::Good => n[0] += 1,
            Grade::Info => n[1] += 1,
            Grade::Warn => {
                n[2] += 1;
                score -= 4;
            }
            Grade::Bad => {
                n[3] += 1;
                score -= 12;
            }
            Grade::Unknown => n[4] += 1,
        }
    }
    (score.clamp(0, 100) as u8, n)
}

/// Put the pieces together. `ssh`/`fw` are `None` when their reader failed outright.
pub(crate) fn build_report(
    facts: &Facts,
    ssh: Option<&SshdStatus>,
    fw: Option<&FirewallStatus>,
    admin: Admin,
    privileged: bool,
    login_user: &str,
    mut notes: Vec<String>,
) -> SecurityReport {
    let pw = password_login(ssh);
    let mut sections = vec![ssh_section(ssh, privileged), firewall_section(fw)];
    if facts.reached("permissions") {
        sections.push(accounts_section(facts, login_user));
    }
    if facts.reached("login") {
        sections.push(login_section(facts, pw));
    }
    // a server that only takes keys has no passwords worth grading; leave the section out
    if facts.reached("password") && pw != Some(false) {
        sections.push(password_section(facts, pw));
    }
    if facts.reached("updates") {
        sections.push(updates_section(facts));
    }
    if facts.reached("ports") {
        sections.push(ports_section(facts, fw));
    }
    if facts.reached("system") {
        sections.push(system_section(facts));
    }
    let db_failed = facts.raw.get("DBFAIL").and_then(|v| v.first()).cloned();
    if facts.reached("db") && db_failed.is_none() {
        sections.extend(db::db_section(facts));
    }
    if let Some(why) = db_failed {
        notes.push(format!("데이터베이스 점검이 중간에 멈춰 그 부분만 건너뛰었습니다 (종료 코드 {}). 다시 점검해 보고, 같으면 이 문구를 알려 주세요.", why.trim()));
    }
    if let Some(e) = facts.env_label() {
        notes.push(format!("이 서버는 {e} 입니다. 이 환경에서 해당하지 않는 항목(접근 제한 장치, 시간 동기화, 읽기 전용 디스크 용량 등)은 \"해당 없음\"으로 두고 점수에서 뺐습니다."));
    }
    if !facts.complete {
        let missing: Vec<&str> = [("permissions", "계정"), ("login", "로그인 보호"), ("password", "비밀번호 정책"), ("updates", "업데이트"), ("ports", "열린 포트"), ("db", "데이터베이스"), ("system", "시스템")]
            .iter()
            .filter(|(s, _)| !facts.reached(s))
            .map(|(_, n)| *n)
            .collect();
        if missing.len() == 7 {
            notes.push("서버가 점검 내용을 끝까지 돌려주지 않아 계정·로그인·업데이트·포트 항목은 건너뛰었습니다.".into());
        } else {
            notes.push(format!("서버가 점검 내용을 끝까지 돌려주지 않았습니다. 받은 부분까지만 보여 드리며, 빠진 항목: {}.", missing.join(", ")));
        }
        let rc = facts.rc.map(|c| format!(", 종료 코드 {c}")).unwrap_or_default();
        if !facts.noise.is_empty() {
            notes.push(format!("(서버가 마지막에 남긴 메시지: {})", facts.noise.join(" / ")));
        }
        if facts.last_key.is_empty() {
            notes.push(format!("(점검 내용이 하나도 오지 않았습니다{rc}. 다시 점검해 보고, 같으면 이 문구를 알려 주세요.)"));
        } else {
            notes.push(format!("(점검이 멈춘 곳: ESS_{} 다음{rc}. 다시 점검해 보고, 같으면 이 문구를 알려 주세요.)", facts.last_key));
        }
    }
    let accounts = if facts.reached("inventory") { accounts_of(facts) } else { Vec::new() };
    if facts.reached("permissions") {
        if let Some(sec) = sections.iter_mut().find(|s| s.id == "accounts") {
            account_checks(&accounts, &mut sec.checks);
        }
    }
    evidence::attach(&mut sections, facts, ssh, fw);
    let baseline = baseline(facts, ssh, fw, &accounts);
    let (score, n) = score_of(&sections);
    SecurityReport {
        admin,
        privileged,
        os: facts.os.clone(),
        kernel: facts.kernel.clone(),
        asks_root: false,
        eol: facts.os_id.as_deref().zip(facts.os_version.as_deref()).and_then(|(id, v)| eol_note(id, v)).map(str::to_string),
        score,
        ratio: false,
        standard: None,
        good: n[0],
        info: n[1],
        warn: n[2],
        bad: n[3],
        unknown: n[4],
        sections,
        baseline,
        accounts,
        notes,
    }
}

/// Closed-network mode: leave out what only makes sense when the server can reach the internet — pending
/// updates, how old the package lists are, automatic updates. (A reboot that is already due stays: that is
/// the server's own state.) The score, the counts and the checklist follow.
pub fn leave_out_internet_items(r: &mut SecurityReport) {
    for s in r.sections.iter_mut().filter(|s| s.id == "updates") {
        s.checks.retain(|c| c.title.starts_with("재시작해야 적용되는") || c.title.starts_with("U-64 "));
        for c in s.checks.iter_mut().filter(|c| c.title.starts_with("U-64 ")) {
            c.grade = Grade::Info;
            c.detail = "직접 확인: 폐쇄망 모드라 대기 중인 업데이트는 보지 않았습니다. 패치 정책을 세워 주기적으로 적용하는지 확인하세요".into();
            c.remedies.clear();
        }
    }
    r.sections.retain(|s| !(s.id == "updates" && s.checks.is_empty()));
    r.baseline.retain(|b| b.section != "updates");
    if r.ratio {
        crate::merge::tally(r);
    } else {
        let (score, n) = score_of(&r.sections);
        (r.score, r.good, r.info, r.warn, r.bad, r.unknown) = (score, n[0], n[1], n[2], n[3], n[4]);
    }
    r.notes.push("폐쇄망 모드: 인터넷이 필요한 항목(대기 중인 업데이트·자동 업데이트)은 점검하지 않았습니다.".into());
}

// ---------------------------------------------------------------------------------------------
// Running it
// ---------------------------------------------------------------------------------------------

/// Read the security basics of one server. `sudo_password` (or a root login) lets the script see
/// everything; without it the facts that need root are marked "could not check". Read-only.
pub async fn security_report(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    timeouts: Timeouts,
) -> Result<SecurityReport> {
    let want_root = server.user == "root" || sudo_password.is_some_and(|p| !p.is_empty());
    let pw = if want_root { sudo_password } else { None };
    let facts_job = async {
        let h = connect(server, key, via, timeouts.connect, false).await?;
        // a slow disk or a busy server: losing the whole report is worse than waiting (each slow command has its own limit)
        let long = Duration::from_secs(240).max(timeouts.command);
        // several searches over the whole disk
        let kisa_time = Duration::from_secs(480).max(timeouts.command);
        let result: Result<(String, bool, Admin, Option<String>)> = async {
            // No password given: an account whose sudo needs none (a sandbox, a lab box) is checked in full anyway.
            let passwordless = !want_root && matches!(crate::sudo::gate(&h, None, timeouts.command).await, crate::sudo::Gate::Run(_));
            if want_root || passwordless {
                match run_root(&h, SCRIPT, pw, long).await? {
                    RootRun::Output(out) => {
                        // the KISA items: only now that sudo is known to work, so that a wrong password is not tried twice
                        let kisa = match run_root(&h, crate::kisa::KISA_SCRIPT, pw, kisa_time).await {
                            Ok(RootRun::Output(o)) => Some(o),
                            _ => None,
                        };
                        return Ok((out, true, if server.user == "root" { Admin::Root } else { Admin::Sudo }, kisa));
                    }
                    RootRun::NoAdmin(a) => {
                        // wrong password and the like: still give the user what can be read without it
                        let o = run(&h, "sh -s", lf(SCRIPT).as_bytes(), long).await?;
                        return Ok((o.stdout, false, a, kisa_plain(&h, kisa_time).await));
                    }
                }
            }
            let o = run(&h, "sh -s", lf(SCRIPT).as_bytes(), long).await?;
            Ok((o.stdout, false, Admin::NeedPassword, kisa_plain(&h, kisa_time).await))
        }
        .await;
        let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        result
    };
    let (facts_res, ssh_res, fw_res) = tokio::join!(facts_job, sshd_status(server, key, via, pw, timeouts), firewall_status(server, key, via, pw, timeouts));
    let (out, privileged, admin, kisa_out) = facts_res?;
    let mut notes = Vec::new();
    if !privileged {
        notes.push(match &admin {
            Admin::NeedPassword if crate::sudo::sudo_asks_root(&server.id) => "관리자 권한 없이 읽을 수 있는 것만 점검했습니다. 이 서버의 sudo 는 root 비밀번호를 요구합니다. 서버 편집에서 root 비밀번호를 보관해 두면 방화벽·계정·sudo 설정·로그까지 전체를 점검합니다.".to_string(),
            Admin::NeedPassword => "관리자 권한 없이 읽을 수 있는 것만 점검했습니다. 서버 편집에서 sudo 비밀번호를 보관해 두면 방화벽·계정·sudo 설정·로그까지 전체를 점검합니다.".to_string(),
            a => format!("{} 관리자 권한 없이 읽을 수 있는 것만 점검했습니다.", admin_text(a)),
        });
    }
    let ssh = match ssh_res {
        Ok(s) => Some(s),
        Err(e) => {
            notes.push(format!("SSH 설정을 읽지 못했습니다: {e}"));
            None
        }
    };
    let fw = match fw_res {
        Ok(f) => Some(f),
        Err(e) => {
            notes.push(format!("방화벽을 읽지 못했습니다: {e}"));
            None
        }
    };
    let kisa = kisa_out.and_then(|o| crate::kisa::judged(&o, fw.as_ref(), admin.clone(), privileged));
    if kisa.is_none() {
        notes.push("KISA 항목(U-01~U-67)은 점검 스크립트가 끝까지 돌지 않아 이번에는 빠졌습니다. 다시 점검해 보세요.".to_string());
    }
    let mut report = build_report(&parse_facts(&out), ssh.as_ref(), fw.as_ref(), admin, privileged, &server.user, notes);
    report.asks_root = crate::sudo::sudo_asks_root(&server.id);
    crate::merge::put_together(&mut report, kisa);
    without_sudo(&mut report, &parse_facts(&out));
    Ok(report)
}

/// The "근거" commands must run when pasted: a server without sudo gets `doas`, or (none of the two) the
/// plain command.
fn without_sudo(report: &mut SecurityReport, f: &Facts) {
    let Some(how) = f.raw.get("ELEVATE").and_then(|v| v.first()) else { return };
    let with = if how == "doas" { "doas " } else { "" };
    for c in report.sections.iter_mut().flat_map(|s| s.checks.iter_mut()) {
        if let Some(e) = &mut c.evidence {
            e.command = e.command.replace("sudo ", with);
        }
    }
}

async fn kisa_plain(h: &crate::conn::Session, limit: Duration) -> Option<String> {
    run(h, "sh -s", lf(crate::kisa::KISA_SCRIPT).as_bytes(), limit).await.ok().map(|o| o.stdout)
}

/// The accounts of a server (the 계정 목록 page): the same facts the security report reads, but only the
/// account table. Read-only; with administrator rights the password state, sudo roles and keys are filled in.
#[derive(Debug, Clone, Serialize)]
pub struct AccountList {
    pub accounts: Vec<Account>,
    /// Accounts for programs (no login), apart from the people's accounts above.
    pub services: Vec<ServiceAccount>,
    /// Read with administrator rights (shadow, sudoers, other users' keys).
    pub privileged: bool,
    pub admin: Admin,
    pub os: Option<String>,
}

/// What the account page runs: the first part of the check, up to the account table, and who is logged in now. The rest
/// (a search of the whole disk, the package manager trying an upgrade) shows nothing there and took most of the wait.
fn account_script() -> String {
    const UPTO: &str = "echo ESS_STAGE=inventory\n";
    let end = SCRIPT.find(UPTO).map_or(SCRIPT.len(), |at| at + UPTO.len());
    let who = SCRIPT[end..].lines().find(|l| l.contains("echo \"ESS_WHO=")).unwrap_or_default();
    format!("{}{who}\n", &SCRIPT[..end])
}

pub async fn account_list(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<AccountList> {
    let want_root = server.user == "root" || sudo_password.is_some_and(|p| !p.is_empty());
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let long = Duration::from_secs(240).max(timeouts.command);
    let script = account_script();
    let res: Result<(String, bool, Admin)> = async {
        // An account whose sudo needs no password (a sandbox, a lab box) is read with administrator rights without asking
        // for one.
        let passwordless = !want_root && matches!(crate::sudo::gate(&h, None, timeouts.command).await, crate::sudo::Gate::Run(_));
        if want_root || passwordless {
            let pw = if want_root { sudo_password } else { None };
            match run_root(&h, &script, pw, long).await? {
                RootRun::Output(out) => return Ok((out, true, if server.user == "root" { Admin::Root } else { Admin::Sudo })),
                RootRun::NoAdmin(a) => {
                    let o = run(&h, "sh -s", lf(&script).as_bytes(), long).await?;
                    return Ok((o.stdout, false, a));
                }
            }
        }
        let o = run(&h, "sh -s", lf(&script).as_bytes(), long).await?;
        Ok((o.stdout, false, Admin::NeedPassword))
    }
    .await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let (out, privileged, admin) = res?;
    let facts = parse_facts(&out);
    // The account table is built from the first part of the script: if a later part (updates, ports, …) stopped on some
    // distribution, the accounts that were already read are still shown. Nothing readable at all is an error with the reason.
    if !facts.reached("inventory") {
        let rc = facts.rc.map(|c| format!(", 종료 코드 {c}")).unwrap_or_default();
        let said = if facts.noise.is_empty() { String::new() } else { format!(" 서버가 남긴 메시지: {}.", facts.noise.join(" / ")) };
        let at = if facts.last_key.is_empty() { "점검 내용이 하나도 오지 않았습니다".to_string() } else { format!("멈춘 곳: ESS_{} 다음", facts.last_key) };
        return Err(ess_core::Error::Remote(format!("서버에서 계정 정보를 끝까지 읽지 못했습니다 ({at}{rc}).{said}")));
    }
    let accounts = accounts_of(&facts);
    let services = service_accounts_of(&facts);
    Ok(AccountList { accounts, services, privileged, admin, os: facts.os.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{FwBackend, FwRule};

    fn rule(to: &str, action: &str, from: &str) -> FwRule {
        FwRule { id: "1".into(), to: to.into(), action: action.into(), from: from.into(), v6: false, text: String::new() }
    }

    fn fw(active: bool, default_in: &str, rules: Vec<FwRule>) -> FirewallStatus {
        FirewallStatus { admin: Admin::Sudo, tools: vec!["ufw".into()], backend: Some(FwBackend::Ufw), active, default_in: Some(default_in.into()), ssh_ports: vec![22], rules, note: None, raw: None, input4: vec![], input6: vec![], table4: vec![], table6: vec![], card: None, manager: None, in_use: vec![], idle: vec![], bans: vec![], docker_ports: vec![] }
    }

    const SAMPLE: &str = "ESS_UID=0\nESS_BEGIN\nESS_OS=Debian GNU/Linux 13 (trixie)\nESS_KERNEL=6.12.0\nESS_NOW=2000000\n\
ESS_UID0=toor\nESS_SHADOW=1\nESS_EMPTYPW=guest\nESS_ROOTPW=locked\nESS_LOGINUSER=hhok\nESS_SUDOGRP=sudo:hhok,claude\nESS_SUDOERS_READ=1\nESS_NOPASSWD=hhok ALL=(ALL) NOPASSWD: ALL\n\
ESS_PERM=/etc/shadow 644 root:shadow\nESS_PERM=/etc/passwd 644 root:root\nESS_PERM=/etc/sudoers 440 root:root\nESS_WW=/etc/cron.d/leaky\n\
ESS_SSHDIR=hhok 755 600 2\nESS_SSHDIR=root 700 - 0\nESS_SUID_ODD=/opt/odd/su2\n\
ESS_FAILLOCK_BIN=1\nESS_F2B_BIN=1\nESS_F2B_ACTIVE=inactive\n\
ESS_FAILED_SRC=journal\nESS_FAILED_N=412\nESS_ACCEPTED_PW=3\nESS_ACCEPTED_KEY=9\nESS_FAILED_IP=203.0.113.9 300\nESS_FAILED_USER=admin 200\nESS_WHO=hhok (10.0.0.2)\n\
ESS_PM=apt\nESS_REBOOT=1\nESS_UPG_N=12\nESS_UPG_SEC=4\nESS_APT_STAMP=100000\n\
ESS_LISTEN=tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:((\"sshd\",pid=614,fd=3))\n\
ESS_LISTEN=tcp   LISTEN 0      128             [::]:22            [::]:*    users:((\"sshd\",pid=614,fd=4))\n\
ESS_LISTEN=tcp   LISTEN 0      511          0.0.0.0:3306       0.0.0.0:*    users:((\"mysqld\",pid=900,fd=21))\n\
ESS_LISTEN=tcp   LISTEN 0      511        127.0.0.1:6379       0.0.0.0:*    users:((\"redis-server\",pid=901,fd=6))\n\
ESS_LISTEN=udp   UNCONN 0      0         127.0.0.54:53         0.0.0.0:*\n\
ESS_LISTEN=udp   UNCONN 0      0            0.0.0.0:68         0.0.0.0:*\n\
ESS_SYSCTL=kernel.randomize_va_space 1\nESS_SYSCTL=net.ipv4.ip_forward 1\nESS_NTP=no\nESS_DISK=/var 93%\nESS_END\n";

    fn find<'a>(r: &'a SecurityReport, section: &str, needle: &str) -> Option<&'a Check> {
        r.sections.iter().find(|s| s.id == section)?.checks.iter().find(|c| c.title.contains(needle))
    }

    #[test]
    fn the_account_page_runs_only_the_account_part_of_the_check() {
        let s = account_script();
        assert!(s.ends_with("echo \"ESS_WHO=$_w ${_r##* }\"; done\n"), "{}", &s[s.len() - 200..]);
        assert!(s.contains("ESS_ACCT=") && s.contains("ESS_SH=") && s.contains("ESS_AKFILE=") && s.contains("ESS_SUDORULE="));
        for left_out in ["ESS_SUID_ODD", "ESS_UPG_N", "ESS_LISTEN", "ESS_DBSCRIPT", "find / "] {
            assert!(!s.contains(left_out), "{left_out}");
        }
    }

    #[test]
    fn service_accounts_are_listed_apart_and_checked_for_being_closed() {
        let f = parse_facts(&SAMPLE.replace("ESS_END\n", "ESS_ACCT=daemon:2:2:/sbin:/usr/sbin/nologin\nESS_ACCT=nginx:990:990:/var/lib/nginx:/sbin/nologin\nESS_ACCT=ftp:14:50:/var/ftp:/bin/sh2\nESS_ACCT=hhok:1000:1000:/home/hhok:/bin/bash\nESS_SH=nginx:locked:19000:\nESS_SH=daemon:set:19000:\nESS_END\n"));
        let people: Vec<String> = accounts_of(&f).into_iter().map(|a| a.name).collect();
        assert!(!people.contains(&"nginx".to_string()) && !people.contains(&"daemon".to_string()), "{people:?}");
        let svc = service_accounts_of(&f);
        let nginx = svc.iter().find(|a| a.name == "nginx").expect("nginx");
        assert!(nginx.flags.is_empty() && nginx.password == "locked", "{nginx:?}");
        let daemon = svc.iter().find(|a| a.name == "daemon").expect("daemon");
        assert!(daemon.flags.iter().any(|m| m.contains("비밀번호가 설정")), "{daemon:?}");
        let ftp = svc.iter().find(|a| a.name == "ftp").expect("ftp");
        assert!(ftp.flags.iter().any(|m| m.contains("로그인 막는 셸")), "{ftp:?}");
        assert!(!svc.iter().any(|a| a.name == "hhok"), "people are not service accounts");
        assert!(!svc[0].flags.is_empty() && svc.last().unwrap().flags.is_empty(), "the ones that need a look come first");
    }

    #[test]
    fn facts_are_read_back() {
        let f = parse_facts(SAMPLE);
        assert!(f.complete && f.root && f.shadow);
        assert_eq!(f.os.as_deref(), Some("Debian GNU/Linux 13 (trixie)"));
        assert_eq!(f.uid0, vec!["toor"]);
        assert_eq!(f.empty_pw, vec!["guest"]);
        assert_eq!(f.sudo_groups, vec![("sudo".to_string(), vec!["hhok".to_string(), "claude".to_string()])]);
        assert_eq!(f.perms[0], ("/etc/shadow".to_string(), 0o644, "root:shadow".to_string()));
        assert_eq!(f.ssh_dirs[0], SshDir { user: "hhok".into(), dir_mode: Some(0o755), keys_mode: Some(0o600), keys: Some(2) });
        assert_eq!(f.ssh_dirs[1].keys_mode, None, "'-' means no authorized_keys file");
        assert_eq!(f.failed_ips, vec![("203.0.113.9".to_string(), 300)]);
        assert_eq!(f.listens.len(), 6);
        assert_eq!((f.listens[0].proto.as_str(), f.listens[0].scope, f.listens[0].port, f.listens[0].process.as_deref(), f.listens[0].v6, f.listens[0].addr.as_str()), ("tcp", Scope::Wild, 22, Some("sshd"), false, "0.0.0.0"));
        assert!(f.listens[1].v6 && f.listens[1].addr == "[::]", "{:?}", f.listens[1]);
        assert_eq!(f.listens[1].scope, Scope::Wild, "[::] is the wildcard");
        assert_eq!(f.listens[3].scope, Scope::Loopback);
        assert_eq!(f.disks, vec![("/var".to_string(), 93)]);
        assert!(!parse_facts("ESS_BEGIN\nESS_OS=x\n").complete, "no ESS_END: the script did not finish");
        // the exit code the wrapper adds is not "where it stopped": the last real marker is kept, and the code is told separately
        let cut = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_OS=x\nESS_F2B_BIN=0\nESS_RC=0\n");
        assert!(!cut.complete);
        assert_eq!((cut.last_key.as_str(), cut.rc), ("F2B_BIN", Some(0)));
        assert_eq!(parse_facts("ESS_RC=7\n").last_key, "", "nothing but the exit code came back");
    }

    #[test]
    fn the_other_port_readers_agree() {
        let f = parse_facts("ESS_NETSTAT=tcp6       0      0 :::80                   :::*                    LISTEN      812/nginx: master\nESS_NETSTAT=udp        0      0 127.0.0.53:53           0.0.0.0:*                           400/systemd-resolve\nESS_PROCNET=tcp wild 22\nESS_PROCNET=tcp6 lo 631\nESS_END\n");
        assert_eq!((f.listens[0].proto.as_str(), f.listens[0].scope, f.listens[0].port, f.listens[0].process.as_deref(), f.listens[0].v6), ("tcp", Scope::Wild, 80, Some("nginx"), true));
        assert_eq!(f.listens[1].scope, Scope::Loopback);
        assert_eq!((f.listens[2].port, f.listens[2].process.clone()), (22, None));
        assert_eq!(f.listens[3].scope, Scope::Loopback);
    }

    #[test]
    fn rules_are_matched_to_ports() {
        assert_eq!(covers("22/tcp", 22, "tcp"), Some(true));
        assert_eq!(covers("22/tcp", 22, "udp"), Some(false));
        assert_eq!(covers("22", 22, "udp"), Some(true));
        assert_eq!(covers("80,443/tcp", 443, "tcp"), Some(true));
        assert_eq!(covers("6000:6007/tcp", 6003, "tcp"), Some(true));
        assert_eq!(covers("6000:6007/tcp", 6008, "tcp"), Some(false));
        assert_eq!(covers("ssh", 22, "tcp"), Some(true));
        assert_eq!(covers("http", 22, "tcp"), Some(false));
        assert_eq!(covers("Nginx Full", 80, "tcp"), None, "application profiles cannot be read");
        assert_eq!(covers("Anywhere", 1234, "tcp"), Some(true));
    }

    #[test]
    fn the_firewall_decides_whether_a_port_is_reachable() {
        let on = fw(true, "deny", vec![rule("22/tcp", "ALLOW IN", "Anywhere"), rule("5432/tcp", "ALLOW IN", "10.0.0.0/24")]);
        assert_eq!(cover(Some(&on), 22, "tcp"), Cover::Open);
        assert_eq!(cover(Some(&on), 3306, "tcp"), Cover::Closed);
        assert_eq!(cover(Some(&on), 5432, "tcp"), Cover::Limited);
        let off = fw(false, "deny", vec![]);
        assert_eq!(cover(Some(&off), 3306, "tcp"), Cover::Open, "a firewall that is off blocks nothing");
        let allow_default = fw(true, "allow", vec![rule("3306/tcp", "DENY IN", "Anywhere")]);
        assert_eq!(cover(Some(&allow_default), 3306, "tcp"), Cover::Closed);
        assert_eq!(cover(Some(&allow_default), 80, "tcp"), Cover::Open);
        let profile = fw(true, "deny", vec![rule("Nginx Full", "ALLOW IN", "Anywhere")]);
        assert_eq!(cover(Some(&profile), 3306, "tcp"), Cover::Unknown);
        assert_eq!(cover(None, 22, "tcp"), Cover::Unknown);
    }

    #[test]
    fn a_server_with_nftables_gets_a_real_firewall_verdict_not_a_cannot_read_note() {
        let mut nft = fw(true, "drop", vec![rule("22/tcp", "ALLOW", "Anywhere")]);
        nft.backend = Some(FwBackend::Nftables);
        nft.tools = vec!["nft".into()];
        let sec = firewall_section(Some(&nft));
        assert!(sec.checks.iter().any(|c| c.title.contains("기본이 '차단'")), "{:?}", sec.checks.iter().map(|c| &c.title).collect::<Vec<_>>());
        assert!(!sec.checks.iter().any(|c| c.title.contains("읽지 못했습니다")));
        nft.active = false;
        nft.default_in = Some("accept".into());
        assert!(firewall_section(Some(&nft)).checks.iter().any(|c| c.title.contains("꺼져 있습니다")));
    }

    /// The classic hand-written iptables setup: policy ACCEPT, a few allows, everything else rejected last.
    #[test]
    fn iptables_rules_are_judged_in_order_like_the_kernel_does() {
        let st = crate::firewall::parse_status("ESS_TOOL=iptables\nESS_SSHPORT=22\nESS_IPT4_BEGIN\n-P INPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp -m conntrack --ctstate NEW -m tcp --dport 3306 -j ACCEPT\n-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 5432 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\nESS_IPT4_END\n", Admin::Root);
        assert_eq!(cover(Some(&st), 22, "tcp"), Cover::Open, "allowed before the final reject");
        assert_eq!(cover(Some(&st), 3306, "tcp"), Cover::Open);
        assert_eq!(cover(Some(&st), 5432, "tcp"), Cover::Limited);
        assert_eq!(cover(Some(&st), 6379, "tcp"), Cover::Closed);
        let sec = firewall_section(Some(&st));
        assert!(sec.checks.iter().any(|c| c.title.contains("기본이 '차단'")), "the final reject is a block default: {:?}", sec.checks.iter().map(|c| &c.title).collect::<Vec<_>>());
        let f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_END\n");
        assert_eq!(baseline(&f, None, Some(&st), &[]).iter().find(|i| i.label.contains("방화벽")).unwrap().state, "ok");
    }

    #[test]
    fn doas_is_listed_and_evidence_commands_fit_a_server_without_sudo() {
        let f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_ELEVATE=doas\nESS_DOASRULE=permit nopass :wheel\nESS_END\n");
        let mut r = build_report(&f, None, None, Admin::Root, true, "root", Vec::new());
        let found = r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.contains("doas")).expect("a doas line");
        assert_eq!(found.grade, Grade::Warn);
        r.sections.iter_mut().flat_map(|s| s.checks.iter_mut()).for_each(|c| {
            if c.evidence.is_none() {
                c.evidence = Some(Evidence { command: "sudo sshd -T".into(), lines: vec![], note: None, files: vec![] });
            }
        });
        without_sudo(&mut r, &f);
        assert!(r.sections.iter().flat_map(|s| &s.checks).all(|c| !c.evidence.as_ref().is_some_and(|e| e.command.contains("sudo "))));
    }

    #[test]
    fn waiting_updates_are_counted_only_from_a_list_that_was_read() {
        let of = |extra: &str| {
            let f = parse_facts(&format!("ESS_UID=0\nESS_BEGIN\nESS_PM=dnf\n{extra}ESS_END\n"));
            let r = build_report(&f, None, None, Admin::Root, true, "root", Vec::new());
            let first = r.sections.iter().find(|s| s.id == "updates").unwrap().checks[0].clone();
            let base = r.baseline.iter().find(|b| b.label.contains("보안 업데이트") && b.section == "updates" && !b.label.contains("자동")).unwrap().state.clone();
            (first, base)
        };
        let (c, b) = of("");
        assert!(c.grade == Grade::Unknown && c.title.contains("확인하지 못했") && b == "unknown");
        let (c, b) = of("ESS_UPG_N=0\nESS_UPG_SEC=0\n");
        assert!(c.grade == Grade::Good && b == "ok");
        let (c, b) = of("ESS_UPG_N=7\nESS_UPG_SEC=3\n");
        assert!(c.grade == Grade::Warn && c.title.contains("보안 업데이트 3개") && b == "bad");
        let (c, b) = of("ESS_UPG_N=7\n");
        assert!(c.grade == Grade::Info && c.title.contains("업데이트 7개") && b == "unknown");
    }

    #[test]
    fn the_report_shows_iptables_even_when_ufw_manages_the_firewall() {
        let both = crate::firewall::parse_status("ESS_TOOL=ufw\nESS_TOOL=firewall-cmd\nESS_FWD_STATE=running\nESS_UFW_BEGIN\nStatus: active\nESS_UFW_END\n", Admin::Root);
        let first = &firewall_section(Some(&both)).checks[0];
        assert_eq!(first.title, "사용 중인 방화벽: ufw (외 firewalld)");
        assert!(first.detail.contains("함께 켜져"), "{}", first.detail);

        let st = crate::firewall::parse_status("ESS_TOOL=ufw\nESS_TOOL=iptables\nESS_UFW_BEGIN\nStatus: inactive\nESS_UFW_END\nESS_IPT4_BEGIN\n-P INPUT ACCEPT\nESS_IPT4_END\nESS_IPT6_BEGIN\n-P INPUT ACCEPT\nESS_IPT6_END\n", Admin::Root);
        let sec = firewall_section(Some(&st));
        assert!(sec.checks.iter().any(|c| c.title.contains("꺼져 있습니다")));
        assert_eq!(sec.checks[0].title, "사용 중인 방화벽 없음");
        // lines that must survive the merge with the KISA items
        assert!(sec.checks.iter().filter(|c| c.covers == 28).all(|c| !c.title.starts_with("사용 중인") && !c.title.starts_with("iptables 확인")));
        assert_eq!(sec.checks[0].covers, 0);
        assert!(sec.checks[0].detail.contains("설치돼 있지만 쓰지 않는 것: ufw"), "{}", sec.checks[0].detail);
        let ipt = sec.checks.iter().find(|c| c.title.starts_with("iptables 확인")).expect("an iptables line");
        assert_eq!(ipt.grade, Grade::Info);
        assert!(ipt.detail.contains("IPv4: 기본 ACCEPT(허용) · 규칙 0개") && ipt.detail.contains("IPv6:") && ipt.detail.contains("막는 것이 없습니다"), "{}", ipt.detail);
    }

    #[test]
    fn nftables_new_connection_rules_are_for_everyone_too() {
        let st = crate::firewall::parse_status("ESS_TOOL=nft\nESS_NFT_TARGET=inet filter input\nESS_NFTC_BEGIN\ntable inet filter {\n\tchain input { # handle 1\n\t\ttype filter hook input priority filter; policy accept;\n\t\tct state established,related accept # handle 2\n\t\tct state new tcp dport 22 accept # handle 3\n\t\treject with icmpx admin-prohibited # handle 4\n\t}\n}\nESS_NFTC_END\n", Admin::Root);
        assert_eq!(cover(Some(&st), 22, "tcp"), Cover::Open);
        assert_eq!(cover(Some(&st), 3306, "tcp"), Cover::Closed);
        assert!(ends_in_deny(&st) && switched_on(&st));
    }

    #[test]
    fn a_jump_to_another_chain_is_not_guessed() {
        let ipt = |rules: &str| crate::firewall::parse_status(&format!("ESS_TOOL=iptables\nESS_IPT4_BEGIN\n-P INPUT DROP\n{rules}ESS_IPT4_END\n"), Admin::Root);
        let own = ipt("-A INPUT -j MY-RULES\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n");
        assert_eq!(cover(Some(&own), 22, "tcp"), Cover::Unknown, "the other chain may drop it first");
        assert_eq!(cover(Some(&own), 3306, "tcp"), Cover::Unknown, "or accept it");
        // decided before the jump: still known
        let first = ipt("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j MY-RULES\n");
        assert_eq!(cover(Some(&first), 22, "tcp"), Cover::Open);
        // fail2ban only bans single addresses, LOG only writes
        let f2b = ipt("-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A INPUT -j LOG --log-prefix \"in \"\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n");
        assert_eq!(cover(Some(&f2b), 22, "tcp"), Cover::Open);
        assert_eq!(cover(Some(&f2b), 3306, "tcp"), Cover::Closed);
    }

    #[test]
    fn nftables_and_iptables_block_what_a_rule_says_even_with_the_default_accept() {
        let mut nft = fw(false, "accept", vec![rule("3306/tcp", "DENY", "Anywhere"), rule("Anywhere", "허용(기본)", "Anywhere")]);
        nft.backend = Some(FwBackend::Nftables);
        assert_eq!(cover(Some(&nft), 3306, "tcp"), Cover::Closed, "no off switch: a drop rule works with policy accept");
        assert_eq!(cover(Some(&nft), 80, "tcp"), Cover::Open);
        // housekeeping rules (answers, loopback) are not read as "something is open" or "unreadable"
        nft.active = true;
        nft.default_in = Some("drop".into());
        nft.rules = vec![rule("22/tcp", "ALLOW", "Anywhere"), rule("ct state established,related accept", "허용(기본)", "Anywhere")];
        assert_eq!(cover(Some(&nft), 22, "tcp"), Cover::Open);
        assert_eq!(cover(Some(&nft), 3306, "tcp"), Cover::Closed);
        // an allow the form cannot express (an interface) makes the answer unsure instead of "closed"
        nft.rules.push(rule("iifname \"eth1\"", "ALLOW", "Anywhere"));
        assert_eq!(cover(Some(&nft), 3306, "tcp"), Cover::Unknown);
    }

    #[test]
    fn an_active_fail2ban_makes_a_missing_faillock_unimportant() {
        let mut f = parse_facts(SAMPLE);
        f.faillock_pam = false;
        let sec = login_section(&f, Some(true));
        assert!(sec.checks.iter().any(|c| c.title.contains("faillock") && c.grade == Grade::Info && c.title.contains("추천")), "without fail2ban it is a recommendation, not a warning");
        f.f2b_bin = true;
        f.f2b_active = Some("active".into());
        f.f2b_jails = Some("sshd".into());
        let sec = login_section(&f, Some(true));
        let c = sec.checks.iter().find(|c| c.title.contains("faillock")).unwrap();
        assert!(c.grade == Grade::Info && c.title.contains("fail2ban") && c.detail.contains("IP"), "{c:?}");
        f.f2b_jails = Some("nginx-http-auth".into());
        let sec = login_section(&f, Some(true));
        assert!(sec.checks.iter().any(|c| c.title.contains("faillock") && c.title.contains("추천")), "a fail2ban that does not watch sshd does not count");
    }

    #[test]
    fn the_password_policy_is_read_and_graded() {
        let sample = format!(
            "{SAMPLE}ESS_LOGINDEFS=PASS_MAX_DAYS=99999\nESS_LOGINDEFS=PASS_WARN_AGE=7\nESS_PWACCT=hhok 20000 99999 $y$\nESS_PWACCT=old 100 90 $1$\nESS_PWACCT=bob 100 - des\n"
        );
        let f = parse_facts(&sample);
        assert_eq!(f.login_defs.get("PASS_MAX_DAYS").map(String::as_str), Some("99999"));
        assert_eq!(f.pw_accts.len(), 3);
        assert_eq!(f.pw_accts[2], ("bob".to_string(), Some(100), None, "des".to_string()));
        let mut f = f;
        f.now = Some(20_000 * 86400);
        let sec = password_section(&f, Some(true));
        let by = |t: &str| sec.checks.iter().find(|c| c.title.contains(t));
        assert!(by("만료되지 않습니다").unwrap().grade == Grade::Info, "no expiry is information, not a warning");
        assert!(by("사용 기간이 지난").unwrap().detail.contains("로그인"), "old (expired 19810 days ago) is flagged");
        assert!(by("old").is_some() && by("약한 방식").unwrap().grade == Grade::Bad && by("약한 방식").unwrap().title.contains("MD5") && by("약한 방식").unwrap().title.contains("DES"));
        assert!(by("만료되지 않는 계정").unwrap().title.contains("hhok") && by("만료되지 않는 계정").unwrap().title.contains("bob"));
        assert!(by("강도를 검사하지 않습니다").unwrap().grade == Grade::Warn, "no pwquality with password logins on is a warning");
        assert!(by("같은 비밀번호").unwrap().grade == Grade::Info);
        let unknown = password_section(&f, None);
        assert!(unknown.checks.iter().find(|c| c.title.contains("강도를")).unwrap().grade == Grade::Info, "unknown password-login state: only a hint");
        let mut g = f.clone();
        g.pwq_pam = true;
        g.pwq.insert("minlen".into(), "6".into());
        g.pw_history = true;
        let sec = password_section(&g, Some(true));
        assert!(sec.checks.iter().any(|c| c.title.contains("최소 길이가 짧습니다") && c.grade == Grade::Warn));
        assert!(sec.checks.iter().any(|c| c.title.contains("다시 쓰지 못하게") && c.grade == Grade::Good));
        let mut h = g.clone();
        h.shadow = false;
        assert!(password_section(&h, Some(true)).checks.iter().any(|c| c.grade == Grade::Unknown), "without /etc/shadow the per-account part is 'could not check'");
        let r = build_report(&parse_facts(SAMPLE), None, None, Admin::Root, true, "root", vec![]);
        assert!(r.sections.iter().any(|s| s.id == "password"), "password logins unknown: the section is shown");
    }

    #[test]
    fn firewall_rules_are_listed_in_short_form_without_ipv6_twins() {
        let mut on = fw(true, "deny", vec![rule("25525/tcp", "ALLOW IN", "Anywhere"), rule("80/tcp", "ALLOW IN", "192.168.0.0/24"), rule("53", "DENY IN", "10.0.0.5")]);
        let mut twin = rule("25525/tcp", "ALLOW IN", "Anywhere");
        twin.v6 = true;
        on.rules.push(twin);
        let c = rules_check(&on).unwrap();
        assert_eq!(c.title, "방화벽 규칙 3개");
        assert!(c.detail.contains("ufw tcp/25525 allow"), "{}", c.detail);
        assert!(c.detail.contains("ufw tcp/80 allow 출발지 192.168.0.0/24") && c.detail.contains("ufw 53 deny 출발지 10.0.0.5"), "{}", c.detail);
        assert!(c.detail.contains("기본(들어오는 연결): deny"));
        assert_eq!(c.detail.matches("25525").count(), 1);
        assert!(rules_check(&fw(true, "deny", vec![])).is_none());
    }

    #[test]
    fn a_neglected_server_gets_a_low_score_and_clear_findings() {
        let f = parse_facts(SAMPLE);
        let firewall = fw(false, "allow", vec![]);
        let r = build_report(&f, None, Some(&firewall), Admin::Sudo, true, "hhok", vec![]);
        assert!(find(&r, "accounts", "UID 0").unwrap().grade == Grade::Bad);
        assert!(find(&r, "accounts", "비어 있는").unwrap().grade == Grade::Bad);
        assert!(find(&r, "accounts", "비밀번호 없이 모든 명령을 sudo").unwrap().grade == Grade::Warn);
        assert!(find(&r, "accounts", "비밀번호 없이 모든 명령을 sudo").unwrap().detail.contains("→ hhok 계정 은(는) 비밀번호 없이 어떤 명령이든"));
        // one line per file a KISA item looks at, so that each can be put together with its item
        let open: String = r.sections.iter().flat_map(|s| &s.checks).filter(|c| c.title.contains("권한이 위험하게")).map(|c| format!("{} {} {}\n", c.covers, c.title, c.detail)).collect();
        assert!(open.contains("18 ") && open.contains("/etc/shadow") && open.contains("25 ") && open.contains("leaky"), "{open}");
        assert!(find(&r, "accounts", "키 폴더").unwrap().detail.contains("755"));
        assert!(find(&r, "accounts", "setuid").is_some());
        assert!(find(&r, "login", "faillock").unwrap().grade == Grade::Info && find(&r, "login", "faillock").unwrap().title.contains("추천"), "faillock is only ever a recommendation");
        assert!(find(&r, "login", "fail2ban").unwrap().grade == Grade::Warn);
        assert!(find(&r, "login", "412").unwrap().detail.contains("203.0.113.9"));
        assert!(find(&r, "updates", "보안 업데이트 4개").is_some());
        assert!(find(&r, "updates", "재시작").is_some());
        assert!(find(&r, "updates", "자동").unwrap().grade == Grade::Warn);
        let mysql = find(&r, "ports", "MySQL").unwrap();
        assert!(mysql.grade == Grade::Bad && mysql.page.as_deref() == Some("firewall"), "an open DB port with no firewall is the worst case");
        assert!(find(&r, "ports", "Redis").is_none(), "redis listens on loopback only");
        assert!(find(&r, "ports", "TCP 포트 2개").unwrap().title.contains("22 sshd"));
        let ports = find(&r, "ports", "TCP 포트 2개").unwrap();
        assert!(ports.title.contains("UDP 포트 1개: 68"), "UDP is named, not counted: {}", ports.title);
        assert!(ports.detail.contains("TCP 22 · sshd — SSH: 암호화된 원격 접속"), "{}", ports.detail);
        assert!(ports.detail.contains("TCP 3306 · mysqld — MySQL/MariaDB"), "{}", ports.detail);
        assert!(ports.detail.contains("UDP 68 — DHCP"), "{}", ports.detail);
        assert!(!ports.detail.contains("6379") && !ports.detail.contains("UDP 53"), "loopback ports are not outside");
        assert!(find(&r, "system", "ASLR").unwrap().grade == Grade::Warn);
        assert!(find(&r, "system", "시간").unwrap().grade == Grade::Warn);
        assert!(find(&r, "system", "디스크 /var").unwrap().grade == Grade::Warn);
        assert!(find(&r, "firewall", "꺼져").unwrap().page.as_deref() == Some("firewall"));
        assert!(r.score < 40, "score {}", r.score);
        assert!(r.bad >= 4 && r.warn >= 8);
        assert_eq!(r.os.as_deref(), Some("Debian GNU/Linux 13 (trixie)"));
    }

    #[test]
    fn a_firewalled_key_only_server_with_updates_is_clean() {
        let good = "ESS_UID=0\nESS_BEGIN\nESS_SHADOW=1\nESS_ROOTPW=locked\nESS_LOGINUSER=hhok\nESS_SUDOERS_READ=1\n\
ESS_PERM=/etc/shadow 640 root:shadow\nESS_PERM=/etc/passwd 644 root:root\nESS_PERM=/etc/sudoers 440 root:root\nESS_SSHDIR=hhok 700 600 1\n\
ESS_F2B_BIN=1\nESS_F2B_ACTIVE=active\nESS_F2B_JAILS=sshd\nESS_F2B_BANNED=2\nESS_FAILED_SRC=journal\nESS_FAILED_N=0\nESS_ACCEPTED_PW=0\n\
ESS_PM=apt\nESS_UPG_N=0\nESS_UPG_SEC=0\nESS_NOW=100\nESS_APT_STAMP=90\nESS_UNATT_BIN=1\nESS_UNATT_ON=Unattended-Upgrade \"1\";\n\
ESS_LISTEN=tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\nESS_LISTEN=tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:((\"mysqld\",pid=2,fd=3))\n\
ESS_SYSCTL=kernel.randomize_va_space 2\nESS_NTP=yes\nESS_APPARMOR=1\nESS_END\n";
        let ssh = SshdStatus { admin: Admin::Sudo, sshd_path: Some("/usr/sbin/sshd".into()), version: None, effective: Some(vec![("passwordauthentication".into(), "no".into())]), lines: vec![], has_match: false, advanced: String::new(), ess_inline: false, findings: vec![crate::sshd::Finding { level: Level::Good, title: "비밀번호 로그인이 꺼져 있습니다".into(), detail: String::new() }] };
        let firewall = fw(true, "deny", vec![rule("22/tcp", "ALLOW IN", "Anywhere")]);
        let r = build_report(&parse_facts(good), Some(&ssh), Some(&firewall), Admin::Sudo, true, "hhok", vec![]);
        assert_eq!((r.bad, r.warn), (0, 0), "{:#?}", r.sections.iter().flat_map(|s| s.checks.iter().filter(|c| matches!(c.grade, Grade::Warn | Grade::Bad)).map(|c| &c.title)).collect::<Vec<_>>());
        assert_eq!(r.score, 100);
        assert!(find(&r, "ports", "MySQL").unwrap().grade == Grade::Info, "closed by the firewall: noted, not penalised");
        assert!(find(&r, "login", "faillock").unwrap().grade == Grade::Info, "key-only SSH: faillock matters little");
        assert!(!r.sections.iter().any(|s| s.id == "password"), "key-only SSH: no password policy section");
        assert!(find(&r, "login", "fail2ban 이 동작").unwrap().detail.contains("sshd"));
    }

    #[test]
    fn a_port_open_on_both_tcp_and_udp_is_one_warning() {
        let both = "ESS_UID=0\nESS_BEGIN\n\
ESS_LISTEN=udp UNCONN 0 0 0.0.0.0:111 0.0.0.0:* users:((\"rpcbind\",pid=1,fd=5))\n\
ESS_LISTEN=tcp LISTEN 0 128 0.0.0.0:111 0.0.0.0:* users:((\"rpcbind\",pid=1,fd=4))\nESS_END\n";
        let rpc = |fw: Option<&FirewallStatus>| {
            ports_section(&parse_facts(both), fw).checks.into_iter().filter(|c| c.title.contains("(111)")).map(|c| c.grade).collect::<Vec<_>>()
        };
        assert_eq!(rpc(Some(&fw(false, "allow", vec![]))), [Grade::Warn]);
        // closed for TCP, still open for UDP: the open one is what is reported
        assert_eq!(rpc(Some(&fw(true, "deny", vec![rule("111/udp", "ALLOW IN", "Anywhere")]))), [Grade::Warn]);
        assert_eq!(rpc(Some(&fw(true, "deny", vec![]))), [Grade::Info]);
    }

    #[test]
    fn yum_cron_is_recognised_on_yum_servers() {
        let find = |extra: &str| {
            let f = parse_facts(&format!("ESS_UID=1000\nESS_BEGIN\nESS_PM=yum\n{extra}ESS_END\n"));
            updates_section(&f).checks.iter().map(|c| (c.grade, c.title.clone())).collect::<Vec<_>>()
        };
        assert!(find("").iter().any(|(g, t)| *g == Grade::Info && t.contains("자동 업데이트가 설치되어 있지 않습니다")));
        assert!(find("ESS_UNATT_BIN=1\n").iter().any(|(g, t)| *g == Grade::Warn && t.contains("yum-cron") && t.contains("적용하지 않습니다")));
        assert!(find("ESS_UNATT_BIN=1\nESS_UNATT_ON=yum-cron\n").iter().any(|(g, t)| *g == Grade::Good && t.contains("yum-cron")));
    }

    #[test]
    fn a_setuid_search_that_was_cut_off_is_unknown_not_clean() {
        let report = |extra: &str| build_report(&parse_facts(&format!("ESS_UID=0\nESS_BEGIN\n{extra}ESS_END\n")), None, None, Admin::Sudo, true, "hhok", vec![]);
        let grade = |r: &SecurityReport| find(r, "accounts", "setuid").map(|c| c.grade);
        assert_eq!(grade(&report("")), None);
        assert_eq!(grade(&report("ESS_SUID_PARTIAL=1\n")), Some(Grade::Unknown));
        assert_eq!(grade(&report("ESS_SUID_PARTIAL=1\nESS_SUID_ODD=/opt/odd/su2\n")), Some(Grade::Warn), "what was found still counts");
    }

    #[test]
    fn package_managers_beyond_apt_and_dnf_get_a_manual_update_hint() {
        for (pm, hint) in [("zypper", "zypper list-patches"), ("pacman", "checkupdates"), ("apk", "apk version"), ("yum", "yum check-update")] {
            let f = parse_facts(&format!("ESS_UID=1000\nESS_BEGIN\nESS_PM={pm}\nESS_END\n"));
            let sec = updates_section(&f);
            let first = &sec.checks[0];
            assert_eq!(first.grade, Grade::Unknown, "{pm}");
            assert!(first.fix.as_deref().unwrap_or("").contains(hint), "{pm}: {:?}", first.fix);
        }
    }

    #[test]
    fn without_administrator_rights_unreadable_things_are_unknown_not_guessed() {
        let f = parse_facts("ESS_UID=1000\nESS_BEGIN\nESS_PERM=/etc/passwd 644 root:root\nESS_PM=apt\nESS_UPG_N=0\nESS_UPG_SEC=0\nESS_PROCNET=tcp wild 22\nESS_END\n");
        let denied = FirewallStatus { admin: Admin::NeedPassword, tools: vec![], backend: None, active: false, default_in: None, ssh_ports: vec![], rules: vec![], note: None, raw: None, input4: vec![], input6: vec![], table4: vec![], table6: vec![], card: None, manager: None, in_use: vec![], idle: vec![], bans: vec![], docker_ports: vec![] };
        let r = build_report(&f, None, Some(&denied), Admin::NeedPassword, false, "hhok", vec![]);
        for (sec, needle) in [("ssh", "SSH 설정을 확인하지"), ("firewall", "방화벽을 확인하지"), ("accounts", "비어 있는 계정을 확인하지"), ("accounts", "sudo 설정"), ("login", "로그인 실패 기록을 확인하지")] {
            assert_eq!(find(&r, sec, needle).map(|c| c.grade), Some(Grade::Unknown), "{sec}/{needle}");
        }
        assert!(r.unknown >= 5);
        assert!(find(&r, "ports", "TCP 포트 1개").unwrap().detail.contains("관리자 권한이 없어"));
        assert_eq!(i32::from(r.score), 100 - 4 * r.warn as i32 - 12 * r.bad as i32, "only warnings and problems cost points, never what could not be checked");
    }

    #[test]
    fn closed_network_mode_leaves_out_the_update_items_and_nothing_else() {
        let f = parse_facts(SAMPLE);
        let full = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        assert!(full.sections.iter().any(|s| s.id == "updates"), "the sample has an update section");
        assert!(full.baseline.iter().any(|b| b.section == "updates"));
        let mut r = full.clone();
        leave_out_internet_items(&mut r);
        assert!(r.sections.iter().all(|s| s.id != "updates" || s.checks.iter().all(|c| c.title.starts_with("재시작해야"))));
        assert!(r.baseline.iter().all(|b| b.section != "updates"));
        assert_eq!(r.sections.len() + usize::from(!r.sections.iter().any(|s| s.id == "updates")), full.sections.len());
        // the other sections are untouched
        for s in r.sections.iter().filter(|s| s.id != "updates") {
            assert_eq!(s.checks.len(), full.sections.iter().find(|x| x.id == s.id).unwrap().checks.len());
        }
        assert_eq!(r.good + r.info + r.warn + r.bad + r.unknown, r.sections.iter().map(|s| s.checks.len() as u32).sum::<u32>());
        assert!(r.notes.iter().any(|n| n.contains("폐쇄망")));
    }

    #[test]
    fn a_script_that_did_not_finish_is_reported_not_trusted() {
        let r = build_report(&parse_facts("ESS_UID=0\nESS_BEGIN\nESS_OS=x\n"), None, None, Admin::Root, true, "root", vec![]);
        assert!(r.sections.iter().all(|s| s.id == "ssh" || s.id == "firewall"));
        assert!(r.notes.iter().any(|n| n.contains("끝까지")));
    }

    #[test]
    fn a_cut_off_check_still_shows_the_parts_that_ran_to_their_end() {
        // accounts, password policy and login protection were done; the check stopped inside the updates part
        let out = "ESS_UID=0\nESS_BEGIN\nESS_OS=x\nESS_NOW=1700000000\nESS_SHADOW=1\nESS_STAGE=inventory\nESS_STAGE=password\nESS_PERM=/etc/passwd 644 root:root\nESS_STAGE=permissions\nESS_F2B_BIN=0\nESS_STAGE=login\nESS_PM=apt\nESS_RC=137\n";
        let f = parse_facts(out);
        assert!(!f.complete && f.reached("login") && !f.reached("updates") && !f.reached("ports"));
        assert_eq!((f.last_key.as_str(), f.rc), ("PM", Some(137)), "stage marks are not 'where it stopped'");
        let r = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        let ids: Vec<&str> = r.sections.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"accounts") && ids.contains(&"login") && ids.contains(&"password"), "{ids:?}");
        assert!(!ids.contains(&"updates") && !ids.contains(&"ports") && !ids.contains(&"system"), "{ids:?}");
        assert!(r.notes.iter().any(|n| n.contains("빠진 항목") && n.contains("업데이트") && n.contains("열린 포트") && !n.contains("계정,")), "{:?}", r.notes);
        assert!(r.notes.iter().any(|n| n.contains("종료 코드 137")));
        // a finished check has every part, with or without stage marks
        let done = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_END\n");
        assert!(["permissions", "login", "password", "updates", "ports", "db", "system", "inventory"].iter().all(|s| done.reached(s)));
        // the end mark is found even when the last line before it had no newline
        assert!(parse_facts("ESS_UID=0\nESS_BEGIN\nESS_DISK=/ 90%\nESS_END\n").complete);
    }

    #[test]
    fn checks_that_do_not_apply_in_wsl_or_a_container_are_left_out_of_the_score() {
        let base = "ESS_UID=0\nESS_BEGIN\nESS_OS=Rocky Linux 10.2\nESS_SYSCTL=kernel.randomize_va_space 2\nESS_SELINUX=Disabled\nESS_NTP=no\nESS_DISK=/usr/src/linux-headers-6.18-WSL2 100% ro\nESS_DISK=/var 99%\nESS_END\n";
        let on_server = build_report(&parse_facts(base), None, None, Admin::Root, true, "root", vec![]);
        let wsl = build_report(&parse_facts(&base.replace("ESS_BEGIN\n", "ESS_BEGIN\nESS_ENV=wsl\n")), None, None, Admin::Root, true, "root", vec![]);
        let find = |r: &SecurityReport, t: &str| r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.contains(t)).map(|c| c.grade);
        // on a real server both are warnings, and a full read-only disk is only a note
        assert_eq!(find(&on_server, "SELinux"), Some(Grade::Warn));
        assert_eq!(find(&on_server, "시간 동기화"), Some(Grade::Warn));
        assert_eq!(find(&on_server, "읽기 전용 디스크"), Some(Grade::Info));
        // a full disk that can be written to is still a problem, everywhere
        assert_eq!(find(&on_server, "디스크 /var"), Some(Grade::Bad));
        assert_eq!(find(&wsl, "디스크 /var"), Some(Grade::Bad));
        // in WSL the two that cannot be changed there are "not applicable": listed, but not scored
        assert_eq!(find(&wsl, "SELinux"), Some(Grade::Info));
        assert_eq!(find(&wsl, "시간 동기화"), Some(Grade::Info));
        assert!(wsl.notes.iter().any(|n| n.contains("WSL")) && !on_server.notes.iter().any(|n| n.contains("WSL")));
        assert!(wsl.score > on_server.score, "{} vs {}", wsl.score, on_server.score);
        let ct = build_report(&parse_facts(&base.replace("ESS_BEGIN\n", "ESS_BEGIN\nESS_ENV=container\n")), None, None, Admin::Root, true, "root", vec![]);
        assert!(ct.notes.iter().any(|n| n.contains("컨테이너")) && find(&ct, "SELinux") == Some(Grade::Info));
        // an unknown environment name is not trusted
        assert!(parse_facts("ESS_ENV=whatever\n").env.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_database_part_that_dies_does_not_stop_the_rest_of_the_check() {
        // replace the database part by something that dies the way a shell does on a syntax error
        let (a, rest) = SCRIPT.split_once("<<'ESS_DBSCRIPT'\n").expect("the database part is a program of its own");
        let (_, z) = rest.split_once("\nESS_DBSCRIPT\n").unwrap();
        let script = format!("{a}<<'ESS_DBSCRIPT'\necho 'sh: line 7: syntax error near unexpected token' >&2\nexit 2\nESS_DBSCRIPT\n{z}");
        let o = std::process::Command::new("/bin/sh").arg("-c").arg(&script).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        let f = parse_facts(&out);
        assert!(f.complete && f.reached("system"), "the rest still ran: {out}");
        assert!(f.raw.get("DBFAIL").is_some_and(|v| v[0].starts_with("2 ") && v[0].contains("syntax error")), "{:?}", f.raw.get("DBFAIL"));
        let r = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        assert!(r.notes.iter().any(|n| n.contains("데이터베이스 점검이 중간에 멈춰") && n.contains("종료 코드 2")), "{:?}", r.notes);
        assert!(r.sections.iter().any(|s| s.id == "system") && !r.sections.iter().any(|s| s.id == "db"));
    }

    #[test]
    fn the_accounts_survive_a_later_part_of_the_script_stopping() {
        let out = "ESS_UID=1000\nESS_BEGIN\nESS_OS=Fedora Linux 45\nESS_ACCT=alice:1000:/bin/bash:/home/alice\nESS_STAGE=inventory\nESS_PM=dnf\nESS_RC=1\n";
        let f = parse_facts(out);
        assert!(!f.complete && f.reached("inventory"), "the accounts part ended even though the script did not");
        assert!(!parse_facts("ESS_UID=1000\nESS_BEGIN\nESS_RC=1\n").reached("inventory"));
    }

    #[cfg(unix)]
    #[test]
    fn the_report_reads_the_same_on_a_machine_without_awk() {
        // a minimal image (a fresh Fedora WSL rootfs, say) can lack awk: nothing in the readings may depend on it
        let dir = std::env::temp_dir().join(format!("ess-noawk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for d in ["/usr/bin", "/bin"] {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.contains("awk") { continue; }
                let _ = std::os::unix::fs::symlink(e.path(), dir.join(&n));
            }
        }
        let run = |path: Option<&std::path::Path>| {
            let mut c = std::process::Command::new("/bin/sh");
            c.arg("-c").arg(SCRIPT);
            if let Some(p) = path { c.env("PATH", p); }
            let o = c.output().unwrap();
            (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
        };
        let (without, err) = run(Some(&dir));
        let (with, _) = run(None);
        assert!(!err.contains("awk"), "something still calls awk: {err}");
        let f = parse_facts(&without);
        assert!(f.accts.iter().any(|a| a.0 == "root" && a.1 == 0), "root is read without awk: {without}");
        assert!(accounts_of(&f).iter().any(|a| a.name == "root"));
        let r = build_report(&f, None, None, Admin::Root, f.root, "root", vec![]);
        assert!(!r.notes.iter().any(|n| n.contains("awk")), "no note about a missing awk is needed any more: {:?}", r.notes);
        // every reading is the same with and without awk (a check that reads nothing would look fine)
        // the SUID search stops at its time limit: how far each run got is not about awk (a CI runner with many images)
        let cut = [&with, &without].iter().any(|t| t.lines().any(|l| l == "ESS_SUID_PARTIAL=1"));
        let keep = |t: &str| -> Vec<String> {
            let mut v: Vec<String> = t.lines().filter(|l| !(cut && l.starts_with("ESS_SUID"))).filter(|l| l.starts_with("ESS_") && !l.starts_with("ESS_LOGIN=") && !l.starts_with("ESS_WHO=") && !l.starts_with("ESS_UPTIME") && !l.starts_with("ESS_LISTEN=") && !l.starts_with("ESS_STAGE=") && !l.starts_with("ESS_NOW=") && !l.starts_with("ESS_SUDOLOG=")).map(str::to_string).collect();
            v.sort();
            v
        };
        assert!(keep(&with).len() > 20, "{with}");
        let (a, b) = (keep(&without), keep(&with));
        let only_without: Vec<&String> = a.iter().filter(|l| !b.contains(l)).collect();
        let only_with: Vec<&String> = b.iter().filter(|l| !a.contains(l)).collect();
        assert!(only_without.is_empty() && only_with.is_empty(), "the readings differ without awk\nonly without awk: {only_without:?}\nonly with awk: {only_with:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_the_server_said_when_it_stopped_is_shown() {
        let f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_OS=x\nsh: line 412: syntax error near unexpected token `)'\nESS_RC=2\n");
        assert_eq!((f.last_key.as_str(), f.rc), ("OS", Some(2)));
        assert_eq!(f.noise, ["sh: line 412: syntax error near unexpected token `)'"]);
        let r = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        assert!(r.notes.iter().any(|n| n.contains("마지막에 남긴 메시지") && n.contains("syntax error")), "{:?}", r.notes);
        assert!(parse_facts("ESS_UID=0\nESS_BEGIN\nESS_END\n").noise.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_script_really_runs_here() {
        let o = std::process::Command::new("/bin/sh").arg("-c").arg(SCRIPT).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        let f = parse_facts(&out);
        assert!(f.complete, "the script must reach its end: {out}");
        assert_eq!(f.stages, ["inventory", "password", "permissions", "login", "updates", "ports", "db", "system"], "every part says when it is done, in order");
        assert!(f.kernel.is_some() && f.now.is_some());
        assert!(f.perms.iter().any(|(p, _, _)| p == "/etc/passwd"));
        let r = build_report(&f, None, None, Admin::Root, f.root, "root", vec![]);
        // (a database section is added when the machine running the test has one)
        assert!((8..=9).contains(&r.sections.len()) && r.score <= 100, "{}", r.sections.len());
    }

    #[test]
    fn sudo_rules_are_sorted_by_how_dangerous_they_are() {
        let all = sudo_rule("hhok ALL=(ALL:ALL) NOPASSWD: ALL").unwrap();
        assert!(all.nopasswd && all.all && all.runas == "ALL:ALL");
        assert!(explain(&all).contains("비밀번호 없이 어떤 명령이든"));
        let mc = sudo_rule("claude ALL=(root) NOPASSWD: /usr/bin/mc, /usr/sbin/ufw status").unwrap();
        assert_eq!(mc.cmds, vec!["/usr/bin/mc", "/usr/sbin/ufw status"]);
        assert!(escapes(&mc.cmds[0]) && !escapes(&mc.cmds[1]));
        let pw = sudo_rule("%sudo   ALL=(ALL:ALL) ALL").unwrap();
        assert!(!pw.nopasswd && pw.all && explain(&pw).contains("sudo 그룹의 모든 계정") && explain(&pw).contains("자기 비밀번호"));
        let tags = sudo_rule("ops ALL=(root) NOPASSWD:SETENV: /usr/bin/systemctl restart nginx").unwrap();
        assert!(tags.nopasswd && tags.cmds == vec!["/usr/bin/systemctl restart nginx"]);
        assert!(sudo_rule("garbage").is_none());

        let mut f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_SUDOERS_READ=1\nESS_END\n");
        let mut c = vec![];
        nopasswd_checks(&f, &mut c);
        assert!(c[0].grade == Grade::Good);
        f.sudo_rules = vec!["%sudo ALL=(ALL:ALL) ALL".into(), "claude ALL=(root) NOPASSWD: /usr/bin/mc".into(), "backup ALL=(root) NOPASSWD: /usr/bin/rsync-snap".into()];
        let mut c = vec![];
        nopasswd_checks(&f, &mut c);
        assert!(c.iter().all(|x| !x.title.contains("모든 명령을")), "a rule that asks for a password is not a NOPASSWD problem");
        let esc = c.iter().find(|x| x.title.contains("빠져나갈")).unwrap();
        assert!(esc.grade == Grade::Warn && esc.title.contains("mc") && esc.detail.contains("→ claude 계정"));
        let narrow = c.iter().find(|x| x.title.contains("정해진 명령만")).unwrap();
        assert!(narrow.grade == Grade::Info && narrow.detail.contains("rsync-snap"));
        f.sudoers_read = false;
        let mut c = vec![];
        nopasswd_checks(&f, &mut c);
        assert!(c[0].grade == Grade::Unknown, "unreadable sudoers is never 'no problem'");
    }

    #[test]
    fn sudo_rules_the_organization_part_of_ess_wrote_are_told_apart_from_hand_made_ones() {
        let f = parse_facts(
            "ESS_UID=0\nESS_BEGIN\nESS_SUDOERS_READ=1\n\
ESS_SUDORULE=submaster ALL=(ALL) NOPASSWD: ALL\nESS_SUDORULE=hhok ALL=(root) NOPASSWD: ALL\nESS_SUDORULE=claude ALL=(ALL) NOPASSWD: ALL\n\
ESS_SUDO_ORG=submaster ALL=(ALL) NOPASSWD: ALL\nESS_ORGACCT=submaster\nESS_ACCT=submaster:1002:1002:/home/submaster:/bin/bash\n",
        );
        let mut c = vec![];
        nopasswd_checks(&f, &mut c);
        let org = c.iter().find(|x| x.title.contains("조직(ESS)이 준")).unwrap();
        assert!(org.grade == Grade::Info && org.title.contains("submaster") && !org.title.contains("hhok"));
        let warn = c.iter().find(|x| x.title.contains("모든 명령을")).unwrap();
        assert!(warn.grade == Grade::Warn && warn.title.contains("hhok") && warn.title.contains("claude") && !warn.title.contains("submaster"), "{}", warn.title);
        // only org rules: no warning, and no "there is none" praise either
        let f2 = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_SUDOERS_READ=1\nESS_SUDORULE=submaster ALL=(ALL) NOPASSWD: ALL\nESS_SUDO_ORG=submaster ALL=(ALL) NOPASSWD: ALL\n");
        let mut c2 = vec![];
        nopasswd_checks(&f2, &mut c2);
        assert!(c2.len() == 1 && c2[0].grade == Grade::Info);
        // a hand-made rule is never taken for an organization one by its name alone
        let f3 = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_SUDOERS_READ=1\nESS_SUDORULE=submaster ALL=(ALL) NOPASSWD: ALL\nESS_ORGACCT=submaster\n");
        let mut c3 = vec![];
        nopasswd_checks(&f3, &mut c3);
        assert!(c3.iter().any(|x| x.grade == Grade::Warn));
        // the account list says who made the account
        let accts = accounts_of(&f);
        assert!(accts.iter().find(|a| a.name == "submaster").unwrap().notes.iter().any(|n| n.contains("조직 기능이 만든")));
    }

    #[test]
    fn the_report_says_whose_account_it_is_and_what_it_is_in_the_organization() {
        let base = "ESS_UID=0\nESS_BEGIN\nESS_SHADOW=1\nESS_SUDOERS_READ=1\n\
ESS_ACCT=acmeroot:1001:1001:/home/acmeroot:/bin/bash\nESS_ACCT=boss:1002:1002:/home/boss:/bin/bash\nESS_ACCT=need-top:1003:1003:/home/need-top:/bin/bash\nESS_ACCT=hand:1004:1004:/home/hand:/bin/bash\n\
ESS_ORGACCT=acmeroot\nESS_ORGACCT=boss\nESS_ORGACCT=need-top\n\
ESS_GRP=ess-root:x:990:acmeroot\nESS_GRP=ess-admins:x:991:boss,hand\n";
        let note = |facts: &str, who: &str| -> String {
            let f = parse_facts(&format!("{base}{facts}"));
            accounts_of(&f).into_iter().find(|a| a.name == who).unwrap().notes.join(" | ")
        };
        let named = "ESS_ORGNAME=Acme 본사\n";
        let n = note(named, "acmeroot");
        assert!(n.contains("'Acme 본사' 조직의 ROOT") && n.contains("조직 기능이 만든"), "{n}");
        let n = note(named, "boss");
        assert!(n.contains("'Acme 본사' 조직의 관리자 계정"), "{n}");
        let n = note(named, "need-top");
        assert!(n.contains("'Acme 본사' 조직의 구성원 계정"), "{n}");
        // a server set up by an older version has neither label: the old wording stays
        let n = note("", "need-top");
        assert!(n.contains("ESS 의 조직 기능이 만든 계정입니다") && !n.contains("ROOT") && !n.contains("관리자"), "{n}");
        let n = note("", "acmeroot");
        assert!(n.contains("조직의 ROOT"), "role without a name still says what it is: {n}");
        // a hand-made account is never taken for the organization's by being put in a label group
        let n = note(named, "hand");
        assert!(!n.contains("ESS 의"), "{n}");
        // the name read from the server is cleaned again (it is shown on screen)
        let n = note("ESS_ORGNAME=<b>x</b>\n", "boss");
        assert!(!n.contains('<') && !n.contains('>') && n.contains("'bxb' 조직"), "{n}");
    }

    const ACCTS: &str = "ESS_UID=0\nESS_BEGIN\nESS_NOW=1000000000\nESS_SHADOW=1\nESS_SUDOERS_READ=1\n\
ESS_ACCT=root:0:0:/root:/bin/bash\nESS_ACCT=daemon:1:1:/usr/sbin:/usr/sbin/nologin\nESS_ACCT=hhok:1000:1000:/home/hhok:/bin/bash\n\
ESS_ACCT=claude:1001:1001:/home/claude:/bin/bash\nESS_ACCT=games:5:60:/usr/games:/bin/sh\nESS_ACCT=toor:0:0:/root:/bin/bash\nESS_ACCT=www-data:33:33:/var/www:/usr/sbin/nologin\n\
ESS_ACCT=nixbld1:30001:30000:/var/empty:/sbin/nologin\nESS_ACCT=svc:1005:1005:/home/svc:/usr/sbin/nologin\nESS_SH=nixbld1:locked:11000:\nESS_SH=svc:set:11000:\n\
ESS_ACCT=postgres:105:110:/var/lib/postgresql:/bin/bash\nESS_SH=postgres:locked:11000:\n\
ESS_GRP=sudo:x:27:hhok\nESS_GRP=docker:x:990:claude\n\
ESS_SH=root:locked:19000:\nESS_SH=hhok:set:11570:\nESS_SH=claude:locked:11573:\nESS_SH=games:empty:11000:\nESS_SH=toor:set:11570:11000\n\
ESS_SUDORULE=claude ALL=(ALL) NOPASSWD: ALL\nESS_LASTCMD=1\n\
ESS_LAST=hhok|hhok     pts/0        192.168.0.10     Tue Nov  3 21:10   still logged in\n\
ESS_HOMEBIRTH=claude 999900000\n\
ESS_AKFILE=hhok|ok\nESS_AK=hhok|256 SHA256:abcDEF hhok@pc (ED25519)\nESS_AK=hhok|1024 SHA256:old no comment (RSA)\nESS_AKFILE=claude|unreadable\n\
ESS_WHO=hhok (192.168.0.10)\nESS_END\n";

    #[test]
    fn a_key_line_reads_the_same_as_a_current_ssh_keygen_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        for (kind, extra) in [("ed25519", vec![]), ("rsa", vec!["-b", "3072"]), ("ecdsa", vec!["-b", "384"])] {
            let path = dir.path().join(kind);
            let made = std::process::Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-C", "two words", "-f"]).arg(&path).args(&extra).status();
            if !made.is_ok_and(|s| s.success()) {
                eprintln!("skipped: no ssh-keygen");
                return;
            }
            let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
            let out = std::process::Command::new("ssh-keygen").args(["-l", "-E", "sha256", "-f"]).arg(path.with_extension("pub")).output().unwrap();
            let shown = String::from_utf8(out.stdout).unwrap();
            if !out.status.success() {
                eprintln!("skipped: this ssh-keygen has no -E");
                return;
            }
            let k = account_key(&format!("command=\"ssh-add -l\",no-pty {}", public.trim())).unwrap();
            assert_eq!(format!("{} {} {} ({})", k.bits, k.fingerprint, k.comment, k.kind), shown.trim());
        }
        assert!(account_key("ssh-ed25519 not-a-key x").is_none() && account_key("").is_none());
    }

    #[test]
    fn the_account_inventory_shows_who_can_do_what() {
        let f = parse_facts(ACCTS);
        let a = accounts_of(&f);
        let names: Vec<&str> = a.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["root", "toor", "games", "postgres", "hhok", "claude", "svc"], "locked accounts without a shell are left out (a usable password keeps one in); root first");
        let hhok = a.iter().find(|x| x.name == "hhok").unwrap();
        assert!(hhok.roles.iter().any(|r| r.contains("sudo 그룹")) && hhok.password == "set" && hhok.logged_in);
        assert_eq!(hhok.last_login.as_deref(), Some("pts/0 192.168.0.10 Tue Nov 3 21:10 still logged in"));
        let keys = hhok.keys.as_ref().unwrap();
        assert_eq!(keys[0], AccountKey { bits: 256, kind: "ED25519".into(), fingerprint: "SHA256:abcDEF".into(), comment: "hhok@pc".into() });
        assert!(keys[1].comment.is_empty() && hhok.flags.iter().any(|x| x.contains("RSA 1024")));
        let claude = a.iter().find(|x| x.name == "claude").unwrap();
        assert!(claude.keys.is_none(), "an unreadable authorized_keys is 'unknown', not 'no keys'");
        assert!(claude.roles.iter().any(|r| r.contains("docker")) && claude.roles.iter().any(|r| r.contains("비밀번호 없이 모든 명령")));
        assert!(claude.notes.iter().any(|n| n.contains("홈 폴더")) && claude.notes.iter().any(|n| n.contains("비밀번호가 설정")));
        assert!(claude.last_login.is_none());
        let toor = a.iter().find(|x| x.name == "toor").unwrap();
        assert!(toor.flags.iter().any(|x| x.contains("UID 0")) && toor.notes.iter().any(|n| n.contains("끝났습니다")));
        let games = a.iter().find(|x| x.name == "games").unwrap();
        assert!(games.flags.iter().any(|x| x.contains("시스템 계정 번호")) && games.flags.iter().any(|x| x.contains("비어")));
        assert_eq!(a.iter().find(|x| x.name == "root").unwrap().password, "locked");
        let pg = a.iter().find(|x| x.name == "postgres").unwrap();
        assert!(pg.flags.is_empty() && pg.notes.iter().any(|n| n.contains("PostgreSQL 패키지")), "{pg:?}");
        let mut g = f.clone();
        g.sh.insert("postgres".into(), ("set".into(), None, None));
        let pg = accounts_of(&g).into_iter().find(|x| x.name == "postgres").unwrap();
        assert!(pg.flags.iter().any(|x| x.contains("로그인할 수 있습니다")), "a postgres account with a password is still flagged: {pg:?}");

        let r = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        assert_eq!(r.accounts.len(), 7);
        let w = find(&r, "accounts", "확인이 필요한 계정").unwrap();
        assert!(!w.detail.contains("postgres"), "postgres with a shell, locked and without keys, is how the package makes it");
        assert!(w.grade == Grade::Warn && w.detail.contains("toor") && w.detail.contains("games"));
        let b = |l: &str| r.baseline.iter().find(|x| x.label.contains(l)).unwrap().state.clone();
        assert_eq!(b("모든 명령을 sudo"), "bad");
        assert_eq!(b("확인이 필요한 계정"), "bad");
        assert_eq!(b("SSH 비밀번호"), "unknown");
        // the wording follows the state: a problem reads as a problem, not as "없음" with a cross
        let flagged = r.baseline.iter().find(|x| x.state == "bad" && x.label.contains("확인이 필요한 계정")).unwrap();
        assert_eq!((flagged.label.as_str(), flagged.section.as_str()), ("확인이 필요한 계정 있음", "accounts-table"));
        assert!(r.baseline.iter().filter(|x| x.state == "bad").all(|x| !x.label.ends_with("없음") && !x.section.is_empty()), "{:?}", r.baseline);
        assert_eq!(r.baseline.iter().find(|x| x.label.contains("SSH 비밀번호")).unwrap().label, "SSH 비밀번호 대입 공격 대비", "unknown: just the topic");
        assert_eq!(b("방화벽"), "unknown");
    }

    #[test]
    fn recent_sudo_use_leaves_out_what_ess_did_itself() {
        let j = sudo_log_entry("2026-11-03T21:10:05+0900 hhok sudo[1234]:     hhok : TTY=pts/0 ; PWD=/home/hhok ; USER=root ; COMMAND=/usr/bin/apt upgrade").unwrap();
        assert_eq!(j, ("2026-11-03 21:10".into(), "hhok".into(), "/usr/bin/apt upgrade".into(), false));
        let e = sudo_log_entry("2026-11-03T21:11:00+0900 hhok sudo[99]:   claude : PWD=/home/claude ; USER=root ; COMMAND=/usr/bin/sh /tmp/tmp.AbC123").unwrap();
        assert!(e.3 && e.1 == "claude");
        let a = sudo_log_entry("Nov  3 21:10:05 hhok sudo:     hhok : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls").unwrap();
        assert_eq!((a.0.as_str(), a.1.as_str()), ("Nov 3 21:10:05", "hhok"));
        let mut f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_END\n");
        f.sudo_log = vec!["2026-11-03T21:10:05+0900 h sudo[1]:     hhok : USER=root ; COMMAND=/usr/bin/apt upgrade".into(), "2026-11-03T21:11:00+0900 h sudo[2]:   claude : USER=root ; COMMAND=/usr/bin/sh /tmp/tmp.AbC123".into()];
        let mut c = vec![];
        sudo_log_check(&f, &mut c);
        assert!(c[0].title.contains("1번 (hhok)") && c[0].detail.contains("apt upgrade") && c[0].detail.contains("ESS 가 점검·설정을 위해 실행한 것 1번"));
        f.root = false;
        let mut c = vec![];
        sudo_log_check(&f, &mut c);
        assert!(c[0].grade == Grade::Unknown);
    }

    #[test]
    fn ipv6_left_open_by_ufw_is_found() {
        let mut f = parse_facts(SAMPLE);
        let on = fw(true, "deny", vec![rule("22/tcp", "ALLOW IN", "Anywhere")]);
        assert_eq!(ipv6_gap(&f, Some(&on)), None, "IPV6= not read: cannot tell");
        f.ufw_ipv6 = Some(false);
        assert_eq!(ipv6_gap(&f, Some(&on)), Some(true), "sshd listens on [::] and ufw ignores IPv6");
        let r = build_report(&f, None, Some(&on), Admin::Sudo, true, "hhok", vec![]);
        let g = find(&r, "ports", "IPv6").unwrap();
        assert!(g.grade == Grade::Warn && g.fix.as_deref().unwrap_or("").contains("IPV6=yes"));
        assert_eq!(r.baseline.iter().find(|b| b.label.contains("IPv6")).unwrap().state, "bad");
        f.sysctl.insert("net.ipv6.conf.all.disable_ipv6".into(), "1".into());
        assert_eq!(ipv6_gap(&f, Some(&on)), None, "IPv6 switched off: nothing to filter");
        f.sysctl.remove("net.ipv6.conf.all.disable_ipv6");
        f.ufw_ipv6 = Some(true);
        assert_eq!(ipv6_gap(&f, Some(&on)), Some(false));
    }

    #[test]
    fn a_log_that_does_not_even_show_this_login_is_not_trusted() {
        let mut f = parse_facts(SAMPLE);
        f.failed_n = 0;
        f.failed_ips.clear();
        f.failed_users.clear();
        f.accepted_key = 0;
        f.accepted_pw = 0;
        let r = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        assert!(find(&r, "login", "제대로 읽지 못했습니다").unwrap().grade == Grade::Unknown);
    }

    /// The "근거" (command + what the server printed) is attached to every check of a full report,
    /// and what it shows is what the check was judged from.
    #[test]
    fn every_check_has_its_evidence() {
        let eff: Vec<(String, String)> = [
            ("passwordauthentication", "yes"), ("kbdinteractiveauthentication", "yes"), ("usepam", "yes"), ("permitrootlogin", "yes"), ("maxauthtries", "10"), ("x11forwarding", "yes"),
            ("pubkeyauthentication", "yes"), ("allowagentforwarding", "yes"), ("permituserenvironment", "yes"), ("gatewayports", "yes"), ("allowtcpforwarding", "yes"), ("port", "2222"),
            ("allowusers", "claude"), ("denyusers", "bob"), ("ciphers", "3des-cbc,aes256-ctr"), ("permitemptypasswords", "yes"), ("authenticationmethods", "publickey,password"),
            ("strictmodes", "no"), ("hostbasedauthentication", "yes"), ("ignorerhosts", "no"), ("loglevel", "quiet"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let ssh = SshdStatus { admin: Admin::Sudo, sshd_path: Some("/usr/sbin/sshd".into()), version: None, effective: Some(eff.clone()), lines: vec![crate::sshd::ConfigLine { file: "/etc/ssh/sshd_config.d/50-x.conf".into(), line: 3, text: "AllowAgentForwarding yes".into() }], has_match: true, advanced: String::new(), ess_inline: false, findings: crate::sshd::assess(&eff) };
        let extra = "ESS_ACCT=hhok:1000:1000:/home/hhok:/bin/bash\nESS_ACCT=games2:998:998:/var/games:/bin/sh\nESS_SH=hhok:set:20000:\nESS_PWACCT=hhok 100 99999 $1$\nESS_PWQ=minlen=6\nESS_PWQ_PAM=/etc/pam.d/common-password\n\
ESS_LOGINDEFS=PASS_MAX_DAYS=99999\nESS_FAILLOCK_PAM=/etc/pam.d/common-auth\nESS_FAILLOCK_CONF=deny=5\nESS_NOPASSWD=claude ALL=(ALL) NOPASSWD: ALL\nESS_SUDOLOG=2026-12-01T10:00:00 h sudo[1]:     hhok : TTY=pts/0 ; COMMAND=/usr/bin/ls\n\
ESS_UNATT_BIN=1\nESS_SELINUX=Permissive\nESS_SYSCTL=net.ipv4.tcp_syncookies 0\nESS_UFW_IPV6=no\nESS_LISTEN=tcp   LISTEN 0 128 [::]:2375 [::]:*\n\
ESS_OSID=ubuntu\nESS_OSVER=20.04\nESS_SUDO_NOAUTH=Defaults !authenticate\nESS_SUDOERSD=/etc/sudoers.d 755 root:root\nESS_SUDOERSD=/etc/sudoers.d/90-x 666 root:root\n\
ESS_HOSTKEY=/etc/ssh/ssh_host_rsa_key 644 root:root\nESS_SSHCONFD=/etc/ssh/sshd_config.d/50-x.conf 664 hhok:hhok\nESS_HOMEPERM=hhok 777\nESS_PLAINKEY=hhok /home/hhok/.ssh/id_ed25519\n\
ESS_REPOSIG=deb [trusted=yes] http://x.example/repo ./\nESS_AUDITD=missing\nESS_UMASK=/etc/login.defs UMASK 000\nESS_BANNER=none 0\nESS_ISSUE=/etc/issue.net 1\nESS_AT=running\nESS_ATFILE=/etc/at.deny 644 root:root 0\nESS_CLIENTALIVE=- -\nESS_DUPUID=1001 a,b\nESS_PATHDOT=/root/.bashrc:3: export PATH=.:$PATH\nESS_ROOTHOME=755 root:root\nESS_RHOSTS=/etc/hosts.equiv 2\nESS_ENVPERM=/home/hhok/.bashrc 666\nESS_DEVFILE=/dev/.x\nESS_LOGWW=/var/log/x.log\nESS_LOGDIR=777 root:root\nESS_LOGGING=volatile\n";
        let sample = SAMPLE.replace("ESS_END\n", &format!("{extra}ESS_END\n"));
        let firewall = fw(true, "allow", vec![rule("22/tcp", "ALLOW IN", "Anywhere")]);
        let r = build_report(&parse_facts(&sample), Some(&ssh), Some(&firewall), Admin::Sudo, true, "hhok", vec![]);
        let missing: Vec<String> = r.sections.iter().flat_map(|s| s.checks.iter().filter(|c| c.evidence.is_none()).map(move |c| format!("{}: {}", s.id, c.title))).collect();
        assert!(missing.is_empty(), "checks without evidence:\n{}", missing.join("\n"));
        // the evidence is the thing the check was judged from
        let ev = |sec: &str, needle: &str| find(&r, sec, needle).unwrap_or_else(|| panic!("no check {needle}")).evidence.clone().unwrap();
        let e = ev("ssh", "root로 바로");
        assert_eq!((e.command.as_str(), e.lines.as_slice()), ("sudo sshd -T | grep -iE '^(permitrootlogin)'", &["permitrootlogin yes".to_string()][..]));
        assert_eq!(ev("ssh", "에이전트 전달").lines, ["allowagentforwarding yes"]);
        assert_eq!(ev("ssh", "접속 허용 사용자").lines, ["allowusers claude"]);
        // where the setting lives: the file and line the server has it on, else the places to look
        assert_eq!(ev("ssh", "에이전트 전달").files, ["/etc/ssh/sshd_config.d/50-x.conf:3   AllowAgentForwarding yes"]);
        assert!(ev("ssh", "root로 바로").files[0].contains("/etc/ssh/sshd_config"));
        assert!(ev("password", "다시 쓰").files.iter().any(|f| f.contains("/etc/pam.d/")));
        assert!(ev("ports", "MySQL").files.is_empty(), "a listening port has no single config file");
        assert!(ev("firewall", "방화벽은 켜져").lines.contains(&"Default: allow (incoming)".to_string()));
        assert_eq!(ev("accounts", "비밀번호가 비어 있는").lines, ["guest"]);
        assert!(ev("accounts", "중요 파일").lines.iter().any(|l| l == "/etc/shadow 644 root:shadow"));
        let port = ev("ports", "MySQL");
        assert!(port.lines.iter().all(|l| l.contains(":3306 ")) && !port.lines.is_empty(), "{:?}", port.lines);
        assert!(!ev("ports", "바깥에서 접속할 수 있는 TCP 포트").lines.iter().any(|l| l.contains("127.0.0.1:6379")), "loopback listeners are left out");
        // the new checks exist, and show the lines they were judged from
        assert_eq!(ev("accounts", "authenticate").lines, ["Defaults !authenticate"]);
        assert_eq!(find(&r, "accounts", "authenticate").unwrap().grade, Grade::Bad);
        assert!(ev("accounts", "sudoers.d").lines.contains(&"/etc/sudoers.d/90-x 666 root:root".to_string()));
        assert_eq!(ev("accounts", "SSH 호스트 키").lines, ["/etc/ssh/ssh_host_rsa_key 644 root:root"]);
        assert_eq!(ev("accounts", "sshd_config.d").lines, ["/etc/ssh/sshd_config.d/50-x.conf 664 hhok:hhok"]);
        assert_eq!(ev("accounts", "홈 폴더").lines, ["hhok 777"]);
        assert_eq!(ev("accounts", "보호되지 않은 개인 키").lines, ["hhok /home/hhok/.ssh/id_ed25519"]);
        assert!(ev("system", "지원이 끝난").lines.contains(&"VERSION_ID=20.04".to_string()));
        assert_eq!(ev("system", "패키지 저장소").lines, ["deb [trusted=yes] http://x.example/repo ./"]);
        assert_eq!(ev("ssh", "StrictModes").lines, ["strictmodes no"]);
        assert_eq!(ev("ssh", "호스트 기반").lines, ["hostbasedauthentication yes"]);
        assert_eq!(ev("ssh", "IgnoreRhosts").lines, ["ignorerhosts no"]);
        assert_eq!(ev("ssh", "로그 수준").lines, ["loglevel quiet"]);
        assert!(find(&r, "ssh", "Match 블록").is_some());
        // nothing printed is said as such, and without admin rights the reason is the missing rights
        let none = evidence::raw(&parse_facts("ESS_UID=1000\nESS_BEGIN\nESS_END\n"), "sudo grep -E '^[^:]*::' /etc/shadow", &["EMPTYPW"]);
        assert!(none.lines.is_empty() && none.note.as_deref().is_some_and(|n| n.contains("관리자 권한")));
    }

    fn ssh_with(pairs: &[(&str, &str)]) -> SshdStatus {
        let eff: Vec<(String, String)> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        SshdStatus { admin: Admin::Sudo, sshd_path: Some("/usr/sbin/sshd".into()), version: None, effective: Some(eff.clone()), lines: vec![], has_match: false, advanced: String::new(), ess_inline: false, findings: crate::sshd::assess(&eff) }
    }

    #[test]
    fn the_weak_algorithm_finding_offers_a_fix_with_the_recommended_lists_to_edit() {
        let ssh = ssh_with(&[("ciphers", "chacha20-poly1305@openssh.com,aes256-ctr,3des-cbc"), ("macs", "hmac-sha2-256-etm@openssh.com,umac-64@openssh.com"), ("kexalgorithms", "curve25519-sha256")]);
        let sec = ssh_section(Some(&ssh), true);
        let c = sec.checks.iter().find(|c| c.title.contains("약한 암호")).expect("finding");
        assert_eq!(c.remedies.len(), 1);
        let rm = &c.remedies[0];
        assert_eq!(rm.kind, "sshd");
        assert_eq!(rm.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Ciphers", "MACs"]);
        assert!(rm.params.iter().all(|p| p.kind == "list" && p.current.is_some()));
        assert_eq!(rm.params[0].recommended, "chacha20-poly1305@openssh.com,aes256-ctr");
        assert_eq!(rm.args, ["Ciphers=chacha20-poly1305@openssh.com,aes256-ctr", "MACs=hmac-sha2-256-etm@openssh.com"]);
        assert!(rm.preview.iter().any(|l| l.starts_with("빼는 것 · Ciphers 3des-cbc — ") && l.contains("SWEET32")), "{:?}", rm.preview);
        assert!(rm.preview.iter().any(|l| l.starts_with("빼는 것 · MACs umac-64@openssh.com — ")));
        assert!(c.detail.contains("3des-cbc\n   → "), "each weak name is explained in the finding too: {}", c.detail);
        assert!(c.fix.is_none(), "the button is the way to fix it; the generic pointer to the SSH menu would be wrong here");
    }

    #[test]
    fn password_login_counts_keyboard_interactive_with_pam() {
        let pl = |p: &[(&str, &str)]| password_login(Some(&ssh_with(p)));
        assert_eq!(pl(&[("passwordauthentication", "yes")]), Some(true));
        assert_eq!(pl(&[("passwordauthentication", "no")]), Some(false));
        // Ubuntu: PasswordAuthentication no, but keyboard-interactive + PAM still asks for the password
        assert_eq!(pl(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "yes"), ("usepam", "yes")]), Some(true));
        assert_eq!(pl(&[("passwordauthentication", "no"), ("challengeresponseauthentication", "yes"), ("usepam", "yes")]), Some(true), "the old name counts too");
        assert_eq!(pl(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "yes"), ("usepam", "no")]), Some(false), "without PAM it cannot ask");
        assert_eq!(pl(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "yes")]), Some(false), "missing UsePAM is not 'yes'");
        // AuthenticationMethods that name neither door close both
        assert_eq!(pl(&[("passwordauthentication", "yes"), ("authenticationmethods", "publickey")]), Some(false));
        assert_eq!(pl(&[("passwordauthentication", "yes"), ("authenticationmethods", "publickey,password")]), Some(true));
        assert_eq!(pl(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "yes"), ("usepam", "yes"), ("authenticationmethods", "publickey,keyboard-interactive")]), Some(true));
        assert_eq!(pl(&[("passwordauthentication", "yes"), ("authenticationmethods", "any")]), Some(true));
        assert_eq!(pl(&[("kbdinteractiveauthentication", "yes")]), None, "no PasswordAuthentication value: unreadable");
        assert_eq!(password_login(None), None);
    }

    #[test]
    fn bcrypt_is_not_a_weak_hash() {
        let f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_SHADOW=1\nESS_PWACCT=a 100 99999 $2a\nESS_PWACCT=b 100 99999 $2y\nESS_PWACCT=c 100 99999 $1$\nESS_NOW=200\nESS_END\n");
        let sec = password_section(&f, Some(true));
        let weak = sec.checks.iter().find(|c| c.title.contains("약한"));
        let text = weak.map(|c| format!("{} {}", c.title, c.detail)).unwrap_or_default();
        assert!(text.contains('c') && !text.contains("a (") && !text.contains("a,"), "{text}");
        assert!(!text.contains("$2a") || text.contains("$1$"), "{text}");
        let only_bcrypt = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_SHADOW=1\nESS_PWACCT=a 100 99999 $2a\nESS_NOW=200\nESS_END\n");
        assert!(!password_section(&only_bcrypt, Some(true)).checks.iter().any(|c| c.title.contains("약한")), "bcrypt alone is fine");
    }

    #[test]
    fn the_new_script_lines_are_parsed() {
        let f = parse_facts("ESS_OSID=Ubuntu\nESS_OSVER=22.04\nESS_SUDOERSD=/etc/sudoers.d/my file 440 root:root\nESS_HOSTKEY=/etc/ssh/ssh_host_ed25519_key 600 root:root\nESS_HOMEPERM=hhok 750\nESS_PLAINKEY=hhok /home/hhok/.ssh/id_rsa\nESS_REPOSIG=gpgcheck=0 in /etc/yum.repos.d/x.repo\nESS_SUDO_NOAUTH=Defaults:bob !authenticate\nESS_END\n");
        assert_eq!((f.os_id.as_deref(), f.os_version.as_deref()), (Some("ubuntu"), Some("22.04")));
        assert_eq!(f.sudoers_d, vec![("/etc/sudoers.d/my file".to_string(), 0o440, "root:root".to_string())], "a path with a space survives");
        assert_eq!(f.host_keys[0].1, 0o600);
        assert_eq!(f.home_perms, vec![("hhok".to_string(), 0o750)]);
        assert_eq!(f.plain_keys, vec![("hhok".to_string(), "/home/hhok/.ssh/id_rsa".to_string())]);
        assert_eq!(f.repo_unsigned.len(), 1);
        assert!(!noauth_global(&f.sudo_noauth[0]) && noauth_global("Defaults !authenticate") && noauth_global("Defaults\t!authenticate"));
    }

    fn account_checks_of(extra: &str) -> Vec<Check> {
        let f = parse_facts(&format!("ESS_UID=0\nESS_BEGIN\nESS_SUDOERS_READ=1\n{extra}ESS_END\n"));
        let mut c = Vec::new();
        nopasswd_checks(&f, &mut c);
        sudoers_d_check(&f, &mut c);
        host_key_check(&f, &mut c);
        sshd_conf_d_check(&f, &mut c);
        home_perm_check(&f, &mut c);
        plain_key_check(&f, &mut c);
        c
    }

    #[test]
    fn an_account_written_in_two_sudo_files_is_named_once() {
        let c = account_checks_of("ESS_SUDORULE=rocky\tALL=(ALL)\tNOPASSWD: ALL\nESS_SUDORULE=rocky ALL=(ALL) NOPASSWD:ALL\n");
        let x = c.iter().find(|x| x.title.contains("비밀번호 없이 모든 명령")).unwrap_or_else(|| panic!("{c:?}"));
        assert!(x.title.ends_with(": rocky"), "{}", x.title);
    }

    #[test]
    fn sudo_that_never_asks_is_bad_when_global_and_a_warning_when_scoped() {
        let c = account_checks_of("ESS_SUDO_NOAUTH=Defaults !authenticate\n");
        assert_eq!(c.len(), 1, "no 'nothing without password' praise next to it: {c:?}");
        assert_eq!(c[0].grade, Grade::Bad);
        let c = account_checks_of("ESS_SUDO_NOAUTH=Defaults:bob !authenticate\n");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].grade, Grade::Warn);
        let c = account_checks_of("");
        assert!(c.iter().all(|x| x.grade == Grade::Good), "{c:?}");
        let f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_SHADOW=1\nESS_SUDOERS_READ=1\nESS_SUDO_NOAUTH=Defaults !authenticate\nESS_END\n");
        let b = baseline(&f, None, None, &[]);
        let it = b.iter().find(|i| i.label.contains("sudo")).unwrap();
        assert_eq!(it.state, "bad", "{it:?}");
    }

    #[test]
    fn sudoers_d_hostkeys_confd_and_homes() {
        let ok = account_checks_of("ESS_SUDOERSD=/etc/sudoers.d 755 root:root\nESS_SUDOERSD=/etc/sudoers.d/README 440 root:root\nESS_SUDOERSD=/etc/sudoers.d/a 644 root:root\nESS_HOSTKEY=/etc/ssh/ssh_host_rsa_key 600 root:root\nESS_HOSTKEY=/etc/ssh/ssh_host_ed25519_key 640 root:ssh_keys\nESS_SSHCONFD=/etc/ssh/sshd_config.d 755 root:root\nESS_SSHCONFD=/etc/ssh/sshd_config.d/a.conf 644 root:root\nESS_HOMEPERM=hhok 750\nESS_HOMEPERM=bob 700\n");
        assert!(ok.iter().all(|c| c.grade == Grade::Good), "{ok:#?}");
        assert_eq!(ok.len(), 4, "sudoers.d, host keys, sshd_config.d and the plain 'no NOPASSWD' praise");
        let bad = account_checks_of("ESS_SUDOERSD=/etc/sudoers.d/a 660 root:hhok\nESS_HOSTKEY=/etc/ssh/ssh_host_rsa_key 644 root:root\nESS_SSHCONFD=/etc/ssh/sshd_config.d/a.conf 666 root:root\nESS_HOMEPERM=hhok 775\n");
        assert_eq!(bad.iter().filter(|c| c.grade == Grade::Warn).count(), 4, "{bad:#?}");
        let owner = account_checks_of("ESS_SUDOERSD=/etc/sudoers.d/a 440 hhok:hhok\nESS_HOSTKEY=/etc/ssh/ssh_host_rsa_key 600 hhok:root\nESS_SSHCONFD=/etc/ssh/sshd_config.d/a.conf 644 hhok:hhok\n");
        assert_eq!(owner.iter().filter(|c| c.grade == Grade::Warn).count(), 3, "{owner:#?}");
        let grp = account_checks_of("ESS_HOSTKEY=/etc/ssh/ssh_host_rsa_key 640 root:staff\n");
        assert_eq!(grp.iter().find(|c| c.title.contains("호스트 키")).unwrap().grade, Grade::Warn, "group-readable by an unrelated group");
        let plain = account_checks_of("ESS_PLAINKEY=hhok /home/hhok/.ssh/id_ed25519\n");
        let p = plain.iter().find(|c| c.title.contains("개인 키")).unwrap();
        assert_eq!(p.grade, Grade::Info);
        assert!(!p.detail.contains("BEGIN"), "key content is never shown");
    }

    #[cfg(unix)]
    #[test]
    fn zypper_without_patch_information_does_not_say_no_security_update_waits() {
        let block = &SCRIPT[SCRIPT.find("if ! have apt-get; then\n").unwrap()..SCRIPT.find("# package sources that are used without").unwrap()];
        let security = |patches: &str, needed: &str| {
            let fake = format!(
                "T=; have() {{ [ \"$1\" = zypper ]; }}\nzypper() {{ case \"$*\" in *' lr '*) echo '1 | repo';; *list-updates*) echo 'v | repo | pkg';; *list-patches*) printf '%s' '{needed}';; *' patches') printf '%s' '{patches}';; esac; }}\n"
            );
            let out = std::process::Command::new("sh").arg("-c").arg(fake + block).output().unwrap();
            let out = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(out.contains("ESS_UPG_N=1"), "{out}");
            out.lines().find_map(|l| l.strip_prefix("ESS_UPG_SEC=")).map(str::to_string)
        };
        assert_eq!(security("", ""), None, "an unregistered SLES: nothing to tell them apart by");
        assert_eq!(security("repo | p-1 | recommended | low", ""), None);
        assert_eq!(security("repo | p-1 | security | low | --- | applied", "").as_deref(), Some("0"));
        assert_eq!(security("", "repo | p-2 | security | important | --- | needed").as_deref(), Some("1"));
    }

    #[cfg(unix)]
    #[test]
    fn dnf_security_updates_are_counted_by_package_not_by_advisory() {
        let block = &SCRIPT[SCRIPT.find("if ! have apt-get; then\n").unwrap()..SCRIPT.find("# package sources that are used without").unwrap()];
        let fake = "T=; have() { [ \"$1\" = dnf ]; }\ndnf() { case \"$*\" in *repolist*) echo 'baseos x';; *check-update*) printf 'openssl.x86_64 1:3.0.7-28.el9 baseos\\nkernel.x86_64 5.14.0-9.el9 baseos\\n'; return 100;; *updateinfo*) printf 'RLSA-1 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\\nRLSA-2 Moderate/Sec.  openssl-1:3.0.7-28.el9.x86_64\\nRLSA-3 Important/Sec. kernel-5.14.0-9.el9.x86_64\\nSecurity: kernel-5.14.0-8.el9.x86_64 is the currently running version\\n';; esac; }\n";
        let out = std::process::Command::new("sh").arg("-c").arg(fake.to_string() + block).output().unwrap();
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.contains("ESS_UPG_N=2") && out.contains("ESS_UPG_SEC=2"), "{out}");
    }

    #[test]
    fn end_of_life_systems_are_named_and_supported_ones_are_left_alone() {
        for (id, v) in [("ubuntu", "18.04"), ("ubuntu", "23.10"), ("debian", "10"), ("debian", "11"), ("centos", "7"), ("centos", "8"), ("rhel", "7.9"), ("fedora", "38"), ("fedora", "43"), ("ubuntu", "25.10"), ("ol", "7.9"), ("amzn", "2"), ("amzn", "2018.03"), ("opensuse-leap", "15.6"), ("alpine", "3.21.4"), ("sles", "12.5"), ("sles", "15.6"), ("sles", "15"), ("sles_sap", "15.5")] {
            assert!(eol_note(id, v).is_some(), "{id} {v}");
        }
        for (id, v) in [("ubuntu", "22.04"), ("ubuntu", "24.04"), ("debian", "12"), ("debian", "13"), ("centos", "9"), ("rhel", "8.10"), ("rhel", "9.4"), ("fedora", "44"), ("arch", ""), ("alpine", "3.22.1"), ("alpine", ""), ("ol", "8.10"), ("amzn", "2023"), ("opensuse-leap", "16.0"), ("ubuntu", ""), ("sles", "15.7"), ("sles", "16.0"), ("sles", "")] {
            assert!(eol_note(id, v).is_none(), "{id} {v}");
        }
        assert!(eol_note("ubuntu", "20.04").unwrap().contains("ESM"));
        let f = parse_facts("ESS_OS=Ubuntu 16.04.7 LTS\nESS_OSID=ubuntu\nESS_OSVER=16.04\nESS_END\n");
        let mut c = Vec::new();
        eol_check(&f, &mut c);
        assert_eq!((c.len(), c[0].grade), (1, Grade::Warn));
        assert!(c[0].title.contains("Ubuntu 16.04"));
        let mut none = Vec::new();
        eol_check(&parse_facts("ESS_END\n"), &mut none);
        assert!(none.is_empty(), "unknown release: no claim");
    }

    #[test]
    fn a_server_without_a_running_audit_daemon_gets_a_recommendation_only() {
        for (v, expect) in [("missing", true), ("stopped", true), ("running", false)] {
            let f = parse_facts(&format!("ESS_AUDITD={v}\nESS_END\n"));
            let mut c = Vec::new();
            auditd_check(&f, &mut c);
            assert_eq!(!c.is_empty(), expect, "{v}");
            assert!(c.iter().all(|x| x.grade == Grade::Info), "never more than a recommendation");
        }
        let mut none = Vec::new();
        auditd_check(&parse_facts("ESS_END\n"), &mut none);
        assert!(none.is_empty(), "no answer, no finding");
    }

    #[test]
    fn unsigned_package_sources_are_flagged_but_plain_http_is_not() {
        let f = parse_facts("ESS_REPOSIG=deb [trusted=yes] http://x ./\nESS_REPOSIG=gpgcheck=0 in /etc/yum.repos.d/a.repo\nESS_END\n");
        let mut c = Vec::new();
        repo_sig_check(&f, &mut c);
        assert_eq!((c.len(), c[0].grade), (1, Grade::Warn));
        let mut none = Vec::new();
        repo_sig_check(&parse_facts("ESS_END\n"), &mut none);
        assert!(none.is_empty());
        assert!(SCRIPT.contains("file:") && SCRIPT.contains("trusted"), "the script skips file: sources and looks for trusted=yes");
    }

    #[test]
    fn extra_ssh_directives() {
        let mut c = Vec::new();
        ssh_extra_checks(Some(&ssh_with(&[("passwordauthentication", "no"), ("strictmodes", "yes"), ("hostbasedauthentication", "no"), ("ignorerhosts", "yes"), ("loglevel", "info")])), &mut c);
        assert!(c.is_empty(), "defaults say nothing: {c:?}");
        let mut c = Vec::new();
        let mut s = ssh_with(&[("strictmodes", "no"), ("hostbasedauthentication", "yes"), ("ignorerhosts", "no"), ("loglevel", "fatal")]);
        s.has_match = true;
        ssh_extra_checks(Some(&s), &mut c);
        assert_eq!(c.iter().filter(|x| x.grade == Grade::Warn).count(), 4, "{c:#?}");
        assert!(c.iter().any(|x| x.grade == Grade::Info && x.title.starts_with("Match")));
        let mut c = Vec::new();
        ssh_extra_checks(Some(&ssh_with(&[("loglevel", "error")])), &mut c);
        assert_eq!((c.len(), c[0].grade), (1, Grade::Info));
        let mut c = Vec::new();
        ssh_extra_checks(None, &mut c);
        assert!(c.is_empty());
    }

    #[test]
    fn a_firewall_run_by_hand_is_not_called_missing() {
        let mut raw = fw(false, "", vec![]);
        raw.backend = None;
        raw.tools = vec!["nft".into()];
        assert_eq!(cover(Some(&raw), 3306, "tcp"), Cover::Unknown);
        let sec = firewall_section(Some(&raw));
        assert_eq!((sec.checks.len(), sec.checks[0].grade), (1, Grade::Info), "{:?}", sec.checks);
        let f = parse_facts("ESS_UID=0\nESS_BEGIN\nESS_END\n");
        let b = baseline(&f, None, Some(&raw), &[]);
        assert_eq!(b.iter().find(|i| i.label.contains("방화벽")).unwrap().state, "unknown");
        // no firewall program at all: still the old warning
        let mut none = fw(false, "", vec![]);
        none.backend = None;
        none.tools = vec![];
        assert_eq!(cover(Some(&none), 3306, "tcp"), Cover::Open);
        let sec = firewall_section(Some(&none));
        assert_eq!((sec.checks[0].title.as_str(), sec.checks[1].grade), ("사용 중인 방화벽 없음", Grade::Warn));
        // not an administrator: cannot tell either way, as before
        let mut nonadmin = raw.clone();
        nonadmin.admin = Admin::NeedPassword;
        assert_eq!(firewall_section(Some(&nonadmin)).checks[0].grade, Grade::Unknown);
    }

    #[test]
    fn umask_banner_and_at_are_each_their_own_finding() {
        let run = |extra: &str| -> Vec<Check> {
            let f = parse_facts(&format!("{extra}ESS_END\n"));
            let mut c = Vec::new();
            umask_check(&f, &mut c);
            banner_check(&f, &mut c);
            at_check(&f, &mut c);
            c
        };
        let grade = |c: &[Check], needle: &str| c.iter().find(|x| x.title.contains(needle)).map(|x| x.grade);
        // nothing said: nothing invented, and a default umask nobody wrote down is not worth a line
        let none = run("");
        assert!(none.is_empty());
        // 022 / 027 are fine, 002 only informs, 000 and 020 (other write open) warn
        assert_eq!(grade(&run("ESS_UMASK=/etc/login.defs UMASK 022\nESS_UMASK=/etc/profile umask 027\n"), "umask"), Some(Grade::Good));
        assert_eq!(grade(&run("ESS_UMASK=/etc/bashrc umask 002\nESS_UMASK=/etc/bashrc umask 022\n"), "umask"), Some(Grade::Info));
        assert_eq!(grade(&run("ESS_UMASK=/etc/login.defs UMASK 000\n"), "umask"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_UMASK=/etc/profile umask 020\n"), "umask"), Some(Grade::Warn));
        // the banner: none -> advice (with what issue/motd hold), a file with text -> good, an empty file -> advice
        let nb = run("ESS_BANNER=none 0\nESS_ISSUE=/etc/issue.net 1\n");
        assert_eq!(grade(&nb, "배너"), Some(Grade::Info));
        assert!(nb.iter().any(|x| x.detail.contains("/etc/issue.net: 내용 1줄")));
        assert_eq!(grade(&run("ESS_BANNER=/etc/issue.net 3\n"), "배너"), Some(Grade::Good));
        assert_eq!(grade(&run("ESS_BANNER=/etc/issue.net 0\n"), "배너"), Some(Grade::Info));
        // at: not installed is good; an empty at.deny and no at.allow lets everybody; loose or foreign files warn
        assert_eq!(grade(&run("ESS_AT=missing\n"), "at"), Some(Grade::Good));
        assert_eq!(grade(&run("ESS_AT=running\nESS_ATFILE=/etc/at.deny 640 root:daemon 0\n"), "모든 계정"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_AT=running\nESS_ATFILE=/etc/at.allow 644 root:root 1\n"), "권한"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_AT=running\nESS_ATFILE=/etc/at.allow 640 hhok:hhok 1\n"), "권한"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_AT=running\nESS_ATFILE=/etc/at.allow 640 root:root 1\n"), "켜져"), Some(Grade::Info));
        assert_eq!(grade(&run("ESS_AT=running\n"), "켜져"), Some(Grade::Info));
        assert_eq!(grade(&run("ESS_AT=stopped\n"), "꺼져"), Some(Grade::Good));
    }

    #[test]
    fn findings_that_can_be_fixed_carry_a_fix_the_app_can_apply() {
        let facts = |extra: &str| parse_facts(&format!("{extra}ESS_END\n"));
        let one = |c: &[Check], needle: &str| c.iter().find(|x| x.title.contains(needle)).unwrap_or_else(|| panic!("no '{needle}' in {:?}", c.iter().map(|x| &x.title).collect::<Vec<_>>())).clone();
        // idle timeout: the shell timer and the sshd one are two separate buttons
        let mut c = Vec::new();
        session_timeout_check(&facts("ESS_CLIENTALIVE=- -\n"), &mut c);
        let t = one(&c, "세션 종료");
        assert_eq!(t.remedies.iter().map(|r| r.kind.as_str()).collect::<Vec<_>>(), ["tmout", "sshd"]);
        assert_eq!(t.remedies[1].args, ["ClientAliveInterval=300", "ClientAliveCountMax=2"]);
        // the values can be adjusted: each one names its range and the recommended value
        let tm = &t.remedies[0].params[0];
        assert_eq!((tm.name.as_str(), tm.kind, tm.min, tm.max, tm.recommended.as_str(), tm.lower_is_stricter), ("TMOUT", "number", 60, 3600, "600", true));
        assert_eq!(t.remedies[1].params.iter().map(|p| (p.name.as_str(), p.min, p.max, p.recommended.as_str())).collect::<Vec<_>>(), [("ClientAliveInterval", 30, 900, "300"), ("ClientAliveCountMax", 1, 10, "2")]);
        assert!(t.remedies[1].preview.iter().any(|l| l.contains("{ClientAliveInterval}")), "the preview follows the chosen value");
        // what the server has now is shown next to the recommendation
        let mut c = Vec::new();
        session_timeout_check(&facts("ESS_CLIENTALIVE=1800 5\n"), &mut c);
        let cur = &one(&c, "세션 종료").remedies[1].params;
        assert_eq!((cur[0].current.as_deref(), cur[1].current.as_deref()), (Some("1800"), Some("5")));
        // a login file other people may write: only the offending file, only taking permission away
        let mut c = Vec::new();
        login_file_checks(&facts("ESS_ENVPERM=/home/a/.bashrc 666\nESS_ENVPERM=/home/b c/.profile 666\n"), &mut c);
        let r = &one(&c, "로그인 설정").remedies[0];
        assert_eq!((r.kind.as_str(), r.args.as_slice()), ("chmod", &["/home/a/.bashrc:go-w".to_string()][..]), "a path with a space is left to the user");
        // nothing wrong -> no button
        let mut c = Vec::new();
        identity_checks(&facts("ESS_ROOTHOME=700 root:root\n"), &mut c);
        assert!(c.iter().all(|x| x.remedies.is_empty()));
        // important files: shadow loses group write + all of "other"; passwd only group/other write
        let f = facts("ESS_PERM=/etc/shadow 666 root:root\nESS_PERM=/etc/passwd 646 root:root\nESS_PERM=/etc/group 644 root:root\n");
        let mut c = Vec::new();
        let s = accounts_section(&f, "hhok");
        c.extend(s.checks);
        let args: Vec<String> = c.iter().filter(|c| c.title.contains("권한이 위험하게")).flat_map(|c| c.remedies.iter().flat_map(|r| r.args.clone())).collect();
        assert_eq!(args, ["/etc/passwd:go-w", "/etc/shadow:g-w,o-rwx"]);
        // the report serialises the buttons for the app
        let v = serde_json::to_value(one(&c, "권한이 위험하게")).unwrap();
        assert_eq!(v["remedies"][0]["kind"], "chmod");
        assert!(serde_json::to_value(check(Grade::Good, "x", "")).unwrap().get("remedies").is_none());
    }

    #[test]
    fn hardening_list_items_are_judged_from_what_the_script_read() {
        let run = |extra: &str| -> Vec<Check> {
            let f = parse_facts(&format!("{extra}ESS_END\n"));
            let mut c = Vec::new();
            identity_checks(&f, &mut c);
            login_file_checks(&f, &mut c);
            session_timeout_check(&f, &mut c);
            dev_and_log_checks(&f, &mut c);
            c
        };
        let grade = |c: &[Check], needle: &str| c.iter().find(|x| x.title.contains(needle)).map(|x| x.grade);
        // nothing read -> nothing said
        assert!(run("").is_empty());
        // identities: UID 0 duplicates are the other finding's business
        assert!(grade(&run("ESS_DUPUID=0 root,toor\n"), "UID 가 같은").is_none());
        assert_eq!(grade(&run("ESS_DUPUID=1001 a,b\n"), "UID 가 같은"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_PATHDOT=/root/.bashrc:1: PATH=.:$PATH\n"), "PATH"), Some(Grade::Warn));
        assert!(grade(&run("ESS_ROOTHOME=700 root:root\n"), "root 홈").is_none());
        assert_eq!(grade(&run("ESS_ROOTHOME=775 root:root\n"), "root 홈"), Some(Grade::Warn));
        assert!(grade(&run("ESS_RHOSTS=/etc/hosts.equiv 0\n"), "rhosts").is_none());
        assert_eq!(grade(&run("ESS_RHOSTS=/etc/hosts.equiv 2\n"), "rhosts"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_ENVPERM=/home/a/.bashrc 666\n"), "로그인 설정"), Some(Grade::Warn));
        // idle timeout: TMOUT <= 600 good; only ClientAlive (<= 600) info; neither warn; TMOUT=0 or 900 does not count
        assert_eq!(grade(&run("ESS_CLIENTALIVE=- -\nESS_TMOUT=/etc/profile 600\n"), "세션 종료"), Some(Grade::Good));
        assert_eq!(grade(&run("ESS_CLIENTALIVE=300 2\n"), "세션 종료"), Some(Grade::Info));
        assert_eq!(grade(&run("ESS_CLIENTALIVE=300 -\n"), "세션 종료"), Some(Grade::Warn)); // 300 x default count 3 = 900
        assert_eq!(grade(&run("ESS_CLIENTALIVE=150 -\n"), "세션 종료"), Some(Grade::Info));
        assert_eq!(grade(&run("ESS_CLIENTALIVE=300 0\n"), "세션 종료"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_CLIENTALIVE=600 3\n"), "세션 종료"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_CLIENTALIVE=- -\nESS_TMOUT=/etc/profile 0\nESS_TMOUT=/etc/profile.d/a.sh 900\n"), "세션 종료"), Some(Grade::Warn));
        // /dev and logs
        assert_eq!(grade(&run("ESS_DEVFILE=/dev/.x\n"), "/dev"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_LOGDIR=755 root:root\n"), "로그 폴더(/var/log)"), Some(Grade::Good));
        assert_eq!(grade(&run("ESS_LOGDIR=755 root:root\nESS_LOGWW=/var/log/x\n"), "로그 파일·폴더"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_LOGDIR=777 root:root\n"), "로그 파일·폴더"), Some(Grade::Warn));
        assert_eq!(grade(&run("ESS_LOGDIR=1777 root:root\n"), "로그 폴더(/var/log)"), Some(Grade::Good));
        assert_eq!(grade(&run("ESS_LOGGING=volatile\n"), "재부팅"), Some(Grade::Info));
        assert!(grade(&run("ESS_LOGGING=journal\n"), "재부팅").is_none());
    }

    #[test]
    fn a_container_port_is_not_stopped_by_the_host_firewall() {
        let ufw = fw(true, "deny", vec![]);
        let listen = "ESS_UID=0\nESS_LISTEN=tcp LISTEN 0 4096 0.0.0.0:3306 0.0.0.0:* users:((\"docker-proxy\",pid=7,fd=9))\n\
ESS_LISTEN=tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=8,fd=4))\n";
        let section = |extra: &str| ports_section(&parse_facts(&format!("{listen}{extra}")), Some(&ufw));
        let of = |s: &Section, port: &str| s.checks.iter().find(|c| c.title.contains(port)).map(|c| (c.grade, c.title.clone(), c.detail.clone())).unwrap();
        // Docker's port gets past ufw, the program of the server itself does not
        let s = section("");
        let (grade, _, detail) = of(&s, "(3306)");
        assert_eq!(grade, Grade::Bad, "{:?}", s.checks);
        assert!(detail.contains("적용되지 않습니다"), "{detail}");
        assert_eq!(of(&s, "(6379)").0, Grade::Info);
        assert!(s.checks.iter().any(|c| c.detail.contains("컨테이너가 연 포트라 서버 방화벽을 지나감")), "{:?}", s.checks);
        // rules of its own in DOCKER-USER may stop it: say that it is not known
        let s = section("ESS_DOCKERUSER=-A DOCKER-USER -p tcp -j DROP\n");
        assert_eq!(of(&s, "(3306)").0, Grade::Warn);
        assert!(of(&s, "(3306)").2.contains("DOCKER-USER"));
        // Docker told to leave the firewall alone: an ordinary port again
        assert_eq!(of(&section("ESS_DOCKERNOFW=1\n"), "(3306)").0, Grade::Info);
        // no proxy process ("userland-proxy": false): the port is only known from `docker ps`
        let f = parse_facts("ESS_UID=0\nESS_CPORTS=0.0.0.0:5432->5432/tcp, :::5432->5432/tcp, 127.0.0.1:6379->6379/tcp, 80/tcp\n");
        assert_eq!(f.container_ports.iter().collect::<Vec<_>>(), vec![&("tcp".to_string(), 5432)]);
        let s = ports_section(&f, Some(&ufw));
        assert_eq!(of(&s, "(5432)").0, Grade::Bad, "{:?}", s.checks);
        assert!(!s.checks.iter().any(|c| c.title.contains("(6379)")), "published on the server itself only");
        assert_eq!(published_ports("0.0.0.0:8000-8002->8000-8002/tcp, [::]:53->53/udp").len(), 4);
    }
}
