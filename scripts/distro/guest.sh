#!/bin/sh
# ESS feature run on a throw-away virtual machine (cloud-init user data, see run-vm.sh). Results go to the serial
# console, which the runner keeps; the machine turns itself off when done. Changes users, sshd, sudo and the firewall:
# never run it on a machine you care about.
( sleep 5700; poweroff -f 2>/dev/null || /sbin/poweroff ) >/dev/null 2>&1 &
PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin
export HOME=/root
# the runner, as seen from inside QEMU's user-mode network
B=10.0.2.2
dmesg -n 1 2>/dev/null
out() { echo "$*" > /dev/ttyS0 2>/dev/null || echo "$*" > /dev/console; }
send() { # name file
  out "ESSB $1"
  gzip -9c "$2" | base64 | tr -d '\n' | fold -w 180 > /tmp/ess.chunks; echo >> /tmp/ess.chunks
  n=0
  while IFS= read -r piece; do [ -n "$piece" ] || continue; n=$((n+1)); out "ESSD $1 $n $piece"; done < /tmp/ess.chunks
  out "ESSE $1 $n"
}
fetch() { if command -v curl >/dev/null 2>&1; then curl -sf -m 300 -o "$1" http://$B:8000/"$1"; else wget -q -T 300 -O "$1" http://$B:8000/"$1"; fi; }
out "ESSSTART $(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
W=/root/essc; mkdir -p $W; cd $W
i=0
while [ $i -lt 150 ]; do fetch pack.tgz && fetch src.tgz && break; rm -f pack.tgz; i=$((i+1)); sleep 10; done
[ -s pack.tgz ] || { out "ESSFAIL no binaries"; sleep 300; poweroff; exit 1; }
command -v tar >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1 || { dnf install -y tar gzip || yum install -y tar gzip || zypper --non-interactive install tar gzip; } > tar.log 2>&1
tar xzf pack.tgz; mkdir -p /root/ess; tar xzf src.tgz -C /root/ess
# what the tests (not the product) need
{
  if command -v apt-get >/dev/null 2>&1; then apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y python3 openssh-server openssh-client sudo
  elif command -v dnf >/dev/null 2>&1; then dnf install -y python3 openssh-server openssh-clients sudo shadow-utils procps-ng
  elif command -v yum >/dev/null 2>&1; then yum install -y python3 openssh-server openssh-clients sudo shadow-utils procps-ng
  elif command -v zypper >/dev/null 2>&1; then zypper -n refresh; zypper -n install python3 openssh sudo shadow procps
  elif command -v apk >/dev/null 2>&1; then apk update; apk add bash shadow sudo python3 openssh runuser
  elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm python openssh sudo
  fi
} > prep.log 2>&1
PW=Es$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Qz9
home_of() { while IFS=: read -r u _ _ _ _ h _; do [ "$u" = "$1" ] && echo "$h"; done < /etc/passwd; }
mkuser() {
  useradd -m -s /bin/sh "$1" >/dev/null 2>&1 || adduser -D -s /bin/sh "$1" >/dev/null 2>&1
  echo "$1:$PW" | chpasswd >/dev/null 2>&1
  h=$(home_of "$1"); mkdir -p "$h/.ssh"; cp pub.line "$h/.ssh/authorized_keys"; chmod 700 "$h/.ssh"; chmod 600 "$h/.ssh/authorized_keys"; chown -R "$1" "$h/.ssh"
}
./bin/report_dump prepare $W/key.json > pub.line || out "ESSFAIL prepare"
mkdir -p /root/.ssh; chmod 700 /root/.ssh; cp pub.line /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
mkuser essu; mkuser essp; mkuser essn
grep -q '^root:!' /etc/shadow && sed -i 's/^root:![^:]*:/root:*:/' /etc/shadow
case "$(sshd -T 2>/dev/null | grep -i '^permitrootlogin')" in *" no") sed -i '1i PermitRootLogin prohibit-password' /etc/ssh/sshd_config; (systemctl reload sshd || systemctl reload ssh || rc-service sshd reload) >/dev/null 2>&1;; esac
mkdir -p /etc/sudoers.d
echo 'essu ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-essu; echo 'essp ALL=(ALL) ALL' > /etc/sudoers.d/90-essp; chmod 440 /etc/sudoers.d/90-ess*
count() { if command -v faillock >/dev/null 2>&1; then faillock --user essp | grep -c ' V$'; else echo none; fi; }
logs() { if command -v journalctl >/dev/null 2>&1; then journalctl -q --no-pager -S "$1" 2>/dev/null | grep -iE 'sudo' | grep -iE 'fail|incorrect|auth' | grep -v ' sshd' | sed 's/^.*\(sudo[^:]*:\)/\1/' | cut -c1-200; fi; }

# ---------------- 1. the product, on the system as it came ----------------
{
  echo "sshd: $(sshd -V 2>&1 | grep -m1 OpenSSH) | sudo: $(sudo -V 2>&1 | head -n 1) | sh: $(readlink -f /bin/sh) | selinux: $(command -v getenforce >/dev/null 2>&1 && getenforce || echo none) | faillock: $(command -v faillock >/dev/null 2>&1 && grep -lE '^auth.*pam_faillock' /etc/pam.d/* 2>/dev/null | tr '\n' ' ' || echo none) | targetpw: $(sudo -n -l 2>/dev/null | grep -c targetpw; grep -rhc '^Defaults[[:space:]]*targetpw' /etc/sudoers /usr/etc/sudoers 2>/dev/null | head -n 1)"
  for who in root essu essp essn; do
    a=""; [ $who = essp ] && a="22 $PW"
    s0=$(date +%s); timeout 420 ./bin/report_dump run $W/key.json $who $a > $who.full 2>&1; rc=$?
    echo "== report $who rc=$rc secs=$(($(date +%s)-s0)) G=$(grep -c '^G ' $who.full) B=$(grep -c '^B ' $who.full) W=$(grep -c '^W ' $who.full)"
    grep -E '^(NOTE|FAILED|accounts=)|^## |panicked|error' $who.full | cut -c1-300 | tr '\n' ' '; echo
  done
  command -v faillock >/dev/null 2>&1 && faillock --user essp --reset
  t0="$(date '+%Y-%m-%d %H:%M:%S')"; sleep 1
  echo "== wrong password, system as it came"
  timeout 420 ./bin/report_dump run $W/key.json essp 22 Wrong-pass-zz > wrong.full 2>&1
  grep -E '^(NOTE|FAILED)' wrong.full | cut -c1-200
  sleep 2; echo "faillock-records=$(count)"; logs "$t0"
  command -v faillock >/dev/null 2>&1 && faillock --user essp --reset
} > product.txt 2>&1
send product product.txt
# ---------------- 2. every integration test, on this system's sshd and tools ----------------
command -v setenforce >/dev/null 2>&1 && setenforce 0 2>/dev/null
# SUSE asks for root's password by default; the tests' account uses its own
[ -d /etc/sudoers.d ] && grep -qrE '^Defaults[[:space:]]+targetpw' /etc/sudoers /usr/etc/sudoers 2>/dev/null && printf 'Defaults !targetpw\n' > /etc/sudoers.d/zz-ess-test
# the tests name Debian's sftp-server
if [ ! -x /usr/lib/openssh/sftp-server ]; then
  for f in /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server /usr/libexec/ssh/sftp-server /usr/lib64/ssh/sftp-server /usr/libexec/sftp-server; do
    [ -x $f ] && { mkdir -p /usr/lib/openssh; ln -s $f /usr/lib/openssh/sftp-server; break; }
  done
fi
mkdir -p /run/sshd /var/empty
# the firewall tests set up their own; a firewalld already running would be read instead
systemctl stop firewalld >/dev/null 2>&1 || true
# Ubuntu 14.04 has no runuser, which the tests call
command -v runuser >/dev/null 2>&1 || { printf '#!/bin/sh\nu=$2; shift 3; exec sudo -u "$u" -- "$@"\n' > /usr/local/bin/runuser; chmod 755 /usr/local/bin/runuser; }
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 USER=root LOGNAME=root
# releases whose package mirrors are gone: the archive mirrors have the same packages
case " $(. /etc/os-release 2>/dev/null; echo "$ID$VERSION_ID") " in
  " centos7 ") sed -i 's/^mirrorlist=/#mirrorlist=/; s|^#[[:space:]]*baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo; yum clean all >/dev/null 2>&1 ;;
  " debian9 ") echo 'deb http://archive.debian.org/debian stretch main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; apt-get -o Acquire::Check-Valid-Until=false update > repo.log 2>&1 ;;
  " debian10 ") echo 'deb http://archive.debian.org/debian buster main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; apt-get -o Acquire::Check-Valid-Until=false update > repo.log 2>&1 ;;
  " debian11 ") printf '%s\n' 'deb http://deb.debian.org/debian bullseye main' 'deb http://archive.debian.org/debian-security bullseye-security main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; apt-get -o Acquire::Check-Valid-Until=false update > repo.log 2>&1 ;;
esac
{ if command -v apt-get >/dev/null 2>&1; then for p in nftables iptables vim; do DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-unauthenticated $p; done
  elif command -v dnf >/dev/null 2>&1; then dnf install -y nftables vim-enhanced; dnf install -y iptables || dnf install -y iptables-nft
    case " $(. /etc/os-release; echo "$VERSION_ID") " in " 10"*) dnf install -y "kernel-modules-extra-$(uname -r)";; esac
  elif command -v yum >/dev/null 2>&1; then yum install -y vim-enhanced; yum install -y iptables; yum install -y nftables
  elif command -v zypper >/dev/null 2>&1; then zypper -n install nftables; zypper -n install iptables; zypper -n install vim
  elif command -v apk >/dev/null 2>&1; then apk add nftables iptables vim
  elif command -v pacman >/dev/null 2>&1; then yes | pacman -S --needed iptables-nft; pacman -S --noconfirm --needed nftables vim
  fi; } > more.log 2>&1
: > rerun.txt
two() { # label filter crate+binary
  cd /root/ess/crates/${3%+*}; ESS_REQUIRE_REAL=1 timeout 900 $W/t/$3 "$2" $4 --test-threads=1 --show-output > $W/one.log 2>&1 </dev/null; rc=$?; cd $W
  { echo "== $1 rc=$rc $(grep '^test result' one.log | awk '{print "passed=" $4, "failed=" $6}')"
    grep '^test ' one.log | grep '\.\.\.' | grep -E 'FAILED|for_real|every_scenario|vi::|old_nft|without_not|stand|firewall_is|keeps_changes|vi_compatible'
    grep -i '^skip' one.log | sort | uniq -c
    grep -A3 'panicked at' one.log | grep -vE '^(note:|--$|$)' | cut -c1-220 | head -24
  } >> rerun.txt
}
two fw firewall::tests ess-ssh+lib
two vilib vi::tests ess-ssh+lib
two visshd vi_compatible_mode ess-ssh+real_sshd
two scenarios every_scenario ess-ssh+scenarios
case " $(. /etc/os-release 2>/dev/null; echo "$ID $ID_LIKE") " in *suse*|*sles*)
  for f in /etc/bash.bashrc /usr/etc/bash.bashrc; do [ -f $f ] && mv $f /root/; done
  [ -e /etc/sudoers ] || cp -p /usr/etc/sudoers /etc/sudoers
  for f in /etc/sudoers /usr/etc/sudoers; do [ -f $f ] && sed -i 's/^ALL[[:space:]][[:space:]]*ALL=(ALL)[[:space:]].*/# &/' $f; done ;;
esac
two ufw the_ufw_firewall_is_read ess-ssh+real_sshd
two firewalld the_firewalld_firewall ess-ssh+real_sshd
# (on SUSE the vi test needs the shell files moved away above; it has run as "visshd" before that)
skip=; case " $(. /etc/os-release 2>/dev/null; echo "$ID $ID_LIKE") " in *suse*|*sles*) skip="--skip vi_compatible_mode" ;; esac
mkdir -p /tmp/sshdlogs; export ESS_TEST_SSHD_LOG=/tmp/sshdlogs
# when a test sshd cannot take its port back, note at once who has it (the log file is named after the port)
: > holders.txt
( seen=" "
  while sleep 0.05; do
    for f in /tmp/sshdlogs/*.log; do
      case "$seen" in (*" $f "*) continue ;; esac
      grep -qs 'Cannot bind any address' "$f" || continue
      seen="$seen$f "; p=${f##*-}; p=${p%.log}
      { echo "-- port $p at $(date +%T)"; ss -tanp 2>&1 | grep ":$p " | cut -c1-240
        for h in $(ss -tanp 2>/dev/null | grep ":$p " | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
          echo "pid $h ppid=$(sed -n 's/^PPid:[[:space:]]*//p' /proc/$h/status) cmd: $(tr '\0' ' ' < /proc/$h/cmdline | cut -c1-160)"
        done; } >> holders.txt
    done
  done ) & watcher=$!
two sshdall "" ess-ssh+real_sshd "$skip"
# OpenSSH 7.x can lose its port on a reload, and nothing starts the tests' own sshd again (for the system's sshd the
# app and systemd do, checked below). Only when the log says so: the failed tests once more, and the result says it.
if [ $rc != 0 ] && grep -qs 'Cannot bind any address' /tmp/sshdlogs/*.log; then
  again=$(sed -n 's/^test \([^ ]*\) \.\.\. FAILED$/\1/p' one.log); ok=${again:+1}
  for t in $again; do two again "$t" ess-ssh+real_sshd --exact; grep -q '^test result: ok. 1 passed' one.log || ok=; done
  [ -n "$ok" ] && sed -i "s/^== sshdall rc=[0-9]*\(.*\)/== sshdall rc=0\1 (test sshd lost its port; passed when run again: $(echo $again))/" rerun.txt
fi
unset ESS_TEST_SSHD_LOG
kill $watcher 2>/dev/null
case " $(. /etc/os-release; echo "$ID$VERSION_ID") " in *rhel10*) { uname -r; rpm -q kernel-modules-extra; dnf install -y "kernel-modules-extra-$(uname -r)" 2>&1 | tail -4; } >> rerun.txt 2>&1;; esac
# when a test failed: what the tests' own sshd said, and whether SELinux had a say
grep -q '^== [a-z]* rc=[1-9]' rerun.txt && {
  echo "selinux: $(getenforce 2>/dev/null)"; grep -a 'avc:.*denied' /var/log/audit/audit.log 2>/dev/null | grep -a sshd | tail -n 5 | cut -c1-300
  echo "what the tests' own sshd complained about:"
  echo "who had the port:"; head -n 40 holders.txt
  cat /tmp/sshdlogs/* 2>/dev/null | grep -iE 'error|fatal|fail|cannot|bad |denied' | sed 's/ port [0-9]*/ port N/; s/tmp\.[A-Za-z0-9]*/tmp.X/g' | sort | uniq -c | sort -rn | head -n 14 | cut -c1-220
} >> rerun.txt 2>&1
echo "tools: $(for c in nft iptables vim; do command -v $c; done 2>/dev/null | tr '\n' ' ') nft=$(nft --version 2>/dev/null)" >> rerun.txt
# the report once more, now that nft and iptables are there
for who in root essp; do
  a=""; [ $who = essp ] && a="22 $PW"
  timeout 420 ./bin/report_dump run $W/key.json $who $a > $who.full 2>&1; rc=$?
  echo "== report2 $who rc=$rc G=$(grep -c '^G ' $who.full) B=$(grep -c '^B ' $who.full) W=$(grep -c '^W ' $who.full) sections=$(grep -c '^## ' $who.full)" >> rerun.txt
  grep -E '^(FAILED)|panicked' $who.full | cut -c1-200 >> rerun.txt
done
send rerun rerun.txt
# ---------------- the app's own reload, on the system's sshd, while people are logged in ----------------
{
  rm -f reload_key reload_key.pub; ssh-keygen -q -t ed25519 -N '' -f reload_key
  cat reload_key.pub >> "$(home_of essn)/.ssh/authorized_keys"
  login() { ssh -i $W/reload_key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR essn@127.0.0.1 "$@" </dev/null; }
  sed -n '/^const RELOAD_FN: &str = r#"/,/^}$/p' /root/ess/crates/ess-ssh/src/sshd.rs | sed '1s/.*r#"//' > reload.sh
  held=; for i in 1 2 3; do login 'sleep 900' >/dev/null 2>&1 & held="$held $!"; done
  sleep 3
  if ! login true; then echo "RELOADCHECK FAIL no login before any reload"; else
    . ./reload.sh; PIDFILE=
    n=0; bad=
    while [ $n -lt 60 ] && [ -z "$bad" ]; do
      n=$((n+1))
      login true >/dev/null 2>&1 & # a login in flight, as a monitoring job or another person would have
      reload_sshd || bad="reload $n failed"
      ok=; for t in 1 2 3 4 5; do login true >/dev/null 2>&1 && { ok=1; break; }; sleep 0.6; done
      [ -n "$ok" ] || bad="${bad:-no new login after reload $n}"
    done
    lost=$(journalctl -q --no-pager -u sshd -u ssh 2>/dev/null | grep -c 'Bind to port 22 on 0.0.0.0 failed')
    echo "RELOADCHECK ${bad:-ok} ($n reloads, three sessions held open; sshd lost its port $lost times)"
    command -v systemctl >/dev/null 2>&1 && systemctl show sshd ssh -p Id -p Restart -p RestartUSec -p KillMode 2>/dev/null | tr '\n' ' '; echo
    [ -z "$bad" ] || { journalctl -q --no-pager -u sshd -u ssh -n 15 2>/dev/null | cut -c1-200; ss -tanp 2>/dev/null | grep ':22 ' | cut -c1-200; }
  fi
  kill $held 2>/dev/null
} > reload.txt 2>&1
send reload reload.txt
# ---------------- 3. the ufw commands the app sends, on this system's own ufw ----------------
{
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-unauthenticated ufw
  elif command -v dnf >/dev/null 2>&1; then # RHEL and its relatives have it in EPEL only
    dnf install -y ufw || { dnf install -y epel-release || dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm"; dnf install -y ufw; }
  elif command -v apk >/dev/null 2>&1; then apk add ufw
  elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed ufw
  elif command -v zypper >/dev/null 2>&1; then zypper -n install ufw
  fi
} > ufw.log 2>&1
if command -v ufw >/dev/null 2>&1; then
  sed -n '/^const UFW_FIRST_FN: &str = r#"/,/^}"#;/p' /root/ess/crates/ess-ssh/src/firewall.rs | sed '1s/.*r#"//; s/^}"#;$/}/' > ufwfn.sh
  sed -n '/^UFWRULES="\$UFWDIR"$/,/^fi$/p' /root/ess/crates/ess-ssh/src/firewall.rs > ufwdir.sh
  cat > ufwrun.sh <<'ESS_U'
. ./ufwfn.sh
UFWDIR=/etc/ufw
. ./ufwdir.sh
ufw --force reset >/dev/null; ufw --force enable >/dev/null || echo ENABLE_FAIL
step() { echo "+ $*"; "$@" 2>&1; echo "rc=$?"; }
step ufw_first 0 allow 22/tcp
step ufw_first 0 allow 80/tcp
step ufw_first 0 deny from 203.0.113.9 to any port 80 proto tcp
step ufw_first 1 deny from 2001:db8::9 to any port 80 proto tcp
step ufw_first 0 deny 22/tcp
step ufw_first 0 allow 22/tcp
step ufw_first 0 deny 443
step ufw_first 0 allow 443
echo "--- result"; ufw status numbered | tee st.txt
# our deny rules are above our allow rules in both families, ours are above what was there, and the rules are in the
# folder the app backs up
line() { grep -nE "$1" st.txt | head -n 1 | cut -d: -f1; }
a=$(line '203\.0\.113\.9'); b=$(line '\] 80/tcp +ALLOW IN'); c=$(line '2001:db8::9'); d=$(line '\] 80/tcp \(v6\) +ALLOW IN')
bad=
[ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || bad="$bad v4-deny-not-above-allow"
[ -n "$c" ] && [ -n "$d" ] && [ "$c" -lt "$d" ] || bad="$bad v6-deny-not-above-allow"
grep -E '\(v6\)|::' st.txt | head -n 1 | grep -q '443 (v6)' || bad="$bad v6-not-first"
grep -q '203.0.113.9' "$UFWRULES/user.rules" 2>/dev/null || bad="$bad rules-not-in-$UFWRULES"
echo "UFWCHECK ${bad:-ok (rules in $UFWRULES)}"
ufw --force reset >/dev/null; ufw disable >/dev/null
ESS_U
  { echo "ufw: $(ufw version 2>&1 | head -n 1) ipv6=$(grep -c '^IPV6=yes' /etc/default/ufw)"; unshare -n sh ufwrun.sh; } > ufwreal.txt 2>&1
else echo "no ufw" > ufwreal.txt; fi
send ufwreal ufwreal.txt
# ---------------- 4. the services the guide says to switch off: found, switched off, removed ----------------
# vsftpd and snmpd stand for the list: both are in every distribution's own repositories
{
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-unauthenticated vsftpd snmpd
  elif command -v dnf >/dev/null 2>&1; then dnf install -y vsftpd net-snmp
  elif command -v yum >/dev/null 2>&1; then yum install -y vsftpd net-snmp
  elif command -v zypper >/dev/null 2>&1; then zypper -n install vsftpd net-snmp
  elif command -v apk >/dev/null 2>&1; then apk add vsftpd net-snmp; command -v rc-service >/dev/null 2>&1 && apk add vsftpd-openrc net-snmp-openrc
  elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed vsftpd net-snmp
  fi
  for s in vsftpd snmpd; do
    if [ -d /run/systemd/system ]; then systemctl enable $s; systemctl restart $s
    else rc-update add $s default; rc-service $s restart; fi
  done
} > svc.log 2>&1
sleep 3
R="timeout 420 ./bin/report_dump"
{
  $R risky $W/key.json root > before.txt 2>&1; cat before.txt
  # off with a sudo password, removal with sudo that asks for none
  $R risky-off $W/key.json essp 22 ftp $PW 2>&1; $R risky-off $W/key.json root 22 snmp 2>&1
  $R risky $W/key.json root > off.txt 2>&1; cat off.txt
  $R risky-remove $W/key.json essu 22 ftp 2>&1; $R risky-remove $W/key.json essp 22 snmp $PW 2>&1
  $R risky $W/key.json root > after.txt 2>&1; cat after.txt
} > risky.txt 2>&1
why=
# without systemd or OpenRC (Upstart) ESS does not offer to switch off: listing and removal are what is checked
offer=1; grep -q '^RISKYLIST init= ' before.txt && offer=
for id in ftp snmp; do
  if [ -n "$offer" ]; then
    grep -E "^RISKY $id " before.txt | grep -qE 'units=[^ ]*:AE' || why="$why $id:not-seen-running-and-enabled"
    grep -q "^RISKYRESULT $id off ok=true" risky.txt || why="$why $id:off"
    grep -E "^RISKY $id " off.txt | grep -qE 'units=[^ ]*:(A|-E)|procs=[a-z]' && why="$why $id:still-on"
  else
    grep -E "^RISKY $id " before.txt | grep -qE 'procs=[a-z]' || why="$why $id:not-seen-running"
  fi
  grep -E "^RISKY $id " off.txt | grep -qE 'pkgs=[a-z]' || why="$why $id:package-not-listed"
  grep -q "^RISKYRESULT $id remove ok=true" risky.txt || why="$why $id:remove"
  grep -q "^RISKY $id " after.txt && why="$why $id:still-listed"
done
grep -q '^RISKYLIST' after.txt || why="$why no-final-list"
echo "RISKYCHECK ${why:-ok}" >> risky.txt
[ -z "$why" ] || { echo "-- install and start:"; tail -n 25 svc.log | cut -c1-200; } >> risky.txt
send risky risky.txt
out "ESSDONE"
sleep 10
poweroff
