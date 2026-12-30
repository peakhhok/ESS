#!/bin/sh
# The services the guide says to switch off (crates/ess-ssh/src/risky.rs), each server package of each on its own:
# install, switch on, list, switch off, check from outside of ESS that it is off, remove, check that nothing else went.
# cloud-init user data on a throw-away virtual machine like guest.sh (run-vm.sh puts the ESSCOND= line in).
# Installs network daemons with no protection at all: never run it on a machine you care about.
( sleep 5700; poweroff -f 2>/dev/null || /sbin/poweroff ) >/dev/null 2>&1 &
PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin
export HOME=/root DEBIAN_FRONTEND=noninteractive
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
. /etc/os-release 2>/dev/null
out "ESSSTART $PRETTY_NAME ($ESSCOND)"
W=/root/essc; mkdir -p $W; cd $W
i=0
while [ $i -lt 150 ]; do fetch pack.tgz && break; rm -f pack.tgz; i=$((i+1)); sleep 10; done
[ -s pack.tgz ] || { out "ESSFAIL no binaries"; sleep 300; poweroff; exit 1; }
command -v tar >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1 || { dnf install -y tar gzip || yum install -y tar gzip || zypper --non-interactive install tar gzip; } > tar.log 2>&1
tar xzf pack.tgz
: > variant.txt
say() { echo "$*" >> variant.txt; }

case "$ID$VERSION_ID" in
  centos7) sed -i 's/^mirrorlist=/#mirrorlist=/; s|^#[[:space:]]*baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo; yum clean all >/dev/null 2>&1 ;;
  debian9) echo 'deb http://archive.debian.org/debian stretch main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
  debian10) echo 'deb http://archive.debian.org/debian buster main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
  debian11) printf 'deb http://deb.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
esac
# Enterprise Linux 8 and later moved several of these daemons to EPEL, which many sites enable
case "$ID:$VERSION_ID" in
  rocky:*|almalinux:*) dnf install -y epel-release >/dev/null 2>&1 ;;
  centos:[89]*|centos:1*) dnf install -y epel-release >/dev/null 2>&1 ;;
  ol:8*) dnf install -y oracle-epel-release-el8 >/dev/null 2>&1 ;;
  ol:9*) dnf install -y oracle-epel-release-el9 >/dev/null 2>&1 ;;
esac

PM=
if command -v apk >/dev/null 2>&1; then PM=apk
elif command -v apt-get >/dev/null 2>&1; then PM=apt
elif command -v dnf >/dev/null 2>&1; then PM=dnf
elif command -v yum >/dev/null 2>&1; then PM=yum
elif command -v zypper >/dev/null 2>&1; then PM=zypper
elif command -v pacman >/dev/null 2>&1; then PM=pacman
fi
inst() {
  case $PM in
    apk) timeout 300 apk add "$@" ;;
    apt) timeout 300 apt-get install -y --allow-unauthenticated -o Dpkg::Options::=--force-confold "$@" </dev/null ;;
    dnf) timeout 300 dnf install -y "$@" ;;
    yum) timeout 300 yum install -y "$@" ;;
    zypper) timeout 300 zypper -n install "$@" ;;
    pacman) yes | timeout 300 pacman -S --needed "$@" ;;
  esac
}
have_pkg() {
  case $PM in
    apk) apk info -e "$1" >/dev/null 2>&1 ;;
    apt) case "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)" in *" installed") true ;; *) false ;; esac ;;
    pacman) pacman -Qq "$1" >/dev/null 2>&1 ;;
    *) rpm -q "$1" >/dev/null 2>&1 ;;
  esac
}
all_pkgs() {
  case $PM in
    apk) apk info 2>/dev/null ;;
    apt) dpkg-query -W -f='${Package} ${Status}\n' | sed -n 's/ .* installed$//p' ;;
    pacman) pacman -Qq ;;
    *) rpm -qa --qf '%{NAME}\n' ;;
  esac | sort -u
}
files_of() {
  case $PM in
    apk) apk info -qL "$1" 2>/dev/null | sed 's|^|/|' ;;
    apt) dpkg -L "$1" ;;
    pacman) pacman -Qlq "$1" ;;
    *) rpm -ql "$1" ;;
  esac
}
purge() { # what this test installed itself, so that the next case starts clean
  have_pkg "$1" || return 0
  case $PM in
    apk) apk del "$1" ;;
    apt) apt-get purge -y "$1" </dev/null ;;
    pacman) pacman -Rns --noconfirm "$1" ;;
    zypper) zypper -n remove "$1" ;;
    *) rpm -e "$1" ;;
  esac
}

{
  case $PM in
    apt) apt-get update; inst openssh-server openssh-client sudo; for p in inetutils-telnet telnet ftp tftp-hpa finger nfs-common rpcbind rsync; do inst $p; done ;;
    dnf|yum) inst openssh-server openssh-clients sudo procps-ng; for p in telnet ftp tftp finger nfs-utils rpcbind rsh; do inst $p; done ;;
    zypper) zypper -n refresh; inst openssh sudo procps; for p in telnet ftp nfs-client rpcbind finger; do inst $p; done ;;
    apk) apk update; inst openssh sudo bash; for p in tftp-hpa nfs-utils rpcbind openrc; do inst $p; done ;;
    pacman) pacman -Sy --noconfirm; inst openssh sudo rpcbind ;;
  esac
} > prep.log 2>&1
systemctl stop firewalld >/dev/null 2>&1; systemctl disable firewalld >/dev/null 2>&1

./bin/report_dump prepare $W/key.json > pub.line || say "V FAIL setup-key"
mkdir -p /root/.ssh; chmod 700 /root/.ssh; cat pub.line >> /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
grep -q '^root:!' /etc/shadow && sed -i 's/^root:![^:]*:/root:*:/' /etc/shadow
case "$(sshd -T 2>/dev/null | grep -i '^permitrootlogin')" in *" no") sed -i '1i PermitRootLogin prohibit-password' /etc/ssh/sshd_config; (systemctl reload sshd || systemctl reload ssh || rc-service sshd reload) >/dev/null 2>&1 ;; esac
R="timeout 200 ./bin/report_dump"
SYSD=; [ -d /run/systemd/system ] && SYSD=1
ORC=; [ -z "$SYSD" ] && command -v rc-service >/dev/null 2>&1 && ORC=1
OFFER=$SYSD$ORC
CLIENTS=
for c in ssh telnet ftp tftp finger rsh showmount mount.nfs rpcbind; do command -v $c >/dev/null 2>&1 && CLIENTS="$CLIENTS $c"; done
say "V INFO pm=$PM init=${SYSD:+systemd}${ORC:+openrc} clients=$CLIENTS"

listening() { # port tcp|udp
  _hx=$(printf '%04X' "$1")
  cat /proc/net/$2 /proc/net/${2}6 2>/dev/null | grep -qE "^ *[0-9]+: [0-9A-F]+:$_hx [0-9A-F]+:0000 (0A|07) "
}
ports_of() {
  case $1 in
    telnet) echo tcp:23 ;;
    # mrsh (openSUSE) listens where its own socket units say, not on the old ports
    rsh) echo tcp:512 tcp:513 tcp:514; cat /usr/lib/systemd/system/mrshd.socket /usr/lib/systemd/system/mrlogind.socket 2>/dev/null | sed -n 's/^ListenStream=\([0-9]*\)$/tcp:\1/p' ;;
    # RPC services have no fixed port: ask rpcbind where rstat, rusers and rwall are registered
    rpc) rpcinfo -p 127.0.0.1 2>/dev/null | sed -n 's/^ *1000\(01\|02\|08\) \+[0-9]* \+\(udp\|tcp\) \+\([0-9]*\).*/\2:\3/p' | sort -u ;; tftp) echo udp:69 udp:517 udp:518 ;; finger) echo tcp:79 ;;
    simple) echo tcp:7 tcp:9 tcp:13 tcp:19 udp:7 udp:9 udp:13 udp:19 ;; nfs) echo tcp:2049 ;;
  esac
}
open_ports() { for _p in $(ports_of "$1"); do listening "${_p#*:}" "${_p%:*}" && printf '%s ' "$_p"; done; }
# the unit and init script names a package brings, whatever ESS calls them
units_of() { files_of "$1" 2>/dev/null | grep -E '/systemd/system/[^/]+\.(service|socket)$' | sed 's|.*/||' | grep -v '@' | sort -u; }
# one package can bring the daemons of several kinds (inetutils on Arch): only the units of the kind being tested
kind_units() { # id package
  case $1 in
    telnet) units_of "$2" | grep telnet ;; rsh) units_of "$2" | grep -E '^(rsh|rlogin|rexec|mrsh|mrlogin)' ;;
    tftp) units_of "$2" | grep -E 'tftp|talk' ;; finger) units_of "$2" | grep finger ;; *) units_of "$2" ;;
  esac
}
inits_of() { files_of "$1" 2>/dev/null | grep -E '^/?etc/init\.d/[^/]+$' | sed 's|.*/||' | sort -u; }
procs_of() {
  case $1 in
    telnet) echo telnetd in.telnetd ;; rsh) echo rshd rlogind rexecd in.rshd in.rlogind in.rexecd ;;
    tftp) echo tftpd in.tftpd atftpd talkd in.talkd ntalkd in.ntalkd ;; finger) echo fingerd in.fingerd cfingerd efingerd ;;
    automount) echo automount ;; nfs) echo nfsd rpc.mountd ;; rpc) echo rusersd rpc.rusersd walld rpc.rwalld rstatd rpc.rstatd ;;
    nis) echo ypserv ypbind ;;
  esac
}
running() { _c=" $(cat /proc/[0-9]*/comm 2>/dev/null | sort -u | tr '\n' ' ') "; for _p in $(procs_of "$1"); do case "$_c" in *" $_p "*) printf '%s ' "$_p" ;; esac; done; }
inetd_names() { case $1 in telnet) echo telnet ;; rsh) echo shell login exec ;; tftp) echo tftp talk ntalk ;; finger) echo finger ;; simple) echo echo discard daytime chargen ;; rpc) echo rusersd rstatd walld ;; esac; }
inetd_restart() {
  if [ -n "$SYSD" ]; then for s in openbsd-inetd inetutils-inetd inetd xinetd; do systemctl cat $s >/dev/null 2>&1 && { systemctl enable $s; timeout 60 systemctl restart $s; }; done
  elif [ -n "$ORC" ]; then for s in openbsd-inetd inetutils-inetd inetd xinetd; do [ -x /etc/init.d/$s ] && { rc-update add $s default 2>/dev/null; rc-service $s restart; }; done
  else for s in openbsd-inetd inetutils-inetd inetd xinetd; do [ -x /etc/init.d/$s ] && service $s restart; done; fi
}
# the units whose state tells whether the service is on (nfs-utils also carries the client's)
server_units() { # id package
  [ -n "$SYSD" ] || return 0
  for _s in $(kind_units "$1" "$2"); do
    case "$1:$_s" in nfs:nfs-server.service|nfs:nfs-kernel-server.service|nfs:nfsserver.service) ;; nfs:*) continue ;; esac
    echo "$_s"
  done
}
active_units() { for _a in $(server_units "$1" "$2"); do [ "$(systemctl is-active "$_a" 2>/dev/null)" = active ] && printf '%s ' "$_a"; done; }
# start what the package brought: sockets first, and not the service a socket stands for
switch_on() { # id pkg
  command -v rpcinfo >/dev/null 2>&1 && { [ -n "$SYSD" ] && timeout 60 systemctl start rpcbind; [ -n "$ORC" ] && rc-service rpcbind start; }
  case $1 in
    nis) domainname esstest 2>/dev/null; echo esstest > /etc/defaultdomain; [ -f /etc/sysconfig/network ] && echo NISDOMAIN=esstest >> /etc/sysconfig/network
         [ -f /etc/yp.conf ] && echo 'domain esstest server 127.0.0.1' >> /etc/yp.conf
         mkdir -p /var/yp/esstest; [ -f /etc/default/nis ] && sed -i 's/^NISSERVER=.*/NISSERVER=master/' /etc/default/nis ;;
    nfs) mkdir -p /srv/essnfs; grep -q essnfs /etc/exports 2>/dev/null || echo '/srv/essnfs 127.0.0.1(ro,no_subtree_check)' >> /etc/exports
         modprobe nfsd 2>/dev/null ;;
  esac
  if command -v update-inetd >/dev/null 2>&1 && [ -n "$(inetd_names "$1")" ]; then update-inetd --enable "$(inetd_names "$1" | tr ' ' ',')"; fi
  [ "$2" = tftpd ] && [ -f /etc/inetd.conf ] && sed -i 's/^#\(tftp[[:space:]]\)/\1/' /etc/inetd.conf
  if [ -n "$SYSD" ]; then
    systemctl daemon-reload
    _u=$(kind_units $1 "$2")
    for u in $_u; do
      case "$u" in
        *.socket) systemctl enable "$u"; timeout 60 systemctl start "$u" ;;
      esac
    done
    for u in $_u; do
      case "$u" in *.service) echo "$_u" | grep -qx "${u%.service}.socket" && continue
        case "$1:$u" in nfs:nfs-server.service|nfs:nfs-kernel-server.service|nfs:nfsserver.service) ;; nfs:*) continue ;; esac
        systemctl enable "$u"; timeout 90 systemctl restart "$u" ;;
      esac
    done
    [ -z "$_u" ] && for s in $(inits_of "$2"); do systemctl enable "$s"; timeout 90 systemctl restart "$s"; done
    [ "$1" = nfs ] && for u in nfs-server nfs-kernel-server nfsserver; do systemctl cat $u.service >/dev/null 2>&1 && { systemctl enable $u; timeout 90 systemctl restart $u; break; }; done
  elif [ -n "$ORC" ]; then
    inst "$2-openrc" >/dev/null 2>&1
    if [ "$1" = nfs ]; then rc-update add nfs default
      timeout 90 rc-service nfs restart || { timeout 60 rc-service rpc.statd start; echo 'rc_need="!rpc.statd"' >> /etc/conf.d/nfs; timeout 90 rc-service nfs restart; }
    else for s in $(inits_of "$2") $(inits_of "$2-openrc"); do rc-update add $s default; timeout 90 rc-service $s restart; done; fi
  else
    for s in $(inits_of "$2"); do timeout 90 service "$s" restart; done
    for s in $(files_of "$2" | sed -n 's|^/etc/init/\(.*\)\.conf$|\1|p'); do timeout 60 initctl start "$s"; done
  fi
  # xinetd ships its services switched off
  for n in $(inetd_names "$1"); do
    for f in /etc/xinetd.d/*; do
      [ -f "$f" ] && grep -qE "^[[:space:]]*service[[:space:]]+$n([[:space:]{]|$)" "$f" && sed -i 's/^\([[:space:]]*disable[[:space:]]*=[[:space:]]*\)yes/\1no/' "$f"
    done
  done
  inetd_restart
  sleep 4
}
# what ESS's message asks the person to do
follow_inetd() { # id
  for n in $(inetd_names "$1"); do
    [ -f /etc/inetd.conf ] && sed -i -E "s|^[[:space:]]*$n(/[0-9-]+)?[[:space:]]|#&|" /etc/inetd.conf
    for f in /etc/xinetd.d/*; do
      [ -f "$f" ] && grep -qE "^[[:space:]]*service[[:space:]]+$n([[:space:]{]|$)" "$f" || continue
      if grep -qE '^[[:space:]]*disable[[:space:]]*=' "$f"; then sed -i 's/^\([[:space:]]*disable[[:space:]]*=[[:space:]]*\).*/\1yes/' "$f"; else sed -i 's/{/{\n disable = yes/' "$f"; fi
    done
  done
  inetd_restart
  sleep 3
}
line_of() { grep -E "^RISKY $1 " "$2" | head -n 1; }
field() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }

judge() { # id label pkg: from the listing to the removal
  id=$1; name=$2; pkg=$3; bad=
  $R risky $W/key.json root > before.txt 2>&1
  l=$(line_of $id before.txt)
  truth="ports=$(open_ports $id)procs=$(running $id)"
  if [ -z "$l" ]; then say "V FAIL $id $name :: not listed ($truth) $(grep -E '^FAILED' before.txt | cut -c1-200)"; return; fi
  say "V LIST $id $name :: $l | truth $truth"
  on=; [ -n "$(open_ports $id)$(running $id)$(active_units $id "$pkg")" ] && on=1
  [ -n "$on" ] || say "V NOTE $id $name :: could not be started on this system: listing and removal only"
  if [ -n "$on" ]; then
    if [ -z "$(field "$l" procs)$(field "$l" ports)" ] && [ "$(field "$l" inetd)" = 0 ]; then case "$l" in *:A*) ;; *) bad="$bad running-but-shown-as-off" ;; esac; fi
  fi
  if [ -n "$on" ] && [ -n "$OFFER" ]; then
    $R risky-off $W/key.json root 22 $id > off.txt 2>&1
    res=$(grep '^RISKYRESULT' off.txt)
    case "$res" in
      *"ok=true"*) ;;
      *inetd*) say "V INFO $id $name :: inetd guidance: $(echo "$res" | cut -c1-220)"; follow_inetd $id ;;
      *) bad="$bad off-failed[$(cat off.txt | tr '\n' ' ' | cut -c1-300)]" ;;
    esac
    sleep 2
    [ -z "$(open_ports $id)" ] || bad="$bad port-still-open[$(open_ports $id)]"
    [ -z "$(running $id)" ] || bad="$bad still-running[$(running $id)]"
    [ -z "$(active_units $id "$pkg")" ] || bad="$bad still-active[$(active_units $id "$pkg")]"
    for u in $(server_units $id "$pkg"); do
      case "$(systemctl is-enabled $u 2>/dev/null)" in enabled|enabled-runtime) bad="$bad still-enabled[$u]" ;; esac
    done
    $R risky $W/key.json root > mid.txt 2>&1
    m=$(line_of $id mid.txt)
    case "$m" in *:A*|*:-E*) bad="$bad listed-as-on-after-off[$m]" ;; esac
    echo "$m" | grep -qE 'procs=[a-z]|ports=[a-z]|inetd=[1-9]' && bad="$bad listed-as-on-after-off[$m]"
  fi
  if [ -n "$on" ] && [ -z "$OFFER" ] && [ "$(field "$l" inetd)" != 0 ]; then
    follow_inetd $id
    [ -z "$(open_ports $id)" ] || bad="$bad port-still-open-after-guidance[$(open_ports $id)]"
    say "V INFO $id $name :: inetd guidance followed"
  fi
  all_pkgs > p0.txt
  $R risky $W/key.json root > mid.txt 2>&1
  shown=$(field "$(line_of $id mid.txt)" pkgs)
  if [ -n "$shown" ]; then
    $R risky-remove $W/key.json root 22 $id > rm.txt 2>&1
    kept=
    if ! grep -q "^RISKYRESULT $id remove ok=true" rm.txt; then
      # the NIS client commands (yp-tools) need the binder: it stays, everything else goes, and ESS must say so
      if [ $id = nis ] && have_pkg yp-tools && { have_pkg ypbind || have_pkg ypbind-mt; }; then
        if grep -qE '남겼습니다|지우지 않았습니다' rm.txt; then kept=1; say "V NOTE $id $name :: kept for yp-tools: $(grep '^RISKYRESULT' rm.txt | cut -c1-220)"; else bad="$bad no-reason-given"; fi
        for k in ypserv nis; do ! have_pkg $k || bad="$bad not-removed[$k]"; done
      else bad="$bad remove-failed[$(cat rm.txt | tr '\n' ' ' | cut -c1-300)]"; fi
    fi
    all_pkgs > p1.txt
    gone=$(grep -vxFf p1.txt p0.txt | tr '\n' ' ')
    for g in $gone; do case ",$shown," in *",$g,"*) ;; *) bad="$bad removed-more-than-shown[$g]" ;; esac; done
    for c in $CLIENTS; do command -v $c >/dev/null 2>&1 || bad="$bad client-lost[$c]"; done
    $R risky $W/key.json root > after.txt 2>&1
    a=$(line_of $id after.txt)
    if [ -z "$kept" ] && [ -n "$a" ] && [ -n "$(field "$a" pkgs)" ]; then bad="$bad package-still-listed[$a]"; fi
    [ -z "$(open_ports $id)$(running $id)" ] || [ -z "$OFFER" ] || bad="$bad alive-after-remove[$(open_ports $id)$(running $id)]"
    say "V INFO $id $name :: removed $gone"
  else
    say "V NOTE $id $name :: nothing ESS would remove (package $pkg)"
  fi
  if [ -n "$bad" ]; then
    say "V LOG $id $name :: holders: $( (ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null) | grep -E ':(7|9|13|19|23|69|79|512|513|514|517|518|2049) ' | tr -s ' ' | tr '\n' ';' | cut -c1-400) conf: $(cat /etc/inetd.conf 2>/dev/null | grep -v '^#' | grep . | tr '\n' ';' | cut -c1-300)"
    say "V FAIL $id $name ::$bad"
  else say "V PASS $id $name"; fi
}

case_pkg() { # id package
  out "ESSNOTE $1 $2"
  if have_pkg "$2"; then was=1; else was=; fi
  # the daemons without a service of their own need an inetd that reads /etc/inetd.conf (apt may pick xinetd)
  if [ $PM = apt ]; then case "$1:$2" in telnet:*|rsh:*|finger:*|rpc:*|tftp:*talkd|tftp:tftpd) inst openbsd-inetd >/dev/null 2>&1 ;; esac; fi
  if ! inst "$2" > inst.log 2>&1 || ! have_pkg "$2"; then
    say "V NOPKG $1 $2 :: $(grep -E '^(E:|Error|error|dpkg:|No match|Unable)|virtual|instead' inst.log | head -n 3 | tr '\n' ' ' | cut -c1-220)"
    [ $PM = apt ] && { [ -n "$was" ] || dpkg --purge --force-remove-reinstreq "$2"; dpkg --configure -a; apt-get -f install -y </dev/null; } >/dev/null 2>&1
    return
  fi
  say "V FILES $1 $2 :: $(files_of $2 2>/dev/null | grep -E '/(s?bin|libexec)/[^/]+$|/systemd/system/|etc/(init\.d|xinetd\.d)/' | sed 's|.*/||' | tr '\n' ' ' | cut -c1-400)"
  switch_on "$1" "$2" > on.log 2>&1
  if [ -z "$(open_ports $1)$(running $1)$(active_units $1 $2)" ]; then
    say "V LOG $1 $2 :: $(tail -n 6 on.log | tr '\n' ' ' | cut -c1-500)"
    [ -n "$SYSD" ] && say "V LOG $1 $2 :: units: $(for u in $(kind_units $1 $2); do echo "$u=$(systemctl is-active $u) $(journalctl -u $u -n 4 --no-pager -o cat 2>/dev/null | tr '\n' ' ' | cut -c1-200)"; done | tr '\n' ' ' | cut -c1-500)"
    [ -f /etc/inetd.conf ] && say "V LOG $1 $2 :: inetd.conf: $(grep -E '(telnet|shell|login|talk|tftp|finger|rusersd|rstatd|walld)' /etc/inetd.conf | tr '\n' ';' | cut -c1-300)"
  fi
  judge "$1" "$2" "$2"
  # leave nothing of this case behind (never what was there before the test)
  [ -n "$was" ] || purge "$2" >/dev/null 2>&1
  [ $PM = apt ] && { apt-get purge -y openbsd-inetd inetutils-inetd xinetd </dev/null >/dev/null 2>&1; rm -f /etc/inetd.conf; }
  inetd_restart >/dev/null 2>&1
}

# a service that exists only as a line of inetd's settings
case_inetd() { # id label line-of-inetd.conf
  out "ESSNOTE $1 $2"
  [ -f /etc/inetd.conf ] || : > /etc/inetd.conf
  cp /etc/inetd.conf inetd.bak
  printf '%s\n' "$3" >> /etc/inetd.conf
  inetd_restart > on.log 2>&1; sleep 4
  if [ -z "$(open_ports $1)" ]; then
    say "V NOPKG $1 $2 :: inetd does not open it here: $(tail -n 3 on.log | tr '\n' ' ' | cut -c1-200)"
    say "V LOG $1 $2 :: $(systemctl is-active openbsd-inetd inetutils-inetd 2>&1 | tr '\n' ' ') $(journalctl -u openbsd-inetd -u inetutils-inetd -n 6 --no-pager 2>/dev/null | tr '\n' ' ' | cut -c1-500) conf: $(grep -v '^#' /etc/inetd.conf | tr '\n' ';' | cut -c1-200)"
  else judge "$1" "$2" none; fi
  cp inetd.bak /etc/inetd.conf; inetd_restart >/dev/null 2>&1
}

case $PM in
  apt)
    for p in inetutils-telnetd telnetd telnetd-ssl; do case_pkg telnet $p; done
    for p in rsh-server rsh-redone-server; do case_pkg rsh $p; done
    for p in tftpd-hpa atftpd tftpd talkd inetutils-talkd; do case_pkg tftp $p; done
    for p in fingerd efingerd cfingerd inetutils-fingerd; do case_pkg finger $p; done
    for d in openbsd-inetd inetutils-inetd; do
      inst $d > inst.log 2>&1 && have_pkg $d || continue
      for n in echo chargen; do case_inetd simple "$d-$n" "$n stream tcp nowait root internal"; done
      case_inetd tftp "$d-tftp-line" "tftp dgram udp wait root /bin/sleep sleep 5"
      purge $d >/dev/null 2>&1
    done
    case_pkg automount autofs
    case_pkg nfs nfs-kernel-server
    for p in rusersd rstatd rwalld; do case_pkg rpc $p; done
    for p in nis ypserv ypbind-mt; do case_pkg nis $p; done ;;
  dnf|yum|zypper)
    case_pkg telnet telnet-server
    case_pkg rsh rsh-server
    [ $PM = zypper ] && case_pkg rsh mrsh-server
    case_pkg tftp tftp-server
    [ $PM = zypper ] && case_pkg tftp tftp
    case_pkg tftp talk-server
    case_pkg finger finger-server
    if inst xinetd > inst.log 2>&1 && have_pkg xinetd; then
      mkdir -p /etc/xinetd.d
      printf 'service echo\n{\n  type = INTERNAL\n  id = ess-echo\n  socket_type = stream\n  wait = no\n  user = root\n  disable = no\n}\n' > /etc/xinetd.d/essecho
      inetd_restart > on.log 2>&1; sleep 4
      if [ -n "$(open_ports simple)" ]; then judge simple xinetd-echo none; else say "V NOPKG simple xinetd-echo :: $(tail -n 3 on.log | tr '\n' ' ' | cut -c1-200)"; fi
      rm -f /etc/xinetd.d/essecho; inetd_restart >/dev/null 2>&1
    else say "V NOPKG simple xinetd :: $(grep -E '^(Error|No match|Unable)' inst.log | head -n 2 | tr '\n' ' ' | cut -c1-200)"; fi
    case_pkg automount autofs
    if [ $PM = zypper ]; then case_pkg nfs nfs-kernel-server; else case_pkg nfs nfs-utils; fi
    for p in rusers-server rwall-server; do case_pkg rpc $p; done
    for p in ypserv ypbind; do case_pkg nis $p; done
    # both on one server: the binder is needed by the client commands, the server package is not
    if inst ypserv ypbind > inst.log 2>&1 && have_pkg ypserv && have_pkg ypbind; then
      switch_on nis ypserv > on.log 2>&1; switch_on nis ypbind >> on.log 2>&1; judge nis ypserv+ypbind ypserv; purge ypserv >/dev/null 2>&1; purge yp-tools >/dev/null 2>&1; purge ypbind >/dev/null 2>&1
    fi ;;
  apk)
    if inst busybox-extras > inst.log 2>&1; then
      inst busybox-extras-openrc >/dev/null 2>&1
      case_inetd telnet busybox-inetd-telnet "telnet stream tcp nowait root /usr/sbin/telnetd telnetd -i"
      case_inetd simple busybox-inetd-echo "echo stream tcp nowait root internal"
      out "ESSNOTE telnet busybox-telnetd"
      if [ -x /etc/init.d/telnetd ]; then
        rc-update add telnetd default > on.log 2>&1; rc-service telnetd restart >> on.log 2>&1; sleep 3
        judge telnet busybox-telnetd busybox-extras
      else
        /usr/sbin/telnetd > on.log 2>&1; sleep 3
        $R risky $W/key.json root > before.txt 2>&1
        $R risky-off $W/key.json root 22 telnet > off.txt 2>&1
        if line_of telnet before.txt | grep -q 'ports=tcp/23' && grep -q '^RISKYRESULT telnet off ok=false .*직접 확인' off.txt; then say "V PASS telnet busybox-telnetd-by-hand"
        else say "V FAIL telnet busybox-telnetd-by-hand :: $(line_of telnet before.txt) $(grep '^RISKYRESULT' off.txt | cut -c1-200)"; fi
      fi
      killall telnetd 2>/dev/null
    else say "V NOPKG telnet busybox-extras"; fi
    case_pkg tftp tftp-hpa
    case_pkg automount autofs
    case_pkg nfs nfs-utils ;;
  pacman)
    case_pkg telnet inetutils
    case_pkg rsh inetutils
    case_pkg tftp inetutils
    case_pkg tftp tftp-hpa
    if inst xinetd > inst.log 2>&1 && have_pkg xinetd; then
      mkdir -p /etc/xinetd.d; grep -q includedir /etc/xinetd.conf || echo 'includedir /etc/xinetd.d' >> /etc/xinetd.conf
      printf 'service echo\n{\n  type = INTERNAL\n  id = ess-echo\n  socket_type = stream\n  wait = no\n  user = root\n  disable = no\n}\n' > /etc/xinetd.d/essecho
      inetd_restart > on.log 2>&1; sleep 4
      if [ -n "$(open_ports simple)" ]; then judge simple xinetd-echo none; else say "V NOPKG simple xinetd-echo"; fi
      rm -f /etc/xinetd.d/essecho
    else say "V NOPKG simple xinetd"; fi
    case_pkg automount autofs
    case_pkg nfs nfs-utils ;;
  *) say "V FAIL setup :: no package manager" ;;
esac
say "V DONE"
send variant variant.txt
out "ESSDONE"
sleep 10
poweroff
