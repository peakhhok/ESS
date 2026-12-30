#!/bin/sh
# Closed-network mode, measured: does anything leave the server while ESS works on it? An sshd runs in a network
# namespace of its own. One link goes to the app (the test on the same machine); the only other way out, the default
# route, leads nowhere and its packets are counted (and recorded with tcpdump). Every operation the app still sends
# with the mode on runs through that sshd (crates/ess-ssh/tests/offline.rs). cloud-init user data on a throw-away
# virtual machine like guest.sh (run-vm.sh puts the ESSCOND= line in). Changes users, sshd and the firewall: never
# run it on a machine you care about.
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
end() { say "V DONE"; send variant variant.txt; out ESSDONE; sleep 10; poweroff; exit 0; }

# releases whose package mirrors are gone: the archive mirrors have the same packages
case "$ID$VERSION_ID" in
  centos7) sed -i 's/^mirrorlist=/#mirrorlist=/; s|^#[[:space:]]*baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo; yum clean all >/dev/null 2>&1 ;;
  debian9) echo 'deb http://archive.debian.org/debian stretch main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
  debian10) echo 'deb http://archive.debian.org/debian buster main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
  debian11) printf 'deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
esac
pkg() { # packages, one at a time: a name that does not exist here must not stop the others
  for p in "$@"; do
    if command -v apt-get >/dev/null 2>&1; then timeout 400 apt-get install -y --allow-unauthenticated "$p"
    elif command -v dnf >/dev/null 2>&1; then timeout 400 dnf install -y "$p"
    elif command -v yum >/dev/null 2>&1; then timeout 400 yum install -y "$p"
    elif command -v zypper >/dev/null 2>&1; then timeout 400 zypper -n install "$p"
    elif command -v apk >/dev/null 2>&1; then timeout 400 apk add "$p"
    elif command -v pacman >/dev/null 2>&1; then yes | timeout 400 pacman -S --needed "$p"
    fi
  done
}
{
  if command -v apt-get >/dev/null 2>&1; then apt-get update; pkg openssh-server openssh-client sudo nftables iptables iproute2 tcpdump strace ufw
  elif command -v dnf >/dev/null 2>&1; then pkg openssh-server openssh-clients sudo shadow-utils procps-ng nftables iptables iptables-nft iproute tcpdump strace firewalld
    case "$VERSION_ID" in 10*) dnf install -y "kernel-modules-extra-$(uname -r)";; esac
  elif command -v yum >/dev/null 2>&1; then pkg openssh-server openssh-clients sudo shadow-utils procps-ng nftables iptables iproute tcpdump strace firewalld
  elif command -v zypper >/dev/null 2>&1; then zypper -n refresh; pkg openssh sudo shadow procps nftables iptables iproute2 tcpdump strace firewalld
  elif command -v apk >/dev/null 2>&1; then apk update; pkg bash shadow sudo openssh nftables iptables iproute2 tcpdump strace ufw
  elif command -v pacman >/dev/null 2>&1; then pacman -Sy; pkg openssh sudo iptables-nft nftables iproute2 tcpdump strace ufw
  fi
} > prep.log 2>&1
out "ESSNOTE base packages at $(cut -d. -f1 /proc/uptime)s"
# services the report looks into, so that more of its checks really run (whatever of them this distribution has)
pkg cronie cron at sendmail vsftpd snmpd net-snmp bind9 bind nginx chrony fail2ban auditd audit > services.log 2>&1
for s in cron crond atd sendmail vsftpd snmpd named bind9 nginx fail2ban auditd; do
  command -v systemctl >/dev/null 2>&1 && systemctl cat $s >/dev/null 2>&1 && timeout 60 systemctl restart $s >/dev/null 2>&1
done
out "ESSNOTE services at $(cut -d. -f1 /proc/uptime)s"

PW=Es$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Qz9
mkdir -p /root/.ssh && chmod 700 /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/essid && cp /root/.ssh/essid $W/id && cp /root/.ssh/essid.pub $W/id.pub && chmod 600 $W/id || say "V FAIL setup-key :: ssh-keygen"
home_of() { while IFS=: read -r u _ _ _ _ h _; do [ "$u" = "$1" ] && echo "$h"; done < /etc/passwd; }
keyfor() { h=$(home_of "$1"); mkdir -p "$h/.ssh"; cat $W/id.pub >> "$h/.ssh/authorized_keys"; chmod 700 "$h/.ssh"; chmod 600 "$h/.ssh/authorized_keys"; chown -R "$1" "$h/.ssh"; }
useradd -m -s /bin/sh essp >/dev/null 2>&1 || adduser -D -s /bin/sh essp >/dev/null 2>&1
echo "essp:$PW" | chpasswd >/dev/null 2>&1
echo "root:$PW" | chpasswd >/dev/null 2>&1
keyfor essp
rm -f /root/.ssh/authorized_keys; keyfor root
mkdir -p /etc/sudoers.d
echo 'essp ALL=(ALL) ALL' > /etc/sudoers.d/90-essp; chmod 440 /etc/sudoers.d/90-essp
if grep -qrE '^Defaults[[:space:]]+targetpw' /etc/sudoers /usr/etc/sudoers 2>/dev/null; then
  printf 'Defaults !targetpw\n' > /etc/sudoers.d/zz-ess-test; chmod 440 /etc/sudoers.d/zz-ess-test
fi
# a server's own name is in its hosts file; without it every sudo would ask the DNS for it
grep -qw "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" >> /etc/hosts
mkdir -p /run/sshd
# older sshd looks the client's address up in the DNS at every login, whoever the client is. That is the server's own
# setting, not something ESS asks for, and it would hide the lookups that are (which `UseDNS no` leaves visible)
if [ -f /etc/ssh/sshd_config ]; then sed -i '1i UseDNS no' /etc/ssh/sshd_config
else mkdir -p /etc/ssh/sshd_config.d && echo 'UseDNS no' >> /etc/ssh/sshd_config.d/99-ess-test.conf; fi
ssh-keygen -A > /dev/null 2>&1
if ! sshd -T 2>/dev/null | grep -qix 'permitrootlogin without-password\|permitrootlogin prohibit-password\|permitrootlogin yes'; then
  if [ -f /etc/ssh/sshd_config ]; then sed -i '1i PermitRootLogin prohibit-password' /etc/ssh/sshd_config
  else mkdir -p /etc/ssh/sshd_config.d && echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config.d/99-ess-test.conf; fi
fi

# ---------------- the closed network ----------------
# under an enforcing SELinux `ip netns exec` cannot set the namespace up (not on every release), and an sshd put into
# one by hand can run no command. Permissive blocks nothing, so whatever would try to leave still does
command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ] && setenforce 0 && say "V INFO selinux :: permissive for this measurement"
IN="ip netns exec essoff"
# (what goes wrong is collected through a pipe: under SELinux `ip` may not write into a file in /root)
make_netns() {
  set -x
  ip netns add essoff &&
  # the app's side
  ip link add essa1 type veth peer name essa0 && ip link set essa0 netns essoff &&
  ip addr add 10.88.0.1/24 dev essa1 && ip link set essa1 up &&
  $IN ip addr add 10.88.0.2/24 dev essa0 && $IN ip link set essa0 up && $IN ip link set lo up &&
  # the way out: it ends on this machine, which passes nothing on
  ip link add off1 type veth peer name off0 && ip link set off0 netns essoff &&
  { echo 1 > /proc/sys/net/ipv6/conf/off1/disable_ipv6 || true; } &&
  ip addr add 10.88.1.1/24 dev off1 && ip link set off1 up &&
  { $IN sh -c 'echo 1 > /proc/sys/net/ipv6/conf/off0/disable_ipv6' || true; } &&
  $IN ip addr add 10.88.1.2/24 dev off0 && $IN ip link set off0 up &&
  $IN ip route add default via 10.88.1.1 &&
  $IN ip neigh add 10.88.1.1 lladdr "$(cat /sys/class/net/off1/address)" dev off0 nud permanent &&
  echo 0 > /proc/sys/net/ipv4/ip_forward
}
told=$( (make_netns) 2>&1 ) || { say "V FAIL setup-netns :: $(echo "$told" | tail -n 4 | tr '\n' ' ' | cut -c1-300)"; end; }
# name lookups must go out as packets, not to a resolver daemon over a local socket
echo 'nameserver 10.99.9.53' > $W/resolv.conf
{ grep -v '^hosts:' /etc/nsswitch.conf 2>/dev/null; echo 'hosts: files dns'; } > $W/nsswitch.conf
chmod 644 $W/resolv.conf $W/nsswitch.conf
command -v chcon >/dev/null 2>&1 && chcon -t net_conf_t $W/resolv.conf $W/nsswitch.conf 2>/dev/null
command -v nscd >/dev/null 2>&1 && { systemctl stop nscd nscd.socket >/dev/null 2>&1; rm -f /run/nscd/socket /var/run/nscd/socket; }
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
LOG=/var/log/ess-off-sshd.log
if command -v nsenter >/dev/null 2>&1 && command -v unshare >/dev/null 2>&1; then
  mkdir -p /usr/local/sbin
  cat > /usr/local/sbin/ess-off-sshd <<ESS_S
#!/bin/sh
exec unshare -m sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && { [ ! -e /etc/nsswitch.conf ] || mount --bind $W/nsswitch.conf /etc/nsswitch.conf; } && exec nsenter -n/var/run/netns/essoff $SSHD -D -o PidFile=/run/ess-off-sshd.pid -E $LOG"
ESS_S
  chmod 755 /usr/local/sbin/ess-off-sshd
  command -v restorecon >/dev/null 2>&1 && restorecon /usr/local/sbin/ess-off-sshd
  # started by systemd, so that it runs as sshd does under SELinux (started from here it could run no command)
  if [ -d /run/systemd/system ]; then systemd-run --unit=ess-off-sshd /usr/local/sbin/ess-off-sshd > sshd-start.log 2>&1
  else /usr/local/sbin/ess-off-sshd > sshd-start.log 2>&1 & fi
else
  mkdir -p /etc/netns/essoff; cp $W/resolv.conf $W/nsswitch.conf /etc/netns/essoff/
  $IN $SSHD -D -o PidFile=/run/ess-off-sshd.pid -E $LOG > sshd-start.log 2>&1 &
fi
: > dump.txt
command -v tcpdump >/dev/null 2>&1 && { $IN tcpdump -Q out -i off0 -n -l -tt > $W/dump.txt 2>/dev/null & }
sleep 5
# which program asked: every exec and every send under that sshd (only where strace can filter in the kernel;
# otherwise it slows the server too much)
: > strace.txt
if strace --seccomp-bpf -f -e trace=execve true >/dev/null 2>&1; then
  strace --seccomp-bpf -f -e trace=execve,connect,sendto,sendmsg,sendmmsg,clone,clone3,fork,vfork -s 120 -o $W/strace.txt -p "$(cat /run/ess-off-sshd.pid)" >/dev/null 2>&1 &
  tracer=$!
  sleep 2
elif [ "$ID$VERSION_ID" = debian9 ] || [ "$ID$VERSION_ID" = amzn2 ]; then
  # no filtering in the kernel here: much slower, only for the two releases where something is still being looked for
  strace -f -e trace=process,network -s 120 -o $W/strace.txt -p "$(cat /run/ess-off-sshd.pid)" >/dev/null 2>&1 &
  tracer=$!
  sleep 2
fi
say "V INFO system :: $PRETTY_NAME | sshd: $(sshd -V 2>&1 | grep -m1 OpenSSH) | tcpdump: $(command -v tcpdump >/dev/null 2>&1 && echo yes || echo no)"
say "V INFO present :: $(for c in ufw firewall-cmd nft iptables docker podman sendmail vsftpd snmpd named nginx fail2ban-client auditctl crontab at; do command -v $c >/dev/null 2>&1 && printf '%s ' $c; done)"

: > one.log
( seen=0; while sleep 60; do n=$(grep -a -c 'V ' one.log); [ "$n" = "$seen" ] || { seen=$n; out "ESSNOTE running: $n lines at $(cut -d. -f1 /proc/uptime)s"; }; done ) &
beat=$!
ESS_OFF_KEY=$W/id ESS_OFF_PW=$PW ESS_OFF_HOST=10.88.0.2 ESS_OFF_COUNT="ip netns exec essoff cat /proc/net/dev" ESS_OFF_DUMP=$W/dump.txt \
  timeout 1800 ./t/ess-ssh+offline nothing_leaves_a_server_in_closed_network_mode --exact --ignored --nocapture --test-threads=1 > one.log 2>&1 </dev/null; rc=$?
kill $beat 2>/dev/null
[ -z "${tracer:-}" ] || { kill -INT $tracer 2>/dev/null; sleep 3; }
sed 's/^test [a-z_]* \.\.\. //' one.log | grep -a -E '^V ' | grep -a -v '^V DONE' >> variant.txt
grep -q '^V DONE' one.log || grep -a -q ' V DONE\|V DONE' one.log || { say "V FAIL run :: the test program did not finish (rc=$rc)"; grep -a -A4 'panicked' one.log | head -n 12 | sed 's/^/V INFO /' >> variant.txt; grep -a . $LOG | tail -n 8 | sed 's/^/V INFO sshd /' >> variant.txt; }
# commands the report runs that might look a name up by themselves, one at a time (strace cannot say on old releases)
sent() { $IN cat /proc/net/dev | while IFS=': ' read -r n _ _ _ _ _ _ _ _ _ p _; do [ "$n" = off0 ] && echo "$p"; done; }
alone() { # name command: run as the sshd of the test sees the machine
  before=$(sent)
  unshare -m sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && mount --bind $W/nsswitch.conf /etc/nsswitch.conf && exec nsenter -n/var/run/netns/essoff sh -c '$2'" >/dev/null 2>&1 </dev/null
  sleep 2
  say "V INFO alone :: $1 :: packets=$(($(sent) - before))"
}
command -v sendmail >/dev/null 2>&1 && alone 'sendmail -bt -d0' 'echo "\$Z" | timeout 60 sendmail -bt -d0'
command -v sudo >/dev/null 2>&1 && alone 'sudo -n true' 'timeout 60 sudo -n true'
command -v named >/dev/null 2>&1 && alone 'named -v' 'timeout 60 named -v'
# for every program that sent to the name server: what it was started as (or what its parent was)
awk '/(clone|fork)/ && / = [0-9]+$/ { p[$NF] = $1 }
  /execve\(/ { a[$1] = substr($0, index($0, "execve(")) }
  /(10\.99\.9\.53|169\.254\.169\.254)/ && /(connect|sendto|sendm)/ { x = $1; n = 0; while (!(x in a) && (x in p) && n++ < 20) x = p[x]; y = p[x]; m = 0; while (!(y in a) && (y in p) && m++ < 20) y = p[y]
    line = substr(a[x], 1, 140) " <- " substr(a[y], 1, 100); if (!(line in seen)) { seen[line] = 1; print line } }' strace.txt | head -n 20 | sed 's/^/V INFO asked-by :: /' >> variant.txt
! grep -q '^V FAIL control' variant.txt || tail -n 12 $LOG | cut -c1-200 | sed 's/^/V INFO sshd-log :: /' >> variant.txt
say "V INFO packets :: $(grep -c . dump.txt) recorded"
head -n 60 dump.txt | cut -c1-200 | sed 's/^/V INFO packet :: /' >> variant.txt
end
