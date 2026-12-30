#!/bin/sh
# A server with a condition that could upset the app: Korean as its language (ESSCOND=ko), accounts whose login shell
# is tcsh (csh) or fish (fish), sshd on port 2222 (port), umask 077 with a noexec /tmp, strict sudo and one session per
# connection (hard), a login that prints text (noisy), or files that cannot be written (stuck: chattr +i, then a full
# disk). For port, hard, noisy and stuck the app connects from outside: its own network namespace, over a veth pair. cloud-init user data on a throw-away virtual machine, like guest.sh
# (run-vm.sh puts the ESSCOND= line in). The app's features run once on the plain system and once under the condition
# (crates/ess-ssh/tests/variant.rs), then account, SSH and firewall changes. Changes users, sshd, sudo and the
# firewall: never run it on a machine you care about.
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

# releases whose package mirrors are gone: the archive mirrors have the same packages
case "$ID$VERSION_ID" in
  centos7) sed -i 's/^mirrorlist=/#mirrorlist=/; s|^#[[:space:]]*baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo; yum clean all >/dev/null 2>&1 ;;
  debian9) echo 'deb http://archive.debian.org/debian stretch main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
  debian10) echo 'deb http://archive.debian.org/debian buster main' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
  debian11) printf 'deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list; rm -f /etc/apt/sources.list.d/*; echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99ess ;;
esac
NOEXEC=
unlock() { [ -z "$NOEXEC" ] || { mount -o remount,exec /tmp; mount -o remount,exec /var/tmp; }; }
lock() { [ -z "$NOEXEC" ] || { mount -o remount,noexec /tmp; mount -o remount,noexec /var/tmp; }; }
pkg() { # packages, one at a time: a name that does not exist here must not stop the others
  unlock
  for p in "$@"; do
    if command -v apt-get >/dev/null 2>&1; then apt-get install -y --allow-unauthenticated "$p"
    elif command -v dnf >/dev/null 2>&1; then dnf install -y "$p"
    elif command -v yum >/dev/null 2>&1; then yum install -y "$p"
    elif command -v zypper >/dev/null 2>&1; then zypper -n install "$p"
    elif command -v apk >/dev/null 2>&1; then apk add "$p"
    elif command -v pacman >/dev/null 2>&1; then yes | pacman -S --needed "$p"
    fi
    rc=$?
  done
  lock
  return $rc
}
{
  if command -v apt-get >/dev/null 2>&1; then apt-get update; pkg openssh-server openssh-client sudo nftables iptables
  elif command -v dnf >/dev/null 2>&1; then pkg openssh-server openssh-clients sudo shadow-utils procps-ng nftables iptables iptables-nft
    case "$VERSION_ID" in 10*) dnf install -y "kernel-modules-extra-$(uname -r)";; esac
  elif command -v yum >/dev/null 2>&1; then pkg openssh-server openssh-clients sudo shadow-utils procps-ng nftables iptables
  elif command -v zypper >/dev/null 2>&1; then zypper -n refresh; pkg openssh sudo shadow procps nftables iptables
  elif command -v apk >/dev/null 2>&1; then apk update; pkg bash shadow sudo openssh nftables iptables
  elif command -v pacman >/dev/null 2>&1; then pacman -Sy; pkg openssh sudo iptables-nft nftables
  fi
} > prep.log 2>&1
systemctl stop firewalld >/dev/null 2>&1

PW=Es$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Qz9
# made in ~/.ssh and copied: under SELinux ssh-keygen may write nowhere else in root's home
mkdir -p /root/.ssh && chmod 700 /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/essid && cp /root/.ssh/essid $W/id && cp /root/.ssh/essid.pub $W/id.pub && chmod 600 $W/id || say "V FAIL setup-key :: ssh-keygen"
home_of() { while IFS=: read -r u _ _ _ _ h _; do [ "$u" = "$1" ] && echo "$h"; done < /etc/passwd; }
keyfor() { h=$(home_of "$1"); mkdir -p "$h/.ssh"; cat $W/id.pub >> "$h/.ssh/authorized_keys"; chmod 700 "$h/.ssh"; chmod 600 "$h/.ssh/authorized_keys"; chown -R "$1" "$h/.ssh"; }
mkuser() {
  useradd -m -s /bin/sh "$1" >/dev/null 2>&1 || adduser -D -s /bin/sh "$1" >/dev/null 2>&1
  echo "$1:$PW" | chpasswd >/dev/null 2>&1
  keyfor "$1"
}
mkuser essu; mkuser essp; mkuser essn
# something to show in the account's history
printf 'ls -l\nuname -a\n' > "$(home_of essu)/.bash_history"; chown essu "$(home_of essu)/.bash_history"
rm -f /root/.ssh/authorized_keys; keyfor root
grep -q '^root:!' /etc/shadow && sed -i 's/^root:![^:]*:/root:*:/' /etc/shadow
mkdir -p /etc/sudoers.d
echo 'essu ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-essu; echo 'essp ALL=(ALL) ALL' > /etc/sudoers.d/90-essp; chmod 440 /etc/sudoers.d/90-ess*
# SUSE asks for root's password by default; the tests' account uses its own
# (with that, the rule that lets everybody run sudo with root's password goes too, or essn would have sudo)
if grep -qrE '^Defaults[[:space:]]+targetpw' /etc/sudoers /usr/etc/sudoers 2>/dev/null; then
  for f in /etc/sudoers /usr/etc/sudoers; do [ -f $f ] && sed -i '/^ALL[[:space:]][[:space:]]*ALL=/d' $f; done
  printf 'Defaults !targetpw\n' > /etc/sudoers.d/zz-ess-test
  chmod 440 /etc/sudoers.d/zz-ess-test
fi
# Ubuntu 24.04 starts sshd on the first connection only: without this folder `sshd -T` below says nothing
mkdir -p /run/sshd
# the usual way in for the checks: root with a key, accounts with a key or the password
reload() { systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || rc-service sshd reload 2>/dev/null; sleep 2; }
top() { # a line put first in sshd_config wins over what follows
  # openSUSE Leap 16 keeps its sshd_config in /usr/etc: a drop-in of our own there
  if [ -f /etc/ssh/sshd_config ]; then sed -i "1i $1" /etc/ssh/sshd_config
  else mkdir -p /etc/ssh/sshd_config.d && echo "$1" >> /etc/ssh/sshd_config.d/99-ess-test.conf; fi
}
# password logins on, as on a server that allows them: in the lines that say otherwise, so that the app's own setting
# can still override it (cloud images switch them off)
if ! sshd -T 2>/dev/null | grep -qix 'passwordauthentication yes'; then
  sed -i 's/^[[:space:]]*PasswordAuthentication[[:space:]].*/PasswordAuthentication yes/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
  sshd -T 2>/dev/null | grep -qix 'passwordauthentication yes' || top 'PasswordAuthentication yes'
fi
case "$(sshd -T 2>/dev/null | grep -i '^permitrootlogin')" in *" no") top 'PermitRootLogin prohibit-password' ;; esac
reload >/dev/null

HOST=127.0.0.1; PORT=22; IN=; RELOAD=
run() { # mode label
  ESS_VAR_MODE=$1 ESS_VAR_KEY=$W/id ESS_VAR_PW=$PW ESS_VAR_HOOK=$W/hook.sh ESS_VAR_FW=$2 ESS_VAR_HOST=$HOST ESS_VAR_PORT=$PORT ESS_VAR_RELOAD=$RELOAD $IN timeout 1500 ./t/ess-ssh+variant features_under_a_condition --exact --ignored --nocapture --test-threads=1 > one.log 2>&1 </dev/null; rc=$?
  # the test runner puts 'test NAME ... ' in front of the first line a test prints: without this that step would be lost
  sed 's/^test [a-z_]* \.\.\. //' one.log | grep -a -E '^(V|C) ' > last.txt
  # progress on the serial line, so that a machine that is stopped early still says how far it got
  out "ESSNOTE $1$2 rc=$rc at $(cut -d. -f1 /proc/uptime)s"; grep -a -E '^V (FAIL|REFUSED)' last.txt | while IFS= read -r line; do out "ESSNOTE $line"; done
  grep -q '^V DONE' last.txt || { say "V FAIL $1$2-run :: the test program did not finish (rc=$rc)"; grep -a -A4 'panicked' one.log | head -n 12 | sed 's/^/V INFO /' >> variant.txt; }
}

: > $W/hook.sh; chmod 755 $W/hook.sh

# ---------------- ESSCOND=speed: how long the firewall page's read takes, and on which line ----------------
if [ "$ESSCOND" = speed ]; then
  measure() { # label
    nft flush ruleset >/dev/null 2>&1
    nft add table inet filter; nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }'; nft add rule inet filter input tcp dport 22 accept
    run speed "$1"
    grep -a '^V INFO took' last.txt | while IFS= read -r line; do say "$line"; out "ESSNOTE $line"; done
    # the same script over SSH, traced: a line that took over a second is named
    # PS4 is set inside: a root bash does not take it from the environment
    { echo "PS4='+ \${EPOCHREALTIME} '; set -x"; cat status.sh; } | ssh -i $W/id -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1 'timeout 300 bash -s' > /dev/null 2> trace.txt
    awk '/^\++ [0-9]/ { t = $2 + 0; if (at && t - at > 1) printf "V INFO slow %s %.1fs :: %s\n", l, t - at, substr(prev, 1, 160); at = t; prev = $0 }' l="$1" trace.txt > slow.txt
    head -n 20 slow.txt | while IFS= read -r line; do say "$line"; out "ESSNOTE $line"; done
    say "V INFO trace $1 lines=$(grep -c . trace.txt) slow=$(grep -c . slow.txt)"
  }
  systemctl stop firewalld >/dev/null 2>&1
  command -v firewall-cmd >/dev/null 2>&1 && say "V INFO firewalld was in the image"
  measure without-firewalld
  pkg firewalld > firewalld.log 2>&1
  systemctl stop firewalld >/dev/null 2>&1
  say "V INFO firewalld $(systemctl is-active firewalld 2>&1) $(systemctl is-enabled firewalld 2>&1)"
  measure installed-never-started
  systemctl start firewalld >/dev/null 2>&1; sleep 5; systemctl stop firewalld >/dev/null 2>&1
  measure started-then-stopped
  systemctl start firewalld >/dev/null 2>&1; sleep 5
  measure running
  say "V DONE"
  send variant variant.txt
  out "ESSDONE"
  sleep 10
  poweroff
  exit 0
fi
# the app's side of the wire: another network, so that what a firewall drops is really dropped
case "$ESSCOND" in port|hard|noisy|stuck)
  command -v apk >/dev/null 2>&1 && apk add iproute2 > netns.log 2>&1
  # util-linux before 2.23 (Ubuntu 14.04) has no nsenter: the two forms used here, done by ip netns
  command -v nsenter >/dev/null 2>&1 || {
    mkdir -p /var/run/netns; ln -sf /proc/1/ns/net /var/run/netns/esshost
    printf '#!/bin/sh\ncase "$1" in -t) shift 3; exec ip netns exec esshost "$@" ;; *) shift; exec ip netns exec essout "$@" ;; esac\n' > /usr/local/bin/nsenter
    chmod 755 /usr/local/bin/nsenter; }
  { ip netns add essout && ip link add essv0 type veth peer name essv1 && ip link set essv1 netns essout && ip addr add 10.99.0.1/24 dev essv0 && ip link set essv0 up \
    && nsenter -n/var/run/netns/essout ip addr add 10.99.0.2/24 dev essv1 && nsenter -n/var/run/netns/essout ip link set essv1 up && nsenter -n/var/run/netns/essout ip link set lo up; } >> netns.log 2>&1 \
    && { HOST=10.99.0.1; IN="nsenter -n/var/run/netns/essout"; } || say "V FAIL outside-network :: $(tail -n 3 netns.log | tr '\n' ' ' | cut -c1-300)" ;;
esac
say "V INFO system :: $PRETTY_NAME | sshd: $(sshd -V 2>&1 | grep -m1 OpenSSH) | sudo: $(sudo -V 2>&1 | head -n 1) | selinux: $(command -v getenforce >/dev/null 2>&1 && getenforce || echo none)"

# ---------------- the plain system, to compare with ----------------
run read ""
grep '^C ' last.txt | sort > base.c
grep '^V FAIL' last.txt | sed 's/^V FAIL /V INFO plain-system-fail /' >> variant.txt
say "V INFO plain :: ok=$(grep -c '^V OK' last.txt) fail=$(grep -c '^V FAIL' last.txt)"
case "$ESSCOND" in port|hard|noisy|stuck)
  run files ""
  grep '^V FAIL' last.txt | sed 's/^V FAIL /V INFO plain-system-fail /' >> variant.txt
  say "V INFO plain-files :: ok=$(grep -c '^V OK' last.txt) fail=$(grep -c '^V FAIL' last.txt)" ;;
esac

# ---------------- the condition ----------------
ENVF='LANG=ko_KR.UTF-8
LC_ALL=ko_KR.UTF-8
LANGUAGE=ko_KR:ko'
case "$ESSCOND" in
  ko)
    {
      if command -v apt-get >/dev/null 2>&1; then
        pkg locales
        if [ "$ID" = ubuntu ]; then pkg language-pack-ko language-pack-ko-base; locale-gen ko_KR.UTF-8
        else sed -i 's/^#[[:space:]]*ko_KR.UTF-8/ko_KR.UTF-8/' /etc/locale.gen; locale-gen; fi
        echo 'LANG=ko_KR.UTF-8' > /etc/default/locale
      elif command -v dnf >/dev/null 2>&1; then pkg glibc-langpack-ko
      elif command -v yum >/dev/null 2>&1; then sed -i '/^override_install_langs/d' /etc/yum.conf; rm -f /etc/rpm/macros.image-language-conf; yum reinstall -y glibc-common sudo passwd coreutils shadow-utils
      elif command -v zypper >/dev/null 2>&1; then pkg glibc-locale glibc-locale-base
      elif command -v apk >/dev/null 2>&1; then pkg musl-locales
      elif command -v pacman >/dev/null 2>&1; then sed -i '/^NoExtract/d' /etc/pacman.conf; pacman -S --noconfirm glibc; sed -i 's/^#[[:space:]]*ko_KR.UTF-8/ko_KR.UTF-8/' /etc/locale.gen; locale-gen; locale -a | grep -qi '^ko_KR' || localedef -i ko_KR -f UTF-8 ko_KR.UTF-8
      fi
      echo 'LANG=ko_KR.UTF-8' > /etc/locale.conf
    } > cond.log 2>&1
    cat > $W/hook.sh <<ESS_H
#!/bin/sh
h=\$(while IFS=: read -r u _ _ _ _ d _; do [ "\$u" = "\$1" ] && echo "\$d"; done < /etc/passwd)
mkdir -p "\$h/.ssh" && printf '%s\n' '$(echo "$ENVF" | sed -n 1p)' '$(echo "$ENVF" | sed -n 2p)' '$(echo "$ENVF" | sed -n 3p)' > "\$h/.ssh/environment" && chown -R "\$1" "\$h/.ssh"
ESS_H
    top 'PermitUserEnvironment yes'
    ;;
  csh|fish)
    name=fish; [ "$ESSCOND" = csh ] && name=tcsh
    {
      pkg $name
      if ! command -v $name; then # RHEL and its relatives have it in EPEL only
        case "$ID$VERSION_ID" in
          ol7*) pkg oracle-epel-release-el7 ;;
          ol*) pkg "oracle-epel-release-el${VERSION_ID%%.*}" ;;
          amzn2) amazon-linux-extras install -y epel ;;
          centos7) printf '[ess-epel]\nname=epel archive\nbaseurl=https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/\ngpgcheck=0\nenabled=1\n' > /etc/yum.repos.d/ess-epel.repo ;;
          *) pkg epel-release || dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm" ;;
        esac
        pkg $name
      fi
    } > cond.log 2>&1
    SH=$(command -v $name)
    if [ -z "$SH" ]; then
      say "V SKIP condition :: $name is not in this distribution's repositories: $(tail -n 3 cond.log | tr '\n' ' ' | cut -c1-200)"
      say "V DONE"; send variant variant.txt; out ESSDONE; sleep 10; poweroff; exit 0
    fi
    grep -qx "$SH" /etc/shells 2>/dev/null || echo "$SH" >> /etc/shells
    printf '#!/bin/sh\nusermod -s %s "$1"\n' "$SH" > $W/hook.sh
    ;;
  port)
    PORT=2222
    {
      if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ]; then # what an administrator does before moving sshd
        command -v semanage || pkg policycoreutils-python-utils || pkg policycoreutils-python
        semanage port -a -t ssh_port_t -p tcp 2222 || semanage port -m -t ssh_port_t -p tcp 2222
      fi
      sed -i '/^[[:space:]]*Port[[:space:]]/d' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf
      top 'Port 2222'
      systemctl daemon-reload
      systemctl is-active ssh.socket && systemctl restart ssh.socket
      systemctl restart sshd || systemctl restart ssh || service ssh restart || service sshd restart || rc-service sshd restart
      sleep 3
    } > cond.log 2>&1
    printf '#!/bin/sh\nexit 0\n' > $W/hook.sh
    ;;
  hard)
    grep -q '^UMASK' /etc/login.defs 2>/dev/null && sed -i 's/^UMASK.*/UMASK 077/' /etc/login.defs || echo 'UMASK 077' >> /etc/login.defs
    mkdir -p /etc/profile.d; echo 'umask 077' > /etc/profile.d/zz-ess.sh
    for f in /etc/profile /etc/bashrc /etc/bash.bashrc; do [ -f $f ] && echo 'umask 077' >> $f; done
    [ -f /etc/pam.d/sshd ] && echo 'session optional pam_umask.so umask=077' >> /etc/pam.d/sshd
    n=0
    for o in requiretty use_pty timestamp_timeout=0; do
      n=$((n+1)); echo "Defaults $o" > /etc/sudoers.d/zz-ess-$n; chmod 440 /etc/sudoers.d/zz-ess-$n
      visudo -cf /etc/sudoers.d/zz-ess-$n > visudo.log 2>&1 || { rm -f /etc/sudoers.d/zz-ess-$n; say "V INFO sudo :: this sudo does not take $o"; }
    done
    top 'MaxSessions 1'
    for d in /tmp /var/tmp; do mount -t tmpfs -o noexec,nosuid,nodev,mode=1777 tmpfs $d; command -v restorecon >/dev/null 2>&1 && restorecon $d; done
    NOEXEC=1
    # sshd without PAM (Alpine) takes the umask from the account's own startup file
    cat > $W/hook.sh <<ESS_H
#!/bin/sh
usermod -s $(command -v bash) "\$1"
h=\$(while IFS=: read -r u _ _ _ _ d _; do [ "\$u" = "\$1" ] && echo "\$d"; done < /etc/passwd)
{ echo 'umask 077'; cat "\$h/.bashrc" 2>/dev/null; } > "\$h/.bashrc.ess"
cat "\$h/.bashrc.ess" > "\$h/.bashrc"; rm -f "\$h/.bashrc.ess"; chown "\$1" "\$h/.bashrc"
ESS_H
    ;;
  noisy)
    echo 'ESS-NOISE banner: authorized use only' > /etc/issue.net
    top 'Banner /etc/issue.net'
    echo 'echo "ESS-NOISE profile: all sessions are recorded"' >> /etc/profile
    cat > $W/hook.sh <<ESS_H
#!/bin/sh
usermod -s $(command -v bash) "\$1"
h=\$(while IFS=: read -r u _ _ _ _ d _; do [ "\$u" = "\$1" ] && echo "\$d"; done < /etc/passwd)
{ echo 'echo "ESS-NOISE bashrc: authorized use only"'; cat "\$h/.bashrc" 2>/dev/null; } > "\$h/.bashrc.ess"
cat "\$h/.bashrc.ess" > "\$h/.bashrc"; rm -f "\$h/.bashrc.ess"; chown "\$1" "\$h/.bashrc"
ESS_H
    ;;
  stuck) printf '#!/bin/sh\nexit 0\n' > $W/hook.sh ;;
  *) say "V FAIL condition :: unknown variant $ESSCOND" ;;
esac
# the history file of the shell in question, which the account screen shows
h=$(home_of essu)
case "$ESSCOND" in
  csh) printf 'ls -l\n' > "$h/.history"; chown essu "$h/.history" ;;
  fish) mkdir -p "$h/.local/share/fish"; printf -- '- cmd: ls -l\n  when: 1700000000\n' > "$h/.local/share/fish/fish_history"; chown -R essu "$h/.local" ;;
esac
for who in root essu essp essn; do $W/hook.sh $who || say "V FAIL condition-$who :: could not be applied"; done
reload >/dev/null
# what a login really gets, so that a condition that did not take is not reported as passed
probe() { $IN ssh -i $W/id -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$1@$HOST" "$2" 2>&1 </dev/null | head -n 1 | cut -c1-120; }
if [ "$ESSCOND" = ko ]; then
  seen="ls: $(probe essu 'ls /nonexistent-ess') | sudo: $(probe essp 'sudo -n true') | passwd: $(probe essu 'passwd -S essu')"
  say "V INFO condition :: LANG=$(probe essu 'printenv LANG') $seen"
  if printf '%s' "$seen" | LC_ALL=C grep -q '[^ -~]'; then say "V INFO messages :: korean"; else say "V INFO messages :: english (no Korean translation on this system)"; fi
  [ "$(probe essu 'printenv LANG')" = ko_KR.UTF-8 ] || say "V FAIL condition :: LANG did not reach the session: $(tail -n 4 cond.log | tr '\n' ' ' | cut -c1-300)"
  command -v faillock >/dev/null 2>&1 && faillock --user essp --reset
elif [ "$ESSCOND" = port ]; then
  say "V INFO condition :: $(probe essp 'echo connected') | listening: $( (ss -ltn 2>/dev/null || netstat -ltn) | grep -E ':(22|2222) ' | awk '{print $4}' | tr '\n' ' ')"
  [ "$(probe essp 'echo connected')" = connected ] || say "V FAIL condition :: no login on 2222: $(tail -n 4 cond.log | tr '\n' ' ' | cut -c1-300)"
  (ss -ltn 2>/dev/null || netstat -ltn) | grep -qE ':22 ' && say "V FAIL condition :: something still listens on 22"
elif [ "$ESSCOND" = hard ]; then
  um=$(probe essp umask); ex=$(probe essp 'cp /bin/true /tmp/ess-x && /tmp/ess-x && echo ran; rm -f /tmp/ess-x'); su=$(probe essp 'sudo -n true')
  say "V INFO condition :: umask=$um | /tmp: $ex | sudo: $su"
  # an sshd without PAM (Alpine) gives a command no other umask than its own
  case "$um" in *077) ;; *) if $(command -v sshd || echo /usr/sbin/sshd) -T 2>/dev/null | grep -qi '^usepam yes'; then say "V FAIL condition :: the umask did not take: $um"; else say "V INFO condition-umask :: $um (sshd without PAM)"; fi ;; esac
  [ "$ex" != ran ] || say "V FAIL condition :: /tmp still runs programs"
  command -v faillock >/dev/null 2>&1 && faillock --user essp --reset
elif [ "$ESSCOND" = noisy ]; then
  got=$($IN ssh -i $W/id -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "essp@$HOST" 'echo end' 2>&1 </dev/null | tr '\n' '|' | cut -c1-300)
  say "V INFO condition :: $got"
  case "$got" in *ESS-NOISE\ bashrc*) ;; *ESS-NOISE*) say "V INFO condition-bashrc :: this bash does not read .bashrc for a command" ;; *) say "V FAIL condition :: the login prints nothing" ;; esac
elif [ "$ESSCOND" = stuck ]; then :
else
  got=$(probe essp 'echo $SHELL')
  say "V INFO condition :: login shell of essp: $got"
  [ "$got" = "$SH" ] || say "V FAIL condition :: the login shell did not take: $got"
fi

# ---------------- ESSCOND=stuck: files that cannot be written, first by chattr +i, then by a full disk ----------------
if [ "$ESSCOND" = stuck ]; then
  mkuser essvar1
  i=0; : > /root/essfile; while [ $i -lt 200 ]; do echo "keep this line $i" >> /root/essfile; i=$((i+1)); done
  # what sshd and sudo already say about their files, before anything is done to them
  mkdir -p /run/sshd; { $(command -v sshd || echo /usr/sbin/sshd) -t; visudo -c; } > conf.before 2>&1
  cp conf.before /root/conf.before
  # a logger on a full disk drops old logs to make room, and a change then goes through: keep logs off that disk
  { mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\nStorage=volatile\n' > /etc/systemd/journald.conf.d/zz-ess.conf && timeout 30 systemctl restart systemd-journald
    timeout 30 systemctl stop syslog.socket rsyslog; command -v rc-service && rc-service syslog stop; } > logs.log 2>&1
  # the test's own files must not need the disk that gets filled
  mkdir -p /mnt/essw && mount -t tmpfs -o size=1g tmpfs /mnt/essw && mkdir /mnt/essw/t && cp -p t/ess-ssh+variant /mnt/essw/t/ && cp -p id id.pub hook.sh base.c variant.txt /mnt/essw/ && W=/mnt/essw && cd $W || say "V FAIL stuck-setup :: no tmpfs"
  stopfwd() { timeout 90 systemctl stop firewalld >/dev/null 2>&1 || rc-service firewalld stop >/dev/null 2>&1 || service firewalld stop >/dev/null 2>&1; }
  {
    stopfwd
    pkg firewalld
    command -v apk >/dev/null 2>&1 && { apk add -u libexpat dbus dbus-openrc firewalld-openrc; mkdir -p /run/openrc /run/dbus; touch /run/openrc/softlevel; rc-service dbus start; }
    pkg ufw || { command -v dnf >/dev/null 2>&1 && { pkg epel-release || dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm"; pkg ufw; }; }
    command -v ufw && { ufw --force reset; ufw disable; }
    stopfwd
    # what a package left filtering (no nft on Ubuntu 14.04): the app's side of the wire must get through
    nft flush ruleset; iptables -P INPUT ACCEPT; iptables -F
  } > fwpkg.log 2>&1
  out "ESSNOTE stuck packages done at $(cut -d. -f1 /proc/uptime)s"
  FROZEN="/etc/ssh /usr/etc/ssh /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /root/essfile $(home_of essvar1)/.ssh /etc/ufw /etc/default/ufw /etc/firewalld /etc/nftables.conf /etc/nftables /etc/sysconfig /etc/iptables"
  ROOTDEV=$(df -P / | awk 'NR==2{print $1}')
  hold() { # phase
    if [ $1 = immutable ]; then
      for f in $FROZEN; do [ -e $f ] && chattr -R +i $f >> chattr.log 2>&1; done
      (: >> /etc/passwd) 2>/dev/null && say "V FAIL $1-setup :: /etc/passwd can still be written: $(tail -n 2 chattr.log | tr '\n' ' ')"
    else
      tune2fs -m 0 $ROOTDEV >/dev/null 2>&1
      # btrfs takes forever over writes on a full disk (Fedora): take its space without writing first, in ever smaller files
      if [ "$(stat -f -c %T / 2>/dev/null)" = btrfs ]; then
        for size in 1G 256M 64M 16M 4M 1M 128K; do
          k=0; while [ $k -lt 40 ] && timeout 30 fallocate -l $size /ess-fill.$size.$k 2>/dev/null; do k=$((k+1)); done
          rm -f /ess-fill.$size.$k
        done
        out "ESSNOTE space taken at $(cut -d. -f1 /proc/uptime)s"
      fi
      # every fill has its time limit
      timeout 300 dd if=/dev/zero of=/ess-fill bs=1M >/dev/null 2>&1; out "ESSNOTE filled with 1M at $(cut -d. -f1 /proc/uptime)s"
      timeout 60 dd if=/dev/zero of=/ess-fill2 bs=4k >/dev/null 2>&1; timeout 60 dd if=/dev/zero of=/ess-fill3 bs=1k >/dev/null 2>&1; timeout 60 sync
      out "ESSNOTE filled with small writes at $(cut -d. -f1 /proc/uptime)s"
      # XFS still has room after the first pass: fill until a write really comes up short
      n=0
      while :; do
        head -c 100000 /dev/zero > /etc/ess-probe 2>/dev/null; got=$(wc -c < /etc/ess-probe 2>/dev/null)
        [ "${got:-0}" -lt 100000 ] && break
        n=$((n+1)); [ $n -le 20 ] || { say "V FAIL $1-setup :: the disk did not fill"; break; }
        out "ESSNOTE filling, pass $n at $(cut -d. -f1 /proc/uptime)s"
        # XFS gives back what it had set aside for a file once that file is closed: keep filling with small writes
        rm -f /etc/ess-probe; timeout 60 sync; sleep 2; timeout 30 dd if=/dev/zero of=/ess-fill.$n bs=1k >/dev/null 2>&1; timeout 60 sync
      done
      out "ESSNOTE disk held after $n more passes at $(cut -d. -f1 /proc/uptime)s"
    fi
  }
  release() {
    if [ $1 = immutable ]; then for f in $FROZEN; do [ -e $f ] && chattr -R -i $f >> chattr.log 2>&1; done
    else rm -f /ess-fill /ess-fill2 /ess-fill3 /ess-fill.* /etc/ess-probe; timeout 60 sync; out "ESSNOTE disk released at $(cut -d. -f1 /proc/uptime)s"; fi
  }
  # firewalld loads its rules for a while after it says it runs: what is compared must have come to rest
  settle() {
    was=; same=0; n=0
    while [ $same -lt 2 ] && [ $n -lt 24 ]; do
      now=$(nft list ruleset 2>/dev/null | sed 's/counter packets [0-9]* bytes [0-9]*//' | md5sum); if [ "$now" = "$was" ]; then same=$((same+1)); else same=0; fi
      was=$now; n=$((n+1)); sleep 5
    done
  }
  one() { # phase mode firewall
    run $2 $3
    grep '^V ' last.txt | grep -v '^V DONE' | sed "s/^V \([A-Z]*\) /V \1 $1:/" >> variant.txt
    grep -q '^V DONE' last.txt || say "V FAIL $1:$2$3-run :: the test program did not finish"
  }
  for phase in immutable full; do
    id essvar1 >/dev/null 2>&1 || mkuser essvar1
    usermod -U essvar1 >/dev/null 2>&1
    hold $phase
    # DIAG (temporary): what a report hangs in on a full disk
    ( while :; do sleep 40; ps -eo etimes=,ppid=,pid=,stat=,wchan:24=,args= 2>/dev/null | awk '$1 > 30 && $1 < 900' | grep -v -e '\[' -e ' sleep ' -e variant -e run-vm | grep -e rpm -e yum -e 'sh ' -e find -e systemctl -e journalctl -e sshd: -e sudo | tail -n 7 | while read -r l; do out "ESSNOTE ps $l"; done; done ) &
    watch=$!
    one $phase read ""
    kill $watch 2>/dev/null
    # DIAG (temporary): why the report stopped at the package section on CentOS 7 with a full disk
    if [ $phase = full ] && command -v yum >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1; then
      for c in repolist check-update "updateinfo list security"; do t0=$(date +%s); timeout 20 yum -q -C $c >diag.out 2>&1; rc=$?; say "V INFO diag-yum :: $c rc=$rc $(( $(date +%s) - t0 ))s $(tail -n 2 diag.out | tr '\n' ' ' | cut -c1-200)"; done
      t0=$(date +%s); timeout 20 rpm -q yum-cron >diag.out 2>&1; say "V INFO diag-rpm :: rc=$? $(( $(date +%s) - t0 ))s $(tail -n 2 diag.out | tr '\n' ' ' | cut -c1-200)"
      say "V INFO diag-ps :: $(ps -eo pid,etimes,stat,args | grep -i -e '[y]um' -e '[r]pm' | head -5 | tr '\n' ';' | cut -c1-300)"
    fi
    grep '^C ' last.txt | sort > var.c
    say "V INFO $phase-compare :: plain=$(grep -c . base.c) with=$(grep -c . var.c) lines"
    diff base.c var.c | grep '^[<>]' | head -n 20 | sed 's/^/V DIFF /' >> variant.txt
    one $phase stuck ""
    release $phase
    for b in firewalld nft ipt ufw; do
      {
        case $b in
          firewalld) command -v firewall-cmd || continue; timeout 90 systemctl start firewalld || rc-service firewalld start; sleep 5 ;;
          nft) command -v nft || continue; nft flush ruleset; nft add table inet filter; nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }'; nft add rule inet filter input tcp dport 22 accept ;;
          ipt) command -v iptables || continue; nft flush ruleset; iptables -F; iptables -A INPUT -p tcp --dport 22 -j ACCEPT ;;
          ufw) command -v ufw || continue; ufw --force reset; ufw disable ;;
        esac
      } >> fwpkg.log 2>&1
      settle
      hold $phase
      settle
      one $phase stuck $b
      release $phase
      { [ $b != firewalld ] || stopfwd; [ $b != ufw ] || { ufw disable; ufw --force reset; }; iptables -F; nft flush ruleset; } >> fwpkg.log 2>&1
    done
  done
  # after all of it, what sshd and sudo read is still whole
  S=$(command -v sshd || echo /usr/sbin/sshd); mkdir -p /run/sshd
  if $S -t > conf.log 2>&1 && visudo -c >> conf.log 2>&1; then say "V OK stuck-config-valid :: sshd -t, visudo -c"
  else
    new=$(grep -v 'parsed OK$' conf.log | grep -vxF -f /root/conf.before)
    if [ -z "$new" ]; then say "V OK stuck-config-valid :: as before the test: $(grep -v 'parsed OK$' conf.log | tail -n 2 | tr '\n' ' ' | cut -c1-200)"
    else say "V FAIL stuck-config-valid :: $(echo "$new" | tail -n 4 | tr '\n' ' ' | cut -c1-300)"; fi
  fi
  say "V DONE"
  send variant variant.txt
  out "ESSDONE"
  sleep 10
  poweroff
  exit 0
fi
run read ""
grep '^C ' last.txt | sort > var.c
grep '^V ' last.txt | grep -v '^V DONE' >> variant.txt
say "V INFO compare :: plain=$(grep -c . base.c) with=$(grep -c . var.c) lines"
diff base.c var.c | grep '^[<>]' | head -n 60 | sed 's/^/V DIFF /' >> variant.txt

case "$ESSCOND" in port|hard|noisy)
  run files ""
  grep '^V ' last.txt | grep -v '^V DONE' >> variant.txt
  command -v faillock >/dev/null 2>&1 && faillock --user essp --reset
  RELOAD="nsenter -t 1 -n" ;;
esac

# ---------------- changes: accounts and SSH settings ----------------
run change ""
grep '^V ' last.txt | grep -v '^V DONE' >> variant.txt

# ---------------- changes: each firewall that can be had here, one at a time ----------------
# what the packet filter and ufw hold, to show that a change the app took back left nothing behind
rules() { { iptables -S 2>/dev/null; ip6tables -S 2>/dev/null; command -v ufw >/dev/null 2>&1 && { ufw status 2>/dev/null | head -n 1; ufw show added 2>/dev/null; }; } | sort; }
fw() {
  # what reads the saved rules again (the reload check of port, hard and noisy)
  if [ -n "$RELOAD" ]; then case "$1" in ufw) RELOAD="nsenter -t 1 -n ufw reload" ;; firewalld*) RELOAD="nsenter -t 1 -n firewall-cmd --reload" ;; *) RELOAD=" " ;; esac; fi
  rules > rules.before; run fw $1; grep '^V ' last.txt | grep -v '^V DONE' >> variant.txt
  if grep -q "^V REFUSED fw-$1-enable" last.txt; then
    rules > rules.after
    if cmp -s rules.before rules.after; then say "V OK fw-$1-rules-untouched :: the same lines before and after"
    else say "V INFO fw-$1-left :: $(diff rules.before rules.after | grep '^[<>]' | head -n 12 | tr '\n' ' ' | cut -c1-600)"; fi
  fi
  # a switch-off that was refused: still running, and still starting at boot
  if [ $1 = firewalld ] && grep -q "^V REFUSED fw-$1-disable" last.txt && ! grep -q "^V REFUSED fw-$1-enable" last.txt; then
    s="$(systemctl is-active firewalld 2>&1) $(systemctl is-enabled firewalld 2>&1 | tail -n 1)"
    if [ "$s" = "active enabled" ]; then say "V OK fw-$1-still-on :: $s"; else say "V FAIL fw-$1-still-on :: after the refused switch-off: $s"; fi
  fi
}
# without systemd (Alpine, Ubuntu 14.04) it has to be stopped its own way, or the tests after it would still find it running
stop_firewalld() { timeout 90 systemctl stop firewalld >/dev/null 2>&1 || rc-service firewalld stop >/dev/null 2>&1 || service firewalld stop >/dev/null 2>&1; }
stop_firewalld
pkg firewalld > firewalld.log 2>&1
out "ESSNOTE firewalld package step done at $(cut -d. -f1 /proc/uptime)s"
if command -v firewall-cmd >/dev/null 2>&1; then
  if command -v apk >/dev/null 2>&1; then # firewalld talks over D-Bus: Alpine neither has the service scripts nor starts it
    apk add -u libexpat dbus dbus-openrc firewalld-openrc > dbus.log 2>&1 # -u: the image's libexpat is older than the new dbus needs
    mkdir -p /run/openrc /run/dbus; [ -e /run/openrc/softlevel ] || touch /run/openrc/softlevel
    rc-service dbus start >> dbus.log 2>&1
    [ -S /run/dbus/system_bus_socket ] || { dbus-uuidgen --ensure; dbus-daemon --system --fork; } >> dbus.log 2>&1
    rc-service firewalld start >> dbus.log 2>&1
    out "ESSNOTE alpine dbus and firewalld: $(tail -n 8 dbus.log | tr '\n' ';' | cut -c1-500)"
  fi
  # a server reached on another port has it open in the firewall its administrator runs
  # (Debian and Ubuntu start it as soon as it is installed: what is written offline is read when it starts again)
  [ $PORT = 22 ] || { stop_firewalld; firewall-offline-cmd --add-port=$PORT/tcp > offline.log 2>&1; }
  timeout 90 systemctl start firewalld >/dev/null 2>&1 || rc-service firewalld start >/dev/null 2>&1 || service firewalld start >/dev/null 2>&1; sleep 5
  # asked over SSH, the way the app reaches it: under SELinux on RHEL 7 and 8 the answer never gets back to cloud-init
  fwstate() { timeout 90 $IN ssh -i $W/id -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$HOST 'firewall-cmd --state' > fwstate.log 2>&1 </dev/null; }
  fwstate; rc=$?
  out "ESSNOTE firewall-cmd --state over ssh rc=$rc $(head -c 200 fwstate.log) at $(cut -d. -f1 /proc/uptime)s"
  if [ $rc = 0 ]; then
    fw firewalld
    if [ $PORT != 22 ]; then
      # and one that is off and knows nothing of that port: switching it on has to open it
      stop_firewalld; firewall-offline-cmd --remove-port=$PORT/tcp >> offline.log 2>&1
      fw firewalld-off
    fi
  else
    f=$(pgrep -f 'sbin/firewalld' | head -n 1)
    out "ESSNOTE firewalld pid=$f wchan=$(cat /proc/$f/wchan 2>/dev/null) children=$(ps --ppid ${f:-1} -o args= 2>/dev/null | head -n 4 | tr '\n' ';')"
    journalctl -u firewalld --no-pager 2>/dev/null | tail -n 8 | cut -c1-200 | while IFS= read -r line; do out "ESSNOTE $line"; done
    say "V SKIP fw-firewalld-read :: firewalld does not start on this system (firewall-cmd --state rc=$rc: $(head -c 160 fwstate.log))"; fi
  stop_firewalld
else say "V SKIP fw-firewalld-read :: firewalld is not in this distribution"; fi
nft flush ruleset >/dev/null 2>&1
if command -v nft >/dev/null 2>&1; then
  { nft flush ruleset; nft add table inet filter; nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }'; nft add rule inet filter input tcp dport $PORT accept; } > nft.log 2>&1
  fw nft
  nft flush ruleset >/dev/null 2>&1
else say "V SKIP fw-nft-read :: nft is not in this distribution"; fi
if command -v iptables >/dev/null 2>&1; then
  iptables -F >/dev/null 2>&1; iptables -A INPUT -p tcp --dport $PORT -j ACCEPT >/dev/null 2>&1
  fw ipt
  iptables -F >/dev/null 2>&1; nft flush ruleset >/dev/null 2>&1
else say "V SKIP fw-ipt-read :: iptables is not in this distribution"; fi
{
  if command -v dnf >/dev/null 2>&1; then pkg ufw || { pkg epel-release || dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm"; pkg ufw; }
  else pkg ufw; fi
} > ufw.log 2>&1
if command -v ufw >/dev/null 2>&1; then
  ufw --force reset >/dev/null 2>&1; ufw disable >/dev/null 2>&1
  fw ufw
  ufw disable >/dev/null 2>&1; ufw --force reset >/dev/null 2>&1; nft flush ruleset >/dev/null 2>&1
  { apt-get remove -y ufw || dnf remove -y ufw || zypper -n remove ufw || apk del ufw || pacman -R --noconfirm ufw; } >> ufw.log 2>&1
else say "V SKIP fw-ufw-read :: ufw is not in this distribution"; fi
say "V DONE"
send variant variant.txt
out "ESSDONE"
sleep 10
poweroff
