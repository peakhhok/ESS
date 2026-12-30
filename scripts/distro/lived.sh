#!/bin/sh
# The security report on a server that is in use: containers, a web server, a database, ban and monitoring agents, a
# backup job. Prints every warning with its evidence next to what the machine itself says, to tell false alarms apart.
# cloud-init user data on a throw-away virtual machine like guest.sh (run-vm.sh puts the ESSCOND= line in).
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
fetch() { curl -sf -m 300 -o "$1" http://$B:8000/"$1"; }
. /etc/os-release 2>/dev/null
out "ESSSTART $PRETTY_NAME ($ESSCOND)"
W=/root/essc; mkdir -p $W; cd $W
i=0
while [ $i -lt 150 ]; do fetch pack.tgz && break; rm -f pack.tgz; i=$((i+1)); sleep 10; done
[ -s pack.tgz ] || { out "ESSFAIL no binaries"; sleep 300; poweroff; exit 1; }
command -v tar >/dev/null 2>&1 || dnf install -y tar gzip > tar.log 2>&1
tar xzf pack.tgz
: > variant.txt
say() { echo "$*" >> variant.txt; }
step() { out "ESSNOTE $1"; say "V SETUP $1 rc=$2"; }

case "$ID" in
  ubuntu|debian)
    apt-get update > prep.log 2>&1
    for p in openssh-server sudo curl nginx fail2ban prometheus-node-exporter podman uidmap slirp4netns dbus-user-session rsync cron docker.io; do
      timeout 400 apt-get install -y $p >> prep.log 2>&1; step "install-$p" $?
    done
    [ "$ID" = debian ] && { timeout 400 apt-get install -y postgresql >> prep.log 2>&1; step install-postgresql $?; DB=postgresql; }
    [ "$ID" = ubuntu ] && { timeout 400 apt-get install -y mariadb-server >> prep.log 2>&1; step install-mariadb $?; DB=mariadb; } ;;
  *)
    dnf install -y epel-release dnf-plugins-core > prep.log 2>&1
    dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo >> prep.log 2>&1
    for p in openssh-server sudo curl nginx mariadb-server fail2ban golang-github-prometheus-node-exporter podman slirp4netns cronie rsync docker-ce docker-ce-cli containerd.io; do
      timeout 400 dnf install -y $p >> prep.log 2>&1; step "install-$p" $?
    done
    DB=mariadb
    # no package for it here: the released binary with a unit of its own, as administrators install it
    if ! command -v node_exporter >/dev/null 2>&1; then
      NE=node_exporter-1.8.2.linux-amd64; REL=https://github.com/prometheus/node_exporter/releases/download/v1.8.2
      { curl -sfL -m 200 -O $REL/$NE.tar.gz && curl -sfL -m 60 -O $REL/sha256sums.txt && grep " $NE.tar.gz\$" sha256sums.txt | sha256sum -c - &&
        tar xzf $NE.tar.gz && install -m 755 $NE/node_exporter /usr/local/bin/node_exporter && useradd -r -M -s /sbin/nologin node_exporter &&
        printf '[Service]\nUser=node_exporter\nExecStart=/usr/local/bin/node_exporter\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/node_exporter.service &&
        restorecon /usr/local/bin/node_exporter && systemctl daemon-reload; } >> prep.log 2>&1; step node_exporter-binary $?
    fi ;;
esac
for s in nginx $DB fail2ban prometheus-node-exporter node_exporter docker cron crond; do
  systemctl cat $s >/dev/null 2>&1 && { systemctl enable $s >/dev/null 2>&1; timeout 120 systemctl restart $s >/dev/null 2>&1; step "start-$s" $?; }
done
# a container that keeps running, with a published port
timeout 400 docker run -d --restart=always --name web -p 8080:80 nginx:alpine > docker.log 2>&1; step docker-run $?
# Kubernetes on one of them
if [ "$ID" = ubuntu ]; then
  curl -sfL -m 120 https://get.k3s.io -o k3s.sh && INSTALL_K3S_EXEC="server --disable traefik" timeout 600 sh k3s.sh > k3s.log 2>&1; step k3s $?
  sleep 60
fi
# rootless Podman of an ordinary account, running
useradd -m -s /bin/bash appuser; loginctl enable-linger appuser; sleep 3
U=$(id -u appuser)
( cd /tmp && timeout 400 runuser -u appuser -- env XDG_RUNTIME_DIR=/run/user/$U HOME=/home/appuser podman run -d --name job docker.io/library/alpine:3.20 sleep 100000 ) > podman.log 2>&1; step rootless-podman $?
# a nightly backup, as administrators write them
mkdir -p /var/backups/app
printf '#!/bin/sh\numask 077\ntar czf /var/backups/app/etc-$(date +%%F).tgz /etc 2>/dev/null\n' > /usr/local/bin/backup.sh; chmod 750 /usr/local/bin/backup.sh
echo '15 3 * * * root /usr/local/bin/backup.sh' > /etc/cron.d/app-backup; /usr/local/bin/backup.sh

# things moved to another disk and linked back, all of them closed properly: none of this may be reported
mkdir -p /data; useradd -M -d /home/moved -s /bin/bash moved; mkdir /data/moved; chown moved: /data/moved; chmod 700 /data/moved; ln -s /data/moved /home/moved
mv /etc/services /data/services; ln -s /data/services /etc/services
[ -x "$(command -v restorecon)" ] && restorecon /etc/services /data/services 2>/dev/null

PW=Es$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Qz9
./bin/report_dump prepare $W/key.json > pub.line || say "V FAIL setup-key"
mkdir -p /root/.ssh; chmod 700 /root/.ssh; cat pub.line >> /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
useradd -m -s /bin/bash essp; echo "essp:$PW" | chpasswd; mkdir -p /home/essp/.ssh; cp pub.line /home/essp/.ssh/authorized_keys; chmod 700 /home/essp/.ssh; chmod 600 /home/essp/.ssh/authorized_keys; chown -R essp: /home/essp/.ssh
echo 'essp ALL=(ALL) ALL' > /etc/sudoers.d/90-essp; chmod 440 /etc/sudoers.d/90-essp
case "$(sshd -T 2>/dev/null | grep -i '^permitrootlogin')" in *" no") sed -i '1i PermitRootLogin prohibit-password' /etc/ssh/sshd_config; systemctl reload sshd || systemctl reload ssh ;; esac
sleep 20
out "ESSNOTE report"
ESS_DUMP_ALL=1 timeout 420 ./bin/report_dump run $W/key.json essp 22 $PW > report.txt 2>&1; say "V SETUP report rc=$?"
grep -q '^## ' report.txt || say "V FAIL report :: $(head -n 5 report.txt | tr '\n' ' ' | cut -c1-300)"
twice=$(grep -E '^(B|W) ' report.txt | sed 's/ :: .*//' | sort | uniq -d | tr '\n' ';' | cut -c1-200)
if [ -z "$twice" ]; then say "V PASS no warning is listed twice"; else say "V FAIL listed twice :: $twice"; fi
send report report.txt

# ---- real problems of the kinds that were false alarms: they must still be found ----
mv report.txt report.first
if [ "$DB" = mariadb ]; then
  mysql -e 'create database esstest; create table esstest.t(a int)'; step plant-table $?
  chmod 755 /var/lib/mysql/esstest; chmod 644 /var/lib/mysql/esstest/*
fi
chmod 777 /data/moved; chmod 666 /data/services
ESS_DUMP_ALL=1 timeout 420 ./bin/report_dump run $W/key.json essp 22 $PW > planted.txt 2>&1
want() { grep -qE "$2" planted.txt && say "V PASS planted $1" || say "V FAIL planted $1 is not reported"; }
want linked-home '^[WB] .*홈'
want linked-file '^[WB] U-22'
[ "$DB" = mariadb ] && want database-file '^[WB] .*데이터 폴더를 다른 사용자도'
wrong=$(sed -n '/^[WB] /,/^[GI] /{/^[GI] /!p;}' report.first | grep -E '^[WB] U-22|^[WB] .*데이터 폴더를|/data/|/home/moved|[^a-z]moved([^a-z]|$)' | head -n 3 | tr '\n' ' ' | cut -c1-300)
[ -z "$wrong" ] && say "V PASS closed linked things are not reported" || say "V FAIL closed linked things reported: $wrong"
send planted planted.txt
chmod 700 /data/moved; chmod 644 /data/services

# ---- what the machine itself says, gathered without ESS ----
t() { echo "### $1"; shift; timeout 120 sh -c "$*" 2>&1 | head -n "${N:-60}"; }
{
  t listening 'ss -lntup'
  t sshd 'sshd -T 2>/dev/null | grep -iE "^(permitrootlogin|passwordauthentication|permitemptypasswords|maxauthtries|clientalive|x11forwarding|usepam|banner|allowusers|allowgroups|ciphers|macs|kexalgorithms|logingracetime|loglevel|port|kbdinteractive)"'
  t firewall 'nft list ruleset 2>/dev/null | head -n 80; ufw status 2>/dev/null; firewall-cmd --list-all 2>/dev/null; iptables -S 2>/dev/null | head -n 40'
  t accounts 'grep -vE "(nologin|false)$" /etc/passwd; echo --; grep -E "^(sudo|wheel|docker|adm|root):" /etc/group; echo --; cat /etc/passwd | cut -d: -f1,3 | sort -t: -k2 -n | tail -n 30'
  t shadow 'sed -E "s/^([^:]*:)([^:]{4})[^:]+:/\1\2…:/" /etc/shadow'
  t sudoers 'grep -rvE "^\s*(#|$)" /etc/sudoers /etc/sudoers.d'
  t suid 'find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -not -path "/var/lib/docker/*" -not -path "/var/lib/rancher/*" -not -path "/var/lib/containerd/*" -not -path "/home/*/.local/share/*" -exec stat -c "%a %U %G %n" {} \;'
  t world_writable 'find / -xdev -type f -perm -0002 -not -path "/var/lib/docker/*" -not -path "/var/lib/rancher/*" -not -path "/var/lib/containerd/*" -not -path "/home/*/.local/share/*" 2>/dev/null'
  t orphans 'find / -xdev \( -nouser -o -nogroup \) -not -path "/proc/*" 2>/dev/null'
  t hidden 'find /tmp /var/tmp /dev/shm -maxdepth 4 -name ".*"; find / -xdev \( -name "..." -o -name ".. *" -o -name ". *" \) 2>/dev/null'
  t devfiles 'find /dev -xdev -type f'
  t varlog 'find /var/log -xdev -type f \( ! -user root -o -perm -0022 -o -perm -0111 \) -exec stat -c "%a %U %G %n" {} \;'
  t updates 'if command -v apt-get >/dev/null; then apt-get -s upgrade | grep "^Inst" ; else dnf -q check-update; dnf -q updateinfo list security; fi'
  t login_defs 'grep -E "^(PASS_|UMASK|ENCRYPT)" /etc/login.defs; grep -rhE "pam_(faillock|pwquality|unix|tally|wheel)" /etc/pam.d'
  t umask_profile 'grep -rhE "^\s*(umask|TMOUT)" /etc/profile /etc/profile.d /etc/bashrc /etc/bash.bashrc 2>/dev/null'
  t services 'systemctl list-units --type=service --state=running --no-legend --plain | cut -d" " -f1'
  t timers 'systemctl list-timers --all --no-legend; ls -l /etc/cron.d; crontab -l -u root'
  t docker 'docker ps; ls -ld /var/lib/docker; ls -l /var/run/docker.sock'
  t k3s 'command -v k3s && k3s kubectl get pods -A; ls -l /etc/rancher/k3s/'
  t db 'ss -lntp | grep -E "3306|5432"; command -v psql; command -v mysql'
  t logging 'systemctl is-active rsyslog auditd systemd-journald; ls -ld /var/log/journal; timedatectl show -p NTPSynchronized; systemctl is-active chronyd systemd-timesyncd'
  t datadir 'ls -ld /var/lib/mysql; ls -l /var/lib/mysql; find /var/lib/mysql /var/lib/mariadb /var/lib/pgsql /var/lib/postgresql -maxdepth 3 -type f -perm -004 2>/dev/null'
  t secupd 'command -v dnf || exit 0; echo upgradable $(dnf -q check-update | grep -c "^[^ ]*\.[^ ]* "); echo advisory-lines $(dnf -q updateinfo list security | grep -c .); echo packages $(dnf -q updateinfo list security | sed "s/.* //;s/-[^-]*-[^-]*$//" | sort -u | grep -c .)'
  t perms 'stat -c "%a %U %G %n" /etc/passwd /etc/shadow /etc/group /etc/hosts /etc/services /etc/ssh/sshd_config /etc/crontab /etc/cron.d /etc/cron.d/* /etc/rsyslog.conf /etc/at.deny /etc/cron.deny /usr/bin/crontab /usr/bin/at /etc/profile /root /home/*'
} > truth.txt 2>&1
send truth truth.txt
say "V DONE"
send variant variant.txt
out "ESSDONE"
sleep 10
poweroff
