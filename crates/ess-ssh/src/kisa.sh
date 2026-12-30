# KISA 2026 상세가이드, Unix 서버 U-01 ~ U-67. Read only: nothing on the server is changed.
# Each item runs in its own subshell, so one that fails leaves the others alone. Its output is
#   @U-nn        start of the item
#   $ command    what a person would run to see the same thing
#   |text        what the server answered (evidence)
#   =key value   a fact for the judgement
# and `=ok 1` is printed only when the item ran to its end.
# Plain sh (dash, bash, busybox ash), no awk: a minimal image may not have it.
LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
have() { command -v "$1" >/dev/null 2>&1; }
# -k: a hung package manager may ignore the first signal and would keep its database locked for everything after it
if timeout -k 10 1 true >/dev/null 2>&1; then T="timeout -k 10 20"; TF="timeout -k 10 90"; elif timeout 1 true >/dev/null 2>&1; then T="timeout 20"; TF="timeout 90"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t 20"; TF="timeout -t 90"; else T=; TF=; fi
TAB=$(printf '\t')

cmd() { printf '$ %s\n' "$1"; }
line() { printf '|%s\n' "$*"; }
ev() { head -n "${1:-20}" | cut -c1-300 | sed 's/^/|/'; }
fact() { printf '=%s\n' "$*"; }

# --- shared readings ---
PROCS=" $(cat /proc/[0-9]*/comm 2>/dev/null | sort -u | tr '\n' ' ') "
running() { for _x in "$@"; do case "$PROCS" in *" $_x "*) echo "$_x" ;; esac; done; }

# listening sockets from /proc, so that neither ss nor netstat is needed: "tcp/22 " for any address, loopback left out
listen_list() {
  for _f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
    [ -r "$_f" ] || continue
    case "$_f" in */tcp*) _proto=tcp; _want=0A ;; *) _proto=udp; _want=07 ;; esac
    while read -r _sl _loc _rem _st _rest; do
      [ "$_st" = "$_want" ] || continue
      case "${_loc%:*}" in ??????7F|0000000000000000FFFF0000??????7F|00000000000000000000000001000000) continue ;; esac
      echo "$_proto/$((0x${_loc##*:}))"
    done <"$_f"
  done | sort -u | tr '\n' ' '
}
PORTS=" $(listen_list) "
port_open() { case "$PORTS" in *" $1/$2 "*) return 0 ;; esac; return 1; }
open_of() { for _p in "$@"; do case "$PORTS" in *" $_p "*) echo "$_p" ;; esac; done; }

# services an inetd / xinetd would start (only counted while one of them runs)
inetd_on() {
  [ -n "$(running inetd xinetd openbsd-inetd inetutils-inet)" ] || return 0
  for _n in "$@"; do
    grep -E "^[[:space:]]*$_n[[:space:]]" /etc/inetd.conf 2>/dev/null | sed 's/^/\/etc\/inetd.conf: /'
    for _f in /etc/xinetd.d/*; do
      [ -f "$_f" ] || continue
      grep -qE "^[[:space:]]*service[[:space:]]+$_n([[:space:]{]|$)" "$_f" 2>/dev/null || continue
      grep -qE '^[[:space:]]*disable[[:space:]]*=[[:space:]]*yes' "$_f" 2>/dev/null || echo "$_f: service $_n (disable = yes 가 아님)"
    done
  done
}

# name:uid:gid:home:shell
users() { while IFS=: read -r _n _p _u _g _c _h _s; do case "$_u" in ''|*[!0-9]*) continue ;; esac; echo "$_n:$_u:$_g:$_h:$_s"; done </etc/passwd 2>/dev/null; }
loginshell() { case "$1" in ''|*/sh|*/bash|*/zsh|*/ksh|*/csh|*/tcsh|*/fish|*/dash|*/ash|*/rbash|*/mksh) return 0 ;; esac; return 1; }
# accounts a person can log in with (any uid)
login_users() { users | while IFS=: read -r _n _u _g _h _s; do loginshell "$_s" && echo "$_n:$_u:$_g:$_h:$_s"; done; }

# mode owner group path (following links)
st() { stat -L -c '%a %U %G %n' "$1" 2>/dev/null; }
# facts and evidence for files that exist: perms <key> <file>...
perms() {
  _k=$1; shift
  for _f in "$@"; do
    [ -e "$_f" ] || continue
    _s=$(st "$_f") || continue
    fact "$_k $_s"; line "$_s"
  done
}

# where a PAM service is configured (vendor directories are used while /etc has no file of its own)
pamf() { for _d in /etc/pam.d /usr/etc/pam.d /usr/lib/pam.d; do [ -f "$_d/$1" ] && { echo "$_d/$1"; return; }; done; }
pam_lines() { # pam_lines <regex> <service>...
  _re=$1; shift
  for _s in "$@"; do _f=$(pamf "$_s"); [ -n "$_f" ] && grep -E "$_re" "$_f" 2>/dev/null | sed "s|^|$_f: |"; done
}
secconf() { for _d in /etc/security /usr/etc/security; do [ -f "$_d/$1" ] && { echo "$_d/$1"; return; }; done; }
logindef() { _f=/etc/login.defs; [ -f "$_f" ] || _f=/usr/etc/login.defs; grep -E "^[[:space:]]*$1[[:space:]]" "$_f" 2>/dev/null | tail -n 1 | { read -r _k _v _r; echo "$_v"; }; }

# the real disks (not /proc, not a container's layers); the root when there is no such thing (a container)
MOUNTS=$(while read -r _d _m _t _r; do case "$_t" in (ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|jfs|reiserfs) echo "$_m" ;; esac; done </proc/mounts 2>/dev/null | sort -u)
[ -n "$MOUNTS" ] || MOUNTS=/
# search the disks: hunt <max lines> <find expression>...   ("=partial 1" when it did not finish)
hunt() {
  _max=$1; shift
  # without find, "nothing found" would be a lie
  have find || { echo "=partial 1"; return; }
  for _m in $MOUNTS; do
    $TF find "$_m" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containers -o -path /var/lib/containerd -o -path /var/lib/lxd -o -path /var/lib/lxc -o -path /var/snap/lxd -o -path '*/overlay2/*/diff' -o -path '*/containers/storage/overlay/*/diff' -o -path '*/containers/storage/vfs/dir' -o -path '*/docker/vfs/dir' -o -path '*/io.containerd.snapshotter.v1.overlayfs/snapshots' \) -prune -o "$@" 2>/dev/null
    case $? in 124|137|143) echo "=partial 1" ;; esac
  done | head -n "$_max"
}
# cut a long result short without losing what decides the answer: decisive_first <max> <result> <pattern> [-v]
# ("=partial" marks first, then the lines that match the pattern - or, with -v, that do not - and then the others)
decisive_first() {
  _not=; _yes=-v
  [ "${4:-}" = -v ] && { _not=-v; _yes=; }
  printf '%s\n' "$2" | grep '^='
  { printf '%s\n' "$2" | grep -v '^=' | grep -E $_not -e "$3"; printf '%s\n' "$2" | grep -v '^=' | grep -E $_yes -e "$3"; } | head -n "$1"
}

# --- 1. 계정 관리 ---
u01() {
  cmd 'sudo sshd -T | grep -i permitrootlogin'
  if [ -n "$(running sshd sshd-session dropbear)" ] || port_open tcp 22; then fact ssh 1; fi
  [ -n "$(running dropbear)" ] && fact dropbear 1
  _s=$(command -v sshd); [ -n "$_s" ] || _s=/usr/sbin/sshd
  if [ -x "$_s" ]; then
    _v=$($T "$_s" -T 2>/dev/null | grep -i '^permitrootlogin ')
    [ -n "$_v" ] && { line "$_v"; fact "permitrootlogin ${_v#* }"; }
  fi
  if [ -n "$(running telnetd in.telnetd)" ] || port_open tcp 23; then
    fact telnet 1; line 'telnet 서비스가 켜져 있습니다'
    if [ -n "$(pam_lines '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]].*pam_securetty' login)" ] && ! grep -qE '^[[:space:]]*pts/' /etc/securetty 2>/dev/null; then fact 'telnetroot blocked'; else fact 'telnetroot open'; fi
  fi
}
u02() {
  cmd 'grep -E "^PASS_(MAX|MIN)_DAYS" /etc/login.defs; cat /etc/security/pwquality.conf; grep -E "pam_(pwquality|cracklib|pwhistory|unix)" /etc/pam.d/*'
  _a=$(logindef PASS_MAX_DAYS); _b=$(logindef PASS_MIN_DAYS)
  fact "maxdays $_a"; fact "mindays $_b"; line "PASS_MAX_DAYS $_a"; line "PASS_MIN_DAYS $_b"
  _mod=$(pam_lines '^[[:space:]]*password[[:space:]].*pam_(pwquality|cracklib|passwdqc)\.so' system-auth password-auth common-password system-password passwd)
  if [ -n "$_mod" ]; then
    printf '%s\n' "$_mod" | ev 6
    case "$_mod" in *pam_passwdqc*) fact 'module passwdqc' ;; *) fact 'module pwquality' ;; esac
    for _f in $(secconf pwquality.conf) /etc/security/pwquality.conf.d/*.conf; do
      [ -f "$_f" ] || continue
      grep -E '^[[:space:]]*(minlen|dcredit|ucredit|lcredit|ocredit|minclass|enforce_for_root)' "$_f" 2>/dev/null | tr '=' ' ' | while read -r _k _v; do fact "q $_k ${_v:-1}"; line "$_f: $_k $_v"; done
    done
    for _w in $(printf '%s\n' "$_mod" | grep -oE '(minlen|dcredit|ucredit|lcredit|ocredit|minclass)=-?[0-9]+|enforce_for_root'); do
      case "$_w" in *=*) fact "q ${_w%%=*} ${_w#*=}" ;; *) fact "q $_w 1" ;; esac
    done
  fi
  _hist=$(pam_lines '^[[:space:]]*password[[:space:]].*(pam_pwhistory\.so|pam_unix\.so.*remember=)' system-auth password-auth common-password system-password passwd)
  [ -n "$_hist" ] && { printf '%s\n' "$_hist" | ev 6; fact history 1; }
  _r=$(printf '%s\n' "$_hist" | grep -oE 'remember=[0-9]+' | head -n 1); _r=${_r#remember=}
  if [ -z "$_r" ] && [ -n "$_hist" ]; then _f=$(secconf pwhistory.conf); [ -n "$_f" ] && _r=$(grep -E '^[[:space:]]*remember' "$_f" 2>/dev/null | tr -cd '0-9\n' | tail -n 1); fi
  fact "remember $_r"
  if [ -r /etc/shadow ]; then
    fact shadow 1
    while IFS=: read -r _n _h _l _min _max _rest; do
      case "$_h" in ''|'!'*|'*'*|x) continue ;; esac
      fact "acct $_n ${_min:--} ${_max:--}"
    done </etc/shadow
  fi
}
u03() {
  cmd 'grep -E "pam_(faillock|tally2?)" /etc/pam.d/*; grep deny /etc/security/faillock.conf'
  _l=$(pam_lines '^[[:space:]]*-?auth[[:space:]].*pam_(faillock|tally2|tally)\.so' system-auth password-auth common-auth system-login base-auth sshd login)
  [ -n "$_l" ] && printf '%s\n' "$_l" | while read -r _f _rest; do
    case "$_rest" in *pam_faillock*) _m=faillock ;; *) _m=tally ;; esac
    _d=$(printf '%s\n' "$_rest" | grep -oE '(^|[[:space:]])deny=[0-9]+' | tr -cd '0-9')
    fact "lock $_m ${_d:--}"; line "$_f $_rest"
  done
  _f=$(secconf faillock.conf)
  if [ -n "$_f" ]; then
    _d=$(grep -E '^[[:space:]]*deny[[:space:]]*=' "$_f" 2>/dev/null | tail -n 1 | tr -cd '0-9')
    [ -n "$_d" ] && { fact "confdeny $_d"; line "$_f: deny = $_d"; }
  fi
  # which tool may safely change the PAM files here (ESS offers to turn the lockout on only with one)
  if have authselect && authselect current >/dev/null 2>&1; then fact 'tool authselect'
  elif have pam-auth-update && [ -f /etc/pam.d/common-auth ]; then fact 'tool pamauth'; fi
}
u04() {
  cmd 'cut -d: -f1,2 /etc/passwd'
  [ -e /etc/shadow ] && { fact shadow 1; line '/etc/shadow 를 씁니다'; }
  while IFS=: read -r _n _p _rest; do
    case "$_n" in ''|'#'*|'+'*) continue ;; esac
    case "$_p" in x|'*'|'!'|'!!') ;; '') fact "empty $_n"; line "$_n: 비밀번호 칸이 비어 있음" ;; *) fact "plain $_n"; line "$_n: /etc/passwd 에 비밀번호가 있음" ;; esac
  done </etc/passwd
}
u05() {
  cmd "grep ':x:0:' /etc/passwd"
  users | while IFS=: read -r _n _u _g _h _s; do if [ "$_u" = 0 ]; then line "$_n (UID 0)"; [ "$_n" = root ] || fact "uid0 $_n"; fi; done
}
u06() {
  cmd 'grep pam_wheel /etc/pam.d/su; ls -l $(command -v su)'
  _su=$(command -v su)
  [ -n "$_su" ] || { fact 'su none'; return; }
  perms su "$_su"
  _l=$(pam_lines '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+[^#]*pam_wheel\.so' su su-l)
  [ -n "$_l" ] && { fact wheel 1; printf '%s\n' "$_l" | ev 4; }
  _c=0; for _x in $(login_users | while IFS=: read -r _n _u _r; do [ "$_u" != 0 ] && echo "$_n"; done); do _c=$((_c + 1)); done
  fact "others $_c"; line "root 말고 로그인할 수 있는 계정 ${_c}개"
}
u07() {
  cmd 'cat /etc/passwd; lastlog || lastlog2'
  login_users | while IFS=: read -r _n _u _g _h _s; do
    [ "$_u" = 0 ] && continue
    _last=
    have lastlog && _last=$($T lastlog -u "$_n" 2>/dev/null | tail -n 1 | cut -c1-200)
    case "$_last" in *'Never logged in'*) _last='로그인한 적 없음' ;; *) _last= ;; esac
    fact "acct $_n $_u $_last"; line "$_n (UID $_u, $_s) $_last"
  done
}
u08() {
  cmd 'grep -E '\''^(root|wheel|sudo|admin):'\'' /etc/group; sudo grep -rE '\''ALL='\'' /etc/sudoers /etc/sudoers.d'
  grep -E '^(root|wheel|sudo|admin):' /etc/group 2>/dev/null | while IFS=: read -r _n _p _g _m; do
    line "$_n:$_g:$_m"
    for _x in $(printf '%s' "$_m" | tr ',' ' '); do [ "$_x" = root ] || fact "admin $_x ($_n)"; done
  done
  users | while IFS=: read -r _n _u _g _h _s; do [ "$_g" = 0 ] && [ "$_u" != 0 ] && loginshell "$_s" && { fact "admin $_n (GID 0)"; line "$_n 의 기본 그룹이 root"; }; done
  for _f in /etc/sudoers /usr/etc/sudoers /etc/sudoers.d/*; do
    [ -f "$_f" ] || continue
    [ "$_f" = /usr/etc/sudoers ] && [ -f /etc/sudoers ] && continue
    grep -E '^[[:space:]]*[^#[:space:]D].*=.*ALL' "$_f" 2>/dev/null | grep -vE '^[[:space:]]*(root|(User|Runas|Host|Cmnd)_Alias)[[:space:]]' | while read -r _who _rest; do
      fact "admin $_who (sudoers)"; line "$_f: $_who $_rest"
    done
  done
}
u09() {
  cmd 'cat /etc/group /etc/passwd'
  _gids=" $(users | while IFS=: read -r _n _u _g _r; do printf '%s ' "$_g"; done)"
  while IFS=: read -r _n _p _g _m; do
    case "$_g" in ''|*[!0-9]*) continue ;; esac
    [ "$_g" -ge 1000 ] && [ "$_g" -lt 60000 ] && [ -z "$_m" ] || continue
    case "$_gids" in *" $_g "*) ;; *) fact "emptygroup $_n"; line "$_n (GID $_g): 구성원도, 이 그룹을 기본으로 쓰는 계정도 없음" ;; esac
  done </etc/group
  users | while IFS=: read -r _n _u _g _r; do grep -qE "^[^:]*:[^:]*:$_g:" /etc/group 2>/dev/null || { fact "nogid $_n:$_g"; line "$_n 의 GID $_g 인 그룹이 없음"; }; done
}
u10() {
  cmd 'cut -d: -f3 /etc/passwd | sort | uniq -d'
  for _d in $(users | cut -d: -f2 | sort | uniq -d); do
    _who=$(users | while IFS=: read -r _n _u _r; do [ "$_u" = "$_d" ] && printf '%s ' "$_n"; done)
    fact "dup $_d $_who"; line "UID $_d: $_who"
  done
}
u11() {
  cmd 'cat /etc/passwd'
  users | while IFS=: read -r _n _u _g _h _s; do
    [ "$_u" = 0 ] && continue
    if [ "$_u" -lt 1000 ] || [ "$_u" -ge 65534 ]; then
      case "$_s" in */nologin|*/false) continue ;; esac
      if loginshell "$_s"; then fact "shell $_n ${_s:-(비어 있음)}"; line "$_n: ${_s:-(쉘 칸이 비어 있음)}"; fi
    fi
  done
}
u12() {
  cmd 'grep -s TMOUT /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc; grep -s autologout /etc/csh.*'
  for _f in /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/bash/bashrc; do
    [ -f "$_f" ] || continue
    grep -E 'TMOUT=' "$_f" 2>/dev/null | grep -vE '^[[:space:]]*#' | while IFS= read -r _l; do
      _v=$(printf '%s' "$_l" | grep -oE 'TMOUT=["'\'']?[0-9]+' | head -n 1 | tr -cd '0-9')
      [ -n "$_v" ] && { fact "tmout $_v"; line "$_f: $_l"; }
    done
  done
  for _f in /etc/csh.cshrc /etc/csh.login; do
    [ -f "$_f" ] || continue
    _v=$(grep -E '^[[:space:]]*set[[:space:]]+autologout' "$_f" 2>/dev/null | tail -n 1 | tr -cd '0-9')
    [ -n "$_v" ] && { fact "autologout $_v"; line "$_f: autologout=$_v"; }
  done
}
u13() {
  cmd 'grep ENCRYPT_METHOD /etc/login.defs; sudo cut -d'\''$'\'' -f1,2 /etc/shadow'
  _m=$(logindef ENCRYPT_METHOD); fact "method $_m"; line "ENCRYPT_METHOD ${_m:-(없음)}"
  [ -n "$(pam_lines '^[[:space:]]*password[[:space:]].*pam_unix\.so.*[[:space:]](md5|bigcrypt)([[:space:]]|$)' system-auth password-auth common-password system-password passwd)" ] && { fact pammd5 1; line 'pam_unix.so 가 md5 를 씁니다'; }
  if [ -r /etc/shadow ]; then
    fact shadow 1
    while IFS=: read -r _n _h _rest; do
      case "$_h" in ''|'!'*|'*'*|x) continue ;; esac
      case "$_h" in '$1$'*) _k=MD5 ;; '$2'*) _k=bcrypt ;; '$5$'*) _k=SHA-256 ;; '$6$'*) _k=SHA-512 ;; '$y$'*|'$gy$'*) _k=yescrypt ;; '$7$'*) _k=scrypt ;; '$'*) _k=unknown ;; *) _k=DES ;; esac
      fact "hash $_n $_k"; line "$_n: $_k"
    done </etc/shadow
  fi
}

# --- 2. 파일 및 디렉터리 관리 ---
u14() {
  cmd 'sudo -i printenv PATH; grep -s PATH= /etc/profile; sudo grep -s PATH= /root/.profile /root/.bash_profile /root/.bashrc'
  if [ "$(id -u)" = 0 ]; then
    _p=$($T env -i HOME=/root TERM=dumb /bin/sh -lc 'printf %s "$PATH"' </dev/null 2>/dev/null | tail -n 1)
    [ -n "$_p" ] && { fact "path $_p"; line "PATH=$_p"; }
  fi
  for _f in /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/environment /root/.profile /root/.bash_profile /root/.bashrc /root/.kshrc; do
    [ -f "$_f" ] || continue
    grep -E '^[[:space:]]*(export[[:space:]]+)?PATH=' "$_f" 2>/dev/null | while IFS= read -r _l; do fact "pathline $_l"; line "$_f: $_l"; done
  done
}
u15() {
  cmd 'sudo find / -xdev \( -nouser -o -nogroup \)'
  if find /dev/null -nouser >/dev/null 2>&1; then
    _o=$(hunt 30 \( -nouser -o -nogroup \) -print)
  else
    # busybox find has neither -nouser nor -nogroup: "none of the known ones" says the same
    set -- ! \(
    _sep=
    for _x in $(cut -d: -f1 /etc/passwd); do set -- "$@" $_sep -user "$_x"; _sep=-o; done
    set -- "$@" \) -o ! \(
    _sep=
    for _x in $(cut -d: -f1 /etc/group); do set -- "$@" $_sep -group "$_x"; _sep=-o; done
    set -- "$@" \)
    _o=$(hunt 30 \( "$@" \) -print)
  fi
  printf '%s\n' "$_o" | while IFS= read -r _l; do case "$_l" in '') ;; =*) echo "$_l" ;; *) fact "orphan $_l"; line "$_l" ;; esac; done
}
u16() { cmd 'ls -l /etc/passwd'; perms f /etc/passwd; }
u17() {
  cmd 'ls -lL /etc/init.d/* /etc/rc*.d/* /etc/systemd/system/*'
  _n=0
  for _f in /etc/rc.local /etc/rc.d/rc.local /etc/init.d/* /etc/rc.d/init.d/* /etc/rc?.d/* /etc/local.d/* /etc/systemd/system/* /etc/systemd/system/*/*; do
    [ -f "$_f" ] || continue
    _n=$((_n + 1))
    _s=$(st "$_f") || continue
    set -- $_s
    case "$2" in root) _bad=0 ;; *) _bad=1 ;; esac
    case "$1" in *[2367]) _bad=1 ;; esac
    [ "$_bad" = 1 ] && { fact "f $_s"; line "$_s"; }
  done
  fact "checked $_n"; line "시작 스크립트·서비스 파일 ${_n}개 확인"
}
u18() { cmd 'ls -l /etc/shadow'; perms f /etc/shadow; }
u19() { cmd 'ls -l /etc/hosts'; perms f /etc/hosts; }
u20() { cmd 'ls -l /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/'; perms f /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; }
u21() { cmd 'ls -l /etc/syslog.conf /etc/rsyslog.conf'; perms f /etc/rsyslog.conf /etc/syslog.conf; }
u22() { cmd 'ls -l /etc/services'; perms f /etc/services /usr/etc/services; }
u23() {
  cmd 'sudo find / -xdev -type f \( -perm -04000 -o -perm -02000 \) -exec ls -l {} \;'
  _o=$(hunt 20000 -type f \( -perm -4000 -o -perm -2000 \) -exec stat -c '%a %U %G %n' {} \;)
  decisive_first 80 "$_o" '^[0-7]+ [^ ]+ [^ ]+ (/usr/s?bin/|/s?bin/|/usr/lib|/lib)' -v | while IFS= read -r _l; do case "$_l" in '') ;; =*) echo "$_l" ;; *) fact "s $_l"; line "$_l" ;; esac; done
}
u24() {
  cmd 'sudo sh -c '\''ls -l /root/.profile /root/.bashrc /home/*/.profile /home/*/.bashrc /home/*/.bash_profile /home/*/.netrc'\'''
  { echo "root:0:0:/root:/bin/sh"; login_users; } | while IFS=: read -r _n _u _g _h _s; do
    [ -d "$_h" ] && [ "$_h" != / ] || continue
    for _x in .profile .kshrc .cshrc .bashrc .bash_profile .bash_login .bash_logout .login .exrc .netrc .zshrc .zprofile; do
      [ -f "$_h/$_x" ] || continue
      _s2=$(st "$_h/$_x") || continue
      fact "env $_n $_s2"
    done
  done | sort -u | while IFS= read -r _l; do echo "$_l"; set -- $_l; case "$4" in "$2"|root) case "$3" in *[2367]?|*[2367]) line "$_l" ;; esac ;; *) line "$_l" ;; esac; done
}
u25() {
  cmd 'sudo find / -xdev -type f -perm -2 -exec ls -l {} \;'
  # The system directories are searched first, on their own: what is found there decides the answer, and a server can
  # hold more such files elsewhere than the search keeps (a CI runner has tens of thousands under /opt), in whichever
  # order the disk happens to list them
  _o=$( (MOUNTS='/etc /usr /bin /sbin /lib /lib64 /boot /root'; hunt 5000 -type f -perm -0002 -print)
        hunt 20000 \( -path /etc -o -path /usr -o -path /bin -o -path /sbin -o -path /lib -o -path /lib64 -o -path /boot -o -path /root \) -prune -o -type f -perm -0002 -print)
  decisive_first 40 "$_o" '^/(etc/|usr/|bin/|sbin/|lib|boot/|root/)' | while IFS= read -r _l; do case "$_l" in '') ;; =*) echo "$_l" ;; *) fact "ww $_l"; line "$_l" ;; esac; done
}
u26() {
  cmd 'sudo find /dev -xdev -type f'
  have find || fact partial 1
  $T find /dev -xdev -type f 2>/dev/null | grep -vE '^/dev/(shm|mqueue)/' | head -n 20 | while IFS= read -r _l; do fact "devfile $_l"; line "$_l"; done
}
r_services() {
  running rshd rlogind rexecd in.rshd in.rlogind in.rexecd | sed 's/^/프로세스 /'
  open_of tcp/512 tcp/513 | sed 's/^/열린 포트 /'
  inetd_on shell login exec
}
u27() {
  cmd 'sudo sh -c '\''ls -l /etc/hosts.equiv /root/.rhosts /home/*/.rhosts'\'''
  _r=$(r_services)
  [ -n "$_r" ] && { fact r 1; printf '%s\n' "$_r" | ev 6; }
  { echo "root:/root:/etc/hosts.equiv"; { echo "root:0:0:/root:/bin/sh"; login_users; } | while IFS=: read -r _n _u _g _h _s; do echo "$_n:$_h:$_h/.rhosts"; done; } | sort -u | while IFS=: read -r _n _h _f; do
    [ -f "$_f" ] || continue
    _plus=0; grep -qE '^[^#]*(^|[[:space:]])\+([[:space:]]|$)' "$_f" 2>/dev/null && _plus=1
    _s=$(st "$_f")
    fact "rh $_n $_plus $_s"; line "$_s$([ "$_plus" = 1 ] && echo ' ("+" 있음)')"
  done
}
u28() {
  cmd 'cat /etc/hosts.allow /etc/hosts.deny; sudo ufw status; sudo firewall-cmd --list-all; sudo nft list ruleset; sudo iptables -S INPUT'
  if have iptables; then $T iptables -S INPUT 2>/dev/null | head -n 20 | while IFS= read -r _l; do line "iptables: $_l"; done; fi
  for _f in /etc/hosts.deny /etc/hosts.allow; do
    [ -f "$_f" ] || continue
    grep -vE '^[[:space:]]*(#|$)' "$_f" 2>/dev/null | head -n 500 | while IFS= read -r _l; do
      case "$_f" in */hosts.deny) fact "deny $_l" ;; *) fact "allow $_l" ;; esac
      line "$_f: $_l"
    done
  done
}
u29() { cmd 'ls -l /etc/hosts.lpd'; perms f /etc/hosts.lpd; }
u30() {
  cmd 'grep -si umask /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/login.defs'
  _v=$(logindef UMASK); [ -n "$_v" ] && { fact "umask $_v"; line "/etc/login.defs: UMASK $_v"; }
  for _f in /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/bash/bashrc /etc/csh.cshrc /etc/csh.login; do
    [ -f "$_f" ] || continue
    grep -E '^[[:space:]]*([^#]*[;&|{][[:space:]]*)?umask[[:space:]]+[0-7]{2,4}' "$_f" 2>/dev/null | while IFS= read -r _l; do
      for _v in $(printf '%s' "$_l" | grep -oE 'umask[[:space:]]+[0-7]{2,4}' | grep -oE '[0-7]+$'); do fact "umask $_v"; line "$_f: $_l"; done
    done
  done
  if [ "$(id -u)" = 0 ]; then
    _v=$($T env -i HOME=/root TERM=dumb /bin/sh -lc umask </dev/null 2>/dev/null | tail -n 1)
    [ -n "$_v" ] && { fact "effective $_v"; line "root 로그인 쉘의 umask: $_v"; }
  fi
}
u31() {
  cmd 'cut -d: -f1,6 /etc/passwd; sudo ls -ld /root /home/*'
  { echo "root:0:0:/root:/bin/sh"; login_users; } | sort -u -t: -k1,1 | while IFS=: read -r _n _u _g _h _s; do
    [ -d "$_h" ] && [ "$_h" != / ] || continue
    _s2=$(st "$_h") || continue
    set -- $_s2
    fact "home $_n $1 $2 $_h"; line "$_n: $_s2"
  done
}
u32() {
  cmd 'cut -d: -f1,6 /etc/passwd; sudo ls -ld /root /home/*'
  _c=0
  for _x in $(login_users | cut -d: -f1); do _c=$((_c + 1)); done
  login_users | while IFS=: read -r _n _u _g _h _s; do
    if [ -z "$_h" ] || [ ! -d "$_h" ] || [ "$_h" = / ]; then fact "nohome $_n $_h"; line "$_n: ${_h:-(없음)}"; fi
  done
  line "로그인할 수 있는 계정 ${_c}개 확인"
}
u33() {
  cmd 'sudo find /tmp /var/tmp /dev/shm -name ".*"; sudo find / -xdev -name "..." -o -name ".. *"'
  have find || fact partial 1
  $T find /tmp /var/tmp /dev/shm -xdev -mindepth 1 -maxdepth 4 -name '.*' 2>/dev/null | grep -vE '/\.(X11-unix|ICE-unix|font-unix|XIM-unix|Test-unix)(/|$)|/\.X[0-9]+-lock$' | head -n 20 | while IFS= read -r _l; do fact "hidden $_l"; line "$_l"; done
  _o=$(hunt 10 \( -name '...' -o -name '.. *' -o -name '. *' \) -print)
  printf '%s\n' "$_o" | while IFS= read -r _l; do case "$_l" in '') ;; =*) echo "$_l" ;; *) fact "odd $_l"; line "$_l" ;; esac; done
}

# --- 3. 서비스 관리 ---
# found <what was found, one per line>: facts and evidence
found() { printf '%s\n' "$1" | while IFS= read -r _l; do [ -n "$_l" ] && { fact "on $_l"; line "$_l"; }; done; }
svc() { # svc "<process names>" "<proto/port list>" "<inetd names>"
  running $1 | sed 's/^/프로세스 /'
  [ -n "$2" ] && open_of $2 | sed 's/^/열린 포트 /'
  [ -n "$3" ] && inetd_on $3
}
u34() { cmd 'ps -ef | grep finger; ss -lnt || netstat -lnt'; found "$(svc 'fingerd in.fingerd cfingerd efingerd' 'tcp/79' 'finger')"; }

ftp_kind() {
  [ -n "$(running vsftpd)" ] && echo vsftpd
  [ -n "$(running proftpd)" ] && echo proftpd
  [ -n "$(running pure-ftpd)" ] && echo pure-ftpd
}
FTP=" $(ftp_kind | tr '\n' ' ') "
[ "$FTP" = "  " ] && { port_open tcp 21 || [ -n "$(inetd_on ftp)" ]; } && FTP=" other "
vsconf() { for _f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do [ -f "$_f" ] && { echo "$_f"; return; }; done; }
proconf() { for _f in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do [ -f "$_f" ] && { echo "$_f"; return; }; done; }
opt() { [ -f "$1" ] && grep -iE "^[[:space:]]*$2[[:space:]]*[= ]" "$1" 2>/dev/null | tail -n 1 | sed -E "s/^[[:space:]]*[A-Za-z_]+[[:space:]]*=?[[:space:]]*//; s/[[:space:]]+$//"; }
ftp_facts() {
  for _k in $FTP; do fact "ftp $_k"; line "FTP 서비스: $_k"; done
}
NFSD=; { [ -n "$(running nfsd rpc.mountd)" ] || port_open tcp 2049; } && NFSD=1
SMBD=; [ -n "$(running smbd)" ] && SMBD=1
exports_lines() { cat /etc/exports /etc/exports.d/*.exports 2>/dev/null | grep -vE '^[[:space:]]*(#|$)'; }

u35() {
  cmd 'grep -s anonymous_enable /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; grep -s "<Anonymous" /etc/proftpd.conf /etc/proftpd/proftpd.conf; cat /etc/exports; testparm -s'
  ftp_facts
  case "$FTP" in *' vsftpd '*)
    _f=$(vsconf); _v=$(opt "$_f" anonymous_enable); fact "vs_anon $_v"; line "$_f: anonymous_enable=${_v:-(없음)}" ;; esac
  case "$FTP" in *' proftpd '*)
    _f=$(proconf); grep -qiE '^[[:space:]]*<Anonymous' "$_f" 2>/dev/null && { fact pro_anon 1; line "$_f: <Anonymous> 블록이 있음"; } ;; esac
  grep -qE '^(ftp|anonymous):' /etc/passwd && { fact ftpaccount 1; line "$(grep -E '^(ftp|anonymous):' /etc/passwd | head -n 2 | tr '\n' ' ')"; }
  if [ -n "$NFSD" ]; then exports_lines | grep -E 'anonuid|anongid' | head -n 200 | while IFS= read -r _l; do fact "nfs_anon $_l"; line "/etc/exports: $_l"; done; fi
  if [ -n "$SMBD" ]; then
    fact smb 1
    { if have testparm; then $T testparm -s 2>/dev/null; else cat /etc/samba/smb.conf 2>/dev/null; fi; } | grep -iE '^[[:space:]]*(guest ok|public|map to guest)[[:space:]]*=' | head -n 500 | while IFS= read -r _l; do
      line "smb.conf: $_l"
      printf '%s' "$_l" | grep -qiE '(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)' && fact smb_guest 1
    done
  fi
}
u36() { cmd 'ps -ef | grep -E "rshd|rlogind|rexecd"; cat /etc/inetd.conf'; found "$(r_services)"; }
u37() {
  cmd 'sudo ls -l /usr/bin/crontab /usr/bin/at /etc/crontab /etc/cron.d/ /etc/cron.allow /etc/cron.deny /var/spool/cron/'
  for _x in crontab at; do _p=$(command -v $_x); [ -n "$_p" ] && perms bin "$_p"; done
  perms conf /etc/crontab /etc/cron.d/* /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny
  for _f in /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/cron/tabs/* /var/spool/at/* /var/spool/cron/atjobs/* /etc/crontabs/*; do
    [ -f "$_f" ] || continue
    perms spool "$_f"
  done
}
u38() {
  cmd 'ss -lntu || netstat -lntu; cat /etc/inetd.conf /etc/xinetd.d/*'
  found "$(open_of tcp/7 udp/7 tcp/9 udp/9 tcp/13 udp/13 tcp/19 udp/19 | sed 's/^/열린 포트 /'; inetd_on echo discard daytime chargen)"
  for _p in udp/123 udp/161 udp/53; do case "$PORTS" in *" $_p "*) fact "also $_p" ;; esac; done
}
u39() {
  cmd 'ps -ef | grep -E "nfsd|mountd"; cat /etc/exports'
  [ -n "$NFSD" ] && { fact nfs 1; line 'NFS 서버가 켜져 있습니다'; }
  _c=$(exports_lines | wc -l | tr -d ' '); fact "exports $_c"; line "/etc/exports 의 공유 ${_c}개"
}
u40() {
  cmd 'ls -l /etc/exports; cat /etc/exports'
  [ -n "$NFSD" ] && fact nfs 1
  perms f /etc/exports
  exports_lines | head -n 500 | while IFS= read -r _l; do fact "export $_l"; line "$_l"; done
}
u41() { cmd 'ps -ef | grep -E "automount|autofs"'; found "$(svc 'automount autofs' '' '')"; }
u42() {
  cmd 'ps -ef | grep rpc; cat /etc/inetd.conf'
  found "$(svc 'rpc.cmsd rpc.ttdbserverd sadmind rusersd rpc.rusersd walld rpc.rwalld sprayd rpc.sprayd rstatd rpc.rstatd rpc.nisd rexd rpc.rexd rpc.pcnfsd rpc.statd rpc.ypupdated rpc.rquotad kcms_server cachefsd' '' 'rpc\.[a-z]+ sadmind rusersd walld sprayd rstatd')"
  [ -n "$NFSD" ] && fact nfs 1
}
u43() { cmd 'ps -ef | grep yp'; found "$(svc 'ypserv ypbind ypxfrd rpc.yppasswdd rpc.ypupdated yppasswdd rpc.ypxfrd' '' '')"; }
u44() { cmd 'ss -lnu || netstat -lnu; cat /etc/inetd.conf'; found "$(svc 'tftpd in.tftpd atftpd talkd in.talkd ntalkd in.ntalkd' 'udp/69 udp/517 udp/518' 'tftp talk ntalk')"; }

# --- mail ---
MTA=
[ -n "$(running master)" ] && [ -d /etc/postfix ] && MTA=postfix
[ -z "$MTA" ] && [ -n "$(running sendmail sendmail-mta)" ] && MTA=sendmail
[ -z "$MTA" ] && [ -n "$(running exim exim4)" ] && MTA=exim
[ -z "$MTA" ] && port_open tcp 25 && MTA=other
mta_fact() { [ -n "$MTA" ] && { fact "mta $MTA"; line "메일 서비스: $MTA"; }; }
pc() { have postconf && $T postconf -h "$1" 2>/dev/null | tr '\n' ' '; }
sm_opt() { grep -E "^O[[:space:]]+$1=" /etc/mail/sendmail.cf 2>/dev/null | tail -n 1 | sed 's/^[^=]*=//'; }
# a mail server's version from its package, without running it: sendmail and exim look their own host name up in the
# DNS even to print their version
pkg_version() { # name for rpm, pacman and apk; name for dpkg
  _v=$($T rpm -q --qf '%{VERSION}' "$1" 2>/dev/null) || _v=$($T dpkg-query -W -f '${Version}' "$2" 2>/dev/null)
  [ -n "$_v" ] || _v=$($T pacman -Q "$1" 2>/dev/null | sed 's/^[^ ]* //')
  [ -n "$_v" ] || _v=$($T apk list -I "$1" 2>/dev/null | sed -n "s/^$1-\([0-9][^ ]*\) .*/\1/p" | head -n 1)
  printf '%s' "$_v"
}
sm_version() {
  _v=$(pkg_version sendmail sendmail-bin)
  [ -n "$_v" ] || _v=$(sed -n 's/^DZ//p' /etc/mail/sendmail.cf 2>/dev/null | head -n 1)
  [ -z "$_v" ] || echo "Version $_v"
}
exim_conf() { cat /etc/exim/exim.conf /etc/exim4/exim4.conf /etc/exim4/exim4.conf.template /etc/exim4/update-exim4.conf.conf /etc/exim4/conf.d/*/* 2>/dev/null; }

u45() {
  cmd 'postconf mail_version; rpm -q sendmail exim || dpkg -l sendmail-bin exim4-base'
  mta_fact
  case "$MTA" in
    postfix) _v=$(pc mail_version); line "postfix $_v"; fact "version $_v" ;;
    exim) _v=$(pkg_version exim exim4-base); line "exim $_v"; fact "version $_v" ;;
    sendmail) _v=$(sm_version); line "sendmail $_v"; fact "version $_v" ;;
  esac
}
u46() {
  cmd 'ls -l /usr/sbin/postsuper /usr/sbin/exiqgrep; grep PrivacyOptions /etc/mail/sendmail.cf'
  mta_fact
  case "$MTA" in
    postfix) perms bin /usr/sbin/postsuper ;;
    exim) perms bin /usr/sbin/exiqgrep /usr/bin/exiqgrep ;;
    sendmail) _v=$(sm_opt PrivacyOptions); fact "privacy $_v"; line "PrivacyOptions=$_v" ;;
  esac
}
u47() {
  cmd 'postconf smtpd_relay_restrictions smtpd_recipient_restrictions mynetworks inet_interfaces; grep promiscuous_relay /etc/mail/sendmail.mc'
  mta_fact
  case "$MTA" in
    postfix) for _k in smtpd_relay_restrictions smtpd_recipient_restrictions mynetworks inet_interfaces; do _v=$(pc $_k); fact "$_k $_v"; line "$_k = $_v"; done ;;
    sendmail) grep -h 'promiscuous_relay' /etc/mail/sendmail.mc /etc/mail/sendmail.cf 2>/dev/null | grep -vE '^[[:space:]]*(dnl|#)' | head -n 3 | while IFS= read -r _l; do fact promiscuous 1; line "$_l"; done ;;
  esac
}
u48() {
  cmd 'postconf disable_vrfy_command; grep PrivacyOptions /etc/mail/sendmail.cf; grep -rs acl_smtp_ /etc/exim /etc/exim4'
  mta_fact
  case "$MTA" in
    postfix) _v=$(pc disable_vrfy_command); fact "vrfyoff $_v"; line "disable_vrfy_command = $_v" ;;
    sendmail) _v=$(sm_opt PrivacyOptions); fact "privacy $_v"; line "PrivacyOptions=$_v" ;;
    exim) exim_conf | grep -E '^[[:space:]]*acl_smtp_(vrfy|expn)[[:space:]]*=' | head -n 4 | while IFS= read -r _l; do line "$_l"; case "$_l" in *accept*) fact exim_vrfy 1 ;; esac; done ;;
  esac
}

# --- DNS ---
NAMED=; [ -n "$(running named)" ] && NAMED=1
named_conf() {
  _o=
  have named-checkconf && _o=$($T named-checkconf -p 2>/dev/null)
  [ -n "$_o" ] || _o=$(cat /etc/named.conf /etc/bind/named.conf /etc/bind/named.conf.options /etc/bind/named.conf.local /etc/named/*.conf /var/named/named.conf 2>/dev/null)
  printf '%s\n' "$_o" | sed 's://.*$::; s:#.*$::' | tr '\n\t' '  '
}
u49() { cmd 'named -v'; [ -n "$NAMED" ] && { fact named 1; _v=$($T named -v 2>/dev/null | head -n 1); fact "version $_v"; line "${_v:-named 가 켜져 있습니다}"; }; }
u50() {
  cmd 'sudo named-checkconf -p | grep -A3 allow-transfer'
  [ -n "$NAMED" ] || return 0
  fact named 1
  _c=$(named_conf); [ -n "$(printf '%s' "$_c" | tr -d ' ')" ] && fact conf 1
  printf '%s' "$_c" | grep -oE 'allow-transfer[^{;]*\{[^}]*\}' | head -n 200 | while IFS= read -r _l; do fact "transfer $_l"; line "$_l"; done
}
u51() {
  cmd 'sudo named-checkconf -p | grep -A3 allow-update'
  [ -n "$NAMED" ] || return 0
  fact named 1
  _c=$(named_conf); [ -n "$(printf '%s' "$_c" | tr -d ' ')" ] && fact conf 1
  printf '%s' "$_c" | grep -oE 'allow-update[^{;]*\{[^}]*\}' | head -n 200 | while IFS= read -r _l; do fact "update $_l"; line "$_l"; done
}
u52() { cmd '(ss -lnt || netstat -lnt) | grep ":23 "; ps -ef | grep telnetd'; found "$(svc 'telnetd in.telnetd' 'tcp/23' 'telnet')"; }
u53() {
  cmd 'grep -s ftpd_banner /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; grep -s ServerIdent /etc/proftpd.conf /etc/proftpd/proftpd.conf'
  ftp_facts
  case "$FTP" in *' vsftpd '*) _f=$(vsconf); _v=$(opt "$_f" ftpd_banner); [ -n "$_v" ] || _v=$(opt "$_f" banner_file); fact "vs_banner $_v"; line "$_f: ftpd_banner=${_v:-(없음)}" ;; esac
  case "$FTP" in *' proftpd '*) _f=$(proconf); _v=$(opt "$_f" ServerIdent); fact "pro_ident $_v"; line "$_f: ServerIdent ${_v:-(없음)}" ;; esac
}
u54() {
  cmd '(ss -lnt || netstat -lnt) | grep ":21 "; grep -sE "ssl_enable|force_local" /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; grep -s TLSRequired /etc/proftpd.conf /etc/proftpd/proftpd.conf'
  ftp_facts
  case "$FTP" in *' vsftpd '*) _f=$(vsconf); for _k in ssl_enable force_local_logins_ssl force_local_data_ssl; do _v=$(opt "$_f" $_k); fact "vs_$_k $_v"; line "$_f: $_k=${_v:-(없음)}"; done ;; esac
  case "$FTP" in *' proftpd '*) _v=$(cat /etc/proftpd.conf /etc/proftpd/*.conf /etc/proftpd/conf.d/* 2>/dev/null | grep -iE '^[[:space:]]*TLSRequired' | tail -n 1 | tr -s ' \t' ' '); fact "pro_tls $_v"; line "${_v:-TLSRequired 설정 없음}" ;; esac
}
u55() {
  cmd "grep -E '^ftp' /etc/passwd"
  grep -E '^(ftp|anonymous):' /etc/passwd 2>/dev/null | while IFS=: read -r _n _p _u _g _c _h _s; do
    line "$_n: $_s"
    case "$_s" in */nologin|*/false) ;; *) fact "ftpshell $_n ${_s:-(비어 있음)}" ;; esac
  done
}
FTPLISTS="/etc/ftpusers /etc/ftpd/ftpusers /etc/vsftpd.ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.user_list /etc/vsftpd/user_list"
u56() {
  cmd 'ls -l /etc/ftpusers /etc/vsftpd/user_list; grep -s ftp /etc/hosts.allow /etc/hosts.deny; grep -s -A4 "<Limit LOGIN>" /etc/proftpd.conf /etc/proftpd/proftpd.conf'
  ftp_facts
  [ "$FTP" = "  " ] && return 0
  grep -hiE '^[[:space:]]*[^#]*(vsftpd|proftpd|pure-ftpd|in\.ftpd|ftpd|ALL)[^:]*:' /etc/hosts.allow /etc/hosts.deny 2>/dev/null | head -n 50 | while IFS= read -r _l; do fact "wrapper $_l"; line "$_l"; done
  case "$FTP" in *' vsftpd '*) _f=$(vsconf); _v=$(opt "$_f" tcp_wrappers); fact "vs_wrappers $_v"; line "$_f: tcp_wrappers=${_v:-(없음)}" ;; esac
  case "$FTP" in *' proftpd '*) _f=$(proconf); grep -A6 -iE '<Limit[^>]*LOGIN' "$_f" 2>/dev/null | grep -iE '^[[:space:]]*(Allow|Deny)[[:space:]]+from' | head -n 50 | while IFS= read -r _l; do fact "pro_from $_l"; line "$_f: $_l"; done ;; esac
}
u57() {
  cmd 'grep -s root /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd/user_list; grep -s userlist /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; grep -s RootLogin /etc/proftpd.conf /etc/proftpd/proftpd.conf'
  ftp_facts
  [ "$FTP" = "  " ] && return 0
  for _f in $FTPLISTS; do
    [ -f "$_f" ] || continue
    if grep -qE '^[[:space:]]*root[[:space:]]*$' "$_f"; then fact "rootin $_f"; line "$_f: root 있음"; else line "$_f: root 없음"; fi
  done
  case "$FTP" in *' vsftpd '*) _f=$(vsconf); for _k in userlist_enable userlist_deny pam_service_name; do _v=$(opt "$_f" $_k); fact "vs_$_k $_v"; line "$_f: $_k=${_v:-(없음)}"; done ;; esac
  case "$FTP" in *' proftpd '*) _f=$(proconf); for _k in RootLogin UseFtpUsers; do _v=$(opt "$_f" $_k); fact "pro_$_k $_v"; line "$_f: $_k ${_v:-(없음)}"; done ;; esac
}

# --- SNMP (community strings and passwords never leave the server: only their length and kinds of characters) ---
SNMP=; { [ -n "$(running snmpd)" ] || port_open udp 161; } && SNMP=1
snmp_fact() { [ -n "$SNMP" ] && { fact snmp 1; line 'SNMP 서비스가 켜져 있습니다'; }; }
snmp_files() { for _f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf /usr/etc/snmp/snmpd.conf; do [ -f "$_f" ] && echo "$_f"; done; }
community() { # community <directive> <string> <source>
  _s=$2
  _s=${_s#\"}; _s=${_s%\"}; _s=${_s#\'}; _s=${_s%\'}
  _a=0; _d=0; _x=0; _def=0
  case "$_s" in *[A-Za-z]*) _a=1 ;; esac
  case "$_s" in *[0-9]*) _d=1 ;; esac
  case "$_s" in *[!A-Za-z0-9]*) _x=1 ;; esac
  case "$_s" in public|private|PUBLIC|PRIVATE|Public|Private) _def=1 ;; esac
  fact "community ${#_s} $_a $_d $_x $_def ${3:-default}"
  line "$1 ******** (${#_s}자$([ "$_def" = 1 ] && echo ', 기본값')) ${3:-source 없음}"
}
snmp_conf() {
  _read=0
  for _f in $(snmp_files); do
    [ -r "$_f" ] || continue
    _read=1
    while read -r _k _a _b _c _rest; do
      case "$_k" in
        rocommunity|rwcommunity|rocommunity6|rwcommunity6)
          # a quoted string may hold spaces: take it whole, so that no part of it is mistaken for the source
          case "$_a" in
            \"*) _all="$_a $_b $_c $_rest"; _all=${_all#\"}; _a=${_all%%\"*}; set -f; set -- ${_all#*\"}; set +f; _b=${1:-} ;;
            \'*) _all="$_a $_b $_c $_rest"; _all=${_all#\'}; _a=${_all%%\'*}; set -f; set -- ${_all#*\'}; set +f; _b=${1:-} ;;
          esac
          community "$_k" "$_a" "$_b" ;;
        # com2sec [-Cn context] name source community
        com2sec|com2sec6) if [ "$_a" = -Cn ]; then community "$_k" "${_rest#* }" "${_rest%% *}"; else community "$_k" "$_c" "$_b"; fi ;;
        rouser|rwuser) fact v3 1; line "$_k $_a" ;;
        agentaddress|agentAddress) fact "agentaddress $_a"; line "agentaddress $_a" ;;
      esac
    done <"$_f"
  done
  [ "$_read" = 1 ] && fact conf 1
}
u58() { cmd 'ps -ef | grep snmpd; (ss -lnu || netstat -lnu) | grep ":161 "'; snmp_fact; }
u59() { cmd 'sudo grep -E "community|com2sec|rouser|rwuser" /etc/snmp/snmpd.conf'; snmp_fact; [ -n "$SNMP" ] && snmp_conf; }
u60() { cmd 'sudo grep -E "community|com2sec" /etc/snmp/snmpd.conf   # ESS 는 값을 가려서 가져옵니다'; snmp_fact; [ -n "$SNMP" ] && snmp_conf; }
u61() { cmd 'sudo grep -E "community|com2sec|agentaddress" /etc/snmp/snmpd.conf'; snmp_fact; [ -n "$SNMP" ] && snmp_conf; }

WARNWORDS='unauthori[sz]|authori[sz]ed|warning|prohibit|monitor|forbidden|legal|경고|허가|권한이 없|비인가|불법|금지|모니터링'
banner_of() { # banner_of <key> <file>
  [ -f "$2" ] || return 0
  _w=0; grep -qiE "$WARNWORDS" "$2" 2>/dev/null && _w=1
  fact "$1 $_w"; line "$2$([ "$_w" = 1 ] || echo ' (경고 문구 없음)'):"
  grep -vE '^[[:space:]]*$' "$2" 2>/dev/null | ev 4
}
u62() {
  cmd 'cat /etc/motd /etc/issue /etc/issue.net; sudo sshd -T | grep banner'
  banner_of motd /etc/motd
  for _f in /etc/motd.d/*; do banner_of motd "$_f"; done
  banner_of issue /etc/issue
  banner_of issuenet /etc/issue.net
  _s=$(command -v sshd); [ -n "$_s" ] || _s=/usr/sbin/sshd
  if [ -x "$_s" ]; then
    _v=$($T "$_s" -T 2>/dev/null | grep -i '^banner ')
    [ -n "$_v" ] && { fact sshdread 1; line "$_v"; _b=${_v#banner }; [ "$_b" != none ] && banner_of sshbanner "$_b"; }
  fi
  if [ -n "$(running telnetd in.telnetd)" ] || port_open tcp 23; then fact telnet 1; fi
  ftp_facts
  case "$FTP" in *' vsftpd '*) _v=$(opt "$(vsconf)" ftpd_banner); line "ftpd_banner=${_v:-(없음)}"; printf '%s' "$_v" | grep -qiE "$WARNWORDS" && fact ftpwarn 1 ;; esac
  mta_fact
  case "$MTA" in
    postfix) _v=$(pc smtpd_banner); line "smtpd_banner = $_v"; printf '%s' "$_v" | grep -qiE "$WARNWORDS" && fact smtpwarn 1 ;;
    sendmail) _v=$(sm_opt SmtpGreetingMessage); line "SmtpGreetingMessage=$_v"; printf '%s' "$_v" | grep -qiE "$WARNWORDS" && fact smtpwarn 1 ;;
    exim) _v=$(exim_conf | grep -E '^[[:space:]]*smtp_banner' | head -n 1); line "${_v:-smtp_banner 설정 없음}"; printf '%s' "$_v" | grep -qiE "$WARNWORDS" && fact smtpwarn 1 ;;
  esac
  [ -n "$NAMED" ] && fact named 1
}
u63() {
  cmd 'ls -l /etc/sudoers'
  if [ -e /etc/sudoers ]; then perms f /etc/sudoers; else perms f /usr/etc/sudoers; fi
}

# --- 4. 패치 관리 ---
u64() {
  if have apt-get; then _c='apt list --upgradable'
  elif have dnf; then _c='dnf -C check-update'
  elif have yum; then _c='yum -C check-update'
  elif have apk; then _c="apk version -l '<'"
  elif have pacman; then _c='pacman -Qu'
  elif have zypper; then _c='zypper --no-refresh list-updates'
  else _c=; fi
  cmd "cat /etc/os-release; uname -r${_c:+; $_c}"
  line "${OSNAME} · 커널 $(uname -r 2>/dev/null)"
  # "none waiting" may only be said when a package list was really read: -C / --no-refresh fail (or list nothing) without one
  _o=; _ok=; _sec=
  if have apt-get; then
    ls /var/lib/apt/lists/*Packages* >/dev/null 2>&1 && _ok=1
    _o=$($TF apt list --upgradable 2>/dev/null | grep '/'); fact 'pm apt'
    _sec=$(printf '%s\n' "$_o" | grep -ciE 'security')
  elif have dnf || have yum; then
    if have dnf; then _m=dnf; else _m=yum; fi
    # Amazon Linux's release notice plugin asks cdn.amazonlinux.com even with -C (cache only)
    _np=; ls /usr/lib/python3*/site-packages/dnf-plugins/*release*notification* >/dev/null 2>&1 && _np=--disableplugin=release-notification
    # ... and Amazon Linux 2's updateinfo asks the instance metadata address. A query of the cache needs no network at all
    _dead=http://127.0.0.1:9
    _all=$($TF $_m -q -C $_np check-update 2>/dev/null); _rc=$?; case $_rc in 0|100) _ok=1 ;; esac
    _o=$(printf '%s\n' "$_all" | sed -n '/^Obsoleting/q; /^[^ ][^ ]*\.[^ ][^ ]*[[:space:]]/p'); fact "pm $_m"
    # it hung and had to be stopped: the two questions below would only hang the same way
    case $_rc in
      124|137|143) _sec=0 ;;
      # no repository at all (an unregistered RHEL): it cannot know
      *) [ -n "$($TF $_m -q -C $_np repolist 2>/dev/null | grep -vE '^(repo id|repolist)')" ] || _ok=
         _sec=$(http_proxy=$_dead https_proxy=$_dead $TF $_m -q -C $_np updateinfo list security 2>/dev/null | grep -iE 'sec' | sed -n 's/.*[[:space:]]\([^[:space:]]*\)-[^-[:space:]]*-[^-[:space:]]*\.[A-Za-z0-9_]*[[:space:]]*$/\1/p' | sort -u | grep -c .) ;;
    esac
  elif have apk; then
    ls /var/cache/apk/APKINDEX* /etc/apk/cache/APKINDEX* >/dev/null 2>&1 && _ok=1
    _o=$($TF apk version -l '<' 2>/dev/null | grep -v '^Installed'); fact 'pm apk'
  elif have pacman; then
    ls /var/lib/pacman/sync/*.db >/dev/null 2>&1 && _ok=1
    _o=$($TF pacman -Qu 2>/dev/null); fact 'pm pacman'
  elif have zypper; then
    _all=$($TF zypper --no-refresh -q list-updates 2>/dev/null) && _ok=1
    [ -n "$($TF zypper --no-refresh -q lr -E 2>/dev/null | grep '^ *[0-9]')" ] || _ok=
    _o=$(printf '%s\n' "$_all" | grep '^v '); fact 'pm zypper'
    _sec=$($TF zypper --no-refresh -q list-patches --category security 2>/dev/null | grep -c '| security ')
  fi
  if [ -n "$_o" ]; then fact "pending $(printf '%s\n' "$_o" | wc -l | tr -d ' ')"; fact "security ${_sec:-0}"; printf '%s\n' "$_o" | ev 8; elif [ -n "$_ok" ]; then fact 'pending 0'; fi
  [ -f /var/run/reboot-required ] && { fact reboot 1; line '재시작해야 적용되는 업데이트가 있습니다'; }
}

# --- 5. 로그 관리 ---
u65() {
  cmd 'timedatectl; chronyc sources; ntpq -pn'
  _d=$(running chronyd ntpd systemd-timesyn openntpd ntpsec | head -n 1)
  [ -n "$_d" ] && { fact "daemon $_d"; line "시각 동기화 프로세스: $_d"; }
  _y=
  if have timedatectl; then _y=$($T timedatectl show -p NTPSynchronized --value 2>/dev/null); fi
  if [ "$_y" != yes ] && have chronyc; then
    _c=$($T chronyc -n tracking 2>/dev/null)
    case "$_c" in *'Leap status     : Not synchronised'*) _y=no ;; *'Leap status     : '*) _y=yes ;; esac
    printf '%s\n' "$_c" | grep -E 'Reference ID|Leap status' | ev 2
  fi
  if [ "$_y" != yes ] && have ntpq; then $T ntpq -pn 2>/dev/null | grep -q '^\*' && _y=yes; fi
  [ -n "$_y" ] && { fact "synced $_y"; line "NTP 동기화됨: $_y"; }
}
u66() {
  cmd 'ps -ef | grep syslog; grep -vE "^#" /etc/rsyslog.conf /etc/rsyslog.d/*'
  _d=$(running rsyslogd syslog-ng syslogd | head -n 1); [ -n "$_d" ] && { fact "daemon $_d"; line "로그 프로세스: $_d"; }
  [ -d /var/log/journal ] && { fact journal 1; line '저널이 /var/log/journal 에 남습니다'; }
  cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog.conf 2>/dev/null | grep -E '^[[:space:]]*(\*|auth|authpriv|cron|mail|kern|daemon|user|local[0-7])[.,*]' | head -n 100 | while IFS= read -r _l; do fact "rule $_l"; line "$_l"; done
}
u67() {
  cmd 'sudo ls -lR /var/log'
  have find || { fact partial 1; return; }
  _o=$($TF find /var/log -xdev -type f \( ! -user root -o -perm -0100 -o -perm -0020 -o -perm -0010 -o -perm -0002 -o -perm -0001 -o -perm -4000 -o -perm -2000 \) -exec stat -c '%a %U %G %n' {} \; 2>/dev/null)
  if [ -n "$_o" ]; then
    fact "count $(printf '%s\n' "$_o" | wc -l | tr -d ' ')"
    printf '%s\n' "$_o" | head -n 20 | while IFS= read -r _l; do fact "f $_l"; line "$_l"; done
  fi
  [ -d /var/log ] && fact logdir 1
}

# --- run ---
echo "ESS_KISA=1"
echo "ESS_UID=$(id -u)"
OSNAME=Linux
if [ -r /etc/os-release ]; then OSNAME=$( . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-$NAME}" )
else for _f in /etc/oracle-release /etc/redhat-release /etc/system-release /etc/SuSE-release; do [ -r "$_f" ] && { read -r OSNAME < "$_f"; break; }; done
fi
echo "ESS_OS=$OSNAME"
echo "ESS_KERNEL=$(uname -r 2>/dev/null)"
ENVK=
if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then ENVK=wsl
elif [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then ENVK=container
elif have systemd-detect-virt && systemd-detect-virt -cq 2>/dev/null; then ENVK=container; fi
[ -n "$ENVK" ] && echo "ESS_ENV=$ENVK"
for n in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67; do
  echo "@U-$n"
  ( "u$n"; echo "=ok 1" ) </dev/null 2>/dev/null
done
echo "@END"
