# The one-click fixes of the KISA items (U-nn). Run as root after a few lines that set the chosen values.
# Everything that is changed is first noted in an undo list, so that the whole change can be taken back.
# Plain sh (dash, bash, busybox ash), no awk. Markers: ESS_DID what changed, ESS_SKIP what was left alone,
# ESS_APPLIED + ESS_TXN <folder> (waiting for ESS to confirm), ESS_NOTHING, ESS_ERR_BACKUP.
LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
umask 022
have() { command -v "$1" >/dev/null 2>&1; }
did() { printf 'ESS_DID %s\n' "$*"; }
skip() { printf 'ESS_SKIP %s\n' "$*"; }
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

B=/var/lib/ess/fix
mkdir -p "$B" 2>/dev/null
chmod 700 "$B" 2>/dev/null
B="$B/$(date +%s)-$$"
mkdir "$B" 2>/dev/null || { echo ESS_ERR_BACKUP; exit 0; }
chmod 700 "$B"
: >"$B/undo"
# undo steps run newest first
undo() { { printf '%s\n' "$*"; cat "$B/undo"; } >"$B/undo.new" && mv "$B/undo.new" "$B/undo"; }
# keep <file>: the file as it is now comes back with the undo (a file that is not there yet is removed again)
keep() {
  _k="$B/f$(printf '%s' "$1" | sed 's|/|%|g')"
  [ -e "$_k" ] && return 0
  if [ -e "$1" ]; then cp -p "$1" "$_k" || { echo ESS_ERR_BACKUP; exit 0; }; undo "cp -p $(q "$_k") $(q "$1")"
  else : >"$_k"; undo "rm -f $(q "$1")"; fi
}
real() { readlink -f "$1" 2>/dev/null || echo "$1"; }
# the file in /etc, made from the distribution's copy when it only has that one
vendor() { # vendor <etc file> <vendor file>
  [ -f "$1" ] && return 0
  [ -f "$2" ] || return 1
  keep "$1"; mkdir -p "$(dirname "$1")"; cp "$2" "$1"
}
# edit <file> <sed expression>...: only when it really changes something
edit() {
  _t=$(real "$1"); shift
  [ -f "$_t" ] || return 1
  sed -E "$@" "$_t" >"$B/new" 2>/dev/null || return 1
  # (not cmp: it comes with diffutils, which a small server may not have)
  [ "$(cat "$B/new"; echo .)" = "$(cat "$_t"; echo .)" ] && return 1
  keep "$_t"
  cat "$B/new" >"$_t"
}
# A new line in a PAM password stack goes in front of the whole stack, or right behind the quality check:
# between two other lines it could become the target of a "success=1" jump.
pw_first() { # <file> <line>
  _no=$(grep -nE '^[[:space:]]*-?password[[:space:]]' "$1" | head -n 1 | cut -d: -f1)
  [ -n "$_no" ] && edit "$1" "${_no}i $2"
}
pw_after_quality() { # <file> <line>
  _no=$(grep -nE '^[[:space:]]*password[[:space:]].*pam_(pwquality|cracklib)\.so' "$1" | head -n 1 | cut -d: -f1)
  if [ -n "$_no" ]; then edit "$1" "${_no}a $2"; else pw_first "$1" "$2"; fi
}
# add_line <file> <line>
add_line() {
  _t=$(real "$1")
  keep "$_t"
  [ -f "$_t" ] || { : >"$_t"; chmod 644 "$_t"; }
  [ -s "$_t" ] && [ -n "$(tail -c 1 "$_t")" ] && echo >>"$_t"
  printf '%s\n' "$2" >>"$_t"
}
# conf_set <file> <key> [value]: one "key = value" (or bare "key") line, every earlier one dropped
conf_set() {
  if [ $# -gt 2 ]; then _w="$2 = $3"; else _w=$2; fi
  [ "$(grep -E "^[[:space:]]*$2([[:space:]=]|\$)" "$1" 2>/dev/null)" = "$_w" ] && return 1
  edit "$1" "/^[[:space:]]*$2([[:space:]=]|\$)/d"
  add_line "$1" "$_w"
  did "$1: $_w"
}
# def_set <KEY> <value> in login.defs
def_set() {
  _d=/etc/login.defs
  _now=$(grep -E "^[[:space:]]*$1[[:space:]]" $_d 2>/dev/null | tail -n 1 | { read -r _a _v _r; echo "$_v"; })
  [ "$_now" = "$2" ] && return 0
  edit $_d "/^[[:space:]]*$1[[:space:]]/d"
  add_line $_d "$1 $2"
  did "$_d: $1 $2"
}
logindefs() { vendor /etc/login.defs /usr/etc/login.defs; [ -f /etc/login.defs ]; }

# --- PAM ---
pamf() { for _d in /etc/pam.d /usr/etc/pam.d /usr/lib/pam.d; do [ -f "$_d/$1" ] && { echo "$_d/$1"; return; }; done; }
pam_module() {
  for _d in /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/*/security /usr/lib/*/security; do [ -e "$_d/$1" ] && return 0; done
  return 1
}
by_authselect() { have authselect && authselect current >/dev/null 2>&1; }
by_pamauth() { have pam-auth-update && [ -d /usr/share/pam-configs ] && [ -f /etc/pam.d/common-password ]; }
pam_has() { # pam_has <regex> <service>...
  _re=$1; shift
  for _s in "$@"; do _f=$(pamf "$_s"); [ -n "$_f" ] && grep -qE "$_re" "$_f" 2>/dev/null && return 0; done
  return 1
}
PW_SERVICES="system-auth password-auth common-password system-password passwd"
pw_has() { pam_has "^[[:space:]]*-?password[[:space:]].*$1" $PW_SERVICES; }
# password stacks that may be edited by hand
pw_files() {
  for _s in system-auth password-auth common-password system-password passwd; do
    [ -f "/etc/pam.d/$_s" ] && grep -qE '^[[:space:]]*password[[:space:]].*pam_unix\.so' "/etc/pam.d/$_s" && echo "/etc/pam.d/$_s"
  done | while IFS= read -r _f; do real "$_f"; done | sort -u
}
apt_install() {
  have apt-get || return 1
  [ "${ESS_OFFLINE:-}" = 1 ] && return 1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$1" >"$B/apt.log" 2>&1 </dev/null && return 0
  DEBIAN_FRONTEND=noninteractive apt-get update -q >>"$B/apt.log" 2>&1 </dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$1" >>"$B/apt.log" 2>&1 </dev/null
}
pam_update() { DEBIAN_FRONTEND=noninteractive pam-auth-update --package >"$B/pam.log" 2>&1 </dev/null; }
# our own profile for pam-auth-update (text on stdin)
pam_profile() {
  _p="/usr/share/pam-configs/$1"
  # (undo runs newest first: the profile goes and pam-auth-update rebuilds, then the files from before are put back)
  for _c in common-auth common-account common-password common-session common-session-noninteractive; do [ -f "/etc/pam.d/$_c" ] && keep "/etc/pam.d/$_c"; done
  [ -e "$_p" ] || undo "rm -f $(q "$_p"); DEBIAN_FRONTEND=noninteractive pam-auth-update --package </dev/null"
  cat >"$_p"
}

# --- U-02 ---
has_dictionary() {
  for _d in /usr/share/cracklib/pw_dict /var/cache/cracklib/cracklib_dict /usr/lib/cracklib_dict /usr/lib64/cracklib_dict; do [ -f "$_d.pwd" ] || [ -f "$_d.pwd.gz" ] && return 0; done
  return 1
}
fix_password_rules() {
  # 1. how long a password may be used (accounts made from now on)
  if logindefs; then def_set PASS_MAX_DAYS "$MAXDAYS"; def_set PASS_MIN_DAYS "$MINDAYS"
  else skip "login.defs 가 없어 새 계정의 비밀번호 사용 기간은 설정하지 못했습니다"; fi

  # 2. complexity
  if pw_has 'pam_passwdqc\.so'; then
    skip "pam_passwdqc 를 쓰고 있어 복잡성 규칙은 그대로 두었습니다"
  elif pw_has 'pam_cracklib\.so' && ! by_authselect && ! pw_has 'pam_pwquality\.so'; then
    # the older check takes its rules on the PAM line
    for _f in $(pw_files); do
      edit "$_f" "/^[[:space:]]*password[[:space:]].*pam_cracklib\\.so/{s/[[:space:]]+(minlen|dcredit|lcredit|ocredit)=-?[0-9]+//g;s/[[:space:]]+enforce_for_root//g;s/\$/ minlen=$MINLEN dcredit=-1 lcredit=-1 ocredit=-1 enforce_for_root/;}" && did "$_f: pam_cracklib 에 복잡성 규칙을 넣었습니다"
    done
  else
    if ! pam_module pam_pwquality.so && by_pamauth && have apt-get; then
      keep /etc/pam.d/common-password
      if apt_install libpam-pwquality; then did "libpam-pwquality 패키지를 설치했습니다"
      elif [ "${ESS_OFFLINE:-}" = 1 ]; then skip "폐쇄망 모드라 libpam-pwquality 패키지를 설치하지 않았습니다. 직접 설치한 뒤 다시 누르세요"
      else skip "libpam-pwquality 패키지를 설치하지 못했습니다"; fi
    fi
    if pam_module pam_pwquality.so; then
      _c=/etc/security/pwquality.conf
      vendor $_c /usr/etc/security/pwquality.conf
      mkdir -p /etc/security
      for _d in /etc/security/pwquality.conf.d/*.conf; do
        [ -f "$_d" ] && edit "$_d" '/^[[:space:]]*(minlen|dcredit|lcredit|ocredit)([[:space:]=]|$)/d' && did "$_d 의 겹치는 값을 지웠습니다"
      done
      conf_set $_c minlen "$MINLEN"
      conf_set $_c dcredit -1
      conf_set $_c lcredit -1
      conf_set $_c ocredit -1
      # without cracklib's dictionary every password is refused, and with this line root could not change one either
      if ! has_dictionary && have dnf && [ "${ESS_OFFLINE:-}" != 1 ]; then dnf install -y -q cracklib-dicts >"$B/dnf.log" 2>&1 </dev/null && did "cracklib-dicts 패키지를 설치했습니다"; fi
      if has_dictionary; then conf_set $_c enforce_for_root
      else skip "cracklib 사전이 없어 root 적용(enforce_for_root)은 넣지 않았습니다. 사전(cracklib-dicts)을 설치한 뒤 다시 누르세요"; fi
      # a value written on the PAM line itself wins over the file
      if ! by_authselect; then
        for _f in $(pw_files); do
          edit "$_f" '/^[[:space:]]*password[[:space:]].*pam_pwquality\.so/s/[[:space:]]+(minlen|dcredit|ucredit|lcredit|ocredit|minclass)=-?[0-9]+//g' && did "$_f: pam_pwquality 줄의 겹치는 값을 지웠습니다"
        done
      fi
      if ! pw_has 'pam_(pwquality|cracklib)\.so'; then
        if by_pamauth; then
          keep /etc/pam.d/common-password
          pam_update
          pw_has 'pam_pwquality\.so' || DEBIAN_FRONTEND=noninteractive pam-auth-update --enable pwquality >"$B/pam.log" 2>&1 </dev/null
        elif ! by_authselect; then
          for _f in $(pw_files); do
            pw_first "$_f" 'password    requisite     pam_pwquality.so retry=3'
          done
        fi
        if pw_has 'pam_pwquality\.so'; then did "비밀번호를 바꿀 때 pam_pwquality 검사를 거치게 했습니다"
        else skip "PAM 에 pam_pwquality 를 넣지 못했습니다 (PAM 설정을 직접 확인하세요)"; fi
      fi
    else
      skip "pam_pwquality 모듈이 없어 복잡성 규칙은 설정하지 못했습니다 (libpwquality 패키지를 설치한 뒤 다시 누르세요)"
    fi
  fi

  # 3. do not take an earlier password again
  if ! pam_module pam_pwhistory.so; then
    skip "pam_pwhistory 모듈이 없어 이전 비밀번호 기억은 설정하지 못했습니다"
    return
  fi
  _h=/etc/security/pwhistory.conf
  vendor $_h /usr/etc/security/pwhistory.conf
  if [ -d /etc/security ]; then conf_set $_h remember "$REMEMBER"; conf_set $_h enforce_for_root; fi
  if pw_has 'pam_(pwhistory\.so|unix\.so.*remember=)'; then
    by_authselect && return
    for _f in $(pw_files); do
      edit "$_f" "/^[[:space:]]*password[[:space:]].*pam_(pwhistory|unix)\\.so/s/remember=[0-9]+/remember=$REMEMBER/" && did "$_f: remember=$REMEMBER"
    done
  elif by_authselect; then
    if authselect enable-feature with-pwhistory >"$B/authselect.log" 2>&1; then undo "authselect disable-feature with-pwhistory"; did "authselect: with-pwhistory 를 켰습니다"
    else skip "이 서버의 authselect 프로필에는 with-pwhistory 가 없어 이전 비밀번호 기억은 켜지 못했습니다"; fi
  elif by_pamauth; then
    printf 'Name: ESS password history\nDefault: yes\nPriority: 1023\nPassword-Type: Primary\nPassword:\n\trequisite\t\t\tpam_pwhistory.so remember=%s use_authtok enforce_for_root\nPassword-Initial:\n\trequisite\t\t\tpam_pwhistory.so remember=%s enforce_for_root\n' "$REMEMBER" "$REMEMBER" | pam_profile ess-pwhistory
    pam_update
    if pw_has 'pam_pwhistory\.so'; then did "최근 비밀번호 ${REMEMBER}개를 다시 못 쓰게 했습니다"
    else skip "pam-auth-update 가 PAM 설정을 바꾸지 않았습니다 (직접 고친 흔적이 있으면 건드리지 않습니다)"; fi
  else
    for _f in $(pw_files); do
      _t=
      grep -qE '^[[:space:]]*password[[:space:]].*pam_(pwquality|cracklib)\.so' "$_f" && _t=' use_authtok'
      # the password module below has to take the password that was already typed
      [ -z "$_t" ] && edit "$_f" '/^[[:space:]]*password[[:space:]].*pam_unix\.so/{/use_authtok|try_first_pass|use_first_pass/!s/$/ use_authtok/;}'
      pw_after_quality "$_f" "password    required      pam_pwhistory.so remember=$REMEMBER$_t enforce_for_root" && did "$_f: 최근 비밀번호 ${REMEMBER}개를 다시 못 쓰게 했습니다"
    done
    pw_has 'pam_pwhistory\.so' || skip "이전 비밀번호 기억을 넣을 PAM 파일을 찾지 못했습니다"
  fi
}

# --- U-02, the accounts that exist ---
# the command that sets the minimum age (newer shadow tools no longer have "chage -m": the field is written itself)
min_age_cmd() { # <user> <days or empty>
  if chage --help 2>&1 | grep -q -- '--mindays'; then echo "chage -m ${2:-0} $(q "$1")"
  else
    _re=$(printf '%s' "$1" | sed 's/\./\\./g')
    echo "sed -i -E $(q "s/^($_re:[^:]*:[^:]*:)[^:]*:/\\1$2:/") /etc/shadow"
  fi
}
fix_password_age() {
  have chage || { skip "이 서버에는 chage 가 없어 기존 계정은 바꾸지 못했습니다"; return; }
  _today=$(date +%Y-%m-%d)
  for _a in $ACCOUNTS; do
    _line=
    while IFS= read -r _l; do [ "${_l%%:*}" = "$_a" ] && { _line=$_l; break; }; done </etc/shadow
    [ -n "$_line" ] || { skip "$_a: 그런 계정이 없습니다"; continue; }
    IFS=: read -r _n _hash _last _min _max _rest <<ESS_LINE
$_line
ESS_LINE
    case "$_hash" in ''|'!'*|'*'*) skip "$_a: 비밀번호를 쓰지 않는 계정이라 그대로 두었습니다"; continue ;; esac
    # (0 means "must change at the next login": that stays)
    _day=$_today; [ "$_last" = 0 ] && _day=0
    undo "$(min_age_cmd "$_a" "$_min")"
    undo "chage -d ${_last:--1} -M ${_max:--1} $(q "$_a")"
    if chage -d "$_day" -M "$MAXDAYS" "$_a" && sh -c "$(min_age_cmd "$_a" "$MINDAYS")"; then did "$_a: 최대 ${MAXDAYS}일, 최소 ${MINDAYS}일 (오늘부터 셉니다)"
    else skip "$_a: 사용 기간을 바꾸지 못했습니다"; fi
  done
}

# --- U-03 ---
fix_lockout() {
  pam_module pam_faillock.so || { skip "pam_faillock 모듈이 없습니다. 이 배포판의 잠금 방법(pam_tally2 등)을 직접 설정하세요"; return; }
  _on=
  pam_has '^[[:space:]]*-?auth[[:space:]].*pam_faillock\.so' system-auth password-auth common-auth system-login base-auth sshd login && _on=1
  if [ -z "$_on" ] && ! by_authselect && ! by_pamauth; then
    skip "이 배포판은 PAM 인증 파일을 직접 고쳐야 해서 자동으로 켜지 않습니다"
    return
  fi
  vendor /etc/security/faillock.conf /usr/etc/security/faillock.conf
  mkdir -p /etc/security
  conf_set /etc/security/faillock.conf deny "$DENY"
  conf_set /etc/security/faillock.conf unlock_time "$UNLOCK"
  if ! by_authselect; then
    # values on the PAM lines win over the file
    for _s in system-auth password-auth common-auth system-login base-auth sshd login; do
      [ -f "/etc/pam.d/$_s" ] && edit "/etc/pam.d/$_s" '/pam_faillock\.so/s/[[:space:]]+(deny|unlock_time)=[0-9]+//g' && did "/etc/pam.d/$_s: 겹치는 값을 지웠습니다"
    done
  fi
  [ -n "$_on" ] && return
  if by_authselect; then
    if authselect enable-feature with-faillock >"$B/authselect.log" 2>&1; then undo "authselect disable-feature with-faillock"; did "authselect: with-faillock 을 켰습니다"
    else skip "authselect 가 with-faillock 을 켜지 못했습니다"; fi
  else
    printf 'Name: ESS account lockout (check first)\nDefault: yes\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\t\t\tpam_faillock.so preauth\nAccount-Type: Primary\nAccount:\n\trequired\t\t\tpam_faillock.so\n' | pam_profile ess-faillock
    printf 'Name: ESS account lockout (count failures)\nDefault: yes\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\t\t\tpam_faillock.so authfail\n' | pam_profile ess-faillock-fail
    pam_update
    if grep -qE 'pam_faillock\.so[[:space:]]+preauth' /etc/pam.d/common-auth && grep -qE 'pam_faillock\.so[[:space:]]+authfail' /etc/pam.d/common-auth; then
      did "비밀번호를 ${DENY}번 틀리면 잠기게 했습니다"
    else
      skip "pam-auth-update 가 PAM 설정을 바꾸지 않았습니다 (직접 고친 흔적이 있으면 건드리지 않습니다)"
      sh "$B/undo" >/dev/null 2>&1; : >"$B/undo"
    fi
  fi
}

# --- U-06 ---
in_group() { # in_group <group> <user>
  while IFS=: read -r _gn _gp _gg _gm; do
    [ "$_gn" = "$1" ] && case ",$_gm," in *",$2,"*) return 0 ;; esac
  done </etc/group
  return 1
}
fix_su() {
  _su=$(command -v su) || { skip "su 명령이 없습니다"; return; }
  case "$(real "$_su")" in *busybox*|*bbsuid*) skip "busybox 의 su 는 PAM 을 거치지 않아 자동으로 제한할 수 없습니다"; return ;; esac
  pam_module pam_wheel.so || { skip "pam_wheel 모듈이 없습니다"; return; }
  _f=/etc/pam.d/su
  _src=$(pamf su)
  [ -n "$_src" ] || { skip "su 의 PAM 설정 파일이 없습니다"; return; }
  grep -qE '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+[^#]*pam_wheel\.so' "$_src" && { skip "이미 pam_wheel 로 제한되어 있습니다"; return; }
  grep -qE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+([^#[:space:]]*/)?pam_rootok\.so' "$_src" || { skip "$_src 의 모양이 달라 건드리지 않았습니다"; return; }
  if ! grep -q '^wheel:' /etc/group; then
    if have groupadd; then groupadd wheel; elif have addgroup; then addgroup -S wheel; fi
    grep -q '^wheel:' /etc/group || { skip "wheel 그룹을 만들지 못했습니다"; return; }
    undo "groupdel wheel 2>/dev/null || delgroup wheel"
    did "wheel 그룹을 만들었습니다"
  fi
  for _u in $MEMBERS; do
    [ "$_u" = root ] && continue
    grep -q "^$(printf '%s' "$_u" | sed 's/\./\\./g'):" /etc/passwd || { skip "$_u: 그런 계정이 없습니다"; continue; }
    in_group wheel "$_u" && continue
    if have gpasswd; then gpasswd -a "$_u" wheel >/dev/null 2>&1; elif have usermod; then usermod -aG wheel "$_u"; else addgroup "$_u" wheel; fi
    if in_group wheel "$_u"; then undo "gpasswd -d $(q "$_u") wheel 2>/dev/null || delgroup $(q "$_u") wheel"; did "$_u 를 wheel 그룹에 넣었습니다"
    else skip "$_u 를 wheel 그룹에 넣지 못해 su 제한도 걸지 않았습니다"; return; fi
  done
  vendor $_f "$_src"
  edit $_f '/^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+([^#[:space:]]*\/)?pam_rootok\.so/a auth       required   pam_wheel.so use_uid' && did "$_f: su 는 wheel 그룹만 쓸 수 있게 했습니다"
}

# --- U-11, U-55 ---
nologin_path() { for _p in /usr/sbin/nologin /sbin/nologin /bin/false /usr/bin/false; do [ -x "$_p" ] && { echo "$_p"; return; }; done; }
# no_shell <system|any> <account>...
no_shell() {
  _kind=$1; shift
  _nl=$(nologin_path); [ -n "$_nl" ] || { skip "nologin 쉘이 없습니다"; return; }
  for _a in "$@"; do
    while IFS=: read -r _n _p _u _g _c _h _s; do
      [ "$_n" = "$_a" ] || continue
      if [ "$_u" = 0 ] || { [ "$_kind" = system ] && [ "$_u" -ge 1000 ] && [ "$_u" -lt 65534 ]; }; then skip "$_a: 사람이 쓰는 계정일 수 있어 그대로 두었습니다"; break; fi
      case "$_s" in */nologin|*/false) break ;; esac
      if have usermod; then usermod -s "$_nl" "$_a" 2>/dev/null && { undo "usermod -s $(q "$_s") $(q "$_a")"; did "$_a: 쉘 ${_s:-(비어 있음)} → $_nl"; }
      else edit /etc/passwd "s|^($(printf '%s' "$_a" | sed 's/\./\\./g'):.*:)[^:]*\$|\\1$_nl|" && did "$_a: 쉘 ${_s:-(비어 있음)} → $_nl"; fi
      break
    done </etc/passwd
  done
}

# --- U-13 ---
fix_hash() {
  if logindefs; then def_set ENCRYPT_METHOD "$METHOD"; else skip "login.defs 가 없습니다"; fi
  by_authselect && return
  _low=$(printf '%s' "$METHOD" | tr 'A-Z' 'a-z')
  for _f in $(pw_files); do
    edit "$_f" "/^[[:space:]]*password[[:space:]].*pam_unix\\.so/s/[[:space:]](md5|bigcrypt)([[:space:]]|\$)/ $_low\\2/" && did "$_f: $_low"
  done
}

# --- file permissions ---
# perm <most mode bits> <owners allowed, empty = leave the owner> <file>...
perm() {
  _max=$1; _own=$2; shift 2
  for _f in "$@"; do
    [ -f "$_f" ] || continue
    _s=$(stat -L -c '%a %U' "$_f" 2>/dev/null) || continue
    _m=${_s% *}; _o=${_s#* }
    _t=$(real "$_f")
    _new=$(printf '%o' $((0$_m & 0$_max)))
    _chown=
    if [ -n "$_own" ]; then case " $_own " in *" $_o "*) ;; *) _chown=1 ;; esac; fi
    [ "$_new" = "$_m" ] && [ -z "$_chown" ] && continue
    # (undo runs newest first: the owner first, then the mode, because changing the owner clears set-id bits)
    undo "chmod $_m $(q "$_t")"
    if [ -n "$_chown" ]; then
      undo "chown $(q "$_o") $(q "$_t")"
      if chown root "$_t" 2>/dev/null; then did "$_t: 소유자 $_o → root"; else skip "$_t: 소유자를 바꾸지 못했습니다"; fi
    fi
    if chmod "$_new" "$_t" 2>/dev/null; then [ "$_new" = "$_m" ] || did "$_t: 권한 $_m → $_new"; else skip "$_t: 권한을 바꾸지 못했습니다"; fi
  done
}
startup_files() { for _f in /etc/rc.local /etc/rc.d/rc.local /etc/init.d/* /etc/rc.d/init.d/* /etc/rc?.d/* /etc/local.d/* /etc/systemd/system/* /etc/systemd/system/*/*; do [ -f "$_f" ] && perm 7775 root "$_f"; done; }
login_accounts() { # name:uid:home of root and of the accounts that can log in
  while IFS=: read -r _n _p _u _g _c _h _s; do
    case "$_u" in ''|*[!0-9]*) continue ;; esac
    if [ "$_n" != root ]; then case "$_s" in ''|*/sh|*/bash|*/zsh|*/ksh|*/csh|*/tcsh|*/fish|*/dash|*/ash|*/rbash|*/mksh) ;; *) continue ;; esac; fi
    echo "$_n:$_u:$_h"
  done </etc/passwd
}
fix_env_files() {
  login_accounts | while IFS=: read -r _n _u _h; do
    [ -d "$_h" ] && [ "$_h" != / ] || continue
    for _x in .profile .kshrc .cshrc .bashrc .bash_profile .bash_login .bash_logout .login .exrc .netrc .zshrc .zprofile; do
      [ -f "$_h/$_x" ] || continue
      # a link could point anywhere, and whoever owns the home folder chooses where
      [ -L "$_h/$_x" ] && { skip "$_h/$_x: 링크라서 건드리지 않았습니다"; continue; }
      _o=$(stat -c '%U' "$_h/$_x" 2>/dev/null)
      case "$_o" in "$_n"|root) perm 7755 "" "$_h/$_x" ;; *) perm 7755 "$_n root" "$_h/$_x" ;; esac
    done
  done
}
fix_world_writable() {
  have find || { skip "find 가 없습니다"; return; }
  find /etc /usr /bin /sbin /lib /lib64 /boot /root -xdev -type f -perm -0002 2>/dev/null | head -n 200 | while IFS= read -r _f; do perm 7775 "" "$_f"; done
}
fix_homes() {
  login_accounts | while IFS=: read -r _n _u _h; do
    [ -d "$_h" ] && [ ! -L "$_h" ] || continue
    case "$_h" in /|/bin|/sbin|/usr|/usr/*|/etc|/etc/*|/var|/dev|/proc|/sys|/tmp|/var/tmp) continue ;; esac
    _s=$(stat -c '%a %U' "$_h" 2>/dev/null) || continue
    _m=${_s% *}; _o=${_s#* }
    if [ $((0$_m & 2)) != 0 ]; then
      undo "chmod $_m $(q "$_h")"
      chmod o-w "$_h" && did "$_h: 다른 사용자 쓰기 권한을 뺐습니다"
    fi
    if [ "$_o" != "$_n" ]; then
      case "$_h" in
        /home/*) undo "chown $(q "$_o") $(q "$_h")"; chown "$_n" "$_h" && did "$_h: 소유자 $_o → $_n" ;;
        *) skip "$_h: 소유자가 $_o 입니다. /home 밖의 폴더라 주인은 바꾸지 않았습니다" ;;
      esac
    fi
  done
}
fix_cron() {
  if [ "$BINS" = yes ]; then
    for _x in crontab at; do _p=$(command -v $_x) && perm 750 "" "$_p"; done
  fi
  perm 640 root /etc/crontab /etc/cron.d/* /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny
  perm 640 "" /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/cron/tabs/* /var/spool/at/* /var/spool/cron/atjobs/* /etc/crontabs/*
}
fix_logs() {
  have find || { skip "find 가 없습니다"; return; }
  find /var/log -xdev -type f -user root \( -perm -0100 -o -perm -0020 -o -perm -0010 -o -perm -0002 -o -perm -0001 -o -perm -4000 -o -perm -2000 \) 2>/dev/null | head -n 500 | while IFS= read -r _f; do perm 644 "" "$_f"; done
  _c=$(find /var/log -xdev -type f ! -user root 2>/dev/null | wc -l | tr -d ' ')
  [ "$_c" = 0 ] || skip "root 가 아닌 계정이 주인인 로그 ${_c}개는 그대로 두었습니다. 주인을 바꾸면 그 서비스가 로그를 쓰지 못합니다"
}

# --- U-30 ---
fix_umask() {
  if logindefs; then def_set UMASK "$UMASK"; fi
  for _f in /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/bash/bashrc /etc/csh.cshrc /etc/csh.login; do
    [ -f "$_f" ] || continue
    for _w in $(grep -vE '^[[:space:]]*#' "$_f" | grep -oE 'umask[[:space:]]+[0-7]{2,4}' | grep -oE '[0-7]+$' | sort -u); do
      [ $((0$_w & 022)) = 18 ] && continue
      edit "$_f" "/^[[:space:]]*#/!s/(umask[[:space:]]+)$_w([^0-7]|\$)/\\1$UMASK\\2/g" && did "$_f: umask $_w → $UMASK"
    done
  done
  if [ -d /etc/profile.d ]; then
    _f=/etc/profile.d/ess-umask.sh
    if [ "$(cat $_f 2>/dev/null)" != "umask $UMASK" ]; then keep $_f; echo "umask $UMASK" >$_f; chmod 644 $_f; did "$_f: umask $UMASK"; fi
  fi
}

# --- services ---
has_systemd() { have systemctl && [ -d /run/systemd/system ]; }
off_units() {
  _any=
  for _u in "$@"; do
    if has_systemd; then
      _a=; systemctl is-active --quiet "$_u" 2>/dev/null && _a=1
      _e=$(systemctl is-enabled "$_u" 2>/dev/null)
      [ -n "$_a" ] || [ "$_e" = enabled ] || continue
      [ -n "$_a" ] && undo "systemctl start $_u"
      [ "$_e" = enabled ] && undo "systemctl enable $_u"
      systemctl disable --now "$_u" >/dev/null 2>&1
      [ -n "$_a" ] && systemctl stop "$_u" >/dev/null 2>&1
      if systemctl is-active --quiet "$_u" 2>/dev/null; then skip "$_u 를 끄지 못했습니다"; else did "$_u 를 끄고 부팅 때도 켜지지 않게 했습니다"; _any=1; fi
    elif have rc-service; then
      _s=${_u%.service}
      case "$_u" in *.socket) continue ;; esac
      rc-service "$_s" status >/dev/null 2>&1 || continue
      undo "rc-service $_s start"
      rc-service "$_s" stop >/dev/null 2>&1
      if rc-update del "$_s" default >/dev/null 2>&1; then undo "rc-update add $_s default"; fi
      did "$_s 를 껐습니다"; _any=1
    fi
  done
  [ -n "$_any" ] || skip "끌 수 있는 서비스를 찾지 못했습니다. inetd·xinetd 가 띄우거나 직접 실행한 프로세스일 수 있으니 확인하세요"
}
on_unit() { # the first of these that is installed
  for _u in "$@"; do
    if has_systemd; then
      systemctl cat "$_u" >/dev/null 2>&1 || continue
      _e=$(systemctl is-enabled "$_u" 2>/dev/null)
      _a=; systemctl is-active --quiet "$_u" 2>/dev/null && _a=1
      [ "$_e" = enabled ] || undo "systemctl disable $_u"
      [ -n "$_a" ] || undo "systemctl stop $_u"
      systemctl enable --now "$_u" >/dev/null 2>&1
      if systemctl is-active --quiet "$_u" 2>/dev/null; then did "$_u 를 켰습니다"; else skip "$_u 를 켜지 못했습니다"; fi
      return
    elif have rc-service; then
      _s=${_u%.service}
      rc-service -e "$_s" 2>/dev/null || continue
      rc-service "$_s" status >/dev/null 2>&1 || undo "rc-service $_s stop"
      rc-service "$_s" start >/dev/null 2>&1
      rc-update add "$_s" default >/dev/null 2>&1 && undo "rc-update del $_s default"
      did "$_s 를 켰습니다"
      return
    fi
  done
  skip "설치된 서비스가 없습니다. 먼저 패키지를 설치하세요"
}

# --- others ---
fix_vrfy() {
  have postconf && [ -f /etc/postfix/main.cf ] || { skip "postfix 설정을 찾지 못했습니다"; return; }
  undo "postfix reload"
  keep /etc/postfix/main.cf
  postconf -e disable_vrfy_command=yes && did "postfix: disable_vrfy_command = yes"
  postfix reload >/dev/null 2>&1 || skip "postfix 를 다시 읽히지 못했습니다"
}
fix_ftpusers() {
  _any=
  for _f in /etc/ftpusers /etc/ftpd/ftpusers /etc/vsftpd.ftpusers /etc/vsftpd/ftpusers; do
    [ -f "$_f" ] || continue
    _any=1
    grep -qE '^[[:space:]]*root[[:space:]]*$' "$_f" && continue
    add_line "$_f" root; did "$_f: root 를 넣었습니다"
  done
  [ -n "$_any" ] || skip "ftpusers 파일이 없습니다"
}
fix_pwconv() {
  have pwconv || { skip "pwconv 가 없습니다"; return; }
  keep /etc/passwd; keep /etc/shadow
  pwconv && did "비밀번호를 /etc/shadow 로 옮겼습니다"
}

# --- U-62 ---
# The warning goes under what is already there (Debian's issue.net holds the system's name, for example).
fix_banner() {
  for _f in /etc/motd /etc/issue.net; do
    [ -f "$_f" ] && grep -qiE 'unauthori[sz]|authori[sz]ed|warning|prohibit|monitor|forbidden|legal|경고|허가|권한이 없|비인가|불법|금지|모니터링' "$_f" && continue
    _t=$(real "$_f")
    # (the file itself, not a link to it: taking it back must leave the link)
    keep "$_t"
    { [ -s "$_t" ] && echo
      echo '*** 경고 / WARNING ***'
      echo '허가받지 않은 사용자의 접속을 금지합니다. 모든 접속과 작업은 기록되며 감시될 수 있습니다.'
      echo 'This system is for authorized use only. Unauthorized access is prohibited, and all activity may be monitored and recorded.'
    } >>"$_t" && chmod 644 "$_t" && did "$_f: 경고 문구를 넣었습니다"
  done
  if have vsftpd || have proftpd || have pure-ftpd || have postfix || have sendmail || have exim || have exim4; then
    skip "FTP·메일 서비스의 접속 문구는 바꾸지 않았습니다. 그 서비스의 설정에서 경고 문구를 넣어 주세요"
  fi
}

# --- end: nothing changed, or wait for ESS to log in again and confirm ---
finish() {
  if [ ! -s "$B/undo" ]; then rm -rf "$B"; echo ESS_NOTHING; return; fi
  {
    printf '#!/bin/sh\nB=%s\nPATH=%s\nexport PATH\n' "$(q "$B")" "$(q "$PATH")"
    printf '%s\n' 'if [ "${1:-}" = delayed ]; then sleep "${2:-150}"; [ -f "$B/ok" ] && exit 0; fi' \
      '[ -f "$B/rolled" ] && exit 0' ': >"$B/rolled"' 'sh "$B/undo" >"$B/undo.log" 2>&1'
  } >"$B/rollback.sh"
  chmod 700 "$B/rollback.sh"
  if have setsid; then _ss=setsid; else _ss=; fi
  if have nohup; then _nh=nohup; else _nh=; fi
  $_nh $_ss sh "$B/rollback.sh" delayed </dev/null >/dev/null 2>&1 &
  echo "ESS_TXN $B"
  echo ESS_APPLIED
}
