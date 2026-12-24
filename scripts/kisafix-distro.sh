#!/bin/sh
# Apply the report's KISA fixes (crates/ess-ssh/src/kisafix.sh) inside a distribution's container image and check
# what a person would check: weak and reused passwords are refused, a right password still works, the account
# locks after wrong ones, su is limited - and that taking the changes back leaves /etc exactly as it was.
#   scripts/kisafix-distro.sh debian:12
set -eu
image=$1
here=$(cd "$(dirname "$0")/.." && pwd)
fix_sh=$here/crates/ess-ssh/src/kisafix.sh
work=$(mktemp -d)
c=$(docker run -d --rm "$image" sleep 1800)
trap 'docker rm -f "$c" >/dev/null 2>&1; rm -rf "$work"' EXIT
# (behind a proxy with its own certificate authority: CA=/path/to/bundle)
if [ -n "${CA:-}" ]; then
  docker cp "$CA" "$c:/tmp/extra-ca.crt"
  docker exec "$c" sh -c 'for d in /etc/pki/ca-trust/source/anchors /etc/ca-certificates/trust-source/anchors; do [ -d $d ] && cp /tmp/extra-ca.crt $d/; done
    command -v update-ca-trust >/dev/null && update-ca-trust extract
    [ -f /etc/alpine-release ] && cat /tmp/extra-ca.crt >>/etc/ssl/certs/ca-certificates.crt; true' >/dev/null 2>&1
fi
fail=0
bad() { echo "FAIL: $*"; fail=1; }
good() { echo "  ok: $*"; }
dx() { docker exec -i "$c" sh -c "$1"; }
stack() { dx "cat /etc/pam.d/* 2>/dev/null | grep -qE '$1'"; }

# --- make the image look like a server with two people on it ---
docker exec -i "$c" sh -s <<'EOF' >"$work/prepare.log" 2>&1 || { tail -20 "$work/prepare.log"; exit 1; }
set -e
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q; apt-get install -y -q passwd login procps
elif command -v dnf >/dev/null; then
  dnf install -y -q shadow-utils util-linux findutils
  dnf install -y -q passwd || true
  # as on an installed server (the UBI images have no authselect to install: there the files are edited)
  if dnf install -y -q authselect; then authselect select sssd --force 2>/dev/null || authselect select minimal --force; fi
elif command -v pacman >/dev/null; then
  pacman -Sy --noconfirm --needed shadow util-linux libpwquality
elif command -v apk >/dev/null; then
  apk add --no-cache shadow
elif command -v zypper >/dev/null; then
  zypper -n in shadow util-linux
fi
for u in alice bob; do
  useradd -m -s /bin/sh $u 2>/dev/null || adduser -D -s /bin/sh $u
  echo "$u:Start-Pw-9!x" | chpasswd
done
EOF
pm=$(dx 'for p in apt-get dnf pacman apk zypper; do command -v $p >/dev/null && { echo $p; break; }; done')
has_pam=$(dx '[ -f /etc/pam.d/su ] || [ -f /usr/lib/pam.d/su ] || [ -f /usr/etc/pam.d/su ] && echo 1 || true')

snapshot() {
  dx 'cd /etc && find . -type f ! -path "./ld.so.cache" ! -name "*.cache" ! -name "*-" ! -path "./pam.d/*.pam-*" -exec sh -c '\''for f; do printf "%s %s %s\n" "$(stat -c "%a %U" "$f")" "$(md5sum <"$f" | cut -c1-32)" "$f"; done'\'' sh {} + | sort -k4'
}
authsel() { dx 'cd /etc/authselect 2>/dev/null && for f in *; do [ -f "$f" ] && { echo "== $f"; grep -v "^#" "$f"; }; done; true'; }
snapshot >"$work/before"
authsel >"$work/auth.before"

txns=
# fix <function call> NAME=value...
fix() {
  call=$1; shift
  { for v in "$@"; do printf "%s='%s'\n" "${v%%=*}" "${v#*=}"; done; cat "$fix_sh"; printf '%s\nfinish\n' "$call"; } | docker exec -i "$c" sh >"$work/out" 2>&1 || bad "$call ended with an error"
  echo "== $call"
  grep -E '^ESS_' "$work/out" | sed 's/^/     /'
  # anything a shell says about the script itself
  if grep -E 'syntax error|: not found|command not found|unexpected|[Bb]ad substitution|unrecognized option|invalid option|parameter not set' "$work/out"; then bad "$call: the shell complained"; fi
  grep -qE '^ESS_(APPLIED|NOTHING)$' "$work/out" || { bad "$call did not finish"; cat "$work/out"; }
  t=$(grep '^ESS_TXN ' "$work/out" | cut -d' ' -f2 || true)
  if [ -n "$t" ]; then txns="$t $txns"; dx ": >'$t/ok'"; fi
}

fix fix_password_rules MINLEN=10 MAXDAYS=90 MINDAYS=1 REMEMBER=4
cp "$work/out" "$work/pw.out"
fix fix_password_age MAXDAYS=90 MINDAYS=1 ACCOUNTS=alice
fix fix_hash METHOD=SHA512
fix fix_lockout DENY=4 UNLOCK=600
cp "$work/out" "$work/lock.out"
fix fix_su MEMBERS=alice
cp "$work/out" "$work/su.out"
fix fix_umask UMASK=022
fix 'perm 644 root /etc/passwd'
fix 'perm 400 root /etc/shadow'
fix fix_cron BINS=yes
fix fix_env_files
fix fix_homes
fix fix_world_writable
fix fix_logs
fix fix_banner
fix fix_banner
fix startup_files
fix fix_ftpusers
fix 'no_shell system games daemon'
fix 'off_units nfs-server.service'
fix 'on_unit rsyslog.service'

echo "== what a person would notice (package manager: $pm)"
# set_pw <user> <new password>: as root, through PAM, as `passwd user` does
set_pw() { printf '%s\n%s\n' "$2" "$2" | docker exec -i "$c" passwd "$1" >"$work/pw.log" 2>&1; }
dx 'command -v passwd >/dev/null' && have_passwd=1 || have_passwd=
if [ -n "$has_pam" ] && [ -n "$have_passwd" ]; then
  if stack 'pam_(pwquality|cracklib)'; then
    if set_pw bob 'abc'; then bad "a weak password was taken"; else good "a weak password is refused"; fi
    if set_pw bob 'First-Long-Pass-71'; then good "a strong password is taken"; else bad "a strong password was refused"; cat "$work/pw.log"; fi
  elif [ "$pm" = apt-get ] || [ "$pm" = dnf ]; then bad "no pam_pwquality in the stack"; fi
  if stack '^[[:space:]]*password.*pam_pwhistory'; then
    set_pw bob 'History-Long-Pass-33' || { bad "a password was refused"; cat "$work/pw.log"; }
    set_pw bob 'Second-Long-Pass-82' || { bad "second password refused"; cat "$work/pw.log"; }
    if set_pw bob 'History-Long-Pass-33'; then bad "an earlier password was taken again"; else good "an earlier password is refused"; fi
  elif [ "$pm" = apt-get ] || [ "$pm" = dnf ]; then bad "no pam_pwhistory in the stack"; fi
fi

# try_su <from user> <to user> <password>
try_su() { printf '%s\n' "$3" | docker exec -i -u "$1" "$c" su "$2" -c true >"$work/su.log" 2>&1; }
if [ -n "$has_pam" ]; then
  if grep -q 'ESS_DID .*su 는 wheel' "$work/su.out"; then
    if try_su alice bob 'Second-Long-Pass-82' || try_su alice bob 'Start-Pw-9!x'; then good "a wheel member can still su with the right password"; else bad "a wheel member cannot su"; cat "$work/su.log"; fi
    if try_su bob alice 'Start-Pw-9!x'; then bad "someone outside wheel could su"; else good "someone outside wheel cannot su"; fi
  elif [ "$pm" = apt-get ] || [ "$pm" = dnf ] || [ "$pm" = pacman ]; then bad "su was not limited"; fi
  # (Arch's su has its own short stack that lockout does not go through: nothing to try there)
  if stack '^[[:space:]]*-?auth.*pam_faillock' && dx 'cat /etc/pam.d/su 2>/dev/null | grep -qE "^(@include|auth)[[:space:]].*(system-auth|common-auth)"'; then
    dx 'echo "bob:Right-Pass-55!z" | chpasswd; faillock --user bob --reset' || true
    if try_su alice bob 'Right-Pass-55!z'; then good "the right password still works"; else bad "the right password does not work"; cat "$work/su.log"; fi
    n=0; while [ $n -lt 5 ]; do try_su alice bob wrong-password && bad "a wrong password was accepted"; n=$((n + 1)); done
    if try_su alice bob 'Right-Pass-55!z'; then bad "the account did not lock"; else good "the account locks after wrong passwords"; fi
    dx 'faillock --user bob --reset' || true
    if try_su alice bob 'Right-Pass-55!z'; then good "and can be unlocked"; else bad "it stays locked after a reset"; fi
  elif [ "$pm" = apt-get ] || { [ "$pm" = dnf ] && dx 'command -v authselect >/dev/null'; }; then bad "no lockout in the stack"; fi
fi

echo "== taking it all back"
for t in $txns; do
  dx "rm -f '$t/ok'; sh '$t/rollback.sh'" || bad "rollback of $t"
  dx "cat '$t/undo.log' 2>/dev/null" | grep -v '^$' | head -5 | sed 's/^/     undo: /'
done
# (the passwords set by the checks above are not part of a fix)
snapshot >"$work/after"
# authselect writes its own files again (with the time in their first line): compare what they say
grep -vE '(/shadow|/opasswd(\.old)?|\./authselect/[a-z.-]+)$' "$work/before" >"$work/b2"
grep -vE '(/shadow|/opasswd(\.old)?|\./authselect/[a-z.-]+)$' "$work/after" >"$work/a2"
authsel >"$work/auth.after"
diff "$work/auth.before" "$work/auth.after" >/dev/null || { bad "the authselect files say something else now"; diff "$work/auth.before" "$work/auth.after" | head; }
if diff "$work/b2" "$work/a2" >"$work/diff"; then good "/etc is as it was"; else
  # an installed package leaves its own new files behind; files that existed before must be unchanged
  if grep '^<' "$work/diff" >/dev/null; then bad "files differ after the rollback"; cat "$work/diff"; else good "/etc files are as they were ($(grep -c '^>' "$work/diff") new files from installed packages)"; fi
fi
# the accounts themselves: the aging of alice is as before
dx 'grep "^alice:" /etc/shadow | cut -d: -f4,5'
exit $fail
