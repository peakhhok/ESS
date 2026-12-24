#!/bin/sh
# Run the KISA check script (crates/ess-ssh/src/kisa.sh) inside a distribution's container image and make sure that
# every one of the 67 items runs to its end there, as root and as an ordinary user, without the shell complaining.
#   scripts/kisa-distro.sh alpine:latest
set -eu
image=$1
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# as the app runs it, but with the items' complaints kept
sed 's|) </dev/null 2>/dev/null$|) </dev/null|' "$here/crates/ess-ssh/src/kisa.sh" >"$work/kisa.sh"
fail=0
for user in 0 65534; do
  docker run --rm -i --user "$user" "$image" sh <"$work/kisa.sh" >"$work/out" 2>"$work/err" || { echo "uid $user: the script ended with $?"; fail=1; }
  done_items=$(grep -c '^=ok 1$' "$work/out" || true)
  echo "uid $user: $done_items of 67 items, $(grep -c . "$work/out") lines"
  [ "$done_items" = 67 ] || { fail=1; cat "$work/out"; }
  grep -q '^@END$' "$work/out" || { echo "uid $user: did not reach the end"; fail=1; }
  # words a shell uses when the script itself is wrong or a tool is missing
  if grep -E 'syntax error|not found|unexpected|[Bb]ad substitution|[Ii]llegal|unrecognized option|invalid option|unknown (option|predicate)|parameter not set' "$work/err"; then
    echo "uid $user: the shell complained (above)"; fail=1
  fi
done
exit $fail
