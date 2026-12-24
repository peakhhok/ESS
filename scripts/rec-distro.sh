#!/bin/sh
# Run the status recorder (crates/ess-ssh/src/rec.sh) twice inside a distribution's container image and make sure
# that it writes two complete lines there without the shell complaining.
#   scripts/rec-distro.sh alpine:latest
set -eu
image=$1
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{
  echo 'd=$(mktemp -d) || exit 1'
  # a slim container may run nothing but this shell, and it can be under the 1 MB the recorder starts listing at
  printf '%s\n' 'ballast=$(head -c 3000000 /dev/zero | tr "\0" a)'
  echo 'cat >"$d/rec.sh" <<'"'"'ESS_REC_EOF'"'"
  cat "$here/crates/ess-ssh/src/rec.sh"
  echo 'ESS_REC_EOF'
  echo 'for now in 1060 1120; do ESS_REC_DIR=$d ESS_REC_NOW=$now ESS_REC_DAY=20260101 sh "$d/rec.sh" || exit 1; sleep 1; done'
  echo 'cat "$d/20260101.tsv"'
} >"$work/run.sh"
docker run --rm -i "$image" sh <"$work/run.sh" >"$work/out" 2>"$work/err" || { echo "the recorder ended with $?"; cat "$work/err"; exit 1; }
cat "$work/out"
fail=0
[ ! -s "$work/err" ] || { echo "the shell complained:"; cat "$work/err"; fail=1; }
[ "$(grep -c '^R1' "$work/out")" = 2 ] || { echo "not two lines"; fail=1; }
tab=$(printf '\t')
while IFS= read -r line; do
  [ "$(printf '%s\n' "$line" | tr -cd "$tab" | wc -c)" = 15 ] || { echo "not 16 fields"; fail=1; }
  # total memory, the processes using most of it
  [ "$(printf '%s\n' "$line" | cut -f7)" -gt 0 ] || { echo "no memory figure"; fail=1; }
  [ "$(printf '%s\n' "$line" | cut -f16)" != - ] || { echo "no process was listed"; fail=1; }
done <"$work/out"
exit $fail
