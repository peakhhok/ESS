#!/bin/sh
# run-vm.sh LABEL SERVE_DIR [VARIANT]: boots that distribution's cloud image under KVM, has it run guest.sh with the binaries
# in SERVE_DIR (guest.sh; with a VARIANT, variant.sh), and leaves the serial console in ./console.log. Needs root, qemu and cloud-localds.
set -e
here=$(cd "$(dirname "$0")" && pwd)
label=$1; serve=$2; variant=$3
line=$(sed -n "s/^$label  *//p" "$here/images.txt")
[ -n "$line" ] || { echo "no image for $label"; exit 2; }
url=${line%% *}
cpu=host
for o in ${line#"$url"}; do
  case "$o" in
    # Linux 3.13 and 4.4 stop at boot (BUG in text_poke) with the runner's own CPU model
    cpu=*) cpu=${o#cpu=} ;;
  esac
done
get() { curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors "$@"; }
case "$url" in *SHA256SUMS)
  real=$(get -o sums -w '%{url_effective}' "$url")
  url=${real%/*}/$(sed -n 's/^[0-9a-f]*[ *]*\(.*\.qcow2\)$/\1/p' sums | head -n 1) ;;
esac
echo "image: $url"
get -o base.img "$url"
format=$(qemu-img info base.img | sed -n 's/^file format: //p')
# room for the packages the tests need, and never smaller than the image itself (Oracle's are 37 GB: cut short, the
# machine does not find its root volume)
size=$(qemu-img info --output=json base.img | python3 -c 'import json,sys; print(max(25 << 30, json.load(sys.stdin)["virtual-size"] + (5 << 30)))')
qemu-img create -q -f qcow2 -F "$format" -b base.img disk.qcow2 "$size"
if [ -n "$variant" ]; then
  # "services", "lived" and "offline" have scripts of their own; every other condition is variant.sh's
  script=$here/variant.sh; [ -f "$here/$variant.sh" ] && script=$here/$variant.sh
  { head -n 1 "$script"; echo "ESSCOND=$variant"; tail -n +2 "$script"; } > user-data
else cp "$here/guest.sh" user-data; fi
printf 'instance-id: ess-%s\nlocal-hostname: ess-%s\n' "$label" "$label" > meta-data
cloud-localds seed.iso user-data meta-data
python3 -m http.server 8000 --directory "$serve" >/dev/null 2>&1 &
web=$!
: > console.log
qemu-system-x86_64 -enable-kvm -cpu "$cpu" -smp 2 -m 4096 -display none -monitor none -serial file:console.log \
  -drive file=disk.qcow2,if=virtio -drive file=seed.iso,if=virtio,format=raw \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 &
vm=$!
t=0
# a run under a condition takes 5 to 30 minutes, and says every few minutes how far it is (ESSNOTE lines): silent for
# 8 minutes, it has hung
wait=2700; [ -n "$variant" ] && wait=2100
notes=0; heard=0
while [ $t -lt $wait ] && kill -0 $vm 2>/dev/null; do
  grep -aq ESSDONE console.log && break
  # a machine that has not even started the script after 10 minutes is not going to
  [ $t -ge 600 ] && ! grep -aq ESSSTART console.log && break
  if [ -n "$variant" ]; then
    n=$(grep -ac 'ESSSTART\|ESSNOTE' console.log || true)
    if [ "$n" != "$notes" ]; then notes=$n; heard=$t
    elif [ $((t-heard)) -ge 480 ] && [ "$notes" != 0 ]; then echo "stalled: nothing new for 480 seconds"; break; fi
  fi
  sleep 10; t=$((t+10))
done
grep -a -o 'ESSNOTE .*' console.log | cut -c1-200 | tail -n 40 || true
kill $vm $web 2>/dev/null || true
echo "ran $t seconds"
