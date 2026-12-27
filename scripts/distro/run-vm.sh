#!/bin/sh
# run-vm.sh LABEL SERVE_DIR: boots that distribution's cloud image under KVM, has it run guest.sh with the binaries
# in SERVE_DIR, and leaves the serial console in ./console.log. Needs root, qemu and cloud-localds.
set -e
here=$(cd "$(dirname "$0")" && pwd)
label=$1; serve=$2
url=$(sed -n "s/^$label  *//p" "$here/images.txt")
[ -n "$url" ] || { echo "no image for $label"; exit 2; }
get() { curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors "$@"; }
case "$url" in *SHA256SUMS)
  real=$(get -o sums -w '%{url_effective}' "$url")
  url=${real%/*}/$(sed -n 's/^[0-9a-f]*[ *]*\(.*\.qcow2\)$/\1/p' sums | head -n 1) ;;
esac
echo "image: $url"
get -o base.img "$url"
format=$(qemu-img info base.img | sed -n 's/^file format: //p')
qemu-img create -q -f qcow2 -F "$format" -b base.img disk.qcow2 25G
cp "$here/guest.sh" user-data
printf 'instance-id: ess-%s\nlocal-hostname: ess-%s\n' "$label" "$label" > meta-data
cloud-localds seed.iso user-data meta-data
python3 -m http.server 8000 --directory "$serve" >/dev/null 2>&1 &
web=$!
: > console.log
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 -display none -monitor none -serial file:console.log \
  -drive file=disk.qcow2,if=virtio -drive file=seed.iso,if=virtio,format=raw \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 &
vm=$!
t=0
while [ $t -lt 2700 ] && kill -0 $vm 2>/dev/null; do
  grep -aq ESSDONE console.log && break
  # a machine that has not even started the script after 10 minutes is not going to
  [ $t -ge 600 ] && ! grep -aq ESSSTART console.log && break
  sleep 10; t=$((t+10))
done
kill $vm $web 2>/dev/null || true
echo "ran $t seconds"
