#!/bin/sh
# run-vm.sh LABEL SERVE_DIR: boots that distribution's cloud image under KVM, has it run guest.sh with the binaries
# in SERVE_DIR, and leaves the serial console in ./console.log. Needs root, qemu and cloud-localds.
set -e
here=$(cd "$(dirname "$0")" && pwd)
label=$1; serve=$2
line=$(sed -n "s/^$label  *//p" "$here/images.txt")
[ -n "$line" ] || { echo "no image for $label"; exit 2; }
url=${line%% *}
cpu=host; disk="-drive file=disk.qcow2,if=virtio"; prep=
for o in ${line#"$url"}; do
  case "$o" in
    # Linux 3.13 and 4.4 stop at boot (BUG in text_poke) with the runner's own CPU model
    cpu=*) cpu=${o#cpu=} ;;
    prep=*) prep=${o#prep=} ;;
    # Oracle's images only find their root volume behind a SCSI controller
    disk=scsi) disk="-device virtio-scsi-pci,id=scsi0 -drive file=disk.qcow2,if=none,id=root -device scsi-hd,drive=root,bootindex=1" ;;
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
qemu-img create -q -f qcow2 -F "$format" -b base.img disk.qcow2 25G
# Oracle's templates only activate their volume group on the disk they were made on (LVM devices file, also inside
# the initramfs), and are not set up for a serial console and a seed disk everywhere: both are put right here.
if [ "$prep" = oracle ]; then
  modprobe nbd max_part=16
  qemu-nbd -c /dev/nbd0 disk.qcow2
  sleep 2; partprobe /dev/nbd0 || true; sleep 1
  lsblk -o NAME,SIZE,FSTYPE,LABEL /dev/nbd0
  vg=; off=
  if command -v vgchange >/dev/null 2>&1 && pvs --devices /dev/nbd0p1,/dev/nbd0p2,/dev/nbd0p3 --noheadings -o vg_name >vgs 2>/dev/null; then vg=$(tr -d ' ' < vgs | grep -v '^$' | head -n 1); fi
  mkdir -p mnt
  if [ -n "$vg" ]; then
    vgchange --devices /dev/nbd0p1,/dev/nbd0p2,/dev/nbd0p3 -ay "$vg"; off=$vg
    mount -o nouuid "/dev/$vg/lv_root" mnt
  else
    for part in /dev/nbd0p3 /dev/nbd0p2 /dev/nbd0p1; do mount -o nouuid "$part" mnt 2>/dev/null && [ -d mnt/etc ] && break; umount mnt 2>/dev/null || true; done
  fi
  [ -d mnt/etc ] || { echo "could not open the image"; exit 1; }
  boot=$(awk '$2 == "/boot" {print $1}' mnt/etc/fstab)
  case "$boot" in UUID=*) boot=$(blkid -U "${boot#UUID=}") ;; esac
  [ -z "$boot" ] || mount -o nouuid "$boot" mnt/boot 2>/dev/null || mount "$boot" mnt/boot
  for d in dev proc sys; do mount --bind /$d mnt/$d; done
  echo "devices file:"; cat mnt/etc/lvm/devices/system.devices 2>/dev/null || echo none
  grep -h -E 'console|CMDLINE' mnt/etc/default/grub 2>/dev/null || true
  grep -rh -E '^[[:space:]]*datasource_list' mnt/etc/cloud 2>/dev/null || true
  rm -f mnt/etc/lvm/devices/system.devices
  mkdir -p mnt/etc/cloud/cloud.cfg.d; rm -f mnt/etc/cloud/cloud-init.disabled
  echo 'datasource_list: [ NoCloud, None ]' > mnt/etc/cloud/cloud.cfg.d/99-ess.cfg
  chroot mnt systemctl enable cloud-init-local cloud-init cloud-config cloud-final 2>&1 || true
  chroot mnt grubby --update-kernel=ALL --args="console=ttyS0,115200n8" 2>&1 || true
  chroot mnt dracut -f --regenerate-all --no-hostonly 2>&1 | tail -n 5
  umount mnt/dev mnt/proc mnt/sys
  umount mnt/boot 2>/dev/null || true
  umount mnt
  [ -z "$off" ] || vgchange --devices /dev/nbd0p1,/dev/nbd0p2,/dev/nbd0p3 -an "$off"
  qemu-nbd -d /dev/nbd0
  sleep 2
fi
cp "$here/guest.sh" user-data
printf 'instance-id: ess-%s\nlocal-hostname: ess-%s\n' "$label" "$label" > meta-data
cloud-localds seed.iso user-data meta-data
python3 -m http.server 8000 --directory "$serve" >/dev/null 2>&1 &
web=$!
: > console.log
qemu-system-x86_64 -enable-kvm -cpu "$cpu" -smp 2 -m 4096 -display none -monitor none -serial file:console.log \
  $disk -drive file=seed.iso,if=virtio,format=raw \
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
