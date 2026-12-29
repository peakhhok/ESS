#!/bin/sh
# ESS recorder: writes one line per run (run it every minute) to $ESS_REC_DIR/YYYYMMDD.tsv.
# It only reads /proc, /sys and `df`; it opens no port, sends nothing anywhere and needs no root.
# Plain sh (dash, bash, busybox ash), no awk: a minimal image may not have it.
# (No here-documents either: under the timer's sandbox /tmp may not be writable.)
# Line (tab separated):
#   R1  epoch  uptime  load1  cpu_total  cpu_busy  mem_total_kb  mem_avail_kb  swap_total_kb  swap_used_kb
#       rx_bytes  tx_bytes  temp_c  disks  top_cpu  top_mem
# cpu_* and rx/tx are running totals (the reader works out rates from two lines). disks = mount:used_kb:total_kb;...
# top_cpu = name:percent (100 = one core, over the last run), top_mem = name:MB. Names only, never command lines.
# The variables below are overridden by the tests only.
export LC_ALL=C LANGUAGE=C
P=${ESS_REC_PROC:-/proc}
S=${ESS_REC_SYS:-/sys}
D=${ESS_REC_DIR:-/var/lib/ess-rec}
KEEP=${ESS_REC_KEEP_DAYS:-14}
umask 022
[ -d "$D" ] || exit 0
NOW=${ESS_REC_NOW:-$(date +%s 2>/dev/null)}
[ -n "$NOW" ] || exit 0
DAY=${ESS_REC_DAY:-$(date -u +%Y%m%d 2>/dev/null)}
[ -n "$DAY" ] || exit 0

TAB=$(printf '\t')
num() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; }

# never fill the disk: below 50 MB free nothing is written
FREE=$(df -Pk "$D" 2>/dev/null | { read -r _; read -r _ _ _ f _; echo "$f"; })
if [ -n "$FREE" ] && [ "$FREE" -lt 51200 ] 2>/dev/null; then exit 0; fi

UP=$(cut -d' ' -f1 "$P/uptime" 2>/dev/null | cut -d. -f1)
LOAD=$(cut -d' ' -f1 "$P/loadavg" 2>/dev/null)

# jiffies of all cores together: the total, and the busy part (all but idle and iowait)
CT=0; CB=0
[ -r "$P/stat" ] && while read -r k u n s i w q sq stl _; do
  [ "$k" = cpu ] || continue
  CT=$((${u:-0} + ${n:-0} + ${s:-0} + ${i:-0} + ${w:-0} + ${q:-0} + ${sq:-0} + ${stl:-0}))
  CB=$((CT - ${i:-0} - ${w:-0}))
  break
done < "$P/stat"
NCPU=$(grep -c '^cpu[0-9]' "$P/stat" 2>/dev/null)
[ -n "$NCPU" ] && [ "$NCPU" -gt 0 ] 2>/dev/null || NCPU=1

MT=0; MA=; MF=0; BU=0; CA=0; ST=0; SF=0
[ -r "$P/meminfo" ] && while read -r k v _; do
  case "$k" in
    MemTotal:) MT=$v ;; MemAvailable:) MA=$v ;; MemFree:) MF=$v ;; Buffers:) BU=$v ;; Cached:) CA=$v ;;
    SwapTotal:) ST=$v ;; SwapFree:) SF=$v ;;
  esac
done < "$P/meminfo"
[ -n "$MA" ] || MA=$((MF + BU + CA))   # kernels before 3.14 have no MemAvailable
SU=$((ST - SF))

# received and sent bytes of the real network cards (two heading lines; loopback and container/bridge links are left out)
NET=$(sed 's/:/ /' "$P/net/dev" 2>/dev/null | {
  rx=0; tx=0; read -r _; read -r _
  while read -r n r _ _ _ _ _ _ _ x _; do
    case "$n" in (lo|veth*|docker*|br-*|virbr*|cni*|flannel*|cali*) continue ;; esac
    rx=$((rx + ${r:-0})); tx=$((tx + ${x:-0}))
  done
  echo "$rx $tx"; })

# the hottest sensor, in whole degrees
m=0
for f in "$S"/class/thermal/thermal_zone*/temp "$S"/class/hwmon/hwmon*/temp*_input; do
  v=; { read -r v < "$f"; } 2>/dev/null
  num "$v" || continue
  if [ "$v" -lt 150000 ] && [ "$v" -gt "$m" ]; then m=$v; fi
done
TEMP=-; [ "$m" -gt 0 ] && TEMP=$((m / 1000))

# mount:used:total of the real file systems, each device once
DISKS=$(df -Pk 2>/dev/null | {
  out=; seen=' '; read -r _
  while read -r dev total used _ _ mnt _; do
    case "$dev" in (tmpfs|devtmpfs|udev|shm|none|squashfs|overlay|efivarfs) continue ;; esac
    case "$mnt" in
      (/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/snap|/snap/*) continue ;;
      (/var/lib/docker*|/var/lib/containers*|/var/lib/kubelet*) continue ;;
    esac
    case "$seen" in (*" $dev "*) continue ;; esac
    seen="$seen$dev "
    while :; do case "$mnt" in (*[\;:]*) mnt=${mnt%%[\;:]*}_${mnt#*[\;:]} ;; (*) break ;; esac; done
    out="$out${out:+;}$mnt:$used:$total"
  done
  printf '%s' "${out:--}"; })

# busiest processes: CPU is what each process used since the previous run (kept in .state), memory is its resident size
PAGE=$(getconf PAGESIZE 2>/dev/null); num "$PAGE" || PAGE=4096
STATE="$D/.state"

# what the previous run saw: its total, and p_<pid>_<start>=<ticks> for every process (only digits ever reach eval)
PTOT=0
[ -r "$STATE" ] && while read -r a b c; do
  if [ "$a" = T ]; then num "$b" && PTOT=$b
  elif num "$a" && num "$b" && num "$c"; then eval "p_${a}_$b=$c"
  fi
done < "$STATE"

# keep the three largest while going through the processes: <cpu|mem> <value> <name>
# (the name is only ever referred to as $3 or a variable inside eval, never pasted into it)
top3() {
  eval "a=\${${1}1:-0}; b=\${${1}2:-0}; c=\${${1}3:-0}"
  if [ "$2" -gt "$a" ]; then eval "${1}3=\$b; ${1}n3=\$${1}n2; ${1}2=\$a; ${1}n2=\$${1}n1; ${1}1=\$2; ${1}n1=\$3"
  elif [ "$2" -gt "$b" ]; then eval "${1}3=\$b; ${1}n3=\$${1}n2; ${1}2=\$2; ${1}n2=\$3"
  elif [ "$2" -gt "$c" ]; then eval "${1}3=\$2; ${1}n3=\$3"
  fi
}

{ echo "T $CT"
  for d in "$P"/[0-9]*; do
    l=; { read -r l < "$d/stat"; } 2>/dev/null
    case "$l" in *\(*\)*) ;; *) continue ;; esac
    pid=${d##*/}
    name=${l#*\(}; name=${name%\)*}
    set -f; set -- ${l##*\)}; set +f
    [ $# -ge 22 ] || continue
    # 12+13 = user and system time, 20 = start time, 22 = resident pages (counted after the name)
    num "$pid" && num "${12}" && num "${13}" && num "${20}" && num "${22}" || continue
    ticks=$((${12} + ${13}))
    echo "$pid ${20} $ticks"
    eval "prev=\${p_${pid}_${20}:-}"
    if [ -n "$prev" ] && [ "$PTOT" -gt 0 ] && [ "$CT" -gt "$PTOT" ]; then
      used=$((ticks - prev))
      # at least 1% of one core
      [ $((100 * used * NCPU)) -ge $((CT - PTOT)) ] && top3 cpu "$used" "$name"
    fi
    # at least 1 MB
    [ $((${22} * PAGE)) -ge 1048576 ] && top3 mem "${22}" "$name"
  done
} > "$STATE.$$" 2>/dev/null

# the line format uses these characters itself
BAD="[ $TAB,;:]"
clean() { nm=$1; while :; do case "$nm" in *$BAD*) nm=${nm%%$BAD*}_${nm#*$BAD} ;; *) break ;; esac; done; }

CPUT=; MEMT=
for k in 1 2 3; do
  eval "v=\${cpu$k:-}; n=\${cpun$k:-}"
  [ "${v:-0}" -gt 0 ] || continue   # an empty place
  clean "$n"   # percent of one core, rounded
  CPUT="$CPUT${CPUT:+,}$nm:$(((200 * v * NCPU + CT - PTOT) / (2 * (CT - PTOT))))"
done
for k in 1 2 3; do
  eval "v=\${mem$k:-}; n=\${memn$k:-}"
  [ "${v:-0}" -gt 0 ] || continue   # an empty place
  clean "$n"   # MB, rounded
  MEMT="$MEMT${MEMT:+,}$nm:$(((v * PAGE + 524288) / 1048576))"
done

set -- $NET; RX=${1:-0}; TX=${2:-0}
# the state file is only replaced when the line below was written
printf 'R1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$NOW" "${UP:-0}" "${LOAD:-0}" "$CT" "$CB" "$MT" "$MA" "$ST" "$SU" "$RX" "$TX" "$TEMP" "${DISKS:--}" "${CPUT:--}" "${MEMT:--}" >> "$D/$DAY.tsv" || { rm -f "$STATE.$$"; exit 0; }
[ -f "$STATE.$$" ] && mv -f "$STATE.$$" "$STATE" 2>/dev/null

# once an hour: drop files older than the keep time
if [ $((NOW % 3600)) -lt 60 ]; then
  find "$D" -maxdepth 1 -name '2*.tsv' -mtime +"$KEEP" -exec rm -f {} \; 2>/dev/null
fi
exit 0
