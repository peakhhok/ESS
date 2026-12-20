#!/bin/sh
# ESS recorder: writes one line per run (run it every minute) to $ESS_REC_DIR/YYYYMMDD.tsv.
# It only reads /proc, /sys and `df`; it opens no port, sends nothing anywhere and needs no root.
# Line (tab separated):
#   R1  epoch  uptime  load1  cpu_total  cpu_busy  mem_total_kb  mem_avail_kb  swap_total_kb  swap_used_kb
#       rx_bytes  tx_bytes  temp_c  disks  top_cpu  top_mem
# cpu_* and rx/tx are running totals (the reader works out rates from two lines). disks = mount:used_kb:total_kb;...
# top_cpu = name:percent (100 = one core, over the last run), top_mem = name:MB. Names only, never command lines.
# The variables below are overridden by the tests only.
export LC_ALL=C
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

# never fill the disk: below 50 MB free nothing is written
FREE=$(df -Pk "$D" 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$FREE" ] && [ "$FREE" -lt 51200 ] 2>/dev/null; then exit 0; fi

UP=$(cut -d' ' -f1 "$P/uptime" 2>/dev/null | cut -d. -f1)
LOAD=$(cut -d' ' -f1 "$P/loadavg" 2>/dev/null)
CPU=$(awk '$1=="cpu" { t=0; for (i=2; i<=9; i++) t+=$i; print t, t-$5-$6; exit }' "$P/stat" 2>/dev/null)
NCPU=$(grep -c '^cpu[0-9]' "$P/stat" 2>/dev/null)
[ -n "$NCPU" ] && [ "$NCPU" -gt 0 ] 2>/dev/null || NCPU=1
MEM=$(awk '
  $1=="MemTotal:" { t=$2 } $1=="MemAvailable:" { a=$2; has=1 } $1=="MemFree:" { f=$2 }
  $1=="Buffers:" { b=$2 } $1=="Cached:" { c=$2 } $1=="SwapTotal:" { st=$2 } $1=="SwapFree:" { sf=$2 }
  END { if (!has) a=f+b+c; print t+0, a+0, st+0, st-sf }' "$P/meminfo" 2>/dev/null)
NET=$(sed 's/:/ /' "$P/net/dev" 2>/dev/null | awk '
  NR>2 { n=$1; if (n=="lo" || n ~ /^(veth|docker|br-|virbr|cni|flannel|cali)/) next; rx+=$2; tx+=$10 }
  END { printf "%.0f %.0f", rx, tx }')
TEMP=$( { cat "$S"/class/thermal/thermal_zone*/temp "$S"/class/hwmon/hwmon*/temp*_input 2>/dev/null; } | awk '
  $1+0 > 0 && $1+0 < 150000 && $1+0 > m { m=$1+0 } END { if (m > 0) printf "%d", m/1000; else printf "-" }')
DISKS=$(df -Pk 2>/dev/null | awk '
  NR==1 { next }
  $1 ~ /^(tmpfs|devtmpfs|udev|shm|none|squashfs|overlay|efivarfs)$/ { next }
  $6 ~ /^\/(proc|sys|dev|run|snap)(\/|$)/ || $6 ~ /^\/var\/lib\/(docker|containers|kubelet)/ { next }
  seen[$1]++ { next }
  { m=$6; gsub(/[ \t;:]/, "_", m); out = out (out=="" ? "" : ";") m ":" $3 ":" $2 }
  END { printf "%s", (out=="" ? "-" : out) }')

# busiest processes: CPU is what each process used since the previous run (kept in .state), memory is its resident size
PAGE=$(getconf PAGESIZE 2>/dev/null); [ -n "$PAGE" ] || PAGE=4096
STATE="$D/.state"
TOP=$( { echo "T $(echo "$CPU" | cut -d' ' -f1) $NCPU"
         [ -r "$STATE" ] && sed 's/^/S /' "$STATE" 2>/dev/null
         for d in "$P"/[0-9]*; do { read -r l < "$d/stat"; } 2>/dev/null && echo "P ${d##*/} $l"; done; } | awk -v page="$PAGE" -v st="$STATE.$$" '
  function clean(s) { gsub(/[ \t,;:]/, "_", s); return s }
  $1=="T" { tot=$2; ncpu=$3; next }
  $1=="S" { if ($2=="T") { ptot=$3 } else { prev[$2 " " $3]=$4 } next }
  $1=="P" {
    line=$0; sub(/^P [0-9]+ /, "", line); pid=$2
    a=index(line, "("); b=0
    for (j=length(line); j>0; j--) if (substr(line, j, 1)==")") { b=j; break }
    if (a==0 || b==0) next
    name=clean(substr(line, a+1, b-a-1)); n=split(substr(line, b+2), r, " ")
    if (n < 22) next
    ticks=r[12]+r[13]; start=r[20]; rss=r[22]*page/1048576
    key=pid " " start; cur[key]=ticks
    if ((key) in prev && ptot > 0 && tot > ptot) {
      pct=100*(ticks-prev[key])/((tot-ptot)/ncpu)
      if (pct >= 1) { cn++; cname[cn]=name; cval[cn]=pct }
    }
    if (rss >= 1) { mn++; mname[mn]=name; mval[mn]=rss }
    next
  }
  function top(nm, vl, cnt, fmt,   out, k, best, bi, used, t) {
    out=""
    for (t=0; t<3; t++) {
      best=-1; bi=0
      for (k=1; k<=cnt; k++) if (!(k in used) && vl[k] > best) { best=vl[k]; bi=k }
      if (!bi) break
      used[bi]=1; out = out (out=="" ? "" : ",") nm[bi] ":" sprintf(fmt, vl[bi])
    }
    return out==""? "-" : out
  }
  END {
    printf "%s\t%s\n", top(cname, cval, cn, "%.0f"), top(mname, mval, mn, "%.0f")
    print "T " tot > st
    for (k in cur) print k " " cur[k] > st
    close(st)
  }')
# the state file is only replaced when the line below was written
CPUT=$(echo "$TOP" | cut -f1); MEMT=$(echo "$TOP" | cut -f2)
[ -n "$CPUT" ] || CPUT=-
[ -n "$MEMT" ] || MEMT=-

set -- $CPU; CT=${1:-0}; CB=${2:-0}
set -- $MEM; MT=${1:-0}; MA=${2:-0}; ST=${3:-0}; SU=${4:-0}
set -- $NET; RX=${1:-0}; TX=${2:-0}
printf 'R1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$NOW" "${UP:-0}" "${LOAD:-0}" "$CT" "$CB" "$MT" "$MA" "$ST" "$SU" "$RX" "$TX" "$TEMP" "${DISKS:--}" "$CPUT" "$MEMT" >> "$D/$DAY.tsv" || { rm -f "$STATE.$$"; exit 0; }
[ -f "$STATE.$$" ] && mv -f "$STATE.$$" "$STATE" 2>/dev/null

# once an hour: drop files older than the keep time
if [ $((NOW % 3600)) -lt 60 ]; then
  find "$D" -maxdepth 1 -name '2*.tsv' -mtime +"$KEEP" -exec rm -f {} \; 2>/dev/null
fi
exit 0
