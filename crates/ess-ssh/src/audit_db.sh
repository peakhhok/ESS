
# --- databases (read-only; the part of the report that looks at MySQL/MariaDB, PostgreSQL, Redis/Valkey, MongoDB) ---
# ESS_DBROOT is only set by the tests (a copy of /etc and /var/lib to read instead of the real ones).
R=${ESS_DBROOT:-}
DBA=$(awk -F: '
  $1=="mysql"||$1=="mariadb" {e="mysql"}
  $1=="postgres" {e="postgres"}
  $1=="redis"||$1=="valkey" {e="redis"}
  $1=="mongodb"||$1=="mongod" {e="mongo"}
  e!="" {print "ESS_DB_ACCT=" e " " $1 " " $7; e=""}' $R/etc/passwd 2>/dev/null)
DBB=""
for x in mysqld:mysql mariadbd:mysql postgres:postgres pg_ctl:postgres pg_ctlcluster:postgres redis-server:redis valkey-server:redis mongod:mongo; do
  b=${x%%:*}; e=${x#*:}
  if command -v "$b" >/dev/null 2>&1; then DBB="$DBB
ESS_DB_BIN=$e $b"; fi
done
for b in $R/usr/lib/postgresql/*/bin/postgres $R/usr/pgsql-*/bin/postgres $R/usr/libexec/postgresql*/postgres; do
  [ -x "$b" ] && DBB="$DBB
ESS_DB_BIN=postgres ${b#"$R"}"
done
DBP=$( { ps -eo user:24=,comm= 2>/dev/null || ps -o user=,comm= 2>/dev/null; } | awk '
  $2=="mysqld"||$2=="mariadbd" {print "ESS_DB_PROC=mysql " $1}
  $2=="postgres" {print "ESS_DB_PROC=postgres " $1}
  $2=="redis-server"||$2=="valkey-server" {print "ESS_DB_PROC=redis " $1}
  $2=="mongod" {print "ESS_DB_PROC=mongo " $1}' | sort -u)
for v in "$DBA" "$DBB" "$DBP"; do [ -n "$v" ] && printf '%s\n' "$v"; done
if [ -n "$DBA$DBB$DBP" ]; then
  # one line per setting that matters: ESS_DB_<ENGINE>=file|line|section|key|value (passwords are never printed)
  for f in $(ls -1 $R/etc/my.cnf $R/etc/mysql/my.cnf $R/etc/mysql/*.cnf $R/etc/mysql/*/*.cnf $R/etc/my.cnf.d/*.cnf 2>/dev/null | sort -u); do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then echo "ESS_DB_UNREADABLE=mysql ${f#"$R"}"; continue; fi
    echo "ESS_DB_FILE=mysql $(stat -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    awk -v f="${f#"$R"}" '
      function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
      /^[ \t]*\[/ { s=$0; gsub(/[][ \t\r]/, "", s); sec=s; next }
      /^[ \t]*[#;]/ || /^[ \t\r]*$/ { next }
      { l=$0; sub(/\r$/, "", l); k=l; v=""; i=index(l, "=")
        if (i>0) { k=trim(substr(l,1,i-1)); v=trim(substr(l,i+1)) } else k=trim(l)
        k=tolower(k); gsub(/-/, "_", k)
        if (k=="password" || k=="pass") { print "ESS_DB_MY=" f "|" NR "|" sec "|password|set"; next }
        sub(/[ \t]+[#;].*$/, "", v); gsub(/\047|"/, "", v)
        if (k ~ /^(bind_address|skip_networking|skip_grant_tables|local_infile|secure_file_priv|port|ssl|require_secure_transport|user)$/) print "ESS_DB_MY=" f "|" NR "|" sec "|" k "|" v }' "$f" 2>/dev/null | head -60
  done
  # PostgreSQL: the data folder holds PG_VERSION; the settings sit there or (Debian) under /etc/postgresql
  for d in $(ls -d $R/etc/postgresql/*/* $R/var/lib/pgsql/data $R/var/lib/pgsql/*/data $R/var/lib/postgresql/data $R/var/lib/postgresql/*/data $R/var/lib/postgresql/*/main 2>/dev/null | sort -u); do
    [ -d "$d" ] || continue
    [ -f "$d/PG_VERSION" ] && echo "ESS_DB_DIR=postgres $(stat -c '%a %U:%G' "$d" 2>/dev/null) ${d#"$R"}"
    for cf in postgresql.conf pg_hba.conf; do
      [ -e "$d/$cf" ] || continue
      if [ ! -r "$d/$cf" ]; then echo "ESS_DB_UNREADABLE=postgres ${d#"$R"}/$cf"; continue; fi
      echo "ESS_DB_FILE=postgres $(stat -c '%a %U:%G' "$d/$cf" 2>/dev/null) ${d#"$R"}/$cf"
    done
    if [ -r "$d/postgresql.conf" ]; then
      awk -v f="${d#"$R"}/postgresql.conf" '
        function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
        /^[ \t]*#/ || /^[ \t\r]*$/ { next }
        { l=$0; sub(/\r$/, "", l); sub(/[ \t]+#.*$/, "", l); i=index(l, "=")
          if (i>0) { k=trim(substr(l,1,i-1)); v=trim(substr(l,i+1)) } else { split(l, a, /[ \t]+/); k=a[1]; v=trim(substr(l,length(k)+1)) }
          gsub(/\047/, "", v)
          if (k ~ /^(listen_addresses|port|ssl|password_encryption)$/) print "ESS_DB_PGCONF=" f "|" NR "|" k "|" v }' "$d/postgresql.conf" 2>/dev/null | head -20
    fi
    if [ -r "$d/pg_hba.conf" ]; then
      awk -v f="${d#"$R"}/pg_hba.conf" '/^[ \t]*#/ || /^[ \t\r]*$/ { next } { l=$0; sub(/\r$/, "", l); sub(/[ \t]+#.*$/, "", l); gsub(/[ \t]+/, " ", l); print "ESS_DB_PGHBA=" f "|" NR "|" l }' "$d/pg_hba.conf" 2>/dev/null | head -60
    fi
  done
  # Redis / Valkey
  for f in $(ls -1 $R/etc/redis/redis.conf $R/etc/redis.conf $R/etc/redis/*.conf $R/etc/valkey/valkey.conf $R/etc/valkey/*.conf 2>/dev/null | sort -u); do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then echo "ESS_DB_UNREADABLE=redis ${f#"$R"}"; continue; fi
    echo "ESS_DB_FILE=redis $(stat -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    awk -v f="${f#"$R"}" '
      /^[ \t]*#/ || /^[ \t\r]*$/ { next }
      { l=$0; sub(/\r$/, "", l); n=split(l, a, /[ \t]+/); k=tolower(a[1]); if (k=="") { k=tolower(a[2]); sh=1 } else sh=0
        v=""; for (i=2+sh; i<=n; i++) v=v (v==""?"":" ") a[i]
        if (k=="requirepass") { gsub(/"/, "", v); print "ESS_DB_REDIS=" f "|" NR "|requirepass|" (v==""?"empty":"set"); next }
        if (k=="user") { print "ESS_DB_REDIS=" f "|" NR "|user|" a[2+sh] " " (l ~ /[ \t]nopass([ \t]|$)/ ? "nopass" : "pass"); next }
        if (k ~ /^(bind|port|protected-mode|aclfile)$/) print "ESS_DB_REDIS=" f "|" NR "|" k "|" v }' "$f" 2>/dev/null | head -30
  done
  # MongoDB (YAML since 2.6, "key = value" before)
  for f in $R/etc/mongod.conf $R/etc/mongodb.conf; do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then echo "ESS_DB_UNREADABLE=mongo ${f#"$R"}"; continue; fi
    echo "ESS_DB_FILE=mongo $(stat -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    awk -v f="${f#"$R"}" '
      /^[ \t]*#/ || /^[ \t\r]*$/ { next }
      { l=$0; sub(/\r$/, "", l); sub(/[ \t]+#.*$/, "", l)
        if (match(l, /^[ \t]*(bindIp|bindIpAll|port|authorization|keyFile)[ \t]*:/)) { s=l; sub(/^[ \t]*/, "", s); i=index(s, ":"); k=substr(s,1,i-1); v=substr(s,i+1); gsub(/^[ \t]+|[ \t]+$/, "", v); gsub(/\047|"/, "", v); print "ESS_DB_MONGO=" f "|" NR "|" k "|" v }
        else if (match(l, /^[ \t]*(bind_ip|auth|noauth|port)[ \t]*=/)) { s=l; sub(/^[ \t]*/, "", s); i=index(s, "="); k=substr(s,1,i-1); v=substr(s,i+1); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", v); print "ESS_DB_MONGO=" f "|" NR "|" k "|" v } }' "$f" 2>/dev/null | head -20
  done
  for p in mysql:/var/lib/mysql mysql:/var/lib/mariadb redis:/var/lib/redis redis:/var/lib/valkey mongo:/var/lib/mongodb mongo:/var/lib/mongo; do
    e=${p%%:*}; d=${p#*:}
    [ -d "$R$d" ] && echo "ESS_DB_DIR=$e $(stat -c '%a %U:%G' "$R$d" 2>/dev/null) $d"
  done
  # backups: a job that dumps, and the newest dump file in the usual folders
  grep -rlE 'mysqldump|mariadb-dump|pg_dump|pg_basebackup|mongodump|mariabackup|xtrabackup|pgbackrest|barman|automysqlbackup|redis-cli.*(bgsave|save)' $R/etc/cron.d $R/etc/cron.daily $R/etc/cron.weekly $R/etc/cron.monthly $R/etc/crontab $R/var/spool/cron $R/etc/systemd/system 2>/dev/null | head -3 | sed "s|^$R||;s/^/ESS_DB_BACKUPJOB=/"
  systemctl list-timers --all --no-legend --no-pager 2>/dev/null | grep -iE 'backup|dump' | awk '{print "ESS_DB_BACKUPJOB=timer:" $(NF-1)}' | head -3
  BD=""
  for d in /var/backups /backup /backups /srv/backup /srv/backups /var/lib/automysqlbackup /var/lib/pgsql/backups; do [ -d "$R$d" ] && BD="$BD $R$d"; done
  if [ -n "$BD" ]; then
    find $BD -maxdepth 3 -xdev -type f \( -iname '*.sql' -o -iname '*.sql.*' -o -iname '*.dump' -o -iname '*.dump.*' -o -iname '*.archive' -o -iname '*.archive.*' -o -iname '*.rdb' -o -iname '*dump*.gz' -o -iname '*mysql*.gz' \) -exec stat -c '%Y %n' {} + 2>/dev/null | sort -rn | head -1 | sed "s|^\([0-9]*\) $R|\1 |;s/^/ESS_DB_BACKUPFILE=/"
  fi
fi
