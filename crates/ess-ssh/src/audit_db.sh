
# --- databases (read-only; the part of the report that looks at MySQL/MariaDB, PostgreSQL, Redis/Valkey, MongoDB) ---
# ESS_DBROOT is only set by the tests (a copy of /etc and /var/lib to read instead of the real ones).
R=${ESS_DBROOT:-}
# plain shell, no awk (a minimal image may not have it): small helpers first
ess_trim() { _t=$1; _t=${_t#"${_t%%[![:space:]]*}"}; _t=${_t%"${_t##*[![:space:]]}"}; }
ess_cut() { _l=$1; case "$_l" in *[[:space:]]"#"*) _l=${_l%%[[:space:]]"#"*}; _l=${_l%"${_l##*[![:space:]]}"};; esac; }
ess_lower() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
DBA=$([ -r $R/etc/passwd ] && while IFS=: read -r _n _x _u _g _c _h _s; do
  _e=""
  case "$_n" in (mysql|mariadb) _e=mysql;; (postgres) _e=postgres;; (redis|valkey) _e=redis;; (mongodb|mongod) _e=mongo;; esac
  [ -n "$_e" ] && echo "ESS_DB_ACCT=$_e $_n $_s"
done < $R/etc/passwd)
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
DBP=$( { ps -e -o user:24= -o comm= 2>/dev/null || ps -o user= -o comm= 2>/dev/null; } | while read -r _u _c _; do
  case "$_c" in
    (mysqld|mariadbd) echo "ESS_DB_PROC=mysql $_u";;
    (postgres) echo "ESS_DB_PROC=postgres $_u";;
    (redis-server|valkey-server) echo "ESS_DB_PROC=redis $_u";;
    (mongod) echo "ESS_DB_PROC=mongo $_u";;
  esac
done | sort -u)
for v in "$DBA" "$DBB" "$DBP"; do [ -n "$v" ] && printf '%s\n' "$v"; done
if [ -n "$DBA$DBB$DBP" ]; then
  # one line per setting that matters: ESS_DB_<ENGINE>=file|line|section|key|value (passwords are never printed)
  for f in $(ls -1 $R/etc/my.cnf $R/etc/mysql/my.cnf $R/etc/mysql/*.cnf $R/etc/mysql/*/*.cnf $R/etc/my.cnf.d/*.cnf 2>/dev/null | sort -u); do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then echo "ESS_DB_UNREADABLE=mysql ${f#"$R"}"; continue; fi
    echo "ESS_DB_FILE=mysql $(stat -L -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    _ff=${f#"$R"}; _n=0; _sec=""
    tr -d '\r' < "$f" 2>/dev/null | while IFS= read -r _l || [ -n "$_l" ]; do
      _n=$((_n+1)); ess_trim "$_l"
      case "$_t" in
        "") continue;;
        "["*) _sec=$(printf '%s' "$_t" | tr -d '[] \t'); continue;;
        "#"*|";"*) continue;;
      esac
      case "$_l" in *=*) _k=${_l%%=*}; _v=${_l#*=};; *) _k=$_l; _v="";; esac
      ess_trim "$_k"; _k=$(printf '%s' "$_t" | tr 'A-Z-' 'a-z_'); ess_trim "$_v"; _v=$_t
      case "$_k" in password|pass) echo "ESS_DB_MY=$_ff|$_n|$_sec|password|set"; continue;; esac
      case "$_v" in *[[:space:]]"#"*|*[[:space:]]";"*) _v=$(printf '%s' "$_v" | sed 's/[[:space:]][[:space:]]*[#;].*$//');; esac
      _v=$(printf '%s' "$_v" | tr -d "'\"")
      case "$_k" in bind_address|skip_networking|skip_grant_tables|local_infile|secure_file_priv|port|ssl|require_secure_transport|user) echo "ESS_DB_MY=$_ff|$_n|$_sec|$_k|$_v";; esac
    done | head -60
  done
  # PostgreSQL: the data folder holds PG_VERSION; the settings sit there or (Debian) under /etc/postgresql
  for d in $(ls -d $R/etc/postgresql/*/* $R/var/lib/pgsql/data $R/var/lib/pgsql/*/data $R/var/lib/postgresql/data $R/var/lib/postgresql/*/data $R/var/lib/postgresql/*/main 2>/dev/null | sort -u); do
    [ -d "$d" ] || continue
    [ -f "$d/PG_VERSION" ] && echo "ESS_DB_DIR=postgres $(stat -L -c '%a %U:%G' "$d" 2>/dev/null) ${d#"$R"}"
    for cf in postgresql.conf pg_hba.conf; do
      [ -e "$d/$cf" ] || continue
      if [ ! -r "$d/$cf" ]; then echo "ESS_DB_UNREADABLE=postgres ${d#"$R"}/$cf"; continue; fi
      echo "ESS_DB_FILE=postgres $(stat -L -c '%a %U:%G' "$d/$cf" 2>/dev/null) ${d#"$R"}/$cf"
    done
    if [ -r "$d/postgresql.conf" ]; then
      _ff=${d#"$R"}/postgresql.conf; _n=0
      tr -d '\r' < "$d/postgresql.conf" 2>/dev/null | while IFS= read -r _l || [ -n "$_l" ]; do
        _n=$((_n+1)); ess_trim "$_l"
        case "$_t" in "") continue;; "#"*) continue;; esac
        ess_cut "$_l"
        case "$_l" in
          *=*) _k=${_l%%=*}; _v=${_l#*=}; ess_trim "$_k"; _k=$_t; ess_trim "$_v"; _v=$_t;;
          *) _k=${_l%%[[:space:]]*}; _v=${_l#"$_k"}; ess_trim "$_v"; _v=$_t;;
        esac
        _v=$(printf '%s' "$_v" | tr -d "'")
        case "$_k" in listen_addresses|port|ssl|password_encryption) echo "ESS_DB_PGCONF=$_ff|$_n|$_k|$_v";; esac
      done | head -20
    fi
    if [ -r "$d/pg_hba.conf" ]; then
      _ff=${d#"$R"}/pg_hba.conf; _n=0
      tr -d '\r' < "$d/pg_hba.conf" 2>/dev/null | while IFS= read -r _l || [ -n "$_l" ]; do
        _n=$((_n+1)); ess_trim "$_l"
        case "$_t" in "") continue;; "#"*) continue;; esac
        ess_cut "$_l"; _l=$(printf '%s' "$_l" | tr -s ' \t' ' ')
        echo "ESS_DB_PGHBA=$_ff|$_n|$_l"
      done | head -60
    fi
  done
  # Redis / Valkey
  for f in $(ls -1 $R/etc/redis/redis.conf $R/etc/redis.conf $R/etc/redis/*.conf $R/etc/valkey/valkey.conf $R/etc/valkey/*.conf 2>/dev/null | sort -u); do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then echo "ESS_DB_UNREADABLE=redis ${f#"$R"}"; continue; fi
    echo "ESS_DB_FILE=redis $(stat -L -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    _ff=${f#"$R"}; _n=0
    tr -d '\r' < "$f" 2>/dev/null | while IFS= read -r _l || [ -n "$_l" ]; do
      _n=$((_n+1)); ess_trim "$_l"
      case "$_t" in "") continue;; "#"*) continue;; esac
      set -f; set -- $_l; set +f
      _k=$(ess_lower "$1"); shift
      _v="$*"
      case "$_k" in
        requirepass) _v=$(printf '%s' "$_v" | tr -d '"'); if [ -z "$_v" ]; then echo "ESS_DB_REDIS=$_ff|$_n|requirepass|empty"; else echo "ESS_DB_REDIS=$_ff|$_n|requirepass|set"; fi;;
        user) case "$_l" in *[[:space:]]nopass|*[[:space:]]nopass[[:space:]]*) _m=nopass;; *) _m=pass;; esac; echo "ESS_DB_REDIS=$_ff|$_n|user|$1 $_m";;
        bind|port|protected-mode|aclfile) echo "ESS_DB_REDIS=$_ff|$_n|$_k|$_v";;
      esac
    done | head -30
  done
  # MongoDB (YAML since 2.6, "key = value" before)
  for f in $R/etc/mongod.conf $R/etc/mongodb.conf; do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then echo "ESS_DB_UNREADABLE=mongo ${f#"$R"}"; continue; fi
    echo "ESS_DB_FILE=mongo $(stat -L -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    _ff=${f#"$R"}; _n=0
    tr -d '\r' < "$f" 2>/dev/null | while IFS= read -r _l || [ -n "$_l" ]; do
      _n=$((_n+1)); ess_trim "$_l"
      case "$_t" in "") continue;; "#"*) continue;; esac
      ess_cut "$_l"; ess_trim "$_l"; _s=${_l#"${_l%%[![:space:]]*}"}
      _hit=""
      case "$_s" in
        *:*) _k=${_s%%:*}; ess_trim "$_k"; case "$_t" in bindIp|bindIpAll|port|authorization|keyFile) _hit=y; _v=${_s#*:}; ess_trim "$_v"; _v=$(printf '%s' "$_t" | tr -d "'\"");; esac;;
      esac
      if [ -z "$_hit" ]; then
        case "$_s" in
          *=*) _k=${_s%%=*}; ess_trim "$_k"; case "$_t" in bind_ip|auth|noauth|port) _hit=y; _k=$_t; _v=${_s#*=}; ess_trim "$_v"; _v=$_t;; esac;;
        esac
      fi
      [ -n "$_hit" ] && echo "ESS_DB_MONGO=$_ff|$_n|$_k|$_v"
    done | head -20
  done
  for p in mysql:/var/lib/mysql mysql:/var/lib/mariadb redis:/var/lib/redis redis:/var/lib/valkey mongo:/var/lib/mongodb mongo:/var/lib/mongo; do
    e=${p%%:*}; d=${p#*:}
    [ -d "$R$d" ] || continue
    echo "ESS_DB_DIR=$e $(stat -L -c '%a %U:%G' "$R$d" 2>/dev/null) $d"
    # a folder others may enter says little: the files inside usually stay the database account's alone
    find "$R$d/" -mindepth 1 -maxdepth 3 \( -type d ! -perm -001 -prune \) -o \( -type f -perm -004 ! -name '*.flag' ! -name '*upgrade_info' ! -name '*.pid' ! -name 'ca*.pem' ! -name '*-cert.pem' ! -name 'public_key.pem' -print \) 2>/dev/null | head -n 3 | while IFS= read -r f; do
      echo "ESS_DB_OPEN=$e $(stat -L -c '%a %U:%G' "$f" 2>/dev/null) ${f#"$R"}"
    done
  done
  # backups: a job that dumps, and the newest dump file in the usual folders
  grep -rlE 'mysqldump|mariadb-dump|pg_dump|pg_basebackup|mongodump|mariabackup|xtrabackup|pgbackrest|barman|automysqlbackup|redis-cli.*(bgsave|save)' $R/etc/cron.d $R/etc/cron.daily $R/etc/cron.weekly $R/etc/cron.monthly $R/etc/crontab $R/var/spool/cron $R/etc/systemd/system 2>/dev/null | head -3 | sed "s|^$R||;s/^/ESS_DB_BACKUPJOB=/"
  systemctl list-timers --all --no-legend --no-pager 2>/dev/null | grep -iE 'backup|dump' | while read -r _tl; do set -f; set -- $_tl; set +f; [ $# -ge 2 ] && { eval "_tu=\${$(($#-1))}"; echo "ESS_DB_BACKUPJOB=timer:$_tu"; }; done | head -3
  BD=""
  for d in /var/backups /backup /backups /srv/backup /srv/backups /var/lib/automysqlbackup /var/lib/pgsql/backups; do [ -d "$R$d" ] && BD="$BD $R$d"; done
  if [ -n "$BD" ]; then
    find $BD -maxdepth 3 -xdev -type f \( -iname '*.sql' -o -iname '*.sql.*' -o -iname '*.dump' -o -iname '*.dump.*' -o -iname '*.archive' -o -iname '*.archive.*' -o -iname '*.rdb' -o -iname '*dump*.gz' -o -iname '*mysql*.gz' \) -exec stat -c '%Y %n' {} + 2>/dev/null | sort -rn | head -1 | sed "s|^\([0-9]*\) $R|\1 |;s/^/ESS_DB_BACKUPFILE=/"
  fi
fi
