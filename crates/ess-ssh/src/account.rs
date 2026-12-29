//! One account of a server, looked at and (carefully) acted on: what traces it has left (logins,
//! running processes, scheduled jobs, sudo rights, files …), and then lock / unlock / delete it.
//!
//! Reading changes nothing. Acting refuses what could lock the admin out (root, system accounts, the
//! account ESS itself logs in with, the last account that may use sudo) and, for deleting, anything
//! that is still running. The refusals are decided on the server by the same script that acts, so a
//! stale screen cannot get around them. Locking is reversible (the old shell and expiry are kept in
//! `/var/lib/ess/acct-locks`); deleting is not, which is why the home folder has three choices
//! (keep, pack into a tarball under `/var/backups`, delete).

use crate::conn::connect;
use crate::hashsum::quote;
use crate::sshd::{admin_text, has, run_root, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};

/// What to do with the home folder when the account is deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HomeAction {
    /// Leave the folder where it is (it only loses its owner's name).
    Keep,
    /// Pack it into `/var/backups/ess-home-<name>-<time>.tar.gz` first, then delete it.
    Archive,
    /// Delete it.
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountAction {
    Lock,
    Unlock,
    Delete { home: HomeAction },
}

#[derive(Debug, Clone, Serialize)]
pub struct InfoSection {
    pub id: String,
    pub title: String,
    pub lines: Vec<String>,
}

/// The overall impression: does it look like an account nobody uses?
#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub idle: bool,
    pub text: String,
    /// The evidence behind it, one short sentence each.
    pub signs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub comment: String,
    /// Password locked, or locked by ESS (shell `nologin`, expired).
    pub locked: bool,
    pub locked_by_ess: bool,
    pub logged_in: bool,
    pub processes: u32,
    pub home_kb: Option<u64>,
    pub home_files: Option<u64>,
    /// Files owned by this account outside its home (at most 20 are looked for; `outside_more` = there are more).
    pub outside_files: u32,
    pub outside_more: bool,
    /// Why locking / deleting is refused (shown instead of the buttons); `None` = allowed.
    pub block_lock: Option<String>,
    pub block_delete: Option<String>,
    pub verdict: Verdict,
    pub sections: Vec<InfoSection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountReport {
    pub ok: bool,
    pub message: String,
    /// Where the home folder was packed (for `HomeAction::Archive`).
    pub archive: Option<String>,
    /// Things left behind that the user should know about (sudoers lines, files elsewhere …).
    pub notes: Vec<String>,
}

/// An account name as `useradd` accepts it on the systems we know (and nothing a shell could misread).
pub fn name_ok(a: &str) -> bool {
    let b = a.as_bytes();
    (1..=32).contains(&b.len()) && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

/// Shell text shared by the readers and the actors: look the account up and decide what is refused.
fn prelude(name: &str, login: &str) -> String {
    format!(
        r#"A={a}
LOGIN={l}
pw() {{ getent passwd "$1" 2>/dev/null || grep "^$1:" /etc/passwd 2>/dev/null | head -1; }}
ent=$(pw "$A")
if [ -z "$ent" ]; then echo ESS_AI_NOUSER; exit 0; fi
uid=$(echo "$ent" | cut -d: -f3); gid=$(echo "$ent" | cut -d: -f4)
comment=$(echo "$ent" | cut -d: -f5); home=$(echo "$ent" | cut -d: -f6); shell=$(echo "$ent" | cut -d: -f7)
umin=$(sed -n 's/^[[:space:]]*UID_MIN[[:space:]][[:space:]]*\([0-9][0-9]*\).*/\1/p' /etc/login.defs 2>/dev/null | tail -1); [ -n "$umin" ] || umin=1000
is_admin() {{
  SUDU=""; [ -e /etc/sudoers ] || SUDU="/usr/etc/sudoers /usr/etc/sudoers.d"
  id -nG "$A" 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin' && return 0
  grep -rhsE "^[[:space:]]*$A[[:space:]]+[A-Za-z0-9_.-]+[[:space:]]*=" /etc/sudoers /etc/sudoers.d $SUDU >/dev/null 2>&1
}}
other_admins() {{
  SUDU=""; [ -e /etc/sudoers ] || SUDU="/usr/etc/sudoers /usr/etc/sudoers.d"
  {{ for g in sudo wheel admin; do getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' '\n'; done
     grep -rhsE '^[[:space:]]*[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]+[A-Za-z0-9_.-]+[[:space:]]*=' /etc/sudoers /etc/sudoers.d $SUDU 2>/dev/null | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]].*//' | grep -vE '^(Defaults|Cmnd_Alias|User_Alias|Host_Alias|Runas_Alias)'
  }} | grep -vE '^(%|$)' | grep -vx "$A" | grep -vx root | sort -u | while read -r u; do [ -n "$(pw "$u")" ] && echo "$u"; done
}}
why_not() {{
  if [ "$uid" = 0 ]; then echo "root(UID 0) 계정은 건드릴 수 없습니다"; return; fi
  if [ "$uid" -lt "$umin" ] 2>/dev/null; then echo "시스템 계정입니다(UID $uid)"; return; fi
  # nobody sits far above the ordinary numbers, and services run as it
  case "$A:$uid" in nobody:*|nfsnobody:*|*:65534|*:65535) echo "시스템 계정입니다(UID $uid)"; return;; esac
  if [ "$A" = "$LOGIN" ]; then echo "지금 ESS 가 이 서버에 접속하는 데 쓰는 계정입니다"; return; fi
  if is_admin && [ -z "$(other_admins)" ]; then echo "sudo(관리자 권한)를 쓸 수 있는 마지막 일반 계정입니다 — 지우거나 잠그면 서버를 관리할 수 없게 됩니다"; return; fi
  if [ "$1" = delete ]; then
    n=$(c=0; for d in /proc/[0-9]*; do pu=$(sed -n 's/^Uid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$d/status" 2>/dev/null); [ "$pu" = "$uid" ] && c=$((c+1)); done; echo $c)
    if [ "${{n:-0}}" -gt 0 ] 2>/dev/null; then echo "실행 중인 프로세스가 ${{n}}개 있습니다(접속 중이거나 서비스가 돌고 있습니다)"; return; fi
  fi
}}
"#,
        a = quote(name),
        l = quote(login)
    )
}

fn info_payload(name: &str, login: &str) -> String {
    let mut s = prelude(name, login);
    s.push_str(
        r#"T() { if timeout 1 true >/dev/null 2>&1; then timeout 20 "$@"; elif timeout -t 1 true >/dev/null 2>&1; then timeout -t 20 "$@"; else "$@"; fi; }
sec() { echo "ESS_AI_BEGIN $1"; }
end() { echo ESS_AI_END; }
echo "ESS_AI_UID=$uid"; echo "ESS_AI_GID=$gid"; echo "ESS_AI_HOME=$home"; echo "ESS_AI_SHELL=$shell"; echo "ESS_AI_COMMENT=$comment"
echo "ESS_AI_NOW=$(date +%s 2>/dev/null)"
[ -e "/var/lib/ess/acct-locks/$A" ] && echo ESS_AI_LOCKED_BY_ESS=1
echo "ESS_AI_BLOCK_LOCK=$(why_not lock)"
echo "ESS_AI_BLOCK_DELETE=$(why_not delete)"
sec groups; id -nG "$A" 2>/dev/null; end
sec password
spw=$(getent shadow "$A" 2>/dev/null | cut -d: -f2); [ -n "$spw" ] || spw=$(grep "^$A:" /etc/shadow 2>/dev/null | cut -d: -f2)
case "$spw" in '!'*|'*'*) echo ESS_AI_PWLOCKED=1;; esac
passwd -S "$A" 2>/dev/null; chage -l "$A" 2>/dev/null | head -8
end
sec logins
ll=$(LC_ALL=C LANGUAGE=C lastlog -u "$A" 2>/dev/null | tail -1)
case "$ll" in *"Never logged in"*) echo ESS_AI_NEVER=1;; *) lt=$(echo "$ll" | cut -c44-); [ -n "$lt" ] && echo "ESS_AI_LASTTS=$(LC_ALL=C date -d "$lt" +%s 2>/dev/null)";; esac
last -n 8 -F "$A" 2>/dev/null | grep -v '^$' | grep -v '^wtmp' | head -8
end
sec failed; lastb -n 5 "$A" 2>/dev/null | grep -v '^$' | grep -v '^btmp' | head -5; end
sec who; who 2>/dev/null | while IFS= read -r line; do set -- $line; [ "$1" = "$A" ] && echo "$line"; done; end
sec procs
if ps -u 0 -o pid= >/dev/null 2>&1; then ps -u "$A" -o pid= -o etime= -o args= 2>/dev/null | head -20
else au=$(id -u "$A" 2>/dev/null); for d in /proc/[0-9]*; do [ "$(sed -n 's/^Uid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$d/status" 2>/dev/null)" = "$au" ] && echo "${d#/proc/} $(tr '\0' ' ' < "$d/cmdline" 2>/dev/null | cut -c1-150)"; done | head -20; fi
echo "ESS_AI_PROCS=$(c=0; au=$(id -u "$A" 2>/dev/null); for d in /proc/[0-9]*; do pu=$(sed -n 's/^Uid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$d/status" 2>/dev/null); [ "$pu" = "$au" ] && c=$((c+1)); done; echo $c)"
[ -e "/var/lib/systemd/linger/$A" ] && echo "로그아웃 후에도 사용자 서비스가 유지되도록 설정되어 있습니다(linger)"
end
sec sched
crontab -l -u "$A" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' | head -10
for f in /var/spool/cron/crontabs/"$A" /var/spool/cron/tabs/"$A" /var/spool/cron/"$A" /etc/crontabs/"$A"; do [ -e "$f" ] && echo "예약 파일: $f"; done
grep -lsw "$A" /etc/cron.d/* 2>/dev/null | sed 's/^/이 계정이 적힌 파일: /'
end
sec sudo
SUDU=""; [ -e /etc/sudoers ] || SUDU="/usr/etc/sudoers /usr/etc/sudoers.d"
grep -rhsE "^[[:space:]]*$A[[:space:]]" /etc/sudoers /etc/sudoers.d $SUDU 2>/dev/null | head -5
for g in $(id -nG "$A" 2>/dev/null); do grep -rhsE "^[[:space:]]*%$g[[:space:]]" /etc/sudoers /etc/sudoers.d $SUDU 2>/dev/null | head -3; done
end
sec keys
kf="$home/.ssh/authorized_keys"
if [ -f "$kf" ]; then echo "ESS_AI_KEYS=$(grep -cvE '^[[:space:]]*(#|$)' "$kf")"; fi
end
sec files
if [ -d "$home" ]; then
  echo "ESS_AI_HOMEKB=$(T du -sk "$home" 2>/dev/null | cut -f1)"
  echo "ESS_AI_HOMEFILES=$(T find "$home" -xdev -type f 2>/dev/null | head -100000 | wc -l | tr -d ' ')"
  # the newest file the account really touched: files still identical to the skeleton it was created from do not count
  nw=$(T find "$home" -xdev -type f -exec stat -c '%Y %n' {} + 2>/dev/null | sort -rn | head -40 | while read -r t f; do rel=${f#"$home"/}; if [ -f "/etc/skel/$rel" ] && cmp -s "$f" "/etc/skel/$rel"; then continue; fi; echo "${t%%.*}"; break; done)
  [ -n "$nw" ] && echo "ESS_AI_NEWEST=$nw"
  other=$(while IFS=: read -r pn _ _ _ _ ph _; do [ "$ph" = "$home" ] && [ "$pn" != "$A" ] && echo "$pn"; done < /etc/passwd | tr '\n' ' ')
  [ -n "$other" ] && echo "이 홈 폴더를 쓰는 다른 계정이 있습니다: $other"
else
  echo "ESS_AI_NOHOME=1"
fi
for m in /var/mail/"$A" /var/spool/mail/"$A"; do [ -s "$m" ] && echo "받은 편지함 파일이 있습니다: $m"; done
end
sec outside
T find / -xdev -user "$A" -not -path "$home/*" -not -path "$home" 2>/dev/null | head -21
end
echo ESS_AI_DONE
"#,
    );
    s
}

fn history_payload(name: &str, login: &str) -> String {
    let mut s = prelude(name, login);
    s.push_str(
        r#"for f in "$home/.bash_history" "$home/.zsh_history" "$home/.local/share/fish/fish_history" "$home/.history"; do
  [ -f "$f" ] && { echo "ESS_AI_BEGIN $(basename "$f")"; tail -n 15 "$f" 2>/dev/null; echo ESS_AI_END; }
done
echo ESS_AI_DONE
"#,
    );
    s
}

fn action_payload(name: &str, login: &str, action: AccountAction) -> String {
    let mut s = prelude(name, login);
    s.push_str(crate::sshd::ROOM);
    s.push_str(
        r#"say() { echo "ESS_AI_$1=$2"; }
setexp() { if command -v chage >/dev/null 2>&1; then chage -E "$1" "$A"; else usermod -e "$([ "$1" = 0 ] && echo 1 || echo "$1")" "$A"; fi; }
dir=/var/lib/ess/acct-locks
rec="$dir/$A"
"#,
    );
    match action {
        AccountAction::Lock => s.push_str(
            r#"r=$(why_not lock); if [ -n "$r" ]; then say REFUSED "$r"; exit 0; fi
if ! command -v usermod >/dev/null 2>&1; then say ERR "이 서버에는 usermod 가 없어(shadow 패키지) 잠글 수 없습니다"; exit 0; fi
if [ -e "$rec" ]; then say NOTE "이미 ESS 가 잠가 둔 계정입니다"; echo ESS_AI_OK; exit 0; fi
mkdir -p "$dir" && chmod 700 /var/lib/ess "$dir" 2>/dev/null
spw=$(getent shadow "$A" 2>/dev/null | cut -d: -f2); [ -n "$spw" ] || spw=$(grep "^$A:" /etc/shadow 2>/dev/null | cut -d: -f2)
exp=$(getent shadow "$A" 2>/dev/null | cut -d: -f8); [ -n "$exp" ] || exp=$(grep "^$A:" /etc/shadow 2>/dev/null | cut -d: -f8)
was=0; case "$spw" in '!'*|'*'*) was=1;; esac
{ echo "shell=$shell"; echo "expire=$exp"; echo "pwlocked=$was"; } > "$rec" && chmod 600 "$rec" || { say ERR "잠금 기록을 남기지 못했습니다(/var/lib/ess)"; exit 0; }
nl=$(command -v nologin 2>/dev/null); if [ -z "$nl" ]; then for p in /usr/sbin/nologin /sbin/nologin /bin/false; do [ -x "$p" ] && nl=$p && break; done; fi
[ "$was" = 0 ] && usermod -L "$A" 2>/dev/null
usermod -s "$nl" "$A" 2>/dev/null
setexp 0 2>/dev/null
pkill -KILL -u "$A" 2>/dev/null; loginctl terminate-user "$A" 2>/dev/null
now=$(pw "$A" | cut -d: -f7)
if [ "$now" = "$nl" ]; then echo ESS_AI_OK; else rm -f "$rec"; say ERR "셸을 바꾸지 못했습니다"; fi
"#,
        ),
        AccountAction::Unlock => s.push_str(
            r#"r=$(why_not unlock); if [ -n "$r" ]; then say REFUSED "$r"; exit 0; fi
if ! command -v usermod >/dev/null 2>&1; then say ERR "이 서버에는 usermod 가 없습니다"; exit 0; fi
if [ -e "$rec" ]; then
  osh=$(sed -n 's/^shell=//p' "$rec"); oex=$(sed -n 's/^expire=//p' "$rec"); was=$(sed -n 's/^pwlocked=//p' "$rec")
else
  osh=""; oex=""; was=1
  say NOTE "ESS 가 잠근 기록이 없어 셸과 만료일은 그대로 두고 비밀번호 잠금만 풀었습니다"
fi
[ "$was" = 0 ] && usermod -U "$A" 2>/dev/null
if [ -n "$osh" ]; then usermod -s "$osh" "$A" 2>/dev/null; fi
setexp "${oex:--1}" 2>/dev/null
rm -f "$rec"
now=$(pw "$A" | cut -d: -f7)
case "$now" in *nologin|*/false) say NOTE "셸이 아직 $now 입니다. 로그인하게 하려면 셸을 직접 정하세요";; esac
echo ESS_AI_OK
"#,
        ),
        AccountAction::Delete { home } => {
            let mode = match home {
                HomeAction::Keep => "keep",
                HomeAction::Archive => "archive",
                HomeAction::Remove => "remove",
            };
            s.push_str(&format!("mode={mode}\n"));
            s.push_str(
                r#"r=$(why_not delete); if [ -n "$r" ]; then say REFUSED "$r"; exit 0; fi
if ! command -v userdel >/dev/null 2>&1 && ! command -v deluser >/dev/null 2>&1; then say ERR "이 서버에는 userdel/deluser 가 없습니다"; exit 0; fi
home_safe() {
  case "$home" in
    ""|/|/root|/home|/usr*|/bin*|/sbin*|/etc*|/var|/boot*|/lib*|/opt|/dev*|/proc*|/sys*|/run*|/tmp|/srv|/mnt|/media|/nonexistent) return 1;;
    /*/*) :;;
    *) return 1;;
  esac
  [ -d "$home" ] && [ ! -L "$home" ] || return 1
  [ -z "$(while IFS=: read -r pn _ _ _ _ ph _; do [ "$ph" = "$home" ] && [ "$pn" != "$A" ] && echo "$pn"; done < /etc/passwd)" ] || return 1
  return 0
}
if [ "$mode" != keep ] && [ -e "$home" ] && ! home_safe; then
  say REFUSED "홈 디렉토리($home)를 안전하게 지울 수 있는 위치가 아닙니다(다른 계정과 공유하거나 시스템 폴더이거나 링크입니다). '홈 남기기'를 고르세요"; exit 0
fi
if [ "$mode" = archive ] && [ -e "$home" ]; then
  ts=$(date +%Y%m%d-%H%M%S); mkdir -p /var/backups; f="/var/backups/ess-home-$A-$ts.tar.gz"
  if ! (umask 077; tar czf "$f" -C "$(dirname "$home")" "$(basename "$home")") 2>/dev/null || ! tar tzf "$f" >/dev/null 2>&1; then rm -f "$f"; say ERR "홈 폴더를 압축 보관하지 못해 아무것도 지우지 않았습니다"; exit 0; fi
  chmod 600 "$f"; say ARCHIVE "$f"
fi
SUDU=""; [ -e /etc/sudoers ] || SUDU="/usr/etc/sudoers /usr/etc/sudoers.d"
sd=$(grep -rhsE "^[[:space:]]*$A[[:space:]]" /etc/sudoers /etc/sudoers.d $SUDU 2>/dev/null | head -3)
[ -n "$sd" ] && say NOTE "sudoers 에 이 계정이 적힌 줄이 남아 있습니다(직접 정리하세요): $sd"
crontab -r -u "$A" 2>/dev/null
if command -v userdel >/dev/null 2>&1; then
  if [ "$mode" = keep ]; then userdel "$A" 2>&1 | head -3 | sed 's/^/ESS_AI_LOG=/'; else userdel -r "$A" 2>&1 | head -3 | sed 's/^/ESS_AI_LOG=/'; fi
else
  if [ "$mode" = keep ]; then deluser "$A" 2>&1 | head -3 | sed 's/^/ESS_AI_LOG=/'; else deluser --remove-home "$A" 2>&1 | head -3 | sed 's/^/ESS_AI_LOG=/'; fi
fi
rm -f "$rec"
if [ -n "$(pw "$A")" ]; then say ERR "계정이 아직 남아 있습니다"; exit 0; fi
[ "$mode" = keep ] && [ -e "$home" ] && say NOTE "홈 폴더($home)는 그대로 남겼습니다(소유자 이름만 번호로 보입니다)"
[ "$mode" = remove ] && [ -e "$home" ] && say NOTE "홈 폴더($home)가 완전히 지워지지 않았습니다"
echo ESS_AI_OK
"#,
            );
        }
    }
    s.push_str("echo ESS_AI_DONE\n");
    s
}

async fn run_payload(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, payload: &str, timeouts: Timeouts, limit_secs: u64) -> Result<String> {
    let limit = timeouts.command.max(std::time::Duration::from_secs(limit_secs));
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, payload, sudo_password, limit).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    match out? {
        RootRun::NoAdmin(adm) => Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => Ok(o),
    }
}

fn check_name(name: &str) -> Result<()> {
    if name_ok(name) {
        Ok(())
    } else {
        Err(Error::Invalid("invalid account name".into()))
    }
}

/// Read what is known about one account. Changes nothing.
pub async fn account_info(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, name: &str, timeouts: Timeouts) -> Result<AccountInfo> {
    check_name(name)?;
    let out = run_payload(server, key, via, sudo_password, &info_payload(name, &server.user), timeouts, 90).await?;
    parse_info(name, &out)
}

/// The last commands this account typed (only when asked: they can contain secrets).
pub async fn account_history(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, name: &str, timeouts: Timeouts) -> Result<Vec<InfoSection>> {
    check_name(name)?;
    let out = run_payload(server, key, via, sudo_password, &history_payload(name, &server.user), timeouts, 30).await?;
    if has(&out, "ESS_AI_NOUSER") {
        return Err(Error::Invalid("그런 계정이 이 서버에 없습니다".into()));
    }
    Ok(sections(&out).into_iter().map(|(id, lines)| InfoSection { title: id.clone(), id, lines }).collect())
}

/// Lock, unlock or delete one account.
pub async fn account_act(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, name: &str, action: AccountAction, timeouts: Timeouts) -> Result<AccountReport> {
    check_name(name)?;
    let out = run_payload(server, key, via, sudo_password, &action_payload(name, &server.user, action), timeouts, 180).await?;
    Ok(parse_report(&out, action))
}

fn tagged<'a>(out: &'a str, tag: &str) -> Vec<&'a str> {
    let p = format!("ESS_AI_{tag}=");
    out.lines().filter_map(|l| l.strip_prefix(p.as_str())).collect()
}

fn parse_report(out: &str, action: AccountAction) -> AccountReport {
    let notes: Vec<String> = tagged(out, "NOTE").into_iter().map(str::to_string).collect();
    let archive = tagged(out, "ARCHIVE").first().map(|s| s.to_string());
    if has(out, "ESS_AI_NOUSER") {
        return AccountReport { ok: false, message: "그런 계정이 이 서버에 없습니다(이미 지워졌을 수 있습니다)".into(), archive, notes };
    }
    if let Some(r) = tagged(out, "REFUSED").first() {
        return AccountReport { ok: false, message: format!("하지 않았습니다: {r}"), archive, notes };
    }
    if let Some(r) = tagged(out, "ERR").first() {
        let log = tagged(out, "LOG").join(" / ");
        let message = if log.is_empty() { r.to_string() } else { format!("{r} ({log})") };
        return AccountReport { ok: false, message, archive, notes };
    }
    if has(out, "ESS_AI_OK") {
        let message = match action {
            AccountAction::Lock => "계정을 잠갔습니다. 로그인할 수 없고, 접속 중이던 세션은 끊었습니다. 나중에 '잠금 풀기'로 되돌릴 수 있습니다.".to_string(),
            AccountAction::Unlock => "잠금을 풀었습니다.".to_string(),
            AccountAction::Delete { home: HomeAction::Keep } => "계정을 지웠습니다. 홈 폴더는 남겼습니다.".to_string(),
            AccountAction::Delete { home: HomeAction::Archive } => "홈 폴더를 압축해 보관한 뒤 계정을 지웠습니다.".to_string(),
            AccountAction::Delete { home: HomeAction::Remove } => "계정과 홈 폴더를 지웠습니다.".to_string(),
        };
        return AccountReport { ok: true, message, archive, notes };
    }
    AccountReport { ok: false, message: "서버의 답을 이해하지 못했습니다".into(), archive, notes }
}

/// `ESS_AI_BEGIN id` … `ESS_AI_END` blocks, in order.
fn sections(out: &str) -> Vec<(String, Vec<String>)> {
    let mut res: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur: Option<(String, Vec<String>)> = None;
    for l in out.lines() {
        if let Some(id) = l.strip_prefix("ESS_AI_BEGIN ") {
            cur = Some((id.trim().to_string(), Vec::new()));
        } else if l.trim() == "ESS_AI_END" {
            if let Some(c) = cur.take() {
                res.push(c);
            }
        } else if let Some(c) = cur.as_mut() {
            if !l.starts_with("ESS_RC=") && !l.trim().is_empty() {
                c.1.push(l.trim_end().to_string());
            }
        }
    }
    res
}

fn title_of(id: &str) -> &'static str {
    match id {
        "groups" => "소속 그룹",
        "password" => "비밀번호",
        "logins" => "로그인 기록",
        "failed" => "로그인 실패",
        "who" => "지금 접속 중",
        "procs" => "실행 중인 프로세스",
        "sched" => "예약 작업",
        "sudo" => "sudo 권한",
        "keys" => "SSH 키",
        "files" => "파일",
        "outside" => "홈 밖에 남은 이 계정의 파일",
        _ => "기타",
    }
}

fn num<T: std::str::FromStr>(out: &str, tag: &str) -> Option<T> {
    tagged(out, tag).first().and_then(|v| v.trim().parse().ok())
}

const DAY: u64 = 86_400;

fn age_text(secs: u64) -> String {
    let d = secs / DAY;
    if d == 0 {
        "오늘".into()
    } else if d < 60 {
        format!("{d}일 전")
    } else if d < 730 {
        format!("{}개월 전", d / 30)
    } else {
        format!("{}년 전", d / 365)
    }
}

pub(crate) fn parse_info(name: &str, out: &str) -> Result<AccountInfo> {
    if has(out, "ESS_AI_NOUSER") {
        return Err(Error::Invalid("그런 계정이 이 서버에 없습니다".into()));
    }
    if !has(out, "ESS_AI_DONE") {
        return Err(Error::Remote(format!("서버의 답을 이해하지 못했습니다: {}", out.lines().take(3).collect::<Vec<_>>().join(" "))));
    }
    let text = |tag: &str| tagged(out, tag).first().map(|s| s.trim().to_string()).unwrap_or_default();
    let now: u64 = num(out, "NOW").unwrap_or(0);
    let secs = sections(out);
    let lines_of = |id: &str| secs.iter().find(|(i, _)| i == id).map(|(_, l)| l.clone()).unwrap_or_default();
    let processes: u32 = num(out, "PROCS").unwrap_or(0);
    let who = lines_of("who");
    let logged_in = !who.is_empty();
    let never = out.lines().any(|l| l.trim() == "ESS_AI_NEVER=1");
    let last_login: Option<u64> = num::<u64>(out, "LASTTS").filter(|t| *t > 0);
    let newest: Option<u64> = num(out, "NEWEST");
    let home_kb: Option<u64> = num(out, "HOMEKB");
    let home_files: Option<u64> = num(out, "HOMEFILES");
    let keys: u32 = num(out, "KEYS").unwrap_or(0);
    let outside = lines_of("outside");
    let outside_more = outside.len() > 20;
    let outside_files = outside.len().min(20) as u32;
    let sched = lines_of("sched");
    let sudo = lines_of("sudo");
    let linger = lines_of("procs").iter().any(|l| l.contains("linger"));
    let pw_locked = out.lines().any(|l| l.trim() == "ESS_AI_PWLOCKED=1");
    let locked_by_ess = out.lines().any(|l| l.trim() == "ESS_AI_LOCKED_BY_ESS=1");
    let shell = text("SHELL");
    let nologin_shell = shell.ends_with("nologin") || shell.ends_with("/false");
    let locked = locked_by_ess || (pw_locked && nologin_shell);

    // the evidence, and whether it adds up to "nobody uses this"
    let mut signs = Vec::new();
    let mut used = false;
    match (last_login, never) {
        (_, true) => signs.push("한 번도 로그인한 적이 없습니다".to_string()),
        (Some(t), _) if now > 0 && now >= t => {
            let ago = now - t;
            signs.push(format!("마지막 로그인 {}", age_text(ago)));
            if ago < 90 * DAY {
                used = true;
            }
        }
        _ => signs.push("마지막 로그인을 알 수 없습니다".to_string()),
    }
    if logged_in {
        signs.push("지금 접속 중입니다".into());
        used = true;
    }
    if processes > 0 {
        signs.push(format!("실행 중인 프로세스 {processes}개"));
        used = true;
    } else {
        signs.push("실행 중인 프로세스 없음".into());
    }
    if linger {
        signs.push("로그아웃 후에도 사용자 서비스가 유지되도록 설정됨".into());
        used = true;
    }
    if sched.iter().any(|l| !l.starts_with("이 계정이 적힌") || true) && !sched.is_empty() {
        signs.push("예약 작업(cron)이 있습니다".into());
        used = true;
    } else {
        signs.push("예약 작업 없음".into());
    }
    if !sudo.is_empty() {
        signs.push("sudo 권한이 있습니다".into());
    }
    if keys > 0 {
        signs.push(format!("등록된 SSH 키 {keys}개"));
    }
    match (newest, home_kb) {
        (Some(t), kb) if now > 0 && now >= t => {
            let ago = now - t;
            signs.push(format!("홈의 파일을 마지막으로 바꾼 것은 {}{}", age_text(ago), kb.map(|k| format!(" · 홈 {}", kb_text(k))).unwrap_or_default()));
            if ago < 90 * DAY {
                used = true;
            }
        }
        (None, Some(kb)) => signs.push(format!("홈 {}", kb_text(kb))),
        _ => {}
    }
    if outside_files > 0 {
        signs.push(format!("홈 밖에 이 계정 소유 파일이 {}{}개 있습니다", outside_files, if outside_more { " 이상" } else { "" }));
    }
    let idle = !used;
    let text_v = if idle { "안 쓰는 계정으로 보입니다 (최근 로그인·실행 중인 것·예약 작업이 없습니다). 판단은 아래 기록을 보고 직접 하세요.".to_string() } else { "최근에 사용한 기록이 있습니다. 지우기 전에 아래 기록을 꼭 확인하세요.".to_string() };

    let nz = |s: String| if s.is_empty() { None } else { Some(s) };
    let sections_out: Vec<InfoSection> = secs
        .into_iter()
        .map(|(id, lines)| {
            let lines: Vec<String> = lines.into_iter().filter(|l| !l.starts_with("ESS_AI_")).collect();
            InfoSection { title: title_of(&id).to_string(), id, lines }
        })
        .filter(|s| !s.lines.is_empty() || matches!(s.id.as_str(), "procs" | "sched" | "who" | "outside" | "logins"))
        .collect();
    Ok(AccountInfo {
        name: name.to_string(),
        uid: num(out, "UID").unwrap_or(0),
        gid: num(out, "GID").unwrap_or(0),
        home: text("HOME"),
        shell,
        comment: text("COMMENT"),
        locked,
        locked_by_ess,
        logged_in,
        processes,
        home_kb,
        home_files,
        outside_files,
        outside_more,
        block_lock: nz(text("BLOCK_LOCK")),
        block_delete: nz(text("BLOCK_DELETE")),
        verdict: Verdict { idle, text: text_v, signs },
        sections: sections_out,
    })
}

fn kb_text(kb: u64) -> String {
    if kb < 1024 {
        format!("{kb}KB")
    } else if kb < 1024 * 1024 {
        format!("{}MB", kb / 1024)
    } else {
        format!("{:.1}GB", kb as f64 / 1024.0 / 1024.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "ESS_AI_UID=1002\nESS_AI_GID=1002\nESS_AI_HOME=/home/sshtest\nESS_AI_SHELL=/bin/bash\nESS_AI_COMMENT=\nESS_AI_NOW=1800000000\nESS_AI_BLOCK_LOCK=\nESS_AI_BLOCK_DELETE=\n\
ESS_AI_BEGIN groups\nsshtest users\nESS_AI_END\nESS_AI_BEGIN logins\nESS_AI_LASTTS=1780000000\nsshtest pts/1 192.168.0.3 Sun Dec 6 02:18:00 2026\nESS_AI_END\n\
ESS_AI_BEGIN procs\nESS_AI_PROCS=0\nESS_AI_END\nESS_AI_BEGIN sched\nESS_AI_END\nESS_AI_BEGIN files\nESS_AI_HOMEKB=12288\nESS_AI_HOMEFILES=40\nESS_AI_NEWEST=1770000000\nESS_AI_END\n\
ESS_AI_BEGIN outside\nESS_AI_END\nESS_AI_DONE\n";

    #[test]
    fn names_are_checked_before_they_go_near_a_shell() {
        for ok in ["bob", "_svc", "a.b-c_d", "Bob1"] {
            assert!(name_ok(ok), "{ok}");
        }
        for bad in ["", "1bob", "a b", "a;b", "a$(id)", "a'b", "-rf", &"x".repeat(33), "a/b", "a\nb"] {
            assert!(!name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn an_idle_account_is_recognised_and_its_evidence_listed() {
        let i = parse_info("sshtest", SAMPLE).unwrap();
        assert_eq!((i.uid, i.home.as_str()), (1002, "/home/sshtest"));
        assert!(i.verdict.idle, "{:?}", i.verdict);
        assert!(i.verdict.signs.iter().any(|s| s.contains("마지막 로그인") && s.contains("개월 전")), "{:?}", i.verdict.signs);
        assert!(i.verdict.signs.iter().any(|s| s.contains("프로세스 없음")));
        assert!(i.verdict.signs.iter().any(|s| s.contains("홈 12MB")));
        assert_eq!((i.home_kb, i.home_files, i.processes), (Some(12288), Some(40), 0));
        assert!(i.block_delete.is_none() && i.block_lock.is_none());
        assert!(i.sections.iter().any(|s| s.id == "logins" && s.title == "로그인 기록"));
    }

    #[test]
    fn anything_running_or_recent_means_it_is_not_idle() {
        let running = SAMPLE.replace("ESS_AI_PROCS=0", "ESS_AI_PROCS=3");
        assert!(!parse_info("a", &running).unwrap().verdict.idle);
        let recent = SAMPLE.replace("ESS_AI_LASTTS=1780000000", "ESS_AI_LASTTS=1799000000");
        assert!(!parse_info("a", &recent).unwrap().verdict.idle);
        let cron = SAMPLE.replace("ESS_AI_BEGIN sched\n", "ESS_AI_BEGIN sched\n0 3 * * * backup.sh\n");
        let c = parse_info("a", &cron).unwrap();
        assert!(!c.verdict.idle && c.verdict.signs.iter().any(|s| s.contains("예약 작업(cron)이 있습니다")));
        let on = SAMPLE.replace("ESS_AI_BEGIN groups", "ESS_AI_BEGIN who\na pts/0 x\nESS_AI_END\nESS_AI_BEGIN groups");
        let w = parse_info("a", &on).unwrap();
        assert!(w.logged_in && !w.verdict.idle);
    }

    #[test]
    fn a_refusal_from_the_server_is_passed_on() {
        let s = SAMPLE.replace("ESS_AI_BLOCK_DELETE=\n", "ESS_AI_BLOCK_DELETE=실행 중인 프로세스가 2개 있습니다\n");
        let i = parse_info("a", &s).unwrap();
        assert_eq!(i.block_delete.as_deref(), Some("실행 중인 프로세스가 2개 있습니다"));
        assert!(i.block_lock.is_none());
    }

    #[test]
    fn a_missing_account_and_a_garbled_answer_are_errors() {
        assert!(parse_info("a", "ESS_AI_NOUSER\n").is_err());
        assert!(parse_info("a", "something else").is_err());
    }

    #[test]
    fn reports_say_what_happened() {
        let r = parse_report("ESS_AI_REFUSED=시스템 계정입니다(UID 5)\nESS_AI_DONE\n", AccountAction::Lock);
        assert!(!r.ok && r.message.contains("시스템 계정"));
        let r = parse_report("ESS_AI_ARCHIVE=/var/backups/x.tar.gz\nESS_AI_NOTE=sudoers 에 남음\nESS_AI_OK\nESS_AI_DONE\n", AccountAction::Delete { home: HomeAction::Archive });
        assert!(r.ok && r.archive.as_deref() == Some("/var/backups/x.tar.gz") && r.notes.len() == 1 && r.message.contains("압축"));
        let r = parse_report("ESS_AI_LOG=userdel: boom\nESS_AI_ERR=계정이 아직 남아 있습니다\nESS_AI_DONE\n", AccountAction::Delete { home: HomeAction::Keep });
        assert!(!r.ok && r.message.contains("남아 있습니다") && r.message.contains("boom"));
        assert!(!parse_report("garbage", AccountAction::Unlock).ok);
        assert!(!parse_report("ESS_AI_NOUSER\n", AccountAction::Lock).ok);
    }

    #[test]
    fn the_payloads_never_contain_the_heredoc_terminator_and_quote_the_name() {
        for a in [AccountAction::Lock, AccountAction::Unlock, AccountAction::Delete { home: HomeAction::Archive }] {
            let p = action_payload("bob", "ops", a);
            assert!(!p.contains("ESS_PAYLOAD\n"));
            assert!(p.starts_with("A='bob'\nLOGIN='ops'\n"));
        }
        assert!(!info_payload("bob", "ops").contains("ESS_PAYLOAD\n"));
        // a login name with a quote cannot break out
        assert!(info_payload("bob", "o'ps").contains(r"LOGIN='o'\''ps'"));
    }
}
