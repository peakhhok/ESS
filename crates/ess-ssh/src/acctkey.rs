//! A key of its own for an account on a server, and new accounts.
//!
//! ESS only ever logs in as the server's login account; the other accounts of a server are used by people. Giving such
//! an account a key of its own means putting the public key into that account's `authorized_keys` (as root, through
//! `sudo`) — and, when a key is replaced, taking the old one out in the same step. Nothing but the public key travels,
//! and it is passed as an argument of a script that reads the sudo password from stdin (never from a command line).

use crate::conn::connect;
use crate::executor::run;
use crate::sudo::{gate, Gate};
use crate::sshd::{admin_text, classify_sudo_error, report, valid_login_name, Admin, ChangeOutcome, ChangeReport};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use crate::executor::tty_probe;
use std::time::Duration;
use zeroize::Zeroizing;

/// stdin: line 1 = sudo password (may be empty), then the account, the new public key line, the old one (may be empty).
const KEY_SCRIPT: &str = r#"IFS= read -r p; IFS= read -r u; IFS= read -r n; IFS= read -r o
INNER='u="$1"; n="$2"; o="$3"
home=$(getent passwd "$u" | cut -d: -f6)
if [ -z "$home" ] || [ ! -d "$home" ]; then echo ESS_ERR_NOHOME; exit 3; fi
d="$home/.ssh"; f="$d/authorized_keys"
if [ ! -d "$d" ]; then mkdir -p "$d" && chown "$u": "$d" && chmod 700 "$d" || { echo ESS_ERR_DIR; exit 4; }; fi
if [ ! -e "$f" ]; then : > "$f" && chown "$u": "$f" && chmod 600 "$f" || { echo ESS_ERR_FILE; exit 5; }; fi
fail() { rm -f "$f.ess-new"; echo ESS_ERR_WRITE; exit 6; }
if [ -n "$o" ]; then grep -vxF -- "$o" "$f" > "$f.ess-new"; [ $? -le 1 ]; else cat "$f" > "$f.ess-new"; fi || fail
if [ -s "$f.ess-new" ] && [ -n "$(tail -c 1 "$f.ess-new")" ]; then echo >> "$f.ess-new" || fail; fi
grep -qxF -- "$n" "$f.ess-new" || printf "%s\n" "$n" >> "$f.ess-new" || fail
# the file is emptied only when the new content surely fits: a full disk leaves it as it was
if [ "$(cat "$f.ess-new"; echo .)" != "$(cat "$f"; echo .)" ]; then
  cp "$f.ess-new" "$f.ess-room" 2>/dev/null || { rm -f "$f.ess-room"; fail; }
  rm -f "$f.ess-room"; cat "$f.ess-new" > "$f" || fail
fi
rm -f "$f.ess-new"
if command -v restorecon >/dev/null 2>&1; then restorecon -R "$d" >/dev/null 2>&1 || true; fi
if grep -qxF -- "$n" "$f"; then echo ESS_KEY_OK; else echo ESS_ERR_WRITE; exit 6; fi'
if [ "$(id -u)" = 0 ]; then sh -c "$INNER" sh "$u" "$n" "$o" 2>&1
elif [ -z "$p" ]; then LC_ALL=C LANGUAGE=C sudo -n sh -c "$INNER" sh "$u" "$n" "$o" 2>&1
else printf '%s\n' "$p" | LC_ALL=C LANGUAGE=C sudo -S -k -p "
" sh -c "$INNER" sh "$u" "$n" "$o" 2>&1
fi
echo "ESS_RC=$?""#;

/// A public key line that can travel as one script argument: `ssh-ed25519 AAAA… [comment]`, one line, no quotes.
fn pub_line_ok(l: &str) -> bool {
    let t = l.trim();
    !t.is_empty() && t.len() < 1024 && t.starts_with("ssh-") && !t.contains(['\n', '\r', '\0', '"', '\'', '\\', '`', '$']) && t.split_whitespace().count() >= 2
}

/// Put `new_key`'s public key into `target`'s `authorized_keys` (and take `old_public` out of it, when given), then try
/// a brand-new login as `target` with the new key. The login is only a bonus check (an account may well be forbidden to
/// log in over SSH); the key being in the file is what counts.
#[allow(clippy::too_many_arguments)]
pub async fn account_key_set(server: &Server, login_key: &KeyEntry, via: &[Hop], target: &str, new_key: &KeyEntry, old_public: Option<&str>, sudo_password: Option<&str>, timeouts: Timeouts) -> Result<ChangeReport> {
    if !valid_login_name(target) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    let new_pub = new_key.public_openssh.trim().to_string();
    if !pub_line_ok(&new_pub) || old_public.is_some_and(|o| !o.trim().is_empty() && !pub_line_ok(o)) {
        return Err(Error::Invalid("the public key line is not usable".into()));
    }
    let a = connect(server, login_key, via, timeouts.connect, false).await?;
    let limit = timeouts.command.max(Duration::from_secs(30));
    let r = async {
        let password = match gate(&a, sudo_password, limit).await {
            Gate::Run(p) => p,
            Gate::Blocked(adm) => return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm))),
        };
        let mut stdin = Zeroizing::new(Vec::<u8>::new());
        stdin.extend_from_slice(password.as_ref().map_or("", |p| p.as_str()).as_bytes());
        stdin.push(b'\n');
        stdin.extend_from_slice(format!("{target}\n{new_pub}\n{}\n", old_public.map(str::trim).unwrap_or("")).as_bytes());
        // without the last line the connection went before the answer arrived: the key may well be there
        let out = run(&a, &crate::sshd::sh_c(KEY_SCRIPT), &stdin, limit).await.map(|o| o.stdout).unwrap_or_default();
        let rc = out.lines().rev().find_map(|l| l.strip_prefix("ESS_RC=")).and_then(|v| v.trim().parse::<i32>().ok());
        let wrote = out.contains("ESS_KEY_OK");
        if rc.is_some_and(|c| c != 0 || !wrote) {
            let text = out.lines().filter(|l| !l.starts_with("ESS_RC=")).collect::<Vec<_>>().join("\n");
            let why = if text.contains("ESS_ERR_NOHOME") {
                format!("{target} 계정의 홈 폴더를 찾지 못했습니다.")
            } else if text.contains("ESS_ERR_") {
                format!("{target} 계정의 authorized_keys 를 쓰지 못했습니다.")
            } else {
                let given = password.is_some();
                match classify_sudo_error(&text, given) {
                    Admin::Failed(m) => format!("서버가 키 등록을 받아들이지 않았습니다: {m}"),
                    other => admin_text(&other),
                }
            };
            return Ok(report(ChangeOutcome::NotApplied, why));
        }
        let mut as_target = server.clone();
        as_target.user = target.to_string();
        let login_ok = match connect(&as_target, new_key, via, timeouts.connect, false).await {
            Ok(b) => {
                let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                true
            }
            Err(_) => false,
        };
        if !login_ok && !wrote {
            return Ok(report(ChangeOutcome::AutoRestorePending, format!("연결이 끊겨 {target} 계정의 키가 바뀌었는지 확인하지 못했습니다. 새 키는 키 목록에 남겨 두었습니다. 키를 다시 바꾸면 마무리됩니다.")));
        }
        let detail = if login_ok {
            format!("{target} 계정에 새 키를 넣고, 그 키로 로그인되는 것까지 확인했습니다.")
        } else {
            format!("{target} 계정의 authorized_keys 에 새 키를 넣은 것을 확인했습니다. (이 계정은 SSH 로그인이 막혀 있거나 서버 설정이 달라 로그인 시험은 통과하지 못했습니다.)")
        };
        Ok(report(ChangeOutcome::Applied, detail))
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

/// stdin: line 1 = sudo password (may be empty), line 2 = the new account.
const CREATE_SCRIPT: &str = r#"IFS= read -r p; IFS= read -r u
INNER='if id "$1" >/dev/null 2>&1; then echo ESS_EXISTS; exit 2; fi
if command -v useradd >/dev/null 2>&1; then useradd -m -s /bin/bash -- "$1" || exit 3
elif command -v adduser >/dev/null 2>&1; then adduser -D -s /bin/sh "$1" || exit 3
else echo ESS_NOTOOL; exit 4; fi
id "$1" >/dev/null 2>&1 && echo ESS_CREATED || exit 5'
if [ "$(id -u)" = 0 ]; then sh -c "$INNER" sh "$u" 2>&1
elif [ -z "$p" ]; then LC_ALL=C LANGUAGE=C sudo -n sh -c "$INNER" sh "$u" 2>&1
else printf '%s\n' "$p" | LC_ALL=C LANGUAGE=C sudo -S -k -p "
" sh -c "$INNER" sh "$u" 2>&1
fi
echo "ESS_RC=$?""#;

/// Make a new account on the server (a home folder and a login shell; no password yet — the caller sets one next).
pub async fn account_create(server: &Server, login_key: &KeyEntry, via: &[Hop], name: &str, sudo_password: Option<&str>, timeouts: Timeouts) -> Result<ChangeReport> {
    if !valid_login_name(name) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    let a = connect(server, login_key, via, timeouts.connect, false).await?;
    let limit = timeouts.command.max(Duration::from_secs(30));
    let r = async {
        let password = match gate(&a, sudo_password, limit).await {
            Gate::Run(p) => p,
            Gate::Blocked(adm) => return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm))),
        };
        let mut stdin = Zeroizing::new(Vec::<u8>::new());
        stdin.extend_from_slice(password.as_ref().map_or("", |p| p.as_str()).as_bytes());
        stdin.push(b'\n');
        stdin.extend_from_slice(format!("{name}\n").as_bytes());
        let out = run(&a, &crate::sshd::sh_c(CREATE_SCRIPT), &stdin, limit).await.map(|o| o.stdout).unwrap_or_default();
        if out.contains("ESS_EXISTS") {
            return Ok(report(ChangeOutcome::NotApplied, format!("{name} 계정이 서버에 이미 있습니다.")));
        }
        if out.contains("ESS_NOTOOL") {
            return Ok(report(ChangeOutcome::NotApplied, "이 서버에는 계정을 만드는 도구(useradd·adduser)가 없습니다."));
        }
        if out.contains("ESS_CREATED") {
            return Ok(report(ChangeOutcome::Applied, format!("{name} 계정을 만들었습니다.")));
        }
        if !out.lines().any(|l| l.starts_with("ESS_RC=")) {
            return Ok(report(ChangeOutcome::AutoRestorePending, format!("연결이 끊겨 {name} 계정이 만들어졌는지 확인하지 못했습니다. 계정 목록을 새로 읽어 확인하세요.")));
        }
        let text = out.lines().filter(|l| !l.starts_with("ESS_RC=")).collect::<Vec<_>>().join("\n");
        let given = password.is_some();
        Ok(report(
            ChangeOutcome::NotApplied,
            match classify_sudo_error(&text, given) {
                Admin::Failed(m) => format!("서버가 계정 만들기를 받아들이지 않았습니다: {m}"),
                other => admin_text(&other),
            },
        ))
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

/// stdin: line 1 = sudo password (may be empty), then one `account:password` line per account to check. The accounts'
/// password hashes are read once as root; each stored password is hashed the same way (`crypt` of the system, through
/// perl or python) and compared. Passwords and hashes only travel through pipes and shell variables.
const VERIFY_SCRIPT: &str = concat!("IFS= read -r p\n", tty_probe!(), r#"# musl's getent lists nothing for `shadow` (and says it succeeded): the file itself then
RD='x=$(getent shadow 2>/dev/null); if [ -n "$x" ]; then printf "%s\n" "$x"; else cat /etc/shadow; fi'
if [ "$(id -u)" = 0 ]; then SH=$(sh -c "$RD" 2>/dev/null)
elif [ -z "$p" ]; then SH=$(sudo -n sh -c "$RD" 2>/dev/null)
else SH=$(printf '%s\n' "$p" | sudo -S -k -p "" sh -c "$RD" 2>/dev/null)
fi
if [ -z "$SH" ]; then echo ESS_NOROOT; exit 0; fi
# RHEL 8 and its relatives may have neither perl nor a `python3` command: the system's own Python then (on RHEL 7
# that one is Python 2, which `sys.stdin.buffer` below turns away)
PY=python3; command -v python3 >/dev/null 2>&1 || PY=/usr/libexec/platform-python
if command -v perl >/dev/null 2>&1; then T=perl
elif command -v "$PY" >/dev/null 2>&1 && "$PY" -c 'import sys,ctypes,ctypes.util;sys.stdin.buffer;ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.2").crypt' >/dev/null 2>&1; then T=py
elif command -v python >/dev/null 2>&1 && python -c 'import crypt' >/dev/null 2>&1; then T=py2
elif command -v cryptpw >/dev/null 2>&1; then T=bb
else echo ESS_NOTOOL; exit 0; fi
while IFS= read -r l; do
  [ -n "$l" ] || continue
  u=${l%%:*}; pw=${l#*:}
  h=$(printf '%s\n' "$SH" | while IFS=: read -r sn sp _; do [ "$sn" = "$u" ] && { echo "$sp"; break; }; done)
  case "$h" in
    "") echo "ESS_V $u NOHASH"; continue;;
    '!'*|'*'*) echo "ESS_V $u LOCKED"; continue;;
  esac
  if [ "$T" = perl ]; then
    r=$(printf '%s\n%s\n' "$h" "$pw" | perl -e '$h=<STDIN>;$p=<STDIN>;chomp($h,$p);print((crypt($p,$h) eq $h)?"OK":"NO")' 2>/dev/null)
  elif [ "$T" = py ]; then
    # the C library's crypt(): Python 3.13 dropped its own `crypt` module
    r=$(printf '%s\n%s\n' "$h" "$pw" | "$PY" -c 'import sys,ctypes,ctypes.util
h=sys.stdin.buffer.readline().rstrip(b"\n");p=sys.stdin.buffer.readline().rstrip(b"\n")
c=ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.2").crypt
c.restype=ctypes.c_char_p;c.argtypes=[ctypes.c_char_p,ctypes.c_char_p];o=c(p,h)
print("ERR" if not o or o.startswith(b"*") else "OK" if o==h else "NO")' 2>/dev/null)
  elif [ "$T" = py2 ]; then
    # CentOS and RHEL 7: Python 2 only, without perl on a minimal image
    r=$(printf '%s\n%s\n' "$h" "$pw" | python -c 'import sys,crypt
h=sys.stdin.readline().rstrip("\n");p=sys.stdin.readline().rstrip("\n")
o=crypt.crypt(p,h)
print("ERR" if not o or o.startswith("*") else "OK" if o==h else "NO")' 2>/dev/null)
  else
    # busybox (Alpine without perl and python): it knows the md5/sha records, nothing else
    case "$h" in '$6$'*) m=sha512;; '$5$'*) m=sha256;; '$1$'*) m=md5;; *) m=;; esac
    s=${h#\$?\$}; s=${s%\$*}; r=
    [ -n "$m" ] && r=$(printf '%s\n' "$pw" | cryptpw -m "$m" -S "$s" 2>/dev/null)
    # "no" only when the same salt was really used; anything else is "could not check"
    case "$r" in "$h") r=OK;; "${h%\$*}\$"*) r=NO;; *) r=ERR;; esac
  fi
  echo "ESS_V $u ${r:-ERR}"
done
echo ESS_DONE"#);

/// What the server says about one stored password.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PasswordCheck {
    pub user: String,
    /// `ok` (the server has this password), `mismatch`, `locked` (no password login is possible, nothing to compare),
    /// `unknown` (could not be checked).
    pub state: String,
}

/// Compare stored passwords with the server's records. Needs administrator rights (the shadow file is read as root).
/// `Ok(None)` when that is not available or the server lacks a way to hash (the caller shows "could not check").
pub async fn verify_account_passwords(server: &Server, login_key: &KeyEntry, via: &[Hop], items: &[(String, String)], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<Option<Vec<PasswordCheck>>> {
    if items.iter().any(|(u, p)| !valid_login_name(u) || p.is_empty() || p.contains(['\n', '\r', '\0'])) {
        return Err(Error::Invalid("unusual account name or password".into()));
    }
    let a = connect(server, login_key, via, timeouts.connect, false).await?;
    let limit = timeouts.command.max(Duration::from_secs(45));
    let r = async {
        let password = match gate(&a, sudo_password, limit).await {
            Gate::Run(p) => p,
            Gate::Blocked(_) => return Ok(None),
        };
        let mut stdin = Zeroizing::new(Vec::<u8>::new());
        stdin.extend_from_slice(password.as_ref().map_or("", |p| p.as_str()).as_bytes());
        stdin.push(b'\n');
        for (u, p) in items {
            stdin.extend_from_slice(format!("{u}:{p}\n").as_bytes());
        }
        let out = run(&a, &crate::sshd::sh_c(VERIFY_SCRIPT), &stdin, limit).await?;
        Ok(parse_verify(&out.stdout, items))
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

fn parse_verify(out: &str, items: &[(String, String)]) -> Option<Vec<PasswordCheck>> {
    if out.contains("ESS_NOROOT") || out.contains("ESS_NOTOOL") || !out.contains("ESS_DONE") {
        return None;
    }
    Some(
        items
            .iter()
            .map(|(u, _)| {
                let word = out.lines().find_map(|l| l.strip_prefix("ESS_V ").and_then(|r| r.strip_prefix(u.as_str())).and_then(|r| r.strip_prefix(' '))).unwrap_or("");
                let state = match word.trim() {
                    "OK" => "ok",
                    "NO" => "mismatch",
                    "LOCKED" => "locked",
                    _ => "unknown",
                };
                PasswordCheck { user: u.clone(), state: state.into() }
            })
            .collect(),
    )
}

/// What sshd decides for one account: the settings that matter for logging in, as `sshd -T -C user=…` prints them
/// (so `Match` blocks for that user are applied). Repeated options (`allowusers a`, `allowusers b`) come as repeated pairs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LoginRules {
    pub user: String,
    pub values: Vec<(String, String)>,
}

/// Read, with administrator rights, how sshd treats each of `users` (password / key / root login, allow and deny lists).
/// `Ok(None)` when it cannot be read (no administrator rights, no `sshd`, or `sshd -T` refuses to run there).
/// Servers whose sshd does not know `-C` give one global answer, which is then used for every user.
pub async fn account_login_rules(server: &Server, login_key: &KeyEntry, via: &[Hop], users: &[String], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<Option<Vec<LoginRules>>> {
    if users.iter().any(|u| !valid_login_name(u)) {
        return Err(Error::Invalid("unusual account name".into()));
    }
    let a = connect(server, login_key, via, timeouts.connect, false).await?;
    let limit = timeouts.command.max(Duration::from_secs(45));
    let r = async {
        let password = match gate(&a, sudo_password, limit).await {
            Gate::Run(p) => p,
            Gate::Blocked(_) => return Ok(None),
        };
        let mut stdin = Zeroizing::new(Vec::<u8>::new());
        stdin.extend_from_slice(password.as_ref().map_or("", |p| p.as_str()).as_bytes());
        stdin.push(b'\n');
        for u in users {
            stdin.extend_from_slice(format!("{u}\n").as_bytes());
        }
        let out = run(&a, &crate::sshd::sh_c(RULES_SCRIPT), &stdin, limit).await?;
        Ok(parse_rules(&out.stdout))
    }
    .await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

const RULES_SCRIPT: &str = concat!("IFS= read -r p\n", tty_probe!(), r#"S=
for d in /usr/sbin /usr/local/sbin /sbin /usr/bin; do [ -x "$d/sshd" ] && { S="$d/sshd"; break; }; done
[ -z "$S" ] && S=$(command -v sshd 2>/dev/null)
if [ -z "$S" ]; then echo ESS_NOSSHD; exit 0; fi
R() {
  if [ "$(id -u)" = 0 ]; then "$@"
  elif [ -z "$p" ]; then sudo -n "$@"
  else printf '%s\n' "$p" | sudo -S -k -p "" "$@"
  fi
}
KEYS='^(passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|challengeresponseauthentication|usepam|authenticationmethods|permitrootlogin|permitemptypasswords|allowusers|denyusers|allowgroups|denygroups|authorizedkeysfile) '
G=
while IFS= read -r u; do
  [ -n "$u" ] || continue
  o=$(R "$S" -T -C "user=$u,host=localhost,addr=127.0.0.1" 2>/dev/null | grep -iE "$KEYS")
  if [ -z "$o" ]; then
    if [ -z "$G" ]; then G=$(R "$S" -T 2>/dev/null | grep -iE "$KEYS"); fi
    o=$G
    if [ -z "$o" ]; then echo ESS_NOROOT; exit 0; fi
  fi
  echo "ESS_U $u"
  printf '%s\n' "$o"
done
echo ESS_DONE"#);

fn parse_rules(out: &str) -> Option<Vec<LoginRules>> {
    if out.contains("ESS_NOSSHD") || out.contains("ESS_NOROOT") || !out.contains("ESS_DONE") {
        return None;
    }
    let mut all: Vec<LoginRules> = Vec::new();
    for l in out.lines() {
        if let Some(u) = l.strip_prefix("ESS_U ") {
            all.push(LoginRules { user: u.trim().to_string(), values: Vec::new() });
        } else if l.starts_with("ESS_") {
            continue;
        } else if let (Some(cur), Some((k, v))) = (all.last_mut(), l.trim().split_once(' ')) {
            cur.values.push((k.to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Some(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_sshd_says_per_account_is_read_from_the_marked_blocks() {
        let out = "ESS_U root\npermitrootlogin without-password\npasswordauthentication yes\nallowusers a\nallowusers b\nESS_U ops\npasswordauthentication no\nESS_DONE\n";
        let r = parse_rules(out).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].user, "root");
        assert_eq!(r[0].values.iter().filter(|(k, _)| k == "allowusers").count(), 2);
        assert_eq!(r[1].values, vec![("passwordauthentication".to_string(), "no".to_string())]);
        assert!(parse_rules("ESS_NOROOT\n").is_none() && parse_rules("ESS_NOSSHD\n").is_none() && parse_rules("ESS_U x\n").is_none());
    }

    #[test]
    fn only_plain_public_key_lines_travel_as_arguments() {
        assert!(pub_line_ok("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc ess-key"));
        assert!(!pub_line_ok(""));
        assert!(!pub_line_ok("ssh-ed25519"));
        assert!(!pub_line_ok("ssh-ed25519 AAAA x\nssh-ed25519 BBBB y"));
        assert!(!pub_line_ok("ssh-ed25519 AAAA $(reboot)"));
        assert!(!pub_line_ok("ssh-ed25519 AAAA 'x'"));
        assert!(!pub_line_ok("not-a-key AAAA x"));
    }

    #[test]
    fn the_verdict_lines_are_read_per_account() {
        let items = vec![("alice".to_string(), "x".to_string()), ("bob".to_string(), "y".to_string()), ("al".to_string(), "z".to_string()), ("carol".to_string(), "w".to_string())];
        let out = "ESS_V alice OK\nESS_V bob NO\nESS_V al LOCKED\nESS_DONE\n";
        let r = parse_verify(out, &items).unwrap();
        let states: Vec<&str> = r.iter().map(|c| c.state.as_str()).collect();
        assert_eq!(states, ["ok", "mismatch", "locked", "unknown"]);
        assert!(parse_verify("ESS_NOROOT\n", &items).is_none());
        assert!(parse_verify("ESS_V alice OK\n", &items).is_none(), "a cut-off answer is not trusted");
    }
}
