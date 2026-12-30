//! Organization feature, server side: make a target server trust the organization's CA, create and
//! remove the per-user accounts, say which certificate holder may use which account, and check that a
//! certificate really logs in.
//!
//! Nothing here knows about the organization model (`ess-host`): it gets plain names and text and
//! validates every one of them again before it goes near the server's shell. Everything that changes
//! sshd uses the safe procedure of [`crate::sshd`] (backup, `sshd -t`, `sshd -T`, a timer on the server
//! that undoes it, and a brand-new login before it is kept).

use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, after, has, run_root, sshd_change_with, ChangeOutcome, ChangeReport, Paths, Plan, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;

/// First line of the CA public key file written by ESS; a file at that path without it is not ours.
pub const CA_FILE_MARK: &str = "# Managed by ESS (EasySecureSSH). Certificates signed by this CA may log in.";

/// Where the organization's files live on a target server.
#[derive(Debug, Clone)]
pub struct OrgPaths {
    pub ca_pub: String,
    pub principals_dir: String,
    /// Where the emergency key's file (one per administration account, root-owned) lives; the "organization only" lock
    /// points sshd's `AuthorizedKeysFile` here.
    pub emergency_dir: String,
    pub sshd: Paths,
    /// The organization's name, written (cleaned) to a root-owned file next to the principals so the security report can
    /// say whose account it is. Empty = write nothing, change nothing.
    pub org_label: String,
}

impl Default for OrgPaths {
    fn default() -> Self {
        Self { ca_pub: "/etc/ssh/ess_ca.pub".into(), principals_dir: "/etc/ssh/auth_principals".into(), emergency_dir: "/etc/ssh/ess-emergency".into(), sshd: Paths::default(), org_label: String::new() }
    }
}

/// The two label groups: who in the organization an account is. They only *name* the role (the security report reads them);
/// nothing grants anything through them, and a failure to make or fill them never stops a login.
pub const ROOT_GROUP: &str = "ess-root";
pub const ADMIN_GROUP: &str = "ess-admins";

/// The file (inside the principals directory) that holds the organization's name.
pub const ORG_LABEL_FILE: &str = ".ess-org";

/// What an account is in the organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgRole {
    /// The organization's own management account (the root administrator's).
    Root,
    /// A sub-administrator.
    Admin,
    /// An ordinary user.
    Member,
}

/// An organization name as it is written to the server: one line, letters (any script), digits, spaces and a few
/// harmless marks, at most 60 characters. Anything else is dropped, so it can never break out of a quoted shell word.
pub fn clean_org_label(name: &str) -> String {
    let t: String = name.chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')' | '&')).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    t.chars().take(60).collect()
}

fn path_ok(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 200 && !p.contains("..") && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
}

impl OrgPaths {
    fn check(&self) -> Result<()> {
        if !path_ok(&self.ca_pub) || !path_ok(&self.principals_dir) || !path_ok(&self.emergency_dir) {
            return Err(Error::Invalid("unsafe path for the organization files".into()));
        }
        Ok(())
    }
    fn dir(&self) -> &str {
        self.principals_dir.trim_end_matches('/')
    }
    fn emergency(&self) -> &str {
        self.emergency_dir.trim_end_matches('/')
    }
}

/// First line of an emergency key file written by ESS.
pub const EMERGENCY_FILE_MARK: &str = "# Managed by ESS (EasySecureSSH). Emergency key of the organization for this account.";

/// `[a-z][a-z0-9_-]{1,30}`: what an account name on a target server may look like.
fn account_ok(a: &str) -> bool {
    let b = a.as_bytes();
    (2..=31).contains(&b.len()) && b[0].is_ascii_lowercase() && b[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn ca_line_ok(line: &str) -> bool {
    let l = line.trim();
    l.starts_with("ssh-ed25519 AAAA") && !l.contains(['\n', '\r', '\'', '"', '\\', '$', '`']) && l.len() < 400 && l.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

fn files_payload(paths: &OrgPaths, ca_line: &str) -> String {
    format!(
        r#"umask 022
CA='{ca}'; DIR='{dir}'
# Somebody else's trust setup (a company CA, principals files elsewhere): sshd takes the first value it sees,
# so ours would silently replace it. Leave such servers alone.
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
if S=$(command -v sshd) && eff=$("$S" -T {sargs} -C "user=ess,host=localhost,addr=127.0.0.1" 2>/dev/null); then
  other=$(printf '%s\n' "$eff" | while read -r k v _; do kl=$(printf '%s' "$k" | tr 'A-Z' 'a-z'); case "$kl" in (trustedusercakeys) [ "$v" != none ] && [ "$v" != "$CA" ] && echo "$k $v";; (authorizedprincipalsfile) [ "$v" != none ] && [ "$v" != "$DIR/%u" ] && echo "$k $v";; esac; done)
  if [ -n "$other" ]; then echo ESS_ERR_OTHER_TRUST; printf '%s\n' "$other" | sed 's/^/ESS_SEEN /'; exit 0; fi
fi
if [ -s "$CA" ] && ! head -n 1 "$CA" | grep -q 'Managed by ESS'; then echo ESS_ERR_FOREIGN_CA; exit 0; fi
# Ours by its first line, but another organization's CA: replacing it would cut that organization off.
if [ -s "$CA" ]; then
  have=$(sed -n 2p "$CA" | while read -r a b _ || [ -n "$a" ]; do echo "$a $b"; done); want=$(printf '%s' '{line}' | while read -r a b _ || [ -n "$a" ]; do echo "$a $b"; done)
  if [ -n "$have" ] && [ "$have" != "$want" ]; then echo ESS_ERR_OTHER_ORG; exit 0; fi
fi
mkdir -p "$DIR" || {{ echo ESS_ERR_MKDIR; exit 0; }}
chown root:root "$DIR" 2>/dev/null; chmod 755 "$DIR"
# the group the organization's accounts join (see the Match block in sshd's drop-in); not fatal when it cannot be made
G='{group}'; MK="$DIR/.ess-managed"
if ! getent group "$G" >/dev/null 2>&1; then
  if groupadd -r "$G" >/dev/null 2>&1 || addgroup -S "$G" >/dev/null 2>&1; then mkdir -p "$MK" && chmod 755 "$MK" && printf '%s\n' 'Group made by ESS (EasySecureSSH).' > "$MK/.group"; fi
fi
{label}{{ printf '%s\n' '{mark}'; cat <<'ESS_CA'
{line}
ESS_CA
}} > "$CA.ess.tmp" || {{ echo ESS_ERR_WRITE; exit 0; }}
chown root:root "$CA.ess.tmp" 2>/dev/null; chmod 644 "$CA.ess.tmp"
mv -f "$CA.ess.tmp" "$CA" || {{ echo ESS_ERR_WRITE; exit 0; }}
echo ESS_ORG_FILES_OK
"#,
        ca = paths.ca_pub,
        dir = paths.dir(),
        sargs = paths.sshd.sshd_args,
        mark = CA_FILE_MARK,
        group = crate::sshd::ORG_GROUP,
        label = label_script(paths),
        line = ca_line.trim(),
    )
}

/// The shell line that writes the organization's name (nothing when there is none). Only cleaned text goes in, inside
/// single quotes, so it cannot end the quote. Not fatal when it fails: the label is only for the report.
fn label_script(paths: &OrgPaths) -> String {
    let l = clean_org_label(&paths.org_label);
    if l.is_empty() {
        return String::new();
    }
    format!("{{ printf '%s\\n' '{l}' > \"$DIR/{ORG_LABEL_FILE}.tmp\" && chmod 644 \"$DIR/{ORG_LABEL_FILE}.tmp\" && mv -f \"$DIR/{ORG_LABEL_FILE}.tmp\" \"$DIR/{ORG_LABEL_FILE}\"; }} 2>/dev/null || true\n")
}

/// Make `server` trust the CA: write the CA public key file and the principals directory, then switch the
/// sshd directives on with the safe procedure. Safe to repeat. `ca_public` is the CA's OpenSSH public key line.
#[allow(clippy::too_many_arguments)]
pub async fn org_enroll(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    ca_public: &str,
    paths: &OrgPaths,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    paths.check()?;
    if !ca_line_ok(ca_public) {
        return Err(Error::Invalid("the CA public key is not a valid ssh-ed25519 line".into()));
    }
    let plan = Plan::org_trust(&paths.ca_pub, &paths.principals_dir)?;
    let limit = timeouts.command.max(std::time::Duration::from_secs(60));
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &files_payload(paths, ca_public), sudo_password, limit).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: admin_text(&adm) }),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_OTHER_TRUST") {
        let seen: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("ESS_SEEN ")).take(4).collect();
        return Ok(ChangeReport {
            outcome: ChangeOutcome::NotApplied,
            detail: format!("이 서버에는 이미 다른 인증서 신뢰 설정이 있습니다({}). 그대로 두면 기존 설정이 깨지므로 아무것도 바꾸지 않았습니다.", seen.join(", ")),
        });
    }
    if has(&out, "ESS_ERR_FOREIGN_CA") {
        return Ok(ChangeReport {
            outcome: ChangeOutcome::NotApplied,
            detail: format!("{} 에 ESS 가 만들지 않은 파일이 이미 있어 건드리지 않았습니다.", paths.ca_pub),
        });
    }
    if has(&out, "ESS_ERR_OTHER_ORG") {
        return Ok(ChangeReport {
            outcome: ChangeOutcome::NotApplied,
            detail: format!("{} 에는 다른 조직(다른 ESS)의 인증서가 이미 있습니다. 덮어쓰면 그 조직의 접속이 끊기므로 아무것도 바꾸지 않았습니다. 그 조직을 더 쓰지 않는다면 서버에서 이 파일을 지운 뒤 다시 하세요.", paths.ca_pub),
        });
    }
    if !has(&out, "ESS_ORG_FILES_OK") {
        return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: "서버에 조직 파일을 쓰지 못했습니다. 아무것도 바꾸지 않았습니다.".into() });
    }
    sshd_change_with(&paths.sshd, server, key, None, via, sudo_password, plan, timeouts).await
}

/// One thing to do for one account on a target server.
#[derive(Debug, Clone)]
pub enum AccessOp {
    /// Make sure the account exists (created without a password, so only certificates get in), is not
    /// locked, and that exactly `principals` may log in as it.
    /// With `sudo`, the account may also run any command as root without a password (a `sudoers.d` file
    /// ESS writes and checks with `visudo`); without it, a sudo file ESS wrote earlier is removed.
    /// `role` only picks the label group (see [`ROOT_GROUP`]); it changes nothing about what the account may do.
    Allow { account: String, principals: Vec<String>, sudo: bool, role: OrgRole },
    /// Take the access away: remove the principals file, lock the account (expired, no login shell, so a
    /// key the user planted in their own `~/.ssh/authorized_keys` does not work either) and end its
    /// processes. The account and its files stay; `Allow` opens it again.
    Deny { account: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessResult {
    pub account: String,
    pub ok: bool,
    /// The account was created by this call.
    pub created: bool,
    /// The account can use sudo on the server after this call (only ever true for an `Allow` with `sudo`).
    pub sudo: bool,
    pub message: String,
}

/// Shell helpers shared by every account operation. POSIX `sh` only (Alpine's ash too). `__DIR__` is the
/// principals directory. Whether an account is ours is decided by a root-only marker file, never by anything
/// the account's owner can edit (their own GECOS field, home directory, ...).
const PREAMBLE: &str = r#"umask 022
DIR='__DIR__'
[ -d "$DIR" ] || { echo ESS_ERR_NODIR; exit 0; }
MK="$DIR/.ess-managed"
# Ours: the marker (new), or a principals file with our first line (accounts made by the first beta).
ess_managed() { [ -f "$MK/$1" ] || { [ -f "$DIR/$1" ] && head -n 1 "$DIR/$1" | grep -q 'Managed by ESS'; }; }
ess_mark() { mkdir -p "$MK" && chmod 755 "$MK" && { [ -f "$MK/$1" ] || printf '%s\n' 'Account created and managed by ESS (EasySecureSSH).' > "$MK/$1"; }; }
# The group of the organization's accounts (sshd's `Match Group` lets it through a server's own AllowUsers / AllowGroups).
G='__GROUP__'
ess_group_make() {
  getent group "$G" >/dev/null 2>&1 && return 0
  { groupadd -r "$G" >/dev/null 2>&1 || addgroup -S "$G" >/dev/null 2>&1; } || return 1
  mkdir -p "$MK" && chmod 755 "$MK" && printf '%s\n' 'Group made by ESS (EasySecureSSH).' > "$MK/.group"
  getent group "$G" >/dev/null 2>&1
}
ess_in_group() { id -Gn "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$G"; }
ess_group_add() {
  ess_in_group "$1" && return 0
  if command -v usermod >/dev/null 2>&1; then usermod -aG "$G" "$1" >/dev/null 2>&1; else addgroup "$1" "$G" >/dev/null 2>&1; fi
  ess_in_group "$1"
}
ess_group_del() {
  ess_in_group "$1" || return 0
  if command -v gpasswd >/dev/null 2>&1; then gpasswd -d "$1" "$G" >/dev/null 2>&1; else deluser "$1" "$G" >/dev/null 2>&1; fi
  ! ess_in_group "$1"
}
# Label groups (ess-root / ess-admins) name who an account is in the organization; nothing is granted through them and a
# failure here never stops a login. Only a group ESS made itself (marker `.group-NAME`) is ever filled or emptied.
ess_lbl_ok() {
  if getent group "$1" >/dev/null 2>&1; then [ -f "$MK/.group-$1" ]; return; fi
  { groupadd -r "$1" >/dev/null 2>&1 || addgroup -S "$1" >/dev/null 2>&1; } || return 1
  mkdir -p "$MK" && chmod 755 "$MK" && printf '%s\n' 'Group made by ESS (EasySecureSSH).' > "$MK/.group-$1"
  getent group "$1" >/dev/null 2>&1
}
ess_lbl_in() { id -Gn "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }
ess_lbl_add() {
  ess_lbl_in "$1" "$2" && return 0
  if command -v usermod >/dev/null 2>&1; then usermod -aG "$2" "$1" >/dev/null 2>&1; else addgroup "$1" "$2" >/dev/null 2>&1; fi
  ess_lbl_in "$1" "$2"
}
ess_lbl_del() {
  ess_lbl_in "$1" "$2" || return 0
  if command -v gpasswd >/dev/null 2>&1; then gpasswd -d "$1" "$2" >/dev/null 2>&1; else deluser "$1" "$2" >/dev/null 2>&1; fi
  ! ess_lbl_in "$1" "$2"
}
# $2: root, admin, or anything else (= no label): the account ends up in exactly the label group that fits.
ess_role() {
  want=''; case "$2" in root) want=__ROOTG__;; admin) want=__ADMING__;; esac
  r=0
  for g in __ROOTG__ __ADMING__; do
    [ "$g" = "$want" ] && continue
    if getent group "$g" >/dev/null 2>&1 && [ -f "$MK/.group-$g" ]; then ess_lbl_del "$1" "$g" || r=1; fi
  done
  if [ -n "$want" ]; then { ess_lbl_ok "$want" && ess_lbl_add "$1" "$want"; } || r=1; fi
  return "$r"
}
ess_field() { grep "^$1:" /etc/shadow 2>/dev/null | head -n 1 | cut -d: -f"$2"; }
# Print line $1 of /etc/shadow with its field number $2 replaced by $3 (empty fields kept as they are).
ess_field_put() {
  rest=$1; i=1; out=
  while :; do
    f=${rest%%:*}
    [ "$i" = "$2" ] && f=$3
    if [ "$i" = 1 ]; then out=$f; else out=$out:$f; fi
    case "$rest" in *:*) rest=${rest#*:}; i=$((i+1));; *) break;; esac
  done
  printf '%s\n' "$out"
}
# Set shadow field $2 (2 = password, 8 = account expiry) of account $1 to $3 when there is no usermod.
ess_shadow_set() {
  # next to the real file, with its mode and owner (cp -p) before anything is written, moved in only when whole:
  # never readable by others while it is being made, never cut short
  t=/etc/.ess-shadow.tmp
  rm -f "${t:?}"
  cp -p /etc/shadow "$t" 2>/dev/null || return 1
  # plain shell (no awk on a minimal image): only the line of account $1 changes, every other line is copied as it is
  while IFS= read -r line; do
    case "$line" in
      "$1":*) ess_field_put "$line" "$2" "$3";;
      *) printf '%s\n' "$line";;
    esac
  done < /etc/shadow > "$t" 2>/dev/null \
    && [ "$(wc -l < "$t")" = "$(wc -l < /etc/shadow)" ] && mv -f "$t" /etc/shadow || { rm -f "${t:?}"; return 1; }
}
# "*ESS*": no password at all (no hash equals it), yet sshd (UsePAM no) does not treat the account as locked.
# Not a lone "*": musl's crypt() answers "*" to a password over 256 bytes, so an sshd without PAM on Alpine that is
# not patched for CVE-2026-123158 would let that password in. (never `passwd -d`: that would leave an empty password)
ess_nopass() { if command -v usermod >/dev/null 2>&1; then usermod -p '*ESS*' "$1" >/dev/null 2>&1; else ess_shadow_set "$1" 2 '*ESS*'; fi; }
ess_expire() {
  if command -v usermod >/dev/null 2>&1; then
    if [ "$2" = on ]; then usermod -e 1 "$1" >/dev/null 2>&1; else usermod -e '' "$1" >/dev/null 2>&1; fi
  else
    if [ "$2" = on ]; then ess_shadow_set "$1" 8 1; else ess_shadow_set "$1" 8 ''; fi
  fi
}
ess_shell() {
  command -v usermod >/dev/null 2>&1 || return 0
  cur=$(getent passwd "$1" | cut -d: -f7)
  if [ "$2" = off ]; then
    n=/usr/sbin/nologin; [ -x "$n" ] || n=/sbin/nologin; [ -x "$n" ] || n=/bin/false
    usermod -s "$n" "$1" >/dev/null 2>&1
  else
    case "$cur" in *nologin|*false) b=/bin/bash; [ -x "$b" ] || b=/bin/sh; usermod -s "$b" "$1" >/dev/null 2>&1;; esac
  fi
}
# sudo for an account: one file per account in sudoers.d, written next to the real one and moved in only
# after `visudo` accepted it (a broken sudoers file would lock everybody out of sudo).
SD=/etc/sudoers.d
ess_sudo_mine() { [ -f "$SD/ess-$1" ] && head -n 1 "$SD/ess-$1" | grep -q 'Managed by ESS'; }
ess_sudo_on() {
  command -v visudo >/dev/null 2>&1 || return 1
  [ -d "$SD" ] || return 1
  # SUSE keeps the vendor's sudoers under /usr/etc, read while /etc/sudoers is absent
  m=/etc/sudoers; [ -e "$m" ] || [ ! -e /usr/etc/sudoers ] || m=/usr/etc/sudoers
  grep -qsE '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d' "$m" || return 1
  { [ ! -e "$SD/ess-$1" ] || ess_sudo_mine "$1"; } || return 1
  t="$SD/.ess-$1.tmp"
  { printf '%s\n' '# Managed by ESS (EasySecureSSH). Manual changes are overwritten.'; printf '%s\n' "$1 ALL=(ALL) NOPASSWD: ALL"; } > "$t" \
    && chmod 440 "$t" && visudo -cf "$t" >/dev/null 2>&1 && mv -f "$t" "$SD/ess-$1" || { rm -f "${t:?}"; return 1; }
}
ess_sudo_off() { if ess_sudo_mine "$1"; then rm -f "${SD:?}/ess-${1:?}"; fi; ! ess_sudo_mine "$1"; }
# How many live (non-zombie) processes the account has.
ess_alive() {
  n=0
  for d in /proc/[0-9]*; do
    [ "$(stat -c %U "$d" 2>/dev/null)" = "$1" ] || continue
    grep -q '^State:[[:space:]]*Z' "$d/status" 2>/dev/null && continue
    n=$((n+1))
  done
  echo "$n"
}
ess_kill() {
  if command -v loginctl >/dev/null 2>&1; then loginctl terminate-user "$1" >/dev/null 2>&1; fi
  i=0
  while [ "$i" -lt 4 ]; do
    for d in /proc/[0-9]*; do
      [ "$(stat -c %U "$d" 2>/dev/null)" = "$1" ] && kill -9 "${d#/proc/}" 2>/dev/null
    done
    [ "$(ess_alive "$1")" = 0 ] && return 0
    sleep 1; i=$((i+1))
  done
  [ "$(ess_alive "$1")" = 0 ]
}
"#;

const ALLOW: &str = r#"A='__A__'
ok=0; made=0
if id -u "$A" >/dev/null 2>&1; then
  if ess_managed "$A"; then ok=1; else echo "ESS_ACCT_FOREIGN $A"; fi
else
  if command -v useradd >/dev/null 2>&1; then useradd -m -s /bin/bash -c 'ESS managed' "$A" >/dev/null 2>&1; else adduser -D -s /bin/sh -g 'ESS managed' "$A" >/dev/null 2>&1; fi
  if id -u "$A" >/dev/null 2>&1; then ess_mark "$A"; ok=1; made=1; else echo "ESS_ACCT_FAIL $A"; fi
fi
if [ "$ok" = 1 ]; then
  ess_mark "$A"
  # Every time, not only when the account is new: a half-made account or a locked one (after Deny) is repaired here.
  ess_nopass "$A"; ess_expire "$A" off; ess_shell "$A" on
  if [ "$(ess_field "$A" 2)" != '*ESS*' ] || [ -n "$(ess_field "$A" 8)" ]; then echo "ESS_ACCT_FAIL $A"; ok=0; fi
fi
if [ "$ok" = 1 ]; then
  # In the organization's group, so a server's own AllowUsers / AllowGroups does not shut the account out.
  { ess_group_make && ess_group_add "$A"; } || echo "ESS_GROUP_FAIL $A"
  # Which role the account has in the organization (a label for the security report; never needed for the login).
  ess_role "$A" '__ROLE__' || echo "ESS_ROLE_FAIL $A"
  { printf '%s\n' '# Managed by ESS (EasySecureSSH). Manual changes are overwritten.'; cat <<'ESS_PR'
__BODY__ESS_PR
  } > "$DIR/$A.ess.tmp" && chmod 644 "$DIR/$A.ess.tmp" && mv -f "$DIR/$A.ess.tmp" "$DIR/$A" && { if [ "$made" = 1 ]; then echo "ESS_ACCT_CREATED $A"; else echo "ESS_ACCT_OK $A"; fi; } || echo "ESS_ACCT_FAIL $A"
  if [ "__SUDO__" = 1 ]; then
    if ess_sudo_on "$A"; then echo "ESS_SUDO_ON $A"; else echo "ESS_SUDO_FAIL $A"; fi
  else
    ess_sudo_off "$A" && echo "ESS_SUDO_OFF $A" || echo "ESS_SUDO_STUCK $A"
  fi
fi
"#;

const DENY: &str = r#"A='__A__'
ess_sudo_off "$A" || echo "ESS_SUDO_STUCK $A"
if ess_managed "$A"; then
  if id -u "$A" >/dev/null 2>&1; then
    ess_mark "$A"
    rm -f "${DIR:?}/${A:?}"
    ess_expire "$A" on; ess_shell "$A" off
    ess_group_del "$A" || echo "ESS_GROUP_STUCK $A"
    ess_role "$A" none || echo "ESS_ROLE_STUCK $A"
    if [ "$(ess_field "$A" 8)" != 1 ]; then echo "ESS_DENIED_NOLOCK $A"
    elif ess_kill "$A"; then echo "ESS_DENIED $A"
    else echo "ESS_DENIED_LIVE $A"; fi
  else
    rm -f "${DIR:?}/${A:?}"; echo "ESS_DENIED $A"
  fi
else
  echo "ESS_DENIED_NONE $A"
fi
"#;

/// The shared shell helpers with the directory and group names filled in.
fn preamble(paths: &OrgPaths) -> String {
    PREAMBLE.replace("__DIR__", paths.dir()).replace("__GROUP__", crate::sshd::ORG_GROUP).replace("__ROOTG__", ROOT_GROUP).replace("__ADMING__", ADMIN_GROUP)
}

fn access_payload(paths: &OrgPaths, ops: &[AccessOp]) -> Result<String> {
    let mut s = preamble(paths);
    // the organization's name, once for the whole script (only when there are accounts to allow)
    if ops.iter().any(|o| matches!(o, AccessOp::Allow { .. })) {
        s.push_str(&label_script(paths));
    }
    for op in ops {
        match op {
            AccessOp::Allow { account, principals, sudo, role } => {
                if !account_ok(account) || principals.is_empty() || principals.len() > 20 || principals.iter().any(|p| !account_ok(p)) {
                    return Err(Error::Invalid(format!("invalid account or principal name for '{account}'")));
                }
                let body: String = principals.iter().map(|p| format!("{p}\n")).collect();
                let role = match role {
                    OrgRole::Root => "root",
                    OrgRole::Admin => "admin",
                    OrgRole::Member => "member",
                };
                s.push_str(&ALLOW.replace("__A__", account).replace("__BODY__", &body).replace("__SUDO__", if *sudo { "1" } else { "0" }).replace("__ROLE__", role));
            }
            AccessOp::Deny { account } => {
                if !account_ok(account) {
                    return Err(Error::Invalid(format!("invalid account name '{account}'")));
                }
                s.push_str(&DENY.replace("__A__", account));
            }
        }
    }
    s.push_str("echo ESS_ACCESS_DONE\n");
    Ok(s)
}

/// Apply `ops` on one target server (one login, one root script). Reports each account.
pub async fn org_access(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    paths: &OrgPaths,
    ops: &[AccessOp],
    timeouts: Timeouts,
) -> Result<Vec<AccessResult>> {
    paths.check()?;
    let payload = access_payload(paths, ops)?;
    let limit = timeouts.command.max(std::time::Duration::from_secs(60));
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, limit).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_NODIR") {
        return Err(Error::Invalid("이 서버는 아직 조직에 등록되지 않았습니다(인증서 신뢰 설정이 먼저 필요합니다).".into()));
    }
    if !has(&out, "ESS_ACCESS_DONE") {
        return Err(Error::Remote(format!("서버의 답을 이해하지 못했습니다: {}", after(&out, "ESS_ERR_NODIR"))));
    }
    let mut results = Vec::new();
    for op in ops {
        let account = match op {
            AccessOp::Allow { account, .. } | AccessOp::Deny { account } => account.clone(),
        };
        let found = |tag: &str| out.lines().any(|l| l.trim() == format!("{tag} {account}"));
        let mut r = match op {
            AccessOp::Allow { .. } if found("ESS_ACCT_CREATED") => AccessResult { account, ok: true, created: true, sudo: false, message: "계정을 만들고 접속을 허용했습니다".into() },
            AccessOp::Allow { .. } if found("ESS_ACCT_OK") => AccessResult { account, ok: true, created: false, sudo: false, message: "접속을 허용했습니다".into() },
            AccessOp::Allow { .. } if found("ESS_ACCT_FOREIGN") => AccessResult {
                account,
                ok: false,
                created: false,
                sudo: false,
                message: "같은 이름의 계정이 서버에 이미 있고 ESS 가 만든 것이 아니라서 건드리지 않았습니다".into(),
            },
            AccessOp::Allow { .. } => AccessResult { account, ok: false, created: false, sudo: false, message: "계정을 만들거나 접속을 허용하지 못했습니다(계정의 비밀번호·만료 상태를 확인하지 못함)".into() },
            AccessOp::Deny { .. } if found("ESS_DENIED") => AccessResult { account, ok: true, created: false, sudo: false, message: "접속 권한을 회수하고 계정을 잠그고 접속 중인 프로세스를 끝냈습니다".into() },
            AccessOp::Deny { .. } if found("ESS_DENIED_NONE") => AccessResult { account, ok: true, created: false, sudo: false, message: "이미 허용돼 있지 않았습니다".into() },
            AccessOp::Deny { .. } if found("ESS_DENIED_LIVE") => AccessResult {
                account,
                ok: false,
                created: false,
                sudo: false,
                message: "권한을 회수하고 계정을 잠갔지만 접속 중인 프로세스를 모두 끝내지 못했습니다. 다시 맞추기를 눌러 보세요".into(),
            },
            AccessOp::Deny { .. } if found("ESS_DENIED_NOLOCK") => AccessResult {
                account,
                ok: false,
                created: false,
                sudo: false,
                message: "권한 파일은 지웠지만 계정을 잠그지 못했습니다(서버에서 계정 만료를 바꿀 수 없음). 서버에서 직접 확인하세요".into(),
            },
            AccessOp::Deny { .. } => AccessResult { account, ok: false, created: false, sudo: false, message: "회수하지 못했습니다".into() },
        };
        let tagged = |tag: &str| out.lines().any(|l| l.trim() == format!("{tag} {}", r.account));
        match op {
            AccessOp::Allow { sudo: true, .. } if r.ok => {
                if tagged("ESS_SUDO_ON") {
                    r.sudo = true;
                    r.message.push_str(" (sudo 허용)");
                } else {
                    r.ok = false;
                    r.message = "접속은 허용했지만 sudo 를 줄 수 없었습니다(서버에 sudo·visudo 가 없거나 sudoers.d 를 읽지 않거나, 같은 이름의 파일이 이미 있음)".into();
                }
            }
            AccessOp::Allow { sudo: false, .. } if r.ok && tagged("ESS_SUDO_STUCK") => {
                r.ok = false;
                r.message = "접속은 허용했지만 이전에 준 sudo 를 지우지 못했습니다. 서버의 /etc/sudoers.d 를 확인하세요".into();
            }
            AccessOp::Deny { .. } if tagged("ESS_SUDO_STUCK") => {
                r.ok = false;
                r.message.push_str(" 다만 sudo 설정을 지우지 못했습니다. 서버의 /etc/sudoers.d 를 확인하세요");
            }
            _ => {}
        }
        // Only matters when the server limits logins with its own AllowUsers / AllowGroups: the account is not in
        // the organization's group then, so sshd would turn it away. Not an error otherwise.
        if matches!(op, AccessOp::Allow { .. }) && r.ok && tagged("ESS_GROUP_FAIL") {
            r.message.push_str(" (조직 그룹에 넣지 못했습니다. 서버가 AllowUsers·AllowGroups 로 접속을 제한하고 있으면 막힐 수 있습니다)");
        }
        // The role label is only for the security report's note: never a reason to call the account's access failed.
        if matches!(op, AccessOp::Allow { .. }) && r.ok && tagged("ESS_ROLE_FAIL") {
            r.message.push_str(" (역할 표시 그룹에 넣지 못했습니다. 접속에는 영향이 없고 보안 리포트의 설명에만 쓰입니다)");
        }
        if matches!(op, AccessOp::Deny { .. }) && tagged("ESS_ROLE_STUCK") {
            r.message.push_str(" (역할 표시 그룹에서 빼지 못했습니다)");
        }
        if matches!(op, AccessOp::Deny { .. }) && tagged("ESS_GROUP_STUCK") {
            r.message.push_str(" (조직 그룹에서 빼지 못했습니다)");
        }
        results.push(r);
    }
    Ok(results)
}

/// Put the organization's emergency key (its public half) on a server for the administration account `account`:
/// one root-owned file that sshd reads for that account only once the server is locked to the organization. The account
/// must be one ESS made. Safe to repeat; a file of that name that ESS did not write is left alone.
#[allow(clippy::too_many_arguments)]
pub async fn org_emergency_install(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, paths: &OrgPaths, account: &str, key_line: &str, timeouts: Timeouts) -> Result<()> {
    paths.check()?;
    if !account_ok(account) || !ca_line_ok(key_line) {
        return Err(Error::Invalid("invalid account or emergency key".into()));
    }
    let payload = format!(
        r#"umask 022
EM='{em}'; DIR='{dir}'; A='{acct}'; F="$EM/$A"
[ -f "$DIR/.ess-managed/$A" ] || {{ echo ESS_ERR_NOT_OURS; exit 0; }}
id -u "$A" >/dev/null 2>&1 || {{ echo ESS_ERR_NOACCT; exit 0; }}
if [ -e "$F" ] && ! head -n 1 "$F" | grep -q 'Managed by ESS'; then echo ESS_ERR_FOREIGN; exit 0; fi
mkdir -p "$EM" || {{ echo ESS_ERR_MKDIR; exit 0; }}
chown root:root "$EM" 2>/dev/null; chmod 755 "$EM"
{{ printf '%s
' '{mark}'; cat <<'ESS_EK'
{line}
ESS_EK
}} > "$F.ess.tmp" || {{ echo ESS_ERR_WRITE; exit 0; }}
chown root:root "$F.ess.tmp" 2>/dev/null; chmod 644 "$F.ess.tmp"
mv -f "$F.ess.tmp" "$F" || {{ echo ESS_ERR_WRITE; exit 0; }}
echo ESS_EMERGENCY_OK
"#,
        em = paths.emergency(),
        dir = paths.dir(),
        acct = account,
        mark = EMERGENCY_FILE_MARK,
        line = key_line.trim(),
    );
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, timeouts.command.max(std::time::Duration::from_secs(30))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_EMERGENCY_OK") {
        return Ok(());
    }
    Err(Error::Invalid(if has(&out, "ESS_ERR_FOREIGN") {
        "비상 키 파일 자리에 ESS 가 만들지 않은 파일이 있어 건드리지 않았습니다".into()
    } else if has(&out, "ESS_ERR_NOT_OURS") || has(&out, "ESS_ERR_NOACCT") {
        "이 계정은 ESS 가 만든 조직 관리 계정이 아닙니다".into()
    } else {
        "서버에 비상 키를 쓰지 못했습니다".into()
    }))
}

/// Lock the server to the organization (see [`Plan::org_lock`]). `server.user` must be the organization's
/// administration account and `credential` its certificate: the lock is only kept when a brand-new certificate login
/// works afterwards (otherwise the server undoes it by itself), and it is refused beforehand when the server has no
/// emergency key file for that account (so the way back in always exists).
pub async fn org_lock(server: &Server, credential: &KeyEntry, via: &[Hop], paths: &OrgPaths, timeouts: Timeouts) -> Result<ChangeReport> {
    paths.check()?;
    let account = server.user.as_str();
    if !account_ok(account) {
        return Err(Error::Invalid("invalid administration account".into()));
    }
    let plan = Plan::org_lock(&paths.emergency_dir)?;
    // beforehand: the emergency key's file and the principals file must be there, and sudo must work without a password
    let payload = format!(
        "E='{em}/{acct}'; P='{dir}/{acct}'
[ -f \"$E\" ] && head -n 1 \"$E\" | grep -q 'Managed by ESS' && grep -q 'ssh-ed25519' \"$E\" || {{ echo ESS_ERR_NO_EMERGENCY; exit 0; }}
[ -f \"$P\" ] || {{ echo ESS_ERR_NO_PRINCIPALS; exit 0; }}
echo ESS_LOCK_READY\n",
        em = paths.emergency(),
        dir = paths.dir(),
        acct = account
    );
    let a = connect(server, credential, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, None, timeouts.command.max(std::time::Duration::from_secs(30))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: admin_text(&adm) }),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_NO_EMERGENCY") {
        return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: "이 서버에는 아직 비상 키가 없어 잠그지 않았습니다. '서버 인증서 갱신'으로 비상 키를 먼저 넣으세요.".into() });
    }
    if !has(&out, "ESS_LOCK_READY") {
        return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: "이 서버에서 조직 관리 계정의 준비 상태를 확인하지 못해 잠그지 않았습니다.".into() });
    }
    sshd_change_with(&paths.sshd, server, credential, None, via, None, plan, timeouts).await
}

/// Take the "organization only" lock off again (same safe procedure; `credential` is still the administration
/// account's certificate).
pub async fn org_unlock(server: &Server, credential: &KeyEntry, via: &[Hop], paths: &OrgPaths, timeouts: Timeouts) -> Result<ChangeReport> {
    paths.check()?;
    sshd_change_with(&paths.sshd, server, credential, None, via, None, Plan::org_unlock(), timeouts).await
}

/// Take a server out of the organization: sshd stops trusting the CA (the safe procedure, with a brand-new
/// login before it is kept), then the CA file, the principals files and the markers ESS wrote are removed.
/// Accounts that were created stay (locked by [`AccessOp::Deny`] beforehand); nothing of anybody else's is touched.
pub async fn org_unenroll(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    paths: &OrgPaths,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    paths.check()?;
    let r = sshd_change_with(&paths.sshd, server, key, None, via, sudo_password, Plan::org_untrust(), timeouts).await?;
    if r.outcome != ChangeOutcome::Applied {
        return Ok(r);
    }
    let payload = format!(
        r#"CA='{ca}'; DIR='{dir}'; EM='{em}'
if [ -f "$CA" ] && head -n 1 "$CA" | grep -q 'Managed by ESS'; then rm -f "${{CA:?}}"; fi
if [ -d "$EM" ]; then for f in "$EM"/*; do [ -f "$f" ] || continue; head -n 1 "$f" | grep -q 'Managed by ESS' && rm -f "${{f:?}}"; done; rmdir "$EM" 2>/dev/null; fi
for f in /etc/sudoers.d/ess-*; do [ -f "$f" ] || continue; head -n 1 "$f" | grep -q 'Managed by ESS' && rm -f "${{f:?}}"; done
if [ -d "$DIR" ]; then
  for f in "$DIR"/*; do [ -f "$f" ] || continue; head -n 1 "$f" | grep -q 'Managed by ESS' && rm -f "${{f:?}}"; done
  # the group ESS made (its members are locked accounts by now)
  if [ -f "$DIR/.ess-managed/.group" ]; then
    G='{group}'
    for u in $(getent group "$G" 2>/dev/null | cut -d: -f4 | tr ',' ' '); do if command -v gpasswd >/dev/null 2>&1; then gpasswd -d "$u" "$G" >/dev/null 2>&1; else deluser "$u" "$G" >/dev/null 2>&1; fi; done
    if groupdel "$G" >/dev/null 2>&1 || delgroup "$G" >/dev/null 2>&1; then rm -f "$DIR/.ess-managed/.group"; fi
    getent group "$G" >/dev/null 2>&1 || rm -f "$DIR/.ess-managed/.group"
  fi
  # the label groups ESS made (ess-root / ess-admins) and the organization's name
  for G in {rootg} {adming}; do
    [ -f "$DIR/.ess-managed/.group-$G" ] || continue
    for u in $(getent group "$G" 2>/dev/null | cut -d: -f4 | tr ',' ' '); do if command -v gpasswd >/dev/null 2>&1; then gpasswd -d "$u" "$G" >/dev/null 2>&1; else deluser "$u" "$G" >/dev/null 2>&1; fi; done
    if groupdel "$G" >/dev/null 2>&1 || delgroup "$G" >/dev/null 2>&1; then rm -f "$DIR/.ess-managed/.group-$G"; fi
    getent group "$G" >/dev/null 2>&1 || rm -f "$DIR/.ess-managed/.group-$G"
  done
  rm -f "${{DIR:?}}/{label_file}" "${{DIR:?}}/{label_file}.tmp"
  # the markers say which accounts ESS made: only those of accounts that are gone go (the accounts stay, locked)
  if [ -d "$DIR/.ess-managed" ]; then
    for m in "$DIR"/.ess-managed/*; do [ -f "$m" ] || continue; id -u "$(basename "$m")" >/dev/null 2>&1 || rm -f "${{m:?}}"; done
    rmdir "$DIR/.ess-managed" 2>/dev/null
  fi
  rmdir "$DIR" 2>/dev/null
fi
echo ESS_UNENROLL_DONE
"#,
        ca = paths.ca_pub,
        dir = paths.dir(),
        em = paths.emergency(),
        group = crate::sshd::ORG_GROUP,
        rootg = ROOT_GROUP,
        adming = ADMIN_GROUP,
        label_file = ORG_LABEL_FILE
    );
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, timeouts.command.max(std::time::Duration::from_secs(30))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let done = matches!(out, Ok(RootRun::Output(ref o)) if has(o, "ESS_UNENROLL_DONE"));
    if !done {
        return Ok(ChangeReport { outcome: ChangeOutcome::Applied, detail: "sshd 는 더 이상 조직의 인증서를 믿지 않지만, 서버에 남은 조직 파일은 지우지 못했습니다.".into() });
    }
    Ok(r)
}

/// What a server really has set up for the organization right now.
#[derive(Debug, Clone, Default)]
pub struct OrgScan {
    /// Accounts with an ESS principals file (they may log in with a certificate).
    pub access: Vec<String>,
    /// Accounts with a sudo file written by ESS.
    pub sudo: Vec<String>,
    /// The server is set to "organization only" (the lock block is in ESS's sshd file).
    pub locked: bool,
    /// The label group each account is in right now (`Root` or `Admin`; an account in neither is not listed). Only groups
    /// ESS made count.
    pub roles: Vec<(String, OrgRole)>,
    /// The organization name the server has on file (empty when none).
    pub label: String,
}

/// The accounts that have an ESS principals file (and an ESS sudo file) on the server right now (what the
/// host's record should say). Read-only. `Err` when the server is not enrolled.
pub async fn org_scan(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, paths: &OrgPaths, timeouts: Timeouts) -> Result<OrgScan> {
    paths.check()?;
    let payload = format!(
        "DIR='{}'\n[ -d \"$DIR\" ] || {{ echo ESS_ERR_NODIR; exit 0; }}\nfor f in \"$DIR\"/*; do [ -f \"$f\" ] || continue; head -n 1 \"$f\" | grep -q 'Managed by ESS' && echo \"ESS_HAS $(basename \"$f\")\"; done\nfor f in /etc/sudoers.d/ess-*; do [ -f \"$f\" ] || continue; head -n 1 \"$f\" | grep -q 'Managed by ESS' && echo \"ESS_SUDOER $(basename \"$f\" | cut -c5-)\"; done\ngrep -qs '^# ESS-LOCK-BEGIN' '{}/00-ess.conf' '{}' && echo ESS_LOCKED\nfor g in {rg} {ag}; do [ -f \"$DIR/.ess-managed/.group-$g\" ] || continue; for u in $(getent group \"$g\" 2>/dev/null | cut -d: -f4 | tr ',' ' '); do echo \"ESS_ROLE $g $u\"; done; done\n[ -f \"$DIR/{lf}\" ] && echo \"ESS_LABEL $(head -n 1 \"$DIR/{lf}\" | cut -c1-200)\"\necho ESS_SCAN_DONE\n",
        paths.dir(),
        paths.sshd.dropin_dir.trim_end_matches('/'),
        // without `Include` (OpenSSH before 8.2) the lock is written into the main file
        paths.sshd.conf,
        rg = ROOT_GROUP,
        ag = ADMIN_GROUP,
        lf = ORG_LABEL_FILE
    );
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, timeouts.command.max(std::time::Duration::from_secs(30))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_NODIR") {
        return Err(Error::Invalid("이 서버는 아직 조직에 등록되지 않았습니다(인증서 신뢰 설정이 먼저 필요합니다).".into()));
    }
    if !has(&out, "ESS_SCAN_DONE") {
        return Err(Error::Remote("서버의 답을 이해하지 못했습니다".into()));
    }
    let pick = |tag: &str| out.lines().filter_map(|l| l.trim().strip_prefix(tag)).map(|n| n.trim().to_string()).filter(|n| account_ok(n)).collect::<Vec<_>>();
    let roles = out
        .lines()
        .filter_map(|l| {
            let mut it = l.trim().strip_prefix("ESS_ROLE ")?.split_whitespace();
            let (g, u) = (it.next()?, it.next()?);
            let role = if g == ROOT_GROUP {
                OrgRole::Root
            } else if g == ADMIN_GROUP {
                OrgRole::Admin
            } else {
                return None;
            };
            account_ok(u).then(|| (u.to_string(), role))
        })
        .collect();
    let label = out.lines().find_map(|l| l.trim().strip_prefix("ESS_LABEL ")).map(clean_org_label).unwrap_or_default();
    Ok(OrgScan { access: pick("ESS_HAS "), sudo: pick("ESS_SUDOER "), locked: has(&out, "ESS_LOCKED"), roles, label })
}

/// Which of `names` still have an account on the server, made by ESS or not (read-only): the name is in use there. Used to find what a
/// removed member left behind.
pub async fn org_leftovers(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, paths: &OrgPaths, names: &[String], timeouts: Timeouts) -> Result<Vec<String>> {
    paths.check()?;
    if names.iter().any(|n| !account_ok(n)) {
        return Err(Error::Invalid("invalid account name".into()));
    }
    let mut payload = preamble(paths);
    for n in names {
        payload.push_str(&format!("if id -u '{n}' >/dev/null 2>&1; then echo \"ESS_LEFT {n}\"; fi\n"));
    }
    payload.push_str("echo ESS_LEFT_DONE\n");
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, timeouts.command.max(std::time::Duration::from_secs(30))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_NODIR") {
        return Err(Error::Invalid("이 서버는 아직 조직에 등록되지 않았습니다(인증서 신뢰 설정이 먼저 필요합니다).".into()));
    }
    if !has(&out, "ESS_LEFT_DONE") {
        return Err(Error::Remote("서버의 답을 이해하지 못했습니다".into()));
    }
    Ok(out.lines().filter_map(|l| l.trim().strip_prefix("ESS_LEFT ")).map(|n| n.trim().to_string()).filter(|n| names.contains(n)).collect())
}

/// The shell function that deletes one ESS-made account. It refuses anything ESS did not create, system
/// accounts (UID below `UID_MIN`), root and the account ESS itself logs in with; a home folder is only
/// touched when it is a plain private folder (not shared, not a system path, not a link).
const PURGE_FN: &str = r#"mode=__MODE__; LOGIN='__LOGIN__'
umin=$(sed -n 's/^[[:space:]]*UID_MIN[[:space:]][[:space:]]*\([0-9][0-9]*\).*/\1/p' /etc/login.defs 2>/dev/null | tail -1); [ -n "$umin" ] || umin=1000
ess_purge() {
  A="$1"
  if ! ess_managed "$A"; then
    if id -u "$A" >/dev/null 2>&1; then echo "ESS_PURGE_FOREIGN $A"; else echo "ESS_PURGE_NONE $A"; fi
    return
  fi
  uid=$(id -u "$A" 2>/dev/null)
  if [ -z "$uid" ]; then ess_sudo_off "$A"; rm -f "${DIR:?}/${A:?}" "${MK:?}/${A:?}"; echo "ESS_PURGED $A"; return; fi
  if [ "$uid" = 0 ] || [ "$uid" -lt "$umin" ] 2>/dev/null || [ "$A" = "$LOGIN" ]; then echo "ESS_PURGE_REFUSED $A"; return; fi
  home=$(getent passwd "$A" | cut -d: -f6)
  if [ "$mode" != keep ] && [ -e "$home" ]; then
    case "$home" in
      ""|/|/root|/home|/usr*|/bin*|/sbin*|/etc*|/var|/boot*|/lib*|/opt|/dev*|/proc*|/sys*|/run*|/tmp|/srv|/mnt|/media|/nonexistent) echo "ESS_PURGE_HOME $A"; return;;
      /*/*) :;;
      *) echo "ESS_PURGE_HOME $A"; return;;
    esac
    { [ -d "$home" ] && [ ! -L "$home" ] && [ -z "$(while IFS=: read -r pn _ _ _ _ ph _; do [ "$ph" = "$home" ] && [ "$pn" != "$A" ] && echo "$pn"; done < /etc/passwd)" ]; } || { echo "ESS_PURGE_HOME $A"; return; }
  fi
  rm -f "${DIR:?}/${A:?}"
  ess_sudo_off "$A"
  ess_expire "$A" on; ess_shell "$A" off
  ess_kill "$A" || { echo "ESS_PURGE_LIVE $A"; return; }
  if [ "$mode" = archive ] && [ -e "$home" ]; then
    ts=$(date +%Y%m%d-%H%M%S); mkdir -p /var/backups; f="/var/backups/ess-home-$A-$ts.tar.gz"
    if ! (umask 077; tar czf "$f" -C "$(dirname "$home")" "$(basename "$home")") 2>/dev/null || ! tar tzf "$f" >/dev/null 2>&1; then rm -f "$f"; echo "ESS_PURGE_ARCHIVE $A"; return; fi
    chmod 600 "$f"; echo "ESS_PURGE_ARCHIVED $A $f"
  fi
  crontab -r -u "$A" 2>/dev/null
  if command -v userdel >/dev/null 2>&1; then
    if [ "$mode" = keep ]; then userdel "$A" >/dev/null 2>&1; else userdel -r "$A" >/dev/null 2>&1; fi
  else
    if [ "$mode" = keep ]; then deluser "$A" >/dev/null 2>&1; else deluser --remove-home "$A" >/dev/null 2>&1; fi
  fi
  if id -u "$A" >/dev/null 2>&1; then echo "ESS_PURGE_FAIL $A"; return; fi
  rm -f "${MK:?}/${A:?}"
  echo "ESS_PURGED $A"
}
"#;

/// Delete the accounts ESS created for members who were removed (`names`), with the home folder kept,
/// archived (`/var/backups/ess-home-<name>-<time>.tar.gz`) or deleted. Each account is reported on its own;
/// nothing ESS did not create is ever touched.
#[allow(clippy::too_many_arguments)]
pub async fn org_purge(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, paths: &OrgPaths, names: &[String], home: crate::HomeAction, timeouts: Timeouts) -> Result<Vec<AccessResult>> {
    paths.check()?;
    if names.is_empty() || names.len() > 200 || names.iter().any(|n| !account_ok(n)) {
        return Err(Error::Invalid("invalid account name".into()));
    }
    let mode = match home {
        crate::HomeAction::Keep => "keep",
        crate::HomeAction::Archive => "archive",
        crate::HomeAction::Remove => "remove",
    };
    let login = if account_ok(&server.user) { server.user.as_str() } else { "" };
    let mut payload = preamble(paths);
    payload.push_str(&PURGE_FN.replace("__MODE__", mode).replace("__LOGIN__", login));
    for n in names {
        payload.push_str(&format!("ess_purge '{n}'\n"));
    }
    payload.push_str("echo ESS_PURGE_DONE\n");
    let limit = timeouts.command.max(std::time::Duration::from_secs(300));
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, limit).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_NODIR") {
        return Err(Error::Invalid("이 서버는 아직 조직에 등록되지 않았습니다(인증서 신뢰 설정이 먼저 필요합니다).".into()));
    }
    if !has(&out, "ESS_PURGE_DONE") {
        return Err(Error::Remote("서버의 답을 이해하지 못했습니다".into()));
    }
    let mut results = Vec::new();
    for n in names {
        let line = |tag: &str| out.lines().map(str::trim).find(|l| *l == format!("{tag} {n}") || l.starts_with(&format!("{tag} {n} ")));
        let (ok, msg) = if let Some(l) = line("ESS_PURGED") {
            let archived = out.lines().map(str::trim).find(|l| l.starts_with(&format!("ESS_PURGE_ARCHIVED {n} "))).map(|l| l.trim_start_matches(&format!("ESS_PURGE_ARCHIVED {n} ")).to_string());
            let _ = l;
            match (home, archived) {
                (crate::HomeAction::Archive, Some(f)) => (true, format!("계정을 지웠습니다. 홈 폴더는 {f} 로 보관했습니다")),
                (crate::HomeAction::Keep, _) => (true, "계정을 지웠습니다. 홈 폴더는 남겼습니다".to_string()),
                (crate::HomeAction::Remove, _) => (true, "계정과 홈 폴더를 지웠습니다".to_string()),
                _ => (true, "계정을 지웠습니다".to_string()),
            }
        } else if line("ESS_PURGE_NONE").is_some() {
            (true, "서버에 ESS 가 만든 이 이름의 계정이 없습니다".to_string())
        } else if line("ESS_PURGE_FOREIGN").is_some() {
            (false, "같은 이름의 계정이 서버에 있지만 ESS 가 만든 것이 아니라서 건드리지 않았습니다".to_string())
        } else if line("ESS_PURGE_REFUSED").is_some() {
            (false, "시스템 계정이거나 ESS 가 접속에 쓰는 계정이라 건드리지 않았습니다".to_string())
        } else if line("ESS_PURGE_HOME").is_some() {
            (false, "홈 폴더가 다른 계정과 공유되거나 시스템 폴더·링크라서 지우지 않았습니다. '홈 남기기'를 고르세요".to_string())
        } else if line("ESS_PURGE_LIVE").is_some() {
            (false, "실행 중인 프로세스를 모두 끝내지 못해 지우지 않았습니다. 다시 시도하세요".to_string())
        } else if line("ESS_PURGE_ARCHIVE").is_some() {
            (false, "홈 폴더를 압축 보관하지 못해 아무것도 지우지 않았습니다".to_string())
        } else {
            (false, "계정을 지우지 못했습니다(서버에서 직접 확인하세요)".to_string())
        };
        results.push(AccessResult { account: n.clone(), ok, created: false, sudo: false, message: msg });
    }
    Ok(results)
}

/// Log in to `server` as `account` with `credential` (a temporary key plus its certificate) and say which
/// account the server thinks we are. `Ok(name)` with `name == account` proves the whole chain works:
/// CA trusted, principals file, account.
pub async fn org_check_login(server: &Server, account: &str, credential: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<String> {
    if !account_ok(account) {
        return Err(Error::Invalid("invalid account name".into()));
    }
    let mut s = server.clone();
    s.user = account.to_string();
    let h = connect(&s, credential, via, timeouts.connect, false).await?;
    let out = run(&h, "echo ESS_WHO=$(id -un)", b"", timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = out?;
    out.stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("ESS_WHO="))
        .map(|w| w.trim().to_string())
        .filter(|w| !w.is_empty())
        .ok_or_else(|| Error::Remote("the server did not say who we are".into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_organizations_name_is_cleaned_before_it_goes_anywhere_near_a_shell() {
        assert_eq!(clean_org_label("  Acme   Corp  "), "Acme Corp");
        assert_eq!(clean_org_label("한글 조직 (본사)"), "한글 조직 (본사)");
        let nasty = clean_org_label("a'; rm -rf / #\n$(reboot) `x` \"q\" \\ {y}");
        assert!(!nasty.contains(['\'', '"', '`', '$', ';', '\n', '\\', '{', '}', '/', '#']), "{nasty}");
        assert_eq!(clean_org_label(&"가".repeat(200)).chars().count(), 60);
        assert_eq!(clean_org_label("''\n"), "");
    }

    #[test]
    fn a_role_is_only_ever_a_label_group_and_the_label_file_is_written_only_with_a_name() {
        let mut p = OrgPaths::default();
        let ops = [AccessOp::Allow { account: "alice".into(), principals: vec!["alice".into()], sudo: false, role: OrgRole::Admin }];
        let none = access_payload(&p, &ops).unwrap();
        assert!(!none.contains(ORG_LABEL_FILE), "no name, no file");
        assert!(none.contains("ess_role \"$A\" 'admin'") && none.contains("ess-root") && none.contains("ess-admins"));
        p.org_label = "Acme's \"Corp\"".into();
        let named = access_payload(&p, &ops).unwrap();
        assert!(named.contains("printf '%s\\n' 'Acmes Corp' >"), "{named}");
        // a deny script never writes the name
        let deny = access_payload(&p, &[AccessOp::Deny { account: "alice".into() }]).unwrap();
        assert!(!deny.contains("Acmes"));
        // the sshd Match block is untouched by roles: it names the members group only
        assert!(!crate::sshd::ORG_GROUP.contains("root") && ROOT_GROUP != crate::sshd::ORG_GROUP);
    }

    use super::*;

    #[test]
    fn names_that_could_reach_the_shell_are_refused() {
        for bad in ["", "a", "Root", "x y", "a;b", "a'b", "$(id)", "-rf", "a/b", "ünï", &"a".repeat(32)] {
            assert!(!account_ok(bad), "{bad}");
        }
        for good in ["alice", "bob_2", "kim-dev"] {
            assert!(account_ok(good), "{good}");
        }
        let p = OrgPaths::default();
        assert!(access_payload(&p, &[AccessOp::Deny { account: "a;b".into() }]).is_err());
        assert!(access_payload(&p, &[AccessOp::Allow { account: "alice".into(), principals: vec!["x'y".into()], sudo: false, role: OrgRole::Member }]).is_err());
        assert!(access_payload(&p, &[AccessOp::Allow { account: "alice".into(), principals: vec![], sudo: false, role: OrgRole::Member }]).is_err());
    }

    #[test]
    fn only_a_plain_ed25519_ca_line_is_written() {
        assert!(ca_line_ok("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc ess-ca"));
        for bad in ["", "ssh-rsa AAAAB3", "ssh-ed25519 AAAAx\nrm -rf /", "ssh-ed25519 AAAAx 'q", "ssh-ed25519 AAAAx $(id)"] {
            assert!(!ca_line_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn paths_must_be_plain() {
        let mut p = OrgPaths::default();
        assert!(p.check().is_ok());
        p.principals_dir = "/etc/ssh/../x".into();
        assert!(p.check().is_err());
        p.principals_dir = "/etc/ssh/a b".into();
        assert!(p.check().is_err());
    }
}
