//! 그룹 관리 and 디스크 관리: which accounts belong to which group (and changing that), how full the
//! file systems are, and how big the folders of one directory are.
//!
//! Reading runs as the login user and changes nothing. Changing a group goes through `run_root`; the
//! refusals (the account ESS itself logs in with may not leave an administrator group, system groups
//! are not deleted, a group that still has members is not deleted) are decided on the server by the same
//! script that acts. Nothing here uses `awk`: minimal images (Alpine, containers) do not have it.

use crate::account::name_ok;
use crate::conn::connect;
use crate::executor::run;
use crate::hashsum::quote;
use crate::ops::OpResult;
use crate::sshd::{admin_text, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Groups whose members may use `sudo` on almost every distribution.
const ADMIN_GROUPS: [&str; 3] = ["sudo", "wheel", "admin"];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GroupInfo {
    pub name: String,
    pub gid: u32,
    /// Accounts listed in the group's member list.
    pub members: Vec<String>,
    /// Accounts whose primary group this is (they belong to it without being listed).
    pub primary: Vec<String>,
    /// A system group (a number below the lowest ordinary one).
    pub system: bool,
    /// Members may use `sudo` (sudo, wheel, admin).
    pub admin: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UserBrief {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// Has a login shell.
    pub login: bool,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct GroupsReport {
    pub groups: Vec<GroupInfo>,
    pub users: Vec<UserBrief>,
    /// The lowest number of an ordinary account or group.
    pub first_normal: u32,
}

const GROUPS_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin"
san() { sed 's/^ESS_/ESS-/' | cut -c1-4000 | head -n 20000; }
echo ESS_GROUPS
{ getent group 2>/dev/null || cat /etc/group 2>/dev/null; } | san
echo ESS_USERS
{ getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null; } | san
echo ESS_UMIN
umin=1000
if [ -r /etc/login.defs ]; then while read -r k v _; do [ "$k" = GID_MIN ] && umin=$v; done < /etc/login.defs; fi
echo "$umin"
echo ESS_END
"#;

fn block<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let mut it = out.lines().skip_while(|l| l.trim_end() != name);
    it.next();
    it.take_while(|l| !l.starts_with("ESS_")).collect()
}

fn is_login_shell(shell: &str) -> bool {
    let s = shell.trim();
    !s.is_empty() && !s.ends_with("/nologin") && !s.ends_with("/false") && s != "nologin" && s != "false" && s != "/sbin/halt" && s != "/sbin/shutdown" && s != "/bin/sync"
}

pub(crate) fn parse_groups(out: &str) -> GroupsReport {
    let first_normal = block(out, "ESS_UMIN").first().and_then(|l| l.trim().parse::<u32>().ok()).filter(|n| *n > 0).unwrap_or(1000);
    let mut users: Vec<UserBrief> = Vec::new();
    for l in block(out, "ESS_USERS") {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 4 || f[0].is_empty() {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else { continue };
        users.push(UserBrief { name: f[0].to_string(), uid, gid, login: f.get(6).is_some_and(|s| is_login_shell(s)) });
    }
    let mut groups: Vec<GroupInfo> = Vec::new();
    for l in block(out, "ESS_GROUPS") {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 3 || f[0].is_empty() {
            continue;
        }
        let Ok(gid) = f[2].parse::<u32>() else { continue };
        let mut members: Vec<String> = f.get(3).map(|m| m.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default();
        members.sort();
        members.dedup();
        let primary: Vec<String> = users.iter().filter(|u| u.gid == gid).map(|u| u.name.clone()).collect();
        groups.push(GroupInfo { name: f[0].to_string(), gid, members, primary, system: gid < first_normal, admin: ADMIN_GROUPS.contains(&f[0]) });
    }
    groups.sort_by(|a, b| b.admin.cmp(&a.admin).then(a.system.cmp(&b.system)).then(a.gid.cmp(&b.gid)).then_with(|| a.name.cmp(&b.name)));
    // the accounts one may add: root and the ordinary ones that can log in
    users.retain(|u| u.uid == 0 || (u.uid >= first_normal && u.uid < 60000));
    users.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.name.cmp(&b.name)));
    GroupsReport { groups, users, first_normal }
}

async fn read_script(server: &Server, key: &KeyEntry, via: &[Hop], script: &str, timeout: Duration, timeouts: Timeouts) -> Result<String> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run(&h, "sh -s", crate::cwd::lf(script).as_bytes(), timeout).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(out?.stdout)
}

/// The groups of a server and who is in them (read-only).
pub async fn groups_list(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<GroupsReport> {
    let out = read_script(server, key, via, GROUPS_SCRIPT, Duration::from_secs(30).max(timeouts.command), timeouts).await?;
    if !out.lines().any(|l| l.trim_end() == "ESS_END") {
        return Err(Error::Remote("groups: no answer from the server".into()));
    }
    Ok(parse_groups(&out))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupAction {
    AddMember { group: String, user: String },
    RemoveMember { group: String, user: String },
    Create { group: String },
    Delete { group: String },
}

impl GroupAction {
    pub fn summary(&self) -> String {
        match self {
            GroupAction::AddMember { group, user } => format!("그룹 {group} 에 {user} 계정 넣기"),
            GroupAction::RemoveMember { group, user } => format!("그룹 {group} 에서 {user} 계정 빼기"),
            GroupAction::Create { group } => format!("그룹 {group} 만들기"),
            GroupAction::Delete { group } => format!("그룹 {group} 지우기"),
        }
    }
    fn check(&self) -> Result<()> {
        let bad = |n: &str| if name_ok(n) { Ok(()) } else { Err(Error::Invalid("그룹·계정 이름은 영문자·숫자와 . _ - 만 쓸 수 있습니다.".into())) };
        match self {
            GroupAction::AddMember { group, user } | GroupAction::RemoveMember { group, user } => {
                bad(group)?;
                bad(user)
            }
            GroupAction::Create { group } | GroupAction::Delete { group } => bad(group),
        }
    }
}

/// Shell text shared by every action: who is who, and what is refused.
fn prelude(login: &str) -> String {
    format!(
        r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin"
LOGIN={login}
gent() {{ getent group "$1" 2>/dev/null || grep "^$1:" /etc/group 2>/dev/null | head -1; }}
uent() {{ getent passwd "$1" 2>/dev/null || grep "^$1:" /etc/passwd 2>/dev/null | head -1; }}
gmin=1000
if [ -r /etc/login.defs ]; then while read -r k v _; do [ "$k" = GID_MIN ] && gmin=$v; done < /etc/login.defs; fi
refuse() {{ echo "ESS_G_REFUSED=$1"; echo ESS_G_DONE; exit 0; }}
fail() {{ echo "ESS_G_ERR=$1"; [ -n "$2" ] && echo "ESS_G_LOG=$2"; echo ESS_G_DONE; exit 0; }}
is_admin_group() {{ case "$1" in sudo|wheel|admin) return 0;; esac; return 1; }}
in_group() {{ id -nG "$2" 2>/dev/null | tr ' ' '\n' | grep -qx "$1"; }}
"#,
        login = quote(login)
    )
}

fn action_payload(action: &GroupAction, login: &str) -> String {
    let mut s = prelude(login);
    s.push_str(crate::sshd::ROOM);
    match action {
        GroupAction::AddMember { group, user } => {
            s.push_str(&format!(
                r#"G={g}
U={u}
[ -n "$(gent "$G")" ] || refuse "그런 그룹이 없습니다"
[ -n "$(uent "$U")" ] || refuse "그런 계정이 없습니다"
if in_group "$G" "$U"; then echo ESS_G_NOTE="이미 이 그룹에 속해 있습니다"; echo ESS_G_OK; echo ESS_G_DONE; exit 0; fi
if command -v gpasswd >/dev/null 2>&1; then log=$(gpasswd -a "$U" "$G" 2>&1); rc=$?
elif command -v usermod >/dev/null 2>&1; then log=$(usermod -aG "$G" "$U" 2>&1); rc=$?
elif command -v adduser >/dev/null 2>&1; then log=$(adduser "$U" "$G" 2>&1); rc=$?
elif command -v addgroup >/dev/null 2>&1; then log=$(addgroup "$U" "$G" 2>&1); rc=$?
else fail "이 서버에는 그룹을 바꾸는 프로그램(gpasswd·usermod·adduser)이 없습니다"; fi
in_group "$G" "$U" || fail "명령은 끝났지만 그룹에 들어가지 않았습니다" "$(echo "$log" | head -c 300)"
echo ESS_G_OK
echo ESS_G_DONE
"#,
                g = quote(group),
                u = quote(user)
            ));
        }
        GroupAction::RemoveMember { group, user } => {
            s.push_str(&format!(
                r#"G={g}
U={u}
ent=$(gent "$G")
[ -n "$ent" ] || refuse "그런 그룹이 없습니다"
uent_=$(uent "$U")
[ -n "$uent_" ] || refuse "그런 계정이 없습니다"
if [ "$(echo "$uent_" | cut -d: -f4)" = "$(echo "$ent" | cut -d: -f3)" ]; then refuse "이 그룹은 $U 계정의 기본 그룹입니다. 기본 그룹은 목록에서 뺄 수 없습니다(계정의 기본 그룹을 바꿔야 합니다)"; fi
echo "$ent" | cut -d: -f4 | tr ',' '\n' | grep -qx "$U" || refuse "$U 계정은 이 그룹의 구성원 목록에 없습니다"
if [ "$U" = "$LOGIN" ] && is_admin_group "$G"; then refuse "지금 ESS 가 이 서버에 접속하는 데 쓰는 계정입니다. 관리자 그룹($G)에서 빼면 ESS 가 서버를 관리할 수 없게 될 수 있습니다"; fi
if command -v gpasswd >/dev/null 2>&1; then log=$(gpasswd -d "$U" "$G" 2>&1); rc=$?
elif command -v deluser >/dev/null 2>&1; then log=$(deluser "$U" "$G" 2>&1); rc=$?
elif command -v delgroup >/dev/null 2>&1; then log=$(delgroup "$U" "$G" 2>&1); rc=$?
else fail "이 서버에는 그룹을 바꾸는 프로그램(gpasswd·deluser)이 없습니다"; fi
in_group "$G" "$U" && fail "명령은 끝났지만 아직 그룹에 남아 있습니다" "$(echo "$log" | head -c 300)"
echo ESS_G_OK
echo ESS_G_DONE
"#,
                g = quote(group),
                u = quote(user)
            ));
        }
        GroupAction::Create { group } => {
            s.push_str(&format!(
                r#"G={g}
[ -z "$(gent "$G")" ] || refuse "같은 이름의 그룹이 이미 있습니다"
if command -v groupadd >/dev/null 2>&1; then log=$(groupadd "$G" 2>&1); rc=$?
elif command -v addgroup >/dev/null 2>&1; then log=$(addgroup "$G" 2>&1); rc=$?
else fail "이 서버에는 그룹을 만드는 프로그램(groupadd)이 없습니다"; fi
[ -n "$(gent "$G")" ] || fail "명령은 끝났지만 그룹이 만들어지지 않았습니다" "$(echo "$log" | head -c 300)"
echo ESS_G_OK
echo ESS_G_DONE
"#,
                g = quote(group)
            ));
        }
        GroupAction::Delete { group } => {
            s.push_str(&format!(
                r#"G={g}
ent=$(gent "$G")
[ -n "$ent" ] || refuse "그런 그룹이 없습니다"
gid=$(echo "$ent" | cut -d: -f3)
case "$G" in root|sudo|wheel|admin|adm|shadow|staff|users|nogroup|nobody|daemon|disk|docker) refuse "서버가 쓰는 기본 그룹($G)은 지우지 않습니다";; esac
[ "$gid" -ge "$gmin" ] 2>/dev/null || refuse "시스템 그룹입니다(번호 $gid). 지우지 않습니다"
mem=$(echo "$ent" | cut -d: -f4)
[ -z "$mem" ] || refuse "구성원이 남아 있습니다($mem). 먼저 모두 빼 주세요"
prim=$(getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null)
echo "$prim" | cut -d: -f1,4 | while IFS=: read -r pn pg; do [ "$pg" = "$gid" ] && echo "$pn"; done | head -3 > /tmp/.ess_g_$$ 2>/dev/null
pp=$(tr '\n' ' ' < /tmp/.ess_g_$$ 2>/dev/null); rm -f /tmp/.ess_g_$$
[ -z "$(echo "$pp" | tr -d ' ')" ] || refuse "이 그룹을 기본 그룹으로 쓰는 계정이 있습니다($pp)"
if command -v groupdel >/dev/null 2>&1; then log=$(groupdel "$G" 2>&1); rc=$?
elif command -v delgroup >/dev/null 2>&1; then log=$(delgroup "$G" 2>&1); rc=$?
else fail "이 서버에는 그룹을 지우는 프로그램(groupdel)이 없습니다"; fi
[ -z "$(gent "$G")" ] || fail "명령은 끝났지만 그룹이 남아 있습니다" "$(echo "$log" | head -c 300)"
echo ESS_G_OK
echo ESS_G_DONE
"#,
                g = quote(group)
            ));
        }
    }
    s
}

fn tagged<'a>(out: &'a str, tag: &str) -> Vec<&'a str> {
    let p = format!("ESS_G_{tag}=");
    out.lines().filter_map(|l| l.strip_prefix(p.as_str())).collect()
}

pub(crate) fn parse_action(out: &str, action: &GroupAction) -> OpResult {
    let mk = |ok: bool, detail: String, output: String| OpResult { ok, admin: Admin::Sudo, output, detail, reboot_required: false };
    if let Some(r) = tagged(out, "REFUSED").first() {
        return mk(false, format!("하지 않았습니다: {r}"), String::new());
    }
    if let Some(r) = tagged(out, "ERR").first() {
        let log = tagged(out, "LOG").join(" / ");
        return mk(false, r.to_string(), log);
    }
    if out.lines().any(|l| l.trim() == "ESS_G_OK") {
        let note = tagged(out, "NOTE").first().map(|s| format!(" ({s})")).unwrap_or_default();
        let msg = match action {
            GroupAction::AddMember { group, user } => format!("{user} 계정을 {group} 그룹에 넣었습니다{note}. 이미 접속 중인 세션은 다시 로그인해야 반영됩니다."),
            GroupAction::RemoveMember { group, user } => format!("{user} 계정을 {group} 그룹에서 뺐습니다. 이미 접속 중인 세션은 다시 로그인하기 전까지 권한이 남아 있을 수 있습니다."),
            GroupAction::Create { group } => format!("{group} 그룹을 만들었습니다."),
            GroupAction::Delete { group } => format!("{group} 그룹을 지웠습니다."),
        };
        return mk(true, msg, String::new());
    }
    mk(false, "서버의 답을 이해하지 못했습니다. 아무것도 확정하지 않았습니다.".into(), String::new())
}

/// Add or remove a member, make a group, or delete one (administrator rights).
pub async fn group_act(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, action: &GroupAction, timeouts: Timeouts) -> Result<OpResult> {
    action.check()?;
    let payload = action_payload(action, &server.user);
    let limit = timeouts.command.max(Duration::from_secs(60));
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&h, &payload, sudo_password, limit).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    match out? {
        RootRun::NoAdmin(a) => Ok(OpResult { ok: false, detail: admin_text(&a), admin: a, output: String::new(), reboot_required: false }),
        RootRun::Output(o) => Ok(parse_action(&o, action)),
    }
}

// ---- 디스크 관리: file system usage and folder sizes ----------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FsMount {
    pub device: String,
    pub mount: String,
    pub size_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    /// Percent used, as `df` prints it.
    pub percent: u32,
}

const DF_SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin"
echo ESS_DF
df -kP 2>/dev/null | head -n 400 | cut -c1-600
echo ESS_END
"#;

pub(crate) fn parse_df(out: &str) -> Vec<FsMount> {
    let mut v = Vec::new();
    for l in block(out, "ESS_DF").into_iter().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let (Ok(size_kb), Ok(used_kb), Ok(avail_kb)) = (f[1].parse::<u64>(), f[2].parse::<u64>(), f[3].parse::<u64>()) else { continue };
        let percent = f[4].trim_end_matches('%').parse::<u32>().unwrap_or(0);
        let mount = f[5..].join(" ");
        let dev = f[0];
        // memory-backed and runtime-only file systems are noise here (the root file system is kept whatever it is called)
        let noise = matches!(dev, "tmpfs" | "devtmpfs" | "udev" | "shm" | "none" | "overlay" | "ramfs" | "cgroup" | "efivarfs") || mount.starts_with("/run") || mount.starts_with("/sys") || mount.starts_with("/proc") || mount.starts_with("/dev/") || mount.starts_with("/var/lib/docker/") || mount.starts_with("/snap/");
        if noise && mount != "/" {
            continue;
        }
        if size_kb == 0 {
            continue;
        }
        v.push(FsMount { device: dev.to_string(), mount, size_kb, used_kb, avail_kb, percent });
    }
    v
}

/// How full the file systems are (`df -kP`, read-only).
pub async fn fs_usage(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<Vec<FsMount>> {
    let out = read_script(server, key, via, DF_SCRIPT, Duration::from_secs(30).max(timeouts.command), timeouts).await?;
    Ok(parse_df(&out))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DirSize {
    pub name: String,
    pub kb: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct DirSizes {
    pub sizes: Vec<DirSize>,
    /// Names that could not be read completely (the size shown is what was readable).
    pub partial: Vec<String>,
    /// The time limit ran out before every entry was measured.
    pub timed_out: bool,
    /// Why nothing was measured.
    pub error: Option<String>,
}

fn dir_script(dir: &str) -> String {
    format!(
        r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin"
D={d}
cd -- "$D" 2>/dev/null || {{ echo "ESS_D_ERR=열 수 없는 폴더입니다"; echo ESS_D_END; exit 0; }}
T=""
if timeout 1 true >/dev/null 2>&1; then T="timeout 25"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t 25"; else T=; fi
for e in ./* ./.[!.]* ./..?*; do
  [ -e "$e" ] || [ -L "$e" ] || continue
  if [ -L "$e" ]; then echo "ESS_D_SZ=0	$e"; continue; fi
  r=$($T du -skx -- "$e" 2>/dev/null); rc=$?
  sz=$(echo "$r" | tail -n 1 | cut -f1)
  case "$sz" in
    [0-9]*) echo "ESS_D_SZ=$sz	$e"; [ "$rc" = 0 ] || echo "ESS_D_PART=$e";;
    *) echo "ESS_D_PART=$e";;
  esac
done
echo ESS_D_END
"#,
        d = quote(dir)
    )
}

pub(crate) fn parse_sizes(out: &str) -> DirSizes {
    let mut r = DirSizes::default();
    for l in out.lines() {
        if let Some(v) = l.strip_prefix("ESS_D_SZ=") {
            if let Some((kb, name)) = v.split_once('\t') {
                if let Ok(kb) = kb.trim().parse::<u64>() {
                    let name = name.trim().strip_prefix("./").unwrap_or(name.trim()).to_string();
                    r.sizes.push(DirSize { name, kb });
                }
            }
        } else if let Some(v) = l.strip_prefix("ESS_D_PART=") {
            let n = v.trim().strip_prefix("./").unwrap_or(v.trim()).to_string();
            if !r.partial.contains(&n) {
                r.partial.push(n);
            }
        } else if let Some(v) = l.strip_prefix("ESS_D_ERR=") {
            r.error = Some(v.trim().to_string());
        }
    }
    if !out.lines().any(|l| l.trim_end() == "ESS_D_END") && r.error.is_none() {
        r.timed_out = true;
    }
    r
}

/// The size of every entry of `dir` (`du -skx`, one file system, at most 25 s per entry). With `as_admin`
/// the folders the login user may not read are measured too.
#[allow(clippy::too_many_arguments)]
pub async fn dir_sizes(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, as_admin: bool, dir: &str, timeouts: Timeouts) -> Result<DirSizes> {
    if dir.is_empty() || !dir.starts_with('/') || dir.contains('\0') || dir.contains('\n') || dir.len() > 4096 {
        return Err(Error::Invalid("folder path must be absolute".into()));
    }
    let script = dir_script(dir);
    let limit = Duration::from_secs(300);
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let out = if as_admin {
        match run_root(&h, &script, sudo_password, limit).await {
            Ok(RootRun::Output(o)) => Ok(o),
            Ok(RootRun::NoAdmin(a)) => Err(Error::Invalid(admin_text(&a))),
            Err(e) => Err(e),
        }
    } else {
        run(&h, "sh -s", crate::cwd::lf(&script).as_bytes(), limit).await.map(|o| o.stdout)
    };
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(parse_sizes(&out?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUPS: &str = "ESS_GROUPS\nroot:x:0:\nsudo:x:27:alice,bob\nusers:x:100:\ndev:x:1001:alice\nalice:x:1000:\nbob:x:1002:\nESS_USERS\nroot:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/sh\nsvc:x:998:998::/srv:/usr/sbin/nologin\nnobody:x:65534:65534::/:/usr/sbin/nologin\nESS_UMIN\n1000\nESS_END\n";

    #[test]
    fn groups_are_read_with_members_primary_users_and_flags() {
        let r = parse_groups(GROUPS);
        assert_eq!(r.first_normal, 1000);
        let sudo = r.groups.iter().find(|g| g.name == "sudo").unwrap();
        assert!(sudo.admin && sudo.system && sudo.members == ["alice", "bob"], "{sudo:?}");
        let alice = r.groups.iter().find(|g| g.name == "alice").unwrap();
        assert_eq!(alice.primary, ["alice"]);
        assert!(!alice.system && alice.members.is_empty());
        let dev = r.groups.iter().find(|g| g.name == "dev").unwrap();
        assert_eq!(dev.members, ["alice"]);
        // the admin group comes first, then system groups before ordinary ones
        assert_eq!(r.groups[0].name, "sudo");
        // only root and ordinary accounts may be added
        let names: Vec<&str> = r.users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["root", "alice", "bob"]);
        assert!(r.users.iter().all(|u| u.login));
    }

    #[test]
    fn junk_lines_are_skipped() {
        let r = parse_groups("ESS_GROUPS\n:x:1:\nbroken\nok:x:abc:\ngood:x:5000:a\nESS_USERS\nx\nESS_UMIN\nnope\nESS_END\n");
        assert_eq!(r.first_normal, 1000);
        assert_eq!(r.groups.len(), 1);
        assert_eq!(r.groups[0].name, "good");
    }

    #[test]
    fn action_names_are_checked_before_anything_is_sent() {
        assert!(GroupAction::AddMember { group: "dev".into(), user: "alice".into() }.check().is_ok());
        assert!(GroupAction::AddMember { group: "dev; rm -rf /".into(), user: "alice".into() }.check().is_err());
        assert!(GroupAction::Create { group: "a b".into() }.check().is_err());
        assert!(GroupAction::Delete { group: "".into() }.check().is_err());
    }

    #[test]
    fn the_answer_of_the_server_is_put_into_words() {
        let a = GroupAction::AddMember { group: "dev".into(), user: "alice".into() };
        assert!(parse_action("ESS_G_OK\nESS_G_DONE\n", &a).ok);
        let r = parse_action("ESS_G_REFUSED=이 그룹은 기본 그룹입니다\nESS_G_DONE\n", &a);
        assert!(!r.ok && r.detail.contains("하지 않았습니다") && r.detail.contains("기본 그룹"));
        let r = parse_action("ESS_G_ERR=실패\nESS_G_LOG=boom\nESS_G_DONE\n", &a);
        assert!(!r.ok && r.detail == "실패" && r.output == "boom");
        assert!(!parse_action("garbage", &a).ok);
    }

    #[test]
    fn the_scripts_are_valid_shell_and_never_use_awk() {
        for a in [
            GroupAction::AddMember { group: "dev".into(), user: "alice".into() },
            GroupAction::RemoveMember { group: "dev".into(), user: "alice".into() },
            GroupAction::Create { group: "dev".into() },
            GroupAction::Delete { group: "dev".into() },
        ] {
            let s = action_payload(&a, "me");
            assert!(!s.contains("awk"), "{s}");
            let dir = std::env::temp_dir().join(format!("ess-grp-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("s.sh");
            std::fs::write(&f, &s).unwrap();
            let ok = std::process::Command::new("sh").arg("-n").arg(&f).status().map(|s| s.success()).unwrap_or(true);
            assert!(ok, "syntax: {s}");
        }
        for s in [GROUPS_SCRIPT.to_string(), DF_SCRIPT.to_string(), dir_script("/tmp/a b")] {
            assert!(!s.contains("awk"), "{s}");
        }
    }

    #[test]
    fn df_output_drops_noise_and_keeps_real_file_systems() {
        let out = "ESS_DF\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 40000 60000 40% /\ntmpfs 5000 0 5000 0% /dev/shm\n/dev/sdb1 200000 190000 10000 95% /data disk\noverlay 1000 10 990 1% /var/lib/docker/overlay2/x/merged\nESS_END\n";
        let v = parse_df(out);
        assert_eq!(v.len(), 2, "{v:?}");
        assert_eq!(v[1].mount, "/data disk");
        assert_eq!(v[1].percent, 95);
    }

    #[test]
    fn the_folder_script_measures_a_real_folder() {
        let dir = std::env::temp_dir().join(format!("ess-dsz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("big")).unwrap();
        std::fs::create_dir_all(dir.join(".hid")).unwrap();
        std::fs::write(dir.join("big/f"), vec![b'x'; 300 * 1024]).unwrap();
        std::fs::write(dir.join("a file"), b"hi").unwrap();
        let script = dir_script(dir.to_str().unwrap());
        let sh = dir.join("run.sh");
        std::fs::write(&sh, &script).unwrap();
        let Ok(o) = std::process::Command::new("sh").arg(&sh).output() else { return };
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        let r = parse_sizes(&out);
        assert!(r.error.is_none() && !r.timed_out, "{out}");
        let big = r.sizes.iter().find(|s| s.name == "big").unwrap_or_else(|| panic!("{out}"));
        assert!(big.kb >= 300, "{out}");
        assert!(r.sizes.iter().any(|s| s.name == "a file") && r.sizes.iter().any(|s| s.name == ".hid"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_sizes_are_read_with_their_names() {
        let out = "ESS_D_SZ=120\t./log\nESS_D_SZ=4\t./.cache\nESS_D_PART=./secret\nESS_D_END\n";
        let r = parse_sizes(out);
        assert_eq!(r.sizes, vec![DirSize { name: "log".into(), kb: 120 }, DirSize { name: ".cache".into(), kb: 4 }]);
        assert_eq!(r.partial, ["secret"]);
        assert!(!r.timed_out);
        assert!(parse_sizes("ESS_D_SZ=1\t./a\n").timed_out);
        assert_eq!(parse_sizes("ESS_D_ERR=열 수 없는 폴더입니다\nESS_D_END\n").error.as_deref(), Some("열 수 없는 폴더입니다"));
    }
}
