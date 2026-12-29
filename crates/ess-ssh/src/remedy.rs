//! Fixing what the security report found, from the report itself.
//!
//! A finding may carry [`Remedy`]s: a button label, a plain-language list of what will change, and a
//! machine-readable `kind` + `args`. The app sends back only `kind` and `args`; the shell script is
//! built here, from arguments checked against strict rules (paths, modes and option values), so a
//! tampered request cannot run anything else. Every fix follows the same procedure:
//!
//! 1. write down what is there now, 2. change it, 3. log in again with a brand-new connection,
//! 4. if that login does not work, put everything back over the connection that is still open.
//!
//! `sshd` settings go through the sshd procedure (which also arms a timer on the server that undoes
//! the change by itself).

use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, has, report, run_root, sshd_change, sshd_set_more, valid_login_name, ChangeOutcome, ChangeReport, OptionKind, RootRun, SshdChange};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::time::Duration;

/// One thing the report can fix for the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Remedy {
    /// `sshd`, `chmod`, `tmout`, `at_allow` or `banner`.
    pub kind: String,
    pub args: Vec<String>,
    /// Button text.
    pub label: String,
    /// What will change, one plain-language line each (shown before anything is touched). A `{NAME}` in a line
    /// stands for the value of the adjustable setting `NAME` (see `params`) and is filled in by the dialog.
    pub preview: Vec<String>,
    /// Values the user may adjust before applying. Each is also an `NAME=value` entry of `args`, where the dialog
    /// puts the chosen value back; the server checks it again against [`FIX_RANGES`] and its option table.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<Param>,
    /// Where the setting lives (shown above the editable lines).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
}

/// One adjustable value of a [`Remedy`]: a number inside a range, or one of a few words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Param {
    pub name: String,
    pub label: String,
    /// `number`, `choice` or `list`.
    pub kind: &'static str,
    pub min: u32,
    pub max: u32,
    /// Unit shown after a number (`초`).
    pub unit: String,
    /// For `choice`: the words, weakest first.
    pub options: Vec<String>,
    pub recommended: String,
    /// What the server has now, when the report read it.
    pub current: Option<String>,
    /// For `number`: a smaller value is the stricter one (a shorter time-out).
    pub lower_is_stricter: bool,
    /// How the line is written in the file: `Key value` (sshd) or `Key=value` (shell).
    pub sep: &'static str,
}

impl Param {
    pub fn number(name: &str, label: &str, unit: &str, recommended: u32, current: Option<u32>) -> Param {
        let (min, max) = fix_range(name).unwrap_or((0, 0));
        Param { name: name.into(), label: label.into(), kind: "number", min, max, unit: unit.into(), options: Vec::new(), recommended: recommended.to_string(), current: current.map(|c| c.to_string()), lower_is_stricter: true, sep: " " }
    }

    /// A comma-separated list the user may edit as text (algorithm names).
    pub fn list(name: &str, label: &str, recommended: &str, current: Option<&str>) -> Param {
        Param { name: name.into(), label: label.into(), kind: "list", min: 0, max: 0, unit: String::new(), options: Vec::new(), recommended: recommended.into(), current: current.map(str::to_string), lower_is_stricter: false, sep: " " }
    }

    pub fn choice(name: &str, label: &str, options: &[&str], recommended: &str, current: Option<&str>) -> Param {
        Param { name: name.into(), label: label.into(), kind: "choice", min: 0, max: 0, unit: String::new(), options: options.iter().map(|o| o.to_string()).collect(), recommended: recommended.into(), current: current.map(str::to_string), lower_is_stricter: false, sep: " " }
    }
}

/// Numbers a fix may use, checked again on the server side (name, smallest, largest).
const FIX_RANGES: &[(&str, u32, u32)] = &[("TMOUT", 60, 3600), ("ClientAliveInterval", 30, 900), ("ClientAliveCountMax", 1, 10)];

fn fix_range(name: &str) -> Option<(u32, u32)> {
    FIX_RANGES.iter().find(|(n, _, _)| *n == name).map(|(_, lo, hi)| (*lo, *hi))
}

/// Refuse a number outside the range the fix allows.
fn check_ranges(pairs: &[(String, String)]) -> Result<()> {
    for (k, v) in pairs {
        if let Some((lo, hi)) = fix_range(k) {
            let n: u32 = v.parse().map_err(|_| Error::Invalid(format!("{k}: '{v}' is not a number")))?;
            if !(lo..=hi).contains(&n) {
                return Err(Error::Invalid(format!("{k} must be between {lo} and {hi}")));
            }
        }
    }
    Ok(())
}

/// Value of `args` that switches password login off (both the password and the PAM keyboard route).
pub const PASSWORD_LOGIN_OFF: &str = "@password_login_off";

/// Options the report may set that the hand-editing table of the SSH settings page does not list.
const MORE_OPTIONS: &[(&str, OptionKind)] = &[
    ("StrictModes", OptionKind::Choice(&["yes", "no"])),
    ("HostbasedAuthentication", OptionKind::Choice(&["yes", "no"])),
    ("IgnoreRhosts", OptionKind::Choice(&["yes", "no"])),
    ("PermitUserEnvironment", OptionKind::Choice(&["yes", "no"])),
    ("LogLevel", OptionKind::Choice(&["info", "verbose"])),
    ("Banner", OptionKind::Choice(&["/etc/issue.net"])),
    ("Ciphers", OptionKind::Algos),
    ("MACs", OptionKind::Algos),
    ("KexAlgorithms", OptionKind::Algos),
];

const TMOUT_FILE: &str = "/etc/profile.d/ess-timeout.sh";
const AT_ALLOW_FILE: &str = "/etc/at.allow";
const BANNER_FILE: &str = "/etc/issue.net";
/// The warning written when the banner file is empty (shown in the preview too, so what is read is what is written).
const BANNER_TEXT: &str = "*** 경고 / WARNING ***\n허가받지 않은 사용자의 접속을 금지합니다. 모든 접속과 작업은 기록되며 감시될 수 있습니다.\nThis system is for authorized use only. Unauthorized access is prohibited, and all activity may be monitored and recorded.";

/// A preview line that starts with `> ` is shown as a monospace example (the screen joins neighbouring ones).
fn example(text: &str) -> Vec<String> {
    text.lines().map(|l| format!("> {l}")).collect()
}

impl Remedy {
    /// Set sshd options (`Key`, `value`) with the safe sshd procedure.
    pub fn sshd(label: &str, settings: &[(&str, &str)], preview: &[&str]) -> Remedy {
        Remedy { kind: "sshd".into(), args: settings.iter().map(|(k, v)| format!("{k}={v}")).collect(), label: label.into(), preview: preview.iter().map(|s| s.to_string()).collect(), params: Vec::new(), file: String::new() }
    }

    /// The same fix with values the user may adjust (see [`Param`]).
    pub fn with_params(mut self, file: &str, params: Vec<Param>) -> Remedy {
        self.params = params;
        self.file = file.into();
        self
    }

    /// Switch password login off.
    pub fn password_login_off() -> Remedy {
        Remedy {
            kind: "sshd".into(),
            args: vec![PASSWORD_LOGIN_OFF.into()],
            label: "비밀번호 로그인 끄기".into(),
            preview: vec![
                "sshd 설정에 PasswordAuthentication no 와 KbdInteractiveAuthentication no 를 씁니다.".into(),
                "그 뒤로는 키가 없는 계정은 이 서버에 들어올 수 없습니다. 모든 계정에 키가 등록되어 있는지 먼저 확인하세요.".into(),
                "지금 쓰는 키로 새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다.".into(),
            ],
            params: Vec::new(),
            file: String::new(),
        }
    }

    /// Take permission bits away (`mode` is a symbolic removal such as `go-w`, `o-rwx`).
    /// `target` is a path, or `~user` for a user's home folder.
    pub fn chmod(label: &str, targets: &[(String, &str)], preview: &[String]) -> Remedy {
        Remedy { kind: "chmod".into(), args: targets.iter().map(|(t, m)| format!("{t}:{m}")).collect(), label: label.into(), preview: preview.to_vec(), params: Vec::new(), file: String::new() }
    }

    /// End an idle login shell after a while (default 10 minutes; `current` = the value found on the server).
    pub fn tmout(current: Option<u32>) -> Remedy {
        Remedy {
            kind: "tmout".into(),
            args: vec!["TMOUT=600".into()],
            label: "셸 자동 종료 켜기".into(),
            preview: vec![
                format!("{TMOUT_FILE} 파일을 새로 만들어 TMOUT={{TMOUT}} 을 씁니다 (이미 있으면 건드리지 않습니다)."),
                "{TMOUT}초 동안 입력이 없으면 로그인 셸이 끝납니다. 새로 로그인하는 세션부터 적용되고, 지금 열려 있는 세션은 그대로입니다.".into(),
                "오래 걸리는 작업은 tmux·screen·nohup 안에서 돌리면 영향을 받지 않습니다.".into(),
            ],
            params: vec![Param { sep: "=", ..Param::number("TMOUT", "입력이 없으면 셸을 끝낼 때까지", "초", 600, current) }],
            file: TMOUT_FILE.into(),
        }
    }

    /// Only root may use `at`.
    pub fn at_allow() -> Remedy {
        Remedy {
            kind: "at_allow".into(),
            args: Vec::new(),
            label: "at 를 root 만 쓰게 하기".into(),
            preview: [vec![format!("{AT_ALLOW_FILE} 파일을 새로 만들어 아래 한 줄만 적습니다 (이미 있으면 건드리지 않습니다).")], example("root"), vec![
                "그 뒤로는 목록에 있는 계정만 at 로 예약 작업을 만들 수 있습니다. 필요한 계정은 이 파일에 한 줄씩 추가하면 됩니다.".into(),
            ]].concat(),
            params: Vec::new(),
            file: String::new(),
        }
    }

    /// A warning banner shown before the SSH login.
    pub fn banner() -> Remedy {
        Remedy {
            kind: "banner".into(),
            args: Vec::new(),
            label: "접속 경고 배너 켜기".into(),
            preview: [
                vec![format!("{BANNER_FILE} 가 없거나 비어 있으면 아래 경고문을 씁니다. 이미 내용이 있으면 그 내용을 그대로 둡니다."), "예시 — 접속하는 사람에게 로그인 전에 이렇게 보입니다:".into()],
                example(BANNER_TEXT),
                vec![format!("sshd 설정에 Banner {BANNER_FILE} 를 씁니다."), "문구를 바꾸고 싶으면 적용한 뒤 서버의 파일을 직접 고치면 됩니다.".into()],
            ]
            .concat(),
            params: Vec::new(),
            file: String::new(),
        }
    }
}

// ---- argument rules -------------------------------------------------------------------------

/// Paths a fix may touch: system configuration, home folders and logs, in plain characters only.
pub(crate) fn path_ok(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 200
        && !p.contains("..")
        && !p.contains("//")
        && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '@' | '+'))
        && ["/etc/", "/home/", "/root", "/var/log"].iter().any(|r| p == r.trim_end_matches('/') || p.starts_with(r))
}

/// `go-w`, `o-rwx`, `g-w,o-rwx`: only ever takes permission away.
fn mode_ok(m: &str) -> bool {
    !m.is_empty()
        && m.len() <= 24
        && m.split(',').all(|part| match part.split_once('-') {
            Some((who, what)) => !who.is_empty() && who.chars().all(|c| matches!(c, 'u' | 'g' | 'o' | 'a')) && !what.is_empty() && what.chars().all(|c| matches!(c, 'r' | 'w' | 'x')),
            None => false,
        })
}

fn octal_ok(m: &str) -> bool {
    (1..=4).contains(&m.len()) && m.bytes().all(|b| (b'0'..=b'7').contains(&b))
}

/// A path, or `~user` / `~user/relative/path` for something inside a user's home folder.
pub(crate) fn target_ok(t: &str) -> bool {
    match t.strip_prefix('~') {
        Some(rest) => {
            let (user, rel) = rest.split_once('/').map_or((rest, ""), |(u, r)| (u, r));
            valid_login_name(user)
                && !rest.contains("//")
                && (rel.is_empty() || (rel.len() <= 120 && !rel.contains("..") && !rel.contains("//") && !rel.ends_with('/') && rel.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'))))
        }
        None => path_ok(t),
    }
}


/// One plain-language line for a symbolic removal.
fn removal_text(m: &str) -> String {
    let part = |p: &str| -> String {
        let (who, what) = p.split_once('-').unwrap_or((p, ""));
        let who = match who {
            "go" | "og" => "그룹·다른 사용자".to_string(),
            "o" => "다른 사용자".into(),
            "g" => "그룹".into(),
            "u" => "소유자".into(),
            _ => "모두".into(),
        };
        let what = what.chars().map(|c| match c { 'r' => "읽기", 'w' => "쓰기", _ => "실행" }).collect::<Vec<_>>().join("·");
        format!("{who}의 {what} 권한")
    };
    m.split(',').map(part).collect::<Vec<_>>().join(", ") + "을 뺍니다"
}

/// A "remove these permission bits" fix for the given `(target, mode)` pairs; `None` when there is
/// nothing the rules would let it touch (odd paths, names with spaces …).
pub(crate) fn chmod_remedy(label: &str, targets: &[(String, &'static str)]) -> Option<Remedy> {
    let ok: Vec<(String, &'static str)> = targets.iter().filter(|(t, m)| target_ok(t) && mode_ok(m)).cloned().collect();
    if ok.is_empty() {
        return None;
    }
    let mut preview: Vec<String> = ok.iter().take(12).map(|(t, m)| format!("{t}: {}", removal_text(m))).collect();
    if ok.len() > 12 {
        preview.push(format!("… 외 {}개", ok.len() - 12));
    }
    preview.push("권한을 더하는 일은 없고, 파일 주인은 바꾸지 않습니다.".into());
    preview.push("고친 뒤 새로 접속이 되는지 확인하고, 안 되면 원래 권한으로 되돌립니다.".into());
    Some(Remedy::chmod(label, &ok, &preview))
}

// ---- scripts --------------------------------------------------------------------------------

/// The script that takes permission bits away. Prints `ESS_OLD <old> <new> <path>` for each change.
fn chmod_script(args: &[String]) -> Result<String> {
    if args.is_empty() || args.len() > 64 {
        return Err(Error::Invalid("nothing to fix".into()));
    }
    let mut s = String::from("set +e\n");
    for a in args {
        let (t, m) = a.rsplit_once(':').ok_or_else(|| Error::Invalid(format!("'{a}' is not target:mode")))?;
        if !target_ok(t) || !mode_ok(m) {
            return Err(Error::Invalid(format!("'{a}' is not allowed")));
        }
        s.push_str(&format!(
            r#"t='{t}'; m='{m}'
case "$t" in "~"*) r=${{t#"~"}}; u=${{r%%/*}}; h=$(getent passwd "$u" | cut -d: -f6); p=; [ -z "$h" ] || p="$h${{r#"$u"}}";; *) p=$t;; esac
if [ -z "$p" ] || [ ! -e "$p" ] || [ -L "$p" ]; then echo "ESS_SKIP $t"; else
  old=$(stat -c %a "$p" 2>/dev/null)
  if chmod "$m" "$p" 2>/dev/null; then new=$(stat -c %a "$p" 2>/dev/null); [ "$old" = "$new" ] || echo "ESS_OLD $old $new $p"; else echo "ESS_ERR_CHMOD $p"; fi
fi
"#
        ));
    }
    s.push_str("echo ESS_DONE\n");
    Ok(s)
}

fn tmout_script(secs: u32) -> String {
    format!(
        r#"f='{TMOUT_FILE}'
[ -d /etc/profile.d ] || {{ echo ESS_ERR_NODIR; exit 0; }}
[ ! -e "$f" ] || {{ echo ESS_ERR_EXISTS; exit 0; }}
umask 022
cat > "$f" <<'ESS_TM'
# Added by EasySecureSSH: end an idle login shell after {secs} seconds without input.
TMOUT={secs}
readonly TMOUT
export TMOUT
ESS_TM
chmod 644 "$f"
echo "ESS_NEW $f"
echo ESS_DONE
"#
    )
}

fn at_allow_script() -> String {
    format!(
        r#"f='{AT_ALLOW_FILE}'
[ ! -e "$f" ] || {{ echo ESS_ERR_EXISTS; exit 0; }}
umask 027
printf 'root\n' > "$f"
if getent group daemon >/dev/null 2>&1; then chgrp daemon "$f" 2>/dev/null; chmod 640 "$f"; else chmod 600 "$f"; fi
echo "ESS_NEW $f"
echo ESS_DONE
"#
    )
}

fn banner_script() -> String {
    format!(
        r#"f='{BANNER_FILE}'
if [ -s "$f" ] && grep -q '[^[:space:]]' "$f"; then echo ESS_KEEP; exit 0; fi
umask 022
cat > "$f" <<'ESS_BN'
{BANNER_TEXT}
ESS_BN
chmod 644 "$f"
echo ESS_WROTE
"#
    )
}

/// What the server changed, from the lines the apply script printed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Done {
    /// `(old mode, new mode, path)`
    modes: Vec<(String, String, String)>,
    /// Files that did not exist before.
    created: Vec<String>,
    failed: Vec<String>,
    skipped: usize,
}

fn parse_done(out: &str) -> Done {
    let mut d = Done::default();
    for l in out.lines().map(str::trim) {
        if let Some(r) = l.strip_prefix("ESS_OLD ") {
            let p: Vec<&str> = r.splitn(3, ' ').collect();
            if let [old, new, path] = p[..] {
                if octal_ok(old) && octal_ok(new) && path_ok(path) {
                    d.modes.push((old.into(), new.into(), path.into()));
                }
            }
        } else if let Some(p) = l.strip_prefix("ESS_NEW ") {
            if path_ok(p) {
                d.created.push(p.into());
            }
        } else if let Some(p) = l.strip_prefix("ESS_ERR_CHMOD ") {
            d.failed.push(p.into());
        } else if l.starts_with("ESS_SKIP ") {
            d.skipped += 1;
        }
    }
    d
}

fn undo_script(d: &Done) -> String {
    let mut s = String::new();
    for (old, _, path) in &d.modes {
        s.push_str(&format!("chmod {old} '{path}'\n"));
    }
    for p in &d.created {
        s.push_str(&format!("rm -f '{p}'\n"));
    }
    s.push_str("echo ESS_UNDONE\n");
    s
}

fn summary(d: &Done) -> String {
    let mut lines: Vec<String> = d.modes.iter().map(|(o, n, p)| format!("{p}: 권한 {o} → {n}")).collect();
    lines.extend(d.created.iter().map(|p| format!("{p}: 새로 만듦")));
    lines.join("\n")
}

// ---- apply ----------------------------------------------------------------------------------

/// The time-out of a `tmout` fix: `TMOUT=<seconds>` (none given = 600), inside the allowed range.
fn tmout_seconds(args: &[String]) -> Result<u32> {
    let pairs = parse_settings(args)?;
    if pairs.iter().any(|(k, _)| k != "TMOUT") || pairs.len() > 1 {
        return Err(Error::Invalid("unexpected argument for the time-out fix".into()));
    }
    check_ranges(&pairs)?;
    Ok(pairs.first().map(|(_, v)| v.parse().unwrap_or(600)).unwrap_or(600))
}

fn parse_settings(args: &[String]) -> Result<Vec<(String, String)>> {
    args.iter()
        .map(|a| a.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| Error::Invalid(format!("'{a}' is not Key=value"))))
        .collect()
}

/// Do one fix from the security report, check that a new login still works, and say what happened.
/// Needs administrator rights (`sudo_password`). Unknown kinds and arguments outside the rules are refused.
pub async fn fix_apply(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, kind: &str, args: &[String], timeouts: Timeouts) -> Result<ChangeReport> {
    match kind {
        "sshd" => {
            if args == [PASSWORD_LOGIN_OFF] {
                return sshd_change(server, key, via, sudo_password, SshdChange::PasswordLoginOff, timeouts).await;
            }
            let pairs = parse_settings(args)?;
            check_ranges(&pairs)?;
            sshd_set_more(server, key, via, sudo_password, &pairs, MORE_OPTIONS, timeouts).await
        }
        "banner" => {
            // the file first (harmless without the setting), then the setting through the sshd procedure
            let wrote = file_fix(server, key, via, sudo_password, banner_script(), timeouts, false).await?;
            if wrote.outcome == ChangeOutcome::NotApplied && !wrote.detail.contains("이미 내용이 있어") {
                return Ok(wrote);
            }
            let set = vec![("Banner".to_string(), BANNER_FILE.to_string())];
            let r = sshd_set_more(server, key, via, sudo_password, &set, MORE_OPTIONS, timeouts).await?;
            Ok(match r.outcome {
                ChangeOutcome::Applied => report(ChangeOutcome::Applied, format!("{BANNER_FILE} 에 경고문을 두고 sshd 의 Banner 로 지정했습니다. {}", r.detail)),
                _ => r,
            })
        }
        "chmod" => file_fix(server, key, via, sudo_password, chmod_script(args)?, timeouts, true).await,
        "tmout" => {
            let secs = tmout_seconds(args)?;
            file_fix(server, key, via, sudo_password, tmout_script(secs), timeouts, true).await
        }
        "kisa" => crate::kisa::fix::apply(server, key, via, sudo_password, args, timeouts).await,
        "at_allow" => file_fix(server, key, via, sudo_password, at_allow_script(), timeouts, true).await,
        other => Err(Error::Invalid(format!("unknown fix '{other}'"))),
    }
}

/// Run `apply` as root, then (when `verify`) prove that a new login works, else undo.
async fn file_fix(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, apply: String, timeouts: Timeouts, verify: bool) -> Result<ChangeReport> {
    if !valid_login_name(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let r = file_fix_on(&a, server, key, via, sudo_password, &apply, timeouts, verify).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

#[allow(clippy::too_many_arguments)]
async fn file_fix_on(
    a: &crate::conn::Session,
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    apply: &str,
    timeouts: Timeouts,
    verify: bool,
) -> Result<ChangeReport> {
    let limit = timeouts.command.max(Duration::from_secs(60));
    let out = match run_root(a, &format!("{}{apply}", crate::sshd::ROOM), sudo_password, limit).await? {
        RootRun::NoAdmin(adm) => return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_EXISTS") {
        return Ok(report(ChangeOutcome::NotApplied, "같은 이름의 파일이 이미 있어서 건드리지 않았습니다. 그 파일의 내용을 직접 확인하세요."));
    }
    if has(&out, "ESS_ERR_NODIR") {
        return Ok(report(ChangeOutcome::NotApplied, "이 서버에는 /etc/profile.d 폴더가 없어 적용하지 못했습니다."));
    }
    if has(&out, "ESS_KEEP") {
        return Ok(report(ChangeOutcome::NotApplied, "이미 내용이 있어서 그대로 두었습니다."));
    }
    if has(&out, "ESS_WROTE") {
        return Ok(report(ChangeOutcome::Applied, format!("{BANNER_FILE} 에 경고문을 썼습니다.")));
    }
    let done = parse_done(&out);
    if done.modes.is_empty() && done.created.is_empty() {
        let why = if done.failed.is_empty() { "바꿀 것이 없었습니다 (이미 고쳐졌거나 대상 파일이 없습니다).".to_string() } else { format!("권한을 바꾸지 못했습니다: {}", done.failed.join(", ")) };
        return Ok(report(ChangeOutcome::NotApplied, why));
    }
    let mut text = summary(&done);
    if !done.failed.is_empty() {
        text.push_str(&format!("\n바꾸지 못한 것: {}", done.failed.join(", ")));
    }
    if !verify {
        return Ok(report(ChangeOutcome::Applied, text));
    }

    // The change is in place. A brand-new login must still work.
    let mut checked = Err(Error::Remote("no attempt".into()));
    for attempt in 0..4 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        checked = async {
            let b = connect(server, key, via, timeouts.connect, false).await?;
            let r = run(&b, "echo ESS_OK", b"", timeouts.command).await;
            let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            r
        }
        .await;
        if checked.as_ref().is_ok_and(|o| o.stdout.lines().any(|l| l.trim() == "ESS_OK")) {
            break;
        }
    }
    match checked {
        Ok(o) if o.stdout.lines().any(|l| l.trim() == "ESS_OK") => Ok(report(ChangeOutcome::Applied, format!("고친 뒤 새로 접속해서 로그인이 되는 것을 확인했습니다.\n{text}"))),
        other => {
            let why = match other {
                Err(e) => e.to_string(),
                Ok(_) => "unexpected answer".into(),
            };
            match run_root(a, &undo_script(&done), sudo_password, limit).await {
                Ok(RootRun::Output(o)) if has(&o, "ESS_UNDONE") => Ok(report(ChangeOutcome::RolledBack, format!("고친 뒤 새로 접속해 보니 로그인이 되지 않아({why}) 원래대로 되돌렸습니다."))),
                _ => Err(Error::Remote(format!("고친 뒤 새로 접속이 되지 않았고({why}) 되돌리지도 못했습니다. 직접 확인하세요:\n{text}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjustable_numbers_stay_inside_their_range_and_cannot_carry_anything_else() {
        let ok = |a: &[&str]| tmout_seconds(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(ok(&[]).unwrap(), 600);
        assert_eq!(ok(&["TMOUT=60"]).unwrap(), 60);
        assert_eq!(ok(&["TMOUT=3600"]).unwrap(), 3600);
        for bad in ["TMOUT=59", "TMOUT=3601", "TMOUT=", "TMOUT=-1", "TMOUT=1e3", "TMOUT=600 ", "TMOUT=0x10", "FOO=600"] {
            assert!(ok(&[bad]).is_err(), "{bad}");
        }
        assert!(ok(&["TMOUT=600", "TMOUT=700"]).is_err(), "only one value");
        let p = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        assert!(check_ranges(&p("ClientAliveInterval", "30")).is_ok() && check_ranges(&p("ClientAliveInterval", "900")).is_ok());
        assert!(check_ranges(&p("ClientAliveInterval", "29")).is_err() && check_ranges(&p("ClientAliveInterval", "901")).is_err());
        assert!(check_ranges(&p("ClientAliveCountMax", "0")).is_err(), "0 would switch the clean-up off");
        assert!(check_ranges(&p("ClientAliveCountMax", "10")).is_ok() && check_ranges(&p("ClientAliveCountMax", "11")).is_err());
        assert!(check_ranges(&p("LogLevel", "anything")).is_ok(), "words are checked by the option table, not here");
    }

    #[test]
    fn only_plain_paths_and_removals_are_accepted() {
        assert!(path_ok("/etc/passwd") && path_ok("/home/hhok") && path_ok("/root") && path_ok("/var/log/auth.log"));
        for bad in ["etc/passwd", "/etc/../root", "/etc/a b", "/etc/a;rm", "/tmp/x", "/etc/$(id)", "/etc/'x", "/usr/bin/sudo", "/etc//x"] {
            assert!(!path_ok(bad), "{bad}");
        }
        assert!(mode_ok("go-w") && mode_ok("o-rwx") && mode_ok("g-w,o-rwx"));
        for bad in ["", "o+w", "777", "go-w;id", "g=r", "go-s", "-w", "o-", "u-w,o+r"] {
            assert!(!mode_ok(bad), "{bad}");
        }
        assert!(target_ok("~hhok") && target_ok("~hhok/.ssh") && target_ok("~hhok/.ssh/authorized_keys") && !target_ok("~") && !target_ok("~a b") && !target_ok("~-x"));
        assert!(!target_ok("~hhok/../root") && !target_ok("~hhok/.ssh/") && !target_ok("~hhok/a b") && !target_ok("~hhok//x"));
    }

    #[test]
    fn the_chmod_script_is_built_only_from_checked_arguments() {
        let s = chmod_script(&["/etc/passwd:go-w".into(), "~hhok:o-rwx".into()]).unwrap();
        assert!(s.contains("t='/etc/passwd'; m='go-w'") && s.contains("t='~hhok'; m='o-rwx'") && s.ends_with("echo ESS_DONE\n"));
        assert!(chmod_script(&[]).is_err());
        assert!(chmod_script(&["/etc/passwd:o+w".into()]).is_err(), "never adds permission");
        assert!(chmod_script(&["/tmp/x:o-w".into()]).is_err(), "outside the allowed folders");
        assert!(chmod_script(&["/etc/passwd".into()]).is_err());
        assert!(chmod_script(&["/etc/x';id;'y:o-w".into()]).is_err(), "quotes never get through");
    }

    #[test]
    fn what_the_server_printed_becomes_an_undo_script() {
        let out = "ESS_OLD 666 644 /etc/passwd\nESS_OLD 777 755 /home/a\nESS_NEW /etc/at.allow\nESS_SKIP /nope\nESS_ERR_CHMOD /etc/hosts\nESS_OLD 98 34 /etc/evil\nESS_OLD 666 644 /usr/bin/x\nESS_DONE\n";
        let d = parse_done(out);
        assert_eq!(d.modes.len(), 2, "lines with a bad mode or path are dropped: {d:?}");
        assert_eq!((d.created.len(), d.failed.len(), d.skipped), (1, 1, 1));
        let u = undo_script(&d);
        assert!(u.contains("chmod 666 '/etc/passwd'") && u.contains("chmod 777 '/home/a'") && u.contains("rm -f '/etc/at.allow'") && u.ends_with("echo ESS_UNDONE\n"), "{u}");
        assert!(summary(&d).contains("/etc/passwd: 권한 666 → 644"));
    }

    #[test]
    fn the_extra_ssh_options_are_known_to_the_plan_and_the_list_is_not_widened() {
        let ok = |k: &str, v: &str| crate::sshd::Plan::for_settings_in(&[(k.to_string(), v.to_string())], MORE_OPTIONS).is_ok();
        assert!(ok("StrictModes", "yes") && ok("LogLevel", "INFO") && ok("Banner", "/etc/issue.net") && ok("IgnoreRhosts", "yes"));
        assert!(!ok("Banner", "/etc/shadow") && !ok("LogLevel", "debug3") && !ok("UsePAM", "no"));
        // without the extra table they stay unknown
        assert!(crate::sshd::Plan::for_settings(&[("StrictModes".into(), "yes".into())]).is_err());
    }

    #[test]
    fn scripts_for_the_new_files_never_overwrite_one_that_exists() {
        for s in [tmout_script(600), at_allow_script()] {
            assert!(s.contains("ESS_ERR_EXISTS") && s.contains("ESS_NEW"), "{s}");
        }
        assert!(banner_script().contains("ESS_KEEP"));
    }
}
