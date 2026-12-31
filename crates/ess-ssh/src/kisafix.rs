//! 바로 고치기 for the KISA items (U-nn) of the Linux report. Which button an item gets is decided here from
//! what the check read; what the button does is `kisafix.sh`. The app sends back only the item's code and the
//! chosen values (`NAME=value`), which are checked again here before they go into a script.
//!
//! Every fix runs the same way: the script notes how to take each change back, changes, and starts a timer on
//! the server that takes everything back by itself. ESS then logs in with a new connection. Only when that works
//! is the change confirmed (and the timer told to do nothing).

use super::{Facts, Item};
use crate::conn::connect;
use crate::executor::run;
use crate::remedy::{Param, Remedy};
use crate::sshd::{admin_text, has, report, run_root, valid_login_name, ChangeOutcome, ChangeReport, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use std::time::Duration;

const SCRIPT: &str = include_str!("kisafix.sh");

/// A value a fix takes, and what it may be.
#[derive(Clone, Copy)]
enum Allow {
    Number(u32, u32),
    OneOf(&'static [&'static str]),
    /// Account names, separated by commas.
    Accounts,
}

const MAXDAYS: (&str, Allow) = ("MAXDAYS", Allow::Number(1, 90));
const MINDAYS: (&str, Allow) = ("MINDAYS", Allow::Number(1, 30));

/// Code, the values it takes, the script line that does it.
type Fix = (&'static str, &'static [(&'static str, Allow)], &'static str);
const FIXES: &[Fix] = &[
    ("U-02", &[("MINLEN", Allow::Number(8, 32)), MAXDAYS, MINDAYS, ("REMEMBER", Allow::Number(4, 24))], "fix_password_rules"),
    ("U-02a", &[MAXDAYS, MINDAYS, ("ACCOUNTS", Allow::Accounts)], "fix_password_age"),
    ("U-03", &[("DENY", Allow::Number(3, 10)), ("UNLOCK", Allow::Number(60, 86400))], "fix_lockout"),
    ("U-04", &[], "fix_pwconv"),
    ("U-06", &[("MEMBERS", Allow::Accounts)], "fix_su"),
    ("U-11", &[("ACCOUNTS", Allow::Accounts)], "no_shell system $ACCOUNTS"),
    ("U-13", &[("METHOD", Allow::OneOf(&["SHA512", "YESCRYPT"]))], "fix_hash"),
    ("U-16", &[], "perm 644 root /etc/passwd"),
    ("U-17", &[], "startup_files"),
    ("U-18", &[], "perm 400 root /etc/shadow"),
    ("U-19", &[], "perm 644 root /etc/hosts"),
    ("U-20", &[], "perm 600 root /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*"),
    ("U-21", &[], "perm 640 'root bin sys' /etc/rsyslog.conf /etc/syslog.conf"),
    ("U-22", &[], "perm 644 'root bin sys' /etc/services /usr/etc/services"),
    ("U-24", &[], "fix_env_files"),
    ("U-25", &[], "fix_world_writable"),
    ("U-29", &[], "perm 600 root /etc/hosts.lpd"),
    ("U-30", &[("UMASK", Allow::OneOf(&["022", "027"]))], "fix_umask"),
    ("U-31", &[], "fix_homes"),
    ("U-34", &[], "off_units finger.socket fingerd.service finger.service cfingerd.service efingerd.service"),
    ("U-36", &[], "off_units rsh.socket rlogin.socket rexec.socket"),
    ("U-37", &[("BINS", Allow::OneOf(&["no", "yes"]))], "fix_cron"),
    ("U-39", &[], "off_units nfs-server.service nfs-kernel-server.service nfsserver.service nfs.service"),
    ("U-40", &[], "perm 644 root /etc/exports"),
    ("U-41", &[], "off_units autofs.service"),
    ("U-43", &[], "off_units ypserv.service ypbind.service ypxfrd.service yppasswdd.service nis.service"),
    ("U-44", &[], "off_units tftp.socket tftp.service tftpd-hpa.service atftpd.service talk.socket ntalk.socket talkd.service"),
    ("U-46", &[], "perm 7776 '' /usr/sbin/postsuper /usr/sbin/exiqgrep /usr/bin/exiqgrep"),
    ("U-48", &[], "fix_vrfy"),
    ("U-52", &[], "off_units telnet.socket telnet.service telnetd.service inetutils-telnetd.service"),
    ("U-55", &[], "no_shell any ftp anonymous"),
    ("U-57", &[], "fix_ftpusers"),
    ("U-58", &[], "off_units snmpd.service"),
    ("U-62", &[], "fix_banner"),
    ("U-63", &[], "if [ -e /etc/sudoers ]; then perm 640 root /etc/sudoers; else perm 640 root /usr/etc/sudoers; fi"),
    ("U-65", &[], "on_unit chronyd.service chrony.service ntpsec.service ntpd.service ntp.service systemd-timesyncd.service"),
    ("U-66", &[], "on_unit rsyslog.service syslog-ng.service syslog.service"),
    ("U-67", &[], "fix_logs"),
];

/// Added to a fix's arguments when no package may be downloaded.
pub const OFFLINE_ARG: &str = "OFFLINE=1";

/// The whole script of one fix, from `[code, NAME=value…]`. Anything not on the list is refused.
pub(crate) fn script(args: &[String]) -> Result<String> {
    let bad = |m: &str| Error::Invalid(format!("fix: {m}"));
    let code = args.first().ok_or_else(|| bad("no item"))?;
    let (_, takes, call) = FIXES.iter().find(|f| f.0 == code).ok_or_else(|| bad("unknown item"))?;
    let mut head = String::new();
    let mut seen: Vec<&str> = Vec::new();
    // `OFFLINE=1` (closed-network mode) goes with any item: nothing is downloaded then
    let offline = args[1..].iter().any(|a| a == OFFLINE_ARG);
    if offline {
        head.push_str("ESS_OFFLINE=1\n");
    }
    for a in args[1..].iter().filter(|a| *a != OFFLINE_ARG) {
        let (name, value) = a.split_once('=').ok_or_else(|| bad("not NAME=value"))?;
        let (name, allow) = takes.iter().find(|t| t.0 == name).ok_or_else(|| bad("unknown value"))?;
        if seen.contains(name) {
            return Err(bad("value given twice"));
        }
        seen.push(name);
        let value = match *allow {
            Allow::Number(lo, hi) => {
                let n: u32 = value.parse().map_err(|_| bad("not a number"))?;
                if !(lo..=hi).contains(&n) {
                    return Err(Error::Invalid(format!("{name} 는 {lo} ~ {hi} 사이여야 합니다")));
                }
                n.to_string()
            }
            Allow::OneOf(list) => list.iter().find(|w| **w == value).ok_or_else(|| bad("not one of the choices"))?.to_string(),
            Allow::Accounts => {
                let names: Vec<&str> = value.split(',').collect();
                if names.len() > 200 || !names.iter().all(|n| valid_login_name(n)) {
                    return Err(Error::Invalid("계정 이름에 쓸 수 없는 글자가 있습니다".into()));
                }
                names.join(" ")
            }
        };
        head.push_str(&format!("{name}='{value}'\n"));
    }
    if seen.len() != takes.len() {
        return Err(bad("a value is missing"));
    }
    Ok(format!("{head}{SCRIPT}\n{call}\nfinish\n"))
}

// ---------------------------------------------------------------------------------------------
// The buttons
// ---------------------------------------------------------------------------------------------

fn remedy(code: &str, label: &str, preview: &[&str], params: Vec<Param>, file: &str) -> Remedy {
    let mut args = vec![code.to_string()];
    args.extend(params.iter().map(|p| format!("{}={}", p.name, p.recommended)));
    Remedy { kind: "kisa".into(), args, label: label.into(), preview: preview.iter().map(|l| l.to_string()).collect(), params, file: file.into() }
}

fn number(name: &str, label: &str, unit: &str, (min, max): (u32, u32), recommended: u32, current: Option<i64>, lower_is_stricter: bool) -> Param {
    Param {
        name: name.into(),
        label: label.into(),
        kind: "number",
        min,
        max,
        unit: unit.into(),
        options: Vec::new(),
        recommended: recommended.clamp(min, max).to_string(),
        current: current.map(|c| c.to_string()),
        lower_is_stricter,
        sep: "=",
    }
}

fn accounts(name: &str, label: &str, names: &[String], current: Option<&str>) -> Param {
    Param { sep: "=", ..Param::list(name, label, &names.join(","), current) }
}

/// The value the fix offers: what is there when that already passes, else the guide's.
fn keep_if(current: Option<i64>, ok: impl Fn(i64) -> bool, or: u32) -> u32 {
    current.filter(|v| ok(*v)).and_then(|v| u32::try_from(v).ok()).unwrap_or(or)
}

/// Said under every fix.
const UNDO: &str = "바꾸기 전 상태를 서버에 남겨 두고, 새로 접속해서 로그인이 안 되면 원래대로 되돌립니다.";

/// The buttons for item `n`, which the check found wanting.
pub(super) fn remedies(n: u8, f: &Facts) -> Vec<Remedy> {
    let empty = Item::default();
    let it = f.items.get(&n).unwrap_or(&empty);
    let code = format!("U-{n:02}");
    let simple = |label: &str, what: &[&str], file: &str| {
        let mut preview = what.to_vec();
        preview.push(UNDO);
        vec![remedy(&code, label, &preview, Vec::new(), file)]
    };
    match n {
        1 => {
            if it.get("permitrootlogin").is_some_and(|v| v != "no") {
                vec![Remedy::sshd("root 로그인 막기", &[("PermitRootLogin", "no")], &["sshd 설정에 PermitRootLogin no 를 씁니다.", "root 로는 직접 들어올 수 없게 되고, 일반 계정으로 들어와 sudo 를 써야 합니다. 이 앱이 지금 root 로 접속 중이면 막히므로 먼저 일반 계정으로 바꾸세요.", "새로 접속이 되는지 확인하고, 안 되면 서버가 스스로 원래대로 되돌립니다."])]
            } else {
                Vec::new()
            }
        }
        2 => password(it),
        // turning it on changes how passwords are checked: only with the distribution's own tool
        3 if it.has("lock") || it.has("tool") => {
            let deny = it.all("lock").filter_map(|l| l.split_once(' ')).filter_map(|l| l.1.trim().parse::<i64>().ok()).last().or_else(|| it.num("confdeny"));
            vec![remedy(
                &code,
                "계정 잠금 켜기",
                &[
                    "비밀번호를 {DENY}번 틀리면 {UNLOCK}초 동안 그 계정의 비밀번호 로그인·sudo 를 막습니다(pam_faillock).",
                    "SSH 키로 접속하는 것은 영향을 받지 않습니다. 잠긴 계정은 faillock --user 이름 --reset 으로 바로 풀 수 있습니다.",
                    "PAM 을 고칠 때는 배포판의 도구(authselect, pam-auth-update)를 씁니다. 그 도구가 없는 배포판은 값만 맞추고 그렇게 알려 줍니다.",
                    UNDO,
                ],
                vec![
                    number("DENY", "틀릴 수 있는 횟수", "번", (3, 10), keep_if(deny, |d| (3..=10).contains(&d), 5), deny, true),
                    number("UNLOCK", "잠긴 시간", "초", (60, 86400), 600, None, false),
                ],
                "/etc/security/faillock.conf",
            )]
        }
        4 => simple("쉐도우 비밀번호 쓰기", &["pwconv 로 /etc/passwd 에 있는 비밀번호를 /etc/shadow 로 옮깁니다. 비밀번호 자체는 그대로입니다."], "/etc/passwd"),
        6 => su(f),
        11 => {
            const NAMED: [&str; 12] = ["daemon", "bin", "sys", "adm", "listen", "nobody", "nobody4", "noaccess", "diag", "operator", "games", "gopher"];
            let names: Vec<String> = it.all("shell").filter_map(|s| s.split(' ').next()).filter(|n| NAMED.contains(n)).map(String::from).collect();
            if names.is_empty() {
                return Vec::new();
            }
            vec![remedy(
                &code,
                "로그인 쉘 없애기",
                &["아래 계정의 쉘을 nologin 으로 바꿉니다: {ACCOUNTS}", "이 계정으로 도는 서비스는 그대로 돌고, 사람이 그 계정으로 로그인하는 것만 막힙니다.", "남겨 둘 계정은 목록에서 지우세요.", UNDO],
                vec![accounts("ACCOUNTS", "쉘을 없앨 계정", &names, None)],
                "/etc/passwd",
            )]
        }
        12 => vec![Remedy::tmout(it.all("tmout").filter_map(|v| v.parse().ok()).max())],
        13 => {
            let method = it.get("method").unwrap_or("").to_ascii_uppercase();
            let current = (!method.is_empty()).then_some(method.as_str());
            vec![remedy(
                &code,
                "암호화 방식 바꾸기",
                &["/etc/login.defs 에 ENCRYPT_METHOD {METHOD} 를 씁니다.", "이미 저장된 비밀번호는 그대로입니다. 각 계정의 비밀번호를 다음에 바꿀 때부터 새 방식으로 저장됩니다.", UNDO],
                vec![Param { sep: "=", ..Param::choice("METHOD", "비밀번호 저장 방식", &["SHA512", "YESCRYPT"], "SHA512", current) }],
                "/etc/login.defs",
            )]
        }
        16 => simple("권한 고치기", &["/etc/passwd 의 주인을 root 로, 권한을 644 이하로 맞춥니다."], "/etc/passwd"),
        17 => simple("권한 고치기", &["문제가 된 시작 스크립트·서비스 파일의 주인을 root 로 바꾸고, 다른 사용자 쓰기 권한을 뺍니다."], ""),
        18 => simple(
            "권한 고치기",
            &[
                "/etc/shadow 의 주인을 root 로, 권한을 400 으로 맞춥니다.",
                "Debian·Ubuntu 는 기본값이 640(그룹 shadow)입니다. 400 으로 바꾸면 root 가 아닌 프로그램(화면 잠금, 일부 웹 인증)이 비밀번호를 확인하지 못할 수 있습니다. SSH 로그인과 sudo 는 그대로 됩니다.",
            ],
            "/etc/shadow",
        ),
        19 => simple("권한 고치기", &["/etc/hosts 의 주인을 root 로, 권한을 644 이하로 맞춥니다."], "/etc/hosts"),
        20 => simple("권한 고치기", &["inetd·xinetd 설정 파일의 주인을 root 로, 권한을 600 이하로 맞춥니다."], ""),
        21 => simple("권한 고치기", &["syslog 설정 파일의 주인을 root 로, 권한을 640 이하로 맞춥니다."], ""),
        22 => simple("권한 고치기", &["/etc/services 의 주인을 root 로, 권한을 644 이하로 맞춥니다."], "/etc/services"),
        24 => simple("권한 고치기", &["root 와 로그인 계정의 환경변수 파일(.profile, .bashrc 등)의 주인을 그 계정(또는 root)으로 맞추고, 다른 사용자 쓰기 권한을 뺍니다. 링크는 건드리지 않습니다."], ""),
        25 => {
            const SYSTEM: [&str; 7] = ["/etc/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/root/"];
            if it.all("ww").any(|p| SYSTEM.iter().any(|d| p.starts_with(d))) {
                simple("쓰기 권한 빼기", &["시스템 디렉터리(/etc, /usr, /root 등)의 누구나 쓸 수 있는 파일에서 다른 사용자 쓰기 권한(o+w)을 뺍니다.", "그 밖의 곳에 있는 파일은 일부러 그렇게 둔 것일 수 있어 건드리지 않습니다."], "")
            } else {
                Vec::new()
            }
        }
        29 => simple("권한 고치기", &["/etc/hosts.lpd 의 주인을 root 로, 권한을 600 이하로 맞춥니다."], "/etc/hosts.lpd"),
        30 => vec![remedy(
            &code,
            "umask 맞추기",
            &[
                "/etc/login.defs 와 /etc/profile.d/ess-umask.sh 에 umask {UMASK} 를 쓰고, /etc/profile·bashrc 의 더 느슨한 umask 줄도 {UMASK} 로 바꿉니다.",
                "앞으로 만드는 파일에만 적용됩니다. 그룹이 함께 쓰는 폴더에 파일을 만드는 작업은 그룹 쓰기 권한이 없어질 수 있습니다.",
                UNDO,
            ],
            vec![Param { sep: "=", ..Param::choice("UMASK", "새 파일의 기본 권한 마스크", &["022", "027"], "022", None) }],
            "/etc/profile",
        )],
        31 => simple("홈 폴더 권한 고치기", &["로그인 계정의 홈 폴더에서 다른 사용자 쓰기 권한을 빼고, /home 아래 폴더의 주인이 다르면 그 계정으로 바꿉니다. 폴더 안의 파일은 건드리지 않습니다."], ""),
        34 | 36 | 39 | 41 | 43 | 44 | 52 | 58 => {
            if !it.has("on") {
                return Vec::new();
            }
            let what = match n {
                34 => "Finger",
                36 => "r 계열(rsh·rlogin·rexec)",
                39 => "NFS 서버",
                41 => "automount",
                43 => "NIS",
                44 => "tftp·talk",
                52 => "Telnet",
                _ => "SNMP",
            };
            let line = format!("{what} 서비스를 끄고, 부팅 때도 켜지지 않게 합니다. 이 서비스를 쓰는 곳이 있으면 그 기능이 멈춥니다.");
            simple("서비스 끄기", &[&line, "inetd·xinetd 가 띄우는 서비스는 끄지 못합니다. 적용 뒤 점검 결과로 확인하세요."], "")
        }
        37 => vec![remedy(
            &code,
            "cron 권한 고치기",
            &[
                "cron·at 설정 파일은 root 소유·640 이하, 작업 파일은 640 이하로 맞춥니다.",
                "BINS={BINS}: yes 이면 crontab·at 명령도 750 으로 바꿉니다. root 말고는 crontab·at 를 쓸 수 없게 됩니다(이미 등록된 작업은 계속 돕니다).",
                UNDO,
            ],
            vec![Param { sep: "=", ..Param::choice("BINS", "crontab·at 명령도 막기", &["no", "yes"], "yes", None) }],
            "",
        )],
        40 => simple("권한 고치기", &["/etc/exports 의 주인을 root 로, 권한을 644 이하로 맞춥니다."], "/etc/exports"),
        46 => simple("권한 고치기", &["postsuper·exiqgrep 에서 일반 사용자의 실행 권한을 뺍니다."], ""),
        48 => {
            if it.get("mta") == Some("postfix") {
                simple("VRFY 끄기", &["postfix 에 disable_vrfy_command = yes 를 쓰고 다시 읽힙니다."], "/etc/postfix/main.cf")
            } else {
                Vec::new()
            }
        }
        55 => simple("로그인 쉘 없애기", &["ftp 계정의 쉘을 nologin 으로 바꿉니다. FTP 접속 방식에 따라 그 계정의 FTP 로그인이 안 될 수 있습니다."], "/etc/passwd"),
        57 => simple("ftpusers 에 root 넣기", &["있는 ftpusers 파일에 root 를 넣어 root 의 FTP 접속을 막습니다."], "/etc/ftpusers"),
        62 => simple("경고 문구 넣기", &["/etc/motd 와 /etc/issue.net 끝에 접속 경고문(허가받지 않은 접속 금지, 모든 작업이 기록될 수 있음)을 덧붙입니다. 원래 있던 내용은 그대로 둡니다.", "로그인한 뒤 화면에 보입니다. 문구를 바꾸고 싶으면 적용한 뒤 서버의 파일을 직접 고치면 됩니다.", "FTP·메일 서비스의 접속 문구는 바꾸지 않습니다."], "/etc/motd"),
        63 => simple("권한 고치기", &["/etc/sudoers 의 주인을 root 로, 권한을 640 이하(440 유지)로 맞춥니다."], "/etc/sudoers"),
        65 if !it.has("daemon") => simple("시각 동기화 켜기", &["설치되어 있는 시각 동기화 서비스(chrony·ntpd·timesyncd)를 켜고 부팅 때도 켜지게 합니다. 설치된 것이 없으면 그렇게 알려 줍니다."], ""),
        66 => simple("로그 서비스 켜기", &["설치되어 있는 rsyslog(syslog-ng)를 켜고 부팅 때도 켜지게 합니다. 설치된 것이 없으면 그렇게 알려 줍니다."], ""),
        67 => simple("로그 권한 줄이기", &["/var/log 의 root 소유 파일 중 644 보다 넓은 것의 권한을 줄입니다.", "다른 계정(syslog 등)이 주인인 로그는 주인을 바꾸면 기록이 멈추므로 그대로 둡니다."], ""),
        _ => Vec::new(),
    }
}

fn password(it: &Item) -> Vec<Remedy> {
    let q = |k: &str| it.all("q").filter_map(|v| v.split_once(' ')).filter(|v| v.0 == k).filter_map(|v| v.1.trim().parse::<i64>().ok()).last();
    let late: Vec<String> = it
        .all("acct")
        .filter_map(|a| {
            let mut p = a.split_whitespace();
            let (name, min, max) = (p.next()?, p.next()?, p.next()?);
            let ok = max.parse::<i64>().is_ok_and(|d| d <= 90) && min.parse::<i64>().is_ok_and(|d| d >= 1);
            (!ok && valid_login_name(name)).then(|| name.to_string())
        })
        .collect();
    let (minlen, maxdays, mindays, remember) = (q("minlen"), it.num("maxdays"), it.num("mindays"), it.num("remember"));
    let max = number("MAXDAYS", "비밀번호를 쓸 수 있는 날", "일", (1, 90), keep_if(maxdays, |d| (1..=90).contains(&d), 90), maxdays, true);
    let min = number("MINDAYS", "바꾼 뒤 다시 바꿀 수 있기까지", "일", (1, 30), keep_if(mindays, |d| (1..=30).contains(&d), 1), mindays, false);
    let mut out = vec![remedy(
        "U-02",
        "비밀번호 규칙 고치기",
        &[
            "복잡성: 최소 MINLEN={MINLEN}자, 영문·숫자·특수문자를 각각 하나 이상 (root 에도 적용).",
            "사용 기간: 새로 만드는 계정은 MAXDAYS={MAXDAYS}일마다 바꾸고, 바꾼 뒤 MINDAYS={MINDAYS}일이 지나야 다시 바꿀 수 있습니다.",
            "이전 비밀번호: 최근 REMEMBER={REMEMBER}개는 다시 쓸 수 없습니다.",
            "지금 비밀번호는 그대로이고, 다음에 비밀번호를 바꿀 때부터 적용됩니다. Debian·Ubuntu 에 검사 모듈이 없으면 libpam-pwquality 를 설치합니다.",
            UNDO,
        ],
        vec![
            number("MINLEN", "비밀번호 최소 길이", "자", (8, 32), keep_if(minlen, |d| (8..=32).contains(&d), 8), minlen, false),
            max.clone(),
            min.clone(),
            number("REMEMBER", "기억할 이전 비밀번호", "개", (4, 24), keep_if(remember, |d| (4..=24).contains(&d), 4), remember, false),
        ],
        "",
    )];
    if !late.is_empty() {
        out.push(remedy(
            "U-02a",
            "기존 계정에 사용 기간 적용",
            &[
                "아래 계정에 최대 {MAXDAYS}일, 최소 {MINDAYS}일을 적용합니다: {ACCOUNTS}",
                "오늘 비밀번호를 바꾼 것으로 기록하므로 지금 바로 만료되지는 않습니다. {MAXDAYS}일 안에 비밀번호를 바꾸지 않으면 만료되어, 키로 접속해도 비밀번호를 바꾸라고 합니다.",
                "이 앱이 접속하는 계정이나 자동 작업(cron·배포)용 계정은 만료되면 작업이 멈춥니다. 그런 계정은 목록에서 지우세요.",
                UNDO,
            ],
            vec![max, min, accounts("ACCOUNTS", "적용할 계정", &late, None)],
            "/etc/shadow",
        ));
    }
    out
}

fn su(f: &Facts) -> Vec<Remedy> {
    // who has administrator rights now keeps su
    let mut names: Vec<String> = f
        .items
        .get(&8)
        .map(|i| i.all("admin").filter_map(|a| a.split_whitespace().next()).filter(|n| valid_login_name(n) && *n != "root" && *n != "ALL").map(String::from).collect())
        .unwrap_or_default();
    names.sort();
    names.dedup();
    if names.is_empty() {
        names.push("root".into());
    }
    vec![remedy(
        "U-06",
        "su 를 정한 계정만 쓰게 하기",
        &[
            "/etc/pam.d/su 에 auth required pam_wheel.so use_uid 를 넣습니다. wheel 그룹에 없는 계정은 su 를 쓸 수 없습니다(root 는 그대로).",
            "wheel 그룹에 넣는 계정: {MEMBERS} (지금 관리자 권한이 있는 계정을 골라 두었습니다).",
            "RHEL·Fedora·Arch 처럼 wheel 그룹에 sudo 권한이 걸려 있는 배포판에서는, 여기 넣은 계정이 sudo 도 쓰게 됩니다.",
            "SSH 로그인에는 영향이 없습니다. su 를 쓰는 자동 스크립트가 있으면 그 계정도 넣으세요.",
            UNDO,
        ],
        vec![accounts("MEMBERS", "su 를 쓸 계정", &names, None)],
        "/etc/pam.d/su",
    )]
}

/// Why an item that is not passing has no button (said after what to do).
pub(super) fn why_manual(n: u8) -> Option<&'static str> {
    Some(match n {
        3 => "이 배포판에는 PAM 인증 설정을 안전하게 바꾸는 도구(authselect, pam-auth-update)가 없어",
        5 | 10 => "UID 를 바꾸거나 계정을 지우면 그 계정의 파일 소유가 어긋날 수 있어",
        7..=9 => "어느 계정·그룹이 필요 없는지는 서버를 아는 사람이 정해야 해서",
        14 => "root 의 PATH 를 어디서 어떻게 만드는지가 서버마다 달라",
        15 | 23 | 26 | 33 => "지우거나 권한을 바꿔도 되는 파일인지 사람이 확인해야 해서",
        27 => "그 파일을 믿고 접속하는 곳이 있을 수 있어",
        32 => "홈 폴더를 만들지 계정을 지울지 정해야 해서",
        35 | 53 | 54 | 56 => "FTP·공유 서비스의 설정은 무엇에 쓰는지에 따라 달라",
        38 | 42 => "inetd·RPC 서비스는 다른 기능이 함께 쓰는지 확인해야 해서",
        47 | 50 | 51 => "허용할 상대(주소)를 알아야 해서",
        59..=61 => "SNMP 를 읽어 가는 감시 시스템의 설정도 함께 바꿔야 해서",
        64 => "업데이트는 '업데이트' 화면에서 내용을 보고 적용하는 것이라",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Doing it
// ---------------------------------------------------------------------------------------------

fn lines(out: &str, marker: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.strip_prefix(marker)).map(str::to_string).collect()
}

/// The folder the script made for this change. It comes back from the server and goes into a root command,
/// so it has to look exactly like one.
fn txn(out: &str) -> Option<&str> {
    let dir = out.lines().find_map(|l| l.strip_prefix("ESS_TXN "))?.trim();
    let name = dir.strip_prefix("/var/lib/ess/fix/")?;
    let (when, pid) = name.split_once('-')?;
    [when, pid].iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).then_some(dir)
}

pub(crate) async fn apply(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, args: &[String], timeouts: Timeouts) -> Result<ChangeReport> {
    let script = script(args)?;
    if !valid_login_name(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let r = apply_on(&a, server, key, via, sudo_password, &script, timeouts).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

async fn apply_on(a: &crate::conn::Session, server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, script: &str, timeouts: Timeouts) -> Result<ChangeReport> {
    // installing a package or searching the disks takes a while
    let limit = timeouts.command.max(Duration::from_secs(300));
    let out = match run_root(a, &format!("{}{script}", crate::sshd::ROOM), sudo_password, limit).await? {
        RootRun::NoAdmin(adm) => return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    let (did, skipped) = (lines(&out, "ESS_DID "), lines(&out, "ESS_SKIP "));
    let left = if skipped.is_empty() { String::new() } else { format!("\n그대로 둔 것:\n{}", skipped.join("\n")) };
    if has(&out, "ESS_ERR_BACKUP") {
        return Ok(report(ChangeOutcome::NotApplied, "바꾸기 전 상태를 서버에 남기지 못해(/var/lib/ess) 아무것도 바꾸지 않았습니다."));
    }
    if has(&out, "ESS_NOTHING") {
        let why = if skipped.is_empty() { "바꿀 것이 없었습니다 (이미 고쳐졌습니다).".to_string() } else { skipped.join("\n") };
        return Ok(report(ChangeOutcome::NotApplied, why));
    }
    let Some(dir) = txn(&out).filter(|_| has(&out, "ESS_APPLIED")) else {
        return Err(Error::Remote(format!("고치는 작업이 끝까지 돌지 못했습니다. 서버를 직접 확인하세요. {}", did.join(" · "))));
    };
    let text = format!("{}{left}", did.join("\n"));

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
        if checked.as_ref().is_ok_and(|o| has(&o.stdout, "ESS_OK")) {
            break;
        }
    }
    let why = match checked {
        Ok(o) if has(&o.stdout, "ESS_OK") => {
            // (running this as root again also proves that sudo still accepts the password)
            let confirm = format!("if [ -f '{dir}/rolled' ]; then echo ESS_ROLLED; else : >'{dir}/ok'; echo ESS_CONFIRMED; fi\n");
            return Ok(match run_root(a, &confirm, sudo_password, timeouts.command).await {
                Ok(RootRun::Output(o)) if has(&o, "ESS_CONFIRMED") => report(ChangeOutcome::Applied, format!("고친 뒤 새로 접속해서 로그인이 되는 것을 확인했습니다.\n{text}\n바꾸기 전 파일: {dir}")),
                Ok(RootRun::Output(o)) if has(&o, "ESS_ROLLED") => report(ChangeOutcome::RolledBack, "확인이 늦어 서버가 스스로 원래대로 되돌렸습니다. 다시 시도해 보세요."),
                _ => report(ChangeOutcome::AutoRestorePending, format!("고친 뒤 확정 응답을 받지 못했습니다. 확정 전에 끊겼다면 서버가 3분 안에 스스로 원래대로 되돌립니다. 다시 점검해 확인하세요.\n{text}")),
            });
        }
        Err(e) => e.to_string(),
        Ok(_) => "unexpected answer".into(),
    };
    let undo = format!(": >'{dir}/ok'; sh '{dir}/rollback.sh'; echo ESS_UNDONE\n");
    Ok(match run_root(a, &undo, sudo_password, limit).await {
        Ok(RootRun::Output(o)) if has(&o, "ESS_UNDONE") => report(ChangeOutcome::RolledBack, format!("고친 뒤 새로 접속해 보니 로그인이 되지 않아({why}) 원래대로 되돌렸습니다.")),
        // (the `ok` file was not written: the server's own timer takes the change back)
        _ => report(ChangeOutcome::AutoRestorePending, format!("고친 뒤 새로 접속이 되지 않았고({why}) 지금 되돌리지도 못했습니다. 서버가 3분 안에 스스로 원래대로 되돌립니다.\n{text}")),
    })
}

#[cfg(test)]
#[path = "kisafix_tests.rs"]
mod tests;
