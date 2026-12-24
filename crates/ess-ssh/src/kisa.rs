//! KISA 점검 of a Linux server: the 67 Unix items (U-01 ~ U-67) of the KISA 「2026 주요정보통신기반시설 기술적 취약점
//! 분석·평가 방법 상세가이드」. `kisa.sh` reads the facts over SSH (read only), this module judges them by the guide's
//! criteria. The result has the shape of the other security reports, so the screen, the saved reports, the export and
//! the user's marks are the same ones.
//!
//! What a program cannot decide is listed as "직접 확인" with what was found and does not count towards the score.
//! What could not be read, or was only partly readable without administrator rights, is "확인 못 함", never "양호".
//! This is a self-check: an official assessment is made by people and may weigh the same facts differently.

use crate::audit::{Baseline, Check, Evidence, Grade, Section, SecurityReport};
use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::firewall::{denies_by_default, firewall_status, FirewallStatus};
use crate::sshd::{admin_text, has, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use std::collections::BTreeMap;
use std::time::Duration;

/// The script that reads the facts (public for the tests that run it in other distributions).
pub const KISA_SCRIPT: &str = include_str!("kisa.sh");

/// `SecurityReport::standard` of these reports.
pub const KISA_STANDARD: &str = "kisa-unix";

#[derive(Debug, Default)]
struct Item {
    command: String,
    lines: Vec<String>,
    facts: Vec<(String, String)>,
    done: bool,
}

impl Item {
    fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.facts.iter().filter(move |f| f.0 == key).map(|f| f.1.as_str())
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.facts.iter().rev().find(|f| f.0 == key).map(|f| f.1.as_str())
    }
    fn has(&self, key: &str) -> bool {
        self.facts.iter().any(|f| f.0 == key)
    }
    fn num(&self, key: &str) -> Option<i64> {
        self.get(key)?.trim().parse().ok()
    }
}

#[derive(Debug, Default)]
struct Facts {
    root: bool,
    env: Option<String>,
    os: Option<String>,
    kernel: Option<String>,
    items: BTreeMap<u8, Item>,
    finished: bool,
}

fn parse(out: &str) -> Facts {
    let mut f = Facts::default();
    let mut now: Option<u8> = None;
    for l in out.lines() {
        let l = l.trim_end_matches('\r');
        if l == "@END" {
            f.finished = true;
            now = None;
        } else if let Some(code) = l.strip_prefix("@U-") {
            now = code.parse().ok();
            if let Some(n) = now {
                f.items.entry(n).or_default();
            }
        } else if let Some(v) = l.strip_prefix("ESS_UID=") {
            f.root = v.trim() == "0";
        } else if let Some(v) = l.strip_prefix("ESS_ENV=") {
            f.env = Some(v.to_string());
        } else if let Some(v) = l.strip_prefix("ESS_OS=") {
            f.os = Some(v.to_string());
        } else if let Some(v) = l.strip_prefix("ESS_KERNEL=") {
            f.kernel = Some(v.to_string());
        } else if let Some(it) = now.and_then(|n| f.items.get_mut(&n)) {
            if let Some(c) = l.strip_prefix("$ ") {
                it.command = c.to_string();
            } else if let Some(t) = l.strip_prefix('|') {
                if it.lines.len() < 30 {
                    it.lines.push(t.to_string());
                }
            } else if let Some(kv) = l.strip_prefix('=') {
                let (k, v) = kv.split_once(' ').unwrap_or((kv, ""));
                if k == "ok" {
                    it.done = true;
                } else {
                    it.facts.push((k.to_string(), v.trim().to_string()));
                }
            }
        }
    }
    f
}

#[derive(Debug, PartialEq)]
enum V {
    Good(String),
    Fail(String),
    /// Looks vulnerable, but depends on how the server is used.
    Doubt(String),
    Manual(String),
    Na(String),
    Unknown(String),
}
use V::{Doubt, Fail, Good, Manual, Na, Unknown};

/// A few names, then how many more.
fn few<S: AsRef<str>>(list: &[S], n: usize) -> String {
    let mut s = list.iter().take(n).map(|x| x.as_ref()).collect::<Vec<_>>().join(", ");
    if list.len() > n {
        s.push_str(&format!(" 외 {}개", list.len() - n));
    }
    s
}

/// `mode owner group path`, as `stat -c '%a %U %G %n'` prints it.
struct Perm<'a> {
    mode: u32,
    owner: &'a str,
    path: &'a str,
}

fn perm(s: &str) -> Option<Perm<'_>> {
    let mut p = s.splitn(4, ' ');
    let mode = u32::from_str_radix(p.next()?, 8).ok()?;
    let owner = p.next()?;
    let _group = p.next()?;
    Some(Perm { mode, owner, path: p.next()? })
}

/// Every file of the `f` facts: owned by one of `owners` and with no permission beyond `max`.
fn file_rule(it: &Item, owners: &[&str], max: u32, absent: V) -> V {
    let files: Vec<Perm> = it.all("f").filter_map(perm).collect();
    if files.is_empty() {
        return absent;
    }
    let bad: Vec<String> = files.iter().filter(|p| !owners.contains(&p.owner) || p.mode & !max != 0).map(|p| format!("{} ({:o}, {})", p.path, p.mode, p.owner)).collect();
    if bad.is_empty() {
        Good(format!("소유자 {}, 권한 {:o} 이하입니다", owners[0], max))
    } else {
        Fail(format!("소유자 {} · 권한 {:o} 이하가 아닙니다: {}", owners.join("/"), max, few(&bad, 6)))
    }
}

/// The services of a "found" item: anything found is vulnerable.
fn off(it: &Item, name: &str) -> V {
    let found: Vec<&str> = it.all("on").collect();
    if found.is_empty() {
        Good(format!("{name} 서비스가 켜져 있지 않습니다"))
    } else {
        Fail(format!("{name} 서비스가 켜져 있습니다: {}", few(&found, 4)))
    }
}

/// `PATH` has the current directory before its end.
fn path_has_dot(value: &str) -> bool {
    // ${VAR:-x} holds a ':' of its own
    let mut plain = String::new();
    let mut depth = 0;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek() == Some(&'{') {
            chars.next();
            depth += 1;
            plain.push_str("$V");
        } else if depth > 0 {
            if c == '}' {
                depth -= 1;
            }
        } else {
            plain.push(c);
        }
    }
    let parts: Vec<&str> = plain.split(':').collect();
    parts.len() > 1 && parts[..parts.len() - 1].iter().any(|p| p.is_empty() || *p == ".")
}

/// The value of a `PATH=…` line of a shell file.
fn path_value(line: &str) -> Option<&str> {
    let v = &line[line.find("PATH=")? + 5..];
    Some(match v.chars().next() {
        Some(q @ ('"' | '\'')) => v[1..].split(q).next().unwrap_or(""),
        _ => v.split([';', ' ', '\t']).next().unwrap_or(""),
    })
}

fn octal(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim(), 8).ok()
}

fn yes(v: Option<&str>) -> bool {
    v.is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
}

// ---------------------------------------------------------------------------------------------
// The judgement, item by item
// ---------------------------------------------------------------------------------------------

fn u01(it: &Item) -> V {
    let (ssh, telnet) = (it.has("ssh"), it.has("telnet"));
    if telnet && it.get("telnetroot") == Some("open") {
        return Fail("Telnet 서비스가 켜져 있고 root 직접 접속이 막혀 있지 않습니다".into());
    }
    if !ssh {
        return Good(if telnet { "Telnet 의 root 직접 접속이 막혀 있습니다".into() } else { "원격 터미널 서비스를 쓰지 않습니다".into() });
    }
    match it.get("permitrootlogin") {
        Some("no") => Good("PermitRootLogin no — root 로 직접 접속할 수 없습니다".into()),
        Some(v) => {
            let how = if matches!(v, "without-password" | "prohibit-password") { " (비밀번호는 안 되지만 키로는 root 직접 접속이 됩니다)" } else { "" };
            Fail(format!("PermitRootLogin {v} — root 로 직접 접속할 수 있습니다{how}"))
        }
        None if it.has("dropbear") => Manual("dropbear 를 씁니다. root 접속을 막는 옵션(-w)이 있는지 확인하세요".into()),
        None => Unknown("sshd 의 실제 설정(sshd -T)을 읽지 못했습니다".into()),
    }
}

fn u02(it: &Item) -> V {
    let q = |k: &str| it.all("q").filter_map(|v| v.split_once(' ')).filter(|v| v.0 == k).filter_map(|v| v.1.trim().parse::<i64>().ok()).last();
    let mut missing = Vec::new();
    match it.get("module") {
        None => missing.push("비밀번호 복잡성 검사 모듈(pam_pwquality)이 없음".to_string()),
        Some("passwdqc") => {}
        Some(_) => {
            if q("minlen").unwrap_or(8) < 8 {
                missing.push("최소 길이 8 이상(minlen)".into());
            }
            let neg = |k: &str| q(k).is_some_and(|v| v < 0);
            if q("minclass").unwrap_or(0) < 4 && !(neg("dcredit") && neg("ocredit") && (neg("lcredit") || neg("ucredit"))) {
                missing.push("영문·숫자·특수문자 요구(lcredit/dcredit/ocredit = -1)".into());
            }
            if !it.all("q").any(|v| v.starts_with("enforce_for_root")) {
                missing.push("root 에도 적용(enforce_for_root)".into());
            }
        }
    }
    let days = |k: &str| it.num(k);
    if !days("maxdays").is_some_and(|d| (1..=90).contains(&d)) {
        missing.push(format!("PASS_MAX_DAYS 90 이하 (지금 {})", it.get("maxdays").filter(|v| !v.is_empty()).unwrap_or("없음")));
    }
    if !days("mindays").is_some_and(|d| d >= 1) {
        missing.push(format!("PASS_MIN_DAYS 1 이상 (지금 {})", it.get("mindays").filter(|v| !v.is_empty()).unwrap_or("없음")));
    }
    if !it.num("remember").is_some_and(|r| r >= 4) {
        missing.push("최근 비밀번호 4개 이상 기억(remember)".into());
    }
    // login.defs only applies to accounts made afterwards: look at the ones that exist
    let late: Vec<&str> = it
        .all("acct")
        .filter_map(|a| {
            let mut p = a.split_whitespace();
            let (name, min, max) = (p.next()?, p.next()?, p.next()?);
            let ok = max.parse::<i64>().is_ok_and(|d| d <= 90) && min.parse::<i64>().is_ok_and(|d| d >= 1);
            (!ok).then_some(name)
        })
        .collect();
    if !late.is_empty() {
        missing.push(format!("사용 기간(1~90일)이 적용되지 않은 계정: {}", few(&late, 6)));
    }
    if !missing.is_empty() {
        Fail(format!("비밀번호 관리 정책에 빠진 것: {}", missing.join(" · ")))
    } else if it.get("module") == Some("passwdqc") {
        Manual("사용 기간과 기억 횟수는 설정되어 있습니다. pam_passwdqc 의 복잡성 규칙을 확인하세요".into())
    } else {
        Good("복잡성·사용 기간·이전 비밀번호 기억이 설정되어 있습니다".into())
    }
}

fn u03(it: &Item) -> V {
    let lines: Vec<(&str, Option<i64>)> = it.all("lock").filter_map(|l| l.split_once(' ')).map(|(m, d)| (m, d.trim().parse().ok())).collect();
    if lines.is_empty() {
        return Fail("계정 잠금(pam_faillock 등)이 설정되어 있지 않습니다".into());
    }
    let explicit: Vec<i64> = lines.iter().filter_map(|l| l.1).collect();
    let values = if !explicit.is_empty() {
        explicit
    } else if lines.iter().any(|l| l.0 == "faillock") {
        // pam_faillock's own default is 3
        vec![it.num("confdeny").unwrap_or(3)]
    } else {
        vec![0]
    };
    match values.iter().find(|d| !(1..=10).contains(*d)) {
        Some(0) => Fail("계정 잠금 모듈은 있지만 잠금 횟수가 정해져 있지 않습니다(deny)".into()),
        Some(d) => Fail(format!("{d}번까지 틀릴 수 있습니다 (10 이하 권고)")),
        None => Good(format!("{}번 틀리면 잠깁니다", values.iter().max().copied().unwrap_or(0))),
    }
}

fn u04(it: &Item) -> V {
    let bad: Vec<&str> = it.all("plain").chain(it.all("empty")).collect();
    if bad.is_empty() {
        Good("비밀번호가 /etc/passwd 에 남아 있지 않습니다(쉐도우 사용)".into())
    } else {
        Fail(format!("/etc/passwd 에 비밀번호가 있거나 비어 있는 계정: {}", few(&bad, 8)))
    }
}

fn u05(it: &Item) -> V {
    let bad: Vec<&str> = it.all("uid0").collect();
    if bad.is_empty() {
        Good("UID 0 은 root 뿐입니다".into())
    } else {
        Fail(format!("root 와 같은 UID 0 인 계정: {}", few(&bad, 8)))
    }
}

fn u06(it: &Item) -> V {
    if it.get("su") == Some("none") {
        return Good("su 명령이 없습니다".into());
    }
    if it.num("others") == Some(0) {
        return Good("root 말고 로그인할 수 있는 계정이 없어 su 제한이 필요하지 않습니다".into());
    }
    if it.has("wheel") {
        return Good("pam_wheel 로 특정 그룹만 su 를 씁니다".into());
    }
    match it.all("su").find_map(perm) {
        Some(p) if p.mode & 0o001 == 0 => Good(format!("{} 를 특정 그룹만 실행할 수 있습니다 ({:o})", p.path, p.mode)),
        Some(p) => Fail(format!("모든 사용자가 su 를 쓸 수 있습니다 ({} 권한 {:o}, pam_wheel 없음)", p.path, p.mode)),
        None => Unknown("su 의 권한을 읽지 못했습니다".into()),
    }
}

fn u07(it: &Item) -> V {
    let list: Vec<String> = it.all("acct").map(|a| {
        let mut p = a.splitn(3, ' ');
        let name = p.next().unwrap_or("");
        let last = p.nth(1).unwrap_or("");
        if last.is_empty() { name.to_string() } else { format!("{name}({last})") }
    }).collect();
    if list.is_empty() {
        Good("root 말고 로그인할 수 있는 계정이 없습니다".into())
    } else {
        Manual(format!("로그인할 수 있는 계정 {}개 중에 안 쓰는 것이 있는지 확인하세요: {}", list.len(), few(&list, 10)))
    }
}

fn u08(it: &Item) -> V {
    let mut list: Vec<&str> = it.all("admin").collect();
    list.sort_unstable();
    list.dedup();
    if list.is_empty() {
        Good("root 말고 관리자 권한을 가진 계정·그룹이 없습니다".into())
    } else {
        Manual(format!("관리자 권한을 가진 것 중에 필요 없는 것이 있는지 확인하세요: {}", few(&list, 10)))
    }
}

fn u09(it: &Item) -> V {
    let empty: Vec<&str> = it.all("emptygroup").collect();
    let lost: Vec<&str> = it.all("nogid").collect();
    let mut say = Vec::new();
    if !empty.is_empty() {
        say.push(format!("아무 계정도 쓰지 않는 그룹: {}", few(&empty, 8)));
    }
    if !lost.is_empty() {
        say.push(format!("그룹이 없는 GID 를 쓰는 계정: {}", few(&lost, 8)));
    }
    if say.is_empty() {
        Good("주인 없는 그룹(GID 1000 이상)이 없습니다".into())
    } else {
        Manual(format!("필요 없는 것인지 확인하세요. {}", say.join(" · ")))
    }
}

fn u10(it: &Item) -> V {
    let dup: Vec<&str> = it.all("dup").collect();
    if dup.is_empty() {
        Good("같은 UID 를 쓰는 계정이 없습니다".into())
    } else {
        Fail(format!("같은 UID 를 쓰는 계정(UID 이름…): {}", few(&dup, 6)))
    }
}

fn u11(it: &Item) -> V {
    // the accounts the guide names
    const NAMED: [&str; 12] = ["daemon", "bin", "sys", "adm", "listen", "nobody", "nobody4", "noaccess", "diag", "operator", "games", "gopher"];
    let shells: Vec<&str> = it.all("shell").collect();
    let name = |s: &&str| s.split(' ').next().unwrap_or("").to_string();
    let listed: Vec<&&str> = shells.iter().filter(|s| NAMED.contains(&name(s).as_str())).collect();
    if !listed.is_empty() {
        Fail(format!("로그인이 필요 없는 계정에 쉘이 있습니다: {}", few(&listed, 8)))
    } else if !shells.is_empty() {
        Manual(format!("시스템 계정에 로그인 쉘이 있습니다. 필요한지 확인하세요: {}", few(&shells, 8)))
    } else {
        Good("로그인이 필요 없는 계정은 nologin/false 입니다".into())
    }
}

fn u12(it: &Item) -> V {
    let values: Vec<i64> = it.all("tmout").filter_map(|v| v.parse().ok()).collect();
    let csh: Vec<i64> = it.all("autologout").filter_map(|v| v.parse().ok()).collect();
    if values.is_empty() {
        return Fail("TMOUT 이 설정되어 있지 않아 입력이 없어도 세션이 끊기지 않습니다".into());
    }
    let ok = values.iter().filter(|v| (1..=600).contains(*v)).count();
    if ok == values.len() && csh.iter().all(|v| (1..=10).contains(v)) {
        Good(format!("{}초 동안 입력이 없으면 세션이 끝납니다", values.iter().max().unwrap_or(&0)))
    } else if ok == 0 {
        Fail(format!("TMOUT 이 600초를 넘거나 0 입니다: {}", few(&values.iter().map(|v| v.to_string()).collect::<Vec<_>>(), 4)))
    } else {
        Doubt("TMOUT 값이 파일마다 다릅니다. 실제로 적용되는 값이 600초 이하인지 확인하세요".into())
    }
}

fn u13(it: &Item) -> V {
    let weak: Vec<&str> = it.all("hash").filter(|h| matches!(h.rsplit(' ').next(), Some("MD5" | "DES" | "unknown"))).collect();
    let method = it.get("method").unwrap_or("").to_ascii_uppercase();
    if !weak.is_empty() {
        Fail(format!("약한 방식으로 저장된 비밀번호: {}", few(&weak, 8)))
    } else if it.has("pammd5") || matches!(method.as_str(), "MD5" | "DES") {
        Fail("새 비밀번호를 약한 방식(MD5/DES)으로 저장하도록 설정되어 있습니다".into())
    } else if matches!(method.as_str(), "SHA256" | "SHA512" | "YESCRYPT" | "BCRYPT") || it.has("hash") {
        Good(format!("SHA-2 이상의 방식을 씁니다{}", if method.is_empty() { String::new() } else { format!(" ({method})") }))
    } else {
        Manual("ENCRYPT_METHOD 설정이 없고 저장된 비밀번호도 없습니다. 기본 암호화 방식을 확인하세요".into())
    }
}

fn u14(it: &Item) -> V {
    let mut bad: Vec<String> = it.all("path").filter(|p| path_has_dot(p)).map(|p| format!("root 의 PATH={p}")).collect();
    bad.extend(it.all("pathline").filter(|l| path_value(l).is_some_and(path_has_dot)).map(String::from));
    if !bad.is_empty() {
        Fail(format!("PATH 의 앞이나 중간에 현재 디렉터리('.' 또는 빈 항목)가 있습니다: {}", few(&bad, 3)))
    } else if it.has("path") || it.has("pathline") {
        Good("PATH 의 앞이나 중간에 '.' 이 없습니다".into())
    } else {
        Unknown("root 의 PATH 를 읽지 못했습니다".into())
    }
}

/// For the searches over the disks: nothing found counts only when the search finished.
fn searched(it: &Item, good: &str) -> V {
    if it.has("partial") {
        Unknown("디스크를 다 찾아보지 못했습니다(시간 초과 또는 find 없음)".into())
    } else {
        Good(good.into())
    }
}

fn u15(it: &Item) -> V {
    let found: Vec<&str> = it.all("orphan").collect();
    if found.is_empty() {
        searched(it, "소유자가 없는 파일이 없습니다")
    } else {
        Fail(format!("소유자나 그룹이 없는 파일이 있습니다: {}", few(&found, 5)))
    }
}

fn u17(it: &Item) -> V {
    let bad: Vec<String> = it.all("f").filter_map(perm).map(|p| format!("{} ({:o}, {})", p.path, p.mode, p.owner)).collect();
    if !bad.is_empty() {
        Fail(format!("root 소유가 아니거나 다른 사용자가 고칠 수 있는 시작 파일: {}", few(&bad, 5)))
    } else if it.num("checked") == Some(0) {
        Na("시작 스크립트가 없습니다".into())
    } else {
        Good("시작 스크립트는 root 소유이고 다른 사용자는 고칠 수 없습니다".into())
    }
}

fn u23(it: &Item) -> V {
    const USUAL: [&str; 41] = [
        "su", "sudo", "sudoedit", "passwd", "mount", "umount", "chsh", "chfn", "gpasswd", "newgrp", "sg", "chage", "expiry", "unix_chkpwd", "unix2_chkpwd", "pam_timestamp_check", "ssh-agent", "ssh-keysign", "pkexec", "polkit-agent-helper-1",
        "dbus-daemon-launch-helper", "crontab", "at", "wall", "write", "fusermount", "fusermount3", "ping", "ping6", "staprun", "utempter", "userhelper", "usernetctl", "snap-confine", "bbsuid", "newuidmap", "newgidmap", "locate", "plocate", "grub2-set-bootflag", "pam_extrausers_chkpwd",
    ];
    const SYSTEM: [&str; 7] = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib", "/lib", "/usr/libexec/"];
    let files: Vec<Perm> = it.all("s").filter_map(perm).collect();
    if files.is_empty() {
        return searched(it, "SUID·SGID 파일이 없습니다");
    }
    let odd: Vec<String> = files.iter().filter(|p| !SYSTEM.iter().any(|d| p.path.starts_with(d))).map(|p| format!("{} ({:o})", p.path, p.mode)).collect();
    if !odd.is_empty() {
        return Fail(format!("시스템 디렉터리가 아닌 곳의 SUID·SGID 파일: {}", few(&odd, 6)));
    }
    let other: Vec<&str> = files.iter().map(|p| p.path).filter(|p| !USUAL.contains(&p.rsplit('/').next().unwrap_or(""))).collect();
    let extra = if other.is_empty() { "모두 배포판에 흔히 있는 것입니다".to_string() } else { format!("흔하지 않은 것: {}", few(&other, 6)) };
    Manual(format!("SUID·SGID 파일 {}개 중에 필요 없는 것이 있는지 확인하세요. {extra}", files.len()))
}

fn u24(it: &Item) -> V {
    let bad: Vec<String> = it
        .all("env")
        .filter_map(|e| {
            let (account, rest) = e.split_once(' ')?;
            let p = perm(rest)?;
            ((p.owner != "root" && p.owner != account) || p.mode & 0o022 != 0).then(|| format!("{} ({:o}, {})", p.path, p.mode, p.owner))
        })
        .collect();
    if bad.is_empty() {
        Good("환경변수 파일은 root 나 그 계정 소유이고, 다른 사용자는 고칠 수 없습니다".into())
    } else {
        Fail(format!("소유자가 다르거나 다른 사용자가 고칠 수 있는 환경변수 파일: {}", few(&bad, 5)))
    }
}

fn u25(it: &Item) -> V {
    const SYSTEM: [&str; 7] = ["/etc/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/root/"];
    let found: Vec<&str> = it.all("ww").collect();
    if found.is_empty() {
        return searched(it, "누구나 쓸 수 있는 파일이 없습니다");
    }
    let system: Vec<&str> = found.iter().copied().filter(|p| SYSTEM.iter().any(|d| p.starts_with(d))).collect();
    if !system.is_empty() {
        Fail(format!("시스템 파일을 누구나 고칠 수 있습니다: {}", few(&system, 5)))
    } else {
        Manual(format!("누구나 쓸 수 있는 파일이 있습니다. 그렇게 둔 이유를 알고 있으면 양호입니다: {}", few(&found, 5)))
    }
}

fn u26(it: &Item) -> V {
    let found: Vec<&str> = it.all("devfile").collect();
    if found.is_empty() {
        searched(it, "/dev 에 일반 파일이 없습니다")
    } else {
        Fail(format!("/dev 에 장치가 아닌 파일이 있습니다: {}", few(&found, 5)))
    }
}

fn u27(it: &Item) -> V {
    // account plus mode owner group path
    let files: Vec<(&str, bool, Perm)> = it
        .all("rh")
        .filter_map(|r| {
            let mut p = r.splitn(3, ' ');
            let (account, plus, rest) = (p.next()?, p.next()?, p.next()?);
            Some((account, plus == "1", perm(rest)?))
        })
        .collect();
    if !it.has("r") {
        let left = if files.is_empty() { String::new() } else { format!(" (설정 파일이 남아 있습니다: {})", few(&files.iter().map(|f| f.2.path).collect::<Vec<_>>(), 3)) };
        return Good(format!("rlogin·rsh·rexec 서비스를 쓰지 않습니다{left}"));
    }
    let bad: Vec<&str> = files.iter().filter(|(a, plus, p)| *plus || (p.owner != "root" && p.owner != *a) || p.mode & !0o600 != 0).map(|f| f.2.path).collect();
    if bad.is_empty() {
        Good("r 계열 서비스를 쓰지만 설정 파일의 소유자·권한·내용이 기준에 맞습니다".into())
    } else {
        Fail(format!("r 계열 서비스를 쓰고 있고, 설정 파일이 기준에 맞지 않습니다: {}", few(&bad, 4)))
    }
}

/// U-28: the firewall as ESS's firewall page reads it, plus TCP Wrapper's files.
fn u28(it: &Item, fw: Option<&FirewallStatus>) -> V {
    let wrapper = it.all("deny").any(|l| l.replace(' ', "").to_ascii_uppercase().starts_with("ALL:ALL"));
    let Some(fw) = fw else {
        return Unknown("방화벽을 읽지 못했습니다".into());
    };
    if fw.backend.is_some() && fw.active {
        let block = fw.default_in.as_deref().is_some_and(denies_by_default);
        let anywhere = |f: &str| matches!(f.trim().trim_end_matches(" (v6)"), "" | "Anywhere" | "0.0.0.0/0" | "::/0" | "any");
        let ssh: Vec<u16> = if fw.ssh_ports.is_empty() { vec![22] } else { fw.ssh_ports.clone() };
        let is_ssh = |to: &str| to.to_ascii_lowercase().contains("ssh") || ssh.iter().any(|p| to.split(['/', ',', ' ', ':']).any(|t| t == p.to_string()));
        let allows: Vec<_> = fw.rules.iter().filter(|r| is_ssh(&r.to) && r.action.to_ascii_uppercase().starts_with("ALLOW")).collect();
        let limited = !allows.is_empty() && allows.iter().all(|r| !anywhere(&r.from));
        if block && limited {
            Good("방화벽이 기본 차단이고 SSH 는 정해 둔 주소에서만 받습니다".into())
        } else if block {
            Doubt("방화벽이 기본 차단이지만 SSH 를 특정 주소로 제한하지 않았습니다. 접속을 허용할 IP 를 정하세요".into())
        } else {
            Doubt("방화벽은 켜져 있지만 들어오는 연결의 기본이 차단이 아닙니다".into())
        }
    } else if wrapper {
        Manual("방화벽은 꺼져 있고 /etc/hosts.deny 에 ALL:ALL 이 있습니다. 요즘 sshd 는 TCP Wrapper 를 쓰지 않으니 실제로 막히는지 확인하세요".into())
    } else if fw.admin != Admin::Root && fw.admin != Admin::Sudo {
        Unknown("방화벽 상태를 읽을 관리자 권한이 없습니다".into())
    } else {
        Fail("접속 IP·포트를 제한하는 방화벽이 켜져 있지 않습니다(클라우드 보안 그룹처럼 서버 밖에서 막고 있다면 표시해 두세요)".into())
    }
}

fn u30(it: &Item) -> V {
    let weak = |v: &str| octal(v).is_some_and(|m| m & 0o022 != 0o022);
    let mut bad: Vec<&str> = it.all("umask").filter(|v| weak(v)).collect();
    if !bad.is_empty() {
        bad.sort_unstable();
        bad.dedup();
        Fail(format!("022 보다 느슨한 umask 가 설정되어 있습니다: {} (조건이 붙은 줄인지도 확인하세요)", few(&bad, 4)))
    } else if it.get("effective").is_some_and(weak) {
        Fail(format!("root 로그인 쉘의 umask 가 {} 입니다", it.get("effective").unwrap_or("")))
    } else if it.has("umask") || it.has("effective") {
        Good("umask 가 022 이상입니다".into())
    } else {
        Unknown("umask 설정을 찾지 못했습니다".into())
    }
}

fn u31(it: &Item) -> V {
    let bad: Vec<String> = it
        .all("home")
        .filter_map(|h| {
            let mut p = h.splitn(4, ' ');
            let (name, mode, owner, path) = (p.next()?, octal(p.next()?)?, p.next()?, p.next()?);
            (owner != name || mode & 0o002 != 0).then(|| format!("{name}: {path} ({mode:o}, {owner})"))
        })
        .collect();
    if bad.is_empty() {
        Good("홈 디렉터리 소유자가 맞고 다른 사용자는 쓸 수 없습니다".into())
    } else {
        Fail(format!("홈 디렉터리의 소유자가 다르거나 누구나 쓸 수 있습니다: {}", few(&bad, 5)))
    }
}

fn u32_(it: &Item) -> V {
    let bad: Vec<&str> = it.all("nohome").collect();
    if bad.is_empty() {
        Good("로그인할 수 있는 계정의 홈 디렉터리가 모두 있습니다".into())
    } else {
        Fail(format!("홈 디렉터리가 없는 계정: {}", few(&bad, 6)))
    }
}

fn u33(it: &Item) -> V {
    let odd: Vec<&str> = it.all("odd").collect();
    let hidden: Vec<&str> = it.all("hidden").collect();
    if !odd.is_empty() {
        Fail(format!("눈에 띄지 않게 지은 이름의 파일이 있습니다: {}", few(&odd, 5)))
    } else if !hidden.is_empty() {
        Manual(format!("임시 디렉터리의 숨김 파일이 정상인지 확인하세요: {}", few(&hidden, 5)))
    } else {
        searched(it, "의심스러운 숨김 파일이 없습니다")
    }
}

fn u35(it: &Item) -> V {
    let mut bad = Vec::new();
    let ftp: Vec<&str> = it.all("ftp").collect();
    if ftp.contains(&"vsftpd") && !it.get("vs_anon").is_some_and(|v| v.eq_ignore_ascii_case("no")) {
        bad.push("vsftpd 익명 접속(anonymous_enable)");
    }
    if it.has("pro_anon") {
        bad.push("ProFTPD <Anonymous>");
    }
    if it.has("nfs_anon") {
        bad.push("NFS 익명 옵션(anonuid/anongid)");
    }
    if it.has("smb_guest") {
        bad.push("Samba 게스트 접속");
    }
    if !bad.is_empty() {
        Fail(format!("익명 접근이 허용되어 있습니다: {}", bad.join(", ")))
    } else if ftp.iter().any(|k| matches!(*k, "pure-ftpd" | "other")) {
        Manual("FTP 서비스의 익명 접속 설정을 확인하세요".into())
    } else {
        Good("공유 서비스의 익명 접근이 허용되어 있지 않습니다".into())
    }
}

fn u37(it: &Item) -> V {
    let mut bad = Vec::new();
    for p in it.all("bin").filter_map(perm) {
        if p.mode & !0o750 != 0 {
            bad.push(format!("{} ({:o}, 750 이하 권고)", p.path, p.mode));
        }
    }
    for p in it.all("conf").filter_map(perm) {
        if p.owner != "root" || p.mode & !0o640 != 0 {
            bad.push(format!("{} ({:o}, {})", p.path, p.mode, p.owner));
        }
    }
    for p in it.all("spool").filter_map(perm) {
        if p.mode & !0o640 != 0 {
            bad.push(format!("{} ({:o})", p.path, p.mode));
        }
    }
    if bad.is_empty() {
        Good("cron·at 명령과 파일의 권한이 기준에 맞습니다".into())
    } else {
        Fail(format!("cron·at 명령을 일반 사용자가 실행할 수 있거나 파일 권한이 넓습니다: {}", few(&bad, 5)))
    }
}

fn u39(it: &Item) -> V {
    if !it.has("nfs") {
        Good("NFS 서버가 켜져 있지 않습니다".into())
    } else if it.num("exports") == Some(0) {
        Fail("공유하는 것이 없는데 NFS 서버가 켜져 있습니다".into())
    } else {
        Manual(format!("NFS 서버가 켜져 있습니다(공유 {}개). 필요한 서비스인지 확인하세요", it.get("exports").unwrap_or("?")))
    }
}

fn u40(it: &Item) -> V {
    let lines: Vec<&str> = it.all("export").collect();
    if !it.has("nfs") && lines.is_empty() {
        return Good("NFS 를 쓰지 않습니다".into());
    }
    let mut bad: Vec<String> = it.all("f").filter_map(perm).filter(|p| p.owner != "root" || p.mode & !0o644 != 0).map(|p| format!("{} 권한 {:o}", p.path, p.mode)).collect();
    for l in &lines {
        let hosts: Vec<&str> = l.split_whitespace().skip(1).collect();
        if hosts.is_empty() || hosts.iter().any(|h| h.starts_with('*') || h.starts_with('(')) {
            bad.push(format!("모두에게 공유: {l}"));
        }
    }
    if bad.is_empty() {
        Good("공유 대상이 정해져 있고 설정 파일 권한이 644 이하입니다".into())
    } else {
        Fail(format!("NFS 접근 통제가 부족합니다: {}", few(&bad, 4)))
    }
}

fn u42(it: &Item) -> V {
    let found: Vec<&str> = it.all("on").collect();
    if found.is_empty() {
        Good("불필요한 RPC 서비스가 켜져 있지 않습니다".into())
    } else if it.has("nfs") && found.iter().all(|f| f.ends_with("rpc.statd") || f.ends_with("rpc.rquotad")) {
        Doubt(format!("NFS 를 쓰면 필요할 수 있습니다. 확인하세요: {}", few(&found, 4)))
    } else {
        Fail(format!("불필요한 RPC 서비스가 켜져 있습니다: {}", few(&found, 4)))
    }
}

fn mta(it: &Item) -> Option<&str> {
    it.get("mta")
}
const NO_MAIL: &str = "메일 서비스를 쓰지 않습니다";

fn u45(it: &Item) -> V {
    match mta(it) {
        None => Good(NO_MAIL.into()),
        Some(m) => Manual(format!("{m} {} 를 씁니다. 최신 패치를 적용하고 있는지 확인하세요(필요 없으면 끄세요)", it.get("version").unwrap_or(""))),
    }
}

fn u46(it: &Item) -> V {
    let other_exec = || it.all("bin").filter_map(perm).find(|p| p.mode & 0o001 != 0);
    match mta(it) {
        None => Good(NO_MAIL.into()),
        Some("postfix") => match other_exec() {
            Some(p) => Fail(format!("일반 사용자가 {} 를 실행할 수 있습니다 ({:o})", p.path, p.mode)),
            None if it.has("bin") => Good("postsuper 를 일반 사용자가 실행할 수 없습니다".into()),
            None => Unknown("postsuper 의 권한을 읽지 못했습니다".into()),
        },
        Some("exim") => match other_exec() {
            Some(p) => Fail(format!("일반 사용자가 {} 를 실행할 수 있습니다 ({:o})", p.path, p.mode)),
            None => Good("exiqgrep 를 일반 사용자가 실행할 수 없습니다".into()),
        },
        Some("sendmail") => {
            let v = it.get("privacy").unwrap_or("");
            if v.contains("restrictqrun") { Good("PrivacyOptions 에 restrictqrun 이 있습니다".into()) } else { Fail("sendmail PrivacyOptions 에 restrictqrun 이 없습니다".into()) }
        }
        Some(_) => Manual("메일 서비스를 일반 사용자가 실행할 수 있는지 확인하세요".into()),
    }
}

fn u47(it: &Item) -> V {
    match mta(it) {
        None => Good(NO_MAIL.into()),
        Some("postfix") => {
            let all = |k: &str| it.get(k).unwrap_or("").trim().to_string();
            let only_local = matches!(all("inet_interfaces").as_str(), "loopback-only" | "127.0.0.1" | "localhost");
            let relay = format!("{} {}", all("smtpd_relay_restrictions"), all("smtpd_recipient_restrictions"));
            let everyone = all("mynetworks").split([' ', ',']).any(|n| matches!(n, "0.0.0.0/0" | "::/0" | "[::]/0"));
            if only_local {
                Good("이 서버 안에서 오는 메일만 받습니다".into())
            } else if relay.trim().is_empty() {
                Unknown("postfix 의 릴레이 설정을 읽지 못했습니다".into())
            } else if everyone {
                Fail("mynetworks 가 모든 주소여서 누구나 메일을 중계할 수 있습니다".into())
            } else if relay.contains("unauth_destination") {
                Good("허가되지 않은 곳으로의 중계를 거절합니다".into())
            } else {
                Fail("릴레이 제한(reject_unauth_destination)이 없습니다".into())
            }
        }
        Some("sendmail") => {
            if it.has("promiscuous") { Fail("promiscuous_relay 가 켜져 있습니다".into()) } else { Good("sendmail 의 기본 릴레이 제한이 적용됩니다".into()) }
        }
        Some(_) => Manual("메일 릴레이 제한 설정을 확인하세요".into()),
    }
}

fn u48(it: &Item) -> V {
    match mta(it) {
        None => Good(NO_MAIL.into()),
        Some("postfix") if yes(it.get("vrfyoff")) => Good("disable_vrfy_command = yes".into()),
        Some("postfix") => Fail("vrfy 명령이 허용되어 있습니다(disable_vrfy_command)".into()),
        Some("sendmail") => {
            let v = it.get("privacy").unwrap_or("");
            if v.contains("goaway") || (v.contains("noexpn") && v.contains("novrfy")) { Good("noexpn·novrfy 가 설정되어 있습니다".into()) } else { Fail("sendmail PrivacyOptions 에 noexpn·novrfy 가 없습니다".into()) }
        }
        Some("exim") if it.has("exim_vrfy") => Fail("vrfy·expn 을 허용하는 설정(accept)이 있습니다".into()),
        Some("exim") => Good("vrfy·expn 을 허용하는 설정이 없습니다".into()),
        Some(_) => Manual("expn·vrfy 명령이 막혀 있는지 확인하세요".into()),
    }
}

const NO_DNS: &str = "DNS 서비스를 쓰지 않습니다";

fn u49(it: &Item) -> V {
    if !it.has("named") {
        Good(NO_DNS.into())
    } else {
        Manual(format!("{} 를 씁니다. 패치를 주기적으로 관리하는지 확인하세요", it.get("version").filter(|v| !v.is_empty()).unwrap_or("named")))
    }
}

fn dns_rule(it: &Item, key: &str, missing: Option<&str>, open: &str, good: &str) -> V {
    if !it.has("named") {
        return Good(NO_DNS.into());
    }
    if !it.has("conf") {
        return Unknown("named 의 설정을 읽지 못했습니다".into());
    }
    let rules: Vec<&str> = it.all(key).collect();
    let any = |r: &&str| r.split(['{', '}', ';', ' ']).any(|t| t == "any");
    if rules.iter().any(any) {
        Fail(open.into())
    } else if let (true, Some(m)) = (rules.is_empty(), missing) {
        Fail(m.into())
    } else {
        Good(good.into())
    }
}

fn u53(it: &Item) -> V {
    let ftp: Vec<&str> = it.all("ftp").collect();
    if ftp.is_empty() {
        return Good("FTP 서비스를 쓰지 않습니다".into());
    }
    if ftp.contains(&"vsftpd") && it.get("vs_banner").unwrap_or("").is_empty() {
        return Fail("vsftpd 의 접속 배너가 기본값이라 프로그램 이름·버전이 보입니다(ftpd_banner)".into());
    }
    if ftp.contains(&"proftpd") {
        let v = it.get("pro_ident").unwrap_or("").to_ascii_lowercase();
        if !(v.starts_with("off") || (v.starts_with("on") && v.contains('"'))) {
            return Fail("ProFTPD 의 접속 배너가 기본값입니다(ServerIdent)".into());
        }
    }
    if ftp.iter().any(|k| matches!(*k, "pure-ftpd" | "other")) {
        Manual("FTP 접속 배너에 서비스 정보가 보이는지 확인하세요".into())
    } else {
        Good("FTP 접속 배너를 따로 정해 두었습니다".into())
    }
}

fn u54(it: &Item) -> V {
    let ftp: Vec<&str> = it.all("ftp").collect();
    if ftp.is_empty() {
        return Good("FTP 서비스를 쓰지 않습니다".into());
    }
    let no = |k: &str| it.get(k).is_some_and(|v| v.eq_ignore_ascii_case("no"));
    let vs_plain = ftp.contains(&"vsftpd") && (!yes(it.get("vs_ssl_enable")) || no("vs_force_local_logins_ssl") || no("vs_force_local_data_ssl"));
    let pro_plain = ftp.contains(&"proftpd") && !it.get("pro_tls").unwrap_or("").to_ascii_lowercase().split_whitespace().any(|w| w == "on");
    if vs_plain || pro_plain {
        Fail("암호화하지 않는 FTP 접속을 받습니다. SFTP 를 쓰고 FTP 를 끄세요".into())
    } else if ftp.iter().any(|k| matches!(*k, "pure-ftpd" | "other")) {
        Fail("FTP 서비스가 켜져 있습니다. 암호화를 강제하는지 확인하고, 필요 없으면 끄세요".into())
    } else {
        Good("FTP 접속에 TLS 를 강제합니다".into())
    }
}

fn u55(it: &Item) -> V {
    let bad: Vec<&str> = it.all("ftpshell").collect();
    if bad.is_empty() {
        Good("FTP 계정이 없거나 로그인할 수 없는 쉘입니다".into())
    } else {
        Fail(format!("FTP 계정에 로그인 쉘이 있습니다: {}", few(&bad, 4)))
    }
}

fn u56(it: &Item) -> V {
    if !it.has("ftp") {
        return Good("FTP 서비스를 쓰지 않습니다".into());
    }
    let wrapper = it.has("wrapper") && !it.get("vs_wrappers").is_some_and(|v| v.eq_ignore_ascii_case("no"));
    if wrapper || it.has("pro_from") {
        Manual("접속 제한 설정이 있습니다. 허용할 주소만 들어올 수 있는지 확인하세요".into())
    } else {
        Fail("FTP 접속을 허용할 IP 를 제한하지 않았습니다(방화벽으로 제한했다면 표시해 두세요)".into())
    }
}

fn u57(it: &Item) -> V {
    let ftp: Vec<&str> = it.all("ftp").collect();
    if ftp.is_empty() {
        return Good("FTP 서비스를 쓰지 않습니다".into());
    }
    let root_in = |part: &str| it.all("rootin").any(|f| f.contains(part));
    let good = || Good("root 의 FTP 접속이 차단되어 있습니다".into());
    let bad = || Fail("root 가 FTP 로 접속할 수 있습니다(ftpusers·user_list 확인)".into());
    if ftp.contains(&"vsftpd") {
        let list = yes(it.get("vs_userlist_enable"));
        let allow_list = it.get("vs_userlist_deny").is_some_and(|v| v.eq_ignore_ascii_case("no"));
        return match (list, allow_list) {
            // the list says who may come in
            (true, true) => if root_in("user_list") { bad() } else { good() },
            (true, false) if root_in("user_list") => good(),
            _ if root_in("ftpusers") => good(),
            _ => bad(),
        };
    }
    if ftp.contains(&"proftpd") {
        return if it.get("pro_RootLogin").is_some_and(|v| v.eq_ignore_ascii_case("on")) { bad() } else { good() };
    }
    if root_in("ftpusers") { good() } else { Manual("FTP 서비스가 root 접속을 막는지 확인하세요".into()) }
}

const NO_SNMP: &str = "SNMP 서비스를 쓰지 않습니다";

/// `length letters digits symbols default source`
fn communities(it: &Item) -> Vec<(usize, bool, bool, bool, bool, String)> {
    it.all("community")
        .filter_map(|c| {
            let p: Vec<&str> = c.split_whitespace().collect();
            if p.len() < 6 {
                return None;
            }
            Some((p[0].parse().ok()?, p[1] == "1", p[2] == "1", p[3] == "1", p[4] == "1", p[5].to_string()))
        })
        .collect()
}

fn snmp(it: &Item, judge: impl FnOnce() -> V) -> V {
    if !it.has("snmp") {
        Good(NO_SNMP.into())
    } else if !it.has("conf") {
        Unknown("snmpd.conf 를 읽지 못했습니다".into())
    } else {
        judge()
    }
}

fn u58(it: &Item) -> V {
    if it.has("snmp") {
        Fail("SNMP 서비스를 쓰고 있습니다. 필요 없으면 끄고, 필요해서 쓰면 '위험 감수'로 표시해 두세요".into())
    } else {
        Good(NO_SNMP.into())
    }
}

fn u59(it: &Item) -> V {
    snmp(it, || {
        if it.has("community") {
            Fail("community 를 쓰는 SNMP v1/v2c 가 설정되어 있습니다".into())
        } else if it.has("v3") {
            Good("SNMP v3 사용자만 있습니다".into())
        } else {
            Unknown("snmpd.conf 에서 사용자를 찾지 못했습니다".into())
        }
    })
}

fn u60(it: &Item) -> V {
    snmp(it, || {
        let weak = communities(it)
            .iter()
            .filter(|(len, a, d, x, def, _)| *def || !((*len >= 10 && *a && *d) || (*len >= 8 && *a && *d && *x)))
            .count();
        if weak > 0 {
            Fail(format!("기본값이거나 짧고 단순한 community 가 {weak}개 있습니다(영문·숫자 10자 이상, 특수문자까지면 8자 이상)"))
        } else {
            Good("community 가 복잡성 기준에 맞거나 v3 만 씁니다".into())
        }
    })
}

fn u61(it: &Item) -> V {
    snmp(it, || {
        let mut addresses = it.all("agentaddress").flat_map(|a| a.split(',')).peekable();
        let local_only = addresses.peek().is_some() && addresses.all(|a| a.contains("127.0.0.1") || a.contains("localhost") || a.contains("[::1]"));
        let open = communities(it).iter().any(|c| matches!(c.5.as_str(), "default" | "0.0.0.0/0" | "::/0"));
        if local_only {
            Good("SNMP 를 이 서버 안에서만 받습니다".into())
        } else if open {
            Fail("community 를 어느 주소에서나 쓸 수 있습니다(허용할 주소를 지정하세요)".into())
        } else {
            Good("community 를 쓸 수 있는 주소가 정해져 있거나 v3 만 씁니다".into())
        }
    })
}

fn u62(it: &Item) -> V {
    let warns = |k: &str| it.all(k).any(|v| v == "1");
    let mut missing = Vec::new();
    if !warns("motd") && !warns("sshbanner") {
        missing.push("서버 접속(/etc/motd 나 SSH Banner)");
    }
    if it.has("telnet") && !warns("issuenet") {
        missing.push("Telnet(/etc/issue.net)");
    }
    if it.has("ftp") && !it.has("ftpwarn") {
        missing.push("FTP");
    }
    if it.has("mta") && !it.has("smtpwarn") {
        missing.push("SMTP");
    }
    if !missing.is_empty() {
        Fail(format!("로그인할 때 보이는 경고 메시지가 없습니다: {}", missing.join(", ")))
    } else if it.has("named") {
        Manual("서버의 경고 메시지는 있습니다. DNS 서비스의 메시지는 직접 확인하세요".into())
    } else {
        Good("로그인할 때 경고 메시지가 보입니다".into())
    }
}

fn u64_(it: &Item) -> V {
    let pending = it.num("pending");
    let security = it.num("security").unwrap_or(0);
    let reboot = if it.has("reboot") { " · 재시작해야 적용되는 것이 있습니다" } else { "" };
    if security > 0 {
        Fail(format!("보안 업데이트 {security}개가 적용되지 않았습니다{reboot}"))
    } else {
        let count = match (it.has("pm"), pending) {
            (true, Some(n)) => format!("저장된 패키지 목록 기준으로 대기 중인 업데이트 {n}개"),
            _ => "대기 중인 업데이트를 확인하지 못했습니다".to_string(),
        };
        Manual(format!("{count}{reboot}. 패치 정책을 세워 주기적으로 적용하는지 확인하세요"))
    }
}

fn u65(it: &Item, env: Option<&str>) -> V {
    if matches!(env, Some("container" | "wsl")) {
        return Na("컨테이너·WSL 의 시각은 호스트가 맞춥니다".into());
    }
    match (it.get("daemon"), it.get("synced")) {
        (_, Some("yes")) => Good("시각이 동기화되어 있습니다".into()),
        (_, Some("no")) => Fail("시각 동기화가 되고 있지 않습니다".into()),
        (Some(d), _) => Manual(format!("{d} 가 실행 중입니다. 동기화 서버와 상태를 확인하세요")),
        (None, _) => Fail("시각을 맞추는 서비스(chrony·ntpd·timesyncd)가 없습니다".into()),
    }
}

fn u66(it: &Item, env: Option<&str>) -> V {
    if it.has("daemon") || it.has("journal") {
        let how = match it.all("rule").count() {
            0 => "저널 등".to_string(),
            n => format!("rsyslog 규칙 {n}줄"),
        };
        Manual(format!("로그를 남기고 있습니다({how}). 남기는 내용이 보안 정책에 맞는지 확인하세요"))
    } else if env == Some("container") {
        Manual("컨테이너의 로그는 호스트에서 모으는지 확인하세요".into())
    } else {
        Fail("로그를 남기는 서비스(rsyslog 등)도, 영구 저널도 없습니다".into())
    }
}

fn u67(it: &Item) -> V {
    let bad: Vec<String> = it.all("f").filter_map(perm).map(|p| format!("{} ({:o}, {})", p.path, p.mode, p.owner)).collect();
    if !bad.is_empty() {
        Fail(format!("root 소유가 아니거나 644 보다 넓은 로그 파일 {}개: {}", it.get("count").unwrap_or("?"), few(&bad, 5)))
    } else if it.has("partial") {
        Unknown("/var/log 의 파일을 찾아보지 못했습니다(find 없음)".into())
    } else if it.has("logdir") {
        Good("/var/log 의 파일이 root 소유이고 644 이하입니다".into())
    } else {
        Na("/var/log 가 없습니다".into())
    }
}

// ---------------------------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------------------------

/// Title, importance and what to do, U-01 first. The number is the position.
const ITEMS: [(&str, char, &str); 67] = [
    ("root 계정 원격 접속 제한", '상', "/etc/ssh/sshd_config 에 PermitRootLogin no. 먼저 다른 관리자 계정으로 접속·sudo 가 되는지 확인하세요"),
    ("비밀번호 관리정책 설정", '상', "pwquality.conf(minlen=8, lcredit·dcredit·ocredit=-1, enforce_for_root), login.defs(PASS_MAX_DAYS 90, PASS_MIN_DAYS 1), pwhistory(remember=4). 기존 계정은 chage -M 90 -m 1"),
    ("계정 잠금 임계값 설정", '상', "pam_faillock 을 켜고 /etc/security/faillock.conf 에 deny=10 이하. PAM 파일을 직접 고칠 때는 root 세션을 하나 열어 두세요"),
    ("비밀번호 파일 보호", '상', "pwconv 로 쉐도우 비밀번호를 쓰세요"),
    ("root 이외의 UID가 '0' 금지", '상', "usermod -u 로 UID 를 바꾸거나 계정을 지우세요"),
    ("사용자 계정 su 기능 제한", '상', "/etc/pam.d/su 에 auth required pam_wheel.so use_uid. 먼저 su 를 쓸 계정을 wheel(sudo) 그룹에 넣으세요"),
    ("불필요한 계정 제거", '하', "안 쓰는 계정은 userdel 또는 usermod -L -s /sbin/nologin"),
    ("관리자 그룹에 최소한의 계정 포함", '중', "gpasswd -d 계정 그룹"),
    ("계정이 존재하지 않는 GID 금지", '하', "쓰는 파일이 없는지 확인한 뒤 groupdel"),
    ("동일한 UID 금지", '중', "usermod -u 로 UID 를 다르게 하세요(파일 소유자도 확인)"),
    ("사용자 shell 점검", '하', "usermod -s /sbin/nologin 계정"),
    ("세션 종료 시간 설정", '하', "/etc/profile.d/tmout.sh 에 TMOUT=600; export TMOUT"),
    ("안전한 비밀번호 암호화 알고리즘 사용", '중', "login.defs 의 ENCRYPT_METHOD SHA512(또는 YESCRYPT) 뒤 해당 계정의 비밀번호를 다시 설정"),
    ("root 홈, 패스 디렉터리 권한 및 패스 설정", '상', "PATH 의 '.' 과 빈 항목을 지우거나 맨 뒤로 옮기세요"),
    ("파일 및 디렉터리 소유자 설정", '상', "필요 없으면 지우고, 필요하면 chown 으로 주인을 정하세요"),
    ("/etc/passwd 파일 소유자 및 권한 설정", '상', "chown root /etc/passwd; chmod 644 /etc/passwd"),
    ("시스템 시작 스크립트 권한 설정", '상', "chown root <파일>; chmod o-w <파일>"),
    ("/etc/shadow 파일 소유자 및 권한 설정", '상', "chown root /etc/shadow; chmod 400 /etc/shadow. Debian·Ubuntu 기본값(640 root:shadow)을 바꾸면 일반 사용자의 비밀번호 확인이 실패할 수 있으니 먼저 시험하세요"),
    ("/etc/hosts 파일 소유자 및 권한 설정", '상', "chown root /etc/hosts; chmod 644 /etc/hosts"),
    ("/etc/(x)inetd.conf 파일 소유자 및 권한 설정", '상', "chown root <파일>; chmod 600 <파일>"),
    ("/etc/(r)syslog.conf 파일 소유자 및 권한 설정", '상', "chown root /etc/rsyslog.conf; chmod 640 /etc/rsyslog.conf"),
    ("/etc/services 파일 소유자 및 권한 설정", '상', "chown root /etc/services; chmod 644 /etc/services"),
    ("SUID, SGID, Sticky bit 설정 파일 점검", '상', "필요 없는 파일은 chmod -s. 서비스가 쓰는지 먼저 확인하세요"),
    ("사용자, 시스템 환경변수 파일 소유자 및 권한 설정", '상', "chown <계정> <파일>; chmod go-w <파일>"),
    ("world writable 파일 점검", '상', "chmod o-w <파일>, 필요 없는 파일은 삭제"),
    ("/dev에 존재하지 않는 device 파일 점검", '상', "장치가 아닌 파일을 확인하고 지우세요"),
    ("$HOME/.rhosts, hosts.equiv 사용 금지", '상', "r 계열 서비스를 끄고 파일을 지우세요. 꼭 쓰면 chmod 600, '+' 제거"),
    ("접속 IP 및 포트 제한", '상', "방화벽을 기본 차단으로 두고 SSH 는 정해 둔 주소에서만 허용"),
    ("hosts.lpd 파일 소유자 및 권한 설정", '하', "/etc/hosts.lpd 를 지우거나 chown root; chmod 600"),
    ("UMASK 설정 관리", '중', "/etc/profile 과 /etc/login.defs 에 umask 022 이상"),
    ("홈디렉토리 소유자 및 권한 설정", '중', "chown <계정> <홈>; chmod o-w <홈>"),
    ("홈 디렉토리로 지정한 디렉토리의 존재 관리", '중', "홈 디렉터리를 만들거나 계정을 지우세요"),
    ("숨겨진 파일 및 디렉토리 검색 및 제거", '하', "의심스러운 숨김 파일을 확인하고 지우세요"),
    ("Finger 서비스 비활성화", '상', "systemctl disable --now finger 또는 inetd 설정에서 주석 처리"),
    ("공유 서비스에 대한 익명 접근 제한 설정", '상', "anonymous_enable=NO, guest ok = no, exports 의 anon 옵션 제거"),
    ("r 계열 서비스 비활성화", '상', "rsh·rlogin·rexec 를 중지·비활성화"),
    ("crontab 설정파일 권한 설정 미흡", '상', "chmod 750 /usr/bin/crontab /usr/bin/at, cron·at 파일은 chown root; chmod 640. 일반 사용자가 crontab 을 쓰는 서버라면 영향이 있습니다"),
    ("DoS 공격에 취약한 서비스 비활성화", '상', "echo·discard·daytime·chargen 비활성화"),
    ("불필요한 NFS 서비스 비활성화", '상', "systemctl disable --now nfs-server"),
    ("NFS 접근 통제", '상', "/etc/exports 에 허용할 호스트를 적고 chmod 644"),
    ("불필요한 automountd 제거", '상', "systemctl disable --now autofs"),
    ("불필요한 RPC 서비스 비활성화", '상', "해당 RPC 서비스를 중지·비활성화(NFS 를 쓰는지 확인)"),
    ("NIS, NIS+ 점검", '상', "NIS 서비스를 중지·비활성화"),
    ("tftp, talk 서비스 비활성화", '상', "tftp·talk·ntalk 비활성화"),
    ("메일 서비스 버전 점검", '상', "필요 없으면 끄고, 쓰면 패치를 주기적으로 적용"),
    ("일반 사용자의 메일 서비스 실행 방지", '상', "postfix: chmod o-x /usr/sbin/postsuper, sendmail: PrivacyOptions 에 restrictqrun"),
    ("스팸 메일 릴레이 제한", '상', "postfix: smtpd_relay_restrictions 에 reject_unauth_destination"),
    ("expn, vrfy 명령어 제한", '중', "postfix: disable_vrfy_command=yes, sendmail: PrivacyOptions 에 goaway"),
    ("DNS 보안 버전 패치", '상', "필요 없으면 끄고, 쓰면 패치를 주기적으로 적용"),
    ("DNS Zone Transfer 설정", '상', "named 설정에 allow-transfer { 허용할 IP; }; 또는 { none; };"),
    ("DNS 서비스의 취약한 동적 업데이트 설정 금지", '중', "allow-update { none; }; (필요하면 허용할 IP 만)"),
    ("Telnet 서비스 비활성화", '중', "Telnet 을 끄고 SSH 를 쓰세요"),
    ("FTP 서비스 정보 노출 제한", '하', "vsftpd: ftpd_banner, ProFTPD: ServerIdent off"),
    ("암호화되지 않는 FTP 서비스 비활성화", '중', "FTP 를 끄고 SFTP 를 쓰세요"),
    ("FTP 계정 shell 제한", '중', "usermod -s /sbin/nologin ftp"),
    ("FTP 서비스 접근 제어 설정", '하', "허용할 IP 만 접속하도록 방화벽·hosts.allow 설정"),
    ("Ftpusers 파일 설정", '중', "ftpusers(user_list)에 root 를 넣으세요"),
    ("불필요한 SNMP 서비스 구동 점검", '중', "systemctl disable --now snmpd"),
    ("안전한 SNMP 버전 사용", '상', "v1/v2c 설정(community)을 지우고 v3 사용자를 만드세요"),
    ("SNMP Community String 복잡성 설정", '중', "public/private 를 쓰지 말고 영문·숫자 10자 이상"),
    ("SNMP Access Control 설정", '상', "community 뒤에 허용할 주소를 적으세요"),
    ("로그인 시 경고 메시지 설정", '하', "/etc/motd(또는 SSH Banner)에 '허가된 사용자만 접속할 수 있습니다' 같은 경고문"),
    ("sudo 명령어 접근 관리", '중', "chown root /etc/sudoers; chmod 640 /etc/sudoers (440 도 됩니다)"),
    ("주기적 보안 패치 및 벤더 권고사항 적용", '상', "패치 정책을 정하고 보안 업데이트를 주기적으로 적용"),
    ("NTP 및 시각 동기화 설정", '중', "chrony 또는 systemd-timesyncd 를 켜고 동기화 서버 지정"),
    ("정책에 따른 시스템 로깅 설정", '중', "rsyslog 를 켜고 보안 정책에 맞는 로그 규칙 설정"),
    ("로그 디렉터리 소유자 및 권한 설정", '중', "chown root <로그>; chmod 644 <로그>. 배포판 기본값(syslog 소유, wtmp 664 등)이 걸릴 수 있습니다"),
];

/// Items whose "nothing wrong" means little without administrator rights.
const NEEDS_ROOT: [u8; 17] = [2, 13, 14, 15, 23, 24, 25, 27, 31, 33, 37, 50, 51, 59, 60, 61, 67];

fn verdict(n: u8, it: &Item, f: &Facts, fw: Option<&FirewallStatus>) -> V {
    let env = f.env.as_deref();
    match n {
        1 => u01(it),
        2 => u02(it),
        3 => u03(it),
        4 => u04(it),
        5 => u05(it),
        6 => u06(it),
        7 => u07(it),
        8 => u08(it),
        9 => u09(it),
        10 => u10(it),
        11 => u11(it),
        12 => u12(it),
        13 => u13(it),
        14 => u14(it),
        15 => u15(it),
        16 | 19 => file_rule(it, &["root"], 0o644, Unknown("파일을 읽지 못했습니다".into())),
        17 => u17(it),
        18 => file_rule(it, &["root"], 0o400, Unknown("파일을 읽지 못했습니다".into())),
        20 => file_rule(it, &["root"], 0o600, Good("inetd·xinetd 설정 파일이 없습니다".into())),
        21 => file_rule(it, &["root", "bin", "sys"], 0o640, Na("syslog 설정 파일이 없습니다".into())),
        22 => file_rule(it, &["root", "bin", "sys"], 0o644, Na("/etc/services 가 없습니다".into())),
        23 => u23(it),
        24 => u24(it),
        25 => u25(it),
        26 => u26(it),
        27 => u27(it),
        28 => u28(it, fw),
        29 => file_rule(it, &["root"], 0o600, Good("/etc/hosts.lpd 가 없습니다".into())),
        30 => u30(it),
        31 => u31(it),
        32 => u32_(it),
        33 => u33(it),
        34 => off(it, "Finger"),
        35 => u35(it),
        36 => off(it, "r 계열"),
        37 => u37(it),
        38 => {
            let also: Vec<&str> = it.all("also").collect();
            match off(it, "echo·discard·daytime·chargen") {
                Good(g) if !also.is_empty() => Good(format!("{g} (NTP·DNS·SNMP 포트 {} 는 필요한 경우만 여세요)", also.join(", "))),
                v => v,
            }
        }
        39 => u39(it),
        40 => u40(it),
        41 => off(it, "automountd"),
        42 => u42(it),
        43 => off(it, "NIS"),
        44 => off(it, "tftp·talk"),
        45 => u45(it),
        46 => u46(it),
        47 => u47(it),
        48 => u48(it),
        49 => u49(it),
        50 => dns_rule(it, "transfer", Some("allow-transfer 설정이 없습니다(대부분의 버전은 기본이 모두 허용)"), "누구에게나 Zone Transfer 를 허용합니다", "Zone Transfer 를 정해 둔 곳에만 허용합니다"),
        51 => dns_rule(it, "update", None, "누구나 DNS 동적 업데이트를 할 수 있습니다", "동적 업데이트를 모두에게 열지 않았습니다"),
        52 => off(it, "Telnet"),
        53 => u53(it),
        54 => u54(it),
        55 => u55(it),
        56 => u56(it),
        57 => u57(it),
        58 => u58(it),
        59 => u59(it),
        60 => u60(it),
        61 => u61(it),
        62 => u62(it),
        63 => file_rule(it, &["root"], 0o640, Na("sudo 가 없습니다".into())),
        64 => u64_(it),
        65 => u65(it, env),
        66 => u66(it, env),
        67 => u67(it),
        _ => Unknown("알 수 없는 항목".into()),
    }
}

fn check(n: u8, f: &Facts, fw: Option<&FirewallStatus>) -> Check {
    let (title, weight, fix) = ITEMS[usize::from(n) - 1];
    let empty = Item::default();
    let it = f.items.get(&n).unwrap_or(&empty);
    let mut v = if it.done { verdict(n, it, f, fw) } else { Unknown("이 항목을 끝까지 읽지 못했습니다".into()) };
    if !f.root && NEEDS_ROOT.contains(&n) && matches!(v, Good(_)) {
        v = Unknown("관리자 권한이 없어 전부 확인하지 못했습니다".into());
    }
    let (grade, detail) = match v {
        Good(d) => (Grade::Good, d),
        Fail(d) => (if weight == '상' { Grade::Bad } else { Grade::Warn }, d),
        Doubt(d) => (Grade::Warn, d),
        Manual(d) => (Grade::Info, format!("직접 확인: {d}")),
        Na(d) => (Grade::Info, format!("해당 없음: {d}")),
        Unknown(d) => (Grade::Unknown, d),
    };
    Check {
        grade,
        title: format!("U-{n:02} {title}"),
        detail,
        fix: (grade != Grade::Good).then(|| fix.to_string()),
        page: (n == 28 && matches!(grade, Grade::Bad | Grade::Warn)).then(|| "firewall".to_string()),
        tool: None,
        remedies: Vec::new(),
        evidence: Some(Evidence {
            command: if it.command.is_empty() { "(읽지 못함)".into() } else { it.command.clone() },
            lines: it.lines.clone(),
            note: Some(format!("중요도 {weight} (KISA 2026 상세가이드)")),
            files: Vec::new(),
        }),
    }
}

/// The items shown in the short list at the top.
const BASICS: [(u8, &str); 8] = [(1, "root 원격 접속"), (2, "비밀번호 정책"), (3, "계정 잠금"), (28, "접속 제한"), (18, "shadow 권한"), (64, "보안 패치"), (65, "시각 동기화"), (66, "로그")];

fn report(f: &Facts, fw: Option<&FirewallStatus>, admin: Admin, privileged: bool, mut notes: Vec<String>) -> SecurityReport {
    let groups: [(&str, &str, std::ops::RangeInclusive<u8>); 5] = [
        ("kisa_account", "계정 관리", 1..=13),
        ("kisa_file", "파일 및 디렉터리 관리", 14..=33),
        ("kisa_service", "서비스 관리", 34..=63),
        ("kisa_patch", "패치 관리", 64..=64),
        ("kisa_log", "로그 관리", 65..=67),
    ];
    let sections: Vec<Section> = groups.into_iter().map(|(id, title, range)| Section { id: id.into(), title: title.into(), checks: range.map(|n| check(n, f, fw)).collect() }).collect();
    let baseline = BASICS
        .iter()
        .filter_map(|(n, label)| {
            let code = format!("U-{n:02}");
            let (section, c) = sections.iter().flat_map(|s| s.checks.iter().map(move |c| (s, c))).find(|(_, c)| c.title.starts_with(&code))?;
            let state = match c.grade {
                Grade::Good => "ok",
                Grade::Bad | Grade::Warn => "bad",
                Grade::Info if c.detail.starts_with("해당 없음") => "na",
                Grade::Info | Grade::Unknown => "unknown",
            };
            Some(Baseline { label: (*label).into(), state: state.into(), note: c.detail.clone(), section: section.id.clone(), find: code })
        })
        .collect();
    let count = |g: Grade| sections.iter().flat_map(|s| &s.checks).filter(|c| c.grade == g).count() as u32;
    let (good, info, warn, bad, unknown) = (count(Grade::Good), count(Grade::Info), count(Grade::Warn), count(Grade::Bad), count(Grade::Unknown));
    // the share of the judged items that pass; what only a person can decide, or could not be read, is not judged
    let score = (good * 100).checked_div(good + warn + bad).unwrap_or(0) as u8;
    if matches!(f.env.as_deref(), Some("container" | "wsl")) {
        notes.push("컨테이너·WSL 에서는 서비스·시각 등 일부 항목이 호스트의 설정을 따릅니다.".into());
    }
    if !f.finished {
        notes.push("점검이 끝까지 돌지 못했습니다. 읽지 못한 항목은 '확인 못 함'입니다.".into());
    }
    SecurityReport {
        admin,
        privileged,
        os: f.os.clone(),
        kernel: f.kernel.clone(),
        score,
        ratio: true,
        standard: Some(KISA_STANDARD.into()),
        good,
        info,
        warn,
        bad,
        unknown,
        sections,
        baseline,
        accounts: Vec::new(),
        notes,
    }
}

/// The KISA 점검 of one server. Read only. `sudo_password` (or a root login) lets the script see everything.
pub async fn kisa_report(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<SecurityReport> {
    let want_root = server.user == "root" || sudo_password.is_some_and(|p| !p.is_empty());
    let pw = if want_root { sudo_password } else { None };
    let facts_job = async {
        let h = connect(server, key, via, timeouts.connect, false).await?;
        // several searches over the whole disk
        let long = Duration::from_secs(480).max(timeouts.command);
        let result: Result<(String, bool, Admin)> = async {
            let passwordless = !want_root && run(&h, "sudo -n true >/dev/null 2>&1 && echo ESS_SUDO_NOPASSWD", &[], timeouts.command).await.is_ok_and(|o| has(&o.stdout, "ESS_SUDO_NOPASSWD"));
            if want_root || passwordless {
                match run_root(&h, KISA_SCRIPT, pw, long).await? {
                    RootRun::Output(out) => return Ok((out, true, if server.user == "root" { Admin::Root } else { Admin::Sudo })),
                    RootRun::NoAdmin(a) => {
                        let o = run(&h, "sh -s", lf(KISA_SCRIPT).as_bytes(), long).await?;
                        return Ok((o.stdout, false, a));
                    }
                }
            }
            let o = run(&h, "sh -s", lf(KISA_SCRIPT).as_bytes(), long).await?;
            Ok((o.stdout, false, Admin::NeedPassword))
        }
        .await;
        let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        result
    };
    let (facts_res, fw_res) = tokio::join!(facts_job, firewall_status(server, key, via, pw, timeouts));
    let (out, privileged, admin) = facts_res?;
    let mut notes = Vec::new();
    if !privileged {
        notes.push(match &admin {
            Admin::NeedPassword => "관리자 권한 없이 읽을 수 있는 것만 점검했습니다. 계정 관리에서 접속 계정의 비밀번호를 보관해 두면 전체를 점검합니다.".to_string(),
            a => format!("{} 관리자 권한 없이 읽을 수 있는 것만 점검했습니다.", admin_text(a)),
        });
    }
    let fw = match fw_res {
        Ok(f) => Some(f),
        Err(e) => {
            notes.push(format!("방화벽을 읽지 못했습니다: {e}"));
            None
        }
    };
    let facts = parse(&out);
    if facts.items.is_empty() {
        return Err(ess_core::Error::Remote("서버에서 점검 내용을 읽지 못했습니다(sh 로 점검 스크립트를 실행하지 못했습니다).".into()));
    }
    Ok(report(&facts, fw.as_ref(), admin, privileged, notes))
}

/// Judge the output of [`KISA_SCRIPT`] without a firewall reading (for tests that run the script themselves).
pub fn judge_kisa(out: &str) -> SecurityReport {
    let f = parse(out);
    let admin = if f.root { Admin::Root } else { Admin::NeedPassword };
    report(&f, None, admin, f.root, Vec::new())
}

#[cfg(test)]
#[path = "kisa_tests.rs"]
mod tests;
