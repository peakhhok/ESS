//! The 보안 리포트 of a Windows server: the 64 items of the KISA 2026 guide for Windows servers (W-01 ~ W-64),
//! judged from the facts `ess-core/src/winaudit.ps1` collects over WinRM. The result has the shape of the Linux
//! report, so the screen, the saved reports, the export and the user's marks are the same ones.
//!
//! What a program cannot decide (is this account needed? is there a patch procedure?) is listed as "직접 확인"
//! with what was found, and does not count towards the score. What could not be read is "확인 못 함", never "양호".

use crate::audit::{Baseline, Check, Evidence, Grade, Section, SecurityReport};
use crate::sshd::Admin;
use serde_json::Value;

/// Read the facts over WinRM and judge them.
pub fn windows_security_report(host: &str, user: &str, password: &str) -> Result<SecurityReport, ess_core::winrm::WinError> {
    let facts = ess_core::winrm::run(host, user, password, ess_core::winrm::Query::Audit)?;
    Ok(judge(&facts))
}

enum Verdict {
    Good(String),
    /// Vulnerable: the grade follows the item's importance in the guide.
    Fail(String),
    /// Vulnerable by the letter of the guide, but it may well be fine: a warning whatever its importance.
    Doubt(String),
    /// Only a person can decide; here is what was found.
    Manual(String),
    /// Does not apply to this server.
    Na(String),
    Unknown,
}
use Verdict::{Doubt, Fail, Good, Manual, Na, Unknown};

/// Code, name, importance in the guide (상·중·하), how to fix it, and what was found.
type Row = (&'static str, &'static str, char, &'static str, Item);
/// A name and the test its value has to pass.
type Rule = (&'static str, fn(i64) -> bool);

struct Item {
    verdict: Verdict,
    command: &'static str,
    lines: Vec<String>,
}

fn item(verdict: Verdict, command: &'static str, lines: Vec<String>) -> Item {
    Item { verdict, command, lines }
}

/// `good` when true, `fail` when false, unknown when it could not be read.
fn yes_no(v: Option<bool>, good: &str, fail: &str) -> Verdict {
    match v {
        Some(true) => Good(good.into()),
        Some(false) => Fail(fail.into()),
        None => Unknown,
    }
}

fn num(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

/// A few lines at most; the rest is only counted.
fn some(mut lines: Vec<String>, max: usize) -> Vec<String> {
    let total = lines.len();
    if total > max {
        lines.truncate(max);
        lines.push(format!("… 외 {}개", total - max));
    }
    lines
}

struct Facts<'a>(&'a Value);

impl<'a> Facts<'a> {
    fn list(&self, key: &str) -> Option<&'a Vec<Value>> {
        self.0[key].as_array()
    }

    /// A value of the local security policy (`secedit`). `None`: the policy was not read, or has no such line.
    fn pol(&self, key: &str) -> Option<i64> {
        num(&self.0["pol"][key])
    }

    fn pol_line(&self, key: &str) -> String {
        match self.pol(key) {
            Some(v) => format!("{key} = {v}"),
            None => format!("{key}: 정책에 없음"),
        }
    }

    /// A registry value: `None` when the registry was not read, `Some(None)` when the value is not set.
    fn reg(&self, name: &str) -> Option<Option<i64>> {
        self.0["reg"].as_object().map(|r| r.get(name).and_then(num))
    }

    fn reg_line(&self, name: &str) -> String {
        match self.reg(name) {
            Some(Some(v)) => format!("{name} = {v}"),
            Some(None) => format!("{name}: 설정 없음(Windows 기본값)"),
            None => format!("{name}: 읽지 못함"),
        }
    }

    /// Is the value acceptable? `unset` says what Windows does when it is not there.
    fn reg_ok(&self, name: &str, unset: bool, ok: impl Fn(i64) -> bool) -> Option<bool> {
        self.reg(name).map(|v| v.map_or(unset, ok))
    }

    fn reg_item(&self, name: &str, unset: bool, ok: impl Fn(i64) -> bool, good: &str, fail: &str, command: &'static str) -> Item {
        item(yes_no(self.reg_ok(name, unset, ok), good, fail), command, vec![self.reg_line(name)])
    }

    /// Is the service running? `None` when the services were not read.
    fn running(&self, name: &str) -> Option<bool> {
        self.0["services"].as_object().map(|s| s.get(name).is_some_and(|v| v["running"] == true))
    }

    fn any_running(&self, names: &[&str]) -> Option<bool> {
        self.0["services"].as_object().map(|_| names.iter().any(|n| self.running(n) == Some(true)))
    }

    fn service_lines(&self, names: &[&str]) -> Vec<String> {
        names
            .iter()
            .map(|n| match self.0["services"].get(n) {
                Some(s) => format!("{n}: {} (시작 {})", if s["running"] == true { "실행 중" } else { "중지" }, text(s, "start")),
                None => format!("{n}: 설치되어 있지 않음"),
            })
            .collect()
    }

    /// Sites of the running FTP service: `Ok(None)` when FTP is not running.
    fn ftp(&self) -> Result<Option<&'a Vec<Value>>, ()> {
        match self.any_running(&["FTPSVC", "MSFTPSVC"]) {
            None => Err(()),
            Some(false) => Ok(None),
            Some(true) => self.list("ftp").filter(|l| !l.is_empty()).map(Some).ok_or(()),
        }
    }

    /// One FTP question asked of every site: `bad` = the answer that makes it vulnerable.
    fn ftp_item(&self, key: &str, bad: bool, good: &str, fail: &str) -> Item {
        let command = "Get-ChildItem IIS:\\Sites";
        match self.ftp() {
            Err(()) => item(Unknown, command, self.service_lines(&["FTPSVC"])),
            Ok(None) => item(Good("FTP 서비스를 쓰지 않습니다".into()), command, self.service_lines(&["FTPSVC"])),
            Ok(Some(sites)) => {
                let lines = sites.iter().map(|s| format!("{}: {key} = {}", text(s, "name"), s[key])).collect();
                let found: Vec<&str> = sites.iter().filter(|s| s[key].as_bool() == Some(bad)).map(|s| text(s, "name")).collect();
                let verdict = if !found.is_empty() {
                    Fail(format!("{fail}: {}", found.join(", ")))
                } else if sites.iter().any(|s| s[key].as_bool().is_none()) {
                    Unknown
                } else {
                    Good(good.into())
                };
                item(verdict, command, some(lines, 10))
            }
        }
    }
}

fn accounts(f: &Facts) -> Vec<Row> {
    let mut out = Vec::new();
    let users = f.list("users").filter(|u| !u.is_empty());
    let by_rid = |rid: &str| users.and_then(|u| u.iter().find(|a| text(a, "sid").ends_with(rid)));
    let user_line = |a: &Value| format!("{}{}{}", text(a, "name"), if a["disabled"] == true { " (사용 안 함)" } else { "" }, a["last_login"].as_str().map(|d| format!(" · 마지막 로그인 {d}")).unwrap_or_default());

    let w01 = match by_rid("-500") {
        None => item(Unknown, "Get-LocalUser", Vec::new()),
        Some(a) => {
            let v = if a["disabled"] == true {
                Good("기본 관리자 계정이 '사용 안 함' 입니다".into())
            } else if !text(a, "name").eq_ignore_ascii_case("Administrator") {
                Good(format!("기본 관리자 계정의 이름이 '{}' (으)로 바뀌어 있습니다", text(a, "name")))
            } else {
                Doubt("이름이 Administrator 그대로입니다. 가이드는 이름을 바꾸거나 강한 비밀번호를 쓰면 양호로 봅니다. 비밀번호의 강도는 읽을 수 없으니, 강한 비밀번호를 쓰고 있다면 표시를 눌러 '오탐' 으로 두세요.".into())
            };
            item(v, "Get-LocalUser | Where-Object SID -like '*-500'", vec![user_line(a)])
        }
    };
    out.push(("W-01", "Administrator 계정 이름 변경 등 보안성 강화", '상', "secpol.msc → 보안 옵션 → '계정: Administrator 계정 이름 바꾸기'. 이름을 바꾸면 ESS 에 저장한 계정 이름도 함께 바꿔 주세요.", w01));

    let w02 = match (users, by_rid("-501")) {
        (None, _) => item(Unknown, "Get-LocalUser", Vec::new()),
        (Some(_), None) => item(Good("Guest 계정이 없습니다".into()), "Get-LocalUser", Vec::new()),
        (Some(_), Some(a)) => item(yes_no(a["disabled"].as_bool(), "Guest 계정이 비활성화되어 있습니다", "Guest 계정이 켜져 있습니다"), "Get-LocalUser | Where-Object SID -like '*-501'", vec![user_line(a)]),
    };
    out.push(("W-02", "Guest 계정 비활성화", '상', "secpol.msc → 보안 옵션 → '계정: Guest 계정 상태' 를 사용 안 함", w02));

    let w03 = match users {
        None => item(Unknown, "Get-LocalUser", Vec::new()),
        Some(u) => {
            let on: Vec<&Value> = u.iter().filter(|a| a["disabled"] != true).collect();
            let v = if on.len() <= 1 { Good("켜져 있는 로컬 계정이 하나 이하입니다".into()) } else { Manual(format!("켜져 있는 계정 {}개 중에 안 쓰는 것이나 모르는 것이 없는지 확인하세요", on.len())) };
            item(v, "Get-LocalUser | Where-Object Enabled", some(on.iter().map(|a| user_line(a)).collect(), 14))
        }
    };
    out.push(("W-03", "불필요한 계정 제거", '상', "컴퓨터 관리 → 로컬 사용자 및 그룹에서 계정을 사용 안 함으로 하거나 지웁니다", w03));

    let lockout = f.pol("LockoutBadCount");
    out.push(("W-04", "계정 잠금 임계값 설정", '상', "secpol.msc → 계정 정책 → 계정 잠금 정책 → 임계값 5 이하",
        item(match lockout {
            None => Unknown,
            Some(0) => Fail("계정 잠금이 꺼져 있습니다(비밀번호를 무한히 시도할 수 있습니다)".into()),
            Some(n) if n <= 5 => Good(format!("{n}번 틀리면 잠깁니다")),
            Some(n) => Fail(format!("{n}번까지 틀릴 수 있습니다(5 이하 권고)")),
        }, "net accounts", vec![f.pol_line("LockoutBadCount")])));

    out.push(("W-05", "해독 가능한 암호화를 사용하여 암호 저장 해제", '상', "secpol.msc → 계정 정책 → 암호 정책에서 '사용 안 함'",
        item(yes_no(f.pol("ClearTextPassword").map(|v| v == 0), "사용 안 함입니다", "암호를 되돌릴 수 있는 형태로 저장합니다"), "secedit /export /cfg sec.inf", vec![f.pol_line("ClearTextPassword")])));

    let w06 = match f.list("admins") {
        None => item(Unknown, "Get-LocalGroupMember -SID S-1-5-32-544", Vec::new()),
        Some(m) => {
            let names: Vec<String> = m.iter().filter_map(|v| v.as_str()).map(String::from).collect();
            let v = if names.len() <= 1 { Good("관리자 그룹 구성원이 하나 이하입니다".into()) } else { Manual(format!("관리자 그룹에 {}개가 있습니다. 모두 관리자 권한이 필요한지 확인하세요: {}", names.len(), names.join(", "))) };
            item(v, "Get-LocalGroupMember -SID S-1-5-32-544", some(names, 14))
        }
    };
    out.push(("W-06", "관리자 그룹에 최소한의 사용자 포함", '상', "컴퓨터 관리 → 그룹 → Administrators 에서 필요 없는 계정을 뺍니다", w06));

    out.push(("W-07", "Everyone 사용 권한을 익명 사용자에게 적용", '중', "secpol.msc → 보안 옵션에서 '사용 안 함'",
        f.reg_item("EveryoneIncludesAnonymous", true, |v| v == 0, "사용 안 함입니다", "익명 사용자도 Everyone 권한을 받습니다", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v EveryoneIncludesAnonymous")));

    let w08 = match (lockout, f.pol("LockoutDuration"), f.pol("ResetLockoutCount")) {
        (None, _, _) => Unknown,
        (Some(0), _, _) => Fail("계정 잠금이 꺼져 있어 잠금 기간도 없습니다".into()),
        (Some(_), Some(d), Some(r)) if (d == -1 || d >= 60) && r >= 60 => Good("잠금 기간과 초기화 시간이 60분 이상입니다".into()),
        (Some(_), Some(d), Some(r)) => Fail(format!("잠금 기간 {d}분, 초기화 {r}분입니다(둘 다 60분 이상 권고)")),
        _ => Unknown,
    };
    out.push(("W-08", "계정 잠금 기간 설정", '중', "secpol.msc → 계정 잠금 정책 → 잠금 기간과 '원래대로 설정' 을 60분 이상",
        item(w08, "net accounts", vec![f.pol_line("LockoutDuration"), f.pol_line("ResetLockoutCount")])));

    let rules: [(&str, Rule); 5] = [
        ("복잡성 사용", ("PasswordComplexity", |v| v == 1)),
        ("최소 길이 8 이상", ("MinimumPasswordLength", |v| v >= 8)),
        ("최대 사용 기간 90일 이하", ("MaximumPasswordAge", |v| (1..=90).contains(&v))),
        ("최소 사용 기간 1일 이상", ("MinimumPasswordAge", |v| v >= 1)),
        ("이전 암호 4개 이상 기억", ("PasswordHistorySize", |v| v >= 4)),
    ];
    let w09 = if rules.iter().any(|(_, (k, _))| f.pol(k).is_none()) {
        Unknown
    } else {
        let unmet: Vec<&str> = rules.iter().filter(|(_, (k, ok))| !f.pol(k).is_some_and(ok)).map(|(l, _)| *l).collect();
        if unmet.is_empty() { Good("암호 정책이 모두 적용되어 있습니다".into()) } else { Fail(format!("지키지 않는 기준: {}", unmet.join(", "))) }
    };
    out.push(("W-09", "비밀번호 관리 정책 설정", '상', "secpol.msc → 계정 정책 → 암호 정책", item(w09, "net accounts", rules.iter().map(|(_, (k, _))| f.pol_line(k)).collect())));

    out.push(("W-10", "마지막 사용자 이름 표시 안 함", '중', "secpol.msc → 보안 옵션 → '대화형 로그온: 마지막 사용자 이름 표시 안 함' 사용",
        f.reg_item("DontDisplayLastUserName", false, |v| v == 1, "로그인 화면에 마지막 사용자를 보이지 않습니다", "로그인 화면에 마지막 사용자 이름이 보입니다", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v DontDisplayLastUserName")));

    // who holds a right, and which of them are not in the allowed list
    let right = |key: &str, allowed: &[&str]| -> (Option<Vec<String>>, Vec<String>) {
        match f.0["rights"][key].as_array() {
            None => (None, Vec::new()),
            Some(l) => (
                Some(l.iter().filter(|e| !allowed.contains(&text(e, "sid")) && !text(e, "name").to_ascii_uppercase().contains("IUSR")).map(|e| text(e, "name").to_string()).collect()),
                l.iter().map(|e| text(e, "name").to_string()).collect(),
            ),
        }
    };
    let (extra, all) = right("SeInteractiveLogonRight", &["S-1-5-32-544", "S-1-5-17"]);
    out.push(("W-11", "로컬 로그온 허용", '중', "secpol.msc → 사용자 권한 할당 → '로컬 로그온 허용' 에 Administrators 만 남깁니다",
        item(match extra {
            None => Unknown,
            Some(x) if x.is_empty() => Good("Administrators(와 IUSR)만 로컬 로그온할 수 있습니다".into()),
            Some(x) => Fail(format!("Administrators 말고도 로컬 로그온할 수 있습니다: {}", x.join(", "))),
        }, "secedit /export /areas USER_RIGHTS", some(all, 14))));

    out.push(("W-12", "익명 SID/이름 변환 허용 해제", '중', "secpol.msc → 보안 옵션 → '네트워크 액세스: 익명 SID/이름 변환 허용' 사용 안 함",
        item(yes_no(f.pol("LSAAnonymousNameLookup").map(|v| v == 0), "사용 안 함입니다", "익명 사용자가 SID 로 계정 이름을 알아낼 수 있습니다"), "secedit /export /cfg sec.inf", vec![f.pol_line("LSAAnonymousNameLookup")])));

    out.push(("W-13", "콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한", '중', "secpol.msc → 보안 옵션에서 '사용'",
        f.reg_item("LimitBlankPasswordUse", true, |v| v == 1, "빈 암호 계정은 원격으로 로그인할 수 없습니다", "빈 암호 계정도 원격으로 로그인할 수 있습니다", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LimitBlankPasswordUse")));

    let rdp_off = f.0["rdp"].as_object().map(|r| r.get("deny").and_then(num) == Some(1));
    let w14 = match (rdp_off, f.list("rdp_users")) {
        (Some(true), _) => item(Good("원격 데스크톱을 쓰지 않습니다".into()), "qwinsta", vec!["fDenyTSConnections = 1".into()]),
        (Some(false), Some(m)) => {
            let names: Vec<String> = m.iter().filter_map(|v| v.as_str()).map(String::from).collect();
            let v = if names.is_empty() { Fail("관리자 말고 원격 접속에 쓸 계정이 따로 없습니다(Remote Desktop Users 그룹이 비어 있음)".into()) } else { Manual(format!("원격 접속 그룹의 계정이 모두 필요한지 확인하세요: {}", names.join(", "))) };
            item(v, "Get-LocalGroupMember -SID S-1-5-32-555", some(names, 14))
        }
        _ => item(Unknown, "Get-LocalGroupMember -SID S-1-5-32-555", Vec::new()),
    };
    out.push(("W-14", "원격터미널 접속 가능한 사용자 그룹 제한", '중', "관리자가 아닌 접속용 계정을 만들어 Remote Desktop Users 그룹에 넣습니다", w14));
    out
}

fn services(f: &Facts) -> Vec<Row> {
    let mut out = Vec::new();
    let build = f.0["os"]["build"].as_i64().unwrap_or(0);
    let w15 = if build > 0 && build < 14393 {
        item(Na("Windows Server 2016 이상에만 해당합니다".into()), "winver", Vec::new())
    } else {
        f.reg_item("ForceKeyProtection", false, |v| v == 2, "개인 키를 쓸 때마다 암호를 묻습니다", "개인 키를 암호 없이 쓸 수 있습니다", "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography /v ForceKeyProtection")
    };
    out.push(("W-15", "사용자 개인키 사용 시 암호 입력", '상', "secpol.msc → 보안 옵션 → '시스템 암호화: 사용자 키에 강력한 키 보호' 를 '매번 암호 입력'", w15));

    let shares = f.list("shares");
    let w16 = match shares {
        None => item(Unknown, "Get-SmbShare", Vec::new()),
        Some(l) => {
            let normal: Vec<&Value> = l.iter().filter(|s| s["special"] != true).collect();
            let open: Vec<&str> = normal.iter().filter(|s| s["everyone"] == true).map(|s| text(s, "name")).collect();
            let v = if !open.is_empty() {
                Fail(format!("Everyone 권한이 있는 공유: {}", open.join(", ")))
            } else if normal.iter().any(|s| s["everyone"].as_bool().is_none()) {
                Unknown
            } else if normal.is_empty() {
                Good("일반 공유 폴더가 없습니다".into())
            } else {
                Good("공유 폴더에 Everyone 권한이 없습니다".into())
            };
            item(v, "Get-SmbShare | Get-SmbShareAccess", some(normal.iter().map(|s| format!("{} → {}", text(s, "name"), text(s, "path"))).collect(), 10))
        }
    };
    out.push(("W-16", "공유 권한 및 사용자 그룹 설정", '상', "fsmgmt.msc → 공유 → 사용 권한에서 Everyone 을 빼고 필요한 계정만 넣습니다", w16));

    let drive = |s: &Value| {
        let n = text(s, "name");
        s["special"] == true && ((n.len() == 2 && n.ends_with('$')) || n.eq_ignore_ascii_case("ADMIN$"))
    };
    let drives: Vec<String> = shares.map(|l| l.iter().filter(|s| drive(s)).map(|s| text(s, "name").to_string()).collect()).unwrap_or_default();
    let w17 = match (f.reg_ok("AutoShareServer", false, |v| v == 0), shares) {
        (Some(true), Some(_)) if drives.is_empty() => Good("기본 공유를 만들지 않습니다".into()),
        (Some(_), Some(_)) => Fail(if drives.is_empty() { "AutoShareServer 가 0 이 아니라 다시 시작하면 기본 공유가 생깁니다".into() } else { format!("기본 공유가 있습니다: {}", drives.join(", ")) }),
        _ => Unknown,
    };
    let mut l17 = vec![f.reg_line("AutoShareServer")];
    l17.extend(drives.iter().cloned());
    out.push(("W-17", "하드디스크 기본 공유 제거", '상', "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters 의 AutoShareServer 를 0 으로 하고 공유를 중지합니다 (관리·백업 도구가 쓰고 있지 않은지 먼저 확인)", item(w17, "net share", l17)));

    const UNNEEDED: [&str; 16] = ["Alerter", "ClipSrv", "Browser", "Messenger", "mnmsrvc", "SimpTcp", "upnphost", "Irmon", "ImapiService", "WmdmPmSN", "ERSvc", "TrkWks", "TrkSvr", "WZCSVC", "RemoteRegistry", "Spooler"];
    let printers = f.0["printers"].as_i64();
    let w18 = match f.0["services"].as_object() {
        None => item(Unknown, "Get-Service", Vec::new()),
        Some(_) => {
            // the print spooler is only unneeded where there is no printer
            let on: Vec<&str> = UNNEEDED.iter().copied().filter(|n| f.running(n) == Some(true) && (*n != "Spooler" || printers == Some(0))).collect();
            let v = if on.is_empty() { Good("가이드가 든 불필요한 서비스가 돌고 있지 않습니다".into()) } else { Fail(format!("필요 없으면 끄세요: {}. (가이드 목록 중 DHCP·DNS 클라이언트, 암호화 서비스, 자동 업데이트는 운영에 필요해 판정에서 뺐습니다)", on.join(", "))) };
            item(v, "Get-Service", f.service_lines(&on))
        }
    };
    out.push(("W-18", "불필요한 서비스 제거", '상', "services.msc 에서 서비스를 중지하고 시작 유형을 '사용 안 함' 으로", w18));

    out.push(("W-19", "불필요한 IIS 서비스 구동 점검", '상', "IIS 를 쓰지 않으면 W3SVC 를 중지·사용 안 함",
        item(match f.running("W3SVC") {
            None => Unknown,
            Some(false) => Good("IIS 웹 서비스가 돌고 있지 않습니다".into()),
            Some(true) => Manual("IIS 웹 서비스가 켜져 있습니다. 필요해서 쓰는 것이 맞는지 확인하세요".into()),
        }, "Get-Service W3SVC", f.service_lines(&["W3SVC"]))));

    let w20 = match f.list("netbios").filter(|l| !l.is_empty()) {
        None => item(Unknown, "Get-CimInstance Win32_NetworkAdapterConfiguration", Vec::new()),
        Some(l) => {
            let on: Vec<&str> = l.iter().filter(|a| num(&a["option"]) != Some(2)).map(|a| text(a, "name")).collect();
            let v = if on.is_empty() { Good("모든 어댑터에서 NetBIOS over TCP/IP 가 꺼져 있습니다".into()) } else { Fail(format!("NetBIOS over TCP/IP 가 꺼져 있지 않은 어댑터: {}", on.join(", "))) };
            item(v, "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter IPEnabled=True", some(l.iter().map(|a| format!("{}: TcpipNetbiosOptions = {}", text(a, "name"), a["option"])).collect(), 10))
        }
    };
    out.push(("W-20", "NetBIOS 바인딩 서비스 구동 점검", '상', "어댑터 → IPv4 속성 → 고급 → WINS 에서 'NetBIOS over TCP/IP 사용 안 함'", w20));

    let w21 = match f.any_running(&["FTPSVC", "MSFTPSVC"]) {
        None => Unknown,
        Some(false) => Good("FTP 서비스를 쓰지 않습니다".into()),
        Some(true) => match f.ftp() {
            Ok(Some(sites)) if sites.iter().all(|s| matches!(text(s, "ssl"), "SslRequire" | "SslRequireCredentialsOnly" | "1")) => Good("FTP 사이트가 SSL 을 필수로 씁니다".into()),
            Ok(Some(_)) => Fail("암호화 없이 접속할 수 있는 FTP 가 켜져 있습니다".into()),
            _ => Unknown,
        },
    };
    out.push(("W-21", "암호화되지 않는 FTP 서비스 비활성화", '상', "FTP 를 끄거나 SFTP·FTPS(SSL 필수)를 씁니다", item(w21, "Get-Service FTPSVC", f.service_lines(&["FTPSVC"]))));
    out.push(("W-22", "FTP 디렉토리 접근권한 설정", '상', "FTP 홈 폴더의 보안 탭에서 Everyone 권한을 뺍니다", f.ftp_item("everyone", true, "FTP 홈 폴더에 Everyone 권한이 없습니다", "FTP 홈 폴더에 Everyone 권한이 있는 사이트")));
    out.push(("W-23", "공유 서비스에 대한 익명 접근 제한 설정", '상', "IIS 관리자 → FTP 인증 → 익명 인증 사용 안 함", f.ftp_item("anonymous", true, "FTP 익명 접속을 받지 않습니다", "FTP 익명 접속을 받는 사이트")));
    out.push(("W-24", "FTP 접근 제어 설정", '상', "IIS 관리자 → FTP IP 주소 및 도메인 제한에서 지정한 주소만 허용", f.ftp_item("allow_unlisted", true, "지정한 주소만 FTP 에 접속할 수 있습니다", "아무 주소나 접속할 수 있는 FTP 사이트")));

    let dns = f.running("DNS");
    let zone_item = |key: &str, bad: &dyn Fn(&str) -> bool, good: &str, fail: &str| -> Item {
        let command = "Get-DnsServerZone";
        match (dns, f.list("zones")) {
            (Some(false), _) => item(Good("DNS 서비스를 쓰지 않습니다".into()), command, f.service_lines(&["DNS"])),
            (Some(true), Some(z)) => {
                let found: Vec<&str> = z.iter().filter(|x| bad(text(x, key))).map(|x| text(x, "name")).collect();
                let v = if found.is_empty() { Good(good.into()) } else { Fail(format!("{fail}: {}", found.join(", "))) };
                item(v, command, some(z.iter().map(|x| format!("{}: {key} = {}", text(x, "name"), text(x, key))).collect(), 10))
            }
            _ => item(Unknown, command, Vec::new()),
        }
    };
    out.push(("W-25", "DNS Zone Transfer 설정", '상', "DNS 관리자 → 영역 속성 → 영역 전송을 막거나 지정한 서버만", zone_item("transfer", &|v| v == "TransferAnyServer", "영역 전송을 아무 서버에나 허용하지 않습니다", "아무 서버에나 영역 전송을 허용하는 영역")));

    out.push(("W-26", "RDS(Remote Data Services) 제거", '상', "", item(Good("Windows Server 2008 이상은 해당하지 않아 양호입니다".into()), "winver", Vec::new())));

    let os = &f.0["os"];
    let version = format!("{} {}{}", text(os, "caption"), text(os, "version"), os["ubr"].as_i64().map(|u| format!(".{u}")).unwrap_or_default());
    out.push(("W-27", "최신 Windows OS Build 버전 적용", '상', "Windows 업데이트로 최신 빌드를 설치하고 적용 절차를 정합니다",
        item(if os.is_object() { Manual(format!("지금 {version}. 최신 빌드인지와 적용 절차가 있는지 확인하세요(서버를 읽는 것만으로는 최신 여부를 알 수 없습니다)")) } else { Unknown }, "winver", if os.is_object() { vec![version.clone()] } else { Vec::new() })));

    let rdp = f.0["rdp"].as_object();
    let deny = rdp.map(|r| r.get("deny").and_then(num) == Some(1));
    let level = rdp.and_then(|r| r.get("level").and_then(num));
    out.push(("W-28", "터미널 서비스 암호화 수준 설정", '중', "gpedit.msc → 원격 데스크톱 세션 호스트 → 보안 → 암호화 수준을 '클라이언트 호환' 이상",
        item(match deny {
            None => Unknown,
            Some(true) => Good("원격 데스크톱을 쓰지 않습니다".into()),
            Some(false) if level.unwrap_or(2) >= 2 => Good("암호화 수준이 '중간' 이상입니다".into()),
            Some(false) => Fail("암호화 수준이 '낮음' 입니다".into()),
        }, "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\" /v MinEncryptionLevel", vec![level.map_or("MinEncryptionLevel: 설정 없음".into(), |v| format!("MinEncryptionLevel = {v}"))])));

    let snmp = f.running("SNMP");
    let s = &f.0["snmp"];
    let snmp_lines = || vec![format!("SNMP 서비스: {}", match snmp { Some(true) => "실행 중", Some(false) => "실행 안 함", None => "읽지 못함" }), format!("커뮤니티 {}개, 받는 호스트 {}개", s["communities"], s["managers"])];
    let snmp_item = |when_on: Verdict| item(match snmp { None => Unknown, Some(false) => Good("SNMP 서비스를 쓰지 않습니다".into()), Some(true) => when_on }, "Get-Service SNMP", snmp_lines());
    out.push(("W-29", "불필요한 SNMP 서비스 구동 점검", '중', "쓰지 않으면 SNMP 서비스를 중지·사용 안 함", snmp_item(Manual("SNMP 서비스가 켜져 있습니다. 모니터링에 쓰는 것이 맞는지 확인하세요".into()))));
    out.push(("W-30", "SNMP Community String 복잡성 설정", '중', "SNMP 서비스 속성 → 보안에서 public·private 을 지우고 추측하기 어려운 값을 씁니다",
        snmp_item(yes_no(s["default"].as_bool().map(|d| !d), "기본값(public·private)을 쓰지 않습니다", "기본 커뮤니티 이름(public·private)을 씁니다"))));
    out.push(("W-31", "SNMP Access Control 설정", '중', "SNMP 서비스 속성 → 보안 → '다음 호스트로부터 SNMP 패킷 받아들이기'",
        snmp_item(yes_no(num(&s["managers"]).map(|n| n > 0), "정해진 호스트의 SNMP 패킷만 받습니다", "모든 호스트의 SNMP 패킷을 받습니다"))));
    out.push(("W-32", "DNS 서비스 구동 점검", '중', "DNS 관리자 → 영역 속성 → 동적 업데이트 '없음' (도메인 환경은 '보안 업데이트만' 이 필요할 수 있습니다)", zone_item("update", &|v| v != "None" && !v.is_empty(), "동적 업데이트가 꺼져 있습니다", "동적 업데이트를 받는 영역")));

    out.push(("W-33", "HTTP/FTP/SMTP 배너 차단", '하', "IIS 의 Server 헤더와 FTP·SMTP 접속 배너를 숨깁니다",
        item(match f.any_running(&["W3SVC", "FTPSVC", "MSFTPSVC", "SMTPSVC"]) {
            None => Unknown,
            Some(false) => Good("웹·FTP·SMTP 서비스를 쓰지 않습니다".into()),
            Some(true) => Manual("웹·FTP·SMTP 가 켜져 있습니다. 접속했을 때 제품·버전이 보이는지 확인하세요".into()),
        }, "Get-Service W3SVC, FTPSVC, SMTPSVC", f.service_lines(&["W3SVC", "FTPSVC", "SMTPSVC"]))));

    out.push(("W-34", "Telnet 서비스 비활성화", '중', "Telnet 서비스를 중지·사용 안 함",
        item(yes_no(f.running("TlntSvr").map(|r| !r), "Telnet 서비스가 돌고 있지 않습니다", "Telnet 서비스가 켜져 있습니다"), "Get-Service TlntSvr", f.service_lines(&["TlntSvr"]))));

    let w35 = match f.list("odbc") {
        None => item(Unknown, "Get-OdbcDsn -DsnType System", Vec::new()),
        Some(l) => {
            let names: Vec<String> = l.iter().filter_map(|v| v.as_str()).map(String::from).collect();
            let v = if names.is_empty() { Good("시스템 DSN 이 없습니다".into()) } else { Manual(format!("지금 쓰고 있는 데이터 원본인지 확인하세요: {}", names.join(", "))) };
            item(v, "Get-OdbcDsn -DsnType System", some(names, 10))
        }
    };
    out.push(("W-35", "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거", '중', "ODBC 데이터 원본 관리자 → 시스템 DSN 에서 안 쓰는 것을 지웁니다", w35));

    let idle = rdp.and_then(|r| r.get("idle").and_then(num));
    out.push(("W-36", "원격터미널 접속 타임아웃 설정", '중', "gpedit.msc → 원격 데스크톱 세션 호스트 → 세션 시간 제한 → 유휴 세션 30분 이하",
        item(match deny {
            None => Unknown,
            Some(true) => Good("원격 데스크톱을 쓰지 않습니다".into()),
            Some(false) => yes_no(Some(idle.is_some_and(|v| (1..=1_800_000).contains(&v))), "유휴 세션을 30분 안에 끊습니다", "유휴 세션 시간 제한이 없거나 30분을 넘습니다"),
        }, "reg query \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v MaxIdleTime", vec![idle.map_or("MaxIdleTime: 설정 없음".into(), |v| format!("MaxIdleTime = {v} (ms)"))])));

    let w37 = match f.list("tasks") {
        None => item(Unknown, "Get-ScheduledTask", Vec::new()),
        Some(l) => {
            let v = if l.is_empty() { Good("Windows 기본 작업 말고 예약된 작업이 없습니다".into()) } else { Manual(format!("Windows 기본이 아닌 예약 작업 {}개를 확인하세요", l.len())) };
            item(v, "Get-ScheduledTask | Where-Object TaskPath -notlike '\\Microsoft\\*'", some(l.iter().map(|t| format!("{} → {}", text(t, "name"), text(t, "run"))).collect(), 14))
        }
    };
    out.push(("W-37", "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검", '중', "작업 스케줄러에서 모르는 작업을 확인하고 지웁니다", w37));
    out
}

fn patching(f: &Facts) -> Vec<Row> {
    let p = &f.0["patch"];
    let w38 = match (p["last"].as_str(), num(&p["days"])) {
        (Some(last), Some(d)) => item(yes_no(Some(d <= 90), &format!("{d}일 전({last})에 업데이트를 설치했습니다. 정기 적용 절차가 있는지는 따로 확인하세요"), &format!("마지막 업데이트 설치가 {d}일 전({last})입니다")), "Get-HotFix | Sort-Object InstalledOn", vec![format!("설치된 업데이트 {}개, 마지막 {last}", p["count"])]),
        _ => item(Unknown, "Get-HotFix", Vec::new()),
    };
    let av = &f.0["antivirus"];
    let defender = av["defender"].as_object();
    let products: Vec<String> = av["products"].as_array().map(|l| l.iter().filter_map(|v| v.as_str()).map(String::from).collect()).unwrap_or_default();
    let defender_on = defender.is_some_and(|d| d.get("on") == Some(&Value::Bool(true)));
    let mut av_lines: Vec<String> = defender.map(|d| vec![format!("Windows Defender: {}", if defender_on { "사용" } else { "꺼짐" }), format!("검사 엔진 갱신: {}일 전", d.get("age").cloned().unwrap_or(Value::Null))]).unwrap_or_default();
    av_lines.extend(products.iter().map(|p| format!("등록된 백신: {p}")));
    let w39 = match defender.and_then(|d| d.get("age").and_then(num)) {
        Some(age) if defender_on => yes_no(Some(age <= 7), &format!("Defender 검사 정보가 {age}일 전 것입니다"), &format!("Defender 검사 정보가 {age}일째 갱신되지 않았습니다")),
        _ if av.is_object() => Manual("Windows Defender 가 아닌 백신을 쓰면, 그 백신이 최신으로 갱신되고 있는지 확인하세요".into()),
        _ => Unknown,
    };
    vec![
        ("W-38", "주기적 보안 패치 및 벤더 권고사항 적용", '상', "Windows 업데이트를 주기적으로 확인·설치합니다(설치 후 다시 시작이 필요할 수 있습니다)", w38),
        ("W-39", "백신 프로그램 업데이트", '상', "백신의 자동 업데이트를 켭니다. 망 분리 환경은 갱신 절차를 정합니다", item(w39, "Get-MpComputerStatus", av_lines.clone())),
    ]
}

fn logging(f: &Facts) -> Vec<Row> {
    let mut out = Vec::new();
    // the guide's categories, each by its main subcategory (the number of auditpol, the same in every language)
    let dc = f.0["os"]["role"].as_i64().is_some_and(|r| r >= 4);
    let mut needs = vec![
        ("0CCE9235", 2, "계정 관리(사용자 계정 관리) 실패"),
        ("0CCE923F", 3, "계정 로그온(자격 증명 확인) 성공·실패"),
        ("0CCE9228", 3, "권한 사용(중요한 권한 사용) 성공·실패"),
        ("0CCE9215", 3, "로그온 성공·실패"),
        ("0CCE922F", 3, "정책 변경(감사 정책 변경) 성공·실패"),
    ];
    if dc {
        needs.push(("0CCE923B", 2, "디렉터리 서비스 액세스 실패"));
    }
    let audit = f.0["audit"].as_object().filter(|a| !a.is_empty());
    let setting = |g: &str| audit.and_then(|a| a.get(g)).and_then(num).unwrap_or(0);
    let w40 = match audit {
        None => item(Unknown, "auditpol /get /category:*", Vec::new()),
        Some(_) => {
            let unmet: Vec<&str> = needs.iter().filter(|(g, want, _)| setting(g) & want != *want).map(|(_, _, l)| *l).collect();
            let v = if unmet.is_empty() { Good("가이드 권고 항목을 감사합니다".into()) } else { Fail(format!("감사하지 않는 것: {}", unmet.join(", "))) };
            let word = |v: i64| ["감사 안 함", "성공", "실패", "성공·실패"][(v & 3) as usize];
            item(v, "auditpol /get /category:*", needs.iter().map(|(g, _, l)| format!("{l} → 지금: {}", word(setting(g)))).collect())
        }
    };
    out.push(("W-40", "정책에 따른 시스템 로깅 설정", '중', "secpol.msc → 고급 감사 정책 구성에서 켭니다", w40));

    let time = &f.0["time"];
    let w41 = match (f.running("W32Time"), time.is_object()) {
        (Some(on), true) => yes_no(Some(on && !text(time, "type").eq_ignore_ascii_case("NoSync")), "시간 동기화를 하고 있습니다", "시간 동기화가 꺼져 있습니다"),
        _ => Unknown,
    };
    out.push(("W-41", "NTP 및 시각 동기화 설정", '중', "Windows 시간 서비스(W32Time)를 켜고 NTP 서버를 지정합니다", item(w41, "w32tm /query /status", vec![format!("동기화 방식: {}", text(time, "type")), format!("NTP 서버: {}", text(time, "server"))])));

    let w42 = match f.list("eventlogs").filter(|l| l.len() >= 3) {
        None => item(Unknown, "Get-WinEvent -ListLog Application, Security, System", Vec::new()),
        Some(l) => {
            let small: Vec<&str> = l.iter().filter(|x| num(&x["max"]).unwrap_or(0) < 10240 * 1024).map(|x| text(x, "name")).collect();
            let v = if small.is_empty() { Good("주요 로그의 최대 크기가 10,240KB 이상입니다 (2008 이후는 '며칠 뒤 덮어쓰기'를 지정할 수 없어 크기만 봅니다)".into()) } else { Fail(format!("10,240KB 보다 작은 로그: {}", small.join(", "))) };
            item(v, "Get-WinEvent -ListLog Application, Security, System", l.iter().map(|x| format!("{}: 최대 {}KB, {}", text(x, "name"), num(&x["max"]).unwrap_or(0) / 1024, text(x, "mode"))).collect())
        }
    };
    out.push(("W-42", "이벤트 로그 관리 설정", '하', "이벤트 뷰어 → 로그 속성에서 최대 크기를 10,240KB 이상으로", w42));

    let logs = f.0["acl"]["logs"].as_object().filter(|l| !l.is_empty());
    let w43 = match logs {
        None => item(Unknown, "icacls $env:SystemRoot\\System32\\winevt\\Logs", Vec::new()),
        Some(l) => {
            let open: Vec<&str> = l.iter().filter(|(_, v)| **v == Value::Bool(true)).map(|(k, _)| k.as_str()).collect();
            let v = if !open.is_empty() { Fail(format!("Everyone 권한이 있는 로그 폴더: {}", open.join(", "))) } else if l.values().any(|v| v.as_bool().is_none()) { Unknown } else { Good("로그 폴더에 Everyone 권한이 없습니다".into()) };
            item(v, "icacls $env:SystemRoot\\System32\\winevt\\Logs", l.iter().map(|(k, v)| format!("{k}: Everyone {}", if *v == Value::Bool(true) { "있음" } else if *v == Value::Bool(false) { "없음" } else { "확인 못 함" })).collect())
        }
    };
    out.push(("W-43", "이벤트 로그 파일 접근 통제 설정", '중', "로그 폴더의 보안 탭에서 Everyone 권한을 뺍니다", w43));
    out
}

fn security(f: &Facts) -> Vec<Row> {
    let mut out = Vec::new();
    let server = f.0["os"]["server"].as_bool().unwrap_or(true);
    let lsa = "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa";

    out.push(("W-44", "원격으로 액세스할 수 있는 레지스트리 경로", '상', "Remote Registry 서비스를 중지·사용 안 함",
        item(yes_no(f.running("RemoteRegistry").map(|r| !r), "Remote Registry 서비스가 돌고 있지 않습니다", "Remote Registry 서비스가 켜져 있습니다"), "Get-Service RemoteRegistry", f.service_lines(&["RemoteRegistry"]))));

    let av = &f.0["antivirus"];
    let defender_on = av["defender"]["on"] == true;
    let products: Vec<String> = av["products"].as_array().map(|l| l.iter().filter_map(|v| v.as_str()).map(String::from).collect()).unwrap_or_default();
    let w45 = if !av.is_object() {
        Unknown
    } else if defender_on {
        Good("Windows Defender 백신을 씁니다".into())
    } else if !products.is_empty() {
        Good(format!("백신이 있습니다: {}", products.join(", ")))
    } else {
        Manual("Windows Defender 가 꺼져 있고, 서버에서는 다른 백신을 목록으로 읽을 수 없습니다. 백신이 설치되어 있는지 확인하세요".into())
    };
    out.push(("W-45", "백신 프로그램 설치", '상', "백신 프로그램(또는 Windows Defender)을 설치해 켭니다", item(w45, "Get-MpComputerStatus", Vec::new())));

    let sam = f.0["acl"]["sam"].as_array().filter(|l| !l.is_empty());
    let w46 = match sam {
        None => item(Unknown, "icacls $env:SystemRoot\\System32\\config\\SAM", Vec::new()),
        Some(l) => {
            let extra: Vec<&str> = l.iter().filter(|e| !["S-1-5-32-544", "S-1-5-18"].contains(&text(e, "sid"))).map(|e| text(e, "name")).collect();
            let v = if extra.is_empty() { Good("Administrators 와 SYSTEM 만 접근할 수 있습니다".into()) } else { Fail(format!("SAM 파일에 다른 권한이 있습니다: {}", extra.join(", "))) };
            item(v, "icacls $env:SystemRoot\\System32\\config\\SAM", l.iter().map(|e| text(e, "name").to_string()).collect())
        }
    };
    out.push(("W-46", "SAM 파일 접근 통제 설정", '상', "SAM 파일 권한에서 Administrators·SYSTEM 외를 뺍니다", w46));

    let inactivity = f.reg("InactivityTimeoutSecs").flatten();
    let savers = f.list("savers");
    let saver_ok = |s: &Value| text(s, "ScreenSaveActive") == "1" && text(s, "ScreenSaverIsSecure") == "1" && num(&s["ScreenSaveTimeOut"]).is_some_and(|t| (1..=600).contains(&t));
    let w47 = if inactivity.is_some_and(|v| (1..=600).contains(&v)) {
        Good("10분 안에 화면이 잠깁니다(컴퓨터 비활성 제한)".into())
    } else {
        match savers {
            Some(l) if !l.is_empty() && l.iter().all(saver_ok) => Good("로그인한 사용자의 화면 보호기가 10분 안에 암호와 함께 켜집니다".into()),
            Some(_) => Fail("10분 안에 화면을 잠그는 설정이 없습니다".into()),
            None => Unknown,
        }
    };
    let mut l47 = vec![f.reg_line("InactivityTimeoutSecs")];
    l47.extend(savers.into_iter().flatten().map(|s| format!("{}: 사용 {} · 암호 {} · 대기 {}초", text(s, "user"), text(s, "ScreenSaveActive"), text(s, "ScreenSaverIsSecure"), text(s, "ScreenSaveTimeOut"))));
    out.push(("W-47", "화면 보호기 설정", '하', "secpol.msc → 보안 옵션 → '대화형 로그온: 컴퓨터 비활성 제한' 600초, 또는 화면 보호기 10분·암호 사용", item(w47, "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v InactivityTimeoutSecs", some(l47, 10))));

    out.push(("W-48", "로그온하지 않고 시스템 종료 허용", '상', "secpol.msc → 보안 옵션에서 '사용 안 함'",
        f.reg_item("ShutdownWithoutLogon", server, |v| v == 0, "로그인해야 끌 수 있습니다", "로그인하지 않고도 서버를 끌 수 있습니다", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v ShutdownWithoutLogon")));

    let w49 = match f.0["rights"]["SeRemoteShutdownPrivilege"].as_array() {
        None => item(Unknown, "secedit /export /areas USER_RIGHTS", Vec::new()),
        Some(l) => {
            let extra: Vec<&str> = l.iter().filter(|e| text(e, "sid") != "S-1-5-32-544").map(|e| text(e, "name")).collect();
            let v = if extra.is_empty() { Good("Administrators 만 원격으로 끌 수 있습니다".into()) } else { Fail(format!("원격 종료 권한이 더 있습니다: {}", extra.join(", "))) };
            item(v, "secedit /export /areas USER_RIGHTS", l.iter().map(|e| text(e, "name").to_string()).collect())
        }
    };
    out.push(("W-49", "원격 시스템에서 강제로 시스템 종료", '상', "secpol.msc → 사용자 권한 할당에 Administrators 만", w49));

    out.push(("W-50", "보안 감사를 로그할 수 없는 경우 즉시 시스템 종료", '상', "secpol.msc → 보안 옵션에서 '사용 안 함'",
        f.reg_item("CrashOnAuditFail", true, |v| v == 0, "사용 안 함입니다", "로그를 남길 수 없으면 서버가 꺼집니다", lsa)));

    let w51 = match (f.reg_ok("RestrictAnonymous", false, |v| v >= 1), f.reg_ok("RestrictAnonymousSAM", true, |v| v == 1)) {
        (Some(a), Some(b)) => yes_no(Some(a && b), "익명으로 계정과 공유를 나열할 수 없습니다", "익명 사용자가 계정·공유 목록을 볼 수 있습니다"),
        _ => Unknown,
    };
    out.push(("W-51", "SAM 계정과 공유의 익명 열거 허용 안 함", '상', "secpol.msc → 보안 옵션 → 'SAM 계정과 공유의 익명 열거 허용 안 함' 사용", item(w51, lsa, vec![f.reg_line("RestrictAnonymous"), f.reg_line("RestrictAnonymousSAM")])));

    out.push(("W-52", "Autologon 기능 제어", '상', "Winlogon 의 AutoAdminLogon 을 0 으로 하고 DefaultPassword 를 지웁니다",
        f.reg_item("AutoAdminLogon", true, |v| v == 0, "자동 로그인을 쓰지 않습니다", "자동 로그인이 켜져 있습니다(비밀번호가 레지스트리에 남을 수 있습니다)", "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v AutoAdminLogon")));

    out.push(("W-53", "이동식 미디어 포맷 및 꺼내기 허용", '상', "secpol.msc → 보안 옵션에서 'Administrators'",
        f.reg_item("AllocateDASD", true, |v| v == 0, "Administrators 만 할 수 있습니다", "관리자가 아닌 사용자도 이동식 매체를 꺼내고 포맷할 수 있습니다", "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v AllocateDASD")));

    let dos: [Rule; 4] = [("SynAttackProtect", |v| v >= 1), ("EnableDeadGWDetect", |v| v == 0), ("KeepAliveTime", |v| v <= 300_000), ("NoNameReleaseOnDemand", |v| v == 1)];
    let w54 = if f.0["reg"].is_object() {
        let unmet: Vec<&str> = dos.iter().filter(|(n, ok)| !f.reg(n).flatten().is_some_and(ok)).map(|(n, _)| *n).collect();
        if unmet.is_empty() { Good("네 가지 값이 설정되어 있습니다".into()) } else { Fail(format!("설정되지 않은 값: {} (2008 이후의 Windows 는 일부를 자체적으로 처리하므로, 적용 여부는 운영 판단입니다)", unmet.join(", "))) }
    } else {
        Unknown
    };
    out.push(("W-54", "DoS 공격 방어 레지스트리 설정", '중', "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters 에 값을 넣습니다", item(w54, "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", dos.iter().map(|(n, _)| f.reg_line(n)).collect())));

    out.push(("W-55", "사용자가 프린터 드라이버를 설치할 수 없게 함", '중', "secpol.msc → 보안 옵션 → '장치: 사용자가 프린터 드라이버를 설치할 수 없게 함' 사용",
        f.reg_item("AddPrinterDrivers", server, |v| v == 1, "일반 사용자는 프린터 드라이버를 설치할 수 없습니다", "일반 사용자도 프린터 드라이버를 설치할 수 있습니다", "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Providers\\LanMan Print Services\\Servers\" /v AddPrinterDrivers")));

    let w56 = match (f.reg_ok("EnableForcedLogoff", true, |v| v == 1), f.reg_ok("AutoDisconnect", true, |v| (0..=15).contains(&v))) {
        (Some(a), Some(b)) => yes_no(Some(a && b), "로그온 시간이 끝나거나 15분 놀면 SMB 연결을 끊습니다", "SMB 세션을 끊는 설정이 기준에 맞지 않습니다"),
        _ => Unknown,
    };
    out.push(("W-56", "SMB 세션 중단 관리 설정", '중', "secpol.msc → 보안 옵션 → 유휴 시간 15분 이하, 시간 만료 시 연결 끊기 사용", item(w56, "net config server", vec![f.reg_line("EnableForcedLogoff"), f.reg_line("AutoDisconnect")])));

    let notice = f.0["reg"].as_object().map(|r| r.get("notice_title") == Some(&Value::Bool(true)) && r.get("notice_text") == Some(&Value::Bool(true)));
    out.push(("W-57", "로그온 시 경고 메시지 설정", '하', "secpol.msc → 보안 옵션 → '대화형 로그온: 로그온 시도하는 사용자에 대한 메시지' 제목과 내용",
        item(yes_no(notice, "경고 문구가 설정되어 있습니다", "로그온 경고 문구가 없습니다"), "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v legalnoticetext", Vec::new())));

    let w58 = match f.0["acl"]["homes"].as_array() {
        None => item(Unknown, "icacls C:\\Users\\*", Vec::new()),
        Some(l) => {
            let open: Vec<&str> = l.iter().filter(|h| h["everyone"] == true).map(|h| text(h, "name")).collect();
            let v = if !open.is_empty() { Fail(format!("Everyone 권한이 있는 홈 폴더: {}", open.join(", "))) } else if l.iter().any(|h| h["everyone"].as_bool().is_none()) { Unknown } else { Good("홈 폴더에 Everyone 권한이 없습니다".into()) };
            item(v, "icacls C:\\Users\\*", some(l.iter().map(|h| text(h, "name").to_string()).collect(), 10))
        }
    };
    out.push(("W-58", "사용자별 홈 디렉터리 권한 설정", '중', "홈 폴더의 보안 탭에서 Everyone 권한을 뺍니다", w58));

    out.push(("W-59", "LAN Manager 인증 수준", '중', "secpol.msc → 보안 옵션 → 'NTLMv2 응답만 보냄' 이상",
        f.reg_item("LmCompatibilityLevel", true, |v| v >= 3, "NTLMv2 만 보냅니다", "약한 LM·NTLM 인증을 씁니다", lsa)));

    let channel = ["RequireSignOrSeal", "SealSecureChannel", "SignSecureChannel"];
    let w60 = if f.0["reg"].is_object() {
        yes_no(Some(channel.iter().all(|n| f.reg_ok(n, true, |v| v == 1) == Some(true))), "세 정책이 모두 '사용' 입니다", "보안 채널 암호화·서명 정책 중 꺼진 것이 있습니다")
    } else {
        Unknown
    };
    out.push(("W-60", "보안 채널 데이터 디지털 암호화 또는 서명", '중', "secpol.msc → 보안 옵션의 '도메인 구성원: 보안 채널…' 세 가지를 사용", item(w60, "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters", channel.iter().map(|n| f.reg_line(n)).collect())));

    let w61 = match f.list("volumes").filter(|l| !l.is_empty()) {
        None => item(Unknown, "Get-Volume", Vec::new()),
        Some(l) => {
            let fat: Vec<&str> = l.iter().filter(|v| text(v, "fs").to_ascii_uppercase().contains("FAT")).map(|v| text(v, "id")).collect();
            let v = if fat.is_empty() { Good("FAT 드라이브가 없습니다".into()) } else { Fail(format!("FAT 파일 시스템 드라이브: {}", fat.join(", "))) };
            item(v, "Get-Volume", l.iter().map(|v| format!("{} {}", text(v, "id"), text(v, "fs"))).collect())
        }
    };
    out.push(("W-61", "파일 및 디렉토리 보호", '중', "FAT 드라이브는 NTFS 로 바꿉니다 (convert 드라이브: /fs:ntfs)", w61));

    let w62 = match f.list("startup") {
        None => item(Unknown, "Get-CimInstance Win32_StartupCommand", Vec::new()),
        Some(l) => {
            let v = if l.is_empty() { Good("시작 프로그램이 없습니다".into()) } else { Manual(format!("시작 프로그램 {}개가 필요한 것인지 확인하세요", l.len())) };
            item(v, "Get-CimInstance Win32_StartupCommand", some(l.iter().map(|s| format!("{} → {} ({})", text(s, "name"), text(s, "run"), text(s, "user"))).collect(), 14))
        }
    };
    out.push(("W-62", "시작 프로그램 목록 분석", '중', "모르는 시작 프로그램은 확인 후 지웁니다", w62));

    let w63 = match f.0["os"]["role"].as_i64() {
        None => item(Unknown, "secedit /export /cfg sec.inf", Vec::new()),
        Some(r) if r < 4 => item(Na("도메인 컨트롤러가 아닙니다".into()), "secedit /export /cfg sec.inf", Vec::new()),
        Some(_) => item(yes_no(f.pol("MaxClockSkew").map(|v| v <= 5), "시계 허용 오차가 5분 이하입니다", "시계 허용 오차가 5분을 넘습니다"), "secedit /export /cfg sec.inf", vec![f.pol_line("MaxClockSkew")]),
    };
    out.push(("W-63", "도메인 컨트롤러-사용자의 시간 동기화", '중', "Kerberos 정책 → 컴퓨터 시계 동기화 최대 허용 오차 5분 이하", w63));

    let w64 = match f.list("firewall").filter(|l| !l.is_empty()) {
        None => item(Unknown, "Get-NetFirewallProfile", Vec::new()),
        Some(l) => {
            let off: Vec<&str> = l.iter().filter(|p| p["on"] != true).map(|p| text(p, "name")).collect();
            let v = if off.is_empty() { Good("모든 프로필에서 방화벽이 켜져 있습니다".into()) } else { Fail(format!("방화벽이 꺼진 프로필: {}", off.join(", "))) };
            item(v, "Get-NetFirewallProfile", l.iter().map(|p| format!("{}: {}", text(p, "name"), if p["on"] == true { "사용" } else { "사용 안 함" })).collect())
        }
    };
    out.push(("W-64", "윈도우 방화벽 설정", '중', "firewall.cpl 에서 모든 프로필의 방화벽을 켭니다 (원격 접속 규칙이 있는지 먼저 확인)", w64));
    out
}

fn check(code: &str, title: &str, weight: char, fix: &str, it: Item) -> Check {
    let (grade, detail) = match it.verdict {
        Good(d) => (Grade::Good, d),
        Fail(d) => (if weight == '상' { Grade::Bad } else { Grade::Warn }, d),
        Doubt(d) => (Grade::Warn, d),
        Manual(d) => (Grade::Info, format!("직접 확인: {d}")),
        Na(d) => (Grade::Info, format!("해당 없음: {d}")),
        Unknown => (Grade::Unknown, "서버에서 읽지 못했습니다".to_string()),
    };
    Check {
        grade,
        title: format!("{code} {title}"),
        detail,
        fix: (grade != Grade::Good && !fix.is_empty()).then(|| fix.to_string()),
        page: None,
        tool: None,
        remedies: Vec::new(),
        covers: 0,
        merged: Vec::new(),
        evidence: Some(Evidence { command: it.command.to_string(), lines: it.lines, note: Some(format!("중요도 {weight} (KISA 2026 상세가이드)")), files: Vec::new() }),
    }
}

/// The items shown in the short list at the top.
const BASICS: [(&str, &str); 8] = [("W-64", "방화벽"), ("W-04", "계정 잠금"), ("W-02", "Guest 계정"), ("W-44", "원격 레지스트리"), ("W-38", "보안 패치"), ("W-45", "백신"), ("W-40", "감사 로그"), ("W-52", "자동 로그인")];

pub fn judge(facts: &Value) -> SecurityReport {
    let f = Facts(facts);
    let mut sections: Vec<Section> = [
        ("win_account", "계정 관리", accounts(&f)),
        ("win_service", "서비스 관리", services(&f)),
        ("win_patch", "패치 관리", patching(&f)),
        ("win_log", "로그 관리", logging(&f)),
        ("win_security", "보안 관리", security(&f)),
    ]
    .into_iter()
    .map(|(id, title, items)| Section { id: id.into(), title: title.into(), checks: items.into_iter().map(|(code, name, weight, fix, it)| check(code, name, weight, fix, it)).collect() })
    .collect();

    // what failed and has one right value can be fixed from the report
    for c in sections.iter_mut().flat_map(|s| &mut s.checks) {
        if matches!(c.grade, Grade::Bad | Grade::Warn) {
            let code = c.title.split(' ').next().unwrap_or("").to_string();
            c.remedies = crate::winfix::offer(&code, facts);
        }
    }

    // the firewall has its own page, with rules to add by hand
    for c in sections.iter_mut().flat_map(|s| &mut s.checks).filter(|c| c.title.starts_with("W-64 ")) {
        c.page = Some("firewall".into());
    }

    let baseline = BASICS
        .iter()
        .filter_map(|(code, label)| {
            let (section, c) = sections.iter().flat_map(|s| s.checks.iter().map(move |c| (s, c))).find(|(_, c)| c.title.starts_with(code))?;
            let state = match c.grade {
                Grade::Good => "ok",
                Grade::Bad | Grade::Warn => "bad",
                Grade::Info | Grade::Unknown => "unknown",
            };
            Some(Baseline { label: (*label).into(), state: state.into(), note: c.detail.clone(), section: section.id.clone(), find: (*code).into() })
        })
        .collect();

    let count = |g: Grade| sections.iter().flat_map(|s| &s.checks).filter(|c| c.grade == g).count() as u32;
    let (good, info, warn, bad, unknown) = (count(Grade::Good), count(Grade::Info), count(Grade::Warn), count(Grade::Bad), count(Grade::Unknown));
    // the share of the judged items that pass; what only a person can decide, or could not be read, is not judged
    let judged = good + warn + bad;
    let score = (good * 100).checked_div(judged).unwrap_or(0) as u8;

    let admin = facts["admin"] == true;
    let mut notes: Vec<String> = facts["errors"].as_array().map(|e| e.iter().map(|x| format!("일부를 읽지 못했습니다 ({}): {}", text(x, "section"), text(x, "message").chars().take(200).collect::<String>())).collect()).unwrap_or_default();
    if !admin {
        notes.push("접속 계정이 서버에서 관리자 권한을 받지 못해 많은 항목을 읽지 못했습니다.".into());
    }
    let os = &facts["os"];
    SecurityReport {
        admin: if admin { Admin::Root } else { Admin::NoSudo },
        privileged: admin,
        os: os["caption"].as_str().map(String::from),
        kernel: os["version"].as_str().map(String::from),
        asks_root: false,
        eol: None,
        score,
        ratio: true,
        standard: None,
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

#[cfg(test)]
#[path = "winaudit_tests.rs"]
mod tests;
