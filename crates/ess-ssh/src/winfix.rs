//! Fixing what the Windows security report found, from the report itself.
//!
//! An item may carry a [`Remedy`] of kind `win`: what will change, and the item's code with the chosen values. The
//! screen sends back only those `args`; the PowerShell is built here from a fixed table, numbers checked against their
//! ranges and names against fixed lists, so a tampered request cannot run anything else.
//!
//! On the server every change writes down what was there first. If any step fails, what had been changed is put back
//! in the same run. The screen then takes the report again over a new connection.
//!
//! Only settings with one right value that cannot shut ESS out are offered. What needs a person's judgment (accounts,
//! groups, shares, tasks) and what could cut other services off (the firewall) is left to the person.

use crate::remedy::{Param, Remedy};
use crate::sshd::{report, ChangeOutcome, ChangeReport};
use serde_json::Value;

/// Services of the guide's list that may be turned off, and what stops working without them.
const SERVICES: &[(&str, &str)] = &[
    ("Alerter", "관리 경고 알림"),
    ("ClipSrv", "원격 클립북"),
    ("Browser", "네트워크의 컴퓨터 목록"),
    ("Messenger", "메신저 알림"),
    ("mnmsrvc", "NetMeeting 원격 공유"),
    ("SimpTcp", "간단한 TCP/IP 서비스(echo 등)"),
    ("upnphost", "UPnP 장치 공유"),
    ("Irmon", "적외선 전송"),
    ("ImapiService", "CD 굽기"),
    ("WmdmPmSN", "휴대용 미디어 장치 번호 읽기"),
    ("ERSvc", "오류 보고"),
    ("TrkWks", "옮긴 파일의 바로 가기 따라가기"),
    ("TrkSvr", "도메인의 링크 추적"),
    ("WZCSVC", "무선 자동 구성"),
    ("RemoteRegistry", "원격에서 레지스트리를 보는 관리·점검 도구"),
    ("Spooler", "이 서버에서의 인쇄"),
    ("TlntSvr", "Telnet 접속"),
];

/// The audit subcategories W-40 asks for: number, the bits wanted (1 success, 2 failure), name.
const AUDIT: &[(&str, i64, &str)] = &[
    ("0CCE9235", 2, "사용자 계정 관리"),
    ("0CCE923F", 3, "자격 증명 확인"),
    ("0CCE9228", 3, "중요한 권한 사용"),
    ("0CCE9215", 3, "로그온"),
    ("0CCE922F", 3, "감사 정책 변경"),
    ("0CCE923B", 2, "디렉터리 서비스 액세스"),
];

/// A number a fix may use: name, smallest, largest.
const RANGES: &[(&str, u32, u32)] = &[
    ("LockoutBadCount", 1, 5),
    ("LockoutDuration", 60, 1440),
    ("ResetLockoutCount", 60, 1440),
    ("MinimumPasswordLength", 8, 14),
    ("MaximumPasswordAge", 1, 90),
    ("MinimumPasswordAge", 1, 30),
    ("PasswordHistorySize", 4, 24),
    ("MaxIdleMinutes", 1, 30),
    ("LogMaxMB", 10, 1024),
    ("InactivityTimeoutSecs", 60, 600),
    ("LmCompatibilityLevel", 3, 5),
];

const LSA: &str = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";
const SYSTEM_POLICY: &str = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const WINLOGON: &str = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const SERVER_PARAMS: &str = r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const NETLOGON: &str = r"HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters";
const TCPIP: &str = r"HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const NETBT: &str = r"HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters";
const TS_POLICY: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
const CRYPTO_POLICY: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Cryptography";
const PRINT: &str = r"HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers";

/// The log-on warning written for W-57 (shown in the preview too, so what is read is what is written).
const NOTICE_TITLE: &str = "경고 / WARNING";
const NOTICE_TEXT: &str = "허가받지 않은 사용자의 접속을 금지합니다. 모든 접속과 작업은 기록되며 감시될 수 있습니다. Authorized use only.";

fn num(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn shown(v: &Value) -> String {
    match v {
        Value::Null => "설정 없음".into(),
        Value::String(s) if s.is_empty() => "설정 없음".into(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

fn param(name: &str, label: &str, unit: &str, recommended: u32, current: Option<i64>, lower_is_stricter: bool) -> Param {
    let (min, max) = RANGES.iter().find(|r| r.0 == name).map_or((0, 0), |r| (r.1, r.2));
    Param {
        name: name.into(),
        label: label.into(),
        kind: "number",
        min,
        max,
        unit: unit.into(),
        options: Vec::new(),
        recommended: recommended.to_string(),
        current: current.map(|c| c.to_string()),
        lower_is_stricter,
        sep: " = ",
    }
}

/// The fix offered for a failing item, from the facts the report was judged from. Empty: the person does it.
pub(crate) fn offer(code: &str, facts: &Value) -> Vec<Remedy> {
    let reg = &facts["reg"];
    let pol = &facts["pol"];
    let mut args = vec![code.to_string()];
    let mut params: Vec<Param> = Vec::new();
    // "name: now → then" for the values that are simply set
    let line = |name: &str, then: &str| format!("{name}: {} → {then}", shown(&reg[name]));
    let (label, mut preview): (&str, Vec<String>) = match code {
        "W-02" => ("Guest 계정 끄기", vec!["Guest 계정을 '사용 안 함' 으로 바꿉니다.".into()]),
        "W-04" => {
            let now = num(&pol["LockoutBadCount"]);
            params.push(param("LockoutBadCount", "몇 번 틀리면 잠글지", "번", 5, now, true));
            let mut p = vec!["비밀번호를 {LockoutBadCount}번 틀리면 계정이 잠깁니다.".to_string()];
            if now == Some(0) {
                p.push("잠금이 꺼져 있었으므로 잠금 기간과 초기화 시간도 60분으로 정합니다.".into());
            }
            p.push("ESS 에 저장한 비밀번호가 틀리면 ESS 의 접속 계정도 잠길 수 있습니다. 누군가 일부러 틀려 계정을 잠글 수도 있습니다.".into());
            ("계정 잠금 켜기", p)
        }
        "W-05" => ("해독 가능한 암호 저장 끄기", vec!["ClearTextPassword → 0".into()]),
        "W-07" => ("익명에게 Everyone 권한 주지 않기", vec![line("EveryoneIncludesAnonymous", "0")]),
        "W-08" => {
            // without a lockout there is no duration to set (W-04 comes first)
            if matches!(num(&pol["LockoutBadCount"]), None | Some(0)) {
                return Vec::new();
            }
            params.push(param("LockoutDuration", "잠금 기간", "분", 60, num(&pol["LockoutDuration"]), false));
            params.push(param("ResetLockoutCount", "틀린 횟수를 다시 세기까지", "분", 60, num(&pol["ResetLockoutCount"]), false));
            ("잠금 기간 늘리기", vec!["잠긴 계정은 {LockoutDuration}분 뒤에 풀리고, 틀린 횟수는 {ResetLockoutCount}분 뒤에 다시 셉니다.".into()])
        }
        "W-09" => {
            params.push(param("MinimumPasswordLength", "최소 길이", "자", 8, num(&pol["MinimumPasswordLength"]), false));
            params.push(param("MaximumPasswordAge", "최대 사용 기간", "일", 90, num(&pol["MaximumPasswordAge"]), true));
            params.push(param("MinimumPasswordAge", "최소 사용 기간", "일", 1, num(&pol["MinimumPasswordAge"]), false));
            params.push(param("PasswordHistorySize", "기억하는 이전 암호", "개", 4, num(&pol["PasswordHistorySize"]), false));
            (
                "비밀번호 정책 적용",
                vec![
                    format!("복잡성 사용: PasswordComplexity {} → 1", shown(&pol["PasswordComplexity"])),
                    "길이·복잡성은 다음에 비밀번호를 바꿀 때부터 적용됩니다.".into(),
                    "비밀번호를 바꾼 지 {MaximumPasswordAge}일이 넘은 계정은 다음 로그인 때 바꿔야 합니다. 서비스나 예약 작업이 로컬 계정을 쓰면 멈출 수 있으니, 그런 계정은 '암호 사용 기간 제한 없음' 인지 먼저 확인하세요.".into(),
                    "ESS 의 접속 계정이 바로 만료되는 경우에는 아무것도 바꾸지 않습니다.".into(),
                ],
            )
        }
        "W-10" => ("마지막 사용자 이름 숨기기", vec![line("DontDisplayLastUserName", "1")]),
        "W-11" => ("로컬 로그온을 관리자만", vec!["'로컬 로그온 허용' 에 Administrators(와 IIS 의 IUSR)만 남깁니다.".into(), "관리자가 아닌 계정은 서버 앞(콘솔)에서 로그인할 수 없게 됩니다. 원격 데스크톱 권한은 그대로입니다.".into()]),
        "W-12" => ("익명 SID 변환 끄기", vec!["LSAAnonymousNameLookup → 0".into()]),
        "W-13" => ("빈 암호의 원격 로그인 막기", vec![line("LimitBlankPasswordUse", "1")]),
        "W-15" => ("개인 키에 암호 묻기", vec![line("ForceKeyProtection", "2"), "서비스나 예약 작업이 사용자 인증서(개인 키)를 쓰면, 암호를 입력할 수 없어 실패할 수 있습니다.".into()]),
        "W-17" => (
            "기본 공유 없애기",
            vec![line("AutoShareServer", "0"), "지금 있는 C$·D$·ADMIN$ 공유를 중지합니다.".into(), "이 공유로 파일을 옮기는 백업·배포·관리 도구(PsExec 등)가 있으면 멈춥니다.".into(), "다시 쓰려면 AutoShareServer 값을 지우고 Server 서비스를 다시 시작합니다.".into()],
        ),
        "W-18" | "W-34" | "W-44" => {
            let wanted: Vec<&str> = match code {
                "W-34" => vec!["TlntSvr"],
                "W-44" => vec!["RemoteRegistry"],
                // the print spooler only where there is no printer, as the report judged it
                _ => SERVICES.iter().map(|s| s.0).filter(|n| *n != "TlntSvr" && (*n != "Spooler" || facts["printers"] == 0)).collect(),
            };
            let mut p = Vec::new();
            for (name, lost) in SERVICES.iter().filter(|s| wanted.contains(&s.0) && facts["services"][s.0]["running"] == true) {
                args.push(format!("svc:{name}"));
                p.push(format!("{name} 서비스를 중지하고 시작 유형을 '사용 안 함' 으로 바꿉니다. (없어지는 기능: {lost})"));
            }
            if p.is_empty() {
                return Vec::new();
            }
            ("서비스 끄기", p)
        }
        "W-20" => (
            "NetBIOS over TCP/IP 끄기",
            vec!["켜져 있는 모든 네트워크 어댑터에서 NetBIOS over TCP/IP 를 끕니다.".into(), "이 서버를 NetBIOS 이름으로 찾는 옛 프로그램이 있으면 접속하지 못합니다. IP 주소와 DNS 이름은 그대로입니다.".into()],
        ),
        "W-28" => ("원격 데스크톱 암호화 수준 올리기", vec!["MinEncryptionLevel(정책) → 2".into()]),
        "W-36" => {
            let now = num(&facts["rdp"]["idle"]).filter(|v| *v > 0).map(|ms| ms / 60_000);
            params.push(param("MaxIdleMinutes", "유휴 세션을 끊기까지", "분", 30, now, true));
            ("유휴 원격 세션 끊기", vec!["원격 데스크톱 세션이 {MaxIdleMinutes}분 동안 놀면 끊깁니다. 새 세션부터 적용됩니다.".into()])
        }
        "W-40" => {
            let mut p = Vec::new();
            let dc = facts["os"]["role"].as_i64().is_some_and(|r| r >= 4);
            for (id, want, name) in AUDIT {
                let now = num(&facts["audit"][*id]).unwrap_or(0);
                if (*id != "0CCE923B" || dc) && now & want != *want {
                    args.push(format!("audit:{id}"));
                    p.push(format!("감사 켜기: {name} ({})", if *want == 3 { "성공·실패" } else { "실패" }));
                }
            }
            if p.is_empty() {
                return Vec::new();
            }
            p.push("보안 로그에 기록이 더 많이 쌓입니다.".into());
            ("감사 정책 켜기", p)
        }
        "W-42" => {
            let smallest = facts["eventlogs"].as_array().and_then(|l| l.iter().filter_map(|x| num(&x["max"])).min()).map(|b| b / (1024 * 1024));
            params.push(param("LogMaxMB", "로그 최대 크기", "MB", 20, smallest, false));
            ("이벤트 로그 크기 늘리기", vec!["{LogMaxMB}MB 보다 작은 Application·Security·System 로그의 최대 크기를 {LogMaxMB}MB 로 늘립니다. (줄이지는 않습니다)".into()])
        }
        "W-47" => {
            params.push(param("InactivityTimeoutSecs", "컴퓨터를 쓰지 않으면 잠그기까지", "초", 600, num(&reg["InactivityTimeoutSecs"]), true));
            ("화면 자동 잠금 켜기", vec!["{InactivityTimeoutSecs}초 동안 입력이 없으면 화면이 잠깁니다. 서버를 다시 시작한 뒤부터 적용됩니다.".into()])
        }
        "W-48" => ("로그인해야 끌 수 있게", vec![line("ShutdownWithoutLogon", "0")]),
        "W-49" => ("원격 종료를 관리자만", vec!["'원격 시스템에서 강제로 종료' 권한에 Administrators 만 남깁니다.".into()]),
        "W-50" => ("감사 실패 시 종료 끄기", vec![line("CrashOnAuditFail", "0")]),
        "W-51" => ("익명 열거 막기", vec![line("RestrictAnonymous", "1"), line("RestrictAnonymousSAM", "1"), "익명 연결에 기대는 옛 장비·프로그램(스캐너 등)은 목록을 받지 못합니다.".into()]),
        "W-52" => (
            "자동 로그인 끄기",
            vec![line("AutoAdminLogon", "0"), "레지스트리에 저장된 자동 로그인 비밀번호(DefaultPassword)를 지웁니다. 지운 비밀번호는 되돌릴 수 없습니다.".into(), "자동 로그인으로 프로그램을 띄우는 서버(키오스크 등)는 다시 시작하면 로그인 화면에서 멈춥니다.".into()],
        ),
        "W-53" => ("이동식 매체를 관리자만", vec![line("AllocateDASD", "0")]),
        "W-54" => (
            "DoS 방어 값 넣기",
            vec![line("SynAttackProtect", "1"), line("EnableDeadGWDetect", "0"), line("KeepAliveTime", "300000"), line("NoNameReleaseOnDemand", "1"), "서버를 다시 시작한 뒤부터 적용됩니다.".into()],
        ),
        "W-55" => ("프린터 드라이버 설치 제한", vec![line("AddPrinterDrivers", "1")]),
        "W-56" => ("SMB 세션 끊기 설정", vec![line("EnableForcedLogoff", "1"), line("AutoDisconnect", "15")]),
        "W-57" => ("로그온 경고문 넣기", vec!["로그인 화면에 아래 경고문을 보입니다. 로그인할 때 '확인' 을 한 번 눌러야 합니다.".into(), format!("> {NOTICE_TITLE}"), format!("> {NOTICE_TEXT}")]),
        "W-59" => {
            params.push(param("LmCompatibilityLevel", "LAN Manager 인증 수준", "", 3, num(&reg["LmCompatibilityLevel"]), false));
            ("NTLMv2 만 쓰기", vec!["수준 {LmCompatibilityLevel} 로 정합니다. 3 은 NTLMv2 만 보내고, 5 는 옛 LM·NTLM 접속을 거절합니다.".into()])
        }
        "W-60" => ("보안 채널 암호화·서명 켜기", vec![line("RequireSignOrSeal", "1"), line("SealSecureChannel", "1"), line("SignSecureChannel", "1")]),
        _ => return Vec::new(),
    };
    preview.push("바꾸다가 실패하면 원래 값으로 되돌립니다. 그룹 정책이 있는 서버에서는 정책이 다시 덮어쓸 수 있습니다.".into());
    for p in &params {
        args.push(format!("{}={}", p.name, p.recommended));
    }
    vec![Remedy { kind: "win".into(), args, label: label.into(), preview, params, file: String::new() }]
}

/// The helpers every fix uses. Each change notes what was there first, so that a failure can be undone.
const PRELUDE: &str = r#"$ErrorActionPreference = 'Stop'
$done = New-Object System.Collections.ArrayList
$undo = New-Object System.Collections.ArrayList
function Note($n, $b, $a) { $x = @{ name = [string]$n; before = $null; after = $null }; if ($null -ne $b) { $x.before = (@($b) -join ',') }; if ($null -ne $a) { $x.after = (@($a) -join ',') }; [void]$done.Add($x) }
function Run($exe, $argv) { $ErrorActionPreference = 'Continue'; $script:said = (& $exe @argv 2>&1 | ForEach-Object { [string]$_ }) -join ' '; $LASTEXITCODE }
function Temp-Base { Join-Path $env:TEMP ('ess-' + [guid]::NewGuid().ToString('N')) }
function Set-Reg($key, $name, $value, $type) {
  $had = $false; $old = $null; $was = $type
  $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
  if ($item -and (@($item.GetValueNames()) -contains $name)) { $had = $true; $old = $item.GetValue($name, $null, 'DoNotExpandEnvironmentNames'); $was = [string]$item.GetValueKind($name) }
  if (-not $item) { New-Item -Path $key -Force | Out-Null }
  [void]$undo.Add(@{ kind = 'reg'; key = $key; name = $name; had = $had; old = $old; type = $was })
  New-ItemProperty -LiteralPath $key -Name $name -Value $value -PropertyType $type -Force | Out-Null
  Note $name $old $value
}
function Read-Pol {
  $tmp = (Temp-Base) + '.inf'
  try {
    $null = Run 'secedit.exe' @('/export', '/cfg', $tmp, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
    if (-not (Test-Path -LiteralPath $tmp)) { throw 'ESS-SECEDIT' }
    $h = @{}
    foreach ($line in Get-Content -LiteralPath $tmp) { if ($line -match '^\s*([A-Za-z]\w*)\s*=\s*(.*?)\s*$') { $h[$matches[1]] = $matches[2].Trim('"') } }
    $h
  } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
function Write-Pol($section, $values) {
  $base = Temp-Base
  $lines = @('[Unicode]', 'Unicode=yes', "[$section]") + @($values.Keys | ForEach-Object { "$_ = $($values[$_])" }) + @('[Version]', 'signature="$CHICAGO$"', 'Revision=1')
  $area = 'SECURITYPOLICY'; if ($section -ne 'System Access') { $area = 'USER_RIGHTS' }
  try {
    Set-Content -LiteralPath "$base.inf" -Value $lines -Encoding Unicode
    $null = Run 'secedit.exe' @('/configure', '/db', "$base.sdb", '/cfg', "$base.inf", '/areas', $area, '/quiet')
  } finally { foreach ($x in '.inf', '.sdb', '.jfm') { Remove-Item -LiteralPath "$base$x" -Force -ErrorAction SilentlyContinue } }
}
function Canon($v) { (([string]$v) -split ',' | ForEach-Object { $_.Trim() } | Sort-Object) -join ',' }
function Set-Pol($section, $new) {
  $before = Read-Pol
  $old = [ordered]@{}
  foreach ($k in @($new.Keys)) { if ($before.ContainsKey($k)) { $old[$k] = $before[$k] } }
  [void]$undo.Add(@{ kind = 'pol'; section = $section; old = $old })
  Write-Pol $section $new
  $after = Read-Pol
  foreach ($k in @($new.Keys)) {
    if ((Canon $after[$k]) -ne (Canon $new[$k])) { throw "ESS-POLICY:$k" }
    Note $k $before[$k] $after[$k]
  }
}
function Stop-Svc($name) {
  $s = Get-CimInstance Win32_Service -Filter "Name='$name'"
  if (-not $s) { return }
  [void]$undo.Add(@{ kind = 'svc'; name = $name; mode = [string]$s.StartMode; state = [string]$s.State })
  Set-Service -Name $name -StartupType Disabled
  if ($s.State -eq 'Running') { Stop-Service -Name $name -Force }
  Note $name "$($s.State)/$($s.StartMode)" 'Stopped/Disabled'
}
function Read-Audit {
  $tmp = (Temp-Base) + '.csv'
  try {
    $null = Run 'auditpol.exe' @('/backup', "/file:$tmp")
    if (-not (Test-Path -LiteralPath $tmp)) { throw 'ESS-AUDITPOL' }
    $h = @{}
    foreach ($line in Get-Content -LiteralPath $tmp) { if ($line -match '\{(0CCE[0-9A-Fa-f]{4})-[0-9A-Fa-f-]+\}.*,(\d)\s*$') { $h[$matches[1].ToUpper()] = [int]$matches[2] } }
    $h
  } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
function Set-Audit($id, $want) {
  $now = [int](Read-Audit)[$id]
  $guid = "{$id-69AE-11D9-BED3-505054503030}"
  $on = @("/subcategory:$guid"); $off = @("/subcategory:$guid")
  if (($want -band 1) -and -not ($now -band 1)) { $on += '/success:enable'; $off += '/success:disable' }
  if (($want -band 2) -and -not ($now -band 2)) { $on += '/failure:enable'; $off += '/failure:disable' }
  if ($on.Count -eq 1) { return }
  [void]$undo.Add(@{ kind = 'audit'; argv = @('/set') + $off })
  if ((Run 'auditpol.exe' (@('/set') + $on)) -ne 0) { throw "ESS-AUDIT:$id" }
  Note "audit $id" $now ($now -bor $want)
}
function Undo-One($u) {
  switch ($u.kind) {
    'reg' { if ($u.had) { New-ItemProperty -LiteralPath $u.key -Name $u.name -Value $u.old -PropertyType $u.type -Force | Out-Null } else { Remove-ItemProperty -LiteralPath $u.key -Name $u.name -ErrorAction SilentlyContinue } }
    'pol' { if ($u.old.Count) { Write-Pol $u.section $u.old } }
    'svc' { $m = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[$u.mode]; if ($m) { Set-Service -Name $u.name -StartupType $m }; if ($u.state -eq 'Running') { Start-Service -Name $u.name } }
    'audit' { if ((Run 'auditpol.exe' $u.argv) -ne 0) { throw 'ESS-AUDIT' } }
    'share' { if ((Run 'net.exe' @('share', "$($u.name)=$($u.path)")) -ne 0) { throw "ESS-SHARE:$($u.name) $script:said" } }
    'flags' { $x = [ADSI]$u.path; $x.psbase.Properties['UserFlags'].Value = $u.old; $x.psbase.CommitChanges() }
    'log' { if ((Run 'wevtutil.exe' @('sl', $u.name, "/ms:$($u.old)")) -ne 0) { throw 'ESS-LOG' } }
    'netbios' { $a = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "Index=$($u.index)"; $null = Invoke-CimMethod -InputObject $a -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]$u.old } }
  }
}
$out = @{ ok = $true; undone = $true; error = $null; changes = @(); why = '' }
try {
"#;

const EPILOGUE: &str = r#"} catch {
  $out.ok = $false
  $out.error = [string]$_.Exception.Message
  for ($i = $undo.Count - 1; $i -ge 0; $i--) { try { Undo-One $undo[$i] } catch { $out.undone = $false; $out.why += [string]$_.Exception.Message + '; ' } }
}
$out.touched = $undo.Count
$out.changes = @($done.ToArray())
$out | ConvertTo-Json -Depth 4 -Compress
"#;

/// Removing the default shares. A drive share can be made again if a later step fails; `ADMIN$` cannot (Windows only
/// makes it when the Server service starts), so it goes last, when nothing is left that could fail.
const ADMIN_SHARES: &str = r#"$shares = @(Get-CimInstance Win32_Share | Where-Object { [long]$_.Type -band 2147483648 })
foreach ($s in @($shares | Where-Object { $_.Name -match '^[A-Za-z]\$$' })) {
  if ((Run 'net.exe' @('share', [string]$s.Name, '/delete', '/y')) -ne 0) { throw "ESS-SHARE:$($s.Name) $script:said" }
  [void]$undo.Add(@{ kind = 'share'; name = [string]$s.Name; path = [string]$s.Path })
  Note $s.Name $s.Path $null
}
# ADMIN$ last
foreach ($s in @($shares | Where-Object { $_.Name -eq 'ADMIN$' })) {
  if ((Run 'net.exe' @('share', 'ADMIN$', '/delete', '/y')) -ne 0) { throw "ESS-SHARE:ADMIN$ $script:said" }
  Note $s.Name $s.Path $null
}
"#;

/// The PowerShell for one fix, or why it cannot be done. `args` = the item's code, then what it needs.
pub(crate) fn script(args: &[String]) -> Result<String, String> {
    let code = args.first().map(String::as_str).unwrap_or("");
    let bad = || "알 수 없는 요청입니다".to_string();
    let mut values: Vec<(&str, u32)> = Vec::new();
    let mut services: Vec<&str> = Vec::new();
    let mut audits: Vec<(&str, i64)> = Vec::new();
    for a in args.iter().skip(1) {
        if let Some(name) = a.strip_prefix("svc:") {
            services.push(SERVICES.iter().find(|s| s.0 == name).ok_or_else(bad)?.0);
        } else if let Some(id) = a.strip_prefix("audit:") {
            let x = AUDIT.iter().find(|x| x.0 == id).ok_or_else(bad)?;
            audits.push((x.0, x.1));
        } else {
            let (name, v) = a.split_once('=').ok_or_else(bad)?;
            let r = RANGES.iter().find(|r| r.0 == name).ok_or_else(bad)?;
            let n: u32 = v.parse().map_err(|_| format!("{name}: 숫자가 아닙니다"))?;
            if !(r.1..=r.2).contains(&n) {
                return Err(format!("{name} 은(는) {} ~ {} 사이여야 합니다", r.1, r.2));
            }
            values.push((r.0, n));
        }
    }
    let get = |name: &str| values.iter().find(|v| v.0 == name).map(|v| v.1).ok_or_else(bad);
    let reg = |key: &str, name: &str, value: &str, kind: &str| format!("Set-Reg '{key}' '{name}' {value} '{kind}'\n");
    let dword = |key: &str, name: &str, value: u32| reg(key, name, &value.to_string(), "DWord");
    let pol = |values: &[(&str, u32)]| format!("Set-Pol 'System Access' ([ordered]@{{ {} }})\n", values.iter().map(|(k, v)| format!("{k} = '{v}'")).collect::<Vec<_>>().join("; "));
    let right = |name: &str, value: &str| format!("Set-Pol 'Privilege Rights' ([ordered]@{{ {name} = {value} }})\n");
    let body = match code {
        "W-02" => r#"$c = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
$g = @($c.psbase.Children | Where-Object { $_.psbase.SchemaClassName -eq 'User' } | Where-Object { (New-Object Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$_.psbase.Properties['objectSid'].Value), 0).Value.EndsWith('-501') })[0]
$flags = [int]$g.psbase.Properties['UserFlags'].Value
[void]$undo.Add(@{ kind = 'flags'; path = [string]$g.psbase.Path; old = $flags })
$g.psbase.Properties['UserFlags'].Value = $flags -bor 2
$g.psbase.CommitChanges()
Note ([string]$g.psbase.Name) 'enabled' 'disabled'
"#
        .to_string(),
        "W-04" => format!(
            "$extra = [ordered]@{{ LockoutBadCount = '{}' }}\nif ([int](Read-Pol)['LockoutBadCount'] -eq 0) {{ $extra.ResetLockoutCount = '60'; $extra.LockoutDuration = '60' }}\nSet-Pol 'System Access' $extra\n",
            get("LockoutBadCount")?
        ),
        "W-05" => pol(&[("ClearTextPassword", 0)]),
        "W-07" => dword(LSA, "EveryoneIncludesAnonymous", 0),
        "W-08" => {
            let (d, r) = (get("LockoutDuration")?, get("ResetLockoutCount")?);
            if r > d {
                return Err("초기화 시간(ResetLockoutCount)은 잠금 기간(LockoutDuration)보다 길 수 없습니다".into());
            }
            pol(&[("ResetLockoutCount", r), ("LockoutDuration", d)])
        }
        "W-09" => {
            let (len, max, min, hist) = (get("MinimumPasswordLength")?, get("MaximumPasswordAge")?, get("MinimumPasswordAge")?, get("PasswordHistorySize")?);
            if min >= max {
                return Err("최소 사용 기간은 최대 사용 기간보다 짧아야 합니다".into());
            }
            // the account ESS logs in with must not become expired by this
            format!(
                "$me = [ADSI]\"WinNT://$env:COMPUTERNAME/$env:USERNAME,user\"\nif (-not ([int]$me.psbase.Properties['UserFlags'].Value -band 65536)) {{ $age = [math]::Floor([long]$me.psbase.Properties['PasswordAge'].Value / 86400); if ($age -ge {max}) {{ throw \"ESS-AGE:$age\" }} }}\n{}",
                pol(&[("PasswordComplexity", 1), ("MinimumPasswordLength", len), ("MaximumPasswordAge", max), ("MinimumPasswordAge", min), ("PasswordHistorySize", hist)])
            )
        }
        "W-10" => dword(SYSTEM_POLICY, "DontDisplayLastUserName", 1),
        "W-11" => format!(
            "$keep = @(([string](Read-Pol)['SeInteractiveLogonRight']) -split ',' | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ -eq '*S-1-5-17' -or $_ -match 'IUSR' }})\n{}",
            right("SeInteractiveLogonRight", "((@('*S-1-5-32-544') + $keep) -join ',')")
        ),
        "W-12" => pol(&[("LSAAnonymousNameLookup", 0)]),
        "W-13" => dword(LSA, "LimitBlankPasswordUse", 1),
        "W-15" => dword(CRYPTO_POLICY, "ForceKeyProtection", 2),
        "W-17" => format!("{}{ADMIN_SHARES}", dword(SERVER_PARAMS, "AutoShareServer", 0)),
        "W-18" | "W-34" | "W-44" => {
            if services.is_empty() {
                return Err(bad());
            }
            services.iter().map(|s| format!("Stop-Svc '{s}'\n")).collect()
        }
        "W-20" => r#"foreach ($a in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | Where-Object { $_.TcpipNetbiosOptions -ne 2 })) {
  [void]$undo.Add(@{ kind = 'netbios'; index = [int]$a.Index; old = [int]$a.TcpipNetbiosOptions })
  $r = Invoke-CimMethod -InputObject $a -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 }
  if ($r.ReturnValue -gt 1) { throw "ESS-NETBIOS:$($r.ReturnValue)" }
  Note $a.Description $a.TcpipNetbiosOptions 2
}
"#
        .to_string(),
        "W-28" => dword(TS_POLICY, "MinEncryptionLevel", 2),
        "W-36" => dword(TS_POLICY, "MaxIdleTime", get("MaxIdleMinutes")? * 60_000),
        "W-40" => {
            if audits.is_empty() {
                return Err(bad());
            }
            audits.iter().map(|(id, want)| format!("Set-Audit '{id}' {want}\n")).collect()
        }
        "W-42" => format!(
            "$want = [long]{} * 1MB\nforeach ($l in @(Get-WinEvent -ListLog Application, Security, System)) {{\n  if ($l.MaximumSizeInBytes -ge $want) {{ continue }}\n  [void]$undo.Add(@{{ kind = 'log'; name = [string]$l.LogName; old = [long]$l.MaximumSizeInBytes }})\n  if ((Run 'wevtutil.exe' @('sl', [string]$l.LogName, \"/ms:$want\")) -ne 0) {{ throw \"ESS-LOG:$($l.LogName)\" }}\n  Note $l.LogName $l.MaximumSizeInBytes $want\n}}\n",
            get("LogMaxMB")?
        ),
        "W-47" => dword(SYSTEM_POLICY, "InactivityTimeoutSecs", get("InactivityTimeoutSecs")?),
        "W-48" => dword(SYSTEM_POLICY, "ShutdownWithoutLogon", 0),
        "W-49" => right("SeRemoteShutdownPrivilege", "'*S-1-5-32-544'"),
        "W-50" => dword(LSA, "CrashOnAuditFail", 0),
        "W-51" => dword(LSA, "RestrictAnonymous", 1) + &dword(LSA, "RestrictAnonymousSAM", 1),
        // the stored password is removed and never read, so it cannot be put back (the screen says so)
        "W-52" => format!(
            "{}if (@((Get-Item -LiteralPath '{WINLOGON}').GetValueNames()) -contains 'DefaultPassword') {{ Remove-ItemProperty -LiteralPath '{WINLOGON}' -Name DefaultPassword; Note 'DefaultPassword' '(set)' $null }}\n",
            reg(WINLOGON, "AutoAdminLogon", "'0'", "String")
        ),
        "W-53" => reg(WINLOGON, "AllocateDASD", "'0'", "String"),
        "W-54" => dword(TCPIP, "SynAttackProtect", 1) + &dword(TCPIP, "EnableDeadGWDetect", 0) + &dword(TCPIP, "KeepAliveTime", 300_000) + &dword(NETBT, "NoNameReleaseOnDemand", 1),
        "W-55" => dword(PRINT, "AddPrinterDrivers", 1),
        "W-56" => dword(SERVER_PARAMS, "EnableForcedLogoff", 1) + &dword(SERVER_PARAMS, "AutoDisconnect", 15),
        // a text that is already there is left as it is
        "W-57" => format!(
            "$p = Get-ItemProperty -LiteralPath '{SYSTEM_POLICY}'\nif (-not ([string]$p.legalnoticecaption).Trim()) {{ {} }}\nif (-not ([string]$p.legalnoticetext).Trim()) {{ {} }}\n",
            reg(SYSTEM_POLICY, "legalnoticecaption", &format!("'{NOTICE_TITLE}'"), "String").trim_end(),
            reg(SYSTEM_POLICY, "legalnoticetext", &format!("'{NOTICE_TEXT}'"), "String").trim_end()
        ),
        "W-59" => dword(LSA, "LmCompatibilityLevel", get("LmCompatibilityLevel")?),
        "W-60" => dword(NETLOGON, "RequireSignOrSeal", 1) + &dword(NETLOGON, "SealSecureChannel", 1) + &dword(NETLOGON, "SignSecureChannel", 1),
        _ => return Err(bad()),
    };
    Ok(format!("{PRELUDE}{body}{EPILOGUE}"))
}

/// Why it failed, in the user's words. The script throws `ESS-…` codes so that the server's language does not matter.
fn reason(message: &str) -> String {
    if let Some(days) = message.strip_prefix("ESS-AGE:") {
        return format!("ESS 의 접속 계정은 비밀번호를 바꾼 지 {days}일이 지나, 이 값을 적용하면 바로 만료됩니다. 비밀번호를 먼저 바꾸거나 그 계정을 '암호 사용 기간 제한 없음' 으로 해 주세요.");
    }
    if let Some(name) = message.strip_prefix("ESS-POLICY:") {
        return format!("보안 정책 {name} 값이 적용되지 않았습니다. 그룹 정책이 덮어쓰고 있을 수 있습니다.");
    }
    message.to_string()
}

/// What the server answered, as the report of a change.
fn outcome(code: &str, answer: &Value) -> ChangeReport {
    let value = |v: &Value| v.as_str().map_or("(없음)".to_string(), str::to_string);
    // a value that was already right is not a change
    let changes: Vec<String> = answer["changes"].as_array().map(|c| c.iter().filter(|x| x["before"] != x["after"]).map(|x| format!("{}: {} → {}", value(&x["name"]), value(&x["before"]), value(&x["after"]))).collect()).unwrap_or_default();
    if answer["ok"] == true {
        if changes.is_empty() {
            return report(ChangeOutcome::NotApplied, "바꿀 것이 없었습니다. 다시 점검해 주세요.");
        }
        let restart = if ["W-47", "W-54", "W-56"].contains(&code) { "\n서버를 다시 시작해야 반영될 수 있습니다." } else { "" };
        return report(ChangeOutcome::Applied, format!("바꾼 값 (이전 → 지금)\n{}{restart}", changes.join("\n")));
    }
    let why = reason(answer["error"].as_str().unwrap_or(""));
    if answer["touched"].as_i64() == Some(0) {
        report(ChangeOutcome::NotApplied, why)
    } else if answer["undone"] == true {
        report(ChangeOutcome::RolledBack, format!("{why}\n바꾸던 값은 원래대로 되돌렸습니다."))
    } else {
        let stuck = answer["why"].as_str().unwrap_or("");
        report(ChangeOutcome::AutoRestorePending, format!("{why}\n원래대로 되돌리지 못한 값이 있을 수 있습니다. 서버에서 확인해 주세요. {stuck}\n{}", changes.join("\n")))
    }
}

/// Apply one fix offered by the report. `args` = the remedy's `args` with the chosen values.
pub fn windows_fix(host: &str, user: &str, password: &str, args: &[String]) -> Result<ChangeReport, String> {
    fix_on(ess_core::winrm::WINRM_PORT, host, user, password, args)
}

pub(crate) fn fix_on(port: u16, host: &str, user: &str, password: &str, args: &[String]) -> Result<ChangeReport, String> {
    let script = script(args)?;
    let code = args[0].as_str();
    // turning NetBIOS off would cut a connection that finds the server by its NetBIOS name
    if code == "W-20" && !(host.contains('.') || host.contains(':')) {
        return Ok(report(ChangeOutcome::NotApplied, "ESS 가 이 서버를 짧은 이름으로 접속하고 있어, NetBIOS 를 끄면 접속이 끊길 수 있습니다. 서버 편집에서 IP 주소로 바꾼 뒤 다시 해 주세요."));
    }
    Ok(match ess_core::winrm::run_script_on(host, port, user, password, &script) {
        Ok(answer) => outcome(code, &answer),
        // nothing was sent: the server was not reached, or did not let us in
        Err(e) if matches!(e.kind, "unreachable" | "untrusted" | "denied" | "unsupported") => report(ChangeOutcome::NotApplied, format!("접속하지 못해 바꾸지 않았습니다. {}", e.message)),
        Err(e) => report(ChangeOutcome::AutoRestorePending, format!("서버의 답을 받지 못해 바뀌었는지 확인하지 못했습니다. 다시 점검해 주세요. {}", e.message)),
    })
}

#[cfg(test)]
#[path = "winfix_tests.rs"]
mod tests;
