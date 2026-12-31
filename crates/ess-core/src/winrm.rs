//! Windows 원격 관리 (WinRM): read and manage a Windows server without installing anything on it.
//!
//! ESS speaks no WinRM of its own. It starts the Windows PowerShell that is part of this PC and lets its
//! `Invoke-Command` do the connection. The address, the account, the password and the script go in through standard
//! input (never on a command line, where other programs could read them); one marked line of JSON comes back.
//! The queries here only read (the security report's script writes two temporary files, the only way Windows exports
//! its policy, and removes them). What changes a server is built in `ess-ssh` (`winfix.rs`, `winfw.rs`) from a fixed
//! set of actions and run through [`run_script`].
//!
//! A PC that is not in the same domain as the server must list it under WinRM's `TrustedHosts` first
//! ([`trust_host`], which asks for administrator rights once per server).

use crate::rdp::host_is_sane;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// WinRM over HTTP, the listener `Enable-PSRemoting` makes. The messages are encrypted by the login (Negotiate).
pub const WINRM_PORT: u16 = 5985;

/// What to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query {
    Status,
    Accounts,
    /// The facts the security report is judged from (`winaudit.ps1`).
    Audit,
}

impl Query {
    pub fn parse(s: &str) -> Option<Query> {
        match s {
            "status" => Some(Query::Status),
            "accounts" => Some(Query::Accounts),
            "audit" => Some(Query::Audit),
            _ => None,
        }
    }

    fn script(self) -> &'static str {
        match self {
            Query::Status => STATUS_SCRIPT,
            Query::Accounts => ACCOUNTS_SCRIPT,
            Query::Audit => AUDIT_SCRIPT,
        }
    }
}

/// Why it did not work, sorted so that the screen can say what to do about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WinError {
    /// "unreachable" | "untrusted" | "denied" | "timeout" | "unsupported" | "other"
    pub kind: &'static str,
    pub message: String,
    /// The script had been handed to the server when this went wrong. It may have run, all of it (the server finishes a
    /// script even when the connection is lost).
    #[serde(skip)]
    pub sent: bool,
}

fn fail(kind: &'static str, message: impl Into<String>) -> WinError {
    WinError { kind, message: message.into(), sent: false }
}

/// Runs on this PC. Only single quotes: it is one argument of `powershell.exe -Command`.
const BOOTSTRAP: &str = r"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Out-Line($s) { $b = [Text.Encoding]::UTF8.GetBytes($s); $o = [Console]::OpenStandardOutput(); $o.Write($b, 0, $b.Length); $o.Flush() }
try {
  $in = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json
  $sec = New-Object Security.SecureString
  foreach ($c in ([string]$in.password).ToCharArray()) { $sec.AppendChar($c) }
  $cred = New-Object Management.Automation.PSCredential -ArgumentList ([string]$in.user), $sec
  $opt = New-PSSessionOption -OpenTimeout 20000 -OperationTimeout 120000 -CancelTimeout 5000
  $s = New-PSSession -ComputerName ([string]$in.host) -Port ([int]$in.port) -Credential $cred -Authentication Negotiate -SessionOption $opt
  try {
    Out-Line ('ESSWIN-SENT' + [char]10)
    $r = Invoke-Command -Session $s -ScriptBlock ([ScriptBlock]::Create([string]$in.script))
    Out-Line ('ESSWIN-OK ' + [string]($r | Select-Object -Last 1) + [char]10)
  } finally { Remove-PSSession -Session $s -ErrorAction SilentlyContinue }
} catch {
  $e = $_
  $o = @{ id = [string]$e.FullyQualifiedErrorId; code = 0; message = [string]$e.Exception.Message }
  if ($e.Exception -is [System.Management.Automation.Remoting.PSRemotingTransportException]) { $o.code = [int]$e.Exception.ErrorCode }
  Out-Line ('ESSWIN-ERR ' + ($o | ConvertTo-Json -Compress))
}";

/// Runs on the server (PowerShell 3 or newer: Windows Server 2012 and later). A part that fails is reported in `errors`
/// and the rest is still read.
const STATUS_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$r = @{}
$errs = New-Object System.Collections.ArrayList
function Add-Err($n, $e) { [void]$errs.Add(@{ section = $n; message = [string]$e.Exception.Message }) }
try {
  $o = Get-CimInstance Win32_OperatingSystem
  $c = Get-CimInstance Win32_ComputerSystem
  $r.os = @{ name = [string]$env:COMPUTERNAME; caption = ([string]$o.Caption).Trim(); version = [string]$o.Version; uptime = [long]((Get-Date) - $o.LastBootUpTime).TotalSeconds; mem_total = [long]$o.TotalVisibleMemorySize * 1024; mem_free = [long]$o.FreePhysicalMemory * 1024; domain = [bool]$c.PartOfDomain }
} catch { Add-Err 'os' $_ }
try {
  $p = @(Get-CimInstance Win32_Processor)
  $r.cpu = @{ name = ([string]$p[0].Name).Trim(); cores = [int]($p | Measure-Object NumberOfLogicalProcessors -Sum).Sum; load = [int]($p | Measure-Object LoadPercentage -Average).Average }
} catch { Add-Err 'cpu' $_ }
try { $r.disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { @{ id = [string]$_.DeviceID; label = [string]$_.VolumeName; size = [long]$_.Size; free = [long]$_.FreeSpace } }) } catch { Add-Err 'disks' $_ }
try { $r.ips = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object { $_.IPAddress } | ForEach-Object { [string]$_ }) } catch { Add-Err 'ips' $_ }
try { $r.procs = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 | ForEach-Object { @{ name = [string]$_.ProcessName; pid = [int]$_.Id; mem = [long]$_.WorkingSet64 } }) } catch { Add-Err 'procs' $_ }
try { $r.stopped = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | ForEach-Object { @{ name = [string]$_.Name; display = [string]$_.DisplayName } }) } catch { Add-Err 'services' $_ }
$r.errors = @($errs.ToArray())
$r | ConvertTo-Json -Depth 5 -Compress
"#;

/// Local accounts through ADSI, which every Windows Server has (`Get-LocalUser` is only in 2016 and newer). The
/// administrators group is found by its number, because its name depends on the language of the server.
const ACCOUNTS_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$admins = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
$c = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
$list = @($c.psbase.Children | Where-Object { $_.psbase.SchemaClassName -eq 'User' } | ForEach-Object {
  $user = $_
  $p = $user.psbase.Properties
  $flags = 0; try { $flags = [int]$p['UserFlags'].Value } catch { }
  $groups = @()
  try { $groups = @($user.psbase.Invoke('Groups') | ForEach-Object { [string]$_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) } catch { }
  $last = $null; try { $v = $p['LastLogin'].Value; if ($v) { $last = ([datetime]$v).ToString('yyyy-MM-dd HH:mm') } } catch { }
  $days = $null; try { $v = $p['PasswordAge'].Value; if ($v -ne $null) { $days = [int][math]::Floor([long]$v / 86400) } } catch { }
  $sid = ''; try { $sid = (New-Object Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$p['objectSid'].Value), 0).Value } catch { }
  @{ name = [string]$user.psbase.Name; description = [string]$p['Description'].Value; disabled = [bool]($flags -band 2); locked = [bool]($flags -band 16); no_password_needed = [bool]($flags -band 32); no_expire = [bool]($flags -band 65536); builtin_admin = $sid.EndsWith('-500'); admin = [bool]($groups -contains $admins); groups = $groups; last_login = $last; password_days = $days }
})
@{ accounts = $list; admin_group = $admins; errors = @() } | ConvertTo-Json -Depth 5 -Compress
"#;

/// The facts of the security report. Judged in `ess-ssh` (`winaudit.rs`), next to the Linux report.
const AUDIT_SCRIPT: &str = include_str!("winaudit.ps1");

/// Sort what PowerShell said. Its texts are in the language of the PC, so the error's id and number decide.
fn classify(id: &str, code: i64, message: &str) -> WinError {
    let has = |w: &str| id.contains(w);
    let kind = if has("AccessDenied") || has("LogonFailure") || code == 5 || code == 1326 {
        "denied"
    } else if has("ServerNotTrusted") || message.contains("TrustedHosts") {
        "untrusted"
    } else if has("OperationTimeout") {
        "timeout"
    } else if has("NetworkPathNotFound") || has("CannotConnect") || has("ComputerNotFound") {
        "unreachable"
    } else {
        "other"
    };
    let text: String = message.trim().chars().take(600).collect();
    fail(kind, if kind == "other" { format!("{text} [{id}]") } else { text })
}

/// The marked lines in what PowerShell printed. `timed_out`: it had to be stopped.
fn read_answer(out: &str, timed_out: bool) -> Result<Value, WinError> {
    let mut sent = false;
    let answer = || -> Option<Result<Value, WinError>> {
        for line in out.lines() {
            let line = line.trim_start_matches('\u{feff}').trim();
            if line == "ESSWIN-SENT" {
                sent = true;
            } else if let Some(json) = line.strip_prefix("ESSWIN-OK ") {
                return Some(serde_json::from_str::<Value>(json).ok().filter(Value::is_object).ok_or_else(|| fail("other", "서버의 응답을 읽지 못했습니다")));
            } else if let Some(json) = line.strip_prefix("ESSWIN-ERR ") {
                return Some(Err(match serde_json::from_str::<Value>(json) {
                    Ok(v) => classify(v["id"].as_str().unwrap_or(""), v["code"].as_i64().unwrap_or(0), v["message"].as_str().unwrap_or("")),
                    Err(_) => fail("other", "PowerShell 의 오류를 읽지 못했습니다"),
                }));
            }
        }
        None
    }();
    answer
        .unwrap_or_else(|| Err(if timed_out { fail("timeout", "시간 안에 끝나지 않았습니다") } else { fail("other", "PowerShell 이 답을 주지 않았습니다") }))
        .map_err(|e| WinError { sent, ..e })
}

/// Is something listening there? Says so quickly and plainly, before PowerShell spends its own long time-outs.
fn port_open(host: &str, port: u16) -> Result<(), WinError> {
    let addrs = (host, port).to_socket_addrs().map_err(|_| fail("unreachable", format!("{host} 의 주소를 찾지 못했습니다")))?;
    let mut last = format!("{host} 의 주소를 찾지 못했습니다");
    for a in addrs.take(4) {
        match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
            Ok(_) => return Ok(()),
            Err(e) => last = format!("{a} 에 연결할 수 없습니다 ({e})"),
        }
    }
    Err(fail("unreachable", last))
}

/// `Invoke-Command` and `TrustedHosts` want an IPv6 address in brackets.
fn win_host(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_string() }
}

fn powershell_path() -> String {
    // the full path, so that nothing else called powershell.exe on PATH can take its place
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
}

/// Run PowerShell with `script`, hand it `input` and wait at most `limit`. Returns (exit ok, stdout); the first is
/// `None` when it had to be stopped, and then stdout holds what it had printed until then.
fn powershell(script: &str, input: &[u8], limit: Duration) -> Result<(Option<bool>, String), WinError> {
    let mut cmd = Command::new(powershell_path());
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashing up
    }
    let mut child = cmd.spawn().map_err(|e| fail("other", format!("PowerShell 을 시작하지 못했습니다: {e}")))?;
    let mut stdin = child.stdin.take().expect("piped");
    let written = stdin.write_all(input);
    drop(stdin);
    let mut stdout = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = stdout.by_ref().take(4 * 1024 * 1024).read_to_end(&mut v);
        // anything past the limit is thrown away, so that the program never blocks on a full pipe
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        v
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s.success()),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    written.map_err(|e| fail("other", format!("PowerShell 에 값을 넘기지 못했습니다: {e}")))?;
    Ok((status, String::from_utf8_lossy(&out).into_owned()))
}

fn run_on(host: &str, port: u16, user: &str, password: &str, script: &str) -> Result<Value, WinError> {
    if !host_is_sane(host) {
        return Err(fail("other", "주소에 쓸 수 없는 글자가 있습니다"));
    }
    if !cfg!(windows) {
        return Err(fail("unsupported", "Windows 서버 관리는 Windows 용 ESS 에서만 쓸 수 있습니다 (PC 의 PowerShell 을 사용합니다)"));
    }
    port_open(host, port)?;
    let request = Zeroizing::new(
        serde_json::json!({ "host": win_host(host), "port": port, "user": user, "password": password, "script": script }).to_string(),
    );
    let input = Zeroizing::new(B64.encode(request.as_bytes()));
    let (status, out) = powershell(BOOTSTRAP, input.as_bytes(), Duration::from_secs(180))?;
    read_answer(&out, status.is_none())
}

/// Read `q` from the Windows server at `host` with a local account of that server.
pub fn run(host: &str, user: &str, password: &str, q: Query) -> Result<Value, WinError> {
    run_on(host, WINRM_PORT, user, password, q.script())
}

/// Run a script built by ESS itself (the report's fixes, see `ess-ssh` `winfix.rs`) on the server. It must print one
/// JSON object as its last output. Never pass it anything a person typed without checking it first.
pub fn run_script(host: &str, user: &str, password: &str, script: &str) -> Result<Value, WinError> {
    run_on(host, WINRM_PORT, user, password, script)
}

/// [`run_script`] on another port: the tests put a relay that breaks the connection in front of WinRM.
#[doc(hidden)]
pub fn run_script_on(host: &str, port: u16, user: &str, password: &str, script: &str) -> Result<Value, WinError> {
    run_on(host, port, user, password, script)
}

/// The script that adds one server to this PC's `TrustedHosts`, keeping what is there. `host` has passed
/// [`host_is_sane`], so it cannot end the quotes around it.
fn trust_script(host: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'
$h = '{}'
$was = (Get-Service WinRM).Status
if ($was -ne 'Running') {{ Start-Service WinRM }}
try {{
  $list = @(([string](Get-Item WSMan:\\localhost\\Client\\TrustedHosts).Value) -split ',' | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ }})
  if ($list -notcontains '*' -and $list -notcontains $h) {{ Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value (($list + $h) -join ',') -Force }}
}} finally {{ if ($was -ne 'Running') {{ Stop-Service WinRM }} }}",
        win_host(host)
    )
}

/// Add `host` to this PC's WinRM `TrustedHosts`. Windows asks for administrator approval.
pub fn trust_host(host: &str) -> Result<(), WinError> {
    if !host_is_sane(host) {
        return Err(fail("other", "주소에 쓸 수 없는 글자가 있습니다"));
    }
    if !cfg!(windows) {
        return Err(fail("unsupported", "Windows 용 ESS 에서만 할 수 있습니다"));
    }
    // the elevated PowerShell takes its script encoded, so no quoting can change it on the way (there is no secret in it)
    let utf16: Vec<u8> = trust_script(host).encode_utf16().flat_map(u16::to_le_bytes).collect();
    let start = format!(
        "$ErrorActionPreference = 'Stop'; try {{ $p = Start-Process -FilePath '{}' -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','{}' -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode }} catch {{ exit 3 }}",
        powershell_path().replace('\'', "''"),
        B64.encode(utf16)
    );
    match powershell(&start, b"", Duration::from_secs(180))? {
        (Some(true), _) => Ok(()),
        _ => Err(fail("other", "신뢰 대상에 등록하지 못했습니다. 관리자 승인 창에서 '예'를 눌렀는지 확인해 주세요.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_script_has_no_double_quotes_and_no_room_for_a_secret() {
        // it is one argument of `-Command`: a double quote would be re-read on the way
        assert!(!BOOTSTRAP.contains('"'));
        assert!(BOOTSTRAP.contains("[Console]::In.ReadToEnd()"));
    }

    #[test]
    fn answers_and_errors_are_read_from_the_marked_line() {
        let ok = read_answer("WARNING: noise\r\nESSWIN-SENT\nESSWIN-OK {\"accounts\":[],\"errors\":[]}\r\n", false).unwrap();
        assert!(ok["accounts"].is_array());
        assert_eq!(read_answer("ESSWIN-OK not json", false).unwrap_err().kind, "other");
        assert_eq!(read_answer("", false).unwrap_err().kind, "other");
        // whether the script had reached the server decides what may be said about a change
        let e = read_answer("", true).unwrap_err();
        assert_eq!((e.kind, e.sent), ("timeout", false));
        let e = read_answer("ESSWIN-SENT\n", true).unwrap_err();
        assert_eq!((e.kind, e.sent), ("timeout", true));
        let lost = read_answer("ESSWIN-SENT\nESSWIN-ERR {\"id\":\"CannotConnect\",\"code\":1,\"message\":\"x\"}", false).unwrap_err();
        assert_eq!((lost.kind, lost.sent), ("unreachable", true));
        // the answer counts even when closing the session afterwards hangs
        assert!(read_answer("ESSWIN-SENT\nESSWIN-OK {}\n", true).is_ok());
        let e = |id: &str, code: i64, msg: &str| {
            read_answer(&format!("ESSWIN-ERR {}", serde_json::json!({ "id": id, "code": code, "message": msg })), false).unwrap_err()
        };
        assert_eq!(e("AccessDenied,PSSessionStateBroken", 5, "액세스가 거부되었습니다").kind, "denied");
        assert_eq!(e("LogonFailure,PSSessionStateBroken", 1326, "x").kind, "denied");
        assert_eq!(e("ServerNotTrusted,PSSessionStateBroken", -2144108183, "x").kind, "untrusted");
        assert_eq!(e("x,PSSessionStateBroken", 1, "add the machine to the TrustedHosts list").kind, "untrusted");
        assert_eq!(e("CannotConnect,PSSessionStateBroken", 1, "x").kind, "unreachable");
        assert_eq!(e("WinRMOperationTimeout,PSSessionStateBroken", 1, "x").kind, "timeout");
        let other = e("Something", 0, "boom");
        assert_eq!((other.kind, other.message.as_str()), ("other", "boom [Something]"));
    }

    #[test]
    fn a_closed_port_is_said_quickly_and_a_bad_address_is_refused() {
        // a port that was just free: nothing listens on it
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert_eq!(port_open("127.0.0.1", port).unwrap_err().kind, "unreachable");
        assert_eq!(run("a'; calc", "u", "p", Query::Status).unwrap_err().kind, "other");
        assert_eq!(trust_host("x' ; calc").unwrap_err().kind, "other");
    }

    #[test]
    fn the_trusted_host_script_adds_only_that_address() {
        let s = trust_script("10.0.0.8");
        assert!(s.contains("$h = '10.0.0.8'") && s.contains("$list + $h"));
        assert!(trust_script("fe80::1").contains("$h = '[fe80::1]'"));
    }

    /// The real thing, on a Windows machine that has WinRM on (the CI job prepares it): an untrusted address is told
    /// apart, registering it works, the status and the accounts are read, and a wrong password is refused.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs a prepared Windows machine"]
    fn a_windows_server_is_read_over_winrm() {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let (addr, user, password) = (env("ESS_WINRM_TEST_ADDR"), env("ESS_WINRM_TEST_USER"), env("ESS_WINRM_TEST_PASSWORD"));

        let untrusted = run(&addr, &user, &password, Query::Status).unwrap_err();
        println!("before trust: {untrusted:?}");
        assert_eq!(untrusted.kind, "untrusted");
        trust_host(&addr).unwrap();
        trust_host(&addr).unwrap(); // twice does no harm

        let status = run(&addr, &user, &password, Query::Status).unwrap();
        println!("status: {status}");
        assert!(status["errors"].as_array().unwrap().is_empty(), "{status}");
        assert!(status["os"]["caption"].as_str().unwrap().contains("Windows"));
        assert!(status["os"]["mem_total"].as_i64().unwrap() > 0);
        assert!(!status["disks"].as_array().unwrap().is_empty());
        assert!(!status["procs"].as_array().unwrap().is_empty());
        assert!(status["ips"].is_array() && status["stopped"].is_array());

        let accounts = run(&addr, &user, &password, Query::Accounts).unwrap();
        println!("accounts: {accounts}");
        let list = accounts["accounts"].as_array().unwrap();
        let me = list.iter().find(|a| a["name"] == user.as_str()).expect("the test account is listed");
        assert_eq!((me["admin"].as_bool(), me["disabled"].as_bool(), me["builtin_admin"].as_bool()), (Some(true), Some(false), Some(false)));
        assert!(me["groups"].as_array().is_some_and(|g| !g.is_empty()));
        assert!(me["password_days"].as_i64() == Some(0), "{me}");
        assert!(list.iter().any(|a| a["builtin_admin"] == true), "the built-in Administrator is marked");

        let wrong = run(&addr, &user, "Not-the-password-1", Query::Status).unwrap_err();
        println!("wrong password: {wrong:?}");
        assert_eq!(wrong.kind, "denied");
        assert!(!wrong.message.contains(&password));
    }
}
