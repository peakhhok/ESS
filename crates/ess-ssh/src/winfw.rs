//! The firewall of a Windows server over WinRM: what is on, the inbound rules, what listens, and changes to them.
//!
//! A change follows the same order as on Linux. The server first exports its whole firewall policy and arms a task of
//! its own that imports it again two minutes later. Then the change is made, and ESS connects anew: only when that
//! works is the task disarmed. A rule that cuts ESS off therefore undoes itself.
//!
//! What the screen sends is a small [`WinFwAction`]; ports and addresses are parsed here, and everything goes into the
//! script as base64, so nothing typed can run as a command.

use crate::sshd::{report, ChangeOutcome, ChangeReport};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::winrm::{run_script, run_script_on, WinError, WINRM_PORT};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum WinFwAction {
    /// A new inbound rule. `ports`: "80", "80,443" or "6000-6007". `from`: empty = anywhere.
    Add { allow: bool, proto: String, ports: String, from: String },
    /// Turn an existing rule on or off.
    Toggle { name: String, on: bool },
    /// Remove a rule ESS added.
    Delete { name: String },
    /// All three profiles.
    Profiles { on: bool },
}

const LIST: &str = r#"$ErrorActionPreference = 'Stop'
$r = @{}
$errs = New-Object System.Collections.ArrayList
function Add-Err($n, $e) { [void]$errs.Add(@{ section = $n; message = [string]$e.Exception.Message }) }
try { $r.profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { @{ name = [string]$_.Name; on = ([string]$_.Enabled -eq 'True'); inbound = [string]$_.DefaultInboundAction } }) } catch { Add-Err 'profiles' $_ }
try {
  $ports = @{}; foreach ($x in Get-NetFirewallPortFilter -All) { $ports[$x.InstanceID] = $x }
  $addr = @{}; foreach ($x in Get-NetFirewallAddressFilter -All) { $addr[$x.InstanceID] = $x }
  $apps = @{}; foreach ($x in Get-NetFirewallApplicationFilter -All) { $apps[$x.InstanceID] = $x }
  $r.rules = @(Get-NetFirewallRule -Direction Inbound | ForEach-Object {
    $p = $ports[$_.InstanceID]; $a = $addr[$_.InstanceID]; $x = $apps[$_.InstanceID]
    @{ name = [string]$_.Name; title = [string]$_.DisplayName; group = [string]$_.DisplayGroup; on = ([string]$_.Enabled -eq 'True'); allow = ([string]$_.Action -eq 'Allow'); proto = [string]$p.Protocol; ports = (@($p.LocalPort) -join ','); from = (@($a.RemoteAddress) -join ','); program = [string]$x.Program; profile = [string]$_.Profile }
  })
} catch { Add-Err 'rules' $_ }
try {
  $names = @{}; foreach ($x in Get-Process) { $names[[int]$x.Id] = [string]$x.ProcessName }
  $r.listening = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' } | Sort-Object LocalPort -Unique | ForEach-Object { @{ port = [int]$_.LocalPort; process = [string]$names[[int]$_.OwningProcess] } })
} catch { Add-Err 'listening' $_ }
$r.errors = @($errs.ToArray())
$r | ConvertTo-Json -Depth 5 -Compress
"#;

/// Arms the restore, makes the change, and undoes it at once if a step fails. `$a` is the action.
const CHANGE: &str = r#"$out = @{ ok = $true; id = ''; error = $null; restored = $true; said = '' }
$netsh = "$env:SystemRoot\System32\netsh.exe"
function Netsh($argv) { $ErrorActionPreference = 'Continue'; $script:said = (& $netsh @argv 2>&1 | ForEach-Object { [string]$_ }) -join ' '; $LASTEXITCODE }
$armed = $false
try {
  foreach ($t in @(Get-ScheduledTask -TaskName 'ESS-FirewallRestore-*' -ErrorAction SilentlyContinue)) {
    # one that has not run yet would undo this change later
    if (($t | Get-ScheduledTaskInfo).LastRunTime -lt (Get-Date).AddDays(-30)) { throw 'ESS-PENDING' }
    $t | Unregister-ScheduledTask -Confirm:$false
    Remove-Item -LiteralPath (Join-Path $env:SystemRoot ('Temp\ess-fw-' + $t.TaskName.Substring(20) + '.wfw')) -Force -ErrorAction SilentlyContinue
  }
  $id = [guid]::NewGuid().ToString('N')
  $file = Join-Path $env:SystemRoot "Temp\ess-fw-$id.wfw"
  $task = "ESS-FirewallRestore-$id"
  if ((Netsh @('advfirewall', 'export', $file)) -ne 0) { throw "ESS-EXPORT:$script:said" }
  $act = New-ScheduledTaskAction -Execute $netsh -Argument "advfirewall import `"$file`""
  $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(120)
  $who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
  Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Principal $who -Settings $set | Out-Null
  $armed = $true
  $out.id = $id
  switch ([string]$a.kind) {
    'add' {
      $from = @($a.from); if (-not $from.Count) { $from = 'Any' }
      $verb = 'block'; $action = 'Block'; if ($a.allow) { $verb = 'allow'; $action = 'Allow' }
      $rule = New-NetFirewallRule -Name ('ESS-' + [guid]::NewGuid().ToString('N')) -DisplayName "ESS $verb $($a.proto) $(@($a.ports) -join ',')" -Group 'ESS' -Direction Inbound -Action $action -Protocol $a.proto -LocalPort @($a.ports) -RemoteAddress $from -Profile Any
      $out.said = [string]$rule.DisplayName
    }
    'toggle' {
      $rule = Get-NetFirewallRule -Name ([Management.Automation.WildcardPattern]::Escape([string]$a.name))
      $on = 'False'; if ($a.on) { $on = 'True' }
      $rule | Set-NetFirewallRule -Enabled $on
      $out.said = [string]$rule.DisplayName
    }
    'delete' {
      $rule = Get-NetFirewallRule -Name ([Management.Automation.WildcardPattern]::Escape([string]$a.name))
      $out.said = [string]$rule.DisplayName
      $rule | Remove-NetFirewallRule
    }
    'profiles' {
      if ($a.on) {
        # keep the two ways in: this PC's own address may reach remote management and (where it is on) Remote Desktop
        $me = @(Get-NetTCPConnection -LocalPort ([int]$a.winrm) -State Established -ErrorAction SilentlyContinue | ForEach-Object { ([string]$_.RemoteAddress) -replace '%.*$', '' -replace '^::ffff:', '' } | Where-Object { $_ -notmatch '^(127\.|::1$)' } | Sort-Object -Unique)
        if (-not $me.Count) { $me = 'Any' }
        $keep = @([int]$a.winrm)
        $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        if ([int]$ts.fDenyTSConnections -eq 0) { $keep += [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber }
        foreach ($port in $keep) {
          Get-NetFirewallRule -Name "ESS-keep-$port" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
          New-NetFirewallRule -Name "ESS-keep-$port" -DisplayName "ESS keep TCP $port" -Group 'ESS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -RemoteAddress $me -Profile Any | Out-Null
        }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
        $out.said = ($keep -join ',')
      } else {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled False
      }
    }
    default { throw 'ESS-ACTION' }
  }
} catch {
  $out.ok = $false
  $out.error = [string]$_.Exception.Message
  if ($armed) {
    if ((Netsh @('advfirewall', 'import', $file)) -eq 0) {
      Unregister-ScheduledTask -TaskName $task -Confirm:$false
      Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    } else { $out.restored = $false }
  }
}
$out | ConvertTo-Json -Depth 4 -Compress
"#;

/// Over a new connection: disarm the restore, unless it has already run. `$id` is the change.
const KEEP: &str = r#"$ErrorActionPreference = 'Stop'
$task = "ESS-FirewallRestore-$id"
$t = Get-ScheduledTask -TaskName $task
$ran = ($t | Get-ScheduledTaskInfo).LastRunTime -gt (Get-Date).AddMinutes(-10)
$t | Unregister-ScheduledTask -Confirm:$false
Remove-Item -LiteralPath (Join-Path $env:SystemRoot "Temp\ess-fw-$id.wfw") -Force -ErrorAction SilentlyContinue
@{ ok = (-not $ran) } | ConvertTo-Json -Compress
"#;

fn port_list(text: &str) -> Result<Vec<String>, String> {
    let port = |s: &str| s.trim().parse::<u16>().ok().filter(|p| *p > 0);
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => match (port(a), port(b)) {
                (Some(a), Some(b)) if a < b => out.push(format!("{a}-{b}")),
                _ => return Err(format!("포트 범위가 잘못됐습니다: {part}")),
            },
            None => out.push(port(part).ok_or_else(|| format!("포트가 잘못됐습니다: {part}"))?.to_string()),
        }
    }
    if out.is_empty() || out.len() > 50 {
        return Err("포트를 입력해 주세요 (예: 80, 443, 6000-6007)".into());
    }
    Ok(out)
}

fn source_list(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (ip, bits) = part.split_once('/').map_or((part, None), |(a, b)| (a, Some(b)));
        let ip: IpAddr = ip.parse().map_err(|_| format!("IP 주소가 아닙니다: {part}"))?;
        match bits {
            None => out.push(ip.to_string()),
            Some(b) => {
                let max = if ip.is_ipv4() { 32 } else { 128 };
                // /0 is "anywhere": leave the box empty for that
                let b: u8 = b.parse().ok().filter(|b| (1..=max).contains(b)).ok_or_else(|| format!("네트워크 크기가 잘못됐습니다: {part}"))?;
                out.push(format!("{ip}/{b}"));
            }
        }
    }
    if out.len() > 50 {
        return Err("출발지가 너무 많습니다".into());
    }
    Ok(out)
}

fn covers(ports: &[String], wanted: u16) -> bool {
    ports.iter().any(|p| match p.split_once('-') {
        Some((a, b)) => a.parse::<u16>().is_ok_and(|a| a <= wanted) && b.parse::<u16>().is_ok_and(|b| wanted <= b),
        None => *p == wanted.to_string(),
    })
}

/// The action as the script gets it, or why it is refused.
pub(crate) fn checked(action: &WinFwAction) -> Result<Value, String> {
    let name_ok = |n: &str| !n.is_empty() && n.chars().count() <= 400 && !n.chars().any(char::is_control);
    Ok(match action {
        WinFwAction::Add { allow, proto, ports, from } => {
            let proto = match proto.as_str() {
                "tcp" => "TCP",
                "udp" => "UDP",
                _ => return Err("TCP 또는 UDP 를 골라 주세요".into()),
            };
            let (ports, from) = (port_list(ports)?, source_list(from)?);
            if !allow && from.is_empty() && proto == "TCP" && covers(&ports, WINRM_PORT) {
                return Err(format!("{WINRM_PORT} 포트는 ESS 가 이 서버에 접속하는 길이라 모든 곳에서 차단할 수 없습니다"));
            }
            json!({ "kind": "add", "allow": allow, "proto": proto, "ports": ports, "from": from })
        }
        WinFwAction::Toggle { name, on } if name_ok(name) => json!({ "kind": "toggle", "name": name, "on": on }),
        // only what ESS added can be removed; anything else is turned off, which can be turned on again
        WinFwAction::Delete { name } if name_ok(name) && name.starts_with("ESS-") => json!({ "kind": "delete", "name": name }),
        WinFwAction::Profiles { on } => json!({ "kind": "profiles", "on": on, "winrm": WINRM_PORT }),
        _ => return Err("알 수 없는 요청입니다".into()),
    })
}

pub(crate) fn change_script(action: &Value) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n$a = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')) | ConvertFrom-Json\n{CHANGE}",
        B64.encode(action.to_string())
    )
}

/// What the firewall is now.
pub fn windows_firewall(host: &str, user: &str, password: &str) -> Result<Value, WinError> {
    run_script(host, user, password, LIST)
}

/// Why it failed, in the user's words.
fn reason(message: &str) -> String {
    if message == "ESS-PENDING" {
        return "앞에서 바꾼 것을 서버가 아직 확인 중입니다. 2분 뒤에 다시 해 주세요.".into();
    }
    if let Some(said) = message.strip_prefix("ESS-EXPORT:") {
        return format!("지금 방화벽 설정을 백업하지 못해 바꾸지 않았습니다. {said}");
    }
    message.to_string()
}

fn done_text(action: &WinFwAction, said: &str) -> String {
    match action {
        WinFwAction::Add { .. } => format!("규칙을 추가했습니다: {said}"),
        WinFwAction::Toggle { on: true, .. } => format!("규칙을 켰습니다: {said}"),
        WinFwAction::Toggle { on: false, .. } => format!("규칙을 껐습니다: {said}"),
        WinFwAction::Delete { .. } => format!("규칙을 지웠습니다: {said}"),
        WinFwAction::Profiles { on: true } => format!("방화벽을 켰습니다. 이 PC 의 주소에 TCP {said} 를 허용하는 규칙을 함께 넣었습니다."),
        WinFwAction::Profiles { on: false } => "방화벽을 껐습니다.".into(),
    }
}

/// Make one change and confirm it over a new connection.
pub fn windows_firewall_change(host: &str, user: &str, password: &str, action: &WinFwAction) -> Result<ChangeReport, String> {
    change_on(WINRM_PORT, host, user, password, action)
}

pub(crate) fn change_on(port: u16, host: &str, user: &str, password: &str, action: &WinFwAction) -> Result<ChangeReport, String> {
    let run_script = |script: &str| run_script_on(host, port, user, password, script);
    let script = change_script(&checked(action)?);
    let answer = match run_script(&script) {
        Ok(a) => a,
        Err(e) if !e.sent => return Ok(report(ChangeOutcome::NotApplied, format!("접속하지 못해 바꾸지 않았습니다. {}", e.message))),
        Err(e) => return Ok(report(ChangeOutcome::AutoRestorePending, format!("서버의 답을 받지 못했습니다. 바뀌었다면 서버가 약 2분 뒤 스스로 되돌립니다. {}", e.message))),
    };
    if answer["ok"] != true {
        let why = reason(answer["error"].as_str().unwrap_or(""));
        return Ok(match (answer["id"].as_str().unwrap_or(""), answer["restored"] == true) {
            ("", _) => report(ChangeOutcome::NotApplied, why),
            (_, true) => report(ChangeOutcome::RolledBack, format!("{why}\n방화벽을 바꾸기 전 상태로 되돌렸습니다.")),
            _ => report(ChangeOutcome::AutoRestorePending, format!("{why}\n서버가 약 2분 뒤 바꾸기 전 상태로 되돌립니다.")),
        });
    }
    let id = answer["id"].as_str().unwrap_or("");
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(report(ChangeOutcome::AutoRestorePending, "서버의 답을 읽지 못했습니다. 서버가 약 2분 뒤 스스로 되돌립니다."));
    }
    Ok(match run_script(&format!("$id = '{id}'\n{KEEP}")) {
        Ok(k) if k["ok"] == true => report(ChangeOutcome::Applied, done_text(action, answer["said"].as_str().unwrap_or(""))),
        Ok(_) => report(ChangeOutcome::RolledBack, "확인이 늦어 서버가 이미 바꾸기 전 상태로 되돌렸습니다."),
        // the confirmation never left this PC: the restore is still armed
        Err(e) if !e.sent => report(ChangeOutcome::RolledBack, format!("바꾼 뒤 새로 접속할 수 없었습니다. 서버가 약 2분 뒤 스스로 되돌립니다. {}", e.message)),
        // it may have reached the server, which then keeps the change
        Err(e) => report(ChangeOutcome::AutoRestorePending, format!("확정 응답을 받지 못했습니다. 확정 전에 끊겼다면 약 2분 뒤 서버가 원래 설정으로 되돌립니다. 방화벽을 다시 확인하세요. {}", e.message)),
    })
}

#[cfg(test)]
#[path = "winfw_tests.rs"]
mod tests;
