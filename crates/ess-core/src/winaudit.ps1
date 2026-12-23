# Runs on the Windows server (PowerShell 3 or newer): collects the facts the security report is judged from.
# It changes nothing. "secedit /export" and "auditpol /backup" can only write to a file, so each makes one in the
# temporary folder of the account and it is removed right away. Nothing secret is sent back: no community strings,
# no command-line arguments, no password of any kind.
$ErrorActionPreference = 'Stop'
$f = @{}
$errs = New-Object System.Collections.ArrayList
function Add-Err($n, $e) { [void]$errs.Add(@{ section = $n; message = [string]$e.Exception.Message }) }
function Get-One($name, [scriptblock]$b) { try { $f[$name] = & $b } catch { Add-Err $name $_ } }
function Get-List($name, [scriptblock]$b) { try { $f[$name] = @(& $b) } catch { Add-Err $name $_ } }
function Sid-Of($n) { try { (New-Object Security.Principal.NTAccount -ArgumentList $n).Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' } }
function Name-Of($s) { try { (New-Object Security.Principal.SecurityIdentifier -ArgumentList $s).Translate([Security.Principal.NTAccount]).Value } catch { $s } }
function Reg($path, $name) { try { (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { $null } }
function Temp-File($ext) { Join-Path $env:TEMP ('ess-' + [guid]::NewGuid().ToString('N') + $ext) }
$everyone = 'S-1-1-0'
function Has-Everyone($path) {
  $rules = (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
  [bool]@($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -eq $everyone }).Count
}

Get-One 'os' {
  $o = Get-CimInstance Win32_OperatingSystem
  $c = Get-CimInstance Win32_ComputerSystem
  @{ name = [string]$env:COMPUTERNAME; caption = ([string]$o.Caption).Trim(); version = [string]$o.Version; build = [int]$o.BuildNumber; ubr = (Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'); role = [int]$c.DomainRole; server = ([int]$o.ProductType -ne 1) }
}
Get-One 'admin' { [bool](New-Object Security.Principal.WindowsPrincipal -ArgumentList ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

# the local security policy: password and lockout rules, user rights
Get-One 'pol' {
  $tmp = Temp-File '.inf'
  try {
    $null = & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS /quiet
    if (-not (Test-Path -LiteralPath $tmp)) { throw 'secedit /export wrote nothing (administrator rights are needed)' }
    $h = @{}
    foreach ($line in Get-Content -LiteralPath $tmp) { if ($line -match '^\s*([A-Za-z]\w*)\s*=\s*(.*?)\s*$') { $h[$matches[1]] = $matches[2].Trim('"') } }
    $h
  } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
# who holds a user right: the names and numbers behind "*S-1-5-..,name"
Get-One 'rights' {
  if (-not $f['pol']) { throw 'no security policy' }
  $r = @{}
  foreach ($k in 'SeInteractiveLogonRight', 'SeRemoteShutdownPrivilege') {
    $r[$k] = @(([string]$f['pol'][$k]) -split ',' | Where-Object { $_.Trim() } | ForEach-Object {
      $e = $_.Trim()
      if ($e.StartsWith('*')) { @{ sid = $e.Substring(1); name = (Name-Of $e.Substring(1)) } } else { @{ sid = (Sid-Of $e); name = $e } }
    })
  }
  $r
}

Get-One 'reg' {
  $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $lm = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
  $nl = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
  $tcp = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
  $nbt = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
  $r = @{}
  foreach ($n in 'EveryoneIncludesAnonymous', 'LimitBlankPasswordUse', 'RestrictAnonymous', 'RestrictAnonymousSAM', 'LmCompatibilityLevel', 'CrashOnAuditFail') { $r[$n] = Reg $lsa $n }
  foreach ($n in 'DontDisplayLastUserName', 'ShutdownWithoutLogon', 'InactivityTimeoutSecs') { $r[$n] = Reg $sys $n }
  foreach ($n in 'AutoShareServer', 'EnableForcedLogoff', 'AutoDisconnect') { $r[$n] = Reg $lm $n }
  foreach ($n in 'RequireSignOrSeal', 'SealSecureChannel', 'SignSecureChannel') { $r[$n] = Reg $nl $n }
  foreach ($n in 'SynAttackProtect', 'EnableDeadGWDetect', 'KeepAliveTime', 'NoNameReleaseOnDemand') { $v = Reg $tcp $n; if ($v -eq $null) { $v = Reg $nbt $n }; $r[$n] = $v }
  $r.AutoAdminLogon = Reg $wl 'AutoAdminLogon'
  $r.AllocateDASD = Reg $wl 'AllocateDASD'
  $r.AddPrinterDrivers = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers'
  $r.ForceKeyProtection = Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography' 'ForceKeyProtection'
  $cap = [string](Reg $sys 'legalnoticecaption') + [string](Reg $wl 'LegalNoticeCaption')
  $txt = [string](Reg $sys 'legalnoticetext') + [string](Reg $wl 'LegalNoticeText')
  $r.notice_title = [bool]$cap.Trim()
  $r.notice_text = [bool]$txt.Trim()
  $r
}

Get-One 'rdp' {
  $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $tcp = "$ts\WinStations\RDP-Tcp"
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  $first = { param($name, $other) $v = Reg $p $name; if ($v -eq $null) { $v = Reg $other $name }; $v }
  @{ deny = (& $first 'fDenyTSConnections' $ts); level = (& $first 'MinEncryptionLevel' $tcp); idle = (& $first 'MaxIdleTime' $tcp) }
}

Get-List 'users' {
  $c = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
  $c.psbase.Children | Where-Object { $_.psbase.SchemaClassName -eq 'User' } | ForEach-Object {
    $u = $_; $p = $u.psbase.Properties
    $flags = 0; try { $flags = [int]$p['UserFlags'].Value } catch { }
    $last = $null; try { $v = $p['LastLogin'].Value; if ($v) { $last = ([datetime]$v).ToString('yyyy-MM-dd') } } catch { }
    $sid = ''; try { $sid = (New-Object Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$p['objectSid'].Value), 0).Value } catch { }
    @{ name = [string]$u.psbase.Name; sid = $sid; disabled = [bool]($flags -band 2); last_login = $last }
  }
}
function Members($sid) {
  $name = (Name-Of $sid).Split('\')[-1]
  $g = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
  @($g.psbase.Invoke('Members')) | ForEach-Object { [string]$_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }
}
Get-List 'admins' { Members 'S-1-5-32-544' }
Get-List 'rdp_users' { Members 'S-1-5-32-555' }

Get-One 'services' {
  $want = 'Alerter', 'ClipSrv', 'Browser', 'Messenger', 'mnmsrvc', 'SimpTcp', 'upnphost', 'Irmon', 'ImapiService', 'WmdmPmSN', 'ERSvc', 'TrkWks', 'TrkSvr', 'WZCSVC', 'Spooler', 'RemoteRegistry', 'W3SVC', 'FTPSVC', 'MSFTPSVC', 'SMTPSVC', 'SNMP', 'DNS', 'TlntSvr', 'W32Time'
  $r = @{}
  Get-CimInstance Win32_Service | Where-Object { $want -contains $_.Name } | ForEach-Object { $r[[string]$_.Name] = @{ running = ([string]$_.State -eq 'Running'); start = [string]$_.StartMode; display = [string]$_.DisplayName } }
  $r
}
Get-One 'printers' { @(Get-CimInstance Win32_Printer | Where-Object { @('PORTPROMPT:', 'XPSPort:', 'SHRFAX:', 'nul:') -notcontains [string]$_.PortName }).Count }

Get-List 'shares' {
  Get-CimInstance Win32_Share | ForEach-Object {
    $s = $_; $all = $null
    $special = [bool]([long]$s.Type -band 2147483648)
    if (-not $special) { try { $all = [bool]@(Get-SmbShareAccess -Name $s.Name | Where-Object { [string]$_.AccessControlType -eq 'Allow' -and (Sid-Of ([string]$_.AccountName)) -eq $everyone }).Count } catch { } }
    @{ name = [string]$s.Name; path = [string]$s.Path; special = $special; everyone = $all }
  }
}
Get-List 'netbios' { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object { @{ name = [string]$_.Description; option = $_.TcpipNetbiosOptions } } }

Get-List 'zones' {
  if ($f['services'] -and $f['services']['DNS'] -and $f['services']['DNS'].running) {
    Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } | ForEach-Object { @{ name = [string]$_.ZoneName; transfer = [string]$_.SecureSecondaries; update = [string]$_.DynamicUpdate } }
  }
}
Get-List 'ftp' {
  $on = $f['services'] -and (($f['services']['FTPSVC'] -and $f['services']['FTPSVC'].running) -or ($f['services']['MSFTPSVC'] -and $f['services']['MSFTPSVC'].running))
  if ($on) {
    Import-Module WebAdministration
    Get-ChildItem IIS:\Sites | Where-Object { @($_.Bindings.Collection | Where-Object { $_.protocol -eq 'ftp' }).Count } | ForEach-Object {
      $site = $_; $at = "IIS:\Sites\$($site.Name)"
      $anon = $null; try { $anon = [bool](Get-ItemProperty $at -Name ftpServer.security.authentication.anonymousAuthentication.enabled).Value } catch { }
      $ssl = $null; try { $v = Get-ItemProperty $at -Name ftpServer.security.ssl.controlChannelPolicy; if ($v.Value -ne $null) { $v = $v.Value }; $ssl = [string]$v } catch { }
      $open = $null; try { $open = [bool](Get-WebConfigurationProperty -PSPath 'IIS:\' -Location $site.Name -Filter 'system.ftpServer/security/ipSecurity' -Name allowUnlisted).Value } catch { }
      $all = $null; try { $all = Has-Everyone ([Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)) } catch { }
      @{ name = [string]$site.Name; anonymous = $anon; ssl = $ssl; allow_unlisted = $open; everyone = $all }
    }
  }
}

Get-One 'snmp' {
  $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters'
  $names = @(); $hosts = 0
  foreach ($c in "$k\ValidCommunities", 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\ValidCommunities') { if (Test-Path $c) { $names += @((Get-Item $c).Property) } }
  foreach ($c in "$k\PermittedManagers", 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\PermittedManagers') { if (Test-Path $c) { $hosts += @((Get-Item $c).Property).Count } }
  # the community strings are passwords: only whether a well-known one is there leaves the server
  @{ communities = @($names).Count; default = [bool]@($names | Where-Object { @('public', 'private') -contains $_ }).Count; managers = $hosts }
}

Get-One 'audit' {
  $tmp = Temp-File '.csv'
  try {
    $null = & auditpol.exe /backup /file:$tmp
    if (-not (Test-Path -LiteralPath $tmp)) { throw 'auditpol /backup wrote nothing (administrator rights are needed)' }
    $h = @{}
    # by number, so that the language of the server does not matter: the subcategory's id and the last column
    foreach ($line in Get-Content -LiteralPath $tmp) { if ($line -match '\{(0CCE[0-9A-Fa-f]{4})-[0-9A-Fa-f-]+\}.*,(\d)\s*$') { $h[$matches[1].ToUpper()] = [int]$matches[2] } }
    $h
  } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

Get-One 'time' {
  $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
  @{ type = [string](Reg $k 'Type'); server = [string](Reg $k 'NtpServer') }
}
Get-List 'eventlogs' { Get-WinEvent -ListLog Application, Security, System | ForEach-Object { @{ name = [string]$_.LogName; max = [long]$_.MaximumSizeInBytes; mode = [string]$_.LogMode } } }

Get-One 'acl' {
  $r = @{}
  $logs = @{}
  foreach ($d in 'System32\winevt\Logs', 'System32\config', 'System32\LogFiles') { $p = Join-Path $env:SystemRoot $d; try { if (Test-Path -LiteralPath $p) { $logs[$d] = Has-Everyone $p } } catch { $logs[$d] = $null } }
  $r.logs = $logs
  try { $r.sam = @((Get-Acl -LiteralPath (Join-Path $env:SystemRoot 'System32\config\SAM')).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { $s = $_.IdentityReference.Value; @{ sid = $s; name = (Name-Of $s) } }) } catch { $r.sam = $null }
  $homes = @()
  foreach ($d in Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive '\Users') -Directory) {
    if (@('Public', 'Default', 'Default User', 'All Users') -notcontains $d.Name) { $e = $null; try { $e = Has-Everyone $d.FullName } catch { }; $homes += @{ name = $d.Name; everyone = $e } }
  }
  $r.homes = @($homes)
  $r
}
Get-List 'volumes' { Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { @{ id = [string]$_.DeviceID; fs = [string]$_.FileSystem } } }
Get-List 'firewall' { Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { @{ name = [string]$_.Name; on = ([string]$_.Enabled -eq 'True') } } }

Get-One 'antivirus' {
  $r = @{ defender = $null; products = @() }
  try { $m = Get-MpComputerStatus; $r.defender = @{ on = [bool]$m.AntivirusEnabled; realtime = [bool]$m.RealTimeProtectionEnabled; age = [int]$m.AntivirusSignatureAge } } catch { }
  try { $r.products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [string]$_.displayName }) } catch { }
  $r
}
Get-One 'patch' {
  $all = @(Get-HotFix)
  $last = $all | ForEach-Object { try { $_.InstalledOn } catch { } } | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
  if ($last) { @{ count = $all.Count; last = $last.ToString('yyyy-MM-dd'); days = [int]((Get-Date) - $last).TotalDays } } else { @{ count = $all.Count; last = $null; days = $null } }
}

# only the program of a task or a start entry: its arguments may hold passwords
function Program($line) { $s = ([string]$line).Trim(); if ($s -match '^"([^"]+)"') { $matches[1] } elseif ($s -match '^(.+?\.(exe|cmd|bat|ps1|vbs|com|scr|dll|lnk))(\s|$|,)') { $matches[1] } else { ($s -split '\s+')[0] } }
Get-List 'tasks' {
  Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and [string]$_.State -ne 'Disabled' } | Select-Object -First 60 | ForEach-Object {
    @{ name = [string]($_.TaskPath + $_.TaskName); run = [string](@($_.Actions | Where-Object { $_.Execute } | ForEach-Object { Program ('"' + ([string]$_.Execute).Trim('"') + '"') }) -join ', ') }
  }
}
Get-List 'startup' { Get-CimInstance Win32_StartupCommand | Select-Object -First 60 | ForEach-Object { @{ name = [string]$_.Name; run = (Program $_.Command); user = [string]$_.User } } }
Get-List 'odbc' {
  foreach ($k in 'HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources', 'HKLM:\SOFTWARE\WOW6432Node\ODBC\ODBC.INI\ODBC Data Sources') { if (Test-Path $k) { (Get-Item $k).Property | ForEach-Object { [string]$_ } } }
}
# the screen saver is a setting of each signed-in person
Get-List 'savers' {
  Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' } | ForEach-Object {
    $id = $_.PSChildName
    $d = "Registry::HKEY_USERS\$id\Control Panel\Desktop"; $p = "Registry::HKEY_USERS\$id\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
    $v = @{ user = (Name-Of $id) }
    foreach ($n in 'ScreenSaveActive', 'ScreenSaverIsSecure', 'ScreenSaveTimeOut') { $x = Reg $p $n; if ($x -eq $null) { $x = Reg $d $n }; $v[$n] = [string]$x }
    $v
  }
}

$f.errors = @($errs.ToArray())
$f | ConvertTo-Json -Depth 6 -Compress
