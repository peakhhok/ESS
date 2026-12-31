//! "디스크 관리" for a Windows server over WinRM: how full the volumes are, how the physical disks are doing, and a
//! walk through the folders with owner, access and size. Reading only, like the Linux page.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ess_core::winrm::{run_script, WinError};
use serde_json::Value;

const VOLUMES: &str = r#"$ErrorActionPreference = 'Stop'
$r = @{}
$errs = New-Object System.Collections.ArrayList
function Add-Err($n, $e) { [void]$errs.Add(@{ section = $n; message = [string]$e.Exception.Message }) }
try { $r.volumes = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2 OR DriveType=3" | Where-Object { $_.Size } | ForEach-Object { @{ id = [string]$_.DeviceID; label = [string]$_.VolumeName; fs = [string]$_.FileSystem; size = [long]$_.Size; free = [long]$_.FreeSpace; removable = ($_.DriveType -eq 2) } }) } catch { Add-Err 'volumes' $_ }
try { $r.disks = @(Get-PhysicalDisk | Sort-Object DeviceId | ForEach-Object { @{ name = [string]$_.FriendlyName; media = [string]$_.MediaType; size = [long]$_.Size; health = [string]$_.HealthStatus; status = (@($_.OperationalStatus) -join ', ') } }) } catch { Add-Err 'disks' $_ }
$r.errors = @($errs.ToArray())
$r | ConvertTo-Json -Depth 4 -Compress
"#;

/// `$path` and `$measure` are set in front of it. Folders first; links (junctions) are shown and never followed.
const FOLDER: &str = r#"$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw "ESS-NOFOLDER" }
$clock = [Diagnostics.Stopwatch]::StartNew()
function Measure-Dir($root) {
  $sum = [long]0; $partial = $false
  $todo = New-Object System.Collections.Stack
  $todo.Push($root)
  while ($todo.Count) {
    if ($clock.Elapsed.TotalSeconds -gt 75) { $partial = $true; break }
    $d = $todo.Pop()
    try {
      foreach ($e in $d.EnumerateFileSystemInfos()) {
        if ($e -is [IO.DirectoryInfo]) { if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $todo.Push($e) } }
        else { $sum += $e.Length }
      }
    } catch { $partial = $true }
  }
  @($sum, $partial)
}
$denied = $null
$all = @(Get-ChildItem -LiteralPath $path -Force -ErrorAction SilentlyContinue -ErrorVariable denied | Sort-Object @{ Expression = { -not $_.PSIsContainer } }, Name)
if (-not $all.Count -and $denied) { throw "ESS-DENIED" }
$epoch = [datetime]'1970-01-01'
$rows = @($all | Select-Object -First 500 | ForEach-Object {
  $link = [bool]($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
  $row = @{ name = [string]$_.Name; dir = [bool]$_.PSIsContainer; link = $link; hidden = [bool]($_.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)); size = $null; partial = $false; modified = [long]($_.LastWriteTimeUtc - $epoch).TotalSeconds; owner = ''; access = @() }
  if (-not $_.PSIsContainer) { $row.size = [long]$_.Length }
  elseif ($measure -and -not $link) { $m = Measure-Dir $_; $row.size = $m[0]; $row.partial = $m[1] }
  try {
    $acl = Get-Acl -LiteralPath $_.FullName
    $row.owner = [string]$acl.Owner
    $row.access = @($acl.Access | Select-Object -First 12 | ForEach-Object { $deny = ''; if ([string]$_.AccessControlType -eq 'Deny') { $deny = '! ' }; "$deny$($_.IdentityReference): $($_.FileSystemRights)" })
  } catch { }
  $row
})
@{ path = [string](Get-Item -LiteralPath $path -Force).FullName; entries = $rows; more = [math]::Max(0, $all.Count - 500) } | ConvertTo-Json -Depth 4 -Compress
"#;

/// A folder of the server: a drive letter path. Network paths are refused (the server would have to log in elsewhere).
pub(crate) fn folder_script(path: &str, measure: bool) -> Result<String, String> {
    let b = path.as_bytes();
    let ok = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' && path.len() <= 1000 && !path.chars().any(char::is_control);
    if !ok {
        return Err("드라이브 글자로 시작하는 폴더 경로를 넣어 주세요 (예: C:\\Users)".into());
    }
    Ok(format!(
        "$path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'))\n$measure = ${measure}\n{FOLDER}",
        B64.encode(path)
    ))
}

pub fn windows_volumes(host: &str, user: &str, password: &str) -> Result<Value, WinError> {
    run_script(host, user, password, VOLUMES)
}

pub fn windows_folder(host: &str, user: &str, password: &str, path: &str, measure: bool) -> Result<Value, WinError> {
    let script = folder_script(path, measure).map_err(|message| WinError { kind: "other", message, sent: false })?;
    run_script(host, user, password, &script).map_err(|e| {
        let message = if e.message.contains("ESS-NOFOLDER") {
            "그런 폴더가 없습니다".into()
        } else if e.message.contains("ESS-DENIED") {
            "이 계정으로는 열 수 없는 폴더입니다".into()
        } else {
            e.message
        };
        WinError { message, ..e }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_drive_paths_go_and_they_go_as_base64() {
        for bad in ["", "Users", "\\\\server\\share", "C:Users", "C:/Users", "C:\\a\nb"] {
            assert!(folder_script(bad, false).is_err(), "{bad:?}");
        }
        let s = folder_script("C:\\it's here'; calc", true).unwrap();
        assert!(!s.contains("calc") && s.contains("$measure = $true"));
    }

    /// The real thing, on the CI's Windows Server.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs a prepared Windows machine"]
    fn a_windows_disk_is_read() {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let (addr, user, password) = (env("ESS_WINRM_TEST_ADDR"), env("ESS_WINRM_TEST_USER"), env("ESS_WINRM_TEST_PASSWORD"));
        ess_core::winrm::trust_host(&addr).unwrap();
        let v = windows_volumes(&addr, &user, &password).unwrap();
        println!("{v}");
        assert!(v["errors"].as_array().unwrap().is_empty(), "{v}");
        assert!(v["volumes"].as_array().unwrap().iter().any(|x| x["id"] == "C:" && x["fs"] == "NTFS"));
        assert!(!v["disks"].as_array().unwrap().is_empty());

        // a folder of our own, with a known size and a Korean name
        let base = std::path::PathBuf::from("C:\\ess-disk-test");
        std::fs::create_dir_all(base.join("하위 폴더\\더")).unwrap();
        std::fs::write(base.join("하위 폴더\\a.bin"), vec![0u8; 1000]).unwrap();
        std::fs::write(base.join("하위 폴더\\더\\b.bin"), vec![0u8; 234]).unwrap();
        std::fs::write(base.join("c.txt"), "hello").unwrap();
        let r = windows_folder(&addr, &user, &password, "C:\\ess-disk-test", true).unwrap();
        println!("{r}");
        let entries = r["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0]["name"].as_str(), entries[0]["size"].as_i64(), entries[0]["dir"].as_bool()), (Some("하위 폴더"), Some(1234), Some(true)));
        assert_eq!(entries[1]["size"].as_i64(), Some(5));
        assert!(!entries[0]["owner"].as_str().unwrap().is_empty());
        assert!(!entries[0]["access"].as_array().unwrap().is_empty());
        // the root of the system drive, without sizes
        let root = windows_folder(&addr, &user, &password, "C:\\", false).unwrap();
        assert!(root["entries"].as_array().unwrap().iter().any(|e| e["name"] == "Windows"));
        assert_eq!(windows_folder(&addr, &user, &password, "C:\\no-such-folder", false).unwrap_err().message, "그런 폴더가 없습니다");
        std::fs::remove_dir_all(base).unwrap();
    }
}
