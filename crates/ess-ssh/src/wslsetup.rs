//! Getting WSL ready from inside the app: install the feature, update it, or install it from a `.msi` file on a PC
//! without internet. Turning a Windows feature on needs administrator rights, so these run through PowerShell's
//! `Start-Process -Verb RunAs`: Windows shows its own permission prompt and the person clicks *Yes* once. What an
//! elevated program prints cannot be read back, so success is judged by asking `wsl.exe` again afterwards.
//!
//! Everything goes through [`Host`], so the tests answer for PowerShell instead of running it.

use ess_core::{Error, Result};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs a PowerShell script and returns its exit code and what it printed.
pub trait Host: Send + Sync {
    fn powershell(&self, script: &str, elevated: bool, timeout: Duration) -> Result<(i32, String)>;
}

/// Exit code of the elevated runner when the permission prompt was declined (`ERROR_CANCELLED`).
pub const DECLINED: i32 = 1223;
/// "Done, but a restart is needed" (`ERROR_SUCCESS_REBOOT_REQUIRED`).
pub const REBOOT_REQUIRED: i32 = 3010;

/// The real PowerShell.
pub struct SystemHost;

fn utf16_b64(script: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The script that starts `inner` in an elevated PowerShell and reports its exit code.
fn elevate(inner: &str) -> String {
    format!(
        "try {{ $p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{}' -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode }} catch {{ exit {DECLINED} }}",
        utf16_b64(inner)
    )
}

impl Host for SystemHost {
    fn powershell(&self, script: &str, elevated: bool, timeout: Duration) -> Result<(i32, String)> {
        let script = if elevated { elevate(script) } else { script.to_string() };
        let mut c = Command::new("powershell.exe");
        c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &utf16_b64(&script)]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = c
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { Error::NotFound("powershell.exe".into()) } else { Error::Invalid(format!("powershell.exe: {e}")) })?;
        let mut so = child.stdout.take().unwrap();
        let h = std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = std::io::Read::read_to_end(&mut so, &mut v);
            v
        });
        let start = Instant::now();
        let code = loop {
            if let Some(st) = child.try_wait().map_err(|e| Error::Invalid(e.to_string()))? {
                break st.code().unwrap_or(-1);
            }
            if start.elapsed() > timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Invalid("PowerShell did not finish in time".into()));
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        Ok((code, String::from_utf8_lossy(&h.join().unwrap_or_default()).into_owned()))
    }
}

/// Is hardware virtualization on (Intel VT-x / AMD-V in the BIOS)? `None` = could not tell. When Windows already runs
/// with a hypervisor it is on by definition.
pub fn virtualization(h: &dyn Host) -> Option<bool> {
    let script = "$c = Get-CimInstance Win32_ComputerSystem; $p = Get-CimInstance Win32_Processor | Select-Object -First 1; if ($c.HypervisorPresent -or $p.VirtualizationFirmwareEnabled) { 'True' } else { 'False' }";
    match h.powershell(script, false, Duration::from_secs(30)) {
        Ok((0, out)) => match out.trim() {
            "True" => Some(true),
            "False" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// What to run elevated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setup<'a> {
    /// `wsl --install --no-distribution`: turns the Windows features on and installs WSL (needs the internet).
    Install,
    /// `wsl --update` (needs the internet).
    Update,
    /// Without the internet: the Windows features through DISM, then the `wsl.<version>.x64.msi` the person brought.
    Msi(&'a Path),
}

/// A path that can be put between single quotes in PowerShell without leaving them.
pub fn msi_ok(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.to_ascii_lowercase().ends_with(".msi") && !s.is_empty() && s.len() < 400 && !s.chars().any(|c| c == '\'' || c == '"' || c == '`' || c == '$' || c == ';' || c.is_control()) && p.is_file()
}

pub fn script_for(s: &Setup) -> Result<String> {
    Ok(match s {
        Setup::Install => "wsl.exe --install --no-distribution\nexit $LASTEXITCODE".to_string(),
        Setup::Update => "wsl.exe --update\nexit $LASTEXITCODE".to_string(),
        Setup::Msi(p) => {
            if !msi_ok(p) {
                return Err(Error::Invalid("not a usable .msi file".into()));
            }
            format!(
                "dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart | Out-Null\n\
                 dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart | Out-Null\n\
                 $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i','{}','/qn','/norestart' -Wait -PassThru\n\
                 exit $p.ExitCode",
                p.to_string_lossy()
            )
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SetupResult {
    /// `ok` (it ran; check WSL again, a restart may be needed), `declined` (the permission prompt was refused) or `failed`.
    pub outcome: String,
    pub code: i32,
}

/// Run one setup step with administrator rights.
pub fn run_setup(h: &dyn Host, s: &Setup) -> Result<SetupResult> {
    let script = script_for(s)?;
    let (code, _) = h.powershell(&script, true, Duration::from_secs(40 * 60))?;
    let outcome = match code {
        0 | REBOOT_REQUIRED => "ok",
        DECLINED => "declined",
        _ => "failed",
    };
    Ok(SetupResult { outcome: outcome.into(), code })
}

/// Restart Windows in 30 seconds (`shutdown /a` takes it back).
pub fn restart(h: &dyn Host) -> Result<()> {
    let (code, _) = h.powershell("shutdown.exe /r /t 30 /c 'ESS: WSL 설정을 마치려고 다시 시작합니다 (취소: shutdown /a)'; exit $LASTEXITCODE", false, Duration::from_secs(20))?;
    if code == 0 { Ok(()) } else { Err(Error::Invalid(format!("shutdown exited with {code}"))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        answers: Mutex<Vec<Result<(i32, String)>>>,
        seen: Mutex<Vec<(String, bool)>>,
    }
    impl Fake {
        fn new(a: Vec<Result<(i32, String)>>) -> Fake {
            Fake { answers: Mutex::new(a), seen: Mutex::new(vec![]) }
        }
    }
    impl Host for Fake {
        fn powershell(&self, script: &str, elevated: bool, _t: Duration) -> Result<(i32, String)> {
            self.seen.lock().unwrap().push((script.to_string(), elevated));
            self.answers.lock().unwrap().remove(0)
        }
    }

    #[test]
    fn virtualization_reads_true_false_and_gives_up_otherwise() {
        for (out, want) in [("True\r\n", Some(true)), ("False", Some(false)), ("", None), ("oops", None)] {
            let f = Fake::new(vec![Ok((0, out.into()))]);
            assert_eq!(virtualization(&f), want, "{out:?}");
        }
        assert_eq!(virtualization(&Fake::new(vec![Ok((1, "True".into()))])), None);
        assert_eq!(virtualization(&Fake::new(vec![Err(Error::NotFound("powershell.exe".into()))])), None);
    }

    #[test]
    fn install_and_update_run_elevated_and_are_judged_by_their_exit_code() {
        for (code, want) in [(0, "ok"), (REBOOT_REQUIRED, "ok"), (DECLINED, "declined"), (1, "failed"), (-1, "failed")] {
            let f = Fake::new(vec![Ok((code, String::new()))]);
            let r = run_setup(&f, &Setup::Install).unwrap();
            assert_eq!((r.outcome.as_str(), r.code), (want, code));
            let seen = f.seen.lock().unwrap();
            assert!(seen[0].1, "elevated");
            assert!(seen[0].0.contains("--install --no-distribution"));
        }
        let f = Fake::new(vec![Ok((0, String::new()))]);
        run_setup(&f, &Setup::Update).unwrap();
        assert!(f.seen.lock().unwrap()[0].0.contains("--update"));
        assert!(run_setup(&Fake::new(vec![Err(Error::Invalid("timeout".into()))]), &Setup::Install).is_err());
    }

    #[test]
    fn the_msi_route_enables_both_features_then_installs_the_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("wsl.2.4.8.0.x64.msi");
        std::fs::write(&p, b"x").unwrap();
        let s = script_for(&Setup::Msi(&p)).unwrap();
        assert!(s.contains("VirtualMachinePlatform") && s.contains("Microsoft-Windows-Subsystem-Linux"));
        assert!(s.contains("msiexec.exe") && s.contains(p.to_str().unwrap()) && s.contains("/norestart"));
        assert!(s.find("VirtualMachinePlatform").unwrap() < s.find("msiexec").unwrap());
    }

    #[test]
    fn only_a_plain_existing_msi_file_is_accepted() {
        let d = tempfile::tempdir().unwrap();
        let ok = d.path().join("wsl.msi");
        std::fs::write(&ok, b"x").unwrap();
        assert!(msi_ok(&ok));
        assert!(!msi_ok(&d.path().join("missing.msi")), "must exist");
        let exe = d.path().join("wsl.exe");
        std::fs::write(&exe, b"x").unwrap();
        assert!(!msi_ok(&exe));
        for bad in ["a'b.msi", "a\"b.msi", "a`b.msi", "a$b.msi", "a;b.msi", "a\nb.msi"] {
            let p = d.path().join(bad);
            if std::fs::write(&p, b"x").is_ok() {
                assert!(!msi_ok(&p), "{bad:?}");
            }
            assert!(script_for(&Setup::Msi(&p)).is_err());
        }
    }

    #[test]
    fn the_elevated_wrapper_carries_the_script_encoded_and_reports_a_refusal() {
        let w = elevate("wsl.exe --update");
        assert!(w.contains("-Verb RunAs") && w.contains("-Wait") && w.contains(&format!("exit {DECLINED}")));
        assert!(!w.contains("wsl.exe --update"), "the script travels encoded, not as text to be re-parsed");
        use base64::Engine;
        let enc = w.split("'-EncodedCommand','").nth(1).unwrap().split('\'').next().unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(enc).unwrap();
        let units: Vec<u16> = raw.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16(&units).unwrap(), "wsl.exe --update");
    }

    #[test]
    fn restart_asks_for_a_delayed_shutdown() {
        let f = Fake::new(vec![Ok((0, String::new()))]);
        restart(&f).unwrap();
        let seen = f.seen.lock().unwrap();
        assert!(!seen[0].1 && seen[0].0.contains("/r /t 30"));
        assert!(restart(&Fake::new(vec![Ok((5, String::new()))])).is_err());
    }
}
