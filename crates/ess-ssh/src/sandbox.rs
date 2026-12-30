//! 샌드박스 engine: runs the Linux of a sandbox. Only WSL (`wsl.exe`) for now.
//!
//! Everything here goes through the [`Runner`] trait, so the commands this builds and the way it reads `wsl.exe`'s output are
//! tested on any system with a scripted stand-in. What `wsl.exe` really does can only be seen on Windows.
//!
//! The rules it keeps: only distros named `ess-lab-…` are ever started, stopped, exported or removed; the sandbox cannot see the
//! Windows drives or run Windows programs; it listens on `127.0.0.1` only, on a port of its own (the WSL distros of one PC share
//! one network address), and logs in with a key.

use crate::conn::connect;
use crate::sshd::{run_root, RootRun};
use crate::Timeouts;
use ess_core::model::{KeyEntry, Server};
use ess_core::sandbox::{distro_name_ok, SANDBOX_USER};
use ess_core::scenarios::{apply_script, Where};
use ess_core::{Error, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// -------------------------------------------------------------------------------------------------
// Running wsl.exe
// -------------------------------------------------------------------------------------------------

/// What one `wsl.exe` call gave back.
#[derive(Debug, Clone, Default)]
pub struct WslOut {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl WslOut {
    /// `wsl.exe`'s own messages (lists, status, errors) are UTF-16; what a Linux program prints is UTF-8.
    pub fn wsl_text(&self) -> String {
        let mut t = decode(&self.stdout);
        let e = decode(&self.stderr);
        if !e.trim().is_empty() {
            if !t.is_empty() && !t.ends_with('\n') {
                t.push('\n');
            }
            t.push_str(&e);
        }
        t
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).replace('\r', "")
    }
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

/// UTF-16 (what `wsl.exe` writes, without a byte-order mark) or UTF-8, as plain text with `\n` line ends.
pub fn decode(b: &[u8]) -> String {
    // UTF-16LE text has a zero in the high byte of every ASCII character (a line end or a space is enough to show it);
    // UTF-8 text has no zero bytes at all
    let wide = b.len() >= 2 && b.len() % 2 == 0 && (b.starts_with(&[0xff, 0xfe]) || b.iter().skip(1).step_by(2).any(|&c| c == 0));
    let s = if wide {
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b).into_owned()
    };
    s.trim_start_matches('\u{feff}').replace('\r', "")
}

/// Where `wsl.exe` is called from. The real one starts the program; tests script the answers.
pub trait Runner: Send + Sync {
    fn run(&self, args: &[&str], stdin: Option<&[u8]>, timeout: Duration) -> Result<WslOut>;
    /// Like `run`, and `live` gets everything the program has printed so far (stdout, stderr) each time more arrives,
    /// so a long download can show its percentage. A runner that cannot do that just runs and never calls `live`.
    fn run_live(&self, args: &[&str], stdin: Option<&[u8]>, timeout: Duration, live: &mut dyn FnMut(&[u8], &[u8])) -> Result<WslOut> {
        let _ = live;
        self.run(args, stdin, timeout)
    }
    /// Start a program that is left running (the process that keeps a distro awake).
    fn spawn(&self, args: &[&str]) -> Result<Child>;
}

/// The last `NN.N%` in what `wsl.exe` printed (its download bar), if any.
pub fn last_percent(text: &str) -> Option<f32> {
    let b: Vec<char> = text.chars().collect();
    let mut i = b.len();
    while i > 0 {
        i -= 1;
        if b[i] == '%' {
            let mut j = i;
            while j > 0 && (b[j - 1].is_ascii_digit() || b[j - 1] == '.') {
                j -= 1;
            }
            if j < i {
                let n: String = b[j..i].iter().collect();
                if let Ok(v) = n.parse::<f32>() {
                    if (0.0..=100.0).contains(&v) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Runs the real `wsl.exe`.
pub struct SystemRunner;

fn command(args: &[&str]) -> Command {
    let mut c = Command::new("wsl.exe");
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

impl Runner for SystemRunner {
    fn run(&self, args: &[&str], stdin: Option<&[u8]>, timeout: Duration) -> Result<WslOut> {
        self.run_live(args, stdin, timeout, &mut |_, _| {})
    }

    fn run_live(&self, args: &[&str], stdin: Option<&[u8]>, timeout: Duration, live: &mut dyn FnMut(&[u8], &[u8])) -> Result<WslOut> {
        let mut child = command(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { Error::NotFound("wsl.exe".into()) } else { Error::Invalid(format!("wsl.exe: {e}")) })?;
        if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
            let data = data.to_vec();
            std::thread::spawn(move || {
                let _ = si.write_all(&data);
            });
        }
        // both pipes are read as they fill (so the program never blocks on a full pipe) and handed over through a channel
        let (tx, rx) = std::sync::mpsc::channel::<(bool, Vec<u8>)>();
        let (so, se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let pump = |mut r: Box<dyn std::io::Read + Send>, err: bool, tx: std::sync::mpsc::Sender<(bool, Vec<u8>)>| {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = r.read(&mut buf) {
                    if n == 0 || tx.send((err, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            })
        };
        let h1 = pump(Box::new(so), false, tx.clone());
        let h2 = pump(Box::new(se), true, tx);
        let (mut out, mut errb) = (Vec::new(), Vec::new());
        let start = Instant::now();
        let code = loop {
            let mut got = false;
            while let Ok((err, d)) = rx.try_recv() {
                if err { errb.extend_from_slice(&d) } else { out.extend_from_slice(&d) }
                got = true;
            }
            if got {
                live(&out, &errb);
            }
            if let Some(st) = child.try_wait().map_err(|e| Error::Invalid(e.to_string()))? {
                break st.code().unwrap_or(-1);
            }
            if start.elapsed() > timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Invalid("wsl.exe did not finish in time".into()));
            }
            std::thread::sleep(Duration::from_millis(40));
        };
        let _ = h1.join();
        let _ = h2.join();
        while let Ok((err, d)) = rx.try_recv() {
            if err { errb.extend_from_slice(&d) } else { out.extend_from_slice(&d) }
        }
        Ok(WslOut { code, stdout: out, stderr: errb })
    }

    fn spawn(&self, args: &[&str]) -> Result<Child> {
        command(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| Error::Invalid(format!("wsl.exe: {e}")))
    }
}

// -------------------------------------------------------------------------------------------------
// Status and lists
// -------------------------------------------------------------------------------------------------

/// Whether WSL can be used, in a form the screen can act on.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WslStatus {
    /// `ready`, `missing` (no `wsl.exe`: not Windows, or WSL not installed) or `error` (it answered with a problem).
    pub state: String,
    /// `WSL version` as printed (`2.4.6.0`), when known.
    pub version: String,
    /// `wsl --install --name` (needed to put a Microsoft-list distro under a name of our own) exists from WSL 2.4.4.
    pub can_name_install: bool,
    /// What `wsl.exe` said, for the details line.
    pub detail: String,
    /// This is Windows: WSL can be set up from the app (anywhere else the sandbox cannot be used at all).
    pub windows: bool,
}

fn parse_version(s: &str) -> Option<Vec<u32>> {
    let l = s.lines().find(|l| l.to_ascii_lowercase().contains("wsl") && l.contains(':') && l.chars().any(|c| c.is_ascii_digit()))?;
    let v: String = l.split(':').nth(1)?.trim().chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let n: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    (!n.is_empty()).then_some(n)
}

pub fn wsl_status(r: &dyn Runner) -> WslStatus {
    let t = Duration::from_secs(20);
    let ver = match r.run(&["--version"], None, t) {
        Err(Error::NotFound(_)) => {
            return WslStatus { state: "missing".into(), version: String::new(), can_name_install: false, detail: "wsl.exe not found".into(), windows: cfg!(windows) };
        }
        Err(e) => return WslStatus { state: "error".into(), version: String::new(), can_name_install: false, detail: e.to_string(), windows: cfg!(windows) },
        Ok(o) => o,
    };
    if ver.ok() {
        let text = ver.wsl_text();
        let v = parse_version(&text);
        let can = v.as_ref().is_some_and(|v| (v.first().copied().unwrap_or(0), v.get(1).copied().unwrap_or(0), v.get(2).copied().unwrap_or(0)) >= (2, 4, 4));
        let version = v.map(|v| v.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")).unwrap_or_default();
        return WslStatus { state: "ready".into(), version, can_name_install: can, detail: text.trim().to_string(), windows: cfg!(windows) };
    }
    // An old inbox wsl.exe has no --version; --status tells whether the feature is on at all.
    match r.run(&["--status"], None, t) {
        Ok(o) if o.ok() => WslStatus { state: "ready".into(), version: String::new(), can_name_install: false, detail: o.wsl_text().trim().to_string(), windows: cfg!(windows) },
        Ok(o) => WslStatus { state: "error".into(), version: String::new(), can_name_install: false, detail: o.wsl_text().trim().to_string(), windows: cfg!(windows) },
        Err(e) => WslStatus { state: "error".into(), version: String::new(), can_name_install: false, detail: e.to_string(), windows: cfg!(windows) },
    }
}

/// One distro the Microsoft list offers.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OnlineDistro {
    pub name: String,
    pub friendly: String,
}

/// Read `wsl --list --online`. The words around the table are translated by Windows, so only its shape is used: after the
/// header, one line per distro, a name, two or more spaces, and the friendly name.
pub fn parse_online(text: &str) -> Vec<OnlineDistro> {
    let mut out = Vec::new();
    let mut seen_blank = false;
    for l in text.lines() {
        if l.trim().is_empty() {
            seen_blank = true;
            continue;
        }
        if !seen_blank {
            continue;
        }
        let name: String = l.chars().take_while(|c| !c.is_whitespace()).collect();
        let rest = l[name.len()..].trim_start_matches(' ');
        if name.is_empty() || l[name.len()..].len() - rest.len() < 2 || rest.trim().is_empty() {
            continue;
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            continue; // the (translated) header, or a sentence
        }
        if name.eq_ignore_ascii_case("NAME") {
            continue;
        }
        out.push(OnlineDistro { name, friendly: rest.trim().to_string() });
    }
    out
}

pub fn list_online(r: &dyn Runner) -> Result<Vec<OnlineDistro>> {
    let o = r.run(&["--list", "--online"], None, Duration::from_secs(40))?;
    if !o.ok() {
        return Err(Error::Invalid(o.wsl_text().trim().to_string()));
    }
    // Oracle Linux comes as a "legacy" package: WSL cannot install it under a name of our own (`--name`), so it is not offered
    Ok(parse_online(&o.wsl_text()).into_iter().filter(|d| !d.name.starts_with("OracleLinux_")).collect())
}

/// The names `wsl --list --quiet` prints (one per line).
fn names(o: &WslOut) -> Vec<String> {
    o.wsl_text().lines().map(|l| l.trim().trim_start_matches("* ").to_string()).filter(|l| !l.is_empty()).collect()
}

/// A sandbox distro that exists in WSL, and whether it runs now.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Installed {
    pub distro: String,
    pub running: bool,
}

/// Only the distros this app made (`ess-lab-…`).
pub fn installed(r: &dyn Runner) -> Result<Vec<Installed>> {
    let all = r.run(&["--list", "--quiet"], None, Duration::from_secs(20))?;
    if !all.ok() {
        // no distro at all makes some versions answer with an error and a note, not an empty list
        return Ok(vec![]);
    }
    let running: Vec<String> = r.run(&["--list", "--running", "--quiet"], None, Duration::from_secs(20)).map(|o| if o.ok() { names(&o) } else { vec![] }).unwrap_or_default();
    Ok(names(&all).into_iter().filter(|n| distro_name_ok(n)).map(|n| Installed { running: running.contains(&n), distro: n }).collect())
}

// -------------------------------------------------------------------------------------------------
// Making one
// -------------------------------------------------------------------------------------------------

/// Where the image of a new sandbox comes from.
#[derive(Debug, Clone)]
pub enum Source {
    /// A name from the Microsoft list (`wsl --list --online`).
    Online(String),
    /// A root file system archive on this PC (`.tar`, `.tar.gz`, `.tgz`, `.tar.xz`).
    File(PathBuf),
}

pub fn online_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with('-') && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn archive_ok(p: &Path) -> bool {
    let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    !n.starts_with('-') && [".tar", ".tar.gz", ".tgz", ".tar.xz"].iter().any(|e| n.ends_with(e)) && p.is_file()
}

/// The script run inside the new distro as root: make sure `sshd` and `sudo` are there, make the login, set the port, and cut
/// the distro off from Windows. Prints `ESS_ERR_…` for what cannot be fixed without the internet.
pub fn setup_script(port: u16, public_key: &str) -> Result<String> {
    // the key is placed inside single quotes: it must not be able to leave them
    if public_key.contains('\'') || public_key.contains('\n') || !public_key.starts_with("ssh-") || public_key.len() > 600 {
        return Err(Error::Invalid("unusable public key".into()));
    }
    Ok(format!(
        r##"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PORT={port}; U={SANDBOX_USER}; KEY='{public_key}'
pm() {{ if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; elif command -v yum >/dev/null 2>&1; then echo yum; elif command -v apk >/dev/null 2>&1; then echo apk; elif command -v zypper >/dev/null 2>&1; then echo zypper; elif command -v pacman >/dev/null 2>&1; then echo pacman; else echo none; fi; }}
LOG=/tmp/ess-setup.log; : > "$LOG" 2>/dev/null
# Arch images come with an empty package keyring and no usable mirror: without these two steps pacman refuses everything
arch_prep() {{
  [ -d /etc/pacman.d/gnupg ] && [ -s /etc/pacman.d/gnupg/pubring.gpg ] || {{ pacman-key --init; pacman-key --populate archlinux; }}
  grep -qs '^Server' /etc/pacman.d/mirrorlist || sed -i 's/^#Server/Server/' /etc/pacman.d/mirrorlist
  grep -qs '^Server' /etc/pacman.d/mirrorlist || echo 'Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch' >> /etc/pacman.d/mirrorlist
}}
need_once() {{
  case "$(pm)" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get update -qq >>"$LOG" 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >>"$LOG" 2>&1 ;;
    dnf) dnf install -y -q "$@" >>"$LOG" 2>&1 ;;
    yum) yum install -y -q "$@" >>"$LOG" 2>&1 ;;
    apk) apk add -q "$@" >>"$LOG" 2>&1 ;;
    zypper) zypper -n -q install "$@" >>"$LOG" 2>&1 ;;
    pacman) arch_prep >>"$LOG" 2>&1; pacman -Sy --noconfirm --needed "$@" >>"$LOG" 2>&1 ;;
    *) return 1 ;;
  esac
}}
# A mirror that is slow or has just moved on ("Cannot download …rpm: All mirrors were tried") often works a moment later with fresh metadata: try three times
need() {{
  [ "${{ESS_OFFLINE:-}}" = 1 ] && {{ echo "closed-network mode: nothing is downloaded" >>"$LOG"; return 1; }}
  n=1
  while [ "$n" -le 3 ]; do
    need_once "$@" && return 0
    echo "(try $n of 3 failed)" >>"$LOG"
    case "$(pm)" in dnf) dnf clean all >>"$LOG" 2>&1 ;; yum) yum clean all >>"$LOG" 2>&1 ;; esac
    n=$((n+1)); sleep 3
  done
  return 1
}}
SSHD=$(command -v sshd 2>/dev/null || ls /usr/sbin/sshd 2>/dev/null)
if [ -z "$SSHD" ]; then
  case "$(pm)" in apk|pacman) need openssh ;; *) need openssh-server ;; esac
  SSHD=$(command -v sshd 2>/dev/null || ls /usr/sbin/sshd 2>/dev/null)
fi
[ -n "$SSHD" ] || {{ echo ESS_ERR_NOSSHD; echo "ESS_DETAIL=$(grep -v '^[[:space:]]*$' "$LOG" 2>/dev/null | tail -n 1 | cut -c1-200)"; exit 1; }}
command -v sudo >/dev/null 2>&1 || need sudo
command -v sudo >/dev/null 2>&1 || {{ echo ESS_ERR_NOSUDO; exit 1; }}
id "$U" >/dev/null 2>&1 || useradd -m -s /bin/bash "$U" >/dev/null 2>&1 || adduser -D -s /bin/sh "$U" >/dev/null 2>&1 || adduser --disabled-password --gecos '' "$U" >/dev/null 2>&1
id "$U" >/dev/null 2>&1 || {{ echo ESS_ERR_NOUSER; exit 1; }}
# No password can ever match "*ESS*", and unlike a locked account ("!") sshd without PAM (openSUSE, Alpine, Arch…) still
# lets a key in. Not a lone "*", which musl's crypt() answers to an over-long password (CVE-2026-123158)
usermod -p '*ESS*' "$U" >/dev/null 2>&1 || sed -i "s/^$U:[^:]*:/$U:*ESS*:/" /etc/shadow 2>/dev/null || passwd -l "$U" >/dev/null 2>&1 || true
H=$(getent passwd "$U" | cut -d: -f6); [ -n "$H" ] || H=/home/$U
mkdir -p "$H/.ssh" && printf '%s\n' "$KEY" > "$H/.ssh/authorized_keys" && chmod 700 "$H/.ssh" && chmod 600 "$H/.ssh/authorized_keys" && chown -R "$U" "$H/.ssh" 2>/dev/null
mkdir -p /etc/sudoers.d && printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$U" > /etc/sudoers.d/90-ess-lab && chmod 440 /etc/sudoers.d/90-ess-lab
grep -qs '^#includedir /etc/sudoers.d\|^@includedir /etc/sudoers.d' /etc/sudoers || printf '#includedir /etc/sudoers.d\n' >> /etc/sudoers
ssh-keygen -A >/dev/null 2>&1
mkdir -p /etc/ssh /run/sshd
[ -e /etc/ssh/sshd_config ] || : > /etc/ssh/sshd_config
sed -i '/^# ESS-LAB-BEGIN base$/,/^# ESS-LAB-END base$/d' /etc/ssh/sshd_config
{{ printf '# ESS-LAB-BEGIN base\nPort %s\nListenAddress 127.0.0.1\n# ESS-LAB-END base\n' "$PORT"; cat /etc/ssh/sshd_config; }} > /etc/ssh/sshd_config.new && cat /etc/ssh/sshd_config.new > /etc/ssh/sshd_config; rm -f /etc/ssh/sshd_config.new
"$SSHD" -t 2>/dev/null || {{ echo ESS_ERR_SSHDCONF; exit 1; }}
if [ -x /lib/systemd/systemd ] || [ -x /usr/lib/systemd/systemd ]; then
  SD=true
  # Ubuntu starts sshd from a socket that ignores Port: turn the socket off and run the service itself
  systemctl disable ssh.socket >/dev/null 2>&1; systemctl mask ssh.socket >/dev/null 2>&1
  systemctl enable ssh.service >/dev/null 2>&1 || systemctl enable sshd.service >/dev/null 2>&1
else SD=false; fi
printf '[boot]\nsystemd=%s\n\n[user]\ndefault=%s\n\n[automount]\nenabled=false\n\n[interop]\nenabled=false\nappendWindowsPath=false\n' "$SD" "$U" > /etc/wsl.conf
echo ESS_SETUP_OK
"##
    ))
}

/// Why a setup (or an install) failed, in plain language, from what the script printed.
pub fn setup_failure(out: &str) -> String {
    for (m, t) in [
        ("ESS_ERR_NOSSHD", "이 이미지에는 sshd(SSH 서버)가 없고, 설치도 하지 못했습니다. 인터넷이 되는 곳에서 sshd 를 넣은 이미지를 만들어 가져오세요."),
        ("ESS_ERR_NOSUDO", "이 이미지에는 sudo 가 없고, 설치도 하지 못했습니다. sudo 를 넣은 이미지를 가져오세요."),
        ("ESS_ERR_NOUSER", "이미지에 접속용 계정을 만들지 못했습니다."),
        ("ESS_ERR_SSHDCONF", "sshd 설정이 올바르지 않습니다."),
    ] {
        if out.lines().any(|l| l.trim() == m) {
            // what the package manager last said, when the script passed it on
            let d = out.lines().find_map(|l| l.trim().strip_prefix("ESS_DETAIL=")).map(str::trim).filter(|d| !d.is_empty());
            return match d {
                Some(d) => format!("{t} (설치 중 마지막 메시지: {d})"),
                None => t.into(),
            };
        }
    }
    "샌드박스 설정에 실패했습니다.".into()
}

/// Turn what `wsl.exe` said about a failed install/import into a plain sentence (the known causes first).
pub fn explain_wsl_error(text: &str) -> String {
    let l = text.to_ascii_lowercase();
    let has = |s: &str| l.contains(s);
    if has("virtualization") || has("hcs_e_hyperv_not_installed") || has("0x80370102") || has("0x80070003") && has("virtual") {
        "가상화 기능이 꺼져 있습니다. BIOS 에서 가상화(Intel VT-x / AMD-V)를 켜고, 'Windows 기능'에서 '가상 머신 플랫폼'을 켜세요(관리자 권한, 재부팅 필요).".into()
    } else if has("virtual machine platform") || has("0x8007019e") || has("optional component") {
        "Windows 기능 'Linux용 Windows 하위 시스템'과 '가상 머신 플랫폼'을 켜야 합니다(관리자 권한, 재부팅 필요).".into()
    } else if has("already exists") || has("exists") && has("distribution") {
        "같은 이름의 배포판이 이미 있습니다.".into()
    } else if has("disk") && has("space") || has("0x80070070") {
        "디스크 공간이 부족합니다.".into()
    } else if has("legacy") || text.contains("레거시") {
        "이 배포판은 이름을 붙여 설치할 수 없는 오래된 방식(레거시)이라 샌드박스로 쓸 수 없습니다. 목록에서 다른 배포판을 골라 주세요. (예: Ubuntu-24.04, Debian, AlmaLinux, Arch)".into()
    } else if has("name") && has("unrecognized") || has("unknown option") || has("invalid command line") {
        "이 WSL 버전은 이름을 지정한 설치를 지원하지 않습니다. 'wsl --update' 로 WSL 을 업데이트하세요(WSL 2.4.4 이상).".into()
    } else {
        let t: String = text.trim().lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().chars().take(240).collect();
        if t.is_empty() { "WSL 이 오류를 냈습니다.".into() } else { format!("WSL 오류: {t}") }
    }
}

/// What a finished creation leaves behind.
#[derive(Debug, Clone, Serialize)]
pub struct Created {
    pub snapshot: String,
}

/// Make the distro: put the image under the sandbox's own name, set it up, and keep a copy of how it is then (for 초기화).
/// `progress` gets a short step name before each long step (and, while an image downloads, its percentage). On any failure the half-made distro is removed again.
pub fn create(r: &dyn Runner, distro: &str, dir: &Path, source: &Source, port: u16, public_key: &str, progress: &mut dyn FnMut(&str, Option<f32>)) -> Result<Created> {
    create_with(r, distro, dir, source, port, public_key, false, progress)
}

/// [`create`]; `offline` (closed-network mode) keeps the new distro from downloading what its image lacks.
#[allow(clippy::too_many_arguments)]
pub fn create_with(r: &dyn Runner, distro: &str, dir: &Path, source: &Source, port: u16, public_key: &str, offline: bool, progress: &mut dyn FnMut(&str, Option<f32>)) -> Result<Created> {
    if !distro_name_ok(distro) {
        return Err(Error::Invalid("invalid distro name".into()));
    }
    let script = setup_script(port, public_key)?;
    let script = if offline { format!("ESS_OFFLINE=1\n{script}") } else { script };
    std::fs::create_dir_all(dir).map_err(|e| Error::Invalid(format!("cannot create {}: {e}", dir.display())))?;
    let install_dir = dir.join("distro");
    let snap = dir.join("base.tar");
    let long = Duration::from_secs(1800);
    let dirs = install_dir.to_string_lossy().to_string();
    let result: Result<Created> = (|| {
        progress("import", None);
        let o = match source {
            Source::Online(name) => {
                if !online_name_ok(name) {
                    return Err(Error::Invalid("invalid distro name from the list".into()));
                }
                // the download bar `wsl.exe` prints is read as it comes, so the screen can show the real percentage
                let mut last = -1.0f32;
                r.run_live(&["--install", "-d", name, "--name", distro, "--no-launch", "--web-download"], None, long, &mut |so, se| {
                    let text = format!("{}\n{}", decode(so), decode(se));
                    if let Some(p) = last_percent(&text) {
                        if p != last {
                            last = p;
                            progress("import", Some(p));
                        }
                    }
                })?
            }
            Source::File(f) => {
                if !archive_ok(f) {
                    return Err(Error::Invalid("not a .tar / .tar.gz / .tgz / .tar.xz file".into()));
                }
                let fs = f.to_string_lossy().to_string();
                r.run(&["--import", distro, &dirs, &fs, "--version", "2"], None, long)?
            }
        };
        if !o.ok() {
            return Err(Error::Invalid(explain_wsl_error(&o.wsl_text())));
        }
        progress("setup", None);
        let o = r.run(&["-d", distro, "-u", "root", "--exec", "sh", "-s"], Some(script.as_bytes()), long)?;
        let text = o.text();
        if !text.lines().any(|l| l.trim() == "ESS_SETUP_OK") {
            return Err(Error::Invalid(setup_failure(&text)));
        }
        // let wsl.conf take effect, then keep this state: 초기화 imports it again
        let _ = r.run(&["--terminate", distro], None, Duration::from_secs(60));
        progress("snapshot", None);
        let sn = snap.to_string_lossy().to_string();
        let o = r.run(&["--export", distro, &sn], None, long)?;
        if !o.ok() {
            return Err(Error::Invalid(explain_wsl_error(&o.wsl_text())));
        }
        Ok(Created { snapshot: sn })
    })();
    if result.is_err() {
        let _ = r.run(&["--unregister", distro], None, Duration::from_secs(120));
        let _ = std::fs::remove_dir_all(dir);
    }
    result
}

// -------------------------------------------------------------------------------------------------
// Start, stop, reset, delete
// -------------------------------------------------------------------------------------------------

/// The processes that keep started distros awake (WSL stops a distro that has nothing running in it).
static KEEPALIVE: Mutex<Option<HashMap<String, Child>>> = Mutex::new(None);

fn keep_alive(r: &dyn Runner, distro: &str) {
    let mut g = KEEPALIVE.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if let Some(c) = m.get_mut(distro) {
        if matches!(c.try_wait(), Ok(None)) {
            return;
        }
    }
    if let Ok(c) = r.spawn(&["-d", distro, "-u", "root", "--exec", "sleep", "infinity"]) {
        m.insert(distro.to_string(), c);
    }
}

fn drop_keep_alive(distro: &str) {
    let mut g = KEEPALIVE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut c) = g.as_mut().and_then(|m| m.remove(distro)) {
        let _ = c.kill();
        let _ = c.wait();
    }
}

fn port_open(port: u16, wait: Duration) -> bool {
    let end = Instant::now() + wait;
    loop {
        if std::net::TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(400)).is_ok() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// Start the distro and wait until its sshd answers on `127.0.0.1:port`.
pub fn start(r: &dyn Runner, distro: &str, port: u16) -> Result<()> {
    if !distro_name_ok(distro) {
        return Err(Error::Invalid("invalid distro name".into()));
    }
    let o = r.run(&["-d", distro, "-u", "root", "--exec", "sh", "-c", "mkdir -p /run/sshd; true"], None, Duration::from_secs(120))?;
    if !o.ok() {
        return Err(Error::Invalid(explain_wsl_error(&o.wsl_text())));
    }
    keep_alive(r, distro);
    if port_open(port, Duration::from_secs(25)) {
        return Ok(());
    }
    // no systemd (or it did not start the service): start sshd directly
    let _ = r.run(&["-d", distro, "-u", "root", "--exec", "sh", "-c", "mkdir -p /run/sshd; pgrep -x sshd >/dev/null 2>&1 || $(command -v sshd || echo /usr/sbin/sshd)"], None, Duration::from_secs(30));
    if port_open(port, Duration::from_secs(15)) {
        return Ok(());
    }
    Err(Error::Invalid("sshd 가 응답하지 않습니다. 샌드박스를 삭제하고 다시 만들어 보세요.".into()))
}

pub fn stop(r: &dyn Runner, distro: &str) -> Result<()> {
    if !distro_name_ok(distro) {
        return Err(Error::Invalid("invalid distro name".into()));
    }
    drop_keep_alive(distro);
    let _ = r.run(&["--terminate", distro], None, Duration::from_secs(60))?;
    Ok(())
}

/// Stop everything this process started (at quit).
pub fn stop_all(r: &dyn Runner) {
    let names: Vec<String> = KEEPALIVE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    for n in names {
        let _ = stop(r, &n);
    }
}

pub fn delete(r: &dyn Runner, distro: &str, dir: &Path) -> Result<()> {
    if !distro_name_ok(distro) {
        return Err(Error::Invalid("invalid distro name".into()));
    }
    drop_keep_alive(distro);
    let o = r.run(&["--unregister", distro], None, Duration::from_secs(300));
    match o {
        Ok(o) if !o.ok() => {
            // already gone is fine
            let t = o.wsl_text().to_ascii_lowercase();
            if !(t.contains("not exist") || t.contains("no distribution") || t.contains("there is no distribution")) && installed(r).map(|l| l.iter().any(|i| i.distro == distro)).unwrap_or(true) {
                return Err(Error::Invalid(explain_wsl_error(&o.wsl_text())));
            }
        }
        Err(e) => return Err(e),
        _ => {}
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Back to how it was when it was made: remove the distro and import the kept copy again.
pub fn reset(r: &dyn Runner, distro: &str, dir: &Path, port: u16) -> Result<()> {
    if !distro_name_ok(distro) {
        return Err(Error::Invalid("invalid distro name".into()));
    }
    let snap = dir.join("base.tar");
    if !snap.is_file() {
        return Err(Error::NotFound("the saved copy of this sandbox".into()));
    }
    drop_keep_alive(distro);
    let _ = r.run(&["--unregister", distro], None, Duration::from_secs(300));
    let install = dir.join("distro");
    let _ = std::fs::remove_dir_all(&install);
    std::fs::create_dir_all(&install).map_err(|e| Error::Invalid(e.to_string()))?;
    let (is, ss) = (install.to_string_lossy().to_string(), snap.to_string_lossy().to_string());
    let o = r.run(&["--import", distro, &is, &ss, "--version", "2"], None, Duration::from_secs(1800))?;
    if !o.ok() {
        return Err(Error::Invalid(explain_wsl_error(&o.wsl_text())));
    }
    start(r, distro, port)
}

// -------------------------------------------------------------------------------------------------
// Planting scenarios (over SSH, like any server)
// -------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScenarioRun {
    pub applied: Vec<String>,
    pub failed: Vec<String>,
}

/// Read what the planting script printed.
pub fn parse_scenario_run(out: &str) -> ScenarioRun {
    let mut r = ScenarioRun::default();
    for l in out.lines() {
        if let Some(id) = l.trim().strip_prefix("ESS_LAB_APPLY ") {
            r.applied.push(id.trim().to_string());
        } else if let Some(id) = l.trim().strip_prefix("ESS_LAB_FAILED ") {
            let id = id.trim().to_string();
            r.applied.retain(|a| *a != id);
            r.failed.push(id);
        }
    }
    r
}

/// Plant the scenarios in a running sandbox, as root through the sandbox's own login (`sudo` without a password).
pub async fn apply_scenarios(server: &Server, key: &KeyEntry, ids: &[String], w: Where<'_>, timeouts: Timeouts) -> Result<ScenarioRun> {
    if ids.is_empty() {
        return Ok(ScenarioRun::default());
    }
    let script = apply_script(ids, w)?;
    let h = connect(server, key, &[], timeouts.connect, false).await?;
    let res = run_root(&h, &script, None, Duration::from_secs(120).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    match res? {
        RootRun::Output(out) => Ok(parse_scenario_run(&out)),
        RootRun::NoAdmin(_) => Err(Error::Invalid("the sandbox login could not become root".into())),
    }
}

/// Which planted problems are still there and which are gone.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ScenarioCheck {
    pub present: Vec<String>,
    pub fixed: Vec<String>,
}

pub fn parse_scenario_check(out: &str) -> ScenarioCheck {
    let mut r = ScenarioCheck::default();
    for l in out.lines() {
        if let Some(id) = l.trim().strip_prefix("ESS_LAB_PRESENT ") {
            r.present.push(id.trim().to_string());
        } else if let Some(id) = l.trim().strip_prefix("ESS_LAB_FIXED ") {
            r.fixed.push(id.trim().to_string());
        }
    }
    r
}

/// Ask a running sandbox whether the problems planted in it are fixed (read only: nothing is changed there).
pub async fn check_scenarios(server: &Server, key: &KeyEntry, ids: &[String], timeouts: Timeouts) -> Result<ScenarioCheck> {
    if ids.is_empty() {
        return Ok(ScenarioCheck::default());
    }
    let script = ess_core::scenarios::verify_script(ids)?;
    let h = connect(server, key, &[], timeouts.connect, false).await?;
    let res = run_root(&h, &script, None, Duration::from_secs(60).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    match res? {
        RootRun::Output(out) => Ok(parse_scenario_check(&out)),
        RootRun::NoAdmin(_) => Err(Error::Invalid("the sandbox login could not become root".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as M;

    #[test]
    fn the_check_output_is_read_per_scenario() {
        let r = parse_scenario_check("x\nESS_LAB_PRESENT weak-umask\nESS_LAB_FIXED ssh-root-login\nESS_RC=0\n");
        assert_eq!(r.present, ["weak-umask"]);
        assert_eq!(r.fixed, ["ssh-root-login"]);
        let s = ess_core::scenarios::verify_script(&["ssh-root-login".into()]).unwrap();
        assert!(s.contains("ESS_LAB_PRESENT ssh-root-login") && s.contains("permitrootlogin yes"));
        assert!(ess_core::scenarios::verify_script(&["nope".into()]).is_err());
    }

    /// Answers scripted by the first word(s) of the call; remembers every call.
    struct Fake {
        calls: M<Vec<String>>,
        answers: Vec<(&'static str, i32, Vec<u8>)>,
    }
    fn u16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }
    impl Fake {
        fn new(answers: Vec<(&'static str, i32, Vec<u8>)>) -> Self {
            Self { calls: M::new(vec![]), answers }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }
    impl Runner for Fake {
        fn run(&self, args: &[&str], stdin: Option<&[u8]>, _t: Duration) -> Result<WslOut> {
            let line = args.join(" ");
            self.calls.lock().unwrap().push(if stdin.is_some() { format!("{line} <stdin>") } else { line.clone() });
            for (prefix, code, out) in &self.answers {
                if *prefix == "NOTFOUND" {
                    return Err(Error::NotFound("wsl.exe".into()));
                }
                if line.starts_with(prefix) {
                    return Ok(WslOut { code: *code, stdout: out.clone(), stderr: vec![] });
                }
            }
            Ok(WslOut::default())
        }
        /// An install prints its download bar in pieces: the scripted answer is handed over as two chunks.
        fn run_live(&self, args: &[&str], stdin: Option<&[u8]>, t: Duration, live: &mut dyn FnMut(&[u8], &[u8])) -> Result<WslOut> {
            let o = self.run(args, stdin, t)?;
            let half = (o.stdout.len() / 2) & !1;
            live(&o.stdout[..half], &[]);
            live(&o.stdout, &[]);
            Ok(o)
        }
        fn spawn(&self, _args: &[&str]) -> Result<Child> {
            Err(Error::Invalid("no spawn in tests".into()))
        }
    }

    #[test]
    fn distros_wsl_cannot_install_under_a_name_are_not_offered() {
        let table = "다음은 설치할 수 있는 유효한 배포 목록입니다.\r\n\r\nNAME                   FRIENDLY NAME\r\nUbuntu-24.04           Ubuntu 24.04 LTS\r\nOracleLinux_7_9        Oracle Linux 7.9\r\nOracleLinux_9_1        Oracle Linux 9.1\r\narchlinux              Arch Linux\r\n";
        let r = Fake::new(vec![("--list --online", 0, u16le(table))]);
        let names: Vec<String> = list_online(&r).unwrap().into_iter().map(|d| d.name).collect();
        assert_eq!(names, ["Ubuntu-24.04", "archlinux"]);
    }

    #[test]
    fn the_download_percentage_is_read_from_what_wsl_prints() {
        assert_eq!(last_percent("Downloading: Ubuntu  [=====   ] 45.5%"), Some(45.5));
        assert_eq!(last_percent("Downloading 10%\nDownloading 11.2%\nInstalling"), Some(11.2));
        assert_eq!(last_percent("Installing: Ubuntu"), None);
        assert_eq!(last_percent("100% done, then 250%"), Some(100.0));
        assert_eq!(last_percent("%"), None);
    }

    #[test]
    fn utf16_and_utf8_are_both_read() {
        assert_eq!(decode(&u16le("\u{feff}Ubuntu\r\nDebian\r\n")), "Ubuntu\nDebian\n");
        assert_eq!(decode(b"plain text\r\n"), "plain text\n");
        assert_eq!(decode(&u16le("한글 목록")), "한글 목록");
        assert_eq!(decode(b""), "");
    }

    #[test]
    fn status_tells_missing_from_ready_and_knows_the_naming_install() {
        let missing = Fake::new(vec![("NOTFOUND", 0, vec![])]);
        assert_eq!(wsl_status(&missing).state, "missing");
        let ready = Fake::new(vec![("--version", 0, u16le("WSL version: 2.4.6.0\r\nKernel version: 5.15\r\n"))]);
        let s = wsl_status(&ready);
        assert_eq!((s.state.as_str(), s.version.as_str(), s.can_name_install), ("ready", "2.4.6.0", true));
        let old = Fake::new(vec![("--version", 0, u16le("WSL version: 2.1.5.0\r\n"))]);
        assert!(!wsl_status(&old).can_name_install);
        let inbox = Fake::new(vec![("--version", 1, u16le("Invalid command line option: --version")), ("--status", 0, u16le("Default Version: 2"))]);
        let s = wsl_status(&inbox);
        assert_eq!((s.state.as_str(), s.can_name_install), ("ready", false));
        let off = Fake::new(vec![("--version", 1, vec![]), ("--status", 1, u16le("The Windows Subsystem for Linux optional component is not enabled."))]);
        let s = wsl_status(&off);
        assert_eq!(s.state, "error");
        assert!(s.detail.contains("optional component"));
    }

    #[test]
    fn the_online_list_is_read_by_its_shape_even_when_windows_translates_the_words() {
        let en = "The following is a list of valid distributions that can be installed.\nInstall using 'wsl.exe --install <Distro>'.\n\nNAME                            FRIENDLY NAME\nUbuntu                          Ubuntu\nDebian                          Debian GNU/Linux\nkali-linux                      Kali Linux Rolling\nUbuntu-24.04                    Ubuntu 24.04 LTS\n";
        let d = parse_online(en);
        assert_eq!(d.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["Ubuntu", "Debian", "kali-linux", "Ubuntu-24.04"]);
        assert_eq!(d[1].friendly, "Debian GNU/Linux");
        let ko = "설치할 수 있는 유효한 배포 목록은 다음과 같습니다.\n'wsl.exe --install <Distro>'을 사용하여 설치합니다.\n\n이름                            친숙한 이름\nUbuntu                          Ubuntu\nAlmaLinux-9                     AlmaLinux OS 9\n";
        let d = parse_online(ko);
        assert_eq!(d.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["Ubuntu", "AlmaLinux-9"]);
        assert!(parse_online("").is_empty());
    }

    #[test]
    fn only_distros_the_app_made_are_listed() {
        let f = Fake::new(vec![
            ("--list --running", 0, u16le("ess-lab-b2\r\nUbuntu\r\n")),
            ("--list --quiet", 0, u16le("Ubuntu\r\ness-lab-a1\r\ness-lab-b2\r\nmy-own\r\n")),
        ]);
        let l = installed(&f).unwrap();
        assert_eq!(l, vec![Installed { distro: "ess-lab-a1".into(), running: false }, Installed { distro: "ess-lab-b2".into(), running: true }]);
        let none = Fake::new(vec![("--list --quiet", 1, u16le("Windows Subsystem for Linux has no installed distributions."))]);
        assert!(installed(&none).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_package_install_that_fails_on_the_mirror_is_tried_again_with_fresh_metadata() {
        let s = setup_script(22201, "ssh-ed25519 AAAAC3Nza lab@x").unwrap();
        let from = s.find("need_once() {").expect("need_once");
        let to = s.find("SSHD=$(command -v sshd").expect("SSHD");
        // dnf fails twice ("All mirrors were tried"), the third time it works; `dnf clean all` must have run in between
        let script = format!(
            "LOG=/dev/null; pm() {{ echo dnf; }}; sleep() {{ :; }}; C=0; CLEAN=0\n\
             dnf() {{ if [ \"$1\" = clean ]; then CLEAN=$((CLEAN+1)); return 0; fi; C=$((C+1)); [ \"$C\" -ge 3 ]; }}\n{}\n\
             need openssh-server && echo \"ok C=$C CLEAN=$CLEAN\"\n\
             C=-9; need openssh-server || echo \"gave-up\"\n",
            &s[from..to]
        );
        let o = std::process::Command::new("sh").arg("-c").arg(&script).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.contains("ok C=3 CLEAN=2"), "{out} {}", String::from_utf8_lossy(&o.stderr));
        assert!(out.contains("gave-up"), "after three failures it must give up: {out}");
    }

    #[test]
    fn the_setup_script_is_valid_shell_and_a_failed_install_names_its_last_message() {
        let s = setup_script(22201, "ssh-ed25519 AAAAC3Nza lab@x").unwrap();
        assert!(s.contains("pacman-key --init") && s.contains("pacman-key --populate archlinux"), "Arch needs its keyring set up first");
        assert!(s.contains("apk|pacman) need openssh ;;"), "Arch calls its SSH server package openssh, not openssh-server");
        assert!(s.contains("usermod -p '*ESS*'") && !s.contains("\npasswd -l \"$U\""), "a locked account (!) is refused by sshd without PAM: openSUSE, Alpine, Arch");
        let dir = std::env::temp_dir().join(format!("ess-setup-sh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("setup.sh");
        std::fs::write(&f, &s).unwrap();
        let ok = std::process::Command::new("sh").arg("-n").arg(&f).status();
        let _ = std::fs::remove_dir_all(&dir);
        if let Ok(st) = ok {
            assert!(st.success(), "the setup script must parse");
        }
        let m = setup_failure("ESS_ERR_NOSSHD\nESS_DETAIL=error: failed retrieving file 'openssh.pkg.tar.zst'\n");
        assert!(m.contains("sshd") && m.contains("failed retrieving file"), "{m}");
        assert!(!setup_failure("ESS_ERR_NOSSHD\nESS_DETAIL=\n").contains("마지막 메시지"));
    }

    #[test]
    fn the_setup_script_carries_the_port_and_key_and_refuses_a_key_that_could_break_out() {
        let s = setup_script(22201, "ssh-ed25519 AAAAC3Nza lab@x").unwrap();
        assert!(s.contains("PORT=22201") && s.contains("KEY='ssh-ed25519 AAAAC3Nza lab@x'") && s.contains("ListenAddress 127.0.0.1"));
        assert!(s.contains("[automount]\\nenabled=false") && s.contains("enabled=false\\nappendWindowsPath=false"));
        for bad in ["ssh-ed25519 A';rm -rf /;'", "ssh-ed25519 A\nB", "rsa AAA", ""] {
            assert!(setup_script(22201, bad).is_err(), "{bad:?}");
        }
        if let Ok(ok) = crate::sh_syntax_ok(&s) {
            assert!(ok, "setup script is not valid sh");
        }
    }

    #[test]
    fn creating_from_the_list_or_a_file_builds_the_right_commands_and_cleans_up_on_failure() {
        let dir = std::env::temp_dir().join(format!("ess-sbx-{}", std::process::id()));
        let tar = std::env::temp_dir().join(format!("ess-sbx-{}.tar", std::process::id()));
        std::fs::write(&tar, b"x").unwrap();
        let key = "ssh-ed25519 AAAA lab";
        let ok_setup: Vec<u8> = b"ESS_SETUP_OK\n".to_vec();

        let f = Fake::new(vec![("-d ess-lab-t1 -u root --exec sh -s", 0, ok_setup.clone())]);
        let mut steps = vec![];
        create(&f, "ess-lab-t1", &dir, &Source::Online("Ubuntu-24.04".into()), 22201, key, &mut |s, _| steps.push(s.to_string())).unwrap();
        let c = f.calls();
        assert_eq!(c[0], "--install -d Ubuntu-24.04 --name ess-lab-t1 --no-launch --web-download");
        assert!(c[1].starts_with("-d ess-lab-t1 -u root --exec sh -s"), "{c:?}");
        assert!(c.iter().any(|x| x == "--terminate ess-lab-t1") && c.iter().any(|x| x.starts_with("--export ess-lab-t1 ")));
        assert_eq!(steps, ["import", "setup", "snapshot"]);
        let _ = std::fs::remove_dir_all(&dir);

        let f = Fake::new(vec![("-d ess-lab-t2 -u root --exec sh -s", 0, ok_setup.clone())]);
        create(&f, "ess-lab-t2", &dir, &Source::File(tar.clone()), 22202, key, &mut |_, _| {}).unwrap();
        assert!(f.calls()[0].starts_with("--import ess-lab-t2 ") && f.calls()[0].ends_with(" --version 2"), "{:?}", f.calls());
        let _ = std::fs::remove_dir_all(&dir);

        // the download bar of the install reaches the screen as a percentage (the Fake prints it in two pieces)
        let f = Fake::new(vec![("--install", 0, u16le("Downloading: Ubuntu-24.04  [==    ] 12.0%\rDownloading: Ubuntu-24.04  [=====] 63.5%\r")), ("-d ess-lab-t5 -u root --exec sh -s", 0, ok_setup.clone())]);
        let mut pcts = vec![];
        create(&f, "ess-lab-t5", &dir, &Source::Online("Ubuntu-24.04".into()), 22205, key, &mut |s, p| { if let Some(p) = p { pcts.push((s.to_string(), p)); } }).unwrap();
        assert!(!pcts.is_empty() && pcts.iter().all(|(s, _)| s == "import") && pcts.last().unwrap().1 == 63.5, "{pcts:?}");
        let _ = std::fs::remove_dir_all(&dir);

        // no sshd and no internet: the half-made distro is removed and the reason is plain
        let f = Fake::new(vec![("-d ess-lab-t3 -u root --exec sh -s", 1, b"ESS_ERR_NOSSHD\n".to_vec())]);
        let e = create(&f, "ess-lab-t3", &dir, &Source::File(tar.clone()), 22203, key, &mut |_, _| {}).unwrap_err().to_string();
        assert!(e.contains("sshd"), "{e}");
        assert!(f.calls().iter().any(|x| x == "--unregister ess-lab-t3"));
        assert!(!dir.exists());

        // refuses what is not ours or not an archive
        let f = Fake::new(vec![]);
        assert!(create(&f, "Ubuntu", &dir, &Source::Online("Ubuntu".into()), 22201, key, &mut |_, _| {}).is_err());
        assert!(create(&f, "ess-lab-t4", &dir, &Source::File(PathBuf::from("/etc/passwd")), 22201, key, &mut |_, _| {}).is_err());
        assert!(create(&f, "ess-lab-t4", &dir, &Source::Online("-x; calc".into()), 22201, key, &mut |_, _| {}).is_err());
        assert!(f.calls().iter().all(|c| !c.contains("calc")));
        let _ = std::fs::remove_file(&tar);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wsl_complaints_become_plain_sentences() {
        assert!(explain_wsl_error("WSL2 is not supported with your current machine configuration. Please enable the \"Virtual Machine Platform\" optional component and ensure virtualization is enabled in the BIOS.").contains("가상"));
        assert!(explain_wsl_error("Error: 0x80370102 The virtual machine could not be started because a required feature is not installed.").contains("BIOS"));
        assert!(explain_wsl_error("Invalid command line option: --name").contains("업데이트"));
        assert!(explain_wsl_error("WSL 오류: 레거시 배포를 설치할 때는 '--name'가 지원되지 않습니다.").contains("레거시"));
        assert!(explain_wsl_error("Legacy distributions do not support --name").contains("레거시"));
        assert!(explain_wsl_error("Something odd happened.\nLast line").contains("Last line"));
        assert!(explain_wsl_error("").contains("WSL"));
    }

    #[test]
    fn delete_and_stop_refuse_foreign_distros_and_reset_needs_its_copy() {
        let f = Fake::new(vec![]);
        let dir = std::env::temp_dir().join(format!("ess-sbx-del-{}", std::process::id()));
        for bad in ["Ubuntu", "ess-lab-", "my-ess-lab-x", "ess-lab-A"] {
            assert!(delete(&f, bad, &dir).is_err(), "{bad}");
            assert!(stop(&f, bad).is_err());
            assert!(start(&f, bad, 22200).is_err());
            assert!(reset(&f, bad, &dir, 22200).is_err());
        }
        assert!(f.calls().is_empty(), "nothing foreign is ever passed to wsl.exe: {:?}", f.calls());
        std::fs::create_dir_all(&dir).unwrap();
        assert!(reset(&f, "ess-lab-ok", &dir, 22200).is_err(), "no saved copy");
        assert!(f.calls().is_empty());
        std::fs::write(dir.join("keep.txt"), b"x").unwrap();
        delete(&f, "ess-lab-ok", &dir).unwrap();
        assert!(f.calls().iter().any(|c| c == "--unregister ess-lab-ok") && !dir.exists());
    }

    #[test]
    fn the_planting_output_is_read_per_scenario() {
        let r = parse_scenario_run("noise\nESS_LAB_APPLY ssh-root-login\nESS_LAB_APPLY weak-umask\nESS_LAB_FAILED weak-umask\nESS_LAB_APPLY path-dot\nESS_RC=0\n");
        assert_eq!(r.applied, ["ssh-root-login", "path-dot"]);
        assert_eq!(r.failed, ["weak-umask"]);
    }

    /// Closed-network mode: a sandbox made from an image file installs nothing from the internet.
    #[cfg(unix)]
    #[test]
    fn offline_the_setup_downloads_nothing() {
        let s = setup_script(22201, "ssh-ed25519 AAAAC3Nza lab@x").unwrap();
        let from = s.find("need() {").unwrap();
        let need = &s[from..from + s[from..].find("\n}\n").unwrap() + 3];
        let run = |offline: &str| {
            let script = format!("LOG=/dev/null; pm() {{ echo apt; }}; need_once() {{ echo INSTALL \"$@\"; }}\n{need}{offline}need openssh-server || echo REFUSED\n");
            String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(script).output().unwrap().stdout).into_owned()
        };
        assert_eq!(run("").trim(), "INSTALL openssh-server");
        assert_eq!(run("ESS_OFFLINE=1\n").trim(), "REFUSED");
    }
}
