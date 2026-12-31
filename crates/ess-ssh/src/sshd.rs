//! Looking at (and later changing) a server's `sshd` settings.
//!
//! Reading the *effective* settings needs root (`sshd -T`), so the script runs the command through
//! `sudo -S`, feeding the password on stdin. The password is only held for the one call: it is
//! never stored, logged, or put on a command line (where `ps` could show it).

use crate::conn::connect;
use crate::executor::run;
use crate::sudo::{gate, Gate};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use zeroize::Zeroizing;

/// How far we got with administrator rights on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Admin {
    /// The login user is root.
    Root,
    /// `sudo` worked (with the given password, or without one).
    Sudo,
    /// `sudo` wants a password and none was given.
    NeedPassword,
    /// The password given to `sudo` was wrong.
    WrongPassword,
    /// The user may not use `sudo` (not in sudoers / no `sudo` installed).
    NoSudo,
    /// There is no `sshd` on this machine (a client-only machine, or not in the usual places).
    NoSshd,
    /// Something else went wrong; the text is the server's own message.
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Good,
    Info,
    Warn,
    Bad,
}

/// One point of the plain-language assessment.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
}

/// A line of `sshd_config` (or a drop-in file) that sets something we care about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigLine {
    pub file: String,
    pub line: u32,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshdStatus {
    pub admin: Admin,
    pub sshd_path: Option<String>,
    pub version: Option<String>,
    /// Effective settings as `sshd -T` prints them (`key`, `value`); `None` when it could not run.
    pub effective: Option<Vec<(String, String)>>,
    pub lines: Vec<ConfigLine>,
    /// A `Match` block exists somewhere: settings after it may only apply to some users/addresses.
    pub has_match: bool,
    pub findings: Vec<Finding>,
    /// The free-form lines (`Match User …`) kept at the end of ESS's own drop-in file.
    pub advanced: String,
    /// ESS keeps its settings in marked blocks inside the main `sshd_config` itself (a server that does not read
    /// the `sshd_config.d` folder: OpenSSH older than 8.2).
    pub ess_inline: bool,
}

/// Everything is read-only. No single quote may appear (the script is passed as `sh -c '...'`).
const STATUS_SCRIPT: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
S=$(command -v sshd 2>/dev/null)
if [ -z "$S" ]; then echo ESS_NO_SSHD; exit 0; fi
adm() { if [ "$(id -u)" = 0 ]; then "$@"; elif ! command -v sudo >/dev/null 2>&1 && command -v doas >/dev/null 2>&1; then doas -n "$@"; else sudo -S -k -p "
" "$@"; fi; }
echo "ESS_SSHD=$S"
echo "ESS_UID=$(id -u)"
V=$(ssh -V 2>&1 | head -n 1)
case "$V" in OpenSSH_*) ;; *) V=$("$S" -? 2>&1 | grep -m1 OpenSSH_) ;; esac
echo "ESS_VER=$V"
echo ESS_T_BEGIN
adm "$S" -T -C "user=$(id -un),host=localhost,addr=127.0.0.1" 2>&1
echo "ESS_T_RC=$?"
echo ESS_T_END
echo ESS_F_BEGIN
grep -rnHiE "^[[:space:]]*(#[[:space:]]*ESS-(ORG|LOCK|LOGIN|INLINE|INLINE-TAIL)-(BEGIN|END)|#[[:space:]]*ess-login[[:space:]]|include|match|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|pubkeyauthentication|usepam|authenticationmethods|permitemptypasswords|allowusers|allowgroups|denyusers|denygroups|port|allowtcpforwarding|allowagentforwarding|gatewayports|x11forwarding|maxauthtries|permituserenvironment|ciphers|macs|kexalgorithms|hostkey)[[:space:]=]" /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null
echo ESS_F_END
echo ESS_A_BEGIN
sed -n "/^# ESS-ADVANCED-BEGIN/,/^# ESS-ADVANCED-END/p" /etc/ssh/sshd_config.d/00-ess.conf /etc/ssh/sshd_config 2>/dev/null
echo ESS_A_END
"#;

/// The `sudo` call of [`STATUS_SCRIPT`], replaced when there is no password to give it.
const SUDO_ASKING: &str = "sudo -S -k -p \"\n\" \"$@\"";

/// `sh -c '<script>'`, quoted so it survives the remote login shell.
pub(crate) fn sh_c(script: &str) -> String {
    format!("sh -c '{}'", script.replace('\'', r"'\''"))
}

pub(crate) fn between<'a>(text: &'a str, begin: &str, end: &str) -> Vec<&'a str> {
    let mut inside = false;
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim_end();
        if t == begin {
            inside = true;
        } else if t == end {
            inside = false;
        } else if inside {
            out.push(l);
        }
    }
    out
}

fn tagged<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.strip_prefix(tag)).map(str::trim)
}

pub(crate) fn classify_sudo_error(msg: &str, gave_password: bool) -> Admin {
    let m = msg.to_lowercase();
    // doas cannot be given a password without a terminal: only `nopass` rules work from here
    if m.contains("doas:") {
        return Admin::Failed("이 서버는 sudo 대신 doas 를 씁니다. doas 는 비밀번호를 대신 넣을 수 없어, 비밀번호 없이(nopass) 허용한 계정이나 root 로 접속해야 전체를 점검합니다.".into());
    }
    // sudo-rs (the default sudo of Ubuntu 25.10 and later) words it differently: "Authentication failed, try again."
    if m.contains("incorrect password") || m.contains("sorry, try again") || m.contains("authentication failed") {
        Admin::WrongPassword
    } else if ["not in the sudoers", "may not run sudo", "not allowed to execute", "afraid i can't", "sudo: not found", "command not found", "sudo: command"]
        .iter()
        .any(|p| m.contains(p))
    {
        Admin::NoSudo
    } else if ["a password is required", "no password was provided", "a terminal is required", "authentication required but not attempted", "interactive authentication is required"].iter().any(|p| m.contains(p)) {
        if gave_password { Admin::WrongPassword } else { Admin::NeedPassword }
    } else {
        Admin::Failed(msg.trim().chars().take(300).collect())
    }
}

/// Parse the output of [`STATUS_SCRIPT`].
pub(crate) fn parse_status(stdout: &str, gave_password: bool) -> SshdStatus {
    let mut st = SshdStatus {
        admin: Admin::Failed("no answer".into()),
        sshd_path: None,
        version: None,
        effective: None,
        lines: vec![],
        has_match: false,
        findings: vec![],
        advanced: String::new(),
        ess_inline: false,
    };
    if stdout.lines().any(|l| l.trim() == "ESS_NO_SSHD") {
        st.admin = Admin::NoSshd;
        return st;
    }
    st.sshd_path = tagged(stdout, "ESS_SSHD=").map(str::to_string);
    st.version = tagged(stdout, "ESS_VER=").filter(|v| !v.is_empty()).map(str::to_string);
    let is_root = tagged(stdout, "ESS_UID=") == Some("0");

    // what lies between ESS's own two marker lines (the organization's Match block) is not the user's configuration
    let mut in_org: Option<String> = None;
    for l in between(stdout, "ESS_F_BEGIN", "ESS_F_END") {
        // file:line:text
        let mut it = l.splitn(3, ':');
        if let (Some(file), Some(n), Some(text)) = (it.next(), it.next(), it.next()) {
            if let Ok(line) = n.parse::<u32>() {
                let text = text.trim().to_string();
                if text.starts_with('#') && text.contains("ESS-INLINE") {
                    st.ess_inline = true;
                    continue;
                }
                if text.starts_with('#') && (text.contains("ESS-ORG-BEGIN") || text.contains("ESS-LOCK-BEGIN") || text.contains("ESS-LOGIN-BEGIN")) {
                    in_org = Some(file.to_string());
                    continue;
                }
                if text.starts_with('#') && (text.contains("ESS-ORG-END") || text.contains("ESS-LOCK-END") || text.contains("ESS-LOGIN-END")) {
                    in_org = None;
                    continue;
                }
                if in_org.as_deref() == Some(file) {
                    continue;
                }
                if text.to_lowercase().starts_with("match") {
                    st.has_match = true;
                }
                st.lines.push(ConfigLine { file: file.to_string(), line, text });
            }
        }
    }

    st.advanced = between(stdout, "ESS_A_BEGIN", "ESS_A_END")
        .into_iter()
        .filter(|l| !l.starts_with("# ESS-ADVANCED-"))
        .collect::<Vec<_>>()
        .join("\n");

    let t = between(stdout, "ESS_T_BEGIN", "ESS_T_END");
    let rc = t.iter().rev().find_map(|l| l.strip_prefix("ESS_T_RC=")).and_then(|v| v.trim().parse::<i32>().ok());
    if rc == Some(0) {
        let eff: Vec<(String, String)> = t
            .iter()
            .filter(|l| !l.starts_with("ESS_T_RC="))
            .filter_map(|l| {
                let (k, v) = l.split_once(' ').unwrap_or((l, ""));
                // OpenSSH 10 prints the names as written in the manual (`PasswordAuthentication`), older versions in lower case
                (!k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric())).then(|| (k.to_ascii_lowercase(), v.trim().to_string()))
            })
            .collect();
        // `sshd -T` always prints these; without any of them what came back is not the configuration (a warning, an error
        // that still ended with code 0), and a report built on it would say "nothing to show" and look fine
        if !eff.iter().any(|(k, _)| matches!(k.as_str(), "passwordauthentication" | "permitrootlogin" | "pubkeyauthentication" | "port" | "usepam")) {
            let said = t.iter().filter(|l| !l.starts_with("ESS_T_RC=")).take(3).cloned().collect::<Vec<_>>().join(" / ");
            st.admin = Admin::Failed(format!("sshd -T 의 답에 로그인 설정이 없습니다{}", if said.is_empty() { String::new() } else { format!(" ({said})") }));
            return st;
        }
        st.admin = if is_root { Admin::Root } else { Admin::Sudo };
        st.findings = assess(&eff);
        st.effective = Some(eff);
    } else {
        let msg = t.iter().filter(|l| !l.starts_with("ESS_T_RC=")).cloned().collect::<Vec<_>>().join("\n");
        st.admin = classify_sudo_error(&msg, gave_password);
    }
    st
}

fn first<'a>(eff: &'a [(String, String)], key: &str) -> Option<&'a str> {
    eff.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Every name of a list option, whether sshd printed them on one line or one line each.
fn names_of(eff: &[(String, String)], key: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in all(eff, key) {
        for n in v.split_whitespace() {
            if !out.iter().any(|x| x == n) {
                out.push(n.to_string());
            }
        }
    }
    out
}

fn all<'a>(eff: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    eff.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect()
}

fn f(level: Level, title: &str, detail: &str) -> Finding {
    Finding { level, title: title.into(), detail: detail.into() }
}


/// Plain-language reading of the effective settings.
pub(crate) fn assess(eff: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let yes = |k: &str| first(eff, k) == Some("yes");

    match first(eff, "passwordauthentication") {
        Some("yes") => {
            // the keyboard-interactive route (PAM) lets a password in as well: close both together
            out.push(f(Level::Warn, "비밀번호 로그인 가능", "누구나 비밀번호를 계속 시도해 볼 수 있습니다. 키로만 들어오게 바꾸면 이 위험이 사라집니다."));
        }
        Some(_) => out.push(f(Level::Good, "비밀번호 로그인 꺼짐", "비밀번호만으로는 들어올 수 없습니다.")),
        None => {}
    }
    if yes("kbdinteractiveauthentication") {
        let via_pam = yes("usepam");
        out.push(f(
            Level::Warn,
            "키보드 입력(PAM) 로그인 켜짐",
            if via_pam { "비밀번호 로그인을 꺼도 이 방식으로 비밀번호를 입력해 들어올 수 있습니다." } else { "비밀번호 대신 입력하는 인증 방식이 열려 있습니다." },
        ));
    }
    if let Some(m) = first(eff, "authenticationmethods") {
        // every way in asks for two or more (`publickey password` — either one — is not a combination)
        if m != "any" && m.split_whitespace().all(|l| l.contains(',')) {
            out.push(f(Level::Info, "인증 방식을 조합해서 요구함", &format!("AuthenticationMethods {m} — 한 가지만으로는 들어올 수 없습니다.")));
        }
    }
    if first(eff, "pubkeyauthentication") == Some("no") {
        out.push(f(Level::Bad, "키 로그인이 꺼져 있음", "이 서버는 키로 로그인할 수 없어서 키 회전·키 등록이 동작하지 않습니다."));
    }
    match first(eff, "permitrootlogin") {
        Some("yes") => out.push(f(Level::Bad, "root로 바로 로그인 가능", "root 계정은 모든 서버에서 공격 대상 1순위입니다. 일반 계정으로 들어와 sudo를 쓰는 편이 안전합니다.")),
        Some("no") => out.push(f(Level::Good, "root 로그인 막힘", "root로는 직접 들어올 수 없습니다.")),
        Some(v) => out.push(f(Level::Info, &format!("root 로그인: {v}"), "키가 있을 때만 root로 들어올 수 있습니다.")),
        None => {}
    }
    if yes("permitemptypasswords") {
        out.push(f(Level::Bad, "빈 비밀번호 허용", "비밀번호가 없는 계정으로도 들어올 수 있습니다."));
    }
    let ports = all(eff, "port");
    if !ports.is_empty() && ports != ["22"] {
        out.push(f(Level::Info, &format!("포트 {}", ports.join(", ")), "기본 포트(22)가 아닙니다."));
    }
    // `sshd -T` prints one line per name (`allowusers claude`, `allowusers hhok`): read them all
    for (k, label) in [("allowusers", "접속 허용 사용자"), ("allowgroups", "접속 허용 그룹")] {
        let names = names_of(eff, k);
        if !names.is_empty() {
            out.push(f(Level::Info, &format!("{label} 제한: {}", names.join(", ")), "이 목록에 없는 계정은 들어올 수 없습니다."));
        }
    }
    for (k, label) in [("denyusers", "접속 차단 사용자"), ("denygroups", "접속 차단 그룹")] {
        let names = names_of(eff, k);
        if !names.is_empty() {
            out.push(f(Level::Info, &format!("{label}: {}", names.join(", ")), "이 목록의 계정은 들어올 수 없습니다."));
        }
    }
    match first(eff, "allowtcpforwarding") {
        Some("no") => out.push(f(Level::Info, "포트 전달 막힘", "이 서버는 경유 서버(바스티온)로 쓸 수 없습니다.")),
        Some("yes") | Some("all") => out.push(f(Level::Info, "포트 전달(터널) 허용", "경유 서버로 쓰려면 필요합니다. 쓰지 않는다면 AllowTcpForwarding no 로 끌 수 있습니다.")),
        _ => {}
    }
    extra_findings(eff, &mut out);
    out
}

/// Weak algorithms: anything still listed here is broken or close to it.
const WEAK_CIPHERS: &[&str] = &["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se"];
const WEAK_MACS: &[&str] = &["hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1-96", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com", "hmac-ripemd160", "hmac-ripemd160@openssh.com"];
const WEAK_KEX: &[&str] = &["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-", "gss-gex-sha1-"];

/// Why a weak algorithm is on the list, in plain words (shown with the finding and before the fix is applied).
pub(crate) fn weak_reason(name: &str) -> &'static str {
    let n = name;
    if n == "3des-cbc" {
        "블록이 작은(64비트) 구식 암호라, 데이터를 많이 주고받으면 내용 일부가 새어 나올 수 있는 공격(SWEET32)이 알려져 있습니다."
    } else if n.ends_with("-cbc") || n.contains("-cbc@") {
        "CBC 방식은 SSH 에서 암호문을 중간에 건드려 내용을 알아내는 공격이 보고된 적이 있어, 요즘은 GCM·CTR·ChaCha20 으로 대체됐습니다."
    } else if n.starts_with("arcfour") {
        "RC4 암호입니다. 결과에 치우침이 있어 해독될 수 있다고 밝혀져 사용이 금지됐습니다."
    } else if n.contains("md5") {
        "MD5 는 같은 값을 만드는 다른 데이터를 찾는 공격(충돌)이 실제로 가능해 더 이상 믿을 수 없습니다."
    } else if n.starts_with("hmac-sha1-96") {
        "SHA-1 의 앞부분 96비트만 쓰는 검사값이라, 위조를 막는 여유가 작고 SHA-1 자체도 퇴출되는 중입니다."
    } else if n.starts_with("umac-64") {
        "검사값이 64비트로 짧아, 값을 끼워 맞춰 위조하려는 시도에 상대적으로 약합니다(umac-128·hmac-sha2 가 안전)."
    } else if n.contains("ripemd") {
        "거의 쓰이지 않는 구식 방식이라 검증이 부족하고 지원도 사라지는 중입니다."
    } else if n.contains("group1-sha1") {
        "1024비트 키 교환(DH group1)과 SHA-1 의 조합으로, 충분한 자원을 가진 공격자가 깰 수 있다고 평가된 방식입니다(Logjam)."
    } else if n.contains("sha1") {
        "SHA-1 을 쓰는 키 교환으로, SHA-1 은 충돌 공격이 가능해 퇴출 중이며 최신 OpenSSH 는 기본으로 끕니다."
    } else {
        "오래되어 더 이상 권장되지 않는 방식입니다."
    }
}

fn weak_in(eff: &[(String, String)], key: &str, weak: &[&str]) -> Vec<String> {
    names_of(eff, key).iter().flat_map(|v| v.split(',')).filter(|a| weak.iter().any(|w| a == w || (w.ends_with('-') && a.starts_with(w)))).map(str::to_string).collect()
}

/// For the report's one-click fix of the weak algorithms: for each of Ciphers / MACs / KexAlgorithms that still lists
/// a weak name, (the option as written in `sshd_config`, the list the server allows now, that list without the weak
/// names). Only what the server itself already supports is kept, so the result works on its OpenSSH version.
pub(crate) fn weak_algo_fix(eff: &[(String, String)]) -> Vec<(&'static str, String, String)> {
    [("Ciphers", "ciphers", WEAK_CIPHERS), ("MACs", "macs", WEAK_MACS), ("KexAlgorithms", "kexalgorithms", WEAK_KEX)]
        .iter()
        .filter_map(|(canon, key, weak)| {
            let now: Vec<String> = all(eff, key).iter().flat_map(|v| v.split(',')).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            let is_weak = |a: &String| weak.iter().any(|w| a == w || (w.ends_with('-') && a.starts_with(w)));
            let kept: Vec<String> = now.iter().filter(|a| !is_weak(a)).cloned().collect();
            (now.iter().any(is_weak) && !kept.is_empty()).then(|| (*canon, now.join(","), kept.join(",")))
        })
        .collect()
}

/// The less common settings, each said in plain words.
fn extra_findings(eff: &[(String, String)], out: &mut Vec<Finding>) {
    let yes = |k: &str| first(eff, k) == Some("yes");
    if yes("x11forwarding") {
        out.push(f(Level::Info, "X11 전달(원격 GUI 창) 허용", "서버의 그래픽 창을 내 PC 에 띄우는 기능입니다. 쓰지 않는다면 X11Forwarding no 가 좋습니다."));
    }
    if let Some(n) = first(eff, "maxauthtries").and_then(|v| v.parse::<u32>().ok()) {
        if n > 6 {
            out.push(f(Level::Info, &format!("한 번 접속에 인증 시도 {n}번까지 허용"), "기본(6)보다 큽니다. 3~6 정도로 줄이는 것이 좋습니다."));
        }
    }
    if yes("permituserenvironment") {
        out.push(f(Level::Warn, "사용자가 접속 환경 변수를 바꿀 수 있음", "PermitUserEnvironment yes: 사용자가 ~/.ssh/environment 로 LD_PRELOAD 같은 값을 넣어 제한을 우회할 수 있습니다. 특별한 이유가 없다면 no 가 맞습니다."));
    }
    match first(eff, "gatewayports") {
        Some("yes") | Some("clientspecified") => out.push(f(Level::Info, "원격 포트 전달을 바깥에 공개할 수 있음", "ssh -R 로 만든 터널에 다른 컴퓨터도 접속할 수 있습니다. 의도한 것이 아니라면 GatewayPorts no 로 두세요.")),
        _ => {}
    }
    if yes("allowagentforwarding") {
        out.push(f(Level::Info, "에이전트 전달 허용", "ssh -A 로 내 PC 의 키를 이 서버에서 빌려 쓸 수 있습니다(키 파일이 복사되지는 않습니다). 접속해 있는 동안은 이 서버의 root 도 그 키로 다른 서버에 들어갈 수 있어서, 쓰지 않는다면 AllowAgentForwarding no 가 안전합니다."));
    }
    let weak: Vec<String> = [("ciphers", WEAK_CIPHERS, "암호"), ("macs", WEAK_MACS, "무결성 검사(MAC)"), ("kexalgorithms", WEAK_KEX, "키 교환")]
        .iter()
        .flat_map(|(k, w, label)| weak_in(eff, k, w).into_iter().map(move |a| format!("{label}: {a}\n   → {}", weak_reason(&a))))
        .collect();
    if !weak.is_empty() {
        out.push(f(Level::Warn, "약한 암호 방식이 허용되어 있음", &format!("{}\n오래되어 깨졌거나 약한 방식을 서버가 아직 받아 주고 있습니다. (암호 = 통신 내용을 가리는 방식, 무결성 검사(MAC) = 내용이 중간에 바뀌지 않았는지 확인하는 방식, 키 교환 = 처음에 비밀 열쇠를 나누는 방식) 요즘 프로그램은 안전한 방식을 먼저 쓰므로, 약한 것만 빼도 대부분 영향이 없습니다. 아래 '약한 방식 빼기'를 누르면 약한 것만 뺀 목록(추천값)을 지금 값과 나란히 보여 주고, 그 자리에서 고쳐서 적용할 수 있습니다.", weak.join("\n"))));
    }
    let dsa: Vec<&str> = all(eff, "hostkey").into_iter().filter(|p| p.contains("_dsa_")).collect();
    if !dsa.is_empty() {
        out.push(f(Level::Warn, "DSA 호스트 키를 쓰고 있음", &format!("{}: DSA 는 오래되어 안전하지 않고 최신 OpenSSH 는 지원하지 않습니다. 이 HostKey 줄을 지우세요.", dsa.join(", "))));
    }
}

/// Ask the server for its sshd status. `sudo_password` is used for this call only.
pub async fn sshd_status(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    timeouts: Timeouts,
) -> Result<SshdStatus> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let (password, blocked) = match gate(&h, sudo_password, timeouts.command).await {
        Gate::Run(p) => (p, None),
        Gate::Blocked(a) => (None, Some(a)),
    };
    let mut stdin = Zeroizing::new(Vec::<u8>::new());
    if let Some(p) = password {
        stdin.extend_from_slice(p.as_bytes());
        stdin.push(b'\n');
    }
    let how = match (&blocked, stdin.is_empty()) {
        (Some(_), _) => "false",
        (None, true) => r#"sudo -n "$@""#,
        (None, false) => SUDO_ASKING,
    };
    let out = run(&h, &sh_c(&STATUS_SCRIPT.replace(SUDO_ASKING, how)), &stdin, timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = out?;
    if out.stdout.trim().is_empty() {
        return Err(Error::Remote(format!("sshd status: no answer from the server ({})", out.stderr.trim())));
    }
    let mut status = parse_status(&out.stdout, !stdin.is_empty());
    if let Some(a) = blocked.filter(|_| status.admin != Admin::NoSshd) {
        status.admin = a;
    }
    Ok(status)
}

// ---------------------------------------------------------------------------------------------
// Changing settings (with a safety net)
// ---------------------------------------------------------------------------------------------

/// What the user may ask for. Deliberately a short, fixed list: each one is explained to the user
/// and cannot lock them out by itself (the dangerous combinations are refused in
/// [`sshd_change`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshdChange {
    /// `PasswordAuthentication no` + keyboard-interactive off: only keys get in.
    PasswordLoginOff,
    /// `PasswordAuthentication yes`.
    PasswordLoginOn,
    /// `PermitRootLogin no`.
    RootLoginOff,
    /// `PermitRootLogin prohibit-password`: root may log in, but only with a key.
    RootLoginKeyOnly,
    /// Remove everything EasySecureSSH put into its drop-in file.
    Revert,
}

impl SshdChange {
    /// What this change does, in words (for the change history).
    pub fn summary(self) -> &'static str {
        match self {
            SshdChange::PasswordLoginOff => "비밀번호 로그인 끄기",
            SshdChange::PasswordLoginOn => "비밀번호 로그인 켜기",
            SshdChange::RootLoginOff => "root 직접 로그인 막기",
            SshdChange::RootLoginKeyOnly => "root 로그인을 키로만 허용",
            SshdChange::Revert => "ESS가 바꾼 SSH 설정 되돌리기",
        }
    }

    /// (directive, value) pairs written to the drop-in file.
    fn directives(self) -> Vec<(&'static str, &'static str)> {
        match self {
            // `ChallengeResponseAuthentication` is the old name of `KbdInteractiveAuthentication`:
            // every OpenSSH version understands it (newer ones as an alias).
            SshdChange::PasswordLoginOff => vec![("PasswordAuthentication", "no"), ("ChallengeResponseAuthentication", "no")],
            SshdChange::PasswordLoginOn => vec![("PasswordAuthentication", "yes")],
            SshdChange::RootLoginOff => vec![("PermitRootLogin", "no")],
            SshdChange::RootLoginKeyOnly => vec![("PermitRootLogin", "prohibit-password")],
            SshdChange::Revert => vec![],
        }
    }

    /// Extended regexes that `sshd -T` must print once the change is in effect.
    fn expected(self) -> Vec<&'static str> {
        match self {
            SshdChange::PasswordLoginOff => vec!["passwordauthentication no", "(kbdinteractiveauthentication|challengeresponseauthentication) no"],
            SshdChange::PasswordLoginOn => vec!["passwordauthentication yes"],
            SshdChange::RootLoginOff => vec!["permitrootlogin no"],
            SshdChange::RootLoginKeyOnly => vec!["permitrootlogin (prohibit-password|without-password)"],
            SshdChange::Revert => vec![],
        }
    }
}

/// What one change writes into the drop-in file and what `sshd -T` must show afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    directives: Vec<(String, String)>,
    expected: Vec<String>,
    revert: bool,
    /// List options (`AllowUsers a b`): replaced as a whole. They add up over every line of every file
    /// (a drop-in cannot override them), so the other lines are taken out of the other files.
    lists: Vec<ListChange>,
    /// Free-form lines kept last in the drop-in file (`Match User …`): `None` leaves them as they are,
    /// `Some("")` removes them.
    advanced: Option<String>,
    /// Directives to take out of the drop-in (their `sshd -T` value must then be `none` / the default).
    clear: Vec<String>,
    /// The organization's `Match Group` block (see [`ORG_GROUP`]): `Some(true)` writes it, `Some(false)` takes it
    /// out, `None` leaves it as it is. Kept between two marker lines, before the free-form block.
    org_block: Option<bool>,
    /// The "organization only" lock (see [`lock_text`]): `Some(Some(folder))` writes it (the folder of the emergency key
    /// file), `Some(None)` takes it out, `None` leaves it as it is. Kept between two marker lines at the very top of the drop-in, so that nothing written
    /// later can switch a login method back on (sshd takes the first value it sees).
    lock: Option<Option<String>>,
    /// Per-account login methods (`Match User …` blocks ESS keeps between `# ESS-LOGIN-BEGIN` / `# ESS-LOGIN-END`): the
    /// accounts listed here are rewritten (`None` = take that account's block out), the others stay as they are.
    logins: Vec<(String, Option<LoginMethod>)>,
}

/// How one account may log in (a `Match User` block of its own, see [`Plan::login_method`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginMethod {
    /// Only a key.
    Key,
    /// Only the password.
    Password,
    /// Either of the two.
    Either,
    /// Both, one after the other (`AuthenticationMethods publickey,password`).
    Both,
}

impl LoginMethod {
    fn word(self) -> &'static str {
        match self {
            LoginMethod::Key => "key",
            LoginMethod::Password => "password",
            LoginMethod::Either => "either",
            LoginMethod::Both => "both",
        }
    }
    pub fn parse(w: &str) -> Option<LoginMethod> {
        [LoginMethod::Key, LoginMethod::Password, LoginMethod::Either, LoginMethod::Both].into_iter().find(|m| m.word() == w.trim())
    }
    /// What the account's `Match` block says (every keyword is spelled out, so that a server-wide
    /// `AuthenticationMethods` or a `PasswordAuthentication no` further up cannot leak into the account).
    fn directives(self) -> [(&'static str, &'static str); 4] {
        // Not the old name `ChallengeResponseAuthentication`: before OpenSSH 8.7 it is not allowed inside a `Match`.
        match self {
            LoginMethod::Key => [("PubkeyAuthentication", "yes"), ("PasswordAuthentication", "no"), ("KbdInteractiveAuthentication", "no"), ("AuthenticationMethods", "any")],
            LoginMethod::Password => [("PubkeyAuthentication", "no"), ("PasswordAuthentication", "yes"), ("KbdInteractiveAuthentication", "no"), ("AuthenticationMethods", "any")],
            LoginMethod::Either => [("PubkeyAuthentication", "yes"), ("PasswordAuthentication", "yes"), ("KbdInteractiveAuthentication", "no"), ("AuthenticationMethods", "any")],
            LoginMethod::Both => [("PubkeyAuthentication", "yes"), ("PasswordAuthentication", "yes"), ("KbdInteractiveAuthentication", "no"), ("AuthenticationMethods", "publickey,password")],
        }
    }
    /// The text kept in the drop-in file for one account.
    fn block(self, user: &str) -> String {
        let mut t = format!("# ess-login {user} {}\nMatch User {user}\n", self.word());
        for (k, v) in self.directives() {
            t.push_str(&format!("    {k} {v}\n"));
        }
        t.push_str(&format!("# ess-login-end {user}\n"));
        t
    }
    /// The `AuthenticationMethods` that mean what `any` means for this method, for an sshd without `any`.
    fn instead_of_any(self) -> &'static str {
        match self {
            LoginMethod::Key => "publickey",
            LoginMethod::Password => "password",
            LoginMethod::Either => "publickey password",
            LoginMethod::Both => "publickey,password",
        }
    }
    /// What `sshd -T -C user=…` must print afterwards (`grep -ixE` patterns).
    fn expected(self) -> Vec<String> {
        self.directives()
            .iter()
            .map(|(k, v)| match (*k, *v) {
                // before OpenSSH 7.4 the file names the methods instead (see `OLD_ANY_FN`)
                ("AuthenticationMethods", "any") => format!("authenticationmethods (any|{})", self.instead_of_any()),
                _ => format!("{} {}", k.to_ascii_lowercase(), ere_escape(v)),
            })
            .collect()
    }
    /// Can the login the app itself uses (`with_key`: a key, otherwise the password) still get in?
    pub fn lets_in(self, with_key: bool) -> bool {
        match self {
            LoginMethod::Key => with_key,
            LoginMethod::Password => !with_key,
            LoginMethod::Either => true,
            LoginMethod::Both => false,
        }
    }
}

/// OpenSSH before 7.4 has no `AuthenticationMethods any`: in the accounts' blocks it becomes the list that
/// means the same (space-separated methods are alternatives).
fn old_any_lines() -> String {
    let arms: String = [LoginMethod::Key, LoginMethod::Password, LoginMethod::Either].iter().map(|m| format!("{}) _a='{}';; ", m.word(), m.instead_of_any())).collect();
    format!(
        r##"case "$("$S" -V 2>&1)" in *OpenSSH_[1-6].*|*OpenSSH_7.[0-3]*)
  _m=; while IFS= read -r _l || [ -n "$_l" ]; do
    case "$_l" in "# ess-login-end "*) _m=;; "# ess-login "*) _m=${{_l##* }};; "    AuthenticationMethods any") _a=any; case "$_m" in {arms}esac; _l="    AuthenticationMethods $_a";; esac
    printf '%s\n' "$_l"
  done < "$F.new" > "$F.tmp" && mv "$F.tmp" "$F.new";;
esac
"##
    )
}

/// The group every account ESS makes for the organization joins. A server that limits logins with
/// `AllowUsers` / `AllowGroups` of its own would otherwise shut these accounts out.
pub const ORG_GROUP: &str = "ess-members";

/// The `Match` block that lets the members of [`ORG_GROUP`] through those two lists (inside a `Match`, a list
/// replaces the global one for that group only; `DenyUsers` / `DenyGroups` still win).
fn org_block_text() -> String {
    format!("Match Group {ORG_GROUP}\n    AllowUsers *\n    AllowGroups {ORG_GROUP}")
}

/// The shell line that rolls the change back unless `sshd -T` (`$eff`) shows `re`. "… none" is asked the other way
/// round, as "no other value is left": OpenSSH 7.4 and older print no line at all for a setting that is not made.
fn expect_line(re: &str) -> String {
    let undo = "{ sh \"$B/rollback.sh\" >/dev/null 2>&1; echo ESS_ERR_NOT_EFFECTIVE; exit 0; }";
    match re.strip_suffix(" none").filter(|k| k.chars().all(|c| c.is_ascii_alphanumeric())) {
        Some(key) => format!("printf '%s\\n' \"$eff\" | grep -i '^{key} ' | grep -qivx '{re}' && {undo}\n"),
        None => format!("printf '%s\\n' \"$eff\" | grep -qixE '{re}' || {undo}\n"),
    }
}

/// Written beside `KbdInteractiveAuthentication` in the lock; newer versions do not print it, so it is not looked for.
const OLD_KBD_NAME: &str = "ChallengeResponseAuthentication";

/// The directives of the "organization only" lock: what is left is certificate login (and the emergency key's file).
fn lock_lines(emergency_dir: &str) -> Result<Vec<(&'static str, String)>> {
    let d = emergency_dir.trim_end_matches('/');
    if !d.starts_with('/') || d.len() > 200 || d.contains("..") || !d.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-')) {
        return Err(Error::Invalid("unsafe path for the emergency key".into()));
    }
    Ok(vec![
        ("PasswordAuthentication", "no".into()),
        ("KbdInteractiveAuthentication", "no".into()),
        // before OpenSSH 8.7 this is a setting of its own, and while it is on it switches the one above back on
        (OLD_KBD_NAME, "no".into()),
        ("PubkeyAuthentication", "yes".into()),
        ("AuthenticationMethods", "publickey".into()),
        // a root-owned folder with one file for the administration account: every other account has no key file at all
        ("AuthorizedKeysFile", format!("{d}/%u")),
    ])
}

/// The name under which [`Plan::for_settings`] takes the free-form block.
pub const ADVANCED_KEY: &str = "@advanced";

/// Checks the free-form block (sshd itself judges the syntax with `sshd -t`). Returns the cleaned text.
fn clean_advanced(text: &str) -> Result<String> {
    let lines: Vec<String> = text.replace('\r', "").lines().map(|l| l.trim_end().to_string()).collect();
    let body = lines.join("\n");
    let body = body.trim_matches('\n').to_string();
    if body.len() > 4000 || body.lines().count() > 80 || body.lines().any(|l| l.len() > 400) {
        return Err(Error::Invalid("직접 입력한 내용이 너무 깁니다 (80줄·4000자 이하)".into()));
    }
    if body.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(Error::Invalid("직접 입력한 내용에 쓸 수 없는 문자가 있습니다".into()));
    }
    if body.contains("ESS_") || body.contains("ESS-ADVANCED") || body.contains("ESS-ORG") || body.contains("ESS-LOCK") || body.contains("ESS-LOGIN") || body.contains("ess-login") {
        return Err(Error::Invalid("직접 입력한 내용에 ESS 가 쓰는 표식이 들어 있습니다".into()));
    }
    Ok(body)
}

/// One list option to set; an empty `names` removes the restriction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListChange {
    key: String,
    names: Vec<String>,
}

impl From<SshdChange> for Plan {
    fn from(c: SshdChange) -> Self {
        Plan {
            directives: c.directives().into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            expected: c.expected().into_iter().map(String::from).collect(),
            revert: c == SshdChange::Revert,
            lists: Vec::new(),
            advanced: None,
            clear: Vec::new(),
            org_block: None,
            lock: None,
            logins: Vec::new(),
        }
    }
}

impl Plan {
    /// Make the server trust certificates signed by the CA whose public key is in `ca_pub_path`, and
    /// read "which principal may log in as this account" from `<principals_dir>/<account>`. Both paths
    /// must already exist on the server (see `orgsrv`). Written with the same safe procedure as every
    /// other sshd change: `sshd -t`, `sshd -T` must show both directives, a server-side timer undoes it,
    /// and only a brand-new login keeps it.
    pub fn org_trust(ca_pub_path: &str, principals_dir: &str) -> Result<Plan> {
        let ok = |p: &str| p.starts_with('/') && p.len() <= 200 && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'));
        if !ok(ca_pub_path) || !ok(principals_dir) || principals_dir.contains("..") || ca_pub_path.contains("..") {
            return Err(Error::Invalid("unsafe path for the organization files".into()));
        }
        let dir = principals_dir.trim_end_matches('/');
        let pattern = format!("{dir}/%u");
        Ok(Plan {
            expected: vec![
                format!("trustedusercakeys {}", ere_escape(&ca_pub_path.to_ascii_lowercase())),
                format!("authorizedprincipalsfile {}", ere_escape(&pattern.to_ascii_lowercase())),
            ],
            directives: vec![("TrustedUserCAKeys".to_string(), ca_pub_path.to_string()), ("AuthorizedPrincipalsFile".to_string(), pattern)],
            revert: false,
            lists: Vec::new(),
            advanced: None,
            clear: Vec::new(),
            org_block: Some(true),
            lock: None,
            logins: Vec::new(),
        })
    }

    /// The opposite of [`Plan::org_trust`]: sshd stops reading the organization's CA and principals files.
    pub fn org_untrust() -> Plan {
        Plan {
            expected: vec!["trustedusercakeys none".into(), "authorizedprincipalsfile none".into()],
            directives: Vec::new(),
            revert: false,
            lists: Vec::new(),
            advanced: None,
            clear: vec!["TrustedUserCAKeys".into(), "AuthorizedPrincipalsFile".into()],
            org_block: Some(false),
            lock: Some(None), // a server that leaves the organization is not left locked to it
            logins: Vec::new(),
        }
    }

    /// "Organization only": no password, no keys from `authorized_keys`, no other login method; only a certificate of the
    /// organization's CA gets in (and the one emergency key in `emergency_dir/<account>`, see `orgsrv`). Written with the
    /// same safe procedure as every sshd change; the caller must prove a certificate login works afterwards (`verify_with`).
    pub fn org_lock(emergency_dir: &str) -> Result<Plan> {
        let lines = lock_lines(emergency_dir)?;
        Ok(Plan {
            expected: lines.iter().filter(|(k, _)| *k != OLD_KBD_NAME).map(|(k, v)| format!("{} {}", k.to_ascii_lowercase(), ere_escape(&v.to_ascii_lowercase()))).collect(),
            directives: Vec::new(),
            revert: false,
            lists: Vec::new(),
            advanced: None,
            clear: Vec::new(),
            org_block: None,
            lock: Some(Some(emergency_dir.trim_end_matches('/').to_string())),
            logins: Vec::new(),
        })
    }

    /// The opposite of [`Plan::org_lock`]: the login methods the server had before are back.
    pub fn org_unlock() -> Plan {
        Plan { expected: Vec::new(), directives: Vec::new(), revert: false, lists: Vec::new(), advanced: None, clear: Vec::new(), org_block: None, lock: Some(None), logins: Vec::new() }
    }
}

/// How a setting may be edited by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionKind {
    /// One of a fixed list of words.
    Choice(&'static [&'static str]),
    /// A whole number in this range.
    Int(u32, u32),
    /// A list of names, written as one option (`AllowUsers a b`); empty = no restriction.
    List,
    /// Comma-separated algorithm names (`Ciphers a,b,c`); never empty.
    Algos,
}

/// One algorithm name as `Ciphers` / `MACs` / `KexAlgorithms` accept it.
fn valid_algo(a: &str) -> bool {
    !a.is_empty() && a.len() <= 96 && a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '@' | '_' | '+'))
}

/// The settings that may be edited one by one. Fixed on purpose: every value is checked against
/// this table before it goes anywhere near the server's shell, and none of them can lock out
/// anyone who can log in right now (the few that could are refused in [`sshd_set`]).
/// (name as `sshd -T` prints it in lower case, kind)
pub const SSHD_OPTIONS: &[(&str, OptionKind)] = &[
    ("PasswordAuthentication", OptionKind::Choice(&["yes", "no"])),
    ("KbdInteractiveAuthentication", OptionKind::Choice(&["yes", "no"])),
    ("PubkeyAuthentication", OptionKind::Choice(&["yes", "no"])),
    ("PermitRootLogin", OptionKind::Choice(&["yes", "no", "prohibit-password"])),
    ("PermitEmptyPasswords", OptionKind::Choice(&["yes", "no"])),
    ("MaxAuthTries", OptionKind::Int(1, 20)),
    ("LoginGraceTime", OptionKind::Int(5, 600)),
    ("MaxSessions", OptionKind::Int(1, 100)),
    ("ClientAliveInterval", OptionKind::Int(0, 3600)),
    ("ClientAliveCountMax", OptionKind::Int(0, 100)),
    ("X11Forwarding", OptionKind::Choice(&["yes", "no"])),
    ("AllowTcpForwarding", OptionKind::Choice(&["yes", "no", "local", "remote"])),
    ("AllowAgentForwarding", OptionKind::Choice(&["yes", "no"])),
    ("AllowUsers", OptionKind::List),
];

/// One name or pattern of an `AllowUsers` list (`hhok`, `bob@10.0.0.*`, `*`).
fn valid_list_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 96 && !t.starts_with('-') && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '*' | '?' | '!' | ':' | '/'))
}

/// Regular-expression text matching `t` literally (for the `grep -E` check of `sshd -T`).
fn ere_escape(t: &str) -> String {
    t.chars().flat_map(|c| if matches!(c, '.' | '*' | '?' | '+' | '[' | ']' | '(' | ')' | '{' | '}' | '^' | '$' | '|' | '\\') { vec!['\\', c] } else { vec![c] }).collect()
}

impl Plan {
    /// Sets (or, with `None`, takes away) the way one account may log in. Other accounts' blocks stay as they are.
    pub fn login_method(user: &str, method: Option<LoginMethod>) -> Result<Plan> {
        if !valid_login_name(user) {
            return Err(Error::Invalid("unusual user name".into()));
        }
        Ok(Plan { expected: Vec::new(), directives: Vec::new(), revert: false, lists: Vec::new(), advanced: None, clear: Vec::new(), org_block: None, lock: None, logins: vec![(user.to_string(), method)] })
    }
}

impl Plan {
    /// Several settings at once. Unknown names, repeated names and values outside the table are
    /// refused (`Error::Invalid`).
    pub fn for_settings(pairs: &[(String, String)]) -> Result<Plan> {
        Self::for_settings_in(pairs, &[])
    }

    /// [`Plan::for_settings`] that also accepts the settings in `more` (the security report's
    /// one-click fixes touch a few options the hand-editing table does not list).
    pub(crate) fn for_settings_in(pairs: &[(String, String)], more: &[(&'static str, OptionKind)]) -> Result<Plan> {
        if pairs.is_empty() {
            return Err(Error::Invalid("nothing to change".into()));
        }
        let mut directives = Vec::new();
        let mut expected = Vec::new();
        let mut lists = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut advanced = None;
        for (name, value) in pairs {
            if name.trim() == ADVANCED_KEY {
                if advanced.replace(clean_advanced(value)?).is_some() {
                    return Err(Error::Invalid("'직접 입력' given twice".into()));
                }
                continue;
            }
            let (canon, kind) = SSHD_OPTIONS
                .iter()
                .chain(more.iter())
                .find(|(n, _)| n.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| Error::Invalid(format!("'{name}' cannot be changed here")))?;
            if !seen.insert(*canon) {
                return Err(Error::Invalid(format!("'{canon}' given twice")));
            }
            if let OptionKind::List = kind {
                // names keep their case; commas and spaces both separate them
                let names: Vec<String> = value.split(|c: char| c.is_whitespace() || c == ',').filter(|x| !x.is_empty()).map(str::to_string).collect();
                let mut uniq = std::collections::HashSet::new();
                if names.len() > 100 || names.iter().any(|n| !valid_list_token(n) || !uniq.insert(n.to_ascii_lowercase())) {
                    return Err(Error::Invalid(format!("'{}' is not a valid list for {canon}", value.trim())));
                }
                lists.push(ListChange { key: canon.to_string(), names });
                continue;
            }
            let value = value.trim().to_ascii_lowercase();
            let ok = match kind {
                OptionKind::Choice(list) => list.contains(&value.as_str()),
                OptionKind::List => false,
                OptionKind::Algos => !value.is_empty() && value.len() <= 1500 && value.split(',').all(valid_algo),
                OptionKind::Int(lo, hi) => !value.is_empty() && value.len() <= 5 && value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok_and(|n| (*lo..=*hi).contains(&n)),
            };
            if !ok {
                return Err(Error::Invalid(format!("'{value}' is not an allowed value for {canon}")));
            }
            let lower = canon.to_ascii_lowercase();
            match *canon {
                // The old name works on every OpenSSH version (newer ones read it as an alias).
                "KbdInteractiveAuthentication" => {
                    directives.push(("ChallengeResponseAuthentication".to_string(), value.clone()));
                    expected.push(format!("(kbdinteractiveauthentication|challengeresponseauthentication) {value}"));
                }
                "PermitRootLogin" if value == "prohibit-password" => {
                    directives.push((canon.to_string(), value));
                    expected.push("permitrootlogin (prohibit-password|without-password)".to_string());
                }
                _ if matches!(kind, OptionKind::Algos) => {
                    directives.push((canon.to_string(), value.clone()));
                    expected.push(format!("{lower} {}", ere_escape(&value)));
                }
                _ => {
                    directives.push((canon.to_string(), value.clone()));
                    expected.push(format!("{lower} {value}"));
                }
            }
        }
        Ok(Plan { directives, expected, revert: false, lists, advanced, clear: Vec::new(), org_block: None, lock: None, logins: Vec::new() })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOutcome {
    /// Changed, checked with a brand-new login, and kept.
    Applied,
    /// The check failed (or the change did not take hold); the old settings are back.
    RolledBack,
    /// Changed, but we lost touch before confirming: the server restores the old settings itself.
    AutoRestorePending,
    /// Nothing was changed.
    NotApplied,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeReport {
    pub outcome: ChangeOutcome,
    /// Plain-language explanation for the user.
    pub detail: String,
}

pub(crate) fn report(outcome: ChangeOutcome, detail: impl Into<String>) -> ChangeReport {
    ChangeReport { outcome, detail: detail.into() }
}

/// Where things live on the server. The defaults are the standard OpenSSH locations; the tests
/// point them at a throw-away sshd.
#[derive(Debug, Clone)]
pub struct Paths {
    pub conf: String,
    pub dropin_dir: String,
    pub backup_dir: String,
    /// Extra `sshd` arguments, e.g. `-f /path` (empty = the system's own config).
    pub sshd_args: String,
    /// Reload by sending SIGHUP to this pid file (empty = `systemctl`/`service`).
    pub reload_pidfile: String,
    /// Seconds the server waits for our confirmation before it restores the old settings itself.
    pub restore_after_secs: u32,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            conf: "/etc/ssh/sshd_config".into(),
            dropin_dir: "/etc/ssh/sshd_config.d".into(),
            backup_dir: "/etc/ssh/ess-backup".into(),
            sshd_args: String::new(),
            reload_pidfile: String::new(),
            restore_after_secs: 90,
        }
    }
}

impl Paths {
    fn check(&self) -> Result<()> {
        let bad = |s: &str| s.chars().any(|c| matches!(c, '\'' | '\n' | '\r' | '\0' | '`' | '$' | '\\'));
        if [&self.conf, &self.dropin_dir, &self.backup_dir, &self.sshd_args, &self.reload_pidfile].into_iter().any(|s| bad(s)) {
            return Err(Error::Invalid("unsafe character in a path".into()));
        }
        Ok(())
    }

    fn fill(&self, text: &str, user: &str) -> String {
        text.replace("@CONF@", &self.conf)
            .replace("@DIR@", &self.dropin_dir)
            .replace("@BACKUP@", &self.backup_dir)
            .replace("@SARGS@", &self.sshd_args)
            .replace("@PIDFILE@", &self.reload_pidfile)
            .replace("@DELAY@", &self.restore_after_secs.to_string())
            .replace("@USER@", user)
    }
}

const RELOAD_FN: &str = r#"reload_sshd() {
  if [ -n "$PIDFILE" ]; then kill -HUP "$(cat "$PIDFILE")"; return; fi
  # OpenSSH 7.x can lose its port while it re-reads the config, when a login arrives at that very moment: it exits
  # ("Address already in use"). So look again afterwards, and start it if it went away (sessions stay).
  if command -v systemctl >/dev/null 2>&1; then
    for u in ssh sshd; do
      case "$(systemctl is-active "$u" 2>/dev/null)" in
        active)
          _r=0; systemctl reload "$u" || _r=$?
          sleep 1
          # the reload may report either way when sshd went away, so look at the service itself
          systemctl is-active --quiet "$u" || { systemctl restart "$u"; return; }
          [ $_r = 0 ] && return 0 ;;
        failed|activating) systemctl restart "$u" && return 0 ;;
      esac
    done
  fi
  if command -v service >/dev/null 2>&1; then
    for u in ssh sshd; do service "$u" reload >/dev/null 2>&1 && return 0; done
  fi
  for p in /run/sshd.pid /var/run/sshd.pid; do
    if [ -f "$p" ]; then kill -HUP "$(cat "$p")" && return 0; fi
  done
  return 1
}
"#;

/// Common start of every root payload.
const PRELUDE: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
CONF='@CONF@'; D='@DIR@'; B='@BACKUP@'; SARGS='@SARGS@'; PIDFILE='@PIDFILE@'; DELAY='@DELAY@'
USERNAME='@USER@'
F="$D/00-ess.conf"
S=$(command -v sshd) || { echo ESS_NO_SSHD; exit 0; }
"#;

/// The script the server runs (detached) if we never confirm, and which also performs a manual
/// rollback (`sh rollback.sh`). It is self-contained.
/// Takes a list option's lines (before the first `Match`) out of the main file and the other drop-ins,
/// keeping a copy of each file under `$B/lists` (the rollback puts them back).
const STRIP_LIST_FN: &str = r##"# plain shell, nothing a minimal image may lack. strip_has KEY FILE: KEY is set before the first Match line.
strip_has() {
  sl_k=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
  while IFS= read -r sl_l || [ -n "$sl_l" ]; do
    sl_l=$(printf '%s' "$sl_l" | tr 'A-Z' 'a-z'); sl_l=${sl_l#"${sl_l%%[![:space:]]*}"}
    case "$sl_l" in match[[:space:]=]*) return 1;; esac
    case "$sl_l" in "$sl_k"[[:space:]=]*) return 0;; esac
  done < "$2"
  return 1
}
# strip_write KEY FILE: the file with KEY lines (before the first Match) commented out, everything else as it is.
strip_write() {
  sl_k=$(printf '%s' "$1" | tr 'A-Z' 'a-z'); sl_m=0
  while IFS= read -r sl_l || [ -n "$sl_l" ]; do
    sl_t=$(printf '%s' "$sl_l" | tr 'A-Z' 'a-z'); sl_t=${sl_t#"${sl_t%%[![:space:]]*}"}
    case "$sl_t" in match[[:space:]=]*) sl_m=1;; esac
    if [ "$sl_m" = 0 ]; then case "$sl_t" in "$sl_k"[[:space:]=]*) printf '# disabled by EasySecureSSH: %s\n' "$sl_l"; continue;; esac; fi
    printf '%s\n' "$sl_l"
  done < "$2"
}
strip_list() {
  mkdir -p "$B/lists"
  for f in "$CONF" "$D"/*.conf; do
    [ -f "$f" ] || continue
    [ "$f" = "$F" ] && continue
    if strip_has "$1" "$f"; then
      n=$(printf '%s' "$f" | tr '/' '_')
      cp -p "$f" "$B/lists/$n"
      printf '%s' "$f" > "$B/lists/$n.path"
      strip_write "$1" "$f" > "$f.ess.tmp" && cat "$f.ess.tmp" > "$f"
      rm -f "$f.ess.tmp"
    fi
  done
}
"##;

fn rollback_body() -> String {
    format!(
        r#"{RELOAD_FN}F="$D/00-ess.conf"
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
if [ "${{1:-}}" = delayed ]; then sleep "$DELAY"; [ "$(cat "$B/pending" 2>/dev/null)" = "$2" ] || exit 0; fi
for m in "$B"/lists/*.path; do [ -f "$m" ] || continue; n=$(basename "$m" .path); cat "$B/lists/$n" > "$(cat "$m")"; done
if [ -f "$B/inline" ]; then cat "$B/sshd_config.orig" > "$CONF"
elif [ -f "$B/00-ess.conf.orig" ]; then cp -p "$B/00-ess.conf.orig" "$F"; else rm -f "$F"; fi
if "$S" -t $SARGS >/dev/null 2>&1; then reload_sshd; fi
rm -f "$B/pending"
echo ESS_ROLLED_BACK
"#
    )
}

fn apply_payload(paths: &Paths, user: &str, change: &Plan) -> String {
    let set: String = change
        .directives
        .iter()
        .map(|(k, v)| format!("set_dir {k} {v}\n"))
        .collect();
    let mut set = set;
    for k in &change.clear {
        set.push_str(&format!("clear_dir {k}\n"));
    }
    let mut extra_checks = String::new();
    for l in &change.lists {
        let k = &l.key;
        set.push_str(&format!("strip_list {k}\nclear_dir {k}\n"));
        if !l.names.is_empty() {
            set.push_str(&format!("set_dir {k} '{}'\n", l.names.join(" ")));
        }
        let lower = k.to_ascii_lowercase();
        for n in &l.names {
            extra_checks.push_str(&format!(
                "printf '%s\\n' \"$eff\" | grep -qixE '{lower} {}' || {{ sh \"$B/rollback.sh\" >/dev/null 2>&1; echo ESS_ERR_NOT_EFFECTIVE; exit 0; }}\n",
                ere_escape(n)
            ));
        }
        // nothing else may be left over from the files that were not touched (a Match block, an include …)
        extra_checks.push_str(&format!(
            "[ \"$(printf '%s\\n' \"$eff\" | grep -ci '^{lower} ')\" -le {} ] || {{ sh \"$B/rollback.sh\" >/dev/null 2>&1; echo ESS_ERR_NOT_EFFECTIVE; exit 0; }}\n",
            l.names.len()
        ));
    }
    let checks: String = change
        .expected
        .iter()
        .map(|re| expect_line(re))
        .collect::<String>()
        + &extra_checks;
    // The free-form block lives between two marker lines at the very end of the file, so that lines
    // added later (`set_dir`) are never swallowed by its `Match`. It is taken out first and put back last.
    let adv_head = match &change.advanced {
        None => "adv_split\n".to_string(),
        Some(t) if t.is_empty() => "adv_split\n: > \"$F.adv\"\n".to_string(),
        Some(t) => format!("adv_split\ncat > \"$F.adv\" <<'ESS_ADV'\n{t}\nESS_ADV\n"),
    };
    let org_head = match change.org_block {
        None => "org_split\n".to_string(),
        Some(false) => "org_split\n: > \"$F.org\"\n".to_string(),
        Some(true) => format!("org_split\ncat > \"$F.org\" <<'ESS_ORGB'\n{}\nESS_ORGB\n", org_block_text()),
    };
    // the lock goes right after the first (header) line: it is read before anything else in the file
    let lock_head = match &change.lock {
        None => "lock_split\n".to_string(),
        Some(None) => "lock_split\n: > \"$F.lock\"\n".to_string(),
        Some(Some(dir)) => {
            let body = lock_lines(dir).map(|l| l.into_iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join("\n")).unwrap_or_default();
            format!("lock_split\ncat > \"$F.lock\" <<'ESS_LOCKB'\n{body}\nESS_LOCKB\n")
        }
    };
    // The accounts' own login methods (`Match User` blocks): the other accounts' blocks are kept, the changed ones rewritten.
    let mut login_head = "login_split\n".to_string();
    let mut login_checks = String::new();
    for (u, m) in &change.logins {
        login_head.push_str(&format!("login_drop '{u}'\n"));
        if let Some(m) = m {
            login_head.push_str(&format!("cat >> \"$F.login\" <<'ESS_LOGINB'\n{}ESS_LOGINB\n", m.block(u)));
            login_checks.push_str(&format!("effu=$(\"$S\" -T $SARGS -C \"user={u},host=localhost,addr=127.0.0.1\" 2>&1)\n"));
            for re in m.expected() {
                login_checks.push_str(&format!(
                    "printf '%s\\n' \"$effu\" | grep -qixE '{re}' || {{ sh \"$B/rollback.sh\" >/dev/null 2>&1; echo ESS_ERR_NOT_EFFECTIVE; exit 0; }}\n"
                ));
            }
        }
    }
    let login_guard = if change.logins.iter().any(|(_, m)| m.is_some()) {
        "grep -q '^# ESS-LOCK-BEGIN' \"$F.new\" && { sh \"$B/rollback.sh\" >/dev/null 2>&1; echo ESS_ERR_LOCKED; exit 0; }\n"
    } else {
        ""
    };
    let old_any = old_any_lines();
    let lock_tail = r#"if [ -s "$F.lock" ]; then { head -n 1 "$F.new"; echo '# ESS-LOCK-BEGIN'; cat "$F.lock"; echo '# ESS-LOCK-END'; tail -n +2 "$F.new"; } > "$F.tmp"; mv "$F.tmp" "$F.new"; fi
rm -f "$F.lock"
"#;
    let adv_tail = r#"if [ -s "$F.org" ]; then { echo '# ESS-ORG-BEGIN'; cat "$F.org"; echo '# ESS-ORG-END'; } >> "$F.new"; fi
rm -f "$F.org"
if [ -s "$F.login" ]; then { echo '# ESS-LOGIN-BEGIN'; cat "$F.login"; echo '# ESS-LOGIN-END'; } >> "$F.new"; fi
rm -f "$F.login" "$F.login.t"
if [ -s "$F.adv" ]; then { echo '# ESS-ADVANCED-BEGIN'; cat "$F.adv"; echo '# ESS-ADVANCED-END'; } >> "$F.new"; fi
rm -f "$F.adv"
"#;
    let write_change = if change.revert {
        "rm -f \"$F\"\n".to_string()
    } else {
        format!(
            r##"touch "$F.new"
if [ -f "$F" ]; then cp "$F" "$F.new"; fi
grep -qi 'EasySecureSSH' "$F.new" || {{ printf '%s\n' "$HDR" | cat - "$F.new" > "$F.tmp"; mv "$F.tmp" "$F.new"; }}
set_dir() {{ grep -iv "^[[:space:]]*$1[[:space:]=]" "$F.new" > "$F.tmp"; printf '%s %s\n' "$1" "$2" >> "$F.tmp"; mv "$F.tmp" "$F.new"; }}
clear_dir() {{ grep -iv "^[[:space:]]*$1[[:space:]=]" "$F.new" > "$F.tmp"; mv "$F.tmp" "$F.new"; }}
adv_split() {{ sed -e '/^# ESS-ADVANCED-BEGIN/,/^# ESS-ADVANCED-END/d' "$F.new" > "$F.tmp"; sed -n '/^# ESS-ADVANCED-BEGIN/,/^# ESS-ADVANCED-END/p' "$F.new" | sed -e '1d;$d' > "$F.adv"; mv "$F.tmp" "$F.new"; }}
org_split() {{ sed -e '/^# ESS-ORG-BEGIN/,/^# ESS-ORG-END/d' "$F.new" > "$F.tmp"; sed -n '/^# ESS-ORG-BEGIN/,/^# ESS-ORG-END/p' "$F.new" | sed -e '1d;$d' > "$F.org"; mv "$F.tmp" "$F.new"; }}
lock_split() {{ sed -e '/^# ESS-LOCK-BEGIN/,/^# ESS-LOCK-END/d' "$F.new" > "$F.tmp"; sed -n '/^# ESS-LOCK-BEGIN/,/^# ESS-LOCK-END/p' "$F.new" | sed -e '1d;$d' > "$F.lock"; mv "$F.tmp" "$F.new"; }}
login_split() {{ sed -e '/^# ESS-LOGIN-BEGIN/,/^# ESS-LOGIN-END/d' "$F.new" > "$F.tmp"; sed -n '/^# ESS-LOGIN-BEGIN/,/^# ESS-LOGIN-END/p' "$F.new" | sed -e '1d;$d' > "$F.login"; mv "$F.tmp" "$F.new"; }}
login_drop() {{ [ -f "$F.login" ] || return 0; _skip=0; : > "$F.login.t"; while IFS= read -r _l || [ -n "$_l" ]; do case "$_l" in "# ess-login $1 "*) _skip=1;; esac; [ "$_skip" = 1 ] || printf '%s\n' "$_l" >> "$F.login.t"; case "$_l" in "# ess-login-end $1") _skip=0;; esac; done < "$F.login"; mv "$F.login.t" "$F.login"; }}
{login_guard}{STRIP_LIST_FN}{adv_head}{org_head}{lock_head}{login_head}{set}{lock_tail}{adv_tail}{old_any}# OpenSSH before 7.0 knows prohibit-password only by its old name
case "$("$S" -V 2>&1)" in *OpenSSH_[1-6].*) sed 's/^\([[:space:]]*PermitRootLogin[[:space:]]*\)prohibit-password/\1without-password/' "$F.new" > "$F.tmp" && mv "$F.tmp" "$F.new";; esac
chmod 644 "$F.new"
mv "$F.new" "$F"
"##
        )
    };
    // ESS writes its settings into a drop-in file, which only counts when the main file reads that folder
    // (`Include`, OpenSSH 8.2+). A server that does not (CentOS 7, Amazon Linux 2, Ubuntu 18.04, Debian 10 …) gets the
    // same content inside the main file instead, between marker lines: the plain settings at the top (they are read
    // first, so they win), the `Match` blocks at the end (so they can not swallow the server's own lines).
    let mode_check = r#"INLINE=0
HDR='# Managed by EasySecureSSH. Delete this file to undo.'
grep -iE '^[[:space:]]*Include[[:space:]]' "$CONF" | grep -qF "$(basename "$D")" || INLINE=1
grep -q '^# ESS-INLINE-\(TAIL-\)\{0,1\}BEGIN$' "$CONF" && INLINE=1
"#;
    let inline_prep = r#"rm -f "$B/inline"
if [ "$INLINE" = 1 ]; then
  touch "$B/inline"
  HDR='# Managed by EasySecureSSH (inside sshd_config). Undo it from the app.'
  F="$B/inline.conf"; rm -f "$F" "$F.x"
  { sed -n '/^# ESS-INLINE-BEGIN$/,/^# ESS-INLINE-END$/p' "$CONF" | sed -e '1d;$d'; sed -n '/^# ESS-INLINE-TAIL-BEGIN$/,/^# ESS-INLINE-TAIL-END$/p' "$CONF" | sed -e '1d;$d'; } > "$F.x"
  if [ -s "$F.x" ]; then mv "$F.x" "$F"; else rm -f "$F.x"; fi
  sed -e '/^# ESS-INLINE-BEGIN$/,/^# ESS-INLINE-END$/d' -e '/^# ESS-INLINE-TAIL-BEGIN$/,/^# ESS-INLINE-TAIL-END$/d' "$CONF" > "$B/conf.tmp" && cat "$B/conf.tmp" > "$CONF"
  rm -f "$B/conf.tmp"
fi
"#;
    let inline_publish = r##"if [ "$INLINE" = 1 ]; then
  : > "$B/in.top"; : > "$B/in.tail"
  if [ -f "$F" ]; then _t=0; while IFS= read -r _l || [ -n "$_l" ]; do case "$_l" in "# ESS-ORG-BEGIN"|"# ESS-LOGIN-BEGIN"|"# ESS-ADVANCED-BEGIN") _t=1;; esac; if [ "$_t" = 1 ]; then printf '%s\n' "$_l" >> "$B/in.tail"; else printf '%s\n' "$_l" >> "$B/in.top"; fi; done < "$F"; fi
  {
    if [ -s "$B/in.top" ]; then echo '# ESS-INLINE-BEGIN'; cat "$B/in.top"; echo '# ESS-INLINE-END'; fi
    cat "$CONF"; if [ -n "$(tail -c 1 "$CONF")" ]; then echo; fi
    if [ -s "$B/in.tail" ]; then echo '# ESS-INLINE-TAIL-BEGIN'; cat "$B/in.tail"; echo '# ESS-INLINE-TAIL-END'; fi
  } > "$B/conf.new" && cat "$B/conf.new" > "$CONF"
  rm -f "$B/conf.new" "$B/in.top" "$B/in.tail"
fi
"##;
    let body = format!(
        r#"{PRELUDE}{RELOAD_FN}[ -f "$CONF" ] || {{ echo ESS_ERR_NOCONF; exit 0; }}
if [ -f "$B/pending" ]; then
  # The server's own timer (about DELAY seconds) removes `pending`. If it is far older than that, the timer died
  # (reboot, killed): undo the unconfirmed change the way the timer would have, then go on.
  if [ -f "$B/rollback.sh" ] && [ -n "$(find "$B/pending" -mmin +$((DELAY / 60 + 3)) 2>/dev/null)" ]; then sh "$B/rollback.sh" >/dev/null 2>&1; rm -f "$B/pending"; fi
  if [ -f "$B/pending" ]; then echo ESS_ERR_PENDING; exit 0; fi
fi
if ! o=$("$S" -t $SARGS 2>&1); then echo ESS_ERR_BROKEN; echo "$o"; exit 0; fi
{mode_check}mkdir -p "$B" "$D"; chmod 700 "$B"
rm -rf "$B/lists"
cp -p "$CONF" "$B/sshd_config.orig"
if [ -f "$F" ]; then cp -p "$F" "$B/00-ess.conf.orig"; else rm -f "$B/00-ess.conf.orig"; fi
{inline_prep}{{
  printf "S='%s'\nCONF='%s'\nD='%s'\nB='%s'\nSARGS='%s'\nPIDFILE='%s'\nDELAY='%s'\n" "$S" "$CONF" "$D" "$B" "$SARGS" "$PIDFILE" "$DELAY"
  cat <<'ESS_RB'
{rollback}ESS_RB
}} > "$B/rollback.sh"
chmod 700 "$B/rollback.sh"
{write_change}{inline_publish}if ! o=$("$S" -t $SARGS 2>&1); then sh "$B/rollback.sh" >/dev/null 2>&1; echo ESS_ERR_INVALID; echo "$o"; exit 0; fi
eff=$("$S" -T $SARGS -C "user=$USERNAME,host=localhost,addr=127.0.0.1" 2>&1)
{checks}{login_checks}_tk="$$-$(date +%s)"; echo "$_tk" > "$B/pending"
if command -v setsid >/dev/null 2>&1; then SS=setsid; else SS=; fi
if command -v nohup >/dev/null 2>&1; then NH=nohup; else NH=; fi
$NH $SS sh "$B/rollback.sh" delayed "$_tk" </dev/null >/dev/null 2>&1 &
if ! reload_sshd; then sh "$B/rollback.sh" >/dev/null 2>&1; echo ESS_ERR_RELOAD; exit 0; fi
echo ESS_APPLIED
"#,
        rollback = rollback_body()
    );
    paths.fill(&body, user)
}

fn confirm_payload(paths: &Paths, user: &str) -> String {
    paths.fill(
        &format!(
            r#"{PRELUDE}if [ ! -f "$B/pending" ]; then echo ESS_ERR_ROLLED_BACK; exit 0; fi
rm -f "$B/pending"
echo ESS_CONFIRMED
"#
        ),
        user,
    )
}

fn rollback_payload(paths: &Paths, user: &str) -> String {
    paths.fill(
        &format!(
            r#"{PRELUDE}if [ -f "$B/rollback.sh" ]; then sh "$B/rollback.sh"; else echo ESS_ERR_NOROLLBACK; fi
"#
        ),
        user,
    )
}

/// Printed just before the payload's own output. Whatever `sudo` itself wrote first is cut away up to it: the first
/// time "lecture", and on sudo 1.8.21 (Ubuntu 18.04) a password prompt even though an empty one was asked for, which
/// glued itself to the first line of the answer.
pub(crate) const ROOT_OUT: &str = "ESS_ROOTOUT";

/// Printed by a script that did not start because nothing could be written (a full disk, a read-only file system).
const FULL: &str = "ESS_ERR_FULL";

/// Put first in a script that changes things in several steps: without room to write, none of them is started.
pub(crate) const ROOM: &str = r#"for _d in /etc /var/lib; do
  _p=$(mktemp "$_d/.ess-room.XXXXXX" 2>/dev/null) && dd if=/dev/zero of="$_p" bs=1024 count=512 >/dev/null 2>&1 || { [ -z "${_p:-}" ] || rm -f "$_p"; echo ESS_ERR_FULL; exit 0; }
  rm -f "$_p"; _p=
done
"#;

/// `ess_over NEW REAL` puts NEW's content into REAL, which keeps its owner, mode and label. REAL is only emptied once a
/// copy beside it has shown that there is room, so a full disk leaves it as it was.
pub(crate) const OVER: &str = r#"ess_over() {
  if [ -w "${2%/*}" ]; then cp "$1" "$2.ess-room" 2>/dev/null; _r=$?; rm -f "$2.ess-room"; [ "$_r" = 0 ] || return 1; fi
  cat "$1" > "$2"
}
"#;

/// The payload's own output (everything when the marker is not there, i.e. `sudo` refused).
fn payload_output(stdout: &str) -> &str {
    let mut at = 0;
    for line in stdout.split_inclusive('\n') {
        at += line.len();
        if line.trim_end() == ROOT_OUT {
            return &stdout[at..];
        }
    }
    stdout
}

/// The remote command that runs `payload` as root (directly, or through `sudo`) and prints `ESS_RC=<exit code>` at the end.
/// With a password `sudo -S` reads it from stdin. Without one `sudo -n` is used: it works where sudo asks for nothing and
/// otherwise fails at once, without ever counting as a wrong password (pam_faillock would lock the account after a few).
fn as_root(payload: &str, with_password: bool) -> String {
    // `sudo` itself speaks C (its refusals are told apart by their words); the payload gets the server's language back
    let sudo = if with_password { r#"sudo -S -k -p """# } else { "sudo -n" };
    // The scripts that are compiled in with `include_str!` keep the line ends of the checkout. On a Windows checkout
    // that is `\r\n`, and a shell on the server then fails on every line ("$'\r': command not found", "syntax error near `do\r`").
    let payload = &crate::cwd::lf(payload);
    // A script that changes things (it starts with `ROOM`) keeps what it says in a file until it is done. Writing to a
    // connection that has gone would end it halfway: some things changed, and the timer that takes them back not yet set.
    let whole = payload.starts_with(&crate::cwd::lf(ROOM));
    // (a function, so that its redirection is undone by the shell itself: a handle saved by hand would be inherited by
    // the timer the script leaves behind, and hold the command open until that timer ends)
    let (open, send) = if whole {
        (
            "ess_go() {",
            // (the files are gone before anything is sent: sending may be what ends this shell)
            r#"}
o=$(mktemp "${t%/*}/ess.XXXXXX" 2>/dev/null) || o=
if [ -z "$o" ]; then ess_go; r=$?
else ess_go >"$o" 2>&1; r=$?; exec 3<"$o"; rm -f "$t" "$o"; cat <&3; exec 3<&-
fi
echo "ESS_RC=$r""#,
        )
    } else {
        ("", r#"echo "ESS_RC=$?""#)
    };
    assert!(!payload.contains("ESS_PAYLOAD\n"), "payload must not contain the heredoc terminator");
    // `run` hands this to `sh` over stdin: it is never an argument of a program, which may hold 128 KiB only
    // The script is kept in a file that root reads: in /tmp, or in memory when the disk has no room for it (a full
    // disk is just when somebody wants to look at a server). A half-written script is never run.
    format!(
        r#"ess_body() {{ cat <<'ESS_PAYLOAD'
{payload}ESS_PAYLOAD
}}
t=; x=
for d in "${{TMPDIR:-/tmp}}" /dev/shm /run; do
  t=$(mktemp "$d/ess.XXXXXX" 2>/dev/null) || {{ t=; continue; }}
  if [ "$d" != "${{TMPDIR:-/tmp}}" ]; then x=$d; TMPDIR=$d; export TMPDIR; fi
  ess_body > "$t" 2>/dev/null && break
  rm -f "$t"; t=
done
if [ -z "$t" ]; then echo {FULL}; exit 0; fi
{open}
if [ "$(id -u)" = 0 ]; then echo {ROOT_OUT}; sh "$t" </dev/null 2>&1
elif ! command -v sudo >/dev/null 2>&1 && command -v doas >/dev/null 2>&1; then doas -n sh -c 'echo; echo {ROOT_OUT}; exec sh "$1" </dev/null' sh "$t" 2>&1
else LC_ALL=C LANGUAGE=C {sudo} sh -c 'echo; echo {ROOT_OUT}; LC_ALL=$2; LANGUAGE=$3; export LC_ALL LANGUAGE; [ -z "$4" ] || export TMPDIR="$4"; exec sh "$1" </dev/null' sh "$t" "${{LC_ALL-}}" "${{LANGUAGE-}}" "$x" 2>&1; fi
{send}
rm -f "$t"
"#
    )
}

/// Result of one root payload: its output lines, or why we could not become root.
pub(crate) enum RootRun {
    Output(String),
    NoAdmin(Admin),
}

pub(crate) async fn run_root(
    handle: &crate::conn::Session,
    payload: &str,
    sudo_password: Option<&str>,
    timeout: std::time::Duration,
) -> Result<RootRun> {
    let password = match gate(handle, sudo_password, timeout).await {
        Gate::Run(p) => p,
        Gate::Blocked(a) => return Ok(RootRun::NoAdmin(a)),
    };
    let (command, stdin) = root_command(payload, password.as_ref().map(|p| p.as_str()));
    let mut out = run(handle, &command, &stdin, timeout).await?;
    let began = out.stdout.trim().is_empty() || out.stdout.lines().any(|l| l.trim_end() == ROOT_OUT);
    out.stdout = payload_output(&out.stdout).to_string();
    if has(&out.stdout, FULL) {
        return Err(Error::Remote("서버의 디스크가 가득 찼거나 파일을 쓸 수 없어 실행하지 않았습니다. 바뀐 것은 없습니다.".into()));
    }
    let rc = out.stdout.lines().rev().find_map(|l| l.strip_prefix("ESS_RC=")).and_then(|v| v.trim().parse::<i32>().ok());
    let has_marker = out.stdout.lines().any(|l| l.starts_with("ESS_") && !l.starts_with("ESS_RC="));
    if rc == Some(0) || has_marker {
        return Ok(RootRun::Output(out.stdout));
    }
    // The command always ends by printing its exit code. Without that the answer was lost on the way: this is not
    // "you may not do that", and it must not be told as "nothing changed".
    if rc.is_none() && began {
        return Err(Error::Remote("연결이 끊겨 서버의 응답을 받지 못했습니다. 실행됐을 수 있으니 지금 상태를 다시 확인하세요.".into()));
    }
    let text: String = out.stdout.lines().filter(|l| !l.starts_with("ESS_RC=")).collect::<Vec<_>>().join("\n");
    Ok(RootRun::NoAdmin(classify_sudo_error(&text, !stdin.is_empty())))
}

/// The command and its input that run `payload` as root: what [`run_root`] sends.
pub(crate) fn root_command(payload: &str, sudo_password: Option<&str>) -> (String, Zeroizing<Vec<u8>>) {
    let mut stdin = Zeroizing::new(Vec::<u8>::new());
    if let Some(p) = sudo_password.filter(|p| !p.is_empty()) {
        stdin.extend_from_slice(p.as_bytes());
        stdin.push(b'\n');
    }
    (as_root(payload, !stdin.is_empty()), stdin)
}

const PROBE_SCRIPT: &str = "if [ \"$(id -u)\" = 0 ]; then echo ESS_ROOT; elif ! command -v sudo >/dev/null 2>&1; then if command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then echo ESS_SUDO; else echo ESS_NOSUDO; fi; else echo ESS_ASK; fi\n";

/// Whether this account can act as administrator: it is root, `sudo` asks for nothing, or the password given works.
/// The password is only sent where `sudo` really asks for one (see [`crate::sudo`]). Nothing on the server is changed.
pub async fn admin_probe(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<Admin> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r: Result<Admin> = async {
        let out = run(&h, "sh -s", PROBE_SCRIPT.as_bytes(), timeouts.command).await?.stdout;
        Ok(if has(&out, "ESS_ROOT") {
            Admin::Root
        } else if has(&out, "ESS_SUDO") {
            Admin::Sudo
        } else if has(&out, "ESS_NOSUDO") {
            Admin::NoSudo
        } else if has(&out, "ESS_ASK") {
            match run_root(&h, "echo ESS_ADMIN_OK\n", sudo_password, timeouts.command).await? {
                RootRun::Output(_) => Admin::Sudo,
                RootRun::NoAdmin(a) => a,
            }
        } else {
            Admin::Failed("no answer".into())
        })
    }
    .await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    r
}

pub(crate) fn has(out: &str, marker: &str) -> bool {
    out.lines().any(|l| l.trim() == marker)
}

pub(crate) fn after(out: &str, marker: &str) -> String {
    let mut it = out.lines().skip_while(|l| l.trim() != marker);
    it.next();
    it.filter(|l| !l.starts_with("ESS_")).collect::<Vec<_>>().join("\n").trim().to_string()
}

pub(crate) fn admin_text(a: &Admin) -> String {
    adminish(a).unwrap_or_else(|| "관리자 권한으로 실행하지 못했습니다.".into())
}

fn adminish(a: &Admin) -> Option<String> {
    Some(match a {
        Admin::NeedPassword => "이 계정은 sudo에 비밀번호가 필요한데 ESS 에 보관한 것이 없습니다. 계정 관리에서 접속 계정의 비밀번호를 보관해 주세요.".to_string(),
        Admin::WrongPassword => "sudo 비밀번호가 서버와 맞지 않습니다. 저장해 둔 비밀번호라면 계정 관리에서 갱신하세요. (Arch 등은 여러 번 틀리면 계정이 잠시 잠겨 맞는 비밀번호도 거절합니다. openSUSE·SLES 는 기본 설정이 root 의 비밀번호를 요구합니다.)".to_string(),
        Admin::NoSudo => "이 계정은 sudo(관리자 권한)를 쓸 수 없습니다. sudo 가 설치되어 있지 않은 서버(예: Alpine)는 sudo 를 설치하거나, doas 에 비밀번호 없이(nopass) 허용해 두면 됩니다.".to_string(),
        Admin::NoSshd => "이 서버에서 sshd 를 찾지 못했습니다.".to_string(),
        Admin::Failed(m) => format!("관리자 권한 실행에 실패했습니다: {m}"),
        Admin::Root | Admin::Sudo => return None,
    })
}

/// Why `apply_payload` refused, in plain language.
fn apply_refusal(out: &str) -> Option<String> {
    if has(out, "ESS_NO_SSHD") {
        return Some("이 서버에서 sshd 를 찾지 못했습니다.".into());
    }
    if has(out, "ESS_ERR_NOCONF") {
        return Some("sshd 설정 파일(/etc/ssh/sshd_config)이 없습니다.".into());
    }
    if has(out, "ESS_ERR_PENDING") {
        return Some("이전 변경이 아직 확정되지 않았습니다. 잠시(약 1~2분) 뒤 다시 시도하세요.".into());
    }
    if has(out, "ESS_ERR_BROKEN") {
        return Some(format!("이 서버의 sshd 설정이 이미 올바르지 않아 건드리지 않았습니다: {}", after(out, "ESS_ERR_BROKEN")));
    }
    if has(out, "ESS_ERR_INVALID") {
        return Some(format!("sshd 가 새 설정을 받아들이지 않아 원래대로 두었습니다: {}", after(out, "ESS_ERR_INVALID")));
    }
    if has(out, "ESS_ERR_NOT_EFFECTIVE") {
        return Some(
            "다른 설정이 우선 적용되어(예: sshd_config 앞부분이나 Match 블록) 바뀌지 않았습니다. 원래대로 두었습니다. '상태 보기'의 '설정 파일에서 관련된 줄'을 확인하세요.".into(),
        );
    }
    if has(out, "ESS_ERR_LOCKED") {
        return Some("이 서버는 조직 전용으로 잠겨 있어(인증서 로그인만 허용) 계정별 로그인 방식을 바꿀 수 없습니다. 잠금을 풀고 다시 시도하세요.".into());
    }
    if has(out, "ESS_ERR_RELOAD") {
        return Some("sshd 를 다시 읽게 하지 못해 원래대로 되돌렸습니다.".into());
    }
    if !has(out, "ESS_APPLIED") {
        return Some("서버의 답을 이해하지 못했습니다. 아무것도 확정하지 않았습니다.".into());
    }
    None
}

pub fn valid_login_name(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) && !u.starts_with('-')
}

/// Change sshd settings the safe way: remember the old state, write a drop-in, let `sshd -t` and
/// `sshd -T` prove it is valid *and* effective, arm a server-side timer that restores the old
/// settings by itself, reload, and only keep the change if a brand-new login still works. If
/// anything fails the old settings come back. Needs administrator rights (`sudo_password`).
pub async fn sshd_change(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    change: SshdChange,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    // Combinations that would lock the user out.
    if change == SshdChange::PasswordLoginOff && key.is_password() {
        return Err(Error::Invalid("이 서버는 비밀번호로 접속 중이라 비밀번호 로그인을 끌 수 없습니다. 먼저 키로 전환하세요.".into()));
    }
    if change == SshdChange::RootLoginOff && server.user == "root" {
        return Err(Error::Invalid("지금 root 로 접속 중이라 root 로그인을 막을 수 없습니다. 일반 계정으로 접속을 바꾼 뒤에 하세요.".into()));
    }
    sshd_change_with(&Paths::default(), server, key, None, via, sudo_password, change, timeouts).await
}

/// Edit several settings by hand (values from [`SSHD_OPTIONS`]) with the same safe procedure as
/// [`sshd_change`]. Refuses the few edits that would lock out the login being used right now.
pub async fn sshd_set(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    settings: &[(String, String)],
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    sshd_set_more(server, key, via, sudo_password, settings, &[], timeouts).await
}

/// Lets one account log in only with a key, only with the password, with either, or with both one after the other
/// (`None`: the account follows the server's settings again). The same safe procedure as [`sshd_set`]; refused when the
/// account the app itself logs in with would be shut out.
pub async fn sshd_login_method(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    user: &str,
    method: Option<LoginMethod>,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    let plan = Plan::login_method(user, method)?;
    if let Some(m) = method {
        if user == server.user && !m.lets_in(!key.is_password()) {
            return Err(Error::Invalid(if key.is_password() {
                "이 앱이 지금 비밀번호로 접속하는 계정이라, 비밀번호가 통하지 않게 바꿀 수 없습니다. 먼저 키로 접속하도록 바꾸세요.".into()
            } else {
                "이 앱이 지금 키로 접속하는 계정이라, 키가 통하지 않게 바꿀 수 없습니다.".into()
            }));
        }
    }
    sshd_change_with(&Paths::default(), server, key, None, via, sudo_password, plan, timeouts).await
}

/// [`sshd_set`] that also accepts the extra options in `more` (see [`Plan::for_settings_in`]).
pub(crate) async fn sshd_set_more(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    settings: &[(String, String)],
    more: &[(&'static str, OptionKind)],
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    let plan = Plan::for_settings_in(settings, more)?;
    let wants = |name: &str, v: &str| settings.iter().any(|(n, x)| n.trim().eq_ignore_ascii_case(name) && x.trim().eq_ignore_ascii_case(v));
    if wants("PasswordAuthentication", "no") && key.is_password() {
        return Err(Error::Invalid("이 서버는 비밀번호로 접속 중이라 비밀번호 로그인을 끌 수 없습니다. 먼저 키로 전환하세요.".into()));
    }
    if wants("PubkeyAuthentication", "no") && !key.is_password() {
        return Err(Error::Invalid("이 서버는 키로 접속 중이라 키 로그인을 끌 수 없습니다.".into()));
    }
    if wants("PermitRootLogin", "no") && server.user == "root" {
        return Err(Error::Invalid("지금 root 로 접속 중이라 root 로그인을 막을 수 없습니다. 일반 계정으로 접속을 바꾼 뒤에 하세요.".into()));
    }
    for l in &plan.lists {
        if l.key == "AllowUsers" && !l.names.is_empty() && !l.names.iter().any(|n| n == "*" || *n == server.user || n.strip_prefix(server.user.as_str()).is_some_and(|r| r.starts_with('@'))) {
            return Err(Error::Invalid(format!("접속 허용 사용자에 지금 접속 중인 계정({})이 들어 있어야 합니다. 빼면 이 앱이 다시 접속하지 못합니다.", server.user)));
        }
    }
    sshd_change_with(&Paths::default(), server, key, None, via, sudo_password, plan, timeouts).await
}

/// [`sshd_change`] without the lock-out guards and with configurable paths. `verify_with` is the
/// credential used for the "can we still log in?" check (default: `key`).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn sshd_change_with(
    paths: &Paths,
    server: &Server,
    key: &KeyEntry,
    verify_with: Option<&KeyEntry>,
    via: &[Hop],
    sudo_password: Option<&str>,
    change: impl Into<Plan>,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    let change: Plan = change.into();
    paths.check()?;
    if !valid_login_name(&server.user) {
        return Err(Error::Invalid("unusual user name".into()));
    }
    let user = server.user.as_str();
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let result = run_change(&a, paths, server, key, verify_with, via, user, sudo_password, &change, timeouts).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_change(
    a: &crate::conn::Session,
    paths: &Paths,
    server: &Server,
    key: &KeyEntry,
    verify_with: Option<&KeyEntry>,
    via: &[Hop],
    user: &str,
    sudo_password: Option<&str>,
    change: &Plan,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    let limit = timeouts.command.max(std::time::Duration::from_secs(60));
    let out = match run_root(a, &format!("{ROOM}{}", apply_payload(paths, user, change)), sudo_password, limit).await? {
        RootRun::NoAdmin(adm) => return Ok(report(ChangeOutcome::NotApplied, admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if let Some(why) = apply_refusal(&out) {
        return Ok(report(ChangeOutcome::NotApplied, why));
    }

    // The change is live (and armed to undo itself). Prove that a new login still works.
    let checker = verify_with.unwrap_or(key);
    // sshd closes its listening socket for a moment while it re-reads its config, so a refused
    // connection right after the reload is retried a few times before we call it a failure.
    let mut verified = Err(Error::Remote("no attempt".into()));
    for attempt in 0..5 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        }
        verified = async {
            let b = connect(server, checker, via, timeouts.connect, false).await?;
            let r = run(&b, "echo ESS_OK", b"", timeouts.command).await;
            Ok::<_, Error>((b, r?))
        }
        .await;
        if verified.is_ok() {
            break;
        }
    }
    match verified {
        Ok((b, probe)) if probe.stdout.lines().any(|l| l.trim() == "ESS_OK") => {
            let confirm = run_root(&b, &confirm_payload(paths, user), sudo_password, limit).await;
            let _ = b.disconnect(russh::Disconnect::ByApplication, "", "en").await;
            match confirm {
                Ok(RootRun::Output(o)) if has(&o, "ESS_CONFIRMED") => {
                    Ok(report(ChangeOutcome::Applied, "새로 접속해서 확인했고, 변경을 확정했습니다."))
                }
                Ok(RootRun::Output(o)) if has(&o, "ESS_ERR_ROLLED_BACK") => Ok(report(
                    ChangeOutcome::RolledBack,
                    "확인이 너무 오래 걸려 서버가 스스로 원래 설정으로 되돌렸습니다. 다시 시도하세요.",
                )),
                _ => Ok(report(
                    ChangeOutcome::AutoRestorePending,
                    format!("변경은 적용됐지만 확정 응답을 받지 못했습니다. 확정 전에 끊겼다면 약 {}초 뒤 서버가 원래 설정으로 되돌립니다. 지금 설정을 다시 확인하세요.", paths.restore_after_secs),
                )),
            }
        }
        other => {
            let why = match other {
                Err(e) => e.to_string(),
                Ok(_) => "unexpected answer".to_string(),
            };
            // Undo right away over the connection we still have.
            match run_root(a, &rollback_payload(paths, user), sudo_password, limit).await {
                Ok(RootRun::Output(o)) if has(&o, "ESS_ROLLED_BACK") => Ok(report(
                    ChangeOutcome::RolledBack,
                    format!("바꾼 뒤 새로 접속해 보니 로그인이 되지 않아({why}) 원래 설정으로 되돌렸습니다."),
                )),
                _ => Ok(report(
                    ChangeOutcome::AutoRestorePending,
                    format!("바꾼 뒤 새로 접속이 되지 않았고({why}) 바로 되돌리지도 못했습니다. 약 {}초 뒤 서버가 스스로 원래 설정으로 되돌립니다.", paths.restore_after_secs),
                )),
            }
        }
    }
}

/// Apply only (no check, no confirm): leaves the change pending so tests can watch the server's
/// own timer undo it.
#[doc(hidden)]
pub async fn sshd_apply_unconfirmed(
    paths: &Paths,
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    change: impl Into<Plan>,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    let change: Plan = change.into();
    paths.check()?;
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &format!("{ROOM}{}", apply_payload(paths, &server.user, &change)), sudo_password, timeouts.command.max(std::time::Duration::from_secs(60))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(match out? {
        RootRun::NoAdmin(adm) => report(ChangeOutcome::NotApplied, admin_text(&adm)),
        RootRun::Output(o) => match apply_refusal(&o) {
            Some(why) => report(ChangeOutcome::NotApplied, why),
            None => report(ChangeOutcome::AutoRestorePending, "pending"),
        },
    })
}

#[cfg(test)]
mod tests {
    #[cfg(unix)] // runs the lines with a stand-in systemctl
    #[test]
    fn sshd_that_goes_away_on_a_reload_is_started_again() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().display().to_string();
        // the state of the unit "sshd" is in a file; a reload leaves it as `after` says
        std::fs::write(
            format!("{d}/systemctl"),
            format!("#!/bin/sh\nfor a in \"$@\"; do u=$a; done\necho \"$*\" >> {d}/calls\n[ \"$u\" = sshd ] || {{ [ \"$1\" = is-active ] && echo inactive; exit 3; }}\ncase \"$1\" in\n  is-active) s=$(cat {d}/state); [ \"$2\" = --quiet ] || echo $s; [ $s = active ] ;;\n  reload) cat {d}/after > {d}/state; exit $(cat {d}/rc) ;;\n  restart) echo active > {d}/state ;;\nesac\n"),
        )
        .unwrap();
        std::fs::set_permissions(format!("{d}/systemctl"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let run = |state: &str, after: &str, rc: u8| {
            std::fs::write(format!("{d}/rc"), rc.to_string()).unwrap();
            std::fs::write(format!("{d}/state"), state).unwrap();
            std::fs::write(format!("{d}/after"), after).unwrap();
            let _ = std::fs::remove_file(format!("{d}/calls"));
            let script = format!("PATH={d}:$PATH; PIDFILE=\n{}reload_sshd || echo FAILED", super::RELOAD_FN);
            let out = std::process::Command::new("sh").arg("-c").arg(script).output().unwrap();
            assert!(!String::from_utf8_lossy(&out.stdout).contains("FAILED"), "{state} {after}");
            std::fs::read_to_string(format!("{d}/calls")).unwrap()
        };
        let calls = run("active", "active", 0);
        assert!(calls.contains("reload sshd") && !calls.contains("restart"), "{calls}");
        // Oracle Linux 7 was seen both ways: the reload says it worked, or it says it failed
        for (after, rc) in [("activating", 0), ("failed", 0), ("failed", 1), ("activating", 1)] {
            let calls = run("active", after, rc);
            assert!(calls.contains("reload sshd") && calls.contains("restart sshd"), "{after}: {calls}");
        }
        let calls = run("failed", "active", 0);
        assert!(calls.contains("restart sshd") && !calls.contains("reload"), "already gone: {calls}");
    }

    #[test]
    fn a_setting_that_should_be_none_may_also_be_missing() {
        let passes = |eff: &str| {
            let script = format!("B=/nonexistent; eff='{eff}'\n{}echo KEPT\n", expect_line("trustedusercakeys none"));
            String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(script).output().unwrap().stdout).trim() == "KEPT"
        };
        assert!(passes("port 22"), "OpenSSH 7.4 and older leave the line out");
        assert!(passes("port 22\ntrustedusercakeys none"));
        assert!(!passes("trustedusercakeys /etc/ssh/ca.pub"), "a value that is still there");
    }

    #[test]
    fn an_accounts_login_method_becomes_one_match_block_that_spells_everything_out() {
        use super::LoginMethod;
        assert_eq!(LoginMethod::parse("both"), Some(LoginMethod::Both));
        assert_eq!(LoginMethod::parse("nonsense"), None);
        let b = LoginMethod::Key.block("alice");
        assert!(b.starts_with("# ess-login alice key\nMatch User alice\n") && b.ends_with("# ess-login-end alice\n"), "{b}");
        for k in ["PubkeyAuthentication yes", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "AuthenticationMethods any"] {
            assert!(b.contains(k), "{k} in {b}");
        }
        assert!(LoginMethod::Both.block("a").contains("AuthenticationMethods publickey,password"));
        assert!(LoginMethod::Password.block("a").contains("PubkeyAuthentication no"));
        assert!(super::Plan::login_method("a b", Some(LoginMethod::Key)).is_err());
        assert!(super::Plan::login_method("bob", None).is_ok());
        assert!(LoginMethod::Key.expected().iter().any(|e| e == "passwordauthentication no"));
    }

    #[test]
    fn the_setting_names_are_read_in_either_case() {
        // OpenSSH 10 writes `PasswordAuthentication yes`, older versions `passwordauthentication yes`
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=1000\nESS_T_BEGIN\nPort 22200\nAddressFamily any\nListenAddress 127.0.0.1:22200\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nPubkeyAuthentication yes\nESS_T_RC=0\nESS_T_END\n";
        let st = parse_status(out, false);
        assert!(matches!(st.admin, Admin::Sudo), "{:?}", st.admin);
        let eff = st.effective.expect("settings");
        assert_eq!(first(&eff, "passwordauthentication"), Some("yes"));
        assert_eq!(first(&eff, "port"), Some("22200"));
        assert!(st.findings.iter().any(|f| f.title.contains("비밀번호 로그인")), "{:?}", st.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
    }

    #[test]
    fn an_empty_answer_with_exit_code_zero_is_not_taken_for_settings() {
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=0\nESS_T_BEGIN\nESS_T_RC=0\nESS_T_END\nESS_F_BEGIN\nESS_F_END\n";
        let st = parse_status(out, false);
        assert!(st.effective.is_none() && matches!(st.admin, Admin::Failed(ref m) if m.contains("로그인 설정이 없습니다")), "{:?}", st.admin);
        // a warning line that still came with exit code 0 is no configuration either, and is shown
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=0\nESS_T_BEGIN\nWarning permanently added something\nESS_T_RC=0\nESS_T_END\n";
        let st = parse_status(out, false);
        assert!(st.effective.is_none() && matches!(st.admin, Admin::Failed(ref m) if m.contains("Warning permanently")), "{:?}", st.admin);
    }


    #[test]
    fn the_lock_and_organization_blocks_are_not_shown_as_the_users_settings() {
        let out = "ESS_UID=0\nESS_SSHD=/usr/sbin/sshd\nESS_F_BEGIN\n/etc/ssh/sshd_config.d/00-ess.conf:2:# ESS-LOCK-BEGIN\n/etc/ssh/sshd_config.d/00-ess.conf:3:PasswordAuthentication no\n/etc/ssh/sshd_config.d/00-ess.conf:7:# ESS-LOCK-END\n/etc/ssh/sshd_config.d/00-ess.conf:8:MaxAuthTries 3\n/etc/ssh/sshd_config.d/00-ess.conf:9:# ESS-ORG-BEGIN\n/etc/ssh/sshd_config.d/00-ess.conf:10:Match Group ess-members\n/etc/ssh/sshd_config.d/00-ess.conf:12:# ESS-ORG-END\nESS_F_END\n";
        let st = parse_status(out, false);
        let texts: Vec<&str> = st.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["MaxAuthTries 3"], "{texts:?}");
        assert!(!st.has_match);
    }

    #[test]
    fn the_lock_plan_writes_what_it_says_and_refuses_unsafe_folders() {
        assert!(Plan::org_lock("/etc/ssh/ess-emergency").is_ok());
        for bad in ["relative", "/etc/ssh/../x", "/etc/ssh/a b", "/etc/ssh/$(x)", ""] {
            assert!(Plan::org_lock(bad).is_err(), "{bad}");
        }
        let lines = lock_lines("/etc/ssh/ess-emergency/").unwrap();
        let text: Vec<String> = lines.iter().map(|(k, v)| format!("{k} {v}")).collect();
        assert!(text.contains(&"PasswordAuthentication no".to_string()) && text.contains(&"AuthenticationMethods publickey".to_string()));
        assert!(text.contains(&"AuthorizedKeysFile /etc/ssh/ess-emergency/%u".to_string()), "{text:?}");
        // OpenSSH before 8.7 keeps kbd-interactive on unless its own name is off too, and newer ones do not print that name
        assert!(text.contains(&"ChallengeResponseAuthentication no".to_string()), "{text:?}");
        assert!(!Plan::org_lock("/etc/ssh/ess-emergency").unwrap().expected.iter().any(|e| e.starts_with("challengeresponse")));
    }
    use super::*;

    /// As root, or with a `sudo` that asks for nothing: elsewhere there is nothing to see.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_script_reaches_root_when_tmp_cannot_be_written() {
        let (command, _) = root_command("echo ESS_HELLO\necho \"dir=$(dirname \"$0\")\"\n", None);
        let out = std::process::Command::new("sh").arg("-c").arg(command).env("TMPDIR", "/nonexistent").output().unwrap();
        let out = String::from_utf8_lossy(&out.stdout);
        if out.contains(ROOT_OUT) {
            assert!(out.contains("ESS_HELLO") && out.contains("dir=/dev/shm") && !out.contains(FULL), "{out}");
        }
    }

    /// A change script leaves a timer behind that takes the change back. The command must end without waiting for it,
    /// also when the login is root itself and nothing in between closes what the timer would inherit.
    #[cfg(unix)]
    #[test]
    fn a_timer_left_behind_does_not_hold_the_command_open() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        if Command::new("id").arg("-u").output().is_ok_and(|o| o.stdout != b"0\n") {
            return;
        }
        let script = as_root(&format!("{ROOM}sleep 20 </dev/null >/dev/null 2>&1 &\necho done\n"), false);
        let started = std::time::Instant::now();
        let mut child = Command::new("sh").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("done") && text.contains("ESS_RC=0"), "{text}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "the command waited {:?} for the timer", started.elapsed());
    }

    #[test]
    fn whatever_sudo_prints_before_the_payload_is_cut_away() {
        // sudo 1.8.21 prints its prompt although an empty one was asked for; the first use also gets a lecture
        let out = "We trust you have received the usual lecture\n\n[sudo] password for bob: \nESS_ROOTOUT\nESS_UID=0\nESS_RC=0\n";
        assert_eq!(payload_output(out), "ESS_UID=0\nESS_RC=0\n");
        // refused: nothing is cut, the message is still there to be read
        assert_eq!(payload_output("sudo: a password is required\nESS_RC=1\n"), "sudo: a password is required\nESS_RC=1\n");
        assert!(as_root("echo x\n", true).contains("ESS_ROOTOUT"));
    }

    #[test]
    fn a_script_with_windows_line_ends_reaches_the_server_with_plain_ones() {
        let cmd = as_root("echo a\r\nfor x in 1 2; do\r\n  echo $x\r\ndone\r\n", true);
        assert!(!cmd.contains('\r'), "no carriage return may reach the server's shell: {cmd:?}");
        assert!(cmd.contains("for x in 1 2; do\n"));
    }

    fn eff_of(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn the_weak_algorithm_fix_keeps_what_the_server_supports_and_drops_only_the_weak_ones() {
        let eff = eff_of(&[
            ("ciphers", "chacha20-poly1305@openssh.com,aes128-ctr,aes256-cbc,3des-cbc"),
            ("macs", "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-64@openssh.com,hmac-md5"),
            ("kexalgorithms", "curve25519-sha256,diffie-hellman-group14-sha256"),
        ]);
        let fix = weak_algo_fix(&eff);
        assert_eq!(fix.len(), 2, "key exchange has nothing weak: {fix:?}");
        assert_eq!(fix[0].0, "Ciphers");
        assert_eq!(fix[0].2, "chacha20-poly1305@openssh.com,aes128-ctr", "order kept, weak ones gone");
        assert_eq!(fix[1].0, "MACs");
        assert_eq!(fix[1].2, "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com");
        assert!(fix[0].1.contains("3des-cbc"), "the current list is shown as it is");
        // nothing left after removing the weak ones: no fix offered rather than an empty list
        assert!(weak_algo_fix(&eff_of(&[("ciphers", "3des-cbc,arcfour")])).is_empty());
        assert!(weak_algo_fix(&eff_of(&[("ciphers", "aes256-gcm@openssh.com")])).is_empty());
    }

    #[test]
    fn every_weak_name_has_a_specific_reason() {
        for n in WEAK_CIPHERS.iter().chain(WEAK_MACS).chain(WEAK_KEX) {
            assert!(!weak_reason(n).starts_with("오래되어 더 이상"), "{n} falls through to the generic reason");
        }
        assert!(weak_reason("gss-group1-sha1-").contains("Logjam"));
        assert!(weak_reason("diffie-hellman-group14-sha1").contains("SHA-1"));
        assert!(weak_reason("hmac-md5-96-etm@openssh.com").contains("MD5"));
    }

    #[test]
    fn algorithm_lists_are_checked_before_they_go_anywhere_near_a_shell() {
        let more: &[(&'static str, OptionKind)] = &[("Ciphers", OptionKind::Algos), ("MACs", OptionKind::Algos)];
        let ok = Plan::for_settings_in(&[("Ciphers".into(), "chacha20-poly1305@openssh.com,aes256-ctr".into())], more).unwrap();
        assert_eq!(ok.directives, [("Ciphers".to_string(), "chacha20-poly1305@openssh.com,aes256-ctr".to_string())]);
        assert!(ok.expected[0].starts_with("ciphers chacha20-poly1305@openssh\\.com"), "{}", ok.expected[0]);
        for bad in ["", "a;b", "$(id)", "a b", "a,,b", ",a", "a'b", "a\nb"] {
            assert!(Plan::for_settings_in(&[("Ciphers".into(), bad.into())], more).is_err(), "{bad:?}");
        }
        // not offered by the hand-editing page
        assert!(Plan::for_settings(&[("Ciphers".into(), "aes256-ctr".into())]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn algorithm_lists_really_apply_on_a_real_sshd() {
        if std::process::Command::new("sh").args(["-c", "command -v sshd >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1"]).status().map(|s| !s.success()).unwrap_or(true) {
            eprintln!("skipped: no sshd here");
            return;
        }
        let _ = std::fs::create_dir_all("/run/sshd");
        let d = tempfile::tempdir().unwrap();
        let p = d.path().display().to_string();
        std::fs::create_dir_all(format!("{p}/sshd_config.d")).unwrap();
        std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f", &format!("{p}/hk")]).status().unwrap();
        let conf = format!("{p}/sshd_config");
        std::fs::write(&conf, format!("Include {p}/sshd_config.d/*.conf\nPort 2222\nHostKey {p}/hk\nPidFile {p}/pid\n")).unwrap();
        let probe = std::process::Command::new("sh").arg("-c").arg(format!("PATH=$PATH:/usr/sbin:/sbin; \"$(command -v sshd)\" -t -f {conf} 2>&1")).output().unwrap();
        if String::from_utf8_lossy(&probe.stdout).contains("Bad configuration option: Include") {
            eprintln!("skipped: this sshd does not know Include");
            return;
        }
        let sleeper = std::process::Command::new("sleep").arg("120").spawn();
        let mut sleeper = sleeper.unwrap();
        std::fs::write(format!("{p}/sshd.pid"), sleeper.id().to_string()).unwrap();
        let paths = Paths { conf: conf.clone(), dropin_dir: format!("{p}/sshd_config.d"), backup_dir: format!("{p}/bk"), sshd_args: format!("-f {conf}"), reload_pidfile: format!("{p}/sshd.pid"), restore_after_secs: 600 };
        let sh = |script: String| String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(script).output().unwrap().stdout).to_string();
        let more: &[(&'static str, OptionKind)] = &[("Ciphers", OptionKind::Algos), ("MACs", OptionKind::Algos), ("KexAlgorithms", OptionKind::Algos)];
        let plan = Plan::for_settings_in(
            &[
                ("Ciphers".into(), "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr".into()),
                ("MACs".into(), "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com".into()),
                ("KexAlgorithms".into(), "curve25519-sha256,curve25519-sha256@libssh.org".into()),
            ],
            more,
        )
        .unwrap();
        let out = sh(apply_payload(&paths, "someone", &plan));
        assert!(out.contains("ESS_APPLIED"), "{out}");
        let eff = sh(format!("sshd -T -f {conf} 2>&1 | grep -iE '^(ciphers|macs|kexalgorithms) '")).to_ascii_lowercase();
        assert!(eff.contains("ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr"), "{eff}");
        assert!(eff.contains("macs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com"), "{eff}");
        assert!(eff.contains("kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org"), "{eff}");
        let _ = sleeper.kill();
        let _ = sleeper.wait();
    }

    /// A server whose main file does not read the drop-in folder (OpenSSH < 8.2): ESS writes marked blocks into the
    /// main file itself, they really take effect, the server's own `Match` blocks stay intact, and undo restores the file.
    #[cfg(unix)]
    #[test]
    fn a_server_that_does_not_read_the_dropin_folder_gets_marked_blocks_in_the_main_file() {
        if std::process::Command::new("sh").args(["-c", "command -v sshd >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1"]).status().map(|s| !s.success()).unwrap_or(true) {
            eprintln!("skipped: no sshd here");
            return;
        }
        let _ = std::fs::create_dir_all("/run/sshd"); // privilege-separation folder, which `sshd -t` insists on
        let d = tempfile::tempdir().unwrap();
        let p = d.path().display().to_string();
        std::fs::create_dir_all(format!("{p}/sshd_config.d")).unwrap();
        std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f", &format!("{p}/hk")]).status().unwrap();
        let conf = format!("{p}/sshd_config");
        let original = format!("Port 2222\nHostKey {p}/hk\nPidFile {p}/pid\nPasswordAuthentication yes\nPermitRootLogin yes\nMatch User sftp\n    ForceCommand internal-sftp\n    X11Forwarding no");
        std::fs::write(&conf, &original).unwrap(); // no Include, and no newline at the end
        let sleeper = std::process::Command::new("sleep").arg("120").spawn();
        let mut sleeper = sleeper.unwrap();
        std::fs::write(format!("{p}/sshd.pid"), sleeper.id().to_string()).unwrap();
        let paths = Paths { conf: conf.clone(), dropin_dir: format!("{p}/sshd_config.d"), backup_dir: format!("{p}/bk"), sshd_args: format!("-f {conf}"), reload_pidfile: format!("{p}/sshd.pid"), restore_after_secs: 600 };
        let sh = |script: String| String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(script).output().unwrap().stdout).to_string();
        let eff = |user: &str| sh(format!("sshd -T -f {conf} -C user={user},host=localhost,addr=127.0.0.1 2>&1")).to_ascii_lowercase();
        let apply = |plan: Plan| sh(apply_payload(&paths, "someone", &plan));
        let confirm = || sh(confirm_payload(&paths, "someone"));

        let plan = Plan::for_settings(&[
            ("PasswordAuthentication".to_string(), "no".to_string()),
            (ADVANCED_KEY.to_string(), "Match User bob\n    PermitRootLogin no".to_string()),
        ])
        .unwrap();
        let out = apply(plan);
        assert!(out.contains("ESS_APPLIED"), "{out}");
        assert!(!std::path::Path::new(&format!("{p}/sshd_config.d/00-ess.conf")).exists(), "nothing goes into the folder the server ignores");
        let text = std::fs::read_to_string(&conf).unwrap();
        let (top, tail) = (text.find("# ESS-INLINE-BEGIN").unwrap(), text.find("# ESS-INLINE-TAIL-BEGIN").unwrap());
        assert!(top < text.find("Port 2222").unwrap() && text.find("Match User sftp").unwrap() < tail, "plain settings first, Match blocks last: {text}");
        // really in force, for everybody; the server's own Match block still works and is not swallowed
        assert!(eff("alice").contains("passwordauthentication no"), "{}", eff("alice"));
        let sftp = eff("sftp");
        assert!(sftp.contains("passwordauthentication no") && sftp.contains("forcecommand internal-sftp"), "{sftp}");
        assert!(eff("bob").contains("permitrootlogin no") && eff("alice").contains("permitrootlogin yes"));
        assert!(confirm().contains("ESS_CONFIRMED"));

        // change it again: the blocks are replaced, not doubled
        let out = apply(Plan::for_settings(&[("PermitRootLogin".to_string(), "prohibit-password".to_string())]).unwrap());
        assert!(out.contains("ESS_APPLIED"), "{out}");
        let text = std::fs::read_to_string(&conf).unwrap();
        assert_eq!(text.matches("# ESS-INLINE-BEGIN").count(), 1, "{text}");
        assert_eq!(text.matches("# ESS-INLINE-TAIL-BEGIN").count(), 1, "{text}");
        assert!(eff("alice").contains("passwordauthentication no") && (eff("alice").contains("permitrootlogin prohibit-password") || eff("alice").contains("permitrootlogin without-password")), "{text}\n{}", eff("alice"));
        // the server's own lines were not touched
        assert!(text.contains("Match User sftp\n    ForceCommand internal-sftp\n    X11Forwarding no"));
        // not confirmed: the delayed/manual rollback puts the file back exactly as it was before this change
        let before = std::fs::read_to_string(format!("{p}/bk/sshd_config.orig")).unwrap();
        let rb = sh(format!("sh {p}/bk/rollback.sh"));
        assert!(rb.contains("ESS_ROLLED_BACK"), "{rb}");
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), before);
        assert!(eff("alice").contains("passwordauthentication no"), "the confirmed first change is still there");

        // undo everything ESS wrote
        let out = apply(SshdChange::Revert.into());
        assert!(out.contains("ESS_APPLIED"), "{out}");
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), format!("{original}\n"), "the file is as it was (a missing last newline is added)");
        let _ = sleeper.kill();
        let _ = sleeper.wait();
    }

    #[cfg(unix)]
    #[test]
    fn the_security_check_runs_to_its_end_as_root_even_with_windows_line_ends() {
        // the command ESS sends for "run as root": with `\r\n` in the script it died in its database part ("syntax error near `do\r`")
        let uid = std::process::Command::new("id").arg("-u").output().unwrap();
        if String::from_utf8_lossy(&uid.stdout).trim() != "0" {
            eprintln!("not root here: only the command text was checked");
            return;
        }
        let crlf = crate::audit::facts_script().replace('\n', "\r\n");
        let cmd = as_root(&crlf, false);
        let o = std::process::Command::new("/bin/sh").arg("-c").arg(&cmd).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        let f = crate::audit::parse_facts(&out);
        assert!(f.complete, "the check must reach its end: {out}");
        assert!(!f.raw.contains_key("DBFAIL"), "{:?}", f.raw.get("DBFAIL"));
    }

    #[test]
    fn the_scripts_that_are_compiled_in_have_plain_line_ends() {
        // a Windows checkout without the .gitattributes rule would put \r\n here (the build for the app is made on Windows)
        for (name, text) in [("audit_db.sh", include_str!("audit_db.sh")), ("rec.sh", include_str!("rec.sh"))] {
            assert!(!text.contains('\r'), "{name} has carriage returns");
        }
    }

    fn eff(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(k, x)| (k.to_string(), x.to_string())).collect()
    }

    #[test]
    fn hand_edited_settings_are_checked_against_the_table() {
        let ok = Plan::for_settings(&pairs(&[("maxauthtries", "3"), ("X11Forwarding", " NO "), ("KbdInteractiveAuthentication", "no"), ("PermitRootLogin", "prohibit-password")])).unwrap();
        assert_eq!(ok.directives[0], ("MaxAuthTries".to_string(), "3".to_string()), "names are normalised");
        assert_eq!(ok.directives[1], ("X11Forwarding".to_string(), "no".to_string()), "values are trimmed and lower-cased");
        assert_eq!(ok.directives[2].0, "ChallengeResponseAuthentication", "the name every OpenSSH version knows");
        assert!(ok.expected[2].contains("kbdinteractiveauthentication|challengeresponseauthentication"));
        assert!(ok.expected[3].contains("without-password"));
        assert_eq!(ok.expected[0], "maxauthtries 3");
        // refused: nothing, unknown names, repeats, out-of-range / odd values, anything shell-like
        for bad in [
            pairs(&[]),
            pairs(&[("Port", "2222")]),
            pairs(&[("AllowGroups", "root")]),
            pairs(&[("MaxAuthTries", "3"), ("maxauthtries", "4")]),
            pairs(&[("MaxAuthTries", "0")]),
            pairs(&[("MaxAuthTries", "21")]),
            pairs(&[("MaxAuthTries", "-1")]),
            pairs(&[("MaxAuthTries", "3; reboot")]),
            pairs(&[("MaxAuthTries", "")]),
            pairs(&[("LoginGraceTime", "4")]),
            pairs(&[("PermitRootLogin", "maybe")]),
            pairs(&[("PasswordAuthentication", "no\nPort 22")]),
            pairs(&[("PasswordAuthentication", "yes $(id)")]),
        ] {
            assert!(Plan::for_settings(&bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn allowed_users_are_a_checked_list_that_keeps_its_case() {
        let ok = Plan::for_settings(&[("allowusers".to_string(), "Hhok, bob@10.0.0.*  Alice".to_string())]).unwrap();
        assert_eq!(ok.lists.len(), 1);
        assert_eq!(ok.lists[0].key, "AllowUsers");
        assert_eq!(ok.lists[0].names, ["Hhok", "bob@10.0.0.*", "Alice"]);
        assert!(Plan::for_settings(&[("AllowUsers".to_string(), "  ".to_string())]).unwrap().lists[0].names.is_empty(), "empty = no restriction");
        for bad in ["a;b", "$(id)", "a b'c", "-x"] {
            let r = Plan::for_settings(&[("AllowUsers".to_string(), bad.to_string())]);
            assert!(r.is_err(), "{bad} must be refused");
        }
        assert!(Plan::for_settings(&[("AllowUsers".to_string(), "a A".to_string())]).is_err(), "the same name twice");
        assert_eq!(ere_escape("bob@10.0.0.*"), "bob@10\\.0\\.0\\.\\*");
    }

    #[test]
    fn a_plan_from_a_fixed_change_is_the_same_as_before() {
        let p = Plan::from(SshdChange::PasswordLoginOff);
        assert_eq!(p.directives, vec![("PasswordAuthentication".to_string(), "no".to_string()), ("ChallengeResponseAuthentication".to_string(), "no".to_string())]);
        assert!(!p.revert && Plan::from(SshdChange::Revert).revert);
    }

    #[test]
    fn script_can_be_wrapped_for_sh_c() {
        assert!(!STATUS_SCRIPT.contains('\''), "a single quote would end the sh -c argument");
        assert_eq!(sh_c("echo 'x'"), r"sh -c 'echo '\''x'\'''");
    }

    #[test]
    fn effective_settings_are_parsed_and_judged() {
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=1000\nESS_VER=OpenSSH_9.2p1 Debian\nESS_T_BEGIN\nport 22\npasswordauthentication yes\nkbdinteractiveauthentication yes\nusepam yes\npermitrootlogin no\npubkeyauthentication yes\nESS_T_RC=0\nESS_T_END\nESS_F_BEGIN\n/etc/ssh/sshd_config:12:PermitRootLogin no\n/etc/ssh/sshd_config.d/50-cloud-init.conf:1:PasswordAuthentication yes\n/etc/ssh/sshd_config:90:Match User bob\nESS_F_END\n";
        let s = parse_status(out, true);
        assert_eq!(s.admin, Admin::Sudo);
        assert_eq!(s.sshd_path.as_deref(), Some("/usr/sbin/sshd"));
        assert_eq!(s.version.as_deref(), Some("OpenSSH_9.2p1 Debian"));
        assert_eq!(s.lines.len(), 3);
        assert_eq!(s.lines[1].file, "/etc/ssh/sshd_config.d/50-cloud-init.conf");
        assert!(s.has_match);
        let titles: Vec<&str> = s.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"비밀번호 로그인 가능"));
        assert!(titles.contains(&"키보드 입력(PAM) 로그인 켜짐"));
        assert!(titles.contains(&"root 로그인 막힘"));
    }

    #[test]
    fn root_is_recognised() {
        let out = "ESS_SSHD=/usr/sbin/sshd\nESS_UID=0\nESS_T_BEGIN\nport 22\nESS_T_RC=0\nESS_T_END\nESS_F_BEGIN\nESS_F_END\n";
        assert_eq!(parse_status(out, false).admin, Admin::Root);
    }

    #[test]
    fn sudo_failures_are_told_apart() {
        let case = |msg: &str, gave: bool| {
            let out = format!("ESS_SSHD=/usr/sbin/sshd\nESS_UID=1000\nESS_T_BEGIN\n{msg}\nESS_T_RC=1\nESS_T_END\nESS_F_BEGIN\nESS_F_END\n");
            parse_status(&out, gave).admin
        };
        assert_eq!(case("sudo: a password is required", false), Admin::NeedPassword);
        assert_eq!(case("sudo: no password was provided\nsudo: 1 incorrect password attempt", true), Admin::WrongPassword);
        assert_eq!(case("Sorry, try again.", true), Admin::WrongPassword);
        assert_eq!(case("sudo: no password was provided", true), Admin::WrongPassword);
        // sudo-rs
        assert_eq!(case("sudo: Authentication failed, try again.\n\nsudo: Authentication required but not attempted", true), Admin::WrongPassword);
        assert_eq!(case("sudo: Authentication required but not attempted", false), Admin::NeedPassword);
        assert_eq!(case("sudo: I'm sorry essn. I'm afraid I can't do that", false), Admin::NoSudo);
        assert_eq!(case("sudo: interactive authentication is required", false), Admin::NeedPassword);
        assert_eq!(case("hhok is not in the sudoers file.", true), Admin::NoSudo);
        assert_eq!(case("sh: 5: sudo: not found", false), Admin::NoSudo);
        assert!(matches!(case("something odd", false), Admin::Failed(_)));
        assert_eq!(parse_status("ESS_NO_SSHD\n", false).admin, Admin::NoSshd);
    }

    #[test]
    fn the_free_form_block_is_cleaned_and_limited() {
        let ok = Plan::for_settings(&[(ADVANCED_KEY.to_string(), "\r\nMatch User bob  \r\n    PasswordAuthentication yes\r\n\r\n".to_string())]).unwrap();
        assert_eq!(ok.advanced.as_deref(), Some("Match User bob\n    PasswordAuthentication yes"));
        assert_eq!(Plan::for_settings(&[(ADVANCED_KEY.to_string(), "  \n".to_string())]).unwrap().advanced.as_deref(), Some(""), "blank = remove the block");
        for bad in ["a\u{0}b", "# ESS-ADVANCED-END", "x\nESS_ADV\ny", &"a\n".repeat(81), &"b".repeat(401)] {
            assert!(Plan::for_settings(&[(ADVANCED_KEY.to_string(), bad.to_string())]).is_err(), "{bad:?}");
        }
        assert!(Plan::for_settings(&[(ADVANCED_KEY.to_string(), "a".into()), (ADVANCED_KEY.to_string(), "b".into())]).is_err());
    }

    #[test]
    fn findings_cover_the_dangerous_cases() {
        let f = assess(&eff(&[("permitrootlogin", "yes"), ("permitemptypasswords", "yes"), ("pubkeyauthentication", "no"), ("port", "2222"), ("allowusers", "hhok")]));
        let bad = f.iter().filter(|x| x.level == Level::Bad).count();
        assert_eq!(bad, 3, "{f:#?}");
        assert!(f.iter().any(|x| x.title.contains("2222")));
        assert!(f.iter().any(|x| x.title.contains("hhok")));
        // several users: sshd -T prints one `allowusers` line per name (a real report showed only the first)
        let many = assess(&eff(&[("allowusers", "claude"), ("allowusers", "hhok"), ("allowgroups", "ops staff"), ("denyusers", "mallory")]));
        assert!(many.iter().any(|x| x.title == "접속 허용 사용자 제한: claude, hhok"), "{many:#?}");
        assert!(many.iter().any(|x| x.title == "접속 허용 그룹 제한: ops, staff"), "{many:#?}");
        assert!(many.iter().any(|x| x.title == "접속 차단 사용자: mallory"), "{many:#?}");
        let good = assess(&eff(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "no"), ("permitrootlogin", "prohibit-password")]));
        assert!(good.iter().all(|x| x.level != Level::Bad && x.level != Level::Warn), "{good:#?}");
    }

    #[test]
    fn the_less_common_settings_are_explained() {
        let x = assess(&eff(&[
            ("x11forwarding", "yes"),
            ("maxauthtries", "10"),
            ("permituserenvironment", "yes"),
            ("gatewayports", "clientspecified"),
            ("allowagentforwarding", "yes"),
            ("allowtcpforwarding", "yes"),
            ("ciphers", "chacha20-poly1305@openssh.com,aes256-ctr,3des-cbc"),
            ("macs", "hmac-sha2-256-etm@openssh.com,hmac-md5"),
            ("kexalgorithms", "curve25519-sha256,diffie-hellman-group1-sha1"),
            ("hostkey", "/etc/ssh/ssh_host_ed25519_key"),
            ("hostkey", "/etc/ssh/ssh_host_dsa_key"),
        ]));
        for t in ["X11", "인증 시도 10번", "환경 변수", "원격 포트 전달", "에이전트 전달", "포트 전달(터널) 허용", "약한 암호", "DSA 호스트 키"] {
            assert!(x.iter().any(|f| f.title.contains(t)), "{t}: {x:#?}");
        }
        let weak = x.iter().find(|f| f.title.contains("약한 암호")).unwrap();
        assert!(weak.detail.contains("3des-cbc") && weak.detail.contains("hmac-md5") && weak.detail.contains("group1-sha1") && !weak.detail.contains("aes256-ctr"));
        // modern defaults say nothing
        let quiet = assess(&eff(&[("x11forwarding", "no"), ("maxauthtries", "6"), ("permituserenvironment", "no"), ("gatewayports", "no"), ("allowagentforwarding", "no"), ("ciphers", "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com"), ("hostkey", "/etc/ssh/ssh_host_ed25519_key")]));
        assert!(quiet.is_empty(), "{quiet:#?}");
    }
}
