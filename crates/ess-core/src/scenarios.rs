//! 시나리오: a problem planted in a sandbox on purpose, so the security report has something to find and the user something to fix.
//!
//! A scenario is data: a shell script that plants the problem (`apply`), one that takes it away again (`revert`), one that says
//! whether it is there (`verify`, exit 0 = planted) and, where the security report reads the thing from a file, the report
//! fact that must show up (`fact`, a line the report script prints). Nothing here runs anything; `ess-ssh` does. Tests run
//! every scenario against a real system, so a scenario that stops being found by the report fails the build instead of rotting.
//!
//! All scripts are POSIX `sh` run as root, after [`PRELUDE`]. They use only what a minimal server image has, and no network.

use serde::Serialize;

/// Where scripts keep what they need to undo.
pub const STATE_DIR: &str = "/var/lib/ess-lab";

/// Helpers every script may use.
pub const PRELUDE: &str = r##"LC_ALL=C; export LC_ALL
ESS_LAB=/var/lib/ess-lab; mkdir -p "$ESS_LAB"
sshd_block_del() { sed -i "/^# ESS-LAB-BEGIN $1\$/,/^# ESS-LAB-END $1\$/d" /etc/ssh/sshd_config; }
sshd_block_add() {
  n=$1; shift; sshd_block_del "$n"
  { printf '# ESS-LAB-BEGIN %s\n' "$n"; for l in "$@"; do printf '%s\n' "$l"; done; printf '# ESS-LAB-END %s\n' "$n"; cat /etc/ssh/sshd_config; } > "$ESS_LAB/sshd_config.new" \
    && cat "$ESS_LAB/sshd_config.new" > /etc/ssh/sshd_config; rm -f "$ESS_LAB/sshd_config.new"
}
sshd_reload() {
  [ -n "${ESS_LAB_NO_RELOAD:-}" ] && return 0
  sshd -t 2>/dev/null || return 1
  systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || pkill -HUP -x sshd >/dev/null 2>&1 || true
}
ld_set() {
  k=$1; v=$2; f=/etc/login.defs
  [ -e "$ESS_LAB/ld.$k" ] || { grep -E "^[[:space:]]*$k[[:space:]]" "$f" | head -1 > "$ESS_LAB/ld.$k" || true; }
  if grep -qE "^[[:space:]]*$k[[:space:]]" "$f"; then sed -i -E "s/^([[:space:]]*$k[[:space:]]+).*/\1$v/" "$f"; else printf '%s %s\n' "$k" "$v" >> "$f"; fi
}
ld_restore() {
  k=$1; f=/etc/login.defs; [ -e "$ESS_LAB/ld.$k" ] || return 0
  o=$(cat "$ESS_LAB/ld.$k")
  if [ -n "$o" ]; then sed -i -E "s|^[[:space:]]*$k[[:space:]].*|$o|" "$f"; else sed -i -E "/^[[:space:]]*$k[[:space:]]/d" "$f"; fi
  rm -f "$ESS_LAB/ld.$k"
}
add_user() { id "$1" >/dev/null 2>&1 || useradd -m -s /bin/bash "$1" >/dev/null 2>&1 || adduser --disabled-password --gecos '' "$1" >/dev/null 2>&1; passwd -l "$1" >/dev/null 2>&1 || true; }
del_user() { id "$1" >/dev/null 2>&1 && { userdel -r "$1" >/dev/null 2>&1 || userdel "$1" >/dev/null 2>&1 || true; }; true; }
"##;

#[derive(Clone, Copy)]
pub struct Scenario {
    pub id: &'static str,
    pub title_ko: &'static str,
    pub title_en: &'static str,
    pub desc_ko: &'static str,
    pub desc_en: &'static str,
    /// What the security report is expected to flag (its words, for the list).
    pub items_ko: &'static [&'static str],
    pub items_en: &'static [&'static str],
    /// Needs the internet (a download or a package install): left out in closed-network mode.
    pub needs_internet: bool,
    /// Can be planted inside WSL (a Linux without its own boot loader, disk layout or kernel modules).
    pub wsl_ok: bool,
    /// The package-manager families it works on; empty = all.
    pub families: &'static [&'static str],
    pub apply: &'static str,
    pub revert: &'static str,
    /// Exit status 0 when the problem is there.
    pub verify: &'static str,
    /// A line the security report script prints while the problem is there (a `grep -F` string); empty = read from `sshd -T`.
    pub fact: &'static str,
}

pub static CATALOG: &[Scenario] = &[
    Scenario {
        id: "ssh-root-login",
        title_ko: "root로 SSH 로그인 허용",
        title_en: "SSH login as root allowed",
        desc_ko: "sshd 설정에 PermitRootLogin yes 를 넣습니다.",
        desc_en: "Puts PermitRootLogin yes in the sshd settings.",
        items_ko: &["SSH: root 로그인"],
        items_en: &["SSH: root login"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"sshd_block_add root-login "PermitRootLogin yes" && sshd_reload"##,
        revert: r##"sshd_block_del root-login; sshd_reload"##,
        verify: r##"sshd -T 2>/dev/null | grep -qix 'permitrootlogin yes'"##,
        fact: "",
    },
    Scenario {
        id: "ssh-password-login",
        title_ko: "SSH 비밀번호 로그인 허용",
        title_en: "SSH password login allowed",
        desc_ko: "sshd 설정에 PasswordAuthentication yes 를 넣습니다.",
        desc_en: "Puts PasswordAuthentication yes in the sshd settings.",
        items_ko: &["SSH: 비밀번호 로그인"],
        items_en: &["SSH: password login"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"sshd_block_add password-login "PasswordAuthentication yes" && sshd_reload"##,
        revert: r##"sshd_block_del password-login; sshd_reload"##,
        verify: r##"sshd -T 2>/dev/null | grep -qix 'passwordauthentication yes'"##,
        fact: "",
    },
    Scenario {
        id: "ssh-loose-limits",
        title_ko: "SSH 시도 횟수·X11 전달 느슨하게",
        title_en: "Loose SSH attempt limit and X11 forwarding",
        desc_ko: "MaxAuthTries 10, X11Forwarding yes, ClientAliveInterval 0(끊김 감지 없음)을 넣습니다.",
        desc_en: "Sets MaxAuthTries 10, X11Forwarding yes and ClientAliveInterval 0 (no idle check).",
        items_ko: &["SSH: 로그인 시도 횟수", "SSH: X11 전달", "SSH: 유휴 세션"],
        items_en: &["SSH: login attempts", "SSH: X11 forwarding", "SSH: idle sessions"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"sshd_block_add loose-limits "MaxAuthTries 10" "X11Forwarding yes" "ClientAliveInterval 0" && sshd_reload"##,
        revert: r##"sshd_block_del loose-limits; sshd_reload"##,
        verify: r##"sshd -T 2>/dev/null | grep -qix 'maxauthtries 10' && sshd -T 2>/dev/null | grep -qix 'x11forwarding yes'"##,
        fact: "",
    },
    Scenario {
        id: "sudo-nopasswd",
        title_ko: "비밀번호 없이 sudo 되는 계정",
        title_en: "An account with sudo without a password",
        desc_ko: "labguest 계정을 만들고 NOPASSWD: ALL 규칙을 줍니다.",
        desc_en: "Creates the account labguest with a NOPASSWD: ALL rule.",
        items_ko: &["sudo: 비밀번호 없는 실행"],
        items_en: &["sudo: passwordless commands"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"add_user labguest
mkdir -p /etc/sudoers.d
printf 'labguest ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/ess-lab-guest && chmod 440 /etc/sudoers.d/ess-lab-guest"##,
        revert: r##"rm -f /etc/sudoers.d/ess-lab-guest; del_user labguest"##,
        verify: r##"grep -qs 'labguest ALL=(ALL) NOPASSWD: ALL' /etc/sudoers.d/ess-lab-guest"##,
        fact: "ESS_NOPASSWD=labguest",
    },
    Scenario {
        id: "empty-password",
        title_ko: "비밀번호가 비어 있는 계정",
        title_en: "An account with an empty password",
        desc_ko: "labempty 계정을 만들고 비밀번호를 지웁니다.",
        desc_en: "Creates the account labempty and clears its password.",
        items_ko: &["계정: 빈 비밀번호"],
        items_en: &["Accounts: empty password"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"add_user labempty; passwd -d labempty >/dev/null 2>&1"##,
        revert: r##"del_user labempty"##,
        verify: r##"grep -q '^labempty::' /etc/shadow"##,
        fact: "ESS_EMPTYPW=labempty",
    },
    Scenario {
        id: "extra-root",
        title_ko: "root와 같은 권한(UID 0)의 계정",
        title_en: "A second account with root's ID (UID 0)",
        desc_ko: "labroot2 계정을 UID 0으로 만듭니다.",
        desc_en: "Creates the account labroot2 with UID 0.",
        items_ko: &["계정: UID 0 계정"],
        items_en: &["Accounts: UID 0 account"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"id labroot2 >/dev/null 2>&1 || { useradd -o -u 0 -g 0 -M -s /bin/bash labroot2 >/dev/null 2>&1; passwd -l labroot2 >/dev/null 2>&1; }; true"##,
        revert: r##"sed -i '/^labroot2:/d' /etc/passwd /etc/shadow 2>/dev/null; true"##,
        verify: r##"grep -q '^labroot2:[^:]*:0:' /etc/passwd"##,
        fact: "ESS_UID0=labroot2",
    },
    Scenario {
        id: "shadow-readable",
        title_ko: "비밀번호 파일(/etc/shadow)을 모두가 읽을 수 있음",
        title_en: "/etc/shadow readable by everyone",
        desc_ko: "/etc/shadow 의 권한을 644로 바꿉니다.",
        desc_en: "Changes the mode of /etc/shadow to 644.",
        items_ko: &["파일 권한: /etc/shadow"],
        items_en: &["File permissions: /etc/shadow"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"[ -e "$ESS_LAB/shadow.mode" ] || stat -c %a /etc/shadow > "$ESS_LAB/shadow.mode"; chmod 644 /etc/shadow"##,
        revert: r##"if [ -e "$ESS_LAB/shadow.mode" ]; then chmod "$(cat "$ESS_LAB/shadow.mode")" /etc/shadow; rm -f "$ESS_LAB/shadow.mode"; fi"##,
        verify: r##"[ "$(stat -c %a /etc/shadow)" = 644 ]"##,
        fact: "ESS_PERM=/etc/shadow 644",
    },
    Scenario {
        id: "weak-umask",
        title_ko: "새 파일을 아무나 쓸 수 있게 만드는 umask",
        title_en: "A umask that lets everyone write new files",
        desc_ko: "/etc/login.defs 의 UMASK 를 000으로 바꿉니다.",
        desc_en: "Sets UMASK in /etc/login.defs to 000.",
        items_ko: &["기본 파일 권한(umask)"],
        items_en: &["Default file permissions (umask)"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"ld_set UMASK 000"##,
        revert: r##"ld_restore UMASK"##,
        verify: r##"grep -Eq '^[[:space:]]*UMASK[[:space:]]+000([[:space:]]|$)' /etc/login.defs"##,
        fact: "ESS_UMASK=/etc/login.defs UMASK 000",
    },
    Scenario {
        id: "weak-password-aging",
        title_ko: "비밀번호가 절대 만료되지 않음",
        title_en: "Passwords never expire",
        desc_ko: "/etc/login.defs 의 PASS_MAX_DAYS 를 99999로 바꿉니다.",
        desc_en: "Sets PASS_MAX_DAYS in /etc/login.defs to 99999.",
        items_ko: &["비밀번호 사용 기간"],
        items_en: &["Password lifetime"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"ld_set PASS_MAX_DAYS 99999"##,
        revert: r##"ld_restore PASS_MAX_DAYS"##,
        verify: r##"grep -Eq '^[[:space:]]*PASS_MAX_DAYS[[:space:]]+99999([[:space:]]|$)' /etc/login.defs"##,
        fact: "ESS_LOGINDEFS=PASS_MAX_DAYS=99999",
    },
    Scenario {
        id: "world-writable-config",
        title_ko: "누구나 고칠 수 있는 설정 파일",
        title_en: "A config file anyone can change",
        desc_ko: "/etc/ess-lab-app.conf 를 만들고 권한을 666으로 줍니다.",
        desc_en: "Creates /etc/ess-lab-app.conf with mode 666.",
        items_ko: &["파일 권한: 누구나 쓸 수 있는 파일"],
        items_en: &["File permissions: world-writable files"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"printf '# practice file\n' > /etc/ess-lab-app.conf; chmod 666 /etc/ess-lab-app.conf"##,
        revert: r##"rm -f /etc/ess-lab-app.conf"##,
        verify: r##"[ "$(stat -c %a /etc/ess-lab-app.conf 2>/dev/null)" = 666 ]"##,
        fact: "ESS_WW=/etc/ess-lab-app.conf",
    },
    Scenario {
        id: "home-open",
        title_ko: "홈 디렉터리를 모두에게 열어 둠",
        title_en: "A home directory open to everyone",
        desc_ko: "labhome 계정을 만들고 홈 폴더 권한을 777로 줍니다.",
        desc_en: "Creates the account labhome with its home directory at mode 777.",
        items_ko: &["계정: 홈 디렉터리 권한"],
        items_en: &["Accounts: home directory permissions"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"add_user labhome; chmod 777 /home/labhome"##,
        revert: r##"del_user labhome"##,
        verify: r##"[ "$(stat -c %a /home/labhome 2>/dev/null)" = 777 ]"##,
        fact: "ESS_HOMEPERM=labhome 777",
    },
    Scenario {
        id: "rhosts-file",
        title_ko: "비밀번호 없이 들어오게 하는 .rhosts",
        title_en: "A .rhosts file that trusts every host",
        desc_ko: "labrsh 계정의 홈에 '+ +' 내용의 .rhosts 를 만듭니다.",
        desc_en: "Creates a .rhosts with '+ +' in the home of the account labrsh.",
        items_ko: &["r-명령 신뢰 파일(.rhosts)"],
        items_en: &["r-command trust files (.rhosts)"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"add_user labrsh; printf '+ +\n' > /home/labrsh/.rhosts; chmod 600 /home/labrsh/.rhosts"##,
        revert: r##"del_user labrsh"##,
        verify: r##"[ -s /home/labrsh/.rhosts ]"##,
        fact: "ESS_RHOSTS=/home/labrsh/.rhosts",
    },
    Scenario {
        id: "path-dot",
        title_ko: "PATH 에 현재 폴더(.) 포함",
        title_en: "The current folder (.) in PATH",
        desc_ko: "root 의 .bashrc 끝에 export PATH=.:$PATH 를 넣습니다.",
        desc_en: "Adds export PATH=.:$PATH at the end of root's .bashrc.",
        items_ko: &["환경: PATH 에 ."],
        items_en: &["Environment: . in PATH"],
        needs_internet: false,
        wsl_ok: true,
        families: &[],
        apply: r##"grep -q '# ESS-LAB$' /root/.bashrc 2>/dev/null || printf 'export PATH=.:$PATH # ESS-LAB\n' >> /root/.bashrc"##,
        revert: r##"sed -i '/# ESS-LAB$/d' /root/.bashrc 2>/dev/null; true"##,
        verify: r##"grep -q '# ESS-LAB$' /root/.bashrc 2>/dev/null"##,
        fact: "ESS_PATHDOT=/root/.bashrc",
    },
];

pub fn get(id: &str) -> Option<&'static Scenario> {
    CATALOG.iter().find(|s| s.id == id)
}

/// What the screen shows for one scenario, and whether it can be picked here.
#[derive(Debug, Clone, Serialize)]
pub struct ScenarioInfo {
    pub id: String,
    pub title_ko: String,
    pub title_en: String,
    pub desc_ko: String,
    pub desc_en: String,
    pub items_ko: Vec<String>,
    pub items_en: Vec<String>,
    pub available: bool,
    /// Why it cannot be picked (`airgap`, `engine`, `family`); empty when it can.
    pub reason: String,
}

/// Where the sandbox is made: decides which scenarios can be planted.
#[derive(Debug, Clone, Copy)]
pub struct Where<'a> {
    pub airgap: bool,
    /// `wsl` today.
    pub engine: &'a str,
    /// `apt`, `dnf`, `apk`… of the distro, or `None` when not known yet (an imported file).
    pub family: Option<&'a str>,
}

pub fn unavailable_reason(s: &Scenario, w: Where) -> &'static str {
    if s.needs_internet && w.airgap {
        "airgap"
    } else if w.engine == "wsl" && !s.wsl_ok {
        "engine"
    } else if !s.families.is_empty() && w.family.is_some_and(|f| !s.families.contains(&f)) {
        "family"
    } else {
        ""
    }
}

/// The whole catalog for the picker, each marked available or not (with the reason).
pub fn list(w: Where) -> Vec<ScenarioInfo> {
    CATALOG
        .iter()
        .map(|s| {
            let reason = unavailable_reason(s, w);
            ScenarioInfo {
                id: s.id.into(),
                title_ko: s.title_ko.into(),
                title_en: s.title_en.into(),
                desc_ko: s.desc_ko.into(),
                desc_en: s.desc_en.into(),
                items_ko: s.items_ko.iter().map(|x| x.to_string()).collect(),
                items_en: s.items_en.iter().map(|x| x.to_string()).collect(),
                available: reason.is_empty(),
                reason: reason.into(),
            }
        })
        .collect()
}

/// The script that plants these scenarios (in the order given; unknown or unavailable ones are an error).
pub fn apply_script(ids: &[String], w: Where) -> crate::error::Result<String> {
    let mut out = String::from(PRELUDE);
    for id in ids {
        let s = get(id).ok_or_else(|| crate::error::Error::Invalid(format!("unknown scenario {id}")))?;
        if !unavailable_reason(s, w).is_empty() {
            return Err(crate::error::Error::Invalid(format!("scenario {id} cannot be used here")));
        }
        out.push_str(&format!("echo \"ESS_LAB_APPLY {}\"\n( {}\n) || echo \"ESS_LAB_FAILED {}\"\n", s.id, s.apply, s.id));
    }
    Ok(out)
}

/// The script that asks, for each scenario, whether its problem is still there (the scenario's own `verify`, which looks at the
/// live system, so it does not matter how the problem was fixed). Prints `ESS_LAB_PRESENT <id>` or `ESS_LAB_FIXED <id>`.
pub fn verify_script(ids: &[String]) -> crate::error::Result<String> {
    let mut out = String::from(PRELUDE);
    for id in ids {
        let s = get(id).ok_or_else(|| crate::error::Error::Invalid(format!("unknown scenario {id}")))?;
        out.push_str(&format!("if ( {}\n) >/dev/null 2>&1; then echo \"ESS_LAB_PRESENT {}\"; else echo \"ESS_LAB_FIXED {}\"; fi\n", s.verify, s.id, s.id));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: Where = Where { airgap: false, engine: "wsl", family: Some("apt") };

    #[cfg(unix)]
    #[test]
    fn the_check_script_for_every_scenario_is_valid_sh() {
        let ids: Vec<String> = CATALOG.iter().map(|s| s.id.to_string()).collect();
        let script = verify_script(&ids).unwrap();
        for id in &ids {
            assert!(script.contains(&format!("ESS_LAB_PRESENT {id}")) && script.contains(&format!("ESS_LAB_FIXED {id}")));
        }
        // fed on stdin: older dash ignores `-n` next to `-c` and runs the script
        let child = std::process::Command::new("sh").arg("-n").stdin(std::process::Stdio::piped()).spawn();
        if let Ok(mut c) = child {
            let _ = std::io::Write::write_all(&mut c.stdin.take().expect("piped"), script.as_bytes());
            assert!(c.wait().expect("sh").success(), "check script is not valid sh");
        }
    }

    #[test]
    fn every_scenario_is_complete_and_ids_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for s in CATALOG {
            assert!(seen.insert(s.id), "duplicate id {}", s.id);
            assert!(s.id.chars().all(|c| c.is_ascii_lowercase() || c == '-'), "{}", s.id);
            for t in [s.title_ko, s.title_en, s.desc_ko, s.desc_en, s.apply, s.revert, s.verify] {
                assert!(!t.trim().is_empty(), "{} has an empty field", s.id);
            }
            assert!(!s.items_ko.is_empty() && s.items_ko.len() == s.items_en.len(), "{}", s.id);
        }
        assert!(CATALOG.len() >= 10);
    }

    #[test]
    fn the_list_shows_why_one_cannot_be_picked() {
        let all = list(HERE);
        assert!(all.iter().all(|s| s.available), "nothing needs the internet or a boot loader yet");
        // the filters, shown with a made-up scenario that needs the internet and one that needs a real machine
        let net = Scenario { needs_internet: true, ..clone_of("ssh-root-login") };
        let hw = Scenario { wsl_ok: false, ..clone_of("ssh-root-login") };
        let apt_only = Scenario { families: &["apt"], ..clone_of("ssh-root-login") };
        assert_eq!(unavailable_reason(&net, HERE), "");
        assert_eq!(unavailable_reason(&net, Where { airgap: true, ..HERE }), "airgap");
        assert_eq!(unavailable_reason(&hw, HERE), "engine");
        assert_eq!(unavailable_reason(&apt_only, Where { family: Some("dnf"), ..HERE }), "family");
        assert_eq!(unavailable_reason(&apt_only, Where { family: None, ..HERE }), "", "an unknown family is not held against it");
    }

    fn clone_of(id: &str) -> Scenario {
        *get(id).unwrap()
    }

    #[test]
    fn the_planting_script_names_each_scenario_and_refuses_unknown_ones() {
        let s = apply_script(&["ssh-root-login".into(), "weak-umask".into()], HERE).unwrap();
        assert!(s.starts_with(PRELUDE) && s.contains("ESS_LAB_APPLY ssh-root-login") && s.contains("ESS_LAB_FAILED weak-umask"));
        assert!(apply_script(&["nope".into()], HERE).is_err());
        assert!(apply_script(&[], HERE).unwrap() == PRELUDE);
    }

    #[test]
    fn every_script_is_valid_shell() {
        let dir = std::env::temp_dir().join(format!("ess-scn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for s in CATALOG {
            for (kind, body) in [("apply", s.apply), ("revert", s.revert), ("verify", s.verify)] {
                let f = dir.join(format!("{}.{kind}.sh", s.id));
                std::fs::write(&f, format!("{PRELUDE}\n{body}\n")).unwrap();
                let st = std::process::Command::new("sh").arg("-n").arg(&f).status();
                if let Ok(st) = st {
                    assert!(st.success(), "{} {kind} is not valid sh", s.id);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
