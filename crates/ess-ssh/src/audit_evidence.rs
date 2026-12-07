//! The "근거" of a report item: which command shows the same thing, and what the server answered.
//!
//! Rule-based, no guessing: every check is matched (by section and title) to the part of the facts it
//! was judged from. The lines shown are what the server printed (SSH settings as `sshd -T` prints
//! them, `stat`, `ss` … lines as they came); where the script only kept a yes/no or a count, a short
//! labelled line says it. A check without a source simply has no "근거" button.

use super::*;

/// How a finding was reached, to be read and copied by the user.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    /// A command that shows the same (starts with `sudo` where it needs administrator rights).
    pub command: String,
    /// What the server answered, a few lines at most.
    pub lines: Vec<String>,
    /// Said under the lines: why there are none, or what was left out.
    pub note: Option<String>,
}

const MAX_LINES: usize = 14;

fn finish(f: &Facts, command: &str, mut lines: Vec<String>, extra: Option<String>) -> Evidence {
    let total = lines.len();
    lines.truncate(MAX_LINES);
    let mut note = extra;
    if total > MAX_LINES {
        let more = format!("… 외 {}줄은 줄였습니다", total - MAX_LINES);
        note = Some(note.map_or(more.clone(), |n| format!("{n} {more}")));
    }
    if lines.is_empty() && note.is_none() {
        note = Some(if command.starts_with("sudo") && !f.root {
            "관리자 권한이 없어 이 명령을 실행하지 못했습니다(sudo 비밀번호를 넣고 다시 점검하면 읽습니다).".to_string()
        } else {
            "아무것도 출력되지 않았습니다. 이 명령에서는 '해당하는 것이 없다'는 뜻입니다.".to_string()
        });
    }
    Evidence { command: command.to_string(), lines, note }
}

/// The lines the script printed for these keys, as they were.
pub(super) fn raw(f: &Facts, command: &str, keys: &[&str]) -> Evidence {
    let lines = keys.iter().flat_map(|k| f.raw.get(*k).cloned().unwrap_or_default()).collect();
    finish(f, command, lines, None)
}

/// `label value` lines for keys the script only kept as a value.
fn labelled(f: &Facts, command: &str, items: &[(&str, &str)]) -> Evidence {
    let lines = items.iter().flat_map(|(k, label)| f.raw.get(*k).into_iter().flatten().map(move |v| format!("{label}{v}"))).collect();
    finish(f, command, lines, None)
}

fn text(f: &Facts, command: &str, lines: Vec<String>) -> Evidence {
    finish(f, command, lines, None)
}

fn setting_lines(ssh: Option<&SshdStatus>, keys: &[&str]) -> Vec<String> {
    let Some(eff) = ssh.and_then(|s| s.effective.as_ref()) else { return Vec::new() };
    eff.iter().filter(|(k, _)| keys.contains(&k.as_str())).map(|(k, v)| format!("{k} {v}")).collect()
}

fn ssh_keys(title: &str) -> Option<&'static [&'static str]> {
    let t = title;
    Some(if t.starts_with("비밀번호 로그인") {
        &["passwordauthentication", "kbdinteractiveauthentication"]
    } else if t.contains("키보드 입력(PAM)") {
        &["kbdinteractiveauthentication", "usepam"]
    } else if t.contains("인증 방식을 조합") {
        &["authenticationmethods"]
    } else if t.contains("키 로그인") {
        &["pubkeyauthentication"]
    } else if t.contains("root") {
        &["permitrootlogin"]
    } else if t.contains("빈 비밀번호") {
        &["permitemptypasswords"]
    } else if t.contains("원격 포트 전달") {
        &["gatewayports"]
    } else if t.starts_with("포트 전달") {
        &["allowtcpforwarding"]
    } else if t.starts_with("포트 ") {
        &["port"]
    } else if t.contains("허용 사용자") {
        &["allowusers"]
    } else if t.contains("허용 그룹") {
        &["allowgroups"]
    } else if t.contains("차단 사용자") {
        &["denyusers"]
    } else if t.contains("차단 그룹") {
        &["denygroups"]
    } else if t.contains("X11") {
        &["x11forwarding"]
    } else if t.contains("인증 시도") {
        &["maxauthtries"]
    } else if t.contains("접속 환경 변수") {
        &["permituserenvironment"]
    } else if t.contains("에이전트 전달") {
        &["allowagentforwarding"]
    } else if t.contains("약한 암호") {
        &["ciphers", "macs", "kexalgorithms"]
    } else if t.contains("DSA") {
        &["hostkey"]
    } else {
        return None;
    })
}

fn ssh_evidence(f: &Facts, c: &Check, ssh: Option<&SshdStatus>) -> Option<Evidence> {
    if let Some(keys) = ssh_keys(&c.title) {
        let cmd = format!("sudo sshd -T | grep -iE '^({})'", keys.join("|"));
        let lines = setting_lines(ssh, keys);
        let note = lines.is_empty().then(|| "이 설정은 서버의 적용값에 나타나지 않았습니다(기본값을 쓴다는 뜻입니다).".to_string());
        return Some(finish(f, &cmd, lines, note));
    }
    // the reader itself failed: say what was tried
    Some(finish(f, "sudo sshd -T", Vec::new(), None))
}

fn firewall_evidence(f: &Facts, fw: Option<&FirewallStatus>) -> Evidence {
    let Some(x) = fw else { return finish(f, "sudo ufw status verbose", Vec::new(), None) };
    let cmd = match x.backend {
        Some(crate::firewall::FwBackend::Firewalld) => "sudo firewall-cmd --list-all",
        Some(_) => "sudo ufw status verbose",
        None => "command -v ufw firewall-cmd nft iptables",
    };
    let mut lines = Vec::new();
    if x.backend.is_none() {
        lines.extend(x.tools.iter().cloned());
        return finish(f, cmd, lines, Some("ufw·firewalld 는 찾지 못했습니다(위는 찾은 방화벽 프로그램).".to_string()));
    }
    if matches!(x.admin, Admin::Root | Admin::Sudo) {
        lines.push(format!("Status: {}", if x.active { "active" } else { "inactive" }));
        if let Some(d) = &x.default_in {
            lines.push(format!("Default: {d} (incoming)"));
        }
        let mut seen: Vec<String> = Vec::new();
        for r in &x.rules {
            let l = format!("{}  {}  {}", r.to, r.action, r.from);
            if !seen.contains(&l) {
                seen.push(l);
            }
        }
        lines.extend(seen);
    }
    finish(f, cmd, lines, None)
}

/// `MySQL/MariaDB(3306)이(가) …` -> 3306 (the last number in parentheses wins: `Docker API(암호화 없음)(2375)`)
fn port_of(title: &str) -> Option<u16> {
    title.split('(').skip(1).filter_map(|g| g.split(')').next()?.parse().ok()).last()
}

/// Is this line of `ss`/`netstat`/`/proc/net` one that listens on more than this machine itself?
fn outside_line(key: &str, line: &str) -> bool {
    let p: Vec<&str> = line.split_whitespace().collect();
    match key {
        "LISTEN" => p.get(4).and_then(|a| split_port(a)).is_some_and(|(a, _)| scope_of(&a) != Scope::Loopback),
        "NETSTAT" => p.get(3).and_then(|a| split_port(a)).is_some_and(|(a, _)| scope_of(&a) != Scope::Loopback),
        _ => p.get(1).is_some_and(|s| *s != "lo"),
    }
}

fn listening(f: &Facts, only: Option<u16>) -> Evidence {
    let (cmd, key) = if f.raw.contains_key("LISTEN") {
        ("sudo ss -tulnp", "LISTEN")
    } else if f.raw.contains_key("NETSTAT") {
        ("sudo netstat -tulnp", "NETSTAT")
    } else {
        ("cat /proc/net/tcp /proc/net/udp", "PROCNET")
    };
    let lines: Vec<String> = f
        .raw
        .get(key)
        .into_iter()
        .flatten()
        .filter(|l| match only {
            Some(p) => l.contains(&format!(":{p} ")) || l.ends_with(&format!(" {p}")),
            None => outside_line(key, l),
        })
        .cloned()
        .collect();
    let note = if only.is_none() { Some("서버 안에서만 받는 것(127.0.0.1·[::1])은 뺐습니다.".to_string()) } else { None };
    finish(f, cmd, lines, note)
}

fn accounts_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.contains("UID 0") {
        raw(f, "awk -F: '$3==0 && $1!=\"root\" {print $1}' /etc/passwd", &["UID0"])
    } else if t.contains("비밀번호가 비어 있는") {
        raw(f, "sudo awk -F: '$2==\"\" {print $1}' /etc/shadow", &["EMPTYPW"])
    } else if t.starts_with("root 계정") {
        let mut e = labelled(f, "sudo awk -F: '$1==\"root\" {print substr($2,1,1)}' /etc/shadow", &[("ROOTPW", "root 비밀번호 상태: ")]);
        e.note = Some("비밀번호 해시 자체는 읽지도 보여 주지도 않고, 앞 한 글자(! * 잠김 / 비어 있음 / 설정됨)만 봅니다.".to_string());
        e
    } else if t.contains("NOPASSWD") || t.contains("비밀번호 없이") && t.contains("sudo") {
        raw(f, "sudo grep -rhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d", &["NOPASSWD"])
    } else if t.contains("sudo 사용") {
        raw(f, "sudo journalctl _COMM=sudo --since \"-7 days\" | grep COMMAND=", &["SUDOLOG"])
    } else if t.starts_with("관리자(sudo) 권한") {
        raw(f, "getent group sudo wheel admin", &["SUDOGRP"])
    } else if t.starts_with("로그인할 수 있는 일반 계정") {
        raw(f, "awk -F: '$3>=1000 && $3<60000 && $7!~/(nologin|false)$/ {print $1}' /etc/passwd", &["LOGINUSER"])
    } else if t.contains("중요 파일") {
        let mut lines: Vec<String> = f.raw.get("PERM").cloned().unwrap_or_default();
        lines.extend(f.raw.get("WW").into_iter().flatten().map(|p| format!("{p} (누구나 수정 가능)")));
        text(f, "stat -c '%n %a %U:%G' /etc/passwd /etc/shadow /etc/gshadow /etc/sudoers /etc/ssh/sshd_config; find /etc -xdev -type f -perm -0002", lines)
    } else if t.contains("SSH 키 폴더") || t.contains("SSH 키가") || t.contains("authorized_keys 에 키가") {
        let lines = f.raw.get("SSHDIR").into_iter().flatten().map(|l| format!("{l}   (계정 ~/.ssh권한 authorized_keys권한 키개수)")).collect();
        text(f, "stat -c %a ~/.ssh ~/.ssh/authorized_keys; grep -cE '^(ssh-|ecdsa-|sk-)' ~/.ssh/authorized_keys", lines)
    } else if t.contains("setuid") {
        raw(f, "find / -xdev -type f -perm -4000 | grep -vE '^/(usr/)?(s?bin|lib(exec|64)?)/|^/usr/lib'", &["SUID_ODD"])
    } else if t.contains("확인이 필요한 계정") || t.contains("이상한 점이 없습니다") {
        let names: Vec<&str> = f.accts.iter().map(|a| a.0.as_str()).filter(|n| t.contains(n)).collect();
        let lines: Vec<String> = f.raw.get("ACCT").into_iter().flatten().filter(|l| names.is_empty() || l.split(':').next().is_some_and(|n| names.contains(&n))).cloned().collect();
        text(f, "awk -F: '{print $1\":\"$3\":\"$4\":\"$6\":\"$7}' /etc/passwd", lines)
    } else {
        return None;
    })
}

fn password_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.contains("강도") || t.contains("최소 길이") || t.contains("비밀번호 검사") {
        let mut lines = f.raw.get("PWQ").cloned().unwrap_or_default();
        lines.extend(f.raw.get("PWQ_PAM").into_iter().flatten().map(|p| format!("{p}  (pam_pwquality 사용)")));
        text(f, "grep -E '^[[:space:]]*(minlen|minclass|dcredit|ucredit|lcredit|ocredit)' /etc/security/pwquality.conf; grep -lE 'pam_pwquality|pam_cracklib|pam_passwdqc' /etc/pam.d/*", lines)
    } else if t.contains("다시 쓰") {
        raw(f, "grep -lE 'pam_pwhistory|pam_unix.*remember=' /etc/pam.d/*", &["PWHIST"])
    } else if t.contains("마다 바꾸게") || t.contains("만료되지 않습니다") {
        raw(f, "grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|ENCRYPT_METHOD)' /etc/login.defs", &["LOGINDEFS"])
    } else {
        let mut e = raw(f, "sudo awk -F: '{print $1, $3, $5, substr($2,1,3)}' /etc/shadow", &["PWACCT"]);
        e.note.get_or_insert_with(|| "각 줄: 계정 · 비밀번호를 바꾼 날(1970년부터의 일수) · 최대 사용 일수 · 저장 방식 표시(해시 앞 3글자). 해시 자체는 읽지 않습니다.".to_string());
        e
    })
}

fn login_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.contains("faillock") {
        let mut lines = f.raw.get("FAILLOCK_PAM").into_iter().flatten().map(|p| format!("{p}  (pam_faillock 사용)")).collect::<Vec<_>>();
        lines.extend(f.raw.get("FAILLOCK_CONF").cloned().unwrap_or_default());
        lines.extend(f.raw.get("FAILLOCK_OPT").cloned().unwrap_or_default());
        if f.faillock_bin {
            lines.push("faillock 프로그램: 있음".to_string());
        }
        text(f, "grep -lE 'pam_faillock|pam_tally2' /etc/pam.d/*; grep -E '^(deny|unlock_time|fail_interval)' /etc/security/faillock.conf; command -v faillock", lines)
    } else if t.contains("fail2ban") {
        labelled(f, "systemctl is-active fail2ban; sudo fail2ban-client status; sudo fail2ban-client status sshd", &[("F2B_BIN", "fail2ban-client: 있음 "), ("F2B_ACTIVE", "서비스 상태: "), ("F2B_JAILS", "감시 항목(jail): "), ("F2B_BANNED", "지금 차단 중: "), ("F2B_TOTAL", "지금까지 차단: ")])
    } else if t.contains("접속 중인 세션") {
        raw(f, "who", &["WHO"])
    } else if t.contains("로그인 실패") || t.contains("로그인한 기록") || t.contains("실패 기록") {
        let cmd = if f.failed_src.as_deref() == Some("file") {
            "sudo tail -n 5000 /var/log/auth.log | grep -E 'Failed (password|publickey)|Invalid user|Accepted'"
        } else {
            "sudo journalctl -u ssh -u sshd --since \"-1 day\" -o cat | grep -E 'Failed (password|publickey)|Invalid user|Accepted'"
        };
        let mut e = labelled(f, cmd, &[("FAILED_SRC", "읽은 곳: "), ("FAILED_N", "실패 횟수: "), ("ACCEPTED_KEY", "키 로그인 성공: "), ("ACCEPTED_PW", "비밀번호 로그인 성공: "), ("FAILED_IP", "시도한 주소(주소 횟수): "), ("FAILED_USER", "시도한 계정(계정 횟수): ")]);
        e.note.get_or_insert_with(|| "로그 원문은 비밀번호·계정 이름이 섞일 수 있어 가져오지 않고, 위 명령의 결과를 센 값만 가져옵니다.".to_string());
        e
    } else {
        return None;
    })
}

fn updates_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.contains("재시작") {
        text(f, "ls /var/run/reboot-required", if f.reboot { vec!["/var/run/reboot-required".to_string()] } else { Vec::new() })
    } else if t.contains("패키지 목록") {
        labelled(f, "stat -c %Y /var/lib/apt/periodic/update-success-stamp", &[("APT_STAMP", "마지막 갱신(유닉스 시간): "), ("NOW", "서버의 지금 시각(유닉스 시간): ")])
    } else if t.contains("unattended") || t.contains("자동 업데이트") || t.contains("자동으로 설치") || t.contains("자동 설치") {
        let mut lines = Vec::new();
        if f.unatt_bin {
            lines.push(if f.pm.as_deref() == Some("apt") { "unattended-upgrades 패키지: 설치됨" } else { "자동 업데이트 패키지: 설치됨" }.to_string());
        }
        lines.extend(f.raw.get("UNATT_ON").cloned().unwrap_or_default());
        let cmd = match f.pm.as_deref() {
            Some("dnf") => "rpm -q dnf-automatic",
            Some("yum") => "rpm -q yum-cron",
            _ => "dpkg -s unattended-upgrades; grep -rE 'Unattended-Upgrade[[:space:]]+\"1\"' /etc/apt/apt.conf.d",
        };
        text(f, cmd, lines)
    } else if t.contains("패키지 관리자") || t.contains("이 화면에서 확인하지 못합니다") {
        labelled(f, "command -v apt-get dnf yum zypper pacman apk", &[("PM", "패키지 관리자: ")])
    } else if t.contains("업데이트") {
        labelled(f, "apt-get -s upgrade | grep '^Inst'", &[("UPG_N", "대기 중인 패키지 수: "), ("UPG_SEC", "그중 보안 업데이트: ")])
    } else {
        return None;
    })
}

fn ports_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.starts_with("IPv6") {
        let mut lines: Vec<String> = f.raw.get("UFW_IPV6").into_iter().flatten().map(|v| format!("IPV6={v}")).collect();
        lines.extend(f.raw.get("LISTEN").into_iter().flatten().filter(|l| l.contains('[') || l.contains(" *:")).cloned());
        text(f, "grep ^IPV6 /etc/default/ufw; sudo ss -tulnp", lines)
    } else if let Some(p) = port_of(t) {
        listening(f, Some(p))
    } else {
        listening(f, None)
    })
}

fn system_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.contains("ASLR") {
        labelled(f, "sysctl kernel.randomize_va_space", &[("SYSCTL", "")]).retain_lines("kernel.randomize_va_space")
    } else if t.contains("SYN") {
        labelled(f, "sysctl net.ipv4.tcp_syncookies", &[("SYSCTL", "")]).retain_lines("net.ipv4.tcp_syncookies")
    } else if t.contains("ip_forward") {
        labelled(f, "sysctl net.ipv4.ip_forward", &[("SYSCTL", "")]).retain_lines("net.ipv4.ip_forward")
    } else if t.contains("SELinux") || t.contains("AppArmor") || t.contains("접근 제한 장치") {
        let mut lines: Vec<String> = f.raw.get("SELINUX").into_iter().flatten().map(|v| format!("getenforce: {v}")).collect();
        if f.apparmor {
            lines.push("AppArmor: 켜져 있음".to_string());
        }
        text(f, "getenforce; aa-status --enabled", lines)
    } else if t.contains("시간") {
        labelled(f, "timedatectl show -p NTPSynchronized --value", &[("NTP", "NTPSynchronized: ")])
    } else if t.starts_with("디스크") {
        let lines = f.raw.get("DISK").into_iter().flatten().filter(|l| t.contains(l.split(' ').next().unwrap_or("\u{0}"))).cloned().collect();
        text(f, "df -P", lines)
    } else {
        return None;
    })
}

impl Evidence {
    /// Keep only the lines that start with `prefix` (a value the script printed together with others).
    fn retain_lines(mut self, prefix: &str) -> Self {
        self.lines.retain(|l| l.starts_with(prefix));
        if self.lines.is_empty() && self.note.is_none() {
            self.note = Some("이 값을 읽지 못했습니다.".to_string());
        }
        self
    }
}

/// Give every check the evidence it was judged from (when it has a known source).
pub(crate) fn attach(sections: &mut [Section], f: &Facts, ssh: Option<&SshdStatus>, fw: Option<&FirewallStatus>) {
    for s in sections.iter_mut() {
        let id = s.id.clone();
        for c in s.checks.iter_mut() {
            c.evidence = match id.as_str() {
                "ssh" => ssh_evidence(f, c, ssh),
                "firewall" => Some(firewall_evidence(f, fw)),
                "accounts" => accounts_evidence(f, c),
                "password" => password_evidence(f, c),
                "login" => login_evidence(f, c),
                "updates" => updates_evidence(f, c),
                "ports" => ports_evidence(f, c),
                "system" => system_evidence(f, c),
                _ => None,
            };
        }
    }
}
