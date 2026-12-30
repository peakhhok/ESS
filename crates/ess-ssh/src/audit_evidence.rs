//! The "근거" of a report item: which command shows the same thing, and what the server answered.
//!
//! Rule-based, no guessing: every check is matched (by section and title) to the part of the facts it
//! was judged from. The lines shown are what the server printed (SSH settings as `sshd -T` prints
//! them, `stat`, `ss` … lines as they came); where the script only kept a yes/no or a count, a short
//! labelled line says it. A check without a source simply has no evidence panel.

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
    /// Where the setting itself lives on the server (files, with `file:line  text` where it was found).
    pub files: Vec<String>,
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
            "관리자 권한이 없어 이 명령을 실행하지 못했습니다(접속 계정에 sudo 권한이 있으면 읽습니다).".to_string()
        } else {
            "아무것도 출력되지 않았습니다. 이 명령에서는 '해당하는 것이 없다'는 뜻입니다.".to_string()
        });
    }
    Evidence { command: command.to_string(), lines, note, files: Vec::new() }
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
    Some(if t.starts_with("StrictModes") {
        &["strictmodes"]
    } else if t.starts_with("호스트 기반 인증") {
        &["hostbasedauthentication"]
    } else if t.contains("IgnoreRhosts") {
        &["ignorerhosts"]
    } else if t.starts_with("SSH 로그 수준") {
        &["loglevel"]
    } else if t.starts_with("비밀번호 로그인") {
        &["passwordauthentication", "kbdinteractiveauthentication", "usepam", "authenticationmethods"]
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
    if c.title.starts_with("Match 블록") {
        let lines: Vec<String> = ssh.map(|s| s.lines.iter().filter(|l| l.text.trim_start().to_ascii_lowercase().starts_with("match ")).map(|l| format!("{}:{}   {}", l.file, l.line, l.text.trim())).collect()).unwrap_or_default();
        return Some(finish(f, "sudo grep -rsniE '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d", lines, None));
    }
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
    use crate::firewall::FwBackend;
    let mut cmd: Vec<&str> = match x.backend {
        Some(FwBackend::Ufw) => vec!["sudo ufw status verbose"],
        Some(FwBackend::Firewalld) => vec!["sudo firewall-cmd --list-all"],
        Some(FwBackend::Nftables) => vec!["sudo nft list ruleset"],
        // the chains below are the whole answer
        Some(FwBackend::Iptables) => vec![],
        None => vec!["for p in ufw firewall-cmd nft iptables; do command -v $p; done"],
    };
    // iptables is shown beside whatever manages the firewall
    let mut chains = Vec::new();
    for (command, chain) in [("sudo iptables -S INPUT", &x.input4), ("sudo ip6tables -S INPUT", &x.input6)] {
        if chain.is_empty() {
            continue;
        }
        cmd.push(command);
        chains.push(format!("# {}", command.trim_start_matches("sudo ")));
        chains.extend(chain.iter().take(12).cloned());
        if chain.len() > 12 {
            chains.push(format!("… 외 {}줄", chain.len() - 12));
        }
    }
    // rules that sit in other chains (Shorewall, CSF, … keep theirs there)
    let opened: Vec<&String> = x.table4.iter().filter(|l| l.starts_with("-A ") && l.contains("--dport") && l.ends_with("-j ACCEPT")).collect();
    if opened.iter().any(|l| !l.starts_with("-A INPUT ")) {
        cmd.push("sudo iptables -S | grep -E -- '--dports? .*-j ACCEPT'");
        chains.push("# 다른 체인까지 포함한 포트 허용".to_string());
        chains.extend(opened.iter().take(8).map(|l| l.to_string()));
    }
    if cmd.is_empty() {
        cmd.push("sudo iptables -S INPUT");
    }
    let cmd = cmd.join("; ");
    let mut lines = Vec::new();
    if x.backend.is_none() {
        lines.extend(x.tools.iter().cloned());
        lines.extend(chains);
        return finish(f, &cmd, lines, Some("ufw·firewalld 는 찾지 못했습니다(첫 줄들은 찾은 방화벽 프로그램).".to_string()));
    }
    if matches!(x.admin, Admin::Root | Admin::Sudo) && x.backend != Some(FwBackend::Iptables) {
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
    lines.extend(chains);
    finish(f, &cmd, lines, None)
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
    Some(if t.starts_with("UID 가 같은") {
        raw(f, "cut -d: -f3 /etc/passwd | sort | uniq -d", &["DUPUID"])
    } else if t.starts_with("root 의 PATH") {
        raw(f, "sudo grep -snE '^[[:space:]]*(export[[:space:]]+)?PATH=' /root/.bash_profile /root/.bashrc /root/.profile /etc/profile", &["PATHDOT"])
    } else if t.starts_with("root 홈 폴더") {
        raw(f, "stat -c '%a %U:%G' /root", &["ROOTHOME"])
    } else if t.starts_with(".rhosts") {
        let mut e = raw(f, "sudo sh -c 'ls -l /etc/hosts.equiv /root/.rhosts /home/*/.rhosts'; grep -c . /etc/hosts.equiv", &["RHOSTS"]);
        e.note.get_or_insert_with(|| "각 줄: 파일 · 설정이 적힌(주석 아닌) 줄 수".to_string());
        e
    } else if t.starts_with("다른 사용자가 고칠 수 있는 로그인") {
        raw(f, "sudo sh -c \"stat -c '%a %n' /root/.profile /root/.bashrc /home/*/.profile /home/*/.bashrc /home/*/.bash_profile\"", &["ENVPERM"])
    } else if t.contains("UID 0") {
        raw(f, "grep -E '^[^:]*:[^:]*:0+:' /etc/passwd | cut -d: -f1 | grep -vx root", &["UID0"])
    } else if t.contains("비밀번호가 비어 있는") {
        raw(f, "sudo grep -E '^[^:]*::' /etc/shadow | cut -d: -f1", &["EMPTYPW"])
    } else if t.starts_with("root 계정") {
        let mut e = labelled(f, "sudo grep '^root:' /etc/shadow | cut -d: -f2 | cut -c1", &[("ROOTPW", "root 비밀번호 상태: ")]);
        e.note = Some("비밀번호 해시 자체는 읽지도 보여 주지도 않고, 앞 한 글자(! * 잠김 / 비어 있음 / 설정됨)만 봅니다.".to_string());
        e
    } else if t.contains("authenticate") {
        raw(f, "sudo grep -rhE '^[[:space:]]*Defaults[^#]*![[:space:]]*authenticate' /etc/sudoers /etc/sudoers.d", &["SUDO_NOAUTH"])
    } else if t.starts_with("sudoers.d") {
        raw(f, "sudo sh -c \"stat -c '%n %a %U:%G' /etc/sudoers.d /etc/sudoers.d/*\"", &["SUDOERSD"])
    } else if t.starts_with("SSH 호스트 키") {
        raw(f, "stat -c '%n %a %U:%G' /etc/ssh/ssh_host_*_key", &["HOSTKEY"])
    } else if t.starts_with("sshd_config.d") {
        raw(f, "stat -c '%n %a %U:%G' /etc/ssh/sshd_config.d /etc/ssh/sshd_config.d/*.conf", &["SSHCONFD"])
    } else if t.contains("홈 폴더") {
        raw(f, "stat -c '%U %a' /home/*", &["HOMEPERM"])
    } else if t.contains("개인 키") {
        let mut e = raw(f, "head -c 200 ~/.ssh/id_* | grep -E 'BEGIN .*PRIVATE KEY|b3BlbnNzaC1rZXktdjE'", &["PLAINKEY"]);
        e.note.get_or_insert_with(|| "각 줄: 계정 · 키 파일 경로. 키 내용은 읽어 오지 않고 파일 첫 200바이트로 암호 여부만 판별합니다.".to_string());
        e
    } else if t.contains("NOPASSWD") || t.contains("비밀번호 없이") && t.contains("sudo") {
        raw(f, "sudo grep -rhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d", &["NOPASSWD"])
    } else if t.contains("sudo 사용") {
        raw(f, "(sudo journalctl _COMM=sudo --since \"-7 days\" || sudo cat /var/log/auth.log /var/log/secure) 2>/dev/null | grep COMMAND=", &["SUDOLOG"])
    } else if t.starts_with("관리자(sudo) 권한") {
        raw(f, "getent group sudo wheel admin", &["SUDOGRP"])
    } else if t.starts_with("로그인할 수 있는 일반 계정") {
        raw(f, "grep -E '^[^:]*:[^:]*:([1-9][0-9]{3}|[1-5][0-9]{4}):' /etc/passwd | grep -vE '(nologin|false)$' | cut -d: -f1", &["LOGINUSER"])
    } else if t.contains("중요 파일") {
        let mut lines: Vec<String> = f.raw.get("PERM").cloned().unwrap_or_default();
        lines.extend(f.raw.get("WW").into_iter().flatten().map(|p| format!("{p} (누구나 수정 가능)")));
        text(f, "stat -c '%n %a %U:%G' /etc/passwd /etc/shadow /etc/gshadow /etc/group /etc/sudoers /etc/ssh/sshd_config /etc/hosts /etc/services /etc/rsyslog.conf; find /etc -xdev -type f -perm -0002", lines)
    } else if t.contains("SSH 키 폴더") || t.contains("SSH 키가") || t.contains("authorized_keys 에 키가") {
        let lines = f.raw.get("SSHDIR").into_iter().flatten().map(|l| format!("{l}   (계정 ~/.ssh권한 authorized_keys권한 키개수)")).collect();
        text(f, "stat -c %a ~/.ssh ~/.ssh/authorized_keys; grep -cE '^(ssh-|ecdsa-|sk-)' ~/.ssh/authorized_keys", lines)
    } else if t.contains("setuid") {
        raw(f, "find / -xdev -type f -perm -4000 | grep -vE '^/(usr/)?(s?bin|lib(exec|64)?)/|^/usr/lib'", &["SUID_ODD"])
    } else if t.contains("확인이 필요한 계정") || t.contains("이상한 점이 없습니다") {
        let names: Vec<&str> = f.accts.iter().map(|a| a.0.as_str()).filter(|n| t.contains(n)).collect();
        let lines: Vec<String> = f.raw.get("ACCT").into_iter().flatten().filter(|l| names.is_empty() || l.split(':').next().is_some_and(|n| names.contains(&n))).cloned().collect();
        text(f, "cut -d: -f1,3,4,6,7 /etc/passwd", lines)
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
        let mut e = raw(f, "sudo sed -nE 's/^([^:]*):([^:]{0,3})[^:]*:([^:]*):[^:]*:([^:]*):.*/\\1 \\3 \\4 \\2/p' /etc/shadow", &["PWACCT"]);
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
        let cmd = if f.failed_src.is_none() {
            "command -v journalctl; ls -l /var/log/auth.log /var/log/secure /var/log/messages"
        } else if f.failed_src.as_deref() == Some("file") {
            "sudo cat /var/log/auth.log /var/log/secure /var/log/messages 2>/dev/null | tail -n 5000 | grep -E 'Failed (password|publickey)|Invalid user|Accepted|authentication failure|maximum authentication attempts'"
        } else {
            "sudo journalctl -u ssh -u sshd --since \"-1 day\" -o cat | grep -E 'Failed (password|publickey)|Invalid user|Accepted|authentication failure|maximum authentication attempts'"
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
        labelled(f, "for p in apt-get dnf yum zypper pacman apk; do command -v $p; done", &[("PM", "패키지 관리자: ")])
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
        text(f, "grep ^IPV6 /etc/default/ufw; sudo ss -tulnp || sudo netstat -tulnp", lines)
    } else if let Some(p) = port_of(t) {
        let mut e = listening(f, Some(p));
        // a container's port: what was published, and the chain that could still stop it
        if f.container_ports.contains(&("tcp".to_string(), p)) && f.raw.contains_key("CPORTS") {
            e.command.push_str("; sudo docker ps --format '{{.Ports}}'; sudo iptables -S DOCKER-USER");
            e.lines.extend(f.raw.get("CPORTS").into_iter().flatten().filter(|l| l.contains(&format!(":{p}->"))).take(4).cloned());
            e.lines.extend(f.raw.get("DOCKERUSER").into_iter().flatten().cloned());
        }
        e
    } else {
        listening(f, None)
    })
}

fn system_evidence(f: &Facts, c: &Check) -> Option<Evidence> {
    let t = c.title.as_str();
    Some(if t.starts_with("세션 종료") {
        let mut e = raw(f, "grep -shE '^[[:space:]]*(readonly +|export +)*TMOUT=' /etc/profile /etc/profile.d/*.sh /etc/bashrc; grep -shiE '^[[:space:]]*ClientAlive' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf", &["TMOUT", "CLIENTALIVE"]);
        e.note.get_or_insert_with(|| "CLIENTALIVE 줄: 간격(초) 횟수 (- 는 적혀 있지 않음, 횟수 기본값은 3). 두 값의 곱이 응답 없는 접속을 끊기까지의 시간입니다.".to_string());
        e
    } else if t.starts_with("/dev 안에") {
        raw(f, "find /dev -xdev -type f", &["DEVFILE"])
    } else if t.starts_with("로그 파일·폴더") || t.starts_with("로그 폴더(/var/log)") {
        let mut lines: Vec<String> = f.raw.get("LOGDIR").into_iter().flatten().map(|l| format!("/var/log {l}")).collect();
        lines.extend(f.raw.get("LOGWW").into_iter().flatten().map(|p| format!("{p} (누구나 수정 가능)")));
        text(f, "stat -c '%a %U:%G' /var/log; find /var/log -xdev -type f -perm -0002", lines)
    } else if t.starts_with("로그가 재부팅") {
        raw(f, "pgrep -x rsyslogd; ls -d /var/log/journal", &["LOGGING"])
    } else if t.contains("ASLR") {
        labelled(f, "cat /proc/sys/kernel/randomize_va_space", &[("SYSCTL", "")]).retain_lines("kernel.randomize_va_space")
    } else if t.contains("SYN") {
        labelled(f, "cat /proc/sys/net/ipv4/tcp_syncookies", &[("SYSCTL", "")]).retain_lines("net.ipv4.tcp_syncookies")
    } else if t.contains("ip_forward") {
        labelled(f, "cat /proc/sys/net/ipv4/ip_forward", &[("SYSCTL", "")]).retain_lines("net.ipv4.ip_forward")
    } else if t.contains("SELinux") || t.contains("AppArmor") || t.contains("접근 제한 장치") {
        let mut lines: Vec<String> = f.raw.get("SELINUX").into_iter().flatten().map(|v| format!("getenforce: {v}")).collect();
        if f.apparmor {
            lines.push("AppArmor: 켜져 있음".to_string());
        }
        text(f, "getenforce; cat /sys/module/apparmor/parameters/enabled", lines)
    } else if t.contains("시간") {
        labelled(f, "timedatectl show -p NTPSynchronized --value", &[("NTP", "NTPSynchronized: ")])
    } else if t.starts_with("지원이 끝난") {
        let lines = [("OS", f.os.clone()), ("ID", f.os_id.clone()), ("VERSION_ID", f.os_version.clone())].into_iter().filter_map(|(k, v)| v.map(|v| format!("{k}={v}"))).collect();
        text(f, "cat /etc/os-release", lines)
    } else if t.starts_with("감사(auditd)") {
        raw(f, "command -v auditctl; ls /sbin/auditd /usr/sbin/auditd; pgrep -x auditd", &["AUDITD"])
    } else if t.contains("umask") {
        raw(f, "grep -siE '^[[:space:]]*(UMASK|umask)[[:space:]]' /etc/login.defs /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh", &["UMASK"])
    } else if t.contains("경고 배너") {
        let mut e = raw(f, "grep -siE '^[[:space:]]*Banner[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; grep -sc '[^[:space:]]' /etc/issue /etc/issue.net /etc/motd", &["BANNER", "ISSUE"]);
        e.note.get_or_insert_with(|| "각 줄: 파일 · 공백이 아닌 줄 수. Banner 가 none 이면 지정되어 있지 않다는 뜻입니다.".to_string());
        e
    } else if t.starts_with("at(") || t.starts_with("at ") {
        raw(f, "pgrep -x atd; stat -c '%n %a %U:%G' /etc/at.allow /etc/at.deny", &["AT", "ATFILE"])
    } else if t.starts_with("패키지 저장소") {
        raw(f, "grep -rsEi 'trusted=yes|allow-insecure|Allow-Insecure|AllowUnauthenticated|gpgcheck *= *0' /etc/apt /etc/yum.repos.d /etc/zypp/repos.d", &["REPOSIG"])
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


const SSHD_FILES: &str = "/etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*.conf";

/// Where the configuration behind this check lives. SSH settings name the file and line the server
/// actually has them on; for the rest it is the file the setting is kept in (`None` = there is no
/// file: the value comes from the running system).
fn config_files(section: &str, title: &str, f: &Facts, ssh: Option<&SshdStatus>, fw: Option<&FirewallStatus>) -> Vec<String> {
    let one = |s: &str| vec![s.to_string()];
    let many = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match section {
        "ssh" => {
            let Some(keys) = ssh_keys(title) else { return one(SSHD_FILES) };
            let found: Vec<String> = ssh
                .map(|s| s.lines.iter().filter(|l| l.text.split_whitespace().next().is_some_and(|k| keys.contains(&k.to_ascii_lowercase().as_str()))).map(|l| format!("{}:{}   {}", l.file, l.line, l.text.trim())).collect())
                .unwrap_or_default();
            if found.is_empty() {
                vec![format!("{SSHD_FILES} — 여기에 적혀 있지 않으면 sshd 의 기본값을 쓰고 있다는 뜻입니다")]
            } else {
                found
            }
        }
        "firewall" => match fw.and_then(|x| x.backend) {
            Some(crate::firewall::FwBackend::Firewalld) => many(&["/etc/firewalld/firewalld.conf", "/etc/firewalld/zones/*.xml"]),
            _ => many(&["/etc/default/ufw", "/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/var/lib/ufw/user.rules", "/var/lib/ufw/user6.rules", "/etc/ufw/before.rules"]),
        },
        "accounts" => {
            let t = title;
            if t.starts_with("UID 가 같은") {
                many(&["/etc/passwd", "/etc/group"])
            } else if t.starts_with("root 의 PATH") {
                many(&["/root/.bash_profile", "/root/.bashrc", "/root/.profile", "/etc/profile"])
            } else if t.starts_with("root 홈 폴더") {
                many(&["/root"])
            } else if t.starts_with(".rhosts") {
                many(&["/etc/hosts.equiv", "~/.rhosts (각 계정의 홈 폴더)"])
            } else if t.starts_with("다른 사용자가 고칠 수 있는 로그인") {
                many(&["~/.profile, ~/.bashrc … (각 계정의 홈 폴더)"])
            } else if t.starts_with("sudoers.d") {
                many(&["/etc/sudoers.d/"])
            } else if t.starts_with("SSH 호스트 키") {
                many(&["/etc/ssh/ssh_host_*_key"])
            } else if t.starts_with("sshd_config.d") {
                many(&["/etc/ssh/sshd_config.d/"])
            } else if t.contains("홈 폴더") {
                many(&["/home/*"])
            } else if t.contains("개인 키") {
                many(&["~/.ssh/id_* (각 계정의 홈 폴더)"])
            } else if t.contains("NOPASSWD") || t.contains("sudo") && !t.contains("그룹") {
                many(&["/etc/sudoers", "/etc/sudoers.d/*"])
            } else if t.contains("비밀번호가 비어") || t.starts_with("root 계정") {
                many(&["/etc/shadow"])
            } else if t.starts_with("관리자(sudo) 권한") {
                many(&["/etc/group", "/etc/sudoers"])
            } else if t.contains("SSH 키") || t.contains("authorized_keys") {
                many(&["~/.ssh/authorized_keys (각 계정의 홈 폴더)"])
            } else if t.contains("중요 파일") {
                many(&["/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/hosts", "/etc/services", "/etc/rsyslog.conf"])
            } else if t.contains("setuid") {
                Vec::new()
            } else {
                many(&["/etc/passwd", "/etc/group"])
            }
        }
        "password" => {
            let t = title;
            if t.contains("강도") || t.contains("최소 길이") || t.contains("비밀번호 검사") {
                many(&["/etc/security/pwquality.conf", "/etc/pam.d/common-password (Debian 계열) 또는 /etc/pam.d/system-auth (RHEL 계열)"])
            } else if t.contains("다시 쓰") {
                many(&["/etc/pam.d/common-password", "/etc/pam.d/system-auth"])
            } else if t.contains("마다 바꾸게") || t.contains("만료되지 않습니다") {
                many(&["/etc/login.defs"])
            } else {
                many(&["/etc/shadow", "/etc/login.defs"])
            }
        }
        "login" => {
            let t = title;
            if t.contains("faillock") {
                let mut v = many(&["/etc/security/faillock.conf"]);
                v.extend(f.raw.get("FAILLOCK_PAM").into_iter().flatten().cloned());
                v
            } else if t.contains("fail2ban") {
                many(&["/etc/fail2ban/jail.local", "/etc/fail2ban/jail.d/*.conf", "/etc/fail2ban/jail.conf (기본값, 직접 고치지 않습니다)"])
            } else if t.contains("접속 중인 세션") {
                many(&["/var/run/utmp"])
            } else if f.failed_src.as_deref() == Some("file") {
                many(&["/var/log/auth.log 또는 /var/log/secure"])
            } else {
                many(&["systemd 저널 (journalctl) — 파일로는 /var/log/journal 또는 /run/log/journal"])
            }
        }
        "updates" => {
            let t = title;
            if t.contains("재시작") {
                many(&["/var/run/reboot-required"])
            } else if t.contains("패키지 목록") {
                many(&["/var/lib/apt/periodic/update-success-stamp"])
            } else if t.contains("unattended") || t.contains("자동") {
                match f.pm.as_deref() {
                    Some("dnf") => many(&["/etc/dnf/automatic.conf"]),
                    Some("yum") => many(&["/etc/yum/yum-cron.conf"]),
                    _ => many(&["/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/50unattended-upgrades"]),
                }
            } else if t.contains("패키지 관리자") {
                Vec::new()
            } else {
                many(&["/etc/apt/sources.list, /etc/apt/sources.list.d/ (apt) 또는 /etc/yum.repos.d/ (dnf·yum)"])
            }
        }
        "ports" => {
            if title.starts_with("IPv6") {
                many(&["/etc/default/ufw"])
            } else {
                // a listening port is decided by the program that opened it, not by one file
                Vec::new()
            }
        }
        "system" => {
            let t = title;
            if t.contains("ASLR") || t.contains("SYN") || t.contains("ip_forward") {
                many(&["/etc/sysctl.conf", "/etc/sysctl.d/*.conf"])
            } else if t.contains("SELinux") {
                many(&["/etc/selinux/config"])
            } else if t.contains("AppArmor") || t.contains("접근 제한 장치") {
                many(&["/etc/apparmor.d/", "/etc/selinux/config"])
            } else if t.contains("시간") {
                many(&["/etc/systemd/timesyncd.conf", "/etc/chrony.conf 또는 /etc/chrony/chrony.conf"])
            } else if t.starts_with("디스크") {
                many(&["/etc/fstab"])
            } else if t.starts_with("지원이 끝난") {
                many(&["/etc/os-release"])
            } else if t.starts_with("감사(auditd)") {
                many(&["/etc/audit/auditd.conf", "/etc/audit/rules.d/"])
            } else if t.starts_with("세션 종료") {
                many(&["/etc/profile", "/etc/profile.d/*.sh", "/etc/bashrc 또는 /etc/bash.bashrc", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/"])
            } else if t.starts_with("로그 파일·폴더") || t.starts_with("로그 폴더(/var/log)") {
                many(&["/var/log/"])
            } else if t.starts_with("로그가 재부팅") {
                many(&["/etc/systemd/journald.conf", "/etc/rsyslog.conf"])
            } else if t.contains("umask") {
                many(&["/etc/login.defs", "/etc/profile", "/etc/bashrc 또는 /etc/bash.bashrc", "/etc/profile.d/*.sh"])
            } else if t.contains("경고 배너") {
                many(&["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/", "/etc/issue.net", "/etc/issue", "/etc/motd"])
            } else if t.starts_with("at(") || t.starts_with("at ") {
                many(&["/etc/at.allow", "/etc/at.deny"])
            } else if t.starts_with("패키지 저장소") {
                many(&["/etc/apt/sources.list, /etc/apt/sources.list.d/, /etc/apt/apt.conf.d/", "/etc/yum.repos.d/*.repo, /etc/zypp/repos.d/*.repo"])
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

/// Give every check the evidence it was judged from (when it has a known source).
pub(crate) fn attach(sections: &mut [Section], f: &Facts, ssh: Option<&SshdStatus>, fw: Option<&FirewallStatus>) {
    for s in sections.iter_mut() {
        let id = s.id.clone();
        for c in s.checks.iter_mut() {
            // the database section builds its own evidence (it knows which file each line came from)
            if id == "db" {
                continue;
            }
            let ev = match id.as_str() {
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
            c.evidence = ev.map(|mut e| {
                e.files = config_files(&id, &c.title, f, ssh, fw);
                e
            });
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The account commands shown under a finding give the answer awk used to give, without needing awk: each is run on a
    /// made-up passwd / shadow.
    #[test]
    fn the_account_commands_answer_without_awk() {
        let dir = tempfile::tempdir().unwrap();
        let passwd = dir.path().join("passwd");
        let shadow = dir.path().join("shadow");
        std::fs::write(&passwd, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:d:/usr/sbin:/usr/sbin/nologin\ntoor:x:0:0::/root:/bin/sh\nann:x:1000:1000:Ann:/home/ann:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/false\nbig:x:59999:100::/home/big:/bin/sh\nnobody:x:65534:65534::/:/usr/sbin/nologin\nann2:x:1000:100::/home/ann2:/bin/bash\n").unwrap();
        std::fs::write(&shadow, "root:$y$j9T$secretsecret:20000:0:99999:7:::\nann:$6$saltsalt$hashhash:19000:0:90:7:::\nbob::19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nbig:!locked:19000::::::\nbroken line\n").unwrap();
        let facts = Facts::default();
        let answer = |title: &str, password: bool| {
            let c = Check { grade: Grade::Info, title: title.to_string(), detail: String::new(), fix: None, page: None, tool: None, remedies: Vec::new(), covers: 0, merged: Vec::new(), evidence: None };
            let e = if password { password_evidence(&facts, &c) } else { accounts_evidence(&facts, &c) };
            let command = e.expect(title).command;
            assert!(!command.contains("awk"), "{command}");
            let command = command.strip_prefix("sudo ").unwrap_or(&command).replace("/etc/passwd", &passwd.display().to_string()).replace("/etc/shadow", &shadow.display().to_string());
            // awk stubbed out, as on a machine that has none
            let out = std::process::Command::new("sh").arg("-c").arg(format!("awk() {{ return 127; }}\n{command}")).output().expect("sh");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(answer("UID 가 같은 계정", false), "0\n1000\n");
        assert_eq!(answer("root 말고 UID 0 인 계정", false), "toor\n");
        assert_eq!(answer("비밀번호가 비어 있는 계정", false), "bob\n");
        assert_eq!(answer("root 계정 비밀번호", false), "$\n");
        assert_eq!(answer("로그인할 수 있는 일반 계정", false), "ann\nbig\nann2\n");
        assert!(answer("이상한 점이 없습니다", false).starts_with("root:0:0:/root:/bin/bash\n"), "name:uid:gid:home:shell");
        // name, day of the last change, longest age, the first three characters of the hash - never more of it
        let shown = answer("비밀번호 저장 방식", true);
        assert_eq!(shown, "root 20000 99999 $y$\nann 19000 90 $6$\nbob 19000 99999 \ndaemon 19000 99999 *\nbig 19000  !lo\n");
        assert!(!shown.contains("secret") && !shown.contains("hashhash") && !shown.contains("broken"));
    }
}
