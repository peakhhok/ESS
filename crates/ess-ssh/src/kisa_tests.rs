use super::*;

/// The script's output for one item.
fn item(n: u8, lines: &[&str]) -> String {
    let mut s = format!("@U-{n:02}\n$ cmd {n}\n");
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s.push_str("=ok 1\n");
    s
}

fn judged(uid: u32, items: &str) -> SecurityReport {
    let f = parse(&format!("ESS_KISA=1\nESS_UID={uid}\nESS_OS=Test Linux\nESS_KERNEL=1.0\n{items}@END\n"));
    report(&f, None, if f.root { Admin::Root } else { Admin::NeedPassword }, f.root, Vec::new())
}

fn get(r: &SecurityReport, code: &str) -> Check {
    r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.starts_with(code)).expect(code).clone()
}

fn one(n: u8, lines: &[&str]) -> Check {
    get(&judged(0, &item(n, lines)), &format!("U-{n:02}"))
}

#[test]
fn every_item_is_in_the_report_and_in_the_script() {
    let r = judged(0, "");
    assert_eq!(r.sections.iter().map(|s| s.checks.len()).sum::<usize>(), 67);
    assert!(r.ratio);
    for n in 1..=67 {
        assert!(KISA_SCRIPT.contains(&format!("\nu{n:02}() {{")), "kisa.sh has no u{n:02}");
    }
    // nothing was read: nothing may be called good
    assert_eq!((r.good, r.unknown, r.score), (0, 67, 0));
}

#[test]
fn an_item_that_did_not_finish_is_unknown() {
    let r = judged(0, "@U-05\n$ x\n");
    assert_eq!(get(&r, "U-05").grade, Grade::Unknown);
}

#[test]
fn without_root_a_clean_search_is_not_good() {
    let items = item(15, &[]) + &item(5, &[]);
    let r = judged(1000, &items);
    assert_eq!(get(&r, "U-15").grade, Grade::Unknown);
    assert_eq!(get(&r, "U-05").grade, Grade::Good);
    assert_eq!(get(&judged(0, &items), "U-15").grade, Grade::Good);
    // a search that ran out of time is not "nothing found" either
    assert_eq!(one(15, &["=partial 1"]).grade, Grade::Unknown);
}

#[test]
fn grades_follow_the_weight() {
    // 상 → Bad, 중·하 → Warn
    assert_eq!(one(5, &["=uid0 toor"]).grade, Grade::Bad);
    assert_eq!(one(10, &["=dup 1000 a b"]).grade, Grade::Warn);
    let c = one(5, &["=uid0 toor"]);
    assert!(c.fix.is_some() && c.title.starts_with("U-05 ") && c.evidence.unwrap().command == "cmd 5");
}

#[test]
fn root_login_over_ssh() {
    assert_eq!(one(1, &["=ssh 1", "=permitrootlogin no"]).grade, Grade::Good);
    for v in ["yes", "without-password", "prohibit-password", "forced-commands-only"] {
        assert_eq!(one(1, &["=ssh 1", &format!("=permitrootlogin {v}")]).grade, Grade::Bad, "{v}");
    }
    assert_eq!(one(1, &["=ssh 1"]).grade, Grade::Unknown);
    assert_eq!(one(1, &["=telnet 1", "=telnetroot open"]).grade, Grade::Bad);
}

#[test]
fn password_policy() {
    let good = ["=maxdays 90", "=mindays 1", "=module pwquality", "=q minlen 8", "=q dcredit -1", "=q lcredit -1", "=q ocredit -1", "=q enforce_for_root 1", "=history 1", "=remember 4", "=shadow 1", "=acct kim 1 90"];
    assert_eq!(one(2, &good).grade, Grade::Good);
    let old = one(2, &[&good[..], &["=acct lee 0 99999"]].concat());
    assert!(old.grade == Grade::Bad && old.detail.contains("lee"), "{}", old.detail);
    let none = one(2, &["=maxdays 99999", "=mindays 0"]);
    assert!(none.grade == Grade::Bad && none.detail.contains("PASS_MAX_DAYS") && none.detail.contains("remember"), "{}", none.detail);
}

#[test]
fn account_lock() {
    assert_eq!(one(3, &[]).grade, Grade::Bad);
    assert_eq!(one(3, &["=lock faillock -"]).grade, Grade::Good);
    assert_eq!(one(3, &["=lock faillock -", "=confdeny 20"]).grade, Grade::Bad);
    assert_eq!(one(3, &["=lock faillock 5", "=lock faillock 5"]).grade, Grade::Good);
    assert_eq!(one(3, &["=lock tally -"]).grade, Grade::Bad);
}

#[test]
fn file_permissions() {
    assert_eq!(one(16, &["=f 644 root root /etc/passwd"]).grade, Grade::Good);
    assert_eq!(one(16, &["=f 664 root root /etc/passwd"]).grade, Grade::Bad);
    assert_eq!(one(18, &["=f 640 root shadow /etc/shadow"]).grade, Grade::Bad);
    assert_eq!(one(18, &["=f 0 root root /etc/shadow"]).grade, Grade::Good);
    assert_eq!(one(63, &["=f 440 root root /etc/sudoers"]).grade, Grade::Good);
    // 600 has nothing 640 does not, 604 does
    assert_eq!(one(63, &["=f 604 root root /etc/sudoers"]).grade, Grade::Warn);
    assert_eq!(one(20, &[]).grade, Grade::Good);
}

#[test]
fn path_and_umask() {
    assert!(path_has_dot(".:/usr/bin"));
    assert!(path_has_dot("/usr/bin::/bin"));
    assert!(path_has_dot(":/bin"));
    assert!(!path_has_dot("/usr/bin:/bin:."));
    assert!(!path_has_dot("/usr/bin:${PATH:-/bin}"));
    assert!(!path_has_dot("$PATH"));
    assert_eq!(path_value("export PATH=\"$HOME/bin:$PATH\""), Some("$HOME/bin:$PATH"));
    assert_eq!(path_value("PATH=/a:/b; export PATH"), Some("/a:/b"));
    assert_eq!(one(14, &["=path /usr/bin:/bin"]).grade, Grade::Good);
    assert_eq!(one(14, &["=pathline export PATH=.:$PATH"]).grade, Grade::Bad);
    assert_eq!(one(30, &["=umask 022", "=umask 027", "=effective 0022"]).grade, Grade::Good);
    assert_eq!(one(30, &["=umask 022", "=umask 002"]).grade, Grade::Warn);
}

#[test]
fn snmp_and_ftp() {
    assert_eq!(one(60, &[]).grade, Grade::Good);
    assert_eq!(one(60, &["=snmp 1", "=conf 1", "=community 6 1 0 0 1 default"]).grade, Grade::Warn);
    assert_eq!(one(60, &["=snmp 1", "=conf 1", "=community 12 1 1 0 0 10.0.0.0/8"]).grade, Grade::Good);
    assert_eq!(one(61, &["=snmp 1", "=conf 1", "=community 12 1 1 0 0 default"]).grade, Grade::Bad);
    assert_eq!(one(61, &["=snmp 1"]).grade, Grade::Unknown);
    assert_eq!(one(57, &["=ftp vsftpd", "=rootin /etc/ftpusers"]).grade, Grade::Good);
    assert_eq!(one(57, &["=ftp vsftpd", "=vs_userlist_enable YES", "=vs_userlist_deny NO", "=rootin /etc/vsftpd/user_list", "=rootin /etc/ftpusers"]).grade, Grade::Warn);
    assert_eq!(one(35, &["=ftp vsftpd", "=vs_anon NO"]).grade, Grade::Good);
    assert_eq!(one(35, &["=ftp vsftpd", "=vs_anon "]).grade, Grade::Bad);
}

#[test]
fn what_a_person_decides_does_not_count() {
    let r = judged(0, &(item(7, &["=acct kim 1000 "]) + &item(5, &[]) + &item(16, &["=f 666 root root /etc/passwd"])));
    let manual = get(&r, "U-07");
    assert!(manual.grade == Grade::Info && manual.detail.starts_with("직접 확인: "));
    assert_eq!((r.good, r.bad, r.info, r.score), (1, 1, 1, 50));
}

/// The SNMP part of the script on a made-up snmpd.conf: community strings must never come out of it.
#[cfg(unix)]
#[test]
fn community_strings_stay_on_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("snmpd.conf");
    std::fs::write(
        &conf,
        "rocommunity public\nrwcommunity Zq9secretTOKEN 10.0.0.0/8\nrocommunity \"Two wordsZq9\" 10.1.1.1\ncom2sec readonly 192.168.1.0/24 Zq9viaCom2sec\ncom2sec -Cn ctx readonly 10.2.0.0/16 Zq9context\ncreateUser bob SHA Zq9authpass AES Zq9privpass\nrouser bob\n",
    )
    .unwrap();
    let start = KISA_SCRIPT.find("\nsnmp_files() {").unwrap();
    let end = KISA_SCRIPT.find("\nu58() {").unwrap();
    let script = format!(
        "fact() {{ printf '=%s\\n' \"$*\"; }}\nline() {{ printf '|%s\\n' \"$*\"; }}\n{}\nsnmp_files() {{ echo '{}'; }}\nsnmp_conf\n",
        &KISA_SCRIPT[start..end],
        conf.display()
    );
    let out = std::process::Command::new("sh").arg("-c").arg(&script).output().expect("sh");
    let text = String::from_utf8_lossy(&out.stdout);
    for secret in ["Zq9", "secretTOKEN", "public", "Two", "words"] {
        assert!(!text.contains(secret), "{secret} came out:\n{text}");
    }
    let facts: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("=community ")).collect();
    assert_eq!(facts.len(), 5, "{text}");
    assert_eq!(facts[0], "6 1 0 0 1 default");
    assert_eq!(facts[1], "14 1 1 0 0 10.0.0.0/8");
    assert_eq!(facts[2], "12 1 1 1 0 10.1.1.1", "a quoted string with a space is one community");
    assert_eq!(facts[3], "13 1 1 0 0 192.168.1.0/24");
    assert_eq!(facts[4], "10 1 1 0 0 10.2.0.0/16");
    assert!(text.contains("=v3 1") && text.contains("=conf 1"), "{text}");
}

/// A long search result is cut short: what decides the answer must be at the front, however late it was found.
#[cfg(unix)]
#[test]
fn a_cut_list_keeps_what_decides() {
    let start = KISA_SCRIPT.find("\ndecisive_first() {").unwrap();
    let end = start + KISA_SCRIPT[start..].find("\n}\n").unwrap() + 3;
    let run = |call: &str| {
        let script = format!("{}\nfound=$(printf '/opt/a\\n/opt/b\\n=partial 1\\n/etc/passwd\\n')\n{call}\n", &KISA_SCRIPT[start..end]);
        let out = std::process::Command::new("sh").arg("-c").arg(&script).output().expect("sh");
        String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect::<Vec<_>>()
    };
    assert_eq!(run("decisive_first 2 \"$found\" '^/etc/'"), ["=partial 1", "/etc/passwd", "/opt/a"]);
    assert_eq!(run("decisive_first 2 \"$found\" '^/opt/' -v"), ["=partial 1", "/etc/passwd", "/opt/a"]);
}

/// U-25 is decided by what lies in the system directories. A disk with more world-writable files elsewhere than the
/// search keeps - listed before /etc - must not push those out: the old search did, and called the server "look yourself".
#[cfg(unix)]
#[test]
fn a_crowd_of_open_files_elsewhere_does_not_hide_one_under_etc() {
    let part = |name: &str| {
        let start = KISA_SCRIPT.find(&format!("\n{name}() {{")).unwrap();
        &KISA_SCRIPT[start..start + KISA_SCRIPT[start..].find("\n}\n").unwrap() + 3]
    };
    // a find that answers by where it is told to start: one file under /etc, and 30000 elsewhere when the whole disk is
    // walked (which lists them before it ever reaches /etc)
    let script = format!(
        "{}{}{}\nhave() {{ return 0; }}; cmd() {{ :; }}; fact() {{ echo \"=$*\"; }}; line() {{ :; }}; TF=\nfind() {{ case $1 in /etc) echo /etc/open ;; /) i=0; while [ $i -lt 30000 ]; do echo /opt/x/$i; i=$((i+1)); done ;; esac; }}\nMOUNTS=/\nu25\n",
        part("hunt"),
        part("decisive_first"),
        part("u25"),
    );
    let out = std::process::Command::new("sh").arg("-c").arg(&script).output().expect("sh");
    let out = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.lines().next(), Some("=ww /etc/open"), "{}", &out[..out.len().min(200)]);
    assert_eq!(out.lines().count(), 40);
}

/// Every command the check shows as its evidence can be pasted into a shell as it is: no notes written in, no
/// stand-ins for a name, no awk.
#[cfg(unix)]
#[test]
fn the_shown_commands_can_be_pasted() {
    let mut seen = 0;
    for line in KISA_SCRIPT.lines().filter(|l| !l.trim_start().starts_with('#')) {
        let Some(at) = line.find("cmd '").or_else(|| line.find("cmd \"")) else { continue };
        // the list of pending updates is put together on the server, from the package manager found there
        if line.contains("${_c") {
            continue;
        }
        // the argument as the shell reads it: one quoted word ('\\'' and \" stand for a quote inside it)
        let rest = &line[at + 4..];
        let quote = rest.chars().next().unwrap();
        let mut i = 1;
        let end = loop {
            i += rest[i..].find(quote).expect("closing quote");
            if quote == '\'' && rest[i..].starts_with("'\\''") {
                i += 4;
            } else if quote == '"' && rest[..i].ends_with('\\') {
                i += 1;
            } else {
                break i + 1;
            }
        };
        let out = std::process::Command::new("sh").arg("-c").arg(format!("printf '%s' {}", &rest[..end])).output().expect("sh");
        let command = String::from_utf8(out.stdout).unwrap();
        let run = command.split(" # ").next().unwrap();
        assert!(run.is_ascii(), "a note is written into the command: {command}");
        assert!(!command.contains("awk") && !command.contains('~'), "{command}");
        assert!(crate::sh_syntax_ok(&command).expect("sh"), "not valid shell: {command}");
        seen += 1;
    }
    assert_eq!(seen, 66, "one command for every item but the updates");
}

/// The script itself, on this machine: every item runs to its end and nothing it prints breaks the reader.
#[cfg(unix)]
#[test]
#[ignore = "walks this machine's disks (run with --ignored)"]
fn the_script_runs_here() {
    let out = std::process::Command::new("sh").arg("-c").arg(KISA_SCRIPT).output().expect("sh");
    let text = String::from_utf8_lossy(&out.stdout);
    let f = parse(&text);
    assert!(f.finished, "did not reach the end");
    let undone: Vec<u8> = (1..=67).filter(|n| !f.items.get(n).is_some_and(|i| i.done)).collect();
    assert!(undone.is_empty(), "items that did not finish: {undone:?}");
    assert!(f.items.values().all(|i| !i.command.is_empty()));
}

#[cfg(unix)]
#[test]
fn mail_server_versions_are_read_without_running_the_server() {
    for run in ["$T sendmail", "$T exim"] {
        assert!(!KISA_SCRIPT.contains(run), "{run}: running it looks names up in the DNS");
    }
    let from = &KISA_SCRIPT[KISA_SCRIPT.find("pkg_version() {").unwrap()..KISA_SCRIPT.find("exim_conf() {").unwrap()];
    let ask = |rpm: &str, what: &str| {
        let script = format!("T=\nrpm() {{ {rpm}; }}\n{from}{what}");
        let out = std::process::Command::new("sh").args(["-c", &script]).env("PATH", "/nonexistent:/bin").output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    assert_eq!(ask("printf 8.18.1", "sm_version"), "Version 8.18.1");
    assert_eq!(ask("printf 4.98", "pkg_version exim exim4-base"), "4.98");
    // not installed as a package: nothing is claimed, least of all rpm's complaint
    let none = ask("echo 'package exim is not installed'; return 1", "pkg_version ess-no-such ess-no-such");
    assert!(!none.contains("not installed"), "{none}");
}
