use super::*;
use crate::audit::{Grade, SecurityReport};
use crate::kisa::{judged, KISA_SCRIPT};
use crate::sshd::Admin;

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Closed-network mode: the fix still changes settings, but asks no package manager for anything.
#[cfg(unix)]
#[test]
fn offline_a_fix_installs_nothing() {
    let a = ["U-02", "MINLEN=10", "MAXDAYS=60", "MINDAYS=1", "REMEMBER=4"];
    let off = script(&args(&[&a[..], &[OFFLINE_ARG]].concat())).unwrap();
    assert!(off.starts_with("ESS_OFFLINE=1\nMINLEN='10'\n"), "{}", &off[..80]);
    let from = off.find("apt_install() {").unwrap();
    let install = &off[from..from + off[from..].find("\n}\n").unwrap() + 3];
    let run = |offline: &str| {
        // a stand-in `apt-get` on the PATH (`sh` allows no function of that name)
        let sh = format!("B=$(mktemp -d); printf '#!/bin/sh\\necho APT \"$@\" >>%s/seen\\n' \"$B\" >\"$B/apt-get\"; chmod 755 \"$B/apt-get\"; PATH=$B:$PATH; have() {{ return 0; }}\n{install}{offline}apt_install libpam-pwquality; cat \"$B/seen\" 2>/dev/null; rm -rf \"$B\"\n");
        String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(sh).output().unwrap().stdout).into_owned()
    };
    assert!(run("").contains("APT install"), "{}", run(""));
    assert_eq!(run("ESS_OFFLINE=1\n").trim(), "");
}

#[test]
fn only_listed_fixes_with_checked_values_become_a_script() {
    let ok = script(&args(&["U-02", "MINLEN=10", "MAXDAYS=60", "MINDAYS=1", "REMEMBER=4"])).unwrap();
    assert!(ok.starts_with("MINLEN='10'\nMAXDAYS='60'\nMINDAYS='1'\nREMEMBER='4'\n"), "{}", &ok[..80]);
    assert!(ok.ends_with("\nfix_password_rules\nfinish\n"));
    assert!(script(&args(&["U-06", "MEMBERS=alice,bob.k"])).unwrap().starts_with("MEMBERS='alice bob.k'\n"));
    for bad in [
        &["U-99"][..],
        &[],
        &["U-02"],
        &["U-02", "MINLEN=10", "MAXDAYS=60", "MINDAYS=1"],
        &["U-02", "MINLEN=10", "MINLEN=10", "MAXDAYS=60", "MINDAYS=1", "REMEMBER=4"],
        &["U-03", "DENY=50", "UNLOCK=600"],
        &["U-03", "DENY=5;reboot", "UNLOCK=600"],
        &["U-06", "MEMBERS=a'; rm -rf /tmp/x #"],
        &["U-06", "MEMBERS=$(id)"],
        &["U-13", "METHOD=MD5"],
        &["U-16", "EXTRA=1"],
    ] {
        assert!(script(&args(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn every_fix_calls_a_part_of_the_script_that_exists() {
    for (code, _, call) in FIXES {
        for word in call.split([';', ' ']) {
            if word.starts_with("fix_") || matches!(word, "perm" | "off_units" | "on_unit" | "no_shell" | "startup_files") {
                assert!(SCRIPT.contains(&format!("\n{word}() {{")), "{code}: {word}");
            }
        }
    }
}

#[test]
fn the_folder_a_change_was_noted_in_has_to_look_like_one() {
    assert_eq!(txn("ESS_TXN /var/lib/ess/fix/1798096967-642\nESS_APPLIED\n"), Some("/var/lib/ess/fix/1798096967-642"));
    for bad in ["ESS_TXN /etc\n", "ESS_TXN /var/lib/ess/fix/1-2'; reboot; '\n", "ESS_TXN /var/lib/ess/fix/../x-1\n", "ESS_APPLIED\n"] {
        assert_eq!(txn(bad), None, "{bad}");
    }
}

/// Every button the judge offers for a server that fails everything must be accepted by [`script`] as it is.
#[test]
fn every_button_offered_is_accepted_as_it_is() {
    let item = |n: u8, facts: &str| format!("@U-{n:02}\n{facts}\n=ok 1\n");
    let out = [
        "ESS_KISA=1\nESS_UID=0\n".to_string(),
        item(1, "=ssh 1\n=permitrootlogin yes"),
        item(2, "=maxdays 99999\n=mindays 0\n=module pwquality\n=acct alice 0 99999\n=acct bob - -"),
        item(3, "=tool pamauth"),
        item(6, "=others 2\n=su 4755 root root /usr/bin/su"),
        item(8, "=admin alice (wheel)\n=admin %ops (sudoers)"),
        item(11, "=shell games /bin/sh"),
        item(12, ""),
        item(13, "=method MD5"),
        item(18, "=f 640 root shadow /etc/shadow"),
        item(25, "=ww /etc/x"),
        item(30, "=umask 002"),
        item(34, "=on fingerd"),
        item(48, "=mta postfix\n=vrfyoff no"),
        item(62, ""),
        "@END\n".to_string(),
    ]
    .concat();
    let report = judged(&out, None, Admin::Root, true).unwrap();
    let remedies: Vec<&Remedy> = report.sections.iter().flat_map(|s| &s.checks).flat_map(|c| &c.remedies).collect();
    let mut codes = Vec::new();
    for r in remedies.iter().filter(|r| r.kind == "kisa") {
        script(&r.args).unwrap_or_else(|e| panic!("{:?}: {e}", r.args));
        // what the person can edit is exactly what is sent
        let named: Vec<&str> = r.args[1..].iter().filter_map(|a| a.split('=').next()).collect();
        assert_eq!(named, r.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), "{:?}", r.args);
        for p in &r.params {
            assert!(p.name.bytes().all(|b| b.is_ascii_uppercase()), "{}", p.name);
        }
        codes.push(r.args[0].as_str());
    }
    for want in ["U-02", "U-02a", "U-03", "U-06", "U-11", "U-13", "U-18", "U-25", "U-30", "U-34", "U-48", "U-62"] {
        assert!(codes.contains(&want), "{want} has no button: {codes:?}");
    }
    let su = remedies.iter().find(|r| r.args[0] == "U-06").unwrap();
    assert_eq!(su.args[1], "MEMBERS=alice", "who is an administrator now keeps su");
}

#[test]
fn the_lockout_button_needs_the_distributions_tool_or_a_lockout_that_is_there() {
    let button = |facts: &str| {
        let out = format!("ESS_KISA=1\nESS_UID=0\n@U-03\n{facts}=ok 1\n@END\n");
        let r = judged(&out, None, Admin::Root, true).unwrap();
        let c = r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.starts_with("U-03")).unwrap().clone();
        (c.remedies.len(), c.fix.unwrap_or_default())
    };
    assert_eq!(button("=tool authselect\n").0, 1);
    assert_eq!(button("=lock faillock 20\n").0, 1);
    let (n, why) = button("");
    assert!(n == 0 && why.contains("자동으로 고치지 않습니다"), "{why}");
}

#[test]
fn an_item_without_a_button_says_why() {
    let out = "ESS_KISA=1\nESS_UID=0\n@U-05\n=uid0 toor\n=ok 1\n@END\n";
    let r = judged(out, None, Admin::Root, true).unwrap();
    let c = r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.starts_with("U-05")).unwrap();
    assert!(c.remedies.is_empty() && c.fix.as_deref().unwrap().contains("자동으로 고치지 않습니다"), "{:?}", c.fix);
}

// ---------------------------------------------------------------------------------------------
// The whole way, on a distribution's image:  ESS_DISTRO=debian:12 cargo test -p ess-ssh --lib -- --ignored the_buttons
// (needs Docker; behind a proxy with its own certificate authority also CA=/path/to/bundle)
// ---------------------------------------------------------------------------------------------

fn docker(a: &[&str], stdin: &str) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new("docker").args(a).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    String::from_utf8_lossy(&c.wait_with_output().unwrap().stdout).into_owned()
}

fn wanting(r: &SecurityReport) -> Vec<(String, String, Vec<Remedy>)> {
    r.sections
        .iter()
        .flat_map(|s| &s.checks)
        .filter(|c| matches!(c.grade, Grade::Bad | Grade::Warn))
        .map(|c| (c.title.chars().take(4).collect(), c.detail.clone(), c.remedies.clone()))
        .collect()
}

/// A server with things wrong on purpose.
const LOOSEN: &str = r#"
set -e
if command -v apt-get >/dev/null; then export DEBIAN_FRONTEND=noninteractive; apt-get update -q; apt-get install -y -q passwd login procps cron
elif command -v dnf >/dev/null; then dnf install -y -q shadow-utils util-linux findutils cronie; dnf install -y -q passwd || true; if dnf install -y -q authselect; then authselect select sssd --force 2>/dev/null || authselect select minimal --force; fi
elif command -v pacman >/dev/null; then pacman -Sy --noconfirm --needed shadow util-linux libpwquality cronie
elif command -v apk >/dev/null; then apk add --no-cache shadow
elif command -v zypper >/dev/null; then zypper -n in shadow util-linux cron; fi
for u in alice bob; do useradd -m -s /bin/sh $u 2>/dev/null || adduser -D -s /bin/sh $u; echo "$u:Start-Pw-9!x" | chpasswd; done
chmod 666 /etc/passwd /etc/hosts
chmod 644 /etc/shadow
echo 'x' >/etc/ess-loose; chmod 666 /etc/ess-loose
chmod 777 /home/alice; echo '# x' >/home/alice/.profile; chmod 666 /home/alice/.profile
chown bob /home/bob/.profile 2>/dev/null || true
usermod -s /bin/sh games 2>/dev/null || true
echo 'umask 000' >>/etc/profile
mkdir -p /var/log; echo x >/var/log/ess-loose.log; chmod 666 /var/log/ess-loose.log
[ -d /etc/cron.d ] && { echo '# x' >/etc/cron.d/ess; chmod 666 /etc/cron.d/ess; } || true
printf 'nobody\n' >/etc/ftpusers
"#;

#[test]
#[ignore]
fn the_buttons_fix_their_items_on_a_distribution() {
    let Ok(image) = std::env::var("ESS_DISTRO") else { return };
    let id = docker(&["run", "-d", "--rm", &image, "sleep", "1500"], "").trim().to_string();
    assert!(!id.is_empty(), "could not start {image}");
    if let Ok(ca) = std::env::var("CA") {
        docker(&["cp", &ca, &format!("{id}:/tmp/extra-ca.crt")], "");
        docker(&["exec", &id, "sh", "-c", "for d in /etc/pki/ca-trust/source/anchors /etc/ca-certificates/trust-source/anchors; do [ -d $d ] && cp /tmp/extra-ca.crt $d/; done; command -v update-ca-trust >/dev/null && update-ca-trust extract; [ -f /etc/alpine-release ] && cat /tmp/extra-ca.crt >>/etc/ssl/certs/ca-certificates.crt; true"], "");
    }
    docker(&["exec", "-i", &id, "sh", "-s"], LOOSEN);
    let check = || judged(&docker(&["exec", "-i", &id, "sh", "-s"], KISA_SCRIPT), None, Admin::Root, true).expect("no report");

    let before = wanting(&check());
    let mut pressed = Vec::new();
    for (code, _, remedies) in &before {
        for r in remedies.iter().filter(|r| r.kind == "kisa") {
            let out = docker(&["exec", "-i", &id, "sh", "-s"], &script(&r.args).unwrap());
            let marks: Vec<&str> = out.lines().filter(|l| l.starts_with("ESS_")).collect();
            println!("{code} {:?}\n    {}", r.args, marks.join("\n    "));
            assert!(marks.iter().any(|l| *l == "ESS_APPLIED" || *l == "ESS_NOTHING"), "{code}: did not finish\n{out}");
            // as ESS confirms it
            if let Some(dir) = txn(&out) {
                docker(&["exec", &id, "sh", "-c", &format!(": >'{dir}/ok'")], "");
            }
            pressed.push((code.clone(), marks.iter().any(|l| l.starts_with("ESS_SKIP"))));
        }
    }
    let after = wanting(&check());
    docker(&["rm", "-f", &id], "");

    println!("--- {image}: {} wanting before, {} after", before.len(), after.len());
    let mut left = Vec::new();
    for (code, detail, _) in &after {
        let had = pressed.iter().find(|p| &p.0 == code);
        println!("still {code} ({}): {detail}", match had {
            Some((_, true)) => "button, part skipped",
            Some(_) => "button",
            None => "no button",
        });
        // a button that left something alone said so itself
        if had.is_some_and(|p| !p.1) && !pressed.iter().any(|p| &p.0 == code && p.1) {
            left.push(code.clone());
        }
    }
    assert!(left.is_empty(), "{image}: the button said nothing was skipped, but these still fail: {left:?}");
}
