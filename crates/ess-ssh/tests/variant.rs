//! What a Korean-language server or a csh / fish login shell could upset: the app's connection, report, account and
//! status views, firewall and SSH changes, run against the real sshd of this machine the way the app does them.
//! `scripts/distro/variant.sh` runs it on throw-away virtual machines, once before the condition is applied and once
//! with it, and compares. It changes accounts, sshd and the firewall: never run it on a machine you care about.
//!
//! The other conditions are servers hardened or set up in other ways: sshd on another port, umask 077 with a noexec
//! /tmp and strict sudo, a login that prints text, and files that cannot be written (full disk, `chattr +i`).
//!
//! Environment: `ESS_VAR_MODE` (`read`, `change`, `files`, `fw`, `stuck` or `speed`), `ESS_VAR_KEY` (OpenSSH private key
//! of the accounts), `ESS_VAR_PW` (their password), `ESS_VAR_HOOK` (program that applies the condition to a new
//! account), `ESS_VAR_HOST` / `ESS_VAR_PORT` (where sshd is reached, default 127.0.0.1 port 22), `ESS_VAR_RELOAD`
//! (command that makes the firewall read its saved rules again).
//! Accounts: `essu` (sudo without a password), `essp` (sudo asks), `essn` (no sudo), `root` (key login).
//!
//! Lines: `V OK|FAIL|SKIP <step> ...` for each step, `C ...` for what was read (compared between the two runs).

use ess_core::keys::{generate_key, import_private_key, new_password_entry};
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use ess_ssh::*;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static FAILS: AtomicUsize = AtomicUsize::new(0);

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " / ").chars().take(260).collect()
}

fn step(name: &str, good: bool, detail: impl std::fmt::Display) -> bool {
    if !good {
        FAILS.fetch_add(1, Ordering::SeqCst);
    }
    let detail = detail.to_string();
    // a failure is printed whole: its cause is at the end
    let shown = if good { one_line(&detail) } else { detail.replace(['\n', '\r'], " / ").chars().take(1500).collect() };
    println!("V {} {name} :: {shown}", if good { "OK" } else { "FAIL" });
    good
}

fn skip(name: &str, why: impl std::fmt::Display) {
    println!("V SKIP {name} :: {}", one_line(&why.to_string()));
}

fn host() -> String {
    Some(env("ESS_VAR_HOST")).filter(|h| !h.is_empty()).unwrap_or_else(|| "127.0.0.1".into())
}

fn port() -> u16 {
    env("ESS_VAR_PORT").parse().unwrap_or(22)
}

fn server_for(user: &str, key: &KeyEntry, fingerprint: &str) -> Server {
    let mut data = VaultData::default();
    let key_id = key.id.clone();
    data.keys.push(key.clone());
    let sid = data
        .add_server(NewServer { name: "variant".into(), host: host(), port: port(), user: user.into(), key_id, tags: vec![], authorized_options: None })
        .expect("server")
        .to_string();
    data.server_mut(&sid).expect("server").host_key_fingerprint = Some(fingerprint.to_string());
    data.servers[0].clone()
}

fn local(cmd: &str) -> bool {
    Command::new("sh").args(["-c", cmd]).status().is_ok_and(|s| s.success())
}

fn over_ssh(command: &str) -> String {
    format!(
        "ssh -i {} -p {} -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@{} '{command}'",
        env("ESS_VAR_KEY"), env("ESS_VAR_PORT"), env("ESS_VAR_HOST")
    )
}

fn reload_firewall(command: &str) -> (bool, String) {
    match Command::new("timeout").args(["90", "sh", "-c", command]).output() {
        Ok(o) => (o.status.success(), one_line(&format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))),
        Err(e) => (false, e.to_string()),
    }
}

fn reset_faillock() {
    local("command -v faillock >/dev/null 2>&1 && for u in essp essn; do faillock --user $u --reset; done; true");
}

fn t() -> Timeouts {
    Timeouts { connect: Duration::from_secs(20), command: Duration::from_secs(90) }
}

/// JSON of a value without the fields that differ between two reads of the same server.
fn stable(v: &impl serde::Serialize) -> String {
    fn clean(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(o) => {
                o.retain(|k, _| !(k.contains("shell") || k.contains("last") || k.contains("login_at") || k.contains("running")));
                o.values_mut().for_each(clean);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(clean),
            _ => {}
        }
    }
    let mut j = serde_json::to_value(v).expect("json");
    clean(&mut j);
    j.to_string()
}

async fn report_of(who: &str, server: &Server, key: &KeyEntry, sudo: Option<&str>, want_root: bool) -> Option<SecurityReport> {
    let began = std::time::Instant::now();
    let report = security_report(server, key, &[], sudo, t()).await;
    println!("V INFO took report-{who} {}s", began.elapsed().as_secs());
    match report {
        Ok(r) => {
            let good = r.sections.len() >= 10 && r.os.is_some() && (!want_root || r.privileged);
            step(
                &format!("report-{who}"),
                good,
                format!("sections={} privileged={} admin={:?} os={:?} unknown={} notes={}", r.sections.len(), r.privileged, r.admin, r.os, r.unknown, r.notes.join(" | ")),
            );
            for s in &r.sections {
                for c in &s.checks {
                    println!("C report-{who} {}|{:?}|{}", s.id, c.grade, one_line(&c.title));
                }
            }
            Some(r)
        }
        Err(e) => {
            step(&format!("report-{who}"), false, e);
            None
        }
    }
}

async fn read_mode(key: &KeyEntry, pw: &str, fp: &str) {
    let essu = server_for("essu", key, fp);
    let essp = server_for("essp", key, fp);
    let essn = server_for("essn", key, fp);
    let root = server_for("root", key, fp);

    // ---- connection
    for (who, s) in [("essu", &essu), ("essp", &essp), ("essn", &essn), ("root", &root)] {
        let r = check_login(s, key, &[], t()).await;
        step(&format!("connect-key-{who}"), r.is_ok(), r.err().unwrap_or_default());
    }
    let pwkey = new_password_entry("pw", pw, 1_700_000_000).expect("password entry");
    let pws = server_for("essp", &pwkey, fp);
    let r = check_login(&pws, &pwkey, &[], t()).await;
    step("connect-password", r.is_ok(), r.err().unwrap_or_default());

    let opts = OpenOptions { ensure_tracking: true, probe_vi: true, fix_vi: false };
    match open_terminal_with(&essp, key, &[], 100, 30, t(), opts).await {
        Ok(mut o) => {
            // the marker is not in what is typed, so the echo of the line can not be taken for its output
            tokio::time::sleep(Duration::from_secs(3)).await;
            let _ = o.handle.write(b"printf 'ess%s\\n' term-ok\r".to_vec()).await;
            let mut seen = String::new();
            let end = tokio::time::Instant::now() + Duration::from_secs(30);
            while !seen.contains("essterm-ok") {
                match tokio::time::timeout_at(end, o.events.recv()).await {
                    Ok(Some(TerminalEvent::Data(d))) => seen.push_str(&String::from_utf8_lossy(&d)),
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            step("connect-terminal", seen.contains("essterm-ok"), format!("tracking={:?} tail={}", o.tracking, if seen.contains("essterm-ok") { String::new() } else { seen.chars().rev().take(300).collect::<String>().chars().rev().collect() }));
            o.handle.close().await;
        }
        Err(e) => {
            step("connect-terminal", false, e);
        }
    }

    // ---- status
    match server_stats(&essp, key, &[], t()).await {
        Ok(s) => {
            step("status-stats", s.cores > 0 && s.mem.total > 0 && !s.procs.is_empty() && !s.disks.is_empty() && !s.os.is_empty(), format!("cores={} mem={} procs={} disks={} os={}", s.cores, s.mem.total, s.procs.len(), s.disks.len(), s.os));
            println!("C stats cores={} disks={} os={}", s.cores, s.disks.len(), s.os);
        }
        Err(e) => {
            step("status-stats", false, e);
        }
    }
    for kind in ["cpu", "mem", "net"] {
        match server_detail(&essp, key, &[], kind, t()).await {
            Ok(d) => {
                step(&format!("status-detail-{kind}"), !d.sections.is_empty(), format!("sections={}", d.sections.len()));
                println!("C detail-{kind} {}", d.sections.iter().map(|s| format!("{}:{}", stable(&s).len() > 40, "")).collect::<Vec<_>>().join(""));
            }
            Err(e) => {
                step(&format!("status-detail-{kind}"), false, e);
            }
        }
    }
    match server_disks(&essp, key, &[], Some(pw), t()).await {
        Ok(d) => {
            step("status-disks", !d.filesystems.is_empty(), format!("filesystems={}", d.filesystems.len()));
        }
        Err(e) => {
            step("status-disks", false, e);
        }
    }

    // ---- accounts
    for (who, s, sudo) in [("essp", &essp, Some(pw)), ("essu", &essu, None)] {
        match account_list(s, key, &[], sudo, t()).await {
            Ok(a) => {
                let all = stable(&a.accounts);
                step(&format!("accounts-list-{who}"), a.privileged && ["essu", "essp", "essn", "root"].iter().all(|n| all.contains(&format!("\"{n}\""))), format!("privileged={} admin={:?} accounts={} services={}", a.privileged, a.admin, a.accounts.len(), a.services.len()));
                for x in &a.accounts {
                    println!("C account-{who} {}", stable(x));
                }
                println!("C services-{who} {}", a.services.len());
            }
            Err(e) => {
                step(&format!("accounts-list-{who}"), false, e);
            }
        }
    }
    match groups_list(&essp, key, &[], t()).await {
        Ok(g) => {
            step("accounts-groups", g.groups.iter().any(|x| x.name == "root") && g.users.len() > 3, format!("groups={} users={}", g.groups.len(), g.users.len()));
            for x in &g.groups {
                println!("C group {} {} {}", x.name, x.gid, x.members.join(","));
            }
        }
        Err(e) => {
            step("accounts-groups", false, e);
        }
    }
    match account_info(&essp, key, &[], Some(pw), "essu", t()).await {
        Ok(i) => {
            step("accounts-info", i.name == "essu" && !i.home.is_empty(), format!("uid={} home={}", i.uid, i.home));
            println!("C info locked={} keys-signs={}", i.locked, i.verdict.signs.iter().filter(|s| s.contains("키") || s.contains("sudo") || s.contains("예약")).cloned().collect::<Vec<_>>().join(","));
        }
        Err(e) => {
            step("accounts-info", false, e);
        }
    }
    match account_history(&essp, key, &[], Some(pw), "essu", t()).await {
        Ok(h) => {
            step("accounts-history", !h.is_empty(), h.iter().map(|x| x.id.clone()).collect::<Vec<_>>().join(","));
        }
        Err(e) => {
            step("accounts-history", false, e);
        }
    }
    // essp has had a terminal by now (only those are written to lastlog): the screen says the same with and without
    // the condition (newer systems keep no lastlog at all)
    match account_info(&essu, key, &[], None, "essp", t()).await {
        Ok(i) => {
            let said = |p: &str| i.verdict.signs.iter().any(|s| s.starts_with(p));
            let last = if said("마지막 로그인 ") { "known" } else if said("한 번도 로그인한 적이") { "never" } else { "unknown" };
            step("accounts-info-last-login", true, last);
            println!("C info-essp last-login={last}");
        }
        Err(e) => {
            step("accounts-info-last-login", false, e);
        }
    }
    let users: Vec<String> = ["essu", "essp", "essn", "root"].iter().map(|s| s.to_string()).collect();
    match account_login_rules(&essp, key, &[], &users, Some(pw), t()).await {
        Ok(Some(r)) => {
            step("accounts-login-rules", r.len() == 4 && r.iter().all(|x| !x.values.is_empty()), format!("users={}", r.len()));
            println!("C login-rules {}", stable(&r));
        }
        other => {
            step("accounts-login-rules", false, format!("{:?}", other.map(|_| "not readable")));
        }
    }
    match sudo_status(&essp, key, &[], Some(pw), t()).await {
        Ok(s) => {
            step("accounts-sudo-rules", matches!(s.admin, Admin::Sudo | Admin::Root) && s.valid, format!("admin={:?} valid={} {} {}", s.admin, s.valid, s.message, s.problem));
        }
        Err(e) => {
            step("accounts-sudo-rules", false, e);
        }
    }

    // ---- firewall and SSH, read
    match firewall_status(&essp, key, &[], Some(pw), t()).await {
        Ok(f) => {
            step("fw-read", f.admin == Admin::Sudo, format!("admin={:?} tools={:?} backend={:?} active={}", f.admin, f.tools, f.backend, f.active));
            println!("C fw tools={:?} backend={:?} active={} default={:?} rules={}", f.tools, f.backend, f.active, f.default_in, f.rules.len());
        }
        Err(e) => {
            step("fw-read", false, e);
        }
    }
    match sshd_status(&essp, key, &[], Some(pw), t()).await {
        Ok(s) => {
            step("ssh-read", s.effective.is_some() && s.version.is_some(), format!("admin={:?} version={:?} effective={}", s.admin, s.version, s.effective.as_ref().map_or(0, |e| e.len())));
            for (k, v) in s.effective.iter().flatten() {
                println!("C sshd {k}={v}");
            }
        }
        Err(e) => {
            step("ssh-read", false, e);
        }
    }

    // ---- who is administrator, and the report
    for (name, s, sudo, want) in [
        ("essu-nopasswd", &essu, None, Admin::Sudo),
        ("essp-right", &essp, Some(pw), Admin::Sudo),
        ("essp-wrong", &essp, Some("Wrong-pass-zz"), Admin::WrongPassword),
        ("essp-none", &essp, None, Admin::NeedPassword),
        ("essn", &essn, Some(pw), Admin::NoSudo),
        ("root", &root, None, Admin::Root),
    ] {
        match admin_probe(s, key, &[], sudo, t()).await {
            Ok(a) => {
                step(&format!("admin-{name}"), a == want, format!("{a:?}, wanted {want:?}"));
            }
            Err(e) => {
                step(&format!("admin-{name}"), false, e);
            }
        }
        reset_faillock();
    }
    report_of("essp", &essp, key, Some(pw), true).await;
    report_of("essu", &essu, key, None, true).await;
    report_of("root", &root, key, None, true).await;
    if let Some(r) = report_of("essn", &essn, key, Some(pw), false).await {
        step("report-essn-note", r.notes.iter().any(|n| n.contains("쓸 수 없")), r.notes.join(" | "));
    }
    reset_faillock();
    if let Some(r) = report_of("essp-wrong", &essp, key, Some("Wrong-pass-zz"), false).await {
        step("report-wrong-password-note", r.notes.iter().any(|n| n.contains("비밀번호")) && !r.privileged, r.notes.join(" | "));
    }
    reset_faillock();
}

fn applied(name: &str, r: ess_core::Result<ChangeReport>) -> bool {
    match r {
        Ok(c) => step(name, c.outcome == ChangeOutcome::Applied, format!("{:?} {}", c.outcome, c.detail)),
        Err(e) => step(name, false, e),
    }
}

async fn ssh_settings(essp: &Server, key: &KeyEntry, pw: &str, sudo: Option<&str>, name: &str, fp: &str) {
    applied("ssh-login-method-key", sshd_login_method(essp, key, &[], sudo, name, Some(LoginMethod::Key), t()).await);
    applied("ssh-login-method-undo", sshd_login_method(essp, key, &[], sudo, name, None, t()).await);
    applied("ssh-set", sshd_set(essp, key, &[], sudo, &[("MaxAuthTries".to_string(), "5".to_string())], t()).await);
    match sshd_status(essp, key, &[], sudo, t()).await {
        Ok(s) => step("ssh-set-took", s.effective.iter().flatten().any(|(k, v)| k == "maxauthtries" && v == "5"), "maxauthtries"),
        Err(e) => step("ssh-set-took", false, e),
    };
    applied("ssh-password-off", sshd_change(essp, key, &[], sudo, SshdChange::PasswordLoginOff, t()).await);
    let pwkey = new_password_entry("pw", pw, 1_700_000_000).expect("password entry");
    step("ssh-password-off-took", check_login(&server_for("essp", &pwkey, fp), &pwkey, &[], t()).await.is_err(), "password login refused");
    reset_faillock();
    applied("ssh-password-on", sshd_change(essp, key, &[], sudo, SshdChange::PasswordLoginOn, t()).await);
    let r = check_login(&server_for("essp", &pwkey, fp), &pwkey, &[], t()).await;
    step("ssh-password-on-took", r.is_ok(), r.err().unwrap_or_default());
    applied("ssh-revert", sshd_change(essp, key, &[], sudo, SshdChange::Revert, t()).await);
}

async fn change_mode(key: &KeyEntry, pw: &str, fp: &str) {
    let essp = server_for("essp", key, fp);
    let name = "essvar1";
    let target = server_for(name, key, fp);
    let sudo = Some(pw);
    local("userdel -r essvar1 >/dev/null 2>&1; groupdel essvargrp >/dev/null 2>&1; true");

    // ---- accounts
    applied("accounts-create", account_create(&essp, key, &[], name, sudo, t()).await);
    let hook = env("ESS_VAR_HOOK");
    if !hook.is_empty() {
        step("accounts-new-account-condition", local(&format!("{hook} {name}")), "applied");
    }
    let newkey = generate_key("var", 1_700_000_000).expect("key");
    applied("accounts-key", account_key_set(&essp, key, &[], name, &newkey, None, sudo, t()).await);
    let as_new = server_for(name, &newkey, fp);
    // an sshd without PAM (Alpine) takes an account without a password for a locked one; the app says that the login
    // test did not pass, and the key works once a password is set (checked below)
    let key_first = check_login(&as_new, &newkey, &[], t()).await;
    match &key_first {
        Ok(()) => step("accounts-key-login", true, ""),
        Err(e) if local("grep -q '^essvar1:!' /etc/shadow") => {
            println!("V REFUSED accounts-key-login :: {} (new account without a password; the app says so)", one_line(&e.to_string()));
            true
        }
        Err(e) => step("accounts-key-login", false, e),
    };

    let pw2 = "Kp9#vzQ2-mTx7wLr";
    let pw3 = "Wd4!hsN8-bYq3cFe";
    applied("accounts-password-set", change_account_password(&essp, key, &[], name, pw2, sudo, t()).await);
    match check_account_login(&essp, key, &[], name, pw2, t()).await {
        Ok(ok) => step("accounts-password-works", ok, ok),
        Err(e) => step("accounts-password-works", false, e),
    };
    if key_first.is_err() {
        let r = check_login(&as_new, &newkey, &[], t()).await;
        step("accounts-key-login-with-password-set", r.is_ok(), r.err().unwrap_or_default());
    }
    match verify_account_passwords(&essp, key, &[], &[(name.to_string(), pw2.to_string())], sudo, t()).await {
        Ok(Some(c)) => step("accounts-password-verify", c.len() == 1 && c[0].state == "ok", c.iter().map(|x| x.state.clone()).collect::<Vec<_>>().join(",")),
        other => step("accounts-password-verify", false, format!("{:?}", other.map(|_| "could not check"))),
    };
    // the account changes its own password (what the app does for a server it logs in to with a password)
    // (an account that may use sudo, as the one the app logs in with can)
    local("echo 'essvar1 ALL=(ALL) ALL' > /etc/sudoers.d/90-essvar1 && chmod 440 /etc/sudoers.d/90-essvar1");
    let old = new_password_entry("old", pw2, 1_700_000_000).expect("password entry");
    let own = server_for(name, &old, fp);
    applied("accounts-own-password", change_login_password(&own, &old, &[], pw3, Some(pw2), t()).await);
    local("rm -f /etc/sudoers.d/90-essvar1");
    match check_account_login(&essp, key, &[], name, pw3, t()).await {
        Ok(ok) => step("accounts-own-password-works", ok, ok),
        Err(e) => step("accounts-own-password-works", false, e),
    };

    for (label, a) in [
        ("accounts-group-create", GroupAction::Create { group: "essvargrp".into() }),
        ("accounts-group-add", GroupAction::AddMember { group: "essvargrp".into(), user: name.into() }),
        ("accounts-group-remove", GroupAction::RemoveMember { group: "essvargrp".into(), user: name.into() }),
        ("accounts-group-delete", GroupAction::Delete { group: "essvargrp".into() }),
    ] {
        match group_act(&essp, key, &[], sudo, &a, t()).await {
            Ok(r) => step(label, r.ok, r.output),
            Err(e) => step(label, false, e),
        };
    }

    let rule = SudoRule { id: "essvar".into(), who: name.into(), run_as: "ALL".into(), nopasswd: false, noexec: false, commands: vec!["/usr/bin/id".into()], note: "variant".into() };
    match sudo_rule_save(&essp, key, &[], sudo, &rule, t()).await {
        Ok(r) => step("accounts-sudo-rule-save", r.outcome == ChangeOutcome::Applied && r.effective.contains("/usr/bin/id"), format!("{:?} {} {}", r.outcome, r.detail, r.effective)),
        Err(e) => step("accounts-sudo-rule-save", false, e),
    };
    match sudo_rule_delete(&essp, key, &[], sudo, "essvar", t()).await {
        Ok(r) => step("accounts-sudo-rule-delete", r.outcome == ChangeOutcome::Applied, format!("{:?} {}", r.outcome, r.detail)),
        Err(e) => step("accounts-sudo-rule-delete", false, e),
    };

    // ---- SSH settings (the account's login method is one of them)
    if std::path::Path::new("/etc/ssh/sshd_config").exists() {
        ssh_settings(&essp, key, pw, sudo, name, fp).await;
    } else {
        // openSUSE Leap 16 (/usr/etc/ssh): the app must say so and leave the server alone
        match sshd_set(&essp, key, &[], sudo, &[("MaxAuthTries".to_string(), "5".to_string())], t()).await {
            Ok(c) if c.outcome == ChangeOutcome::NotApplied => {
                println!("V REFUSED ssh-settings :: {}", one_line(&c.detail));
                step("ssh-unchanged", !local("ls /etc/ssh/sshd_config.d/00-ess.conf >/dev/null 2>&1"), "nothing written");
            }
            other => {
                step("ssh-settings", false, format!("{:?}", other.map(|c| c.detail)));
            }
        }
    }
    // ---- lock, unlock, delete
    let _ = &target;
    for (label, action, login) in [
        ("accounts-lock", AccountAction::Lock, Some(false)),
        ("accounts-unlock", AccountAction::Unlock, Some(true)),
        ("accounts-delete", AccountAction::Delete { home: HomeAction::Archive }, None),
    ] {
        // an account in use is not deleted, and systemd keeps the user's own manager for 10 s after the last login
        tokio::time::sleep(Duration::from_secs(if label == "accounts-delete" { 25 } else { 5 })).await;
        match account_act(&essp, key, &[], sudo, name, action, t()).await {
            Ok(r) => step(label, r.ok, format!("{} {}", r.message, r.notes.join(" | "))),
            Err(e) => step(label, false, e),
        };
        if let Some(want) = login {
            match check_account_login(&essp, key, &[], name, pw3, t()).await {
                Ok(ok) => step(&format!("{label}-took"), ok == want, format!("password login={ok}")),
                Err(e) => step(&format!("{label}-took"), false, e),
            };
        }
    }
    step("accounts-delete-took", !local("id essvar1 >/dev/null 2>&1"), "account gone");
    reset_faillock();
}

/// The firewall that `scripts/distro/variant.sh` has just made the one in use: add an allow and a deny rule, see them,
/// take them away. The backend is the one the app picks, as its page would.
async fn fw_mode(key: &KeyEntry, pw: &str, fp: &str) {
    let essp = server_for("essp", key, fp);
    let sudo = Some(pw);
    let which = env("ESS_VAR_FW");
    let n = |s: &str| format!("fw-{which}-{s}");
    let status = match firewall_status(&essp, key, &[], sudo, t()).await {
        Ok(s) => s,
        Err(e) => {
            step(&n("read"), false, e);
            return;
        }
    };
    let Some(backend) = status.backend else {
        skip(&n("read"), format!("no firewall the app manages: tools={:?} note={:?}", status.tools, status.note));
        return;
    };
    step(&n("read"), status.admin == Admin::Sudo, format!("backend={backend:?} active={} manager={:?} tools={:?} note={:?}", status.active, status.manager, status.tools, status.note));
    let toggles = matches!(backend, FwBackend::Ufw | FwBackend::Firewalld);
    // what reads the saved rules again follows the tool the app picked, which need not be the one the run is named after
    // (asked over SSH: under SELinux on RHEL 7 and 8 firewalld's answer never gets back to cloud-init)
    let reload_cmd = match (env("ESS_VAR_RELOAD").trim().is_empty(), backend) {
        (false, FwBackend::Ufw) => over_ssh("ufw reload"),
        (false, FwBackend::Firewalld) => over_ssh("firewall-cmd --reload"),
        _ => String::new(),
    };
    // can the server read its firewall again before anything was changed? (firewalld on Debian 10 sometimes can not)
    // only one that is running: there is nothing to read again in a firewall that is off
    let own = if toggles && status.active && !reload_cmd.is_empty() { reload_firewall(&reload_cmd) } else { (true, String::new()) };
    if !own.0 && backend == FwBackend::Firewalld {
        // a reload that failed leaves this firewalld unusable: put it back as it was before going on
        // (a restart alone keeps the half-written rules it trips over)
        let _ = Command::new("sh").args(["-c", "systemctl stop firewalld; nsenter -t 1 -n sh -c 'iptables -F; iptables -X; nft flush ruleset'; systemctl start firewalld; sleep 10"]).output();
    }
    // a refusal that leaves the server as it was is an answer, not a failure: it is printed with its reason
    let root = server_for("root", key, fp);
    let act = |label: String, action: FwAction| {
        let essp = essp.clone();
        let root = root.clone();
        async move {
            let began = std::time::Instant::now();
            let done = firewall_change(&essp, key, &[], sudo, backend, &action, t()).await;
            println!("V INFO took {label} {}s", began.elapsed().as_secs());
            if let Err(e) = check_login(&root, key, &[], t()).await {
                step(&format!("{label}-reachable"), false, format!("no new login after the change: {e}"));
            }
            match done {
                Ok(c) if c.outcome == ChangeOutcome::Applied => step(&label, true, c.detail),
                // taken back by the app: the server is as it was (checked below for the switch)
                Ok(c) if c.outcome != ChangeOutcome::Applied => {
                    println!("V REFUSED {label} :: {}", one_line(&format!("{:?} {}", c.outcome, c.detail)));
                    false
                }
                Ok(c) => step(&label, false, format!("{:?} {}", c.outcome, c.detail)),
                Err(e) => step(&label, false, e),
            }
        }
    };
    if toggles && !act(n("enable"), FwAction::Enable).await {
        match firewall_status(&essp, key, &[], sudo, t()).await {
            Ok(s) => step(&n("unchanged"), s.active == status.active && s.rules.len() == status.rules.len(), format!("active={}->{} rules={}->{} {}", status.active, s.active, status.rules.len(), s.rules.len(), s.rules.iter().take(12).map(|r| format!("[{} {} {}]", r.to, r.action, r.from)).collect::<Vec<_>>().join(""))),
            Err(e) => step(&n("unchanged"), false, e),
        };
        // one that was on already (the switch refused, not the firewall) still takes rules
        if !status.active {
            return;
        }
    }
    act(n("allow"), FwAction::Allow { port: "8080".into(), proto: "tcp".into(), from: None }).await;
    act(n("deny"), FwAction::Deny { port: "8081".into(), proto: "tcp".into(), from: Some("203.0.113.9".into()) }).await;
    match firewall_status(&essp, key, &[], sudo, t()).await {
        Ok(s) => {
            let ours: Vec<FwDeleteItem> = s.rules.iter().filter(|r| !r.v6 && (r.to.contains("8080") || r.to.contains("8081") || r.text.contains("8081") || r.id.contains("8081"))).map(|r| FwDeleteItem { id: r.id.clone(), expect: r.text.clone() }).collect();
            // nftables and iptables have no switch: "active" is about their default, which is left open here
            step(&n("listed"), (s.active || !toggles) && ours.len() >= 2, s.rules.iter().map(|r| format!("[{} {} {}]", r.to, r.action, r.from)).collect::<Vec<_>>().join(""));
            // one at a time: a delete renumbers what is left
            for _ in 0..6 {
                let Ok(now) = firewall_status(&essp, key, &[], sudo, t()).await else { break };
                let next = now.rules.iter().find(|r| r.to.contains("8080") || r.to.contains("8081") || r.text.contains("8081") || r.id.contains("8081"));
                let Some(r) = next else { break };
                if !act(n("delete"), FwAction::Delete { items: vec![FwDeleteItem { id: r.id.clone(), expect: r.text.clone() }] }).await {
                    break;
                }
            }
        }
        Err(e) => {
            step(&n("listed"), false, e);
        }
    }
    match firewall_status(&essp, key, &[], sudo, t()).await {
        Ok(s) => step(&n("gone"), !s.rules.iter().any(|r| r.to.contains("8080") || r.to.contains("8081") || r.text.contains("8081")), format!("rules={}", s.rules.len())),
        Err(e) => step(&n("gone"), false, e),
    };
    // what was saved, read again (as after a reboot): the way in must still be there
    if toggles && !reload_cmd.is_empty() {
        let (ran, said) = reload_firewall(&reload_cmd);
        let r = check_login(&root, key, &[], t()).await;
        if !ran && !own.0 && r.is_ok() {
            println!("V REFUSED {} :: the server can not reload it even before any change: {}", n("reload-broken"), own.1);
        } else {
            step(&n("reachable-after-reload"), ran && r.is_ok(), format!("reload={ran} {} {}", r.err().unwrap_or_default(), if ran { "" } else { &said }));
        }
    }
    if toggles {
        act(n("disable"), FwAction::Disable).await;
    }
}

fn ascii_tail(s: &str) -> String {
    one_line(&s.chars().rev().take(240).collect::<String>().chars().rev().collect::<String>())
}

/// Batch jobs and the file screen, the way the app runs them.
async fn files_mode(key: &KeyEntry, pw: &str, fp: &str) {
    let essp = server_for("essp", key, fp);
    let local_dir = std::env::current_dir().expect("cwd").join("local");
    let _ = std::fs::remove_dir_all(&local_dir);
    std::fs::create_dir_all(&local_dir).expect("local dir");
    local("rm -rf /opt/essdest; mkdir -p /opt/essdest; rm -rf \"$(getent passwd essp 2>/dev/null | cut -d: -f6 || echo /home/essp)/essdir\"; true");

    // ---- batch jobs
    let script = |body: &str| Some(("job.sh".to_string(), body.as_bytes().to_vec()));
    let spec = BatchSpec { script: script("echo ess-$((40+2)); id -u\n"), timeout_secs: 60, ..Default::default() };
    match batch_run(&essp, key, &[], None, &spec, "e551", None, t()).await {
        Ok(o) => step("batch-command", o.code == Some(0) && o.output.contains("ess-42"), format!("code={:?} problem={:?} out={}", o.code, o.problem, ascii_tail(&o.output))),
        Err(e) => step("batch-command", false, e),
    };
    let spec = BatchSpec { script: script("echo ess-uid-$(id -u)\n"), admin: true, timeout_secs: 60, ..Default::default() };
    match batch_run(&essp, key, &[], Some(pw), &spec, "e552", None, t()).await {
        Ok(o) => step("batch-admin", o.output.contains("ess-uid-0"), format!("code={:?} problem={:?} out={}", o.code, o.problem, ascii_tail(&o.output))),
        Err(e) => step("batch-admin", false, e),
    };
    let spec = BatchSpec {
        script: script("#!/bin/sh\nsh ./helper.sh > result.txt\necho done\n"),
        helpers: vec![("helper.sh".to_string(), Source::Bytes(b"echo helper-ok\n".to_vec()))],
        collect_dir: true,
        timeout_secs: 60,
        ..Default::default()
    };
    let got = local_dir.join("collect");
    std::fs::create_dir_all(&got).expect("dir");
    match batch_run(&essp, key, &[], None, &spec, "e553", Some(&got), t()).await {
        Ok(o) => {
            let saved = o.fetched.iter().any(|f| f.name.ends_with("result.txt") && f.saved);
            step("batch-script-collect", o.code == Some(0) && saved, format!("code={:?} problem={:?} fetched={} out={}", o.code, o.problem, o.fetched.len(), ascii_tail(&o.output)))
        }
        Err(e) => step("batch-script-collect", false, e),
    };
    // a file of this computer goes another way than a small one held in memory
    let big = local_dir.join("big.bin");
    std::fs::write(&big, vec![7u8; 300_000]).expect("big");
    let sum = String::from_utf8_lossy(&Command::new("sha256sum").arg(&big).output().expect("sha256sum").stdout).split_whitespace().next().unwrap_or("").to_string();
    for (label, run, mode) in [("batch-send", "e554", None), ("batch-send-backup", "e555", Some(IfExists::Backup)), ("batch-send-overwrite", "e556", Some(IfExists::Overwrite))] {
        let spec = BatchSpec {
            send: Some(BatchSend {
                dest: "/opt/essdest".into(),
                if_exists: mode,
                mode: Some("644".into()),
                owner: None,
                files: vec![("a.txt".to_string(), Source::Bytes(b"sent-a\n".to_vec())), ("big.bin".to_string(), Source::Local { path: big.clone(), size: 300_000, sha256: sum.clone() })],
            }),
            admin: true,
            timeout_secs: 60,
            ..Default::default()
        };
        match batch_run(&essp, key, &[], Some(pw), &spec, run, None, t()).await {
            Ok(o) => step(label, o.problem.is_none() && o.put.len() == 2 && o.put.iter().all(|p| p.state == "ok"), format!("problem={:?} put={} out={}", o.problem, o.put.iter().map(|p| p.state.clone()).collect::<Vec<_>>().join(","), ascii_tail(&o.output))),
            Err(e) => step(label, false, e),
        };
    }
    let spec = BatchSpec { collect_paths: vec!["/opt/essdest/*.txt".into()], timeout_secs: 60, ..Default::default() };
    let got = local_dir.join("fetch");
    std::fs::create_dir_all(&got).expect("dir");
    match batch_run(&essp, key, &[], None, &spec, "e557", Some(&got), t()).await {
        Ok(o) => step("batch-fetch", o.fetched.iter().any(|f| f.saved), format!("problem={:?} fetched={} skipped={}", o.problem, o.fetched.len(), o.skipped.iter().map(|x| format!("{}:{}", x.name, x.why)).collect::<Vec<_>>().join(","))),
        Err(e) => step("batch-fetch", false, e),
    };

    // ---- the file screen
    let browser = match Browser::open(&essp, key, &[], t()).await {
        Ok(b) => b,
        Err(e) => {
            step("files-open", false, e);
            return;
        }
    };
    let home = browser.home().to_string();
    let dir = format!("{}/essdir", home.trim_end_matches('/'));
    step("files-open", !home.is_empty(), &home);
    let listed = browser.list(&home).await;
    step("files-list", listed.is_ok(), listed.err().map(|e| e.to_string()).unwrap_or_default());
    let made = browser.mkdir(&home, "essdir").await;
    step("files-mkdir", made.is_ok(), made.err().map(|e| e.to_string()).unwrap_or_default());
    let src = local_dir.join("up.txt");
    std::fs::write(&src, "ess-first\n").expect("up.txt");
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let plan = plan_local(std::slice::from_ref(&src)).expect("plan");
    match upload(&essp, key, &[], &UploadRequest { plan: &plan, dest: &dir, policy: Overwrite::Replace, timeouts: t() }, &cancel, &mut |_| {}).await {
        Ok(r) => step("files-upload", r.uploaded == 1 && r.failed.is_empty(), format!("uploaded={} failed={}", r.uploaded, r.failed.iter().map(|f| f.error.clone()).collect::<Vec<_>>().join(";"))),
        Err(e) => step("files-upload", false, e),
    };
    let down = local_dir.join("down");
    std::fs::create_dir_all(&down).expect("dir");
    let names = vec!["up.txt".to_string()];
    match download(&essp, key, &[], &DownloadRequest { dir: &dir, names: &names, local_dir: &down, policy: Overwrite::Replace, timeouts: t() }, &cancel, &mut |_| {}).await {
        Ok(r) => step("files-download", r.downloaded == 1 && std::fs::read_to_string(down.join("up.txt")).unwrap_or_default() == "ess-first\n", format!("downloaded={} failed={}", r.downloaded, r.failed.iter().map(|f| f.error.clone()).collect::<Vec<_>>().join(";"))),
        Err(e) => step("files-download", false, e),
    };
    match browser.read_text(&dir, "up.txt").await {
        Ok(f) => {
            step("files-read", f.content == "ess-first\n" && !f.readonly, format!("size={} readonly={}", f.size, f.readonly));
            let req = SaveRequest { dir: &dir, name: "up.txt", content: "ess-second\n", seen: Seen { size: f.size, mtime: f.mtime }, crlf: false, force: false, backup: true };
            match browser.write_text(&req).await {
                Ok(o) => step("files-write", o.saved && browser.read_text(&dir, "up.txt").await.is_ok_and(|x| x.content == "ess-second\n"), format!("saved={} conflict={} backup={:?}", o.saved, o.conflict, o.backup)),
                Err(e) => step("files-write", false, e),
            };
        }
        Err(e) => {
            step("files-read", false, e);
        }
    }
    for (label, q, kind) in [("files-search-name", "up.txt", SearchKind::Name), ("files-search-content", "ess-second", SearchKind::Content)] {
        match browser.search(&home, q, kind).await {
            Ok(r) => step(label, r.hits.iter().any(|h| h.path.contains("essdir")), format!("hits={} timed_out={}", r.hits.len(), r.timed_out)),
            Err(e) => step(label, false, e),
        };
    }
    let r = browser.rename(&dir, "up.txt", "renamed.txt").await;
    step("files-rename", r.is_ok(), r.err().map(|e| e.to_string()).unwrap_or_default());
    let r = browser.remove(&home, "essdir").await;
    step("files-remove", r.is_ok() && !local(&format!("test -e '{dir}'")), r.err().map(|e| e.to_string()).unwrap_or_default());
    browser.close().await;
}

/// The files a change may write, and what the packet filter holds: the same text before and after means that nothing
/// was touched.
fn snapshot() -> String {
    // A full disk does not stay full (journald drops old logs to make room): take what came free before each change.
    if std::path::Path::new("/ess-fill").exists() {
        let _ = Command::new("sh")
            // ext4 frees what it set aside for bookkeeping once the data is written back: sync, and fill again.
            .args(["-c", "n=$$.$(date +%s); for i in 1 2 3; do timeout 5 dd if=/dev/zero of=/ess-fill.t$n.$i bs=64k 2>/dev/null; timeout 5 dd if=/dev/zero of=/ess-fill.u$n.$i bs=1k 2>/dev/null; timeout 10 sync; done; true"])
            .status();
    }
    let out = Command::new("sh")
        .args(["-c", "for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d/* /etc/ufw/*.rules /etc/ufw/ufw.conf /etc/default/ufw /etc/firewalld/firewalld.conf /etc/firewalld/zones/* /etc/nftables.conf /etc/sysconfig/nftables.conf /etc/sysconfig/iptables /etc/iptables/* /root/essfile /home/ess*/.ssh/authorized_keys /home/ess*/essfile; do [ -f \"$f\" ] && sha256sum \"$f\"; done; nsenter -t 1 -n iptables -S 2>/dev/null; nsenter -t 1 -n nft list ruleset 2>/dev/null | grep -v ' handle ' | sed 's/counter packets [0-9]* bytes [0-9]*//'"])
        .output()
        .expect("snapshot");
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn differs(before: &str, after: &str) -> String {
    let a: std::collections::BTreeSet<&str> = before.lines().collect();
    let b: std::collections::BTreeSet<&str> = after.lines().collect();
    a.symmetric_difference(&b).take(6).map(|l| format!("{}{}", if a.contains(l) { "-" } else { "+" }, l.trim().chars().take(70).collect::<String>())).collect::<Vec<_>>().join(" ; ")
}

/// One change on a server that cannot take it. Done, or refused with nothing touched: both are fine. A refusal that
/// left something else behind is the failure looked for.
fn judged(name: &str, before: &str, done: std::result::Result<String, String>) {
    let after = snapshot();
    match done {
        Ok(d) => println!("V OK {name} :: applied {}", one_line(&d)),
        Err(e) if after == before => println!("V REFUSED {name} :: {}", one_line(&e)),
        Err(e) => {
            step(&format!("{name}-damaged"), false, format!("changed {} though refused: {e}", differs(before, &after)));
        }
    }
}

fn change_result(r: ess_core::Result<ChangeReport>) -> std::result::Result<String, String> {
    match r {
        Ok(c) if c.outcome == ChangeOutcome::Applied => Ok(c.detail),
        Ok(c) => Err(format!("{:?} {}", c.outcome, c.detail)),
        Err(e) => Err(e.to_string()),
    }
}

/// Changes on a server whose files cannot be written. `ESS_VAR_FW` empty: accounts, SSH settings, sudo rules and files
/// (the account `essvar1` was made beforehand). Otherwise: that firewall.
async fn stuck_mode(key: &KeyEntry, pw: &str, fp: &str) {
    let essp = server_for("essp", key, fp);
    let root = server_for("root", key, fp);
    let sudo = Some(pw);
    let which = env("ESS_VAR_FW");
    if which.is_empty() {
        let name = "essvar1";
        let newkey = generate_key("var", 1_700_000_000).expect("key");
        let pw2 = "Kp9#vzQ2-mTx7wLr";
        let b = snapshot();
        judged("stuck-account-create", &b, change_result(account_create(&essp, key, &[], "essvar2", sudo, t()).await));
        let b = snapshot();
        judged("stuck-account-key", &b, change_result(account_key_set(&essp, key, &[], name, &newkey, None, sudo, t()).await));
        let b = snapshot();
        judged("stuck-account-password", &b, change_result(change_account_password(&essp, key, &[], name, pw2, sudo, t()).await));
        for (label, a) in [("stuck-group-create", GroupAction::Create { group: "essvargrp".into() }), ("stuck-group-add", GroupAction::AddMember { group: "users".into(), user: name.into() })] {
            let b = snapshot();
            judged(label, &b, match group_act(&essp, key, &[], sudo, &a, t()).await {
                Ok(r) if r.ok => Ok(r.output),
                Ok(r) => Err(r.output),
                Err(e) => Err(e.to_string()),
            });
        }
        let rule = SudoRule { id: "essvar".into(), who: name.into(), run_as: "ALL".into(), nopasswd: false, noexec: false, commands: vec!["/usr/bin/id".into()], note: "variant".into() };
        let b = snapshot();
        judged("stuck-sudo-rule", &b, match sudo_rule_save(&essp, key, &[], sudo, &rule, t()).await {
            Ok(r) if r.outcome == ChangeOutcome::Applied => Ok(r.effective),
            Ok(r) => Err(format!("{:?} {}", r.outcome, r.detail)),
            Err(e) => Err(e.to_string()),
        });
        let b = snapshot();
        judged("stuck-ssh-login-method", &b, change_result(sshd_login_method(&essp, key, &[], sudo, name, Some(LoginMethod::Key), t()).await));
        let b = snapshot();
        judged("stuck-ssh-set", &b, change_result(sshd_set(&essp, key, &[], sudo, &[("MaxAuthTries".to_string(), "4".to_string())], t()).await));
        let b = snapshot();
        judged("stuck-ssh-password-off", &b, change_result(sshd_change(&essp, key, &[], sudo, SshdChange::PasswordLoginOff, t()).await));
        for (label, action) in [("stuck-account-lock", AccountAction::Lock), ("stuck-account-delete", AccountAction::Delete { home: HomeAction::Keep })] {
            let b = snapshot();
            judged(label, &b, match account_act(&essp, key, &[], sudo, name, action, t()).await {
                Ok(r) if r.ok => Ok(r.message),
                Ok(r) => Err(format!("{} {}", r.message, r.notes.join(" | "))),
                Err(e) => Err(e.to_string()),
            });
        }
        // a command still runs, or says why not: never a half answer taken for a whole one
        let spec = BatchSpec { script: Some(("job.sh".to_string(), b"echo ess-$((40+2))\n".to_vec())), timeout_secs: 60, ..Default::default() };
        let b = snapshot();
        judged("stuck-batch-command", &b, match batch_run(&essp, key, &[], None, &spec, "e559", None, t()).await {
            Ok(o) if o.code == Some(0) && o.output.contains("ess-42") => Ok("ran".into()),
            Ok(o) if o.problem.is_some() => Err(o.problem.unwrap_or_default()),
            Ok(o) => Err(format!("code={:?} out={}", o.code, ascii_tail(&o.output))),
            Err(e) => Err(e.to_string()),
        });
        // the editor, an upload and a batch send over a file that exists (root's /root/essfile): refused, it stays whole
        let kept = || std::fs::read_to_string("/root/essfile").unwrap_or_default();
        let original = kept();
        match Browser::open(&root, key, &[], t()).await {
            Ok(browser) => {
                let l = browser.list("/root").await;
                step("stuck-file-list", l.is_ok(), l.err().map(|e| e.to_string()).unwrap_or_default());
                let b = snapshot();
                judged("stuck-file-save", &b, match browser.read_text("/root", "essfile").await {
                    Ok(f) => {
                        let text = "x".repeat(200_000);
                        let req = SaveRequest { dir: "/root", name: "essfile", content: &text, seen: Seen { size: f.size, mtime: f.mtime }, crlf: false, force: true, backup: false };
                        match browser.write_text(&req).await {
                            Ok(o) if o.saved && kept() == text => Ok("saved".into()),
                            Ok(o) => Err(format!("saved={} conflict={}", o.saved, o.conflict)),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    Err(e) => Err(e.to_string()),
                });
                browser.close().await;
            }
            Err(e) => println!("V REFUSED stuck-file-save :: {}", one_line(&e.to_string())),
        }
        let _ = std::fs::create_dir_all("local");
        std::fs::write("local/essfile", "y".repeat(200_000)).expect("local file");
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let plan = plan_local(&[std::path::PathBuf::from("local/essfile")]).expect("plan");
        let b = snapshot();
        let free = Command::new("sh").args(["-c", "df -Pk /root | tail -n 1"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        println!("V INFO free-before-upload :: {free}");
        judged("stuck-file-upload", &b, match upload(&root, key, &[], &UploadRequest { plan: &plan, dest: "/root", policy: Overwrite::Replace, timeouts: t() }, &cancel, &mut |_| {}).await {
            Ok(r) if r.uploaded == 1 && kept() == "y".repeat(200_000) => Ok("uploaded".into()),
            Ok(r) => Err(format!("uploaded={} {}", r.uploaded, r.failed.iter().map(|f| f.error.clone()).collect::<Vec<_>>().join(";"))),
            Err(e) => Err(e.to_string()),
        });
        let spec = BatchSpec {
            send: Some(BatchSend { dest: "/root".into(), if_exists: Some(IfExists::Overwrite), mode: Some("644".into()), owner: None, files: vec![("essfile".to_string(), Source::Bytes(vec![b'z'; 200_000]))] }),
            admin: true,
            timeout_secs: 60,
            ..Default::default()
        };
        let b = snapshot();
        judged("stuck-batch-send", &b, match batch_run(&essp, key, &[], sudo, &spec, "e558", None, t()).await {
            Ok(o) if o.put.iter().all(|p| p.state == "ok") && !o.put.is_empty() => Ok("sent".into()),
            Ok(o) => Err(format!("problem={:?} put={}", o.problem, o.put.iter().map(|p| p.state.clone()).collect::<Vec<_>>().join(","))),
            Err(e) => Err(e.to_string()),
        });
        println!("V INFO essfile :: was {} bytes, now {} bytes", original.len(), kept().len());
    } else {
        let n = |s: &str| format!("stuck-fw-{which}-{s}");
        let status = match firewall_status(&essp, key, &[], sudo, t()).await {
            Ok(s) => s,
            Err(e) => {
                step(&n("read"), false, e);
                return;
            }
        };
        let Some(backend) = status.backend else {
            skip(&n("read"), format!("no firewall the app manages: tools={:?}", status.tools));
            return;
        };
        step(&n("read"), true, format!("backend={backend:?} active={}", status.active));
        let toggles = matches!(backend, FwBackend::Ufw | FwBackend::Firewalld);
        let mut actions = vec![("allow", FwAction::Allow { port: "8080".into(), proto: "tcp".into(), from: None })];
        if toggles {
            actions.insert(0, ("enable", FwAction::Enable));
            actions.push(("disable", FwAction::Disable));
        }
        for (label, action) in actions {
            let b = snapshot();
            judged(&n(label), &b, change_result(firewall_change(&essp, key, &[], sudo, backend, &action, t()).await));
            if let Err(e) = check_login(&root, key, &[], t()).await {
                step(&format!("{}-reachable", n(label)), false, e);
            }
        }
    }
    reset_faillock();
    for (who, s) in [("essp", &essp), ("root", &root)] {
        let r = check_login(s, key, &[], t()).await;
        step(&format!("stuck-still-login-{who}"), r.is_ok(), r.err().unwrap_or_default());
    }
}

/// Where the firewall page spends its time: the app's read, timed; and the script it sends, left for `variant.sh` to
/// trace line by line.
async fn speed_mode(key: &KeyEntry, pw: &str, fp: &str) {
    let essp = server_for("essp", key, fp);
    let which = env("ESS_VAR_FW");
    std::fs::write("status.sh", firewall_script_by_hand()).expect("status.sh");
    for i in 1..=2 {
        let began = std::time::Instant::now();
        let r = firewall_status(&essp, key, &[], Some(pw), t()).await;
        let took = began.elapsed().as_secs_f32();
        match r {
            Ok(s) => println!("V INFO took {which}-read{i} {took:.1}s backend={:?} active={} tools={:?}", s.backend, s.active, s.tools),
            Err(e) => println!("V INFO took {which}-read{i} {took:.1}s error: {}", one_line(&e.to_string())),
        }
    }
    let began = std::time::Instant::now();
    let r = security_report(&essp, key, &[], Some(pw), t()).await;
    println!("V INFO took {which}-report {:.1}s ok={}", began.elapsed().as_secs_f32(), r.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes accounts, sshd and the firewall of this machine; see scripts/distro/variant.sh"]
async fn features_under_a_condition() {
    let key = import_private_key("variant", &std::fs::read_to_string(env("ESS_VAR_KEY")).expect("ESS_VAR_KEY"), None, 1_700_000_000).expect("key");
    let pw = env("ESS_VAR_PW");
    let host = scan_host_key(&[], &host(), port(), Duration::from_secs(20)).await.expect("host key");
    match env("ESS_VAR_MODE").as_str() {
        "read" => read_mode(&key, &pw, &host.fingerprint).await,
        "change" => change_mode(&key, &pw, &host.fingerprint).await,
        "fw" => fw_mode(&key, &pw, &host.fingerprint).await,
        "files" => files_mode(&key, &pw, &host.fingerprint).await,
        "stuck" => stuck_mode(&key, &pw, &host.fingerprint).await,
        "speed" => speed_mode(&key, &pw, &host.fingerprint).await,
        other => panic!("ESS_VAR_MODE={other}"),
    }
    println!("V DONE fails={}", FAILS.load(Ordering::SeqCst));
}
