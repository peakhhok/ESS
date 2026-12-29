//! What a Korean-language server or a csh / fish login shell could upset: the app's connection, report, account and
//! status views, firewall and SSH changes, run against the real sshd of this machine the way the app does them.
//! `scripts/distro/variant.sh` runs it on throw-away virtual machines, once before the condition is applied and once
//! with it, and compares. It changes accounts, sshd and the firewall: never run it on a machine you care about.
//!
//! Environment: `ESS_VAR_MODE` (`read`, `change` or `fw`), `ESS_VAR_KEY` (OpenSSH private key of the accounts),
//! `ESS_VAR_PW` (their password), `ESS_VAR_HOOK` (program that applies the condition to a new account).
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
    println!("V {} {name} :: {}", if good { "OK" } else { "FAIL" }, one_line(&detail.to_string()));
    good
}

fn skip(name: &str, why: impl std::fmt::Display) {
    println!("V SKIP {name} :: {}", one_line(&why.to_string()));
}

fn server_for(user: &str, key: &KeyEntry, fingerprint: &str) -> Server {
    let mut data = VaultData::default();
    let key_id = key.id.clone();
    data.keys.push(key.clone());
    let sid = data
        .add_server(NewServer { name: "variant".into(), host: "127.0.0.1".into(), port: 22, user: user.into(), key_id, tags: vec![], authorized_options: None })
        .expect("server")
        .to_string();
    data.server_mut(&sid).expect("server").host_key_fingerprint = Some(fingerprint.to_string());
    data.servers[0].clone()
}

fn local(cmd: &str) -> bool {
    Command::new("sh").args(["-c", cmd]).status().is_ok_and(|s| s.success())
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
    match security_report(server, key, &[], sudo, t()).await {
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
    // a refusal that leaves the server as it was is an answer, not a failure: it is printed with its reason
    let act = |label: String, action: FwAction| {
        let essp = essp.clone();
        async move {
            let began = std::time::Instant::now();
            let done = firewall_change(&essp, key, &[], sudo, backend, &action, t()).await;
            println!("V INFO took {label} {}s", began.elapsed().as_secs());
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
    if toggles {
        act(n("disable"), FwAction::Disable).await;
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
    let host = scan_host_key(&[], "127.0.0.1", 22, Duration::from_secs(20)).await.expect("host key");
    match env("ESS_VAR_MODE").as_str() {
        "read" => read_mode(&key, &pw, &host.fingerprint).await,
        "change" => change_mode(&key, &pw, &host.fingerprint).await,
        "fw" => fw_mode(&key, &pw, &host.fingerprint).await,
        "speed" => speed_mode(&key, &pw, &host.fingerprint).await,
        other => panic!("ESS_VAR_MODE={other}"),
    }
    println!("V DONE fails={}", FAILS.load(Ordering::SeqCst));
}
