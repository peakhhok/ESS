use super::*;
use serde_json::json;

fn weak() -> Value {
    json!({
        "reg": { "EveryoneIncludesAnonymous": 1 },
        "pol": { "LockoutBadCount": "0", "PasswordComplexity": "0" },
        "rdp": { "idle": null },
        "os": { "role": 2 },
        "printers": 2,
        "audit": { "0CCE9235": 2, "0CCE9215": 1 },
        "services": { "Spooler": { "running": true }, "RemoteRegistry": { "running": true }, "TrkWks": { "running": false } }
    })
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

#[test]
fn every_offered_fix_builds_its_own_script_from_what_it_offers() {
    let facts = weak();
    let mut offered = Vec::new();
    for n in 1..=64 {
        let code = format!("W-{n:02}");
        for r in offer(&code, &facts) {
            assert_eq!(r.kind, "win");
            assert_eq!(r.args[0], code);
            let s = script(&r.args).unwrap_or_else(|e| panic!("{code}: {e}"));
            assert!(s.contains("Undo-One") && s.ends_with("-Compress\n"), "{code}");
            offered.push(n);
        }
    }
    // W-08 waits until a lockout exists; the rest of the list is there
    for n in [2, 4, 7, 9, 10, 18, 40, 44, 51, 52, 57] {
        assert!(offered.contains(&n), "W-{n:02} is missing from {offered:?}");
    }
    assert!(!offered.contains(&8));
    // what a person has to decide, or what could cut services off, is never offered
    for n in [1, 3, 6, 14, 16, 25, 37, 38, 64] {
        assert!(!offered.contains(&n), "W-{n:02} must not be offered");
    }
}

#[test]
fn a_printer_keeps_the_spooler_and_only_running_services_are_listed() {
    let r = &offer("W-18", &weak())[0];
    assert_eq!(r.args, args(&["W-18", "svc:RemoteRegistry"]));
}

#[test]
fn audit_offers_only_what_is_missing() {
    let r = &offer("W-40", &weak())[0];
    assert!(!r.args.contains(&"audit:0CCE9235".to_string()));
    assert!(r.args.contains(&"audit:0CCE9215".to_string()));
    assert!(!r.args.contains(&"audit:0CCE923B".to_string()), "only a domain controller");
    assert!(script(&r.args).unwrap().contains("Set-Audit '0CCE9215' 3"));
}

#[test]
fn a_tampered_request_is_refused() {
    for bad in [
        &["W-99"][..],
        &["W-64"],
        &["W-04", "LockoutBadCount=0"],
        &["W-04", "LockoutBadCount=6"],
        &["W-04", "LockoutBadCount=5'; calc"],
        &["W-04"],
        &["W-18"],
        &["W-18", "svc:WinRM"],
        &["W-18", "svc:x' ; calc"],
        &["W-40", "audit:0CCE0000"],
        &["W-08", "LockoutDuration=60", "ResetLockoutCount=90"],
        &["W-10", "Evil=1"],
    ] {
        assert!(script(&args(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn what_the_server_says_becomes_the_outcome() {
    let done = outcome("W-10", &json!({ "ok": true, "changes": [{ "name": "DontDisplayLastUserName", "before": null, "after": "1" }] }));
    assert_eq!(done.outcome, ChangeOutcome::Applied);
    assert!(done.detail.contains("DontDisplayLastUserName: (없음) → 1"), "{}", done.detail);
    let refused = outcome("W-09", &json!({ "ok": false, "error": "ESS-AGE:120", "touched": 0, "undone": true, "changes": [] }));
    assert_eq!(refused.outcome, ChangeOutcome::NotApplied);
    assert!(refused.detail.contains("120일"));
    let back = outcome("W-17", &json!({ "ok": false, "error": "ESS-SHARE:C$", "touched": 2, "undone": true, "changes": [] }));
    assert_eq!(back.outcome, ChangeOutcome::RolledBack);
    let half = outcome("W-17", &json!({ "ok": false, "error": "x", "touched": 2, "undone": false, "changes": [] }));
    assert_eq!(half.outcome, ChangeOutcome::AutoRestorePending);
}

#[test]
fn a_short_name_keeps_netbios() {
    let r = windows_fix("fileserver", "u", "p", &args(&["W-20"])).unwrap();
    assert_eq!(r.outcome, ChangeOutcome::NotApplied);
}

/// The real thing: every offered fix is applied to a throw-away Windows machine, and the report taken again must find
/// those items good. It changes many settings, so it runs only where `ESS_WINRM_TEST_FIX` says so (CI).
#[cfg(windows)]
#[test]
#[ignore = "changes the machine it runs on"]
fn a_windows_server_is_fixed() {
    if std::env::var("ESS_WINRM_TEST_FIX").as_deref() != Ok("1") {
        return;
    }
    let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let (addr, user, password) = (env("ESS_WINRM_TEST_ADDR"), env("ESS_WINRM_TEST_USER"), env("ESS_WINRM_TEST_PASSWORD"));
    ess_core::winrm::trust_host(&addr).unwrap();
    every_fix_is_undone_when_it_fails(&addr, &user, &password);
    let before = crate::windows_security_report(&addr, &user, &password).unwrap();
    let offered: Vec<(String, Remedy)> = before.sections.iter().flat_map(|s| &s.checks).flat_map(|c| c.remedies.iter().map(|r| (c.title.split(' ').next().unwrap().to_string(), r.clone()))).collect();
    let mut failed = Vec::new();
    for (code, r) in &offered {
        let done = windows_fix(&addr, &user, &password, &r.args).unwrap();
        println!("{code} {:?}\n{}\n", done.outcome, done.detail);
        // a service another fix has already turned off leaves nothing to do
        if !matches!(done.outcome, ChangeOutcome::Applied) && !done.detail.starts_with("바꿀 것이 없었습니다") {
            failed.push(format!("{code}: {}", done.detail));
        }
    }
    let after = crate::windows_security_report(&addr, &user, &password).unwrap();
    println!("score {} → {}", before.score, after.score);
    for (code, _) in &offered {
        let c = after.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.starts_with(code.as_str())).unwrap();
        if c.grade != crate::Grade::Good {
            failed.push(format!("{code} is still {:?}: {}", c.grade, c.detail));
        }
    }
    assert!(!offered.is_empty());
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Run every fix with a failure put at its end: the server must say it undid everything, and reading it again must show
/// what was there before. (W-52 is left out: it removes a stored password, which by design cannot be put back.)
#[cfg(windows)]
fn every_fix_is_undone_when_it_fails(addr: &str, user: &str, password: &str) {
    // the settings a fix may touch, as the report reads them
    let state = || {
        let f = ess_core::winrm::run(addr, user, password, ess_core::winrm::Query::Audit).unwrap();
        // Remote Registry stops by itself when nobody uses it, so whether it runs is checked right after its own undo
        // (below) rather than in this comparison at the end.
        let running = |name: &str| if name == "RemoteRegistry" { serde_json::Value::Null } else { f["services"][name]["running"].clone() };
        let services: Vec<String> = SERVICES.iter().map(|s| format!("{} {} {}", s.0, running(s.0), f["services"][s.0]["start"])).collect();
        let mut shares: Vec<String> = f["shares"].as_array().unwrap().iter().map(|s| s["name"].to_string()).collect();
        shares.sort();
        let sizes: Vec<String> = f["eventlogs"].as_array().unwrap().iter().map(|l| format!("{} {}", l["name"], l["max"])).collect();
        let guest: Vec<String> = f["users"].as_array().unwrap().iter().map(|u| format!("{} {}", u["name"], u["disabled"])).collect();
        json!({ "pol": f["pol"], "reg": f["reg"], "rdp": f["rdp"], "audit": f["audit"], "netbios": f["netbios"], "services": services, "shares": shares, "logs": sizes, "users": guest })
    };
    let registry_runs = || ess_core::winrm::run(addr, user, password, ess_core::winrm::Query::Audit).unwrap()["services"]["RemoteRegistry"]["running"].clone();
    let before = state();
    let mut broken = Vec::new();
    for n in (1..=64).filter(|n| *n != 52) {
        let code = format!("W-{n:02}");
        let mut a = vec![code.clone()];
        a.extend(match n {
            4 => vec!["LockoutBadCount=3".to_string()],
            8 => args(&["LockoutDuration=120", "ResetLockoutCount=90"]),
            9 => args(&["MinimumPasswordLength=9", "MaximumPasswordAge=80", "MinimumPasswordAge=2", "PasswordHistorySize=5"]),
            18 => SERVICES.iter().filter(|s| s.0 != "TlntSvr").map(|s| format!("svc:{}", s.0)).collect(),
            34 => args(&["svc:TlntSvr"]),
            44 => args(&["svc:RemoteRegistry"]),
            36 => args(&["MaxIdleMinutes=20"]),
            40 => AUDIT.iter().map(|x| format!("audit:{}", x.0)).collect(),
            42 => args(&["LogMaxMB=128"]),
            47 => args(&["InactivityTimeoutSecs=300"]),
            59 => args(&["LmCompatibilityLevel=5"]),
            _ => Vec::new(),
        });
        // the numbers without a fix say so; those are not the point here
        let Ok(s) = script(&a) else { continue };
        // W-17 removes ADMIN$ only when nothing can fail any more, so its failure is put before that step
        let at = if code == "W-17" { "# ADMIN$ last" } else { EPILOGUE };
        assert!(s.contains(at), "{code}");
        let failing = s.replace(at, &format!("throw 'ESS-TEST'\n{at}"));
        let ran = (code == "W-44").then(registry_runs);
        let answer = ess_core::winrm::run_script(addr, user, password, &failing).unwrap_or_else(|e| panic!("{code}: {e:?}"));
        println!("{code} undo: touched {} undone {} error {}", answer["touched"], answer["undone"], answer["error"]);
        if answer["error"] != "ESS-TEST" || answer["undone"] != true {
            broken.push(format!("{code}: {answer}"));
        }
        if let Some(ran) = ran {
            let now = registry_runs();
            println!("Remote Registry running before {ran}, after the undo {now}");
            if now != ran {
                broken.push(format!("{code}: Remote Registry running was {ran}, is {now}"));
            }
        }
    }
    assert!(broken.is_empty(), "{broken:#?}");
    let after = state();
    for (key, was) in before.as_object().unwrap() {
        assert_eq!(&after[key], was, "{key} was not put back");
    }
}
