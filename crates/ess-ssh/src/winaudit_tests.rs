use super::*;
use serde_json::json;

fn find<'a>(r: &'a SecurityReport, code: &str) -> &'a Check {
    r.sections.iter().flat_map(|s| &s.checks).find(|c| c.title.starts_with(code)).unwrap_or_else(|| panic!("{code} is missing"))
}

/// A server with everything set the way the guide asks.
fn hardened() -> Value {
    let svc = |running: bool| json!({ "running": running, "start": "Auto", "display": "x" });
    json!({
        "admin": true,
        "errors": [],
        "os": { "caption": "Microsoft Windows Server 2022 Standard", "version": "10.0.20348", "build": 20348, "ubr": 1, "role": 2, "server": true },
        "pol": { "LockoutBadCount": "5", "LockoutDuration": "60", "ResetLockoutCount": "60", "ClearTextPassword": "0", "LSAAnonymousNameLookup": "0",
                 "PasswordComplexity": "1", "MinimumPasswordLength": "10", "MaximumPasswordAge": "90", "MinimumPasswordAge": "1", "PasswordHistorySize": "4" },
        "rights": { "SeInteractiveLogonRight": [{ "sid": "S-1-5-32-544", "name": "BUILTIN\\Administrators" }], "SeRemoteShutdownPrivilege": [{ "sid": "S-1-5-32-544", "name": "BUILTIN\\Administrators" }] },
        "reg": { "EveryoneIncludesAnonymous": 0, "LimitBlankPasswordUse": 1, "RestrictAnonymous": 1, "RestrictAnonymousSAM": 1, "LmCompatibilityLevel": 5, "CrashOnAuditFail": 0,
                 "DontDisplayLastUserName": 1, "ShutdownWithoutLogon": 0, "InactivityTimeoutSecs": 600, "AutoShareServer": 0, "EnableForcedLogoff": 1, "AutoDisconnect": 15,
                 "RequireSignOrSeal": 1, "SealSecureChannel": 1, "SignSecureChannel": 1, "SynAttackProtect": 1, "EnableDeadGWDetect": 0, "KeepAliveTime": 300000,
                 "NoNameReleaseOnDemand": 1, "AutoAdminLogon": "0", "AllocateDASD": null, "AddPrinterDrivers": 1, "ForceKeyProtection": 2, "notice_title": true, "notice_text": true },
        "rdp": { "deny": 1, "level": null, "idle": null },
        "users": [{ "name": "boss", "sid": "S-1-5-21-1-500", "disabled": false, "last_login": "2026-12-01" }, { "name": "Guest", "sid": "S-1-5-21-1-501", "disabled": true, "last_login": null }],
        "admins": ["boss"],
        "rdp_users": [],
        "services": { "W32Time": svc(true), "RemoteRegistry": svc(false), "Spooler": svc(false) },
        "printers": 0,
        "shares": [{ "name": "IPC$", "path": "", "special": true, "everyone": null }],
        "netbios": [{ "name": "nic", "option": 2 }],
        "zones": [], "ftp": [], "odbc": [], "tasks": [], "startup": [],
        "snmp": { "communities": 0, "default": false, "managers": 0 },
        "audit": { "0CCE9235": 2, "0CCE923F": 3, "0CCE9228": 3, "0CCE9215": 3, "0CCE922F": 3 },
        "time": { "type": "NTP", "server": "time.example" },
        "eventlogs": [{ "name": "Application", "max": 20971520, "mode": "Circular" }, { "name": "Security", "max": 20971520, "mode": "Circular" }, { "name": "System", "max": 20971520, "mode": "Circular" }],
        "acl": { "logs": { "System32\\config": false }, "sam": [{ "sid": "S-1-5-32-544", "name": "a" }, { "sid": "S-1-5-18", "name": "s" }], "homes": [{ "name": "boss", "everyone": false }] },
        "volumes": [{ "id": "C:", "fs": "NTFS" }],
        "firewall": [{ "name": "Domain", "on": true }, { "name": "Private", "on": true }, { "name": "Public", "on": true }],
        "antivirus": { "defender": { "on": true, "realtime": true, "age": 1 }, "products": [] },
        "patch": { "count": 3, "last": "2026-12-01", "days": 20 },
        "savers": []
    })
}

#[test]
fn all_64_items_are_there_once_and_in_order() {
    let r = judge(&hardened());
    let codes: Vec<String> = r.sections.iter().flat_map(|s| &s.checks).map(|c| c.title.split(' ').next().unwrap().to_string()).collect();
    assert_eq!(codes, (1..=64).map(|n| format!("W-{n:02}")).collect::<Vec<_>>());
}

#[test]
fn a_server_set_up_as_the_guide_asks_passes_everything_a_program_can_judge() {
    let r = judge(&hardened());
    let not: Vec<(&str, Grade)> = r.sections.iter().flat_map(|s| &s.checks).filter(|c| matches!(c.grade, Grade::Bad | Grade::Warn | Grade::Unknown)).map(|c| (c.title.as_str(), c.grade)).collect();
    assert!(not.is_empty(), "{not:?}");
    assert_eq!(r.score, 100);
    assert!(r.ratio && r.privileged);
    assert!(r.baseline.iter().all(|b| b.state == "ok"), "{:?}", r.baseline.iter().map(|b| (&b.label, &b.state)).collect::<Vec<_>>());
}

#[test]
fn weak_settings_are_found_and_graded_by_importance() {
    let mut f = hardened();
    f["pol"]["LockoutBadCount"] = json!("0");
    f["pol"]["MinimumPasswordLength"] = json!("0");
    f["reg"]["DontDisplayLastUserName"] = json!(0);
    f["reg"]["AutoShareServer"] = Value::Null;
    f["users"][0]["name"] = json!("Administrator");
    f["users"][1]["disabled"] = json!(false);
    f["firewall"][2]["on"] = json!(false);
    f["services"]["RemoteRegistry"]["running"] = json!(true);
    f["shares"] = json!([{ "name": "C$", "path": "C:\\", "special": true, "everyone": null }, { "name": "data", "path": "D:\\data", "special": false, "everyone": true }]);
    f["patch"]["days"] = json!(200);
    let r = judge(&f);
    for (code, grade) in [("W-01", Grade::Warn), ("W-02", Grade::Bad), ("W-04", Grade::Bad), ("W-08", Grade::Warn), ("W-09", Grade::Bad), ("W-10", Grade::Warn), ("W-16", Grade::Bad), ("W-17", Grade::Bad), ("W-18", Grade::Bad), ("W-38", Grade::Bad), ("W-44", Grade::Bad), ("W-64", Grade::Warn)] {
        assert_eq!(find(&r, code).grade, grade, "{code}: {}", find(&r, code).detail);
    }
    assert!(find(&r, "W-09").detail.contains("최소 길이"));
    assert!(find(&r, "W-17").detail.contains("C$"));
    assert!(r.score < 90);
}

#[test]
fn what_could_not_be_read_is_never_called_good_and_does_not_count() {
    let r = judge(&json!({ "admin": false, "errors": [{ "section": "pol", "message": "denied" }] }));
    // W-26 does not depend on anything read from the server
    let good: Vec<&str> = r.sections.iter().flat_map(|s| &s.checks).filter(|c| c.grade == Grade::Good).map(|c| c.title.as_str()).collect();
    assert_eq!(good.len(), 1, "{good:?}");
    assert!(r.unknown > 50, "{}", r.unknown);
    assert_eq!((r.bad, r.warn), (0, 0));
    assert!(!r.privileged && r.notes.iter().any(|n| n.contains("pol")));
}

#[test]
fn what_only_a_person_can_decide_is_listed_and_left_out_of_the_score() {
    let mut f = hardened();
    f["admins"] = json!(["boss", "second"]);
    f["tasks"] = json!([{ "name": "\\backup", "run": "C:\\tools\\b.exe" }]);
    let r = judge(&f);
    for code in ["W-06", "W-37", "W-27"] {
        let c = find(&r, code);
        assert!(c.grade == Grade::Info && c.detail.starts_with("직접 확인"), "{code}: {}", c.detail);
    }
    assert_eq!(r.score, 100);
}

#[test]
fn a_domain_controller_is_asked_for_the_clock_and_the_directory_audit() {
    let mut f = hardened();
    f["os"]["role"] = json!(5);
    f["pol"]["MaxClockSkew"] = json!("10");
    let r = judge(&f);
    assert_eq!(find(&r, "W-63").grade, Grade::Warn);
    assert_eq!(find(&r, "W-40").grade, Grade::Warn);
}

/// The real thing, after the `ess-core` WinRM test has registered this machine as a trusted host (CI).
#[cfg(windows)]
#[test]
#[ignore = "needs a prepared Windows machine"]
fn a_windows_server_is_checked() {
    let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let (addr, user, password) = (env("ESS_WINRM_TEST_ADDR"), env("ESS_WINRM_TEST_USER"), env("ESS_WINRM_TEST_PASSWORD"));
    ess_core::winrm::trust_host(&addr).unwrap();
    let facts = ess_core::winrm::run(&addr, &user, &password, ess_core::winrm::Query::Audit).unwrap();
    println!("facts: {facts}");
    let r = judge(&facts);
    println!("score {} (good {} warn {} bad {} info {} unknown {})", r.score, r.good, r.warn, r.bad, r.info, r.unknown);
    for c in r.sections.iter().flat_map(|s| &s.checks) {
        println!("{:?}\t{}\t{}", c.grade, c.title, c.detail);
    }
    assert!(facts["errors"].as_array().unwrap().is_empty(), "{}", facts["errors"]);
    assert!(r.privileged);
    let unknown: Vec<&str> = r.sections.iter().flat_map(|s| &s.checks).filter(|c| c.grade == Grade::Unknown).map(|c| c.title.as_str()).collect();
    assert!(unknown.is_empty(), "not read on a real server: {unknown:?}");
}
