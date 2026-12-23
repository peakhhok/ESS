use super::*;

fn add(allow: bool, proto: &str, ports: &str, from: &str) -> WinFwAction {
    WinFwAction::Add { allow, proto: proto.into(), ports: ports.into(), from: from.into() }
}

#[test]
fn ports_and_sources_are_parsed_not_passed_on() {
    let v = checked(&add(true, "tcp", "80, 443,6000-6007", "10.0.0.0/24, 192.168.0.5")).unwrap();
    assert_eq!(v["ports"], json!(["80", "443", "6000-6007"]));
    assert_eq!(v["from"], json!(["10.0.0.0/24", "192.168.0.5"]));
    for bad in [
        add(true, "tcp", "", ""),
        add(true, "tcp", "0", ""),
        add(true, "tcp", "70000", ""),
        add(true, "tcp", "90-80", ""),
        add(true, "tcp", "80'; calc", ""),
        add(true, "icmp", "80", ""),
        add(true, "tcp", "80", "example.com"),
        add(true, "tcp", "80", "10.0.0.0/33"),
        add(true, "tcp", "80", "0.0.0.0/0"),
        WinFwAction::Delete { name: "RemoteDesktop-UserMode-In-TCP".into() },
        WinFwAction::Toggle { name: "a\nb".into(), on: true },
    ] {
        assert!(checked(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_way_in_of_ess_cannot_be_blocked_from_everywhere() {
    assert!(checked(&add(false, "tcp", "5985", "")).is_err());
    assert!(checked(&add(false, "tcp", "5000-6000", "")).is_err());
    assert!(checked(&add(false, "tcp", "5985", "10.0.0.9")).is_ok());
    assert!(checked(&add(false, "udp", "5985", "")).is_ok());
    assert!(checked(&add(true, "tcp", "5985", "")).is_ok());
}

#[test]
fn a_rule_name_travels_as_base64() {
    let name = "x'; Remove-Item C:\\ #";
    let s = change_script(&checked(&WinFwAction::Toggle { name: name.into(), on: false }).unwrap());
    assert!(!s.contains(name) && !s.contains("Remove-Item C:"));
    assert!(s.contains("FromBase64String") && s.contains("Register-ScheduledTask"));
}

/// The real thing, on the CI's throw-away Windows Server: read, add, toggle, delete, firewall off and on, and the
/// server undoing a change that nobody confirms.
#[cfg(windows)]
#[test]
#[ignore = "changes the firewall of the machine it runs on"]
fn a_windows_firewall_is_managed() {
    if std::env::var("ESS_WINRM_TEST_FIX").as_deref() != Ok("1") {
        return;
    }
    let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let (addr, user, password) = (env("ESS_WINRM_TEST_ADDR"), env("ESS_WINRM_TEST_USER"), env("ESS_WINRM_TEST_PASSWORD"));
    ess_core::winrm::trust_host(&addr).unwrap();
    let list = || {
        let v = windows_firewall(&addr, &user, &password).unwrap();
        assert!(v["errors"].as_array().unwrap().is_empty(), "{}", v["errors"]);
        v
    };
    let change = |a: WinFwAction| {
        let r = windows_firewall_change(&addr, &user, &password, &a).unwrap();
        println!("{a:?}: {:?} {}", r.outcome, r.detail);
        assert_eq!(r.outcome, ChangeOutcome::Applied, "{}", r.detail);
    };
    let ess_rule = |v: &Value, title: &str| v["rules"].as_array().unwrap().iter().find(|r| r["title"] == title).cloned();

    let first = list();
    println!("profiles {} rules {} listening {}", first["profiles"], first["rules"].as_array().unwrap().len(), first["listening"].as_array().unwrap().len());
    assert_eq!(first["profiles"].as_array().unwrap().len(), 3);
    assert!(first["rules"].as_array().unwrap().len() > 20);
    assert!(first["listening"].as_array().unwrap().iter().any(|l| l["port"] == 5985));

    change(add(true, "tcp", "8080,9000-9010", "10.1.2.0/24"));
    let v = list();
    let r = ess_rule(&v, "ESS allow TCP 8080,9000-9010").expect("the rule is listed");
    println!("{r}");
    assert_eq!((r["ports"].as_str(), r["allow"].as_bool(), r["on"].as_bool()), (Some("8080,9000-9010"), Some(true), Some(true)));
    assert!(r["from"].as_str().unwrap().starts_with("10.1.2.0/"));
    let name = r["name"].as_str().unwrap().to_string();

    change(WinFwAction::Toggle { name: name.clone(), on: false });
    assert_eq!(ess_rule(&list(), "ESS allow TCP 8080,9000-9010").unwrap()["on"], false);
    change(WinFwAction::Delete { name });
    assert!(ess_rule(&list(), "ESS allow TCP 8080,9000-9010").is_none());
    change(add(false, "udp", "1900", ""));

    change(WinFwAction::Profiles { on: false });
    assert!(list()["profiles"].as_array().unwrap().iter().all(|p| p["on"] == false));
    change(WinFwAction::Profiles { on: true });
    let v = list();
    assert!(v["profiles"].as_array().unwrap().iter().all(|p| p["on"] == true));
    assert!(ess_rule(&v, "ESS keep TCP 5985").is_some());

    // a change that is never confirmed: the server takes it back by itself
    let script = change_script(&checked(&add(true, "tcp", "8123", "")).unwrap());
    let a = run_script(&addr, &user, &password, &script).unwrap();
    assert_eq!(a["ok"], true, "{a}");
    assert!(ess_rule(&list(), "ESS allow TCP 8123").is_some());
    let blocked = windows_firewall_change(&addr, &user, &password, &add(true, "tcp", "8124", "")).unwrap();
    assert_eq!(blocked.outcome, ChangeOutcome::NotApplied, "a second change waits: {}", blocked.detail);
    std::thread::sleep(std::time::Duration::from_secs(150));
    assert!(ess_rule(&list(), "ESS allow TCP 8123").is_none(), "the restore task did not run");
    change(add(true, "tcp", "8125", ""));
}
