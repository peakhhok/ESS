//! Compatibility check: runs the real security report against the sshd of this machine, the way the app
//! does, and prints it as short text. Meant for a throw-away test server.
//!
//!   report_dump prepare <keyfile>                     make a key, print its authorized_keys line
//!   report_dump prepare-pw <keyfile> <password>       a password login instead (for a server too old for Ed25519)
//!   report_dump run <keyfile> <user> [port] [sudopw]  log in as <user> and print the report
//!   report_dump script facts|kisa|fw                  print a check script, to run it by hand
//!   report_dump risky <keyfile> <user> [port]         the services the guide says to switch off
//!   report_dump risky-off|risky-remove <keyfile> <user> <port> <id> [sudopw]

use ess_core::keys::{authorized_line, generate_key, new_password_entry};
use ess_core::model::{KeyEntry, NewServer, Server, VaultData};
use std::time::Duration;

fn cut(s: &str, n: usize) -> String {
    let one = s.replace('\n', " / ");
    if one.chars().count() > n { one.chars().take(n).collect::<String>() + "…" } else { one }
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("prepare") => {
            let key = generate_key("compat", 1_700_000_000).expect("key");
            std::fs::write(&a[1], serde_json::to_vec(&key).expect("json")).expect("write key");
            println!("{}", authorized_line(&key.public_openssh, None).expect("line"));
        }
        Some("prepare-pw") => {
            let key = new_password_entry("compat", &a[2], 1_700_000_000).expect("password entry");
            std::fs::write(&a[1], serde_json::to_vec(&key).expect("json")).expect("write entry");
        }
        Some("script") => match a.get(1).map(String::as_str) {
            Some("kisa") => print!("{}", ess_ssh::KISA_SCRIPT),
            Some("fw") => print!("{}", ess_ssh::firewall_script_by_hand()),
            _ => print!("{}", ess_ssh::facts_script()),
        },
        Some("risky") => risky(&a[1], &a[2], a.get(3).and_then(|p| p.parse().ok()).unwrap_or(22), None).await,
        Some(act @ ("risky-off" | "risky-remove")) => risky(&a[1], &a[2], a[3].parse().expect("port"), Some((act == "risky-remove", &a[4], a.get(5).map(String::as_str)))).await,
        Some("run") => run(&a[1], &a[2], a.get(3).and_then(|p| p.parse().ok()).unwrap_or(22), a.get(4).map(String::as_str)).await,
        _ => eprintln!("usage: report_dump prepare <keyfile> | run <keyfile> <user> [port] [sudopw] | script facts|kisa|fw"),
    }
}

/// A server entry for the sshd on this machine, its host key accepted.
async fn server_for(keyfile: &str, user: &str, port: u16) -> Option<(Server, KeyEntry)> {
    let key: KeyEntry = serde_json::from_slice(&std::fs::read(keyfile).expect("read key")).expect("key json");
    let host = match ess_ssh::scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(15)).await {
        Ok(h) => h,
        Err(e) => {
            println!("FAILED host key: {e}");
            return None;
        }
    };
    let mut data = VaultData::default();
    let key_id = key.id.clone();
    data.keys.push(key.clone());
    let sid = data
        .add_server(NewServer { name: "compat".into(), host: "127.0.0.1".into(), port, user: user.into(), key_id, tags: vec![], authorized_options: None })
        .expect("server")
        .to_string();
    data.server_mut(&sid).expect("server").host_key_fingerprint = Some(host.fingerprint);
    let server = data.servers[0].clone();
    Some((server, key))
}

async fn risky(keyfile: &str, user: &str, port: u16, act: Option<(bool, &str, Option<&str>)>) {
    let Some((server, key)) = server_for(keyfile, user, port).await else { return };
    let t = ess_ssh::Timeouts::default();
    match act {
        None => match ess_ssh::risky_services(&server, &key, &[], t).await {
            Ok(r) => {
                println!("RISKYLIST init={} n={}", r.init, r.services.len());
                for s in r.services {
                    let units: Vec<String> = s.units.iter().map(|u| format!("{}:{}{}", u.name, if u.active { "A" } else { "-" }, if u.enabled { "E" } else { "-" })).collect();
                    println!("RISKY {} units={} procs={} ports={} conn={} pkgs={} src={} inetd={}", s.id, units.join(","), s.processes.join(","), s.ports.join(","), s.connections, s.packages.join(","), s.sources.join(","), s.inetd.len());
                }
            }
            Err(e) => println!("FAILED risky: {e}"),
        },
        Some((remove, id, pw)) => {
            let r = if remove { ess_ssh::risky_remove(&server, &key, &[], pw, id, t).await } else { ess_ssh::risky_off(&server, &key, &[], pw, id, t).await };
            match r {
                Ok(r) => println!("RISKYRESULT {id} {} ok={} {}\n{}", if remove { "remove" } else { "off" }, r.ok, r.detail, cut(&r.output, 600)),
                Err(e) => println!("FAILED risky: {e}"),
            }
        }
    }
}

async fn run(keyfile: &str, user: &str, port: u16, sudo_pw: Option<&str>) {
    let Some((server, key)) = server_for(keyfile, user, port).await else { return };
    let t = std::time::Instant::now();
    let report = match ess_ssh::security_report(&server, &key, &[], sudo_pw, ess_ssh::Timeouts::default()).await {
        Ok(r) => r,
        Err(e) => return println!("FAILED report: {e}"),
    };
    println!("secs={} admin={:?} priv={} os={:?} score={} good={} info={} warn={} bad={} unknown={}", t.elapsed().as_secs(), report.admin, report.privileged, report.os, report.score, report.good, report.info, report.warn, report.bad, report.unknown);
    let v = serde_json::to_value(&report).expect("json");
    for n in v["notes"].as_array().into_iter().flatten() {
        println!("NOTE {}", n.as_str().unwrap_or_default());
    }
    for s in &report.sections {
        println!("## {} ({})", s.id, s.checks.len());
        for c in &s.checks {
            let grade = format!("{:?}", c.grade);
            // ESS_DUMP_ALL=1: everything behind a line that is not good, to compare it with the server by hand
            if std::env::var_os("ESS_DUMP_ALL").is_some() && matches!(grade.as_str(), "Warn" | "Bad" | "Unknown") {
                println!("{} {} :: {}", &grade[..1], c.title, cut(&c.detail, 600));
                if let Some(e) = &c.evidence {
                    println!("  $ {}", cut(&e.command, 200));
                    for l in e.lines.iter().take(25) {
                        println!("  | {}", cut(l, 220));
                    }
                    if let Some(n) = &e.note {
                        println!("  note {}", cut(n, 300));
                    }
                }
                continue;
            }
            // good lines say little: the title is enough to know the item is there
            let quiet = grade == "Good";
            let ev = c.evidence.as_ref().map(|e| {
                if quiet {
                    format!(" [ev {}]", e.lines.len())
                } else {
                    format!(" [ev {}: {} | {}]", e.lines.len(), cut(&e.command, 60), cut(e.lines.first().map(String::as_str).or(e.note.as_deref()).unwrap_or(""), 90))
                }
            });
            println!("{} {}{}{}", &grade[..1], c.title, if quiet { String::new() } else { format!(" :: {}", cut(&c.detail, 110)) }, ev.unwrap_or_else(|| " [no ev]".into()));
        }
    }
    println!("accounts={} baseline={}", report.accounts.len(), report.baseline.len());
    for b in v["baseline"].as_array().into_iter().flatten() {
        println!("BASE {} {}", b["state"].as_str().unwrap_or_default(), b["label"].as_str().unwrap_or_default());
    }
}
