//! Compatibility check: runs the real security report against the sshd of this machine, the way the app
//! does, and prints it as short text. Meant for a throw-away test server.
//!
//!   report_dump prepare <keyfile>                     make a key, print its authorized_keys line
//!   report_dump prepare-pw <keyfile> <password>       a password login instead (for a server too old for Ed25519)
//!   report_dump run <keyfile> <user> [port] [sudopw]  log in as <user> and print the report
//!   report_dump script facts|kisa|fw                  print a check script, to run it by hand

use ess_core::keys::{authorized_line, generate_key, new_password_entry};
use ess_core::model::{KeyEntry, NewServer, VaultData};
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
        Some("run") => run(&a[1], &a[2], a.get(3).and_then(|p| p.parse().ok()).unwrap_or(22), a.get(4).map(String::as_str)).await,
        _ => eprintln!("usage: report_dump prepare <keyfile> | run <keyfile> <user> [port] [sudopw] | script facts|kisa|fw"),
    }
}

async fn run(keyfile: &str, user: &str, port: u16, sudo_pw: Option<&str>) {
    let key: KeyEntry = serde_json::from_slice(&std::fs::read(keyfile).expect("read key")).expect("key json");
    let host = match ess_ssh::scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(15)).await {
        Ok(h) => h,
        Err(e) => return println!("FAILED host key: {e}"),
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
