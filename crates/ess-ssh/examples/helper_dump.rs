//! Compatibility check of what the 리눅스 도우미 reads from a server, against the sshd of this machine, the way the
//! app does it. Meant for a throw-away test server.
//!
//!   helper_dump prepare <keyfile>                              make a key, print its authorized_keys line
//!   helper_dump run <keyfile> <user> <names-file> <cmd>...     log in as <user>; print one JSON object: what the
//!                                                              server has (of the names in the file) and the
//!                                                              built-in help of each <cmd>
//!
//! `ESS_PORT` overrides port 22.

use ess_core::keys::{authorized_line, generate_key};
use ess_core::model::{KeyEntry, NewServer, VaultData};
use std::time::Duration;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().map(String::as_str) == Some("prepare") {
        let key = generate_key("compat", 1_700_000_000).expect("key");
        std::fs::write(&a[1], serde_json::to_vec(&key).expect("json")).expect("write key");
        println!("{}", authorized_line(&key.public_openssh, None).expect("line"));
        return;
    }
    if a.first().map(String::as_str) != Some("run") || a.len() < 4 {
        eprintln!("usage: helper_dump prepare <keyfile> | run <keyfile> <user> <names-file> <cmd>...");
        std::process::exit(2);
    }
    let key: KeyEntry = serde_json::from_slice(&std::fs::read(&a[1]).expect("read key")).expect("key json");
    let names: Vec<String> = std::fs::read_to_string(&a[3]).expect("names").split_whitespace().map(String::from).collect();
    let port: u16 = std::env::var("ESS_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(22);
    let timeouts = ess_ssh::Timeouts::default();
    let host = ess_ssh::scan_host_key(&[], "127.0.0.1", port, Duration::from_secs(15)).await.expect("host key");
    let mut data = VaultData::default();
    let key_id = key.id.clone();
    data.keys.push(key.clone());
    let sid = data
        .add_server(NewServer { name: "compat".into(), host: "127.0.0.1".into(), port, user: a[2].clone(), key_id, tags: vec![], authorized_options: None })
        .expect("server");
    data.server_mut(&sid).expect("server").host_key_fingerprint = Some(host.fingerprint);
    let server = data.servers[0].clone();
    let tools = match ess_ssh::probe_tools(&server, &key, &[], &names, timeouts).await {
        Ok(t) => serde_json::to_value(t).expect("json"),
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    };
    let mut help = serde_json::Map::new();
    for cmd in &a[4..] {
        let v = match ess_ssh::command_help(&server, &key, &[], cmd, timeouts).await {
            Ok(h) => serde_json::json!({ "found": h.found, "kind": h.kind, "lines": h.text.lines().count(), "first": h.text.lines().find(|l| !l.trim().is_empty()).unwrap_or("").chars().take(90).collect::<String>() }),
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        };
        help.insert(cmd.clone(), v);
    }
    println!("{}", serde_json::json!({ "user": a[2], "tools": tools, "help": help }));
}
