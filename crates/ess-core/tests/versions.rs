//! Vault and backup files written by older versions' own code (tests/fixtures/versions/<tag>/: the file, and the data
//! that version put in it) open with today's code with everything still there. The data in them is made up.

use ess_core::backup::{self, MergeOptions};
use ess_core::model::VaultData;
use ess_core::vault::Vault;
use serde_json::Value;
use std::path::PathBuf;

const PASSWORD: &str = "compat-test-password-1";
const VERSIONS: [&str; 5] = ["v1.0.0", "v1.10.0", "v1.20.0", "v1.30.0", "v1.35.0"];

fn dir(version: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/versions").join(version)
}

/// Every value of `old` that is missing from `new` or different there, as `path: old -> new`.
fn lost(path: &str, old: &Value, new: &Value, out: &mut Vec<String>) {
    match (old, new) {
        (Value::Object(o), Value::Object(n)) => o.iter().for_each(|(k, v)| lost(&format!("{path}.{k}"), v, n.get(k).unwrap_or(&Value::Null), out)),
        (Value::Array(o), Value::Array(n)) if o.len() == n.len() => o.iter().zip(n).enumerate().for_each(|(i, (a, b))| lost(&format!("{path}[{i}]"), a, b, out)),
        _ if old != new => out.push(format!("{path}: {old} -> {new}")),
        _ => {}
    }
}

fn saved_by(version: &str) -> Value {
    serde_json::from_slice(&std::fs::read(dir(version).join("plain.json")).unwrap()).unwrap()
}

#[test]
fn vaults_of_older_versions_open_with_nothing_missing() {
    for version in VERSIONS {
        let bytes = std::fs::read(dir(version).join("vault.ess")).unwrap();
        let recovery = std::fs::read_to_string(dir(version).join("recovery.txt")).unwrap();
        let opened = Vault::open(&bytes, PASSWORD).unwrap_or_else(|e| panic!("{version}: {e}"));
        let by_recovery = Vault::open_with_recovery(&bytes, &recovery).unwrap_or_else(|e| panic!("{version} (recovery key): {e}"));
        for v in [opened, by_recovery] {
            let mut out = Vec::new();
            lost("data", &saved_by(version), &serde_json::to_value(&v.data).unwrap(), &mut out);
            assert!(out.is_empty(), "{version}: {out:#?}");
            // and saved again by this version it reads the same
            let again = Vault::open(&v.to_bytes().unwrap(), PASSWORD).unwrap();
            assert_eq!(serde_json::to_value(&again.data).unwrap(), serde_json::to_value(&v.data).unwrap(), "{version}");
        }
    }
}

#[test]
fn backups_of_older_versions_load_with_their_servers_keys_passwords_and_records() {
    for version in VERSIONS {
        let bytes = std::fs::read(dir(version).join("backup.essbackup")).unwrap();
        let file = backup::open(&bytes, PASSWORD).unwrap_or_else(|e| panic!("{version}: {e}"));
        let mut into = VaultData::default();
        backup::merge(&mut into, file, MergeOptions::default());
        let got = serde_json::to_value(&into).unwrap();
        let mut old = saved_by(version);
        without_sandboxes(&mut old);
        let mut out = Vec::new();
        for (name, value) in old.as_object().unwrap() {
            // never part of a backup: this PC's own settings, its sandboxes, when it was last backed up, the organization's key, and
            // the results of vulnerability checks (run again any time)
            if !["settings", "sandboxes", "last_backup_at", "org_key", "vuln_reports"].contains(&name.as_str()) {
                lost(name, value, &got[name], &mut out);
            }
        }
        assert!(out.is_empty(), "{version}: {out:#?}");
    }
}

/// A sandbox's server and key belong to this PC's throw-away Linux: they are left out of a backup on purpose.
fn without_sandboxes(data: &mut Value) {
    let ids: Vec<(Value, Value)> = data["sandboxes"].as_array().into_iter().flatten().map(|s| (s["server_id"].clone(), s["key_id"].clone())).collect();
    for (server, key) in ids {
        data["servers"].as_array_mut().unwrap().retain(|s| s["id"] != server);
        data["keys"].as_array_mut().unwrap().retain(|k| k["id"] != key);
    }
}
