#![cfg(unix)]
//! The sandbox scenarios on a real system: each one is planted, must be seen by its own check and by the
//! security report's fact script, and must leave nothing behind once it is taken back. Needs root and
//! `/etc/ssh/sshd_config`; without them the test skips itself. Settings files it touches are saved first
//! and put back at the end, whatever happens.

use ess_core::scenarios::{Where, CATALOG, PRELUDE};
use std::process::{Command, Stdio};

fn sh(script: &str) -> (bool, String) {
    let o = Command::new("sh")
        .arg("-c")
        .arg(script)
        .env("ESS_LAB_NO_RELOAD", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

fn is_root() -> bool {
    Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false)
}

struct Saved(Vec<(String, std::path::PathBuf)>, #[allow(dead_code)] tempfile::TempDir);

impl Saved {
    fn new(files: &[&str]) -> Saved {
        let dir = tempfile::tempdir().unwrap();
        let mut v = vec![];
        for (i, f) in files.iter().enumerate() {
            let to = dir.path().join(format!("f{i}"));
            let st = Command::new("cp").args(["-p", f]).arg(&to).status().unwrap();
            assert!(st.success(), "cannot save {f}");
            v.push((f.to_string(), to));
        }
        Saved(v, dir)
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        for (f, from) in &self.0 {
            let _ = Command::new("cp").args(["-p"]).arg(from).arg(f).status();
        }
        let _ = Command::new("rm").args(["-rf", "/var/lib/ess-lab"]).status();
    }
}

#[test]
fn every_scenario_is_planted_seen_and_taken_back() {
    if !is_root() || !std::path::Path::new("/etc/ssh/sshd_config").exists() || !std::path::Path::new("/etc/login.defs").exists() {
        eprintln!("skipped: needs root and an sshd");
        return;
    }
    let _saved = Saved::new(&["/etc/ssh/sshd_config", "/etc/login.defs", "/etc/shadow"]);
    let here = Where { airgap: false, engine: "wsl", family: None };
    let facts = ess_ssh::facts_script();
    for s in CATALOG {
        if !ess_core::scenarios::unavailable_reason(s, here).is_empty() {
            continue;
        }
        let id = s.id;
        // some systems already have the problem by default (e.g. password login on); then taking the scenario
        // back must return to exactly that, not to "clean"
        let (before, _) = sh(&format!("{PRELUDE}\n( {}\n)", s.verify));
        let (ok, out) = sh(&format!("{PRELUDE}\n( {}\n)", s.apply));
        assert!(ok, "{id}: apply failed:\n{out}");
        let (ok, out) = sh(&format!("{PRELUDE}\n( {}\n)", s.verify));
        assert!(ok, "{id}: the problem is not there after planting:\n{out}");
        // planting twice is harmless
        let (ok, out) = sh(&format!("{PRELUDE}\n( {}\n)", s.apply));
        assert!(ok, "{id}: second apply failed:\n{out}");
        if !s.fact.is_empty() {
            let (_, out) = sh(facts);
            assert!(out.contains(s.fact), "{id}: the report's fact script does not show `{}`:\n{out}", s.fact);
        }
        let (ok, out) = sh(&format!("{PRELUDE}\n( {}\n)", s.revert));
        assert!(ok, "{id}: revert failed:\n{out}");
        let (ok, _) = sh(&format!("{PRELUDE}\n( {}\n)", s.verify));
        assert_eq!(ok, before, "{id}: not back to how it was (problem there before: {before})");
        if !s.fact.is_empty() && !before {
            let (_, out) = sh(facts);
            assert!(!out.contains(s.fact), "{id}: the fact is still reported after taking it back");
        }
    }
    // all of them together, then all taken back
    let baseline: std::collections::HashMap<&str, bool> =
        CATALOG.iter().map(|s| (s.id, sh(&format!("{PRELUDE}\n( {}\n)", s.verify)).0)).collect();
    let mut all = String::from(PRELUDE);
    for s in CATALOG {
        all.push_str(&format!("( {}\n)\n", s.apply));
    }
    let (ok, out) = sh(&all);
    assert!(ok || !out.is_empty(), "{out}");
    let mut back = String::from(PRELUDE);
    for s in CATALOG.iter().rev() {
        back.push_str(&format!("( {}\n)\n", s.revert));
    }
    sh(&back);
    for s in CATALOG {
        let (ok, _) = sh(&format!("{PRELUDE}\n( {}\n)", s.verify));
        assert_eq!(ok, baseline[s.id], "{}: not back to how it was after the full round", s.id);
    }
    let (_, sshd_conf) = sh("cat /etc/ssh/sshd_config");
    assert!(!sshd_conf.contains("ESS-LAB"), "sshd_config still has our blocks");
}
