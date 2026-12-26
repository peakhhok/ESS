//! A minimal Linux image (a fresh Fedora WSL rootfs, an Alpine without busybox applets, a container) can lack `awk`.
//! Every script ESS sends to a server is plain shell plus sed/grep/cut/sort — no awk — so nothing breaks there and no
//! "awk: command not found" ever shows up on a page. This test keeps it that way: it reads the sources of the crates
//! that hold server scripts and fails when `awk` is called anywhere in them.
use std::path::{Path, PathBuf};

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") || p.extension().is_some_and(|x| x == "sh") {
            out.push(p);
        }
    }
}

#[test]
fn no_script_sent_to_a_server_calls_awk() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for c in ["ess-ssh", "ess-core", "ess-host"] {
        let d = root.join(c).join("src");
        if d.exists() {
            rs_files(&d, &mut files);
        }
    }
    let mut bad = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        // the unit tests of a file may talk about awk (they build a PATH without it)
        let body = text.split("#[cfg(test)]").next().unwrap().split("#[cfg(all(test").next().unwrap();
        for (i, line) in body.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") || t.starts_with('#') || !line.contains("awk") {
                continue;
            }
            // (this covers the commands a report only shows, too: whoever pastes one has the same machine)
            if line.contains("\"awk\"") {
                continue;
            }
            bad.push(format!("{}:{}: {}", f.strip_prefix(&root).unwrap().display(), i + 1, line.trim()));
        }
    }
    assert!(bad.is_empty(), "awk is called in a server script (use sed/grep/cut or a shell loop):\n{}", bad.join("\n"));
}

/// busybox before 1.30 has a `timeout` that only takes `timeout -t SECONDS`: a script that asks whether there is one, and
/// then calls it the usual way, fails in every command it wraps. Ask which form runs (`timeout 1 true`) instead.
#[test]
fn no_script_takes_a_timeout_command_on_trust() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for c in ["ess-ssh", "ess-core", "ess-host"] {
        let d = root.join(c).join("src");
        if d.exists() {
            rs_files(&d, &mut files);
        }
    }
    let mut bad = Vec::new();
    for f in files {
        for (i, line) in std::fs::read_to_string(&f).unwrap().lines().enumerate() {
            if line.contains("command -v timeout") || line.contains("have timeout") {
                bad.push(format!("{}:{}", f.strip_prefix(&root).unwrap().display(), i + 1));
            }
        }
    }
    assert!(bad.is_empty(), "use `if timeout 1 true >/dev/null 2>&1; then … elif timeout -t 1 true …`:\n{}", bad.join("\n"));
}
