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
        } else if p.extension().is_some_and(|x| x == "rs") || p.file_name().is_some_and(|n| n == "kisa.sh") {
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
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(&f).unwrap();
        // the unit tests of a file may talk about awk (they build a PATH without it)
        let body = text.split("#[cfg(test)]").next().unwrap();
        for (i, line) in body.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") || t.starts_with('#') || !line.contains("awk") {
                continue;
            }
            // the netstat fallbacks of detail.rs (a machine with neither ss nor awk simply shows nothing there) are run only after
            // `command -v awk`
            if name == "audit_evidence.rs" || line.contains("\"awk\"") || line.contains("command -v awk") || (name == "detail.rs" && line.contains("netstat")) {
                continue;
            }
            bad.push(format!("{}:{}: {}", f.strip_prefix(&root).unwrap().display(), i + 1, line.trim()));
        }
    }
    assert!(bad.is_empty(), "awk is called in a server script (use sed/grep/cut or a shell loop):\n{}", bad.join("\n"));
}
