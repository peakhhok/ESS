//! Test helper: run one of the scripts we send to servers with only busybox's tools on `PATH`
//! (what a minimal Alpine box has), so a GNU-only option shows up as a failing test.

use std::io::Write;
use std::path::{Path, PathBuf};

/// A folder in which every busybox applet is a symlink to busybox, or `None` when the machine
/// has no busybox (the test then skips itself; CI installs `busybox-static`).
pub(crate) fn busybox_tools(tag: &str) -> Option<PathBuf> {
    let bb = ["/usr/bin/busybox", "/bin/busybox", "/usr/local/bin/busybox"].into_iter().find(|p| Path::new(p).exists())?;
    let list = std::process::Command::new(bb).arg("--list").output().ok()?;
    let dir = std::env::temp_dir().join(format!("ess-bb-{tag}-{}", std::process::id()));
    let tools = dir.join("tools");
    std::fs::create_dir_all(&tools).ok()?;
    for a in String::from_utf8_lossy(&list.stdout).lines().filter(|a| !a.is_empty()) {
        let _ = std::os::unix::fs::symlink(bb, tools.join(a));
    }
    Some(tools)
}

/// Run `script` with `sh -s` using only the tools in `tools`; what it printed on stdout.
pub(crate) fn run_script(tools: &Path, script: &str) -> String {
    let mut child = std::process::Command::new(tools.join("sh"))
        .arg("-s")
        .env_clear()
        .env("PATH", tools)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
    String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).into_owned()
}

/// The lines between the marker `name` and the next marker (`ESS_...`).
pub(crate) fn section(out: &str, name: &str) -> Vec<String> {
    out.lines().skip_while(|l| l.trim() != name).skip(1).take_while(|l| !l.starts_with("ESS_")).map(str::to_string).collect()
}
