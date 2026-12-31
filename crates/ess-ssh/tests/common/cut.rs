//! A connection that breaks at a chosen step: a relay in front of the test sshd, and a `ForceCommand` that counts the
//! commands the app runs and breaks the connection at the K-th one.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How the K-th command is met.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum At {
    /// The connection is gone before the command runs: the server never sees it.
    Before,
    /// The connection goes as it starts: it runs with nobody listening (writing to a broken pipe).
    During,
    /// The connection goes once it is under way: the first two lines of its answer arrive at nothing, and what it
    /// writes after that hits a broken pipe.
    Midway,
    /// It runs to its end, and the answer is lost.
    After,
    /// Its answer arrives, and the network is gone by the next new connection (a check by a new login).
    Then,
}

pub const ALL: [At; 5] = [At::Before, At::During, At::Midway, At::After, At::Then];

const SCRIPT: &str = r#"#!/bin/sh
D='@D@'
n=$(( $(cat "$D/n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$D/n"
run() { "${SHELL:-/bin/sh}" -c "$SSH_ORIGINAL_COMMAND"; }
gone() { : > "$D/cut"; i=0; while [ ! -f "$D/ack" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i + 1)); done; sleep 0.3; }
read -r k mode < "$D/at" 2>/dev/null
[ "$n" = "$k" ] || { [ -n "$SSH_ORIGINAL_COMMAND" ] && exec "${SHELL:-/bin/sh}" -c "$SSH_ORIGINAL_COMMAND"; exit 0; }
: > "$D/fired"
case $mode in
  before) gone ;;
  during) timeout 2 cat > "$D/in"; gone; run < "$D/in" ;;
  midway) timeout 2 cat > "$D/in"; run < "$D/in" 2>/dev/null | { read -r _a; read -r _b; exec 0<&-; gone; } ;;
  after) timeout 2 cat > "$D/in"; run < "$D/in" > "$D/out" 2>&1; gone ;;
  then) : > "$D/cutnext"; run ;;
esac
: > "$D/done"
"#;

pub struct Cut {
    dir: tempfile::TempDir,
    stop: Arc<AtomicBool>,
}

impl Drop for Cut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Cut {
    pub fn new() -> Cut {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // the script runs as the account that logs in
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let script = dir.path().join("cut.sh");
        std::fs::write(&script, SCRIPT.replace("@D@", &dir.path().display().to_string())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        Cut { dir, stop: Arc::default() }
    }

    /// The line for the test sshd's config.
    pub fn force_command(&self) -> String {
        format!("ForceCommand {}/cut.sh", self.dir.path().display())
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    /// Start the relay to the sshd on `to` and give its port.
    pub fn relay(&self, to: u16) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = self.dir.path().to_path_buf();
        let stop = self.stop.clone();
        std::thread::spawn(move || {
            let open: Mutex<Vec<TcpStream>> = Mutex::default();
            while !stop.load(Ordering::SeqCst) {
                let accepted = listener.accept();
                if accepted.is_ok() && dir.join("cutnext").exists() {
                    let _ = std::fs::write(dir.join("cut"), "");
                }
                let cut = dir.join("cut").exists();
                if cut {
                    for s in open.lock().unwrap().drain(..) {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    let _ = std::fs::write(dir.join("ack"), "");
                }
                let Ok((client, _)) = accepted else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                if cut {
                    continue;
                }
                client.set_nonblocking(false).unwrap();
                let Ok(server) = TcpStream::connect(("127.0.0.1", to)) else { continue };
                for (mut from, mut into) in [(client.try_clone().unwrap(), server.try_clone().unwrap()), (server.try_clone().unwrap(), client.try_clone().unwrap())] {
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 16 * 1024];
                        while let Ok(n @ 1..) = from.read(&mut buf) {
                            if into.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = into.shutdown(Shutdown::Write);
                    });
                }
                open.lock().unwrap().extend([client, server]);
            }
        });
        port
    }

    /// Break at the `k`-th command from now.
    pub fn arm(&self, k: usize, at: At) {
        self.clear();
        std::fs::write(self.path("at"), format!("{k} {}\n", format!("{at:?}").to_lowercase())).unwrap();
    }

    fn clear(&self) {
        for f in ["at", "n", "cut", "cutnext", "ack", "fired", "done", "in", "out"] {
            let _ = std::fs::remove_file(self.path(f));
        }
    }

    /// The network is back. Waits for a command that was still running, and says whether the chosen step was reached.
    pub fn heal(&self) -> bool {
        let fired = self.path("fired").exists();
        if fired {
            let start = Instant::now();
            while !self.path("done").exists() && start.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.clear();
        fired
    }
}
