//! The serial console against a real (pseudo-terminal) port with a pretend Cisco switch on the other end.
//! Needs `python3`; skipped where it is missing.

use ess_core::Console;
use ess_ssh::{open_serial, TerminalEvent};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::sync::mpsc::Receiver;

struct Fake {
    child: Child,
    port: String,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fake_switch() -> Option<Fake> {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake_switch.py");
    let mut child = Command::new("python3").arg("-I").arg(script).stdout(Stdio::piped()).spawn().ok()?;
    let mut first = String::new();
    BufReader::new(child.stdout.take()?).read_line(&mut first).ok()?;
    let port = first.trim().to_string();
    port.starts_with("/dev/").then_some(Fake { child, port })
}

fn device(port: &str) -> Console {
    Console { id: "t".into(), name: "sw".into(), port: port.into(), baud: 9600, data_bits: 8, parity: "none".into(), stop_bits: 1, flow: "none".into(), vendor: "cisco".into(), note: String::new() }
}

async fn read_until(rx: &mut Receiver<TerminalEvent>, out: &mut String, needle: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !out.contains(needle) {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(TerminalEvent::Data(d))) => out.push_str(&String::from_utf8_lossy(&d)),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => panic!("never saw {needle:?}; output so far:\n{out:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn typing_goes_to_the_device_and_its_answers_and_prompt_changes_come_back() {
    let Some(f) = fake_switch() else { eprintln!("SKIP: python3 not available"); return };
    let (h, mut rx) = open_serial(&device(&f.port)).unwrap();
    let mut out = String::new();
    read_until(&mut rx, &mut out, "Switch>").await;

    h.write(b"enable\r".to_vec()).await.unwrap();
    read_until(&mut rx, &mut out, "Switch#").await;
    h.write(b"show version\r".to_vec()).await.unwrap();
    read_until(&mut rx, &mut out, "Version 15.0(2)SE11").await;
    h.write(b"conf t\r".to_vec()).await.unwrap();
    read_until(&mut rx, &mut out, "Switch(config)#").await;
    h.write(b"hostname core1\r".to_vec()).await.unwrap();
    read_until(&mut rx, &mut out, "core1(config)#").await;
    h.write(b"bogus\r".to_vec()).await.unwrap();
    read_until(&mut rx, &mut out, "% Invalid input").await;

    h.close().await;
    // the reader notices within its short read timeout and ends the stream with Closed
    let mut closed = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
        if ev == TerminalEvent::Closed {
            closed = true;
            break;
        }
    }
    assert!(closed, "the stream ends with Closed after close()");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_goes_away_ends_the_stream() {
    let Some(f) = fake_switch() else { eprintln!("SKIP: python3 not available"); return };
    let (_h, mut rx) = open_serial(&device(&f.port)).unwrap();
    let mut out = String::new();
    read_until(&mut rx, &mut out, "Switch>").await;
    drop(f); // the "cable is pulled"
    let mut closed = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(8), rx.recv()).await {
        if ev == TerminalEvent::Closed {
            closed = true;
            break;
        }
    }
    assert!(closed, "an unplugged device must end the terminal instead of hanging it");
}

#[tokio::test(flavor = "multi_thread")]
async fn opening_and_closing_many_times_leaves_no_threads_or_files_behind() {
    let Some(f) = fake_switch() else { eprintln!("SKIP: python3 not available"); return };
    let count = |p: &str| std::fs::read_dir(p).unwrap().count();
    let (fds0, thr0) = (count("/proc/self/fd"), count("/proc/self/task"));
    for _ in 0..40 {
        let (h, mut rx) = open_serial(&device(&f.port)).unwrap();
        h.write(b"\r".to_vec()).await.unwrap();
        h.close().await;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            if ev == TerminalEvent::Closed {
                break;
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (fds1, thr1) = (count("/proc/self/fd"), count("/proc/self/task"));
    assert!(fds1 <= fds0 + 2, "files leaked: {fds0} -> {fds1}");
    assert!(thr1 <= thr0 + 2, "threads leaked: {thr0} -> {thr1}");
}
