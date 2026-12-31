//! The connection to a Windows server is lost in the middle of a change, at every WinRM request: the server must stay
//! reachable, and what ESS says must match what the server has. Needs a real Windows machine (CI runner, see ci.yml):
//! `ESS_WINRM_TEST_{ADDR,USER,PASSWORD}` and `ESS_WINRM_TEST_FIX=1`.

use crate::sshd::{ChangeOutcome, ChangeReport};
use crate::winfw::WinFwAction;
use ess_core::winrm::{run_script, trust_host, WINRM_PORT};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// The request never reaches the server.
    Before,
    /// The server gets the request and acts; its answer is lost.
    After,
}

#[derive(Default)]
struct Plan {
    at: Option<(usize, At)>,
    seen: usize,
    cut: bool,
    fired: bool,
}

/// Between ESS and WinRM. The messages are encrypted, but each one starts with a readable `POST /wsman` line.
struct Relay {
    port: u16,
    plan: Arc<Mutex<Plan>>,
    listening: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Relay {
    fn new(addr: &str) -> Relay {
        let first = TcpListener::bind((addr, 0)).unwrap();
        let port = first.local_addr().unwrap().port();
        let (plan, listening, stop) = (Arc::new(Mutex::new(Plan::default())), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (p, l, s, addr) = (plan.clone(), listening.clone(), stop.clone(), addr.to_string());
        std::thread::spawn(move || {
            let mut listener = Some(first);
            while !s.load(Ordering::SeqCst) {
                // while the connection is "gone", nothing listens: a new connection is refused, as with no network
                if p.lock().unwrap().cut {
                    listener = None;
                } else if listener.is_none() {
                    listener = TcpListener::bind((addr.as_str(), port)).ok();
                }
                l.store(listener.is_some(), Ordering::SeqCst);
                let accepted = listener.as_ref().and_then(|x| {
                    x.set_nonblocking(true).ok()?;
                    x.accept().ok()
                });
                let Some((client, _)) = accepted else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let Ok(server) = TcpStream::connect((addr.as_str(), WINRM_PORT)) else { continue };
                pump(client, server, p.clone());
            }
        });
        Relay { port, plan, listening, stop }
    }

    fn arm(&self, k: usize, at: At) {
        *self.plan.lock().unwrap() = Plan { at: Some((k, at)), ..Plan::default() };
    }

    /// The network goes away now.
    fn cut_now(&self) {
        let mut p = self.plan.lock().unwrap();
        p.cut = true;
        p.fired = true;
    }

    /// The network is back. Says whether the chosen request was reached.
    fn heal(&self) -> bool {
        let fired = std::mem::take(&mut *self.plan.lock().unwrap()).fired;
        let start = Instant::now();
        while !self.listening.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        fired
    }
}

fn pump(client: TcpStream, server: TcpStream, plan: Arc<Mutex<Plan>>) {
    client.set_nonblocking(false).unwrap();
    let swallow = Arc::new(AtomicBool::new(false));
    for to_server in [true, false] {
        let (mut from, mut into) = if to_server { (client.try_clone().unwrap(), server.try_clone().unwrap()) } else { (server.try_clone().unwrap(), client.try_clone().unwrap()) };
        let (plan, swallow) = (plan.clone(), swallow.clone());
        std::thread::spawn(move || {
            from.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if plan.lock().unwrap().cut {
                    break;
                }
                let n = match from.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                    Err(_) => break,
                };
                if to_server {
                    let requests = buf[..n].windows(11).filter(|w| w == b"POST /wsman").count();
                    let mut p = plan.lock().unwrap();
                    p.seen += requests;
                    if let Some((k, at)) = p.at {
                        if requests > 0 && p.seen >= k && !p.fired {
                            p.fired = true;
                            match at {
                                At::Before => {
                                    p.cut = true;
                                    break;
                                }
                                At::After => swallow.store(true, Ordering::SeqCst),
                            }
                        }
                    }
                } else if swallow.load(Ordering::SeqCst) {
                    plan.lock().unwrap().cut = true;
                    break;
                }
                if into.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = from.shutdown(Shutdown::Both);
            let _ = into.shutdown(Shutdown::Both);
        });
    }
}

struct Win {
    addr: String,
    user: String,
    password: String,
}

impl Win {
    fn new() -> Option<Win> {
        if std::env::var("ESS_WINRM_TEST_FIX").as_deref() != Ok("1") {
            return None;
        }
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let w = Win { addr: env("ESS_WINRM_TEST_ADDR"), user: env("ESS_WINRM_TEST_USER"), password: env("ESS_WINRM_TEST_PASSWORD") };
        trust_host(&w.addr).unwrap();
        Some(w)
    }

    /// Straight to the server, not through the relay.
    fn run(&self, script: &str) -> Value {
        run_script(&self.addr, &self.user, &self.password, script).unwrap_or_else(|e| panic!("{e:?}"))
    }
}

/// Break `change` at every request, and judge each time. `judge` reads the server and says what is wrong, if anything.
fn every_cut(relay: &Relay, reset: impl Fn(), change: impl Fn() -> Result<ChangeReport, String>, judge: impl Fn(&Result<ChangeReport, String>) -> (String, Option<&'static str>)) {
    let mut wrong = Vec::new();
    let mut cuts = 0;
    // one half per CI job (ESS_CUT_AT): a cut request can leave the client waiting its full three minutes
    let halves: &[At] = match std::env::var("ESS_CUT_AT").as_deref() {
        Ok("before") => &[At::Before],
        Ok("after") => &[At::After],
        _ => &[At::Before, At::After],
    };
    for &at in halves {
        for k in 1..40 {
            reset();
            relay.arm(k, at);
            let r = change();
            if !relay.heal() {
                break;
            }
            cuts += 1;
            // a script the server already has goes on by itself
            std::thread::sleep(Duration::from_secs(8));
            let (state, bad) = judge(&r);
            let told = r.map(|r| (r.outcome, r.detail.replace('\n', " / ")));
            println!("{at:?} request {k}: {state}; ESS says {told:?}");
            if let Some(bad) = bad {
                wrong.push(format!("{at:?} request {k}: {bad} ({state}), ESS says {told:?}"));
            }
        }
    }
    assert!(cuts >= 8, "the connection was only cut {cuts} times");
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
#[ignore = "changes the firewall of the machine it runs on"]
fn a_connection_lost_during_a_windows_firewall_change() {
    let Some(w) = Win::new() else { return };
    let relay = Relay::new(&w.addr);
    let clean = || {
        w.run("Get-ScheduledTask -TaskName 'ESS-FirewallRestore-*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
Get-NetFirewallRule -DisplayName 'ESS allow TCP 8123' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
@{} | ConvertTo-Json -Compress");
    };
    let action = WinFwAction::Add { allow: true, proto: "tcp".into(), ports: "8123".into(), from: String::new() };
    every_cut(
        &relay,
        clean,
        || crate::winfw::change_on(relay.port, &w.addr, &w.user, &w.password, &action),
        |r| {
            let v = w.run("@{ rule = @(Get-NetFirewallRule -DisplayName 'ESS allow TCP 8123' -ErrorAction SilentlyContinue).Count; task = @(Get-ScheduledTask -TaskName 'ESS-FirewallRestore-*' -ErrorAction SilentlyContinue).Count } | ConvertTo-Json -Compress");
            let (there, armed) = (v["rule"].as_u64() > Some(0), v["task"].as_u64() > Some(0));
            let kept = there && !armed;
            let bad = match r {
                Ok(r) if r.outcome == ChangeOutcome::Applied && !kept => Some("told it was done"),
                Ok(r) if r.outcome == ChangeOutcome::NotApplied && there => Some("told nothing changed"),
                Ok(r) if r.outcome == ChangeOutcome::RolledBack && kept => Some("told it is undone, but it stays"),
                Ok(r) if r.outcome == ChangeOutcome::AutoRestorePending && kept && !r.detail.contains("확정 전에 끊겼다면") => Some("told it will be undone, but it stays"),
                _ => None,
            };
            (format!("rule={there} restore armed={armed}"), bad)
        },
    );
    clean();
}

#[test]
#[ignore = "changes the settings of the machine it runs on"]
fn a_connection_lost_during_a_windows_report_fix() {
    let Some(w) = Win::new() else { return };
    let relay = Relay::new(&w.addr);
    // W-56 writes two values, one after the other
    let key = r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    let read = format!("$p = Get-ItemProperty -LiteralPath '{key}'\n@{{ a = $p.EnableForcedLogoff; b = $p.AutoDisconnect }} | ConvertTo-Json -Compress");
    let reset = || {
        w.run(&format!("Set-ItemProperty -LiteralPath '{key}' -Name EnableForcedLogoff -Value 0 -Type DWord\nSet-ItemProperty -LiteralPath '{key}' -Name AutoDisconnect -Value 30 -Type DWord\n@{{}} | ConvertTo-Json -Compress"));
    };
    let before = w.run(&read);
    let args = vec!["W-56".to_string()];
    every_cut(
        &relay,
        reset,
        || crate::winfix::fix_on(relay.port, &w.addr, &w.user, &w.password, &args),
        |r| {
            let v = w.run(&read);
            let (a, b) = (v["a"].as_i64() == Some(1), v["b"].as_i64() == Some(15));
            let bad = match r {
                _ if a != b => Some("only half of the fix is there"),
                Ok(r) if r.outcome == ChangeOutcome::Applied && !(a && b) => Some("told it was done"),
                Ok(r) if matches!(r.outcome, ChangeOutcome::NotApplied | ChangeOutcome::RolledBack) && (a || b) => Some("told nothing changed"),
                _ => None,
            };
            (format!("forced logoff set={a} idle time set={b}"), bad)
        },
    );
    let restore = |name: &str, v: &Value| match v.as_i64() {
        Some(n) => format!("Set-ItemProperty -LiteralPath '{key}' -Name {name} -Value {n} -Type DWord"),
        None => format!("Remove-ItemProperty -LiteralPath '{key}' -Name {name} -ErrorAction SilentlyContinue"),
    };
    w.run(&format!("{}\n{}\n@{{}} | ConvertTo-Json -Compress", restore("EnableForcedLogoff", &before["a"]), restore("AutoDisconnect", &before["b"])));
}

/// ESS's changes are one script each. When the network goes while it runs, the server must finish it (or the firewall
/// and fix scripts would be left half done).
#[test]
#[ignore = "needs a real Windows server"]
fn a_windows_server_finishes_the_script_when_the_connection_is_lost() {
    let Some(w) = Win::new() else { return };
    let relay = Relay::new(&w.addr);
    let dir = r"$env:SystemRoot\Temp";
    let reset = format!("Remove-Item -Path \"{dir}\\ess-cut-*\" -Force -ErrorAction SilentlyContinue\n@{{}} | ConvertTo-Json -Compress");
    let seen = format!("@{{ a = (Test-Path \"{dir}\\ess-cut-a\"); b = (Test-Path \"{dir}\\ess-cut-b\") }} | ConvertTo-Json -Compress");
    // long enough that the client has given up, or is well into trying again, before the second half
    for pause in [20, 150, 300] {
        w.run(&reset);
        let script = format!("Set-Content -Path \"{dir}\\ess-cut-a\" -Value 1\nStart-Sleep -Seconds {pause}\nSet-Content -Path \"{dir}\\ess-cut-b\" -Value 1\n@{{ ok = $true }} | ConvertTo-Json -Compress");
        let (port, addr, user, password) = (relay.port, w.addr.clone(), w.user.clone(), w.password.clone());
        relay.arm(usize::MAX, At::Before);
        let start = Instant::now();
        let running = std::thread::spawn(move || ess_core::winrm::run_script_on(&addr, port, &user, &password, &script));
        while w.run(&seen)["a"] != true {
            assert!(start.elapsed() < Duration::from_secs(60), "the script never started");
            std::thread::sleep(Duration::from_millis(500));
        }
        relay.cut_now();
        let answer = running.join().unwrap();
        println!("pause {pause}s: ESS got {answer:?} after {:?}", start.elapsed());
        std::thread::sleep(Duration::from_secs(pause).saturating_sub(start.elapsed()) + Duration::from_secs(15));
        relay.heal();
        let v = w.run(&seen);
        println!("pause {pause}s: second half done: {}", v["b"]);
        assert_eq!(v["b"], true, "the server stopped the script halfway ({pause}s)");
    }
    w.run(&reset);
}
