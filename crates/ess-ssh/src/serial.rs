//! Serial (COM port) consoles: the built-in terminal talking to a switch or router through a cable instead of SSH.
//!
//! The device's bytes come out as the same [`TerminalEvent`]s an SSH shell gives, and keystrokes go back through the
//! same [`TerminalHandle`], so tabs, search, copy/paste and the helper all work unchanged. A serial line has no
//! window size (the device does not care), no login of ours and no key: whatever the device asks for, the person
//! types.

use crate::terminal::{Cmd, TerminalEvent, TerminalHandle};
use ess_core::console::Console;
use ess_core::{Error, Result};
use serde::Serialize;
use serialport::{DataBits, FlowControl, Parity, SerialPort, SerialPortType, StopBits};
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// A port the computer has right now.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SerialPortEntry {
    /// `COM3`, `/dev/ttyUSB0`.
    pub name: String,
    /// What the system knows about it ("USB-SERIAL CH340 (Prolific)"), empty when nothing.
    pub description: String,
}

fn err(e: impl std::fmt::Display) -> Error {
    Error::Remote(format!("serial port: {e}"))
}

/// The serial ports of this computer, sorted so `COM2` comes before `COM10`.
pub fn list_serial_ports() -> Result<Vec<SerialPortEntry>> {
    let mut v: Vec<SerialPortEntry> = serialport::available_ports()
        .map_err(err)?
        .into_iter()
        .map(|p| {
            let description = match p.port_type {
                SerialPortType::UsbPort(u) => [u.manufacturer, u.product].into_iter().flatten().filter(|s| !s.trim().is_empty()).collect::<Vec<_>>().join(" "),
                SerialPortType::BluetoothPort => "Bluetooth".into(),
                SerialPortType::PciPort => "PCI".into(),
                SerialPortType::Unknown => String::new(),
            };
            SerialPortEntry { name: p.port_name, description }
        })
        .collect();
    v.sort_by_key(|p| natural_key(&p.name));
    Ok(v)
}

/// "COM10" -> ("COM", 10) so numbers sort as numbers.
fn natural_key(name: &str) -> (String, u32, String) {
    let digits: String = name.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<Vec<_>>().into_iter().rev().collect();
    let stem = name[..name.len() - digits.len()].to_string();
    (stem, digits.parse().unwrap_or(0), name.to_string())
}

fn builder(c: &Console) -> Result<serialport::SerialPortBuilder> {
    let c = c.checked()?;
    Ok(serialport::new(c.port.clone(), c.baud)
        .data_bits(match c.data_bits {
            5 => DataBits::Five,
            6 => DataBits::Six,
            7 => DataBits::Seven,
            _ => DataBits::Eight,
        })
        .parity(match c.parity.as_str() {
            "odd" => Parity::Odd,
            "even" => Parity::Even,
            _ => Parity::None,
        })
        .stop_bits(if c.stop_bits == 2 { StopBits::Two } else { StopBits::One })
        .flow_control(match c.flow.as_str() {
            "hardware" => FlowControl::Hardware,
            "software" => FlowControl::Software,
            _ => FlowControl::None,
        })
        // short, so the reader thread notices a close request quickly
        .timeout(Duration::from_millis(50)))
}

/// The port the keyboard thread writes to; emptied when the port is closed.
type Writer = Arc<Mutex<Option<Box<dyn SerialPort>>>>;

/// Open the port of a console device. Output arrives as [`TerminalEvent::Data`]; [`TerminalEvent::Closed`] is always last
/// (also when the cable is pulled or the adapter is unplugged).
pub fn open_serial(c: &Console) -> Result<(TerminalHandle, mpsc::Receiver<TerminalEvent>)> {
    let port = builder(c)?.open().map_err(|e| match e.kind {
        // the library reports a failed exclusive lock as "no device"; it means another program (or a not yet closed
        // earlier session) has the port
        serialport::ErrorKind::NoDevice if e.description.contains("exclusive lock") => Error::Remote(format!("port {} is in use by another program (PuTTY, another terminal?) or not allowed", c.port)),
        serialport::ErrorKind::NoDevice | serialport::ErrorKind::Io(ErrorKind::NotFound) => Error::Remote(format!("port {} was not found (is the cable or USB adapter plugged in?)", c.port)),
        serialport::ErrorKind::Io(ErrorKind::PermissionDenied) => Error::Remote(format!("port {} is in use by another program (PuTTY, another terminal?) or not allowed", c.port)),
        _ => err(&e.description),
    })?;
    let mut reader = port.try_clone().map_err(err)?;
    let writer: Writer = Arc::new(Mutex::new(Some(port)));
    let stop = Arc::new(AtomicBool::new(false));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(256);
    let (ev_tx, ev_rx) = mpsc::channel::<TerminalEvent>(256);

    // Device -> screen.
    {
        let (stop, ev_tx, writer) = (stop.clone(), ev_tx.clone(), writer.clone());
        std::thread::Builder::new()
            .name("ess-serial-read".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop.load(Ordering::Relaxed) {
                    match reader.read(&mut buf) {
                        Ok(0) => {}
                        Ok(n) => {
                            if ev_tx.blocking_send(TerminalEvent::Data(buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                        Err(_) => break, // unplugged or the port went away
                    }
                }
                stop.store(true, Ordering::Relaxed);
                // let go of the port *before* saying it is closed: whoever opens it again right away must find it free
                drop(reader);
                if let Ok(mut w) = writer.lock() {
                    w.take();
                }
                let _ = ev_tx.blocking_send(TerminalEvent::Closed);
            })
            .map_err(err)?;
    }

    // Keyboard -> device.
    std::thread::Builder::new()
        .name("ess-serial-write".into())
        .spawn(move || {
            while let Some(cmd) = cmd_rx.blocking_recv() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                match cmd {
                    Cmd::Write(bytes) => {
                        if write_all(&writer, &bytes).is_err() {
                            break;
                        }
                    }
                    Cmd::Break => {
                        if let Ok(g) = writer.lock() {
                            if let Some(p) = g.as_ref() {
                                let _ = p.set_break();
                                std::thread::sleep(Duration::from_millis(300));
                                let _ = p.clear_break();
                            }
                        }
                    }
                    Cmd::Resize(..) => {}
                    Cmd::Close => break,
                }
            }
            stop.store(true, Ordering::Relaxed); // the reader ends within a read timeout and closes the port
        })
        .map_err(err)?;

    Ok((TerminalHandle::from_sender(cmd_tx), ev_rx))
}

/// Write everything, retrying while the line is busy (a device that keeps flow control closed for a moment).
fn write_all(port: &Writer, mut bytes: &[u8]) -> std::io::Result<()> {
    let mut idle = 0;
    while !bytes.is_empty() {
        let r = match port.lock().map_err(|_| std::io::Error::other("port lock poisoned"))?.as_mut() {
            Some(p) => p.write(bytes),
            None => return Err(ErrorKind::BrokenPipe.into()),
        };
        match r {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => {
                bytes = &bytes[n..];
                idle = 0;
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
                idle += 1;
                if idle > 100 {
                    return Err(e); // about 5 s without a single byte going out
                }
            }
            Err(e) => return Err(e),
        }
    }
    match port.lock().map_err(|_| std::io::Error::other("port lock poisoned"))?.as_mut() {
        Some(p) => p.flush(),
        None => Err(ErrorKind::BrokenPipe.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_sort_by_number_not_by_text() {
        let mut v = vec!["COM10", "COM2", "COM1", "/dev/ttyUSB1", "/dev/ttyUSB0", "COM3"];
        v.sort_by_key(|n| natural_key(n));
        assert_eq!(v, ["/dev/ttyUSB0", "/dev/ttyUSB1", "COM1", "COM2", "COM3", "COM10"]);
    }

    #[test]
    fn a_port_that_does_not_exist_says_so() {
        let c = Console { id: "x".into(), name: "x".into(), port: "COM250".into(), baud: 9600, data_bits: 8, parity: "none".into(), stop_bits: 1, flow: "none".into(), vendor: "cisco".into(), note: String::new() };
        let Err(e) = open_serial(&c) else { panic!("opened a port that cannot exist") };
        assert!(e.to_string().contains("COM250"), "{e}");
    }

    #[test]
    fn a_device_that_fails_the_checks_is_not_opened() {
        let c = Console { id: "x".into(), name: "x".into(), port: "/etc/passwd".into(), baud: 9600, data_bits: 8, parity: "none".into(), stop_bits: 1, flow: "none".into(), vendor: "cisco".into(), note: String::new() };
        assert!(open_serial(&c).is_err());
    }
}
