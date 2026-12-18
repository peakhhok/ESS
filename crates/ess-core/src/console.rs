//! 콘솔 장비: a switch or router reached through a serial (COM) port instead of SSH.
//!
//! Kept next to the servers in the vault, but as its own list: nothing that talks SSH (security checks, folders,
//! status, forwards…) ever sees a console device. Only the terminal can open one. There is no secret in it: a
//! serial line has no key, and the device's own passwords are typed by the person at the terminal.

use crate::error::{Error, Result};
use crate::model::{new_id, VaultData};
use serde::{Deserialize, Serialize};

/// Most devices kept.
pub const CONSOLES_MAX: usize = 200;
/// Longest name / note (characters).
pub const CONSOLE_NAME_MAX: usize = 80;
pub const CONSOLE_NOTE_MAX: usize = 500;

/// One console device and how to talk to it. The defaults are what a Cisco console uses: 9600 baud, 8 data bits,
/// no parity, 1 stop bit, no flow control ("9600 8N1").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Console {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// The port: `COM3` on Windows, `/dev/ttyUSB0` on Linux.
    pub port: String,
    #[serde(default = "d_baud")]
    pub baud: u32,
    #[serde(default = "d_data")]
    pub data_bits: u8,
    /// `none`, `odd` or `even`.
    #[serde(default = "d_none")]
    pub parity: String,
    #[serde(default = "d_stop")]
    pub stop_bits: u8,
    /// `none`, `hardware` (RTS/CTS) or `software` (XON/XOFF).
    #[serde(default = "d_none")]
    pub flow: String,
    /// What kind of device, so the terminal helper knows which commands to suggest. `cisco` for now; `""` = none.
    #[serde(default = "d_vendor")]
    pub vendor: String,
    #[serde(default)]
    pub note: String,
}

fn d_baud() -> u32 { 9600 }
fn d_data() -> u8 { 8 }
fn d_stop() -> u8 { 1 }
fn d_none() -> String { "none".into() }
fn d_vendor() -> String { "cisco".into() }

/// The baud rates a console line is realistically set to.
pub const BAUDS: [u32; 11] = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];

fn clean(s: &str, max: usize) -> Option<String> {
    let t = s.trim();
    (!t.is_empty() && t.chars().count() <= max && !t.chars().any(|c| c.is_control())).then(|| t.to_string())
}

/// A port name the operating system can have: `COM1`…`COM256` (also `\\.\COM10`), or a path under `/dev/`.
pub fn port_is_sane(p: &str) -> bool {
    if p.chars().any(|c| c.is_control()) {
        return false;
    }
    let p = p.trim();
    if p.is_empty() || p.chars().count() > 128 {
        return false;
    }
    let com = p.strip_prefix("\\\\.\\").unwrap_or(p);
    if let Some(n) = com.strip_prefix("COM").or_else(|| com.strip_prefix("com")) {
        return !n.is_empty() && n.len() <= 3 && n.chars().all(|c| c.is_ascii_digit()) && n.parse::<u16>().is_ok_and(|n| n >= 1);
    }
    p.starts_with("/dev/") && !p.contains("..")
}

impl Console {
    /// Check every field; returns the device with the text fields trimmed.
    pub fn checked(&self) -> Result<Console> {
        let bad = |m: &str| Error::Invalid(m.into());
        let name = clean(&self.name, CONSOLE_NAME_MAX).ok_or_else(|| bad("name must be 1-80 characters without control characters"))?;
        if !port_is_sane(&self.port) {
            return Err(bad("port must look like COM3 or /dev/ttyUSB0"));
        }
        if !(1200..=3_000_000).contains(&self.baud) {
            return Err(bad("baud rate must be between 1200 and 3000000"));
        }
        if !(5..=8).contains(&self.data_bits) {
            return Err(bad("data bits must be 5-8"));
        }
        if !matches!(self.stop_bits, 1 | 2) {
            return Err(bad("stop bits must be 1 or 2"));
        }
        if !matches!(self.parity.as_str(), "none" | "odd" | "even") {
            return Err(bad("parity must be none, odd or even"));
        }
        if !matches!(self.flow.as_str(), "none" | "hardware" | "software") {
            return Err(bad("flow control must be none, hardware or software"));
        }
        if !matches!(self.vendor.as_str(), "" | "cisco") {
            return Err(bad("unknown device type"));
        }
        let note = self.note.trim().to_string();
        if note.chars().count() > CONSOLE_NOTE_MAX || note.chars().any(|c| c.is_control() && c != '\n') {
            return Err(bad("note is too long"));
        }
        Ok(Console { id: self.id.clone(), name, port: self.port.trim().to_string(), note, ..self.clone() })
    }
}

impl VaultData {
    /// Add (empty `id`) or change a console device. Returns it as stored.
    pub fn save_console(&mut self, c: &Console) -> Result<Console> {
        let mut c = c.checked()?;
        if c.id.is_empty() {
            if self.consoles.len() >= CONSOLES_MAX {
                return Err(Error::Invalid(format!("at most {CONSOLES_MAX} console devices")));
            }
            c.id = new_id();
            self.consoles.push(c.clone());
        } else {
            let slot = self.consoles.iter_mut().find(|x| x.id == c.id).ok_or_else(|| Error::Invalid("no such console device".into()))?;
            *slot = c.clone();
        }
        Ok(c)
    }

    pub fn delete_console(&mut self, id: &str) {
        self.consoles.retain(|c| c.id != id);
    }

    pub fn console(&self, id: &str) -> Option<&Console> {
        self.consoles.iter().find(|c| c.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one() -> Console {
        Console { id: String::new(), name: "  core-sw1 ".into(), port: "COM3".into(), baud: 9600, data_bits: 8, parity: "none".into(), stop_bits: 1, flow: "none".into(), vendor: "cisco".into(), note: String::new() }
    }

    #[test]
    fn ports_are_com_numbers_or_dev_paths_only() {
        for ok in ["COM1", "COM3", "com12", "COM256", "\\\\.\\COM10", "/dev/ttyUSB0", "/dev/cu.usbserial-1410"] {
            assert!(port_is_sane(ok), "{ok}");
        }
        for bad in ["", "COM", "COM0", "COM1000", "COMx", "LPT1", "/etc/passwd", "/dev/../etc/passwd", "COM3\n", "C:\\x", "//host/share", "-oProxyCommand=x"] {
            assert!(!port_is_sane(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_device_is_added_changed_and_removed_with_defaults_of_a_cisco_console() {
        let mut d = VaultData::default();
        let a = d.save_console(&one()).unwrap();
        assert_eq!((a.name.as_str(), a.baud, a.data_bits, a.parity.as_str(), a.stop_bits, a.flow.as_str()), ("core-sw1", 9600, 8, "none", 1, "none"));
        assert!(!a.id.is_empty());
        let mut b = a.clone();
        b.baud = 115200;
        b.port = "COM7".into();
        d.save_console(&b).unwrap();
        assert_eq!((d.consoles.len(), d.consoles[0].baud, d.consoles[0].port.as_str()), (1, 115200, "COM7"));
        let mut missing = a.clone();
        missing.id = "nope".into();
        assert!(d.save_console(&missing).is_err());
        d.delete_console(&a.id);
        assert!(d.consoles.is_empty());
    }

    #[test]
    fn nonsense_values_are_refused() {
        let mut d = VaultData::default();
        for f in [
            (|c: &mut Console| c.name = " ".into()) as fn(&mut Console),
            |c| c.port = "/etc/shadow".into(),
            |c| c.baud = 50,
            |c| c.data_bits = 9,
            |c| c.stop_bits = 3,
            |c| c.parity = "mark".into(),
            |c| c.flow = "dtr".into(),
            |c| c.vendor = "../x".into(),
            |c| c.name = "a\u{7}b".into(),
        ] {
            let mut c = one();
            f(&mut c);
            assert!(d.save_console(&c).is_err(), "{c:?}");
        }
        assert!(d.consoles.is_empty());
    }

    #[test]
    fn a_vault_without_console_devices_still_loads() {
        let d: VaultData = serde_json::from_str("{\"servers\":[]}").unwrap();
        assert!(d.consoles.is_empty());
        let c: Console = serde_json::from_str("{\"name\":\"x\",\"port\":\"COM2\"}").unwrap();
        assert_eq!((c.baud, c.vendor.as_str()), (9600, "cisco"));
    }
}
