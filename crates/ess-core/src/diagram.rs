//! 구성도: a picture of the user's own network (switches, routers, firewalls, servers…) drawn on a free canvas.
//!
//! It is only notes with a position: names, addresses, memos, how the devices are cabled, and (optionally) the
//! serial settings used to open a switch's console from the picture. No secret belongs in it; a console line has
//! no key and the devices' own passwords are typed at the terminal. Stored with the vault, so it is encrypted
//! and part of a backup. Nothing here is ever sent to a device.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const NODES_MAX: usize = 500;
pub const LINKS_MAX: usize = 1000;
const TEXT_MAX: usize = 120;
const NOTE_MAX: usize = 2000;
/// The canvas is this many units wide/tall; a block outside it is moved back in.
pub const CANVAS_MAX: f64 = 20000.0;
const KINDS: [&str; 9] = ["switch", "router", "firewall", "server", "pc", "ap", "other", "label", "zone"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagNode {
    pub id: String,
    /// `switch`, `router`, `firewall`, `server`, `pc`, `ap`, `other`, `label` (a text on the canvas) or `zone` (a box around devices).
    pub kind: String,
    pub x: f64,
    pub y: f64,
    /// Size of a `zone` box (other kinds have a fixed size).
    #[serde(default)]
    pub w: f64,
    #[serde(default)]
    pub h: f64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub note: String,
    /// Serial console: `COM3` / `/dev/ttyUSB0`, empty = none.
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub baud: u32,
    /// Zone only: blocks lying inside it get the zone's name as part of their 위치 (worked out when shown, never copied).
    #[serde(default)]
    pub sync_location: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagLink {
    pub id: String,
    pub a: String,
    pub b: String,
    #[serde(default)]
    pub a_port: String,
    #[serde(default)]
    pub b_port: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Diagram {
    #[serde(default)]
    pub nodes: Vec<DiagNode>,
    #[serde(default)]
    pub links: Vec<DiagLink>,
    /// The old 스위치 list (콘솔 장비) was turned into blocks once.
    #[serde(default)]
    pub migrated: bool,
}

fn text(s: &str, max: usize, what: &str) -> Result<String> {
    let t = s.trim();
    if t.chars().count() > max || t.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(format!("{what} is too long or has control characters")));
    }
    Ok(t.to_string())
}

fn clamp(v: f64) -> f64 {
    if v.is_finite() { v.clamp(-CANVAS_MAX, CANVAS_MAX) } else { 0.0 }
}

impl Diagram {
    /// Check and tidy everything the screen sent: unknown kinds, duplicate ids, over-long text, a cable to a block
    /// that is gone, a port name that cannot be opened.
    pub fn checked(&self) -> Result<Diagram> {
        if self.nodes.len() > NODES_MAX || self.links.len() > LINKS_MAX {
            return Err(Error::Invalid(format!("at most {NODES_MAX} blocks and {LINKS_MAX} cables")));
        }
        let mut ids = HashSet::new();
        let mut nodes = Vec::new();
        for n in &self.nodes {
            if n.id.is_empty() || n.id.len() > 64 || !n.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || !ids.insert(n.id.clone()) {
                return Err(Error::Invalid("block id is empty, malformed or duplicated".into()));
            }
            if !KINDS.contains(&n.kind.as_str()) {
                return Err(Error::Invalid("unknown block kind".into()));
            }
            let port = text(&n.port, 128, "port")?;
            if !port.is_empty() && !crate::console::port_is_sane(&port) {
                return Err(Error::Invalid("port must look like COM3 or /dev/ttyUSB0".into()));
            }
            let baud = if port.is_empty() { 0 } else if n.baud == 0 { 9600 } else { n.baud };
            if baud != 0 && !(1200..=3_000_000).contains(&baud) {
                return Err(Error::Invalid("baud rate must be between 1200 and 3000000".into()));
            }
            let zone = n.kind == "zone";
            nodes.push(DiagNode {
                id: n.id.clone(),
                kind: n.kind.clone(),
                x: clamp(n.x),
                y: clamp(n.y),
                w: if zone { clamp(n.w).clamp(80.0, 4000.0) } else { 0.0 },
                h: if zone { clamp(n.h).clamp(60.0, 4000.0) } else { 0.0 },
                name: text(&n.name, TEXT_MAX, "name")?,
                ip: text(&n.ip, TEXT_MAX, "address")?,
                model: text(&n.model, TEXT_MAX, "model")?,
                location: text(&n.location, TEXT_MAX, "location")?,
                note: {
                    let t = n.note.trim();
                    if t.chars().count() > NOTE_MAX || t.chars().any(|c| c.is_control() && c != '\n') {
                        return Err(Error::Invalid("note is too long".into()));
                    }
                    t.to_string()
                },
                port,
                baud,
                sync_location: zone && n.sync_location,
            });
        }
        let mut link_ids = HashSet::new();
        let mut links = Vec::new();
        for l in &self.links {
            // a cable to a block that no longer exists is dropped, not an error (the block was deleted)
            if !ids.contains(&l.a) || !ids.contains(&l.b) || l.a == l.b {
                continue;
            }
            if l.id.is_empty() || l.id.len() > 64 || !l.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || !link_ids.insert(l.id.clone()) {
                return Err(Error::Invalid("cable id is empty, malformed or duplicated".into()));
            }
            links.push(DiagLink { id: l.id.clone(), a: l.a.clone(), b: l.b.clone(), a_port: text(&l.a_port, 40, "port name")?, b_port: text(&l.b_port, 40, "port name")?, note: text(&l.note, TEXT_MAX, "cable note")? });
        }
        Ok(Diagram { nodes, links, migrated: self.migrated })
    }

    /// Add what a backup has and this diagram does not (by id); a cable only when both of its ends are here.
    pub fn merge_from(&mut self, other: Diagram) -> usize {
        let mut added = 0;
        let mut have: HashSet<String> = self.nodes.iter().map(|n| n.id.clone()).collect();
        for n in other.nodes {
            if self.nodes.len() >= NODES_MAX {
                break;
            }
            if have.insert(n.id.clone()) {
                self.nodes.push(n);
                added += 1;
            }
        }
        let have_links: HashSet<String> = self.links.iter().map(|l| l.id.clone()).collect();
        for l in other.links {
            if self.links.len() >= LINKS_MAX {
                break;
            }
            if !have_links.contains(&l.id) && have.contains(&l.a) && have.contains(&l.b) && !self.links.iter().any(|x| x.id == l.id) {
                self.links.push(l);
            }
        }
        if other.migrated {
            self.migrated = true;
        }
        added
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, kind: &str) -> DiagNode {
        DiagNode { id: id.into(), kind: kind.into(), x: 10.0, y: 20.0, w: 0.0, h: 0.0, name: " SW1 ".into(), ip: "10.0.0.2".into(), model: String::new(), location: String::new(), note: String::new(), port: String::new(), baud: 0, sync_location: false }
    }

    #[test]
    fn a_drawing_is_tidied_and_a_cable_to_a_deleted_block_is_dropped() {
        let d = Diagram { nodes: vec![node("a", "switch"), node("b", "firewall")], links: vec![DiagLink { id: "l1".into(), a: "a".into(), b: "b".into(), a_port: "Gi0/24".into(), b_port: String::new(), note: String::new() }, DiagLink { id: "l2".into(), a: "a".into(), b: "gone".into(), a_port: String::new(), b_port: String::new(), note: String::new() }], migrated: false };
        let c = d.checked().unwrap();
        assert_eq!(c.nodes[0].name, "SW1");
        assert_eq!(c.links.len(), 1);
    }

    #[test]
    fn bad_input_is_refused() {
        let mut d = Diagram { nodes: vec![node("a", "switch")], ..Default::default() };
        d.nodes[0].kind = "toaster".into();
        assert!(d.checked().is_err());
        let mut d = Diagram { nodes: vec![node("a", "switch"), node("a", "router")], ..Default::default() };
        assert!(d.checked().is_err(), "duplicate id");
        d.nodes[1].id = "b c".into();
        assert!(d.checked().is_err(), "id with a space");
        let mut d = Diagram { nodes: vec![node("a", "switch")], ..Default::default() };
        d.nodes[0].port = "/etc/passwd".into();
        assert!(d.checked().is_err());
        d.nodes[0].port = "COM3".into();
        let c = d.checked().unwrap();
        assert_eq!(c.nodes[0].baud, 9600, "default speed when a port is set");
        d.nodes[0].x = f64::NAN;
        d.nodes[0].y = 1e12;
        let c = d.checked().unwrap();
        assert_eq!((c.nodes[0].x, c.nodes[0].y), (0.0, CANVAS_MAX));
    }

    #[test]
    fn merging_a_backup_adds_only_what_is_new() {
        let mut mine = Diagram { nodes: vec![node("a", "switch")], ..Default::default() };
        let theirs = Diagram { nodes: vec![node("a", "router"), node("b", "server")], links: vec![DiagLink { id: "l".into(), a: "a".into(), b: "b".into(), a_port: String::new(), b_port: String::new(), note: String::new() }], migrated: true };
        assert_eq!(mine.merge_from(theirs), 1);
        assert_eq!(mine.nodes.len(), 2);
        assert_eq!(mine.nodes[0].kind, "switch", "an existing block is not overwritten");
        assert_eq!(mine.links.len(), 1);
        assert!(mine.migrated);
    }
}
