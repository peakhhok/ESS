//! A small, vendor-neutral practice network for the "네트워크 연습" page: devices with the settings a
//! person types into a (simulated) switch or router console, and a calculation of where a packet goes
//! with those settings. It is not an emulator of any real operating system: no packets are sent, the
//! path is worked out from the configuration, and the answer is "reached" or "dropped here, because …".
//!
//! Stage 1 knows VLANs, access/trunk ports, shutdown, routed ports, SVIs, `ip routing`, static routes
//! and host gateways. Spanning tree, ACLs, NAT and dynamic routing are not modelled (topologies must be
//! loop-free). Command syntax lives in per-vendor modules (`cisco`), the model and `reach` are shared.

pub mod cisco;
pub mod reach;
pub mod practice;
pub mod scenarios;


use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

// ---- addresses --------------------------------------------------------------------------------

pub fn parse_ip(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for p in parts {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        v = (v << 8) | n;
    }
    Some(v)
}

pub fn fmt_ip(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255)
}

/// `255.255.255.0` → 24 (only contiguous masks).
pub fn mask_len(s: &str) -> Option<u8> {
    let m = parse_ip(s)?;
    let l = m.leading_ones() as u8;
    let expect = if l == 0 { 0 } else { !0u32 << (32 - l as u32) };
    (m == expect).then_some(l)
}

pub fn mask_str(len: u8) -> String {
    fmt_ip(if len == 0 { 0 } else { !0u32 << (32 - len as u32) })
}

pub fn in_subnet(ip: u32, net: u32, len: u8) -> bool {
    let m = if len == 0 { 0 } else { !0u32 << (32 - len as u32) };
    ip & m == net & m
}

// ---- port names -------------------------------------------------------------------------------

/// `gi0/1`, `g0/1`, `GigabitEthernet0/1`, `fa0/1`, `eth0` → the full name.
pub fn canon_port(s: &str) -> Option<String> {
    let s = s.trim();
    let at = s.find(|c: char| c.is_ascii_digit())?;
    let (prefix, rest) = s.split_at(at);
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit() || c == '/' || c == '.') {
        return None;
    }
    let p = prefix.trim().to_ascii_lowercase();
    if p.is_empty() {
        return None;
    }
    let full = if "gigabitethernet".starts_with(&p) {
        "GigabitEthernet"
    } else if p.len() >= 2 && "fastethernet".starts_with(&p) {
        "FastEthernet"
    } else if p.len() >= 2 && "tengigabitethernet".starts_with(&p) {
        "TenGigabitEthernet"
    } else if p.len() >= 3 && "ethernet".starts_with(&p) {
        "Ethernet"
    } else {
        return None;
    };
    Some(format!("{full}{rest}"))
}

pub fn short_port(name: &str) -> String {
    for (long, short) in [("TenGigabitEthernet", "Te"), ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("Ethernet", "Eth")] {
        if let Some(rest) = name.strip_prefix(long) {
            return format!("{short}{rest}");
        }
    }
    name.to_string()
}

// ---- the model --------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Switch,
    Router,
    Host,
}

/// One port with the settings kept separately like a real configuration (a port that is switched
/// between access and trunk keeps both sets of values).
#[derive(Clone, Debug, Serialize)]
pub struct Port {
    pub name: String,
    pub shutdown: bool,
    /// `no switchport`: a routed port (routers and hosts are always routed).
    pub routed: bool,
    pub trunk: bool,
    pub access_vlan: u16,
    pub native: u16,
    /// `None` = all VLANs.
    pub allowed: Option<BTreeSet<u16>>,
    pub ip: Option<(u32, u8)>,
    pub description: String,
}

impl Port {
    pub fn new(name: &str, routed: bool, shutdown: bool) -> Port {
        Port { name: name.into(), shutdown, routed, trunk: false, access_vlan: 1, native: 1, allowed: None, ip: None, description: String::new() }
    }
    pub fn allows(&self, vlan: u16) -> bool {
        self.allowed.as_ref().map_or(true, |s| s.contains(&vlan))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Svi {
    pub ip: Option<(u32, u8)>,
    pub shutdown: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Route {
    pub net: u32,
    pub len: u8,
    pub next_hop: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct Device {
    pub name: String,
    pub hostname: String,
    pub kind: Kind,
    pub model: String,
    pub ports: Vec<Port>,
    pub vlans: BTreeMap<u16, String>,
    pub svis: BTreeMap<u16, Svi>,
    pub routes: Vec<Route>,
    /// Hosts: the default gateway. Switches: `ip default-gateway` (management only).
    pub gateway: Option<u32>,
    pub ip_routing: bool,
}

impl Device {
    fn base(name: &str, kind: Kind, model: &str) -> Device {
        let mut vlans = BTreeMap::new();
        if kind == Kind::Switch {
            vlans.insert(1, "default".to_string());
        }
        Device { name: name.into(), hostname: name.into(), kind, model: model.into(), ports: Vec::new(), vlans, svis: BTreeMap::new(), routes: Vec::new(), gateway: None, ip_routing: kind == Kind::Router }
    }
    /// A layer-2 switch whose ports are access ports in VLAN 1, all up.
    pub fn switch(name: &str, model: &str, ports: &[&str]) -> Device {
        let mut d = Device::base(name, Kind::Switch, model);
        d.ports = ports.iter().map(|p| Port::new(p, false, false)).collect();
        d
    }
    /// A router: routed ports, shut down until `no shutdown` like the real thing (`up` lists the ones already up).
    pub fn router(name: &str, model: &str, ports: &[&str]) -> Device {
        let mut d = Device::base(name, Kind::Router, model);
        d.ports = ports.iter().map(|p| Port::new(p, true, true)).collect();
        d
    }
    pub fn host(name: &str, ip: &str, len: u8, gw: Option<&str>) -> Device {
        let mut d = Device::base(name, Kind::Host, "PC");
        let mut p = Port::new("Ethernet0", true, false);
        p.ip = parse_ip(ip).map(|i| (i, len));
        d.ports.push(p);
        d.gateway = gw.and_then(parse_ip);
        d
    }
    pub fn port(&self, name: &str) -> Option<&Port> {
        self.ports.iter().find(|p| p.name == name)
    }
    pub fn port_mut(&mut self, name: &str) -> Option<&mut Port> {
        self.ports.iter_mut().find(|p| p.name == name)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Link {
    pub a: (String, String),
    pub b: (String, String),
}

#[derive(Clone, Debug, Serialize)]
pub struct Lab {
    pub devices: Vec<Device>,
    pub links: Vec<Link>,
}

impl Lab {
    pub fn new() -> Lab {
        Lab { devices: Vec::new(), links: Vec::new() }
    }
    pub fn add(&mut self, d: Device) -> &mut Lab {
        self.devices.push(d);
        self
    }
    /// `connect("SW1", "Gi0/1", "PC-A", "eth0")` (port names may be short).
    pub fn connect(&mut self, a: &str, ap: &str, b: &str, bp: &str) -> &mut Lab {
        let ap = canon_port(ap).unwrap_or_else(|| ap.to_string());
        let bp = canon_port(bp).unwrap_or_else(|| bp.to_string());
        self.links.push(Link { a: (a.into(), ap), b: (b.into(), bp) });
        self
    }
    pub fn dev(&self, name: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.name == name)
    }
    pub fn dev_mut(&mut self, name: &str) -> Option<&mut Device> {
        self.devices.iter_mut().find(|d| d.name == name)
    }
    /// What the cable on `dev`'s `port` leads to.
    pub fn peer(&self, dev: &str, port: &str) -> Option<(&str, &str)> {
        self.links.iter().find_map(|l| {
            if l.a.0 == dev && l.a.1 == port {
                Some((l.b.0.as_str(), l.b.1.as_str()))
            } else if l.b.0 == dev && l.b.1 == port {
                Some((l.a.0.as_str(), l.a.1.as_str()))
            } else {
                None
            }
        })
    }
}

impl Default for Lab {
    fn default() -> Self {
        Lab::new()
    }
}
