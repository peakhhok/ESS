//! One running exercise: the lab, a console session per device, and the pieces the screen needs.

use super::cisco::{CommandList, Completion, Session};
use super::scenarios::{self, Def, GoalResult};
use super::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct ExerciseInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub story: &'static str,
}

#[derive(Serialize)]
pub struct DeviceView {
    pub name: String,
    pub kind: &'static str,
    pub model: String,
    /// "Gi0/1 → PC-A" per cable, or the host's own address.
    pub lines: Vec<String>,
    pub console: bool,
}

#[derive(Serialize)]
pub struct Started {
    pub id: &'static str,
    pub title: &'static str,
    pub story: &'static str,
    pub devices: Vec<DeviceView>,
    pub goals: Vec<&'static str>,
    pub prompts: BTreeMap<String, String>,
}

#[derive(Serialize)]
pub struct Reply {
    pub out: String,
    pub prompt: String,
}

#[derive(Serialize)]
pub struct Solution {
    pub device: &'static str,
    pub commands: Vec<&'static str>,
}

/// One cable as the map draws it: both ends with the setting that matters there (an address, `VLAN 10`, `트렁크`, `꺼짐`).
#[derive(Serialize)]
pub struct LinkView {
    pub a: String,
    pub ap: String,
    pub a_note: String,
    pub b: String,
    pub bp: String,
    pub b_note: String,
    /// One of the two ports is shut down: nothing crosses this cable.
    pub down: bool,
}

#[derive(Serialize)]
pub struct Graph {
    pub links: Vec<LinkView>,
}

pub struct Practice {
    def: &'static Def,
    lab: Lab,
    sessions: BTreeMap<String, Session>,
}

pub fn list() -> Vec<ExerciseInfo> {
    scenarios::ALL.iter().map(|d| ExerciseInfo { id: d.id, title: d.title, story: d.story }).collect()
}

impl Practice {
    pub fn start(id: &str) -> Option<Practice> {
        let def = scenarios::find(id)?;
        let lab = (def.build)();
        let sessions = def.consoles.iter().map(|c| (c.to_string(), Session::new(c))).collect();
        Some(Practice { def, lab, sessions })
    }

    pub fn info(&self) -> Started {
        let devices = self
            .lab
            .devices
            .iter()
            .map(|d| {
                let mut lines = Vec::new();
                match d.kind {
                    Kind::Host => {
                        if let Some((ip, len)) = d.ports.first().and_then(|p| p.ip) {
                            lines.push(format!("주소 {}/{}", fmt_ip(ip), len));
                        }
                        if let Some(g) = d.gateway {
                            lines.push(format!("게이트웨이 {}", fmt_ip(g)));
                        }
                        if let Some((o, op)) = d.ports.first().and_then(|p| self.lab.peer(&d.name, &p.name)) {
                            lines.push(format!("연결: {} {}", o, short_port(op)));
                        }
                    }
                    _ => {
                        for p in &d.ports {
                            if let Some((o, _)) = self.lab.peer(&d.name, &p.name) {
                                lines.push(format!("{} → {}", short_port(&p.name), o));
                            }
                        }
                    }
                }
                DeviceView {
                    name: d.name.clone(),
                    kind: match d.kind {
                        Kind::Switch => "switch",
                        Kind::Router => "router",
                        Kind::Host => "host",
                    },
                    model: d.model.clone(),
                    lines,
                    console: self.sessions.contains_key(&d.name),
                }
            })
            .collect();
        Started {
            id: self.def.id,
            title: self.def.title,
            story: self.def.story,
            devices,
            goals: self.def.goals.iter().map(|g| g.label).collect(),
            prompts: self.sessions.iter().map(|(n, s)| (n.clone(), s.prompt(&self.lab))).collect(),
        }
    }

    /// The cables with their current settings (changes with every command typed).
    pub fn graph(&self) -> Graph {
        let note = |dev: &str, port: &str| -> (String, bool) {
            let Some(p) = self.lab.dev(dev).and_then(|d| d.port(port)) else { return (String::new(), false) };
            if p.shutdown {
                return ("꺼짐".into(), true);
            }
            let text = if let (true, Some((ip, len))) = (p.routed, p.ip) {
                format!("{}/{}", fmt_ip(ip), len)
            } else if p.routed {
                String::new()
            } else if p.trunk {
                "트렁크".to_string()
            } else {
                format!("VLAN {}", p.access_vlan)
            };
            (text, false)
        };
        let links = self
            .lab
            .links
            .iter()
            .map(|l| {
                let (a_note, a_down) = note(&l.a.0, &l.a.1);
                let (b_note, b_down) = note(&l.b.0, &l.b.1);
                LinkView { a: l.a.0.clone(), ap: short_port(&l.a.1), a_note, b: l.b.0.clone(), bp: short_port(&l.b.1), b_note, down: a_down || b_down }
            })
            .collect();
        Graph { links }
    }

    /// A ping from one device to another, worked out through the current settings.
    pub fn ping(&self, from: &str, to: &str) -> Result<super::reach::PingResult, String> {
        if self.lab.dev(from).is_none() || self.lab.dev(to).is_none() {
            return Err("알 수 없는 장비입니다".into());
        }
        let ip = super::reach::any_ip(&self.lab, to).ok_or_else(|| format!("{to} 에는 주소가 없어 ping 을 보낼 수 없습니다"))?;
        Ok(super::reach::ping(&self.lab, from, ip))
    }

    pub fn exec(&mut self, device: &str, line: &str) -> Option<Reply> {
        let s = self.sessions.get_mut(device)?;
        let out = s.exec(&mut self.lab, line);
        Some(Reply { out, prompt: s.prompt(&self.lab) })
    }

    pub fn complete(&self, device: &str, line: &str) -> Option<Completion> {
        Some(self.sessions.get(device)?.complete(line))
    }

    pub fn commands(&self, device: &str) -> Option<CommandList> {
        Some(self.sessions.get(device)?.commands())
    }

    pub fn test(&self) -> Vec<GoalResult> {
        scenarios::evaluate(&self.lab, self.def)
    }

    pub fn solution(&self) -> Vec<Solution> {
        self.def.solution.iter().map(|(d, c)| Solution { device: d, commands: c.to_vec() }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_graph_shows_each_cable_with_its_current_setting() {
        let mut p = Practice::start("vlan-split").unwrap();
        let g = p.graph();
        assert!(!g.links.is_empty());
        let l = g.links.iter().find(|l| l.a == "SW1" || l.b == "SW1").unwrap();
        let sw_note = if l.a == "SW1" { &l.a_note } else { &l.b_note };
        assert_eq!(sw_note, "VLAN 1", "a fresh switch port is an access port in VLAN 1");
        assert!(g.links.iter().all(|l| !l.down));
        p.exec("SW1", "enable");
        p.exec("SW1", "configure terminal");
        p.exec("SW1", "interface gi0/1");
        p.exec("SW1", "shutdown");
        let g = p.graph();
        assert_eq!(g.links.iter().filter(|l| l.down).count(), 1, "a shut port takes its cable down");
        assert!(g.links.iter().any(|l| l.a_note == "꺼짐" || l.b_note == "꺼짐"));
    }

    #[test]
    fn a_ping_between_devices_reports_the_way_it_went_or_where_it_stopped() {
        let mut p = Practice::start("vlan-split").unwrap();
        // before the VLANs are made, the two sales PCs share VLAN 1 with the accounting PC: all reachable
        let ok = p.ping("PC-영업1", "PC-영업2").unwrap();
        assert!(ok.ok && ok.forward.hops.first().map(String::as_str) == Some("PC-영업1") && ok.forward.hops.last().map(String::as_str) == Some("PC-영업2"));
        assert!(p.ping("PC-영업1", "nobody").is_err());
        // a shut cable: the packet stops and the map still gets the part of the way it travelled
        p.exec("SW1", "enable");
        p.exec("SW1", "configure terminal");
        p.exec("SW1", "interface gi0/2");
        p.exec("SW1", "shutdown");
        let bad = p.ping("PC-영업1", "PC-영업2").unwrap();
        assert!(!bad.ok);
        assert!(bad.forward.drop.is_some());
        assert_eq!(bad.forward.hops.first().map(String::as_str), Some("PC-영업1"), "{:?}", bad.forward);
        assert!(bad.forward.hops.len() >= 2, "the path up to the stop is kept: {:?}", bad.forward);
    }
}
