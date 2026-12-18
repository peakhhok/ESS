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
