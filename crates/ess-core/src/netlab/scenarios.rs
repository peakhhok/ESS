//! The practice exercises: a topology with its starting settings, a story, the goals the finished
//! network has to meet ("A reaches B", "A must NOT reach C") and the commands that solve it (used by
//! the tests and for "정답 보기").

use super::reach::{self, Drop};
use super::*;
use serde::Serialize;

pub struct Goal {
    pub from: &'static str,
    pub to: &'static str,
    /// `true`: must be reachable; `false`: must be blocked.
    pub expect: bool,
    pub label: &'static str,
}

pub struct Def {
    pub id: &'static str,
    pub title: &'static str,
    pub story: &'static str,
    /// Devices that have a console to type into.
    pub consoles: &'static [&'static str],
    pub build: fn() -> Lab,
    pub goals: &'static [Goal],
    /// `(device, commands)` that make every goal pass.
    pub solution: &'static [(&'static str, &'static [&'static str])],
}

#[derive(Clone, Debug, Serialize)]
pub struct GoalResult {
    pub label: String,
    pub expect: bool,
    pub reached: bool,
    pub pass: bool,
    /// The path when it arrived, else where and why it stopped.
    pub detail: String,
    pub hint: String,
}

pub fn evaluate(lab: &Lab, def: &Def) -> Vec<GoalResult> {
    def.goals
        .iter()
        .map(|g| {
            let Some(ip) = parse_ip(g.to) else {
                return GoalResult { label: g.label.into(), expect: g.expect, reached: false, pass: false, detail: "목표의 주소가 잘못됨".into(), hint: String::new() };
            };
            let r = reach::ping(lab, g.from, ip);
            let pass = r.ok == g.expect;
            let (detail, hint) = if r.ok {
                let mut path = r.forward.hops.join(" → ");
                if let Some(b) = &r.back {
                    path += &format!("\n(회신) {}", b.hops.join(" → "));
                }
                (path, if pass { String::new() } else { "이 통신은 막혀야 합니다: 두 장비가 같은 VLAN/같은 경로에 있지 않도록 설정하세요".to_string() })
            } else {
                let d: Drop = r.failure().cloned().unwrap_or(Drop { at: String::new(), why: "알 수 없음".into(), hint: String::new(), path: Vec::new() });
                (d.why, if pass { String::new() } else { d.hint })
            };
            GoalResult { label: g.label.into(), expect: g.expect, reached: r.ok, pass, detail, hint }
        })
        .collect()
}

fn pc(lab: &mut Lab, name: &str, ip: &str, gw: Option<&str>) {
    lab.add(Device::host(name, ip, 24, gw));
}

fn sw(name: &str, ports: usize) -> Device {
    let names: Vec<String> = (1..=ports).map(|i| format!("Gi0/{i}")).collect();
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    let mut d = Device::switch(name, "Catalyst 2960", &refs);
    for p in &mut d.ports {
        p.name = canon_port(&p.name).unwrap();
    }
    d
}

fn set_access(d: &mut Device, port: &str, vlan: u16) {
    let p = d.port_mut(&canon_port(port).unwrap()).unwrap();
    p.access_vlan = vlan;
}

fn vlans(d: &mut Device, ids: &[u16]) {
    for v in ids {
        d.vlans.insert(*v, format!("VLAN{v:04}"));
    }
}

// 1. VLAN separation on one switch
fn vlan_split() -> Lab {
    let mut lab = Lab::new();
    lab.add(sw("SW1", 8));
    pc(&mut lab, "PC-영업1", "192.168.1.11", None);
    pc(&mut lab, "PC-영업2", "192.168.1.12", None);
    pc(&mut lab, "PC-경리", "192.168.1.21", None);
    lab.connect("SW1", "Gi0/1", "PC-영업1", "Ethernet0").connect("SW1", "Gi0/2", "PC-영업2", "Ethernet0").connect("SW1", "Gi0/3", "PC-경리", "Ethernet0");
    lab
}

// 2. two switches, a trunk, and a VLAN missing on one of them
fn trunk() -> Lab {
    let mut lab = Lab::new();
    let mut s1 = sw("SW1", 8);
    let mut s2 = sw("SW2", 8);
    vlans(&mut s1, &[10, 20]);
    vlans(&mut s2, &[10]);
    set_access(&mut s1, "Gi0/1", 10);
    set_access(&mut s1, "Gi0/2", 20);
    set_access(&mut s2, "Gi0/1", 10);
    set_access(&mut s2, "Gi0/2", 20);
    lab.add(s1).add(s2);
    pc(&mut lab, "PC-A", "10.0.0.11", None);
    pc(&mut lab, "PC-B", "10.0.0.12", None);
    pc(&mut lab, "PC-C", "10.0.0.21", None);
    pc(&mut lab, "PC-D", "10.0.0.22", None);
    lab.connect("SW1", "Gi0/1", "PC-A", "Ethernet0").connect("SW1", "Gi0/2", "PC-C", "Ethernet0").connect("SW2", "Gi0/1", "PC-B", "Ethernet0").connect("SW2", "Gi0/2", "PC-D", "Ethernet0").connect("SW1", "Gi0/24", "SW2", "Gi0/24");
    lab.dev_mut("SW1").unwrap().ports.push(Port::new("GigabitEthernet0/24", false, false));
    lab.dev_mut("SW2").unwrap().ports.push(Port::new("GigabitEthernet0/24", false, false));
    lab
}

// 3. VLAN 10 and 20 have to talk through the layer-3 switch
fn inter_vlan() -> Lab {
    let mut lab = Lab::new();
    let mut s1 = sw("SW1", 8);
    vlans(&mut s1, &[10, 20]);
    set_access(&mut s1, "Gi0/1", 10);
    set_access(&mut s1, "Gi0/2", 20);
    lab.add(s1);
    pc(&mut lab, "PC-A", "192.168.10.11", Some("192.168.10.1"));
    pc(&mut lab, "PC-B", "192.168.20.11", Some("192.168.20.1"));
    lab.connect("SW1", "Gi0/1", "PC-A", "Ethernet0").connect("SW1", "Gi0/2", "PC-B", "Ethernet0");
    lab
}

// 4. a user cannot reach the file server: a shut port and a wrong VLAN
fn find_the_fault() -> Lab {
    let mut lab = Lab::new();
    let mut s1 = sw("SW1", 8);
    vlans(&mut s1, &[10]);
    set_access(&mut s1, "Gi0/1", 10);
    set_access(&mut s1, "Gi0/2", 10);
    set_access(&mut s1, "Gi0/3", 10);
    s1.port_mut("GigabitEthernet0/2").unwrap().shutdown = true;
    set_access(&mut s1, "Gi0/3", 1);
    lab.add(s1);
    pc(&mut lab, "PC-A", "172.16.0.11", None);
    pc(&mut lab, "서버1", "172.16.0.50", None);
    pc(&mut lab, "서버2", "172.16.0.51", None);
    lab.connect("SW1", "Gi0/1", "PC-A", "Ethernet0").connect("SW1", "Gi0/2", "서버1", "Ethernet0").connect("SW1", "Gi0/3", "서버2", "Ethernet0");
    lab
}

// 5. two routers and static routes
fn static_routes() -> Lab {
    let mut lab = Lab::new();
    let mut r1 = Device::router("R1", "ISR 4331", &["GigabitEthernet0/0", "GigabitEthernet0/1"]);
    let mut r2 = Device::router("R2", "ISR 4331", &["GigabitEthernet0/0", "GigabitEthernet0/1"]);
    for (d, a, b) in [(&mut r1, ("192.168.1.1", 24), ("10.0.0.1", 30)), (&mut r2, ("192.168.2.1", 24), ("10.0.0.2", 30))] {
        let p = d.port_mut("GigabitEthernet0/0").unwrap();
        p.ip = Some((parse_ip(a.0).unwrap(), a.1));
        p.shutdown = false;
        let p = d.port_mut("GigabitEthernet0/1").unwrap();
        p.ip = Some((parse_ip(b.0).unwrap(), b.1));
        p.shutdown = false;
    }
    lab.add(r1).add(r2);
    pc(&mut lab, "PC-A", "192.168.1.10", Some("192.168.1.1"));
    pc(&mut lab, "PC-B", "192.168.2.10", Some("192.168.2.1"));
    lab.connect("R1", "Gi0/0", "PC-A", "Ethernet0").connect("R2", "Gi0/0", "PC-B", "Ethernet0").connect("R1", "Gi0/1", "R2", "Gi0/1");
    lab
}

pub const ALL: &[Def] = &[
    Def {
        id: "vlan-split",
        title: "VLAN 으로 부서 나누기",
        story: "스위치 하나에 영업팀 PC 두 대와 경리팀 PC 한 대가 모두 같은 네트워크로 연결되어 있습니다. 영업팀끼리는 통신하고, 경리팀은 영업팀과 분리해야 합니다.",
        consoles: &["SW1"],
        build: vlan_split,
        goals: &[
            Goal { from: "PC-영업1", to: "192.168.1.12", expect: true, label: "영업1 → 영업2 통신됨" },
            Goal { from: "PC-영업1", to: "192.168.1.21", expect: false, label: "영업1 → 경리 차단됨" },
        ],
        solution: &[("SW1", &["enable", "configure terminal", "vlan 10", "vlan 20", "interface range gi0/1 - 2", "switchport mode access", "switchport access vlan 10", "interface gi0/3", "switchport mode access", "switchport access vlan 20", "end"])],
    },
    Def {
        id: "trunk",
        title: "스위치 두 대를 트렁크로 잇기",
        story: "1층(SW1)과 2층(SW2) 스위치가 Gi0/24 로 연결되어 있습니다. 두 층의 VLAN 10 PC 끼리, VLAN 20 PC 끼리 통신해야 하고, VLAN 10 과 20 은 서로 막혀야 합니다. SW2 는 설정이 덜 되어 있습니다.",
        consoles: &["SW1", "SW2"],
        build: trunk,
        goals: &[
            Goal { from: "PC-A", to: "10.0.0.12", expect: true, label: "PC-A(1층 VLAN10) → PC-B(2층 VLAN10)" },
            Goal { from: "PC-C", to: "10.0.0.22", expect: true, label: "PC-C(1층 VLAN20) → PC-D(2층 VLAN20)" },
            Goal { from: "PC-A", to: "10.0.0.21", expect: false, label: "VLAN10 → VLAN20 차단됨" },
        ],
        solution: &[
            ("SW1", &["enable", "configure terminal", "interface gi0/24", "switchport mode trunk", "end"]),
            ("SW2", &["enable", "configure terminal", "vlan 20", "interface gi0/24", "switchport mode trunk", "end"]),
        ],
    },
    Def {
        id: "inter-vlan",
        title: "VLAN 사이 통신 (L3 스위치)",
        story: "PC-A 는 VLAN 10, PC-B 는 VLAN 20 입니다. 두 PC 의 게이트웨이는 각각 192.168.10.1, 192.168.20.1 로 지정되어 있는데, 스위치에 아직 그 주소가 없습니다. 두 VLAN 이 통신하도록 만드세요.",
        consoles: &["SW1"],
        build: inter_vlan,
        goals: &[Goal { from: "PC-A", to: "192.168.20.11", expect: true, label: "PC-A(VLAN10) → PC-B(VLAN20) 통신됨" }],
        solution: &[("SW1", &["enable", "configure terminal", "ip routing", "interface vlan 10", "ip address 192.168.10.1 255.255.255.0", "interface vlan 20", "ip address 192.168.20.1 255.255.255.0", "end"])],
    },
    Def {
        id: "find-fault",
        title: "서버가 안 붙는 원인 찾기",
        story: "PC-A 에서 서버1, 서버2 에 접속이 안 됩니다. 같은 스위치에 모두 연결되어 있고 서버는 VLAN 10 이어야 합니다. show 명령으로 원인을 찾아 고치세요.",
        consoles: &["SW1"],
        build: find_the_fault,
        goals: &[
            Goal { from: "PC-A", to: "172.16.0.50", expect: true, label: "PC-A → 서버1 통신됨" },
            Goal { from: "PC-A", to: "172.16.0.51", expect: true, label: "PC-A → 서버2 통신됨" },
        ],
        solution: &[("SW1", &["enable", "configure terminal", "interface gi0/2", "no shutdown", "interface gi0/3", "switchport access vlan 10", "end"])],
    },
    Def {
        id: "static-route",
        title: "라우터 두 대에 정적 경로 넣기",
        story: "본사(R1)와 지사(R2)가 10.0.0.0/30 으로 연결되어 있습니다. 본사 PC-A(192.168.1.0/24)와 지사 PC-B(192.168.2.0/24)가 서로 통신해야 합니다. 양쪽 라우터에 상대 쪽 대역으로 가는 경로가 필요합니다.",
        consoles: &["R1", "R2"],
        build: static_routes,
        goals: &[
            Goal { from: "PC-A", to: "192.168.2.10", expect: true, label: "PC-A(본사) → PC-B(지사)" },
            Goal { from: "R1", to: "192.168.2.10", expect: true, label: "R1 → PC-B 핑" },
        ],
        solution: &[
            ("R1", &["enable", "configure terminal", "ip route 192.168.2.0 255.255.255.0 10.0.0.2", "end"]),
            ("R2", &["enable", "configure terminal", "ip route 192.168.1.0 255.255.255.0 10.0.0.1", "end"]),
        ],
    },
];

pub fn find(id: &str) -> Option<&'static Def> {
    ALL.iter().find(|d| d.id == id)
}

#[cfg(test)]
mod tests {
    /// A refusal: the `%` line (a real device prints a caret line above it).
    fn refused(out: &str) -> bool {
        out.lines().any(|l| l.starts_with('%'))
    }

    use super::*;
    use crate::netlab::cisco::Session;

    fn run(lab: &mut Lab, dev: &str, cmds: &[&str]) -> Vec<String> {
        let mut s = Session::new(dev);
        cmds.iter().map(|c| s.exec(lab, c)).collect()
    }

    #[test]
    fn every_exercise_starts_unsolved_and_its_solution_passes_every_goal() {
        for def in ALL {
            let mut lab = (def.build)();
            let before = evaluate(&lab, def);
            assert!(before.iter().any(|g| !g.pass), "{} is already solved at the start", def.id);
            for (dev, cmds) in def.solution {
                let out = run(&mut lab, dev, cmds);
                for (c, o) in cmds.iter().zip(&out) {
                    assert!(!refused(o) || o.starts_with("% Access VLAN"), "{}: `{c}` on {dev} was refused: {o}", def.id);
                }
            }
            for g in evaluate(&lab, def) {
                assert!(g.pass, "{}: goal `{}` failed after the solution: {} / {}", def.id, g.label, g.detail, g.hint);
            }
        }
    }

    #[test]
    fn the_reason_names_the_place_and_the_setting() {
        let def = find("trunk").unwrap();
        let mut lab = (def.build)();
        // both ends trunk but SW2 still has no VLAN 20 and SW1 allows only VLAN 10
        let mut s1 = Session::new("SW1");
        for c in ["enable", "conf t", "int gi0/24", "sw mode trunk", "switchport trunk allowed vlan 10"] {
            s1.exec(&mut lab, c);
        }
        run(&mut lab, "SW2", &["enable", "conf t", "int gi0/24", "sw mode trunk"]);
        let r = evaluate(&lab, def);
        assert!(r[0].pass, "VLAN 10 works: {}", r[0].detail);
        assert!(!r[1].pass && r[1].detail.contains("허용하지 않음") && r[1].hint.contains("allowed vlan add 20"), "{} / {}", r[1].detail, r[1].hint);
        // allow it: now SW2 lacks the VLAN
        s1.exec(&mut lab, "switchport trunk allowed vlan add 20");
        let r = evaluate(&lab, def);
        assert!(!r[1].pass && r[1].detail.contains("VLAN 20 이 만들어져 있지 않아"), "{}", r[1].detail);
    }

    #[test]
    fn abbreviations_ranges_no_and_do_work_like_ios() {
        let def = find("vlan-split").unwrap();
        let mut lab = (def.build)();
        let mut s = Session::new("SW1");
        for c in ["en", "conf t", "vlan 10", "name SALES", "exit", "int ra gi0/1 - 2", "sw mo ac", "sw ac vl 10", "do sh vlan br"] {
            let out = s.exec(&mut lab, c);
            assert!(!refused(&out) || out.starts_with("% Access VLAN"), "`{c}`: {out}");
            if c.starts_with("do sh") {
                assert!(out.contains("SALES") && out.contains("Gi0/1, Gi0/2"), "{out}");
            }
        }
        assert_eq!(s.prompt(&lab), "SW1(config-if-range)#");
        let bad = s.exec(&mut lab, "sho vlan");
        assert!(bad.contains("% Invalid input detected at '^' marker."), "show needs `do` in config mode");
        // the caret sits under the first word that is not a command: prompt "SW1(config-if-range)#" (21 chars) + "sho vlan"
        assert_eq!(bad.lines().next().unwrap(), format!("{}^", " ".repeat(21)));
        assert!(s.exec(&mut lab, "do sh").starts_with("% Incomplete"));
        assert!(s.exec(&mut lab, "bogus").contains("% Invalid input detected at '^' marker."));
        assert!(s.exec(&mut lab, "do sh vlna").lines().next().unwrap().ends_with(&format!("{}^", " ".repeat(3 + 5))) , "caret under the misspelt word");
        assert!(s.exec(&mut lab, "spanning-tree portfast").contains("패킷 흐름에는 반영하지"));
        s.exec(&mut lab, "no sw ac vl");
        assert_eq!(lab.dev("SW1").unwrap().port("GigabitEthernet0/1").unwrap().access_vlan, 1);
    }

    #[test]
    fn a_ping_needs_the_way_back_too() {
        let def = find("static-route").unwrap();
        let mut lab = (def.build)();
        run(&mut lab, "R1", &["en", "conf t", "ip route 192.168.2.0 255.255.255.0 10.0.0.2"]);
        let r = reach::ping(&lab, "PC-A", parse_ip("192.168.2.10").unwrap());
        assert!(!r.ok && r.forward.drop.is_none(), "request arrives");
        let why = &r.back.unwrap().drop.unwrap().why;
        assert!(why.starts_with("돌아오는 길에서 막힘") && why.contains("R2"), "{why}");
    }

    #[test]
    fn a_switch_without_ip_routing_does_not_route_between_vlans() {
        let def = find("inter-vlan").unwrap();
        let mut lab = (def.build)();
        run(&mut lab, "SW1", &["en", "conf t", "int vlan 10", "ip address 192.168.10.1 255.255.255.0", "int vlan 20", "ip address 192.168.20.1 255.255.255.0"]);
        let g = &evaluate(&lab, def)[0];
        assert!(!g.pass && g.detail.contains("ip routing"), "{}", g.detail);
    }

    #[test]
    fn tab_after_a_complete_word_lists_what_follows() {
        let mut lab = (find("vlan-split").unwrap().build)();
        let mut s = Session::new("SW1");
        for c in ["enable", "configure terminal", "interface gi0/1"] { s.exec(&mut lab, c); }
        let c = s.complete("switchport");
        assert_eq!(c.line, "switchport ");
        assert_eq!(c.options, vec!["mode", "access", "trunk"]);
        assert!(s.complete("switchport m").options.is_empty(), "a word being finished lists nothing");
    }

    #[test]
    fn tab_finishes_words_and_lists_candidates() {
        let lab = (find("vlan-split").unwrap().build)();
        let mut lab = lab;
        let mut s = Session::new("SW1");
        assert_eq!(s.complete("en").line, "enable ");
        assert_eq!(s.complete("conf").line, "conf"); // not a user-mode command: nothing to add
        s.exec(&mut lab, "enable");
        assert_eq!(s.complete("conf").line, "configure ");
        assert_eq!(s.complete("configure t").line, "configure terminal ");
        let c = s.complete("sh");
        assert_eq!(c.line, "show ");
        let c = s.complete("show ");
        assert!(c.options.iter().any(|o| o == "vlan") && c.options.iter().any(|o| o == "interfaces") && c.options.iter().any(|o| o == "ip"), "{:?}", c.options);
        assert_eq!(s.complete("show v").line, "show vlan ");
        assert_eq!(s.complete("show ip i").line, "show ip interface ");
        s.exec(&mut lab, "configure terminal");
        let c = s.complete("i");
        assert!(c.options.iter().any(|o| o == "interface") && c.options.iter().any(|o| o == "ip"), "{:?}", c.options);
        assert_eq!(s.complete("no sh").line, "no sh"); // `shutdown` is an interface-mode command
        s.exec(&mut lab, "interface gi0/1");
        assert_eq!(s.complete("no shu").line, "no shutdown ");
        assert_eq!(s.complete("switchport m").line, "switchport mode ");
        assert_eq!(s.complete("switchport trunk a").line, "switchport trunk allowed ");
        assert_eq!(s.complete("do sh").line, "do show ");
    }

    #[test]
    fn question_mark_lists_what_may_follow() {
        let mut lab = (find("vlan-split").unwrap().build)();
        let mut s = Session::new("SW1");
        s.exec(&mut lab, "enable");
        let o = s.exec(&mut lab, "show ?");
        assert!(o.contains("vlan") && o.contains("running-config"), "{o}");
        let o = s.exec(&mut lab, "ping ?");
        assert!(o.contains("<주소>"), "{o}");
        let o = s.exec(&mut lab, "sh?");
        assert!(o.contains("show"), "{o}");
    }

    #[test]
    fn the_command_list_follows_the_prompt() {
        let mut lab = (find("vlan-split").unwrap().build)();
        let mut s = Session::new("SW1");
        let u = s.commands();
        assert!(u.items.iter().any(|i| i.usage == "enable") && !u.items.iter().any(|i| i.usage.starts_with("vlan")));
        s.exec(&mut lab, "enable");
        s.exec(&mut lab, "configure terminal");
        let c = s.commands();
        assert!(c.items.iter().any(|i| i.usage == "vlan <VLAN번호>") && c.items.iter().any(|i| i.usage.starts_with("no ")));
        assert!(c.items.iter().all(|i| !i.desc.is_empty()), "every command has a description");
        s.exec(&mut lab, "interface gi0/1");
        assert!(s.commands().items.iter().any(|i| i.usage == "switchport access vlan <VLAN번호>"));
    }
    #[test]
    fn show_output_has_the_shape_of_ios_15() {
        let mut lab = (find("vlan-split").unwrap().build)();
        let mut s = Session::new("SW1");
        s.exec(&mut lab, "enable");
        let v = s.exec(&mut lab, "show vlan brief");
        assert!(v.contains("1002 fddi-default") && v.contains("1005 trnet-default"), "default VLANs: {v}");
        let f = s.exec(&mut lab, "show vlan");
        assert!(f.contains("Remote SPAN VLANs") && f.contains("SAID"), "long form: {f}");
        assert!(s.exec(&mut lab, "show running-config").starts_with("Building configuration..."));
        assert!(s.exec(&mut lab, "show interfaces gi0/1 switchport").contains("Administrative Mode:"));
        let mut tl = (find("trunk").unwrap().build)();
        let mut t = Session::new("SW1");
        for c in ["enable", "conf t", "int gi0/24", "sw mode trunk", "end"] {
            t.exec(&mut tl, c);
        }
        assert!(t.exec(&mut tl, "show interfaces trunk").contains("not pruned"));
        assert!(s.exec(&mut lab, "show ip route").contains("IP routing not enabled"));
        let amb = s.exec(&mut lab, "co");
        assert!(amb.contains("% Ambiguous command") || amb.contains("% Incomplete"), "co: {amb}");
    }
}
