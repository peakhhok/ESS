//! 🔀 스위치 → "리눅스 랩": practice networks made of real Docker containers inside one sandbox (WSL) Linux.
//!
//! This file is only the catalogue: which networks and containers a practice has, what to check and what the
//! answer is. Running them (docker commands over SSH) is `ess-ssh` `lab`. Router nodes are FRRouting
//! (a real routing suite with an IOS-like `vtysh`); the other nodes are plain Alpine containers.

use serde::Serialize;

/// Prefix of every network and container a lab creates; nothing else on the server is ever touched.
pub const PREFIX: &str = "ess-lab-";
/// The image of the router nodes (FRRouting, official).
pub const FRR_IMAGE: &str = "quay.io/frrouting/frr:10.0.1";
/// The image of the host nodes.
pub const HOST_IMAGE: &str = "alpine:3.20";

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabNet {
    /// Short name (`a`); the docker network is `ess-lab-a`.
    pub name: String,
    pub subnet: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabAttach {
    pub net: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabNode {
    pub name: String,
    /// `host` (Alpine) or `router` (FRRouting).
    pub kind: String,
    pub image: String,
    /// The networks it sits on, the first one is `eth0`.
    pub nets: Vec<LabAttach>,
    /// Default gateway (hosts only).
    pub gw: Option<String>,
    /// What the container runs in the foreground (hosts). Routers run FRR's own start-up.
    pub run: String,
    /// One line about what it is.
    pub note: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabCheck {
    pub label: String,
    /// The node the command runs on.
    pub node: String,
    /// A `sh` command; exit status 0 = the check passes.
    pub cmd: String,
    /// `false` = the check is passed when the command FAILS (traffic that must be blocked).
    pub expect_ok: bool,
    /// Keep trying for this many seconds (routing needs a moment to settle).
    pub wait: u32,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabSolve {
    pub node: String,
    /// `vtysh` lines, in order.
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabTemplate {
    pub id: String,
    pub title: String,
    pub story: String,
    pub goals: Vec<String>,
    pub nets: Vec<LabNet>,
    pub nodes: Vec<LabNode>,
    pub checks: Vec<LabCheck>,
    pub solution: Vec<LabSolve>,
    /// Things to try.
    pub tips: Vec<String>,
}

impl LabTemplate {
    pub fn images(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for n in &self.nodes {
            if !v.contains(&n.image) {
                v.push(n.image.clone());
            }
        }
        v
    }
    pub fn has_routers(&self) -> bool {
        self.nodes.iter().any(|n| n.kind == "router")
    }
}

fn net(name: &str, subnet: &str) -> LabNet {
    LabNet { name: name.into(), subnet: subnet.into() }
}
fn at(net: &str, ip: &str) -> LabAttach {
    LabAttach { net: net.into(), ip: ip.into() }
}
fn host(name: &str, nets: Vec<LabAttach>, gw: Option<&str>, note: &str) -> LabNode {
    LabNode { name: name.into(), kind: "host".into(), image: HOST_IMAGE.into(), nets, gw: gw.map(str::to_string), run: "sleep 2147483647".into(), note: note.into() }
}
fn router(name: &str, nets: Vec<LabAttach>, note: &str) -> LabNode {
    LabNode { name: name.into(), kind: "router".into(), image: FRR_IMAGE.into(), nets, gw: None, run: String::new(), note: note.into() }
}
fn check(label: &str, node: &str, cmd: &str, expect_ok: bool, wait: u32, hint: &str) -> LabCheck {
    LabCheck { label: label.into(), node: node.into(), cmd: cmd.into(), expect_ok, wait, hint: hint.into() }
}
fn solve(node: &str, lines: &[&str]) -> LabSolve {
    LabSolve { node: node.into(), lines: lines.iter().map(|s| s.to_string()).collect() }
}

/// Two routers in a row between two PCs; what `static` and `ospf` share.
fn two_routers(id: &str, title: &str, story: &str, goals: &[&str], solution: Vec<LabSolve>, wait: u32, tips: &[&str]) -> LabTemplate {
    LabTemplate {
        id: id.into(),
        title: title.into(),
        story: story.into(),
        goals: goals.iter().map(|s| s.to_string()).collect(),
        nets: vec![net("a", "10.77.10.0/24"), net("m", "10.77.30.0/24"), net("b", "10.77.20.0/24")],
        nodes: vec![
            host("pc1", vec![at("a", "10.77.10.11")], Some("10.77.10.2"), "왼쪽 PC (기본 게이트웨이 = r1)"),
            router("r1", vec![at("a", "10.77.10.2"), at("m", "10.77.30.2")], "왼쪽 라우터 (eth0 = 10.77.10.0/24, eth1 = 10.77.30.0/24)"),
            router("r2", vec![at("b", "10.77.20.2"), at("m", "10.77.30.3")], "오른쪽 라우터 (eth0 = 10.77.20.0/24, eth1 = 10.77.30.0/24)"),
            host("pc2", vec![at("b", "10.77.20.11")], Some("10.77.20.2"), "오른쪽 PC (기본 게이트웨이 = r2)"),
        ],
        checks: vec![
            check("pc1 이 자기 라우터(r1)에 닿는다", "pc1", "ping -c 1 -W 2 10.77.10.2", true, 0, "같은 네트워크라 설정 없이 닿아야 합니다."),
            check("r1 이 r2 에 닿는다", "r1", "ping -c 1 -W 2 10.77.30.3", true, 0, "두 라우터는 같은 가운데 네트워크에 있습니다."),
            check("pc1 → pc2 (10.77.20.11) 에 닿는다", "pc1", "ping -c 1 -W 2 10.77.20.11", true, wait, "r1 은 아직 10.77.20.0/24 가 어디 있는지 모릅니다. r1·r2 에 경로를 알려 주세요."),
            check("pc2 → pc1 (10.77.10.11) 에 닿는다", "pc2", "ping -c 1 -W 2 10.77.10.11", true, wait, "돌아오는 길도 필요합니다. r2 도 10.77.10.0/24 를 알아야 합니다."),
        ],
        solution,
        tips: tips.iter().map(|s| s.to_string()).collect(),
    }
}

/// Every practice, in the order shown.
pub fn templates() -> Vec<LabTemplate> {
    let pair = LabTemplate {
        id: "pair".into(),
        title: "컨테이너 두 개가 서로 통신하기".into(),
        story: "하나의 네트워크 안에 컨테이너 두 개를 두고, 서로 어떻게 찾고 통신하는지 직접 봅니다. 가장 작은 실습입니다.".into(),
        goals: vec!["a 가 b 에 IP 로 닿는다".into(), "a 가 b 를 이름(b)으로 찾아 닿는다".into()],
        nets: vec![net("n1", "10.77.1.0/24")],
        nodes: vec![
            host("a", vec![at("n1", "10.77.1.11")], None, "컨테이너 a"),
            host("b", vec![at("n1", "10.77.1.12")], None, "컨테이너 b"),
        ],
        checks: vec![
            check("a → b (10.77.1.12) 에 IP 로 닿는다", "a", "ping -c 1 -W 2 10.77.1.12", true, 0, "같은 네트워크라 바로 닿아야 합니다. `ip addr` 로 a 의 주소를 보세요."),
            check("a → b 를 이름으로 찾아 닿는다", "a", "ping -c 1 -W 2 b", true, 0, "도커의 사용자 정의 네트워크는 컨테이너 이름을 DNS 로 풀어 줍니다. `nslookup b` 를 해 보세요."),
        ],
        solution: vec![],
        tips: vec![
            "a 에서 `ip addr`, `ip route`, `nslookup b` 로 주소·경로·이름 풀이를 살펴보세요.".into(),
            "b 에서 `nc -l -p 8080` 을 켜 두고, a 에서 `nc b 8080` 으로 글자를 주고받아 보세요.".into(),
            "a 에서 `ip link set eth0 down` 으로 선을 뽑고 점검을 다시 눌러 보세요.".into(),
        ],
    };

    let gateway = LabTemplate {
        id: "gateway".into(),
        title: "라우터 한 대로 두 네트워크 잇기".into(),
        story: "왼쪽 PC 와 오른쪽 PC 사이에 FRRouting 라우터(r1) 한 대가 있습니다. 라우터가 두 네트워크에 모두 붙어 있어 설정 없이도 이어집니다. 라우터 안(vtysh)을 둘러보는 첫 실습입니다.".into(),
        goals: vec!["pc1 → pc2 에 닿는다".into(), "r1 의 라우팅 표에 두 네트워크가 보인다".into()],
        nets: vec![net("a", "10.77.10.0/24"), net("b", "10.77.20.0/24")],
        nodes: vec![
            host("pc1", vec![at("a", "10.77.10.11")], Some("10.77.10.2"), "왼쪽 PC (기본 게이트웨이 = r1)"),
            router("r1", vec![at("a", "10.77.10.2"), at("b", "10.77.20.2")], "라우터 (eth0 = 10.77.10.0/24, eth1 = 10.77.20.0/24)"),
            host("pc2", vec![at("b", "10.77.20.11")], Some("10.77.20.2"), "오른쪽 PC (기본 게이트웨이 = r1)"),
        ],
        checks: vec![
            check("pc1 → pc2 (10.77.20.11) 에 닿는다", "pc1", "ping -c 1 -W 2 10.77.20.11", true, 0, "r1 이 켜져 있는지, pc1 의 기본 경로(`ip route`)가 r1 인지 보세요."),
            check("r1 의 라우팅 표에 10.77.20.0/24 가 있다", "r1", "vtysh -c 'show ip route' | grep -q '10.77.20.0/24'", true, 15, "`show ip route` 로 직접 보세요. 직접 붙은 네트워크는 C 로 표시됩니다."),
        ],
        solution: vec![],
        tips: vec![
            "r1 콘솔에서 `show ip route`, `show interface brief`, `show running-config` 를 입력해 보세요.".into(),
            "pc1 에서 `traceroute 10.77.20.11` 로 중간에 r1 이 보이는지 보세요.".into(),
            "r1 에서 `configure terminal ; interface eth1 ; shutdown` 으로 한쪽 선을 끄고 점검해 보세요.".into(),
        ],
    };

    let statics = two_routers(
        "static",
        "라우터 두 대: 정적 경로로 이어 주기",
        "pc1 — r1 — r2 — pc2 순서로 놓여 있습니다. 라우터는 자기에게 직접 붙은 네트워크만 알아서, 반대편 PC 까지는 아직 닿지 않습니다. 정적 경로(ip route)를 넣어 양쪽을 이어 보세요.",
        &["pc1 → pc2 에 닿는다", "pc2 → pc1 에 닿는다"],
        vec![solve("r1", &["configure terminal", "ip route 10.77.20.0/24 10.77.30.3", "end"]), solve("r2", &["configure terminal", "ip route 10.77.10.0/24 10.77.30.2", "end"])],
        0,
        &[
            "r1 콘솔: `configure terminal ; ip route 10.77.20.0/24 10.77.30.3 ; end` (명령은 `;` 로 이어서 한 줄에 쓸 수 있습니다)",
            "r2 에도 반대 방향 경로가 필요합니다. 한쪽만 넣으면 갈 수는 있어도 돌아오지 못합니다.",
            "`show ip route` 로 S(정적) 경로가 생겼는지 보세요.",
        ],
    );

    let ospf = two_routers(
        "ospf",
        "라우터 두 대: OSPF 로 서로 알려 주기",
        "정적 경로를 손으로 넣는 대신, 두 라우터가 OSPF 로 서로의 네트워크를 알려 주게 해 보세요. 네트워크가 늘어도 자동으로 따라옵니다. 이웃이 맺어지고 경로가 퍼지기까지 몇 초 걸립니다.",
        &["두 라우터가 OSPF 이웃이 된다", "pc1 ↔ pc2 가 서로 닿는다"],
        vec![
            solve("r1", &["configure terminal", "router ospf", "network 10.77.10.0/24 area 0", "network 10.77.30.0/24 area 0", "exit", "interface eth1", "ip ospf network point-to-point", "ip ospf hello-interval 1", "ip ospf dead-interval 4", "end"]),
            solve("r2", &["configure terminal", "router ospf", "network 10.77.20.0/24 area 0", "network 10.77.30.0/24 area 0", "exit", "interface eth1", "ip ospf network point-to-point", "ip ospf hello-interval 1", "ip ospf dead-interval 4", "end"]),
        ],
        25,
        &[
            "r1 콘솔: `configure terminal ; router ospf ; network 10.77.10.0/24 area 0 ; network 10.77.30.0/24 area 0 ; end`",
            "이웃 확인: `show ip ospf neighbor` — Full 이 되면 맺어진 것입니다.",
            "경로 확인: `show ip route ospf` — O 로 표시된 경로가 OSPF 가 알려 준 것입니다.",
            "점검의 기본 대기는 25초입니다. 그래도 안 되면 두 라우터의 area 번호와 네트워크 문장을 비교해 보세요.",
        ],
    );
    let mut ospf = ospf;
    ospf.checks.insert(1, check("r1 이 r2 와 OSPF 이웃(Full)이 된다", "r1", "vtysh -c 'show ip ospf neighbor' | grep -q Full", true, 25, "`show ip ospf neighbor` 로 상태를 보세요. 둘 다 같은 area 에 같은 네트워크(10.77.30.0/24)를 넣어야 합니다."));

    let webdb = LabTemplate {
        id: "webdb".into(),
        title: "웹 + DB: 네트워크 나눠서 막기".into(),
        story: "손님(user)은 앞쪽 네트워크, DB 는 뒤쪽 네트워크에만 있고, 웹 서버(web)가 두 네트워크에 걸쳐 있습니다. 손님이 DB 에 직접 닿지 못하게 나눈 구조가 왜 안전한지 확인합니다.".into(),
        goals: vec!["user 가 web 의 80 포트에 닿는다".into(), "web 이 db 의 3306 포트에 닿는다".into(), "user 는 db 에 직접 닿지 못한다".into()],
        nets: vec![net("front", "10.77.40.0/24"), net("back", "10.77.50.0/24")],
        nodes: vec![
            host("user", vec![at("front", "10.77.40.11")], None, "바깥 손님 (앞쪽 네트워크만)"),
            LabNode { run: r#"while true; do printf "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nESS-LAB-WEB\n" | nc -l -p 80; done"#.into(), ..host("web", vec![at("front", "10.77.40.12"), at("back", "10.77.50.12")], None, "웹 서버 (두 네트워크에 걸침, 80 포트)") },
            LabNode { run: "while true; do echo ESS-LAB-DB | nc -l -p 3306; done".into(), ..host("db", vec![at("back", "10.77.50.13")], None, "DB (뒤쪽 네트워크만, 3306 포트)") },
        ],
        checks: vec![
            check("user → web:80 에 닿는다", "user", "wget -q -T 3 -O - http://10.77.40.12/ | grep -q ESS-LAB-WEB", true, 5, "web 컨테이너가 켜져 있나요? `docker ps` 대신 이 화면의 상태를 보세요."),
            check("web → db:3306 에 닿는다", "web", "nc -w 2 10.77.50.13 3306 < /dev/null | grep -q ESS-LAB-DB", true, 5, "web 은 뒤쪽 네트워크에도 붙어 있어서 닿아야 합니다."),
            check("user → db (10.77.50.13) 에는 닿지 못한다", "user", "ping -c 1 -W 2 10.77.50.13", false, 0, "user 는 앞쪽 네트워크에만 있습니다. 닿는다면 어딘가 길이 뚫려 있는 것입니다."),
        ],
        solution: vec![],
        tips: vec![
            "user 에서 `wget -O - http://web/` 로 웹 페이지를 받아 보세요.".into(),
            "user 에서 `nc -w 2 10.77.50.13 3306` 이 실패하는 이유를 `ip route` 로 설명해 보세요.".into(),
            "web 에서 `ip addr` 을 보면 인터페이스가 두 개(앞·뒤)입니다. 두 네트워크를 잇는 문이 web 하나뿐입니다.".into(),
        ],
    };

    vec![pair, gateway, statics, ospf, webdb]
}

pub fn template(id: &str) -> Option<LabTemplate> {
    templates().into_iter().find(|t| t.id == id)
}

/// Is this a name the lab may put into a docker command (a template's node)?
pub fn valid_node(name: &str) -> bool {
    !name.is_empty() && name.len() <= 24 && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_template_is_consistent() {
        let all = templates();
        let ids: HashSet<_> = all.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids.len(), all.len(), "ids are unique");
        for t in &all {
            let nets: HashSet<_> = t.nets.iter().map(|n| n.name.as_str()).collect();
            let mut ips = HashSet::new();
            let nodes: HashSet<_> = t.nodes.iter().map(|n| n.name.as_str()).collect();
            assert_eq!(nodes.len(), t.nodes.len(), "{}: node names are unique", t.id);
            for n in &t.nodes {
                assert!(valid_node(&n.name), "{}: {}", t.id, n.name);
                assert!(!n.nets.is_empty());
                for a in &n.nets {
                    assert!(nets.contains(a.net.as_str()), "{}: {} sits on an unknown network {}", t.id, n.name, a.net);
                    assert!(ips.insert(a.ip.clone()), "{}: {} is used twice", t.id, a.ip);
                    let sub = &t.nets.iter().find(|x| x.name == a.net).unwrap().subnet;
                    let prefix = sub.rsplit_once('.').unwrap().0;
                    assert!(a.ip.starts_with(&format!("{prefix}.")), "{}: {} is not inside {}", t.id, a.ip, sub);
                    assert!(!a.ip.ends_with(".1"), "{}: .1 is the docker gateway", t.id);
                }
                assert_eq!(n.kind == "router", n.image == FRR_IMAGE);
                if n.kind == "host" {
                    assert!(!n.run.is_empty());
                }
            }
            assert!(!t.checks.is_empty() && !t.goals.is_empty());
            for c in &t.checks {
                assert!(nodes.contains(c.node.as_str()), "{}: check on unknown node {}", t.id, c.node);
            }
            for s in &t.solution {
                assert!(nodes.contains(s.node.as_str()) && t.nodes.iter().find(|n| n.name == s.node).unwrap().kind == "router");
                assert_eq!(s.lines.first().map(String::as_str), Some("configure terminal"));
                assert_eq!(s.lines.last().map(String::as_str), Some("end"));
            }
            assert_eq!(t.has_routers(), t.images().iter().any(|i| i == FRR_IMAGE));
        }
    }

    #[test]
    fn nothing_in_a_template_can_break_out_of_single_quotes() {
        for t in templates() {
            for c in &t.checks {
                // the check commands are wrapped in single quotes by the runner (quoted, but there is no reason to rely on it)
                assert!(!c.cmd.contains('\n'), "{}", c.cmd);
            }
            for n in &t.nodes {
                assert!(!n.run.contains('\''), "{}: {}", t.id, n.run);
            }
        }
    }
}
