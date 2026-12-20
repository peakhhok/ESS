//! Where does a packet go with the settings the devices have now? Worked out hop by hop (layer 3
//! decisions on routers / gateways, layer 2 forwarding through the switches in between), in both
//! directions for a ping. Every failure says where the packet stopped and why.

use super::*;
use serde::Serialize;
use std::collections::VecDeque;

/// Where and why a packet stopped. `hint` is the setting that would fix it (shown on request).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Drop {
    pub at: String,
    pub why: String,
    pub hint: String,
    /// The devices the packet had passed when it stopped (the map draws this much of the way).
    #[serde(default)]
    pub path: Vec<String>,
}

type R<T> = Result<T, Drop>;

fn stop<T>(at: &str, why: impl Into<String>, hint: impl Into<String>) -> R<T> {
    Err(Drop { at: at.into(), why: why.into(), hint: hint.into(), path: Vec::new() })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfRef {
    Port(String),
    Svi(u16),
}

#[derive(Clone, Debug)]
struct L3If {
    name: IfRef,
    ip: u32,
    len: u8,
    up: bool,
}

impl L3If {
    fn label(&self) -> String {
        match &self.name {
            IfRef::Port(p) => short_port(p),
            IfRef::Svi(v) => format!("Vlan{v}"),
        }
    }
}

fn l3_ifs(d: &Device) -> Vec<L3If> {
    let mut v = Vec::new();
    for p in &d.ports {
        if let (Some((ip, len)), true) = (p.ip, p.routed) {
            v.push(L3If { name: IfRef::Port(p.name.clone()), ip, len, up: !p.shutdown });
        }
    }
    for (id, s) in &d.svis {
        if let Some((ip, len)) = s.ip {
            v.push(L3If { name: IfRef::Svi(*id), ip, len, up: !s.shutdown && d.vlans.contains_key(id) });
        }
    }
    v
}

fn owner(lab: &Lab, ip: u32) -> Option<(&Device, L3If)> {
    lab.devices.iter().find_map(|d| l3_ifs(d).into_iter().find(|i| i.ip == ip).map(|i| (d, i)))
}

/// The interface to send out of, and the address to ask for (ARP): the destination itself when it is
/// on a connected network, else the gateway / next hop.
fn l3_lookup(d: &Device, dst: u32, transit: bool) -> R<(L3If, u32)> {
    let ifs = l3_ifs(d);
    if ifs.is_empty() {
        return stop(&d.name, format!("{}에 IP 주소가 설정된 인터페이스가 없음", d.name), "인터페이스에 `ip address` 설정");
    }
    if let Some(i) = ifs.iter().find(|i| in_subnet(dst, i.ip, i.len)) {
        if !i.up {
            return stop(&d.name, format!("{} {} 인터페이스가 꺼져 있음 (shutdown 이거나 VLAN 이 없음)", d.name, i.label()), "해당 인터페이스에 `no shutdown` / VLAN 생성 확인");
        }
        return Ok((i.clone(), dst));
    }
    let nh = if d.kind == Kind::Host {
        match d.gateway {
            Some(g) => g,
            None => return stop(&d.name, format!("{}: 목적지 {} 는 다른 대역인데 기본 게이트웨이가 설정되지 않음", d.name, fmt_ip(dst)), "PC 의 기본 게이트웨이 설정"),
        }
    } else if d.kind == Kind::Router || d.ip_routing {
        let best = d.routes.iter().filter(|r| in_subnet(dst, r.net, r.len)).max_by_key(|r| r.len);
        match best {
            Some(r) => r.next_hop,
            None => return stop(&d.name, format!("{}: {} 로 가는 경로(라우팅 테이블)가 없음", d.name, fmt_ip(dst)), format!("`ip route {} {} <다음 라우터 주소>`", fmt_ip(dst & mask_bits(24)), mask_str(24))),
        }
    } else {
        match d.gateway {
            Some(g) if !transit => g,
            _ => return stop(&d.name, format!("{}: {} 로 가는 경로가 없음 (라우팅이 꺼져 있고 게이트웨이도 없음)", d.name, fmt_ip(dst)), "`ip routing` 또는 `ip default-gateway`"),
        }
    };
    match ifs.iter().find(|i| in_subnet(nh, i.ip, i.len)) {
        Some(i) if i.up => Ok((i.clone(), nh)),
        Some(i) => stop(&d.name, format!("{} {} 인터페이스가 꺼져 있음", d.name, i.label()), "`no shutdown`"),
        None => stop(&d.name, format!("{}: 게이트웨이/다음 홉 {} 가 이 장비의 연결된 대역 안에 없음 (IP·마스크 확인)", d.name, fmt_ip(nh)), "게이트웨이 주소와 IP/마스크가 같은 대역인지 확인"),
    }
}

fn mask_bits(len: u8) -> u32 {
    if len == 0 { 0 } else { !0u32 << (32 - len as u32) }
}

/// The first port of `from` on the shortest cable path to `to` (only switches are passed through).
fn first_hop(lab: &Lab, from: &str, to: &str) -> Option<String> {
    let mut seen: Vec<String> = vec![from.to_string()];
    let mut q: VecDeque<(String, String)> = VecDeque::new();
    for l in &lab.links {
        let (mine, other) = if l.a.0 == from { (&l.a, &l.b) } else if l.b.0 == from { (&l.b, &l.a) } else { continue };
        q.push_back((other.0.clone(), mine.1.clone()));
    }
    while let Some((dev, first)) = q.pop_front() {
        if dev == to {
            return Some(first);
        }
        if seen.contains(&dev) || lab.dev(&dev).map_or(true, |d| d.kind != Kind::Switch) {
            continue;
        }
        seen.push(dev.clone());
        for l in &lab.links {
            let other = if l.a.0 == dev { &l.b } else if l.b.0 == dev { &l.a } else { continue };
            q.push_back((other.0.clone(), first.clone()));
        }
    }
    None
}

fn vlan_list(s: &Option<BTreeSet<u16>>) -> String {
    match s {
        None => "모든 VLAN".into(),
        Some(s) if s.is_empty() => "없음".into(),
        Some(s) => s.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","),
    }
}

enum Loc {
    Arrive { dev: String, port: String, tag: Option<u16> },
    Inside { dev: String, vlan: u16 },
}

/// A frame from `from_dev`'s interface to the interface `to_if` of `to_dev`, through the switches between.
fn l2_deliver(lab: &Lab, from_dev: &str, from_if: &IfRef, to_dev: &str, to_if: &IfRef, hops: &mut Vec<String>) -> R<()> {
    let mut loc = match from_if {
        IfRef::Port(p) => {
            let d = lab.dev(from_dev).expect("device");
            match lab.peer(from_dev, p) {
                Some((q, qp)) => Loc::Arrive { dev: q.into(), port: qp.into(), tag: None },
                None => return stop(from_dev, format!("{} {} 에 케이블이 연결되어 있지 않음", d.name, short_port(p)), "토폴로지의 연결 확인"),
            }
        }
        IfRef::Svi(v) => Loc::Inside { dev: from_dev.into(), vlan: *v },
    };
    for _ in 0..32 {
        loc = match loc {
            Loc::Arrive { dev, port, tag } => {
                let d = lab.dev(&dev).expect("device");
                let p = d.port(&port).expect("port");
                if dev == to_dev {
                    if let IfRef::Port(tp) = to_if {
                        if *tp == port {
                            if p.shutdown {
                                return stop(&dev, format!("{} {} 포트가 shutdown 상태", dev, short_port(&port)), "해당 포트에 `no shutdown`");
                            }
                            return Ok(());
                        }
                    }
                }
                if d.kind != Kind::Switch {
                    return stop(&dev, format!("{} 에 도착했지만 이 프레임의 대상이 아니어서 버려짐", dev), "IP 주소/게이트웨이 확인");
                }
                if p.shutdown {
                    return stop(&dev, format!("{} {} 포트가 shutdown 상태라 프레임을 받지 못함", dev, short_port(&port)), "해당 포트에 `no shutdown`");
                }
                let vlan = if p.routed {
                    return stop(&dev, format!("{} {} 는 라우티드 포트(no switchport)라 스위칭하지 않음", dev, short_port(&port)), "`switchport` 로 되돌리기");
                } else if p.trunk {
                    let v = tag.unwrap_or(p.native);
                    if !p.allows(v) {
                        return stop(&dev, format!("{} {} 트렁크가 VLAN {} 을 허용하지 않음 (허용: {})", dev, short_port(&port), v, vlan_list(&p.allowed)), format!("`switchport trunk allowed vlan add {v}` ({dev} {})", short_port(&port)));
                    }
                    v
                } else {
                    if let Some(t) = tag {
                        return stop(&dev, format!("{} {} 는 access 포트인데 VLAN {} 태그가 붙은 프레임이 들어옴 (반대쪽이 트렁크인데 이쪽은 access)", dev, short_port(&port), t), format!("양쪽을 같은 모드로: `switchport mode trunk` ({dev} {})", short_port(&port)));
                    }
                    p.access_vlan
                };
                if !d.vlans.contains_key(&vlan) {
                    return stop(&dev, format!("{} 에 VLAN {} 이 만들어져 있지 않아 프레임이 전달되지 않음", dev, vlan), format!("`vlan {vlan}` ({dev})"));
                }
                hops.push(format!("{} {} (VLAN {})", dev, short_port(&port), vlan));
                Loc::Inside { dev, vlan }
            }
            Loc::Inside { dev, vlan } => {
                let d = lab.dev(&dev).expect("device");
                if dev == to_dev {
                    if let IfRef::Svi(v) = to_if {
                        if *v == vlan {
                            return Ok(());
                        }
                        return stop(&dev, format!("{} 의 Vlan{} 인터페이스로 가는 프레임이 VLAN {} 에 있음 (VLAN 이 다름)", dev, v, vlan), format!("보내는 쪽 포트를 VLAN {v} 로 (`switchport access vlan {v}`)"));
                    }
                }
                let eport = match (dev == to_dev, to_if) {
                    (true, IfRef::Port(tp)) => tp.clone(),
                    _ => match first_hop(lab, &dev, to_dev) {
                        Some(p) => p,
                        None => return stop(&dev, format!("{} 에서 {} 까지 이어지는 연결이 없음", dev, to_dev), "토폴로지의 연결 확인"),
                    },
                };
                let p = d.port(&eport).expect("port");
                if p.shutdown {
                    return stop(&dev, format!("{} {} 포트가 shutdown 상태라 프레임을 내보내지 못함", dev, short_port(&eport)), format!("`no shutdown` ({dev} {})", short_port(&eport)));
                }
                if p.routed {
                    return stop(&dev, format!("{} {} 는 라우티드 포트(no switchport)", dev, short_port(&eport)), "`switchport` 로 되돌리기");
                }
                let tagged = if p.trunk {
                    if !p.allows(vlan) {
                        return stop(&dev, format!("{} {} 트렁크가 VLAN {} 을 허용하지 않음 (허용: {})", dev, short_port(&eport), vlan, vlan_list(&p.allowed)), format!("`switchport trunk allowed vlan add {vlan}` ({dev} {})", short_port(&eport)));
                    }
                    (vlan != p.native).then_some(vlan)
                } else {
                    if p.access_vlan != vlan {
                        return stop(&dev, format!("{} {} 는 VLAN {} 포트인데 이 프레임은 VLAN {} 에 있음 → 다른 VLAN 이라 전달되지 않음", dev, short_port(&eport), p.access_vlan, vlan), format!("같은 VLAN 으로: `switchport access vlan {vlan}` ({dev} {})", short_port(&eport)));
                    }
                    None
                };
                match lab.peer(&dev, &eport) {
                    Some((q, qp)) => Loc::Arrive { dev: q.into(), port: qp.into(), tag: tagged },
                    None => return stop(&dev, format!("{} {} 에 케이블이 연결되어 있지 않음", dev, short_port(&eport)), "토폴로지의 연결 확인"),
                }
            }
        };
    }
    stop(from_dev, "프레임이 너무 오래 돌아서 버려짐 (고리 구성은 연습 모델이 지원하지 않음)", "")
}

pub struct Sent {
    pub hops: Vec<String>,
    pub src_ip: u32,
}

/// A packet from `from` (a host, router or switch) to `dst`.
pub fn send(lab: &Lab, from: &str, dst: u32) -> R<Sent> {
    let mut hops = vec![from.to_string()];
    send_via(lab, from, dst, &mut hops).map_err(|mut d| {
        d.path = hops;
        d
    })
}

fn send_via(lab: &Lab, from: &str, dst: u32, hops: &mut Vec<String>) -> R<Sent> {
    let mut cur = from.to_string();
    let mut src_ip: Option<u32> = None;
    for step in 0..16 {
        let d = lab.dev(&cur).expect("device");
        if l3_ifs(d).iter().any(|i| i.ip == dst) {
            return Ok(Sent { hops: hops.clone(), src_ip: src_ip.unwrap_or(dst) });
        }
        let transit = step > 0;
        if transit {
            if d.kind == Kind::Host {
                return stop(&cur, format!("{} 는 PC 라서 패킷을 전달하지 않음 (게이트웨이 주소가 PC 를 가리킴)", cur), "게이트웨이를 라우터/스위치 인터페이스 주소로");
            }
            if d.kind == Kind::Switch && !d.ip_routing {
                return stop(&cur, format!("{} 는 스위치인데 ip routing 이 꺼져 있어 VLAN 사이 패킷을 라우팅하지 않음", cur), format!("전역 설정에 `ip routing` ({cur})"));
            }
        }
        let (iface, next) = l3_lookup(d, dst, transit)?;
        src_ip.get_or_insert(iface.ip);
        let Some((od, oif)) = owner(lab, next) else {
            return stop(&cur, format!("{} 의 MAC 주소를 알 수 없음 (ARP 응답 없음): 그 IP 를 가진 장비가 없음", fmt_ip(next)), "IP 주소/게이트웨이 주소 확인");
        };
        if !oif.up {
            return stop(&od.name, format!("{} {} 인터페이스가 꺼져 있어 ARP 에 응답하지 못함", od.name, oif.label()), "`no shutdown` / VLAN 생성 확인");
        }
        l2_deliver(lab, &cur, &iface.name, &od.name, &oif.name, hops)?;
        hops.push(od.name.clone());
        if next == dst {
            return Ok(Sent { hops: hops.clone(), src_ip: src_ip.unwrap_or(0) });
        }
        cur = od.name.clone();
    }
    stop(from, "라우팅 고리(패킷이 계속 돌아 TTL 이 끝남)", "라우트 확인")
}

#[derive(Clone, Debug, Serialize)]
pub struct Trace {
    pub hops: Vec<String>,
    pub drop: Option<Drop>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PingResult {
    pub ok: bool,
    pub forward: Trace,
    /// The reply's way back (only worked out when the request arrived).
    pub back: Option<Trace>,
}

impl PingResult {
    pub fn failure(&self) -> Option<&Drop> {
        self.forward.drop.as_ref().or_else(|| self.back.as_ref().and_then(|b| b.drop.as_ref()))
    }
}

/// `ping` from `from` to `dst`: the request has to arrive and the reply has to come back.
pub fn ping(lab: &Lab, from: &str, dst: u32) -> PingResult {
    let sent = match send(lab, from, dst) {
        Ok(s) => s,
        Err(d) => return PingResult { ok: false, forward: Trace { hops: d.path.clone(), drop: Some(d) }, back: None },
    };
    let forward = Trace { hops: sent.hops, drop: None };
    let target = owner(lab, dst).map(|(d, _)| d.name.clone()).unwrap_or_default();
    if target == from {
        return PingResult { ok: true, forward, back: None };
    }
    match send(lab, &target, sent.src_ip) {
        Ok(b) => PingResult { ok: true, forward, back: Some(Trace { hops: b.hops, drop: None }) },
        Err(mut d) => {
            d.why = format!("돌아오는 길에서 막힘: {}", d.why);
            PingResult { ok: false, forward, back: Some(Trace { hops: d.path.clone(), drop: Some(d) }) }
        }
    }
}

/// Any address of `dev` that a ping can be sent to (first interface with an address).
pub fn any_ip(lab: &Lab, dev: &str) -> Option<u32> {
    lab.dev(dev).and_then(|d| l3_ifs(d).first().map(|i| i.ip))
}
