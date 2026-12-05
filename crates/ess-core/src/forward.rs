//! Saved local port forwards (like `ssh -L`) of a server. Only the definition lives in the vault;
//! whether one is switched on is memory-only state of the running app (see `ess-ssh`'s `forward`).

use crate::error::{Error, Result};
use crate::model::{new_id, VaultData};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Most saved forwards one server may have.
pub const FORWARDS_MAX: usize = 32;
/// Longest name of a forward, in characters.
pub const FORWARD_NAME_MAX: usize = 40;
/// Longest destination address (a host name can be 253 characters).
pub const FORWARD_HOST_MAX: usize = 253;

/// One saved forward: connections to `127.0.0.1:local_port` on this PC are tunnelled over SSH and
/// arrive at `dest_host:dest_port` **as seen from the server**. It is bound to this PC's loopback
/// address only, so only programs on this PC can use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub id: String,
    pub name: String,
    /// Port on this PC (127.0.0.1).
    pub local_port: u16,
    /// Address the server connects to (host name, IPv4 or IPv6).
    pub dest_host: String,
    pub dest_port: u16,
}

/// What the user typed when adding or changing a forward.
#[derive(Debug, Clone, Deserialize)]
pub struct ForwardInput {
    pub name: String,
    pub local_port: u16,
    pub dest_host: String,
    pub dest_port: u16,
}

fn bad(msg: &str) -> Error {
    Error::Invalid(msg.to_string())
}

pub fn validate_port(port: u16, what: &str) -> Result<()> {
    if port == 0 {
        return Err(Error::Invalid(format!("{what}는 1~65535 사이의 숫자여야 합니다.")));
    }
    Ok(())
}

/// Destination address: a host name, an IPv4 or an IPv6 address - nothing else (it is only ever
/// handed to the SSH protocol, never to a shell, but a strict shape keeps surprises out anyway).
pub fn validate_dest_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(bad("목적지 주소를 입력하세요."));
    }
    if host.len() > FORWARD_HOST_MAX {
        return Err(bad("목적지 주소가 너무 깁니다."));
    }
    if host.contains(':') {
        // IPv6: parse it, which also rejects every other character.
        return host
            .parse::<Ipv6Addr>()
            .map(|_| ())
            .map_err(|_| bad("목적지 주소가 올바른 IPv6 주소가 아닙니다."));
    }
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err(bad("목적지 주소에는 영문, 숫자, 점(.), 하이픈(-), 밑줄(_)만 쓸 수 있습니다."));
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        // Looks like an IPv4 address: it has to be a real one.
        return host.parse::<Ipv4Addr>().map(|_| ()).map_err(|_| bad("목적지 주소가 올바른 IPv4 주소가 아닙니다."));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(bad("목적지 주소(호스트 이름) 형식이 올바르지 않습니다."));
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(bad("이름을 입력하세요."));
    }
    if name.chars().count() > FORWARD_NAME_MAX {
        return Err(Error::Invalid(format!("이름은 {FORWARD_NAME_MAX}자까지 쓸 수 있습니다.")));
    }
    if name.chars().any(char::is_control) {
        return Err(bad("이름에 쓸 수 없는 문자가 있습니다."));
    }
    Ok(())
}

impl Forward {
    /// Check a forward as it will be used. Does not look at other forwards (see
    /// [`VaultData::save_forward`] for the "port already used" rule).
    pub fn validate(&self) -> Result<()> {
        validate_name(&self.name)?;
        validate_port(self.local_port, "출발지 포트")?;
        validate_dest_host(&self.dest_host)?;
        validate_port(self.dest_port, "목적지 포트")
    }

    /// `host:port` as shown to people (an IPv6 address gets its brackets).
    pub fn dest_label(&self) -> String {
        if self.dest_host.contains(':') {
            format!("[{}]:{}", self.dest_host, self.dest_port)
        } else {
            format!("{}:{}", self.dest_host, self.dest_port)
        }
    }
}

impl VaultData {
    /// Add a forward to a server (`id` = `None`) or change one. Returns its id. Rejects bad
    /// values and an 출발지 포트 that another forward of the same server already uses.
    pub fn save_forward(&mut self, server_id: &str, id: Option<&str>, input: ForwardInput) -> Result<String> {
        let fwd = Forward {
            id: id.map(str::to_string).unwrap_or_else(new_id),
            name: input.name.trim().to_string(),
            local_port: input.local_port,
            dest_host: input.dest_host.trim().to_string(),
            dest_port: input.dest_port,
        };
        fwd.validate()?;
        let server = self.server_mut(server_id)?;
        if let Some(other) = server.forwards.iter().find(|f| f.local_port == fwd.local_port && Some(f.id.as_str()) != id) {
            return Err(Error::Invalid(format!(
                "출발지 포트 {}는 이미 '{}' 포워딩이 쓰고 있습니다. 다른 번호를 고르세요.",
                fwd.local_port, other.name
            )));
        }
        match id {
            Some(id) => {
                let slot = server.forwards.iter_mut().find(|f| f.id == id).ok_or_else(|| Error::NotFound(format!("forward {id}")))?;
                *slot = fwd.clone();
            }
            None => {
                if server.forwards.len() >= FORWARDS_MAX {
                    return Err(Error::Invalid(format!("포트 포워딩은 서버마다 {FORWARDS_MAX}개까지 저장할 수 있습니다.")));
                }
                server.forwards.push(fwd.clone());
            }
        }
        Ok(fwd.id)
    }

    pub fn delete_forward(&mut self, server_id: &str, id: &str) -> Result<()> {
        let server = self.server_mut(server_id)?;
        let before = server.forwards.len();
        server.forwards.retain(|f| f.id != id);
        if server.forwards.len() == before {
            return Err(Error::NotFound(format!("forward {id}")));
        }
        Ok(())
    }

    pub fn forward(&self, server_id: &str, id: &str) -> Result<&Forward> {
        self.server(server_id)?.forwards.iter().find(|f| f.id == id).ok_or_else(|| Error::NotFound(format!("forward {id}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_key;
    use crate::model::{NewServer, Server};

    fn data() -> (VaultData, String) {
        let mut d = VaultData::default();
        let k = d.add_key(generate_key("k", 1).unwrap());
        let s = d
            .add_server(NewServer { name: "a".into(), host: "a.lan".into(), port: 22, user: "u".into(), key_id: k, tags: vec![], authorized_options: None })
            .unwrap();
        (d, s)
    }

    fn input(port: u16) -> ForwardInput {
        ForwardInput { name: "db".into(), local_port: port, dest_host: "127.0.0.1".into(), dest_port: 5432 }
    }

    #[test]
    fn older_vaults_have_no_forwards_and_new_ones_round_trip() {
        let old = r#"{"id":"a","name":"n","host":"h","port":22,"user":"u","key_id":"k"}"#;
        let s: Server = serde_json::from_str(old).unwrap();
        assert!(s.forwards.is_empty());

        let (mut d, sid) = data();
        let fid = d.save_forward(&sid, None, input(15432)).unwrap();
        let json = serde_json::to_string(&d).unwrap();
        let back: VaultData = serde_json::from_str(&json).unwrap();
        let f = back.forward(&sid, &fid).unwrap();
        assert_eq!((f.name.as_str(), f.local_port, f.dest_host.as_str(), f.dest_port), ("db", 15432, "127.0.0.1", 5432));
        // A vault written before forwards existed has no such key at all: it still loads.
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v["servers"][0].as_object_mut().unwrap().remove("forwards");
        let old: VaultData = serde_json::from_value(v).unwrap();
        assert!(old.servers[0].forwards.is_empty());
    }

    #[test]
    fn ports_must_be_1_to_65535() {
        let (mut d, sid) = data();
        assert!(d.save_forward(&sid, None, input(0)).is_err());
        assert!(d.save_forward(&sid, None, ForwardInput { dest_port: 0, ..input(8080) }).is_err());
        assert!(d.save_forward(&sid, None, input(1)).is_ok());
        assert!(d.save_forward(&sid, None, input(65535)).is_ok());
    }

    #[test]
    fn the_local_port_is_unique_per_server_but_may_stay_when_editing() {
        let (mut d, sid) = data();
        let a = d.save_forward(&sid, None, input(8080)).unwrap();
        let err = d.save_forward(&sid, None, ForwardInput { name: "other".into(), ..input(8080) }).unwrap_err().to_string();
        assert!(err.contains("8080") && err.contains("db"), "{err}");
        // Editing the same forward keeps its own port; moving it onto another one's port is refused.
        d.save_forward(&sid, Some(&a), ForwardInput { name: "renamed".into(), ..input(8080) }).unwrap();
        assert_eq!(d.forward(&sid, &a).unwrap().name, "renamed");
        let b = d.save_forward(&sid, None, input(8081)).unwrap();
        assert!(d.save_forward(&sid, Some(&b), input(8080)).is_err());
        assert_eq!(d.forward(&sid, &b).unwrap().local_port, 8081, "a rejected edit changes nothing");
        // Another server may use the same number.
        let k = d.keys[0].id.clone();
        let s2 = d.add_server(NewServer { name: "b".into(), host: "b.lan".into(), port: 22, user: "u".into(), key_id: k, tags: vec![], authorized_options: None }).unwrap();
        d.save_forward(&s2, None, input(8080)).unwrap();
    }

    #[test]
    fn destination_addresses_are_hostnames_or_ip_addresses_only() {
        for ok in ["127.0.0.1", "localhost", "db.internal", "my_db-1", "10.0.0.5", "::1", "fe80::1", "2001:db8::2", "a"] {
            assert!(validate_dest_host(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(254);
        for bad in ["", " ", "a b", "a;b", "$(x)", "a/b", "-x", "a..b", "a.-b.c", "999.1.1.1", "1.2.3", "[::1]", "::g", "a:b", "한글.com", "a\nb", &long] {
            assert!(validate_dest_host(bad).is_err(), "{bad:?}");
        }
        assert!(validate_dest_host(&"a".repeat(64)).is_err(), "a label is at most 63 characters");
        assert!(validate_dest_host(&format!("{0}.{0}.{0}", "a".repeat(63))).is_ok());
    }

    #[test]
    fn names_are_trimmed_and_limited() {
        let (mut d, sid) = data();
        assert!(d.save_forward(&sid, None, ForwardInput { name: "  ".into(), ..input(9000) }).is_err());
        assert!(d.save_forward(&sid, None, ForwardInput { name: "a".repeat(41), ..input(9000) }).is_err());
        assert!(d.save_forward(&sid, None, ForwardInput { name: "a\u{7}b".into(), ..input(9000) }).is_err());
        let id = d.save_forward(&sid, None, ForwardInput { name: "  데이터베이스  ".into(), ..input(9000) }).unwrap();
        assert_eq!(d.forward(&sid, &id).unwrap().name, "데이터베이스");
        let err = d.save_forward(&sid, None, ForwardInput { dest_host: "x y".into(), ..input(9001) }).unwrap_err();
        assert!(err.to_string().contains("목적지 주소"), "{err}");
    }

    #[test]
    fn delete_and_the_per_server_limit() {
        let (mut d, sid) = data();
        let a = d.save_forward(&sid, None, input(7000)).unwrap();
        d.delete_forward(&sid, &a).unwrap();
        assert!(d.delete_forward(&sid, &a).is_err());
        for i in 0..FORWARDS_MAX as u16 {
            d.save_forward(&sid, None, input(7100 + i)).unwrap();
        }
        assert!(d.save_forward(&sid, None, input(7500)).is_err());
        assert!(d.save_forward("nope", None, input(7500)).is_err());
    }

    #[test]
    fn dest_label_brackets_ipv6() {
        let f = Forward { id: "i".into(), name: "n".into(), local_port: 1, dest_host: "::1".into(), dest_port: 80 };
        assert_eq!(f.dest_label(), "[::1]:80");
    }
}
