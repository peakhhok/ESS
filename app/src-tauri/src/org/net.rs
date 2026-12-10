//! The address a member may sign in from: one IP, or one range (CIDR). Required for every member.

use std::net::IpAddr;

/// One allowed IP or range, in the form it is stored and shown (`203.0.113.7` or `10.0.0.0/24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedNet {
    addr: IpAddr,
    prefix: u8,
}

const WHAT: &str = "허용 IP 는 IP 주소 하나(예: 203.0.113.7)나 대역 하나(예: 10.0.0.0/24)로 적으세요";

impl AllowedNet {
    /// Parse `text`: an address, or `address/prefix`. Anything else (several entries, names, an empty text) is refused,
    /// and so is a range so wide that it would let almost anyone in (wider than /8 for IPv4, /16 for IPv6).
    pub fn parse(text: &str) -> Result<AllowedNet, String> {
        let text = text.trim();
        if text.is_empty() || text.contains([',', ' ', ';']) {
            return Err(WHAT.into());
        }
        let (a, p) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr = a.parse().map_err(|_| WHAT.to_string())?;
        let addr = addr.to_canonical();
        if addr.is_unspecified() || addr.is_multicast() {
            return Err("이 주소는 쓸 수 없습니다".into());
        }
        let max = if addr.is_ipv4() { 32u8 } else { 128u8 };
        let prefix = match p {
            None => max,
            Some(p) => p.parse::<u8>().map_err(|_| WHAT.to_string())?,
        };
        if prefix > max {
            return Err(WHAT.into());
        }
        let min = if addr.is_ipv4() { 8 } else { 16 };
        if prefix < min {
            return Err(format!("범위가 너무 넓습니다 (/{min} 보다 좁게 적으세요)"));
        }
        Ok(AllowedNet { addr: mask(addr, prefix), prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.prefix) == self.addr
    }

    /// The text for an OpenSSH `source-address` option and for the screen.
    pub fn text(&self) -> String {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max { self.addr.to_string() } else { format!("{}/{}", self.addr, self.prefix) }
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            IpAddr::V4((u32::from(v) & m).into())
        }
        IpAddr::V6(v) => {
            let m = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
            IpAddr::V6((u128::from(v) & m).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn one_address_or_one_range_and_nothing_else() {
        assert_eq!(AllowedNet::parse(" 203.0.113.7 ").unwrap().text(), "203.0.113.7");
        assert_eq!(AllowedNet::parse("10.0.0.5/24").unwrap().text(), "10.0.0.0/24", "a range is stored as its network");
        assert_eq!(AllowedNet::parse("2001:db8::1").unwrap().text(), "2001:db8::1");
        for bad in ["", "  ", "10.0.0.1, 10.0.0.2", "10.0.0.1 10.0.0.2", "a.b.c.d", "10.0.0.0/33", "10.0.0.0/x", "0.0.0.0", "0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/15", "224.0.0.1", "localhost"] {
            assert!(AllowedNet::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn it_matches_only_inside_the_address_or_range() {
        let n = AllowedNet::parse("192.168.10.0/24").unwrap();
        assert!(n.contains(ip("192.168.10.1")) && n.contains(ip("192.168.10.254")));
        assert!(!n.contains(ip("192.168.11.1")) && !n.contains(ip("10.0.0.1")) && !n.contains(ip("::1")));
        let one = AllowedNet::parse("203.0.113.7").unwrap();
        assert!(one.contains(ip("203.0.113.7")) && !one.contains(ip("203.0.113.8")));
        // an IPv4 peer seen through an IPv6 socket is the same address
        assert!(one.contains(ip("::ffff:203.0.113.7")));
        let v6 = AllowedNet::parse("2001:db8:1::/48").unwrap();
        assert!(v6.contains(ip("2001:db8:1:ffff::1")) && !v6.contains(ip("2001:db8:2::1")) && !v6.contains(ip("192.0.2.1")));
    }
}
