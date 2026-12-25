//! What `iptables -S` really does with a new connection from outside, following jumps into other chains.
//! Front ends (Shorewall, CSF, ferm, SuSEfirewall2, …) keep their port rules in chains of their own, so the
//! `INPUT` chain alone says nothing about them.

use std::collections::HashMap;

/// The answer for one port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Open,
    /// Only some sources get in.
    Limited,
    Closed,
    Unknown,
}

/// Does a rule apply to a new connection from outside to this port? The order is "how sure".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hit {
    Yes,
    /// Only for some sources (an address, a set, another network card).
    Some,
    /// Cannot tell.
    Maybe,
    No,
}

#[derive(Default)]
struct Seen {
    limited: bool,
    maybe_allow: bool,
    maybe_deny: bool,
}

struct Table<'a> {
    policy_allows: bool,
    chains: HashMap<&'a str, Vec<Vec<&'a str>>>,
}

/// The words of a rule; `"a b"` stays one word.
fn words(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        if c == '"' && !line[..i].ends_with('\\') {
            quoted = !quoted;
        }
        if c.is_whitespace() && !quoted {
            if let Some(s) = start.take() {
                out.push(&line[s..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        out.push(&line[s..]);
    }
    out
}

fn table(lines: &[String]) -> Option<Table<'_>> {
    let mut policy_allows = None;
    let mut chains: HashMap<&str, Vec<Vec<&str>>> = HashMap::new();
    for l in lines {
        let w = words(l.trim());
        match w.as_slice() {
            ["-P", "INPUT", p, ..] => policy_allows = Some(*p == "ACCEPT"),
            ["-N", name] => {
                chains.entry(name).or_default();
            }
            ["-A", name, rest @ ..] => chains.entry(name).or_default().push(rest.to_vec()),
            _ => {}
        }
    }
    Some(Table { policy_allows: policy_allows?, chains })
}

fn port_in(list: &str, port: u16) -> Option<bool> {
    for part in list.split(',') {
        let hit = match part.split_once(':') {
            Some((a, b)) => (a.parse::<u16>().ok()?..=b.parse::<u16>().ok()?).contains(&port),
            None => part.parse::<u16>().ok()? == port,
        };
        if hit {
            return Some(true);
        }
    }
    Some(false)
}

/// The card matches a name like `eth0` or `eth+`.
fn card_is(pattern: &str, card: &str) -> bool {
    match pattern.strip_suffix('+') {
        Some(p) => card.starts_with(p),
        None => pattern == card,
    }
}

/// Cards that never carry traffic from outside: the machine itself and its containers / virtual machines.
fn inner_card(name: &str) -> bool {
    name == "lo" || ["docker", "br-", "veth", "virbr", "cni", "flannel", "cali"].iter().any(|p| name.starts_with(p))
}

fn yes_no(b: bool) -> Hit {
    if b { Hit::Yes } else { Hit::No }
}

/// Addresses no connection from outside comes from or is meant for.
fn not_outside(addr: &str) -> bool {
    addr.starts_with("127.") || addr.starts_with("224.") || addr.starts_with("255.255.255.255") || addr.starts_with("ff00:") || addr == "::1/128" || addr == "::1"
}

/// The conditions of one rule → (does it apply, is it only a rate limit, what it does, is it a goto).
fn read<'a>(rule: &[&'a str], port: u16, proto: &str, card: Option<&str>) -> (Hit, bool, &'a str, bool) {
    let mut hit = Hit::Yes;
    let mut throttle = false;
    let mut negate = false;
    let mut i = 0;
    while i < rule.len() {
        let w = rule[i];
        let arg = rule.get(i + 1).copied().unwrap_or("");
        let not = std::mem::take(&mut negate);
        let flip = |h: Hit| match (not, h) {
            (true, Hit::Yes) => Hit::No,
            (true, Hit::No) => Hit::Yes,
            (_, h) => h,
        };
        let mut used = 2;
        let h = match w {
            "!" => {
                negate = true;
                i += 1;
                continue;
            }
            "-j" | "-g" => return (hit, throttle, arg, w == "-g"),
            "-p" => flip(yes_no(arg == proto || arg == "all" || arg == "0")),
            "-m" => {
                if matches!(arg, "limit" | "hashlimit" | "recent" | "connlimit") {
                    throttle = true;
                }
                if matches!(arg, "tcp" | "udp" | "multiport" | "comment" | "state" | "conntrack" | "addrtype" | "icmp" | "icmp6" | "limit" | "hashlimit" | "recent" | "connlimit" | "set" | "mac" | "pkttype" | "geoip") {
                    Hit::Yes
                } else {
                    Hit::Maybe
                }
            }
            "--dport" | "--dports" => match port_in(arg, port) {
                Some(b) => flip(yes_no(b)),
                None => Hit::Maybe,
            },
            "--sport" | "--sports" => {
                if arg == "0" && !not { Hit::No } else { Hit::Maybe }
            }
            "-s" => match arg {
                "0.0.0.0/0" | "::/0" => flip(Hit::Yes),
                a if not_outside(a) => flip(Hit::No),
                // "everyone but these" is everyone, for this question
                _ if not => Hit::Yes,
                _ => Hit::Some,
            },
            "-d" => {
                if not_outside(arg) { flip(Hit::No) } else if not { Hit::Yes } else { Hit::Maybe }
            }
            "-i" => {
                if inner_card(arg) {
                    flip(Hit::No)
                } else {
                    match card {
                        Some(c) if card_is(arg, c) => flip(Hit::Yes),
                        Some(_) if not => Hit::Yes,
                        Some(_) => Hit::Some,
                        None => Hit::Maybe,
                    }
                }
            }
            "--state" | "--ctstate" => flip(yes_no(arg.split(',').any(|s| s == "NEW"))),
            "--dst-type" => match arg {
                "LOCAL" => flip(Hit::Yes),
                "BROADCAST" | "MULTICAST" | "ANYCAST" => flip(Hit::No),
                _ => Hit::Maybe,
            },
            "--src-type" => match arg {
                "BROADCAST" | "MULTICAST" | "ANYCAST" | "LOCAL" => flip(Hit::No),
                _ => Hit::Maybe,
            },
            "--pkt-type" => flip(yes_no(arg == "unicast")),
            "--tcp-flags" => {
                used = 3;
                // a new connection's first packet carries SYN and nothing else
                let set = rule.get(i + 2).copied().unwrap_or("");
                let has = |list: &str, f: &str| list == "ALL" || list.split(',').any(|x| x == f);
                flip(yes_no(["FIN", "SYN", "RST", "PSH", "ACK", "URG"].iter().all(|f| !has(arg, f) || has(set, f) == (*f == "SYN"))))
            }
            "--syn" => {
                used = 1;
                flip(Hit::Yes)
            }
            "--icmp-type" | "--icmpv6-type" => Hit::No,
            "--match-set" => {
                used = 3;
                if rule.get(i + 2).is_some_and(|d| d.starts_with("src")) { Hit::Some } else { Hit::Maybe }
            }
            "--mac-source" | "--src-cc" | "--source-country" => Hit::Some,
            "--comment" | "--name" | "--seconds" | "--hitcount" | "--mask" | "--connlimit-above" | "--connlimit-upto" | "--connlimit-mask" | "--reject-with" => Hit::Yes,
            "--set" | "--update" | "--rcheck" | "--rsource" | "--rdest" | "--reap" | "--rttl" | "--connlimit-saddr" | "--connlimit-daddr" => {
                used = 1;
                Hit::Yes
            }
            o if o.starts_with("--limit") || o.starts_with("--hashlimit") => Hit::Yes,
            _ => {
                used = 1;
                Hit::Maybe
            }
        };
        hit = hit.max(h);
        i += used;
    }
    (hit, throttle, "", false)
}

/// Walks one chain. `mode` is how sure we are that our connection is in it. `Some(allow)`: decided for everyone.
#[allow(clippy::too_many_arguments)]
fn walk(t: &Table, chain: &str, mode: Hit, port: u16, proto: &str, card: Option<&str>, seen: &mut Seen, depth: u8, decided_by_rule: &mut bool) -> Option<bool> {
    let rules = t.chains.get(chain)?;
    // after a "maybe" RETURN, whatever follows is only "maybe" too
    let mut mode = mode;
    for rule in rules {
        let (local, throttle, target, goto) = read(rule, port, proto, card);
        if local == Hit::No || target.is_empty() {
            continue;
        }
        let hit = local.max(mode);
        let verdict = match target {
            "ACCEPT" => Some(true),
            // "drop what comes too fast" does not close a port
            "DROP" | "REJECT" if throttle => continue,
            "DROP" | "REJECT" => Some(false),
            _ => None,
        };
        if let Some(allow) = verdict {
            match hit {
                Hit::Yes => {
                    *decided_by_rule = true;
                    return Some(allow);
                }
                Hit::Some => seen.limited |= allow,
                _ => {
                    seen.maybe_allow |= allow;
                    seen.maybe_deny |= !allow;
                }
            }
            if local == Hit::Yes {
                return None;
            }
            continue;
        }
        match target {
            "RETURN" => {
                if local == Hit::Yes {
                    return None;
                }
                if local == Hit::Maybe {
                    mode = Hit::Maybe;
                }
            }
            "LOG" | "NFLOG" | "ULOG" | "AUDIT" | "CT" | "NOTRACK" | "MARK" | "CONNMARK" | "TRACE" | "SET" | "TCPMSS" | "CHECKSUM" | "SECMARK" | "CONNSECMARK" => {}
            next if t.chains.contains_key(next) && depth < 24 => {
                if let Some(allow) = walk(t, next, hit, port, proto, card, seen, depth + 1, decided_by_rule) {
                    return Some(allow);
                }
                if goto && local == Hit::Yes {
                    return None;
                }
            }
            // a tool that only bans addresses, listed without its own chain
            other if crate::firewall::passes_by(other) => {}
            _ => {
                seen.maybe_allow = true;
                seen.maybe_deny = true;
            }
        }
    }
    None
}

/// The answer for `port`/`proto`, and whether a rule (not just the policy) decided it. `None`: no `INPUT` chain.
pub(crate) fn reach(lines: &[String], port: u16, proto: &str, card: Option<&str>) -> Option<(Reach, bool)> {
    let t = table(lines)?;
    let mut seen = Seen::default();
    let mut by_rule = false;
    let allow = walk(&t, "INPUT", Hit::Yes, port, proto, card, &mut seen, 0, &mut by_rule).unwrap_or(t.policy_allows);
    let r = match allow {
        true if seen.maybe_deny => Reach::Unknown,
        true => Reach::Open,
        false if seen.maybe_allow => Reach::Unknown,
        false if seen.limited => Reach::Limited,
        false => Reach::Closed,
    };
    Some((r, by_rule))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
    }

    fn at(t: &[String], port: u16) -> Reach {
        reach(t, port, "tcp", Some("eth0")).unwrap().0
    }

    /// What Shorewall 5 really wrote for `net → fw: 22, 80, 443; 5432 from 10.0.0.0/8` (abridged).
    #[test]
    fn shorewalls_chains_are_followed() {
        let t = lines(r#"
            -P INPUT DROP
            -N dynamic
            -N logflags
            -N net-fw
            -N reject
            -N shorewall
            -N tcpflags
            -A INPUT -i eth0 -j net-fw
            -A INPUT -i lo -j ACCEPT
            -A INPUT -m addrtype --dst-type BROADCAST -j DROP
            -A INPUT -g reject
            -A logflags -m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-mode srcip --hashlimit-name lograte -j LOG --log-prefix "logflags DROP " --log-level 6 --log-ip-options
            -A logflags -j DROP
            -A net-fw -m conntrack --ctstate INVALID,NEW,UNTRACKED -j dynamic
            -A net-fw -p tcp -j tcpflags
            -A net-fw -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
            -A net-fw -p tcp -m tcp --dport 22 -j ACCEPT
            -A net-fw -p tcp -m multiport --dports 80,443 -j ACCEPT
            -A net-fw -s 10.0.0.0/8 -p tcp -m tcp --dport 5432 -j ACCEPT
            -A net-fw -j DROP
            -A reject -m addrtype --src-type BROADCAST -j DROP
            -A reject -s 224.0.0.0/4 -j DROP
            -A reject -p igmp -j DROP
            -A reject -p tcp -j REJECT --reject-with tcp-reset
            -A reject -j REJECT --reject-with icmp-host-prohibited
            -A shorewall -m recent --set --name %CURRENTTIME --mask 255.255.255.255 --rsource
            -A tcpflags -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -g logflags
            -A tcpflags -p tcp -m tcp --tcp-flags SYN,RST SYN,RST -g logflags
            -A tcpflags -p tcp -m tcp --tcp-flags FIN,SYN FIN,SYN -g logflags
            -A tcpflags -p tcp -m tcp --sport 0 --tcp-flags FIN,SYN,RST,ACK SYN -g logflags
        "#);
        assert_eq!((at(&t, 22), at(&t, 80), at(&t, 443)), (Reach::Open, Reach::Open, Reach::Open));
        assert_eq!(at(&t, 5432), Reach::Limited);
        assert_eq!(at(&t, 3306), Reach::Closed);
    }

    #[test]
    fn return_goto_and_other_network_cards() {
        let t = lines("
            -P INPUT DROP
            -N a
            -N b
            -A INPUT -i eth1 -j ACCEPT
            -A INPUT -j a
            -A INPUT -p tcp --dport 9 -j ACCEPT
            -A a -p tcp --dport 7 -j RETURN
            -A a -p tcp --dport 8 -g b
            -A a -p tcp --dport 7 -j ACCEPT
            -A a -p tcp --dport 8 -j ACCEPT
            -A a -p tcp --dport 80 -m hashlimit --hashlimit-above 20/min --hashlimit-mode srcip --hashlimit-name w -j DROP
            -A a -p tcp --dport 80 -j ACCEPT
            -A b -p udp -j ACCEPT
        ");
        // another network card lets in what arrives on it: not from everyone
        assert_eq!(at(&t, 7), Reach::Limited, "RETURN skips the ACCEPT in the chain");
        assert_eq!(at(&t, 8), Reach::Limited, "after a goto the calling chain is left too");
        assert_eq!(at(&t, 9), Reach::Open);
        assert_eq!(at(&t, 80), Reach::Open, "a rate limit does not close the port");
        // without knowing the card to the outside, its rules are not guessed
        assert_eq!(reach(&t, 22, "tcp", None).unwrap().0, Reach::Unknown);
    }

    #[test]
    fn what_cannot_be_read_stays_unknown() {
        let t = lines("
            -P INPUT DROP
            -A INPUT -m string --string x --algo bm -j ACCEPT
            -A INPUT -p tcp --dport 22 -j ACCEPT
        ");
        assert_eq!(at(&t, 22), Reach::Open);
        assert_eq!(at(&t, 80), Reach::Unknown);
        let q = lines("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 25 -j NFQUEUE");
        assert_eq!((at(&q, 25), at(&q, 26)), (Reach::Unknown, Reach::Open));
    }
}
