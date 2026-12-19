//! The Cisco IOS-style console of a practice device: prompts and modes, abbreviated commands
//! (`conf t`, `sh vlan br`, `int gi0/1`), `no …`, `do …`, and the `show` outputs people look at.
//! Only the commands whose effect the model calculates are interpreted; a list of common ones that
//! do not matter for packet flow is accepted with a note, everything else is "Invalid input".

use super::reach;
use super::*;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    User,
    Priv,
    Config,
    If,
    Vlan,
}

#[derive(Clone, Debug, Serialize)]
pub struct Session {
    pub device: String,
    pub mode: Mode,
    /// Interface mode: the ports (or `VlanN`) being configured. Vlan mode: the VLAN id.
    pub targets: Vec<String>,
    pub vlan: Option<u16>,
}

struct Cmd {
    modes: &'static str,
    pat: &'static str,
    id: &'static str,
}

// modes: U user, P privileged, C global config, I interface, V vlan
const CMDS: &[Cmd] = &[
    Cmd { modes: "U", pat: "enable", id: "enable" },
    Cmd { modes: "P", pat: "disable", id: "disable" },
    Cmd { modes: "P", pat: "configure terminal", id: "conf" },
    Cmd { modes: "UPCIV", pat: "exit", id: "exit" },
    Cmd { modes: "UP", pat: "logout", id: "logout" },
    Cmd { modes: "CIV", pat: "end", id: "end" },
    Cmd { modes: "UP", pat: "show running-config", id: "sh-run" },
    Cmd { modes: "UP", pat: "show vlan brief", id: "sh-vlan" },
    Cmd { modes: "UP", pat: "show vlan", id: "sh-vlan-full" },
    Cmd { modes: "UP", pat: "show interfaces status", id: "sh-status" },
    Cmd { modes: "UP", pat: "show interfaces trunk", id: "sh-trunk" },
    Cmd { modes: "UP", pat: "show interfaces <n> switchport", id: "sh-swport" },
    Cmd { modes: "UP", pat: "show ip interface brief", id: "sh-ipbr" },
    Cmd { modes: "UP", pat: "show ip route", id: "sh-route" },
    Cmd { modes: "UP", pat: "ping <n>", id: "ping" },
    Cmd { modes: "P", pat: "write memory", id: "save" },
    Cmd { modes: "P", pat: "write", id: "save" },
    Cmd { modes: "P", pat: "copy running-config startup-config", id: "save" },
    Cmd { modes: "CIV", pat: "hostname <n>", id: "hostname" },
    Cmd { modes: "CIV", pat: "vlan <n>", id: "vlan" },
    Cmd { modes: "V", pat: "name <n>", id: "vlan-name" },
    Cmd { modes: "CIV", pat: "interface <rest>", id: "interface" },
    Cmd { modes: "CIV", pat: "ip routing", id: "ip-routing" },
    Cmd { modes: "CIV", pat: "ip route <n> <n> <n>", id: "ip-route" },
    Cmd { modes: "CIV", pat: "ip default-gateway <n>", id: "default-gw" },
    Cmd { modes: "I", pat: "switchport mode <n>", id: "sw-mode" },
    Cmd { modes: "I", pat: "switchport access vlan <n>", id: "sw-access" },
    Cmd { modes: "I", pat: "switchport trunk allowed vlan <rest>", id: "sw-allowed" },
    Cmd { modes: "I", pat: "switchport trunk native vlan <n>", id: "sw-native" },
    Cmd { modes: "I", pat: "switchport", id: "switchport" },
    Cmd { modes: "I", pat: "shutdown", id: "shutdown" },
    Cmd { modes: "I", pat: "ip address <n> <n>", id: "ip-address" },
    Cmd { modes: "I", pat: "description <rest>", id: "description" },
];

/// Accepted without an effect on the model (typed in real configs, irrelevant to where packets go here).
const NO_EFFECT: &[&str] = &[
    "spanning-tree", "logging", "service", "line", "banner", "ntp", "snmp-server", "username", "enable secret", "enable password",
    "ip domain", "crypto", "login", "password", "transport", "exec-timeout", "speed", "duplex", "switchport nonegotiate", "switchport port-security",
    "switchport trunk encapsulation", "mls", "errdisable", "no ip domain", "cdp", "lldp", "vtp", "clock", "ip ssh", "aaa", "archive", "ip name-server",
    "storm-control", "power inline", "udld", "ip http", "no ip http", "ip classless", "no ip classless", "interface-vlan",
];

enum Matched {
    Hit(&'static Cmd, Vec<String>),
    Incomplete,
    Ambiguous,
    Invalid,
}

fn mode_ch(m: Mode) -> char {
    match m {
        Mode::User => 'U',
        Mode::Priv => 'P',
        Mode::Config => 'C',
        Mode::If => 'I',
        Mode::Vlan => 'V',
    }
}

/// Every word may be shortened (`sh vl br`); `<n>` takes one word, `<rest>` the rest of the line.
fn match_cmd(mode: Mode, toks: &[&str]) -> Matched {
    let ch = mode_ch(mode);
    let mut full: Vec<(&'static Cmd, Vec<String>, bool)> = Vec::new();
    let mut incomplete = false;
    for c in CMDS.iter().filter(|c| c.modes.contains(ch)) {
        let words: Vec<&str> = c.pat.split(' ').collect();
        let mut args = Vec::new();
        let mut exact = true;
        let mut i = 0;
        let mut ok = true;
        let mut short = false;
        for w in &words {
            if i >= toks.len() {
                short = true;
                break;
            }
            match *w {
                "<n>" => {
                    args.push(toks[i].to_string());
                    i += 1;
                }
                "<rest>" => {
                    args.push(toks[i..].join(" "));
                    i = toks.len();
                }
                lit => {
                    let t = toks[i].to_ascii_lowercase();
                    if !lit.starts_with(&t) {
                        ok = false;
                        break;
                    }
                    exact &= t == lit;
                    i += 1;
                }
            }
        }
        if !ok {
            continue;
        }
        if short {
            incomplete = true;
        } else if i == toks.len() {
            full.push((c, args, exact));
        }
    }
    match full.len() {
        0 => {
            if incomplete {
                Matched::Incomplete
            } else {
                Matched::Invalid
            }
        }
        1 => {
            let (c, a, _) = full.remove(0);
            Matched::Hit(c, a)
        }
        _ => {
            let exacts: Vec<_> = full.iter().filter(|f| f.2).collect();
            if exacts.len() == 1 {
                let (c, a, _) = exacts[0].clone();
                Matched::Hit(c, a)
            } else if full.windows(2).all(|w| w[0].0.id == w[1].0.id) {
                let (c, a, _) = full.remove(0);
                Matched::Hit(c, a)
            } else {
                Matched::Ambiguous
            }
        }
    }
}

const INVALID: &str = "% Invalid input detected.";

fn ports_of(arg: &str) -> Option<Vec<String>> {
    // "gi0/1", "gi0/1 - 3", "gi0/1-3,gi0/5"
    let joined: String = arg.split_whitespace().collect::<Vec<_>>().join("");
    let mut out = Vec::new();
    for part in joined.split(',') {
        if let Some((l, r)) = part.rsplit_once('-') {
            let first = canon_port(l)?;
            let (pre, a) = first.rsplit_once('/')?;
            let a: u32 = a.parse().ok()?;
            let b: u32 = r.rsplit('/').next()?.parse().ok()?;
            if b < a || b - a > 48 {
                return None;
            }
            for n in a..=b {
                out.push(format!("{pre}/{n}"));
            }
        } else {
            out.push(canon_port(part)?);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn vlan_id(s: &str) -> Option<u16> {
    let n: u16 = s.parse().ok()?;
    (1..=4094).contains(&n).then_some(n)
}

/// `10,20,30-40` → ids.
fn vlan_set(s: &str) -> Option<BTreeSet<u16>> {
    let mut out = BTreeSet::new();
    for part in s.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let (a, b) = (vlan_id(a.trim())?, vlan_id(b.trim())?);
            if b < a {
                return None;
            }
            out.extend(a..=b);
        } else {
            out.insert(vlan_id(part)?);
        }
    }
    Some(out)
}

fn range_text(set: &BTreeSet<u16>) -> String {
    let v: Vec<u16> = set.iter().copied().collect();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        parts.push(if j > i { format!("{}-{}", v[i], v[j]) } else { v[i].to_string() });
        i = j + 1;
    }
    parts.join(",")
}

#[derive(Serialize)]
pub struct Completion {
    pub line: String,
    pub options: Vec<String>,
}

#[derive(Serialize)]
pub struct CmdInfo {
    pub usage: String,
    pub desc: String,
}

#[derive(Serialize)]
pub struct CommandList {
    pub mode: String,
    pub tip: String,
    pub items: Vec<CmdInfo>,
}

/// What each `<n>` of a command stands for, in order.
fn arg_names(id: &str) -> &'static [&'static str] {
    match id {
        "sh-swport" => &["포트"],
        "ping" => &["주소"],
        "hostname" | "vlan-name" => &["이름"],
        "vlan" | "sw-access" | "sw-native" => &["VLAN번호"],
        "interface" => &["포트"],
        "ip-route" => &["네트워크", "마스크", "다음 홉"],
        "default-gw" => &["주소"],
        "sw-mode" => &["access 또는 trunk"],
        "sw-allowed" => &["VLAN목록"],
        "ip-address" => &["주소", "마스크"],
        "description" => &["설명"],
        _ => &[],
    }
}

fn usage(c: &Cmd) -> String {
    let names = arg_names(c.id);
    let mut k = 0;
    c.pat
        .split(' ')
        .map(|w| {
            if w == "<n>" || w == "<rest>" {
                let n = names.get(k).copied().unwrap_or("값");
                k += 1;
                format!("<{n}>")
            } else {
                w.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn desc(id: &str) -> &'static str {
    match id {
        "enable" => "특권 모드로 올라갑니다",
        "disable" => "사용자 모드로 내려갑니다",
        "conf" => "설정을 시작합니다 (줄여서 conf t)",
        "exit" => "한 단계 나갑니다",
        "logout" => "콘솔을 끝냅니다",
        "end" => "설정 모드에서 한 번에 특권 모드로 나갑니다 (Ctrl+Z 와 같음)",
        "sh-run" => "지금 설정 전체를 봅니다",
        "sh-vlan" => "VLAN 목록과 각 VLAN 에 속한 포트를 봅니다",
        "sh-status" => "포트별 연결 상태·VLAN·속도를 한눈에 봅니다",
        "sh-trunk" => "트렁크 포트와 허용된 VLAN 을 봅니다",
        "sh-swport" => "한 포트의 스위치포트 설정(모드·VLAN)을 봅니다",
        "sh-ipbr" => "인터페이스별 IP 주소와 상태를 한 줄씩 봅니다",
        "sh-route" => "라우팅 테이블을 봅니다",
        "ping" => "해당 주소로 패킷이 가는지 확인합니다",
        "save" => "지금 설정을 저장합니다 (저장하지 않으면 재부팅 때 사라짐)",
        "hostname" => "장비 이름을 바꿉니다",
        "vlan" => "VLAN 을 만들거나 설정 모드로 들어갑니다",
        "vlan-name" => "VLAN 에 이름을 붙입니다",
        "interface" => "포트 설정 모드로 들어갑니다 (예: interface gi0/1, interface range gi0/1 - 4, interface vlan 10)",
        "ip-routing" => "스위치를 라우터처럼 쓰는 라우팅 기능을 켭니다 (L3 스위치)",
        "ip-route" => "고정 경로를 추가합니다 (예: ip route 10.2.0.0 255.255.0.0 10.0.0.2)",
        "default-gw" => "L2 스위치가 관리용으로 쓰는 게이트웨이를 정합니다",
        "sw-mode" => "포트를 access(PC 연결) 또는 trunk(스위치 연결)로 정합니다",
        "sw-access" => "access 포트가 속할 VLAN 을 정합니다",
        "sw-allowed" => "트렁크로 통과시킬 VLAN 을 정합니다 (예: 10,20 또는 add 30)",
        "sw-native" => "트렁크에서 태그 없이 지나가는 VLAN(native)을 정합니다",
        "switchport" => "포트를 L2 스위치 포트로 만듭니다",
        "shutdown" => "포트를 끕니다 (켜려면 no shutdown)",
        "ip-address" => "IP 주소와 마스크를 줍니다 (예: ip address 10.0.0.1 255.255.255.0)",
        "description" => "포트에 설명을 적어 둡니다",
        _ => "",
    }
}

impl Session {
    pub fn new(device: &str) -> Session {
        Session { device: device.into(), mode: Mode::User, targets: Vec::new(), vlan: None }
    }

    pub fn prompt(&self, lab: &Lab) -> String {
        let h = lab.dev(&self.device).map(|d| d.hostname.clone()).unwrap_or_default();
        match self.mode {
            Mode::User => format!("{h}>"),
            Mode::Priv => format!("{h}#"),
            Mode::Config => format!("{h}(config)#"),
            Mode::If => format!("{h}(config-{})#", if self.targets.len() > 1 { "if-range" } else { "if" }),
            Mode::Vlan => format!("{h}(config-vlan)#"),
        }
    }

    /// Run one line and return what the console prints (empty for most configuration commands).
    pub fn exec(&mut self, lab: &mut Lab, line: &str) -> String {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') {
            return String::new();
        }
        let mut toks: Vec<&str> = line.split_whitespace().collect();
        let mut neg = false;
        let mut run_mode = self.mode;
        if matches!(self.mode, Mode::Config | Mode::If | Mode::Vlan) && toks[0].eq_ignore_ascii_case("do") {
            toks.remove(0);
            run_mode = Mode::Priv;
            if toks.is_empty() {
                return "% Incomplete command.".into();
            }
        } else if matches!(self.mode, Mode::Config | Mode::If | Mode::Vlan) && toks[0].eq_ignore_ascii_case("no") {
            neg = true;
            toks.remove(0);
            if toks.is_empty() {
                return "% Incomplete command.".into();
            }
        }
        if line.ends_with('?') {
            // `show ?` lists what may follow, `sh?` the words starting with "sh" (as on a real device)
            let before = &line[..line.len() - 1];
            let (words, holes) = self.next_options(self.mode, before);
            if words.is_empty() && holes.is_empty() {
                return "% Unrecognized command".into();
            }
            let mut o: Vec<String> = words.iter().map(|w| format!("  {w}")).collect();
            o.extend(holes.iter().map(|h| format!("  <{h}>")));
            return o.join("\n");
        }
        let mut m = match_cmd(run_mode, &toks);
        if neg {
            // `no switchport access vlan` / `no ip route <net> <mask>`: the value may be left out
            let mut padded = toks.clone();
            while matches!(m, Matched::Incomplete) && padded.len() < toks.len() + 3 {
                padded.push("_");
                m = match_cmd(run_mode, &padded);
            }
        }
        let hit = match m {
            Matched::Hit(c, a) => Some((c, a)),
            Matched::Incomplete => return "% Incomplete command.".into(),
            Matched::Ambiguous => return format!("% Ambiguous command:  \"{line}\""),
            Matched::Invalid => None,
        };
        let Some((cmd, args)) = hit else {
            let joined = toks.join(" ").to_ascii_lowercase();
            let full = if neg { format!("no {joined}") } else { joined.clone() };
            if matches!(self.mode, Mode::Config | Mode::If | Mode::Vlan) && NO_EFFECT.iter().any(|p| full.starts_with(p) || joined.starts_with(p)) {
                return "(연습 모델은 이 명령을 받아들이지만 패킷 흐름에는 반영하지 않습니다)".into();
            }
            return self.invalid_at(lab, line, &toks, run_mode, line.split_whitespace().count() - toks.len());
        };
        self.run(lab, cmd.id, &args, neg)
    }

    /// `% Invalid input detected at '^' marker.` with the caret under the first word that cannot be part of any command,
    /// as a real device prints it (the caret line is aligned with the prompt and the line typed after it).
    fn invalid_at(&self, lab: &Lab, line: &str, toks: &[&str], mode: Mode, skipped: usize) -> String {
        let bad = (1..=toks.len()).find(|k| matches!(match_cmd(mode, &toks[..*k]), Matched::Invalid)).map_or(toks.len().saturating_sub(1), |k| k - 1);
        let mut starts = Vec::new();
        let mut prev_space = true;
        for (i, ch) in line.char_indices() {
            if !ch.is_whitespace() && prev_space {
                starts.push(line[..i].chars().count());
            }
            prev_space = ch.is_whitespace();
        }
        let col = self.prompt(lab).chars().count() + starts.get(skipped + bad).copied().unwrap_or(0);
        format!("{}^\n% Invalid input detected at '^' marker.", " ".repeat(col))
    }

    /// The words that may come next in `before` (everything typed so far; a last word without a trailing blank is the
    /// start of the word being typed) plus the names of the values that may be typed there.
    fn next_options(&self, mode: Mode, before: &str) -> (Vec<String>, Vec<&'static str>) {
        let config_like = matches!(mode, Mode::Config | Mode::If | Mode::Vlan);
        let mut toks: Vec<&str> = before.split_whitespace().collect();
        let partial = !before.is_empty() && !before.ends_with(char::is_whitespace);
        let prefix = if partial { toks.pop().unwrap_or("") } else { "" }.to_ascii_lowercase();
        let mut mode = mode;
        let mut words: Vec<String> = Vec::new();
        let mut holes: Vec<&'static str> = Vec::new();
        if config_like {
            if let Some(first) = toks.first().map(|t| t.to_ascii_lowercase()) {
                if first == "do" {
                    toks.remove(0);
                    mode = Mode::Priv;
                } else if first == "no" {
                    toks.remove(0);
                }
            } else {
                for w in ["no", "do"] {
                    if w.starts_with(&prefix) {
                        words.push(w.into());
                    }
                }
            }
        }
        let ch = mode_ch(mode);
        'cmd: for c in CMDS.iter().filter(|c| c.modes.contains(ch)) {
            let pat: Vec<&str> = c.pat.split(' ').collect();
            for (i, t) in toks.iter().enumerate() {
                match pat.get(i) {
                    None => continue 'cmd,
                    Some(&"<rest>") => continue 'cmd,
                    Some(&"<n>") => {}
                    Some(lit) => {
                        if !lit.starts_with(&t.to_ascii_lowercase()) {
                            continue 'cmd;
                        }
                    }
                }
            }
            match pat.get(toks.len()) {
                Some(&"<n>") | Some(&"<rest>") => {
                    if prefix.is_empty() {
                        let k = pat[..toks.len()].iter().filter(|w| **w == "<n>").count();
                        holes.push(arg_names(c.id).get(k).copied().unwrap_or("값"));
                    }
                }
                Some(lit) if lit.starts_with(&prefix) => {
                    if !words.iter().any(|w| w == lit) {
                        words.push((*lit).into());
                    }
                }
                _ => {}
            }
        }
        holes.dedup();
        (words, holes)
    }

    /// Tab: finish the word being typed (`conf` → `configure `), or extend it as far as the candidates agree.
    pub fn complete(&self, line: &str) -> Completion {
        let (words, _) = self.next_options(self.mode, line);
        let partial = !line.is_empty() && !line.ends_with(char::is_whitespace);
        let prefix = if partial { line.split_whitespace().last().unwrap_or("") } else { "" };
        let base = &line[..line.len() - prefix.len()];
        match words.len() {
            0 => Completion { line: line.into(), options: Vec::new() },
            1 => {
                let line = format!("{base}{} ", words[0]);
                // the word was already typed in full (`switchport` + Tab): show what may follow it
                let options = if partial && words[0].eq_ignore_ascii_case(prefix) { self.next_options(self.mode, &line).0 } else { Vec::new() };
                Completion { line, options: if options.len() > 1 { options } else { Vec::new() } }
            }
            _ => {
                let mut common = words[0].clone();
                for w in &words[1..] {
                    while !w.starts_with(&common) {
                        common.pop();
                    }
                }
                let line = if common.len() > prefix.len() { format!("{base}{common}") } else { line.to_string() };
                Completion { line, options: words }
            }
        }
    }

    /// The commands usable at the current prompt, for the helper beside the console.
    pub fn commands(&self) -> CommandList {
        let ch = mode_ch(self.mode);
        let mut seen: Vec<&str> = Vec::new();
        let mut items = Vec::new();
        for c in CMDS.iter().filter(|c| c.modes.contains(ch)) {
            if seen.contains(&c.id) {
                continue;
            }
            seen.push(c.id);
            items.push(CmdInfo { usage: usage(c), desc: desc(c.id).into() });
        }
        if matches!(self.mode, Mode::Config | Mode::If | Mode::Vlan) {
            items.push(CmdInfo { usage: "no <명령>".into(), desc: "설정을 지웁니다 (예: no vlan 20, no shutdown)".into() });
            items.push(CmdInfo { usage: "do <명령>".into(), desc: "설정 중에 특권 모드 명령을 실행합니다 (예: do show vlan brief)".into() });
        }
        let (mode, tip) = match self.mode {
            Mode::User => ("사용자 모드 (>)", "보기만 가능한 가장 낮은 단계입니다. enable 로 특권 모드로 올라갑니다."),
            Mode::Priv => ("특권 모드 (#)", "show 로 상태를 보고 write 로 저장합니다. configure terminal 로 설정을 시작합니다."),
            Mode::Config => ("전역 설정 모드 ((config)#)", "장비 전체 설정입니다. interface·vlan 으로 세부 설정으로 들어갑니다. 나갈 때는 exit, 한 번에 특권 모드로는 end."),
            Mode::If => ("인터페이스 설정 모드 ((config-if)#)", "선택한 포트의 설정입니다. 끝나면 exit 로 한 단계, end 로 특권 모드까지 나갑니다."),
            Mode::Vlan => ("VLAN 설정 모드 ((config-vlan)#)", "VLAN 이름 같은 설정입니다. 끝나면 exit."),
        };
        CommandList { mode: mode.into(), tip: tip.into(), items }
    }

    fn targets_ports<'a>(&self, lab: &'a mut Lab) -> Option<&'a mut Device> {
        lab.dev_mut(&self.device)
    }

    fn run(&mut self, lab: &mut Lab, id: &str, a: &[String], neg: bool) -> String {
        let is_switch = lab.dev(&self.device).map_or(false, |d| d.kind == Kind::Switch);
        if neg && !matches!(id, "vlan" | "interface" | "ip-routing" | "ip-route" | "switchport" | "shutdown" | "ip-address" | "description" | "default-gw" | "sw-access" | "sw-allowed" | "sw-native") {
            return INVALID.into();
        }
        match id {
            "enable" => {
                self.mode = Mode::Priv;
                String::new()
            }
            "disable" => {
                self.mode = Mode::User;
                String::new()
            }
            "conf" => {
                self.mode = Mode::Config;
                "Enter configuration commands, one per line.  End with CNTL/Z.".into()
            }
            "exit" => {
                match self.mode {
                    Mode::If | Mode::Vlan => self.mode = Mode::Config,
                    Mode::Config => self.mode = Mode::Priv,
                    Mode::Priv => self.mode = Mode::User,
                    Mode::User => return "(연습 콘솔은 종료하지 않습니다)".into(),
                }
                String::new()
            }
            "logout" => "(연습 콘솔은 종료하지 않습니다)".into(),
            "end" => {
                self.mode = Mode::Priv;
                String::new()
            }
            "save" => "Building configuration...\n[OK]".into(),
            "sh-run" => show_running(lab, &self.device),
            "sh-vlan" => show_vlan(lab, &self.device, false),
            "sh-vlan-full" => show_vlan(lab, &self.device, true),
            "sh-status" => show_status(lab, &self.device),
            "sh-trunk" => show_trunk(lab, &self.device),
            "sh-swport" => match canon_port(&a[0]).and_then(|p| lab.dev(&self.device).and_then(|d| d.port(&p).cloned())) {
                Some(p) => show_swport(lab, &self.device, &p),
                None => "% Invalid interface.".into(),
            },
            "sh-ipbr" => show_ipbr(lab, &self.device),
            "sh-route" => show_route(lab, &self.device),
            "ping" => {
                let Some(ip) = parse_ip(&a[0]) else { return "% Unrecognized host or address.".into() };
                let r = reach::ping(lab, &self.device, ip);
                let mut out = format!("Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to {}, timeout is 2 seconds:\n", a[0]);
                if r.ok {
                    out += "!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/1/2 ms";
                } else {
                    out += ".....\nSuccess rate is 0 percent (0/5)";
                    if let Some(d) = r.failure() {
                        out += &format!("\n\n[연습 진단] {}", d.why);
                    }
                }
                out
            }
            _ => self.config(lab, id, a, neg, is_switch),
        }
    }

    fn config(&mut self, lab: &mut Lab, id: &str, a: &[String], neg: bool, is_switch: bool) -> String {
        let dev_name = self.device.clone();
        let Some(dev) = self.targets_ports(lab) else { return INVALID.into() };
        match id {
            "hostname" => {
                dev.hostname = a[0].clone();
                String::new()
            }
            "vlan" => {
                if !is_switch {
                    return INVALID.into();
                }
                let Some(v) = vlan_id(&a[0]) else { return "% Invalid input detected (VLAN 번호는 1-4094).".into() };
                if neg {
                    if v == 1 {
                        return "%Default VLAN 1 may not be deleted.".into();
                    }
                    dev.vlans.remove(&v);
                    return String::new();
                }
                dev.vlans.entry(v).or_insert_with(|| format!("VLAN{v:04}"));
                self.mode = Mode::Vlan;
                self.vlan = Some(v);
                self.targets = vec![v.to_string()];
                String::new()
            }
            "vlan-name" => {
                if let Some(v) = self.vlan {
                    dev.vlans.insert(v, a[0].clone());
                }
                String::new()
            }
            "interface" => {
                let arg = a[0].trim();
                let low = arg.to_ascii_lowercase();
                if let Some(rest) = low.strip_prefix("vlan") {
                    if !is_switch {
                        return INVALID.into();
                    }
                    let Some(v) = vlan_id(rest.trim()) else { return "% Invalid input detected (VLAN 번호는 1-4094).".into() };
                    if neg {
                        dev.svis.remove(&v);
                        return String::new();
                    }
                    dev.svis.entry(v).or_insert(Svi { ip: None, shutdown: false });
                    self.targets = vec![format!("Vlan{v}")];
                } else {
                    let (first, rest) = low.split_once(' ').unwrap_or((low.as_str(), ""));
                    let list = if !first.is_empty() && "range".starts_with(first) && !rest.trim().is_empty() { ports_of(rest.trim()) } else { ports_of(arg) };
                    let Some(list) = list else { return "% Invalid interface.".into() };
                    if neg {
                        return "(연습 모델은 인터페이스 삭제를 지원하지 않습니다)".into();
                    }
                    if let Some(missing) = list.iter().find(|p| dev.port(p).is_none()) {
                        return format!("% Invalid interface {}", short_port(missing));
                    }
                    self.targets = list;
                }
                self.mode = Mode::If;
                String::new()
            }
            "ip-routing" => {
                dev.ip_routing = !neg || dev.kind == Kind::Router;
                String::new()
            }
            "ip-route" => {
                let (Some(n), Some(l)) = (parse_ip(&a[0]), mask_len(&a[1])) else { return "% Invalid input detected.".into() };
                let len = l;
                let nh = parse_ip(&a[2]);
                if nh.is_none() && !(neg && a[2] == "_") {
                    return "% Invalid input detected.".into();
                }
                let nh = nh.unwrap_or(0);
                let any = nh == 0;
                dev.routes.retain(|r| !(r.net == (n & mask_bits_pub(len)) && r.len == len && (!neg || any || r.next_hop == nh)));
                if !neg {
                    dev.routes.push(Route { net: n & mask_bits_pub(len), len, next_hop: nh });
                }
                String::new()
            }
            "default-gw" => {
                if !is_switch {
                    return INVALID.into();
                }
                dev.gateway = if neg { None } else { parse_ip(&a[0]) };
                String::new()
            }
            _ => {
                // interface-mode commands
                let targets = self.targets.clone();
                let mut msgs: Vec<String> = Vec::new();
                for t in &targets {
                    if let Some(vid) = t.strip_prefix("Vlan").and_then(|s| s.parse::<u16>().ok()) {
                        let Some(s) = dev.svis.get_mut(&vid) else { continue };
                        match id {
                            "shutdown" => s.shutdown = !neg,
                            "ip-address" => {
                                if neg {
                                    s.ip = None;
                                } else {
                                    match (parse_ip(&a[0]), mask_len(&a[1])) {
                                        (Some(ip), Some(l)) => s.ip = Some((ip, l)),
                                        _ => return "% Invalid input detected (주소/마스크 형식).".into(),
                                    }
                                }
                            }
                            "description" => {}
                            _ => return INVALID.into(),
                        }
                        continue;
                    }
                    let kind = dev.kind;
                    let Some(p) = dev.port_mut(t) else { continue };
                    match id {
                        "shutdown" => p.shutdown = !neg,
                        "description" => p.description = if neg { String::new() } else { a[0].clone() },
                        "switchport" => {
                            if kind != Kind::Switch {
                                return INVALID.into();
                            }
                            p.routed = neg;
                            if neg {
                                p.trunk = false;
                            }
                        }
                        "ip-address" => {
                            if !p.routed {
                                return INVALID.into();
                            }
                            if neg {
                                p.ip = None;
                            } else {
                                match (parse_ip(&a[0]), mask_len(&a[1])) {
                                    (Some(ip), Some(l)) => p.ip = Some((ip, l)),
                                    _ => return "% Invalid input detected (주소/마스크 형식).".into(),
                                }
                            }
                        }
                        "sw-mode" | "sw-access" | "sw-allowed" | "sw-native" => {
                            if kind != Kind::Switch || p.routed {
                                return INVALID.into();
                            }
                            match id {
                                "sw-mode" => match a[0].to_ascii_lowercase().as_str() {
                                    m if "access".starts_with(m) && !m.is_empty() => p.trunk = false,
                                    m if "trunk".starts_with(m) && !m.is_empty() => p.trunk = true,
                                    _ => return INVALID.into(),
                                },
                                "sw-access" => {
                                    if neg {
                                        p.access_vlan = 1;
                                        continue;
                                    }
                                    let Some(v) = vlan_id(&a[0]) else { return "% Invalid input detected (VLAN 번호는 1-4094).".into() };
                                    p.access_vlan = v;
                                    if !dev.vlans.contains_key(&v) {
                                        dev.vlans.insert(v, format!("VLAN{v:04}"));
                                        msgs.push(format!("% Access VLAN does not exist. Creating vlan {v}"));
                                    }
                                }
                                "sw-native" => {
                                    p.native = if neg { 1 } else { vlan_id(&a[0]).unwrap_or(p.native) };
                                }
                                _ => {
                                    // sw-allowed
                                    if neg {
                                        p.allowed = None;
                                        continue;
                                    }
                                    let arg = a[0].trim();
                                    let (verb, rest) = arg.split_once(' ').unwrap_or((arg, ""));
                                    match verb.to_ascii_lowercase().as_str() {
                                        "all" => p.allowed = None,
                                        "none" => p.allowed = Some(BTreeSet::new()),
                                        "add" | "remove" | "except" => {
                                            let Some(set) = vlan_set(rest) else { return INVALID.into() };
                                            let cur = p.allowed.clone().unwrap_or_else(|| (1..=4094).collect());
                                            p.allowed = Some(match verb.to_ascii_lowercase().as_str() {
                                                "add" => cur.union(&set).copied().collect(),
                                                "remove" => cur.difference(&set).copied().collect(),
                                                _ => (1..=4094).filter(|v| !set.contains(v)).collect(),
                                            });
                                            if p.allowed.as_ref().map_or(false, |s| s.len() == 4094) {
                                                p.allowed = None;
                                            }
                                        }
                                        _ => match vlan_set(arg) {
                                            Some(set) => p.allowed = Some(set),
                                            None => return INVALID.into(),
                                        },
                                    }
                                }
                            }
                        }
                        _ => return INVALID.into(),
                    }
                }
                let _ = &dev_name;
                msgs.join("\n")
            }
        }
    }
}

fn mask_bits_pub(len: u8) -> u32 {
    if len == 0 { 0 } else { !0u32 << (32 - len as u32) }
}

// ---- show output ----------------------------------------------------------------------------------

fn link_up(lab: &Lab, dev: &Device, p: &Port) -> bool {
    if p.shutdown {
        return false;
    }
    match lab.peer(&dev.name, &p.name) {
        Some((q, qp)) => lab.dev(q).and_then(|d| d.port(qp)).map_or(false, |pp| !pp.shutdown),
        None => false,
    }
}

/// The port list of `show vlan`: whole names, wrapped so that a line holds at most 31 characters, the next lines indented under the column.
fn port_lines(ports: &[String]) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for p in ports {
        match lines.last_mut() {
            Some(l) if l.len() + 2 + p.len() <= 31 => {
                l.push_str(", ");
                l.push_str(p);
            }
            _ => lines.push(p.clone()),
        }
    }
    lines
}

fn show_vlan(lab: &Lab, dev: &str, full: bool) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    let mut out = String::from("VLAN Name                             Status    Ports\n---- -------------------------------- --------- -------------------------------\n");
    for (id, name) in &d.vlans {
        let ports: Vec<String> = d.ports.iter().filter(|p| !p.routed && !p.trunk && p.access_vlan == *id).map(|p| short_port(&p.name)).collect();
        let lines = port_lines(&ports);
        out += &format!("{:<4} {:<32} {:<9} {}\n", id, name, "active", lines.first().cloned().unwrap_or_default());
        for l in lines.iter().skip(1) {
            out += &format!("{:<48}{}\n", "", l);
        }
    }
    // the four VLANs every switch keeps for other media types
    for (id, name) in [(1002, "fddi-default"), (1003, "token-ring-default"), (1004, "fddinet-default"), (1005, "trnet-default")] {
        if !d.vlans.contains_key(&id) {
            out += &format!("{:<4} {:<32} {:<9} \n", id, name, "act/unsup");
        }
    }
    if full {
        out += "\nVLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2\n---- ----- ---------- ----- ------ ------ -------- ---- -------- ------ ------\n";
        for id in d.vlans.keys().filter(|id| !(1002..=1005).contains(*id)) {
            out += &format!("{:<4} {:<5} {:<10} {:<5} -      -      -        -    -        0      0   \n", id, "enet", 100000 + *id as u32, 1500);
        }
        out += "1002 fddi  101002     1500  -      -      -        -    -        0      0   \n1003 trcrf 101003     4472  1005   3276   -        -    srb      0      0   \n1004 fdnet 101004     1500  -      -      -        ieee -        0      0   \n1005 trbrf 101005     4472  -      -      15       ibm  -        0      0   \n";
        out += "\nRemote SPAN VLANs\n------------------------------------------------------------------------------\n\n\nPrimary Secondary Type              Ports\n------- --------- ----------------- ------------------------------------------";
    }
    out.trim_end().into()
}

fn show_status(lab: &Lab, dev: &str) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    let mut out = String::from("Port      Name               Status       Vlan       Duplex  Speed Type\n");
    for p in &d.ports {
        let status = if p.shutdown { "disabled" } else if link_up(lab, d, p) { "connected" } else { "notconnect" };
        let vlan = if p.routed { "routed".to_string() } else if p.trunk { "trunk".to_string() } else { p.access_vlan.to_string() };
        let (duplex, speed) = if status == "connected" { ("a-full", "a-1000") } else { ("auto", "auto") };
        out += &format!("{:<9} {:<18} {:<12} {:<10} {:<7} {:<6} 10/100/1000BaseTX\n", short_port(&p.name), p.description.chars().take(18).collect::<String>(), status, vlan, duplex, speed);
    }
    out.trim_end().into()
}

fn show_trunk(lab: &Lab, dev: &str) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    let trunks: Vec<&Port> = d.ports.iter().filter(|p| p.trunk && !p.routed).collect();
    if trunks.is_empty() {
        return String::new();
    }
    let mut out = String::from("Port        Mode         Encapsulation  Status        Native vlan\n");
    for p in &trunks {
        out += &format!("{:<11} on           802.1q         {:<13} {}\n", short_port(&p.name), if link_up(lab, d, p) { "trunking" } else { "not-trunking" }, p.native);
    }
    out += "\nPort        Vlans allowed on trunk\n";
    for p in &trunks {
        out += &format!("{:<11} {}\n", short_port(&p.name), p.allowed.as_ref().map_or("1-4094".to_string(), |s| if s.is_empty() { "none".into() } else { range_text(s) }));
    }
    out += "\nPort        Vlans allowed and active in management domain\n";
    for p in &trunks {
        let active: BTreeSet<u16> = d.vlans.keys().copied().filter(|v| p.allows(*v)).collect();
        out += &format!("{:<11} {}\n", short_port(&p.name), if active.is_empty() { "none".into() } else { range_text(&active) });
    }
    out += "\nPort        Vlans in spanning tree forwarding state and not pruned\n";
    for p in &trunks {
        let active: BTreeSet<u16> = d.vlans.keys().copied().filter(|v| p.allows(*v)).collect();
        let fwd = link_up(lab, d, p) && !active.is_empty();
        out += &format!("{:<11} {}\n", short_port(&p.name), if fwd { range_text(&active) } else { "none".into() });
    }
    out.trim_end().into()
}

fn show_swport(lab: &Lab, dev: &str, p: &Port) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    let head = format!("Name: {}\nSwitchport: {}", short_port(&p.name), if p.routed { "Disabled" } else { "Enabled" });
    if p.routed {
        return head;
    }
    let vname = |v: u16| d.vlans.get(&v).cloned().unwrap_or_else(|| format!("VLAN{v:04}"));
    let up = link_up(lab, d, p);
    let admin = if p.trunk { "trunk" } else { "static access" };
    format!(
        "{head}\nAdministrative Mode: {admin}\nOperational Mode: {}\nAdministrative Trunking Encapsulation: dot1q\nNegotiation of Trunking: Off\nAccess Mode VLAN: {} ({})\nTrunking Native Mode VLAN: {} ({})\nVoice VLAN: none\nTrunking VLANs Enabled: {}",
        if up { admin } else { "down" },
        p.access_vlan,
        vname(p.access_vlan),
        p.native,
        vname(p.native),
        p.allowed.as_ref().map_or("ALL".to_string(), |s| if s.is_empty() { "NONE".into() } else { range_text(s) })
    )
}

fn show_ipbr(lab: &Lab, dev: &str) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    let mut out = String::from("Interface              IP-Address      OK? Method Status                Protocol\n");
    for (id, s) in &d.svis {
        let up = !s.shutdown && d.vlans.contains_key(id);
        out += &format!("{:<22} {:<15} YES {:<6} {:<21} {}\n", format!("Vlan{id}"), s.ip.map_or("unassigned".to_string(), |(i, _)| fmt_ip(i)), if s.ip.is_some() { "manual" } else { "unset" }, if s.shutdown { "administratively down" } else if up { "up" } else { "down" }, if up { "up" } else { "down" });
    }
    for p in &d.ports {
        let up = link_up(lab, d, p);
        out += &format!("{:<22} {:<15} YES {:<6} {:<21} {}\n", p.name, p.ip.map_or("unassigned".to_string(), |(i, _)| fmt_ip(i)), if p.ip.is_some() { "manual" } else { "unset" }, if p.shutdown { "administratively down" } else if up { "up" } else { "down" }, if up { "up" } else { "down" });
    }
    out.trim_end().into()
}

fn show_route(lab: &Lab, dev: &str) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    if d.kind == Kind::Switch && !d.ip_routing {
        return "% IP routing not enabled".into();
    }
    // (network, length, text after the code, code)
    let mut rows: Vec<(u32, u8, String, &str)> = Vec::new();
    let local = |ip: u32, l: u8, via: String, rows: &mut Vec<(u32, u8, String, &str)>| {
        rows.push((ip & mask_bits_pub(l), l, format!("is directly connected, {via}"), "C"));
        rows.push((ip, 32, format!("is directly connected, {via}"), "L"));
    };
    for p in d.ports.iter().filter(|p| p.routed && !p.shutdown) {
        if let Some((ip, l)) = p.ip {
            local(ip, l, p.name.clone(), &mut rows);
        }
    }
    for (id, s) in &d.svis {
        if let (Some((ip, l)), false) = (s.ip, s.shutdown) {
            local(ip, l, format!("Vlan{id}"), &mut rows);
        }
    }
    let mut default_via: Option<u32> = None;
    for r in &d.routes {
        if r.len == 0 {
            default_via = Some(r.next_hop);
        } else {
            rows.push((r.net, r.len, format!("[1/0] via {}", fmt_ip(r.next_hop)), "S"));
        }
    }
    rows.sort_by_key(|r| (r.0, r.1));
    let mut out = String::from("Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area \n       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n       E1 - OSPF external type 1, E2 - OSPF external type 2\n       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2\n       ia - IS-IS inter area, * - candidate default, U - per-user static route\n       o - ODR, P - periodic downloaded static route\n\n");
    match default_via {
        Some(g) => out += &format!("Gateway of last resort is {} to network 0.0.0.0\n\n", fmt_ip(g)),
        None => out += "Gateway of last resort is not set\n\n",
    }
    // routes are grouped under their classful network, like `10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks`
    let classful = |ip: u32| -> u8 { if ip >> 31 == 0 { 8 } else if ip >> 30 == 0b10 { 16 } else { 24 } };
    let mut i = 0;
    while i < rows.len() {
        let cl = classful(rows[i].0);
        let cnet = rows[i].0 & mask_bits_pub(cl);
        let group: Vec<&(u32, u8, String, &str)> = rows[i..].iter().take_while(|r| r.0 & mask_bits_pub(classful(r.0)) == cnet).collect();
        let lens: BTreeSet<u8> = group.iter().map(|r| r.1).collect();
        if lens.len() > 1 {
            out += &format!("      {}/{} is variably subnetted, {} subnets, {} masks\n", fmt_ip(cnet), cl, group.len(), lens.len());
        } else {
            out += &format!("      {}/{} is subnetted, {} subnets\n", fmt_ip(cnet), lens.iter().next().copied().unwrap_or(cl), group.len());
        }
        for r in &group {
            out += &format!("{}        {}/{} {}\n", r.3, fmt_ip(r.0), r.1, r.2);
        }
        i += group.len();
    }
    if let Some(g) = default_via {
        out += &format!("S*    0.0.0.0/0 [1/0] via {}\n", fmt_ip(g));
    }
    out.trim_end().into()
}

fn show_running(lab: &Lab, dev: &str) -> String {
    let Some(d) = lab.dev(dev) else { return String::new() };
    let mut o = format!("hostname {}\n!\n", d.hostname);
    if d.kind == Kind::Switch {
        if d.ip_routing {
            o += "ip routing\n!\n";
        }
        for (id, name) in d.vlans.iter().filter(|(id, _)| **id != 1) {
            o += &format!("vlan {id}\n name {name}\n!\n");
        }
    }
    for p in &d.ports {
        o += &format!("interface {}\n", p.name);
        if !p.description.is_empty() {
            o += &format!(" description {}\n", p.description);
        }
        if d.kind == Kind::Switch {
            if p.routed {
                o += " no switchport\n";
            } else if p.trunk {
                o += " switchport mode trunk\n";
                if p.native != 1 {
                    o += &format!(" switchport trunk native vlan {}\n", p.native);
                }
                if let Some(s) = &p.allowed {
                    o += &format!(" switchport trunk allowed vlan {}\n", if s.is_empty() { "none".to_string() } else { range_text(s) });
                }
            } else {
                if p.access_vlan != 1 {
                    o += &format!(" switchport access vlan {}\n", p.access_vlan);
                }
                o += " switchport mode access\n";
            }
        }
        match p.ip {
            Some((ip, l)) => o += &format!(" ip address {} {}\n", fmt_ip(ip), mask_str(l)),
            None if p.routed => o += " no ip address\n",
            None => {}
        }
        if p.shutdown {
            o += " shutdown\n";
        }
        o += "!\n";
    }
    for (id, s) in &d.svis {
        o += &format!("interface Vlan{id}\n");
        match s.ip {
            Some((ip, l)) => o += &format!(" ip address {} {}\n", fmt_ip(ip), mask_str(l)),
            None => o += " no ip address\n",
        }
        if s.shutdown {
            o += " shutdown\n";
        }
        o += "!\n";
    }
    for r in &d.routes {
        o += &format!("ip route {} {} {}\n", fmt_ip(r.net), mask_str(r.len), fmt_ip(r.next_hop));
    }
    if let (Some(g), Kind::Switch) = (d.gateway, d.kind) {
        o += &format!("ip default-gateway {}\n", fmt_ip(g));
    }
    o += "end";
    format!("Building configuration...\n\nCurrent configuration : {} bytes\n!\nversion 15.2\n!\n{o}", o.len())
}
