//! 샌드박스: a throw-away Linux on this PC to practice on, or to try a change on before it goes to a real server.
//!
//! A sandbox is kept next to the servers in the vault, and it owns one ordinary [`Server`] entry (`localhost:<port>`) and one
//! key, so everything that talks SSH (terminal, security report, firewall…) works on it like on any server. The engine that
//! runs the Linux (WSL today) lives in `ess-ssh`; this file is only what is stored and the rules for it.
//!
//! A sandbox is *local*: its distro exists on this PC only. So it is never part of a backup (neither is its server or key),
//! and deleting it removes the server entry and the key together with it.

use crate::error::{Error, Result};
use crate::model::{new_id, VaultData};
use serde::{Deserialize, Serialize};

/// Most sandboxes kept.
pub const SANDBOXES_MAX: usize = 12;
pub const SANDBOX_NAME_MAX: usize = 60;
pub const SANDBOX_NOTE_MAX: usize = 300;
/// Every sandbox listens on its own port on `localhost`: the WSL distros of one PC share one network address.
pub const PORT_FIRST: u16 = 22_200;
pub const PORT_LAST: u16 = 22_299;
/// What the engine names a distro: only ones that start like this are ever touched by the app.
pub const DISTRO_PREFIX: &str = "ess-lab-";
/// The login a new sandbox gets (key only, full `sudo`).
pub const SANDBOX_USER: &str = "sandbox";
/// What sandboxes made before 1.17.5 are called inside: their distro already has this login, so it stays valid.
pub const LEGACY_SANDBOX_USER: &str = "lab";
/// The tag its server entry carries.
pub const SANDBOX_TAG: &str = "sandbox";

/// The engines that can run a sandbox.
pub const ENGINES: [&str; 1] = ["wsl"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sandbox {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Which engine runs it (`wsl`).
    #[serde(default = "d_engine")]
    pub engine: String,
    /// The name of the distro inside the engine (`ess-lab-<id>`).
    pub distro: String,
    /// Where it came from, for the list: the name in the Microsoft list (`Ubuntu-24.04`), or `file`.
    #[serde(default)]
    pub base: String,
    pub port: u16,
    #[serde(default = "d_user")]
    pub user: String,
    /// The [`Server`] entry that reaches it.
    #[serde(default)]
    pub server_id: String,
    /// The key that server entry logs in with.
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub created_at: u64,
    /// The scenarios planted when it was made (ids from [`crate::scenarios`]); empty = a plain start.
    #[serde(default)]
    pub scenarios: Vec<String>,
    #[serde(default)]
    pub note: String,
}

fn d_engine() -> String {
    "wsl".into()
}
fn d_user() -> String {
    // an entry saved without a user is from the time the login was always `lab`
    LEGACY_SANDBOX_USER.into()
}

/// A distro name the app may create and delete: `ess-lab-` and then lowercase letters, digits and `-` only.
pub fn distro_name_ok(d: &str) -> bool {
    d.len() <= 40 && d.len() > DISTRO_PREFIX.len() && d.starts_with(DISTRO_PREFIX) && d.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') && !d.ends_with('-')
}

/// The package-manager family of a distro from its name in the Microsoft list (`Ubuntu-24.04` → `apt`), or `None` when the name
/// says nothing (an imported file).
pub fn family_for_base(base: &str) -> Option<&'static str> {
    let b = base.to_ascii_lowercase();
    let has = |s: &str| b.contains(s);
    if has("ubuntu") || has("debian") || has("kali") {
        Some("apt")
    } else if has("alma") || has("rocky") || has("oracle") || has("fedora") || has("rhel") || has("centos") {
        Some("dnf")
    } else if has("suse") {
        Some("zypper")
    } else if has("alpine") {
        Some("apk")
    } else if has("arch") {
        Some("pacman")
    } else {
        None
    }
}

/// The distro name for a sandbox id.
pub fn distro_for(id: &str) -> String {
    let clean: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).take(16).collect();
    format!("{DISTRO_PREFIX}{clean}")
}

impl Sandbox {
    pub fn checked(&self) -> Result<Sandbox> {
        let bad = |m: &str| Error::Invalid(m.into());
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > SANDBOX_NAME_MAX || name.chars().any(|c| c.is_control()) {
            return Err(bad("name must be 1-60 characters without control characters"));
        }
        if !ENGINES.contains(&self.engine.as_str()) {
            return Err(bad("unknown engine"));
        }
        if !distro_name_ok(&self.distro) {
            return Err(bad("invalid distro name"));
        }
        if !(PORT_FIRST..=PORT_LAST).contains(&self.port) {
            return Err(bad("port is outside the sandbox range"));
        }
        if self.user != SANDBOX_USER && self.user != LEGACY_SANDBOX_USER {
            return Err(bad("invalid user"));
        }
        if self.base.chars().count() > 80 || self.base.chars().any(|c| c.is_control()) {
            return Err(bad("invalid base"));
        }
        let note = self.note.trim().to_string();
        if note.chars().count() > SANDBOX_NOTE_MAX || note.chars().any(|c| c.is_control() && c != '\n') {
            return Err(bad("note is too long"));
        }
        for s in &self.scenarios {
            if crate::scenarios::get(s).is_none() {
                return Err(bad("unknown scenario"));
            }
        }
        Ok(Sandbox { name: name.to_string(), note, ..self.clone() })
    }
}

impl VaultData {
    pub fn sandbox(&self, id: &str) -> Option<&Sandbox> {
        self.sandboxes.iter().find(|s| s.id == id)
    }

    /// The lowest port of the sandbox range no sandbox uses.
    pub fn free_sandbox_port(&self) -> Option<u16> {
        (PORT_FIRST..=PORT_LAST).find(|p| !self.sandboxes.iter().any(|s| s.port == *p))
    }

    /// Record a new sandbox together with its server entry and key. The `distro`, `server_id` and `key_id` are filled in here
    /// (and the `id`, unless the caller chose one); the caller passes the name, port, base and scenarios.
    pub fn add_sandbox(&mut self, s: &Sandbox, key: crate::model::KeyEntry, host_key_fingerprint: Option<String>, now: u64) -> Result<Sandbox> {
        if self.sandboxes.len() >= SANDBOXES_MAX {
            return Err(Error::Invalid(format!("at most {SANDBOXES_MAX} sandboxes")));
        }
        if self.sandboxes.iter().any(|x| x.port == s.port) {
            return Err(Error::Invalid("port is already used by another sandbox".into()));
        }
        // the caller may have chosen the id already (it names the distro, which exists before the vault entry does)
        let id = if s.id.is_empty() { new_id() } else { s.id.clone() };
        if !id.chars().all(|c| c.is_ascii_alphanumeric()) || id.len() > 32 || self.sandboxes.iter().any(|x| x.id == id) {
            return Err(Error::Invalid("invalid sandbox id".into()));
        }
        let mut s = Sandbox { id: id.clone(), distro: distro_for(&id), user: SANDBOX_USER.into(), created_at: now, key_id: key.id.clone(), server_id: new_id(), ..s.clone() };
        s = s.checked()?;
        self.servers.push(crate::model::Server {
            id: s.server_id.clone(),
            name: format!("🧪 {}", s.name),
            host: "127.0.0.1".into(),
            port: s.port,
            user: s.user.clone(),
            key_id: key.id.clone(),
            tags: vec![SANDBOX_TAG.into()],
            host_key_fingerprint,
            authorized_options: None,
            stale_key_ids: vec![],
            note: String::new(),
            auto_tracking_off: false,
            vi_hint_off: false,
            via: None,
            jump_only: false,
            forwards: vec![],
            session_log: false,
            color: "green".into(),
            custom_logs: vec![],
            import_error: String::new(),
            ask_login: false,
        });
        self.keys.push(key);
        self.sandboxes.push(s.clone());
        Ok(s)
    }

    /// Forget a sandbox with its server entry, its key and anything kept for that server. Returns what was removed.
    pub fn remove_sandbox(&mut self, id: &str) -> Option<Sandbox> {
        let i = self.sandboxes.iter().position(|s| s.id == id)?;
        let s = self.sandboxes.remove(i);
        self.servers.retain(|x| x.id != s.server_id);
        self.keys.retain(|k| k.id != s.key_id);
        self.sudo.remove(&s.server_id);
        self.accounts.remove(&s.server_id);
        Some(s)
    }

    /// The server entries and keys that belong to sandboxes (kept out of backups).
    pub fn sandbox_server_ids(&self) -> std::collections::HashSet<&str> {
        self.sandboxes.iter().map(|s| s.server_id.as_str()).collect()
    }
    pub fn sandbox_key_ids(&self) -> std::collections::HashSet<&str> {
        self.sandboxes.iter().map(|s| s.key_id.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_key;

    fn one() -> Sandbox {
        Sandbox { id: String::new(), name: " 연습 ".into(), engine: "wsl".into(), distro: String::new(), base: "Ubuntu-24.04".into(), port: PORT_FIRST, user: SANDBOX_USER.into(), server_id: String::new(), key_id: String::new(), created_at: 0, scenarios: vec![], note: String::new() }
    }

    #[test]
    fn a_sandbox_made_before_the_login_was_renamed_keeps_working() {
        // old entries are saved with (or, older still, without) the user `lab`; their distro has that login
        let mut old = one();
        old.distro = "ess-lab-a1".into();
        old.user = LEGACY_SANDBOX_USER.into();
        assert_eq!(old.checked().unwrap().user, "lab");
        let no_user: Sandbox = serde_json::from_str(r#"{"id":"a1","name":"x","distro":"ess-lab-a1","port":22200}"#).unwrap();
        assert_eq!(no_user.user, "lab");
        let mut other = one();
        other.distro = "ess-lab-a1".into();
        other.user = "root".into();
        assert!(other.checked().is_err());
    }

    #[test]
    fn only_app_made_distro_names_pass() {
        for ok in ["ess-lab-a1", "ess-lab-0123456789abcdef"] {
            assert!(distro_name_ok(ok), "{ok}");
        }
        for bad in ["", "ess-lab-", "Ubuntu", "ess-lab-A", "ess-lab-a b", "ess-lab-a;rm", "ess-lab-a-", "ess-lab-../x", &format!("ess-lab-{}", "a".repeat(40))] {
            assert!(!distro_name_ok(bad), "{bad:?}");
        }
        assert!(distro_name_ok(&distro_for("AB12cd!!")));
    }

    #[test]
    fn the_family_comes_from_the_name_in_the_list() {
        for (n, f) in [("Ubuntu-24.04", Some("apt")), ("Debian", Some("apt")), ("kali-linux", Some("apt")), ("AlmaLinux-9", Some("dnf")), ("OracleLinux_9_1", Some("dnf")), ("openSUSE-Tumbleweed", Some("zypper")), ("Alpine", Some("apk")), ("archlinux", Some("pacman")), ("file", None), ("", None)] {
            assert_eq!(family_for_base(n), f, "{n}");
        }
    }

    #[test]
    fn adding_makes_a_server_and_a_key_and_removing_takes_them_away() {
        let mut d = VaultData::default();
        let k = generate_key("sandbox", 1).unwrap();
        let s = d.add_sandbox(&one(), k.clone(), Some("SHA256:x".into()), 5).unwrap();
        assert_eq!((s.name.as_str(), s.user.as_str(), s.created_at), ("연습", "sandbox", 5));
        assert!(distro_name_ok(&s.distro));
        let srv = d.servers.iter().find(|x| x.id == s.server_id).unwrap();
        assert_eq!((srv.host.as_str(), srv.port, srv.user.as_str(), srv.key_id.as_str()), ("127.0.0.1", PORT_FIRST, "sandbox", k.id.as_str()));
        assert_eq!(srv.tags, vec![SANDBOX_TAG.to_string()]);
        assert!(d.keys.iter().any(|x| x.id == k.id));
        assert_eq!(d.free_sandbox_port(), Some(PORT_FIRST + 1));
        assert!(d.add_sandbox(&one(), generate_key("x", 1).unwrap(), None, 6).is_err(), "same port twice");
        let gone = d.remove_sandbox(&s.id).unwrap();
        assert_eq!(gone.id, s.id);
        assert!(d.servers.is_empty() && d.keys.is_empty() && d.sandboxes.is_empty());
        assert!(d.remove_sandbox(&s.id).is_none());
    }

    #[test]
    fn nonsense_is_refused() {
        let mut d = VaultData::default();
        for f in [
            (|s: &mut Sandbox| s.name = " ".into()) as fn(&mut Sandbox),
            |s| s.name = "a\u{7}".into(),
            |s| s.port = 22,
            |s| s.port = PORT_LAST + 1,
            |s| s.engine = "docker".into(),
            |s| s.scenarios = vec!["no-such-scenario".into()],
            |s| s.base = "x\ny".into(),
        ] {
            let mut s = one();
            f(&mut s);
            assert!(d.add_sandbox(&s, generate_key("x", 1).unwrap(), None, 1).is_err(), "{s:?}");
        }
        assert!(d.sandboxes.is_empty() && d.servers.is_empty() && d.keys.is_empty());
        // whatever user is asked for, the sandbox's login is always the unprivileged key-only one
        let mut s = one();
        s.user = "root".into();
        assert_eq!(d.add_sandbox(&s, generate_key("x", 1).unwrap(), None, 1).unwrap().user, "sandbox");
    }

    #[test]
    fn at_most_the_limit_and_older_vaults_load() {
        let mut d = VaultData::default();
        for i in 0..SANDBOXES_MAX {
            let mut s = one();
            s.port = PORT_FIRST + i as u16;
            d.add_sandbox(&s, generate_key("x", 1).unwrap(), None, 1).unwrap();
        }
        let mut s = one();
        s.port = PORT_FIRST + SANDBOXES_MAX as u16;
        assert!(d.add_sandbox(&s, generate_key("x", 1).unwrap(), None, 1).is_err());
        let old: VaultData = serde_json::from_str("{\"servers\":[]}").unwrap();
        assert!(old.sandboxes.is_empty());
    }
}
