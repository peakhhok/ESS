//! 원격 데스크톱: Windows machines opened with the system's own `mstsc`.
//!
//! ESS draws nothing and speaks no RDP: it keeps the address and the account (the password encrypted with the rest of
//! the vault) and, when asked, hands them to `mstsc` for that one connection. Kept as its own list, next to the servers
//! but apart from them: nothing that talks SSH (security checks, folders, status, forwards…) ever sees one of these.

use crate::error::{Error, Result};
use crate::model::{new_id, Secret, VaultData};
use serde::{Deserialize, Serialize};

/// Most hosts kept.
pub const RDP_MAX: usize = 300;
pub const RDP_NAME_MAX: usize = 80;
pub const RDP_NOTE_MAX: usize = 500;

/// One Windows machine as stored in the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpHost {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub host: String,
    #[serde(default = "d_port")]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    /// A domain (or the machine name) put before the account: `DOMAIN\user`. Empty = none.
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub note: String,
    /// Never sent to the screen: the list the UI gets has only `has_password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// SHA-256 (hex) of the certificate the person accepted for this address and port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
}

fn d_port() -> u16 { 3389 }

/// What the screen is told about a host (everything but the password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpInfo {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub domain: String,
    pub note: String,
    pub has_password: bool,
}

/// What the edit window sends: `password` is `None` to keep the stored one, `Some("")` to remove it.
#[derive(Debug, Clone, Deserialize)]
pub struct RdpInput {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub password: Option<String>,
}

impl RdpHost {
    pub fn info(&self) -> RdpInfo {
        RdpInfo {
            id: self.id.clone(), name: self.name.clone(), host: self.host.clone(), port: self.port, user: self.user.clone(),
            domain: self.domain.clone(), note: self.note.clone(), has_password: self.password.is_some(),
        }
    }

    /// `DOMAIN\user`, or just `user`.
    pub fn login_name(&self) -> String {
        if self.domain.is_empty() { self.user.clone() } else { format!("{}\\{}", self.domain, self.user) }
    }

    /// The address as `mstsc /v:` takes it (`host` or `host:port`; an IPv6 address goes in brackets).
    pub fn target(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 3389 { h } else { format!("{h}:{}", self.port) }
    }
}

fn clean(s: &str, max: usize) -> Option<String> {
    let t = s.trim();
    (!t.is_empty() && t.chars().count() <= max && !t.chars().any(|c| c.is_control())).then(|| t.to_string())
}

/// A host name, IPv4 or IPv6 address — letters, digits and `. - _ :` only, so it can never be read as an option of `mstsc`.
pub fn host_is_sane(h: &str) -> bool {
    let h = h.trim();
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with(['-', '.', ':']) && !h.ends_with(['-', '.'])
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// A domain or account name: no control characters, quotes, slashes or `@`/`:` that would change what is meant.
fn account_is_sane(s: &str) -> bool {
    s.chars().count() <= 64 && !s.chars().any(|c| c.is_control() || matches!(c, '"' | '/' | '\\' | ':' | '*' | '?' | '<' | '>' | '|'))
}

impl VaultData {
    /// Add (empty `id`) or change a host. Returns it as stored (without the password).
    pub fn save_rdp(&mut self, i: &RdpInput) -> Result<RdpInfo> {
        let bad = |m: &str| Error::Invalid(m.into());
        let name = clean(&i.name, RDP_NAME_MAX).ok_or_else(|| bad("name must be 1-80 characters without control characters"))?;
        let host = i.host.trim().to_string();
        if !host_is_sane(&host) {
            return Err(bad("address must be a host name or IP address"));
        }
        if i.port == 0 {
            return Err(bad("port must be 1-65535"));
        }
        let user = i.user.trim().to_string();
        let domain = i.domain.trim().to_string();
        if !account_is_sane(&user) || !account_is_sane(&domain) {
            return Err(bad("account or domain has characters that are not allowed"));
        }
        if !domain.is_empty() && user.is_empty() {
            return Err(bad("a domain needs an account name"));
        }
        let note = i.note.trim().to_string();
        if note.chars().count() > RDP_NOTE_MAX || note.chars().any(|c| c.is_control() && c != '\n') {
            return Err(bad("note is too long"));
        }
        if let Some(p) = &i.password {
            if p.chars().count() > 256 || p.chars().any(|c| c == '\0') {
                return Err(bad("password is too long"));
            }
        }
        let pw = |old: Option<Secret>| match &i.password {
            None => old,
            Some(p) if p.is_empty() => None,
            Some(p) => Some(Secret::new(p.clone())),
        };
        if i.id.is_empty() {
            if self.rdp.len() >= RDP_MAX {
                return Err(Error::Invalid(format!("at most {RDP_MAX} hosts")));
            }
            let h = RdpHost { id: new_id(), name, host, port: i.port, user, domain, note, password: pw(None), cert: None };
            let info = h.info();
            self.rdp.push(h);
            Ok(info)
        } else {
            let slot = self.rdp.iter_mut().find(|x| x.id == i.id).ok_or_else(|| Error::Invalid("no such host".into()))?;
            let old = slot.password.take();
            // another address or port may be another PC: what was accepted no longer says anything
            let cert = slot.cert.take().filter(|_| slot.host.eq_ignore_ascii_case(&host) && slot.port == i.port);
            *slot = RdpHost { id: i.id.clone(), name, host, port: i.port, user, domain, note, password: pw(old), cert };
            Ok(slot.info())
        }
    }

    /// Remember the certificate accepted for a host.
    pub fn set_rdp_cert(&mut self, id: &str, fingerprint: &str) -> Result<()> {
        if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid("not a certificate fingerprint".into()));
        }
        let slot = self.rdp.iter_mut().find(|x| x.id == id).ok_or_else(|| Error::Invalid("no such host".into()))?;
        slot.cert = Some(fingerprint.to_ascii_lowercase());
        Ok(())
    }

    pub fn delete_rdp(&mut self, id: &str) {
        self.rdp.retain(|c| c.id != id);
        self.report_notes.retain(|n| n.server_id != id);
    }

    pub fn rdp_host(&self, id: &str) -> Option<&RdpHost> {
        self.rdp.iter().find(|c| c.id == id)
    }

    pub fn rdp_infos(&self) -> Vec<RdpInfo> {
        self.rdp.iter().map(RdpHost::info).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> RdpInput {
        RdpInput { id: String::new(), name: " 회계 PC ".into(), host: "10.0.0.8".into(), port: 3389, user: "kim".into(), domain: "CORP".into(), note: String::new(), password: Some("pw-1".into()) }
    }

    #[test]
    fn a_host_is_added_changed_and_deleted_and_the_password_stays_out_of_the_info() {
        let mut d = VaultData::default();
        let a = d.save_rdp(&input()).unwrap();
        assert_eq!((a.name.as_str(), a.has_password, a.id.is_empty()), ("회계 PC", true, false));
        assert!(!serde_json::to_string(&a).unwrap().contains("pw-1"));
        // editing without a password keeps it; an empty one removes it; a new one replaces it
        let keep = RdpInput { id: a.id.clone(), password: None, user: "lee".into(), ..input() };
        d.save_rdp(&keep).unwrap();
        let h = d.rdp_host(&a.id).unwrap();
        assert_eq!((h.user.as_str(), h.password.as_ref().map(|p| p.expose())), ("lee", Some("pw-1")));
        d.save_rdp(&RdpInput { id: a.id.clone(), password: Some("pw-2".into()), ..input() }).unwrap();
        assert_eq!(d.rdp_host(&a.id).unwrap().password.as_ref().unwrap().expose(), "pw-2");
        d.save_rdp(&RdpInput { id: a.id.clone(), password: Some(String::new()), ..input() }).unwrap();
        assert!(d.rdp_host(&a.id).unwrap().password.is_none());
        d.delete_rdp(&a.id);
        assert!(d.rdp.is_empty());
    }

    #[test]
    fn an_accepted_certificate_stays_with_its_address_and_port_only() {
        let mut d = VaultData::default();
        let a = d.save_rdp(&input()).unwrap();
        assert!(d.set_rdp_cert(&a.id, "xyz").is_err());
        d.set_rdp_cert(&a.id, &"AB".repeat(32)).unwrap();
        d.save_rdp(&RdpInput { id: a.id.clone(), user: "lee".into(), password: None, ..input() }).unwrap();
        assert_eq!(d.rdp_host(&a.id).unwrap().cert.as_deref(), Some("ab".repeat(32).as_str()));
        d.save_rdp(&RdpInput { id: a.id.clone(), port: 3390, password: None, ..input() }).unwrap();
        assert!(d.rdp_host(&a.id).unwrap().cert.is_none());
    }

    #[test]
    fn the_password_is_kept_in_the_vault_data_but_never_in_what_the_screen_gets() {
        let mut d = VaultData::default();
        d.save_rdp(&input()).unwrap();
        assert!(serde_json::to_string(&d).unwrap().contains("pw-1"));
        assert!(!serde_json::to_string(&d.rdp_infos()).unwrap().contains("pw-1"));
    }

    #[test]
    fn addresses_and_accounts_that_could_be_read_as_options_are_refused() {
        let mut d = VaultData::default();
        for bad in ["", "-f", "/admin", "a b", "host;calc", "ho\"st", "a/b", "10.0.0.1 /f", "-v:x"] {
            assert!(d.save_rdp(&RdpInput { host: bad.into(), ..input() }).is_err(), "{bad:?}");
        }
        assert!(d.save_rdp(&RdpInput { user: "a\\b".into(), ..input() }).is_err());
        assert!(d.save_rdp(&RdpInput { domain: "x/y".into(), ..input() }).is_err());
        assert!(d.save_rdp(&RdpInput { user: String::new(), ..input() }).is_err(), "a domain without an account");
        assert!(d.save_rdp(&RdpInput { port: 0, ..input() }).is_err());
        assert!(d.save_rdp(&RdpInput { name: "  ".into(), ..input() }).is_err());
        assert!(d.rdp.is_empty());
        for good in ["pc-01", "pc_01.corp.local", "10.0.0.8", "fe80::1"] {
            assert!(d.save_rdp(&RdpInput { host: good.into(), ..input() }).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn the_target_and_login_name_are_built_for_mstsc() {
        let h = |host: &str, port: u16, domain: &str| RdpHost { id: "1".into(), name: "x".into(), host: host.into(), port, user: "kim".into(), domain: domain.into(), note: String::new(), password: None, cert: None };
        assert_eq!(h("10.0.0.8", 3389, "").target(), "10.0.0.8");
        assert_eq!(h("10.0.0.8", 3390, "").target(), "10.0.0.8:3390");
        assert_eq!(h("fe80::1", 3390, "").target(), "[fe80::1]:3390");
        assert_eq!(h("pc", 3389, "CORP").login_name(), "CORP\\kim");
        assert_eq!(h("pc", 3389, "").login_name(), "kim");
    }

    #[test]
    fn an_old_vault_without_the_list_still_opens() {
        let d: VaultData = serde_json::from_str("{}").unwrap();
        assert!(d.rdp.is_empty());
    }
}
