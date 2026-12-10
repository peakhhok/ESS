//! Custom logs: files or folders of a server that the user picked once (in the server's folder view) so they
//! can be opened with one click in the 서버 로그 page. Only the definition lives in the vault; reading is
//! done by `ess-ssh` (read-only `tail`), which checks the path again.

use crate::error::{Error, Result};
use crate::model::{new_id, VaultData};
use serde::{Deserialize, Serialize};

/// Most custom logs one server may have.
pub const CUSTOM_LOGS_MAX: usize = 40;
/// Longest label, in characters.
pub const CUSTOM_LOG_LABEL_MAX: usize = 40;
/// Longest path, in bytes.
pub const CUSTOM_LOG_PATH_MAX: usize = 400;

/// One log the user registered: a file, or a folder whose newest files are offered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomLog {
    pub id: String,
    pub label: String,
    /// Absolute path on the server.
    pub path: String,
    /// `path` is a folder (its files are listed, newest first) rather than one file.
    #[serde(default)]
    pub dir: bool,
}

/// Whether `p` may be given to the server's shell (inside double quotes) as the path of a log: absolute, no
/// `..`, only letters, digits and a few signs, and nothing that is a secret by nature (password hashes, sudoers,
/// private keys, host keys) or not a real file (`/proc`, `/sys`, `/dev`). Checked here when it is saved and again by
/// `ess-ssh` when it is read.
pub fn custom_log_path_ok(p: &str) -> bool {
    if p.len() > CUSTOM_LOG_PATH_MAX || !p.starts_with('/') || p.len() < 2 || p.contains("//") || p.ends_with(' ') || p.contains("/ ") || p.contains(" /") {
        return false;
    }
    if !p.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '/' | '-' | '+' | '@' | ':' | ',' | '(' | ')' | '=' | ' ')) {
        return false;
    }
    let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    if segs.iter().any(|s| *s == ".." || *s == ".") {
        return false;
    }
    let lower = p.to_ascii_lowercase();
    let top = segs.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if matches!(top.as_str(), "proc" | "sys" | "dev") {
        return false;
    }
    if segs.iter().any(|s| s.eq_ignore_ascii_case(".ssh") || s.eq_ignore_ascii_case(".gnupg")) {
        return false;
    }
    let name = segs.last().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if name.starts_with("id_rsa") || name.starts_with("id_ed25519") || name.starts_with("id_ecdsa") || name.starts_with("id_dsa") || name.starts_with("ssh_host_") || name.ends_with(".pem") {
        return false;
    }
    !(lower == "/etc/shadow" || lower.starts_with("/etc/shadow") || lower.starts_with("/etc/gshadow") || lower.starts_with("/etc/sudoers") || lower.starts_with("/etc/ssh/ssh_host_") || lower.starts_with("/etc/security/opasswd"))
}

impl VaultData {
    /// The custom logs of a server.
    pub fn custom_logs(&self, server_id: &str) -> Result<&[CustomLog]> {
        Ok(&self.server(server_id)?.custom_logs)
    }

    /// Register a file or folder. An empty label becomes the last part of the path. Returns the new id.
    /// The same path twice is refused.
    pub fn add_custom_log(&mut self, server_id: &str, label: &str, path: &str, dir: bool) -> Result<String> {
        let path = path.trim().trim_end_matches('/').to_string();
        let path = if path.is_empty() { "/".to_string() } else { path };
        if !custom_log_path_ok(&path) {
            return Err(Error::Invalid("이 경로는 로그로 등록할 수 없습니다(절대 경로여야 하고, 비밀번호·키 같은 민감한 파일이나 /proc·/sys·/dev 는 안 됩니다).".into()));
        }
        let label = label.trim();
        let label = if label.is_empty() { path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("log").to_string() } else { label.to_string() };
        if label.chars().count() > CUSTOM_LOG_LABEL_MAX || label.chars().any(|c| c.is_control()) {
            return Err(Error::Invalid(format!("이름은 {CUSTOM_LOG_LABEL_MAX}자 이하로 입력하세요.")));
        }
        let server = self.server_mut(server_id)?;
        if server.custom_logs.iter().any(|l| l.path == path) {
            return Err(Error::Invalid("이미 등록된 경로입니다.".into()));
        }
        if server.custom_logs.len() >= CUSTOM_LOGS_MAX {
            return Err(Error::Invalid(format!("커스텀 로그는 서버마다 {CUSTOM_LOGS_MAX}개까지 등록할 수 있습니다.")));
        }
        let id = new_id();
        server.custom_logs.push(CustomLog { id: id.clone(), label, path, dir });
        Ok(id)
    }

    /// Rename a registered log. An empty label is refused.
    pub fn rename_custom_log(&mut self, server_id: &str, id: &str, label: &str) -> Result<()> {
        let label = label.trim();
        if label.is_empty() || label.chars().count() > CUSTOM_LOG_LABEL_MAX || label.chars().any(|c| c.is_control()) {
            return Err(Error::Invalid(format!("이름은 1~{CUSTOM_LOG_LABEL_MAX}자로 입력하세요.")));
        }
        let slot = self.server_mut(server_id)?.custom_logs.iter_mut().find(|l| l.id == id).ok_or_else(|| Error::NotFound(format!("custom log {id}")))?;
        slot.label = label.to_string();
        Ok(())
    }

    pub fn delete_custom_log(&mut self, server_id: &str, id: &str) -> Result<()> {
        let server = self.server_mut(server_id)?;
        let before = server.custom_logs.len();
        server.custom_logs.retain(|l| l.id != id);
        if server.custom_logs.len() == before {
            return Err(Error::NotFound(format!("custom log {id}")));
        }
        Ok(())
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
        let s = d.add_server(NewServer { name: "a".into(), host: "a.lan".into(), port: 22, user: "u".into(), key_id: k, tags: vec![], authorized_options: None }).unwrap();
        (d, s)
    }

    #[test]
    fn only_ordinary_absolute_paths_may_be_logs() {
        for ok in ["/var/log/app.log", "/opt/my app/logs", "/home/한글/로그.txt", "/srv/app/logs/error.log.1", "/var/lib/docker/containers/abc-123/abc-json.log"] {
            assert!(custom_log_path_ok(ok), "{ok}");
        }
        for bad in [
            "", "/", "var/log/a", "/var/log/../etc/passwd", "/var/log/./a", "/var//log", "/a;id", "/a$(id)", "/a`id`", "/a\"b", "/a'b", "/a\\b", "/a\nb", "/a b /c", "/a/ b",
            "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/x", "/root/.ssh/id_ed25519", "/home/u/.ssh/authorized_keys", "/etc/ssh/ssh_host_ed25519_key",
            "/proc/1/environ", "/sys/kernel", "/dev/zero", "/srv/key.pem", &format!("/{}", "a".repeat(400)),
        ] {
            assert!(!custom_log_path_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn add_rename_delete_and_older_vaults() {
        let (mut d, sid) = data();
        let id = d.add_custom_log(&sid, "", "/opt/app/logs/", true).unwrap();
        let l = &d.custom_logs(&sid).unwrap()[0];
        assert_eq!((l.label.as_str(), l.path.as_str(), l.dir), ("logs", "/opt/app/logs", true), "label from the path, trailing slash dropped");
        assert!(d.add_custom_log(&sid, "x", "/opt/app/logs", false).is_err(), "same path twice");
        assert!(d.add_custom_log(&sid, "x", "/etc/shadow", false).is_err());
        assert!(d.add_custom_log(&sid, &"가".repeat(41), "/opt/b.log", false).is_err());
        d.rename_custom_log(&sid, &id, "내 앱").unwrap();
        assert!(d.rename_custom_log(&sid, &id, "  ").is_err() && d.rename_custom_log(&sid, "nope", "a").is_err());
        let json = serde_json::to_string(&d).unwrap();
        let back: VaultData = serde_json::from_str(&json).unwrap();
        assert_eq!(back.custom_logs(&sid).unwrap()[0].label, "내 앱");
        // a vault written before custom logs existed has no such key
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v["servers"][0].as_object_mut().unwrap().remove("custom_logs");
        let old: VaultData = serde_json::from_value(v).unwrap();
        assert!(old.custom_logs(&sid).unwrap().is_empty());
        let s: Server = serde_json::from_str(r#"{"id":"a","name":"n","host":"h","port":22,"user":"u","key_id":"k"}"#).unwrap();
        assert!(s.custom_logs.is_empty());
        d.delete_custom_log(&sid, &id).unwrap();
        assert!(d.delete_custom_log(&sid, &id).is_err());
        for i in 0..CUSTOM_LOGS_MAX {
            d.add_custom_log(&sid, "", &format!("/opt/l{i}.log"), false).unwrap();
        }
        assert!(d.add_custom_log(&sid, "", "/opt/over.log", false).is_err());
    }
}
