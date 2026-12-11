//! The member side: this PC signs in to an organization host (see `link.rs` for the host side) and turns
//! the certificate it gets into a login that exists in memory only.
//!
//! What is kept on disk is only where the host is, what its fingerprint was when the member confirmed it,
//! and the member's own name. No password, no secret, no certificate.

use crate::service::ORG_CONN_PREFIX;
use ess_core::keys::EphemeralKey;
use ess_core::model::Server;
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Mutex;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn inv(s: impl Into<String>) -> Error {
    Error::Invalid(s.into())
}

const FILE: &str = "org-member.json";

#[derive(Serialize, Deserialize, Clone, Default)]
struct Saved {
    addr: String,
    fingerprint: String,
    org: String,
    username: String,
}

#[derive(Clone)]
struct Signed {
    token: String,
    stage: String,
    username: String,
    role: String,
    /// The organization's idle-lock requirement in minutes (0: none).
    lock_minutes: u32,
}

/// The member side of this PC: where the host is (kept in one small file in `dir`) and the memory-only sign-in.
pub struct MemberService {
    dir: PathBuf,
    session: Mutex<Option<Signed>>,
}

fn path(svc: &MemberService) -> PathBuf {
    svc.dir.join(FILE)
}

fn load(svc: &MemberService) -> Option<Saved> {
    serde_json::from_slice(&std::fs::read(path(svc)).ok()?).ok()
}

fn store(svc: &MemberService, s: &Saved) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(s).map_err(|e| inv(e.to_string()))?;
    let p = path(svc);
    // the member product has no vault, so nothing else made the data folder yet (a first connection on a fresh install)
    std::fs::create_dir_all(&svc.dir).map_err(|e| inv(format!("저장하지 못했습니다: {e}")))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, bytes).map_err(|e| inv(format!("저장하지 못했습니다: {e}")))?;
    std::fs::rename(&tmp, &p).map_err(|e| inv(format!("저장하지 못했습니다: {e}")))
}

fn ck(v: &Value) -> Result<&Value> {
    if v.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(v)
    } else {
        Err(inv(v.get("error").and_then(Value::as_str).unwrap_or("호스트가 요청을 받아들이지 않았습니다").to_string()))
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// A server-list entry for an organization login (it lives in memory only, read-only for the member).
#[allow(clippy::too_many_arguments)]
fn org_server(org_label: &str, server_id: &str, name: &str, host: &str, port: u16, account: &str, key_id: String, fp: Option<String>) -> Server {
    Server {
        id: format!("{ORG_CONN_PREFIX}{server_id}"),
        name: name.to_string(),
        host: host.to_string(),
        port,
        user: account.to_string(),
        key_id,
        tags: vec![org_label.to_string()],
        host_key_fingerprint: fp,
        authorized_options: None,
        stale_key_ids: Vec::new(),
        note: "조직이 허락한 서버 (관리자가 관리하며 여기서 바꿀 수 없습니다)".to_string(),
        auto_tracking_off: true,
        vi_hint_off: true,
        via: None,
        jump_only: false,
        forwards: Vec::new(),
        session_log: false,
        color: String::new(),
        custom_logs: Vec::new(),
    }
}

impl MemberService {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, session: Mutex::new(None) }
    }

    fn signed(&self) -> Option<Signed> {
        self.session.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_signed(&self, v: Option<Signed>) {
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = v;
    }

    fn need_signed(&self) -> Result<Signed> {
        self.signed().ok_or_else(|| inv("먼저 조직에 로그인하세요."))
    }

    /// What the member screen shows.
    pub fn m_status(&self) -> Value {
        let saved = load(self);
        let sg = self.signed();
        json!({
            "configured": saved.is_some(),
            "addr": saved.as_ref().map(|x| x.addr.clone()),
            "fingerprint": saved.as_ref().map(|x| x.fingerprint.clone()),
            "org": saved.as_ref().map(|x| x.org.clone()),
            "username": saved.as_ref().map(|x| x.username.clone()),
            "signed_in": sg.is_some(),
            "stage": sg.as_ref().map(|x| x.stage.clone()),
            "role": sg.as_ref().map(|x| x.role.clone()),
            "lock_minutes": sg.as_ref().map(|x| x.lock_minutes).unwrap_or(0),
        })
    }

    /// Where the member's PC stops trusting the host it was connected to.
    pub fn m_forget(&self) -> Result<()> {
        self.set_signed(None);
        match std::fs::remove_file(path(self)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(inv(format!("지우지 못했습니다: {e}"))),
        }
    }

    /// Save the host's address and the fingerprint the member checked against what the administrator told them.
    pub fn m_connect(&self, addr: &str, fingerprint: &str, username: &str) -> Result<()> {
        let addr = addr.trim();
        if addr.is_empty() || addr.len() > 200 || addr.contains(char::is_whitespace) {
            return Err(inv("호스트 주소를 확인하세요 (예: 192.168.0.10:8443)"));
        }
        let fp = ess_link::normalize_fingerprint(fingerprint).ok_or_else(|| inv("호스트 지문 형식이 올바르지 않습니다"))?;
        let prev = load(self);
        // a different host or fingerprint is a new relationship: whoever was signed in is not any more
        if prev.as_ref().is_some_and(|p| p.addr != addr || p.fingerprint != fp) {
            self.set_signed(None);
        }
        store(self, &Saved { addr: addr.to_string(), fingerprint: fp, org: prev.as_ref().map(|p| p.org.clone()).unwrap_or_default(), username: username.trim().to_string() })
    }

    async fn m_call(&self, req: Value) -> Result<Value> {
        let saved = load(self).ok_or_else(|| inv("먼저 호스트에 연결하세요."))?;
        let r = ess_link::call(&saved.addr, &saved.fingerprint, &req).await.map_err(|e| inv(format!("호스트에 연결하지 못했습니다: {e}")))?;
        // The host ended this login (the member was removed or disabled, the session timed out, the host closed
        // the organization): this PC is signed out too, so the screen goes back to the sign-in.
        if r.get("ok").and_then(Value::as_bool) == Some(false) && r.get("error").and_then(Value::as_str).is_some_and(|e| e.contains("로그인이 끝났습니다")) {
            self.set_signed(None);
        }
        Ok(r)
    }

    /// The organization's name and whether it asks for a code (asked before signing in, so the form can say so).
    pub async fn m_info(&self) -> Result<Value> {
        let r = self.m_call(json!({ "op": "info" })).await?;
        let r = ck(&r)?;
        Ok(json!({ "org": r["org"], "otp": r["otp"] }))
    }

    pub async fn m_login(&self, username: &str, password: &str, code: &str) -> Result<Value> {
        let r = self.m_call(json!({ "op": "login", "username": username.trim(), "password": password, "code": code.trim() })).await?;
        let r = ck(&r)?.clone();
        let sg = Signed { token: s(&r, "token").to_string(), stage: s(&r, "stage").to_string(), username: s(&r, "username").to_string(), role: s(&r, "role").to_string(), lock_minutes: r.get("lock_minutes").and_then(Value::as_u64).unwrap_or(0).min(1000) as u32 };
        if let Some(mut saved) = load(self) {
            saved.username = sg.username.clone();
            saved.org = s(&r, "org").to_string();
            let _ = store(self, &saved);
        }
        self.set_signed(Some(sg));
        Ok(self.m_status())
    }

    fn m_advance(&self, r: &Value) {
        let stage = s(r, "stage").to_string();
        if let Some(sg) = self.session.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            if !stage.is_empty() {
                sg.stage = stage;
            }
        }
    }

    pub async fn m_change_password(&self, old: &str, new: &str) -> Result<Value> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "change_password", "token": sg.token, "old": old, "new": new })).await?;
        self.m_advance(ck(&r)?);
        Ok(self.m_status())
    }

    /// The secret, the otpauth address and the recovery codes: shown once, kept nowhere on this PC.
    pub async fn m_totp_begin(&self) -> Result<Value> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "totp_begin", "token": sg.token })).await?;
        let r = ck(&r)?;
        Ok(json!({ "secret": r["secret"], "uri": r["uri"], "recovery_codes": r["recovery_codes"] }))
    }

    pub async fn m_totp_confirm(&self, code: &str) -> Result<Value> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "totp_confirm", "token": sg.token, "code": code.trim() })).await?;
        self.m_advance(ck(&r)?);
        Ok(self.m_status())
    }

    pub async fn m_servers(&self) -> Result<Value> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "servers", "token": sg.token })).await?;
        Ok(ck(&r)?["servers"].clone())
    }

    /// The server-list entries for what the host says this member may reach (no certificate yet: connecting
    /// asks for one).
    pub fn m_listed(&self, list: &Value) -> Vec<Server> {
        let org_label = load(self).map(|x| x.org).filter(|o| !o.is_empty()).unwrap_or_else(|| "org".to_string());
        let mut out: Vec<Server> = list
            .as_array()
            .map(|a| a.iter().filter(|v| !s(v, "id").is_empty()).map(|v| {
                let port = v.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0).unwrap_or(22);
                let fp = v.get("host_key_fingerprint").and_then(Value::as_str).filter(|f| f.starts_with("SHA256:")).map(str::to_string);
                org_server(&org_label, s(v, "id"), s(v, "name"), s(v, "host"), port, s(v, "account"), String::new(), fp)
            }).collect())
            .unwrap_or_default();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Ask the host for a certificate for a fresh temporary key and describe the login it makes possible.
    /// The key never leaves this process and is not saved anywhere.
    pub async fn m_issue(&self, server_id: &str) -> Result<(Server, ess_core::model::KeyEntry)> {
        let sg = self.need_signed()?;
        let eph = EphemeralKey::generate(now()).map_err(|e| inv(e.to_string()))?;
        let r = self.m_call(json!({ "op": "issue", "token": sg.token, "server_id": server_id, "public_key": eph.public_openssh() })).await?;
        let r = ck(&r)?.clone();
        let key = eph.with_certificate(s(&r, "certificate")).map_err(|e| inv(e.to_string()))?;
        let port = r.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0).unwrap_or(22);
        let org_label = load(self).map(|x| x.org).filter(|o| !o.is_empty()).unwrap_or_else(|| "org".to_string());
        let fp = r.get("host_key_fingerprint").and_then(Value::as_str).filter(|f| f.starts_with("SHA256:")).map(str::to_string);
        let server = org_server(&org_label, server_id, s(&r, "server_name"), s(&r, "host"), port, s(&r, "account"), key.id.clone(), fp);
        Ok((server, key))
    }

    pub async fn m_logout(&self) {
        if let Some(sg) = self.signed() {
            let _ = self.m_call(json!({ "op": "logout", "token": sg.token })).await;
        }
        self.set_signed(None);
    }

    /// Everything a member session holds ends with the workspace (idle lock, screen lock, quitting).
    pub fn vault_locked(&self) {
        self.set_signed(None);
    }

    pub fn lock(&self) {
        self.set_signed(None);
    }
}

/// The fingerprint a host presents, for the member to compare with what the administrator told them.
pub async fn peek(addr: &str) -> Result<String> {
    let addr = addr.trim();
    if addr.is_empty() || addr.len() > 200 || addr.contains(char::is_whitespace) {
        return Err(inv("호스트 주소를 확인하세요 (예: 192.168.0.10:8443)"));
    }
    ess_link::peek_fingerprint(addr).await.map_err(|e| inv(format!("호스트에 연결하지 못했습니다: {e}")))
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;
    use crate::org::{link, OrgService};
    use std::sync::Arc;

    const PW: &str = "correct horse battery staple";
    const DPW: &str = "Welcome-Acme-2026";

    /// A host on a loopback port and a member PC (a second service in another directory) that signs in to it.
    #[test]
    fn the_first_connection_works_when_the_data_folder_does_not_exist_yet() {
        let d = tempfile::tempdir().unwrap();
        let svc = MemberService::new(d.path().join("not").join("made").join("yet"));
        store(&svc, &Saved { addr: "192.168.0.71:8443".into(), fingerprint: "SHA256:x".into(), org: String::new(), username: "ho".into() }).unwrap();
        let back = load(&svc).unwrap();
        assert_eq!((back.addr.as_str(), back.username.as_str()), ("192.168.0.71:8443", "ho"));
    }

    #[tokio::test]
    async fn a_member_pc_pairs_with_the_host_signs_in_and_gets_a_certificate_login_without_keeping_anything_secret_on_disk() {
        // host
        let hd = tempfile::tempdir().unwrap();
        let host = Arc::new(OrgService::new(hd.path().join("organization.ess-org")));
        host.create("Acme", "hhok", PW).unwrap();
        host.set_settings(Some(DPW), Some(true)).unwrap();
        let nm = host.add_desk_user("park", "127.0.0.1").unwrap();
        let park = host.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let web = host.add_server("web", "10.0.0.1", 2222, "vault-web").unwrap();
        host.set_host_key(&web, Some("SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")).unwrap();
        host.grant(&park, &web, None, false).unwrap();
        let (identity, fp) = host.link_identity().unwrap();
        let h2 = host.clone();
        let handler: ess_link::Handler = Arc::new(move |ip, req| {
            let s = h2.clone();
            Box::pin(async move { link::handle(s, ip, req).await })
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = ess_link::start(listener, &identity, handler).unwrap();
        let addr = server.addr.to_string();

        // member PC
        let md = tempfile::tempdir().unwrap();
        let me = MemberService::new(md.path().to_path_buf());
        assert_eq!(me.m_status()["configured"], false);
        let seen = peek(&addr).await.unwrap();
        assert_eq!(seen, fp, "what the host shows is what the administrator reads out");
        assert!(me.m_connect(&addr, "nonsense", "park").is_err());
        me.m_connect(&addr, &seen, "park").unwrap();
        assert!(me.m_login("park", "wrong wrong wrong 1", "").await.is_err());
        let st = me.m_login("park", &nm.initial_password, "").await.unwrap();
        assert_eq!(st["stage"], "change_password");
        assert!(me.m_servers().await.is_err(), "nothing but the current step works");
        let new_pw = "a brand new passphrase 77";
        let st = me.m_change_password(&nm.initial_password, new_pw).await.unwrap();
        assert_eq!(st["stage"], "totp_setup");
        let info = me.m_totp_begin().await.unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info["secret"].as_str().unwrap().as_bytes()).unwrap();
        let st = me.m_totp_confirm(&ess_host::totp::code_at(&secret, now())).await.unwrap();
        assert_eq!(st["stage"], "ready");
        assert_eq!(st["org"], "Acme");
        let list = me.m_servers().await.unwrap();
        assert_eq!(list[0]["name"], "web");
        let (srv, key) = me.m_issue(&web).await.unwrap();
        assert_eq!((srv.host.as_str(), srv.port, srv.user.as_str()), ("10.0.0.1", 2222, "park"));
        assert!(srv.id.starts_with(ORG_CONN_PREFIX));
        assert_eq!(srv.host_key_fingerprint.as_deref(), Some("SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"), "pinned from the host, not trusted on first sight");
        assert!(key.is_cert() && key.certificate.as_deref().is_some_and(|c| c.starts_with("ssh-ed25519-cert-v01@openssh.com ")));
        // what the host allows becomes server-list entries (no certificate yet), pinned to the host's host key
        let listed = me.m_listed(&list);
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].id.as_str(), listed[0].name.as_str(), listed[0].tags.as_slice()), (format!("{ORG_CONN_PREFIX}{web}").as_str(), "web", &["Acme".to_string()][..]));
        assert_eq!(listed[0].host_key_fingerprint.as_deref(), Some("SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"));
        // nothing secret is written on the member PC
        let mut found = String::new();
        for e in std::fs::read_dir(md.path()).unwrap() {
            let p = e.unwrap().path();
            found.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
        }
        for secret_text in [new_pw, nm.initial_password.as_str(), info["secret"].as_str().unwrap(), "PRIVATE KEY", "cert-v01"] {
            assert!(!found.contains(secret_text), "{secret_text} must not be on disk");
        }
        assert!(found.contains(&fp));
        // pointing at another host or fingerprint ends the sign-in
        me.m_connect(&addr, &fp, "park").unwrap();
        assert!(me.m_status()["signed_in"].as_bool().unwrap());
        // the host removes the member: the next request ends the login here too
        host.remove_member(&park).unwrap();
        let err = me.m_servers().await.unwrap_err().to_string();
        assert!(err.contains("로그인이 끝났습니다"), "{err}");
        assert!(!me.m_status()["signed_in"].as_bool().unwrap(), "back to the sign-in screen");
        let other_fp = ess_link::fingerprint_of(b"someone else");
        me.m_connect(&addr, &other_fp, "park").unwrap();
        assert!(!me.m_status()["signed_in"].as_bool().unwrap());
        // and a host whose fingerprint is not the saved one cannot be talked to at all
        assert!(me.m_login("park", new_pw, "000000").await.is_err());
        me.m_forget().unwrap();
        assert_eq!(me.m_status()["configured"], false);
        server.stop();
    }
}
