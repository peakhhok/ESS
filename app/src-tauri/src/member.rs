//! The member side: this PC signs in to an organization host (see `link.rs` for the host side) and turns
//! the certificate it gets into a login that exists in memory only.
//!
//! What is kept on disk is only where the host is, what its fingerprint was when the member confirmed it,
//! the member's own name, and this PC's device key (`org-device.key`, which proves to the host that a sign-in comes
//! from a PC it has seen before; its private half never leaves this PC). No password, no certificate.

use crate::service::ORG_CONN_PREFIX;
use ess_core::keys::EphemeralKey;
use ess_core::model::Server;
use ess_core::{Error, Result};
use serde::{Deserialize, Serialize};
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Mutex;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn inv(s: impl Into<String>) -> Error {
    Error::Invalid(s.into())
}

const FILE: &str = "org-member.json";
const DEVICE_FILE: &str = "org-device.key";
const DEVICE_SEQ_FILE: &str = "org-device.seq";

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
    /// The organization records this member's terminals, and refuses a terminal it cannot record.
    record: bool,
    record_required: bool,
}

/// How often waiting output is sent to the host (at most one request per this), the most one request carries, and
/// the most that may wait for the host before newer output is dropped.
const REC_EVERY: std::time::Duration = std::time::Duration::from_secs(4);
const REC_CHUNK: usize = 192 * 1024;
const REC_BUFFER_MAX: usize = 8 * 1024 * 1024;
/// A terminal that says nothing still tells the host now and then that it is open, so the host neither closes
/// the recording nor ends the sign-in for being idle.
const REC_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(150);
/// With recording required: a terminal whose recording cannot be delivered for this long is closed.
const REC_GIVE_UP: std::time::Duration = std::time::Duration::from_secs(60);
/// What the host says when it has already closed a recording.
const REC_GONE: &str = "이미 끝났습니다";

/// The recording of one terminal: what the terminal shows is handed over here and sent to the host.
pub struct Recorder {
    tx: tokio::sync::mpsc::UnboundedSender<Option<Vec<u8>>>,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Bytes handed over and not yet delivered: past [`REC_BUFFER_MAX`] new output is dropped (and counts as a failure
    /// when the recording is required), so a host that does not answer cannot make the app grow without limit.
    queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Bytes that were dropped because too much was waiting: reported in the recording as a gap.
    lost: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    required: bool,
}

impl Recorder {
    pub fn push(&self, data: &[u8]) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.queued.load(SeqCst) + data.len() > REC_BUFFER_MAX {
            self.lost.fetch_add(data.len(), SeqCst);
            if self.required {
                self.failed.store(true, SeqCst); // output is being lost
            }
            return;
        }
        self.queued.fetch_add(data.len(), SeqCst);
        let _ = self.tx.send(Some(data.to_vec()));
    }

    /// The recording cannot be delivered and the organization requires it: the terminal has to close.
    pub fn failed(&self) -> bool {
        self.failed.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The terminal is over: send the rest and close the recording.
    pub fn finish(&self) {
        let _ = self.tx.send(None);
    }
}

/// The sending side of one recording (runs as a task until the terminal is over).
struct RecTask {
    me: std::sync::Arc<MemberService>,
    org_server_id: String,
    rec_id: String,
    seq: u64,
    buf: Vec<u8>,
    queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    lost: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    required: bool,
    /// How long the piece that was sent last time was, when its answer never came: the same bytes go again, so the
    /// host (which skips a piece it already has) and this side agree on what was delivered.
    inflight: usize,
    failing_since: Option<std::time::Instant>,
    last_ok: std::time::Instant,
}

impl RecTask {
    /// One request to the host about this recording: `Err` with what went wrong.
    async fn call(&self, data: &[u8]) -> std::result::Result<(), String> {
        let Some(sg) = self.me.signed() else { return Err("로그인이 끝났습니다".into()) };
        let r = self.me.m_call(json!({ "op": "rec_data", "token": sg.token, "rec_id": self.rec_id, "seq": self.seq, "data": B64.encode(data) })).await.map_err(|e| e.to_string())?;
        ck(&r).map(|_| ()).map_err(|e| e.to_string())
    }

    fn fail_now(&self) {
        self.failed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Send what waits (and a keepalive when nothing has gone out for a while). `true` = nothing is left waiting.
    async fn round(&mut self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        if self.me.signed().is_none() {
            // signed out (by the member, the host or a lock): nothing can be delivered any more
            if self.required {
                self.fail_now();
            }
            return self.buf.is_empty();
        }
        let mut restarted = false;
        loop {
            // output that was dropped while the host could not be reached is marked in the recording
            let lost = self.lost.swap(0, SeqCst);
            if lost > 0 && self.inflight == 0 {
                let note = format!("\r\n[ESS] 이 사이 약 {lost}바이트의 출력은 기록하지 못했습니다 / about {lost} bytes of output were not recorded here\r\n");
                self.queued.fetch_add(note.len(), SeqCst);
                self.buf.extend_from_slice(note.as_bytes());
            } else if lost > 0 {
                self.lost.fetch_add(lost, SeqCst); // after the piece in flight
            }
            let n = if self.inflight > 0 { self.inflight.min(self.buf.len()) } else { self.buf.len().min(REC_CHUNK) };
            if n == 0 && self.last_ok.elapsed() < REC_KEEPALIVE {
                return true;
            }
            self.inflight = n;
            let piece = self.buf[..n].to_vec();
            match self.call(&piece).await {
                Ok(()) => {
                    self.inflight = 0;
                    self.buf.drain(..n);
                    self.queued.fetch_sub(n, SeqCst);
                    self.seq += u64::from(n > 0);
                    self.failing_since = None;
                    self.last_ok = std::time::Instant::now();
                    if n == 0 {
                        return true;
                    }
                }
                Err(e) if e.contains(REC_GONE) && !restarted => {
                    // the host closed this recording (a long silence, a restart): go on in a new one
                    restarted = true;
                    match self.me.rec_open(&self.org_server_id).await {
                        Ok(id) => {
                            self.rec_id = id;
                            self.seq = 0;
                        }
                        Err(_) => return self.give_up_check(),
                    }
                }
                Err(_) => return self.give_up_check(),
            }
        }
    }

    /// A request failed: with recording required, the terminal is closed once this has gone on too long.
    fn give_up_check(&mut self) -> bool {
        let since = *self.failing_since.get_or_insert_with(std::time::Instant::now);
        if self.required && since.elapsed() >= REC_GIVE_UP {
            self.fail_now();
        }
        false
    }
}

/// The member side of this PC: where the host is (kept in one small file in `dir`) and the memory-only sign-in.
pub struct MemberService {
    dir: PathBuf,
    session: Mutex<Option<Signed>>,
}

fn path(svc: &MemberService) -> PathBuf {
    svc.dir.join(FILE)
}

/// What this PC calls itself, shown to whoever manages the member's device list.
fn device_label() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME", "HOST"] {
        if let Ok(v) = std::env::var(var) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    "PC".to_string()
}

/// This PC's device key (OpenSSH text), made the first time it is needed and kept in the data folder. The private
/// half never leaves this PC; the host only ever sees the public half and signatures made with it.
fn device_key(svc: &MemberService) -> Result<String> {
    let p = svc.dir.join(DEVICE_FILE);
    if let Ok(text) = std::fs::read_to_string(&p) {
        if ess_core::device::sign(&text, "x", "x", 0).is_ok() {
            return Ok(text);
        }
    }
    let (private, _public) = ess_core::device::generate()?;
    std::fs::create_dir_all(&svc.dir).map_err(|e| inv(format!("저장하지 못했습니다: {e}")))?;
    let tmp = p.with_extension("key.tmp");
    write_private(&tmp, private.as_bytes()).map_err(|e| inv(format!("기기 키를 저장하지 못했습니다: {e}")))?;
    std::fs::rename(&tmp, &p).map_err(|e| inv(format!("기기 키를 저장하지 못했습니다: {e}")))?;
    Ok(private)
}

/// How many sign-ins the host has counted for this device (0 for a new one).
fn device_seq(svc: &MemberService) -> u64 {
    std::fs::read_to_string(svc.dir.join(DEVICE_SEQ_FILE)).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0)
}

fn store_device_seq(svc: &MemberService, n: u64) -> std::io::Result<()> {
    let p = svc.dir.join(DEVICE_SEQ_FILE);
    let tmp = p.with_extension("seq.tmp");
    std::fs::write(&tmp, n.to_string())?;
    std::fs::rename(&tmp, &p)
}

/// Write a file only its owner can read (on Windows the data folder is already inside the user's own profile).
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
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
        import_error: String::new(),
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
            "record": sg.as_ref().is_some_and(|x| x.record),
            "record_required": sg.as_ref().is_some_and(|x| x.record_required),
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
        let username = username.trim();
        let mut req = json!({ "op": "login", "username": username, "password": password, "code": code.trim() });
        // this PC proves itself with its device key: the host sends a challenge and gets it back signed. (A host that
        // does not know challenges answers with an error and is simply asked without.)
        if let Ok(ch) = self.m_call(json!({ "op": "challenge" })).await {
            if let Some(challenge) = ch.get("challenge").and_then(Value::as_str) {
                let key = device_key(self)?;
                let seq = device_seq(self);
                let (public, signature) = ess_core::device::sign(&key, username, challenge, seq)?;
                req["device_seq"] = json!(seq);
                req["nonce"] = json!(challenge);
                req["device_public"] = json!(public);
                req["device_signature"] = json!(signature);
                req["device_label"] = json!(device_label());
            }
        }
        let r = self.m_call(req).await?;
        // name and password were right, the code is still missing: the form asks for it now
        if r.get("need_code").and_then(Value::as_bool) == Some(true) {
            return Ok(json!({ "need_code": true }));
        }
        let r = ck(&r)?.clone();
        // the host moved this device's sign-in counter on: keep it for the next time (a copy of the key made earlier
        // is behind and gets found out)
        if let Some(n) = r.get("device_seq").and_then(Value::as_u64) {
            let _ = store_device_seq(self, n);
        }
        let sg = Signed { token: s(&r, "token").to_string(), stage: s(&r, "stage").to_string(), username: s(&r, "username").to_string(), role: s(&r, "role").to_string(), lock_minutes: r.get("lock_minutes").and_then(Value::as_u64).unwrap_or(0).min(1000) as u32, record: r.get("record").and_then(Value::as_bool).unwrap_or(false), record_required: r.get("record_required").and_then(Value::as_bool).unwrap_or(false) };
        if let Some(mut saved) = load(self) {
            saved.username = sg.username.clone();
            saved.org = s(&r, "org").to_string();
            let _ = store(self, &saved);
        }
        self.set_signed(Some(sg));
        Ok(self.m_status())
    }

    /// The host's answers carry the recording policy as it is now, so a change made while this member is signed in
    /// applies to the terminals they open from then on.
    fn m_learn_policy(&self, r: &Value) {
        let (Some(rec), Some(req)) = (r.get("record").and_then(Value::as_bool), r.get("record_required").and_then(Value::as_bool)) else { return };
        if let Some(sg) = self.session.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            sg.record = rec;
            sg.record_required = req;
        }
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

    /// The sub-admin's own part of the organization (the host answers only a sub-admin, and only about their subtree).
    pub async fn m_team(&self) -> Result<Value> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "team", "token": sg.token })).await?;
        Ok(ck(&r)?["team"].clone())
    }

    /// One change to the sub-admin's own part of the organization (`act`: add_user, set_disabled, reset, set_net, set_profile, grant, revoke).
    pub async fn m_team_act(&self, mut args: Value) -> Result<Value> {
        let sg = self.need_signed()?;
        args["op"] = json!("team_act");
        args["token"] = json!(sg.token);
        let r = self.m_call(args).await?;
        Ok(ck(&r)?["result"].clone())
    }

    pub async fn m_servers(&self) -> Result<Value> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "servers", "token": sg.token })).await?;
        let r = ck(&r)?;
        self.m_learn_policy(r);
        Ok(r["servers"].clone())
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

    /// Ask the host to start a recording of a terminal on this organization server: its id.
    async fn rec_open(&self, org_server_id: &str) -> Result<String> {
        let sg = self.need_signed()?;
        let r = self.m_call(json!({ "op": "rec_start", "token": sg.token, "server_id": org_server_id })).await?;
        let id = s(ck(&r)?, "rec_id").to_string();
        if id.is_empty() {
            return Err(inv("호스트가 기록 번호를 주지 않았습니다"));
        }
        Ok(id)
    }

    /// A terminal on an organization server is about to open: start its recording if the organization records.
    /// `Ok(None)` = nothing is recorded; `Err` = the organization requires a recording and it could not be started.
    pub async fn rec_begin(self: &std::sync::Arc<Self>, org_server_id: &str) -> Result<Option<Recorder>> {
        // A terminal on an organization server needs the sign-in: without it (it ended at the host, or the member
        // signed out while an earlier connection was still held) nothing is opened, so no terminal can slip past a
        // recording the organization requires.
        let Some(sg) = self.signed() else { return Err(inv("조직에서 로그아웃되어 터미널을 열 수 없습니다. 다시 로그인하세요")) };
        if !sg.record {
            return Ok(None);
        }
        let required = sg.record_required;
        let rec_id = match self.rec_open(org_server_id).await {
            Ok(id) => id,
            Err(e) => {
                // the organization may have switched recording off since this member signed in
                if required && !e.to_string().contains("기록하지 않습니다") {
                    return Err(inv(format!("조직이 터미널 기록을 필수로 해 두어 열 수 없습니다: {e}")));
                }
                return Ok(None);
            }
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let queued = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lost = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut task = RecTask { me: self.clone(), org_server_id: org_server_id.to_string(), rec_id, seq: 0, buf: Vec::new(), queued: queued.clone(), lost: lost.clone(), failed: failed.clone(), required, inflight: 0, failing_since: None, last_ok: std::time::Instant::now() };
        tokio::spawn(async move {
            let mut done = false;
            let mut last_send = std::time::Instant::now();
            while !done {
                match tokio::time::timeout(REC_EVERY, rx.recv()).await {
                    Ok(Some(Some(d))) => task.buf.extend_from_slice(&d),
                    Ok(Some(None)) | Ok(None) => done = true,
                    Err(_) => {}
                }
                // everything that has arrived meanwhile goes into the same request
                while let Ok(m) = rx.try_recv() {
                    match m {
                        Some(d) => task.buf.extend_from_slice(&d),
                        None => done = true,
                    }
                }
                if !(done || task.buf.len() >= REC_CHUNK || last_send.elapsed() >= REC_EVERY) {
                    continue;
                }
                last_send = std::time::Instant::now();
                if !task.round().await && done {
                    // the terminal is over: one more try, then what could not be sent is lost
                    tokio::time::sleep(REC_EVERY).await;
                    task.round().await;
                }
            }
            if let Some(sg) = task.me.signed() {
                let _ = task.me.m_call(json!({ "op": "rec_end", "token": sg.token, "rec_id": task.rec_id })).await;
            }
        });
        Ok(Some(Recorder { tx, failed, queued, lost, required }))
    }

    /// Ask the host for a certificate for a fresh temporary key and describe the login it makes possible.
    /// The key never leaves this process and is not saved anywhere.
    pub async fn m_issue(&self, server_id: &str) -> Result<(Server, ess_core::model::KeyEntry)> {
        let sg = self.need_signed()?;
        let eph = EphemeralKey::generate(now()).map_err(|e| inv(e.to_string()))?;
        let r = self.m_call(json!({ "op": "issue", "token": sg.token, "server_id": server_id, "public_key": eph.public_openssh() })).await?;
        let r = ck(&r)?.clone();
        self.m_learn_policy(&r);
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
            // the device key is the one secret that belongs on this PC (its private half never leaves it); it is checked below
            if p.file_name().is_some_and(|n| n == DEVICE_FILE) {
                continue;
            }
            found.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
        }
        let device = std::fs::read_to_string(md.path().join(DEVICE_FILE)).expect("the PC made its device key");
        assert!(device.contains("PRIVATE KEY") && !device.contains(new_pw) && !device.contains(nm.initial_password.as_str()), "the device key file holds the key and nothing else");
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

    /// A host with one server and a member `park` who is fully set up and signed in (no second factor).
    async fn signed_in_member(record: bool, required: bool) -> (Arc<OrgService>, std::sync::Arc<MemberService>, String, ess_link::ServerHandle, tempfile::TempDir, tempfile::TempDir) {
        let hd = tempfile::tempdir().unwrap();
        let host = Arc::new(OrgService::new(hd.path().join("organization.ess-org")));
        host.create("Acme", "hhok", PW).unwrap();
        host.set_settings(Some(DPW), Some(false)).unwrap();
        host.set_record_policy(Some(record), None, Some(required)).unwrap();
        let nm = host.add_desk_user("park", "127.0.0.1").unwrap();
        let park = host.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let web = host.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        host.grant(&park, &web, None, false).unwrap();
        let (identity, fp) = host.link_identity().unwrap();
        let h2 = host.clone();
        let handler: ess_link::Handler = Arc::new(move |ip, req| {
            let s = h2.clone();
            Box::pin(async move { link::handle(s, ip, req).await })
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = ess_link::start(listener, &identity, handler).unwrap();
        let md = tempfile::tempdir().unwrap();
        let me = std::sync::Arc::new(MemberService::new(md.path().to_path_buf()));
        me.m_connect(&server.addr.to_string(), &fp, "park").unwrap();
        me.m_login("park", &nm.initial_password, "").await.unwrap();
        me.m_change_password(&nm.initial_password, "a brand new passphrase 77").await.unwrap();
        (host, me, web, server, hd, md)
    }

    #[tokio::test]
    async fn a_members_terminal_is_recorded_on_the_host_when_the_organization_asks_for_it() {
        let (host, me, web, server, _hd, _md) = signed_in_member(true, false).await;
        let st = me.m_status();
        assert_eq!((st["record"].as_bool(), st["record_required"].as_bool()), (Some(true), Some(false)), "the member is told at sign-in");
        // a terminal is opened with a certificate: the recording remembers which one
        me.m_issue(&web).await.unwrap();
        let issued = host.view().unwrap().issued.iter().filter(|i| i.username == "park").map(|i| i.serial).max().expect("a certificate was issued");
        let rec = me.rec_begin(&web).await.unwrap().expect("recording starts");
        rec.push(b"park@web:~$ whoami\r\npark\r\n");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        rec.push("park@web:~$ ls /srv\r\n한글\r\n".as_bytes());
        rec.finish();
        // the host has it, encrypted, with the member's name
        let mut list = Vec::new();
        for _ in 0..40 {
            list = host.rec_list().unwrap();
            if !list.is_empty() && host.rec_text(&list[0].id, 1 << 20).map(|r| r.1.contains("한글")).unwrap_or(false) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].member.as_str(), list[0].server_name.as_str()), ("park", "web"));
        let (meta, text, _) = host.rec_text(&list[0].id, 1 << 20).unwrap();
        assert_eq!(meta.member, "park");
        assert_eq!((meta.source.as_str(), meta.cert_serial), ("127.0.0.1", Some(issued)), "where from, and the certificate of the issuance log");
        for _ in 0..40 {
            if host.rec_ended(&list[0].id).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let ended = host.rec_ended(&list[0].id).expect("closed properly: an end time");
        assert!(ended >= meta.started && ended - meta.started < 120);
        assert_eq!(text, "park@web:~$ whoami\npark\npark@web:~$ ls /srv\n한글\n");
        let hits = host.rec_search("LS /srv").unwrap();
        assert_eq!((hits.len(), hits[0].id.as_str(), hits[0].line.as_str()), (1, list[0].id.as_str(), "park@web:~$ ls /srv"), "the text search finds it");
        assert!(host.rec_search("not in there").unwrap().is_empty());
        let (m, srv, _, full) = host.rec_full_text(&list[0].id).unwrap();
        assert_eq!((m.as_str(), srv.as_str(), full.as_str()), ("park", "web", text.as_str()));
        let raw = std::fs::read_dir(_hd.path().join("org-session-logs").join(&web)).unwrap().next().unwrap().unwrap().path();
        assert!(!String::from_utf8_lossy(&std::fs::read(raw).unwrap()).contains("whoami"), "nothing readable on disk");
        let doomed = list[0].id.clone();
        host.rec_delete(&doomed).unwrap();
        assert!(host.rec_list().unwrap().is_empty());
        let log = host.audit_report().unwrap();
        assert!(log.ok, "{}", log.problem);
        assert!(log.recent[0].what == "rec_delete" && log.recent[0].detail.contains("park") && log.recent[0].detail.contains(&doomed), "{:?}", log.recent[0]);
        server.stop();
    }

    #[tokio::test]
    async fn without_the_setting_nothing_is_recorded_and_a_required_recording_that_cannot_start_refuses_the_terminal() {
        let (host, me, web, server, _hd, _md) = signed_in_member(false, false).await;
        assert!(me.rec_begin(&web).await.unwrap().is_none());
        assert!(host.rec_list().unwrap().is_empty());
        // switched on after the member signed in: the host starts it anyway only if the member asks, and the setting is read there
        host.set_record_policy(Some(true), Some(30), None).unwrap();
        assert!(host.link_rec_start("not a session", &web, "127.0.0.1".parse().unwrap()).is_err());
        server.stop();
        // required, host gone: no terminal
        let (host, me, web, server, _hd, _md) = signed_in_member(true, true).await;
        server.stop();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let err = me.rec_begin(&web).await.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.contains("필수"), "{err}");
        assert!(host.rec_list().unwrap().is_empty());
        assert!(host.set_record_policy(None, Some(0), None).is_err() && host.set_record_policy(None, Some(5000), None).is_err());
    }

    async fn host_text(host: &Arc<OrgService>, want: impl Fn(&str) -> bool) -> Vec<(ess_core::sesslog::LogInfo, String)> {
        let mut out = Vec::new();
        for _ in 0..60 {
            out = host.rec_list().unwrap().into_iter().map(|i| {
                let t = host.rec_text(&i.id, 16 << 20).map(|r| r.1).unwrap_or_default();
                (i, t)
            }).collect();
            if out.iter().any(|(_, t)| want(t)) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        out
    }

    #[tokio::test]
    async fn a_terminal_that_prints_a_lot_is_recorded_completely_and_in_order() {
        let (host, me, web, server, _hd, _md) = signed_in_member(true, true).await;
        let rec = me.rec_begin(&web).await.unwrap().expect("recording starts");
        // about 3 MB: far more than one request carries (and more than the old 16 KiB line limit by a long way)
        let mut expect = String::new();
        for chunk in 0..60 {
            let mut piece = String::new();
            for l in 0..500 {
                let line = format!("line {chunk:03}-{l:04} the quick brown fox jumps over the lazy dog 0123456789\r\n");
                expect.push_str(&line.replace("\r\n", "\n"));
                piece.push_str(&line);
            }
            rec.push(piece.as_bytes());
        }
        assert!(!rec.failed());
        rec.finish();
        let got = host_text(&host, |t| t.len() >= expect.len()).await;
        assert_eq!(got.len(), 1, "one recording, not one per request");
        assert!(got[0].1 == expect, "{} of {} bytes arrived", got[0].1.len(), expect.len());
        server.stop();
    }

    #[tokio::test]
    async fn a_quiet_terminal_keeps_its_recording_alive_and_a_recording_the_host_closed_goes_on_in_a_new_one() {
        let (host, me, web, server, _hd, _md) = signed_in_member(true, false).await;
        let rec_id = me.rec_open(&web).await.unwrap();
        let mut task = RecTask { me: me.clone(), org_server_id: web.clone(), rec_id: rec_id.clone(), seq: 0, buf: Vec::new(), queued: Default::default(), lost: Default::default(), failed: Default::default(), required: true, inflight: 0, failing_since: None, last_ok: std::time::Instant::now() };
        // nothing to say and no reason to call yet
        assert!(task.round().await);
        // a long silence: a keepalive goes out (the host takes an empty piece for what it is)
        task.last_ok = std::time::Instant::now() - REC_KEEPALIVE - std::time::Duration::from_secs(1);
        assert!(task.round().await);
        assert!(task.last_ok.elapsed() < std::time::Duration::from_secs(5), "the keepalive was answered");
        assert_eq!(task.rec_id, rec_id);
        // the host closed the recording (a restart, a long gap): output goes on in a new one
        let token = me.signed().unwrap().token;
        host.link_rec_end(&token, &rec_id).unwrap();
        task.buf = b"after the gap\r\n".to_vec();
        task.queued.store(task.buf.len(), std::sync::atomic::Ordering::SeqCst);
        assert!(task.round().await);
        assert_ne!(task.rec_id, rec_id);
        let got = host_text(&host, |t| t.contains("after the gap")).await;
        assert!(got.iter().any(|(_, t)| t == "after the gap\n"), "{got:?}");
        assert_eq!(got.len(), 1, "the first, empty recording left no file behind");
        // the host's side: a keepalive for a recording that is gone says so, an empty piece for a live one is fine
        assert!(host.link_rec_data(&token, &rec_id, 0, "").unwrap_err().to_string().contains(REC_GONE));
        assert!(host.link_rec_data(&token, &task.rec_id, 0, "").is_ok());
        server.stop();
    }

    #[tokio::test]
    async fn signing_out_while_a_recording_is_required_closes_the_terminal_instead_of_leaving_it_unrecorded() {
        let (_host, me, web, server, _hd, _md) = signed_in_member(true, true).await;
        let rec = me.rec_begin(&web).await.unwrap().expect("recording starts");
        assert!(!rec.failed());
        me.m_logout().await;
        let mut closed = false;
        for _ in 0..30 {
            if rec.failed() {
                closed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        assert!(closed, "the recorder reports that nothing can be delivered any more");
        server.stop();
        // not required: the same sign-out does not close anything
        let (_host, me, web, server, _hd, _md) = signed_in_member(true, false).await;
        let rec = me.rec_begin(&web).await.unwrap().expect("recording starts");
        me.m_logout().await;
        tokio::time::sleep(std::time::Duration::from_millis(4800)).await;
        assert!(!rec.failed());
        server.stop();
    }

    #[test]
    fn what_waits_for_a_host_that_does_not_answer_is_bounded() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let queued = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rec = Recorder { tx, failed: Default::default(), queued: queued.clone(), lost: Default::default(), required: false };
        let mb = vec![b'x'; 1 << 20];
        for _ in 0..12 {
            rec.push(&mb);
        }
        assert!(queued.load(std::sync::atomic::Ordering::SeqCst) <= REC_BUFFER_MAX);
        assert!(!rec.failed(), "an optional recording just loses the overflow");
        let mut held = 0;
        while let Ok(Some(d)) = rx.try_recv() {
            held += d.len();
        }
        assert!(held <= REC_BUFFER_MAX);
        // a required one is a failure the moment output is lost
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let rec = Recorder { tx, failed: Default::default(), queued: Default::default(), lost: Default::default(), required: true };
        for _ in 0..9 {
            rec.push(&mb);
        }
        assert!(rec.failed());
    }

    #[tokio::test]
    async fn one_member_cannot_take_all_the_recordings_the_host_can_write_at_once() {
        let (_host, me, web, server, _hd, _md) = signed_in_member(true, false).await;
        for _ in 0..8 {
            me.rec_open(&web).await.unwrap();
        }
        let err = me.rec_open(&web).await.unwrap_err().to_string();
        assert!(err.contains("동시에"), "{err}");
        server.stop();
    }

    #[tokio::test]
    async fn a_piece_whose_answer_was_lost_is_sent_again_unchanged_and_nothing_is_lost_or_doubled() {
        let (host, me, web, server, _hd, _md) = signed_in_member(true, false).await;
        let rec_id = me.rec_open(&web).await.unwrap();
        let token = me.signed().unwrap().token;
        // the host took piece 0, but the answer never got back
        host.link_rec_data(&token, &rec_id, 0, &B64.encode(b"AAAAAAAAAA\r\n")).unwrap();
        // meanwhile more output arrived, and the retry must still be the same 12 bytes
        let mut task = RecTask { me: me.clone(), org_server_id: web.clone(), rec_id: rec_id.clone(), seq: 0, buf: b"AAAAAAAAAA\r\nBBBBB\r\n".to_vec(), queued: Default::default(), lost: Default::default(), failed: Default::default(), required: false, inflight: 12, failing_since: None, last_ok: std::time::Instant::now() };
        assert!(task.round().await);
        let got = host_text(&host, |t| t.contains("BBBBB")).await;
        assert_eq!(got[0].1, "AAAAAAAAAA\nBBBBB\n");
        server.stop();
    }

    #[tokio::test]
    async fn a_recording_that_reaches_its_size_limit_goes_on_in_a_new_one_and_a_running_one_is_not_deleted() {
        let (host, me, web, server, _hd, _md) = signed_in_member(true, false).await;
        let rec_id = me.rec_open(&web).await.unwrap();
        let token = me.signed().unwrap().token;
        // the host refuses to delete a recording that is being written
        let live = host.rec_list().unwrap();
        assert_eq!(live.len(), 1);
        assert!(host.rec_delete(&live[0].id).unwrap_err().to_string().contains("기록 중"));
        let piece = B64.encode(vec![b'q'; 192 * 1024]);
        let mut seq = 0u64;
        let mut ended = false;
        for _ in 0..200 {
            match host.link_rec_data(&token, &rec_id, seq, &piece) {
                Ok(()) => seq += 1,
                Err(e) => {
                    assert!(e.to_string().contains(REC_GONE), "{e}");
                    ended = true;
                    break;
                }
            }
        }
        assert!(ended, "past the limit the host closes the recording, so the member's PC starts another");
        // the member side does exactly that
        // the piece the host refused is sent again, whole, into the new recording (nothing at the border is lost)
        let mut again = vec![b'q'; 192 * 1024];
        again.extend_from_slice(b"next part\r\n");
        let mut task = RecTask { me: me.clone(), org_server_id: web.clone(), rec_id: rec_id.clone(), seq, buf: again, queued: Default::default(), lost: Default::default(), failed: Default::default(), required: true, inflight: 0, failing_since: None, last_ok: std::time::Instant::now() };
        assert!(task.round().await);
        assert_ne!(task.rec_id, rec_id);
        let got = host_text(&host, |t| t.contains("next part")).await;
        assert_eq!(got.len(), 2);
        // (read each recording whole: host_text cuts at 16 MiB, below the 20 MiB the first one holds)
        let total: usize = got.iter().map(|(i, _)| host.rec_text(&i.id, ess_core::sesslog::MAX_LOG_BYTES as usize + 4096).unwrap().1.matches('q').count()).sum();
        assert_eq!(total, (seq as usize + 1) * 192 * 1024, "every byte that was sent is in one of the two recordings");
        // the finished one can be deleted now
        let old = got.iter().find(|(_, t)| !t.contains("next part")).unwrap().0.id.clone();
        host.rec_delete(&old).unwrap();
        server.stop();
    }

    #[tokio::test]
    async fn a_full_recording_space_refuses_new_recordings_instead_of_deleting_old_ones() {
        let (host, me, web, server, hd, _md) = signed_in_member(true, true).await;
        let first = me.rec_open(&web).await.unwrap();
        let token = me.signed().unwrap().token;
        host.link_rec_data(&token, &first, 0, &B64.encode(b"evidence\r\n")).unwrap();
        host.link_rec_end(&token, &first).unwrap();
        // make that member's recordings take their whole share (a sparse file, so no disk is used)
        let f = std::fs::read_dir(hd.path().join("org-session-logs").join(&web)).unwrap().next().unwrap().unwrap().path();
        std::fs::OpenOptions::new().write(true).open(&f).unwrap().set_len(ess_core::sesslog::MAX_MEMBER_BYTES).unwrap();
        let err = me.rec_open(&web).await.unwrap_err().to_string();
        assert!(err.contains("가득"), "{err}");
        // with the recording required the terminal is refused too, and nothing was deleted to make room
        let err = me.rec_begin(&web).await.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.contains("필수") && err.contains("가득"), "{err}");
        assert!(f.exists());
        server.stop();
    }

    #[tokio::test]
    async fn a_policy_change_reaches_a_member_who_is_already_signed_in() {
        let (host, me, web, server, _hd, _md) = signed_in_member(false, false).await;
        assert!(me.rec_begin(&web).await.unwrap().is_none());
        host.set_record_policy(Some(true), None, Some(true)).unwrap();
        me.m_servers().await.unwrap(); // the next answer from the host carries the new policy
        assert_eq!((me.m_status()["record"].as_bool(), me.m_status()["record_required"].as_bool()), (Some(true), Some(true)));
        assert!(me.rec_begin(&web).await.unwrap().is_some());
        server.stop();
    }
}
