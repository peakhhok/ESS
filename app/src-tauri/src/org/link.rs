//! The host side of the member login: what a member's PC may ask this host to do, and the rules that
//! decide whether it is allowed (see docs/ORG_LOGIN_DESIGN.md).
//!
//! A request arrives over [`ess_link`] (TLS pinned to this host's fingerprint). Everything before a
//! complete login answers with the same words, whatever went wrong; every step that has to be remembered
//! (the TOTP time step, a used recovery code, the certificate serial) is saved *before* its effect is
//! handed out.

use super::*;
use ess_host::ca::MIN_LIFETIME_SECS;
use ess_host::lockout::Lockouts;
use ess_host::password::verify_password;
use ess_host::{recovery, totp};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Condvar, OnceLock};

/// The one answer to every failed sign-in.
pub const GENERIC_DENY: &str = "로그인할 수 없습니다. 이름·비밀번호·인증 코드를 확인하세요.";
const SESSION_ENDED: &str = "로그인이 끝났습니다. 다시 로그인하세요.";
/// A session that is not used for this long ends.
const SESSION_IDLE_SECS: u64 = 30 * 60;
const MAX_SESSIONS: usize = 256;
/// Sign-in attempts the host takes per minute: all together, and from one address.
const GLOBAL_PER_MINUTE: usize = 120;
const IP_PER_MINUTE: usize = 20;
/// Wrong codes allowed while setting up the second factor before the session is dropped.
const SETUP_MAX_FAILS: u8 = 5;
/// Recovery codes given when a member sets up the second factor.
pub const RECOVERY_CODES: usize = 10;
/// Longest password / code the host looks at (nothing longer is hashed).
const MAX_PASSWORD: usize = 256;
const MAX_CODE: usize = 32;
/// Said after the name and password were right when the second factor is still missing: the sign-in form then asks for
/// the code (so the code box appears after the password, not before).
pub const NEED_CODE: &str = "인증 코드가 필요합니다";
/// How long a challenge for a device signature stays valid, and how many may be waiting at once.
const NONCE_SECS: u64 = 60;
const MAX_NONCES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Only changing the password is allowed.
    ChangePassword,
    /// Only setting up the second factor is allowed.
    TotpSetup,
    Ready,
}

struct Session {
    member_id: String,
    stage: Stage,
    last_used: u64,
    setup_fails: u8,
    /// A recovery code was used to get in: the member has to make a new second factor before anything else.
    redo_totp: bool,
    /// The secret and recovery code hashes made by `totp_begin`; kept only here until a first code proves the
    /// phone has the secret, so a half-done setup never replaces what the member has.
    pending: Option<(Vec<u8>, Vec<String>)>,
    /// The device this sign-in was made from; it is written to the member's list (or its last-used time updated)
    /// once the sign-in is complete (a first sign-in still has a password and a second factor to set up).
    device: Option<DeviceRec>,
}

#[derive(Default)]
struct Gate {
    all: Vec<u64>,
    by_ip: HashMap<IpAddr, Vec<u64>>,
}

impl Gate {
    /// `trusted`: the address is inside the allowed range of the member it signs in as. Such an attempt counts only
    /// against its own address, never against the shared budget, so strangers cannot use that budget up to keep
    /// members out (the member's own lock-out still limits guesses at their password).
    fn allow(&mut self, ip: IpAddr, t: u64, trusted: bool) -> bool {
        self.all.retain(|x| t.saturating_sub(*x) < 60);
        if self.by_ip.len() > 5000 {
            self.by_ip.retain(|_, v| v.last().is_some_and(|x| t.saturating_sub(*x) < 60));
        }
        let v = self.by_ip.entry(ip).or_default();
        v.retain(|x| t.saturating_sub(*x) < 60);
        if v.len() >= IP_PER_MINUTE || (!trusted && self.all.len() >= GLOBAL_PER_MINUTE) {
            return false;
        }
        if !trusted {
            self.all.push(t);
        }
        v.push(t);
        true
    }
}

/// Sign-in state kept in memory by the host (nothing here survives a restart: sessions end and
/// lock-outs clear, which only ever gives a member one more try).
#[derive(Default)]
pub struct LinkState {
    sessions: Mutex<HashMap<String, Session>>,
    lockouts: Mutex<Lockouts>,
    gate: Mutex<Gate>,
    server: Mutex<Option<ess_link::ServerHandle>>,
    /// Recordings being written: recording id -> who and how far.
    recs: Mutex<HashMap<String, Rec>>,
    /// How many password checks (each takes tens of MiB) run at once; the rest wait.
    argon: ArgonSlots,
    /// The sign-in ranges of all members, refreshed every few seconds: what the listener checks at accept.
    nets: Mutex<(u64, bool, Vec<super::net::AllowedNet>)>,
    /// Challenges handed out for device signatures (one use each): value -> when.
    nonces: Mutex<HashMap<String, u64>>,
    /// When the recordings were last cleaned up by age and size (not on every start of a terminal).
    last_prune: Mutex<u64>,
}

/// A password check allocates a lot of memory; many at once could exhaust it (and a failed allocation ends the
/// app), so only a few run together.
const ARGON_AT_ONCE: usize = 4;

struct ArgonSlots {
    free: Mutex<usize>,
    cv: Condvar,
}

impl Default for ArgonSlots {
    fn default() -> Self {
        Self { free: Mutex::new(ARGON_AT_ONCE), cv: Condvar::new() }
    }
}

impl ArgonSlots {
    fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        {
            let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
            while *free == 0 {
                free = self.cv.wait(free).unwrap_or_else(|e| e.into_inner());
            }
            *free -= 1;
        }
        struct Back<'a>(&'a ArgonSlots);
        impl Drop for Back<'_> {
            fn drop(&mut self) {
                *self.0.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                self.0.cv.notify_one();
            }
        }
        let _back = Back(self);
        f()
    }
}

/// One member terminal being recorded.
struct Rec {
    member_id: String,
    writer: ess_core::sesslog::LogWriter,
    next_seq: u64,
    last: u64,
}

/// Most recordings written at once, and the most one request may carry (decoded).
const MAX_RECS: usize = 256;
/// One member cannot take all of them.
const MAX_RECS_PER_MEMBER: usize = 8;
/// Age and size clean-up of the recordings runs at most this often.
const PRUNE_EVERY_SECS: u64 = 600;
const MAX_REC_CHUNK: usize = 256 * 1024;
/// A recording nobody has written to for this long is closed. The member's PC sends a keepalive every few minutes
/// while a terminal is open, so this only ever closes the recording of a PC that went away.
const REC_IDLE_SECS: u64 = 30 * 60;

/// Verifying against this takes as long as verifying against a real hash.
fn dummy_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| hash_password("ess-dummy-password-0000").unwrap_or_default())
}

fn deny() -> Error {
    inv(GENERIC_DENY)
}

fn ended() -> Error {
    inv(SESSION_ENDED)
}

fn token() -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ess_core::crypto::random_bytes::<32>())
}

#[derive(Debug, Serialize)]
pub struct LoginOk {
    pub token: String,
    pub stage: Stage,
    pub username: String,
    pub role: String,
    pub org: String,
    /// The organization's idle-lock requirement in minutes (0: none).
    pub lock_minutes: u32,
    /// The organization records members' terminals, and refuses a terminal it cannot record.
    pub record: bool,
    pub record_required: bool,
    /// The sign-in counter the device keeps for its next sign-in (only when it came with a device proof).
    pub device_seq: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct TotpSetupInfo {
    pub secret: String,
    pub uri: String,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct MemberServer {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub account: String,
    pub expires_at: Option<u64>,
    /// What the host PC trusts as this server's SSH host key (`SHA256:…`); the member's PC pins it.
    pub host_key_fingerprint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IssuedLogin {
    pub certificate: String,
    pub account: String,
    pub host: String,
    pub port: u16,
    pub server_name: String,
    pub valid_before: u64,
    pub host_key_fingerprint: Option<String>,
}

fn role_text(r: Role) -> &'static str {
    match r {
        Role::Root => "root",
        Role::SubAdmin => "subadmin",
        Role::User => "user",
    }
}

/// What a device sends with a sign-in: the challenge it was given, its public key, the signature over the challenge
/// (made for this account), and what it calls itself.
pub struct DeviceProof {
    pub nonce: String,
    pub public: String,
    pub signature: String,
    pub label: String,
    /// The sign-in counter the device believes it is at (it was part of what was signed).
    pub seq: u64,
}

struct Snapshot {
    id: String,
    hash: String,
    enrolled: bool,
    must_change: bool,
}

impl OrgService {
    fn link(&self) -> &LinkState {
        &self.link
    }

    fn open_session(&self, member_id: &str, stage: Stage, redo_totp: bool, t: u64) -> String {
        let mut sessions = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, s| t.saturating_sub(s.last_used) < SESSION_IDLE_SECS);
        // one session per member: signing in again ends the earlier one
        sessions.retain(|_, s| s.member_id != member_id);
        if sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = sessions.iter().min_by_key(|(_, s)| s.last_used).map(|(k, _)| k.clone()) {
                sessions.remove(&oldest);
            }
        }
        let tok = token();
        sessions.insert(tok.clone(), Session { member_id: member_id.to_string(), stage, last_used: t, setup_fails: 0, redo_totp, pending: None, device: None });
        tok
    }

    /// A one-time challenge for a device to sign. They are cheap, but only a limited number wait at once.
    pub fn link_challenge(&self) -> Result<String> {
        let t = now();
        let mut n = self.link().nonces.lock().unwrap_or_else(|e| e.into_inner());
        n.retain(|_, at| t.saturating_sub(*at) < NONCE_SECS);
        if n.len() >= MAX_NONCES {
            return Err(inv("지금은 로그인 요청이 너무 많습니다. 잠시 뒤에 다시 시도하세요"));
        }
        let c = token();
        n.insert(c.clone(), t);
        Ok(c)
    }

    /// Use up a challenge: true only the first time, and only while it is fresh.
    fn take_nonce(&self, nonce: &str) -> bool {
        let t = now();
        let mut n = self.link().nonces.lock().unwrap_or_else(|e| e.into_inner());
        n.remove(nonce).is_some_and(|at| t.saturating_sub(at) < NONCE_SECS)
    }

    /// Write the counter and last use of a device that has just signed in.
    fn bump_device(&self, member_id: &str, dev: &DeviceRec, t: u64) -> Result<()> {
        self.with(|s| {
            let before = s.data().devices.get(member_id).cloned().unwrap_or_default();
            let mut list = before.clone();
            if let Some(x) = list.iter_mut().find(|x| x.id == dev.id) {
                x.seq = dev.seq;
                x.last_used = t;
            }
            s.data_mut().devices.insert(member_id.to_string(), list);
            if s.save().is_err() {
                s.data_mut().devices.insert(member_id.to_string(), before);
                return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
            }
            Ok(())
        })
    }

    /// A device presented a counter that does not match: take it off the list, end the member's sessions and say so
    /// in the audit log (best effort: the sign-in is refused whether or not the entry could be written).
    fn device_copy_suspected(&self, member_id: &str, username: &str, rec: &DeviceRec) {
        let _ = self.with(|s| {
            let before = s.data().devices.get(member_id).cloned().unwrap_or_default();
            let left: Vec<DeviceRec> = before.iter().filter(|x| x.id != rec.id).cloned().collect();
            if left.is_empty() { s.data_mut().devices.remove(member_id); } else { s.data_mut().devices.insert(member_id.to_string(), left); }
            let _ = self.audit_in_by(s, username, "device_copy_suspected", &format!("{username}: {} ({}) — 기기의 로그인 횟수가 맞지 않아 폐기", rec.label, rec.id));
            Ok(())
        });
        self.drop_sessions_of(member_id);
    }

    /// Remember where a member without an allowed address signs in from, and write a sign-in from a new address to
    /// the audit log (best effort).
    fn note_ip(&self, member_id: &str, username: &str, ip: IpAddr) {
        let text = ip.to_canonical().to_string();
        let _ = self.with(|s| {
            let mut list = s.data().seen_ips.get(member_id).cloned().unwrap_or_default();
            if list.contains(&text) {
                return Ok(());
            }
            let before = s.data().seen_ips.get(member_id).cloned();
            list.push(text.clone());
            while list.len() > SEEN_IPS {
                list.remove(0);
            }
            s.data_mut().seen_ips.insert(member_id.to_string(), list);
            if self.audit_in_by(s, username, "login_new_ip", &format!("{username}: 처음 보는 주소 {text} 에서 로그인")).is_err() {
                match before { Some(b) => s.data_mut().seen_ips.insert(member_id.to_string(), b), None => s.data_mut().seen_ips.remove(member_id) };
            }
            Ok(())
        });
    }

    /// Put the device this sign-in came from on the member's list (or note that it was used again). Called when the
    /// sign-in is complete. A new device is refused when the list is full.
    fn finish_device(&self, tok: &str) -> Result<()> {
        let (id, dev) = {
            let mut sessions = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner());
            match sessions.get_mut(tok) {
                Some(x) => (x.member_id.clone(), x.device.take()),
                None => return Ok(()),
            }
        };
        let Some(dev) = dev else { return Ok(()) };
        let t = now();
        let res = self.with(|s| {
            let username = s.data().org.member(&id).map(|m| m.username.clone()).ok_or_else(ended)?;
            let before = s.data().devices.get(&id).cloned().unwrap_or_default();
            let mut list = before.clone();
            if let Some(x) = list.iter_mut().find(|x| x.id == dev.id) {
                x.last_used = t; // (the counter was already moved on when the sign-in was accepted)
                if !dev.label.is_empty() {
                    x.label = dev.label.clone();
                }
            } else {
                if list.len() >= MAX_DEVICES {
                    return Err(inv(format!("이 계정에 등록된 기기가 이미 {MAX_DEVICES}대입니다. 이 기기를 쓰려면 관리자에게 기존 기기를 지워 달라고 요청하세요")));
                }
                list.push(DeviceRec { added: t, last_used: t, ..dev.clone() });
            }
            let is_new = !before.iter().any(|x| x.id == dev.id);
            s.data_mut().devices.insert(id.clone(), list);
            let done = if is_new { self.audit_in_by(s, &username, "device_added", &format!("{username}: {} ({})", dev.label, dev.id)) } else { s.save().map_err(org_err) };
            if let Err(err) = done {
                if before.is_empty() { s.data_mut().devices.remove(&id); } else { s.data_mut().devices.insert(id.clone(), before); }
                return Err(err);
            }
            Ok(())
        });
        if res.is_err() {
            self.drop_sessions_of(&id);
        }
        res
    }

    /// The session behind `tok`, if it is still alive and in one of `allowed` stages.
    fn session(&self, tok: &str, allowed: &[Stage], t: u64) -> Result<(String, Stage)> {
        let mut sessions = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = sessions.get_mut(tok) else { return Err(ended()) };
        if t.saturating_sub(s.last_used) >= SESSION_IDLE_SECS {
            sessions.remove(tok);
            return Err(ended());
        }
        if !allowed.contains(&s.stage) {
            return Err(inv(match s.stage {
                Stage::ChangePassword => "먼저 비밀번호를 바꿔야 합니다.",
                Stage::TotpSetup => "먼저 2단계 인증을 설정해야 합니다.",
                Stage::Ready => "지금은 할 수 없는 작업입니다.",
            }));
        }
        s.last_used = t;
        Ok((s.member_id.clone(), s.stage))
    }

    fn set_stage(&self, tok: &str, stage: Stage) {
        if let Some(s) = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).get_mut(tok) {
            s.stage = stage;
        }
    }

    fn drop_sessions_of(&self, member_id: &str) {
        self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, s| s.member_id != member_id);
    }

    /// A member that may still use the host: exists, is not disabled, is not the root.
    fn live_member(s: &OrgStore<Payload>, id: &str) -> Result<Member> {
        let m = s.data().org.member(id).ok_or_else(ended)?;
        if m.disabled || m.role == Role::Root {
            return Err(ended());
        }
        Ok(m.clone())
    }

    /// May a connection from `ip` be served at all? Only addresses inside some member's sign-in range can ever sign
    /// in, so a connection from anywhere else is closed before any TLS work and takes no listener slot from members.
    /// (The ranges are re-read every few seconds, so a change reaches the listener almost at once.)
    pub fn link_admit(&self, ip: IpAddr) -> bool {
        let t = now();
        let mut cache = self.link().nets.lock().unwrap_or_else(|e| e.into_inner());
        if t.saturating_sub(cache.0) >= 5 {
            let read = self.with(|s| {
                let p = s.data();
                // when the organization lets members have no address, anyone who has such a member could be signing in from anywhere
                let open = p.settings.ip_optional && p.org.members.iter().any(|m| m.role != Role::Root && !m.disabled && !p.allowed_ips.contains_key(&m.id));
                Ok((open, p.allowed_ips.values().filter_map(|x| super::net::AllowedNet::parse(x).ok()).collect::<Vec<_>>()))
            });
            if let Ok((open, list)) = read {
                *cache = (t, open, list);
            }
        }
        cache.1 || cache.2.iter().any(|n| n.contains(ip))
    }

    /// May this member sign in from `ip`? With an address on file: only from it. Without one: from anywhere if the
    /// organization allows members without an address (then the PC itself is what is checked), otherwise never.
    fn ip_allowed(&self, member_id: &str, ip: IpAddr) -> bool {
        self.with(|s| {
            Ok(match s.data().allowed_ips.get(member_id) {
                Some(t) => super::net::AllowedNet::parse(t).ok().is_some_and(|n| n.contains(ip)),
                None => s.data().settings.ip_optional,
            })
        })
        .unwrap_or(false)
    }

    /// Does this member need the second factor? When the organization asks for it, yes; and always for a member without
    /// an allowed address (nothing else says where they sign in from). If the setting cannot be read: yes.
    fn otp_needed(&self, member_id: &str) -> bool {
        self.with(|s| Ok(s.data().settings.otp_required || !s.data().allowed_ips.contains_key(member_id))).unwrap_or(true)
    }

    /// Is `ip` inside the address on file for this member? (No address on file: no; such a sign-in counts against the shared budget.)
    fn ip_trusted(&self, member_id: &str, ip: IpAddr) -> bool {
        self.with(|s| Ok(s.data().allowed_ips.get(member_id).and_then(|t| super::net::AllowedNet::parse(t).ok()).is_some_and(|n| n.contains(ip)))).unwrap_or(false)
    }

    /// Every request that carries a session token must still come from the member's allowed address
    /// (the administrator may have narrowed it since the sign-in): otherwise that sign-in is over.
    fn check_session_ip(&self, tok: &str, ip: IpAddr) -> Result<()> {
        let id = {
            let m = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner());
            m.get(tok).map(|x| x.member_id.clone())
        };
        let Some(id) = id else { return Ok(()) }; // unknown token: the request itself answers that
        if self.ip_allowed(&id, ip) {
            Ok(())
        } else {
            self.drop_sessions_of(&id);
            Err(ended())
        }
    }

    /// Check a password with the shared lock-out: the failure is written down *before* the (slow) check and
    /// wiped only when the whole sign-in succeeds, so parallel guesses cannot all slip through one count.
    fn counted_password_check(&self, username: &str, hash: &str, password: &str, known: bool) -> bool {
        let t = now();
        {
            let mut lo = self.link().lockouts.lock().unwrap_or_else(|e| e.into_inner());
            if lo.check(username, t).is_err() {
                return false;
            }
            lo.fail(username, t, known);
        }
        // Argon2 runs outside every lock.
        let ok = self.link().argon.run(|| verify_password(password, if hash.is_empty() { dummy_hash() } else { hash }));
        ok && known && !hash.is_empty()
    }

    /// Sign in. Every failure is the same error.
    pub fn link_login(&self, ip: IpAddr, username: &str, password: &str, code: &str) -> Result<LoginOk> {
        self.link_login_from(ip, username, password, code, None)
    }

    /// [`Self::link_login`] from a device that proves itself with a signature over a fresh challenge.
    pub fn link_login_from(&self, ip: IpAddr, username: &str, password: &str, code: &str, proof: Option<DeviceProof>) -> Result<LoginOk> {
        let t = now();
        let username = username.trim();
        if password.len() > MAX_PASSWORD || code.len() > MAX_CODE || ess_host::org::validate_username(username).is_err() {
            return Err(deny());
        }
        // a device's proof is checked first and costs next to nothing; one that does not hold up ends here, whoever the account is
        let device = match proof {
            None => None,
            Some(p) => {
                if p.label.len() > 200 || !self.take_nonce(&p.nonce) {
                    return Err(deny());
                }
                let id = ess_core::device::verify(&p.public, &p.signature, username, &p.nonce, p.seq).map_err(|_| deny())?;
                let label: String = p.label.chars().filter(|c| !c.is_control()).take(60).collect();
                Some(DeviceRec { id, public: p.public.trim().to_string(), label, added: 0, last_used: 0, seq: p.seq })
            }
        };
        let snap = self.with(|s| {
            Ok(s.data().org.member_by_username(username).filter(|m| !m.disabled && m.role != Role::Root).map(|m| Snapshot { id: m.id.clone(), hash: m.password_hash.clone(), enrolled: m.totp_enrolled, must_change: m.must_change_password }))
        });
        let snap = snap.unwrap_or(None);
        let trusted = snap.as_ref().is_some_and(|sn| self.ip_trusted(&sn.id, ip));
        if !self.link().gate.lock().unwrap_or_else(|e| e.into_inner()).allow(ip, t, trusted) {
            return Err(deny());
        }
        // The member's one allowed address or range comes first: from anywhere else the password is not even looked
        // at, and nothing is counted against the name (so a stranger cannot lock a member out). The answer is the same
        // as for a wrong password and takes as long (a dummy check), so it tells nothing about who is a member.
        if let Some(sn) = &snap {
            if !self.ip_allowed(&sn.id, ip) {
                let _ = self.link().argon.run(|| verify_password(password, dummy_hash()));
                return Err(deny());
            }
        }
        let known = snap.is_some();
        let hash = snap.as_ref().map(|s| s.hash.as_str()).unwrap_or("");
        if !self.counted_password_check(username, hash, password, known) {
            return Err(deny());
        }
        let snap = snap.ok_or_else(deny)?;
        // second factor (only when the organization asks for it; if the setting cannot be read, it is asked for)
        let otp = self.otp_needed(&snap.id);
        let mut stage = if snap.must_change { Stage::ChangePassword } else if !otp || snap.enrolled { Stage::Ready } else { Stage::TotpSetup };
        let mut redo = false;
        if otp && snap.enrolled && code.trim().is_empty() {
            return Err(inv(NEED_CODE));
        }
        if otp && snap.enrolled {
            redo = self.second_factor(&snap.id, code)?;
            if redo && stage == Stage::Ready {
                stage = Stage::TotpSetup;
            }
        }
        // the device: once a member has one, or when no address binds them, a sign-in has to come from a known device
        // (a new one is added when there is room, after the whole sign-in is done)
        let (listed, bound) = self.with(|s| Ok((s.data().devices.get(&snap.id).cloned().unwrap_or_default(), s.data().allowed_ips.contains_key(&snap.id)))).map_err(|_| deny())?;
        let mut device = device;
        match &mut device {
            None if !listed.is_empty() || !bound => {
                return Err(inv("이 로그인에는 기기 확인이 필요합니다. 앱을 최신 버전으로 업데이트하세요"));
            }
            Some(d) => match listed.iter().find(|x| x.id == d.id) {
                Some(rec) if rec.seq != d.seq => {
                    // the device's counter is not where the host left it: the key was used from somewhere else too (a copy),
                    // or this PC lost an answer. Either way that device is finished; signing in again registers it anew.
                    self.device_copy_suspected(&snap.id, username, rec);
                    return Err(inv("이 기기의 열쇠가 다른 곳에서도 쓰인 흔적이 있어 기기를 폐기했습니다. 다시 로그인하면 이 PC 가 새로 등록되니, 관리자에게 알려 주세요"));
                }
                Some(_) => {
                    d.seq += 1; // the answer carries the new counter; the PC keeps it
                }
                None if listed.len() >= MAX_DEVICES => {
                    return Err(inv(format!("이 계정에 등록된 기기가 이미 {MAX_DEVICES}대입니다. 이 기기를 쓰려면 관리자에게 기존 기기를 지워 달라고 요청하세요")));
                }
                None => {
                    d.seq += 1;
                }
            },
            _ => {}
        }
        if let Some(d) = &device {
            if listed.iter().any(|x| x.id == d.id) {
                self.bump_device(&snap.id, d, t)?;
            }
        }
        if !bound {
            self.note_ip(&snap.id, username, ip);
        }
        self.link().lockouts.lock().unwrap_or_else(|e| e.into_inner()).success(username);
        if stage == Stage::Ready {
            let _ = self.with(|s| {
                if let Some(m) = s.data_mut().org.member_mut(&snap.id) {
                    m.last_login = Some(t);
                }
                s.save().map_err(org_err)
            });
        }
        let org = self.with(|s| Ok(s.data().org.name.clone())).map_err(|_| deny())?;
        let role = self.with(|s| Ok(role_text(s.data().org.member(&snap.id).map(|m| m.role).unwrap_or(Role::User)).to_string())).map_err(|_| deny())?;
        let lock_minutes = self.with(|s| Ok(s.data().settings.member_lock_minutes)).unwrap_or(0);
        let (record, record_required) = self.with(|s| Ok((s.data().settings.record_sessions, s.data().settings.record_required))).unwrap_or((false, false));
        let token = self.open_session(&snap.id, stage, redo, t);
        let device_seq = device.as_ref().map(|d| d.seq);
        if let Some(d) = device {
            if let Some(x) = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&token) {
                x.device = Some(d);
            }
            if stage == Stage::Ready {
                self.finish_device(&token)?;
            }
        }
        Ok(LoginOk { token, stage, username: username.to_string(), role, org, lock_minutes, record, record_required, device_seq })
    }

    /// The TOTP code (or a recovery code) of an enrolled member. The accepted time step (or the used-up recovery
    /// code) is saved before this returns. `Ok(true)`: a recovery code was used, so a new second factor is due.
    fn second_factor(&self, id: &str, code: &str) -> Result<bool> {
        let t = now();
        let code = code.trim();
        self.with(|s| {
            let m = s.data().org.member(id).ok_or_else(deny)?.clone();
            let secret = m.totp_secret.clone().ok_or_else(deny)?; // no secret on an enrolled member: fail, never skip
            let is_totp = code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit());
            if is_totp {
                let step = totp::verify(&secret, code, t, m.totp_last_step).map_err(|_| deny())?;
                s.data_mut().org.member_mut(id).ok_or_else(deny)?.totp_last_step = Some(step);
                if s.save().is_err() {
                    if let Some(mm) = s.data_mut().org.member_mut(id) {
                        mm.totp_last_step = m.totp_last_step;
                    }
                    return Err(deny());
                }
                return Ok(false);
            }
            let mut hashes = m.recovery_hashes.clone();
            if !recovery::consume(&mut hashes, code) {
                return Err(deny());
            }
            s.data_mut().org.member_mut(id).ok_or_else(deny)?.recovery_hashes = hashes;
            if s.save().is_err() {
                if let Some(mm) = s.data_mut().org.member_mut(id) {
                    mm.recovery_hashes = m.recovery_hashes.clone();
                }
                return Err(deny());
            }
            Ok(true)
        })
    }

    /// Change the password (needs the old one). Moves the session on to the next thing still to do.
    pub fn link_change_password(&self, tok: &str, old: &str, new: &str) -> Result<Stage> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::ChangePassword, Stage::Ready], t)?;
        let redo = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).get(tok).is_some_and(|x| x.redo_totp);
        if old.len() > MAX_PASSWORD || new.len() > MAX_PASSWORD {
            return Err(inv("비밀번호가 너무 깁니다"));
        }
        let otp_on = self.otp_needed(&id);
        let (username, hash) = self.with(|s| {
            let m = Self::live_member(s, &id)?;
            Ok((m.username, m.password_hash))
        })?;
        check_policy(new, &username).map_err(org_err)?;
        if !self.counted_password_check(&username, &hash, old, true) {
            return Err(inv("현재 비밀번호가 맞지 않습니다"));
        }
        let new_hash = hash_password(new).map_err(org_err)?;
        let stage = self.with(|s| {
            Self::live_member(s, &id)?;
            let m = s.data_mut().org.member_mut(&id).ok_or_else(ended)?;
            let before = (m.password_hash.clone(), m.must_change_password);
            m.password_hash = new_hash;
            m.must_change_password = false;
            if !otp_on {
                m.last_login = Some(t);
            }
            let enrolled = m.totp_enrolled && !redo;
            let otp = otp_on;
            if s.save().is_err() {
                if let Some(m) = s.data_mut().org.member_mut(&id) {
                    m.password_hash = before.0;
                    m.must_change_password = before.1;
                }
                return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
            }
            Ok(if !otp || enrolled { Stage::Ready } else { Stage::TotpSetup })
        })?;
        self.link().lockouts.lock().unwrap_or_else(|e| e.into_inner()).success(&username);
        self.set_stage(tok, stage);
        if stage == Stage::Ready {
            self.finish_device(tok)?;
        }
        Ok(stage)
    }

    /// Make the member's own TOTP secret and recovery codes. Shown once, here. Nothing is stored yet: the secret
    /// is kept in the session until the member proves their authenticator app has it ([`Self::link_totp_confirm`]).
    pub fn link_totp_begin(&self, tok: &str) -> Result<TotpSetupInfo> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::TotpSetup], t)?;
        let secret = totp::generate_secret();
        let (codes, hashes) = recovery::generate(RECOVERY_CODES);
        let username = self.with(|s| Ok(Self::live_member(s, &id)?.username))?;
        if let Some(s) = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).get_mut(tok) {
            s.pending = Some((secret.to_vec(), hashes));
        }
        Ok(TotpSetupInfo { secret: totp::base32(&secret[..]), uri: totp::otpauth_uri("EasySecureSSH", &username, &secret[..]), recovery_codes: codes })
    }

    /// The first code from the member's authenticator app: the new second factor (and its recovery codes) replace
    /// the old one and are saved.
    pub fn link_totp_confirm(&self, tok: &str, code: &str) -> Result<Stage> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::TotpSetup], t)?;
        let pending = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).get(tok).and_then(|s| s.pending.clone());
        let verdict = (|| {
            let (secret, hashes) = pending.ok_or_else(|| inv("먼저 2단계 인증 비밀키를 만드세요"))?;
            let step = totp::verify(&secret, code, t, None).map_err(|_| inv("코드가 맞지 않습니다. 인증 앱에 지금 보이는 6자리를 입력하세요"))?;
            self.with(|s| {
                Self::live_member(s, &id)?;
                let m = s.data_mut().org.member_mut(&id).ok_or_else(ended)?;
                let before = (m.totp_secret.clone(), m.recovery_hashes.clone(), m.totp_enrolled, m.totp_last_step, m.last_login);
                m.totp_secret = Some(secret);
                m.recovery_hashes = hashes;
                m.totp_enrolled = true;
                m.totp_last_step = Some(step);
                m.last_login = Some(t);
                if s.save().is_err() {
                    if let Some(m) = s.data_mut().org.member_mut(&id) {
                        (m.totp_secret, m.recovery_hashes, m.totp_enrolled, m.totp_last_step, m.last_login) = before;
                    }
                    return Err(inv("저장하지 못했습니다. 다시 시도하세요"));
                }
                Ok(())
            })
        })();
        match verdict {
            Ok(()) => {
                self.set_stage(tok, Stage::Ready);
                if let Some(s) = self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).get_mut(tok) {
                    s.redo_totp = false;
                    s.pending = None;
                }
                self.finish_device(tok)?;
                Ok(Stage::Ready)
            }
            Err(e) => {
                // a limited number of wrong codes while setting up
                let mut sessions = self.link().sessions.lock().unwrap_or_else(|x| x.into_inner());
                if let Some(s) = sessions.get_mut(tok) {
                    s.setup_fails += 1;
                    if s.setup_fails >= SETUP_MAX_FAILS {
                        sessions.remove(tok);
                    }
                }
                Err(e)
            }
        }
    }

    /// The servers this member may reach right now.
    pub fn link_servers(&self, tok: &str) -> Result<Vec<MemberServer>> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::Ready], t)?;
        self.with(|s| {
            let m = Self::live_member(s, &id)?;
            let org = &s.data().org;
            let mut out: Vec<MemberServer> = org
                .effective_grants(&id, t)
                .into_iter()
                .filter_map(|g| org.server(&g.server_id).map(|sv| MemberServer { id: sv.id.clone(), name: sv.name.clone(), host: sv.host.clone(), port: sv.port, account: m.username.clone(), expires_at: g.expires_at, host_key_fingerprint: sv.host_key_fingerprint.clone() }))
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }

    /// What a sub-admin may see of their own part of the organization: themselves, the users under them and what each of
    /// them reaches. Nothing outside that subtree is ever put in the answer, and the person is found from the login
    /// token, never from a name the member's PC sends. Any other role is turned away.
    pub fn link_team(&self, tok: &str) -> Result<Value> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::Ready], t)?;
        self.with(|s| {
            let me = Self::live_member(s, &id)?;
            if me.role != Role::SubAdmin {
                return Err(inv("이 화면은 부관리자만 쓸 수 있습니다"));
            }
            let p = s.data();
            let org = &p.org;
            let person = |m: &Member| {
                let servers: Vec<Value> = org
                    .effective_grants(&m.id, t)
                    .into_iter()
                    .filter_map(|g| org.server(&g.server_id).map(|sv| json!({ "id": sv.id, "name": sv.name, "expires_at": g.expires_at, "sudo": g.sudo, "inherited": g.inherited })))
                    .collect();
                json!({
                    "id": m.id, "username": m.username, "role": m.role,
                    "display_name": p.display_names.get(&m.id).filter(|d| !d.is_empty()).cloned().unwrap_or_else(|| m.username.clone()),
                    "tags": p.tags.get(&m.id).cloned().unwrap_or_default(),
                    "disabled": m.disabled, "totp_enrolled": m.totp_enrolled, "must_change_password": m.must_change_password,
                    "last_login": m.last_login, "allowed_ip": p.allowed_ips.get(&m.id), "servers": servers,
                    "devices": p.devices.get(&m.id).map(|d| d.iter().map(|x| json!({ "id": x.id, "label": x.label, "added": x.added, "last_used": x.last_used })).collect::<Vec<_>>()).unwrap_or_default(),
                })
            };
            let mut people = vec![person(&me)];
            people.extend(org.children_of(&id).into_iter().filter(|m| m.role == Role::User).map(person));
            Ok(json!({ "me": id, "org": org.name, "ip_optional": p.settings.ip_optional, "members": people }))
        })
        .map(|mut v| {
            // servers still being brought in line after a change (the host does it by itself)
            v["pending"] = Value::Array(self.pending_names().into_iter().map(|(name, error)| json!({ "name": name, "error": error })).collect());
            v
        })
    }

    /// A change a sub-admin makes to their own part of the organization from their PC. The person is found from the login
    /// token, every change goes through the same `authz` rules the host's own screen uses (acting as that sub-admin: only
    /// their own users, only servers they hold themselves, never sudo, never anything of the root), and the result is
    /// written to the audit log in the sub-admin's name. The servers touched are remembered so the host brings them in
    /// line by itself (see [`OrgService::due_pending`]).
    pub fn link_team_act(&self, tok: &str, req: &Value) -> Result<Value> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::Ready], t)?;
        let me = self.with(|s| {
            let m = Self::live_member(s, &id)?;
            if m.role != Role::SubAdmin {
                return Err(inv("이 화면은 부관리자만 쓸 수 있습니다"));
            }
            Ok(m.username)
        })?;
        let act = text(req, "act");
        let done = self.team_do(&id, &act, req);
        let (what, detail) = match &done {
            Ok((_, _, d)) => (format!("team_{act}"), d.clone()),
            Err(e) => (format!("team_{act}_refused"), format!("{} ({})", text(req, "user_id"), e.to_string().trim_start_matches("invalid input: "))),
        };
        let logged = self.with(|s| self.audit_in_by(s, &me, &what, &detail));
        let (value, affected, _) = done?;
        logged.map_err(|e| inv(format!("처리했지만 감사 기록을 쓰지 못했습니다: {e}")))?;
        self.mark_pending(affected.into_iter().map(|a| a.id));
        Ok(value)
    }

    fn team_do(&self, actor: &str, act: &str, req: &Value) -> Result<(Value, Vec<AffectedServer>, String)> {
        let uid = text(req, "user_id");
        let name_of = |id: &str| self.with(|s| Ok(s.data().org.member(id).map(|m| m.username.clone()).unwrap_or_default()));
        let tags: Vec<String> = req.get("tags").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
        match act {
            "add_user" => {
                let username = text(req, "username").trim().to_string();
                let display = text(req, "display_name");
                self.check_profile(&display, &tags)?;
                let net = self.net_choice(&text(req, "allowed_ip"))?;
                let made = self.add_member_core(Some(actor), Role::User, &username, Some(actor), net)?;
                let new_id = self.view()?.members.iter().find(|m| m.username == username).map(|m| m.id.clone()).ok_or_else(|| inv("구성원을 찾을 수 없습니다"))?;
                if !display.trim().is_empty() || !tags.is_empty() {
                    self.set_member_profile_as(Some(actor), &new_id, &display, &tags)?;
                }
                let affected = self.servers_of(&new_id)?;
                Ok((json!({ "ok": true, "username": made.username, "initial_password": made.initial_password }), affected, format!("{username} 추가")))
            }
            "set_disabled" => {
                let disabled = req.get("disabled").and_then(Value::as_bool).unwrap_or(false);
                let affected = self.set_disabled_as(Some(actor), &uid, disabled)?;
                Ok((json!({ "ok": true }), affected, format!("{} {}", name_of(&uid)?, if disabled { "비활성" } else { "활성" })))
            }
            "reset" => {
                let m = self.reset_member_as(Some(actor), &uid)?;
                Ok((json!({ "ok": true, "username": m.username, "initial_password": m.initial_password }), Vec::new(), format!("{} 비밀번호·2단계 초기화", m.username)))
            }
            "set_net" => {
                let ip = text(req, "allowed_ip");
                self.set_member_net_as(Some(actor), &uid, &ip)?;
                Ok((json!({ "ok": true }), Vec::new(), format!("{} 허용 IP {}", name_of(&uid)?, ip.trim())))
            }
            "remove_device" => {
                self.remove_device_as(Some(actor), &uid, &text(req, "device_id"))?;
                Ok((json!({ "ok": true }), Vec::new(), format!("{} 기기 삭제", name_of(&uid)?)))
            }
            "set_profile" => {
                let display = text(req, "display_name");
                self.set_member_profile_as(Some(actor), &uid, &display, &tags)?;
                Ok((json!({ "ok": true }), Vec::new(), format!("{} 표시 이름·태그", name_of(&uid)?)))
            }
            "grant" | "revoke" => {
                let sid = text(req, "server_id");
                let sname = self.with(|s| Ok(s.data().org.server(&sid).map(|x| x.name.clone()).unwrap_or_default()))?;
                let affected = vec![AffectedServer { id: sid.clone(), name: sname.clone() }];
                if act == "grant" {
                    let days = req.get("days").and_then(Value::as_u64).filter(|d| (1..=3650).contains(d));
                    self.grant_as(Some(actor), &uid, &sid, days.map(|d| now() + d * 86_400), false)?;
                } else {
                    self.revoke_as(Some(actor), &uid, &sid)?;
                }
                Ok((json!({ "ok": true }), affected, format!("{} → {} {}", name_of(&uid)?, sname, if act == "grant" { "접속 허용" } else { "접속 회수" })))
            }
            _ => Err(inv("알 수 없는 요청입니다")),
        }
    }

    /// A certificate for the member's temporary public key, for one server they may reach now.
    pub fn link_issue(&self, tok: &str, server_id: &str, public_key: &str) -> Result<IssuedLogin> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::Ready], t)?;
        self.with(|s| {
            let m = Self::live_member(s, &id)?;
            let grant = s.data().org.effective_grant(&id, server_id, t).ok_or_else(|| inv("이 서버에 대한 권한이 없거나 만료됐습니다"))?;
            let server = s.data().org.server(server_id).cloned().ok_or_else(|| inv("서버를 찾을 수 없습니다"))?;
            // never past the member's own permission, and never with a host clock that went backwards
            let mut life = s.data().settings.cert_lifetime_secs();
            if let Some(until) = grant.expires_at {
                life = life.min(until.saturating_sub(t));
            }
            if life < MIN_LIFETIME_SECS {
                return Err(inv("권한이 곧 끝나서 인증서를 만들 수 없습니다"));
            }
            if s.data().org.issued.iter().map(|c| c.issued_at).max().is_some_and(|last| last > t + 120) {
                return Err(inv("호스트 PC 의 시계가 되돌려진 것 같아 인증서를 만들지 않았습니다"));
            }
            let ca = Self::ca(s)?;
            let serial = s.data_mut().org.next_serial_at(t);
            let mut req = CertRequest::new(&m.username, public_key, serial, t).with_lifetime(life);
            if s.data().settings.cert_bind_ip {
                // the servers only accept the certificate from the member's own address or range
                let net = s.data().allowed_ips.get(&id).and_then(|t| super::net::AllowedNet::parse(t).ok()).ok_or_else(|| inv("인증서를 IP 에 묶는 설정이 켜져 있어서, 이 구성원에게 허용 IP 가 필요합니다"))?;
                req = req.with_source_address(net.text());
            }
            let issued = issue_user_certificate(&ca, &req).map_err(|e| inv(format!("인증서를 만들지 못했습니다: {e}")))?;
            s.data_mut()
                .org
                .record_issued(IssuedCert { serial, user_id: id.clone(), key_id: issued.record.key_id.clone(), issued_at: t, valid_after: issued.record.valid_after, valid_before: issued.record.valid_before, server_ids: vec![server_id.to_string()] })
                .map_err(org_err)?;
            // written down before it leaves: a certificate nobody recorded is never handed out
            s.save().map_err(|_| inv("발급 기록을 저장하지 못해 인증서를 내주지 않았습니다"))?;
            Ok(IssuedLogin { certificate: issued.certificate_openssh, account: m.username, host: server.host, port: server.port, server_name: server.name, valid_before: issued.record.valid_before, host_key_fingerprint: server.host_key_fingerprint })
        })
    }

    /// What a PC may ask before signing in: the organization's name and whether a code is needed.
    pub fn link_info(&self) -> Result<(String, bool)> {
        self.with(|s| Ok((s.data().org.name.clone(), s.data().settings.otp_required)))
    }

    // ---- recording of members' terminals -------------------------------------------------------

    fn rec_root(&self) -> std::path::PathBuf {
        self.path.parent().map(std::path::Path::to_path_buf).unwrap_or_default().join("org-session-logs")
    }

    fn rec_key(s: &OrgStore<Payload>) -> ess_core::crypto::SecretKey {
        ess_core::sesslog::derive_key_from(s.secrets().ca_private_openssh().as_bytes())
    }

    /// Close the recordings nobody writes to any more (the member's PC went away).
    fn rec_sweep(recs: &mut HashMap<String, Rec>, t: u64) {
        let stale: Vec<String> = recs.iter().filter(|(_, r)| t.saturating_sub(r.last) >= REC_IDLE_SECS).map(|(k, _)| k.clone()).collect();
        for k in stale {
            if let Some(r) = recs.remove(&k) {
                let _ = r.writer.finish_or_discard_at(r.last);
            }
        }
    }

    /// Delete recordings past their retention (and, as a disk guard, the oldest ones when the folder grows too big).
    fn rec_prune(&self, days: u32, t: u64) {
        {
            let mut last = self.link().last_prune.lock().unwrap_or_else(|e| e.into_inner());
            if t.saturating_sub(*last) < PRUNE_EVERY_SECS {
                return;
            }
            *last = t;
        }
        let gone = ess_core::sesslog::prune(&self.rec_root(), days, u64::MAX, t); // age only; a full folder refuses new recordings instead
        if gone > 0 {
            // the retention rule did this, not a person: written down all the same (the deletion is already done)
            let _ = self.audit("rec_prune", &format!("보관 기간({days}일)이 지나 기록 {gone}개를 자동으로 지웠습니다"));
        }
    }

    /// A signed-in member opens a terminal on a server they may reach: start its recording.
    pub fn link_rec_start(&self, tok: &str, server_id: &str, ip: IpAddr) -> Result<String> {
        let t = now();
        let (id, _) = self.session(tok, &[Stage::Ready], t)?;
        let (key, username, server_name, days, cert_serial) = self.with(|s| {
            if !s.data().settings.record_sessions {
                return Err(inv("이 조직은 터미널을 기록하지 않습니다"));
            }
            let m = Self::live_member(s, &id)?;
            s.data().org.effective_grant(&id, server_id, t).ok_or_else(|| inv("이 서버에 대한 권한이 없거나 만료됐습니다"))?;
            let server = s.data().org.server(server_id).ok_or_else(|| inv("서버를 찾을 수 없습니다"))?;
            // the certificate this session was opened with: the member's newest one for this server that is valid now
            let cert_serial = s.data().org.issued.iter().filter(|c| c.user_id == id && c.server_ids.iter().any(|x| x == server_id) && c.issued_at <= t && c.valid_before >= t).max_by_key(|c| c.issued_at).map(|c| c.serial);
            Ok((Self::rec_key(s), m.username.clone(), server.name.clone(), s.data().settings.record_days.unwrap_or(RECORD_DAYS_DEFAULT), cert_serial))
        })?;
        // the limits are checked before a file is made, and once more when it is entered (two starts at once)
        let room = |recs: &mut HashMap<String, Rec>| -> Result<()> {
            Self::rec_sweep(recs, t);
            if recs.len() >= MAX_RECS || recs.values().filter(|r| r.member_id == id).count() >= MAX_RECS_PER_MEMBER {
                return Err(inv("동시에 기록할 수 있는 터미널 수를 넘었습니다"));
            }
            Ok(())
        };
        room(&mut self.link().recs.lock().unwrap_or_else(|e| e.into_inner()))?;
        self.rec_prune(days, t);
        // Nothing inside the retention period is ever deleted because of volume (a member must not be able to push
        // their own trail out by making noise): when the space is used up, no new recording is made, and the
        // administrator is told to delete old ones or shorten the retention.
        let (all, mine) = ess_core::sesslog::usage(&self.rec_root(), &username);
        if mine >= ess_core::sesslog::MAX_MEMBER_BYTES || all >= ess_core::sesslog::MAX_TOTAL_BYTES {
            return Err(inv("이 조직의 터미널 기록 저장 공간이 가득 차 새 기록을 시작할 수 없습니다. 관리자가 오래된 기록을 지우거나 보관 기간을 줄여야 합니다"));
        }
        let origin = ess_core::sesslog::Origin { source: ip.to_string(), cert_serial };
        let writer = ess_core::sesslog::LogWriter::create_with(&self.rec_root(), key, server_id, &server_name, &username, &origin, t).map_err(|e| inv(format!("기록을 시작하지 못했습니다: {e}")))?;
        let rec_id = token();
        let mut recs = self.link().recs.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = room(&mut recs) {
            let _ = writer.finish_or_discard();
            return Err(e);
        }
        recs.insert(rec_id.clone(), Rec { member_id: id, writer, next_seq: 0, last: t });
        Ok(rec_id)
    }

    /// The next piece of a recording. A piece that was already written (a retry) is accepted and ignored; one that
    /// skips ahead is refused, so nothing is ever recorded out of order.
    pub fn link_rec_data(&self, tok: &str, rec_id: &str, seq: u64, data_b64: &str) -> Result<()> {
        use base64::Engine;
        let t = now();
        let (id, _) = self.session(tok, &[Stage::Ready], t)?;
        if data_b64.len() > MAX_REC_CHUNK * 4 / 3 + 8 {
            return Err(inv("한 번에 보낼 수 있는 크기를 넘었습니다"));
        }
        let data = base64::engine::general_purpose::STANDARD.decode(data_b64).map_err(|_| inv("기록 데이터가 올바르지 않습니다"))?;
        let mut recs = self.link().recs.lock().unwrap_or_else(|e| e.into_inner());
        let r = recs.get_mut(rec_id).filter(|r| r.member_id == id).ok_or_else(|| inv("이 기록은 이미 끝났습니다"))?;
        if data.is_empty() {
            // a keepalive from a terminal that is open but quiet: the recording and the sign-in stay alive
            r.last = t;
            return Ok(());
        }
        if seq < r.next_seq {
            return Ok(());
        }
        if seq > r.next_seq {
            return Err(inv("기록 순서가 맞지 않습니다"));
        }
        // A piece that would not fit under the size limit is not cut: this recording ends here and the piece is
        // refused as "already ended", so the member PC sends the whole piece again into a new recording.
        // (the writer replaces each full-screen switch of 6 bytes by a note of up to 71, so what it stores can be
        // about 12 times the piece; a piece that could be cut is sent to a new recording instead)
        if data.len().saturating_mul(12).saturating_add(512) > r.writer.room() {
            if let Some(mut done) = recs.remove(rec_id) {
                let _ = done.writer.cap_now();
                let _ = done.writer.finish_or_discard();
            }
            return Err(inv("이 기록은 이미 끝났습니다"));
        }
        // Once the piece has been handed to the writer it counts as received even if the disk then refuses it: the
        // writer keeps it for its next flush, and a retry of the same piece must not add it a second time.
        let wrote = r.writer.write(&data).and_then(|_| r.writer.flush());
        r.next_seq += 1;
        r.last = t;
        if r.writer.is_capped() {
            // the size limit of one recording: close it, so the next piece finds it ended and goes on in a new one
            if let Some(done) = recs.remove(rec_id) {
                let _ = done.writer.finish_or_discard();
            }
        }
        wrote.map_err(|e| inv(format!("기록을 저장하지 못했습니다: {e}")))
    }

    pub fn link_rec_end(&self, tok: &str, rec_id: &str) -> Result<()> {
        let (id, _) = self.session(tok, &[Stage::Ready], now())?;
        let mut recs = self.link().recs.lock().unwrap_or_else(|e| e.into_inner());
        if recs.get(rec_id).is_some_and(|r| r.member_id == id) {
            if let Some(r) = recs.remove(rec_id) {
                let _ = r.writer.finish_or_discard();
            }
        }
        Ok(())
    }

    /// The recordings, newest first (the administrator's screen).
    pub fn rec_list(&self) -> Result<Vec<ess_core::sesslog::LogInfo>> {
        let (key, days) = self.with(|s| Ok((Self::rec_key(s), s.data().settings.record_days.unwrap_or(RECORD_DAYS_DEFAULT))))?;
        self.rec_prune(days, now()); // the retention holds even when nobody has opened a terminal for a while
        Ok(ess_core::sesslog::list(&self.rec_root(), &key, None))
    }

    /// One recording as text for the screen: (info, text, cut short).
    pub fn rec_text(&self, id: &str, max: usize) -> Result<(ess_core::sesslog::LogMeta, String, bool)> {
        let key = self.with(|s| Ok(Self::rec_key(s)))?;
        ess_core::sesslog::read_text(&self.rec_root(), &key, id, max)
    }

    /// Recordings that contain a text (see [`ess_core::sesslog::search`]).
    pub fn rec_search(&self, query: &str) -> Result<Vec<ess_core::sesslog::SearchHit>> {
        let key = self.with(|s| Ok(Self::rec_key(s)))?;
        Ok(ess_core::sesslog::search(&self.rec_root(), &key, query, 200))
    }

    /// One recording in full, for saving as a file: (member, server name, started, text).
    pub fn rec_full_text(&self, id: &str) -> Result<(String, String, u64, String)> {
        let key = self.with(|s| Ok(Self::rec_key(s)))?;
        let (meta, text, _) = ess_core::sesslog::read_text(&self.rec_root(), &key, id, ess_core::sesslog::MAX_LOG_BYTES as usize + 4096)?;
        Ok((meta.member, meta.server_name, meta.started, text))
    }

    /// When the recording was closed properly (None: still being written, or cut off).
    pub fn rec_ended(&self, id: &str) -> Option<u64> {
        let key = self.with(|s| Ok(Self::rec_key(s))).ok()?;
        ess_core::sesslog::read_ended(&self.rec_root(), &key, id)
    }

    pub fn rec_delete(&self, id: &str) -> Result<()> {
        self.with(|_| Ok(()))?;
        // a recording that is still being written is not deleted (on Windows the writer would go on into a file nobody sees)
        if self.link().recs.lock().unwrap_or_else(|e| e.into_inner()).values().any(|r| r.writer.id() == id) {
            return Err(inv("지금 기록 중인 터미널의 기록은 지울 수 없습니다. 터미널이 끝난 뒤 지우세요"));
        }
        // what it was is written down first; if that cannot be done, nothing is deleted
        let key = self.with(|s| Ok(Self::rec_key(s)))?;
        let what = match ess_core::sesslog::info(&self.rec_root(), &key, id) {
            Ok(i) => format!("{} · {} · {} ({}) · {}KB", i.member, i.server_name, i.started, id, i.bytes / 1024),
            Err(_) => format!("읽을 수 없는 기록 ({id})"),
        };
        self.audit("rec_delete", &what)?;
        let r = ess_core::sesslog::delete(&self.rec_root(), id);
        if let Err(e) = &r {
            let _ = self.audit("rec_delete_failed", &format!("{id}: {e}"));
        }
        r
    }

    /// The recording policy as it is now (members who are already signed in learn about a change from their next
    /// `servers` or `issue` answer).
    pub fn link_record_flags(&self) -> (bool, bool) {
        self.with(|s| Ok((s.data().settings.record_sessions, s.data().settings.record_required))).unwrap_or((false, false))
    }

    pub fn link_logout(&self, tok: &str) {
        self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(tok);
    }

    /// Called when a member is disabled or removed: whatever they have open ends now.
    pub(crate) fn link_forget_member(&self, member_id: &str) {
        self.drop_sessions_of(member_id);
        let mut recs = self.link().recs.lock().unwrap_or_else(|e| e.into_inner());
        let mine: Vec<String> = recs.iter().filter(|(_, r)| r.member_id == member_id).map(|(k, _)| k.clone()).collect();
        for k in mine {
            if let Some(r) = recs.remove(&k) {
                let _ = r.writer.finish_or_discard();
            }
        }
    }

    // ---- the listener -------------------------------------------------------------------------------

    /// This host's TLS identity (made on first use and kept in the organization file) and its fingerprint.
    pub fn link_identity(&self) -> Result<(ess_link::Identity, String)> {
        self.with(|s| {
            use base64::Engine;
            let b64 = base64::engine::general_purpose::STANDARD;
            if let Some(l) = &s.data().link {
                if let (Ok(c), Ok(k)) = (b64.decode(&l.cert_b64), b64.decode(&l.key_b64)) {
                    let id = ess_link::Identity { cert_der: c, key_der: k };
                    let fp = id.fingerprint();
                    return Ok((id, fp));
                }
            }
            let id = ess_link::Identity::generate().map_err(org_err)?;
            let port = s.data().link.as_ref().map(|l| l.port).unwrap_or(DEFAULT_LINK_PORT);
            let enabled = s.data().link.as_ref().is_some_and(|l| l.enabled);
            s.data_mut().link = Some(LinkConfig { cert_b64: b64.encode(&id.cert_der), key_b64: b64.encode(&id.key_der), port, enabled });
            s.save().map_err(org_err)?;
            let fp = id.fingerprint();
            Ok((id, fp))
        })
    }

    pub fn link_config(&self) -> Result<(u16, bool)> {
        self.with(|s| Ok(s.data().link.as_ref().map(|l| (l.port, l.enabled)).unwrap_or((DEFAULT_LINK_PORT, false))))
    }

    pub fn link_remember(&self, port: u16, enabled: bool) -> Result<()> {
        self.link_identity()?;
        self.with(|s| {
            if let Some(l) = s.data_mut().link.as_mut() {
                l.port = port;
                l.enabled = enabled;
            }
            s.save().map_err(org_err)
        })
    }

    pub fn link_listening(&self) -> Option<std::net::SocketAddr> {
        self.link().server.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|h| h.addr)
    }

    pub(crate) fn link_set_server(&self, h: Option<ess_link::ServerHandle>) {
        let old = std::mem::replace(&mut *self.link().server.lock().unwrap_or_else(|e| e.into_inner()), h);
        if let Some(o) = old {
            o.stop();
        }
    }

    /// Everything a signed-in member may be shown ends when the organization file is locked.
    pub(crate) fn link_reset(&self) {
        self.link_set_server(None);
        self.link().sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        // recordings in progress are closed: their writers hold the key and an open file
        let drained: Vec<Rec> = self.link().recs.lock().unwrap_or_else(|e| e.into_inner()).drain().map(|(_, r)| r).collect();
        for r in drained {
            let _ = r.writer.finish_or_discard();
        }
    }
}

/// The default port the host listens on.
pub const DEFAULT_LINK_PORT: u16 = 8443;

/// Where the host's TLS identity and listener settings are kept (inside the organization file).
#[derive(Serialize, Deserialize, Clone)]
pub struct LinkConfig {
    pub cert_b64: String,
    pub key_b64: String,
    pub port: u16,
    pub enabled: bool,
}

fn text(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn fail(e: Error) -> Value {
    json!({ "ok": false, "error": e.to_string().trim_start_matches("invalid input: ").to_string() })
}

/// One request from a member's PC.
pub async fn handle(svc: Arc<OrgService>, ip: IpAddr, req: Value) -> Value {
    let r = tokio::task::spawn_blocking(move || handle_blocking(&svc, ip, &req)).await;
    match r {
        Ok(v) => v,
        Err(_) => json!({ "ok": false, "error": "호스트에서 처리하지 못했습니다" }),
    }
}

/// The device proof a sign-in request carries, if it does.
fn device_proof(req: &Value) -> Option<DeviceProof> {
    let public = text(req, "device_public");
    if public.is_empty() {
        return None;
    }
    Some(DeviceProof { nonce: text(req, "nonce"), public, signature: text(req, "device_signature"), label: text(req, "device_label"), seq: req.get("device_seq").and_then(Value::as_u64).unwrap_or(0) })
}

fn handle_blocking(svc: &OrgService, ip: IpAddr, req: &Value) -> Value {
    let tok = text(req, "token");
    let op = text(req, "op");
    // a sign-in that moved to an address the member is not allowed from is over
    if !matches!(op.as_str(), "login" | "info" | "logout") {
        if let Err(e) = svc.check_session_ip(&tok, ip) {
            return fail(e);
        }
    }
    let out: Result<Value> = match op.as_str() {
        "challenge" => svc.link_challenge().map(|c| json!({ "ok": true, "challenge": c })),
        "login" => svc.link_login_from(ip, &text(req, "username"), &text(req, "password"), &text(req, "code"), device_proof(req)).map(|l| json!({ "ok": true, "token": l.token, "stage": l.stage, "username": l.username, "role": l.role, "org": l.org, "lock_minutes": l.lock_minutes, "record": l.record, "record_required": l.record_required, "device_seq": l.device_seq })),
        "change_password" => svc.link_change_password(&tok, &text(req, "old"), &text(req, "new")).map(|st| json!({ "ok": true, "stage": st })),
        "totp_begin" => svc.link_totp_begin(&tok).map(|i| json!({ "ok": true, "secret": i.secret, "uri": i.uri, "recovery_codes": i.recovery_codes })),
        "totp_confirm" => svc.link_totp_confirm(&tok, &text(req, "code")).map(|st| json!({ "ok": true, "stage": st })),
        "servers" => svc.link_servers(&tok).map(|v| json!({ "ok": true, "servers": v, "record": svc.link_record_flags().0, "record_required": svc.link_record_flags().1 })),
        "team_act" => svc.link_team_act(&tok, req).map(|v| json!({ "ok": true, "result": v })),
        "team" => svc.link_team(&tok).map(|v| json!({ "ok": true, "team": v })),
        "issue" => svc.link_issue(&tok, &text(req, "server_id"), &text(req, "public_key")).map(|i| json!({ "ok": true, "certificate": i.certificate, "account": i.account, "host": i.host, "port": i.port, "server_name": i.server_name, "valid_before": i.valid_before, "host_key_fingerprint": i.host_key_fingerprint, "record": svc.link_record_flags().0, "record_required": svc.link_record_flags().1 })),
        "rec_start" => svc.link_rec_start(&tok, &text(req, "server_id"), ip).map(|id| json!({ "ok": true, "rec_id": id })),
        "rec_data" => svc.link_rec_data(&tok, &text(req, "rec_id"), req.get("seq").and_then(Value::as_u64).unwrap_or(u64::MAX), &text(req, "data")).map(|_| json!({ "ok": true })),
        "rec_end" => svc.link_rec_end(&tok, &text(req, "rec_id")).map(|_| json!({ "ok": true })),
        "info" => svc.link_info().map(|(org, otp)| json!({ "ok": true, "org": org, "otp": otp })),
        "logout" => {
            svc.link_logout(&tok);
            Ok(json!({ "ok": true }))
        }
        _ => Err(inv("알 수 없는 요청입니다")),
    };
    match out {
        Ok(v) => v,
        Err(e) if op == "login" && e.to_string().contains(NEED_CODE) => json!({ "ok": false, "error": NEED_CODE, "need_code": true }),
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery staple";
    const DPW: &str = "Welcome-Acme-2026";
    const NEW_PW: &str = "a brand new passphrase 77";
    const IP: &str = "10.1.2.3";

    fn ip() -> IpAddr {
        IP.parse().unwrap()
    }

    /// An organization with one server, and a user `park` (initial password returned) who may reach it.
    fn setup(expires: Option<u64>) -> (tempfile::TempDir, OrgService, String, String, String) {
        let d = tempfile::tempdir().unwrap();
        let s = OrgService::new(d.path().join("organization.ess-org"));
        s.create("Acme", "hhok", PW).unwrap();
        s.set_settings(Some(DPW), Some(true)).unwrap();
        let nm = s.add_desk_user("park", IP).unwrap();
        let park = s.view().unwrap().members.iter().find(|m| m.username == "park").unwrap().id.clone();
        let web = s.add_server("web", "10.0.0.1", 22, "vault-web").unwrap();
        s.grant(&park, &web, expires, false).unwrap();
        (d, s, nm.initial_password, park, web)
    }

    /// Walk a new member through the first login; returns (session token, TOTP secret, recovery codes).
    fn onboard(s: &OrgService, initial: &str) -> (String, Vec<u8>, Vec<String>) {
        let l = s.link_login(ip(), "park", initial, "").unwrap();
        assert_eq!(l.stage, Stage::ChangePassword);
        assert_eq!(s.link_change_password(&l.token, initial, NEW_PW).unwrap(), Stage::TotpSetup);
        let info = s.link_totp_begin(&l.token).unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info.secret.as_bytes()).unwrap();
        assert!(info.uri.starts_with("otpauth://totp/") && info.recovery_codes.len() == RECOVERY_CODES);
        assert_eq!(s.link_totp_confirm(&l.token, &totp::code_at(&secret, now())).unwrap(), Stage::Ready);
        (l.token, secret, info.recovery_codes)
    }

    fn pubkey() -> String {
        ess_core::keys::EphemeralKey::generate(now()).unwrap().public_openssh().to_string()
    }

    fn new_key() -> String {
        ess_core::device::generate().unwrap().0
    }

    /// A PC (or phone) with its device key and the sign-in counter it keeps, as the real client does.
    struct Pc {
        key: String,
        seq: std::cell::Cell<u64>,
        label: &'static str,
    }

    impl Pc {
        fn new(label: &'static str) -> Pc {
            Pc { key: new_key(), seq: std::cell::Cell::new(0), label }
        }

        fn proof(&self, s: &OrgService, user: &str) -> DeviceProof {
            proof_at(s, &self.key, user, self.label, self.seq.get())
        }

        fn login(&self, s: &OrgService, from: IpAddr, user: &str, pw: &str, code: &str) -> Result<LoginOk> {
            let r = s.link_login_from(from, user, pw, code, Some(self.proof(s, user)));
            if let Ok(l) = &r {
                if let Some(n) = l.device_seq {
                    self.seq.set(n);
                }
            }
            r
        }
    }

    /// A proof from a device that believes it is at sign-in `seq`.
    fn proof_at(s: &OrgService, key: &str, user: &str, label: &str, seq: u64) -> DeviceProof {
        let nonce = s.link_challenge().unwrap();
        let (public, signature) = ess_core::device::sign(key, user, &nonce, seq).unwrap();
        DeviceProof { nonce, public, signature, label: label.to_string(), seq }
    }

    fn devices_of(s: &OrgService, name: &str) -> Vec<DeviceView> {
        s.view().unwrap().members.iter().find(|m| m.username == name).unwrap().devices.clone()
    }

    fn audit_whats(s: &OrgService) -> Vec<String> {
        s.audit_report().unwrap().recent.iter().map(|e| e.what.clone()).collect()
    }

    #[test]
    fn a_device_is_added_when_the_first_sign_in_is_complete_and_then_every_sign_in_has_to_come_from_a_listed_one() {
        let (_d, s, initial, park, _web) = setup(None);
        s.set_settings(Some(DPW), Some(false)).unwrap(); // no second factor: the sign-in is complete after the new password
        let (office, laptop, phone) = (Pc::new("사무실 PC"), Pc::new("노트북"), Pc::new("폰"));
        // first sign-in: nothing is written until the password has been changed
        let l = office.login(&s, ip(), "park", &initial, "").unwrap();
        assert_eq!(l.stage, Stage::ChangePassword);
        assert!(devices_of(&s, "park").is_empty());
        assert_eq!(s.link_change_password(&l.token, &initial, NEW_PW).unwrap(), Stage::Ready);
        let d = devices_of(&s, "park");
        assert_eq!((d.len(), d[0].label.as_str()), (1, "사무실 PC"));
        // an address-bound member who already has a device can no longer come without one
        assert!(s.link_login(ip(), "park", NEW_PW, "").is_err());
        // the same device again: fine, and it is not added twice
        assert!(office.login(&s, ip(), "park", NEW_PW, "").is_ok());
        assert_eq!(devices_of(&s, "park").len(), 1);
        // a second device is added; a third is refused until one is removed
        assert!(laptop.login(&s, ip(), "park", NEW_PW, "").is_ok());
        assert_eq!(devices_of(&s, "park").len(), 2);
        let e = phone.login(&s, ip(), "park", NEW_PW, "").err().unwrap();
        assert!(e.to_string().contains("이미 2대"), "{e}");
        let first = devices_of(&s, "park")[0].id.clone();
        s.remove_device(&park, &first).unwrap();
        assert_eq!(devices_of(&s, "park").len(), 1);
        assert!(phone.login(&s, ip(), "park", NEW_PW, "").is_ok());
        assert!(office.login(&s, ip(), "park", NEW_PW, "").is_err(), "the removed one is a stranger now");
        // proofs that do not hold up: reused challenge, another account's signature, a made-up challenge
        let p = laptop.proof(&s, "park");
        let again = DeviceProof { nonce: p.nonce.clone(), public: p.public.clone(), signature: p.signature.clone(), label: p.label.clone(), seq: p.seq };
        assert!(s.link_login_from(ip(), "park", NEW_PW, "", Some(p)).is_ok());
        laptop.seq.set(laptop.seq.get() + 1); // (that sign-in moved the counter on)
        assert!(s.link_login_from(ip(), "park", NEW_PW, "", Some(again)).is_err(), "a challenge works once");
        let mut other = laptop.proof(&s, "kim");
        assert!(s.link_login_from(ip(), "park", NEW_PW, "", Some(DeviceProof { signature: std::mem::take(&mut other.signature), ..laptop.proof(&s, "park") })).is_err());
        assert!(s.link_login_from(ip(), "park", NEW_PW, "", Some(DeviceProof { nonce: "nope".into(), ..laptop.proof(&s, "park") })).is_err(), "a challenge nobody handed out");
        // a reset starts the devices over
        s.reset_member(&park).unwrap();
        assert!(devices_of(&s, "park").is_empty());
    }

    #[test]
    fn a_copy_of_a_device_key_gives_itself_away_by_its_counter_and_the_device_is_finished() {
        let (_d, s, initial, _park, _web) = setup(None);
        s.set_settings(Some(DPW), Some(false)).unwrap();
        let pc = Pc::new("PC");
        let l = pc.login(&s, ip(), "park", &initial, "").unwrap();
        s.link_change_password(&l.token, &initial, NEW_PW).unwrap();
        assert!(pc.login(&s, ip(), "park", NEW_PW, "").is_ok());
        // someone copies the key now (and the counter), the member goes on
        let copy = Pc { key: pc.key.clone(), seq: std::cell::Cell::new(pc.seq.get()), label: "PC" };
        assert!(pc.login(&s, ip(), "park", NEW_PW, "").is_ok());
        // the copy is behind: refused, the device is taken off the list, and the audit log says why
        let e = copy.login(&s, ip(), "park", NEW_PW, "").err().unwrap();
        assert!(e.to_string().contains("폐기"), "{e}");
        assert!(devices_of(&s, "park").is_empty());
        assert!(audit_whats(&s).contains(&"device_copy_suspected".to_string()));
        // the real PC has the same key and is now "new" again: it signs in and is registered afresh
        assert!(pc.login(&s, ip(), "park", NEW_PW, "").is_ok());
        assert_eq!(devices_of(&s, "park").len(), 1);
    }

    #[test]
    fn with_a_second_factor_the_device_is_added_only_after_the_authenticator_is_set_up() {
        let (_d, s, initial, _park, _web) = setup(None);
        let pc = Pc::new("PC");
        let l = pc.login(&s, ip(), "park", &initial, "").unwrap();
        assert_eq!(s.link_change_password(&l.token, &initial, NEW_PW).unwrap(), Stage::TotpSetup);
        assert!(devices_of(&s, "park").is_empty(), "a leaked first password alone gets nothing registered");
        let info = s.link_totp_begin(&l.token).unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info.secret.as_bytes()).unwrap();
        assert_eq!(s.link_totp_confirm(&l.token, &totp::code_at(&secret, now())).unwrap(), Stage::Ready);
        assert_eq!(devices_of(&s, "park").len(), 1);
        // later: right name and password but no code -> the form is told to ask for the code; a wrong password is not told that
        let e = pc.login(&s, ip(), "park", NEW_PW, "").err().unwrap();
        assert!(e.to_string().contains(NEED_CODE), "{e}");
        let e = pc.login(&s, ip(), "park", "not the password 1", "").err().unwrap();
        assert!(!e.to_string().contains(NEED_CODE), "{e}");
        // and over the wire it comes as a flag the form can read
        let out = handle_blocking(&s, ip(), &json!({ "op": "login", "username": "park", "password": NEW_PW, "code": "" }));
        assert_eq!((out["ok"].as_bool(), out["need_code"].as_bool()), (Some(false), Some(true)));
        // the audit log has it, in the member's name
        let log = s.audit_report().unwrap();
        assert!(log.recent.iter().any(|e| e.what == "device_added" && e.who == "park"));
    }

    #[test]
    fn a_member_without_an_address_needs_the_second_factor_and_a_known_device_and_new_addresses_are_logged() {
        let (_d, s, _initial, _park, _web) = setup(None);
        s.set_settings(Some(DPW), Some(false)).unwrap(); // the organization does not ask for a code ...
        s.set_ip_optional(true).unwrap();
        let desk = s.view().unwrap().members.iter().find(|m| m.username == "deskadm").unwrap().id.clone();
        let free = s.add_member_in(Role::User, "free", Some(&desk), "").unwrap();
        let elsewhere: IpAddr = "198.51.100.9".parse().unwrap();
        let e = s.link_login(elsewhere, "free", &free.initial_password, "").err().unwrap();
        assert!(e.to_string().contains("기기 확인"), "{e}");
        let phone = Pc::new("폰");
        let l = phone.login(&s, elsewhere, "free", &free.initial_password, "").unwrap();
        // ... but this member has no address, so the second factor is set up all the same
        assert_eq!(s.link_change_password(&l.token, &free.initial_password, NEW_PW).unwrap(), Stage::TotpSetup);
        let info = s.link_totp_begin(&l.token).unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info.secret.as_bytes()).unwrap();
        assert_eq!(s.link_totp_confirm(&l.token, &totp::code_at(&secret, now())).unwrap(), Stage::Ready);
        // a sign-in without the code fails even though the organization does not ask for codes
        assert!(phone.login(&s, elsewhere, "free", NEW_PW, "").is_err());
        assert!(phone.login(&s, elsewhere, "free", NEW_PW, &totp::code_at(&secret, now() + 30)).is_ok());
        // the first sign-in from an address is in the audit log (once per address)
        let noted = s.audit_report().unwrap().recent.iter().filter(|e| e.what == "login_new_ip").count();
        assert_eq!(noted, 1);
    }

    #[test]
    fn a_member_may_have_no_allowed_address_only_when_the_organization_says_so() {
        let (_d, s, _initial, _park, _web) = setup(None);
        let elsewhere: IpAddr = "198.51.100.9".parse().unwrap();
        let desk = s.view().unwrap().members.iter().find(|m| m.username == "deskadm").unwrap().id.clone();
        // by default an address is required, as before
        assert!(s.add_member_in(Role::User, "free", Some(&desk), "").is_err());
        assert!(!s.link_admit(elsewhere), "nobody is allowed from there yet");
        // root turns it on
        s.set_ip_optional(true).unwrap();
        let free = s.add_member_in(Role::User, "free", Some(&desk), "").unwrap();
        let v = s.view().unwrap();
        assert!(v.settings.ip_optional);
        let m = v.members.iter().find(|m| m.username == "free").unwrap();
        assert_eq!(m.allowed_ip, None);
        // the listener now lets connections from anywhere reach the sign-in (the cache is refreshed within seconds)
        s.link().nets.lock().unwrap().0 = 0;
        assert!(s.link_admit(elsewhere));
        // such a member signs in from anywhere; an address-bound member still only from theirs
        assert!(s.link_login(elsewhere, "free", &free.initial_password, "").is_err(), "without an address, only a known device gets in");
        let pc = Pc::new("폰");
        assert!(pc.login(&s, elsewhere, "free", &free.initial_password, "").is_ok());
        assert!(s.link_login(elsewhere, "park", "whatever", "").is_err());
        // and a range can be set and removed again
        s.set_member_net(&m.id, "10.9.0.0/24").unwrap();
        assert!(s.link_login(elsewhere, "free", NEW_PW, "").is_err());
        s.set_member_net(&m.id, "").unwrap();
        assert_eq!(s.view().unwrap().members.iter().find(|m| m.username == "free").unwrap().allowed_ip, None);
        // turning it off is refused while someone has no address, and works once they have one
        assert!(s.set_ip_optional(false).is_err());
        s.set_member_net(&m.id, IP).unwrap();
        s.set_member_net(&desk, IP).unwrap(); // the stand-in sub-admin of these tests has none either
        s.set_ip_optional(false).unwrap();
        assert!(s.set_member_net(&m.id, "").is_err());
    }

    #[test]
    fn a_sub_admin_sees_only_their_own_team_and_nobody_else_does() {
        let (_d, s, initial, _park, web) = setup(None);
        // a second team the first sub-admin must never see
        let kim = s.add_member_in(Role::SubAdmin, "kim", None, IP).unwrap();
        let ids = |name: &str| s.view().unwrap().members.iter().find(|m| m.username == name).unwrap().id.clone();
        let (kim_id, choi) = (ids("kim"), s.add_member_in(Role::SubAdmin, "choi", None, IP).unwrap());
        let _ = choi;
        s.add_member_in(Role::User, "han", Some(&kim_id), IP).unwrap();
        s.add_member_in(Role::User, "oh", Some(&ids("choi")), IP).unwrap();
        s.grant(&kim_id, &web, None, false).unwrap();
        s.set_member_profile(&ids("han"), "한 대리", &["지원".to_string()]).unwrap();
        // sign kim in (first login, password, second factor)
        let l = s.link_login(ip(), "kim", &kim.initial_password, "").unwrap();
        s.link_change_password(&l.token, &kim.initial_password, NEW_PW).unwrap();
        let info = s.link_totp_begin(&l.token).unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info.secret.as_bytes()).unwrap();
        assert_eq!(s.link_totp_confirm(&l.token, &totp::code_at(&secret, now())).unwrap(), Stage::Ready);
        let team = s.link_team(&l.token).unwrap();
        let names: Vec<&str> = team["members"].as_array().unwrap().iter().map(|m| m["username"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["kim", "han"], "themselves and their own users only: {team}");
        let han = &team["members"][1];
        assert_eq!((han["display_name"].as_str(), han["tags"][0].as_str()), (Some("한 대리"), Some("지원")));
        assert_eq!(han["servers"][0]["name"], "web");
        assert!(!team.to_string().contains("park") && !team.to_string().contains("choi") && !team.to_string().contains("\"oh\""));
        assert!(team.to_string().find("password_hash").is_none() && team.to_string().find("totp_secret").is_none());
        // an ordinary user is turned away, and a bad token too
        let (tok, _, _) = onboard(&s, &initial);
        assert!(s.link_team(&tok).is_err());
        assert!(s.link_team("nope").is_err());
    }

    #[test]
    fn a_sub_admin_changes_their_own_users_only_and_every_change_is_logged_in_their_name() {
        let (_d, s, _initial, _park, web) = setup(None);
        let db = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();
        let kim = s.add_member_in(Role::SubAdmin, "kim", None, IP).unwrap();
        s.add_member_in(Role::SubAdmin, "choi", None, IP).unwrap();
        let id_of = |name: &str| s.view().unwrap().members.iter().find(|m| m.username == name).unwrap().id.clone();
        let (kim_id, choi_id) = (id_of("kim"), id_of("choi"));
        s.add_member_in(Role::User, "han", Some(&kim_id), IP).unwrap();
        s.add_member_in(Role::User, "oh", Some(&choi_id), IP).unwrap();
        s.grant(&kim_id, &web, None, false).unwrap(); // kim holds web, not db
        let l = s.link_login(ip(), "kim", &kim.initial_password, "").unwrap();
        s.link_change_password(&l.token, &kim.initial_password, NEW_PW).unwrap();
        let info = s.link_totp_begin(&l.token).unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info.secret.as_bytes()).unwrap();
        s.link_totp_confirm(&l.token, &totp::code_at(&secret, now())).unwrap();
        let act = |v: Value| s.link_team_act(&l.token, &v);
        let (han, oh) = (id_of("han"), id_of("oh"));

        // add a user: under kim, with a name and a label, who inherits kim's servers (so web has to be brought in line)
        let made = act(json!({ "act": "add_user", "username": "min", "display_name": "민 사원", "tags": ["영업"], "allowed_ip": IP })).unwrap();
        assert_eq!(made["username"], "min");
        assert!(!made["initial_password"].as_str().unwrap().is_empty());
        let min = s.view().unwrap().members.into_iter().find(|m| m.username == "min").unwrap();
        assert_eq!((min.parent.as_deref(), min.display_name.as_str(), min.tags.len()), (Some(kim_id.as_str()), "민 사원", 1));
        assert_eq!(s.pending_names().iter().map(|p| p.0.as_str()).collect::<Vec<_>>(), vec!["web"]);
        s.pending_done(&web);

        // disable / enable, a new address, a new name, a reset
        act(json!({ "act": "set_disabled", "user_id": han, "disabled": true })).unwrap();
        assert!(s.view().unwrap().members.iter().find(|m| m.id == han).unwrap().disabled);
        act(json!({ "act": "set_disabled", "user_id": han, "disabled": false })).unwrap();
        act(json!({ "act": "set_net", "user_id": han, "allowed_ip": "10.9.0.0/24" })).unwrap();
        act(json!({ "act": "set_profile", "user_id": han, "display_name": "한 대리", "tags": ["지원"] })).unwrap();
        let v = s.view().unwrap();
        let h = v.members.iter().find(|m| m.id == han).unwrap();
        assert_eq!((h.allowed_ip.as_deref(), h.display_name.as_str()), (Some("10.9.0.0/24"), "한 대리"));
        let r = act(json!({ "act": "reset", "user_id": han })).unwrap();
        assert!(r["initial_password"].as_str().is_some_and(|p| !p.is_empty()));

        // a user's device can be taken off the list (a lost phone); another team's cannot
        let rec = |id: &str| DeviceRec { id: id.into(), public: "x".into(), label: "폰".into(), added: 1, last_used: 1, seq: 0 };
        s.with(|st| {
            st.data_mut().devices.insert(han.clone(), vec![rec("SHA256:han")]);
            st.data_mut().devices.insert(oh.clone(), vec![rec("SHA256:oh")]);
            Ok(())
        })
        .unwrap();
        assert!(act(json!({ "act": "remove_device", "user_id": oh, "device_id": "SHA256:oh" })).is_err());
        act(json!({ "act": "remove_device", "user_id": han, "device_id": "SHA256:han" })).unwrap();
        assert!(s.view().unwrap().members.iter().find(|m| m.id == han).unwrap().devices.is_empty());
        assert_eq!(s.view().unwrap().members.iter().find(|m| m.id == oh).unwrap().devices.len(), 1);

        // grants: a server kim holds, yes; one kim does not hold, no; never sudo (the request cannot ask for it)
        act(json!({ "act": "grant", "user_id": han, "server_id": web, "days": 7 })).unwrap();
        assert!(s.has_grant(&han, &web).unwrap());
        assert!(act(json!({ "act": "grant", "user_id": han, "server_id": db })).is_err());
        act(json!({ "act": "revoke", "user_id": han, "server_id": web })).unwrap();
        assert!(!s.has_grant(&han, &web).unwrap());
        assert!(!s.view().unwrap().grants.iter().any(|g| g.user_id == han && g.sudo));

        // somebody else's user, a sub-admin, the root: all refused, and nothing changed
        assert!(act(json!({ "act": "set_disabled", "user_id": oh, "disabled": true })).is_err());
        assert!(act(json!({ "act": "reset", "user_id": oh })).is_err());
        assert!(act(json!({ "act": "set_disabled", "user_id": choi_id, "disabled": true })).is_err());
        assert!(act(json!({ "act": "set_disabled", "user_id": kim_id, "disabled": true })).is_err());
        assert!(act(json!({ "act": "set_net", "user_id": oh, "allowed_ip": IP })).is_err());
        assert!(act(json!({ "act": "bogus" })).is_err());
        assert!(!s.view().unwrap().members.iter().find(|m| m.id == oh).unwrap().disabled);

        // an ordinary user has no way in
        let (_d2, s2, initial, park, _w) = setup(None);
        let (tok, _, _) = onboard(&s2, &initial);
        assert!(s2.link_team_act(&tok, &json!({ "act": "set_disabled", "user_id": park, "disabled": true })).is_err());

        // the log carries the sub-admin's name, for what was done and for what was refused
        let r = s.audit_report().unwrap();
        assert!(r.ok, "{}", r.problem);
        let all: Vec<(String, String, String)> = r.recent.iter().map(|e| (e.who.clone(), e.what.clone(), e.detail.clone())).collect();
        assert!(all.iter().any(|(who, what, d)| who == "kim" && what == "team_add_user" && d.contains("min")), "{all:?}");
        assert!(all.iter().any(|(who, what, _)| who == "kim" && what == "team_set_disabled_refused"), "{all:?}");
        assert!(all.iter().all(|(who, what, _)| !what.starts_with("team_") || who == "kim"));
    }

    #[test]
    fn a_new_member_sets_everything_up_themselves_and_then_gets_a_certificate_for_their_server() {
        let (_d, s, initial, park, web) = setup(None);
        // before the first login the administrator has nothing but the first password: no secret exists yet
        assert!(s.with(|st| Ok(st.data().org.member(&park).unwrap().totp_secret.is_none())).unwrap());
        let (tok, _secret, _codes) = onboard(&s, &initial);
        let servers = s.link_servers(&tok).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!((servers[0].name.as_str(), servers[0].account.as_str(), servers[0].host.as_str()), ("web", "park", "10.0.0.1"));
        let got = s.link_issue(&tok, &web, &pubkey()).unwrap();
        let info = ess_host::ca::verify_issued(&s.ca_public().unwrap(), &got.certificate).unwrap();
        assert_eq!(info.principal, "park");
        assert!(info.key_id.starts_with("park#"));
        assert_eq!(got.account, "park");
        // it is in the log
        assert!(s.view().unwrap().issued.iter().any(|i| i.username == "park" && i.serial == info.serial));
        // a server the member has no grant for is refused
        let other = s.add_server("db", "10.0.0.2", 22, "vault-db").unwrap();
        assert!(s.link_issue(&tok, &other, &pubkey()).is_err());
        // not a key the CA may sign
        assert!(s.link_issue(&tok, &web, "ssh-rsa AAAAB3NzaC1yc2E nope").is_err());
    }

    #[test]
    fn with_otp_off_the_password_alone_is_enough_and_turning_it_on_asks_for_a_code_from_then_on() {
        let (_d, s, initial, _park, web) = setup(None);
        s.set_settings(None, Some(false)).unwrap();
        assert_eq!(s.link_info().unwrap(), ("Acme".to_string(), false), "the sign-in form hides the code field");
        let l = s.link_login(ip(), "park", &initial, "").unwrap();
        assert_eq!(l.stage, Stage::ChangePassword);
        assert_eq!(s.link_change_password(&l.token, &initial, NEW_PW).unwrap(), Stage::Ready, "no authenticator step");
        assert!(s.link_issue(&l.token, &web, &pubkey()).is_ok());
        let again = s.link_login(ip(), "park", NEW_PW, "").unwrap();
        assert_eq!(again.stage, Stage::Ready);
        // from the moment OTP is turned on, the member has to enroll before anything else works
        s.set_settings(None, Some(true)).unwrap();
        assert!(s.link_info().unwrap().1);
        let l = s.link_login(ip(), "park", NEW_PW, "").unwrap();
        assert_eq!(l.stage, Stage::TotpSetup);
        assert!(s.link_issue(&l.token, &web, &pubkey()).is_err());
        s.link_totp_begin(&l.token).unwrap();
    }

    #[test]
    fn nothing_but_the_current_step_works_until_it_is_done() {
        let (_d, s, initial, _park, web) = setup(None);
        let l = s.link_login(ip(), "park", &initial, "").unwrap();
        assert_eq!(l.stage, Stage::ChangePassword);
        assert!(s.link_servers(&l.token).is_err());
        assert!(s.link_issue(&l.token, &web, &pubkey()).is_err());
        assert!(s.link_totp_begin(&l.token).is_err(), "password first");
        // a weak new password is refused and the step does not move
        assert!(s.link_change_password(&l.token, &initial, "short").is_err());
        assert!(s.link_change_password(&l.token, "not the password", NEW_PW).is_err());
        s.link_change_password(&l.token, &initial, NEW_PW).unwrap();
        assert!(s.link_issue(&l.token, &web, &pubkey()).is_err(), "second factor first");
        // wrong code while setting up
        s.link_totp_begin(&l.token).unwrap();
        assert!(s.link_totp_confirm(&l.token, "000000").is_err());
    }

    #[test]
    fn the_second_login_needs_a_fresh_code_and_a_used_code_never_works_again() {
        let (_d, s, initial, _park, _web) = setup(None);
        let (_tok, secret, _) = onboard(&s, &initial);
        let t = now();
        // the code that was just used to set up is spent
        assert!(s.link_login(ip(), "park", NEW_PW, &totp::code_at(&secret, t)).is_err());
        // no code at all
        assert!(s.link_login(ip(), "park", NEW_PW, "").is_err());
        let next = totp::code_at(&secret, t + 30);
        let l = s.link_login(ip(), "park", NEW_PW, &next).unwrap();
        assert_eq!(l.stage, Stage::Ready);
        // and that one is spent too, even right after
        assert!(s.link_login(ip(), "park", NEW_PW, &next).is_err());
        // the spent step survives a restart: it is in the file
        let path = s.path().to_path_buf();
        s.lock();
        s.unlock(PW).unwrap();
        assert_eq!(s.path(), path);
        assert!(s.link_login(ip(), "park", NEW_PW, &next).is_err());
    }

    #[test]
    fn a_recovery_code_works_once_and_forces_a_new_second_factor() {
        let (_d, s, initial, _park, _web) = setup(None);
        let (_tok, _secret, codes) = onboard(&s, &initial);
        let l = s.link_login(ip(), "park", NEW_PW, &codes[0]).unwrap();
        assert_eq!(l.stage, Stage::TotpSetup, "the phone is gone: set it up again");
        assert!(s.link_servers(&l.token).is_err());
        // the code is used up, and a password alone never gets anybody in
        assert!(s.link_login(ip(), "park", NEW_PW, &codes[0]).is_err());
        assert!(s.link_login(ip(), "park", NEW_PW, "").is_err());
        let info = s.link_totp_begin(&l.token).unwrap();
        let secret = data_encoding::BASE32_NOPAD.decode(info.secret.as_bytes()).unwrap();
        s.link_totp_confirm(&l.token, &totp::code_at(&secret, now())).unwrap();
        // the old codes are gone with the old secret; the new ones work
        assert!(s.link_login(ip(), "park", NEW_PW, &codes[1]).is_err());
        assert!(s.link_login(ip(), "park", NEW_PW, &info.recovery_codes[0]).is_ok());
    }

    #[test]
    fn every_failure_reads_the_same_and_five_wrong_tries_lock_the_name_even_for_the_right_password() {
        let (_d, s, initial, _park, _web) = setup(None);
        let unknown = s.link_login(ip(), "nobody", "whatever password 1", "").unwrap_err().to_string();
        let wrong = s.link_login(ip(), "park", "wrong password 123", "").unwrap_err().to_string();
        let bad_name = s.link_login(ip(), "Not A Name!", "x", "").unwrap_err().to_string();
        assert_eq!(unknown, wrong);
        assert_eq!(wrong, bad_name);
        assert!(wrong.contains("로그인할 수 없습니다"));
        for _ in 0..4 {
            let _ = s.link_login(ip(), "park", "wrong password 123", "");
        }
        // locked now: the right password does not get in either (and says the same thing)
        let locked = s.link_login(ip(), "park", &initial, "").unwrap_err().to_string();
        assert_eq!(locked, wrong);
    }

    #[test]
    fn a_member_who_is_disabled_or_removed_is_out_at_once_and_the_root_cannot_sign_in_here() {
        let (_d, s, initial, park, web) = setup(None);
        let (tok, secret, _) = onboard(&s, &initial);
        s.set_disabled(&park, true).unwrap();
        s.link_forget_member(&park);
        assert!(s.link_servers(&tok).is_err());
        assert!(s.link_issue(&tok, &web, &pubkey()).is_err());
        assert!(s.link_login(ip(), "park", NEW_PW, &totp::code_at(&secret, now() + 30)).is_err());
        assert!(s.link_login(ip(), "hhok", PW, "").is_err(), "the root works on the host PC");
    }

    #[test]
    fn a_certificate_never_outlives_the_permission_it_was_issued_for() {
        let t = now();
        let (_d, s, initial, _park, web) = setup(Some(t + 3600));
        let (tok, _, _) = onboard(&s, &initial);
        let got = s.link_issue(&tok, &web, &pubkey()).unwrap();
        assert!(got.valid_before <= t + 3600 + 2, "cut at the end of the grant: {} vs {}", got.valid_before, t + 3600);
        let (_d2, s2, initial2, _p, web2) = setup(Some(t + 120));
        let (tok2, _, _) = onboard(&s2, &initial2);
        let err = s2.link_issue(&tok2, &web2, &pubkey()).unwrap_err().to_string();
        assert!(err.contains("곧 끝나서"), "{err}");
    }

    #[test]
    fn a_member_can_only_sign_in_from_their_one_address_and_strangers_cannot_lock_them_out() {
        let (_d, s, initial, park, _web) = setup(None);
        let (_tok, _secret, _) = onboard(&s, &initial);
        s.set_settings(None, Some(false)).unwrap(); // a code can be used once; the address rules are what is tested here
        let outside: IpAddr = "198.51.100.9".parse().unwrap();
        // from anywhere else: refused with the same words as a wrong password, however often it is tried
        let wrong = s.link_login(ip(), "park", "wrong password 123", "").unwrap_err().to_string();
        let _ = s.link_login(ip(), "park", "x", ""); // keeps the count honest below
        for _ in 0..12 {
            assert_eq!(s.link_login(outside, "park", NEW_PW, "").unwrap_err().to_string(), wrong);
        }
        // ...and nothing was counted against the name: the member signs in from their own address at once
        let l0 = s.link_login(ip(), "park", NEW_PW, "").expect("a stranger must not be able to lock a member out");
        // a token used from another address ends that sign-in
        assert!(s.check_session_ip(&l0.token, ip()).is_ok());
        assert!(s.check_session_ip(&l0.token, outside).is_err());
        assert!(s.link_servers(&l0.token).is_err(), "and the sign-in stays ended");
        let l = s.link_login(ip(), "park", NEW_PW, "").unwrap();
        // narrowing the address ends what is open and applies to the next sign-in
        s.set_member_net(&park, "10.9.0.0/16").unwrap();
        assert!(s.link_servers(&l.token).is_err());
        assert!(s.link_login(ip(), "park", NEW_PW, "").is_err());
        s.set_member_net(&park, IP).unwrap();
        assert!(s.link_login(ip(), "park", NEW_PW, "").is_ok());
    }

    #[test]
    fn strangers_cannot_use_up_the_shared_login_budget_to_keep_members_out() {
        let (_d, s, initial, _park, _web) = setup(None);
        let (_tok, _secret, _) = onboard(&s, &initial);
        s.set_settings(None, Some(false)).unwrap();
        // enough different addresses, each within its own limit, to spend the whole shared budget
        for i in 0..(GLOBAL_PER_MINUTE / IP_PER_MINUTE + 2) {
            let stranger: IpAddr = format!("198.51.100.{}", 10 + i).parse().unwrap();
            for _ in 0..IP_PER_MINUTE {
                let _ = s.link_login(stranger, "ghost12", "guess guess guess 1", "");
            }
        }
        // strangers are now refused by the budget itself (even before looking at the password) ...
        let late: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(!s.link().gate.lock().unwrap().allow(late, now(), false));
        // ... but the member, from their own address, still signs in
        assert!(s.link_login(ip(), "park", NEW_PW, "").is_ok());
        // an address of its own is still limited: it cannot hammer the sign-in
        for _ in 0..IP_PER_MINUTE {
            let _ = s.link_login(ip(), "park", "wrong password 123", "");
        }
        assert!(!s.link().gate.lock().unwrap().allow(ip(), now(), true));
    }

    #[test]
    fn a_member_without_an_address_cannot_sign_in_and_an_address_is_required_to_add_one() {
        let (_d, s, _initial, _park, _web) = setup(None);
        assert!(s.add_member_in(Role::User, "kim", None, "").is_err());
        assert!(s.add_member_in(Role::User, "kim", None, "10.0.0.1, 10.0.0.2").is_err());
        assert!(s.add_member_in(Role::User, "kim", None, "0.0.0.0/0").is_err());
        assert!(!s.view().unwrap().members.iter().any(|m| m.username == "kim"), "a refused address adds nobody");
        // a member made before addresses existed has none: no sign-in until the administrator sets one
        let nm = s.add_member(Role::User, "lee", None).unwrap();
        assert!(s.link_login(ip(), "lee", &nm.initial_password, "").is_err());
        let (lee_id, lee_ip) = s.view().unwrap().members.iter().find(|m| m.username == "lee").map(|m| (m.id.clone(), m.allowed_ip.clone())).unwrap();
        assert_eq!(lee_ip, None);
        s.set_member_net(&lee_id, "10.1.2.0/24").unwrap();
        assert_eq!(s.view().unwrap().members.iter().find(|m| m.username == "lee").unwrap().allowed_ip.as_deref(), Some("10.1.2.0/24"));
        assert!(s.link_login(ip(), "lee", &nm.initial_password, "").is_ok());
        assert!(s.set_member_net(&s.view().unwrap().root_id, "10.0.0.1").is_err(), "the root has no address");
    }

    #[test]
    fn the_certificate_life_is_the_organizations_choice_and_can_be_tied_to_the_members_address() {
        let (_d, s, initial, _park, web) = setup(None);
        let (tok, _, _) = onboard(&s, &initial);
        let t = now();
        let got = s.link_issue(&tok, &web, &pubkey()).unwrap();
        assert!(got.valid_before >= t + 8 * 3600 - 2 && got.valid_before <= t + 8 * 3600 + 5, "8 hours by default");
        let info = ess_host::ca::verify_issued(&s.ca_public().unwrap(), &got.certificate).unwrap();
        assert_eq!(info.source_address, None);
        assert!(s.set_cert_policy(Some(0), None).is_err() && s.set_cert_policy(Some(25), None).is_err());
        s.set_cert_policy(Some(2), Some(true)).unwrap();
        assert_eq!((s.view().unwrap().settings.cert_hours, s.view().unwrap().settings.cert_bind_ip), (2, true));
        assert_eq!(s.view().unwrap().settings.member_lock_minutes, 0);
        assert!(s.set_member_lock_minutes(241).is_err());
        s.set_member_lock_minutes(5).unwrap();
        assert_eq!(s.view().unwrap().settings.member_lock_minutes, 5);
        let kim = s.add_desk_user("kim", IP).unwrap();
        let l = s.link_login(IP.parse().unwrap(), "kim", &kim.initial_password, "").unwrap();
        assert_eq!(l.lock_minutes, 5, "the requirement is handed to the member at sign-in");
        let got = s.link_issue(&tok, &web, &pubkey()).unwrap();
        assert!(got.valid_before <= now() + 2 * 3600 + 5, "now 2 hours");
        let info = ess_host::ca::verify_issued(&s.ca_public().unwrap(), &got.certificate).unwrap();
        assert_eq!(info.source_address.as_deref(), Some(IP), "the certificate only works from the member's address");
    }

    #[test]
    fn a_locked_organization_answers_nothing_and_sessions_end_with_the_lock() {
        let (_d, s, initial, _park, _web) = setup(None);
        let (tok, _, _) = onboard(&s, &initial);
        s.lock();
        assert!(s.link_servers(&tok).is_err());
        s.unlock(PW).unwrap();
        assert!(s.link_servers(&tok).is_err(), "the session did not survive the lock");
    }

    #[tokio::test]
    async fn it_works_end_to_end_over_the_pinned_channel() {
        let (_d, s, initial, park, web) = setup(None);
        s.set_member_net(&park, "127.0.0.1").unwrap(); // the test connects from this machine
        let s = Arc::new(s);
        let (identity, fp) = s.link_identity().unwrap();
        let h2 = s.clone();
        let handler: ess_link::Handler = Arc::new(move |ip, req| {
            let s = h2.clone();
            Box::pin(async move { handle(s, ip, req).await })
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = ess_link::start(listener, &identity, handler).unwrap();
        let addr = server.addr.to_string();
        let call = |v: Value| {
            let (a, f) = (addr.clone(), fp.clone());
            async move { ess_link::call(&a, &f, &v).await.unwrap() }
        };
        let bad = call(json!({ "op": "login", "username": "park", "password": "nope nope nope 1" })).await;
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"], GENERIC_DENY);
        let l = call(json!({ "op": "login", "username": "park", "password": initial })).await;
        assert_eq!(l["ok"], true);
        assert_eq!(l["stage"], "change_password");
        let tok = l["token"].as_str().unwrap().to_string();
        let r = call(json!({ "op": "change_password", "token": tok, "old": initial, "new": NEW_PW })).await;
        assert_eq!(r["stage"], "totp_setup");
        let b = call(json!({ "op": "totp_begin", "token": tok })).await;
        let secret = data_encoding::BASE32_NOPAD.decode(b["secret"].as_str().unwrap().as_bytes()).unwrap();
        let c = call(json!({ "op": "totp_confirm", "token": tok, "code": totp::code_at(&secret, now()) })).await;
        assert_eq!(c["stage"], "ready");
        let sv = call(json!({ "op": "servers", "token": tok })).await;
        assert_eq!(sv["servers"][0]["name"], "web");
        let i = call(json!({ "op": "issue", "token": tok, "server_id": web, "public_key": pubkey() })).await;
        assert_eq!(i["ok"], true, "{i}");
        assert!(i["certificate"].as_str().unwrap().starts_with("ssh-ed25519-cert-v01@openssh.com "));
        let junk = call(json!({ "op": "explode" })).await;
        assert_eq!(junk["ok"], false);
        // locking the organization stops the listener's usefulness at once
        s.lock();
        let after = call(json!({ "op": "servers", "token": tok })).await;
        assert_eq!(after["ok"], false);
        server.stop();
    }

    #[tokio::test]
    async fn a_device_signs_the_hosts_challenge_over_the_pinned_channel() {
        let (_d, s, initial, park, _web) = setup(None);
        s.set_settings(Some(DPW), Some(false)).unwrap();
        s.set_member_net(&park, "127.0.0.1").unwrap();
        let s = Arc::new(s);
        let (identity, fp) = s.link_identity().unwrap();
        let h2 = s.clone();
        let handler: ess_link::Handler = Arc::new(move |ip, req| {
            let s = h2.clone();
            Box::pin(async move { handle(s, ip, req).await })
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = ess_link::start(listener, &identity, handler).unwrap();
        let addr = server.addr.to_string();
        let call = |v: Value| {
            let (a, f) = (addr.clone(), fp.clone());
            async move { ess_link::call(&a, &f, &v).await.unwrap() }
        };
        let key = new_key();
        let seq_cell = std::sync::atomic::AtomicU64::new(0);
        let signed_login = |pw: String| {
            let key = key.clone();
            let seq_cell = &seq_cell;
            let call = &call;
            async move {
                let ch = call(json!({ "op": "challenge" })).await;
                let nonce = ch["challenge"].as_str().unwrap().to_string();
                let seq = seq_cell.load(std::sync::atomic::Ordering::SeqCst);
                let (public, sig) = ess_core::device::sign(&key, "park", &nonce, seq).unwrap();
                let r = call(json!({ "op": "login", "username": "park", "password": pw, "code": "", "nonce": nonce, "device_public": public, "device_signature": sig, "device_label": "PC", "device_seq": seq })).await;
                if let Some(n) = r["device_seq"].as_u64() { seq_cell.store(n, std::sync::atomic::Ordering::SeqCst); }
                r
            }
        };
        let first = signed_login(initial.clone()).await;
        assert_eq!(first["ok"], true, "{first}");
        let tok = first["token"].as_str().unwrap().to_string();
        let c = call(json!({ "op": "change_password", "token": tok, "old": initial, "new": NEW_PW })).await;
        assert_eq!(c["stage"], "ready", "{c}");
        // from now on a sign-in without the device is refused, with it it works
        let plain = call(json!({ "op": "login", "username": "park", "password": NEW_PW, "code": "" })).await;
        assert_eq!(plain["ok"], false);
        assert!(plain["error"].as_str().unwrap().contains("기기 확인"), "{plain}");
        assert_eq!(signed_login(NEW_PW.to_string()).await["ok"], true);
        server.stop();
    }

    #[tokio::test]
    async fn locking_the_vault_keeps_a_serving_host_open_for_its_members_but_closes_one_that_is_not_serving() {
        let (_d, s, initial, park, _web) = setup(None);
        s.set_member_net(&park, "127.0.0.1").unwrap(); // the test connects from this machine
        let s = Arc::new(s);
        let (identity, fp) = s.link_identity().unwrap();
        let h2 = s.clone();
        let handler: ess_link::Handler = Arc::new(move |ip, req| {
            let s = h2.clone();
            Box::pin(async move { handle(s, ip, req).await })
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = ess_link::start(listener, &identity, handler).unwrap();
        let addr = server.addr.to_string();
        // not serving yet (no listener registered): the vault lock closes the file
        let (_d2, idle, _i, _p, _w) = setup(None);
        idle.vault_locked();
        assert!(idle.view().is_err(), "an organization that is not serving closes with the vault");
        // serving: members keep working, the file stays open
        s.link_set_server(Some(server));
        s.vault_locked();
        let r = ess_link::call(&addr, &fp, &json!({ "op": "login", "username": "park", "password": initial })).await.unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert!(s.view().is_ok());
        // turning the listener off and locking again closes it
        s.link_set_server(None);
        s.vault_locked();
        assert!(s.view().is_err());
    }
}
