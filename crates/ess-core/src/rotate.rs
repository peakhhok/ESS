//! Key rotation: replace one key with a fresh one across many servers, safely.
//!
//! Per server the sequence is **authorize new -> verify new -> revoke old**.
//! The old key is only removed after the new key is proven to log in, so a failed
//! rotation can never lock you out. Network access is abstracted behind
//! [`RemoteExecutor`], so the engine is fully testable without any SSH server.
//!
//! Crash safety: the new private key is persisted to the vault *before* any remote
//! change, and the vault is persisted again after every server finishes.

use crate::error::{Error, Result};
use crate::keys::{authorized_line, generate_key, key_blob};
use crate::model::{Hop, KeyEntry, Server, VaultData};
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Remote operations needed for rotation. Implementations connect over SSH.
/// All methods must be idempotent: calling them twice must be harmless.
///
/// `via` is the chain of jump hosts to go through to reach `server` (empty = direct); the hops
/// authenticate with their own keys, only the final login uses the rotated key.
pub trait RemoteExecutor: Sync {
    /// Log in with `using` and make sure `line` is present in `authorized_keys`.
    fn authorize(&self, server: &Server, using: &KeyEntry, via: &[Hop], line: &str) -> Result<()>;
    /// Prove that `key` can log in to the server.
    fn verify(&self, server: &Server, key: &KeyEntry, via: &[Hop]) -> Result<()>;
    /// Log in with `using` and remove every `authorized_keys` line whose key body is `key_blob`.
    fn revoke(&self, server: &Server, using: &KeyEntry, via: &[Hop], key_blob: &str) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Stage {
    Authorize,
    Verify,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Outcome {
    /// New key installed and verified, old key removed.
    Rotated,
    /// New key works, but the old one could not be removed (it stays tracked as stale).
    RotatedOldKeyStillAuthorized { error: String },
    /// Server untouched as far as login is concerned; the old key still works.
    Failed { stage: Stage, error: String, cleaned_up: bool },
    /// Skipped because an earlier vault save failed.
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerReport {
    pub server_id: String,
    pub server_name: String,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotationReport {
    pub new_key_id: Option<String>,
    pub old_key_retired: bool,
    pub servers: Vec<ServerReport>,
}

impl RotationReport {
    pub fn rotated(&self) -> usize {
        self.servers
            .iter()
            .filter(|s| matches!(s.outcome, Outcome::Rotated | Outcome::RotatedOldKeyStillAuthorized { .. }))
            .count()
    }
    pub fn problems(&self) -> usize {
        self.servers.len() - self.rotated()
            + self
                .servers
                .iter()
                .filter(|s| matches!(s.outcome, Outcome::RotatedOldKeyStillAuthorized { .. }))
                .count()
    }
    pub fn is_clean(&self) -> bool {
        self.problems() == 0
    }
}

#[derive(Debug, Clone)]
pub struct RotateOptions {
    /// Parallel connections.
    pub concurrency: usize,
    /// Restrict to these server ids (e.g. retry only the failures).
    pub only_servers: Option<Vec<String>>,
    /// Continue a partially finished rotation with an existing new key instead of generating one.
    pub resume_key_id: Option<String>,
    /// Current unix time (injected so tests are deterministic).
    pub now: u64,
}

impl RotateOptions {
    pub fn new(now: u64) -> Self {
        Self { concurrency: 8, only_servers: None, resume_key_id: None, now }
    }
}

struct Shared<'a> {
    data: &'a mut VaultData,
    persist: &'a mut (dyn FnMut(&VaultData) -> Result<()> + Send),
    reports: Vec<ServerReport>,
    persist_error: Option<Error>,
}

/// Rotate every server currently using `old_key_id` onto a new key.
///
/// `persist` must durably save the vault (it is called before the first remote change
/// and after every server). Returns a per-server report; partial failure is not an `Err`.
pub fn rotate_key(
    data: &mut VaultData,
    old_key_id: &str,
    exec: &dyn RemoteExecutor,
    opts: &RotateOptions,
    persist: &mut (dyn FnMut(&VaultData) -> Result<()> + Send),
) -> Result<RotationReport> {
    let old = data.key(old_key_id)?.clone();
    if old.is_password() {
        return Err(Error::Invalid("a password cannot be rotated like a key".into()));
    }
    if !old.is_key() {
        return Err(Error::Invalid("a temporary certificate login cannot be rotated".into()));
    }
    if !old.is_active() {
        return Err(Error::Invalid("the key to rotate is already retired".into()));
    }
    let old_blob = key_blob(&old.public_openssh)?;

    let targets: Vec<Server> = data
        .servers
        .iter()
        .filter(|s| s.key_id == old_key_id)
        .filter(|s| opts.only_servers.as_ref().map_or(true, |ids| ids.contains(&s.id)))
        .cloned()
        .collect();
    if targets.is_empty() {
        return Err(Error::Invalid("no servers use this key".into()));
    }

    let resumed = opts.resume_key_id.is_some();
    let new = match &opts.resume_key_id {
        Some(id) => {
            let k = data.key(id)?.clone();
            if !k.is_key() || !k.is_active() || k.id == old.id {
                return Err(Error::Invalid("cannot resume with that key".into()));
            }
            k
        }
        None => {
            let k = generate_key(&dated_label(&old.label, opts.now), opts.now)?;
            data.add_key(k.clone());
            k
        }
    };
    // The new private key must be safely stored BEFORE any server learns about it.
    persist(data)?;
    let new_blob = key_blob(&new.public_openssh)?;

    let default_options = data.settings.default_authorized_options.clone();

    // Jump-host routes, fixed before anything changes. A server that is itself a jump host for
    // another one must be rotated AFTER the servers behind it: those still need to log in to it
    // with its current key. So go deepest-first, one tier (= route length) at a time; servers in
    // the same tier cannot depend on each other.
    type Target = (Server, std::result::Result<Vec<Hop>, String>);
    let routes: Vec<Target> = targets
        .into_iter()
        .map(|s| {
            let r = data.route_for(&s.id).map_err(|e| e.to_string());
            (s, r)
        })
        .collect();
    let mut tiers: std::collections::BTreeMap<std::cmp::Reverse<usize>, Vec<&Target>> = std::collections::BTreeMap::new();
    for t in &routes {
        let depth = t.1.as_ref().map(Vec::len).unwrap_or(0);
        tiers.entry(std::cmp::Reverse(depth)).or_default().push(t);
    }

    let shared = Mutex::new(Shared { data, persist, reports: Vec::new(), persist_error: None });

    for tier in tiers.values() {
        let next = AtomicUsize::new(0);
        let workers = opts.concurrency.clamp(1, 64).min(tier.len());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some((server, route)) = tier.get(i).copied() else { break };

                    {
                        let mut g = shared.lock().unwrap();
                        if g.persist_error.is_some() {
                            g.reports.push(ServerReport {
                                server_id: server.id.clone(),
                                server_name: server.name.clone(),
                                outcome: Outcome::Skipped,
                            });
                            continue;
                        }
                    }

                    let outcome = match route {
                        Err(error) => Outcome::Failed { stage: Stage::Authorize, error: error.clone(), cleaned_up: true },
                        Ok(via) => rotate_one(
                            exec,
                            server,
                            via,
                            &old,
                            &new,
                            &old_blob,
                            &new_blob,
                            server.authorized_options.as_ref().or(default_options.as_ref()),
                        ),
                    };

                    let mut g = shared.lock().unwrap();
                    if matches!(outcome, Outcome::Rotated | Outcome::RotatedOldKeyStillAuthorized { .. }) {
                        if let Ok(s) = g.data.server_mut(&server.id) {
                            s.key_id = new.id.clone();
                            if matches!(outcome, Outcome::RotatedOldKeyStillAuthorized { .. })
                                && !s.stale_key_ids.contains(&old.id)
                            {
                                s.stale_key_ids.push(old.id.clone());
                            }
                        }
                        let Shared { data, persist, .. } = &mut *g;
                        if let Err(e) = persist(data) {
                            g.persist_error = Some(e);
                        }
                    }
                    g.reports.push(ServerReport {
                        server_id: server.id.clone(),
                        server_name: server.name.clone(),
                        outcome,
                    });
                });
            }
        });
    }

    let Shared { data, persist, mut reports, persist_error } = shared.into_inner().unwrap();
    if let Some(e) = persist_error {
        return Err(e);
    }
    // Stable, human-friendly order regardless of thread timing.
    reports.sort_by(|a, b| a.server_name.cmp(&b.server_name).then(a.server_id.cmp(&b.server_id)));

    let any_rotated = reports
        .iter()
        .any(|r| matches!(r.outcome, Outcome::Rotated | Outcome::RotatedOldKeyStillAuthorized { .. }));

    // A freshly generated key that ended up on no server is just clutter: drop it.
    if !any_rotated && !resumed && !data.servers.iter().any(|s| s.key_id == new.id) {
        data.keys.retain(|k| k.id != new.id);
        persist(data)?;
        return Ok(RotationReport { new_key_id: None, old_key_retired: false, servers: reports });
    }

    // Retire (not delete) the old key once nothing uses it or still has it authorized.
    let still_needed = data
        .servers
        .iter()
        .any(|s| s.key_id == old.id || s.stale_key_ids.contains(&old.id));
    let mut retired = false;
    if !still_needed {
        if let Some(k) = data.keys.iter_mut().find(|k| k.id == old.id) {
            k.retired_at = Some(opts.now);
            retired = true;
        }
    }
    persist(data)?;
    Ok(RotationReport { new_key_id: Some(new.id), old_key_retired: retired, servers: reports })
}

/// The name of the key that replaces `label`: the same name with the day it was made, `name (2026-12-13)`. A name
/// that already ends in such a date gets the new date instead, so repeated rotations do not pile dates up.
fn dated_label(label: &str, now: u64) -> String {
    let (y, m, d) = crate::keys::ymd(now);
    let base = label.trim();
    let base = match base.rfind(" (") {
        Some(i) if is_date_suffix(&base[i + 2..]) => base[..i].trim_end(),
        _ => base,
    };
    format!("{base} ({y:04}-{m:02}-{d:02})")
}

/// `2026-12-13)`
fn is_date_suffix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 11 && b[10] == b')' && b[..10].iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

#[allow(clippy::too_many_arguments)]
fn rotate_one(
    exec: &dyn RemoteExecutor,
    server: &Server,
    via: &[Hop],
    old: &KeyEntry,
    new: &KeyEntry,
    old_blob: &str,
    new_blob: &str,
    options: Option<&String>,
) -> Outcome {
    let line = match authorized_line(&new.public_openssh, options.map(String::as_str)) {
        Ok(l) => l,
        Err(e) => return Outcome::Failed { stage: Stage::Authorize, error: e.to_string(), cleaned_up: true },
    };

    // Best-effort removal of the new key after a failure, using the still-working old key.
    let cleanup = || exec.revoke(server, old, via, new_blob).is_ok();

    if let Err(e) = exec.authorize(server, old, via, &line) {
        // Two entries can be the SAME account on the SAME machine (a server listed once directly and once behind
        // a jump host that is that very machine). The first one rotated the shared authorized_keys already, so the
        // old key no longer logs in here. If the new key does, this entry is done as well: just move it over.
        if exec.verify(server, new, via).is_ok() {
            return match exec.revoke(server, new, via, old_blob) {
                Ok(()) => Outcome::Rotated,
                Err(e) => Outcome::RotatedOldKeyStillAuthorized { error: e.to_string() },
            };
        }
        return Outcome::Failed { stage: Stage::Authorize, error: e.to_string(), cleaned_up: cleanup() };
    }
    if let Err(e) = exec.verify(server, new, via) {
        return Outcome::Failed { stage: Stage::Verify, error: e.to_string(), cleaned_up: cleanup() };
    }
    // New key proven. Only now is it safe to remove the old one (using the NEW key to log in).
    match exec.revoke(server, new, via, old_blob) {
        Ok(()) => Outcome::Rotated,
        Err(e) => Outcome::RotatedOldKeyStillAuthorized { error: e.to_string() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NewServer;
    use std::collections::{HashMap, HashSet};

    /// In-memory fake of a fleet of servers with `authorized_keys` files.
    #[derive(Default)]
    struct MockFleet {
        authorized: Mutex<HashMap<String, Vec<String>>>, // host -> lines
        fail_authorize: HashSet<String>,
        fail_verify: HashSet<String>,
        fail_revoke_old: HashSet<String>,
        log: Mutex<Vec<String>>,
        /// (host, jump hosts it was reached through) for every authorize call
        routes: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockFleet {
        fn with_servers(data: &VaultData) -> Self {
            let f = Self::default();
            for s in &data.servers {
                let k = data.key(&s.key_id).unwrap();
                f.authorized.lock().unwrap().insert(s.host.clone(), vec![k.public_openssh.clone()]);
            }
            f
        }
        fn has(&self, host: &str, blob: &str) -> bool {
            self.authorized.lock().unwrap()[host].iter().any(|l| l.contains(blob))
        }
        fn lines(&self, host: &str) -> Vec<String> {
            self.authorized.lock().unwrap()[host].clone()
        }
    }

    impl RemoteExecutor for MockFleet {
        fn authorize(&self, s: &Server, using: &KeyEntry, _via: &[Hop], line: &str) -> Result<()> {
            let ub = key_blob(&using.public_openssh)?;
            if !self.has(&s.host, &ub) {
                return Err(Error::Remote("permission denied".into()));
            }
            self.log.lock().unwrap().push(format!("authorize {}", s.host));
            self.routes.lock().unwrap().push((s.host.clone(), _via.iter().map(|h| h.server.host.clone()).collect()));
            if self.fail_authorize.contains(&s.host) {
                return Err(Error::Remote("connection timed out".into()));
            }
            let mut g = self.authorized.lock().unwrap();
            let v = g.get_mut(&s.host).unwrap();
            if !v.iter().any(|l| l == line) {
                v.push(line.to_string());
            }
            Ok(())
        }
        fn verify(&self, s: &Server, key: &KeyEntry, _via: &[Hop]) -> Result<()> {
            self.log.lock().unwrap().push(format!("verify {}", s.host));
            let b = key_blob(&key.public_openssh)?;
            if self.fail_verify.contains(&s.host) || !self.has(&s.host, &b) {
                return Err(Error::Remote("permission denied (publickey)".into()));
            }
            Ok(())
        }
        fn revoke(&self, s: &Server, using: &KeyEntry, _via: &[Hop], blob: &str) -> Result<()> {
            let ub = key_blob(&using.public_openssh)?;
            if !self.has(&s.host, &ub) {
                return Err(Error::Remote("permission denied".into()));
            }
            if self.fail_revoke_old.contains(&s.host) && blob != ub {
                return Err(Error::Remote("read-only file system".into()));
            }
            self.log.lock().unwrap().push(format!("revoke {}", s.host));
            self.authorized.lock().unwrap().get_mut(&s.host).unwrap().retain(|l| !l.contains(blob));
            Ok(())
        }
    }

    #[test]
    fn the_new_key_is_named_after_the_old_one_with_the_day_and_a_second_rotation_swaps_the_day() {
        assert_eq!(dated_label("prod", 1_764_633_600), "prod (2025-12-02)");
        assert_eq!(dated_label("prod (2025-12-02)", 1_764_633_600 + 86_400 * 40), "prod (2026-01-11)");
        assert_eq!(dated_label("  my key (v2) ", 1_764_633_600), "my key (v2) (2025-12-02)");
        assert_eq!(dated_label("a (2025-12-0x)", 1_764_633_600), "a (2025-12-0x) (2025-12-02)");
        let (mut d, old) = setup(2);
        let fleet = MockFleet::with_servers(&d);
        let (r, _) = run(&mut d, &old, &fleet, &RotateOptions::new(1_764_633_600));
        let new = d.key(&r.unwrap().new_key_id.unwrap()).unwrap().label.clone();
        assert_eq!(new, "fleet (2025-12-02)");
    }

    fn setup(n: usize) -> (VaultData, String) {
        let mut d = VaultData::default();
        let old = generate_key("fleet", 1_000_000).unwrap();
        let old_id = d.add_key(old);
        for i in 0..n {
            d.add_server(NewServer {
                name: format!("srv-{i:02}"),
                host: format!("10.0.0.{i}"),
                port: 22,
                user: "root".into(),
                key_id: old_id.clone(),
                tags: vec![],
                authorized_options: None,
            })
            .unwrap();
        }
        (d, old_id)
    }

    fn run(
        d: &mut VaultData,
        old_id: &str,
        fleet: &MockFleet,
        opts: &RotateOptions,
    ) -> (Result<RotationReport>, usize) {
        let mut saves = 0usize;
        let r = rotate_key(d, old_id, fleet, opts, &mut |_| {
            saves += 1;
            Ok(())
        });
        (r, saves)
    }

    #[test]
    fn jump_hosts_are_rotated_after_the_servers_behind_them() {
        let (mut d, old_id) = setup(4); // srv-00 is the jump host of the other three
        let bastion = d.servers[0].id.clone();
        for i in 1..4 {
            let id = d.servers[i].id.clone();
            d.set_via(&id, Some(bastion.clone())).unwrap();
        }
        let fleet = MockFleet::with_servers(&d);
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(7));
        let r = r.unwrap();
        assert!(r.is_clean() && r.rotated() == 4);

        let log = fleet.log.lock().unwrap();
        let first_bastion = log.iter().position(|l| l == "authorize 10.0.0.0").unwrap();
        let last_behind = log.iter().rposition(|l| l.ends_with("10.0.0.1") || l.ends_with("10.0.0.2") || l.ends_with("10.0.0.3")).unwrap();
        assert!(last_behind < first_bastion, "servers behind the jump host first: {log:?}");
        drop(log);

        let routes = fleet.routes.lock().unwrap();
        for (host, via) in routes.iter() {
            let expect: Vec<String> = if host == "10.0.0.0" { vec![] } else { vec!["10.0.0.0".into()] };
            assert_eq!(via, &expect, "route used for {host}");
        }
    }

    #[test]
    fn two_entries_for_the_same_machine_both_end_up_on_the_new_key() {
        // srv-00 is the machine and its own jump host: the same authorized_keys file is behind both entries
        let (mut d, old_id) = setup(2);
        d.servers[1].host = d.servers[0].host.clone(); // entry 1 = the same account on the same machine
        let bastion = d.servers[0].id.clone();
        let behind = d.servers[1].id.clone();
        d.set_via(&behind, Some(bastion)).unwrap();
        let fleet = MockFleet::with_servers(&d);
        let old_blob = key_blob(&d.key(&old_id).unwrap().public_openssh).unwrap();
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(11));
        let r = r.unwrap();
        assert!(r.is_clean() && r.rotated() == 2, "{r:#?}");
        let new_id = r.new_key_id.unwrap();
        let new_blob = key_blob(&d.key(&new_id).unwrap().public_openssh).unwrap();
        assert!(d.servers.iter().all(|s| s.key_id == new_id), "both entries moved to the new key");
        assert!(fleet.has("10.0.0.0", &new_blob) && !fleet.has("10.0.0.0", &old_blob));
        assert_eq!(fleet.lines("10.0.0.0").len(), 1);
        assert!(r.old_key_retired);
    }

    #[test]
    fn happy_path_rotates_everything() {
        let (mut d, old_id) = setup(20);
        let fleet = MockFleet::with_servers(&d);
        let old_blob = key_blob(&d.key(&old_id).unwrap().public_openssh).unwrap();
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(2_000_000));
        let r = r.unwrap();

        assert!(r.is_clean());
        assert_eq!(r.rotated(), 20);
        assert!(r.old_key_retired);
        let new_id = r.new_key_id.unwrap();
        let new_blob = key_blob(&d.key(&new_id).unwrap().public_openssh).unwrap();
        for s in &d.servers {
            assert_eq!(s.key_id, new_id);
            assert!(fleet.has(&s.host, &new_blob));
            assert!(!fleet.has(&s.host, &old_blob), "old key must be gone");
            assert_eq!(fleet.lines(&s.host).len(), 1);
        }
        assert_eq!(d.key(&old_id).unwrap().retired_at, Some(2_000_000), "old key kept for rollback");
        assert!(d.key(&old_id).unwrap().private_openssh.expose().contains("PRIVATE KEY"));
    }

    #[test]
    fn new_key_is_saved_before_any_remote_change() {
        let (mut d, old_id) = setup(1);
        let fleet = MockFleet::with_servers(&d);
        let mut first_save_had_new_key = None;
        let mut remote_calls_at_first_save = None;
        let mut n = 0;
        let fleet_ref = &fleet;
        let r = rotate_key(&mut d, &old_id, &fleet, &RotateOptions::new(5), &mut |data| {
            n += 1;
            if n == 1 {
                first_save_had_new_key = Some(data.keys.len() == 2);
                remote_calls_at_first_save = Some(fleet_ref.log.lock().unwrap().len());
            }
            Ok(())
        });
        assert!(r.is_ok());
        assert_eq!(first_save_had_new_key, Some(true));
        assert_eq!(remote_calls_at_first_save, Some(0));
    }

    #[test]
    fn failure_at_authorize_leaves_old_key_working() {
        let (mut d, old_id) = setup(3);
        let mut fleet = MockFleet::with_servers(&d);
        fleet.fail_authorize.insert("10.0.0.1".into());
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(9));
        let r = r.unwrap();

        assert_eq!(r.rotated(), 2);
        assert!(!r.is_clean());
        assert!(!r.old_key_retired, "old key is still needed by the failed server");
        let bad = r.servers.iter().find(|s| s.server_name == "srv-01").unwrap();
        assert!(matches!(&bad.outcome, Outcome::Failed { stage: Stage::Authorize, cleaned_up: true, .. }));
        let s = d.servers.iter().find(|s| s.host == "10.0.0.1").unwrap();
        assert_eq!(s.key_id, old_id);
        let old_blob = key_blob(&d.key(&old_id).unwrap().public_openssh).unwrap();
        assert!(fleet.has("10.0.0.1", &old_blob), "can still log in with the old key");
        assert!(d.key(&old_id).unwrap().is_active());
    }

    #[test]
    fn failed_verification_never_revokes_old_key_and_cleans_up() {
        let (mut d, old_id) = setup(2);
        let mut fleet = MockFleet::with_servers(&d);
        fleet.fail_verify.insert("10.0.0.0".into());
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(9));
        let r = r.unwrap();

        let bad = r.servers.iter().find(|s| s.server_name == "srv-00").unwrap();
        assert!(matches!(&bad.outcome, Outcome::Failed { stage: Stage::Verify, cleaned_up: true, .. }));
        let old_blob = key_blob(&d.key(&old_id).unwrap().public_openssh).unwrap();
        assert!(fleet.has("10.0.0.0", &old_blob), "old key must survive a failed verification");
        assert_eq!(fleet.lines("10.0.0.0").len(), 1, "half-installed new key removed again");
    }

    #[test]
    fn revoke_failure_is_tracked_as_stale_and_old_key_not_retired() {
        let (mut d, old_id) = setup(2);
        let mut fleet = MockFleet::with_servers(&d);
        fleet.fail_revoke_old.insert("10.0.0.1".into());
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(9));
        let r = r.unwrap();

        let odd = r.servers.iter().find(|s| s.server_name == "srv-01").unwrap();
        assert!(matches!(odd.outcome, Outcome::RotatedOldKeyStillAuthorized { .. }));
        assert!(!r.is_clean());
        assert!(!r.old_key_retired, "old key still authorized somewhere: do not retire");
        let s = d.servers.iter().find(|s| s.host == "10.0.0.1").unwrap();
        assert_eq!(s.key_id, r.new_key_id.clone().unwrap(), "login already uses the new key");
        assert_eq!(s.stale_key_ids, vec![old_id.clone()]);
    }

    #[test]
    fn total_failure_discards_the_unused_new_key() {
        let (mut d, old_id) = setup(2);
        let mut fleet = MockFleet::with_servers(&d);
        fleet.fail_authorize.insert("10.0.0.0".into());
        fleet.fail_authorize.insert("10.0.0.1".into());
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(9));
        let r = r.unwrap();
        assert_eq!(r.new_key_id, None);
        assert_eq!(d.keys.len(), 1, "no orphan key left behind");
        assert!(d.key(&old_id).unwrap().is_active());
    }

    #[test]
    fn retry_failed_servers_with_resume() {
        let (mut d, old_id) = setup(4);
        let mut fleet = MockFleet::with_servers(&d);
        fleet.fail_authorize.insert("10.0.0.2".into());
        let (r1, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(10));
        let r1 = r1.unwrap();
        let new_id = r1.new_key_id.clone().unwrap();
        assert!(!r1.old_key_retired);

        fleet.fail_authorize.clear(); // network is back
        let failed: Vec<String> = r1
            .servers
            .iter()
            .filter(|s| matches!(s.outcome, Outcome::Failed { .. }))
            .map(|s| s.server_id.clone())
            .collect();
        let mut opts = RotateOptions::new(20);
        opts.only_servers = Some(failed);
        opts.resume_key_id = Some(new_id.clone());
        let (r2, _) = run(&mut d, &old_id, &fleet, &opts);
        let r2 = r2.unwrap();

        assert!(r2.is_clean());
        assert_eq!(r2.new_key_id.as_deref(), Some(new_id.as_str()), "same new key, no extra key");
        assert!(r2.old_key_retired);
        assert_eq!(d.keys.len(), 2);
        assert!(d.servers.iter().all(|s| s.key_id == new_id));
    }

    #[test]
    fn servers_can_be_moved_onto_a_key_that_already_exists_and_that_key_is_not_touched_otherwise() {
        // keys a (5 servers), b (in use elsewhere): move a's servers onto b
        let (mut d, a) = setup(6);
        let b = d.add_key(generate_key("b", 5).unwrap());
        d.servers[5].key_id = b.clone();
        let mut fleet = MockFleet::with_servers(&d);
        let b_line = d.key(&b).unwrap().public_openssh.clone();
        fleet.authorized.lock().unwrap().insert("10.0.0.5".into(), vec![b_line.clone()]);
        let before = d.keys.len();
        let mut opts = RotateOptions::new(10);
        opts.resume_key_id = Some(b.clone());
        let (r, _) = run(&mut d, &a, &fleet, &opts);
        let r = r.unwrap();
        assert!(r.is_clean(), "{:?}", r.servers);
        assert_eq!(r.new_key_id.as_deref(), Some(b.as_str()));
        assert!(r.old_key_retired, "nothing uses a any more");
        assert_eq!(d.keys.len(), before, "no extra key is made");
        assert!(d.servers.iter().all(|s| s.key_id == b));
        let (ab, bb) = (key_blob(&d.key(&a).unwrap().public_openssh).unwrap(), key_blob(&b_line).unwrap());
        for i in 0..5 {
            assert!(fleet.has(&format!("10.0.0.{i}"), &bb) && !fleet.has(&format!("10.0.0.{i}"), &ab));
        }
        assert_eq!(fleet.lines("10.0.0.5"), vec![b_line], "the other server is untouched");
        // a password entry or the old key itself cannot be the target
        let (mut d2, a2) = setup(1);
        let pw = d2.add_key(crate::keys::new_password_entry("pw", "secret-1", 1).unwrap());
        let fleet2 = MockFleet::with_servers(&d2);
        for bad in [pw, a2.clone()] {
            let mut o = RotateOptions::new(11);
            o.resume_key_id = Some(bad);
            assert!(run(&mut d2, &a2, &fleet2, &o).0.is_err());
        }
    }

    #[test]
    fn authorized_options_are_installed_and_server_override_wins() {
        let (mut d, old_id) = setup(2);
        d.settings.default_authorized_options = Some("from=\"10.0.0.0/8\"".into());
        d.servers[1].authorized_options = Some("from=\"192.168.1.0/24\",no-port-forwarding".into());
        let fleet = MockFleet::with_servers(&d);
        let (r, _) = run(&mut d, &old_id, &fleet, &RotateOptions::new(9));
        let r = r.unwrap();
        let new_blob = key_blob(&d.key(r.new_key_id.as_ref().unwrap()).unwrap().public_openssh).unwrap();
        let l0 = fleet.lines("10.0.0.0");
        let l1 = fleet.lines("10.0.0.1");
        assert!(l0[0].starts_with("from=\"10.0.0.0/8\" ssh-ed25519 ") && l0[0].contains(&new_blob));
        assert!(l1[0].starts_with("from=\"192.168.1.0/24\",no-port-forwarding ssh-ed25519 "));
    }

    #[test]
    fn rerunning_authorize_is_idempotent() {
        let (d, _) = setup(1);
        let fleet = MockFleet::with_servers(&d);
        let k = d.key(&d.servers[0].key_id).unwrap();
        let line = k.public_openssh.clone();
        fleet.authorize(&d.servers[0], k, &[], &line).unwrap();
        fleet.authorize(&d.servers[0], k, &[], &line).unwrap();
        assert_eq!(fleet.lines("10.0.0.0").len(), 1);
    }

    #[test]
    fn works_with_high_concurrency_and_many_servers() {
        let (mut d, old_id) = setup(200);
        let fleet = MockFleet::with_servers(&d);
        let mut opts = RotateOptions::new(9);
        opts.concurrency = 32;
        let (r, saves) = run(&mut d, &old_id, &fleet, &opts);
        let r = r.unwrap();
        assert_eq!(r.rotated(), 200);
        assert!(r.is_clean());
        assert!(saves >= 200, "vault persisted after each server");
        let names: Vec<_> = r.servers.iter().map(|s| s.server_name.clone()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "deterministic report order");
    }

    #[test]
    fn persist_failure_stops_further_work_and_reports_error() {
        let (mut d, old_id) = setup(10);
        let fleet = MockFleet::with_servers(&d);
        let mut calls = 0;
        let mut opts = RotateOptions::new(9);
        opts.concurrency = 1;
        let r = rotate_key(&mut d, &old_id, &fleet, &opts, &mut |_| {
            calls += 1;
            if calls >= 3 { Err(Error::Io(std::io::Error::other("disk full"))) } else { Ok(()) }
        });
        assert!(r.is_err());
        // with a single worker, nothing beyond the failing save was started
        let touched = fleet.log.lock().unwrap().iter().filter(|l| l.starts_with("authorize")).count();
        assert!(touched <= 3, "stopped early, touched {touched}");
    }

    #[test]
    fn refuses_retired_old_key_and_unknown_inputs() {
        let (mut d, old_id) = setup(1);
        let fleet = MockFleet::with_servers(&d);
        assert!(run(&mut d, "nope", &fleet, &RotateOptions::new(1)).0.is_err());
        d.keys[0].retired_at = Some(1);
        assert!(run(&mut d, &old_id, &fleet, &RotateOptions::new(1)).0.is_err());
    }

    #[test]
    fn a_temporary_certificate_login_is_never_rotated() {
        let (mut d, old_id) = setup(2);
        d.keys[0].kind = crate::model::CredKind::Cert;
        let fleet = MockFleet::with_servers(&d);
        let err = run(&mut d, &old_id, &fleet, &RotateOptions::new(1)).0.unwrap_err().to_string();
        assert!(err.contains("certificate"), "{err}");
        assert!(fleet.log.lock().unwrap().is_empty(), "nothing was touched on any server");
    }
}
