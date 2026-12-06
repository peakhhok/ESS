//! Login lockout: slow down guessing without a clock inside (unix seconds are passed in).
//!
//! Rules (`docs/ORG_DESIGN.md`):
//! * The 5th failure in a row locks the name for 5 minutes. Every further failure doubles the
//!   lock (10 min, 20 min, 40 min), never more than 1 hour.
//! * The failure counter decays to zero after 1 hour without a failure (counted from the end of
//!   the lock, if one was active).
//! * A successful login resets everything.
//!
//! [`LockoutState`] is the per-name record; [`Lockouts`] is a small map keyed by lowercase user
//! name that the caller can keep in memory or persist. Names that do not exist are tracked too
//! (so "no such user" and "wrong password" behave the same) but are capped, so a flood of random
//! user names cannot grow the map without bound.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// Failures that are allowed before the first lock.
pub const FREE_ATTEMPTS: u32 = 5;
/// First lock duration in seconds (5 minutes).
pub const BASE_LOCK_SECS: u64 = 5 * 60;
/// Longest lock in seconds (1 hour).
pub const MAX_LOCK_SECS: u64 = 60 * 60;
/// Seconds without a failure after which the counter starts over.
pub const DECAY_SECS: u64 = 60 * 60;
/// How many names that are not real users are tracked at once.
pub const MAX_UNKNOWN_NAMES: usize = 1000;
/// Names are cut to this many bytes (on a character boundary) for use as a map key.
pub const MAX_NAME_BYTES: usize = 64;

/// Returned by [`check`] while a name is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("로그인 시도가 너무 많습니다. {retry_after_secs}초 뒤에 다시 시도하세요")]
pub struct Locked {
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutState {
    /// Consecutive failures counted so far.
    pub failures: u32,
    /// Unix time until which logins are refused (0 = not locked). Refused while `now < locked_until`.
    pub locked_until: u64,
    /// Unix time of the latest failure, for decay.
    pub last_failure: u64,
}

impl LockoutState {
    /// True when this record carries no information any more (no failures left after decay and no
    /// active lock), so it can be dropped.
    pub fn is_idle(&self, now: u64) -> bool {
        self.locked_until <= now && (self.failures == 0 || decayed(self, now))
    }
}

/// The counter starts over once [`DECAY_SECS`] have passed since the later of the last failure and
/// the end of the lock it caused. Measuring from the lock's end (not only the last failure) means
/// the 1-hour maximum lock cannot expire at the very second the counter resets, which would hand a
/// patient guesser a fresh run of attempts every hour.
fn decayed(state: &LockoutState, now: u64) -> bool {
    now.saturating_sub(state.last_failure.max(state.locked_until)) >= DECAY_SECS
}

/// Is a login for this state allowed at `now`? The lock ends exactly at `locked_until`:
/// at that second the login is allowed again.
pub fn check(state: &LockoutState, now: u64) -> Result<(), Locked> {
    if now < state.locked_until {
        Err(Locked {
            retry_after_secs: state.locked_until - now,
        })
    } else {
        Ok(())
    }
}

/// Lock length after `failures` consecutive failures: 0 below the threshold, then 5 min doubling
/// per extra failure, capped at 1 hour.
fn lock_secs(failures: u32) -> u64 {
    if failures < FREE_ATTEMPTS {
        return 0;
    }
    let doublings = (failures - FREE_ATTEMPTS).min(16);
    (BASE_LOCK_SECS << doublings).min(MAX_LOCK_SECS)
}

/// Record a failed login at `now`. The caller should have called [`check`] first and not tried
/// the password while locked; if it did anyway the failure still counts and the lock is recomputed
/// from `now`, never shortened.
pub fn register_failure(state: &mut LockoutState, now: u64) {
    if state.failures > 0 && decayed(state, now) {
        state.failures = 0;
    }
    state.failures = state.failures.saturating_add(1);
    state.last_failure = now;
    let lock = lock_secs(state.failures);
    if lock > 0 {
        state.locked_until = state.locked_until.max(now.saturating_add(lock));
    }
}

/// Record a successful login: forget all failures and any lock.
pub fn register_success(state: &mut LockoutState) {
    *state = LockoutState::default();
}

/// Lockout records for many names. Keys are lowercase user names.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Lockouts {
    entries: HashMap<String, Entry>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Entry {
    state: LockoutState,
    /// False for names that do not belong to a real user.
    known: bool,
}

fn key(name: &str) -> String {
    let lower = name.to_lowercase();
    if lower.len() <= MAX_NAME_BYTES {
        return lower;
    }
    let mut end = MAX_NAME_BYTES;
    while !lower.is_char_boundary(end) {
        end -= 1;
    }
    lower[..end].to_string()
}

impl Lockouts {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of tracked names.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Is a login attempt for `name` allowed at `now`? Untracked names are allowed.
    pub fn check(&self, name: &str, now: u64) -> Result<(), Locked> {
        match self.entries.get(&key(name)) {
            Some(e) => check(&e.state, now),
            None => Ok(()),
        }
    }

    /// Record a failed login for `name`. `known` says whether `name` is a real user; pass `false`
    /// for names that do not exist so they are tracked (and locked) the same way but under the
    /// [`MAX_UNKNOWN_NAMES`] cap. When that cap is reached, expired records are dropped first and
    /// then the unknown name whose last failure is oldest, so a flood never evicts a real user.
    pub fn fail(&mut self, name: &str, now: u64, known: bool) {
        let k = key(name);
        if !self.entries.contains_key(&k) && !known {
            self.make_room_for_unknown(now);
        }
        let e = self.entries.entry(k).or_insert(Entry {
            state: LockoutState::default(),
            known,
        });
        // A name can become real later (user created); never demote a known entry.
        e.known |= known;
        register_failure(&mut e.state, now);
    }

    /// Successful login: forget the name.
    pub fn success(&mut self, name: &str) {
        self.entries.remove(&key(name));
    }

    /// Drop records that no longer matter. Cheap enough to call occasionally.
    pub fn prune(&mut self, now: u64) {
        self.entries.retain(|_, e| !e.state.is_idle(now));
    }

    fn make_room_for_unknown(&mut self, now: u64) {
        let unknown = |m: &HashMap<String, Entry>| m.values().filter(|e| !e.known).count();
        if unknown(&self.entries) < MAX_UNKNOWN_NAMES {
            return;
        }
        self.prune(now);
        if unknown(&self.entries) < MAX_UNKNOWN_NAMES {
            return;
        }
        // Still full of active records: evict the unknown name that failed longest ago.
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| !e.known)
            .min_by_key(|(k, e)| (e.state.last_failure, (*k).clone()))
            .map(|(k, _)| k.clone());
        if let Some(v) = victim {
            self.entries.remove(&v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail_n(s: &mut LockoutState, n: u32, now: u64) {
        for _ in 0..n {
            register_failure(s, now);
        }
    }

    #[test]
    fn four_failures_do_not_lock() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 4, 1000);
        assert_eq!(check(&s, 1000), Ok(()));
        assert_eq!(s.locked_until, 0);
    }

    #[test]
    fn fifth_failure_locks_for_five_minutes() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 5, 1000);
        assert_eq!(s.failures, 5);
        assert_eq!(s.locked_until, 1300);
        assert_eq!(
            check(&s, 1000),
            Err(Locked {
                retry_after_secs: 300
            })
        );
        assert_eq!(
            check(&s, 1299),
            Err(Locked {
                retry_after_secs: 1
            })
        );
    }

    #[test]
    fn lock_expires_exactly_at_locked_until() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 5, 1000);
        assert!(check(&s, 1299).is_err());
        assert_eq!(check(&s, 1300), Ok(()));
        assert_eq!(check(&s, 1301), Ok(()));
    }

    #[test]
    fn further_failures_double_up_to_one_hour() {
        let mut s = LockoutState::default();
        let mut now = 10_000;
        let mut got = Vec::new();
        for _ in 0..9 {
            register_failure(&mut s, now);
            got.push(s.locked_until.saturating_sub(now));
            now = now.max(s.locked_until); // wait the lock out, then fail again right away
        }
        assert_eq!(got, vec![0, 0, 0, 0, 300, 600, 1200, 2400, 3600]);
        register_failure(&mut s, now);
        assert_eq!(s.locked_until - now, 3600);
        assert_eq!(s.failures, 10);
    }

    #[test]
    fn huge_failure_counts_do_not_overflow() {
        let mut s = LockoutState {
            failures: u32::MAX - 1,
            locked_until: 0,
            last_failure: 100,
        };
        register_failure(&mut s, 101);
        register_failure(&mut s, 102);
        assert_eq!(s.failures, u32::MAX);
        assert_eq!(s.locked_until, 102 + 3600);
        let mut t = LockoutState::default();
        register_failure(&mut t, u64::MAX);
        fail_n(&mut t, 10, u64::MAX);
        assert_eq!(t.locked_until, u64::MAX);
    }

    #[test]
    fn counter_decays_after_one_hour_without_failure() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 4, 1000);
        // 3599 s later: still counted, so this is failure number 5 and locks.
        let mut a = s;
        register_failure(&mut a, 1000 + 3599);
        assert_eq!(a.failures, 5);
        assert!(a.locked_until > 0);
        // Exactly one hour later: counter starts over, this is failure number 1.
        let mut b = s;
        register_failure(&mut b, 1000 + 3600);
        assert_eq!(b.failures, 1);
        assert_eq!(b.locked_until, 0);
    }

    #[test]
    fn decay_after_a_lock_has_expired() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 7, 0); // lock 1200 s
        assert_eq!(s.locked_until, 1200);
        // The hour is counted from the end of the lock (1200), so 4799 is too early...
        let mut early = s;
        register_failure(&mut early, 4799);
        assert_eq!(early.failures, 8);
        // ...and 4800 starts over.
        register_failure(&mut s, 4800);
        assert_eq!(s.failures, 1);
        assert_eq!(check(&s, 4800), Ok(()));
    }

    #[test]
    fn lock_is_never_shortened_by_a_later_failure() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 8, 0); // 2400 s lock
        let until = s.locked_until;
        register_failure(&mut s, 1); // attempted while locked, counts as failure 9 -> 3600 s
        assert!(s.locked_until >= until);
    }

    #[test]
    fn success_resets_everything() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 6, 500);
        register_success(&mut s);
        assert_eq!(s, LockoutState::default());
        assert_eq!(check(&s, 500), Ok(()));
        fail_n(&mut s, 4, 600);
        assert_eq!(check(&s, 600), Ok(()));
    }

    #[test]
    fn clock_going_backwards_does_not_panic() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 5, 10_000);
        assert_eq!(
            check(&s, 5),
            Err(Locked {
                retry_after_secs: 10_300 - 5
            })
        );
        register_failure(&mut s, 5);
        assert_eq!(s.failures, 6);
    }

    #[test]
    fn state_serde_roundtrip() {
        let mut s = LockoutState::default();
        fail_n(&mut s, 5, 42);
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<LockoutState>(&j).unwrap(), s);
        assert_eq!(j, r#"{"failures":5,"locked_until":342,"last_failure":42}"#);
    }

    #[test]
    fn locked_error_message_is_korean_and_has_seconds() {
        assert!(Locked {
            retry_after_secs: 42
        }
        .to_string()
        .contains("42초"));
    }

    #[test]
    fn map_is_case_insensitive_and_per_name() {
        let mut l = Lockouts::new();
        for _ in 0..5 {
            l.fail("Alice", 100, true);
        }
        assert!(l.check("alice", 100).is_err());
        assert!(l.check("ALICE", 399).is_err());
        assert_eq!(l.check("ALICE", 400), Ok(()));
        assert_eq!(l.check("bob", 100), Ok(()));
        l.success("aLiCe");
        assert_eq!(l.check("alice", 100), Ok(()));
        assert!(l.is_empty());
    }

    #[test]
    fn unknown_names_lock_like_known_ones() {
        let mut l = Lockouts::new();
        for _ in 0..5 {
            l.fail("nosuchuser", 0, false);
        }
        assert_eq!(
            l.check("nosuchuser", 10),
            Err(Locked {
                retry_after_secs: 290
            })
        );
    }

    #[test]
    fn unknown_name_flood_is_capped_and_never_evicts_known_names() {
        let mut l = Lockouts::new();
        for _ in 0..5 {
            l.fail("alice", 1, true);
        }
        for i in 0..(MAX_UNKNOWN_NAMES * 3) {
            l.fail(&format!("rnd{i}"), 10 + i as u64, false);
        }
        assert_eq!(l.len(), MAX_UNKNOWN_NAMES + 1);
        assert!(
            l.check("alice", 2).is_err(),
            "real user's lock survived the flood"
        );
        // The oldest random names were evicted, the newest are tracked.
        let newest = format!("rnd{}", MAX_UNKNOWN_NAMES * 3 - 1);
        for _ in 0..5 {
            l.fail(&newest, 1_000_000, false);
        }
        assert!(l.check(&newest, 1_000_000).is_err());
    }

    #[test]
    fn expired_records_are_dropped_before_evicting_active_ones() {
        let mut l = Lockouts::new();
        for i in 0..MAX_UNKNOWN_NAMES {
            l.fail(&format!("old{i}"), 0, false);
        }
        // Two hours later the old single failures have decayed; a new unknown name prunes them.
        l.fail("fresh", 7200, false);
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn known_flag_is_never_demoted() {
        let mut l = Lockouts::new();
        l.fail("carol", 0, false);
        l.fail("carol", 1, true);
        l.fail("carol", 2, false);
        for i in 0..MAX_UNKNOWN_NAMES * 2 {
            l.fail(&format!("x{i}"), 3 + i as u64, false);
        }
        assert!(l.entries.contains_key("carol"));
    }

    #[test]
    fn long_names_are_truncated_on_a_char_boundary() {
        let mut l = Lockouts::new();
        let long = "가".repeat(100); // 300 bytes
        l.fail(&long, 0, false);
        assert_eq!(l.len(), 1);
        let k = l.entries.keys().next().unwrap();
        assert!(k.len() <= MAX_NAME_BYTES && k.chars().all(|c| c == '가'));
        assert!(key(&"a".repeat(1000)).len() == MAX_NAME_BYTES);
    }

    #[test]
    fn prune_removes_only_idle_records() {
        let mut l = Lockouts::new();
        l.fail("a", 0, true); // 1 failure, decays at 3600
        for _ in 0..6 {
            l.fail("b", 3000, true); // locked until 3000 + 600
        }
        l.prune(3599);
        assert_eq!(l.len(), 2);
        l.prune(3600); // a decayed; b's lock just ended but its counter has not decayed yet
        assert!(!l.entries.contains_key("a"));
        assert!(l.entries.contains_key("b"));
        l.prune(3600 + 3599);
        assert_eq!(l.len(), 1);
        l.prune(3600 + 3600); // an hour after b's lock ended
        assert!(l.is_empty());
    }

    #[test]
    fn lockouts_serde_roundtrip() {
        let mut l = Lockouts::new();
        for _ in 0..5 {
            l.fail("alice", 7, true);
        }
        let j = serde_json::to_string(&l).unwrap();
        let back: Lockouts = serde_json::from_str(&j).unwrap();
        assert!(back.check("alice", 8).is_err());
    }
}
