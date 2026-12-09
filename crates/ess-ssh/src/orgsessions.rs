//! Organization feature: who logged in to a target server with a certificate of the organization, and when.
//!
//! The server's own record is the source of truth: sshd writes one line per login that names the
//! certificate (`ID <key id> (serial N) CA <alg> SHA256:<ca fingerprint>`), and one when the connection ends.
//! This reads those lines (read-only, as root, from the journal or the auth log) and pairs them up. Nothing
//! here knows about members: the caller filters by the organization's CA fingerprint.

use crate::conn::connect;
use crate::sshd::{admin_text, has, run_root, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::collections::HashMap;

/// One certificate login seen in the server's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrgSession {
    /// Unix time of the login.
    pub at: u64,
    /// Unix time the connection ended, when the log shows it.
    pub ended_at: Option<u64>,
    /// The account on the server.
    pub account: String,
    /// The address the connection came from.
    pub from: String,
    pub key_id: String,
    pub serial: Option<u64>,
    /// Fingerprint of the CA that signed the certificate (`SHA256:...`).
    pub ca: String,
}

/// The shell part: print the clock and zone, then the sshd lines about logins and endings of the last `days` days
/// from the journal (as unix time) or, without one, from the auth log files.
fn payload(days: u32) -> String {
    format!(
        r#"echo "ESS_NOW $(date +%s)"
echo "ESS_TZ $(date +%z)"
pat='Accepted publickey|Disconnected from user|Connection closed by authenticated user|session closed for user'
n=0
if command -v journalctl >/dev/null 2>&1; then
  out=$(journalctl -t sshd -t sshd-session --since "{days} days ago" --no-pager -o short-unix 2>/dev/null | grep -E "$pat" | tail -n 20000)
  if [ -n "$out" ]; then printf '%s\n' "$out" | sed 's/^/ESS_L /'; n=1; fi
fi
if [ "$n" = 0 ]; then
  for f in /var/log/auth.log.1 /var/log/auth.log /var/log/secure.1 /var/log/secure; do
    [ -r "$f" ] || continue
    grep -E "$pat" "$f" 2>/dev/null | grep -E ' sshd(-session)?\[' | tail -n 20000 | sed 's/^/ESS_L /'
  done
fi
echo ESS_SESSIONS_DONE
"#
    )
}

/// Read the certificate logins of the last `days` days (1..=90) from `server`'s log, newest first.
pub async fn org_sessions(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, days: u32, timeouts: Timeouts) -> Result<Vec<OrgSession>> {
    let days = days.clamp(1, 90);
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload(days), sudo_password, timeouts.command.max(std::time::Duration::from_secs(60))).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if !has(&out, "ESS_SESSIONS_DONE") {
        return Err(Error::Remote("서버의 답을 이해하지 못했습니다".into()));
    }
    Ok(parse(&out))
}

/// Pair up the logins and endings in `out` (the output of [`payload`]).
pub(crate) fn parse(out: &str) -> Vec<OrgSession> {
    let mut now = 0u64;
    let mut tz = 0i64;
    for l in out.lines() {
        if let Some(v) = l.trim().strip_prefix("ESS_NOW ") {
            now = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.trim().strip_prefix("ESS_TZ ") {
            tz = parse_offset(v.trim()).unwrap_or(0);
        }
    }
    // (pid, index into `sessions`) of the logins still open, so the ending of that connection can be matched
    let mut open: HashMap<String, usize> = HashMap::new();
    let mut sessions: Vec<OrgSession> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in out.lines().filter_map(|l| l.strip_prefix("ESS_L ")) {
        let Some((at, pid, msg)) = split_line(line, now, tz) else { continue };
        if !seen.insert(format!("{at} {pid} {msg}")) {
            continue; // the same line from the journal and from the file
        }
        if let Some(rest) = msg.strip_prefix("Accepted publickey for ") {
            if let Some(s) = login(at, rest) {
                sessions.push(s);
                open.insert(pid, sessions.len() - 1);
            }
        } else if msg.starts_with("Disconnected from user ") || msg.starts_with("Connection closed by authenticated user ") || msg.starts_with("pam_unix(sshd:session): session closed for user ") {
            if let Some(i) = open.remove(&pid) {
                sessions[i].ended_at = Some(at.max(sessions[i].at));
            }
        }
    }
    sessions.sort_by_key(|s| std::cmp::Reverse(s.at));
    sessions
}

/// `<user> from <ip> port <p> ssh2: ED25519-CERT SHA256:<key> ID <id> (serial <n>) CA ED25519 SHA256:<ca>`; only
/// logins with a certificate are kept.
fn login(at: u64, rest: &str) -> Option<OrgSession> {
    let (account, rest) = rest.split_once(" from ")?;
    let (from, rest) = rest.split_once(" port ")?;
    let (_, cert) = rest.split_once(": ")?;
    let mut it = cert.split_whitespace();
    let alg = it.next()?;
    if !alg.ends_with("-CERT") {
        return None;
    }
    let after_id = cert.split_once(" ID ")?.1;
    let (key_id, tail) = after_id.rsplit_once(" (serial ")?;
    let (serial, tail) = tail.split_once(')')?;
    let ca = tail.split_once(" CA ")?.1.split_whitespace().nth(1)?.to_string();
    Some(OrgSession { at, ended_at: None, account: account.trim().to_string(), from: from.trim().to_string(), key_id: key_id.trim().to_string(), serial: serial.trim().parse().ok(), ca })
}

/// A log line `<time> <host> <prog>[<pid>]: <message>` -> (unix time, pid, message).
fn split_line(line: &str, now: u64, tz: i64) -> Option<(u64, String, &str)> {
    let line = line.trim_start();
    let (at, rest) = if let Some((first, rest)) = line.split_once(' ') {
        if let Ok(f) = first.parse::<f64>() {
            (f as u64, rest)
        } else if first.len() >= 19 && first.as_bytes().get(10) == Some(&b'T') {
            (parse_iso(first)?, rest)
        } else {
            // classic syslog: "Dec  9 10:11:12 host ..."
            let mut it = line.split_whitespace();
            let (mon, day, hms) = (it.next()?, it.next()?, it.next()?);
            let at = parse_classic(mon, day, hms, now, tz)?;
            let skip = line.find(hms)? + hms.len();
            (at, line[skip..].trim_start())
        }
    } else {
        return None;
    };
    let (_host, rest) = rest.split_once(' ')?;
    let (tag, msg) = rest.split_once(": ")?;
    let (prog, pid) = tag.split_once('[')?;
    if !prog.starts_with("sshd") {
        return None;
    }
    Some((at, pid.trim_end_matches(']').to_string(), msg.trim()))
}

fn parse_offset(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 5 || !(b[0] == b'+' || b[0] == b'-') {
        return None;
    }
    let h: i64 = s[1..3].parse().ok()?;
    let m: i64 = s[3..5].parse().ok()?;
    let v = h * 3600 + m * 60;
    Some(if b[0] == b'-' { -v } else { v })
}

/// Days since 1970-01-01 of a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `2026-12-09T10:11:12[.ffffff][Z|+09:00|+0900]`
fn parse_iso(s: &str) -> Option<u64> {
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let h: i64 = s.get(11..13)?.parse().ok()?;
    let mi: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let off = match rest {
        "" | "Z" => 0,
        r => {
            let digits: String = r[1..].chars().filter(|c| *c != ':').collect();
            parse_offset(&format!("{}{}", &r[..1], digits))?
        }
    };
    let t = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + sec - off;
    u64::try_from(t).ok()
}

fn parse_classic(mon: &str, day: &str, hms: &str, now: u64, tz: i64) -> Option<u64> {
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mo = M.iter().position(|m| *m == mon)? as i64 + 1;
    let d: i64 = day.parse().ok()?;
    let mut p = hms.split(':');
    let (h, mi, s): (i64, i64, i64) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?);
    // The year is not in the line: this year, or the last one when that would be in the future.
    let this_year = 1970 + ((now as i64 + tz) / 86400) / 365; // close enough to pick the right neighbour below
    for y in [this_year + 1, this_year, this_year - 1] {
        let t = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - tz;
        if t <= now as i64 + 86400 && t > now as i64 - 400 * 86400 {
            return u64::try_from(t).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = "SHA256:abcCAfingerprint";

    fn sample(lines: &[&str]) -> String {
        let mut s = String::from("ESS_NOW 1765276800\nESS_TZ +0900\n");
        for l in lines {
            s.push_str("ESS_L ");
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("ESS_SESSIONS_DONE\n");
        s
    }

    #[test]
    fn logins_are_paired_with_their_ending_by_connection() {
        let out = sample(&[
            &format!("1765270000.100000 web sshd[2001]: Accepted publickey for alice from 10.0.0.5 port 50000 ssh2: ED25519-CERT SHA256:keyfp ID alice#7 (serial 7) CA ED25519 {CA}"),
            &format!("1765270100.000000 web sshd[2002]: Accepted publickey for bob from 10.0.0.6 port 50001 ssh2: ED25519-CERT SHA256:keyfp2 ID bob#8 (serial 8) CA ED25519 {CA}"),
            "1765271000.000000 web sshd[2001]: Disconnected from user alice 10.0.0.5 port 50000",
            "1765272000.000000 web sshd[2999]: Disconnected from user nobody 10.0.0.9 port 1",
        ]);
        let s = parse(&out);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].account, "bob", "newest first");
        assert_eq!(s[0].ended_at, None, "still open");
        assert_eq!((s[1].account.as_str(), s[1].from.as_str(), s[1].key_id.as_str(), s[1].serial), ("alice", "10.0.0.5", "alice#7", Some(7)));
        assert_eq!(s[1].ca, CA);
        assert_eq!((s[1].at, s[1].ended_at), (1765270000, Some(1765271000)));
    }

    #[test]
    fn only_certificate_logins_are_kept() {
        let out = sample(&["1765270000.0 web sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519 SHA256:plainkey"]);
        assert!(parse(&out).is_empty());
    }

    #[test]
    fn iso_and_classic_timestamps_and_the_same_line_twice() {
        let line = format!("Accepted publickey for alice from 10.0.0.5 port 5 ssh2: ED25519-CERT SHA256:k ID a#1 (serial 1) CA ED25519 {CA}");
        // 2025-12-09 17:00:00 +09:00 == 08:00 UTC == 1765267200
        let out = sample(&[
            &format!("2025-12-09T17:00:00.123456+09:00 web sshd-session[10]: {line}"),
            &format!("2025-12-09T17:00:00.123456+09:00 web sshd-session[10]: {line}"),
            "2025-12-09T17:05:00+09:00 web sshd-session[10]: pam_unix(sshd:session): session closed for user alice",
            &format!("Dec  9 17:10:00 web sshd[11]: {line}"),
        ]);
        let s = parse(&out);
        assert_eq!(s.len(), 2, "the duplicate is dropped: {s:?}");
        let iso = s.iter().find(|x| x.at == 1_765_267_200).expect("iso time");
        assert_eq!(iso.ended_at, Some(1_765_267_500));
        let classic = s.iter().find(|x| x.at == 1_765_267_800).expect("classic time uses the server's zone");
        assert_eq!(classic.ended_at, None);
    }

    #[test]
    fn a_login_line_that_is_cut_off_is_skipped() {
        let out = sample(&["1765270000.0 web sshd[1]: Accepted publickey for alice from 10.0.0.5 port 50000 ssh2: ED25519-CERT SHA256:k ID alice#7"]);
        assert!(parse(&out).is_empty());
    }
}
