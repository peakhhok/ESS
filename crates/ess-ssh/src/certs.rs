//! 인증서 만료 점검: the TLS certificates a server keeps in files, and those it is serving on its own ports, with the day
//! each one runs out. Read-only. Only the public certificate is ever read (`BEGIN CERTIFICATE`); a private key is never opened.

use crate::ops::{exec, Ran};
use crate::sshd::Admin;
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::time::Duration;

/// One certificate found on the server.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CertInfo {
    /// Where it was found: a file path, or `포트 443 (서버가 내놓는 인증서)`.
    pub source: String,
    /// `file` or `port`.
    pub kind: String,
    pub subject: String,
    pub issuer: String,
    /// Names it is valid for (the subject name first), at most a handful.
    pub names: Vec<String>,
    /// Last valid second (unix time); `None` when the date could not be read.
    pub expires: Option<i64>,
    /// Whole days from `now` to `expires` (negative = already expired).
    pub days_left: Option<i64>,
    /// The issuer is the subject: nobody vouches for it but itself.
    pub self_signed: bool,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct CertsReport {
    pub certs: Vec<CertInfo>,
    /// Administrator rights were used (the folders of the usual certificate programs are readable only with them).
    pub privileged: bool,
    /// `openssl` is on the server.
    pub openssl: bool,
    /// The server's own clock (unix time), so the day count does not depend on this PC's clock.
    pub server_now: i64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertsOutcome {
    pub report: CertsReport,
    pub admin: Option<Admin>,
}

/// Where certificates are usually kept. Every path is only read.
const SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/bin"
echo "ESS_NOW=$(date +%s 2>/dev/null)"
if ! command -v openssl >/dev/null 2>&1; then echo ESS_NO_OPENSSL; echo ESS_END; exit 0; fi
tmp=$(mktemp 2>/dev/null || echo /tmp/.ess_certs.$$)
{
  for d in /etc/letsencrypt/live /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /etc/postfix /etc/dovecot /etc/openvpn /etc/pki/tls /etc/ssl /etc/mosquitto /etc/grafana /etc/gitlab/ssl /etc/pve /opt; do
    [ -d "$d" ] && find "$d" -maxdepth 5 \( -type f -o -type l \) \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' \) 2>/dev/null
  done
  grep -rhsE '^[[:space:]]*(ssl_certificate|SSLCertificateFile|SSLCertificateChainFile)[[:space:]]+' /etc/nginx /etc/apache2 /etc/httpd 2>/dev/null | sed -E 's/^[[:space:]]*[^[:space:]]+[[:space:]]+([^[:space:]]+).*/\1/' | tr -d "\";'"
} 2>/dev/null | sort -u | head -n 400 > "$tmp"
while IFS= read -r f; do
  case "$f" in /etc/ssl/certs/*|/usr/share/ca-certificates/*|/etc/pki/ca-trust/*|/etc/pki/tls/certs/ca-bundle*|/etc/pki/tls/cert.pem|/etc/ssl/cert.pem|*/ca-certificates.crt|*/ca-bundle.crt) continue ;; esac
  [ -f "$f" ] && [ -r "$f" ] || continue
  n=$(grep -c 'BEGIN CERTIFICATE' "$f" 2>/dev/null)
  [ "${n:-0}" -ge 1 ] 2>/dev/null && [ "$n" -le 12 ] || continue
  echo "ESS_FILE	$f"
  openssl x509 -noout -enddate -subject -issuer -ext subjectAltName -in "$f" 2>/dev/null || openssl x509 -noout -enddate -subject -issuer -in "$f" 2>/dev/null
  echo ESS_ONE
done < "$tmp"
rm -f "$tmp"
if timeout 1 true >/dev/null 2>&1; then TS="timeout 6"; elif timeout -t 1 true >/dev/null 2>&1; then TS="timeout -t 6"; else TS=; fi
for p in 443 8443 9443 993 995 465 636 5986; do
  if (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -qE "[:.]$p[[:space:]]"; then
    echo "ESS_PORT	$p"
    echo | $TS openssl s_client -connect 127.0.0.1:$p -servername localhost 2>/dev/null | openssl x509 -noout -enddate -subject -issuer -ext subjectAltName 2>/dev/null
    echo ESS_ONE
  fi
done
echo ESS_END
"#;

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Days since 1970-01-01 of a calendar date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `notAfter=Dec 31 23:59:59 2026 GMT` → unix time.
pub fn parse_enddate(line: &str) -> Option<i64> {
    let v = line.trim().strip_prefix("notAfter=")?.trim();
    let mut it = v.split_whitespace();
    let mon = it.next()?;
    let day: i64 = it.next()?.parse().ok()?;
    let time = it.next()?;
    let year: i64 = it.next()?.parse().ok()?;
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))? as i64 + 1;
    let mut t = time.split(':');
    let (h, mi, s): (i64, i64, i64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?, t.next()?.parse().ok()?);
    if !(1..=31).contains(&day) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(year, m, day) * 86400 + h * 3600 + mi * 60 + s)
}

/// The common name of an `openssl` subject line, in either of its spellings (`CN = x`, `/CN=x`, `CN=x,`); otherwise the whole line.
pub fn common_name(line: &str) -> String {
    let body = line.trim().split_once('=').map(|(_, v)| v.trim()).unwrap_or(line.trim());
    let pos = body.find("CN =").map(|p| p + 4).or_else(|| body.find("CN=").map(|p| p + 3));
    let v = match pos {
        Some(p) => body[p..].split([',', '/']).next().unwrap_or("").trim(),
        None => body,
    };
    v.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn names_of(sans: &str) -> Vec<String> {
    sans.split(',')
        .filter_map(|p| p.trim().strip_prefix("DNS:").or_else(|| p.trim().strip_prefix("IP Address:")))
        .map(|s| s.trim().chars().filter(|c| !c.is_control()).take(120).collect::<String>())
        .filter(|s| !s.is_empty())
        .take(8)
        .collect()
}

fn one(block: &[&str], source: String, kind: &str, now: i64) -> Option<CertInfo> {
    let mut expires = None;
    let (mut subject, mut issuer, mut names) = (String::new(), String::new(), Vec::new());
    let mut san_next = false;
    for l in block {
        let t = l.trim();
        if let Some(_v) = t.strip_prefix("notAfter=") {
            expires = parse_enddate(t);
        } else if t.starts_with("subject=") {
            subject = common_name(t);
            san_next = false;
        } else if t.starts_with("issuer=") {
            issuer = common_name(t);
            san_next = false;
        } else if t.starts_with("X509v3 Subject Alternative Name") {
            san_next = true;
        } else if san_next {
            names = names_of(t);
            san_next = false;
        }
    }
    if expires.is_none() && subject.is_empty() {
        return None;
    }
    if !subject.is_empty() && !names.contains(&subject) && !subject.contains(' ') {
        names.insert(0, subject.clone());
    }
    Some(CertInfo {
        self_signed: !subject.is_empty() && subject == issuer,
        days_left: expires.map(|e| (e - now).div_euclid(86400)),
        source, kind: kind.to_string(), subject, issuer, names, expires,
    })
}

pub fn parse_certs(out: &str, privileged: bool) -> CertsReport {
    let mut r = CertsReport { privileged, openssl: true, ..Default::default() };
    let mut now = 0i64;
    for l in out.lines() {
        if let Some(v) = l.strip_prefix("ESS_NOW=") {
            now = v.trim().parse().unwrap_or(0);
        }
    }
    if out.lines().any(|l| l.trim() == "ESS_NO_OPENSSL") {
        r.openssl = false;
        r.server_now = now;
        r.note = Some("서버에 openssl 이 없어 인증서를 읽지 못했습니다.".into());
        return r;
    }
    let mut cur: Option<(String, &str)> = None;
    let mut block: Vec<&str> = vec![];
    for l in out.lines() {
        if let Some(p) = l.strip_prefix("ESS_FILE\t") {
            cur = Some((p.trim().chars().take(300).collect(), "file"));
            block.clear();
        } else if let Some(p) = l.strip_prefix("ESS_PORT\t") {
            cur = Some((format!("포트 {} (서버가 내놓는 인증서)", p.trim().chars().take(6).collect::<String>()), "port"));
            block.clear();
        } else if l.trim() == "ESS_ONE" {
            if let Some((src, kind)) = cur.take() {
                if let Some(c) = one(&block, src, kind, now) {
                    r.certs.push(c);
                }
            }
            block.clear();
        } else if cur.is_some() {
            block.push(l);
        }
    }
    r.server_now = now;
    // the soonest first; those without a readable date last
    r.certs.sort_by_key(|c| (c.expires.is_none(), c.expires.unwrap_or(0), c.source.clone()));
    r.certs.dedup_by(|a, b| a.kind == b.kind && a.source == b.source);
    r
}

fn no_admin(a: Admin) -> CertsOutcome {
    CertsOutcome {
        report: CertsReport { openssl: true, note: Some(crate::sshd::admin_text(&a)), ..Default::default() },
        admin: Some(a),
    }
}

/// Read the certificates of a server. With `as_admin` the folders only root can open (Let's Encrypt, private TLS folders) are read too.
pub async fn certs_list(server: &Server, key: &KeyEntry, via: &[Hop], sudo: Option<&str>, as_admin: bool, timeouts: Timeouts) -> Result<CertsOutcome> {
    let t = Duration::from_secs(60).max(timeouts.command);
    if as_admin {
        match exec(server, key, via, sudo, true, SCRIPT, t, timeouts).await? {
            Ran::Out(o) => return Ok(CertsOutcome { report: parse_certs(&o, true), admin: Some(if server.user == "root" { Admin::Root } else { Admin::Sudo }) }),
            Ran::NoAdmin(a) => {
                return Ok(match exec(server, key, via, None, false, SCRIPT, t, timeouts).await? {
                    Ran::Out(o) => CertsOutcome { report: parse_certs(&o, false), admin: Some(a) },
                    Ran::NoAdmin(a) => no_admin(a),
                });
            }
        }
    }
    Ok(match exec(server, key, via, None, false, SCRIPT, t, timeouts).await? {
        Ran::Out(o) => CertsOutcome { report: parse_certs(&o, false), admin: None },
        Ran::NoAdmin(a) => no_admin(a),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_date_is_read_into_unix_time() {
        assert_eq!(parse_enddate("notAfter=Jan  1 00:00:00 1970 GMT"), Some(0));
        assert_eq!(parse_enddate("notAfter=Dec 31 23:59:59 2026 GMT"), Some(1_798_761_599));
        assert_eq!(parse_enddate("notAfter=Feb 29 12:00:00 2028 GMT"), Some(1_835_438_400));
        assert_eq!(parse_enddate("notAfter=Smarch 3 00:00:00 2026 GMT"), None);
        assert_eq!(parse_enddate("garbage"), None);
        assert_eq!(parse_enddate("notAfter=Dec 32 00:00:00 2026 GMT"), None);
    }

    #[test]
    fn a_common_name_is_found_in_either_openssl_spelling() {
        assert_eq!(common_name("subject=CN = example.com"), "example.com");
        assert_eq!(common_name("subject=C = KR, O = Acme, CN = www.acme.kr"), "www.acme.kr");
        assert_eq!(common_name("subject= /C=KR/O=Acme/CN=old.acme.kr"), "old.acme.kr");
        assert_eq!(common_name("issuer=C = US, O = Let's Encrypt, CN = R3"), "R3");
        assert_eq!(common_name("subject=O = NoCommonName"), "O = NoCommonName");
    }

    const SAMPLE: &str = "ESS_NOW=1798675200\n\
ESS_FILE\t/etc/letsencrypt/live/a.kr/cert.pem\n\
notAfter=Jan 15 00:00:00 2027 GMT\n\
subject=CN = a.kr\n\
issuer=C = US, O = Let's Encrypt, CN = R3\n\
X509v3 Subject Alternative Name: \n\
    DNS:a.kr, DNS:www.a.kr\n\
ESS_ONE\n\
ESS_FILE\t/etc/nginx/old.crt\n\
notAfter=Nov  2 10:00:00 2026 GMT\n\
subject=CN = old.local\n\
issuer=CN = old.local\n\
ESS_ONE\n\
ESS_FILE\t/etc/ssl/broken.pem\n\
ESS_ONE\n\
ESS_PORT\t443\n\
notAfter=Mar  1 00:00:00 2027 GMT\n\
subject=CN = a.kr\n\
issuer=CN = R3\n\
ESS_ONE\n\
ESS_END\n";

    #[test]
    fn certificates_are_listed_soonest_first_with_the_days_left() {
        let r = parse_certs(SAMPLE, true);
        assert_eq!(r.server_now, 1_798_675_200);
        let src: Vec<_> = r.certs.iter().map(|c| c.source.as_str()).collect();
        assert_eq!(src, ["/etc/nginx/old.crt", "/etc/letsencrypt/live/a.kr/cert.pem", "포트 443 (서버가 내놓는 인증서)"], "unreadable ones are left out, the nearest date is first");
        let old = &r.certs[0];
        assert_eq!((old.subject.as_str(), old.self_signed, old.days_left), ("old.local", true, Some(-59)), "already out of date");
        let le = &r.certs[1];
        assert_eq!((le.issuer.as_str(), le.self_signed, le.days_left), ("R3", false, Some(15)), "{le:?}");
        assert_eq!(le.names, ["a.kr", "www.a.kr"]);
        assert_eq!(r.certs[2].kind, "port");
    }

    #[test]
    fn a_server_without_openssl_is_said_so() {
        let r = parse_certs("ESS_NOW=1\nESS_NO_OPENSSL\nESS_END\n", false);
        assert!(!r.openssl && r.certs.is_empty() && r.note.as_deref().is_some_and(|n| n.contains("openssl")));
    }

    #[cfg(unix)]
    #[test]
    fn the_script_is_valid_shell_and_never_opens_a_key() {
        let d = std::env::temp_dir().join(format!("ess-certs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("s.sh");
        std::fs::write(&f, SCRIPT).unwrap();
        let ok = std::process::Command::new("sh").arg("-n").arg(&f).status().unwrap().success();
        let _ = std::fs::remove_dir_all(&d);
        assert!(ok, "sh -n");
        assert!(!SCRIPT.contains("PRIVATE KEY") && !SCRIPT.contains("-key"), "a private key is never read");
    }
}
