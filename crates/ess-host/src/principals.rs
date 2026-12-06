//! What the target servers need so that the host's certificates map to the right accounts.
//!
//! Pure text generation and parsing, no I/O: the later sshd-change pipeline writes the results.
//! See `docs/ORG_DESIGN.md`, "실험 결과: SSH 인증서 로그인" (pitfalls 1, 2, 3, 5).
//!
//! * [`server_account_name`] - the account on a target server for an ESS user name.
//! * [`principals_file_content`] - the per-account `AuthorizedPrincipalsFile` (LF only).
//! * [`sshd_dropin_snippet`] - the two lines of `00-ess.conf`, plus where files go and with what mode.
//! * [`parse_accepted_line`], [`username_from_key_id`] - read the sshd INFO log line of a certificate login.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrincipalsError {
    #[error("사용자 이름이 올바르지 않습니다: {0:?} (영소문자로 시작하는 2~31자, 영소문자·숫자·_·- 만 가능)")]
    InvalidUsername(String),
    #[error("시스템 예약 이름은 서버 계정 이름으로 쓸 수 없습니다: {0}")]
    ReservedAccountName(String),
    #[error("경로가 올바르지 않습니다: {0:?} (절대 경로, 영문자·숫자·/ . _ - 만 가능, '..' 불가)")]
    InvalidPath(String),
}

pub type Result<T> = std::result::Result<T, PrincipalsError>;

/// Syntax rule for user names: `[a-z][a-z0-9_-]{1,30}`. This is the same rule `org` applies; it is
/// duplicated here on purpose so that this module and `ca` do not depend on `org`.
pub fn is_valid_username(name: &str) -> bool {
    let b = name.as_bytes();
    (2..=31).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Check the user name syntax, returning an error that names the offending text.
pub fn validate_username(name: &str) -> Result<()> {
    if is_valid_username(name) {
        Ok(())
    } else {
        Err(PrincipalsError::InvalidUsername(name.to_string()))
    }
}

/// Names of accounts that exist on typical Linux systems or that people would take for a privileged
/// one. ESS never creates (or hijacks) an account with one of these names. Sorted for binary search.
const RESERVED_ACCOUNT_NAMES: &[&str] = &[
    "adm",
    "admin",
    "administrator",
    "apache",
    "backup",
    "bin",
    "centos",
    "daemon",
    "debian",
    "docker",
    "ec2-user",
    "ftp",
    "games",
    "git",
    "gnats",
    "guest",
    "halt",
    "irc",
    "list",
    "lp",
    "mail",
    "man",
    "messagebus",
    "mysql",
    "news",
    "nginx",
    "nobody",
    "operator",
    "oracle",
    "pi",
    "postgres",
    "proxy",
    "root",
    "shutdown",
    "sshd",
    "support",
    "sync",
    "sys",
    "syslog",
    "systemd-network",
    "systemd-resolve",
    "test",
    "ubuntu",
    "user",
    "uucp",
    "vagrant",
    "www",
    "www-data",
];

/// Is `name` on the reserved list (exact match, names are lower case already)?
pub fn is_reserved_account_name(name: &str) -> bool {
    RESERVED_ACCOUNT_NAMES.binary_search(&name).is_ok()
}

/// The account on a target server that belongs to ESS user `username`: the same name (so the sshd
/// log reads `for alice`), after the syntax check, refusing reserved system names.
pub fn server_account_name(username: &str) -> Result<String> {
    validate_username(username)?;
    if is_reserved_account_name(username) {
        return Err(PrincipalsError::ReservedAccountName(username.to_string()));
    }
    Ok(username.to_string())
}

/// First line of every file ESS writes for sshd.
pub const MANAGED_HEADER: &str =
    "# Managed by ESS (EasySecureSSH). Manual changes are overwritten.";

/// Content of `<principals dir>/<account>`: the user names whose certificates may log in as that
/// account. LF line endings only (a CR would silently match nothing, see pitfall 1), a header, sorted,
/// without duplicates. Every name must pass [`validate_username`], which also rules out `\r`, spaces
/// and anything else sshd could misread. An empty list gives the header only (nobody gets in by
/// certificate, which is what revoking the last person means).
pub fn principals_file_content<I, S>(usernames: I) -> Result<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut names: Vec<String> = Vec::new();
    for n in usernames {
        let n = n.as_ref();
        validate_username(n)?;
        names.push(n.to_string());
    }
    names.sort();
    names.dedup();
    let mut out = String::from(MANAGED_HEADER);
    out.push('\n');
    for n in names {
        out.push_str(&n);
        out.push('\n');
    }
    debug_assert!(!out.contains('\r'));
    Ok(out)
}

/// Where ESS puts the CA public key on a target server (as in the design document).
pub const DEFAULT_CA_PUBLIC_KEY_PATH: &str = "/etc/ssh/ess_ca.pub";
/// Directory of per-account principals files.
pub const DEFAULT_PRINCIPALS_DIR: &str = "/etc/ssh/auth_principals";
/// The only sshd configuration file ESS writes.
pub const SSHD_DROPIN_PATH: &str = "/etc/ssh/sshd_config.d/00-ess.conf";
/// Mode of the principals directory (StrictModes: not group/world writable).
pub const DIR_MODE: u32 = 0o755;
/// Mode of the CA public key and of principals files.
pub const FILE_MODE: u32 = 0o644;
pub const FILE_OWNER: &str = "root";
pub const FILE_GROUP: &str = "root";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Dir,
    File,
}

/// A file or directory the registration step must create on a target server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetPath {
    pub path: String,
    pub kind: TargetKind,
    /// Unix permission bits, e.g. `0o644`.
    pub mode: u32,
    pub owner: &'static str,
    pub group: &'static str,
}

impl TargetPath {
    fn new(path: String, kind: TargetKind) -> Self {
        let mode = if kind == TargetKind::Dir {
            DIR_MODE
        } else {
            FILE_MODE
        };
        TargetPath {
            path,
            kind,
            mode,
            owner: FILE_OWNER,
            group: FILE_GROUP,
        }
    }
}

/// Paths in sshd directives and for file creation: absolute, plain characters only (no spaces, quotes,
/// `%` tokens or `#`), no `..`, no empty components.
fn check_path(p: &str) -> Result<()> {
    let ok = p.starts_with('/')
        && p.len() > 1
        && p.len() <= 200
        && p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'.' | b'_' | b'-'))
        && p.split('/')
            .skip(1)
            .all(|c| !c.is_empty() && c != ".." && c != ".");
    if ok {
        Ok(())
    } else {
        Err(PrincipalsError::InvalidPath(p.to_string()))
    }
}

fn trim_dir(dir: &str) -> &str {
    if dir.len() > 1 {
        dir.strip_suffix('/').unwrap_or(dir)
    } else {
        dir
    }
}

/// The two directives of `00-ess.conf` that make a target server trust the CA and map principals to
/// accounts. `LogLevel` is deliberately not touched (INFO, the default, is what the log collector needs).
pub fn sshd_dropin_snippet(ca_pub_path: &str, principals_dir: &str) -> Result<String> {
    check_path(ca_pub_path)?;
    let dir = trim_dir(principals_dir);
    check_path(dir)?;
    Ok(format!(
        "TrustedUserCAKeys {ca_pub_path}\nAuthorizedPrincipalsFile {dir}/%u\n"
    ))
}

/// The CA public key file: `path`, root:root 644.
pub fn ca_public_key_target(ca_pub_path: &str) -> Result<TargetPath> {
    check_path(ca_pub_path)?;
    Ok(TargetPath::new(ca_pub_path.to_string(), TargetKind::File))
}

/// The principals directory: root:root 755.
pub fn principals_dir_target(principals_dir: &str) -> Result<TargetPath> {
    let dir = trim_dir(principals_dir);
    check_path(dir)?;
    Ok(TargetPath::new(dir.to_string(), TargetKind::Dir))
}

/// The principals file of one account: `<dir>/<account>`, root:root 644. The account name must be a
/// valid ESS server account name (so it can neither escape the directory nor hit a system account).
pub fn principals_file_target(principals_dir: &str, account: &str) -> Result<TargetPath> {
    let dir = trim_dir(principals_dir);
    check_path(dir)?;
    let account = server_account_name(account)?;
    Ok(TargetPath::new(
        format!("{dir}/{account}"),
        TargetKind::File,
    ))
}

/// The drop-in file: root:root 644.
pub fn dropin_target() -> TargetPath {
    TargetPath::new(SSHD_DROPIN_PATH.to_string(), TargetKind::File)
}

// ---------------------------------------------------------------------------------------------
// sshd log: a certificate login
// ---------------------------------------------------------------------------------------------

/// A successful certificate login as sshd logs it at INFO (OpenSSH 9.6):
/// `Accepted publickey for alice from 10.0.0.5 port 5555 ssh2: ED25519-CERT SHA256:… ID alice#7 (serial 4242) CA ED25519 SHA256:…`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedCert {
    /// The server account that was logged into (`for <account>`).
    pub account: String,
    /// The certificate's key ID, e.g. `alice#7`.
    pub key_id: String,
    pub serial: u64,
    /// Fingerprint of the CA that signed it, `SHA256:…`.
    pub ca_fingerprint: String,
}

/// Parse one sshd log line. `None` for anything that is not a successful *certificate* login: other
/// messages, password logins, and ordinary key logins (`ssh2: ED25519 SHA256:…` without `ID`/`CA`).
/// Any syslog prefix before `Accepted` is ignored.
pub fn parse_accepted_line(line: &str) -> Option<AcceptedCert> {
    let line = line.trim_end_matches(['\r', '\n']).trim_end();
    let rest = &line[line.find("Accepted publickey for ")? + "Accepted publickey for ".len()..];
    let (account, rest) = rest.split_once(' ')?;
    if account.is_empty() {
        return None;
    }
    // The part after "ssh2: " starts with "<ALGO>-CERT <fingerprint> ID ...".
    let after = &rest[rest.find(" ssh2: ")? + " ssh2: ".len()..];
    let (algo, after) = after.split_once(' ')?;
    if !algo.ends_with("-CERT") {
        return None;
    }
    let after = &after[after.find(" ID ")? + " ID ".len()..];
    // The tail is fixed-format, so cut it off from the right; the key ID in between may be anything.
    let ca_at = after.rfind(" CA ")?;
    let ca_part = &after[ca_at + " CA ".len()..];
    let before_ca = &after[..ca_at];
    let (_ca_algo, ca_fingerprint) = ca_part.split_once(' ')?;
    if !ca_fingerprint.starts_with("SHA256:") || ca_fingerprint.contains(char::is_whitespace) {
        return None;
    }
    let serial_at = before_ca.rfind(" (serial ")?;
    let key_id = &before_ca[..serial_at];
    let serial_text = before_ca[serial_at + " (serial ".len()..].strip_suffix(')')?;
    if key_id.is_empty()
        || serial_text.is_empty()
        || !serial_text.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some(AcceptedCert {
        account: account.to_string(),
        key_id: key_id.to_string(),
        serial: serial_text.parse().ok()?,
        ca_fingerprint: ca_fingerprint.to_string(),
    })
}

/// Split a key ID `<username>#<serial>` as the CA issues it. `None` when it does not have exactly that
/// shape (valid user name, `#`, decimal digits only).
pub fn username_from_key_id(key_id: &str) -> Option<(String, u64)> {
    let (name, num) = key_id.rsplit_once('#')?;
    if !is_valid_username(name) || num.is_empty() || !num.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((name.to_string(), num.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_syntax() {
        for ok in [
            "al",
            "alice",
            "a1",
            "a-b_c",
            "a123456789012345678901234567890",
        ] {
            assert!(is_valid_username(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "A",
            "Alice",
            "1abc",
            "-ab",
            "_ab",
            "a b",
            "a\r",
            "a\n",
            "alice\r",
            "a.b",
            "a/b",
            "ä",
            "alice@x",
            "a1234567890123456789012345678901",
            " alice",
        ] {
            assert!(!is_valid_username(bad), "{bad:?}");
        }
    }

    #[test]
    fn reserved_list_is_sorted_and_lower_case_and_valid_names() {
        assert!(
            RESERVED_ACCOUNT_NAMES.windows(2).all(|w| w[0] < w[1]),
            "binary search needs a sorted list"
        );
        for n in RESERVED_ACCOUNT_NAMES {
            assert!(
                is_valid_username(n),
                "{n} could never be a user name anyway"
            );
        }
    }

    #[test]
    fn account_names() {
        assert_eq!(server_account_name("alice").unwrap(), "alice");
        for r in [
            "root",
            "daemon",
            "admin",
            "administrator",
            "ubuntu",
            "ec2-user",
            "postgres",
            "nobody",
            "sshd",
            "www-data",
        ] {
            assert_eq!(
                server_account_name(r),
                Err(PrincipalsError::ReservedAccountName(r.into())),
                "{r}"
            );
        }
        assert!(matches!(
            server_account_name("Root"),
            Err(PrincipalsError::InvalidUsername(_))
        ));
        assert!(matches!(
            server_account_name("../x"),
            Err(PrincipalsError::InvalidUsername(_))
        ));
        assert!(matches!(
            server_account_name(""),
            Err(PrincipalsError::InvalidUsername(_))
        ));
    }

    #[test]
    fn principals_file_is_sorted_deduplicated_lf_only_with_header() {
        let s = principals_file_content(["carol", "alice", "bob", "alice"]).unwrap();
        assert_eq!(s, format!("{MANAGED_HEADER}\nalice\nbob\ncarol\n"));
        assert!(s.starts_with('#'));
        assert!(!s.contains('\r'));
        assert!(s.ends_with('\n'));
        // Owned strings and slices work as well; the order of the input does not matter.
        let v = vec!["b-b".to_string(), "a-a".to_string()];
        assert_eq!(
            principals_file_content(&v).unwrap(),
            principals_file_content(["a-a", "b-b"]).unwrap()
        );
    }

    #[test]
    fn empty_principals_file_is_just_the_header() {
        let s = principals_file_content(Vec::<String>::new()).unwrap();
        assert_eq!(s, format!("{MANAGED_HEADER}\n"));
    }

    #[test]
    fn principals_file_never_contains_a_cr_or_other_hazard() {
        for bad in [
            "alice\r",
            "alice\r\n",
            "alice\nbob",
            "\r",
            "ali ce",
            "alice#1",
            "*",
            "!alice",
            "alice,bob",
            "al\0ce",
            "# x",
        ] {
            assert!(
                principals_file_content(["bob", bad]).is_err(),
                "{bad:?} must be rejected"
            );
        }
        // And whatever is accepted is free of CR.
        let s = principals_file_content(["alice", "bob"]).unwrap();
        assert!(!s.contains('\r'));
        assert!(MANAGED_HEADER.is_ascii() && !MANAGED_HEADER.contains(['\r', '\n']));
    }

    #[test]
    fn dropin_snippet_has_exactly_the_two_directives() {
        let s = sshd_dropin_snippet(DEFAULT_CA_PUBLIC_KEY_PATH, DEFAULT_PRINCIPALS_DIR).unwrap();
        assert_eq!(s, "TrustedUserCAKeys /etc/ssh/ess_ca.pub\nAuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\n");
        assert!(!s.contains("LogLevel") && !s.contains('\r'));
        // A trailing slash on the directory does not double up.
        let t = sshd_dropin_snippet("/etc/ssh/ess_ca.pub", "/etc/ssh/auth_principals/").unwrap();
        assert_eq!(t, s);
    }

    #[test]
    fn dropin_snippet_rejects_paths_that_could_inject_directives() {
        for bad in [
            "",
            "/",
            "relative/x",
            "/etc/ssh/a b",
            "/etc/ssh/a\nPermitRootLogin yes",
            "/etc/ssh/%u",
            "/etc/ssh/../x",
            "/etc//ssh",
            "/etc/ssh/\"x\"",
            "/etc/ssh/x#y",
            "/etc/ssh/a\r",
        ] {
            assert!(
                sshd_dropin_snippet(bad, "/etc/ssh/p").is_err(),
                "ca path {bad:?}"
            );
            assert!(
                sshd_dropin_snippet("/etc/ssh/ca.pub", bad).is_err(),
                "dir {bad:?}"
            );
        }
    }

    #[test]
    fn target_paths_and_modes() {
        let d = principals_dir_target("/etc/ssh/auth_principals/").unwrap();
        assert_eq!(
            (d.path.as_str(), d.kind, d.mode, d.owner, d.group),
            (
                "/etc/ssh/auth_principals",
                TargetKind::Dir,
                0o755,
                "root",
                "root"
            )
        );
        let f = principals_file_target(DEFAULT_PRINCIPALS_DIR, "alice").unwrap();
        assert_eq!(
            (f.path.as_str(), f.kind, f.mode),
            ("/etc/ssh/auth_principals/alice", TargetKind::File, 0o644)
        );
        let ca = ca_public_key_target(DEFAULT_CA_PUBLIC_KEY_PATH).unwrap();
        assert_eq!((ca.mode, ca.owner, ca.group), (0o644, "root", "root"));
        let dr = dropin_target();
        assert_eq!(
            (dr.path.as_str(), dr.mode),
            ("/etc/ssh/sshd_config.d/00-ess.conf", 0o644)
        );
        // No path traversal through the account name, and no system account files.
        assert!(principals_file_target(DEFAULT_PRINCIPALS_DIR, "../shadow").is_err());
        assert!(principals_file_target(DEFAULT_PRINCIPALS_DIR, "root").is_err());
    }

    const SAMPLE: &str = "Accepted publickey for esscert8661x11 from 127.0.0.1 port 55326 ssh2: ED25519-CERT SHA256:JKbMHeUFiS+5c2+sUF5w1X8C3JT71/W1OISxFjXyFdU ID alice#7 (serial 4242) CA ED25519 SHA256:EPyOw1Wfpywimw99mSOBc15HX3+XnuKvsooYO60u+Kg";

    #[test]
    fn parses_the_documented_accepted_line() {
        let a = parse_accepted_line(SAMPLE).unwrap();
        assert_eq!(a.account, "esscert8661x11");
        assert_eq!(a.key_id, "alice#7");
        assert_eq!(a.serial, 4242);
        assert_eq!(
            a.ca_fingerprint,
            "SHA256:EPyOw1Wfpywimw99mSOBc15HX3+XnuKvsooYO60u+Kg"
        );
        assert_eq!(username_from_key_id(&a.key_id), Some(("alice".into(), 7)));
    }

    #[test]
    fn parses_with_syslog_prefix_and_line_ending() {
        let l = format!("2026-12-06T10:00:00.123456+00:00 host sshd[1234]: {SAMPLE}\r\n");
        assert_eq!(parse_accepted_line(&l).unwrap().serial, 4242);
        let l = format!("Dec  6 10:00:00 host sshd[1234]: {SAMPLE}\n");
        assert_eq!(parse_accepted_line(&l).unwrap().account, "esscert8661x11");
    }

    #[test]
    fn ordinary_logins_and_other_lines_are_not_certificate_logins() {
        let plain = "Accepted publickey for alice from 10.0.0.5 port 5555 ssh2: ED25519 SHA256:JKbMHeUFiS+5c2+sUF5w1X8C3JT71/W1OISxFjXyFdU";
        assert_eq!(parse_accepted_line(plain), None);
        assert_eq!(
            parse_accepted_line("Accepted password for alice from 10.0.0.5 port 5555 ssh2"),
            None
        );
        assert_eq!(parse_accepted_line("Failed publickey for alice from 10.0.0.5 port 5555 ssh2: ED25519-CERT SHA256:x ID alice#7 (serial 1) CA ED25519 SHA256:y"), None);
        assert_eq!(parse_accepted_line("Accepted certificate ID \"alice#7\" (serial 4242) signed by ED25519 CA SHA256:abc via /etc/ssh/ess_ca.pub"), None);
        assert_eq!(
            parse_accepted_line(
                "Postponed publickey for alice from 10.0.0.5 port 5555 ssh2 [preauth]"
            ),
            None
        );
        assert_eq!(parse_accepted_line(""), None);
        assert_eq!(
            parse_accepted_line("Certificate does not contain an authorized principal"),
            None
        );
    }

    #[test]
    fn malformed_certificate_lines_are_rejected() {
        let base = "Accepted publickey for alice from 1.2.3.4 port 1 ssh2: ED25519-CERT SHA256:aaa";
        for tail in [
            " ID alice#7 (serial x) CA ED25519 SHA256:bbb",
            " ID alice#7 (serial ) CA ED25519 SHA256:bbb",
            " ID alice#7 (serial -1) CA ED25519 SHA256:bbb",
            " ID alice#7 (serial 99999999999999999999999) CA ED25519 SHA256:bbb",
            " ID alice#7 (serial 1) CA ED25519 MD5:bbb",
            " ID alice#7 (serial 1) CA ED25519",
            " ID  (serial 1) CA ED25519 SHA256:bbb",
            " ID alice#7 CA ED25519 SHA256:bbb",
        ] {
            assert_eq!(
                parse_accepted_line(&format!("{base}{tail}")),
                None,
                "{tail}"
            );
        }
    }

    #[test]
    fn key_ids_with_odd_content_still_parse_and_are_caught_by_username_from_key_id() {
        // A key ID is whatever the signing CA put there; the parser must not misread such a line as
        // a different (valid-looking) identity.
        let l = "Accepted publickey for root from 1.2.3.4 port 1 ssh2: ED25519-CERT SHA256:aaa ID evil (serial 5) CA ED25519 SHA256:bbb";
        let a = parse_accepted_line(l).unwrap();
        assert_eq!(a.key_id, "evil");
        assert_eq!(username_from_key_id(&a.key_id), None);
        let l = "Accepted publickey for root from 1.2.3.4 port 1 ssh2: ED25519-CERT SHA256:aaa ID alice#1 (serial 9) x (serial 5) CA ED25519 SHA256:bbb";
        let a = parse_accepted_line(l).unwrap();
        assert_eq!(a.serial, 5);
        assert_eq!(a.key_id, "alice#1 (serial 9) x");
        assert_eq!(username_from_key_id(&a.key_id), None);
    }

    #[test]
    fn key_id_parsing() {
        assert_eq!(username_from_key_id("alice#7"), Some(("alice".into(), 7)));
        assert_eq!(username_from_key_id("a-b_c#0"), Some(("a-b_c".into(), 0)));
        assert_eq!(
            username_from_key_id("alice#18446744073709551615"),
            Some(("alice".into(), u64::MAX))
        );
        for bad in [
            "",
            "alice",
            "alice#",
            "#7",
            "alice#-7",
            "alice#+7",
            "alice#7x",
            "alice #7",
            "Alice#7",
            "a#7",
            "alice#7#8",
            "alice#18446744073709551616",
            "alice#７",
        ] {
            assert_eq!(username_from_key_id(bad), None, "{bad:?}");
        }
    }
}
