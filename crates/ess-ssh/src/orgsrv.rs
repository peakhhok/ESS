//! Organization feature, server side: make a target server trust the organization's CA, create and
//! remove the per-user accounts, say which certificate holder may use which account, and check that a
//! certificate really logs in.
//!
//! Nothing here knows about the organization model (`ess-host`): it gets plain names and text and
//! validates every one of them again before it goes near the server's shell. Everything that changes
//! sshd uses the safe procedure of [`crate::sshd`] (backup, `sshd -t`, `sshd -T`, a timer on the server
//! that undoes it, and a brand-new login before it is kept).

use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, after, has, run_root, sshd_change_with, ChangeOutcome, ChangeReport, Paths, Plan, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;

/// First line of the CA public key file written by ESS; a file at that path without it is not ours.
pub const CA_FILE_MARK: &str = "# Managed by ESS (EasySecureSSH). Certificates signed by this CA may log in.";

/// Where the organization's files live on a target server.
#[derive(Debug, Clone)]
pub struct OrgPaths {
    pub ca_pub: String,
    pub principals_dir: String,
    pub sshd: Paths,
}

impl Default for OrgPaths {
    fn default() -> Self {
        Self { ca_pub: "/etc/ssh/ess_ca.pub".into(), principals_dir: "/etc/ssh/auth_principals".into(), sshd: Paths::default() }
    }
}

fn path_ok(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 200 && !p.contains("..") && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
}

impl OrgPaths {
    fn check(&self) -> Result<()> {
        if !path_ok(&self.ca_pub) || !path_ok(&self.principals_dir) {
            return Err(Error::Invalid("unsafe path for the organization files".into()));
        }
        Ok(())
    }
    fn dir(&self) -> &str {
        self.principals_dir.trim_end_matches('/')
    }
}

/// `[a-z][a-z0-9_-]{1,30}`: what an account name on a target server may look like.
fn account_ok(a: &str) -> bool {
    let b = a.as_bytes();
    (2..=31).contains(&b.len()) && b[0].is_ascii_lowercase() && b[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn ca_line_ok(line: &str) -> bool {
    let l = line.trim();
    l.starts_with("ssh-ed25519 AAAA") && !l.contains(['\n', '\r', '\'', '"', '\\', '$', '`']) && l.len() < 400 && l.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

fn files_payload(paths: &OrgPaths, ca_line: &str) -> String {
    format!(
        r#"umask 022
CA='{ca}'; DIR='{dir}'
if [ -s "$CA" ] && ! head -n 1 "$CA" | grep -q 'Managed by ESS'; then echo ESS_ERR_FOREIGN_CA; exit 0; fi
mkdir -p "$DIR" || {{ echo ESS_ERR_MKDIR; exit 0; }}
chown root:root "$DIR" 2>/dev/null; chmod 755 "$DIR"
{{ printf '%s\n' '{mark}'; cat <<'ESS_CA'
{line}
ESS_CA
}} > "$CA.ess.tmp" || {{ echo ESS_ERR_WRITE; exit 0; }}
chown root:root "$CA.ess.tmp" 2>/dev/null; chmod 644 "$CA.ess.tmp"
mv -f "$CA.ess.tmp" "$CA" || {{ echo ESS_ERR_WRITE; exit 0; }}
echo ESS_ORG_FILES_OK
"#,
        ca = paths.ca_pub,
        dir = paths.dir(),
        mark = CA_FILE_MARK,
        line = ca_line.trim(),
    )
}

/// Make `server` trust the CA: write the CA public key file and the principals directory, then switch the
/// sshd directives on with the safe procedure. Safe to repeat. `ca_public` is the CA's OpenSSH public key line.
#[allow(clippy::too_many_arguments)]
pub async fn org_enroll(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    ca_public: &str,
    paths: &OrgPaths,
    timeouts: Timeouts,
) -> Result<ChangeReport> {
    paths.check()?;
    if !ca_line_ok(ca_public) {
        return Err(Error::Invalid("the CA public key is not a valid ssh-ed25519 line".into()));
    }
    let plan = Plan::org_trust(&paths.ca_pub, &paths.principals_dir)?;
    let limit = timeouts.command.max(std::time::Duration::from_secs(60));
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &files_payload(paths, ca_public), sudo_password, limit).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: admin_text(&adm) }),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_FOREIGN_CA") {
        return Ok(ChangeReport {
            outcome: ChangeOutcome::NotApplied,
            detail: format!("{} 에 ESS 가 만들지 않은 파일이 이미 있어 건드리지 않았습니다.", paths.ca_pub),
        });
    }
    if !has(&out, "ESS_ORG_FILES_OK") {
        return Ok(ChangeReport { outcome: ChangeOutcome::NotApplied, detail: "서버에 조직 파일을 쓰지 못했습니다. 아무것도 바꾸지 않았습니다.".into() });
    }
    sshd_change_with(&paths.sshd, server, key, None, via, sudo_password, plan, timeouts).await
}

/// One thing to do for one account on a target server.
#[derive(Debug, Clone)]
pub enum AccessOp {
    /// Make sure the account exists (created without a password, so only certificates get in) and that
    /// exactly `principals` may log in as it.
    Allow { account: String, principals: Vec<String> },
    /// Take the certificate access away: remove the principals file and end the account's sessions.
    /// The account and its files stay.
    Deny { account: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessResult {
    pub account: String,
    pub ok: bool,
    /// The account was created by this call.
    pub created: bool,
    pub message: String,
}

fn access_payload(paths: &OrgPaths, ops: &[AccessOp]) -> Result<String> {
    let mut s = format!("umask 022\nDIR='{}'\n[ -d \"$DIR\" ] || {{ echo ESS_ERR_NODIR; exit 0; }}\n", paths.dir());
    for op in ops {
        match op {
            AccessOp::Allow { account, principals } => {
                if !account_ok(account) || principals.is_empty() || principals.len() > 20 || principals.iter().any(|p| !account_ok(p)) {
                    return Err(Error::Invalid(format!("invalid account or principal name for '{account}'")));
                }
                let body: String = principals.iter().map(|p| format!("{p}\n")).collect();
                s.push_str(&format!(
                    r#"A='{a}'
if id -u "$A" >/dev/null 2>&1; then
  if getent passwd "$A" | cut -d: -f5 | grep -q 'ESS managed'; then ok=1; elif [ -f "$DIR/$A" ] && head -n 1 "$DIR/$A" | grep -q 'Managed by ESS'; then ok=1; else ok=0; fi
  if [ "$ok" = 0 ]; then echo "ESS_ACCT_FOREIGN $A"; else made=0; fi
else
  ok=1
  if command -v useradd >/dev/null 2>&1; then useradd -m -s /bin/bash -c 'ESS managed' "$A" >/dev/null 2>&1; else adduser -D -s /bin/sh -g 'ESS managed' "$A" >/dev/null 2>&1; fi
  if id -u "$A" >/dev/null 2>&1; then
    # "*" (not "!"): the account has no password at all, yet sshd (UsePAM no) does not treat it as locked.
    # (never `passwd -d`: that would leave an empty password)
    usermod -p '*' "$A" >/dev/null 2>&1 || true
    made=1
  else echo "ESS_ACCT_FAIL $A"; ok=0; fi
fi
if [ "$ok" = 1 ]; then
  {{ printf '%s\n' '# Managed by ESS (EasySecureSSH). Manual changes are overwritten.'; cat <<'ESS_PR'
{body}ESS_PR
  }} > "$DIR/$A.ess.tmp" && chmod 644 "$DIR/$A.ess.tmp" && mv -f "$DIR/$A.ess.tmp" "$DIR/$A" && {{ if [ "$made" = 1 ]; then echo "ESS_ACCT_CREATED $A"; else echo "ESS_ACCT_OK $A"; fi; }} || echo "ESS_ACCT_FAIL $A"
fi
"#,
                    a = account,
                    body = body,
                ));
            }
            AccessOp::Deny { account } => {
                if !account_ok(account) {
                    return Err(Error::Invalid(format!("invalid account name '{account}'")));
                }
                s.push_str(&format!(
                    r#"A='{a}'
if [ -f "$DIR/$A" ] && head -n 1 "$DIR/$A" | grep -q 'Managed by ESS'; then
  rm -f "$DIR/$A"
  if command -v loginctl >/dev/null 2>&1; then loginctl terminate-user "$A" >/dev/null 2>&1 || true; fi
  pkill -KILL -u "$A" >/dev/null 2>&1 || true
  echo "ESS_DENIED $A"
else
  echo "ESS_DENIED_NONE $A"
fi
"#,
                    a = account
                ));
            }
        }
    }
    s.push_str("echo ESS_ACCESS_DONE\n");
    Ok(s)
}

/// Apply `ops` on one target server (one login, one root script). Reports each account.
pub async fn org_access(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    sudo_password: Option<&str>,
    paths: &OrgPaths,
    ops: &[AccessOp],
    timeouts: Timeouts,
) -> Result<Vec<AccessResult>> {
    paths.check()?;
    let payload = access_payload(paths, ops)?;
    let limit = timeouts.command.max(std::time::Duration::from_secs(60));
    let a = connect(server, key, via, timeouts.connect, false).await?;
    let out = run_root(&a, &payload, sudo_password, limit).await;
    let _ = a.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = match out? {
        RootRun::NoAdmin(adm) => return Err(Error::Invalid(admin_text(&adm))),
        RootRun::Output(o) => o,
    };
    if has(&out, "ESS_ERR_NODIR") {
        return Err(Error::Invalid("이 서버는 아직 조직에 등록되지 않았습니다(인증서 신뢰 설정이 먼저 필요합니다).".into()));
    }
    if !has(&out, "ESS_ACCESS_DONE") {
        return Err(Error::Remote(format!("서버의 답을 이해하지 못했습니다: {}", after(&out, "ESS_ERR_NODIR"))));
    }
    let mut results = Vec::new();
    for op in ops {
        let account = match op {
            AccessOp::Allow { account, .. } | AccessOp::Deny { account } => account.clone(),
        };
        let found = |tag: &str| out.lines().any(|l| l.trim() == format!("{tag} {account}"));
        let r = match op {
            AccessOp::Allow { .. } if found("ESS_ACCT_CREATED") => AccessResult { account, ok: true, created: true, message: "계정을 만들고 접속을 허용했습니다".into() },
            AccessOp::Allow { .. } if found("ESS_ACCT_OK") => AccessResult { account, ok: true, created: false, message: "접속을 허용했습니다".into() },
            AccessOp::Allow { .. } if found("ESS_ACCT_FOREIGN") => AccessResult {
                account,
                ok: false,
                created: false,
                message: "같은 이름의 계정이 서버에 이미 있고 ESS 가 만든 것이 아니라서 건드리지 않았습니다".into(),
            },
            AccessOp::Allow { .. } => AccessResult { account, ok: false, created: false, message: "계정을 만들거나 접속을 허용하지 못했습니다".into() },
            AccessOp::Deny { .. } if found("ESS_DENIED") => AccessResult { account, ok: true, created: false, message: "접속 권한을 회수하고 접속 중인 세션을 끊었습니다".into() },
            AccessOp::Deny { .. } if found("ESS_DENIED_NONE") => AccessResult { account, ok: true, created: false, message: "이미 허용돼 있지 않았습니다".into() },
            AccessOp::Deny { .. } => AccessResult { account, ok: false, created: false, message: "회수하지 못했습니다".into() },
        };
        results.push(r);
    }
    Ok(results)
}

/// Log in to `server` as `account` with `credential` (a temporary key plus its certificate) and say which
/// account the server thinks we are. `Ok(name)` with `name == account` proves the whole chain works:
/// CA trusted, principals file, account.
pub async fn org_check_login(server: &Server, account: &str, credential: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<String> {
    if !account_ok(account) {
        return Err(Error::Invalid("invalid account name".into()));
    }
    let mut s = server.clone();
    s.user = account.to_string();
    let h = connect(&s, credential, via, timeouts.connect, false).await?;
    let out = run(&h, "echo ESS_WHO=$(id -un)", b"", timeouts.command).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = out?;
    out.stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("ESS_WHO="))
        .map(|w| w.trim().to_string())
        .filter(|w| !w.is_empty())
        .ok_or_else(|| Error::Remote("the server did not say who we are".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_could_reach_the_shell_are_refused() {
        for bad in ["", "a", "Root", "x y", "a;b", "a'b", "$(id)", "-rf", "a/b", "ünï", &"a".repeat(32)] {
            assert!(!account_ok(bad), "{bad}");
        }
        for good in ["alice", "bob_2", "kim-dev"] {
            assert!(account_ok(good), "{good}");
        }
        let p = OrgPaths::default();
        assert!(access_payload(&p, &[AccessOp::Deny { account: "a;b".into() }]).is_err());
        assert!(access_payload(&p, &[AccessOp::Allow { account: "alice".into(), principals: vec!["x'y".into()] }]).is_err());
        assert!(access_payload(&p, &[AccessOp::Allow { account: "alice".into(), principals: vec![] }]).is_err());
    }

    #[test]
    fn only_a_plain_ed25519_ca_line_is_written() {
        assert!(ca_line_ok("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc ess-ca"));
        for bad in ["", "ssh-rsa AAAAB3", "ssh-ed25519 AAAAx\nrm -rf /", "ssh-ed25519 AAAAx 'q", "ssh-ed25519 AAAAx $(id)"] {
            assert!(!ca_line_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn paths_must_be_plain() {
        let mut p = OrgPaths::default();
        assert!(p.check().is_ok());
        p.principals_dir = "/etc/ssh/../x".into();
        assert!(p.check().is_err());
        p.principals_dir = "/etc/ssh/a b".into();
        assert!(p.check().is_err());
    }
}
