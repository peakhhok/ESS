//! Before ESS keeps a password the user typed for a server: is it really that account's password there?
//!
//! With administrator rights the server's own record (`/etc/shadow`) is compared, which also works where `sudo` asks
//! for no password at all or for root's. Without them a password login is tried. A password that could not be shown to
//! be right is not kept.

use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;

use crate::sshd::Admin;
use crate::Timeouts;

/// Why a new password is not kept. `None`: the server has it (or it was not asked about).
#[derive(Debug, Default, serde::Serialize)]
pub struct PasswordTest {
    pub user: Option<String>,
    pub root: Option<String>,
}

const DIFFERS: &str = "서버의 비밀번호와 다릅니다";
const NONE_SET: &str = "서버에서 이 계정에는 비밀번호가 설정돼 있지 않습니다";
const REFUSED: &str = "sudo 가 받아들이지 않았습니다";
const UNPROVEN: &str = "맞는지 확인할 방법이 없습니다(관리자 권한을 얻지 못함)";

/// Test the new passwords (`user_password` of the login account, `root_password`). The kept ones only serve to get
/// administrator rights when the new ones do not. `Err`: the server could not be reached, so nothing is known.
#[allow(clippy::too_many_arguments)]
pub async fn check_new_passwords(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    user_password: Option<&str>,
    root_password: Option<&str>,
    kept_user: Option<&str>,
    kept_root: Option<&str>,
    timeouts: Timeouts,
) -> Result<PasswordTest> {
    // signed in to with a password that was changed on the server: the new one is then the only way in
    let mut key = key.clone();
    if let (ess_core::model::CredKind::Password, Some(p)) = (key.kind, user_password) {
        let mut new = key.clone();
        new.private_openssh = ess_core::model::Secret::new(p);
        if crate::check_login(server, &new, via, timeouts).await.is_ok() {
            key = new;
        }
    }
    crate::sudo::forget_sudo(&server.id);
    crate::sudo::set_root_password(&server.id, root_password.or(kept_root));
    let r = test(server, &key, via, user_password, root_password, kept_user, timeouts).await;
    // nothing learned here is to be used later: the passwords tried may not be kept
    crate::sudo::set_root_password(&server.id, None);
    crate::sudo::forget_sudo(&server.id);
    r
}

async fn test(server: &Server, key: &KeyEntry, via: &[Hop], user_password: Option<&str>, root_password: Option<&str>, kept_user: Option<&str>, timeouts: Timeouts) -> Result<PasswordTest> {
    let mut candidates: Vec<Option<&str>> = [user_password, kept_user].into_iter().flatten().map(Some).collect();
    candidates.dedup();
    if candidates.is_empty() {
        candidates.push(None);
    }
    // `admin`: the password that gets administrator rights; `refused`: what the first one that did not was told
    let (mut admin, mut refused) = (None, None);
    for c in candidates {
        let a = crate::sshd::admin_probe(server, key, via, c, timeouts).await?;
        if matches!(a, Admin::Root | Admin::Sudo) {
            admin = Some(c);
            break;
        }
        refused.get_or_insert(a);
    }
    let asks_root = crate::sudo::sudo_asks_root(&server.id);
    let sudo_said_wrong = matches!(refused, Some(Admin::WrongPassword));

    let mut out = PasswordTest::default();
    for (account, password, is_root_box) in [(server.user.as_str(), user_password, false), ("root", root_password, true)] {
        let Some(password) = password else { continue };
        let mut why = None;
        let mut proven = false;
        if let Some(sudo) = admin {
            let item = [(account.to_string(), password.to_string())];
            let checked = crate::acctkey::verify_account_passwords(server, key, via, &item, sudo, timeouts).await?;
            match checked.as_ref().and_then(|v| v.first()).map(|c| c.state.as_str()) {
                Some("ok") => proven = true,
                Some("mismatch") => why = Some(DIFFERS),
                Some("locked") => why = Some(NONE_SET),
                _ => {}
            }
        }
        if !proven && why.is_none() {
            // the record could not be compared: what `sudo` itself or a password login says
            if is_root_box && asks_root {
                proven = admin.is_some();
                why = (!proven && sudo_said_wrong).then_some(REFUSED);
            } else if !is_root_box && !asks_root && admin.is_none() && sudo_said_wrong {
                why = Some(REFUSED);
            } else if account != "root" {
                proven = crate::pwchange::check_account_login(server, key, via, account, password, timeouts).await.unwrap_or(false);
            }
        }
        if !proven {
            let why = Some(why.unwrap_or(UNPROVEN).to_string());
            if is_root_box {
                out.root = why;
            } else {
                out.user = why;
            }
        }
    }
    Ok(out)
}
