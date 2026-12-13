//! Tauri side of the organization feature (beta build only). One command, `org_call`, dispatches by name,
//! so the stable build needs no stubs for each operation.

use super::{e, pick_sudo, AppState, R};
use crate::org::OrgService;
use ess_host::org::Role;
use ess_ssh::{AccessOp, AccessResult, OrgPaths, Timeouts};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, State};

fn args<T: DeserializeOwned>(v: &Value) -> R<T> {
    serde_json::from_value(v.clone()).map_err(|x| format!("bad arguments: {x}"))
}

fn ok<T: Serialize>(v: T) -> R<Value> {
    serde_json::to_value(v).map_err(|x| x.to_string())
}

#[derive(Deserialize)]
struct Sudo {
    #[serde(default)]
    sudo_password: Option<String>,
    #[serde(default)]
    use_login_password: bool,
}

#[derive(Serialize)]
struct SyncReport {
    results: Vec<AccessResult>,
    /// Nothing to do: the server already matches the organization.
    in_line: bool,
    /// Removed members' names that still have an account (created by ESS) on this server.
    #[serde(default)]
    leftovers: Vec<String>,
    /// Removed members' names that are free to use again now (nothing of them is left on any server).
    #[serde(default)]
    ready: Vec<String>,
    /// Something the person should know (the organization's account could not be used and the vault's took over).
    #[serde(default)]
    note: Option<String>,
}

fn org(state: &State<'_, AppState>) -> R<std::sync::Arc<OrgService>> {
    if !state.svc.status().unlocked {
        return Err("금고가 잠겨 있습니다".into());
    }
    Ok(state.org.clone())
}


/// How to reach a prepared server for the organization's own work: through the organization's administration account
/// (a short-lived certificate, no password, no sudo password) when that is in place and still works, else with the
/// vault's account.
struct Chan {
    server: ess_core::model::Server,
    key: ess_core::model::KeyEntry,
    via: Vec<ess_core::model::Hop>,
    pw: zeroize::Zeroizing<Option<String>>,
    /// What looking at the server as the administration account already showed (so the caller need not look again).
    scan: Option<ess_ssh::OrgScan>,
    /// Said when the administration account could not be used and the vault's account took over.
    note: Option<String>,
}

async fn chan(state: &State<'_, AppState>, org: &OrgService, server_id: &str, sudo: &Sudo) -> R<Chan> {
    let vault_id = org.server_vault_id(server_id).map_err(e)?;
    let (server, key, via) = state.svc.terminal_target_plain(&vault_id).map_err(e)?;
    let mut note = None;
    if org.has_admin(server_id).map_err(e)? {
        let (account, cred) = org.issue_admin(server_id).map_err(e)?;
        let mut as_admin = server.clone();
        as_admin.user = account.clone();
        // One look first: the account can be gone, the server's AllowUsers can have changed, a clock can be off.
        // Then the vault's account does the work instead, and the person is told how to put it right.
        match ess_ssh::org_scan(&as_admin, &cred, &via, None, &OrgPaths::default(), Timeouts::default()).await {
            Ok(scan) => return Ok(Chan { server: as_admin, key: cred, via, pw: zeroize::Zeroizing::new(None), scan: Some(scan), note: None }),
            Err(err) => note = Some(format!("조직 관리 계정 '{account}' 으로 접속하지 못해 기존 계정으로 처리했습니다({err}). 서버 탭에서 '서버 인증서 갱신'을 누르면 관리 계정을 다시 맞춥니다.")),
        }
    }
    let pw = pick_sudo(&state.svc, &vault_id, &key, sudo.sudo_password.clone(), sudo.use_login_password);
    Ok(Chan { server, key, via, pw, scan: None, note })
}

/// The administration account's login for the organization's own work that needs it (and nothing else).
async fn admin_chan(state: &State<'_, AppState>, o: &OrgService, server_id: &str) -> R<Chan> {
    if !o.has_admin(server_id).map_err(e)? {
        return Err("이 서버에는 조직 관리 계정이 없습니다. 서버 탭에서 '서버 인증서 갱신'을 먼저 하세요.".into());
    }
    let c = chan(state, o, server_id, &Sudo { sudo_password: None, use_login_password: false }).await?;
    if c.server.user != o.admin_account().map_err(e)? {
        return Err(c.note.unwrap_or_else(|| "조직 관리 계정으로 접속하지 못했습니다.".into()));
    }
    Ok(c)
}

/// Put the organization's emergency key on one server (for the administration account).
async fn emergency_put(state: &State<'_, AppState>, o: &OrgService, server_id: &str) -> R<()> {
    let em = o.emergency().map_err(e)?.ok_or("비상 키가 아직 없습니다.")?;
    let c = admin_chan(state, o, server_id).await?;
    let account = o.admin_account().map_err(e)?;
    ess_ssh::org_emergency_install(&c.server, &c.key, &c.via, None, &OrgPaths::default(), &account, &em.public, Timeouts::default()).await.map_err(|x| x.to_string())?;
    o.set_emergency_on(server_id, true).map_err(e)
}

/// Take the organization-only lock off a server (as the administration account).
async fn unlock_now(state: &State<'_, AppState>, o: &OrgService, server_id: &str) -> R<ess_ssh::ChangeReport> {
    let c = admin_chan(state, o, server_id).await?;
    let vault_id = o.server_vault_id(server_id).map_err(e)?;
    let r = ess_ssh::org_unlock(&c.server, &c.key, &c.via, &OrgPaths::default(), Timeouts::default()).await;
    match &r {
        Ok(rep) => {
            state.svc.record_change(&vault_id, "org", "서버의 조직 전용 잠금 풀기", super::outcome_key(rep.outcome), &rep.detail);
            if rep.outcome == ess_ssh::ChangeOutcome::Applied {
                o.set_locked(server_id, false).map_err(e)?;
            }
        }
        Err(err) => state.svc.record_change(&vault_id, "org", "서버의 조직 전용 잠금 풀기", "error", &err.to_string()),
    }
    let rep = r.map_err(|x| x.to_string())?;
    if rep.outcome != ess_ssh::ChangeOutcome::Applied {
        return Err(rep.detail);
    }
    Ok(rep)
}

/// Set up (or check again) the organization's own account on a server that now trusts the CA: create it, give it
/// passwordless sudo, and only count it once a certificate login really works and can act as root. Anything that
/// goes wrong leaves the server working with the vault's account, and says so.
async fn ensure_admin(org: &OrgService, server_id: &str, server: &ess_core::model::Server, key: &ess_core::model::KeyEntry, via: &[ess_core::model::Hop], pw: Option<&str>) -> String {
    let account = match org.admin_account() {
        Ok(a) => a,
        Err(err) => return format!("관리 계정 이름을 정하지 못했습니다: {err}"),
    };
    // A member (or a removed member's name) that equals this name would end up with the account's rights.
    if org.admin_name_taken().unwrap_or(true) {
        let _ = org.set_admin(server_id, false);
        return format!("조직 관리 계정 이름 '{account}' 을(를) 구성원이나 삭제한 구성원이 이미 쓰고 있어 만들지 않았습니다. 기존 계정으로 계속 관리합니다.");
    }
    // take away whatever a failed attempt left (only ever an account ESS made: anything else is refused by the server script)
    let clean_up = || async {
        match ess_ssh::org_purge(server, key, via, pw, &OrgPaths::default(), std::slice::from_ref(&account), ess_ssh::HomeAction::Remove, Timeouts::default()).await {
            Ok(rs) if rs.iter().all(|r| r.ok) => String::new(),
            Ok(rs) => format!(" 서버에 남은 '{account}' 계정을 지우지 못했습니다({}). 서버에서 직접 확인하세요.", rs.iter().map(|r| r.message.clone()).collect::<Vec<_>>().join(" ")),
            Err(err) => format!(" 서버에 남은 '{account}' 계정을 지우지 못했습니다({err}). 서버에서 직접 확인하세요."),
        }
    };
    let op = AccessOp::Allow { account: account.clone(), principals: vec![account.clone()], sudo: true, role: ess_ssh::OrgRole::Root };
    let made = ess_ssh::org_access(server, key, via, pw, &org.server_paths(), &[op], Timeouts::default()).await;
    let made_ok = matches!(&made, Ok(rs) if rs.iter().all(|r| r.ok && r.sudo));
    if !made_ok {
        let why = match made {
            Ok(rs) => rs.iter().map(|r| r.message.clone()).collect::<Vec<_>>().join(" "),
            Err(err) => err.to_string(),
        };
        let _ = org.set_admin(server_id, false);
        let left = clean_up().await;
        return format!("조직 관리 계정 '{account}' 을 만들지 못해 기존 계정으로 계속 관리합니다: {why}{left}");
    }
    // can it log in with a certificate and act as root?
    let (acct, cred) = match org.issue_admin(server_id) {
        Ok(x) => x,
        Err(err) => {
            let _ = org.set_admin(server_id, false);
            let left = clean_up().await;
            return format!("관리 계정 인증서를 만들지 못해 기존 계정으로 계속 관리합니다: {err}{left}");
        }
    };
    let mut as_admin = server.clone();
    as_admin.user = acct;
    match ess_ssh::org_scan(&as_admin, &cred, via, None, &OrgPaths::default(), Timeouts::default()).await {
        Ok(_) => {
            let _ = org.set_admin(server_id, true);
            format!("조직 관리 계정 '{account}' 을 만들었습니다. 앞으로 관리 작업은 이 계정으로 합니다.")
        }
        Err(err) => {
            let _ = org.set_admin(server_id, false);
            // do not leave a root-level account behind that nothing uses
            let left = clean_up().await;
            format!("관리 계정 '{account}' 으로 접속하지 못해(서버의 AllowUsers 같은 제한일 수 있습니다) 기존 계정으로 계속 관리합니다: {err}{left}")
        }
    }
}

/// Make one server match the organization: allow whoever should have access, take it from whoever should not.
/// Bring one server in line after a sub-admin changed something from their PC: through the organization's own
/// account only (nobody is there to type a sudo password). `Ok` also when there is nothing to do.
pub(crate) async fn sync_for_team(state: &State<'_, AppState>, server_id: &str) -> R<()> {
    let o = org(state)?;
    if !o.is_enrolled(server_id).map_err(e)? {
        return Ok(());
    }
    if !o.has_admin(server_id).map_err(e)? {
        return Err("이 서버에는 조직 관리 계정이 없어, 호스트 관리자가 '접속 권한 동기화'를 눌러야 반영됩니다".into());
    }
    let r = sync(state, server_id, &Sudo { sudo_password: None, use_login_password: false }).await?;
    if let Some(bad) = r.results.iter().find(|x| !x.ok) {
        return Err(format!("{}: {}", bad.account, bad.message));
    }
    Ok(())
}

async fn sync(state: &State<'_, AppState>, server_id: &str, sudo: &Sudo) -> R<SyncReport> {
    let org = org(state)?;
    let first = org.sync_plan(server_id).map_err(e)?;
    if !org.is_enrolled(server_id).map_err(e)? {
        // Nothing is installed on a server that was never set up; there is nothing to bring in line either.
        return if first.is_empty() { Ok(SyncReport { results: vec![], in_line: true, leftovers: vec![], ready: vec![], note: None }) } else { Err("이 서버는 아직 조직에 설정되지 않았습니다. 먼저 '서버 설정'을 하세요.".into()) };
    }
    let mut c = chan(state, &org, server_id, sudo).await?;
    let looked = c.scan.take();
    let (server, key, via) = (&c.server, &c.key, &c.via);
    org.set_host_key(server_id, server.host_key_fingerprint.as_deref()).map_err(e)?;
    let pw = &c.pw;
    let admin = org.admin_account().map_err(e)?;
    // Look at the server itself first: the host's record may be behind (a file edited by hand, a save that
    // failed halfway, an older backup put back), and a revoke must reach what is really there.
    let scanned = match looked {
        Some(s) => s,
        None => ess_ssh::org_scan(server, key, via, pw.as_deref(), &OrgPaths::default(), Timeouts::default()).await.map_err(|x| x.to_string())?,
    };
    let want_label = ess_ssh::clean_org_label(&org.server_paths().org_label);
    // The organization's own account was set up by an older version (no label group yet, or no name on file): say who it is, once.
    let admin_stale = org.has_admin(server_id).map_err(e)?
        && scanned.access.contains(&admin)
        && (scanned.roles.iter().find(|(a, _)| *a == admin).map(|(_, r)| *r) != Some(ess_ssh::OrgRole::Root) || (!want_label.is_empty() && scanned.label != want_label));
    // the organization's own account is not a member: never counted, never taken away (while it is in use; one
    // that is not in use, left by a failed set-up, is taken away like any other account nobody should have)
    let keep_admin = org.has_admin(server_id).map_err(e)?;
    let found = crate::org::Found {
        access: scanned.access.into_iter().filter(|a| !(keep_admin && *a == admin)).collect(),
        sudo: scanned.sudo.into_iter().filter(|a| !(keep_admin && *a == admin)).collect(),
        roles: scanned.roles.into_iter().filter(|(a, _)| !(keep_admin && *a == admin)).collect(),
        label: Some(scanned.label),
    };
    org.reconcile_access(server_id, &found).map_err(e)?;
    let plan = org.sync_plan_with(server_id, Some(&found)).map_err(e)?;
    let backfill = admin_stale && keep_admin;
    if plan.is_empty() && !backfill {
        return Ok(SyncReport { results: vec![], in_line: true, leftovers: vec![], ready: vec![], note: c.note.clone() });
    }
    let mut ops: Vec<AccessOp> = plan.allow.iter().map(|u| AccessOp::Allow { account: u.clone(), principals: vec![u.clone()], sudo: plan.sudo.contains(u), role: plan.roles.get(u).copied().unwrap_or(ess_ssh::OrgRole::Member) }).collect();
    ops.extend(plan.deny.iter().map(|u| AccessOp::Deny { account: u.clone() }));
    if backfill {
        ops.push(AccessOp::Allow { account: admin.clone(), principals: vec![admin.clone()], sudo: true, role: ess_ssh::OrgRole::Root });
    }
    let r = ess_ssh::org_access(server, key, via, pw.as_deref(), &org.server_paths(), &ops, Timeouts::default()).await;
    let results = match r {
        Ok(mut r) => {
            // the label of the organization's own account is a courtesy: never a failure of the sync, never recorded as a member
            if backfill {
                r.retain(|x| x.account != admin || plan.allow.contains(&admin) || plan.deny.contains(&admin));
            }
            r
        }
        Err(err) => {
            state.svc.record_change(&plan.vault_server_id, "org", "조직 접속 권한 맞추기", "error", &err.to_string());
            return Err(err.to_string());
        }
    };
    let allowed: Vec<(String, bool)> = results.iter().filter(|r| plan.allow.contains(&r.account)).map(|r| (r.account.clone(), r.ok)).collect();
    let denied: Vec<(String, bool)> = results.iter().filter(|r| plan.deny.contains(&r.account)).map(|r| (r.account.clone(), r.ok)).collect();
    org.record_sync(server_id, true, &allowed).map_err(e)?;
    org.record_sync(server_id, false, &denied).map_err(e)?;
    // sudo: what the server said is in place now (a failed allow leaves the record as the scan showed it)
    let sudo_now: Vec<(String, bool)> = results.iter().filter(|r| r.ok || plan.deny.contains(&r.account)).map(|r| (r.account.clone(), r.sudo)).collect();
    org.record_sudo(server_id, &sudo_now).map_err(e)?;
    let summary = format!("조직 접속 권한 맞추기 (허용 {}, 회수 {})", plan.allow.len(), plan.deny.len());
    let all_ok = results.iter().all(|r| r.ok);
    let detail = results.iter().map(|r| format!("{}: {}", r.account, r.message)).collect::<Vec<_>>().join("\n");
    state.svc.record_change(&plan.vault_server_id, "org", &summary, if all_ok { "applied" } else { "failed" }, &detail);
    Ok(SyncReport { results, in_line: false, leftovers: vec![], ready: vec![], note: c.note.clone() })
}

/// After a sync the person pressed: look for accounts that removed members left on the server (read-only) and
/// say which names are completely clean now. Never fails the sync: a server that cannot be read just reports nothing.
async fn leftovers(state: &State<'_, AppState>, server_id: &str, sudo: &Sudo, report: &mut SyncReport) {
    let org = match org(state) {
        Ok(o) => o,
        Err(_) => return,
    };
    if !org.is_enrolled(server_id).unwrap_or(false) {
        return;
    }
    let Ok(candidates) = org.leftover_candidates(server_id) else { return };
    if candidates.is_empty() {
        return;
    }
    let Ok(c) = chan(state, &org, server_id, sudo).await else { return };
    let Ok(present) = ess_ssh::org_leftovers(&c.server, &c.key, &c.via, c.pw.as_deref(), &OrgPaths::default(), &candidates, Timeouts::default()).await else { return };
    let clean: Vec<String> = candidates.iter().filter(|n| !present.contains(n)).cloned().collect();
    report.ready = org.record_scan(server_id, &clean, &present).unwrap_or_default();
    report.leftovers = present;
}

/// The addresses other PCs can use to reach this one (best effort: the one the system would use to leave).
fn local_ips() -> Vec<String> {
    let mut out = Vec::new();
    for probe in ["192.0.2.1:9", "[2001:db8::1]:9"] {
        let bind = if probe.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" };
        if let Ok(sock) = std::net::UdpSocket::bind(bind) {
            if sock.connect(probe).is_ok() {
                if let Ok(a) = sock.local_addr() {
                    let ip = a.ip().to_string();
                    if !a.ip().is_unspecified() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

/// Why the listener could not be opened the last time (a port that is taken, ...). Shown on the screen.
static LINK_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn set_link_error(err: Option<String>) {
    *LINK_ERROR.lock().unwrap_or_else(|x| x.into_inner()) = err;
}

fn link_status(o: &OrgService) -> R<Value> {
    let (port, _) = o.link_config().map_err(e)?;
    let (_, fingerprint) = o.link_identity().map_err(e)?;
    let error = LINK_ERROR.lock().unwrap_or_else(|x| x.into_inner()).clone();
    Ok(json!({ "port": port, "listening": o.link_listening().map(|a| a.to_string()), "error": error, "fingerprint": fingerprint, "ips": local_ips() }))
}

/// Start listening for members' PCs (replacing an earlier listener).
async fn link_up(o: &std::sync::Arc<OrgService>, port: u16) -> R<()> {
    let (identity, _) = o.link_identity().map_err(e)?;
    o.link_set_server(None);
    // The listener that was just stopped lets go of its port a moment later (its task ends at its next
    // await), so "in use" right after a restart on the same port is tried again for a short while.
    let mut tries = 0;
    let listener = loop {
        match tokio::net::TcpListener::bind(("0.0.0.0", port)).await {
            Ok(l) => break l,
            Err(x) if x.kind() == std::io::ErrorKind::AddrInUse && tries < 20 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(x) => return Err(format!("{port} 번 포트를 열지 못했습니다 (이미 쓰고 있거나 권한이 없습니다): {x}")),
        }
    };
    let o2 = o.clone();
    let handler: ess_link::Handler = std::sync::Arc::new(move |ip, req| {
        let o = o2.clone();
        Box::pin(async move { crate::org::link::handle(o, ip, req).await })
    });
    let o3 = o.clone();
    let admit: ess_link::Admit = std::sync::Arc::new(move |ip| o3.link_admit(ip));
    let h = ess_link::start_with(listener, &identity, handler, Some(admit)).map_err(|x| x.to_string())?;
    o.link_set_server(Some(h));
    Ok(())
}

/// After the organization file opens (or is made): listen for members' PCs. This host exists to serve them, so
/// there is no switch: the listener is up whenever the organization file is open, on the saved port (8443 at
/// first). It stays up while the vault is locked and goes down with the app. A port that cannot be opened is
/// kept as an error the settings screen shows, with the port field to choose another one.
async fn link_resume(o: &std::sync::Arc<OrgService>) -> Option<String> {
    if o.link_listening().is_some() {
        return None;
    }
    let (port, _) = o.link_config().ok()?;
    let err = link_up(o, port).await.err();
    set_link_error(err.clone());
    err
}

/// A random key for a new organization file: 256 bits, hex. Nobody ever types it.
fn new_org_key() -> String {
    let bytes: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(ess_core::crypto::random_bytes());
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Open the organization file with the key the vault holds, once the vault is open (called when the vault is
/// unlocked and after a backup brought an organization to this PC). Does nothing when there is no file, it is
/// already open (it stays open while this PC serves members), or the vault has no key for it yet (an older
/// organization: it asks for its password once). A wrong key is tried only once, so it cannot lock anything out.
pub async fn auto_open(svc: &std::sync::Arc<crate::service::Service>, o: &std::sync::Arc<OrgService>) -> Option<String> {
    let st = o.status();
    if !st.exists || st.unlocked || !svc.status().unlocked {
        return None;
    }
    let key = svc.org_key()?;
    let o2 = o.clone();
    let opened = tauri::async_runtime::spawn_blocking(move || o2.unlock(&key)).await.ok()?;
    opened.ok()?;
    link_resume(o).await
}

pub async fn call(app: AppHandle, state: State<'_, AppState>, op: &str, a: Value) -> R<Value> {
    let o = state.org.clone();
    // The organization file is only usable while the vault is open (it locks with it): nothing but
    // looking at the state and locking works otherwise, whatever the command.
    if !matches!(op, "status" | "lock") {
        org(&state)?;
    }
    match op {
        "status" => ok(o.status()),
        "lock" => {
            o.lock();
            ok(json!({}))
        }
        "create" => {
            #[derive(Deserialize)]
            struct A {
                name: String,
                root_username: String,
            }
            let a: A = args(&a)?;
            if !state.svc.status().unlocked {
                return Err("금고가 잠겨 있습니다".into());
            }
            // The organization file is opened with a key of its own that nobody types: the vault holds it, so
            // opening the vault opens the organization. It goes into the vault first, so a file never exists
            // without its key.
            let key = new_org_key();
            state.svc.set_org_key(Some(&key)).map_err(e)?;
            let o2 = o.clone();
            let k2 = key.clone();
            let made = tauri::async_runtime::spawn_blocking(move || o2.create(&a.name, &a.root_username, &k2)).await.map_err(|x| x.to_string())?;
            if let Err(err) = made {
                let _ = state.svc.set_org_key(None);
                return Err(e(err));
            }
            // a new organization starts taking members' sign-ins at once
            ok(json!({ "link_error": link_resume(&o).await }))
        }
        "unlock" => {
            #[derive(Deserialize)]
            struct A {
                password: String,
            }
            let a: A = args(&a)?;
            org(&state)?;
            let o2 = o.clone();
            let pw = a.password.clone();
            tauri::async_runtime::spawn_blocking(move || o2.unlock(&pw)).await.map_err(|x| x.to_string())?.map_err(e)?;
            // An organization made before the vault held its key: remember the password that just worked, so from
            // now on opening the vault opens the organization.
            if state.svc.org_key().map(|k| k.as_str() != a.password).unwrap_or(true) {
                let _ = state.svc.set_org_key(Some(&a.password));
            }
            ok(json!({ "link_error": link_resume(&o).await }))
        }
        "view" => {
            org(&state)?;
            ok(o.view().map_err(e)?)
        }
        "add_member" => {
            #[derive(Deserialize)]
            struct A {
                role: String,
                username: String,
                #[serde(default)]
                parent_id: Option<String>,
                /// The one IP or range the member may sign in from (required).
                #[serde(default)]
                allowed_ip: String,
                /// The name shown for the person; the account name (`username`) is what servers and certificates use.
                #[serde(default)]
                display_name: String,
                #[serde(default)]
                tags: Vec<String>,
            }
            let a: A = args(&a)?;
            let role = match a.role.as_str() {
                "subadmin" => Role::SubAdmin,
                "user" => Role::User,
                _ => return Err("역할은 부관리자나 사용자여야 합니다".into()),
            };
            let o2 = o.clone();
            let (name, tags) = (a.display_name.clone(), a.tags.clone());
            let username = a.username.trim().to_string();
            // check the name and the labels before anything is made, so a bad label does not leave a half-made person
            o.check_profile(&name, &tags).map_err(e)?;
            let m = tauri::async_runtime::spawn_blocking(move || {
                let m = o2.add_member_in(role, a.username.trim(), a.parent_id.as_deref(), &a.allowed_ip)?;
                if !name.trim().is_empty() || !tags.is_empty() {
                    if let Some(id) = o2.view()?.members.iter().find(|x| x.username == username).map(|x| x.id.clone()) {
                        o2.set_member_profile(&id, &name, &tags)?;
                    }
                }
                Ok::<_, ess_core::Error>(m)
            }).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(m)
        }
        "reset_member" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            let m = tauri::async_runtime::spawn_blocking(move || o2.reset_member(&a.id)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(m)
        }
        "set_disabled" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
                disabled: bool,
            }
            let a: A = args(&a)?;
            // The servers have to follow (take the access away, or give it back); the screen does that
            // one server at a time so it can ask for a sudo password where it needs one.
            let affected = o.set_disabled(&a.id, a.disabled).map_err(e)?;
            ok(json!({ "affected": affected }))
        }
        "move_user" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
                new_parent: String,
            }
            let a: A = args(&a)?;
            let affected = o.move_user(&a.id, &a.new_parent).map_err(e)?;
            ok(json!({ "affected": affected }))
        }
        "set_inherit" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
                #[serde(default)]
                server_id: Option<String>,
                on: bool,
            }
            let a: A = args(&a)?;
            let affected = o.set_inherit(&a.id, a.server_id.as_deref(), a.on).map_err(e)?;
            ok(json!({ "affected": affected }))
        }
        "remove_member" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
            }
            let a: A = args(&a)?;
            let affected = o.remove_member(&a.id).map_err(e)?;
            ok(json!({ "affected": affected }))
        }
        "add_server" => {
            #[derive(Deserialize)]
            struct A {
                vault_server_id: String,
            }
            let a: A = args(&a)?;
            org(&state)?;
            let (server, _, _) = state.svc.terminal_target_plain(&a.vault_server_id).map_err(e)?;
            let id = o.add_server(&server.name, &server.host, server.port, &a.vault_server_id).map_err(e)?;
            o.set_host_key(&id, server.host_key_fingerprint.as_deref()).map_err(e)?;
            ok(json!({ "id": id }))
        }
        "enroll" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            let vault_id = o.server_vault_id(&a.server_id).map_err(e)?;
            if o.is_locked(&a.server_id).map_err(e)? {
                return Err("이 서버는 조직 전용으로 잠겨 있어 개인 키로는 들어갈 수 없습니다. 잠금을 먼저 풀고 다시 하세요.".into());
            }
            let (server, key, via) = state.svc.terminal_target_plain(&vault_id).map_err(e)?;
            o.set_host_key(&a.server_id, server.host_key_fingerprint.as_deref()).map_err(e)?;
            let pw = pick_sudo(&state.svc, &vault_id, &key, a.sudo.sudo_password.clone(), a.sudo.use_login_password);
            let ca = o.ca_public().map_err(e)?;
            let mut r = ess_ssh::org_enroll(&server, &key, &via, pw.as_deref(), &ca, &o.server_paths(), Timeouts::default()).await;
            match &mut r {
                Ok(rep) => {
                    state.svc.record_change(&vault_id, "org", "서버가 조직 CA 를 믿도록 설정", super::outcome_key(rep.outcome), &rep.detail);
                    if rep.outcome == ess_ssh::ChangeOutcome::Applied {
                        o.mark_enrolled(&a.server_id).map_err(e)?;
                        // the organization's own account (made with the vault's account, once; used from now on)
                        let note = ensure_admin(&o, &a.server_id, &server, &key, &via, pw.as_deref()).await;
                        state.svc.record_change(&vault_id, "org", "조직 관리 계정", "applied", &note);
                        rep.detail = format!("{} {}", rep.detail, note).trim().to_string();
                        // the organization's emergency key goes onto every server that joins
                        if o.emergency().map_err(e)?.is_some() && o.has_admin(&a.server_id).map_err(e)? {
                            let m = match emergency_put(&state, &o, &a.server_id).await {
                                Ok(()) => "비상 키를 서버에 넣었습니다.".to_string(),
                                Err(err) => format!("비상 키를 서버에 넣지 못했습니다({err}). 서버 탭에서 '비상 키 다시 넣기'를 하세요."),
                            };
                            rep.detail = format!("{} {}", rep.detail, m).trim().to_string();
                        }
                    }
                }
                Err(err) => state.svc.record_change(&vault_id, "org", "서버가 조직 CA 를 믿도록 설정", "error", &err.to_string()),
            }
            ok(r.map_err(e)?)
        }
        "remove_server" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
                #[serde(default)]
                force: bool,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            // Asked before anything is done on the server: a refusal must not come after the access was taken away.
            o.authorize(ess_host::authz::Action::RemoveServer).map_err(e)?;
            // Take the access away first (what the server really has, not only what the record says), then
            // take the server out of the organization: sshd stops trusting the CA and our files are removed.
            let mut note = String::new();
            if o.is_enrolled(&a.server_id).map_err(e)? {
                let vault_id = o.server_vault_id(&a.server_id).map_err(e)?;
                // a server locked to the organization does not let the vault's key in: lift the lock first (as the
                // organization's own account), so the rest of the clean-up can work with the vault's account
                if o.is_locked(&a.server_id).map_err(e)? {
                    match unlock_now(&state, &o, &a.server_id).await {
                        Ok(_) => {}
                        Err(err) if a.force => note.push_str(&format!("서버의 조직 전용 잠금을 풀지 못했습니다({err}). 서버에서 직접 확인하세요.  ")),
                        Err(err) => return Err(format!("서버의 조직 전용 잠금을 먼저 풀지 못했습니다: {err}. 그래도 빼려면 '강제로 빼기'를 하세요.")),
                    }
                }
                let (server, key, via) = state.svc.terminal_target_plain(&vault_id).map_err(e)?;
                let pw = pick_sudo(&state.svc, &vault_id, &key, a.sudo.sudo_password.clone(), a.sudo.use_login_password);
                let paths = OrgPaths::default();
                let admin = o.admin_account().map_err(e)?;
                let mut left: std::collections::BTreeSet<String> = o.installed_on(&a.server_id).map_err(e)?.into_iter().collect();
                match ess_ssh::org_scan(&server, &key, &via, pw.as_deref(), &paths, Timeouts::default()).await {
                    Ok(found) => left.extend(found.access.into_iter().chain(found.sudo)),
                    Err(err) if a.force => note = format!("서버를 읽지 못했습니다({err}). 기록에 있는 계정만 회수했습니다.  "),
                    Err(err) => return Err(format!("서버에서 현재 상태를 읽지 못했습니다: {err}. 그래도 빼려면 '강제로 빼기'를 하세요.")),
                }
                // the organization's own account goes last, on its own (below)
                let admin_seen = left.remove(&admin);
                if !left.is_empty() {
                    let ops: Vec<AccessOp> = left.iter().map(|u| AccessOp::Deny { account: u.clone() }).collect();
                    match ess_ssh::org_access(&server, &key, &via, pw.as_deref(), &paths, &ops, Timeouts::default()).await {
                        Ok(rs) if rs.iter().all(|r| r.ok) => {}
                        Ok(_) if a.force => note.push_str("일부 계정의 권한을 서버에서 회수하지 못했지만 강제로 뺐습니다."),
                        Err(_) if a.force => note.push_str("서버에 닿지 못해 서버의 권한 파일은 그대로 남았습니다."),
                        Ok(_) => return Err("일부 계정의 권한을 서버에서 회수하지 못했습니다. 그래도 빼려면 '강제로 빼기'를 하세요.".into()),
                        Err(err) => return Err(format!("서버에서 권한을 회수하지 못했습니다: {err}. 그래도 빼려면 '강제로 빼기'를 하세요.")),
                    }
                }
                // the organization's own account: deleted with its home folder (the vault's account does this, not itself)
                if (admin_seen || o.has_admin(&a.server_id).map_err(e)?) && server.user != admin {
                    match ess_ssh::org_purge(&server, &key, &via, pw.as_deref(), &paths, std::slice::from_ref(&admin), ess_ssh::HomeAction::Remove, Timeouts::default()).await {
                        Ok(rs) if rs.iter().all(|r| r.ok) => {}
                        Ok(_) | Err(_) if a.force => note.push_str(&format!("조직 관리 계정 '{admin}' 을 서버에서 지우지 못했습니다. 서버에서 직접 지워 주세요.  ")),
                        Ok(rs) => return Err(format!("조직 관리 계정 '{admin}' 을 서버에서 지우지 못했습니다: {}. 그래도 빼려면 '강제로 빼기'를 하세요.", rs.iter().map(|r| r.message.clone()).collect::<Vec<_>>().join(" "))),
                        Err(err) => return Err(format!("조직 관리 계정 '{admin}' 을 서버에서 지우지 못했습니다: {err}. 그래도 빼려면 '강제로 빼기'를 하세요.")),
                    }
                    let _ = o.set_admin(&a.server_id, false);
                }
                match ess_ssh::org_unenroll(&server, &key, &via, pw.as_deref(), &paths, Timeouts::default()).await {
                    Ok(r) if r.outcome == ess_ssh::ChangeOutcome::Applied => {
                        if !r.detail.is_empty() && r.detail.contains("지우지 못했습니다") {
                            note.push_str(&r.detail);
                        }
                    }
                    Ok(r) if a.force => note.push_str(&format!("서버가 조직의 인증서를 믿는 설정은 그대로입니다: {}", r.detail)),
                    Err(err) if a.force => note.push_str(&format!("서버가 조직의 인증서를 믿는 설정은 그대로입니다: {err}")),
                    Ok(r) => return Err(format!("서버에서 조직 설정을 풀지 못했습니다: {}. 그래도 빼려면 '강제로 빼기'를 하세요.", r.detail)),
                    Err(err) => return Err(format!("서버에서 조직 설정을 풀지 못했습니다: {err}. 그래도 빼려면 '강제로 빼기'를 하세요.")),
                }
            }
            o.remove_server(&a.server_id).map_err(e)?;
            ok(json!({ "note": note }))
        }
        "emergency_status" => ok(o.emergency_info().map_err(e)?),
        "emergency_create" => {
            #[derive(Deserialize)]
            struct A {
                passphrase: String,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            let (o2, p) = (o.clone(), zeroize::Zeroizing::new(a.passphrase));
            tauri::async_runtime::spawn_blocking(move || o2.emergency_create(&p)).await.map_err(|x| x.to_string())?.map_err(e)?;
            // onto every server that has the organization's own account
            let mut results = Vec::new();
            for sv in o.view().map_err(e)?.servers.iter().filter(|s| s.enrolled_at.is_some() && s.admin_account.is_some()) {
                let r = emergency_put(&state, &o, &sv.id).await;
                results.push(json!({ "server": sv.name, "ok": r.is_ok(), "message": r.err().unwrap_or_default() }));
            }
            ok(json!({ "status": o.emergency_info().map_err(e)?, "results": results }))
        }
        "emergency_put" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            emergency_put(&state, &o, &a.server_id).await?;
            ok(json!({}))
        }
        "emergency_open" => {
            #[derive(Deserialize)]
            struct A {
                passphrase: String,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            let (o2, p) = (o.clone(), zeroize::Zeroizing::new(a.passphrase));
            tauri::async_runtime::spawn_blocking(move || o2.emergency_unlock(&p)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(o.emergency_info().map_err(e)?)
        }
        "emergency_close" => {
            o.emergency_close();
            ok(o.emergency_info().map_err(e)?)
        }
        "lock_server" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            if o.emergency().map_err(e)?.is_none() {
                return Err("먼저 비상 키를 만드세요. 잠금 뒤에 들어갈 마지막 길이 됩니다.".into());
            }
            if !o.is_enrolled(&a.server_id).map_err(e)? {
                return Err("이 서버는 아직 조직에 설정되지 않았습니다.".into());
            }
            // the emergency key must be on the server before the door is closed
            emergency_put(&state, &o, &a.server_id).await?;
            let c = admin_chan(&state, &o, &a.server_id).await?;
            let vault_id = o.server_vault_id(&a.server_id).map_err(e)?;
            let r = ess_ssh::org_lock(&c.server, &c.key, &c.via, &OrgPaths::default(), Timeouts::default()).await;
            match &r {
                Ok(rep) => {
                    state.svc.record_change(&vault_id, "org", "서버를 조직 전용으로 잠금", super::outcome_key(rep.outcome), &rep.detail);
                    if rep.outcome == ess_ssh::ChangeOutcome::Applied {
                        o.set_locked(&a.server_id, true).map_err(e)?;
                    }
                }
                Err(err) => state.svc.record_change(&vault_id, "org", "서버를 조직 전용으로 잠금", "error", &err.to_string()),
            }
            ok(r.map_err(|x| x.to_string())?)
        }
        "unlock_server" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            ok(unlock_now(&state, &o, &a.server_id).await?)
        }
        "grant" => {
            #[derive(Deserialize)]
            struct A {
                user_id: String,
                server_id: String,
                #[serde(default)]
                expires_at: Option<u64>,
                /// The member may also use sudo on that server (default: no).
                #[serde(default)]
                grant_sudo: bool,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            org(&state)?;
            o.grant(&a.user_id, &a.server_id, a.expires_at, a.grant_sudo).map_err(e)?;
            ok(sync(&state, &a.server_id, &a.sudo).await?)
        }
        "revoke" => {
            #[derive(Deserialize)]
            struct A {
                user_id: String,
                server_id: String,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            org(&state)?;
            // Asked again after a sudo password was typed: the grant is gone by then, but the server must still be
            // brought in line (the access has to leave the server, not only the record).
            if o.has_grant(&a.user_id, &a.server_id).map_err(e)? {
                o.revoke(&a.user_id, &a.server_id).map_err(e)?;
            }
            ok(sync(&state, &a.server_id, &a.sudo).await?)
        }
        "sync" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            let mut r = sync(&state, &a.server_id, &a.sudo).await?;
            leftovers(&state, &a.server_id, &a.sudo, &mut r).await;
            ok(r)
        }
        "sessions" => {
            // Who logged in with a certificate of this organization, read from the target server's own log.
            #[derive(Deserialize)]
            struct A {
                server_id: String,
                #[serde(default)]
                days: Option<u32>,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            org(&state)?;
            if !o.is_enrolled(&a.server_id).map_err(e)? {
                return Err("이 서버는 아직 조직에 설정되지 않았습니다.".into());
            }
            let c = chan(&state, &o, &a.server_id, &a.sudo).await?;
            let ca = o.view().map_err(e)?.ca_fingerprint;
            let all = ess_ssh::org_sessions(&c.server, &c.key, &c.via, c.pw.as_deref(), a.days.unwrap_or(7), Timeouts::default()).await.map_err(|x| x.to_string())?;
            // only this organization's certificates: a login with some other CA's certificate is not ours to show
            let (mine, other): (Vec<_>, Vec<_>) = all.into_iter().partition(|s| s.ca == ca);
            ok(json!({ "sessions": mine, "other": other.len() }))
        }
        "purge" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
                names: Vec<String>,
                home: ess_ssh::HomeAction,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            let org = org(&state)?;
            // only names of removed members, and only on a server that is set up
            for n in &a.names {
                if !org.is_retired_name(n).map_err(e)? {
                    return Err(format!("'{n}' 은(는) 삭제한 구성원의 이름이 아닙니다"));
                }
            }
            if !org.is_enrolled(&a.server_id).map_err(e)? {
                return Err("이 서버는 아직 조직에 설정되지 않았습니다.".into());
            }
            let vault_id = org.server_vault_id(&a.server_id).map_err(e)?;
            // the account ESS itself logs in with is never deleted (the script's own guard only knows the account it runs as)
            let (vault_server, _, _) = state.svc.terminal_target_plain(&vault_id).map_err(e)?;
            if a.names.contains(&vault_server.user) {
                return Err(format!("'{}' 은(는) ESS 가 이 서버에 접속하는 데 쓰는 계정이라 지울 수 없습니다", vault_server.user));
            }
            let c = chan(&state, &org, &a.server_id, &a.sudo).await?;
            let results = ess_ssh::org_purge(&c.server, &c.key, &c.via, c.pw.as_deref(), &OrgPaths::default(), &a.names, a.home, Timeouts::default()).await.map_err(|x| x.to_string())?;
            let cleaned: Vec<String> = results.iter().filter(|r| r.ok).map(|r| r.account.clone()).collect();
            let ready = org.record_scan(&a.server_id, &cleaned, &[]).map_err(e)?;
            let all_ok = results.iter().all(|r| r.ok);
            let detail = results.iter().map(|r| format!("{}: {}", r.account, r.message)).collect::<Vec<_>>().join("\n");
            state.svc.record_change(&vault_id, "org", &format!("삭제한 구성원의 계정 정리 ({}개)", a.names.len()), if all_ok { "applied" } else { "failed" }, &detail);
            ok(json!({ "results": results, "ready": ready }))
        }
        "retired_check" => {
            // Look (read-only) for accounts of removed members on one server: which names are gone there, which are not.
            #[derive(Deserialize)]
            struct A {
                server_id: String,
                #[serde(flatten)]
                sudo: Sudo,
            }
            let a: A = args(&a)?;
            let org = org(&state)?;
            if !org.is_enrolled(&a.server_id).map_err(e)? {
                return Err("이 서버는 아직 조직에 설정되지 않았습니다.".into());
            }
            let names = org.retired_names().map_err(e)?;
            if names.is_empty() {
                return ok(json!({ "present": Vec::<String>::new(), "ready": Vec::<String>::new() }));
            }
            let c = chan(&state, &org, &a.server_id, &a.sudo).await?;
            let present = ess_ssh::org_leftovers(&c.server, &c.key, &c.via, c.pw.as_deref(), &OrgPaths::default(), &names, Timeouts::default()).await.map_err(|x| x.to_string())?;
            let clean: Vec<String> = names.iter().filter(|n| !present.contains(n)).cloned().collect();
            let ready = org.record_scan(&a.server_id, &clean, &present).map_err(e)?;
            ok(json!({ "present": present, "ready": ready }))
        }
        "check" => {
            #[derive(Deserialize)]
            struct A {
                user_id: String,
                server_id: String,
            }
            let a: A = args(&a)?;
            org(&state)?;
            let vault_id = o.server_vault_id(&a.server_id).map_err(e)?;
            if !o.is_installed(&a.user_id, &a.server_id).map_err(e)? {
                return Err("이 사용자의 접속 권한이 서버에 아직 설치되지 않았습니다. '서버와 맞추기'를 먼저 하세요.".into());
            }
            let (server, _key, via) = state.svc.terminal_target_plain(&vault_id).map_err(e)?;
            let (username, cred) = o.issue_check(&a.user_id, &a.server_id).map_err(e)?;
            match ess_ssh::org_check_login(&server, &username, &cred, &via, Timeouts::default()).await {
                Ok(who) if who == username => ok(json!({ "ok": true, "message": format!("인증서로 {who} 계정에 접속했습니다") })),
                Ok(who) => ok(json!({ "ok": false, "message": format!("다른 계정({who})으로 접속됐습니다") })),
                Err(err) => ok(json!({ "ok": false, "message": format!("인증서로 접속하지 못했습니다: {err}") })),
            }
        }
        "release_name" => {
            #[derive(Deserialize)]
            struct A {
                username: String,
            }
            let a: A = args(&a)?;
            o.release_username(&a.username).map_err(e)?;
            ok(json!({}))
        }
        "settings_set" => {
            #[derive(Deserialize)]
            struct A {
                #[serde(default)]
                default_password: Option<String>,
                #[serde(default)]
                otp_required: Option<bool>,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_settings(a.default_password.as_deref(), a.otp_required)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "set_member_profile" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
                #[serde(default)]
                display_name: String,
                #[serde(default)]
                tags: Vec<String>,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_member_profile(&a.id, &a.display_name, &a.tags)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "set_member_net" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
                allowed_ip: String,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_member_net(&a.id, &a.allowed_ip)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "cert_policy_set" => {
            #[derive(Deserialize)]
            struct A {
                #[serde(default)]
                hours: Option<u32>,
                #[serde(default)]
                bind_ip: Option<bool>,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_cert_policy(a.hours, a.bind_ip)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "ip_optional_set" => {
            #[derive(Deserialize)]
            struct A {
                on: bool,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_ip_optional(a.on)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "member_lock_set" => {
            #[derive(Deserialize)]
            struct A {
                minutes: u32,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_member_lock_minutes(a.minutes)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "record_set" => {
            #[derive(Deserialize)]
            struct A {
                #[serde(default)]
                on: Option<bool>,
                #[serde(default)]
                days: Option<u32>,
                #[serde(default)]
                required: Option<bool>,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.set_record_policy(a.on, a.days, a.required)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "rec_list" => {
            let o2 = o.clone();
            let list = tauri::async_runtime::spawn_blocking(move || o2.rec_list()).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({ "recordings": list }))
        }
        "rec_read" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            let (meta, text, cut, ended) = tauri::async_runtime::spawn_blocking(move || o2.rec_text(&a.id, ess_core::sesslog::MAX_TEXT_BYTES).map(|(m, t, c)| (m, t, c, o2.rec_ended(&a.id)))).await.map_err(|x| x.to_string())?.map_err(e)?;
            o.audit("rec_view", &format!("{} · {} · {}", meta.member, meta.server_name, meta.started)).map_err(e)?;
            ok(json!({ "server_name": meta.server_name, "member": meta.member, "started": meta.started, "text": text, "cut": cut, "source": meta.source, "cert_serial": meta.cert_serial, "ended": ended }))
        }
        "rec_search" => {
            #[derive(Deserialize)]
            struct A {
                query: String,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            let n = a.query.trim().chars().count();
            let hits = tauri::async_runtime::spawn_blocking(move || o2.rec_search(&a.query)).await.map_err(|x| x.to_string())?.map_err(e)?;
            // the text itself is not written down (it may be a secret someone is looking for): only that a search was made
            o.audit("rec_search", &format!("본문 검색 ({n}자), 일치 {}건", hits.len())).map_err(e)?;
            ok(json!({ "hits": hits }))
        }
        "rec_export" => {
            use tauri_plugin_dialog::DialogExt;
            #[derive(Deserialize)]
            struct A {
                id: String,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            let (member, server, started, text) = tauri::async_runtime::spawn_blocking(move || o2.rec_full_text(&a.id)).await.map_err(|x| x.to_string())?.map_err(e)?;
            let safe = |s: &str| -> String { s.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(40).collect() };
            let name = format!("ESS-org-{}-{}-{started}.txt", safe(&member), safe(&server));
            let app2 = app.clone();
            let picked = tauri::async_runtime::spawn_blocking(move || app2.dialog().file().set_title("터미널 기록 저장").set_file_name(name).add_filter("텍스트", &["txt"]).blocking_save_file())
                .await
                .map_err(|x| x.to_string())?;
            let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return ok(json!({ "saved": null })) };
            o.audit("rec_export", &format!("{member} · {server} · {started} → 암호화되지 않은 텍스트 파일 {}", path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default())).map_err(e)?;
            std::fs::write(&path, text.as_bytes()).map_err(|x| x.to_string())?;
            ok(json!({ "saved": path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default() }))
        }
        "syslog_set" => {
            #[derive(Deserialize)]
            struct A {
                host: String,
                port: u16,
                tcp: bool,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            let target = if a.host.trim().is_empty() { None } else { Some(ess_host::auditlog::SyslogTarget { host: a.host.trim().to_string(), port: a.port, tcp: a.tcp }) };
            tauri::async_runtime::spawn_blocking(move || o2.set_syslog(target)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "syslog_test" => {
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.syslog_test()).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "syslog_status" => ok(json!({ "last": crate::org::syslog_status().map(|(t, err)| json!({ "at": t, "error": err })) })),
        "audit_report" => {
            let o2 = o.clone();
            let r = tauri::async_runtime::spawn_blocking(move || o2.audit_report()).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(r)
        }
        "rec_delete" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
            }
            let a: A = args(&a)?;
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.rec_delete(&a.id)).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        "dissolve" => {
            let o2 = o.clone();
            tauri::async_runtime::spawn_blocking(move || o2.dissolve()).await.map_err(|x| x.to_string())?.map_err(e)?;
            ok(json!({}))
        }
        // ---- the host listens for members' PCs ----
        // vault server id -> the organization account a terminal on it is entered with
        "admin_logins" => ok(json!(o.admin_logins().into_iter().collect::<std::collections::BTreeMap<_, _>>())),
        "link_status" => ok(link_status(&o)?),
        "link_start" => {
            #[derive(Deserialize)]
            struct A {
                #[serde(default)]
                port: Option<u16>,
            }
            let a: A = args(&a)?;
            o.authorize(ess_host::authz::Action::AddServer).map_err(e)?;
            let port = a.port.unwrap_or(o.link_config().map_err(e)?.0);
            if port < 1024 {
                return Err("1024 이상의 포트를 쓰세요 (예: 8443)".into());
            }
            let (old, _) = o.link_config().map_err(e)?;
            if let Err(err) = link_up(&o, port).await {
                // the new port could not be opened: go back to the one that worked
                if port != old {
                    let _ = link_up(&o, old).await;
                }
                set_link_error(Some(err.clone()));
                return Err(err);
            }
            set_link_error(None);
            o.link_remember(port, true).map_err(e)?;
            ok(link_status(&o)?)
        }
        // "link_stop" is gone: a host that exists to serve members does not switch itself off. Closing the
        // app (or locking the organization file) ends it.
        other => Err(format!("unknown organization operation: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A port that is free right now.
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn the_host_takes_members_whenever_the_organization_file_is_open_with_no_switch_to_turn_it_off() {
        let d = tempfile::tempdir().unwrap();
        let o = std::sync::Arc::new(OrgService::new(d.path().join("organization.ess-org")));
        o.create("Acme", "hhok", "correct horse battery staple").unwrap();
        // an organization an older version left "switched off" is picked up too
        let port = free_port();
        o.link_remember(port, false).unwrap();
        assert!(o.link_listening().is_none());
        assert_eq!(link_resume(&o).await, None, "a free port opens without an error");
        assert_eq!(o.link_listening().map(|a| a.port()), Some(port));
        // asking again while it is up changes nothing (no rebinding of its own port)
        assert_eq!(link_resume(&o).await, None);
        assert_eq!(o.link_listening().map(|a| a.port()), Some(port));
        // the file locks: the listener goes with it; opening it again brings the listener back
        o.lock();
        assert!(o.link_listening().is_none());
        o.unlock("correct horse battery staple").unwrap();
        assert_eq!(link_resume(&o).await, None);
        assert_eq!(o.link_listening().map(|a| a.port()), Some(port));
        // a port someone else holds is an error the screen can show, not a silent "on"
        o.link_set_server(None);
        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let tp = taken.local_addr().unwrap().port();
        o.link_remember(tp, true).unwrap();
        let err = link_resume(&o).await.expect("the port is taken");
        assert!(err.contains(&tp.to_string()), "{err}");
        assert!(o.link_listening().is_none());
        assert_eq!(link_status(&o).unwrap()["error"].as_str().map(|s| s.contains(&tp.to_string())), Some(true));
    }
}
