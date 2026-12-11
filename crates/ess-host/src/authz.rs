//! Who may do what in the organization, decided in one place.
//!
//! [`can`] answers "may `actor` do `action` right now?" from the organization data alone. Every
//! request the host receives must pass through it with the *logged-in person's* id, never with an
//! id the client names for itself.
//!
//! The rules, in short:
//!
//! * A disabled actor can do nothing. A plain user can only ask for their own certificate.
//! * Authority never flows upward or sideways. A sub-admin can only act on users directly under
//!   them: never on the root, another sub-admin or another sub-admin's users, and never on
//!   themselves (they cannot, for example, reset their own password through the admin path).
//! * Root only: appointing and dismissing sub-admins, adding or removing servers, sudo, changing
//!   settings, backup and restore, and moving users between sub-admins.
//! * A sub-admin may give a server only if they hold it themselves (active, not expired), and only
//!   to their own users. They may revoke any grant of their own users.
//! * The root reaches every server without a grant record, so it passes the certificate check
//!   as soon as the organization has a server.

use crate::org::{Member, Org, Role};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, AuthzError>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthzError {
    #[error("요청한 사람을 찾을 수 없습니다")]
    ActorNotFound,
    #[error("비활성화된 계정은 아무 일도 할 수 없습니다")]
    ActorDisabled,
    #[error("대상을 찾을 수 없습니다: {0}")]
    TargetNotFound(String),
    #[error("서버를 찾을 수 없습니다: {0}")]
    ServerNotFound(String),
    #[error("관리 권한이 없습니다")]
    NotAdmin,
    #[error("조직의 root 만 할 수 있는 일입니다")]
    RootOnly,
    #[error("내 아래 사용자에게만 할 수 있는 일입니다")]
    OutOfScope,
    #[error("이 대상에게는 할 수 없는 일입니다: {0}")]
    InvalidTarget(&'static str),
    #[error("root 는 비활성화할 수 없습니다")]
    CannotDisableRoot,
    #[error("내가 가진 서버에만 권한을 줄 수 있습니다")]
    ServerNotHeld,
    #[error("본인의 인증서만 받을 수 있습니다")]
    NotSelf,
    #[error("접속할 수 있는 서버가 없어 인증서를 발급할 수 없습니다")]
    NoActiveGrant,
}

/// What somebody wants to do. Ids are member / server ids from [`Org`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    // root only
    CreateSubAdmin,
    DismissSubAdmin,
    AddServer,
    RemoveServer,
    GrantSudo,
    ChangeOrgSettings,
    Backup,
    Restore,
    /// Switching a user's taking over of the sub-admin's servers on or off.
    SetInherit,
    // root, or a sub-admin within their own users
    CreateUser {
        parent: String,
    },
    /// Moving users between sub-admins is root only.
    MoveUser {
        user: String,
        new_parent: String,
    },
    /// Disabling and re-enabling.
    SetDisabled {
        user: String,
    },
    /// Removing a user (a sub-admin is removed with [`Action::DismissSubAdmin`]).
    DeleteUser {
        user: String,
    },
    ResetTotp {
        user: String,
    },
    ResetPassword {
        user: String,
    },
    GrantServer {
        user: String,
        server: String,
    },
    RevokeServer {
        user: String,
        server: String,
    },
    // everybody, for themselves
    IssueCertificate {
        user: String,
    },
}

/// May `actor_id` do `action` at time `now` (unix seconds; only the "does the sub-admin still
/// hold this server" and "has a live grant" checks look at it)?
pub fn can(org: &Org, actor_id: &str, action: &Action, now: u64) -> Result<()> {
    let actor = org.member(actor_id).ok_or(AuthzError::ActorNotFound)?;
    if actor.disabled {
        return Err(AuthzError::ActorDisabled);
    }
    if let Action::IssueCertificate { user } = action {
        return can_issue(org, actor, user, now);
    }
    if actor.role == Role::User {
        return Err(AuthzError::NotAdmin);
    }
    let root = actor.role == Role::Root;

    match action {
        Action::CreateSubAdmin
        | Action::DismissSubAdmin
        | Action::AddServer
        | Action::RemoveServer
        | Action::GrantSudo
        | Action::ChangeOrgSettings
        | Action::Backup
        | Action::SetInherit
        | Action::Restore => root_only(root),

        Action::CreateUser { parent } => {
            let p = target(org, parent)?;
            if root {
                if p.role != Role::SubAdmin {
                    return Err(AuthzError::InvalidTarget("구성원은 관리자(부관리자) 아래에만 둘 수 있습니다. 먼저 관리자를 만드세요"));
                }
                Ok(())
            } else if p.id == actor.id {
                Ok(())
            } else {
                Err(AuthzError::OutOfScope)
            }
        }

        Action::MoveUser { user, new_parent } => {
            root_only(root)?;
            let u = target(org, user)?;
            let p = target(org, new_parent)?;
            if u.role != Role::User {
                return Err(AuthzError::InvalidTarget("사용자만 옮길 수 있습니다"));
            }
            if p.role != Role::SubAdmin {
                return Err(AuthzError::InvalidTarget("구성원은 관리자(부관리자) 아래에만 둘 수 있습니다"));
            }
            Ok(())
        }

        Action::SetDisabled { user } | Action::DeleteUser { user } => {
            let t = target(org, user)?;
            if root {
                if t.role == Role::Root {
                    return Err(AuthzError::CannotDisableRoot);
                }
                Ok(())
            } else {
                own_user(actor, t)
            }
        }

        Action::ResetTotp { user } | Action::ResetPassword { user } => {
            let t = target(org, user)?;
            if root {
                Ok(())
            } else {
                own_user(actor, t)
            }
        }

        Action::GrantServer { user, server } => {
            let t = target(org, user)?;
            if org.server(server).is_none() {
                return Err(AuthzError::ServerNotFound(server.clone()));
            }
            if root {
                not_root_target(t)
            } else {
                own_user(actor, t)?;
                if org.active_grant(&actor.id, server, now).is_none() {
                    return Err(AuthzError::ServerNotHeld);
                }
                Ok(())
            }
        }

        Action::RevokeServer { user, server: _ } => {
            let t = target(org, user)?;
            if root {
                not_root_target(t)
            } else {
                own_user(actor, t)
            }
        }

        Action::IssueCertificate { .. } => unreachable!("handled above"),
    }
}

/// Giving a server with or without sudo: the sudo part is root only, the rest follows
/// [`Action::GrantServer`].
pub fn can_grant(
    org: &Org,
    actor_id: &str,
    user: &str,
    server: &str,
    sudo: bool,
    now: u64,
) -> Result<()> {
    can(
        org,
        actor_id,
        &Action::GrantServer {
            user: user.to_string(),
            server: server.to_string(),
        },
        now,
    )?;
    if sudo {
        can(org, actor_id, &Action::GrantSudo, now)?;
    }
    Ok(())
}

fn root_only(is_root: bool) -> Result<()> {
    if is_root {
        Ok(())
    } else {
        Err(AuthzError::RootOnly)
    }
}

fn target<'a>(org: &'a Org, id: &str) -> Result<&'a Member> {
    org.member(id)
        .ok_or_else(|| AuthzError::TargetNotFound(id.to_string()))
}

/// A sub-admin acts only on a plain user whose parent is that sub-admin.
fn own_user(actor: &Member, t: &Member) -> Result<()> {
    if t.role == Role::User && t.parent.as_deref() == Some(actor.id.as_str()) {
        Ok(())
    } else {
        Err(AuthzError::OutOfScope)
    }
}

/// Grants never target the root: it reaches everything already.
fn not_root_target(t: &Member) -> Result<()> {
    if t.role == Role::Root {
        Err(AuthzError::InvalidTarget(
            "root 는 모든 서버에 접속할 수 있습니다",
        ))
    } else {
        Ok(())
    }
}

fn can_issue(org: &Org, actor: &Member, user: &str, now: u64) -> Result<()> {
    if actor.id != user {
        return Err(AuthzError::NotSelf);
    }
    let reachable = if actor.role == Role::Root {
        !org.servers.is_empty()
    } else {
        !org.active_grants(&actor.id, now).is_empty()
    };
    if reachable {
        Ok(())
    } else {
        Err(AuthzError::NoActiveGrant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::org::{Grant, OrgServer};

    const NOW: u64 = 1_000_000;

    fn server(id: &str) -> OrgServer {
        OrgServer {
            id: id.into(),
            name: format!("srv-{id}"),
            host: format!("{id}.example.com"),
            port: 22,
            admin_key_ref: format!("vault:{id}"),
            host_key_fingerprint: None,
        }
    }

    fn grant(org: &mut Org, user: &str, server: &str, by: &str, exp: Option<u64>) {
        org.grant(
            Grant {
                user_id: user.into(),
                server_id: server.into(),
                granted_by: by.into(),
                expires_at: exp,
                sudo: false,
            },
            NOW,
        )
        .unwrap();
    }

    /// root "r"; sub-admins s1 (users u1 alice, u4 dave) and s2 (user u2 bob); root's own user u3
    /// carol. Servers web, db, app. s1 holds web+db, s2 holds db. alice has web, bob has db.
    fn sample() -> Org {
        let mut o = Org::new("Acme", "r", "owner", "h", NOW).unwrap();
        o.add_subadmin("s1", "sub1", "h", NOW).unwrap();
        o.add_subadmin("s2", "sub2", "h", NOW).unwrap();
        o.add_user("u1", "alice", "s1", "h", NOW).unwrap();
        o.add_user("u4", "dave", "s1", "h", NOW).unwrap();
        o.add_user("u2", "bob", "s2", "h", NOW).unwrap();
        o.add_user("u3", "carol", "r", "h", NOW).unwrap();
        for s in ["web", "db", "app"] {
            o.add_server(server(s)).unwrap();
        }
        grant(&mut o, "s1", "web", "r", None);
        grant(&mut o, "s1", "db", "r", None);
        grant(&mut o, "s2", "db", "r", None);
        grant(&mut o, "u1", "web", "s1", None);
        grant(&mut o, "u2", "db", "s2", None);
        o.validate().unwrap();
        o
    }

    fn ok(o: &Org, actor: &str, a: Action) {
        let r = can(o, actor, &a, NOW);
        assert_eq!(r, Ok(()), "{actor} should be allowed {a:?}");
    }

    fn no(o: &Org, actor: &str, a: Action) -> AuthzError {
        match can(o, actor, &a, NOW) {
            Ok(()) => panic!("{actor} should be denied {a:?}"),
            Err(e) => e,
        }
    }

    fn s(x: &str) -> String {
        x.to_string()
    }

    fn create_user(parent: &str) -> Action {
        Action::CreateUser { parent: s(parent) }
    }
    fn move_user(user: &str, to: &str) -> Action {
        Action::MoveUser {
            user: s(user),
            new_parent: s(to),
        }
    }
    fn disabled(user: &str) -> Action {
        Action::SetDisabled { user: s(user) }
    }
    fn totp(user: &str) -> Action {
        Action::ResetTotp { user: s(user) }
    }
    fn pw(user: &str) -> Action {
        Action::ResetPassword { user: s(user) }
    }
    fn grant_to(user: &str, server: &str) -> Action {
        Action::GrantServer {
            user: s(user),
            server: s(server),
        }
    }
    fn revoke(user: &str, server: &str) -> Action {
        Action::RevokeServer {
            user: s(user),
            server: s(server),
        }
    }
    fn issue(user: &str) -> Action {
        Action::IssueCertificate { user: s(user) }
    }

    const ROOT_ONLY: [Action; 9] = [
        Action::CreateSubAdmin,
        Action::DismissSubAdmin,
        Action::AddServer,
        Action::RemoveServer,
        Action::GrantSudo,
        Action::ChangeOrgSettings,
        Action::Backup,
        Action::Restore,
        Action::SetInherit,
    ];

    #[test]
    fn root_only_actions() {
        let o = sample();
        for a in ROOT_ONLY {
            ok(&o, "r", a.clone());
            assert_eq!(no(&o, "s1", a.clone()), AuthzError::RootOnly, "{a:?}");
            assert_eq!(no(&o, "u1", a.clone()), AuthzError::NotAdmin, "{a:?}");
        }
    }

    #[test]
    fn unknown_actor_and_disabled_actor() {
        let mut o = sample();
        assert_eq!(no(&o, "ghost", Action::Backup), AuthzError::ActorNotFound);
        assert_eq!(no(&o, "", issue("")), AuthzError::ActorNotFound);

        o.set_disabled("s1", true).unwrap();
        o.set_disabled("u1", true).unwrap();
        // a disabled sub-admin can do nothing at all, even in their own scope
        for a in [
            create_user("s1"),
            disabled("u4"),
            totp("u4"),
            pw("u4"),
            grant_to("u4", "web"),
            revoke("u1", "web"),
            Action::Backup,
            issue("s1"),
        ] {
            assert_eq!(no(&o, "s1", a.clone()), AuthzError::ActorDisabled, "{a:?}");
        }
        // a disabled user cannot get a certificate even with a live grant
        assert_eq!(no(&o, "u1", issue("u1")), AuthzError::ActorDisabled);
        // the users under the disabled sub-admin still work
        // (alice is disabled above; dave is not)
        grant(&mut o, "u4", "web", "s1", None);
        ok(&o, "u4", issue("u4"));
    }

    #[test]
    fn plain_users_can_do_nothing_administrative() {
        let o = sample();
        for actor in ["u1", "u2", "u3"] {
            for a in [
                create_user("r"),
                create_user(actor),
                move_user(actor, "s2"),
                disabled(actor),
                disabled("u4"),
                totp(actor),
                pw(actor),
                grant_to(actor, "web"),
                revoke(actor, "web"),
            ] {
                assert_eq!(
                    no(&o, actor, a.clone()),
                    AuthzError::NotAdmin,
                    "{actor} {a:?}"
                );
            }
        }
    }

    // ---- create user ----

    #[test]
    fn create_user_scope() {
        let o = sample();
        // root: only under a sub-admin (a person needs an administrator above them), not under itself, a user or nothing
        assert!(matches!(no(&o, "r", create_user("r")), AuthzError::InvalidTarget(_)));
        ok(&o, "r", create_user("s1"));
        ok(&o, "r", create_user("s2"));
        assert!(matches!(
            no(&o, "r", create_user("u1")),
            AuthzError::InvalidTarget(_)
        ));
        assert!(matches!(
            no(&o, "r", create_user("ghost")),
            AuthzError::TargetNotFound(_)
        ));
        // sub-admin: only under themselves
        ok(&o, "s1", create_user("s1"));
        assert_eq!(no(&o, "s1", create_user("r")), AuthzError::OutOfScope);
        assert_eq!(no(&o, "s1", create_user("s2")), AuthzError::OutOfScope);
        assert_eq!(no(&o, "s1", create_user("u1")), AuthzError::OutOfScope);
        ok(&o, "s2", create_user("s2"));
    }

    // ---- move user ----

    #[test]
    fn move_user_is_root_only_and_checks_shape() {
        let o = sample();
        ok(&o, "r", move_user("u1", "s2"));
        assert!(matches!(no(&o, "r", move_user("u1", "r")), AuthzError::InvalidTarget(_)), "not back under the root");
        ok(&o, "r", move_user("u3", "s1"));
        // not for sub-admins: not even their own users, not even to themselves
        assert_eq!(no(&o, "s1", move_user("u1", "s2")), AuthzError::RootOnly);
        assert_eq!(no(&o, "s1", move_user("u2", "s1")), AuthzError::RootOnly);
        assert_eq!(no(&o, "s1", move_user("u3", "s1")), AuthzError::RootOnly);
        // shape
        assert!(matches!(
            no(&o, "r", move_user("s1", "s2")),
            AuthzError::InvalidTarget(_)
        ));
        assert!(matches!(
            no(&o, "r", move_user("r", "s1")),
            AuthzError::InvalidTarget(_)
        ));
        assert!(matches!(
            no(&o, "r", move_user("u1", "u2")),
            AuthzError::InvalidTarget(_)
        ));
        assert!(matches!(
            no(&o, "r", move_user("ghost", "s1")),
            AuthzError::TargetNotFound(_)
        ));
        assert!(matches!(
            no(&o, "r", move_user("u1", "ghost")),
            AuthzError::TargetNotFound(_)
        ));
    }

    // ---- disable / resets ----

    #[test]
    fn set_disabled_scope() {
        let o = sample();
        // root: anyone but itself
        for t in ["s1", "s2", "u1", "u2", "u3"] {
            ok(&o, "r", disabled(t));
        }
        assert_eq!(no(&o, "r", disabled("r")), AuthzError::CannotDisableRoot);
        assert!(matches!(
            no(&o, "r", disabled("ghost")),
            AuthzError::TargetNotFound(_)
        ));
        // sub-admin: only their own users
        ok(&o, "s1", disabled("u1"));
        ok(&o, "s1", disabled("u4"));
        ok(&o, "s2", disabled("u2"));
        for t in ["r", "s1", "s2", "u2", "u3"] {
            assert_eq!(no(&o, "s1", disabled(t)), AuthzError::OutOfScope, "{t}");
        }
        assert_eq!(no(&o, "s2", disabled("u1")), AuthzError::OutOfScope);
    }

    #[test]
    fn resets_scope() {
        let o = sample();
        for mk in [totp as fn(&str) -> Action, pw] {
            for t in ["r", "s1", "s2", "u1", "u2", "u3"] {
                ok(&o, "r", mk(t));
            }
            ok(&o, "s1", mk("u1"));
            ok(&o, "s1", mk("u4"));
            for t in ["r", "s1", "s2", "u2", "u3"] {
                assert_eq!(no(&o, "s1", mk(t)), AuthzError::OutOfScope, "{t}");
            }
            assert!(matches!(
                no(&o, "s1", mk("ghost")),
                AuthzError::TargetNotFound(_)
            ));
        }
    }

    #[test]
    fn scope_follows_a_move() {
        let mut o = sample();
        ok(&o, "s1", pw("u1"));
        assert_eq!(no(&o, "s2", pw("u1")), AuthzError::OutOfScope);
        o.move_user("u1", "s2").unwrap();
        // authority moved with the user
        assert_eq!(no(&o, "s1", pw("u1")), AuthzError::OutOfScope);
        ok(&o, "s2", pw("u1"));
        // and a user moved to root is no longer anyone's but root's
        o.move_user("u1", "r").unwrap();
        assert_eq!(no(&o, "s2", pw("u1")), AuthzError::OutOfScope);
        ok(&o, "r", pw("u1"));
    }

    // ---- grants ----

    #[test]
    fn root_may_grant_and_revoke_to_anyone_but_itself() {
        let o = sample();
        for t in ["s1", "s2", "u1", "u2", "u3"] {
            for srv in ["web", "db", "app"] {
                ok(&o, "r", grant_to(t, srv));
                ok(&o, "r", revoke(t, srv));
            }
        }
        assert!(matches!(
            no(&o, "r", grant_to("r", "web")),
            AuthzError::InvalidTarget(_)
        ));
        assert!(matches!(
            no(&o, "r", revoke("r", "web")),
            AuthzError::InvalidTarget(_)
        ));
        assert!(matches!(
            no(&o, "r", grant_to("u1", "ghost")),
            AuthzError::ServerNotFound(_)
        ));
        assert!(matches!(
            no(&o, "r", grant_to("ghost", "web")),
            AuthzError::TargetNotFound(_)
        ));
    }

    #[test]
    fn subadmin_grants_only_servers_they_hold_to_their_own_users() {
        let o = sample();
        // s1 holds web and db
        ok(&o, "s1", grant_to("u1", "web"));
        ok(&o, "s1", grant_to("u4", "db"));
        // s1 does not hold app
        assert_eq!(
            no(&o, "s1", grant_to("u1", "app")),
            AuthzError::ServerNotHeld
        );
        // s2 holds only db: web is held by s1, not s2
        ok(&o, "s2", grant_to("u2", "db"));
        assert_eq!(
            no(&o, "s2", grant_to("u2", "web")),
            AuthzError::ServerNotHeld
        );
        // not to someone else's user, root's user, another sub-admin, themselves or the root
        for t in ["u2", "u3", "s2", "s1", "r"] {
            assert_eq!(
                no(&o, "s1", grant_to(t, "web")),
                AuthzError::OutOfScope,
                "{t}"
            );
        }
        assert!(matches!(
            no(&o, "s1", grant_to("u1", "ghost")),
            AuthzError::ServerNotFound(_)
        ));
    }

    #[test]
    fn subadmin_who_lost_a_server_cannot_pass_it_on() {
        let mut o = sample();
        ok(&o, "s1", grant_to("u4", "web"));
        o.revoke("s1", "web").unwrap();
        assert_eq!(
            no(&o, "s1", grant_to("u4", "web")),
            AuthzError::ServerNotHeld
        );
        // db is still held
        ok(&o, "s1", grant_to("u4", "db"));
    }

    #[test]
    fn subadmin_grant_expiry_boundary() {
        let mut o = sample();
        grant(&mut o, "s1", "app", "r", Some(NOW + 100));
        let a = grant_to("u1", "app");
        assert_eq!(can(&o, "s1", &a, NOW), Ok(()));
        assert_eq!(can(&o, "s1", &a, NOW + 99), Ok(()));
        // at the expiry second the sub-admin no longer holds it
        assert_eq!(can(&o, "s1", &a, NOW + 100), Err(AuthzError::ServerNotHeld));
        assert_eq!(
            can(&o, "s1", &a, NOW + 5000),
            Err(AuthzError::ServerNotHeld)
        );
        // root does not care
        assert_eq!(can(&o, "r", &a, NOW + 5000), Ok(()));
    }

    #[test]
    fn subadmin_revokes_only_their_own_users_grants() {
        let o = sample();
        ok(&o, "s1", revoke("u1", "web"));
        ok(&o, "s1", revoke("u4", "app"));
        // even on a server the sub-admin does not hold
        ok(&o, "s1", revoke("u1", "app"));
        for t in ["u2", "u3", "s2", "s1", "r"] {
            assert_eq!(no(&o, "s1", revoke(t, "db")), AuthzError::OutOfScope, "{t}");
        }
        assert_eq!(no(&o, "s2", revoke("u1", "web")), AuthzError::OutOfScope);
    }

    #[test]
    fn sudo_is_root_only() {
        let o = sample();
        ok(&o, "r", Action::GrantSudo);
        assert_eq!(no(&o, "s1", Action::GrantSudo), AuthzError::RootOnly);
        // can_grant combines the two
        assert_eq!(can_grant(&o, "s1", "u1", "web", false, NOW), Ok(()));
        assert_eq!(
            can_grant(&o, "s1", "u1", "web", true, NOW),
            Err(AuthzError::RootOnly)
        );
        assert_eq!(can_grant(&o, "r", "u1", "web", true, NOW), Ok(()));
        // a failure of the plain grant comes first
        assert_eq!(
            can_grant(&o, "s1", "u2", "web", true, NOW),
            Err(AuthzError::OutOfScope)
        );
        assert_eq!(
            can_grant(&o, "u1", "u1", "web", false, NOW),
            Err(AuthzError::NotAdmin)
        );
    }

    // ---- certificates ----

    #[test]
    fn issue_certificate_needs_self_and_a_live_grant() {
        let o = sample();
        ok(&o, "u1", issue("u1"));
        ok(&o, "u2", issue("u2"));
        // sub-admins hold grants too
        ok(&o, "s1", issue("s1"));
        // never for somebody else: not for users, not as root, not as the sub-admin above them
        assert_eq!(no(&o, "u1", issue("u2")), AuthzError::NotSelf);
        assert_eq!(no(&o, "s1", issue("u1")), AuthzError::NotSelf);
        assert_eq!(no(&o, "r", issue("u1")), AuthzError::NotSelf);
        // no grants at all
        assert_eq!(no(&o, "u3", issue("u3")), AuthzError::NoActiveGrant);
        assert_eq!(no(&o, "u4", issue("u4")), AuthzError::NoActiveGrant);
    }

    #[test]
    fn issue_certificate_respects_expiry() {
        let mut o = sample();
        grant(&mut o, "u3", "web", "r", Some(NOW + 60));
        let a = issue("u3");
        assert_eq!(can(&o, "u3", &a, NOW), Ok(()));
        assert_eq!(can(&o, "u3", &a, NOW + 59), Ok(()));
        assert_eq!(can(&o, "u3", &a, NOW + 60), Err(AuthzError::NoActiveGrant));
        assert_eq!(can(&o, "u3", &a, NOW + 61), Err(AuthzError::NoActiveGrant));
        // a second, longer grant keeps them going
        grant(&mut o, "u3", "db", "r", None);
        assert_eq!(can(&o, "u3", &a, NOW + 61), Ok(()));
        // revoked: gone again
        o.revoke("u3", "db").unwrap();
        assert_eq!(can(&o, "u3", &a, NOW + 61), Err(AuthzError::NoActiveGrant));
    }

    #[test]
    fn root_issues_for_itself_once_a_server_exists() {
        let mut o = sample();
        ok(&o, "r", issue("r"));
        let ids: Vec<String> = o.servers.iter().map(|x| x.id.clone()).collect();
        for id in ids {
            o.remove_server(&id).unwrap();
        }
        assert_eq!(no(&o, "r", issue("r")), AuthzError::NoActiveGrant);
    }

    #[test]
    fn disabled_user_cannot_issue_even_with_grants() {
        let mut o = sample();
        ok(&o, "u2", issue("u2"));
        o.set_disabled("u2", true).unwrap();
        assert_eq!(no(&o, "u2", issue("u2")), AuthzError::ActorDisabled);
        o.set_disabled("u2", false).unwrap();
        ok(&o, "u2", issue("u2"));
    }

    // ---- "authority never flows upward" ----

    #[test]
    fn subadmin_can_never_touch_root_or_peers() {
        let o = sample();
        let actions_on = |t: &str| {
            vec![
                disabled(t),
                totp(t),
                pw(t),
                grant_to(t, "web"),
                revoke(t, "web"),
                move_user(t, "s1"),
            ]
        };
        for t in ["r", "s2"] {
            for a in actions_on(t) {
                assert!(can(&o, "s1", &a, NOW).is_err(), "s1 must not do {a:?}");
            }
        }
        // users of another sub-admin and of the root
        for t in ["u2", "u3"] {
            for a in actions_on(t) {
                assert!(can(&o, "s1", &a, NOW).is_err(), "s1 must not do {a:?}");
            }
        }
        // and not themselves either
        for a in actions_on("s1") {
            assert!(can(&o, "s1", &a, NOW).is_err(), "s1 must not do {a:?}");
        }
        // nothing a sub-admin may do is allowed on anyone outside their own users
        let mut allowed = Vec::new();
        for t in ["r", "s1", "s2", "u1", "u2", "u3", "u4"] {
            for a in actions_on(t) {
                if can(&o, "s1", &a, NOW).is_ok() {
                    allowed.push((t, a));
                }
            }
        }
        assert!(
            allowed.iter().all(|(t, _)| *t == "u1" || *t == "u4"),
            "{allowed:?}"
        );
        assert!(!allowed.is_empty());
    }

    #[test]
    fn permissions_follow_the_org_not_the_request() {
        // a user moved to another sub-admin loses the old one's reach for every action at once
        let mut o = sample();
        o.move_user("u4", "s2").unwrap();
        for a in [disabled("u4"), totp("u4"), pw("u4"), revoke("u4", "web")] {
            assert_eq!(no(&o, "s1", a.clone()), AuthzError::OutOfScope, "{a:?}");
            ok(&o, "s2", a);
        }
        // s2 holds db only
        ok(&o, "s2", grant_to("u4", "db"));
        assert_eq!(
            no(&o, "s2", grant_to("u4", "web")),
            AuthzError::ServerNotHeld
        );
    }

    #[test]
    fn errors_have_user_facing_messages() {
        for e in [
            AuthzError::ActorNotFound,
            AuthzError::ActorDisabled,
            AuthzError::NotAdmin,
            AuthzError::RootOnly,
            AuthzError::OutOfScope,
            AuthzError::ServerNotHeld,
            AuthzError::NotSelf,
            AuthzError::NoActiveGrant,
            AuthzError::CannotDisableRoot,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
