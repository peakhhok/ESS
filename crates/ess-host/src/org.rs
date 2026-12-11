//! The organization data: who is in it, who sits under whom, which servers exist, who may reach
//! which server, and the log of issued certificates.
//!
//! This module is pure data and rules. There is no I/O and no clock: every method that needs the
//! time takes it as unix seconds, and every id is passed in (see [`new_id`]). Who may *call* a
//! mutating method is decided in [`crate::authz`]; the methods here only keep the structure valid:
//!
//! * exactly one [`Role::Root`]; a sub-admin's parent is the root; a user's parent is the root or
//!   one sub-admin (exactly one parent); no cycles;
//! * user names are unique (case-insensitive) and follow [`validate_username`];
//! * a grant refers to an existing member (not the root, which can reach everything) and server;
//! * serial numbers only ever go up.
//!
//! [`Org::validate`] checks all of that for a whole organization that was just loaded.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, OrgError>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OrgError {
    #[error("사용자 이름이 규칙에 맞지 않습니다: {0}")]
    InvalidUsername(String),
    #[error("'{0}' 은(는) 시스템 예약 이름이라 쓸 수 없습니다")]
    ReservedUsername(String),
    #[error("이미 있는 사용자 이름입니다: {0}")]
    DuplicateUsername(String),
    #[error("'{0}' 은(는) 예전에 쓰던 이름입니다. 그 사람의 서버 계정과 파일이 남아 있을 수 있어, 다른 사람에게 그냥 줄 수 없습니다. 다른 이름을 쓰거나, 구성원 화면의 '예전에 쓰던 이름'에서 풀어 주세요")]
    RetiredUsername(String),
    #[error("이미 있는 ID 입니다: {0}")]
    DuplicateId(String),
    #[error("ID 가 올바르지 않습니다")]
    InvalidId,
    #[error("구성원을 찾을 수 없습니다: {0}")]
    MemberNotFound(String),
    #[error("서버를 찾을 수 없습니다: {0}")]
    ServerNotFound(String),
    #[error("서버 권한을 찾을 수 없습니다")]
    GrantNotFound,
    #[error("올바르지 않은 상위 구성원입니다: {0}")]
    InvalidParent(String),
    #[error("순환 구조가 만들어져 옮길 수 없습니다")]
    Cycle,
    #[error("아래에 구성원이 있어 삭제할 수 없습니다")]
    HasChildren,
    #[error("조직의 root 는 {0}")]
    RootProtected(&'static str),
    #[error("서버 정보가 올바르지 않습니다: {0}")]
    InvalidServer(String),
    #[error("서버 권한이 올바르지 않습니다: {0}")]
    InvalidGrant(String),
    #[error("발급 기록이 올바르지 않습니다: {0}")]
    InvalidIssued(String),
    #[error("조직 데이터가 올바르지 않습니다: {0}")]
    Corrupt(String),
}

/// A short random id (same format as vault ids).
pub fn new_id() -> String {
    ess_core::model::new_id()
}

// ---------------------------------------------------------------------------------------------
// Username rule
// ---------------------------------------------------------------------------------------------

/// Names that already mean something on a Linux server (system accounts, distro defaults, common
/// service accounts). A person must never be able to take one: the user name becomes the account
/// name on every target server.
const RESERVED_USERNAMES: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "admin",
    "administrator",
    "sshd",
    "ubuntu",
    "debian",
    "ec2-user",
    "centos",
    "fedora",
    "rocky",
    "almalinux",
    "opc",
    "azureuser",
    "vagrant",
    "pi",
    "postgres",
    "mysql",
    "mariadb",
    "mongodb",
    "redis",
    "nginx",
    "apache",
    "www",
    "ftp",
    "git",
    "docker",
    "oracle",
    "ansible",
    "operator",
    "shutdown",
    "halt",
    "adm",
    "sudo",
    "wheel",
    "staff",
    "users",
    "messagebus",
    "ntp",
    "polkitd",
    "ess",
];

/// Whole families of names (`systemd-network`, `systemd-resolve`, ...).
const RESERVED_PREFIXES: &[&str] = &["systemd-"];

/// `[a-z][a-z0-9_-]{1,30}` and not a reserved system name.
pub fn validate_username(name: &str) -> Result<()> {
    let b = name.as_bytes();
    if b.len() < 2 || b.len() > 31 {
        return Err(OrgError::InvalidUsername(
            "2자에서 31자 사이여야 합니다".into(),
        ));
    }
    if !b[0].is_ascii_lowercase() {
        return Err(OrgError::InvalidUsername(
            "영문 소문자로 시작해야 합니다".into(),
        ));
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
    {
        return Err(OrgError::InvalidUsername(
            "영문 소문자, 숫자, '_', '-' 만 쓸 수 있습니다".into(),
        ));
    }
    if RESERVED_USERNAMES.contains(&name) || RESERVED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Err(OrgError::ReservedUsername(name.to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Root,
    SubAdmin,
    User,
}

impl Role {
    /// Order used when listing: root, then sub-admins, then users.
    fn rank(self) -> u8 {
        match self {
            Role::Root => 0,
            Role::SubAdmin => 1,
            Role::User => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub username: String,
    pub role: Role,
    /// `None` only for the root.
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub must_change_password: bool,
    /// Argon2id hash string (see the `password` module).
    #[serde(default)]
    pub password_hash: String,
    /// TOTP shared secret (must be readable to verify codes, so the organization file is encrypted).
    #[serde(default)]
    pub totp_secret: Option<Vec<u8>>,
    /// True once the person has proved a first code from their authenticator app.
    #[serde(default)]
    pub totp_enrolled: bool,
    /// The last TOTP time step that was accepted: a code of that step or an older one is never accepted again.
    #[serde(default)]
    pub totp_last_step: Option<u64>,
    /// Hashes of the unused one-time recovery codes.
    #[serde(default)]
    pub recovery_hashes: Vec<String>,
    #[serde(default)]
    pub last_login: Option<u64>,
    #[serde(default)]
    pub created_at: u64,
}

impl Member {
    fn new(
        id: String,
        username: String,
        role: Role,
        parent: Option<String>,
        password_hash: String,
        created_at: u64,
    ) -> Self {
        Self {
            id,
            username,
            role,
            parent,
            disabled: false,
            // The admin who creates an account knows its first password, so the owner of the
            // account must pick their own at the first login. The root chose theirs.
            must_change_password: role != Role::Root,
            password_hash,
            totp_secret: None,
            totp_enrolled: false,
            totp_last_step: None,
            recovery_hashes: Vec::new(),
            last_login: None,
            created_at,
        }
    }
}

fn default_ssh_port() -> u16 {
    22
}

/// A target server of the organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgServer {
    pub id: String,
    pub name: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Opaque reference to the host-only admin credential (kept in the host vault, never sent to
    /// anyone). This crate never looks inside it.
    #[serde(default)]
    pub admin_key_ref: String,
    /// The server's SSH host key fingerprint (`SHA256:…`) as the host PC trusts it. Members' PCs pin it,
    /// so a member never has to trust a server on first sight.
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
}

/// "`user_id` may reach `server_id`".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub user_id: String,
    pub server_id: String,
    pub granted_by: String,
    /// Unix seconds. The grant is active while `now < expires_at`; at `expires_at` it is over.
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub sudo: bool,
}

impl Grant {
    pub fn is_active(&self, now: u64) -> bool {
        match self.expires_at {
            Some(e) => now < e,
            None => true,
        }
    }
}

/// One line of the certificate issuance log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCert {
    pub serial: u64,
    pub user_id: String,
    pub key_id: String,
    pub issued_at: u64,
    pub valid_after: u64,
    pub valid_before: u64,
    #[serde(default)]
    pub server_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Org {
    pub name: String,
    #[serde(default)]
    pub members: Vec<Member>,
    #[serde(default)]
    pub servers: Vec<OrgServer>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub issued: Vec<IssuedCert>,
    /// The serial the next certificate gets. Starts at 1 (0 means "no serial" to OpenSSH).
    #[serde(default = "first_serial")]
    pub next_serial: u64,
    /// User names of removed members. A name is never given to a different person: the server account
    /// (home directory, files, `authorized_keys`) of the previous holder is still there, and the
    /// certificate log could not tell the two apart.
    #[serde(default)]
    pub retired_usernames: Vec<String>,
    /// People under a sub-admin who do **not** take over the sub-admin's servers: all of them
    /// (`server_id` is `None`) or one server. Everybody else under a sub-admin does (see [`Org::effective_grant`]).
    #[serde(default)]
    pub inherit_off: Vec<InheritOff>,
}

/// "`user_id` does not take over the sub-admin's access to `server_id`" (every server when `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InheritOff {
    pub user_id: String,
    #[serde(default)]
    pub server_id: Option<String>,
}

/// A grant as it counts right now: given to the person, or taken over from the sub-admin above them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffGrant {
    pub user_id: String,
    pub server_id: String,
    pub expires_at: Option<u64>,
    /// Never inherited: the sub-admin's own sudo does not pass down.
    pub sudo: bool,
    /// True when it is (only) the sub-admin's access passed down.
    pub inherited: bool,
    /// For an inherited grant: the sub-admin it comes from.
    pub from: Option<String>,
}

fn later(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (None, _) | (_, None) => None,
        (Some(x), Some(y)) => Some(x.max(y)),
    }
}

fn first_serial() -> u64 {
    1
}

// ---------------------------------------------------------------------------------------------
// Tree view
// ---------------------------------------------------------------------------------------------

/// A copy of what a pyramid screen needs about one member. Never carries secrets or hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub disabled: bool,
    pub totp_enrolled: bool,
    pub must_change_password: bool,
    pub last_login: Option<u64>,
    pub children: Vec<TreeNode>,
}

/// root -> sub-admins and root's own users -> users, sorted (sub-admins first, then by name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgTree {
    pub org_name: String,
    pub root: TreeNode,
}

// ---------------------------------------------------------------------------------------------
// Org
// ---------------------------------------------------------------------------------------------

impl Org {
    /// A new organization with its root. The root's user name follows the same rule as everyone's
    /// (so it cannot be `root`).
    pub fn new(
        name: impl Into<String>,
        root_id: impl Into<String>,
        root_username: impl Into<String>,
        root_password_hash: impl Into<String>,
        now: u64,
    ) -> Result<Self> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(OrgError::Corrupt("조직 이름이 비어 있습니다".into()));
        }
        let (id, username) = (root_id.into(), root_username.into());
        if id.is_empty() {
            return Err(OrgError::InvalidId);
        }
        validate_username(&username)?;
        Ok(Self {
            name,
            members: vec![Member::new(
                id,
                username,
                Role::Root,
                None,
                root_password_hash.into(),
                now,
            )],
            servers: Vec::new(),
            grants: Vec::new(),
            issued: Vec::new(),
            next_serial: first_serial(),
            retired_usernames: Vec::new(),
            inherit_off: Vec::new(),
        })
    }

    // ---- lookups ----

    /// The root. Panics only on an organization that skipped [`Org::validate`].
    pub fn root(&self) -> &Member {
        self.members
            .iter()
            .find(|m| m.role == Role::Root)
            .expect("an organization always has a root (call validate() after loading)")
    }

    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    /// For password, TOTP and login bookkeeping. Do not change `role`, `parent` or `username`
    /// through this: use the methods below, or [`Org::validate`] will refuse the result.
    pub fn member_mut(&mut self, id: &str) -> Option<&mut Member> {
        self.members.iter_mut().find(|m| m.id == id)
    }

    pub fn member_by_username(&self, username: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|m| m.username.eq_ignore_ascii_case(username))
    }

    pub fn server(&self, id: &str) -> Option<&OrgServer> {
        self.servers.iter().find(|s| s.id == id)
    }

    /// Direct children, sorted by role then name.
    pub fn children_of(&self, id: &str) -> Vec<&Member> {
        let mut v: Vec<&Member> = self
            .members
            .iter()
            .filter(|m| m.parent.as_deref() == Some(id))
            .collect();
        v.sort_by(|a, b| (a.role.rank(), &a.username).cmp(&(b.role.rank(), &b.username)));
        v
    }

    fn require_member(&self, id: &str) -> Result<&Member> {
        self.member(id)
            .ok_or_else(|| OrgError::MemberNotFound(id.to_string()))
    }

    /// Is `ancestor` somewhere on the parent chain of `of` (not counting `of` itself)?
    pub fn is_ancestor(&self, ancestor: &str, of: &str) -> bool {
        let mut cur = self.member(of).and_then(|m| m.parent.as_deref());
        // A loaded file could contain a cycle; the step limit keeps this from looping forever.
        for _ in 0..=self.members.len() {
            match cur {
                Some(p) if p == ancestor => return true,
                Some(p) => cur = self.member(p).and_then(|m| m.parent.as_deref()),
                None => return false,
            }
        }
        false
    }

    // ---- members ----

    fn insert_member(
        &mut self,
        id: String,
        username: String,
        role: Role,
        parent: String,
        password_hash: String,
        now: u64,
    ) -> Result<()> {
        if id.is_empty() {
            return Err(OrgError::InvalidId);
        }
        validate_username(&username)?;
        if self.member(&id).is_some() {
            return Err(OrgError::DuplicateId(id));
        }
        if self.member_by_username(&username).is_some() {
            return Err(OrgError::DuplicateUsername(username));
        }
        if self.retired_usernames.contains(&username) {
            return Err(OrgError::RetiredUsername(username));
        }
        self.members.push(Member::new(
            id,
            username,
            role,
            Some(parent),
            password_hash,
            now,
        ));
        Ok(())
    }

    /// A sub-admin always sits directly under the root.
    pub fn add_subadmin(
        &mut self,
        id: impl Into<String>,
        username: impl Into<String>,
        password_hash: impl Into<String>,
        now: u64,
    ) -> Result<()> {
        let root_id = self.root().id.clone();
        self.insert_member(
            id.into(),
            username.into(),
            Role::SubAdmin,
            root_id,
            password_hash.into(),
            now,
        )
    }

    /// A user sits under the root or under exactly one sub-admin.
    pub fn add_user(
        &mut self,
        id: impl Into<String>,
        username: impl Into<String>,
        parent_id: &str,
        password_hash: impl Into<String>,
        now: u64,
    ) -> Result<()> {
        self.check_user_parent(parent_id)?;
        self.insert_member(
            id.into(),
            username.into(),
            Role::User,
            parent_id.to_string(),
            password_hash.into(),
            now,
        )
    }

    fn check_user_parent(&self, parent_id: &str) -> Result<()> {
        match self.require_member(parent_id)?.role {
            Role::Root | Role::SubAdmin => Ok(()),
            Role::User => Err(OrgError::InvalidParent(
                "사용자 아래에는 구성원을 둘 수 없습니다".into(),
            )),
        }
    }

    /// Move a user under the root or under another sub-admin. Only users move: a sub-admin stays
    /// under the root and the root never moves.
    pub fn move_user(&mut self, user_id: &str, new_parent_id: &str) -> Result<()> {
        let role = self.require_member(user_id)?.role;
        self.require_member(new_parent_id)?;
        if role == Role::Root {
            return Err(OrgError::RootProtected("옮길 수 없습니다"));
        }
        if user_id == new_parent_id || self.is_ancestor(user_id, new_parent_id) {
            return Err(OrgError::Cycle);
        }
        if role == Role::SubAdmin {
            return Err(OrgError::InvalidParent(
                "부관리자는 root 바로 아래에만 둘 수 있습니다".into(),
            ));
        }
        self.check_user_parent(new_parent_id)?;
        if let Some(m) = self.member_mut(user_id) {
            m.parent = Some(new_parent_id.to_string());
        }
        Ok(())
    }

    /// Disable or re-enable a member. The root can never be disabled.
    pub fn set_disabled(&mut self, id: &str, disabled: bool) -> Result<()> {
        if self.require_member(id)?.role == Role::Root && disabled {
            return Err(OrgError::RootProtected("비활성화할 수 없습니다"));
        }
        if let Some(m) = self.member_mut(id) {
            m.disabled = disabled;
        }
        Ok(())
    }

    /// Remove a member and its grants. Refused for the root and for anyone who still has members
    /// under them (move or remove those first). The issuance log keeps its history.
    pub fn remove_member(&mut self, id: &str) -> Result<()> {
        if self.require_member(id)?.role == Role::Root {
            return Err(OrgError::RootProtected("삭제할 수 없습니다"));
        }
        if !self.children_of(id).is_empty() {
            return Err(OrgError::HasChildren);
        }
        if let Some(m) = self.member(id) {
            let name = m.username.clone();
            if !self.retired_usernames.contains(&name) {
                self.retired_usernames.push(name);
            }
        }
        self.members.retain(|m| m.id != id);
        self.grants.retain(|g| g.user_id != id);
        self.inherit_off.retain(|o| o.user_id != id);
        Ok(())
    }

    /// Let a name that was used before be given out again (the administrator has been told that the old
    /// account's files on the servers may still be there). Returns whether it was on the list.
    pub fn release_username(&mut self, name: &str) -> bool {
        let before = self.retired_usernames.len();
        self.retired_usernames.retain(|n| n != name);
        self.retired_usernames.len() != before
    }

    // ---- servers ----

    pub fn add_server(&mut self, server: OrgServer) -> Result<()> {
        check_server(&server)?;
        if self.server(&server.id).is_some() {
            return Err(OrgError::DuplicateId(server.id));
        }
        if self
            .servers
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(&server.name))
        {
            return Err(OrgError::InvalidServer(format!(
                "같은 이름의 서버가 이미 있습니다: {}",
                server.name
            )));
        }
        self.servers.push(server);
        Ok(())
    }

    /// Remove a server and every grant on it.
    pub fn remove_server(&mut self, id: &str) -> Result<()> {
        if self.server(id).is_none() {
            return Err(OrgError::ServerNotFound(id.to_string()));
        }
        self.servers.retain(|s| s.id != id);
        self.grants.retain(|g| g.server_id != id);
        self.inherit_off.retain(|o| o.server_id.as_deref() != Some(id));
        Ok(())
    }

    // ---- grants ----

    /// Give (or replace) the grant for `grant.user_id` on `grant.server_id`. The root cannot get
    /// a grant (it reaches everything). An expiry must lie in the future.
    pub fn grant(&mut self, grant: Grant, now: u64) -> Result<()> {
        let target = self.require_member(&grant.user_id)?;
        if target.role == Role::Root {
            return Err(OrgError::InvalidGrant(
                "root 는 모든 서버에 접속할 수 있어 권한을 따로 줄 필요가 없습니다".into(),
            ));
        }
        if self.server(&grant.server_id).is_none() {
            return Err(OrgError::ServerNotFound(grant.server_id));
        }
        self.require_member(&grant.granted_by)?;
        if grant.expires_at.is_some_and(|e| e <= now) {
            return Err(OrgError::InvalidGrant("만료일이 이미 지났습니다".into()));
        }
        self.grants
            .retain(|g| !(g.user_id == grant.user_id && g.server_id == grant.server_id));
        self.grants.push(grant);
        Ok(())
    }

    pub fn revoke(&mut self, user_id: &str, server_id: &str) -> Result<()> {
        let before = self.grants.len();
        self.grants
            .retain(|g| !(g.user_id == user_id && g.server_id == server_id));
        if self.grants.len() == before {
            return Err(OrgError::GrantNotFound);
        }
        Ok(())
    }

    /// The grant of `user_id` on `server_id` if it exists and has not expired at `now`.
    pub fn active_grant(&self, user_id: &str, server_id: &str, now: u64) -> Option<&Grant> {
        self.grants
            .iter()
            .find(|g| g.user_id == user_id && g.server_id == server_id && g.is_active(now))
    }

    /// All grants of a user that have not expired at `now`.
    pub fn active_grants(&self, user_id: &str, now: u64) -> Vec<&Grant> {
        self.grants
            .iter()
            .filter(|g| g.user_id == user_id && g.is_active(now))
            .collect()
    }

    // ---- taking over the sub-admin's servers ----

    /// The sub-admin a person sits under (only a plain user under a sub-admin takes anything over).
    pub fn inherits_from(&self, user_id: &str) -> Option<&Member> {
        let m = self.member(user_id)?;
        if m.role != Role::User {
            return None;
        }
        self.member(m.parent.as_deref()?).filter(|p| p.role == Role::SubAdmin)
    }

    /// Whether `user_id` has switched off taking over `server_id` (or everything) from the sub-admin.
    pub fn inherit_is_off(&self, user_id: &str, server_id: &str) -> bool {
        self.inherit_off
            .iter()
            .any(|o| o.user_id == user_id && o.server_id.as_deref().map_or(true, |s| s == server_id))
    }

    /// Switch taking over on or off: for every server (`server_id` `None`) or for one. Switching one server
    /// on while everything is off changes nothing until everything is on again.
    pub fn set_inherit(&mut self, user_id: &str, server_id: Option<&str>, on: bool) -> Result<()> {
        if self.inherits_from(user_id).is_none() {
            return Err(OrgError::InvalidGrant("관리자(부관리자) 아래에 있는 구성원만 관리자의 서버를 이어받습니다".into()));
        }
        if let Some(sv) = server_id {
            if self.server(sv).is_none() {
                return Err(OrgError::ServerNotFound(sv.to_string()));
            }
        }
        let same = |o: &InheritOff| o.user_id == user_id && o.server_id.as_deref() == server_id;
        self.inherit_off.retain(|o| !same(o));
        if !on {
            self.inherit_off.push(InheritOff { user_id: user_id.to_string(), server_id: server_id.map(str::to_string) });
        }
        Ok(())
    }

    /// What `user_id` may reach on `server_id` at `now`: their own grant, and/or the sub-admin's access taken over
    /// (while the sub-admin's grant lasts, unless switched off). Sudo is only ever the person's own.
    pub fn effective_grant(&self, user_id: &str, server_id: &str, now: u64) -> Option<EffGrant> {
        let direct = self.active_grant(user_id, server_id, now);
        let passed = self.inherits_from(user_id).filter(|p| !p.disabled && !self.inherit_is_off(user_id, server_id)).and_then(|p| self.active_grant(&p.id, server_id, now).map(|g| (p.id.clone(), g.expires_at)));
        match (direct, passed) {
            (None, None) => None,
            (Some(d), None) => Some(EffGrant { user_id: user_id.into(), server_id: server_id.into(), expires_at: d.expires_at, sudo: d.sudo, inherited: false, from: None }),
            (None, Some((from, exp))) => Some(EffGrant { user_id: user_id.into(), server_id: server_id.into(), expires_at: exp, sudo: false, inherited: true, from: Some(from) }),
            (Some(d), Some((_, exp))) => Some(EffGrant { user_id: user_id.into(), server_id: server_id.into(), expires_at: later(d.expires_at, exp), sudo: d.sudo, inherited: false, from: None }),
        }
    }

    /// Everything `user_id` may reach at `now` (see [`Org::effective_grant`]), in server order.
    pub fn effective_grants(&self, user_id: &str, now: u64) -> Vec<EffGrant> {
        self.servers.iter().filter_map(|sv| self.effective_grant(user_id, &sv.id, now)).collect()
    }

    // ---- serials and the issuance log ----

    /// The serial for the next certificate; bumps the counter. Serials never repeat and never go
    /// down (running out of the 2^64 numbers is not a practical concern; [`Org::record_issued`]
    /// would refuse a repeat anyway).
    pub fn next_serial(&mut self) -> u64 {
        let serial = self.next_serial;
        self.next_serial = serial.saturating_add(1);
        serial
    }

    /// Like [`Org::next_serial`], but never lower than the clock (`now`, seconds). If the file was ever
    /// brought back to an older state (an old backup restored on a new PC, an older copy put in place by
    /// mistake or on purpose) the counter alone would hand out numbers that were already used; this keeps
    /// them apart as long as fewer than one certificate per second was issued on average.
    pub fn next_serial_at(&mut self, now: u64) -> u64 {
        let serial = self.next_serial.max(now).max(1);
        self.next_serial = serial.saturating_add(1);
        serial
    }

    /// Append to the issuance log. The serial must come from [`Org::next_serial`] and be higher
    /// than every serial logged before.
    pub fn record_issued(&mut self, cert: IssuedCert) -> Result<()> {
        if cert.serial == 0 || cert.serial >= self.next_serial {
            return Err(OrgError::InvalidIssued(
                "발급 번호가 next_serial 로 받은 값이 아닙니다".into(),
            ));
        }
        if self.issued.last().is_some_and(|l| cert.serial <= l.serial) {
            return Err(OrgError::InvalidIssued(
                "발급 번호는 이전보다 커야 합니다".into(),
            ));
        }
        if cert.valid_before <= cert.valid_after {
            return Err(OrgError::InvalidIssued("유효 기간이 비어 있습니다".into()));
        }
        if cert.key_id.is_empty() {
            return Err(OrgError::InvalidIssued("키 ID 가 비어 있습니다".into()));
        }
        self.require_member(&cert.user_id)?;
        for s in &cert.server_ids {
            if self.server(s).is_none() {
                return Err(OrgError::ServerNotFound(s.clone()));
            }
        }
        self.issued.push(cert);
        Ok(())
    }

    // ---- view ----

    pub fn tree(&self) -> OrgTree {
        let root = self.root();
        OrgTree {
            org_name: self.name.clone(),
            root: self.node(root, 0),
        }
    }

    fn node(&self, m: &Member, depth: usize) -> TreeNode {
        // The depth limit only matters for an unvalidated file with a cycle.
        let children = if depth > 8 {
            Vec::new()
        } else {
            self.children_of(&m.id)
                .into_iter()
                .map(|c| self.node(c, depth + 1))
                .collect()
        };
        TreeNode {
            id: m.id.clone(),
            username: m.username.clone(),
            role: m.role,
            disabled: m.disabled,
            totp_enrolled: m.totp_enrolled,
            must_change_password: m.must_change_password,
            last_login: m.last_login,
            children,
        }
    }

    // ---- whole-organization check ----

    /// Check every invariant of a loaded organization.
    pub fn validate(&self) -> Result<()> {
        let corrupt = |s: &str| Err(OrgError::Corrupt(s.to_string()));

        if self.name.trim().is_empty() {
            return corrupt("조직 이름이 비어 있습니다");
        }
        let roots: Vec<&Member> = self
            .members
            .iter()
            .filter(|m| m.role == Role::Root)
            .collect();
        if roots.len() != 1 {
            return Err(OrgError::Corrupt(format!(
                "root 는 정확히 한 명이어야 합니다 (지금 {}명)",
                roots.len()
            )));
        }
        let root_id = roots[0].id.as_str();

        // ids and names
        for (i, m) in self.members.iter().enumerate() {
            if m.id.is_empty() {
                return Err(OrgError::InvalidId);
            }
            validate_username(&m.username)?;
            for other in &self.members[..i] {
                if other.id == m.id {
                    return Err(OrgError::DuplicateId(m.id.clone()));
                }
                if other.username.eq_ignore_ascii_case(&m.username) {
                    return Err(OrgError::DuplicateUsername(m.username.clone()));
                }
            }
        }

        // cycles: every parent chain must end at the root within members.len() steps
        for m in &self.members {
            let mut cur = m;
            let mut steps = 0;
            while let Some(p) = cur.parent.as_deref() {
                steps += 1;
                if steps > self.members.len() {
                    return Err(OrgError::Cycle);
                }
                match self.member(p) {
                    Some(next) => cur = next,
                    None => return Err(OrgError::MemberNotFound(p.to_string())),
                }
            }
            if cur.id != root_id {
                return corrupt("root 에 이어지지 않는 구성원이 있습니다");
            }
        }

        // shape: roles and parents
        for m in &self.members {
            match (m.role, m.parent.as_deref()) {
                (Role::Root, None) => {}
                (Role::Root, Some(_)) => return corrupt("root 에게 상위 구성원이 있습니다"),
                (Role::SubAdmin, Some(p)) if p == root_id => {}
                (Role::SubAdmin, _) => return corrupt("부관리자의 상위는 root 여야 합니다"),
                (Role::User, Some(p)) => {
                    let ok = self
                        .member(p)
                        .is_some_and(|pm| matches!(pm.role, Role::Root | Role::SubAdmin));
                    if !ok {
                        return corrupt("사용자의 상위는 root 또는 부관리자여야 합니다");
                    }
                }
                (Role::User, None) => return corrupt("상위 구성원이 없는 사용자가 있습니다"),
            }
        }
        if roots[0].disabled {
            return corrupt("root 가 비활성화되어 있습니다");
        }

        // servers
        for (i, s) in self.servers.iter().enumerate() {
            check_server(s)?;
            for other in &self.servers[..i] {
                if other.id == s.id {
                    return Err(OrgError::DuplicateId(s.id.clone()));
                }
                if other.name.eq_ignore_ascii_case(&s.name) {
                    return Err(OrgError::InvalidServer(format!(
                        "같은 이름의 서버가 둘 있습니다: {}",
                        s.name
                    )));
                }
            }
        }

        // grants
        for (i, g) in self.grants.iter().enumerate() {
            match self.member(&g.user_id) {
                None => return Err(OrgError::MemberNotFound(g.user_id.clone())),
                Some(m) if m.role == Role::Root => {
                    return Err(OrgError::InvalidGrant("root 에게 권한이 있습니다".into()));
                }
                Some(_) => {}
            }
            if self.server(&g.server_id).is_none() {
                return Err(OrgError::ServerNotFound(g.server_id.clone()));
            }
            if self.grants[..i]
                .iter()
                .any(|o| o.user_id == g.user_id && o.server_id == g.server_id)
            {
                return Err(OrgError::InvalidGrant(
                    "같은 사용자와 서버의 권한이 둘 있습니다".into(),
                ));
            }
        }

        // taking over
        for o in &self.inherit_off {
            if self.member(&o.user_id).is_none() {
                return Err(OrgError::MemberNotFound(o.user_id.clone()));
            }
            if let Some(sv) = &o.server_id {
                if self.server(sv).is_none() {
                    return Err(OrgError::ServerNotFound(sv.clone()));
                }
            }
        }

        // serials
        if self.next_serial == 0 {
            return Err(OrgError::InvalidIssued("next_serial 이 0 입니다".into()));
        }
        let mut last = 0u64;
        for c in &self.issued {
            if c.serial == 0 || c.serial <= last {
                return Err(OrgError::InvalidIssued(
                    "발급 번호가 늘어나는 순서가 아닙니다".into(),
                ));
            }
            if c.serial >= self.next_serial {
                return Err(OrgError::InvalidIssued(
                    "발급 기록이 next_serial 보다 앞서 있습니다".into(),
                ));
            }
            last = c.serial;
        }
        Ok(())
    }
}

fn check_server(s: &OrgServer) -> Result<()> {
    let bad = |m: &str| Err(OrgError::InvalidServer(m.to_string()));
    if s.id.is_empty() {
        return Err(OrgError::InvalidId);
    }
    if s.name.trim().is_empty()
        || s.name.chars().count() > 64
        || s.name.chars().any(char::is_control)
    {
        return bad("이름은 1자에서 64자 사이의 보이는 글자여야 합니다");
    }
    if s.host.is_empty()
        || s.host.len() > 253
        || s.host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return bad("호스트 주소가 올바르지 않습니다");
    }
    if s.port == 0 {
        return bad("포트가 0 입니다");
    }
    if s.admin_key_ref.is_empty() {
        return bad("관리자 접속 정보 참조가 비어 있습니다");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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

    /// owner(root) -> s1 "sub1" -> u1 "alice"; s2 "sub2" -> u2 "bob"; root's own user u3 "carol".
    /// Servers: web, db.
    fn sample() -> Org {
        let mut o = Org::new("Acme", "r", "owner", "hash", NOW).unwrap();
        o.add_subadmin("s1", "sub1", "h", NOW).unwrap();
        o.add_subadmin("s2", "sub2", "h", NOW).unwrap();
        o.add_user("u1", "alice", "s1", "h", NOW).unwrap();
        o.add_user("u2", "bob", "s2", "h", NOW).unwrap();
        o.add_user("u3", "carol", "r", "h", NOW).unwrap();
        o.add_server(server("web")).unwrap();
        o.add_server(server("db")).unwrap();
        o.validate().unwrap();
        o
    }

    fn g(user: &str, server: &str, by: &str, exp: Option<u64>) -> Grant {
        Grant {
            user_id: user.into(),
            server_id: server.into(),
            granted_by: by.into(),
            expires_at: exp,
            sudo: false,
        }
    }

    fn cert(serial: u64) -> IssuedCert {
        IssuedCert {
            serial,
            user_id: "u1".into(),
            key_id: format!("alice#{serial}"),
            issued_at: NOW,
            valid_after: NOW - 300,
            valid_before: NOW + 28_800,
            server_ids: vec!["web".into()],
        }
    }

    #[test]
    fn username_rule_accepts_and_rejects() {
        for ok in ["al", "alice", "a1", "a-b_c"] {
            validate_username(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        // 31 characters is the limit
        validate_username(&format!("a{}", "b".repeat(30))).unwrap();
        assert!(matches!(
            validate_username(&format!("a{}", "b".repeat(31))),
            Err(OrgError::InvalidUsername(_))
        ));
        for bad in [
            "",
            "a",
            "Alice",
            "1abc",
            "-abc",
            "_abc",
            "a b",
            "a.b",
            "a@b",
            "ab\n",
            "한글이름",
            "ALICE",
            "a/b",
            "ab:",
        ] {
            assert!(
                matches!(validate_username(bad), Err(OrgError::InvalidUsername(_))),
                "{bad:?} should be invalid"
            );
        }
    }

    #[test]
    fn reserved_names_are_rejected() {
        for r in [
            "root",
            "daemon",
            "bin",
            "sys",
            "sync",
            "games",
            "man",
            "lp",
            "mail",
            "news",
            "uucp",
            "proxy",
            "www-data",
            "backup",
            "list",
            "irc",
            "nobody",
            "admin",
            "administrator",
            "sshd",
            "ubuntu",
            "debian",
            "ec2-user",
            "centos",
            "postgres",
            "mysql",
            "systemd-network",
            "ess",
        ] {
            assert_eq!(
                validate_username(r),
                Err(OrgError::ReservedUsername(r.to_string())),
                "{r}"
            );
        }
        // near misses are fine
        validate_username("rooty").unwrap();
        validate_username("admin2").unwrap();
    }

    #[test]
    fn new_org_has_one_root_and_serial_one() {
        let o = Org::new("Acme", "r", "owner", "hash", NOW).unwrap();
        assert_eq!(o.members.len(), 1);
        assert_eq!(o.root().role, Role::Root);
        assert_eq!(o.root().parent, None);
        assert!(!o.root().must_change_password);
        assert_eq!(o.next_serial, 1);
        o.validate().unwrap();
        assert!(Org::new("", "r", "owner", "h", NOW).is_err());
        assert!(Org::new("x", "", "owner", "h", NOW).is_err());
        assert!(Org::new("x", "r", "root", "h", NOW).is_err());
    }

    #[test]
    fn added_members_must_change_their_password() {
        let o = sample();
        assert!(o.member("s1").unwrap().must_change_password);
        assert!(o.member("u1").unwrap().must_change_password);
        assert_eq!(o.member("u1").unwrap().created_at, NOW);
    }

    #[test]
    fn parents_follow_the_shape() {
        let o = sample();
        assert_eq!(o.member("s1").unwrap().parent.as_deref(), Some("r"));
        assert_eq!(o.member("u1").unwrap().parent.as_deref(), Some("s1"));
        assert_eq!(o.member("u3").unwrap().parent.as_deref(), Some("r"));
    }

    #[test]
    fn user_cannot_sit_under_a_user_or_a_missing_parent() {
        let mut o = sample();
        assert!(matches!(
            o.add_user("x", "xavier", "u1", "h", NOW),
            Err(OrgError::InvalidParent(_))
        ));
        assert_eq!(
            o.add_user("x", "xavier", "nope", "h", NOW),
            Err(OrgError::MemberNotFound("nope".into()))
        );
        assert_eq!(o.members.len(), 6);
    }

    #[test]
    fn usernames_are_unique_case_insensitively() {
        let mut o = sample();
        assert_eq!(
            o.add_user("x", "alice", "s2", "h", NOW),
            Err(OrgError::DuplicateUsername("alice".into()))
        );
        // a different case is not a valid name, and a lookup ignores case
        assert!(o.add_user("x", "Alice", "s2", "h", NOW).is_err());
        assert_eq!(o.member_by_username("ALICE").unwrap().id, "u1");
        // the root's name counts too
        assert!(matches!(
            o.add_subadmin("y", "owner", "h", NOW),
            Err(OrgError::DuplicateUsername(_))
        ));
    }

    #[test]
    fn duplicate_ids_and_bad_ids_are_rejected() {
        let mut o = sample();
        assert_eq!(
            o.add_user("u1", "dave", "s1", "h", NOW),
            Err(OrgError::DuplicateId("u1".into()))
        );
        assert_eq!(
            o.add_user("", "dave", "s1", "h", NOW),
            Err(OrgError::InvalidId)
        );
        assert!(o.add_subadmin("s1", "sub3", "h", NOW).is_err());
    }

    #[test]
    fn reserved_username_cannot_be_added() {
        let mut o = sample();
        assert!(matches!(
            o.add_user("x", "admin", "s1", "h", NOW),
            Err(OrgError::ReservedUsername(_))
        ));
        assert!(matches!(
            o.add_subadmin("x", "root", "h", NOW),
            Err(OrgError::ReservedUsername(_))
        ));
    }

    #[test]
    fn move_user_between_subadmins_and_to_root() {
        let mut o = sample();
        o.move_user("u1", "s2").unwrap();
        assert_eq!(o.member("u1").unwrap().parent.as_deref(), Some("s2"));
        assert_eq!(o.children_of("s1").len(), 0);
        let under_s2: Vec<&str> = o
            .children_of("s2")
            .iter()
            .map(|m| m.username.as_str())
            .collect();
        assert_eq!(under_s2, ["alice", "bob"]);
        o.move_user("u1", "r").unwrap();
        assert_eq!(o.member("u1").unwrap().parent.as_deref(), Some("r"));
        o.move_user("u3", "s1").unwrap();
        assert_eq!(o.member("u3").unwrap().parent.as_deref(), Some("s1"));
        o.validate().unwrap();
        // still exactly one parent and one record
        assert_eq!(o.members.iter().filter(|m| m.id == "u1").count(), 1);
    }

    #[test]
    fn move_user_rejects_cycles_and_bad_targets() {
        let mut o = sample();
        // under itself
        assert_eq!(o.move_user("u1", "u1"), Err(OrgError::Cycle));
        // a sub-admin under its own user (cycle), under itself, under another sub-admin, under root
        assert_eq!(o.move_user("s1", "u1"), Err(OrgError::Cycle));
        assert_eq!(o.move_user("s1", "s1"), Err(OrgError::Cycle));
        assert!(matches!(
            o.move_user("s1", "s2"),
            Err(OrgError::InvalidParent(_))
        ));
        assert!(matches!(
            o.move_user("s1", "r"),
            Err(OrgError::InvalidParent(_))
        ));
        // the root never moves
        assert!(matches!(
            o.move_user("r", "s1"),
            Err(OrgError::RootProtected(_))
        ));
        // a user under a user
        assert!(matches!(
            o.move_user("u1", "u2"),
            Err(OrgError::InvalidParent(_))
        ));
        // missing ids
        assert!(matches!(
            o.move_user("nope", "s1"),
            Err(OrgError::MemberNotFound(_))
        ));
        assert!(matches!(
            o.move_user("u1", "nope"),
            Err(OrgError::MemberNotFound(_))
        ));
        o.validate().unwrap();
        assert_eq!(o.member("u1").unwrap().parent.as_deref(), Some("s1"));
    }

    #[test]
    fn disabling_works_but_not_for_root() {
        let mut o = sample();
        o.set_disabled("u1", true).unwrap();
        assert!(o.member("u1").unwrap().disabled);
        o.set_disabled("u1", false).unwrap();
        assert!(!o.member("u1").unwrap().disabled);
        assert!(matches!(
            o.set_disabled("r", true),
            Err(OrgError::RootProtected(_))
        ));
        assert!(o.set_disabled("r", false).is_ok());
        assert!(o.set_disabled("nope", true).is_err());
    }

    #[test]
    fn remove_member_refuses_children_and_root() {
        let mut o = sample();
        assert_eq!(o.remove_member("s1"), Err(OrgError::HasChildren));
        assert!(matches!(
            o.remove_member("r"),
            Err(OrgError::RootProtected(_))
        ));
        assert!(o.remove_member("nope").is_err());
        // empty the sub-admin, then it can go
        o.move_user("u1", "s2").unwrap();
        o.remove_member("s1").unwrap();
        assert!(o.member("s1").is_none());
        o.validate().unwrap();
    }

    #[test]
    fn remove_member_drops_its_grants_but_keeps_the_log() {
        let mut o = sample();
        o.grant(g("u1", "web", "r", None), NOW).unwrap();
        o.grant(g("u2", "web", "r", None), NOW).unwrap();
        let serial = o.next_serial();
        o.record_issued(cert(serial)).unwrap();
        o.remove_member("u1").unwrap();
        assert!(o.grants.iter().all(|x| x.user_id != "u1"));
        assert_eq!(o.grants.len(), 1);
        assert_eq!(o.issued.len(), 1);
        o.validate().unwrap();
    }

    #[test]
    fn server_rules() {
        let mut o = sample();
        assert_eq!(
            o.add_server(server("web")),
            Err(OrgError::DuplicateId("web".into()))
        );
        let mut s = server("x");
        s.name = "SRV-WEB".into();
        assert!(matches!(o.add_server(s), Err(OrgError::InvalidServer(_))));
        let mutations: [fn(&mut OrgServer); 5] = [
            |s| s.name = "  ".into(),
            |s| s.host = String::new(),
            |s| s.host = "a b".into(),
            |s| s.port = 0,
            |s| s.admin_key_ref = String::new(),
        ];
        for mutate in mutations {
            let mut s = server("y");
            mutate(&mut s);
            assert!(matches!(o.add_server(s), Err(OrgError::InvalidServer(_))));
        }
        o.add_server(server("y")).unwrap();
        assert_eq!(o.servers.len(), 3);
    }

    #[test]
    fn remove_server_drops_its_grants() {
        let mut o = sample();
        o.grant(g("u1", "web", "r", None), NOW).unwrap();
        o.grant(g("u1", "db", "r", None), NOW).unwrap();
        o.grant(g("s1", "web", "r", None), NOW).unwrap();
        o.remove_server("web").unwrap();
        assert!(o.server("web").is_none());
        assert_eq!(o.grants.len(), 1);
        assert_eq!(o.grants[0].server_id, "db");
        assert!(matches!(
            o.remove_server("web"),
            Err(OrgError::ServerNotFound(_))
        ));
        o.validate().unwrap();
    }

    #[test]
    fn grant_validation_and_replacement() {
        let mut o = sample();
        o.grant(g("u1", "web", "s1", None), NOW).unwrap();
        // replacing keeps exactly one grant per (user, server)
        o.grant(g("u1", "web", "r", Some(NOW + 10)), NOW).unwrap();
        assert_eq!(o.grants.len(), 1);
        assert_eq!(o.grants[0].granted_by, "r");
        assert_eq!(o.grants[0].expires_at, Some(NOW + 10));
        // missing user / server / granter
        assert!(matches!(
            o.grant(g("nope", "web", "r", None), NOW),
            Err(OrgError::MemberNotFound(_))
        ));
        assert!(matches!(
            o.grant(g("u1", "nope", "r", None), NOW),
            Err(OrgError::ServerNotFound(_))
        ));
        assert!(matches!(
            o.grant(g("u1", "db", "nope", None), NOW),
            Err(OrgError::MemberNotFound(_))
        ));
        // the root has no grants
        assert!(matches!(
            o.grant(g("r", "web", "r", None), NOW),
            Err(OrgError::InvalidGrant(_))
        ));
        // sub-admins can hold grants
        o.grant(g("s1", "web", "r", None), NOW).unwrap();
        // expiry must be in the future
        assert!(matches!(
            o.grant(g("u1", "db", "r", Some(NOW)), NOW),
            Err(OrgError::InvalidGrant(_))
        ));
        assert!(matches!(
            o.grant(g("u1", "db", "r", Some(NOW - 1)), NOW),
            Err(OrgError::InvalidGrant(_))
        ));
        o.grant(g("u1", "db", "r", Some(NOW + 1)), NOW).unwrap();
        o.validate().unwrap();
    }

    #[test]
    fn revoke_removes_one_grant() {
        let mut o = sample();
        o.grant(g("u1", "web", "r", None), NOW).unwrap();
        o.grant(g("u1", "db", "r", None), NOW).unwrap();
        o.revoke("u1", "web").unwrap();
        assert_eq!(o.grants.len(), 1);
        assert_eq!(o.revoke("u1", "web"), Err(OrgError::GrantNotFound));
        assert_eq!(o.revoke("u2", "db"), Err(OrgError::GrantNotFound));
    }

    #[test]
    fn a_user_takes_over_the_sub_admins_servers_unless_switched_off() {
        let mut o = sample();
        // s1 (sub1) holds web for ever and db for a day; alice (u1) sits under s1, carol (u3) under the root, bob under s2
        o.grant(g("s1", "web", "r", None), NOW).unwrap();
        o.grant(g("s1", "db", "r", Some(NOW + 86_400)), NOW).unwrap();
        let web = o.effective_grant("u1", "web", NOW).unwrap();
        assert!(web.inherited && !web.sudo && web.expires_at.is_none() && web.from.as_deref() == Some("s1"));
        assert_eq!(o.effective_grant("u1", "db", NOW).unwrap().expires_at, Some(NOW + 86_400), "it ends with the sub-admin's grant");
        assert!(o.effective_grant("u1", "db", NOW + 86_400).is_none());
        assert_eq!(o.effective_grants("u1", NOW).len(), 2);
        // nobody else takes it over: bob has another sub-admin, carol sits under the root, the sub-admin has no sub-admin
        assert!(o.effective_grant("u2", "web", NOW).is_none());
        assert!(o.effective_grant("u3", "web", NOW).is_none());
        assert!(o.inherits_from("s1").is_none() && o.inherits_from("u3").is_none());
        // one server off
        o.set_inherit("u1", Some("web"), false).unwrap();
        assert!(o.effective_grant("u1", "web", NOW).is_none());
        assert!(o.effective_grant("u1", "db", NOW).is_some());
        // everything off, and switching one server on does not beat that
        o.set_inherit("u1", None, false).unwrap();
        assert!(o.effective_grants("u1", NOW).is_empty());
        o.set_inherit("u1", Some("web"), true).unwrap();
        assert!(o.effective_grant("u1", "web", NOW).is_none());
        o.set_inherit("u1", None, true).unwrap();
        assert!(o.effective_grant("u1", "web", NOW).is_some());
        assert!(o.effective_grant("u1", "db", NOW).is_some());
        // only people under a sub-admin have the switch
        assert!(o.set_inherit("u3", None, false).is_err());
        assert!(o.set_inherit("u1", Some("ghost"), false).is_err());
        // a disabled sub-admin passes nothing down; a person's own grant is not touched; enabling brings it back
        o.grant(g("u1", "db", "r", None), NOW).unwrap();
        o.set_disabled("s1", true).unwrap();
        assert!(o.effective_grant("u1", "web", NOW).is_none(), "nothing inherited while the admin is disabled");
        assert!(o.effective_grant("u1", "db", NOW).is_some_and(|e| !e.inherited), "own grant stays");
        o.set_disabled("s1", false).unwrap();
        assert!(o.effective_grant("u1", "web", NOW).is_some());
        // the sub-admin loses the server: so does everybody under them
        o.revoke("s1", "web").unwrap();
        assert!(o.effective_grant("u1", "web", NOW).is_none());
        o.validate().unwrap();
    }

    #[test]
    fn a_person_s_own_grant_and_the_inherited_one_add_up_and_sudo_never_passes_down() {
        let mut o = sample();
        o.grant(Grant { sudo: true, ..g("s1", "web", "r", Some(NOW + 100)) }, NOW).unwrap();
        // inherited only: no sudo, even though the sub-admin has it
        let e = o.effective_grant("u1", "web", NOW).unwrap();
        assert!(e.inherited && !e.sudo);
        // an own grant that ends sooner does not shorten what is inherited; an own sudo stays the person's own
        o.grant(Grant { sudo: true, ..g("u1", "web", "r", Some(NOW + 50)) }, NOW).unwrap();
        let e = o.effective_grant("u1", "web", NOW).unwrap();
        assert!(!e.inherited && e.sudo && e.expires_at == Some(NOW + 100));
        let e = o.effective_grant("u1", "web", NOW + 60).unwrap();
        assert!(e.inherited && !e.sudo, "after the own grant ended only the inherited access (without sudo) is left");
        // an own grant without end keeps it open after the sub-admin's grant ended
        o.grant(g("u1", "web", "r", None), NOW).unwrap();
        let e = o.effective_grant("u1", "web", NOW + 1000).unwrap();
        assert!(!e.inherited && e.expires_at.is_none());
    }

    #[test]
    fn switches_follow_the_member_and_the_server_out_and_a_dangling_one_is_refused() {
        let mut o = sample();
        o.set_inherit("u1", Some("web"), false).unwrap();
        o.set_inherit("u1", None, false).unwrap();
        assert_eq!(o.inherit_off.len(), 2);
        o.remove_server("web").unwrap();
        assert_eq!(o.inherit_off.len(), 1);
        o.remove_member("u1").unwrap();
        assert!(o.inherit_off.is_empty());
        o.validate().unwrap();
        let mut bad = sample();
        bad.inherit_off.push(InheritOff { user_id: "ghost".into(), server_id: None });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn active_grants_expiry_boundary() {
        let mut o = sample();
        o.grant(g("u1", "web", "r", Some(NOW + 100)), NOW).unwrap();
        o.grant(g("u1", "db", "r", None), NOW).unwrap();
        assert_eq!(o.active_grants("u1", NOW).len(), 2);
        assert_eq!(o.active_grants("u1", NOW + 99).len(), 2);
        // at the expiry second it is over
        let at = o.active_grants("u1", NOW + 100);
        assert_eq!(at.len(), 1);
        assert_eq!(at[0].server_id, "db");
        assert_eq!(o.active_grants("u1", NOW + 1_000_000).len(), 1);
        assert!(o.active_grant("u1", "web", NOW + 99).is_some());
        assert!(o.active_grant("u1", "web", NOW + 100).is_none());
        assert!(o.active_grant("u1", "db", u64::MAX).is_some());
        assert!(o.active_grants("u2", NOW).is_empty());
    }

    #[test]
    fn serials_only_go_up() {
        let mut o = sample();
        assert_eq!(o.next_serial(), 1);
        assert_eq!(o.next_serial(), 2);
        assert_eq!(o.next_serial, 3);
        // not yet handed out
        assert!(o.record_issued(cert(3)).is_err());
        assert!(o.record_issued(cert(0)).is_err());
        o.record_issued(cert(2)).unwrap();
        // a repeat or a lower one is refused
        assert!(o.record_issued(cert(2)).is_err());
        assert!(o.record_issued(cert(1)).is_err());
        assert_eq!(o.next_serial(), 3);
        o.record_issued(cert(3)).unwrap();
        o.validate().unwrap();
    }

    #[test]
    fn record_issued_checks_its_fields() {
        let mut o = sample();
        let serial = o.next_serial();
        let ok = cert(serial);
        let mut bad = ok.clone();
        bad.user_id = "nope".into();
        assert!(o.record_issued(bad).is_err());
        let mut bad = ok.clone();
        bad.server_ids = vec!["nope".into()];
        assert!(o.record_issued(bad).is_err());
        let mut bad = ok.clone();
        bad.valid_before = bad.valid_after;
        assert!(o.record_issued(bad).is_err());
        let mut bad = ok.clone();
        bad.key_id.clear();
        assert!(o.record_issued(bad).is_err());
        o.record_issued(ok).unwrap();
    }

    #[test]
    fn tree_is_sorted_and_has_no_secrets() {
        let mut o = sample();
        o.member_mut("u1").unwrap().totp_enrolled = true;
        o.member_mut("u1").unwrap().last_login = Some(42);
        o.set_disabled("u2", true).unwrap();
        let t = o.tree();
        assert_eq!(t.org_name, "Acme");
        assert_eq!(t.root.username, "owner");
        assert_eq!(t.root.role, Role::Root);
        let names: Vec<&str> = t
            .root
            .children
            .iter()
            .map(|c| c.username.as_str())
            .collect();
        assert_eq!(names, ["sub1", "sub2", "carol"]);
        let sub1 = &t.root.children[0];
        assert_eq!(sub1.children.len(), 1);
        assert_eq!(sub1.children[0].username, "alice");
        assert!(sub1.children[0].totp_enrolled);
        assert_eq!(sub1.children[0].last_login, Some(42));
        assert!(t.root.children[1].children[0].disabled);
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("hash"));
        let back: OrgTree = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn children_of_lists_direct_children_only() {
        let o = sample();
        let root_kids: Vec<&str> = o.children_of("r").iter().map(|m| m.id.as_str()).collect();
        assert_eq!(root_kids, ["s1", "s2", "u3"]);
        assert!(o.children_of("u1").is_empty());
        assert!(o.children_of("nope").is_empty());
    }

    #[test]
    fn serde_round_trip_and_forward_compatibility() {
        let mut o = sample();
        o.grant(g("u1", "web", "r", Some(NOW + 5)), NOW).unwrap();
        let m = o.member_mut("u1").unwrap();
        m.totp_secret = Some(vec![1, 2, 3]);
        m.recovery_hashes = vec!["h1".into()];
        let json = serde_json::to_string(&o).unwrap();
        let back: Org = serde_json::from_str(&json).unwrap();
        back.validate().unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);

        // a minimal, older-style file fills in defaults
        let minimal = r#"{"name":"Old","members":[{"id":"r","username":"owner","role":"root"}]}"#;
        let org: Org = serde_json::from_str(minimal).unwrap();
        assert_eq!(org.next_serial, 1);
        assert!(org.servers.is_empty());
        org.validate().unwrap();
        // unknown future fields are ignored
        let future = r#"{"name":"N","future":1,"members":[{"id":"r","username":"owner","role":"root","x":true}]}"#;
        let org: Org = serde_json::from_str(future).unwrap();
        org.validate().unwrap();
        // a server without a port means 22
        let s: OrgServer =
            serde_json::from_str(r#"{"id":"a","name":"n","host":"h","admin_key_ref":"k"}"#)
                .unwrap();
        assert_eq!(s.port, 22);
    }

    #[test]
    fn roles_serialize_lowercase() {
        assert_eq!(
            serde_json::to_string(&Role::SubAdmin).unwrap(),
            "\"subadmin\""
        );
        assert_eq!(serde_json::to_string(&Role::Root).unwrap(), "\"root\"");
    }

    // ---- validate() on hand-broken data ----

    fn broken(f: impl FnOnce(&mut Org)) -> OrgError {
        let mut o = sample();
        f(&mut o);
        o.validate().expect_err("should be invalid")
    }

    #[test]
    fn validate_catches_root_problems() {
        assert!(matches!(
            broken(|o| o.members.retain(|m| m.role != Role::Root)),
            OrgError::Corrupt(_)
        ));
        assert!(matches!(
            broken(|o| o.member_mut("s1").unwrap().role = Role::Root),
            OrgError::Corrupt(_)
        ));
        assert!(matches!(
            broken(|o| o.member_mut("r").unwrap().parent = Some("s1".into())),
            OrgError::Cycle | OrgError::Corrupt(_)
        ));
        assert!(matches!(
            broken(|o| o.member_mut("r").unwrap().disabled = true),
            OrgError::Corrupt(_)
        ));
    }

    #[test]
    fn validate_catches_wrong_parents() {
        // sub-admin under a sub-admin
        assert!(matches!(
            broken(|o| o.member_mut("s2").unwrap().parent = Some("s1".into())),
            OrgError::Corrupt(_)
        ));
        // user under a user
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().parent = Some("u1".into())),
            OrgError::Corrupt(_)
        ));
        // user without a parent
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().parent = None),
            OrgError::Corrupt(_)
        ));
        // dangling parent
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().parent = Some("ghost".into())),
            OrgError::MemberNotFound(_)
        ));
    }

    #[test]
    fn validate_catches_cycles() {
        // s1 and s2 point at each other, cut off from the root
        let e = broken(|o| {
            o.member_mut("s1").unwrap().parent = Some("s2".into());
            o.member_mut("s2").unwrap().parent = Some("s1".into());
        });
        assert_eq!(e, OrgError::Cycle);
        // a self loop
        let e = broken(|o| o.member_mut("u1").unwrap().parent = Some("u1".into()));
        assert_eq!(e, OrgError::Cycle);
        // is_ancestor and tree() must not hang on a cycle either
        let mut o = sample();
        o.member_mut("s1").unwrap().parent = Some("s2".into());
        o.member_mut("s2").unwrap().parent = Some("s1".into());
        assert!(!o.is_ancestor("x", "s1"));
        let _ = o.tree();
    }

    #[test]
    fn validate_catches_duplicates_and_bad_names() {
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().username = "alice".into()),
            OrgError::DuplicateUsername(_)
        ));
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().username = "root".into()),
            OrgError::ReservedUsername(_)
        ));
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().username = "Bob".into()),
            OrgError::InvalidUsername(_)
        ));
        assert!(matches!(
            broken(|o| o.member_mut("u2").unwrap().id = "u1".into()),
            OrgError::DuplicateId(_)
        ));
        assert!(matches!(
            broken(|o| o.servers[1].id = "web".into()),
            OrgError::DuplicateId(_)
        ));
    }

    #[test]
    fn validate_catches_bad_grants() {
        assert!(matches!(
            broken(|o| o.grants.push(g("ghost", "web", "r", None))),
            OrgError::MemberNotFound(_)
        ));
        assert!(matches!(
            broken(|o| o.grants.push(g("u1", "ghost", "r", None))),
            OrgError::ServerNotFound(_)
        ));
        assert!(matches!(
            broken(|o| o.grants.push(g("r", "web", "r", None))),
            OrgError::InvalidGrant(_)
        ));
        assert!(matches!(
            broken(|o| {
                o.grants.push(g("u1", "web", "r", None));
                o.grants.push(g("u1", "web", "s1", None));
            }),
            OrgError::InvalidGrant(_)
        ));
    }

    #[test]
    fn validate_catches_bad_serials() {
        assert!(matches!(
            broken(|o| o.next_serial = 0),
            OrgError::InvalidIssued(_)
        ));
        // log ahead of the counter
        assert!(matches!(
            broken(|o| o.issued.push(cert(5))),
            OrgError::InvalidIssued(_)
        ));
        // log not strictly increasing
        assert!(matches!(
            broken(|o| {
                o.next_serial = 10;
                o.issued.push(cert(3));
                o.issued.push(cert(3));
            }),
            OrgError::InvalidIssued(_)
        ));
        assert!(matches!(
            broken(|o| {
                o.next_serial = 10;
                o.issued.push(cert(4));
                o.issued.push(cert(3));
            }),
            OrgError::InvalidIssued(_)
        ));
        // fine
        let mut o = sample();
        o.next_serial = 10;
        o.issued.push(cert(3));
        o.issued.push(cert(4));
        o.validate().unwrap();
    }

    #[test]
    fn validate_catches_bad_servers() {
        assert!(matches!(
            broken(|o| o.servers[0].port = 0),
            OrgError::InvalidServer(_)
        ));
        assert!(matches!(
            broken(|o| o.servers[1].name = o.servers[0].name.to_uppercase()),
            OrgError::InvalidServer(_)
        ));
    }

    #[test]
    fn a_removed_members_name_is_never_given_to_somebody_else() {
        let mut o = sample();
        o.remove_member("u1").unwrap();
        assert_eq!(o.retired_usernames, vec!["alice".to_string()]);
        let r = o.add_user("u9", "alice", "s1", "h", NOW);
        assert!(matches!(r, Err(OrgError::RetiredUsername(ref n)) if n == "alice"), "{r:?}");
        // another name is fine, and removing a second member adds a second entry
        o.add_user("u8", "dave", "s1", "h", NOW).unwrap();
        o.remove_member("u8").unwrap();
        assert_eq!(o.retired_usernames.len(), 2);
        // an older file without the field still loads
        let mut v = serde_json::to_value(&o).unwrap();
        v.as_object_mut().unwrap().remove("retired_usernames");
        let back: Org = serde_json::from_value(v).unwrap();
        assert!(back.retired_usernames.is_empty());
    }

    #[test]
    fn serials_follow_the_clock_so_a_restored_old_file_cannot_repeat_them() {
        let mut o = sample();
        let a = o.next_serial_at(1_800_000_000);
        let b = o.next_serial_at(1_800_000_000);
        assert_eq!((a, b), (1_800_000_000, 1_800_000_001));
        // the file is replaced by an older copy (counter back at 5): the clock keeps the numbers apart
        let mut old = sample();
        old.next_serial = 5;
        let c = old.next_serial_at(1_800_000_100);
        assert!(c > b, "{c} must exceed {b}");
        // a clock that went backwards never lowers the counter
        let d = o.next_serial_at(10);
        assert_eq!(d, 1_800_000_002);
        assert_eq!(old.next_serial_at(0), c + 1);
    }
}
