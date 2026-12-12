//! EasySecureSSH organization host (library only).
//!
//! The decided parts of `docs/ORG_DESIGN.md`, as plain functions and types with no network, UI or
//! sshd access, so every rule can be tested alone. How a client talks to the host (transport) is
//! still open and is not part of this crate yet.
//!
//! * [`org`], [`authz`] — who is in the organization and who may manage whom.
//! * [`password`], [`totp`], [`recovery`], [`lockout`] — logging a person in.
//! * [`ca`], [`principals`] — the SSH certificate authority and what the target servers need.
//! * [`store`] — the encrypted organization file, backup and restore.

pub mod auditlog;
pub mod authz;
pub mod ca;
pub mod emergency;
pub mod lockout;
pub mod org;
pub mod password;
pub mod principals;
pub mod recovery;
pub mod store;
pub mod totp;
