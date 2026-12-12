# EasySecureSSH (ESS)

[한국어](README.md) · **English**

**A Windows app that keeps your SSH keys safe on one PC, connects you to your servers, and checks and hardens them.**
Nothing to install on the servers, no account system, no cloud service. It works on closed (air-gapped) networks.

> Status: **1.x** (stable). Windows installers are built and signed by GitHub Actions, and the app only installs updates whose signature verifies. The core and SSH layers are tested against a real `sshd`. If something is wrong, use **Report a problem** in the app settings.
>
> The app's interface is **Korean**; an English interface is partly translated (strings that are not translated yet show in Korean). This page and [docs/FEATURES.en.md](docs/FEATURES.en.md) are the English documentation; the detailed design documents are Korean only.

## Why use it

- **Keys never leave ESS.** Private keys live only in an encrypted vault (Argon2id + XChaCha20-Poly1305). Connections are made by ESS's own SSH client, so there is no ssh-agent and no temporary key file.
- **No plaintext key export.** To move or back up, use the encrypted *backup file* (password-protected) or copy the vault file, then open it anywhere with the master password or the recovery key.
- **Key rotation is safe.** Register the new key → verify a login with it → only then remove the old one. If anything fails, the old key stays and you are never locked out.
- **Server changes roll themselves back.** Firewall, `sshd` and `sudo` changes are backed up, validated, and confirmed by a fresh login; if that fails or the connection drops, the server restores the previous state on its own.

## What it does

| | |
|---|---|
| 🔐 **Key vault** | Encrypted vault, recovery key, encrypted backup and restore, automatic deletion of retired keys, password-login entries |
| 🖥️ **Connect** | Built-in terminal (tabs, splits), pinned host keys, jump hosts (bastions) up to 3 hops |
| 📁 **Files** | Drag & drop SFTP upload, directory panel (download, rename, delete, search, permissions), read-only folder compare (server ↔ PC), built-in editor |
| 🔄 **Rotation** | Replace keys on hundreds of servers in a safe order, `from=` restriction on the server side |
| 🛡 **Server security** | Security report (score and fixes), firewall (ufw/firewalld), `sshd` settings, `sudo` rules, account review, change log |
| 📊 **Operations** | Server status (CPU, memory, disk, network, processes), log viewer, services, containers, updates, cron jobs, one-click tools |
| 💡 **Helper** | Linux command / option / SQL reference below the terminal, install hints for missing commands |
| 🏢 **Organizations (optional)** | An admin PC acts as an SSH CA and grants members access to specific servers; members connect only with short-lived SSH certificates. Separate products, see below |
| ✳ **Claude Code** | Ask your local Claude Code (optional, off by default; passwords and key-like text are masked before anything is sent) |

See **[docs/FEATURES.en.md](docs/FEATURES.en.md)** for a longer overview.

## Three products

One repository builds three installers. They use different app identifiers, so they can be installed side by side without touching each other's data. Details: [docs/EDITIONS.md](docs/EDITIONS.md) (Korean).

| Product | Purpose |
|---|---|
| **EasySecureSSH** (personal) | Everything above except the organization features. |
| **EasySecureSSH-Org-Admin** | Personal features plus organization management: CA, members and access grants, server lock, emergency key, accepting member logins, member terminal recording. |
| **EasySecureSSH-Org-Member** | Login-only client for organization members. No personal vault or keys; connects only to the servers the admin allowed. |

## Getting started

1. Download `…-setup.exe` from [Releases](https://github.com/peakhhok/ESS/releases) and install it (per-user install, no admin rights needed).
2. On first launch choose a master password and store the **recovery key** somewhere safe (shown only once).
3. In the **Keys** tab create a new Ed25519 key (or import one) and add the public key to the server's `authorized_keys`.
4. In the **Servers** tab add the server and press **Connect**. Check the host key fingerprint the first time.

## If Windows shows a warning at install

The installer is not Authenticode-signed, so SmartScreen may show "Windows protected your PC". Choose **More info → Run anyway**. To check that a file was built by this repository:

```bash
gh attestation verify EasySecureSSH_<version>_x64-setup.exe --repo peakhhok/ESS
```

You can also compare it with the hashes in `SHA256SUMS.txt` attached to each release. In-app updates are verified against a public key built into the app; an update with a wrong signature is never installed.

## Security

- Threat model and design: [docs/DESIGN.md](docs/DESIGN.md); cryptography: [docs/CRYPTO.md](docs/CRYPTO.md) (both Korean)
- Reporting a vulnerability: [SECURITY.md](SECURITY.md)
- Updates are signature-checked and do not depend on any external service (the update check can be turned off in settings).

## Scope and non-goals

ESS is built for people who manage a small to medium number of Linux servers from Windows. By design it does **not** include: ssh-agent / Pageant integration, FIDO2 keys, remote (`-R`) and dynamic (`-D`) forwarding, X11, telnet/serial, cloud sync, or a mobile app. Only Ed25519 keys are supported.

## Layout

```
crates/ess-core   vault / key generation / rotation engine (no GUI, no network, fully unit-tested)
crates/ess-ssh    russh based: host key pinning, remote executor, terminal, SFTP, folder tracking
crates/ess-host   organization library (SSH CA, short-lived certificates, TOTP)
crates/ess-link   member ↔ admin protocol (pinned-fingerprint TLS 1.3, JSON lines)
app/src-tauri     Tauri backend (service.rs holds the testable app logic)
app/src           web UI (TypeScript + xterm.js, no framework)
```

## Development

```bash
cargo test --workspace      # all tests (integration tests against a real sshd run when sshd and root are available)
cargo clippy --workspace --all-targets -- -D warnings

cd app
npm install
npm run tauri dev           # run the app in development mode
npm run tauri build         # build the installer (Windows: NSIS)
```

Releases and signed auto-update: [docs/RELEASING.md](docs/RELEASING.md); changes: [CHANGELOG.md](CHANGELOG.md) (both Korean).

## License

MIT
