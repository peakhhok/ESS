# EasySecureSSH feature overview

[한국어 원문 / Korean original](FEATURES.md) · [README](../README.en.md)

A condensed English overview of what the app does. The Korean [FEATURES.md](FEATURES.md) is the complete reference and the source of truth.

## Vault and keys

- **Encrypted vault** (Argon2id + XChaCha20-Poly1305): private keys and the server list are stored only as ciphertext.
- **Recovery key**: if you forget the master password you can open the vault with the printed recovery key (with a typo-detecting checksum).
- **No plaintext export**: moving or backing up is done with the encrypted `.essbackup` file (choose whether it contains keys, saved passwords, sudo passwords, change log, Claude Code chats; default excludes keys, sudo passwords and chats). Importing previews the content and **only adds what is missing, never changes what exists** (keys are matched by fingerprint).
- **Safe rotation**: register new key → verify login with it → only then remove the old key; a failure leaves the old key in place. Optional `from="…"` restriction is written into `authorized_keys`.
- **Retired keys** can be deleted automatically after N days (off by default; keys still used by a server are kept).
- **Password-login entries** can be stored in the vault for servers that need them (plain or keyboard-interactive); they are not keys, so they are excluded from rotation.

## Connecting

- **Built-in terminal** with tabs, splits, themes and fonts; the key never leaves the process.
- **Host key pinning**: the first fingerprint must be confirmed by you; any later change is refused.
- **Jump hosts** (bastions), up to 3 hops, host key checked per hop, private key never forwarded to the bastion.
- **Add servers from a CSV file** (＋ menu): move many password-login servers into ESS at once. Columns: server name, host, port, user, password, sudo password (optional), tags (optional), note (optional); a template can be saved from the dialog. The file is read on this PC only. After a preview (new / already exists / unreadable lines with line number and reason) and options (through a jump host, turn off password login, keep the passwords), each server gets the same procedure as the wizard: its own key is made, registered, proven to log in, and only then the server is switched to it. Host key fingerprints are shown as one list and approved once (declining undoes everything). A server that could not be switched stays in the list with a red name and a red `!` button (retry / delete). Up to 500 lines at a time.
- **Add-server wizard**: connects once with the password, creates a server-specific key, registers it, verifies a key login, then switches to key access (optionally disables password login). Any failure rolls everything back.
- **Switches (serial console)**: the *Switches* menu opens a network device's console port through a COM port (like PuTTY's Serial mode; default 9600 8-N-1). For Cisco IOS devices a helper under the terminal reads the prompt to know the mode and suggests commands (IOS abbreviations, `no` / `do`, output filters, step lists for common jobs). It only types text — never presses Enter — and installs nothing on the device. Not in the Org-Member product.
- **Sandbox (practice Linux, on by default, can be switched off in Settings; if WSL is missing the page installs/updates it with one click, also from an .msi file offline)**: creates practice Linux machines inside WSL2 on this PC so you can try configuration changes and practise the security report — or test a change before doing it on a real server. Pick the distro from Microsoft's list or import a `.tar` image; while creating it, the *Scenarios* button lets you plant deliberate security problems (all unchecked by default = a plain fresh install). Works in closed-network mode through file import. Each sandbox is reachable only from this PC (127.0.0.1) by key, and is left out of backups.
- **Broadcast input** to several sessions (with confirmation for prod-tagged servers and multi-line pastes), colour marks per server, optional per-server **session recording** (encrypted, on this PC only).

## Files

- Drag & drop **SFTP upload** with progress, cancel, and temp-file-then-rename (an interrupted upload leaves no broken file).
- **Directory panel** that follows the terminal's current directory: download, new folder, rename, delete, name/content search, permissions and owners, unreadable items highlighted.
- **Folder compare** (server ↔ PC, read-only, optional SHA-256) and a **built-in editor** (Ctrl+S, syntax colours, conflict warning, optional `.ess-bak`).

## Server security (read-only checks, safe changes)

- **Security report**: scored report covering SSH settings, firewall, accounts and privileges, login protection, password policy, updates, listening ports and system settings. Each item shows the command used, the raw server output and the config file/line. Items can be marked fixed / false positive / accepted risk. Reports are saved encrypted (up to 300 per server).
- **Account review**: per-account privileges, password state, registered SSH keys (ESS key or not), last login and suspicious signs; lock or delete accounts with explicit confirmation (the server refuses root, system accounts, the ESS login account and the last sudo admin).
- **Firewall** (ufw / firewalld): allow/deny ports or specific IPs, delete rules, enable/disable. Backup → apply → verify with a new login → automatic rollback on failure or disconnect.
- **sshd settings**: check actual effective values (`sshd -T`) and change them through a safe procedure — back up, `sshd -t`, install a 90-second self-rollback timer on the server, re-apply, and confirm only if a **new** login succeeds.
- **sudo rules**: view existing rules and create/delete least-privilege rules (who, which commands, password/NOPASSWD, NOEXEC). Only ESS's own `/etc/sudoers.d/essrule-*` files are modified, validated with `visudo`, and rolled back automatically if the current account would lose sudo.
- **Change log**: every change made through ESS is recorded (time, server, content, applied or rolled back).

## Operations

- **Dashboard** (server count, average/lowest score, keys due for rotation, last backup).
- **Server status** (CPU per core, memory, swap, temperature, disk, network, processes), **log viewer** (journal, SSH logins, kernel, `/var/log`), **services**, **containers**, **updates** (apt/dnf/yum/zypper/pacman/apk), **cron/timers**, **useful tools** (about 60 programs with the installer command for the server's package manager).
- **Custom commands**: saved one-liners typed into the active terminal; Enter is never pressed for you.
- **Linux helper** below the terminal: command, option and SQL explanations, install hints for missing commands; it reads only the visible prompt line and stores or sends nothing.
- **ESS log**: what you did in ESS (never passwords, keys, file contents or command output), encrypted on this PC.

## Claude Code (optional)

Off by default. ESS runs your locally installed Claude Code to answer questions; text is masked for passwords, private key bodies and API-key-like strings before it is sent. Only a fixed read-only command set may run automatically (and only on servers where you enabled it); everything else needs your approval each time.

## Organizations (Org-Admin and Org-Member products)

- The admin PC holds the **SSH CA**. Servers are registered as organization servers (their `sshd` is configured to trust the CA through the safe procedure), and members get per-server access, optionally time-limited.
- A grant creates a passwordless dedicated account on the server that only that member's **short-lived SSH certificate** can enter; revoking cuts live sessions.
- Members use the separate **Org-Member** app: sign in to the admin PC (password, optional authenticator code, a **mandatory allowed IP/CIDR per member**), then connect to allowed servers. The certificate key exists only in memory; nothing secret is written to disk.
- Extras: server lock, emergency key, certificate validity (1–24 h), auto-lock policy, issue log, backup, and **member terminal recording** (per policy: on / required; stored encrypted on the admin PC with size and retention limits; each recording notes the member PC's address, the serial of the certificate that opened it, and when it ended; the viewer filters by member / server / period, searches the text of all recordings, and exports a recording as plain text only after an "unencrypted file" warning; the administrator's own actions on recordings — viewing, searching, exporting, deleting, automatic expiry, changing the recording rules — go into a hash-chained audit log whose end is also kept in the encrypted organization file, so edits or a cut-off end are shown; someone who knows the organization password can still rewrite both; every entry can also be forwarded to a syslog collector over UDP or TCP, RFC 5424, optional).
- Limits worth knowing: "recording required" applies to ESS's terminal only (use server-side auditing such as auditd for hard enforcement); members are signed out when the admin app restarts; the admin PC must be running for members to connect. Design notes: [ORG_DESIGN.md](ORG_DESIGN.md), [ORG_LOGIN_DESIGN.md](ORG_LOGIN_DESIGN.md) (Korean).

## Troubleshooting: vi shows `A B C D` for arrow keys

Debian/Ubuntu's default `vi` (vim-tiny) starts in Vi-compatible mode when `~/.vimrc` is missing. ESS detects this on connect and creates `~/.vimrc` before the shell starts (never touching an existing file); it can be turned off in settings. To do it yourself:

```bash
[ -e ~/.vimrc ] || printf 'set nocompatible\nset showmode\n' > ~/.vimrc
```
