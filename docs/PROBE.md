# ess-probe: run ESS's read-only features against real servers

`ess-probe` runs what the app's pages do when they *look* at a server (status, services, containers, updates and the
"변경 내용" button, scheduled jobs, accounts, logs, firewall, SSH settings, security report) against any number of real
servers at once and prints what each one answered, with `PROBLEM:` lines where something looks wrong (an error, an
empty list that should not be empty, an unknown package manager, ...). It is for checking how the app behaves on each
Linux distribution.

**It changes nothing on the servers.** No package is installed, no service touched, no setting written. The only
option that asks the server to do something is `--refresh`, which refreshes the package lists (what the app's
"새 업데이트 확인" button does).

It logs in with a plain OpenSSH private key *file*, not with the keys in your ESS vault (ESS never writes private
keys to disk). Make a throw-away key for the test and delete it afterwards. Nothing secret is printed.

## Get it

GitHub → Actions → **Probe build** → Run workflow; then download `ess-probe-windows-latest` from the run's
Artifacts. (Or, with Rust installed: `cargo build --release -p ess-probe`.)

## Use

```powershell
ssh-keygen -t ed25519 -N '""' -f probe_key        # a throw-away test key; put probe_key.pub on the servers
.\ess-probe.exe --key probe_key --out report.md `
  ubuntu=ubuntu@1.2.3.4 debian=admin@1.2.3.5 al2023=ec2-user@1.2.3.6 rocky=rocky@1.2.3.7 `
  suse=ec2-user@1.2.3.8 alpine=alpine@1.2.3.9
```

* `name=user@host[:port]` for each server. They run in parallel; a server takes about 20-60 seconds.
* `--sudo PASSWORD` (default is a dummy value): handed to the features that can use administrator rights the way a
  kept sudo password is in the app. Accounts with passwordless sudo (EC2's default) ignore it.
  `--no-sudo` shows what a login *without* any sudo password gets.
* `--refresh`: also refresh the servers' package lists first.
* `--changelogs N`: how many pending updates to fetch the change history of (default 1; needs the server to reach the
  internet).
* `--out report.md`: also write the report to a file. The exit code is 1 when any problem was found.

Paste `report.md` (or the console output) back to get anything marked `PROBLEM` or `unknown` looked at.
