//! EasySecureSSH SSH layer: host key pinning, remote execution for key rotation,
//! and interactive terminal sessions. Private keys never leave this process:
//! authentication is done in memory, so no ssh-agent or temp key files are needed.

mod account;
mod groups;
mod acctkey;
mod aiexec;
mod audit;
mod batch;
mod browse;
mod conn;
mod cwd;
mod executor;
mod hostkey;
mod firewall;
mod iptwalk;
mod oldsh;
mod forward;
mod hashsum;
mod install;
mod logs;
mod certs;
mod ops;
mod pwchange;
mod pwtest;
mod remedy;
mod risky;
mod orgsessions;
mod orgsrv;
mod resume;
pub mod sandbox;
pub mod wslsetup;
mod search;
#[cfg(all(test, unix))]
mod testsh;

/// Is `script` valid for `sh`? It is fed on stdin: the dash of older distributions ignores `-n` next to `-c`
/// and runs the script instead of reading it.
#[cfg(test)]
fn sh_syntax_ok(script: &str) -> std::io::Result<bool> {
    use std::io::Write;
    let mut c = std::process::Command::new("sh").arg("-n").stdin(std::process::Stdio::piped()).spawn()?;
    // a shell that stops at the first mistake closes its end early
    let _ = c.stdin.take().expect("piped").write_all(script.as_bytes());
    Ok(c.wait()?.success())
}
mod sshd;
mod sudo;
pub use sudo::{forget_root_passwords, forget_sudo, set_root_password, sudo_asks_root};
mod sudoers;
mod detail;
mod disk;
mod stats;
mod lab;
mod rec;
mod rechist;
mod sftp;
mod textfile;
mod tools;
mod serial;
mod terminal;
mod vi;
mod winaudit;
mod windisk;
mod winfix;
mod winfw;
mod kisa;
mod merge;

pub use groups::{dir_sizes, fs_usage, group_act, groups_list, DirSize, DirSizes, FsMount, GroupAction, GroupInfo, GroupsReport, UserBrief};
pub use account::{account_act, account_history, account_info, name_ok as account_name_ok, AccountAction, AccountInfo, AccountReport, HomeAction, InfoSection, Verdict};
pub use aiexec::{run_command, ExecResult, RunRequest};
pub use winaudit::{judge as judge_windows, windows_security_report};
pub use windisk::{windows_folder, windows_volumes};
pub use winfix::windows_fix;
pub use winfw::{windows_firewall, windows_firewall_change, WinFwAction};
pub use audit::{account_list, facts_script, leave_out_internet_items, security_report, AccountList, Check, Grade, SecurityReport, Section};
pub use kisa::KISA_SCRIPT;
pub use firewall::firewall_script_by_hand;
pub use merge::LINUX_STANDARD;
pub use batch::{batch_run, local_rel, BatchOutcome, BatchSpec, Fetched, IfExists, Put, Send as BatchSend, Skipped, Source};
pub use browse::{download, Access, safe_local_component, Browser, DownloadReport, DownloadRequest, Entry, Listing};
pub use cwd::{cwd_tracking_installed, install_cwd_tracking, remove_cwd_tracking, snippet as cwd_tracking_snippet, Tracking};
pub use executor::SshExecutor;
pub use forward::{start_forward, ForwardHandle, ForwardInfo, ForwardPhase, MAX_CONNECTIONS as FORWARD_MAX_CONNECTIONS};
pub use hostkey::{scan_host_key, HostKeyInfo};
pub use search::{Hit, SearchKind, SearchResult, MAX_HITS};
pub use firewall::{firewall_change, firewall_change_with, firewall_status, firewall_status_with, FirewallStatus, FwAction, FwBackend, FwDeleteItem, FwPaths, FwRule};
pub use logs::{custom_log_files, fetch_logs, log_sources, CustomLogFile, CustomLogFiles, LogQuery, LogReport, LogSince, LogSource, LogSources};
pub use orgsessions::{org_sessions, OrgSession};
pub use orgsrv::{clean_org_label, org_access, org_check_login, org_emergency_install, org_enroll, org_leftovers, org_lock, org_purge, org_scan, org_unenroll, org_unlock, AccessOp, AccessResult, OrgPaths, OrgRole, OrgScan, ADMIN_GROUP, CA_FILE_MARK, ORG_LABEL_FILE, ROOT_GROUP, EMERGENCY_FILE_MARK};
pub use acctkey::{account_create, account_key_set, account_login_rules, verify_account_passwords, LoginRules, PasswordCheck};
pub use pwchange::{change_account_password, change_login_password, check_account_login, check_login, login_failure_reason};
pub use pwtest::{check_new_passwords, PasswordTest};
pub use sshd::valid_login_name;
pub use kisa::fix::OFFLINE_ARG as FIX_OFFLINE_ARG;
pub use remedy::{fix_apply, Remedy};
pub use certs::{certs_list, CertInfo, CertsOutcome, CertsReport};
pub use risky::{risky_off, risky_remove, risky_services, RiskyReport, RiskyService, RiskyUnit};
pub use ops::{parse_vuln_inventory, vuln_inventory, VulnInventory, container_action, container_logs, containers_list, schedules_list, service_action, service_status, services_list, updates_apply, updates_changelog, updates_list, ChangelogReport, Container, ContainersReport, OpResult, PkgUpdate, ServiceUnit, ServicesReport, UpdatesReport};
pub use install::{install_packages, InstallReport};
pub use tools::{account_names, command_help, probe_tools, AccountName, CommandHelp, ToolsReport};
pub use detail::{process_detail, server_detail, DetailReport, DetailSection};
pub use disk::{server_disks, BlockDev, DiskFinding, DiskReport, FsUse, SmartDisk};
pub use lab::{lab_apply, lab_check, lab_destroy, lab_exec, lab_install_docker, lab_solve, lab_status, LabChange, LabCheckResult, LabExec, LabNodeState, LabStatus};
pub use rec::{rec_history, rec_install, rec_remove, rec_status, RecChange, RecStatus, KEEP_DAYS as REC_KEEP_DAYS};
pub use rechist::{RecFinding, RecHistory, RecPoint};
pub use stats::{server_stats, CpuStats, Disk, Iface, MemStats, NetStats, Proc, Stats, Temp};
pub use sshd::{sshd_apply_unconfirmed, sshd_change, sshd_change_with, sshd_login_method, sshd_set, LoginMethod, sshd_status, admin_probe, Admin, ChangeOutcome, ChangeReport, ConfigLine, Finding, Level, Paths as SshdPaths, OptionKind, Plan as SshdPlan, SshdChange, SshdStatus, ADVANCED_KEY as SSHD_ADVANCED_KEY, SSHD_OPTIONS};
pub use sudoers::{sudo_rule_delete, sudo_rule_preview, sudo_rule_save, sudo_status, FileKind as SudoFileKind, SudoEntry, SudoFile, SudoPreview, SudoReport, SudoRule, SudoStatus};
pub use sftp::{plan_local, upload, Failure, LocalEntry, Overwrite, Plan, Progress, UploadReport, UploadRequest};
pub use serial::{list_serial_ports, open_serial, SerialPortEntry};
pub use terminal::{open_terminal, open_terminal_with, OpenOptions, OpenedTerminal, TerminalEvent, TerminalHandle};
pub use textfile::{SaveOutcome, SaveRequest, Seen, TextFile, MAX_EDIT_BYTES};
pub use vi::{create_vimrc, remove_vimrc, vi_state, vimrc_text, ViState, VimrcOutcome};

use std::time::Duration;

/// Network timeouts used for every connection.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub command: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { connect: Duration::from_secs(10), command: Duration::from_secs(30) }
    }
}

#[cfg(test)]
mod wincut_tests;
