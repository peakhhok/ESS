//! The optional recorder on a server ("기록 켜기" in 서버 상태): a small script (`rec.sh`) that a timer runs every
//! minute as its own account, which appends one line of numbers to a file. ESS reads those files over SSH when
//! the history is opened; nothing listens, nothing is sent anywhere.
//!
//! Installing and removing need administrator rights (it creates the account and the timer); reading does not.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::rechist::{build, RecHistory};
use crate::sshd::{admin_text, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::time::Duration;

const REC_SH: &str = include_str!("rec.sh");
pub(crate) const BIN: &str = "/usr/local/bin/ess-rec";
pub(crate) const DATA: &str = "/var/lib/ess-rec";
/// How long the recorder keeps its files.
pub const KEEP_DAYS: u64 = 14;

/// What a server can do and what is already there (read as the login user).
const STATUS: &str = r#"export LC_ALL=C LANGUAGE=C
echo "ESS_NOW=$(date +%s 2>/dev/null)"
[ -x /usr/local/bin/ess-rec ] && echo ESS_REC_INSTALLED=1
id ess-rec >/dev/null 2>&1 && echo ESS_REC_USER=1
RUN=$( { ps -eo comm= 2>/dev/null || ps -o comm= 2>/dev/null; } | grep -cE '^(cron|crond|fcron|dcron)$')
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then echo ESS_REC_CAN=systemd
elif [ -d /etc/cron.d ] && [ "$RUN" -gt 0 ]; then echo ESS_REC_CAN=cron
elif [ -d /etc/crontabs ] && [ "$RUN" -gt 0 ]; then echo ESS_REC_CAN=crontabs
else echo ESS_REC_CAN=none; fi
if [ -f /etc/systemd/system/ess-rec.timer ]; then echo ESS_REC_SCHED=systemd
elif [ -f /etc/cron.d/ess-rec ]; then echo ESS_REC_SCHED=cron
elif [ -f /etc/crontabs/ess-rec ]; then echo ESS_REC_SCHED=crontabs; fi
echo "ESS_REC_BYTES=$(cat /var/lib/ess-rec/2*.tsv 2>/dev/null | wc -c)"
echo "ESS_REC_FILES=$(ls -1 /var/lib/ess-rec 2>/dev/null | grep -c '^2.*\.tsv$')"
"#;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct RecStatus {
    pub installed: bool,
    /// What is running it: `systemd`, `cron`, `crontabs` or empty.
    pub sched: String,
    /// What this server could run it with: `systemd`, `cron`, `crontabs` or `none`.
    pub can: String,
    pub user: bool,
    /// The server's clock now, seconds.
    pub now: Option<u64>,
    pub files: u32,
    pub bytes: u64,
    /// The newest line is not older than this many seconds (a recorder that does run is at most a couple of minutes behind).
    pub last_age: Option<u64>,
}

pub(crate) fn parse_status(out: &str) -> RecStatus {
    let mut s = RecStatus::default();
    for l in out.lines() {
        let Some((k, v)) = l.trim().split_once('=') else { continue };
        match k {
            "ESS_NOW" => s.now = v.parse().ok(),
            "ESS_REC_INSTALLED" => s.installed = true,
            "ESS_REC_USER" => s.user = true,
            "ESS_REC_CAN" => s.can = v.to_string(),
            "ESS_REC_SCHED" => s.sched = v.to_string(),
            "ESS_REC_BYTES" => s.bytes = v.trim().parse().unwrap_or(0),
            "ESS_REC_FILES" => s.files = v.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    s
}

/// The files of the last `days` days, newest data last.
fn read_script(days: u32) -> String {
    format!(
        "{STATUS}\nfor f in $(ls -1 {DATA} 2>/dev/null | grep '^2.*\\.tsv$' | tail -n {n}); do cat {DATA}/$f 2>/dev/null; done\n",
        n = days.clamp(1, KEEP_DAYS as u32 + 1)
    )
}

/// What the recorder is doing on the server (read-only, as the login user).
pub async fn rec_status(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<RecStatus> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let result = run(&h, "sh -s", lf(&format!("{STATUS}tail -n 1 {DATA}/$(ls -1 {DATA} 2>/dev/null | grep '^2.*\\.tsv$' | tail -n 1) 2>/dev/null | sed 's/^/ESS_REC_LAST=/'\n")).as_bytes(), Duration::from_secs(20).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = result?.stdout;
    let mut s = parse_status(&out);
    let last = out.lines().find_map(|l| l.strip_prefix("ESS_REC_LAST=")).and_then(crate::rechist::parse_line);
    s.last_age = match (s.now, last) {
        (Some(n), Some(l)) => Some(n.saturating_sub(l.t)),
        _ => None,
    };
    Ok(s)
}

/// The history of the last `hours` hours (and the status that goes with it).
pub async fn rec_history(server: &Server, key: &KeyEntry, via: &[Hop], hours: u64, timeouts: Timeouts) -> Result<(RecStatus, RecHistory)> {
    let hours = hours.clamp(1, KEEP_DAYS * 24);
    let days = (hours / 24 + 2) as u32;
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let result = run(&h, "sh -s", lf(&read_script(days)).as_bytes(), Duration::from_secs(60).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = result?.stdout;
    let mut st = parse_status(&out);
    let now = st.now.unwrap_or(0);
    let hist = build(&out, now, hours);
    st.last_age = hist.points.last().map(|p| now.saturating_sub(p.t));
    Ok((st, hist))
}

#[derive(Debug, Clone, Serialize)]
pub struct RecChange {
    pub ok: bool,
    pub admin: Admin,
    /// What is running it now (install) — `systemd`, `cron`, `crontabs`.
    pub sched: String,
    /// The first line was written (the recorder really runs).
    pub first: bool,
    pub detail: String,
}

/// The shell that installs the recorder. Runs as root. Every name in it is fixed; nothing from the caller is in it.
pub(crate) fn install_payload() -> String {
    assert!(!REC_SH.contains("ESS_REC_SH_EOF"));
    format!(
        r##"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
echo ESS_BEGIN
RUN=$( {{ ps -eo comm= 2>/dev/null || ps -o comm= 2>/dev/null; }} | grep -cE '^(cron|crond|fcron|dcron)$')
SCHED=
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then SCHED=systemd
elif [ -d /etc/cron.d ] && [ "$RUN" -gt 0 ]; then SCHED=cron
elif [ -d /etc/crontabs ] && [ "$RUN" -gt 0 ]; then SCHED=crontabs; fi
if [ -z "$SCHED" ]; then echo ESS_REC_FAIL=nosched; exit 0; fi
NL=/bin/false
for n in /usr/sbin/nologin /sbin/nologin; do [ -x "$n" ] && NL=$n && break; done
if ! id ess-rec >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then useradd --system --no-create-home --shell "$NL" ess-rec >/dev/null 2>&1
  elif command -v adduser >/dev/null 2>&1; then adduser -S -D -H -s "$NL" ess-rec >/dev/null 2>&1; fi
fi
if ! id ess-rec >/dev/null 2>&1; then echo ESS_REC_FAIL=user; exit 0; fi
mkdir -p {DATA} || {{ echo ESS_REC_FAIL=dir; exit 0; }}
chown ess-rec {DATA} 2>/dev/null; chmod 755 {DATA}
cat > {BIN}.new <<'ESS_REC_SH_EOF'
{REC_SH}ESS_REC_SH_EOF
chown root:root {BIN}.new 2>/dev/null; chmod 755 {BIN}.new && mv -f {BIN}.new {BIN} || {{ echo ESS_REC_FAIL=script; exit 0; }}
command -v restorecon >/dev/null 2>&1 && restorecon -R {BIN} {DATA} >/dev/null 2>&1
if [ "$SCHED" = systemd ]; then
  cat > /etc/systemd/system/ess-rec.service <<'ESS_REC_UNIT_EOF'
[Unit]
Description=ESS recorder (one line of server numbers per minute)

[Service]
Type=oneshot
User=ess-rec
ExecStart={BIN}
Nice=19
IOSchedulingClass=idle
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths={DATA}
ESS_REC_UNIT_EOF
  cat > /etc/systemd/system/ess-rec.timer <<'ESS_REC_UNIT_EOF'
[Unit]
Description=ESS recorder, every minute

[Timer]
OnCalendar=*-*-* *:*:00
AccuracySec=1s
Persistent=false

[Install]
WantedBy=timers.target
ESS_REC_UNIT_EOF
  systemctl daemon-reload && systemctl enable --now ess-rec.timer >/dev/null 2>&1 || {{ echo ESS_REC_FAIL=timer; exit 0; }}
elif [ "$SCHED" = cron ]; then
  printf '# ESS recorder (removed by 기록 끄기 in ESS)\n* * * * * ess-rec {BIN} >/dev/null 2>&1\n' > /etc/cron.d/ess-rec; chmod 644 /etc/cron.d/ess-rec
else
  # busybox crond only reads files that belong to root; the file name says whose job it is
  printf '* * * * * {BIN}\n' > /etc/crontabs/ess-rec; chmod 600 /etc/crontabs/ess-rec
fi
# the first line right now, as the recorder's own account, so that "it works" is not just hoped for
if command -v runuser >/dev/null 2>&1; then runuser -u ess-rec -- {BIN} >/dev/null 2>&1 || {{ sh {BIN}; chown -R ess-rec {DATA}; }} >/dev/null 2>&1
else su -s /bin/sh -c {BIN} ess-rec >/dev/null 2>&1 || {{ sh {BIN}; chown -R ess-rec {DATA}; }} >/dev/null 2>&1; fi
if ls {DATA}/2*.tsv >/dev/null 2>&1 && [ -s "$(ls -1 {DATA}/2*.tsv | tail -n 1)" ]; then echo ESS_REC_FIRST=1; fi
echo "ESS_REC_DONE=$SCHED"
"##
    )
}

/// The shell that removes the recorder (and its data unless `keep_data`). Safe to run twice.
pub(crate) fn remove_payload(keep_data: bool) -> String {
    format!(
        r##"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
echo ESS_BEGIN
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now ess-rec.timer >/dev/null 2>&1
  systemctl stop ess-rec.service >/dev/null 2>&1
fi
rm -f /etc/systemd/system/ess-rec.timer /etc/systemd/system/ess-rec.service /etc/cron.d/ess-rec /etc/crontabs/ess-rec
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1
rm -f {BIN} {BIN}.new
{data}
echo ESS_REC_REMOVED=1
"##,
        data = if keep_data {
            "echo ESS_REC_KEPT=1".to_string()
        } else {
            // `userdel` refuses while anything still runs as that account (the last sample, or the user manager systemd keeps for a
            // few seconds after a `su`): end those, and try again for a little while before giving up
            format!(
                "rm -rf {DATA}\nif id ess-rec >/dev/null 2>&1; then\n  \
                 command -v loginctl >/dev/null 2>&1 && loginctl terminate-user ess-rec >/dev/null 2>&1\n  \
                 command -v pkill >/dev/null 2>&1 && pkill -KILL -u ess-rec >/dev/null 2>&1\n  \
                 n=0; while id ess-rec >/dev/null 2>&1 && [ \"$n\" -lt 15 ]; do\n    \
                 userdel ess-rec >/dev/null 2>&1 || deluser ess-rec >/dev/null 2>&1\n    \
                 id ess-rec >/dev/null 2>&1 || break\n    \
                 n=$((n+1)); sleep 1; command -v pkill >/dev/null 2>&1 && pkill -KILL -u ess-rec >/dev/null 2>&1\n  \
                 done\nfi"
            )
        }
    )
}

async fn as_admin(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, payload: &str, timeouts: Timeouts) -> Result<RootRun> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let run = run_root(&h, payload, sudo_password, Duration::from_secs(90)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    run
}

fn fail_text(code: &str) -> &'static str {
    match code {
        "nosched" => "이 서버에는 1분마다 일을 돌려 줄 곳(systemd 또는 실행 중인 cron)이 없어 기록을 켤 수 없습니다.",
        "user" => "기록 전용 계정(ess-rec)을 만들지 못했습니다.",
        "dir" => "기록 폴더(/var/lib/ess-rec)를 만들지 못했습니다.",
        "script" => "기록 스크립트를 놓지 못했습니다.",
        "timer" => "타이머를 켜지 못했습니다 (systemctl 오류).",
        _ => "기록을 켜지 못했습니다.",
    }
}

/// Install the recorder.
pub async fn rec_install(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<RecChange> {
    match as_admin(server, key, via, sudo_password, &install_payload(), timeouts).await? {
        RootRun::NoAdmin(a) => Ok(RecChange { ok: false, admin: a.clone(), sched: String::new(), first: false, detail: admin_text(&a) }),
        RootRun::Output(out) => Ok(parse_install(&out)),
    }
}

pub(crate) fn parse_install(out: &str) -> RecChange {
    let get = |k: &str| out.lines().find_map(|l| l.trim().strip_prefix(k)).map(str::to_string);
    if let Some(code) = get("ESS_REC_FAIL=") {
        return RecChange { ok: false, admin: Admin::Sudo, sched: String::new(), first: false, detail: fail_text(&code).into() };
    }
    let sched = get("ESS_REC_DONE=").unwrap_or_default();
    let first = get("ESS_REC_FIRST=").is_some();
    if sched.is_empty() {
        return RecChange { ok: false, admin: Admin::Sudo, sched, first, detail: "서버의 응답을 끝까지 읽지 못했습니다. 상태를 다시 확인해 보세요.".into() };
    }
    let how = match sched.as_str() {
        "systemd" => "systemd 타이머",
        _ => "cron",
    };
    let detail = if first { format!("기록을 켰습니다 ({how}, 1분마다). 첫 기록이 방금 만들어졌습니다.") } else { format!("기록을 켰지만 첫 기록을 확인하지 못했습니다 ({how}). 1~2분 뒤 다시 확인해 보세요.") };
    RecChange { ok: true, admin: Admin::Sudo, sched, first, detail }
}

/// Remove the recorder (and what it recorded unless `keep_data`).
pub async fn rec_remove(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, keep_data: bool, timeouts: Timeouts) -> Result<RecChange> {
    match as_admin(server, key, via, sudo_password, &remove_payload(keep_data), timeouts).await? {
        RootRun::NoAdmin(a) => Ok(RecChange { ok: false, admin: a.clone(), sched: String::new(), first: false, detail: admin_text(&a) }),
        RootRun::Output(out) => {
            let ok = out.lines().any(|l| l.trim() == "ESS_REC_REMOVED=1");
            let detail = if !ok { "서버의 응답을 끝까지 읽지 못했습니다. 상태를 다시 확인해 보세요.".to_string() } else if keep_data { "기록을 껐습니다. 기록된 데이터는 남겨 두었습니다.".to_string() } else { "기록을 끄고 기록 파일과 전용 계정을 지웠습니다.".to_string() };
            Ok(RecChange { ok, admin: Admin::Sudo, sched: String::new(), first: false, detail })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_is_read_back() {
        let s = parse_status("ESS_NOW=2000\nESS_REC_INSTALLED=1\nESS_REC_USER=1\nESS_REC_CAN=cron\nESS_REC_SCHED=cron\nESS_REC_BYTES=4096\nESS_REC_FILES=3\nR1\tignored\n");
        assert_eq!((s.installed, s.user, s.can.as_str(), s.sched.as_str(), s.bytes, s.files, s.now), (true, true, "cron", "cron", 4096, 3, Some(2000)));
        let n = parse_status("ESS_NOW=5\nESS_REC_CAN=none\nESS_REC_BYTES=0\nESS_REC_FILES=0\n");
        assert!(!n.installed && n.sched.is_empty() && n.can == "none");
    }

    #[test]
    fn install_results_are_told_in_plain_words() {
        let ok = parse_install("ESS_BEGIN\nESS_REC_FIRST=1\nESS_REC_DONE=systemd\n");
        assert!(ok.ok && ok.first && ok.sched == "systemd" && ok.detail.contains("systemd 타이머"));
        let slow = parse_install("ESS_BEGIN\nESS_REC_DONE=cron\n");
        assert!(slow.ok && !slow.first && slow.detail.contains("첫 기록을 확인하지 못했습니다"));
        let no = parse_install("ESS_BEGIN\nESS_REC_FAIL=nosched\n");
        assert!(!no.ok && no.detail.contains("cron"));
        assert!(!parse_install("ESS_BEGIN\n").ok, "an answer that stops half-way is not a success");
    }

    #[test]
    fn the_payloads_are_plain_shell_without_anything_from_outside() {
        let i = install_payload();
        assert!(i.contains("ESS_REC_SH_EOF") && i.contains("ExecStart=/usr/local/bin/ess-rec") && i.contains("ReadWritePaths=/var/lib/ess-rec"));
        assert!(!i.contains("ESS_PAYLOAD\n"), "would end the wrapper's heredoc early");
        // the recorder file inside is exactly rec.sh
        assert!(i.contains(REC_SH));
        let r = remove_payload(false);
        assert!(r.contains("rm -rf /var/lib/ess-rec") && r.contains("userdel ess-rec"));
        let k = remove_payload(true);
        assert!(!k.contains("rm -rf /var/lib/ess-rec") && !k.contains("userdel") && k.contains("ESS_REC_KEPT=1"));
        // the user's own login shell never runs them: they go through `sh -s`/root runner, so they must at least parse
        #[cfg(unix)]
        for (name, p) in [("install", i), ("remove", r), ("keep", k)] {
            let mut c = std::process::Command::new("sh").arg("-n").stdin(std::process::Stdio::piped()).spawn().unwrap();
            std::io::Write::write_all(&mut c.stdin.take().unwrap(), p.as_bytes()).unwrap();
            assert!(c.wait().unwrap().success(), "{name} does not parse");
        }
    }

    #[test]
    fn what_is_read_back_is_what_the_screen_needs() {
        // status first, then the lines of every file
        let text = format!("ESS_NOW=100060\nESS_REC_INSTALLED=1\n{}", "R1\t100000\t50\t0.10\t1000\t100\t1000\t500\t0\t0\t10\t20\t-\t/:1:2\t-\t-\nR1\t100060\t110\t0.10\t2000\t600\t1000\t500\t0\t0\t70\t80\t-\t/:1:2\t-\t-\n");
        let st = parse_status(&text);
        let h = build(&text, st.now.unwrap(), 1);
        assert!(h.has_data && h.samples == 2);
        assert!((h.points[1].cpu.unwrap() - 50.0).abs() < 0.01, "(600-100)/(2000-1000)");
    }

    /// The recorder script itself, against a made-up /proc.
    #[cfg(unix)]
    mod script {
        use std::path::{Path, PathBuf};

        fn put(root: &Path, rel: &str, text: &str) {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }

        /// A tiny /proc: 2 cores, one program called `my (app)` (a name with a space and brackets), one idle one.
        fn proc_at(root: &Path, total: [u64; 2], busy_ticks: u64, rx: u64) {
            let (t, b) = (total[0], total[1]);
            // t = all jiffies so far, b = the busy ones (user), the rest is idle
            put(root, "proc/stat", &format!("cpu  {b} 0 0 {} 0 0 0 0 0 0\ncpu0 {} 0 0 {} 0 0 0 0 0 0\ncpu1 {} 0 0 {} 0 0 0 0 0 0\n", t - b, b / 2, (t - b) / 2, b / 2, (t - b) / 2));
            put(root, "proc/meminfo", "MemTotal:       2000000 kB\nMemFree:         100000 kB\nMemAvailable:   1500000 kB\nBuffers: 1 kB\nCached: 2 kB\nSwapTotal:       400000 kB\nSwapFree:        300000 kB\n");
            put(root, "proc/uptime", "5000.25 9000.00\n");
            put(root, "proc/loadavg", "1.25 0.50 0.25 1/100 999\n");
            put(root, "proc/net/dev", &format!("Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: {rx} 10 0 0 0 0 0 0 {} 20 0 0 0 0 0 0\nveth1: 77777 1 0 0 0 0 0 0 77777 1 0 0 0 0 0 0\n", rx / 2));
            put(root, "proc/101/stat", &format!("101 (my (app)) S 1 101 101 0 -1 4194560 100 0 0 0 {} {} 0 0 20 0 3 0 777 1000 25600 18446744073709551615\n", busy_ticks / 2, busy_ticks - busy_ticks / 2));
            put(root, "proc/102/stat", "102 (idle) S 1 102 102 0 -1 4194560 100 0 0 0 5 5 0 0 20 0 1 0 888 1000 10 18446744073709551615\n");
            put(root, "sys/class/thermal/thermal_zone0/temp", "47500\n");
            put(root, "sys/class/hwmon/hwmon1/temp1_input", "61000\n");
        }

        fn run(tools: Option<&Path>, root: &Path, dir: &Path, now: u64) -> String {
            use std::io::Write;
            let script = format!(
                "ESS_REC_PROC={r}/proc\nESS_REC_SYS={r}/sys\nESS_REC_DIR={d}\nESS_REC_NOW={now}\nESS_REC_DAY=20261220\nexport ESS_REC_PROC ESS_REC_SYS ESS_REC_DIR ESS_REC_NOW ESS_REC_DAY\n{}",
                include_str!("rec.sh"),
                r = root.display(),
                d = dir.display()
            );
            match tools {
                // (awk stubbed out: a minimal image may not have it, and busybox's shell would otherwise use its own)
                Some(t) => crate::testsh::run_script(t, &format!("awk() {{ return 127; }}\n{script}")),
                None => {
                    let mut c = std::process::Command::new("sh").arg("-s").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().unwrap();
                    c.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
                    String::from_utf8_lossy(&c.wait_with_output().unwrap().stdout).into_owned()
                }
            }
        }

        fn tmp(tag: &str) -> PathBuf {
            let d = std::env::temp_dir().join(format!("ess-rec-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        fn two_runs(tools: Option<&Path>, tag: &str) {
            let (root, dir) = (tmp(&format!("{tag}-root")), tmp(&format!("{tag}-data")));
            proc_at(&root, [10_000, 2_000], 100, 1_000_000);
            run(tools, &root, &dir, 1_000);
            // a minute later: 2 cores = 12 000 more jiffies of which "my (app)" took 6 000 (= one whole core... of the 6 000 a core has)
            proc_at(&root, [22_000, 8_000], 6_100, 1_600_000);
            run(tools, &root, &dir, 1_060);
            let text = std::fs::read_to_string(dir.join("20261220.tsv")).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2, "{text}");
            let a = crate::rechist::parse_line(lines[0]).unwrap_or_else(|| panic!("{}", lines[0]));
            let b = crate::rechist::parse_line(lines[1]).unwrap_or_else(|| panic!("{}", lines[1]));
            assert_eq!((a.t, b.t, a.up, a.mem_t, a.mem_a, a.sw_t, a.sw_u), (1_000, 1_060, 5000, 2_000_000, 1_500_000, 400_000, 100_000), "{text}");
            assert_eq!((a.cpu_t, a.cpu_b), (10_000, 2_000));
            assert_eq!((a.rx, a.tx), (1_000_000, 500_000), "lo and veth are left out: {text}");
            assert_eq!(a.temp, Some(61.0), "the hottest sensor");
            assert!((a.load - 1.25).abs() < 1e-9);
            assert!(a.top_cpu.is_empty(), "the first run has nothing to compare with");
            // second run: my (app) used 6 000 ticks while the 2 cores had 12 000 in total = 6 000 per core = one core
            assert_eq!(b.top_cpu.len(), 1, "{text}");
            assert_eq!(b.top_cpu[0].0, "my_(app)");
            assert!((b.top_cpu[0].1 - 100.0).abs() < 1.0, "{:?}", b.top_cpu);
            // memory: 25 600 pages of 4 KiB = 100 MB
            assert_eq!(b.top_mem[0].0, "my_(app)");
            assert!((b.top_mem[0].1 - 100.0).abs() < 1.0, "{:?}", b.top_mem);
            // and the screen's reader turns the two lines into a 50% busy CPU (6 000 of 12 000 jiffies)
            let h = crate::rechist::build(&text, 1_060, 1);
            assert!((h.points[1].cpu.unwrap() - 50.0).abs() < 0.5, "{:?}", h.points[1]);
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn the_recorder_writes_what_the_reader_expects_with_the_normal_tools() {
            two_runs(None, "gnu");
        }

        #[test]
        fn the_recorder_writes_the_same_with_busybox_tools() {
            let Some(tools) = crate::testsh::busybox_tools("rec") else { return };
            two_runs(Some(&tools), "bb");
        }

        #[test]
        fn old_files_go_and_a_missing_folder_or_clock_writes_nothing() {
            let (root, dir) = (tmp("gc-root"), tmp("gc-data"));
            proc_at(&root, [10_000, 2_000], 100, 1_000_000);
            // an hour boundary (3600 * n), so the clean-up runs; one file is 20 days old, one is today's
            std::fs::write(dir.join("20260101.tsv"), "R1\told\n").unwrap();
            // (set from Rust: busybox's touch has no relative dates)
            std::fs::File::options().write(true).open(dir.join("20260101.tsv")).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(20 * 86_400)).unwrap();
            run(None, &root, &dir, 3_600 * 1_000);
            assert!(!dir.join("20260101.tsv").exists(), "older than 14 days");
            assert!(dir.join("20261220.tsv").exists());
            // a folder that does not exist: nothing is created
            let missing = dir.join("nope");
            run(None, &root, &missing, 3_600 * 1_000 + 61);
            assert!(!missing.exists());
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod dump {
    /// Hand use only: writes the two payloads to $ESS_DUMP_DIR so they can be run on a throw-away machine.
    #[test]
    #[ignore]
    fn write_payloads() {
        let d = std::env::var("ESS_DUMP_DIR").unwrap();
        std::fs::write(format!("{d}/install.sh"), super::install_payload()).unwrap();
        std::fs::write(format!("{d}/remove.sh"), super::remove_payload(false)).unwrap();
        std::fs::write(format!("{d}/remove-keep.sh"), super::remove_payload(true)).unwrap();
    }
}
