//! Live server status (the 서버 상태 page, a small btop): CPU (total and per core), memory and swap,
//! temperatures, disks, network speed and the busiest processes.
//!
//! One read-only script runs as the login user (nothing needs root): it reads `/proc` and `/sys`
//! twice, one second apart, so the percentages and speeds are real rates over that second, and the
//! rest is read once. The numbers are worked out here, not on the server.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;

const SCRIPT: &str = r#"export LC_ALL=C LANGUAGE=C
sample() {
  echo "ESS_S$1"
  grep '^cpu' /proc/stat 2>/dev/null | sed 's/^/C /'
  tail -n +3 /proc/net/dev 2>/dev/null | sed 's/^ *//; s/:/ /; s/^/N /'
  for d in /proc/[0-9]*; do
    { read -r l < "$d/stat"; } 2>/dev/null && echo "P ${d#/proc/} $l"
  done
}
sample 1
sleep 1
sample 2
echo ESS_ONCE
echo "H $(uname -n 2>/dev/null)"
echo "K $(uname -r 2>/dev/null)"
echo "O $( (. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME") )"
echo "U $(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
echo "L $(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)"
echo "G $(getconf PAGESIZE 2>/dev/null)"
echo "M $(grep -m1 -E 'model name|Model|Hardware' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//')"
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SReclaimable|Shmem|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null | sed 's/^/I /'
for z in /sys/class/thermal/thermal_zone*; do
  [ -r "$z/temp" ] || continue
  printf 'T\t%s\t\t%s\n' "$(cat "$z/type" 2>/dev/null)" "$(cat "$z/temp" 2>/dev/null)"
done
for hw in /sys/class/hwmon/hwmon*; do
  n=$(cat "$hw/name" 2>/dev/null)
  for t in "$hw"/temp*_input; do
    [ -r "$t" ] || continue
    lab=""
    [ -r "${t%_input}_label" ] && lab=$(cat "${t%_input}_label" 2>/dev/null)
    printf 'T\t%s\t%s\t%s\n' "$n" "$lab" "$(cat "$t" 2>/dev/null)"
  done
done
df -PT -B1 2>/dev/null | tail -n +2 | sed 's/^/D /'
{ ps -e -o pid= -o user:24= -o args= 2>/dev/null || ps -o pid= -o user= -o args= 2>/dev/null; } | cut -c1-200 | sed 's/^ *//; s/^/A /'
echo ESS_END
"#;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct CpuStats {
    /// Busy share of all cores, 0..100.
    pub total: f64,
    pub user: f64,
    pub system: f64,
    pub iowait: f64,
    pub steal: f64,
    pub per_core: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct MemStats {
    pub total: u64,
    /// Used by programs (total − available), the figure `free` and btop call "used".
    pub used: u64,
    pub available: u64,
    /// Page cache and reclaimable memory (can be given back).
    pub cached: u64,
    pub buffers: u64,
    pub swap_total: u64,
    pub swap_used: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Temp {
    pub name: String,
    pub celsius: f64,
    /// Belongs to the processor (shown first).
    pub cpu: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Disk {
    pub mount: String,
    pub device: String,
    pub fstype: String,
    pub total: u64,
    pub used: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Iface {
    pub name: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct NetStats {
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub ifaces: Vec<Iface>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub user: String,
    /// The program name (`comm`).
    pub name: String,
    /// The whole command line (cut), when `ps` could tell.
    pub cmd: String,
    /// 100 = one full core.
    pub cpu: f64,
    /// Share of all memory, 0..100.
    pub mem: f64,
    pub rss: u64,
    pub threads: u32,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Stats {
    pub host: String,
    pub os: String,
    pub kernel: String,
    pub cpu_model: String,
    pub cores: usize,
    pub uptime_secs: u64,
    pub load: [f64; 3],
    pub cpu: CpuStats,
    pub mem: MemStats,
    pub temps: Vec<Temp>,
    pub disks: Vec<Disk>,
    pub net: NetStats,
    /// The busiest processes (by CPU, plus the biggest by memory).
    pub procs: Vec<Proc>,
    pub proc_total: usize,
}

#[derive(Default, Clone)]
struct CpuLine {
    total: u64,
    idle: u64,
    user: u64,
    system: u64,
    iowait: u64,
    steal: u64,
}

fn cpu_line(rest: &str) -> Option<(String, CpuLine)> {
    let mut it = rest.split_whitespace();
    let name = it.next()?.to_string();
    let v: Vec<u64> = it.filter_map(|x| x.parse().ok()).collect();
    if v.len() < 4 {
        return None;
    }
    let g = |i: usize| v.get(i).copied().unwrap_or(0);
    // user nice system idle iowait irq softirq steal (guest is already inside user)
    let total: u64 = (0..8).map(g).sum();
    Some((name, CpuLine { total, idle: g(3) + g(4), user: g(0) + g(1), system: g(2) + g(5) + g(6), iowait: g(4), steal: g(7) }))
}

struct RawProc {
    name: String,
    state: String,
    ticks: u64,
    threads: u32,
    rss_pages: u64,
}

fn proc_line(rest: &str) -> Option<(u32, RawProc)> {
    let (pid, tail) = rest.split_once(' ')?;
    let pid: u32 = pid.parse().ok()?;
    let open = tail.find('(')?;
    let close = tail.rfind(')')?;
    if close < open {
        return None;
    }
    let name = tail[open + 1..close].to_string();
    let f: Vec<&str> = tail[close + 1..].split_whitespace().collect();
    // f[0] = state (field 3); utime = field 14 -> f[11]; stime f[12]; num_threads = field 20 -> f[17]; rss = field 24 -> f[21]
    let n = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
    Some((pid, RawProc { name, state: f.first().copied().unwrap_or("?").to_string(), ticks: n(11) + n(12), threads: n(17) as u32, rss_pages: n(21) }))
}

#[derive(Default)]
struct Sample {
    cpu: Vec<(String, CpuLine)>,
    net: HashMap<String, (u64, u64)>,
    procs: HashMap<u32, RawProc>,
}

fn net_line(rest: &str) -> Option<(String, (u64, u64))> {
    let mut it = rest.split_whitespace();
    let name = it.next()?.to_string();
    let v: Vec<u64> = it.filter_map(|x| x.parse().ok()).collect();
    if v.len() < 9 {
        return None;
    }
    Some((name, (v[0], v[8])))
}

fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        ((part as f64 / whole as f64) * 1000.0).round() / 10.0
    }
}

const SKIP_FS: &[&str] = &["tmpfs", "devtmpfs", "squashfs", "overlay", "efivarfs", "ramfs", "proc", "sysfs", "cgroup", "cgroup2", "devpts", "fuse.lxcfs", "iso9660", "aufs"];

fn temp_is_cpu(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["x86_pkg_temp", "cpu", "coretemp", "k10temp", "tctl", "tdie", "package", "soc", "zenpower", "cpu_thermal"].iter().any(|k| n.contains(k))
}

/// Work out the figures from what the script printed. Returns `None` when it clearly did not run.
pub fn parse(out: &str) -> Option<Stats> {
    let mut samples = [Sample::default(), Sample::default()];
    let mut cur: Option<usize> = None;
    let mut once = false;
    let mut s = Stats::default();
    let mut page: u64 = 4096;
    let mut mem: HashMap<String, u64> = HashMap::new();
    let mut users: HashMap<u32, (String, String)> = HashMap::new();
    let mut seen_end = false;
    for line in out.lines() {
        match line {
            "ESS_S1" => {
                cur = Some(0);
                continue;
            }
            "ESS_S2" => {
                cur = Some(1);
                continue;
            }
            "ESS_ONCE" => {
                cur = None;
                once = true;
                continue;
            }
            "ESS_END" => {
                seen_end = true;
                continue;
            }
            _ => {}
        }
        if !once {
            let Some(i) = cur else { continue };
            let Some((tag, rest)) = line.split_once(' ') else { continue };
            match tag {
                "C" => samples[i].cpu.extend(cpu_line(rest)),
                "N" => {
                    if let Some((n, v)) = net_line(rest) {
                        samples[i].net.insert(n, v);
                    }
                }
                "P" => {
                    if let Some((pid, p)) = proc_line(rest) {
                        samples[i].procs.insert(pid, p);
                    }
                }
                _ => {}
            }
            continue;
        }
        if line.starts_with("T\t") {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() >= 4 {
                if let Ok(v) = f[3].trim().parse::<f64>() {
                    let c = if v.abs() > 200.0 { v / 1000.0 } else { v };
                    if (-40.0..=150.0).contains(&c) && c != 0.0 {
                        let (n, l) = (f[1].trim(), f[2].trim());
                        let name = match (n.is_empty(), l.is_empty()) {
                            (_, false) => format!("{n} {l}").trim().to_string(),
                            (false, true) => n.to_string(),
                            _ => "센서".to_string(),
                        };
                        s.temps.push(Temp { cpu: temp_is_cpu(&name), name, celsius: (c * 10.0).round() / 10.0 });
                    }
                }
            }
            continue;
        }
        let Some((tag, rest)) = line.split_once(' ') else { continue };
        match tag {
            "H" => s.host = rest.trim().to_string(),
            "K" => s.kernel = rest.trim().to_string(),
            "O" => s.os = rest.trim().to_string(),
            "M" => s.cpu_model = rest.trim().to_string(),
            "U" => s.uptime_secs = rest.trim().parse::<f64>().unwrap_or(0.0) as u64,
            "G" => page = rest.trim().parse().unwrap_or(4096),
            "L" => {
                let v: Vec<f64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                if v.len() == 3 {
                    s.load = [v[0], v[1], v[2]];
                }
            }
            "I" => {
                if let Some((k, v)) = rest.split_once(':') {
                    let kb: u64 = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
                    mem.insert(k.to_string(), kb * 1024);
                }
            }
            "D" => {
                let f: Vec<&str> = rest.split_whitespace().collect();
                if f.len() >= 7 {
                    let (dev, fs) = (f[0], f[1]);
                    let (total, used): (u64, u64) = (f[2].parse().unwrap_or(0), f[3].parse().unwrap_or(0));
                    if total > 0 && !SKIP_FS.contains(&fs) && !s.disks.iter().any(|d| d.device == dev) {
                        s.disks.push(Disk { mount: f[6..].join(" "), device: dev.to_string(), fstype: fs.to_string(), total, used });
                    }
                }
            }
            "A" => {
                let mut it = rest.split_whitespace();
                if let (Some(pid), Some(user)) = (it.next().and_then(|x| x.parse::<u32>().ok()), it.next()) {
                    users.insert(pid, (user.to_string(), it.collect::<Vec<_>>().join(" ")));
                }
            }
            _ => {}
        }
    }
    if !seen_end || samples[0].cpu.is_empty() || samples[1].cpu.is_empty() {
        return None;
    }

    // CPU
    let (a, b) = (&samples[0], &samples[1]);
    let find = |v: &Vec<(String, CpuLine)>, n: &str| v.iter().find(|(x, _)| x == n).map(|(_, l)| l.clone());
    let (all0, all1) = (find(&a.cpu, "cpu")?, find(&b.cpu, "cpu")?);
    let dt = all1.total.saturating_sub(all0.total);
    let d = |x: u64, y: u64| x.saturating_sub(y);
    s.cpu = CpuStats {
        total: pct(dt.saturating_sub(d(all1.idle, all0.idle)), dt),
        user: pct(d(all1.user, all0.user), dt),
        system: pct(d(all1.system, all0.system), dt),
        iowait: pct(d(all1.iowait, all0.iowait), dt),
        steal: pct(d(all1.steal, all0.steal), dt),
        per_core: Vec::new(),
    };
    for (name, l1) in &b.cpu {
        if name == "cpu" {
            continue;
        }
        if let Some(l0) = find(&a.cpu, name) {
            let dt = d(l1.total, l0.total);
            s.cpu.per_core.push(pct(dt.saturating_sub(d(l1.idle, l0.idle)), dt));
        }
    }
    s.cores = s.cpu.per_core.len().max(1);

    // memory
    let g = |k: &str| mem.get(k).copied().unwrap_or(0);
    let total = g("MemTotal");
    let available = if mem.contains_key("MemAvailable") { g("MemAvailable") } else { g("MemFree") + g("Buffers") + g("Cached") };
    s.mem = MemStats {
        total,
        used: total.saturating_sub(available),
        available,
        cached: g("Cached") + g("SReclaimable"),
        buffers: g("Buffers"),
        swap_total: g("SwapTotal"),
        swap_used: g("SwapTotal").saturating_sub(g("SwapFree")),
    };

    // network (one second apart, so bytes are bytes per second)
    for (name, (rx1, tx1)) in &b.net {
        if name == "lo" {
            continue;
        }
        if let Some((rx0, tx0)) = a.net.get(name) {
            let (rx, tx) = (rx1.saturating_sub(*rx0) as f64, tx1.saturating_sub(*tx0) as f64);
            s.net.rx_bps += rx;
            s.net.tx_bps += tx;
            s.net.ifaces.push(Iface { name: name.clone(), rx_bps: rx, tx_bps: tx });
        }
    }
    s.net.ifaces.sort_by(|x, y| (y.rx_bps + y.tx_bps).partial_cmp(&(x.rx_bps + x.tx_bps)).unwrap_or(std::cmp::Ordering::Equal));

    // processes: 100 % = one full core, like top
    let mut procs: Vec<Proc> = b
        .procs
        .iter()
        .map(|(pid, p)| {
            let before = a.procs.get(pid).map(|x| x.ticks).unwrap_or(p.ticks);
            let cpu = if dt == 0 { 0.0 } else { ((p.ticks.saturating_sub(before) as f64 / dt as f64) * s.cores as f64 * 1000.0).round() / 10.0 };
            let rss = p.rss_pages * page;
            let (user, cmd) = users.get(pid).cloned().unwrap_or_default();
            Proc { pid: *pid, user, name: p.name.clone(), cmd, cpu, mem: pct(rss, total), rss, threads: p.threads, state: p.state.clone() }
        })
        .collect();
    s.proc_total = procs.len();
    procs.sort_by(|x, y| y.cpu.partial_cmp(&x.cpu).unwrap_or(std::cmp::Ordering::Equal).then(y.rss.cmp(&x.rss)));
    let mut keep: Vec<Proc> = procs.iter().take(80).cloned().collect();
    let mut by_mem = procs.clone();
    by_mem.sort_by_key(|p| std::cmp::Reverse(p.rss));
    for p in by_mem.into_iter().take(30) {
        if !keep.iter().any(|k| k.pid == p.pid) {
            keep.push(p);
        }
    }
    s.procs = keep;
    s.temps.sort_by(|x, y| y.cpu.cmp(&x.cpu).then(y.celsius.partial_cmp(&x.celsius).unwrap_or(std::cmp::Ordering::Equal)));
    s.temps.dedup_by(|x, y| x.name == y.name && x.celsius == y.celsius);
    Some(s)
}

/// Read one status frame from `server` (takes a little over a second: the rates need two readings).
pub async fn server_stats(server: &Server, key: &KeyEntry, via: &[Hop], timeouts: Timeouts) -> Result<Stats> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let result = run(&h, "sh -s", lf(SCRIPT).as_bytes(), Duration::from_secs(25).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let out = result?;
    parse(&out.stdout).ok_or_else(|| ess_core::Error::Remote("서버 상태를 읽지 못했습니다 (/proc 를 읽을 수 없는 서버일 수 있습니다: 리눅스만 지원합니다).".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Alpine-style busybox tools: the process list (`ps`) must still carry user and command line.
    #[cfg(unix)]
    #[test]
    fn the_script_gives_users_and_commands_with_busybox_tools() {
        let Some(tools) = crate::testsh::busybox_tools("stats") else {
            eprintln!("busybox not installed: skipped");
            return;
        };
        let out = crate::testsh::run_script(&tools, SCRIPT);
        let a: Vec<&str> = out.lines().filter(|l| l.starts_with("A ")).collect();
        assert!(!a.is_empty(), "no process lines:\n{out}");
        assert!(a.iter().any(|l| l.split_whitespace().count() >= 4), "{a:?}");
        let s = parse(&out).expect("parsed");
        assert!(s.cores >= 1);
        let _ = std::fs::remove_dir_all(tools.parent().unwrap());
    }

    const OUT: &str = "ESS_S1\nC cpu  100 0 100 800 0 0 0 0 0 0\nC cpu0 50 0 50 400 0 0 0 0 0 0\nC cpu1 50 0 50 400 0 0 0 0 0 0\nN eth0 1000 10 0 0 0 0 0 0 5000 10 0 0 0 0 0 0\nN lo 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\nP 10 10 (my app (x)) S 1 10 10 0 -1 4194560 100 0 0 0 100 50 0 0 20 0 3 0 100 1000 250 18446744073709551615\nP 11 11 (idle) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 1000 10 0\nESS_S2\nC cpu  150 0 150 900 0 0 0 0 0 0\nC cpu0 100 0 100 400 0 0 0 0 0 0\nC cpu1 50 0 50 500 0 0 0 0 0 0\nN eth0 3000 20 0 0 0 0 0 0 9000 20 0 0 0 0 0 0\nN lo 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\nP 10 10 (my app (x)) S 1 10 10 0 -1 4194560 100 0 0 0 150 100 0 0 20 0 3 0 100 1000 250 18446744073709551615\nP 11 11 (idle) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 1000 10 0\nESS_ONCE\nH mini\nK 6.12.0\nO Debian GNU/Linux 13 (trixie)\nU 90061.5\nL 0.52 0.40 0.30\nG 4096\nM Intel(R) N100\nI MemTotal:        8000000 kB\nI MemFree:          500000 kB\nI MemAvailable:    6000000 kB\nI Buffers:          100000 kB\nI Cached:          2000000 kB\nI SwapTotal:       1000000 kB\nI SwapFree:         900000 kB\nT\tx86_pkg_temp\t\t51000\nT\tnvme\tComposite\t38850\nT\tacpitz\t\t0\nD /dev/sda2 ext4 100000000000 40000000000 55000000000 42% /\nD tmpfs tmpfs 100 1 99 1% /dev/shm\nD /dev/sdb1 ext4 2000 1000 1000 50% /mnt/my disk\nA 10 hhok /usr/bin/my app --serve\nA 11 root /sbin/init\nESS_END\n";

    #[test]
    fn rates_come_from_two_readings() {
        let s = parse(OUT).unwrap();
        assert_eq!(s.cores, 2);
        assert_eq!(s.cpu.total, 50.0, "{:?}", s.cpu);
        assert_eq!(s.cpu.per_core, vec![100.0, 0.0]);
        assert_eq!((s.cpu.user, s.cpu.system), (25.0, 25.0));
        assert_eq!((s.net.rx_bps, s.net.tx_bps), (2000.0, 4000.0), "loopback is left out");
        assert_eq!(s.net.ifaces.len(), 1);
        assert_eq!((s.host.as_str(), s.os.as_str(), s.uptime_secs, s.load), ("mini", "Debian GNU/Linux 13 (trixie)", 90061, [0.52, 0.40, 0.30]));
    }

    #[test]
    fn memory_disks_and_temperatures_are_cleaned_up() {
        let s = parse(OUT).unwrap();
        assert_eq!(s.mem.total, 8_192_000_000);
        assert_eq!(s.mem.used, 2_048_000_000, "total minus available");
        assert_eq!((s.mem.swap_total, s.mem.swap_used), (1_024_000_000, 102_400_000));
        assert_eq!(s.disks.len(), 2, "tmpfs is not a disk: {:?}", s.disks);
        assert_eq!(s.disks[1].mount, "/mnt/my disk");
        assert_eq!(s.temps.len(), 2, "a 0 reading is no sensor: {:?}", s.temps);
        assert!(s.temps[0].cpu && s.temps[0].celsius == 51.0 && s.temps[1].name == "nvme Composite" && s.temps[1].celsius == 38.9);
    }

    #[test]
    fn processes_use_their_own_ticks_and_survive_odd_names() {
        let s = parse(OUT).unwrap();
        let p = &s.procs[0];
        assert_eq!((p.pid, p.name.as_str(), p.user.as_str(), p.cmd.as_str()), (10, "my app (x)", "hhok", "/usr/bin/my app --serve"));
        // 100 ticks of 200 total ticks, on 2 cores = one full core
        assert_eq!(p.cpu, 100.0, "{p:?}");
        assert_eq!((p.rss, p.threads, p.state.as_str()), (250 * 4096, 3, "S"));
        assert_eq!(s.proc_total, 2);
        assert_eq!(s.procs[1].cpu, 0.0);
    }

    #[test]
    fn output_that_did_not_finish_is_not_trusted() {
        assert!(parse("ESS_S1\nC cpu 1 1 1 1\n").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn the_script_really_runs_here() {
        let out = std::process::Command::new("sh").arg("-c").arg(SCRIPT).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let s = parse(&text).unwrap_or_else(|| panic!("no stats from: {}", &text[..text.len().min(800)]));
        assert!(s.cores >= 1 && s.mem.total > 0 && s.uptime_secs > 0 && !s.procs.is_empty(), "{s:?}");
        assert!((0.0..=100.0).contains(&s.cpu.total));
    }
}
