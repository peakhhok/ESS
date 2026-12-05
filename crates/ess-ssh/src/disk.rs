//! The disk detail of the 서버 상태 page: how the storage is built (disks → partitions → RAID/LVM →
//! mounts), how full it is (space and inodes), and what state it is in (read-only mounts, degraded
//! RAID, SMART health). Strictly read-only.
//!
//! Everything but SMART is readable as the login user. SMART (`smartctl`) needs administrator
//! rights, so it is added to the script only when the login is root or a sudo password is at hand;
//! otherwise the report says that SMART was not read.

use crate::conn::connect;
use crate::cwd::lf;
use crate::executor::run;
use crate::sshd::{admin_text, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::time::Duration;

const BASE: &str = r#"export LC_ALL=C
echo ESS_LSBLK
lsblk -b -P -o NAME,KNAME,PKNAME,TYPE,SIZE,MODEL,ROTA,FSTYPE,LABEL,MOUNTPOINT,RO 2>/dev/null || { echo ESS_NOLSBLK; tail -n +3 /proc/partitions 2>/dev/null | sed 's/^/PT /'; }
echo ESS_DF
df -PT -B1 2>/dev/null | tail -n +2 | sed 's/^/D /'
echo ESS_DFI
df -iP 2>/dev/null | tail -n +2 | sed 's/^/I /'
echo ESS_MOUNTS
sed 's/^/M /' /proc/mounts 2>/dev/null
echo ESS_MD
cat /proc/mdstat 2>/dev/null
"#;

/// Only appended when administrator rights are in use.
const SMART: &str = r#"echo ESS_SMART
if command -v smartctl >/dev/null 2>&1; then
  for d in $(lsblk -dno NAME,TYPE 2>/dev/null | awk '$2=="disk"{print $1}'); do
    echo "ESS_DISK=$d"
    smartctl -H -A "/dev/$d" 2>&1 | head -n 80
  done
else
  echo ESS_NOSMARTCTL
fi
echo ESS_END
"#;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct BlockDev {
    pub name: String,
    pub parent: Option<String>,
    /// `disk`, `part`, `lvm`, `raid1`, `crypt`, `loop`, `rom`, …
    pub kind: String,
    pub size: u64,
    pub model: String,
    /// Spinning disk (true), SSD/flash (false), unknown (None).
    pub rotational: Option<bool>,
    pub fstype: String,
    pub label: String,
    pub mount: String,
    pub read_only: bool,
    /// Indentation in the tree (0 = a whole disk).
    pub depth: u32,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct FsUse {
    pub device: String,
    pub mount: String,
    pub fstype: String,
    pub total: u64,
    pub used: u64,
    pub avail: u64,
    /// Space used, 0..100.
    pub pct: f64,
    pub inodes_total: u64,
    pub inodes_used: u64,
    /// Inodes used, 0..100 (None when the file system has no inode count).
    pub inode_pct: Option<f64>,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct SmartDisk {
    pub device: String,
    /// Overall self-assessment: Some(true) PASSED, Some(false) FAILED, None unknown.
    pub healthy: Option<bool>,
    pub temp_c: Option<f64>,
    pub power_on_hours: Option<u64>,
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    /// NVMe "Percentage Used" (wear).
    pub percent_used: Option<u64>,
    /// smartctl said something else (no SMART support, USB bridge, …).
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DiskFinding {
    /// `bad`, `warn`, `info` or `good`.
    pub level: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct DiskReport {
    pub devices: Vec<BlockDev>,
    pub filesystems: Vec<FsUse>,
    /// `/proc/mdstat` as it is (empty when there is no software RAID).
    pub raid: Vec<String>,
    pub smart: Vec<SmartDisk>,
    /// `read` (SMART was read), `no_smartctl`, `need_admin` (no sudo password / not allowed), `wrong_password`.
    pub smart_state: String,
    pub note: Option<String>,
    pub findings: Vec<DiskFinding>,
}

/// `KEY="value" KEY="value"` pairs of one `lsblk -P` line.
fn pairs(line: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut rest = line.trim();
    while let Some(eq) = rest.find("=\"") {
        let key = rest[..eq].trim().to_string();
        let after = &rest[eq + 2..];
        let Some(end) = after.find('"') else { break };
        out.push((key, after[..end].to_string()));
        rest = after[end + 1..].trim_start();
    }
    out
}

fn num(s: &str) -> u64 {
    s.trim().replace(',', "").parse().unwrap_or(0)
}

const PSEUDO: &[&str] = &["tmpfs", "devtmpfs", "squashfs", "ramfs", "efivarfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2", "devpts", "securityfs", "debugfs", "tracefs", "fusectl", "configfs", "pstore", "bpf", "mqueue", "hugetlbfs", "autofs", "binfmt_misc", "nsfs", "rpc_pipefs"];
const RO_OK: &[&str] = &["squashfs", "iso9660", "erofs", "udf"];

const HEADERS: &[&str] = &["ESS_LSBLK", "ESS_DF", "ESS_DFI", "ESS_MOUNTS", "ESS_MD", "ESS_SMART", "ESS_END"];

fn section<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let mut v = vec![];
    let mut on = false;
    for l in out.lines() {
        if HEADERS.contains(&l.trim()) {
            on = l.trim() == name;
            continue;
        }
        if on {
            v.push(l);
        }
    }
    v
}

fn parse_devices(out: &str) -> Vec<BlockDev> {
    let mut raw: Vec<BlockDev> = vec![];
    for l in section(out, "ESS_LSBLK") {
        let p = pairs(l);
        if p.is_empty() {
            continue;
        }
        let get = |k: &str| p.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
        let name = get("KNAME");
        let name = if name.is_empty() { get("NAME") } else { name };
        if name.is_empty() || raw.iter().any(|d| d.name == name) {
            continue;
        }
        let parent = get("PKNAME");
        raw.push(BlockDev {
            name,
            parent: if parent.is_empty() { None } else { Some(parent) },
            kind: get("TYPE"),
            size: num(&get("SIZE")),
            model: get("MODEL").trim().to_string(),
            rotational: match get("ROTA").as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            },
            fstype: get("FSTYPE"),
            label: get("LABEL"),
            mount: get("MOUNTPOINT"),
            read_only: get("RO") == "1",
            depth: 0,
        });
    }
    if raw.is_empty() {
        // no lsblk (busybox): /proc/partitions has only "major minor blocks name"
        for l in section(out, "ESS_LSBLK") {
            let f: Vec<&str> = l.strip_prefix("PT ").unwrap_or("").split_whitespace().collect();
            if f.len() == 4 {
                let name = f[3].to_string();
                let is_part = name.chars().last().is_some_and(|c| c.is_ascii_digit()) && !name.starts_with("nvme0n1") || name.contains('p') && name.starts_with("nvme") && name.rsplit('p').next().is_some_and(|s| s.chars().all(|c| c.is_ascii_digit()));
                raw.push(BlockDev { name, kind: if is_part { "part".into() } else { "disk".into() }, size: num(f[2]) * 1024, ..Default::default() });
            }
        }
        // attach partitions to the disk whose name is their prefix
        let disks: Vec<String> = raw.iter().filter(|d| d.kind == "disk").map(|d| d.name.clone()).collect();
        for d in raw.iter_mut().filter(|d| d.kind == "part") {
            d.parent = disks.iter().filter(|x| d.name.starts_with(x.as_str())).max_by_key(|x| x.len()).cloned();
        }
    }
    // order: each disk, then its children depth first
    let mut ordered: Vec<BlockDev> = vec![];
    fn place(raw: &[BlockDev], parent: Option<&str>, depth: u32, ordered: &mut Vec<BlockDev>) {
        for d in raw.iter().filter(|d| d.parent.as_deref() == parent) {
            if ordered.iter().any(|o| o.name == d.name) {
                continue;
            }
            let mut c = d.clone();
            c.depth = depth;
            ordered.push(c);
            place(raw, Some(&d.name), depth + 1, ordered);
        }
    }
    place(&raw, None, 0, &mut ordered);
    // anything whose parent is not in the list
    for d in &raw {
        if !ordered.iter().any(|o| o.name == d.name) {
            ordered.push(d.clone());
        }
    }
    // loop devices and optical drives are noise here
    ordered.retain(|d| d.kind != "loop" && d.kind != "rom");
    ordered
}

fn parse_filesystems(out: &str) -> Vec<FsUse> {
    let ro_mounts: Vec<(String, bool)> = section(out, "ESS_MOUNTS")
        .iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.strip_prefix("M ")?.split_whitespace().collect();
            (f.len() >= 4).then(|| (f[1].replace("\\040", " "), f[3].split(',').any(|o| o == "ro")))
        })
        .collect();
    let inodes: Vec<(String, u64, u64)> = section(out, "ESS_DFI")
        .iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.strip_prefix("I ")?.split_whitespace().collect();
            // Filesystem Inodes IUsed IFree IUse% Mounted-on (the mount may hold spaces)
            (f.len() >= 6).then(|| (f[5..].join(" "), num(f[1]), num(f[2])))
        })
        .collect();
    let mut v = vec![];
    for l in section(out, "ESS_DF") {
        let f: Vec<&str> = match l.strip_prefix("D ") {
            Some(r) => r.split_whitespace().collect(),
            None => continue,
        };
        if f.len() < 7 {
            continue;
        }
        let fstype = f[1].to_string();
        if PSEUDO.contains(&fstype.as_str()) {
            continue;
        }
        let mount = f[6..].join(" ");
        let (total, used, avail) = (num(f[2]), num(f[3]), num(f[4]));
        let denom = used + avail;
        let pct = if denom > 0 { used as f64 / denom as f64 * 100.0 } else { 0.0 };
        let (it, iu) = inodes.iter().find(|(m, _, _)| *m == mount).map(|(_, t, u)| (*t, *u)).unwrap_or((0, 0));
        v.push(FsUse {
            device: f[0].to_string(),
            read_only: ro_mounts.iter().any(|(m, ro)| *m == mount && *ro),
            mount,
            fstype,
            total,
            used,
            avail,
            pct: (pct * 10.0).round() / 10.0,
            inodes_total: it,
            inodes_used: iu,
            inode_pct: (it > 0).then(|| ((iu as f64 / it as f64) * 1000.0).round() / 10.0),
        });
    }
    v
}

fn first_num(s: &str) -> Option<f64> {
    let t: String = s.trim().chars().take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ',').collect::<String>().replace(',', "");
    t.parse().ok()
}

fn parse_smart(out: &str) -> Vec<SmartDisk> {
    let mut disks: Vec<SmartDisk> = vec![];
    for l in out.lines().skip_while(|l| l.trim() != "ESS_SMART").skip(1) {
        if let Some(d) = l.strip_prefix("ESS_DISK=") {
            disks.push(SmartDisk { device: d.trim().to_string(), ..Default::default() });
            continue;
        }
        let Some(cur) = disks.last_mut() else { continue };
        let t = l.trim();
        if let Some(r) = t.split_once("self-assessment test result:").map(|x| x.1) {
            cur.healthy = Some(r.trim().eq_ignore_ascii_case("PASSED") || r.trim().eq_ignore_ascii_case("OK"));
        } else if t.starts_with("SMART Health Status:") {
            cur.healthy = Some(t.to_ascii_lowercase().contains("ok"));
        } else if let Some(r) = t.strip_prefix("Percentage Used:") {
            cur.percent_used = first_num(r).map(|x| x as u64);
        } else if let Some(r) = t.strip_prefix("Temperature:") {
            cur.temp_c = first_num(r);
        } else if let Some(r) = t.strip_prefix("Power On Hours:") {
            cur.power_on_hours = first_num(r).map(|x| x as u64);
        } else if t.contains("SMART support is: Unavailable") || t.contains("Unsupported") || t.contains("Permission denied") || t.contains("Read Device Identity failed") {
            cur.note = Some(t.chars().take(120).collect());
        } else {
            // ATA attribute rows: ID# NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW
            let f: Vec<&str> = t.split_whitespace().collect();
            if f.len() >= 10 && f[0].chars().all(|c| c.is_ascii_digit()) {
                let raw = first_num(f[9]);
                match f[1] {
                    "Reallocated_Sector_Ct" | "Reallocated_Event_Count" if cur.reallocated.is_none() || f[1] == "Reallocated_Sector_Ct" => cur.reallocated = raw.map(|x| x as u64),
                    "Current_Pending_Sector" | "Offline_Uncorrectable" => cur.pending = Some(cur.pending.unwrap_or(0) + raw.unwrap_or(0.0) as u64),
                    "Power_On_Hours" => cur.power_on_hours = raw.map(|x| x as u64),
                    "Temperature_Celsius" | "Airflow_Temperature_Cel" | "Temperature_Internal" if cur.temp_c.is_none() || f[1] == "Temperature_Celsius" => cur.temp_c = raw,
                    "Media_Wearout_Indicator" | "Wear_Leveling_Count" => {
                        // normalized value counts down from 100: used = 100 - value
                        if let Some(v) = first_num(f[3]) {
                            cur.percent_used = Some((100.0 - v).max(0.0) as u64);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    disks
}

fn findings(r: &DiskReport) -> Vec<DiskFinding> {
    let f = |level: &str, title: String, detail: String| DiskFinding { level: level.into(), title, detail };
    let mut v = vec![];
    for fs in &r.filesystems {
        if fs.pct >= 90.0 {
            v.push(f("bad", format!("{} 의 공간이 거의 찼습니다 ({:.0}%)", fs.mount, fs.pct), "남은 공간이 거의 없으면 로그·데이터베이스·업데이트가 실패할 수 있습니다. 큰 파일이나 오래된 로그를 정리하거나 용량을 늘리세요.".into()));
        } else if fs.pct >= 80.0 {
            v.push(f("warn", format!("{} 의 공간이 부족해지고 있습니다 ({:.0}%)", fs.mount, fs.pct), "곧 가득 찰 수 있으니 무엇이 공간을 쓰는지(du, ncdu) 확인해 보세요.".into()));
        }
        if let Some(ip) = fs.inode_pct {
            if ip >= 90.0 {
                v.push(f("bad", format!("{} 의 inode 가 거의 찼습니다 ({:.0}%)", fs.mount, ip), "공간이 남아 있어도 파일을 새로 만들 수 없게 됩니다. 작은 파일이 아주 많이 쌓인 폴더(세션·캐시·메일 큐 등)를 정리하세요.".into()));
            } else if ip >= 80.0 {
                v.push(f("warn", format!("{} 의 inode 사용량이 높습니다 ({:.0}%)", fs.mount, ip), "작은 파일이 많이 쌓이고 있습니다.".into()));
            }
        }
        if fs.read_only && !RO_OK.contains(&fs.fstype.as_str()) && fs.device.starts_with("/dev/") {
            v.push(f("warn", format!("{} 가 읽기 전용으로 마운트되어 있습니다", fs.mount), "의도한 설정이 아니라면 디스크 오류로 시스템이 읽기 전용으로 바꾼 것일 수 있습니다. dmesg 에서 오류를 확인하세요.".into()));
        }
    }
    for l in &r.raid {
        // "      1953381376 blocks super 1.2 [2/1] [U_]"
        if let Some(i) = l.rfind('[') {
            let tail = &l[i..];
            if tail.starts_with("[U") || tail.starts_with("[_") {
                if tail.trim_end_matches(']').contains('_') {
                    v.push(f("bad", "RAID 가 정상이 아닙니다 (디스크가 빠졌거나 복구 중)".into(), format!("{}  — 빠진 디스크를 교체하고 복구가 끝날 때까지 지켜보세요.", l.trim())));
                }
            }
        }
    }
    for s in &r.smart {
        if s.healthy == Some(false) {
            v.push(f("bad", format!("{} 의 SMART 건강 검사가 실패했습니다", s.device), "디스크가 곧 고장날 수 있습니다. 지금 백업하고 교체를 준비하세요.".into()));
        }
        if s.reallocated.unwrap_or(0) > 0 || s.pending.unwrap_or(0) > 0 {
            v.push(f("warn", format!("{} 에 불량 섹터가 있습니다 (재할당 {}, 대기 {})", s.device, s.reallocated.unwrap_or(0), s.pending.unwrap_or(0)), "불량 섹터가 늘고 있다면 교체를 준비하세요.".into()));
        }
        if s.percent_used.unwrap_or(0) >= 90 {
            v.push(f("warn", format!("{} 의 수명이 거의 다했습니다 ({}% 사용)", s.device, s.percent_used.unwrap_or(0)), "SSD 의 쓰기 수명 대부분을 썼습니다. 교체를 준비하세요.".into()));
        }
        if let Some(t) = s.temp_c {
            if t >= 70.0 {
                v.push(f("bad", format!("{} 의 온도가 높습니다 ({:.0}°C)", s.device, t), "냉각을 확인하세요.".into()));
            } else if t >= 60.0 {
                v.push(f("warn", format!("{} 의 온도가 다소 높습니다 ({:.0}°C)", s.device, t), "통풍·냉각을 확인하세요.".into()));
            }
        }
    }
    if v.is_empty() {
        v.push(f("good", "눈에 띄는 문제가 없습니다".into(), "공간·inode·마운트 상태와 읽을 수 있는 RAID·SMART 정보가 모두 정상입니다.".into()));
    }
    v
}

pub(crate) fn parse(out: &str, smart_state: &str, note: Option<String>) -> DiskReport {
    let raid: Vec<String> = section(out, "ESS_MD").into_iter().filter(|l| !l.trim().is_empty()).map(|l| l.to_string()).collect();
    let raid = if raid.iter().any(|l| l.starts_with("md")) || raid.iter().any(|l| l.contains("blocks")) { raid } else { vec![] };
    let mut r = DiskReport {
        devices: parse_devices(out),
        filesystems: parse_filesystems(out),
        raid,
        smart: if smart_state == "read" { parse_smart(out) } else { vec![] },
        smart_state: smart_state.to_string(),
        note,
        findings: vec![],
    };
    r.findings = findings(&r);
    r
}

/// Read the storage layout and state. `sudo_password` (or a root login) also reads SMART.
pub async fn server_disks(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<DiskReport> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let long = Duration::from_secs(40).max(timeouts.command);
    let want_root = server.user == "root" || sudo_password.is_some_and(|p| !p.is_empty());
    let with_smart = format!("{BASE}{SMART}");
    let result = if want_root {
        match run_root(&h, &with_smart, sudo_password, long).await {
            Ok(RootRun::Output(out)) => {
                let state = if out.lines().any(|l| l.trim() == "ESS_NOSMARTCTL") { "no_smartctl" } else { "read" };
                Ok(parse(&out, state, None))
            }
            Ok(RootRun::NoAdmin(a)) => {
                // administrator rights did not work: still show everything that needs none
                let out = run(&h, "sh -s", lf(BASE).as_bytes(), long).await;
                let state = if matches!(a, Admin::WrongPassword) { "wrong_password" } else { "need_admin" };
                out.map(|o| parse(&o.stdout, state, Some(admin_text(&a))))
            }
            Err(e) => Err(e),
        }
    } else {
        run(&h, "sh -s", lf(BASE).as_bytes(), long).await.map(|o| parse(&o.stdout, "need_admin", None))
    };
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = "ESS_LSBLK\n\
NAME=\"sda\" KNAME=\"sda\" PKNAME=\"\" TYPE=\"disk\" SIZE=\"500107862016\" MODEL=\"Samsung SSD 860 \" ROTA=\"0\" FSTYPE=\"\" LABEL=\"\" MOUNTPOINT=\"\" RO=\"0\"\n\
NAME=\"sda1\" KNAME=\"sda1\" PKNAME=\"sda\" TYPE=\"part\" SIZE=\"536870912\" MODEL=\"\" ROTA=\"0\" FSTYPE=\"vfat\" LABEL=\"\" MOUNTPOINT=\"/boot/efi\" RO=\"0\"\n\
NAME=\"sda2\" KNAME=\"sda2\" PKNAME=\"sda\" TYPE=\"part\" SIZE=\"499000000000\" MODEL=\"\" ROTA=\"0\" FSTYPE=\"LVM2_member\" LABEL=\"\" MOUNTPOINT=\"\" RO=\"0\"\n\
NAME=\"vg-root\" KNAME=\"dm-0\" PKNAME=\"sda2\" TYPE=\"lvm\" SIZE=\"100000000000\" MODEL=\"\" ROTA=\"0\" FSTYPE=\"ext4\" LABEL=\"\" MOUNTPOINT=\"/\" RO=\"0\"\n\
NAME=\"sdb\" KNAME=\"sdb\" PKNAME=\"\" TYPE=\"disk\" SIZE=\"2000398934016\" MODEL=\"WDC WD20EZRZ\" ROTA=\"1\" FSTYPE=\"ext4\" LABEL=\"data\" MOUNTPOINT=\"/mnt/data\" RO=\"0\"\n\
NAME=\"loop0\" KNAME=\"loop0\" PKNAME=\"\" TYPE=\"loop\" SIZE=\"1000\" MODEL=\"\" ROTA=\"0\" FSTYPE=\"squashfs\" LABEL=\"\" MOUNTPOINT=\"/snap/x\" RO=\"1\"\n\
ESS_DF\n\
D /dev/mapper/vg-root ext4 100000000000 85000000000 10000000000 90% /\n\
D tmpfs tmpfs 100 1 99 1% /dev/shm\n\
D /dev/sdb ext4 2000398934016 1000000 1999000000000 1% /mnt/data\n\
D /dev/sda1 vfat 536870912 5000000 531000000 1% /boot/efi\n\
ESS_DFI\n\
I /dev/mapper/vg-root 6000000 5700000 300000 95% /\n\
I /dev/sdb 100000 10 99990 1% /mnt/data\n\
I /dev/sda1 0 0 0 - /boot/efi\n\
ESS_MOUNTS\n\
M /dev/sdb /mnt/data ext4 ro,relatime 0 0\n\
M /dev/mapper/vg-root / ext4 rw,relatime 0 0\n\
ESS_MD\n\
Personalities : [raid1]\n\
md0 : active raid1 sdc1[0] sdd1[1]\n\
      1953381376 blocks super 1.2 [2/1] [U_]\n\
\n\
ESS_SMART\n\
ESS_DISK=sda\n\
smartctl 7.4\n\
SMART overall-health self-assessment test result: PASSED\n\
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n\
  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       8\n\
  9 Power_On_Hours          0x0032   097   097   000    Old_age   Always       -       12345\n\
194 Temperature_Celsius     0x0022   065   052   000    Old_age   Always       -       35 (Min/Max 20/52)\n\
197 Current_Pending_Sector  0x0032   100   100   000    Old_age   Always       -       0\n\
ESS_DISK=sdb\n\
SMART overall-health self-assessment test result: FAILED!\n\
ESS_END\n";

    #[test]
    fn tree_is_built_from_parents() {
        let d = parse_devices(OUT);
        let names: Vec<(&str, u32)> = d.iter().map(|x| (x.name.as_str(), x.depth)).collect();
        assert_eq!(names, vec![("sda", 0), ("sda1", 1), ("sda2", 1), ("dm-0", 2), ("sdb", 0)], "loop devices are dropped");
        assert_eq!(d[0].model, "Samsung SSD 860");
        assert_eq!(d[0].rotational, Some(false));
        assert_eq!(d[4].rotational, Some(true));
        assert_eq!(d[3].mount, "/");
    }

    #[test]
    fn space_inodes_and_ro_come_together() {
        let f = parse_filesystems(OUT);
        assert_eq!(f.len(), 3, "tmpfs left out");
        let root = &f[0];
        assert_eq!((root.mount.as_str(), root.pct), ("/", 89.5));
        assert_eq!(root.inode_pct, Some(95.0));
        let data = f.iter().find(|x| x.mount == "/mnt/data").unwrap();
        assert!(data.read_only);
        assert_eq!(f.iter().find(|x| x.mount == "/boot/efi").unwrap().inode_pct, None, "vfat has no inodes");
    }

    #[test]
    fn smart_is_read_for_ata() {
        let s = parse_smart(OUT);
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].healthy, s[0].reallocated, s[0].pending, s[0].power_on_hours, s[0].temp_c), (Some(true), Some(8), Some(0), Some(12345), Some(35.0)));
        assert_eq!(s[1].healthy, Some(false));
    }

    #[test]
    fn nvme_smart_log_is_read() {
        let out = "ESS_SMART\nESS_DISK=nvme0n1\nSMART overall-health self-assessment test result: PASSED\nTemperature:                        41 Celsius\nPercentage Used:                    93%\nPower On Hours:                     1,234\n";
        let s = parse_smart(out);
        assert_eq!((s[0].temp_c, s[0].percent_used, s[0].power_on_hours), (Some(41.0), Some(93), Some(1234)));
    }

    #[test]
    fn findings_cover_the_bad_cases() {
        let r = parse(OUT, "read", None);
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("inode") && t.contains("95")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("읽기 전용")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("RAID")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("SMART") && t.contains("sdb")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("불량 섹터")), "{titles:?}");
        assert!(r.findings.iter().all(|f| f.level != "good"));
    }

    #[test]
    fn a_healthy_server_gets_a_good_finding() {
        let out = "ESS_LSBLK\nNAME=\"vda\" KNAME=\"vda\" PKNAME=\"\" TYPE=\"disk\" SIZE=\"1000\" MODEL=\"\" ROTA=\"1\" FSTYPE=\"ext4\" LABEL=\"\" MOUNTPOINT=\"/\" RO=\"0\"\nESS_DF\nD /dev/vda ext4 1000 100 900 10% /\nESS_DFI\nI /dev/vda 100 5 95 5% /\nESS_MOUNTS\nM /dev/vda / ext4 rw 0 0\nESS_MD\nPersonalities :\nunused devices: <none>\n";
        let r = parse(out, "need_admin", None);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].level, "good");
        assert!(r.raid.is_empty(), "no md devices -> no RAID section");
    }

    #[test]
    fn busybox_without_lsblk_still_lists_disks() {
        let out = "ESS_LSBLK\nESS_NOLSBLK\nPT    8        0   10485760 sda\nPT    8        1    1048576 sda1\nESS_DF\n";
        let d = parse_devices(out);
        assert_eq!(d.iter().map(|x| (x.name.as_str(), x.depth)).collect::<Vec<_>>(), vec![("sda", 0), ("sda1", 1)]);
    }
}
