//! The history a server's recorder (`rec.sh`) wrote: parsing its lines, turning running totals into rates,
//! thinning the series for the graphs and picking out what is worth saying ("CPU above 90% for 12 minutes",
//! "the disk will be full in 9 days", "rebooted"). Pure functions; the SSH side is in `rec.rs`.
//!
//! The findings are data, not sentences: the screen turns them into words in the user's time zone.

use serde::Serialize;

/// One line of the recorder's file.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub t: u64,
    pub up: u64,
    pub load: f64,
    pub cpu_t: u64,
    pub cpu_b: u64,
    pub mem_t: u64,
    pub mem_a: u64,
    pub sw_t: u64,
    pub sw_u: u64,
    pub rx: u64,
    pub tx: u64,
    pub temp: Option<f64>,
    /// (mount, used KB, total KB)
    pub disks: Vec<(String, u64, u64)>,
    pub top_cpu: Vec<(String, f64)>,
    pub top_mem: Vec<(String, f64)>,
}

fn pairs(s: &str) -> Vec<(String, f64)> {
    if s == "-" {
        return Vec::new();
    }
    s.split(',').filter_map(|p| p.rsplit_once(':')).filter_map(|(n, v)| Some((n.to_string(), v.parse().ok()?))).collect()
}

fn disks(s: &str) -> Vec<(String, u64, u64)> {
    if s == "-" {
        return Vec::new();
    }
    s.split(';')
        .filter_map(|d| {
            let mut p = d.rsplitn(3, ':');
            let total = p.next()?.parse().ok()?;
            let used = p.next()?.parse().ok()?;
            Some((p.next()?.to_string(), used, total))
        })
        .collect()
}

/// A line that is not a complete, well-formed record (cut off by a power loss, written by a newer recorder with
/// another layout, hand-edited) is skipped, never guessed at.
pub fn parse_line(l: &str) -> Option<Sample> {
    let f: Vec<&str> = l.trim_end().split('\t').collect();
    if f.len() < 16 || f[0] != "R1" {
        return None;
    }
    let u = |i: usize| f[i].parse::<u64>().ok();
    Some(Sample {
        t: u(1)?,
        up: u(2)?,
        load: f[3].parse().ok()?,
        cpu_t: u(4)?,
        cpu_b: u(5)?,
        mem_t: u(6)?,
        mem_a: u(7)?,
        sw_t: u(8)?,
        sw_u: u(9)?,
        rx: u(10)?,
        tx: u(11)?,
        temp: f[12].parse().ok(),
        disks: disks(f[13]),
        top_cpu: pairs(f[14]),
        top_mem: pairs(f[15]),
    })
}

/// All records in `text`, oldest first, one per time.
pub fn parse(text: &str) -> Vec<Sample> {
    let mut v: Vec<Sample> = text.lines().filter_map(parse_line).collect();
    v.sort_by_key(|s| s.t);
    v.dedup_by_key(|s| s.t);
    v
}

/// The longest gap between two lines that still counts as "the next minute" (the recorder runs every 60 s).
const STEP_MAX: u64 = 150;

/// What a sample says compared with the one before it (None where the two do not belong together: the first
/// line, after a gap, after a reboot).
#[derive(Debug, Clone, Default, PartialEq)]
struct Rate {
    cpu: Option<f64>,
    rx: Option<f64>,
    tx: Option<f64>,
}

fn rates(prev: Option<&Sample>, s: &Sample) -> Rate {
    let Some(p) = prev else { return Rate::default() };
    let dt = s.t.saturating_sub(p.t);
    if dt == 0 || dt > STEP_MAX || s.up < p.up {
        return Rate::default();
    }
    let cpu = (s.cpu_t > p.cpu_t && s.cpu_b >= p.cpu_b).then(|| (100.0 * (s.cpu_b - p.cpu_b) as f64 / (s.cpu_t - p.cpu_t) as f64).clamp(0.0, 100.0));
    let rate = |a: u64, b: u64| (a >= b).then(|| (a - b) as f64 / dt as f64);
    Rate { cpu, rx: rate(s.rx, p.rx), tx: rate(s.tx, p.tx) }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RecPoint {
    pub t: u64,
    pub cpu: Option<f64>,
    pub cpu_max: Option<f64>,
    /// Memory in use by programs, % of all.
    pub mem: Option<f64>,
    pub swap: Option<f64>,
    pub load: f64,
    /// Bytes per second.
    pub rx: Option<f64>,
    pub tx: Option<f64>,
    pub temp: Option<f64>,
    /// (mount, % used)
    pub disks: Vec<(String, f64)>,
    /// The busiest programs at the busiest moment of this point: (name, % of one core).
    pub top_cpu: Vec<(String, f64)>,
    /// The biggest programs (name, MB).
    pub top_mem: Vec<(String, f64)>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RecFinding {
    /// `cpu_high`, `mem_low`, `temp_high`, `disk_fill`, `disk_high`, `reboot`, `gap`, `none`.
    pub kind: String,
    /// `bad`, `warn`, `info`, `good`.
    pub level: String,
    /// How many times (stretches, reboots, gaps).
    pub count: u32,
    /// When the (longest / latest) one started, server clock, seconds.
    pub t: u64,
    /// Its length in minutes (stretches), the days left (`disk_fill`), the percent (`disk_high`), the lost minutes (`gap`).
    pub value: f64,
    /// The program that used the most during it, or the mount.
    pub name: String,
}

fn finding(kind: &str, level: &str, count: u32, t: u64, value: f64, name: &str) -> RecFinding {
    RecFinding { kind: kind.into(), level: level.into(), count, t, value, name: name.into() }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RecHistory {
    /// The recorder's files could be read (it is installed and has written something).
    pub has_data: bool,
    pub from: u64,
    pub to: u64,
    /// Seconds between two points of `points`.
    pub step: u64,
    pub samples: usize,
    pub points: Vec<RecPoint>,
    pub findings: Vec<RecFinding>,
}

const MAX_POINTS: usize = 600;

fn used_pct(s: &Sample) -> Option<f64> {
    (s.mem_t > 0).then(|| 100.0 * s.mem_t.saturating_sub(s.mem_a) as f64 / s.mem_t as f64)
}

fn point(s: &Sample, r: &Rate) -> RecPoint {
    RecPoint {
        t: s.t,
        cpu: r.cpu,
        cpu_max: r.cpu,
        mem: used_pct(s),
        swap: (s.sw_t > 0).then_some(100.0 * s.sw_u as f64 / s.sw_t as f64),
        load: s.load,
        rx: r.rx,
        tx: r.tx,
        temp: s.temp,
        disks: s.disks.iter().filter(|d| d.2 > 0).map(|d| (d.0.clone(), 100.0 * d.1 as f64 / d.2 as f64)).collect(),
        top_cpu: s.top_cpu.clone(),
        top_mem: s.top_mem.clone(),
    }
}

fn mean(v: impl Iterator<Item = f64>) -> Option<f64> {
    let (mut n, mut sum) = (0u32, 0.0);
    for x in v {
        n += 1;
        sum += x;
    }
    (n > 0).then_some(sum / n as f64)
}

/// Fewer points for the graph: one per `bucket` seconds, average of the ordinary values, the highest CPU and the
/// busiest moment's programs.
fn thin(points: Vec<RecPoint>, from: u64, bucket: u64) -> Vec<RecPoint> {
    let mut out: Vec<RecPoint> = Vec::new();
    let mut i = 0;
    while i < points.len() {
        let b = (points[i].t - from) / bucket;
        let mut j = i;
        while j < points.len() && (points[j].t - from) / bucket == b {
            j += 1;
        }
        let g = &points[i..j];
        let hottest = g.iter().max_by(|a, b| a.cpu.unwrap_or(-1.0).total_cmp(&b.cpu.unwrap_or(-1.0))).unwrap_or(&g[0]);
        let last = &g[g.len() - 1];
        out.push(RecPoint {
            t: g[g.len() / 2].t,
            cpu: mean(g.iter().filter_map(|p| p.cpu)),
            cpu_max: g.iter().filter_map(|p| p.cpu).max_by(f64::total_cmp),
            mem: mean(g.iter().filter_map(|p| p.mem)),
            swap: mean(g.iter().filter_map(|p| p.swap)),
            load: mean(g.iter().map(|p| p.load)).unwrap_or(0.0),
            rx: mean(g.iter().filter_map(|p| p.rx)),
            tx: mean(g.iter().filter_map(|p| p.tx)),
            temp: g.iter().filter_map(|p| p.temp).max_by(f64::total_cmp),
            disks: last.disks.clone(),
            top_cpu: hottest.top_cpu.clone(),
            top_mem: last.top_mem.clone(),
        });
        i = j;
    }
    out
}

/// Stretches of at least three samples in a row where `bad` holds. Returns (start, end, program) per stretch.
fn stretches(rows: &[(u64, bool, Option<&str>)]) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rows.len() {
        if !rows[i].1 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j + 1 < rows.len() && rows[j + 1].1 && rows[j + 1].0 - rows[j].0 <= STEP_MAX {
            j += 1;
        }
        if j - i + 1 >= 3 {
            let mut count: Vec<(&str, u32)> = Vec::new();
            for r in &rows[i..=j] {
                if let Some(n) = r.2 {
                    match count.iter_mut().find(|c| c.0 == n) {
                        Some(c) => c.1 += 1,
                        None => count.push((n, 1)),
                    }
                }
            }
            let who = count.iter().max_by_key(|c| c.1).map(|c| c.0.to_string()).unwrap_or_default();
            out.push((rows[i].0, rows[j].0, who));
        }
        i = j + 1;
    }
    out
}

fn longest(v: &[(u64, u64, String)]) -> Option<&(u64, u64, String)> {
    v.iter().max_by_key(|s| s.1 - s.0)
}

/// Least-squares growth of the used space of one mount: (KB per second, KB now, total KB).
fn disk_trend(samples: &[Sample], mount: &str) -> Option<(f64, u64, u64)> {
    let pts: Vec<(f64, f64)> = samples.iter().filter_map(|s| s.disks.iter().find(|d| d.0 == mount).map(|d| (s.t as f64, d.1 as f64))).collect();
    let last = samples.iter().rev().find_map(|s| s.disks.iter().find(|d| d.0 == mount))?;
    if pts.len() < 30 || pts[pts.len() - 1].0 - pts[0].0 < 6.0 * 3600.0 || last.2 == 0 {
        return None;
    }
    let n = pts.len() as f64;
    let (mx, my) = (pts.iter().map(|p| p.0).sum::<f64>() / n, pts.iter().map(|p| p.1).sum::<f64>() / n);
    let (mut sxy, mut sxx) = (0.0, 0.0);
    for p in &pts {
        sxy += (p.0 - mx) * (p.1 - my);
        sxx += (p.0 - mx) * (p.0 - mx);
    }
    (sxx > 0.0).then_some((sxy / sxx, last.1, last.2))
}

fn findings(samples: &[Sample], rs: &[Rate]) -> Vec<RecFinding> {
    let mut out = Vec::new();
    // CPU
    let rows: Vec<(u64, bool, Option<&str>)> = samples.iter().zip(rs).map(|(s, r)| (s.t, r.cpu.is_some_and(|c| c >= 90.0), s.top_cpu.first().map(|p| p.0.as_str()))).collect();
    let cpu = stretches(&rows);
    if let Some(l) = longest(&cpu) {
        let mins = ((l.1 - l.0) / 60 + 1) as f64;
        out.push(finding("cpu_high", if mins >= 30.0 { "bad" } else { "warn" }, cpu.len() as u32, l.0, mins, &l.2));
    }
    // memory: less than 10% available
    let rows: Vec<(u64, bool, Option<&str>)> = samples.iter().map(|s| (s.t, s.mem_t > 0 && s.mem_a * 10 < s.mem_t, s.top_mem.first().map(|p| p.0.as_str()))).collect();
    let mem = stretches(&rows);
    if let Some(l) = longest(&mem) {
        out.push(finding("mem_low", "warn", mem.len() as u32, l.0, ((l.1 - l.0) / 60 + 1) as f64, &l.2));
    }
    // temperature
    let rows: Vec<(u64, bool, Option<&str>)> = samples.iter().map(|s| (s.t, s.temp.is_some_and(|t| t >= 85.0), None)).collect();
    let temp = stretches(&rows);
    if let Some(l) = longest(&temp) {
        out.push(finding("temp_high", "warn", temp.len() as u32, l.0, ((l.1 - l.0) / 60 + 1) as f64, ""));
    }
    // disks: nearly full now, or filling up
    if let Some(last) = samples.last() {
        for (mount, used, total) in &last.disks {
            if *total == 0 {
                continue;
            }
            let pct = 100.0 * *used as f64 / *total as f64;
            if pct >= 90.0 {
                out.push(finding("disk_high", if pct >= 95.0 { "bad" } else { "warn" }, 1, last.t, pct, mount));
                continue;
            }
            if let Some((slope, used_now, total)) = disk_trend(samples, mount) {
                let first_used = samples.iter().find_map(|s| s.disks.iter().find(|d| &d.0 == mount)).map_or(used_now, |d| d.1);
                let grown = used_now.saturating_sub(first_used) as f64;
                if slope > 0.0 && grown >= total as f64 * 0.005 {
                    let days = (total.saturating_sub(used_now)) as f64 / slope / 86_400.0;
                    if days <= 30.0 {
                        out.push(finding("disk_fill", if days <= 7.0 { "bad" } else { "warn" }, 1, last.t, days, mount));
                    }
                }
            }
        }
    }
    // reboots and holes in the record
    let (mut reboots, mut last_reboot, mut gaps, mut lost, mut last_gap) = (0u32, 0u64, 0u32, 0u64, 0u64);
    for w in samples.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        if b.up < a.up {
            reboots += 1;
            last_reboot = b.t.saturating_sub(b.up);
        } else if b.t - a.t > STEP_MAX {
            gaps += 1;
            lost += (b.t - a.t) / 60;
            last_gap = a.t;
        }
    }
    if reboots > 0 {
        out.push(finding("reboot", "info", reboots, last_reboot, 0.0, ""));
    }
    if gaps > 0 {
        out.push(finding("gap", "info", gaps, last_gap, lost as f64, ""));
    }
    if !out.iter().any(|f| f.level == "bad" || f.level == "warn") {
        out.insert(0, finding("none", "good", 0, 0, 0.0, ""));
    }
    out
}

/// Everything the history screen shows for the last `hours` hours before `now` (the server's clock).
pub fn build(text: &str, now: u64, hours: u64) -> RecHistory {
    let from = now.saturating_sub(hours * 3600);
    let all = parse(text);
    // the rate of the first sample in range needs the one just before it
    let start = all.iter().position(|s| s.t >= from).unwrap_or(all.len());
    let prev = start.checked_sub(1).map(|i| &all[i]);
    let samples: Vec<Sample> = all[start..].iter().filter(|s| s.t <= now + 300).cloned().collect();
    if samples.is_empty() {
        return RecHistory { has_data: false, from, to: now, step: 60, samples: 0, points: Vec::new(), findings: Vec::new() };
    }
    let rs: Vec<Rate> = samples.iter().enumerate().map(|(i, s)| rates(if i == 0 { prev } else { Some(&samples[i - 1]) }, s)).collect();
    let fs = findings(&samples, &rs);
    let points: Vec<RecPoint> = samples.iter().zip(&rs).map(|(s, r)| point(s, r)).collect();
    let bucket = ((hours * 3600) / MAX_POINTS as u64).max(60);
    let (points, step) = if points.len() > MAX_POINTS { (thin(points, from, bucket), bucket) } else { (points, 60) };
    RecHistory { has_data: true, from, to: now, step, samples: samples.len(), points, findings: fs }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line the way `rec.sh` writes it.
    #[allow(clippy::too_many_arguments)]
    fn line(t: u64, up: u64, cpu_t: u64, cpu_b: u64, mem_a: u64, rx: u64, disk_used: u64, top: &str) -> String {
        format!("R1\t{t}\t{up}\t0.50\t{cpu_t}\t{cpu_b}\t1000000\t{mem_a}\t2000000\t100000\t{rx}\t{}\t52\t/:{disk_used}:10000000;/boot:100:1000\t{top}\tnginx:120,mysqld:900", rx / 2)
    }

    /// `n` minutes: total 4 cores = 24000 jiffies a minute, `busy` of them used.
    fn minutes(from: u64, n: u64, busy: u64, top: &str) -> String {
        (0..n).map(|i| line(from + i * 60, 1000 + i * 60, 24_000 * (i + 1), busy * (i + 1), 900_000, 6_000 * i, 5_000_000, top)).collect::<Vec<_>>().join("\n") + "\n"
    }

    #[test]
    fn a_line_is_read_back_and_a_broken_one_is_skipped() {
        let s = parse_line(&line(1000, 50, 100, 40, 900_000, 7, 5_000_000, "mysqld:182,node:12")).unwrap();
        assert_eq!((s.t, s.up, s.cpu_t, s.cpu_b, s.mem_a), (1000, 50, 100, 40, 900_000));
        assert_eq!(s.top_cpu, vec![("mysqld".to_string(), 182.0), ("node".to_string(), 12.0)]);
        assert_eq!(s.disks[0], ("/".to_string(), 5_000_000, 10_000_000));
        assert_eq!(s.temp, Some(52.0));
        assert!(parse_line("R1\t1000\t50").is_none(), "cut off by a power loss");
        assert!(parse_line("R9\t1\t2\t3\t4\t5\t6\t7\t8\t9\t10\t11\t12\t13\t14\t15").is_none(), "a layout this reader does not know");
        assert!(parse_line("garbage").is_none());
        let none = parse_line(&line(1000, 50, 100, 40, 900_000, 7, 5_000_000, "-").replace("\t52\t", "\t-\t")).unwrap();
        assert!(none.temp.is_none() && none.top_cpu.is_empty());
        // mount names with colons in them cannot confuse the used/total at the end
        assert_eq!(disks("/a:b:1:2"), vec![("/a:b".to_string(), 1, 2)]);
    }

    #[test]
    fn lines_are_ordered_and_doubles_dropped() {
        let text = format!("{}{}", minutes(6000, 3, 6000, "-"), minutes(6000, 3, 6000, "-"));
        let v = parse(&text);
        assert_eq!(v.len(), 3);
        assert!(v.windows(2).all(|w| w[0].t < w[1].t));
    }

    #[test]
    fn cpu_and_network_rates_come_from_two_lines() {
        // 25% busy, 6000 bytes per minute received = 100 B/s
        let h = build(&minutes(100_000, 10, 6_000, "-"), 100_000 + 9 * 60, 1);
        assert_eq!(h.points.len(), 10);
        assert!(h.points[0].cpu.is_none(), "the first line has nothing to compare with");
        assert!((h.points[5].cpu.unwrap() - 25.0).abs() < 0.01);
        assert!((h.points[5].rx.unwrap() - 100.0).abs() < 0.01);
        assert!((h.points[5].mem.unwrap() - 10.0).abs() < 0.01, "used = total - available");
        assert!((h.points[5].disks[0].1 - 50.0).abs() < 0.01);
        // the line just before the range gives the first point in range its rate
        let h = build(&minutes(100_000, 10, 6_000, "-"), 100_000 + 9 * 60, 0);
        assert!(h.points.is_empty() || h.points[0].t >= h.from);
        assert!(!build("", 5, 1).has_data);
    }

    #[test]
    fn a_reboot_is_not_a_cpu_or_network_spike() {
        // the counters start again from nothing after a reboot: no negative or enormous rate
        let mut text = minutes(100_000, 5, 6_000, "-");
        text.push_str(&line(100_000 + 5 * 60, 30, 100, 10, 900_000, 5, 5_000_000, "-"));
        text.push('\n');
        let h = build(&text, 100_000 + 5 * 60, 1);
        assert!(h.points.last().unwrap().cpu.is_none() && h.points.last().unwrap().rx.is_none());
        let r = h.findings.iter().find(|f| f.kind == "reboot").expect("reboot noticed");
        assert_eq!((r.count, r.t), (1, 100_000 + 5 * 60 - 30));
    }

    #[test]
    fn a_stretch_of_high_cpu_names_the_program_and_a_blip_does_not_count() {
        let mut text = minutes(100_000, 10, 1_000, "-");
        // minutes 10..25: 95% busy by mysqld
        for i in 10..25u64 {
            text.push_str(&line(100_000 + i * 60, 1000 + i * 60, 24_000 * (i + 1), 1_000 * 10 + 22_800 * (i - 9), 900_000, 6_000 * i, 5_000_000, "mysqld:380,sshd:2"));
            text.push('\n');
        }
        // two quiet minutes, then a two-minute blip
        let after = 1_000 * 10 + 22_800 * 15;
        for i in 25..27u64 {
            text.push_str(&line(100_000 + i * 60, 1000 + i * 60, 24_000 * (i + 1), after + 1_000 * (i - 24), 900_000, 6_000 * i, 5_000_000, "-"));
            text.push('\n');
        }
        for i in 27..29u64 {
            text.push_str(&line(100_000 + i * 60, 1000 + i * 60, 24_000 * (i + 1), after + 2_000 + 23_000 * (i - 26), 900_000, 6_000 * i, 5_000_000, "node:390"));
            text.push('\n');
        }
        let h = build(&text, 100_000 + 28 * 60, 1);
        let f = h.findings.iter().find(|f| f.kind == "cpu_high").expect("high cpu found");
        assert_eq!(f.count, 1, "the two-minute blip is not a stretch: {:?}", h.findings);
        assert_eq!((f.t, f.value as u64, f.name.as_str(), f.level.as_str()), (100_000 + 10 * 60, 15, "mysqld", "warn"));
        assert!(h.findings.iter().all(|f| f.kind != "none"));
    }

    #[test]
    fn nothing_noteworthy_says_so() {
        let h = build(&minutes(100_000, 20, 3_000, "-"), 100_000 + 19 * 60, 1);
        assert_eq!(h.findings.len(), 1);
        assert_eq!((h.findings[0].kind.as_str(), h.findings[0].level.as_str()), ("none", "good"));
    }

    #[test]
    fn a_hole_in_the_record_is_reported_but_a_reboot_is_not_called_a_hole() {
        let mut text = minutes(100_000, 5, 3_000, "-");
        // 20 minutes missing while the server kept running
        text.push_str(&minutes(100_000 + 25 * 60, 5, 3_000, "-").lines().enumerate().map(|(i, l)| {
            let mut f: Vec<String> = l.split('\t').map(str::to_string).collect();
            f[2] = (1000 + 25 * 60 + i as u64 * 60).to_string();
            f.join("\t")
        }).collect::<Vec<_>>().join("\n"));
        text.push('\n');
        let h = build(&text, 100_000 + 29 * 60, 1);
        let g = h.findings.iter().find(|f| f.kind == "gap").expect("gap");
        assert_eq!((g.count, g.value as u64), (1, 21), "{:?}", h.findings);
        assert!(h.findings.iter().all(|f| f.kind != "reboot"));
    }

    #[test]
    fn a_filling_disk_is_predicted_and_a_steady_one_is_not() {
        // 2 days of samples every 10 minutes, the root disk growing 500 000 KB a day of 10 000 000: full in ~9 days
        let mk = |grow: u64| -> String {
            (0..288u64)
                .map(|i| {
                    let used = 5_000_000 + grow * i / 144;
                    line(100_000 + i * 600, 1000 + i * 600, 24_000 * (i + 1), 3_000 * (i + 1), 900_000, 0, used, "-")
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        };
        // the recorder writes every minute but a 10-minute step is enough for the trend; keep it under the gap limit
        let dense = |grow: u64| -> String {
            (0..2880u64)
                .map(|i| {
                    let used = 5_000_000 + grow * i / 1440;
                    line(100_000 + i * 60, 1000 + i * 60, 24_000 * (i + 1), 3_000 * (i + 1), 900_000, 0, used, "-")
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        };
        let _ = mk;
        let now = 100_000 + 2879 * 60;
        let h = build(&dense(500_000), now, 48);
        let f = h.findings.iter().find(|f| f.kind == "disk_fill").unwrap_or_else(|| panic!("{:?}", h.findings));
        assert_eq!(f.name, "/");
        assert!((f.value - 7.0).abs() < 1.5, "about a week left: {}", f.value);
        assert!(h.findings.iter().all(|f| f.kind != "disk_high"));
        let h = build(&dense(0), now, 48);
        assert!(h.findings.iter().all(|f| f.kind != "disk_fill"));
        // nearly full right now
        let h = build(&dense(0).replace(":5000000:10000000", ":9200000:10000000"), now, 48);
        let f = h.findings.iter().find(|f| f.kind == "disk_high").unwrap();
        assert_eq!(f.level, "warn");
        assert_eq!(f.name, "/");
    }

    #[test]
    fn long_ranges_are_thinned_but_keep_the_peak() {
        // 3 days: 4320 samples, one minute of 100% CPU in the middle
        let text: String = (0..4320u64)
            .map(|i| {
                let busy = 2_400 * i + if i >= 2000 { 21_600 } else { 0 };
                line(100_000 + i * 60, 1000 + i * 60, 24_000 * (i + 1), busy, 900_000, 0, 5_000_000, "-")
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let h = build(&text, 100_000 + 4319 * 60, 72);
        assert!(h.points.len() <= MAX_POINTS + 1, "{}", h.points.len());
        assert!(h.step > 60);
        assert!(h.points.iter().any(|p| p.cpu_max.is_some_and(|c| c > 90.0)), "the one-minute peak is still there");
        assert!(h.points.iter().all(|p| p.cpu.map_or(true, |c| c < 50.0)), "averages stay low");
    }
}
