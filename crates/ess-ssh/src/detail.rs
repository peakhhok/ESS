//! Detail views of the "서버 상태" page for CPU, memory, temperatures, network and one process.
//!
//! Each is one read-only shell script run as the login user (nothing needs administrator rights;
//! where more would show with it, the answer says so). The scripts print raw `/proc`, `/sys` and
//! `ss`/`ip` output between `ESS_*` markers; everything is understood here, in Rust, so it can be
//! tested with captured output. The answer is generic — findings plus sections made of key/value
//! pairs, a table or plain lines — so the screen needs one renderer for all of them.

use crate::conn::connect;
use crate::disk::DiskFinding;
use crate::executor::run;
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct DetailSection {
    pub title: String,
    pub note: Option<String>,
    /// Label / value lines.
    pub pairs: Vec<(String, String)>,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    /// Free text lines (monospace).
    pub lines: Vec<String>,
    /// Per row: "" (normal), "muted" or "warn" (orange). Missing entries mean normal.
    pub row_tone: Vec<String>,
    /// Per row: a hover text ("" for none).
    pub row_tip: Vec<String>,
    /// Which column holds a cron schedule the screen can explain in plain words.
    pub cron_col: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct DetailReport {
    pub kind: String,
    pub findings: Vec<DiskFinding>,
    pub sections: Vec<DetailSection>,
}

// ---- helpers ---------------------------------------------------------------------------------------

fn lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// `ESS_NAME` marker lines split the output into named blocks.
fn blocks(out: &str) -> HashMap<String, Vec<&str>> {
    let mut m: HashMap<String, Vec<&str>> = HashMap::new();
    let mut cur: Option<String> = None;
    for l in out.lines() {
        let t = l.trim_end();
        if t.starts_with("ESS_") && !t.contains(' ') {
            cur = Some(t.to_string());
            m.entry(t.to_string()).or_default();
        } else if let Some(c) = &cur {
            m.get_mut(c).unwrap().push(l);
        }
    }
    m
}

fn human(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

fn finding(level: &str, title: impl Into<String>, detail: impl Into<String>) -> DiskFinding {
    DiskFinding { level: level.into(), title: title.into(), detail: detail.into() }
}

fn pairs(title: &str, p: Vec<(String, String)>) -> DetailSection {
    DetailSection { title: title.into(), pairs: p, ..Default::default() }
}

fn table(title: &str, columns: &[&str], rows: Vec<Vec<String>>) -> DetailSection {
    DetailSection { title: title.into(), columns: columns.iter().map(|c| c.to_string()).collect(), rows, ..Default::default() }
}

fn pair(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_string(), v.into())
}

/// `some avg10=0.00 avg60=0.12 avg300=0.05 total=123` → (avg10, avg60, avg300) of the given line kind.
fn psi(lines: &[&str], kind: &str) -> Option<(f64, f64, f64)> {
    let l = lines.iter().find(|l| l.trim_start().starts_with(kind))?;
    let get = |key: &str| l.split_whitespace().find_map(|w| w.strip_prefix(key)).and_then(|v| v.parse::<f64>().ok());
    Some((get("avg10=")?, get("avg60=")?, get("avg300=")?))
}

fn psi_text(p: (f64, f64, f64)) -> String {
    format!("10초 {:.1}% · 1분 {:.1}% · 5분 {:.1}%", p.0, p.1, p.2)
}

fn num(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok()
}

// ---- CPU -------------------------------------------------------------------------------------------

const CPU_SCRIPT: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
echo ESS_LSCPU; lscpu 2>/dev/null
echo ESS_CPUINFO; grep -E '^(model name|cpu MHz|Hardware|Model)' /proc/cpuinfo 2>/dev/null | head -n 400
echo ESS_LOADAVG; cat /proc/loadavg 2>/dev/null
echo ESS_STAT; grep -E '^(ctxt|processes|procs_running|procs_blocked) ' /proc/stat 2>/dev/null
echo ESS_PSI; cat /proc/pressure/cpu 2>/dev/null
echo ESS_FREQ
for d in /sys/devices/system/cpu/cpu[0-9]*; do
  n=${d##*cpu}; f=$d/cpufreq
  [ -r "$f/scaling_cur_freq" ] && echo "F $n $(cat $f/scaling_cur_freq 2>/dev/null) $(cat $f/cpuinfo_max_freq 2>/dev/null) $(cat $f/scaling_governor 2>/dev/null)"
done
echo ESS_THROTTLE
cat /sys/devices/system/cpu/cpu*/thermal_throttle/core_throttle_count 2>/dev/null | { s=0; while read -r v; do s=$((s+v)); done; echo $s; }
echo ESS_END
"#;

const LSCPU_KEYS: [(&str, &str); 12] = [
    ("Model name", "모델"),
    ("Architecture", "아키텍처"),
    ("Socket(s)", "소켓"),
    ("Core(s) per socket", "소켓당 코어"),
    ("Thread(s) per core", "코어당 스레드"),
    ("CPU(s)", "논리 CPU"),
    ("CPU max MHz", "최대 클럭 (MHz)"),
    ("CPU min MHz", "최소 클럭 (MHz)"),
    ("L2 cache", "L2 캐시"),
    ("L3 cache", "L3 캐시"),
    ("Virtualization", "가상화 지원"),
    ("Hypervisor vendor", "하이퍼바이저"),
];

pub(crate) fn parse_cpu(out: &str) -> DetailReport {
    let b = blocks(out);
    let get = |k: &str| b.get(k).cloned().unwrap_or_default();
    let mut rep = DetailReport { kind: "cpu".into(), ..Default::default() };

    // processor
    let mut p: Vec<(String, String)> = Vec::new();
    let lscpu: HashMap<String, String> = get("ESS_LSCPU").iter().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    for (key, label) in LSCPU_KEYS {
        if let Some(v) = lscpu.get(key).filter(|v| !v.is_empty()) {
            p.push(pair(label, v.clone()));
        }
    }
    let info = get("ESS_CPUINFO");
    if p.is_empty() {
        if let Some(m) = info.iter().find_map(|l| l.strip_prefix("model name").or_else(|| l.strip_prefix("Hardware")).or_else(|| l.strip_prefix("Model"))).and_then(|l| l.split_once(':')) {
            p.push(pair("모델", m.1.trim()));
        }
        let n = info.iter().filter(|l| l.starts_with("model name") || l.starts_with("cpu MHz")).count();
        if n > 0 {
            p.push(pair("논리 CPU", info.iter().filter(|l| l.starts_with("cpu MHz")).count().max(1).to_string()));
        }
    }
    let cores: f64 = lscpu.get("CPU(s)").and_then(|v| v.parse().ok()).unwrap_or_else(|| info.iter().filter(|l| l.starts_with("cpu MHz")).count().max(1) as f64);
    if !p.is_empty() {
        rep.sections.push(pairs("프로세서", p));
    }

    // load and the scheduler
    let mut s: Vec<(String, String)> = Vec::new();
    let la = get("ESS_LOADAVG");
    let la: Vec<&str> = la.first().map(|l| l.split_whitespace().collect()).unwrap_or_default();
    let load: Vec<f64> = la.iter().take(3).filter_map(|x| x.parse().ok()).collect();
    if load.len() == 3 {
        s.push(pair("부하 평균 (1·5·15분)", format!("{:.2} · {:.2} · {:.2}", load[0], load[1], load[2])));
        s.push(pair("코어 1개당 부하 (1분)", format!("{:.2}", load[0] / cores)));
    }
    if let Some((run_, tot)) = la.get(3).and_then(|x| x.split_once('/')) {
        s.push(pair("실행 중 / 전체 스레드", format!("{run_} / {tot}")));
    }
    for l in get("ESS_STAT") {
        let mut w = l.split_whitespace();
        let (Some(k), Some(v)) = (w.next(), w.next().and_then(num)) else { continue };
        let label = match k {
            "ctxt" => "컨텍스트 스위치 (부팅 이후 누계)",
            "processes" => "만들어진 프로세스 (부팅 이후 누계)",
            "procs_running" => "지금 CPU 를 쓰려는 프로세스",
            "procs_blocked" => "I/O 를 기다리는 프로세스",
            _ => continue,
        };
        s.push(pair(label, v.to_string()));
    }
    if !s.is_empty() {
        rep.sections.push(pairs("부하와 스케줄러", s));
    }

    // pressure
    let psi_lines = get("ESS_PSI");
    let some = psi(&psi_lines, "some");
    if let Some(p) = some {
        let mut sec = pairs("압박 (PSI)", vec![pair("CPU 를 못 써서 기다린 시간 비율", psi_text(p))]);
        sec.note = Some("프로세스가 CPU 차례를 기다린 시간의 비율입니다. 높으면 CPU 가 모자란다는 뜻입니다.".into());
        rep.sections.push(sec);
    }

    // clocks
    let mut rows: Vec<Vec<String>> = Vec::new();
    for l in get("ESS_FREQ") {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() >= 3 && w[0] == "F" {
            let mhz = |x: &str| num(x).map(|k| format!("{}", k / 1000)).unwrap_or_else(|| "–".into());
            rows.push(vec![w[1].to_string(), mhz(w[2]), w.get(3).map_or("–".into(), |x| mhz(x)), w.get(4).copied().unwrap_or("–").to_string()]);
        }
    }
    rows.sort_by_key(|r| r[0].parse::<u32>().unwrap_or(0));
    if !rows.is_empty() {
        rep.sections.push(table("코어별 클럭", &["코어", "현재 (MHz)", "최대 (MHz)", "거버너"], rows));
    }

    // findings
    let throttle = get("ESS_THROTTLE").first().and_then(|l| num(l)).unwrap_or(0);
    if load.len() == 3 {
        let per = load[0] / cores;
        if per >= 2.0 {
            rep.findings.push(finding("bad", format!("부하가 코어 수의 {per:.1}배입니다"), "실행하려는 프로세스가 CPU 보다 훨씬 많아 전체가 느려질 수 있습니다. 아래 프로세스 표에서 무엇이 CPU 를 쓰는지 보세요."));
        } else if per >= 1.0 {
            rep.findings.push(finding("warn", format!("부하가 코어 수를 넘었습니다 (코어당 {per:.2})"), "잠깐이면 괜찮지만 계속되면 느려집니다. 5분·15분 부하도 함께 보세요."));
        }
    }
    if let Some(p) = some {
        if p.1 >= 20.0 {
            rep.findings.push(finding("bad", "CPU 를 기다리는 시간이 많습니다", format!("최근 1분 동안 프로세스가 CPU 차례를 {:.0}% 기다렸습니다.", p.1)));
        } else if p.1 >= 10.0 {
            rep.findings.push(finding("warn", "CPU 를 기다리는 시간이 늘었습니다", format!("최근 1분 동안 {:.0}%.", p.1)));
        }
    }
    if throttle > 0 {
        rep.findings.push(finding("warn", format!("과열로 속도를 낮춘 기록이 {throttle}번 있습니다"), "CPU 온도가 한계에 닿아 클럭이 내려간 적이 있습니다. 온도 상세와 팬·먼지를 확인하세요."));
    }
    if rep.findings.is_empty() {
        rep.findings.push(finding("good", "눈에 띄는 문제가 없습니다", ""));
    }
    rep
}

// ---- memory ----------------------------------------------------------------------------------------

const MEM_SCRIPT: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
echo ESS_MEMINFO; cat /proc/meminfo 2>/dev/null
echo ESS_SWAPS; cat /proc/swaps 2>/dev/null
echo ESS_PSI; cat /proc/pressure/memory 2>/dev/null
echo ESS_VMSTAT; grep -E '^(oom_kill|pswpin|pswpout) ' /proc/vmstat 2>/dev/null
echo ESS_VM; for f in swappiness overcommit_memory overcommit_ratio vfs_cache_pressure; do echo "$f $(cat /proc/sys/vm/$f 2>/dev/null)"; done
echo ESS_THP; cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null
echo ESS_TMPFS; df -P -B1 -t tmpfs 2>/dev/null | tail -n +2
echo ESS_ZRAM
for z in /sys/block/zram*; do [ -d "$z" ] && echo "Z ${z##*/} $(cat $z/disksize 2>/dev/null) $(cat $z/mm_stat 2>/dev/null)"; done
echo ESS_END
"#;

pub(crate) fn parse_mem(out: &str) -> DetailReport {
    let b = blocks(out);
    let get = |k: &str| b.get(k).cloned().unwrap_or_default();
    let mut rep = DetailReport { kind: "mem".into(), ..Default::default() };
    let mi: HashMap<String, u64> = get("ESS_MEMINFO")
        .iter()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            let n = v.split_whitespace().next()?.parse::<u64>().ok()?;
            let unit = v.split_whitespace().nth(1).unwrap_or("");
            Some((k.trim().to_string(), if unit == "kB" { n * 1024 } else { n }))
        })
        .collect();
    let g = |k: &str| mi.get(k).copied().unwrap_or(0);
    let total = g("MemTotal");

    let mut comp: Vec<(String, String)> = Vec::new();
    for (key, label) in [
        ("MemTotal", "전체"),
        ("MemAvailable", "쓸 수 있는 양 (캐시 포함)"),
        ("MemFree", "완전히 빈 양"),
        ("Buffers", "버퍼"),
        ("Cached", "파일 캐시"),
        ("AnonPages", "프로그램이 쓰는 양 (anonymous)"),
        ("Shmem", "공유 메모리·tmpfs"),
        ("Mapped", "파일을 메모리에 연결한 양"),
        ("Active", "최근 쓴 페이지 (active)"),
        ("Inactive", "한동안 안 쓴 페이지 (inactive)"),
        ("SReclaimable", "커널 슬랩 (회수 가능)"),
        ("SUnreclaim", "커널 슬랩 (회수 불가)"),
        ("KernelStack", "커널 스택"),
        ("PageTables", "페이지 테이블"),
        ("Dirty", "디스크에 아직 안 쓴 변경 (dirty)"),
        ("Writeback", "디스크에 쓰는 중"),
    ] {
        if mi.contains_key(key) {
            let v = g(key);
            let pct = if total > 0 && key != "MemTotal" { format!("  ({:.1}%)", v as f64 / total as f64 * 100.0) } else { String::new() };
            comp.push(pair(label, format!("{}{pct}", human(v))));
        }
    }
    if !comp.is_empty() {
        let mut sec = pairs("메모리 구성", comp);
        sec.note = Some("리눅스는 남는 메모리를 파일 캐시로 씁니다. '쓸 수 있는 양'이 진짜 여유이고, 완전히 빈 양이 적어도 문제가 아닙니다.".into());
        rep.sections.push(sec);
    }
    let mut commit: Vec<(String, String)> = Vec::new();
    if mi.contains_key("CommitLimit") {
        commit.push(pair("커밋 한도", human(g("CommitLimit"))));
        commit.push(pair("약속한 메모리 (Committed_AS)", human(g("Committed_AS"))));
    }
    if g("HugePages_Total") > 0 {
        commit.push(pair("Huge pages", format!("{} 개 (사용 {})", g("HugePages_Total"), g("HugePages_Total").saturating_sub(g("HugePages_Free")))));
    }
    let thp = get("ESS_THP").first().and_then(|l| l.split('[').nth(1)).and_then(|x| x.split(']').next()).map(str::to_string);
    if let Some(t) = thp {
        commit.push(pair("Transparent Huge Pages", t));
    }
    if !commit.is_empty() {
        rep.sections.push(pairs("약속(커밋)·페이지", commit));
    }

    // swap
    let mut swap_used = 0u64;
    let mut swap_total = 0u64;
    let mut rows: Vec<Vec<String>> = Vec::new();
    for l in get("ESS_SWAPS").iter().skip(1) {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() >= 5 {
            let (size, used) = (num(w[2]).unwrap_or(0) * 1024, num(w[3]).unwrap_or(0) * 1024);
            swap_total += size;
            swap_used += used;
            rows.push(vec![w[0].to_string(), w[1].to_string(), human(size), human(used), w[4].to_string()]);
        }
    }
    if rows.is_empty() {
        let mut sec = pairs("스왑", vec![pair("상태", "스왑이 없습니다")]);
        sec.note = Some("스왑이 없으면 메모리가 다 찼을 때 프로그램이 바로 강제 종료됩니다 (OOM). 작은 서버에서는 스왑 파일이나 zram 을 두기도 합니다.".into());
        rep.sections.push(sec);
    } else {
        rep.sections.push(table("스왑", &["장치", "종류", "크기", "사용", "우선순위"], rows));
    }
    let zrows: Vec<Vec<String>> = get("ESS_ZRAM")
        .iter()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 4 && w[0] == "Z").then(|| {
                let (orig, comp) = (num(w[3]).unwrap_or(0), num(w.get(4).copied().unwrap_or("0")).unwrap_or(0));
                vec![w[1].to_string(), human(num(w[2]).unwrap_or(0)), human(orig), human(comp), if comp > 0 { format!("{:.1}배", orig as f64 / comp as f64) } else { "–".into() }]
            })
        })
        .collect();
    if !zrows.is_empty() {
        rep.sections.push(table("zram (압축 메모리)", &["장치", "크기", "원래 데이터", "압축 후", "압축률"], zrows));
    }

    // kernel settings
    let vm: Vec<(String, String)> = get("ESS_VM")
        .iter()
        .filter_map(|l| {
            let (k, v) = l.split_once(' ')?;
            let v = v.trim();
            if v.is_empty() {
                return None;
            }
            let label = match k {
                "swappiness" => "swappiness (높을수록 스왑을 일찍 씀)",
                "overcommit_memory" => "overcommit_memory (0 휴리스틱 · 1 항상 허용 · 2 엄격)",
                "overcommit_ratio" => "overcommit_ratio (%)",
                "vfs_cache_pressure" => "vfs_cache_pressure",
                _ => return None,
            };
            Some(pair(label, v))
        })
        .collect();
    if !vm.is_empty() {
        rep.sections.push(pairs("커널 설정 (/proc/sys/vm)", vm));
    }
    // tmpfs
    let trows: Vec<Vec<String>> = get("ESS_TMPFS")
        .iter()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 6).then(|| vec![w[5..].join(" "), human(num(w[1]).unwrap_or(0)), human(num(w[2]).unwrap_or(0)), w[4].to_string()])
        })
        .filter(|r| r[1] != "0 B")
        .collect();
    if !trows.is_empty() {
        rep.sections.push(table("메모리 위의 파일 시스템 (tmpfs)", &["마운트", "크기", "사용", "사용률"], trows));
    }
    let psi_lines = get("ESS_PSI");
    let (some, full) = (psi(&psi_lines, "some"), psi(&psi_lines, "full"));
    if let Some(s) = some {
        let mut p = vec![pair("메모리 때문에 기다린 비율 (일부)", psi_text(s))];
        if let Some(f) = full {
            p.push(pair("메모리 때문에 전부 멈춘 비율", psi_text(f)));
        }
        rep.sections.push(pairs("압박 (PSI)", p));
    }

    // findings
    let avail = g("MemAvailable");
    if total > 0 {
        let pct = avail as f64 / total as f64 * 100.0;
        if pct < 10.0 {
            rep.findings.push(finding("bad", format!("쓸 수 있는 메모리가 {pct:.0}% 뿐입니다"), format!("전체 {} 중 {} 만 남았습니다. 곧 스왑을 쓰거나 프로그램이 강제 종료될 수 있습니다.", human(total), human(avail))));
        } else if pct < 20.0 {
            rep.findings.push(finding("warn", format!("쓸 수 있는 메모리가 {pct:.0}% 로 줄었습니다"), format!("{} 남았습니다.", human(avail))));
        }
    }
    if swap_total > 0 && swap_used as f64 / swap_total as f64 > 0.5 {
        rep.findings.push(finding("warn", format!("스왑을 {:.0}% 쓰고 있습니다", swap_used as f64 / swap_total as f64 * 100.0), "메모리가 모자라 디스크를 메모리처럼 쓰는 중이라 느려질 수 있습니다."));
    }
    let oom = get("ESS_VMSTAT").iter().find_map(|l| l.strip_prefix("oom_kill ")).and_then(num).unwrap_or(0);
    if oom > 0 {
        rep.findings.push(finding("warn", format!("메모리가 모자라 프로그램이 강제 종료된 적이 {oom}번 있습니다"), "부팅 이후 OOM killer 가 동작한 횟수입니다. 로그에서 'Out of memory' 를 찾아 어떤 프로그램이었는지 확인하세요."));
    }
    if let Some(f) = full {
        if f.1 >= 1.0 {
            rep.findings.push(finding("warn", "메모리 때문에 모든 프로세스가 멈춘 적이 있습니다", format!("최근 1분 동안 {:.1}%.", f.1)));
        }
    }
    let overcommit = get("ESS_VM").iter().find_map(|l| l.strip_prefix("overcommit_memory ")).map(str::trim).map(str::to_string);
    if overcommit.as_deref() == Some("2") && g("CommitLimit") > 0 && g("Committed_AS") > g("CommitLimit") {
        rep.findings.push(finding("bad", "약속한 메모리가 커밋 한도를 넘었습니다", "엄격 모드(overcommit_memory=2)라서 새 프로그램이 메모리를 못 받을 수 있습니다."));
    }
    if rep.findings.is_empty() {
        rep.findings.push(finding("good", "눈에 띄는 문제가 없습니다", ""));
    }
    rep
}

// ---- temperatures ----------------------------------------------------------------------------------

const TEMP_SCRIPT: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
echo ESS_HWMON
for h in /sys/class/hwmon/hwmon*; do
  [ -d "$h" ] || continue
  name=$(cat $h/name 2>/dev/null)
  for t in $h/temp*_input; do
    [ -r "$t" ] || continue
    b=${t%_input}
    echo "T|$name|$(cat ${b}_label 2>/dev/null)|$(cat $t 2>/dev/null)|$(cat ${b}_max 2>/dev/null)|$(cat ${b}_crit 2>/dev/null)"
  done
  for f in $h/fan*_input; do
    [ -r "$f" ] || continue
    echo "F|$name|$(cat ${f%_input}_label 2>/dev/null)|$(cat $f 2>/dev/null)"
  done
done
echo ESS_ZONES
for z in /sys/class/thermal/thermal_zone*; do
  [ -d "$z" ] || continue
  crit=
  for tp in $z/trip_point_*_type; do
    [ -r "$tp" ] && [ "$(cat $tp 2>/dev/null)" = critical ] && crit=$(cat ${tp%_type}_temp 2>/dev/null)
  done
  echo "Z|$(cat $z/type 2>/dev/null)|$(cat $z/temp 2>/dev/null)|$crit"
done
echo ESS_END
"#;

fn deg(milli: &str) -> Option<f64> {
    milli.trim().parse::<i64>().ok().map(|m| m as f64 / 1000.0)
}

pub(crate) fn parse_temp(out: &str) -> DetailReport {
    let b = blocks(out);
    let get = |k: &str| b.get(k).cloned().unwrap_or_default();
    let mut rep = DetailReport { kind: "temp".into(), ..Default::default() };
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut fans: Vec<Vec<String>> = Vec::new();
    let mut hottest = 0.0f64;
    let mut fan_stopped = false;
    let fmt = |v: Option<f64>| v.map_or("–".to_string(), |v| format!("{v:.0}°C"));
    for l in get("ESS_HWMON") {
        let w: Vec<&str> = l.split('|').collect();
        match w.as_slice() {
            ["T", chip, label, input, max, crit] => {
                let Some(cur) = deg(input) else { continue };
                let (max, crit) = (deg(max).filter(|v| *v > 0.0 && *v < 200.0), deg(crit).filter(|v| *v > 0.0 && *v < 200.0));
                hottest = hottest.max(cur);
                let limit = crit.or(max);
                let margin = limit.map_or("–".to_string(), |lim| format!("{:.0}°C", lim - cur));
                let name = if label.is_empty() { chip.to_string() } else { format!("{chip} · {label}") };
                if let Some(c) = crit.filter(|c| cur >= c - 5.0) {
                    rep.findings.push(finding("bad", format!("{name} 이(가) 위험 온도에 가깝습니다 ({cur:.0}°C)"), format!("위험선은 {c:.0}°C 입니다. 팬·먼지·통풍을 확인하고 부하를 줄이세요.")));
                } else if let Some(m) = max.filter(|m| cur >= *m - 5.0) {
                    rep.findings.push(finding("warn", format!("{name} 이(가) 경고 온도에 가깝습니다 ({cur:.0}°C)"), format!("경고선은 {m:.0}°C 입니다.")));
                } else if limit.is_none() && cur >= 85.0 {
                    rep.findings.push(finding("bad", format!("{name} 온도가 높습니다 ({cur:.0}°C)"), "85°C 를 넘으면 대부분의 부품이 속도를 낮추거나 수명이 줄어듭니다."));
                } else if limit.is_none() && cur >= 70.0 {
                    rep.findings.push(finding("warn", format!("{name} 온도가 다소 높습니다 ({cur:.0}°C)"), ""));
                }
                rows.push(vec![name, fmt(Some(cur)), fmt(max), fmt(crit), margin]);
            }
            ["F", chip, label, rpm] => {
                let r = num(rpm).unwrap_or(0);
                if r == 0 {
                    fan_stopped = true;
                }
                fans.push(vec![if label.is_empty() { chip.to_string() } else { format!("{chip} · {label}") }, format!("{r} RPM")]);
            }
            _ => {}
        }
    }
    let mut zrows: Vec<Vec<String>> = Vec::new();
    for l in get("ESS_ZONES") {
        let w: Vec<&str> = l.split('|').collect();
        if let ["Z", ty, temp, crit] = w.as_slice() {
            if let Some(cur) = deg(temp) {
                zrows.push(vec![ty.to_string(), fmt(Some(cur)), fmt(deg(crit).filter(|v| *v > 0.0))]);
            }
        }
    }
    if rows.is_empty() && zrows.is_empty() {
        rep.findings.push(finding("info", "읽을 수 있는 온도 센서가 없습니다", "가상 머신이나 일부 장비는 센서를 보여 주지 않습니다."));
    } else {
        if !rows.is_empty() {
            rep.sections.push(table("센서", &["센서", "현재", "경고선", "위험선", "위험선까지"], rows));
        }
        if !fans.is_empty() {
            rep.sections.push(table("팬", &["팬", "회전 속도"], fans));
        }
        if !zrows.is_empty() {
            rep.sections.push(table("열 구역 (thermal zone)", &["구역", "현재", "위험선"], zrows));
        }
        if fan_stopped && hottest >= 60.0 {
            rep.findings.push(finding("warn", "팬이 멈춰 있는데 온도가 높습니다", format!("가장 뜨거운 곳이 {hottest:.0}°C 입니다. 팬이 고장났거나 이 센서가 실제 팬이 아닐 수 있습니다.")));
        }
        if rep.findings.is_empty() {
            rep.findings.push(finding("good", format!("가장 뜨거운 곳이 {hottest:.0}°C 입니다"), "경고 온도에 가까운 센서는 없습니다."));
        }
    }
    rep
}

// ---- network ---------------------------------------------------------------------------------------

const NET_SCRIPT: &str = r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin"; export PATH
echo ESS_IFACES
for d in /sys/class/net/*; do
  [ -d "$d" ] || continue
  n=${d##*/}; s=$d/statistics
  echo "I|$n|$(cat $d/operstate 2>/dev/null)|$(cat $d/speed 2>/dev/null)|$(cat $d/mtu 2>/dev/null)|$(cat $d/address 2>/dev/null)|$(cat $s/rx_bytes 2>/dev/null)|$(cat $s/tx_bytes 2>/dev/null)|$(cat $s/rx_packets 2>/dev/null)|$(cat $s/tx_packets 2>/dev/null)|$(cat $s/rx_errors 2>/dev/null)|$(cat $s/tx_errors 2>/dev/null)|$(cat $s/rx_dropped 2>/dev/null)|$(cat $s/tx_dropped 2>/dev/null)"
done
echo ESS_ADDR; ip -o addr 2>/dev/null
echo ESS_ROUTE; ip route show default 2>/dev/null; ip -6 route show default 2>/dev/null
echo ESS_DNS; grep -E '^(nameserver|search)' /etc/resolv.conf 2>/dev/null
if command -v ss >/dev/null 2>&1; then
echo ESS_LISTEN; ss -tulnp 2>/dev/null | tail -n +2
echo ESS_STATES; ss -tan 2>/dev/null | tail -n +2 | while read -r st _; do echo "$st"; done | sort | uniq -c | while read -r c st; do echo "$st $c"; done
echo ESS_PEERS; ss -tn state established 2>/dev/null | tail -n +2 | while read -r _ _ _ pl _; do echo "$pl"; done | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -n 10
elif command -v netstat >/dev/null 2>&1; then
# no `ss` (Alpine without iproute2): netstat, written out the way ss would (names as `users:(("sshd",pid=1,fd=0))`)
echo ESS_LISTEN; { netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null; } | while read -r p rq sq l f rest; do
  case "$p" in tcp*) st=LISTEN ;; udp*) st=UNCONN ;; *) continue ;; esac
  case "$p" in *6) l="[${l%:*}]:${l##*:}" ;; esac
  # the last column is PID/Program; tcp lines have the state word in front of it
  case "$rest" in [A-Z]*' '*) rest=${rest#* }; rest=${rest#"${rest%%[! ]*}"} ;; esac
  u=
  case "$rest" in
    [0-9]*/*)
      pid=${rest%%/*}; n=${rest#*/}; n=${n%% *}; n=${n%%/*}; n=${n%:}
      case "$pid" in *[!0-9]*) ;; *) u=" users:((\"$n\",pid=$pid,fd=0))" ;; esac ;;
  esac
  printf '%s %s %s %s %s %s%s\n' "${p%6}" "$st" "$rq" "$sq" "$l" "$f" "$u"
done
echo ESS_STATES; netstat -tan 2>/dev/null | while read -r p _ _ _ _ s _; do
  case "$p" in tcp*) ;; *) continue ;; esac
  case "$s" in
    ESTABLISHED) s=ESTAB ;; FIN_WAIT1) s=FIN-WAIT-1 ;; FIN_WAIT2) s=FIN-WAIT-2 ;;
    *) while :; do case "$s" in *_*) s=${s%%_*}-${s#*_} ;; *) break ;; esac; done ;;
  esac
  echo "$s"
done | sort | uniq -c | while read -r c st; do echo "$st $c"; done
echo ESS_PEERS; netstat -tn 2>/dev/null | while read -r p _ _ _ f s _; do
  case "$p" in tcp*) if [ "$s" = ESTABLISHED ]; then echo "$f"; fi ;; esac
done | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -n 10
fi
echo ESS_END
"#;

pub(crate) fn parse_net(out: &str) -> DetailReport {
    let b = blocks(out);
    let get = |k: &str| b.get(k).cloned().unwrap_or_default();
    let mut rep = DetailReport { kind: "net".into(), ..Default::default() };

    // addresses per interface: `2: eth0    inet 192.168.0.16/24 brd ... scope global eth0`
    let mut addrs: HashMap<String, Vec<String>> = HashMap::new();
    for l in get("ESS_ADDR") {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() >= 4 && (w[2] == "inet" || w[2] == "inet6") {
            let scope_link = w.windows(2).any(|p| p[0] == "scope" && p[1] == "link");
            if !scope_link {
                addrs.entry(w[1].trim_end_matches(':').to_string()).or_default().push(w[3].to_string());
            }
        }
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    for l in get("ESS_IFACES") {
        let w: Vec<&str> = l.split('|').collect();
        if w.len() < 14 || w[0] != "I" {
            continue;
        }
        let n = |i: usize| num(w[i]).unwrap_or(0);
        let (name, state) = (w[1], w[2]);
        let speed = num(w[3]).filter(|s| *s > 0 && *s < 1_000_000).map_or("–".to_string(), |s| format!("{s} Mbps"));
        let (rx_p, tx_p, errs, drops) = (n(8), n(9), n(10) + n(11), n(12) + n(13));
        if name != "lo" && rx_p + tx_p >= 1000 {
            let bad = (errs + drops) as f64 / (rx_p + tx_p) as f64 * 100.0;
            if bad >= 1.0 {
                rep.findings.push(finding("warn", format!("{name} 에서 패킷의 {bad:.1}% 가 오류·버려짐입니다"), format!("오류 {errs}, 버려짐 {drops} (패킷 {}개 중). 케이블·스위치·드라이버 문제이거나 큐가 넘친 것일 수 있습니다.", rx_p + tx_p)));
            }
        }
        rows.push(vec![
            name.to_string(),
            state.to_string(),
            speed,
            addrs.get(name).map(|a| a.join(", ")).unwrap_or_default(),
            w[5].to_string(),
            w[4].to_string(),
            human(n(6)),
            human(n(7)),
            format!("{errs} / {drops}"),
        ]);
    }
    if !rows.is_empty() {
        let mut sec = table("인터페이스", &["이름", "상태", "속도", "주소", "MAC", "MTU", "받은 양 (부팅 이후)", "보낸 양", "오류 / 버려짐"], rows);
        sec.note = Some("누계는 부팅 이후 합계입니다. 지금의 속도는 위쪽 그래프에 나옵니다.".into());
        rep.sections.push(sec);
    }

    // route and DNS
    let mut rd: Vec<(String, String)> = Vec::new();
    for l in get("ESS_ROUTE") {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let Some(i) = w.iter().position(|x| *x == "via") {
            let dev = w.iter().position(|x| *x == "dev").and_then(|j| w.get(j + 1)).copied().unwrap_or("");
            rd.push(pair("기본 게이트웨이", format!("{} ({dev})", w.get(i + 1).copied().unwrap_or(""))));
        }
    }
    let dns: Vec<String> = get("ESS_DNS").iter().filter_map(|l| l.strip_prefix("nameserver ")).map(|s| s.trim().to_string()).collect();
    if !dns.is_empty() {
        rd.push(pair("DNS 서버", dns.join(", ")));
    }
    if let Some(s) = get("ESS_DNS").iter().find_map(|l| l.strip_prefix("search ")) {
        rd.push(pair("검색 도메인", s.trim()));
    }
    if !rd.is_empty() {
        rep.sections.push(pairs("경로와 DNS", rd));
    }

    // connection states
    let mut states: Vec<(String, u64)> = get("ESS_STATES").iter().filter_map(|l| l.split_once(' ')).filter_map(|(k, v)| Some((k.to_string(), num(v)?))).collect();
    states.sort_by_key(|s| std::cmp::Reverse(s.1));
    if !states.is_empty() {
        let syn = states.iter().find(|s| s.0 == "SYN-RECV").map_or(0, |s| s.1);
        if syn >= 100 {
            rep.findings.push(finding("warn", format!("SYN 요청이 {syn}개 대기 중입니다"), "연결을 끝맺지 않는 요청이 많이 쌓여 있습니다. 접속 폭주나 SYN flood 공격일 수 있습니다."));
        }
        rep.sections.push(table("TCP 연결 상태", &["상태", "개수"], states.into_iter().map(|(k, v)| vec![k, v.to_string()]).collect()));
    }

    // listening sockets: `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))`
    let mut lrows: Vec<Vec<String>> = Vec::new();
    let mut open_all = 0usize;
    let mut names_seen = false;
    for l in get("ESS_LISTEN") {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 5 {
            continue;
        }
        let local = w[4];
        let proc_text = l.split_once("users:").map(|x| x.1).unwrap_or("");
        let procs: Vec<String> = proc_text
            .split("((")
            .chain(proc_text.split("),("))
            .filter_map(|p| {
                let name = p.trim_start_matches('(').trim_start_matches('"').split('"').next()?;
                let pid = p.split("pid=").nth(1)?.split(|c: char| !c.is_ascii_digit()).next()?;
                (!name.is_empty()).then(|| format!("{name} ({pid})"))
            })
            .collect::<Vec<_>>();
        let mut procs = procs;
        procs.dedup();
        if !procs.is_empty() {
            names_seen = true;
        }
        let everywhere = local.starts_with("0.0.0.0:") || local.starts_with("*:") || local.starts_with("[::]:");
        if everywhere {
            open_all += 1;
        }
        lrows.push(vec![w[0].to_string(), local.to_string(), if everywhere { "모든 주소".into() } else if local.starts_with("127.") || local.starts_with("[::1]") { "이 서버 안에서만".into() } else { "특정 주소".into() }, procs.join(", ")]);
    }
    lrows.sort_by(|a, b| (a[0].as_str(), port_of(&a[1])).cmp(&(b[0].as_str(), port_of(&b[1]))));
    if !lrows.is_empty() {
        let mut sec = table("열려 있는 포트 (듣고 있는 소켓)", &["종류", "주소:포트", "범위", "프로그램 (PID)"], lrows);
        if !names_seen {
            sec.note = Some("프로그램 이름은 관리자 권한이 있어야 보입니다. 보안 리포트의 '열린 포트'에서 방화벽 규칙과 함께 볼 수 있습니다.".into());
        }
        rep.sections.push(sec);
        rep.findings.push(finding("info", format!("모든 주소에서 받는 포트가 {open_all}개 있습니다"), "방화벽이 막지 않으면 바깥에서 닿을 수 있습니다. 방화벽 메뉴와 보안 리포트에서 확인하세요."));
    }
    let prows: Vec<Vec<String>> = get("ESS_PEERS")
        .iter()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (c, ip) = (w.next()?, w.next()?);
            Some(vec![ip.trim_matches(|c| c == '[' || c == ']').to_string(), c.to_string()])
        })
        .collect();
    if !prows.is_empty() {
        rep.sections.push(table("연결이 많은 상대 (상위 10)", &["상대 주소", "연결 수"], prows));
    }
    if rep.findings.iter().all(|f| f.level == "info") {
        rep.findings.insert(0, finding("good", "눈에 띄는 문제가 없습니다", ""));
    }
    rep
}

fn port_of(addr: &str) -> u32 {
    addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0)
}

// ---- one process -----------------------------------------------------------------------------------

fn process_script(pid: u32) -> String {
    format!(
        r#"LC_ALL=C; LANGUAGE=C; export LC_ALL LANGUAGE
PATH="$PATH:/usr/sbin:/sbin"; export PATH
P={pid}; d=/proc/$P
[ -d "$d" ] || {{ echo ESS_GONE; exit 0; }}
echo ESS_STATUS; grep -E '^(Name|State|PPid|Uid|Threads|VmRSS|VmSwap|VmPeak|voluntary_ctxt_switches|nonvoluntary_ctxt_switches):' $d/status 2>/dev/null
echo ESS_USER; uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' $d/status 2>/dev/null); while IFS=: read -r un _ uu _; do [ "$uu" = "$uid" ] && {{ echo "$un"; break; }}; done < /etc/passwd 2>/dev/null
echo ESS_CMD; tr '\0' ' ' < $d/cmdline 2>/dev/null; echo
echo ESS_EXE; readlink $d/exe 2>/dev/null
echo ESS_CWD; readlink $d/cwd 2>/dev/null
echo ESS_STAT; cat $d/stat 2>/dev/null
echo ESS_UPTIME; cat /proc/uptime 2>/dev/null
echo ESS_CLK; getconf CLK_TCK 2>/dev/null
echo ESS_FDCOUNT; ls $d/fd 2>/dev/null | wc -l
echo ESS_FDS; ls -l $d/fd 2>/dev/null | tail -n +2 | sed 's/.* //' | head -n 25
echo ESS_PARENTS
pp=$(sed -n 's/^PPid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' $d/status 2>/dev/null); n=0
while [ -n "$pp" ] && [ "$pp" -gt 0 ] && [ $n -lt 8 ]; do echo "$pp $(cat /proc/$pp/comm 2>/dev/null)"; pp=$(sed -n 's/^PPid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' /proc/$pp/status 2>/dev/null); n=$((n+1)); done
echo ESS_CHILDREN; {{ ps -e -o pid= -o ppid= -o comm= 2>/dev/null || ps -o pid= -o ppid= -o comm= 2>/dev/null; }} | while read -r cp pp2 cc _; do [ "$pp2" = "$P" ] && echo "$cp $cc"; done | head -n 20
echo ESS_NET; if command -v ss >/dev/null 2>&1; then ss -tunap 2>/dev/null | grep "pid=$P," | head -n 30; else netstat -tunap 2>/dev/null | while read -r p rq sq l f st rest; do
  case " $st $rest" in *" $P/"*) ;; *) continue ;; esac
  case "$p" in tcp*) ;; *) st=UNCONN ;; esac
  echo "${{p%6}} $st $rq $sq $l $f"
done | head -n 30; fi
echo ESS_END
"#
    )
}

fn secs_text(s: u64) -> String {
    let (d, h, m) = (s / 86400, (s % 86400) / 3600, (s % 3600) / 60);
    if d > 0 {
        format!("{d}일 {h}시간")
    } else if h > 0 {
        format!("{h}시간 {m}분")
    } else {
        format!("{m}분 {}초", s % 60)
    }
}

pub(crate) fn parse_process(out: &str, pid: u32) -> Result<DetailReport> {
    if out.lines().any(|l| l.trim() == "ESS_GONE") {
        return Err(Error::Invalid(format!("프로세스 {pid} 은(는) 이미 끝났습니다")));
    }
    let b = blocks(out);
    let get = |k: &str| b.get(k).cloned().unwrap_or_default();
    let mut rep = DetailReport { kind: "process".into(), ..Default::default() };
    let status: HashMap<String, String> = get("ESS_STATUS").iter().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    let st = |k: &str| status.get(k).cloned().unwrap_or_default();
    let kb = |k: &str| status.get(k).and_then(|v| v.split_whitespace().next()).and_then(num).map(|n| human(n * 1024));

    // /proc/PID/stat: "pid (comm) S ppid ..." — fields after the closing parenthesis
    let stat = get("ESS_STAT").first().map(|s| s.to_string()).unwrap_or_default();
    let after: Vec<&str> = stat.rsplit_once(')').map(|x| x.1.split_whitespace().collect()).unwrap_or_default();
    let field = |n: usize| after.get(n - 3).copied(); // field numbers as in proc(5): state is 3
    let clk = get("ESS_CLK").first().and_then(|l| num(l)).filter(|c| *c > 0).unwrap_or(100);
    let uptime = get("ESS_UPTIME").first().and_then(|l| l.split_whitespace().next()).and_then(|x| x.parse::<f64>().ok());
    let age = match (field(22).and_then(num), uptime) {
        (Some(start), Some(up)) => Some((up - start as f64 / clk as f64).max(0.0) as u64),
        _ => None,
    };
    let user = get("ESS_USER").first().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let uid = st("Uid").split_whitespace().next().unwrap_or("").to_string();
    let first = |k: &str| get(k).first().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let mut basic = vec![pair("PID", pid.to_string()), pair("이름", st("Name")), pair("상태", st("State"))];
    basic.push(pair("사용자", match &user { Some(u) => format!("{u} (UID {uid})"), None => format!("UID {uid}") }));
    basic.push(pair("부모 PID", st("PPid")));
    basic.push(pair("스레드", st("Threads")));
    if let Some(a) = age {
        basic.push(pair("실행된 지", secs_text(a)));
    }
    if let Some(n) = field(19) {
        basic.push(pair("nice (우선순위, 낮을수록 먼저)", n));
    }
    if let Some(e) = first("ESS_EXE") {
        basic.push(pair("실행 파일", e));
    }
    if let Some(c) = first("ESS_CWD") {
        basic.push(pair("작업 폴더", c));
    }
    if let Some(c) = first("ESS_CMD") {
        basic.push(pair("명령줄", c));
    }
    rep.sections.push(pairs("기본 정보", basic));

    let mut mem: Vec<(String, String)> = Vec::new();
    for (k, label) in [("VmRSS", "실제 쓰는 메모리 (RSS)"), ("VmPeak", "가장 많이 잡았던 가상 메모리"), ("VmSwap", "스왑으로 밀려난 양")] {
        if let Some(v) = kb(k) {
            mem.push(pair(label, v));
        }
    }
    for (k, label) in [("voluntary_ctxt_switches", "자발적 컨텍스트 스위치"), ("nonvoluntary_ctxt_switches", "강제 컨텍스트 스위치")] {
        if !st(k).is_empty() {
            mem.push(pair(label, st(k)));
        }
    }
    if !mem.is_empty() {
        rep.sections.push(pairs("메모리와 스케줄링", mem));
    }

    let parents: Vec<String> = get("ESS_PARENTS").iter().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if !parents.is_empty() {
        let mut sec = DetailSection { title: "부모 프로세스 (위로 올라가며)".into(), ..Default::default() };
        sec.lines = parents.iter().map(|p| match p.split_once(' ') { Some((pid, name)) => format!("{name}  (PID {pid})"), None => p.clone() }).collect();
        rep.sections.push(sec);
    }
    let children: Vec<Vec<String>> = get("ESS_CHILDREN")
        .iter()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            Some(vec![w.next()?.to_string(), w.next()?.to_string()])
        })
        .collect();
    if !children.is_empty() {
        rep.sections.push(table("자식 프로세스", &["PID", "이름"], children));
    }

    let nfd = get("ESS_FDCOUNT").first().and_then(|l| num(l)).unwrap_or(0);
    let fds: Vec<String> = get("ESS_FDS").iter().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if nfd > 0 || !fds.is_empty() {
        let mut sec = DetailSection { title: format!("열려 있는 파일·소켓 ({nfd}개)"), lines: fds, ..Default::default() };
        if nfd > 25 {
            sec.note = Some("처음 25개만 보여 줍니다.".into());
        }
        rep.sections.push(sec);
    } else {
        let mut sec = pairs("열려 있는 파일·소켓", vec![pair("상태", "읽을 수 없습니다")]);
        sec.note = Some("다른 사용자의 프로세스는 관리자 권한이 있어야 열린 파일을 볼 수 있습니다.".into());
        rep.sections.push(sec);
    }
    let net: Vec<Vec<String>> = get("ESS_NET")
        .iter()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 6).then(|| vec![w[0].to_string(), w[1].to_string(), w[4].to_string(), w[5].to_string()])
        })
        .collect();
    if !net.is_empty() {
        rep.sections.push(table("네트워크 연결", &["종류", "상태", "내 쪽", "상대 쪽"], net));
    }

    if let Some(rss) = status.get("VmSwap").and_then(|v| v.split_whitespace().next()).and_then(num) {
        if rss > 100 * 1024 {
            rep.findings.push(finding("warn", format!("메모리 {} 가 스왑으로 밀려나 있습니다", human(rss * 1024)), "이 프로세스가 느린 이유일 수 있습니다."));
        }
    }
    if st("State").starts_with('Z') {
        rep.findings.push(finding("warn", "좀비 프로세스입니다", "이미 끝났지만 부모가 종료 상태를 거두지 않았습니다. 부모 프로세스를 확인하세요."));
    }
    if st("State").starts_with('D') {
        rep.findings.push(finding("info", "디스크·네트워크 입출력을 기다리는 중입니다 (D 상태)", "오래 이 상태로 남아 있으면 저장 장치나 네트워크 파일 시스템 문제일 수 있습니다."));
    }
    Ok(rep)
}

// ---- running ---------------------------------------------------------------------------------------

/// Read the detail of `kind` (`cpu`, `mem`, `temp` or `net`) from a server.
pub async fn server_detail(server: &Server, key: &KeyEntry, via: &[Hop], kind: &str, timeouts: Timeouts) -> Result<DetailReport> {
    let (script, parse): (&str, fn(&str) -> DetailReport) = match kind {
        "cpu" => (CPU_SCRIPT, parse_cpu),
        "mem" => (MEM_SCRIPT, parse_mem),
        "temp" => (TEMP_SCRIPT, parse_temp),
        "net" => (NET_SCRIPT, parse_net),
        _ => return Err(Error::Invalid("unknown detail kind".into())),
    };
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r = run(&h, "sh -s", lf(script).as_bytes(), Duration::from_secs(30).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(parse(&r?.stdout))
}

/// Read what `/proc/<pid>` tells about one process.
pub async fn process_detail(server: &Server, key: &KeyEntry, via: &[Hop], pid: u32, timeouts: Timeouts) -> Result<DetailReport> {
    if pid == 0 || pid > 4_194_304 {
        return Err(Error::Invalid("bad process id".into()));
    }
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let r = run(&h, "sh -s", lf(&process_script(pid)).as_bytes(), Duration::from_secs(30).max(timeouts.command)).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    parse_process(&r?.stdout, pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No `ss`, no GNU `ps`: the listening ports, the state counts and the children still come out.
    #[cfg(unix)]
    #[test]
    fn network_and_children_are_read_with_busybox_tools() {
        let Some(tools) = crate::testsh::busybox_tools("detail") else {
            eprintln!("busybox not installed: skipped");
            return;
        };
        let _ = std::fs::remove_file(tools.join("ss"));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_server_side, _) = listener.accept().unwrap();

        // a minimal image may not have awk: any call of it would empty these sections
        let out = crate::testsh::run_script(&tools, &format!("awk() {{ return 127; }}\n{NET_SCRIPT}"));
        let listen = crate::testsh::section(&out, "ESS_LISTEN");
        assert!(listen.iter().any(|l| l.starts_with("tcp LISTEN") && l.contains(&format!("127.0.0.1:{port} "))), "{out}");
        let states = crate::testsh::section(&out, "ESS_STATES");
        assert!(states.iter().any(|l| l.starts_with("ESTAB ")), "{states:?}");
        let peers = crate::testsh::section(&out, "ESS_PEERS");
        assert!(peers.iter().any(|l| l.contains("127.0.0.1")), "{peers:?}");
        let rep = parse_net(&out);
        assert!(rep.sections.iter().any(|s| s.title.starts_with("열려 있는 포트")));

        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let out = crate::testsh::run_script(&tools, &process_script(std::process::id()));
        let kids = crate::testsh::section(&out, "ESS_CHILDREN");
        let _ = child.kill();
        let _ = child.wait();
        assert!(kids.iter().any(|l| l.split_whitespace().next() == Some(&child.id().to_string())), "{kids:?}");
        let _ = std::fs::remove_dir_all(tools.parent().unwrap());
    }

    /// The netstat fallback on fixed netstat output: names, IPv6 addresses and state names as `ss` writes them.
    #[cfg(unix)]
    #[test]
    fn netstat_lines_are_written_the_way_ss_would() {
        let Some(tools) = crate::testsh::busybox_tools("netstat") else { return };
        let _ = std::fs::remove_file(tools.join("ss"));
        // (a function, not a file on PATH: busybox's shell would run its own netstat instead)
        let fake = "awk() { return 127; }\n\
            netstat() {\n\
            echo 'Active Internet connections (servers and established)'\n\
            echo 'Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name'\n\
            echo 'tcp        0    128 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd: /usr/sb'\n\
            echo 'tcp6       0      0 :::80                   :::*                    LISTEN      -'\n\
            echo 'tcp        0      0 10.0.0.1:22             10.0.0.9:50000          ESTABLISHED 900/sshd'\n\
            echo 'tcp        0      0 10.0.0.1:22             10.0.0.9:50001          FIN_WAIT2   -'\n\
            echo 'tcp        0      0 10.0.0.1:22             10.0.0.8:50002          TIME_WAIT   -'\n\
            echo 'udp        0      0 0.0.0.0:68              0.0.0.0:*                           700/dhclient'\n\
            }\n";

        let out = crate::testsh::run_script(&tools, &format!("{fake}{NET_SCRIPT}"));
        let listen = crate::testsh::section(&out, "ESS_LISTEN");
        assert!(listen.contains(&"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=0))".to_string()), "{listen:?}");
        assert!(listen.contains(&"tcp LISTEN 0 0 [::]:80 :::*".to_string()), "{listen:?}");
        assert!(listen.contains(&"udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:((\"dhclient\",pid=700,fd=0))".to_string()), "{listen:?}");
        let mut states = crate::testsh::section(&out, "ESS_STATES");
        states.sort();
        assert_eq!(states, ["ESTAB 1", "FIN-WAIT-2 1", "LISTEN 2", "TIME-WAIT 1"]);
        let peers: Vec<String> = crate::testsh::section(&out, "ESS_PEERS").iter().map(|l| l.trim().to_string()).collect();
        assert_eq!(peers, ["1 10.0.0.9"]);
        // the connections of one process (it has to be one that exists, so this test's own)
        let me = std::process::id();
        let out = crate::testsh::run_script(&tools, &format!("{}{}", fake.replace("812/", &format!("{me}/")), process_script(me)));
        assert_eq!(crate::testsh::section(&out, "ESS_NET"), ["tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"], "{out}");
        let _ = std::fs::remove_dir_all(tools.parent().unwrap());
    }

    fn sec<'a>(r: &'a DetailReport, title: &str) -> &'a DetailSection {
        r.sections.iter().find(|s| s.title == title).unwrap_or_else(|| panic!("no section {title}: {:?}", r.sections.iter().map(|s| &s.title).collect::<Vec<_>>()))
    }
    fn val<'a>(s: &'a DetailSection, k: &str) -> &'a str {
        &s.pairs.iter().find(|p| p.0 == k).unwrap_or_else(|| panic!("no pair {k}")).1
    }

    #[test]
    fn cpu_detail_reads_model_load_pressure_and_clocks() {
        let out = "ESS_LSCPU\nArchitecture:                         x86_64\nCPU(s):                               4\nModel name:                           Intel(R) N100\nThread(s) per core:                   1\nCPU max MHz:                          3400.0000\nESS_CPUINFO\nESS_LOADAVG\n6.50 3.00 1.00 3/345 9999\nESS_STAT\nctxt 123456\nprocesses 777\nprocs_running 3\nprocs_blocked 1\nESS_PSI\nsome avg10=30.00 avg60=25.00 avg300=5.00 total=1\nESS_FREQ\nF 1 1800000 3400000 powersave\nF 0 3400000 3400000 powersave\nESS_THROTTLE\n2\nESS_END\n";
        let r = parse_cpu(out);
        let p = sec(&r, "프로세서");
        assert_eq!(val(p, "모델"), "Intel(R) N100");
        assert_eq!(val(p, "논리 CPU"), "4");
        let l = sec(&r, "부하와 스케줄러");
        assert_eq!(val(l, "부하 평균 (1·5·15분)"), "6.50 · 3.00 · 1.00");
        assert_eq!(val(l, "코어 1개당 부하 (1분)"), "1.62");
        assert_eq!(val(l, "실행 중 / 전체 스레드"), "3 / 345");
        assert_eq!(val(l, "컨텍스트 스위치 (부팅 이후 누계)"), "123456");
        let c = sec(&r, "코어별 클럭");
        assert_eq!(c.rows[0], ["0", "3400", "3400", "powersave"], "sorted by core");
        let levels: Vec<&str> = r.findings.iter().map(|f| f.level.as_str()).collect();
        assert_eq!(levels, ["warn", "bad", "warn"], "{:?}", r.findings); // load>1, PSI>=20, throttled
        assert!(parse_cpu("ESS_LOADAVG\n0.10 0.10 0.10 1/100 5\nESS_CPUINFO\ncpu MHz : 1000\nESS_END\n").findings[0].level == "good");
    }

    const MEM: &str = "ESS_MEMINFO\nMemTotal:        8000000 kB\nMemFree:          200000 kB\nMemAvailable:     600000 kB\nBuffers:           10000 kB\nCached:           500000 kB\nAnonPages:       6000000 kB\nShmem:            100000 kB\nSwapTotal:       1000000 kB\nCommitLimit:     5000000 kB\nCommitted_AS:    6000000 kB\nHugePages_Total:       0\nESS_SWAPS\nFilename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swapfile                               file\t\t1000000\t\t800000\t\t-2\nESS_PSI\nsome avg10=1.00 avg60=2.00 avg300=1.00 total=1\nfull avg10=1.00 avg60=1.50 avg300=0.50 total=1\nESS_VMSTAT\noom_kill 3\nESS_VM\nswappiness 60\novercommit_memory 2\novercommit_ratio 50\nvfs_cache_pressure \nESS_THP\nalways [madvise] never\nESS_TMPFS\ntmpfs 4000000000 1000000 3999000000 1% /dev/shm\ntmpfs 0 0 0 - /sys/fs/cgroup\nESS_ZRAM\nESS_END\n";

    #[test]
    fn memory_detail_explains_the_numbers_and_flags_trouble() {
        let r = parse_mem(MEM);
        let c = sec(&r, "메모리 구성");
        assert!(val(c, "쓸 수 있는 양 (캐시 포함)").starts_with("585.9 MiB"), "{}", val(c, "쓸 수 있는 양 (캐시 포함)"));
        assert_eq!(sec(&r, "스왑").rows[0], ["/swapfile", "file", "976.6 MiB", "781.2 MiB", "-2"]);
        assert_eq!(sec(&r, "약속(커밋)·페이지").pairs.last().unwrap().1, "madvise");
        assert_eq!(sec(&r, "메모리 위의 파일 시스템 (tmpfs)").rows.len(), 1, "empty tmpfs hidden");
        assert!(sec(&r, "커널 설정 (/proc/sys/vm)").pairs.iter().all(|p| !p.0.starts_with("vfs")), "empty value skipped");
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("8% 뿐")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("스왑을 80%")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("강제 종료된 적이 3번")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("커밋 한도")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("모든 프로세스가 멈춘")), "{titles:?}");
        assert!(parse_mem("ESS_MEMINFO\nMemTotal: 1000 kB\nMemAvailable: 900 kB\nESS_SWAPS\nESS_END\n").sections.iter().any(|s| s.title == "스왑" && s.pairs[0].1.contains("없습니다")));
    }

    #[test]
    fn temperature_detail_uses_the_limits_the_sensor_reports() {
        let out = "ESS_HWMON\nT|coretemp|Package id 0|96000|100000|105000\nT|nvme|Composite|41000|84850|84850\nT|acpitz||50000||\nF|nct6775|fan1|0\nF|nct6775|fan2|1200\nESS_ZONES\nZ|x86_pkg_temp|96000|\nESS_END\n";
        let r = parse_temp(out);
        let s = sec(&r, "센서");
        assert_eq!(s.rows[0], ["coretemp · Package id 0", "96°C", "100°C", "105°C", "9°C"]);
        assert_eq!(s.rows[2][0], "acpitz");
        assert!(r.findings.iter().any(|f| f.level == "warn" && f.title.contains("경고 온도에 가깝")), "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.title.contains("팬이 멈춰")), "{:?}", r.findings);
        assert_eq!(sec(&r, "팬").rows.len(), 2);
        let crit = parse_temp("ESS_HWMON\nT|coretemp||101000|100000|105000\nESS_END\n");
        assert_eq!(crit.findings[0].level, "bad");
        let none = parse_temp("ESS_HWMON\nESS_ZONES\nESS_END\n");
        assert_eq!(none.findings[0].level, "info");
        let ok = parse_temp("ESS_HWMON\nT|coretemp||45000|100000|105000\nESS_END\n");
        assert_eq!(ok.findings[0].level, "good");
    }

    #[test]
    fn network_detail_lists_interfaces_listeners_and_peers() {
        let out = "ESS_IFACES\nI|lo|unknown||65536|00:00:00:00:00:00|1000|1000|10|10|0|0|0|0\nI|eth0|up|1000|1500|aa:bb:cc:dd:ee:ff|5000000000|1000000|900000|800000|0|0|30000|50\nESS_ADDR\n1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 192.168.0.16/24 brd 192.168.0.255 scope global eth0\n2: eth0    inet6 fe80::1/64 scope link \nESS_ROUTE\ndefault via 192.168.0.1 dev eth0 proto dhcp\nESS_DNS\nnameserver 192.168.0.1\nsearch lan\nESS_LISTEN\ntcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\ntcp   LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*\nudp   UNCONN 0 0 *:5353 *:*\nESS_STATES\nESTAB 12\nSYN-RECV 150\nLISTEN 3\nESS_PEERS\n      8 10.0.0.5\n      2 [2001:db8::1]\nESS_END\n";
        let r = parse_net(out);
        let i = sec(&r, "인터페이스");
        assert_eq!(i.rows[1][0], "eth0");
        assert_eq!(i.rows[1][3], "192.168.0.16/24", "link-local address left out");
        assert_eq!(i.rows[1][6], "4.7 GiB");
        assert_eq!(i.rows[1][8], "0 / 30050");
        let rd = sec(&r, "경로와 DNS");
        assert_eq!(val(rd, "기본 게이트웨이"), "192.168.0.1 (eth0)");
        assert_eq!(val(rd, "DNS 서버"), "192.168.0.1");
        let l = sec(&r, "열려 있는 포트 (듣고 있는 소켓)");
        assert_eq!(l.rows[0], ["tcp", "0.0.0.0:22", "모든 주소", "sshd (812)"]);
        assert_eq!(l.rows[1][2], "이 서버 안에서만");
        assert_eq!(l.rows[2][0], "udp");
        assert!(l.note.is_none(), "names were visible");
        assert_eq!(sec(&r, "연결이 많은 상대 (상위 10)").rows[1][0], "2001:db8::1");
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("eth0 에서 패킷의") ), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("SYN 요청이 150")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("모든 주소에서 받는 포트가 2개")), "{titles:?}");
        assert!(sec(&parse_net("ESS_LISTEN\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nESS_END\n"), "열려 있는 포트 (듣고 있는 소켓)").note.is_some(), "no names without root");
    }

    #[test]
    fn process_detail_reads_proc_and_rejects_gone_ones() {
        let stat = "812 (my app) S 1 812 812 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 4 0 1000 123456 789 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 1 0 0 0 0 0";
        let out = format!("ESS_STATUS\nName:\tmy app\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nThreads:\t4\nVmRSS:\t   20480 kB\nVmSwap:\t  204800 kB\nvoluntary_ctxt_switches:\t10\nESS_USER\nhhok\nESS_CMD\n/usr/bin/my app --flag \nESS_EXE\n/usr/bin/my\nESS_CWD\n/home/hhok\nESS_STAT\n{stat}\nESS_UPTIME\n5000.50 100.0\nESS_CLK\n100\nESS_FDCOUNT\n30\nESS_FDS\nsocket:[123]\n/var/log/x.log\nESS_PARENTS\n1 systemd\nESS_CHILDREN\n 900 worker\nESS_NET\ntcp ESTAB 0 0 10.0.0.2:5000 10.0.0.9:443 users:((\"my\",pid=812,fd=5))\nESS_END\n");
        let r = parse_process(&out, 812).unwrap();
        let b = sec(&r, "기본 정보");
        assert_eq!(val(b, "사용자"), "hhok (UID 1000)");
        assert_eq!(val(b, "실행된 지"), "1시간 23분", "uptime 5000.5s - start 1000 ticks/100");
        assert_eq!(val(b, "nice (우선순위, 낮을수록 먼저)"), "0");
        assert_eq!(val(b, "명령줄"), "/usr/bin/my app --flag");
        assert_eq!(val(sec(&r, "메모리와 스케줄링"), "실제 쓰는 메모리 (RSS)"), "20.0 MiB");
        assert_eq!(sec(&r, "열려 있는 파일·소켓 (30개)").note.as_deref(), Some("처음 25개만 보여 줍니다."));
        assert_eq!(sec(&r, "자식 프로세스").rows[0], ["900", "worker"]);
        assert_eq!(sec(&r, "네트워크 연결").rows[0][3], "10.0.0.9:443");
        assert!(r.findings.iter().any(|f| f.title.contains("스왑으로 밀려나")));
        assert!(parse_process("ESS_GONE\n", 5).is_err());
    }
}
