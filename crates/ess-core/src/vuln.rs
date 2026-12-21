//! 🛡 취약점 조회: which installed packages of a server have a known vulnerability, according to the distribution's own
//! security notices (OSV.dev). Everything here is pure: reading the package list a server printed, building the
//! questions, and understanding the answers. The one place that talks to the internet lives in the app, behind the
//! closed-network gate, so this part can be tested with captured text.
//!
//! What is asked is only `package name + version + distribution`: no server name, address or account.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// One installed package, as the vulnerability database wants it: Debian and Ubuntu name the SOURCE package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pkg {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Deb,
    Rpm,
    Apk,
}

/// The distribution of a server in the database's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub ecosystem: String,
    pub family: Family,
    /// For the screen: "Ubuntu 22.04".
    pub label: String,
}

pub const SUPPORTED: &str = "Debian, Ubuntu, Rocky Linux, AlmaLinux, Alpine, RHEL·CentOS·Oracle Linux(참고용), eLxr, Pop!_OS";

/// `/etc/os-release` values → what to ask for. `Err` is a sentence for the screen.
pub fn target(id: &str, version_id: &str) -> Result<Target, String> {
    let id = id.trim().trim_matches('"').to_ascii_lowercase();
    let ver = version_id.trim().trim_matches('"');
    let major = ver.split('.').next().unwrap_or("");
    let need = |ok: bool| if ok { Ok(()) } else { Err(format!("이 서버의 배포판 버전({ver})을 알 수 없어 조회하지 못했습니다.")) };
    match id.as_str() {
        "ubuntu" => {
            need(ver.split('.').count() == 2 && ver.split('.').all(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()))?;
            let (yy, mm) = ver.split_once('.').unwrap_or(("", ""));
            // long-term releases are the April ones of even years
            let lts = mm == "04" && yy.parse::<u32>().is_ok_and(|y| y % 2 == 0);
            Ok(Target { ecosystem: if lts { format!("Ubuntu:{ver}:LTS") } else { format!("Ubuntu:{ver}") }, family: Family::Deb, label: format!("Ubuntu {ver}") })
        }
        "debian" => {
            need(!major.is_empty() && major.chars().all(|c| c.is_ascii_digit()))?;
            Ok(Target { ecosystem: format!("Debian:{major}"), family: Family::Deb, label: format!("Debian {major}") })
        }
        "rocky" => {
            need(!major.is_empty() && major.chars().all(|c| c.is_ascii_digit()))?;
            Ok(Target { ecosystem: format!("Rocky Linux:{major}"), family: Family::Rpm, label: format!("Rocky Linux {major}") })
        }
        "almalinux" => {
            need(!major.is_empty() && major.chars().all(|c| c.is_ascii_digit()))?;
            Ok(Target { ecosystem: format!("AlmaLinux:{major}"), family: Family::Rpm, label: format!("AlmaLinux {major}") })
        }
        "alpine" => {
            let mm: Vec<&str> = ver.split('.').collect();
            need(mm.len() >= 2 && mm[0].chars().all(|c| c.is_ascii_digit()) && mm[1].chars().all(|c| c.is_ascii_digit()))?;
            Ok(Target { ecosystem: format!("Alpine:v{}.{}", mm[0], mm[1]), family: Family::Apk, label: format!("Alpine {}.{}", mm[0], mm[1]) })
        }
        // Debian and Ubuntu spin-offs whose version number is the parent's own: asked about as the parent
        "elxr" | "raspbian" => {
            need(!major.is_empty() && major.chars().all(|c| c.is_ascii_digit()))?;
            let name = if id == "elxr" { "eLxr" } else { "Raspbian" };
            Ok(Target { ecosystem: format!("Debian:{major}"), family: Family::Deb, label: format!("{name} {major} (Debian {major} 공지 기준)") })
        }
        "pop" => {
            need(ver.split('.').count() == 2 && ver.split('.').all(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()))?;
            let (yy, mm) = ver.split_once('.').unwrap_or(("", ""));
            let lts = mm == "04" && yy.parse::<u32>().is_ok_and(|y| y % 2 == 0);
            Ok(Target { ecosystem: if lts { format!("Ubuntu:{ver}:LTS") } else { format!("Ubuntu:{ver}") }, family: Family::Deb, label: format!("Pop!_OS {ver} (Ubuntu {ver} 공지 기준)") })
        }
        // RHEL and its relatives take their fixes from Red Hat's: AlmaLinux republishes those notices per major version,
        // so they are the closest public list. Version 7 and older have none, and an empty answer must not look like "clean".
        "rhel" | "centos" | "ol" => {
            need(!major.is_empty() && major.chars().all(|c| c.is_ascii_digit()))?;
            if major.parse::<u32>().unwrap_or(0) < 8 {
                return Err(format!("{id} {major} 은(는) 공개된 보안 공지 목록이 없어 조회하지 못했습니다. (지원이 끝난 버전입니다. 서버에서 `yum updateinfo list security` 로 직접 확인하세요.)"));
            }
            let name = match id.as_str() { "rhel" => "RHEL", "centos" => "CentOS", _ => "Oracle Linux" };
            Ok(Target { ecosystem: format!("AlmaLinux:{major}"), family: Family::Rpm, label: format!("{name} {ver} (AlmaLinux {major} 공지 기준 · 참고용)") })
        }
        "amzn" => Err("Amazon Linux 는 조회에 쓰는 공개 데이터(OSV)에 올라와 있지 않아 이 화면에서는 조회하지 못합니다. 서버에서 `dnf updateinfo list security`(AL2023) 또는 `yum updateinfo list security`(AL2) 로 확인하세요.".to_string()),
        "fedora" => Err(format!("fedora 는 아직 조회하지 않습니다. (지원: {SUPPORTED})")),
        "" => Err(format!("서버의 배포판을 알 수 없어 조회하지 못했습니다. (지원: {SUPPORTED})")),
        other => Err(format!("{other} 은(는) 조회 대상이 아닙니다. (지원: {SUPPORTED})")),
    }
}

/// Compare two version strings the way people read them: runs of digits as numbers, the rest as text. Close to what
/// dpkg, rpm and apk do for the versions seen in security notices; used to pick the newest of several, nothing more.
pub fn loose_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn chunks(s: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in s.chars() {
            let d = c.is_ascii_digit();
            if !c.is_ascii_alphanumeric() {
                out.push((false, String::new())); // a separator ends the run
                continue;
            }
            match out.last_mut() {
                Some((kind, text)) if *kind == d && !text.is_empty() => text.push(c),
                _ => out.push((d, c.to_string())),
            }
        }
        out.retain(|(_, t)| !t.is_empty());
        out
    }
    let (x, y) = (chunks(a), chunks(b));
    for i in 0..x.len().max(y.len()) {
        match (x.get(i), y.get(i)) {
            (Some((da, ta)), Some((db, tb))) => {
                let o = if *da && *db {
                    let (na, nb) = (ta.trim_start_matches('0'), tb.trim_start_matches('0'));
                    na.len().cmp(&nb.len()).then_with(|| na.cmp(nb))
                } else if da != db {
                    // a number outranks a word ("1.0" is newer than "1.0rc1" is not decided here, only stable order)
                    if *da { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Less }
                } else {
                    ta.cmp(tb)
                };
                if o != std::cmp::Ordering::Equal {
                    return o;
                }
            }
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (None, None) => {}
        }
    }
    std::cmp::Ordering::Equal
}

/// Several versions of one package may be installed (old kernels): only the newest is asked about.
fn newest_each(items: Vec<Pkg>) -> Vec<Pkg> {
    let mut best: BTreeMap<String, String> = BTreeMap::new();
    for p in items {
        match best.get(&p.name) {
            Some(v) if loose_cmp(v, &p.version) != std::cmp::Ordering::Less => {}
            _ => {
                best.insert(p.name, p.version);
            }
        }
    }
    best.into_iter().map(|(name, version)| Pkg { name, version }).collect()
}

/// `dpkg-query -W -f='${Package}\t${Version}\t${Source}\t${db:Status-Abbrev}\n'`
pub fn parse_dpkg(text: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 4 || !f[3].trim_start().starts_with("ii") {
            continue;
        }
        let (name, version, source) = (f[0].trim(), f[1].trim(), f[2].trim());
        if name.is_empty() || version.is_empty() {
            continue;
        }
        // "Source: glibc (2.35-0ubuntu3.1)" names the source and, when it differs from the package's, its version
        let (sname, sver) = match source.split_once(' ') {
            Some((n, rest)) => (n, rest.trim().trim_start_matches('(').trim_end_matches(')').trim()),
            None if !source.is_empty() => (source, ""),
            None => (name, ""),
        };
        v.push(Pkg { name: sname.to_string(), version: if sver.is_empty() { version.to_string() } else { sver.to_string() } });
    }
    newest_each(v)
}

/// `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'`
pub fn parse_rpm(text: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in text.lines() {
        let Some((name, ver)) = l.split_once('\t') else { continue };
        let (name, ver) = (name.trim(), ver.trim());
        // gpg-pubkey and friends are not programs
        if name.is_empty() || ver.is_empty() || name == "gpg-pubkey" || ver.starts_with("(none)") {
            continue;
        }
        v.push(Pkg { name: name.to_string(), version: ver.to_string() });
    }
    newest_each(v)
}

/// `apk list --installed`: `openssl-3.1.4-r0 x86_64 {openssl} (Apache-2.0) [installed]` (the `{…}` is the origin).
pub fn parse_apk(text: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in text.lines() {
        let Some(first) = l.split_whitespace().next() else { continue };
        let origin = l.split_once('{').and_then(|(_, r)| r.split_once('}')).map(|(o, _)| o.trim().to_string());
        // name-version-rN: the version starts at the last "-<digit>" before the "-r" release
        let Some(rpos) = first.rfind("-r") else { continue };
        let head = &first[..rpos];
        let Some(vpos) = head.rfind('-') else { continue };
        let (name, version) = (&first[..vpos], &first[vpos + 1..]);
        if name.is_empty() || !version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        v.push(Pkg { name: origin.filter(|o| !o.is_empty()).unwrap_or_else(|| name.to_string()), version: version.to_string() });
    }
    newest_each(v)
}

pub fn parse_packages(family: Family, text: &str) -> Vec<Pkg> {
    match family {
        Family::Deb => parse_dpkg(text),
        Family::Rpm => parse_rpm(text),
        Family::Apk => parse_apk(text),
    }
}

// ---------------------------------------------------------------- questions

/// The body of one `querybatch` call (at most 1000 packages).
pub fn batch_body(ecosystem: &str, pkgs: &[Pkg]) -> Value {
    json!({ "queries": pkgs.iter().map(|p| json!({ "package": { "name": p.name, "ecosystem": ecosystem }, "version": p.version })).collect::<Vec<_>>() })
}

/// Which packages of a `querybatch` answer have something (by position in the question).
pub fn batch_hits(resp: &Value) -> Vec<usize> {
    resp.get("results")
        .and_then(Value::as_array)
        .map(|rs| rs.iter().enumerate().filter(|(_, r)| r.get("vulns").and_then(Value::as_array).is_some_and(|v| !v.is_empty())).map(|(i, _)| i).collect())
        .unwrap_or_default()
}

pub fn query_body(ecosystem: &str, p: &Pkg, page_token: Option<&str>) -> Value {
    let mut b = json!({ "package": { "name": p.name, "ecosystem": ecosystem }, "version": p.version });
    if let Some(t) = page_token {
        b["page_token"] = json!(t);
    }
    b
}

// ---------------------------------------------------------------- answers

/// One known vulnerability of one installed package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// The record's id (`UBUNTU-CVE-…`, `DSA-…`, `ALSA-…`).
    pub id: String,
    /// CVE numbers it covers (may be empty for notices without one).
    pub cves: Vec<String>,
    pub package: String,
    pub installed: String,
    /// The version that has the fix in this distribution; `None` = no fix released yet.
    pub fixed: Option<String>,
    /// CVSS base score when the record carries a v3 vector.
    pub score: Option<f32>,
    /// `critical`, `high`, `medium`, `low` or `unknown`.
    pub grade: String,
    pub vector: Option<String>,
    pub summary: String,
    pub published: Option<String>,
    pub url: Option<String>,
    /// What the distribution itself says about a vulnerability it has not fixed: `open` (acknowledged, fix pending),
    /// `wait` (not assessed yet) or `skip` (judged not worth fixing). Empty = not recorded (older reports).
    #[serde(default)]
    pub verdict: String,
}

/// CVSS v3.x base score from a vector like `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
pub fn cvss3_score(vector: &str) -> Option<f32> {
    if !(vector.starts_with("CVSS:3.0/") || vector.starts_with("CVSS:3.1/")) {
        return None;
    }
    let m: BTreeMap<&str, &str> = vector.split('/').skip(1).filter_map(|p| p.split_once(':')).collect();
    let scope_changed = match *m.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *m.get("AV")? { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => return None };
    let ac = match *m.get("AC")? { "L" => 0.77, "H" => 0.44, _ => return None };
    let pr = match (*m.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? { "N" => 0.85, "R" => 0.62, _ => return None };
    let cia = |k: &str| -> Option<f64> { Some(match *m.get(k)? { "H" => 0.56, "L" => 0.22, "N" => 0.0, _ => return None }) };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope_changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if scope_changed { (1.08 * (impact + expl)).min(10.0) } else { (impact + expl).min(10.0) };
    // "round up" of CVSS 3.1: to one decimal, without floating point surprises
    let n = (raw * 100_000.0).round() as i64;
    let up = if n % 10_000 == 0 { n as f64 / 100_000.0 } else { ((n / 10_000) + 1) as f64 / 10.0 };
    Some(up as f32)
}

pub fn grade_of_score(s: f32) -> &'static str {
    if s >= 9.0 {
        "critical"
    } else if s >= 7.0 {
        "high"
    } else if s >= 4.0 {
        "medium"
    } else {
        "low"
    }
}

/// A distribution's own word for the severity ("Important", "unimportant", "negligible"…).
fn grade_of_word(w: &str) -> Option<&'static str> {
    match w.trim().to_ascii_lowercase().as_str() {
        "critical" => Some("critical"),
        "high" | "important" => Some("high"),
        "medium" | "moderate" => Some("medium"),
        "low" | "negligible" | "unimportant" | "minor" => Some("low"),
        _ => None,
    }
}

fn str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn is_cve(s: &str) -> bool {
    let mut it = s.split('-');
    it.next() == Some("CVE") && it.next().is_some_and(|y| y.len() == 4 && y.chars().all(|c| c.is_ascii_digit())) && it.next().is_some_and(|n| n.len() >= 4 && n.chars().all(|c| c.is_ascii_digit())) && it.next().is_none()
}

fn cves_of(v: &Value) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    if let Some(id) = v.get("id").and_then(Value::as_str) {
        // UBUNTU-CVE-2024-1234, DEBIAN-CVE-2024-1234
        if let Some(pos) = id.find("CVE-") {
            if is_cve(&id[pos..]) {
                set.insert(id[pos..].to_string());
            }
        }
    }
    for key in ["upstream", "aliases", "related"] {
        for s in str_list(v, key) {
            if is_cve(&s) {
                set.insert(s);
            }
        }
    }
    set.into_iter().collect()
}

/// The fix for this package in this distribution: of the fixes the record lists, the lowest one above the installed version.
fn fixed_version(v: &Value, ecosystem: &str, pkg: &Pkg) -> Option<String> {
    let mut all: Vec<String> = Vec::new();
    for a in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let p = a.get("package");
        if p.and_then(|p| p.get("name")).and_then(Value::as_str) != Some(pkg.name.as_str()) || p.and_then(|p| p.get("ecosystem")).and_then(Value::as_str) != Some(ecosystem) {
            continue;
        }
        for r in a.get("ranges").and_then(Value::as_array).into_iter().flatten() {
            for e in r.get("events").and_then(Value::as_array).into_iter().flatten() {
                if let Some(f) = e.get("fixed").and_then(Value::as_str) {
                    all.push(f.to_string());
                }
            }
        }
    }
    let above: Vec<&String> = all.iter().filter(|f| loose_cmp(f, &pkg.version) == std::cmp::Ordering::Greater).collect();
    let pool: Vec<&String> = if above.is_empty() { all.iter().collect() } else { above };
    pool.into_iter().min_by(|a, b| loose_cmp(a, b)).map(|f| f.strip_prefix("0:").unwrap_or(f).to_string())
}

fn grade_and_score(v: &Value, ecosystem: &str, pkg: &Pkg) -> (Option<f32>, String, Option<String>) {
    let mut best: Option<(f32, String)> = None;
    let mut word: Option<&'static str> = None;
    for s in v.get("severity").and_then(Value::as_array).into_iter().flatten() {
        let (ty, score) = (s.get("type").and_then(Value::as_str).unwrap_or(""), s.get("score").and_then(Value::as_str).unwrap_or(""));
        if ty == "CVSS_V3" {
            if let Some(sc) = cvss3_score(score) {
                if best.as_ref().map_or(true, |(b, _)| sc > *b) {
                    best = Some((sc, score.to_string()));
                }
            }
        } else if !ty.starts_with("CVSS") {
            word = word.or_else(|| grade_of_word(score));
        }
    }
    if let Some((sc, vec)) = best {
        return (Some(sc), grade_of_score(sc).to_string(), Some(vec));
    }
    if let Some(w) = word {
        return (None, w.to_string(), None);
    }
    // Debian: urgency of the package entry; Red Hat family: "Moderate: openssl security update"
    for a in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let p = a.get("package");
        if p.and_then(|p| p.get("name")).and_then(Value::as_str) == Some(pkg.name.as_str()) && p.and_then(|p| p.get("ecosystem")).and_then(Value::as_str) == Some(ecosystem) {
            if let Some(g) = a.get("ecosystem_specific").and_then(|e| e.get("urgency")).and_then(Value::as_str).and_then(grade_of_word) {
                return (None, g.to_string(), None);
            }
        }
    }
    if let Some(g) = v.get("summary").and_then(Value::as_str).and_then(|s| s.split(':').next()).and_then(grade_of_word) {
        return (None, g.to_string(), None);
    }
    (None, "unknown".to_string(), None)
}

/// The distribution's own word for how it treats an unfixed vulnerability (Debian `urgency`, Ubuntu `priority`…).
fn vendor_word(v: &Value, ecosystem: &str, pkg: &Pkg) -> Option<String> {
    let mut words: Vec<String> = Vec::new();
    for a in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let p = a.get("package");
        if p.and_then(|p| p.get("name")).and_then(Value::as_str) == Some(pkg.name.as_str()) && p.and_then(|p| p.get("ecosystem")).and_then(Value::as_str) == Some(ecosystem) {
            for k in ["urgency", "priority"] {
                if let Some(w) = a.get("ecosystem_specific").and_then(|e| e.get(k)).and_then(Value::as_str) {
                    words.push(w.to_string());
                }
            }
        }
    }
    for s in v.get("severity").and_then(Value::as_array).into_iter().flatten() {
        let ty = s.get("type").and_then(Value::as_str).unwrap_or("");
        if !ty.starts_with("CVSS") {
            if let Some(w) = s.get("score").and_then(Value::as_str) {
                words.push(w.to_string());
            }
        }
    }
    words.into_iter().map(|w| w.trim().to_ascii_lowercase()).find(|w| !w.is_empty())
}

/// One scale for every distribution: `open` / `wait` / `skip` from the distribution's word (see [`Finding::verdict`]).
fn verdict_of(word: Option<&str>) -> &'static str {
    match word {
        Some("unimportant" | "negligible") => "skip",
        None | Some("not yet assigned" | "untriaged" | "unknown" | "undetermined" | "needs-triage") => "wait",
        Some(_) => "open",
    }
}

fn cut(s: &str, max: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        one
    } else {
        format!("{}…", one.chars().take(max).collect::<String>())
    }
}

/// The findings of one `query` answer for one package.
pub fn findings_from(resp: &Value, ecosystem: &str, pkg: &Pkg) -> Vec<Finding> {
    let mut out = Vec::new();
    for v in resp.get("vulns").and_then(Value::as_array).into_iter().flatten() {
        let Some(id) = v.get("id").and_then(Value::as_str) else { continue };
        let (score, grade, vector) = grade_and_score(v, ecosystem, pkg);
        let verdict = verdict_of(vendor_word(v, ecosystem, pkg).as_deref()).to_string();
        let summary = v.get("summary").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).or_else(|| v.get("details").and_then(Value::as_str)).map(|s| cut(s, 240)).unwrap_or_default();
        let url = v
            .get("references")
            .and_then(Value::as_array)
            .and_then(|r| r.iter().find(|x| x.get("type").and_then(Value::as_str) == Some("ADVISORY")).or_else(|| r.first()))
            .and_then(|x| x.get("url").and_then(Value::as_str))
            .filter(|u| u.starts_with("https://"))
            .map(str::to_string);
        out.push(Finding {
            id: id.to_string(),
            cves: cves_of(v),
            package: pkg.name.clone(),
            installed: pkg.version.clone(),
            fixed: fixed_version(v, ecosystem, pkg),
            score,
            grade,
            vector,
            summary,
            published: v.get("published").and_then(Value::as_str).map(|s| s.chars().take(10).collect()),
            url,
            verdict,
        });
    }
    out
}

/// Severity for a finding that came without one, from the upstream CVE's own record (`GET /v1/vulns/CVE-…`).
/// Keeps the worst of the CVEs it covers.
pub fn severity_from_cve_record(rec: &Value) -> Option<(Option<f32>, String, Option<String>)> {
    let none = Pkg { name: String::new(), version: String::new() };
    let (score, grade, vector) = grade_and_score(rec, "", &none);
    if grade == "unknown" { None } else { Some((score, grade, vector)) }
}

/// Take the worse of two severities (by grade, then score).
pub fn worse(a: &(Option<f32>, String, Option<String>), b: &(Option<f32>, String, Option<String>)) -> bool {
    (grade_rank(&b.1), (b.0.unwrap_or(-1.0) * 10.0) as i32) > (grade_rank(&a.1), (a.0.unwrap_or(-1.0) * 10.0) as i32)
}

pub fn next_page(resp: &Value) -> Option<String> {
    resp.get("next_page_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string)
}

fn grade_rank(g: &str) -> u8 {
    match g {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Patched ones first (they are what the screen lists, and what survives the size cap), then most serious: by grade, score, name.
pub fn sort_findings(f: &mut [Finding]) {
    f.sort_by(|a, b| {
        let (sa, sb) = (a.score.unwrap_or(-1.0), b.score.unwrap_or(-1.0));
        b.fixed.is_some().cmp(&a.fixed.is_some())
            .then(grade_rank(&b.grade)
            .cmp(&grade_rank(&a.grade)))
            .then(sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.id.cmp(&b.id))
    });
}

// ---------------------------------------------------------------- what is kept

/// The result of one check of one server (kept encrypted in the vault so it can be looked at again without asking).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VulnReport {
    pub id: String,
    pub server_id: String,
    pub server_name: String,
    /// Unix seconds.
    pub at: u64,
    /// "Ubuntu 22.04".
    pub os: String,
    /// Packages read from the server / packages asked about.
    pub installed: usize,
    pub asked: usize,
    pub findings: Vec<Finding>,
    /// More findings than are kept.
    #[serde(default)]
    pub cut: bool,
}

/// Findings kept per report, and reports kept per server / in all.
pub const FINDINGS_MAX: usize = 1500;
pub const REPORTS_PER_SERVER: usize = 5;
pub const REPORTS_MAX: usize = 60;

/// One vulnerability of one package, with the notices that describe it merged (a CVE is often listed both by its own
/// record and by the security notice that fixed it: that is one item, not two).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VulnItem {
    /// The CVE number, or the notice's own id when it covers no CVE.
    pub cve: String,
    pub ids: Vec<String>,
    pub fixed: Option<String>,
    pub score: Option<f32>,
    pub grade: String,
    pub vector: Option<String>,
    pub summary: String,
    pub published: Option<String>,
    pub url: Option<String>,
    /// Not in the previous report.
    pub new: bool,
    /// One scale for every distribution: `fix` (a patched version exists: update), `open` (no patch, the distribution
    /// acknowledges it), `wait` (the distribution has not assessed it yet) or `skip` (the distribution judges it not worth fixing).
    pub state: String,
}

/// One row of the screen: a package with everything known about it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PkgGroup {
    pub package: String,
    pub installed: String,
    /// The version that fixes everything that has a fix (the highest of them); `None` = nothing is fixed yet.
    pub fixed: Option<String>,
    /// How many of its vulnerabilities have no fix yet.
    pub unfixed: usize,
    /// Worst of the items that need attention (`fix` and `open`); `unknown` when there are none.
    pub score: Option<f32>,
    pub grade: String,
    pub count: usize,
    pub new: usize,
    /// How many items are in each state (see [`VulnItem::state`]).
    pub fix: usize,
    pub open: usize,
    pub wait: usize,
    pub skip: usize,
    pub items: Vec<VulnItem>,
}

/// What a report shows: the report (without its raw findings), the packages with their vulnerabilities, what changed
/// since the report before, and a short history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VulnView {
    pub report: Option<VulnReport>,
    pub groups: Vec<PkgGroup>,
    /// Vulnerabilities that have a patch (not packages): what the screen counts.
    pub total: usize,
    /// Vulnerabilities without a patch yet, listed apart (not counted in `total`).
    pub unpatched: usize,
    /// When the report before it was made (0 = there is none).
    pub prev_at: u64,
    pub new_count: usize,
    /// How many of the previous report's vulnerabilities are gone now.
    pub resolved: usize,
    pub history: Vec<VulnPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VulnPoint {
    pub at: u64,
    pub total: usize,
    pub critical: usize,
    pub high: usize,
}

fn state_of(fixed: &Option<String>, verdict: &str) -> &'static str {
    if fixed.is_some() {
        "fix"
    } else {
        match verdict {
            "open" => "open",
            "skip" => "skip",
            _ => "wait", // not assessed, or an older report that did not record it
        }
    }
}

fn state_rank(s: &str) -> u8 {
    match s {
        "fix" => 3,
        "open" => 2,
        "wait" => 1,
        _ => 0,
    }
}

/// Items that are counted and compared between reports: the ones a patch exists for. The rest are listed apart.
fn counts(state: &str) -> bool {
    state == "fix"
}

/// `(package, installed, item)` for every vulnerability, notices merged per CVE.
fn items_of(findings: &[Finding]) -> Vec<(String, String, VulnItem)> {
    // the most specific notice (fewest CVEs) speaks first, so a bundle notice does not lend its score to every CVE it lists
    let mut order: Vec<&Finding> = findings.iter().collect();
    order.sort_by_key(|f| f.cves.len());
    let mut out: BTreeMap<(String, String), (String, VulnItem)> = BTreeMap::new();
    for f in order {
        let keys: Vec<String> = if f.cves.is_empty() { vec![f.id.clone()] } else { f.cves.clone() };
        for k in keys {
            match out.get_mut(&(f.package.clone(), k.clone())) {
                Some((_, it)) => {
                    if !it.ids.contains(&f.id) {
                        it.ids.push(f.id.clone());
                    }
                    if it.fixed.is_none() {
                        it.fixed = f.fixed.clone();
                    }
                    // notices of one CVE may disagree: the most serious reading stands
                    let st = state_of(&f.fixed, &f.verdict);
                    if state_rank(st) > state_rank(&it.state) {
                        it.state = st.to_string();
                    }
                    if it.score.is_none() && f.score.is_some() {
                        it.score = f.score;
                        it.grade = f.grade.clone();
                        it.vector = f.vector.clone();
                    } else if it.grade == "unknown" && f.grade != "unknown" && it.score.is_none() {
                        it.grade = f.grade.clone();
                    }
                    if it.summary.is_empty() {
                        it.summary = f.summary.clone();
                    }
                    if it.url.is_none() {
                        it.url = f.url.clone();
                    }
                    if it.published.is_none() {
                        it.published = f.published.clone();
                    }
                }
                None => {
                    out.insert(
                        (f.package.clone(), k.clone()),
                        (f.installed.clone(), VulnItem { cve: k, ids: vec![f.id.clone()], fixed: f.fixed.clone(), score: f.score, grade: f.grade.clone(), vector: f.vector.clone(), summary: f.summary.clone(), published: f.published.clone(), url: f.url.clone(), new: false, state: state_of(&f.fixed, &f.verdict).to_string() }),
                    );
                }
            }
        }
    }
    out.into_iter().map(|((p, _), (inst, it))| (p, inst, it)).collect()
}

fn item_key(package: &str, it: &VulnItem) -> String {
    format!("{package}|{}", it.cve)
}

fn group(items: Vec<(String, String, VulnItem)>) -> Vec<PkgGroup> {
    let mut by: BTreeMap<String, PkgGroup> = BTreeMap::new();
    for (package, installed, it) in items {
        let g = by.entry(package.clone()).or_insert_with(|| PkgGroup { package, installed, fixed: None, unfixed: 0, score: None, grade: "unknown".into(), count: 0, new: 0, fix: 0, open: 0, wait: 0, skip: 0, items: vec![] });
        g.count += 1;
        g.new += it.new as usize;
        match &it.fixed {
            None => g.unfixed += 1,
            Some(f) if g.fixed.as_ref().map_or(true, |c| loose_cmp(f, c) == std::cmp::Ordering::Greater) => g.fixed = Some(f.clone()),
            Some(_) => {}
        }
        match it.state.as_str() {
            "fix" => g.fix += 1,
            "open" => g.open += 1,
            "wait" => g.wait += 1,
            _ => g.skip += 1,
        }
        // the row's grade is about what needs attention, not about entries the distribution has not judged or has dismissed
        if counts(&it.state) && (grade_rank(&it.grade), (it.score.unwrap_or(-1.0) * 10.0) as i32) > (grade_rank(&g.grade), (g.score.unwrap_or(-1.0) * 10.0) as i32) {
            g.grade = it.grade.clone();
            g.score = it.score;
        }
        g.items.push(it);
    }
    let mut v: Vec<PkgGroup> = by.into_values().collect();
    for g in &mut v {
        g.items.sort_by(|a, b| {
            state_rank(&b.state).cmp(&state_rank(&a.state)).then(grade_rank(&b.grade).cmp(&grade_rank(&a.grade))).then((b.score.unwrap_or(-1.0)).partial_cmp(&a.score.unwrap_or(-1.0)).unwrap_or(std::cmp::Ordering::Equal)).then_with(|| a.cve.cmp(&b.cve))
        });
    }
    v.sort_by(|a, b| {
        grade_rank(&b.grade).cmp(&grade_rank(&a.grade)).then((b.score.unwrap_or(-1.0)).partial_cmp(&a.score.unwrap_or(-1.0)).unwrap_or(std::cmp::Ordering::Equal)).then_with(|| a.package.cmp(&b.package))
    });
    v
}

/// The view of one server: its newest report compared with the one before.
pub fn view_of(mut reports: Vec<VulnReport>) -> VulnView {
    reports.sort_by_key(|r| r.at);
    let keys = |r: &VulnReport| -> BTreeSet<String> { items_of(&r.findings).iter().filter(|x| counts(&x.2.state)).map(|(p, _, it)| item_key(p, it)).collect() };
    let history = reports
        .iter()
        .map(|r| {
            let it = items_of(&r.findings);
            VulnPoint { at: r.at, total: it.iter().filter(|x| counts(&x.2.state)).count(), critical: it.iter().filter(|x| counts(&x.2.state) && x.2.grade == "critical").count(), high: it.iter().filter(|x| counts(&x.2.state) && x.2.grade == "high").count() }
        })
        .collect();
    let Some(mut last) = reports.pop() else { return VulnView::default() };
    let before = reports.pop().map(|p| (p.at, keys(&p)));
    let mut items = items_of(&last.findings);
    let now: BTreeSet<String> = items.iter().filter(|x| counts(&x.2.state)).map(|(p, _, it)| item_key(p, it)).collect();
    let (mut prev_at, mut new_count, mut resolved) = (0, 0, 0);
    if let Some((at, b)) = &before {
        prev_at = *at;
        resolved = b.difference(&now).count();
        for (p, _, it) in items.iter_mut().filter(|x| counts(&x.2.state)) {
            it.new = !b.contains(&item_key(p, it));
            new_count += it.new as usize;
        }
    }
    let total = items.iter().filter(|x| counts(&x.2.state)).count();
    // `wait` (the distribution has not assessed it): public but left alone, so it is neither listed nor counted
    items.retain(|x| x.2.state != "wait");
    let unpatched = items.len() - total;
    last.findings = Vec::new(); // the screen gets the grouped form
    VulnView { report: Some(last), groups: group(items), total, unpatched, prev_at, new_count, resolved, history }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distributions_map_to_the_databases_names() {
        assert_eq!(target("ubuntu", "22.04").unwrap().ecosystem, "Ubuntu:22.04:LTS");
        assert_eq!(target("ubuntu", "24.04").unwrap().ecosystem, "Ubuntu:24.04:LTS");
        assert_eq!(target("ubuntu", "23.10").unwrap().ecosystem, "Ubuntu:23.10");
        assert_eq!(target("ubuntu", "21.04").unwrap().ecosystem, "Ubuntu:21.04", "April of an odd year is not long-term");
        assert_eq!(target("debian", "12").unwrap().ecosystem, "Debian:12");
        assert_eq!(target("rocky", "8.9").unwrap().ecosystem, "Rocky Linux:8");
        assert_eq!(target("almalinux", "9.3").unwrap().ecosystem, "AlmaLinux:9");
        assert_eq!(target("alpine", "3.18.4").unwrap().ecosystem, "Alpine:v3.18");
        let r = target("rhel", "8.9").unwrap();
        assert_eq!((r.ecosystem.as_str(), r.family), ("AlmaLinux:8", Family::Rpm));
        assert_eq!(target("centos", "9").unwrap().ecosystem, "AlmaLinux:9", "CentOS Stream says only its major version");
        assert_eq!(target("ol", "9.2").unwrap().ecosystem, "AlmaLinux:9");
        assert!(target("centos", "7").unwrap_err().contains("조회하지 못했습니다"), "no list for 7: an empty answer would look clean");
        assert_eq!(target("elxr", "12").unwrap().ecosystem, "Debian:12");
        assert_eq!(target("pop", "22.04").unwrap().ecosystem, "Ubuntu:22.04:LTS");
        assert!(target("amzn", "2023").unwrap_err().contains("Amazon Linux"));
        assert!(target("fedora", "40").unwrap_err().contains("조회하지 않습니다"));
        assert!(target("arch", "").unwrap_err().contains("조회 대상이 아닙니다"));
        assert!(target("debian", "").is_err(), "no version (testing/sid) is not guessed");
    }

    #[test]
    fn dpkg_output_becomes_source_packages_and_keeps_the_newest_version() {
        let text = "libssl3\t3.0.2-0ubuntu1.10\topenssl\tii \n\
                    openssl\t3.0.2-0ubuntu1.10\t\tii \n\
                    libc6\t2.35-0ubuntu3.4\tglibc (2.35-0ubuntu3.4)\tii \n\
                    libc-bin\t2.35-0ubuntu3.4\tglibc\tii \n\
                    linux-image-5.15.0-91-generic\t5.15.0-91.101\tlinux-signed (5.15.0-91.101)\tii \n\
                    linux-image-5.15.0-100-generic\t5.15.0-100.110\tlinux-signed (5.15.0-100.110)\tii \n\
                    oldpkg\t1.0\t\trc \n";
        let p = parse_dpkg(text);
        let get = |n: &str| p.iter().find(|x| x.name == n).map(|x| x.version.clone());
        assert_eq!(get("openssl").as_deref(), Some("3.0.2-0ubuntu1.10"), "the source name, not libssl3");
        assert_eq!(get("glibc").as_deref(), Some("2.35-0ubuntu3.4"));
        assert_eq!(get("linux-signed").as_deref(), Some("5.15.0-100.110"), "old kernels are left out");
        assert!(get("libssl3").is_none() && get("oldpkg").is_none(), "removed (rc) packages are not installed");
    }

    #[test]
    fn rpm_and_apk_output() {
        let r = parse_rpm("openssl-libs\t1:3.0.7-24.el9\nbash\t0:5.1.8-6.el9\ngpg-pubkey\t0:abc-def\n");
        assert_eq!(r.len(), 2);
        assert!(r.iter().any(|p| p.name == "openssl-libs" && p.version == "1:3.0.7-24.el9"));
        let a = parse_apk("libssl3-3.1.4-r0 x86_64 {openssl} (Apache-2.0) [installed]\nbusybox-1.36.1-r5 x86_64 {busybox} (GPL-2.0-only) [installed]\nmusl-utils-1.2.4-r2 x86_64 {musl} (MIT) [installed]\n");
        assert!(a.iter().any(|p| p.name == "openssl" && p.version == "3.1.4-r0"), "{a:?}");
        assert!(a.iter().any(|p| p.name == "busybox" && p.version == "1.36.1-r5"));
        assert!(a.iter().any(|p| p.name == "musl" && p.version == "1.2.4-r2"));
    }

    #[test]
    fn cvss3_scores_match_the_specification() {
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), Some(7.5));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), Some(5.9));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        assert_eq!(cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), Some(7.8));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), None, "v4 is not computed here");
        assert_eq!(cvss3_score("nonsense"), None);
        assert_eq!(grade_of_score(9.8), "critical");
        assert_eq!(grade_of_score(7.0), "high");
        assert_eq!(grade_of_score(5.9), "medium");
        assert_eq!(grade_of_score(3.1), "low");
    }

    #[test]
    fn versions_compare_like_people_read_them() {
        use std::cmp::Ordering::*;
        assert_eq!(loose_cmp("3.0.2-0ubuntu1.9", "3.0.2-0ubuntu1.10"), Less);
        assert_eq!(loose_cmp("1:3.0.7-24.el9", "1:3.0.7-25.el9_3"), Less);
        assert_eq!(loose_cmp("5.15.0-100.110", "5.15.0-91.101"), Greater);
        assert_eq!(loose_cmp("1.2", "1.2"), Equal);
    }

    fn ubuntu_record() -> Value {
        json!({
          "vulns": [{
            "id": "UBUNTU-CVE-2022-40735",
            "details": "The Diffie-Hellman Key Agreement Protocol allows use of long exponents.",
            "published": "2022-11-14T23:15:00Z",
            "related": ["USN-6854-1"],
            "upstream": ["CVE-2022-40735"],
            "references": [{"type": "REPORT", "url": "https://ubuntu.com/security/CVE-2022-40735"}, {"type": "ADVISORY", "url": "https://ubuntu.com/security/notices/USN-6854-1"}],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "source": "NVD"}, {"type": "Ubuntu", "score": "medium", "source": "SELF"}],
            "affected": [
              {"package": {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.2-0ubuntu1.16"}]}]},
              {"package": {"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3"}]}]}
            ]
          }]
        })
    }

    #[test]
    fn a_ubuntu_notice_gives_cve_score_grade_and_the_fix_for_this_release() {
        let p = Pkg { name: "openssl".into(), version: "3.0.2-0ubuntu1.10".into() };
        let f = findings_from(&ubuntu_record(), "Ubuntu:22.04:LTS", &p);
        assert_eq!(f.len(), 1);
        let x = &f[0];
        assert_eq!(x.cves, vec!["CVE-2022-40735"]);
        assert_eq!((x.score, x.grade.as_str()), (Some(7.5), "high"));
        assert_eq!(x.fixed.as_deref(), Some("3.0.2-0ubuntu1.16"), "the fix of THIS release, not of 24.04");
        assert_eq!(x.published.as_deref(), Some("2022-11-14"));
        assert_eq!(x.url.as_deref(), Some("https://ubuntu.com/security/notices/USN-6854-1"));
    }

    #[test]
    fn grades_come_from_the_distributions_own_words_when_there_is_no_vector() {
        let p = Pkg { name: "openssl".into(), version: "1:3.0.7-24.el9".into() };
        let alma = json!({"vulns": [{"id": "ALSA-2024:0310", "summary": "Moderate: openssl security update", "upstream": ["CVE-2023-5363"], "references": [],
            "affected": [{"package": {"name": "openssl", "ecosystem": "AlmaLinux:9"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-25.el9_3"}]}]}]}]});
        let f = findings_from(&alma, "AlmaLinux:9", &p);
        assert_eq!((f[0].score, f[0].grade.as_str()), (None, "medium"));
        assert_eq!(f[0].fixed.as_deref(), Some("1:3.0.7-25.el9_3"));
        let deb = json!({"vulns": [{"id": "DEBIAN-CVE-2007-2243", "details": "x", "upstream": ["CVE-2007-2243"],
            "affected": [{"package": {"name": "openssh", "ecosystem": "Debian:12"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}], "ecosystem_specific": {"urgency": "unimportant"}}]}]});
        let q = Pkg { name: "openssh".into(), version: "1:9.2p1-2+deb12u2".into() };
        let f = findings_from(&deb, "Debian:12", &q);
        assert_eq!((f[0].grade.as_str(), f[0].fixed.clone()), ("low", None), "no fix released yet");
        let none = json!({"vulns": [{"id": "X-1", "affected": []}]});
        assert_eq!(findings_from(&none, "Debian:12", &q)[0].grade, "unknown");
    }

    #[test]
    fn the_view_has_one_row_per_package_with_notices_merged_per_cve() {
        let f = |p: &str, id: &str, cves: &[&str], g: &str, score: Option<f32>, fixed: Option<&str>| Finding { id: id.into(), cves: cves.iter().map(|c| c.to_string()).collect(), package: p.into(), installed: "1.0".into(), fixed: fixed.map(str::to_string), score, grade: g.into(), vector: None, summary: String::new(), published: None, url: None, verdict: "open".into() };
        let r = |at: u64, v: Vec<Finding>| VulnReport { id: at.to_string(), server_id: "s".into(), server_name: "n".into(), at, os: "x".into(), installed: 10, asked: 10, findings: v, cut: false };
        // openssl: two CVEs, each listed by its own record and by the notice that fixed both (which carries a higher score)
        let cur = vec![
            f("openssl", "UBUNTU-CVE-1", &["CVE-2024-0001"], "medium", Some(5.3), Some("1.2")),
            f("openssl", "UBUNTU-CVE-2", &["CVE-2024-0002"], "high", Some(7.5), Some("1.3")),
            f("openssl", "USN-1", &["CVE-2024-0001", "CVE-2024-0002"], "critical", Some(9.8), Some("1.3")),
            f("zlib", "UBUNTU-CVE-3", &["CVE-2024-0003"], "low", Some(3.1), None),
        ];
        let prev = vec![f("openssl", "UBUNTU-CVE-1", &["CVE-2024-0001"], "medium", Some(5.3), Some("1.2")), f("gone", "X-1", &["CVE-2020-0001"], "low", Some(2.0), None)];
        let v = view_of(vec![r(20, cur), r(10, prev)]);
        assert_eq!(v.groups.len(), 2, "one row per package");
        let o = &v.groups[0];
        assert_eq!((o.package.as_str(), o.count, o.new, o.unfixed), ("openssl", 2, 1, 0), "two CVEs, not four records");
        assert_eq!((o.grade.as_str(), o.score), ("high", Some(7.5)), "the package's own CVEs decide, not the bundle notice's score");
        assert_eq!(o.fixed.as_deref(), Some("1.3"), "the one version that fixes all of them");
        assert!(o.items.iter().find(|i| i.cve == "CVE-2024-0001").unwrap().ids.contains(&"USN-1".to_string()));
        let z = &v.groups[1];
        assert_eq!((z.package.as_str(), z.fixed.clone(), z.unfixed), ("zlib", None, 1));
        assert_eq!((v.total, v.unpatched, v.prev_at, v.new_count, v.resolved), (2, 1, 10, 1, 0), "only vulnerabilities with a patch are counted and compared; zlib (no patch) is listed apart");
        assert!(v.report.as_ref().unwrap().findings.is_empty());
        assert_eq!(v.history.iter().map(|p| (p.at, p.total)).collect::<Vec<_>>(), vec![(10, 1), (20, 2)]);
        assert_eq!(view_of(vec![]), VulnView::default());
        let one = view_of(vec![r(5, vec![f("a", "1", &["CVE-2020-1"], "low", None, None)])]);
        assert!(one.prev_at == 0 && one.new_count == 0 && one.groups[0].new == 0, "the first report has nothing to compare with");
    }

    #[test]
    fn rocky_and_alpine_records_are_read_like_the_others() {
        // Rocky: the notice lists a fix for each stream; the one above the installed version is meant. The word in the summary grades it.
        let p = Pkg { name: "openssl".into(), version: "1:1.1.1k-9.el8".into() };
        let rocky = json!({"vulns": [{"id": "RLSA-2024:1234", "summary": "Important: openssl security update", "upstream": ["CVE-2024-0001", "CVE-2024-0002"], "references": [],
            "affected": [{"package": {"name": "openssl", "ecosystem": "Rocky Linux:8"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:1.1.1k-8.el8_9"}, {"fixed": "1:1.1.1k-12.el8_9"}, {"fixed": "1:1.1.1k-14.el8_9"}]}]}]}]});
        let f = findings_from(&rocky, "Rocky Linux:8", &p);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].grade.as_str(), f[0].score), ("high", None));
        assert_eq!(f[0].cves, vec!["CVE-2024-0001", "CVE-2024-0002"]);
        assert_eq!(f[0].fixed.as_deref(), Some("1:1.1.1k-12.el8_9"), "the lowest fix above what is installed");
        assert_eq!(state_of(&f[0].fixed, &f[0].verdict), "fix");

        // Alpine: the record is the CVE itself, with a vector; versions end in -rN
        let q = Pkg { name: "curl".into(), version: "8.4.0-r0".into() };
        let alpine = json!({"vulns": [{"id": "CVE-2024-2398", "summary": "curl: HTTP/2 push headers memory leak", "aliases": [], "references": [],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
            "affected": [{"package": {"name": "curl", "ecosystem": "Alpine:v3.18"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.7.1-r0"}]}]}]}]});
        let f = findings_from(&alpine, "Alpine:v3.18", &q);
        assert_eq!(f[0].cves, vec!["CVE-2024-2398"]);
        assert_eq!((f[0].score, f[0].grade.as_str()), (Some(7.5), "high"));
        assert_eq!(f[0].fixed.as_deref(), Some("8.7.1-r0"));
    }

    #[test]
    fn debian_13_with_mostly_unpatched_entries_shows_only_the_patched_ones_as_work() {
        // what a freshly installed Debian 13 looks like: many entries with no fix, a few security notices with one
        let q = Pkg { name: "curl".into(), version: "8.14.1-2+deb13u1".into() };
        let sev = json!([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]);
        let unfixed = |id: &str, urgency: &str| json!({"id": format!("DEBIAN-{id}"), "upstream": [id], "severity": sev, "affected": [{"package": {"name": "curl", "ecosystem": "Debian:13"}, "ecosystem_specific": {"urgency": urgency}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]});
        let fixed = json!({"id": "DSA-9999-1", "upstream": ["CVE-2025-9999"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}],
            "affected": [{"package": {"name": "curl", "ecosystem": "Debian:13"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.14.1-2+deb13u2"}]}]}]});
        let resp = json!({"vulns": [unfixed("CVE-2025-1001", "not yet assigned"), unfixed("CVE-2025-1002", "unimportant"), unfixed("CVE-2025-1003", "medium"), fixed]});
        let findings = findings_from(&resp, "Debian:13", &q);
        assert_eq!(findings.len(), 4);
        let r = VulnReport { id: "1".into(), server_id: "s".into(), server_name: "n".into(), at: 1, os: "Debian 13".into(), installed: 1, asked: 1, cut: false, findings };
        let v = view_of(vec![r]);
        assert_eq!((v.total, v.unpatched), (1, 2), "one thing to do, two left apart; the one the distribution has not assessed is not listed");
        let g = &v.groups[0];
        assert_eq!((g.fix, g.open, g.wait, g.skip), (1, 1, 0, 1));
        assert_eq!((g.grade.as_str(), g.score), ("medium", Some(5.3)), "the 9.8s with no patch do not set the row's grade");
        assert_eq!(g.fixed.as_deref(), Some("8.14.1-2+deb13u2"));
        let state = |cve: &str| g.items.iter().find(|i| i.cve == cve).map(|i| i.state.clone());
        assert_eq!(state("CVE-2025-1001"), None, "'not yet assigned' is left out");
        assert_eq!((state("CVE-2025-1002").as_deref(), state("CVE-2025-1003").as_deref(), state("CVE-2025-9999").as_deref()), (Some("skip"), Some("open"), Some("fix")));
    }

    #[test]
    fn every_distribution_is_read_on_one_scale() {
        let q = Pkg { name: "curl".into(), version: "8.14.1-2".into() };
        let sev = json!([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]);
        let deb = |urgency: &str| json!({"vulns": [{"id": "DEBIAN-CVE-2025-1", "severity": sev, "affected": [{"package": {"name": "curl", "ecosystem": "Debian:13"}, "ecosystem_specific": {"urgency": urgency}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}]});
        let verdict = |urgency: &str| findings_from(&deb(urgency), "Debian:13", &q).remove(0).verdict;
        assert_eq!(verdict("not yet assigned"), "wait");
        assert_eq!(verdict("unimportant"), "skip");
        assert_eq!(verdict("medium"), "open");
        assert_eq!(verdict("end-of-life"), "open");
        // Ubuntu words its priority in the severity list
        let ub = json!({"vulns": [{"id": "UBUNTU-CVE-2025-2", "severity": [{"type": "Ubuntu", "score": "negligible"}], "affected": []}]});
        assert_eq!(findings_from(&ub, "Ubuntu:22.04:LTS", &q)[0].verdict, "skip");
        // a record with no word at all is simply not assessed; a fixed one is always "fix"
        let bare = json!({"vulns": [{"id": "RLSA-2025:1", "affected": []}]});
        assert_eq!(findings_from(&bare, "Rocky Linux:8", &q)[0].verdict, "wait");
        assert_eq!(state_of(&Some("1.2".into()), "skip"), "fix");
        assert_eq!(state_of(&None, ""), "wait", "older reports did not record it");
    }

    #[test]
    fn rows_are_graded_by_what_needs_attention_only() {
        let f = |id: &str, cve: &str, score: f32, fixed: Option<&str>, verdict: &str| Finding { id: id.into(), cves: vec![cve.into()], package: "curl".into(), installed: "1.0".into(), fixed: fixed.map(str::to_string), score: Some(score), grade: grade_of_score(score).into(), vector: None, summary: String::new(), published: None, url: None, verdict: verdict.into() };
        let r = VulnReport { id: "1".into(), server_id: "s".into(), server_name: "n".into(), at: 1, os: "x".into(), installed: 1, asked: 1, cut: false, findings: vec![f("a", "CVE-2025-1", 9.8, None, "wait"), f("b", "CVE-2025-2", 9.1, None, "skip"), f("c", "CVE-2025-3", 5.0, Some("1.1"), ""), f("d", "CVE-2025-4", 3.0, None, "open")] };
        let v = view_of(vec![r]);
        let g = &v.groups[0];
        assert_eq!((g.fix, g.open, g.wait, g.skip), (1, 1, 0, 1), "the unassessed one is not part of the view");
        assert_eq!((g.grade.as_str(), g.score), ("medium", Some(5.0)), "the 9.8 nobody has judged does not make the row critical");
        assert_eq!(g.items[0].state, "fix", "patched items come first");
        assert_eq!(v.history[0].critical, 0);
    }

    #[test]
    fn findings_are_sorted_most_serious_first() {
        let mk = |id: &str, score: Option<f32>, grade: &str| Finding { id: id.into(), cves: vec![], package: "p".into(), installed: "1".into(), fixed: None, score, grade: grade.into(), vector: None, summary: String::new(), published: None, url: None, verdict: String::new() };
        let mut v = vec![mk("a", Some(5.3), "medium"), mk("b", None, "high"), mk("c", Some(9.8), "critical"), mk("d", Some(7.5), "high"), mk("e", None, "unknown")];
        sort_findings(&mut v);
        assert_eq!(v.iter().map(|f| f.id.as_str()).collect::<String>(), "cdbae");
    }

    #[test]
    fn questions_carry_only_name_version_and_distribution() {
        let b = batch_body("Ubuntu:22.04:LTS", &[Pkg { name: "openssl".into(), version: "3.0.2-0ubuntu1.10".into() }]);
        assert_eq!(b, json!({"queries": [{"package": {"name": "openssl", "ecosystem": "Ubuntu:22.04:LTS"}, "version": "3.0.2-0ubuntu1.10"}]}));
        let hits = batch_hits(&json!({"results": [{"vulns": [{"id": "A"}]}, {}, {"vulns": []}, {"vulns": [{"id": "B"}]}]}));
        assert_eq!(hits, vec![0, 3]);
        assert_eq!(next_page(&json!({"next_page_token": "abc"})).as_deref(), Some("abc"));
        assert_eq!(next_page(&json!({"next_page_token": ""})), None);
        let cve = json!({"id": "CVE-2023-5363", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]});
        let sev = severity_from_cve_record(&cve).unwrap();
        assert_eq!((sev.0, sev.1.as_str()), (Some(9.8), "critical"));
        assert!(severity_from_cve_record(&json!({"id": "CVE-1"})).is_none());
        assert!(worse(&(None, "low".into(), None), &sev));
    }
}
