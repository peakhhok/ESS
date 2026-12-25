//! 개별 점검 of a Linux server is one report: ESS's own checks and the 67 KISA items (see `kisa.rs`), side by side in
//! the same sections. Where both judge the same thing, one line is left - the KISA item, with its number - and ESS's
//! fix buttons move onto it.
//!
//! Nothing ESS found is lost: a problem of ESS's that the KISA item passes (its criterion is narrower) stays a line of
//! its own, and what ESS said about a folded problem is added to the KISA item's text.

use crate::remedy::Remedy;
use crate::audit::{Check, Grade, Section, SecurityReport};

/// `SecurityReport::standard` of this report: tells it from an older Linux report (scored another way) and from a
/// Windows report.
pub const LINUX_STANDARD: &str = "linux";

/// The sections in the order they are shown.
const ORDER: [(&str, &str); 11] = [
    ("ssh", "SSH 설정"),
    ("firewall", "방화벽"),
    ("accounts", "계정 · 권한"),
    ("password", "비밀번호 정책"),
    ("login", "로그인 보호"),
    ("files", "파일 · 권한"),
    ("services", "서비스"),
    ("updates", "업데이트"),
    ("ports", "열린 포트"),
    ("system", "시스템"),
    ("db", "데이터베이스"),
];

/// The section a KISA item is shown in.
fn home(code: u8) -> &'static str {
    match code {
        1 => "ssh",
        28 => "firewall",
        5..=11 | 63 => "accounts",
        2 | 4 | 13 => "password",
        3 | 12 | 62 => "login",
        14..=33 => "files",
        34..=61 => "services",
        64 => "updates",
        _ => "system",
    }
}

fn code_of(title: &str) -> Option<u8> {
    title.strip_prefix("U-")?.get(..2)?.parse().ok()
}

fn problem(g: Grade) -> bool {
    matches!(g, Grade::Warn | Grade::Bad)
}

/// Whether ESS's line says nothing the KISA item does not.
fn folds(ess: &Check, kisa: &Check) -> bool {
    match kisa.grade {
        Grade::Warn | Grade::Bad => true,
        Grade::Good | Grade::Info => !problem(ess.grade),
        // the KISA item could not be read: only another "could not read" says the same
        Grade::Unknown => ess.grade == Grade::Unknown,
    }
}

fn fold(ess: Check, kisa: &mut Check) {
    if problem(ess.grade) {
        if ess.grade == Grade::Bad {
            kisa.grade = Grade::Bad;
        }
        kisa.detail = format!("{}\n\n{}\n{}", kisa.detail, ess.title, ess.detail).trim_end().to_string();
    }
    if problem(kisa.grade) {
        // one button for one thing: the same setting, or the permissions of the same system files
        let names = |r: &Remedy| r.args.iter().map(|a| a.split('=').next().unwrap_or_default().to_string()).collect::<Vec<_>>();
        let files = matches!(code_of(&kisa.title), Some(16 | 18 | 19 | 21 | 22 | 63));
        let mut add = ess.remedies;
        add.retain(|e| !(files && e.kind == "chmod" && !kisa.remedies.is_empty()));
        kisa.remedies.retain(|k| !add.iter().any(|e| e.kind == k.kind && names(e) == names(k)));
        kisa.remedies.extend(add);
        kisa.page = kisa.page.take().or(ess.page);
        kisa.tool = kisa.tool.take().or(ess.tool);
    }
    kisa.merged.push(ess.title);
}

/// Put the KISA items into ESS's report. `kisa` is `None` when its script could not be run.
pub(crate) fn put_together(report: &mut SecurityReport, kisa: Option<SecurityReport>) {
    let mut items: Vec<Check> = Vec::new();
    if let Some(k) = kisa {
        items = k.sections.into_iter().flat_map(|s| s.checks).collect();
        // (the report already says what a container or WSL means for it)
        report.notes.extend(k.notes.into_iter().filter(|n| !n.starts_with("컨테이너·WSL")));
    }
    let mut old = std::mem::take(&mut report.sections);
    for s in &mut old {
        let mut kept = Vec::new();
        for c in std::mem::take(&mut s.checks) {
            match items.iter_mut().find(|k| code_of(&k.title) == Some(c.covers)) {
                Some(k) if folds(&c, k) => fold(c, k),
                _ => kept.push(c),
            }
        }
        s.checks = kept;
    }
    for (id, title) in ORDER {
        let mut checks: Vec<Check> = Vec::new();
        let mut rest = Vec::new();
        for k in std::mem::take(&mut items) {
            if code_of(&k.title).is_some_and(|n| home(n) == id) {
                checks.push(k);
            } else {
                rest.push(k);
            }
        }
        items = rest;
        if let Some(at) = old.iter().position(|s| s.id == id) {
            checks.extend(old.remove(at).checks);
        }
        if !checks.is_empty() {
            report.sections.push(Section { id: id.into(), title: title.into(), checks });
        }
    }
    report.sections.extend(old);
    // "is a firewall working, and which one" is read first
    for s in report.sections.iter_mut().filter(|s| s.id == "firewall") {
        if let Some(at) = s.checks.iter().position(|c| c.title.starts_with("사용 중인 방화벽")) {
            let c = s.checks.remove(at);
            s.checks.insert(0, c);
        }
    }

    // the short list at the top points at a line by a part of its title: follow the line to where it went
    for b in &mut report.baseline {
        let Some(checks) = report.sections.iter().find(|s| s.id == b.section).map(|s| &s.checks) else { continue };
        if checks.iter().any(|c| c.title.contains(&b.find)) {
            continue;
        }
        if let Some(c) = checks.iter().find(|c| c.merged.iter().any(|t| t.contains(&b.find))) {
            b.find = c.title.chars().take(4).collect();
            if problem(c.grade) {
                b.state = "bad".into();
                b.note = c.detail.lines().next().unwrap_or_default().to_string();
            }
        }
    }
    report.standard = Some(LINUX_STANDARD.into());
    report.ratio = true;
    tally(report);
}

/// The counts, and the score: the share of the judged lines that pass. What only a person can decide, or could not be
/// read, is not judged.
pub(crate) fn tally(r: &mut SecurityReport) {
    let count = |g: Grade| r.sections.iter().flat_map(|s| &s.checks).filter(|c| c.grade == g).count() as u32;
    (r.good, r.info, r.warn, r.bad, r.unknown) = (count(Grade::Good), count(Grade::Info), count(Grade::Warn), count(Grade::Bad), count(Grade::Unknown));
    r.score = (r.good * 100).checked_div(r.good + r.warn + r.bad).unwrap_or(0) as u8;
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;
