use super::*;
use crate::audit::{Baseline, Evidence};
use crate::remedy::Remedy;
use crate::sshd::Admin;

fn line(grade: Grade, title: &str, covers: u8) -> Check {
    Check { grade, title: title.into(), detail: format!("about {title}"), fix: None, page: None, tool: None, remedies: Vec::new(), covers, merged: Vec::new(), evidence: None::<Evidence> }
}

fn report_of(sections: Vec<(&str, Vec<Check>)>) -> SecurityReport {
    SecurityReport {
        admin: Admin::Root,
        privileged: true,
        os: None,
        kernel: None,
        asks_root: false,
        eol: None,
        score: 0,
        ratio: false,
        standard: None,
        good: 0,
        info: 0,
        warn: 0,
        bad: 0,
        unknown: 0,
        sections: sections.into_iter().map(|(id, checks)| Section { id: id.into(), title: id.into(), checks }).collect(),
        baseline: Vec::new(),
        accounts: Vec::new(),
        notes: Vec::new(),
    }
}

fn titles(r: &SecurityReport, id: &str) -> Vec<String> {
    r.sections.iter().find(|s| s.id == id).map(|s| s.checks.iter().map(|c| c.title.clone()).collect()).unwrap_or_default()
}

#[test]
fn one_line_where_both_judge_the_same_thing() {
    let mut root_login = line(Grade::Bad, "root로 바로 로그인 가능", 1);
    root_login.remedies.push(Remedy::password_login_off());
    let mut ess = report_of(vec![("ssh", vec![root_login, line(Grade::Warn, "비밀번호 로그인 가능", 0)]), ("system", vec![line(Grade::Good, "시간이 자동으로 맞춰지고 있습니다", 65)])]);
    ess.baseline.push(Baseline { label: "root".into(), state: "ok".into(), note: String::new(), section: "ssh".into(), find: "root로 바로".into() });
    let kisa = report_of(vec![("kisa_account", vec![line(Grade::Warn, "U-01 root 계정 원격 접속 제한", 0)]), ("kisa_log", vec![line(Grade::Good, "U-65 NTP 및 시각 동기화 설정", 0)])]);
    put_together(&mut ess, Some(kisa));

    assert_eq!(titles(&ess, "ssh"), ["U-01 root 계정 원격 접속 제한", "비밀번호 로그인 가능"]);
    assert_eq!(titles(&ess, "system"), ["U-65 NTP 및 시각 동기화 설정"]);
    let u01 = &ess.sections[0].checks[0];
    assert_eq!(u01.grade, Grade::Bad, "the worse of the two");
    assert_eq!(u01.remedies.len(), 1, "the fix button moved with it");
    assert!(u01.detail.contains("about U-01") && u01.detail.contains("about root로 바로 로그인 가능"), "{}", u01.detail);
    assert_eq!(u01.merged, ["root로 바로 로그인 가능"]);
    assert_eq!((ess.baseline[0].find.as_str(), ess.baseline[0].state.as_str()), ("U-01", "bad"));
    assert_eq!(ess.standard.as_deref(), Some(LINUX_STANDARD));
    // one good of three judged lines
    assert!(ess.ratio && ess.score == 33 && (ess.good, ess.warn, ess.bad) == (1, 1, 1), "{} {} {} {}", ess.score, ess.good, ess.warn, ess.bad);
}

#[test]
fn what_only_ess_saw_stays() {
    let ess_lines = vec![line(Grade::Warn, "다른 사용자가 고칠 수 있는 홈 폴더가 있습니다", 31), line(Grade::Good, "중요 파일의 권한이 정상입니다", 16), line(Grade::Good, "로그 폴더가 정상입니다", 67)];
    let mut ess = report_of(vec![("accounts", ess_lines)]);
    let kisa = report_of(vec![("kisa_file", vec![line(Grade::Good, "U-31 홈디렉토리 소유자 및 권한 설정", 0), line(Grade::Bad, "U-16 /etc/passwd 파일 소유자 및 권한 설정", 0)]), ("kisa_log", vec![line(Grade::Unknown, "U-67 로그 디렉터리", 0)])]);
    put_together(&mut ess, Some(kisa));
    // the KISA item passes but ESS saw a problem: both; a "fine" of ESS's next to a KISA problem goes; an unread KISA item
    // does not replace what ESS could read
    assert_eq!(titles(&ess, "accounts"), ["다른 사용자가 고칠 수 있는 홈 폴더가 있습니다", "로그 폴더가 정상입니다"]);
    assert_eq!(titles(&ess, "files"), ["U-31 홈디렉토리 소유자 및 권한 설정", "U-16 /etc/passwd 파일 소유자 및 권한 설정"]);
    assert_eq!(titles(&ess, "system"), ["U-67 로그 디렉터리"]);
}

#[test]
fn without_the_kisa_script_the_report_is_still_there() {
    let mut ess = report_of(vec![("ssh", vec![line(Grade::Bad, "root로 바로 로그인 가능", 1), line(Grade::Good, "키 로그인", 0)])]);
    put_together(&mut ess, None);
    assert_eq!(titles(&ess, "ssh").len(), 2);
    assert_eq!(ess.score, 50);
}

#[test]
fn closed_network_mode_does_not_judge_pending_updates() {
    let mut ess = report_of(vec![("updates", vec![line(Grade::Warn, "재시작해야 적용되는 업데이트가 있습니다", 0)])]);
    put_together(&mut ess, Some(report_of(vec![("kisa_patch", vec![line(Grade::Bad, "U-64 주기적 보안 패치", 0)])])));
    crate::leave_out_internet_items(&mut ess);
    assert_eq!(titles(&ess, "updates"), ["U-64 주기적 보안 패치", "재시작해야 적용되는 업데이트가 있습니다"]);
    assert_eq!((ess.bad, ess.info, ess.warn, ess.score), (0, 1, 1, 0));
}
