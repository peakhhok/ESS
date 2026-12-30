//! The "데이터베이스" part of the security report: MySQL/MariaDB, PostgreSQL, Redis/Valkey and MongoDB.
//!
//! Read-only and without a database login: it looks at what the server shows (accounts, programs, processes, the
//! listening ports the report already read) and at the engines' settings files. A file that exists but could not
//! be read is never taken for "no problem": it becomes one "could not read" item. Passwords are not printed
//! (the script only says that one is set). The section is left out when nothing on the server is a database.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Engine {
    MySql,
    Postgres,
    Redis,
    Mongo,
}

impl Engine {
    fn from_key(k: &str) -> Option<Engine> {
        Some(match k {
            "mysql" => Engine::MySql,
            "postgres" => Engine::Postgres,
            "redis" => Engine::Redis,
            "mongo" => Engine::Mongo,
            _ => return None,
        })
    }
    fn label(self) -> &'static str {
        match self {
            Engine::MySql => "MySQL/MariaDB",
            Engine::Postgres => "PostgreSQL",
            Engine::Redis => "Redis/Valkey",
            Engine::Mongo => "MongoDB",
        }
    }
    fn ports(self) -> &'static [u16] {
        match self {
            Engine::MySql => &[3306, 33060],
            Engine::Postgres => &[5432],
            Engine::Redis => &[6379],
            Engine::Mongo => &[27017],
        }
    }
    /// The engine a listening program belongs to.
    fn of_process(name: &str) -> Option<Engine> {
        let n = name.trim_end_matches(':');
        Some(match n {
            "mysqld" | "mariadbd" => Engine::MySql,
            "postgres" | "postmaster" => Engine::Postgres,
            "redis-server" | "valkey-server" => Engine::Redis,
            "mongod" => Engine::Mongo,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Setting {
    pub file: String,
    pub line: u32,
    pub section: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct DbFacts {
    /// (engine, account, login shell)
    pub accts: Vec<(Engine, String, String)>,
    /// (engine, program)
    pub bins: Vec<(Engine, String)>,
    /// (engine, user the process runs as)
    pub procs: Vec<(Engine, String)>,
    /// settings files: (engine, mode, owner:group, path)
    pub files: Vec<(Engine, u32, String, String)>,
    /// files that exist but could not be read: (engine, path)
    pub unreadable: Vec<(Engine, String)>,
    /// data folders: (engine, mode, owner:group, path)
    pub dirs: Vec<(Engine, u32, String, String)>,
    /// files inside a data folder that any account can read
    pub open: Vec<(Engine, u32, String, String)>,
    pub my: Vec<Setting>,
    pub pg: Vec<Setting>,
    /// pg_hba.conf rules: (file, line, rule text)
    pub hba: Vec<(String, u32, String)>,
    pub redis: Vec<Setting>,
    pub mongo: Vec<Setting>,
    pub backup_jobs: Vec<String>,
    /// (modified time, path) of the newest dump file in the usual backup folders
    pub backup_file: Option<(u64, String)>,
}

fn setting(v: &str, with_section: bool) -> Option<Setting> {
    let mut p = v.splitn(if with_section { 5 } else { 4 }, '|');
    let file = p.next()?.to_string();
    let line = p.next()?.parse().ok()?;
    let section = if with_section { p.next()?.to_string() } else { String::new() };
    let key = p.next()?.to_string();
    let value = p.next().unwrap_or("").trim().to_string();
    Some(Setting { file, line, section, key, value })
}

/// `engine mode owner:group path` (the path may hold spaces).
fn engine_perm(v: &str) -> Option<(Engine, u32, String, String)> {
    let mut it = v.splitn(4, ' ');
    let e = Engine::from_key(it.next()?)?;
    let m = mode(it.next()?)?;
    let owner = it.next()?.to_string();
    let path = it.next()?.to_string();
    Some((e, m, owner, path))
}

/// One `ESS_DB_*` line of the script.
pub(crate) fn parse_line(d: &mut DbFacts, key: &str, v: &str) {
    match key {
        "ESS_DB_ACCT" => {
            let mut p = v.split_whitespace();
            if let (Some(e), Some(user)) = (p.next().and_then(Engine::from_key), p.next()) {
                d.accts.push((e, user.to_string(), p.next().unwrap_or("").to_string()));
            }
        }
        "ESS_DB_BIN" => {
            if let Some((e, b)) = v.split_once(' ') {
                if let Some(e) = Engine::from_key(e) {
                    d.bins.push((e, b.to_string()));
                }
            }
        }
        "ESS_DB_PROC" => {
            if let Some((e, u)) = v.split_once(' ') {
                if let Some(e) = Engine::from_key(e) {
                    d.procs.push((e, u.trim().to_string()));
                }
            }
        }
        "ESS_DB_FILE" => d.files.extend(engine_perm(v)),
        "ESS_DB_DIR" => d.dirs.extend(engine_perm(v)),
        "ESS_DB_OPEN" => d.open.extend(engine_perm(v)),
        "ESS_DB_UNREADABLE" => {
            if let Some((e, p)) = v.split_once(' ') {
                if let Some(e) = Engine::from_key(e) {
                    d.unreadable.push((e, p.to_string()));
                }
            }
        }
        "ESS_DB_MY" => d.my.extend(setting(v, true)),
        "ESS_DB_PGCONF" => d.pg.extend(setting(v, false)),
        "ESS_DB_REDIS" => d.redis.extend(setting(v, false)),
        "ESS_DB_MONGO" => d.mongo.extend(setting(v, false)),
        "ESS_DB_PGHBA" => {
            let mut p = v.splitn(3, '|');
            if let (Some(file), Some(line), Some(text)) = (p.next(), p.next().and_then(|n| n.parse().ok()), p.next()) {
                d.hba.push((file.to_string(), line, text.trim().to_string()));
            }
        }
        "ESS_DB_BACKUPJOB" => d.backup_jobs.push(v.to_string()),
        "ESS_DB_BACKUPFILE" => {
            if let Some((t, p)) = v.split_once(' ') {
                if let Ok(t) = t.parse() {
                    d.backup_file = Some((t, p.to_string()));
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------------------------
// what is there
// ---------------------------------------------------------------------------------------------

/// The listening sockets of an engine: by the program that opened them, or (program unknown) by the usual port.
fn listens_of(f: &Facts, e: Engine) -> Vec<&Listen> {
    f.listens
        .iter()
        .filter(|l| l.proto == "tcp")
        .filter(|l| match l.process.as_deref() {
            Some(p) => Engine::of_process(p) == Some(e),
            // the program is unknown (no admin rights): the usual port is all there is to go by
            None => e.ports().contains(&l.port),
        })
        .collect()
}

/// A port that is the usual port of a database but opened by something that is not the database itself
/// (a container's published port). Returns the program's name.
fn container_port(f: &Facts, e: Engine) -> Option<&str> {
    f.listens.iter().filter(|l| l.proto == "tcp" && e.ports().contains(&l.port)).find_map(|l| match l.process.as_deref() {
        Some(p) if Engine::of_process(p).is_none() => Some(p),
        _ => None,
    })
}

fn wild(ls: &[&Listen]) -> bool {
    ls.iter().any(|l| l.scope == Scope::Wild)
}

fn ports_text(ls: &[&Listen]) -> String {
    let mut p: Vec<u16> = ls.iter().map(|l| l.port).collect();
    p.sort_unstable();
    p.dedup();
    p.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

fn last<'a>(v: &'a [Setting], key: &str) -> Option<&'a Setting> {
    v.iter().rev().find(|s| s.key == key)
}

fn is_loopback(addr: &str) -> bool {
    let a = addr.trim().trim_matches(|c| c == '[' || c == ']');
    a == "localhost" || a == "::1" || a.starts_with("127.")
}

fn is_wild_addr(addr: &str) -> bool {
    matches!(addr.trim(), "" | "*" | "0.0.0.0" | "::" | "[::]" | "::0")
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "" | "1" | "on" | "yes" | "true" | "enabled")
}

fn at(s: &Setting) -> String {
    format!("{}:{}", s.file, s.line)
}

fn with_evidence(mut c: Check, command: &str, lines: Vec<String>, files: Vec<String>, note: Option<&str>) -> Check {
    let mut lines = lines;
    let total = lines.len();
    lines.truncate(14);
    let mut n = note.map(str::to_string);
    if total > 14 {
        let more = format!("… 외 {}줄은 줄였습니다", total - 14);
        n = Some(n.map_or(more.clone(), |x| format!("{x} {more}")));
    }
    c.evidence = Some(Evidence { command: command.to_string(), lines, note: n, files });
    c
}

fn setting_lines(v: &[&Setting]) -> Vec<String> {
    v.iter().map(|s| format!("{}  {}{}", at(s), if s.section.is_empty() { String::new() } else { format!("[{}] ", s.section) }, if s.value.is_empty() { s.key.clone() } else { format!("{} = {}", s.key, if s.key == "password" || s.key == "requirepass" { "(값은 표시하지 않음)" } else { &s.value }) })).collect()
}

fn files_of(d: &DbFacts, e: Engine) -> Vec<String> {
    d.files.iter().filter(|x| x.0 == e).map(|x| x.3.clone()).collect()
}

// ---------------------------------------------------------------------------------------------
// the section
// ---------------------------------------------------------------------------------------------

/// `None` when the server has no database (nothing to say).
pub(crate) fn db_section(f: &Facts) -> Option<Section> {
    let d = &f.db;
    let mut c: Vec<Check> = Vec::new();
    for e in [Engine::MySql, Engine::Postgres, Engine::Redis, Engine::Mongo] {
        let ls = listens_of(f, e);
        let proc_users: Vec<&String> = d.procs.iter().filter(|p| p.0 == e).map(|p| &p.1).collect();
        let installed = d.bins.iter().any(|b| b.0 == e) || d.dirs.iter().any(|x| x.0 == e) || d.files.iter().any(|x| x.0 == e) || d.unreadable.iter().any(|x| x.0 == e);
        let running = !proc_users.is_empty() || !ls.is_empty();
        let acct = d.accts.iter().any(|a| a.0 == e);
        let container = if running || installed { None } else { container_port(f, e) };
        if !running && !installed && !acct && container.is_none() {
            continue;
        }
        let label = e.label();
        if let Some(p) = container {
            c.push(check(Grade::Info, format!("{label}: 컨테이너가 이 서버의 포트를 열고 있는 것으로 보입니다"), format!("{p} 가 {label} 의 기본 포트를 열고 있습니다. 컨테이너 안의 설정은 여기서 읽지 못합니다. 컨테이너 메뉴에서 확인하세요.")).page("tools"));
            continue;
        }
        if !running && !installed {
            let who: Vec<&str> = d.accts.iter().filter(|a| a.0 == e).map(|a| a.1.as_str()).collect();
            c.push(check(Grade::Info, format!("{label}: 계정만 남아 있고 프로그램은 보이지 않습니다"), format!("{} 계정이 있지만 {label} 를 설치한 흔적이 없습니다. 지운 뒤 남은 계정이라면 정리하는 편이 안전합니다.", who.join(", "))).fix("쓰지 않는다면 sudo userdel <계정> (필요하면 홈 폴더도 확인)"));
            continue;
        }
        // --- summary: is it running, who can reach it ---
        let exposure = if ls.is_empty() {
            String::new()
        } else if wild(&ls) {
            format!(" 포트 {} 을(를) 모든 주소에서 받습니다. 밖에서 닿는지는 ‘열린 포트’ 구역이 방화벽과 함께 따로 판정합니다.", ports_text(&ls))
        } else if ls.iter().all(|l| l.scope == Scope::Loopback) {
            format!(" 포트 {} 은(는) 이 서버 안에서만 받습니다.", ports_text(&ls))
        } else {
            format!(" 포트 {} 을(를) 특정 주소에서 받습니다.", ports_text(&ls))
        };
        let summary = if running {
            check(if ls.iter().all(|l| l.scope == Scope::Loopback) && !ls.is_empty() { Grade::Good } else { Grade::Info }, format!("{label} 가 실행 중입니다"), exposure.trim().to_string())
        } else {
            check(Grade::Info, format!("{label} 는 설치돼 있지만 실행 중이 아닙니다"), "쓰지 않는다면 지우거나 서비스를 꺼 두는 편이 안전합니다(공격할 대상이 줄어듭니다).")
        };
        c.push(with_evidence(
            summary,
            match e {
                Engine::MySql => "(ss -tlnp || netstat -tlnp) | grep -E 'mysqld|mariadbd'; ps -eo user,comm | grep -E 'mysqld|mariadbd'",
                Engine::Postgres => "(ss -tlnp || netstat -tlnp) | grep postgres; ps -eo user,comm | grep postgres",
                Engine::Redis => "(ss -tlnp || netstat -tlnp) | grep -E 'redis|valkey'; ps -eo user,comm | grep -E 'redis|valkey'",
                Engine::Mongo => "(ss -tlnp || netstat -tlnp) | grep mongod; ps -eo user,comm | grep mongod",
            },
            {
                let mut v: Vec<String> = ls.iter().map(|l| format!("tcp {}:{} {}", l.addr, l.port, l.process.as_deref().unwrap_or(""))).collect();
                v.extend(d.procs.iter().filter(|p| p.0 == e).map(|p| format!("프로세스 실행 계정: {}", p.1)));
                v
            },
            Vec::new(),
            None,
        ));
        // --- running as root ---
        if e != Engine::Postgres && proc_users.iter().any(|u| u.as_str() == "root") {
            c.push(check(Grade::Warn, format!("{label} 가 root 권한으로 실행되고 있습니다"), "프로그램에 결함이 있으면 서버 전체가 넘어갑니다. 전용 계정으로 실행하는 것이 기본입니다.").fix("서비스 설정에서 전용 계정(User=)으로 실행하도록 바꾸세요."));
        }
        match e {
            Engine::MySql => mysql_checks(f, &ls, &mut c),
            Engine::Postgres => postgres_checks(f, &ls, &mut c),
            Engine::Redis => redis_checks(f, &ls, running, &mut c),
            Engine::Mongo => mongo_checks(f, &ls, running, &mut c),
        }
        // --- data folder ---
        for (_, m, owner, path) in d.dirs.iter().filter(|x| x.0 == e) {
            if m & 0o002 != 0 {
                c.push(with_evidence(check(Grade::Bad, format!("{label} 데이터 폴더를 누구나 고칠 수 있습니다"), format!("{path} 의 권한이 {} ({owner}) 입니다. 아무 계정이나 데이터를 바꾸거나 지울 수 있습니다.", mode_text(*m))).fix(&format!("sudo chmod o-rwx {path}")), &format!("stat -c '%a %U:%G %n' {path}"), vec![format!("{} {owner} {path}", mode_text(*m))], Vec::new(), None));
            } else if m & 0o005 != 0 {
                let dir_line = format!("{} {owner} {path}", mode_text(*m));
                let cmd = format!("stat -c '%a %U:%G %n' {path}; sudo find {path}/ -maxdepth 3 -type f -perm -004");
                let open: Vec<String> = d.open.iter().filter(|x| x.0 == e && x.3.starts_with(&format!("{path}/"))).map(|x| format!("{} {} {}", mode_text(x.1), x.2, x.3)).collect();
                if m & 0o001 != 0 && !open.is_empty() {
                    let lines = std::iter::once(dir_line).chain(open).collect();
                    c.push(with_evidence(check(Grade::Warn, format!("{label} 데이터 폴더를 다른 사용자도 열어 볼 수 있습니다"), format!("{path} 의 권한이 {} ({owner}) 이고, 안에 누구나 읽을 수 있는 파일이 있습니다.", mode_text(*m))).fix(&format!("sudo chmod o-rwx {path}  (데이터 폴더의 주인이 DB 계정인지 먼저 확인하세요)")), &cmd, lines, Vec::new(), None));
                } else if m & 0o004 != 0 {
                    c.push(with_evidence(check(Grade::Info, format!("{label} 데이터 폴더의 목록이 다른 계정에게 보입니다"), format!("{path} 의 권한이 {} ({owner}) 입니다. 이름은 보이지만 데이터 파일은 읽을 수 없습니다.", mode_text(*m))), &cmd, vec![dir_line], Vec::new(), None));
                }
            }
        }
        // --- files that could not be read ---
        let unread: Vec<&str> = d.unreadable.iter().filter(|x| x.0 == e).map(|x| x.1.as_str()).collect();
        if !unread.is_empty() {
            c.push(check(Grade::Unknown, format!("{label} 설정 파일 일부를 읽지 못했습니다"), format!("{} 은(는) 관리자 권한이 있어야 읽을 수 있습니다. 접속 계정에 sudo 권한이 있으면 인증·접속 허용 설정까지 확인합니다. 읽지 못한 부분은 ‘문제 없음’이 아닙니다.", unread.join(", "))));
        } else if !d.files.iter().any(|x| x.0 == e) && running && !matches!(e, Engine::Postgres) {
            c.push(with_evidence(
                check(Grade::Info, format!("{label} 의 설정 파일을 찾지 못했습니다"), "흔한 위치(/etc/mysql, /etc/my.cnf.d, /etc/redis, /etc/mongod.conf 등)에 없습니다. 직접 지정한 위치나 컨테이너일 수 있어 인증·접속 설정은 확인하지 못했습니다."),
                "ls /etc/mysql /etc/my.cnf /etc/my.cnf.d /etc/redis /etc/valkey /etc/mongod.conf",
                Vec::new(),
                Vec::new(),
                Some("흔한 위치에서 설정 파일이 보이지 않습니다."),
            ));
        }
    }
    // --- backups (once) ---
    let any = c.iter().any(|x| !x.title.contains("계정만 남아") && !x.title.contains("컨테이너가"));
    if any {
        backup_check(f, &mut c);
    }
    if c.is_empty() {
        return None;
    }
    Some(Section { id: "db".into(), title: "데이터베이스".into(), checks: c })
}

fn mysql_checks(f: &Facts, ls: &[&Listen], c: &mut Vec<Check>) {
    let d = &f.db;
    let srv: Vec<&Setting> = d.my.iter().filter(|s| matches!(s.section.as_str(), "mysqld" | "mariadb" | "server" | "mysqld_safe" | "mariadbd" | "galera" | "mariadb-10.5" | "mariadb-10.6")).collect();
    let srv_last = |k: &str| srv.iter().rev().find(|s| s.key == k).copied();
    let files = files_of(d, Engine::MySql);
    let cmd = "sudo grep -snEi 'bind[-_]address|skip[-_]networking|skip[-_]grant[-_]tables|local[-_]infile' /etc/my.cnf /etc/my.cnf.d/*.cnf /etc/mysql/my.cnf /etc/mysql/*.cnf /etc/mysql/*/*.cnf";
    if let Some(s) = srv_last("skip_grant_tables") {
        c.push(with_evidence(
            check(Grade::Bad, "MySQL/MariaDB 가 비밀번호 확인 없이 접속을 받습니다 (skip-grant-tables)", "이 설정이 켜져 있으면 누구나 관리자로 접속해 모든 데이터를 읽고 지울 수 있습니다. 비밀번호를 잃어버려 복구하던 중에 켜 두고 잊은 경우가 많습니다.")
                .fix("설정 파일에서 skip-grant-tables 줄을 지우고 서비스를 다시 시작하세요. (복구가 끝났다면 즉시)"),
            cmd,
            setting_lines(&[s]),
            files.clone(),
            None,
        ));
    }
    match srv_last("skip_networking") {
        Some(s) if truthy(&s.value) => c.push(with_evidence(check(Grade::Good, "MySQL/MariaDB 가 네트워크 접속을 끄고 있습니다 (skip-networking)", "같은 서버의 소켓 파일로만 접속합니다."), cmd, setting_lines(&[s]), files.clone(), None)),
        _ => {}
    }
    if let Some(s) = srv_last("bind_address") {
        let (grade, title, detail) = if is_loopback(&s.value) {
            (Grade::Good, "MySQL/MariaDB 가 이 서버 안에서만 접속을 받도록 설정돼 있습니다", format!("bind-address = {}", s.value))
        } else if is_wild_addr(&s.value) || s.value.contains(',') {
            (Grade::Info, "MySQL/MariaDB 설정이 모든 주소의 접속을 허용합니다", format!("bind-address = {}. 바깥에서 접속할 필요가 없다면 127.0.0.1 로 바꾸고, 필요하다면 방화벽으로 접속할 주소만 허용하세요.", if s.value.is_empty() { "(비어 있음)" } else { &s.value }))
        } else {
            (Grade::Info, "MySQL/MariaDB 가 특정 주소에서 접속을 받도록 설정돼 있습니다", format!("bind-address = {}", s.value))
        };
        c.push(with_evidence(check(grade, title, detail), cmd, setting_lines(&[s]), files.clone(), None));
    } else if !ls.is_empty() && wild(ls) && srv_last("skip_networking").is_none() && !d.files.iter().all(|x| x.0 != Engine::MySql) {
        c.push(with_evidence(
            check(Grade::Info, "MySQL/MariaDB 설정에 bind-address 가 없습니다", "설정이 없으면 배포판 기본값을 따릅니다(Debian 계열은 127.0.0.1, RHEL 계열은 모든 주소). 지금은 모든 주소에서 받고 있습니다.").fix("[mysqld] 아래에 bind-address = 127.0.0.1 (바깥 접속이 필요 없을 때)"),
            cmd,
            Vec::new(),
            files.clone(),
            Some("해당 줄이 설정 파일에 없습니다."),
        ));
    }
    if let Some(s) = srv_last("local_infile") {
        if truthy(&s.value) {
            c.push(with_evidence(check(Grade::Warn, "MySQL/MariaDB 에서 LOCAL INFILE 이 켜져 있습니다", "접속한 쪽이 자기 컴퓨터의 파일을 서버로 올릴 수 있는 기능입니다. 악의적인 서버가 접속한 클라이언트의 파일을 읽어 가는 공격에도 쓰입니다. 쓰지 않으면 끄세요.").fix("[mysqld] 아래에 local_infile = 0"), cmd, setting_lines(&[s]), files.clone(), None));
        }
    }
    // a password in clear text in a settings file
    let pw: Vec<&Setting> = d.my.iter().filter(|s| s.key == "password").collect();
    if !pw.is_empty() {
        let open: Vec<&String> = pw.iter().filter_map(|s| d.files.iter().find(|x| x.0 == Engine::MySql && x.3 == s.file)).filter(|x| x.1 & 0o004 != 0).map(|x| &x.3).collect();
        if !open.is_empty() {
            let mut names: Vec<&str> = open.iter().map(|s| s.as_str()).collect();
            names.dedup();
            c.push(with_evidence(
                check(Grade::Bad, "비밀번호가 적힌 MySQL/MariaDB 설정 파일을 누구나 읽을 수 있습니다", format!("{} 에 비밀번호가 평문으로 적혀 있고 다른 사용자도 읽을 수 있습니다. 같은 서버의 어떤 계정이든 DB 비밀번호를 볼 수 있습니다.", names.join(", ")))
                    .fix("비밀번호는 접속할 사용자의 ~/.my.cnf (chmod 600) 로 옮기세요. 서버 설정 파일(/etc/mysql/*)은 DB 서비스가 읽어야 하므로 권한을 함부로 줄이면 DB 가 시작되지 않을 수 있습니다."),
                &format!("{cmd}; ls -l <설정 파일>"),
                {
                    let mut v = setting_lines(&pw);
                    v.extend(d.files.iter().filter(|x| x.0 == Engine::MySql && names.contains(&x.3.as_str())).map(|x| format!("{} {} {}", mode_text(x.1), x.2, x.3)));
                    v
                },
                files.clone(),
                None,
            ));
        } else {
            c.push(with_evidence(check(Grade::Info, "MySQL/MariaDB 설정 파일에 비밀번호가 평문으로 적혀 있습니다", "다른 사용자는 읽을 수 없는 권한이라 급하지는 않지만, 파일이 백업이나 공유 폴더에 섞이면 노출됩니다."), "sudo grep -sn '^[[:space:]]*password' /etc/mysql/*.cnf /etc/my.cnf", setting_lines(&pw), files.clone(), Some("비밀번호 값은 화면에 표시하지 않습니다.")));
        }
    }
}

/// `type db user [address [mask]] method [options]` -> (type, address, method)
fn hba_parts(text: &str) -> Option<(&str, Option<&str>, &str)> {
    let t: Vec<&str> = text.split_whitespace().collect();
    let kind = *t.first()?;
    if kind == "local" {
        return Some((kind, None, *t.get(3)?));
    }
    let addr = *t.get(3)?;
    let has_mask = addr.parse::<std::net::IpAddr>().is_ok();
    let method = *t.get(if has_mask { 5 } else { 4 })?;
    Some((kind, Some(addr), method))
}

fn anywhere(addr: &str) -> bool {
    matches!(addr, "0.0.0.0/0" | "::/0" | "all")
}

fn postgres_checks(f: &Facts, ls: &[&Listen], c: &mut Vec<Check>) {
    let d = &f.db;
    let files = files_of(d, Engine::Postgres);
    let cmd = "sudo grep -svE '^[[:space:]]*(#|$)' /etc/postgresql/*/*/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf";
    let mut trust_remote: Vec<String> = Vec::new();
    let mut trust_local: Vec<String> = Vec::new();
    let mut clear: Vec<String> = Vec::new();
    let mut anywhere_rules: Vec<String> = Vec::new();
    let mut md5: Vec<String> = Vec::new();
    for (file, line, text) in &d.hba {
        let Some((kind, addr, method)) = hba_parts(text) else { continue };
        let shown = format!("{file}:{line}  {text}");
        let loopback = addr.is_some_and(|a| a.starts_with("127.") || a.starts_with("::1") || a == "localhost");
        match method {
            "trust" if kind == "local" || loopback => trust_local.push(shown.clone()),
            "trust" => trust_remote.push(shown.clone()),
            "password" => clear.push(shown.clone()),
            "md5" => md5.push(shown.clone()),
            _ => {}
        }
        if let Some(a) = addr {
            if anywhere(a) && method != "reject" && method != "trust" {
                anywhere_rules.push(shown);
            }
        }
    }
    if !trust_remote.is_empty() {
        c.push(with_evidence(
            check(Grade::Bad, "PostgreSQL 이 다른 컴퓨터에서 오는 접속을 비밀번호 없이 받습니다 (trust)", "pg_hba.conf 에 방법이 trust 인 규칙이 있어, 그 범위에서는 어떤 DB 계정으로든 비밀번호 없이 접속할 수 있습니다.")
                .fix("해당 줄의 trust 를 scram-sha-256 으로 바꾸고 `sudo -u postgres psql -c 'select pg_reload_conf()'` 로 적용하세요."),
            cmd,
            trust_remote.clone(),
            files.clone(),
            None,
        ));
    }
    if !trust_local.is_empty() {
        c.push(with_evidence(
            check(Grade::Warn, "PostgreSQL 이 이 서버 안의 접속을 비밀번호 없이 받습니다 (trust)", "같은 서버에서 로그인할 수 있는 모든 계정이 DB 관리자로 접속할 수 있습니다. 서버 안에 다른 사용자나 웹 프로그램이 있다면 그쪽이 뚫릴 때 DB 까지 넘어갑니다.")
                .fix("trust 를 peer(로컬 소켓) 또는 scram-sha-256 으로 바꾸세요."),
            cmd,
            trust_local,
            files.clone(),
            None,
        ));
    }
    if !clear.is_empty() {
        c.push(with_evidence(
            check(Grade::Warn, "PostgreSQL 이 비밀번호를 암호화하지 않고 주고받는 방식(password)을 씁니다", "인증 방법 password 는 비밀번호를 그대로 보냅니다. 네트워크를 지나는 접속이면 엿볼 수 있습니다.").fix("password 를 scram-sha-256 으로 바꾸세요."),
            cmd,
            clear,
            files.clone(),
            None,
        ));
    }
    if !anywhere_rules.is_empty() {
        c.push(with_evidence(
            check(Grade::Warn, "PostgreSQL 이 어느 주소에서든 접속하도록 허용하는 규칙이 있습니다", "0.0.0.0/0 같은 범위는 인터넷 어디서든 로그인을 시도할 수 있다는 뜻입니다. 방화벽이 막고 있지 않다면 비밀번호 추측 공격에 노출됩니다.").fix("필요한 서버의 주소 범위로 좁히세요. 예: 10.0.0.0/24"),
            cmd,
            anywhere_rules,
            files.clone(),
            None,
        ));
    }
    if !md5.is_empty() {
        c.push(with_evidence(check(Grade::Info, "PostgreSQL 이 오래된 비밀번호 방식(md5)을 허용합니다", "md5 는 SCRAM 보다 약합니다. 새로 만드는 계정과 설정은 scram-sha-256 을 권장합니다."), cmd, md5.clone(), files.clone(), None));
    }
    let listen = last(&d.pg, "listen_addresses");
    if let Some(s) = listen {
        let vals: Vec<&str> = s.value.split(',').map(str::trim).filter(|v| !v.is_empty()).collect();
        let (grade, title, detail) = if !vals.is_empty() && vals.iter().all(|v| is_loopback(v)) {
            (Grade::Good, "PostgreSQL 이 이 서버 안에서만 접속을 받도록 설정돼 있습니다", format!("listen_addresses = {}", s.value))
        } else if vals.iter().any(|v| is_wild_addr(v)) {
            (Grade::Info, "PostgreSQL 설정이 모든 주소의 접속을 허용합니다", format!("listen_addresses = {}. 바깥 접속이 필요 없다면 'localhost' 로 바꾸고, 필요하다면 방화벽과 pg_hba.conf 로 허용할 주소를 좁히세요.", s.value))
        } else {
            (Grade::Info, "PostgreSQL 이 특정 주소에서 접속을 받도록 설정돼 있습니다", format!("listen_addresses = {}", s.value))
        };
        c.push(with_evidence(check(grade, title, detail), "sudo grep -snE '^[[:space:]]*listen_addresses' /etc/postgresql/*/*/postgresql.conf /var/lib/pgsql/data/postgresql.conf", vec![format!("{}  {} = {}", at(s), s.key, s.value)], files.clone(), None));
    }
    if let Some(s) = last(&d.pg, "password_encryption") {
        if s.value.eq_ignore_ascii_case("md5") && md5.is_empty() {
            c.push(with_evidence(check(Grade::Info, "PostgreSQL 이 새 비밀번호를 md5 로 저장합니다", "password_encryption = md5. scram-sha-256 이 더 안전합니다."), "sudo grep -sn password_encryption /etc/postgresql/*/*/postgresql.conf", vec![format!("{}  {} = {}", at(s), s.key, s.value)], files.clone(), None));
        }
    }
    // pg_hba.conf could not be read but the server listens on the network: say what is missing, not "fine"
    let _ = ls;
}

fn redis_checks(f: &Facts, ls: &[&Listen], running: bool, c: &mut Vec<Check>) {
    let d = &f.db;
    let files = files_of(d, Engine::Redis);
    let cmd = "sudo grep -snEi '^[[:space:]]*(bind|port|protected-mode|requirepass|user|aclfile)([[:space:]]|$)' /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf";
    if d.files.iter().all(|x| x.0 != Engine::Redis) {
        return;
    }
    let pass = last(&d.redis, "requirepass").is_some_and(|s| s.value == "set");
    let acl_default: Option<&Setting> = d.redis.iter().rev().find(|s| s.key == "user" && s.value.starts_with("default "));
    let nopass_acl = acl_default.is_some_and(|s| s.value.ends_with("nopass"));
    let acl_file = last(&d.redis, "aclfile");
    let protected_off = last(&d.redis, "protected-mode").is_some_and(|s| s.value.eq_ignore_ascii_case("no"));
    let exposed = wild(ls) || ls.iter().any(|l| l.scope == Scope::Specific);
    let mut lines: Vec<String> = Vec::new();
    for k in ["bind", "port", "protected-mode", "requirepass", "aclfile"] {
        if let Some(s) = last(&d.redis, k) {
            lines.extend(setting_lines(&[s]));
        }
    }
    if let Some(s) = acl_default {
        lines.push(format!("{}  user {}", at(s), s.value));
    }
    let note = Some("비밀번호 값은 화면에 표시하지 않습니다.");
    if !running && !pass {
        // installed but not running: nothing can connect now; the settings will matter when it is started
    } else if !pass && (nopass_acl || acl_default.is_none()) {
        if acl_file.is_some() && acl_default.is_none() {
            c.push(with_evidence(check(Grade::Info, "Redis 의 계정·비밀번호가 ACL 파일에 있습니다", "aclfile 로 따로 관리하고 있어 이 점검에서는 비밀번호 유무를 확인하지 못했습니다."), cmd, lines, files, note));
            return;
        }
        if exposed {
            c.push(with_evidence(
                check(Grade::Bad, "비밀번호 없는 Redis 가 바깥 주소에서 접속을 받고 있습니다", "누구나 접속해 모든 데이터를 읽고 지울 수 있습니다. Redis 는 이 상태의 서버가 공격당해 파일이 바뀌고 서버가 장악되는 사고가 많은 서비스입니다.")
                    .fix("redis.conf 에 requirepass <긴 비밀번호> 를 넣고, bind 를 127.0.0.1 로 좁히거나 방화벽으로 막으세요. 적용 후 서비스를 다시 시작합니다."),
                cmd,
                lines.clone(),
                files.clone(),
                note,
            ));
        } else {
            c.push(with_evidence(
                check(Grade::Warn, "Redis 에 비밀번호가 없습니다", "지금은 이 서버 안에서만 접속을 받지만, 같은 서버의 다른 프로그램이나 계정이 뚫리면 Redis 도 그대로 열립니다.").fix("redis.conf 에 requirepass <긴 비밀번호> (또는 ACL 사용자)를 설정하세요."),
                cmd,
                lines.clone(),
                files.clone(),
                note,
            ));
        }
    } else if pass || acl_default.is_some() {
        c.push(with_evidence(check(Grade::Good, "Redis 에 비밀번호가 설정돼 있습니다", ""), cmd, lines.clone(), files.clone(), note));
    }
    if protected_off && !pass && exposed {
        c.push(with_evidence(check(Grade::Bad, "Redis 의 보호 모드(protected-mode)가 꺼져 있습니다", "보호 모드는 비밀번호 없는 Redis 가 바깥 접속을 받는 사고를 막는 마지막 안전장치입니다."), cmd, lines.clone(), files.clone(), note));
    }
    // the settings file with the password readable by others
    if pass {
        for (_, m, owner, path) in d.files.iter().filter(|x| x.0 == Engine::Redis && x.1 & 0o004 != 0) {
            c.push(with_evidence(
                check(Grade::Warn, "Redis 설정 파일(비밀번호 포함)을 누구나 읽을 수 있습니다", format!("{path} 의 권한이 {} ({owner}) 입니다. 다른 계정이 Redis 비밀번호를 볼 수 있습니다.", mode_text(*m))).fix(&format!("sudo chmod 640 {path}  (파일 그룹이 redis 인지 확인)")),
                &format!("stat -c '%a %U:%G %n' {path}"),
                vec![format!("{} {owner} {path}", mode_text(*m))],
                Vec::new(),
                None,
            ));
        }
    }
}

fn mongo_checks(f: &Facts, ls: &[&Listen], running: bool, c: &mut Vec<Check>) {
    let d = &f.db;
    let files = files_of(d, Engine::Mongo);
    if files.is_empty() {
        return;
    }
    let cmd = "sudo grep -snEi 'bindIp|authorization|noauth|^auth|keyFile' /etc/mongod.conf /etc/mongodb.conf";
    let yaml_auth = last(&d.mongo, "authorization").map(|s| s.value.to_ascii_lowercase());
    let ini_auth = last(&d.mongo, "auth").map(|s| truthy(&s.value));
    let ini_noauth = last(&d.mongo, "noauth").map(|s| truthy(&s.value));
    let auth_on = yaml_auth.as_deref() == Some("enabled") || ini_auth == Some(true) || (last(&d.mongo, "keyFile").is_some());
    let auth_off = ini_noauth == Some(true) || ini_auth == Some(false);
    let lines: Vec<String> = ["bindIp", "bindIpAll", "bind_ip", "port", "authorization", "auth", "noauth", "keyFile"].iter().filter_map(|k| last(&d.mongo, k)).map(|s| format!("{}  {} = {}", at(s), s.key, s.value)).collect();
    let exposed = wild(ls) || ls.iter().any(|l| l.scope == Scope::Specific);
    if !running && !auth_on {
        // installed but not running: nothing can connect now
    } else if auth_on && !auth_off {
        c.push(with_evidence(check(Grade::Good, "MongoDB 의 인증이 켜져 있습니다", ""), cmd, lines, files, None));
    } else if exposed {
        c.push(with_evidence(
            check(Grade::Bad, "인증이 꺼진 MongoDB 가 바깥 주소에서 접속을 받고 있습니다", "누구나 접속해 모든 데이터를 읽고 지울 수 있습니다. 인터넷에 열린 MongoDB 가 데이터를 통째로 털리고 협박당하는 사고가 가장 흔합니다.")
                .fix("mongod.conf 에 security: authorization: enabled 를 넣고 관리자 계정을 만든 뒤 다시 시작하세요. bindIp 도 127.0.0.1 로 좁히거나 방화벽으로 막으세요."),
            cmd,
            lines,
            files,
            Some("authorization 설정이 없으면 인증이 꺼진 상태입니다."),
        ));
    } else {
        c.push(with_evidence(
            check(Grade::Warn, "MongoDB 의 인증이 켜져 있지 않습니다", "지금은 이 서버 안에서만 접속을 받지만, 같은 서버의 다른 프로그램이나 계정이 뚫리면 DB 도 그대로 열립니다.").fix("mongod.conf 에 security: authorization: enabled"),
            cmd,
            lines,
            files,
            Some("authorization 설정이 없으면 인증이 꺼진 상태입니다."),
        ));
    }
}

fn backup_check(f: &Facts, c: &mut Vec<Check>) {
    let d = &f.db;
    let jobs = &d.backup_jobs;
    let cmd = "sudo grep -rslE 'mysqldump|pg_dump|mongodump|pgbackrest|xtrabackup' /etc/cron* /var/spool/cron /etc/systemd/system; systemctl list-timers --all | grep -iE 'backup|dump'";
    let age_days = match (d.backup_file.as_ref(), f.now) {
        (Some((t, _)), Some(now)) => Some(now.saturating_sub(*t) / 86_400),
        _ => None,
    };
    let mut lines: Vec<String> = jobs.iter().map(|j| format!("백업 작업: {j}")).collect();
    if let Some((t, p)) = &d.backup_file {
        lines.push(format!("가장 최근 백업 파일: {p} ({} 일 전, 수정 시각 {t})", age_days.map_or("?".to_string(), |a| a.to_string())));
    }
    match (jobs.is_empty(), age_days) {
        (false, Some(a)) if a > 8 => c.push(with_evidence(check(Grade::Warn, "DB 백업 작업은 있지만 최근 백업 파일이 없습니다", format!("가장 최근 백업 파일이 {a}일 전입니다. 작업이 실패하고 있을 수 있습니다.")).fix("작업 로그와 디스크 공간을 확인하세요. 복원 연습도 가끔 해 보는 것이 좋습니다."), cmd, lines, Vec::new(), None)),
        (false, _) => c.push(with_evidence(check(Grade::Good, "DB 백업 작업이 보입니다", "백업이 실제로 복원되는지는 이 점검으로 알 수 없습니다. 가끔 복원해 보세요."), cmd, lines, Vec::new(), None)),
        (true, Some(a)) if a <= 8 => c.push(with_evidence(check(Grade::Good, "최근 DB 백업 파일이 있습니다", format!("가장 최근 파일이 {a}일 전입니다.")), cmd, lines, Vec::new(), None)),
        (true, Some(a)) => c.push(with_evidence(check(Grade::Warn, "DB 백업 파일이 오래됐습니다", format!("가장 최근 파일이 {a}일 전입니다. 자동 백업이 멈췄을 수 있습니다.")).fix("백업 작업을 확인하세요."), cmd, lines, Vec::new(), None)),
        (true, None) => c.push(with_evidence(check(Grade::Info, "DB 백업 작업이나 백업 파일이 보이지 않습니다", "흔한 위치(cron·systemd 타이머, /var/backups 등)에서 찾지 못했습니다. 다른 서버·클라우드 스냅샷·DB 자체 기능으로 백업하고 있다면 무시해도 됩니다. 그렇지 않다면 DB 는 디스크가 망가지는 순간 되돌릴 수 없습니다.").fix("mysqldump / pg_dump / mongodump 를 cron 이나 systemd 타이머로 정기 실행하고 다른 곳에 보관하세요."), cmd, Vec::new(), Vec::new(), Some("찾아본 위치에 아무것도 없습니다."))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTEN: &str = "ESS_LISTEN=tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:((\"sshd\",pid=614,fd=3))\n";

    fn facts(lines: &str) -> Facts {
        parse_facts(&format!("ESS_UID=0\nESS_BEGIN\nESS_NOW=2000000\n{lines}ESS_END\n"))
    }

    fn sec(f: &Facts) -> Section {
        db_section(f).expect("a database section")
    }

    fn find<'a>(s: &'a Section, part: &str) -> Option<&'a Check> {
        s.checks.iter().find(|c| c.title.contains(part))
    }

    fn grade(s: &Section, part: &str) -> Option<Grade> {
        find(s, part).map(|c| c.grade)
    }

    #[test]
    fn a_server_without_a_database_gets_no_section() {
        assert!(db_section(&facts(LISTEN)).is_none());
        // an engine's usual port opened by an unknown program only counts as a container note, never a verdict
        let f = facts("ESS_LISTEN=tcp   LISTEN 0      4096         0.0.0.0:3306       0.0.0.0:*    users:((\"docker-proxy\",pid=7,fd=4))\n");
        let s = sec(&f);
        assert_eq!(s.checks.len(), 1);
        assert_eq!(s.checks[0].grade, Grade::Info);
        assert!(s.checks[0].title.contains("컨테이너"));
    }

    #[test]
    fn only_a_left_over_account_is_called_that() {
        let s = sec(&facts("ESS_DB_ACCT=postgres postgres /bin/bash\n"));
        assert_eq!(s.checks.len(), 1, "{:?}", s.checks);
        assert!(s.checks[0].title.contains("계정만 남아"));
        assert_eq!(s.checks[0].grade, Grade::Info);
    }

    #[test]
    fn mysql_without_a_password_check_is_bad_and_loopback_is_good() {
        let s = sec(&facts(
            "ESS_DB_ACCT=mysql mysql /bin/false\nESS_DB_PROC=mysql mysql\nESS_DB_FILE=mysql 644 root:root /etc/mysql/my.cnf\n\
ESS_DB_MY=/etc/mysql/my.cnf|7|mysqld|skip_grant_tables|\nESS_DB_MY=/etc/mysql/my.cnf|8|mysqld|bind_address|0.0.0.0\nESS_DB_MY=/etc/mysql/my.cnf|9|mysqld|local_infile|1\n\
ESS_LISTEN=tcp   LISTEN 0      511          0.0.0.0:3306       0.0.0.0:*    users:((\"mysqld\",pid=900,fd=21))\n",
        ));
        assert_eq!(grade(&s, "skip-grant-tables"), Some(Grade::Bad));
        assert_eq!(grade(&s, "모든 주소의 접속을 허용"), Some(Grade::Info), "exposure is graded by the ports section, not twice");
        assert_eq!(grade(&s, "LOCAL INFILE"), Some(Grade::Warn));
        assert_eq!(grade(&s, "실행 중"), Some(Grade::Info));
        let ev = find(&s, "skip-grant-tables").unwrap().evidence.as_ref().unwrap();
        assert!(ev.lines[0].contains("/etc/mysql/my.cnf:7"), "{ev:?}");

        let s = sec(&facts(
            "ESS_DB_PROC=mysql mysql\nESS_DB_FILE=mysql 644 root:root /etc/mysql/my.cnf\nESS_DB_MY=/etc/mysql/my.cnf|8|mysqld|bind_address|127.0.0.1\n\
ESS_LISTEN=tcp   LISTEN 0      511        127.0.0.1:3306       0.0.0.0:*    users:((\"mysqld\",pid=900,fd=21))\n",
        ));
        assert_eq!(grade(&s, "이 서버 안에서만"), Some(Grade::Good));
        assert_eq!(grade(&s, "실행 중"), Some(Grade::Good));
        assert!(s.checks.iter().all(|c| !matches!(c.grade, Grade::Bad | Grade::Warn)), "{:?}", s.checks);
    }

    #[test]
    fn a_password_in_a_config_is_bad_only_when_others_can_read_it() {
        let base = "ESS_DB_PROC=mysql mysql\nESS_DB_MY=/etc/mysql/debian.cnf|3|client|password|set\n";
        let open = sec(&facts(&format!("{base}ESS_DB_FILE=mysql 644 root:root /etc/mysql/debian.cnf\n")));
        let c = find(&open, "누구나 읽을 수 있습니다").expect("world readable");
        assert_eq!(c.grade, Grade::Bad);
        assert!(!c.evidence.as_ref().unwrap().lines.iter().any(|l| l.contains("secret")), "the value is never shown");
        let closed = sec(&facts(&format!("{base}ESS_DB_FILE=mysql 600 root:root /etc/mysql/debian.cnf\n")));
        assert_eq!(grade(&closed, "평문으로 적혀"), Some(Grade::Info));
        assert!(find(&closed, "누구나 읽을 수 있습니다").is_none());
    }

    #[test]
    fn postgres_hba_rules_are_read_by_column() {
        let s = sec(&facts(
            "ESS_DB_PROC=postgres postgres\nESS_DB_FILE=postgres 640 postgres:postgres /etc/postgresql/16/main/pg_hba.conf\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|1|local all postgres peer\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|2|local all all trust\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|3|host all all 127.0.0.1/32 trust\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|4|host all all 10.0.0.0 255.0.0.0 trust\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|5|host all all 0.0.0.0/0 scram-sha-256\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|6|host all all ::/0 password\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|7|host replication all 192.168.0.0/24 md5\n",
        ));
        assert_eq!(grade(&s, "다른 컴퓨터에서 오는 접속을 비밀번호 없이"), Some(Grade::Bad));
        let remote = &find(&s, "다른 컴퓨터에서 오는 접속을 비밀번호 없이").unwrap().evidence.as_ref().unwrap().lines;
        assert_eq!(remote.len(), 1, "only the 10.0.0.0/255.0.0.0 rule (the mask column is not the method): {remote:?}");
        assert!(remote[0].contains(":4  "));
        let local = &find(&s, "이 서버 안의 접속을 비밀번호 없이").unwrap().evidence.as_ref().unwrap().lines;
        assert_eq!(local.len(), 2, "{local:?}");
        assert_eq!(grade(&s, "암호화하지 않고"), Some(Grade::Warn));
        assert_eq!(grade(&s, "어느 주소에서든"), Some(Grade::Warn));
        assert_eq!(grade(&s, "오래된 비밀번호 방식"), Some(Grade::Info));
    }

    #[test]
    fn postgres_with_peer_and_scram_only_is_quiet() {
        let s = sec(&facts(
            "ESS_DB_PROC=postgres postgres\nESS_DB_FILE=postgres 640 postgres:postgres /etc/postgresql/16/main/pg_hba.conf\n\
ESS_DB_PGCONF=/etc/postgresql/16/main/postgresql.conf|3|listen_addresses|localhost\n\
ESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|1|local all postgres peer\nESS_DB_PGHBA=/etc/postgresql/16/main/pg_hba.conf|2|host all all 127.0.0.1/32 scram-sha-256\n\
ESS_DB_DIR=postgres 700 postgres:postgres /var/lib/postgresql/16/main\n",
        ));
        assert!(s.checks.iter().all(|c| !matches!(c.grade, Grade::Bad | Grade::Warn | Grade::Unknown)), "{:?}", s.checks);
        assert_eq!(grade(&s, "이 서버 안에서만"), Some(Grade::Good));
    }

    #[test]
    fn redis_without_a_password_depends_on_who_can_reach_it() {
        let conf = "ESS_DB_PROC=redis redis\nESS_DB_FILE=redis 640 redis:redis /etc/redis/redis.conf\nESS_DB_REDIS=/etc/redis/redis.conf|1|port|6379\n";
        let wild = sec(&facts(&format!("{conf}ESS_LISTEN=tcp   LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*    users:((\"redis-server\",pid=901,fd=6))\n")));
        assert_eq!(grade(&wild, "비밀번호 없는 Redis"), Some(Grade::Bad));
        let local = sec(&facts(&format!("{conf}ESS_LISTEN=tcp   LISTEN 0      511        127.0.0.1:6379       0.0.0.0:*    users:((\"redis-server\",pid=901,fd=6))\n")));
        assert_eq!(grade(&local, "Redis 에 비밀번호가 없습니다"), Some(Grade::Warn));
        let with = sec(&facts(&format!("{conf}ESS_DB_REDIS=/etc/redis/redis.conf|2|requirepass|set\nESS_LISTEN=tcp   LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*    users:((\"redis-server\",pid=901,fd=6))\n")));
        assert_eq!(grade(&with, "비밀번호가 설정돼"), Some(Grade::Good));
        assert!(with.checks.iter().all(|c| c.grade != Grade::Bad), "{:?}", with.checks);
        // `user default ... nopass` is no password either, even when requirepass is absent
        let acl = sec(&facts("ESS_DB_PROC=redis redis\nESS_DB_FILE=redis 640 redis:redis /etc/redis/redis.conf\nESS_DB_REDIS=/etc/redis/redis.conf|4|user|default nopass\nESS_LISTEN=tcp   LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*    users:((\"redis-server\",pid=901,fd=6))\n"));
        assert_eq!(grade(&acl, "비밀번호 없는 Redis"), Some(Grade::Bad));
        // and protected-mode off on top of that
        let pm = sec(&facts(&format!("{conf}ESS_DB_REDIS=/etc/redis/redis.conf|5|protected-mode|no\nESS_LISTEN=tcp   LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*    users:((\"redis-server\",pid=901,fd=6))\n")));
        assert_eq!(grade(&pm, "보호 모드"), Some(Grade::Bad));
    }

    #[test]
    fn an_installed_but_stopped_server_is_not_a_finding() {
        let s = sec(&facts("ESS_DB_BIN=redis redis-server\nESS_DB_FILE=redis 640 redis:redis /etc/redis/redis.conf\nESS_DB_REDIS=/etc/redis/redis.conf|1|port|6379\n"));
        assert_eq!(grade(&s, "설치돼 있지만 실행 중이 아닙니다"), Some(Grade::Info));
        assert!(s.checks.iter().all(|c| !matches!(c.grade, Grade::Bad | Grade::Warn)), "{:?}", s.checks);
        let s = sec(&facts("ESS_DB_BIN=mongo mongod\nESS_DB_FILE=mongo 644 root:root /etc/mongod.conf\n"));
        assert!(s.checks.iter().all(|c| !matches!(c.grade, Grade::Bad | Grade::Warn)), "{:?}", s.checks);
    }

    #[test]
    fn mongodb_needs_authorization() {
        let conf = "ESS_DB_PROC=mongo mongodb\nESS_DB_FILE=mongo 644 root:root /etc/mongod.conf\nESS_DB_MONGO=/etc/mongod.conf|5|bindIp|0.0.0.0\n";
        let l = "ESS_LISTEN=tcp   LISTEN 0      4096         0.0.0.0:27017      0.0.0.0:*    users:((\"mongod\",pid=11,fd=9))\n";
        assert_eq!(grade(&sec(&facts(&format!("{conf}{l}"))), "인증이 꺼진 MongoDB"), Some(Grade::Bad));
        let lo = "ESS_LISTEN=tcp   LISTEN 0      4096       127.0.0.1:27017      0.0.0.0:*    users:((\"mongod\",pid=11,fd=9))\n";
        assert_eq!(grade(&sec(&facts(&format!("{conf}{lo}"))), "인증이 켜져 있지 않습니다"), Some(Grade::Warn));
        assert_eq!(grade(&sec(&facts(&format!("{conf}ESS_DB_MONGO=/etc/mongod.conf|9|authorization|enabled\n{l}"))), "인증이 켜져 있습니다"), Some(Grade::Good));
        assert_eq!(grade(&sec(&facts(&format!("{conf}ESS_DB_MONGO=/etc/mongod.conf|9|auth|false\n{lo}"))), "인증이 켜져 있지 않습니다"), Some(Grade::Warn));
    }

    #[test]
    fn a_file_that_could_not_be_read_is_unknown_not_fine() {
        let s = sec(&facts("ESS_DB_PROC=mysql mysql\nESS_DB_UNREADABLE=mysql /etc/mysql/my.cnf\n"));
        assert_eq!(grade(&s, "읽지 못했습니다"), Some(Grade::Unknown));
        assert!(!s.checks.iter().any(|c| c.grade == Grade::Good && c.title.contains("안에서만")));
    }

    #[test]
    fn data_folder_permissions_and_root_processes() {
        let s = sec(&facts("ESS_DB_PROC=mysql root\nESS_DB_FILE=mysql 644 root:root /etc/my.cnf\nESS_DB_DIR=mysql 755 mysql:mysql /var/lib/mysql\nESS_DB_OPEN=mysql 644 mysql:mysql /var/lib/mysql/app/t.ibd\n"));
        assert_eq!(grade(&s, "root 권한으로"), Some(Grade::Warn));
        assert_eq!(grade(&s, "데이터 폴더를 다른 사용자도"), Some(Grade::Warn));
        // the usual MariaDB folder: others may list it, its files are the database's alone
        let s = sec(&facts("ESS_DB_PROC=mysql mysql\nESS_DB_DIR=mysql 755 mysql:mysql /var/lib/mysql\n"));
        assert!(find(&s, "데이터 폴더를 다른 사용자도").is_none());
        assert_eq!(grade(&s, "목록이 다른 계정에게 보입니다"), Some(Grade::Info));
        let s = sec(&facts("ESS_DB_PROC=redis redis\nESS_DB_FILE=redis 640 redis:redis /etc/redis/redis.conf\nESS_DB_DIR=redis 777 redis:redis /var/lib/redis\n"));
        assert_eq!(grade(&s, "데이터 폴더를 누구나 고칠"), Some(Grade::Bad));
        let s = sec(&facts("ESS_DB_PROC=postgres root\nESS_DB_FILE=postgres 640 postgres:postgres /etc/postgresql/16/main/pg_hba.conf\n"));
        assert!(find(&s, "root 권한으로").is_none(), "postgres refuses to run as root, so that line is not a finding");
    }

    #[test]
    fn backups_are_judged_by_jobs_and_the_newest_file() {
        let base = "ESS_DB_PROC=mysql mysql\nESS_DB_FILE=mysql 600 root:root /etc/my.cnf\n";
        let none = sec(&facts(base));
        assert_eq!(grade(&none, "백업 작업이나 백업 파일이 보이지 않습니다"), Some(Grade::Info));
        let job = sec(&facts(&format!("{base}ESS_DB_BACKUPJOB=/etc/cron.d/dump\nESS_DB_BACKUPFILE=1990000 /var/backups/a.sql.gz\n")));
        assert_eq!(grade(&job, "백업 작업이 보입니다"), Some(Grade::Good));
        let stale = sec(&facts(&format!("{base}ESS_DB_BACKUPJOB=/etc/cron.d/dump\nESS_DB_BACKUPFILE=1000000 /var/backups/a.sql.gz\n")));
        assert_eq!(grade(&stale, "최근 백업 파일이 없습니다"), Some(Grade::Warn));
        let fresh_only = sec(&facts(&format!("{base}ESS_DB_BACKUPFILE=1990000 /var/backups/a.sql.gz\n")));
        assert_eq!(grade(&fresh_only, "최근 DB 백업 파일이 있습니다"), Some(Grade::Good));
        let old_only = sec(&facts(&format!("{base}ESS_DB_BACKUPFILE=1000000 /var/backups/a.sql.gz\n")));
        assert_eq!(grade(&old_only, "백업 파일이 오래됐습니다"), Some(Grade::Warn));
    }

    #[test]
    fn the_section_reaches_the_report_with_its_own_evidence() {
        let f = facts(&format!("{LISTEN}ESS_DB_PROC=mysql mysql\nESS_DB_FILE=mysql 644 root:root /etc/my.cnf\nESS_DB_MY=/etc/my.cnf|2|mysqld|skip_grant_tables|\n"));
        let r = build_report(&f, None, None, Admin::Root, true, "root", vec![]);
        let s = r.sections.iter().find(|s| s.id == "db").expect("db section in the report");
        assert_eq!(s.title, "데이터베이스");
        let c = s.checks.iter().find(|c| c.title.contains("skip-grant-tables")).unwrap();
        let ev = c.evidence.as_ref().expect("evidence kept by attach()");
        assert!(ev.lines[0].contains("/etc/my.cnf:2"));
        assert!(ev.command.contains("skip"));
        // no database: no section
        let r = build_report(&facts(LISTEN), None, None, Admin::Root, true, "root", vec![]);
        assert!(r.sections.iter().all(|s| s.id != "db"));
    }

    // ---- the script itself, against a made-up root ----

    #[cfg(unix)]
    mod script {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;

        fn put(root: &Path, rel: &str, text: &str, mode: u32) {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn fake_root(tag: &str) -> std::path::PathBuf {
            let root = std::env::temp_dir().join(format!("ess-dbroot-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            put(&root, "etc/passwd", "root:x:0:0::/root:/bin/bash\nmysql:x:110:110::/nonexistent:/bin/false\npostgres:x:111:111::/var/lib/postgresql:/bin/bash\nredis:x:112:112::/var/lib/redis:/usr/sbin/nologin\n", 0o644);
            put(&root, "etc/mysql/my.cnf", "[client]\nport=3306\n[mysqld]\nbind-address = 0.0.0.0 # all\nskip-grant-tables\nlocal-infile=1\n[mysqldump]\npassword = hunter2\n", 0o644);
            put(&root, "etc/postgresql/16/main/postgresql.conf", "listen_addresses = '*'   # everywhere\n#ssl = off\nport = 5432\n", 0o644);
            put(&root, "etc/postgresql/16/main/pg_hba.conf", "# comment\nlocal   all   postgres   peer\nhost    all   all   0.0.0.0/0   trust\nhost all all 10.0.0.0 255.0.0.0 md5\n", 0o640);
            put(&root, "etc/redis/redis.conf", "bind 0.0.0.0\nprotected-mode no\nport 6379\nuser default on nopass ~* +@all\n# requirepass foo\n", 0o644);
            put(&root, "etc/mongod.conf", "net:\n  port: 27017\n  bindIp: 0.0.0.0\n#security:\n", 0o644);
            put(&root, "var/lib/mysql/x", "", 0o644);
            std::fs::set_permissions(root.join("var/lib/mysql"), std::fs::Permissions::from_mode(0o755)).unwrap();
            put(&root, "var/backups/db.sql.gz", "x", 0o644);
            put(&root, "etc/cron.d/dump", "0 3 * * * root mysqldump --all-databases > /var/backups/db.sql\n", 0o644);
            root
        }

        fn run_gnu(root: &Path) -> String {
            use std::io::Write;
            let script = format!("ESS_DBROOT={}\nexport ESS_DBROOT\n{}", root.display(), include_str!("audit_db.sh"));
            let mut child = std::process::Command::new("sh").arg("-s").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
            String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).into_owned()
        }

        fn judge(out: &str) {
            assert!(out.contains("ESS_DB_ACCT=mysql mysql /bin/false"), "{out}");
            assert!(out.contains("ESS_DB_ACCT=postgres postgres /bin/bash"), "{out}");
            assert!(out.contains("ESS_DB_ACCT=redis redis /usr/sbin/nologin"), "{out}");
            assert!(out.contains("|mysqld|skip_grant_tables|"), "{out}");
            assert!(out.contains("|mysqld|bind_address|0.0.0.0\n"), "comment removed: {out}");
            assert!(out.contains("|mysqldump|password|set"), "{out}");
            assert!(!out.contains("hunter2"), "a password value is never printed: {out}");
            assert!(out.contains("ESS_DB_FILE=mysql 644 "), "{out}");
            assert!(out.contains("ESS_DB_PGCONF=/etc/postgresql/16/main/postgresql.conf|1|listen_addresses|*\n"), "{out}");
            assert!(out.contains("pg_hba.conf|3|host all all 0.0.0.0/0 trust"), "{out}");
            assert!(!out.contains("|requirepass|"), "commented out requirepass is not a setting: {out}");
            assert!(out.contains("redis.conf|4|user|default nopass"), "{out}");
            assert!(out.contains("|protected-mode|no"), "{out}");
            assert!(out.contains("|bindIp|0.0.0.0"), "{out}");
            assert!(out.contains("ESS_DB_DIR=mysql 755 "), "{out}");
            assert!(out.contains("ESS_DB_BACKUPJOB=/etc/cron.d/dump"), "{out}");
            assert!(out.contains("ESS_DB_BACKUPFILE=") && out.contains(" /var/backups/db.sql.gz"), "{out}");
            // and the Rust side turns exactly that into verdicts
            let f = facts(out);
            let s = sec(&f);
            assert_eq!(grade(&s, "skip-grant-tables"), Some(Grade::Bad));
            assert_eq!(grade(&s, "다른 컴퓨터에서 오는 접속을 비밀번호 없이"), Some(Grade::Bad));
            assert!(f.db.hba.iter().any(|h| h.2 == "host all all 10.0.0.0 255.0.0.0 md5"), "{:?}", f.db.hba);
            assert_eq!(grade(&s, "오래된 비밀번호 방식"), Some(Grade::Info));
        }

        #[test]
        fn only_files_another_account_can_reach_count_as_open_even_behind_a_linked_folder() {
            let root = std::env::temp_dir().join(format!("ess-dbopen-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let chmod = |rel: &str, m: u32| std::fs::set_permissions(root.join(rel), std::fs::Permissions::from_mode(m)).unwrap();
            put(&root, "etc/passwd", "mysql:x:110:110::/nonexistent:/bin/false\n", 0o644);
            put(&root, "etc/my.cnf", "[mysqld]\n", 0o644);
            // the data folder was moved to another disk and linked back
            put(&root, "data/mysql/ibdata1", "", 0o660);
            put(&root, "data/mysql/debian-10.11.flag", "", 0o644);
            put(&root, "data/mysql/app/t.ibd", "", 0o644);
            chmod("data/mysql/app", 0o700);
            chmod("data/mysql", 0o755);
            std::fs::create_dir_all(root.join("var/lib")).unwrap();
            std::os::unix::fs::symlink(root.join("data/mysql"), root.join("var/lib/mysql")).unwrap();
            let out = run_gnu(&root);
            assert!(out.contains("ESS_DB_DIR=mysql 755 "), "the folder's own mode, not the link's 777: {out}");
            assert!(!out.contains("ESS_DB_OPEN"), "{out}");
            // the real problem of the same kind: the database's folder is opened up
            chmod("data/mysql/app", 0o755);
            let out = run_gnu(&root);
            assert!(out.contains("ESS_DB_OPEN=mysql 644 ") && out.contains("/var/lib/mysql/app/t.ibd"), "{out}");
            assert_eq!(grade(&sec(&facts(&out)), "데이터 폴더를 다른 사용자도"), Some(Grade::Warn));
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn the_script_reads_a_made_up_root_with_the_normal_tools() {
            let root = fake_root("gnu");
            judge(&run_gnu(&root));
            let _ = std::fs::remove_dir_all(&root);
        }

        /// A PATH that has everything except awk (a minimal image, such as a fresh Fedora WSL rootfs).
        fn path_without_awk(tag: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!("ess-dbnoawk-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for d in ["/usr/bin", "/bin"] {
                let Ok(rd) = std::fs::read_dir(d) else { continue };
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_string();
                    if n.contains("awk") { continue; }
                    let _ = std::os::unix::fs::symlink(e.path(), dir.join(&n));
                }
            }
            dir
        }

        #[test]
        fn the_script_gives_the_same_answer_on_a_machine_without_awk() {
            use std::io::Write;
            let root = fake_root("noawk");
            let bin = path_without_awk("db");
            let script = format!("ESS_DBROOT={}\nexport ESS_DBROOT\n{}", root.display(), include_str!("audit_db.sh"));
            let mut child = std::process::Command::new("/bin/sh").arg("-s").env("PATH", &bin).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
            let o = child.wait_with_output().unwrap();
            let without = String::from_utf8_lossy(&o.stdout).into_owned();
            assert!(!String::from_utf8_lossy(&o.stderr).contains("not found"), "{}", String::from_utf8_lossy(&o.stderr));
            judge(&without);
            // the very same lines as with awk (the programs found on this machine may differ only in the ESS_DB_BIN/PROC lines)
            let keep = |t: &str| -> Vec<String> { t.lines().filter(|l| !l.starts_with("ESS_DB_BIN=") && !l.starts_with("ESS_DB_PROC=") && !l.starts_with("ESS_DB_BACKUPJOB=timer")).map(str::to_string).collect() };
            assert_eq!(keep(&without), keep(&run_gnu(&root)), "the readings differ without awk");
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&bin);
        }

        #[test]
        fn the_script_gives_the_same_answer_with_busybox_tools() {
            let Some(tools) = crate::testsh::busybox_tools("db") else { return };
            let root = fake_root("bb");
            let script = format!("ESS_DBROOT={}\nexport ESS_DBROOT\n{}", root.display(), include_str!("audit_db.sh"));
            let out = crate::testsh::run_script(&tools, &script);
            judge(&out);
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn nothing_is_printed_on_a_server_without_databases() {
            let root = std::env::temp_dir().join(format!("ess-dbroot-none-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            put(&root, "etc/passwd", "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n", 0o644);
            let out = run_gnu(&root);
            // (programs installed on the machine running the test may still show up as ESS_DB_BIN)
            assert!(!out.contains("ESS_DB_ACCT") && !out.contains("ESS_DB_FILE") && !out.contains("ESS_DB_MY") && !out.contains("ESS_DB_DIR"), "{out}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
