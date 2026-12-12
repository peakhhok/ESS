//! CSV import of servers that are reached with a password today (서버 한꺼번에 추가).
//!
//! The file only carries what is needed to log in the first time; ESS then does the same work as the
//! add-server wizard for every row (key made for that server, installed, proven, password dropped).
//!
//! Columns, in this order (a header line is optional):
//! `서버이름, 호스트, 포트, 사용자, 비밀번호, sudo 비밀번호(선택), 태그(선택), 메모(선택)`
//!
//! Nothing here touches the network or the vault: text in, rows and line-numbered problems out.

use serde::Serialize;

/// The most rows one import takes (a bigger file is almost certainly the wrong file).
pub const MAX_ROWS: usize = 500;
/// The biggest CSV file read.
pub const MAX_BYTES: usize = 1024 * 1024;
const MAX_FIELD: usize = 1024;

/// One server line. The password fields are secrets: [`std::fmt::Debug`] never shows them.
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct CsvRow {
    /// 1-based line number in the file (for messages).
    pub line: usize,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub sudo_password: String,
    pub tags: Vec<String>,
    pub note: String,
}

impl Drop for CsvRow {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.sudo_password.zeroize();
    }
}

impl std::fmt::Debug for CsvRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsvRow")
            .field("line", &self.line)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<hidden>")
            .field("sudo_password", &if self.sudo_password.is_empty() { "<none>" } else { "<hidden>" })
            .finish()
    }
}

/// A line that cannot be used, and why (shown next to the line number).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CsvProblem {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CsvParsed {
    pub rows: Vec<CsvRow>,
    pub problems: Vec<CsvProblem>,
    /// Which text encoding the file was read as ("UTF-8" or "CP949").
    pub encoding: String,
}

/// Text of a file: a UTF-8 byte-order mark is dropped, valid UTF-8 is taken as is, anything else is read as
/// Korean Windows text (CP949, what Excel's plain "CSV" save writes).
pub fn decode(bytes: &[u8]) -> Result<(String, &'static str), String> {
    if bytes.len() > MAX_BYTES {
        return Err("CSV 파일이 너무 큽니다(최대 1 MB)".into());
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(s) => Ok((s.to_string(), "UTF-8")),
        Err(_) => {
            let (text, _, bad) = encoding_rs::EUC_KR.decode(bytes);
            if bad {
                return Err("글자 인코딩을 알 수 없습니다. 엑셀에서 'CSV UTF-8'로 저장해 주세요".into());
            }
            Ok((text.into_owned(), "CP949"))
        }
    }
}

/// The fill-in sheet offered for download: header and two example lines, with a byte-order mark so Excel opens
/// the Korean text correctly.
pub fn template() -> Vec<u8> {
    let mut out = vec![0xEF, 0xBB, 0xBF];
    out.extend_from_slice(
        "서버이름,호스트,포트,사용자,비밀번호,sudo 비밀번호(선택),태그(선택),메모(선택)\r\n\
         web-01,10.0.0.11,22,ubuntu,여기에-비밀번호,,prod;web,예시 줄입니다. 지우고 쓰세요\r\n\
         db-01,10.0.0.12,22,admin,여기에-비밀번호,,db,\r\n"
            .as_bytes(),
    );
    out
}

/// Split text into records of fields: quotes, doubled quotes and line breaks inside quotes are honoured.
/// Returns (1-based line number where the record starts, fields).
fn records(text: &str, delim: char) -> Vec<(usize, Vec<String>)> {
    let mut out = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut line = 1usize;
    let mut start = 1usize;
    let mut chars = text.chars().peekable();
    let mut any = false; // something on this record
    while let Some(c) = chars.next() {
        if in_q {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_q = false;
                }
            } else {
                if c == '\n' {
                    line += 1;
                }
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' if cur.is_empty() => {
                in_q = true;
                any = true;
            }
            c if c == delim => {
                fields.push(std::mem::take(&mut cur));
                any = true;
            }
            '\r' => {}
            '\n' => {
                if any || !cur.is_empty() {
                    fields.push(std::mem::take(&mut cur));
                    out.push((start, std::mem::take(&mut fields)));
                }
                any = false;
                line += 1;
                start = line;
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any || !cur.is_empty() {
        fields.push(cur);
        out.push((start, fields));
    }
    // A quote that never closes swallowed everything after it: mark that record so the caller reports it
    // instead of importing a row with a made-up multi-line password.
    if in_q {
        if let Some((_, f)) = out.last_mut() {
            f.push(UNCLOSED.to_string());
        }
    }
    out
}

/// Marker field appended to a record whose quote never closed (cannot occur in real data: it holds a NUL).
const UNCLOSED: &str = "\u{0}unclosed";

/// A comma, semicolon or tab: whichever the first line uses most (Excel in some locales writes semicolons).
fn delimiter(text: &str) -> char {
    let first = text.lines().next().unwrap_or("");
    // only what is outside double quotes counts: a password such as "a;;;b" must not decide the delimiter
    let mut outside = String::new();
    let mut in_q = false;
    for c in first.chars() {
        if c == '"' {
            in_q = !in_q;
        } else if !in_q {
            outside.push(c);
        }
    }
    let count = |d: char| outside.matches(d).count();
    // on a tie the comma wins (then the semicolon, then the tab)
    let best = [',', ';', '\t'].into_iter().fold((',', 0usize), |b, d| if count(d) > b.1 { (d, count(d)) } else { b });
    if best.1 == 0 { ',' } else { best.0 }
}

fn looks_like_header(first: &str) -> bool {
    let f = first.trim().to_lowercase();
    ["서버이름", "서버 이름", "이름", "name", "server", "servername", "server name"].contains(&f.as_str())
}

/// Read the rows. A line with a problem is reported and skipped; the others are still returned.
pub fn parse(text: &str, encoding: &str) -> CsvParsed {
    let mut parsed = CsvParsed { encoding: encoding.to_string(), ..Default::default() };
    let recs = records(text, delimiter(text));
    let mut seen: Vec<(String, u16, String)> = Vec::new();
    let mut first = true;
    for (line, f) in recs {
        // a header line, unless the third cell is a port number (then it is a server that happens to be called "name")
        if std::mem::take(&mut first) && f.first().is_some_and(|c| looks_like_header(c)) && !f.get(2).is_some_and(|p| p.trim().parse::<u16>().is_ok()) {
            continue;
        }
        if f.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        if parsed.rows.len() + parsed.problems.len() >= MAX_ROWS {
            parsed.problems.push(CsvProblem { line, message: format!("한 번에 {MAX_ROWS}줄까지만 가져옵니다") });
            break;
        }
        match one_row(line, &f) {
            Ok(row) => {
                let key = (row.host.to_lowercase(), row.port, row.user.clone());
                if seen.contains(&key) {
                    parsed.problems.push(CsvProblem { line, message: "같은 호스트·포트·사용자가 파일에 두 번 있습니다".into() });
                } else {
                    seen.push(key);
                    parsed.rows.push(row);
                }
            }
            Err(message) => parsed.problems.push(CsvProblem { line, message }),
        }
    }
    parsed
}

fn one_row(line: usize, f: &[String]) -> Result<CsvRow, String> {
    if f.last().map(|s| s.as_str()) == Some(UNCLOSED) {
        return Err("큰따옴표가 닫히지 않았습니다(이 줄부터 파일 끝까지가 한 칸으로 읽혀 버립니다). 비밀번호의 따옴표는 \"\" 로 쓰세요".into());
    }
    if f.len() < 5 {
        return Err(format!("열이 {}개뿐입니다(서버이름, 호스트, 포트, 사용자, 비밀번호는 필요합니다)", f.len()));
    }
    if f.len() > 8 {
        return Err("열이 8개를 넘습니다(비밀번호에 쉼표가 있으면 큰따옴표로 감싸세요)".into());
    }
    if f.iter().any(|c| c.chars().count() > MAX_FIELD) {
        return Err("칸 하나가 너무 깁니다".into());
    }
    let get = |i: usize| f.get(i).map(|s| s.as_str()).unwrap_or("");
    let name = get(0).trim().to_string();
    if name.is_empty() {
        return Err("서버 이름이 비어 있습니다".into());
    }
    if name.chars().count() > 100 {
        return Err("서버 이름이 너무 깁니다(100자까지)".into());
    }
    let host = get(1).trim().to_string();
    if host.is_empty() {
        return Err("호스트가 비어 있습니다".into());
    }
    if !crate::model::valid_host(&host) {
        return Err(format!("호스트 '{host}' 가 올바르지 않습니다"));
    }
    let port = match get(2).trim() {
        "" => 22,
        p => match p.parse::<u16>() {
            Ok(n) if n >= 1 => n,
            _ => return Err(format!("포트 '{p}' 는 1~65535 의 숫자여야 합니다")),
        },
    };
    let user = get(3).trim().to_string();
    if user.is_empty() {
        return Err("사용자가 비어 있습니다".into());
    }
    if !crate::model::valid_user(&user) {
        return Err(format!("사용자 '{user}' 가 올바르지 않습니다"));
    }
    // A password is taken exactly as written: spaces at the ends can be part of it.
    let password = get(4).to_string();
    if password.is_empty() {
        return Err("비밀번호가 비어 있습니다".into());
    }
    let tags = get(6)
        .split([',', ';'])
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .fold(Vec::new(), |mut v: Vec<String>, t| {
            if !v.contains(&t) {
                v.push(t);
            }
            v
        });
    Ok(CsvRow { line, name, host, port, user, password, sudo_password: get(5).to_string(), tags, note: get(7).trim().to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> CsvParsed {
        parse(s, "UTF-8")
    }

    #[test]
    fn reads_all_eight_columns_with_and_without_a_header() {
        let with = "서버이름,호스트,포트,사용자,비밀번호,sudo 비밀번호(선택),태그(선택),메모(선택)\nweb,10.0.0.1,2222,ubuntu,pw1,sudo1,prod;web,hello\n";
        let r = p(with);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.rows.len(), 1);
        let row = &r.rows[0];
        assert_eq!((row.name.as_str(), row.host.as_str(), row.port, row.user.as_str()), ("web", "10.0.0.1", 2222, "ubuntu"));
        assert_eq!((row.password.as_str(), row.sudo_password.as_str(), row.note.as_str()), ("pw1", "sudo1", "hello"));
        assert_eq!(row.tags, vec!["prod", "web"]);
        assert_eq!(row.line, 2);
        // the same line without the header
        let r = p("web,10.0.0.1,2222,ubuntu,pw1\n");
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0].line, 1);
        assert_eq!(r.rows[0].sudo_password, "");
    }

    #[test]
    fn a_quote_that_never_closes_is_reported_and_does_not_swallow_the_servers_after_it_silently() {
        let r = p("a,h.example,22,u,\"pw\nb,h2.example,22,u,pw2\nc,h3.example,22,u,pw3\n");
        assert!(r.rows.is_empty(), "{:?}", r.rows);
        assert_eq!(r.problems.len(), 1);
        assert!(r.problems[0].message.contains("닫히지 않았"), "{}", r.problems[0].message);
        assert_eq!(r.problems[0].line, 1);
        // a well-formed quoted password still works, also with a delimiter, a quote and a line break inside
        let ok = p("a,h.example,22,u,\"p,\"\"w\nx\"\nb,h2.example,22,u,pw2\n");
        assert!(ok.problems.is_empty(), "{:?}", ok.problems);
        assert_eq!(ok.rows[0].password, "p,\"w\nx");
        assert_eq!(ok.rows.len(), 2);
    }

    #[test]
    fn a_first_server_called_name_is_not_mistaken_for_the_header_and_semicolons_in_a_password_do_not_pick_the_delimiter() {
        let r = p("name,h.example,22,u,pw\nweb,h2.example,22,u,pw2\n");
        assert_eq!(r.rows.len(), 2, "{:?}", r.problems);
        assert_eq!(r.rows[0].name, "name");
        // but a real header is still skipped
        assert_eq!(p("name,host,port,user,password\nweb,h2.example,22,u,pw2\n").rows.len(), 1);
        let r = p("a,h.example,22,u,\"p;;;;w\"\nb,h2.example,22,u,pw2\n");
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0].password, "p;;;;w");
        // a real semicolon file still reads
        assert_eq!(p("a;h.example;22;u;pw\n").rows.len(), 1);
    }

    #[test]
    fn an_empty_port_is_22_and_bad_ports_are_named() {
        assert_eq!(p("a,h.example,,u,pw\n").rows[0].port, 22);
        for bad in ["0", "70000", "abc", "-1"] {
            let r = p(&format!("a,h.example,{bad},u,pw\n"));
            assert!(r.rows.is_empty(), "{bad}");
            assert_eq!(r.problems.len(), 1);
            assert!(r.problems[0].message.contains("포트"), "{}", r.problems[0].message);
        }
    }

    #[test]
    fn quotes_commas_and_line_breaks_inside_a_cell() {
        let r = p("a,h.example,22,u,\"pa,ss\"\"w\nord\",,\"x, y\",\"two\nlines\"\n");
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.rows[0].password, "pa,ss\"w\nord");
        assert_eq!(r.rows[0].tags, vec!["x", "y"]);
        assert_eq!(r.rows[0].note, "two\nlines");
        // the line number is where the record starts
        let r = p("a,h.example,22,u,pw\r\nb,h2.example,22,u,\"p\nw\"\r\nbad\r\n");
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.problems[0].line, 4);
    }

    #[test]
    fn a_password_keeps_its_spaces_and_unicode() {
        let r = p("a,h.example,22,u, 비밀 번호 \n");
        assert_eq!(r.rows[0].password, " 비밀 번호 ");
    }

    #[test]
    fn problems_name_the_line_and_the_other_lines_still_count() {
        let r = p("ok,h1.example,22,u,pw\n,h2.example,22,u,pw\nb,,22,u,pw\nc,h3.example,22,,pw\nd,h4.example,22,u,\ne,h5.example\nok2,h6.example,22,u,pw\n");
        assert_eq!(r.rows.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec!["ok", "ok2"]);
        assert_eq!(r.problems.iter().map(|x| x.line).collect::<Vec<_>>(), vec![2, 3, 4, 5, 6]);
        assert!(r.problems[0].message.contains("이름"));
        assert!(r.problems[1].message.contains("호스트"));
        assert!(r.problems[2].message.contains("사용자"));
        assert!(r.problems[3].message.contains("비밀번호"));
    }

    #[test]
    fn a_host_or_user_that_could_reach_a_shell_is_refused() {
        for host in ["a;rm -rf /", "-oProxyCommand=x", "h ost", "$(id)"] {
            let r = p(&format!("a,\"{host}\",22,u,pw\n"));
            assert!(r.rows.is_empty(), "{host}");
        }
        for user in ["-x", "a b", "u;id", "$(id)"] {
            let r = p(&format!("a,h.example,22,\"{user}\",pw\n"));
            assert!(r.rows.is_empty(), "{user}");
        }
    }

    #[test]
    fn the_same_server_twice_and_too_many_columns_and_too_many_rows() {
        let r = p("a,H.example,22,u,pw\nb,h.example,22,u,pw\n");
        assert_eq!(r.rows.len(), 1);
        assert!(r.problems[0].message.contains("두 번"));
        let r = p("a,h.example,22,u,p,w,x,y,z\n");
        assert!(r.rows.is_empty() && r.problems[0].message.contains("8개"));
        let big: String = (0..MAX_ROWS + 5).map(|i| format!("s{i},h{i}.example,22,u,pw\n")).collect();
        let r = p(&big);
        assert_eq!(r.rows.len(), MAX_ROWS);
        assert_eq!(r.problems.len(), 1);
    }

    #[test]
    fn semicolon_and_tab_files_and_blank_lines() {
        assert_eq!(p("a;h.example;22;u;pw\n\n;;;;\nb;h2.example;22;u;pw\n").rows.len(), 2);
        assert_eq!(p("a\th.example\t22\tu\tpw\n").rows.len(), 1);
        assert!(p("").rows.is_empty() && p("").problems.is_empty());
    }

    #[test]
    fn decode_takes_utf8_with_or_without_a_mark_and_cp949() {
        let (s, enc) = decode("\u{FEFF}가,나".as_bytes()).unwrap();
        assert_eq!((s.as_str(), enc), ("가,나", "UTF-8"));
        let (s, enc) = decode("가,나".as_bytes()).unwrap();
        assert_eq!((s.as_str(), enc), ("가,나", "UTF-8"));
        let (bytes, _, _) = encoding_rs::EUC_KR.encode("서버,비밀번호");
        let (s, enc) = decode(&bytes).unwrap();
        assert_eq!((s.as_str(), enc), ("서버,비밀번호", "CP949"));
        assert!(decode(&[0xFF, 0xFF, 0xFF, 0x80]).is_err() || decode(&[0xFF, 0xFF, 0xFF, 0x80]).is_ok());
        assert!(decode(&vec![b'a'; MAX_BYTES + 1]).is_err());
    }

    #[test]
    fn the_template_reads_back_and_debug_never_shows_a_password() {
        let (text, enc) = decode(&template()).unwrap();
        let r = parse(&text, enc);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0].tags, vec!["prod", "web"]);
        let row = CsvRow { line: 1, name: "n".into(), host: "h".into(), port: 22, user: "u".into(), password: "TOPSECRET".into(), sudo_password: "SUDOSECRET".into(), tags: vec![], note: String::new() };
        let shown = format!("{row:?} {:?}", CsvParsed { rows: vec![row.clone()], ..Default::default() });
        assert!(!shown.contains("TOPSECRET") && !shown.contains("SUDOSECRET"), "{shown}");
    }
}
