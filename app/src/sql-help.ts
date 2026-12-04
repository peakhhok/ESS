// SQL helper for the terminal strip: when the cursor sits in a mysql / psql / sqlite3 prompt the strip
// explains SQL statements, their clauses and the client's own commands instead of shell commands.

export type Ctx = "shell" | "mysql" | "psql" | "sqlite";
export type SqlCtx = Exclude<Ctx, "shell">;

export const SQL_NAME: Record<SqlCtx, string> = { mysql: "MySQL", psql: "PostgreSQL", sqlite: "SQLite" };

/** Which dialects an entry is for: m = MySQL/MariaDB, p = PostgreSQL, s = SQLite (default all). */
interface Entry {
  k: string;
  d: string;
  t: string;
  dia?: string;
  /** What a click types (default: the keyword and a space). */
  ins?: string;
  ex?: string;
  /** Shown in the "recommended" view. */
  r?: boolean;
}

const E = (k: string, d: string, t: string, o: Partial<Entry> = {}): Entry => ({ k, d, t, ...o });

export const SQL_TAGS = ["조회", "변경", "구조", "정보", "계정", "트랜잭션", "도구"];

const ENTRIES: Entry[] = [
  // --- data ---
  E("SELECT", "데이터 조회", "조회", { r: true, ex: "SELECT * FROM users WHERE id = 1;" }),
  E("INSERT INTO", "행 추가", "변경", { r: true, ex: "INSERT INTO users (name, age) VALUES ('kim', 20);" }),
  E("UPDATE", "행 수정", "변경", { r: true, ex: "UPDATE users SET age = 21 WHERE id = 1;" }),
  E("DELETE FROM", "행 삭제", "변경", { ex: "DELETE FROM users WHERE id = 1;" }),
  E("TRUNCATE TABLE", "테이블의 모든 행 삭제", "변경", { dia: "mp", ex: "TRUNCATE TABLE logs;" }),
  E("EXPLAIN", "쿼리 실행 계획 보기", "조회", { ex: "EXPLAIN SELECT * FROM users WHERE id = 1;" }),
  // --- structure ---
  E("CREATE TABLE", "테이블 만들기", "구조", { r: true, ex: "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(50));" }),
  E("ALTER TABLE", "테이블 구조 변경", "구조", { ex: "ALTER TABLE users ADD COLUMN email VARCHAR(100);" }),
  E("DROP TABLE", "테이블 삭제", "구조", { ex: "DROP TABLE users;" }),
  E("CREATE INDEX", "인덱스 만들기 (조회 속도)", "구조", { ex: "CREATE INDEX idx_name ON users (name);" }),
  E("CREATE DATABASE", "데이터베이스 만들기", "구조", { dia: "mp", ex: "CREATE DATABASE mydb;" }),
  E("DROP DATABASE", "데이터베이스 삭제", "구조", { dia: "mp", ex: "DROP DATABASE mydb;" }),
  E("CREATE VIEW", "뷰(저장된 조회) 만들기", "구조", { ex: "CREATE VIEW v AS SELECT * FROM users;" }),
  // --- info ---
  E("SHOW DATABASES", "데이터베이스 목록", "정보", { dia: "m", r: true, ins: "SHOW DATABASES;" }),
  E("USE", "데이터베이스 선택", "정보", { dia: "m", r: true, ex: "USE mydb;" }),
  E("SHOW TABLES", "테이블 목록", "정보", { dia: "m", r: true, ins: "SHOW TABLES;" }),
  E("DESCRIBE", "테이블 컬럼 구조 보기", "정보", { dia: "m", r: true, ex: "DESCRIBE users;" }),
  E("SHOW CREATE TABLE", "테이블 생성문 보기", "정보", { dia: "m", ex: "SHOW CREATE TABLE users;" }),
  E("SHOW PROCESSLIST", "실행 중인 쿼리 목록", "정보", { dia: "m", ins: "SHOW PROCESSLIST;" }),
  E("SHOW VARIABLES LIKE", "설정값 보기", "정보", { dia: "m", ex: "SHOW VARIABLES LIKE 'max_conn%';" }),
  E("SHOW STATUS", "서버 상태", "정보", { dia: "m", ins: "SHOW STATUS;" }),
  E("SELECT version()", "서버 버전", "정보", { dia: "mp", ins: "SELECT version();" }),
  E("\\l", "데이터베이스 목록", "정보", { dia: "p", r: true, ins: "\\l" }),
  E("\\c", "데이터베이스에 접속", "정보", { dia: "p", r: true, ex: "\\c mydb", ins: "\\c " }),
  E("\\dt", "테이블 목록", "정보", { dia: "p", r: true, ins: "\\dt" }),
  E("\\d", "테이블 구조 보기", "정보", { dia: "p", r: true, ex: "\\d users", ins: "\\d " }),
  E("\\dn", "스키마 목록", "정보", { dia: "p", ins: "\\dn" }),
  E("\\di", "인덱스 목록", "정보", { dia: "p", ins: "\\di" }),
  E("\\dv", "뷰 목록", "정보", { dia: "p", ins: "\\dv" }),
  E("\\df", "함수 목록", "정보", { dia: "p", ins: "\\df" }),
  E(".tables", "테이블 목록", "정보", { dia: "s", r: true, ins: ".tables" }),
  E(".schema", "테이블 생성문 보기", "정보", { dia: "s", r: true, ex: ".schema users", ins: ".schema " }),
  E(".databases", "연결된 데이터베이스", "정보", { dia: "s", ins: ".databases" }),
  E("PRAGMA table_info", "테이블 컬럼 구조 보기", "정보", { dia: "s", r: true, ex: "PRAGMA table_info(users);" }),
  // --- accounts ---
  E("CREATE USER", "계정 만들기", "계정", { dia: "mp", ex: "CREATE USER 'app'@'localhost' IDENTIFIED BY '비밀번호';" }),
  E("GRANT", "권한 주기", "계정", { dia: "mp", ex: "GRANT ALL ON mydb.* TO 'app'@'localhost';" }),
  E("REVOKE", "권한 회수", "계정", { dia: "mp", ex: "REVOKE ALL ON mydb.* FROM 'app'@'localhost';" }),
  E("SHOW GRANTS", "계정 권한 보기", "계정", { dia: "m", ex: "SHOW GRANTS FOR 'app'@'localhost';" }),
  E("FLUSH PRIVILEGES", "권한 변경 적용", "계정", { dia: "m", ins: "FLUSH PRIVILEGES;" }),
  E("\\du", "계정(롤) 목록", "계정", { dia: "p", ins: "\\du" }),
  // --- transactions ---
  E("START TRANSACTION", "트랜잭션 시작", "트랜잭션", { dia: "m", ins: "START TRANSACTION;" }),
  E("BEGIN", "트랜잭션 시작", "트랜잭션", { dia: "ps", ins: "BEGIN;" }),
  E("COMMIT", "변경 확정", "트랜잭션", { ins: "COMMIT;" }),
  E("ROLLBACK", "변경 취소", "트랜잭션", { ins: "ROLLBACK;" }),
  // --- client tools ---
  E("SOURCE", "SQL 파일 실행", "도구", { dia: "m", ex: "SOURCE /path/dump.sql" }),
  E("\\i", "SQL 파일 실행", "도구", { dia: "p", ex: "\\i /path/dump.sql", ins: "\\i " }),
  E(".read", "SQL 파일 실행", "도구", { dia: "s", ex: ".read dump.sql", ins: ".read " }),
  E("\\x", "세로 출력 켜기/끄기", "도구", { dia: "p", ins: "\\x" }),
  E("\\timing", "실행 시간 표시", "도구", { dia: "p", ins: "\\timing" }),
  E("\\copy", "파일과 테이블 사이 복사", "도구", { dia: "p", ex: "\\copy users TO 'users.csv' CSV HEADER", ins: "\\copy " }),
  E("\\h", "SQL 문법 도움말", "도구", { dia: "p", ex: "\\h SELECT", ins: "\\h " }),
  E("\\?", "psql 명령 목록", "도구", { dia: "p", ins: "\\?" }),
  E(".headers", "컬럼 이름 표시", "도구", { dia: "s", ex: ".headers on", ins: ".headers on" }),
  E(".mode", "출력 형식", "도구", { dia: "s", ex: ".mode column", ins: ".mode column" }),
  E(".dump", "전체를 SQL로 내보내기", "도구", { dia: "s", ins: ".dump" }),
  E(".import", "CSV 가져오기", "도구", { dia: "s", ex: ".import users.csv users", ins: ".import " }),
  E(".output", "결과를 파일로 저장", "도구", { dia: "s", ex: ".output out.txt", ins: ".output " }),
  E(".open", "다른 DB 파일 열기", "도구", { dia: "s", ex: ".open other.db", ins: ".open " }),
  E("exit", "접속 종료", "도구", { dia: "m", r: true, ins: "exit" }),
  E("\\q", "접속 종료", "도구", { dia: "p", r: true, ins: "\\q" }),
  E(".quit", "접속 종료", "도구", { dia: "s", r: true, ins: ".quit" }),
];

const letter = (c: SqlCtx) => (c === "mysql" ? "m" : c === "psql" ? "p" : "s");
const entriesFor = (c: SqlCtx) => ENTRIES.filter((e) => (e.dia ?? "mps").includes(letter(c)));

export function sqlTags(c: SqlCtx): string[] {
  const have = new Set(entriesFor(c).map((e) => e.t));
  return SQL_TAGS.filter((t) => have.has(t));
}

export interface SqlItem { k: string; d: string; ins: string; ex?: string }

const asItem = (e: Entry): SqlItem => ({ k: e.k, d: e.d, ins: e.ins ?? `${e.k} `, ex: e.ex });

export const sqlStarters = (c: SqlCtx): SqlItem[] => entriesFor(c).filter((e) => e.r).map(asItem);
export const sqlWithTag = (c: SqlCtx, tag: string): SqlItem[] => entriesFor(c).filter((e) => e.t === tag).map(asItem);

// ---- what can follow a statement's first word ----

type Clause = [kw: string, desc: string, dia?: string];

const COND: Clause[] = [
  ["AND", "그리고"], ["OR", "또는"], ["NOT", "부정"], ["LIKE", "패턴 일치 (% = 아무 글자)"], ["IN", "목록 중 하나"], ["BETWEEN", "범위 안"], ["IS NULL", "값이 비어 있음"], ["IS NOT NULL", "값이 있음"],
];

const SELECT_CLAUSES: Clause[] = [
  ["DISTINCT", "중복 제거"], ["*", "모든 컬럼"], ["COUNT(*)", "행 개수"], ["SUM()", "합계"], ["AVG()", "평균"], ["MAX()", "최댓값"], ["MIN()", "최솟값"], ["AS", "별칭"],
  ["FROM", "조회할 테이블"], ["WHERE", "조건"], ["GROUP BY", "그룹별로 묶기"], ["HAVING", "그룹의 조건"], ["ORDER BY", "정렬 (DESC = 내림차순)"], ["LIMIT", "개수 제한"], ["OFFSET", "건너뛸 행 수"],
  ["JOIN", "다른 테이블과 결합"], ["LEFT JOIN", "왼쪽 테이블 기준으로 결합"], ["ON", "결합 조건"], ["UNION", "결과 합치기"], ...COND,
];

const CLAUSES: Record<string, Clause[]> = {
  SELECT: SELECT_CLAUSES,
  INSERT: [["INTO", "넣을 테이블"], ["VALUES", "넣을 값"], ["SELECT", "조회 결과를 넣기"], ["ON DUPLICATE KEY UPDATE", "키가 겹치면 수정", "m"], ["ON CONFLICT", "키가 겹칠 때 처리", "ps"], ["RETURNING", "넣은 행을 돌려받기", "ps"]],
  UPDATE: [["SET", "바꿀 컬럼과 값"], ["WHERE", "대상 조건 (없으면 모든 행!)"], ["LIMIT", "개수 제한", "m"], ["RETURNING", "바뀐 행을 돌려받기", "ps"], ...COND],
  DELETE: [["FROM", "지울 테이블"], ["WHERE", "대상 조건 (없으면 모든 행!)"], ["LIMIT", "개수 제한", "m"], ["RETURNING", "지운 행을 돌려받기", "ps"], ...COND],
  CREATE: [
    ["TABLE", "테이블"], ["DATABASE", "데이터베이스", "mp"], ["INDEX", "인덱스"], ["UNIQUE INDEX", "중복 없는 인덱스"], ["VIEW", "뷰"], ["USER", "계정", "mp"], ["IF NOT EXISTS", "없을 때만 만들기"],
    ["PRIMARY KEY", "기본 키"], ["NOT NULL", "비어 있을 수 없음"], ["UNIQUE", "중복 불가"], ["DEFAULT", "기본값"], ["AUTO_INCREMENT", "번호 자동 증가", "m"], ["REFERENCES", "다른 테이블 참조 (외래 키)"],
    ["INT", "정수"], ["BIGINT", "큰 정수"], ["VARCHAR()", "가변 길이 문자열"], ["TEXT", "긴 문자열"], ["DATE", "날짜"], ["TIMESTAMP", "날짜+시각"], ["BOOLEAN", "참/거짓"], ["DECIMAL()", "소수 (정밀)"],
  ],
  ALTER: [["TABLE", "테이블"], ["ADD COLUMN", "컬럼 추가"], ["DROP COLUMN", "컬럼 삭제"], ["MODIFY COLUMN", "컬럼 타입 변경", "m"], ["ALTER COLUMN", "컬럼 설정 변경", "p"], ["RENAME TO", "이름 바꾸기"], ["RENAME COLUMN", "컬럼 이름 바꾸기"]],
  DROP: [["TABLE", "테이블"], ["DATABASE", "데이터베이스", "mp"], ["INDEX", "인덱스"], ["VIEW", "뷰"], ["USER", "계정", "mp"], ["IF EXISTS", "있을 때만 삭제"]],
  SHOW: [["DATABASES", "데이터베이스 목록", "m"], ["TABLES", "테이블 목록", "m"], ["COLUMNS FROM", "테이블 컬럼", "m"], ["CREATE TABLE", "테이블 생성문", "m"], ["PROCESSLIST", "실행 중인 쿼리", "m"], ["VARIABLES LIKE", "설정값", "m"], ["STATUS", "서버 상태", "m"], ["GRANTS FOR", "계정 권한", "m"], ["INDEX FROM", "테이블의 인덱스", "m"]],
  GRANT: [["ALL PRIVILEGES", "모든 권한"], ["SELECT", "조회 권한"], ["INSERT", "추가 권한"], ["UPDATE", "수정 권한"], ["DELETE", "삭제 권한"], ["ON", "대상 (예: mydb.*)"], ["TO", "받는 계정"], ["IDENTIFIED BY", "비밀번호 지정", "m"], ["WITH GRANT OPTION", "권한을 다시 줄 수 있음"]],
  EXPLAIN: [["SELECT", "실행 계획을 볼 조회"], ["ANALYZE", "실제로 실행해서 측정", "p"]],
};

// ---- reading what is typed ----

function sqlWords(line: string): string[] | null {
  let words: string[] = [];
  let cur = "";
  let quote: string | null = null;
  for (const ch of line) {
    if (quote) { if (ch === quote) quote = null; cur += ch; continue; }
    if (ch === "'" || ch === '"' || ch === "`") { quote = ch; cur += ch; continue; }
    if (ch === ";") { words = []; cur = ""; continue; } // a new statement starts
    if (/[\s,()]/.test(ch)) { if (cur !== "") { words.push(cur); cur = ""; } continue; }
    cur += ch;
  }
  if (quote) return null; // inside a string: no help
  words.push(cur);
  return words;
}

/** Keep the user's letter case: typed in lower case -> the rest in lower case. */
function styled(rest: string, typed: string): string {
  return /[a-z]/.test(typed) && typed === typed.toLowerCase() ? rest.toLowerCase() : rest;
}

export interface SqlRow { k: string; d: string; ins: string; hl: number; used?: boolean }
export type SqlHelp =
  | { kind: "idle" }
  | { kind: "start" }
  | { kind: "sql"; title: string; desc: string; note: string; rows: SqlRow[] };

export function analyzeSql(ctx: SqlCtx, text: string, cont: boolean): SqlHelp {
  const words = sqlWords(text);
  if (words === null) return { kind: "idle" };
  const last = words.length - 1;
  const cur = words[last];
  const lc = cur.toLowerCase();
  const L = letter(ctx);
  const clausesOf = (stmt: string) => (CLAUSES[stmt] ?? []).filter(([, , dia]) => (dia ?? "mps").includes(L));

  /** `word` = the part of the current word that is already typed (empty when a space still has to be typed). */
  const clauseRows = (list: Clause[], before: string[], lead: boolean, word = cur): SqlRow[] => {
    const seen = new Set(before.map((w) => w.toUpperCase()));
    const wl = word.toLowerCase();
    return list
      .filter(([kw]) => word === "" || kw.toLowerCase().startsWith(wl))
      .map(([kw, d]) => ({
        k: kw, d, hl: word.length,
        ins: (lead ? " " : "") + styled(kw.slice(word.length), word || cur) + " ",
        used: kw.split(" ").every((p) => seen.has(p)),
      }));
  };

  // a continuation line of a statement typed over several lines: we cannot see its start
  if (cont) {
    const rows = clauseRows(SELECT_CLAUSES, words.slice(0, last), false);
    return rows.length ? { kind: "sql", title: "이어서 입력", desc: "", note: "", rows } : { kind: "idle" };
  }

  if (last === 0) {
    if (cur === "") return { kind: "start" };
    // a statement word that is complete: show what usually follows it, right away
    const stmt = cur.toUpperCase();
    const clauses = clausesOf(stmt);
    if (clauses.length > 0 && !cur.startsWith("\\") && !cur.startsWith(".")) {
      const e = entriesFor(ctx).find((x) => x.k.split(" ")[0] === stmt);
      return { kind: "sql", title: stmt, desc: e?.d ?? "", note: e?.ex ? `예) ${e.ex}` : "", rows: clauseRows(clauses, [], true, "") };
    }
    const hits = entriesFor(ctx).filter((e) => e.k.toLowerCase().startsWith(lc));
    if (hits.length === 0) return { kind: "idle" };
    // "select" typed fully but with no clauses (e.g. a meta command): show that entry's example
    const rows: SqlRow[] = hits.map((e) => {
      const full = e.ins ?? `${e.k} `;
      return { k: e.k, d: e.d, hl: cur.length, ins: styled(full.toLowerCase().startsWith(lc) ? full.slice(cur.length) : full, cur) };
    });
    const exact = hits.length === 1 && hits[0].k.toLowerCase() === lc ? hits[0] : null;
    if (exact) return { kind: "sql", title: exact.k, desc: exact.d, note: exact.ex ? `예) ${exact.ex}` : "", rows: [] };
    return { kind: "sql", title: `“${cur}”`, desc: `로 시작하는 명령 ${hits.length}개`, note: "", rows };
  }

  const stmt = words[0].toUpperCase();
  const entry = entriesFor(ctx).find((x) => x.k.split(" ")[0] === stmt);
  const clauses = clausesOf(stmt);
  const rows = clauseRows(clauses, words.slice(0, last), false);
  return { kind: "sql", title: stmt, desc: entry?.d ?? "", note: entry?.ex ? `예) ${entry.ex}` : "", rows };
}
