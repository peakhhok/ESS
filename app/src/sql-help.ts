import { t } from "./i18n";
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

export const SQL_TAGS = [t("조회"), t("변경"), t("구조"), t("정보"), t("계정"), t("트랜잭션"), t("도구")];

const ENTRIES: Entry[] = [
  // --- data ---
  E("SELECT", t("데이터 조회"), t("조회"), { r: true, ex: "SELECT * FROM users WHERE id = 1;" }),
  E("INSERT INTO", t("행 추가"), t("변경"), { r: true, ex: "INSERT INTO users (name, age) VALUES ('kim', 20);" }),
  E("UPDATE", t("행 수정"), t("변경"), { r: true, ex: "UPDATE users SET age = 21 WHERE id = 1;" }),
  E("DELETE FROM", t("행 삭제"), t("변경"), { ex: "DELETE FROM users WHERE id = 1;" }),
  E("TRUNCATE TABLE", t("테이블의 모든 행 삭제"), t("변경"), { dia: "mp", ex: "TRUNCATE TABLE logs;" }),
  E("EXPLAIN", t("쿼리 실행 계획 보기"), t("조회"), { ex: "EXPLAIN SELECT * FROM users WHERE id = 1;" }),
  // --- structure ---
  E("CREATE TABLE", t("테이블 만들기"), t("구조"), { r: true, ex: "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(50));" }),
  E("ALTER TABLE", t("테이블 구조 변경"), t("구조"), { ex: "ALTER TABLE users ADD COLUMN email VARCHAR(100);" }),
  E("DROP TABLE", t("테이블 삭제"), t("구조"), { ex: "DROP TABLE users;" }),
  E("CREATE INDEX", t("인덱스 만들기 (조회 속도)"), t("구조"), { ex: "CREATE INDEX idx_name ON users (name);" }),
  E("CREATE DATABASE", t("데이터베이스 만들기"), t("구조"), { dia: "mp", ex: "CREATE DATABASE mydb;" }),
  E("DROP DATABASE", t("데이터베이스 삭제"), t("구조"), { dia: "mp", ex: "DROP DATABASE mydb;" }),
  E("CREATE VIEW", t("뷰(저장된 조회) 만들기"), t("구조"), { ex: "CREATE VIEW v AS SELECT * FROM users;" }),
  // --- info ---
  E("SHOW DATABASES", t("데이터베이스 목록"), t("정보"), { dia: "m", r: true, ins: "SHOW DATABASES;" }),
  E("USE", t("데이터베이스 선택"), t("정보"), { dia: "m", r: true, ex: "USE mydb;" }),
  E("SHOW TABLES", t("테이블 목록"), t("정보"), { dia: "m", r: true, ins: "SHOW TABLES;" }),
  E("DESCRIBE", t("테이블 컬럼 구조 보기"), t("정보"), { dia: "m", r: true, ex: "DESCRIBE users;" }),
  E("SHOW CREATE TABLE", t("테이블 생성문 보기"), t("정보"), { dia: "m", ex: "SHOW CREATE TABLE users;" }),
  E("SHOW PROCESSLIST", t("실행 중인 쿼리 목록"), t("정보"), { dia: "m", ins: "SHOW PROCESSLIST;" }),
  E("SHOW VARIABLES LIKE", t("설정값 보기"), t("정보"), { dia: "m", ex: "SHOW VARIABLES LIKE 'max_conn%';" }),
  E("SHOW STATUS", t("서버 상태"), t("정보"), { dia: "m", ins: "SHOW STATUS;" }),
  E("SELECT version()", t("서버 버전"), t("정보"), { dia: "mp", ins: "SELECT version();" }),
  E("\\l", t("데이터베이스 목록"), t("정보"), { dia: "p", r: true, ins: "\\l" }),
  E("\\c", t("데이터베이스에 접속"), t("정보"), { dia: "p", r: true, ex: "\\c mydb", ins: "\\c " }),
  E("\\dt", t("테이블 목록"), t("정보"), { dia: "p", r: true, ins: "\\dt" }),
  E("\\d", t("테이블 구조 보기"), t("정보"), { dia: "p", r: true, ex: "\\d users", ins: "\\d " }),
  E("\\dn", t("스키마 목록"), t("정보"), { dia: "p", ins: "\\dn" }),
  E("\\di", t("인덱스 목록"), t("정보"), { dia: "p", ins: "\\di" }),
  E("\\dv", t("뷰 목록"), t("정보"), { dia: "p", ins: "\\dv" }),
  E("\\df", t("함수 목록"), t("정보"), { dia: "p", ins: "\\df" }),
  E(".tables", t("테이블 목록"), t("정보"), { dia: "s", r: true, ins: ".tables" }),
  E(".schema", t("테이블 생성문 보기"), t("정보"), { dia: "s", r: true, ex: ".schema users", ins: ".schema " }),
  E(".databases", t("연결된 데이터베이스"), t("정보"), { dia: "s", ins: ".databases" }),
  E("PRAGMA table_info", t("테이블 컬럼 구조 보기"), t("정보"), { dia: "s", r: true, ex: "PRAGMA table_info(users);" }),
  // --- accounts ---
  E("CREATE USER", t("계정 만들기"), t("계정"), { dia: "mp", ex: t("CREATE USER 'app'@'localhost' IDENTIFIED BY '비밀번호';") }),
  E("GRANT", t("권한 주기"), t("계정"), { dia: "mp", ex: "GRANT ALL ON mydb.* TO 'app'@'localhost';" }),
  E("REVOKE", t("권한 회수"), t("계정"), { dia: "mp", ex: "REVOKE ALL ON mydb.* FROM 'app'@'localhost';" }),
  E("SHOW GRANTS", t("계정 권한 보기"), t("계정"), { dia: "m", ex: "SHOW GRANTS FOR 'app'@'localhost';" }),
  E("FLUSH PRIVILEGES", t("권한 변경 적용"), t("계정"), { dia: "m", ins: "FLUSH PRIVILEGES;" }),
  E("\\du", t("계정(롤) 목록"), t("계정"), { dia: "p", ins: "\\du" }),
  // --- transactions ---
  E("START TRANSACTION", t("트랜잭션 시작"), t("트랜잭션"), { dia: "m", ins: "START TRANSACTION;" }),
  E("BEGIN", t("트랜잭션 시작"), t("트랜잭션"), { dia: "ps", ins: "BEGIN;" }),
  E("COMMIT", t("변경 확정"), t("트랜잭션"), { ins: "COMMIT;" }),
  E("ROLLBACK", t("변경 취소"), t("트랜잭션"), { ins: "ROLLBACK;" }),
  // --- client tools ---
  E("SOURCE", t("SQL 파일 실행"), t("도구"), { dia: "m", ex: "SOURCE /path/dump.sql" }),
  E("\\i", t("SQL 파일 실행"), t("도구"), { dia: "p", ex: "\\i /path/dump.sql", ins: "\\i " }),
  E(".read", t("SQL 파일 실행"), t("도구"), { dia: "s", ex: ".read dump.sql", ins: ".read " }),
  E("\\x", t("세로 출력 켜기/끄기"), t("도구"), { dia: "p", ins: "\\x" }),
  E("\\timing", t("실행 시간 표시"), t("도구"), { dia: "p", ins: "\\timing" }),
  E("\\copy", t("파일과 테이블 사이 복사"), t("도구"), { dia: "p", ex: "\\copy users TO 'users.csv' CSV HEADER", ins: "\\copy " }),
  E("\\h", t("SQL 문법 도움말"), t("도구"), { dia: "p", ex: "\\h SELECT", ins: "\\h " }),
  E("\\?", t("psql 명령 목록"), t("도구"), { dia: "p", ins: "\\?" }),
  E(".headers", t("컬럼 이름 표시"), t("도구"), { dia: "s", ex: ".headers on", ins: ".headers on" }),
  E(".mode", t("출력 형식"), t("도구"), { dia: "s", ex: ".mode column", ins: ".mode column" }),
  E(".dump", t("전체를 SQL로 내보내기"), t("도구"), { dia: "s", ins: ".dump" }),
  E(".import", t("CSV 가져오기"), t("도구"), { dia: "s", ex: ".import users.csv users", ins: ".import " }),
  E(".output", t("결과를 파일로 저장"), t("도구"), { dia: "s", ex: ".output out.txt", ins: ".output " }),
  E(".open", t("다른 DB 파일 열기"), t("도구"), { dia: "s", ex: ".open other.db", ins: ".open " }),
  E("exit", t("접속 종료"), t("도구"), { dia: "m", r: true, ins: "exit" }),
  E("\\q", t("접속 종료"), t("도구"), { dia: "p", r: true, ins: "\\q" }),
  E(".quit", t("접속 종료"), t("도구"), { dia: "s", r: true, ins: ".quit" }),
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
  ["AND", t("그리고")], ["OR", t("또는")], ["NOT", t("부정")], ["LIKE", t("패턴 일치 (% = 아무 글자)")], ["IN", t("목록 중 하나")], ["BETWEEN", t("범위 안")], ["IS NULL", t("값이 비어 있음")], ["IS NOT NULL", t("값이 있음")],
];

const SELECT_CLAUSES: Clause[] = [
  ["DISTINCT", t("중복 제거")], ["*", t("모든 컬럼")], ["COUNT(*)", t("행 개수")], ["SUM()", t("합계")], ["AVG()", t("평균")], ["MAX()", t("최댓값")], ["MIN()", t("최솟값")], ["AS", t("별칭")],
  ["FROM", t("조회할 테이블")], ["WHERE", t("조건")], ["GROUP BY", t("그룹별로 묶기")], ["HAVING", t("그룹의 조건")], ["ORDER BY", t("정렬 (DESC = 내림차순)")], ["LIMIT", t("개수 제한")], ["OFFSET", t("건너뛸 행 수")],
  ["JOIN", t("다른 테이블과 결합")], ["LEFT JOIN", t("왼쪽 테이블 기준으로 결합")], ["ON", t("결합 조건")], ["UNION", t("결과 합치기")], ...COND,
];

const CLAUSES: Record<string, Clause[]> = {
  SELECT: SELECT_CLAUSES,
  INSERT: [["INTO", t("넣을 테이블")], ["VALUES", t("넣을 값")], ["SELECT", t("조회 결과를 넣기")], ["ON DUPLICATE KEY UPDATE", t("키가 겹치면 수정"), "m"], ["ON CONFLICT", t("키가 겹칠 때 처리"), "ps"], ["RETURNING", t("넣은 행을 돌려받기"), "ps"]],
  UPDATE: [["SET", t("바꿀 컬럼과 값")], ["WHERE", t("대상 조건 (없으면 모든 행!)")], ["LIMIT", t("개수 제한"), "m"], ["RETURNING", t("바뀐 행을 돌려받기"), "ps"], ...COND],
  DELETE: [["FROM", t("지울 테이블")], ["WHERE", t("대상 조건 (없으면 모든 행!)")], ["LIMIT", t("개수 제한"), "m"], ["RETURNING", t("지운 행을 돌려받기"), "ps"], ...COND],
  CREATE: [
    ["TABLE", t("테이블")], ["DATABASE", t("데이터베이스"), "mp"], ["INDEX", t("인덱스")], ["UNIQUE INDEX", t("중복 없는 인덱스")], ["VIEW", t("뷰")], ["USER", t("계정"), "mp"], ["IF NOT EXISTS", t("없을 때만 만들기")],
    ["PRIMARY KEY", t("기본 키")], ["NOT NULL", t("비어 있을 수 없음")], ["UNIQUE", t("중복 불가")], ["DEFAULT", t("기본값")], ["AUTO_INCREMENT", t("번호 자동 증가"), "m"], ["REFERENCES", t("다른 테이블 참조 (외래 키)")],
    ["INT", t("정수")], ["BIGINT", t("큰 정수")], ["VARCHAR()", t("가변 길이 문자열")], ["TEXT", t("긴 문자열")], ["DATE", t("날짜")], ["TIMESTAMP", t("날짜+시각")], ["BOOLEAN", t("참/거짓")], ["DECIMAL()", t("소수 (정밀)")],
  ],
  ALTER: [["TABLE", t("테이블")], ["ADD COLUMN", t("컬럼 추가")], ["DROP COLUMN", t("컬럼 삭제")], ["MODIFY COLUMN", t("컬럼 타입 변경"), "m"], ["ALTER COLUMN", t("컬럼 설정 변경"), "p"], ["RENAME TO", t("이름 바꾸기")], ["RENAME COLUMN", t("컬럼 이름 바꾸기")]],
  DROP: [["TABLE", t("테이블")], ["DATABASE", t("데이터베이스"), "mp"], ["INDEX", t("인덱스")], ["VIEW", t("뷰")], ["USER", t("계정"), "mp"], ["IF EXISTS", t("있을 때만 삭제")]],
  SHOW: [["DATABASES", t("데이터베이스 목록"), "m"], ["TABLES", t("테이블 목록"), "m"], ["COLUMNS FROM", t("테이블 컬럼"), "m"], ["CREATE TABLE", t("테이블 생성문"), "m"], ["PROCESSLIST", t("실행 중인 쿼리"), "m"], ["VARIABLES LIKE", t("설정값"), "m"], ["STATUS", t("서버 상태"), "m"], ["GRANTS FOR", t("계정 권한"), "m"], ["INDEX FROM", t("테이블의 인덱스"), "m"]],
  GRANT: [["ALL PRIVILEGES", t("모든 권한")], ["SELECT", t("조회 권한")], ["INSERT", t("추가 권한")], ["UPDATE", t("수정 권한")], ["DELETE", t("삭제 권한")], ["ON", t("대상 (예: mydb.*)")], ["TO", t("받는 계정")], ["IDENTIFIED BY", t("비밀번호 지정"), "m"], ["WITH GRANT OPTION", t("권한을 다시 줄 수 있음")]],
  EXPLAIN: [["SELECT", t("실행 계획을 볼 조회")], ["ANALYZE", t("실제로 실행해서 측정"), "p"]],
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
    return rows.length ? { kind: "sql", title: t("이어서 입력"), desc: "", note: "", rows } : { kind: "idle" };
  }

  if (last === 0) {
    if (cur === "") return { kind: "start" };
    // a statement word that is complete: show what usually follows it, right away
    const stmt = cur.toUpperCase();
    const clauses = clausesOf(stmt);
    if (clauses.length > 0 && !cur.startsWith("\\") && !cur.startsWith(".")) {
      const e = entriesFor(ctx).find((x) => x.k.split(" ")[0] === stmt);
      return { kind: "sql", title: stmt, desc: e?.d ?? "", note: e?.ex ? t("예) {0}", e.ex) : "", rows: clauseRows(clauses, [], true, "") };
    }
    const hits = entriesFor(ctx).filter((e) => e.k.toLowerCase().startsWith(lc));
    if (hits.length === 0) return { kind: "idle" };
    // "select" typed fully but with no clauses (e.g. a meta command): show that entry's example
    const rows: SqlRow[] = hits.map((e) => {
      const full = e.ins ?? `${e.k} `;
      return { k: e.k, d: e.d, hl: cur.length, ins: styled(full.toLowerCase().startsWith(lc) ? full.slice(cur.length) : full, cur) };
    });
    const exact = hits.length === 1 && hits[0].k.toLowerCase() === lc ? hits[0] : null;
    if (exact) return { kind: "sql", title: exact.k, desc: exact.d, note: exact.ex ? t("예) {0}", exact.ex) : "", rows: [] };
    return { kind: "sql", title: `“${cur}”`, desc: t("로 시작하는 명령 {0}개", hits.length), note: "", rows };
  }

  const stmt = words[0].toUpperCase();
  const entry = entriesFor(ctx).find((x) => x.k.split(" ")[0] === stmt);
  const clauses = clausesOf(stmt);
  const rows = clauseRows(clauses, words.slice(0, last), false);
  return { kind: "sql", title: stmt, desc: entry?.d ?? "", note: entry?.ex ? t("예) {0}", entry.ex) : "", rows };
}
