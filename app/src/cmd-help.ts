// Beginner-friendly Linux command reference used by the terminal helper (helper.ts).
// Listed roughly by how often people use them: a prefix such as "c" shows cd, cp, cat... in this order.
// Option labels may hold several spellings ("-a, --all") and an argument hint ("-n NUM"); only the first
// word of a spelling is ever typed for the user.

export type Opt = [label: string, desc: string];
export interface Sub { n: string; d: string; o?: Opt[] }
export interface Cmd {
  /** One-line "what is it". */
  d: string;
  /** Example / tip line. */
  ex?: string;
  o?: Opt[];
  s?: Sub[];
}

export const COMMANDS: [string, Cmd][] = [
  // --- looking around, moving ---
  ["ls", { d: "폴더 안의 파일 목록 보기", ex: "ls -la : 숨김 파일까지 자세히", o: [
    ["-l", "자세히 (권한·소유자·크기·날짜)"], ["-a, --all", "숨김 파일(.으로 시작)까지 모두"], ["-h", "크기를 KB·MB로 읽기 쉽게 (-l과 함께)"],
    ["-t", "최근 수정한 것부터"], ["-r", "정렬 순서 거꾸로"], ["-S", "큰 파일부터"], ["-R", "하위 폴더까지 전부"], ["-d", "폴더 안이 아니라 폴더 자체만"],
    ["-1", "한 줄에 하나씩"], ["--color=auto", "종류별로 색 표시"], ["-i", "inode 번호 표시"],
  ] }],
  ["cd", { d: "다른 폴더로 이동", ex: "cd .. 위 폴더 · cd ~ 홈 · cd - 방금 있던 폴더" }],
  ["pwd", { d: "지금 있는 폴더 경로 출력", o: [["-P", "바로가기(심볼릭 링크)를 풀어서 실제 경로로"]] }],
  ["cp", { d: "파일·폴더 복사", ex: "cp 원본 사본 · cp -r 폴더 새폴더", o: [
    ["-r, -R", "폴더까지 통째로 (하위 포함)"], ["-a", "권한·시간·링크까지 그대로 보관하며 복사"], ["-i", "덮어쓰기 전에 확인"], ["-n", "이미 있으면 덮어쓰지 않기"],
    ["-u", "원본이 더 새것일 때만 복사"], ["-v", "복사하는 파일 보여 주기"], ["-p", "권한·소유자·시간 유지"], ["--backup", "덮어쓸 파일을 백업해 두기"],
  ] }],
  ["mv", { d: "이동하거나 이름 바꾸기", ex: "mv 옛이름 새이름 · mv 파일 폴더/", o: [
    ["-i", "덮어쓰기 전에 확인"], ["-n", "이미 있으면 덮어쓰지 않기"], ["-f", "묻지 않고 덮어쓰기"], ["-u", "원본이 더 새것일 때만"], ["-v", "옮기는 파일 보여 주기"], ["--backup", "덮어쓸 파일을 백업해 두기"],
  ] }],
  ["rm", { d: "파일·폴더 삭제", ex: "rm 파일 · rm -r 폴더", o: [
    ["-r, -R", "폴더까지 통째로 삭제"], ["-f", "확인·오류 메시지 없이 강제로"], ["-i", "지울 때마다 확인"], ["-v", "지우는 파일 보여 주기"], ["-d", "빈 폴더도 삭제"], ["-I", "3개 넘게 지울 때 한 번 물어보기"],
  ] }],
  ["mkdir", { d: "새 폴더 만들기", ex: "mkdir -p a/b/c : 중간 폴더까지 한 번에", o: [
    ["-p", "중간 폴더까지 한꺼번에 (이미 있어도 오류 없음)"], ["-m MODE", "권한 지정 (예: -m 755)"], ["-v", "만든 폴더 알려 주기"],
  ] }],
  ["cat", { d: "파일 내용을 화면에 그대로 출력", ex: "cat a.txt b.txt > 합친파일", o: [
    ["-n", "줄 번호 붙이기"], ["-b", "빈 줄 빼고 번호 붙이기"], ["-A", "탭·줄 끝 같은 숨은 문자까지 보기"], ["-s", "연속된 빈 줄은 하나로"],
  ] }],
  ["less", { d: "긴 파일을 쪽 단위로 넘겨 보기", ex: "q 종료 · / 검색 · Space 다음 쪽 · G 맨 끝", o: [
    ["-N", "줄 번호 표시"], ["-S", "긴 줄을 접지 않고 옆으로 스크롤"], ["-i", "검색 시 대소문자 무시"], ["-R", "색 코드 그대로 보여 주기"], ["+F", "끝을 계속 따라가기 (Ctrl+C로 멈춤)"],
  ] }],
  ["grep", { d: "글자·패턴이 들어 있는 줄 찾기", ex: "grep -rn \"찾을말\" . : 지금 폴더 아래 전부 검색", o: [
    ["-i", "대소문자 구분 안 함"], ["-r, -R", "폴더 아래를 전부 뒤지기"], ["-n", "줄 번호 표시"], ["-v", "일치하지 않는 줄만"], ["-l", "일치하는 파일 이름만"], ["-c", "일치한 줄 개수만"],
    ["-w", "단어 단위로 일치"], ["-E", "확장 정규식 사용"], ["-F", "정규식 아닌 글자 그대로 찾기"], ["-o", "일치한 부분만 출력"], ["-A NUM", "일치 줄 뒤 N줄도 함께"], ["-B NUM", "일치 줄 앞 N줄도 함께"], ["-C NUM", "앞뒤 N줄도 함께"],
    ["--color=auto", "일치한 부분 색 표시"], ["-h", "파일 이름 숨기기"], ["-H", "파일 이름 항상 표시"],
  ] }],
  ["find", { d: "조건에 맞는 파일·폴더 찾기", ex: "find . -name \"*.log\" -mtime -7", o: [
    ["-name PATTERN", "이름으로 (대소문자 구분, 예: \"*.txt\")"], ["-iname PATTERN", "이름으로 (대소문자 무시)"], ["-type TYPE", "f=파일, d=폴더, l=링크"], ["-size SIZE", "크기로 (예: +100M 100MB 초과)"],
    ["-mtime DAYS", "N일 전 수정 (-7 = 7일 이내)"], ["-mmin MIN", "N분 전 수정"], ["-maxdepth N", "최대 N단계 폴더까지만"], ["-user NAME", "소유자로"], ["-perm MODE", "권한으로"],
    ["-empty", "비어 있는 파일·폴더"], ["-exec CMD {} \\;", "찾은 각각에 명령 실행"], ["-delete", "찾은 것 삭제"], ["-print0", "이름을 NUL로 구분 (xargs -0 와 함께)"],
  ] }],
  ["touch", { d: "빈 파일 만들기 / 수정 시각 갱신", o: [["-c", "없으면 만들지 않기"], ["-d STRING", "시각 지정 (예: \"2024-01-01\")"], ["-t STAMP", "시각 지정 [[CC]YY]MMDDhhmm"], ["-r FILE", "다른 파일과 같은 시각으로"]] }],
  ["nano", { d: "터미널 텍스트 편집기", ex: "Ctrl+O 저장 · Ctrl+X 종료 · Ctrl+W 검색 · Ctrl+K 줄 잘라내기", o: [
    ["-l, --linenumbers", "줄 번호 표시"], ["-m, --mouse", "마우스 사용"], ["-w, --nowrap", "긴 줄을 자동으로 접지 않기"], ["-B, --backup", "저장할 때 백업 만들기"], ["-i, --autoindent", "자동 들여쓰기"], ["-v, --view", "읽기 전용으로 열기"],
  ] }],
  ["vi", { d: "터미널 텍스트 편집기", ex: "i 입력 시작 · Esc 입력 끝 · :wq 저장 후 종료 · :q! 저장 안 하고 종료", o: [["-R", "읽기 전용으로 열기"], ["+NUM", "N번째 줄로 이동해서 열기"], ["-p", "파일마다 탭으로 열기"]] }],
  ["vim", { d: "터미널 텍스트 편집기 (vi 확장판)", ex: "i 입력 시작 · Esc 입력 끝 · :wq 저장 후 종료 · :q! 저장 안 하고 종료", o: [["-R", "읽기 전용으로 열기"], ["+NUM", "N번째 줄로 이동해서 열기"], ["-p", "파일마다 탭으로 열기"], ["-d", "파일 둘의 차이 비교"]] }],
  ["sudo", { d: "관리자(root) 권한으로 실행", ex: "sudo !! : 방금 친 명령을 sudo로 다시", o: [
    ["-u USER", "다른 사용자 권한으로"], ["-i", "root 로그인 셸로 (환경까지 전환)"], ["-s", "root 셸 열기"], ["-l", "내가 sudo로 할 수 있는 명령 보기"], ["-k", "sudo 인증 기억 지우기"], ["-E", "내 환경변수 유지"],
  ] }],
  ["chmod", { d: "파일 권한 바꾸기", ex: "chmod 755 파일 · chmod +x 스크립트 · chmod u+rw,go-w 파일", o: [
    ["-R", "하위 폴더·파일까지 모두"], ["-v", "바꾼 내용 보여 주기"], ["-c", "실제로 바뀐 것만 보여 주기"], ["--reference=FILE", "다른 파일과 같은 권한으로"],
  ] }],
  ["chown", { d: "파일 소유자·그룹 바꾸기", ex: "chown 사용자:그룹 파일", o: [["-R", "하위 폴더·파일까지 모두"], ["-v", "바꾼 내용 보여 주기"], ["-h", "링크 자체의 소유자를 바꾸기"], ["--reference=FILE", "다른 파일과 같게"]] }],
  ["chgrp", { d: "파일 그룹 바꾸기", o: [["-R", "하위까지 모두"], ["-v", "바꾼 내용 보여 주기"]] }],
  ["head", { d: "파일의 앞부분만 보기", o: [["-n NUM", "앞에서 N줄 (기본 10)"], ["-c NUM", "앞에서 N바이트"]] }],
  ["tail", { d: "파일의 끝부분 보기 (로그 볼 때 유용)", ex: "tail -f 로그파일 : 새 줄을 실시간으로", o: [
    ["-n NUM", "끝에서 N줄 (기본 10)"], ["-f", "계속 따라가며 새 줄 보기 (Ctrl+C로 멈춤)"], ["-F", "파일이 교체돼도 계속 따라가기"], ["-c NUM", "끝에서 N바이트"],
  ] }],
  ["echo", { d: "글자를 그대로 출력", ex: "echo \"글\" > 파일 덮어쓰기 · echo \"글\" >> 파일 이어쓰기", o: [["-n", "마지막 줄바꿈 없이"], ["-e", "\\n 같은 이스케이프 해석"]] }],
  ["clear", { d: "화면 지우기", ex: "단축키: Ctrl+L" }],
  ["history", { d: "예전에 친 명령 목록", ex: "!! 직전 명령 · !123 번호로 실행 · Ctrl+R 검색", o: [["-c", "기록 모두 지우기"], ["-d NUM", "N번 기록 지우기"], ["-w", "지금 기록을 파일에 저장"]] }],
  ["man", { d: "명령어 설명서(매뉴얼) 보기", ex: "q 로 나가기 · / 로 검색", o: [["-k KEYWORD", "키워드로 매뉴얼 찾기"], ["-f NAME", "한 줄 설명만"], ["-a", "모든 섹션의 매뉴얼"]] }],
  ["exit", { d: "현재 셸(접속) 끝내기", ex: "단축키: Ctrl+D" }],
  ["cut", { d: "줄에서 일부 칸만 잘라내기", ex: "cut -d, -f1,3 파일.csv", o: [["-d CHAR", "칸을 나누는 글자"], ["-f LIST", "가져올 칸 번호 (예: 1,3)"], ["-c LIST", "글자 위치로 자르기"]] }],
  ["sort", { d: "줄 정렬", ex: "sort -u : 정렬하면서 중복 제거", o: [["-n", "숫자 크기로"], ["-r", "거꾸로"], ["-u", "중복 줄 제거"], ["-k NUM", "기준 칸 번호"], ["-t CHAR", "칸 구분 글자"], ["-h", "1K·2M 같은 크기 표기로"], ["-f", "대소문자 무시"]] }],
  ["uniq", { d: "이웃한 중복 줄 처리 (보통 sort와 함께)", ex: "sort a | uniq -c", o: [["-c", "몇 번 나왔는지 앞에 표시"], ["-d", "중복된 줄만"], ["-u", "한 번만 나온 줄만"], ["-i", "대소문자 무시"]] }],
  ["wc", { d: "줄·단어·글자 수 세기", o: [["-l", "줄 수"], ["-w", "단어 수"], ["-c", "바이트 수"], ["-m", "글자 수"]] }],
  ["tr", { d: "글자 바꾸기·지우기", ex: "echo abc | tr a-z A-Z", o: [["-d", "지정한 글자 삭제"], ["-s", "연속된 같은 글자를 하나로"], ["-c", "지정한 글자를 제외한 나머지"]] }],
  ["sed", { d: "글자 치환 등 줄 단위 편집", ex: "sed -i 's/옛/새/g' 파일 : 파일 안에서 바꾸기", o: [["-i", "파일을 직접 수정 (주의)"], ["-n", "자동 출력 끄기 (p와 함께)"], ["-e SCRIPT", "스크립트 추가"], ["-E, -r", "확장 정규식 사용"]] }],
  ["awk", { d: "칸 단위로 텍스트 가공", ex: "awk '{print $1}' 파일 : 첫 번째 칸만", o: [["-F SEP", "칸 구분 글자"], ["-v VAR=VAL", "변수 지정"], ["-f FILE", "스크립트 파일 사용"]] }],
  ["tee", { d: "화면에 출력하면서 파일에도 저장", ex: "명령 | tee 결과.txt", o: [["-a", "덮어쓰지 않고 이어쓰기"]] }],
  ["xargs", { d: "앞 명령의 출력을 뒤 명령의 인자로 넘기기", ex: "find . -name \"*.tmp\" | xargs rm", o: [["-n NUM", "한 번에 N개씩 넘기기"], ["-I {}", "{} 자리에 한 줄씩 넣기"], ["-0", "NUL로 구분된 입력 (find -print0)"], ["-P NUM", "N개 병렬 실행"], ["-r", "입력이 비면 실행 안 함"], ["-t", "실행할 명령 보여 주기"]] }],
  ["diff", { d: "두 파일의 차이 비교", o: [["-u", "통합(unified) 형식으로"], ["-r", "폴더끼리 비교"], ["-q", "다른지 여부만"], ["-y", "좌우로 나란히"], ["--color", "색으로 표시"], ["-i", "대소문자 무시"], ["-w", "공백 차이 무시"]] }],
  ["ln", { d: "링크(바로가기) 만들기", ex: "ln -s 원본 링크이름 : 심볼릭 링크", o: [["-s", "심볼릭(바로가기) 링크로"], ["-f", "이미 있으면 덮어쓰기"], ["-v", "만든 링크 알려 주기"]] }],
  ["stat", { d: "파일 상세 정보 (크기·권한·시각)", o: [["-c FORMAT", "출력 형식 지정"], ["-f", "파일시스템 정보"]] }],
  ["file", { d: "파일 종류 알아보기", o: [["-i", "MIME 형식으로 표시"], ["-b", "파일 이름 빼고 결과만"]] }],
  ["du", { d: "폴더·파일이 차지하는 용량", ex: "du -sh * | sort -h : 용량 큰 순서 보기", o: [
    ["-h", "KB·MB·GB로 읽기 쉽게"], ["-s", "합계만"], ["-d NUM", "N단계 깊이까지"], ["-a", "파일도 모두 표시"], ["-c", "맨 끝에 총합"], ["--max-depth=N", "N단계 깊이까지"], ["-x", "다른 디스크는 건너뛰기"],
  ] }],
  ["df", { d: "디스크 남은 용량", ex: "df -h", o: [["-h", "KB·MB·GB 단위로"], ["-T", "파일시스템 종류 표시"], ["-i", "inode 사용량"], ["-x TYPE", "해당 종류는 제외 (예: -x tmpfs)"]] }],
  ["tree", { d: "폴더 구조를 나무 모양으로", o: [["-L NUM", "N단계 깊이까지"], ["-a", "숨김 파일 포함"], ["-d", "폴더만"], ["-h", "크기 표시"], ["-I PATTERN", "패턴에 맞는 것 제외"], ["-C", "색 표시"]] }],
  ["tar", { d: "여러 파일을 하나로 묶기/풀기", ex: "tar czf a.tgz 폴더 (묶기) · tar xzf a.tgz (풀기)", o: [
    ["-c", "묶기(만들기)"], ["-x", "풀기"], ["-t", "내용 목록만 보기"], ["-z", "gzip 압축 (.tar.gz)"], ["-j", "bzip2 압축 (.tar.bz2)"], ["-J", "xz 압축 (.tar.xz)"], ["-v", "처리하는 파일 보여 주기"],
    ["-f FILE", "대상 파일 이름 (바로 뒤에 지정)"], ["-C DIR", "이 폴더로 이동해서 작업"], ["--exclude=PATTERN", "패턴에 맞는 건 제외"], ["-r", "묶음에 파일 추가"],
  ] }],
  ["zip", { d: "zip 파일로 압축", ex: "zip -r a.zip 폴더", o: [["-r", "폴더까지 통째로"], ["-e", "비밀번호 걸기"], ["-q", "조용히"], ["-x PATTERN", "제외할 파일"], ["-9", "최대 압축"], ["-j", "폴더 경로 빼고 파일만"]] }],
  ["unzip", { d: "zip 파일 풀기", o: [["-l", "내용 목록만 보기"], ["-d DIR", "이 폴더에 풀기"], ["-o", "묻지 않고 덮어쓰기"], ["-q", "조용히"], ["-n", "있는 파일은 건너뛰기"]] }],
  ["gzip", { d: ".gz 로 압축", o: [["-d", "압축 풀기"], ["-k", "원본 파일 남기기"], ["-9", "최대 압축"], ["-r", "폴더 안 파일 모두"], ["-l", "압축 정보 보기"]] }],
  ["gunzip", { d: ".gz 압축 풀기", o: [["-k", "압축 파일 남기기"]] }],
  ["xz", { d: ".xz 로 압축", o: [["-d", "풀기"], ["-k", "원본 남기기"], ["-9", "최대 압축"], ["-T0", "모든 CPU 코어 사용"]] }],
  ["bzip2", { d: ".bz2 로 압축", o: [["-d", "풀기"], ["-k", "원본 남기기"]] }],

  // --- system ---
  ["ps", { d: "실행 중인 프로세스 목록", ex: "ps aux | grep 이름", o: [["aux", "모든 사용자의 프로세스 자세히"], ["-ef", "전체 프로세스 (부모 포함)"], ["-u USER", "특정 사용자 것만"], ["-p PID", "특정 PID만"], ["--forest", "부모·자식 관계를 나무로"], ["-e", "모든 프로세스"]] }],
  ["top", { d: "프로세스·CPU·메모리 실시간 보기", ex: "q 종료 · M 메모리순 · P CPU순 · k 프로세스 종료", o: [["-u USER", "특정 사용자만"], ["-p PID", "특정 PID만"], ["-b", "화면 갱신 없이 출력 (저장용)"], ["-d SEC", "갱신 간격(초)"], ["-n NUM", "N번 갱신 후 종료"]] }],
  ["htop", { d: "프로세스 모니터 (top 개선판)", ex: "F9 종료시키기 · F6 정렬 · q 나가기", o: [["-u USER", "특정 사용자만"], ["-p PID", "특정 PID만"], ["-d TENTHS", "갱신 간격(0.1초 단위)"]] }],
  ["kill", { d: "프로세스 종료 신호 보내기", ex: "kill PID · kill -9 PID (강제)", o: [["-9", "강제 종료 (SIGKILL)"], ["-15", "정상 종료 요청 (기본)"], ["-HUP", "설정 다시 읽기 요청"], ["-STOP", "일시 정지"], ["-CONT", "일시 정지 해제"], ["-l", "신호 목록 보기"]] }],
  ["killall", { d: "이름으로 프로세스 종료", o: [["-9", "강제 종료"], ["-i", "하나씩 확인"], ["-u USER", "해당 사용자의 것만"], ["-v", "결과 보여 주기"]] }],
  ["pkill", { d: "이름 패턴으로 프로세스 종료", o: [["-f", "전체 명령줄에서 찾기"], ["-9", "강제 종료"], ["-u USER", "해당 사용자의 것만"], ["-x", "이름이 정확히 같은 것만"]] }],
  ["pgrep", { d: "이름으로 프로세스 PID 찾기", o: [["-a", "명령줄까지 표시"], ["-f", "전체 명령줄에서 찾기"], ["-u USER", "해당 사용자의 것만"], ["-l", "이름도 함께"]] }],
  ["free", { d: "메모리 사용량", ex: "free -h", o: [["-h", "KB·MB·GB 단위로"], ["-m", "MB 단위"], ["-g", "GB 단위"], ["-s SEC", "N초마다 반복"], ["-t", "합계 줄 추가"]] }],
  ["uptime", { d: "켜진 지 얼마나 됐는지·부하", o: [["-p", "읽기 쉬운 형식으로"], ["-s", "부팅한 시각"]] }],
  ["uname", { d: "시스템(커널) 정보", ex: "uname -a", o: [["-a", "전부"], ["-r", "커널 버전"], ["-m", "CPU 구조"], ["-n", "호스트 이름"], ["-s", "커널 이름"]] }],
  ["hostname", { d: "서버 이름 보기", o: [["-I", "IP 주소 모두"], ["-f", "전체 도메인 이름"], ["-i", "IP 주소"]] }],
  ["whoami", { d: "지금 로그인한 사용자 이름" }],
  ["id", { d: "내 UID·GID·소속 그룹", o: [["-u", "UID만"], ["-g", "GID만"], ["-G", "소속 그룹 모두"], ["-n", "번호 대신 이름으로"]] }],
  ["who", { d: "지금 접속 중인 사용자", o: [["-a", "자세히"], ["-b", "마지막 부팅 시각"]] }],
  ["w", { d: "접속 중인 사용자와 하는 일", o: [["-h", "머리글 숨기기"]] }],
  ["last", { d: "로그인 기록", o: [["-n NUM", "최근 N개"], ["-x", "재부팅·종료 기록 포함"], ["-a", "접속 호스트를 끝에"]] }],
  ["date", { d: "날짜와 시각", ex: "date +%Y-%m-%d · date -d \"3 days ago\"", o: [["+FORMAT", "출력 형식 (예: +%F %T)"], ["-d STRING", "날짜 계산 (예: \"yesterday\")"], ["-u", "UTC 시각"], ["-s STRING", "시각 설정"], ["-R", "RFC 형식으로"]] }],
  ["cal", { d: "달력 보기", o: [["-3", "지난달·이번 달·다음 달"], ["-y", "올해 전체"], ["-m", "월요일부터 시작"]] }],
  ["dmesg", { d: "커널 메시지 (하드웨어·부팅 오류 확인)", o: [["-T", "사람이 읽는 시각으로"], ["-w", "새 메시지 계속 보기"], ["-l LEVEL", "수준 지정 (예: err,warn)"], ["-H", "읽기 쉬운 형식으로"]] }],
  ["lsblk", { d: "디스크·파티션 목록", o: [["-f", "파일시스템·UUID 표시"], ["-a", "빈 장치까지"], ["-p", "전체 경로로"], ["-o COLUMNS", "보여 줄 열 지정"]] }],
  ["lscpu", { d: "CPU 정보" }],
  ["lsusb", { d: "USB 장치 목록", o: [["-v", "자세히"], ["-t", "나무 모양으로"]] }],
  ["lspci", { d: "PCI 장치 목록", o: [["-v", "자세히"], ["-k", "사용 중인 드라이버 표시"]] }],
  ["mount", { d: "디스크 연결(마운트) / 연결 목록", o: [["-t TYPE", "파일시스템 종류"], ["-o OPTIONS", "마운트 옵션 (예: ro)"], ["-a", "fstab의 모든 항목"]] }],
  ["umount", { d: "마운트 해제", o: [["-l", "사용 중이어도 지연 해제"], ["-f", "강제 해제"]] }],
  ["fdisk", { d: "디스크 파티션 관리", o: [["-l", "모든 디스크 파티션 목록"]] }],
  ["blkid", { d: "디스크의 UUID·종류 보기" }],
  ["lsof", { d: "열려 있는 파일·포트 보기", ex: "lsof -i :80 : 80번 포트를 쓰는 프로세스", o: [["-i", "네트워크 연결 (예: -i :22)"], ["-p PID", "특정 프로세스"], ["-u USER", "특정 사용자"], ["+D DIR", "폴더 안 파일을 쓰는 프로세스"], ["-t", "PID만 출력"], ["-P", "포트를 이름 대신 숫자로"], ["-n", "호스트 이름 변환 안 함"]] }],
  ["vmstat", { d: "메모리·CPU·IO 통계", ex: "vmstat 2 5 : 2초마다 5번" }],
  ["nproc", { d: "CPU 코어 수", o: [["--all", "설치된 코어 전체"]] }],
  ["env", { d: "환경변수 목록 / 환경 지정해 실행", o: [["-i", "빈 환경으로 시작"], ["-u NAME", "변수 제거"]] }],
  ["export", { d: "환경변수 설정", ex: "export PATH=$PATH:/새/경로" }],
  ["alias", { d: "명령 별명 만들기", ex: "alias ll='ls -la'" }],
  ["source", { d: "스크립트를 지금 셸에서 실행 (설정 다시 읽기)", ex: "source ~/.bashrc" }],
  ["which", { d: "명령어 실행 파일의 위치", o: [["-a", "모든 위치"]] }],
  ["whereis", { d: "실행 파일·매뉴얼 위치" }],
  ["type", { d: "명령어의 종류(별명·내장·파일) 확인", o: [["-a", "모든 정의"]] }],
  ["sleep", { d: "잠시 기다리기", ex: "sleep 5 · sleep 1m" }],
  ["watch", { d: "명령을 주기적으로 반복 실행해 보기", ex: "watch -n 1 df -h", o: [["-n SEC", "간격(초, 기본 2)"], ["-d", "바뀐 부분 강조"], ["-t", "제목 줄 숨기기"], ["-c", "색 유지"]] }],
  ["time", { d: "명령이 걸린 시간 재기", ex: "time ls" }],
  ["nohup", { d: "접속이 끊어져도 계속 실행", ex: "nohup 명령 > out.log 2>&1 &" }],
  ["jobs", { d: "이 셸의 백그라운드 작업 목록", ex: "Ctrl+Z 일시정지 → bg 백그라운드 → fg 앞으로", o: [["-l", "PID도 표시"]] }],
  ["bg", { d: "일시정지한 작업을 백그라운드로 계속" }],
  ["fg", { d: "백그라운드 작업을 앞으로 가져오기" }],
  ["screen", { d: "끊겨도 유지되는 터미널 세션", ex: "Ctrl+A 다음 D : 빠져나오기", o: [["-S NAME", "이름 붙여 새로 만들기"], ["-ls", "세션 목록"], ["-r", "다시 들어가기"], ["-dmS NAME", "백그라운드로 새로 만들기"], ["-X quit", "세션 종료 신호"]] }],
  ["tmux", { d: "끊겨도 유지되는 터미널 세션(분할 지원)", ex: "Ctrl+B 다음 D : 빠져나오기", s: [
    { n: "new", d: "새 세션 만들기", o: [["-s NAME", "세션 이름"], ["-d", "만들고 바로 빠져나오기"]] }, { n: "ls", d: "세션 목록" },
    { n: "attach", d: "세션에 다시 들어가기", o: [["-t NAME", "세션 이름"]] }, { n: "kill-session", d: "세션 끝내기", o: [["-t NAME", "세션 이름"]] }, { n: "kill-server", d: "모든 세션 끝내기" },
  ] }],
  ["crontab", { d: "정해진 시간에 자동 실행 작업", ex: "분 시 일 월 요일 명령 (예: 0 3 * * * 백업.sh)", o: [["-e", "내 작업 편집"], ["-l", "내 작업 목록"], ["-r", "내 작업 전부 삭제 (주의)"], ["-u USER", "다른 사용자 것"]] }],
  ["su", { d: "다른 사용자로 전환", ex: "su - 사용자 : 환경까지 그 사용자로", o: [["-, -l", "로그인 셸로 (환경 전환)"], ["-c CMD", "명령 하나만 실행"], ["-s SHELL", "셸 지정"]] }],
  ["passwd", { d: "비밀번호 바꾸기", o: [["-l", "계정 잠금"], ["-u", "잠금 해제"], ["-d", "비밀번호 제거"], ["-e", "다음 로그인 때 바꾸게 하기"]] }],
  ["adduser", { d: "사용자 추가 (대화형, Debian 계열)", ex: "adduser 이름", o: [["--disabled-password", "비밀번호 없이 만들기"], ["--home DIR", "홈 폴더 지정"], ["--shell SHELL", "셸 지정"]] }],
  ["deluser", { d: "사용자 삭제 (Debian 계열)", o: [["--remove-home", "홈 폴더도 삭제"], ["--backup", "삭제 전 백업"]] }],
  ["useradd", { d: "사용자 추가 (옵션을 직접 지정)", ex: "useradd -m -s /bin/bash 이름", o: [["-m", "홈 폴더 만들기"], ["-s SHELL", "로그인 셸"], ["-G GROUPS", "추가 그룹 (쉼표로)"], ["-g GROUP", "기본 그룹"], ["-d DIR", "홈 폴더 지정"], ["-c COMMENT", "설명"], ["-r", "시스템 계정"]] }],
  ["usermod", { d: "사용자 정보 변경", ex: "usermod -aG sudo 이름 : sudo 그룹에 추가", o: [["-aG GROUP", "그룹에 추가 (기존 그룹 유지)"], ["-G GROUPS", "그룹 목록으로 교체 (-a 없이 주의)"], ["-s SHELL", "로그인 셸 변경"], ["-L", "계정 잠금"], ["-U", "잠금 해제"], ["-d DIR", "홈 폴더 변경"], ["-l NAME", "이름 변경"]] }],
  ["userdel", { d: "사용자 삭제", o: [["-r", "홈 폴더도 삭제"], ["-f", "강제 삭제"]] }],
  ["groupadd", { d: "그룹 만들기", o: [["-r", "시스템 그룹"], ["-g GID", "GID 지정"]] }],
  ["groups", { d: "소속 그룹 보기" }],
  ["gpasswd", { d: "그룹 구성원 관리", ex: "gpasswd -a 사용자 그룹", o: [["-a USER", "그룹에 추가"], ["-d USER", "그룹에서 제거"]] }],
  ["reboot", { d: "서버 재부팅 (접속 끊김)" }],
  ["poweroff", { d: "서버 전원 끄기 (원격으로 다시 켤 수 없음)" }],
  ["shutdown", { d: "종료·재부팅 예약", ex: "shutdown -r now : 지금 재부팅", o: [["-h now", "지금 종료 (전원 끔)"], ["-r now", "지금 재부팅"], ["-r +5", "5분 뒤 재부팅"], ["-c", "예약 취소"]] }],
  ["hostnamectl", { d: "호스트 이름·OS 정보 관리", s: [{ n: "status", d: "현재 정보 보기" }, { n: "set-hostname", d: "호스트 이름 바꾸기" }] }],
  ["timedatectl", { d: "시각·시간대 관리", s: [{ n: "status", d: "현재 시각 설정 보기" }, { n: "set-timezone", d: "시간대 설정 (예: Asia/Seoul)" }, { n: "list-timezones", d: "시간대 목록" }, { n: "set-ntp", d: "자동 시각 동기화 켜기/끄기 (true/false)" }] }],
  ["systemctl", { d: "서비스(데몬) 시작·중지·상태 관리", ex: "systemctl status nginx", s: [
    { n: "status", d: "상태 보기" }, { n: "start", d: "시작" }, { n: "stop", d: "중지" }, { n: "restart", d: "재시작" }, { n: "reload", d: "중단 없이 설정 다시 읽기" },
    { n: "enable", d: "부팅 때 자동 시작 켜기", o: [["--now", "지금 바로 시작도 함께"]] }, { n: "disable", d: "부팅 때 자동 시작 끄기", o: [["--now", "지금 바로 중지도 함께"]] },
    { n: "is-active", d: "실행 중인지 확인" }, { n: "is-enabled", d: "자동 시작 설정됐는지 확인" }, { n: "list-units", d: "유닛 목록", o: [["--type=service", "서비스만"], ["--failed", "실패한 것만"]] },
    { n: "list-unit-files", d: "설치된 유닛 파일 목록" }, { n: "daemon-reload", d: "유닛 파일을 고친 뒤 다시 읽기" }, { n: "mask", d: "아예 시작 못 하게 막기" }, { n: "unmask", d: "mask 해제" }, { n: "cat", d: "유닛 파일 내용 보기" }, { n: "edit", d: "유닛 설정 덮어쓰기 편집" },
  ], o: [["--no-pager", "페이지 넘김 없이 한꺼번에 출력"], ["-l, --full", "긴 줄을 자르지 않고"], ["--failed", "실패한 유닛만"], ["--user", "사용자 서비스 대상"], ["--now", "enable/disable과 함께: 즉시 적용"]] }],
  ["journalctl", { d: "시스템·서비스 로그 보기", ex: "journalctl -u nginx -f : 서비스 로그 실시간", o: [
    ["-u UNIT", "특정 서비스 로그"], ["-f", "새 로그 계속 따라가기"], ["-n NUM", "마지막 N줄"], ["-e", "끝으로 바로 이동"], ["-b", "이번 부팅 이후만"], ["-p PRIORITY", "중요도 (예: err)"],
    ["--since TIME", "이 시각 이후 (예: \"1 hour ago\")"], ["--until TIME", "이 시각 이전"], ["-r", "최신 로그가 위로"], ["--no-pager", "페이지 넘김 없이"], ["-k", "커널 메시지만"],
  ] }],
  ["service", { d: "서비스 관리 (옛 방식)", ex: "service nginx restart", s: [{ n: "start", d: "시작" }, { n: "stop", d: "중지" }, { n: "restart", d: "재시작" }, { n: "status", d: "상태" }, { n: "reload", d: "설정 다시 읽기" }] }],

  // --- packages ---
  ["apt", { d: "패키지 설치·관리 (Debian/Ubuntu)", ex: "sudo apt update && sudo apt install 이름", s: [
    { n: "update", d: "패키지 목록 갱신 (설치 전에 먼저)" }, { n: "upgrade", d: "설치된 패키지를 최신으로" }, { n: "full-upgrade", d: "의존성 변경까지 허용해 업그레이드" },
    { n: "install", d: "패키지 설치", o: [["-y", "묻지 않고 예"], ["--no-install-recommends", "추천 패키지 제외"]] }, { n: "remove", d: "패키지 제거 (설정 유지)" }, { n: "purge", d: "패키지와 설정까지 제거" },
    { n: "autoremove", d: "쓰이지 않는 의존 패키지 정리" }, { n: "search", d: "패키지 검색" }, { n: "show", d: "패키지 정보" }, { n: "list", d: "패키지 목록", o: [["--installed", "설치된 것만"], ["--upgradable", "업그레이드 가능한 것만"]] }, { n: "clean", d: "내려받은 패키지 파일 정리" },
  ], o: [["-y", "묻지 않고 모두 예"], ["-s", "시뮬레이션만"]] }],
  ["apt-get", { d: "패키지 설치·관리 (옛 방식)", s: [{ n: "update", d: "패키지 목록 갱신" }, { n: "upgrade", d: "업그레이드" }, { n: "install", d: "설치" }, { n: "remove", d: "제거" }, { n: "purge", d: "설정까지 제거" }, { n: "autoremove", d: "불필요한 패키지 정리" }, { n: "clean", d: "내려받은 파일 정리" }], o: [["-y", "묻지 않고 모두 예"], ["-s", "시뮬레이션만"]] }],
  ["dpkg", { d: ".deb 패키지 도구", o: [["-i FILE", ".deb 파일 설치"], ["-l", "설치된 패키지 목록"], ["-L PKG", "패키지가 설치한 파일 목록"], ["-S FILE", "파일이 속한 패키지"], ["-r PKG", "제거"], ["-P PKG", "설정까지 제거"]] }],
  ["yum", { d: "패키지 관리 (옛 RedHat 계열)", s: [{ n: "install", d: "설치", o: [["-y", "묻지 않고 예"]] }, { n: "remove", d: "제거" }, { n: "update", d: "업데이트" }, { n: "search", d: "검색" }, { n: "info", d: "정보" }, { n: "list", d: "목록" }, { n: "makecache", d: "캐시 갱신" }] }],
  ["dnf", { d: "패키지 관리 (RedHat/Fedora 계열)", s: [{ n: "install", d: "설치", o: [["-y", "묻지 않고 예"]] }, { n: "remove", d: "제거" }, { n: "upgrade", d: "업그레이드" }, { n: "search", d: "검색" }, { n: "info", d: "정보" }, { n: "list", d: "목록" }, { n: "autoremove", d: "불필요한 패키지 정리" }, { n: "history", d: "작업 기록" }] }],
  ["snap", { d: "스냅 패키지 관리", s: [{ n: "install", d: "설치" }, { n: "list", d: "설치 목록" }, { n: "remove", d: "제거" }, { n: "refresh", d: "업데이트" }, { n: "find", d: "검색" }] }],
  ["pip", { d: "파이썬 패키지 설치", ex: "pip install -r requirements.txt", s: [
    { n: "install", d: "설치", o: [["-r FILE", "requirements 파일로 한꺼번에"], ["-U, --upgrade", "최신으로 업그레이드"], ["--user", "내 계정에만 설치"]] }, { n: "uninstall", d: "제거", o: [["-y", "묻지 않고 예"]] },
    { n: "list", d: "설치 목록" }, { n: "freeze", d: "버전까지 목록 출력 (requirements용)" }, { n: "show", d: "패키지 정보" },
  ] }],
  ["pip3", { d: "파이썬3 패키지 설치", s: [{ n: "install", d: "설치", o: [["-r FILE", "requirements 파일로 한꺼번에"], ["-U, --upgrade", "최신으로 업그레이드"], ["--user", "내 계정에만 설치"]] }, { n: "uninstall", d: "제거" }, { n: "list", d: "설치 목록" }, { n: "freeze", d: "버전까지 목록 출력" }, { n: "show", d: "패키지 정보" }] }],
  ["python3", { d: "파이썬 실행", ex: "python3 -m venv .venv · python3 -m http.server 8000", o: [["-m MODULE", "모듈 실행 (venv, http.server …)"], ["-c CODE", "한 줄 코드 실행"], ["-V", "버전 보기"], ["-i", "실행 후 대화형으로 남기"], ["-u", "출력을 바로바로(버퍼 없이)"]] }],
  ["node", { d: "Node.js 실행", o: [["-v", "버전 보기"], ["-e CODE", "한 줄 코드 실행"], ["--watch", "파일이 바뀌면 다시 실행"]] }],
  ["npm", { d: "Node 패키지 관리", s: [{ n: "install", d: "패키지 설치", o: [["-g", "전역으로 설치"], ["--save-dev", "개발용 의존성으로"]] }, { n: "run", d: "package.json 스크립트 실행" }, { n: "start", d: "start 스크립트 실행" }, { n: "test", d: "테스트 실행" }, { n: "init", d: "새 프로젝트 만들기", o: [["-y", "질문 없이 기본값으로"]] }, { n: "update", d: "업데이트" }, { n: "uninstall", d: "제거" }, { n: "ls", d: "설치된 패키지 트리" }] }],
  ["make", { d: "Makefile 대로 빌드", o: [["-j NUM", "N개 병렬 빌드"], ["-f FILE", "Makefile 지정"], ["-C DIR", "폴더로 가서 실행"], ["-n", "실행하지 않고 할 일만 보기"], ["-B", "무조건 다시 빌드"]] }],

  // --- network ---
  ["ssh", { d: "다른 서버에 원격 접속", ex: "ssh -i 키 -p 2222 user@host", o: [
    ["-i FILE", "개인 키 파일 지정"], ["-p PORT", "포트 지정"], ["-L PORT:HOST:PORT", "로컬 포트 포워딩 (터널)"], ["-R PORT:HOST:PORT", "원격 포트 포워딩"], ["-D PORT", "SOCKS 프록시 터널"],
    ["-J HOST", "점프(경유) 서버 거치기"], ["-N", "명령 없이 터널만 유지"], ["-f", "접속 후 백그라운드로"], ["-v", "자세한 디버그 출력"], ["-o OPTION", "설정 옵션 지정"], ["-A", "에이전트 전달"], ["-t", "강제로 터미널 할당"],
  ] }],
  ["scp", { d: "ssh로 파일 복사", ex: "scp 파일 user@host:/경로 · scp -r user@host:/폴더 .", o: [["-r", "폴더까지 통째로"], ["-P PORT", "포트 (대문자 -P)"], ["-i FILE", "개인 키 파일"], ["-C", "압축 전송"], ["-p", "시각·권한 유지"], ["-q", "진행 표시 끄기"], ["-J HOST", "점프 서버 거치기"]] }],
  ["sftp", { d: "ssh로 대화형 파일 전송", o: [["-P PORT", "포트 (대문자 -P)"], ["-i FILE", "개인 키 파일"], ["-b FILE", "명령 파일로 일괄 실행"]] }],
  ["rsync", { d: "변경된 부분만 빠르게 동기화·복사", ex: "rsync -avzP 폴더/ user@host:/경로/", o: [
    ["-a", "보관 모드 (권한·시간·링크 유지, 재귀)"], ["-v", "자세히 표시"], ["-z", "전송 중 압축"], ["-P", "진행률 표시 + 끊겨도 이어받기"], ["-n, --dry-run", "실제로 하지 않고 시험만"], ["--delete", "원본에 없는 파일을 대상에서 삭제 (주의)"],
    ["--exclude=PATTERN", "패턴에 맞는 건 제외"], ["-e CMD", "원격 쉘 지정 (예: -e 'ssh -p 2222')"], ["-h", "크기를 읽기 쉽게"], ["--progress", "파일별 진행률"], ["-r", "하위 폴더까지"],
  ] }],
  ["curl", { d: "URL로 요청 보내기·내려받기", ex: "curl -fsSL 주소 · curl -I 주소", o: [
    ["-o FILE", "파일 이름을 정해 저장"], ["-O", "원래 파일 이름으로 저장"], ["-L", "리다이렉트 따라가기"], ["-I", "응답 헤더만"], ["-s", "진행 표시 끄기"], ["-S", "-s와 함께: 오류는 표시"], ["-f", "HTTP 오류면 실패 처리"],
    ["-X METHOD", "요청 방식 (GET, POST …)"], ["-H HEADER", "헤더 추가"], ["-d DATA", "보낼 데이터 (POST)"], ["-k", "인증서 검사 건너뛰기 (주의)"], ["-u USER:PASS", "계정 정보"], ["-v", "자세히 보기"], ["--max-time SEC", "최대 대기 시간"], ["-C -", "끊긴 곳부터 이어받기"],
  ] }],
  ["wget", { d: "파일 내려받기", o: [["-O FILE", "저장 이름 지정"], ["-c", "끊긴 곳부터 이어받기"], ["-q", "조용히"], ["-r", "링크 따라 재귀 다운로드"], ["-P DIR", "저장할 폴더"], ["-b", "백그라운드로"], ["-i FILE", "주소 목록 파일 사용"], ["--no-check-certificate", "인증서 검사 건너뛰기 (주의)"]] }],
  ["ping", { d: "상대 서버와 통신되는지 확인", ex: "ping -c 4 주소", o: [["-c NUM", "N번만 보내고 끝"], ["-i SEC", "보내는 간격(초)"], ["-W SEC", "응답 대기 시간"], ["-s SIZE", "패킷 크기"], ["-4", "IPv4로"], ["-6", "IPv6로"]] }],
  ["traceroute", { d: "목적지까지 거치는 경로 보기", o: [["-n", "이름 변환 안 함 (빠름)"], ["-m NUM", "최대 거치는 수"], ["-I", "ICMP 사용"]] }],
  ["ip", { d: "네트워크 설정·상태 (ifconfig 대체)", ex: "ip -br a : 주소 요약 · ip r : 경로", s: [
    { n: "addr", d: "IP 주소 (줄여서 a)" }, { n: "link", d: "네트워크 인터페이스 (줄여서 l)" }, { n: "route", d: "라우팅 경로 (줄여서 r)" }, { n: "neigh", d: "ARP 이웃 목록" }, { n: "rule", d: "라우팅 규칙" },
  ], o: [["-br", "간단히 한 줄씩 (brief)"], ["-c", "색 표시"], ["-4", "IPv4만"], ["-6", "IPv6만"], ["-s", "통계 포함"]] }],
  ["ifconfig", { d: "네트워크 인터페이스 보기 (옛 방식)", o: [["-a", "꺼진 것까지 모두"]] }],
  ["ss", { d: "열린 포트·연결 보기 (netstat 대체)", ex: "ss -tulnp : 대기 중인 포트와 프로세스", o: [["-t", "TCP"], ["-u", "UDP"], ["-l", "대기(LISTEN) 중인 것만"], ["-n", "이름 대신 숫자로"], ["-p", "프로세스 표시 (sudo 필요할 수 있음)"], ["-a", "모든 소켓"], ["-4", "IPv4만"], ["-6", "IPv6만"], ["-s", "요약 통계"]] }],
  ["netstat", { d: "네트워크 연결 보기 (옛 방식)", o: [["-t", "TCP"], ["-u", "UDP"], ["-l", "대기 중인 것만"], ["-n", "숫자로"], ["-p", "프로세스 표시"], ["-a", "모두"], ["-r", "라우팅 표"]] }],
  ["nslookup", { d: "도메인의 IP 조회" }],
  ["dig", { d: "DNS 조회", ex: "dig +short 도메인", o: [["+short", "답만 짧게"], ["@SERVER", "특정 DNS 서버로 질의"], ["-x IP", "IP로 도메인 역조회"], ["+trace", "조회 경로 추적"]] }],
  ["nc", { d: "단순 TCP/UDP 연결 도구 (netcat)", ex: "nc -zv 호스트 22 : 포트 열렸는지", o: [["-z", "데이터 없이 포트 열림만 확인"], ["-v", "자세히"], ["-l", "연결을 기다리는 서버 모드"], ["-u", "UDP"], ["-w SEC", "시간 제한(초)"]] }],
  ["nmap", { d: "포트 스캔", o: [["-p PORTS", "검사할 포트"], ["-sV", "서비스 버전 확인"], ["-sS", "SYN 스캔"], ["-A", "OS·버전·스크립트 종합"], ["-Pn", "핑 생략"]] }],
  ["ufw", { d: "간단한 방화벽 (Ubuntu)", ex: "sudo ufw allow 22/tcp", s: [
    { n: "status", d: "상태 보기", o: [["verbose", "자세히"], ["numbered", "번호 붙여서"]] }, { n: "enable", d: "방화벽 켜기 (22번 먼저 허용)" }, { n: "disable", d: "방화벽 끄기" }, { n: "allow", d: "허용 (예: allow 80/tcp)" }, { n: "deny", d: "차단" },
    { n: "delete", d: "규칙 삭제 (번호 또는 규칙)" }, { n: "limit", d: "접속 횟수 제한 (무차별 대입 방어)" }, { n: "reload", d: "다시 읽기" }, { n: "reset", d: "모든 규칙 초기화" }, { n: "default", d: "기본 정책 (예: default deny incoming)" },
  ] }],
  ["iptables", { d: "방화벽 규칙 (저수준)", o: [["-L", "규칙 목록"], ["-n", "숫자로 표시"], ["-v", "자세히"], ["-A CHAIN", "규칙 끝에 추가"], ["-I CHAIN", "규칙 앞에 삽입"], ["-D CHAIN", "규칙 삭제"], ["-F", "규칙 모두 비우기 (주의)"], ["-t TABLE", "테이블 지정"], ["--line-numbers", "규칙 번호 표시"]] }],
  ["ssh-keygen", { d: "SSH 키 만들기·관리", ex: "ssh-keygen -t ed25519 -C \"메모\"", o: [["-t TYPE", "키 종류 (ed25519 권장)"], ["-f FILE", "저장할 파일 이름"], ["-C COMMENT", "키에 붙일 메모"], ["-b BITS", "키 길이 (rsa용)"], ["-N PASS", "암호문구 지정"], ["-l", "지문 보기"], ["-R HOST", "known_hosts에서 호스트 지우기"], ["-p", "암호문구 변경"], ["-y", "개인 키에서 공개 키 꺼내기"]] }],
  ["ssh-copy-id", { d: "서버에 내 공개 키 등록", o: [["-i FILE", "등록할 공개 키 파일"], ["-p PORT", "포트"]] }],
  ["md5sum", { d: "MD5 해시 계산", o: [["-c FILE", "해시 목록으로 검증"]] }],
  ["sha256sum", { d: "SHA-256 해시 계산", o: [["-c FILE", "해시 목록으로 검증"]] }],
  ["base64", { d: "Base64 인코딩/디코딩", o: [["-d", "디코딩"], ["-w NUM", "줄바꿈 간격 (0 = 없음)"]] }],
  ["nginx", { d: "웹 서버 nginx", o: [["-t", "설정 문법 검사"], ["-s reload", "설정 다시 읽기"], ["-s stop", "중지"], ["-v", "버전"]] }],
  ["mysql", { d: "MySQL/MariaDB 접속", o: [["-u USER", "사용자"], ["-p", "비밀번호 입력"], ["-h HOST", "서버 주소"], ["-e SQL", "SQL 한 줄 실행"], ["-D DB", "데이터베이스 선택"]] }],
  ["psql", { d: "PostgreSQL 접속", o: [["-U USER", "사용자"], ["-h HOST", "서버 주소"], ["-d DB", "데이터베이스"], ["-c SQL", "SQL 한 줄 실행"], ["-l", "데이터베이스 목록"]] }],

  // --- git, docker ---
  ["git", { d: "버전 관리", ex: "git status · git add -A · git commit -m \"메시지\" · git push", s: [
    { n: "status", d: "바뀐 파일 상태 보기", o: [["-s", "짧게"]] },
    { n: "add", d: "커밋할 파일 담기", o: [["-A", "모든 변경(삭제 포함)"], ["-p", "조각별로 골라 담기"], ["-u", "이미 추적 중인 파일만"]] },
    { n: "commit", d: "담은 변경을 기록", o: [["-m MSG", "커밋 메시지"], ["-a", "추적 중인 변경을 자동으로 담기"], ["--amend", "직전 커밋 고치기"]] },
    { n: "push", d: "서버로 올리기", o: [["-u", "추적 브랜치 설정"], ["--force-with-lease", "안전한 강제 푸시"], ["--tags", "태그도 함께"]] },
    { n: "pull", d: "서버에서 받아 합치기", o: [["--rebase", "합치는 대신 rebase"], ["--ff-only", "단순 앞으로 감기만 허용"]] },
    { n: "clone", d: "저장소 내려받기", o: [["--depth 1", "최신 기록만 얕게"], ["-b BRANCH", "브랜치 지정"]] },
    { n: "log", d: "커밋 기록", o: [["--oneline", "한 줄씩"], ["--graph", "브랜치 그래프"], ["-n NUM", "최근 N개"], ["-p", "변경 내용까지"], ["--stat", "파일별 변경량"]] },
    { n: "diff", d: "변경 내용 비교", o: [["--staged", "담아 둔(staged) 변경"], ["--stat", "요약"], ["--name-only", "파일 이름만"]] },
    { n: "branch", d: "브랜치 목록·생성·삭제", o: [["-a", "원격 브랜치까지"], ["-d NAME", "브랜치 삭제 (합쳐진 것만)"], ["-D NAME", "강제 삭제"], ["-m NEW", "이름 바꾸기"]] },
    { n: "checkout", d: "브랜치 이동·파일 되돌리기", o: [["-b NAME", "새 브랜치 만들며 이동"]] },
    { n: "switch", d: "브랜치 이동", o: [["-c NAME", "새 브랜치 만들며 이동"]] },
    { n: "merge", d: "브랜치 합치기", o: [["--no-ff", "항상 병합 커밋 만들기"], ["--abort", "병합 중단"]] },
    { n: "rebase", d: "커밋을 다른 기준 위로 옮기기", o: [["-i", "대화형으로 정리"], ["--abort", "중단"], ["--continue", "충돌 해결 후 계속"]] },
    { n: "stash", d: "작업 중인 변경 잠시 보관", o: [["pop", "보관한 것 꺼내서 적용"], ["list", "보관 목록"], ["-u", "추적 안 하는 파일도"]] },
    { n: "reset", d: "커밋·담기 되돌리기", o: [["--soft", "커밋만 취소 (변경 유지)"], ["--hard", "변경까지 모두 버림"], ["HEAD~1", "직전 커밋 기준"]] },
    { n: "fetch", d: "서버 변경만 가져오기 (합치지 않음)", o: [["--all", "모든 원격"], ["--prune", "삭제된 원격 브랜치 정리"]] },
    { n: "remote", d: "원격 저장소 관리", o: [["-v", "주소까지 보기"]] },
    { n: "tag", d: "태그(버전 표시)" }, { n: "init", d: "새 저장소 만들기" }, { n: "restore", d: "파일을 되돌리기", o: [["--staged", "담기만 취소"]] },
    { n: "show", d: "커밋 하나의 내용 보기" }, { n: "blame", d: "줄마다 누가 고쳤는지" }, { n: "cherry-pick", d: "특정 커밋만 가져오기" }, { n: "revert", d: "커밋을 취소하는 새 커밋 만들기" },
    { n: "config", d: "설정 보기·변경", o: [["--global", "내 계정 전체에"], ["--list", "설정 목록"]] }, { n: "rm", d: "파일 삭제 + 추적 해제", o: [["--cached", "추적만 해제 (파일은 남김)"]] }, { n: "mv", d: "파일 이동·이름 변경" }, { n: "clean", d: "추적 안 하는 파일 삭제", o: [["-n", "시험만"], ["-fd", "폴더까지 강제 삭제"]] },
  ] }],
  ["docker", { d: "컨테이너 실행·관리", ex: "docker run -d --name web -p 8080:80 nginx", s: [
    { n: "ps", d: "실행 중인 컨테이너 목록", o: [["-a", "멈춘 것까지 모두"], ["-q", "ID만"]] },
    { n: "images", d: "이미지 목록" },
    { n: "run", d: "컨테이너 만들어 실행", o: [["-d", "백그라운드로"], ["-it", "대화형 터미널로"], ["--rm", "끝나면 자동 삭제"], ["-p HOST:CONT", "포트 연결 (예: 8080:80)"], ["-v HOST:CONT", "폴더 연결(볼륨)"], ["--name NAME", "컨테이너 이름"], ["-e KEY=VAL", "환경변수"], ["--restart=always", "항상 자동 재시작"], ["--network NAME", "네트워크 지정"]] },
    { n: "exec", d: "실행 중인 컨테이너에서 명령", o: [["-it", "대화형 터미널로 (예: exec -it 이름 bash)"]] },
    { n: "logs", d: "컨테이너 로그", o: [["-f", "실시간으로 따라가기"], ["--tail NUM", "마지막 N줄"], ["-t", "시각 표시"]] },
    { n: "stop", d: "컨테이너 중지" }, { n: "start", d: "중지된 컨테이너 시작" }, { n: "restart", d: "재시작" }, { n: "rm", d: "컨테이너 삭제", o: [["-f", "실행 중이어도 강제"]] }, { n: "rmi", d: "이미지 삭제" },
    { n: "pull", d: "이미지 내려받기" }, { n: "build", d: "Dockerfile로 이미지 만들기", o: [["-t NAME:TAG", "이미지 이름·태그"], ["--no-cache", "캐시 쓰지 않고"], ["-f FILE", "Dockerfile 지정"]] },
    { n: "compose", d: "여러 컨테이너를 묶어 관리", o: [["up -d", "만들어서 백그라운드 실행"], ["down", "중지하고 삭제"], ["ps", "상태"], ["logs -f", "로그 실시간"], ["restart", "재시작"], ["pull", "이미지 갱신"]] },
    { n: "inspect", d: "컨테이너·이미지 상세 정보" }, { n: "cp", d: "컨테이너와 파일 주고받기" }, { n: "stats", d: "CPU·메모리 실시간 사용량" }, { n: "top", d: "컨테이너 안 프로세스" },
    { n: "network", d: "네트워크 관리 (ls, create …)" }, { n: "volume", d: "볼륨 관리 (ls, create …)" }, { n: "system", d: "시스템 관리 (예: system prune 정리)" }, { n: "login", d: "레지스트리 로그인" }, { n: "tag", d: "이미지에 이름 붙이기" }, { n: "push", d: "이미지 올리기" },
  ] }],
  ["docker-compose", { d: "여러 컨테이너 묶음 관리 (옛 방식)", s: [{ n: "up", d: "만들어서 실행", o: [["-d", "백그라운드로"], ["--build", "이미지를 다시 빌드"]] }, { n: "down", d: "중지하고 삭제", o: [["-v", "볼륨까지 삭제"]] }, { n: "ps", d: "상태" }, { n: "logs", d: "로그", o: [["-f", "실시간"]] }, { n: "restart", d: "재시작" }, { n: "build", d: "이미지 빌드" }, { n: "pull", d: "이미지 갱신" }, { n: "exec", d: "컨테이너에서 명령" }] }],
  // --- extra tools (installable from the 도구 page) ---
  ["btop", { d: "보기 좋은 자원 모니터 (CPU·메모리·디스크·네트워크·프로세스)", ex: "q 종료 · m 메뉴 · f 필터 · k 프로세스 종료", o: [["-lc", "아이콘 대신 기본 문자로 (글자가 깨질 때)"], ["--utf-force", "UTF-8 강제"]] }],
  ["jq", { d: "JSON을 읽기 좋게 보고 필요한 부분만 뽑기", ex: "curl -s 주소 | jq '.items[0].name'", o: [
    [".", "전체를 들여쓰기해서 예쁘게 (jq . 파일)"], ["-r", "따옴표 없이 글자만 출력"], ["-c", "한 줄로 압축"], ["-S", "키 이름순으로 정렬"], ["-e", "결과가 null/false면 오류 코드 반환"], ["--arg NAME VAL", "변수 넘기기"], ["-s", "여러 JSON을 배열로 묶어 읽기"],
  ] }],
  ["strace", { d: "프로그램이 부르는 시스템 호출 추적 (왜 멈췄는지 볼 때)", ex: "strace -p PID : 실행 중인 프로세스 따라가기", o: [["-p PID", "실행 중인 프로세스에 붙기"], ["-f", "자식 프로세스까지"], ["-e TRACE=CALLS", "특정 호출만 (예: -e trace=openat)"], ["-o FILE", "결과를 파일로"], ["-c", "호출 횟수·시간 요약"], ["-tt", "시각 표시"]] }],
  ["ncdu", { d: "용량 큰 폴더를 화살표로 탐색하며 찾기", ex: "ncdu / : 전체에서 제일 큰 것 찾기 · d 삭제 · q 종료", o: [["-x", "다른 디스크는 건너뛰기"], ["-r", "읽기 전용 (삭제 막기)"], ["--exclude PATTERN", "제외할 이름"]] }],
  ["iotop", { d: "디스크를 많이 쓰는 프로세스 보기 (관리자 권한 필요)", ex: "sudo iotop -o : 지금 읽고 쓰는 것만", o: [["-o", "실제로 I/O 하는 것만"], ["-a", "누적량으로"], ["-P", "스레드 말고 프로세스 단위"], ["-b", "화면 갱신 없이 줄 단위 출력"]] }],
  ["tcpdump", { d: "네트워크 패킷을 그대로 들여다보기 (관리자 권한 필요)", ex: "sudo tcpdump -i eth0 port 80", o: [["-i IFACE", "네트워크 카드 (any = 전부)"], ["-n", "이름 조회 없이 숫자로"], ["-c NUM", "N개만 받고 끝"], ["-w FILE", "파일로 저장"], ["-r FILE", "저장한 파일 읽기"], ["-A", "내용을 글자로 보기"], ["port NUM", "특정 포트만"], ["host ADDR", "특정 주소만"]] }],
  ["telnet", { d: "포트가 열려 있는지 직접 접속해 확인", ex: "telnet 주소 25 · 빠져나오기는 Ctrl+] 후 quit" }],
  ["bc", { d: "터미널 계산기", ex: "echo \"scale=2; 10/3\" | bc", o: [["-l", "수학 함수 사용 (소수점 자동)"], ["-q", "시작 문구 생략"]] }],
  ["ethtool", { d: "네트워크 카드 속도·상태 확인", ex: "ethtool eth0", o: [["-i", "드라이버 정보"], ["-S", "통계"], ["-s IFACE speed 1000", "속도 설정"]] }],
  ["iftop", { d: "접속 상대별 네트워크 사용량 실시간 (관리자 권한 필요)", ex: "sudo iftop -i eth0 · q 종료", o: [["-i IFACE", "네트워크 카드"], ["-n", "이름 조회 없이 숫자로"], ["-P", "포트도 표시"], ["-N", "포트 이름 변환 끄기"]] }],
  ["nload", { d: "네트워크 들어오고 나가는 속도를 그래프로", ex: "← → 로 카드 전환 · q 종료", o: [["-u M", "단위 (M = MB)"], ["-t MS", "갱신 간격(ms)"]] }],
  ["nethogs", { d: "프로그램별 네트워크 사용량 (관리자 권한 필요)", ex: "sudo nethogs", o: [["-d SEC", "갱신 간격"], ["-v MODE", "표시 단위 (0=KB/s, 1=KB, 2=B, 3=MB)"]] }],
  ["lynx", { d: "터미널 웹 브라우저", ex: "lynx -dump 주소 : 글자만 출력", o: [["-dump", "화면 대신 글자만 출력"], ["-source", "원본 HTML 출력"]] }],
  ["rg", { d: "아주 빠른 글자 검색 (grep -r 의 개선판, ripgrep)", ex: "rg \"찾을말\" : 지금 폴더 아래 전부", o: [["-i", "대소문자 구분 안 함"], ["-w", "단어 단위"], ["-l", "파일 이름만"], ["-n", "줄 번호"], ["-g GLOB", "파일 이름 조건 (예: -g \"*.log\")"], ["-t TYPE", "파일 종류 (예: -t py)"], ["-C NUM", "앞뒤 N줄도 함께"], ["--hidden", "숨김 파일까지"], ["-F", "정규식 아닌 글자 그대로"]] }],
  ["fzf", { d: "목록에서 글자로 골라내는 검색 창", ex: "ls | fzf · Ctrl+R 이 있다면 히스토리 검색", o: [["-m", "여러 개 선택 (Tab)"], ["-q TEXT", "처음 검색어"], ["--preview CMD", "미리보기 명령"]] }],
  ["emacs", { d: "터미널 텍스트 편집기 (기능이 많음)", ex: "Ctrl+X Ctrl+S 저장 · Ctrl+X Ctrl+C 종료", o: [["-nw", "창 없이 터미널 안에서"], ["+NUM", "N번째 줄로 이동"]] }],
  ["host", { d: "도메인 ↔ IP 주소 간단 조회", ex: "host 도메인", o: [["-t TYPE", "기록 종류 (예: MX, TXT)"], ["-a", "모든 기록"]] }],
  ["iostat", { d: "디스크·CPU 입출력 통계", ex: "iostat -x 2 : 2초마다 자세히", o: [["-x", "자세히 (사용률 %util 등)"], ["-h", "읽기 쉬운 단위"], ["-d", "디스크만"], ["-c", "CPU만"]] }],
  ["mpstat", { d: "CPU 코어별 사용률", ex: "mpstat -P ALL 2", o: [["-P ALL", "코어마다"], ["INTERVAL", "N초마다 갱신 (숫자만 적기)"]] }],
  ["locate", { d: "미리 만든 색인으로 파일을 순식간에 찾기", ex: "sudo updatedb 로 색인 갱신 · locate 이름", o: [["-i", "대소문자 구분 안 함"], ["-c", "개수만"], ["-n NUM", "N개만"], ["-b", "파일 이름에서만"]] }],
  ["7z", { d: "7z·zip 등 여러 형식의 압축·해제", ex: "7z a 파일.7z 폴더/ : 압축 · 7z x 파일.7z : 풀기", s: [
    { n: "a", d: "압축하기", o: [["-p", "비밀번호 걸기"], ["-mx=9", "최대 압축"]] }, { n: "x", d: "폴더 구조 그대로 풀기" }, { n: "l", d: "내용 목록만 보기" }, { n: "t", d: "깨지지 않았는지 검사" },
  ] }],
  ["gcc", { d: "C 컴파일러", ex: "gcc -o 실행파일 소스.c", o: [["-o FILE", "결과 파일 이름"], ["-Wall", "경고 모두 켜기"], ["-O2", "최적화"], ["-g", "디버그 정보 포함"], ["-c", "목적 파일(.o)까지만"], ["-lNAME", "라이브러리 연결 (예: -lm)"], ["-I DIR", "헤더 폴더 추가"]] }],
  ["g++", { d: "C++ 컴파일러", ex: "g++ -o 실행파일 소스.cpp", o: [["-o FILE", "결과 파일 이름"], ["-Wall", "경고 모두 켜기"], ["-O2", "최적화"], ["-g", "디버그 정보 포함"], ["-std=c++17", "C++ 표준 지정"]] }],
  ["sqlite3", { d: "SQLite 데이터베이스 파일을 열어 SQL 실행", ex: "sqlite3 데이터.db · .tables 테이블 목록 · .quit 종료", o: [["-header", "열 이름 표시"], ["-column", "열 맞춰 출력"], ["-csv", "CSV로 출력"], ["-readonly", "읽기 전용"]] }],
  ["mtr", { d: "ping + traceroute 를 합친 경로 추적 (실시간)", ex: "mtr 주소 · q 종료", o: [["-r", "보고서 형식으로 한 번만"], ["-c NUM", "N번 보내고 끝"], ["-n", "이름 조회 없이 숫자로"], ["-b", "이름과 IP 함께"]] }],
  ["iperf3", { d: "두 서버 사이 네트워크 속도 측정", ex: "한쪽: iperf3 -s · 다른 쪽: iperf3 -c 상대주소", o: [["-s", "서버로 대기"], ["-c ADDR", "클라이언트로 접속"], ["-t SEC", "측정 시간"], ["-R", "반대 방향 측정"], ["-P NUM", "동시 연결 수"]] }],
  ["fail2ban-client", { d: "fail2ban(무차별 대입 접속 차단) 상태 확인·조작", ex: "sudo fail2ban-client status sshd", s: [
    { n: "status", d: "전체·감옥(jail)별 상태 (예: status sshd)" }, { n: "set", d: "설정 변경 (예: set sshd unbanip 주소)" }, { n: "reload", d: "설정 다시 읽기" }, { n: "ping", d: "동작 중인지 확인" },
  ] }],
  ["pstree", { d: "프로세스를 부모-자식 나무로 보기", ex: "pstree -p : PID도 함께", o: [["-p", "PID 표시"], ["-a", "실행 인자까지"], ["-u", "사용자 바뀌는 곳 표시"], ["USER", "특정 사용자 것만 (이름 적기)"]] }],
  ["pv", { d: "파이프로 흐르는 데이터의 진행률·속도 보기", ex: "pv 큰파일 > 사본 · gzip < a | pv > a.gz", o: [["-p", "진행 막대"], ["-t", "경과 시간"], ["-e", "남은 시간"], ["-r", "속도"], ["-s SIZE", "전체 크기를 알려 줘 %를 계산"]] }],
  ["mc", { d: "화면 두 칸으로 파일을 관리하는 터미널 파일 관리자 (Midnight Commander)", ex: "F5 복사 · F6 이동 · F8 삭제 · F10 종료 · Tab 칸 전환", o: [["-b", "흑백 화면"], ["-x", "마우스 끄기"]] }],
  ["dos2unix", { d: "윈도우 줄바꿈(CRLF)을 리눅스 줄바꿈으로 바꾸기", ex: "dos2unix 파일 (스크립트가 ^M 오류를 낼 때)", o: [["-n IN OUT", "새 파일로 저장"], ["-k", "수정 시각 유지"], ["-q", "조용히"]] }],
];

export const COMMAND_MAP: Map<string, Cmd> = new Map(COMMANDS);

// ---- tags: the helper's "dictionary" view (pick a tag, see the commands for that job) ----

/** Tag -> commands. A command may be in several groups; the order of the tags is the order of the chips. */
export const TAG_GROUPS: [tag: string, names: string][] = [
  ["파일", "ls cp mv rm touch ln stat file tree cat head tail less"],
  ["폴더", "cd pwd mkdir ls tree du"],
  ["편집기", "nano vi vim emacs sed"],
  ["검색", "rg fzf locate grep find which whereis type"],
  ["텍스트", "jq bc dos2unix cat head tail less cut sort uniq wc tr sed awk tee xargs diff echo grep"],
  ["압축", "7z pv tar zip unzip gzip gunzip xz bzip2"],
  ["권한", "chmod chown chgrp sudo su id groups"],
  ["계정", "su passwd adduser deluser useradd usermod userdel groupadd groups gpasswd whoami id who w last"],
  ["프로세스", "ps top htop btop pstree strace iotop kill killall pkill pgrep jobs bg fg nohup screen tmux watch lsof time sleep"],
  ["시스템", "iostat mpstat btop uname hostname uptime date cal dmesg lscpu lsusb lspci nproc free df vmstat hostnamectl timedatectl reboot poweroff shutdown top htop"],
  ["디스크", "ncdu iotop iostat df du lsblk mount umount fdisk blkid"],
  ["용량", "df du free"],
  ["네트워크", "mtr iperf3 tcpdump iftop nload nethogs ethtool host telnet ping traceroute ip ifconfig ss netstat nslookup dig nc nmap ufw iptables hostname curl wget lsof"],
  ["원격", "ssh scp sftp rsync curl wget nc"],
  ["서비스", "systemctl service journalctl crontab nginx mysql psql docker docker-compose"],
  ["로그", "journalctl dmesg tail last less grep"],
  ["패키지", "apt apt-get dpkg yum dnf snap pip pip3 npm"],
  ["개발", "gcc g++ sqlite3 git docker docker-compose make python3 node npm pip pip3"],
  ["보안", "fail2ban-client ssh-keygen ssh-copy-id md5sum sha256sum base64 ufw iptables passwd sudo chmod chown"],
  ["셸", "history clear exit alias export env source man type which jobs bg fg sleep time watch echo"],
];

export const TAGS: string[] = TAG_GROUPS.map(([t]) => t);

/** The commands with this tag, in the order of `COMMANDS`. */
export function commandsWithTag(tag: string): string[] {
  const g = TAG_GROUPS.find(([t]) => t === tag);
  const set = new Set(g ? g[1].split(" ") : []);
  return COMMANDS.map(([n]) => n).filter((n) => set.has(n));
}

export function tagsOf(name: string): string[] {
  return TAG_GROUPS.filter(([, names]) => names.split(" ").includes(name)).map(([t]) => t);
}
