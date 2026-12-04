// The "유용한 도구" list: handy command-line programs a server often lacks. Each one is a command name
// (checked on the server) with a plain-language description; the package name for each distribution
// comes from install-help.ts.

export interface Tool {
  cmd: string;
  name: string;
  desc: string;
  /** Needs administrator rights even when running it (so the page says so). */
  admin?: boolean;
}

export const TOOL_GROUPS: { title: string; tools: Tool[] }[] = [
  { title: "상태 보기 · 모니터링", tools: [
    { cmd: "htop", name: "htop", desc: "색과 막대로 보는 프로세스 관리자 (top 개선판)" },
    { cmd: "btop", name: "btop", desc: "CPU·메모리·디스크·네트워크를 한 화면에 그래프로" },
    { cmd: "iotop", name: "iotop", desc: "디스크를 많이 쓰는 프로세스 찾기", admin: true },
    { cmd: "iostat", name: "sysstat (iostat·mpstat)", desc: "디스크·CPU 입출력 통계" },
    { cmd: "pstree", name: "pstree", desc: "프로세스를 부모-자식 나무로 보기" },
    { cmd: "lsof", name: "lsof", desc: "어떤 프로그램이 어떤 파일·포트를 열었는지" },
    { cmd: "strace", name: "strace", desc: "프로그램이 왜 멈췄는지 시스템 호출 추적" },
  ] },
  { title: "파일 · 디스크", tools: [
    { cmd: "tree", name: "tree", desc: "폴더 구조를 나무 모양으로 출력" },
    { cmd: "ncdu", name: "ncdu", desc: "용량 큰 폴더를 화살표로 탐색 (디스크가 찼을 때)" },
    { cmd: "mc", name: "Midnight Commander", desc: "두 칸짜리 터미널 파일 관리자" },
    { cmd: "rsync", name: "rsync", desc: "바뀐 것만 빠르게 복사·동기화" },
    { cmd: "locate", name: "plocate", desc: "색인으로 파일을 순식간에 찾기" },
    { cmd: "pv", name: "pv", desc: "복사·압축의 진행률과 속도 표시" },
  ] },
  { title: "압축", tools: [
    { cmd: "unzip", name: "unzip", desc: ".zip 풀기" },
    { cmd: "zip", name: "zip", desc: ".zip 만들기" },
    { cmd: "xz", name: "xz", desc: ".xz / .tar.xz 다루기" },
    { cmd: "bzip2", name: "bzip2", desc: ".bz2 / .tar.bz2 다루기" },
    { cmd: "7z", name: "7-Zip", desc: "7z·rar 등 여러 형식 압축·해제" },
  ] },
  { title: "네트워크", tools: [
    { cmd: "curl", name: "curl", desc: "주소로 요청 보내고 응답 보기 (API 확인)" },
    { cmd: "wget", name: "wget", desc: "파일 내려받기" },
    { cmd: "ping", name: "ping", desc: "상대와 통신되는지 확인" },
    { cmd: "dig", name: "dig (dnsutils)", desc: "DNS 조회 (도메인 → IP)" },
    { cmd: "nc", name: "netcat", desc: "포트 열림 확인, 간단한 데이터 주고받기" },
    { cmd: "mtr", name: "mtr", desc: "ping + traceroute: 어디서 느려지는지 경로 추적" },
    { cmd: "traceroute", name: "traceroute", desc: "상대까지 거치는 경로 보기" },
    { cmd: "nmap", name: "nmap", desc: "열려 있는 포트 점검" },
    { cmd: "tcpdump", name: "tcpdump", desc: "네트워크 패킷 들여다보기", admin: true },
    { cmd: "iftop", name: "iftop", desc: "접속 상대별 트래픽 실시간", admin: true },
    { cmd: "nload", name: "nload", desc: "네트워크 속도를 그래프로" },
    { cmd: "nethogs", name: "nethogs", desc: "프로그램별 네트워크 사용량", admin: true },
    { cmd: "iperf3", name: "iperf3", desc: "두 서버 사이 속도 측정" },
    { cmd: "ifconfig", name: "net-tools", desc: "ifconfig·netstat 등 옛 네트워크 명령" },
  ] },
  { title: "텍스트 · 데이터", tools: [
    { cmd: "jq", name: "jq", desc: "JSON을 보기 좋게, 필요한 값만 뽑기" },
    { cmd: "rg", name: "ripgrep (rg)", desc: "아주 빠른 글자 검색" },
    { cmd: "fzf", name: "fzf", desc: "목록에서 글자로 골라내는 검색 창" },
    { cmd: "sqlite3", name: "sqlite3", desc: "SQLite 파일 열기" },
    { cmd: "bc", name: "bc", desc: "터미널 계산기" },
    { cmd: "dos2unix", name: "dos2unix", desc: "윈도우 줄바꿈(^M) 문제 고치기" },
  ] },
  { title: "편집기 · 작업 환경", tools: [
    { cmd: "vim", name: "vim", desc: "vi 확장판 편집기" },
    { cmd: "nano", name: "nano", desc: "초보자용 편집기" },
    { cmd: "emacs", name: "emacs", desc: "기능 많은 편집기" },
    { cmd: "tmux", name: "tmux", desc: "연결이 끊겨도 작업이 계속되는 터미널 분할" },
    { cmd: "screen", name: "screen", desc: "tmux 와 비슷한 오래된 도구" },
  ] },
  { title: "개발", tools: [
    { cmd: "git", name: "git", desc: "버전 관리" },
    { cmd: "make", name: "make", desc: "빌드 도구" },
    { cmd: "gcc", name: "gcc", desc: "C 컴파일러" },
    { cmd: "g++", name: "g++", desc: "C++ 컴파일러" },
    { cmd: "python3", name: "Python 3", desc: "파이썬" },
    { cmd: "pip3", name: "pip", desc: "파이썬 패키지 설치" },
    { cmd: "node", name: "Node.js", desc: "자바스크립트 실행" },
    { cmd: "npm", name: "npm", desc: "Node.js 패키지 설치" },
  ] },
  { title: "보안 · 관리", tools: [
    { cmd: "ufw", name: "ufw", desc: "쉬운 방화벽 설정", admin: true },
    { cmd: "fail2ban-client", name: "fail2ban", desc: "접속 실패를 반복하는 상대를 자동 차단", admin: true },
    { cmd: "crontab", name: "cron", desc: "정해진 시각에 자동 실행" },
  ] },
];

export const TOOL_COMMANDS: string[] = TOOL_GROUPS.flatMap((g) => g.tools.map((t) => t.cmd));
