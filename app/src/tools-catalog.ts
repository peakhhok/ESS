import { t } from "./i18n";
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
  { title: t("상태 보기 · 모니터링"), tools: [
    { cmd: "htop", name: "htop", desc: t("색과 막대로 보는 프로세스 관리자 (top 개선판)") },
    { cmd: "btop", name: "btop", desc: t("CPU·메모리·디스크·네트워크를 한 화면에 그래프로") },
    { cmd: "iotop", name: "iotop", desc: t("디스크를 많이 쓰는 프로세스 찾기"), admin: true },
    { cmd: "iostat", name: "sysstat (iostat·mpstat)", desc: t("디스크·CPU 입출력 통계") },
    { cmd: "pstree", name: "pstree", desc: t("프로세스를 부모-자식 나무로 보기") },
    { cmd: "lsof", name: "lsof", desc: t("어떤 프로그램이 어떤 파일·포트를 열었는지") },
    { cmd: "strace", name: "strace", desc: t("프로그램이 왜 멈췄는지 시스템 호출 추적") },
    { cmd: "glances", name: "glances", desc: t("한 화면에 모든 자원 상태 (경고 색 표시)") },
    { cmd: "fuser", name: "psmisc (fuser·killall)", desc: t("이 파일·포트를 누가 쓰는지 찾기") },
    { cmd: "sensors", name: "lm-sensors", desc: t("CPU·메인보드 온도와 팬 속도") },
    { cmd: "smartctl", name: "smartmontools", desc: t("디스크가 고장 나기 전에 건강 상태 확인"), admin: true },
  ] },
  { title: t("파일 · 디스크"), tools: [
    { cmd: "tree", name: "tree", desc: t("폴더 구조를 나무 모양으로 출력") },
    { cmd: "ncdu", name: "ncdu", desc: t("용량 큰 폴더를 화살표로 탐색 (디스크가 찼을 때)") },
    { cmd: "mc", name: "Midnight Commander", desc: t("두 칸짜리 터미널 파일 관리자") },
    { cmd: "rsync", name: "rsync", desc: t("바뀐 것만 빠르게 복사·동기화") },
    { cmd: "locate", name: "plocate", desc: t("색인으로 파일을 순식간에 찾기") },
    { cmd: "pv", name: "pv", desc: t("복사·압축의 진행률과 속도 표시") },
  ] },
  { title: t("압축"), tools: [
    { cmd: "unzip", name: "unzip", desc: t(".zip 풀기") },
    { cmd: "zip", name: "zip", desc: t(".zip 만들기") },
    { cmd: "xz", name: "xz", desc: t(".xz / .tar.xz 다루기") },
    { cmd: "bzip2", name: "bzip2", desc: t(".bz2 / .tar.bz2 다루기") },
    { cmd: "7z", name: "7-Zip", desc: t("7z·rar 등 여러 형식 압축·해제") },
    { cmd: "zstd", name: "zstd", desc: t("빠르고 압축률 좋은 .zst 압축") },
  ] },
  { title: t("네트워크"), tools: [
    { cmd: "curl", name: "curl", desc: t("주소로 요청 보내고 응답 보기 (API 확인)") },
    { cmd: "wget", name: "wget", desc: t("파일 내려받기") },
    { cmd: "ping", name: "ping", desc: t("상대와 통신되는지 확인") },
    { cmd: "dig", name: "dig (dnsutils)", desc: t("DNS 조회 (도메인 → IP)") },
    { cmd: "nc", name: "netcat", desc: t("포트 열림 확인, 간단한 데이터 주고받기") },
    { cmd: "mtr", name: "mtr", desc: t("ping + traceroute: 어디서 느려지는지 경로 추적") },
    { cmd: "traceroute", name: "traceroute", desc: t("상대까지 거치는 경로 보기") },
    { cmd: "nmap", name: "nmap", desc: t("열려 있는 포트 점검") },
    { cmd: "tcpdump", name: "tcpdump", desc: t("네트워크 패킷 들여다보기"), admin: true },
    { cmd: "iftop", name: "iftop", desc: t("접속 상대별 트래픽 실시간"), admin: true },
    { cmd: "nload", name: "nload", desc: t("네트워크 속도를 그래프로") },
    { cmd: "nethogs", name: "nethogs", desc: t("프로그램별 네트워크 사용량"), admin: true },
    { cmd: "iperf3", name: "iperf3", desc: t("두 서버 사이 속도 측정") },
    { cmd: "ifconfig", name: "net-tools", desc: t("ifconfig·netstat 등 옛 네트워크 명령") },
    { cmd: "whois", name: "whois", desc: t("도메인·IP 등록 정보 조회") },
    { cmd: "socat", name: "socat", desc: t("포트 중계·소켓 연결 등 만능 연결 도구") },
    { cmd: "vnstat", name: "vnstat", desc: t("일·월별 네트워크 사용량 누적 기록") },
    { cmd: "autossh", name: "autossh", desc: t("끊기면 알아서 다시 잇는 SSH 터널") },
    { cmd: "sshfs", name: "sshfs", desc: t("원격 서버 폴더를 내 폴더처럼 붙이기") },
  ] },
  { title: t("텍스트 · 데이터"), tools: [
    { cmd: "awk", name: "gawk (awk)", desc: t("글자를 칸 단위로 나눠 골라내는 도구 (일부 최소 설치 서버에는 없음 — ESS 보안 리포트의 일부 세부 항목에 쓰입니다)") },
    { cmd: "jq", name: "jq", desc: t("JSON을 보기 좋게, 필요한 값만 뽑기") },
    { cmd: "rg", name: "ripgrep (rg)", desc: t("아주 빠른 글자 검색") },
    { cmd: "lnav", name: "lnav", desc: t("로그 파일을 색·필터로 편하게 읽는 뷰어") },
    { cmd: "fzf", name: "fzf", desc: t("목록에서 글자로 골라내는 검색 창") },
    { cmd: "sqlite3", name: "sqlite3", desc: t("SQLite 파일 열기") },
    { cmd: "bc", name: "bc", desc: t("터미널 계산기") },
    { cmd: "dos2unix", name: "dos2unix", desc: t("윈도우 줄바꿈(^M) 문제 고치기") },
  ] },
  { title: t("편집기 · 작업 환경"), tools: [
    { cmd: "vim", name: "vim", desc: t("vi 확장판 편집기") },
    { cmd: "nano", name: "nano", desc: t("초보자용 편집기") },
    { cmd: "emacs", name: "emacs", desc: t("기능 많은 편집기") },
    { cmd: "tmux", name: "tmux", desc: t("연결이 끊겨도 작업이 계속되는 터미널 분할") },
    { cmd: "screen", name: "screen", desc: t("tmux 와 비슷한 오래된 도구") },
  ] },
  { title: t("개발"), tools: [
    { cmd: "git", name: "git", desc: t("버전 관리") },
    { cmd: "make", name: "make", desc: t("빌드 도구") },
    { cmd: "gcc", name: "gcc", desc: t("C 컴파일러") },
    { cmd: "g++", name: "g++", desc: t("C++ 컴파일러") },
    { cmd: "python3", name: "Python 3", desc: t("파이썬") },
    { cmd: "pip3", name: "pip", desc: t("파이썬 패키지 설치") },
    { cmd: "node", name: "Node.js", desc: t("자바스크립트 실행") },
    { cmd: "npm", name: "npm", desc: t("Node.js 패키지 설치") },
  ] },
  { title: t("보안 · 관리"), tools: [
    { cmd: "ufw", name: "ufw", desc: t("쉬운 방화벽 설정"), admin: true },
    { cmd: "fail2ban-client", name: "fail2ban", desc: t("접속 실패를 반복하는 상대를 자동 차단"), admin: true },
    { cmd: "lynis", name: "lynis", desc: t("서버 보안 점검 — 약한 설정을 찾아 점수와 개선점 제시"), admin: true },
    { cmd: "unattended-upgrade", name: "unattended-upgrades", desc: t("보안 업데이트를 자동으로 설치 (Debian·Ubuntu)"), admin: true },
    { cmd: "needrestart", name: "needrestart", desc: t("업데이트 뒤 재시작이 필요한 서비스 알려 주기 (Debian·Ubuntu)"), admin: true },
    { cmd: "sudo", name: "sudo", desc: t("관리자 권한으로 명령 실행 — Alpine 등에는 기본으로 없습니다. root 로 접속해 설치하고, 설치 뒤 계정을 wheel 그룹에 넣어 주세요"), admin: true },
    { cmd: "crontab", name: "cron", desc: t("정해진 시각에 자동 실행") },
  ] },
  { title: t("시스템 관리"), tools: [
    { cmd: "chronyc", name: "chrony", desc: t("시간 자동 맞춤 — 시간이 틀어지면 인증서·로그가 꼬임"), admin: true },
    { cmd: "logrotate", name: "logrotate", desc: t("로그가 디스크를 채우지 않게 돌려 가며 정리") },
    { cmd: "setfacl", name: "acl (setfacl)", desc: t("파일에 사용자별 접근 권한을 세밀하게") },
  ] },
  { title: t("인증서 · 암호화"), tools: [
    { cmd: "openssl", name: "openssl", desc: t("인증서 확인·해시·난수 만들기") },
    { cmd: "certbot", name: "certbot", desc: t("무료 HTTPS 인증서(Let's Encrypt) 발급·자동 갱신"), admin: true },
    { cmd: "gpg", name: "GnuPG (gpg)", desc: t("파일 암호화·서명") },
  ] },
  { title: t("데이터베이스 접속 도구"), tools: [
    { cmd: "psql", name: t("PostgreSQL 클라이언트"), desc: t("PostgreSQL 서버에 접속해 SQL 실행") },
    { cmd: "mysql", name: t("MariaDB/MySQL 클라이언트"), desc: t("MySQL·MariaDB 서버에 접속해 SQL 실행") },
    { cmd: "redis-cli", name: t("Redis 클라이언트"), desc: t("Redis 서버에 접속해 명령 실행") },
  ] },
];

export const TOOL_COMMANDS: string[] = TOOL_GROUPS.flatMap((g) => g.tools.map((t) => t.cmd));
