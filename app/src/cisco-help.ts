// Cisco IOS command reference for the switch console helper (ciscohelper.ts).
//
// Like the Linux helper it never tracks keystrokes: it reads the cursor line of the terminal, works out
// the CLI mode from the prompt (Switch> / Switch# / Switch(config)# / Switch(config-if)# …) and matches what
// is typed against the commands of that mode. Matching follows IOS rules: every word may be shortened
// ("sh ip int br"), `<name>` stands for a value the person types, `no <command>` undoes a setting and
// `do <command>` runs an exec command from a configuration mode.
import { lang, t } from "./i18n";

/** U user exec (>) · P privileged exec (#) · C global configuration · I interface · V vlan · L line · R routing protocol · X any other configuration mode. */
export type Mode = "U" | "P" | "C" | "I" | "V" | "L" | "R" | "X";

export const MODE_NAME: Record<Mode, () => string> = {
  U: () => t("사용자 모드 (>)"),
  P: () => t("관리자 모드 (#)"),
  C: () => t("설정 모드 (config)"),
  I: () => t("인터페이스 설정 (config-if)"),
  V: () => t("VLAN 설정 (config-vlan)"),
  L: () => t("라인 설정 (config-line)"),
  R: () => t("라우팅 설정 (config-router)"),
  X: () => t("설정 모드 (하위)"),
};

export interface Prompt { host: string; mode: Mode; sub: string | null; rest: string }

/** `Switch(config-if)#show …` → mode and what was typed after the prompt. null = no IOS prompt on this line. */
export function parsePrompt(line: string): Prompt | null {
  const m = /^([A-Za-z0-9][A-Za-z0-9_.\-]*)(?:\((config[\w\-]*)\))?([>#])\s?(.*)$/.exec(line);
  if (!m) return null;
  const [, host, sub, ch, rest] = m;
  if (ch === ">") return sub ? null : { host, mode: "U", sub: null, rest };
  if (!sub) return { host, mode: "P", sub: null, rest };
  const kind = sub === "config" ? "" : sub.slice("config-".length);
  const mode: Mode = kind === "" ? "C" : /^(if|subif|if-range)/.test(kind) ? "I" : /^vlan/.test(kind) ? "V" : /^line/.test(kind) ? "L" : /^(router|rtr)/.test(kind) ? "R" : "X";
  return { host, mode, sub: kind === "" ? null : kind, rest };
}

/** Things the switch asks that are not commands: what to answer. */
const SPECIAL: [RegExp, () => string][] = [
  [/--More--/, () => t("스페이스: 다음 쪽 · Enter: 한 줄 · q: 그만 보기")],
  [/\[confirm\]\s*$/, () => t("Enter 를 누르면 진행합니다. 다른 키(예: n)는 취소입니다")],
  [/\[yes\/no\]:?\s*$/, () => t("yes 또는 no 를 입력하세요. 처음 켠 장비의 초기 설정 질문이면 no 를 입력하면 바로 명령 입력으로 갑니다")],
  [/^(Password|Username):\s*$/, () => t("비밀번호는 화면에 나타나지 않습니다. 그대로 입력하고 Enter")],
  [/^(rommon \d+|switch:|loader>)/, () => t("부트 로더 모드입니다. IOS 가 올라오지 않았거나 Mode 버튼을 누른 채 켠 상태입니다. boot 로 IOS 를 올립니다")],
  [/^%\s*(Invalid|Incomplete|Ambiguous)/, () => t("잘못된 명령입니다. 줄 끝에 ? 를 입력하면 장비가 가능한 입력을 알려 줍니다")],
];

/** The note for a cursor line that is not a prompt; null = nothing to say. */
export function specialNote(line: string): string | null {
  for (const [re, f] of SPECIAL) if (re.test(line.trim())) return f();
  return null;
}

// ---------------------------------------------------------------- the command list

type Tag = "조회" | "점검" | "포트" | "VLAN" | "라우팅" | "보안" | "관리";
export const TAGS: Tag[] = ["조회", "점검", "포트", "VLAN", "라우팅", "보안", "관리"];

/** [modes (letters of Mode), command, Korean, English, tag, starter?] */
type Row = [string, string, string, string, Tag, boolean?];

const ROWS: Row[] = [
  // ---- user / privileged exec
  ["U", "enable", "관리자 모드(#)로 들어갑니다. 설정 변경은 여기서부터", "Enter privileged mode (#); changes start here", "관리", true],
  ["P", "disable", "사용자 모드(>)로 돌아갑니다", "Back to user mode (>)", "관리"],
  ["P", "configure terminal", "설정 모드로 들어갑니다 (줄여서 conf t)", "Enter configuration mode (short: conf t)", "관리", true],
  ["UP", "show version", "IOS 버전·모델·시리얼·가동 시간", "IOS version, model, serial, uptime", "조회", true],
  ["P", "show running-config", "지금 동작 중인 설정 전체 (저장 전 상태)", "The running configuration (not yet saved)", "조회", true],
  ["P", "show startup-config", "저장돼 있는 설정 (재시작하면 이 설정으로 켜짐)", "The saved configuration (used after a reload)", "조회"],
  ["P", "show running-config interface <interface>", "한 포트의 설정만 보기", "Configuration of one port only", "조회"],
  ["UP", "show ip interface brief", "인터페이스별 IP 주소와 up/down 상태 한눈에", "Every interface with its IP and up/down state", "조회", true],
  ["UP", "show interfaces status", "포트별 연결 상태·VLAN·속도·듀플렉스 (스위치 포트 점검 1순위)", "Per-port link state, VLAN, speed, duplex (first thing to check)", "점검", true],
  ["UP", "show interfaces status err-disabled", "오류로 꺼진(err-disabled) 포트만 보기", "Only ports shut down by an error", "점검"],
  ["UP", "show interfaces <interface>", "포트 상세: 에러·충돌·트래픽 카운터", "Port details: errors, collisions, counters", "점검"],
  ["UP", "show interfaces description", "포트 설명(description) 목록", "Port descriptions", "조회"],
  ["UP", "show interfaces trunk", "트렁크 포트와 허용 VLAN", "Trunk ports and their allowed VLANs", "VLAN"],
  ["UP", "show interfaces counters errors", "포트별 에러 카운터", "Error counters per port", "점검"],
  ["UP", "show vlan brief", "VLAN 목록과 어느 포트가 속하는지", "VLANs and their member ports", "VLAN", true],
  ["UP", "show vlan id <vlan-id>", "VLAN 하나만 자세히", "One VLAN in detail", "VLAN"],
  ["UP", "show mac address-table", "MAC 주소 테이블 (어느 포트에 어떤 장비가 붙었는지)", "MAC address table (which device is on which port)", "점검", true],
  ["UP", "show mac address-table dynamic", "학습된 MAC 주소만", "Learned MAC addresses only", "점검"],
  ["UP", "show mac address-table interface <interface>", "한 포트에서 보이는 MAC 주소", "MAC addresses seen on one port", "점검"],
  ["UP", "show mac address-table address <mac>", "MAC 주소 하나가 어느 포트에 있는지", "Which port a MAC address is on", "점검"],
  ["UP", "show ip route", "라우팅 테이블 (L3 스위치)", "Routing table (layer-3 switch)", "라우팅"],
  ["UP", "show ip arp", "ARP 테이블 (IP ↔ MAC)", "ARP table (IP ↔ MAC)", "점검"],
  ["UP", "show cdp neighbors", "옆에 연결된 Cisco 장비 목록", "Directly connected Cisco devices", "점검", true],
  ["UP", "show cdp neighbors detail", "옆 장비의 IP·모델까지 자세히", "Neighbours with IP and model", "점검"],
  ["UP", "show lldp neighbors", "LLDP 로 보이는 옆 장비 (타사 장비 포함)", "Neighbours seen via LLDP (other vendors too)", "점검"],
  ["UP", "show spanning-tree", "스패닝 트리: 루트 브리지·포트 역할·상태", "Spanning tree: root bridge, port roles and states", "점검"],
  ["UP", "show spanning-tree summary", "스패닝 트리 요약", "Spanning tree summary", "점검"],
  ["UP", "show etherchannel summary", "포트 채널(묶음) 상태", "Port-channel (bundle) state", "포트"],
  ["UP", "show port-security", "포트 보안 요약", "Port security summary", "보안"],
  ["UP", "show port-security interface <interface>", "한 포트의 포트 보안 상태", "Port security of one port", "보안"],
  ["UP", "show power inline", "PoE 전력 공급 상태", "PoE power state", "점검"],
  ["UP", "show environment all", "팬·온도·전원 상태", "Fans, temperature, power", "점검"],
  ["UP", "show inventory", "모듈·시리얼 번호 목록", "Modules and serial numbers", "조회"],
  ["UP", "show clock", "장비 시간", "Device clock", "조회"],
  ["UP", "show users", "지금 접속 중인 사용자", "Users logged in now", "보안"],
  ["UP", "show logging", "장비 로그 (링크 up/down, 오류 등)", "Device log (link up/down, errors…)", "점검", true],
  ["UP", "show processes cpu", "CPU 사용률", "CPU usage", "점검"],
  ["UP", "show processes cpu sorted", "CPU 를 많이 쓰는 순서로", "CPU usage, busiest first", "점검"],
  ["UP", "show memory statistics", "메모리 사용량", "Memory usage", "점검"],
  ["UP", "show flash:", "플래시(IOS 이미지) 파일 목록", "Files in flash (IOS images)", "관리"],
  ["UP", "show boot", "다음에 켤 때 쓸 IOS 설정", "Which IOS boots next", "관리"],
  ["UP", "show history", "방금 입력한 명령 목록", "Recently typed commands", "관리"],
  ["UP", "show ntp status", "시간 동기화 상태", "NTP synchronisation status", "점검"],
  ["UP", "show ip ssh", "SSH 사용 여부와 버전", "SSH state and version", "보안"],
  ["UP", "show access-lists", "접근 제어 목록(ACL)", "Access lists (ACL)", "보안"],
  ["UP", "show ip dhcp snooping", "DHCP 스누핑 상태", "DHCP snooping state", "보안"],
  ["UP", "show ip dhcp binding", "DHCP 로 나간 주소", "DHCP leases handed out", "조회"],
  ["UP", "show errdisable recovery", "err-disable 자동 복구 설정", "err-disable auto-recovery settings", "점검"],
  ["UP", "show tech-support", "장비 전체 진단 정보 (아주 깁니다. 지원 요청용)", "Full diagnostic dump (very long; for support cases)", "점검"],
  ["UP", "ping <host>", "해당 주소까지 통신되는지 확인", "Check that a host answers", "점검", true],
  ["UP", "traceroute <host>", "해당 주소까지 거치는 경로", "Path to a host", "점검"],
  ["UP", "terminal length 0", "--More-- 없이 한꺼번에 출력 (긴 결과 볼 때)", "No --More-- paging (for long output)", "관리", true],
  ["UP", "terminal monitor", "로그 메시지를 이 접속 화면에도 표시", "Show log messages on this session", "관리"],
  ["UP", "exit", "한 단계 나가기 (사용자 모드에서는 접속 종료)", "Leave one level (disconnects from user mode)", "관리"],
  ["P", "copy running-config startup-config", "지금 설정을 저장 (이걸 안 하면 재시작 때 사라짐)", "Save the running config (lost on reload otherwise)", "관리", true],
  ["P", "write memory", "설정 저장 (위와 같은 효과, 짧은 명령)", "Save the config (same as above, shorter)", "관리"],
  ["P", "copy running-config tftp:", "설정을 TFTP 서버로 백업", "Back the config up to a TFTP server", "관리"],
  ["P", "dir flash:", "플래시 파일 목록과 남은 공간", "Flash files and free space", "관리"],
  ["P", "reload", "장비를 다시 시작합니다 (저장 안 한 설정은 사라짐)", "Restart the device (unsaved config is lost)", "관리"],
  ["P", "reload in <minutes>", "N 분 뒤 자동 재시작 예약 — 원격에서 설정을 바꿀 때의 안전장치", "Scheduled restart in N minutes — a safety net for risky changes", "관리"],
  ["P", "reload cancel", "예약한 재시작 취소", "Cancel a scheduled restart", "관리"],
  ["P", "clear mac address-table dynamic", "학습된 MAC 주소 지우기", "Clear learned MAC addresses", "점검"],
  ["P", "clear counters", "포트 카운터를 0 으로 (그 뒤 새로 쌓이는 에러만 보려고)", "Zero the port counters", "점검"],
  ["P", "erase startup-config", "⚠ 저장된 설정을 모두 지웁니다 (초기화)", "⚠ Erases the saved configuration (factory reset)", "관리"],
  ["P", "delete flash:vlan.dat", "⚠ 저장된 VLAN 정보를 지웁니다 (초기화 때 같이)", "⚠ Deletes stored VLAN data (with a reset)", "관리"],
  ["P", "logout", "접속 종료", "End the session", "관리"],
  ["P", "exit", "접속 종료 (또는 한 단계 나가기)", "End the session (or leave one level)", "관리"],

  // ---- global configuration
  ["C", "hostname <name>", "장비 이름 (프롬프트에 나타납니다)", "Device name (shown in the prompt)", "관리", true],
  ["C", "interface <interface>", "포트 하나 설정 시작 — 예) interface gigabitethernet 0/1 (줄여서 gi0/1)", "Configure one port, e.g. interface gigabitethernet 0/1 (short: gi0/1)", "포트", true],
  ["C", "interface range <range>", "여러 포트를 한꺼번에 설정 — 예) interface range gi0/1 - 24", "Configure several ports at once, e.g. interface range gi0/1 - 24", "포트", true],
  ["C", "interface vlan <vlan-id>", "VLAN 의 IP 주소(SVI) — 장비에 접속할 관리 IP 를 여기에", "A VLAN's IP interface (SVI) — the management IP goes here", "VLAN"],
  ["C", "interface port-channel <number>", "포트 채널(여러 선을 묶은 가상 포트) 설정", "Configure a port-channel (bundled links)", "포트"],
  ["C", "vlan <vlan-id>", "VLAN 만들기/설정 — 예) vlan 10", "Create / configure a VLAN, e.g. vlan 10", "VLAN", true],
  ["C", "ip default-gateway <ip>", "L2 스위치의 기본 게이트웨이", "Default gateway of a layer-2 switch", "라우팅", true],
  ["C", "ip routing", "L3 라우팅 기능 켜기 (L3 스위치)", "Enable layer-3 routing (L3 switch)", "라우팅"],
  ["C", "ip route <network> <mask> <next-hop>", "정적 경로 추가 — 예) ip route 10.0.0.0 255.0.0.0 192.168.1.1", "Add a static route, e.g. ip route 10.0.0.0 255.0.0.0 192.168.1.1", "라우팅"],
  ["C", "ip domain-name <domain>", "도메인 이름 (SSH 키 만들 때 필요)", "Domain name (needed for the SSH key)", "보안"],
  ["C", "ip domain-lookup", "이름을 DNS 로 찾기 (끄면 오타 입력 때 기다리지 않음: no ip domain-lookup)", "Resolve names by DNS (turn off to avoid typo delays: no ip domain-lookup)", "관리"],
  ["C", "crypto key generate rsa modulus 2048", "SSH 용 RSA 키 만들기 (hostname·domain 먼저)", "Generate the RSA key for SSH (set hostname & domain first)", "보안", true],
  ["C", "ip ssh version 2", "SSH 버전 2 만 사용", "SSH version 2 only", "보안"],
  ["C", "username <name> privilege 15 secret <password>", "관리자 계정 만들기 (비밀번호는 암호화되어 저장)", "Create an admin account (password stored hashed)", "보안", true],
  ["C", "enable secret <password>", "관리자 모드(enable) 비밀번호 (암호화 저장)", "Password for privileged mode (stored hashed)", "보안", true],
  ["C", "service password-encryption", "설정 파일의 평문 비밀번호를 가려서 저장", "Obscure plain passwords in the config", "보안"],
  ["C", "login block-for <seconds> attempts <tries> within <seconds>", "로그인 실패가 반복되면 잠시 막기 (무차별 대입 방어)", "Block logins after repeated failures (brute-force guard)", "보안"],
  ["C", "banner motd <delimiter>", "접속 때 보이는 안내 문구. 첫 글자를 구분 문자로 씁니다", "Message shown at login (first character is the delimiter)", "보안"],
  ["C", "line console 0", "콘솔 포트(지금 쓰는 시리얼 선) 설정", "Configure the console port (this serial cable)", "보안", true],
  ["C", "line vty 0 15", "원격 접속(SSH/텔넷) 설정", "Configure remote access (SSH/Telnet)", "보안", true],
  ["C", "spanning-tree mode rapid-pvst", "스패닝 트리를 빠른 방식(RSTP)으로", "Use rapid spanning tree", "포트"],
  ["C", "spanning-tree vlan <vlan-id> priority <priority>", "루트 브리지 우선순위 (낮을수록 루트. 4096 단위)", "Root bridge priority (lower wins, steps of 4096)", "포트"],
  ["C", "spanning-tree portfast default", "액세스 포트 전체에 PortFast", "PortFast on all access ports", "포트"],
  ["C", "spanning-tree portfast bpduguard default", "PortFast 포트에 BPDU 가드 (스위치를 잘못 꽂으면 차단)", "BPDU guard on PortFast ports", "보안"],
  ["C", "errdisable recovery cause all", "오류로 꺼진 포트 자동 복구 대상", "Auto-recover ports shut by errors", "포트"],
  ["C", "errdisable recovery interval <seconds>", "자동 복구까지 기다리는 시간(초)", "Seconds before auto-recovery", "포트"],
  ["C", "mac address-table aging-time <seconds>", "MAC 주소 기억 시간(초)", "MAC address ageing time (seconds)", "관리"],
  ["C", "vtp mode transparent", "VTP 를 끄고 이 장비의 VLAN 은 따로 관리", "Do not take part in VTP", "VLAN"],
  ["C", "cdp run", "CDP 켜기", "Enable CDP", "관리"],
  ["C", "lldp run", "LLDP 켜기", "Enable LLDP", "관리"],
  ["C", "logging host <ip>", "로그를 syslog 서버로 보내기", "Send logs to a syslog server", "관리"],
  ["C", "logging buffered <bytes>", "장비 안에 보관하는 로그 크기", "Size of the in-device log buffer", "관리"],
  ["C", "ntp server <ip>", "시간 동기화 서버", "Time server", "관리"],
  ["C", "clock timezone <name> <hours>", "시간대 — 예) clock timezone KST 9", "Time zone, e.g. clock timezone KST 9", "관리"],
  ["C", "snmp-server community <string> ro", "SNMP 읽기 전용 커뮤니티 (모니터링용)", "Read-only SNMP community (monitoring)", "관리"],
  ["C", "snmp-server location <text>", "장비 위치 메모", "Location note", "관리"],
  ["C", "ip access-list standard <name>", "이름 있는 표준 ACL 만들기", "Create a named standard ACL", "보안"],
  ["C", "ip access-list extended <name>", "이름 있는 확장 ACL 만들기", "Create a named extended ACL", "보안"],
  ["C", "ip dhcp snooping", "DHCP 스누핑 켜기 (가짜 DHCP 서버 차단)", "Enable DHCP snooping (blocks rogue DHCP servers)", "보안"],
  ["C", "ip http server", "웹 관리 화면(HTTP) — 보통 끕니다: no ip http server", "HTTP management — usually turned off: no ip http server", "보안"],
  ["C", "aaa new-model", "AAA(인증 체계) 켜기", "Enable AAA", "보안"],
  ["C", "router ospf <process-id>", "OSPF 라우팅 시작 (L3 스위치)", "Start OSPF (L3 switch)", "라우팅"],
  ["C", "router eigrp <as-number>", "EIGRP 라우팅 시작 (L3 스위치)", "Start EIGRP (L3 switch)", "라우팅"],
  ["CIVLRX", "end", "설정 모드를 한 번에 끝내고 관리 모드(#)로", "Leave configuration at once, back to #", "관리", true],
  ["CIVLRX", "exit", "한 단계 나가기", "Leave one level", "관리"],

  // ---- interface
  ["I", "description <text>", "포트 설명 — 어디에 연결된 포트인지 적어 두세요", "Port description — note what it connects to", "포트", true],
  ["I", "switchport mode access", "PC·프린터 등 한 VLAN 만 쓰는 포트", "Access port: one VLAN (PC, printer…)", "포트", true],
  ["I", "switchport mode trunk", "여러 VLAN 을 함께 나르는 포트 (스위치끼리 연결)", "Trunk port: carries several VLANs (switch-to-switch)", "포트", true],
  ["I", "switchport access vlan <vlan-id>", "이 포트가 속할 VLAN", "VLAN of this access port", "VLAN", true],
  ["I", "switchport voice vlan <vlan-id>", "IP 전화용 VLAN", "VLAN for IP phones", "VLAN"],
  ["I", "switchport trunk encapsulation dot1q", "트렁크 방식을 802.1Q 로 (장비에 따라 필요)", "Use 802.1Q for the trunk (needed on some models)", "VLAN"],
  ["I", "switchport trunk allowed vlan <vlan-list>", "트렁크로 보낼 VLAN 목록 — 예) 10,20,30 (⚠ 기존 목록을 대체)", "VLANs allowed on the trunk, e.g. 10,20,30 (⚠ replaces the list)", "VLAN"],
  ["I", "switchport trunk allowed vlan add <vlan-list>", "허용 VLAN 에 추가 (기존 목록 유지)", "Add to the allowed VLANs (keeps the list)", "VLAN"],
  ["I", "switchport trunk native vlan <vlan-id>", "태그 없는 트래픽의 VLAN (양쪽을 같게)", "VLAN of untagged traffic (match both ends)", "VLAN"],
  ["I", "switchport nonegotiate", "DTP 협상 끄기 (트렁크 보안)", "Turn DTP off", "보안"],
  ["I", "switchport port-security", "포트 보안 켜기 (허용 MAC 제한)", "Enable port security", "보안"],
  ["I", "switchport port-security maximum <count>", "이 포트에 허용할 MAC 주소 수", "Number of MAC addresses allowed", "보안"],
  ["I", "switchport port-security mac-address sticky", "처음 보인 MAC 을 기억해 설정에 저장", "Learn MACs and keep them in the config", "보안"],
  ["I", "switchport port-security violation shutdown", "위반 시 포트를 끔 (기본)", "On violation shut the port (default)", "보안"],
  ["I", "switchport port-security violation restrict", "위반 시 해당 프레임만 버리고 로그", "On violation drop frames and log", "보안"],
  ["I", "switchport port-security violation protect", "위반 시 해당 프레임만 조용히 버림", "On violation silently drop frames", "보안"],
  ["I", "shutdown", "포트 끄기 (켜기: no shutdown)", "Turn the port off (on: no shutdown)", "포트", true],
  ["I", "no shutdown", "포트 켜기", "Turn the port on", "포트", true],
  ["I", "speed auto", "속도 자동 협상", "Auto-negotiate speed", "포트"],
  ["I", "speed 100", "속도를 100Mbps 로 고정", "Fix speed at 100 Mbps", "포트"],
  ["I", "speed 1000", "속도를 1Gbps 로 고정", "Fix speed at 1 Gbps", "포트"],
  ["I", "duplex auto", "듀플렉스 자동 협상", "Auto-negotiate duplex", "포트"],
  ["I", "duplex full", "전이중으로 고정 (양쪽 같게)", "Fix full duplex (same on both ends)", "포트"],
  ["I", "ip address <ip> <mask>", "IP 주소 지정 — 예) ip address 192.168.1.2 255.255.255.0", "Set the IP address, e.g. ip address 192.168.1.2 255.255.255.0", "라우팅", true],
  ["I", "ip address dhcp", "DHCP 로 주소 받기", "Get the address by DHCP", "라우팅"],
  ["I", "ip helper-address <ip>", "DHCP 요청을 다른 서버로 전달", "Relay DHCP requests to a server", "라우팅"],
  ["I", "ip access-group <name> in", "ACL 을 들어오는 방향에 적용", "Apply an ACL inbound", "보안"],
  ["I", "ip access-group <name> out", "ACL 을 나가는 방향에 적용", "Apply an ACL outbound", "보안"],
  ["I", "spanning-tree portfast", "PC 연결 포트를 바로 사용 상태로 (스위치끼리 연결한 포트엔 쓰지 마세요)", "Bring PC ports up at once (not for switch-to-switch links)", "포트", true],
  ["I", "spanning-tree bpduguard enable", "BPDU 를 받으면 포트를 끔 (PortFast 포트 보호)", "Shut the port on BPDU (protects PortFast ports)", "보안"],
  ["I", "spanning-tree guard root", "이 포트로 루트 브리지가 바뀌는 것을 막음", "Stop this port from becoming root-facing", "포트"],
  ["I", "channel-group <number> mode active", "포트 묶기 — LACP 협상", "Bundle ports using LACP", "포트"],
  ["I", "channel-group <number> mode on", "포트 묶기 — 협상 없이 고정", "Bundle ports statically", "포트"],
  ["I", "storm-control broadcast level <percent>", "브로드캐스트 폭주 제한 (%)", "Limit broadcast storms (%)", "보안"],
  ["I", "ip dhcp snooping trust", "DHCP 서버가 있는 쪽 포트를 신뢰", "Trust the port toward the DHCP server", "보안"],
  ["I", "power inline never", "PoE 전력 공급 끄기", "Turn PoE off", "포트"],

  // ---- vlan
  ["V", "name <name>", "VLAN 이름 — 예) name SALES", "VLAN name, e.g. name SALES", "VLAN", true],
  ["V", "state active", "VLAN 사용", "Activate the VLAN", "VLAN"],
  ["V", "state suspend", "VLAN 일시 중지", "Suspend the VLAN", "VLAN"],

  // ---- line (console / vty)
  ["L", "password <password>", "이 라인의 비밀번호 (login 과 함께 씀)", "Password of this line (used with login)", "보안"],
  ["L", "login", "비밀번호로 로그인하게 함", "Require the line password", "보안"],
  ["L", "login local", "위에서 만든 사용자 계정(username)으로 로그인", "Log in with local usernames", "보안", true],
  ["L", "transport input ssh", "원격 접속을 SSH 만 허용 (텔넷 차단)", "Allow SSH only (no Telnet)", "보안", true],
  ["L", "transport input all", "SSH·텔넷 모두 허용", "Allow SSH and Telnet", "보안"],
  ["L", "exec-timeout <minutes> <seconds>", "입력이 없으면 자동 로그아웃 — 예) exec-timeout 10 0", "Auto-logout when idle, e.g. exec-timeout 10 0", "보안", true],
  ["L", "logging synchronous", "로그가 입력 중인 줄을 끊지 않게", "Keep log messages from breaking your typing", "관리", true],
  ["L", "access-class <acl> in", "접속을 허용할 주소를 ACL 로 제한", "Restrict who may connect with an ACL", "보안"],

  // ---- routing protocol
  ["R", "router-id <ip>", "라우터 ID", "Router ID", "라우팅"],
  ["R", "network <ip> <wildcard> area <area>", "OSPF 에 참여시킬 네트워크", "Networks that take part in OSPF", "라우팅"],
  ["R", "passive-interface <interface>", "이 포트로는 라우팅 정보를 보내지 않음", "Do not send routing updates on this port", "라우팅"],
  ["R", "default-information originate", "기본 경로를 다른 라우터에 알림", "Advertise the default route", "라우팅"],
];

/** Text after a `|` on a show command. */
const PIPES: [string, string, string][] = [
  ["include <text>", "그 글자가 들어간 줄만 보기 — 예) show run | include hostname", "Only lines containing the text, e.g. show run | include hostname"],
  ["exclude <text>", "그 글자가 들어간 줄은 빼고 보기", "Hide lines containing the text"],
  ["begin <text>", "그 글자가 처음 나오는 곳부터 보기", "Start at the first line containing the text"],
  ["section <text>", "그 글자가 있는 설정 블록 통째로 — 예) show run | section interface", "Whole config blocks that contain the text, e.g. show run | section interface"],
  ["count", "줄 수만 세기", "Only count the lines"],
];

export interface Entry { cmd: string; words: string[]; modes: string; d: string; tag: Tag; star: boolean }

const text = (ko: string, en: string) => (lang() === "en" ? en : ko);

let built: Entry[] | null = null;
/** All commands (descriptions in the language in use). */
export function entries(): Entry[] {
  if (!built) built = ROWS.map(([modes, cmd, ko, en, tag, star]) => ({ cmd, words: cmd.split(" "), modes, d: text(ko, en), tag, star: !!star }));
  return built;
}

/** The commands usable in `mode` — its own first, then the global configuration ones (IOS accepts those from every config mode). */
export function entriesFor(mode: Mode): Entry[] {
  const all = entries();
  const own = (e: Entry) => e.modes.includes(mode);
  const list = all.filter(own);
  if (mode === "I" || mode === "V" || mode === "L" || mode === "R") list.push(...all.filter((e) => e.modes.includes("C") && !own(e)));
  return list;
}

const isHole = (w: string) => /^<[^>]+>$/.test(w);

/** Hints for the values written as `<name>`. */
const HOLE_HINT: Record<string, [string, string]> = {
  "<interface>": ["포트 이름 — 예) gigabitethernet 0/1 (줄여서 gi0/1, fa0/1, te1/0/1)", "Port name, e.g. gigabitethernet 0/1 (short: gi0/1, fa0/1, te1/0/1)"],
  "<range>": ["포트 범위 — 예) gi0/1 - 24", "Port range, e.g. gi0/1 - 24"],
  "<vlan-id>": ["VLAN 번호 (1~4094)", "VLAN number (1-4094)"],
  "<vlan-list>": ["VLAN 번호 목록 — 예) 10,20,30 또는 10-20", "VLAN numbers, e.g. 10,20,30 or 10-20"],
  "<name>": ["이름 (공백 없이)", "A name (no spaces)"],
  "<password>": ["비밀번호 — 화면에 그대로 보이니 주변을 확인하세요", "A password — it is visible on screen, mind who is looking"],
  "<ip>": ["IP 주소 — 예) 192.168.1.1", "IP address, e.g. 192.168.1.1"],
  "<mask>": ["서브넷 마스크 — 예) 255.255.255.0", "Subnet mask, e.g. 255.255.255.0"],
  "<host>": ["IP 주소 또는 이름", "An IP address or a name"],
  "<number>": ["번호", "A number"],
  "<text>": ["글자 (공백이 있어도 됩니다)", "Text (spaces allowed)"],
  "<minutes>": ["분", "Minutes"],
  "<seconds>": ["초", "Seconds"],
};
export function holeHint(w: string): string {
  const h = HOLE_HINT[w];
  return h ? text(h[0], h[1]) : t("직접 입력하는 값");
}

/** One suggested next word. */
export interface Next {
  /** The word (or `<value>`). */
  word: string;
  /** The text to type after erasing the partly typed word (empty for a value). */
  insert: string;
  /** The shortest full command that goes through this word, and what it does. */
  d: string;
  /** The word is the last one of a command. */
  last: boolean;
  /** A value to type, not a word. */
  hole: boolean;
  /** Already typed in full. */
  exact: boolean;
}

export type CiscoHelp =
  | { kind: "idle" }
  | { kind: "start"; mode: Mode }
  | { kind: "next"; mode: Mode; typed: string[]; cur: string; items: Next[]; more: number; negated: boolean; viaDo: boolean; hole: string | null; done: Entry | null }
  | { kind: "pipe"; cur: string; items: [string, string][] }
  | { kind: "unknown"; typed: string }
  | { kind: "note"; text: string };

/** Does `typed` (possibly shortened) fit the command word `w`? */
function fits(typed: string, w: string): boolean {
  if (isHole(w)) return typed !== "";
  return w.startsWith(typed.toLowerCase());
}

/** The commands that follow a `no` / `do` (their `words` leave the prefix out, `cmd` keeps it for showing). */
function expand(list: Entry[], prefix: "no" | "do" | null): Entry[] {
  if (prefix === "do") return entries().filter((e) => e.modes.includes("P") && e.words[0] !== "no").map((e) => ({ ...e, cmd: `do ${e.cmd}`, star: false }));
  if (prefix !== "no") return list;
  const explicit = list.filter((e) => e.words[0] === "no").map((e) => ({ ...e, words: e.words.slice(1) }));
  const have = new Set(explicit.map((e) => e.cmd));
  const made = list.filter((e) => e.words[0] !== "no" && !["end", "exit", "interface", "vlan", "router"].includes(e.words[0]) && !have.has(`no ${e.cmd}`))
    .map((e) => ({ ...e, cmd: `no ${e.cmd}`, d: t("되돌리기: {0}", e.d), star: false }));
  return [...explicit, ...made];
}

/** Every command word of `e` fits what was typed (a value fits any word). */
function covers(e: Entry, typed: string[]): boolean {
  return e.words.length <= typed.length && e.words.every((w, i) => isHole(w) || w === typed[i].toLowerCase() || w.startsWith(typed[i].toLowerCase()));
}

/** The help for what is typed after the prompt. */
export function analyze(mode: Mode, line: string): CiscoHelp {
  const trimmed = line.replace(/^\s+/, "");
  if (trimmed === "") return { kind: "start", mode };
  const words = trimmed.split(/\s+/);
  const endsSpace = /\s$/.test(trimmed);
  const typed = endsSpace ? words.filter((w) => w !== "") : words.slice(0, -1);
  const cur = endsSpace ? "" : words[words.length - 1];
  // `show … | ` : output filters
  const bar = typed.indexOf("|");
  if (bar >= 0) {
    if (typed.length - bar > 1) return { kind: "note", text: t("| 뒤에 찾을 글자를 쓰고 Enter") };
    return { kind: "pipe", cur, items: PIPES.filter(([p]) => p.startsWith(cur)).map(([p, ko, en]) => [p, text(ko, en)]) };
  }
  if (cur === "|") return { kind: "pipe", cur: "", items: PIPES.map(([p, ko, en]) => [p, text(ko, en)]) };

  const config = mode !== "U" && mode !== "P";
  const prefix: "no" | "do" | null = config && (typed[0] === "no" || typed[0] === "do") ? (typed[0] as "no" | "do") : null;
  const head = prefix ? typed.slice(1) : typed;
  const pool = expand(entriesFor(mode), prefix);
  const matched = pool.filter((e) => e.words.length > head.length && head.every((w, i) => isHole(e.words[i]) || e.words[i].startsWith(w.toLowerCase())) && (cur === "" || fits(cur, e.words[head.length])));

  const groups = new Map<string, Entry[]>();
  for (const e of matched) {
    const w = e.words[head.length];
    (groups.get(w) ?? groups.set(w, []).get(w)!).push(e);
  }
  const base = { mode, typed, cur, negated: prefix === "no", viaDo: prefix === "do" };
  const items: Next[] = [];
  let hole: string | null = null;
  for (const [nw, es] of groups) {
    const last = es.find((e) => e.words.length === head.length + 1);
    const hl = isHole(nw);
    if (hl && hole === null) hole = nw;
    const d = last ? last.d : es.length === 1 ? es[0].d : t("{0}개 명령 — 예) {1}", es.length, es[0].cmd);
    items.push({ word: nw, insert: hl ? "" : "\x7f".repeat(cur.length) + nw + " ", d, last: !!last && es.length === 1, hole: hl, exact: !hl && nw === cur.toLowerCase() });
  }
  // "no" / "do" next to the commands of a configuration mode
  if (config && !prefix && head.length === 0 && cur !== "") {
    for (const [w, d] of [["no", t("앞에 붙이면 그 설정을 되돌립니다 — 예) no shutdown")], ["do", t("관리자 모드 명령을 설정 모드에서 실행 — 예) do show run")]] as const) {
      if (w.startsWith(cur) && !groups.has(w)) items.push({ word: w, insert: "\x7f".repeat(cur.length) + w + " ", d, last: false, hole: false, exact: w === cur });
    }
  }
  if (items.length === 0) {
    // everything was typed: a finished command (maybe with its values), or something unknown
    const all = cur === "" ? head : [...head, cur];
    const done = all.length > 0 ? pool.find((e) => covers(e, all)) ?? null : null;
    if (done) return { kind: "next", ...base, items: [], more: 0, hole: null, done };
    return { kind: "unknown", typed: (prefix ? [typed[0], ...all] : all).join(" ") };
  }
  // the word typed in full first, then words in list order, values last
  items.sort((a, b) => (a.exact === b.exact ? 0 : a.exact ? -1 : 1) || (a.hole === b.hole ? 0 : a.hole ? 1 : -1));
  const MAX = 40;
  return { kind: "next", ...base, items: items.slice(0, MAX), more: Math.max(0, items.length - MAX), hole, done: null };
}

/** Text to type for a whole command: up to the first value. */
export function insertText(e: Entry): string {
  const out: string[] = [];
  for (const w of e.words) { if (isHole(w)) break; out.push(w); }
  const done = out.length === e.words.length;
  return out.join(" ") + (done ? "" : " ");
}

/** Commands of a tag for the empty prompt of `mode` (null = the recommended ones). */
export function startList(mode: Mode, tag: Tag | null): Entry[] {
  const list = entriesFor(mode);
  const seen = new Set<string>();
  return list.filter((e) => (tag === null ? e.star : e.tag === tag) && !seen.has(e.cmd) && seen.add(e.cmd));
}

/** Tags that have something in `mode`. */
export function tagsFor(mode: Mode): Tag[] {
  const have = new Set(entriesFor(mode).map((e) => e.tag));
  return TAGS.filter((x) => have.has(x));
}

// ---------------------------------------------------------------- step lists (recipes)

export interface Step { mode: Mode; line: string; note: string }
export interface Recipe { id: string; title: string; steps: Step[] }

const S = (mode: Mode, line: string, ko: string, en: string): Step => ({ mode, line, note: text(ko, en) });

let recipes: Recipe[] | null = null;
/** Typical jobs as an ordered list of lines. A click types a line (never presses Enter). */
export function recipeList(): Recipe[] {
  if (recipes) return recipes;
  recipes = [
    { id: "first", title: t("처음 설정 (이름·비밀번호·SSH)"), steps: [
      S("U", "enable", "관리자 모드로", "Privileged mode"),
      S("P", "configure terminal", "설정 모드로", "Configuration mode"),
      S("C", "hostname SW1", "장비 이름 정하기", "Name the device"),
      S("C", "enable secret ", "관리자 모드 비밀번호 (뒤에 비밀번호를 입력)", "Privileged-mode password (type it after)"),
      S("C", "service password-encryption", "평문 비밀번호 가리기", "Obscure plain passwords"),
      S("C", "no ip domain-lookup", "오타 때 DNS 를 기다리지 않게", "No DNS wait on typos"),
      S("C", "ip domain-name lab.local", "SSH 키에 필요한 도메인", "Domain needed for the SSH key"),
      S("C", "crypto key generate rsa modulus 2048", "SSH 키 만들기", "Generate the SSH key"),
      S("C", "ip ssh version 2", "SSH 2 만 쓰기", "SSH version 2 only"),
      S("C", "username admin privilege 15 secret ", "관리 계정 (뒤에 비밀번호를 입력)", "Admin account (type the password after)"),
      S("C", "line console 0", "콘솔 라인 설정", "Console line"),
      S("L", "logging synchronous", "로그가 입력을 끊지 않게", "Logs do not break typing"),
      S("L", "exec-timeout 10 0", "10분 입력 없으면 로그아웃", "Log out after 10 idle minutes"),
      S("L", "exit", "라인 설정 끝", "Leave the line"),
      S("C", "line vty 0 15", "원격 접속 라인 설정", "Remote-access lines"),
      S("L", "transport input ssh", "SSH 만 허용", "SSH only"),
      S("L", "login local", "위에서 만든 계정으로 로그인", "Use the local account"),
      S("L", "end", "설정 끝내기", "Leave configuration"),
      S("P", "copy running-config startup-config", "저장", "Save"),
    ] },
    { id: "vlan", title: t("VLAN 만들고 포트에 배정"), steps: [
      S("P", "configure terminal", "설정 모드로", "Configuration mode"),
      S("C", "vlan 10", "VLAN 10 만들기", "Create VLAN 10"),
      S("V", "name SALES", "VLAN 이름", "VLAN name"),
      S("V", "exit", "VLAN 설정 끝", "Leave VLAN config"),
      S("C", "interface gigabitethernet 0/1", "포트 고르기 (번호는 장비에 맞게)", "Pick the port (number as on your device)"),
      S("I", "description ", "포트 설명 (뒤에 입력)", "Port description (type after)"),
      S("I", "switchport mode access", "액세스 포트로", "Access port"),
      S("I", "switchport access vlan 10", "VLAN 10 에 배정", "Put it in VLAN 10"),
      S("I", "spanning-tree portfast", "PC 포트면 바로 사용 상태로", "PortFast for a PC port"),
      S("I", "end", "설정 끝내기", "Leave configuration"),
      S("P", "show vlan brief", "확인", "Check"),
      S("P", "copy running-config startup-config", "저장", "Save"),
    ] },
    { id: "trunk", title: t("스위치끼리 트렁크 연결"), steps: [
      S("P", "configure terminal", "설정 모드로", "Configuration mode"),
      S("C", "interface gigabitethernet 0/24", "연결할 포트", "The uplink port"),
      S("I", "switchport trunk encapsulation dot1q", "802.1Q (장비에 따라 필요 없음)", "802.1Q (not needed on some models)"),
      S("I", "switchport mode trunk", "트렁크로", "Trunk"),
      S("I", "switchport trunk allowed vlan 10,20", "보낼 VLAN 만 허용", "Allow only the VLANs you need"),
      S("I", "end", "설정 끝내기", "Leave configuration"),
      S("P", "show interfaces trunk", "확인", "Check"),
    ] },
    { id: "mgmt", title: t("관리용 IP 주소 주기"), steps: [
      S("P", "configure terminal", "설정 모드로", "Configuration mode"),
      S("C", "interface vlan 1", "관리 VLAN 의 IP 인터페이스 (VLAN 번호는 환경에 맞게)", "Management VLAN's IP interface (use your VLAN)"),
      S("I", "ip address ", "주소와 마스크를 이어서 입력", "Type address and mask after"),
      S("I", "no shutdown", "켜기", "Turn on"),
      S("I", "exit", "나가기", "Leave"),
      S("C", "ip default-gateway ", "게이트웨이 주소를 이어서 입력", "Type the gateway after"),
      S("C", "end", "설정 끝내기", "Leave configuration"),
      S("P", "show ip interface brief", "확인", "Check"),
      S("P", "copy running-config startup-config", "저장", "Save"),
    ] },
    { id: "safe", title: t("원격에서 위험한 설정 바꿀 때의 안전장치"), steps: [
      S("P", "reload in 10", "10분 뒤 자동 재시작 예약 (저장 안 한 설정은 사라지므로 접속이 끊겨도 복구됨)", "Schedule a restart in 10 min (unsaved changes vanish, so a lockout heals itself)"),
      S("P", "configure terminal", "설정을 바꿉니다…", "Make the change…"),
      S("P", "reload cancel", "정상이면 예약 취소", "If all is well, cancel the restart"),
      S("P", "copy running-config startup-config", "그리고 저장", "Then save"),
    ] },
    { id: "check", title: t("통신이 안 될 때 점검 순서"), steps: [
      S("P", "show interfaces status", "포트가 연결(connected)인지, VLAN 이 맞는지", "Is the port connected, right VLAN?"),
      S("P", "show interfaces status err-disabled", "오류로 꺼진 포트가 있는지", "Any port shut by an error?"),
      S("P", "show mac address-table", "상대 장비의 MAC 이 그 포트에 보이는지", "Is the other device's MAC on that port?"),
      S("P", "show vlan brief", "포트가 맞는 VLAN 에 있는지", "Is the port in the right VLAN?"),
      S("P", "show interfaces trunk", "트렁크에 그 VLAN 이 허용돼 있는지", "Is the VLAN allowed on the trunk?"),
      S("P", "show spanning-tree", "스패닝 트리가 막고 있지 않은지", "Is spanning tree blocking it?"),
      S("P", "show logging", "링크 up/down 같은 기록", "Link up/down records"),
      S("P", "show cdp neighbors", "옆 장비가 보이는지", "Do you see the neighbour?"),
    ] },
  ];
  return recipes;
}
