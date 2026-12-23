# 리눅스 배포판 호환성 전수조사

ESS 의 각 기능이 어떤 리눅스에서 되고, 어떤 리눅스에서는 안 되는지(또는 일부만 되는지)를 기능별로 정리한 문서입니다.
코드(서버에 보내는 스크립트와 응답을 읽는 부분)를 기능마다 읽어서 정리했고, **얼마나 확인했는지**를 아래 등급으로 따로 적었습니다.
"된다"고 쓴 곳도 등급이 낮으면 *코드로만 판단한 것*이라는 뜻입니다.

> 기준 시점: 1.17.5 이후 개발 중인 버전(다음 버전). 우선순위는 **CentOS·Rocky·Alma·Amazon Linux·Debian·Ubuntu 같은 주류**이고,
> eLxr 같은 드문 배포판은 우선순위가 낮습니다.

## 필수 지원 배포판

**Ubuntu · Debian · RHEL · CentOS · Fedora · Arch · Alpine** 에서는 어떤 기능을 쓰든 똑같이 잘 동작해야 합니다(2026-12-23 결정).
EC2 에 각 배포판을 띄워 **변경 동작까지** 시험하고, 이후에도 주기적으로 다시 확인합니다.

### EC2 시험 결과 (2026-12-23, 커밋 `0defb81`)
각 서버에서 저장소를 빌드해 `ess-core`·`ess-ssh`·`ess-host` 시험 전체(851개)를 root 로, 실제 `sshd` 에 접속해 돌렸습니다.

| 배포판 | 결과 |
|---|---|
| Ubuntu 24.04 | 851 통과 |
| Ubuntu 22.04 | 848 통과, 3 실패 (아래 '옛 busybox') |
| Debian 12 · 13 | 851 통과 |
| RHEL 9 · 10 | 851 통과 (SELinux permissive) |
| CentOS Stream 9 · 10 | 851 통과 (SELinux permissive) |
| Fedora 44 | 851 통과 (SELinux permissive) |
| Arch (OpenSSH 10.6) | 851 통과 (faillock 끔) |
| Alpine 3.24 (busybox·musl) | 851 통과 |

알고 읽어야 할 조건:
- **RHEL·CentOS·Fedora 의 변경 시험은 SELinux 를 permissive 로 두고 했습니다.** enforcing 에서는 시험용 `sshd` 가 시험 환경(cloud-init)에서 뜨지 못합니다. enforcing 상태에서 확인한 것은 시스템 `sshd` 에 대한 읽기 전용 점검(RHEL 9·10, CentOS 9, Fedora 44)까지입니다.
- Alpine 시험 서버에는 시험 코드가 쓰는 `runuser`·`/etc/skel`·`/etc/cron.d` 를 만들어 두었습니다. Arch 는 시험이 일부러 틀린 sudo 비밀번호를 넣기 때문에 faillock 을 껐습니다.
- 해당 도구가 없는 배포판에서는 시험 일부가 건너뜁니다(예: systemd 가 아닌 서버의 서비스 변경, apt 가 아닌 서버의 업데이트 적용, PAM 없는 sshd 의 비밀번호 입력). 그 부분은 그 배포판에서 확인한 것이 아닙니다.
- '옛 busybox' 3건: Ubuntu 22.04 의 busybox 1.30 만으로 서버 상태·기록기 스크립트를 돌리는 모의 시험입니다. 2019년 무렵 busybox 만 쓰는 오래된 서버에 해당하며, Alpine 3.24 에서는 통과합니다.
- CentOS 7(지원 종료)은 EC2 에서 시험하지 않았습니다.

## 확인 등급

| 등급 | 뜻 | 어디서 |
|---|---|---|
| **A** | 실제 sshd·실제 명령으로 변경까지 시험 (자동) | CI(Ubuntu 24.04 러너): 실제 sshd 에 접속해 SSH 설정·sudo 규칙·계정·인증서·조직 서버·일괄 작업 등을 바꿔 보고 되돌림. 방화벽의 nftables·iptables 는 격리된 네트워크 공간에서 진짜 `nft`/`iptables` 로 시험 |
| **B** | 실제 서버에 읽기 전용으로 돌려 봄 | `ess-probe`(`docs/PROBE.md`)로 실제 서버 6종 계열을 한 번 점검하고 나온 문제를 고침(문서의 예시 구성은 Ubuntu·Debian·Amazon Linux 2023·Rocky·SUSE·Alpine; 정확한 목록은 당시 기록에 따름) |
| **C** | 도커 10종에 읽기 전용 기능을 돌리는 도구가 있음 (수동) | `scripts/compat-docker.sh` — 자동 실행(CI)은 아님. 이 개발 환경에는 도커가 없어 이번 조사에서는 돌리지 못함 |
| **D** | 배포판별 응답 샘플로 읽는 부분만 단위 시험 | Rocky·Alpine·SUSE·Arch·dnf·yum·apk·zypper·pacman 등의 출력 샘플을 넣어 파서가 맞게 읽는지 |
| **E** | 코드로만 판단 | 해당 배포판에서 직접 돌려 본 적 없음 |

핵심 정리: 필수 배포판 7종은 위 EC2 시험으로 **변경 동작까지** 확인했습니다(아래 표의 (E) 는 그 전 기준입니다).
ufw·firewalld 처럼 서버에 따로 깔아야 하는 도구의 변경과, SUSE 등 그 밖의 배포판은 여전히 표의 등급대로입니다. 변경 동작은 표준 도구(`sshd`, `visudo`, `useradd`, `ufw`/`firewalld`/`nft`/`iptables`)를
쓰고 실패하면 되돌리는 구조라서 대부분 안전하지만, 그 사실이 "시험했다"는 뜻은 아닙니다.

## 한눈에 보는 표

○ 됨 · △ 일부만/조건부 · ✕ 안 됨 · — 해당 없음. (괄호는 확인 등급)

| 기능 | Debian·Ubuntu | RHEL 계열 (Rocky·Alma·CentOS 7+·Oracle·Amazon Linux) | SUSE | Arch | Alpine | 그 밖 (Gentoo·Void·NixOS·불변 배포판) |
|---|---|---|---|---|---|---|
| 접속·터미널·SFTP·디렉토리 | ○ | ○ | ○ | ○ | ○ | ○ (OpenSSH 서버 기준) |
| 서버 상태(CPU·메모리·디스크·온도) | ○ (A·B) | ○ (B) | ○ (B) | ○ (C·D) | ○ busybox 보강·시험 (B·D) | ○ (/proc 기반) |
| 서버 로그 | ○ journal·파일 | ○ | ○ | ○ journal | △ 로그 데몬(syslog)이 있어야 파일이 있음 | △ journal 이 있으면 ○ |
| 서비스(시작·중지·재시작) | ○ systemd | ○ systemd | ○ systemd | ○ systemd | ○ OpenRC | △ OpenRC 는 ○, runit·s6·SysV 만 있는 서버는 목록이 비어 안내만 |
| 컨테이너 | ○ Docker·Podman | ○ | ○ | ○ | ○ | ○ (Docker/Podman 이 있으면) |
| 업데이트 확인·적용 | ○ apt | ○ dnf·yum | ○ zypper | △ 전체 업데이트만(일부만 올리면 깨질 수 있어) | ○ apk | ✕ emerge·xbps·nix·rpm-ostree 등은 "알 수 없는 패키지 관리자" |
| 예약 작업(cron·timer·at) | ○ | ○ | ○ | ○ | ○ **(이번에 고침)** busybox crond 의 `/etc/crontabs`·`/etc/periodic` | △ |
| 계정 목록·잠그기·삭제 | ○ | ○ | ○ | ○ | △ `shadow` 패키지가 없으면 usermod 가 없어 "없다"고 안내 | △ |
| 유용한 도구 설치 | ○ | ○ | ○ | ○ | ○ | ✕ |
| 보안 리포트(읽기) | ○ (A·B) | ○ (B·D) | ○ (B·D) | ○ (C·D) | ○ (B·D) | △ 읽지 못한 항목은 "확인 못함" |
| 보안 리포트 '자동 업데이트' 항목 | ○ unattended-upgrades | ○ dnf-automatic, **yum-cron(이번에 추가)** | — 확인하지 않음 | — | — | — |
| SSH 설정 보기 | ○ | ○ | ○ | ○ | ○ | △ OpenSSH 가 아니면(Dropbear 등) ✕ |
| SSH 설정 바꾸기·롤백 | ○ (A) · 18.04·Debian 10 은 본 파일 표식 블록 방식 (A 로직, E) | ○ (E) · CentOS 7·Amazon Linux 2 는 본 파일 표식 블록 방식 (A 로직, E) | ○ (E) | ○ (E) | ○ (E) | △ |
| 보안 리포트에서 바로 고치기 | ○ (A) | ○ (E) | ○ (E) | ○ (E) | ○ (E) | △ |
| sudo 규칙 | ○ (A) | ○ (A 기준 로직, E) | ○ `/usr/etc/sudoers` 처리 (B) | ○ (E) | △ 기본 이미지에 sudo 가 없음 → 설치 안내. doas 는 지원 안 함 | △ |
| 방화벽: ufw | ○ (A·D) | — | — | — | — | — |
| 방화벽: firewalld | — | ○ (D) | ○ (D) | — | — | — |
| 방화벽: nftables 직접 | ○ (A) | ○ (A 로직) | ○ | ○ | ○ | ○ |
| 방화벽: iptables 직접 | ○ (A) | ○ (A 로직) | ○ | ○ | ○ | ○ |
| 취약점 조회 | ○ Debian·Ubuntu(·Raspbian·Pop!_OS·eLxr) | ○ Rocky·Alma / △ RHEL·CentOS 8+·Oracle 은 Alma 공지 기준 참고용 / ✕ Amazon Linux·CentOS 7 이하 | ✕ | ✕ | ○ | ✕ |
| 서버 상태 기록기(로그 수집기) | ○ | ○ | ○ | ○ | ○ cron(busybox) | △ |
| 조직: 인증서 로그인·서버 잠금 | ○ (A) | ○ (E) | ○ (E) | ○ (E) | ○ (E) | △ |
| 일괄 작업 | ○ (A) | ○ | ○ | ○ | ○ | ○ |
| 샌드박스(연습용 리눅스) | WSL2 — Ubuntu·Debian·Kali | Alma·Rocky 등 | — | Arch | Alpine | — |

## 기능별 상세

### 접속·터미널·SFTP·디렉토리·일괄 작업
서버 쪽에서 쓰는 것은 OpenSSH(shell·sftp 서브시스템) 뿐이라 배포판에 따라 달라지지 않습니다.
- 서버가 OpenSSH 가 아니고 Dropbear(OpenWrt·일부 임베디드)면: 접속·터미널·SFTP 는 되지만 `sshd -T` 가 없어 **SSH 설정 보기·바꾸기는 안 됩니다**(E).
- 디렉토리 패널의 권한·소유자 표시는 `stat`/`ls` 에 의존하며 busybox 에서도 읽도록 보강돼 있습니다(B).

### 서버 상태 / 상태 기록기
`/proc`·`/sys`·`df` 만 읽습니다. 온도는 `/sys/class/thermal` 과 `hwmon` 에서 읽으므로 가상 서버(클라우드)에서는 보통 온도가 없습니다(정상).
기록기는 1분마다 도는 작은 `sh` 스크립트이며 root 가 필요 없습니다. 예약은 systemd timer → cron → busybox crontabs 순서로 고릅니다.

### 서버 로그
`journalctl` 이 있으면 저널, 없으면 `/var/log` 아래 파일을 보여 줍니다. Alpine·일부 최소 이미지는 로그 데몬(syslog)을 따로 깔아야 파일이 생깁니다 — 이때는 "파일이 없다"고 안내합니다.

### 서비스
systemd(`/run/systemd/system` 이 있을 때)와 OpenRC(`rc-status`·`rc-service`)를 지원합니다. **SysV init 만 있는 오래된 서버(CentOS 6 등), runit(Void), s6** 는 목록이 비어 안내 문구만 나옵니다(E).

### 업데이트
패키지 관리자는 `apt-get`·`dnf`·`yum`·`zypper`·`pacman`·`apk` 6종입니다. 순서대로 먼저 발견되는 것을 씁니다(`dnf` 가 `yum` 보다 우선 — RHEL 8+ 에서 `yum` 은 `dnf` 로 연결됩니다).
- 지원하지 않는 것: `emerge`(Gentoo), `xbps`(Void), `nix`(NixOS), `rpm-ostree`(Fedora Silverblue·CoreOS·SUSE MicroOS 같은 불변 배포판), `eopkg` 등.
- Arch 는 일부만 올리면 시스템이 깨질 수 있어 항상 전체 업데이트로만 적용합니다.
- 변경 내용(changelog) 보기: apt·dnf·yum 은 배포판 공지, zypper·pacman·apk 는 패키지 설명을 보여 줍니다.

### 예약 작업
`crontab -l`, `/etc/crontab`, `/etc/cron.d`, `cron.hourly|daily|weekly|monthly`, systemd timer, `at` 을 읽습니다.
**이번에 고친 것**: Alpine(busybox crond)은 계정별 crontab 이 `/etc/crontabs/<계정>` 에, 주기 실행 폴더가 `/etc/periodic/<시기>` 에 있어 그동안 화면에 안 나왔습니다. 이제 읽습니다. (계정별 파일은 root 만 읽을 수 있어 sudo 권한이 있을 때 보입니다.)

### 계정
`useradd` 계열이 기본이고, `userdel` 이 없으면 `deluser` 로 대신합니다(Alpine). `usermod`·`chage` 가 없으면(= `shadow` 패키지가 없는 Alpine) 잠그기를 못 하고 이유를 안내합니다.

### 유용한 도구 설치
패키지 관리자 6종으로 설치합니다. 도구마다 패키지 이름이 배포판별로 다른 것은 카탈로그에서 따로 지정합니다. 알 수 없는 관리자면 설치 버튼 대신 안내만 나옵니다.

### 보안 리포트
서버에서 읽기 전용 스크립트 하나를 돌리고, 구역마다 따로 읽어 **한 구역이 실패해도 전체 리포트는 나옵니다**.
- 로그인 실패·sudo 기록: journal 이 있으면 journal, 없으면 `/var/log/auth.log`(Debian) 또는 `/var/log/secure`(RHEL) 을 읽습니다.
- 로그인 실패 횟수 제한: `pam_faillock`·`pam_tally2` 모두 인식합니다.
- 강제 접근 제어: SELinux(`getenforce`, RHEL 계열)·AppArmor(`aa-status`, Debian·Ubuntu·SUSE) 를 각각 읽습니다.
- 자동 보안 업데이트: apt 는 unattended-upgrades, dnf 는 dnf-automatic, **yum 은 yum-cron(이번에 추가 — 그전에는 yum-cron 이 깔려 있어도 "설치되어 있지 않다"고 나오던 오류)**. zypper·pacman·apk 는 해당 자동 업데이트 도구를 확인하지 않습니다.
- 열린 포트: `ss` 가 있으면 `ss`, 없으면 `netstat`, 둘 다 없으면 `/proc/net` 을 직접 읽습니다(Alpine 최소 이미지 대응).
- sudo 설정은 `/etc/sudoers`, `/etc/sudoers.d`, SUSE 의 `/usr/etc/sudoers` 를 읽습니다.

### SSH 설정 / 보안 리포트에서 바로 고치기
`sshd -T`(실제 적용값)를 읽고, 바꿀 때는 `sshd_config.d/00-ess.conf` 조각 파일에 쓴 다음 `sshd -t` 로 문법을 검사하고, `sshd -T` 로 실제로 적용됐는지 확인하고, 새 로그인이 되는지 확인한 뒤에만 유지합니다(실패하면 되돌림, 90초 안에 확인이 없어도 서버가 스스로 되돌림).
reload 는 `systemctl reload ssh|sshd` → `service ssh|sshd reload` → pid 파일 SIGHUP 순서입니다(Alpine·OpenRC 는 마지막 방법, E).
- **조각 폴더를 읽지 않는 서버(OpenSSH 8.2 미만: CentOS 7·Amazon Linux 2·Ubuntu 18.04·Debian 10, 또는 `Include` 줄이 없는 서버)**: 조각 파일이 무시되므로, 같은 내용을 **본 `sshd_config` 안의 표식 블록**으로 씁니다. 일반 설정은 파일 맨 위(`# ESS-INLINE-BEGIN … END`, 먼저 읽히므로 이김), `Match` 블록(고급·조직)은 맨 끝(`# ESS-INLINE-TAIL-…`, 서버의 다른 줄을 삼키지 않도록)에 둡니다. 적용 전 원본을 저장해 두었다가 실패·미확인·되돌리기 때 그대로 복원합니다. 실제 sshd 로 "설정이 실제로 적용되는지·서버 자신의 `Match` 가 멀쩡한지·되돌리면 원본과 같은지"를 시험했지만(A), 구버전 OpenSSH 서버에서 직접 돌려 본 것은 아닙니다(E).
- 조직 기능의 sshd 설정(인증서 신뢰·서버 잠금)도 같은 경로를 씁니다(E).

### sudo 규칙
`/etc/sudoers.d/essrule-*` 조각만 만들고 `visudo -cf` 로 검사한 뒤 적용합니다. `visudo`·`sudo` 가 없으면(Alpine 기본) 아무것도 바꾸지 않고 설치 안내를 보여 줍니다. `doas` 는 지원하지 않습니다.

### 방화벽
서버에 있는 것을 보고 고릅니다. 우선순위: **ufw(켜져 있거나 firewalld 가 안 돌 때) → firewalld → nftables 의 입력(input) 체인 → iptables → nftables(자체 표)**.
- ufw 가 설치돼 있지만 꺼져 있고 nftables·iptables 에 실제 적용 중인 규칙(드롭 기본 정책 또는 규칙)이 있으면 **그쪽을 보여 줍니다**(이번에 추가 — 꺼진 ufw 가 가리던 문제).
- nftables·iptables 도 ufw·firewalld 와 같게 규칙 보기·추가·삭제·켜기/끄기, 변경 후 90초 안에 확인하지 않으면 자동 되돌림, 재부팅 후에도 유지(저장) 를 지원합니다. 저장 방법은 `/etc/nftables.conf`·`/etc/sysconfig/nftables.conf`·`/etc/nftables.nft`, `netfilter-persistent`, `/etc/sysconfig/iptables`, `/etc/iptables/rules.v4`, Arch 의 `/etc/iptables/iptables.rules`, Alpine 의 `rc-service iptables save` 입니다. 저장 방법을 못 찾으면 "재부팅하면 사라진다"고 알립니다.
- nftables 의 Docker·fail2ban·firewalld·Kubernetes 등 다른 프로그램이 관리하는 표는 건드리지 않습니다.
- firewalld 는 변경을 확인하면 `firewall-cmd --runtime-to-permanent` 로 영구 반영합니다(D).

### 취약점 조회
OSV 에서 패키지 목록으로 조회합니다. OSV 가 다루는 배포판만 직접 조회가 됩니다: Debian·Ubuntu·Rocky·AlmaLinux·Alpine. RHEL·CentOS 8+·Oracle Linux 는 AlmaLinux 공지를 빌려 "참고용" 으로 보여 주고, Raspbian·Pop!_OS·eLxr 은 부모 배포판 기준입니다.
**Amazon Linux·CentOS 7 이하·Fedora·SUSE·Arch 는 조회하지 못합니다.** Amazon Linux 는 화면에 안내가 나옵니다(서버에서 `dnf updateinfo` 등을 쓰라고). 

### 조직 기능 (인증서 로그인, 서버 잠금)
서버 쪽은 OpenSSH 의 `TrustedUserCAKeys`·`AuthorizedPrincipalsFile` 을 씁니다(OpenSSH 5.4+, 사실상 모든 현재 배포판). 변경까지의 실제 시험은 Ubuntu(CI) 뿐입니다. sshd 설정은 위 'SSH 설정' 의 조각 폴더 한계를 그대로 받습니다.

### 샌드박스
이 PC 의 WSL2 위에서만 돌아가므로 *서버* 배포판과는 관계가 없고, 만들 수 있는 배포판이 따로 있습니다(Ubuntu·Debian·Kali·AlmaLinux·Alpine·Arch 등 Microsoft 목록 또는 .tar).

## 이번 조사에서 찾아 고친 것
1. **Alpine 의 예약 작업이 비어 보이던 문제** — `/etc/crontabs`, `/etc/periodic` 를 읽도록 수정(예약 작업 화면, 계정 상세).
2. **yum 서버(CentOS 7·Amazon Linux 2)에서 yum-cron 을 인식하지 못하던 문제** — 보안 리포트 '자동 업데이트' 항목이 사실과 다르게 나오던 것을 수정.
3. **꺼진 ufw 가 nftables·iptables 의 실제 규칙을 가리던 문제** — 실제로 적용 중인 쪽을 보여 주도록 수정.
4. **조각 폴더를 읽지 않는 sshd(OpenSSH 8.2 미만)에서 SSH 설정 변경이 안 되던 문제** — 본 `sshd_config` 의 표식 블록으로 쓰는 방식을 추가(위 'SSH 설정').

2026-12-23 EC2 점검에서 더 고친 것:
5. **시간 초과가 '시간 초과'로 안 보이던 문제**(Alpine) — busybox `timeout` 은 124 가 아닌 143 을 돌려줍니다(일괄 작업·AI 명령 실행).
6. **폴더 추적에서 한글 경로가 깨지던 문제**(Alpine, musl). 이미 설치한 서버는 '자동 설정 관리'에서 지우고 다시 설치해야 반영됩니다.
7. **내용 검색이 바이너리 파일을 거르지 않던 문제**(busybox).
8. **저장 비밀번호 확인이 항상 '확인 못 함'이던 문제**(Alpine) — musl `getent` 는 shadow 목록을 주지 않고, perl·python 도 기본으로 없습니다. Python 3.13 에서 `crypt` 모듈이 없어진 것도 함께 처리.
9. **서버 상태의 호스트 이름이 비던 문제**(Arch) — `hostname` 명령이 없어 `uname -n` 으로.
10. **sudo 비밀번호 오류 안내**에 "여러 번 틀려 계정이 잠긴 경우"를 추가(Arch 는 3번 틀리면 10분 잠김).

## 아직 안 되는 것 / 알려진 한계 (우선순위 순)
1. SELinux enforcing 상태의 *변경* 동작, Amazon Linux·Rocky·Alma, OpenSSH 8.2 미만 서버는 실제로 시험하지 않음. CI 는 Ubuntu 에서만 돕니다(다른 배포판은 EC2 에서 손으로).
2. Amazon Linux·CentOS 7 이하의 CVE 조회 불가(공개 데이터가 없음). 대안은 서버의 `yum`/`dnf` 보안 공지(`updateinfo`)를 읽어 보여 주는 것.
3. SysV·runit·s6 서비스 목록 없음, 불변 배포판(rpm-ostree)·Gentoo·NixOS·Void 의 업데이트·도구 설치 없음.
4. Dropbear 서버의 SSH 설정 화면 없음.
5. SUSE·Arch·Alpine 의 '자동 업데이트' 점검 없음.
6. doas(Alpine 의 sudo 대안) 미지원.
