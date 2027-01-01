# EasySecureSSH (ESS)

**한국어** · [English](README.en.md)

**SSH 키를 내 PC 한 곳에 안전하게 보관하고, 서버에 접속하고, 서버를 점검·관리하는 Windows 앱.**
서버에 설치하는 것도, 계정 시스템도, 클라우드 서비스도 없습니다. 폐쇄망에서도 동작합니다.

> 상태: **1.x** (정식 공개). 설치 파일은 GitHub Actions 가 빌드·서명하고, 앱은 서명이 맞는 업데이트만 받습니다. 코어와 SSH 계층은 실제 `sshd` 대상 통합 테스트를 거칩니다. 문제는 앱 설정의 **문제 신고**로 알려 주세요.

![서버에 접속한 화면: 서버 목록, 터미널, 디렉토리 패널, 리눅스 명령 도우미](docs/images/terminal.png)

<details>
<summary><b>화면 더 보기</b> — 대시보드 · 보안 리포트 · 계정 통합</summary>

![대시보드](docs/images/dashboard.png)
![KISA 기준 보안 리포트](docs/images/security-report.png)
![여러 서버의 계정·권한 통합 보기](docs/images/accounts.png)

</details>

화면의 서버·계정은 모두 예시입니다.

## 핵심

- **키는 ESS 밖으로 나가지 않습니다.** 개인키는 암호화 볼트(Argon2id + XChaCha20-Poly1305)에만 있고, 접속은 앱 안의 SSH 로 합니다. ssh-agent 도, 임시 키 파일도, 평문 내보내기도 없습니다.
- **키 교체가 안전합니다.** 새 키 등록 → 새 키로 로그인 검증 → 그 다음에야 구키 제거. 실패하면 구키가 남아 접속이 끊기지 않습니다.
- **서버 설정 변경은 스스로 되돌아갑니다.** 방화벽·SSH·sudo 는 백업 → 검증 → 새로 접속해 확인하고, 실패하거나 연결이 끊기면 서버가 원래대로 돌립니다.
- **읽기부터 합니다.** 점검·조회 기능은 서버를 바꾸지 않고, 바꾸는 동작은 미리보기와 확인을 거칩니다.

## 기능

| | |
|---|---|
| 🔐 **키 금고** | 암호화 볼트, 복구 키, 암호화 백업·복구, 퇴역 키 자동 삭제, 안전한 키 회전(수백 대) |
| 🖥️ **접속·파일** | 내장 터미널(분할·탭), 호스트 키 고정, 경유 서버, SFTP 끌어놓기, 디렉토리 패널·내장 편집기, 일괄 작업(여러 서버에 명령·파일) |
| 🛡 **서버 보안** | 보안 리포트(점수·바로 고치기·저장·일괄 점검, KISA 기준 Linux·Windows, 지난 결과와 비교), 여러 서버 계정·권한 통합 보기, 취약점(CVE) 조회, 방화벽(ufw·firewalld·nftables·iptables), SSH 설정, sudo 규칙, 계정 점검, 변경 기록 |
| 📊 **서버 운영** | 서버 상태(btop 스타일, 기록), 로그, 서비스, 컨테이너, 업데이트, 예약 작업, 인증서, 유용한 도구 설치 |
| 💡 **학습·연습** | 터미널 아래 리눅스 명령 도우미, WSL2 연습용 리눅스(샌드박스), 네트워크 구성도·연습, 시리얼 콘솔(Cisco) |
| 🏢 **조직(선택)** | 관리자 PC 가 SSH CA 가 되어 구성원에게 서버별 접속 권한을 주고, 구성원은 단기 인증서로만 접속. 아래 *제품 세 가지* |
| ✳ **Claude Code** | 내 PC 의 Claude Code 에 질문(선택, 기본 꺼짐). 보내기 전에 비밀번호·키 모양을 가립니다 |

오래 걸리는 작업(업데이트·취약점 조회·샌드박스 만들기·점검)은 다른 화면에 가 있어도 왼쪽 메뉴에 진행 막대로 보입니다.
기능별 자세한 설명은 **[docs/FEATURES.md](docs/FEATURES.md)**.

## 어떤 리눅스에서 되나요

Debian·Ubuntu, RHEL 계열(Rocky·Alma·CentOS·Oracle·Amazon Linux), SUSE, Arch, Alpine 을 기준으로 만들었습니다.
기능별로 어디까지 되는지, 얼마나 확인했는지는 **[docs/COMPAT.md](docs/COMPAT.md)** 에 표로 있습니다.

## 제품 세 가지

같은 저장소에서 목적별 설치 파일 세 가지가 만들어지며, 한 PC 에 함께 설치해도 데이터가 섞이지 않습니다. ([docs/EDITIONS.md](docs/EDITIONS.md))

| 제품 | 용도 |
|---|---|
| **EasySecureSSH** | 개인용. 위의 모든 기능 (조직 코드 없음) |
| **EasySecureSSH-Org-Admin** | 개인용 + 조직 관리: CA, 구성원·권한, 서버 잠금, 터미널 기록 |
| **EasySecureSSH-Org-Member** | 조직 로그인 전용. 관리자가 허락한 서버에만 접속 |

## 시작하기

1. [Releases](https://github.com/peakhhok/ESS/releases) 에서 `…-setup.exe` 를 받아 설치합니다(사용자 단위, 관리자 권한 불필요).
2. 처음 실행하면 마스터 비밀번호를 정하고 **복구 키**를 안전한 곳에 보관합니다(한 번만 표시).
3. 서버를 추가할 때 Ed25519 키를 만들고(가져오기는 *설정 › 키*), 공개키를 서버의 `authorized_keys` 에 넣습니다. 이후 계정·키·비밀번호는 *서버 › 계정 관리*에서 한 줄씩 봅니다.
4. **서버** 탭에서 서버를 추가하고 연결합니다. 처음에는 호스트 키 지문을 확인하세요.

설치할 때 SmartScreen 경고가 뜨면 **추가 정보 → 실행**. 받은 파일이 이 저장소가 빌드한 것인지는 아래로 확인할 수 있습니다.

```bash
gh attestation verify EasySecureSSH_<버전>_x64-setup.exe --repo peakhhok/ESS
```

## 문서

[기능 설명](docs/FEATURES.md) · [리눅스 호환성](docs/COMPAT.md) · [설계·위협 모델](docs/DESIGN.md) · [암호 구성](docs/CRYPTO.md) · [제품 구성](docs/EDITIONS.md) · [릴리스 방법](docs/RELEASING.md) · [변경 내역](CHANGELOG.md) · [보안 신고](SECURITY.md)

## 개발

```
crates/ess-core   볼트·키·회전 엔진 (GUI·네트워크 없음)
crates/ess-ssh    SSH 계층: 접속, 터미널, SFTP, 서버 점검·변경 (russh)
crates/ess-host   조직 기능 (SSH CA·단기 인증서·TOTP)
crates/ess-link   구성원 ↔ 관리자 통신 (지문 고정 TLS 1.3)
app/src-tauri     Tauri 앱 백엔드      app/src   웹 UI (TypeScript, 프레임워크 없음)
```

```bash
cargo test --workspace                                  # sshd 와 root 가 있으면 실제 sshd 통합 테스트도 실행
cargo clippy --workspace --all-targets -- -D warnings
cd app && npm install && npm run tauri dev              # 개발 모드  (npm run tauri build = 설치 파일)
```

## 라이선스

MIT
