# EasySecureSSH (ESS)

**한국어** · [English](README.en.md)

**내 PC 하나에서 SSH 키를 안전하게 보관하고, 서버에 접속하고, 서버를 점검·관리하는 Windows 앱.**
서버에 설치하는 것도, 관리자도, 계정 시스템도 없습니다. 폐쇄망에서도 외부 서비스 없이 동작합니다.

> 상태: **1.x** (정식 공개) — Windows 설치 파일은 GitHub Actions 가 빌드·서명하고, 앱은 서명을 확인한 업데이트만 받습니다. 코어와 SSH 계층은 실제 `sshd` 대상 통합 테스트를 거칩니다. 문제가 있으면 앱 설정의 **문제 신고**로 알려 주세요.

## 왜 쓰나요

- **키가 ESS 밖으로 나가지 않습니다.** 개인키는 암호화된 볼트(Argon2id + XChaCha20-Poly1305)에만 있고, 접속은 앱 안의 SSH 로 합니다. ssh-agent 도, 임시 키 파일도 없습니다.
- **키는 ESS 밖으로 평문으로 나가지 않습니다.** 다른 PC로 옮길 때는 옮기거나 백업할 때는 설정의 *백업 파일*(키 포함, 비밀번호로 암호화)이나 볼트 파일 복사를 쓰고, 마스터 비밀번호나 복구 키로 어느 PC에서든 다시 엽니다.
- **키 회전이 안전합니다.** 새 키 등록 → 새 키로 로그인 검증 → 그 다음에야 구키 제거. 실패하면 구키가 그대로 남아 접속이 끊기지 않습니다.
- **서버 설정 변경이 되돌려집니다.** 방화벽·SSH 설정은 백업 → 검증 → 새로 접속해 확인하고, 실패하거나 연결이 끊기면 서버가 스스로 원래대로 돌립니다.

## 할 수 있는 일

| | |
|---|---|
| 🔐 **키 금고** | 암호화 볼트, 복구 키, 암호화된 백업·복구, 퇴역 키 자동 삭제, 비밀번호 로그인 항목 |
| 🖥️ **접속** | 내장 터미널(분할·탭), 호스트 키 고정, 경유(바스티온) 서버 최대 3단계 |
| 📁 **파일** | 터미널에 끌어놓아 SFTP 업로드, 디렉토리 패널(받기·이름 바꾸기·삭제·검색·권한 표시), 읽기 전용 폴더 비교(서버↔내 PC), 내장 편집기 |
| 🔄 **회전** | 수백 대의 키를 안전한 순서로 교체, 서버 쪽 `from=` 제한 |
| 🛡 **서버 보안** | 보안 리포트(점수·항목별 해결법), 방화벽(ufw/firewalld), sshd 설정 점검·변경, 변경 기록 |
| 📊 **운영** | 서버 상태(CPU·메모리·디스크·네트워크·프로세스), 로그 보기, 유용한 도구 원클릭 설치 |
| 💡 **도우미** | 터미널 아래 리눅스 명령어·옵션·SQL 설명 사전, 없는 명령의 설치 안내 |
| 🏢 **조직(선택)** | 관리자 PC 가 SSH CA 가 되어 구성원에게 서버별 접속 권한을 주고, 구성원은 단기 SSH 인증서로만 접속합니다. 개인용과 별도 제품이며 [아래](#제품-세-가지)에 설명합니다 |
| ✳ **Claude Code** | 내 PC 의 Claude Code 에 질문(선택). 기본은 꺼져 있고, 보내기 전에 비밀번호·키 모양을 가립니다 |

기능별 자세한 설명은 **[docs/FEATURES.md](docs/FEATURES.md)** 에 있습니다.

## 제품 세 가지

같은 저장소에서 목적별로 세 가지 설치 파일이 만들어집니다. 앱 식별자가 달라 한 PC 에 함께 설치해도 서로의 데이터를 건드리지 않습니다. 자세한 내용은 [docs/EDITIONS.md](docs/EDITIONS.md).

| 제품 | 용도 |
|---|---|
| **EasySecureSSH** (개인용) | 위의 모든 기능. 조직 코드가 들어 있지 않습니다. |
| **EasySecureSSH-Org-Admin** | 개인용 기능 + 조직 관리: 조직 CA, 구성원·접속 권한, 서버 잠금, 비상 키, 구성원 접속 받기, 구성원 터미널 기록. |
| **EasySecureSSH-Org-Member** | 조직 로그인 전용 클라이언트. 개인 금고·개인 키가 없고, 관리자가 허락한 서버에만 접속합니다. |

## 시작하기

1. [Releases](https://github.com/peakhhok/ESS/releases) 에서 `…-setup.exe` 를 받아 설치합니다 (사용자 단위 설치, 관리자 권한 불필요).
2. 처음 실행하면 마스터 비밀번호를 정하고 **복구 키**를 안전한 곳에 보관합니다 (한 번만 표시됩니다).
3. **키** 탭에서 새 Ed25519 키를 만들거나 가져오고, 공개키를 서버의 `authorized_keys` 에 넣습니다.
4. **서버** 탭에서 서버를 추가하고 **연결**을 누릅니다. 처음에는 호스트 키 지문을 확인하세요.

자세한 사용법은 [docs/FEATURES.md](docs/FEATURES.md#사용-방법-gui) 에 있습니다.

## 설치할 때 Windows 경고가 뜨면

설치 파일에는 Windows 코드 서명(Authenticode)이 없어서, 처음 실행하면 SmartScreen 이 "Windows의 PC 보호"를 띄울 수 있습니다. **추가 정보 → 실행**을 누르면 됩니다. 받은 파일이 이 저장소가 빌드한 것이 맞는지는 이렇게 확인할 수 있습니다(0.2.1 이후 릴리즈).

```bash
gh attestation verify EasySecureSSH_<버전>_x64-setup.exe --repo peakhhok/ESS
```

릴리즈에 함께 올라가는 `SHA256SUMS.txt` 의 해시와 비교해도 됩니다. 앱 안의 자동 업데이트는 앱에 내장된 공개키로 서명을 검증하므로, 서명이 맞지 않는 업데이트는 설치되지 않습니다.

## 보안

- 위협 모델과 설계: [docs/DESIGN.md](docs/DESIGN.md), 암호 구성: [docs/CRYPTO.md](docs/CRYPTO.md)
- 취약점 신고 방법: [SECURITY.md](SECURITY.md)
- 업데이트는 앱에 내장된 공개키로 서명을 검증하며, 외부 서비스에 의존하지 않습니다(자동 업데이트 확인은 설정에서 끌 수 있습니다).

## 구조

```
crates/ess-core   볼트 / 키 생성 / 회전 엔진 (GUI·네트워크 없음, 완전한 단위 테스트)
crates/ess-ssh    russh 기반: 호스트 키 고정, 회전용 RemoteExecutor, 내장 터미널, SFTP, 폴더 추적
crates/ess-host   조직 기능 라이브러리 (SSH CA·단기 인증서·TOTP) — 조직 관리자 제품에서 쓰임
crates/ess-link   구성원 ↔ 관리자 PC 통신 (지문 고정 TLS 1.3, JSON 한 줄 프로토콜)
app/src-tauri     Tauri 앱 백엔드 (service.rs = 테스트 가능한 앱 로직)
app/src           웹 UI (TypeScript + xterm.js, 프레임워크 없음)
```

## 개발

```bash
cargo test --workspace      # 전체 테스트 (sshd 와 root 가 있으면 실제 sshd 통합 테스트도 실행)
cargo clippy --workspace --all-targets -- -D warnings

cd app
npm install
npm run tauri dev           # 개발 모드로 앱 실행
npm run tauri build         # 설치 파일 생성 (Windows: NSIS)
```

릴리즈와 자동 업데이트(서명 검증)는 [docs/RELEASING.md](docs/RELEASING.md), 변경 내역은 [CHANGELOG.md](CHANGELOG.md) 를 보세요. CI(`.github/workflows/ci.yml`)가 푸시마다 Linux 테스트를 돌리고 Windows 설치 파일을 아티팩트로 만듭니다.

## 라이선스

MIT
