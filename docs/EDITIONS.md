# 제품 구분 (Editions)

ESS 는 같은 저장소에서 **세 가지 제품**으로 빌드됩니다. 섞어 쓰지 않고 목적별로 나눕니다.

| 제품 | 빌드 | 앱 이름 / 식별자 | 하는 일 |
|---|---|---|---|
| **개인용** | 기능 없음 (기본) | `EasySecureSSH` / `dev.ess.easysecuressh` | SSH 키 금고, 서버 접속, 서버 운영 도구. 조직 코드가 들어 있지 않습니다. |
| **조직 관리자** (host) | `--features host` | `EasySecureSSH-Org-Admin` / `dev.ess.easysecuressh.orgadmin` | 개인용 기능 전체 + 조직 관리(CA, 구성원, 접속 권한, 서버 잠금, 비상 키, 구성원 접속 받기). |
| **조직 구성원** (member) | `--features member` | `EasySecureSSH-Org-Member` / `dev.ess.easysecuressh.orgmember` | 조직 로그인 전용 클라이언트. 개인 금고·마스터 비밀번호·개인 키가 없습니다. |

- 세 제품은 **앱 식별자가 달라서** 한 PC 에 함께 설치해도 서로의 데이터(금고, 조직 파일)와 설치 경로를 건드리지 않습니다.
- `host` 와 `member` 는 함께 켤 수 없습니다(컴파일 오류).
- 같은 화면·터미널·리포트 코드를 쓰고, 시작 화면과 잠금 방식, 메뉴 구성만 제품마다 다릅니다.
- 앱이 어느 제품인지는 `edition` 명령(`personal` / `host` / `member`)으로 화면에 전달됩니다.

## 빌드

```bash
# 개인용
cd app && npx tauri build --config src-tauri/tauri.release.conf.json
# 조직 관리자
cd app && npx tauri build --config src-tauri/tauri.release.conf.json --config src-tauri/tauri.host.conf.json --features host
# 조직 구성원
cd app && npx tauri build --config src-tauri/tauri.release.conf.json --config src-tauri/tauri.member.conf.json --features member
```

## 업데이트

한 릴리스(같은 버전·같은 태그)에 설치 파일 세 개와 업데이트 목록 세 개가 함께 올라갑니다.
제품마다 자기 목록만 봅니다: 개인용 `latest.json`, 관리자 `latest-org-admin.json`, 구성원 `latest-org-member.json`.
업데이트 서명 키는 세 제품이 같은 키를 씁니다.
