# EasySecureSSH (ESS)

개인용 SSH 키 금고 + 접속기 + 키 회전기. 서버도, 관리자도, 계정 시스템도 없습니다.
내 PC 하나에서 **내 키를 안전하게 보관하고, 서버 목록에서 골라 접속하고, 수백 대의 키를 안전하게 회전**하는 것이 목적입니다.

> 상태: **0.1 개발 중** — 코어 엔진, SSH 계층, Tauri GUI가 구현되었습니다. 코어/SSH는 실제 sshd 대상 통합 테스트를 통과했고, **Windows 실행 파일은 GitHub Actions가 빌드**합니다 (Windows 실기 검증은 아직 필요).

## 핵심 기능

- 🔐 **암호화 볼트**: Argon2id + XChaCha20-Poly1305. 개인키와 서버 목록은 전부 암호문으로만 디스크에 저장됩니다.
- 🆘 **복구 키**: 마스터 비밀번호를 잊어도 출력해 둔 복구 키로 열 수 있습니다 (오타 검출용 체크섬 포함).
- 🔄 **안전한 회전**: `새 키 등록 → 새 키로 로그인 검증 → 그 다음에야 구키 제거`. 실패하면 구키가 그대로 남아 접속이 끊기지 않습니다.
- 🖥️ **내장 터미널**: 키가 프로세스 밖으로 나가지 않습니다(ssh-agent·임시 키 파일 불필요).
- 🛡️ **호스트 키 고정**: 최초 지문을 사용자가 확인해야 접속되고, 이후 변경되면 접속을 거부합니다.
- 🧱 **서버 쪽 제한**: 회전 시 `authorized_keys` 옵션(`from="10.0.0.0/16"` 등)을 함께 심어, 키가 유출돼도 허용 IP 밖에서는 쓸 수 없게 합니다.

## 구조

```
crates/ess-core   볼트 / 키 생성 / 회전 엔진 (GUI·네트워크 없음, 완전한 단위 테스트)
crates/ess-ssh    russh 기반: 호스트 키 고정, 회전용 RemoteExecutor, 내장 터미널 세션
app/src-tauri     Tauri 앱 백엔드 (service.rs = 테스트 가능한 앱 로직)
app/src           웹 UI (TypeScript + xterm.js, 프레임워크 없음)
```

자세한 설계와 위협 모델은 [docs/DESIGN.md](docs/DESIGN.md) 를 참고하세요.

## 사용 방법 (GUI)

1. 처음 실행하면 마스터 비밀번호를 정하고 **복구 키**를 안전한 곳에 보관합니다 (한 번만 표시됨).
2. **키** 탭에서 새 Ed25519 키를 만들거나 기존 키를 가져옵니다. 새 키의 공개키는 서버의 `authorized_keys`에 직접 넣어야 합니다.
3. **서버** 탭에서 서버를 추가하고 **더블클릭**하면 접속합니다. 처음 접속 시 호스트 키 지문을 확인해야 합니다.
4. 키 카드의 **🔄 회전**으로 해당 키를 쓰는 모든 서버를 새 키로 안전하게 교체합니다.

## 개발

```bash
cargo test --workspace      # 전체 테스트 (sshd 와 root 가 있으면 실제 sshd 통합 테스트도 실행)
cargo clippy --workspace --all-targets

cd app
npm install
npm run tauri dev           # 개발 모드로 앱 실행
npm run tauri build         # 설치 파일 생성 (Windows: NSIS)
```

릴리즈와 자동 업데이트(서명 검증)는 [docs/RELEASING.md](docs/RELEASING.md) 를 참고하세요.

CI(`.github/workflows/ci.yml`)가 푸시마다 Linux 테스트를 돌리고, Windows 설치 파일을 아티팩트로 만듭니다.

## 라이선스

MIT
