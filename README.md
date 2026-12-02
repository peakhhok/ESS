# EasySecureSSH (ESS)

개인용 SSH 키 금고 + 접속기 + 키 회전기. 서버도, 관리자도, 계정 시스템도 없습니다.
내 PC 하나에서 **내 키를 안전하게 보관하고, 서버 목록에서 골라 접속하고, 수백 대의 키를 안전하게 회전**하는 것이 목적입니다.

> 상태: **초기 개발 중** — 코어 엔진(`ess-core`)이 먼저 만들어졌고, GUI(Tauri)와 실제 SSH 연결은 다음 단계입니다.

## 핵심 기능

- 🔐 **암호화 볼트**: Argon2id + XChaCha20-Poly1305. 개인키와 서버 목록은 전부 암호문으로만 디스크에 저장됩니다.
- 🆘 **복구 키**: 마스터 비밀번호를 잊어도 출력해 둔 복구 키로 열 수 있습니다 (오타 검출용 체크섬 포함).
- 🔄 **안전한 회전**: `새 키 등록 → 새 키로 로그인 검증 → 그 다음에야 구키 제거`. 실패하면 구키가 그대로 남아 접속이 끊기지 않습니다.
- 🧱 **서버 쪽 제한**: 회전 시 `authorized_keys` 옵션(`from="10.0.0.0/16"` 등)을 함께 심어, 키가 유출돼도 허용 IP 밖에서는 쓸 수 없게 합니다.

## 구조

```
crates/ess-core   볼트 / 키 생성 / 회전 엔진 (GUI·네트워크 없음, 완전한 단위 테스트)
(예정) crates/ess-ssh   russh 기반 RemoteExecutor 구현, ssh-agent 연동
(예정) app/            Tauri GUI (Windows 우선)
```

자세한 설계와 위협 모델은 [docs/DESIGN.md](docs/DESIGN.md) 를 참고하세요.

## 개발

```bash
cargo test            # 코어 전체 테스트
cargo clippy --all-targets
```

## 라이선스

MIT
