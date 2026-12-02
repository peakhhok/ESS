# ESS 설계 문서

## 목표와 비목표

**목표**: 개인이 쓰는 가볍고 안전한 SSH 키 관리자. (1) 키를 안전하게 보관 (2) 본인만 사용 (3) 키 회전이 쉬움 (4) GUI.

**비목표**: 다중 사용자, 중앙 서버, SSO, 관리자 계정, RDP/Windows 서버. (팀용 접근 제어는 Teleport 등 기존 제품이 잘 해결함)

## 위협 모델

| 위협 | 대응 |
|---|---|
| 볼트 파일 유출 (백업, 클라우드 동기화, 도난) | 전체 암호화. 마스터 비밀번호는 Argon2id(64 MiB, t=3)로 강화. 파일에는 서버 이름/주소조차 평문으로 없음 |
| 파일 변조 / 다운그레이드 | AEAD 인증 태그 + 버전/KDF 파라미터를 AAD로 바인딩. 비정상 KDF 값(메모리 고갈 시도) 거부 |
| 마스터 비밀번호 분실 | 256-bit 복구 키 슬롯 (DEK를 두 번 감쌈). 복구 후 비밀번호·복구 키 재발급 |
| 회전 중 접속 불능 | verify-before-revoke, 실패 시 구키 유지 + 신규 키 정리, 구키는 유예 기간 보관 후 폐기 |
| 회전 중 크래시 | 신규 개인키를 원격 변경 **전에** 볼트에 저장. 서버마다 즉시 재저장. 저장은 임시파일+fsync+rename+`.bak` |
| 호스트 위조(MITM) | 서버별 호스트 키 지문 저장 및 변경 시 경고 (ess-ssh 단계에서 구현) |
| 키 유출 후 악용 | `authorized_keys`의 `from=` 등 서버 측 옵션으로 제한 |
| 명령행 인자 주입 | 호스트/사용자명 화이트리스트 검증 (`-`로 시작 불가 등), `authorized_keys` 옵션은 한 줄·따옴표 균형 검증 |
| 메모리 잔류 | `zeroize`로 DEK/KEK/개인키 문자열 소거. 로그·Debug 출력에서 비밀값 마스킹 |

**범위 밖(못 막는 것)**: 볼트가 열려 있는 동안 PC가 완전히 장악된 경우(키로거, 메모리 덤프 등). 어떤 로컬 키 관리자도 동일합니다. 자동 잠금과 짧은 ssh-agent 수명으로 노출 시간을 줄입니다.

## 볼트 포맷 (v1)

JSON 컨테이너(바이너리는 base64).

```
{ magic:"ESS-VAULT", version:1, kdf:{m_kib,t,p}, pw_salt, rec_salt,
  pw_wrap  = XChaCha20-Poly1305(KEK_pw  , DEK),
  rec_wrap = XChaCha20-Poly1305(KEK_rec , DEK),
  body     = XChaCha20-Poly1305(DEK, JSON(VaultData)) }
```

- `DEK`: 저장할 때마다 새 nonce(192-bit)로 본문을 암호화하는 랜덤 256-bit 키
- `KEK_pw = Argon2id(password, pw_salt)`, `KEK_rec = HKDF-SHA256(recovery_key, rec_salt)`
- 비밀번호 변경은 `pw_wrap`만 다시 만들면 되므로 본문 재암호화가 필요 없음
- AAD = `magic|version|m|t|p|purpose` (purpose: `pw-wrap`/`rec-wrap`/`body`)

## 회전 상태 머신 (서버 1대 기준)

```
authorize(new, via old) ──실패──> cleanup(new 제거) ──> Failed(Authorize)
        │ 성공
verify(new 로그인) ─────실패──> cleanup(new 제거) ──> Failed(Verify)
        │ 성공
revoke(old, via new) ───실패──> RotatedOldKeyStillAuthorized (stale 로 기록, 구키 retire 보류)
        │ 성공
      Rotated
```

- 모든 원격 연산은 멱등. 공개키 본문(base64)으로 식별하므로 옵션/주석이 달라도 정확히 지움
- 구키는 어떤 서버도 사용/stale 로 참조하지 않을 때만 `retired_at` 설정(삭제 아님, 롤백용)
- `resume_key_id` + `only_servers` 로 실패한 서버만 같은 신규 키로 재시도

## SSH 계층 (`ess-ssh`, 구현 완료)

- **호스트 키 고정**: 저장된 지문이 없으면 접속 거부(`not trusted yet`), 다르면 `CHANGED` 오류로 거부. 최초 지문은 `scan_host_key`로 가져와 **사용자가 확인한 뒤에만** 저장한다. 지문 형식은 `ssh-keygen -lf` 와 동일(`SHA256:...`)
- **키는 프로세스 밖으로 나가지 않음**: 볼트의 개인키로 메모리에서 직접 인증한다. ssh-agent도 임시 키 파일도 쓰지 않으므로 Windows의 agent 서비스 설정에 의존하지 않는다. 그래서 접속은 외부 터미널 호출 대신 **내장 터미널**(PTY 세션, GUI에서 xterm.js로 렌더링)로 한다
- **원격 편집**: `sh -s` 의 stdin 으로 POSIX 스크립트를 보내므로 로그인 셸·따옴표에 영향받지 않는다. 키 본문은 base64 문자만 허용. authorize 는 같은 키의 기존 줄을 지우고 다시 추가(옵션 변경 반영, 중복 방지), 마지막 줄 개행 누락·다른 사람 키 보존·파일 모드(600) 유지
- 연결 중인 키 자신을 revoke 하려는 요청은 거부
- 실제 OpenSSH sshd 를 띄워 회전(2회 연속), 외부 키 보존, 호스트 키 불일치, 접속 불가, 인증 거부, PTY 입출력·리사이즈·종료코드를 통합 테스트로 검증

## GUI (`app/`, 구현 완료)

- **Tauri 2** 셸 + 프레임워크 없는 TypeScript UI. 앱 로직은 Tauri에 의존하지 않는 `service.rs` 에 두고 단위 테스트한다
- **개인키는 IPC 경계를 넘지 않는다**: UI에는 `KeyInfo`(지문·공개키만)만 전달되고, 테스트가 직렬화 결과에 `PRIVATE KEY` 가 없음을 확인한다
- **자동 잠금**: 유휴 시간이 지나면 볼트를 드롭(zeroize)하고 모든 터미널 연결을 끊는다. 회전 중에는 잠금·편집을 막는다
- **터미널 이벤트 유실 방지**: UI가 세션 ID를 정하고 리스너를 먼저 등록한 뒤 연결한다
- **CSP**: `default-src 'self'`, 외부 리소스 없음. 모든 사용자 문자열은 `textContent` 로만 렌더링(innerHTML 미사용). 권한(capability)은 이벤트 수신만 허용
- 호스트/포트를 바꾸면 고정된 호스트 키 지문을 자동으로 폐기한다
- 검증: Linux에서 서비스 단위 테스트 + Playwright(목 IPC)로 생성→복구 키→키 생성→서버 추가→호스트 키 확인→터미널→회전(부분 실패·재시도)→잠금 흐름 확인. **Windows 실기 동작은 CI 빌드 산출물로 확인 필요**

## 알려진 한계 / 다음 단계

- Ed25519 키만 지원 (RSA 가져오기는 `rsa` 크레이트의 타이밍 부채널 이슈 때문에 보류)
- 옛 키 제거에 실패한 서버(`stale_key_ids`)를 다시 정리하는 전용 흐름 없음 (현재는 표시만)
- 호스트 키 인증서(certificate) 미지원
- 이 앱은 키 회전을 위해 서버의 `authorized_keys` 를 수정하므로, 서버 사용자 홈의 `~/.ssh/authorized_keys` 를 쓰는 표준 OpenSSH 구성을 전제한다

## 이후 계획

1. (완료) `ess-ssh`, (완료) GUI
2. Windows 보강: DPAPI/Windows Hello로 볼트 키 한 겹 더 감싸기
3. Tauri GUI: 서버 목록 → 더블클릭 접속(Windows Terminal에서 `ssh`) / 회전 화면 / 복구 키 표시 / 자동 잠금
4. GitHub Actions: Windows 설치 파일 빌드
5. `~/.ssh` 가져오기, 키 만료 알림, stale 키 재정리
