# 조직 기능 설계 초안 (아직 구현하지 않음)

개인용 ESS 위에 "조직"을 얹는 설계다. 대화로 정한 내용을 한곳에 모았고, 구현할 때 기준으로 삼는다.
아직 코드는 없다. 아래 "열린 문제"는 구현 전에 다시 정한다.

## 용어

| 말 | 뜻 |
|---|---|
| **호스트** (메인 서버) | 조직을 만든 PC. ESS 의 *호스트 모드* 가 돌고, 조직의 root 다. 대상 서버가 아니다. |
| **대상 서버** | 사람들이 SSH 로 들어가려는 리눅스 서버들. |
| **root** | 호스트 PC 의 주인. 조직에서 모든 일을 할 수 있다. |
| **부관리자** | root 가 임명한 사람. 자기 아래 사용자의 서버 권한을 관리한다. |
| **사용자** | 일반 사용자. 권한이 있는 대상 서버에 접속만 한다. |

```
        ┌─ 사용자 PC (ESS) ── ① 로그인·인증서 요청 ──▶ 호스트 (ESS 호스트 모드)
        │                                                 │ 계정·권한·인증서 발급·기록
        └──────── ② 인증서로 SSH 접속 ──▶ 대상 서버 A, B, C …
                                                 ▲
                ③ 권한을 주면 호스트가 대상 서버에 접속해 사용자 전용 계정을 만들고 CA 공개키를 심는다
```

## 큰 결정

- **앱은 하나.** 처음 실행하면 개인/조직을 고른다. 개인 모드가 기본이고, 조직은 "조직에 연결"이다. 호스트는 같은 앱의 호스트 모드(Windows)로 시작하고, 코드는 `ess-host` 모듈로 분리해 나중에 화면 없는 리눅스 버전도 만들 수 있게 한다.
- **조직 데이터는 개인 볼트와 섞지 않는다.** 조직 서버 목록은 로그인하면 호스트에서 받아 별도 목록으로 보이고, 사용자 PC 에는 저장하지 않는 것을 기본으로 한다.
- **접속은 단기 SSH 인증서(SSH CA)** 로 한다. 키를 나눠 주지 않는다.
- **대상 서버마다 사용자 전용 계정**을 자동으로 만든다.
- **대상 서버의 관리자 접속 정보는 호스트 볼트에만** 있다(사용자·부관리자에게 절대 전달하지 않는다).
- 호스트 PC 가 곧 root 라서 이 PC 의 보호가 전체의 보안이다. 전용 PC, 디스크 암호화를 권한다.

## 접속 흐름 (단기 인증서)

1. 사용자가 ESS 에서 조직 선택 → 호스트 주소 → ID/비밀번호 + **TOTP 6자리**로 로그인한다.
2. 사용자 PC 가 **임시 키쌍을 메모리에서 만들고 공개키만** 호스트로 보낸다.
3. 호스트가 그 공개키에 서명해 인증서를 돌려준다. 인증서에는 *사용자 이름(principal)*, *키 ID(사용자 이름·발급 번호)*, *유효시간(기본 8시간, 설정 가능)* 이 들어간다.
4. 사용자는 인증서로 대상 서버에 접속한다. **개인키는 사용자 PC 메모리에만** 있고 디스크·호스트로 가지 않는다.
5. 인증서를 새로 받아도 같은 principal 이라 **같은 서버 계정**으로 들어간다(계정은 서버의 매핑이 정하고 인증서가 정하지 않는다). 이전 인증서는 만료될 때까지 그대로 유효하다.
6. 호스트가 꺼져 있으면 *새* 인증서를 못 받는다. 이미 받은 인증서로는 만료 전까지 접속이 된다.

호스트 지문은 처음 접속할 때 보여 주고 고정한다(SSH 호스트키와 같은 방식). IP 접속이라 공인 인증서를 쓰지 않는다.

## 대상 서버 쪽

- **서버 등록(1회)**: root 가 서버를 조직에 넣으면, ESS 가 기존의 안전한 sshd 변경 절차(백업, `sshd -t`, 90초 자동 롤백, 새 접속 확인)로 `TrustedUserCAKeys` 와 `AuthorizedPrincipalsFile` 을 `00-ess.conf` 에 넣는다. 기존 `authorized_keys` 로그인은 그대로라 잠길 위험이 없다.
- **권한을 주면**: 사용자 전용 계정을 만들고(비밀번호 잠금, 홈 생성, ESS 가 만들었다는 표시), 그 계정의 principal 파일에 그 사용자 이름만 넣는다. 그래서 *그 사람의 인증서만* 그 계정으로 들어간다.
- **회수하면**: principal 매핑을 지우고 계정을 잠그고, 그 계정의 세션·프로세스를 정리한다. 홈을 보관할지 지울지는 선택.
- **조심**: 이미 있는 계정 이름과 겹치면 가로채지 않고 거부한다. ESS 가 만든 계정만 수정·삭제한다. 기존 계정(예: `ubuntu`)에 연결하는 것은 *연결(매핑)* 만 하며 계정을 새로 만들지 않는다.
- **sudo**: 기본은 없음. root 만 부여할 수 있고(비밀번호 없는 sudo 는 경고) 변경 기록을 남긴다.
- 리눅스 서버만 지원한다.

## 역할과 권한

3단계: `조직(root) → 부관리자 → 사용자`. 더 깊은 단계는 나중에.

- **한 사용자는 한 사람(부관리자) 아래에만** 속한다. 다른 부관리자 아래로 옮길 수는 있다(화면에서 끌어서).
- 부관리자는 **자기 아래 사용자만** 관리한다: 계정 생성, 서버 권한 주기·회수, 2단계 인증 초기화, 비활성화.
- 부관리자는 **자기가 가진 서버 안에서만** 권한을 줄 수 있다(권한이 위로 새지 않게).
- **root 만**: 부관리자 임명·해임, 조직에 서버 추가, sudo 부여, 조직 설정·백업·복원.
- 모든 요청은 호스트가 *로그인한 사람의 권한*을 다시 검사한다. 부관리자는 호스트 PC 앞이 아니라 자기 PC 의 ESS 에서 "조직 관리" 화면으로 일한다.
- 권한에 만료일(예: 7일)을 붙일 수 있게 한다(임시 인력·외주용).

화면은 피라미드: 맨 위 조직명, 아래 줄기에 부관리자, 그 아래 사용자. 각 칸에 접속 상태·2단계 인증 등록 여부·마지막 접속을 보여 주고, 칸을 누르면 서버 권한 목록이 나온다. 사용자를 다른 부관리자 아래로 끌어 옮긴다.

## 로그인 보호 (TOTP)

- 표준 TOTP(RFC 6238), **Google Authenticator 호환**: 6자리, 30초, SHA1 기본값만 쓴다.
- 사용자 생성 시 비밀값을 만들고 첫 로그인에서 QR(수동 입력용 텍스트 포함)을 한 번 보여 준다.
- 한 번 쓴 코드는 재사용 불가, ±30초 오차 허용(호스트 PC 시계 동기화가 꺼져 있으면 경고), 틀린 횟수가 쌓이면 잠시 잠그고 기록.
- 1회용 **복구 코드 10개**(해시로만 저장), 관리자의 2단계 초기화.
- 비밀값은 검증에 원본이 필요하므로 호스트 볼트에 **암호화**해 저장한다. 사용자에게는 *다른 기기의 인증 앱*에 두라고 안내(ESS 안에 같이 두면 의미가 없다).
- 비밀번호는 호스트에 Argon2id 해시로 저장, 첫 로그인에서 변경 강제, 시도 제한.
- 패스키/보안키(WebAuthn)는 나중 옵션.

## 로그

- **호스트**: 인증서 발급(누가·언제·어느 서버용·유효시간·발급 번호), 로그인 실패, 권한 변경(누가 누구에게 무엇을), 관리 작업.
- **대상 서버**: sshd 로그에 인증서 키 ID(사용자 이름·발급 번호)와 serial 이 남는다. **기본 로그 수준(INFO)이면 충분하다**(OpenSSH 9.6 에서 확인, 아래 '실험 결과').
- 호스트가 대상 서버 로그를 주기적으로 수집해 보관한다(서버 root 가 지울 수 있으므로). 발급 번호로 *발급 기록 ↔ 접속 기록*을 맞춰, 발급 없이 들어온 접속을 경고한다.
- 접속 후 명령 단위 기록은 사용자별 개인 계정 + `sudo` 로그/`auditd` 로 충분하다고 본다. 화면 녹화 같은 요건이 생기면 게이트웨이(중계) 방식을 따로 검토한다.

## 호스트 백업 (필수)

CA 키를 잃으면 모든 대상 서버를 다시 설정해야 한다. 그래서:
- CA 키·조직 데이터·사용자·권한을 마스터 비밀번호로 암호화한 **백업 내보내기 / 새 PC 에서 가져오기**.
- 백업이 없거나 오래되면 경고를 표시한다.
- 재부팅 뒤 CA 키 잠금 해제는 **수동(마스터 비밀번호)** 이 기본이다.

## 호스트 PC (Windows) 에서 신경 쓸 것

- 절전·재부팅: 꺼져 있는 동안은 새 인증서를 못 받는다 → 절전 방지 옵션, 유효시간을 너무 짧게 잡지 않기.
- 접속 경로: 같은 사내망이면 방화벽 허용, 밖에서는 VPN 권장(공유기 포트 개방은 비권장).
- 호스트를 관리자가 쓰는 평소 PC 로 겸하면 감염 시 조직 전체가 위험하다 → 가능하면 전용 PC.

## 구현 순서 (제안)

1. `ess-host` 기초: 조직 생성, CA 키 생성·백업/복원, 사용자(root 한 명) 로그인, TOTP, 인증서 발급, 호스트 지문 고정.
2. 대상 서버 등록(CA 공개키·매핑 설정을 안전한 절차로) + 사용자 전용 계정 생성/회수.
3. 사용자 앱: 조직 로그인, 조직 서버 목록, 인증서로 접속(기존 터미널·SFTP 경로 재사용).
4. 부관리자와 피라미드 화면, 위계 권한 검사.
5. 로그 수집·조회, 권한 만료일.

## 열린 문제 (구현 전에 정한다)

해결됨 (자세한 내용은 아래 '실험 결과: SSH 인증서 로그인'):

- ~~대상 서버 로그에 키 ID 가 남는 최소 로그 수준~~ → **INFO(기본값)**. 로그인 성공 한 줄에 키 ID 와 serial 이 들어 있다. 실패 줄에는 VERBOSE 에서만 들어간다. OpenSSH 9.6 에서 확인했고, 다른 버전(특히 7.x 이하·최신 9.8+)은 못 확인했다.
- ~~사용자 PC 에서 인증서 접속을 기존 russh 연결에 끼우는 방법~~ → russh 0.65.4 가 `authenticate_openssh_cert` 를 이미 제공한다. 업그레이드·포크 불필요. 끼우는 방법과 변경 규모는 아래에.
- 성공 로그에는 **principal 이 남지 않는다**. 그래서 키 ID 안에 사용자 이름을 넣는 규칙은 선택이 아니라 필수다.

아직 열려 있음:

- 호스트 ↔ 클라이언트 통신 방식(HTTPS + 지문 고정 vs SSH 위의 자체 프로토콜)과 기본 포트.
- 호스트가 대상 서버를 바꾸는 작업의 동시성·실패 복구(계정은 만들었는데 매핑 실패 등).
- 이미 발급한 인증서를 만료 전에 무효화하는 수단: 지금 설계는 *principal 매핑 삭제*(검증됨: 즉시 효과)로 대신한다. `RevokedKeys`(KRL, serial 범위 폐기)는 시험하지 않았다.
- 접속 중인 세션은 인증서가 만료돼도 끊기지 않는다(검증됨). 만료 때 세션을 끊어야 하면 호스트가 세션을 정리하는 별도 절차가 필요하다.
- 호스트가 인증서에 붙일 확장(`permit-pty`, `permit-port-forwarding` 등)의 목록 확정(아래 함정 참고).
- 부관리자 아래에 부관리자를 두는 확장(지금은 3단계 고정).
- 호스트가 남의 키·권한을 쥐는 도구가 되는 만큼, **암호·권한 설계를 문서로 공개하고 외부 검토를 받는 방법**.

## 실험 결과: SSH 인증서 로그인

`crates/ess-ssh/tests/cert_login.rs`(17개 테스트)가 실제 sshd 로 아래를 자동 검증한다. 환경: OpenSSH 9.6p1 (Ubuntu 24.04), russh 0.65.4, 루트 컨테이너. 루트·sshd·ssh-keygen 이 없으면 테스트는 스스로 건너뛴다.

### 결론: **가능**

russh 로 인증서 로그인이 되고, 서버 쪽 매핑·거부·로그가 모두 설계대로 동작한다. russh 업그레이드나 포크, 프로덕션 코드 변경 없이 시험했다.

| 확인 | 결과 | 테스트 |
|---|---|---|
| (a) 계정의 principals 파일에 있는 principal 의 인증서 → 그 계정으로 로그인 | 됨 | `a_certificate_with_the_mapped_principal…` |
| (b) 다른 principal 의 인증서 → 같은 계정 거부 | 거부 | `b_a_certificate_for_another_principal_is_refused` |
| (b') principal 이 *하나도 없는* 인증서 | 거부(와일드카드가 아님) | 같은 테스트 |
| (b'') 여러 principal 중 하나만 매핑돼 있음 | 됨 | 같은 테스트 |
| (c) 만료된 인증서 / 아직 유효하지 않은 인증서 | 둘 다 거부 | `c_expired_and_not_yet_valid…` |
| (d) 같은 사람의 새 인증서(다른 serial·키 ID·임시 키) | 같은 계정으로 들어감. 이전 인증서도 만료까지 유효 | `a_certificate_with_the_mapped_principal…` |
| (e) CA 설정 뒤에도 `authorized_keys` 키 로그인 | 그대로 됨. principals 파일이 없어도 됨 | `e_authorized_keys_…` (2개) |
| (f) 다른 CA 가 서명한 인증서 / 자기 키로 자기 서명한 인증서 | 둘 다 거부 | `f_a_certificate_signed_by_an_untrusted_ca…` |
| 매핑 회수(principals 에서 줄 삭제) | 유효한 인증서도 **즉시** 거부, 되돌리면 즉시 복구 | `b_revoking_the_mapping…` |
| 남의 인증서 텍스트만 훔친 경우 | 개인키가 없으면 거부 | `g_a_certificate_for_someone_elses_key…` |
| ssh-keygen 이 아니라 **Rust 코드로 서명**한 인증서 | 됨 (호스트가 Rust 로 발급해도 됨) | `g_a_certificate_issued_in_process…` |
| 알고리즘 | ed25519(`ssh-ed25519-cert-v01@openssh.com`), ECDSA P-256 확인 | 위 대부분(ed25519), `algorithm_ed25519_user_certificates_work_ecdsa_is_checked_too`(ECDSA) |

### 필요한 sshd 설정 (`00-ess.conf`)

```
TrustedUserCAKeys /etc/ssh/ess_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
# LogLevel 은 기본값(INFO)이면 충분하다. INFO 보다 조용하게 바꾼 서버는 키 ID 가 안 남는다.
```

- `/etc/ssh/auth_principals/` 는 root:root 755, 안의 계정별 파일은 root:root 644. 한 줄에 principal 하나, `#` 주석과 앞뒤 공백은 괜찮다. **줄 끝은 반드시 LF.**
- principals 파일은 로그인마다 새로 읽는다(시험으로 확인: 파일을 고치면 재시작 없이 바로 적용). 그래서 권한 부여·회수에 sshd 재시작·리로드가 필요 없다. CA 공개키 파일도 같은 방식으로 읽는 것으로 알지만 이번에는 시험하지 않았다(CA 교체 절차를 만들 때 확인).
- sshd_config 는 첫 값이 이긴다. `00-ess.conf` 를 Include 맨 앞에 두는 현재 방식이 맞다.

### 로그 (OpenSSH 9.6p1)

**INFO (기본값)** — 로그인 성공 한 줄에 키 ID 와 serial 이 있다. 최소 수준이 INFO 다. (ERROR 에서는 아무것도 안 남는다: 테스트 확인)

```
Accepted publickey for esscert8661x11 from 127.0.0.1 port 55326 ssh2: ED25519-CERT SHA256:JKbMHeUFiS+5c2+sUF5w1X8C3JT71/W1OISxFjXyFdU ID alice#7 (serial 4242) CA ED25519 SHA256:EPyOw1Wfpywimw99mSOBc15HX3+XnuKvsooYO60u+Kg
```

일반 키 로그인은 같은 줄이 `ssh2: ED25519 SHA256:…` 로 끝나서 `ID`/`CA` 가 없다. 이것으로 인증서 로그인과 구분한다.

**INFO 에서 거부된 인증서** — 이유만 남고 **누구의 인증서인지는 남지 않는다**(키 ID·serial·계정 모두 없음):

```
Certificate does not contain an authorized principal
Certificate invalid: expired
Certificate invalid: not yet valid
```

CA 가 다른 인증서는 INFO 에서 `Connection closed by authenticating user … [preauth]` 만 남는다.

**VERBOSE** — 위에 더해 접속 시작, 인증서 수락 줄, 그리고 *실패 줄에도 키 ID·serial·서명 CA* 가 붙는다:

```
Connection from 127.0.0.1 port 53104 on 127.0.0.1 port 40473 rdomain ""
Accepted certificate ID "alice#7" (serial 4242) signed by ED25519 CA SHA256:i7zZvq… via /etc/ssh/ess_ca.pub
Postponed publickey for esscert8661x14 from 127.0.0.1 port 53104 ssh2 [preauth]
Accepted publickey for esscert8661x14 from 127.0.0.1 port 53104 ssh2: ED25519-CERT SHA256:hx4F/j… ID alice#7 (serial 4242) CA ED25519 SHA256:i7zZvq…
Certificate does not contain an authorized principal
Failed publickey for esscert8661x14 from 127.0.0.1 port 53120 ssh2: ED25519-CERT SHA256:hx4F/j… ID bob#1 (serial 11) CA ED25519 SHA256:i7zZvq…
```

로그 수집 설계에 주는 뜻:
- **성공 줄은 계정 이름(`for <계정>`) + 키 ID + serial** 을 준다. **principal 은 안 남는다.** 키 ID 가 "누가"를 말해 주는 유일한 자리이므로 형식을 `<사용자이름>#<발급번호>` 처럼 고정하고, 발급 기록의 serial 과 맞춘다.
- "발급 없이 들어온 접속" 경고: 성공 줄의 serial 이 호스트 발급 기록에 없으면 경고하면 된다. 이 줄은 INFO 에서 나온다.
- 거부 이력을 사람별로 보려면 대상 서버를 VERBOSE 로 해야 한다(소음이 늘어난다). INFO 만으로는 "거부가 있었다" 정도만 안다.
- 키 ID 는 호스트가 정하는 임의 문자열이다. 공백·따옴표·개행이 없는 ASCII 로 제한하면 로그 파싱이 쉽다.

### 접속 코드에 끼우는 방법과 변경 규모

russh 0.65.4 의 `client::Handle::authenticate_openssh_cert(user, Arc<PrivateKey>, Certificate)` 가 그대로 쓸 수 있다(테스트가 쓰는 경로). 인증서·개인키는 모두 문자열(`Certificate::from_openssh`, `PrivateKey::from_openssh`)에서 읽으므로 **파일이 필요 없다**. 같은 모듈에 SSH 에이전트 등 외부 서명자용 `authenticate_certificate_with` 도 있다(이번엔 사용하지 않음).

끼울 자리는 `crates/ess-ssh/src/conn.rs` 의 `connect_one` 한 곳이다. 지금은 `key.is_password()` 로 갈라 `authenticate_publickey` 또는 `password_login` 을 부른다. 모든 접속(터미널·SFTP·감사·전송 등 `connect(server, key, …)` 호출 25곳)이 `&KeyEntry` 를 받아 이 함수를 거치므로, 인증 방식을 한 갈래 더 넣으면 나머지는 손대지 않아도 된다.

추정 변경(구현 단계의 몫이고 이번에는 하지 않았다):
1. 모델: `CredKind` 에 `Cert`(또는 `KeyEntry` 에 선택적 `certificate` 문자열) 추가. 임시 키는 **볼트에 저장하지 않는 메모리 전용 항목**으로 둔다(설계의 "디스크에 안 남김"). `is_password()` 를 쓰는 16곳은 새 종류를 "키"로 취급하는지 점검(회전 대상에서 제외 등).
2. `connect_one`: 인증서가 있으면 `authenticate_openssh_cert`, 없으면 지금처럼. 약 20줄.
3. 임시 키 생성은 `ess_core::keys::generate_key`(ed25519, 메모리에서 생성)를 그대로 재사용할 수 있다. 인증서는 호스트 응답 문자열을 `KeyEntry` 옆에 붙이면 된다.
4. 그 밖: 호스트 쪽 발급(Rust 로 서명 가능함을 확인), 만료 임박 알림·재발급 UI.
규모는 `ess-ssh` 에 작은 변경, `ess-core` 모델 변경이 본체이고, 프로토콜·russh 쪽 작업은 없다.

### 함정 목록

1. **principals 파일의 CRLF**: Windows 호스트가 만든 `alice\r\n` 은 *조용히* 매칭되지 않아 로그인이 거부된다(로그엔 "does not contain an authorized principal" 뿐). 대상 서버에 쓰는 파일은 LF 로 만든다(서버 쪽에서 `printf`/`tee` 로 쓰거나 변환).
2. **StrictModes 가 principals 파일과 그 디렉터리에도 적용**: 그룹/전체 쓰기 가능이면 파일을 무시하고 `Authentication refused: bad ownership or modes for file …` / `… for directory …` 를 남긴다(VERBOSE 에서 확인). 파일이 *그 계정 소유*(644)여도 통과하므로, 사용자가 자기 principals 를 고칠 수 있는 구성이 되지 않게 root:root 로 만든다. 위치도 `/etc/ssh/…` 처럼 부모 디렉터리가 모두 안전한 곳이어야 한다(`/tmp` 아래는 안 된다).
3. **principals 파일이 없거나 비면 인증서 로그인은 전원 거부**(전원 허용이 아님). `authorized_keys` 로그인에는 영향이 없다. 잠김 위험이 없다는 설계 전제가 확인됐다.
4. **principal 없는 인증서는 거부된다.** 발급 코드가 principal 을 빠뜨리는 버그가 생겨도 위험한 방향으로 열리지 않는다.
5. **`%u`** 는 로그인 요청의 계정 이름 그대로 치환된다(계정 이름 = 파일 이름). 계정 이름에 쓸 수 없는 문자가 들어가는 일이 없게 ESS 가 계정 이름 규칙을 정한다.
6. **유효시간**: `ssh-keygen -V +8h`, `-V -5m:+8h`, `-V -3h:-2h` 처럼 상대 시간도 되고, Rust 쪽은 유닉스 초(`valid_after`, `valid_before`)다. 시작 시각이 서버 시계보다 앞서면 "not yet valid" 로 거부된다. **시작을 5분쯤 과거로 잡아 시계 오차를 흡수한다**(테스트로 확인). 서버 시계가 5분 넘게 틀리면 소용없으니 대상 서버의 시간 동기화도 안내 사항.
7. **만료는 로그인할 때만 검사**한다. 이미 접속한 세션은 만료 뒤에도 유지되고 새 채널도 연다(테스트로 확인). 즉시 끊으려면 세션 정리 절차가 따로 필요하다.
8. **확장(extensions)**: `ssh-keygen -s` 는 `permit-pty`·`permit-port-forwarding` 등을 기본으로 붙이지만 Rust `ssh-key` 빌더는 **아무것도 안 붙인다**. 그러면 로그인은 되는데 터미널(PTY)과 `direct-tcpip`(경유 서버, 포트 포워딩)가 거부된다(테스트로 확인). 호스트가 Rust 로 서명하면 `permit-pty`, `permit-port-forwarding`(필요 시 `permit-user-rc` 등)을 명시해 넣어야 한다. SFTP 와 `exec` 는 이 확장과 무관하게 됐다.
9. **RSA 임시 키 금지**: `authenticate_openssh_cert` 는 RSA 에서 SHA-1(`ssh-rsa-cert`)로 서명하므로(소스 확인, 실행은 안 해 봄) OpenSSH 8.8+ 에는 거부될 것이다. 임시 키는 ed25519 로 고정한다(`generate_key` 가 그렇다). RSA 인증서가 꼭 필요하면 `authenticate_certificate_with` + 해시 지정을 써야 한다.
10. **`ssh-key` 크레이트 버전이 둘**: russh 0.65.4 는 `ssh-key 0.7.0-rc.12`, ess-core 는 `ssh-key 0.6` 이다. 서로의 `PrivateKey`/`Certificate` 타입은 호환되지 않는다. 지금처럼 **OpenSSH 텍스트로만 주고받으면** 문제없다(`conn.rs` 가 이미 그렇게 한다). 호스트에서 인증서를 서명할 때는 russh 가 다시 내보내는 `russh::keys::ssh_key`(이번 테스트가 쓴 방식, 검증됨)를 쓰거나 ess-core 의 0.6 을 쓰되(미검증), 한 곳에서만 쓴다.
11. **재시도 소음**: OpenSSH 클라이언트는 인증서가 거부되면 같은 키를 일반 키로 한 번 더 시도해 로그에 `Failed publickey … ED25519 SHA256:…` 가 하나 더 남는다. russh 는 하지 않는다.
12. **테스트 환경**: 테스트는 `/etc/ssh/auth_principals/<임시계정>` 에 파일을 만들었다 지운다. 디렉터리 권한을 바꾸는 테스트는 병렬 실행 중인 다른 테스트를 깨뜨리므로 따로 쓰는 디렉터리(`/etc/ssh/auth_principals.<계정>`)를 쓴다.

### 못 확인한 것

- OpenSSH 9.6 외 버전의 로그 형식·수준(구버전은 INFO 줄에 `ID`/`serial` 이 없을 수 있다). 대상 서버가 오래된 배포판이면 등록 단계에서 버전을 확인하고 경고하는 쪽을 권한다.
- `RevokedKeys`(KRL), `AuthorizedPrincipalsCommand`, `Match` 블록 안에서의 설정.
- RSA/ECDSA P-384·P-521 인증서, FIDO 키.
- Windows 호스트에서의 CA 서명·principals 파일 전송 경로(원격 서버 쪽 쓰기는 기존 sshd 변경 절차를 그대로 쓰면 된다).
