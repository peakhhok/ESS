import { t } from "./i18n";
// Help for full-screen programs (editors, pagers, monitors, multiplexers, file tools). While one of them is open the
// shell prompt is gone, so the helper explains what is on that program's own screen instead.

export type ProgramId = "nano" | "vim" | "less" | "top" | "htop" | "btop" | "tmux" | "screen" | "mc" | "ncdu"
  | "iotop" | "iftop" | "nethogs" | "nload" | "glances" | "lnav" | "emacs" | "mtr" | "fzf";

export interface Program {
  title: string;
  desc: string;
  /** One short line under the title. */
  note: string;
  /** [key, what it does] */
  rows: [string, string][];
}

export const PROGRAMS: Record<ProgramId, Program> = {
  nano: {
    title: "nano",
    desc: t("터미널 텍스트 편집기"),
    note: t("화면 아래의 ^ 는 Ctrl 키, M- 는 Alt 키입니다 (^X = Ctrl+X)."),
    rows: [
      [t("[ 1 행 읽음 ]"), t("화면 가운데의 상태 안내 — 파일에서 한 줄을 읽었다는 뜻이에요 (저장하면 [ N 행 기록함 ])")],
      ["^X", t("나가기 — 고친 내용이 있으면 저장할지 묻습니다 (Y 저장 · N 저장 안 함 · ^C 취소)")],
      ["^O", t("파일에 저장 — 파일 이름을 확인하고 Enter")],
      ["^G", t("도움말 보기")],
      ["^W", t("찾기 (다음 결과: Alt+W)")],
      ["^\\", t("찾아서 바꾸기")],
      ["^K", t("현재 줄 잘라내기 (선택해 두었으면 선택한 부분)")],
      ["^U", t("붙여넣기 (잘라내거나 복사한 것)")],
      ["M-A", t("선택 시작/해제 — 이 상태로 방향키를 움직여 범위 지정")],
      ["M-6", t("선택한 부분 복사")],
      ["M-U", t("실행 취소 (되돌리기)")],
      ["M-E", t("다시 실행")],
      ["^C", t("지금 커서 위치(줄·열) 보기")],
      ["^/", t("지정한 줄 번호로 이동 (Alt+G 도 같음)")],
      ["^A / ^E", t("줄의 맨 앞 / 맨 뒤로")],
      ["^Y / ^V", t("한 화면 위로 / 아래로 (PageUp · PageDown)")],
      ["^R", t("다른 파일의 내용을 현재 위치에 끼워 넣기")],
      ["^T", t("명령 실행 (맞춤법 검사 같은 도구, 버전마다 다름)")],
      ["^J", t("문단 줄 맞춤")],
      ["M-]", t("짝이 되는 괄호로 이동")],
      ["^B / ^F", t("한 글자 뒤로 / 앞으로 (← → 와 같음)")],
    ],
  },
  vim: {
    title: "vi / vim",
    desc: t("터미널 텍스트 편집기 (모드가 있음)"),
    note: t("처음에는 '명령 모드'라 글자를 쳐도 입력되지 않습니다. i 를 눌러 입력하고, 끝나면 Esc 로 명령 모드로 돌아와 아래 명령을 쓰세요."),
    rows: [
      ["i", t("입력 시작 (커서 앞에). 입력 중에는 아래에 -- INSERT -- 가 보입니다")],
      ["a / o", t("커서 뒤에 입력 / 아랫줄을 새로 만들어 입력")],
      ["Esc", t("입력을 끝내고 명령 모드로")],
      [":w", t("저장 (Enter 로 실행)")],
      [":q", t("나가기")],
      [":wq", t("저장하고 나가기 (ZZ 도 같음)")],
      [":q!", t("저장하지 않고 나가기")],
      ["dd", t("현재 줄 삭제 (잘라내기)")],
      ["yy", t("현재 줄 복사")],
      ["p", t("붙여넣기")],
      ["x", t("커서 위치의 한 글자 삭제")],
      ["u", t("실행 취소 (다시 실행은 Ctrl+r)")],
      [t("/글자"), t("아래로 찾기 (n 다음 · N 이전)")],
      [":%s/a/b/g", t("문서 전체에서 a 를 b 로 바꾸기")],
      ["gg / G", t("맨 위 / 맨 아래로")],
      [t(":숫자"), t("그 번호의 줄로 이동 (예: :10)")],
      ["0 / $", t("줄의 맨 앞 / 맨 뒤로")],
      ["v", t("글자 선택 시작 (V 는 줄 단위) — 선택 후 d 삭제, y 복사")],
    ],
  },
  less: {
    title: "less / man",
    desc: t("내용을 한 화면씩 읽는 뷰어 (읽기 전용)"),
    note: t("내용을 고칠 수는 없고 보기만 합니다."),
    rows: [
      ["q", t("나가기")],
      ["Space / f", t("다음 쪽")],
      ["b", t("이전 쪽")],
      ["↑ ↓ / j k", t("한 줄씩 위/아래로")],
      [t("/글자"), t("아래로 찾기 (n 다음 · N 이전)")],
      [t("?글자"), t("위로 찾기")],
      ["g / G", t("맨 처음 / 맨 끝으로")],
      ["h", t("도움말")],
    ],
  },
  top: {
    title: "top",
    desc: t("실행 중인 프로세스와 시스템 사용량 보기"),
    note: t("숫자는 1~3초마다 갱신됩니다."),
    rows: [
      ["q", t("나가기")],
      ["P / M", t("CPU 사용량순 / 메모리 사용량순으로 정렬")],
      ["k", t("프로세스 끝내기 — PID 입력 후 Enter")],
      ["u", t("특정 사용자의 프로세스만 보기")],
      ["c", t("명령어 전체 경로 표시 켜고 끄기")],
      ["1", t("CPU 코어별로 나누어 보기")],
      ["Space", t("지금 바로 갱신")],
      ["h", t("도움말")],
    ],
  },
  htop: {
    title: "htop",
    desc: t("실행 중인 프로세스와 시스템 사용량 보기"),
    note: t("화면 아래 F1~F10 이 기능 키입니다."),
    rows: [
      ["F10 / q", t("나가기")],
      ["F9", t("선택한 프로세스에 종료 신호 보내기")],
      ["F6", t("정렬 기준 고르기")],
      ["F4", t("이름으로 걸러 보기")],
      ["F3", t("이름으로 찾기")],
      ["F5", t("트리(부모-자식) 보기")],
      ["Space", t("프로세스 표시해 두기")],
      ["F1", t("도움말")],
    ],
  },
  btop: {
    title: "btop",
    desc: t("CPU·메모리·디스크·네트워크·프로세스를 한 화면에"),
    note: t("마우스로도 누를 수 있습니다. 메뉴는 Esc."),
    rows: [
      ["q", t("나가기")],
      ["Esc / m", t("메뉴 (설정·도움말·종료)")],
      ["h / F1", t("도움말")],
      ["↑ ↓", t("프로세스 선택")],
      ["Enter", t("선택한 프로세스의 상세 보기")],
      ["k", t("선택한 프로세스에 종료 신호 보내기")],
      ["f", t("이름으로 걸러 보기")],
      ["t", t("프로세스를 트리(부모-자식)로 보기")],
      ["← →", t("정렬 기준 바꾸기")],
      ["r", t("정렬 방향 뒤집기")],
      ["1 2 3 4", t("CPU · 메모리 · 네트워크 · 프로세스 칸 켜고 끄기")],
    ],
  },
  tmux: {
    title: "tmux",
    desc: t("끊겨도 계속되는 터미널 (창·분할)"),
    note: t("먼저 Ctrl+B 를 누르고, 손을 뗀 뒤 아래 키를 누릅니다 (예: Ctrl+B 다음 D)."),
    rows: [
      ["Ctrl+B  D", t("빠져나오기 — 세션은 서버에서 계속 돌아갑니다 (다시 들어가기: tmux attach)")],
      ["Ctrl+B  c", t("새 창 만들기")],
      ["Ctrl+B  n / p", t("다음 창 / 이전 창")],
      ["Ctrl+B  0~9", t("그 번호의 창으로")],
      ["Ctrl+B  ,", t("현재 창 이름 바꾸기")],
      ["Ctrl+B  %", t("좌우로 나누기")],
      ["Ctrl+B  \"", t("위아래로 나누기")],
      [t("Ctrl+B  방향키"), t("나눈 칸 사이 이동")],
      ["Ctrl+B  z", t("현재 칸을 전체 화면으로 키우기 / 되돌리기")],
      ["Ctrl+B  x", t("현재 칸 닫기 (확인 후 y)")],
      ["Ctrl+B  [", t("스크롤 모드 — 방향키·PageUp 으로 위로 보기, q 로 나가기")],
      ["Ctrl+B  ?", t("모든 단축키 목록")],
      ["exit", t("칸·창에서 exit 를 치면 그 칸이 닫히고, 마지막이면 tmux 가 끝납니다")],
    ],
  },
  screen: {
    title: "screen",
    desc: t("끊겨도 계속되는 터미널"),
    note: t("먼저 Ctrl+A 를 누르고, 손을 뗀 뒤 아래 키를 누릅니다 (예: Ctrl+A 다음 D)."),
    rows: [
      ["Ctrl+A  D", t("빠져나오기 — 세션은 서버에서 계속 돌아갑니다 (다시 들어가기: screen -r)")],
      ["Ctrl+A  c", t("새 창 만들기")],
      ["Ctrl+A  n / p", t("다음 창 / 이전 창")],
      ["Ctrl+A  0~9", t("그 번호의 창으로")],
      ["Ctrl+A  \"", t("창 목록에서 고르기")],
      ["Ctrl+A  A", t("현재 창 이름 바꾸기")],
      ["Ctrl+A  [", t("스크롤·복사 모드 — 방향키로 위로 보기, Esc 로 나가기")],
      ["Ctrl+A  ?", t("모든 단축키 목록")],
      ["Ctrl+A  K", t("현재 창 강제 종료")],
      ["exit", t("모든 창에서 exit 를 치면 screen 이 끝납니다")],
    ],
  },
  mc: {
    title: "Midnight Commander (mc)",
    desc: t("두 칸짜리 터미널 파일 관리자"),
    note: t("화면 아래 번호(1~10)가 F1~F10 기능 키입니다."),
    rows: [
      ["F10 / Esc Esc", t("나가기")],
      ["Tab", t("왼쪽 칸 / 오른쪽 칸 전환")],
      ["Enter", t("폴더로 들어가기 · 파일 실행")],
      ["F3 / F4", t("파일 보기 / 파일 편집")],
      ["F5 / F6", t("다른 칸으로 복사 / 이동(이름 바꾸기)")],
      ["F7 / F8", t("새 폴더 만들기 / 삭제")],
      ["Insert", t("파일 선택·해제 (여러 개를 한꺼번에 복사·삭제)")],
      ["Ctrl+O", t("mc 를 잠시 숨기고 셸 보기 (다시 Ctrl+O)")],
      ["F9", t("위쪽 메뉴")],
      ["F1", t("도움말")],
    ],
  },
  ncdu: {
    title: "ncdu",
    desc: t("용량 큰 폴더를 찾아 들어가며 보는 도구"),
    note: t("처음에 폴더를 훑어 용량을 계산하느라 잠시 걸립니다."),
    rows: [
      ["q", t("나가기")],
      ["↑ ↓", t("항목 선택")],
      ["Enter / →", t("선택한 폴더로 들어가기")],
      ["← / h", t("위 폴더로 나가기")],
      ["d", t("선택한 파일·폴더 삭제 (확인을 묻습니다)")],
      ["n / s", t("이름순 / 크기순 정렬 (한 번 더 누르면 방향 반대)")],
      ["g", t("막대·퍼센트 표시 바꾸기")],
      ["i", t("선택한 항목의 자세한 정보")],
      ["?", t("도움말")],
    ],
  },
  iotop: {
    title: "iotop",
    desc: t("디스크를 많이 읽고 쓰는 프로세스 찾기"),
    note: t("관리자(root) 권한으로 실행해야 합니다 (sudo iotop)."),
    rows: [
      ["q", t("나가기")],
      ["o", t("지금 디스크를 쓰는 것만 보기 / 전부 보기")],
      ["p", t("프로세스 단위 / 스레드 단위 전환")],
      ["a", t("순간 속도 / 켠 뒤의 누적량 전환")],
      ["← →", t("정렬 기준 열 바꾸기")],
      ["r", t("정렬 방향 뒤집기")],
      ["i", t("선택한 프로세스의 입출력 우선순위 바꾸기")],
    ],
  },
  iftop: {
    title: "iftop",
    desc: t("접속 상대별 네트워크 사용량 실시간 보기"),
    note: t("관리자(root) 권한으로 실행해야 합니다. 오른쪽 숫자는 최근 2초·10초·40초 평균입니다."),
    rows: [
      ["q", t("나가기")],
      ["n", t("이름 대신 IP 로 보기 (이름 조회 켜고 끄기)")],
      ["N", t("포트 번호 대신 서비스 이름 켜고 끄기")],
      ["p", t("포트 표시 켜고 끄기")],
      ["s / d", t("출발지 / 도착지만 표시 켜고 끄기")],
      ["t", t("한 줄 / 두 줄 표시 전환 (보낸 양·받은 양)")],
      ["1 2 3", t("2초 · 10초 · 40초 평균 기준으로 정렬")],
      ["P", t("화면 잠시 멈춤")],
      ["j / k", t("목록 아래 / 위로 스크롤")],
      ["h", t("도움말")],
    ],
  },
  nethogs: {
    title: "nethogs",
    desc: t("프로그램(프로세스)별 네트워크 사용량"),
    note: t("관리자(root) 권한으로 실행해야 합니다."),
    rows: [
      ["q", t("나가기")],
      ["m", t("단위 바꾸기 (KB/s · KB · B · MB)")],
      ["r", t("받은 양 순으로 정렬")],
      ["s", t("보낸 양 순으로 정렬")],
    ],
  },
  nload: {
    title: "nload",
    desc: t("네트워크 속도를 그래프로 보기 (들어오는 / 나가는)"),
    note: t("윗 그래프가 받는 속도, 아래가 보내는 속도입니다."),
    rows: [
      ["q / Ctrl+C", t("나가기")],
      ["← → / Tab", t("다른 네트워크 장치로 넘기기")],
      ["F2", t("설정 창")],
      ["F5", t("설정 저장")],
      ["F6", t("저장한 설정 불러오기")],
    ],
  },
  glances: {
    title: "glances",
    desc: t("CPU·메모리·디스크·네트워크·프로세스를 한 화면에"),
    note: t("경고 색: 초록 정상 · 파랑 주의 · 보라 경고 · 빨강 위험."),
    rows: [
      ["q / Esc", t("나가기")],
      ["h", t("도움말")],
      ["c / m / i", t("프로세스를 CPU 순 / 메모리 순 / 디스크 입출력 순으로 정렬")],
      ["a", t("자동 정렬로 되돌리기")],
      ["1", t("CPU 코어별로 나누어 보기")],
      ["d / n / f", t("디스크 입출력 · 네트워크 · 파일시스템 칸 켜고 끄기")],
      ["/", t("프로세스 이름으로 걸러 보기")],
      ["w", t("경고 메시지 지우기")],
    ],
  },
  lnav: {
    title: "lnav",
    desc: t("로그 파일을 색과 필터로 읽는 뷰어"),
    note: t("시간·수준(에러/경고)을 알아서 해석해 색을 입힙니다. 읽기 전용입니다."),
    rows: [
      ["q", t("나가기")],
      ["?", t("도움말")],
      ["e / E", t("다음 / 이전 에러로 이동")],
      ["w / W", t("다음 / 이전 경고로 이동")],
      [t("/글자"), t("찾기 (n 다음 · N 이전)")],
      [t(":filter-in 글자"), t("그 글자가 있는 줄만 보기 (:filter-out 은 제외, :reset-session 으로 되돌리기)")],
      ["i", t("시간대별 막대(히스토그램) 보기 켜고 끄기")],
      ["p", t("JSON 등을 보기 좋게 펼쳐 보기")],
      ["g / G", t("맨 처음 / 맨 끝으로")],
      ["Ctrl+W", t("화면 줄바꿈 켜고 끄기")],
    ],
  },
  emacs: {
    title: "emacs",
    desc: t("기능이 아주 많은 텍스트 편집기"),
    note: t("C- 는 Ctrl, M- 는 Alt(또는 Esc 를 먼저 누르기)입니다. 지금 하던 명령을 멈추려면 Ctrl+G."),
    rows: [
      ["C-x C-c", t("나가기 — 저장 안 한 것이 있으면 묻습니다")],
      ["C-x C-s", t("저장")],
      ["C-x C-f", t("파일 열기 (없는 이름이면 새 파일)")],
      ["C-g", t("진행 중인 명령 취소 (헤맬 때 가장 먼저)")],
      ["C-s", t("아래로 찾기 (계속 누르면 다음 결과, C-r 은 위로)")],
      ["C-/", t("실행 취소")],
      ["C-k", t("커서부터 줄 끝까지 잘라내기")],
      ["C-Space", t("선택 시작 → 방향키로 범위 지정")],
      ["M-w / C-w", t("선택한 것 복사 / 잘라내기")],
      ["C-y", t("붙여넣기")],
      ["C-x b", t("열려 있는 다른 파일(버퍼)로 전환")],
      ["M-x", t("이름으로 명령 실행")],
      ["C-h t", t("연습용 안내서(튜토리얼) 열기")],
    ],
  },
  mtr: {
    title: "mtr",
    desc: t("ping + traceroute — 어디서 느려지는지 경로 추적"),
    note: t("Loss% 가 높고 그 아래 줄에서도 계속 높으면 그 구간이 문제, 그 줄만 높으면 장비가 응답을 아끼는 것일 수 있습니다."),
    rows: [
      ["q", t("나가기")],
      ["p / Space", t("멈춤 / 다시 시작")],
      ["n", t("이름 ↔ IP 로 보기")],
      ["d", t("표시 방식 바꾸기 (표 · 그래프)")],
      ["r", t("통계 초기화")],
      ["h", t("도움말")],
    ],
  },
  fzf: {
    title: "fzf",
    desc: t("목록에서 글자로 골라내는 검색 창"),
    note: t("글자를 치면 바로 걸러집니다. 고르면 그 한 줄이 출력됩니다."),
    rows: [
      [t("글자 입력"), t("목록을 걸러냄 (띄어쓰기로 여러 단어 · ^앞글자 · 끝글자$ · '정확히)")],
      ["↑ ↓ / Ctrl+K J", t("위 / 아래로 이동")],
      ["Enter", t("고르기")],
      ["Tab", t("여러 개 고르기 (-m 옵션일 때)")],
      ["Esc / Ctrl+C", t("고르지 않고 나가기")],
      ["Ctrl+R", t("(키 연동을 설치했다면) 지난 명령어 검색")],
    ],
  },
};

/** What a person opened it for can change what is worth saying (crontab -e opens an editor). */
export function programFor(id: ProgramId, lastCommand: string | null): Program {
  const base = PROGRAMS[id];
  if ((id === "nano" || id === "vim") && lastCommand && /^crontab$/.test(lastCommand)) {
    return {
      ...base,
      note: base.note + t(" 지금은 crontab 을 편집하는 중입니다. 한 줄이 작업 하나: 분 시 일 월 요일 명령 (예: 0 3 * * * /home/me/backup.sh = 매일 새벽 3시). 저장하고 나가면 바로 적용되고, 줄 맨 앞에 # 을 붙이면 그 작업은 꺼집니다."),
    };
  }
  return base;
}

/** The first real command in typed text (skipping sudo & co. and their options). */
export function commandWord(text: string): string | null {
  const words = text.trim().split(/\s+/).filter(Boolean);
  for (const w of words) {
    if (w.startsWith("-") || /^[A-Za-z_]+=/.test(w)) continue;
    if (["sudo", "time", "nohup", "nice", "command", "exec", "env"].includes(w)) continue;
    return w.replace(/^.*\//, "");
  }
  return null;
}

const BY_COMMAND: Record<string, ProgramId> = {
  nano: "nano", pico: "nano", vi: "vim", vim: "vim", nvim: "vim", view: "vim", vimdiff: "vim",
  less: "less", more: "less", man: "less", top: "top", htop: "htop", btop: "btop",
  tmux: "tmux", screen: "screen", mc: "mc", ncdu: "ncdu",
  iotop: "iotop", iftop: "iftop", nethogs: "nethogs", nload: "nload", glances: "glances", lnav: "lnav",
  emacs: "emacs", mtr: "mtr", fzf: "fzf",
};

/**
 * Which full-screen program is on screen. `rows` are the visible lines of the alternate screen;
 * `lastCommand` is the last command the user typed (a fallback when the screen is not conclusive).
 */
export function detectProgram(rows: string[], lastCommand: string | null): ProgramId | null {
  const tail = rows.slice(-4).join("\n");
  const all = rows.join("\n");
  // nano: its bar of shortcuts is always there, whatever the language.
  if (/\^X/.test(tail) && /\^[OGW]/.test(tail) && /\^K/.test(tail)) return "nano";
  if (/GNU nano/.test(rows[0] ?? "")) return "nano";
  if (/-- (INSERT|REPLACE|VISUAL|SELECT)[^-]*--/.test(tail) || rows.filter((r) => r.startsWith("~")).length >= 3) return "vim";
  if (/\(END\)\s*$/m.test(tail) || /^\s*lines \d+-\d+/m.test(tail)) return "less";
  if (/^\s*PID\s+USER/m.test(all) && /load average|Load average/i.test(all)) return /F10/.test(tail) ? "htop" : "top";
  if (/F1.*Help.*F10.*Quit/i.test(tail)) return "htop";
  if (/1Help.*2(Menu|UserMn).*3View.*4Edit/.test(tail)) return "mc";
  if (/^\s*ncdu \S+ ~ Use the arrow keys/m.test(all) || /^\s*--- .* ---+\s*$/m.test(all) && /Total disk usage:/.test(all)) return "ncdu";
  if (/┤cpu├|┤mem├|┤proc├/.test(all)) return "btop";
  if (/Total DISK READ/.test(all)) return "iotop";
  if (/\bTX:\s+cum:/.test(all)) return "iftop";
  if (/NetHogs version/.test(all)) return "nethogs";
  if (/GNU Emacs/.test(all)) return "emacs";
  // tmux's status line: "[session] 0:bash* ..."
  if (/^\[[^\]]+\]\s+\d+:\S+/.test(rows[rows.length - 1] ?? "")) return "tmux";
  const byCmd = lastCommand ? BY_COMMAND[lastCommand] : undefined;
  return byCmd ?? null;
}
