// Help for full-screen programs (nano, vi/vim, less/man, top/htop/btop, tmux, screen, mc, ncdu). While one of them is open the
// shell prompt is gone, so the helper explains what is on that program's own screen instead.

export type ProgramId = "nano" | "vim" | "less" | "top" | "htop" | "btop" | "tmux" | "screen" | "mc" | "ncdu";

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
    desc: "터미널 텍스트 편집기",
    note: "화면 아래의 ^ 는 Ctrl 키, M- 는 Alt 키입니다 (^X = Ctrl+X).",
    rows: [
      ["[ 1 행 읽음 ]", "화면 가운데의 상태 안내 — 파일에서 한 줄을 읽었다는 뜻이에요 (저장하면 [ N 행 기록함 ])"],
      ["^X", "나가기 — 고친 내용이 있으면 저장할지 묻습니다 (Y 저장 · N 저장 안 함 · ^C 취소)"],
      ["^O", "파일에 저장 — 파일 이름을 확인하고 Enter"],
      ["^G", "도움말 보기"],
      ["^W", "찾기 (다음 결과: Alt+W)"],
      ["^\\", "찾아서 바꾸기"],
      ["^K", "현재 줄 잘라내기 (선택해 두었으면 선택한 부분)"],
      ["^U", "붙여넣기 (잘라내거나 복사한 것)"],
      ["M-A", "선택 시작/해제 — 이 상태로 방향키를 움직여 범위 지정"],
      ["M-6", "선택한 부분 복사"],
      ["M-U", "실행 취소 (되돌리기)"],
      ["M-E", "다시 실행"],
      ["^C", "지금 커서 위치(줄·열) 보기"],
      ["^/", "지정한 줄 번호로 이동 (Alt+G 도 같음)"],
      ["^A / ^E", "줄의 맨 앞 / 맨 뒤로"],
      ["^Y / ^V", "한 화면 위로 / 아래로 (PageUp · PageDown)"],
      ["^R", "다른 파일의 내용을 현재 위치에 끼워 넣기"],
      ["^T", "명령 실행 (맞춤법 검사 같은 도구, 버전마다 다름)"],
      ["^J", "문단 줄 맞춤"],
      ["M-]", "짝이 되는 괄호로 이동"],
      ["^B / ^F", "한 글자 뒤로 / 앞으로 (← → 와 같음)"],
    ],
  },
  vim: {
    title: "vi / vim",
    desc: "터미널 텍스트 편집기 (모드가 있음)",
    note: "처음에는 '명령 모드'라 글자를 쳐도 입력되지 않습니다. i 를 눌러 입력하고, 끝나면 Esc 로 명령 모드로 돌아와 아래 명령을 쓰세요.",
    rows: [
      ["i", "입력 시작 (커서 앞에). 입력 중에는 아래에 -- INSERT -- 가 보입니다"],
      ["a / o", "커서 뒤에 입력 / 아랫줄을 새로 만들어 입력"],
      ["Esc", "입력을 끝내고 명령 모드로"],
      [":w", "저장 (Enter 로 실행)"],
      [":q", "나가기"],
      [":wq", "저장하고 나가기 (ZZ 도 같음)"],
      [":q!", "저장하지 않고 나가기"],
      ["dd", "현재 줄 삭제 (잘라내기)"],
      ["yy", "현재 줄 복사"],
      ["p", "붙여넣기"],
      ["x", "커서 위치의 한 글자 삭제"],
      ["u", "실행 취소 (다시 실행은 Ctrl+r)"],
      ["/글자", "아래로 찾기 (n 다음 · N 이전)"],
      [":%s/a/b/g", "문서 전체에서 a 를 b 로 바꾸기"],
      ["gg / G", "맨 위 / 맨 아래로"],
      [":숫자", "그 번호의 줄로 이동 (예: :10)"],
      ["0 / $", "줄의 맨 앞 / 맨 뒤로"],
      ["v", "글자 선택 시작 (V 는 줄 단위) — 선택 후 d 삭제, y 복사"],
    ],
  },
  less: {
    title: "less / man",
    desc: "내용을 한 화면씩 읽는 뷰어 (읽기 전용)",
    note: "내용을 고칠 수는 없고 보기만 합니다.",
    rows: [
      ["q", "나가기"],
      ["Space / f", "다음 쪽"],
      ["b", "이전 쪽"],
      ["↑ ↓ / j k", "한 줄씩 위/아래로"],
      ["/글자", "아래로 찾기 (n 다음 · N 이전)"],
      ["?글자", "위로 찾기"],
      ["g / G", "맨 처음 / 맨 끝으로"],
      ["h", "도움말"],
    ],
  },
  top: {
    title: "top",
    desc: "실행 중인 프로세스와 시스템 사용량 보기",
    note: "숫자는 1~3초마다 갱신됩니다.",
    rows: [
      ["q", "나가기"],
      ["P / M", "CPU 사용량순 / 메모리 사용량순으로 정렬"],
      ["k", "프로세스 끝내기 — PID 입력 후 Enter"],
      ["u", "특정 사용자의 프로세스만 보기"],
      ["c", "명령어 전체 경로 표시 켜고 끄기"],
      ["1", "CPU 코어별로 나누어 보기"],
      ["Space", "지금 바로 갱신"],
      ["h", "도움말"],
    ],
  },
  htop: {
    title: "htop",
    desc: "실행 중인 프로세스와 시스템 사용량 보기",
    note: "화면 아래 F1~F10 이 기능 키입니다.",
    rows: [
      ["F10 / q", "나가기"],
      ["F9", "선택한 프로세스에 종료 신호 보내기"],
      ["F6", "정렬 기준 고르기"],
      ["F4", "이름으로 걸러 보기"],
      ["F3", "이름으로 찾기"],
      ["F5", "트리(부모-자식) 보기"],
      ["Space", "프로세스 표시해 두기"],
      ["F1", "도움말"],
    ],
  },
  btop: {
    title: "btop",
    desc: "CPU·메모리·디스크·네트워크·프로세스를 한 화면에",
    note: "마우스로도 누를 수 있습니다. 메뉴는 Esc.",
    rows: [
      ["q", "나가기"],
      ["Esc / m", "메뉴 (설정·도움말·종료)"],
      ["h / F1", "도움말"],
      ["↑ ↓", "프로세스 선택"],
      ["Enter", "선택한 프로세스의 상세 보기"],
      ["k", "선택한 프로세스에 종료 신호 보내기"],
      ["f", "이름으로 걸러 보기"],
      ["t", "프로세스를 트리(부모-자식)로 보기"],
      ["← →", "정렬 기준 바꾸기"],
      ["r", "정렬 방향 뒤집기"],
      ["1 2 3 4", "CPU · 메모리 · 네트워크 · 프로세스 칸 켜고 끄기"],
    ],
  },
  tmux: {
    title: "tmux",
    desc: "끊겨도 계속되는 터미널 (창·분할)",
    note: "먼저 Ctrl+B 를 누르고, 손을 뗀 뒤 아래 키를 누릅니다 (예: Ctrl+B 다음 D).",
    rows: [
      ["Ctrl+B  D", "빠져나오기 — 세션은 서버에서 계속 돌아갑니다 (다시 들어가기: tmux attach)"],
      ["Ctrl+B  c", "새 창 만들기"],
      ["Ctrl+B  n / p", "다음 창 / 이전 창"],
      ["Ctrl+B  0~9", "그 번호의 창으로"],
      ["Ctrl+B  ,", "현재 창 이름 바꾸기"],
      ["Ctrl+B  %", "좌우로 나누기"],
      ["Ctrl+B  \"", "위아래로 나누기"],
      ["Ctrl+B  방향키", "나눈 칸 사이 이동"],
      ["Ctrl+B  z", "현재 칸을 전체 화면으로 키우기 / 되돌리기"],
      ["Ctrl+B  x", "현재 칸 닫기 (확인 후 y)"],
      ["Ctrl+B  [", "스크롤 모드 — 방향키·PageUp 으로 위로 보기, q 로 나가기"],
      ["Ctrl+B  ?", "모든 단축키 목록"],
      ["exit", "칸·창에서 exit 를 치면 그 칸이 닫히고, 마지막이면 tmux 가 끝납니다"],
    ],
  },
  screen: {
    title: "screen",
    desc: "끊겨도 계속되는 터미널",
    note: "먼저 Ctrl+A 를 누르고, 손을 뗀 뒤 아래 키를 누릅니다 (예: Ctrl+A 다음 D).",
    rows: [
      ["Ctrl+A  D", "빠져나오기 — 세션은 서버에서 계속 돌아갑니다 (다시 들어가기: screen -r)"],
      ["Ctrl+A  c", "새 창 만들기"],
      ["Ctrl+A  n / p", "다음 창 / 이전 창"],
      ["Ctrl+A  0~9", "그 번호의 창으로"],
      ["Ctrl+A  \"", "창 목록에서 고르기"],
      ["Ctrl+A  A", "현재 창 이름 바꾸기"],
      ["Ctrl+A  [", "스크롤·복사 모드 — 방향키로 위로 보기, Esc 로 나가기"],
      ["Ctrl+A  ?", "모든 단축키 목록"],
      ["Ctrl+A  K", "현재 창 강제 종료"],
      ["exit", "모든 창에서 exit 를 치면 screen 이 끝납니다"],
    ],
  },
  mc: {
    title: "Midnight Commander (mc)",
    desc: "두 칸짜리 터미널 파일 관리자",
    note: "화면 아래 번호(1~10)가 F1~F10 기능 키입니다.",
    rows: [
      ["F10 / Esc Esc", "나가기"],
      ["Tab", "왼쪽 칸 / 오른쪽 칸 전환"],
      ["Enter", "폴더로 들어가기 · 파일 실행"],
      ["F3 / F4", "파일 보기 / 파일 편집"],
      ["F5 / F6", "다른 칸으로 복사 / 이동(이름 바꾸기)"],
      ["F7 / F8", "새 폴더 만들기 / 삭제"],
      ["Insert", "파일 선택·해제 (여러 개를 한꺼번에 복사·삭제)"],
      ["Ctrl+O", "mc 를 잠시 숨기고 셸 보기 (다시 Ctrl+O)"],
      ["F9", "위쪽 메뉴"],
      ["F1", "도움말"],
    ],
  },
  ncdu: {
    title: "ncdu",
    desc: "용량 큰 폴더를 찾아 들어가며 보는 도구",
    note: "처음에 폴더를 훑어 용량을 계산하느라 잠시 걸립니다.",
    rows: [
      ["q", "나가기"],
      ["↑ ↓", "항목 선택"],
      ["Enter / →", "선택한 폴더로 들어가기"],
      ["← / h", "위 폴더로 나가기"],
      ["d", "선택한 파일·폴더 삭제 (확인을 묻습니다)"],
      ["n / s", "이름순 / 크기순 정렬 (한 번 더 누르면 방향 반대)"],
      ["g", "막대·퍼센트 표시 바꾸기"],
      ["i", "선택한 항목의 자세한 정보"],
      ["?", "도움말"],
    ],
  },
};

/** What a person opened it for can change what is worth saying (crontab -e opens an editor). */
export function programFor(id: ProgramId, lastCommand: string | null): Program {
  const base = PROGRAMS[id];
  if ((id === "nano" || id === "vim") && lastCommand && /^crontab$/.test(lastCommand)) {
    return {
      ...base,
      note: base.note + " 지금은 crontab 을 편집하는 중입니다. 한 줄이 작업 하나: 분 시 일 월 요일 명령 (예: 0 3 * * * /home/me/backup.sh = 매일 새벽 3시). 저장하고 나가면 바로 적용되고, 줄 맨 앞에 # 을 붙이면 그 작업은 꺼집니다.",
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
  // tmux's status line: "[session] 0:bash* ..."
  if (/^\[[^\]]+\]\s+\d+:\S+/.test(rows[rows.length - 1] ?? "")) return "tmux";
  const byCmd = lastCommand ? BY_COMMAND[lastCommand] : undefined;
  return byCmd ?? null;
}
