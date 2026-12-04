// The AI helper: a drawer on the right side with a plain chat to the user's own Claude Code.
// It can only advise. It cannot run anything on this PC or on a server.
import { api, errText, events, type AiEvent, type AiStatus, type AiWindow, type Chat, type ChatInfo, type ChatMessage, type Overview } from "./api";
import { renderMarkdown } from "./md";
import { clear, copyText, fmtDateTime, h, modal, toast } from "./util";
import { pasteToActiveTerminal, terminalText } from "./workspace";

interface Msg extends ChatMessage {
  /** Shown under the answer; not saved. */
  note?: string;
  stopped?: boolean;
}

interface Attach {
  title: string;
  text: string;
}

const LIMITS_KEY = "ess.ai.limits";

let shellEl: HTMLElement | null = null;
let getOv: () => Overview | null = () => null;
let onToggle: () => void = () => {};
let drawer: HTMLElement | null = null;
let open = false;

let status: AiStatus | null = null;
let checking = false;
let chats: ChatInfo[] = [];
let cur: { id: string; title: string; created: number; messages: Msg[] } = fresh();
let pending: Attach[] = [];
let draft = "";
let busyId: string | null = null;
let limits: { five_hour: AiWindow | null; seven_day: AiWindow | null; status: string | null } = readLimits();

function fresh() {
  return { id: `c${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, title: "", created: Math.floor(Date.now() / 1000), messages: [] as Msg[] };
}

function readLimits() {
  try {
    const j = JSON.parse(localStorage.getItem(LIMITS_KEY) ?? "null");
    if (j && typeof j === "object") return { five_hour: j.five_hour ?? null, seven_day: j.seven_day ?? null, status: j.status ?? null };
  } catch { /* storage may be unavailable */ }
  return { five_hour: null, seven_day: null, status: null };
}

function writeLimits() {
  try { localStorage.setItem(LIMITS_KEY, JSON.stringify(limits)); } catch { /* ignore */ }
}

// ---- public API ---------------------------------------------------------------------

/** Put the drawer into the app shell (called once, when the shell is built). */
export function mountAi(shell: HTMLElement, ovGetter: () => Overview | null, toggled: () => void) {
  shellEl = shell;
  getOv = ovGetter;
  onToggle = toggled;
  drawer = h("aside", { class: "ai" });
  shell.append(drawer);
  shell.classList.toggle("ai-open", open);
  if (open) paint();
}

export function aiIsOpen(): boolean {
  return open;
}

export function toggleAi(force?: boolean) {
  open = force ?? !open;
  shellEl?.classList.toggle("ai-open", open);
  if (open) {
    status = null;
    paint();
  }
  onToggle();
}

/** Re-draw after the settings changed. */
export function repaintAi() {
  if (open) paint();
}

/** Forget everything in memory (the vault was locked). Saved conversations stay in the vault. */
export function resetAi() {
  if (busyId) void api.aiCancel(busyId).catch(() => {});
  busyId = null;
  open = false;
  status = null;
  chats = [];
  cur = fresh();
  pending = [];
  draft = "";
  shellEl?.classList.remove("ai-open");
  drawer = null;
  shellEl = null;
}

/** Add text (a report, log lines…) to the next question and open the drawer. */
export function attachToAi(title: string, text: string) {
  if (!text.trim()) return toast("붙일 내용이 없습니다", "err");
  pending = [...pending.filter((a) => a.title !== title), { title, text }];
  if (!open) toggleAi(true);
  else paint();
}

// ---- consent ------------------------------------------------------------------------

/** What is sent, said plainly. Resolves true when the user agrees. */
export async function consentDialog(): Promise<boolean> {
  const body = h("div", {},
    h("p", { style: "margin-top:0" }, "AI 도우미는 이 PC에 설치된 Claude Code 를 그대로 실행해 질문을 보냅니다. ESS 는 로그인 정보나 토큰을 읽거나 저장하지 않습니다."),
    h("div", { class: "callout" }, h("b", {}, "Anthropic 으로 전송되는 것"),
      h("ul", { class: "ai-list" },
        h("li", {}, "내가 쓴 질문과 이전 대화 내용"),
        h("li", {}, "내가 직접 첨부한 것 (보안 리포트, 로그, 터미널 화면)"))),
    h("div", { class: "callout" }, h("b", {}, "보내기 전에 가려지는 것"),
      h("ul", { class: "ai-list" },
        h("li", {}, "보관 중인 sudo·로그인 비밀번호, 개인키 본문, 흔한 API 키 모양 (자동으로 [hidden] 처리)"),
        h("li", {}, "그 밖의 민감한 내용이 로그에 섞여 있을 수 있으니 첨부 전에 한 번 확인하세요"))),
    h("div", { class: "callout warn" }, h("b", {}, "할 수 없는 것"),
      h("div", { style: "margin-top:4px" }, "이 버전의 AI 는 조언만 합니다. 서버나 이 PC에서 명령을 실행하거나 파일을 읽을 수 없습니다. 답은 틀릴 수 있으니, 제안된 명령은 이해한 뒤에 직접 실행하세요.")),
    h("div", { class: "muted", style: "font-size:12px" }, "대화는 암호화된 볼트에만 저장됩니다 (설정에서 끄거나 삭제할 수 있음). 사용량은 본인의 Claude 구독/계정에서 차감됩니다."));
  return (await modal("AI 도우미 켜기", body, [{ label: "취소", kind: "ghost" }, { label: "이해했고 사용합니다", kind: "primary" }])) === 1;
}

/** Turn the helper on (after consent) or off. Returns the resulting state. */
export async function setAiEnabled(on: boolean): Promise<boolean> {
  const ov = getOv();
  if (!ov) return false;
  if (on && !(await consentDialog())) return false;
  try {
    await api.updateSettings({ ...ov.settings, ai_enabled: on });
    ov.settings.ai_enabled = on;
  } catch (e) {
    toast(errText(e), "err");
    return !on;
  }
  if (!on) {
    if (busyId) void api.aiCancel(busyId).catch(() => {});
    if (open) toggleAi(false);
  } else {
    status = null;
  }
  repaintAi();
  return on;
}

// ---- drawing ------------------------------------------------------------------------

function head(extra: Node[] = []): HTMLElement {
  return h("div", { class: "ai-head" },
    h("b", {}, "🤖 AI 질문"),
    h("span", { class: "spacer" }),
    ...extra,
    h("button", { class: "btn small ghost", type: "button", title: "닫기", onclick: () => toggleAi(false) }, "✕"));
}

function paint() {
  if (!drawer || !open) return;
  const ov = getOv();
  clear(drawer);
  if (!ov) return;
  if (!ov.settings.ai_enabled) {
    drawer.append(head(), h("div", { class: "ai-body" },
      h("p", {}, "서버 관리 중 막히는 것을 바로 물어볼 수 있는 도우미입니다. 내 PC의 Claude Code 를 그대로 사용합니다."),
      h("ul", { class: "ai-list" },
        h("li", {}, "보안 리포트·로그·터미널 화면을 붙여서 물어보기"),
        h("li", {}, "답에 나온 명령은 복사하거나 터미널에 입력해 두기 (실행은 직접)"),
        h("li", {}, "대화 기록은 암호화된 볼트에 저장")),
      h("button", { class: "btn primary", type: "button", onclick: () => void setAiEnabled(true) }, "켜기…")));
    return;
  }
  if (!status) {
    drawer.append(head(), h("div", { class: "ai-body muted" }, "Claude Code 를 확인하는 중…"));
    if (!checking) void check();
    return;
  }
  if (!status.available) return void paintSetup(drawer, false);
  if (status.logged_in === false) return void paintSetup(drawer, true);
  paintChat(drawer, ov, status);
}

async function check() {
  checking = true;
  try {
    status = await api.aiStatus();
  } catch (e) {
    toast(errText(e), "err");
    status = { available: false, version: null, logged_in: null, auth_method: null, api_key_env: false, platform: "" };
  }
  checking = false;
  if (status.available && status.logged_in !== false) void loadChats();
  paint();
}

async function loadChats() {
  try { chats = await api.chatList(); } catch { chats = []; }
  if (open && status?.available) paintSelect();
}

function cmdRow(label: string, command: string): HTMLElement {
  return h("div", { class: "ai-cmd" },
    h("div", { class: "muted", style: "font-size:12px" }, label),
    h("div", { class: "ai-cmdline" }, h("code", {}, command), h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText(command, "복사했습니다") }, "복사")));
}

function paintSetup(into: HTMLElement, installed: boolean) {
  const plat = status?.platform ?? "";
  const rows: HTMLElement[] = [];
  if (!installed) {
    if (plat === "windows") {
      rows.push(cmdRow("PowerShell", "irm https://claude.ai/install.ps1 | iex"), cmdRow("또는 WinGet", "winget install Anthropic.ClaudeCode"));
    } else {
      rows.push(cmdRow("터미널", "curl -fsSL https://claude.ai/install.sh | bash"));
    }
  }
  rows.push(cmdRow(installed ? "터미널에서 로그인" : "설치 후 로그인", "claude auth login"));
  into.append(head(), h("div", { class: "ai-body" },
    h("div", { class: "callout warn" }, installed ? "Claude Code 는 설치돼 있지만 아직 로그인하지 않았습니다." : "이 PC에서 Claude Code 를 찾지 못했습니다."),
    h("p", { class: "muted", style: "font-size:13px" }, "ESS 는 내 PC의 Claude Code 를 그대로 실행할 뿐, 로그인과 요금은 Claude 쪽에서 처리됩니다. 아래 명령을 터미널(PowerShell)에서 실행하세요."),
    ...rows,
    plat === "windows" ? h("p", { class: "muted", style: "font-size:12px" }, "Windows 에서는 위 방법으로 설치되는 claude.exe 만 지원합니다 (npm 으로 설치한 .cmd 는 안 됩니다).") : null,
    h("div", { class: "toolbar", style: "margin-top:12px" },
      h("button", { class: "btn primary", type: "button", onclick: () => { status = null; paint(); } }, "다시 확인"),
      h("button", { class: "btn ghost", type: "button", onclick: () => void setAiEnabled(false) }, "끄기"))));
}

let selectEl: HTMLSelectElement | null = null;
let msgsEl: HTMLElement | null = null;
let chipsEl: HTMLElement | null = null;
let inputEl: HTMLTextAreaElement | null = null;
let sendBtn: HTMLButtonElement | null = null;
let limitEl: HTMLElement | null = null;
let hintEl: HTMLElement | null = null;

function fmtPct(w: AiWindow): string {
  return `${Math.round(w.utilization * 100)}%`;
}

function paintLimits() {
  if (!limitEl) return;
  clear(limitEl);
  const badge = (label: string, w: AiWindow | null) => {
    if (!w) return null;
    const cls = w.utilization >= 0.9 ? "bad" : w.utilization >= 0.7 ? "warn" : "";
    const reset = w.resets_at ? ` · ${fmtDateTime(w.resets_at)} 에 초기화` : "";
    return h("span", { class: `ai-lim ${cls}`, title: `${label} 사용 한도의 ${fmtPct(w)}${reset}` }, `${label} ${fmtPct(w)}`);
  };
  const a = badge("5시간", limits.five_hour);
  const b = badge("7일", limits.seven_day);
  if (a || b) limitEl.append(h("span", { class: "muted", style: "font-size:12px" }, "사용량"), ...[a, b].filter((x): x is HTMLElement => !!x));
  if (limits.status === "rejected") limitEl.append(h("span", { class: "ai-lim bad" }, "한도 도달"));
}

function paintSelect() {
  if (!selectEl) return;
  clear(selectEl);
  selectEl.append(h("option", { value: "" }, "＋ 새 대화"));
  const known = chats.some((c) => c.id === cur.id);
  if (!known && cur.messages.length) selectEl.append(h("option", { value: cur.id, selected: true }, cur.title || "(제목 없음)"));
  for (const c of chats) selectEl.append(h("option", { value: c.id, selected: c.id === cur.id }, `${c.title || "(제목 없음)"} · ${c.count}`));
  if (!cur.messages.length) selectEl.value = "";
}

function paintChat(into: HTMLElement, ov: Overview, st: AiStatus) {
  const warns: Node[] = [];
  if (st.api_key_env) warns.push(h("div", { class: "callout warn ai-warn" }, "환경변수 ANTHROPIC_API_KEY 가 설정돼 있습니다. Claude Code 가 구독 대신 이 키로 동작하면 API 요금이 청구될 수 있습니다."));
  else if (st.auth_method && /api|key/i.test(st.auth_method)) warns.push(h("div", { class: "callout warn ai-warn" }, "Claude Code 가 API 키로 인증돼 있어 사용량만큼 과금됩니다."));

  selectEl = h("select", { class: "ai-select", onchange: () => void switchChat(selectEl!.value) });
  limitEl = h("div", { class: "ai-limits" });
  msgsEl = h("div", { class: "ai-msgs" });
  chipsEl = h("div", { class: "ai-chips" });
  hintEl = h("div", { class: "ai-hint muted" });
  inputEl = h("textarea", { class: "ai-input", rows: 3, placeholder: "물어볼 내용… (Enter 전송 · Shift+Enter 줄바꿈)", spellcheck: false });
  inputEl.value = draft;
  inputEl.addEventListener("input", () => { draft = inputEl!.value; });
  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      void send();
    }
  });
  sendBtn = h("button", { class: "btn primary", type: "button", onclick: () => (busyId ? void api.aiCancel(busyId) : void send()) }, busyId ? "■ 중지" : "보내기");

  into.append(
    head([
      h("button", { class: "btn small ghost", type: "button", title: "이 대화 삭제", onclick: () => void deleteCurrent() }, "🗑"),
    ]),
    h("div", { class: "ai-sub" }, selectEl, limitEl),
    ...warns,
    msgsEl,
    chipsEl,
    h("div", { class: "ai-composer" }, inputEl,
      h("div", { class: "ai-actions" },
        h("button", { class: "btn small ghost", type: "button", title: "열려 있는 터미널의 선택한 글자(없으면 화면 아래쪽)를 질문에 붙입니다", onclick: () => {
          const t = terminalText();
          if (!t) return toast("열려 있는 터미널이 없습니다", "err");
          attachToAi(t.title, t.text);
        } }, "📎 터미널"),
        hintEl,
        h("span", { class: "spacer" }),
        sendBtn)));
  paintSelect();
  paintLimits();
  paintChips();
  paintMsgs();
  if (ov.settings.ai_model) hintEl.textContent = `모델 ${ov.settings.ai_model}`;
  if (!chats.length && !checking) void loadChats();
}

function paintChips() {
  if (!chipsEl) return;
  clear(chipsEl);
  for (const a of pending) {
    chipsEl.append(h("span", { class: "ai-chip", title: `${a.text.length.toLocaleString()}자` },
      `📎 ${a.title}`,
      h("button", { class: "ai-x", type: "button", title: "빼기", onclick: () => { pending = pending.filter((p) => p !== a); paintChips(); } }, "×")));
  }
}

function pasteCode(code: string) {
  const go = () => {
    if (!pasteToActiveTerminal(code)) toast("열려 있는 터미널이 없습니다", "err");
    else toast("터미널에 입력했습니다 — Enter 는 직접 누르세요");
  };
  if (!code.includes("\n")) return go();
  void modal("여러 줄을 터미널에 입력", h("div", {},
    h("p", { style: "margin-top:0" }, "여러 줄입니다. 서버에 따라 줄바꿈마다 바로 실행될 수 있으니 내용을 확인하세요."),
    h("pre", { class: "ai-pre" }, code)), [{ label: "취소", kind: "ghost" }, { label: "입력", kind: "primary", run: () => { go(); } }], { wide: true });
}

function msgNode(m: Msg): HTMLElement {
  if (m.role === "user") {
    return h("div", { class: "ai-msg user" },
      h("div", { class: "ai-text" }, m.text),
      m.attachments.length ? h("div", { class: "ai-atts" }, ...m.attachments.map((t) => h("span", { class: "ai-chip small" }, `📎 ${t}`))) : null);
  }
  const body = h("div", { class: "ai-md" });
  renderMarkdown(body, m.text, { onPaste: pasteCode });
  const foot: string[] = [];
  if (m.input_tokens || m.output_tokens) foot.push(`입력 ${m.input_tokens.toLocaleString()} · 출력 ${m.output_tokens.toLocaleString()} 토큰`);
  if (m.stopped) foot.push("중지됨");
  return h("div", { class: "ai-msg assistant" }, body,
    m.note ? h("div", { class: "ai-note" }, m.note) : null,
    foot.length ? h("div", { class: "ai-foot muted" }, foot.join(" · "), h("button", { class: "btn small ghost", type: "button", onclick: () => void copyText(m.text, "답변을 복사했습니다") }, "복사")) : null);
}

function paintMsgs(stick = true) {
  if (!msgsEl) return;
  const el = msgsEl;
  const nearEnd = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  clear(el);
  if (!cur.messages.length) {
    el.append(h("div", { class: "ai-empty muted" },
      h("div", {}, "무엇이든 물어보세요."),
      h("div", { style: "font-size:12px;margin-top:6px" }, "예: “이 서버 보안 리포트에서 가장 급한 것부터 알려줘” — 보안 리포트·로그 화면의 ‘AI에게 물어보기’ 로 내용을 붙일 수 있어요.")));
    return;
  }
  for (const m of cur.messages) el.append(msgNode(m));
  if (busyId && !cur.messages[cur.messages.length - 1].text) el.append(h("div", { class: "ai-typing muted" }, "답변을 만드는 중…"));
  if (stick || nearEnd) el.scrollTop = el.scrollHeight;
}

// ---- conversations ------------------------------------------------------------------

async function switchChat(id: string) {
  if (busyId) return toast("답변이 끝난 뒤에 바꿀 수 있습니다", "err");
  if (!id) {
    cur = fresh();
  } else {
    try {
      const c = await api.chatGet(id);
      if (c) cur = { id: c.id, title: c.title, created: c.created, messages: c.messages.map((m) => ({ ...m })) };
    } catch (e) {
      toast(errText(e), "err");
    }
  }
  paintSelect();
  paintMsgs();
}

async function deleteCurrent() {
  if (busyId) return;
  if (!cur.messages.length) return;
  const ok = await modal("대화 삭제", h("p", { style: "margin:0" }, `“${cur.title || "제목 없음"}” 대화를 삭제합니다. 되돌릴 수 없습니다.`), [{ label: "취소", kind: "ghost" }, { label: "삭제", kind: "danger" }]);
  if (ok !== 1) return;
  try { await api.chatDelete(cur.id); } catch (e) { return void toast(errText(e), "err"); }
  cur = fresh();
  await loadChats();
  paintSelect();
  paintMsgs();
}

async function persist() {
  const ov = getOv();
  if (!ov?.settings.ai_save_history) return;
  const messages = cur.messages.filter((m) => m.text.trim()).map(({ role, text, at, attachments, input_tokens, output_tokens }) => ({ role, text, at, attachments, input_tokens, output_tokens }));
  if (!messages.length) return;
  const chat: Chat = { id: cur.id, title: cur.title, created: cur.created, updated: Math.floor(Date.now() / 1000), messages };
  try {
    await api.chatSave(chat);
    await loadChats();
  } catch (e) {
    toast(`대화를 저장하지 못했습니다: ${errText(e)}`, "err");
  }
}

// ---- asking -------------------------------------------------------------------------

function applyLimits(e: Extract<AiEvent, { t: "limits" }>) {
  limits = { five_hour: e.five_hour ?? limits.five_hour, seven_day: e.seven_day ?? limits.seven_day, status: e.status ?? limits.status };
  writeLimits();
  paintLimits();
}

async function send() {
  if (busyId || !inputEl) return;
  const question = inputEl.value.trim();
  if (!question) return;
  const now = () => Math.floor(Date.now() / 1000);
  const atts = pending;
  const history = cur.messages.filter((m) => m.text.trim()).map((m) => ({ role: m.role, text: m.text }));
  const id = `q${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
  const userMsg: Msg = { role: "user", text: question, at: now(), attachments: atts.map((a) => a.title), input_tokens: 0, output_tokens: 0 };
  const answer: Msg = { role: "assistant", text: "", at: now(), attachments: [], input_tokens: 0, output_tokens: 0 };
  if (!cur.title) cur.title = question.replace(/\s+/g, " ").slice(0, 40);
  cur.messages.push(userMsg, answer);
  pending = [];
  draft = "";
  inputEl.value = "";
  busyId = id;
  if (sendBtn) sendBtn.textContent = "■ 중지";
  paintChips();
  paintMsgs();

  let failure = "";
  let raf = 0;
  const redraw = () => {
    raf = 0;
    paintMsgs(false);
  };
  const un = await events.onAi(id, (ev) => {
    if (ev.t === "text") {
      answer.text += ev.text;
      if (!raf) raf = requestAnimationFrame(redraw);
    } else if (ev.t === "usage") {
      answer.input_tokens = ev.input_tokens;
      answer.output_tokens = ev.output_tokens;
    } else if (ev.t === "limits") {
      applyLimits(ev);
    } else if (ev.t === "error") {
      failure = ev.message;
    } else if (ev.t === "prepared") {
      const bits: string[] = [];
      if (ev.redacted > 0) bits.push(`비밀번호·키 ${ev.redacted}건을 가리고 보냈습니다`);
      if (ev.truncated) bits.push("너무 긴 내용은 일부만 보냈습니다");
      if (bits.length) answer.note = bits.join(" · ");
    }
  });
  let stopped = false;
  try {
    const r = await api.aiAsk({ id, question, history, attachments: atts });
    stopped = r.cancelled;
    if (r.failed && !failure) failure = "답변을 받지 못했습니다.";
  } catch (e) {
    failure = errText(e);
  } finally {
    un();
    if (raf) cancelAnimationFrame(raf);
  }
  busyId = null;
  if (sendBtn) sendBtn.textContent = "보내기";
  if ((failure || stopped) && !answer.text.trim()) {
    // nothing came back: take the question back out so the conversation stays clean, and give it back to edit
    cur.messages.splice(cur.messages.indexOf(userMsg), 2);
    pending = atts;
    draft = question;
    if (inputEl) inputEl.value = question;
    paintChips();
    paintMsgs();
    return void (failure && toast(failure, "err"));
  }
  if (stopped) answer.stopped = true;
  if (failure) answer.note = [answer.note, failure].filter(Boolean).join(" · ");
  paintMsgs();
  void persist();
}
