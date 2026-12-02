import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import type { UnlistenFn } from "@tauri-apps/api/event";
import { api, errText, events, type Overview, type Server, type ServerInput } from "./api";
import { b64decode, b64encode, clear, copyText, field, h, modal, toast } from "./util";

interface Session {
  id: string;
  server: Server;
  term: Terminal;
  fit: FitAddon;
  pane: HTMLElement;
  tab: HTMLElement;
  unlisten: UnlistenFn | null;
  ro: ResizeObserver;
  closed: boolean;
}

const sessions = new Map<string, Session>();
let activeId: string | null = null;

// The terminal area outlives view switches so running sessions are not torn down.
const tabs = h("div", { class: "tabs" });
const panes = h("div", { class: "panes" });
const termArea = h("div", { class: "term-area" }, tabs, panes);

let ov: Overview;
let reload: () => Promise<void> = async () => {};
let query = "";
let tagFilter: string | null = null;
let selectedId: string | null = null;

/** Close every session and wipe terminal contents (used when the vault locks). */
export function disposeAllSessions() {
  for (const s of [...sessions.values()]) destroy(s);
  activeId = null;
  clear(tabs);
  clear(panes);
}

function destroy(s: Session) {
  s.unlisten?.();
  s.ro.disconnect();
  void api.terminalClose(s.id).catch(() => {});
  s.term.dispose();
  s.pane.remove();
  s.tab.remove();
  sessions.delete(s.id);
}

function activate(id: string | null) {
  activeId = id;
  for (const s of sessions.values()) {
    const on = s.id === id;
    s.pane.classList.toggle("hidden", !on);
    s.tab.classList.toggle("active", on);
    if (on) requestAnimationFrame(() => { s.fit.fit(); s.term.focus(); });
  }
  renderEmptyHint();
}

function renderEmptyHint() {
  panes.querySelector(".empty")?.remove();
  if (sessions.size === 0) {
    panes.append(h("div", { class: "empty" }, h("div", {},
      h("p", {}, h("b", {}, "서버를 더블클릭"), "하면 바로 접속합니다."),
      h("p", {}, "접속은 이 앱 안에서 이뤄지며, 개인키는 앱 밖으로 나가지 않습니다."))));
  }
}

function openTabs(): Server[] {
  return [...sessions.values()].map((s) => s.server);
}

// ---- connecting -----------------------------------------------------------------------

async function connect(server: Server) {
  try {
    if (!server.host_key_fingerprint) {
      if (!(await confirmHostKey(server))) return;
    }
    try {
      await openSession(server);
    } catch (e) {
      const msg = errText(e);
      if (msg.includes("CHANGED")) {
        if (await confirmHostKey(server)) await openSession(server);
      } else {
        throw e;
      }
    }
  } catch (e) {
    toast(`${server.name}: ${errText(e)}`, "err");
  }
}

/** Show the server's current host key and let the user pin it. Returns true if trusted. */
async function confirmHostKey(server: Server): Promise<boolean> {
  const scan = await api.scanHostKey(server.id);
  const changed = scan.pinned !== null && scan.pinned !== scan.fingerprint;
  if (scan.pinned !== null && !changed) return true;

  const body = h("div", {},
    changed
      ? h("div", { class: "callout bad" }, h("b", {}, "⚠ 호스트 키가 바뀌었습니다. "), "서버를 재설치한 게 아니라면 중간자 공격일 수 있습니다. 확실하지 않으면 접속하지 마세요.")
      : h("p", {}, "이 서버에 처음 접속합니다. 아래 지문이 맞는지 서버 관리자(또는 서버 콘솔의 ", h("span", { class: "mono" }, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"), ")와 비교하세요."),
    field("서버", h("div", { class: "mono" }, `${server.host}:${server.port}`)),
    changed ? field("기존에 신뢰한 지문", h("div", { class: "mono", style: "word-break:break-all" }, scan.pinned ?? "")) : null,
    field(`${changed ? "지금 서버가 제시한 지문" : "서버 지문"} (${scan.algorithm})`, h("div", { class: "mono", style: "word-break:break-all" }, scan.fingerprint)),
  );
  const choice = await modal(changed ? "호스트 키 변경 경고" : "호스트 키 확인", body, [
    { label: "취소", kind: "ghost" },
    { label: changed ? "위험을 알고 새 키를 신뢰" : "지문을 확인했으며 신뢰", kind: changed ? "danger" : "primary" },
  ]);
  if (choice !== 1) return false;
  await api.trustHostKey(server.id, scan.fingerprint);
  await reload();
  return true;
}

async function openSession(server: Server) {
  // Always use the freshest copy (host key may have just been pinned).
  const fresh = ov.servers.find((s) => s.id === server.id) ?? server;
  const id = crypto.randomUUID();

  const pane = h("div", { class: "pane" });
  panes.querySelector(".empty")?.remove();
  panes.append(pane);
  const term = new Terminal({
    cursorBlink: true,
    fontFamily: 'Consolas, "Cascadia Mono", ui-monospace, monospace',
    fontSize: 14,
    scrollback: 5000,
    theme: { background: "#0a0e1a", foreground: "#e5e9f2", cursor: "#34d399", selectionBackground: "#2b3a5c" },
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(pane);
  // Make the new pane visible before measuring.
  for (const s of sessions.values()) { s.pane.classList.add("hidden"); s.tab.classList.remove("active"); }
  fit.fit();

  const tab = h("div", { class: "tab", onclick: () => activate(id) },
    h("span", {}, `${fresh.user}@${fresh.name}`),
    h("button", { class: "x", title: "닫기", onclick: (e: Event) => { e.stopPropagation(); closeSession(id); } }, "✕"));
  tabs.append(tab);

  const s: Session = { id, server: fresh, term, fit, pane, tab, unlisten: null, ro: new ResizeObserver(() => {
    if (activeId === id) { fit.fit(); void api.terminalResize(id, term.cols, term.rows).catch(() => {}); }
  }), closed: false };
  sessions.set(id, s);
  s.ro.observe(pane);

  // Subscribe BEFORE connecting so the first bytes cannot be lost.
  s.unlisten = await events.onTerminal(id, (m) => {
    if (m.kind === "data") term.write(b64decode(m.data));
    else if (m.kind === "exit") term.write(`\r\n\x1b[90m[프로세스 종료: ${m.code ?? "?"}]\x1b[0m`);
    else { s.closed = true; term.write("\r\n\x1b[90m[연결이 종료되었습니다. ✕ 로 탭을 닫으세요]\x1b[0m"); tab.style.opacity = "0.6"; renderList(); }
  });
  term.onData((d) => { if (!s.closed) void api.terminalWrite(id, b64encode(d)).catch(() => {}); });
  // Clipboard, Windows-Terminal style:
  //  - Ctrl+C copies when text is selected (otherwise it stays the usual interrupt); Ctrl+Shift+C always copies
  //  - Ctrl+V / Ctrl+Shift+V / Shift+Insert paste. We return false WITHOUT preventDefault so the browser
  //    fires a native `paste` event that xterm handles (bracketed paste, no clipboard permission prompt)
  //  - right-click (or Shift+right-click): copy the selection if there is one, otherwise paste
  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown") return true;
    const key = e.key.toLowerCase();
    if (e.ctrlKey && key === "c" && (term.hasSelection() || e.shiftKey)) {
      if (term.hasSelection()) void copyText(term.getSelection(), "복사했습니다");
      return false;
    }
    if ((e.ctrlKey && key === "v") || (e.shiftKey && e.key === "Insert")) return false;
    return true;
  });
  pane.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    if (term.hasSelection()) {
      void copyText(term.getSelection(), "복사했습니다");
      term.clearSelection();
    } else if (!s.closed) {
      navigator.clipboard.readText().then(
        (t) => { if (t) term.paste(t); },
        () => toast("클립보드를 읽을 수 없습니다. Ctrl+V 를 사용해 보세요", "err"),
      );
    }
    term.focus();
  });

  activate(id);
  try {
    await api.openTerminal(id, fresh.id, term.cols, term.rows);
  } catch (e) {
    destroy(s);
    activate(sessions.size ? [...sessions.keys()].pop()! : null);
    throw e;
  }
  renderList();
}

function closeSession(id: string) {
  const s = sessions.get(id);
  if (!s) return;
  destroy(s);
  const rest = [...sessions.keys()];
  activate(rest.length ? rest[rest.length - 1] : null);
  renderList();
}

// ---- server list ----------------------------------------------------------------------

const listEl = h("div", { class: "items" });
const tagEl = h("div", { class: "tag-filter" });

function renderList() {
  clear(listEl);
  clear(tagEl);
  const tags = [...new Set(ov.servers.flatMap((s) => s.tags))].sort();
  tagEl.classList.toggle("hidden", tags.length === 0);
  for (const t of tags) {
    tagEl.append(h("span", { class: `tag ${tagFilter === t ? "on" : ""}`, onclick: () => { tagFilter = tagFilter === t ? null : t; renderList(); } }, t));
  }
  const q = query.trim().toLowerCase();
  const live = new Set(openTabs().map((s) => s.id));
  const shown = ov.servers
    .filter((s) => !tagFilter || s.tags.includes(tagFilter))
    .filter((s) => !q || [s.name, s.host, s.user, ...s.tags].some((x) => x.toLowerCase().includes(q)))
    .sort((a, b) => a.name.localeCompare(b.name));
  if (shown.length === 0) {
    listEl.append(h("div", { class: "empty" }, ov.servers.length === 0
      ? h("div", {}, h("p", {}, h("b", {}, "아직 서버가 없습니다")), h("p", {}, "먼저 '키' 탭에서 키를 만들거나 가져온 뒤, 서버를 추가하세요."))
      : h("div", {}, "검색 결과가 없습니다")));
    return;
  }
  for (const s of shown) {
    const dotClass = live.has(s.id) ? "live" : s.host_key_fingerprint ? "" : "untrusted";
    const row = h("div", { class: `server ${selectedId === s.id ? "sel" : ""}`, title: s.host_key_fingerprint ? "더블클릭하여 접속" : "처음 접속 시 호스트 키를 확인합니다",
      onclick: () => { selectedId = s.id; renderList(); },
      ondblclick: () => { void connect(s); } },
      h("span", { class: `dot ${dotClass}` }),
      h("div", { class: "meta" },
        h("div", { class: "name" }, s.name),
        h("div", { class: "addr mono" }, `${s.user}@${s.host}${s.port === 22 ? "" : ":" + s.port}`),
        s.tags.length ? h("div", {}, ...s.tags.map((t) => h("span", { class: "tag" }, t))) : null),
      h("button", { class: "btn small ghost edit", title: "편집", onclick: (e: Event) => { e.stopPropagation(); void serverDialog(s); } }, "✎"));
    listEl.append(row);
  }
}

// ---- add / edit dialog ----------------------------------------------------------------

export async function serverDialog(existing?: Server) {
  const activeKeys = ov.keys.filter((k) => k.retired_at === null);
  if (activeKeys.length === 0) { toast("먼저 '키' 탭에서 SSH 키를 만들거나 가져오세요", "err"); return; }
  const name = h("input", { type: "text", value: existing?.name ?? "", placeholder: "예: web-01" });
  const host = h("input", { type: "text", value: existing?.host ?? "", placeholder: "IP 또는 호스트명", spellcheck: false });
  const port = h("input", { type: "number", value: String(existing?.port ?? 22), min: "1", max: "65535" });
  const user = h("input", { type: "text", value: existing?.user ?? "root", spellcheck: false });
  const key = h("select", {}, ...activeKeys.map((k) => h("option", { value: k.id, selected: existing ? k.id === existing.key_id : false }, k.label)));
  const tags = h("input", { type: "text", value: existing?.tags.join(", ") ?? "", placeholder: "쉼표로 구분: prod, web" });
  const opts = h("input", { type: "text", value: existing?.authorized_options ?? "", placeholder: 'from="10.0.0.0/16"', spellcheck: false });
  const note = h("input", { type: "text", value: existing?.note ?? "" });

  const body = h("div", {},
    h("div", { class: "row" }, field("이름", name), field("사용자", user)),
    h("div", { class: "row" }, field("호스트", host), h("div", { class: "narrow" }, field("포트", port))),
    field("접속에 쓸 키", key),
    field("태그", tags),
    field("서버 측 제한 (authorized_keys 옵션)", opts, '키를 회전할 때 서버에 함께 심어집니다. 예: from="10.0.0.0/16" → 허용 IP 밖에서는 키가 유출돼도 쓸 수 없음'),
    field("메모", note),
  );
  const collect = (): ServerInput => ({
    name: name.value, host: host.value, port: Number(port.value), user: user.value, key_id: key.value,
    tags: tags.value.split(",").map((t) => t.trim()).filter(Boolean),
    authorized_options: opts.value.trim() || null, note: note.value,
  });
  const actions = [
    { label: "취소", kind: "ghost" as const },
    { label: existing ? "저장" : "추가", kind: "primary" as const, run: async () => {
      try {
        if (existing) await api.updateServer(existing.id, collect()); else await api.addServer(collect());
        await reload();
      } catch (e) { toast(errText(e), "err"); return false; }
    } },
  ];
  if (existing) {
    actions.unshift({ label: "삭제", kind: "danger" as never, run: async () => {
      if (!confirm(`'${existing.name}' 서버를 목록에서 삭제할까요?\n(서버의 authorized_keys 는 변경되지 않습니다)`)) return false;
      try { await api.removeServer(existing.id); await reload(); } catch (e) { toast(errText(e), "err"); return false; }
    } });
  }
  await modal(existing ? "서버 편집" : "서버 추가", body, actions);
}

// ---- view -----------------------------------------------------------------------------

export function renderWorkspace(container: HTMLElement, overview: Overview, onReload: () => Promise<void>) {
  ov = overview;
  reload = onReload;
  clear(container);
  const search = h("input", { type: "text", placeholder: "검색 (이름, 주소, 태그)", value: query, oninput: (e: Event) => { query = (e.target as HTMLInputElement).value; renderList(); } });
  const head = h("div", { class: "head" }, search, h("button", { class: "btn primary", title: "서버 추가", onclick: () => void serverDialog() }, "＋"));
  container.append(h("div", { class: "work" }, h("div", { class: "slist" }, head, tagEl, listEl), termArea));
  renderList();
  if (!panes.querySelector(".pane")) renderEmptyHint();
  if (activeId) activate(activeId);
}
