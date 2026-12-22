// 세션 기록: what the terminals of servers with "세션 기록 저장" switched on showed, read back here.
// The files are encrypted on this PC and open only while the vault is unlocked.

import { api, errText, type Overview, type SessionLogInfo } from "./api";
import { paintServerList } from "./serverlist";
import { fmtBytes } from "./transfers";
import { clear, copyText, fmtDateTime, h, modal, toast } from "./util";
import { t } from "./i18n";

export type LogTab = "server" | "sessions";
export let logTab: LogTab = "server";

/** The switch between the server logs and the recordings; `changed` redraws the page. */
export function logTabs(changed: () => void): HTMLElement {
  const b = (id: LogTab, label: string) =>
    h("button", { class: `btn small ${logTab === id ? "primary" : "ghost"}`, type: "button", onclick: () => { if (logTab !== id) { logTab = id; changed(); } } }, label);
  return h("div", { class: "lg-tabs" }, b("server", t("서버 로그")), b("sessions", t("세션 기록")));
}

let chosen: string | null = null; // null = every server
let opened: string | null = null;

export function renderSessionLogs(container: HTMLElement, ov: Overview, tabs: HTMLElement) {
  clear(container);
  const servers = [...ov.servers].filter((s) => !s.jump_only).sort((a, b) => a.name.localeCompare(b.name));
  const listEl = h("div", { class: "lg-servers" });
  const mainEl = h("div", { class: "lg-main" });
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("📜 서버 로그")), tabs, listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    listEl.append(h("button", { class: `lg-server ${chosen === null ? "on" : ""}`, type: "button", onclick: () => { chosen = null; opened = null; paintList(); void paintMain(); } },
      h("div", { class: "name" }, t("모든 서버"))));
    paintServerList(listEl, servers, chosen, (s) => { chosen = s.id; opened = null; paintList(); void paintMain(); }, paintList, undefined, () => null);
  };

  async function paintMain() {
    if (opened) return void (await paintViewer(opened));
    clear(mainEl);
    let logs: SessionLogInfo[];
    try { logs = await api.sessionLogList(chosen); } catch (e) { mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, errText(e))); return; }
    const total = logs.reduce((n, l) => n + l.bytes, 0);
    const head = h("div", { class: "lg-bar" },
      h("b", {}, chosen ? servers.find((s) => s.id === chosen)?.name ?? "" : t("모든 서버")),
      h("span", { class: "muted lg-info" }, t("{0}개 · {1}", logs.length, fmtBytes(total))),
      h("span", { style: "flex:1" }),
      chosen && logs.length ? h("button", { class: "btn small danger", type: "button", onclick: () => void deleteAll(chosen!, logs.length) }, t("이 서버의 기록 모두 삭제")) : null);
    mainEl.append(head,
      h("div", { class: "muted lg-info" }, t("암호화되어 이 PC 에만 저장되며, 볼트를 열었을 때만 읽을 수 있습니다. 기록을 켠 서버만 저장합니다.")));
    const srv = chosen ? servers.find((s) => s.id === chosen) : undefined;
    if (!logs.length) {
      // one button flips the recording of this server (the same switch as in the server edit dialog)
      const toggle = srv ? h("button", { class: `btn ${srv.session_log ? "" : "primary"}`, type: "button", onclick: () => void setRecording(srv, !srv.session_log) }, srv.session_log ? t("세션 기록 끄기") : t("세션 기록 켜기")) : null;
      mainEl.append(h("div", { class: "empty" }, h("div", {},
        h("p", {}, h("b", {}, t("저장된 세션 기록이 없습니다"))),
        srv?.session_log ? h("p", {}, t("이 서버는 기록이 켜져 있습니다. 지금부터 접속하는 터미널이 기록됩니다.")) : null,
        toggle)));
      return;
    }
    if (srv && !srv.session_log) head.append(h("button", { class: "btn small primary", type: "button", onclick: () => void setRecording(srv, true) }, t("세션 기록 켜기")));
    else if (srv) head.append(h("button", { class: "btn small", type: "button", onclick: () => void setRecording(srv, false) }, t("세션 기록 끄기")));
    const rows = h("div", { class: "sl-list" });
    for (const l of logs) {
      rows.append(h("div", { class: "sl-row", onclick: () => { opened = l.id; void paintMain(); } },
        h("div", { class: "sl-when" }, fmtDateTime(l.started)),
        h("div", { class: "sl-name" }, l.server_name),
        h("div", { class: "muted sl-size" }, fmtBytes(l.bytes))));
    }
    mainEl.append(rows);
  }

  async function setRecording(s: Overview["servers"][number], on: boolean) {
    try { await api.setSessionLog(s.id, on); s.session_log = on; toast(on ? t("세션 기록을 켰습니다. 지금부터 접속하는 터미널이 기록됩니다") : t("세션 기록을 껐습니다. 이미 저장된 기록은 그대로 있습니다")); } catch (e) { toast(errText(e), "err"); }
    void paintMain();
  }

  async function deleteAll(serverId: string, n: number) {
    const i = await modal(t("세션 기록 삭제"), h("div", {}, t("이 서버의 세션 기록 {0}개를 모두 삭제할까요? 되돌릴 수 없습니다.", n)), [
      { label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" },
    ]);
    if (i !== 1) return;
    try { await api.sessionLogDeleteServer(serverId); } catch (e) { toast(errText(e), "err"); }
    void paintMain();
  }

  async function paintViewer(id: string) {
    clear(mainEl);
    mainEl.append(h("div", { class: "muted lg-pad" }, t("불러오는 중…")));
    let r;
    try { r = await api.sessionLogRead(id); } catch (e) {
      mainEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, errText(e)), h("button", { class: "btn small", type: "button", onclick: () => { opened = null; void paintMain(); } }, t("← 목록")));
      return;
    }
    let q = "";
    const body = h("div", { class: "lg-view mono sl-text" });
    const paint = () => {
      body.replaceChildren();
      const needle = q.trim().toLowerCase();
      const frag = document.createDocumentFragment();
      const lines = r.text.split("\n");
      let shown = 0;
      lines.forEach((l, i) => {
        if (needle && !l.toLowerCase().includes(needle)) return;
        shown++;
        const row = h("div", { class: "lg-line", "data-n": String(i + 1) });
        const text = h("span", { class: "lg-t" });
        if (needle) { const k = l.toLowerCase().indexOf(needle); text.append(l.slice(0, k), h("mark", {}, l.slice(k, k + needle.length)), l.slice(k + needle.length)); } else text.append(l);
        row.append(text);
        frag.append(row);
      });
      body.append(frag);
      count.textContent = needle ? t("{0}줄 일치", shown) : t("{0}줄", lines.length);
    };
    const count = h("span", { class: "muted lg-info" });
    const search = h("input", { type: "text", placeholder: t("이 기록 안에서 검색"), oninput: () => { q = search.value; paint(); } });
    const bar = h("div", { class: "lg-bar" },
      h("button", { class: "btn small", type: "button", onclick: () => { opened = null; void paintMain(); } }, t("← 목록")),
      h("b", {}, `${r.server_name} · ${fmtDateTime(r.started)}`),
      search, count,
      h("span", { style: "flex:1" }),
      h("button", { class: "btn small", type: "button", onclick: () => void copyText(r.text, t("기록을 복사했습니다")) }, t("복사")),
      h("button", { class: "btn small", type: "button", onclick: () => void exportText(id) }, t("텍스트로 내보내기…")),
      h("button", { class: "btn small danger", type: "button", onclick: () => void del(id) }, t("삭제")));
    clear(mainEl);
    mainEl.append(bar);
    if (r.cut) mainEl.append(h("div", { class: "callout lg-note" }, t("기록이 커서 앞부분만 보여 줍니다. ‘텍스트로 내보내기’에는 전체가 들어갑니다.")));
    mainEl.append(body);
    paint();
  }

  async function exportText(id: string) {
    const i = await modal(t("텍스트로 내보내기"), h("div", {},
      h("p", {}, t("내보낸 파일은 암호화되지 않은 일반 텍스트입니다. 화면에 나온 내용(서버가 보낸 비밀 값이 있었다면 그것도)이 그대로 들어 있으니 보관과 전달에 주의하세요.")),
      h("p", { class: "muted" }, t("파일 위치는 다음 창에서 고릅니다."))), [
      { label: t("취소"), kind: "ghost" }, { label: t("내보내기"), kind: "primary" },
    ]);
    if (i !== 1) return;
    try { const name = await api.sessionLogExport(id); if (name) toast(t("저장했습니다: {0}", name)); } catch (e) { toast(errText(e), "err"); }
  }

  async function del(id: string) {
    const i = await modal(t("세션 기록 삭제"), h("div", {}, t("이 기록을 삭제할까요? 되돌릴 수 없습니다.")), [
      { label: t("취소"), kind: "ghost" }, { label: t("삭제"), kind: "danger" },
    ]);
    if (i !== 1) return;
    try { await api.sessionLogDelete(id); } catch (e) { toast(errText(e), "err"); return; }
    opened = null;
    void paintMain();
  }

  paintList();
  void paintMain();
}
