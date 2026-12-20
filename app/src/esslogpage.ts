// "ESS 로그" page: what was done in this app (unlocked the vault, added a server, opened a terminal, changed a
// setting …), newest first. Stored encrypted on this PC; passwords, keys, file contents and command output are
// never written. The page only reads and filters what the backend returns.

import { api, errText, type ActivityEntry } from "./api";
import { clear, copyText, fmtDate, h, modal, toast } from "./util";
import { t, tr } from "./i18n";

const KINDS: [string, string][] = [
  ["", "전체"],
  ["vault", "볼트"],
  ["server", "서버"],
  ["key", "키"],
  ["connect", "접속"],
  ["file", "파일"],
  ["change", "서버 변경"],
  ["ai", "AI"],
  ["check", "점검"],
  ["settings", "설정"],
  ["backup", "백업"],
  ["error", "오류"],
];
const kindLabel = (k: string) => t(KINDS.find(([id]) => id === k)?.[1] ?? "기타");

let kind = "";
let query = "";

function hhmmss(unix: number): string {
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function renderEssLog(container: HTMLElement) {
  clear(container);
  const list = h("div", { class: "al-list" });
  const count = h("span", { class: "muted lg-info" });
  const chips = h("div", { class: "lg-tabs al-kinds" });
  const search = h("input", { type: "text", placeholder: t("검색 (서버 이름, 내용)"), value: query, oninput: () => { query = search.value; paint(); } });
  let entries: ActivityEntry[] = [];

  const shown = () => {
    const needle = query.trim().toLowerCase();
    return entries.filter((e) => (!kind || e.kind === kind) && (!needle || `${tr(e.text)} ${e.text} ${e.server ?? ""}`.toLowerCase().includes(needle)));
  };

  const paintChips = () => {
    clear(chips);
    for (const [id, label] of KINDS) {
      chips.append(h("button", { class: `btn small ${kind === id ? "primary" : "ghost"}`, type: "button", onclick: () => { kind = id; paintChips(); paint(); } }, t(label)));
    }
  };

  const paint = () => {
    clear(list);
    const rows = shown();
    count.textContent = t("{0}건", rows.length);
    if (!rows.length) {
      list.append(h("div", { class: "empty" }, h("div", {}, h("p", {}, h("b", {}, entries.length ? t("조건에 맞는 기록이 없습니다") : t("아직 기록이 없습니다"))),
        entries.length ? null : h("p", {}, t("ESS 에서 한 일이 여기에 쌓입니다.")))));
      return;
    }
    let day = "";
    for (const e of rows) {
      const d = fmtDate(e.at);
      if (d !== day) { day = d; list.append(h("div", { class: "al-day" }, d)); }
      list.append(h("div", { class: "al-row" },
        h("span", { class: "al-time mono" }, hhmmss(e.at)),
        h("span", { class: "pill al-kind", "data-kind": e.kind }, kindLabel(e.kind)),
        h("span", { class: "al-text" }, tr(e.text)),
        e.server ? h("span", { class: "al-server muted" }, e.server) : h("span", {})));
    }
  };

  const load = async () => {
    try {
      entries = await api.activityList(5000);
      paint();
    } catch (err) {
      clear(list);
      list.append(h("div", { class: "callout bad" }, errText(err)));
    }
  };

  const copy = () => {
    const text = shown().map((e) => `${fmtDate(e.at)} ${hhmmss(e.at)}  [${kindLabel(e.kind)}]  ${tr(e.text)}${e.server ? `  (${e.server})` : ""}`).join("\n");
    void copyText(text, t("목록을 복사했습니다"));
  };

  const wipe = async () => {
    const i = await modal(t("ESS 로그 모두 지우기"), h("div", {}, t("지금까지의 기록을 모두 지웁니다. 되돌릴 수 없습니다. (지웠다는 한 줄은 남습니다)")), [
      { label: t("취소"), kind: "ghost" }, { label: t("모두 지우기"), kind: "danger" },
    ]);
    if (i !== 1) return;
    try { await api.activityClear(); toast(t("지웠습니다")); await load(); } catch (err) { toast(errText(err), "err"); }
  };

  container.append(h("div", { class: "page al" },
    h("h1", {}, t("📋 ESS 로그")),
    h("div", { class: "sub" }, t("ESS 에서 한 일(볼트 열기, 서버 추가, 접속, 파일 전송, 서버 설정 변경 …)을 시간순으로 남깁니다. 비밀번호·키·파일 내용·명령 출력은 기록하지 않으며, 이 PC 에 암호화되어 저장되고 볼트를 열었을 때만 읽을 수 있습니다. 오래된 기록은 용량이 차면 자동으로 정리됩니다.")),
    chips,
    h("div", { class: "lg-bar" }, search, count, h("span", { style: "flex:1" }),
      h("button", { class: "btn small", type: "button", onclick: () => void load() }, t("새로 고침")),
      h("button", { class: "btn small", type: "button", onclick: copy }, t("복사")),
      h("button", { class: "btn small danger", type: "button", onclick: () => void wipe() }, t("모두 지우기"))),
    list));
  paintChips();
  void load();
}
