// "경유 서버" page: the servers marked as jump hosts (bastions), kept apart from the ones people
// log into. Each shows which servers go through it.

import type { Overview } from "./api";
import { serverDialog, setJumpOnly } from "./workspace";
import { clear, h } from "./util";

import { t } from "./i18n";
export function renderJumpHosts(container: HTMLElement, ov: Overview, openTerminal: (serverId: string) => void) {
  clear(container);
  const jumps = ov.servers.filter((s) => s.jump_only).sort((a, b) => a.name.localeCompare(b.name));
  const rows = jumps.map((s) => {
    const users = ov.servers.filter((x) => x.via === s.id).map((x) => x.name);
    const via = s.via ? ov.servers.find((x) => x.id === s.via)?.name : null;
    return h("div", { class: "jp-row", "data-id": s.id },
      h("span", { class: `dot ${s.host_key_fingerprint ? "" : "untrusted"}` }),
      h("div", { class: "jp-main" },
        h("div", { class: "name" }, s.name),
        h("div", { class: "addr mono muted" }, `${s.user}@${s.host}${s.port === 22 ? "" : ":" + s.port}`),
        via ? h("div", { class: "jp-uses" }, t("↳ {0} 경유", via)) : null,
        h("div", { class: "jp-uses" }, users.length ? t("이 서버를 거치는 서버 {0}개: {1}", users.length, users.join(", ")) : t("아직 이 서버를 거치는 서버가 없습니다 (서버 추가·편집에서 '경유 서버'로 고르면 연결됩니다)"))),
      h("div", { class: "jp-btns" },
        h("button", { class: "btn small", type: "button", title: t("경유 서버에 직접 터미널을 엽니다"), onclick: () => openTerminal(s.id) }, t("직접 접속")),
        h("button", { class: "btn small ghost", type: "button", onclick: () => void serverDialog(s) }, t("✎ 편집")),
        h("button", { class: "btn small ghost", type: "button", title: t("경유 서버가 아니라 직접 들어가 쓰는 서버로 되돌립니다"), onclick: () => void setJumpOnly(s, false) }, t("서버 목록으로"))));
  });
  container.append(h("div", { class: "page" },
    h("h1", {}, t("🚪 경유 서버")),
    h("div", { class: "sub" }, t("다른 서버로 가는 길목(바스티온·점프 호스트)으로만 쓰는 서버입니다. 직접 들어갈 일이 거의 없어서 서버 목록과 따로 모아 둡니다. 여기에 등록해 두면, 서버를 추가하거나 편집할 때 '경유 서버'에서 골라 쓸 수 있습니다.")),
    h("div", { style: "margin-bottom:14px" }, h("button", { class: "btn primary", type: "button", onclick: () => void serverDialog(undefined, { jumpOnly: true }) }, t("＋ 경유 서버 추가"))),
    ...(rows.length ? rows : [h("div", { class: "muted" }, t("아직 경유 서버가 없습니다. 위 버튼으로 추가하거나, 서버 목록에서 서버를 우클릭해 '경유 서버로 옮기기'를 고르세요."))])));
}

