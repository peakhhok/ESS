// The disk detail of the "서버 상태" page: how the storage is built (disks → partitions → RAID/LVM →
// mounts), how full it is (space + inodes) and what state it is in (read-only mounts, RAID, SMART).
// Read once when opened (and on refresh); the structure rarely changes, so it is not polled.

import { api, errText, type DiskReport, type Overview, type Server } from "./api";
import { fmtBytes } from "./transfers";
import { clear, h } from "./util";
import { t } from "./i18n";

const grade = (pct: number) => (pct >= 90 ? "bad" : pct >= 80 ? "warn" : "good");
const KIND: Record<string, string> = { disk: "disk", part: "part", lvm: "LVM", crypt: "crypt", loop: "loop" };

function bar(pct: number): HTMLElement {
  return h("div", { class: `st-bar ${grade(pct)}`, title: `${pct.toFixed(1)}%` }, h("div", { class: "fill", style: `width:${Math.max(0, Math.min(100, pct)).toFixed(1)}%` }));
}

export function renderDiskDetail(container: HTMLElement, server: Server, ov: Overview, back: () => void): void {
  const stored = ov.sudo_servers.includes(server.id);
  let typed = "";
  let token = 0;

  const body = h("div", {});
  const sudoBox = h("div", {});
  const refresh = h("button", { class: "btn small", type: "button", onclick: () => void load() }, t("↻ 새로고침"));
  clear(container);
  container.append(
    h("div", { class: "st-head" },
      h("button", { class: "btn small ghost", type: "button", onclick: back }, t("← 서버 상태")),
      h("b", {}, t("💽 디스크")), h("span", { class: "muted" }, `  ${server.name} · ${server.user}@${server.host}`), h("span", { class: "spacer" }), refresh),
    sudoBox, body);

  const paintSudo = (r: DiskReport | null) => {
    sudoBox.replaceChildren();
    if (server.user === "root" || stored || typed) return;
    if (r && r.smart_state === "read") return;
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: t("sudo 비밀번호 (이번 조회에만 사용)"), onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") apply(); } }) as HTMLInputElement;
    const apply = () => { typed = pw.value; if (typed) void load(); };
    sudoBox.append(h("div", { class: "callout lg-sudo" },
      h("span", {}, t("디스크 건강 상태(SMART)는 관리자 권한이 있어야 읽을 수 있습니다. ")), pw,
      h("button", { class: "btn small", type: "button", onclick: apply }, t("적용")),
      h("span", { class: "muted" }, t(" 계정 관리에서 접속 계정의 비밀번호를 등록해 두면 다음부터 자동으로 읽습니다."))));
  };

  const paint = (r: DiskReport) => {
    const find = h("div", { class: "dk-finds" }, ...r.findings.map((f) =>
      h("div", { class: `dk-find ${f.level}` }, h("b", {}, `${{ bad: "✕", warn: "⚠", info: "ℹ", good: "✓" }[f.level]} ${f.title}`), h("div", { class: "muted" }, f.detail))));

    const tree = h("table", { class: "st-table dk-table" },
      h("thead", {}, h("tr", {}, ...[t("장치"), t("종류"), t("크기"), t("형식"), t("이름표"), t("마운트")].map((x) => h("th", {}, x)))),
      h("tbody", {}, ...r.devices.map((d) => h("tr", {},
        h("td", { class: "mono", style: `padding-left:${8 + d.depth * 18}px` }, `${d.depth ? "└ " : ""}${d.name}`, d.model ? h("span", { class: "muted" }, `  ${d.model}`) : null),
        h("td", {}, KIND[d.kind] ?? d.kind, d.depth === 0 && d.rotational !== null ? h("span", { class: "muted" }, d.rotational ? " · HDD" : " · SSD") : null),
        h("td", { class: "mono num" }, fmtBytes(d.size)), h("td", {}, d.fstype), h("td", {}, d.label),
        h("td", { class: "mono" }, d.mount, d.read_only && d.mount ? h("span", { class: "dk-ro" }, " RO") : null)))));

    const fs = h("table", { class: "st-table dk-table" },
      h("thead", {}, h("tr", {}, ...[t("마운트"), t("장치"), t("형식"), t("공간"), t("사용 / 전체"), t("inode")].map((x) => h("th", {}, x)))),
      h("tbody", {}, ...r.filesystems.map((f) => h("tr", {},
        h("td", { class: "mono" }, f.mount, f.read_only ? h("span", { class: "dk-ro" }, " RO") : null), h("td", { class: "mono muted" }, f.device), h("td", {}, f.fstype),
        h("td", { class: "dk-use" }, bar(f.pct), h("span", { class: `mono ${grade(f.pct)}` }, ` ${f.pct.toFixed(0)}%`)),
        h("td", { class: "mono num" }, `${fmtBytes(f.used)} / ${fmtBytes(f.total)}`),
        h("td", { class: "dk-use" }, ...(f.inode_pct === null ? [h("span", { class: "muted" }, "–")] : [bar(f.inode_pct), h("span", { class: `mono ${grade(f.inode_pct)}` }, ` ${f.inode_pct.toFixed(0)}%`)]))))));

    const smart = r.smart_state === "read" && r.smart.length
      ? h("table", { class: "st-table dk-table" },
        h("thead", {}, h("tr", {}, ...[t("디스크"), t("건강"), t("온도"), t("가동 시간"), t("재할당"), t("대기"), t("수명 사용")].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...r.smart.map((s) => h("tr", { title: s.note ?? "" },
          h("td", { class: "mono" }, s.device),
          h("td", { class: s.healthy === true ? "good" : s.healthy === false ? "bad" : "muted" }, s.healthy === true ? t("정상") : s.healthy === false ? t("실패") : s.note ? t("지원 안 함") : t("알 수 없음")),
          h("td", { class: "mono num" }, s.temp_c === null ? "–" : `${s.temp_c.toFixed(0)}°C`),
          h("td", { class: "mono num" }, s.power_on_hours === null ? "–" : t("{0}시간", s.power_on_hours.toLocaleString())),
          h("td", { class: `mono num ${s.reallocated ? "warn" : ""}` }, s.reallocated === null ? "–" : String(s.reallocated)),
          h("td", { class: `mono num ${s.pending ? "warn" : ""}` }, s.pending === null ? "–" : String(s.pending)),
          h("td", { class: "mono num" }, s.percent_used === null ? "–" : `${s.percent_used}%`)))))
      : null;
    const smartNote: string | null = r.smart_state === "read" ? (r.smart.length ? null : t("SMART 정보를 읽을 수 있는 디스크가 없습니다 (가상 디스크는 지원하지 않는 경우가 많습니다)."))
      : r.smart_state === "no_smartctl" ? t("이 서버에 smartctl 이 없어 건강 상태를 읽지 못했습니다. smartmontools 를 설치하면 볼 수 있습니다.")
      : r.smart_state === "wrong_password" ? (r.note ?? t("sudo 비밀번호가 맞지 않습니다."))
      : t("관리자 권한이 없어 SMART 건강 상태는 읽지 않았습니다.");

    body.replaceChildren(...[
      h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("요약")), find),
      h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("구조 (디스크 → 파티션 → 마운트)")), h("div", { class: "st-scroll" }, tree)),
      h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("용량")), h("div", { class: "st-scroll" }, fs),
        h("div", { class: "muted st-sub" }, t("inode 는 파일 하나마다 쓰는 번호표입니다. 공간이 남아도 inode 가 다 차면 새 파일을 만들 수 없습니다."))),
      r.raid.length ? h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("소프트웨어 RAID")), h("pre", { class: "dk-pre mono" }, r.raid.join("\n"))) : null,
      h("div", { class: "st-card" }, h("div", { class: "st-ct" }, t("건강 상태 (SMART)")), smart, smartNote ? h("div", { class: "muted st-sub" }, smartNote) : null)].filter((x) => x !== null) as HTMLElement[]);
  };

  async function load() {
    const my = ++token;
    refresh.disabled = true;
    body.replaceChildren(h("div", { class: "muted st-wait" }, t("서버에 연결해 읽는 중…")));
    try {
      const r = await api.serverDisks(server.id, typed || null);
      if (my !== token || !container.isConnected) return;
      paintSudo(r);
      paint(r);
    } catch (e) {
      if (my === token) body.replaceChildren(h("div", { class: "callout bad" }, t("디스크 정보를 읽지 못했습니다: {0}", errText(e))));
    } finally {
      if (my === token) refresh.disabled = false;
    }
  }
  paintSudo(null);
  void load();
}
