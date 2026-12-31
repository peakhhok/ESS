// "방화벽" page: pick a server, see its firewall (ufw or firewalld) and change it with a form.
// Every change goes through the safe procedure of the backend (backup, new-login check, automatic
// undo on the server), so a wrong rule cannot lock the user out for good.

import { probeAdmin } from "./admin";
import { api, errText, type ChangeRecord, type FirewallStatus, type FwAction, type FwRule, type Overview } from "./api";
import { adminProblem } from "./sshd";
import { fetchTools } from "./workspace";
import { clear, copyText, fmtDateTime, h, toast } from "./util";
import { paintServerList } from "./serverlist";

import { t } from "./i18n";
import { needsInternet } from "./airgap";
import { waiting } from "./waiting";
const SAFE = t("바꾸기 전에 현재 상태를 백업하고, 바꾼 뒤 새로 접속해 보아 성공해야만 확정합니다. 실패하면 자동으로 되돌리고, 연결이 끊겨도 서버가 약 90초 뒤 스스로 되돌립니다.");

/** The confirmation sentence for adding a rule, written whole for each case so it reads naturally in either language. */
function ruleText(allow: boolean, port: string, src: string | null, onTop = false): string {
  if (allow) return src ? t("포트 {0} 로 {1} 에서 오는 연결만 허용하는 규칙을 추가합니다.", port, src) : t("포트 {0} 로 오는 모든 연결을 허용하는 규칙을 추가합니다.", port);
  return (src ? t("포트 {0} 로 {1} 에서 오는 연결을 차단하는 규칙을 추가합니다.", port, src) : t("포트 {0} 로 오는 모든 연결을 차단하는 규칙을 추가합니다.", port))
    + (src || onTop ? "" : t("\n\n⚠ 차단 규칙은 이미 허용한 규칙보다 뒤에 놓일 수 있어 효과가 없을 수 있습니다."));
}

/** The published container ports a "deny" of this port and protocol would be expected to close. */
function dockerHit(published: string[], port: string, proto: string): string[] {
  const [lo, hi] = port.split(/[-:]/).map(Number);
  return published.filter((x) => {
    const [n, p] = x.split("/");
    return Number(n) >= lo && Number(n) <= (hi ?? lo) && (proto === "any" || proto === p);
  });
}

const PRESETS: [string, string, "tcp" | "udp"][] = [
  [t("웹 HTTP 80"), "80", "tcp"], [t("웹 HTTPS 443"), "443", "tcp"], ["MySQL 3306", "3306", "tcp"],
  ["PostgreSQL 5432", "5432", "tcp"], ["Redis 6379", "6379", "tcp"], ["SSH 22", "22", "tcp"],
];

let chosen: string | null = null;

/** Open the page on this server (used by the security report's shortcuts). */
export function chooseFirewallServer(id: string) { chosen = id; }

const HIST_OUTCOME: Record<string, [string, string]> = {
  applied: ["ok", t("적용됨")], rolled_back: ["bad", t("되돌림")], auto_restore_pending: ["bad", t("확인 못 함")], not_applied: ["warn", t("바꾸지 않음")], error: ["bad", t("실패")],
};

const actionText = (a: string) => (/^allow/i.test(a) ? t("허용") : /^deny|^drop/i.test(a) ? t("차단") : /^reject/i.test(a) ? t("거부") : a);
const actionClass = (a: string) => (/^allow/i.test(a) ? "ok" : /^deny|^drop|^reject/i.test(a) ? "bad" : "");
const fromText = (f: string) => (f === "Anywhere" ? t("모든 곳") : f);
/** The "to" column: a rule with no port (a block of one source, for instance) applies to every port. */
const toText = (to: string) => (to === "Anywhere" ? t("모든 포트") : to);

/** One line of the ufw list as the user thinks of it: a rule, with its IPv4 and IPv6 copies together. */
interface RuleGroup { key: string; v4: FwRule | null; v6: FwRule | null }

function groupRules(rows: FwRule[]): RuleGroup[] {
  const v4 = rows.filter((r) => !r.v6), v6 = rows.filter((r) => r.v6);
  const separate = (): RuleGroup[] => [...v4.map((r) => ({ key: r.id, v4: r, v6: null })), ...v6.map((r) => ({ key: r.id, v4: null, v6: r }))];
  const same = (a: FwRule, b: FwRule) => a.to === b.to && a.action === b.action && a.from === b.from;
  const used = new Set<string>();
  const groups: RuleGroup[] = v4.map((r) => {
    const twin = v6.find((x) => !used.has(x.id) && same(r, x)) ?? null;
    if (twin) used.add(twin.id);
    return { key: r.id, v4: r, v6: twin };
  });
  // A rule that exists for IPv6 only keeps its place after the rule that came before it there.
  let prev: RuleGroup | null = null;
  for (const x of v6) {
    if (used.has(x.id)) { prev = groups.find((g) => g.v6 === x) ?? prev; continue; }
    const g: RuleGroup = { key: x.id, v4: null, v6: x };
    groups.splice(prev ? groups.indexOf(prev) + 1 : 0, 0, g);
    prev = g;
  }
  // Saving sends each family in the order shown: if IPv6 is already ordered differently on the server,
  // pairing would reorder it behind the person's back, so each rule gets its own row then.
  const shown6 = groups.map((g) => g.v6).filter((r): r is FwRule => r !== null);
  if (shown6.some((r, i) => r !== v6[i])) return separate();
  return groups;
}

export function renderFirewall(container: HTMLElement, ov: Overview) {
  clear(container);
  const servers = [...ov.servers].sort((a, b) => Number(a.jump_only) - Number(b.jump_only) || a.name.localeCompare(b.name));
  if (!servers.length) {
    container.append(h("div", { class: "page" }, h("h1", {}, t("🛡 방화벽")), h("div", { class: "sub" }, t("서버를 먼저 추가하세요."))));
    return;
  }
  const listEl = h("div", { class: "lg-servers" });
  const statusEl = h("div", { class: "fw-status" });
  const histEl = h("div", { class: "fw-hist" });
  const mainEl = h("div", { class: "lg-main fw-main" }, statusEl, histEl);
  container.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, t("🛡 방화벽")), listEl), mainEl));

  const paintList = () => {
    clear(listEl);
    paintServerList(listEl, servers, chosen, (s) => { chosen = s.id; paintList(); void openServer(s.id); }, paintList);
  };
  paintList();
  if (chosen && servers.some((s) => s.id === chosen)) void openServer(chosen);
  else statusEl.append(h("div", { class: "muted lg-pad" }, t("왼쪽에서 서버를 고르세요.")));

  /** The change history of one server (kept in the vault): what was changed from this app, when, and how it ended. */
  async function paintHistory(id: string) {
    let list: ChangeRecord[];
    try { list = await api.changeHistory(id); } catch { return; }
    if (chosen !== id) return;
    clear(histEl);
    const clearBtn = h("button", { class: "btn small ghost", type: "button", disabled: list.length === 0, onclick: async () => {
      if (!confirm(t("이 서버의 변경 기록을 모두 지웁니다. (서버의 실제 설정은 그대로입니다)\n\n계속할까요?"))) return;
      await api.clearChangeHistory(id); void paintHistory(id);
    } }, t("기록 지우기"));
    histEl.append(h("div", { class: "fw-head" }, h("div", { class: "fw-sec" }, t("변경 기록 {0}", list.length ? `(${list.length})` : "")), h("span", { class: "spacer" }), clearBtn));
    if (!list.length) {
      histEl.append(h("div", { class: "muted fw-empty" }, t("아직 기록이 없습니다. 이 앱에서 방화벽이나 SSH 설정을 바꾸면 여기에 남습니다.")));
    } else {
      const box = h("div", { class: "fw-rules fw-histlist" });
      for (const r of list) {
        const [cls, label] = HIST_OUTCOME[r.outcome] ?? ["", r.outcome];
        box.append(h("div", { class: "fw-hrow", title: r.detail },
          h("span", { class: "mono muted" }, fmtDateTime(r.at)),
          h("span", { class: "pill" }, r.kind === "firewall" ? t("🛡 방화벽") : r.kind === "ai" ? t("Claude Code 명령") : r.kind === "account" ? t("👤 계정") : r.kind === "sudo" ? t("🔑 sudo") : r.kind === "fix" ? t("🩹 보안 리포트") : r.kind === "password" ? t("🔄 비밀번호 회전") : "🔐 SSH"),
          h("span", { class: "fw-hsum" }, r.summary, r.detail ? h("div", { class: "muted fw-hdet" }, r.detail) : null),
          h("span", { class: `pill ${cls}` }, label)));
      }
      histEl.append(box);
    }
  }

  async function openServer(id: string, message: HTMLElement | null = null) {
    const server = servers.find((s) => s.id === id)!;
    void paintHistory(id);
    clear(statusEl);
    statusEl.append(waiting(t("서버에 연결해 방화벽 상태를 읽는 중…")));
    let st: FirewallStatus;
    try {
      await probeAdmin(server);
      st = await api.firewallStatus(id, null, false);
    } catch (e) {
      if (chosen !== id) return;
      statusEl.replaceChildren(h("div", { class: "callout bad lg-pad" }, t("서버에 연결하지 못했습니다: {0}", errText(e))));
      return;
    }
    if (chosen !== id) return;
    clear(statusEl);

    const problem = adminProblem(st.admin);
    if (problem) {
      statusEl.append(
        h("div", { class: "fw-title" }, t("{0} 의 방화벽", server.name)),
        h("div", { class: "callout warn" }, t("방화벽은 관리자 권한이 있어야 읽고 바꿀 수 있습니다. {0}", problem)));
      return;
    }

    let busy = false;
    let staged = false; // a new rule order is waiting for the save button
    const result = h("div", {});
    if (message) result.append(message);
    const say = (kind: "ok" | "warn" | "bad" | "muted", text: string) => h("div", { class: kind === "muted" ? "muted" : `callout ${kind === "ok" ? "" : kind}` }, text);

    /** Runs one change and then shows what happened and re-reads the firewall. */
    const apply = async (action: FwAction, ask: string) => {
      if (busy || !st.backend) return;
      if (staged && action.kind !== "reorder") { toast(t("먼저 순서 변경을 저장하거나 되돌리세요"), "err"); return; }
      if (!confirm(t("{0}\n\n{1}\n\n계속할까요?", ask, SAFE))) return;
      busy = true;
      statusEl.querySelectorAll("button").forEach((b) => ((b as HTMLButtonElement).disabled = true));
      result.replaceChildren(say("muted", t("적용하고 새로 접속해 확인하는 중… (최대 1~2분)")));
      try {
        const r = await api.firewallChange(id, st.backend, action, null, false);
        const head = { applied: t("✓ 적용했습니다"), not_applied: t("바꾸지 않았습니다"), rolled_back: t("원래대로 되돌렸습니다"), auto_restore_pending: t("확정하지 못했습니다") }[r.outcome];
        const msg = say(r.outcome === "applied" ? "ok" : r.outcome === "not_applied" ? "warn" : "bad", `${head} — ${r.detail}`);
        busy = false;
        void openServer(id, msg);
      } catch (e) {
        busy = false;
        void openServer(id, say("bad", errText(e)));
      }
    };

    const backendName = st.backend ?? "";
    // nftables / iptables have no on/off switch: "on" = incoming traffic nothing allows is blocked (policy drop), rules apply either way.
    const rawBased = st.backend === "nftables" || st.backend === "iptables";
    const blocksByDefault = (d: string | null) => d === "deny" || d === "reject" || d === "drop";
    // another tool writes the rules: what ESS put in would be gone the next time it applies its own
    const managed = rawBased ? st.manager : null;
    const sshNote = st.ssh_ports.length ? t("이 서버의 SSH 포트: {0}", st.ssh_ports.join(", ")) : "";
    const head = h("div", { class: "fw-head" },
      h("div", { class: "fw-title" }, t("{0} 의 방화벽", server.name), backendName ? h("span", { class: "muted" }, ` · ${backendName}`) : null),
      st.backend ? h("span", { class: `pill ${st.active ? "ok" : "warn"}` }, st.active ? t("켜짐") : t("꺼짐")) : null,
      st.backend && st.default_in ? h("span", { class: "muted" }, t("들어오는 연결 기본: {0}", blocksByDefault(st.default_in) ? t("차단 (허용한 것만 통과)") : st.default_in === "allow" || st.default_in === "accept" ? t("허용 (차단한 것만 막힘)") : st.default_in)) : null,
      h("span", { class: "spacer" }),
      st.backend && !managed ? h("button", { class: `btn small ${st.active ? "" : "primary"}`, type: "button", onclick: () => void apply(st.active ? { kind: "disable" } : { kind: "enable" },
        st.active ? (rawBased ? t("{0} 의 들어오는 연결 기본을 '허용'으로 바꿉니다. 규칙은 그대로 두며, 막는 규칙이 있다면 그것만 적용됩니다.", backendName) : t("{0} 방화벽을 끕니다. 모든 포트가 열린 상태가 됩니다.", backendName)) : t("{0} 방화벽을 켭니다. 켜기 전에 이 서버의 SSH 포트({1})를 먼저 허용하고, 허용하지 않은 들어오는 연결은 막힙니다.", backendName, st.ssh_ports.join(", ") || "?")) }, st.active ? t("끄기") : t("켜기")) : null);
    statusEl.append(head);
    if (sshNote) statusEl.append(h("div", { class: "muted", style: "font-size:12px" }, `${sshNote}${st.active ? t(" — 이 포트의 허용 규칙을 지우면 접속이 막힐 수 있습니다.") : t(" — 켤 때 자동으로 허용됩니다.")}`));
    if (managed) {
      statusEl.append(h("div", { class: "callout warn" }, t("이 서버의 방화벽 규칙은 {0} 쪽에 있습니다. 여기서 바꾸면 적용되지 않거나 다시 사라질 수 있어 ESS 는 읽기만 합니다. 설정은 {0} 에서 바꾸세요.", managed)));
    } else if (rawBased && st.backend !== "ufw" && !st.active) {
      statusEl.append(h("div", { class: "muted", style: "font-size:12px" }, t("이 서버는 {0} 를 직접 쓰고 있으며 들어오는 연결 기본이 '허용'입니다. 지금은 아래에 '차단' 규칙이 있을 때 그것만 적용됩니다. '켜기'를 누르면 SSH 포트와 기본 통신(이미 맺은 연결·loopback·ping·DHCP)을 먼저 허용한 뒤 기본을 '차단'으로 바꿉니다. 새 규칙은 목록 맨 위에 놓여 먼저 적용됩니다.", backendName)));
    }
    if (st.docker_ports.length) statusEl.append(h("div", { class: "callout warn", "data-docker": "1" }, t("Docker 로 연 포트({0})는 방화벽 규칙으로 막히지 않습니다.", st.docker_ports.join(", "))));
    statusEl.append(result);

    if (!st.backend) {
      statusEl.append(h("div", { class: "callout" }, st.note ?? t("방화벽 프로그램을 찾지 못했습니다.")));
      if (st.raw) {
        statusEl.append(h("div", { class: "fw-raw-h" },
          h("b", {}, t("서버의 규칙 (읽기 전용)")),
          st.default_in ? h("span", { class: "muted" }, t("들어오는 연결 기본: {0}", st.default_in)) : null,
          h("span", { class: "spacer" }),
          h("button", { class: "btn small", type: "button", onclick: () => { void copyText(st.raw ?? ""); toast(t("복사했습니다")); } }, t("복사"))),
          h("pre", { class: "fw-raw" }, st.raw));
      }
      statusEl.append(installBox(id, (m) => void openServer(id, m)));
      return;
    }

    // ---- rules ----
    const rows = st.rules;
    const table = h("div", { class: "fw-rules" });
    const remove = (r: FwRule) => {
      // ufw lists every rule twice (IPv4 and IPv6): delete the twin together with it.
      const twins = st.backend === "ufw" || st.backend === "iptables" ? rows.filter((x) => x.to === r.to && x.action === r.action && x.from === r.from) : [r];
      const items = twins.map((x) => ({ id: x.id, expect: x.text }));
      const isSsh = /^allow/i.test(r.action) && st.ssh_ports.some((p) => r.to === `${p}` || r.to.startsWith(`${p}/`));
      void apply({ kind: "delete", items }, t("규칙 '{0} {1} {2}'을(를) 지웁니다.{3}{4}", r.to, actionText(r.action), fromText(r.from), twins.length > 1 ? t(" (IPv4·IPv6 항목을 함께)") : "", isSsh ? t("\n\n⚠ 이 서버의 SSH 포트 허용 규칙입니다. 지우면 접속이 막힐 수 있습니다(바꾼 뒤 확인에 실패하면 자동으로 되돌립니다).") : ""));
    };
    // ufw, iptables and nftables check their rules from the top and the first one that matches wins.
    const ordered = rows.length > 0 && (st.backend === "ufw" ? st.active : rawBased && !managed);
    if (!st.active && !rawBased) table.append(h("div", { class: "muted fw-empty" }, st.backend === "ufw" ? t("방화벽이 꺼져 있어서 지금은 규칙이 적용되지 않습니다. 켜면 허용한 포트만 열립니다.") : t("방화벽이 꺼져 있습니다. 먼저 켜세요.")));
    else if (!rows.length) table.append(h("div", { class: "muted fw-empty" }, t("규칙이 없습니다.")));
    else if (ordered) {
      // the order is the priority
      const groups = groupRules(rows);
      const twoFamilies = rows.some((r) => r.v6);
      let order = [...groups];
      // what would be sent: the order within each family
      const sent = (list: RuleGroup[]) => `${list.map((g) => g.v4?.id ?? "").filter(Boolean).join()}|${list.map((g) => g.v6?.id ?? "").filter(Boolean).join()}`;
      const initial = sent(groups);
      const bar = h("div", {});
      const dirty = () => sent(order) !== initial;
      const move = (i: number, to: number) => {
        if (to < 0 || to >= order.length || to === i) return;
        const [g] = order.splice(i, 1);
        order.splice(to, 0, g);
        paint();
      };
      const head = (g: RuleGroup) => (g.v4 ?? g.v6)!;
      /** Would the new order let a block rule catch the SSH port before the rule that allows it? */
      const sshWarning = (): string => {
        for (const p of st.ssh_ports) {
          const hits = (g: RuleGroup) => { const r = head(g); return r.to === `${p}` || r.to === `${p}/tcp`; };
          const allowAt = order.findIndex((g) => hits(g) && /^allow/i.test(head(g).action));
          const blockAt = order.findIndex((g) => /^(deny|reject)/i.test(head(g).action) && (hits(g) || head(g).to === "Anywhere"));
          if (blockAt >= 0 && (allowAt < 0 || blockAt < allowAt) && head(order[blockAt]).from === "Anywhere") return t("\n\n⚠ SSH 포트({0})를 막는 규칙이 허용 규칙보다 위에 있습니다. 접속이 막힐 수 있습니다(바꾼 뒤 확인에 실패하면 자동으로 되돌립니다).", p);
        }
        return "";
      };
      /** An allow rule put above the jump into a ban tool (fail2ban …) lets banned addresses through. */
      const banWarning = (): string => {
        const ban = (g: RuleGroup) => /^→ (f2b|fail2ban|sshguard|crowdsec)/i.test(head(g).action);
        const allowsAbove = (list: RuleGroup[], b: RuleGroup) => list.slice(0, list.indexOf(b)).filter((g) => /^allow/i.test(head(g).action));
        for (const b of order.filter(ban)) {
          const before = allowsAbove(groups, b);
          if (allowsAbove(order, b).some((g) => !before.includes(g))) return t("\n\n⚠ 차단 도구({0})로 넘기는 규칙보다 위로 올라간 허용 규칙이 있습니다. 그 포트에는 차단 목록이 적용되지 않습니다.", head(b).action.slice(2));
        }
        return "";
      };
      const save = () => {
        const list = (pick: (g: RuleGroup) => FwRule | null) => order.map(pick).filter((r): r is FwRule => r !== null).map((r) => ({ id: r.id, expect: r.text }));
        const summary = order.map((g, i) => `${i + 1}. ${toText(head(g).to)} ${actionText(head(g).action)} ${fromText(head(g).from)}`).join("\n");
        void apply({ kind: "reorder", v4: list((g) => g.v4), v6: list((g) => g.v6) }, t("규칙 순서를 바꿉니다. 위에 있을수록 먼저 검사합니다.\n\n{0}{1}", summary, sshWarning() + banWarning()));
      };
      const paintBar = () => {
        clear(bar);
        if (!dirty()) return;
        bar.append(h("div", { class: "callout fw-dirty" },
          h("span", {}, t("순서를 바꿨습니다. 아직 서버에는 적용되지 않았습니다.")), h("span", { class: "spacer" }),
          h("button", { class: "btn small ghost", type: "button", onclick: () => { order = [...groups]; paint(); } }, t("되돌리기")),
          h("button", { class: "btn small primary", type: "button", onclick: save }, t("변경 저장"))));
      };
      const paint = () => {
        staged = dirty();
        clear(table);
        table.append(h("div", { class: "fw-row fw-ord fw-th" }, h("span", {}), h("span", {}, "#"), h("span", {}, t("대상 (포트)")), h("span", {}, t("동작")), h("span", {}, t("출발지")), h("span", {})));
        order.forEach((g, i) => {
          const r = head(g);
          const grip = h("span", { class: "fw-grip", title: t("끌어서 순서 바꾸기") }, "⠿");
          const row = h("div", { class: "fw-row fw-ord", "data-k": g.key },
            grip, h("span", { class: "muted mono" }, String(i + 1)),
            h("span", { class: "mono" }, toText(r.to), !twoFamilies ? null : !g.v4 ? h("span", { class: "pill", style: "margin-left:6px" }, t("IPv6 전용")) : !g.v6 ? h("span", { class: "pill", style: "margin-left:6px" }, t("IPv4 전용")) : null),
            h("span", { class: `fw-act ${actionClass(r.action)}` }, actionText(r.action)),
            h("span", { class: "mono" }, fromText(r.from)),
            h("span", { class: "fw-btns" },
              h("button", { class: "btn small ghost", type: "button", title: t("위로"), disabled: i === 0, onclick: () => move(i, i - 1) }, "▲"),
              h("button", { class: "btn small ghost", type: "button", title: t("아래로"), disabled: i === order.length - 1, onclick: () => move(i, i + 1) }, "▼"),
              h("button", { class: "btn small ghost danger", type: "button", title: t("이 규칙 지우기"), disabled: dirty(), onclick: () => remove(r) }, "🗑")));
          grip.addEventListener("pointerdown", (ev) => startDrag(ev as PointerEvent, row, g));
          table.append(row);
        });
        paintBar();
      };
      /** Drag a row with the pointer (HTML5 drag-and-drop is not available inside the app window). */
      const startDrag = (ev: PointerEvent, row: HTMLElement, g: RuleGroup) => {
        if (ev.button !== 0 || busy) return;
        ev.preventDefault();
        const rowsEl = () => [...table.querySelectorAll<HTMLElement>(".fw-row.fw-ord:not(.fw-th)")];
        const startY = ev.clientY;
        row.classList.add("fw-lift");
        const target = (y: number) => { let at = 0; for (const x of rowsEl()) { if (x === row) continue; const r = x.getBoundingClientRect(); if (y > r.top + r.height / 2) at++; } return at; };
        const mv = (e: PointerEvent) => {
          row.style.transform = `translateY(${e.clientY - startY}px)`;
          const list = rowsEl().filter((x) => x !== row);
          list.forEach((x) => x.classList.remove("fw-drop-before", "fw-drop-after"));
          const at = target(e.clientY);
          if (at < list.length) list[at].classList.add("fw-drop-before"); else list[list.length - 1]?.classList.add("fw-drop-after");
        };
        const up = (e: PointerEvent) => {
          window.removeEventListener("pointermove", mv); window.removeEventListener("pointerup", up); window.removeEventListener("pointercancel", up);
          const at = target(e.clientY);
          row.classList.remove("fw-lift"); row.style.transform = "";
          if (e.type === "pointerup") { move(order.indexOf(g), at); } else paint();
        };
        window.addEventListener("pointermove", mv); window.addEventListener("pointerup", up); window.addEventListener("pointercancel", up);
      };
      paint();
      statusEl.append(table, bar);
    } else {
      table.append(h("div", { class: "fw-row fw-th" }, h("span", {}, t("대상 (포트)")), h("span", {}, t("동작")), h("span", {}, t("출발지")), h("span", {})));
      for (const r of rows) {
        table.append(h("div", { class: "fw-row" },
          h("span", { class: "mono" }, toText(r.to), r.v6 ? h("span", { class: "pill", style: "margin-left:6px" }, "IPv6") : null),
          h("span", { class: `fw-act ${actionClass(r.action)}` }, actionText(r.action)),
          h("span", { class: "mono" }, fromText(r.from)),
          managed ? h("span", {}) : h("button", { class: "btn small ghost danger", type: "button", title: t("이 규칙 지우기"), onclick: () => void remove(r) }, "🗑")));
      }
    }
    if (!ordered) statusEl.append(table);

    // ---- add a rule ----
    if (!managed && (st.backend === "ufw" || rawBased || st.active)) {
      const verb = h("select", {}, h("option", { value: "allow" }, t("허용")), h("option", { value: "deny" }, t("차단"))) as HTMLSelectElement;
      const port = h("input", { type: "text", placeholder: t("포트 (80 또는 6000-6007)"), spellcheck: false, style: "width:200px" }) as HTMLInputElement;
      const proto = h("select", {}, h("option", { value: "any" }, t("TCP·UDP 모두")), h("option", { value: "tcp" }, "TCP"), h("option", { value: "udp" }, "UDP")) as HTMLSelectElement;
      const from = h("input", { type: "text", placeholder: t("출발지 (비우면 모든 곳 · 예: 192.168.0.0/24)"), spellcheck: false, style: "width:300px" }) as HTMLInputElement;
      const go = () => {
        const p = port.value.trim();
        if (!p) { toast(t("포트를 입력하세요"), "err"); return; }
        if (/[-:]/.test(p) && proto.value === "any") { toast(t("포트 범위는 TCP 또는 UDP 를 골라야 합니다"), "err"); return; }
        const src = from.value.trim() || null;
        const past = verb.value === "deny" ? dockerHit(st.docker_ports, p, proto.value) : [];
        const dockerNote = past.length ? "\n\n" + t("⚠ {0} 은 Docker 로 연 포트라 이 규칙으로 막히지 않습니다.", past.join(", ")) : "";
        void apply({ kind: verb.value as "allow" | "deny", port: p, proto: proto.value as "tcp" | "udp" | "any", from: src },
          ruleText(verb.value === "allow", p + (proto.value === "any" ? "" : "/" + proto.value), src, rawBased) + dockerNote);
      };
      for (const el of [port, from]) el.addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") go(); });
      statusEl.append(h("div", { class: "fw-add" },
        h("div", { class: "fw-sec" }, t("규칙 추가")),
        h("div", { class: "lg-bar" }, verb, port, proto, from, h("button", { class: "btn primary small", type: "button", onclick: go }, t("추가"))),
        h("div", { class: "lg-chips" }, h("span", { class: "muted" }, t("자주 쓰는 포트:")),
          ...PRESETS.map(([label, p, pr]) => h("button", { class: "pill lg-chip", type: "button", onclick: () => { port.value = p; proto.value = pr; port.focus(); } }, label)))));
    }
    if (rawBased && st.raw) {
      const raw = st.raw;
      statusEl.append(h("details", { class: "fw-rawbox" },
        h("summary", {}, t("서버가 출력한 원본 보기 (nft list ruleset / iptables -S)")),
        h("div", { class: "fw-raw-h" }, h("span", { class: "spacer" }), h("button", { class: "btn small", type: "button", onclick: () => { void copyText(raw); toast(t("복사했습니다")); } }, t("복사"))),
        h("pre", { class: "fw-raw" }, raw)));
    }
    statusEl.append(h("div", { class: "muted", style: "font-size:12px;margin-top:6px" }, t("안전 장치: {0}", SAFE)));
  }
}

/** When neither ufw nor firewalld is there: offer to install ufw with the server's package manager. */
function installBox(id: string, done: (m: HTMLElement) => void): HTMLElement {
  const box = h("div", { class: "callout lg-sudo" }, h("span", { class: "muted" }, t("설치 가능 여부를 확인하는 중…")));
  void fetchTools(id).then((info) => {
    if (!info.pm) { box.replaceChildren(h("span", { class: "muted" }, t("이 서버의 패키지 관리자를 알 수 없어 여기서 설치할 수 없습니다. 직접 설치한 뒤 새로고침하세요."))); return; }
    const pm = info.pm;
    box.replaceChildren(
      h("span", {}, t("{0} 로 ufw(간편 방화벽)를 설치할 수 있습니다. 설치만 하며, 켜기 전에는 아무것도 막지 않습니다. ", pm)),
      needsInternet(h("button", { class: "btn small primary", type: "button", onclick: async () => {
        if (!confirm(t("'{0}' 으로 ufw 를 설치합니다. (관리자 권한 필요)\n\n계속할까요?", pm))) return;
        box.replaceChildren(h("span", { class: "muted" }, t("설치하는 중… (최대 몇 분)")));
        try {
          const r = await api.installTools(id, pm, ["ufw"], ["ufw"], null, false);
          done(h("div", { class: r.ok ? "callout" : "callout bad" }, r.ok ? t("✓ ufw 를 설치했습니다. 아래에서 '켜기'를 누르면 방화벽이 시작됩니다.") : t("설치하지 못했습니다: {0}", r.detail)));
        } catch (e) { done(h("div", { class: "callout bad" }, errText(e))); }
      } }, t("ufw 설치"))));
  }).catch(() => box.replaceChildren(h("span", { class: "muted" }, t("서버 환경을 확인하지 못했습니다."))));
  return box;
}

