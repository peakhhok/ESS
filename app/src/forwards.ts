import { api, errText, type Forward, type ForwardStatus, type Server } from "./api";
import { field, h, modal, toast, type MenuCustom } from "./util";
import { t } from "./i18n";

/**
 * Port forwarding (like `ssh -L`) in the server's right-click menu: a collapsible "포트 포워딩" entry
 * with the server's saved forwards, an on/off switch and the live state of each, and a button that
 * opens the small add/edit dialog. Only the definitions are saved (in the vault); switching on is
 * explicit and lasts until it is switched off, the vault locks, the app quits or the connection drops.
 */

const HOST_RE = /^[A-Za-z0-9._-]+$/;
const POLL_MS = 1500;

const arrow = (f: Forward) => `127.0.0.1:${f.local_port} → ${f.dest_host.includes(":") ? `[${f.dest_host}]` : f.dest_host}:${f.dest_port}`;

function parsePort(text: string): number | null {
  const s = text.trim();
  if (!/^\d{1,5}$/.test(s)) return null;
  const n = Number(s);
  return n >= 1 && n <= 65535 ? n : null;
}

/** Check what was typed. Returns the sentence to show, or null when it is fine. */
function problem(f: { name: string; local: string; host: string; dest: string }, others: Forward[], editing: Forward | undefined): string | null {
  if (!f.name.trim()) return t("이름을 입력하세요.");
  if (f.name.trim().length > 40) return t("이름은 40자까지 쓸 수 있습니다.");
  const local = parsePort(f.local);
  if (local === null) return t("출발지 포트는 1~65535 사이의 숫자여야 합니다.");
  const clash = others.find((o) => o.local_port === local && o.id !== editing?.id);
  if (clash) return t("출발지 포트 {0}는 이미 '{1}' 포워딩이 쓰고 있습니다. 다른 번호를 고르세요.", local, clash.name);
  const host = f.host.trim();
  if (!host) return t("목적지 주소를 입력하세요.");
  if (host.length > 253) return t("목적지 주소가 너무 깁니다.");
  if (!(host.includes(":") ? /^[0-9A-Fa-f:.]+$/.test(host) : HOST_RE.test(host))) {
    return t("목적지 주소에는 영문, 숫자, 점(.), 하이픈(-), 밑줄(_)만 쓸 수 있습니다. (IPv6 는 콜론(:)도 가능)");
  }
  if (parsePort(f.dest) === null) return t("목적지 포트는 1~65535 사이의 숫자여야 합니다.");
  return null;
}

/** The add / change dialog. Resolves true when something was saved. */
export async function forwardDialog(server: Server, existing: Forward | undefined, others: Forward[]): Promise<boolean> {
  const name = h("input", { type: "text", maxLength: 40, value: existing?.name ?? "", placeholder: t("예: 운영 DB") }) as HTMLInputElement;
  const local = h("input", { type: "number", min: "1", max: "65535", value: existing ? String(existing.local_port) : "", placeholder: "15432" }) as HTMLInputElement;
  const host = h("input", { type: "text", maxLength: 253, value: existing?.dest_host ?? "127.0.0.1", autocomplete: "off" }) as HTMLInputElement;
  const dest = h("input", { type: "number", min: "1", max: "65535", value: existing ? String(existing.dest_port) : "", placeholder: "5432" }) as HTMLInputElement;
  const low = h("div", { class: "ssh-msg warn", hidden: true }, t("1024 미만 번호는 관리자 권한이 필요하거나 다른 프로그램이 이미 쓰고 있을 수 있습니다."));
  const err = h("div", { class: "ssh-msg bad", hidden: true });
  const showLow = () => { const p = parsePort(local.value); low.hidden = !(p !== null && p < 1024); };
  local.addEventListener("input", showLow);
  showLow();
  const body = h("div", {},
    field(t("이름"), name),
    h("div", { class: "row" },
      field(t("출발지 포트"), local, t("이 PC 의 127.0.0.1 에서만 열리므로 이 PC 안의 프로그램만 쓸 수 있습니다.")),
      field(t("목적지 포트"), dest)),
    low,
    field(t("목적지 주소"), host, t("서버에서 본 주소입니다. 서버 자신이면 127.0.0.1 입니다.")),
    err);
  for (const el of [name, local, host, dest]) el.addEventListener("keydown", (e) => e.stopPropagation());
  let saved = false;
  await modal(existing ? t("포트 포워딩 고치기 · {0}", server.name) : t("포트 포워딩 추가 · {0}", server.name), body, [
    { label: t("취소"), kind: "ghost" },
    { label: existing ? t("저장") : t("추가"), kind: "primary", run: async () => {
      const bad = problem({ name: name.value, local: local.value, host: host.value, dest: dest.value }, others, existing);
      if (bad) { err.textContent = bad; err.hidden = false; return false; }
      try {
        await api.forwardSave(server.id, existing?.id ?? null, {
          name: name.value.trim(), local_port: parsePort(local.value)!, dest_host: host.value.trim(), dest_port: parsePort(dest.value)!,
        });
        saved = true;
      } catch (e) { err.textContent = errText(e); err.hidden = false; return false; }
    } },
  ]);
  return saved;
}

/** Collapsed "포트 포워딩" entry for the server and tab context menus. */
export function forwardsEntry(server: Server): MenuCustom {
  return {
    custom: ({ fit, close }) => {
      let open = false;
      let loaded = false;
      /** The saved list has been read (until then there is nothing to draw). */
      let ready = false;
      let list: Forward[] = [];
      let states = new Map<string, ForwardStatus>();
      /** Forwards being switched on / off by a click right now. */
      const busy = new Map<string, "on" | "off">();
      /** The last failure of a switch-on, shown on its row until the next action. */
      const failed = new Map<string, string>();
      let timer = 0;

      const hint = h("span", { class: "ctx-hint" }, "▸");
      const toggle = h("button", { class: "ctx-item ssh-toggle", type: "button", "aria-expanded": "false" },
        h("span", { class: "ctx-label" }, t("🔀 포트 포워딩")), hint);
      const body = h("div", { class: "ssh-body" });
      body.hidden = true;
      const root = h("div", { class: "ssh-panel" }, toggle, body);

      const say = (kind: "muted" | "ok" | "warn" | "bad", text: string) => h("div", { class: `ssh-msg ${kind}` }, text);

      const setOpen = (v: boolean) => {
        open = v;
        body.hidden = !v;
        toggle.setAttribute("aria-expanded", String(v));
        hint.textContent = v ? "▾" : "▸";
        if (v && !loaded) { loaded = true; void load(); }
        if (v) startPolling(); else stopPolling();
        fit();
      };
      toggle.addEventListener("click", () => setOpen(!open));

      function stopPolling() { if (timer) { window.clearInterval(timer); timer = 0; } }
      function startPolling() {
        if (timer) return;
        timer = window.setInterval(() => {
          // The menu is gone (closed or re-opened): stop asking.
          if (!root.isConnected) { stopPolling(); return; }
          void refresh();
        }, POLL_MS);
      }

      async function refresh() {
        try {
          const all = await api.forwardStates();
          states = new Map(all.filter((s) => s.server_id === server.id).map((s) => [s.forward_id, s]));
          render();
        } catch { /* locked or gone: the next menu shows it */ }
      }

      async function load() {
        body.replaceChildren(say("muted", t("읽는 중…")));
        fit();
        try {
          list = await api.forwardList(server.id);
          ready = true;
          await refresh();
        } catch (e) {
          body.replaceChildren(say("bad", errText(e)));
          fit();
        }
      }

      async function switchOn(f: Forward) {
        busy.set(f.id, "on");
        failed.delete(f.id);
        render();
        try {
          await api.forwardStart(server.id, f.id);
        } catch (e) {
          failed.set(f.id, errText(e));
        }
        busy.delete(f.id);
        await refresh();
      }

      async function switchOff(f: Forward) {
        busy.set(f.id, "off");
        failed.delete(f.id);
        render();
        try { await api.forwardStop(f.id); } catch (e) { failed.set(f.id, errText(e)); }
        busy.delete(f.id);
        await refresh();
      }

      async function edit(f: Forward | undefined) {
        const others = list;
        close();
        if (await forwardDialog(server, f, others)) toast(t("저장했습니다"));
      }

      async function remove(f: Forward) {
        if (!confirm(t("'{0}' 포워딩을 지울까요?", f.name))) return;
        try {
          await api.forwardDelete(server.id, f.id);
          list = list.filter((x) => x.id !== f.id);
          states.delete(f.id);
          render();
        } catch (e) { toast(errText(e), "err"); }
      }

      function row(f: Forward): HTMLElement {
        const st = states.get(f.id);
        const turning = busy.get(f.id) ?? (st?.state === "starting" ? "on" : undefined);
        const running = st?.state === "running";
        const box = h("input", { type: "checkbox", disabled: !!turning }) as HTMLInputElement;
        box.checked = turning ? turning === "on" : running;
        box.addEventListener("change", () => { if (box.checked) void switchOn(f); else void switchOff(f); });
        const pill = turning ? h("span", { class: "pill" }, turning === "on" ? t("연결 중…") : t("끄는 중…"))
          : running ? h("span", { class: "pill ok" }, (st?.active ?? 0) > 0 ? t("켜짐 · 연결 {0}", st?.active ?? 0) : t("켜짐"))
          : st?.state === "dropped" ? h("span", { class: "pill bad" }, t("끊김"))
          : h("span", { class: "pill" }, t("꺼짐"));
        const top = h("div", { class: "fwd-top" },
          h("label", { class: "ssh-check fwd-name", title: turning ? "" : running ? t("끄려면 누르세요") : t("켜려면 누르세요") }, box, h("b", {}, f.name)),
          pill,
          h("button", { class: "ctx-secondary fwd-btn edit", type: "button", title: t("고치기"), "aria-label": t("고치기"), disabled: running || !!turning, onclick: () => void edit(f) }, "✎"),
          h("button", { class: "ctx-secondary fwd-btn", type: "button", title: t("지우기"), "aria-label": t("지우기"), disabled: !!turning, onclick: () => void remove(f) }, "✕"));
        const line = h("div", { class: "fwd-addr mono", title: t("이 PC 의 127.0.0.1:{0} → (SSH 터널) → 서버에서 본 {1}:{2}", f.local_port, f.dest_host, f.dest_port) }, arrow(f));
        const row = h("div", { class: "ssh-row fwd-row" }, top, line);
        const why = failed.get(f.id);
        if (why) row.append(say("bad", why));
        else if (st?.state === "dropped") row.append(say("bad", st.detail || t("서버와의 연결이 끊어졌습니다.")));
        else if (st?.last_error) row.append(say("warn", st.last_error));
        return row;
      }

      let lastSig = "";
      function render() {
        if (!open || !ready) return;
        // Polling must not rebuild an unchanged list (it would drop keyboard focus every second).
        const sig = JSON.stringify([list, [...states], [...busy], [...failed]]);
        if (sig === lastSig) return;
        lastSig = sig;
        const rows = list.length
          ? h("div", { class: "ssh-list" }, ...list.map(row))
          : say("muted", t("저장된 포워딩이 없습니다. '추가…'로 만드세요."));
        body.replaceChildren(
          h("div", { class: "muted", style: "font-size:11px;margin-bottom:6px" },
            t("이 PC 의 127.0.0.1 포트로 들어온 연결을 이 서버를 거쳐 목적지로 보냅니다(ssh -L). 켜 둔 동안만 열리고, 볼트를 잠그거나 앱을 끄면 닫힙니다.")),
          rows,
          h("div", { class: "ssh-foot" },
            h("button", { class: "btn small primary", type: "button", onclick: () => void edit(undefined) }, t("추가…"))));
        fit();
      }

      return root;
    },
  };
}
