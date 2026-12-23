// The Linux | Windows switch on 서버 상태 and 계정·권한, and the Windows side of those two pages: the list of Windows
// servers on the left (the same entries as the Windows tab of the server list), what was read over WinRM on the right.
import type { Overview, RdpHost } from "./api";
import { clear, h } from "./util";
import { t } from "./i18n";
import { rdpEdit } from "./rdp";
import { createWinManage, type WinWhat } from "./winmanage";
import { createWinDisk } from "./windisk";
import { createWinFirewall } from "./winfirewall";

export type OsKind = "linux" | "windows";
/** The pages that have a Windows side. */
export type WinPage = WinWhat | "disks" | "firewall";

const KIND_KEY = "ess.osKind";
let kind: OsKind = (() => { try { return localStorage.getItem(KIND_KEY) === "windows" ? "windows" : "linux"; } catch { return "linux"; } })();
export const osKind = (): OsKind => kind;
export function setOsKind(k: OsKind) {
  kind = k;
  try { localStorage.setItem(KIND_KEY, k); } catch { /* kept for this run only */ }
}

/** The server picked on the Windows side; the same one on both pages. */
let picked: string | null = null;
/** What the caller does for these pages: reload the overview (an entry was edited) and draw the page again (switched). */
export interface OsHooks { reload: () => Promise<void>; repaint: () => void }
let reload: () => Promise<void> = async () => {};

/** Add or change a Windows entry; what was read with the old values is dropped and the page is drawn again. */
export function winEdit(x: RdpHost | undefined) {
  void rdpEdit(x, (_list, edited) => {
    if (edited) winForget(edited);
    void reload();
  });
}

const manage = createWinManage({ edit: (x) => winEdit(x) });
const disk = createWinDisk({ edit: (x) => winEdit(x) });
const firewall = createWinFirewall({ edit: (x) => winEdit(x) });

/** Open the Windows side on this server (used by the security report's shortcuts). */
export function chooseWinServer(id: string) { setOsKind("windows"); picked = id; }

/** The vault locked, or an entry changed elsewhere: what was read is dropped. */
export const winClear = () => { manage.clear(); disk.clear(); firewall.clear(); picked = null; };
export function winForget(id: string) { manage.forget(id); disk.forget(id); firewall.forget(id); }

/** A page that draws its own Windows side (보안 리포트) says how to reload after an entry is edited. */
export const useOsHooks = (hooks: OsHooks) => { reload = hooks.reload; };

export function osTabs(ov: Overview, change: () => void): HTMLElement {
  const tab = (k: OsKind, label: string, n: number) => h("button", {
    class: `kind-tab ${kind === k ? "on" : ""}`, type: "button", "data-os": k,
    onclick: () => { if (kind === k) return; setOsKind(k); change(); },
  }, label, h("span", { class: "kind-n" }, String(n)));
  return h("div", { class: "kind-tabs os-tabs" }, tab("linux", "Linux", ov.servers.length), tab("windows", "Windows", (ov.rdp ?? []).length));
}

function windowsSide(box: HTMLElement, ov: Overview, what: WinPage, title: string, change: () => void) {
  const view = what === "disks" ? disk : what === "firewall" ? firewall
    : { el: manage.el, show: (x: RdpHost | null) => manage.show(x, x ? what : null) };
  clear(box);
  const all = [...(ov.rdp ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  if (!all.some((x) => x.id === picked)) picked = all[0]?.id ?? null;
  const listEl = h("div", { class: "lg-servers" });
  const head = h("div", { class: "fw-head" });
  const main = h("div", { class: "lg-main win-main" }, head, view.el);
  box.append(h("div", { class: "lg" }, h("div", { class: "lg-side" }, h("div", { class: "lg-title" }, title), osTabs(ov, change), listEl), main));
  const paint = () => {
    clear(listEl);
    clear(head);
    for (const x of all) {
      listEl.append(h("button", { class: `lg-server ${picked === x.id ? "on" : ""}`, type: "button", "data-id": x.id, title: `${x.name}\n${x.user ? `${x.user}@` : ""}${x.host}`, onclick: () => { picked = x.id; paint(); } },
        h("div", { class: "name" }, `🪟 ${x.name}`),
        h("div", { class: "addr mono muted" }, x.user ? `${x.user}@${x.host}` : x.host)));
    }
    const x = all.find((s) => s.id === picked) ?? null;
    if (!x) {
      view.show(null);
      head.after(h("div", { class: "lg-pad" },
        h("p", { class: "muted" }, t("저장된 Windows 서버가 없습니다. 주소와 관리자 계정을 넣으면 설치 없이 읽어 옵니다.")),
        h("button", { class: "btn small primary", type: "button", onclick: () => winEdit(undefined) }, t("Windows 서버 추가"))));
      return;
    }
    head.append(h("div", { class: "fw-title" }, `${title} — ${x.name}`), h("span", { class: "spacer" }),
      h("button", { class: "btn small ghost", type: "button", onclick: () => winEdit(x) }, t("편집")));
    view.show(x);
  };
  paint();
}

/** Draw one of the two pages into `box`: the Linux page as it always was, with the switch added, or the Windows side. */
export function osPage(box: HTMLElement, ov: Overview, what: WinPage, title: string, linux: () => void, hooks: OsHooks) {
  // the member-only workspace has no saved Windows servers
  if (ov.workspace) { linux(); return; }
  reload = hooks.reload;
  if (kind === "windows") { windowsSide(box, ov, what, title, hooks.repaint); return; }
  linux();
  const tabs = osTabs(ov, hooks.repaint);
  const heading = box.querySelector(".lg-side > .lg-title");
  if (heading) heading.after(tabs);
  else (box.querySelector(".page") ?? box).prepend(tabs); // no servers yet: the page is one column
}
