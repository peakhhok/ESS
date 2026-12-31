// 디스크 관리 of a Windows server: volumes, physical disks and a walk through the folders (owner, access, size),
// read over WinRM with the account saved for the entry. Reading only, like the Linux page.
import { api, errText, type RdpHost, type WinError, type WinFolder, type WinFolderEntry, type WinVolumes } from "./api";
import { clear, fmtDateTime, h, drawInParts } from "./util";
import { fmtBytes } from "./transfers";
import { winFailure } from "./winmanage";
import { t } from "./i18n";
import { waiting } from "./waiting";

interface Entry {
  busy: boolean;
  error?: WinError;
  data?: WinVolumes;
  /** The folder shown, and what was read of it. */
  path: string;
  folder?: WinFolder;
  folderError?: string;
  reading?: boolean;
  /** A size calculation is running (one at a time per server). */
  sizing?: boolean;
  /** Folders already measured (read again by 새로 고침). */
  measured: Map<string, WinFolder>;
  sort: "name" | "size" | "modified";
}

const join = (dir: string, name: string) => (dir.endsWith("\\") ? dir + name : `${dir}\\${name}`);
const parent = (dir: string) => {
  const cut = dir.replace(/\\$/, "").lastIndexOf("\\");
  return cut < 0 ? dir : cut <= 2 ? `${dir.slice(0, 2)}\\` : dir.slice(0, cut);
};

/** The rights Windows prints, in a few words. The full text stays in the list that opens under the row. */
function rights(text: string): string {
  if (/FullControl|268435456/.test(text)) return t("모든 권한");
  if (/Modify|-536805376/.test(text)) return t("수정");
  if (/Write|CreateFiles|AppendData/.test(text)) return t("쓰기");
  if (/ReadAndExecute|-1610612736/.test(text)) return t("읽기·실행");
  if (/Read/.test(text)) return t("읽기");
  return t("기타");
}

/** "BUILTIN\Administrators 모든 권한 · BUILTIN\Users 읽기·실행", one entry per account. */
function summary(access: string[]): string {
  const seen = new Map<string, string>();
  for (const line of access) {
    const at = line.indexOf(": ");
    const who = line.slice(0, at), what = line.slice(at + 2);
    const short = who.split("\\").pop() ?? who;
    if (!seen.has(short)) seen.set(short, rights(what));
  }
  return [...seen].slice(0, 3).map(([who, what]) => `${who} ${what}`).join(" · ") + (seen.size > 3 ? ` +${seen.size - 3}` : "");
}

export function createWinDisk(hooks: { edit: (x: RdpHost) => void }) {
  const el = h("div", { class: "wm wd hidden" });
  const seen = new Map<string, Entry>();
  let current: RdpHost | null = null;
  let generation = 0;

  async function load(x: RdpHost) {
    let e = seen.get(x.id);
    if (e?.busy) return;
    const mine = generation;
    e = { path: "", sort: "name", ...e, measured: new Map(), busy: true, error: undefined };
    seen.set(x.id, e);
    paint();
    try {
      const a = await api.winVolumes(x.id);
      if (mine !== generation || seen.get(x.id) !== e) return;
      e.data = a.data;
      e.error = a.error;
    } catch (err) {
      e.error = { kind: "other", message: errText(err) };
    }
    e.busy = false;
    paint();
    const first = e.data?.volumes?.[0];
    if (!e.error && first) void open(x, e.path || `${first.id}\\`);
  }

  async function open(x: RdpHost, path: string) {
    const e = seen.get(x.id);
    if (!e || e.reading) return;
    const mine = generation;
    e.folderError = undefined;
    const kept = e.measured.get(path);
    if (kept) { e.folder = kept; e.path = kept.path; e.sort = "size"; paint(); return; }
    e.reading = true;
    paint();
    let folder: WinFolder | undefined, error: string | undefined;
    try {
      const a = await api.winFolder(x.id, path, false);
      folder = a.data;
      error = a.error?.message;
    } catch (err) { error = errText(err); }
    if (mine !== generation || seen.get(x.id) !== e) return;
    e.reading = false;
    if (folder) { e.folder = folder; e.path = folder.path; e.sort = "name"; }
    else e.folderError = `${path} — ${error ?? ""}`;
    paint();
    if (folder) void measure(x);
  }

  // Folder sizes follow the listing on their own; when one ends, the folder then on screen is next.
  async function measure(x: RdpHost) {
    const e = seen.get(x.id);
    if (!e || e.sizing || !e.folder || e.measured.has(e.path)) return;
    const mine = generation;
    const path = e.path;
    e.sizing = true;
    paint();
    let folder: WinFolder | undefined;
    try {
      folder = (await api.winFolder(x.id, path, true)).data;
    } catch { /* said below */ }
    if (mine !== generation || seen.get(x.id) !== e) return;
    e.sizing = false;
    // a failed calculation is kept as the plain list, so it is not asked for again and again
    e.measured.set(path, folder ?? e.folder);
    if (e.path === path) {
      if (folder) { e.folder = folder; e.sort = "size"; }
      else e.folderError = t("폴더 용량을 계산하지 못했습니다. 새로 고침으로 다시 시도하세요.");
    }
    paint();
    void measure(x);
  }

  function volumes(x: RdpHost, d: WinVolumes): HTMLElement[] {
    const bars = h("div", { class: "gd-fs" }, ...(d.volumes ?? []).map((v) => {
      const used = v.size - v.free;
      const pct = v.size > 0 ? Math.round((used / v.size) * 100) : 0;
      return h("button", { class: "gd-fsc", type: "button", title: t("눌러서 이 위치로 이동"), onclick: () => void open(x, `${v.id}\\`) },
        h("div", { class: "gd-fsm mono" }, `${v.id} ${v.label}`, v.removable ? ` (${t("이동식")})` : ""),
        h("div", { class: "gd-bar-o" }, h("div", { class: `gd-bar-i ${pct >= 90 ? "bad" : pct >= 80 ? "warn" : "ok"}`, style: `width:${pct}%` })),
        h("div", { class: "muted small" }, `${fmtBytes(used)} / ${fmtBytes(v.size)} (${pct}%) · ${t("남음 {0}", fmtBytes(v.free))} · ${v.fs}`));
    }));
    const disks = d.disks?.length ? h("div", { class: "sr-card" }, h("table", { class: "report" },
      h("thead", {}, h("tr", {}, ...[t("디스크"), t("종류"), t("크기"), t("건강")].map((c) => h("th", {}, c)))),
      h("tbody", {}, ...d.disks.map((k) => h("tr", {},
        h("td", {}, k.name), h("td", {}, k.media === "Unspecified" ? "-" : k.media), h("td", { class: "mono" }, fmtBytes(k.size)),
        h("td", {}, h("span", { class: `pill ${k.health === "Healthy" ? "ok" : k.health === "Warning" ? "warn" : "bad"}` }, k.health === "Healthy" ? t("정상") : k.health === "Warning" ? t("주의") : k.health), k.status && k.status !== "OK" ? h("span", { class: "muted small" }, ` ${k.status}`) : null)))))) : null;
    return disks ? [bars, disks] : [bars];
  }

  const ROWS = 500;
  let drawnView = "", drawn = () => 0;
  function folderView(x: RdpHost, e: Entry): HTMLElement[] {
    if (!e.folder && !e.reading && !e.folderError) return [];
    const crumbs = h("div", { class: "gd-crumbs" });
    const parts = e.path.split("\\").filter(Boolean);
    if (parts.length) {
      crumbs.append(h("button", { class: "btn small ghost", type: "button", disabled: !!e.reading || parts.length === 1, onclick: () => void open(x, parent(e.path)) }, "↑"));
      parts.forEach((p, i) => {
        const to = i === 0 ? `${p}\\` : parts.slice(0, i + 1).join("\\");
        crumbs.append(h("button", { class: "gd-crumb", type: "button", onclick: () => void open(x, to) }, p), h("span", { class: "muted" }, "\\"));
      });
    }
    const tools = h("div", { class: "gd-tools" },
      h("span", { class: "muted small" }, e.sizing ? t("폴더 용량을 계산하는 중… (큰 폴더는 시간이 걸립니다)") : ""));
    const out: HTMLElement[] = [crumbs, tools];
    if (e.folderError) out.push(h("div", { class: "callout warn" }, e.folderError));
    if (e.reading) { out.push(waiting(t("읽는 중…"))); return out; }
    const f = e.folder;
    if (!f) return out;
    const rows = [...f.entries].sort((a, b) =>
      e.sort === "size" ? (b.size ?? -1) - (a.size ?? -1)
        : e.sort === "modified" ? b.modified - a.modified
          : Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name));
    const max = Math.max(1, ...rows.map((r) => r.size ?? 0));
    const th = (label: string, key: Entry["sort"]) => h("th", { class: "gd-th", onclick: () => { e.sort = key; paint(); } }, label + (e.sort === key ? " ▼" : ""));
    const tr = (r: WinFolderEntry) => {
      const name = `${r.dir ? "📁" : "📄"} ${r.name}`;
      const perm = h("td", { class: "small wd-perm" });
      if (r.access.length) perm.append(h("details", {}, h("summary", {}, summary(r.access)), h("pre", { class: "mono" }, r.access.join("\n"))));
      return h("tr", { class: r.hidden ? "wd-hidden" : "" },
        h("td", { class: "gd-n" }, r.dir && !r.link ? h("button", { class: "gd-link", type: "button", onclick: () => void open(x, join(e.path, r.name)) }, name) : h("span", {}, name), r.link ? h("span", { class: "pill muted", style: "margin-left:6px" }, t("바로 가기")) : null),
        h("td", { class: "mono small" }, r.owner),
        perm,
        h("td", { class: "gd-sz" }, h("div", { class: "gd-szbar", style: `width:${r.size === null ? 0 : Math.max(1, Math.round((r.size / max) * 100))}%` }), h("span", { class: `mono${r.partial ? " warn" : ""}`, title: r.partial ? t("읽을 수 없는 부분이 있어 실제보다 적게 나올 수 있습니다") : "" }, r.size === null ? (r.dir && e.sizing ? "…" : "—") : `${r.partial ? "≥ " : ""}${fmtBytes(r.size)}`)),
        h("td", { class: "muted small" }, r.modified > 0 ? fmtDateTime(r.modified) : ""));
    };
    // the same folder in the same order: draw as many rows as before, so the list stays where it was scrolled to
    const view = `${x.id} ${e.path} ${e.sort}`;
    const tbody = h("tbody", {}, ...(rows.length ? [] : [h("tr", {}, h("td", { colspan: "5", class: "muted lg-pad" }, t("비어 있습니다")))]));
    const first = Math.max(ROWS, view === drawnView ? drawn() : 0);
    drawnView = view;
    drawn = drawInParts(tbody, rows, tr, ROWS, first);
    out.push(
      h("div", { class: "muted small gd-sum" }, t("{0}개 항목", rows.length), f.more ? ` · ${t("{0}개는 너무 많아 보이지 않습니다", f.more)}` : ""),
      h("div", { class: "sr-card wd-scroll" }, h("table", { class: "gd-table" },
        h("thead", {}, h("tr", {}, th(t("이름"), "name"), h("th", {}, t("소유자")), h("th", {}, t("권한")), th(t("용량"), "size"), th(t("수정"), "modified"))),
        tbody)));
    return out;
  }

  function paint() {
    clear(el);
    const x = current;
    if (!x) return;
    const e = seen.get(x.id);
    el.append(h("div", { class: "wm-bar" },
      h("span", { class: "muted" }, e?.busy ? (e.data ? t("서버에서 읽는 중…") : "") : t("읽기만 합니다.")),
      h("button", { class: "btn small", type: "button", disabled: !!e?.busy, onclick: () => { e?.measured.clear(); void load(x); } }, t("새로 고침"))));
    if (!e) return;
    if (e.busy && !e.data) { el.append(waiting(t("서버에서 읽는 중…"))); return; }
    if (e.error) { el.append(winFailure(x, e.error, { edit: hooks.edit, retry: () => load(x) })); return; }
    if (!e.data) return;
    const missing = e.data.errors ?? [];
    if (missing.length) el.append(h("div", { class: "wm-partial" }, t("일부는 읽지 못했습니다:"), ...missing.map((m) => h("div", { class: "muted small" }, `${m.section}: ${m.message}`))));
    el.append(...volumes(x, e.data), ...folderView(x, e));
  }

  return {
    el,
    show(x: RdpHost | null) {
      current = x;
      el.classList.toggle("hidden", !x);
      paint();
      if (x && !seen.has(x.id)) void load(x);
    },
    forget(id: string) { seen.delete(id); },
    clear() {
      generation++;
      seen.clear();
      current = null;
      el.classList.add("hidden");
      clear(el);
    },
  };
}
