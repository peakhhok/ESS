// "그룹 관리" (who is in which group, and putting accounts in / taking them out) and "디스크 관리" (walk through the
// folders of a server like a file manager: permissions, owner, size; how full each file system is). Both pick one
// server on the left, like the other 서버 pages. Changing a group asks first and runs as administrator; the disk page
// only reads.

import { accessLegend } from "./accesscolor";
import { isAdmin, probeAdmin } from "./admin";
import { api, errText, type DirSizes, type FileEntry, type FsMount, type GroupInfo, type GroupsReport, type Listing, type Overview, type SearchHit, type Server } from "./api";
import { btn, change, failed, frame, head, loading, settled, waiting } from "./opspages";
import { t } from "./i18n";
import { fmtBytes } from "./transfers";
import { clear, fmtDateTime, h, modal, toast, drawInParts } from "./util";

// ---- 그룹 관리 -----------------------------------------------------------------------------------------------------

let showAllGroups = false;
let groupQuery = "";

export function renderGroups(container: HTMLElement, ov: Overview) {
  frame(container, ov, "groups", t("👥 그룹 관리"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    let rep: GroupsReport | null = null;

    const act = (title: string, body: Node, confirm: string, danger: boolean, action: Parameters<typeof api.groupAct>[1]) =>
      change(f, s, title, body, confirm, danger, (pw) => api.groupAct(s.id, action, pw), () => void load());

    const addDialog = (g: GroupInfo) => {
      if (!rep) return;
      const have = new Set([...g.members, ...g.primary]);
      const cands = rep.users.filter((u) => !have.has(u.name));
      if (!cands.length) { toast(t("넣을 수 있는 계정이 더 없습니다"), "err"); return; }
      const sel = h("select", {}, ...cands.map((u) => h("option", { value: u.name }, `${u.name}${u.login ? "" : " (" + t("로그인 불가") + ")"} · UID ${u.uid}`))) as HTMLSelectElement;
      void (async () => {
        const body = h("div", {}, h("div", {}, t("'{0}' 그룹에 넣을 계정을 고르세요.", g.name)), h("div", { style: "margin:8px 0" }, sel),
          g.admin ? h("div", { class: "callout warn" }, t("이 그룹의 구성원은 sudo 로 서버 전체를 관리할 수 있습니다. 꼭 필요한 계정에만 넣으세요.")) : null,
          h("div", { class: "muted small" }, t("이미 접속 중인 세션은 다시 로그인해야 반영됩니다.")));
        const i = await modal(t("그룹에 계정 넣기 — {0}", g.name), body, [{ label: t("취소"), kind: "ghost" }, { label: t("다음"), kind: "primary" }]);
        if (i !== 1) return;
        const user = sel.value;
        await act(t("{0} → {1} 그룹", user, g.name), h("div", {}, t("'{0}' 계정을 '{1}' 그룹에 넣습니다. 서버에서 관리자 권한으로 실행됩니다.", user, g.name),
          g.admin ? h("div", { class: "callout warn", style: "margin-top:8px" }, t("이 계정은 sudo 로 서버 전체를 관리할 수 있게 됩니다.")) : null), t("넣기"), g.admin, { kind: "add_member", group: g.name, user });
      })();
    };

    const removeMember = (g: GroupInfo, user: string) =>
      act(t("{0} ← {1} 그룹에서 빼기", user, g.name), h("div", {}, t("'{0}' 계정을 '{1}' 그룹에서 뺍니다. 서버에서 관리자 권한으로 실행됩니다.", user, g.name),
        g.admin ? h("div", { class: "callout warn", style: "margin-top:8px" }, t("관리자 그룹에서 빠지면 이 계정은 sudo 를 쓸 수 없게 됩니다.")) : null,
        h("div", { class: "muted small", style: "margin-top:6px" }, t("이미 접속 중인 세션은 다시 로그인하기 전까지 권한이 남아 있을 수 있습니다."))), t("빼기"), true, { kind: "remove_member", group: g.name, user });

    const createDialog = async () => {
      const name = h("input", { type: "text", autocomplete: "off", placeholder: t("새 그룹 이름 (영문자·숫자·. _ -)") }) as HTMLInputElement;
      const i = await modal(t("그룹 만들기"), h("div", {}, name), [{ label: t("취소"), kind: "ghost" }, { label: t("다음"), kind: "primary" }]);
      if (i !== 1 || !name.value.trim()) return;
      const g = name.value.trim();
      await act(t("그룹 만들기 — {0}", g), h("div", {}, t("'{0}' 그룹을 만듭니다. 서버에서 관리자 권한으로 실행됩니다.", g)), t("만들기"), false, { kind: "create", group: g });
    };

    const deleteGroup = (g: GroupInfo) =>
      act(t("그룹 지우기 — {0}", g.name), h("div", {}, t("'{0}' 그룹을 지웁니다. 서버에서 관리자 권한으로 실행됩니다.", g.name),
        h("div", { class: "muted small", style: "margin-top:6px" }, t("구성원이 남아 있거나 계정의 기본 그룹이면 서버가 거절합니다. 이 그룹 소유로 된 파일은 번호만 남습니다."))), t("지우기"), true, { kind: "delete", group: g.name });

    const paint = () => {
      if (!rep || f.server()?.id !== s.id) return;
      const r = rep;
      const q = groupQuery.trim().toLowerCase();
      const interesting = (g: GroupInfo) => g.admin || !g.system || g.members.length > 0;
      const shown = r.groups.filter((g) => (showAllGroups || interesting(g)) && (!q || g.name.toLowerCase().includes(q) || g.members.some((m) => m.toLowerCase().includes(q)) || g.primary.some((m) => m.toLowerCase().includes(q))));
      const hiddenN = r.groups.filter((g) => !interesting(g)).length;
      const search = h("input", { type: "search", class: "gd-search", placeholder: t("그룹·계정 이름 찾기"), value: groupQuery, autocomplete: "off" }) as HTMLInputElement;
      search.addEventListener("input", () => { groupQuery = search.value; paint(); search.focus(); search.setSelectionRange(search.value.length, search.value.length); });
      const all = h("input", { type: "checkbox", ...(showAllGroups ? { checked: true } : {}) }) as HTMLInputElement;
      all.addEventListener("change", () => { showAllGroups = all.checked; paint(); });
      const cards = shown.map((g) => {
        const chip = (name: string, primary: boolean) => {
          const locked = primary || (name === s.user && g.admin);
          return h("span", { class: `gd-chip${primary ? " prim" : ""}${name === s.user ? " me" : ""}`, title: primary ? t("이 그룹이 기본 그룹인 계정입니다 (목록에서 뺄 수 없음)") : name === s.user && g.admin ? t("ESS 가 이 서버에 접속하는 데 쓰는 계정이라 관리자 그룹에서 뺄 수 없습니다") : "" },
            name, locked ? null : h("button", { class: "gd-x", type: "button", title: t("이 그룹에서 빼기"), onclick: () => void removeMember(g, name) }, "✕"));
        };
        const members = [...g.members.map((m) => chip(m, false)), ...g.primary.filter((m) => !g.members.includes(m)).map((m) => chip(m, true))];
        return h("div", { class: `sr-card gd-card${g.admin ? " admin" : ""}` },
          h("div", { class: "gd-head" },
            h("b", { class: "gd-name" }, g.name), h("span", { class: "pill" }, `GID ${g.gid}`),
            g.admin ? h("span", { class: "pill warn", title: t("이 그룹의 구성원은 sudo 를 쓸 수 있습니다") }, t("관리자 권한")) : null,
            g.system ? h("span", { class: "pill muted", title: t("서버나 프로그램이 쓰는 그룹입니다") }, t("시스템")) : null,
            h("span", { class: "spacer" }),
            btn(t("＋ 계정 넣기"), () => addDialog(g)),
            !g.system && !g.members.length && !g.primary.length ? btn(t("그룹 지우기"), () => void deleteGroup(g), "ghost") : null),
          members.length ? h("div", { class: "gd-members" }, ...members) : h("div", { class: "muted small" }, t("구성원이 없습니다")));
      });
      f.main.replaceChildren(
        head(t("👥 그룹 관리"), s, h("span", { class: "muted" }, t("그룹 {0}개 · 계정 {1}개", r.groups.length, r.users.length)), btn(t("＋ 그룹 만들기"), () => void createDialog()), btn(t("새로 고침"), () => void load())),
        f.sudo.el,
        h("div", { class: "gd-bar" }, search, h("label", { class: "gd-all" }, all, h("span", {}, t("구성원이 없는 시스템 그룹도 보기 ({0}개)", hiddenN)))),
        ...(cards.length ? cards : [h("div", { class: "muted lg-pad" }, t("조건에 맞는 그룹이 없습니다."))]));
    };

    const load = async () => {
      if (f.server()?.id !== s.id) return;
      loading(f, head(t("👥 그룹 관리"), s), f.sudo.el, waiting(t("서버에 연결해 읽는 중…")));
      try {
        rep = await api.groupsList(s.id);
        if (f.server()?.id !== s.id) return;
        settled(f);
        paint();
      } catch (e) {
        if (f.server()?.id === s.id) settled(f, false);
        if (f.server()?.id === s.id) f.main.replaceChildren(head(t("👥 그룹 관리"), s), f.sudo.el, failed(e, () => void load()));
      }
    };
    void load();
  });
}

// ---- 디스크 관리 -----------------------------------------------------------------------------------------------------

/** `drwxr-xr-x`-style text. */
function modeText(e: FileEntry): string {
  if (e.mode === null) return "";
  const m = e.mode;
  const bit = (b: number, ch: string) => (m & b ? ch : "-");
  const x = (xb: number, sb: number, low: string, up: string) => (m & sb ? (m & xb ? low : up) : m & xb ? "x" : "-");
  return (e.is_symlink ? "l" : e.is_dir ? "d" : "-") + bit(0o400, "r") + bit(0o200, "w") + x(0o100, 0o4000, "s", "S") + bit(0o040, "r") + bit(0o020, "w") + x(0o010, 0o2000, "s", "S") + bit(0o004, "r") + bit(0o002, "w") + x(0o001, 0o1000, "t", "T");
}

function parentOf(p: string): string {
  const i = p.replace(/\/+$/, "").lastIndexOf("/");
  return i <= 0 ? "/" : p.slice(0, i);
}
const joinPath = (dir: string, name: string) => (dir === "/" ? `/${name}` : `${dir}/${name}`);

let diskOpen: { serverId: string; id: string } | null = null;
function closeDisk() {
  const o = diskOpen;
  diskOpen = null;
  if (o) void api.browserClose(o.id).catch(() => {});
}

let editorMod: typeof import("./editor") | undefined;
/** The vault locked: no file text stays behind the lock screen, and the connection is closed. */
export function resetDisks() {
  editorMod?.discardEditor();
  closeDisk();
}

export function renderDisks(container: HTMLElement, ov: Overview) {
  frame(container, ov, "disks", t("💽 디스크 관리"), t("왼쪽에서 서버를 고르세요."), (f, s) => {
    void diskPage(f.main, f.server, s, ov);
  });
}

type SortKey = "name" | "size" | "mtime";
const MAX_EDIT = 2 * 1024 * 1024;
const MAX_FOUND = 500;
const accClass = (a: FileEntry["access"]) => (a === "none" ? "acc-none" : a === "read" ? "acc-read" : "");

async function diskPage(main: HTMLElement, current: () => Server | null, s: Server, ov: Overview) {
  closeDisk();
  const alive = () => current()?.id === s.id && main.isConnected;
  const body = h("div", { class: "gd-disk" });
  const fsBox = h("div", { class: "gd-fs" });
  const q = h("input", { type: "text", class: "gd-search", placeholder: t("파일 이름으로 찾기"), spellcheck: false, autocomplete: "off", onkeydown: (e: KeyboardEvent) => { if (e.key === "Enter") void find(); } });
  const scope = h("select", { class: "gd-scope", "aria-label": t("찾을 범위") },
    h("option", { value: "here" }, t("이 폴더 아래")), h("option", { value: "all" }, t("서버 전체")));
  const findBar = h("div", { class: "gd-find" }, q, scope, btn(t("찾기"), () => void find(), "primary"));
  const crumbs = h("div", { class: "gd-crumbs" });
  const tools = h("div", { class: "gd-tools" });
  const table = h("div", {});
  main.replaceChildren(head(t("💽 디스크 관리"), s, btn(t("새로 고침"), () => { measured.clear(); void go(cwd); })), body);
  body.append(fsBox, findBar, crumbs, tools, table);
  table.append(waiting(t("서버에 연결하는 중…")));

  let id = "";
  let cwd = "";
  let listing: Listing | null = null;
  let mounts: FsMount[] = [];
  /** What was already measured, per folder (read again by 새로 고침). */
  const measured = new Map<string, DirSizes>();
  let measuring = false;
  let sort: SortKey = "name";
  let desc = false;
  /** The person chose a column: the sizes arriving later do not re-order the list. */
  let chosen = false;
  /** The name to highlight after jumping from a search hit. */
  let mark = "";
  /** A search is on screen instead of the folder (its number: an older one stops). */
  let finding = 0;
  let searches = 0;

  // when the page is left, the connection is closed
  const watch = window.setInterval(() => { if (!alive()) { window.clearInterval(watch); closeDisk(); } }, 3000);

  const paintFs = () => {
    clear(fsBox);
    for (const m of mounts) {
      const cls = m.percent >= 90 ? "bad" : m.percent >= 80 ? "warn" : "ok";
      fsBox.append(h("button", { class: "gd-fsc", type: "button", title: `${m.device}\n${t("눌러서 이 위치로 이동")}`, onclick: () => void go(m.mount) },
        h("div", { class: "gd-fsm mono" }, m.mount),
        h("div", { class: "gd-bar-o" }, h("div", { class: `gd-bar-i ${cls}`, style: `width:${Math.min(100, m.percent)}%` })),
        h("div", { class: "muted small" }, `${fmtBytes(m.used_kb * 1024)} / ${fmtBytes(m.size_kb * 1024)} (${m.percent}%) · ${t("남음 {0}", fmtBytes(m.avail_kb * 1024))}`)));
    }
  };

  const paintCrumbs = () => {
    clear(crumbs);
    crumbs.append(btn("↑", () => void go(parentOf(cwd)), "ghost"));
    const parts = cwd.split("/").filter(Boolean);
    let acc = "";
    crumbs.append(h("button", { class: "gd-crumb", type: "button", onclick: () => void go("/") }, "/"));
    parts.forEach((p) => {
      acc += `/${p}`;
      const target = acc;
      crumbs.append(h("button", { class: "gd-crumb", type: "button", onclick: () => void go(target) }, p), h("span", { class: "muted" }, "/"));
    });
    crumbs.append(h("span", { class: "spacer" }), btn(t("🏠 홈"), () => void go("~"), "ghost"));
  };

  // Folder sizes are worked out as soon as a folder is shown, one calculation at a time; when it ends,
  // the folder then on screen is measured if it has none yet.
  const measure = async () => {
    if (measuring || !listing || measured.has(cwd) || !alive()) return;
    const dir = cwd;
    measuring = true;
    let r: DirSizes;
    try {
      // with administrator rights the folders the login account may not read are counted too
      await probeAdmin(s);
      if (!alive()) return;
      r = await api.dirSizes(s.id, dir, isAdmin(s), null);
    } catch (e) {
      r = { sizes: [], partial: [], timed_out: false, error: errText(e) };
    } finally { measuring = false; }
    if (!alive()) return;
    measured.set(dir, r);
    if (dir === cwd) {
      if (!chosen && r.sizes.length) { sort = "size"; desc = true; }
      paintTools();
      paintTable();
    }
    void measure();
  };

  const paintTools = () => {
    clear(tools);
    const m = measured.get(cwd);
    const note = !m ? t("폴더 용량을 계산하는 중… (큰 폴더는 시간이 걸립니다)")
      : m.error ? t("폴더 용량을 계산하지 못했습니다: {0}", m.error)
        : m.timed_out ? t("시간이 오래 걸려 일부 항목은 측정하지 못했습니다.")
          : m.partial.length && !isAdmin(s) ? t("읽을 수 없는 폴더가 있어 그 크기는 적게 나올 수 있습니다.") : "";
    tools.append(h("span", { class: "muted small" }, note), h("span", { class: "spacer" }), accessLegend());
  };

  const th = (label: string, key: SortKey, cls = "") => h("th", { class: `gd-th ${cls}`, onclick: () => { chosen = true; if (sort === key) desc = !desc; else { sort = key; desc = key !== "name"; } paintTable(); } }, label + (sort === key ? (desc ? " ▼" : " ▲") : ""));

  const ROWS = 500;
  let drawnView = "", drawn = () => 0;
  const paintTable = () => {
    if (!listing || finding) return;
    const m = measured.get(cwd);
    const sizes = new Map((m?.sizes ?? []).map((x) => [x.name, x.kb * 1024]));
    const partial = new Set(m?.partial ?? []);
    const sizeOf = (e: FileEntry): number | null => (e.is_dir && !e.is_symlink ? sizes.get(e.name) ?? null : e.size);
    const rows = [...listing.entries];
    const cmp = (a: FileEntry, b: FileEntry) => {
      if (sort === "size") return (sizeOf(a) ?? -1) - (sizeOf(b) ?? -1);
      if (sort === "mtime") return (a.modified ?? 0) - (b.modified ?? 0);
      return a.name.localeCompare(b.name);
    };
    rows.sort((a, b) => (sort === "name" && !desc ? Number(b.is_dir) - Number(a.is_dir) : 0) || (desc ? -cmp(a, b) : cmp(a, b)));
    const max = Math.max(1, ...rows.map((e) => sizeOf(e) ?? 0));
    const total = rows.reduce((n, e) => n + (sizeOf(e) ?? 0), 0);
    const rowOf = (e: FileEntry): HTMLElement => {
      const canOpen = e.is_dir && e.access !== "none";
      const canEdit = !e.is_dir && !e.is_symlink && e.access !== "none" && e.size <= MAX_EDIT;
      const label = `${e.is_dir ? "📁" : e.is_symlink ? "🔗" : "📄"} ${e.name}`;
      const nameEl = canOpen ? h("button", { class: `gd-link ${accClass(e.access)}`, type: "button", onclick: () => void go(joinPath(cwd, e.name)) }, label)
        : canEdit ? h("button", { class: `gd-link gd-file ${accClass(e.access)}`, type: "button", title: e.access === "read" ? t("눌러서 열기 (읽기 전용)") : t("눌러서 편집"), onclick: () => void edit(cwd, e.name) }, label)
          : h("span", { class: accClass(e.access) }, label);
      const sz = sizeOf(e);
      const szText = sz === null ? (m ? "—" : "…") : `${partial.has(e.name) ? "≥ " : ""}${fmtBytes(sz)}`;
      const owner = e.owner ?? (e.uid !== null ? String(e.uid) : "");
      const group = e.group ?? (e.gid !== null ? String(e.gid) : "");
      return h("tr", { class: e.name === mark ? "sel" : "" },
        h("td", { class: "gd-n" }, nameEl, e.access === "none" ? h("span", { class: "pill muted", style: "margin-left:6px", title: t("이 계정에는 열 권한이 없습니다") }, "🚫") : null),
        h("td", { class: `mono gd-perm ${accClass(e.access)}`, title: e.mode !== null ? (e.mode & 0o7777).toString(8).padStart(4, "0") : "" }, modeText(e), e.mode !== null ? h("span", { class: "muted" }, ` ${(e.mode & 0o777).toString(8)}`) : null),
        h("td", { class: "mono" }, owner || group ? `${owner}:${group}` : ""),
        h("td", { class: "gd-sz" }, h("div", { class: "gd-szbar", style: `width:${sz === null ? 0 : Math.max(1, Math.round((sz / max) * 100))}%` }), h("span", { class: `mono${partial.has(e.name) ? " warn" : ""}`, title: partial.has(e.name) ? t("읽을 수 없는 부분이 있어 실제보다 적게 나올 수 있습니다") : "" }, szText)),
        h("td", { class: "muted small" }, e.modified ? fmtDateTime(e.modified) : ""));
    };
    // the same folder in the same order: draw as many rows as before, so the list stays where it was scrolled to
    const view = `${cwd} ${sort} ${desc}`;
    const marked = mark ? rows.findIndex((e) => e.name === mark) + 1 : 0;
    const first = Math.max(ROWS, marked, view === drawnView ? drawn() : 0);
    const tbody = h("tbody", {}, ...(rows.length ? [] : [h("tr", {}, h("td", { colspan: "5", class: "muted lg-pad" }, t("비어 있습니다")))]));
    drawnView = view;
    drawn = drawInParts(tbody, rows, rowOf, ROWS, first);
    table.replaceChildren(
      h("div", { class: "muted small gd-sum" }, t("{0}개 항목", rows.length), sizes.size ? ` · ${t("합계 {0}", fmtBytes(total))}` : "", listing.hidden ? ` · ${t("{0}개는 너무 많아 보이지 않습니다", listing.hidden)}` : ""),
      h("div", { class: "sr-card" }, h("table", { class: "gd-table" },
        h("thead", {}, h("tr", {}, th(t("이름"), "name"), h("th", {}, t("권한")), h("th", {}, t("소유자:그룹")), th(t("용량"), "size"), th(t("수정"), "mtime"))),
        tbody)));
  };

  const showFolder = (on: boolean) => { crumbs.classList.toggle("hidden", !on); tools.classList.toggle("hidden", !on); };

  const go = async (path: string, highlight = "") => {
    if (!id) return;
    finding = 0;
    showFolder(true);
    table.replaceChildren(waiting(t("읽는 중…")));
    try {
      const l = await api.browserList(id, path);
      if (!alive() || finding) return;
      listing = l; cwd = l.path; sort = "name"; desc = false; chosen = false; mark = highlight;
      const m = measured.get(cwd);
      if (m?.sizes.length && !highlight) { sort = "size"; desc = true; }
      paintCrumbs(); paintTools(); paintTable();
      table.querySelector("tr.sel")?.scrollIntoView({ block: "center" });
      void measure();
    } catch (e) {
      if (!alive()) return;
      table.replaceChildren(failed(e, () => void go(cwd || "~")));
    }
  };

  const edit = async (dir: string, name: string) => {
    try {
      editorMod ??= await import("./editor");
    } catch (e) {
      return void toast(t("편집기를 불러오지 못했습니다: {0}", errText(e)), "err");
    }
    if (!alive()) return;
    await editorMod.openEditor({ browserId: id, serverName: s.name, dir, name, onSaved: () => { measured.delete(dir); if (!finding && dir === cwd) void go(cwd, name); } });
  };

  // Where is a file? Names that contain the text, below this folder or on every mounted disk.
  const find = async () => {
    const query = q.value.trim();
    if (!query || !id) return;
    const mine = (finding = ++searches);
    // `find` stays on one disk, so "everywhere" asks each mounted disk in turn
    const roots = scope.value === "all" ? [...new Set(["/", ...mounts.map((m) => m.mount)])] : [cwd];
    showFolder(false);
    const hits = new Map<string, SearchHit>();
    let cut = false, late = false, failure = "";
    const paint = (busy: boolean) => {
      const rows = [...hits.values()].slice(0, MAX_FOUND).map((x) => {
        const name = x.path.slice(x.path.lastIndexOf("/") + 1);
        const dir = parentOf(x.path);
        return h("tr", {},
          h("td", { class: "gd-n" }, x.is_dir
            ? h("button", { class: "gd-link", type: "button", onclick: () => void go(x.path) }, `📁 ${name}`)
            : h("button", { class: "gd-link gd-file", type: "button", title: t("눌러서 편집"), onclick: () => void edit(dir, name) }, `📄 ${name}`)),
          h("td", { class: "mono gd-where" }, h("button", { class: "gd-link", type: "button", title: t("이 위치로 이동"), onclick: () => void go(dir, name) }, dir)),
          h("td", { class: "gd-act" }, x.is_dir ? null : btn(t("편집"), () => void edit(dir, name), "ghost")));
      });
      table.replaceChildren(
        h("div", { class: "gd-found" },
          btn(t("← 폴더로"), () => void go(cwd), "ghost"),
          h("b", {}, t("'{0}' 찾기 결과 {1}개", query, rows.length)),
          h("span", { class: "muted small" }, [
            busy ? t("찾는 중…") : "",
            cut || hits.size > MAX_FOUND ? t("너무 많아 일부만 보입니다. 이름을 더 길게 입력하세요.") : "",
            late ? t("시간이 걸려 다 찾지 못했을 수 있습니다.") : "",
            t("접속 계정이 읽을 수 있는 폴더에서만 찾습니다."),
          ].filter(Boolean).join(" "))),
        busy && !rows.length ? waiting(t("찾는 중…"))
          : h("div", { class: "sr-card" }, h("table", { class: "gd-table gd-hits" },
            h("thead", {}, h("tr", {}, h("th", {}, t("이름")), h("th", {}, t("위치")), h("th", {}, ""))),
            h("tbody", {}, ...(rows.length ? rows : [h("tr", {}, h("td", { colspan: "3", class: "muted lg-pad" }, failure || t("찾는 이름이 없습니다")))])))));
    };
    paint(true);
    for (const root of roots) {
      try {
        const r = await api.browserSearch(id, root, query, "name");
        if (mine !== finding || !alive()) return;
        for (const x of r.hits) hits.set(x.path, x);
        cut ||= r.truncated;
        late ||= r.timed_out;
      } catch (e) {
        if (mine !== finding || !alive()) return;
        failure = errText(e);
      }
      if (hits.size >= MAX_FOUND) break;
      paint(true);
    }
    paint(false);
  };

  try {
    const o = await api.browserOpen(s.id);
    if (!alive()) { void api.browserClose(o.id).catch(() => {}); return; }
    id = o.id;
    diskOpen = { serverId: s.id, id };
    void api.fsUsage(s.id).then((m) => { if (alive()) { mounts = m; paintFs(); } }).catch(() => {});
    await go(o.home);
  } catch (e) {
    if (alive()) table.replaceChildren(failed(e, () => void diskPage(main, current, s, ov)));
  }
}
