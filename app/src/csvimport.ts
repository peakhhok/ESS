// CSV 로 서버 한꺼번에 추가: servers that are logged into with a password today become ESS servers with their own key.
//
//   파일 고르기 → 미리보기(새로 추가 / 이미 있음 / 줄 오류) → 등록하기
//   → (1) 서버와 임시 비밀번호 항목 만들기, 서버의 호스트 키 읽기
//   → (2) 지문 목록을 한 번에 보여 주고 한 번에 승인
//   → (3) 서버마다 "비밀번호 → 키" 전환(서버 추가 마법사와 같은 절차: 키 만들기·등록·키로 로그인 확인)
//
// A server that could not be switched stays in the list with its reason (`import_error`) and the password entry it
// was added with, so the red ! button can try again; deleting it takes the server and that entry away. Every
// step reuses what the add-server wizard already does, so the safety rules are the same: nothing is switched to the
// new key before that key has been proven to log in.

import { api, errText, type CsvPicked, type CsvRow, type HostKeyScan, type Server } from "./api";
import { field, h, modal, toast } from "./util";
import { t } from "./i18n";

export interface ImportDeps {
  /** Reload the overview and repaint (so the servers show up). */
  reload: () => Promise<void>;
  /** Show the server's host key and let the user pin it (one server). */
  confirmHostKey: (s: Server) => Promise<boolean>;
}

/** How many servers are talked to at the same time. */
const PARALLEL = 3;

/** Run `fn` over `items`, at most `n` at a time; `fn` must not throw (turn failures into a result). */
async function pool<T>(items: T[], n: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; await fn(items[i]); } };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
}

const sameServer = (s: Server, r: CsvRow, via: string | null) =>
  s.host.toLowerCase() === r.host.toLowerCase() && s.port === r.port && s.user === r.user && (s.via ?? null) === via;

interface Work {
  row: CsvRow;
  serverId: string | null;
  pwId: string | null;
  scan: HostKeyScan | null;
  state: "wait" | "ready" | "ok" | "bad";
  note: string;
  cell: HTMLElement;
  nameCell: HTMLElement;
}

export async function importServersCsv(deps: ImportDeps): Promise<void> {
  let ov = await api.overview();
  let picked: CsvPicked | null = null;
  let checked = new Set<number>(); // CSV line numbers chosen for import

  const list = h("div", { class: "csv-list" });
  const fileInfo = h("div", { class: "muted csv-file" }, t("아직 파일을 고르지 않았습니다"));
  const viaBox = h("input", { type: "checkbox" }) as HTMLInputElement;
  const bastions = ov.servers.filter((s) => s.jump_only).sort((a, b) => a.name.localeCompare(b.name));
  const viaSel = h("select", { disabled: true }, ...bastions.map((b) => h("option", { value: b.id }, `🚪 ${b.name} (${b.host})`))) as HTMLSelectElement;
  viaBox.disabled = bastions.length === 0;
  viaBox.addEventListener("change", () => { viaSel.disabled = !viaBox.checked; paintList(); });
  viaSel.addEventListener("change", () => paintList());
  const disablePw = h("input", { type: "checkbox" }) as HTMLInputElement;
  const keepPw = h("input", { type: "checkbox" }) as HTMLInputElement;
  const status = h("div", { class: "wiz-status muted" });
  const say = (msg: string, bad = false) => { status.textContent = msg; status.classList.toggle("bad", bad); };
  const via = (): string | null => (viaBox.checked && viaSel.value ? viaSel.value : null);

  const isNew = (r: CsvRow) => !ov.servers.some((s) => sameServer(s, r, via()));

  function paintList() {
    list.replaceChildren();
    if (!picked) return;
    const rows = picked.rows;
    for (const r of rows) if (!isNew(r)) checked.delete(r.line);
    if (rows.length === 0 && picked.problems.length === 0) { list.append(h("div", { class: "callout warn" }, t("파일에 서버 줄이 없습니다"))); return; }
    const head = h("tr", {}, h("th", {}), ...[t("이름"), t("호스트"), t("포트"), t("사용자"), t("태그"), t("확인")].map((x) => h("th", {}, x)));
    const table = h("table", { class: "csv-table" }, head);
    for (const r of rows) {
      const fresh = isNew(r);
      const box = h("input", { type: "checkbox", disabled: !fresh, checked: checked.has(r.line), onchange: (e: Event) => {
        if ((e.target as HTMLInputElement).checked) checked.add(r.line); else checked.delete(r.line);
        paintCount();
      } });
      table.append(h("tr", { class: fresh ? "" : "muted" },
        h("td", {}, box), h("td", {}, r.name), h("td", { class: "mono" }, r.host), h("td", {}, String(r.port)), h("td", {}, r.user),
        h("td", {}, r.tags.join(", ")), h("td", {}, fresh ? t("새로 추가") : t("이미 있음(건너뜀)"))));
    }
    if (rows.length) list.append(table);
    if (picked.problems.length) {
      list.append(h("div", { class: "callout warn csv-problems" }, h("b", {}, t("가져올 수 없는 줄 {0}개", picked.problems.length)),
        ...picked.problems.slice(0, 30).map((p) => h("div", {}, t("{0}번째 줄: {1}", p.line, p.message))),
        picked.problems.length > 30 ? h("div", { class: "muted" }, t("…외 {0}줄", picked.problems.length - 30)) : null));
    }
    paintCount();
  }
  const count = h("span", { class: "muted" });
  function paintCount() { count.textContent = picked ? t("{0}대 선택됨", checked.size) : ""; }

  async function pickFile() {
    try {
      const p = await api.csvPickServers();
      if (!p) return;
      picked = p;
      ov = await api.overview();
      checked = new Set(p.rows.filter(isNew).map((r) => r.line));
      fileInfo.textContent = t("{0} · 서버 {1}줄 읽음", p.file, p.rows.length) + (p.encoding === "CP949" ? t(" (한글 Windows 인코딩으로 읽음)") : "");
      paintList();
      say("");
    } catch (e) { toast(errText(e), "err"); }
  }
  async function saveTemplate() {
    try {
      const where = await api.csvSaveTemplate();
      if (where) toast(t("틀 파일을 저장했습니다: {0}", where));
    } catch (e) { toast(errText(e), "err"); }
  }

  const options = h("div", { class: "csv-opts" },
    h("div", { class: "row" },
      h("label", { class: "check wiz-check" }, viaBox, h("span", {}, t("경유 서버를 거쳐 접속 "), h("span", { class: "muted" }, bastions.length ? t("(파일의 호스트·포트는 경유 서버에서 본 주소로 적습니다)") : t("(경유 서버가 없습니다 — ＋ → Bastion 서버 추가로 먼저 만드세요)")))),
      viaSel),
    h("label", { class: "check wiz-check" }, disablePw, h("span", {}, t("키로 바뀐 뒤 서버의 비밀번호 로그인 끄기 "), h("span", { class: "muted" }, t("(기본: 끄지 않음 — 서버는 비밀번호로도 계속 접속됩니다)")))),
    h("label", { class: "check wiz-check" }, keepPw, h("span", {}, t("파일의 비밀번호를 볼트에 저장 "), h("span", { class: "muted" }, t("(기본: 저장 안 함 — 키만 남깁니다)")))));

  const body = h("div", { class: "wiz csv" },
    h("div", { class: "callout" }, t("비밀번호로 접속하던 서버를 한꺼번에 ESS 로 옮깁니다. 서버마다 전용 키를 ESS 가 만들어 서버에 등록하고, 키로 로그인되는지 확인한 뒤 키 접속으로 바꿉니다. 파일은 이 PC 안에서만 읽으며 어디로도 전송되지 않습니다.")),
    h("div", { class: "row csv-pick" },
      h("button", { class: "btn small", type: "button", onclick: () => void saveTemplate() }, t("틀 CSV 받기")),
      h("button", { class: "btn small primary", type: "button", onclick: () => void pickFile() }, t("CSV 파일 선택…")),
      fileInfo),
    h("div", { class: "muted csv-cols" }, t("열 순서: 서버이름, 호스트, 포트, 사용자, 비밀번호, sudo 비밀번호(선택), 태그(선택), 메모(선택). 첫 줄이 제목이어도 됩니다. 태그는 ; 로 여러 개를 적습니다.")),
    options, list, h("div", { class: "csv-foot" }, count), status);

  const work: Work[] = [];
  let finished = false;

  const lockForm = (on: boolean) => body.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLButtonElement>("input, select, button").forEach((el) => { el.disabled = on; });

  const run = async (): Promise<boolean | void> => {
    if (finished) return;
    if (!picked || checked.size === 0) { say(t("가져올 서버를 고르세요"), true); return false; }
    const chosen = picked.rows.filter((r) => checked.has(r.line) && isNew(r));
    if (chosen.length === 0) { say(t("가져올 서버를 고르세요"), true); return false; }
    const viaId = via();
    const disable = disablePw.checked, keep = keepPw.checked;
    lockForm(true);
    try {
      // A bastion in front must have its own host key pinned first (like a normal connection does).
      if (viaId) {
        const fresh = await api.overview();
        let cur = fresh.servers.find((s) => s.id === viaId) ?? null;
        const seen = new Set<string>();
        while (cur && !seen.has(cur.id)) {
          seen.add(cur.id);
          if (!cur.host_key_fingerprint && !(await deps.confirmHostKey(cur))) { say(t("경유 서버의 호스트 키를 확인하지 않아 취소했습니다."), true); lockForm(false); return false; }
          cur = cur.via ? fresh.servers.find((s) => s.id === cur!.via) ?? null : null;
        }
      }
    } catch (e) {
      say(errText(e), true);
      lockForm(false);
      return false;
    }
    // From here servers exist: whatever happens, the form is not offered again (a second run would add them twice).
    finished = true;
    try {
      await execute(chosen, viaId, disable, keep);
      showResult();
    } catch (e) {
      say(errText(e), true);
      await deps.reload().catch(() => {});
      onlyClose();
    } finally {
      // however it ended, the passwords of the file (also of rows that were not picked) are not kept in this window
      for (const r of picked?.rows ?? []) { r.password = ""; r.sudo_password = ""; }
    }
    return false; // stay open to show how it went
  };

  const resultTable = () => {
    const table = h("table", { class: "csv-table" }, h("tr", {}, h("th", {}, t("이름")), h("th", {}, t("결과"))));
    for (const w of work) {
      w.nameCell = h("td", { class: w.state === "bad" ? "csv-bad" : w.state === "ok" ? "csv-ok" : "" }, w.row.name);
      w.cell = h("td", { class: w.state === "bad" ? "csv-bad" : "" }, w.note || t("대기 중"));
      table.append(h("tr", {}, w.nameCell, w.cell));
    }
    return table;
  };
  const mark = (w: Work, state: Work["state"], note: string) => {
    w.state = state; w.note = note;
    w.cell.textContent = note;
    w.cell.className = state === "bad" ? "csv-bad" : state === "ok" ? "csv-ok" : "";
    w.nameCell.className = state === "bad" ? "csv-bad" : state === "ok" ? "csv-ok" : "";
  };

  async function execute(rows: CsvRow[], viaId: string | null, disable: boolean, keep: boolean) {
    work.length = 0;
    for (const row of rows) work.push({ row, serverId: null, pwId: null, scan: null, state: "wait", note: "", cell: h("td", {}), nameCell: h("td", {}) });
    list.replaceChildren(resultTable());
    options.classList.add("hidden");
    const progress = h("div", { class: "muted", style: "margin:6px 0" });
    list.prepend(progress);

    // (1) the servers and their temporary password entries, one after the other (each looks up what it just made)
    say(t("1/3 서버를 만들고 호스트 키를 읽는 중…"));
    const keyIds = async () => new Set((await api.overview()).keys.map((k) => k.id));
    for (const w of work) {
      try {
        const before = await keyIds();
        await api.addPassword(t("{0} 비밀번호", w.row.name), w.row.password);
        w.pwId = (await api.overview()).keys.find((k) => !before.has(k.id))?.id ?? null;
        if (!w.pwId) throw new Error("password entry was not created");
        w.serverId = await api.addServer({
          name: w.row.name, host: w.row.host, port: w.row.port, user: w.row.user, key_id: w.pwId, tags: w.row.tags,
          authorized_options: null, note: w.row.note, via: viaId, jump_only: false, session_log: false,
        });
        // marked from the start: if the app stops half way, the server shows up red and can be retried or deleted
        await api.setImportError(w.serverId, t("가져오는 중에 중단되었습니다"));
        mark(w, "wait", t("호스트 키를 읽는 중…"));
      } catch (e) {
        await discard(w);
        mark(w, "bad", t("만들지 못했습니다: {0}", errText(e)));
      }
    }
    await deps.reload();
    const live = work.filter((w) => w.serverId);
    let scanned = 0;
    await pool(live, PARALLEL, async (w) => {
      try {
        w.scan = await api.scanHostKey(w.serverId!);
        mark(w, "ready", t("지문 확인 대기"));
      } catch (e) {
        await failKeep(w, t("서버에 닿지 못했습니다: {0}", errText(e)));
      }
      progress.textContent = t("호스트 키 읽기 {0}/{1}", ++scanned, live.length);
    });

    // (2) one list of fingerprints, one approval
    const ready = work.filter((w) => w.state === "ready");
    if (ready.length > 0) {
      say(t("2/3 호스트 키 지문을 확인해 주세요"));
      const ok = await approveFingerprints(ready);
      if (!ok) {
        // declined: nothing of this import stays
        for (const w of work) if (w.serverId) { await discard(w); mark(w, "bad", t("취소했습니다(서버는 추가되지 않았습니다)")); }
        await deps.reload();
        throw new Error(t("호스트 키 지문을 승인하지 않아 취소했습니다. 서버는 추가되지 않았습니다."));
      }
      for (const w of ready) {
        try { await api.trustHostKey(w.serverId!, w.scan!.fingerprint); }
        catch (e) { await failKeep(w, t("호스트 키를 저장하지 못했습니다: {0}", errText(e))); }
      }
    }

    // (3) password -> own key, server by server
    say(t("3/3 서버마다 키를 만들어 등록하고, 키로 로그인되는지 확인하는 중… (서버당 최대 1~2분)"));
    const todo = work.filter((w) => w.state === "ready");
    let done = 0;
    await pool(todo, PARALLEL, async (w) => {
      mark(w, "ready", t("키를 등록하는 중…"));
      try {
        const r = await api.convertToKey(w.serverId!, disable, w.row.sudo_password || null, true);
        let note = t("✔ 키 '{0}' 로 로그인 확인 · 키 접속으로 전환됨", r.key_label);
        if (keep && w.row.sudo_password) await api.setSudo(w.serverId!, w.row.sudo_password).catch((e) => { note += t(" · sudo 비밀번호는 저장하지 못했습니다: {0}", errText(e)); });
        if (disable) {
          if (r.password_login?.outcome === "applied") note += t(" · 비밀번호 로그인 끔");
          else note += t(" · 비밀번호 로그인은 끄지 못했습니다: {0}", r.password_login_error ?? r.password_login?.detail ?? "");
        }
        if (!keep && w.pwId) await api.deleteKey(w.pwId).catch((e) => { note += t(" · 임시 비밀번호 항목을 지우지 못했습니다: {0}", errText(e)); });
        mark(w, "ok", note);
      } catch (e) {
        await failKeep(w, errText(e));
      }
      progress.textContent = t("키 전환 {0}/{1}", ++done, todo.length);
    });
    // the passwords are not needed in this window any more
    for (const w of work) { w.row.password = ""; w.row.sudo_password = ""; }
    await deps.reload();
  }

  /** A server that could not be switched: it stays, red, with the reason and its password entry (to retry). */
  async function failKeep(w: Work, why: string) {
    mark(w, "bad", why);
    if (w.serverId) await api.setImportError(w.serverId, why).catch(() => {});
  }
  /** Take a server and its temporary password entry away. */
  async function discard(w: Work) {
    if (w.serverId) await api.removeServer(w.serverId).catch(() => {});
    if (w.pwId) await api.deleteKey(w.pwId).catch(() => {});
    w.serverId = null; w.pwId = null;
  }

  async function approveFingerprints(rows: Work[]): Promise<boolean> {
    const table = h("table", { class: "csv-table" }, h("tr", {}, ...[t("이름"), t("주소"), t("지문")].map((x) => h("th", {}, x))));
    for (const w of rows) {
      table.append(h("tr", {}, h("td", {}, w.row.name), h("td", { class: "mono" }, `${w.row.host}:${w.row.port}`),
        h("td", { class: "mono", style: "word-break:break-all" }, `${w.scan!.algorithm} ${w.scan!.fingerprint}`)));
    }
    const choice = await modal(t("호스트 키 지문 확인 ({0}대)", rows.length), h("div", {},
      h("p", {}, t("처음 접속하는 서버들의 지문입니다. 서버 콘솔에서 "), h("span", { class: "mono" }, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"), t(" 로 확인한 값과 비교할 수 있습니다. 같은 사내망에서 처음 연결하는 경우가 아니라면 꼭 비교하세요. 승인하면 이 지문들을 모두 신뢰해 저장하고, 이후 지문이 바뀌면 접속을 거부합니다.")),
      h("div", { class: "csv-fp" }, table)), [
      { label: t("취소(모두 되돌림)"), kind: "ghost" },
      { label: t("지문을 확인했으며 모두 신뢰"), kind: "primary" },
    ], { wide: true });
    return choice === 1;
  }

  function showResult() {
    count.textContent = "";
    const ok = work.filter((w) => w.state === "ok").length;
    const bad = work.filter((w) => w.state === "bad").length;
    say(bad === 0 ? t("모두 등록했습니다 ({0}대)", ok) : t("성공 {0}대 · 실패 {1}대", ok, bad), bad > 0);
    if (bad > 0) {
      list.append(h("div", { class: "callout warn" }, t("실패한 서버는 서버 목록에 붉은 이름과 ! 버튼으로 남아 있습니다. ! 를 눌러 다시 시도하거나 삭제하세요.")));
    }
    onlyClose();
  }

  /** The dialog's buttons: only "close" is left. */
  function onlyClose() {
    const box = body.closest(".modal");
    const buttons = box ? [...box.querySelectorAll<HTMLButtonElement>(".modal-actions .btn")] : [];
    if (buttons.length === 2) { buttons[1].style.display = "none"; buttons[0].textContent = t("닫기"); buttons[0].classList.remove("ghost"); buttons[0].classList.add("primary"); }
  }

  await modal(t("CSV 로 서버 한꺼번에 추가"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("등록하기"), kind: "primary", run },
  ], { wide: true });
  await deps.reload().catch(() => {});
}

// ---- servers the import could not finish (red name, ! button) -------------------------------------

/** Server the import left behind logs in with the password entry it was added with. */
async function passwordEntryOf(s: Server): Promise<string | null> {
  const ov = await api.overview();
  const k = ov.keys.find((x) => x.id === s.key_id);
  return k && k.kind === "password" ? k.id : null;
}

/** Try the key switch again for one server (the host key is shown for confirmation like on a normal connection). */
export async function retryImport(s: Server, deps: ImportDeps): Promise<void> {
  const pwId = await passwordEntryOf(s);
  if (!pwId) {
    // Already on a key: nothing left to switch, only the mark is wrong.
    await api.setImportError(s.id, "").catch(() => {});
    await deps.reload();
    return;
  }
  const disable = h("input", { type: "checkbox" }) as HTMLInputElement;
  const sudoPw = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 저장된 값이나 로그인 비밀번호를 씁니다") }) as HTMLInputElement;
  const i = await modal(t("키로 전환 다시 시도: {0}", s.name), h("div", {},
    h("div", { class: "callout warn" }, t("지난 결과: {0}", s.import_error)),
    h("label", { class: "check wiz-check" }, disable, h("span", {}, t("키로 바뀐 뒤 서버의 비밀번호 로그인 끄기"))),
    field(t("sudo 비밀번호 (선택)"), sudoPw)), [
    { label: t("취소"), kind: "ghost" },
    { label: t("다시 시도"), kind: "primary" },
  ]);
  if (i !== 1) return;
  try {
    if (!(await deps.confirmHostKey(s))) { toast(t("호스트 키를 확인하지 않아 취소했습니다."), "err"); return; }
    toast(t("키를 등록하고 확인하는 중… (최대 1~2분)"));
    const r = await api.convertToKey(s.id, disable.checked, sudoPw.value || null, true);
    await api.deleteKey(pwId).catch(() => {}); // the entry is only in use by servers that still log in with it
    toast(t("✔ '{0}' 를 키 '{1}' 로 전환했습니다", s.name, r.key_label));
  } catch (e) {
    await api.setImportError(s.id, errText(e)).catch(() => {});
    toast(t("다시 시도했지만 실패했습니다: {0}", errText(e)), "err");
  } finally {
    sudoPw.value = "";
    await deps.reload();
  }
}

/** Delete a server the import left behind, together with the temporary password entry it was added with. */
export async function deleteImported(s: Server, deps: ImportDeps): Promise<void> {
  const i = await modal(t("서버 삭제"), h("div", {}, t("'{0}' 을(를) 서버 목록에서 지웁니다. 이 서버를 가져올 때 임시로 넣은 비밀번호 항목도 함께 지웁니다. 서버 쪽에는 아무것도 하지 않습니다.", s.name)), [
    { label: t("취소"), kind: "ghost" },
    { label: t("삭제"), kind: "danger" },
  ]);
  if (i !== 1) return;
  try {
    const pwId = await passwordEntryOf(s);
    await api.removeServer(s.id);
    if (pwId) await api.deleteKey(pwId).catch(() => {}); // refused while another server still uses it: then it stays
    toast(t("'{0}' 을(를) 삭제했습니다", s.name));
  } catch (e) { toast(errText(e), "err"); }
  await deps.reload();
}
