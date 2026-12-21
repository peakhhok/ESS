// 서버 추가 마법사: add a server and give it its own SSH key in one go.
//
//   비밀번호로 처음 접속 → (호스트 키 확인) → 서버 전용 키 만들기 → 서버에 등록 → 키로 로그인되는지 확인
//   → 키로 전환 → (선택) 서버의 비밀번호 로그인 끄기 → 임시로 넣은 비밀번호 지우기 (저장을 고르지 않았다면)
//
// The work on the server is the same "비밀번호 서버 → 키" conversion the SSH settings offer, so it keeps its
// safety rules: nothing is switched before the new key is proven to log in, and turning password login off
// goes through the same backup / verify / roll-back procedure. A failure at any step takes back the server
// entry and the password that were added, so no half-made server is left behind.

import { api, errText, type Server, type ServerInput } from "./api";
import { copyText, field, h, modal, toast } from "./util";
import { t } from "./i18n";

export interface WizardDeps {
  /** Reload the overview and repaint (so the new server shows up and the screen's data is current). */
  reload: () => Promise<void>;
  /** Show the server's host key and let the user pin it; true = trusted. */
  confirmHostKey: (s: Server) => Promise<boolean>;
  /** Open a terminal on the server. */
  connect: (s: Server) => Promise<unknown>;
}

type Mode = "auto" | "manual" | "existing" | "nologin";

class Cancelled extends Error {}

export async function serverWizard(deps: WizardDeps, preset: { via?: string } = {}): Promise<void> {
  const name = h("input", { type: "text", placeholder: t("예: web-01"), maxlength: "100" });
  const user = h("input", { type: "text", value: "root", spellcheck: false });
  const host = h("input", { type: "text", placeholder: t("IP 또는 호스트명"), spellcheck: false });
  const port = h("input", { type: "number", value: "22", min: "1", max: "65535" });
  const password = h("input", { type: "password", autocomplete: "new-password" });
  const keepPw = h("input", { type: "checkbox" });
  const disablePw = h("input", { type: "checkbox", checked: true });
  const sudoPw = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 로그인 비밀번호를 씁니다") });
  const tags = h("input", { type: "text", placeholder: t("쉼표로 구분: prod, web") });
  const note = h("input", { type: "text" });
  const sessLog = h("input", { type: "checkbox" });
  const status = h("div", { class: "wiz-status muted" });
  // 이미 가진 항목: the key / password entry to use, picked right here (no second window).
  let activeKeys: Awaited<ReturnType<typeof api.overview>>["keys"] = [];
  // a key or password entry belongs to one server's account: the ones another server already uses are not offered
  try { const o = await api.overview(); activeKeys = o.keys.filter((k) => k.retired_at === null && !o.servers.some((s) => s.key_id === k.id)); }
  catch (e) { toast(errText(e), "err"); return; } // e.g. the vault just locked: say so instead of showing nothing
  const existingKey = h("select", {}, ...activeKeys.map((k) => h("option", { value: k.id }, k.kind === "password" ? t("{0} (비밀번호)", k.label) : k.label))) as HTMLSelectElement;
  const existingSudo = h("input", { type: "password", autocomplete: "off", placeholder: t("비워 두면 필요할 때 묻습니다") });

  let mode: Mode = "auto";
  const modeBox = h("div", { class: "wiz-modes" });
  const autoBox = h("div", { class: "wiz-sec" },
    field(t("서버 로그인 비밀번호"), password, t("이 서버에 지금 로그인할 때 쓰는 비밀번호입니다. 키를 서버에 등록하는 데에만 쓰고, 아래에서 고르지 않으면 저장하지 않습니다.")),
    h("label", { class: "check wiz-check" }, keepPw, h("span", {}, t("이 비밀번호를 볼트에 저장 "), h("span", { class: "muted" }, t("(기본: 저장 안 함 — 키만 남깁니다)")))),
    h("label", { class: "check wiz-check" }, disablePw, h("span", {}, t("키로 바뀐 뒤 서버의 비밀번호 로그인 끄기 "), h("span", { class: "muted" }, t("(권장 — 비밀번호 추측 공격이 통하지 않게 됩니다)")))),
    field(t("sudo 비밀번호 (선택)"), sudoPw, t("비밀번호 로그인을 끄려면 관리자 권한이 필요합니다. root 로 접속하거나 로그인 비밀번호가 sudo 비밀번호와 같으면 비워 두세요.")));
  const manualBox = h("div", { class: "wiz-sec callout" }, t("ESS 가 이 서버 전용 키를 만들고, 서버에 넣을 한 줄 명령을 보여 줍니다. 직접 서버에 붙여 넣은 뒤 서버 목록에서 연결하세요. (콘솔·클라우드 키 등록 화면만 쓸 수 있는 서버용)"));
  const existingBox = h("div", { class: "wiz-sec" },
    activeKeys.length === 0
      ? h("div", { class: "callout warn" }, t("쓸 수 있는 키나 비밀번호 항목이 없습니다(다른 서버가 쓰는 것은 고를 수 없습니다). 위의 다른 방법을 고르세요."))
      : h("div", {},
        field(t("접속에 쓸 키 / 비밀번호"), existingKey),
        field(t("sudo 비밀번호 (선택)"), existingSudo, t("도구 설치·SSH 설정 변경처럼 관리자 권한이 필요한 일에 씁니다. 입력하면 암호화된 볼트에 이 서버용으로만 보관됩니다. root 로 접속하거나 sudo 가 비밀번호를 요구하지 않으면 필요 없습니다."))));
  // Each section opens and closes smoothly (grid row 0fr ↔ 1fr).
  const fold = (box: HTMLElement) => h("div", { class: "wiz-fold" }, h("div", { class: "wiz-fold-in" }, box));
  const nologinBox = h("div", { class: "wiz-sec callout" }, t("계정이나 키를 저장하지 않습니다. 연결할 때마다 계정과 비밀번호를 입력하고, 터미널만 쓸 수 있습니다(보안 리포트·방화벽 같은 자동 기능은 쓸 수 없습니다)."));
  const folds: Record<Mode, HTMLElement> = { auto: fold(autoBox), manual: fold(manualBox), existing: fold(existingBox), nologin: fold(nologinBox) };

  const paintModes = () => {
    // The radios are built once, so the open / close animation is not interrupted by a rebuild.
    if (modeBox.childElementCount === 0) modeBox.replaceChildren(...([
      ["auto", t("🔑 비밀번호로 접속해 키를 자동으로 설정"), t("권장")],
      ["manual", t("📋 키만 만들고 서버에는 직접 붙여 넣기"), ""],
      ["existing", t("🗂 이미 가진 키·비밀번호 항목 사용"), ""],
      ["nologin", t("🔓 계정 없이 연결 (접속할 때 입력)"), ""],
    ] as [Mode, string, string][]).map(([m, label, badge]) =>
      h("label", { class: `wiz-mode ${mode === m ? "on" : ""}` },
        h("input", { type: "radio", name: "wizmode", checked: mode === m, onchange: () => { mode = m; paintModes(); } }),
        h("span", {}, label), badge ? h("span", { class: "badge ok" }, badge) : null)));
    [...modeBox.children].forEach((el, i) => el.classList.toggle("on", (["auto", "manual", "existing"] as Mode[])[i] === mode));
    for (const m of Object.keys(folds) as Mode[]) folds[m].classList.toggle("open", mode === m);
  };
  paintModes();

  const body = h("div", { class: "wiz" },
    h("div", { class: "callout" }, t("서버 전용 SSH 키를 ESS 가 만들어 서버에 등록합니다. 이 화면이 끝나면 비밀번호 없이 키로 접속하는 서버가 됩니다.")),
    h("div", { class: "row" }, field(t("이름"), name), field(t("사용자"), user)),
    h("div", { class: "row" }, field(t("호스트"), host), h("div", { class: "narrow" }, field(t("포트"), port))),
    modeBox, folds.auto, folds.manual, folds.existing,
    field(t("태그"), tags),
    field(t("메모"), note),
    h("label", { class: "check wiz-check" }, sessLog, h("span", {}, h("b", {}, t("세션 기록 저장")), h("span", { class: "muted", style: "display:block;font-size:12px" },
      t("이 서버의 터미널 화면 내용을 암호화해 이 PC 에 남깁니다(로그 메뉴 → 세션 기록). 서버가 보여 준 것은 비밀 값도 그대로 기록됩니다.")))),
    status);

  const input = (keyId: string): ServerInput => ({
    name: name.value.trim(), host: host.value.trim(), port: Number(port.value), user: user.value.trim(), key_id: keyId,
    tags: tags.value.split(",").map((x) => x.trim()).filter(Boolean), authorized_options: null, note: note.value,
    via: preset.via ?? null, jump_only: false, session_log: sessLog.checked,
  });
  const say = (msg: string, bad = false) => { status.textContent = msg; status.classList.toggle("bad", bad); };
  const keyIds = async () => new Set((await api.overview()).keys.map((k) => k.id));

  let done: { server: Server; summary: Node[] } | null = null;

  // While a run is going (it can take minutes) nothing in the form can be changed, so what is read afterwards is what was run.
  const lock = (on: boolean) => body.querySelectorAll<HTMLInputElement | HTMLSelectElement>("input, select").forEach((el) => { el.disabled = on; });
  const run = async (): Promise<boolean | void> => {
    lock(true);
    try {
      const r = await runChecked();
      if (r === false) lock(false);
      return r;
    } catch (e) { lock(false); throw e; }
  };
  const runChecked = async (): Promise<boolean | void> => {
    if (!name.value.trim() || !host.value.trim() || (mode !== "nologin" && !user.value.trim())) { say(mode === "nologin" ? t("이름과 호스트를 입력하세요") : t("이름, 호스트, 사용자를 입력하세요"), true); return false; }
    if (!(Number(port.value) >= 1 && Number(port.value) <= 65535)) { say(t("포트는 1~65535 입니다"), true); return false; }
    if (mode === "nologin") return runNoLogin();
    if (mode === "existing") return runExisting();
    if (mode === "manual") return runManual();
    if (!password.value) { say(t("서버 로그인 비밀번호를 입력하세요"), true); return false; }
    return runAuto();
  };

  const runNoLogin = async (): Promise<boolean | void> => {
    try {
      say(t("서버를 등록하는 중…"));
      const id = await api.addServer({ ...input(""), user: "", ask_login: true });
      await deps.reload();
      const server = (await api.overview()).servers.find((x) => x.id === id);
      if (!server) throw new Error("server was not created");
      done = { server, summary: [h("div", { class: "callout" }, h("b", {}, t("✓ 서버를 추가했습니다.")), h("div", {}, t("연결할 때 계정과 비밀번호를 입력합니다.")))] };
    } catch (e) {
      say(t("서버를 추가하지 못했습니다: {0}", errText(e)), true);
      return false;
    }
  };

  const runAuto = async (): Promise<boolean | void> => {
    let pwId: string | null = null;
    let serverId: string | null = null;
    const undo = async () => {
      if (serverId) await api.removeServer(serverId).catch(() => {});
      if (pwId) await api.deleteKey(pwId).catch(() => {});
      await deps.reload().catch(() => {});
    };
    try {
      say(t("1/4 서버를 등록하는 중…"));
      const before = await keyIds();
      await api.addPassword(t("{0} 비밀번호", name.value.trim()), password.value);
      pwId = (await api.overview()).keys.find((k) => !before.has(k.id))?.id ?? null;
      if (!pwId) throw new Error("password entry was not created");
      serverId = await api.addServer(input(pwId));
      await deps.reload();
      const server = (await api.overview()).servers.find((s) => s.id === serverId);
      if (!server) throw new Error("server was not created");

      say(t("2/4 서버의 호스트 키를 확인하는 중…"));
      if (!(await deps.confirmHostKey(server))) throw new Cancelled();

      say(t("3/4 키를 만들어 서버에 등록하고, 키로 로그인되는지 확인하는 중… (최대 1~2분)"));
      const r = await api.convertToKey(serverId, disablePw.checked, sudoPw.value || null, true);

      say(t("4/4 마무리하는 중…"));
      const summary: Node[] = [h("div", { class: "callout" }, h("b", {}, t("✓ 키 '{0}' 로 로그인이 확인되었습니다.", r.key_label)), h("div", {}, t("이제 이 서버는 키로 접속합니다.")))];
      if (r.password_login) summary.push(h("div", { class: `callout ${r.password_login.outcome === "applied" ? "" : "warn"}` }, h("b", {}, t("비밀번호 로그인 끄기: ") + (r.password_login.outcome === "applied" ? t("완료") : t("적용하지 않음"))), r.password_login.outcome === "applied" ? null : h("div", {}, r.password_login.detail)));
      if (r.password_login_error) summary.push(h("div", { class: "callout warn" }, t("비밀번호 로그인은 끄지 못했습니다: {0}", r.password_login_error), h("div", { class: "muted" }, t("서버 편집 → 상태 보기 · 설정에서 다시 시도할 수 있습니다."))));
      if (!keepPw.checked) {
        // Nothing uses the typed password any more (the server switched to the new key); do not keep it.
        await api.deleteKey(pwId).then(() => { pwId = null; }, (e) => summary.push(h("div", { class: "callout warn" }, t("임시 비밀번호 항목을 지우지 못했습니다(키 화면에서 지울 수 있습니다): {0}", errText(e)))));
      }
      await deps.reload();
      const fresh = (await api.overview()).servers.find((s) => s.id === serverId) ?? server;
      done = { server: fresh, summary };
      password.value = "";
      sudoPw.value = "";
    } catch (e) {
      await undo();
      if (e instanceof Cancelled) say(t("호스트 키를 확인하지 않아 취소했습니다. 서버는 추가되지 않았습니다."), true);
      else say(t("서버를 추가하지 못했습니다(서버에는 아무것도 남기지 않았습니다): {0}", errText(e)), true);
      return false;
    }
  };

  const runExisting = async (): Promise<boolean | void> => {
    if (!existingKey.value) { say(t("쓸 키나 비밀번호 항목을 고르세요"), true); return false; }
    let serverId: string | null = null;
    try {
      say(t("서버를 추가하는 중…"));
      serverId = await api.addServer(input(existingKey.value));
      try { if (existingSudo.value) await api.setSudo(serverId, existingSudo.value); }
      catch (e) { toast(t("서버는 저장했지만 sudo 비밀번호는 저장하지 못했습니다: {0}", errText(e)), "err"); }
      existingSudo.value = "";
      await deps.reload();
      const server = (await api.overview()).servers.find((s) => s.id === serverId)!;
      done = { server, summary: [h("div", { class: "callout" }, h("b", {}, t("✓ 서버를 추가했습니다.")), h("div", {}, t("고른 키·비밀번호 항목으로 접속합니다.")))] };
    } catch (e) {
      if (serverId) await api.removeServer(serverId).catch(() => {});
      await deps.reload().catch(() => {});
      say(t("서버를 추가하지 못했습니다: {0}", errText(e)), true);
      return false;
    }
  };

  const runManual = async (): Promise<boolean | void> => {
    let serverId: string | null = null;
    let madeKey: string | null = null;
    try {
      say(t("키를 만들고 서버를 등록하는 중…"));
      const before = await keyIds();
      await api.generateKey(name.value.trim());
      const ov = await api.overview();
      const key = ov.keys.find((k) => !before.has(k.id));
      if (!key) throw new Error("key was not created");
      madeKey = key.id;
      serverId = await api.addServer(input(key.id));
      await deps.reload();
      const server = (await api.overview()).servers.find((s) => s.id === serverId)!;
      const line = key.public_openssh.trim();
      const cmd = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${line}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`;
      done = {
        server,
        summary: [
          h("div", { class: "callout" }, h("b", {}, t("✓ 키 '{0}' 를 만들고 서버를 등록했습니다.", key.label)), h("div", {}, t("아직 서버에는 이 키가 없습니다. 서버에서 아래 명령을 한 번 실행하세요."))),
          h("pre", { class: "mono wiz-cmd" }, cmd),
          h("button", { class: "btn small", type: "button", onclick: () => void copyText(cmd, t("명령을 복사했습니다")) }, t("명령 복사")),
          h("div", { class: "muted", style: "margin-top:8px" }, t("서버 콘솔이나 클라우드의 키 등록 화면에 위 공개키 한 줄만 넣어도 됩니다. 넣은 뒤 서버 목록에서 연결하세요.")),
        ],
      };
    } catch (e) {
      if (serverId) await api.removeServer(serverId).catch(() => {});
      if (madeKey) await api.deleteKey(madeKey).catch(() => {}); // the key made for this server goes too
      await deps.reload().catch(() => {});
      say(t("서버를 추가하지 못했습니다: {0}", errText(e)), true);
      return false;
    }
  };

  await modal(t("서버 추가"), body, [
    { label: t("취소"), kind: "ghost" },
    { label: t("추가"), kind: "primary", run },
  ], { wide: true });

  if (!done) return;
  const result: { server: Server; summary: Node[] } = done;
  const i = await modal(t("서버를 추가했습니다"), h("div", {}, h("div", { class: "wiz-name" }, h("b", {}, result.server.name), h("span", { class: "muted mono" }, ` ${result.server.user}@${result.server.host}`)), ...result.summary), [
    { label: t("닫기"), kind: "ghost" },
    ...((mode as Mode) !== "manual" ? [{ label: t("바로 접속"), kind: "primary" as const }] : []),
  ], { wide: true });
  if (i === 1 && (mode as Mode) !== "manual") {
    try { await deps.connect(result.server); } catch (e) { toast(errText(e), "err"); }
  }
}
