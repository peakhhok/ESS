// Folder compare ("비교") in the directory dock, against a built app (app/dist) with a Tauri IPC mock.
//
//   cd app && npm run build
//   node scripts/compare-check.cjs <tauri-mock.js> [dist-dir] [screenshot-dir]
//
// <tauri-mock.js> is the shared IPC mock (vault, one server "미니PC" that connects, folder panels, upload and
// download commands). This script layers its own listings on top of it: the server folder /home/ops and the PC
// folder C:\Users\me, with files that are the same, differ in size or time, exist on one side only, and a few that
// need the SHA-256 check. It proves: the button is disabled until both panels are open; the colors, the ghost
// rows and the summary of the three states; ▲ on the newer side; the SHA-256 option; that the compare ends when a
// panel moves to another folder or shows changed content (and survives a refresh with the same content); and that
// no command that writes, deletes or transfers was called.
const { chromium } = require("playwright");
const path = require("path"), http = require("http"), fs = require("fs");
const mock = process.argv[2];
const dist = process.argv[3] || path.join(__dirname, "..", "app", "dist");
const shots = process.argv[4] || "";
if (!mock) { console.error("usage: node scripts/compare-check.cjs <tauri-mock.js> [dist] [screenshot-dir]"); process.exit(2); }
const mime = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
const srv = http.createServer((q, r) => { const f = path.join(dist, q.url === "/" ? "index.html" : q.url.split("?")[0]); fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); r.end(); } else { r.writeHead(200, { "content-type": mime[path.extname(f)] || "application/octet-stream" }); r.end(d); } }); }).listen(4199);
let fails = 0;
const ok = (c, m) => { if (!c) fails++; console.log((c ? "PASS " : "FAIL ") + m); };

// Layered over the shared mock: our own folder contents (entries: [name, isDir, size, modified]) and the hash command.
function layer() {
  const T = 1780000000;
  window.__S = {
    "/home/ops": [["docs", 1, 0, T], ["srvonly", 1, 0, T], ["a.txt", 0, 120, T], ["b.txt", 0, 100, T], ["c.txt", 0, 200, T + 500], ["d.txt", 0, 10, T],
      ["e.txt", 0, 5, T], ["g.bin", 0, 60, T], ["h.bin", 0, 50, T], ["big.dat", 0, 300000000, T], ["s.log", 0, 7, T]],
    "/home/ops/docs": [["r.md", 0, 5, T]],
  };
  window.__L = {
    "C:\\Users\\me": [["docs", 1, 0, T], ["Downloads", 1, 0, T], ["a.txt", 0, 120, T], ["b.txt", 0, 100, T + 3600], ["c.txt", 0, 250, T], ["d.txt", 0, 10, T + 1],
      ["e.txt", 0, 5, T + 7200], ["g.bin", 0, 60, T], ["h.bin", 0, 50, T], ["big.dat", 0, 300000000, T], ["l-only.txt", 0, 9, T]],
    "C:\\Users\\me\\Downloads": [["x.zip", 0, 1, T]],
    "C:\\Users\\me\\docs": [["r.md", 0, 5, T]],
  };
  window.__calls = [];
  window.__hashCalls = [];
  const inner = window.__TAURI_INTERNALS__.invoke;
  const sorted = (l) => l.slice().sort((a, b) => Number(!!b[1]) - Number(!!a[1]) || a[0].toLowerCase().localeCompare(b[0].toLowerCase()));
  window.__TAURI_INTERNALS__.invoke = async (cmd, args) => {
    if (!cmd.startsWith("plugin:")) window.__calls.push(cmd);
    if (cmd === "browser_list") {
      const p = args.path === "~" ? "/home/ops" : args.path;
      if (!window.__S[p]) throw "no such folder: " + p;
      return { path: p, hidden: 0, entries: sorted(window.__S[p]).map(([name, d, size, m]) => ({ name, is_dir: !!d, is_symlink: false, size, modified: m, mode: d ? 0o755 : 0o644, uid: 1000, gid: 1000, owner: "ops", group: "ops", access: null })) };
    }
    if (cmd === "local_list") {
      const p = !args.path || args.path === "~" ? "C:\\Users\\me" : args.path;
      if (!window.__L[p]) throw "그런 폴더가 없습니다: " + p;
      const parent = p === "C:\\Users\\me" ? "C:\\Users" : "C:\\Users\\me";
      return { path: p, parent, hidden: 0, skipped: 0, entries: sorted(window.__L[p]).map(([name, d, size, m]) => ({ name, is_dir: !!d, is_symlink: false, size, modified: m })) };
    }
    if (cmd === "compare_hashes") {
      window.__hashCalls.push(args);
      if (window.__HASH_FAIL) throw "sha256sum failed";
      return args.names.map((name) => name === "h.bin" ? { name, verdict: "different", note: null }
        : name === "big.dat" ? { name, verdict: "unknown", note: "big" } : { name, verdict: "same", note: null });
    }
    return inner(cmd, args);
  };
}

(async () => {
  const b = await chromium.launch(); const ctx = await b.newContext({ locale: "ko-KR", viewport: { width: 1360, height: 800 } });
  await ctx.addInitScript({ path: path.resolve(mock) });
  await ctx.addInitScript(layer);
  const p = await ctx.newPage(); const errors = [];
  p.on("pageerror", (e) => errors.push(e.message)); p.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await p.goto("http://localhost:4199/"); await p.waitForSelector("text=처음 오셨네요");
  const [pw, pw2] = await p.$$("input[type=password]");
  await pw.fill("correct horse battery"); await pw2.fill("correct horse battery"); await p.click("text=볼트 만들기");
  await p.waitForSelector(".recovery"); await p.check("#saved"); await p.click("button:has-text('확인')"); await p.waitForSelector(".shell");
  await p.click("button.item:has-text('키')");
  await p.click("text=새 키 생성"); await p.fill(".modal input[type=text]", "k"); await p.click(".modal button:has-text('생성')");
  await p.waitForSelector(".keycard");
  await p.click("button.item:has-text('서버')");
  await p.click("button[title='서버 추가']"); await p.click(".ctxmenu button:has-text('🖥 서버 추가')");
  const t = await p.$$(".modal input[type=text]");
  await t[0].fill("미니PC"); await t[1].fill("ops"); await t[2].fill("10.0.0.5");
  await p.click(".modal button:has-text('추가')");
  await p.waitForSelector(".server:has-text('미니PC')");
  const shot = (n) => shots ? p.screenshot({ path: path.join(shots, n) }) : null;
  const ev = (f, a) => p.evaluate(f, a);
  const summary = () => p.evaluate(() => document.querySelector(".cmp-sum")?.textContent ?? null);
  const classOf = (side, name) => p.evaluate(([s, n]) => document.querySelector(`.${s}-panel .frow[data-name="${n}"]`)?.className ?? null, [side, name]);
  const rowStyle = (side, name) => p.evaluate(([s, n]) => { const r = document.querySelector(`.${s}-panel .frow[data-name="${n}"]`); return r ? getComputedStyle(r).boxShadow : null; }, [side, name]);
  const hasMark = (side, name, cls) => p.evaluate(([s, n, c]) => !!document.querySelector(`.${s}-panel .frow[data-name="${n}"] .cmpmark.${c}`), [side, name, cls]);
  const ghosts = (side) => p.$$eval(`.${side}-panel .frow[data-ghost]`, (e) => e.map((x) => x.dataset.ghost));
  const noCompare = () => p.evaluate(() => !document.querySelector(".cmp-sum") && !document.querySelector(".frow.cmp-only, .frow.cmp-diff, .frow.cmp-same, .frow.cmp-ghost"));
  const runBtn = () => p.$(".cmp-run");
  const runEnabled = async () => !(await (await runBtn()).isDisabled());

  // ---- connect a server; the dock has the server panel only --------------------------------------
  await p.click(".server:has-text('미니PC') button.conn");
  await p.waitForSelector(".modal:has-text('호스트 키 확인')");
  await p.click(".modal button:has-text('지문을 확인했으며 신뢰')");
  await p.waitForSelector(".tab");
  await p.waitForSelector(".files-panel .frow");
  ok(!!(await runBtn()), "the 비교 button is in the dock");
  ok(!(await runEnabled()), "server panel only: 비교 is disabled");
  ok((await ev(() => document.querySelector(".cmp-run").title)).includes("둘 다 열고"), "disabled button explains why");

  // ---- both panels open -----------------------------------------------------------------------------
  await p.click(".local-toggle");
  await p.waitForSelector(".local-panel .frow");
  await p.waitForFunction(() => !document.querySelector(".cmp-run").disabled);
  ok(await runEnabled(), "both panels open: 비교 is enabled");
  ok(await noCompare(), "nothing is painted before pressing 비교");
  ok(!(await ev(() => document.querySelector(".cmp-exact-in").checked)), "SHA-256 option is off by default");

  // ---- plain compare ---------------------------------------------------------------------------------
  await p.click(".cmp-run");
  await p.waitForSelector(".cmp-sum");
  ok((await summary()) === "다름 3 · 한쪽에만 4 · 같음 6", "summary: " + (await summary()));
  ok(await p.isVisible(".cmp-off"), "비교 끄기 is offered");
  // colors
  const BLUE = "96, 165, 250", ORANGE = "251, 146, 60";
  ok((await rowStyle("files", "srvonly")).includes(BLUE) && (await rowStyle("files", "s.log")).includes(BLUE), "server-only rows are blue in the server panel");
  ok((await rowStyle("local", "l-only.txt")).includes(BLUE) && (await rowStyle("local", "Downloads")).includes(BLUE), "PC-only rows are blue in the PC panel");
  ok((await rowStyle("files", "e.txt")).includes(ORANGE), "e.txt (time differs) is orange too");
  ok((await rowStyle("files", "b.txt")).includes(ORANGE) && (await rowStyle("local", "b.txt")).includes(ORANGE), "b.txt (time differs) is orange on both sides");
  ok((await rowStyle("files", "c.txt")).includes(ORANGE) && (await rowStyle("local", "c.txt")).includes(ORANGE), "c.txt (size differs) is orange on both sides");
  ok(/cmp-same/.test(await classOf("files", "a.txt")) && /cmp-same/.test(await classOf("local", "a.txt")), "a.txt is same (dimmed)");
  ok(/cmp-same/.test(await classOf("files", "d.txt")), "d.txt differs by 1 s only: same (tolerance 2 s)");
  ok(/cmp-same/.test(await classOf("files", "docs")) && /cmp-same/.test(await classOf("local", "docs")), "a folder on both sides is same");
  ok(/cmp-same/.test(await classOf("files", "h.bin")), "without SHA-256, same size and time is same");
  // newer marker: b.txt is newer on the PC, c.txt newer on the server, size-only/equal-time differences have none
  ok((await hasMark("local", "b.txt", "newer")) && !(await hasMark("files", "b.txt", "newer")), "▲ on the PC side of b.txt (newer there)");
  ok((await hasMark("files", "c.txt", "newer")) && !(await hasMark("local", "c.txt", "newer")), "▲ on the server side of c.txt (newer there)");
  ok(!(await hasMark("files", "a.txt", "newer")) && !(await hasMark("local", "a.txt", "newer")), "no ▲ on files that are the same");
  // ghost rows
  ok(JSON.stringify(await ghosts("files")) === JSON.stringify(["Downloads", "l-only.txt"]), "server panel placeholders: " + JSON.stringify(await ghosts("files")));
  ok(JSON.stringify(await ghosts("local")) === JSON.stringify(["srvonly", "s.log"]), "PC panel placeholders: " + JSON.stringify(await ghosts("local")));
  ok((await p.textContent(".files-panel .frow[data-ghost='l-only.txt'] .fsize")) === "없음", "placeholder says 없음");
  // rows line up
  const lineUp = await ev(() => {
    const top = (pane) => { const l = document.querySelector(`.${pane}-panel .flist`).getBoundingClientRect().top; return [...document.querySelectorAll(`.${pane}-panel .frow`)].map((r) => [(r.dataset.name ?? r.dataset.ghost), Math.round(r.getBoundingClientRect().top - l)]); };
    const a = top("files"), b = top("local");
    return a.length === b.length && a.every(([n, y], i) => b[i][0] === n && b[i][1] === y);
  });
  ok(lineUp, "both panels list the same names at the same heights");
  // a placeholder cannot be selected or dragged
  await p.click(".files-panel .frow[data-ghost='l-only.txt']");
  ok((await p.$$(".files-panel .frow.sel")).length === 0, "clicking a placeholder selects nothing");
  // the one-time clock note
  ok(await p.isVisible(".cmp-clock"), "clock note shown the first time");
  if (shots) { await p.waitForTimeout(3000); await shot("cmp-1-plain.png"); }
  await p.click(".cmp-clock button");
  ok(!(await p.$(".cmp-clock")), "clock note can be dismissed");

  // ---- clear -------------------------------------------------------------------------------------------
  await p.click(".cmp-off");
  ok(await noCompare(), "비교 끄기 removes the summary, colors and placeholders");
  ok(await runEnabled(), "and the button is ready again");

  // ---- a refresh with the same content keeps it; changed content clears it ------------------------------
  await p.click(".cmp-run"); await p.waitForSelector(".cmp-sum");
  ok(!(await p.$(".cmp-clock")), "the clock note does not come back");
  await p.click(".files-panel .fbar button[title='새로고침']");
  await p.waitForFunction(() => !document.querySelector(".files-panel .fmsg") || true);
  await p.waitForTimeout(200);
  ok((await summary()) === "다름 3 · 한쪽에만 4 · 같음 6", "refreshing the server folder (same content) keeps the compare");
  await ev(() => { window.__S["/home/ops"].push(["new.txt", 0, 1, 1780000000]); });
  await p.click(".files-panel .fbar button[title='새로고침']");
  await p.waitForFunction(() => !document.querySelector(".cmp-sum"));
  ok(await noCompare(), "refreshing the server folder with changed content clears the compare");
  await ev(() => { window.__S["/home/ops"] = window.__S["/home/ops"].filter((e) => e[0] !== "new.txt"); });
  await p.click(".files-panel .fbar button[title='새로고침']"); await p.waitForSelector(".files-panel .frow");
  await p.waitForTimeout(150);

  await p.click(".cmp-run"); await p.waitForSelector(".cmp-sum");
  await ev(() => { window.__L["C:\\Users\\me"].push(["late.txt", 0, 1, 1780000000]); });
  await p.click(".local-panel .fbar button[title='새로고침']");
  await p.waitForFunction(() => !document.querySelector(".cmp-sum"));
  ok(await noCompare(), "refreshing the PC folder with changed content clears the compare");
  await ev(() => { window.__L["C:\\Users\\me"] = window.__L["C:\\Users\\me"].filter((e) => e[0] !== "late.txt"); });
  await p.click(".local-panel .fbar button[title='새로고침']"); await p.waitForTimeout(200);

  // ---- navigation clears it ------------------------------------------------------------------------------
  await p.click(".cmp-run"); await p.waitForSelector(".cmp-sum");
  await p.dblclick(".files-panel .frow[data-name='docs']");
  await p.waitForFunction(() => document.querySelector(".files-panel .fpath").value === "/home/ops/docs");
  ok(await noCompare(), "opening a folder in the server panel clears the compare");
  ok(await runEnabled(), "and 비교 is ready for the new folders");
  await p.click(".files-panel .fbar button[title='위 폴더']");
  await p.waitForFunction(() => document.querySelector(".files-panel .fpath").value === "/home/ops");
  await p.waitForSelector(".files-panel .frow[data-name='a.txt']");
  await p.click(".cmp-run"); await p.waitForSelector(".cmp-sum");
  await p.dblclick(".local-panel .frow[data-name='Downloads']");
  await p.waitForFunction(() => document.querySelector(".local-panel .fpath").value === "C:\\Users\\me\\Downloads");
  ok(await noCompare(), "opening a folder in the PC panel clears the compare");
  await p.click(".local-panel .fbar button[title='위 폴더']");
  await p.waitForFunction(() => document.querySelector(".local-panel .fpath").value === "C:\\Users\\me");
  await p.waitForSelector(".local-panel .frow[data-name='a.txt']");

  // ---- the SHA-256 option ----------------------------------------------------------------------------------
  await p.check(".cmp-exact-in");
  await p.click(".cmp-run"); await p.waitForSelector(".cmp-sum");
  await p.waitForTimeout(300);
  ok((await summary()) === "다름 2 · 한쪽에만 4 · 같음 7", "exact: summary " + (await summary()));
  ok(/cmp-diff/.test(await classOf("files", "h.bin")) && /cmp-diff/.test(await classOf("local", "h.bin")), "h.bin (same size and time, different content) is orange");
  ok((await hasMark("files", "h.bin", "content")) && (await hasMark("local", "h.bin", "content")), "h.bin is marked ≠ (content differs)");
  ok(/cmp-same/.test(await classOf("files", "g.bin")) && (await hasMark("files", "g.bin", "ok")), "g.bin has the same content: same, marked ✓");
  ok(await p.isVisible(".cmp-skip:has-text('256 MiB')"), "files too big to hash are reported: " + (await p.textContent(".cmp-skip")));
  const hc = await ev(() => window.__hashCalls);
  ok(hc.length === 1 && hc[0].id && hc[0].serverDir === "/home/ops" && hc[0].localDir === "C:\\Users\\me", "one hash request for the two folders");
  ok(JSON.stringify([...hc[0].names].sort()) === JSON.stringify(["a.txt", "b.txt", "big.dat", "d.txt", "e.txt", "g.bin", "h.bin"]), "only same-named files of the same size are hashed: " + hc[0].names);
  ok(["b.txt", "e.txt"].includes(hc[0].names[0]) && ["b.txt", "e.txt"].includes(hc[0].names[1]), "files that already differ are hashed first: " + hc[0].names);
  ok(/cmp-same/.test(await classOf("local", "b.txt")) && !(await hasMark("local", "b.txt", "newer")) && (await hasMark("local", "b.txt", "ok")), "b.txt: time differs but the content is the same: same, no ▲, marked ✓");
  await shot("cmp-2-exact.png");
  await p.click(".cmp-off");
  // a failing hash request is reported and nothing is painted
  await ev(() => { window.__HASH_FAIL = true; });
  await p.click(".cmp-run");
  await p.waitForSelector(".toast.err");
  ok(await noCompare() && await runEnabled(), "a failed hash request paints nothing and can be retried");
  await ev(() => { window.__HASH_FAIL = false; });
  await p.uncheck(".cmp-exact-in");

  // ---- closing a panel clears it ------------------------------------------------------------------------------
  await p.click(".cmp-run"); await p.waitForSelector(".cmp-sum");
  await p.click(".local-toggle");
  ok(await noCompare(), "closing the PC panel clears the compare");
  ok(!(await runEnabled()), "and 비교 is disabled again");
  await p.click(".local-toggle"); await p.waitForSelector(".local-panel .frow");
  ok(await noCompare(), "reopening the PC panel does not bring the old result back");

  // ---- read-only: no command that writes, deletes or transfers ---------------------------------------------------
  const calls = await ev(() => window.__calls);
  const bad = calls.filter((c) => /upload|download|remove|rename|mkdir|write_text|sftp_/.test(c));
  ok(bad.length === 0, "no write / delete / transfer command was called (" + [...new Set(calls)].join(", ") + ")");

  ok(errors.length === 0, "no page errors: " + errors.join(" | "));
  await b.close(); srv.close();
  console.log(fails ? `\n${fails} FAILED` : "\nALL PASSED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
