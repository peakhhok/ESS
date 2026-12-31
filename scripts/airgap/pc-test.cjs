// Closed-network mode on a real Windows PC: what do the app and its WebView2 send out of the machine?
// Run by .github/workflows/airgap.yml on a throw-away runner: it turns on Windows' connection auditing and the DNS
// client log, drives the built app over WebView2's debugging port (debug-*.conf.json), and reads the logs back per phase.
//   node pc-test.cjs <personal exe> <member exe> <organization admin exe> <out dir>
const { spawn, execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright-core");

const [personal, member, host, outDir] = process.argv.slice(2);
fs.mkdirSync(outDir, { recursive: true });
const PORT = 9222;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const minutes = Number(process.env.ESS_IDLE_MINUTES || 11);

const ps = (script) => execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });

function auditOn() {
  // by GUID, so that the runner's language does not matter: connections, and process creation for the family tree
  for (const id of ["{0CCE9226-69AE-11D9-BED3-505054503030}", "{0CCE922B-69AE-11D9-BED3-505054503030}"])
    execFileSync("auditpol", ["/set", `/subcategory:${id}`, "/success:enable", "/failure:enable"]);
  execFileSync("wevtutil", ["sl", "Security", "/ms:1073741824"]);
  execFileSync("wevtutil", ["sl", "Microsoft-Windows-DNS-Client/Operational", "/e:true", "/ms:104857600"]);
}

/** Events of one log since `from`, each as its data fields. */
function events(log, ids, from) {
  const out = ps(`$ErrorActionPreference='Stop'
    try {
      Get-WinEvent -FilterHashtable @{LogName='${log}'; Id=${ids.join(",")}; StartTime=[datetime]'${from.toISOString()}'} | ForEach-Object {
        $x=[xml]$_.ToXml(); $h=[ordered]@{Id=$_.Id; Pid=$_.ProcessId}
        foreach($d in $x.Event.EventData.Data){ $h[$d.Name]=[string]$d.'#text' }
        $h | ConvertTo-Json -Compress }
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    exit 0`);
  return out.split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l));
}

const loopback = (a) => /^127\./.test(a) || a === "::1" || a === "0.0.0.0" || a === "::";

/** What the app's processes (the exe and everything started under it) sent out since `from`. */
function sentSince(from, exe) {
  const base = path.basename(exe).toLowerCase();
  const family = new Map(); // pid -> image name
  const made = events("Security", [4688], from).reverse();
  for (const e of made) {
    const name = path.win32.basename(e.NewProcessName || "").toLowerCase();
    const pid = Number(e.NewProcessId), parent = Number(e.ProcessId);
    if (name === base || family.has(parent)) family.set(pid, name);
  }
  const conns = new Map();
  for (const e of events("Security", [5156, 5157], from)) {
    const pid = Number(e.ProcessID);
    if (!family.has(pid) || e.Direction !== "%%14593" || loopback(e.DestAddress)) continue;
    const proto = e.Protocol === "6" ? "tcp" : e.Protocol === "17" ? "udp" : `ip${e.Protocol}`;
    const key = `${family.get(pid)} -> ${e.DestAddress}:${e.DestPort}/${proto}${e.Id === 5157 ? " (blocked)" : ""}`;
    conns.set(key, (conns.get(key) || 0) + 1);
  }
  const names = new Map();
  for (const e of events("Microsoft-Windows-DNS-Client/Operational", [3006, 3008], from)) {
    const pid = Number(e.Pid);
    if (!family.has(pid) || !e.QueryName || /^(localhost|ipc\.localhost|tauri\.localhost)$/i.test(e.QueryName)) continue;
    const key = `${family.get(pid)} asks for ${e.QueryName}`;
    names.set(key, (names.get(key) || 0) + 1);
  }
  return { processes: [...new Set(family.values())], connections: [...conns], lookups: [...names] };
}

let child = null;
async function start(exe) {
  let exited = null, why = "nothing listened on the debugging port";
  child = spawn(exe, [], { stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (d) => (output += d));
  child.stderr.on("data", (d) => (output += d));
  child.on("exit", (code) => (exited = code));
  for (let i = 0; i < 90; i++) {
    await sleep(1000);
    if (exited !== null) { why = `the app ended with code ${exited}`; break; }
    let browser = null;
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORT}`);
      const page = browser.contexts()[0].pages().find((p) => p.url() !== "about:blank");
      if (!page) { why = "connected, but no page"; await browser.close(); continue; }
      await page.locator(".center-screen, .shell").first().waitFor({ state: "attached", timeout: 20000 });
      return { browser, page };
    } catch (e) {
      why = e.message.split("\n")[0];
      if (browser) {
        const p = browser.contexts()[0].pages()[0];
        if (p) why += ` | page ${p.url()} : ${(await p.content().catch(() => "")).slice(0, 300)}`;
        await browser.close().catch(() => {});
      }
    }
  }
  const procs = ps("Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'ess-|webview2' } | Select-Object -First 4 -ExpandProperty CommandLine");
  throw new Error(`${exe}: no window to drive: ${why}\n${output.slice(0, 500)}\n${procs.slice(0, 1500)}`);
}

async function stop(app) {
  await app.browser.close().catch(() => {});
  try { execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" }); } catch { /* gone */ }
  await sleep(5000);
}

const running = (exe) => Number(ps(`@(Get-Process -Name '${path.basename(exe, ".exe")}' -ErrorAction SilentlyContinue).Count`).trim());
// The app's own windows, found by title: .NET's MainWindowHandle may be any of the process's windows, the single-instance
// helper's invisible one among them.
const WINDOWS_PS1 = String.raw`param([int]$ProcId, [switch]$Minimize)
Add-Type -TypeDefinition @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class AppWindows {
  delegate bool Each(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each e, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h, int how);
  public static List<IntPtr> Of(uint wanted) {
    var found = new List<IntPtr>();
    EnumWindows((h, l) => {
      uint pid; GetWindowThreadProcessId(h, out pid);
      var title = new StringBuilder(256); GetWindowText(h, title, 256);
      if (pid == wanted && IsWindowVisible(h) && title.ToString().StartsWith("EasySecureSSH", StringComparison.Ordinal)) found.Add(h);
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
'@
foreach ($h in [AppWindows]::Of($ProcId)) {
  if ($Minimize) { $null = [AppWindows]::ShowWindowAsync($h, 6); Start-Sleep -Seconds 2 }
  "$h $([AppWindows]::IsIconic($h))"
}
`;
function windows(minimize) {
  const file = path.join(outDir, "windows.ps1");
  fs.writeFileSync(file, WINDOWS_PS1);
  const args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file, "-ProcId", String(child.pid)];
  if (minimize) args.push("-Minimize");
  return execFileSync("powershell", args, { encoding: "utf8" }).split(/\r?\n/).filter(Boolean).map((l) => l.endsWith("True"));
}

/** Starting the app again must end the new process at once and bring the running window back. */
async function twice(exe) {
  const before = windows(true); // one app window at this point, minimized
  const again = spawn(exe, [], { stdio: "ignore" });
  const code = await new Promise((r) => { again.on("exit", r); setTimeout(() => r("still running"), 30000); });
  await sleep(2000);
  const count = running(exe), after = windows(false), alive = child.exitCode === null;
  const ok = code === 0 && count === 1 && alive && before.length === 1 && before[0] && after.length === 1 && !after[0];
  say(`   started again: the second ended with ${code}, processes ${count}, first alive ${alive}, windows minimized [${before}] -> [${after}]: ${ok ? "OK" : "FAIL"}`);
  if (!ok) failed = true;
  if (code === "still running") again.kill();
}

/** Two starts at the same moment (a double click that fired twice) must leave one. */
async function together(exe) {
  const both = [spawn(exe, [], { stdio: "ignore" }), spawn(exe, [], { stdio: "ignore" })];
  await sleep(20000);
  const count = running(exe);
  say(`   two started at once: processes ${count}: ${count === 1 ? "OK" : "FAIL"}`);
  if (count !== 1) failed = true;
  for (const c of both) try { execFileSync("taskkill", ["/PID", String(c.pid), "/T", "/F"], { stdio: "ignore" }); } catch { /* gone */ }
  await sleep(5000);
}

const invoke = (page, cmd, args = {}) =>
  page.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a).then((v) => ({ ok: true, v }), (e) => ({ ok: false, e: String(e) })), [cmd, args]);

/** Every page of the menu, one after the other. */
async function tour(page, log) {
  const seen = new Set();
  for (let round = 0; round < 4; round++) {
    const views = await page.$$eval(".nav [data-view]", (els) => els.map((e) => e.getAttribute("data-view")));
    for (const v of views) {
      if (seen.has(v)) continue;
      const el = page.locator(`.nav [data-view="${v}"]`).first();
      if (!(await el.isVisible().catch(() => false))) continue;
      seen.add(v);
      await el.click({ timeout: 5000 }).catch((e) => log(`could not open ${v}: ${e.message.split("\n")[0]}`));
      await page.waitForTimeout(2500);
    }
  }
  log(`pages opened: ${[...seen].join(" ")}`);
}

const lines = [];
const say = (s) => { console.log(s); lines.push(s); };
let failed = false;

function report(name, from, exe, expectNothing) {
  const r = sentSince(from, exe);
  say(`== ${name}`);
  say(`   processes: ${r.processes.join(", ")}`);
  for (const [k, n] of r.connections) say(`   ${k}  x${n}`);
  for (const [k, n] of r.lookups) say(`   ${k}  x${n}`);
  const total = r.connections.length + r.lookups.length;
  if (!r.processes.length) { failed = true; say("   FAIL: the app's processes were not seen; nothing is measured"); }
  else if (expectNothing === true) { if (total) failed = true; say(total ? "   FAIL: something left the machine" : "   OK: nothing left the machine"); }
  else if (expectNothing === false) { if (!total) failed = true; say(total ? "   OK: the control was seen" : "   FAIL: the control was not seen; a zero above proves nothing"); }
  else say(total ? `   NOTE: ${total} kinds of traffic (the mode is not on yet)` : "   NOTE: nothing left the machine (the mode is not on yet)");
}

const PW = "Airgap-test-" + Math.random().toString(36).slice(2) + "9!";

/** A product with a vault of its own: the personal app, and the organization admin app, which also makes an organization. */
async function runVault(label, exe, organization) {
  // ---- first run: a new vault, then the switch. Nothing is in closed-network mode before the click.
  let from = new Date();
  let app = await start(exe);
  let { page } = app;
  const pws = page.locator("input[type=password]");
  await pws.nth(0).fill(PW);
  await pws.nth(1).fill(PW);
  await page.locator("button[type=submit]").click();
  await page.locator("#saved").check({ timeout: 60000 });
  await page.locator(".modal-actions .btn.primary").click();
  await page.locator(".airgap-switch").click({ timeout: 30000 });
  await page.locator(".airgap-switch.on").waitFor({ timeout: 10000 });
  await sleep(30000);
  await stop(app);
  report(`${label}: first run, up to the moment the switch is turned on`, from, exe, null);

  // ---- closed: start, wait on the lock screen past its 10-minute recheck, unlock, open every page
  from = new Date();
  app = await start(exe);
  page = app.page;
  await sleep(minutes * 60000);
  await page.locator("input[type=password]").first().fill(PW);
  await page.locator("button[type=submit]").click();
  await page.locator(".airgap-switch.on").waitFor({ timeout: 60000 });
  if (organization) {
    // an organization starts taking members' sign-ins as soon as it is made: that listens, and must send nothing
    const made = await invoke(page, "org_call", { op: "create", args: { name: "airgap", root_username: "airgapadmin" } });
    const link = made.ok ? await invoke(page, "org_call", { op: "link_status", args: {} }) : made;
    say(`   organization: ${made.ok ? "made" : made.e.slice(0, 120)}, listening on ${link.ok ? link.v.listening : "?"}`);
    if (!link.ok || !link.v.listening) failed = true;
    await page.reload();
    await page.locator(".shell").first().waitFor({ timeout: 60000 });
  }
  await tour(page, (m) => say(`   ${m}`));
  // what the user sees (WebView2 showing a warning bar over the page would not be in a page screenshot)
  try {
    ps(`Add-Type -AssemblyName System.Windows.Forms,System.Drawing
      $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; $m=New-Object System.Drawing.Bitmap $b.Width,$b.Height
      [System.Drawing.Graphics]::FromImage($m).CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size); $m.Save('${path.join(outDir, "screen.png")}')`);
  } catch (e) { say(`   no screen picture: ${e.message.split("\n")[0]}`); }
  for (const cmd of ["check_update", "install_update", "ai_status"]) {
    const r = await invoke(page, cmd);
    say(`   ${cmd}: ${r.ok ? "answered without going out" : `refused (${r.e.slice(0, 60)})`}`);
  }
  // the window itself must have no way out either (WebView2 flags), whatever the page asked for
  const out = await page.evaluate(() => new Promise((r) => { const i = new Image(); i.onload = () => r("loaded"); i.onerror = () => r("refused"); i.src = "https://example.com/favicon.ico"; setTimeout(() => r("no answer"), 8000); }));
  say(`   an image from the internet, asked for by the page: ${out}`);
  if (out === "loaded") failed = true;
  await twice(exe);
  // a second window, which WebView2 only makes when its arguments match the first one's
  const second = await invoke(page, "open_window");
  say(`   second window: ${second.ok ? second.v : second.e.slice(0, 120)}`);
  if (!second.ok) failed = true;
  await sleep(3 * 60000);
  await stop(app);
  report(`${label}: closed-network mode`, from, exe, true);

  // ---- control: the switch off and one update check, to see that the measure sees it
  from = new Date();
  app = await start(exe);
  page = app.page;
  await page.locator("input[type=password]").first().fill(PW);
  await page.locator("button[type=submit]").click();
  await page.locator(".airgap-switch.on").click({ timeout: 60000 });
  await sleep(3000);
  const r = await invoke(page, "check_update");
  say(`   control check_update: ${r.ok ? "answered" : r.e.slice(0, 120)}`);
  await sleep(15000);
  await stop(app);
  report(`${label}: control (mode off, one update check)`, from, exe, false);
}

async function runMember() {
  let from = new Date();
  let app = await start(member);
  await app.page.locator(".airgap-switch").click({ timeout: 60000 });
  await app.page.locator(".airgap-switch.on").waitFor({ timeout: 10000 }).catch(async (e) => {
    throw new Error(`${e.message.split("\n")[0]} | on screen: ${(await app.page.locator("body").innerText()).slice(0, 400)}`);
  });
  await sleep(20000);
  await stop(app);
  report("member: first run, up to the moment the switch is turned on", from, member, null);

  from = new Date();
  app = await start(member);
  const kept = await app.page.locator(".airgap-switch.on").waitFor({ timeout: 30000 }).then(() => true, () => false);
  say(`   switch still on after a restart: ${kept}`);
  if (!kept) failed = true;
  await twice(member);
  await sleep(minutes * 60000);
  await stop(app);
  report("member: closed-network mode after a restart", from, member, true);
}

(async () => {
  auditOn();
  try {
    for (const exe of [personal, member, host]) await together(exe);
    await runVault("personal", personal, false);
    await runMember();
    await runVault("organization admin", host, true);
  } catch (e) {
    failed = true;
    say(`FAIL: ${e.stack || e}`);
  }
  fs.writeFileSync(path.join(outDir, "airgap.txt"), lines.join("\n") + "\n");
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, "```\n" + lines.join("\n") + "\n```\n");
  process.exit(failed ? 1 : 0);
})();
