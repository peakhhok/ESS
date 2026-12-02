import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync, spawnSync } from "node:child_process";
import { mismatches, readVersions, setVersions } from "./versions.mjs";
import { buildLatest } from "./make-latest-json.mjs";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FILES = ["Cargo.toml", "app/src-tauri/tauri.conf.json", "app/package.json", "app/package-lock.json"];

function sandbox() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ess-rel-"));
  for (const f of FILES) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.copyFileSync(path.join(repo, f), path.join(dir, f));
  }
  return dir;
}

test("the repository's own version fields are consistent right now", () => {
  const v = readVersions(repo);
  const first = Object.values(v)[0];
  assert.match(first, /^\d+\.\d+\.\d+$/);
  assert.deepEqual(mismatches(repo, first), [], JSON.stringify(v));
});

test("bump changes every location and nothing else in Cargo.toml", () => {
  const dir = sandbox();
  const before = fs.readFileSync(path.join(dir, "Cargo.toml"), "utf8");
  setVersions(dir, "9.8.7");
  assert.deepEqual(mismatches(dir, "9.8.7"), []);
  const after = fs.readFileSync(path.join(dir, "Cargo.toml"), "utf8");
  assert.equal(after.replace(/9\.8\.7/, "X"), before.replace(/\d+\.\d+\.\d+/, "X"), "only the workspace version changed");
  assert.ok(after.includes("[profile.release]"), "rest of the file intact");
});

test("bump rejects malformed versions", () => {
  const dir = sandbox();
  for (const bad of ["1.2", "v1.2.3", "1.2.3-beta", "", "1.2.3; rm"]) assert.throws(() => setVersions(dir, bad), bad);
});

test("check-version CLI fails on mismatch and passes after bump", () => {
  const dir = sandbox();
  setVersions(dir, "1.2.3");
  fs.writeFileSync(path.join(dir, "app/package.json"), JSON.stringify({ ...JSON.parse(fs.readFileSync(path.join(dir, "app/package.json"))), version: "1.2.4" }));
  const cli = path.join(repo, "scripts/check-version.mjs");
  // the CLI inspects the real repo root; emulate by copying the script next to the sandbox
  fs.mkdirSync(path.join(dir, "scripts"));
  for (const f of ["check-version.mjs", "versions.mjs"]) fs.copyFileSync(path.join(repo, "scripts", f), path.join(dir, "scripts", f));
  const run = (v) => spawnSync("node", [path.join(dir, "scripts/check-version.mjs"), v], { encoding: "utf8" });
  const bad = run("1.2.3");
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /app\/package\.json: 1\.2\.4/);
  setVersions(dir, "1.2.3");
  assert.equal(run("1.2.3").status, 0);
  assert.equal(run("not-a-version").status, 2);
  assert.ok(cli);
});

test("latest.json has the shape tauri-plugin-updater expects", () => {
  const j = buildLatest({
    version: "0.2.0",
    notes: "  fixes\n",
    url: "https://github.com/o/r/releases/download/v0.2.0/App_0.2.0_x64-setup.exe",
    signature: "dW50cnVzdGVk\n",
    pubDate: "2026-12-02T00:00:00.000Z",
  });
  assert.deepEqual(j, {
    version: "0.2.0",
    notes: "fixes",
    pub_date: "2026-12-02T00:00:00.000Z",
    platforms: { "windows-x86_64": { signature: "dW50cnVzdGVk", url: "https://github.com/o/r/releases/download/v0.2.0/App_0.2.0_x64-setup.exe" } },
  });
});

test("latest.json refuses unsigned builds, http urls and bad versions; empty notes get a default", () => {
  const ok = { version: "1.0.0", notes: "", url: "https://x/y.exe", signature: "sig" };
  assert.equal(buildLatest(ok).notes, "EasySecureSSH v1.0.0");
  assert.throws(() => buildLatest({ ...ok, signature: "  \n" }), /signature/);
  assert.throws(() => buildLatest({ ...ok, url: "http://x/y.exe" }), /https/);
  assert.throws(() => buildLatest({ ...ok, version: "1.0" }), /version/);
});

test("make-latest-json CLI end to end", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ess-latest-"));
  fs.writeFileSync(path.join(dir, "n.txt"), "what changed\n");
  fs.writeFileSync(path.join(dir, "s.sig"), "SIGNATURE\n");
  execFileSync("node", [path.join(repo, "scripts/make-latest-json.mjs"), "--version", "0.3.1", "--notes-file", path.join(dir, "n.txt"),
    "--url", "https://github.com/o/r/releases/download/v0.3.1/a.exe", "--sig-file", path.join(dir, "s.sig"), "--out", path.join(dir, "latest.json")]);
  const j = JSON.parse(fs.readFileSync(path.join(dir, "latest.json"), "utf8"));
  assert.equal(j.version, "0.3.1");
  assert.equal(j.platforms["windows-x86_64"].signature, "SIGNATURE");
  const fail = spawnSync("node", [path.join(repo, "scripts/make-latest-json.mjs"), "--version", "0.3.1"], { encoding: "utf8" });
  assert.notEqual(fail.status, 0);
});

import { check, publicKeyId, signatureKeyId } from "./check-updater-key.mjs";

const fx = (n) => fs.readFileSync(path.join(repo, "scripts/fixtures", n), "utf8");

test("updater key guard accepts a matching key/signature pair", () => {
  assert.equal(publicKeyId(fx("test-public.key.pub")), signatureKeyId(fx("test-signature.sig")));
  assert.match(check(fx("test-public.key.pub"), fx("test-signature.sig")), /^[0-9a-f]{16}$/);
});

test("updater key guard rejects a different key, the placeholder and garbage", () => {
  // same layout, different key id bytes
  const pubText = Buffer.from(fx("test-public.key.pub").trim(), "base64").toString("utf8").split("\n");
  const raw = Buffer.from(pubText[1], "base64");
  raw[5] ^= 0xff;
  pubText[1] = raw.toString("base64");
  const otherPub = Buffer.from(pubText.join("\n")).toString("base64");
  assert.throws(() => check(otherPub, fx("test-signature.sig")), /mismatch/);
  assert.throws(() => check("UNCONFIGURED - paste key", fx("test-signature.sig")), /placeholder/);
  assert.throws(() => check("bm90IGEga2V5", fx("test-signature.sig")), /not a valid minisign/);
});

test("the committed updater.pub is either the placeholder or a valid minisign public key", () => {
  const pub = fs.readFileSync(path.join(repo, "app/src-tauri/updater.pub"), "utf8");
  if (pub.startsWith("UNCONFIGURED")) return;
  assert.match(publicKeyId(pub), /^[0-9a-f]{16}$/);
});
