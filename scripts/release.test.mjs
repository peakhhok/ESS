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
  assert.match(first, /^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/);
  assert.deepEqual(mismatches(repo, first), [], JSON.stringify(v));
});

test("bump changes every location and nothing else in Cargo.toml", () => {
  const dir = sandbox();
  const before = fs.readFileSync(path.join(dir, "Cargo.toml"), "utf8");
  setVersions(dir, "9.8.7");
  assert.deepEqual(mismatches(dir, "9.8.7"), []);
  const after = fs.readFileSync(path.join(dir, "Cargo.toml"), "utf8");
  assert.equal(after.replace(/9\.8\.7/, "X"), before.replace(/\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?/, "X"), "only the workspace version changed");
  assert.ok(after.includes("[profile.release]"), "rest of the file intact");
});

test("bump rejects malformed versions", () => {
  const dir = sandbox();
  for (const bad of ["1.2", "v1.2.3", "1.2.3-", "1.2.3-be ta", "1.2.3-beta..1", "", "1.2.3; rm"]) assert.throws(() => setVersions(dir, bad), bad);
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

import { check, publicKeyId, pubkeyFromConfig, signatureKeyId } from "./check-updater-key.mjs";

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
  assert.throws(() => check("", fx("test-signature.sig")), /no updater public key/);
  assert.throws(() => check("bm90IGEga2V5", fx("test-signature.sig")), /not a valid minisign/);
});

test("tauri.conf.json carries a real minisign public key (the Tauri CLI needs it to sign)", () => {
  // A previous release failed at the signing step because this value was empty.
  const conf = fs.readFileSync(path.join(repo, "app/src-tauri/tauri.conf.json"), "utf8");
  const key = pubkeyFromConfig(conf);
  assert.notEqual(key, "", "plugins.updater.pubkey must be set");
  assert.match(publicKeyId(key), /^[0-9a-f]{16}$/);
  const text = Buffer.from(key, "base64").toString("utf8");
  assert.match(text, /^untrusted comment: minisign public key: /, "must be a PUBLIC key");
  assert.ok(!/secret/i.test(text), "must not be a secret key");
});

test("the requireSignedVersion downgrade guard stays enabled", () => {
  const conf = JSON.parse(fs.readFileSync(path.join(repo, "app/src-tauri/tauri.conf.json"), "utf8"));
  assert.equal(conf.plugins.updater.requireSignedVersion, true);
  assert.ok(conf.plugins.updater.endpoints.every((e) => e.startsWith("https://")));
});

test("check-updater-key CLI reads the key from tauri.conf.json", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ess-key-"));
  const conf = path.join(dir, "tauri.conf.json");
  fs.writeFileSync(conf, JSON.stringify({ plugins: { updater: { pubkey: fx("test-public.key.pub").trim() } } }));
  const cli = path.join(repo, "scripts/check-updater-key.mjs");
  const sig = path.join(repo, "scripts/fixtures/test-signature.sig");
  assert.equal(spawnSync("node", [cli, conf, sig], { encoding: "utf8" }).status, 0);
  fs.writeFileSync(conf, JSON.stringify({ plugins: { updater: { pubkey: "" } } }));
  const empty = spawnSync("node", [cli, conf, sig], { encoding: "utf8" });
  assert.equal(empty.status, 1);
  assert.match(empty.stderr, /no updater public key/);
});

test("a pre-release version is accepted by bump, check and the feed", () => {
  const dir = sandbox();
  setVersions(dir, "0.3.2-beta.1");
  assert.deepEqual(mismatches(dir, "0.3.2-beta.1"), []);
  const j = buildLatest({ version: "0.3.2-beta.1", notes: "n", url: "https://x/y.exe", signature: "sig" });
  assert.equal(j.version, "0.3.2-beta.1");
});

test("the three products have their own app identifier, product name and update feed, and share the signing key", () => {
  const read = (f) => JSON.parse(fs.readFileSync(path.join(repo, "app/src-tauri", f), "utf8"));
  const base = read("tauri.conf.json");
  const host = read("tauri.host.conf.json");
  const member = read("tauri.member.conf.json");
  const ids = [base.identifier, host.identifier, member.identifier];
  assert.equal(new Set(ids).size, 3, "a shared identifier would share the data folder");
  const names = [base.productName, host.productName, member.productName];
  assert.equal(new Set(names).size, 3);
  // installer names are looked up by product name prefix: no name may start with another one followed by "_"
  for (const n of names) assert.match(n, /^[A-Za-z0-9-]+$/, "no spaces: the file name becomes a download URL");
  const feeds = [base, host, member].map((c) => c.plugins.updater.endpoints[0].split("/").pop());
  assert.deepEqual(feeds, ["latest.json", "latest-org-admin.json", "latest-org-member.json"]);
  // an overlay must never replace the signing key every installed copy trusts
  assert.equal(host.plugins.updater.pubkey, undefined);
  assert.equal(member.plugins.updater.pubkey, undefined);
});
