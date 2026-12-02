#!/usr/bin/env node
// Builds the `latest.json` feed that the in-app updater reads.
// Usage: node scripts/make-latest-json.mjs --version 0.2.0 --notes-file notes.txt \
//          --url https://github.com/OWNER/REPO/releases/download/v0.2.0/App_0.2.0_x64-setup.exe \
//          --sig-file App_0.2.0_x64-setup.exe.sig --out latest.json
import fs from "node:fs";
import { SEMVER } from "./versions.mjs";

export function buildLatest({ version, notes, url, signature, pubDate = new Date().toISOString() }) {
  if (!SEMVER.test(version)) throw new Error(`bad version "${version}"`);
  if (!url.startsWith("https://")) throw new Error("update url must be https");
  if (!signature.trim()) throw new Error("signature is empty (was the build signed?)");
  return {
    version,
    notes: notes.trim() || `EasySecureSSH v${version}`,
    pub_date: pubDate,
    platforms: {
      "windows-x86_64": { signature: signature.trim(), url },
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("make-latest-json.mjs")) {
  const arg = (name) => {
    const i = process.argv.indexOf(`--${name}`);
    if (i < 0 || !process.argv[i + 1]) {
      console.error(`missing --${name}`);
      process.exit(2);
    }
    return process.argv[i + 1];
  };
  try {
    const json = buildLatest({
      version: arg("version"),
      notes: fs.readFileSync(arg("notes-file"), "utf8"),
      url: arg("url"),
      signature: fs.readFileSync(arg("sig-file"), "utf8"),
    });
    fs.writeFileSync(arg("out"), JSON.stringify(json, null, 2) + "\n");
    console.log(`wrote ${arg("out")} for v${json.version}`);
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
