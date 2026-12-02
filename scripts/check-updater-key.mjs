#!/usr/bin/env node
// Guard for the release workflow: the update signature must come from the key pair whose public half
// is compiled into the app. A mismatch would publish a release that NO installed copy can accept.
//
// Usage: node scripts/check-updater-key.mjs app/src-tauri/tauri.conf.json path/to/installer.exe.sig
//
// The public key lives in tauri.conf.json (plugins.updater.pubkey); a plain key file is accepted too.
// Both the key and the signature are base64 of a minisign text file; the second line of each carries
//   2 bytes algorithm + 8 bytes key id + payload.
import fs from "node:fs";

const decodeText = (b64) => Buffer.from(b64.trim(), "base64").toString("utf8");

function keyIdOf(minisignText, what) {
  const line = minisignText.split("\n")[1]?.trim();
  const bytes = line ? Buffer.from(line, "base64") : Buffer.alloc(0);
  if (bytes.length < 10) throw new Error(`${what} is not a valid minisign file`);
  return bytes.subarray(2, 10).toString("hex");
}

export const publicKeyId = (fileText) => keyIdOf(decodeText(fileText), "public key");
export const signatureKeyId = (fileText) => keyIdOf(decodeText(fileText), "signature");

/** The embedded public key from a tauri.conf.json text ("" when not configured). */
export function pubkeyFromConfig(configText) {
  return (JSON.parse(configText).plugins?.updater?.pubkey ?? "").trim();
}

export function check(pubText, sigText) {
  if (!pubText.trim()) {
    throw new Error("no updater public key configured: set plugins.updater.pubkey in app/src-tauri/tauri.conf.json (see docs/RELEASING.md)");
  }
  const a = publicKeyId(pubText);
  const b = signatureKeyId(sigText);
  if (a !== b) {
    throw new Error(`signing key mismatch: app embeds key ${a} but the installer was signed with key ${b}. ` +
      "Update TAURI_SIGNING_PRIVATE_KEY or plugins.updater.pubkey so they belong together.");
  }
  return a;
}

if (process.argv[1]?.endsWith("check-updater-key.mjs")) {
  const [pubPath, sigPath] = process.argv.slice(2);
  if (!pubPath || !sigPath) {
    console.error("usage: node scripts/check-updater-key.mjs <tauri.conf.json | public key file> <installer.sig>");
    process.exit(2);
  }
  try {
    const raw = fs.readFileSync(pubPath, "utf8");
    const pub = pubPath.endsWith(".json") ? pubkeyFromConfig(raw) : raw;
    console.log(`signature matches the embedded public key (key id ${check(pub, fs.readFileSync(sigPath, "utf8"))})`);
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
