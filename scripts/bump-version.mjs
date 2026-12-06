#!/usr/bin/env node
// Usage: node scripts/bump-version.mjs 0.2.0
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readVersions, setVersions } from "./versions.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const v = process.argv[2];
if (!v) {
  console.error("usage: node scripts/bump-version.mjs X.Y.Z[-beta.N]");
  process.exit(2);
}
try {
  setVersions(root, v);
} catch (e) {
  console.error(e.message);
  process.exit(1);
}
console.log(`version set to ${v} in:`);
for (const [file, val] of Object.entries(readVersions(root))) console.log(`  ${file}: ${val}`);
console.log("\nNext: run `cargo check` once (refreshes Cargo.lock), commit, then tag v" + v);
