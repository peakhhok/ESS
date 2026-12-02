#!/usr/bin/env node
// Usage: node scripts/check-version.mjs 0.2.0   (fails unless every file carries exactly that version)
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SEMVER, mismatches } from "./versions.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const expected = process.argv[2];
if (!expected || !SEMVER.test(expected)) {
  console.error(`expected a version like 1.2.3, got "${expected}"`);
  process.exit(2);
}
const bad = mismatches(root, expected);
if (bad.length) {
  console.error(`Version mismatch (expected ${expected}):`);
  for (const [file, v] of bad) console.error(`  ${file}: ${v}`);
  console.error("Run: node scripts/bump-version.mjs " + expected);
  process.exit(1);
}
console.log(`all version fields are ${expected}`);
