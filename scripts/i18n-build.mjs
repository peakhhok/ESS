#!/usr/bin/env node
// Merges app/i18n/en/*.json (Korean sentence -> English) into app/src/i18n-en.ts, and reports the
// sentences that still have no English text. `--strict` makes missing ones an error (for CI).
import fs from "node:fs";
import path from "node:path";

const dir = path.join("app", "i18n", "en");
const merged = {};
const missing = [];
for (const f of fs.readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
  const d = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
  for (const [ko, en] of Object.entries(d)) {
    if (en === "") { missing.push(`${f}: ${ko.slice(0, 70)}`); continue; }
    // placeholders must match
    const a = (ko.match(/\{\d+\}/g) ?? []).sort().join();
    const b = (en.match(/\{\d+\}/g) ?? []).sort().join();
    if (a !== b) { console.error(`placeholder mismatch in ${f}: ${ko.slice(0, 60)}`); process.exitCode = 1; }
    merged[ko] = en;
  }
}
const body = `// English text for the Korean sentences passed to \`t()\` (see i18n.ts). Generated from\n// app/i18n/en/*.json by \`node scripts/i18n-build.mjs\`; edit the JSON, not this file.\nexport const EN: Record<string, string> = ${JSON.stringify(merged, null, 1)};\n`;
fs.writeFileSync(path.join("app", "src", "i18n-en.ts"), body);
console.log(`${Object.keys(merged).length} translated, ${missing.length} missing`);
if (process.argv.includes("--list")) for (const m of missing) console.log("  " + m);
if (process.argv.includes("--strict") && missing.length) process.exitCode = 1;
