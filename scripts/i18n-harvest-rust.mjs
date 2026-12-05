#!/usr/bin/env node
// Collects the Korean string literals of the Rust sources (the texts the backend sends to the screen:
// security report, errors, change history, …) into app/i18n/en/rust.json, as Korean template -> English.
// `{}` / `{name}` / `{:?}` holes become `{0}`, `{1}`, … in order. Existing translations are kept; new
// templates get "" (shown by `node scripts/i18n-build.mjs --list`). Test code (`#[cfg(test)]`) is skipped.
import fs from "node:fs";
import path from "node:path";

const roots = ["crates", "app/src-tauri/src"];
const files = [];
const walk = (d) => {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) { if (e.name !== "target" && e.name !== "tests") walk(p); }
    else if (e.name.endsWith(".rs")) files.push(p);
  }
};
roots.forEach(walk);

const HANGUL = /[가-힣]/;

function literals(src) {
  const out = [];
  const cut = src.indexOf("#[cfg(test)]");
  if (cut >= 0) src = src.slice(0, cut);
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "/" && src[i + 1] === "/") { while (i < n && src[i] !== "\n") i++; continue; }
    if (c === "/" && src[i + 1] === "*") { const e = src.indexOf("*/", i + 2); i = e < 0 ? n : e + 2; continue; }
    if (c === "'") {
      // a char literal ('x', '\n', '"') or a lifetime ('a)
      if (src[i + 1] === "\\") { const e = src.indexOf("'", i + 2); i = e < 0 ? n : e + 1; continue; }
      if (src[i + 2] === "'") { i += 3; continue; }
      i++; continue;
    }
    if (c === "r" && (src[i + 1] === '"' || src[i + 1] === "#") && !/[A-Za-z0-9_]/.test(src[i - 1] ?? "")) {
      let j = i + 1, hashes = 0;
      while (src[j] === "#") { hashes++; j++; }
      if (src[j] === '"') {
        const end = '"' + "#".repeat(hashes);
        const e = src.indexOf(end, j + 1);
        if (e < 0) break;
        out.push(src.slice(j + 1, e));
        i = e + end.length; continue;
      }
    }
    if (c === '"') {
      let j = i + 1, s = "";
      while (j < n && src[j] !== '"') {
        if (src[j] === "\\") {
          const d = src[j + 1];
          if (d === "\n") { j += 2; while (/\s/.test(src[j])) j++; continue; }
          if (d === "n") s += "\n"; else if (d === "t") s += "\t"; else if (d === "r") s += "\r";
          else if (d === "u") { const e = src.indexOf("}", j); s += String.fromCodePoint(parseInt(src.slice(j + 3, e), 16)); j = e + 1; continue; }
          else s += d;
          j += 2; continue;
        }
        s += src[j++];
      }
      out.push(s);
      i = j + 1; continue;
    }
    i++;
  }
  return out;
}

const norm = (s) => {
  let k = 0;
  return s.replace(/\{\{|\}\}|\{[A-Za-z0-9_.]*(?::[^{}]*)?\}/g, (m) => (m === "{{" ? "{{" : m === "}}" ? "}}" : `{${k++}}`));
};

const found = new Map();
for (const f of files) {
  for (const s of literals(fs.readFileSync(f, "utf8"))) {
    if (!HANGUL.test(s)) continue;
    // long shell scripts that merely contain Korean words are not screen text
    if (s.length > 600 && s.includes("\n")) continue;
    const key = norm(s);
    if (!found.has(key)) found.set(key, f);
  }
}

const out = path.join("app", "i18n", "en", "rust.json");
const old = fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, "utf8")) : {};
const next = {};
for (const k of [...found.keys()].sort((a, b) => a.localeCompare(b, "ko"))) next[k] = old[k] ?? "";
fs.writeFileSync(out, JSON.stringify(next, null, 1) + "\n");
console.log(`${Object.keys(next).length} templates (${Object.values(next).filter((v) => v === "").length} untranslated)`);
