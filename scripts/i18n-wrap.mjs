#!/usr/bin/env node
// One-off helper for moving a source file to `t()` (app/src/i18n.ts): wraps every string literal that
// contains Korean in `t(...)`, turns template literals into `t("… {0} …", expr)`, and lists the
// places it left alone (comparisons, switch cases, object keys, method arguments such as
// `.includes("…")`) for a person to look at. Safe to run again on a file: a literal that is already
// the argument of `t(` is not wrapped twice.
//
//   node scripts/i18n-wrap.mjs app/src/lock.ts app/src/main.ts …
//
// It also appends the Korean sentences found to app/i18n/en/<file>.json (empty value = untranslated).

import fs from "node:fs";
import path from "node:path";

const HANGUL = /[가-힣]/;
const files = process.argv.slice(2);
if (!files.length) {
  console.error("usage: node scripts/i18n-wrap.mjs <file.ts>...");
  process.exit(1);
}

function cook(raw, q) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c !== "\\") { out += c; continue; }
    const n = raw[++i];
    if (n === "n") out += "\n";
    else if (n === "t") out += "\t";
    else if (n === "r") out += "\r";
    else if (n === "x") { out += String.fromCharCode(parseInt(raw.slice(i + 1, i + 3), 16)); i += 2; }
    else if (n === "u") { out += String.fromCharCode(parseInt(raw.slice(i + 1, i + 5), 16)); i += 4; }
    else if (n === "\n") { /* line continuation */ }
    else out += n;
  }
  return out;
}

const METHODS = "includes|startsWith|endsWith|indexOf|lastIndexOf|test|split|match|matchAll|replace|replaceAll|localeCompare|has|get|add|delete|search|exec";

for (const file of files) {
  const src = fs.readFileSync(file, "utf8");
  const found = new Set();
  const skipped = [];
  const lineOf = (pos) => src.slice(0, pos).split("\n").length;

  // Scan from `i`; when `inExpr`, stop at the `}` that closes a `${`. Returns [output, nextIndex].
  function scan(i, inExpr) {
    let out = "";
    let depth = 0;
    let lastSig = ""; // last significant (non-space, non-comment) character, for the regex-or-divide guess
    const suffix = () => out.replace(/\s+$/, "");
    while (i < src.length) {
      const c = src[i];
      const two = src.slice(i, i + 2);
      if (two === "//") { const e = src.indexOf("\n", i); const end = e < 0 ? src.length : e; out += src.slice(i, end); i = end; continue; }
      if (two === "/*") { const e = src.indexOf("*/", i + 2); const end = e < 0 ? src.length : e + 2; out += src.slice(i, end); i = end; continue; }
      if (c === "{") { depth++; out += c; lastSig = c; i++; continue; }
      if (c === "}") {
        if (inExpr && depth === 0) return [out, i];
        depth--; out += c; lastSig = c; i++; continue;
      }
      if (c === "/" && (lastSig === "" || "(,=:[!&|?{};>".includes(lastSig) || /(?:^|[^\w$.])(return|typeof)\s*$/.test(suffix()))) {
        // a regular expression literal: copy it as it is
        let j = i + 1;
        let cls = false;
        while (j < src.length) {
          if (src[j] === "\\") { j += 2; continue; }
          if (src[j] === "[") cls = true;
          else if (src[j] === "]") cls = false;
          else if (src[j] === "/" && !cls) break;
          j++;
        }
        j++;
        while (/[a-z]/.test(src[j] ?? "")) j++;
        out += src.slice(i, j); i = j; lastSig = "/"; continue;
      }
      if (c === '"' || c === "'") {
        let j = i + 1;
        while (j < src.length && src[j] !== c) j += src[j] === "\\" ? 2 : 1;
        const raw = src.slice(i + 1, j);
        const lit = src.slice(i, j + 1);
        i = j + 1;
        lastSig = c;
        if (!HANGUL.test(raw)) { out += lit; continue; }
        const before = suffix();
        const after = src.slice(i).match(/^\s*(\S{0,3})/)[1];
        const why =
          /(===?|!==?)$/.test(before) ? "compared with" :
          /^(===?|!==?)/.test(after) ? "compared with" :
          /\bcase$/.test(before) ? "switch case" :
          new RegExp(`\\.(${METHODS})\\(\\s*$`).test(before) ? "method argument" :
          /RegExp\(\s*$/.test(before) ? "RegExp" :
          /\[$/.test(before) ? "index" :
          (/^:/.test(after) && /[{,]$/.test(before)) ? "object key" :
          /\bt\($/.test(before) ? "already t()" : null;
        if (why) {
          if (why !== "already t()") skipped.push(`${file}:${lineOf(i)}  [${why}]  ${lit.slice(0, 80)}`);
          else found.add(cook(raw, c));
          out += lit;
          continue;
        }
        found.add(cook(raw, c));
        out += `t(${lit})`;
        continue;
      }
      if (c === "`") {
        const parts = [];
        const exprs = [];
        let j = i + 1;
        let cur = "";
        const start = i;
        while (j < src.length && src[j] !== "`") {
          if (src[j] === "\\") { cur += src.slice(j, j + 2); j += 2; continue; }
          if (src[j] === "$" && src[j + 1] === "{") {
            parts.push(cur); cur = "";
            const [e, end] = scan(j + 2, true);
            exprs.push(e);
            j = end + 1;
            continue;
          }
          cur += src[j]; j++;
        }
        parts.push(cur);
        i = j + 1;
        lastSig = "`";
        const stat = parts.join("");
        const before = suffix();
        if (HANGUL.test(stat) && !/\bt\($/.test(before) && !/(===?|!==?)$/.test(before) && !/\.(includes|startsWith|endsWith|test|split|match|replace)\(\s*$/.test(before)) {
          let key = "";
          parts.forEach((p, k) => { key += cook(p, "`") + (k < exprs.length ? `{${k}}` : ""); });
          found.add(key);
          out += `t(${JSON.stringify(key)}${exprs.map((e) => `, ${e.trim()}`).join("")})`;
        } else if (HANGUL.test(stat)) {
          skipped.push(`${file}:${lineOf(start)}  [template left alone]  ${src.slice(start, start + 80)}`);
          out += "`" + parts.map((p, k) => p + (k < exprs.length ? "${" + exprs[k] + "}" : "")).join("") + "`";
        } else {
          out += "`" + parts.map((p, k) => p + (k < exprs.length ? "${" + exprs[k] + "}" : "")).join("") + "`";
        }
        continue;
      }
      if (!/\s/.test(c)) lastSig = c;
      out += c; i++;
    }
    return [out, i];
  }

  const [result] = scan(0, false);
  let next = result;
  if (found.size && !/import\s*\{[^}]*\bt\b[^}]*\}\s*from\s*"\.\/i18n"/.test(next)) {
    // after the last top-level import
    const imports = [...next.matchAll(/^import[^;]*;\s*$/gm)];
    const at = imports.length ? imports[imports.length - 1].index + imports[imports.length - 1][0].length : 0;
    next = next.slice(0, at) + (at ? "\n" : "") + 'import { t } from "./i18n";' + (at ? "" : "\n") + next.slice(at);
  }
  if (next !== src) fs.writeFileSync(file, next);

  const base = path.basename(file).replace(/\.ts$/, "");
  const dir = path.join("app", "i18n", "en");
  fs.mkdirSync(dir, { recursive: true });
  const jf = path.join(dir, `${base}.json`);
  const dict = fs.existsSync(jf) ? JSON.parse(fs.readFileSync(jf, "utf8")) : {};
  for (const k of found) if (!(k in dict)) dict[k] = "";
  fs.writeFileSync(jf, JSON.stringify(dict, null, 1) + "\n");
  console.log(`${file}: ${found.size} sentences, ${skipped.length} left alone`);
  for (const s of skipped) console.log("   " + s);
}
