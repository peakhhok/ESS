// Single source of truth for "where does the app version live". Used by bump/check.
import fs from "node:fs";
import path from "node:path";

// 1.2.3 or a pre-release such as 1.2.3-beta.1 (a pre-release is never offered to users of the stable feed).
export const SEMVER = /^\d+\.\d+\.\d+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$/;

const read = (root, rel) => fs.readFileSync(path.join(root, rel), "utf8");
const write = (root, rel, text) => fs.writeFileSync(path.join(root, rel), text);

const CARGO = "Cargo.toml";
const TAURI = "app/src-tauri/tauri.conf.json";
const PKG = "app/package.json";
const LOCK = "app/package-lock.json";

// `version = "x"` inside the [workspace.package] table only.
const cargoRe = /(\[workspace\.package\][^\[]*?\nversion\s*=\s*")([^"]+)(")/;

export function readVersions(root) {
  const cargo = read(root, CARGO).match(cargoRe)?.[2];
  const lock = JSON.parse(read(root, LOCK));
  return {
    [CARGO]: cargo,
    [TAURI]: JSON.parse(read(root, TAURI)).version,
    [PKG]: JSON.parse(read(root, PKG)).version,
    [`${LOCK} (root)`]: lock.version,
    [`${LOCK} (packages[""])`]: lock.packages?.[""]?.version,
  };
}

export function setVersions(root, v) {
  if (!SEMVER.test(v)) throw new Error(`version must look like 1.2.3 or 1.2.3-beta.1, got "${v}"`);
  const cargo = read(root, CARGO);
  if (!cargoRe.test(cargo)) throw new Error("could not find [workspace.package] version in Cargo.toml");
  write(root, CARGO, cargo.replace(cargoRe, `$1${v}$3`));
  for (const rel of [TAURI, PKG]) {
    const j = JSON.parse(read(root, rel));
    j.version = v;
    write(root, rel, JSON.stringify(j, null, 2) + "\n");
  }
  const lock = JSON.parse(read(root, LOCK));
  lock.version = v;
  if (lock.packages?.[""]) lock.packages[""].version = v;
  write(root, LOCK, JSON.stringify(lock, null, 2) + "\n");
}

/** Returns the list of mismatches against `expected` (empty = all consistent). */
export function mismatches(root, expected) {
  return Object.entries(readVersions(root)).filter(([, v]) => v !== expected);
}
