// Shared by the npm pipeline scripts. No dependencies: they run before any
// install, on every runner.

import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const NPM_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
export const ROOT = join(NPM_DIR, "..");

export function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

export function targets() {
  return readJson(join(NPM_DIR, "targets.json"));
}

/** `[workspace.package] version` from the root Cargo.toml. */
export function workspaceVersion() {
  const toml = readFileSync(join(ROOT, "Cargo.toml"), "utf8");
  const section = toml.match(/^\[workspace\.package\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m);
  const version = section?.[1].match(/^version\s*=\s*"([^"]+)"/m)?.[1];
  if (!version) throw new Error("Cargo.toml has no [workspace.package] version");
  return version;
}

/** The platform package name of `kind` on `platform`. */
export function platformPackage(kind, platform) {
  return `@pyratite/${kind}-${platform}`;
}

/** Every package.json under npm/, as paths relative to the repository. */
export function npmPackageJsons(dir = NPM_DIR) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules") continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...npmPackageJsons(path));
    else if (entry.name === "package.json") found.push(relative(ROOT, path));
  }
  return found.sort();
}

/** Parses `--name value` pairs. */
export function args(argv = process.argv.slice(2)) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i].startsWith("--")) throw new Error(`unexpected argument ${argv[i]}`);
    out[argv[i].slice(2)] = argv[i + 1];
  }
  return out;
}
