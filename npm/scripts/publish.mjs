// Publishes the npm packages of one kind in npm/targets.json (or of every
// kind, without --kind): its platform packages packed by the build jobs (in
// --packs), then its wrapper in npm/<kind>. Nothing is published unless
// every platform package of the kind was built. A wrapper still marked
// "private" holds its whole kind back: its platform packages are checked but
// not published.
//
//   node npm/scripts/publish.mjs --packs DIR [--kind K] --dry-run   # checks only
//   node npm/scripts/publish.mjs --packs DIR [--kind K]             # publishes
//
// A version already on npm is skipped, so a rerun finishes a release that
// failed partway.

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NPM_DIR, platformPackage, readJson, targets, workspaceVersion } from "./lib.mjs";
import { packWrapper } from "./pack-wrapper.mjs";

const argv = process.argv.slice(2);
const dryRun = argv.includes("--dry-run");
const option = (name) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : undefined);
const packs = option("--packs");
const only = option("--kind");
if (!packs) throw new Error("usage: publish.mjs --packs DIR [--kind K] [--dry-run]");

const version = workspaceVersion();
const npm = (...args) => execFileSync("npm", args, { stdio: "inherit", shell: process.platform === "win32" });

function published(name, at = version) {
  try {
    execFileSync("npm", ["view", `${name}@${at}`, "version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
}

function publish(name, tarball) {
  // First, because npm also refuses a dry run of a version it already has.
  if (published(name)) return console.log(`${name}@${version} is already on npm; skipped`);
  if (dryRun) return npm("publish", tarball, "--dry-run", "--access", "public");
  npm("publish", tarball, "--access", "public", "--provenance");
}

const { kinds } = targets();
if (only && !kinds[only]) throw new Error(`npm/targets.json has no kind ${only}`);
for (const [kind, spec] of Object.entries(kinds)) {
  if (only && kind !== only) continue;
  const wrapperDir = join(NPM_DIR, kind);
  const wrapper = readJson(join(wrapperDir, "package.json"));
  const held = wrapper.private === true;

  // `npm pack` names @scope/name-1.2.3 scope-name-1.2.3.tgz.
  const tarballs = spec.platforms.map((platform) => {
    const name = platformPackage(kind, platform);
    const file = join(packs, `${name.slice(1).replace("/", "-")}-${version}.tgz`);
    if (!existsSync(file)) throw new Error(`${name}: ${file} was not built`);
    return { name, file };
  });

  if (held && !dryRun) {
    console.log(`${wrapper.name} is private; its ${tarballs.length} platform packages are not published`);
    continue;
  }

  const packed = packWrapper(kind, mkdtempSync(join(tmpdir(), `pyratite-${kind}-wrapper-`)));
  const missing = packed.local.filter((dep) => !published(dep.name, dep.version));
  if (missing.length) {
    const what = missing.map((dep) => `${dep.name}@${dep.version}`).join(", ");
    // Checked before any platform package goes out, so a missing
    // dependency leaves nothing of the kind half-published.
    if (!dryRun) throw new Error(`${wrapper.name} needs ${what} on npm; publish it first`);
    console.log(`warning: ${what} is not on npm yet; ${wrapper.name} cannot be published until it is`);
  }

  for (const { name, file } of tarballs) publish(name, file);
  if (held) {
    console.log(`${wrapper.name} is private: packed (${packed.file}), not publishable yet`);
  } else {
    publish(wrapper.name, packed.file);
  }
}
