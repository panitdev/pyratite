// Fails unless every npm package version equals the crates' version, every
// wrapper that lists its platform packages pins them to exactly that
// version, and (given a tag) the tag names it too:
//
//   node npm/scripts/check-versions.mjs [--tag pyratite@v0.2.0]
//
// In CI the tag comes from GITHUB_REF_NAME when GITHUB_REF_TYPE is "tag".

import { join } from "node:path";
import { ROOT, args, npmPackageJsons, platformPackage, readJson, targets, workspaceVersion } from "./lib.mjs";

const version = workspaceVersion();
const problems = [];

let tag = args().tag;
if (!tag && process.env.GITHUB_REF_TYPE === "tag") tag = process.env.GITHUB_REF_NAME;
if (tag) {
  const tagged = tag.startsWith("pyratite@v") ? tag.slice("pyratite@v".length) : null;
  if (tagged === null) problems.push(`tag ${tag} is not pyratite@v<version>`);
  else if (tagged !== version) problems.push(`tag ${tag} does not match Cargo.toml version ${version}`);
}

const { kinds } = targets();
for (const path of npmPackageJsons()) {
  const pkg = readJson(join(ROOT, path));
  if (pkg.version !== version) {
    problems.push(`${path}: version ${pkg.version} is not Cargo.toml's ${version}`);
  }
  const kind = Object.keys(kinds).find((k) => pkg.name === `@pyratite/${k}`);
  // pack-wrapper.mjs sets the pins when it packs; a wrapper that lists
  // them itself must list exactly those.
  if (!kind || !pkg.optionalDependencies) continue;
  const expected = kinds[kind].platforms.map((platform) => platformPackage(kind, platform)).sort();
  const pinned = Object.keys(pkg.optionalDependencies ?? {}).sort();
  if (JSON.stringify(pinned) !== JSON.stringify(expected)) {
    problems.push(`${path}: optionalDependencies ${pinned.join(", ") || "(none)"} are not ${expected.join(", ")}`);
  }
  for (const [name, range] of Object.entries(pkg.optionalDependencies ?? {})) {
    if (range !== version) problems.push(`${path}: ${name} is pinned to ${range}, not exactly ${version}`);
  }
}

if (problems.length) {
  console.error(`npm versions do not match:\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`npm versions match ${version}${tag ? ` and ${tag}` : ""}`);
