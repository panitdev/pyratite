// Packs the wrapper package of a kind (npm/<kind>) the way it goes to npm:
//
//   node npm/scripts/pack-wrapper.mjs --kind node --out DIR
//
// `npm pack` keeps a package.json as it is, which a wrapper cannot be
// published as. In the packed copy this script
//
// - sets optionalDependencies to the kind's platform packages from
//   npm/targets.json, each pinned to exactly the release version. The
//   wrappers need not list them: npm/node does not, because its lockfile
//   could not resolve platform packages of a version that is not on npm yet;
// - rewrites each `file:` dependency (npm/node takes @pyratite/client from
//   packages/pyratite-client) to `^<that package's version>`, which must be
//   on npm before the wrapper;
//
// then fails if any dependency is still local, or if `main` is not in the
// package (a wrapper that was not built). Prints the tarball's path.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { NPM_DIR, args, platformPackage, readJson, targets, workspaceVersion } from "./lib.mjs";

const DEPENDENCIES = ["dependencies", "peerDependencies", "optionalDependencies"];
const LOCAL = /^(file|link|workspace|portal):/;

/**
 * Packs npm/<kind> into `out`. Returns the tarball, the package name, and
 * the dependencies it took from this repository, as `{ name, version }`.
 */
export function packWrapper(kind, out) {
  const spec = targets().kinds[kind];
  if (!spec) throw new Error(`npm/targets.json has no kind ${kind}`);
  const version = workspaceVersion();
  const wrapperDir = join(NPM_DIR, kind);
  const work = mkdtempSync(join(tmpdir(), `pyratite-${kind}-`));
  try {
    const npm = (...a) => execFileSync("npm", a, { encoding: "utf8", shell: process.platform === "win32" });
    // npm 11 prints an array of packs, npm 12 an object keyed by name.
    const pack = (dir, dest) => {
      const result = JSON.parse(npm("pack", dir, "--pack-destination", dest, "--json"));
      return Array.isArray(result) ? result[0] : Object.values(result)[0];
    };
    const packed = pack(wrapperDir, work);
    execFileSync("tar", ["-xzf", packed.filename, "-C", work], { cwd: work });
    const dir = join(work, "package");
    const pkg = readJson(join(dir, "package.json"));

    pkg.optionalDependencies = Object.fromEntries(
      spec.platforms.map((platform) => [platformPackage(kind, platform), version]),
    );
    const local = [];
    for (const field of DEPENDENCIES) {
      for (const [name, range] of Object.entries(pkg[field] ?? {})) {
        if (!range.startsWith("file:")) continue;
        const source = readJson(join(resolve(wrapperDir, range.slice("file:".length)), "package.json"));
        if (source.name !== name) throw new Error(`${pkg.name}: ${name} is ${range}, which holds ${source.name}`);
        pkg[field][name] = `^${source.version}`;
        local.push({ name, version: source.version });
      }
    }
    const left = DEPENDENCIES.flatMap((field) =>
      Object.entries(pkg[field] ?? {}).filter(([, range]) => LOCAL.test(range)).map(([n, r]) => `${n}@${r}`),
    );
    if (left.length) throw new Error(`${pkg.name} would reach npm with local dependencies: ${left.join(", ")}`);
    if (pkg.main && !packed.files.some((f) => f.path === pkg.main.replace(/^\.\//, ""))) {
      throw new Error(`${pkg.name}: ${pkg.main} is not in the package; build npm/${kind} first`);
    }
    writeFileSync(join(dir, "package.json"), `${JSON.stringify(pkg, null, 2)}\n`);

    const final = pack(dir, resolve(out));
    return { name: pkg.name, file: join(resolve(out), final.filename), local };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { kind, out } = args();
  if (!kind || !out) throw new Error("usage: pack-wrapper.mjs --kind K --out DIR");
  const { name, file, local } = packWrapper(kind, out);
  for (const dep of local) console.error(`${name}: ${dep.name} pinned to ^${dep.version}; it must be on npm first`);
  console.log(file);
}
