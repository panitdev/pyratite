// Runs every cargo build of one kind for one platform (npm/targets.json) and
// collects the results under the names the platform package ships them as:
//
//   node npm/scripts/build.mjs --kind node --platform linux-x64-gnu --out dist/node-linux-x64-gnu
//
// The builds share one target directory and run one after another, so each
// result is copied out before the next build replaces it. A kind's
// `rustflags` go to every build through RUSTFLAGS: the addon needs
// `-C target-feature=-crt-static`, without which rustc drops the cdylib on
// musl (static musl cannot be loaded into a process).

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { ROOT, args, targets } from "./lib.mjs";

const { kind, platform, out } = args();
if (!kind || !platform || !out) throw new Error("usage: build.mjs --kind K --platform P --out DIR");
const { platforms, kinds } = targets();
const spec = kinds[kind];
const target = platforms[platform];
if (!spec?.platforms.includes(platform) || !target) {
  throw new Error(`npm/targets.json has no ${kind} package for ${platform}`);
}

/** What cargo writes for the package on this platform. */
function output() {
  if (spec.artifact === "executable") return spec.package + (target.os === "win32" ? ".exe" : "");
  const lib = spec.package.replaceAll("-", "_");
  if (target.os === "win32") return `${lib}.dll`;
  return `lib${lib}.${target.os === "darwin" ? "dylib" : "so"}`;
}

// cargo-zigbuild takes the glibc baseline as a suffix of the target and
// still writes to target/<target>/.
const buildTarget = target.glibc ? `${target.target}.${target.glibc}` : target.target;
const env = { ...process.env };
if (spec.rustflags) env.RUSTFLAGS = [env.RUSTFLAGS, spec.rustflags].filter(Boolean).join(" ");

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
for (const build of spec.builds) {
  const cargo = [
    target.build === "zigbuild" ? "zigbuild" : "build",
    "--locked",
    "--release",
    "--package",
    spec.package,
    ...build.cargo_args,
    "--target",
    buildTarget,
  ];
  console.log(`cargo ${cargo.join(" ")}`);
  execFileSync("cargo", cargo, { cwd: ROOT, env, stdio: "inherit" });
  const file = build.file + (spec.artifact === "executable" && target.os === "win32" ? ".exe" : "");
  copyFileSync(join(ROOT, "target", target.target, "release", output()), join(out, file));
  console.log(`-> ${join(out, file)}`);
}
