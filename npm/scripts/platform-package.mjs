// Assembles one platform package from the template and the files build.mjs
// collected:
//
//   node npm/scripts/platform-package.mjs --kind server --platform linux-x64 \
//     --artifacts dist/build --out dist/server-linux-x64
//
// Writes <out>/package.json (name, version, os, cpu and libc filled in),
// <out>/README.md, <out>/LICENSE and every file of --artifacts under <out>/bin/.

import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { NPM_DIR, args, platformPackage, targets, workspaceVersion } from "./lib.mjs";

const { kind, platform, artifacts, out } = args();
if (!kind || !platform || !artifacts || !out) {
  throw new Error("usage: platform-package.mjs --kind K --platform P --artifacts DIR --out DIR");
}
const { platforms, kinds } = targets();
const spec = kinds[kind];
const target = platforms[platform];
if (!spec?.platforms.includes(platform) || !target) {
  throw new Error(`npm/targets.json has no ${kind} package for ${platform}`);
}

const name = platformPackage(kind, platform);
const description = spec.description.replaceAll("{platform}", platform);
const fill = (s) =>
  s
    .replaceAll("{name}", name)
    .replaceAll("{version}", workspaceVersion())
    .replaceAll("{description}", description)
    .replaceAll("{os}", target.os)
    .replaceAll("{cpu}", target.cpu);
const pkg = JSON.parse(fill(readFileSync(join(NPM_DIR, "platform-package.template.json"), "utf8")));
// glibc and musl builds of a cdylib need their own packages; a static
// executable runs on either and declares no libc.
if (target.libc) pkg.libc = [target.libc];

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "bin"), { recursive: true });
const exe = spec.artifact === "executable" && target.os === "win32" ? ".exe" : "";
for (const { file: name } of spec.builds) {
  const file = join(out, "bin", name + exe);
  copyFileSync(join(artifacts, name + exe), file);
  if (spec.artifact === "executable") chmodSync(file, 0o755);
}
pkg.files = ["bin/"];
writeFileSync(join(out, "package.json"), `${JSON.stringify(pkg, null, 2)}\n`);
writeFileSync(join(out, "README.md"), `# ${name}\n\n${description}\n`);
copyFileSync(join(NPM_DIR, "LICENSE"), join(out, "LICENSE"));
console.log(`${name}@${pkg.version} in ${out}`);
