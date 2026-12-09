// Prints a matrix of the npm pipeline from npm/targets.json, for
// `strategy.matrix` via fromJSON:
//
//   node npm/scripts/plan.mjs           # builds: one entry per kind and platform
//   node npm/scripts/plan.mjs --kinds   # publishing: one entry per kind

import { targets } from "./lib.mjs";

const { platforms, kinds } = targets();
if (process.argv.includes("--kinds")) {
  console.log(JSON.stringify({ kind: Object.keys(kinds) }));
  process.exit(0);
}
const include = [];
for (const [kind, spec] of Object.entries(kinds)) {
  for (const platform of spec.platforms) {
    const p = platforms[platform];
    if (!p) throw new Error(`kind ${kind} names unknown platform ${platform}`);
    include.push({
      kind,
      platform,
      runner: p.runner,
      target: p.target,
      build: p.build,
      emulate: p.emulate ?? "",
      package: spec.package,
      cargo_args: spec.cargo_args.join(" "),
      binary: spec.binary + (p.os === "win32" ? ".exe" : ""),
      smoke: spec.smoke,
    });
  }
}
console.log(JSON.stringify({ include }));
