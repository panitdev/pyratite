# Native npm packages

The packages here ship Rust builds through npm, the way esbuild and Biome do:
a wrapper package (`@pyratite/<kind>`) with exact-pinned
`optionalDependencies` on one package per platform
(`@pyratite/<kind>-<platform>`), each holding one build. npm, pnpm, Yarn and
Bun install only the platform package that matches the machine; nothing is
downloaded at install time.

This directory sits outside `packages/*`, so Bun workspaces and the docs
build do not see it.

| Path | What it is |
| --- | --- |
| `targets.json` | Every kind and platform: Rust target, runner, how to build (each kind's cargo builds, and the glibc baseline of gnu targets), and the `os`/`cpu`/`libc` the package declares |
| `platform-package.template.json` | The `package.json` of every platform package; CI fills in name, version, `os`, `cpu` and `libc` |
| `<kind>/` | The wrapper package of a kind. While it is `"private": true`, the pipeline builds and checks the kind but publishes none of it |
| `scripts/check-versions.mjs` | Fails unless the tag, `Cargo.toml` and every `package.json` here name one version, and wrappers that list their platform packages pin exactly it |
| `scripts/plan.mjs` | Prints the CI build matrix from `targets.json` |
| `scripts/build.mjs` | Runs a kind's cargo builds for one platform (the addon twice: SQLite, PostgreSQL) and collects the results |
| `scripts/platform-package.mjs` | Assembles one platform package from those results |
| `scripts/pack-wrapper.mjs` | Packs a wrapper as it goes to npm: platform packages pinned in `optionalDependencies`, `file:` dependencies rewritten to `^<version>` |
| `scripts/publish.mjs` | Publishes a kind's platform packages, then its wrapper, skipping versions already on npm; nothing unless all of the kind's platforms were built and the wrapper's `file:` dependencies are on npm |
| `node/` | `@pyratite/node`, the native addon's wrapper: the TS loader, `embedded()`, the Fetch handler and the Express/Fastify adapters. Its own `npm ci`; see its README |
| `scripts/smoke-server.sh` | Starts a built `pyratite-server dev` in an empty directory and waits for it to be healthy |
| `scripts/smoke-node.sh` | Loads both addon builds in Node (Linux: a Debian bullseye or Alpine container of the build's libc) and signs up through the SQLite one |

`.github/workflows/publish-npm.yml` runs all of it on the `pyratite@v<version>`
tag; see [RELEASING.md](../RELEASING.md#native-npm-packages).

To add a platform, add it to `targets.json` and to the `platforms` of each
kind that should ship it. `npm/server` also lists its platform packages in
its own `optionalDependencies`; add the new one there. `npm/node` does not:
its lockfile could not resolve platform packages of a version that is not on
npm yet, so `pack-wrapper.mjs` adds them when it packs.
