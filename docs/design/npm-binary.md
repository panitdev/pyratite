# npm package for the `pyratite-server` binary (development use)

> Local, untracked proposal. Nothing here is implemented. The open decisions are listed at the end.

## Goal

A frontend developer working against Pyratite (with `@panit/pyratite-client` or `@panit/pyratite-auth-react`) can run a real server with no Rust toolchain, Docker or database:

```sh
bun add -d @panit/pyratite-server      # or npm i -D / pnpm add -D
bunx pyratite-server serve             # SQLite file in ./pyratite.db, migrations on first start
bunx pyratite-server identity …        # the admin CLI works too
```

or from `package.json`:

```json
{ "scripts": { "auth": "pyratite-server serve" } }
```

Out of scope: production deployment. That stays with the container images (`ghcr.io/panitdev/pyratite[:…-sqlite]`) and `cargo install`. The README and the launcher's `--help` footer say so.

## Why this fits the current build

- **The SQLite build is self-contained.** `libsqlite3-sys` is `bundled`, TLS is rustls/ring, and there is no OpenSSL. `self-hosting.mdx` already lists "Runtime libraries: none" for SQLite. A static binary per platform is all that's needed.
- **The PostgreSQL build is not.** It links libpq (`pq-sys` 0.7.5, via pkg-config), which is a system dependency that an npm package can't promise. v1 ships **SQLite only**. Under that build its `DEFAULT_DATABASE_URL` is already `sqlite://./pyratite.db`, which is the right dev default.
- **Single-node is not a limit for dev.** The single-writer rule in `self-hosting.mdx` matters only in production.

## Package layout (the esbuild / Biome / Turbo pattern)

One wrapper package and one package per platform:

| Package | Contents | `os` / `cpu` / `libc` |
|---|---|---|
| `@panit/pyratite-server` | `bin/pyratite-server.js` launcher, README, LICENSE; `optionalDependencies` on every platform package, pinned to the same exact version | — |
| `@panit/pyratite-server-linux-x64` | `bin/pyratite-server` | `linux` / `x64` |
| `@panit/pyratite-server-linux-arm64` | `bin/pyratite-server` | `linux` / `arm64` |
| `@panit/pyratite-server-darwin-x64` | `bin/pyratite-server` | `darwin` / `x64` |
| `@panit/pyratite-server-darwin-arm64` | `bin/pyratite-server` | `darwin` / `arm64` |
| `@panit/pyratite-server-win32-x64` | `bin/pyratite-server.exe` | `win32` / `x64` |

The package manager installs only the platform package whose `os`/`cpu` match. The Linux binaries are **static musl** builds (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), so a single package covers glibc distros, Alpine and dev containers, and no `libc` split is needed. musl's slower allocator doesn't matter for dev use.

### Why not a `postinstall` download

- **Bun, the package manager this repo uses, doesn't run dependency lifecycle scripts** unless the dependency is listed in `trustedDependencies`. A postinstall download would fail silently for the main audience. pnpm 10 also blocks them by default, and `--ignore-scripts` is common in CI.
- Downloads from GitHub Releases at install time break offline installs, lockfile reproducibility and corporate proxies.
- With optionalDependencies, the registry holds the bytes and the lockfile pins their integrity hashes.

### Launcher (`bin/pyratite-server.js`)

About 30 lines and no dependencies:

1. Map `process.platform`/`process.arch` to the package name. Resolve `<pkg>/bin/pyratite-server[.exe]` with `require.resolve`.
2. Allow an override with `PYRATITE_SERVER_BINARY=/path/to/bin`. Contributors use it to point at `target/debug/pyratite-server`.
3. Run it with `child_process.spawnSync(bin, argv, { stdio: "inherit" })`. Exit with its status, and pass signals through so Ctrl-C stops the server cleanly.
4. If the platform package is missing (unsupported platform, or `--no-optional`), print the supported platforms and the alternatives (`cargo install pyratite-server --no-default-features --features sqlite`, the `-sqlite` image), then exit 1.

The launcher doesn't inject configuration. See decision 3.

### Version

The npm version equals the crate version (`[workspace.package].version`). All six packages are published together with exact pins. The server's HTTP API is what `@panit/pyratite-client` talks to, so the README states which client versions match. The client versions (0.4.x, 0.3.x) are independent and stay that way.

## Build and release

A new workflow, `.github/workflows/publish-npm-server.yml`, runs on the same `pyratite@v<version>` tag as `publish-crates.yml`, so one tag releases crates and binaries together.

1. **Validate** the tag against `Cargo.toml` (same step as publish-crates) and against every `package.json` under `npm/`.
2. **Build matrix** with `cargo build --locked --release -p pyratite-server --no-default-features --features sqlite --target <t>`:
   - `ubuntu-latest`: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (via `cargo-zigbuild` or `cross`; the bundled SQLite and ring both need a C cross-compiler).
   - `macos-latest` (arm64): `aarch64-apple-darwin` natively, and `x86_64-apple-darwin` cross-compiled. Intel macOS runners are being retired.
   - `windows-latest`: `x86_64-pc-windows-msvc`.
   - Smoke test on every runner that can run the binary: `pyratite-server --help`, then `serve` against a temp SQLite file, wait for the listener, and stop it.
3. **Publish** the platform packages first, then the wrapper, with `npm publish --provenance --access public` and npm Trusted Publishing (OIDC, `id-token: write`). That matches the crates.io setup: no long-lived token in secrets.
4. **Code signing:** the binary isn't signed or notarized. npm-installed binaries don't get the quarantine attribute, so Gatekeeper doesn't block them. Windows SmartScreen likewise doesn't apply to files that aren't downloaded through a browser. Revisit only if users report problems.

Source layout (outside `packages/*`, so Bun workspaces and the docs build ignore it):

```
npm/
  pyratite-server/            package.json, bin/pyratite-server.js, README.md, LICENSE
  platforms/package.json.tpl  one template; CI fills name/os/cpu/version and copies the binary in
scripts/npm-version-check.*   tag == Cargo.toml == npm/*/package.json
```

`RELEASING.md` gets a section on the npm half: bump `npm/pyratite-server/package.json` together with `Cargo.toml`, and on a partial failure publish the missing platform packages by hand before the wrapper. npm versions are immutable just like crates, so the same yank-and-bump rule applies, with `npm deprecate` in place of `cargo yank`.

Measured size (linux-x64 glibc, SQLite, default release profile, 2026-12-09): 34.2 MB as built, 18.2 MB stripped, 7.3 MB gzipped. Its only dynamic dependencies are libc, libm and libgcc_s. Set `strip = true` in the release profile, or strip in CI. Each install downloads only one platform package, so an install costs about 7 MB.

## Decisions needed

1. **Registry and scope.** JSR can't serve this, because it has no platform-specific packages or native binaries. The client packages are on JSR only today. This package needs **npmjs.com**, which means owning the `@panit` scope there (or picking another name, such as unscoped `pyratite-server`) and setting up Trusted Publishing for six packages. Who owns the npm org?
2. **SQLite only?** Recommended for v1. Bundling PostgreSQL support would need `pq-sys`'s bundled libpq (a larger build and more cross-compile risk) for a case that dev users rarely need: anyone who wants PostgreSQL in dev already runs Docker.
3. **Dev defaults.** The server's built-in defaults target Panit production: `PYRATITE_COOKIE_DOMAIN=.panit.dev`, `PYRATITE_AUTH_UI_ORIGIN=https://auth.panit.dev`, bind `0.0.0.0:3000`, and pepper `dev-pepper-change-me`. On `localhost` the cookie domain breaks sessions. Options:
   - **(a) Recommended:** add a `pyratite-server dev` subcommand (or `serve --dev`) in Rust. It binds `127.0.0.1`, uses host-only cookies and localhost origins, and logs a banner that says it's for development. The npm and cargo paths then behave the same, and nobody keeps a second copy of the defaults in JS.
   - (b) The launcher sets the env vars when they're unset. This is quick, but the defaults then live in two places and drift.
   - (c) Document a `.env` that users copy. Nothing changes in code, and it's the worst first-run experience.
   Option (a) is a change to `pyratite-server` and should be its own bead, landed before the first npm release.
4. **Platform list.** Recommended for v1: `darwin-arm64`, `linux-x64` and `linux-arm64` (both static musl), plus `win32-x64`. Leave out `darwin-x64` (Intel Macs are a shrinking share of developer machines, and macOS 26 is the last release for them) and `win32-arm64` (too few users so far). Add either one if someone asks. Windows has no CI coverage today (`rust.yml` runs Linux only), so the first Windows build may need fixes.
5. **Release coupling.** Use the same tag as crates (recommended, one version everywhere) or a separate `@panit/pyratite-server@*` tag like the client packages. With the same tag, a failed npm publish never blocks a crates release, because they're separate workflows.

## Rollout

1. Decide 1–5.
2. If 3(a): implement the `dev` mode in `pyratite-server`, with tests.
3. Add `npm/` and the workflow. Dry-run it with `workflow_dispatch` and `npm publish --dry-run`.
4. Publish `0.1.x` by hand once to create the packages (needed before Trusted Publishing can be configured, same as crates), set up OIDC, and revoke the token.
5. Docs site: a "Local development" page with `bunx pyratite-server dev`, linked from the client READMEs.
