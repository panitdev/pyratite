# Release Guide

This guide covers the Rust crates first, then the native npm packages that share their version ([Native npm Packages](#native-npm-packages)), then the TypeScript packages ([npm Packages](#npm-packages)).

This repository publishes three crates to crates.io in lockstep under a single shared version:

- `pyratite-engine`
- `pyratite`
- `pyratite-server`

All demo crates remain internal (`publish = false`).

Releases trigger automatically via GitHub Actions (`.github/workflows/publish-crates.yml`) whenever a release tag matching `pyratite@v<version>` is pushed. Authentication relies entirely on crates.io Trusted Publishing—no static registry tokens live in repository secrets.

> **Remember:** crates.io versions are immutable. Once uploaded, a version cannot be overwritten, deleted, or re-uploaded; it can only be yanked.

---

## Standard Release Workflow

### 1. Bump versions across the workspace

Workspace packages inherit their version from `[workspace.package]` in the root `Cargo.toml`. However, intra-workspace dependencies use exact version pins (`version = "=x.y.z"`), which must be updated manually.

Run the following from the repo root:

```sh
OLD=0.1.0 NEW=0.2.0

# 1. Update the workspace package version
sed -i "s/^version = \"$OLD\"/version = \"$NEW\"/" Cargo.toml

# 2. Update all internal exact pins
find . -name Cargo.toml -not -path './target/*' -not -path '*/node_modules/*' \
  -exec sed -i "s/version = \"=$OLD\"/version = \"=$NEW\"/g" {} +

# 3. Update the native npm packages, which share the crates' version
find npm -name package.json -not -path '*/node_modules/*' \
  -exec sed -i "s/\"$OLD\"/\"$NEW\"/g" {} +
(cd npm/node && npm install --package-lock-only)

# 4. Verify no lingering references remain (must output nothing)
grep -rn "$OLD" --include=Cargo.toml . | grep -v -e target/ -e node_modules/
node npm/scripts/check-versions.mjs
```

### 2. Update `Cargo.lock`

The publish workflow runs with `--locked`. Synchronize the lockfile before committing:

```sh
cargo check --workspace --all-targets
```

### 3. Verify packaging, commit, and push

Cargo will not package dirty working trees. Commit your changes first, then perform a dry run:

```sh
git add -A
git commit -m "chore: release v0.2.0"

# Verify packaging succeeds across the entire workspace
cargo publish --workspace --dry-run

git push origin main
```

### 4. Tag and trigger the release

Before tagging, verify that the [Node wrapper's client dependency](#native-npm-packages)
is available on npm.

Create and push the version tag:

```sh
git tag pyratite@v0.2.0
git push origin pyratite@v0.2.0
```

### 5. Monitor CI/CD

Head to **Actions → Publish crates** to watch the workflow:

1. Validates that the tag matches the version in root `Cargo.toml`.
2. Executes a dry run.
3. Publishes crates sequentially in dependency order (`pyratite-engine` → `pyratite` → `pyratite-server`), waiting for each crate to propagate to the crates.io index before proceeding to the next.

> **Note:** If the tagged commit isn't on `main`, or the tag version doesn't match `Cargo.toml`, the job aborts early without publishing anything. Simply delete the bad tag, correct the commit, and re-tag.
>
> If you need to trigger the workflow manually from the GitHub UI, ensure you select the tag (not a branch) under "Use workflow from".

---

## First-Time Setup / Adding a Crate

Trusted Publishing requires that a crate already exist on crates.io before configuring OIDC permissions. A brand-new crate's initial version (0.1.0) must be published manually:

1. Ensure `main` is clean, tested, and pushed.
2. Authenticate locally with a personal crates.io token scoped to publish new crates:
   ```sh
   cargo login
   ```
3. Publish manually:
   ```sh
   cargo publish --workspace
   # Or for a single new crate:
   cargo publish -p <crate-name>
   ```
4. Navigate to each crate's settings on [crates.io](https://crates.io):
   - **Settings → Trusted Publishing → Add a Publisher**
   - **Repository:** `panitdev/pyratite`
   - **Workflow file name:** `publish-crates.yml`
   - **Environment:** *(leave blank — the workflow does not use environments, and specifying one will cause authentication to fail)*
5. Revoke the personal token.

### Requirements for new crates:
- Inherit or specify standard metadata (`authors`, `edition`, `license`, `repository`, `rust-version`, `readme`, `keywords`, `categories`).
- Pin internal dependencies with exact versions (`version = "=x.y.z"`).
- Maintain correct publish ordering according to the crate dependency tree.

---

## Handling Failed Releases

Because crates are published sequentially, failures halfway through the pipeline can leave the release in a partially published state. Due to exact pins, downstream crates (e.g. `pyratite-server`) will fail to install until upstream crates (e.g. `pyratite`) are available at the target version.

First, inspect crates.io (or run `cargo info pyratite@<version>`) to identify which crates were successfully uploaded.

### Case A: Transient failure (network glitch, index timeout)

The code is fine; the process just stalled. Do not re-run the whole GitHub workflow, as it will fail when attempting to republish crates that already exist.

Instead, finish the sequence manually using a personal crates.io token:

```sh
# Checkout the release tag
git checkout pyratite@v0.2.0

# Publish only the unreleased crates in dependency order
cargo publish -p pyratite
cargo publish -p pyratite-server
```

### Case B: Flawed build or broken packaging

If the uploaded crates contain a bug or bad build artifact, you cannot overwrite them.

1. **Yank the published crates** immediately so downstream projects do not pull broken versions:
   ```sh
   cargo yank pyratite-engine@0.2.0
   ```
2. **Do not reuse the version.** Leave the failed tag in git history for auditability.
3. **Patch the issue**, bump the version to a new patch release (e.g. `0.2.1`), and execute the standard release workflow from step 1 for all crates.

*(Yanking prevents new projects from resolving to this version without breaking existing builds that have locked to it.)*

---

## Native npm Packages

The native npm packages under `npm/` carry Rust builds: `@pyratite/server` (the
`pyratite-server` executable, for development), `@pyratite/node` (the native
addon, a SQLite and a PostgreSQL build in each platform package), and their
per-platform packages. They have **no version of their own**: every `package.json` in `npm/`
carries the crates' version, and they release on the same `pyratite@v<version>`
tag through `.github/workflows/publish-npm.yml`, separately from
`publish-crates.yml`, so an npm failure never blocks the crates.

Step 1 of the [standard release](#standard-release-workflow) bumps them with the
crates, and `node npm/scripts/check-versions.mjs` must pass before you tag.

On the tag, the workflow:

1. checks that the tagged commit is on `main` and that the tag, `Cargo.toml`
   and every `npm/**/package.json` name one version;
2. builds every kind for every platform in `npm/targets.json` (Linux through
   cargo-zigbuild: the server static musl, the addon for glibc 2.28 and for
   musl; macOS on arm64; Windows with MSVC) and smoke-tests each build,
   emulating other Linux architectures with QEMU. Addon builds are loaded in
   a Debian bullseye or Alpine Node container of their libc;
3. assembles and packs each platform package and the wrappers
   (`npm/scripts/pack-wrapper.mjs` pins the platform packages and rewrites
   `file:` dependencies), runs `npm publish --dry-run` on all of them;
4. publishes each kind in its own job: the platform packages, then the
   wrapper, with provenance. A kind is published only if every one of its
   platform builds succeeded, and a failed build of one kind does not hold
   back another.

`@pyratite/node` depends on `@pyratite/client` (`file:` in the repository,
`^<client version>` once packed). Release that client version first: the
workflow refuses to publish any of `@pyratite/node` while it is missing from
npm.

A wrapper still marked `"private": true` holds its kind back: it is built and
checked but nothing of it is published. Started from a branch
(`workflow_dispatch`), the workflow stops after the dry run.

### When an npm release fails partway

The publish step skips any package already on npm at the release version, so
**rerun the workflow on the tag** first ("Use workflow from" → the tag). If that
cannot work (npm is refusing a package, say), publish the missing platform
packages by hand from the workflow's `npm-*` artifacts, **before** the wrapper:
a wrapper on npm whose platform packages are missing fails to install.

```sh
npm publish pyratite-server-linux-x64-0.2.0.tgz --access public
# ...the other missing platform packages, then the wrapper, packed as CI packs it:
npm publish "$(node npm/scripts/pack-wrapper.mjs --kind server --out /tmp/wrapper)" --access public
```

For `@pyratite/node`, build the wrapper before packing it: build
`packages/pyratite-client`, then `npm ci && npm run build` in `npm/node`.

A broken build that reached npm cannot be replaced. Deprecate it and release a
new version, as for the TypeScript packages:

```sh
npm deprecate @pyratite/server@0.2.0 "broken build; use 0.2.1"
```

### First-time setup

As below for the TypeScript packages, with two differences: every platform
package needs its own first manual publish and Trusted Publisher entry, and the
workflow filename is `publish-npm.yml`. Publish the platform packages before
the wrapper.

For `@pyratite/server`, that means five packages. Take the four `npm-server-*`
artifacts of a `workflow_dispatch` run on `main` (the run stops at the dry run),
then:

```sh
npm login
npm publish pyratite-server-darwin-arm64-0.1.0.tgz --access public
npm publish pyratite-server-linux-arm64-0.1.0.tgz --access public
npm publish pyratite-server-linux-x64-0.1.0.tgz --access public
npm publish pyratite-server-win32-x64-0.1.0.tgz --access public
npm publish npm/server --access public
```

Add a Trusted Publisher (`panitdev/pyratite`, `publish-npm.yml`, no
environment) to each of the five, then revoke the token. Later versions
publish from the tag.

For `@pyratite/node`, that means seven packages. Follow the [TypeScript release
steps](#releasing-a-package) for `@pyratite/client@0.5.0` and wait for it to
appear on npm before pushing the native release tag. The packed wrapper
requires `^0.5.0` for the `PendingLogin` export and the new required
`AuthProvider.authenticateTotp` method.

Take the six `npm-node-*` artifacts of a `workflow_dispatch` run on `main`, then:

```sh
npm login
for p in darwin-arm64 linux-arm64-gnu linux-arm64-musl linux-x64-gnu linux-x64-musl win32-x64; do
  npm publish "pyratite-node-$p-0.1.0.tgz" --access public
done
(cd packages/pyratite-client && bun install && bun run build)
(cd npm/node && npm ci && npm run build)
npm publish "$(node npm/scripts/pack-wrapper.mjs --kind node --out /tmp/wrapper)" --access public
```

Add the same Trusted Publisher to each of the seven, then revoke the token.

## npm Packages

Two TypeScript packages are published to npmjs.com under the `@pyratite` scope. Each has its own version and its own release tag:

| Package | Directory | Tag | Workflow |
|---|---|---|---|
| `@pyratite/client` | `packages/pyratite-client` | `@pyratite/client@<version>` | `publish-pyratite-client.yml` |
| `@pyratite/auth-react` | `packages/pyratite-auth-react` | `@pyratite/auth-react@<version>` | `publish-pyratite-auth-react.yml` |

Like the crates, they publish over npm Trusted Publishing (OIDC). No npm token lives in repository secrets, and npm adds provenance attestations automatically.

> **Remember:** npm versions are immutable too. A published version cannot be overwritten, and the same version number can never be reused, even after `npm unpublish`. Use `npm deprecate` instead of unpublishing.

### Releasing a package

1. Bump `version` in the package's `package.json`. `@pyratite/auth-react` depends on the client as `workspace:^`. Packing rewrites that to `^<client version>`, so a client release that auth-react needs must be published to npm **before** auth-react.
2. Run `bun install` so `bun.lock` matches (CI installs with `--frozen-lockfile`), then commit and push to `main`.
3. Check locally from the package directory:
   ```sh
   bun run typecheck && bun test && bun run build
   bun pm pack --dry-run
   ```
4. Tag and push. The tag must point at a commit on `main`:
   ```sh
   git tag @pyratite/client@0.5.0
   git push origin @pyratite/client@0.5.0
   ```
5. In **Actions**, the workflow checks the tag against `package.json`, typechecks, builds, tests, packs with `bun pm pack` (which resolves `workspace:` ranges), and publishes the tarball with `npm publish`.

Starting the workflow manually from a branch (`workflow_dispatch`) runs every step up to `npm publish --dry-run` and publishes nothing. To publish manually, select the tag under "Use workflow from".

### First-time setup / adding a package

Trusted Publishing can only be configured on a package that already exists on npm, so a new package's first version is published by hand:

1. Make sure the npm organization `pyratite` exists and that your npm account can publish to it.
2. From the package directory, on a clean checkout of `main`:
   ```sh
   npm login
   bun run build
   bun pm pack --destination /tmp/pyratite-pack
   npm publish /tmp/pyratite-pack/<name>-<version>.tgz
   ```
   Publish `@pyratite/client` before `@pyratite/auth-react`.
3. On npmjs.com, open each package's **Settings → Trusted Publisher → GitHub Actions** and enter:
   - **Organization or user:** `panitdev`
   - **Repository:** `pyratite`
   - **Workflow filename:** the package's workflow from the table above
   - **Environment:** *(leave blank, as for crates)*
4. Under the same settings, set **Publishing access** to require two-factor authentication and disallow tokens, so only the workflow can publish. Then log out or revoke any token you created.
5. Push a tag for the next version to confirm the workflow publishes.

