# Release Guide

This guide covers the Rust crates first, then the npm packages ([npm Packages](#npm-packages)).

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

# 3. Verify no lingering references remain (must output nothing)
grep -rn "$OLD" --include=Cargo.toml . | grep -v -e target/ -e node_modules/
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

> **Note:** If the tag version doesn't match `Cargo.toml`, the job aborts early during the validation step without publishing anything. Simply delete the bad tag, correct the commit, and re-tag.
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
   git tag @pyratite/client@0.4.1
   git push origin @pyratite/client@0.4.1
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

