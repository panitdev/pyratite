# Surge → Pyratite Rename Plan

> Local, untracked plan, drafted 2026-12-08 from `main` at b800158, updated for the SQLite backend at 77b6965. Agents read this file.

## Summary

Surge is renamed **Pyratite** so the crates and packages can be published without colliding with existing `surge` names on crates.io and other registries. The code moves to a new repository, `panitdev/pyratite`, with full history. `panitdev/surge` stays as it is: no new commits, no archive, no redirect.

The rename is total. After it, the code, migrations, ops files and docs contain no `surge`. The only remaining occurrences are historical records (see "What keeps the old name").

The names are free as of 2026-12-08: crates.io returns 404 for `pyratite`, `pyratite-engine` and `pyratite-server`, and npm returns 404 for `@panit/pyratite-client`.

**Constraints:**

- Downtime is acceptable, and there is no API backward compatibility. Wire names (cookies, headers, env vars) change at cutover.
- TOTP and OAuth have no active users other than the owner, so their encrypted data is discarded at cutover rather than migrated.
- The SQLite backend is merged but deployed nowhere. The only database to cut over is the PostgreSQL one; SQLite needs code changes only.
- Watershed is complete. `feat/watershed` can be deleted, and nothing here waits on it.
- Nothing is published under the old names after the rename: no compatibility wrapper packages, no type aliases.
- Order: the codebase rename comes first. crates.io metadata, its CI workflow and the first crate publishes follow it as a separate phase (see "After the rename: crates.io").
- No other repo is changed as part of this plan. Herald, Faber and Auth get their own follow-up work (see "Downstream").

## Naming map

| Kind | Before | After |
| --- | --- | --- |
| Product name | Surge | Pyratite |
| Repo | `panitdev/surge` | `panitdev/pyratite` (new) |
| Library crate / dir | `surge` / `surge/` | `pyratite` / `pyratite/` |
| Engine crate / dir | `surge-engine` (`surge_engine`) | `pyratite-engine` (`pyratite_engine`) |
| Server crate / binary | `surge-server` | `pyratite-server` |
| Demo crates | `surge-demo-common`, `surge-demo-embedded`, `surge-demo-served` | `pyratite-demo-*` |
| JS packages | `@panit/surge-client`, `@panit/surge-auth-react` | `@panit/pyratite-client`, `@panit/pyratite-auth-react` (new packages) |
| JS root workspace | `surge` | `pyratite` |
| TS types | `SurgeClient`, `SurgeError`, `SurgeErrorCode`, `SurgeServiceClient`, `Surge*Options` | `Pyratite*` |
| Rust types | `Surge*` identifiers | `Pyratite*` |
| Env vars | `SURGE_*` (about 30: `SURGE_PEPPER`, `SURGE_BIND`, `SURGE_OAUTH_*`, …) | `PYRATITE_*` |
| Session cookie | `surge_session` | `pyratite_session` |
| Browser cookies | `surge_browser`, `surge_private` | `pyratite_browser`, `pyratite_private` |
| Headers | `X-Surge-CSRF`, `X-Surge-Account`, `X-Surge-Client-Ip`, `X-Surge-Service-Token` | `X-Pyratite-CSRF`, `X-Pyratite-Account`, `X-Pyratite-Client-Ip`, `X-Pyratite-Service-Token` |
| UserInfo audience | `urn:surge:oauth:userinfo` (constant, migration 19 seed row and CHECK, SQLite baseline) | `urn:pyratite:oauth:userinfo` (live row migrated at cutover, see "Cutover") |
| Reserved username | `surge` (migration 22, SQLite baseline) | `pyratite` (reserved at cutover; the live `surge` reservation stays) |
| Docs site URL | `https://docs.surge.panit.dev` | `https://docs.pyratite.panit.dev` (DNS and worker route are deployment work) |
| URL fragment | `#surge_account=…` | `#pyratite_account=…` |
| Crypto domains | `surge-totp-enc`, `surge-oauth-key-enc` | `pyratite-totp-enc`, `pyratite-oauth-key-enc` (data wiped, see "Cutover") |
| Postgres schema | `surge` | `pyratite` |
| Migration dir | `migrations/postgres/00000000000001_create_surge_schema` | `migrations/postgres/00000000000001_create_pyratite_schema` (version number unchanged) |
| Default DB URL | `postgres://localhost/surge` | `postgres://localhost/pyratite` |
| SQLite image DB file | `sqlite:///data/surge.db` | `sqlite:///data/pyratite.db` |
| Test DB names | `surge_test_*` (PostgreSQL), `surge-test-*.db`, `surge-db-cancel-*.db` (SQLite) | `pyratite_test_*`, `pyratite-test-*.db`, `pyratite-db-cancel-*.db` |
| CI Postgres password | `surge` (`rust.yml` service and `DATABASE_URL`) | `pyratite` |
| Demo DB | `surge_demo_embedded` | `pyratite_demo_embedded` |
| TOTP issuer label | `Surge` | `Pyratite` |
| CIMD user agent | `surge-cimd/1` | `pyratite-cimd/1` |
| Container | `ghcr.io/panitdev/surge` (and `-sqlite` tags), user `surge`, `/usr/src/surge` | `ghcr.io/panitdev/pyratite` (from `github.repository`, `-sqlite` tags unchanged in form), user `pyratite`, `/usr/src/pyratite` |
| GHA cache scopes | `surge`, `surge-sqlite` | `pyratite`, `pyratite-sqlite` |
| Docker build cache id | `surge-target-sqlite` | `pyratite-target-sqlite` |
| Publish workflows | `publish-surge-*.yml`, tags `@panit/surge-*@x.y.z` | `publish-pyratite-*.yml`, tags `@panit/pyratite-*@x.y.z` |
| Docs worker | `surge-docs` | `pyratite-docs` |

## Database: rewrite migrations in place

The engine has two migration sets and two schema files, chosen by the `postgres` / `sqlite` Cargo feature:

- `pyratite-engine/migrations/postgres/`: versions 00000000000001–24, which create and use the `surge` schema.
- `pyratite-engine/migrations/sqlite/00000000000024_baseline/`: one baseline. SQLite has no schemas, so it never names a schema. Its two triggers (`clear_removed_browser_default`, `oauth_resource_identity_is_immutable`) name tables without a prefix. It does seed the UserInfo audience URN and description and the `surge` reserved username, which change like their PostgreSQL counterparts (migrations 19 and 22).
- `src/schema/postgres.rs` (tables `surge.*`) and `src/schema/sqlite.rs` (no prefix), re-exported as `crate::schema`.

### PostgreSQL

Edit migrations 00000000000001–24 under `migrations/postgres/` directly so that they create and use the `pyratite` schema: `surge.` becomes `pyratite.` everywhere, including the function bodies, trigger definitions, `name_policy` type references and the `down.sql` files. Rename the directory of migration 1. Do not renumber anything.

Why this is safe: Diesel records only the version numbers it has applied (`__diesel_schema_migrations`). It does not checksum migration contents. A fresh database runs the edited files and gets `pyratite` directly. The existing database has all 24 versions recorded, so Diesel never reruns them. Its `surge` schema is renamed by hand once, at cutover.

### Code that names the schema

The raw SQL is written for PostgreSQL with the schema prefix, and the SQLite path relies on that prefix being exactly `surge.`. Every place below changes together, or SQLite tests fail on `no such table: pyratite.…`:

- Regenerate `src/schema/postgres.rs` (`schema = "surge"` on `name_policy` and the `surge.*` table paths). Update only the header comment of `src/schema/sqlite.rs`.
- Replace `surge.` in the raw `sql_query` strings and constants: `session.rs`, `identifier.rs`, `directory.rs`, `oauth/cimd.rs`, `oauth/lifecycle.rs` (grep `surge\.` under `pyratite-engine/src` for any others).
- `pyratite-engine/tests/support/test_db.rs`: the SQLite fixture translation strips the literal `surge.` prefix (`exec`/`count`). Change it to `pyratite.`, along with the doc comment and the test database / file names.
- `pyratite-engine/tests/schema_parity.rs`: strips `surge.` when comparing the two schema files, including the `surge.t (id)` fixture. Change all of them to `pyratite.`.
- Fixture SQL in engine and server tests that names `surge.` tables: it runs on both backends through `test_db`, so it changes with the prefix above.

### Checks

- `cargo test -p pyratite-engine --no-default-features --features sqlite --test schema_parity` passes.
- The full workspace passes on both backends, as CI runs it: `--no-default-features --features sqlite`, and the default `postgres` features against PostgreSQL 16.
- A fresh PostgreSQL database built from the edited migrations matches the hand-renamed production database. Compare `pg_dump --schema-only` output from both after the cutover script below has run on a copy.

## Cutover (run by hand, once, on the existing database)

The one existing database is PostgreSQL. No SQLite database is deployed, so there is no SQLite cutover: a new SQLite deployment starts from the baseline.

This SQL lives only in this plan and the cutover notes, not in the repo. Run it with the server stopped, in one transaction, then start the Pyratite server.

```sql
BEGIN;

ALTER SCHEMA surge RENAME TO pyratite;

-- Function bodies are not rewritten by a schema rename. This one names the
-- schema in its body (migration 6); recreate it to match the edited migration.
CREATE OR REPLACE FUNCTION pyratite.clear_removed_browser_default() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE pyratite.browser_session SET default_account_id = NULL
    WHERE id = OLD.browser_session_id AND default_account_id = OLD.account_id;
    RETURN OLD;
END;
$$;

-- Encrypted under the old crypto domains: unreadable after the rename.
DELETE FROM pyratite.credential_totp;
DELETE FROM pyratite.oauth_signing_key;

-- The userinfo audience URN (migration 19). Keep the row's id so client
-- audience approvals (held by registration id) survive; move the URI on the
-- row and on the four tables that reference (id, resource_uri).
ALTER TABLE pyratite.oauth_consent            DROP CONSTRAINT oauth_consent_registration;
ALTER TABLE pyratite.oauth_consent_flow       DROP CONSTRAINT oauth_consent_flow_registration;
ALTER TABLE pyratite.oauth_authorization_code DROP CONSTRAINT oauth_authorization_code_registration;
ALTER TABLE pyratite.oauth_refresh_token      DROP CONSTRAINT oauth_refresh_token_registration;
ALTER TABLE pyratite.oauth_resource DROP CONSTRAINT oauth_resource_userinfo_audience;
ALTER TABLE pyratite.oauth_resource DISABLE TRIGGER oauth_resource_identity_is_immutable;

UPDATE pyratite.oauth_resource
SET resource_uri = 'urn:pyratite:oauth:userinfo',
    scope_descriptions = '{"openid": "Sign in with your Pyratite account"}'
WHERE resource_uri = 'urn:surge:oauth:userinfo';
UPDATE pyratite.oauth_consent            SET resource_uri = 'urn:pyratite:oauth:userinfo' WHERE resource_uri = 'urn:surge:oauth:userinfo';
UPDATE pyratite.oauth_consent_flow       SET resource_uri = 'urn:pyratite:oauth:userinfo' WHERE resource_uri = 'urn:surge:oauth:userinfo';
UPDATE pyratite.oauth_authorization_code SET resource_uri = 'urn:pyratite:oauth:userinfo' WHERE resource_uri = 'urn:surge:oauth:userinfo';
UPDATE pyratite.oauth_refresh_token      SET resource_uri = 'urn:pyratite:oauth:userinfo' WHERE resource_uri = 'urn:surge:oauth:userinfo';

ALTER TABLE pyratite.oauth_resource ENABLE TRIGGER oauth_resource_identity_is_immutable;
ALTER TABLE pyratite.oauth_resource ADD CONSTRAINT oauth_resource_userinfo_audience
    CHECK ((registration_source = 'userinfo') = (resource_uri = 'urn:pyratite:oauth:userinfo'));
ALTER TABLE pyratite.oauth_consent ADD CONSTRAINT oauth_consent_registration
    FOREIGN KEY (registration_id, resource_uri) REFERENCES pyratite.oauth_resource (id, resource_uri) ON DELETE CASCADE;
ALTER TABLE pyratite.oauth_consent_flow ADD CONSTRAINT oauth_consent_flow_registration
    FOREIGN KEY (registration_id, resource_uri) REFERENCES pyratite.oauth_resource (id, resource_uri) ON DELETE CASCADE;
ALTER TABLE pyratite.oauth_authorization_code ADD CONSTRAINT oauth_authorization_code_registration
    FOREIGN KEY (registration_id, resource_uri) REFERENCES pyratite.oauth_resource (id, resource_uri) ON DELETE CASCADE;
ALTER TABLE pyratite.oauth_refresh_token ADD CONSTRAINT oauth_refresh_token_registration
    FOREIGN KEY (registration_id, resource_uri) REFERENCES pyratite.oauth_resource (id, resource_uri) ON DELETE CASCADE;

-- Reserve the new product name in the default directory (migration 22), unless
-- a current address already holds it. The old `surge` reservation is kept.
INSERT INTO pyratite.address (directory_id, local_part, state)
SELECT '00000000-0000-0000-0000-000000000001', 'pyratite', 'reserved'
WHERE NOT EXISTS (
    SELECT FROM pyratite.address
    WHERE directory_id = '00000000-0000-0000-0000-000000000001'
      AND local_part = 'pyratite' AND state <> 'retired'
);

COMMIT;
```

- Tested on 2026-12-08 on a PostgreSQL 16 test database that had all 24 old migrations, userinfo consents and refresh tokens, TOTP and signing keys. Afterwards its `pg_dump --schema-only --schema=pyratite` matched a fresh database built from the edited migrations, and the full suite passed against it. The statements need table ownership, not superuser. If the `INSERT` finds `pyratite` already held, check who holds it.
- Without the `oauth_signing_key` delete, the token endpoint fails with `decrypt: aead::Error` rather than generating a new key.

- `oauth_resource_identity_is_immutable()` (migration 12) does not name the schema inside its body and needs no change. Before cutover, grep every `CREATE FUNCTION` in the edited migrations again for any other body that names the schema.
- Deleting `credential_totp` removes TOTP from the owner's account. Sign in with a password and re-enroll afterwards. Check that `SURGE_FACTOR_POLICY` (now `PYRATITE_FACTOR_POLICY`) does not block a password-only sign-in.
- Deleting `oauth_signing_key` causes the engine to generate a new key on first sign (`oauth/key.rs`). Access tokens issued before cutover stop verifying, because the JWKS changes. Clients, resources and refresh tokens are not encrypted with these domains and are kept.
- All browser sessions are effectively signed out, because the cookie name changes.

## Execution steps

Each step is one commit on a `chore/pyratite` branch. Build and test after each one.

1. **Directories and crates.** The JSR packages carry on the old version lines. The rename breaks the wire names and the type names, so the first release is the next breaking 0.x version: `@panit/pyratite-client` 0.4.0 and `@panit/pyratite-auth-react` 0.3.0, with auth-react depending on `jsr:@panit/pyratite-client@^0.4.0` (and the `npm:@jsr/panit__pyratite-client` alias in `package.json`). Change the `repository` URLs to `panitdev/pyratite`.
    Until `@panit/pyratite-client` 0.4.0 is on JSR, auth-react's `package.json` links the client as `workspace:*`, because `bun install --frozen-lockfile` runs over the whole workspace in every workflow and cannot resolve an unpublished `npm:@jsr/…` alias. `jsr.json` already names `jsr:@panit/pyratite-client@^0.4.0`. A follow-up commit restores the `npm:@jsr/panit__pyratite-client@^0.4.0` alias after the client is published, before auth-react 0.3.0 is. While the link is in place, auth-react's typecheck needs the client's `dist/`, so its publish workflow builds the client first.
    `git mv surge pyratite`, `surge-engine pyratite-engine`, `surge-server pyratite-server`, `packages/surge-client packages/pyratite-client`, `packages/surge-auth-react packages/pyratite-auth-react`. Update the workspace members, package names (`package.json`, `jsr.json`), path dependencies, and the `surge_engine::` / `surge::` paths in `use` statements. Regenerate `Cargo.lock` and `bun.lock`.
2. **Identifiers.** Rename the Rust and TS `Surge*` types, functions and modules (`surge_cookies`, `surge_test`, `surge_canary_test`, `surge_address_id`, …).
3. **Wire names and constants.** Cookies, headers (including the CORS `allow-headers` and the proxy's forwarded-header and forwarded-cookie lists), the URL fragment, env vars, the CLI `name`/`about`, the TOTP issuer, the CIMD user agent and the two crypto domains. Update the tests that assert these values, including the pinning test in `crypto.rs`.
4. **Database.** Rewrite PostgreSQL migrations 1–24, rename the migration 1 directory, regenerate `schema/postgres.rs`, and update the raw SQL, `test_db.rs` and `schema_parity.rs` (see "Code that names the schema"). Run the tests on both backends.
5. **Ops.** Dockerfile (both the PostgreSQL and SQLite stages: workdirs, package and binary names, the `surge-target-sqlite` cache id, the user, and the SQLite image's default `DATABASE_URL`), `container.yml` (both image builds and both GHA cache scopes), `rust.yml` (path filters, `-p` package names, the Postgres service password and `DATABASE_URL`), the publish workflows, `docs/wrangler.jsonc` and `.dockerignore`.
6. **Docs and prose.** `docs/content` (including the self-hosting page on backends and the `surge.service.grants` reference in `directories.mdx`), the READMEs, the demo HTML ("Surge demo"), log messages and error text (the `DATABASE_URL` backend messages in `db.rs` say "this surge build"), and doc comments.
7. **Sweep.** `grep -rIi surge` outside `target/`, `node_modules/`, `internal/`, `docs/design/watershed.md`, `docs/design/sqlite.md`, this plan and `pyratite-engine/src/eff_large_wordlist.txt` (the standard EFF list contains "surgery") must return nothing.

## Repository and publishing

1. Create `panitdev/pyratite` (empty) and push `main` with full history. Do not push the old branches (`chore/surge-client-0.3.1`, `codex/surge-dnu`, `bead/*`, `feat/watershed`, …).
2. Point the local clone's `origin` at the new repo. Optionally rename the local directory `~/panit/surge` to `~/panit/pyratite`.
3. Recreate repo settings in the new repo: Actions secrets and permissions, the JSR publish trust (OIDC), ghcr package access, and the Cloudflare secrets for docs (`CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`). There is no branch protection to carry over: as of 2026-12-08 `panitdev/surge` had no repository ruleset and no classic protection on `main`. Any protection for `panitdev/pyratite` is a new decision, made with a ruleset.
4. The owner creates `@panit/pyratite-client` (and `@panit/pyratite-auth-react`) on JSR. These are new packages. `@panit/surge-client` 0.3.2 and `@panit/surge-auth-react` stay on JSR unchanged and receive no further releases.

## After the rename: crates.io

Starts only once the rename (execution steps 1–7) is merged and pushed to `panitdev/pyratite`. Separate commits, on their own branch.

1. **Manifest metadata.** Add `description` and `repository` (`https://github.com/panitdev/pyratite`) to the published crates (`pyratite`, `pyratite-engine`, `pyratite-server`), and a `LICENSE` file matching `license = "MIT"`. Path dependencies between the published crates also need a `version`, and `cargo publish --dry-run` (or `cargo package`) must pass for each crate. Check that the packaged `pyratite-engine` still contains both migration sets.
2. **Demo crates are never published.** Set `publish = false` on `pyratite-demo-common`, `pyratite-demo-embedded` and `pyratite-demo-served`.
3. **Publish workflow.** A new workflow that publishes the three crates in dependency order (`pyratite-engine`, then `pyratite`, then `pyratite-server`), with the crates.io token (or trusted publishing) set up in the new repo.
4. **First publishes.** The real crates at the workspace version (0.1.0), not placeholders. Publishing them also claims the names.

## What keeps the old name

These are records, not code, and are not rewritten:

- Git history, and the old repo with its branches, tags and issues.
- `@panit/surge-client` and `@panit/surge-auth-react` on JSR.
- `internal/` notes, `docs/design/watershed.md` and `docs/design/sqlite.md` (design records of work done under the old name).
- The beads issue prefix. Existing and new issues keep `surge-*`.

## Downstream (separate work, not part of this repo's change)

These break at cutover and need their own branches. Nothing here is changed by this plan.

- **panitdev/herald, panitdev/faber:** dependency `@panit/surge-client` → `@panit/pyratite-client`, the type names, the `X-Pyratite-*` headers if any are sent by hand, `SURGE_*` env vars in deploy config, and the cookie name if read directly.
- **panitdev/auth:** the same client package and type renames, the cookie name, and the `#pyratite_account` fragment.
- **Deployments:** rename the env vars, switch the image to `ghcr.io/panitdev/pyratite`, point the docs domain at `pyratite-docs`, and run the cutover SQL. The old `surge-docs` worker is independent of this plan and is left as it is. The deployment is PostgreSQL; none uses SQLite.

## Open decisions

1. **crates.io details** (for the phase after the rename): the copyright holder line for the `LICENSE` file.
