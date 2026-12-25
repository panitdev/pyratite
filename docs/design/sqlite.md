# SQLite backend for Surge

> Local, untracked plan. Agents read this file. Epic and phase beads are filed in `bd` (search "SQLite").

## Decision

SQLite is a first-class backend for every deployment that does not need PostgreSQL scale, which is most of them. PostgreSQL stays for multi-node deployments. The backend is chosen **at compile time** with mutually exclusive Cargo features `postgres` and `sqlite` on `surge-engine`, forwarded by `surge` and `surge-server`. One binary serves one backend. A build with both or neither features is a `compile_error!`.

Why compile time: `diesel-async` 0.5.2 (checked in `~/.cargo/registry`) supports SQLite only through `SyncConnectionWrapper<SqliteConnection>` (feature `sqlite`), and has no async `MultiConnection`. Choosing at runtime would mean a hand-written enum connection implementing the whole DSL.

## Phase 1: done (on `main`, 5af03ad)

- `surge-engine/src/db.rs` owns `DbConn`, `DbPool`, `PooledConn`, `build_pool`, `run_migrations` (Postgres advisory lock), and `pub mod sql_types` (re-exports `diesel::sql_types::*`).
- Every engine signature uses `DbConn`; `schema.rs` tables and every raw-SQL bind name types through `crate::db::sql_types`.
- The engine supplies every id and timestamp that used to come from a column default. This was verified by running the full suite with all `now()`/`gen_random_uuid()` defaults dropped. Only test fixtures (raw `INSERT INTO surge.address`, `browser_session_account` in tests) and the migration-19 seed row (`urn:surge:oauth:userinfo`) still rely on defaults. Postgres keeps its defaults.
- Baseline: 277 tests pass on a fresh Postgres 16 (`--include-ignored`).

## Phase 2: SQLite backend (bead: see `bd`)

### Features and connection
- `surge-engine` features: `postgres` (default for now), `sqlite`. `diesel` and `diesel-async` features follow. Postgres-only crates (`tokio-postgres`) must not be compiled into a `sqlite` build.
- `db.rs` under `cfg(feature = "sqlite")`:
  - `DbConn = SyncConnectionWrapper<SqliteConnection>`, deadpool via `AsyncDieselConnectionManager`.
  - On every new connection (use the manager's custom setup hook): `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL`.
  - **Write transactions must be `BEGIN IMMEDIATE`.** A deferred transaction that upgrades to write gets `SQLITE_BUSY` mid-transaction and cannot be retried safely. Provide one engine-wide transaction helper and use it at every `.transaction(` / `build_transaction()` site (about 32).
  - Migrations: an exclusive lock for the run (SQLite is single-process; a `BEGIN EXCLUSIVE` around the harness or a lock file is enough). Keep `Engine::run_migrations` signature.
- `DATABASE_URL` for SQLite: a file path or `sqlite://path` (strip the scheme). `:memory:` is fine for tests only with a pool of size 1, so prefer temp files.

### Types (shadow in `db::sql_types` under `cfg(sqlite)`)
| Postgres | SQLite storage | Rust |
|---|---|---|
| `Uuid` | `BLOB` (16 bytes) | `uuid::Uuid` (custom SqlType + ToSql/FromSql/AsExpression) |
| `Timestamptz` | `TEXT`, Diesel `TimestamptzSqlite` format | `chrono::DateTime<Utc>` |
| `Array<Text>`, `Array<Uuid>` | `TEXT` JSON array | `Vec<String>`, `Vec<Uuid>` |
| `Jsonb` | `TEXT` JSON | `serde_json::Value` |
| `NamePolicy` enum (`schema::sql_types`) | `TEXT CHECK (… IN ('slug','dotted'))` | as today |
| `CITEXT` | `TEXT COLLATE NOCASE` | the code already ASCII-lowercases usernames, domains and local parts, so NOCASE matches exactly |
| `BYTEA` | `BLOB` | |
| `bigserial` | `INTEGER PRIMARY KEY` | |

Orphan rule check: `impl AsExpression<db::sql_types::Uuid> for uuid::Uuid` is allowed (the local type is a trait parameter).

### Schema
- SQLite has no schemas, so the SQLite `schema.rs` names tables without `surge.`. Keep two schema files behind `cfg` (e.g. `schema/postgres.rs`, `schema/sqlite.rs`, re-exported as `crate::schema`) and keep both `diesel print-schema`-shaped.
- Migrations: move today's 22 to `migrations/postgres/` (versions unchanged, so existing databases are unaffected; update `embed_migrations!` and the `build.rs` rerun path). Add `migrations/sqlite/` starting with **one baseline** equal to the current Postgres schema, including the migration-19 seed row with explicit id and created_at. No SQLite instance exists, so no upgrade path is needed. After that, every schema change needs a migration in both folders.
- Rebuild in SQLite: CHECK constraints (replace Postgres-only functions such as `isfinite`, `octet_length` → `length`, `interval` arithmetic → compare in Rust or with `julianday`), partial unique indexes (supported), composite FKs, `ON DELETE CASCADE`.
- Triggers: `clear_removed_browser_default` (BEFORE DELETE on `browser_session_account`) and `oauth_resource_identity_is_immutable` (BEFORE UPDATE, `SELECT RAISE(ABORT, '…')`). Check whether any Rust code matches on the Postgres error code of the immutability trigger and give SQLite an equivalent mapping.

### Postgres-only code to port (each needs a `#[cfg]` pair or a portable rewrite)
Raw `sql_query` sites (`grep -rn sql_query surge-engine/src`):
- `identifier.rs`: `RESOLVE` CTE, the identify `WITH … UPDATE … FROM … RETURNING` (atomic, constant-time; keep it a single statement: SQLite 3.35+ has `UPDATE … FROM` and `RETURNING`), registration lookup. Replace `::text` casts and `now()` (bind it).
- `directory.rs`: CRUD with `$4::surge.name_policy` and `::text` casts.
- `session.rs`: sweep with `DELETE … USING … = ANY($1)`, preceded by `for_update().skip_locked()`.
- `oauth/cimd.rs`: upsert `ON CONFLICT … DO UPDATE … WHERE` (fine in SQLite), sweep CTE with `FOR UPDATE OF c SKIP LOCKED`, `DELETE … RETURNING` inside a CTE (**not supported in SQLite**: split into select + delete inside an IMMEDIATE transaction), `count(*)::bigint`.
- `oauth/lifecycle.rs`: consent trim with `unnest … WITH ORDINALITY`, `<> ALL`, `&&` (use `json_each` or do it in Rust inside the IMMEDIATE transaction), `cardinality(scopes) = 0` (`json_array_length`), `request->>'client_id' = ANY($2)` (SQLite 3.38+ `->>` plus `json_each`).
- DSL: `.for_update()` (23), `.skip_locked()` (1), `.any()`/`eq_any` on arrays (10: `eq_any` on a Vec is portable; array-column containment is not), `Array` columns compared or filtered in SQL, `build_transaction().serializable()`.

### Concurrency (the real risk)
SQLite has no row locks. Every `FOR UPDATE` becomes a no-op and correctness rests on the IMMEDIATE transaction around it. Audit each of the 24 locking sites and record the argument in a comment where it is not obvious. Known critical paths: signing-key rotation (8ac2154, `tests/signing_key_rotation.rs`), refresh-token rotation and reuse detection, single-use code redemption, browser account mutations vs flow completion, policy changes racing issuance (`oauth_lifecycle` tests named `racing_*`, `*_waits_for_*`). Work done outside a transaction that relies on a single statement being atomic is still atomic in SQLite.

Under SQLite only one Surge process may use a database file. Document it.

## Phase 3: tests and CI
- Every DB-backed test in `surge-engine/tests`, `surge-engine/src` unit tests and `surge-server/tests` runs under both features. Postgres harnesses create a database per test from `DATABASE_URL`; the SQLite harness uses a fresh temp file per test and needs no env var, so **SQLite tests are not `#[ignore]`d**.
- Postgres-only tests stay Postgres-only (`cfg(feature = "postgres")`): `registrar_source_migration`, `directories_migration`, `resource_registration_migration`, raw-SQL fixtures that test Postgres constraints.
- Concurrency tests under SQLite: parallel key rotation, parallel refresh of one token, parallel redemption of one code, parallel sweeps.
- CI: there is no Rust CI today (`.github/workflows` has container, docs and publishing only). Add a workflow running `cargo test` for `--features sqlite` and for `postgres` with a Postgres 16 service, plus a schema parity check (same tables and columns from both `schema.rs` files, e.g. a small test that compares the `table!` column lists).

## Phase 4: server, packaging, docs
- `surge-server` and `surge` forward the features; config accepts a SQLite path in `DATABASE_URL` and fails at startup with a clear message when the URL does not match the compiled backend.
- `demo/embedded` and `demo/served` default to SQLite so they run with no database server.
- Docker: build both variants (`surge-server:…-sqlite`, `…-postgres`). SQLite image: data volume, file permissions, backup guidance (`sqlite3 .backup` / `VACUUM INTO`, or Litestream).
- Docs site (`docs/content`): self-hosting page covering backend choice, single-node limit, backups.
- **Default feature:** `postgres` stays the default until the user flips it. Panit's production image builds the default and a silent switch would break it. Raise it in the final report.

## Working rules for agents
- Branch `feat/sqlite` from `main`. Commit per logical step, conventional style (`feat(engine): …`), ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push, never merge to `main`.
- `cargo fmt` is not clean on this repo. Do not run it on whole crates; format only new files (`rustfmt --edition 2024 path`).
- Postgres for tests: a disposable container, never the shared `shared-postgres` on 5432.
  `docker run -d --rm --name <name> -e POSTGRES_PASSWORD=surge -p 127.0.0.1:<port>:5432 postgres:16`, then
  `DATABASE_URL=postgres://postgres:surge@127.0.0.1:<port>/postgres cargo test --workspace --no-fail-fast -- --include-ignored --test-threads=4`.
  Use a fresh container per full run: `oauth_scope_ceiling::an_omitted_ceiling_client_gets_scopes_the_resource_gains_later` fails on a reused database (leaked state, pre-existing). `trusted_proxy::rate_limits_are_keyed_on_the_stated_client_not_the_proxy` is timing-sensitive under load (pre-existing). Wait for a stopped `--rm` container to disappear before reusing its name.
- The Postgres suite must stay at 277 passing after every phase.
- **Blockers:** if the work hits a blocker (a missing API, a dependency that can't do what is needed, a fix that would land in another repo or system), stop, do not work around it, and report what is missing, why, and the options.

## Phase 2 notes (done on `feat/sqlite`)

Decisions and facts the later phases need.

- **Binding values: `db::Db<T>`.** The plan's `impl AsExpression<db::sql_types::Uuid> for uuid::Uuid` is impossible: it passes the orphan rule but conflicts (E0119) with Diesel's blanket `impl<T: Expression> AsExpression<T::SqlType> for T`. Diesel 2.2 has no SQLite UUID, JSON or array mapping. So every `uuid::Uuid`, `serde_json::Value` and `Vec<_>` a query writes or filters on is wrapped in `db::Db<T>` (aliases `DbUuid`, `DbJson`, `TextArray`, `UuidArray`) on **both** backends, so a default build catches a missed wrap. Call sites use `ToDb::db()` (`id.db()`, `vec_of_uuids.db()` gives `Vec<DbUuid>` for `eq_any`; an array column takes `UuidArray::from(v)`); `Insertable` fields use `#[diesel(serialize_as = Db<..>)]`, so those structs insert by value. `Db<T>`'s `ToSql` delegates to `T`: PostgreSQL SQL and bytes are unchanged. Reads keep plain types (`FromSql` plus `Queryable` impls in `db::sql_types`). Raw `sql_query(..).bind::<ST, _>(v)` needs only `ToSql`, so plain values bind there.
- **Row locks: `db::lock!(for_update | for_share | for_update_skip_locked, query)`.** `for_update()` cannot be wrapped in a trait (Diesel's lock types are crate-private), hence a macro. On SQLite it is the bare query; the enclosing `db::transaction` (`BEGIN IMMEDIATE`) is the lock. 23 `for_update`, 1 `skip_locked`, 11 `for_share` sites (the plan missed `for_share`).
- **Transactions:** `db::transaction` (IMMEDIATE on SQLite; a savepoint when already in one) and `db::read_only_transaction` (repeatable read on PostgreSQL, deferred on SQLite). No `.transaction(` remains outside `db.rs`. Note diesel-async's warning: cancelling `immediate_transaction` leaves the transaction open; the pool's broken-transaction check should discard that connection. Verify in 2b.
- **Timestamps:** `schema/sqlite.rs` spells the column type `TimestamptzSqlite` because `table!` derives `+`/`-` for any type named `Timestamptz`; `db::sql_types::Timestamptz` aliases it for binds. Stored `YYYY-MM-DD HH:MM:SS[.f]+00:00`, so text order is time order (`+` sorts before digits). UUID arrays are JSON arrays of hyphenated strings; SQL comparing them with BLOB columns uses `unhex(replace(value,'-',''))`.
- **SQLite version:** `libsqlite3-sys` 0.35 `bundled` (SQLite 3.50). The SQL needs 3.35 (`RETURNING`), 3.38 (`->>`), 3.41 (`unhex`), 3.44 (`json_group_array(... ORDER BY ...)`). Don't switch to a system library older than 3.44.
- **Migrations:** the SQLite baseline is version `00000000000024_baseline`, equal to the last PostgreSQL version; the next change is 25 in both folders. The migration runner holds one `BEGIN EXCLUSIVE` with each migration in a savepoint, so a future SQLite migration cannot use `PRAGMA foreign_keys=OFF` table rebuilds as written. Revisit then.
- **Batch insert:** Diesel's SQLite batch insert does not work through `SyncConnectionWrapper` (no `QueryFragment<Sqlite>` for `BatchInsert`); `oauth/client.rs::insert_audiences` loops on SQLite. Any new multi-row `.values(vec)` needs the same.
- **`now()`:** two PostgreSQL statements now bind the engine's time instead (`identify` expiry check, `assert_domain_verified`).
- **Tests (phase 3):** the 5 engine and 15 server test files that use Diesel or `PgConnection` directly are gated `#![cfg(feature = "postgres")]` for now. The rest already run on SQLite: `DATABASE_URL=sqlite:///tmp/x.db cargo test --workspace --no-default-features --features sqlite -- --include-ignored` passed 164/164 on one shared file. `surge-server/tests/sqlite_smoke.rs` is the ungated smoke test.
- **Features:** `cargo build --workspace --no-default-features --features sqlite` works: every workspace crate (demos included) has `postgres`/`sqlite` features and depends on the next with `default-features = false`. The SQLite build compiles neither libpq nor tokio-postgres.
- **Phase 2b leads:** `lock!` sites in helpers (`code.rs` `validate`, `lifecycle.rs` `lock_registration_shared`, `client.rs` `lock_registrar_resources`, `chooser.rs` `lock_request`, `browser_mutation.rs` `lock_browser`) rely on their callers' transaction. Watch for code that holds a transaction and then writes on a second pooled connection: on SQLite that waits `busy_timeout` (5 s) and fails.

## Phase 2b notes (done on `feat/sqlite`)

- **Lock audit.** All 35 `db::lock!` sites (23 `for_update`, 11 `for_share`, 1 `for_update_skip_locked`) and the raw `FOR UPDATE OF c SKIP LOCKED` in `cimd.rs` (already a SQLite-specific single `DELETE`) run inside `db::transaction`, i.e. `BEGIN IMMEDIATE` on SQLite. That includes the helpers that rely on their caller (`code.rs` `validate`, `lifecycle.rs` `admit`/`lock_registration_shared`/`lock_registration_exclusive`/`check_reservation`, `client.rs` `lock_registrar_resources`/`approve_audiences`, `chooser.rs` `lock_request`/`chooser_owner`, `browser_mutation.rs` `lock_browser`, `consent.rs` `consume_flow`, `factor.rs` `verify_totp_conn`, `identity.rs` `insert_identity*`): every caller was traced. No lock sits in `read_only_transaction` or outside a transaction. Comments record it where the PostgreSQL argument reads differently (lifecycle module docs, key rotation, session sweep, code validation).
- **No cross-connection writes.** No transaction closure calls `self.conn()` or an `Engine` method that takes a connection (checked mechanically over every `db::transaction` body); the server crates open no transactions.
- **`read_only_transaction`:** used once (`list_directory_domains`), reads only. On SQLite it is a deferred `BEGIN`, whose WAL snapshot is fixed at the first read. Documented: never write or nest `db::transaction` in it (a deferred upgrade can fail with `SQLITE_BUSY_SNAPSHOT`, which `busy_timeout` does not retry).
- **Cancellation (fixed).** A cancelled transaction left open is already discarded by diesel-async's recycle check (`is_broken` sees the depth; closing rolls back): pinned by `db::sqlite_tests`. But a future cancelled while its blocking task still runs (e.g. `BEGIN IMMEDIATE` waiting on `busy_timeout`) returned a connection whose recycle check *panicked* ("Cannot access shared transaction state") in the next `Pool::get` caller. `db::build_pool` now adds a `pre_recycle` hook (`sqlite_recyclable`) that waits 100 ms for leftover work, discards the connection otherwise, and checks `is_broken` under `catch_unwind`.
- **Argon2 starvation (fixed).** Password hashing ran inline on Tokio workers. A burst of sign-ins could leave a write-transaction holder unpolled for seconds; on SQLite every other writer then failed with "database is locked" after 5 s. `credential.rs` now runs Argon2 under `block_in_place` on a multi-threaded runtime (inline otherwise). Any new CPU-heavy work between statements of a transaction, or anywhere on a worker, has the same risk on SQLite.
- **Tests:** `surge-engine/tests/sqlite_concurrency.rs` (key rotation, sweeps vs sign-ins, 16-task load, cancellation) and `surge-server/tests/sqlite_concurrency.rs` (code redemption, refresh reuse). They need no env var. Tests that want real parallelism must `tokio::spawn` each operation: `join_all` in one task stalls every future in it while one hashes.
- **For phase 3:** the PostgreSQL-only concurrency tests (`signing_key_rotation.rs`, `oauth_lifecycle` `racing_*`/`*_waits_for_*`, `browser_mutation` unit test) still need SQLite runs; the new SQLite tests could become backend-neutral once a shared harness exists. `rustfmt` on a test file that declares `mod oauth_support;` also reformats `oauth_support/mod.rs`; undo that.
- **For phase 4:** document that `busy_timeout` (5 s) bounds how long a writer queues; a deployment with heavy sign-in bursts on few cores is the case to watch. Only one Surge process per database file.

## Phase 3 notes (done on `feat/sqlite`)

- **One test-database helper:** `surge-engine/tests/support/test_db.rs`, included with `#[path]` by engine and server tests and (as `crate::test_db`) by engine unit tests. `TestDb::new()` is a new PostgreSQL database from `DATABASE_URL` (dropped `WITH (FORCE)`) or a fresh temp SQLite file (removed with `-wal`/`-shm`). `test_db::shared()` is `DATABASE_URL` itself on PostgreSQL (suites that name everything uniquely keep sharing it) and a fresh file on SQLite. `conn()`/`async_conn()` open direct connections (SQLite: `busy_timeout`, `foreign_keys`). Raw fixtures go through `test_db::exec`/`count`, which pass PostgreSQL SQL to SQLite after dropping `surge.`, turning `'uuid'` literals into blobs and `now()` into the engine's text time. Prefer the DSL with `ToDb` for anything else.
- **Ignoring:** every DB test is `#[cfg_attr(feature = "postgres", ignore = "...")]`: ignored on PostgreSQL builds (CI runs `--include-ignored`), run by default on SQLite. New DB tests should follow suit.
- **OAuth harness:** `Harness` has `database_url`, `temp_db` (keeps the SQLite file alive) and `db()` (a direct async connection). A test that needs two apps on one database must pass `h.database_url` to `harness_at` (see `browser_rollout`, `login_return_to_optional`). Never bind a helper's returned `TestDb` to `_`: the file is deleted and the pool's next connection opens an empty one.
- **Still PostgreSQL-only:** `directories_migration`, `registrar_source_migration`, `resource_registration_migration` (they test upgrades between PostgreSQL migrations; SQLite has one baseline), the migration-23 rollback in `directory_usernames`, and `surge-engine/tests/sqlite_concurrency.rs` stays SQLite-only (cancellation and `SQLITE_BUSY` behaviour of the SQLite pool). `sqlite_concurrency.rs` in the server became `token_concurrency.rs` and runs on both.
- **Backend differences the tests encode:** on SQLite every writer serializes, so a test that holds a "shared" issuance lock (FOR SHARE) cannot also issue on another connection, and a consent withdrawal during a held policy lock has to be written inside the held transaction (`oauth_lifecycle`). A held `BEGIN IMMEDIATE` must be released within `busy_timeout` (5 s).
- **Bugs found by running the suites on SQLite (fixed):** the SQLite baseline did not reserve the default directory's 25 names (`admin`, `root`, ...) that PostgreSQL migration 22 does; `scopes_overlap!` emitted one `)` too few, so every scope-removing registration PATCH returned 500 on SQLite.
- **surge-aca:** the test assumed no resource on the database offered `dlg:b`; it now uses run-unique scope names. **surge-e79:** the rate-limit windows are fixed, so a slow 12-attempt burst that straddles a window boundary restarts the count (collisions can only raise counts, so a missing 429 can only be a reset). The test now allows two windows' worth of attempts and uses random IPv6 documentation addresses.
- **Schema parity:** `surge-engine/tests/schema_parity.rs` compares the two schema files as text (tables, keys, columns with type and nullability, `joinable!`, `allow_tables...`). It runs under either feature.
- **CI:** `.github/workflows/rust.yml`, jobs `sqlite` (parity, build, test with no `DATABASE_URL`) and `postgres` (postgres:16 service, `--include-ignored --test-threads=4`). Not run on GitHub yet.
- **Disk:** two feature builds with full debug info fill `target/debug` fast (80 GB here). Locally `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only` keeps it manageable.
- **For phase 4:** `directory_cli` already starts the real `surge-server` binary with `DATABASE_URL=sqlite://...` and it works, but there is no startup check that the URL matches the compiled backend yet. Debug-build Argon2 makes the identifier suites slow (40-50 s each) on both backends.

## Phase 4 notes (done on `feat/sqlite`)

- **`DATABASE_URL` check:** `surge_engine::db::check_database_url` (called by `Engine::new`, so embedders get it, and by `surge-server`'s config for the default) and `db::BACKEND`. PostgreSQL builds accept `postgres://`, `postgresql://` and libpq `key=value`; SQLite builds accept `sqlite://path`, `sqlite:path`, a bare path or `:memory:`, and refuse a missing parent directory or a directory. Other schemes fail with a message naming the compiled backend. Defaults: `postgres://localhost/surge` (unchanged), `sqlite://./surge.db`.
- **Demos:** demo crates keep `postgres` as default because workspace feature unification would otherwise enable both backends on `cargo build --workspace`. SQLite runs use `--no-default-features --features sqlite`; the embedded demo defaults to `sqlite://./surge-demo-embedded.db`.
- **Docker:** `builder-sqlite` and `runtime-sqlite` stages sit *before* `runtime`, so a build without `--target` is the unchanged PostgreSQL image. The SQLite runtime has no libpq, UID/GID 10001, `/data` (0750, owned by surge) as a volume, `DATABASE_URL=sqlite:///data/surge.db`. Its target cache mount has its own id. `container.yml` adds a second metadata + build step with `flavor: suffix=-sqlite,onlatest=true` (without `onlatest` the SQLite step would push plain `latest`).
- **Docs:** `docs/content/docs/self-hosting.mdx`.
- **Flipping the default to SQLite** (not done): change `default = ["postgres"]` to `["sqlite"]` in every workspace crate (surge-engine, surge, surge-server, demo/common, demo/embedded, demo/served); swap the CI jobs' flags (`rust.yml`: the postgres job then needs `--no-default-features --features postgres`); swap the Dockerfile so the default (last) stage is SQLite and give PostgreSQL an explicit target, and swap the container tags (`latest` becomes SQLite, PostgreSQL moves to `-postgres`), which changes what Panit's production pulls: it must pin the PostgreSQL tag or target first; update `DEFAULT_DATABASE_URL` docs, demo README, self-hosting page and the engine tests' `cfg_attr(feature = "postgres", ignore)` convention stays valid.
- **Verified:** SQLite `cargo test --workspace --no-default-features --features sqlite --no-fail-fast -- --include-ignored --test-threads=4` 283 passed; PostgreSQL 16 (fresh container) 283 passed. Both images built with a throwaway buildx builder; the SQLite image started and migrated on an empty volume; everything removed afterwards.
