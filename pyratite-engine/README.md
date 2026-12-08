# pyratite-engine

The storage and logic core of [Pyratite](https://crates.io/crates/pyratite):
identities, credentials, sessions, login flows, directories and domains, TOTP,
rate-limit counters, audit records and OAuth, with the database schema and its
migrations.

Most applications should depend on [`pyratite`](https://crates.io/crates/pyratite)
instead, which wraps this crate in the `AuthProvider` trait and Axum routes.
This crate is published separately so that `pyratite` and
[`pyratite-server`](https://crates.io/crates/pyratite-server) share it.

## Features

The storage backend is chosen at compile time, and exactly one must be enabled:

| Feature | Backend |
| --- | --- |
| `postgres` (default) | PostgreSQL |
| `sqlite` | SQLite, bundled; enable it with `default-features = false` |

## Documentation

<https://docs.pyratite.panit.dev>

## License

MIT
