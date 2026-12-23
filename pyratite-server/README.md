# pyratite-server

A standalone [Pyratite](https://crates.io/crates/pyratite) authentication
server, shared by several applications. Applications call it over HTTP with
service tokens through `pyratite::RemoteProvider`, and it manages identities
and sessions centrally, as single sign-on. The same binary is the admin CLI
for directories, domains and signup policy.

## Install

```sh
# PostgreSQL
cargo install pyratite-server

# SQLite
cargo install pyratite-server --no-default-features --features sqlite
```

One binary serves one backend; a `DATABASE_URL` for the other one is refused at
startup. `PYRATITE_PEPPER` is required: set it to a long random secret, for
example from `openssl rand -hex 32`, and back it up apart from the database.
Changing it on an existing database breaks its passwords, TOTP seeds and
stored signing keys. Only `pyratite-server dev` starts without one.

`serve` also requires `PYRATITE_COOKIE_DOMAIN`, the domain your applications
share with the server, and `PYRATITE_AUTH_UI_ORIGIN`, the origin of your
sign-in UI. See Self-hosting below.

## Documentation

- [Self-hosting](https://docs.pyratite.panit.dev/docs/self-hosting)
- [Directory administration](https://docs.pyratite.panit.dev/docs/directories)

## License

MIT
