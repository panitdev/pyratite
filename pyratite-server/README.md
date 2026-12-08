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
startup. Set `PYRATITE_PEPPER` to a long random secret and back it up apart
from the database: password hashes cannot be checked without it.

## Documentation

- [Self-hosting](https://docs.pyratite.panit.dev/docs/self-hosting)
- [Directory administration](https://docs.pyratite.panit.dev/docs/directories)

## License

MIT
