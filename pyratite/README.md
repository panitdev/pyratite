# pyratite

Authentication for [Axum](https://crates.io/crates/axum) applications:
browser login, cookie sessions, identities, second factors and
service-to-service tokens.

Your application codes against one `AuthProvider` trait, with two
implementations behind it:

- `EmbeddedProvider` (feature `embedded`) runs Pyratite in your process,
  against your database. There is no separate service and no network hop.
- `RemoteProvider` calls a [`pyratite-server`](https://crates.io/crates/pyratite-server)
  over HTTP, so several applications share one set of identities and sessions.

Choosing between them is a startup decision, not a rewrite.

## Features

| Feature | What it adds |
| --- | --- |
| `postgres` (default) | The PostgreSQL backend |
| `sqlite` | The SQLite backend, bundled; enable it with `default-features = false` |
| `embedded` | `EmbeddedProvider` |
| `router` | The browser routes, mounted at a path you choose |
| `oauth-as` | An OAuth 2.1 / OpenID Connect authorization server |
| `resource-server` | RFC 9728 metadata, the `WWW-Authenticate` challenge and a bearer-token extractor |

Exactly one backend must be enabled.

## Documentation

<https://docs.pyratite.panit.dev>

## License

MIT
