# @pyratite/server

The [Pyratite](https://github.com/panitdev/pyratite) authentication server
for **local development**, from npm: no Rust toolchain, Docker or database
needed.

> **Not for production.** `pyratite-server dev` uses a published password
> pepper, open sign-up and a loopback-only listener. To deploy Pyratite, use
> the container image or `cargo install pyratite-server`.

```sh
bun add -d @pyratite/server     # or: npm i -D / pnpm add -D
bunx pyratite-server dev        # or: npx pyratite-server dev
```

`dev` serves `http://localhost:3000` with SQLite in `./pyratite.db`,
migrated on start, host-only cookies and the sign-in UI on the same origin.
Flags and environment variables override each default: `--bind`
(`PYRATITE_BIND`), `--database-url` (`DATABASE_URL`) and `--auth-ui-origin`
(`PYRATITE_AUTH_UI_ORIGIN`), for a local UI such as a Vite dev server using
`@pyratite/auth-react`. `pyratite-server --help` lists the other commands
(`identity`, `directory`, `svc`, `oauth`). Those refuse the built-in pepper:
to use them, start `dev` on a new database with your own `PYRATITE_PEPPER`
and give them the same value.

From `package.json`:

```json
{ "scripts": { "auth": "pyratite-server dev" } }
```

## Matching client versions

| `@pyratite/server` | `@pyratite/client` | `@pyratite/auth-react` |
| --- | --- | --- |
| 0.1.x | 0.5.x | 0.3.x |

## Platforms

npm installs the build for your machine from one of these optional
dependencies:

| Platform | Package |
| --- | --- |
| macOS arm64 | `@pyratite/server-darwin-arm64` |
| Linux x64 (static, any libc) | `@pyratite/server-linux-x64` |
| Linux arm64 (static, any libc) | `@pyratite/server-linux-arm64` |
| Windows x64 | `@pyratite/server-win32-x64` |

On other platforms, or when optional dependencies were skipped
(`--no-optional`, `--omit=optional`), the launcher says so and exits 1. Build
it instead with
`cargo install pyratite-server --no-default-features --features sqlite`, or
run the `ghcr.io/panitdev/pyratite:latest-sqlite` container image.

`PYRATITE_SERVER_BINARY=/path/to/pyratite-server` makes the launcher run that
executable instead, e.g. `target/debug/pyratite-server` when working on
Pyratite itself.

## License

MIT
