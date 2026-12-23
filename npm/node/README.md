# @pyratite/node

[Pyratite](https://github.com/panitdev/pyratite) authentication inside your
Node, Bun or Deno process, through a native addon: no separate service and
no extra port. It is the same Rust code as `pyratite-server`, loaded in
process.

```sh
npm i @pyratite/node      # or: bun add / pnpm add
```

```ts
import { embedded } from "@pyratite/node";

const auth = await embedded({
  dev: true,                         // development defaults; never in production
  origin: "http://localhost:5173",   // where your app serves /v1
});
```

An instance has two faces:

- **The trusted API**, for your server code: `verifySession(token)`,
  `authenticatePassword(identifier, password)`, `registerAndAuthenticate(...)`,
  `revokeSession(token)`, `identity(id)` and the rest of Pyratite's
  `AuthProvider`. Results are shaped like the service API's JSON. The
  instance implements `@pyratite/client`'s `AuthProvider` interface, as that
  package's `PyratiteServiceClient` does over HTTP, so code typed against
  `AuthProvider` moves between embedded and a served `pyratite-server`
  without changes.
- **The browser routes** (`/v1/login`, `/v1/flows/...`, `/v1/whoami`,
  `/v1/logout`, ...), which `@pyratite/client` and `@pyratite/auth-react`
  call, as a Fetch handler: `auth.handler(request): Promise<Response>`. Rate
  limiting, CORS, CSRF and cookies are handled in Rust, as in
  `pyratite-server`.

`close()` stops the maintenance sweep and releases the database pool.

## Mounting the browser routes

Serve them on your app's `/v1/*`.

```ts
// Bun
Bun.serve({ fetch: (req, server) => auth.handler(req, { remoteAddress: server.requestIP(req)?.address }) });

// Deno
Deno.serve((req, info) => auth.handler(req, { remoteAddress: info.remoteAddr.hostname }));

// Hono, on Node (getConnInfo comes from "@hono/node-server/conninfo")
app.all("/v1/*", (c) => auth.handler(c.req.raw, { remoteAddress: getConnInfo(c).remote.address }));

// Next (app/v1/[...path]/route.ts)
export const GET = auth.handler, POST = auth.handler, PUT = auth.handler, DELETE = auth.handler;
```

Remix, SvelteKit and Astro take the same `Request` to `Response` function.
`remoteAddress` is the address of the connection, which rate limiting keys on.
Behind a reverse proxy, name the proxy in `trustedProxies` (addresses or CIDR
ranges, such as `["172.18.0.0/16"]`) and the client's address is taken from
`X-Forwarded-For`. Without `remoteAddress`, as with Next's route handlers, which
do not have it, all clients share one larger limit per route.

Express and Fastify speak Node's req/res, so they get an adapter:

```ts
import { expressHandler, fastifyPlugin } from "@pyratite/node";

app.use("/v1", expressHandler(auth));      // Express (or a node:http listener)
await app.register(fastifyPlugin(auth));   // Fastify, without a prefix
```

## Configuration

`embedded(config)` takes the options the generated `PyratiteConfig` type
documents. The main ones:

| Option | Meaning |
| --- | --- |
| `dev` | Start from the development defaults `pyratite-server dev` uses: SQLite in `./pyratite.db`, the published development pepper, host-only cookies. |
| `databaseUrl` | `sqlite://...` or `postgres://...`. The scheme picks the native build. |
| `pepper` | The password pepper: a long random secret, for example from `openssl rand -hex 32`. Required outside dev mode, where published example values are refused. Changing it on an existing database breaks its passwords, TOTP seeds and stored signing keys. |
| `origin` | The browser-facing origin that serves `/v1`. In dev mode also the auth UI and the only return origin. |
| `authUiOrigin` | Where the sign-in UI is served. Required outside dev mode. |

Failures reject with an `Error` whose `code` is the service API's error code
(`invalid_credentials`, `invalid_token`, `rate_limited` with `retryAfter`,
...), plus `invalid_config`, `closed` and `unsupported_platform`.

An account with TOTP gets no session from its password alone:
`authenticatePassword` rejects with `totp_required`. Ask for a code and
complete the login:

```ts
try {
  return await auth.authenticatePassword(identifier, password);
} catch (error) {
  if (error.code !== "totp_required") throw error;
  const { login_token } = error.pendingLogin; // valid once, for ten minutes
  return await auth.authenticateTotp(login_token, await askForCode());
}
```

## One instance per process

Each instance holds a database pool and a maintenance sweep. Under hot
reload (Next, Vite), keep it on `globalThis`:

```ts
const g = globalThis as { pyratite?: Promise<EmbeddedPyratite> };
export const auth = await (g.pyratite ??= embedded({ dev: true }));
```

## Runtimes and platforms

Node 20 and later, Bun, and Deno (`--allow-ffi`, or `-A`). npm installs the
addon for your machine from an optional dependency:

| Platform | Package |
| --- | --- |
| macOS arm64 | `@pyratite/node-darwin-arm64` |
| Linux x64 (glibc / musl) | `@pyratite/node-linux-x64-gnu` / `-musl` |
| Linux arm64 (glibc / musl) | `@pyratite/node-linux-arm64-gnu` / `-musl` |
| Windows x64 | `@pyratite/node-win32-x64` |

Each carries a SQLite and a PostgreSQL build. Edge runtimes cannot load
native addons: there, run `pyratite-server` and use `@pyratite/client`.

## Contributing

`@pyratite/client` is linked from `packages/pyratite-client`; build it first.

```sh
(cd packages/pyratite-client && bun install && bun run build)
cd npm/node
npm ci
node scripts/build-addon.mjs   # addon/pyratite.{sqlite,postgres}.node, src/native.d.ts
npm run build && npm test      # Node; also npm run test:bun / test:deno
```

The tests load the addon from `PYRATITE_NODE_ADDON_DIR` (default `addon/`).
Set `DATABASE_URL` to a PostgreSQL database to test that backend too.
