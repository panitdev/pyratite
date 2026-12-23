import type {
  AuthProvider,
  BrowserSession,
  Identity,
  IdentityLink,
  IssuedSession,
  LinkAuth,
  LinkSeed,
  ProfilePatch,
  RegisterRequest,
  Session,
} from "@pyratite/client";
import { backendFor, loadAddon, type Backend } from "./loader.js";
import type { HttpRequest, HttpResponse, Pyratite as NativePyratite, PyratiteConfig } from "./native.js";

/** Facts about one request that a Fetch `Request` does not carry. */
export interface RequestInfo {
  /**
   * The address of the connection. Rate limiting keys on it, or on the
   * client that a proxy named in `trustedProxies` states; without it, all
   * requests share one larger limit per route. Bun:
   * `server.requestIP(request)?.address`; Deno: `info.remoteAddr.hostname`.
   */
  remoteAddress?: string;
}

// Statuses whose response may not have a body (Fetch spec, "null body status").
const NULL_BODY = new Set([101, 103, 204, 205, 304]);

/**
 * Pyratite, embedded in this process: the trusted API, and the browser
 * routes (`/v1/...`) as a Fetch handler. Open one with {@link embedded}.
 *
 * It implements `@pyratite/client`'s {@link AuthProvider}, as its
 * `PyratiteServiceClient` does over HTTP, so app code typed against
 * `AuthProvider` runs on either.
 *
 * Every method rejects with an `Error` whose `code` says what failed (see
 * `PyratiteNodeErrorCode`).
 */
export class EmbeddedPyratite implements AuthProvider {
  /** The storage backend, from the `databaseUrl` scheme. */
  readonly backend: Backend;
  readonly #native: NativePyratite;

  /** @internal Use {@link embedded}. */
  constructor(native: NativePyratite, backend: Backend) {
    this.#native = native;
    this.backend = backend;
  }

  /**
   * Answers one request for the browser routes (`/v1/...`) and resolves
   * with the response. Mount it on the app's `/v1/*` routes. Rate limiting,
   * CORS, CSRF and cookies are applied as in `pyratite-server`.
   *
   * It is bound to the instance, so it can be passed as it is:
   * `Bun.serve({ fetch: auth.handler })`,
   * `app.all("/v1/*", (c) => auth.handler(c.req.raw))` (Hono),
   * `export const GET = auth.handler` (Next route handlers).
   *
   * Bodies are buffered both ways.
   */
  readonly handler = async (request: Request, info?: RequestInfo): Promise<Response> => {
    const hasBody = request.body !== null && request.method !== "GET" && request.method !== "HEAD";
    const remoteAddress = typeof info?.remoteAddress === "string" ? info.remoteAddress : undefined;
    const response = await this.handle({
      method: request.method,
      url: request.url,
      headers: [...request.headers],
      body: hasBody ? Buffer.from(await request.arrayBuffer()) : undefined,
      remoteAddress,
    });
    const headers = new Headers();
    for (const [name, value] of response.headers) {
      if (name !== undefined && value !== undefined) headers.append(name, value);
    }
    const { body: bytes } = response;
    const body =
      NULL_BODY.has(response.status) || request.method === "HEAD"
        ? null
        : new Uint8Array(bytes.buffer as ArrayBuffer, bytes.byteOffset, bytes.byteLength);
    return new Response(body, { status: response.status, headers });
  };

  /**
   * One HTTP exchange with the browser router, in plain values: what
   * {@link handler} and the framework adapters are built on. Headers are
   * `[name, value]` pairs, so repeated ones survive.
   */
  handle(request: HttpRequest): Promise<HttpResponse> {
    return this.#native.handle(request);
  }

  /**
   * Stops the maintenance sweep and releases the database pool. Calls
   * already running finish; later ones reject with `closed`. Idempotent.
   */
  close(): void {
    this.#native.close();
  }

  /** Whether {@link close} has been called. */
  get closed(): boolean {
    return this.#native.closed;
  }

  // The trusted API (`AuthProvider`): one method per Rust `AuthProvider`
  // method. Results are shaped like the service API's JSON (snake_case
  // fields, ISO 8601 times, `null` for absent values). Each `return` also
  // checks that the generated typings fit @pyratite/client's types.

  /** The session `token` names. A missing or malformed token is `invalid_token`. */
  verifySession(token: string | null | undefined): Promise<Session> {
    return this.#native.verifySession(token);
  }

  /** Validates a legacy browser session cookie. */
  verifyBrowserCookie(token: string): Promise<Session> {
    return this.#native.verifyBrowserCookie(token);
  }

  /**
   * Resolves a browser credential to one of its accounts: `selector`, or
   * the browser's current one.
   */
  resolveBrowserSession(token: string, selector?: string | null): Promise<BrowserSession> {
    return this.#native.resolveBrowserSession(token, selector);
  }

  /** Revokes the session `token` names. */
  revokeSession(token: string): Promise<void> {
    return this.#native.revokeSession(token);
  }

  /** Revokes every session of an identity; resolves with how many. */
  revokeAllSessions(identityId: string): Promise<number> {
    return this.#native.revokeAllSessions(identityId);
  }

  identity(id: string): Promise<Identity> {
    return this.#native.identity(id);
  }

  /** Looks an identity up by a bare name or `local@domain`. */
  identityByIdentifier(identifier: string): Promise<Identity> {
    return this.#native.identityByIdentifier(identifier);
  }

  /** Changes the profile fields `patch` names; `avatar_url: null` clears the avatar. */
  updateProfile(id: string, patch: ProfilePatch): Promise<Identity> {
    return this.#native.updateProfile(id, patch);
  }

  /** Creates an identity, with no session. */
  register(request: RegisterRequest): Promise<Identity> {
    return this.#native.register(request);
  }

  /** Creates an identity and a session for it, or neither. */
  registerAndAuthenticate(request: RegisterRequest): Promise<IssuedSession> {
    return this.#native.registerAndAuthenticate(request);
  }

  /**
   * Signs in with a password. A wrong identifier or password is
   * `invalid_credentials`. With TOTP on it rejects with `totp_required` and
   * `pendingLogin`: complete it with {@link authenticateTotp}.
   */
  authenticatePassword(identifier: string, password: string): Promise<IssuedSession> {
    return this.#native.authenticatePassword(identifier, password);
  }

  /** Completes a login that {@link authenticatePassword} left pending, with a TOTP code. */
  authenticateTotp(loginToken: string, code: string): Promise<IssuedSession> {
    return this.#native.authenticateTotp(loginToken, code);
  }

  /**
   * Signs in through a verified external link, creating the identity from
   * `seed` on first sight.
   */
  authenticateByLink(provider: string, subject: string, seed: LinkSeed): Promise<LinkAuth> {
    return this.#native.authenticateByLink(provider, subject, seed);
  }

  linkIdentity(identityId: string, provider: string, subject: string, verified: boolean): Promise<IdentityLink> {
    return this.#native.linkIdentity(identityId, provider, subject, verified);
  }

  identityLinks(identityId: string): Promise<IdentityLink[]> {
    return this.#native.identityLinks(identityId);
  }

  unlinkIdentity(identityId: string, provider: string, subject: string): Promise<void> {
    return this.#native.unlinkIdentity(identityId, provider, subject);
  }

  /**
   * One maintenance sweep now (session GC, flow expiry). The instance
   * already sweeps every `maintenanceIntervalSeconds`.
   */
  runMaintenance(): Promise<void> {
    return this.#native.runMaintenance();
  }
}

/**
 * Opens Pyratite in this process: connects to the database, runs
 * migrations, builds the browser router and starts the maintenance sweep.
 *
 * The `databaseUrl` scheme picks the native build: `sqlite:` or
 * `postgres:`. In dev mode without one, it is SQLite in the working
 * directory, as with `pyratite-server dev`.
 *
 * Open one per process. Under hot reload (Next, Vite), keep it on
 * `globalThis` so a reload does not open another pool:
 *
 * ```ts
 * const g = globalThis as { pyratite?: Promise<EmbeddedPyratite> };
 * export const auth = await (g.pyratite ??= embedded({ dev: true }));
 * ```
 */
export async function embedded(config: PyratiteConfig): Promise<EmbeddedPyratite> {
  const backend = backendFor(config.databaseUrl, config.dev === true);
  const native = await loadAddon(backend).embedded(config);
  return new EmbeddedPyratite(native, backend);
}
