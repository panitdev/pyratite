/**
 * Pyratite embedded in a Node (or Bun, or Deno) process, through a native
 * addon: no separate service and no extra port.
 *
 * ```ts
 * import { embedded } from "@pyratite/node";
 *
 * const auth = await embedded({ dev: true, origin: "http://localhost:5173" });
 * const session = await auth.verifySession(token);   // the trusted API
 * Bun.serve({ fetch: auth.handler });                 // the browser routes
 * ```
 *
 * @module
 */

export { embedded, EmbeddedPyratite, type RequestInfo } from "./embedded.js";
export { expressHandler, fastifyPlugin, type FastifyInstanceLike } from "./adapters.js";
export { PyratiteNodeError, type PyratiteErrorFields, type PyratiteNodeErrorCode } from "./errors.js";
export { PLATFORMS, type Backend } from "./loader.js";
// The trusted API's interface and types, shared with @pyratite/client.
export type {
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
// Generated from the Rust binding by the napi-rs CLI (src/native.d.ts).
export type { HttpRequest, HttpResponse, PyratiteConfig } from "./native.js";
