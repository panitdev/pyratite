import type { PendingLogin } from "@pyratite/client";

/**
 * Codes a Pyratite call can fail with. Most are the service API's, the same
 * as `@pyratite/client`'s `PyratiteErrorCode` where they overlap; the rest
 * are about the in-process instance itself:
 *
 * - `invalid_config`: the configuration could not open a provider;
 * - `closed`: `close()` was called;
 * - `invalid_request`: `handle()` got a request it cannot build;
 * - `unsupported_platform`: no addon for this platform is installed.
 */
export type PyratiteNodeErrorCode =
  | "invalid_token"
  | "session_expired"
  | "identity_disabled"
  | "invalid_credentials"
  | "totp_required"
  | "rate_limited"
  | "signup_not_allowed"
  | "username_taken"
  | "resource_already_registered"
  | "resource_reserved"
  | "consent_required"
  | "precondition_failed"
  | "validation_error"
  | "not_found"
  | "forbidden"
  | "scope_not_granted"
  | "target_not_granted"
  | "unavailable"
  | "timeout"
  | "internal_error"
  | "invalid_config"
  | "closed"
  | "invalid_request"
  | "unsupported_platform"
  // Codes added on the Rust side before this list knows them.
  | (string & {});

/**
 * The shape of every rejection from `@pyratite/node`. Errors from the addon
 * are plain `Error`s with these fields, not instances of
 * {@link PyratiteNodeError}: branch on `code`, not on `instanceof`.
 */
export interface PyratiteErrorFields {
  code: PyratiteNodeErrorCode;
  /** Seconds until a retry may succeed, on `rate_limited`. */
  retryAfter?: number;
  /** On `totp_required`: pass its `login_token` to `authenticateTotp`. */
  pendingLogin?: PendingLogin;
}

/** An error raised on the JS side, with the same fields as the addon's. */
export class PyratiteNodeError extends Error implements PyratiteErrorFields {
  readonly code: PyratiteNodeErrorCode;

  constructor(code: PyratiteNodeErrorCode, message: string) {
    super(message);
    this.name = "PyratiteNodeError";
    this.code = code;
  }
}
