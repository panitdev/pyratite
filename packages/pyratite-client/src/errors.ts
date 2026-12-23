import type { PendingLogin } from "./provider.js";

/**
 * Machine-readable error codes returned by the Pyratite API (docs/api/errors).
 * Stable across releases — branch on these, not on `message`.
 */
export type PyratiteErrorCode =
  | "invalid_service_token"
  | "missing_service_token"
  | "invalid_credentials"
  | "totp_required"
  | "session_expired"
  | "invalid_token"
  | "identity_disabled"
  | "forbidden"
  | "rate_limited"
  | "validation_error"
  | "not_found"
  | "username_taken"
  | "signup_not_allowed"
  | "resource_already_registered"
  | "resource_reserved"
  | "precondition_failed"
  | "scope_not_granted"
  | "unavailable"
  | "timeout"
  | "internal_error"
  // Client-side codes (never sent by the server):
  | "unexpected_response";

/** An error response from the Pyratite API, or a malformed/unexpected response. */
export class PyratiteError extends Error {
  /** Machine-readable code — use this for branching logic. */
  readonly code: PyratiteErrorCode;
  /** HTTP status of the response, or 0 when no response was decodable. */
  readonly status: number;
  /** Present only on `rate_limited` — seconds until the next request is allowed. */
  readonly retryAfter?: number;
  /**
   * Present only on `totp_required` from a password sign-in: pass its
   * `login_token` to `authenticateTotp`.
   */
  readonly pendingLogin?: PendingLogin;

  constructor(
    code: PyratiteErrorCode,
    status: number,
    message?: string,
    retryAfter?: number,
    pendingLogin?: PendingLogin,
  ) {
    super(message ?? code);
    this.name = "PyratiteError";
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
    this.pendingLogin = pendingLogin;
  }

  /** `rate_limited`, `unavailable`, and `timeout` are safe to retry with backoff. */
  get isRetryable(): boolean {
    return (
      this.code === "rate_limited" ||
      this.code === "unavailable" ||
      this.code === "timeout"
    );
  }
}

/**
 * Builds a PyratiteError from a non-2xx response, tolerating non-JSON bodies
 * (e.g. the plain-text 401 from a missing `X-Pyratite-CSRF` header).
 */
export async function errorFromResponse(response: Response): Promise<PyratiteError> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return new PyratiteError(
      "unexpected_response",
      response.status,
      `Pyratite returned ${response.status} with a non-JSON body`,
    );
  }

  if (typeof body === "object" && body !== null && "error" in body) {
    const { error, message, retry_after, login_token, expires_at } = body as {
      error: string;
      message?: string;
      retry_after?: number;
      login_token?: string;
      expires_at?: string;
    };
    return new PyratiteError(
      error as PyratiteErrorCode,
      response.status,
      message,
      retry_after,
      login_token !== undefined && expires_at !== undefined
        ? { login_token, expires_at }
        : undefined,
    );
  }

  return new PyratiteError(
    "unexpected_response",
    response.status,
    `Pyratite returned ${response.status} with an unrecognized error body`,
  );
}
