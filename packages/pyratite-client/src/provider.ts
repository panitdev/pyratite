/**
 * The trusted Pyratite API, as one interface with two implementations:
 *
 * - {@link PyratiteServiceClient} (this package) calls a Pyratite server over
 *   the service API with a service token;
 * - `EmbeddedPyratite` (`@pyratite/node`) runs Pyratite in the same process
 *   through a native addon.
 *
 * App code typed against {@link AuthProvider} works with either, as Rust
 * code does against `pyratite::AuthProvider` with `pyratite::remote()` and
 * `pyratite::embedded()`. Values are the service API's JSON in both: snake_case
 * fields, UUIDs and ISO 8601 times as strings, `null` for absent values.
 *
 * These methods are trusted and unthrottled: no rate limiting, CSRF or CORS.
 * Call them from server code only; browsers go through the `/v1` browser
 * routes.
 *
 * @module
 */

import type { Identity, Session } from "./types.js";

/**
 * A new session and its token. The token is the only copy: Pyratite stores
 * its hash.
 */
export interface IssuedSession {
  session: Session;
  token: string;
}

/** A password sign-in that waits for a TOTP code. */
export interface PendingLogin {
  /** Works once, and only for the service or instance it was issued to. */
  login_token: string;
  /** ISO 8601. */
  expires_at: string;
}

/** A browser credential resolved to one of its accounts. */
export interface BrowserSession {
  /** The browser-local account selector. */
  account_id: string;
  session: Session;
}

/** A sign-in through an external link. */
export interface LinkAuth {
  issued: IssuedSession;
  /** True when this sign-in created the identity. */
  created: boolean;
}

/** The identity to create when an external link resolves to nobody. */
export interface LinkSeed {
  /** A bare name or `local@domain`. */
  identifier: string;
  display_name: string;
}

/** An external account attached to an identity. */
export interface IdentityLink {
  provider: string;
  subject: string;
  identity_id: string;
  /** ISO 8601, or `null` for a pending claim, which authenticates nobody. */
  verified_at: string | null;
  /** ISO 8601. */
  linked_at: string;
}

/**
 * A profile change. An absent field is left as it is; `avatar_url: null`
 * clears the avatar.
 */
export interface ProfilePatch {
  display_name?: string;
  avatar_url?: string | null;
}

/** A trusted registration: `identifier` is a bare name or `local@domain`. */
export interface RegisterRequest {
  identifier: string;
  password: string;
  display_name: string;
}

/**
 * The trusted Pyratite API. Mirrors the Rust `AuthProvider` trait, one method
 * per trait method.
 *
 * Every method rejects with an `Error` whose `code` says what failed
 * (`invalid_token`, `invalid_credentials`, `not_found`, `forbidden`, ...),
 * with `retryAfter` in seconds on `rate_limited` and `pendingLogin` on
 * `totp_required`. Branch on `code`: the error
 * classes differ between implementations.
 */
export interface AuthProvider {
  /** The session `token` names. A missing or malformed token is `invalid_token`. */
  verifySession(token: string | null | undefined): Promise<Session>;

  /** Validates a legacy browser session cookie. */
  verifyBrowserCookie(token: string): Promise<Session>;

  /**
   * Resolves a browser credential to one of its accounts: `selector`, or the
   * browser's current one.
   */
  resolveBrowserSession(token: string, selector?: string | null): Promise<BrowserSession>;

  /** Revokes the session `token` names. */
  revokeSession(token: string): Promise<void>;

  /** Revokes every session of an identity; resolves with how many. */
  revokeAllSessions(identityId: string): Promise<number>;

  identity(id: string): Promise<Identity>;

  /**
   * Looks an identity up by a bare name or `local@domain`. Anything that does
   * not resolve is `not_found`.
   */
  identityByIdentifier(identifier: string): Promise<Identity>;

  /** Changes the profile fields `patch` names. */
  updateProfile(id: string, patch: ProfilePatch): Promise<Identity>;

  /** Creates an identity, with no session. */
  register(request: RegisterRequest): Promise<Identity>;

  /** Creates an identity and a session for it, or neither. */
  registerAndAuthenticate(request: RegisterRequest): Promise<IssuedSession>;

  /**
   * Signs in with a password. An identifier that resolves to nobody fails
   * like a wrong password: `invalid_credentials`.
   *
   * With TOTP on there is no session yet: this rejects with `totp_required`
   * and a `pendingLogin` ({@link PendingLogin}). Ask the user for a code and
   * call {@link authenticateTotp}.
   */
  authenticatePassword(identifier: string, password: string): Promise<IssuedSession>;

  /**
   * Completes a sign-in that {@link authenticatePassword} left pending.
   *
   * A wrong or already used code is `invalid_credentials`, and the user can
   * try again. After five of them, or ten minutes, it is `session_expired`:
   * start again with the password. An unknown or used token is
   * `invalid_token`.
   */
  authenticateTotp(loginToken: string, code: string): Promise<IssuedSession>;

  /**
   * Signs in through an external account the caller has already verified,
   * creating the identity from `seed` on first sight. A returning link
   * ignores `seed`. It asks for no TOTP code, even with TOTP on: the external
   * provider vouches for the user.
   */
  authenticateByLink(provider: string, subject: string, seed: LinkSeed): Promise<LinkAuth>;

  /** Attaches an external account to an existing identity, or confirms one. */
  linkIdentity(
    identityId: string,
    provider: string,
    subject: string,
    verified: boolean,
  ): Promise<IdentityLink>;

  identityLinks(identityId: string): Promise<IdentityLink[]>;

  unlinkIdentity(identityId: string, provider: string, subject: string): Promise<void>;

  /**
   * One maintenance sweep now (session GC, flow expiry). Embedded instances
   * also sweep on a timer; against a server it does nothing, since the
   * server sweeps its own database.
   */
  runMaintenance(): Promise<void>;
}
