/**
 * Wire types for the Pyratite browser API (v1). Field names match the JSON
 * returned by the server exactly (snake_case) — see docs/api/browser.
 */

/** Registration availability from the configured directory's signup policy. */
export type RegistrationMode = "open" | "invite" | "closed";

/**
 * How the session was authenticated: `"password"`, or `"external"` for a
 * sign-in through an external link. Factor specifics (TOTP, passphrase,
 * recovery) are recorded in the server audit log, not the session, to keep
 * the introspection contract append-only. A newer server may send a method
 * this list does not know yet.
 */
export type AuthenticatedVia = "password" | "external" | (string & {});

/** Server-wide soft factor-enrollment policy (`PYRATITE_FACTOR_POLICY`). */
export type FactorPolicyName = "none" | "totp" | "passphrase" | "both";

/**
 * Soft factor-enrollment compliance, surfaced on login/register/whoami. Never
 * blocks — the frontend uses it to prompt the user to enroll missing factors.
 */
export interface PolicyBlock {
  /** Which factors the policy expects the user to have. */
  required: { totp: boolean; passphrase: boolean };
  /** Which factors the user has actually enrolled (TOTP counts once confirmed). */
  has: { totp: boolean; passphrase: boolean };
  /** True when every required factor is enrolled. */
  compliant: boolean;
}

/** Identity lifecycle state. */
export type IdentityState = "active" | "disabled";

export interface Identity {
  /** Identity UUID. */
  id: string;
  /** UUID of the directory the identity belongs to. */
  directory_id: string;
  /** Always lowercase. */
  username: string;
  display_name: string;
  avatar_url: string | null;
  state: IdentityState;
  /** ISO 8601. */
  created_at: string;
  /** ISO 8601. */
  updated_at: string;
}

/** Directory tenancy model. */
export type DirectoryKind = "open" | "managed";

export interface Session {
  directory_id: string;
  directory_kind: DirectoryKind;
  /** The identity's username in its directory. */
  username: string;
  /** Canonical address, or null until the directory has a domain. */
  address: string | null;
  /** Stable address UUID, including for directories without a domain. */
  address_id: string;
  /** Session UUID. */
  id: string;
  identity: Identity;
  /** ISO 8601. */
  issued_at: string;
  /** ISO 8601. */
  expires_at: string;
  authenticated_via: AuthenticatedVia;
  /** Present on `GET /v1/whoami`: soft factor-enrollment compliance. */
  policy?: PolicyBlock;
}

/** Response of `GET /v1/login` in inline (JSON) mode. */
export interface FlowInit {
  /** Flow ID, prefixed `aeg_f_`. */
  flow_id: string;
  /** One-time CSRF token scoped to this flow; submit it with every flow submission. */
  csrf_token: string;
  registration_mode: RegistrationMode;
}

/** Response of `GET /v1/registration`. */
export interface RegistrationInfo {
  /** Whether the signup directory allows self-service registration. */
  enabled: boolean;
  /** The signup directory's verified primary domain, or `null` without one. */
  domain: string | null;
}

/** Response of `GET /v1/flows/{id}`. */
export interface Flow {
  /** Flow ID, prefixed `aeg_f_`. */
  id: string;
  /** `"created"` while the flow is open for submissions. */
  state: string;
  csrf_token: string;
  /** Error code recorded by a previous failed submission, if any. */
  error: string | null;
  /**
   * The URL the flow returns to after authentication: an app URL or an
   * `/oauth2/authorize` URL. `null` for inline flows started without one.
   * A new flow started with the same `return_to` replaces this one, e.g. to
   * change the identifier after `identify` has bound it.
   */
  return_to: string | null;
  /** Whether the deployment allows self-service registration. */
  registration_enabled: boolean;
  /**
   * The app this sign-in continues to. Absent when no OAuth client is
   * involved, and from older servers.
   */
  oauth?: FlowOAuth;
}

export interface OAuthClientRegistration {
  /** How the client was registered. Older servers report no source. */
  registration_source: "admin" | "registrar" | "dynamic" | "cimd" | "unknown";
  /** Show users when the client's name and logo are untrusted. */
  metadata_untrusted: boolean;
  /** @deprecated Alias for metadata_untrusted. Use registration_source to identify DCR. */
  dynamically_registered: boolean;
}

/**
 * The OAuth client behind a login flow. Both fields are `null` when the flow
 * continues an authorization request whose client Pyratite could not confirm:
 * say so, and do not name an app taken from `return_to`.
 */
export type FlowOAuth =
  | {
      client: OAuthClientRegistration & {
        client_id: string;
        client_name: string;
        /** Use an image cache to avoid disclosing visits to the logo host. */
        logo_uri?: string | null;
        first_party: boolean;
        /** Who publishes the client's metadata document, if it has one. */
        publisher_host: string | null;
      };
      /**
       * Where the browser goes afterwards: the redirect URI's origin, and
       * whether that is the user's own device.
       */
      redirect: { origin: string; loopback: boolean };
    }
  | { client: null; redirect: null };

/** Response of a successful flow completion (password login or registration). */
export interface FlowResult {
  /** Browser-local selector issued on multi-account login. */
  account_id?: string;
  /**
   * The URL to navigate to after authentication (the flow's `return_to`).
   * `null` if the flow was started without a `return_to` (only possible in
   * inline mode — see {@link PyratiteClient.initLoginFlow}).
   */
  return_to: string | null;
  session: Session;
  /** Soft factor-enrollment compliance for the just-authenticated user. */
  policy: PolicyBlock;
}

/**
 * Returned by `POST /v1/flows/{id}/password` when the user has a confirmed
 * TOTP: no session is issued yet: complete the flow with
 * {@link PyratiteClient.submitTotp}.
 */
export interface TotpRequired {
  status: "totp_required";
  return_to: string | null;
}

/** Union result of a password submission: either logged in, or TOTP is needed. */
export type PasswordSubmitResult = FlowResult | TotpRequired;

/** One-time TOTP enrollment material from `POST /v1/factors/totp/enroll`. */
export interface TotpEnrollment {
  /** `otpauth://` URI to render as a QR code. */
  otpauth_uri: string;
  /** Base32 secret for manual entry. */
  secret: string;
}

/** What authorizes removing TOTP: a current code, or the passphrase. */
export type RemoveTotpProof =
  | { code: string; step_up?: never }
  | { step_up: string; code?: never };

/** Returned once from `POST /v1/factors/passphrase` — never recoverable after. */
export interface PassphraseResult {
  /** The generated 6-word Diceware passphrase. */
  passphrase: string;
}

/** Current factor status for the logged-in user (`GET /v1/factors`). */
export interface FactorsResult {
  policy: PolicyBlock;
}

/** Binds a flow before submitting credentials or registering. */
export interface IdentifySubmit {
  identifier: string;
  csrf_token: string;
}

export interface IdentifyResult {
  /**
   * `password` is the currently supported step. `sso_redirect` is reserved for
   * future directory-specific external SSO (OIDC/SAML); its redirect contract
   * is not yet defined. Pyratite's Auth UI redirect mode uses loginUrl() independently.
   */
  next: "password" | "sso_redirect";
  identifier_display: string;
}

/** Request body for `POST /v1/flows/{id}/password`. */
export interface PasswordSubmit {
  password: string;
  csrf_token: string;
}

/** Request body for `POST /v1/flows/{id}/register`. */
export interface RegisterSubmit {
  /** 8-256 chars, not a common password. */
  password: string;
  csrf_token: string;
}

/** Request body for `POST /v1/flows/{id}/totp` (the mandatory second step). */
export interface TotpSubmit {
  /** 6-digit code from the authenticator app. */
  code: string;
  csrf_token: string;
}

/**
 * Request body for `POST /v1/flows/{id}/passphrase` — standalone passphrase
 * login that bypasses password and TOTP.
 */
export interface PassphraseLogin {
  passphrase: string;
  csrf_token: string;
}

/**
 * Request body for `POST /v1/flows/{id}/recover` — unauthenticated password
 * reset authorized by the passphrase.
 */
export interface RecoverSubmit {
  passphrase: string;
  /** 8-256 chars, not a common password. */
  new_password: string;
  csrf_token: string;
}

export interface BrowserAccount {
  account_id: string;
  identity: Pick<Identity, "id" | "username">;
  expires_at: string;
}

export interface BrowserAccountList {
  accounts: BrowserAccount[];
  default_account_id: string | null;
}

export interface LoginOptions {
  intent?: "add_account";
}

export interface WhoamiResult {
  session: Session;
  /** Absent from legacy whoami responses. */
  accountId: string | null;
}
export interface ConsentFlow {
  flow_id: string;
  csrf_token: string;
  client: OAuthClientRegistration & {
    client_id: string;
    client_name: string;
    client_uri: string | null;
    logo_uri: string | null;
    first_party: boolean;
    publisher_host: string | null;
  };
  resource: {
    resource_uri: string;
    registration_source: "service" | "delegated" | "unknown";
  };
  /**
   * Where approval sends the browser: the redirect URI's origin, and whether
   * that is the user's own device. Absent from older servers.
   */
  redirect?: { origin: string; loopback: boolean };
  scopes: { scope: string; description: string | null }[];
  expires_at: string;
}

export interface ConsentDecision {
  approve: boolean;
  /** A subset of the requested scopes. Omit to approve all requested scopes. */
  scopes?: string[];
  csrf_token: string;
}

export interface ConsentResult {
  /** OAuth callback URL carrying an authorization code or an OAuth error. */
  redirect_to: string;
}
