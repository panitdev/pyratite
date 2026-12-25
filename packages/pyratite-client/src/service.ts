import { PyratiteError, errorFromResponse, isTimestamp } from "./errors.js";
import type {
  AuthProvider,
  BrowserSession,
  IdentityLink,
  IssuedSession,
  LinkAuth,
  LinkSeed,
  ProfilePatch,
  RegisterRequest,
} from "./provider.js";
import type { Identity, Session } from "./types.js";

/** Server-only credentials. Never pass a service token to browser code. */
export interface PyratiteServiceClientOptions {
  baseUrl: string;
  serviceToken: string;
  fetch?: typeof fetch;
}

export type IdentityLookup =
  | { identifier: string; directory_id?: never; username?: never }
  | { directory_id: string; username: string; identifier?: never };

/** The body of `POST /v1/register`: a {@link RegisterRequest}. */
export type ServiceRegisterSubmit = RegisterRequest;

export interface ServicePasswordSubmit {
  identifier: string;
  password: string;
}

export interface DomainResult {
  directory_id: string;
  /** ISO 8601, or null while ownership is unverified. */
  verified_at: string | null;
}

/** One entry of `GET /v1/directories/{id}/domains`. */
export interface DirectoryDomain {
  name: string;
  /** ISO 8601, or null while ownership is unverified. */
  verified_at: string | null;
}

/**
 * Server-side client for the service API: the trusted {@link AuthProvider}
 * over HTTP, like Rust's `pyratite::remote()`, plus the directory-aware
 * lookups only the service API has.
 *
 * Each method needs a grant on the service token: `introspect` to verify
 * and resolve sessions, `revoke` to revoke them, `identity_read` for
 * lookups and the links list, `identity_write` for profiles, `direct_auth`
 * for registration and password sign-in (with its TOTP step), `external_auth` to sign in through
 * a link, `external_link` to link and unlink, and `domain_read` for domains.
 * A missing grant is `forbidden`.
 *
 * For direct authentication, supply clientIp from a trusted connection or
 * proxy. Omitting it shares one IP budget across the service.
 *
 * Errors are {@link PyratiteError}s, with the response's `status`.
 */
export class PyratiteServiceClient implements AuthProvider {
  readonly baseUrl: string;
  private readonly serviceToken: string;
  private readonly fetch: typeof fetch;

  constructor(options: PyratiteServiceClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.serviceToken = options.serviceToken;
    this.fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * Requires `introspect`. A missing token rejects with `invalid_token`
   * without a request. Unlike Rust's `RemoteProvider`, this does not cache.
   */
  async verifySession(token: string | null | undefined): Promise<Session> {
    if (!token) throw new PyratiteError("invalid_token", 0, "no session token");
    return this.verifyBrowserCookie(token);
  }

  /** Requires `introspect`. */
  async verifyBrowserCookie(token: string): Promise<Session> {
    return this.request<Session>("/v1/sessions/verify", "POST", { token });
  }

  /** Requires `introspect`. */
  async resolveBrowserSession(token: string, selector?: string | null): Promise<BrowserSession> {
    return this.request<BrowserSession>("/v1/sessions/resolve-browser", "POST", {
      token,
      account_id: selector ?? null,
    });
  }

  /** Requires `revoke`. */
  async revokeSession(token: string): Promise<void> {
    await this.request<void>("/v1/sessions/revoke", "POST", { token });
  }

  /** Requires `revoke`. */
  async revokeAllSessions(identityId: string): Promise<number> {
    const { revoked } = await this.request<{ revoked: number }>(
      `/v1/identities/${segment(identityId)}/revoke-sessions`,
      "POST",
    );
    return revoked;
  }

  /** Requires `identity_read`. */
  async identity(id: string): Promise<Identity> {
    return this.request<Identity>(`/v1/identities/${segment(id)}`, "GET");
  }

  /** Requires `identity_read`. A bare name resolves in the server's bare-identifier directory. */
  async identityByIdentifier(identifier: string): Promise<Identity> {
    return this.getIdentity({ identifier });
  }

  /** Requires `identity_read`. A bare username must include its directory. */
  async getIdentity(lookup: IdentityLookup): Promise<Identity> {
    const params = new URLSearchParams();
    if (lookup.identifier !== undefined) {
      params.set("identifier", lookup.identifier);
    } else {
      params.set("directory_id", lookup.directory_id);
      params.set("username", lookup.username);
    }
    return this.request<Identity>(`/v1/identities?${params}`, "GET");
  }

  /** Requires `identity_write`. */
  async updateProfile(id: string, patch: ProfilePatch): Promise<Identity> {
    return this.request<Identity>(`/v1/identities/${segment(id)}/profile`, "PATCH", patch);
  }

  /** Requires `direct_auth`. */
  async register(request: RegisterRequest, clientIp?: string): Promise<Identity> {
    return this.request<Identity>("/v1/register", "POST", request, clientIp);
  }

  /** Requires `direct_auth`. The issued token belongs on the server. */
  async registerAndAuthenticate(request: RegisterRequest, clientIp?: string): Promise<IssuedSession> {
    return this.signIn("/v1/register-and-authenticate", request, clientIp);
  }

  /**
   * Requires `direct_auth`. The issued token belongs on the server. With TOTP
   * on it rejects with `totp_required`; complete the sign-in with
   * {@link authenticateTotp} and the error's `pendingLogin.login_token`.
   */
  async authenticatePassword(identifier: string, password: string, clientIp?: string): Promise<IssuedSession>;
  /** @deprecated Pass `identifier` and `password` as arguments, as {@link AuthProvider} does. */
  async authenticatePassword(body: ServicePasswordSubmit): Promise<IssuedSession>;
  async authenticatePassword(
    identifier: string | ServicePasswordSubmit,
    password?: string,
    clientIp?: string,
  ): Promise<IssuedSession> {
    const body = typeof identifier === "string" ? { identifier, password } : identifier;
    return this.signIn("/v1/authenticate/password", body, clientIp);
  }

  /** Requires `direct_auth`, on the service that submitted the password. */
  async authenticateTotp(loginToken: string, code: string, clientIp?: string): Promise<IssuedSession> {
    return this.signIn("/v1/authenticate/totp", { login_token: loginToken, code }, clientIp);
  }

  /** Requires `external_auth`. */
  async authenticateByLink(provider: string, subject: string, seed: LinkSeed): Promise<LinkAuth> {
    const { session, token, created } = await this.signIn<IssuedSession & { created: boolean }>(
      "/v1/authenticate/link",
      { provider, subject, seed: { identifier: seed.identifier, display_name: seed.display_name } },
    );
    return { issued: { session, token }, created };
  }

  /**
   * Requires `external_link`. Links an external account to an identity, or
   * confirms a link it already has. Without `verified`, a link already verified
   * stays verified. With it, the link replaces an unverified one held by
   * another identity.
   */
  async linkIdentity(
    identityId: string,
    provider: string,
    subject: string,
    verified: boolean,
  ): Promise<IdentityLink> {
    return this.request<IdentityLink>(`/v1/identities/${segment(identityId)}/links`, "POST", {
      provider,
      subject,
      verified,
    });
  }

  /** Requires `identity_read`. */
  async identityLinks(identityId: string): Promise<IdentityLink[]> {
    return this.request<IdentityLink[]>(`/v1/identities/${segment(identityId)}/links`, "GET");
  }

  /** Requires `external_link`. */
  async unlinkIdentity(identityId: string, provider: string, subject: string): Promise<void> {
    await this.request<void>(`/v1/identities/${segment(identityId)}/links`, "DELETE", {
      provider,
      subject,
    });
  }

  /** Does nothing: the server runs its own maintenance. */
  async runMaintenance(): Promise<void> {}

  /** Reads domain ownership; requires `domain_read`. */
  async getDomain(name: string): Promise<DomainResult> {
    return this.request<DomainResult>(`/v1/domains/${segment(name)}`, "GET");
  }

  /** Lists every domain a directory owns, verified or not; requires `domain_read`. */
  async getDirectoryDomains(directoryId: string): Promise<DirectoryDomain[]> {
    return this.request<DirectoryDomain[]>(
      `/v1/directories/${segment(directoryId)}/domains`,
      "GET",
    );
  }

  /** A sign-in request. Only a response with a session token is a success. */
  private async signIn<T extends IssuedSession = IssuedSession>(
    path: string,
    body: unknown,
    clientIp?: string,
  ): Promise<T> {
    const { data: issued, status } = await this.requestWithStatus<T | null>(path, "POST", body, clientIp);
    if (typeof issued?.token !== "string" || !/^\S+$/.test(issued.token)) {
      throw new PyratiteError("unexpected_response", status, "sign-in response carries no session token");
    }
    if (!validSession(issued.session)) {
      throw new PyratiteError("unexpected_response", status, "Invalid session in sign-in response");
    }
    return issued;
  }

  private async request<T>(path: string, method: string, body?: unknown, clientIp?: string): Promise<T> {
    return (await this.requestWithStatus<T>(path, method, body, clientIp)).data;
  }

  private async requestWithStatus<T>(
    path: string,
    method: string,
    body?: unknown,
    clientIp?: string,
  ): Promise<{ data: T; status: number }> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.serviceToken}`,
      Accept: "application/json",
    };
    if (clientIp !== undefined) headers["X-Pyratite-Client-IP"] = clientIp;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await this.fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      credentials: "omit",
      redirect: "error",
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    if (!response.ok) throw await errorFromResponse(response);
    let data: unknown;
    if (response.status !== 204) {
      try {
        data = await response.json();
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
        throw new PyratiteError("unexpected_response", response.status, "Invalid JSON response");
      }
    }
    return { data: data as T, status: response.status };
  }
}

function segment(value: string): string {
  return encodeURIComponent(value);
}

function nonBlank(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function validSession(session: Session): boolean {
  if (!session || !session.identity) return false;
  const { identity } = session;
  return nonBlank(session.id) &&
    nonBlank(session.directory_id) &&
    (session.directory_kind === "open" || session.directory_kind === "managed") &&
    nonBlank(session.username) &&
    nonBlank(session.address_id) &&
    (session.address === null || nonBlank(session.address)) &&
    nonBlank(session.authenticated_via) &&
    isTimestamp(session.issued_at) &&
    isTimestamp(session.expires_at) &&
    nonBlank(identity.id) &&
    nonBlank(identity.directory_id) &&
    nonBlank(identity.username) &&
    typeof identity.display_name === "string" &&
    (identity.avatar_url === null || typeof identity.avatar_url === "string") &&
    (identity.state === "active" || identity.state === "disabled") &&
    isTimestamp(identity.created_at) &&
    isTimestamp(identity.updated_at);
}
