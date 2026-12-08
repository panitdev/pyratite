import { errorFromResponse } from "./errors.js";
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

export interface ServiceRegisterSubmit {
  identifier: string;
  password: string;
  display_name: string;
}

export interface ServicePasswordSubmit {
  identifier: string;
  password: string;
}

export interface IssuedSession {
  session: Session;
  token: string;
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

/** Server-side client for directory-aware service API calls. */
export class PyratiteServiceClient {
  readonly baseUrl: string;
  private readonly serviceToken: string;
  private readonly fetch: typeof fetch;

  constructor(options: PyratiteServiceClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.serviceToken = options.serviceToken;
    this.fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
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

  /** Requires `direct_auth`. */
  async register(body: ServiceRegisterSubmit): Promise<Identity> {
    return this.request<Identity>("/v1/register", "POST", body);
  }

  /** Requires `direct_auth`. The issued token belongs on the server. */
  async authenticatePassword(body: ServicePasswordSubmit): Promise<IssuedSession> {
    return this.request<IssuedSession>("/v1/authenticate/password", "POST", body);
  }

  /** Reads domain ownership; requires `domain_read`. */
  async getDomain(name: string): Promise<DomainResult> {
    return this.request<DomainResult>(`/v1/domains/${encodeURIComponent(name)}`, "GET");
  }

  /** Lists every domain a directory owns, verified or not; requires `domain_read`. */
  async getDirectoryDomains(directoryId: string): Promise<DirectoryDomain[]> {
    return this.request<DirectoryDomain[]>(
      `/v1/directories/${encodeURIComponent(directoryId)}/domains`,
      "GET",
    );
  }

  private async request<T>(path: string, method: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.serviceToken}`,
      Accept: "application/json",
    };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await this.fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      credentials: "omit",
      redirect: "error",
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    if (!response.ok) throw await errorFromResponse(response);
    return (await response.json()) as T;
  }
}
