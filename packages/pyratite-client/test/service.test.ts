import { describe, expect, test } from "bun:test";
import { PyratiteServiceClient } from "../src/index.js";
import type { Identity, IssuedSession } from "../src/index.js";

const identity: Identity = {
  id: "identity-id", directory_id: "directory-id", username: "alice", display_name: "Alice", avatar_url: null,
  state: "active", created_at: "2026-12-02T00:00:00Z", updated_at: "2026-12-02T00:00:00Z",
};

const issued: IssuedSession = {
  session: {
    id: "session-id", identity, directory_id: "directory-id", directory_kind: "managed", username: "alice",
    address: "alice@example.com", address_id: "address-id", authenticated_via: "password",
    issued_at: "2026-12-02T00:00:00Z", expires_at: "2026-12-03T00:00:00Z",
  },
  token: "test-session-token",
};

const loginToken = "aeg_f_0123456789abcdefghijkl";

function mockClient(body: unknown, status = 200) {
  const requests: { url: string; init?: RequestInit }[] = [];
  const client = new PyratiteServiceClient({
    baseUrl: "https://auth.example.com/",
    serviceToken: "test-service-token",
    fetch: (async (url, init) => {
      requests.push({ url: String(url), init });
      if (body instanceof Response) return body;
      return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    }) as typeof fetch,
  });
  return { client, requests };
}

describe("service API", () => {
  test("looks up an encoded identifier with bearer authentication and no browser credentials", async () => {
    const { client, requests } = mockClient(identity);
    expect(await client.getIdentity({ identifier: "alice+tag@example.com" })).toEqual(identity);
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/identities?identifier=alice%2Btag%40example.com");
    expect(req.init?.method).toBe("GET");
    expect(req.init?.body).toBeUndefined();
    expect(new Headers(req.init?.headers).get("Authorization")).toBe("Bearer test-service-token");
    expect(req.init?.credentials).toBe("omit");
    expect(req.init?.redirect).toBe("error");
  });

  test("looks up a username only within an explicit directory", async () => {
    const { client, requests } = mockClient(identity);
    expect(await client.getIdentity({ directory_id: "directory-id", username: "alice" })).toEqual(identity);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/identities?directory_id=directory-id&username=alice");
  });

  test("registers using an identifier", async () => {
    const { client, requests } = mockClient(identity, 201);
    const body = { identifier: "alice@example.com", password: "test-password", display_name: "Alice" };
    expect(await client.register(body)).toEqual(identity);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/register");
    expect(requests[0]!.init?.method).toBe("POST");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual(body);
    expect(new Headers(requests[0]!.init?.headers).get("Content-Type")).toBe("application/json");
  });

  test("authenticates an identifier and returns the issued session and token", async () => {
    const { client, requests } = mockClient(issued);
    const body = { identifier: "alice@example.com", password: "test-password" };
    expect(await client.authenticatePassword(body)).toEqual(issued);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/authenticate/password");
    expect(requests[0]!.init?.method).toBe("POST");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual(body);
  });

  test("sends the trusted client IP only on the specified direct auth request", async () => {
    const { client, requests } = mockClient({ ...identity, ...issued });
    const body = { identifier: "alice@example.com", password: "test-password", display_name: "Alice" };
    await client.authenticatePassword(body.identifier, body.password, "192.0.2.1");
    await client.register(body, "2001:db8::1");
    await client.registerAndAuthenticate(body, "192.0.2.2");
    await client.authenticatePassword(body.identifier, body.password);
    await client.authenticateTotp(loginToken, "123456", "192.0.2.3");
    expect(requests.map(req => new Headers(req.init?.headers).get("X-Pyratite-Client-IP")))
      .toEqual(["192.0.2.1", "2001:db8::1", "192.0.2.2", null, "192.0.2.3"]);
  });

  test("rejects with the pending login when the account has TOTP", async () => {
    const pending = { login_token: loginToken, expires_at: "2026-12-23T00:10:00Z" };
    const { client } = mockClient({ error: "totp_required", ...pending }, 401);
    const error = await client.authenticatePassword("alice", "test-password").catch(e => e);
    expect(error).toMatchObject({ code: "totp_required", status: 401 });
    expect(error.pendingLogin).toEqual(pending);
    expect(Object.keys(error)).not.toContain("pendingLogin");
    expect(JSON.stringify(error)).not.toContain(pending.login_token);
  });

  test("rejects malformed pending logins with the original HTTP status", async () => {
    const login_token = loginToken;
    const expires_at = "2026-12-23T00:10:00Z";
    for (const fields of [
      {}, { login_token }, { expires_at }, { login_token: null, expires_at },
      { login_token: "bad", expires_at }, { login_token: loginToken.slice(0, -1), expires_at },
      { login_token: loginToken.replace("aeg_f_", "aeg_s_"), expires_at },
      { login_token, expires_at: "2026-02-31T10:00:00Z" },
      { login_token, expires_at: "2025-02-29T10:00:00Z" },
      { login_token: " ", expires_at }, { login_token, expires_at: 123 },
      { login_token, expires_at: "invalid" }, { login_token, expires_at: "123" },
    ]) {
      const { client } = mockClient({ error: "totp_required", ...fields }, 401);
      await expect(client.authenticatePassword("alice", "test-password")).rejects.toMatchObject({
        code: "unexpected_response", status: 401,
      });
    }
  });

  test("completes a pending login with a code", async () => {
    const { client, requests } = mockClient(issued);
    expect(await client.authenticateTotp(loginToken, "123456")).toEqual(issued);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/authenticate/totp");
    expect(requests[0]!.init?.method).toBe("POST");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual({ login_token: loginToken, code: "123456" });
  });

  test("preserves the HTTP status when a sign-in response lacks a token", async () => {
    for (const status of [200, 201, 204]) {
      const { client } = mockClient({}, status);
      const request = { identifier: "alice", password: "test-password", display_name: "Alice" };
      await expect(client.registerAndAuthenticate(request)).rejects.toMatchObject({
        code: "unexpected_response", status,
      });
    }
  });

  test("accepts a leap day with a fractional second and a UTC offset", async () => {
    const pending = { login_token: loginToken, expires_at: "2028-02-29T23:59:59.123456-03:00" };
    const { client } = mockClient({ error: "totp_required", ...pending }, 401);
    await expect(client.authenticatePassword("alice", "test-password")).rejects.toMatchObject({
      code: "totp_required", pendingLogin: pending,
    });
  });

  test("preserves status for empty and malformed sign-in JSON", async () => {
    for (const body of ["", '{"token":']) {
      const { client } = mockClient(new Response(body, { status: 201 }));
      await expect(client.authenticatePassword("alice", "test-password")).rejects.toMatchObject({
        code: "unexpected_response", status: 201,
      });
    }
  });

  test("rejects incomplete sessions and invalid tokens on all sign-in routes", async () => {
    for (const body of [
      null, {}, { status: "totp_required" }, { token: issued.token },
      { ...issued, token: null }, { ...issued, token: "" }, { ...issued, token: "  " },
      { ...issued, session: null }, { ...issued, session: {} },
      { ...issued, session: { ...issued.session, identity: {} } },
      { ...issued, session: { ...issued.session, id: "" } },
      { ...issued, session: { ...issued.session, expires_at: "invalid" } },
    ]) {
      const { client } = mockClient(body);
      const register = { identifier: "alice", password: "test-password", display_name: "Alice" };
      for (const call of [
        () => client.authenticatePassword("alice", "test-password"),
        () => client.authenticateTotp(loginToken, "123456"),
        () => client.registerAndAuthenticate(register),
        () => client.authenticateByLink("idp", "subject", { identifier: "alice", display_name: "Alice" }),
      ]) {
        await expect(call()).rejects.toMatchObject({ code: "unexpected_response" });
      }
    }
  });

  test("reads domain ownership and escapes the domain path segment", async () => {
    const domain = { directory_id: "directory-id", verified_at: "2026-12-02T00:00:00Z" };
    const { client, requests } = mockClient(domain);
    expect(await client.getDomain("example.com/test")).toEqual(domain);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/domains/example.com%2Ftest");
    expect(requests[0]!.init?.method).toBe("GET");
  });

  test("lists a directory's domains and escapes the directory path segment", async () => {
    const domains = [
      { name: "example.com", verified_at: "2026-12-02T00:00:00Z" },
      { name: "pending.example", verified_at: null },
    ];
    const { client, requests } = mockClient(domains);
    expect(await client.getDirectoryDomains("dir/id")).toEqual(domains);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/directories/dir%2Fid/domains");
    expect(requests[0]!.init?.method).toBe("GET");
  });

  test("lists an empty directory as an empty array", async () => {
    const { client } = mockClient([]);
    expect(await client.getDirectoryDomains("directory-id")).toEqual([]);
  });

  for (const [code, status] of [["not_found", 404], ["forbidden", 403], ["invalid_credentials", 401]] as const) {
    test(`surfaces ${code}`, async () => {
      const { client } = mockClient({ error: code }, status);
      await expect(client.getDomain("example.com")).rejects.toMatchObject({ code, status });
    });
  }
});
