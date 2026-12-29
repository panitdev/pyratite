import { describe, expect, test } from "bun:test";

import { PyratiteClient, PyratiteError } from "../src/index.js";
import type { ConsentFlow, FlowOAuth, FlowResult, IdentifyResult, PolicyBlock, Session } from "../src/index.js";

const session: Session = {
  id: "018f9a1b-c2d3-4b5e-a6f7-d8e9f0a1b2c3",
  directory_id: "directory-id",
  directory_kind: "managed",
  username: "alice",
  address: "alice@example.com",
  address_id: "address-id",
  identity: {
    id: "018f9a1b-2c3d-4e5f-a6b7-c8d9e0f1a2b3",
    directory_id: "directory-id",
    username: "alice",
    display_name: "Alice",
    avatar_url: null,
    state: "active",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  issued_at: "2026-07-08T12:00:00Z",
  expires_at: "2026-07-11T12:00:00Z",
  authenticated_via: "password",
};

const policy: PolicyBlock = {
  required: { totp: false, passphrase: false },
  has: { totp: false, passphrase: false },
  compliant: true,
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** Returns a client whose fetch records every request and replays `responses` in order. */
function mockClient(...responses: Response[]) {
  const requests: { url: string; init: RequestInit | undefined }[] = [];
  const client = new PyratiteClient({
    baseUrl: "https://auth.example.com/",
    fetch: (async (url: string | URL | Request, init?: RequestInit) => {
      requests.push({ url: String(url), init });
      const next = responses.shift();
      if (!next) throw new Error("mock fetch: no response queued");
      return next;
    }) as typeof fetch,
  });
  return { client, requests };
}

describe("loginUrl", () => {
  test("builds the redirect-mode URL and strips trailing slash from baseUrl", () => {
    const { client } = mockClient();
    expect(client.loginUrl("https://app.example.com/dashboard")).toBe(
      "https://auth.example.com/v1/login?return_to=https%3A%2F%2Fapp.example.com%2Fdashboard",
    );
  });
});

describe("legacy OAuth client metadata", () => {
  test("preserves the trust flag without guessing the registration source", async () => {
    for (const untrusted of [true, false]) {
      const legacy = { dynamically_registered: untrusted };
      const expected = { ...legacy, registration_source: "unknown" as const, metadata_untrusted: untrusted };
      const login = mockClient(json({ oauth: { client: legacy } }));
      expect((await login.client.getFlow("id")).oauth?.client).toMatchObject(expected);
      const consent = mockClient(json({ client: legacy }));
      expect((await consent.client.getConsentFlow("id")).client).toMatchObject(expected);
    }
  });
});

describe("OAuth consent", () => {
  test("loads the flow using the browser session and encodes the flow ID", async () => {
    const flow: ConsentFlow = {
      flow_id: "flow/id",
      csrf_token: "flow-token",
      client: {
        client_id: "client",
        client_name: "Example client",
        client_uri: null,
        logo_uri: null,
        registration_source: "cimd",
        metadata_untrusted: true,
        dynamically_registered: true,
        first_party: false,
        publisher_host: "app.example.com",
      },
      resource: { resource_uri: "https://api.example.com", registration_source: "delegated" },
      redirect: { origin: "https://app.example.com", loopback: false },
      scopes: [{ scope: "read", description: null }],
      expires_at: "2026-11-23T00:05:00Z",
    };
    const { client, requests } = mockClient(json(flow));

    expect(await client.getConsentFlow(flow.flow_id)).toEqual(flow);
    expect(requests[0]?.url).toBe("https://auth.example.com/v1/oauth/consent/flow%2Fid");
    expect(requests[0]?.init?.method).toBe("GET");
    expect(requests[0]?.init?.credentials).toBe("include");
  });

  test("posts the flow CSRF token and selected scopes and returns the redirect", async () => {
    const result = { redirect_to: "https://app.example.com/callback?code=example" };
    const requests: { url: string; init: RequestInit | undefined }[] = [];
    const consentClient = new PyratiteClient({
      baseUrl: "https://auth.example.com",
      accountId: "pinned-account",
      fetch: ((url, init) => {
        requests.push({ url: String(url), init });
        return Promise.resolve(json(result));
      }) as typeof fetch,
    });
    const decision = { approve: true, scopes: ["read"], csrf_token: "flow-token" };

    expect(await consentClient.decideConsentFlow("flow/id", decision)).toEqual(result);
    const request = requests[0]!;
    expect(request.url).toBe("https://auth.example.com/v1/oauth/consent/flow%2Fid");
    expect(request.init?.method).toBe("POST");
    expect(request.init?.credentials).toBe("include");
    const headers = new Headers(request.init?.headers);
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.has("X-Pyratite-Account")).toBe(false);
    expect(request.init?.body).toBe(JSON.stringify(decision));
  });
});

describe("initLoginFlow", () => {
  test("sends Accept: application/json with credentials and parses the flow", async () => {
    const { client, requests } = mockClient(
      json({ flow_id: "aeg_f_x", csrf_token: "tok", registration_mode: "open" }),
    );
    const flow = await client.initLoginFlow("https://app.example.com/");
    expect(flow.flow_id).toBe("aeg_f_x");
    expect(flow.registration_mode).toBe("open");
    const req = requests[0]!;
    expect(req.url).toContain("/v1/login?return_to=");
    expect(new Headers(req.init?.headers).get("Accept")).toBe("application/json");
    expect(req.init?.credentials).toBe("include");
  });

  test("throws unexpected_response when the server redirects to HTML instead", async () => {
    const { client } = mockClient(
      new Response("<html></html>", { status: 200, headers: { "Content-Type": "text/html" } }),
    );
    const err = await client.initLoginFlow("https://app.example.com/").catch((e) => e);
    expect(err).toBeInstanceOf(PyratiteError);
    expect(err.code).toBe("unexpected_response");
  });

  test("surfaces validation_error with message", async () => {
    const { client } = mockClient(
      json({ error: "validation_error", message: "invalid URL" }, 422),
    );
    const err = await client.initLoginFlow("not-a-url").catch((e) => e);
    expect(err).toBeInstanceOf(PyratiteError);
    expect(err.code).toBe("validation_error");
    expect(err.status).toBe(422);
    expect(err.message).toBe("invalid URL");
  });

  test("omits return_to from the request URL when called without one", async () => {
    const { client, requests } = mockClient(
      json({ flow_id: "aeg_f_x", csrf_token: "tok", registration_mode: "open" }),
    );
    await client.initLoginFlow();
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/login");
    expect(req.url).not.toContain("return_to");
  });
});

describe("getFlow", () => {
  test("fetches flow state by id", async () => {
    const { client, requests } = mockClient(
      json({
        id: "aeg_f_x",
        state: "created",
        csrf_token: "tok",
        error: null,
        return_to: "https://app.example.com/after",
        registration_enabled: true,
      }),
    );
    const flow = await client.getFlow("aeg_f_x");
    expect(flow.state).toBe("created");
    expect(flow.return_to).toBe("https://app.example.com/after");
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/flows/aeg_f_x");
    expect(flow.oauth).toBeUndefined();
  });

  test("passes on the OAuth client the sign-in continues to", async () => {
    const oauth: FlowOAuth = {
      client: {
        client_id: "aeg_cid_x",
        client_name: "Example",
        first_party: false,
        registration_source: "registrar",
        metadata_untrusted: true,
        dynamically_registered: true,
        publisher_host: null,
      },
      redirect: { origin: "https://app.example.com", loopback: false },
    };
    const { client } = mockClient(json({ id: "aeg_f_x", oauth }));
    expect((await client.getFlow("aeg_f_x")).oauth).toEqual(oauth);
  });
});

describe("getRegistration", () => {
  for (const info of [
    { enabled: true, domain: "example.com" },
    { enabled: false, domain: null },
  ]) {
    test(`reads ${JSON.stringify(info)}`, async () => {
      const { client, requests } = mockClient(json(info));
      expect(await client.getRegistration()).toEqual(info);
      expect(requests[0]!.url).toBe("https://auth.example.com/v1/registration");
      expect(requests[0]!.init?.credentials).toBe("include");
    });
  }

  test("surfaces server errors", async () => {
    const { client } = mockClient(json({ error: "internal_error" }, 500));
    await expect(client.getRegistration()).rejects.toMatchObject({ status: 500 });
  });
});

describe("identify", () => {
  for (const identifier of ["alice", "alice@example.com", "unknown@unknown.example"]) {
    test(`binds ${identifier} and returns the display identifier`, async () => {
      const result: IdentifyResult = { next: "password", identifier_display: identifier };
      const { client, requests } = mockClient(json(result));
      expect(await client.identify("flow/id", { identifier, csrf_token: "tok" })).toEqual(result);
      expect(requests[0]!.url).toBe("https://auth.example.com/v1/flows/flow%2Fid/identify");
      expect(requests[0]!.init?.method).toBe("POST");
      expect(requests[0]!.init?.credentials).toBe("include");
      expect(new Headers(requests[0]!.init?.headers).get("Content-Type")).toBe("application/json");
      expect(JSON.parse(requests[0]!.init?.body as string)).toEqual({ identifier, csrf_token: "tok" });
    });
  }

  test("preserves the future SSO next step", async () => {
    const result: IdentifyResult = { next: "sso_redirect", identifier_display: "alice@example.com" };
    const { client } = mockClient(json(result));
    expect(await client.identify("flow", { identifier: "alice@example.com", csrf_token: "tok" })).toEqual(result);
  });

  test("surfaces an expired flow error", async () => {
    const { client } = mockClient(json({ error: "invalid_token" }, 401));
    await expect(client.identify("expired", { identifier: "alice", csrf_token: "tok" }))
      .rejects.toMatchObject({ code: "invalid_token", status: 401 });
  });
});

describe("submitPassword", () => {
  const result: FlowResult = {
    return_to: "https://app.example.com/dashboard",
    session,
    policy,
  };

  test("POSTs credentials with csrf_token in the body", async () => {
    const { client, requests } = mockClient(json(result));
    const res = await client.submitPassword("aeg_f_x", {
      password: "correct-horse-battery-staple",
      csrf_token: "tok",
    });
    expect(res.return_to).toBe("https://app.example.com/dashboard");
    expect("session" in res && res.session.identity.username).toBe("alice");
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/flows/aeg_f_x/password");
    expect(req.init?.method).toBe("POST");
    expect(req.init?.credentials).toBe("include");
    expect(JSON.parse(req.init?.body as string)).toEqual({
      password: "correct-horse-battery-staple",
      csrf_token: "tok",
    });
  });

  test("maps invalid_credentials to a non-retryable PyratiteError", async () => {
    const { client } = mockClient(json({ error: "invalid_credentials" }, 401));
    const err = await client
      .submitPassword("aeg_f_x", { password: "b", csrf_token: "t" })
      .catch((e) => e);
    expect(err.code).toBe("invalid_credentials");
    expect(err.isRetryable).toBe(false);
  });

  test("exposes retry_after on rate_limited and marks it retryable", async () => {
    const { client } = mockClient(json({ error: "rate_limited", retry_after: 30 }, 429));
    const err = await client
      .submitPassword("aeg_f_x", { password: "b", csrf_token: "t" })
      .catch((e) => e);
    expect(err.code).toBe("rate_limited");
    expect(err.retryAfter).toBe(30);
    expect(err.isRetryable).toBe(true);
  });

  test("return_to is null when the flow was started without one", async () => {
    const { client } = mockClient(json({ return_to: null, session, policy }));
    const res = await client.submitPassword("aeg_f_x", {
      password: "correct-horse-battery-staple",
      csrf_token: "tok",
    });
    expect(res.return_to).toBeNull();
  });

  test("returns totp_required (no session) when the user has TOTP enrolled", async () => {
    const { client } = mockClient(
      json({ status: "totp_required", return_to: "https://app.example.com/" }),
    );
    const res = await client.submitPassword("aeg_f_x", {
      password: "correct-horse-battery-staple",
      csrf_token: "tok",
    });
    expect("status" in res && res.status).toBe("totp_required");
    expect("session" in res).toBe(false);
  });
});

describe("second-factor and recovery flow steps", () => {
  test("submitTotp POSTs the code to the totp step", async () => {
    const { client, requests } = mockClient(
      json({ return_to: null, session, policy }),
    );
    const res = await client.submitTotp("aeg_f_x", { code: "123456", csrf_token: "tok" });
    expect(res.session.id).toBe(session.id);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/flows/aeg_f_x/totp");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual({
      code: "123456",
      csrf_token: "tok",
    });
  });

  test("submitPassphrase hits the passphrase step with the bound identifier", async () => {
    const { client, requests } = mockClient(
      json({ return_to: null, session, policy }),
    );
    await client.submitPassphrase("aeg_f_x", {
      passphrase: "correct horse battery staple pin oak",
      csrf_token: "tok",
    });
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/flows/aeg_f_x/passphrase");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual({
      passphrase: "correct horse battery staple pin oak", csrf_token: "tok",
    });
  });

  test("recoverPassword hits the recover step", async () => {
    const { client, requests } = mockClient(
      json({ return_to: null, session, policy }),
    );
    await client.recoverPassword("aeg_f_x", {
      passphrase: "correct horse battery staple pin oak",
      new_password: "a-brand-new-password",
      csrf_token: "tok",
    });
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/flows/aeg_f_x/recover");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual({
      passphrase: "correct horse battery staple pin oak", new_password: "a-brand-new-password", csrf_token: "tok",
    });
  });
});

describe("factor management (authenticated)", () => {
  test("getFactors reads the policy block", async () => {
    const { client, requests } = mockClient(json({ policy }));
    const res = await client.getFactors();
    expect(res.policy.compliant).toBe(true);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/factors");
    expect(requests[0]!.init?.credentials).toBe("include");
  });

  test("enrollTotp sends step_up and the CSRF header, returns provisioning material", async () => {
    const { client, requests } = mockClient(
      json({ otpauth_uri: "otpauth://totp/Pyratite:alice?secret=ABC", secret: "ABC" }),
    );
    const res = await client.enrollTotp("current-password");
    expect(res.otpauth_uri).toContain("otpauth://");
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/factors/totp/enroll");
    expect(req.init?.method).toBe("POST");
    expect(new Headers(req.init?.headers).get("X-Pyratite-CSRF")).toBe("1");
    expect(JSON.parse(req.init?.body as string)).toEqual({ step_up: "current-password" });
  });

  test("enrollPassphrase returns the generated passphrase once", async () => {
    const { client, requests } = mockClient(
      json({ passphrase: "correct horse battery staple pin oak" }),
    );
    const res = await client.enrollPassphrase("current-password");
    expect(res.passphrase.split(" ")).toHaveLength(6);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/factors/passphrase");
  });

  test("confirmPassphrase echoes passphrase to confirm endpoint", async () => {
    const { client, requests } = mockClient(json({ policy }));
    await client.confirmPassphrase("correct horse battery staple pin oak");
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/factors/passphrase/confirm");
    expect(req.init?.method).toBe("POST");
    expect(JSON.parse(req.init?.body as string)).toEqual({
      passphrase: "correct horse battery staple pin oak",
    });
  });

  test("removeTotp uses DELETE with the step-up proof", async () => {
    const { client, requests } = mockClient(json({ policy }));
    await client.removeTotp("my passphrase words here now go");
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/factors/totp");
    expect(req.init?.method).toBe("DELETE");
    expect(new Headers(req.init?.headers).get("X-Pyratite-CSRF")).toBe("1");
  });

  test("removeTotp sends a code or the passphrase as given", async () => {
    const { client, requests } = mockClient(json({ policy }), json({ policy }));
    await client.removeTotp({ code: "123456" });
    await client.removeTotp({ step_up: "my passphrase" });
    expect(requests.map((r) => JSON.parse(r.init?.body as string))).toEqual([
      { code: "123456" },
      { step_up: "my passphrase" },
    ]);
  });

  test("confirmPassphrase sends a code only when there is one", async () => {
    const { client, requests } = mockClient(json({ policy }), json({ policy }));
    await client.confirmPassphrase("my passphrase");
    await client.confirmPassphrase("my passphrase", "123456");
    expect(requests.map((r) => JSON.parse(r.init?.body as string))).toEqual([
      { passphrase: "my passphrase" },
      { passphrase: "my passphrase", code: "123456" },
    ]);
  });

  test("changePassword posts step_up and new_password, accepts 204", async () => {
    const { client, requests } = mockClient(new Response(null, { status: 204 }));
    await client.changePassword("current-passphrase", "a-brand-new-password");
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/account/password");
    expect(JSON.parse(req.init?.body as string)).toEqual({
      step_up: "current-passphrase",
      new_password: "a-brand-new-password",
    });
  });
});

describe("register", () => {
  test("surfaces signup_not_allowed for a directory that disallows signup", async () => {
    const { client } = mockClient(json({ error: "signup_not_allowed" }, 403));
    await expect(client.register("flow", { password: "pw-long-enough", csrf_token: "tok" }))
      .rejects.toMatchObject({ code: "signup_not_allowed", status: 403, isRetryable: false });
  });

  test("POSTs the registration body and parses the 201 result", async () => {
    const { client, requests } = mockClient(
      json({ return_to: "https://app.example.com/", session, policy }, 201),
    );
    const res = await client.register("aeg_f_x", {
      password: "correct-horse-battery-staple",
      csrf_token: "tok",
    });
    expect(res.session.id).toBe(session.id);
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/flows/aeg_f_x/register");
    expect(JSON.parse(requests[0]!.init?.body as string)).toEqual({
      password: "correct-horse-battery-staple", csrf_token: "tok",
    });
  });

  test("surfaces username_taken", async () => {
    const { client } = mockClient(json({ error: "username_taken" }, 409));
    const err = await client
      .register("aeg_f_x", {
        password: "pw-long-enough",
        csrf_token: "t",
      })
      .catch((e) => e);
    expect(err.code).toBe("username_taken");
    expect(err.status).toBe(409);
  });
});

describe("whoami", () => {
  test("supports an open directory without a domain", async () => {
    const domainless: Session = { ...session, directory_kind: "open", address: null };
    const { client } = mockClient(json(domainless));
    expect(await client.whoami()).toEqual(domainless);
  });

  test("returns the session when authenticated", async () => {
    const { client, requests } = mockClient(json(session));
    const res = await client.whoami();
    expect(res).toEqual(session);
    expect(res?.directory_id).toBe("directory-id");
    expect(res?.directory_kind).toBe("managed");
    expect(res?.address).toBe("alice@example.com");
    expect(res?.address_id).toBe("address-id");
    expect(requests[0]!.url).toBe("https://auth.example.com/v1/whoami");
    expect(requests[0]!.init?.credentials).toBe("include");
  });

  test("returns null on 401 instead of throwing", async () => {
    const { client } = mockClient(json({ error: "invalid_token" }, 401));
    expect(await client.whoami()).toBeNull();
  });

  test("throws on non-401 errors", async () => {
    const { client } = mockClient(json({ error: "unavailable" }, 503));
    const err = await client.whoami().catch((e) => e);
    expect(err.code).toBe("unavailable");
    expect(err.isRetryable).toBe(true);
  });
});

describe("logout", () => {
  test("POSTs with the X-Pyratite-CSRF header and accepts 204", async () => {
    const { client, requests } = mockClient(new Response(null, { status: 204 }));
    await client.logout();
    const req = requests[0]!;
    expect(req.url).toBe("https://auth.example.com/v1/logout");
    expect(req.init?.method).toBe("POST");
    expect(new Headers(req.init?.headers).get("X-Pyratite-CSRF")).toBe("1");
    expect(req.init?.credentials).toBe("include");
  });

  test("tolerates the plain-text 401 body from a CSRF rejection", async () => {
    const { client } = mockClient(new Response("missing csrf header", { status: 401 }));
    const err = await client.logout().catch((e) => e);
    expect(err).toBeInstanceOf(PyratiteError);
    expect(err.code).toBe("unexpected_response");
    expect(err.status).toBe(401);
  });
});

describe("browser accounts", () => {
  test("concurrent clients pin reads, writes and logout independently", async () => {
    await Promise.all(["work", "personal", undefined].map(async (accountId) => {
      const client = new PyratiteClient({
        baseUrl: "https://auth.example.com",
        accountId,
        fetch: (async (url, init) => {
          const headers = new Headers(init?.headers);
          expect(headers.get("X-Pyratite-Account")).toBe(accountId ?? null);
          if (String(url).endsWith("/whoami")) {
            const response = json(session);
            if (accountId) response.headers.set("X-Pyratite-Account", accountId);
            return response;
          }
          if (String(url).endsWith("/factors")) return json({ policy });
          expect(headers.get("X-Pyratite-CSRF")).toBe("1");
          return new Response(null, { status: 204 });
        }) as typeof fetch,
      });
      expect(await client.whoamiWithAccount()).toEqual({ session, accountId: accountId ?? null });
      await client.getFactors();
      await client.changePassword("current", "replacement");
      await client.logout();
    }));
  });

  test("management requests address the browser and use CSRF on mutations", async () => {
    const list = { accounts: [], default_account_id: null };
    const empty = () => new Response(null, { status: 204 });
    const { client, requests } = mockClient(json(list), empty(), empty(), empty());
    expect(await client.listAccounts()).toEqual(list);
    await client.setDefaultAccount("work");
    await client.removeAccount("work/test");
    await client.logoutAll();
    expect(requests.map(({url, init}) => [new URL(url).pathname, init?.method])).toEqual([
      ["/v1/accounts", "GET"], ["/v1/accounts/default", "PUT"],
      ["/v1/accounts/work%2Ftest", "DELETE"], ["/v1/logout-all", "POST"],
    ]);
    expect(JSON.parse(requests[1]!.init!.body as string)).toEqual({ account_id: "work" });
    for (const { init } of requests.slice(1)) {
      expect(new Headers(init?.headers).get("X-Pyratite-CSRF")).toBe("1");
      expect(init?.credentials).toBe("include");
    }
  });

  test("starts redirect and inline add-account flows", async () => {
    const { client, requests } = mockClient(json({ flow_id: "flow" }));
    const redirect = new URL(client.loginUrl("https://app.example/", { intent: "add_account" }));
    expect(redirect.searchParams.get("intent")).toBe("add_account");
    expect(redirect.searchParams.get("return_to")).toBe("https://app.example/");
    await client.initLoginFlow(undefined, { intent: "add_account" });
    expect(requests[0]!.url).toEndWith("/v1/login?intent=add_account");
  });
});
