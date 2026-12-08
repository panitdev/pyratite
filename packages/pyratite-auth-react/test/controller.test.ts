import { describe, expect, test } from "bun:test";
import { PyratiteClient } from "@panit/pyratite-client";
import type { AuthOptions } from "../src/controller.js";
import { AuthController } from "../src/controller.js";

const completion = { return_to: null, session: { id: "session" }, policy: {} };
function setup(options: Partial<AuthOptions> = {}) {
  const requests: { url: string; body: Record<string, string> | null }[] = [];
  const replies: (() => Promise<Response> | Response)[] = [];
  const client = new PyratiteClient({ baseUrl: "https://pyratite.example", fetch: (async (input, init) => {
    requests.push({ url: String(input), body: init?.body ? JSON.parse(String(init.body)) : null });
    const next = replies.shift();
    if (!next) throw new Error("Unexpected request " + input);
    return next();
  }) as typeof fetch });
  const reply = (body: unknown, status = 200) => replies.push(() => Response.json(body, { status }));
  const controller = new AuthController({ client, ...options });
  const start = async () => {
    reply({ flow_id: "flow", csrf_token: "csrf", registration_mode: "open" });
    await controller.start();
  };
  const identify = async () => {
    reply({ next: "password", identifier_display: "alice@example.com" });
    await controller.identify("alice");
  };
  return { controller, requests, replies, reply, start, identify };
}
const enabled = { capabilities: () => ({ registration: true, passphrase: true }) };

describe("sign-in transitions", () => {
  test("identifier -> password -> complete, with no identifier in credentials", async () => {
    const f = setup();
    await f.start();
    expect(f.controller.getSnapshot().stage).toBe("identifier");
    await f.identify();
    expect(f.controller.getSnapshot().identifierDisplay).toBe("alice@example.com");
    expect(f.controller.getSnapshot().stage).toBe("password");
    f.reply(completion);
    await f.controller.submitPassword("secret");
    expect(f.controller.getSnapshot().stage).toBe("complete");
    expect(f.requests.at(-1)?.body).toEqual({ password: "secret", csrf_token: "csrf" });
    expect(JSON.stringify(f.controller.getSnapshot())).not.toContain("secret");
  });

  test("password -> TOTP -> complete, with retry after a wrong code", async () => {
    const f = setup(); await f.start(); await f.identify();
    f.reply({ status: "totp_required", return_to: null });
    await f.controller.submitPassword("secret");
    expect(f.controller.getSnapshot().stage).toBe("totp");
    f.reply({ error: "invalid_credentials" }, 401);
    await f.controller.submitTotp("123456");
    expect(f.controller.getSnapshot().stage).toBe("totp");
    f.reply(completion);
    await f.controller.submitTotp("654321");
    expect(f.controller.getSnapshot().stage).toBe("complete");
    expect(f.requests.at(-1)?.body).toEqual({ code: "654321", csrf_token: "csrf" });
  });

  for (const method of ["passphrase", "recover", "register"] as const) {
    test(`password -> ${method} -> complete`, async () => {
      const f = setup(enabled); await f.start(); await f.identify();
      f.controller.choose(method);
      expect(f.controller.getSnapshot().stage).toBe(method);
      f.reply(completion);
      if (method === "passphrase") await f.controller.submitPassphrase("  six words go here for login  ");
      if (method === "recover") await f.controller.recoverPassword("  recovery phrase  ", "new secret");
      if (method === "register") await f.controller.register("new secret");
      expect(f.controller.getSnapshot().stage).toBe("complete");
      const body = f.requests.at(-1)!.body!;
      expect(body.csrf_token).toBe("csrf");
      expect(body).not.toHaveProperty("username");
      expect(body).not.toHaveProperty("identifier");
      if (method === "recover") expect(body).toEqual({ passphrase: "recovery phrase", new_password: "new secret", csrf_token: "csrf" });
    });
  }

  test("registration identifies the host's fixed domain before registering", async () => {
    const f = setup({ ...enabled, registrationDomain: "example.com" }); await f.start();
    f.reply({ next: "password", identifier_display: "alice@example.com" });
    await f.controller.identifyRegistration("Alice");
    expect(f.requests.at(-1)?.body).toEqual({ identifier: "alice@example.com", csrf_token: "csrf" });
    expect(f.controller.getSnapshot().stage).toBe("register");
  });

  test("registration reads the domain from Pyratite once and binds <name>@<domain>", async () => {
    const f = setup(enabled); await f.start();
    f.reply({ enabled: true, domain: "panit.so" });
    expect(await f.controller.loadRegistration()).toEqual({ enabled: true, domain: "panit.so" });
    expect(f.requests.at(-1)?.url).toBe("https://pyratite.example/v1/registration");
    expect(f.controller.getSnapshot().registration).toEqual({ enabled: true, domain: "panit.so" });
    f.reply({ next: "password", identifier_display: "alice@panit.so" });
    await f.controller.identifyRegistration("Alice");
    expect(f.requests).toHaveLength(3);
    expect(f.requests.at(-1)?.body).toEqual({ identifier: "alice@panit.so", csrf_token: "csrf" });
    expect(f.controller.getSnapshot().stage).toBe("register");
  });

  test("registration loads Pyratite's domain on demand", async () => {
    const f = setup(enabled); await f.start();
    f.reply({ enabled: true, domain: "panit.so" });
    f.reply({ next: "password", identifier_display: "alice@panit.so" });
    await f.controller.identifyRegistration("alice");
    expect(f.requests.map((r) => r.url).slice(1)).toEqual([
      "https://pyratite.example/v1/registration", "https://pyratite.example/v1/flows/flow/identify"]);
    expect(f.controller.getSnapshot().stage).toBe("register");
  });

  test("a signup directory without a domain registers a bare name", async () => {
    const f = setup(enabled); await f.start();
    f.reply({ enabled: true, domain: null });
    f.reply({ next: "password", identifier_display: "alice" });
    await f.controller.identifyRegistration("Alice");
    expect(f.requests.at(-1)?.body).toEqual({ identifier: "alice", csrf_token: "csrf" });
    expect(f.controller.getSnapshot().stage).toBe("register");
  });

  test("closed signup fails with signup_not_allowed without identifying", async () => {
    const f = setup(enabled); await f.start();
    f.reply({ enabled: false, domain: "panit.so" });
    await f.controller.identifyRegistration("alice");
    expect(f.requests).toHaveLength(2);
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "signup_not_allowed" });
    expect(f.controller.getSnapshot().stage).toBe("identifier");
  });

  test("an unreadable registration surfaces the error, retries later, and leaves sign-in working", async () => {
    const f = setup(enabled); await f.start();
    f.reply({ error: "internal_error" }, 500);
    await f.controller.identifyRegistration("alice");
    expect(f.requests).toHaveLength(2);
    expect(f.controller.getSnapshot().error).toBeTruthy();
    expect(f.controller.getSnapshot().stage).toBe("identifier");
    f.reply({ enabled: true, domain: "panit.so" });
    expect(await f.controller.loadRegistration()).toEqual({ enabled: true, domain: "panit.so" });
    await f.identify();
    expect(f.controller.getSnapshot().stage).toBe("password");
  });

  test("an invalid domain from Pyratite is refused", async () => {
    const f = setup(enabled); await f.start();
    f.reply({ enabled: true, domain: "evil.com/path" });
    await f.controller.identifyRegistration("alice");
    expect(f.requests).toHaveLength(2);
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "unexpected_response" });
  });

  test("the registrationDomain override skips the Pyratite request", async () => {
    const f = setup({ ...enabled, registrationDomain: "example.com" }); await f.start();
    expect(await f.controller.loadRegistration()).toEqual({ enabled: true, domain: "example.com" });
    expect(f.requests).toHaveLength(1);
  });

  test("signup_not_allowed hides registration and preserves the error", async () => {
    const f = setup(enabled); await f.start(); await f.identify();
    f.controller.choose("register"); f.reply({ error: "signup_not_allowed" }, 403);
    await f.controller.register("new secret");
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "signup_not_allowed" });
    expect(f.controller.getSnapshot().capabilities.registration).toBe(false);
    expect(f.controller.getSnapshot().stage).toBe("password");
  });

  test("registration denied by host policy surfaces signup_not_allowed", async () => {
    const f = setup({ registrationDomain: "example.com" }); await f.start();
    f.reply({ next: "password", identifier_display: "alice@example.com" });
    await f.controller.identifyRegistration("alice");
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "signup_not_allowed" });
    expect(f.controller.getSnapshot().stage).toBe("password");
  });

  test("username_taken allows another attempt", async () => {
    const f = setup(enabled); await f.start(); await f.identify();
    f.controller.choose("register"); f.reply({ error: "username_taken" }, 409);
    await f.controller.register("new secret");
    expect(f.controller.getSnapshot().stage).toBe("register");
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "username_taken" });
  });

  test("optional paths fail closed without host policy", async () => {
    const f = setup(); await f.start(); await f.identify();
    for (const stage of ["passphrase", "recover", "register"] as const) {
      f.controller.choose(stage);
      expect(f.controller.getSnapshot().stage).toBe("password");
    }
    await f.controller.register("secret");
    expect(f.requests).toHaveLength(2);
  });

  test("signup slug minimum is three; login permits dotted-policy one-character names", async () => {
    const f = setup({ ...enabled, registrationDomain: "example.com" }); await f.start();
    await f.controller.identifyRegistration("ab");
    expect(f.requests).toHaveLength(1);
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "validation_error" });
    f.reply({ next: "password", identifier_display: "a@example.com" });
    await f.controller.identify("a@example.com");
    expect(f.controller.getSnapshot().stage).toBe("password");
  });

  test("future external SSO reports an unsupported step; no invented redirect", async () => {
    const urls: string[] = [];
    const f = setup({ navigate: (url) => { urls.push(url); } }); await f.start();
    f.reply({ next: "sso_redirect", identifier_display: "alice@example.com" });
    await f.controller.identify("alice");
    expect(f.controller.getSnapshot().error).toMatchObject({ code: "unexpected_response" });
    expect(f.controller.getSnapshot().stage).toBe("identifier");
    expect(urls).toEqual([]);
  });

  test("Pyratite redirect mode uses loginUrl and preserves add_account", async () => {
    const urls: string[] = [];
    const f = setup({ mode: "redirect", returnTo: "https://app.example/done", loginOptions: { intent: "add_account" }, navigate: url => { urls.push(url); } });
    await f.controller.start();
    expect(f.controller.getSnapshot().stage).toBe("redirecting");
    expect(urls).toEqual(["https://pyratite.example/v1/login?return_to=https%3A%2F%2Fapp.example%2Fdone&intent=add_account"]);
    expect(f.requests).toEqual([]);
  });

  test("an existing Auth UI flow starts at identify", async () => {
    const f = setup({ flowId: "existing" });
    f.reply({ id: "existing", state: "created", csrf_token: "csrf", error: null, registration_enabled: true });
    await f.controller.start();
    expect(f.controller.getSnapshot().stage).toBe("identifier");
    expect(f.requests[0]?.url).toEndWith("/v1/flows/existing");
  });
});

describe("expiry, restart, and async ordering", () => {
  for (const stage of ["identifier", "password", "totp", "register", "passphrase", "recover"] as const) {
    test(`expiry at ${stage} discards the binding and restarts at identifier`, async () => {
      const f = setup(enabled); await f.start();
      if (stage !== "identifier") await f.identify();
      if (stage === "totp") {
        f.reply({ status: "totp_required" }); await f.controller.submitPassword("secret");
      } else if (stage !== "identifier" && stage !== "password") f.controller.choose(stage);
      f.reply({ error: "invalid_token" }, 401);
      f.reply({ flow_id: "fresh", csrf_token: "fresh-csrf", registration_mode: "open" });
      switch (stage) {
        case "identifier": await f.controller.identify("alice"); break;
        case "password": await f.controller.submitPassword("secret"); break;
        case "totp": await f.controller.submitTotp("123456"); break;
        case "register": await f.controller.register("secret"); break;
        case "passphrase": await f.controller.submitPassphrase("secret"); break;
        case "recover": await f.controller.recoverPassword("secret", "new secret"); break;
      }
      expect(f.controller.getSnapshot()).toMatchObject({ stage: "identifier", busy: false,
        identifierDisplay: null, flow: { id: "fresh", csrfToken: "fresh-csrf" },
        capabilities: { registration: false, passphrase: false }, result: null });
      await f.controller.submitPassword("must re-identify");
      expect(f.requests.at(-1)?.url).toEndWith("/v1/login");
    });
  }

  test("late completion cannot overwrite a restarted flow; duplicate submissions are ignored", async () => {
    const f = setup(); await f.start(); await f.identify();
    let resolve!: (value: Response) => void;
    f.replies.push(() => new Promise<Response>(r => { resolve = r; }));
    const pending = f.controller.submitPassword("secret");
    await f.controller.submitPassword("duplicate");
    f.reply({ flow_id: "fresh", csrf_token: "new", registration_mode: "open" });
    await f.controller.restart();
    resolve(Response.json(completion)); await pending;
    expect(f.requests).toHaveLength(4);
    expect(f.controller.getSnapshot()).toMatchObject({ stage: "identifier", result: null });
  });

  test("failed restart leaves no binding and can be retried", async () => {
    const f = setup(); await f.start(); await f.identify();
    f.reply({ error: "unavailable" }, 503); await f.controller.restart();
    expect(f.controller.getSnapshot()).toMatchObject({ stage: "idle", busy: false, flow: null, identifierDisplay: null });
    f.reply({ flow_id: "fresh", csrf_token: "new" }); await f.controller.restart();
    expect(f.controller.getSnapshot().stage).toBe("identifier");
  });

  test("expired existing flow creates a fresh one", async () => {
    const f = setup({ flowId: "expired" });
    f.reply({ error: "not_found" }, 404); f.reply({ flow_id: "fresh", csrf_token: "new" });
    await f.controller.start();
    expect(f.controller.getSnapshot()).toMatchObject({ stage: "identifier", flow: { id: "fresh" } });
  });
});
