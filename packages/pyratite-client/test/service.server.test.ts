// PyratiteServiceClient against a running pyratite-server: every
// AuthProvider method over the real service API, with real grants.
//
// Runs when PYRATITE_SERVER_BINARY names a pyratite-server built with the
// sqlite feature; skipped otherwise. From the repository root:
//
//   cargo build -p pyratite-server --no-default-features --features sqlite
//   PYRATITE_SERVER_BINARY=$PWD/target/debug/pyratite-server bun test

import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PyratiteServiceClient, type AuthProvider } from "../src/index.js";

const binary = process.env.PYRATITE_SERVER_BINARY;
// Password hashing is slow in a debug build.
setDefaultTimeout(60_000);
const PASSWORD = "correct horse battery staple";
const TRUSTED_GRANTS = [
  "introspect",
  "identity_read",
  "identity_write",
  "direct_auth",
  "revoke",
  "external_auth",
  "external_link",
];

let dir: string;
let server: ChildProcess | undefined;
let base: string;
let origin: string;
let client: PyratiteServiceClient;
let narrow: PyratiteServiceClient;

function uniqueName(): string {
  return `u${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() => resolve(typeof address === "object" && address ? address.port : 0));
    });
  });
}

/** `pyratite-server svc create` against the test database; returns the token. */
function createService(name: string, grants: string[]): string {
  const result = spawnSync(binary!, ["svc", "create", "--name", name, "--grant", ...grants], {
    cwd: dir,
    encoding: "utf8",
    env: {
      ...process.env,
      DATABASE_URL: "sqlite://./pyratite.db",
      PYRATITE_PEPPER: "pyratite-dev-pepper-not-secret",
    },
  });
  const token = /Token:\s+(\S+)/.exec(result.stdout)?.[1];
  if (result.status !== 0 || !token) {
    throw new Error(`svc create failed (${result.status}): ${result.stdout}${result.stderr}`);
  }
  return token;
}

async function startServer(): Promise<void> {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  origin = `http://localhost:${port}`;
  let log = "";
  server = spawn(binary!, ["dev", "--bind", `127.0.0.1:${port}`], {
    cwd: dir,
    env: { ...process.env, PYRATITE_MULTI_ACCOUNT: "1", DATABASE_URL: undefined, PYRATITE_BIND: undefined },
    stdio: ["ignore", "pipe", "pipe"],
  });
  server.stdout!.on("data", (chunk) => (log += chunk));
  server.stderr!.on("data", (chunk) => (log += chunk));
  for (let i = 0; i < 100; i++) {
    if (server.exitCode !== null) throw new Error(`pyratite-server exited early:\n${log}`);
    try {
      if ((await fetch(`${base}/health`)).status === 204) return;
    } catch {
      // Not listening yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`pyratite-server did not become healthy:\n${log}`);
}

/** Signs up through the browser routes and returns the browser's cookies. */
async function browserSignUp(name: string): Promise<Map<string, string>> {
  const jar = new Map<string, string>();
  async function call(path: string, body?: unknown): Promise<unknown> {
    const headers = new Headers({ origin, accept: "application/json" });
    if (jar.size) headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    if (body !== undefined) {
      headers.set("content-type", "application/json");
      headers.set("x-pyratite-csrf", "1");
    }
    const response = await fetch(base + path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "manual",
    });
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(";")[0]!;
      const eq = pair.indexOf("=");
      jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
    const text = await response.text();
    if (!response.ok) throw new Error(`${path}: ${response.status} ${text}`);
    return text ? JSON.parse(text) : null;
  }
  const flow = (await call("/v1/login")) as { flow_id: string; csrf_token: string };
  const submit = (action: string, body: object) =>
    call(`/v1/flows/${flow.flow_id}/${action}`, { ...body, csrf_token: flow.csrf_token });
  await submit("identify", { identifier: name });
  await submit("register", { password: PASSWORD });
  return jar;
}

describe.skipIf(!binary)("service API against pyratite-server", () => {
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "pyratite-client-"));
    const token = createService("trusted", TRUSTED_GRANTS);
    const domainOnly = createService("domain-only", ["domain_read"]);
    await startServer();
    client = new PyratiteServiceClient({ baseUrl: base, serviceToken: token });
    narrow = new PyratiteServiceClient({ baseUrl: base, serviceToken: domainOnly });
  });

  afterAll(() => {
    server?.kill();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test("registers, authenticates, verifies and revokes", async () => {
    const auth: AuthProvider = client;
    const name = uniqueName();
    const issued = await auth.registerAndAuthenticate({
      identifier: name,
      password: PASSWORD,
      display_name: "Alice",
    });
    expect(issued.token).toBeString();
    expect(issued.session.identity.username).toBe(name);
    expect(issued.session.username).toBe(name);
    expect(issued.session.identity.directory_id).toBe(issued.session.directory_id);

    const verified = await auth.verifySession(issued.token);
    expect(verified.id).toBe(issued.session.id);
    expect((await auth.verifyBrowserCookie(issued.token)).id).toBe(issued.session.id);

    const again = await auth.authenticatePassword(name, PASSWORD);
    expect(again.session.identity.id).toBe(issued.session.identity.id);
    // The pre-0.5 body form still works.
    const viaBody = await client.authenticatePassword({ identifier: name, password: PASSWORD });
    expect(viaBody.session.identity.id).toBe(issued.session.identity.id);
    await expect(auth.authenticatePassword(name, "not the password at all")).rejects.toMatchObject({
      code: "invalid_credentials",
      status: 401,
    });

    await auth.revokeSession(issued.token);
    await expect(auth.verifySession(issued.token)).rejects.toMatchObject({ code: "invalid_token" });
    expect((await auth.verifySession(again.token)).id).toBe(again.session.id);

    expect(await auth.revokeAllSessions(issued.session.identity.id)).toBe(2);
    await expect(auth.verifySession(again.token)).rejects.toMatchObject({ code: "invalid_token" });
    await expect(auth.verifySession(viaBody.token)).rejects.toMatchObject({ code: "invalid_token" });
  });

  test("rejects a missing token without a request", async () => {
    await expect(client.verifySession(null)).rejects.toMatchObject({ code: "invalid_token", status: 0 });
    await expect(client.verifySession(undefined)).rejects.toMatchObject({ code: "invalid_token" });
  });

  test("looks identities up and updates profiles", async () => {
    const name = uniqueName();
    const identity = await client.register({ identifier: name, password: PASSWORD, display_name: "Bob" });
    expect(identity.username).toBe(name);
    expect(identity.state).toBe("active");

    expect(await client.identity(identity.id)).toEqual(identity);
    expect(await client.identityByIdentifier(name)).toEqual(identity);
    expect(await client.getIdentity({ directory_id: identity.directory_id, username: name })).toEqual(
      identity,
    );
    await expect(client.identityByIdentifier(uniqueName())).rejects.toMatchObject({
      code: "not_found",
      status: 404,
    });
    await expect(client.register({ identifier: name, password: PASSWORD, display_name: "Bob" })).rejects.toMatchObject(
      { code: "username_taken" },
    );

    const updated = await client.updateProfile(identity.id, {
      display_name: "Robert",
      avatar_url: "https://example.com/bob.png",
    });
    expect(updated.display_name).toBe("Robert");
    expect(updated.avatar_url).toBe("https://example.com/bob.png");
    const unchanged = await client.updateProfile(identity.id, { display_name: "Bobby" });
    expect(unchanged.avatar_url).toBe("https://example.com/bob.png");
  });

  // The server reads `avatar_url: null` as "leave unchanged" (surge-cmz).
  test.todo("clears an avatar with avatar_url: null", async () => {
    const identity = await client.register({ identifier: uniqueName(), password: PASSWORD, display_name: "Eve" });
    await client.updateProfile(identity.id, { avatar_url: "https://example.com/eve.png" });
    const cleared = await client.updateProfile(identity.id, { avatar_url: null });
    expect(cleared.avatar_url).toBeNull();
  });

  test("signs in through links and manages them", async () => {
    const subject = uniqueName();
    const seed = { identifier: uniqueName(), display_name: "Carol" };
    const first = await client.authenticateByLink("github", subject, seed);
    expect(first.created).toBe(true);
    expect(first.issued.session.authenticated_via).toBe("external");
    expect((await client.verifySession(first.issued.token)).id).toBe(first.issued.session.id);

    const returning = await client.authenticateByLink("github", subject, seed);
    expect(returning.created).toBe(false);
    const id = first.issued.session.identity.id;
    expect(returning.issued.session.identity.id).toBe(id);

    const link = await client.linkIdentity(id, "email", "carol@example.com", true);
    expect(link).toMatchObject({ provider: "email", subject: "carol@example.com", identity_id: id });
    expect(link.verified_at).toBeString();
    const pending = await client.linkIdentity(id, "gitlab", "carol", false);
    expect(pending.verified_at).toBeNull();

    const links = await client.identityLinks(id);
    expect(links.map((l) => `${l.provider}:${l.subject}`).sort()).toEqual(
      ["email:carol@example.com", `github:${subject}`, "gitlab:carol"].sort(),
    );

    await client.unlinkIdentity(id, "email", "carol@example.com");
    expect((await client.identityLinks(id)).some((l) => l.provider === "email")).toBe(false);
  });

  test("resolves a browser credential to its account", async () => {
    const name = uniqueName();
    const jar = await browserSignUp(name);
    const browser = jar.get("pyratite_browser");
    expect(browser).toBeString();

    const resolved = await client.resolveBrowserSession(browser!);
    expect(resolved.session.identity.username).toBe(name);
    const selected = await client.resolveBrowserSession(browser!, resolved.account_id);
    expect(selected.account_id).toBe(resolved.account_id);
    await expect(client.resolveBrowserSession("not-a-browser-token")).rejects.toMatchObject({
      code: "invalid_token",
    });
  });

  test("runs maintenance as a no-op", async () => {
    await client.runMaintenance();
  });

  test("refuses methods the token has no grant for", async () => {
    const name = uniqueName();
    const identity = await client.register({ identifier: name, password: PASSWORD, display_name: "Dan" });
    const calls: Array<() => Promise<unknown>> = [
      () => narrow.verifySession("anything"),
      () => narrow.identity(identity.id),
      () => narrow.updateProfile(identity.id, { display_name: "x" }),
      () => narrow.authenticatePassword(name, PASSWORD),
      () => narrow.revokeAllSessions(identity.id),
      () => narrow.authenticateByLink("github", uniqueName(), { identifier: uniqueName(), display_name: "x" }),
      () => narrow.unlinkIdentity(identity.id, "github", "x"),
    ];
    for (const call of calls) {
      await expect(call()).rejects.toMatchObject({ code: "forbidden", status: 403 });
    }
  });
});
