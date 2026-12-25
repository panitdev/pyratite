// End to end through the built package (dist/) and the native addon:
// sign-up, sign-in, verify and sign-out, through the trusted API and through
// the Fetch handler, on SQLite and (with DATABASE_URL set) PostgreSQL.
//
// Plain JS with no test runner, so one file runs under all three runtimes:
//
//   node test/e2e.mjs
//   bun test/e2e.mjs
//   deno run --allow-all test/e2e.mjs
//
// The addon comes from PYRATITE_NODE_ADDON_DIR, by default addon/ (build it
// with `node scripts/build-addon.mjs`). Without DATABASE_URL the PostgreSQL
// half is skipped, unless PYRATITE_REQUIRE_POSTGRES=1 makes that a failure.

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { browser, cleanUp, uniqueName, ORIGIN, PASSWORD } from "./support.mjs";

process.env.PYRATITE_NODE_ADDON_DIR ??= fileURLToPath(new URL("../addon", import.meta.url));
const { embedded, PyratiteNodeError } = await import("../dist/index.js");

const runtime = globalThis.Deno ? `Deno ${Deno.version.deno}` : globalThis.Bun ? `Bun ${Bun.version}` : `Node ${process.version}`;

async function rejectsWith(promise, code) {
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof Error, `not an Error: ${error}`);
    assert.equal(error.code, code, error.message);
    return true;
  });
}

async function trustedApi(auth) {
  const name = uniqueName();
  const issued = await auth.registerAndAuthenticate({
    identifier: name,
    password: PASSWORD,
    display_name: "Trusted Test",
  });
  assert.equal(issued.session.identity.username, name);
  assert.equal(typeof issued.token, "string");

  const verified = await auth.verifySession(issued.token);
  assert.equal(verified.id, issued.session.id);
  assert.equal(verified.identity.display_name, "Trusted Test");
  assert.equal((await auth.identityByIdentifier(name)).id, issued.session.identity.id);

  const signedIn = await auth.authenticatePassword(name, PASSWORD);
  assert.notEqual(signedIn.token, issued.token);
  assert.equal(signedIn.session.identity.id, issued.session.identity.id);
  await rejectsWith(auth.authenticatePassword(name, "not the password at all"), "invalid_credentials");

  await auth.revokeSession(signedIn.token);
  await rejectsWith(auth.verifySession(signedIn.token), "invalid_token");
  // The other session is untouched until every session goes.
  await auth.verifySession(issued.token);
  assert.equal(await auth.revokeAllSessions(issued.session.identity.id), 1);
  await rejectsWith(auth.verifySession(issued.token), "invalid_token");
  await rejectsWith(auth.verifySession(undefined), "invalid_token");
}

async function handler(auth) {
  // Rate limits live in the database and key on the client address: a
  // fresh address per run keeps reruns against one PostgreSQL database
  // (three runtimes in CI) out of each other's buckets.
  const remoteAddress = `10.${[0, 0, 0].map(() => Math.floor(Math.random() * 256)).join(".")}`;
  const send = (request) => auth.handler(request, { remoteAddress });
  const name = uniqueName();

  // Sign up in the browser...
  const signUp = browser(send);
  const flow = await signUp.login();
  await signUp.flow(flow, "identify", { identifier: name });
  await signUp.flow(flow, "register", { password: PASSWORD });
  const session = await signUp.whoami();
  assert.equal(session.identity.username, name);

  // ...where the cookie is a session the trusted API verifies.
  const cookie = signUp.cookie("pyratite_session");
  assert.ok(cookie, "the browser holds a session cookie");
  assert.equal((await auth.verifySession(cookie)).identity.username, name);

  // Sign out: without the CSRF header the router refuses, with it the
  // session ends.
  const forged = await send(signUp.request("/v1/logout", { method: "POST", csrf: false }));
  assert.equal(forged.status, 401);
  assert.equal((await send(signUp.request("/v1/logout", { method: "POST" }))).status, 204);
  assert.equal(await signUp.whoami(), null);
  await rejectsWith(auth.verifySession(cookie), "invalid_token");

  // Sign in again from a fresh browser.
  const signIn = browser(send);
  const again = await signIn.login();
  await signIn.flow(again, "identify", { identifier: name });
  const wrong = await send(
    signIn.request(`/v1/flows/${again.flow_id}/password`, {
      method: "POST",
      json: { password: "not the password at all", csrf_token: again.csrf_token },
    }),
  );
  assert.equal(wrong.status, 401);
  assert.equal((await wrong.json()).error, "invalid_credentials");
  await signIn.flow(again, "password", { password: PASSWORD });
  assert.equal((await signIn.whoami()).identity.username, name);
  assert.equal((await send(signIn.request("/v1/logout", { method: "POST" }))).status, 204);
  assert.equal(await signIn.whoami(), null);

  // HEAD and null-body statuses come back without a body.
  const head = await send(new Request(`${ORIGIN}/v1/registration`, { method: "HEAD" }));
  assert.equal(await head.text(), "");
}

/** The RFC 6238 code `offset` steps from now, for a base32 secret. */
function totp(secret, offset) {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const hash = createHmac("sha1", key).update(counter).digest();
  const at = hash[19] & 15;
  return String((hash.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

// With TOTP on, the password alone gives no session; a code completes it.
async function signInWithTotp(auth) {
  const name = uniqueName();
  const issued = await auth.registerAndAuthenticate({ identifier: name, password: PASSWORD, display_name: name });
  const factor = async (path, body) => {
    const response = await auth.handler(
      new Request(`${ORIGIN}/v1/factors/totp/${path}`, {
        method: "POST",
        headers: {
          origin: ORIGIN,
          "content-type": "application/json",
          "x-pyratite-csrf": "1",
          cookie: `pyratite_session=${issued.token}`,
        },
        body: JSON.stringify(body),
      }),
    );
    assert.equal(response.status, 200);
    return response.json();
  };
  const { secret } = await factor("enroll", { step_up: PASSWORD });
  await factor("confirm", { code: totp(secret, 0) });

  const pending = await auth.authenticatePassword(name, PASSWORD).then(
    () => assert.fail("a session without a code"),
    (error) => {
      assert.equal(error.code, "totp_required", error.message);
      assert.ok(!Object.keys(error).includes("pendingLogin"));
      assert.ok(!JSON.stringify(error).includes(error.pendingLogin.login_token));
      return error.pendingLogin;
    },
  );
  assert.ok(Date.parse(pending.expires_at) > Date.now());
  await rejectsWith(auth.authenticateTotp(pending.login_token, "000000"), "invalid_credentials");
  await rejectsWith(auth.authenticateTotp("not a login token", "000000"), "invalid_token");
  const signedIn = await auth.authenticateTotp(pending.login_token, totp(secret, 1));
  assert.equal(signedIn.session.identity.id, issued.session.identity.id);
  await auth.verifySession(signedIn.token);
  await rejectsWith(auth.authenticateTotp(pending.login_token, totp(secret, 1)), "invalid_token");
}

async function run(label, databaseUrl) {
  const auth = await embedded({ dev: true, databaseUrl, origin: ORIGIN, maintenanceIntervalSeconds: 0 });
  try {
    assert.equal(auth.backend, label);
    await trustedApi(auth);
    await signInWithTotp(auth);
    await handler(auth);
    await auth.runMaintenance();
  } finally {
    auth.close();
  }
  assert.equal(auth.closed, true);
  await rejectsWith(auth.verifySession("anything"), "closed");
  await rejectsWith(auth.handler(new Request(`${ORIGIN}/v1/whoami`)), "closed");
  auth.close();
  console.log(`ok - ${label} under ${runtime}`);
}

// Configuration errors are coded too, before any addon is loaded.
await rejectsWith(embedded({ databaseUrl: "mysql://localhost/db" }), "invalid_config");
await rejectsWith(embedded({}), "invalid_config");
await assert.rejects(embedded({}), PyratiteNodeError);

const sqlitePath = join(tmpdir(), `pyratite-node-e2e-${process.pid}-${Date.now()}.db`);
try {
  await run("sqlite", `sqlite://${sqlitePath}`);
} finally {
  cleanUp(sqlitePath);
}

if (process.env.DATABASE_URL) {
  await run("postgres", process.env.DATABASE_URL);
} else if (process.env.PYRATITE_REQUIRE_POSTGRES === "1") {
  throw new Error("PYRATITE_REQUIRE_POSTGRES=1 but DATABASE_URL is not set");
} else {
  console.log(`skip - postgres under ${runtime}: DATABASE_URL is not set`);
}
