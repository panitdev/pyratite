// The Express and Fastify adapters, and a plain node:http listener, over a
// real socket: sign-up, whoami and sign-out through each, on SQLite.
//
//   node test/adapters.mjs

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import Fastify from "fastify";
import { browser, cleanUp, uniqueName, ORIGIN, PASSWORD } from "./support.mjs";

process.env.PYRATITE_NODE_ADDON_DIR ??= fileURLToPath(new URL("../addon", import.meta.url));
const { embedded, expressHandler, fastifyPlugin } = await import("../dist/index.js");

/** Signs up, checks the session, and signs out through the server at `base`. */
async function roundTrip(auth, base) {
  const name = uniqueName();
  const b = browser((request) => fetch(request), base);
  const flow = await b.login();
  await b.flow(flow, "identify", { identifier: name });
  await b.flow(flow, "register", { password: PASSWORD });
  assert.equal((await b.whoami()).identity.username, name);
  assert.equal((await auth.verifySession(b.cookie("pyratite_session"))).identity.username, name);

  // Several Set-Cookie headers survive the adapter: logout-all clears the
  // two cookies under their current and Surge names.
  const logout = await fetch(b.request("/v1/logout-all", { method: "POST" }));
  assert.equal(logout.status, 204);
  assert.equal(logout.headers.getSetCookie().length, 4, String(logout.headers.getSetCookie()));
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

const path = join(tmpdir(), `pyratite-node-adapters-${process.pid}-${Date.now()}.db`);
const auth = await embedded({ dev: true, databaseUrl: `sqlite://${path}`, origin: ORIGIN, maintenanceIntervalSeconds: 0 });
try {
  // Express, mounted on /v1, both with the raw stream and after a JSON
  // body parser has consumed it.
  for (const parsed of [false, true]) {
    const app = express();
    if (parsed) app.use(express.json());
    app.use("/v1", expressHandler(auth));
    app.get("/app", (_req, res) => res.send("app"));
    const server = createServer(app);
    const base = await listen(server);
    try {
      await roundTrip(auth, base);
      assert.equal(await (await fetch(`${base}/app`)).text(), "app");
    } finally {
      server.close();
    }
    console.log(`ok - express${parsed ? " after express.json()" : ""}`);
  }

  // node:http, with the Express handler as the listener.
  {
    const server = createServer(expressHandler(auth));
    const base = await listen(server);
    try {
      await roundTrip(auth, base);
    } finally {
      server.close();
    }
    console.log("ok - node:http");
  }

  // Fastify: the plugin's raw-body parser stays inside it.
  {
    const app = Fastify();
    await app.register(fastifyPlugin(auth));
    app.post("/app/echo", async (request) => request.body);
    const base = await app.listen({ port: 0, host: "127.0.0.1" });
    try {
      await roundTrip(auth, base);
      const echo = await fetch(`${base}/app/echo`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ parsed: true }),
      });
      assert.deepEqual(await echo.json(), { parsed: true });
    } finally {
      await app.close();
    }
    console.log("ok - fastify");
  }
} finally {
  auth.close();
  cleanUp(path);
}
