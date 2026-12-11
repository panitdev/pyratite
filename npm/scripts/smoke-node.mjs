// Loads pyratite.sqlite.node and pyratite.postgres.node from a directory
// and checks that each runs: the SQLite build opens a dev-mode instance in
// an empty directory and signs a user up and in; the PostgreSQL build
// rejects a configuration with the error the binding maps. No dependencies,
// so it runs in a bare Node container.
//
//   node npm/scripts/smoke-node.mjs DIR

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const dir = resolve(process.argv[2] ?? "");
const require = createRequire(import.meta.url);
const load = (backend) => require(join(dir, `pyratite.${backend}.node`));
const where = `Node ${process.version} on ${process.platform}-${process.arch}`;

{
  const addon = load("sqlite");
  assert.equal(typeof addon.embedded, "function");
  const work = mkdtempSync(join(tmpdir(), "pyratite-smoke-"));
  const cwd = process.cwd();
  process.chdir(work);
  try {
    const auth = await addon.embedded({ dev: true });
    const identifier = `smoke${Date.now().toString(36)}`;
    const password = "correct horse battery staple";
    const issued = await auth.registerAndAuthenticate({ identifier, password, display_name: "Smoke Test" });
    assert.equal((await auth.verifySession(issued.token)).identity.username, identifier);
    await auth.authenticatePassword(identifier, password);
    auth.close();
  } finally {
    process.chdir(cwd);
    rmSync(work, { recursive: true, force: true });
  }
  console.log(`pyratite.sqlite.node: signed up and in (${where})`);
}

{
  const addon = load("postgres");
  assert.equal(typeof addon.embedded, "function");
  await assert.rejects(addon.embedded({ databaseUrl: "postgres://localhost/pyratite" }), (error) => {
    assert.equal(error.code, "invalid_config", error.message);
    return true;
  });
  console.log(`pyratite.postgres.node: loaded and rejected an incomplete configuration (${where})`);
}
