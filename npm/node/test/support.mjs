// A small browser for the tests: a cookie jar and the flow calls
// @pyratite/client makes, over any `send(Request) => Promise<Response>`.

import assert from "node:assert/strict";
import { rmSync } from "node:fs";

export const ORIGIN = "http://localhost:5173";
export const PASSWORD = "correct horse battery staple";

export function uniqueName() {
  return `u${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
}

/** Removes a SQLite database and its WAL files. */
export function cleanUp(path) {
  for (const suffix of ["", "-wal", "-shm"]) rmSync(path + suffix, { force: true });
}

/** A browser at ORIGIN that keeps cookies between requests. */
export function browser(send, base = ORIGIN) {
  const jar = new Map();

  function request(path, { method = "GET", json, csrf = true, accept } = {}) {
    const headers = new Headers({ origin: ORIGIN });
    if (jar.size) headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    if (method !== "GET" && method !== "HEAD" && csrf) headers.set("x-pyratite-csrf", "1");
    if (json !== undefined) headers.set("content-type", "application/json");
    if (accept) headers.set("accept", accept);
    return new Request(base + path, {
      method,
      headers,
      body: json === undefined ? undefined : JSON.stringify(json),
    });
  }

  async function exchange(path, options) {
    const response = await send(request(path, options));
    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(";");
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      const expired = attributes.some((a) => /^\s*max-age=0\s*$/i.test(a)) || value === "";
      if (expired) jar.delete(name);
      else jar.set(name, value);
    }
    return response;
  }

  async function ok(path, options) {
    const response = await exchange(path, options);
    const text = await response.text();
    assert.ok(response.ok, `${options?.method ?? "GET"} ${path}: ${response.status} ${text}`);
    return text ? JSON.parse(text) : null;
  }

  return {
    request,
    cookie: (name) => jar.get(name),
    /** Starts an inline login flow: `{ flow_id, csrf_token, ... }`. */
    login: () => ok("/v1/login", { accept: "application/json" }),
    flow: (flow, action, body) =>
      ok(`/v1/flows/${flow.flow_id}/${action}`, {
        method: "POST",
        json: { ...body, csrf_token: flow.csrf_token },
      }),
    async whoami() {
      const response = await exchange("/v1/whoami");
      if (response.status === 401) return null;
      const text = await response.text();
      assert.equal(response.status, 200, text);
      return JSON.parse(text);
    },
  };
}
