// Finds and loads the native addon: the platform package npm installed next
// to this one (@pyratite/node-<platform>), and in it the build for the
// database backend the configuration names.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { PyratiteNodeError } from "./errors.js";
import type * as Native from "./native.js";

/** The storage backend an addon was built for. Each build has exactly one. */
export type Backend = "sqlite" | "postgres";

/** The native module: `embedded()` and the `Pyratite` class. */
export type NativeAddon = typeof Native;

/**
 * Platforms with a published addon. Linux has a glibc and a musl build per
 * architecture: the addon is loaded into this process and must match its
 * libc.
 */
export const PLATFORMS = [
  "darwin-arm64",
  "linux-arm64-gnu",
  "linux-arm64-musl",
  "linux-x64-gnu",
  "linux-x64-musl",
  "win32-x64",
] as const;

const require = createRequire(import.meta.url);
const loaded = new Map<Backend, NativeAddon>();

/**
 * The backend a database URL needs: `sqlite:` or `postgres:` /
 * `postgresql:`. Without a URL, dev mode uses SQLite, as
 * `pyratite-server dev` does; anything else is a configuration error.
 */
export function backendFor(databaseUrl: string | undefined, dev: boolean): Backend {
  if (databaseUrl === undefined) {
    if (dev) return "sqlite";
    throw new PyratiteNodeError("invalid_config", "databaseUrl is required");
  }
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(databaseUrl)?.[1]?.toLowerCase();
  if (scheme === "sqlite") return "sqlite";
  if (scheme === "postgres" || scheme === "postgresql") return "postgres";
  throw new PyratiteNodeError(
    "invalid_config",
    "databaseUrl must start with sqlite:, postgres: or postgresql:",
  );
}

/** This machine's platform key, as the platform packages are named. */
export function currentPlatform(): string {
  const base = `${process.platform}-${process.arch}`;
  return process.platform === "linux" ? `${base}-${isMusl() ? "musl" : "gnu"}` : base;
}

function isMusl(): boolean {
  // ldd is a script on glibc and a link to the musl loader on musl, which
  // names itself either way.
  try {
    return readFileSync("/usr/bin/ldd", "utf8").includes("musl");
  } catch {
    // No ldd (minimal images): ask the runtime which libc it runs on.
  }
  try {
    const report = process.report?.getReport() as { header?: { glibcVersionRuntime?: string } } | undefined;
    if (report?.header) return !report.header.glibcVersionRuntime;
  } catch {
    // No process.report in this runtime.
  }
  return false;
}

/**
 * The addon for `backend`, loaded once per process.
 *
 * `PYRATITE_NODE_ADDON_DIR=/path/to/dir` loads `pyratite.<backend>.node`
 * from that directory instead of the platform package (contributors:
 * `npm/node/addon` after `node scripts/build-addon.mjs`).
 */
export function loadAddon(backend: Backend): NativeAddon {
  const cached = loaded.get(backend);
  if (cached) return cached;
  const file = `pyratite.${backend}.node`;
  const dir = process.env.PYRATITE_NODE_ADDON_DIR;
  const addon = require(dir ? join(dir, file) : platformAddon(file)) as NativeAddon;
  loaded.set(backend, addon);
  return addon;
}

function platformAddon(file: string): string {
  const platform = currentPlatform();
  const supported = (PLATFORMS as readonly string[]).includes(platform);
  if (supported) {
    try {
      const pkg = require.resolve(`@pyratite/node-${platform}/package.json`);
      return join(pkg, "..", "bin", file);
    } catch {
      // Not installed: fall through to the explanation.
    }
  }
  throw new PyratiteNodeError(
    "unsupported_platform",
    `@pyratite/node has no native addon for ${platform}${
      supported
        ? `: @pyratite/node-${platform} is not installed. It is an optional dependency;\n` +
          "reinstall without --no-optional / --omit=optional."
        : "."
    }

Supported platforms: ${PLATFORMS.join(", ")}.

Alternatives:
  run pyratite-server (the @pyratite/server package, the container image, or
  cargo install pyratite-server) and use @pyratite/client against it
`,
  );
}
