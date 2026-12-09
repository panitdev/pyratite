#!/usr/bin/env node
// Runs the pyratite-server executable from the platform package npm
// installed next to this one (@pyratite/server-<platform>), passing every
// argument through. It sets no configuration of its own: `pyratite-server
// dev` has the development defaults.
//
// PYRATITE_SERVER_BINARY=/path/to/pyratite-server runs that executable
// instead (contributors: target/debug/pyratite-server).

"use strict";

const { spawn } = require("node:child_process");
const { constants } = require("node:os");
const { join } = require("node:path");

const PLATFORMS = ["darwin-arm64", "linux-arm64", "linux-x64", "win32-x64"];
const FOOTER = `
@pyratite/server is for local development only, not production. For
production, use the container image or \`cargo install pyratite-server\`.
`;

function binary() {
  if (process.env.PYRATITE_SERVER_BINARY) return process.env.PYRATITE_SERVER_BINARY;
  const platform = `${process.platform}-${process.arch}`;
  const exe = process.platform === "win32" ? "pyratite-server.exe" : "pyratite-server";
  if (PLATFORMS.includes(platform)) {
    try {
      const pkg = require.resolve(`@pyratite/server-${platform}/package.json`);
      return join(pkg, "..", "bin", exe);
    } catch {
      // Not installed: fall through to the explanation.
    }
  }
  process.stderr.write(
    `@pyratite/server has no pyratite-server for ${platform}${
      PLATFORMS.includes(platform)
        ? `: @pyratite/server-${platform} is not installed. It is an optional dependency;\n` +
          "reinstall without --no-optional / --omit=optional."
        : "."
    }

Supported platforms: ${PLATFORMS.join(", ")}.

Alternatives:
  cargo install pyratite-server --no-default-features --features sqlite
  the ghcr.io/panitdev/pyratite:latest-sqlite container image
`,
  );
  process.exit(1);
}

const args = process.argv.slice(2);
const child = spawn(binary(), args, { stdio: "inherit" });

// Ctrl-C reaches the whole foreground process group, so the server already
// has it; the launcher only waits. A signal sent to the launcher alone (by
// a process manager, say) is passed on. Windows has no signals to forward:
// a console Ctrl-C reaches the server directly.
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];
const forward = (signal) => {
  if (process.platform !== "win32" && child.pid !== undefined) {
    try {
      child.kill(signal);
    } catch {
      // Already gone.
    }
  }
};
for (const signal of SIGNALS) process.on(signal, forward);

child.on("error", (error) => {
  process.stderr.write(`pyratite-server could not start: ${error.message}\n`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  const help = args[0] === "help" || args.includes("--help") || args.includes("-h");
  if (help && code === 0) process.stdout.write(FOOTER);
  if (signal) {
    // Exit the way the server did, so a shell sees the same signal.
    for (const s of SIGNALS) process.removeAllListeners(s);
    process.exitCode = 128 + (constants.signals[signal] ?? 0);
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
