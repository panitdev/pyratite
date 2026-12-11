#!/usr/bin/env bash
# Smoke test of a built pyratite-server: start `dev` in an empty directory
# with nothing configured, wait for /health, and check that it created and
# migrated its SQLite database. Runs on Linux, macOS and Windows (Git Bash).
#
#   npm/scripts/smoke-server.sh DIR [platform]
#
# DIR holds the build (pyratite-server, or pyratite-server.exe), as
# build.mjs collects it.
set -euo pipefail

binary=$(cd "$1" && pwd)/pyratite-server
[ -f "$binary" ] || binary=$binary.exe
port=39123
dir=$(mktemp -d)
cd "$dir"

env -u DATABASE_URL -u PYRATITE_BIND "$binary" dev --bind "127.0.0.1:$port" > server.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

for _ in $(seq 1 60); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "pyratite-server exited early:" >&2
    cat server.log >&2
    exit 1
  fi
  status=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/health" || true)
  if [ "$status" = 204 ]; then
    registration=$(curl -s "http://127.0.0.1:$port/v1/registration")
    case "$registration" in
      *'"enabled":true'*) ;;
      *) echo "unexpected /v1/registration: $registration" >&2; exit 1 ;;
    esac
    [ -f pyratite.db ] || { echo "no pyratite.db in the working directory" >&2; exit 1; }
    echo "pyratite-server dev is healthy on port $port"
    exit 0
  fi
  sleep 1
done

echo "pyratite-server did not become healthy:" >&2
cat server.log >&2
exit 1
