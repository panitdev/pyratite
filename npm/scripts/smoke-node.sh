#!/usr/bin/env bash
# Smoke test of a built @pyratite/node addon: loads both builds in DIR into
# Node and signs up through the SQLite one (smoke-node.mjs).
#
#   npm/scripts/smoke-node.sh DIR PLATFORM
#
# Linux builds run in a container of their libc and architecture (Debian
# bullseye, glibc 2.31, or Alpine; arm64 under QEMU), so a gnu build is
# loaded by an older glibc than the runner's and a musl build by musl.
# macOS and Windows builds run in the runner's own Node.
set -euo pipefail

dir=$(cd "$1" && pwd)
platform=$2
scripts=$(cd "$(dirname "$0")" && pwd)

case "$platform" in
  linux-*-gnu | linux-*-musl)
    arch=${platform#linux-}
    arch=${arch%-*}
    case "$arch" in
      x64) docker_platform=linux/amd64 ;;
      arm64) docker_platform=linux/arm64 ;;
      *) echo "no container platform for $platform" >&2; exit 1 ;;
    esac
    case "$platform" in
      *-gnu) image=node:20-bullseye-slim ;;
      *-musl) image=node:20-alpine ;;
    esac
    docker run --rm --platform "$docker_platform" \
      -v "$dir:/addon:ro" -v "$scripts/smoke-node.mjs:/smoke.mjs:ro" \
      "$image" node /smoke.mjs /addon
    ;;
  *)
    node "$scripts/smoke-node.mjs" "$dir"
    ;;
esac
