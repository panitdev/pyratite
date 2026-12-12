# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder

WORKDIR /usr/src/pyratite

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/src/pyratite/target \
    cargo build --locked --release --package pyratite-server \
    && install -Dm755 target/release/pyratite-server /usr/local/bin/pyratite-server

# SQLite variant: `docker build --target runtime-sqlite .`. These stages sit
# before `runtime` so that a build without `--target` still produces the
# PostgreSQL image, unchanged. SQLite is compiled in (bundled), so neither
# stage needs a system SQLite.
FROM rust:1-bookworm AS builder-sqlite

WORKDIR /usr/src/pyratite

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=pyratite-target-sqlite,target=/usr/src/pyratite/target \
    cargo build --locked --release --package pyratite-server \
        --no-default-features --features sqlite \
    && install -Dm755 target/release/pyratite-server /usr/local/bin/pyratite-server

FROM debian:bookworm-slim AS runtime-sqlite

# A fixed UID/GID so that a bind-mounted /data can be chowned to it on the host.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 pyratite \
    && useradd --system --uid 10001 --gid pyratite --no-create-home --home-dir /nonexistent pyratite \
    && install -d -o pyratite -g pyratite -m 0750 /data

COPY --from=builder-sqlite /usr/local/bin/pyratite-server /usr/local/bin/pyratite-server

USER pyratite

# The database file and its -wal and -shm companions live together in /data.
# `serve` binds 0.0.0.0:3000 by default. PYRATITE_BIND is left unset so that a
# deployment still setting its old name, SURGE_BIND, is not overridden.
ENV DATABASE_URL=sqlite:///data/pyratite.db

VOLUME ["/data"]

EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/pyratite-server"]
CMD ["serve"]

# PostgreSQL variant (the default target). The PostgreSQL client is pure
# Rust (tokio-postgres), so no client library is installed.
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system pyratite \
    && useradd --system --gid pyratite --no-create-home --home-dir /nonexistent pyratite

COPY --from=builder /usr/local/bin/pyratite-server /usr/local/bin/pyratite-server

USER pyratite

# PYRATITE_BIND is left unset; see the SQLite stage above.

EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/pyratite-server"]
CMD ["serve"]
