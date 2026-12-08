# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install --yes --no-install-recommends libpq-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/surge

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/src/surge/target \
    cargo build --locked --release --package surge-server \
    && install -Dm755 target/release/surge-server /usr/local/bin/surge-server

# SQLite variant: `docker build --target runtime-sqlite .`. These stages sit
# before `runtime` so that a build without `--target` still produces the
# PostgreSQL image, unchanged. SQLite is compiled in (bundled), so neither
# stage needs libpq or a system SQLite.
FROM rust:1-bookworm AS builder-sqlite

WORKDIR /usr/src/surge

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=surge-target-sqlite,target=/usr/src/surge/target \
    cargo build --locked --release --package surge-server \
        --no-default-features --features sqlite \
    && install -Dm755 target/release/surge-server /usr/local/bin/surge-server

FROM debian:bookworm-slim AS runtime-sqlite

# A fixed UID/GID so that a bind-mounted /data can be chowned to it on the host.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 surge \
    && useradd --system --uid 10001 --gid surge --no-create-home --home-dir /nonexistent surge \
    && install -d -o surge -g surge -m 0750 /data

COPY --from=builder-sqlite /usr/local/bin/surge-server /usr/local/bin/surge-server

USER surge

# The database file and its -wal and -shm companions live together in /data.
ENV PYRATITE_BIND=0.0.0.0:3000 \
    DATABASE_URL=sqlite:///data/surge.db

VOLUME ["/data"]

EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/surge-server"]
CMD ["serve"]

# PostgreSQL variant (the default target).
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates libpq5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system surge \
    && useradd --system --gid surge --no-create-home --home-dir /nonexistent surge

COPY --from=builder /usr/local/bin/surge-server /usr/local/bin/surge-server

USER surge

ENV PYRATITE_BIND=0.0.0.0:3000

EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/surge-server"]
CMD ["serve"]
