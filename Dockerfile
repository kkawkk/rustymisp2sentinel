# Base images are pinned by digest so Dependabot opens a PR whenever one is rebuilt
# (e.g. Debian security fixes); merging it updates :edge, the next release ships it.

FROM rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build

# cargo-auditable embeds the dependency list in the binary, so image scanners
# such as Trivy can report vulnerable crates, not only OS packages.
RUN cargo install cargo-auditable@0.7.8 --locked

# Static musl build: the binary needs no libc at runtime, so it runs on
# distroless/static. musl-tools provides the C compiler for aws-lc-sys.
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY misp2sentinel-core misp2sentinel-core
COPY misp2sentinel-cli misp2sentinel-cli
RUN cargo auditable build --release --locked --target x86_64-unknown-linux-musl -p misp2sentinel-cli

# distroless static: CA certificates, tzdata and a nonroot user; no libc,
# no shell, no package manager. TLS is rustls, compiled into the binary.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=build /src/target/x86_64-unknown-linux-musl/release/misp2sentinel /usr/local/bin/misp2sentinel

# Configure with environment variables (see README), or mount a config.toml
# and set CONFIG_PATH. LOG_JSON=true gives one JSON object per log line.
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/misp2sentinel"]
