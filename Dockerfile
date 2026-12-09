# Base images are pinned by digest so Dependabot opens a PR whenever one is rebuilt
# (e.g. Debian security fixes); merging it updates :edge, the next release ships it.

FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# cargo-auditable embeds the dependency list in the binary, so image scanners
# such as Trivy can report vulnerable crates, not only OS packages.
RUN cargo install cargo-auditable@0.7.8 --locked

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY misp2sentinel-core misp2sentinel-core
COPY misp2sentinel-cli misp2sentinel-cli
RUN cargo auditable build --release --locked -p misp2sentinel-cli

# distroless cc: glibc, libgcc, OpenSSL and CA certificates, no shell or package manager.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

COPY --from=build /src/target/release/misp2sentinel /usr/local/bin/misp2sentinel

# Configure with environment variables (see README), or mount a config.toml
# and set CONFIG_PATH. LOG_JSON=true gives one JSON object per log line.
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/misp2sentinel"]
