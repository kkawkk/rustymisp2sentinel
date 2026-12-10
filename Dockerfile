# Base images are pinned by digest so Dependabot opens a PR whenever one is rebuilt
# (e.g. Debian security fixes); merging it updates :edge, the next release ships it.

FROM rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build

# cargo-auditable embeds the dependency list in the binary, so image scanners
# such as Trivy can report vulnerable crates, not only OS packages.
RUN cargo install cargo-auditable@0.7.8 --locked

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY misp2sentinel-core misp2sentinel-core
COPY misp2sentinel-cli misp2sentinel-cli
RUN cargo auditable build --release --locked -p misp2sentinel-cli

# distroless cc: glibc, libgcc and CA certificates, no shell or package manager.
# TLS is rustls, compiled into the binary; the image's OpenSSL is not used.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

COPY --from=build /src/target/release/misp2sentinel /usr/local/bin/misp2sentinel

# Configure with environment variables (see README), or mount a config.toml
# and set CONFIG_PATH. LOG_JSON=true gives one JSON object per log line.
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/misp2sentinel"]
