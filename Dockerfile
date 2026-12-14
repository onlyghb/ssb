FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY build.rs ./
COPY src ./src
RUN cargo build --release --locked

# The official latest stable core, checked against GitHub's SHA-256.
FROM debian:bookworm-slim AS core
COPY --from=build /src/target/release/ssb /ssb
# Fetched on every build, so that a new release is not hidden by a cached layer.
ADD https://api.github.com/repos/SagerNet/sing-box/releases/latest /release.json
RUN /ssb --dir /core install

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=core /core/data/sing-box /usr/local/bin/sing-box
COPY --from=build /src/target/release/ssb /opt/ssb/ssb
WORKDIR /opt/ssb
ENV SSB_DIR=/opt/ssb
ENTRYPOINT ["/opt/ssb/ssb"]
CMD ["run-core"]
