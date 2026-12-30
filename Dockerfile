# syntax=docker/dockerfile:1
# Server image: one binary with the site embedded. The running container needs
# no network access. Keep it behind a TLS reverse proxy (docs/deployment.md).
FROM rust:1.99-trixie AS build
WORKDIR /src
# cargo-leptos as a release binary, checked against its published SHA-256;
# compiling it takes several minutes. Same version as CI and the README.
ARG TARGETARCH
RUN rustup target add wasm32-unknown-unknown \
    && case "$TARGETARCH" in \
         amd64) arch=x86_64 sum=6e8491db0b740068368cffe06c7e0eac58aa2c7fafff28f2736087b60336affa ;; \
         arm64) arch=aarch64 sum=fb84ba5bc2cfa918beb46bf6bc39d328b7fe183d3a74fccf93028534c01ca4ce ;; \
         *) echo "no cargo-leptos binary for $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && curl --fail --silent --show-error --location --output /tmp/cargo-leptos.tar.gz \
       "https://github.com/leptos-rs/cargo-leptos/releases/download/v0.3.14/cargo-leptos-$arch-unknown-linux-musl.tar.gz" \
    && echo "$sum  /tmp/cargo-leptos.tar.gz" | sha256sum --check - \
    && mkdir /tmp/cargo-leptos \
    && tar -xzf /tmp/cargo-leptos.tar.gz -C /tmp/cargo-leptos \
    && install -m 755 "$(find /tmp/cargo-leptos -type f -name cargo-leptos)" /usr/local/cargo/bin/cargo-leptos \
    && rm -rf /tmp/cargo-leptos /tmp/cargo-leptos.tar.gz \
    && cargo leptos --version
COPY . .
# Leptos view types are erased, as in development (.cargo/config.toml is not
# in the build context): the binary and the WASM come out less than half the
# size and no slower. Server and browser must both be built with the flag.
ENV RUSTFLAGS="--cfg erase_components"
# The crate downloads and compiled dependencies are kept between builds on the
# same machine, so a rebuild only compiles what changed.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo leptos build --release --frontend-only \
    && LEPTOS_OUTPUT_NAME=rfwt RFWT_EMBED_SITE=target/site \
       cargo build -p rfwt-server --release --locked \
    && cp target/release/rfwt-server /usr/local/bin/rfwt-server
# The data folder is made here because the final image has no shell.
RUN install -d -o 10001 -g 10001 -m 700 /out/data

# Final image: the C library and nothing else (no shell, no package manager),
# so it weighs little more than the binary and has less to attack.
FROM gcr.io/distroless/cc-debian13
COPY --from=build --chown=10001:10001 /out/data /data
COPY --from=build /usr/local/bin/rfwt-server /usr/local/bin/rfwt-server
COPY --from=build /src/LICENSE /usr/share/doc/rfwt/LICENSE
# Not root, and the same id as earlier images so existing volumes stay readable.
USER 10001:10001
WORKDIR /data
ENV RFWT_DATABASE_URL=sqlite:///data/rfwt.db \
    RFWT_FILES_DIR=/data/files \
    LEPTOS_OUTPUT_NAME=rfwt \
    LEPTOS_SITE_ADDR=0.0.0.0:3000
VOLUME /data
EXPOSE 3000
ENTRYPOINT ["rfwt-server"]
