# Server image: one binary with the site embedded. The running container needs
# no network access. Keep it behind a TLS reverse proxy (docs/deployment.md).
FROM rust:1.99-bookworm AS build
WORKDIR /src
RUN rustup target add wasm32-unknown-unknown \
    && cargo install --locked cargo-leptos --version 0.3.12
COPY . .
RUN cargo leptos build --release \
    && LEPTOS_OUTPUT_NAME=rfwt RFWT_EMBED_SITE=target/site \
       cargo build -p rfwt-server --release --locked

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 rfwt && install -d -o rfwt -g rfwt -m 700 /data
COPY --from=build /src/target/release/rfwt-server /usr/local/bin/rfwt-server
COPY --from=build /src/LICENSE /usr/share/doc/rfwt/LICENSE
USER rfwt
WORKDIR /data
ENV RFWT_DATABASE_URL=sqlite:///data/rfwt.db \
    RFWT_FILES_DIR=/data/files \
    LEPTOS_OUTPUT_NAME=rfwt \
    LEPTOS_SITE_ADDR=0.0.0.0:3000
VOLUME /data
EXPOSE 3000
ENTRYPOINT ["rfwt-server"]
