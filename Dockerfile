# Étape 1 : vendor des dépendances puis build musl statique
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev pkgconfig
WORKDIR /build

# Cache des dépendances
COPY Cargo.toml Cargo.lock ./
COPY crates/corten-core crates/corten-core
COPY crates/corten-server crates/corten-server
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && \
    sed -i 's|path = "../corten-core"|path = "crates/corten-core"|' crates/corten-server/Cargo.toml 2>/dev/null || true

# Build réel (édition par défaut : cloud avec quotas)
COPY crates ./crates
COPY migrations ./migrations
RUN cargo build --release --bin corten-server && \
    strip target/release/corten-server

# Étape 2 : image minimale
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /build/target/release/corten-server /usr/local/bin/corten-server
EXPOSE 8080
ENTRYPOINT ["corten-server"]
