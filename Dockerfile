# Build stage: compiles the release binary with the locked dependency set.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin aigameria-infra

# Runtime stage: the binary, CA certificates and a non-root user. No shell is needed by the service.
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 infra \
    && useradd --system --uid 10001 --gid infra --home-dir /nonexistent --no-create-home infra \
    && mkdir -p /data \
    && chown infra:infra /data
COPY --from=build /src/target/release/aigameria-infra /usr/local/bin/aigameria-infra

ENV BIND_ADDR=0.0.0.0:8080 \
    DATABASE_URL=sqlite:/data/infra.db \
    WORKER_ENABLED=true
USER infra
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/aigameria-infra", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/aigameria-infra"]
CMD ["serve"]
