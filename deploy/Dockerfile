# Base images are pinned by multi-arch index digest; Dependabot (docker, /deploy)
# proposes digest and minor bumps, major Rust/Debian jumps are deliberate.

# Build
FROM rust:1.100@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p llm-firewall

# Runtime
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/target/release/llm-firewall /usr/local/bin/llm-firewall
# Preserve the config layout the app expects: firewall.yaml resolves
# policy_file "policies/default.yaml" relative to WORKDIR (/app).
COPY firewall.yaml ./
COPY policies/ ./policies/
# Inside a container, 127.0.0.1 is the container's own loopback: binding it (the
# firewall.yaml default) would make `docker run -p 8080:8080` unreachable. Bind all
# interfaces explicitly here. The listener has no auth/TLS, so publish the port only
# to trusted networks (e.g. `-p 127.0.0.1:8080:8080`). Override with -e LLM_FW_BIND.
ENV LLM_FW_BIND=0.0.0.0:8080
EXPOSE 8080
# No account of its own, nothing to write: a numeric id so Kubernetes can check runAsNonRoot.
USER 65532:65532
ENTRYPOINT ["llm-firewall"]
