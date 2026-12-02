# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM node:24-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS go-builder
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    gcc-aarch64-linux-gnu \
    libc6-dev-arm64-cross \
  && rm -rf /var/lib/apt/lists/*

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
RUN rm -rf ./internal/webassets/dist
COPY --from=web-builder /src/web/dist/ ./internal/webassets/dist/

ARG VERSION=v0.1.0
ARG COMMIT=none
ARG BUILD_DATE=unknown
ARG TARGETOS=linux
ARG TARGETARCH

RUN set -eux; \
  HOST_ARCH="$(dpkg --print-architecture)"; \
  CC_BIN="gcc"; \
  if [ "${TARGETARCH}" = "arm64" ] && [ "${HOST_ARCH}" != "arm64" ]; then \
    CC_BIN="aarch64-linux-gnu-gcc"; \
  fi; \
  LDFLAGS="-s -w -X saillet/internal/buildinfo.Version=${VERSION} -X saillet/internal/buildinfo.Commit=${COMMIT} -X saillet/internal/buildinfo.BuildDate=${BUILD_DATE}"; \
  mkdir -p /out; \
  CGO_ENABLED=1 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" CC="${CC_BIN}" go build -trimpath -ldflags "${LDFLAGS}" -o /out/saillet ./cmd/server; \
  CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags "${LDFLAGS}" -o /out/saillet-runner ./cmd/runner; \
  CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags "${LDFLAGS}" -o /out/saillet-agent ./cmd/agent

FROM debian:bookworm-slim AS runner
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    tzdata \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --system --uid 10001 --create-home --home-dir /var/lib/saillet-runner saillet
COPY --from=go-builder /out/saillet-runner /usr/local/bin/saillet-runner
LABEL org.opencontainers.image.title="saillet-runner" \
      org.opencontainers.image.description="Saillet isolated BuildKit + Trivy CI runner" \
      org.opencontainers.image.source="https://github.com/James-shuai/saillet" \
      org.opencontainers.image.licenses="Apache-2.0"
USER saillet
WORKDIR /var/lib/saillet-runner
ENTRYPOINT ["/usr/local/bin/saillet-runner"]

FROM debian:bookworm-slim AS agent
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    tzdata \
  && rm -rf /var/lib/apt/lists/*
COPY --from=go-builder /out/saillet-agent /usr/local/bin/saillet-agent
LABEL org.opencontainers.image.title="saillet-agent" \
      org.opencontainers.image.description="Saillet TLS 1.3 mTLS node telemetry and Docker agent" \
      org.opencontainers.image.source="https://github.com/James-shuai/saillet" \
      org.opencontainers.image.licenses="Apache-2.0"
ENTRYPOINT ["/usr/local/bin/saillet-agent"]

FROM debian:bookworm-slim AS server
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    tzdata \
    wget \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --system --uid 10001 --create-home --home-dir /home/saillet saillet \
  && mkdir -p /var/lib/saillet /etc/saillet/keys /app/deploy \
  && chown -R saillet:saillet /var/lib/saillet /etc/saillet /app
COPY --from=go-builder /out/saillet /usr/local/bin/saillet
COPY --from=go-builder /out/saillet-agent /usr/local/bin/saillet-agent
COPY deploy/release-status.json deploy/versions.lock.yaml /app/deploy/
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chown -R saillet:saillet /app/deploy
LABEL org.opencontainers.image.title="saillet" \
      org.opencontainers.image.description="Saillet (轻帆) — Unified, security-first DevSecOps & Application Delivery platform" \
      org.opencontainers.image.source="https://github.com/James-shuai/saillet" \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app
USER saillet
EXPOSE 8080 2222
VOLUME ["/var/lib/saillet"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve"]
