# connector image (SDK + Dalfox) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY sdk/go.mod sdk/go.sum sdk/
COPY vulnerabilities/dalfox/go.mod vulnerabilities/dalfox/go.sum vulnerabilities/dalfox/
RUN cd vulnerabilities/dalfox && GOWORK=off go mod download
COPY sdk/ sdk/
COPY vulnerabilities/dalfox/ vulnerabilities/dalfox/
RUN cd vulnerabilities/dalfox && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .

# Dalfox v3.3.0 from the upstream release, pinned by SHA-256 (the values in the
# release's own .sha256 files). The musl build links nothing but the musl
# loader, so it runs on alpine as-is. Dalfox v3 is Rust and ships no library,
# so the connector wraps the CLI; there is no Go source to build here.
FROM alpine:3.24 AS dalfox
ARG TARGETARCH
ARG DALFOX_VERSION=3.3.0
ARG DALFOX_SHA256_AMD64=26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4
ARG DALFOX_SHA256_ARM64=f63b98296b56f0575df5a4539ce1806f07218100d18d87d8db512648b6c5c6cb
RUN set -eux; \
    apk add --no-cache curl; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=x86_64;  sum="$DALFOX_SHA256_AMD64" ;; \
      arm64) arch=aarch64; sum="$DALFOX_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    name="dalfox-v${DALFOX_VERSION}-linux-${arch}-musl"; \
    curl -fsSLo "/tmp/${name}.tar.gz" "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/${name}.tar.gz"; \
    echo "${sum}  /tmp/${name}.tar.gz" | sha256sum -c -; \
    tar -xzf "/tmp/${name}.tar.gz" -C /tmp; \
    install -m 0755 "/tmp/${name}/dalfox" /usr/local/bin/dalfox; \
    /usr/local/bin/dalfox --version

FROM alpine:3.24 AS runtime
# Named `runtime` so CI rebuilds this stage uncached (`no-cache-filters` in
# scan-and-push.yml): `apk upgrade` pulls alpine fixes published after the
# base tag, and a cached layer would keep shipping the first build's set.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && adduser -D -u 10001 connector
# The adapter points XDG_CONFIG_HOME/HOME at a per-job work dir; HOME here only
# matters for running dalfox by hand inside the container.
ENV HOME=/home/connector NO_COLOR=1
COPY --from=dalfox /usr/local/bin/dalfox /usr/local/bin/dalfox
COPY --from=builder /out/connector /usr/local/bin/connector
USER 10001
ENTRYPOINT ["/usr/local/bin/connector"]
