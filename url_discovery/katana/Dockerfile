# connector image (SDK+katana) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY sdk/go.mod sdk/go.sum sdk/
COPY url_discovery/katana/go.mod url_discovery/katana/go.sum url_discovery/katana/
RUN cd url_discovery/katana && GOWORK=off go mod download
COPY sdk/ sdk/
COPY url_discovery/katana/ url_discovery/katana/
RUN cd url_discovery/katana && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .
# katana CLI pinned v1.9.0, built from source. CGO_ENABLED=0 verified sufficient
# (static binary, functional crawl; no gcc/musl-dev needed — upstream's own
# image installing gcc is not required). The official image also bundles chromium
# and bind-tools for headless crawling; excluded here because headless is off
# (no -hl). Building from source keeps multi-arch builds and a deterministic pin.
#
# A plain `go install`: v1.9.0's own go.mod already carries the fixes v1.8.0
# needed lifted by hand through a throwaway module (pgx/v5 5.9.2, past
# CVE-2026-33815/33816/41889; klauspost/compress 1.20.2; x/crypto 0.59.0;
# x/net 0.62.0). If a later tag pulls a dependency behind its fix again, build
# through a throwaway module and `go get` the fixed version: `go install
# pkg@version` ignores the main module, so it cannot move a transitive pin.
RUN GOWORK=off CGO_ENABLED=0 GOBIN=/out go install -trimpath github.com/projectdiscovery/katana/cmd/katana@v1.9.0
FROM alpine:3.24 AS runtime
# Named `runtime` so CI rebuilds this stage uncached (`no-cache-filters` in
# scan-and-push.yml): `apk upgrade` pulls alpine fixes published after the
# base tag, and a cached layer would keep shipping the first build's set.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && adduser -D -u 10001 connector
# katana writes $HOME/.config/katana/{field-config,form-config}.yaml on first run;
# the image must give the non-root user a writable HOME or katana logs write errors.
ENV HOME=/home/connector
USER 10001
COPY --from=builder /out/connector /usr/local/bin/connector
COPY --from=builder /out/katana /usr/local/bin/katana
ENTRYPOINT ["/usr/local/bin/connector"]
