# connector image (SDK + httpx) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
# httpx is pinned and built from source (static, multi-arch). The adapter reads
# its -json output; re-check testdata/fake-httpx against real output when bumping.
RUN GOWORK=off CGO_ENABLED=0 GOBIN=/out go install -trimpath github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1
COPY sdk/go.mod sdk/go.sum sdk/
COPY http_probe/httpx/go.mod http_probe/httpx/go.sum http_probe/httpx/
RUN cd http_probe/httpx && GOWORK=off go mod download
COPY sdk/ sdk/
COPY http_probe/httpx/ http_probe/httpx/
RUN cd http_probe/httpx && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .
FROM alpine:3.25 AS runtime
# Named `runtime` so CI rebuilds this stage uncached (`no-cache-filters` in
# scan-and-push.yml): `apk upgrade` pulls alpine fixes published after the
# base tag, and a cached layer would keep shipping the first build's set.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && adduser -D -u 10001 connector
# httpx writes $HOME/.config/httpx on first run; the non-root user needs a writable HOME.
ENV HOME=/home/connector
USER 10001
COPY --from=builder /out/connector /usr/local/bin/connector
COPY --from=builder /out/httpx /usr/local/bin/httpx
ENTRYPOINT ["/usr/local/bin/connector"]
