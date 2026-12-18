# connector image (SDK + naabu) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
# naabu needs libpcap headers and a C toolchain at build time, and libpcap at
# runtime, even though the connector only runs CONNECT scans (-s c). It is
# pinned and built from source; the adapter reads its -json output, so re-check
# testdata/fake-naabu against real output when bumping.
RUN apk add --no-cache build-base libpcap-dev
RUN GOWORK=off CGO_ENABLED=1 GOBIN=/out go install -trimpath github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.6.1
COPY sdk/go.mod sdk/go.sum sdk/
COPY ports_scanner/naabu/go.mod ports_scanner/naabu/go.sum ports_scanner/naabu/
RUN cd ports_scanner/naabu && GOWORK=off go mod download
COPY sdk/ sdk/
COPY ports_scanner/naabu/ ports_scanner/naabu/
RUN cd ports_scanner/naabu && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .
FROM alpine:3.25 AS runtime
# Named `runtime` so CI rebuilds this stage uncached (`no-cache-filters` in
# scan-and-push.yml): `apk upgrade` pulls alpine fixes published after the
# base tag, and a cached layer would keep shipping the first build's set.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates libpcap && adduser -D -u 10001 connector
# naabu writes $HOME/.config/naabu on first run; the non-root user needs a writable HOME.
ENV HOME=/home/connector
USER 10001
COPY --from=builder /out/connector /usr/local/bin/connector
COPY --from=builder /out/naabu /usr/local/bin/naabu
ENTRYPOINT ["/usr/local/bin/connector"]
