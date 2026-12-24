# connector image (SDK + subfinder + dnsx) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
# subfinder and dnsx are pinned and built from source (static, multi-arch).
# dnsx v1.3.1 prints the JSON shape the adapter parses; re-check testdata/fake-dnsx
# against real output when bumping it.
RUN GOWORK=off CGO_ENABLED=0 GOBIN=/out go install -trimpath github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0
RUN GOWORK=off CGO_ENABLED=0 GOBIN=/out go install -trimpath github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1
COPY sdk/go.mod sdk/go.sum sdk/
COPY subdomains/subfinder/go.mod subdomains/subfinder/go.sum subdomains/subfinder/
RUN cd subdomains/subfinder && GOWORK=off go mod download
COPY sdk/ sdk/
COPY subdomains/subfinder/ subdomains/subfinder/
RUN cd subdomains/subfinder && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .
FROM alpine:3.25 AS runtime
# Named `runtime` so CI rebuilds this stage uncached (`no-cache-filters` in
# scan-and-push.yml): `apk upgrade` pulls alpine fixes published after the
# base tag, and a cached layer would keep shipping the first build's set.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && adduser -D -u 10001 connector
# subfinder writes $HOME/.config/subfinder on first run; the non-root user needs a writable HOME.
ENV HOME=/home/connector
USER 10001
COPY --from=builder /out/connector /usr/local/bin/connector
COPY --from=builder /out/subfinder /usr/local/bin/subfinder
COPY --from=builder /out/dnsx /usr/local/bin/dnsx
ENTRYPOINT ["/usr/local/bin/connector"]
