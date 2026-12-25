# connector image (SDK+rustscan) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY sdk/go.mod sdk/go.sum sdk/
COPY ports_scanner/rustscan/go.mod ports_scanner/rustscan/go.sum ports_scanner/rustscan/
RUN cd ports_scanner/rustscan && GOWORK=off go mod download
COPY sdk/ sdk/
COPY ports_scanner/rustscan/ ports_scanner/rustscan/
RUN cd ports_scanner/rustscan && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .

# rustscan has no distro package, and the official image stopped at 2.3.0 (the
# 2.4.1 release dropped its Dockerfile), so the binary comes from the pinned
# GitHub release asset and its digest (also listed in the release's SHA256SUMS)
# is verified before it is unpacked. The binary is musl-static, which is why it
# runs on alpine unchanged; it needs no nmap (the adapter stays in greppable
# mode, which is what disables rustscan's nmap pass).
# ponytail: x86_64 only, matching what CI builds; add the aarch64 asset
# (aarch64-linux-rustscan.tar.gz + its digest) when an arm64 image is needed.
FROM alpine:3.25 AS rustscan
ARG RUSTSCAN_VERSION=3.0.0
ARG RUSTSCAN_SHA256=f9cd060177e2523a7ba1bd045ab321aef316d0c4273d07aa0fdf211c7dd266ea
RUN apk add --no-cache curl \
 && curl -fsSL -o /tmp/rustscan.tar.gz "https://github.com/bee-san/RustScan/releases/download/${RUSTSCAN_VERSION}/x86_64-linux-rustscan.tar.gz" \
 && echo "${RUSTSCAN_SHA256}  /tmp/rustscan.tar.gz" | sha256sum -c - \
 && mkdir -p /out \
 && tar -xzf /tmp/rustscan.tar.gz -C /out rustscan \
 && curl -fsSL -o /out/LICENSE "https://raw.githubusercontent.com/bee-san/RustScan/${RUSTSCAN_VERSION}/LICENSE"

FROM alpine:3.25 AS runtime
# Named `runtime` so CI rebuilds this stage uncached (`no-cache-filters` in
# scan-and-push.yml): `apk upgrade` pulls alpine fixes published after the
# base tag, and a cached layer would keep shipping the first build's set.
# rustscan is GPL-3.0: the licence text ships with the binary the image conveys.
COPY --from=rustscan /out/rustscan /usr/local/bin/rustscan
COPY --from=rustscan /out/LICENSE /usr/share/licenses/rustscan/LICENSE
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && adduser -D -u 10001 connector
# The connector only ever runs rustscan with -n (no config file), but a writable
# HOME keeps the tool from failing on any path that still wants $HOME.
ENV HOME=/home/connector
USER 10001
COPY --from=builder /out/connector /usr/local/bin/connector
ENTRYPOINT ["/usr/local/bin/connector"]
