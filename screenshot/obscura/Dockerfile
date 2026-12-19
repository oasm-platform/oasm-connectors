# connector image (SDK + Obscura) — build context: repo root
# Obscura is pinned by tag and digest. Its image is distroless with the binary
# at /obscura; the adapter re-checks testdata/fake-obscura against real stderr
# when this is bumped.
FROM h4ckf0r0day/obscura:0.2.9@sha256:75d13c945fd13596575cc26ac256944650834d7dea343a1a0b4f94d2098afe0d AS obscura

FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY sdk/go.mod sdk/go.sum sdk/
COPY screenshot/obscura/go.mod screenshot/obscura/go.sum screenshot/obscura/
RUN cd screenshot/obscura && GOWORK=off go mod download
COPY sdk/ sdk/
COPY screenshot/obscura/ screenshot/obscura/
RUN cd screenshot/obscura && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .

# No font stage: `obscura fetch` renders with its built-in fonts only. It has
# no --font-dir (that flag exists on `serve` alone) and does not scan
# /usr/share/fonts, so installed fonts would add ~130 MB and change nothing.
# The obscura binary links glibc, hence distroless/cc rather than static.
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=obscura /obscura /obscura
COPY --from=builder /out/connector /usr/local/bin/connector
USER 65532
ENTRYPOINT ["/usr/local/bin/connector"]
