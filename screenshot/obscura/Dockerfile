# connector image (SDK + Obscura) — build context: repo root
# Obscura is pinned by tag and digest. Its image is distroless with the binary
# at /obscura; re-check testdata/fake-obscura (CDP replies, error texts)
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

# Fonts for `obscura serve --font-dir /fonts`: its built-in set covers Latin,
# Cyrillic, Vietnamese and Arabic but has no CJK glyphs. A trimmed Noto set
# (~21 MB) instead of the full packages (~130 MB).
FROM debian:12-slim AS fonts
RUN apt-get update \
 && apt-get install -y --no-install-recommends fonts-noto-core fonts-noto-cjk \
 && mkdir -p /fonts/licenses \
 && cd /usr/share/fonts/truetype/noto \
 && cp NotoSans-Regular.ttf NotoSans-Bold.ttf NotoSansArabic-Regular.ttf NotoSansArabic-Bold.ttf \
       NotoSansHebrew-Regular.ttf NotoSansThai-Regular.ttf NotoSansDevanagari-Regular.ttf /fonts/ \
 && cp /usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc /fonts/ \
 && cp /usr/share/doc/fonts-noto-core/copyright /fonts/licenses/fonts-noto-core.copyright \
 && cp /usr/share/doc/fonts-noto-cjk/copyright /fonts/licenses/fonts-noto-cjk.copyright

# The obscura binary links glibc, hence distroless/cc rather than static.
# `serve` runs without obscura-worker (only `scrape`/--workers use it).
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=obscura /obscura /obscura
COPY --from=fonts /fonts /fonts
COPY --from=builder /out/connector /usr/local/bin/connector
USER 65532
ENTRYPOINT ["/usr/local/bin/connector"]
